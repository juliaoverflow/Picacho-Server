//! The scheduling outbox (RFC 6638 section 5): free/busy lookups.
//!
//! A calendar app POSTs a VFREEBUSY request (METHOD:REQUEST) naming the
//! organizer, the attendees and a time range to the principal's
//! `schedule-outbox-URL`; the answer is a `schedule-response` with each
//! attendee's busy time (METHOD:REPLY). Attendees with a mailbox on this
//! server are answered from their calendars; others get "3.7 Invalid
//! calendar user". Only busy times are shared, never what the events are.
//!
//! The request may be iCalendar, jCal (RFC 7265) or xCal (RFC 6321); the
//! `calendar-data` in the answer is in the form the Accept header prefers
//! among those three, or else the form the request came in.
//!
//! Invitations themselves are sent when events are saved (implicit
//! scheduling, `itip.rs`), not through the outbox.
use super::ical::{self, Comp, Prop};
use super::jcal::{self, CAL_JSON, CAL_XML};
use super::{empty, Ctx, Node, CALDAV, DAV};
use crate::xml::Writer;
use anyhow::Result;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};

/// The outbox's path under a user's calendar home.
pub const OUTBOX: &str = "calendars/outbox";

/// The largest outbox POST body read. A free/busy request is a few hundred
/// bytes; jCal and xCal are parsed into a tree first, so stay well clear of
/// the general resource size limit.
const MAX_REQUEST: usize = 1024 * 1024;

/// The calendar media types the outbox takes and answers in.
const CAL_TYPES: [&str; 3] = ["text/calendar", CAL_JSON, CAL_XML];

/// Whether a calendar is left out of free/busy (RFC 6638 9.1
/// `schedule-calendar-transp` set to transparent).
pub(super) fn is_transparent(cal: &Node) -> bool {
    cal.prop_str("transp").is_some_and(|t| t.to_ascii_lowercase().contains("transparent"))
}

/// The zone floating times in a collection are read in (RFC 4791 7.3), for
/// `ical::apply_floating`: its `calendar-timezone` (an IANA name, or the
/// VTIMEZONE itself when no zone has its rules), or its
/// `calendar-timezone-id` (RFC 7809).
pub(crate) fn zone_of(n: &Node) -> Option<String> {
    n.prop_str("timezone").and_then(|t| ical::floating_zone_of(&t)).or_else(|| n.prop_str("timezone_id").and_then(|id| ical::zone(&id)).map(|z| z.name().to_string()))
}

/// Busy time in [rs, re) from availability (RFC 7953 5): the VAVAILABILITYs
/// `found` in the calendars read and those the account set on its
/// scheduling inbox (7.2.4: `calendar-availability`, floating times read
/// in the inbox's time zone where it has one), combined by PRIORITY.
/// Shared with JMAP Principal/getAvailability (src/jmap/dav.rs).
pub(crate) async fn availability_busy(state: &crate::state::State, principal: i64, rs: DateTime<Utc>, re: DateTime<Utc>, mut found: Vec<Comp>) -> Result<Vec<(DateTime<Utc>, DateTime<Utc>, String)>> {
    if let Some(inbox) = state.db.dav_node(principal, super::itip::INBOX).await? {
        if let Some(Ok(mut cal)) = inbox.prop_str("availability").map(|t| ical::parse(&t)) {
            if let Some(tz) = zone_of(&inbox) {
                ical::apply_floating(&mut cal, &tz);
            }
            found.extend(cal.comps.into_iter().filter(|c| c.name == "VAVAILABILITY"));
        }
    }
    let refs: Vec<&Comp> = found.iter().collect();
    Ok(ical::availability_busy_of(&refs, rs, re))
}

/// The addresses to judge `includeInAvailability: "attending"` calendars
/// by: looked up once, and only when such a calendar is read.
pub(super) async fn attending_addrs<'a>(state: &crate::state::State, p: &super::Principal, cal: &Node, cache: &'a mut Option<Vec<String>>) -> Result<Option<&'a [String]>> {
    if !cal.attending_only() {
        return Ok(None);
    }
    if cache.is_none() {
        *cache = Some(super::itip::own_addresses(state, p).await?);
    }
    Ok(cache.as_deref())
}

/// Busy periods in [rs, re) across a principal's calendars that count for
/// free/busy (not marked transparent; in "attending" calendars only the
/// events they attend), merged: for outbox lookups and JMAP
/// Principal/getAvailability alike. For a zero-access account, the busy
/// periods its app published (src/za_collections.rs) count, and its
/// calendars are read only while its keys are open (Open mode).
pub(crate) async fn busy_of(state: &crate::state::State, principal: &super::Principal, rs: DateTime<Utc>, re: DateTime<Utc>) -> Result<Vec<(DateTime<Utc>, DateTime<Utc>, String)>> {
    let db = &state.db;
    let mut periods = vec![];
    let mut avail = vec![];
    let mut addrs = None;
    let mut read_calendars = true;
    if let Some(acc) = db.dav_za_account(principal.id).await? {
        if let Some(p) = crate::za_collections::published(db, acc).await? {
            periods.extend(p.within(rs, re));
        }
        read_calendars = crate::za::is_unlocked(acc);
    }
    for cal in db.dav_children(principal.id, "calendars").await?.into_iter().filter(|c| read_calendars && c.collection && c.is_calendar()) {
        if is_transparent(&cal) {
            continue;
        }
        let tz = zone_of(&cal);
        let attending = attending_addrs(state, principal, &cal, &mut addrs).await?;
        for n in db.dav_children(principal.id, &cal.path).await?.into_iter().filter(|x| !x.collection) {
            let Ok(data) = super::read_blob(state, &n).await else { continue };
            let Ok(mut obj) = ical::parse(&String::from_utf8_lossy(&data)) else { continue };
            if let Some(tz) = &tz {
                ical::apply_floating(&mut obj, tz);
            }
            ical::collect_availabilities(&obj, rs, re, &mut avail);
            if let Some(a) = attending {
                ical::keep_attending(&mut obj, a);
            }
            periods.extend(ical::busy(&obj, rs, re));
        }
    }
    // RFC 7953 7.2.5: the calendars' VAVAILABILITYs and the inbox's.
    periods.extend(availability_busy(state, principal.id, rs, re, avail).await?);
    // Merge across resources, as free-busy-query does.
    Ok(ical::merge_busy(periods))
}

fn address(p: &Prop) -> String {
    let v = p.value.trim();
    v.strip_prefix("mailto:").or_else(|| v.strip_prefix("MAILTO:")).unwrap_or(v).trim().to_ascii_lowercase()
}

/// The account an address delivers to on this server, if any.
async fn account_for(ctx: &Ctx, addr: &str) -> Result<Option<crate::db::Account>> {
    let db = &ctx.state.db;
    if let Some(a) = db.account_by_email(addr).await? {
        return Ok(a.active.then_some(a));
    }
    if let Some(alias) = db.alias_by_source(addr).await?.filter(|a| a.active) {
        for d in alias.destination.split([',', ' ']).map(str::trim).filter(|d| !d.is_empty()) {
            if let Some(a) = db.account_by_email(d).await?.filter(|a| a.active) {
                return Ok(Some(a));
            }
        }
    }
    Ok(None)
}

/// The request's media type (one of `CAL_TYPES`) and the VCALENDAR in it.
/// None: a type the outbox doesn't take; Some(Err): not a valid calendar.
fn parse_request(ctype: &str, body: &[u8]) -> Option<(&'static str, Result<Comp, String>)> {
    let base = ctype.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    let ty = CAL_TYPES.into_iter().find(|t| *t == base)?;
    let text = String::from_utf8_lossy(body);
    let cal = match ty {
        CAL_JSON => jcal::from_jcal(&text),
        CAL_XML => jcal::from_xcal(&text),
        _ => ical::parse(&text),
    };
    Some((ty, cal.and_then(|c| if c.name == "VCALENDAR" { Ok(c) } else { Err("not a VCALENDAR".into()) })))
}

/// The form replies go in: what Accept prefers among the calendar types,
/// else the request's own.
fn reply_type(accept: Option<&str>, request: &'static str) -> &'static str {
    jcal::negotiate(accept, &CAL_TYPES).unwrap_or(request)
}

/// A reply in the form `ty` names.
fn render(cal: &Comp, ty: &str) -> String {
    match ty {
        CAL_JSON => jcal::to_jcal(cal).to_string(),
        CAL_XML => jcal::to_xcal(cal),
        _ => ical::serialize(cal),
    }
}

fn reply(request: &Comp, organizer: &Prop, attendee: &str, rs: DateTime<Utc>, re: DateTime<Utc>, busy: &[(DateTime<Utc>, DateTime<Utc>, String)]) -> Comp {
    let p = |n: &str, v: String| Prop { name: n.into(), params: vec![], value: v };
    let mut fb = Comp { name: "VFREEBUSY".into(), ..Default::default() };
    if let Some(uid) = request.prop("UID") {
        fb.props.push(uid.clone());
    }
    fb.props.push(p("DTSTAMP", ical::fmt_utc(Utc::now())));
    fb.props.push(p("DTSTART", ical::fmt_utc(rs)));
    fb.props.push(p("DTEND", ical::fmt_utc(re)));
    fb.props.push(organizer.clone());
    fb.props.push(p("ATTENDEE", format!("mailto:{attendee}")));
    for (a, b, kind) in busy {
        let params = if kind == "BUSY" { vec![] } else { vec![("FBTYPE".to_string(), kind.clone())] };
        fb.props.push(Prop { name: "FREEBUSY".into(), params, value: format!("{}/{}", ical::fmt_utc(*a), ical::fmt_utc(*b)) });
    }
    Comp {
        name: "VCALENDAR".into(),
        props: vec![p("VERSION", "2.0".into()), p("PRODID", "-//Picacho Server//DAV//EN".into()), p("METHOD", "REPLY".into())],
        comps: vec![fb],
    }
}

/// POST to the scheduling outbox.
pub async fn outbox_post(ctx: &Ctx, headers: &HeaderMap, body: &[u8]) -> Result<Response> {
    let ctype = headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("");
    // RFC 6638 5.1 / RFC 4791 5.2.4: iCalendar, jCal or xCal.
    if body.len() > MAX_REQUEST {
        return Ok(super::precondition(StatusCode::FORBIDDEN, CALDAV, "max-resource-size"));
    }
    let Some((sent_type, parsed)) = parse_request(ctype, body) else {
        return Ok(empty(StatusCode::UNSUPPORTED_MEDIA_TYPE));
    };
    let Ok(cal) = parsed else {
        return Ok(super::precondition(StatusCode::BAD_REQUEST, CALDAV, "valid-calendar-data"));
    };
    let out_type = reply_type(headers.get(header::ACCEPT).and_then(|v| v.to_str().ok()), sent_type);
    let method = cal.prop("METHOD").map(|m| m.value.to_ascii_uppercase()).unwrap_or_default();
    let Some(req) = cal.sub("VFREEBUSY").next().filter(|_| method == "REQUEST") else {
        // Only free/busy requests: invitations go by email (iMIP) from the app.
        return Ok(super::precondition(StatusCode::FORBIDDEN, CALDAV, "valid-scheduling-message"));
    };
    let (Some(rs), Some(re)) = (req.prop("DTSTART").and_then(|p| ical::parse_utc(&p.value)), req.prop("DTEND").and_then(|p| ical::parse_utc(&p.value))) else {
        return Ok(super::precondition(StatusCode::BAD_REQUEST, CALDAV, "valid-scheduling-message"));
    };
    if re <= rs || re - rs > chrono::Duration::days(370) {
        return Ok(super::precondition(StatusCode::BAD_REQUEST, CALDAV, "valid-scheduling-message"));
    }
    // The organizer is the person asking (RFC 6638 6.1.1: originator).
    let Some(organizer) = req.prop("ORGANIZER") else {
        return Ok(super::precondition(StatusCode::BAD_REQUEST, CALDAV, "organizer-allowed"));
    };
    let me = if ctx.principal.email.is_empty() { ctx.principal.username.clone() } else { ctx.principal.email.clone() };
    let own = address(organizer) == me.to_ascii_lowercase()
        || match ctx.principal.account_id {
            Some(id) => match ctx.state.db.get_account(id).await? {
                Some(a) => crate::submit::owns_address(&ctx.state, &a, &address(organizer)).await,
                None => false,
            },
            None => false,
        };
    if !own {
        return Ok(super::precondition(StatusCode::FORBIDDEN, CALDAV, "organizer-allowed"));
    }
    let attendees: Vec<String> = req.props_named("ATTENDEE").map(address).filter(|a| !a.is_empty()).take(100).collect();
    if attendees.is_empty() {
        return Ok(super::precondition(StatusCode::BAD_REQUEST, CALDAV, "recipient-specified"));
    }
    let lookups = ctx.state.settings().dav.free_busy_lookup;
    let mut w = Writer::new().prefix("D", DAV).prefix("C", CALDAV);
    w.open(CALDAV, "schedule-response");
    for a in &attendees {
        w.open(CALDAV, "response");
        w.open(CALDAV, "recipient");
        w.text_el(DAV, "href", &format!("mailto:{a}"));
        w.close(CALDAV, "recipient");
        let principal = match account_for(ctx, a).await? {
            Some(acc) if lookups || ctx.principal.account_id == Some(acc.id) => super::principal_for_account(&ctx.state, &acc).await?,
            // RFC 3744 / RFC 4791 6.1.1: someone who shared a calendar with this user.
            Some(acc) => match super::principal_for_account(&ctx.state, &acc).await? {
                Some(p) if super::share::may_query_free_busy(&ctx.state, ctx.principal.id, p.id).await => Some(p),
                _ => None,
            },
            _ => None,
        };
        match principal.filter(|p| p.active) {
            Some(p) => {
                let busy = busy_of(&ctx.state, &p, rs, re).await?;
                w.text_el(CALDAV, "request-status", "2.0;Success");
                let data = render(&reply(req, organizer, a, rs, re, &busy), out_type);
                // The form in the element, as calendar-data in REPORTs says it (RFC 4791 9.6).
                if out_type.starts_with("text/") {
                    w.open(CALDAV, "calendar-data");
                } else {
                    w.open_attrs(CALDAV, "calendar-data", &[("content-type", out_type), ("version", "2.0")]);
                }
                w.text(&data);
                w.close(CALDAV, "calendar-data");
            }
            None => w.text_el(CALDAV, "request-status", "3.7;Invalid calendar user"),
        }
        w.close(CALDAV, "response");
    }
    w.close(CALDAV, "schedule-response");
    Ok((StatusCode::OK, [(header::CONTENT_TYPE, "application/xml; charset=utf-8"), (header::VARY, "Accept")], w.finish()).into_response())
}

#[cfg(test)]
#[path = "schedule_tests.rs"]
mod schedule_tests;
