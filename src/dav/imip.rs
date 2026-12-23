//! Invitations that arrive by mail (iMIP, RFC 6047), put in the calendar
//! by Sieve's `processcalendar` (RFC 9671).
//!
//! Changing a calendar on a stranger's word is what calendar spam lives
//! off, so more is asked than of a mail to be read: it isn't junk, its
//! author is vouched for ([`Mail::author`]), and an event already there
//! changes only at its own organizer's hands (or, for a reply, the
//! attendee's own).
use super::itip::{self, address, events, mk, partstat_of, rid, set_param};
use super::*;
use crate::sieve::interp::ProcessCalendar;
use ical::Comp;

/// Calendar parts looked at.
const MAX_PARTS: usize = 8;

/// A delivered message, as far as this needs it.
pub struct Mail<'a> {
    pub raw: &'a [u8],
    /// The envelope recipient; empty when not known.
    pub rcpt: &'a str,
    pub junk: bool,
    /// The From address, where DMARC passed for it or its owner signed in
    /// to send this.
    pub author: Option<&'a str>,
}

/// The message's one From address.
pub fn author_of(raw: &[u8]) -> Option<String> {
    let root = crate::mime::parse(raw);
    let mut from = root.fields.iter().filter(|f| f.name.eq_ignore_ascii_case("from"));
    let (field, None) = (from.next()?, from.next()) else { return None };
    let mut list = crate::mime::email_addrs(Some(crate::mime::unfold(&raw[field.value_start..field.end])));
    (list.len() == 1).then(|| list.remove(0).email.to_ascii_lowercase())
}

/// What came of it, as RFC 9671 §4.7 and §4.8 name and explain it.
pub type Outcome = (&'static str, String);

fn nothing(why: &str) -> Result<Outcome> {
    Ok(("no_action", why.into()))
}

/// The calendar data in `raw`: one object, however often it's enclosed.
fn calendar_in(raw: &[u8]) -> std::result::Result<Option<Comp>, &'static str> {
    fn walk<'a>(p: &'a crate::mime::Part, out: &mut Vec<&'a crate::mime::Part>) {
        let kind = format!("{}/{}", p.ctype, p.csub).to_ascii_lowercase();
        if matches!(kind.as_str(), "text/calendar" | "application/ics") {
            out.push(p);
        }
        // Not those of a message enclosed in this one.
        for c in &p.children {
            walk(c, out);
        }
    }
    let root = crate::mime::parse(raw);
    let mut parts = vec![];
    walk(&root, &mut parts);
    let mut found: Option<Comp> = None;
    for p in parts.into_iter().take(MAX_PARTS) {
        let body = p.body_bytes(raw);
        let enc = p.header(raw, "content-transfer-encoding").map(|v| String::from_utf8_lossy(&v).trim().to_ascii_lowercase()).unwrap_or_default();
        let data = match enc.as_str() {
            "base64" => crate::mime::decode_base64(body),
            "quoted-printable" => crate::mime::decode_qp(body),
            _ => body.to_vec(),
        };
        let Ok(cal) = ical::parse(&String::from_utf8_lossy(&data)) else { return Err("the calendar data is malformed") };
        match &found {
            Some(f) if ical::serialize(f) != ical::serialize(&cal) => return Err("the calendar parts differ"),
            Some(_) => {}
            None => found = Some(cal),
        }
    }
    Ok(found)
}

/// SEQUENCE, then DTSTAMP: which of two versions is the later (RFC 5546
/// §2.1.5).
fn version(c: &Comp) -> (i64, i64) {
    let stamp = c.prop("DTSTAMP").and_then(|p| ical::parse_utc(&p.value)).map(|t| t.timestamp()).unwrap_or(0);
    (c.prop("SEQUENCE").and_then(|s| s.value.trim().parse().ok()).unwrap_or(0), stamp)
}

/// Runs `processcalendar` for `account`. `organizers`: whom it takes
/// calendar data from, where the script says.
pub async fn process(state: &State, account: i64, mail: &Mail<'_>, how: &ProcessCalendar, organizers: Option<&std::collections::HashSet<String>>) -> Result<Outcome> {
    let mut cal = match calendar_in(mail.raw) {
        Ok(Some(c)) => c,
        Ok(None) => return nothing("no calendar data"),
        Err(e) => return nothing(e),
    };
    if mail.junk {
        return nothing("the message is junk");
    }
    let Some(author) = mail.author else { return nothing("the sender isn't verified") };
    if !state.settings().dav.enabled {
        return nothing("calendars are off");
    }
    if crate::za::is_zero_access(state, account).await {
        return nothing("the calendars are zero-access");
    }
    let Some(acc) = state.db.get_account(account).await? else { return nothing("no such account") };
    let Some(me) = principal_for_account(state, &acc).await?.filter(|p| p.active) else { return nothing("no calendars") };
    ensure_homes(state, &me).await?;

    let uids: std::collections::BTreeSet<String> = events(&cal).map(|c| c.prop("UID").map(|u| u.value.trim().to_string()).unwrap_or_default()).collect();
    let uid = match uids.into_iter().collect::<Vec<_>>().as_slice() {
        [] => return nothing("no event or task"),
        [one] if !one.is_empty() => one.clone(),
        [_] => return Ok(("error", "missing unique identifier".into())),
        _ => return Ok(("error", "more than one event".into())),
    };
    let method = cal.prop("METHOD").map(|m| m.value.trim().to_ascii_uppercase()).unwrap_or_default();
    let organizer = itip::organizer_of(&cal).map(|o| address(&o.value));
    if events(&cal).any(|c| c.prop("ORGANIZER").map(|o| address(&o.value)) != organizer) {
        return Ok(("error", "the organizer differs between occurrences".into()));
    }
    if let Some(list) = organizers {
        if method.is_empty() || !organizer.as_ref().is_some_and(|o| list.contains(o)) {
            return nothing("the organizer isn't on the list");
        }
    }
    let mut own = itip::own_addresses(state, &me).await?;
    own.extend(how.addresses.iter().map(|a| address(a)));
    if !mail.rcpt.is_empty() {
        own.push(address(mail.rcpt));
    }
    // Its alarms are the sender's idea of when to be disturbed.
    for c in cal.comps.iter_mut() {
        c.comps.retain(|x| x.name != "VALARM");
    }

    let node = itip::find_event(state, me.id, &uid).await?;
    let old = match &node {
        Some(n) => Some(ical::parse(&store::read(state, n).await?).map_err(|e| anyhow::anyhow!("{e}"))?),
        None => None,
    };
    if method == "REPLY" {
        if !organizer.as_ref().is_some_and(|o| own.contains(o)) {
            return nothing("a reply to someone else");
        }
        let Some(old) = &old else { return nothing("a reply to an event that isn't here") };
        if !itip::organizer_of(old).is_some_and(|o| own.contains(&address(&o.value))) {
            return nothing("a reply to someone else's event");
        }
        // Each answers for themselves.
        let from_author = events(&cal).all(|c| {
            let mut who = c.props_named("ATTENDEE");
            matches!((who.next(), who.next()), (Some(a), None) if address(&a.value) == author)
        });
        if !from_author {
            return nothing("a reply for someone else");
        }
        itip::apply_reply(state, &me, &uid, &cal).await?;
        return Ok(("updated", String::new()));
    }
    let who = events(&cal).flat_map(|c| c.props_named("ATTENDEE")).map(|a| address(&a.value)).find(|a| own.contains(a));
    let invited = matches!(method.as_str(), "REQUEST" | "CANCEL") && organizer.is_some();
    if invited && who.is_none() {
        return nothing("not addressed to you");
    }
    if !invited {
        if !(method.is_empty() || method == "PUBLISH") {
            return nothing("a method that isn't processed");
        }
        if !how.allow_public {
            return nothing("not an invitation");
        }
    }
    let cancel = method == "CANCEL";
    match (node, old) {
        (Some(node), Some(old)) => {
            let its = itip::organizer_of(&old);
            let theirs = its.is_some_and(|o| Some(address(&o.value)) == organizer && (address(&o.value) == author || o.param("SENT-BY").is_some_and(|s| address(s) == author)));
            if !theirs {
                return nothing("not from the event's organizer");
            }
            let newer = events(&cal).all(|c| events(&old).find(|o| rid(o) == rid(c)).is_none_or(|o| version(c) > version(o)));
            if !newer {
                return nothing("nothing newer than what's there");
            }
            let whole = events(&cal).any(|c| rid(c).is_none());
            if cancel && whole && how.delete_cancelled {
                store::delete(state, &me, &node.path).await?;
                return Ok(("updated", String::new()));
            }
            let who = who.unwrap_or_default();
            // RFC 9671 §4: the recipient's answer isn't this action's to change.
            for c in cal.comps.iter_mut() {
                let before = events(&old).find(|o| rid(o) == rid(c)).or(events(&old).find(|o| rid(o).is_none()));
                let Some(before) = before else { continue };
                let answer = partstat_of(before, &who);
                for a in c.props.iter_mut().filter(|a| a.name == "ATTENDEE" && address(&a.value) == who) {
                    set_param(a, "PARTSTAT", &answer);
                }
            }
            itip::apply_to_attendee(state, &me, &who, &uid, &cal, cancel).await?;
            Ok(("updated", String::new()))
        }
        _ if cancel => nothing("cancels an event that isn't here"),
        _ if how.updates_only => nothing("only processing updates"),
        _ => {
            let into = match &how.calendar {
                Some(id) => {
                    let all = state.db.dav_children(me.id, "calendars").await?;
                    match all.into_iter().find(|c| c.is_calendar() && (format!("c{}", c.id) == *id || c.name() == id)) {
                        Some(c) => c,
                        None => return Ok(("error", "no such calendar".into())),
                    }
                }
                None => match itip::default_calendar(state, me.id).await? {
                    Some(c) => c,
                    None => return Ok(("error", "no calendar".into())),
                },
            };
            let mut new = Comp { name: "VCALENDAR".into(), props: vec![mk("VERSION", "2.0"), mk("PRODID", "-//Picacho Server//CalDAV//EN")], comps: cal.comps };
            for a in new.comps.iter_mut().flat_map(|c| c.props.iter_mut()).filter(|a| a.name == "ATTENDEE" && Some(address(&a.value)) == who) {
                set_param(a, "PARTSTAT", "NEEDS-ACTION");
            }
            let path = format!("{}/{}.ics", into.path, itip::safe_name(&uid));
            match store::put(state, &me, &path, ical::serialize(&new).as_bytes()).await? {
                Ok(_) => Ok(("added", String::new())),
                Err(e) => Ok(("error", e)),
            }
        }
    }
}
