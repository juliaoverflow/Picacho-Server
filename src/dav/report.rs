//! REPORT: calendar-query, calendar-multiget, free-busy-query (RFC 4791),
//! addressbook-query, addressbook-multiget (RFC 6352), sync-collection
//! (RFC 6578), expand-property and the principal search reports (RFC 3744).
use super::props::{multistatus, response, Res, Want};
use super::*;
use crate::xml::Element;
use std::collections::HashMap;

pub async fn report(ctx: &Ctx, t: &Target, h: &HeaderMap, body: &[u8]) -> Result<Response> {
    let doc = match crate::xml::parse(body) {
        Ok(d) => d,
        Err(_) => return Ok(empty(StatusCode::BAD_REQUEST)),
    };
    // Most clients omit Depth on query reports and expect the members.
    let depth = header_str(h, "depth").unwrap_or("1").trim().to_ascii_lowercase();
    if let Some(r) = check_data_types(&doc) {
        return Ok(r);
    }
    match (doc.ns.as_str(), doc.name.as_str()) {
        (CALDAV, "calendar-query") => query(ctx, t, &doc, &depth, true).await,
        (CARDDAV, "addressbook-query") => query(ctx, t, &doc, &depth, false).await,
        (CALDAV, "calendar-multiget") | (CARDDAV, "addressbook-multiget") => multiget(ctx, &doc).await,
        (CALDAV, "free-busy-query") => free_busy(ctx, t, &doc).await,
        (DAV, "sync-collection") => sync(ctx, t, &doc).await,
        (DAV, "expand-property") => expand_property(ctx, t, &doc).await,
        (DAV, "principal-property-search") => principal_search(ctx, &doc, true).await,
        (DAV, "principal-search-property-set") => Ok(search_property_set()),
        (DAV, "principal-match") => principal_search(ctx, &doc, false).await,
        (DAV, "acl-principal-prop-set") => super::share::acl_principal_prop_set(ctx, t, &doc).await,
        _ => Ok(precondition(StatusCode::FORBIDDEN, DAV, "supported-report")),
    }
}

fn want_of(doc: &Element) -> Want {
    if doc.child(DAV, "allprop").is_some() {
        return Want::All(vec![]);
    }
    if doc.child(DAV, "propname").is_some() {
        return Want::Names;
    }
    match doc.child(DAV, "prop") {
        Some(p) => Want::Props(p.elements().cloned().collect()),
        None => Want::All(vec![]),
    }
}

/// Resources a query runs over: the target resource itself (Depth 0 on a
/// resource) or the members of the target collection.
async fn members(ctx: &Ctx, t: &Target, depth: &str) -> Result<Option<(Node, Vec<Node>)>> {
    let Target::Node(_, path) = t else { return Ok(None) };
    let Some(n) = super::directory::lookup(ctx, path).await? else { return Ok(None) };
    if !n.collection {
        return Ok(Some((n.clone(), vec![n])));
    }
    let kids = if depth == "0" {
        vec![]
    } else if super::directory::is_virtual(&n) {
        super::directory::book(ctx).await?.map(|b| b.1).unwrap_or_default()
    } else if n.is_home() {
        // A query on a home covers the objects in all its collections (a
        // sharee's, those shared with them).
        let shared = if ctx.me.is_some() { Some(super::share::visible_in_home(&ctx.state, ctx.principal.id, ctx.me().id, n.section()).await) } else { None };
        let mut v = vec![];
        for c in ctx.state.db.dav_children(ctx.principal.id, &n.path).await?.into_iter().filter(|c| c.collection && shared.as_ref().is_none_or(|s| s.contains(&c.id))) {
            v.extend(ctx.state.db.dav_children(ctx.principal.id, &c.path).await?.into_iter().filter(|x| !x.collection));
        }
        if n.kind == "addressbook-home" {
            v.extend(super::directory::book(ctx).await?.map(|b| b.1).unwrap_or_default());
        }
        v
    } else {
        ctx.state.db.dav_children(ctx.principal.id, &n.path).await?.into_iter().filter(|c| !c.collection).collect()
    };
    Ok(Some((n, kids)))
}

/// Parse a calendar object, applying the collection's time zone to floating times.
/// `zones`: those of the collections met so far.
async fn load_object(ctx: &Ctx, n: &Node, query_tz: Option<&str>, zones: &mut HashMap<String, Option<String>>) -> Option<ical::Comp> {
    let data = read_blob(&ctx.state, n).await.ok()?;
    let mut obj = ical::parse(&String::from_utf8_lossy(&data)).ok()?;
    if obj.name == "VCALENDAR" {
        let tz = match query_tz {
            Some(t) => Some(t.to_string()),
            None => {
                if !zones.contains_key(&n.parent) {
                    let zone = match ctx.state.db.dav_node(ctx.principal.id, &n.parent).await.ok().flatten() {
                        Some(c) => super::personal::shown(ctx, &c).await.prop_str("timezone").and_then(|t| ical::floating_zone_of(&t)),
                        None => None,
                    };
                    zones.insert(n.parent.clone(), zone);
                }
                zones.get(&n.parent).cloned().flatten()
            }
        };
        if let Some(tz) = tz {
            ical::apply_floating(&mut obj, &tz);
        }
    }
    Some(obj)
}

fn valid_filter(f: &Element) -> bool {
    fn walk(e: &Element) -> bool {
        for c in e.elements() {
            if c.name == "time-range" && !ical::valid_time_range(c) {
                return false;
            }
            if c.name == "text-match" {
                if let Some(col) = c.attr("collation") {
                    if !matches!(col, "i;ascii-casemap" | "i;octet" | "i;unicode-casemap") {
                        return false;
                    }
                }
            }
            if !walk(c) {
                return false;
            }
        }
        true
    }
    walk(f)
}

async fn query(ctx: &Ctx, t: &Target, doc: &Element, depth: &str, calendar: bool) -> Result<Response> {
    let ns = if calendar { CALDAV } else { CARDDAV };
    let Some((coll, items)) = members(ctx, t, depth).await? else { return Ok(empty(StatusCode::NOT_FOUND)) };
    // The scheduling inbox holds calendar objects too (RFC 6638 2.2).
    let home_ok = coll.kind == if calendar { "calendar-home" } else { "addressbook-home" } || (calendar && coll.kind == "schedule-inbox");
    if coll.collection && !home_ok && ((calendar && !coll.is_calendar()) || (!calendar && !coll.is_addressbook())) {
        return Ok(precondition(StatusCode::FORBIDDEN, DAV, "supported-report"));
    }
    let filter = doc.child(ns, "filter");
    if calendar && filter.is_none() {
        return Ok(precondition(StatusCode::FORBIDDEN, CALDAV, "valid-filter"));
    }
    if let Some(f) = filter {
        if !valid_filter(f) || (calendar && !ical::valid_calendar_filter(f)) {
            return Ok(precondition(StatusCode::FORBIDDEN, ns, if calendar { "valid-filter" } else { "supported-filter" }));
        }
    }
    if let Some(tz) = doc.child(CALDAV, "timezone") {
        let ok = ical::parse(&tz.text()).is_ok_and(|c| c.name == "VCALENDAR" && c.comps.len() == 1 && c.comps[0].name == "VTIMEZONE");
        if !ok {
            return Ok(precondition(StatusCode::FORBIDDEN, CALDAV, "valid-calendar-data"));
        }
    }
    let limit: Option<usize> = doc.child(CARDDAV, "limit").and_then(|l| l.child(CARDDAV, "nresults")).and_then(|n| n.text().trim().parse().ok());
    let mut want = want_of(doc);
    let mut w = multistatus();
    let mut count = 0;
    let mut truncated = false;
    let query_tz = doc.child(CALDAV, "timezone").and_then(|t| ical::floating_zone_of(&t.text()));
    // Expansion reads floating times as the filter does (RFC 4791 7.3): the
    // zone goes along with the calendar-data asked for.
    if let (Want::Props(asked), Some(tz)) = (&mut want, &query_tz) {
        for e in asked.iter_mut().filter(|e| e.is(CALDAV, "calendar-data") && e.child(CALDAV, "expand").is_some()) {
            e.children.retain(|c| !matches!(c, crate::xml::Node::Element(x) if x.is(CALDAV, "timezone")));
            e.children.push(crate::xml::Node::Element(Element { ns: CALDAV.into(), name: "timezone".into(), attrs: vec![], children: vec![crate::xml::Node::Text(tz.clone())] }));
        }
    }
    let mut zones = HashMap::new();
    for n in items {
        let Some(obj) = load_object(ctx, &n, query_tz.as_deref(), &mut zones).await else { continue };
        let ok = match filter {
            None => true,
            Some(f) if calendar => ical::calendar_filter(f, &obj),
            Some(f) => ical::card_filter(f, &obj),
        };
        if !ok {
            continue;
        }
        if limit.is_some_and(|l| count >= l) {
            truncated = true;
            break;
        }
        count += 1;
        response(ctx, &Res::Node(n), &want, &mut w).await;
    }
    if truncated {
        w.open(DAV, "response");
        w.text_el(DAV, "href", &href_node(&ctx.principal.username, &coll.path, true));
        w.text_el(DAV, "status", &status_line(StatusCode::INSUFFICIENT_STORAGE));
        w.open(DAV, "error");
        w.empty(DAV, "number-of-matches-within-limits");
        w.close(DAV, "error");
        w.close(DAV, "response");
    }
    w.close(DAV, "multistatus");
    Ok(xml_response(StatusCode::MULTI_STATUS, w.finish()))
}

async fn multiget(ctx: &Ctx, doc: &Element) -> Result<Response> {
    let want = want_of(doc);
    let mut w = multistatus();
    // Build the directory book once, not per href.
    let mut book: Option<Option<Vec<Node>>> = None;
    for href in doc.children_named(DAV, "href") {
        let h = href.text();
        let found = match target(h.trim()) {
            Some(Target::Node(u, p)) if u == ctx.principal.username && super::directory::is_dir_path(&p) => {
                if book.is_none() {
                    book = Some(super::directory::book(ctx).await?.map(|b| b.1));
                }
                match book.as_ref().and_then(|b| b.as_ref()) {
                    Some(cards) => cards.iter().find(|c| c.path == p).cloned(),
                    None => ctx.state.db.dav_node(ctx.principal.id, &p).await?,
                }
            }
            Some(Target::Node(u, p)) if u == ctx.principal.username => ctx.state.db.dav_node(ctx.principal.id, &p).await?,
            _ => None,
        };
        // A sharee names anything of the owner's here: only what's shared
        // with them is there (RFC 3744 3.1).
        let found = match (found, &ctx.me) {
            (Some(n), Some(me)) if super::share::access(&ctx.state, &ctx.principal, me, &n.path).await? < Some(super::share::Access::Read) => None,
            (f, _) => f,
        };
        match found {
            Some(n) if !n.collection => response(ctx, &Res::Node(n), &want, &mut w).await,
            _ => {
                w.open(DAV, "response");
                w.text_el(DAV, "href", h.trim());
                w.text_el(DAV, "status", &status_line(StatusCode::NOT_FOUND));
                w.close(DAV, "response");
            }
        }
    }
    w.close(DAV, "multistatus");
    Ok(xml_response(StatusCode::MULTI_STATUS, w.finish()))
}

/// The zone floating times in calendar `c` are read in: that of the
/// `calendar-timezone` the sign-in is shown (RFC 4791 7.10).
async fn zone_shown(ctx: &Ctx, c: &Node) -> Option<String> {
    super::schedule::zone_of(&super::personal::shown(ctx, c).await)
}

/// Collected busy periods merged once this many have piled up.
const MERGE_EVERY: usize = 4096;

/// Busy periods in [rs, re) of one stored calendar object, floating times
/// read in its calendar's zone (RFC 4791 7.3); with `attending`, only the
/// events those addresses attend (JMAP `includeInAvailability`). Its
/// VAVAILABILITYs go to `avail`, to be combined with the others (RFC 7953
/// 5, 7.2.3).
fn object_busy(
    data: &[u8],
    tz: Option<&str>,
    attending: Option<&[String]>,
    rs: crate::time::Utc,
    re: crate::time::Utc,
    avail: &mut Vec<ical::Comp>,
) -> Vec<(crate::time::Utc, crate::time::Utc, String)> {
    let Ok(mut obj) = ical::parse(&String::from_utf8_lossy(data)) else { return vec![] };
    if obj.name != "VCALENDAR" {
        return vec![];
    }
    if let Some(tz) = tz {
        ical::apply_floating(&mut obj, tz);
    }
    ical::collect_availabilities(&obj, rs, re, avail);
    if let Some(a) = attending {
        ical::keep_attending(&mut obj, a);
    }
    ical::busy(&obj, rs, re)
}

/// free-busy-query (RFC 4791 7.10) on a calendar, a calendar home or one
/// calendar object. On a calendar or home, availability (RFC 7953: the
/// VAVAILABILITYs in the calendars read and the owner's
/// `calendar-availability`) makes time outside it busy, as the scheduling
/// outbox answers; one object counts its own VAVAILABILITYs; a home leaves out transparent calendars
/// (RFC 6638 9.1) and the scheduling inbox and outbox.
async fn free_busy(ctx: &Ctx, t: &Target, doc: &Element) -> Result<Response> {
    let Some(tr) = doc.child(CALDAV, "time-range").filter(|t| ical::valid_time_range(t)) else {
        return Ok(empty(StatusCode::BAD_REQUEST));
    };
    let rs = tr.attr("start").and_then(ical::parse_utc).unwrap_or(crate::time::Utc::MIN);
    let re = tr.attr("end").and_then(ical::parse_utc).unwrap_or(crate::time::Utc::MAX);
    let Target::Node(_, path) = t else { return Ok(empty(StatusCode::NOT_FOUND)) };
    let Some(n) = super::directory::lookup(ctx, path).await? else { return Ok(empty(StatusCode::NOT_FOUND)) };
    let db = &ctx.state.db;
    if !n.collection {
        // One calendar object: its own busy time, in its calendar's zone.
        let tz = match db.dav_node(ctx.principal.id, &n.parent).await? {
            Some(c) => zone_shown(ctx, &c).await,
            None => None,
        };
        let mut avail = vec![];
        let mut periods = match read_blob(&ctx.state, &n).await {
            Ok(data) => object_busy(&data, tz.as_deref(), None, rs, re, &mut avail),
            Err(_) => vec![],
        };
        // Its own availability, if it is one (RFC 7953 7.2.3).
        let refs: Vec<&ical::Comp> = avail.iter().collect();
        periods.extend(ical::availability_busy_of(&refs, rs, re));
        return Ok(free_busy_response(rs, re, ical::merge_busy(periods)));
    }
    // The calendars to read, each with the zone its floating times are in.
    let home = n.kind == "calendar-home";
    let calendars: Vec<(Node, Option<String>)> = if n.is_calendar() {
        let tz = zone_shown(ctx, &n).await;
        vec![(n, tz)]
    } else if n.kind == "calendar-home" {
        // A sharee sees only the calendars shared with them.
        let shared = if ctx.me.is_some() { Some(super::share::visible_in_home(&ctx.state, ctx.principal.id, ctx.me().id, n.section()).await) } else { None };
        let mut v = vec![];
        for c in db.dav_children(ctx.principal.id, &n.path).await?.into_iter().filter(|c| c.collection && c.is_calendar() && !super::schedule::is_transparent(c) && shared.as_ref().is_none_or(|s| s.contains(&c.id))) {
            let tz = zone_shown(ctx, &c).await;
            v.push((c, tz));
        }
        v
    } else {
        return Ok(empty(StatusCode::FORBIDDEN));
    };
    let mut periods = vec![];
    let mut avail = vec![];
    let mut merge_at = MERGE_EVERY;
    let mut addrs = None;
    for (cal, tz) in &calendars {
        // Like transparency, "attending" applies where the home is asked.
        let attending = if home { super::schedule::attending_addrs(&ctx.state, &ctx.principal, cal, &mut addrs).await? } else { None };
        for item in db.dav_children(ctx.principal.id, &cal.path).await?.into_iter().filter(|x| !x.collection) {
            let Ok(data) = read_blob(&ctx.state, &item).await else { continue };
            periods.extend(object_busy(&data, tz.as_deref(), attending, rs, re, &mut avail));
            // Keep memory bounded on big calendars: merge as we go (and
            // less often when what's left doesn't merge, to stay linear).
            if periods.len() >= merge_at {
                periods = ical::merge_busy(periods);
                merge_at = MERGE_EVERY.max(periods.len() * 2);
            }
        }
    }
    // The calendars' VAVAILABILITYs and the inbox's, combined (RFC 7953 5).
    periods.extend(super::schedule::availability_busy(&ctx.state, ctx.principal.id, rs, re, avail).await?);
    Ok(free_busy_response(rs, re, ical::merge_busy(periods)))
}

/// The VFREEBUSY answer to a free-busy-query.
fn free_busy_response(rs: crate::time::Utc, re: crate::time::Utc, periods: Vec<(crate::time::Utc, crate::time::Utc, String)>) -> Response {
    let mut fb = ical::Comp { name: "VFREEBUSY".into(), ..Default::default() };
    fb.props.push(ical::Prop { name: "DTSTAMP".into(), params: vec![], value: ical::fmt_utc(crate::time::Utc::now()) });
    fb.props.push(ical::Prop { name: "DTSTART".into(), params: vec![], value: ical::fmt_utc(rs) });
    fb.props.push(ical::Prop { name: "DTEND".into(), params: vec![], value: ical::fmt_utc(re) });
    for (a, b, kind) in periods {
        let params = if kind == "BUSY" { vec![] } else { vec![("FBTYPE".to_string(), kind)] };
        fb.props.push(ical::Prop { name: "FREEBUSY".into(), params, value: format!("{}/{}", ical::fmt_utc(a), ical::fmt_utc(b)) });
    }
    let cal = ical::Comp {
        name: "VCALENDAR".into(),
        props: vec![ical::Prop { name: "VERSION".into(), params: vec![], value: "2.0".into() }, ical::Prop { name: "PRODID".into(), params: vec![], value: "-//Picacho Server//DAV//EN".into() }],
        comps: vec![fb],
    };
    ([(header::CONTENT_TYPE, "text/calendar; charset=utf-8")], ical::serialize(&cal)).into_response()
}

fn token_number(tok: &str, coll: i64) -> Option<i64> {
    let rest = tok.trim().strip_prefix("http://picacho.mail/ns/sync/")?;
    let (c, n) = rest.split_once('-')?;
    if c.parse::<i64>().ok()? != coll {
        return None;
    }
    n.parse().ok()
}

async fn sync(ctx: &Ctx, t: &Target, doc: &Element) -> Result<Response> {
    let Target::Node(user, path) = t else { return Ok(precondition(StatusCode::FORBIDDEN, DAV, "supported-report")) };
    if super::directory::is_dir_path(path) && super::directory::active(ctx).await? {
        if path != super::directory::PATH {
            return Ok(precondition(StatusCode::FORBIDDEN, DAV, "supported-report"));
        }
        return super::directory::sync(ctx, doc, &want_of(doc)).await;
    }
    let Some(coll) = ctx.state.db.dav_node(ctx.principal.id, path).await? else { return Ok(empty(StatusCode::NOT_FOUND)) };
    if !coll.collection {
        return Ok(precondition(StatusCode::FORBIDDEN, DAV, "supported-report"));
    }
    let level = doc.child(DAV, "sync-level").map(|l| l.text().trim().to_string()).unwrap_or_else(|| "1".into());
    if level != "1" {
        return Ok(precondition(StatusCode::FORBIDDEN, DAV, "supported-report"));
    }
    let tok = doc.child(DAV, "sync-token").map(|t| t.text()).unwrap_or_default();
    let since = if tok.trim().is_empty() {
        None
    } else {
        match token_number(&tok, coll.id) {
            Some(n) => Some(n),
            None => return Ok(precondition(StatusCode::FORBIDDEN, DAV, "valid-sync-token")),
        }
    };
    let current = ctx.state.db.dav_sync_token(coll.id).await?;
    if since.is_some_and(|s| s > current) {
        return Ok(precondition(StatusCode::FORBIDDEN, DAV, "valid-sync-token"));
    }
    let want = want_of(doc);
    let limit: Option<usize> = doc.child(DAV, "limit").and_then(|l| l.child(DAV, "nresults")).and_then(|n| n.text().trim().parse().ok());
    let mut w = multistatus();
    let mut n = 0usize;
    match since {
        None => {
            for c in ctx.state.db.dav_children(ctx.principal.id, &coll.path).await? {
                if limit.is_some_and(|l| n >= l) {
                    break;
                }
                n += 1;
                response(ctx, &Res::Node(c), &want, &mut w).await;
            }
        }
        Some(s) => {
            for (name, deleted) in ctx.state.db.dav_changes_since(coll.id, s).await? {
                if name.is_empty() {
                    continue; // property change on the collection itself
                }
                let child_path = format!("{}/{name}", coll.path);
                let node = if deleted { None } else { ctx.state.db.dav_node(ctx.principal.id, &child_path).await? };
                if limit.is_some_and(|l| n >= l) {
                    break;
                }
                n += 1;
                match node {
                    Some(c) => response(ctx, &Res::Node(c), &want, &mut w).await,
                    None => {
                        w.open(DAV, "response");
                        w.text_el(DAV, "href", &href_node(user, &child_path, false));
                        w.text_el(DAV, "status", &status_line(StatusCode::NOT_FOUND));
                        w.close(DAV, "response");
                    }
                }
            }
        }
    }
    w.text_el(DAV, "sync-token", &format!("http://picacho.mail/ns/sync/{}-{current}", coll.id));
    w.close(DAV, "multistatus");
    Ok(xml_response(StatusCode::MULTI_STATUS, w.finish()))
}

async fn expand_property(ctx: &Ctx, t: &Target, doc: &Element) -> Result<Response> {
    let Some(res) = props::resolve(ctx, t).await? else { return Ok(empty(StatusCode::NOT_FOUND)) };
    let wanted: Vec<Element> = doc
        .children_named(DAV, "property")
        .map(|p| Element { ns: p.attr("namespace").unwrap_or(DAV).to_string(), name: p.attr("name").unwrap_or("").to_string(), ..Default::default() })
        .collect();
    let mut w = multistatus();
    response(ctx, &res, &Want::Props(wanted), &mut w).await;
    w.close(DAV, "multistatus");
    Ok(xml_response(StatusCode::MULTI_STATUS, w.finish()))
}

async fn principal_search(ctx: &Ctx, doc: &Element, directory: bool) -> Result<Response> {
    let me = ctx.me().clone();
    let me_id = me.id;
    let needles: Vec<String> = doc.children_named(DAV, "property-search").map(|s| s.child(DAV, "match").map(|m| m.text().to_lowercase()).unwrap_or_default()).collect();
    let hay = format!("{} {} {}", me.username, me.display_name, me.email).to_lowercase();
    let hit = needles.is_empty() || needles.iter().any(|n| hay.contains(n.trim_start_matches("mailto:")));
    let mut w = multistatus();
    let want = want_of(doc);
    if hit {
        response(ctx, &Res::Principal(me), &want, &mut w).await;
    }
    // People the contact directory lets this user see (not for principal-match,
    // which is about the current user).
    if directory {
        let mut shown: Vec<i64> = vec![me_id];
        for p in super::directory::search(ctx, &needles).await? {
            shown.push(p.id);
            response(ctx, &Res::Principal(p), &want, &mut w).await;
        }
        // With lookups between people on, anyone here can be found (to
        // share with, or to invite); also those already sharing.
        // Where the contact directory is on, its rules decide who's visible.
        let directory_on = ctx.state.settings().directory.enabled;
        let all_visible = ctx.state.settings().dav.free_busy_lookup && !directory_on;
        let wanted = |p: &Principal| {
            let hay = format!("{} {} {}", p.username, p.display_name, p.email).to_lowercase();
            !needles.iter().all(|n| n.trim().is_empty()) && needles.iter().any(|n| !n.trim().is_empty() && hay.contains(n.trim().trim_start_matches("mailto:")))
        };
        let mut n = 0;
        for p in ctx.state.db.dav_principals().await? {
            if n >= 50 || shown.contains(&p.id) || !p.active || !wanted(&p) {
                continue;
            }
            let related = if directory_on { super::share::shares_with(&ctx.state, ctx.me(), &p).await } else { super::share::may_see(&ctx.state, ctx.me(), &p).await };
            if all_visible || related {
                shown.push(p.id);
                n += 1;
                response(ctx, &Res::Principal(p), &want, &mut w).await;
            }
        }
        for g in super::file_groups::listed(&ctx.state).into_iter().filter(|_| ctx.shares_files) {
            let hay = g.name.to_lowercase();
            if needles.iter().any(|n| !n.trim().is_empty() && hay.contains(n.trim())) {
                response(ctx, &Res::Group(g), &want, &mut w).await;
            }
        }
    }
    w.close(DAV, "multistatus");
    Ok(xml_response(StatusCode::MULTI_STATUS, w.finish()))
}

fn search_property_set() -> Response {
    let mut w = crate::xml::Writer::new().prefix("D", DAV).prefix("C", CALDAV).prefix("CS", CS);
    w.open(DAV, "principal-search-property-set");
    for (ns, n, d) in [(DAV, "displayname", "Display name"), (CALDAV, "calendar-user-address-set", "Calendar address"), (CS, "email-address-set", "Email address")] {
        w.open(DAV, "principal-search-property");
        w.open(DAV, "prop");
        w.empty(ns, n);
        w.close(DAV, "prop");
        w.text_el(DAV, "description", d);
        w.close(DAV, "principal-search-property");
    }
    w.close(DAV, "principal-search-property-set");
    xml_response(StatusCode::OK, w.finish())
}

/// calendar-data / address-data must ask for a type we produce.
fn check_data_types(doc: &Element) -> Option<Response> {
    let prop = doc.child(DAV, "prop")?;
    if let Some(cd) = prop.child(CALDAV, "calendar-data") {
        let ct = cd.attr("content-type").unwrap_or("text/calendar");
        let v = cd.attr("version").unwrap_or("2.0");
        if !matches!(ct, "text/calendar" | jcal::CAL_JSON | jcal::CAL_XML) || v != "2.0" {
            return Some(precondition(StatusCode::FORBIDDEN, CALDAV, "supported-calendar-data"));
        }
    }
    if let Some(ad) = prop.child(CARDDAV, "address-data") {
        let ct = ad.attr("content-type").unwrap_or("text/vcard");
        let v = ad.attr("version").unwrap_or(if ct == "text/vcard" { "3.0" } else { "4.0" });
        let ok = (ct == "text/vcard" && (v == "3.0" || v == "4.0")) || (matches!(ct, jcal::CARD_JSON | jcal::CARD_XML) && v == "4.0");
        if !ok {
            return Some(precondition(StatusCode::FORBIDDEN, CARDDAV, "supported-address-data"));
        }
    }
    None
}

#[cfg(test)]
#[path = "report_tests.rs"]
mod report_tests;
