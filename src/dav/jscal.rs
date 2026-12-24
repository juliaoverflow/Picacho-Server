//! iCalendar <-> JSCalendar (RFC 8984) and vCard <-> JSContact (RFC 9553),
//! for JMAP for Calendars and Contacts over the same resources CalDAV and
//! CardDAV serve.
//!
//! Converted both ways: title, description (and STYLED-DESCRIPTION as
//! descriptionContentType), start/duration/time zone, all-day, status,
//! sequence, free/busy, priority, keywords (CATEGORIES), categories
//! (CONCEPT), relatedTo, links (ATTACH, IMAGE, LINK, URL), locations
//! (LOCATION, GEO, VLOCATION), virtualLocations (CONFERENCE), recurrence
//! rules (with RSCALE/SKIP; a task's also as the singular `recurrenceRule`
//! of draft-ietf-jmap-tasks), EXRULE as `excludedRecurrenceRules`,
//! exclusions, added occurrences (an RDATE is an empty override, its PERIOD
//! the override's `duration`) and changed ones (override
//! PatchObjects, JSON Pointer keys included, anchored at DTSTART or a
//! start-less task's DUE), participants and alerts (with RFC 9074
//! ACKNOWLEDGED as `acknowledged`, keyed by VALARM UID, RFC 9074 4); a
//! rewritten occurrence keeps its own properties JSON doesn't describe,
//! and unused VTIMEZONEs are dropped; a task's start and due each map to
//! DTSTART and DUE, and null removes them; for cards, name, emails, phones, structured
//! addresses (RFC 9554 components, LABEL, CC, GEO, TZ), organization, note,
//! birth and death dates and places, speakToAs (GRAMGENDER, PRONOUNS),
//! onlineServices (SOCIALPROFILE, IMPP), preferredLanguages (LANG), links
//! (URL, CONTACT-URI), created, photo and group members. Pronunciations
//! (RFC 9554 PHONETIC and SCRIPT lines, paired by ALTID; in vCard 3.0,
//! X-PHONETIC-N and X-PHONETIC-ADR with X-PHONETIC, X-SCRIPT and X-ALTID,
//! and Apple's X-PHONETIC-FIRST-NAME/-MIDDLE-NAME/-LAST-NAME) are names'
//! and addresses' phonetic components with phoneticSystem and
//! phoneticScript (RFC 9555), never values of their own; an organization's
//! (ORG;PHONETIC, Apple's X-PHONETIC-ORG) are the vendor properties
//! `pinal.tech:phonetic`, `pinal.tech:phoneticSystem` and
//! `pinal.tech:phoneticScript`. Titles (TITLE, ROLE; one in the
//! organization's group has its `organizationId`) and nicknames (NICKNAME)
//! are mapped too. Other languages' versions of the name, titles,
//! addresses, organization, note and nicknames (LANGUAGE-tagged lines
//! sharing the main line's ALTID) are `localizations`, patches by field. A
//! vCard group (`item1.EMAIL`) is read as its property, and Apple's
//! X-ABLabel in it as the entry's `label`. The order of a name's and an
//! address's components, and what goes between them, is JSCOMPS
//! (src/dav/jscal/comps.rs), and what vCard 3.0 has no fields for is in
//! lines beside them (src/dav/jscal/parts.rs). A full name derived from the name (FN;DERIVED=TRUE)
//! is left out of JSContact and derived again, marked so, when a change
//! leaves `full` out; other derived lines carry `vCardParams` `derived`.
//! A JMAP change updates the stored iCalendar/vCard property
//! by property, so what JSCalendar/JSContact doesn't describe is kept.
use super::ical::{self, Comp, Prop, When};
use super::recurrence::{self, Frame, Place};
use crate::time::{days, parse_rfc3339, Utc};
use jiff::civil::DateTime;
use jiff::SignedDuration;
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};

mod card_fields;
mod comps;
mod parts;
pub mod occurrences;
use comps::{field_lists, Of, Order};
use parts::Parts;
use card_fields::{entry_ids, Places, Unsaid, Was};

fn p(name: &str, value: impl Into<String>) -> Prop {
    Prop { name: name.into(), params: vec![], value: value.into() }
}

fn unescape(v: &str) -> String {
    let mut out = String::with_capacity(v.len());
    let mut it = v.chars();
    while let Some(c) = it.next() {
        if c == '\\' {
            match it.next() {
                Some('n' | 'N') => out.push('\n'),
                Some(x) => out.push(x),
                None => {}
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// A TEXT value (RFC 6350 3.4). A lone CR, which some readers take for a
/// line break, is dropped, so JSON text can't start a line of its own.
fn escape(v: &str) -> String {
    v.replace('\\', "\\\\").replace(';', "\\;").replace(',', "\\,").replace("\r\n", "\\n").replace('\n', "\\n").replace('\r', "")
}

// ------------------------------------------------------------------ time

/// A JSCalendar LocalDateTime for an iCalendar date/time, its zone, and
/// whether it is a date.
fn local_of(w: When) -> (String, Option<String>, bool) {
    match w {
        When::Date(d) => (format!("{}T00:00:00", d.strftime("%Y-%m-%d")), None, true),
        When::Utc(t) => (t.strftime("%Y-%m-%dT%H:%M:%S").to_string(), Some("Etc/UTC".into()), false),
        When::Local(n, Some(tz)) => (n.strftime("%Y-%m-%dT%H:%M:%S").to_string(), Some(tz.name().to_string()), false),
        When::Local(n, None) => (n.strftime("%Y-%m-%dT%H:%M:%S").to_string(), None, false),
        // Rules no IANA zone has: the same instant in the zone that names
        // them (JSCalendar clients read IANA names), so it stays exact.
        When::Custom(n, z) => (z.zone().local(z.to_utc(n)).strftime("%Y-%m-%dT%H:%M:%S").to_string(), Some(z.zone().name().to_string()), false),
    }
}

pub fn duration_text(secs: i64) -> String {
    let neg = secs < 0;
    let secs = secs.abs();
    let (d, r) = (secs / 86_400, secs % 86_400);
    let mut out = String::from(if neg { "-P" } else { "P" });
    if d > 0 {
        out.push_str(&format!("{d}D"));
    }
    if r > 0 || d == 0 {
        out.push('T');
        let (h, m, s) = (r / 3600, r % 3600 / 60, r % 60);
        if h > 0 {
            out.push_str(&format!("{h}H"));
        }
        if m > 0 {
            out.push_str(&format!("{m}M"));
        }
        if s > 0 || (h == 0 && m == 0) {
            out.push_str(&format!("{s}S"));
        }
    }
    out
}

/// A JSCalendar LocalDateTime.
fn parse_local(s: &str) -> Option<DateTime> {
    DateTime::strptime("%Y-%m-%dT%H:%M:%S", s).ok()
}

/// An iCalendar date-time property for a JSCalendar LocalDateTime in `zone`.
fn when_prop(name: &str, local: &str, zone: Option<&str>, all_day: bool) -> Option<Prop> {
    let n = parse_local(local)?;
    if all_day {
        return Some(Prop { name: name.into(), params: vec![("VALUE".into(), "DATE".into())], value: n.strftime("%Y%m%d").to_string() });
    }
    Some(match zone {
        Some("Etc/UTC" | "UTC") => p(name, format!("{}Z", n.strftime("%Y%m%dT%H%M%S"))),
        Some(z) => Prop { name: name.into(), params: vec![("TZID".into(), z.into())], value: n.strftime("%Y%m%dT%H%M%S").to_string() },
        None => p(name, n.strftime("%Y%m%dT%H%M%S").to_string()),
    })
}

/// The TZID to write for a JSCalendar `timeZone` on `c`: the one `c`
/// already uses when it reads as that zone (a Windows name, or a
/// VTIMEZONE of its own the zone only names), so an edit that leaves the
/// zone alone keeps it; else the zone's name.
fn written_zone(c: &Comp, zone: Option<&str>) -> Option<String> {
    let z = zone?;
    let current = c.prop("DTSTART").or_else(|| c.prop("DUE")).and_then(|p| p.param("TZID"));
    if let Some(t) = current {
        if super::tzrules::context_zone(t).or_else(|| ical::zone(t)).is_some_and(|tz| tz.name() == z) {
            return Some(t.to_string());
        }
    }
    Some(z.to_string())
}

/// A LocalDateTime `local` in the zone JSCalendar named `tzid` by, as the
/// local time to write with `tzid`: the same, unless `tzid` is read by a
/// VTIMEZONE no zone matches (see `local_of`), when it's the same instant
/// in those rules.
fn written_local(local: &str, tzid: Option<&str>) -> String {
    let Some(super::tzrules::ContextZone::Rules(z)) = tzid.and_then(super::tzrules::context_resolve) else { return local.to_string() };
    let Some(n) = parse_local(local) else { return local.to_string() };
    z.local_of(z.zone().utc(n)).strftime("%Y-%m-%dT%H:%M:%S").to_string()
}

/// A LocalDateTime in `zone` as UTC.
pub fn to_utc(local: &str, zone: Option<&str>) -> Option<Utc> {
    let n = parse_local(local)?;
    Some(zone.and_then(ical::zone).map_or_else(|| n.into(), |tz| tz.utc(n)))
}

/// A RECURRENCE-ID/EXDATE value as a recurrenceOverrides key, in the
/// series' zone.
fn override_key(w: When, zone: Option<&str>) -> String {
    match (w, zone.and_then(ical::zone)) {
        (When::Date(d), _) => format!("{}T00:00:00", d.strftime("%Y-%m-%d")),
        (When::Local(n, None), None) => n.strftime("%Y-%m-%dT%H:%M:%S").to_string(),
        (w, Some(tz)) => tz.local(w.utc()).strftime("%Y-%m-%dT%H:%M:%S").to_string(),
        (w, None) => w.utc().strftime("%Y-%m-%dT%H:%M:%S").to_string(),
    }
}

// ------------------------------------------------------------------ recurrence

const DAYS: [&str; 7] = ["mo", "tu", "we", "th", "fr", "sa", "su"];
const NUMERIC: [(&str, &str); 7] = [
    ("byMonthDay", "BYMONTHDAY"),
    ("byYearDay", "BYYEARDAY"),
    ("byWeekNo", "BYWEEKNO"),
    ("byHour", "BYHOUR"),
    ("byMinute", "BYMINUTE"),
    ("bySecond", "BYSECOND"),
    ("bySetPosition", "BYSETPOS"),
];

fn rule_of(rrule: &str, zone: Option<&str>) -> Option<Value> {
    let mut r = Map::new();
    r.insert("@type".into(), json!("RecurrenceRule"));
    for part in rrule.split(';') {
        let (k, v) = part.split_once('=')?;
        let k = k.to_ascii_uppercase();
        match k.as_str() {
            "FREQ" => {
                r.insert("frequency".into(), json!(v.to_ascii_lowercase()));
            }
            "INTERVAL" => {
                r.insert("interval".into(), json!(v.parse::<u64>().ok()?));
            }
            "COUNT" => {
                r.insert("count".into(), json!(v.parse::<u64>().ok()?));
            }
            "UNTIL" => {
                let w = ical::parse_when(v, None)?;
                let local = match (w, zone.and_then(ical::zone)) {
                    (When::Utc(t), Some(tz)) => tz.local(t).strftime("%Y-%m-%dT%H:%M:%S").to_string(),
                    // The whole of that day, as it's expanded.
                    (When::Date(d), _) => format!("{}T23:59:59", d.strftime("%Y-%m-%d")),
                    _ => local_of(w).0,
                };
                r.insert("until".into(), json!(local));
            }
            "WKST" => {
                r.insert("firstDayOfWeek".into(), json!(v.to_ascii_lowercase()));
            }
            // RFC 7529 / RFC 8984 4.3.3: the calendar system and leap-day handling.
            "RSCALE" => {
                r.insert("rscale".into(), json!(v.to_ascii_lowercase()));
            }
            "SKIP" => {
                r.insert("skip".into(), json!(v.to_ascii_lowercase()));
            }
            "BYDAY" => {
                let days: Vec<Value> = v
                    .split(',')
                    .filter_map(|d| {
                        let d = Some(d.trim()).filter(|d| d.is_ascii())?;
                        let (n, day) = d.split_at(d.len().checked_sub(2)?);
                        let day = day.to_ascii_lowercase();
                        if !DAYS.contains(&day.as_str()) {
                            return None;
                        }
                        let mut o = json!({"@type": "NDay", "day": day});
                        if let Ok(n) = n.parse::<i64>() {
                            o["nthOfPeriod"] = json!(n);
                        }
                        Some(o)
                    })
                    .collect();
                r.insert("byDay".into(), Value::Array(days));
            }
            "BYMONTH" => {
                r.insert("byMonth".into(), json!(v.split(',').collect::<Vec<_>>()));
            }
            other => {
                if let Some((key, _)) = NUMERIC.iter().find(|(_, n)| *n == other) {
                    let n: Vec<i64> = v.split(',').filter_map(|x| x.parse().ok()).collect();
                    r.insert((*key).into(), json!(n));
                }
            }
        }
    }
    r.contains_key("frequency").then_some(Value::Object(r))
}

fn rrule_of(rule: &Value, zone: Option<&str>) -> Option<String> {
    let mut parts = vec![];
    // RFC 7529 4: SKIP only with an RSCALE; "omit" and "gregorian" are the
    // defaults (RFC 8984 4.3.3).
    let skip = rule["skip"].as_str().filter(|s| matches!(*s, "backward" | "forward"));
    let rscale = rule["rscale"].as_str().or(skip.and(Some("gregorian"))).filter(|r| (skip.is_some() || !r.eq_ignore_ascii_case("gregorian")) && valid_token(r));
    if let Some(r) = rscale {
        parts.push(format!("RSCALE={}", r.to_ascii_uppercase()));
    }
    parts.push(format!("FREQ={}", rule["frequency"].as_str().filter(|f| valid_token(f))?.to_ascii_uppercase()));
    if let Some(sk) = skip.filter(|_| rscale.is_some()) {
        parts.push(format!("SKIP={}", sk.to_ascii_uppercase()));
    }
    if let Some(n) = rule["interval"].as_u64().filter(|n| *n > 1) {
        parts.push(format!("INTERVAL={n}"));
    }
    if let Some(n) = rule["count"].as_u64() {
        parts.push(format!("COUNT={n}"));
    }
    if let Some(u) = rule["until"].as_str() {
        parts.push(format!("UNTIL={}", ical::fmt_utc(to_utc(u, zone)?)));
    }
    if let Some(d) = rule["firstDayOfWeek"].as_str().filter(|d| DAYS.contains(d)) {
        parts.push(format!("WKST={}", d.to_ascii_uppercase()));
    }
    if let Some(days) = rule["byDay"].as_array() {
        let list: Vec<String> = days
            .iter()
            .filter_map(|d| {
                let day = d["day"].as_str()?.to_ascii_uppercase();
                Some(match d["nthOfPeriod"].as_i64() {
                    Some(n) => format!("{n}{day}"),
                    None => day,
                })
            })
            .collect();
        if !list.is_empty() {
            parts.push(format!("BYDAY={}", list.join(",")));
        }
    }
    if let Some(m) = rule["byMonth"].as_array() {
        // Strings, as "5L" is a leap month (RFC 7529 4.2).
        let list: Vec<String> = m.iter().filter_map(|x| x.as_str().filter(|v| valid_token(v)).map(String::from).or_else(|| x.as_i64().map(|n| n.to_string()))).collect();
        if !list.is_empty() {
            parts.push(format!("BYMONTH={}", list.join(",")));
        }
    }
    for (key, name) in NUMERIC {
        if let Some(a) = rule[key].as_array() {
            let list: Vec<String> = a.iter().filter_map(|x| x.as_i64().map(|n| n.to_string())).collect();
            if !list.is_empty() {
                parts.push(format!("{name}={}", list.join(",")));
            }
        }
    }
    Some(parts.join(";"))
}

/// The rules to write for `new` (as `rrule_of` makes them): a stored one
/// that says the same is kept as it's written.
fn kept_rules(c: &Comp, name: &str, new: Vec<String>, zone: Option<&str>) -> Vec<String> {
    let mut old: Vec<(String, &str)> = c.props_named(name).filter_map(|r| Some((rrule_of(&rule_of(&r.value, zone)?, zone)?, r.value.as_str()))).collect();
    new.into_iter()
        .map(|r| match old.iter().position(|(o, _)| *o == r) {
            Some(i) => old.swap_remove(i).1.to_string(),
            None => r,
        })
        .collect()
}

/// The EXRULEs that leave times out: one that can't be used isn't shown.
fn used_exrules(c: &Comp) -> Vec<&Prop> {
    let Some(start) = recurrence::start_of(c) else { return vec![] };
    c.props_named("EXRULE").take(recurrence::MAX_RULES).filter(|r| recurrence::usable(&r.value, start)).collect()
}

/// `excludedRecurrenceRules` (RFC 8984 4.3.4) onto a component.
fn apply_excluded_rules(c: &mut Comp, v: &Value) -> Result<(), String> {
    let zone = recurrence::start_of(c).and_then(|w| local_of(w).1);
    let new = match v {
        Value::Null => vec![],
        Value::Array(a) => a.iter().map(|r| rrule_of(r, zone.as_deref()).ok_or("Invalid excluded recurrence rule")).collect::<Result<Vec<_>, _>>()?,
        _ => return Err("excludedRecurrenceRules must be a list".into()),
    };
    if new.len() > recurrence::MAX_RULES {
        return Err(format!("At most {} excluded recurrence rules", recurrence::MAX_RULES));
    }
    let new = kept_rules(c, "EXRULE", new, zone.as_deref());
    if let Some(start) = recurrence::start_of(c) {
        // One stored that never could be used is let be.
        if new.iter().any(|r| !recurrence::usable(r, start) && !c.props_named("EXRULE").any(|x| x.value == *r)) {
            return Err("Invalid excluded recurrence rule".into());
        }
    }
    let shown: Vec<Prop> = used_exrules(c).into_iter().cloned().collect();
    c.props.retain(|x| !shown.contains(x));
    c.props.extend(new.into_iter().map(|r| p("EXRULE", r)));
    Ok(())
}

/// A bare iCalendar token (rule values): letters, digits and '-'.
fn valid_token(v: &str) -> bool {
    !v.is_empty() && v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// A property or parameter value from JSON: no line breaks.
fn clean(v: &str) -> Option<String> {
    let v = v.trim();
    (!v.is_empty() && !v.contains(['\r', '\n'])).then(|| v.to_string())
}

/// The values of a list property (CATEGORIES, LOCATION-TYPE), split at
/// unescaped commas.
fn list_values(v: &str) -> Vec<String> {
    let mut out = vec![];
    let mut cur = String::new();
    let mut esc = false;
    for c in v.chars() {
        if esc {
            cur.push('\\');
            cur.push(c);
            esc = false;
        } else if c == '\\' {
            esc = true;
        } else if c == ',' {
            out.push(unescape(&cur).trim().to_string());
            cur.clear();
        } else {
            cur.push(c);
        }
    }
    out.push(unescape(&cur).trim().to_string());
    out.retain(|x| !x.is_empty());
    out
}

/// The keys of a JSON `{key: true}` set.
fn true_keys(v: &Value) -> Vec<String> {
    v.as_object().into_iter().flatten().filter(|(_, on)| on.as_bool() == Some(true)).map(|(k, _)| k.clone()).collect()
}

/// iCalendar GEO (`lat;lon`) as a geo: URI, and back.
fn geo_uri(v: &str) -> Option<String> {
    let (lat, lon) = v.split_once(';')?;
    let (lat, lon) = (lat.trim().parse::<f64>().ok()?, lon.trim().parse::<f64>().ok()?);
    Some(format!("geo:{lat},{lon}"))
}
fn geo_value(uri: &str) -> Option<String> {
    let rest = uri.trim().strip_prefix("geo:")?;
    let coords = rest.split(';').next()?;
    let mut it = coords.split(',');
    let (lat, lon) = (it.next()?.trim().parse::<f64>().ok()?, it.next()?.trim().parse::<f64>().ok()?);
    Some(format!("{lat};{lon}"))
}

/// HTML as plain text, for the DESCRIPTION beside a STYLED-DESCRIPTION.
fn html_text(h: &str) -> String {
    let t = h.replace("<br>", "\n").replace("<br/>", "\n").replace("<br />", "\n").replace("</p>", "\n");
    let t = crate::filter::bayes::strip_html(&t);
    let t = t.replace("&nbsp;", " ").replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&#39;", "'").replace("&amp;", "&");
    t.lines().map(|l| l.split_whitespace().collect::<Vec<_>>().join(" ")).collect::<Vec<_>>().join("\n").trim().to_string()
}

/// A JSCalendar Link for an ATTACH, IMAGE, LINK (RFC 9253) or URL.
fn link_of(pr: &Prop) -> Option<Value> {
    if pr.param("ENCODING").is_some() || pr.param("VALUE").is_some_and(|v| v.eq_ignore_ascii_case("BINARY")) {
        return None;
    }
    let href = pr.value.trim();
    if href.is_empty() {
        return None;
    }
    let mut l = json!({"@type": "Link", "href": href});
    match pr.name.to_ascii_uppercase().as_str() {
        "ATTACH" => l["rel"] = json!("enclosure"),
        "IMAGE" => {
            l["rel"] = json!("icon");
            if let Some(d) = pr.param("DISPLAY") {
                l["display"] = json!(d.to_ascii_lowercase());
            }
        }
        "URL" => l["rel"] = json!("describedby"),
        _ => {
            if let Some(r) = pr.param("LINKREL") {
                l["rel"] = json!(r.to_ascii_lowercase());
            }
        }
    }
    if let Some(t) = pr.param("FMTTYPE") {
        l["contentType"] = json!(t);
    }
    if let Some(n) = pr.param("SIZE").and_then(|n| n.parse::<u64>().ok()) {
        l["size"] = json!(n);
    }
    if let Some(t) = pr.param("FILENAME").or(pr.param("LABEL")) {
        l["title"] = json!(t);
    }
    Some(l)
}

const FEATURES: [&str; 7] = ["audio", "chat", "feed", "moderator", "phone", "screen", "video"];

// ------------------------------------------------------------------ events

fn mailto(v: &str) -> String {
    let v = v.trim();
    v.strip_prefix("mailto:").or_else(|| v.strip_prefix("MAILTO:")).unwrap_or(v).to_string()
}

fn partstat(json: &str) -> &'static str {
    match json {
        "accepted" => "ACCEPTED",
        "declined" => "DECLINED",
        "tentative" => "TENTATIVE",
        "delegated" => "DELEGATED",
        _ => "NEEDS-ACTION",
    }
}

fn alert_of(a: &Comp) -> Option<Value> {
    let t = a.prop("TRIGGER")?;
    let action = a.prop("ACTION").map(|x| x.value.to_ascii_lowercase()).unwrap_or_else(|| "display".into());
    let trigger = if t.param("VALUE").is_some_and(|v| v.eq_ignore_ascii_case("DATE-TIME")) {
        json!({"@type": "AbsoluteTrigger", "when": ical::parse_utc(&t.value)?.strftime("%Y-%m-%dT%H:%M:%SZ").to_string()})
    } else {
        let neg = t.value.starts_with('-');
        let d = ical::parse_duration(t.value.trim_start_matches(['-', '+']))?.as_secs();
        let mut o = json!({"@type": "OffsetTrigger", "offset": duration_text(if neg { -d } else { d })});
        if t.param("RELATED").is_some_and(|r| r.eq_ignore_ascii_case("END")) {
            o["relativeTo"] = json!("end");
        }
        o
    };
    let mut out = json!({"@type": "Alert", "trigger": trigger, "action": if action == "email" { "email" } else { "display" }});
    // RFC 9074 6 / RFC 8984 4.5.2: when it was last dismissed.
    if let Some(ack) = a.prop("ACKNOWLEDGED").and_then(|x| ical::parse_utc(&x.value)) {
        out["acknowledged"] = json!(ack.strftime("%Y-%m-%dT%H:%M:%SZ").to_string());
    }
    Some(out)
}

/// A VALARM for a JSCalendar Alert: `prev`, the VALARM the alert was read
/// from, keeps what JSON doesn't describe (DESCRIPTION, UID, ATTENDEE, …).
fn alarm_of(a: &Value, prev: Option<&Comp>) -> Option<Comp> {
    let t = &a["trigger"];
    let trigger = match t["@type"].as_str().unwrap_or("OffsetTrigger") {
        "AbsoluteTrigger" => {
            let w = parse_rfc3339(t["when"].as_str()?)?;
            Prop { name: "TRIGGER".into(), params: vec![("VALUE".into(), "DATE-TIME".into())], value: ical::fmt_utc(w) }
        }
        _ => {
            let off = t["offset"].as_str()?;
            ical::parse_duration(off.trim_start_matches(['-', '+']))?;
            let mut pr = p("TRIGGER", off);
            if t["relativeTo"].as_str() == Some("end") {
                pr.params.push(("RELATED".into(), "END".into()));
            }
            pr
        }
    };
    let action = if a["action"].as_str() == Some("email") { "EMAIL" } else { "DISPLAY" };
    let acknowledged = match &a["acknowledged"] {
        Value::Null => None,
        v => Some(p("ACKNOWLEDGED", ical::fmt_utc(parse_rfc3339(v.as_str()?)?))),
    };
    let mut c = prev.cloned().unwrap_or_else(|| Comp { name: "VALARM".into(), props: vec![], comps: vec![] });
    set_prop(&mut c, "ACTION", Some(p("ACTION", action)));
    set_prop(&mut c, "TRIGGER", Some(trigger));
    set_prop(&mut c, "ACKNOWLEDGED", acknowledged);
    if c.prop("DESCRIPTION").is_none() {
        c.props.push(p("DESCRIPTION", "Reminder"));
    }
    Some(c)
}

/// A component's own VALARMs (not its calendar's defaults) by alert id:
/// the VALARM's UID (RFC 9074 4) where that is a JMAP Id not taken yet,
/// else `a1`, `a2`, … by position. Writing finds the VALARM an alert was
/// read from by the same ids, so an alert keeps what its VALARM had
/// besides even when others before it are added or removed.
fn alarm_keys(c: &Comp) -> Vec<(String, &Comp)> {
    let mut out: Vec<(String, &Comp)> = vec![];
    for (i, a) in c.sub("VALARM").filter(|x| !is_default_alarm(x) && alert_of(x).is_some()).enumerate() {
        let taken = |id: &str, out: &[(String, &Comp)]| out.iter().any(|(k, _)| k == id);
        let id = match a.prop("UID").map(|u| u.value.trim().to_string()).filter(|id| is_jmap_id(id) && !taken(id, &out)) {
            Some(id) => id,
            None => (i + 1..).map(|n| format!("a{n}")).find(|id| !taken(id, &out)).unwrap_or_default(),
        };
        out.push((id, a));
    }
    out
}

/// The most default alerts a calendar keeps per kind (with or without a time).
pub const MAX_DEFAULT_ALERTS: usize = 32;

/// The longest text they're kept as; what's longer isn't read back.
const MAX_DEFAULT_ALARMS_TEXT: usize = 64 * 1024;

/// The VALARM property that keeps a default alert's JMAP id.
const ALERT_ID: &str = "X-JMAP-ID";

/// Whether `s` is a JMAP Id (RFC 8620 1.2).
fn is_jmap_id(s: &str) -> bool {
    (1..=255).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// JMAP default alerts (`defaultAlertsWithTime`/`defaultAlertsWithoutTime`,
/// an Id[Alert] map) as the text of a CalDAV default alarm property
/// (draft-daboo-valarm-extensions 9: VALARM components one after another).
/// Each VALARM keeps its alert's id in X-JMAP-ID so the map reads back the
/// same; an empty map is the empty text (no alarms).
pub fn default_alarms_text(alerts: &Map<String, Value>) -> Result<String, String> {
    if alerts.len() > MAX_DEFAULT_ALERTS {
        return Err(format!("At most {MAX_DEFAULT_ALERTS} default alerts"));
    }
    let mut out = String::new();
    for (id, a) in alerts {
        if !is_jmap_id(id) {
            return Err(format!("Invalid alert id {:?}", id.chars().take(40).collect::<String>()));
        }
        if !a.is_object() || a.get("@type").is_some_and(|t| t != "Alert") {
            return Err(format!("Alert {id} isn't an Alert"));
        }
        let mut c = alarm_of(a, None).ok_or_else(|| format!("Invalid alert {id}"))?;
        c.props.push(p(ALERT_ID, id));
        out.push_str(&ical::serialize(&c));
    }
    if out.len() > MAX_DEFAULT_ALARMS_TEXT {
        return Err("The default alerts are too long".into());
    }
    Ok(out)
}

/// The JMAP default alerts of a CalDAV default alarm property's text, or
/// None when it isn't VALARMs. Alerts keep the id they were written with
/// (X-JMAP-ID) and are otherwise `a1`, `a2`, … in order.
pub fn default_alerts_of(text: &str) -> Option<Map<String, Value>> {
    if text.trim().is_empty() {
        return Some(Map::new());
    }
    if text.len() > MAX_DEFAULT_ALARMS_TEXT {
        return None;
    }
    let wrap = ical::parse(&format!("BEGIN:X-ALARMS\r\n{}\r\nEND:X-ALARMS\r\n", text.trim())).ok()?;
    if wrap.name != "X-ALARMS" || !wrap.props.is_empty() || wrap.comps.is_empty() || wrap.comps.len() > MAX_DEFAULT_ALERTS || wrap.comps.iter().any(|c| c.name != "VALARM") {
        return None;
    }
    let mut out = Map::new();
    for (i, c) in wrap.comps.iter().enumerate() {
        let alert = alert_of(c)?;
        let id = match c.prop(ALERT_ID).map(|x| x.value.clone()).filter(|id| is_jmap_id(id) && !out.contains_key(id)) {
            Some(id) => id,
            None => (i + 1..).map(|n| format!("a{n}")).find(|id| !out.contains_key(id))?,
        };
        out.insert(id, alert);
    }
    Some(out)
}

/// JMAP `useDefaultAlerts: true` on a VEVENT/VTODO.
pub const USE_DEFAULT_ALERTS: &str = "X-JMAP-USEDEFAULTALERTS";

/// The mark on a VALARM that is one of its calendar's default alarms, put
/// there for `useDefaultAlerts`: not one of the event's own alerts.
const DEFAULT_ALARM: &str = "X-JMAP-DEFAULT-ALARM";

fn is_default_alarm(c: &Comp) -> bool {
    c.name == "VALARM" && c.prop(DEFAULT_ALARM).is_some()
}

fn uses_default_alerts(c: &Comp) -> bool {
    c.prop(USE_DEFAULT_ALERTS).is_some_and(|x| x.value.trim().eq_ignore_ascii_case("TRUE"))
}

/// The VALARMs of a default alarm property's text, marked as defaults.
fn default_valarms(text: &str) -> Vec<Comp> {
    if text.trim().is_empty() || text.len() > MAX_DEFAULT_ALARMS_TEXT || default_alerts_of(text).is_none() {
        return vec![];
    }
    let Ok(wrap) = ical::parse(&format!("BEGIN:X-ALARMS\r\n{}\r\nEND:X-ALARMS\r\n", text.trim())) else { return vec![] };
    wrap.comps
        .into_iter()
        .map(|mut c| {
            c.props.retain(|x| !x.name.eq_ignore_ascii_case(ALERT_ID) && !x.name.eq_ignore_ascii_case(DEFAULT_ALARM));
            if c.prop("DESCRIPTION").is_none() {
                c.props.push(p("DESCRIPTION", "Reminder"));
            }
            c.props.push(p(DEFAULT_ALARM, "TRUE"));
            c
        })
        .collect()
}

/// JMAP `useDefaultAlerts` (JMAP Calendars, JMAP Tasks): the events and
/// tasks in `cal` (masters and overrides) that use their calendar's
/// default alerts get exactly `coll`'s default alarms, VEVENT or VTODO,
/// with or without a time of day as they start (a task with neither start
/// nor due has nothing for alarms to be relative to, so none); the others
/// lose any default alarms they had. CalDAV clients so see the alarms that
/// apply. Returns whether anything changed.
pub fn apply_default_alarms(cal: &mut Comp, coll: &crate::dav::Node) -> bool {
    let mut changed = false;
    for c in cal.comps.iter_mut().filter(|c| c.name == "VEVENT" || c.name == "VTODO") {
        let before = c.comps.clone();
        c.comps.retain(|x| !is_default_alarm(x));
        if uses_default_alerts(c) {
            // The event's own alerts are ignored while it uses the defaults.
            c.comps.retain(|x| x.name != "VALARM");
            let anchor = if c.name == "VTODO" { c.prop("DTSTART").or(c.prop("DUE")) } else { c.prop("DTSTART") };
            if let Some(w) = anchor.and_then(ical::prop_when) {
                let key = match (c.name.as_str(), w.is_date()) {
                    ("VEVENT", false) => "alarm_vevent_datetime",
                    ("VEVENT", true) => "alarm_vevent_date",
                    (_, false) => "alarm_vtodo_datetime",
                    (_, true) => "alarm_vtodo_date",
                };
                if let Some(text) = crate::dav::default_alarm_text(coll, key) {
                    c.comps.extend(default_valarms(&text));
                }
            }
        }
        changed |= c.comps != before;
    }
    changed
}

/// The JSCalendar properties of one VEVENT/VTODO (overrides aside).
fn event_props(c: &Comp) -> Map<String, Value> {
    let mut o = Map::new();
    o.insert("@type".into(), json!(if c.name == "VTODO" { "Task" } else { "Event" }));
    if let Some(u) = c.prop("UID") {
        o.insert("uid".into(), json!(u.value));
    }
    o.insert("title".into(), json!(c.prop("SUMMARY").map(|x| unescape(&x.value)).unwrap_or_default()));
    o.insert("description".into(), json!(c.prop("DESCRIPTION").map(|x| unescape(&x.value)).unwrap_or_default()));
    if c.name == "VTODO" {
        // A task has a start (DTSTART) and a due time (DUE, or DTSTART plus
        // DURATION), each optional; the zone is the first one's.
        let start = c.prop("DTSTART").and_then(ical::prop_when);
        let due = c.prop("DUE").and_then(ical::prop_when).or_else(|| when_plus(start?, ical::parse_duration(&c.prop("DURATION")?.value)?));
        if let Some(anchor) = start.or(due) {
            let (_, zone, all_day) = local_of(anchor);
            if let Some(s) = start {
                o.insert("start".into(), json!(local_of(s).0));
            }
            if let Some(d) = due {
                o.insert("due".into(), json!(override_key(d, zone.as_deref())));
            }
            o.insert("timeZone".into(), zone.map(Value::from).unwrap_or(Value::Null));
            o.insert("showWithoutTime".into(), json!(all_day));
        }
    } else if let Some(s) = c.prop("DTSTART").and_then(ical::prop_when) {
        let (local, zone, all_day) = local_of(s);
        o.insert("start".into(), json!(local));
        o.insert("timeZone".into(), zone.map(Value::from).unwrap_or(Value::Null));
        o.insert("showWithoutTime".into(), json!(all_day));
        if c.name == "VEVENT" {
            let (a, b) = ical::span(c, s);
            o.insert("duration".into(), json!(duration_text((b - a).as_secs())));
        }
    }
    if let Some(s) = c.prop("STATUS") {
        o.insert("status".into(), json!(s.value.to_ascii_lowercase()));
    }
    if let Some(s) = c.prop("SEQUENCE").and_then(|x| x.value.parse::<u64>().ok()) {
        o.insert("sequence".into(), json!(s));
    }
    if let Some(t) = c.prop("TRANSP") {
        o.insert("freeBusyStatus".into(), json!(if t.value.eq_ignore_ascii_case("TRANSPARENT") { "free" } else { "busy" }));
    }
    if let Some(pc) = c.prop("PERCENT-COMPLETE").and_then(|x| x.value.parse::<u64>().ok()) {
        o.insert("percentComplete".into(), json!(pc));
    }
    if let Some(n) = c.prop("PRIORITY").and_then(|x| x.value.trim().parse::<u8>().ok()).filter(|n| *n > 0) {
        o.insert("priority".into(), json!(n.min(9)));
    }
    // RFC 8984 4.2.9 / 4.2.10: CATEGORIES as keywords; RFC 9253 CONCEPT
    // (URIs) as categories.
    let kw: Map<String, Value> = c.props_named("CATEGORIES").flat_map(|x| list_values(&x.value)).map(|k| (k, json!(true))).collect();
    if !kw.is_empty() {
        o.insert("keywords".into(), Value::Object(kw));
    }
    let cats: Map<String, Value> = c.props_named("CONCEPT").filter_map(|x| clean(&x.value)).map(|k| (k, json!(true))).collect();
    if !cats.is_empty() {
        o.insert("categories".into(), Value::Object(cats));
    }
    let mut rel = Map::new();
    for r in c.props_named("RELATED-TO") {
        let kind = r.param("RELTYPE").unwrap_or("PARENT").to_ascii_lowercase();
        let e = rel.entry(r.value.trim().to_string()).or_insert_with(|| json!({"@type": "Relation", "relation": {}}));
        e["relation"][kind] = json!(true);
    }
    if !rel.is_empty() {
        o.insert("relatedTo".into(), Value::Object(rel));
    }
    let mut links = Map::new();
    for (prefix, name) in [("k", "ATTACH"), ("i", "IMAGE"), ("l", "LINK"), ("u", "URL")] {
        for (i, l) in c.props_named(name).filter_map(link_of).enumerate() {
            links.insert(format!("{prefix}{}", i + 1), l);
        }
    }
    if !links.is_empty() {
        o.insert("links".into(), Value::Object(links));
    }
    // Locations: LOCATION and GEO, and RFC 9073 VLOCATIONs.
    let mut locs = Map::new();
    let geo = c.prop("GEO").and_then(|g| geo_uri(&g.value));
    if c.prop("LOCATION").is_some_and(|l| !l.value.is_empty()) || geo.is_some() {
        let mut x = json!({"@type": "Location"});
        if let Some(l) = c.prop("LOCATION").filter(|l| !l.value.is_empty()) {
            x["name"] = json!(unescape(&l.value));
        }
        if let Some(g) = geo {
            x["coordinates"] = json!(g);
        }
        locs.insert("l1".into(), x);
    }
    for (i, v) in c.sub("VLOCATION").enumerate() {
        let key = v.prop("UID").map(|u| u.value.trim().to_string()).filter(|u| !u.is_empty() && u != "l1").unwrap_or_else(|| format!("v{}", i + 1));
        let mut x = json!({"@type": "Location"});
        if let Some(n) = v.prop("NAME") {
            x["name"] = json!(unescape(&n.value));
        }
        if let Some(d) = v.prop("DESCRIPTION") {
            x["description"] = json!(unescape(&d.value));
        }
        let types: Map<String, Value> = v.props_named("LOCATION-TYPE").flat_map(|t| list_values(&t.value)).map(|t| (t.to_ascii_lowercase(), json!(true))).collect();
        if !types.is_empty() {
            x["locationTypes"] = Value::Object(types);
        }
        if let Some(g) = v.prop("GEO").and_then(|g| geo_uri(&g.value)) {
            x["coordinates"] = json!(g);
        }
        if let Some(u) = v.prop("URL") {
            x["links"] = json!({"u1": {"@type": "Link", "href": u.value.trim()}});
        }
        locs.insert(key, x);
    }
    if !locs.is_empty() {
        o.insert("locations".into(), Value::Object(locs));
    }
    // RFC 7986 CONFERENCE as virtual locations.
    let virt: Map<String, Value> = c
        .props_named("CONFERENCE")
        .filter(|cf| !cf.value.trim().is_empty())
        .enumerate()
        .map(|(i, cf)| {
            let mut x = json!({"@type": "VirtualLocation", "uri": cf.value.trim()});
            if let Some(l) = cf.param("LABEL") {
                x["name"] = json!(l);
            }
            let f: Map<String, Value> = cf.param("FEATURE").unwrap_or("").split(',').map(|f| f.trim().to_ascii_lowercase()).filter(|f| !f.is_empty()).map(|f| (f, json!(true))).collect();
            if !f.is_empty() {
                x["features"] = Value::Object(f);
            }
            (format!("c{}", i + 1), x)
        })
        .collect();
    if !virt.is_empty() {
        o.insert("virtualLocations".into(), Value::Object(virt));
    }
    // RFC 9073 STYLED-DESCRIPTION (or Outlook's X-ALT-DESC): the richer text.
    let styled = c
        .props
        .iter()
        .find(|x| x.name.eq_ignore_ascii_case("STYLED-DESCRIPTION") && !x.param("VALUE").is_some_and(|v| v.eq_ignore_ascii_case("URI")))
        .or_else(|| c.props.iter().find(|x| x.name.eq_ignore_ascii_case("X-ALT-DESC") && x.param("FMTTYPE").is_some()));
    if let Some(sd) = styled {
        o.insert("description".into(), json!(unescape(&sd.value)));
        o.insert("descriptionContentType".into(), json!(sd.param("FMTTYPE").unwrap_or("text/html")));
    }
    let zone = o.get("timeZone").and_then(|z| z.as_str()).map(String::from);
    let rules: Vec<Value> = c.props_named("RRULE").filter_map(|r| rule_of(&r.value, zone.as_deref())).collect();
    if !rules.is_empty() {
        // draft-ietf-jmap-tasks: a task has one rule (`recurrenceRule`);
        // RFC 8984's list is there too for clients that read that.
        if c.name == "VTODO" {
            o.insert("recurrenceRule".into(), rules[0].clone());
        }
        o.insert("recurrenceRules".into(), Value::Array(rules));
    }
    let excluded: Vec<Value> = used_exrules(c).into_iter().filter_map(|r| rule_of(&r.value, zone.as_deref())).collect();
    if !excluded.is_empty() {
        o.insert("excludedRecurrenceRules".into(), Value::Array(excluded));
    }
    let mut people = Map::new();
    let org = c.prop("ORGANIZER").map(|x| mailto(&x.value).to_ascii_lowercase());
    if let Some(op) = c.prop("ORGANIZER") {
        let mut x = json!({"@type": "Participant", "sendTo": {"imip": format!("mailto:{}", mailto(&op.value))}, "roles": {"owner": true}});
        if let Some(n) = op.param("CN") {
            x["name"] = json!(n);
        }
        if let Some(a) = op.param("SCHEDULE-AGENT") {
            x["scheduleAgent"] = json!(a.to_ascii_lowercase());
        }
        people.insert("organizer".into(), x);
    }
    for (i, a) in c.props_named("ATTENDEE").enumerate() {
        let email = mailto(&a.value);
        let mut x = json!({"@type": "Participant", "sendTo": {"imip": format!("mailto:{email}")}, "roles": {"attendee": true},
            "participationStatus": a.param("PARTSTAT").unwrap_or("NEEDS-ACTION").to_ascii_lowercase()});
        if let Some(n) = a.param("CN") {
            x["name"] = json!(n);
        }
        if let Some(s) = a.param("SCHEDULE-AGENT") {
            x["scheduleAgent"] = json!(s.to_ascii_lowercase());
        }
        if a.param("RSVP").is_some_and(|r| r.eq_ignore_ascii_case("TRUE")) {
            x["expectReply"] = json!(true);
        }
        if org.as_deref() == Some(email.to_ascii_lowercase().as_str()) {
            if let Some(o) = people.get_mut("organizer") {
                o["roles"]["attendee"] = json!(true);
                o["participationStatus"] = x["participationStatus"].clone();
                continue;
            }
        }
        people.insert(format!("p{}", i + 1), x);
    }
    if !people.is_empty() {
        o.insert("participants".into(), Value::Object(people));
    }
    // The calendar's default alarms put there for useDefaultAlerts aren't
    // the event's own alerts.
    let alerts: Map<String, Value> = alarm_keys(c).into_iter().filter_map(|(k, a)| Some((k, alert_of(a)?))).collect();
    if !alerts.is_empty() {
        o.insert("alerts".into(), Value::Object(alerts));
    }
    if uses_default_alerts(c) {
        o.insert("useDefaultAlerts".into(), json!(true));
    }
    if c.name == "VTODO" {
        crate::jmap::tasks::task_fields(c, &mut o);
    }
    o
}

/// A date or date-time moved by `d` (a VTODO's DTSTART plus DURATION).
fn when_plus(w: When, d: SignedDuration) -> Option<When> {
    Some(match w {
        When::Date(x) => When::Date(x.checked_add(days(d.as_secs() / 86_400)).ok()?),
        When::Utc(t) => When::Utc(t + d),
        When::Local(n, tz) => When::Local(n.checked_add(d).ok()?, tz),
        When::Custom(n, z) => When::Custom(n.checked_add(d).ok()?, z),
    })
}

/// Keys a recurrence override must not patch (RFC 8984 4.3.5), and those
/// JMAP keeps outside the object.
const NOT_IN_OVERRIDES: [&str; 21] = [
    "@type", "uid", "id", "excluded", "method", "prodId", "privacy", "replyTo", "sentBy", "timeZones", "relatedTo",
    "recurrenceId", "recurrenceIdTimeZone", "recurrenceRule", "recurrenceRules", "excludedRecurrenceRules", "recurrenceOverrides",
    "calendarIds", "taskListIds", "created", "updated",
];

/// A time of the series as a recurrenceOverrides key.
fn frame_key(frame: Frame, w: When, zone: Option<&str>) -> String {
    override_key(frame.when(frame.at(w)), zone)
}

/// An RDATE value as a recurrence override (RFC 8984 4.3.5: one the rules
/// don't give is an added occurrence).
struct Added {
    key: String,
    /// Empty, or a PERIOD's length as the event's `duration`.
    patch: Map<String, Value>,
    /// False where an EXRULE leaves it out (RFC 2445 4.8.5.2): in
    /// JSCalendar the override would put it back.
    shown: bool,
}

fn added_occurrences(c: &Comp, frame: Frame, zone: Option<&str>) -> Vec<Added> {
    let found: Vec<(Utc, Option<SignedDuration>)> = c.props_named("RDATE").flat_map(|r| r.value.split(',').filter_map(|v| recurrence::rdate_value(v, r.param("TZID")))).map(|(w, l)| (frame.at(w), l)).collect();
    let places = if found.is_empty() || c.prop("EXRULE").is_none() { HashMap::new() } else { recurrence::places(c, frame.0, &found.iter().map(|f| f.0).collect::<Vec<_>>()).0 };
    let mut out: Vec<Added> = found
        .into_iter()
        .map(|(t, length)| Added {
            key: override_key(frame.when(t), zone),
            patch: length.filter(|_| c.name == "VEVENT").map(|l| ("duration".to_string(), json!(duration_text(l.as_secs())))).into_iter().collect(),
            shown: places.get(&t) != Some(&Place::LeftOut),
        })
        .collect();
    // Given twice, the one with its own length counts.
    out.sort_by_key(|a| !a.patch.is_empty());
    out
}

/// Keep the values of a list property (RDATE, EXDATE) `keep` says to; the
/// property goes with its last value.
fn retain_values(c: &mut Comp, name: &str, keep: impl Fn(&str, Option<&str>) -> bool) {
    c.props.retain_mut(|x| {
        if !x.name.eq_ignore_ascii_case(name) {
            return true;
        }
        let kept: Vec<&str> = x.value.split(',').filter(|v| keep(v, x.param("TZID"))).collect();
        let value = kept.join(",");
        let any = !kept.is_empty();
        x.value = value;
        any
    });
}

/// A calendar object resource as a JSCalendar object: the master, with its
/// changed and excluded occurrences as recurrenceOverrides.
pub fn to_jscalendar(cal: &Comp) -> Option<Map<String, Value>> {
    // Windows and custom TZIDs come out as the IANA zones they stand for.
    ical::with_zones(cal, || to_jscalendar_in(cal))
}

fn to_jscalendar_in(cal: &Comp) -> Option<Map<String, Value>> {
    let objs: Vec<&Comp> = cal.comps.iter().filter(|c| c.name == "VEVENT" || c.name == "VTODO").collect();
    let master = *objs.iter().find(|c| c.prop("RECURRENCE-ID").is_none()).or(objs.first())?;
    let mut o = event_props(master);
    let zone = o.get("timeZone").and_then(|z| z.as_str()).map(String::from);
    let mut overrides = Map::new();
    if let Some(frame) = recurrence::start_of(master).map(Frame) {
        for a in added_occurrences(master, frame, zone.as_deref()).into_iter().filter(|a| a.shown) {
            overrides.insert(a.key, Value::Object(a.patch));
        }
        for ex in master.props_named("EXDATE") {
            for w in ex.value.split(',').filter_map(|v| ical::parse_when(v, ex.param("TZID"))) {
                overrides.insert(frame_key(frame, w, zone.as_deref()), json!({"excluded": true}));
            }
        }
    }
    for c in objs.iter().filter(|c| c.prop("RECURRENCE-ID").is_some()) {
        let Some(rid) = c.prop("RECURRENCE-ID").and_then(ical::prop_when) else { continue };
        // A PatchObject on the master: what differs, and null for what
        // the occurrence doesn't have.
        let mut patch = Map::new();
        let occ = event_props(c);
        for k in o.keys().filter(|k| !occ.contains_key(*k) && !NOT_IN_OVERRIDES.contains(&k.as_str())) {
            patch.insert(k.clone(), Value::Null);
        }
        let key = override_key(rid, zone.as_deref());
        // It starts (a task without a start: is due) at its key unless it says.
        let anchor = if o.contains_key("start") { "start" } else { "due" };
        for (k, v) in occ {
            if !NOT_IN_OVERRIDES.contains(&k.as_str()) && o.get(&k) != Some(&v) && !(k == anchor && v == key.as_str()) {
                patch.insert(k, v);
            }
        }
        overrides.insert(key, Value::Object(patch));
    }
    if !overrides.is_empty() {
        o.insert("recurrenceOverrides".into(), Value::Object(overrides));
    }
    Some(o)
}

fn set_prop(c: &mut Comp, name: &str, value: Option<Prop>) {
    c.props.retain(|x| !x.name.eq_ignore_ascii_case(name));
    if let Some(v) = value {
        c.props.push(v);
    }
}

/// Write JSCalendar properties onto a VEVENT/VTODO, keeping the rest.
fn apply_props(c: &mut Comp, o: &Map<String, Value>) -> Result<(), String> {
    if let Some(t) = o.get("title") {
        let t = t.as_str().unwrap_or("");
        set_prop(c, "SUMMARY", (!t.is_empty()).then(|| p("SUMMARY", escape(t))));
    }
    if o.contains_key("description") || o.contains_key("descriptionContentType") {
        let current = event_props(c);
        let pick = |k: &str| o.get(k).or(current.get(k)).and_then(|v| v.as_str()).unwrap_or("").to_string();
        let (t, ct) = (pick("description"), pick("descriptionContentType"));
        c.props.retain(|x| !x.name.eq_ignore_ascii_case("STYLED-DESCRIPTION") && !x.name.eq_ignore_ascii_case("X-ALT-DESC"));
        let plain = ct.is_empty() || ct.to_ascii_lowercase().starts_with("text/plain");
        if !plain && !t.is_empty() {
            let ct = clean(&ct).ok_or("Invalid descriptionContentType")?;
            // RFC 9073 6.5: the styled text, and a plain DESCRIPTION for
            // clients that don't know it.
            c.props.push(Prop { name: "STYLED-DESCRIPTION".into(), params: vec![("VALUE".into(), "TEXT".into()), ("FMTTYPE".into(), ct.clone())], value: escape(&t) });
            let text = if ct.to_ascii_lowercase().starts_with("text/html") { html_text(&t) } else { t.clone() };
            set_prop(c, "DESCRIPTION", (!text.is_empty()).then(|| p("DESCRIPTION", escape(&text))));
        } else {
            set_prop(c, "DESCRIPTION", (!t.is_empty()).then(|| p("DESCRIPTION", escape(&t))));
        }
    }
    if ["start", "due", "timeZone", "showWithoutTime", "duration"].iter().any(|k| o.contains_key(*k)) {
        let current = event_props(c);
        let get = |k: &str| o.get(k).or(current.get(k)).cloned().unwrap_or(Value::Null);
        let all_day = get("showWithoutTime").as_bool().unwrap_or(false);
        let zone = get("timeZone").as_str().map(String::from);
        if let Some(z) = zone.as_deref().filter(|z| !matches!(*z, "Etc/UTC" | "UTC")) {
            if ical::zone(z).is_none() {
                return Err(format!("Unknown time zone {z}"));
            }
        }
        let zone = written_zone(c, zone.as_deref());
        if c.name == "VTODO" {
            // start and due each: set, or removed when null or absent.
            for (field, key) in [("DTSTART", "start"), ("DUE", "due")] {
                let v = match get(key) {
                    Value::Null => None,
                    Value::String(s) => Some(when_prop(field, &written_local(&s, zone.as_deref()), zone.as_deref(), all_day).ok_or(format!("{key} must be a LocalDateTime"))?),
                    _ => return Err(format!("{key} must be a LocalDateTime")),
                };
                set_prop(c, field, v);
            }
            // DUE and DURATION are exclusive, and DURATION needs DTSTART
            // (RFC 5545 3.6.2); the due time stands for both.
            c.props.retain(|x| !x.name.eq_ignore_ascii_case("DURATION"));
        } else if let Some(start) = get("start").as_str() {
            let sp = when_prop("DTSTART", &written_local(start, zone.as_deref()), zone.as_deref(), all_day).ok_or("start must be a LocalDateTime")?;
            set_prop(c, "DTSTART", Some(sp));
        } else if c.name == "VEVENT" {
            return Err("start is required".into());
        }
        if c.name == "VEVENT" {
            c.props.retain(|x| !x.name.eq_ignore_ascii_case("DTEND"));
            let dur = get("duration").as_str().map(|d| ical::parse_duration(d).ok_or("Invalid duration")).transpose()?;
            set_prop(c, "DURATION", dur.map(|d| p("DURATION", duration_text(d.as_secs()))));
        }
    }
    if let Some(s) = o.get("status") {
        set_prop(c, "STATUS", s.as_str().filter(|s| !s.is_empty()).map(|s| p("STATUS", s.to_ascii_uppercase())));
    }
    if let Some(s) = o.get("sequence") {
        set_prop(c, "SEQUENCE", s.as_u64().map(|n| p("SEQUENCE", n.to_string())));
    }
    if let Some(f) = o.get("freeBusyStatus") {
        set_prop(c, "TRANSP", f.as_str().map(|f| p("TRANSP", if f == "free" { "TRANSPARENT" } else { "OPAQUE" })));
    }
    if let Some(pc) = o.get("percentComplete") {
        set_prop(c, "PERCENT-COMPLETE", pc.as_u64().map(|n| p("PERCENT-COMPLETE", n.min(100).to_string())));
    }
    if let Some(v) = o.get("priority") {
        set_prop(c, "PRIORITY", v.as_u64().filter(|n| *n > 0).map(|n| p("PRIORITY", n.min(9).to_string())));
    }
    if let Some(v) = o.get("keywords") {
        let list: Vec<String> = true_keys(v).iter().filter_map(|k| clean(k)).map(|k| escape(&k)).collect();
        set_prop(c, "CATEGORIES", (!list.is_empty()).then(|| p("CATEGORIES", list.join(","))));
    }
    if let Some(v) = o.get("categories") {
        c.props.retain(|x| !x.name.eq_ignore_ascii_case("CONCEPT"));
        for k in true_keys(v).iter().filter_map(|k| clean(k)) {
            c.props.push(Prop { name: "CONCEPT".into(), params: vec![("VALUE".into(), "URI".into())], value: k });
        }
    }
    if let Some(v) = o.get("relatedTo") {
        c.props.retain(|x| !x.name.eq_ignore_ascii_case("RELATED-TO"));
        for (uid, r) in v.as_object().into_iter().flatten() {
            let uid = clean(uid).ok_or("Invalid relatedTo")?;
            let kinds = true_keys(&r["relation"]);
            if kinds.is_empty() {
                c.props.push(p("RELATED-TO", uid.clone()));
            }
            for k in kinds.iter().filter(|k| valid_token(k)) {
                c.props.push(Prop { name: "RELATED-TO".into(), params: vec![("RELTYPE".into(), k.to_ascii_uppercase())], value: uid.clone() });
            }
        }
    }
    if let Some(v) = o.get("links") {
        let old: Vec<Prop> = c.props_named("ATTACH").cloned().collect();
        let binary = |x: &Prop| x.param("ENCODING").is_some() || x.param("VALUE").is_some_and(|v| v.eq_ignore_ascii_case("BINARY"));
        c.props.retain(|x| {
            let n = x.name.to_ascii_uppercase();
            !(matches!(n.as_str(), "IMAGE" | "LINK" | "URL") || n == "ATTACH" && !binary(x))
        });
        let mut url = false;
        for (_, l) in v.as_object().into_iter().flatten() {
            let href = l["href"].as_str().and_then(clean).ok_or("A link needs an href")?;
            let rel = l["rel"].as_str().unwrap_or("").to_ascii_lowercase();
            let mut params: Vec<(String, String)> = vec![];
            if let Some(t) = l["contentType"].as_str().and_then(clean) {
                params.push(("FMTTYPE".into(), t));
            }
            match rel.as_str() {
                "enclosure" => {
                    // Keep what the stored ATTACH had (MANAGED-ID, RFC 8607).
                    if let Some(prev) = old.iter().find(|x| x.value.trim() == href) {
                        c.props.push(prev.clone());
                        continue;
                    }
                    if let Some(n) = l["size"].as_u64() {
                        params.push(("SIZE".into(), n.to_string()));
                    }
                    if let Some(t) = l["title"].as_str().and_then(clean) {
                        params.push(("FILENAME".into(), t));
                    }
                    c.props.push(Prop { name: "ATTACH".into(), params, value: href });
                }
                "icon" => {
                    params.insert(0, ("VALUE".into(), "URI".into()));
                    if let Some(d) = l["display"].as_str().filter(|d| valid_token(d)) {
                        params.push(("DISPLAY".into(), d.to_ascii_uppercase()));
                    }
                    c.props.push(Prop { name: "IMAGE".into(), params, value: href });
                }
                "describedby" if !url => {
                    url = true;
                    c.props.push(Prop { name: "URL".into(), params: vec![("VALUE".into(), "URI".into())], value: href });
                }
                _ => {
                    params.insert(0, ("VALUE".into(), "URI".into()));
                    if let Some(r) = clean(&rel) {
                        params.push(("LINKREL".into(), r));
                    }
                    if let Some(t) = l["title"].as_str().and_then(clean) {
                        params.push(("LABEL".into(), t));
                    }
                    c.props.push(Prop { name: "LINK".into(), params, value: href });
                }
            }
        }
    }
    if let Some(l) = o.get("locations") {
        let m = l.as_object().cloned().unwrap_or_default();
        // The first (or "l1") is LOCATION and GEO; the rest are VLOCATIONs.
        let primary = m.get("l1").map(|_| "l1".to_string()).or_else(|| m.keys().next().cloned());
        let main = primary.as_ref().and_then(|k| m.get(k));
        let name = main.and_then(|x| x["name"].as_str()).filter(|n| !n.is_empty());
        set_prop(c, "LOCATION", name.map(|n| p("LOCATION", escape(n))));
        set_prop(c, "GEO", main.and_then(|x| x["coordinates"].as_str()).and_then(geo_value).map(|g| p("GEO", g)));
        c.comps.retain(|x| x.name != "VLOCATION");
        for (k, x) in m.iter().filter(|(k, _)| Some(*k) != primary.as_ref()) {
            let mut props = vec![p("UID", clean(k).ok_or("Invalid location id")?)];
            if let Some(n) = x["name"].as_str() {
                props.push(p("NAME", escape(n)));
            }
            if let Some(d) = x["description"].as_str() {
                props.push(p("DESCRIPTION", escape(d)));
            }
            let types: Vec<String> = true_keys(&x["locationTypes"]).iter().filter_map(|t| clean(t)).map(|t| escape(&t)).collect();
            if !types.is_empty() {
                props.push(p("LOCATION-TYPE", types.join(",")));
            }
            if let Some(g) = x["coordinates"].as_str().and_then(geo_value) {
                props.push(p("GEO", g));
            }
            if let Some(u) = x["links"].as_object().and_then(|m| m.values().find_map(|l| l["href"].as_str().and_then(clean))) {
                props.push(Prop { name: "URL".into(), params: vec![("VALUE".into(), "URI".into())], value: u });
            }
            c.comps.push(Comp { name: "VLOCATION".into(), props, comps: vec![] });
        }
    }
    if let Some(v) = o.get("virtualLocations") {
        c.props.retain(|x| !x.name.eq_ignore_ascii_case("CONFERENCE"));
        for (_, x) in v.as_object().into_iter().flatten() {
            let uri = x["uri"].as_str().and_then(clean).ok_or("A virtual location needs a uri")?;
            let mut params = vec![("VALUE".to_string(), "URI".to_string())];
            let feats: Vec<String> = true_keys(&x["features"]).into_iter().filter(|f| FEATURES.contains(&f.as_str())).map(|f| f.to_ascii_uppercase()).collect();
            if !feats.is_empty() {
                params.push(("FEATURE".into(), feats.join(",")));
            }
            if let Some(n) = x["name"].as_str().and_then(clean) {
                params.push(("LABEL".into(), n));
            }
            c.props.push(Prop { name: "CONFERENCE".into(), params, value: uri });
        }
    }
    if let Some(rules) = recurrence_rules(c, o)? {
        c.props.retain(|x| !x.name.eq_ignore_ascii_case("RRULE"));
        c.props.extend(rules.into_iter().map(|r| p("RRULE", r)));
    }
    if let Some(v) = o.get("excludedRecurrenceRules") {
        apply_excluded_rules(c, v)?;
    }
    if let Some(people) = o.get("participants") {
        c.props.retain(|x| !x.name.eq_ignore_ascii_case("ORGANIZER") && !x.name.eq_ignore_ascii_case("ATTENDEE"));
        for (_, x) in people.as_object().into_iter().flatten() {
            let email = x["sendTo"]["imip"].as_str().or(x["email"].as_str()).map(mailto).unwrap_or_default();
            if email.is_empty() || email.contains(['\r', '\n']) {
                continue;
            }
            let roles = &x["roles"];
            let mut params: Vec<(String, String)> = vec![];
            if let Some(n) = x["name"].as_str().filter(|n| !n.is_empty()) {
                params.push(("CN".into(), n.replace(['\r', '\n', '"'], "")));
            }
            if let Some(a) = x["scheduleAgent"].as_str() {
                params.push(("SCHEDULE-AGENT".into(), a.to_ascii_uppercase()));
            }
            let owner = roles["owner"].as_bool().unwrap_or(false);
            if owner {
                c.props.push(Prop { name: "ORGANIZER".into(), params: params.clone(), value: format!("mailto:{email}") });
            }
            if roles["attendee"].as_bool().unwrap_or(false) || !owner {
                let mut ap = params;
                ap.push(("PARTSTAT".into(), partstat(x["participationStatus"].as_str().unwrap_or("needs-action")).into()));
                if x["expectReply"].as_bool().unwrap_or(false) {
                    ap.push(("RSVP".into(), "TRUE".into()));
                }
                c.props.push(Prop { name: "ATTENDEE".into(), params: ap, value: format!("mailto:{email}") });
            }
        }
    }
    if let Some(a) = o.get("alerts") {
        // The VALARMs as read, by alert id, so a changed alert keeps what
        // its VALARM had besides.
        let old: Vec<(String, Comp)> = alarm_keys(c).into_iter().map(|(k, a)| (k, a.clone())).collect();
        c.comps.retain(|x| x.name != "VALARM" || is_default_alarm(x));
        for (key, al) in a.as_object().into_iter().flatten() {
            let prev = old.iter().find(|(k, _)| k == key).map(|(_, a)| a);
            let mut alarm = alarm_of(al, prev).ok_or("Invalid alert")?;
            // A new alert's id becomes its VALARM's UID, so it reads back
            // under the same id.
            if alarm.prop("UID").is_none() && is_jmap_id(key) {
                alarm.props.push(p("UID", key));
            }
            c.comps.push(alarm);
        }
    }
    match o.get("useDefaultAlerts") {
        None => {}
        Some(Value::Bool(true)) => set_prop(c, USE_DEFAULT_ALERTS, Some(p(USE_DEFAULT_ALERTS, "TRUE"))),
        Some(Value::Bool(false) | Value::Null) => set_prop(c, USE_DEFAULT_ALERTS, None),
        Some(_) => return Err("useDefaultAlerts must be a Boolean".into()),
    }
    if c.name == "VTODO" {
        crate::jmap::tasks::apply_task_fields(c, o)?;
    }
    Ok(())
}

/// The RRULEs `o` asks for, or `None` to keep them. `recurrenceRule`
/// (draft-ietf-jmap-tasks, one rule or null) and RFC 8984's
/// `recurrenceRules` may both be there, as in a whole object read back
/// with a change merged in: the one that differs from what's stored wins.
fn recurrence_rules(c: &Comp, o: &Map<String, Value>) -> Result<Option<Vec<String>>, String> {
    let (one, many) = (o.get("recurrenceRule"), o.get("recurrenceRules"));
    if one.is_none() && many.is_none() {
        return Ok(None);
    }
    let zone = match o.get("timeZone") {
        Some(z) => z.as_str().map(String::from),
        None => event_props(c).get("timeZone").and_then(|z| z.as_str()).map(String::from),
    };
    let zone = zone.as_deref();
    let rule = |r: &Value| -> Result<String, String> {
        if !r.is_object() {
            return Err("Invalid recurrence rule".into());
        }
        rrule_of(r, zone).ok_or_else(|| "Invalid recurrence rule".into())
    };
    let single = one
        .map(|r| match r {
            Value::Null => Ok(vec![]),
            r => rule(r).map(|x| vec![x]),
        })
        .transpose()?;
    let list = many
        .map(|r| match r {
            Value::Null => Ok(vec![]),
            Value::Array(a) => a.iter().map(rule).collect::<Result<Vec<_>, _>>(),
            _ => Err("recurrenceRules must be a list".to_string()),
        })
        .transpose()?;
    let new = match (single, list) {
        (Some(s), Some(l)) => {
            // Stored rules, written the same way, to compare with.
            let first = c.props_named("RRULE").find_map(|r| rule_of(&r.value, zone).and_then(|j| rrule_of(&j, zone)));
            if s.first() != first.as_ref() { s } else { l }
        }
        (Some(s), None) => s,
        (None, Some(l)) => l,
        (None, None) => return Ok(None),
    };
    Ok(Some(kept_rules(c, "RRULE", new, zone)))
}

/// A VTIMEZONE for an IANA zone: its offsets in `year`, and the dates it
/// changes between them (found from the zone database).
pub fn vtimezone(zone: &str, year: i32) -> Option<Comp> {
    let tz = ical::zone(zone)?;
    let off = |t: Utc| tz.offset_at(t);
    let fmt = |secs: i32| format!("{}{:02}{:02}", if secs < 0 { '-' } else { '+' }, secs.abs() / 3600, secs.abs() % 3600 / 60);
    let first = crate::time::date(year, 1, 1)?;
    let start = Utc::from(first);
    // Offset changes during the year, to the second.
    let mut changes: Vec<(Utc, i32, i32)> = vec![];
    let mut prev = off(start);
    for day in 0..i64::from(first.days_in_year()) {
        let t = start + days(day);
        let next = t + days(1);
        let o = off(next);
        if o != prev {
            let (mut lo, mut hi) = (t, next);
            while (hi - lo).as_secs() > 1 {
                let mid = lo.add_secs((hi - lo).as_secs() / 2);
                if off(mid) == prev { lo = mid } else { hi = mid }
            }
            changes.push((hi, prev, o));
            prev = o;
        }
    }
    let name = tz.name().to_string();
    let mut c = Comp { name: "VTIMEZONE".into(), props: vec![p("TZID", name)], comps: vec![] };
    if changes.is_empty() {
        let o = off(start);
        c.comps.push(Comp { name: "STANDARD".into(), props: vec![p("DTSTART", "19700101T000000"), p("TZOFFSETFROM", fmt(o)), p("TZOFFSETTO", fmt(o))], comps: vec![] });
        return Some(c);
    }
    for (at, from, to) in changes {
        let local = at.add_secs(from.into()).civil();
        let kind = if to > from { "DAYLIGHT" } else { "STANDARD" };
        c.comps.push(Comp {
            name: kind.into(),
            props: vec![p("DTSTART", local.strftime("%Y%m%dT%H%M%S").to_string()), p("TZOFFSETFROM", fmt(from)), p("TZOFFSETTO", fmt(to))],
            comps: vec![],
        });
    }
    Some(c)
}

/// Every TZID parameter in `c` and its components.
fn tzids_used(c: &Comp, out: &mut Vec<String>) {
    for t in c.props.iter().filter_map(|pr| pr.param("TZID")) {
        if !out.iter().any(|u| u == t) {
            out.push(t.to_string());
        }
    }
    for sub in c.comps.iter().filter(|x| x.name != "VTIMEZONE") {
        tzids_used(sub, out);
    }
}

/// Drop the VTIMEZONEs nothing refers to any more (a time zone changed or
/// removed through JMAP), then add a VTIMEZONE for each TZID used and not
/// yet defined.
fn add_timezones(cal: &mut Comp) {
    let mut referenced = vec![];
    tzids_used(cal, &mut referenced);
    cal.comps.retain(|t| t.name != "VTIMEZONE" || t.prop("TZID").is_some_and(|z| referenced.contains(&z.value)));
    let defined: Vec<String> = cal.sub("VTIMEZONE").filter_map(|t| t.prop("TZID").map(|x| x.value.clone())).collect();
    let mut used: Vec<(String, i32)> = vec![];
    for c in cal.comps.iter().filter(|c| c.name != "VTIMEZONE") {
        for pr in &c.props {
            if let Some(t) = pr.param("TZID") {
                let year = ical::prop_when(pr).map(|w| w.utc().year()).unwrap_or(2026);
                if !defined.iter().any(|d| d == t) && !used.iter().any(|u| u.0 == t) {
                    used.push((t.to_string(), year));
                }
            }
        }
    }
    for (t, y) in used {
        if let Some(z) = vtimezone(&t, y) {
            cal.comps.insert(0, z);
        }
    }
}

/// Properties of a VEVENT/VTODO that the JSCalendar object describes (or
/// that are the master's alone): an occurrence gets these from the master
/// and its override; everything else is the occurrence's own.
const DESCRIBED: [&str; 38] = [
    "UID", "RECURRENCE-ID", "DTSTAMP", "LAST-MODIFIED", "SUMMARY", "DESCRIPTION", "STYLED-DESCRIPTION", "X-ALT-DESC", "DTSTART", "DTEND", "DUE",
    "DURATION", "STATUS", "SEQUENCE", "TRANSP", "PERCENT-COMPLETE", "PRIORITY", "CATEGORIES", "CONCEPT", "RELATED-TO", "ATTACH", "IMAGE", "LINK",
    "URL", "LOCATION", "GEO", "CONFERENCE", "RRULE", "RDATE", "EXDATE", "EXRULE", "ORGANIZER", "ATTENDEE", "COMPLETED", "ESTIMATED-DURATION",
    "X-JMAP-PROGRESS", "X-PICACHO-TASK-STATUS", USE_DEFAULT_ALERTS,
];

/// A changed occurrence rebuilt from the master (`occ`) gets back what the
/// stored one (`old`) had that JSCalendar doesn't describe: its X- and
/// other properties and components, rather than the master's. With
/// `alerts` (the override sets them), its own VALARMs too, so a changed
/// alert keeps what its VALARM had.
fn keep_own(occ: &mut Comp, old: &Comp, alerts: bool) {
    let described = |n: &str| DESCRIBED.iter().any(|d| d.eq_ignore_ascii_case(n));
    occ.props.retain(|x| described(&x.name));
    occ.props.extend(old.props.iter().filter(|x| !described(&x.name)).cloned());
    occ.comps.retain(|x| matches!(x.name.as_str(), "VALARM" | "VLOCATION"));
    occ.comps.extend(old.comps.iter().filter(|x| !matches!(x.name.as_str(), "VALARM" | "VLOCATION")).cloned());
    if alerts {
        occ.comps.retain(|x| x.name != "VALARM" || is_default_alarm(x));
        occ.comps.extend(old.comps.iter().filter(|x| x.name == "VALARM" && !is_default_alarm(x)).cloned());
    }
}

/// The properties of one occurrence to write on a copy of the master: its
/// override (a PatchObject, RFC 8984 4.3.5, whose keys may be JSON
/// Pointers such as `alerts/a1/acknowledged`) applied to the master's
/// JSON, as the whole top-level properties it touches (null where it
/// removes one). The occurrence starts (or, for a task without a start,
/// is due) at its key, and unless the override says, a task's due time is
/// as far after that as the master's is after its start.
fn override_props(base: &Map<String, Value>, at: &str, anchor: &str, patch: &Map<String, Value>) -> Result<Map<String, Value>, String> {
    // Only the top-level properties the patch touches are copied from the
    // master; `seen` notes those, whether or not the master has them.
    let mut view = Map::new();
    let mut seen: Vec<String> = vec![];
    for (path, v) in patch {
        let parts = pointer_parts(path)?;
        if NOT_IN_OVERRIDES.contains(&parts[0].as_str()) {
            continue;
        }
        if !seen.contains(&parts[0]) {
            if let Some(x) = base.get(&parts[0]) {
                view.insert(parts[0].clone(), x.clone());
            }
            seen.push(parts[0].clone());
        }
        patch_at(&mut view, &parts, v)?;
    }
    let mut po: Map<String, Value> = seen.into_iter().map(|k| (k.clone(), view.get(&k).cloned().unwrap_or(Value::Null))).collect();
    po.entry(anchor.to_string()).or_insert_with(|| json!(at));
    if anchor == "start" && !po.contains_key("due") {
                let field = |k: &str| base.get(k).and_then(|v| v.as_str()).and_then(parse_local);
        if let (Some(s), Some(d), Some(here)) = (field("start"), field("due"), parse_local(at)) {
            if let Ok(due) = here.checked_add(d.duration_since(s)) {
                po.insert("due".into(), json!(due.strftime("%Y-%m-%dT%H:%M:%S").to_string()));
            }
        }
    }
    Ok(po)
}

/// An RDATE at a RECURRENCE-ID's time, a PERIOD where it has a length.
fn rdate(rid: &Prop, length: Option<SignedDuration>) -> Prop {
    let mut out = Prop { name: "RDATE".into(), ..rid.clone() };
    if let Some(l) = length {
        out.params.insert(0, ("VALUE".into(), "PERIOD".into()));
        out.value = format!("{}/{}", out.value, duration_text(l.as_secs()));
    }
    out
}

/// Most levels a patch pointer may have.
const MAX_POINTER_DEPTH: usize = 16;
/// Most changed (not excluded) occurrences one object may have.
const MAX_CHANGED_OCCURRENCES: usize = 1000;

/// A PatchObject key (RFC 8620 5.3, RFC 6901) as its unescaped parts.
fn pointer_parts(path: &str) -> Result<Vec<String>, String> {
    let parts: Vec<String> = path.split('/').map(|s| s.replace("~1", "/").replace("~0", "~")).collect();
    if parts[0].is_empty() || parts.len() > MAX_POINTER_DEPTH {
        return Err(format!("Invalid patch path {}", path.chars().take(128).collect::<String>()));
    }
    Ok(parts)
}

/// Set (or, with null, remove) the value at `parts` in `o`; objects on the
/// way are made when missing, but a pointer can't go through anything else.
fn patch_at(o: &mut Map<String, Value>, parts: &[String], v: &Value) -> Result<(), String> {
    let (last, path) = parts.split_last().ok_or("Invalid patch path")?;
    let mut cur = o;
    for key in path {
        let next = cur.entry(key.clone()).or_insert_with(|| json!({}));
        if next.is_null() {
            *next = json!({});
        }
        cur = next.as_object_mut().ok_or_else(|| format!("Invalid patch path {}", parts.join("/").chars().take(128).collect::<String>()))?;
    }
    if v.is_null() {
        cur.remove(last);
    } else {
        cur.insert(last.clone(), v.clone());
    }
    Ok(())
}

/// Apply a JSCalendar object (new, or the current JSON with a patch
/// merged in) to `cal`, or to a new VCALENDAR. Returns the object to store.
pub fn apply_jscalendar(cal: Option<&Comp>, o: &Map<String, Value>) -> Result<Comp, String> {
    match cal {
        // The current values are read in the event's own zones.
        Some(c) => ical::with_zones(c, || apply_jscalendar_in(cal, o)),
        None => apply_jscalendar_in(cal, o),
    }
}

fn apply_jscalendar_in(cal: Option<&Comp>, o: &Map<String, Value>) -> Result<Comp, String> {
    let kind = if o.get("@type").and_then(|t| t.as_str()) == Some("Task") { "VTODO" } else { "VEVENT" };
    let mut cal = cal.cloned().unwrap_or_else(|| Comp {
        name: "VCALENDAR".into(),
        props: vec![p("VERSION", "2.0"), p("PRODID", "-//Picacho Server//JMAP//EN")],
        comps: vec![],
    });
    let uid = o
        .get("uid")
        .and_then(|u| u.as_str())
        .map(String::from)
        .or_else(|| cal.comps.iter().find_map(|c| c.prop("UID").map(|u| u.value.clone())))
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    let find_master = |cal: &Comp| cal.comps.iter().position(|c| (c.name == "VEVENT" || c.name == "VTODO") && c.prop("RECURRENCE-ID").is_none());
    let idx = match find_master(&cal) {
        Some(i) => i,
        None => {
            cal.comps.push(Comp { name: kind.into(), props: vec![p("UID", uid.clone())], comps: vec![] });
            cal.comps.len() - 1
        }
    };
    let was = cal.comps[idx].clone();
    apply_props(&mut cal.comps[idx], o)?;
    let stamp = ical::fmt_utc(Utc::now());
    set_prop(&mut cal.comps[idx], "DTSTAMP", Some(p("DTSTAMP", stamp.clone())));
    set_prop(&mut cal.comps[idx], "LAST-MODIFIED", Some(p("LAST-MODIFIED", stamp)));
    if let Some(ov) = o.get("recurrenceOverrides") {
        let ov = match ov {
            Value::Null => Map::new(),
            Value::Object(m) => m.clone(),
            _ => return Err("recurrenceOverrides must be an object".into()),
        };
        let master = cal.comps[idx].clone();
        let base = event_props(&master);
        let zone = written_zone(&master, base.get("timeZone").and_then(|z| z.as_str()));
        // Occurrences are where the master starts: DTSTART, or a task's
        // DUE when it has no start (RFC 5545 3.8.4.4).
        let (anchor, field) = if master.name == "VTODO" && master.prop("DTSTART").is_none() { ("due", "DUE") } else { ("start", "DTSTART") };
        let all_day = master.prop(field).and_then(ical::prop_when).is_some_and(|w| w.is_date());
        // The changed occurrences as stored, for what they have of their
        // own that JSCalendar doesn't describe.
        let (stored, kept): (Vec<Comp>, Vec<Comp>) = std::mem::take(&mut cal.comps).into_iter().partition(|c| c.prop("RECURRENCE-ID").is_some());
        cal.comps = kept;
        let idx = find_master(&cal).unwrap_or(0);
        let start = recurrence::start_of(&master);
        let stored: HashMap<Utc, &Comp> = stored.iter().rev().filter_map(|c| Some((ical::prop_when(c.prop("RECURRENCE-ID")?)?.utc(), c))).collect();
        // The dates as stored stay as they're written while their keys mean
        // the same times.
        let clock = |c: &Comp| recurrence::start_of(c).map(local_of).map(|(_, zone, day)| (zone, day));
        let same_clock = clock(&was).is_some() && clock(&was) == clock(&master);
        let was_zone = clock(&was).and_then(|c| c.0);
        let was_frame = recurrence::start_of(&was).map(Frame);
        let added: Vec<Added> = was_frame.map(|f| added_occurrences(&was, f, was_zone.as_deref())).unwrap_or_default();
        let hidden: HashSet<&str> = added.iter().filter(|a| !a.shown).map(|a| a.key.as_str()).collect();
        let added: HashMap<&str, &Added> = added.iter().filter(|_| same_clock).map(|a| (a.key.as_str(), a)).collect();
        let excluded = |v: &Value| v.get("excluded").and_then(|e| e.as_bool()).unwrap_or(false);
        struct Override<'a> {
            at: &'a String,
            patch: &'a Map<String, Value>,
            rid: Prop,
            /// The occurrence in the series' frame.
            time: Option<Utc>,
        }
        let mut given: Vec<Override> = Vec::with_capacity(ov.len());
        for (at, patch) in &ov {
            let rid = when_prop("RECURRENCE-ID", &written_local(at, zone.as_deref()), zone.as_deref(), all_day).ok_or("Invalid recurrenceOverrides key")?;
            let patch = patch.as_object().ok_or("A recurrence override must be an object")?;
            let time = start.and_then(|s| Some(Frame(s).at(ical::prop_when(&rid)?)));
            given.push(Override { at, patch, rid, time });
        }
        let asked: Vec<Utc> = given.iter().filter(|o| !excluded(&ov[o.at])).filter_map(|o| o.time).collect();
        let places = start.map(|s| recurrence::places(&master, s, &asked).0).unwrap_or_default();
        let (mut keep, mut dates, mut changed) = (HashSet::<&str>::new(), vec![], 0);
        for Override { at, patch, rid, time } in given {
            let as_stored = added.get(at.as_str());
            if excluded(&ov[at]) {
                keep.insert(at);
                dates.push((at, Prop { name: "EXDATE".into(), ..rid }));
                continue;
            }
            let before = ical::prop_when(&rid).and_then(|w| stored.get(&w.utc()));
            let place = time.and_then(|t| places.get(&t)).copied().unwrap_or(Place::Given);
            if before.is_none() && place != Place::LeftOut {
                if as_stored.is_some_and(|a| a.patch == *patch) {
                    keep.insert(at);
                    continue;
                }
                // An added occurrence that's the series' own, or that but
                // for its length, is an RDATE; one the rules give needs
                // nothing said.
                let length = patch.get("duration").filter(|_| patch.len() == 1 && master.name == "VEVENT" && !all_day).and_then(|d| ical::parse_duration(d.as_str()?)).filter(|d| *d > SignedDuration::ZERO);
                if patch.is_empty() && place == Place::Given {
                    continue;
                }
                if patch.is_empty() || (length.is_some() && place == Place::Outside) {
                    dates.push((at, rdate(&rid, length)));
                    continue;
                }
            }
            if as_stored.is_some() {
                keep.insert(at);
            } else if place == Place::Outside {
                dates.push((at, rdate(&rid, None)));
            }
            // Each changed occurrence is a copy of the master: a bound on
            // them keeps one request from growing into a huge object.
            changed += 1;
            if changed > MAX_CHANGED_OCCURRENCES {
                return Err(format!("At most {MAX_CHANGED_OCCURRENCES} changed occurrences"));
            }
            let mut occ = master.clone();
            occ.props.retain(|x| !matches!(x.name.to_ascii_uppercase().as_str(), "RRULE" | "RDATE" | "EXDATE" | "EXRULE"));
            occ.props.push(rid);
            let po = override_props(&base, at, anchor, patch)?;
            if let Some(old) = before {
                keep_own(&mut occ, old, po.contains_key("alerts"));
            }
            apply_props(&mut occ, &po)?;
            cal.comps.push(occ);
        }
        let series = &mut cal.comps[idx];
        let key = |w: Option<When>| was_frame.zip(w).map(|(f, w)| frame_key(f, w, was_zone.as_deref()));
        retain_values(series, "RDATE", |v, tz| match key(recurrence::rdate_value(v, tz).map(|r| r.0)) {
            // What JSON didn't show can't have been taken away.
            Some(k) => keep.contains(k.as_str()) && same_clock || hidden.contains(k.as_str()) && !ov.contains_key(&k),
            None => true,
        });
        let mut written: HashSet<String> = HashSet::new();
        for ex in series.props_named("EXDATE").filter(|_| same_clock) {
            written.extend(ex.value.split(',').filter_map(|v| key(ical::parse_when(v, ex.param("TZID")))).filter(|k| ov.get(k).is_some_and(excluded)));
        }
        retain_values(series, "EXDATE", |v, tz| key(ical::parse_when(v, tz)).is_none_or(|k| written.contains(&k)));
        series.props.extend(dates.into_iter().filter(|(at, d)| d.name != "EXDATE" || !written.contains(*at)).map(|(_, d)| d));
    }
    add_timezones(&mut cal);
    Ok(cal)
}

// ------------------------------------------------------------------ cards

/// A parameter value with RFC 6868 caret encoding (^n, ^', ^^).
fn param_text(v: &str) -> String {
    v.replace('\r', "").replace('^', "^^").replace('\n', "^n").replace('"', "^'")
}
fn param_untext(v: &str) -> String {
    let mut out = String::with_capacity(v.len());
    let mut it = v.chars();
    while let Some(c) = it.next() {
        match (c, c == '^') {
            (_, true) => match it.next() {
                Some('n') => out.push('\n'),
                Some('\'') => out.push('"'),
                Some('^') => out.push('^'),
                Some(x) => {
                    out.push('^');
                    out.push(x);
                }
                None => out.push('^'),
            },
            _ => out.push(c),
        }
    }
    out
}

/// ADR components by position (RFC 6350 6.3.1, then RFC 9554 2.2) and
/// their JSContact kinds (RFC 9553 2.5.1.1, RFC 9555 2.3.1).
const ADR_KINDS: [&str; 18] = [
    "postOfficeBox", "apartment", "name", "locality", "region", "postcode", "country",
    "room", "apartment", "floor", "number", "name", "building", "block", "subdistrict", "district", "landmark", "direction",
];
/// The order components are listed in for a JSContact Address.
const ADR_ORDER: [usize; 18] = [7, 8, 1, 9, 12, 10, 11, 2, 13, 14, 15, 16, 17, 0, 3, 4, 5, 6];

/// vCard TYPE=work/home as JSContact contexts, and back.
fn contexts_of(pr: &Prop) -> Option<Value> {
    let m: Map<String, Value> = pr
        .params
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("TYPE"))
        .flat_map(|(_, v)| v.split(',').map(|t| t.trim().to_ascii_lowercase()).collect::<Vec<_>>())
        .filter_map(|t| match t.as_str() {
            "work" => Some("work".to_string()),
            "home" => Some("private".to_string()),
            _ => None,
        })
        .map(|t| (t, json!(true)))
        .collect();
    (!m.is_empty()).then_some(Value::Object(m))
}
fn type_param(x: &Value) -> Option<(String, String)> {
    let t: Vec<&str> = true_keys(&x["contexts"]).iter().filter_map(|c| match c.as_str() {
        "work" => Some("WORK"),
        "private" => Some("HOME"),
        _ => None,
    }).collect();
    (!t.is_empty()).then(|| ("TYPE".into(), t.join(",")))
}
fn pref_param(x: &Value) -> Option<(String, String)> {
    x["pref"].as_u64().filter(|n| (1..=100).contains(n)).map(|n| ("PREF".into(), n.to_string()))
}

/// Whether a line is derived from the card's other lines (RFC 9554 4.4
/// `DERIVED=TRUE`).
fn is_derived(pr: &Prop) -> bool {
    pr.param("DERIVED").is_some_and(|v| v.trim().eq_ignore_ascii_case("true"))
}
/// Whether a line gives how another line of the same name is said (RFC
/// 9554 4.6 `PHONETIC`), rather than a value of its own.
fn is_phonetic(pr: &Prop) -> bool {
    pr.param("PHONETIC").is_some()
}
/// A line's value split at `sep` where it isn't escaped, still escaped.
fn split_escaped(v: &str, sep: char) -> Vec<&str> {
    let mut out = vec![];
    let (mut start, mut esc) = (0, false);
    for (i, c) in v.char_indices() {
        if esc {
            esc = false;
        } else if c == '\\' {
            esc = true;
        } else if c == sep {
            out.push(&v[start..i]);
            start = i + c.len_utf8();
        }
    }
    out.push(&v[start..]);
    out
}
/// A structured value's fields (N, ADR), unescaped and trimmed.
fn value_fields(v: &str) -> Vec<String> {
    split_escaped(v, ';').into_iter().map(|f| unescape(f).trim().to_string()).collect()
}
/// Whether two structured values say the same, however escaped and
/// however many empty fields they end with.
fn same_value(a: &str, b: &str) -> bool {
    let norm = |v: &str| {
        let mut f: Vec<Vec<String>> = split_escaped(v, ';').into_iter().map(|f| split_escaped(f, ',').into_iter().map(|x| unescape(x).trim().to_string()).collect()).collect();
        while f.last().is_some_and(|l| l.iter().all(String::is_empty)) {
            f.pop();
        }
        f
    };
    norm(a) == norm(b)
}
/// An ISO 15924 script code (`Latn`), as JSContact writes it.
fn script_code(v: &str) -> Option<String> {
    let v = v.trim();
    (v.len() == 4 && v.bytes().all(|b| b.is_ascii_alphabetic())).then(|| v[..1].to_ascii_uppercase() + &v[1..].to_ascii_lowercase())
}
/// A phonetic system's name (`ipa`, `jyut`, `piny`, a registered token).
fn phonetic_system(v: &str) -> Option<String> {
    let v = v.trim().to_ascii_lowercase();
    (valid_token(&v) && v.len() <= 64).then_some(v)
}
/// JSContact phoneticSystem and phoneticScript (RFC 9553 2.2.1, 2.5.1) of
/// a PHONETIC line's PHONETIC and SCRIPT parameters (RFC 9555 2.3.3), or a
/// vCard 3.0 X-PHONETIC-* line's X-PHONETIC and X-SCRIPT: PHONETIC=script
/// names the script alone. `prefix` puts them under a vendor name.
fn phonetic_of(pr: &Prop, x: &mut Value, prefix: &str) {
    if let Some(s) = pr.param("PHONETIC").or(pr.param("X-PHONETIC")).and_then(phonetic_system).filter(|s| s != "script") {
        x[format!("{prefix}phoneticSystem")] = json!(s);
    }
    if let Some(s) = pr.param("SCRIPT").or(pr.param("X-SCRIPT")).and_then(script_code) {
        x[format!("{prefix}phoneticScript")] = json!(s);
    }
}
/// The parameters of the line saying how `x` (a Name, an Address, or an
/// Organization under `prefix`) is said: PHONETIC (always: it marks the
/// line) and SCRIPT in vCard 4.0; X-PHONETIC and X-SCRIPT, where given, on
/// vCard 3.0's X-PHONETIC-* lines, which the name already marks.
fn phonetic_params(x: &Value, prefix: &str, v4: bool) -> Vec<(String, String)> {
    let system = x[format!("{prefix}phoneticSystem")].as_str().and_then(phonetic_system);
    let script = x[format!("{prefix}phoneticScript")].as_str().and_then(script_code);
    let (sys_name, script_name) = if v4 { ("PHONETIC", "SCRIPT") } else { ("X-PHONETIC", "X-SCRIPT") };
    let mut out = vec![];
    match system {
        Some(s) => out.push((sys_name.to_string(), s)),
        None if v4 => out.push((sys_name.to_string(), "script".into())),
        None => {}
    }
    out.extend(script.map(|s| (script_name.to_string(), s)));
    out
}
/// A component's phonetic text, where it has one.
fn phonetic_text(comp: &Value) -> Option<&str> {
    comp["phonetic"].as_str().map(str::trim).filter(|v| !v.is_empty())
}
/// The parameter pairing a line with its pronunciation: ALTID (RFC 9554
/// 4.6) in vCard 4.0, X-ALTID on vCard 3.0's lines (which have no ALTID).
fn altid_name(v4: bool) -> &'static str {
    if v4 { "ALTID" } else { "X-ALTID" }
}
/// The line saying how `main` (an N, ADR or ORG) is said: a PHONETIC line
/// of the same name paired by ALTID, else vCard 3.0's X-PHONETIC-<name>
/// paired by X-ALTID. One without the pairing is taken for a line without,
/// where that line is the only one it could be about.
fn phonetic_for<'a>(c: &'a Comp, name: &str, main: &Prop, only: bool) -> Option<&'a Prop> {
    let x_name = format!("X-PHONETIC-{name}");
    let find = |mut lines: Box<dyn Iterator<Item = &'a Prop> + 'a>, alt: &str| match main.param(alt) {
        Some(id) => lines.find(|x| x.param(alt) == Some(id)),
        None if only => lines.find(|x| x.param(alt).is_none()),
        None => None,
    };
    let name4 = name.to_string();
    find(Box::new(c.props.iter().filter(move |x| x.is(&name4) && is_phonetic(x))), "ALTID")
        .or_else(|| find(Box::new(c.props.iter().filter(move |x| x.is(&x_name))), "X-ALTID"))
}
/// A copy of `pr` with `name`'s parameter set to `v` (or taken off).
fn with_param(pr: &Prop, name: &str, v: Option<&str>) -> Prop {
    let mut out = pr.clone();
    out.params.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
    if let Some(v) = v {
        out.params.insert(0, (name.into(), v.into()));
    }
    out
}
/// The JSContact properties other languages' versions are kept for
/// (RFC 9553 2.7.1 `localizations`), and the vCard properties they are.
const LOCALIZABLE: [(&str, &[&str]); 6] = [
    ("name", &["FN", "N"]),
    ("titles", &["TITLE", "ROLE"]),
    ("addresses", &["ADR"]),
    ("organizations", &["ORG"]),
    ("notes", &["NOTE"]),
    ("nicknames", &["NICKNAME"]),
];
/// The most languages, and the most localized values over all of them, a
/// card's localizations are read or written for.
const MAX_LANGUAGES: usize = 64;
const MAX_LOCALIZED: usize = 512;
/// Whether a line is a pronunciation of some kind (RFC 9554 PHONETIC, or
/// a vCard 3.0 X-PHONETIC-* line).
fn says_how(x: &Prop) -> bool {
    is_phonetic(x) || x.base_name().to_ascii_uppercase().starts_with("X-PHONETIC-")
}
/// For each line of `c`, whether it's another language's version of an
/// earlier one (RFC 6350 5.1, 5.4): a line of the same name and ALTID, in
/// a language other than the first's, and not a pronunciation.
fn variant_flags(c: &Comp) -> Vec<bool> {
    let mut first: std::collections::HashMap<(String, String), Option<String>> = Default::default();
    c.props
        .iter()
        .map(|x| {
            let Some(a) = x.param("ALTID").filter(|_| !is_phonetic(x)) else { return false };
            let key = (x.base_name().to_ascii_uppercase(), a.to_string());
            let lang = x.param("LANGUAGE").map(|l| l.trim().to_ascii_lowercase());
            match first.get(&key) {
                None => {
                    first.insert(key, lang);
                    false
                }
                Some(f) => lang.is_some() && lang != *f,
            }
        })
        .collect()
}
/// The first line of the same name and ALTID as line `i` (its main one).
fn main_index(c: &Comp, i: usize) -> Option<usize> {
    let x = &c.props[i];
    let a = x.param("ALTID")?;
    c.props.iter().position(|y| y.is(x.base_name()) && !is_phonetic(y) && y.param("ALTID") == Some(a))
}
/// `c` without other languages' versions of its lines.
fn without_variants(c: &Comp) -> Comp {
    let flags = variant_flags(c);
    Comp { props: c.props.iter().zip(&flags).filter(|(_, v)| !**v).map(|(x, _)| x.clone()).collect(), ..c.clone() }
}
/// `c` as read in language `lang`: each localizable line with a version in
/// it replaced by that version, which the main language's pronunciation
/// no longer goes with.
fn localized_view(c: &Comp, lang: &str) -> Comp {
    let flags = variant_flags(c);
    let mut props = c.props.clone();
    let mut replaced: Vec<(String, String)> = vec![];
    for (i, x) in c.props.iter().enumerate() {
        let ours = flags[i] && x.param("LANGUAGE").is_some_and(|l| l.trim().eq_ignore_ascii_case(lang)) && LOCALIZABLE.iter().any(|(_, ps)| ps.iter().any(|p| x.is(p)));
        let Some(j) = main_index(c, i).filter(|_| ours) else { continue };
        props[j] = Prop { name: c.props[j].name.clone(), ..x.clone() };
        replaced.push((x.base_name().to_ascii_uppercase(), x.param("ALTID").unwrap_or_default().to_string()));
    }
    let name_replaced = replaced.iter().any(|(n, _)| n == "N");
    let props = props
        .into_iter()
        .zip(flags)
        .filter(|(x, variant)| {
            if *variant {
                return false;
            }
            let base = x.base_name().to_ascii_uppercase();
            if is_phonetic(x) {
                return !replaced.iter().any(|(n, a)| *n == base && x.param("ALTID") == Some(a.as_str()));
            }
            !(name_replaced && base.starts_with("X-PHONETIC-") && matches!(base.as_str(), "X-PHONETIC-N" | "X-PHONETIC-FIRST-NAME" | "X-PHONETIC-MIDDLE-NAME" | "X-PHONETIC-LAST-NAME"))
        })
        .map(|(x, _)| x)
        .collect();
    Comp { props, ..c.clone() }
}
/// Whether a line is one a localization can change, or one reading those
/// needs (pronunciations, the version).
fn is_localizable(x: &Prop) -> bool {
    x.is("VERSION") || says_how(x) || parts::is_parts(x) || LOCALIZABLE.iter().any(|(_, ps)| ps.iter().any(|p| x.is(p)))
}
/// `c` with only the lines localizations are about.
fn localizable_only(c: &Comp) -> Comp {
    Comp { name: c.name.clone(), props: c.props.iter().filter(|x| is_localizable(x)).cloned().collect(), comps: vec![] }
}
/// Whether two lines of `prop` are the same value (an address by its first
/// seven fields, which RFC 9554's rewriting keeps).
fn same_line(prop: &str, a: &str, b: &str) -> bool {
    if prop.eq_ignore_ascii_case("ADR") {
        let seven = |v: &str| split_escaped(v, ';').into_iter().take(7).collect::<Vec<_>>().join(";");
        return same_value(&seven(a), &seven(b));
    }
    same_value(a, b)
}
/// An ALTID no line of `prop` in `c` has.
fn free_altid(c: &Comp, prop: &str) -> String {
    let used: Vec<&str> = c.props_named(prop).filter_map(|x| x.param("ALTID")).collect();
    (1..).map(|n: u32| n.to_string()).find(|a| !used.contains(&a.as_str())).unwrap_or_default()
}
/// Writes `localizations` (RFC 9553 2.7.1) as other languages' versions of
/// the localizable lines (RFC 6350 5.1, 5.4): each is the line the object
/// patched for the language gives, with its main line's ALTID (given one
/// where it had none) and the language's LANGUAGE, after the main line.
/// The versions the card had go first; patches of other properties, which
/// a vCard has no versions of, aren't kept.
fn write_localizations(c: &mut Comp, old: Option<&Comp>, o: &Map<String, Value>, loc: &Value) -> Result<(), String> {
    let flags = variant_flags(c);
    let mut i = 0;
    c.props.retain(|x| {
        let drop = flags[i] && LOCALIZABLE.iter().any(|(_, ps)| ps.iter().any(|p| x.is(p)));
        i += 1;
        !drop
    });
    let small = localizable_only(c);
    // Patches apply to the object as written, the card's where it left a
    // property out.
    let mut src = card_json(&small);
    for (key, _) in LOCALIZABLE {
        if let Some(v) = o.get(key).filter(|v| !v.is_null()) {
            src.insert(key.into(), v.clone());
        }
    }
    let mut count = 0;
    for (lang, patch) in loc.as_object().into_iter().flatten().take(MAX_LANGUAGES) {
        let (Some(lang), Some(patch)) = (language_tag(lang), patch.as_object()) else { continue };
        let mut local = src.clone();
        let mut touched: Vec<(&str, Option<String>)> = vec![];
        for (path, v) in patch {
            let parts = pointer_parts(path)?;
            let Some(&(key, _)) = LOCALIZABLE.iter().find(|(k, _)| *k == parts[0]) else { continue };
            patch_at(&mut local, &parts, v)?;
            let ids: Vec<Option<String>> = match parts.get(1) {
                _ if key == "name" => vec![None],
                Some(id) => vec![Some(id.clone())],
                // A whole property: each of its entries.
                None => local.get(key).and_then(Value::as_object).into_iter().flat_map(|m| m.keys().cloned().map(Some)).collect(),
            };
            for id in ids {
                if !touched.contains(&(key, id.clone())) {
                    touched.push((key, id));
                }
            }
        }
        for (key, id) in touched {
            count += 1;
            if count > MAX_LOCALIZED {
                return Err(format!("At most {MAX_LOCALIZED} localized values"));
            }
            let entry = |m: &Map<String, Value>| match &id {
                None => m.get("name").cloned(),
                Some(id) => m.get(key).and_then(|x| x.get(id)).cloned(),
            };
            let (Some(main), Some(there)) = (entry(&src), entry(&local)) else { continue };
            if there.is_null() || main == there {
                continue;
            }
            let wrap = |v: Value| -> Map<String, Value> {
                let mut m = Map::new();
                match &id {
                    None => m.insert("name".into(), v),
                    Some(id) => m.insert(key.into(), json!({ id.as_str(): v })),
                };
                m
            };
            let small = localizable_only(c);
            let (ours, theirs) = (apply_jscontact(Some(&small), &wrap(main))?, apply_jscontact(Some(&small), &wrap(there))?);
            let props = LOCALIZABLE.iter().find(|(k, _)| *k == key).map(|(_, ps)| *ps).unwrap_or_default();
            for &prop in props {
                let pick = |s: &Comp| s.props.iter().find(|x| x.is(prop) && !says_how(x)).cloned();
                let (Some(mine), Some(mut line)) = (pick(&ours), pick(&theirs)) else { continue };
                if same_line(prop, &mine.value, &line.value) && comps::same_order(&mine, &line) {
                    continue;
                }
                // The card's line it's a version of.
                let Some(at) = c.props.iter().position(|x| x.is(prop) && !says_how(x) && same_line(prop, &x.value, &mine.value)) else { continue };
                let altid = match c.props[at].param("ALTID") {
                    Some(a) => a.to_string(),
                    None => {
                        // The ALTID the line had, where no other has it now.
                        let had = old.and_then(|k| k.props_named(prop).find(|x| !says_how(x) && x.param("ALTID").is_some() && same_line(prop, &x.value, &mine.value))).and_then(|x| x.param("ALTID")).and_then(clean);
                        let a = had.filter(|a| !c.props_named(prop).any(|x| x.param("ALTID") == Some(a.as_str()))).unwrap_or_else(|| free_altid(c, prop));
                        c.props[at] = with_param(&c.props[at], "ALTID", Some(&a));
                        a
                    }
                };
                line.params.retain(|(k, _)| !["ALTID", "LANGUAGE", "DERIVED", "PREF", "PHONETIC", "SCRIPT"].iter().any(|n| k.eq_ignore_ascii_case(n)));
                line.params.insert(0, ("LANGUAGE".into(), lang.into()));
                line.params.insert(0, ("ALTID".into(), altid.clone()));
                line.name = match c.props[at].group() {
                    Some(g) => format!("{g}.{prop}"),
                    None => prop.to_string(),
                };
                let after = c.props.iter().rposition(|x| x.is(prop) && x.param("ALTID") == Some(altid.as_str())).map_or(c.props.len(), |j| j + 1);
                c.props.insert(after, line);
            }
        }
    }
    Ok(())
}
/// The languages `c` has other versions of its localizable lines in.
fn variant_languages(c: &Comp) -> Vec<String> {
    let mut out: Vec<String> = vec![];
    for (x, v) in c.props.iter().zip(variant_flags(c)) {
        let Some(l) = x.param("LANGUAGE").and_then(language_tag).filter(|_| v && LOCALIZABLE.iter().any(|(_, ps)| ps.iter().any(|p| x.is(p)))) else { continue };
        if !out.iter().any(|o| o.eq_ignore_ascii_case(l)) && out.len() < MAX_LANGUAGES {
            out.push(l.to_string());
        }
    }
    out
}
/// A JSON Pointer segment for `s` (RFC 6901 3).
fn pointer_segment(s: &str) -> String {
    s.replace('~', "~0").replace('/', "~1")
}
/// The localization patch (RFC 9553 2.7.1) taking card JSON `base` to
/// `local`, for the localizable properties: by field, so a patch names
/// only what the language changes (`name/full`, `titles/t1/name`).
fn localization_patch(base: &Map<String, Value>, local: &Map<String, Value>) -> Map<String, Value> {
    let mut out = Map::new();
    let mut fields = |path: String, a: &Value, b: &Value| {
        let keys: Vec<&String> = a.as_object().into_iter().flat_map(|m| m.keys()).chain(b.as_object().into_iter().flat_map(|m| m.keys())).collect();
        for k in keys {
            if a.get(k) != b.get(k) && !out.contains_key(&format!("{path}/{}", pointer_segment(k))) {
                out.insert(format!("{path}/{}", pointer_segment(k)), b.get(k).cloned().unwrap_or(Value::Null));
            }
        }
    };
    for (key, _) in LOCALIZABLE {
        let (a, b) = (base.get(key).unwrap_or(&Value::Null), local.get(key).unwrap_or(&Value::Null));
        if key == "name" {
            fields("name".into(), a, b);
            continue;
        }
        for (id, entry) in b.as_object().into_iter().flatten() {
            if let Some(main) = a.get(id).filter(|m| *m != entry) {
                fields(format!("{key}/{}", pointer_segment(id)), main, entry);
            }
        }
    }
    out
}
/// The label of a line (RFC 9555: Apple's X-ABLabel in the same group).
fn label_of(c: &Comp, pr: &Prop) -> Option<String> {
    let g = pr.group()?;
    c.props.iter().find(|x| x.is("X-ABLABEL") && x.group().is_some_and(|h| h.eq_ignore_ascii_case(g))).map(|x| unescape(&x.value)).filter(|l| !l.trim().is_empty())
}
/// Gives lines their labels (a JSContact object's `label`): each line and
/// an X-ABLabel in a group of their own. A line the card had, with the
/// same label, keeps its group and label line; others get `itemN`.
struct Labeller<'a> {
    next: std::cell::Cell<u32>,
    old: Option<&'a Comp>,
    used: std::cell::RefCell<Vec<String>>,
}
impl Labeller<'_> {
    /// `line` stays as it was, in its group.
    fn keep(&self, line: &Prop) {
        self.used.borrow_mut().extend(line.group().map(String::from));
    }
    fn label(&self, line: Prop, x: &Value) -> Vec<Prop> {
        let Some(label) = x["label"].as_str().and_then(clean) else { return vec![line] };
        let base = line.base_name().to_string();
        let kept = self.old.and_then(|c| {
            c.props.iter().filter(|y| y.is(&base) && same_value(&y.value, &line.value)).find_map(|y| {
                let g = y.group()?;
                let only = c.props.iter().filter(|z| z.group() == Some(g) && !z.base_name().to_ascii_uppercase().starts_with("X-AB")).count() == 1;
                (only && label_of(c, y).as_deref() == Some(label.as_str()) && !self.used.borrow().iter().any(|u| u.eq_ignore_ascii_case(g))).then(|| g.to_string())
            })
        });
        if let Some(g) = kept {
            self.used.borrow_mut().push(g.clone());
            return vec![Prop { name: format!("{g}.{base}"), ..line }];
        }
        let n = self.next.get();
        self.next.set(n + 1);
        vec![Prop { name: format!("item{n}.{base}"), ..line }, Prop { name: format!("item{n}.X-ABLabel"), params: vec![], value: escape(&label) }]
    }
}
/// The first `itemN` group number free in `c`.
fn next_item(c: &Comp) -> u32 {
    c.props.iter().filter_map(|x| x.group()?.to_ascii_lowercase().strip_prefix("item")?.parse::<u32>().ok()).max().map_or(1, |n| n.saturating_add(1))
}
/// Drops Apple's group-only lines (X-ABLabel, X-ABADR, …) whose group no
/// longer has a line of its own.
fn drop_orphan_labels(c: &mut Comp) {
    let apple = |x: &Prop| x.base_name().to_ascii_uppercase().starts_with("X-AB");
    let live: Vec<String> = c.props.iter().filter(|x| !apple(x)).filter_map(|x| x.group()).map(str::to_ascii_lowercase).collect();
    c.props.retain(|x| !apple(x) || x.group().is_none_or(|g| live.contains(&g.to_ascii_lowercase())));
}
/// A language tag (RFC 5646), as a LANGUAGE parameter and a localizations
/// key take it.
fn language_tag(v: &str) -> Option<&str> {
    let v = v.trim();
    ((1..=35).contains(&v.len()) && v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')).then_some(v)
}
/// A Name's components of N's fields by position, each value of a field
/// one component, with the pronunciation at the same place where `phon`
/// has one (RFC 9555 2.3.1, 2.3.3).
fn name_components(value: &str, phon: Option<&str>) -> Vec<Value> {
    let parts = field_lists(value);
    let phon = phon.map(field_lists).unwrap_or_default();
    let mut out = vec![];
    // RFC 9554 2.1's last two fields are also in the fields older apps read.
    let field = |i: usize| parts.get(i).map(Vec::as_slice).unwrap_or_default();
    let (surnames, suffixes) = (comps::repeated(field(0), field(5), true), comps::repeated(field(4), field(6), false));
    let again = |i: usize, j: usize| match i { 0 => surnames[j], 4 => suffixes[j], _ => false };
    for (i, kind) in [(3, "title"), (1, "given"), (2, "given2"), (0, "surname"), (5, "surname2"), (6, "generation"), (4, "credential")] {
        for (j, v) in parts.get(i).into_iter().flatten().enumerate().filter(|(j, v)| !v.is_empty() && !again(i, *j)) {
            let mut x = json!({"kind": kind, "value": v});
            if let Some(ph) = phon.get(i).and_then(|f| f.get(j)).filter(|p| !p.is_empty()) {
                x["phonetic"] = json!(ph);
            }
            out.push(x);
        }
    }
    out
}
/// The components of a Name of one kind (with a value).
fn kind_in<'a>(comps: &'a [Value], k: &'a str) -> impl Iterator<Item = &'a Value> + 'a {
    comps.iter().filter(move |x| x["kind"].as_str() == Some(k) && x["value"].is_string())
}
/// N's value for a Name's components (each kind's values comma-separated),
/// and the full name they give.
fn n_value_of(comps: &[Value]) -> (String, String) {
    let field = |k: &'static str| kind_in(comps, k).filter_map(|x| x["value"].as_str()).map(|v| escape(v.trim())).collect::<Vec<_>>().join(",");
    let part = |k: &'static str| kind_in(comps, k).filter_map(|x| x["value"].as_str()).collect::<Vec<_>>().join(" ");
    let full = [part("given"), part("given2"), part("surname"), part("surname2"), part("generation")].into_iter().filter(|s| !s.is_empty()).collect::<Vec<_>>().join(" ");
    (format!("{};{};{};{};{}", field("surname"), field("given"), field("given2"), field("title"), field("credential")), full)
}
/// The vendor prefix of what JSContact has no property for (RFC 9553
/// 1.8.2): an organization's pronunciation.
const VENDOR: &str = "pinal.tech:";
/// Marks the JSContact object of a DERIVED=TRUE line with the vCard
/// parameter (RFC 9555 3.3.2 `vCardParams`).
fn mark_derived(pr: &Prop, x: &mut Value) {
    if is_derived(pr) {
        x["vCardParams"] = json!({"derived": "true"});
    }
}
/// Whether a JSContact object says its line is derived (`vCardParams`).
fn marked_derived(x: &Value) -> bool {
    x["vCardParams"].as_object().into_iter().flatten().any(|(k, v)| {
        k.eq_ignore_ascii_case("derived") && (v.as_bool() == Some(true) || v.as_str().is_some_and(|s| s.trim().eq_ignore_ascii_case("true")))
    })
}
/// DERIVED=TRUE for an object marked so (`vCardParams`), where the line
/// it becomes is still what was derived: on a new card, always (in vCard
/// 4.0, which has the parameter); on a card already kept, only where that
/// card has a derived line of the name with the same value, since a value
/// changed is no longer what the card's other lines gave.
fn derived_param(old: Option<&Comp>, v4: bool, name: &str, value: &str, x: &Value) -> Option<(String, String)> {
    let keep = match old {
        _ if !marked_derived(x) => false,
        // An address is rewritten with RFC 9554's fields after the seven
        // (the street's parts): those seven say what it is.
        Some(c) if name.eq_ignore_ascii_case("ADR") => {
            let seven = |v: &str| split_escaped(v, ';').into_iter().take(7).collect::<Vec<_>>().join(";");
            c.props_named(name).any(|l| is_derived(l) && same_value(&seven(&l.value), &seven(value)))
        }
        Some(c) => c.props_named(name).any(|l| is_derived(l) && same_value(&l.value, value)),
        None => v4,
    };
    keep.then(|| ("DERIVED".into(), "TRUE".into()))
}
/// Whether JSContact `o` says what vCard 4.0 says in its own terms (RFC
/// 9554 parameters, ALTID): a new card for it is written as 4.0, where 3.0
/// would need X- lines and parameters (and can't have other languages'
/// names at all).
fn needs_vcard4(o: &Map<String, Value>) -> bool {
    let name = o.get("name").unwrap_or(&Value::Null);
    let comps = name["components"].as_array().map(Vec::as_slice).unwrap_or_default();
    let phonetic = comps.iter().any(|c| phonetic_text(c).is_some());
    let more_names = comps.iter().any(|c| matches!(c["kind"].as_str(), Some("surname2" | "generation")));
    // Apple's X-PHONETIC-* lines, which other apps read, keep only given,
    // middle and family names.
    let name_v4 = phonetic
        && (name["phoneticSystem"].is_string() || name["phoneticScript"].is_string() || comps.iter().any(|c| phonetic_text(c).is_some() && !matches!(c["kind"].as_str(), Some("given" | "given2" | "surname"))));
    let entries = |key: &str| o.get(key).and_then(Value::as_object).into_iter().flat_map(|m| m.values());
    let addr_v4 = entries("addresses").any(|a| a["components"].as_array().into_iter().flatten().any(|c| phonetic_text(c).is_some()) || comps::needs_vcard4(a));
    let derived = ["emails", "phones", "addresses", "organizations", "notes", "onlineServices", "preferredLanguages", "links"]
        .iter()
        .flat_map(|k| entries(k))
        .chain(o.get("speakToAs").and_then(|s| s["pronouns"].as_object()).into_iter().flat_map(|m| m.values()))
        .any(marked_derived);
    // Other languages' names are LANGUAGE-tagged N and FN lines, of which
    // vCard 3.0 has one each.
    let localized = o.get("localizations").and_then(Value::as_object).is_some_and(|m| m.values().any(|p| p.as_object().is_some_and(|p| p.keys().any(|k| k == "name" || k.starts_with("name/")))));
    let org_v4 = entries("organizations").any(|x| x.get(format!("{VENDOR}phonetic")).is_some_and(Value::is_string) || x["units"].as_array().into_iter().flatten().any(|u| u.get(format!("{VENDOR}phonetic")).is_some_and(Value::is_string)));
    name_v4 || more_names || addr_v4 || derived || localized || org_v4
}
/// Apple's phonetic name lines (vCard 3.0), and the name kinds they give.
const APPLE_PHONETIC: [(&str, &str); 3] = [("X-PHONETIC-FIRST-NAME", "given"), ("X-PHONETIC-MIDDLE-NAME", "given2"), ("X-PHONETIC-LAST-NAME", "surname")];

/// The anniversaries vCard has lines for.
struct Anniversary {
    kind: &'static str,
    id: &'static str,
    date: &'static str,
    place: &'static str,
}
const ANNIVERSARIES: [Anniversary; 3] = [
    Anniversary { kind: "birth", id: "b", date: "BDAY", place: "BIRTHPLACE" },
    Anniversary { kind: "death", id: "d", date: "DEATHDATE", place: "DEATHPLACE" },
    // vCard has no property for where it was.
    Anniversary { kind: "wedding", id: "w", date: "ANNIVERSARY", place: "" },
];

/// A JSContact PartialDate for a vCard date (BDAY, DEATHDATE), with what of
/// it is known (RFC 6350 4.3.1: `1990`, `1990-04`, `--0405`, `--04`, `---05`).
fn partial_date(v: &str) -> Value {
    let v = v.split('T').next().unwrap_or(v);
    let (year, rest) = match v.strip_prefix("--") {
        Some(md) => (None, md.strip_prefix('-').map_or_else(|| md.replace('-', ""), |d| format!("  {d}"))),
        None => {
            let v = v.replace('-', "");
            (v.get(..4).map(String::from), v.get(4..).unwrap_or("").to_string())
        }
    };
    let mut x = json!({"@type": "PartialDate"});
    for (k, n) in [("year", year.as_deref()), ("month", rest.get(..2)), ("day", rest.get(2..4))] {
        if let Some(n) = n.and_then(|n| n.parse::<u64>().ok()) {
            x[k] = json!(n);
        }
    }
    x
}
fn vcard_date(d: &Value) -> Option<String> {
    if let Some(s) = d.as_str() {
        return Some(s.split('T').next().unwrap_or(s).replace('-', ""));
    }
    if let Some(t) = d["utc"].as_str() {
        return Some(t.split('T').next().unwrap_or(t).replace('-', ""));
    }
    let part = |k: &str, most: u64| d[k].as_u64().filter(|n| (1..=most).contains(n));
    Some(match (part("year", 9999), part("month", 12), part("day", 31)) {
        (Some(y), Some(m), Some(day)) => format!("{y:04}{m:02}{day:02}"),
        (Some(y), Some(m), None) => format!("{y:04}-{m:02}"),
        (Some(y), None, _) => format!("{y:04}"),
        (None, Some(m), Some(day)) => format!("--{m:02}{day:02}"),
        (None, Some(m), None) => format!("--{m:02}"),
        (None, None, Some(day)) => format!("---{day:02}"),
        (None, None, None) => return None,
    })
}
/// A BIRTHPLACE/DEATHPLACE (text, or a geo: URI) as a JSContact Address.
fn place_of(pr: &Prop) -> Value {
    if pr.param("VALUE").is_some_and(|v| v.eq_ignore_ascii_case("uri")) && pr.value.trim().starts_with("geo:") {
        json!({"@type": "Address", "coordinates": pr.value.trim()})
    } else {
        json!({"@type": "Address", "full": unescape(&pr.value)})
    }
}
fn place_prop(name: &str, place: &Value) -> Option<Prop> {
    if let Some(full) = place["full"].as_str().filter(|f| !f.trim().is_empty()) {
        return Some(p(name, escape(full)));
    }
    let geo = place["coordinates"].as_str().and_then(clean).filter(|g| g.starts_with("geo:"))?;
    Some(Prop { name: name.into(), params: vec![("VALUE".into(), "uri".into())], value: geo })
}

/// EMAIL or TEL lines with their values, in the order their ids count.
fn vcard_values<'a>(c: &'a Comp, name: &'a str) -> Vec<(String, &'a Prop)> {
    c.props_named(name).map(|x| (unescape(&x.value).trim().trim_start_matches("tel:").to_string(), x)).filter(|(v, _)| !v.is_empty()).collect()
}

/// TEL's TYPE values and the JSContact phone features they are (RFC 9555
/// §2.7.1).
const PHONE_FEATURES: [(&str, &str); 8] = [
    ("cell", "mobile"), ("voice", "voice"), ("text", "text"), ("fax", "fax"), ("pager", "pager"), ("video", "video"), ("textphone", "textphone"), ("main-number", "main-number"),
];

/// A line's TYPE values, lowercase.
fn types_of(pr: &Prop) -> Vec<String> {
    pr.params.iter().filter(|(k, _)| k.eq_ignore_ascii_case("TYPE")).flat_map(|(_, v)| v.split(',')).map(|t| t.trim().to_ascii_lowercase()).filter(|t| !t.is_empty()).collect()
}

/// The parameters of an EMAIL or TEL line for entry `x`: its contexts,
/// features and preference, with what JSContact doesn't say (TYPE=INTERNET,
/// X- parameters) from the line it was, `old`.
fn value_params(name: &str, x: &Value, old: Option<&Prop>) -> Vec<(String, String)> {
    let mut types: Vec<String> = type_param(x).into_iter().flat_map(|(_, t)| t.split(',').map(String::from).collect::<Vec<_>>()).collect();
    let phone = name == "TEL";
    if phone {
        let on = true_keys(&x["features"]);
        types.extend(PHONE_FEATURES.iter().filter(|(_, f)| on.iter().any(|o| o == f)).map(|(t, _)| t.to_ascii_uppercase()));
    }
    let had = old.map(types_of).unwrap_or_default();
    let pref = pref_param(x);
    // vCard 3.0's way of saying PREF=1.
    let pref_type = x["pref"] == 1 && had.iter().any(|t| t == "pref");
    for t in had {
        let said = matches!(t.as_str(), "work" | "home") || (phone && PHONE_FEATURES.iter().any(|(n, _)| *n == t)) || (t == "pref" && !pref_type);
        if !said {
            types.push(t.to_ascii_uppercase());
        }
    }
    let mut params: Vec<(String, String)> = vec![];
    if !types.is_empty() {
        params.push(("TYPE".into(), types.join(",")));
    }
    params.extend(pref.filter(|_| !pref_type));
    params.extend(old.into_iter().flat_map(|p| &p.params).filter(|(k, _)| k.to_ascii_uppercase().starts_with("X-")).cloned());
    params
}

/// The JSContact version cards are given in (RFC 9982). 1.0 cards are valid
/// 2.0 ones, so both are taken.
pub const CARD_VERSION: &str = "2.0";

/// Whether a card's `version` can be written.
pub fn takes_card_version(v: &Value) -> bool {
    matches!(v.as_str(), Some("1.0" | CARD_VERSION))
}

/// A vCard as a JSContact Card, with other languages' versions of its
/// lines as `localizations` (RFC 9553 2.7.1), and what only one of the two
/// has (src/dav/jscal/card_fields.rs).
pub fn to_jscontact(c: &Comp) -> Map<String, Value> {
    let base = without_variants(c);
    let mut o = card_json(&base);
    let mut local = Map::new();
    let mut count = 0;
    // Each language is read from the lines it can change, not the card.
    let small = localizable_only(c);
    let small_base = card_json(&without_variants(&small));
    for lang in variant_languages(c) {
        let patch = localization_patch(&small_base, &card_json(&localized_view(&small, &lang)));
        count += patch.len();
        if !patch.is_empty() && count <= MAX_LOCALIZED {
            local.insert(lang, Value::Object(patch));
        }
    }
    if !local.is_empty() {
        o.insert("localizations".into(), Value::Object(local));
    }
    card_fields::read_rest(c, &mut o);
    o
}

/// A vCard without other languages' versions of its lines as JSContact.
fn card_json(c: &Comp) -> Map<String, Value> {
    card_json_at(c, &mut Places::default())
}

/// `card_json`, noting which lines each entry is.
fn card_json_at(c: &Comp, places: &mut Places) -> Map<String, Value> {
    let mut o = Map::new();
    o.insert("@type".into(), json!("Card"));
    o.insert("version".into(), json!(CARD_VERSION));
    // RFC 9982 5: a vCard without a UID gets none made up here.
    if let Some(u) = c.prop("UID").map(|u| u.value.trim_start_matches("urn:uuid:")).filter(|u| !u.is_empty()) {
        o.insert("uid".into(), json!(u));
    }
    if let Some(k) = c.prop("KIND").or(c.prop("X-ADDRESSBOOKSERVER-KIND")) {
        o.insert("kind".into(), json!(k.value.to_ascii_lowercase()));
    }
    let fn_line = c.props_named("FN").find(|f| !is_phonetic(f));
    let full = fn_line.map(|f| unescape(&f.value)).unwrap_or_default();
    let mut components: Vec<Value> = vec![];
    let mut name = json!({"@type": "Name"});
    // The name, not a pronunciation of it (RFC 9554 4.6) nor another
    // language's version.
    let n_line = c.props_named("N").find(|n| !is_phonetic(n));
    if let Some(n) = n_line {
        let only = c.props_named("N").filter(|x| !is_phonetic(x)).count() == 1;
        let phon_line = phonetic_for(c, "N", n, only);
        let in_parts = Parts::of(c, parts::N, &[n]);
        let found = in_parts.get(n);
        let said = phon_line.map(|x| found.map_or(x.value.as_str().into(), |f| f.said(&x.value)));
        let said = said.as_deref();
        let n = found.map_or(n, |f| &f.line);
        match Order::of(n, Of::Name) {
            Some(order) => {
                order.read(n, said, Of::Name, &mut name);
                components = name["components"].as_array().cloned().unwrap_or_default();
            }
            None => components = name_components(&n.value, said),
        }
        if let Some(pl) = phon_line.filter(|_| components.iter().any(|x| x.get("phonetic").is_some())) {
            phonetic_of(pl, &mut name, "");
        }
        // Apple's vCard 3.0 lines for the given, middle and family names
        // (where no PHONETIC line says how the name is said): they win over
        // X-PHONETIC-N where another app changed or removed them since.
        if !phon_line.is_some_and(is_phonetic) {
            let x_n = phon_line.is_some();
            for (prop, kind) in APPLE_PHONETIC {
                let apple = c.prop(prop).map(|x| unescape(&x.value).trim().to_string()).filter(|v| !v.is_empty());
                let now = components.iter().filter(|x| x["kind"] == kind).filter_map(phonetic_text).collect::<Vec<_>>().join(" ");
                if apple.as_deref().unwrap_or("") == now || (apple.is_none() && !x_n) {
                    continue;
                }
                for x in components.iter_mut().filter(|x| x["kind"] == kind) {
                    if let Some(m) = x.as_object_mut() {
                        m.remove("phonetic");
                    }
                }
                if let (Some(ph), Some(x)) = (apple, components.iter_mut().find(|x| x["kind"] == kind)) {
                    x["phonetic"] = json!(ph);
                }
            }
        }
    }
    // A full name derived from the components (RFC 9554 4.4) is left for
    // the reader to derive (RFC 9555 2.3.1).
    if !(fn_line.is_some_and(is_derived) && !components.is_empty()) {
        name["full"] = json!(full);
    }
    name["components"] = Value::Array(components);
    if !name["components"].as_array().is_some_and(|c| c.iter().any(|x| x.get("phonetic").is_some())) {
        if let Some(m) = name.as_object_mut() {
            m.remove("phoneticSystem");
            m.remove("phoneticScript");
        }
    }
    o.insert("name".into(), name);
    for (name, key, ty, field, prefix) in [("EMAIL", "emails", "EmailAddress", "address", "e"), ("TEL", "phones", "Phone", "number", "t")] {
        let lines = vcard_values(c, name);
        let ids = entry_ids(&lines.iter().map(|l| l.1).collect::<Vec<_>>(), |i| format!("{prefix}{}", i + 1));
        let m: Map<String, Value> = lines
            .into_iter()
            .zip(ids)
            .map(|((v, line), id)| {
                places.note(c, key, &id, line);
                let mut e = json!({"@type": ty, field: v});
                let types = types_of(line);
                if let Some(ctx) = contexts_of(line) {
                    e["contexts"] = ctx;
                }
                let features: Map<String, Value> = PHONE_FEATURES.iter().filter(|(t, _)| name == "TEL" && types.iter().any(|x| x == t)).map(|(_, f)| (f.to_string(), json!(true))).collect();
                if !features.is_empty() {
                    e["features"] = Value::Object(features);
                }
                if let Some(pr) = line.param("PREF").and_then(|p| p.parse::<i64>().ok()).or(types.iter().any(|t| t == "pref").then_some(1)) {
                    e["pref"] = json!(pr);
                }
                if is_derived(line) {
                    e["vCardParams"] = json!({"derived": "true"});
                }
                if let Some(l) = label_of(c, line) {
                    e["label"] = json!(l);
                }
                (id, e)
            })
            .collect();
        if !m.is_empty() {
            o.insert(key.into(), Value::Object(m));
        }
    }
    // Addresses, each with its pronunciation (RFC 9554 4.6) if it has one.
    let main_adrs: Vec<&Prop> = c.props_named("ADR").filter(|a| !is_phonetic(a)).collect();
    let adr_ids = entry_ids(&main_adrs, |i| format!("a{}", i + 1));
    let in_parts = Parts::of(c, parts::ADR, &main_adrs);
    let mut adrs: Map<String, Value> = main_adrs
        .iter()
        .zip(adr_ids)
        .filter_map(|(&a, id)| {
            let fields = value_fields(&a.value);
            let get = |n: usize| fields.get(n).map(String::as_str).unwrap_or("");
            let phon_line = phonetic_for(c, "ADR", a, main_adrs.len() == 1);
            let phon = phon_line.map(|x| value_fields(&x.value)).unwrap_or_default();
            // RFC 9554's street number and name stand in for the street.
            let split_street = !get(10).is_empty() || !get(11).is_empty();
            let mut components = vec![];
            for &n in ADR_ORDER.iter() {
                if (n == 2 && split_street) || get(n).is_empty() {
                    continue;
                }
                let mut comp = json!({"kind": ADR_KINDS[n], "value": get(n)});
                if let Some(ph) = phon.get(n).filter(|p| !p.is_empty()) {
                    comp["phonetic"] = json!(ph);
                }
                components.push(comp);
            }
            let mut x = json!({"@type": "Address"});
            let joined = components.iter().filter_map(|c| c["value"].as_str()).collect::<Vec<_>>().join(", ");
            let found = in_parts.get(a);
            let said = phon_line.map(|l| found.map_or(l.value.as_str().into(), |f| f.said(&l.value)));
            let said = said.as_deref();
            if let Some(f) = found {
                components = parts::components(&f.line, said);
            }
            let line = found.map_or(a, |f| &f.line);
            if let Some(order) = Order::of(line, Of::Address) {
                order.read(line, said, Of::Address, &mut x);
                components = x["components"].as_array().cloned().unwrap_or_default();
            }
            let has_phonetic = components.iter().any(|x| x.get("phonetic").is_some());
            let label = a.param("LABEL").or(found.and_then(|f| f.line.param("X-LABEL"))).map(param_untext).filter(|l| !l.trim().is_empty());
            if components.is_empty() && label.is_none() {
                return None;
            }
            let full = label.or_else(|| comps::ordered_text(&x)).unwrap_or(joined);
            x["full"] = json!(full);
            if !components.is_empty() {
                x["components"] = Value::Array(components);
            }
            if let Some(cc) = a.param("CC") {
                x["countryCode"] = json!(cc.to_ascii_uppercase());
            }
            if let Some(g) = a.param("GEO") {
                x["coordinates"] = json!(g);
            }
            if let Some(tz) = a.param("TZ") {
                x["timeZone"] = json!(tz);
            }
            if let Some(ctx) = contexts_of(a) {
                x["contexts"] = ctx;
            }
            if let Some(pr) = a.param("PREF").and_then(|p| p.parse::<u64>().ok()) {
                x["pref"] = json!(pr);
            }
            if let Some(pl) = phon_line.filter(|_| has_phonetic) {
                phonetic_of(pl, &mut x, "");
            }
            mark_derived(a, &mut x);
            places.note(c, "addresses", &id, a);
            for l in phon_line.into_iter().chain(found.map(|f| f.own)) {
                places.note(c, "addresses", &id, l);
            }
            Some((id, x))
        })
        .collect();
    // Positions and time zones without an address (RFC 9555 2.8).
    let positions = card_fields::positions(c);
    let ids = entry_ids(&positions.iter().filter_map(|(_, l)| l.first().copied()).collect::<Vec<_>>(), |i| format!("g{}", i + 1));
    for ((x, lines), id) in positions.into_iter().zip(ids) {
        if !adrs.contains_key(&id) {
            lines.iter().for_each(|l| places.note(c, "addresses", &id, l));
            adrs.insert(id, x);
        }
    }
    if !adrs.is_empty() {
        o.insert("addresses".into(), Value::Object(adrs));
    }
    let main_orgs: Vec<&Prop> = c.props_named("ORG").filter(|x| !is_phonetic(x)).collect();
    let org_ids = entry_ids(&main_orgs, |i| format!("o{}", i + 1));
    let mut orgs = Map::new();
    for (org, id) in main_orgs.iter().copied().zip(&org_ids) {
        let parts: Vec<String> = split_escaped(&org.value, ';').into_iter().map(unescape).collect();
        // How it's said (an ORG;PHONETIC line, or Apple's X-PHONETIC-ORG),
        // which JSContact has no property for: vendor properties.
        let phon_line = phonetic_for(c, "ORG", org, main_orgs.len() == 1);
        let phon: Vec<String> = phon_line.map(|x| value_fields(&x.value)).unwrap_or_default();
        let ph = |i: usize| phon.get(i).filter(|p| !p.is_empty());
        let mut x = json!({"@type": "Organization", "name": parts.first().cloned().unwrap_or_default()});
        if let Some(p) = ph(0) {
            x[format!("{VENDOR}phonetic")] = json!(p);
        }
        let units: Vec<Value> = parts
            .iter()
            .enumerate()
            .skip(1)
            .filter(|(_, u)| !u.is_empty())
            .map(|(i, u)| {
                let mut unit = json!({"@type": "OrgUnit", "name": u});
                if let Some(p) = ph(i) {
                    unit[format!("{VENDOR}phonetic")] = json!(p);
                }
                unit
            })
            .collect();
        if !units.is_empty() {
            x["units"] = Value::Array(units);
        }
        if let Some(pl) = phon_line.filter(|_| phon.iter().any(|p| !p.is_empty())) {
            phonetic_of(pl, &mut x, VENDOR);
        }
        if let Some(ctx) = contexts_of(org) {
            x["contexts"] = ctx;
        }
        mark_derived(org, &mut x);
        places.note(c, "organizations", id, org);
        orgs.insert(id.clone(), x);
    }
    if !orgs.is_empty() {
        o.insert("organizations".into(), Value::Object(orgs));
    }
    // TITLE and ROLE (RFC 6350 6.6.1, 6.6.2), one in the organization's
    // group belonging to it (RFC 9555 2.2.6 `organizationId`).
    let mut org_groups: std::collections::HashMap<String, usize> = Default::default();
    for (i, g) in main_orgs.iter().enumerate().filter_map(|(i, o)| Some((i, o.group()?))) {
        org_groups.entry(g.to_ascii_lowercase()).or_insert(i);
    }
    let title_lines: Vec<&Prop> = c.props.iter().filter(|x| (x.is("TITLE") || x.is("ROLE")) && !is_phonetic(x) && !x.value.trim().is_empty()).collect();
    let title_ids = entry_ids(&title_lines, |i| format!("t{}", i + 1));
    let titles: Map<String, Value> = title_lines
        .into_iter()
        .zip(title_ids)
        .map(|(x, id)| {
            let mut t = json!({"@type": "Title", "name": unescape(&x.value)});
            if x.is("ROLE") {
                t["kind"] = json!("role");
            }
            if let Some(org) = x.group().and_then(|g| org_groups.get(&g.to_ascii_lowercase())) {
                t["organizationId"] = json!(org_ids[*org]);
            }
            mark_derived(x, &mut t);
            (id, t)
        })
        .collect();
    if !titles.is_empty() {
        o.insert("titles".into(), Value::Object(titles));
    }
    // NICKNAME (RFC 6350 6.2.3): each of a line's values a Nickname, the
    // first `n<line>` and the rest `n<line>-<j>`.
    let mut nicks = Map::new();
    let nick_lines: Vec<&Prop> = c.props_named("NICKNAME").filter(|x| !is_phonetic(x)).collect();
    let nick_ids = entry_ids(&nick_lines, |i| format!("n{}", i + 1));
    for (x, id) in nick_lines.into_iter().zip(nick_ids) {
        for (j, v) in split_escaped(&x.value, ',').into_iter().map(|v| unescape(v).trim().to_string()).filter(|v| !v.is_empty()).enumerate() {
            let mut n = json!({"@type": "Nickname", "name": v});
            if let Some(ctx) = contexts_of(x) {
                n["contexts"] = ctx;
            }
            if let Some(pr) = x.param("PREF").and_then(|p| p.parse::<u64>().ok()) {
                n["pref"] = json!(pr);
            }
            mark_derived(x, &mut n);
            nicks.insert(if j == 0 { id.clone() } else { format!("{id}-{}", j + 1) }, n);
        }
    }
    if !nicks.is_empty() {
        o.insert("nicknames".into(), Value::Object(nicks));
    }
    let note_lines: Vec<&Prop> = c.props_named("NOTE").collect();
    let note_ids = entry_ids(&note_lines, |i| format!("n{}", i + 1));
    let notes: Map<String, Value> = note_lines
        .into_iter()
        .zip(note_ids)
        .map(|(n, id)| {
            let mut x = json!({"@type": "Note", "note": unescape(&n.value)});
            mark_derived(n, &mut x);
            places.note(c, "notes", &id, n);
            (id, x)
        })
        .collect();
    if !notes.is_empty() {
        o.insert("notes".into(), Value::Object(notes));
    }
    // RFC 6474's places are their anniversaries', with a date or not.
    let mut ann = Map::new();
    let dates: Vec<_> = ANNIVERSARIES.iter().map(|a| (a, c.prop(a.date), Some(a.place).filter(|p| !p.is_empty()).and_then(|p| c.prop(p)))).filter(|(_, d, pl)| d.is_some() || pl.is_some()).collect();
    let ids = entry_ids(&dates.iter().filter_map(|(_, d, pl)| d.or(*pl)).collect::<Vec<_>>(), |i| dates[i].0.id.into());
    for ((a, date, place), id) in dates.iter().zip(ids) {
        let mut x = json!({"@type": "Anniversary", "kind": a.kind});
        if let Some(d) = date {
            x["date"] = partial_date(&d.value);
            places.note(c, "anniversaries", &id, d);
        }
        if let Some(pl) = place {
            x["place"] = place_of(pl);
            places.note(c, "anniversaries", &id, pl);
        }
        ann.insert(id, x);
    }
    if !ann.is_empty() {
        o.insert("anniversaries".into(), Value::Object(ann));
    }
    // RFC 9554 GRAMGENDER and PRONOUNS.
    let mut speak = Map::new();
    if let Some(g) = c.prop("GRAMGENDER") {
        speak.insert("grammaticalGender".into(), json!(g.value.trim().to_ascii_lowercase()));
    }
    let pronoun_lines: Vec<&Prop> = c.props_named("PRONOUNS").collect();
    let pronoun_ids = entry_ids(&pronoun_lines, |i| format!("k{}", i + 1));
    let pronouns: Map<String, Value> = pronoun_lines
        .into_iter()
        .zip(pronoun_ids)
        .map(|(pr, id)| {
            let mut x = json!({"@type": "Pronouns", "pronouns": unescape(&pr.value)});
            if let Some(n) = pr.param("PREF").and_then(|p| p.parse::<u64>().ok()) {
                x["pref"] = json!(n);
            }
            if let Some(ctx) = contexts_of(pr) {
                x["contexts"] = ctx;
            }
            mark_derived(pr, &mut x);
            (id, x)
        })
        .collect();
    if !pronouns.is_empty() {
        speak.insert("pronouns".into(), Value::Object(pronouns));
    }
    if !speak.is_empty() {
        speak.insert("@type".into(), json!("SpeakToAs"));
        o.insert("speakToAs".into(), Value::Object(speak));
    }
    // RFC 9554 SOCIALPROFILE and IMPP as online services.
    let mut online = Map::new();
    let online_lines: Vec<&Prop> = c.props_named("SOCIALPROFILE").chain(c.props_named("IMPP")).collect();
    let online_ids = entry_ids(&online_lines, |i| format!("s{}", i + 1));
    for (pr, id) in online_lines.into_iter().zip(online_ids) {
        let impp = pr.is("IMPP");
        let v = unescape(&pr.value).trim().to_string();
        if v.is_empty() {
            continue;
        }
        let mut x = json!({"@type": "OnlineService"});
        if !impp && pr.param("VALUE").is_some_and(|t| t.eq_ignore_ascii_case("text")) {
            x["user"] = json!(v);
        } else {
            x["uri"] = json!(v);
        }
        if let Some(st) = pr.param("SERVICE-TYPE") {
            x["service"] = json!(st);
        }
        if let Some(u) = pr.param("USERNAME") {
            x["user"] = json!(u);
        }
        if impp {
            x["vCardName"] = json!("impp");
        }
        if let Some(ctx) = contexts_of(pr) {
            x["contexts"] = ctx;
        }
        if let Some(n) = pr.param("PREF").and_then(|p| p.parse::<u64>().ok()) {
            x["pref"] = json!(n);
        }
        mark_derived(pr, &mut x);
        if let Some(l) = label_of(c, pr) {
            x["label"] = json!(l);
        }
        places.note(c, "onlineServices", &id, pr);
        online.insert(id, x);
    }
    if !online.is_empty() {
        o.insert("onlineServices".into(), Value::Object(online));
    }
    let lang_lines: Vec<&Prop> = c.props_named("LANG").filter(|l| !l.value.trim().is_empty()).collect();
    let lang_ids = entry_ids(&lang_lines, |i| format!("l{}", i + 1));
    let langs: Map<String, Value> = lang_lines
        .into_iter()
        .zip(lang_ids)
        .map(|(l, id)| {
            let mut x = json!({"@type": "LanguagePref", "language": l.value.trim()});
            if let Some(n) = l.param("PREF").and_then(|p| p.parse::<u64>().ok()) {
                x["pref"] = json!(n);
            }
            if let Some(ctx) = contexts_of(l) {
                x["contexts"] = ctx;
            }
            mark_derived(l, &mut x);
            places.note(c, "preferredLanguages", &id, l);
            (id, x)
        })
        .collect();
    if !langs.is_empty() {
        o.insert("preferredLanguages".into(), Value::Object(langs));
    }
    // URL and RFC 8605 CONTACT-URI as links.
    let mut links = Map::new();
    let link_lines: Vec<&Prop> = c.props_named("URL").chain(c.props_named("CONTACT-URI")).collect();
    let link_ids = entry_ids(&link_lines, |i| format!("k{}", i + 1));
    for (pr, id) in link_lines.into_iter().zip(link_ids) {
        let Some(uri) = clean(&unescape(&pr.value)) else { continue };
        let mut x = json!({"@type": "Link", "uri": uri});
        if pr.is("CONTACT-URI") {
            x["kind"] = json!("contact");
        }
        if let Some(ctx) = contexts_of(pr) {
            x["contexts"] = ctx;
        }
        if let Some(n) = pr.param("PREF").and_then(|p| p.parse::<u64>().ok()) {
            x["pref"] = json!(n);
        }
        mark_derived(pr, &mut x);
        if let Some(l) = label_of(c, pr) {
            x["label"] = json!(l);
        }
        places.note(c, "links", &id, pr);
        links.insert(id, x);
    }
    if !links.is_empty() {
        o.insert("links".into(), Value::Object(links));
    }
    if let Some(t) = c.prop("CREATED").and_then(|r| ical::parse_utc(&r.value.replace(['-', ':'], ""))) {
        o.insert("created".into(), json!(t.strftime("%Y-%m-%dT%H:%M:%SZ").to_string()));
    }
    card_fields::read(c, &mut o, places);
    let members: Map<String, Value> = c.props_named("MEMBER").chain(c.props_named("X-ADDRESSBOOKSERVER-MEMBER")).map(|m| (m.value.trim().to_string(), json!(true))).collect();
    if !members.is_empty() {
        o.insert("members".into(), Value::Object(members));
    }
    if let Some(t) = c.prop("REV").and_then(|r| ical::parse_utc(&r.value.replace(['-', ':'], ""))) {
        o.insert("updated".into(), json!(t.strftime("%Y-%m-%dT%H:%M:%SZ").to_string()));
    }
    o
}

/// Write JSContact properties onto a vCard (or a new one), keeping the
/// lines JSContact doesn't describe.
pub fn apply_jscontact(card: Option<&Comp>, o: &Map<String, Value>) -> Result<Comp, String> {
    write_card(card, o, None)
}

/// Make a card what `o`, its whole JSContact with a change merged in, says.
/// Lines whose part of it is as it was stay as they are, with whatever
/// JSContact can't say of them.
pub fn update_jscontact(card: &Comp, o: &Map<String, Value>) -> Result<Comp, String> {
    let was = Was::new(card);
    write_card(Some(card), &was.changed(o), Some(&was))
}

/// Whether a card has lines of the server's own with the parts of N or ADR.
pub fn has_parts(card: &Comp) -> bool {
    card.props.iter().any(parts::is_parts)
}

/// The server's own lines with the parts of N and ADR that a new version of
/// a card leaves out, where they're still true of it.
pub fn parts_left_out(old: &Comp, new: &Comp) -> Vec<Prop> {
    parts::left_out(old, new)
}

fn write_card(card: Option<&Comp>, o: &Map<String, Value>, was: Option<&Was>) -> Result<Comp, String> {
    let version = if needs_vcard4(o) { "4.0" } else { "3.0" };
    let mut c = card.cloned().unwrap_or_else(|| Comp { name: "VCARD".into(), props: vec![p("VERSION", version)], comps: vec![] });
    // RFC 9554's parameters (DERIVED, PHONETIC, SCRIPT, LABEL) and ALTID
    // are vCard 4.0's.
    let v4 = c.prop("VERSION").is_some_and(|v| v.value.trim().starts_with('4'));
    if c.prop("UID").is_none() {
        let uid = o.get("uid").and_then(|u| u.as_str()).map(String::from).unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
        c.props.push(p("UID", uid));
    }
    let set_all = |c: &mut Comp, name: &str, values: Vec<Prop>| {
        c.props.retain(|x| !x.is(name));
        c.props.extend(values);
    };
    // Labels go in groups of their own (`itemN.X-ABLabel`).
    let labels = Labeller { next: std::cell::Cell::new(next_item(&c)), old: card, used: Default::default() };
    let next_group = &labels.next;
    let mut unsaid = Unsaid::default();
    // An entry's lines, where it's still what they said.
    let kept = |key: &str, id: &str, x: &Value| was.and_then(|w| w.kept(key, id, x));
    // Apple's X-PHONETIC-* lines are written on vCard 3.0 cards, and on
    // 4.0 ones that had them, for the apps that read only those.
    let had_apple = |names: &[&str]| card.is_some_and(|c| c.props.iter().any(|x| names.iter().any(|n| x.is(n))));
    if let Some(n) = o.get("name") {
        let comps = n["components"].as_array().cloned().unwrap_or_default();
        let of_kind = |k: &'static str| kind_in(&comps, k);
        // N's fields: the values of a kind comma-separated, and the
        // pronunciations at the same places (RFC 9555 2.3.3).
        let field = |ks: &[&'static str]| ks.iter().flat_map(|k| of_kind(k)).filter_map(|x| x["value"].as_str()).map(|v| escape(v.trim())).collect::<Vec<_>>().join(",");
        let phon_field = |ks: &[&'static str]| {
            let v: Vec<String> = ks.iter().flat_map(|k| of_kind(k)).map(|x| phonetic_text(x).map(escape).unwrap_or_default()).collect();
            if v.iter().all(String::is_empty) { String::new() } else { v.join(",") }
        };
        // RFC 9554 2.1: the second surname and the generation have fields of
        // their own in 4.0 (in a line beside N in 3.0), and are in those
        // older apps read as well.
        let fields: [&[&'static str]; 7] = [&["surname", "surname2"], &["given"], &["given2"], &["title"], &["generation", "credential"], &["surname2"], &["generation"]];
        let fields = if fields[5..].iter().any(|f| !field(f).is_empty()) { &fields[..] } else { &fields[..5] };
        unsaid.fields(&["name"], n, &["full", "components", "phoneticSystem", "phoneticScript", "isOrdered", "defaultSeparator"]);
        let given_full = n["full"].as_str().filter(|f| !f.is_empty());
        let full = given_full.map(String::from).or_else(|| comps::ordered_text(n)).unwrap_or_else(|| n_value_of(&comps).1);
        let mut values: Vec<String> = fields.iter().map(|f| field(f)).collect();
        if values[0].is_empty() && values[1].is_empty() {
            match full.trim().rsplit_once(' ') {
                Some((g, s)) => (values[1], values[0]) = (escape(g), escape(s)),
                None => values[1] = escape(full.trim()),
            }
        }
        let main = comps::order_name(p("N", values[..if v4 { values.len() } else { 5 }].join(";")), n, v4);
        let in_parts = (!v4 && values.len() > 5).then(|| comps::order_name(p(parts::N, values.join(";")), n, false));
        set_all(&mut c, parts::N, in_parts.into_iter().collect());
        let old_fn_main = card.and_then(|c| c.props_named("FN").find(|f| !is_phonetic(f)));
        let old_fn = old_fn_main.filter(|f| is_derived(f));
        let old_n = card.and_then(|c| c.props_named("N").find(|f| !is_phonetic(f)));
        let fn_line = match (given_full, old_fn) {
            // The derived full name the card had: still so.
            (Some(f), Some(old)) if unescape(&old.value) == f => old.clone(),
            (Some(f), _) => p("FN", escape(f)),
            // Derived (RFC 9554 4.4); the card's own derivation is kept
            // while the name it came from is unchanged.
            (None, Some(old)) if old_n.is_some_and(|x| same_value(&x.value, &main.value) && comps::same_order(x, &main)) => old.clone(),
            (None, _) => {
                let mut pr = p("FN", escape(&full));
                if v4 && !full.is_empty() {
                    pr.params.push(("DERIVED".into(), "TRUE".into()));
                }
                pr
            }
        };
        // Other languages' versions stay (`localizations` below rewrites
        // them), paired with the name by the ALTID it had.
        let variants = |prop: &str, main: Option<&Prop>| -> Vec<Prop> {
            match (card, main) {
                (Some(c), Some(m)) => {
                    let flags = variant_flags(c);
                    let a = m.param("ALTID");
                    c.props.iter().zip(flags).filter(|(x, v)| *v && x.is(prop) && a.is_some() && x.param("ALTID") == a).map(|(x, _)| x.clone()).collect()
                }
                _ => vec![],
            }
        };
        let altid_of = |old: Option<&Prop>| old.and_then(|x| x.param("ALTID")).and_then(clean).unwrap_or_else(|| "1".into());
        let fn_variants = variants("FN", old_fn_main);
        let fn_line = if fn_variants.is_empty() { fn_line } else { with_param(&fn_line, "ALTID", Some(&altid_of(old_fn_main))) };
        set_all(&mut c, "FN", std::iter::once(fn_line).chain(fn_variants).collect());
        let phon_value = fields.iter().map(|f| phon_field(f)).collect::<Vec<_>>().join(";");
        let phon = phon_value.chars().any(|ch| ch != ';');
        let n_variants = variants("N", old_n);
        let mut main = main;
        if (v4 && phon) || !n_variants.is_empty() {
            main.params.push(("ALTID".into(), altid_of(old_n)));
        }
        let mut lines = vec![];
        if v4 && phon {
            // The pronunciation, paired by ALTID (RFC 9554 4.6).
            let mut params = vec![("ALTID".into(), altid_of(old_n))];
            params.extend(phonetic_params(n, "", true));
            lines.push(Prop { name: "N".into(), params, value: phon_value.clone() });
        }
        lines.insert(0, main);
        lines.extend(n_variants);
        set_all(&mut c, "N", lines);
        // vCard 3.0 has no PHONETIC: X-PHONETIC-N says all of it (system,
        // script, every field), and Apple's lines the given, middle and
        // family names.
        let x_n = (!v4 && phon).then(|| Prop { name: "X-PHONETIC-N".into(), params: phonetic_params(n, "", false), value: phon_value });
        set_all(&mut c, "X-PHONETIC-N", x_n.into_iter().collect());
        let apple = !v4 || had_apple(&APPLE_PHONETIC.map(|(n, _)| n));
        for (prop, kind) in APPLE_PHONETIC {
            let v: Vec<&str> = of_kind(kind).filter_map(phonetic_text).collect();
            let line = (apple && !v.is_empty()).then(|| p(prop, escape(&v.join(" "))));
            set_all(&mut c, prop, line.into_iter().collect());
        }
    }
    for (key, field, name, prefix) in [("emails", "address", "EMAIL", "e"), ("phones", "number", "TEL", "t")] {
        let Some(m) = o.get(key) else { continue };
        let lines = card.map(|c| vcard_values(c, name)).unwrap_or_default();
        // The line an entry was: the one with its value, else its id's.
        let line_of = |id: &str, value: &str| {
            let by_id = || match was {
                Some(w) => w.line(key, id),
                None => id.strip_prefix(prefix)?.parse::<usize>().ok()?.checked_sub(1).and_then(|i| lines.get(i)).map(|(_, p)| *p),
            };
            lines.iter().find(|(v, _)| v == value).map(|(_, p)| *p).or_else(by_id)
        };
        let known = [field, "contexts", "features", "pref", "label"];
        let known = if name == "TEL" { &known[..] } else { &[field, "contexts", "pref", "label"][..] };
        let mut v: Vec<(i64, &String, &str, &Value)> = vec![];
        for (id, e) in m.as_object().into_iter().flatten() {
            match e[field].as_str() {
                Some(value) => v.push((e["pref"].as_i64().unwrap_or(100), id, value, e)),
                None if e.is_null() => {}
                None => unsaid.entry(key, id, e),
            }
        }
        v.sort_by_key(|x| x.0);
        let mut props = vec![];
        for (_, id, val, e) in v {
            if let Some(line) = kept(key, id, e).and_then(|l| l.into_iter().next()) {
                labels.keep(&line);
                props.push(unsaid.tagged(line, key, id, e, known));
                continue;
            }
            let value = escape(val);
            let mut params = value_params(name, e, line_of(id, val));
            params.extend(derived_param(card, v4, name, &value, e));
            props.extend(labels.label(unsaid.tagged(Prop { name: name.into(), params, value }, key, id, e, known), e));
        }
        set_all(&mut c, name, props);
    }
    if let Some(a) = o.get("addresses") {
        let mut props = vec![];
        let known = ["full", "components", "countryCode", "coordinates", "timeZone", "contexts", "pref", "phoneticSystem", "phoneticScript", "isOrdered", "defaultSeparator"];
        // Lines that stay keep their pairing.
        let mut taken: Vec<String> = card.filter(|_| was.is_some()).into_iter().flat_map(|c| c.props_named("ADR").chain(c.props_named(parts::ADR))).filter_map(|l| l.param("ALTID").or(l.param("X-ALTID"))).map(String::from).collect();
        for (index, (id, x)) in a.as_object().into_iter().flatten().enumerate() {
            if let Some(mut lines) = kept("addresses", id, x).filter(|l| !l.is_empty()) {
                let main = lines.remove(0);
                labels.keep(&main);
                props.push(unsaid.tagged(main, "addresses", id, x, &known));
                props.extend(lines);
                continue;
            }
            let mut fields: Vec<String> = vec![String::new(); 18];
            // Each field's pronunciation (RFC 9555 2.3.2).
            let mut phon: Vec<String> = vec![String::new(); 18];
            let comps = x["components"].as_array().cloned().unwrap_or_default();
            for comp in comps.iter().filter(|c| c["kind"].as_str() != Some("separator")) {
                let (Some(kind), Some(val)) = (comp["kind"].as_str(), comp["value"].as_str()) else { continue };
                // Street parts go to RFC 9554's fields; a 3.0 card folds
                // them into the street below.
                let n = match kind {
                    "postOfficeBox" => 0,
                    "locality" => 3,
                    "region" => 4,
                    "postcode" => 5,
                    "country" => 6,
                    "room" => 7,
                    "apartment" => 8,
                    "floor" => 9,
                    "number" => 10,
                    "name" => 11,
                    "building" => 12,
                    "block" => 13,
                    "subdistrict" => 14,
                    "district" => 15,
                    "landmark" => 16,
                    "direction" => 17,
                    _ => continue,
                };
                let f = &mut fields[n];
                if !f.is_empty() {
                    f.push(' ');
                }
                f.push_str(val.trim());
                if let Some(ph) = phonetic_text(comp) {
                    let f = &mut phon[n];
                    if !f.is_empty() {
                        f.push(' ');
                    }
                    f.push_str(ph);
                }
            }
            let full = x["full"].as_str().map(str::trim).filter(|f| !f.is_empty()).map(String::from);
            let has_parts = fields.iter().any(|f| !f.is_empty());
            if !has_parts {
                let Some(f) = &full else {
                    let mut lines = card_fields::position_lines(x, v4);
                    if lines.is_empty() {
                        if !x.is_null() {
                            unsaid.entry("addresses", id, x);
                        }
                        continue;
                    }
                    let main = lines.remove(0);
                    props.push(unsaid.tagged(main, "addresses", id, x, &known));
                    props.extend(lines);
                    continue;
                };
                fields[2] = f.clone();
            } else {
                // The street, for apps that read only the first seven.
                let street = |f: &[String]| [10, 11, 12, 13, 7, 8, 9, 16, 17].iter().map(|&n| f[n].as_str()).filter(|s| !s.is_empty()).collect::<Vec<_>>().join(" ");
                fields[2] = street(&fields);
                phon[2] = street(&phon);
                if !fields[14].is_empty() || !fields[15].is_empty() {
                    let d: Vec<&str> = [14, 15].iter().map(|&n| fields[n].as_str()).filter(|s| !s.is_empty()).collect();
                    if fields[3].is_empty() {
                        fields[3] = d.join(", ");
                    }
                }
            }
            let n = if v4 && fields[7..].iter().any(|f| !f.is_empty()) { 18 } else { 7 };
            let text = |f: &[String]| f[..n].iter().map(|f| escape(f)).collect::<Vec<_>>().join(";");
            let in_parts = (!v4).then(|| parts::address(x)).flatten();
            let (value, said, order) = match (&in_parts, comps::ordered_address(x, v4)) {
                (Some(a), _) => (a.value.clone(), a.said.clone(), None),
                (None, Some((value, said, order))) => (value, said, Some(order)),
                (None, None) => (text(&fields), text(&phon), None),
            };
            // The pronunciation, paired by ALTID (RFC 9554 4.6); in vCard
            // 3.0, an X-PHONETIC-ADR paired by X-ALTID, as are the parts.
            let has_phonetic = has_parts && phon.iter().any(|f| !f.is_empty());
            let altid = (has_phonetic || in_parts.is_some()).then(|| {
                let altid = (index + 1..).map(|n| n.to_string()).find(|n| !taken.contains(n)).unwrap_or_default();
                taken.push(altid.clone());
                (altid_name(v4).to_string(), altid)
            });
            let phonetic = altid.clone().filter(|_| has_phonetic).map(|altid| {
                let mut params = vec![altid];
                params.extend(phonetic_params(x, "", v4));
                let name = if v4 { "ADR" } else { "X-PHONETIC-ADR" };
                Prop { name: name.into(), params, value: said }
            });
            let in_parts = in_parts.map(|a| {
                let mut line = a.line;
                line.params.splice(0..0, altid.clone());
                if let Some(f) = full.as_ref().filter(|_| !was.is_some_and(|w| w.derived_full(id, x))) {
                    line.params.push(("X-LABEL".into(), param_text(f)));
                }
                line
            });
            let mut params: Vec<(String, String)> = altid.into_iter().collect();
            params.extend(order);
            if let Some(f) = full.as_ref().filter(|_| v4 && has_parts) {
                params.push(("LABEL".into(), param_text(f)));
            }
            params.extend(type_param(x));
            params.extend(pref_param(x));
            if let Some(cc) = x["countryCode"].as_str().filter(|c| c.len() == 2 && c.bytes().all(|b| b.is_ascii_alphabetic())) {
                params.push(("CC".into(), cc.to_ascii_uppercase()));
            }
            if let Some(g) = x["coordinates"].as_str().and_then(clean).filter(|g| g.starts_with("geo:")) {
                params.push(("GEO".into(), param_text(&g)));
            }
            if let Some(tz) = x["timeZone"].as_str().and_then(clean) {
                params.push(("TZ".into(), param_text(&tz)));
            }
            params.extend(derived_param(card, v4, "ADR", &value, x));
            props.push(unsaid.tagged(Prop { name: "ADR".into(), params, value }, "addresses", id, x, &known));
            props.extend(phonetic);
            props.extend(in_parts);
        }
        // Positions and zones read as addresses are in `props` again.
        c.props.retain(|x| !card_fields::is_position(x));
        let (x_adr, props): (Vec<Prop>, Vec<Prop>) = props.into_iter().partition(|x| x.is("X-PHONETIC-ADR"));
        let (in_parts, props): (Vec<Prop>, Vec<Prop>) = props.into_iter().partition(parts::is_parts);
        set_all(&mut c, "ADR", props);
        set_all(&mut c, "X-PHONETIC-ADR", x_adr);
        set_all(&mut c, parts::ADR, in_parts);
    }
    if let Some(org) = o.get("organizations") {
        let ph_key = format!("{VENDOR}phonetic");
        let ph_keys = [ph_key.clone(), format!("{VENDOR}phoneticSystem"), format!("{VENDOR}phoneticScript")];
        let known: Vec<&str> = ["name", "units", "contexts"].into_iter().chain(ph_keys.iter().map(String::as_str)).collect();
        let old_orgs: Vec<&Prop> = card.map(|c| c.props_named("ORG").filter(|x| !is_phonetic(x)).collect()).unwrap_or_default();
        let taken: Vec<&str> = old_orgs.iter().filter_map(|x| x.param("ALTID").or(x.param("X-ALTID"))).collect();
        let entries: Vec<(&String, &Value)> = org.as_object().into_iter().flatten().filter(|(_, x)| !x.is_null()).collect();
        // Apple's line has no pairing: it's about the only organization.
        let only = entries.len() == 1;
        let (mut props, mut x_org) = (vec![], vec![]);
        for (index, (id, x)) in entries.into_iter().enumerate() {
            let units: Vec<&Value> = x["units"].as_array().into_iter().flatten().filter(|u| u["name"].is_string()).collect();
            let mut parts = vec![escape(x["name"].as_str().unwrap_or(""))];
            parts.extend(units.iter().filter_map(|u| u["name"].as_str()).map(escape));
            let value = parts.join(";");
            let old_org = match was {
                Some(w) => w.line("organizations", id),
                None => old_orgs.get(index).copied(),
            };
            let mut params: Vec<(String, String)> = type_param(x).into_iter().collect();
            params.extend(derived_param(card, v4, "ORG", &value, x));
            let mut main = Prop { name: "ORG".into(), params, value };
            // Unchanged, with whatever else the line says.
            if let Some(line) = kept("organizations", id, x).and_then(|l| l.into_iter().next()) {
                main = line;
            }
            main = unsaid.tagged(main, "organizations", id, x, &known);
            // How it's said, from the vendor properties; an app that doesn't
            // know them leaves them out, so the card's own pronunciation
            // stays while the organization is the same.
            let mentioned = ph_keys.iter().any(|k| x.get(k).is_some()) || units.iter().any(|u| u.get(&ph_key).is_some());
            let said_by = card.zip(old_org).and_then(|(c, old)| phonetic_for(c, "ORG", old, old_orgs.len() == 1));
            match old_org {
                Some(old) if same_value(&old.value, &main.value) && (!mentioned || kept("organizations", id, x).is_some()) => {
                    if let Some(a) = old.param("ALTID") {
                        main = with_param(&main, "ALTID", Some(a));
                    }
                    props.push(main);
                    let (apple, own): (Vec<Prop>, Vec<Prop>) = said_by.cloned().into_iter().partition(|l| l.is("X-PHONETIC-ORG"));
                    props.extend(own);
                    x_org.extend(apple);
                }
                _ => {
                    let text = |v: &Value| v[&ph_key].as_str().and_then(clean).map(|t| escape(&t)).unwrap_or_default();
                    let mut phon: Vec<String> = std::iter::once(text(x)).chain(units.iter().map(|u| text(u))).collect();
                    while phon.len() > 1 && phon.last().is_some_and(String::is_empty) {
                        phon.pop();
                    }
                    let said = phon.iter().any(|f| !f.is_empty());
                    // Paired by ALTID (RFC 9554 4.6), or X-ALTID in 3.0 where
                    // there's more than one.
                    let altid = old_org.and_then(|o| o.param(altid_name(v4))).and_then(clean).unwrap_or_else(|| (index + 1..).map(|n| n.to_string()).find(|n| !taken.contains(&n.as_str())).unwrap_or_default());
                    if said && (v4 || !only) {
                        main = with_param(&main, altid_name(v4), Some(&altid));
                    }
                    props.push(main);
                    if said && v4 {
                        let mut params = vec![("ALTID".into(), altid.clone())];
                        params.extend(phonetic_params(x, VENDOR, true));
                        props.push(Prop { name: "ORG".into(), params, value: phon.join(";") });
                    }
                    // Apple's line, in vCard 3.0 and where the card had it.
                    if said && (!v4 || (only && had_apple(&["X-PHONETIC-ORG"]))) {
                        let mut params = if only { vec![] } else { vec![("X-ALTID".to_string(), altid)] };
                        params.extend(phonetic_params(x, VENDOR, false));
                        x_org.push(Prop { name: "X-PHONETIC-ORG".into(), params, value: phon.join(";") });
                    }
                }
            }
        }
        set_all(&mut c, "ORG", props);
        set_all(&mut c, "X-PHONETIC-ORG", x_org);
    }
    if let Some(t) = o.get("titles") {
        // The organization a title belongs to (`organizationId`) shares a
        // group with it (RFC 9555 2.2.6).
        let orgs: Vec<usize> = (0..c.props.len()).filter(|i| c.props[*i].is("ORG") && !is_phonetic(&c.props[*i])).collect();
        let org_ids: Vec<String> = match o.get("organizations").and_then(Value::as_object) {
            Some(m) => m.iter().filter(|(_, x)| !x.is_null()).map(|(id, _)| id.clone()).collect(),
            None => entry_ids(&orgs.iter().map(|i| &c.props[*i]).collect::<Vec<_>>(), |i| format!("o{}", i + 1)),
        };
        let old_orgs: Vec<&Prop> = card.map(|k| k.props_named("ORG").filter(|x| !is_phonetic(x)).collect()).unwrap_or_default();
        let org_index: std::collections::HashMap<&str, usize> = org_ids.iter().enumerate().take(orgs.len()).map(|(i, id)| (id.as_str(), i)).collect();
        let mut lines: Vec<(Prop, Option<usize>)> = vec![];
        for (id, x) in t.as_object().into_iter().flatten() {
            let Some(name) = x["name"].as_str().and_then(clean) else {
                if !x.is_null() {
                    unsaid.entry("titles", id, x);
                }
                continue;
            };
            let prop = if x["kind"].as_str() == Some("role") { "ROLE" } else { "TITLE" };
            let value = escape(&name);
            let line = Prop { name: prop.into(), params: derived_param(card, v4, prop, &value, x).into_iter().collect(), value };
            let org = x["organizationId"].as_str().and_then(|o| org_index.get(o)).copied();
            let known = ["name", "kind", if org.is_some() { "organizationId" } else { "name" }];
            lines.push((unsaid.tagged(line, "titles", id, x, &known), org));
        }
        // The organization's group, else the one it had (where nothing else
        // took it since), else a new one.
        let mut groups: Vec<Option<String>> = vec![None; orgs.len()];
        let mut taken: std::collections::HashSet<String> = c.props.iter().filter(|x| !x.is("TITLE") && !x.is("ROLE")).filter_map(|x| x.group()).map(str::to_ascii_lowercase).collect();
        for org in lines.iter().filter_map(|(_, org)| *org) {
            if groups[org].is_some() {
                continue;
            }
            let had = match was {
                Some(w) => w.line("organizations", &org_ids[org]),
                None => old_orgs.get(org).copied(),
            };
            let had = had.and_then(Prop::group).filter(|g| !taken.contains(&g.to_ascii_lowercase()));
            let g = c.props[orgs[org]].group().or(had).map(String::from).unwrap_or_else(|| {
                let n = next_group.get();
                next_group.set(n + 1);
                format!("item{n}")
            });
            c.props[orgs[org]].name = format!("{g}.ORG");
            taken.insert(g.to_ascii_lowercase());
            groups[org] = Some(g);
        }
        let lines = lines.into_iter().map(|(line, org)| match org.and_then(|o| groups[o].as_ref()) {
            Some(g) => Prop { name: format!("{g}.{}", line.name), ..line },
            None => line,
        });
        let (titles, roles): (Vec<Prop>, Vec<Prop>) = lines.partition(|x| x.is("TITLE"));
        set_all(&mut c, "TITLE", titles);
        set_all(&mut c, "ROLE", roles);
    }
    if let Some(n) = o.get("nicknames") {
        // One line for each run of nicknames with the same TYPE and PREF.
        let mut lines: Vec<Prop> = vec![];
        for (id, x) in n.as_object().into_iter().flatten() {
            let Some(name) = x["name"].as_str().and_then(clean) else {
                if !x.is_null() {
                    unsaid.entry("nicknames", id, x);
                }
                continue;
            };
            let params: Vec<(String, String)> = type_param(x).into_iter().chain(pref_param(x)).collect();
            // One with more to it has a line of its own.
            let own = unsaid.tagged(p("NICKNAME", ""), "nicknames", id, x, &["name", "contexts", "pref"]).params;
            match lines.last_mut() {
                Some(last) if own.is_empty() && last.params.iter().filter(|(k, _)| k != "DERIVED").eq(params.iter()) => {
                    last.value = format!("{},{}", last.value, escape(&name));
                }
                _ => {
                    let value = escape(&name);
                    let mut params = params;
                    params.extend(own);
                    params.extend(derived_param(card, v4, "NICKNAME", &value, x));
                    lines.push(Prop { name: "NICKNAME".into(), params, value });
                }
            }
        }
        set_all(&mut c, "NICKNAME", lines);
    }
    if let Some(n) = o.get("notes") {
        let mut props = vec![];
        for (id, x) in n.as_object().into_iter().flatten() {
            let line = match (kept("notes", id, x).and_then(|l| l.into_iter().next()), x["note"].as_str()) {
                (Some(line), _) => line,
                (None, Some(t)) => {
                    let value = escape(t);
                    Prop { name: "NOTE".into(), params: derived_param(card, v4, "NOTE", &value, x).into_iter().collect(), value }
                }
                (None, None) => {
                    if !x.is_null() {
                        unsaid.entry("notes", id, x);
                    }
                    continue;
                }
            };
            props.push(unsaid.tagged(line, "notes", id, x, &["note"]));
        }
        set_all(&mut c, "NOTE", props);
    }
    if let Some(a) = o.get("anniversaries") {
        let mut lines: Vec<Prop> = vec![];
        for (id, x) in a.as_object().into_iter().flatten().filter(|(_, x)| !x.is_null()) {
            let own = ANNIVERSARIES.iter().find(|k| x["kind"].as_str() == Some(k.kind)).filter(|k| !lines.iter().any(|l| l.is(k.date) || l.is(k.place)));
            let said = own.map(|k| {
                kept("anniversaries", id, x).unwrap_or_else(|| {
                    let place = Some(k.place).filter(|p| !p.is_empty()).and_then(|p| place_prop(p, &x["place"]));
                    vcard_date(&x["date"]).map(|d| p(k.date, d)).into_iter().chain(place).collect()
                })
            });
            // Another kind, a second birthday, or nothing vCard can say.
            let Some((k, mut said)) = own.zip(said).filter(|(_, l)| !l.is_empty()) else {
                unsaid.entry("anniversaries", id, x);
                continue;
            };
            let id = &card_fields::safe_id(id);
            let mut more = unsaid.fields(&["anniversaries", id, "date"], &x["date"], &["year", "month", "day", "utc"]);
            more |= unsaid.fields(&["anniversaries", id, "place"], if k.place.is_empty() { &Value::Null } else { &x["place"] }, &["full", "coordinates"]);
            more |= unsaid.fields(&["anniversaries", id], x, if k.place.is_empty() { &["kind", "date"] } else { &["kind", "date", "place"] });
            if more {
                said[0] = with_param(&said[0], "PROP-ID", Some(id));
            }
            lines.extend(said);
        }
        for k in &ANNIVERSARIES {
            set_all(&mut c, k.date, vec![]);
            if !k.place.is_empty() {
                set_all(&mut c, k.place, vec![]);
            }
        }
        c.props.extend(lines);
    }
    if let Some(s) = o.get("speakToAs") {
        let g = s["grammaticalGender"].as_str().filter(|g| matches!(*g, "animate" | "common" | "feminine" | "inanimate" | "masculine" | "neuter"));
        unsaid.fields(&["speakToAs"], s, &["grammaticalGender", "pronouns"]);
        set_all(&mut c, "GRAMGENDER", g.map(|g| vec![p("GRAMGENDER", g.to_ascii_uppercase())]).unwrap_or_default());
        let props = s["pronouns"]
            .as_object()
            .into_iter()
            .flatten()
            .filter_map(|(id, x)| {
                let value = escape(x["pronouns"].as_str().filter(|v| !v.trim().is_empty())?);
                let params = type_param(x).into_iter().chain(pref_param(x)).chain(derived_param(card, v4, "PRONOUNS", &value, x)).collect();
                Some(unsaid.tagged(Prop { name: "PRONOUNS".into(), params, value }, "speakToAs/pronouns", id, x, &["pronouns", "contexts", "pref"]))
            })
            .collect();
        set_all(&mut c, "PRONOUNS", props);
    }
    if let Some(v) = o.get("onlineServices") {
        let (mut social, mut impp) = (vec![], vec![]);
        for (id, x) in v.as_object().into_iter().flatten() {
            let known = ["uri", "service", "contexts", "pref", "label", "vCardName", "user"];
            let known = if x["vCardName"] == "impp" { &known[..6] } else { &known[..] };
            if let Some(line) = kept("onlineServices", id, x).and_then(|l| l.into_iter().next()) {
                labels.keep(&line);
                let line = unsaid.tagged(line, "onlineServices", id, x, known);
                if line.is("IMPP") { &mut impp } else { &mut social }.push(line);
                continue;
            }
            let mut params: Vec<(String, String)> = vec![];
            params.extend(type_param(x));
            params.extend(pref_param(x));
            if let Some(st) = x["service"].as_str().and_then(clean) {
                params.push(("SERVICE-TYPE".into(), param_text(&st)));
            }
            let uri = x["uri"].as_str().and_then(clean);
            let user = x["user"].as_str().and_then(clean);
            if x["vCardName"].as_str() == Some("impp") {
                if let Some(u) = uri {
                    params.extend(derived_param(card, v4, "IMPP", &u, x));
                    impp.extend(labels.label(unsaid.tagged(Prop { name: "IMPP".into(), params, value: u }, "onlineServices", id, x, known), x));
                }
                continue;
            }
            match (uri, user) {
                (Some(u), user) => {
                    if let Some(n) = user {
                        params.push(("USERNAME".into(), param_text(&n)));
                    }
                    params.extend(derived_param(card, v4, "SOCIALPROFILE", &u, x));
                    social.extend(labels.label(unsaid.tagged(Prop { name: "SOCIALPROFILE".into(), params, value: u }, "onlineServices", id, x, known), x));
                }
                (None, Some(n)) => {
                    params.insert(0, ("VALUE".into(), "text".into()));
                    let value = escape(&n);
                    params.extend(derived_param(card, v4, "SOCIALPROFILE", &value, x));
                    social.extend(labels.label(unsaid.tagged(Prop { name: "SOCIALPROFILE".into(), params, value }, "onlineServices", id, x, known), x));
                }
                _ if x.is_null() => {}
                _ => unsaid.entry("onlineServices", id, x),
            }
        }
        set_all(&mut c, "SOCIALPROFILE", social);
        set_all(&mut c, "IMPP", impp);
    }
    if let Some(v) = o.get("preferredLanguages") {
        let props = v
            .as_object()
            .into_iter()
            .flatten()
            .filter_map(|(id, x)| {
                let l = x["language"].as_str().filter(|l| !l.is_empty() && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))?;
                let line = kept("preferredLanguages", id, x).and_then(|l| l.into_iter().next()).unwrap_or_else(|| {
                    let params = type_param(x).into_iter().chain(pref_param(x)).chain(derived_param(card, v4, "LANG", l, x)).collect();
                    Prop { name: "LANG".into(), params, value: l.into() }
                });
                Some(unsaid.tagged(line, "preferredLanguages", id, x, &["language", "contexts", "pref"]))
            })
            .collect();
        set_all(&mut c, "LANG", props);
    }
    if let Some(v) = o.get("links") {
        let (mut urls, mut contact) = (vec![], vec![]);
        for (id, x) in v.as_object().into_iter().flatten() {
            let Some(uri) = x["uri"].as_str().and_then(clean) else {
                if !x.is_null() {
                    unsaid.entry("links", id, x);
                }
                continue;
            };
            let name = if x["kind"].as_str() == Some("contact") { "CONTACT-URI" } else { "URL" };
            let known = ["uri", "contexts", "pref", "label", "kind"];
            let known = if name == "URL" { &known[..4] } else { &known[..] };
            let lines = match kept("links", id, x).and_then(|l| l.into_iter().next()) {
                Some(line) => {
                    labels.keep(&line);
                    vec![unsaid.tagged(line, "links", id, x, known)]
                }
                None => {
                    let params: Vec<(String, String)> = type_param(x).into_iter().chain(pref_param(x)).chain(derived_param(card, v4, name, &uri, x)).collect();
                    labels.label(unsaid.tagged(Prop { name: name.into(), params, value: uri }, "links", id, x, known), x)
                }
            };
            if name == "CONTACT-URI" {
                contact.extend(lines);
            } else {
                urls.extend(lines);
            }
        }
        set_all(&mut c, "URL", urls);
        set_all(&mut c, "CONTACT-URI", contact);
    }
    if c.prop("CREATED").is_none() && card.is_none() {
        let when = o.get("created").and_then(|v| v.as_str()).and_then(parse_rfc3339).unwrap_or_else(Utc::now);
        c.props.push(p("CREATED", ical::fmt_utc(when)));
    } else if let Some(when) = o.get("created").filter(|_| was.is_some()).and_then(Value::as_str).and_then(parse_rfc3339) {
        set_all(&mut c, "CREATED", vec![p("CREATED", ical::fmt_utc(when))]);
    }
    let members = o.get("members").filter(|m| !m.is_null());
    if o.contains_key("kind") || members.is_some() {
        let kind = match o.get("kind").and_then(Value::as_str).map(str::trim) {
            _ if members.is_some() => "group",
            Some(k) if valid_token(k) => k,
            _ => "",
        };
        set_all(&mut c, "KIND", vec![]);
        set_all(&mut c, "X-ADDRESSBOOKSERVER-KIND", vec![]);
        // vCard 3.0 has groups only as Apple's address book makes them.
        let name = if kind == "group" && !v4 { "X-ADDRESSBOOKSERVER-KIND" } else { "KIND" };
        c.props.extend((!kind.is_empty() && kind != "individual").then(|| p(name, kind)));
    }
    if o.contains_key("members") {
        set_all(&mut c, "MEMBER", vec![]);
        let name = if v4 { "MEMBER" } else { "X-ADDRESSBOOKSERVER-MEMBER" };
        // By uid: a bare one is a UUID.
        let uri = |m: &str| if m.contains(':') { clean(m) } else { clean(m).map(|m| format!("urn:uuid:{m}")) };
        let lines = members.map(true_keys).unwrap_or_default().iter().filter_map(|m| uri(m)).map(|m| p(name, m)).collect();
        set_all(&mut c, "X-ADDRESSBOOKSERVER-MEMBER", lines);
    }
    if c.prop("FN").is_none() {
        c.props.push(p("FN", ""));
    }
    if let Some(loc) = o.get("localizations") {
        if v4 {
            write_localizations(&mut c, card, o, loc)?;
        }
        // vCard 3.0 has no other languages' versions, and 4.0 none of some
        // properties.
        for (lang, patch) in loc.as_object().into_iter().flatten() {
            for (path, v) in patch.as_object().into_iter().flatten() {
                let key = path.split('/').next().unwrap_or("");
                if !v4 || !LOCALIZABLE.iter().any(|(k, _)| *k == key) {
                    unsaid.fields(&["localizations", lang], &json!({ path.as_str(): v }), &[]);
                }
            }
        }
    }
    card_fields::write(&mut c, was, v4, o, &labels, unsaid)?;
    parts::drop_stale(&mut c);
    drop_orphan_labels(&mut c);
    set_all(&mut c, "REV", vec![p("REV", ical::fmt_utc(Utc::now()))]);
    Ok(c)
}

#[cfg(test)]
#[path = "jscal_tests.rs"]
mod jscal_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_roundtrip() {
        let text = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VEVENT\r\nUID:e1\r\nDTSTAMP:20260101T000000Z\r\nDTSTART;TZID=Europe/Berlin:20261201T090000\r\nDURATION:PT1H30M\r\nSUMMARY:Stand-up\\, daily\r\nRRULE:FREQ=WEEKLY;BYDAY=MO,WE;COUNT=10\r\nEXDATE;TZID=Europe/Berlin:20261202T090000\r\nX-KEEP:yes\r\nORGANIZER;CN=Bob:mailto:bob@x.test\r\nATTENDEE;PARTSTAT=ACCEPTED:mailto:amy@x.test\r\nBEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT15M\r\nEND:VALARM\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        let cal = ical::parse(text).unwrap();
        let o = to_jscalendar(&cal).unwrap();
        assert_eq!(o["title"], "Stand-up, daily");
        assert_eq!(o["start"], "2026-12-01T09:00:00");
        assert_eq!(o["timeZone"], "Europe/Berlin");
        assert_eq!(o["duration"], "PT1H30M");
        assert_eq!(o["recurrenceRules"][0]["byDay"][1]["day"], "we");
        assert_eq!(o["recurrenceOverrides"]["2026-12-02T09:00:00"]["excluded"], true);
        assert_eq!(o["participants"]["p1"]["participationStatus"], "accepted");
        assert_eq!(o["alerts"]["a1"]["trigger"]["offset"], "-PT15M");
        let mut patch = o.clone();
        patch.insert("title".into(), json!("Sync"));
        let new = apply_jscalendar(Some(&cal), &patch).unwrap();
        let out = ical::serialize(&new);
        assert!(out.contains("SUMMARY:Sync") && out.contains("X-KEEP:yes") && out.contains("RRULE:FREQ=WEEKLY") && out.contains("EXDATE;TZID=Europe/Berlin:20261202T090000"), "{out}");
        assert!(ical::validate_calendar(&new, &[]).is_ok());
        assert_eq!(to_jscalendar(&new).unwrap()["recurrenceOverrides"], o["recurrenceOverrides"]);
        let o2 = json!({"@type": "Event", "title": "Lunch", "start": "2026-12-03T12:00:00", "timeZone": "Etc/UTC", "duration": "PT1H",
            "recurrenceOverrides": {"2026-12-10T12:00:00": {"excluded": true}, "2026-12-17T12:00:00": {"title": "Late lunch", "start": "2026-12-17T13:00:00"}},
            "recurrenceRules": [{"frequency": "weekly"}]});
        let made = apply_jscalendar(None, o2.as_object().unwrap()).unwrap();
        let s = ical::serialize(&made);
        assert!(s.contains("DTSTART:20261203T120000Z") && s.contains("EXDATE:20261210T120000Z") && s.contains("RECURRENCE-ID:20261217T120000Z"), "{s}");
        assert!(ical::validate_calendar(&made, &[]).is_ok(), "{s}");
    }

    #[test]
    fn event_extra_fields() {
        let text = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VEVENT\r\nUID:e2\r\nDTSTAMP:20260101T000000Z\r\nDTSTART:20261201T090000Z\r\nDURATION:PT1H\r\nSUMMARY:Review\r\nDESCRIPTION:Plain\r\nSTYLED-DESCRIPTION;VALUE=TEXT;FMTTYPE=text/html:<p>Rich</p>\r\nPRIORITY:2\r\nCATEGORIES:work,a\\,b\r\nRELATED-TO;RELTYPE=PARENT:p-uid\r\nATTACH;MANAGED-ID=m1;FMTTYPE=application/pdf:https://x.test/a.pdf\r\nURL:https://x.test/e\r\nLOCATION:Room 1\r\nGEO:37.5;-122.25\r\nCONFERENCE;VALUE=URI;FEATURE=AUDIO,VIDEO;LABEL=Call:https://meet.test/x\r\nRRULE:RSCALE=CHINESE;FREQ=YEARLY;SKIP=FORWARD;BYMONTH=5L\r\nBEGIN:VLOCATION\r\nUID:park\r\nNAME:Parking\r\nLOCATION-TYPE:parking\r\nEND:VLOCATION\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        let cal = ical::parse(text).unwrap();
        let o = to_jscalendar(&cal).unwrap();
        assert_eq!(o["description"], "<p>Rich</p>");
        assert_eq!(o["descriptionContentType"], "text/html");
        assert_eq!(o["priority"], 2);
        assert_eq!(o["keywords"]["a,b"], true);
        assert_eq!(o["relatedTo"]["p-uid"]["relation"]["parent"], true);
        assert_eq!(o["links"]["k1"]["rel"], "enclosure");
        assert_eq!(o["links"]["u1"]["href"], "https://x.test/e");
        assert_eq!(o["locations"]["l1"]["coordinates"], "geo:37.5,-122.25");
        assert_eq!(o["locations"]["park"]["locationTypes"]["parking"], true);
        assert_eq!(o["virtualLocations"]["c1"]["features"]["video"], true);
        assert_eq!(o["recurrenceRules"][0]["rscale"], "chinese");
        assert_eq!(o["recurrenceRules"][0]["skip"], "forward");
        // Back, unchanged except the title.
        let mut patch = o.clone();
        patch.insert("title".into(), json!("Review 2"));
        let out = ical::serialize(&apply_jscalendar(Some(&cal), &patch).unwrap());
        for want in ["STYLED-DESCRIPTION;VALUE=TEXT;FMTTYPE=text/html:<p>Rich</p>", "DESCRIPTION:Rich", "PRIORITY:2", "RELATED-TO;RELTYPE=PARENT:p-uid", "MANAGED-ID=m1", "URL;VALUE=URI:https://x.test/e", "GEO:37.5;-122.25", "FEATURE=\"AUDIO,VIDEO\"", "RRULE:RSCALE=CHINESE;FREQ=YEARLY;SKIP=FORWARD;BYMONTH=5L", "BEGIN:VLOCATION", "NAME:Parking"] {
            assert!(out.contains(want), "{want} missing: {out}");
        }
        assert!(out.contains("CATEGORIES:") && out.contains("a\\,b"), "{out}");
        let back = to_jscalendar(&ical::parse(&out).unwrap()).unwrap();
        for k in ["keywords", "relatedTo", "locations", "virtualLocations", "recurrenceRules", "priority", "description", "descriptionContentType"] {
            assert_eq!(back[k], o[k], "{k}");
        }
    }

    #[test]
    fn card_extra_fields() {
        let c = ical::parse("BEGIN:VCARD\r\nVERSION:4.0\r\nUID:c2\r\nFN:Sam Roe\r\nGRAMGENDER:NEUTER\r\nPRONOUNS;PREF=1:they/them\r\nSOCIALPROFILE;SERVICE-TYPE=Mastodon:https://social.test/@sam\r\nLANG;PREF=1:en\r\nLANG:de\r\nCREATED:20200102T030405Z\r\nBDAY:19900405\r\nBIRTHPLACE:Springfield\r\nDEATHDATE:20700101\r\nCONTACT-URI:mailto:contact@x.test\r\nURL:https://sam.test\r\nADR;TYPE=work;LABEL=\"1 Main St^nSpringfield\";CC=US:;;1 Main St;Springfield;IL;62701;USA;;;;1;Main St;;;;;;\r\nEND:VCARD\r\n").unwrap();
        let o = to_jscontact(&c);
        assert_eq!(o["speakToAs"]["grammaticalGender"], "neuter");
        assert_eq!(o["speakToAs"]["pronouns"]["k1"]["pronouns"], "they/them");
        assert_eq!(o["onlineServices"]["s1"]["service"], "Mastodon");
        assert_eq!(o["preferredLanguages"]["l2"]["language"], "de");
        assert_eq!(o["created"], "2020-01-02T03:04:05Z");
        assert_eq!(o["anniversaries"]["b"]["place"]["full"], "Springfield");
        assert_eq!(o["anniversaries"]["d"]["date"]["year"], 2070);
        assert_eq!(o["links"]["k2"]["kind"], "contact");
        let a = &o["addresses"]["a1"];
        assert_eq!(a["full"], "1 Main St\nSpringfield");
        assert_eq!(a["countryCode"], "US");
        assert_eq!(a["contexts"]["work"], true);
        assert!(a["components"].as_array().unwrap().iter().any(|c| c["kind"] == "number" && c["value"] == "1"));
        let n = ical::serialize(&apply_jscontact(Some(&c), &o).unwrap());
        for want in ["GRAMGENDER:NEUTER", "PRONOUNS;PREF=1:they/them", "SOCIALPROFILE;SERVICE-TYPE=Mastodon:https://social.test/@sam", "LANG;PREF=1:en", "BIRTHPLACE:Springfield", "DEATHDATE:20700101", "CONTACT-URI:mailto:contact@x.test", "URL:https://sam.test", "CC=US", "LABEL=1 Main St^nSpringfield"] {
            assert!(n.contains(want), "{want} missing: {n}");
        }
        let back = to_jscontact(&ical::parse(&n).unwrap());
        let adr = ical::parse(&n).unwrap().prop("ADR").unwrap().value.clone();
        assert!(adr.starts_with(";;1 Main St;Springfield;IL;62701;USA;"), "{adr}");
        for k in ["speakToAs", "onlineServices", "preferredLanguages", "links", "anniversaries"] {
            assert_eq!(back[k], o[k], "{k}");
        }
        assert_eq!(back["addresses"]["a1"]["full"], a["full"]);
    }

    #[test]
    fn card_roundtrip() {
        let c = ical::parse("BEGIN:VCARD\r\nVERSION:3.0\r\nUID:c1\r\nFN:Amy Lee\r\nN:Lee;Amy;;;\r\nEMAIL;TYPE=work:amy@x.test\r\nTEL:+1 555\r\nORG:Acme;Labs\r\nBDAY:1990-04-05\r\nX-SOCIAL:keep\r\nEND:VCARD\r\n").unwrap();
        let o = to_jscontact(&c);
        assert_eq!(o["name"]["full"], "Amy Lee");
        assert_eq!(o["emails"]["e1"]["address"], "amy@x.test");
        assert_eq!(o["organizations"]["o1"]["units"][0]["name"], "Labs");
        assert_eq!(o["anniversaries"]["b"]["date"]["month"], 4);
        let mut patch = Map::new();
        patch.insert("phones".into(), json!({"t1": {"@type": "Phone", "number": "+1 999"}}));
        let n = ical::serialize(&apply_jscontact(Some(&c), &patch).unwrap());
        assert!(n.contains("TEL:+1 999") && n.contains("EMAIL;TYPE=work:amy@x.test") && n.contains("X-SOCIAL:keep"), "{n}");
    }
}

#[cfg(test)]
mod rule_tests {
    use super::*;

    #[test]
    fn rules_and_offsets_take_any_text() {
        let event = |line: &str| format!("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:a\r\nDTSTART:20261224T090000Z\r\n{line}\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n");
        for rule in crate::util::accented("FREQ=MONTHLY;BYDAY=2MO,-1FR;UNTIL=20270101T000000Z;WKST=MO") {
            to_jscalendar(&ical::parse(&event(&format!("RRULE:{rule}"))).unwrap());
        }
        for zone in ["(UTC+99999999) X", "(UTC+-9999999) X", "(UTé+01:00) X"].map(String::from).into_iter().chain(crate::util::accented("(UTC+01:00) X")) {
            to_jscalendar(&ical::parse(&event(&format!("DTEND;TZID=\"{zone}\":20261224T100000"))).unwrap());
        }
    }
}
