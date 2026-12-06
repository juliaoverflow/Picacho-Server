//! A time zone data distribution service (TZDIST, RFC 7808) from the zone
//! database built into the server (chrono-tz), for calendar clients that
//! get standard time zones by reference (CalDAV-Timezones, RFC 7809): the
//! calendar home's `timezone-service-set` names it.
//!
//! `/.well-known/timezone` leads to the context path `/tzdist/`, with the
//! `capabilities`, `list` and `find` (`/zones`, `?changedsince`,
//! `?pattern`) and `get` (`/zones/{tzid}`, iCalendar or jCal, `?start` and
//! `?end` for the years wanted) actions.
use super::ical::Comp;
use super::jscal;
use crate::state::State;
use axum::extract::{Path, Query};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use chrono::Datelike;
use serde_json::json;
use std::collections::HashMap;

pub const CONTEXT: &str = "/tzdist";

pub fn routes() -> Router<State> {
    Router::new()
        .route("/.well-known/timezone", get(well_known))
        .route("/.well-known/timezone/", get(well_known))
        .route("/.well-known/timezone/{*rest}", get(well_known_rest))
        .route("/tzdist", get(capabilities))
        .route("/tzdist/", get(capabilities))
        .route("/tzdist/capabilities", get(capabilities))
        .route("/tzdist/zones", get(zones))
        .route("/tzdist/zones/{*tzid}", get(zone))
}

async fn well_known() -> Response {
    (StatusCode::MOVED_PERMANENTLY, [(header::LOCATION, format!("{CONTEXT}/"))]).into_response()
}

async fn well_known_rest(Path(rest): Path<String>) -> Response {
    (StatusCode::MOVED_PERMANENTLY, [(header::LOCATION, format!("{CONTEXT}/{rest}"))]).into_response()
}

fn problem(status: StatusCode, kind: &str, detail: &str) -> Response {
    (status, [(header::CONTENT_TYPE, "application/problem+json")], json!({"type": format!("urn:ietf:params:tzdist:error:{kind}"), "title": detail, "status": status.as_u16()}).to_string()).into_response()
}

/// The zone database's version stands in for its sync token and ETags.
fn version() -> String {
    format!("chrono-tz-{}", env!("CARGO_PKG_VERSION"))
}

async fn capabilities() -> Response {
    let body = json!({
        "version": 1,
        "info": {
            "primary-source": "IANA Time Zone Database (as built into Picacho Server)",
            "formats": ["text/calendar", "application/calendar+json"],
            "contacts": [],
        },
        "actions": [
            {"name": "capabilities", "uri-template": format!("{CONTEXT}/capabilities"), "parameters": []},
            {"name": "list", "uri-template": format!("{CONTEXT}/zones{{?changedsince}}"), "parameters": [{"name": "changedsince", "required": false, "multi": false}]},
            {"name": "get", "uri-template": format!("{CONTEXT}/zones{{/tzid}}{{?start,end}}"), "parameters": [
                {"name": "start", "required": false, "multi": false}, {"name": "end", "required": false, "multi": false}]},
            {"name": "find", "uri-template": format!("{CONTEXT}/zones{{?pattern}}"), "parameters": [{"name": "pattern", "required": true, "multi": false}]},
        ],
    });
    ([(header::CONTENT_TYPE, "application/json")], body.to_string()).into_response()
}

fn glob(pattern: &str, name: &str) -> bool {
    // RFC 7808 5.5: `*` at the start and/or end; otherwise a substring.
    let p = pattern.to_ascii_lowercase();
    let n = name.to_ascii_lowercase();
    match (p.strip_prefix('*'), p.strip_suffix('*')) {
        (Some(rest), _) if rest.ends_with('*') => n.contains(rest.trim_end_matches('*')),
        (Some(rest), _) => n.ends_with(rest),
        (_, Some(rest)) => n.starts_with(rest),
        _ => n == p || n.contains(&p),
    }
}

async fn zones(Query(q): Query<HashMap<String, String>>) -> Response {
    let pattern = q.get("pattern").cloned();
    if q.contains_key("changedsince") && q.get("changedsince").is_some_and(|c| *c == version()) {
        return ([(header::CONTENT_TYPE, "application/json")], json!({"synctoken": version(), "timezones": []}).to_string()).into_response();
    }
    let list: Vec<serde_json::Value> = chrono_tz::TZ_VARIANTS
        .iter()
        .map(|z| z.name())
        .filter(|n| pattern.as_deref().is_none_or(|p| glob(p, n)))
        .map(|n| json!({"tzid": n, "last-modified": "2025-01-01T00:00:00Z", "etag": format!("\"{}\"", version()), "aliases": []}))
        .collect();
    ([(header::CONTENT_TYPE, "application/json")], json!({"synctoken": version(), "timezones": list}).to_string()).into_response()
}

/// A VTIMEZONE covering `from`..=`to` (years), observance by observance.
pub fn vtimezone_range(tzid: &str, from: i32, to: i32) -> Option<Comp> {
    let mut out = jscal::vtimezone(tzid, from)?;
    for y in from + 1..=to {
        if let Some(z) = jscal::vtimezone(tzid, y) {
            for c in z.comps {
                if !out.comps.contains(&c) && !(c.prop("DTSTART").is_some_and(|d| d.value == "19700101T000000") && out.comps.iter().any(|x| x.name == c.name)) {
                    out.comps.push(c);
                }
            }
        }
    }
    Some(out)
}

fn year_of(s: Option<&String>) -> Option<i32> {
    let s = s?;
    chrono::DateTime::parse_from_rfc3339(s).ok().map(|d| d.year()).or_else(|| s.get(..4).and_then(|y| y.parse().ok()))
}

async fn zone(Path(tzid): Path<String>, Query(q): Query<HashMap<String, String>>, headers: HeaderMap) -> Response {
    let tzid = super::pct_decode(tzid.trim_end_matches('/'));
    let Some(tz) = super::ical::zone(&tzid) else { return problem(StatusCode::NOT_FOUND, "tzid-not-found", "No such time zone") };
    let name = tz.name().to_string();
    let now = chrono::Utc::now().year();
    let from = year_of(q.get("start")).unwrap_or(now - 2).clamp(1900, 2200);
    let to = year_of(q.get("end")).unwrap_or(now + 10).clamp(from, 2200);
    if to - from > 100 {
        return problem(StatusCode::BAD_REQUEST, "invalid-range", "The range is too long");
    }
    let Some(vtz) = vtimezone_range(&name, from, to) else { return problem(StatusCode::NOT_FOUND, "tzid-not-found", "No such time zone") };
    let cal = Comp {
        name: "VCALENDAR".into(),
        props: vec![
            super::ical::Prop { name: "VERSION".into(), params: vec![], value: "2.0".into() },
            super::ical::Prop { name: "PRODID".into(), params: vec![], value: "-//Picacho Server//TZDIST//EN".into() },
        ],
        comps: vec![vtz],
    };
    let etag = format!("\"{}-{from}-{to}\"", version());
    if headers.get(header::IF_NONE_MATCH).and_then(|v| v.to_str().ok()).is_some_and(|v| v.split(',').any(|x| x.trim() == etag)) {
        return (StatusCode::NOT_MODIFIED, [(header::ETAG, etag)]).into_response();
    }
    let json = super::jcal::negotiate(headers.get(header::ACCEPT).and_then(|v| v.to_str().ok()), &["text/calendar", super::jcal::CAL_JSON]) == Some(super::jcal::CAL_JSON);
    if json {
        return ([(header::CONTENT_TYPE, super::jcal::CAL_JSON.to_string()), (header::ETAG, etag)], super::jcal::to_jcal(&cal).to_string()).into_response();
    }
    ([(header::CONTENT_TYPE, "text/calendar; charset=utf-8".to_string()), (header::ETAG, etag)], super::ical::serialize(&cal)).into_response()
}

/// RFC 7809 3.1.2: calendar data without the VTIMEZONEs of standard zones
/// (`CalDAV-Timezones: F`).
pub fn strip_standard_zones(text: &str) -> String {
    let Ok(mut cal) = super::ical::parse(text) else { return text.to_string() };
    let before = cal.comps.len();
    // A VTIMEZONE whose rules differ from its name's zone isn't standard:
    // the client couldn't fetch it back.
    let custom = super::tzrules::overrides(&cal);
    cal.comps.retain(|c| {
        !(c.name == "VTIMEZONE"
            && c.prop("TZID").is_some_and(|t| super::ical::zone(&t.value).is_some() && !custom.iter().any(|(id, _)| id == t.value.trim().trim_matches('"'))))
    });
    if cal.comps.len() == before {
        return text.to_string();
    }
    super::ical::serialize(&cal)
}

/// RFC 7809 3.1.3: clients may leave out the VTIMEZONEs of standard zones
/// when the server advertises `calendar-no-timezone`; they're added back
/// before the data is checked and stored. Unknown TZIDs are left alone
/// (validation refuses them).
pub fn add_standard_zones(text: &str) -> String {
    let Ok(mut cal) = super::ical::parse(text) else { return text.to_string() };
    let have: std::collections::HashSet<String> = cal.comps.iter().filter(|c| c.name == "VTIMEZONE").filter_map(|c| c.prop("TZID").map(|p| p.value.clone())).collect();
    let mut wanted: Vec<String> = Vec::new();
    let mut years: Vec<i32> = Vec::new();
    fn walk(c: &Comp, wanted: &mut Vec<String>, years: &mut Vec<i32>) {
        for p in &c.props {
            if let Some(t) = p.param("TZID") {
                if !wanted.iter().any(|w| w == t) {
                    wanted.push(t.to_string());
                }
                if let Some(y) = p.value.get(..4).and_then(|y| y.parse().ok()) {
                    years.push(y);
                }
            }
        }
        for s in &c.comps {
            walk(s, wanted, years);
        }
    }
    for c in cal.comps.iter().filter(|c| c.name != "VTIMEZONE") {
        walk(c, &mut wanted, &mut years);
    }
    wanted.retain(|t| !have.contains(t));
    if wanted.is_empty() {
        return text.to_string();
    }
    let now = chrono::Utc::now().year();
    let from = years.iter().copied().min().unwrap_or(now).clamp(1900, 2200);
    let to = (years.iter().copied().max().unwrap_or(now).max(now) + 10).clamp(from, from + 100);
    let mut added = Vec::new();
    for t in wanted {
        let Some(tz) = super::ical::zone(&t) else { continue };
        let Some(mut vtz) = vtimezone_range(tz.name(), from, to) else { continue };
        // The VTIMEZONE answers to the name the data uses.
        for p in vtz.props.iter_mut().filter(|p| p.name == "TZID") {
            p.value = t.clone();
        }
        added.push(vtz);
    }
    if added.is_empty() {
        return text.to_string();
    }
    let at = cal.comps.iter().position(|c| c.name != "VTIMEZONE").unwrap_or(cal.comps.len());
    cal.comps.splice(at..at, added);
    super::ical::serialize(&cal)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn zones_and_patterns() {
        let z = vtimezone_range("Europe/Berlin", 2025, 2027).unwrap();
        assert!(z.comps.iter().filter(|c| c.name == "DAYLIGHT").count() >= 3);
        assert!(glob("Europe/Ber*", "Europe/Berlin"));
        assert!(glob("*Berlin", "Europe/Berlin"));
        assert!(!glob("Asia/*", "Europe/Berlin"));
        let text = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VTIMEZONE\r\nTZID:Europe/Berlin\r\nBEGIN:STANDARD\r\nDTSTART:19700101T000000\r\nTZOFFSETFROM:+0100\r\nTZOFFSETTO:+0100\r\nEND:STANDARD\r\nEND:VTIMEZONE\r\nBEGIN:VEVENT\r\nUID:a\r\nDTSTART;TZID=Europe/Berlin:20261124T090000\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        assert!(!strip_standard_zones(text).contains("VTIMEZONE"));
        let added = add_standard_zones(&strip_standard_zones(text));
        assert!(added.contains("BEGIN:VTIMEZONE") && added.contains("TZID:Europe/Berlin"), "{added}");
        let unknown = text.replace("Europe/Berlin", "Mars/Olympus");
        assert_eq!(add_standard_zones(&strip_standard_zones(&unknown)), strip_standard_zones(&unknown));
    }
}
