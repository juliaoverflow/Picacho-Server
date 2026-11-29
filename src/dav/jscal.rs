//! iCalendar <-> JSCalendar (RFC 8984) and vCard <-> JSContact (RFC 9553),
//! for JMAP for Calendars and Contacts over the same resources CalDAV and
//! CardDAV serve.
//!
//! Converted both ways: title, description (and STYLED-DESCRIPTION as
//! descriptionContentType), start/duration/time zone, all-day, status,
//! sequence, free/busy, priority, keywords (CATEGORIES), categories
//! (CONCEPT), relatedTo, links (ATTACH, IMAGE, LINK, URL), locations
//! (LOCATION, GEO, VLOCATION), virtualLocations (CONFERENCE), recurrence
//! rules (with RSCALE/SKIP), exclusions and changed occurrences,
//! participants and alerts; for cards, name, emails, phones, structured
//! addresses (RFC 9554 components, LABEL, CC, GEO, TZ), organization, note,
//! birth and death dates and places, speakToAs (GRAMGENDER, PRONOUNS),
//! onlineServices (SOCIALPROFILE, IMPP), preferredLanguages (LANG), links
//! (URL, CONTACT-URI), created, photo and group members. A JMAP change updates the stored iCalendar/vCard property
//! by property, so what JSCalendar/JSContact doesn't describe is kept.
use super::ical::{self, Comp, Prop, When};
use chrono::{DateTime, Datelike, NaiveDateTime, TimeZone, Utc};
use serde_json::{json, Map, Value};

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

fn escape(v: &str) -> String {
    v.replace('\\', "\\\\").replace(';', "\\;").replace(',', "\\,").replace("\r\n", "\\n").replace('\n', "\\n")
}

// ------------------------------------------------------------------ time

/// A JSCalendar LocalDateTime for an iCalendar date/time, its zone, and
/// whether it is a date.
fn local_of(w: When) -> (String, Option<String>, bool) {
    match w {
        When::Date(d) => (format!("{}T00:00:00", d.format("%Y-%m-%d")), None, true),
        When::Utc(t) => (t.format("%Y-%m-%dT%H:%M:%S").to_string(), Some("Etc/UTC".into()), false),
        When::Local(n, Some(tz)) => (n.format("%Y-%m-%dT%H:%M:%S").to_string(), Some(tz.name().to_string()), false),
        When::Local(n, None) => (n.format("%Y-%m-%dT%H:%M:%S").to_string(), None, false),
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

/// An iCalendar date-time property for a JSCalendar LocalDateTime in `zone`.
fn when_prop(name: &str, local: &str, zone: Option<&str>, all_day: bool) -> Option<Prop> {
    let n = NaiveDateTime::parse_from_str(local, "%Y-%m-%dT%H:%M:%S").ok()?;
    if all_day {
        return Some(Prop { name: name.into(), params: vec![("VALUE".into(), "DATE".into())], value: n.format("%Y%m%d").to_string() });
    }
    Some(match zone {
        Some("Etc/UTC" | "UTC") => p(name, format!("{}Z", n.format("%Y%m%dT%H%M%S"))),
        Some(z) => Prop { name: name.into(), params: vec![("TZID".into(), z.into())], value: n.format("%Y%m%dT%H%M%S").to_string() },
        None => p(name, n.format("%Y%m%dT%H%M%S").to_string()),
    })
}

/// A LocalDateTime in `zone` as UTC.
pub fn to_utc(local: &str, zone: Option<&str>) -> Option<DateTime<Utc>> {
    let n = NaiveDateTime::parse_from_str(local, "%Y-%m-%dT%H:%M:%S").ok()?;
    match zone.and_then(ical::zone) {
        Some(tz) => tz.from_local_datetime(&n).earliest().map(|t| t.with_timezone(&Utc)),
        None => Some(Utc.from_utc_datetime(&n)),
    }
}

/// A RECURRENCE-ID/EXDATE value as a recurrenceOverrides key, in the
/// series' zone.
fn override_key(w: When, zone: Option<&str>) -> String {
    match (w, zone.and_then(ical::zone)) {
        (When::Date(d), _) => format!("{}T00:00:00", d.format("%Y-%m-%d")),
        (When::Local(n, None), None) => n.format("%Y-%m-%dT%H:%M:%S").to_string(),
        (w, Some(tz)) => w.utc().with_timezone(&tz).format("%Y-%m-%dT%H:%M:%S").to_string(),
        (w, None) => w.utc().format("%Y-%m-%dT%H:%M:%S").to_string(),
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
                    (When::Utc(t), Some(tz)) => t.with_timezone(&tz).format("%Y-%m-%dT%H:%M:%S").to_string(),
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
                        let d = d.trim();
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
    // RFC 7529 3.1: RSCALE first; SKIP only with it, and "omit" is the default.
    let rscale = rule["rscale"].as_str().filter(|r| !r.eq_ignore_ascii_case("gregorian") && valid_token(r));
    if let Some(r) = rscale {
        parts.push(format!("RSCALE={}", r.to_ascii_uppercase()));
    }
    parts.push(format!("FREQ={}", rule["frequency"].as_str().filter(|f| valid_token(f))?.to_ascii_uppercase()));
    if let Some(sk) = rule["skip"].as_str().filter(|s| rscale.is_some() && matches!(*s, "backward" | "forward")) {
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
        json!({"@type": "AbsoluteTrigger", "when": ical::parse_utc(&t.value)?.format("%Y-%m-%dT%H:%M:%SZ").to_string()})
    } else {
        let neg = t.value.starts_with('-');
        let d = ical::parse_duration(t.value.trim_start_matches(['-', '+']))?.num_seconds();
        let mut o = json!({"@type": "OffsetTrigger", "offset": duration_text(if neg { -d } else { d })});
        if t.param("RELATED").is_some_and(|r| r.eq_ignore_ascii_case("END")) {
            o["relativeTo"] = json!("end");
        }
        o
    };
    Some(json!({"@type": "Alert", "trigger": trigger, "action": if action == "email" { "email" } else { "display" }}))
}

fn alarm_of(a: &Value) -> Option<Comp> {
    let t = &a["trigger"];
    let trigger = match t["@type"].as_str().unwrap_or("OffsetTrigger") {
        "AbsoluteTrigger" => {
            let w = DateTime::parse_from_rfc3339(t["when"].as_str()?).ok()?.with_timezone(&Utc);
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
    Some(Comp { name: "VALARM".into(), props: vec![p("ACTION", action), trigger, p("DESCRIPTION", "Reminder")], comps: vec![] })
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
    let start = c.prop("DTSTART").and_then(ical::prop_when).or_else(|| c.prop("DUE").and_then(ical::prop_when));
    if let Some(s) = start {
        let (local, zone, all_day) = local_of(s);
        o.insert(if c.name == "VTODO" && c.prop("DTSTART").is_none() { "due" } else { "start" }.into(), json!(local));
        o.insert("timeZone".into(), zone.map(Value::from).unwrap_or(Value::Null));
        o.insert("showWithoutTime".into(), json!(all_day));
        if c.name == "VEVENT" {
            let (a, b) = ical::span(c, s);
            o.insert("duration".into(), json!(duration_text((b - a).num_seconds())));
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
        o.insert("recurrenceRules".into(), Value::Array(rules));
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
    let alerts: Map<String, Value> = c.sub("VALARM").filter_map(alert_of).enumerate().map(|(i, a)| (format!("a{}", i + 1), a)).collect();
    if !alerts.is_empty() {
        o.insert("alerts".into(), Value::Object(alerts));
    }
    o
}

/// A calendar object resource as a JSCalendar object: the master, with its
/// changed and excluded occurrences as recurrenceOverrides.
pub fn to_jscalendar(cal: &Comp) -> Option<Map<String, Value>> {
    let objs: Vec<&Comp> = cal.comps.iter().filter(|c| c.name == "VEVENT" || c.name == "VTODO").collect();
    let master = *objs.iter().find(|c| c.prop("RECURRENCE-ID").is_none()).or(objs.first())?;
    let mut o = event_props(master);
    let zone = o.get("timeZone").and_then(|z| z.as_str()).map(String::from);
    let mut overrides = Map::new();
    for ex in master.props_named("EXDATE") {
        for v in ex.value.split(',') {
            if let Some(w) = ical::parse_when(v, ex.param("TZID")) {
                overrides.insert(override_key(w, zone.as_deref()), json!({"excluded": true}));
            }
        }
    }
    for c in objs.iter().filter(|c| c.prop("RECURRENCE-ID").is_some()) {
        let Some(rid) = c.prop("RECURRENCE-ID").and_then(ical::prop_when) else { continue };
        let mut patch = Map::new();
        for (k, v) in event_props(c) {
            if !matches!(k.as_str(), "@type" | "uid" | "recurrenceRules") && o.get(&k) != Some(&v) {
                patch.insert(k, v);
            }
        }
        overrides.insert(override_key(rid, zone.as_deref()), Value::Object(patch));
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
        let (field, key) = if c.name == "VTODO" && (o.contains_key("due") || c.prop("DTSTART").is_none() && !o.contains_key("start")) { ("DUE", "due") } else { ("DTSTART", "start") };
        if let Some(start) = get(key).as_str() {
            let sp = when_prop(field, start, zone.as_deref(), all_day).ok_or("start must be a LocalDateTime")?;
            set_prop(c, field, Some(sp));
        } else if c.name == "VEVENT" {
            return Err("start is required".into());
        }
        if c.name == "VEVENT" {
            c.props.retain(|x| !x.name.eq_ignore_ascii_case("DTEND"));
            let dur = get("duration").as_str().map(|d| ical::parse_duration(d).ok_or("Invalid duration")).transpose()?;
            set_prop(c, "DURATION", dur.map(|d| p("DURATION", duration_text(d.num_seconds()))));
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
    if let Some(r) = o.get("recurrenceRules") {
        let zone = o.get("timeZone").and_then(|z| z.as_str()).map(String::from).or_else(|| event_props(c).get("timeZone").and_then(|z| z.as_str()).map(String::from));
        c.props.retain(|x| !x.name.eq_ignore_ascii_case("RRULE"));
        for rule in r.as_array().into_iter().flatten() {
            c.props.push(p("RRULE", rrule_of(rule, zone.as_deref()).ok_or("Invalid recurrence rule")?));
        }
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
        c.comps.retain(|x| x.name != "VALARM");
        for al in a.as_object().into_iter().flatten().map(|(_, v)| v) {
            c.comps.push(alarm_of(al).ok_or("Invalid alert")?);
        }
    }
    Ok(())
}

/// A VTIMEZONE for an IANA zone: its offsets in `year`, and the dates it
/// changes between them (found from chrono-tz, the zone database).
pub fn vtimezone(zone: &str, year: i32) -> Option<Comp> {
    use chrono::Offset;
    let tz = ical::zone(zone)?;
    let off = |t: DateTime<Utc>| t.with_timezone(&tz).offset().fix().local_minus_utc();
    let fmt = |secs: i32| format!("{}{:02}{:02}", if secs < 0 { '-' } else { '+' }, secs.abs() / 3600, secs.abs() % 3600 / 60);
    let start = Utc.with_ymd_and_hms(year, 1, 1, 0, 0, 0).single()?;
    // Offset changes during the year, to the minute.
    let mut changes: Vec<(DateTime<Utc>, i32, i32)> = vec![];
    let mut prev = off(start);
    let mut t = start;
    while t.year_ce().1 as i32 == year {
        let next = t + chrono::Duration::days(1);
        let o = off(next);
        if o != prev {
            let (mut lo, mut hi) = (t, next);
            while hi - lo > chrono::Duration::minutes(1) {
                let mid = lo + (hi - lo) / 2;
                if off(mid) == prev { lo = mid } else { hi = mid }
            }
            changes.push((hi, prev, o));
            prev = o;
        }
        t = next;
    }
    let name = tz.name().to_string();
    let mut c = Comp { name: "VTIMEZONE".into(), props: vec![p("TZID", name)], comps: vec![] };
    if changes.is_empty() {
        let o = off(start);
        c.comps.push(Comp { name: "STANDARD".into(), props: vec![p("DTSTART", "19700101T000000"), p("TZOFFSETFROM", fmt(o)), p("TZOFFSETTO", fmt(o))], comps: vec![] });
        return Some(c);
    }
    for (at, from, to) in changes {
        let local = (at + chrono::Duration::seconds(from as i64)).naive_utc();
        let kind = if to > from { "DAYLIGHT" } else { "STANDARD" };
        c.comps.push(Comp {
            name: kind.into(),
            props: vec![p("DTSTART", local.format("%Y%m%dT%H%M%S").to_string()), p("TZOFFSETFROM", fmt(from)), p("TZOFFSETTO", fmt(to))],
            comps: vec![],
        });
    }
    Some(c)
}

/// Add a VTIMEZONE for each TZID used and not yet defined.
fn add_timezones(cal: &mut Comp) {
    use chrono::Datelike;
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

/// Apply a JSCalendar object (new, or the current JSON with a patch
/// merged in) to `cal`, or to a new VCALENDAR. Returns the object to store.
pub fn apply_jscalendar(cal: Option<&Comp>, o: &Map<String, Value>) -> Result<Comp, String> {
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
    apply_props(&mut cal.comps[idx], o)?;
    let stamp = ical::fmt_utc(Utc::now());
    set_prop(&mut cal.comps[idx], "DTSTAMP", Some(p("DTSTAMP", stamp.clone())));
    set_prop(&mut cal.comps[idx], "LAST-MODIFIED", Some(p("LAST-MODIFIED", stamp)));
    if let Some(ov) = o.get("recurrenceOverrides") {
        let master = cal.comps[idx].clone();
        let zone = event_props(&master).get("timeZone").and_then(|z| z.as_str()).map(String::from);
        let all_day = master.prop("DTSTART").and_then(ical::prop_when).is_some_and(|w| w.is_date());
        cal.comps.retain(|c| c.prop("RECURRENCE-ID").is_none());
        let idx = find_master(&cal).unwrap_or(0);
        cal.comps[idx].props.retain(|x| !x.name.eq_ignore_ascii_case("EXDATE"));
        for (at, patch) in ov.as_object().into_iter().flatten() {
            let rid = when_prop("RECURRENCE-ID", at, zone.as_deref(), all_day).ok_or("Invalid recurrenceOverrides key")?;
            if patch["excluded"].as_bool().unwrap_or(false) {
                cal.comps[idx].props.push(Prop { name: "EXDATE".into(), ..rid });
                continue;
            }
            let mut occ = master.clone();
            occ.props.retain(|x| !matches!(x.name.to_ascii_uppercase().as_str(), "RRULE" | "RDATE" | "EXDATE"));
            occ.props.push(rid);
            let mut po: Map<String, Value> = patch.as_object().cloned().unwrap_or_default().into_iter().filter(|(k, _)| !k.contains('/')).collect();
            if !po.contains_key("start") {
                po.insert("start".into(), json!(at));
            }
            apply_props(&mut occ, &po)?;
            cal.comps.push(occ);
        }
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

/// A JSContact PartialDate or Timestamp for a vCard date (BDAY, DEATHDATE).
fn partial_date(v: &str) -> Value {
    match v.strip_prefix("--") {
        Some(md) => {
            let md = md.replace('-', "");
            json!({"@type": "PartialDate", "month": md.get(0..2).and_then(|m| m.parse::<u64>().ok()), "day": md.get(2..4).and_then(|d| d.parse::<u64>().ok())})
        }
        None => {
            let v = v.split('T').next().unwrap_or(v).replace('-', "");
            json!({"@type": "PartialDate", "year": v.get(0..4).and_then(|y| y.parse::<u64>().ok()), "month": v.get(4..6).and_then(|m| m.parse::<u64>().ok()), "day": v.get(6..8).and_then(|d| d.parse::<u64>().ok())})
        }
    }
}
fn vcard_date(d: &Value) -> Option<String> {
    if let Some(s) = d.as_str() {
        return Some(s.split('T').next().unwrap_or(s).replace('-', ""));
    }
    if let Some(t) = d["utc"].as_str() {
        return Some(t.split('T').next().unwrap_or(t).replace('-', ""));
    }
    let (m, day) = (d["month"].as_u64()?, d["day"].as_u64()?);
    Some(match d["year"].as_u64() {
        Some(y) => format!("{y:04}{m:02}{day:02}"),
        None => format!("--{m:02}{day:02}"),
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

fn vcard_values(c: &Comp, name: &str) -> Vec<(String, Option<i64>)> {
    c.props_named(name)
        .map(|x| (unescape(&x.value).trim().trim_start_matches("tel:").to_string(), x.param("PREF").and_then(|p| p.parse().ok())))
        .filter(|(v, _)| !v.is_empty())
        .collect()
}

/// A vCard as a JSContact Card.
pub fn to_jscontact(c: &Comp) -> Map<String, Value> {
    let mut o = Map::new();
    o.insert("@type".into(), json!("Card"));
    o.insert("version".into(), json!("1.0"));
    if let Some(u) = c.prop("UID") {
        o.insert("uid".into(), json!(u.value.trim_start_matches("urn:uuid:")));
    }
    if let Some(k) = c.prop("KIND").or(c.prop("X-ADDRESSBOOKSERVER-KIND")) {
        o.insert("kind".into(), json!(k.value.to_ascii_lowercase()));
    }
    let full = c.prop("FN").map(|f| unescape(&f.value)).unwrap_or_default();
    let mut components = vec![];
    if let Some(n) = c.prop("N") {
        let parts: Vec<String> = n.value.split(';').map(unescape).collect();
        for (i, kind) in [(3, "title"), (1, "given"), (2, "given2"), (0, "surname"), (4, "credential")] {
            if let Some(v) = parts.get(i).filter(|v| !v.is_empty()) {
                components.push(json!({"kind": kind, "value": v}));
            }
        }
    }
    o.insert("name".into(), json!({"@type": "Name", "full": full, "components": components}));
    for (name, key, ty, field, prefix) in [("EMAIL", "emails", "EmailAddress", "address", "e"), ("TEL", "phones", "Phone", "number", "t")] {
        let m: Map<String, Value> = vcard_values(c, name)
            .into_iter()
            .enumerate()
            .map(|(i, (v, pref))| {
                let mut e = json!({"@type": ty, field: v});
                if let Some(pr) = pref {
                    e["pref"] = json!(pr);
                }
                (format!("{prefix}{}", i + 1), e)
            })
            .collect();
        if !m.is_empty() {
            o.insert(key.into(), Value::Object(m));
        }
    }
    let adrs: Map<String, Value> = c
        .props_named("ADR")
        .enumerate()
        .filter_map(|(i, a)| {
            let fields: Vec<String> = a.value.split(';').map(unescape).map(|f| f.trim().to_string()).collect();
            let get = |n: usize| fields.get(n).map(String::as_str).unwrap_or("");
            // RFC 9554's street number and name stand in for the street.
            let split_street = !get(10).is_empty() || !get(11).is_empty();
            let mut components = vec![];
            for &n in ADR_ORDER.iter() {
                if (n == 2 && split_street) || get(n).is_empty() {
                    continue;
                }
                components.push(json!({"kind": ADR_KINDS[n], "value": get(n)}));
            }
            let label = a.param("LABEL").map(param_untext).filter(|l| !l.trim().is_empty());
            if components.is_empty() && label.is_none() {
                return None;
            }
            let full = label.unwrap_or_else(|| components.iter().filter_map(|c| c["value"].as_str()).collect::<Vec<_>>().join(", "));
            let mut x = json!({"@type": "Address", "full": full});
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
            Some((format!("a{}", i + 1), x))
        })
        .collect();
    if !adrs.is_empty() {
        o.insert("addresses".into(), Value::Object(adrs));
    }
    if let Some(org) = c.prop("ORG") {
        let parts: Vec<String> = org.value.split(';').map(unescape).collect();
        let mut x = json!({"@type": "Organization", "name": parts.first().cloned().unwrap_or_default()});
        let units: Vec<Value> = parts.iter().skip(1).filter(|u| !u.is_empty()).map(|u| json!({"@type": "OrgUnit", "name": u})).collect();
        if !units.is_empty() {
            x["units"] = Value::Array(units);
        }
        o.insert("organizations".into(), json!({"o1": x}));
    }
    if let Some(n) = c.prop("NOTE") {
        o.insert("notes".into(), json!({"n1": {"@type": "Note", "note": unescape(&n.value)}}));
    }
    let mut ann = Map::new();
    if let Some(b) = c.prop("BDAY") {
        let mut x = json!({"@type": "Anniversary", "kind": "birth", "date": partial_date(&b.value)});
        if let Some(pl) = c.prop("BIRTHPLACE") {
            x["place"] = place_of(pl);
        }
        ann.insert("b".into(), x);
    }
    // RFC 6474 DEATHDATE and DEATHPLACE.
    if let Some(d) = c.prop("DEATHDATE") {
        let mut x = json!({"@type": "Anniversary", "kind": "death", "date": partial_date(&d.value)});
        if let Some(pl) = c.prop("DEATHPLACE") {
            x["place"] = place_of(pl);
        }
        ann.insert("d".into(), x);
    }
    if !ann.is_empty() {
        o.insert("anniversaries".into(), Value::Object(ann));
    }
    // RFC 9554 GRAMGENDER and PRONOUNS.
    let mut speak = Map::new();
    if let Some(g) = c.prop("GRAMGENDER") {
        speak.insert("grammaticalGender".into(), json!(g.value.trim().to_ascii_lowercase()));
    }
    let pronouns: Map<String, Value> = c
        .props_named("PRONOUNS")
        .enumerate()
        .map(|(i, pr)| {
            let mut x = json!({"@type": "Pronouns", "pronouns": unescape(&pr.value)});
            if let Some(n) = pr.param("PREF").and_then(|p| p.parse::<u64>().ok()) {
                x["pref"] = json!(n);
            }
            if let Some(ctx) = contexts_of(pr) {
                x["contexts"] = ctx;
            }
            (format!("k{}", i + 1), x)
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
    for (i, pr) in c.props_named("SOCIALPROFILE").chain(c.props_named("IMPP")).enumerate() {
        let impp = pr.name.eq_ignore_ascii_case("IMPP");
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
        online.insert(format!("s{}", i + 1), x);
    }
    if !online.is_empty() {
        o.insert("onlineServices".into(), Value::Object(online));
    }
    let langs: Map<String, Value> = c
        .props_named("LANG")
        .filter(|l| !l.value.trim().is_empty())
        .enumerate()
        .map(|(i, l)| {
            let mut x = json!({"@type": "LanguagePref", "language": l.value.trim()});
            if let Some(n) = l.param("PREF").and_then(|p| p.parse::<u64>().ok()) {
                x["pref"] = json!(n);
            }
            if let Some(ctx) = contexts_of(l) {
                x["contexts"] = ctx;
            }
            (format!("l{}", i + 1), x)
        })
        .collect();
    if !langs.is_empty() {
        o.insert("preferredLanguages".into(), Value::Object(langs));
    }
    // URL and RFC 8605 CONTACT-URI as links.
    let mut links = Map::new();
    for (i, pr) in c.props_named("URL").chain(c.props_named("CONTACT-URI")).enumerate() {
        let Some(uri) = clean(&unescape(&pr.value)) else { continue };
        let mut x = json!({"@type": "Link", "uri": uri});
        if pr.name.eq_ignore_ascii_case("CONTACT-URI") {
            x["kind"] = json!("contact");
        }
        if let Some(ctx) = contexts_of(pr) {
            x["contexts"] = ctx;
        }
        if let Some(n) = pr.param("PREF").and_then(|p| p.parse::<u64>().ok()) {
            x["pref"] = json!(n);
        }
        links.insert(format!("k{}", i + 1), x);
    }
    if !links.is_empty() {
        o.insert("links".into(), Value::Object(links));
    }
    if let Some(t) = c.prop("CREATED").and_then(|r| ical::parse_utc(&r.value.replace(['-', ':'], ""))) {
        o.insert("created".into(), json!(t.format("%Y-%m-%dT%H:%M:%SZ").to_string()));
    }
    if let Some(ph) = c.prop("PHOTO") {
        let uri = if ph.value.starts_with("data:") || ph.value.contains("://") {
            ph.value.clone()
        } else {
            let ty = ph.param("TYPE").unwrap_or("jpeg").to_ascii_lowercase();
            format!("data:image/{ty};base64,{}", ph.value)
        };
        o.insert("media".into(), json!({"p": {"@type": "Media", "kind": "photo", "uri": uri}}));
    }
    let members: Map<String, Value> = c.props_named("MEMBER").chain(c.props_named("X-ADDRESSBOOKSERVER-MEMBER")).map(|m| (m.value.trim().to_string(), json!(true))).collect();
    if !members.is_empty() {
        o.insert("members".into(), Value::Object(members));
    }
    if let Some(t) = c.prop("REV").and_then(|r| ical::parse_utc(&r.value.replace(['-', ':'], ""))) {
        o.insert("updated".into(), json!(t.format("%Y-%m-%dT%H:%M:%SZ").to_string()));
    }
    o
}

/// Write JSContact properties onto a vCard (or a new one), keeping the
/// lines JSContact doesn't describe.
pub fn apply_jscontact(card: Option<&Comp>, o: &Map<String, Value>) -> Result<Comp, String> {
    let mut c = card.cloned().unwrap_or_else(|| Comp { name: "VCARD".into(), props: vec![p("VERSION", "3.0")], comps: vec![] });
    if c.prop("UID").is_none() {
        let uid = o.get("uid").and_then(|u| u.as_str()).map(String::from).unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
        c.props.push(p("UID", uid));
    }
    let set_all = |c: &mut Comp, name: &str, values: Vec<Prop>| {
        c.props.retain(|x| !x.name.eq_ignore_ascii_case(name));
        c.props.extend(values);
    };
    if let Some(n) = o.get("name") {
        let comps = n["components"].as_array().cloned().unwrap_or_default();
        let part = |k: &str| comps.iter().filter(|x| x["kind"].as_str() == Some(k)).filter_map(|x| x["value"].as_str()).collect::<Vec<_>>().join(" ");
        let full = n["full"]
            .as_str()
            .map(String::from)
            .filter(|f| !f.is_empty())
            .unwrap_or_else(|| [part("given"), part("given2"), part("surname")].into_iter().filter(|s| !s.is_empty()).collect::<Vec<_>>().join(" "));
        let (mut given, mut surname) = (part("given"), part("surname"));
        if given.is_empty() && surname.is_empty() {
            match full.trim().rsplit_once(' ') {
                Some((g, s)) => (given, surname) = (g.into(), s.into()),
                None => given = full.trim().into(),
            }
        }
        set_all(&mut c, "FN", vec![p("FN", escape(&full))]);
        let n = format!("{};{};{};{};{}", escape(&surname), escape(&given), escape(&part("given2")), escape(&part("title")), escape(&part("credential")));
        set_all(&mut c, "N", vec![p("N", n)]);
    }
    for (key, field, name) in [("emails", "address", "EMAIL"), ("phones", "number", "TEL")] {
        let Some(m) = o.get(key) else { continue };
        let mut v: Vec<(i64, String, Option<i64>)> = m
            .as_object()
            .into_iter()
            .flatten()
            .filter_map(|(_, e)| Some((e["pref"].as_i64().unwrap_or(100), e[field].as_str()?.to_string(), e["pref"].as_i64())))
            .collect();
        v.sort_by_key(|x| x.0);
        let props = v
            .into_iter()
            .map(|(_, val, pref)| Prop { name: name.into(), params: pref.map(|n| vec![("PREF".into(), n.to_string())]).unwrap_or_default(), value: escape(&val) })
            .collect();
        set_all(&mut c, name, props);
    }
    if let Some(a) = o.get("addresses") {
        let v4 = c.prop("VERSION").is_some_and(|v| v.value.trim().starts_with('4'));
        let mut props = vec![];
        for (_, x) in a.as_object().into_iter().flatten() {
            let mut fields: Vec<String> = vec![String::new(); 18];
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
            }
            let full = x["full"].as_str().map(str::trim).filter(|f| !f.is_empty()).map(String::from);
            let has_parts = fields.iter().any(|f| !f.is_empty());
            if !has_parts {
                let Some(f) = &full else { continue };
                fields[2] = f.clone();
            } else {
                // The street, for apps that read only the first seven.
                let street: Vec<&str> = [10, 11, 12, 13, 7, 8, 9, 16, 17].iter().map(|&n| fields[n].as_str()).filter(|s| !s.is_empty()).collect();
                fields[2] = street.join(" ");
                if !fields[14].is_empty() || !fields[15].is_empty() {
                    let d: Vec<&str> = [14, 15].iter().map(|&n| fields[n].as_str()).filter(|s| !s.is_empty()).collect();
                    if fields[3].is_empty() {
                        fields[3] = d.join(", ");
                    }
                }
            }
            let n = if v4 && fields[7..].iter().any(|f| !f.is_empty()) { 18 } else { 7 };
            let value = fields[..n].iter().map(|f| escape(f)).collect::<Vec<_>>().join(";");
            let mut params: Vec<(String, String)> = vec![];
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
            props.push(Prop { name: "ADR".into(), params, value });
        }
        set_all(&mut c, "ADR", props);
    }
    if let Some(org) = o.get("organizations") {
        let props = org
            .as_object()
            .into_iter()
            .flatten()
            .take(1)
            .map(|(_, x)| {
                let mut parts = vec![escape(x["name"].as_str().unwrap_or(""))];
                parts.extend(x["units"].as_array().into_iter().flatten().filter_map(|u| u["name"].as_str()).map(escape));
                p("ORG", parts.join(";"))
            })
            .collect();
        set_all(&mut c, "ORG", props);
    }
    if let Some(n) = o.get("notes") {
        let note = n.as_object().and_then(|m| m.values().find_map(|x| x["note"].as_str().map(String::from)));
        set_all(&mut c, "NOTE", note.map(|t| vec![p("NOTE", escape(&t))]).unwrap_or_default());
    }
    if let Some(a) = o.get("anniversaries") {
        let find = |kind: &str| a.as_object().and_then(|m| m.values().find(|x| x["kind"].as_str() == Some(kind))).cloned();
        for (kind, date, place) in [("birth", "BDAY", "BIRTHPLACE"), ("death", "DEATHDATE", "DEATHPLACE")] {
            let x = find(kind);
            set_all(&mut c, date, x.as_ref().and_then(|b| vcard_date(&b["date"])).map(|d| vec![p(date, d)]).unwrap_or_default());
            set_all(&mut c, place, x.as_ref().and_then(|b| place_prop(place, &b["place"])).map(|pr| vec![pr]).unwrap_or_default());
        }
    }
    if let Some(s) = o.get("speakToAs") {
        let g = s["grammaticalGender"].as_str().filter(|g| matches!(*g, "animate" | "common" | "feminine" | "inanimate" | "masculine" | "neuter"));
        set_all(&mut c, "GRAMGENDER", g.map(|g| vec![p("GRAMGENDER", g.to_ascii_uppercase())]).unwrap_or_default());
        let props = s["pronouns"]
            .as_object()
            .into_iter()
            .flatten()
            .filter_map(|(_, x)| {
                let v = x["pronouns"].as_str().filter(|v| !v.trim().is_empty())?;
                Some(Prop { name: "PRONOUNS".into(), params: type_param(x).into_iter().chain(pref_param(x)).collect(), value: escape(v) })
            })
            .collect();
        set_all(&mut c, "PRONOUNS", props);
    }
    if let Some(v) = o.get("onlineServices") {
        let (mut social, mut impp) = (vec![], vec![]);
        for (_, x) in v.as_object().into_iter().flatten() {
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
                    impp.push(Prop { name: "IMPP".into(), params, value: u });
                }
                continue;
            }
            match (uri, user) {
                (Some(u), user) => {
                    if let Some(n) = user {
                        params.push(("USERNAME".into(), param_text(&n)));
                    }
                    social.push(Prop { name: "SOCIALPROFILE".into(), params, value: u });
                }
                (None, Some(n)) => {
                    params.insert(0, ("VALUE".into(), "text".into()));
                    social.push(Prop { name: "SOCIALPROFILE".into(), params, value: escape(&n) });
                }
                _ => {}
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
            .filter_map(|(_, x)| {
                let l = x["language"].as_str().filter(|l| !l.is_empty() && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))?;
                Some(Prop { name: "LANG".into(), params: type_param(x).into_iter().chain(pref_param(x)).collect(), value: l.into() })
            })
            .collect();
        set_all(&mut c, "LANG", props);
    }
    if let Some(v) = o.get("links") {
        let (mut urls, mut contact) = (vec![], vec![]);
        for (_, x) in v.as_object().into_iter().flatten() {
            let Some(uri) = x["uri"].as_str().and_then(clean) else { continue };
            let params: Vec<(String, String)> = type_param(x).into_iter().chain(pref_param(x)).collect();
            if x["kind"].as_str() == Some("contact") {
                contact.push(Prop { name: "CONTACT-URI".into(), params, value: uri });
            } else {
                urls.push(Prop { name: "URL".into(), params, value: uri });
            }
        }
        set_all(&mut c, "URL", urls);
        set_all(&mut c, "CONTACT-URI", contact);
    }
    if c.prop("CREATED").is_none() && card.is_none() {
        let when = o.get("created").and_then(|v| v.as_str()).and_then(|v| DateTime::parse_from_rfc3339(v).ok()).map(|d| d.with_timezone(&Utc)).unwrap_or_else(Utc::now);
        c.props.push(p("CREATED", ical::fmt_utc(when)));
    }
    if let Some(m) = o.get("media") {
        let photo = m.as_object().and_then(|m| m.values().find(|x| x["kind"].as_str() == Some("photo")).and_then(|x| x["uri"].as_str().map(String::from)));
        let props = photo
            .map(|uri| match uri.strip_prefix("data:").and_then(|r| r.split_once(";base64,")) {
                Some((mime, data)) => {
                    let ty = mime.rsplit('/').next().unwrap_or("jpeg").to_ascii_uppercase();
                    vec![Prop { name: "PHOTO".into(), params: vec![("ENCODING".into(), "b".into()), ("TYPE".into(), ty)], value: data.into() }]
                }
                None => vec![Prop { name: "PHOTO".into(), params: vec![("VALUE".into(), "uri".into())], value: uri }],
            })
            .unwrap_or_default();
        set_all(&mut c, "PHOTO", props);
    }
    if o.get("kind").and_then(|k| k.as_str()) == Some("group") || o.contains_key("members") {
        set_all(&mut c, "X-ADDRESSBOOKSERVER-KIND", vec![p("X-ADDRESSBOOKSERVER-KIND", "group")]);
        let members = o
            .get("members")
            .and_then(|m| m.as_object())
            .into_iter()
            .flatten()
            .filter(|(_, on)| on.as_bool().unwrap_or(false))
            .map(|(m, _)| p("X-ADDRESSBOOKSERVER-MEMBER", if m.starts_with("urn:uuid:") { m.clone() } else { format!("urn:uuid:{m}") }))
            .collect();
        set_all(&mut c, "X-ADDRESSBOOKSERVER-MEMBER", members);
    }
    if c.prop("FN").is_none() {
        c.props.push(p("FN", ""));
    }
    set_all(&mut c, "REV", vec![p("REV", ical::fmt_utc(Utc::now()))]);
    Ok(c)
}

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
