//! iCalendar and vCard in their JSON and XML forms: jCal (RFC 7265), xCal
//! (RFC 6321), jCard (RFC 7095) and xCard (RFC 6351). Objects are stored as
//! iCalendar / vCard text; these convert at the edges, for clients that
//! send or ask for `application/calendar+json`, `application/calendar+xml`,
//! `application/vcard+json` or `application/vcard+xml` (PUT, GET with
//! Accept, calendar-data / address-data in REPORTs, and scheduling outbox
//! POSTs).
use super::ical::{Comp, Prop};
use crate::xml::{Element, Node as XNode, Writer};
use serde_json::{json, Map, Value};

pub const XCAL_NS: &str = "urn:ietf:params:xml:ns:icalendar-2.0";
pub const XCARD_NS: &str = "urn:ietf:params:xml:ns:vcard-4.0";

/// The media types besides text/calendar and text/vcard.
pub const CAL_JSON: &str = "application/calendar+json";
pub const CAL_XML: &str = "application/calendar+xml";
pub const CARD_JSON: &str = "application/vcard+json";
pub const CARD_XML: &str = "application/vcard+xml";

/// The value type of a property without a VALUE parameter (RFC 5545 3.8,
/// RFC 6350 6, RFC 7265 Appendix).
fn default_type(name: &str, card: bool) -> &'static str {
    let n = name.to_ascii_uppercase();
    if card {
        return match n.as_str() {
            "BDAY" | "ANNIVERSARY" | "DEATHDATE" => "date-and-or-time",
            "REV" | "CREATED" => "timestamp",
            "PHOTO" | "LOGO" | "SOUND" | "URL" | "SOURCE" | "KEY" | "FBURL" | "CALADRURI" | "CALURI" | "MEMBER" | "IMPP" | "GEO" | "CONTACT-URI" | "SOCIALPROFILE" => "uri",
            "TZ" => "text",
            "LANG" => "language-tag",
            "VERSION" => "text",
            _ => "text",
        };
    }
    match n.as_str() {
        "DTSTART" | "DTEND" | "DUE" | "RECURRENCE-ID" | "EXDATE" | "RDATE" | "COMPLETED" | "CREATED" | "DTSTAMP" | "LAST-MODIFIED" | "ACKNOWLEDGED" => "date-time",
        "DURATION" | "REFRESH-INTERVAL" | "ESTIMATED-DURATION" => "duration",
        "RRULE" | "EXRULE" => "recur",
        "GEO" => "float",
        "PERCENT-COMPLETE" | "PRIORITY" | "SEQUENCE" | "REPEAT" => "integer",
        "TZOFFSETFROM" | "TZOFFSETTO" => "utc-offset",
        "ATTENDEE" | "ORGANIZER" | "TZURL" | "URL" | "SOURCE" | "CONFERENCE" | "IMAGE" => "uri",
        "ATTACH" => "uri",
        "FREEBUSY" => "period",
        "TRIGGER" => "duration",
        _ => "text",
    }
}

/// Properties whose value is a comma-separated list.
fn multi(name: &str) -> bool {
    matches!(name.to_ascii_uppercase().as_str(), "CATEGORIES" | "RESOURCES" | "EXDATE" | "RDATE" | "FREEBUSY" | "NICKNAME")
}

/// Structured vCard values (`;` separated components).
fn structured(name: &str) -> bool {
    matches!(name.to_ascii_uppercase().as_str(), "N" | "ADR" | "ORG" | "GENDER" | "CLIENTPIDMAP" | "X-JSCONTACT-N" | "X-JSCONTACT-ADR" | "X-PHONETIC-N" | "X-PHONETIC-ADR")
}

fn unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars();
    while let Some(c) = it.next() {
        if c == '\\' {
            match it.next() {
                Some('n') | Some('N') => out.push('\n'),
                Some(x) => out.push(x),
                None => {}
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('\n', "\\n").replace(',', "\\,").replace(';', "\\;")
}

/// Split on a separator not escaped with a backslash.
fn split_unescaped(s: &str, sep: char) -> Vec<String> {
    let mut out = vec![];
    let mut cur = String::new();
    let mut esc = false;
    for c in s.chars() {
        if esc {
            cur.push('\\');
            cur.push(c);
            esc = false;
        } else if c == '\\' {
            esc = true;
        } else if c == sep {
            out.push(std::mem::take(&mut cur));
        } else {
            cur.push(c);
        }
    }
    out.push(cur);
    out
}

/// iCalendar date/time text -> jCal form (`2026-11-24T09:00:00Z`).
fn to_iso(v: &str, ty: &str) -> String {
    let v = v.trim();
    match ty {
        _ if !v.is_ascii() => v.to_string(),
        "date" if v.len() == 8 => format!("{}-{}-{}", &v[..4], &v[4..6], &v[6..8]),
        "date-time" | "timestamp" if v.len() >= 15 && v.as_bytes()[8] == b'T' => {
            format!("{}-{}-{}T{}:{}:{}{}", &v[..4], &v[4..6], &v[6..8], &v[9..11], &v[11..13], &v[13..15], &v[15..])
        }
        "time" if v.len() >= 6 => format!("{}:{}:{}{}", &v[..2], &v[2..4], &v[4..6], &v[6..]),
        "utc-offset" if v.len() >= 5 => format!("{}:{}", &v[..3], &v[3..5]),
        _ => v.to_string(),
    }
}

fn from_iso(v: &str, ty: &str) -> String {
    let v = v.trim();
    match ty {
        "utc-offset" => v.replace(':', ""),
        "time" => v.replace(':', ""),
        "date" | "date-time" | "timestamp" | "date-and-or-time" => {
            if let Some(rest) = v.strip_prefix("--") {
                return format!("--{}", rest.replace(['-', ':'], ""));
            }
            match v.split_once('T') {
                Some((d, t)) => format!("{}T{}", d.replace('-', ""), t.replace(':', "")),
                None if v.starts_with('T') => v.replace(':', ""),
                None => v.replace('-', ""),
            }
        }
        _ => v.to_string(),
    }
}

/// A RECUR value -> jCal's object.
fn recur_json(v: &str) -> Value {
    let mut o = Map::new();
    for part in v.split(';') {
        let Some((k, val)) = part.split_once('=') else { continue };
        let key = k.to_ascii_lowercase();
        let one = |x: &str| -> Value {
            if matches!(key.as_str(), "count" | "interval" | "bysecond" | "byminute" | "byhour" | "bymonthday" | "byyearday" | "byweekno" | "bysetpos") {
                x.parse::<i64>().map(Value::from).unwrap_or_else(|_| json!(x))
            } else if key == "until" {
                json!(to_iso(x, if x.len() == 8 { "date" } else { "date-time" }))
            } else {
                json!(x)
            }
        };
        let vals: Vec<&str> = val.split(',').collect();
        let val = if vals.len() == 1 { one(vals[0]) } else { Value::Array(vals.iter().map(|x| one(x)).collect()) };
        o.insert(key, val);
    }
    Value::Object(o)
}

fn recur_text(v: &Value) -> String {
    let Some(o) = v.as_object() else { return v.as_str().unwrap_or("").to_string() };
    let mut parts = vec![];
    // FREQ first (RFC 5545 3.3.10 recommends it).
    let mut keys: Vec<&String> = o.keys().collect();
    keys.sort_by_key(|k| *k != "freq");
    for k in keys {
        let val = &o[k];
        let s = |x: &Value| -> String {
            match x {
                Value::String(t) if k == "until" => from_iso(t, if t.len() == 10 { "date" } else { "date-time" }),
                Value::String(t) => t.clone(),
                other => other.to_string(),
            }
        };
        let text = match val {
            Value::Array(a) => a.iter().map(s).collect::<Vec<_>>().join(","),
            x => s(x),
        };
        parts.push(format!("{}={text}", k.to_ascii_uppercase()));
    }
    parts.join(";")
}

/// One property's jCal/jCard values.
fn values_json(p: &Prop, ty: &str, card: bool) -> Vec<Value> {
    let name = p.base_name().to_ascii_uppercase();
    if ty == "recur" {
        return vec![recur_json(&p.value)];
    }
    if structured(&name) && card {
        let comps: Vec<Value> = split_unescaped(&p.value, ';')
            .iter()
            .map(|c| {
                let items: Vec<String> = split_unescaped(c, ',').iter().map(|x| unescape(x)).collect();
                if items.len() > 1 { json!(items) } else { json!(items.into_iter().next().unwrap_or_default()) }
            })
            .collect();
        return vec![Value::Array(comps)];
    }
    if name == "GEO" && !card {
        let nums: Vec<Value> = p.value.split(';').filter_map(|x| x.trim().parse::<f64>().ok()).map(Value::from).collect();
        return vec![Value::Array(nums)];
    }
    if name == "REQUEST-STATUS" {
        let parts: Vec<String> = split_unescaped(&p.value, ';').iter().map(|x| unescape(x)).collect();
        return vec![json!(parts)];
    }
    let items: Vec<String> = if multi(&name) { split_unescaped(&p.value, ',') } else { vec![p.value.clone()] };
    items
        .into_iter()
        .map(|v| match ty {
            "integer" => v.trim().parse::<i64>().map(Value::from).unwrap_or_else(|_| json!(v)),
            "float" => v.trim().parse::<f64>().map(Value::from).unwrap_or_else(|_| json!(v)),
            "boolean" => json!(v.eq_ignore_ascii_case("TRUE")),
            "text" | "unknown" => json!(unescape(&v)),
            "period" => {
                let (a, b) = v.split_once('/').unwrap_or((&v, ""));
                let bt = if b.starts_with('P') || b.starts_with("-P") || b.starts_with("+P") { "duration" } else { "date-time" };
                json!(format!("{}/{}", to_iso(a, "date-time"), to_iso(b, bt)))
            }
            t => json!(to_iso(&v, t)),
        })
        .collect()
}

fn prop_type(p: &Prop, card: bool) -> String {
    p.param("VALUE").map(|v| v.to_ascii_lowercase()).unwrap_or_else(|| default_type(p.base_name(), card).to_string())
}

/// A vCard group name (RFC 6350 3.3: letters, digits and hyphens).
fn valid_group(g: &str) -> bool {
    !g.is_empty() && g.len() <= 64 && g.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn params_json(p: &Prop) -> Value {
    let mut o = Map::new();
    // RFC 7095 3.3.1.2: a vCard group is the "group" parameter.
    if let Some(g) = p.group() {
        o.insert("group".into(), json!(g.to_ascii_lowercase()));
    }
    for (k, v) in &p.params {
        if k.eq_ignore_ascii_case("VALUE") {
            continue;
        }
        let vals: Vec<String> = v.split(',').map(|x| x.trim_matches('"').to_string()).collect();
        o.insert(k.to_ascii_lowercase(), if vals.len() > 1 { json!(vals) } else { json!(v.trim_matches('"')) });
    }
    Value::Object(o)
}

fn comp_json(c: &Comp, card: bool) -> Value {
    let props: Vec<Value> = c
        .props
        .iter()
        .map(|p| {
            let ty = prop_type(p, card);
            let mut a = vec![json!(p.base_name().to_ascii_lowercase()), params_json(p), json!(ty)];
            a.extend(values_json(p, &ty, card));
            Value::Array(a)
        })
        .collect();
    if card {
        return json!([c.name.to_ascii_lowercase(), props]);
    }
    let subs: Vec<Value> = c.comps.iter().map(|x| comp_json(x, card)).collect();
    json!([c.name.to_ascii_lowercase(), props, subs])
}

/// iCalendar -> jCal (RFC 7265).
pub fn to_jcal(c: &Comp) -> Value {
    comp_json(c, false)
}

/// vCard -> jCard (RFC 7095). Several cards become an array of them.
pub fn to_jcard(c: &Comp) -> Value {
    comp_json(c, true)
}

fn value_text(v: &Value, ty: &str, name: &str, card: bool) -> String {
    match v {
        Value::String(s) => match ty {
            "text" | "unknown" => escape(s),
            "period" => {
                let (a, b) = s.split_once('/').unwrap_or((s, ""));
                let bt = if b.contains('P') { "duration" } else { "date-time" };
                format!("{}/{}", from_iso(a, "date-time"), from_iso(b, bt))
            }
            t => from_iso(s, t),
        },
        Value::Bool(b) => if *b { "TRUE" } else { "FALSE" }.into(),
        Value::Number(n) => n.to_string(),
        Value::Array(a) if structured(name) && card || name.eq_ignore_ascii_case("REQUEST-STATUS") => a
            .iter()
            .map(|x| match x {
                Value::Array(items) => items.iter().map(|i| escape(i.as_str().unwrap_or(""))).collect::<Vec<_>>().join(","),
                Value::String(s) => escape(s),
                other => other.to_string(),
            })
            .collect::<Vec<_>>()
            .join(";"),
        Value::Array(a) if name.eq_ignore_ascii_case("GEO") => a.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(";"),
        Value::Object(_) => recur_text(v),
        other => other.to_string(),
    }
}

fn comp_from_json(v: &Value, card: bool) -> Result<Comp, String> {
    let a = v.as_array().ok_or("a component is an array")?;
    let name = a.first().and_then(|x| x.as_str()).ok_or("a component needs a name")?.to_ascii_uppercase();
    let mut c = Comp { name, ..Default::default() };
    for p in a.get(1).and_then(|x| x.as_array()).ok_or("a component needs properties")? {
        let pa = p.as_array().ok_or("a property is an array")?;
        if pa.len() < 4 {
            return Err("a property needs a name, parameters, a type and a value".into());
        }
        let pname = pa[0].as_str().ok_or("property name")?.to_ascii_uppercase();
        let ty = pa[2].as_str().ok_or("property type")?.to_ascii_lowercase();
        let mut params: Vec<(String, String)> = vec![];
        let mut group = None;
        for (k, v) in pa[1].as_object().into_iter().flatten() {
            // RFC 7095 3.3.1.2: the group goes back before the name.
            if card && k.eq_ignore_ascii_case("group") {
                group = v.as_str().filter(|g| valid_group(g)).map(String::from);
                continue;
            }
            let val = match v {
                Value::Array(x) => x.iter().filter_map(|i| i.as_str()).map(|s| if s.contains([':', ';', ',']) { format!("\"{s}\"") } else { s.to_string() }).collect::<Vec<_>>().join(","),
                Value::String(s) if s.contains([':', ';', ',']) => format!("\"{s}\""),
                Value::String(s) => s.clone(),
                other => other.to_string(),
            };
            params.push((k.to_ascii_uppercase(), val));
        }
        if ty != default_type(&pname, card) && ty != "unknown" {
            params.push(("VALUE".into(), ty.to_ascii_uppercase()));
        }
        let vals: Vec<String> = pa[3..].iter().map(|x| value_text(x, &ty, &pname, card)).collect();
        let name = match group {
            Some(g) => format!("{g}.{pname}"),
            None => pname,
        };
        c.props.push(Prop { name, params, value: vals.join(",") });
    }
    if !card {
        for sub in a.get(2).and_then(|x| x.as_array()).into_iter().flatten() {
            c.comps.push(comp_from_json(sub, card)?);
        }
    }
    Ok(c)
}

/// jCal -> iCalendar.
pub fn from_jcal(text: &str) -> Result<Comp, String> {
    let v: Value = serde_json::from_str(text).map_err(|e| e.to_string())?;
    let c = comp_from_json(&v, false)?;
    if c.name != "VCALENDAR" {
        return Err("jCal must hold a vcalendar".into());
    }
    Ok(c)
}

/// jCard -> vCard (the first card of an array of them).
pub fn from_jcard(text: &str) -> Result<Comp, String> {
    let v: Value = serde_json::from_str(text).map_err(|e| e.to_string())?;
    let v = match &v {
        Value::Array(a) if a.first().is_some_and(|x| x.is_array()) => a[0].clone(),
        _ => v,
    };
    let c = comp_from_json(&v, true)?;
    if c.name != "VCARD" {
        return Err("jCard must hold a vcard".into());
    }
    Ok(c)
}

// ------------------------------------------------------------------ XML

fn xml_comp(w: &mut Writer, ns: &str, c: &Comp, card: bool) {
    w.open(ns, &c.name.to_ascii_lowercase());
    if !card {
        w.open(ns, "properties");
    }
    // RFC 6351 3.4: a vCard group's properties go in <group name="…">,
    // one element for each run of lines in the same group.
    let mut open_group: Option<String> = None;
    for p in &c.props {
        let group = p.group().filter(|_| card).map(str::to_ascii_lowercase);
        if open_group != group {
            if open_group.take().is_some() {
                w.close(ns, "group");
            }
            if let Some(g) = &group {
                w.open_attrs(ns, "group", &[("name", g)]);
                open_group = Some(g.clone());
            }
        }
        let ty = prop_type(p, card);
        let el = p.base_name().to_ascii_lowercase();
        w.open(ns, &el);
        let params: Vec<&(String, String)> = p.params.iter().filter(|(k, _)| !k.eq_ignore_ascii_case("VALUE")).collect();
        if !params.is_empty() {
            w.open(ns, "parameters");
            for (k, v) in params {
                let pname = k.to_ascii_lowercase();
                w.open(ns, &pname);
                let pty = if matches!(pname.as_str(), "delegated-from" | "delegated-to" | "member" | "sent-by" | "dir" | "altrep") { "cal-address" } else { "text" };
                for item in v.split(',') {
                    w.text_el(ns, if pname == "dir" || pname == "altrep" { "uri" } else { pty }, item.trim_matches('"'));
                }
                w.close(ns, &pname);
            }
            w.close(ns, "parameters");
        }
        let vals = values_json(p, &ty, card);
        for v in vals {
            match v {
                Value::Object(o) => {
                    w.open(ns, "recur");
                    // RFC 6321 3.6.10: freq comes first.
                    let mut entries: Vec<(String, Value)> = o.into_iter().collect();
                    entries.sort_by_key(|(k, _)| k != "freq");
                    for (k, x) in entries {
                        match x {
                            Value::Array(items) => {
                                for i in items {
                                    w.text_el(ns, &k, &i.as_str().map(String::from).unwrap_or_else(|| i.to_string()));
                                }
                            }
                            other => w.text_el(ns, &k, &other.as_str().map(String::from).unwrap_or_else(|| other.to_string())),
                        }
                    }
                    w.close(ns, "recur");
                }
                Value::Array(items) if p.is("GEO") => {
                    w.open(ns, "geo");
                    if let (Some(a), Some(b)) = (items.first(), items.get(1)) {
                        w.text_el(ns, "latitude", &a.to_string());
                        w.text_el(ns, "longitude", &b.to_string());
                    }
                    w.close(ns, "geo");
                }
                Value::Array(items) => {
                    // vCard structured values: each component in its element (RFC 6351).
                    let names: &[&str] = match p.base_name().to_ascii_uppercase().as_str() {
                        "N" => &["surname", "given", "additional", "prefix", "suffix"],
                        "ADR" => &["pobox", "ext", "street", "locality", "region", "code", "country"],
                        "GENDER" => &["sex", "identity"],
                        _ => &[],
                    };
                    for (i, item) in items.iter().enumerate() {
                        let tag = names.get(i).copied().unwrap_or("text");
                        match item {
                            Value::Array(sub) => {
                                for s in sub {
                                    w.text_el(ns, tag, s.as_str().unwrap_or(""));
                                }
                            }
                            other => w.text_el(ns, tag, other.as_str().unwrap_or("")),
                        }
                    }
                }
                // RFC 6321 3.6.9: a period is its start and its end or duration.
                Value::String(s) if ty == "period" && !card => {
                    let (a, b) = s.split_once('/').unwrap_or((&s, ""));
                    w.open(ns, "period");
                    w.text_el(ns, "start", a);
                    if !b.is_empty() {
                        w.text_el(ns, if b.contains('P') { "duration" } else { "end" }, b);
                    }
                    w.close(ns, "period");
                }
                Value::String(s) => w.text_el(ns, &ty, &s),
                other => w.text_el(ns, &ty, &other.to_string()),
            }
        }
        w.close(ns, &el);
    }
    if open_group.is_some() {
        w.close(ns, "group");
    }
    if !card {
        w.close(ns, "properties");
        if !c.comps.is_empty() {
            w.open(ns, "components");
            for s in &c.comps {
                xml_comp(w, ns, s, card);
            }
            w.close(ns, "components");
        }
    }
    w.close(ns, &c.name.to_ascii_lowercase());
}

/// iCalendar -> xCal (RFC 6321).
pub fn to_xcal(c: &Comp) -> String {
    let mut w = Writer::new().prefix("C", XCAL_NS);
    w.open(XCAL_NS, "icalendar");
    xml_comp(&mut w, XCAL_NS, c, false);
    w.close(XCAL_NS, "icalendar");
    w.finish()
}

/// vCard -> xCard (RFC 6351).
pub fn to_xcard(c: &Comp) -> String {
    let mut w = Writer::new().prefix("V", XCARD_NS);
    w.open(XCARD_NS, "vcards");
    xml_comp(&mut w, XCARD_NS, c, true);
    w.close(XCARD_NS, "vcards");
    w.finish()
}

fn elements(e: &Element) -> impl Iterator<Item = &Element> {
    e.children.iter().filter_map(|n| if let XNode::Element(x) = n { Some(x) } else { None })
}

fn comp_from_xml(e: &Element, card: bool) -> Result<Comp, String> {
    let mut c = Comp { name: e.name.to_ascii_uppercase(), ..Default::default() };
    // RFC 6351 3.4: a <group name="…">'s properties are in that group.
    let props: Vec<(Option<String>, &Element)> = if card {
        elements(e)
            .flat_map(|x| {
                if x.name.eq_ignore_ascii_case("group") {
                    let g = x.attr("name").filter(|g| valid_group(g)).map(String::from);
                    elements(x).map(|p| (g.clone(), p)).collect::<Vec<_>>()
                } else {
                    vec![(None, x)]
                }
            })
            .collect()
    } else {
        e.child(&e.ns, "properties").map(|p| elements(p).map(|x| (None, x)).collect()).unwrap_or_default()
    };
    for (group, p) in props {
        let pname = p.name.to_ascii_uppercase();
        if pname == "GROUP" {
            continue;
        }
        let mut params = vec![];
        if let Some(ps) = p.child(&p.ns, "parameters") {
            for pe in elements(ps) {
                let vals: Vec<String> = elements(pe).map(|x| x.text()).collect();
                let v = vals.iter().map(|s| if s.contains([':', ';', ',']) { format!("\"{s}\"") } else { s.clone() }).collect::<Vec<_>>().join(",");
                params.push((pe.name.to_ascii_uppercase(), v));
            }
        }
        let vals: Vec<&Element> = elements(p).filter(|x| x.name != "parameters").collect();
        let Some(first) = vals.first() else { continue };
        let ty = first.name.to_ascii_lowercase();
        let value = match ty.as_str() {
            "recur" => {
                let mut o = Map::new();
                for r in elements(first) {
                    let t = r.text();
                    match o.get_mut(&r.name) {
                        Some(Value::Array(a)) => a.push(json!(t)),
                        Some(x) => *x = json!([x.clone(), t]),
                        None => {
                            o.insert(r.name.clone(), json!(t));
                        }
                    }
                }
                recur_text(&Value::Object(o))
            }
            "geo" if !card => format!("{};{}", first.find_text("latitude"), first.find_text("longitude")),
            // RFC 6321 3.6.9: <period><start/><end/> or <duration/></period>.
            "period" if !card => vals
                .iter()
                .filter(|x| x.name == "period")
                .map(|x| {
                    let start = x.child(&x.ns, "start").map(|e| e.text());
                    let end = x.child(&x.ns, "end").or_else(|| x.child(&x.ns, "duration")).map(|e| e.text());
                    let s = match (start, end) {
                        (Some(a), Some(b)) => format!("{}/{}", a.trim(), b.trim()),
                        _ => x.text(),
                    };
                    value_text(&json!(s), "period", &pname, card)
                })
                .collect::<Vec<_>>()
                .join(","),
            "surname" | "pobox" | "sex" => {
                // Structured: components in order, by element name.
                let order: &[&str] = match pname.as_str() {
                    "N" => &["surname", "given", "additional", "prefix", "suffix"],
                    "ADR" => &["pobox", "ext", "street", "locality", "region", "code", "country"],
                    _ => &["sex", "identity"],
                };
                order.iter().map(|k| vals.iter().filter(|x| x.name == *k).map(|x| escape(&x.text())).collect::<Vec<_>>().join(",")).collect::<Vec<_>>().join(";")
            }
            "text" if structured(&pname) && card => vals.iter().map(|x| escape(&x.text())).collect::<Vec<_>>().join(";"),
            t => vals.iter().filter(|x| x.name == t).map(|x| value_text(&json!(x.text()), t, &pname, card)).collect::<Vec<_>>().join(","),
        };
        let real_ty = if matches!(ty.as_str(), "surname" | "pobox" | "sex" | "geo") { default_type(&pname, card).to_string() } else { ty.clone() };
        if real_ty != default_type(&pname, card) && real_ty != "unknown" {
            params.push(("VALUE".into(), real_ty.to_ascii_uppercase()));
        }
        let name = match group {
            Some(g) => format!("{g}.{pname}"),
            None => pname,
        };
        c.props.push(Prop { name, params, value });
    }
    if !card {
        if let Some(cs) = e.child(&e.ns, "components") {
            for s in elements(cs) {
                c.comps.push(comp_from_xml(s, card)?);
            }
        }
    }
    Ok(c)
}

/// xCal -> iCalendar.
pub fn from_xcal(text: &str) -> Result<Comp, String> {
    let doc = crate::xml::parse(text.as_bytes())?;
    let cal = if doc.name == "icalendar" { elements(&doc).find(|e| e.name == "vcalendar").ok_or("no vcalendar")? } else { &doc };
    comp_from_xml(cal, false)
}

/// xCard -> vCard (the first card).
pub fn from_xcard(text: &str) -> Result<Comp, String> {
    let doc = crate::xml::parse(text.as_bytes())?;
    let card = if doc.name == "vcards" { elements(&doc).find(|e| e.name == "vcard").ok_or("no vcard")? } else { &doc };
    comp_from_xml(card, true)
}

/// Text in another form -> iCalendar/vCard text, by media type.
pub fn to_native(ctype: &str, body: &[u8]) -> Option<Result<String, String>> {
    let base = ctype.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    let text = String::from_utf8_lossy(body);
    let r = match base.as_str() {
        CAL_JSON => from_jcal(&text),
        CAL_XML => from_xcal(&text),
        CARD_JSON => from_jcard(&text),
        CARD_XML => from_xcard(&text),
        _ => return None,
    };
    Some(r.map(|c| super::ical::serialize(&c)))
}

/// Stored text in the form `ctype` asks for (None: as it is).
pub fn from_native(ctype: &str, text: &str) -> Option<String> {
    let base = ctype.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    if !matches!(base.as_str(), CAL_JSON | CAL_XML | CARD_JSON | CARD_XML) {
        return None;
    }
    let c = super::ical::parse(text).ok()?;
    Some(match base.as_str() {
        CAL_JSON => to_jcal(&c).to_string(),
        CAL_XML => to_xcal(&c),
        CARD_JSON => to_jcard(&c).to_string(),
        _ => to_xcard(&c),
    })
}

/// The best type an Accept header asks for among `offered` (None: the native one).
pub fn negotiate<'a>(accept: Option<&str>, offered: &[&'a str]) -> Option<&'a str> {
    let accept = accept?;
    let mut best: Option<(&str, f32)> = None;
    for item in accept.split(',') {
        let mut parts = item.split(';');
        let t = parts.next().unwrap_or("").trim().to_ascii_lowercase();
        let q = parts.find_map(|p| p.trim().strip_prefix("q=").and_then(|q| q.parse::<f32>().ok())).unwrap_or(1.0);
        if let Some(o) = offered.iter().find(|o| **o == t) {
            if q > 0.0 && best.is_none_or(|(_, bq)| q > bq) {
                best = Some((o, q));
            }
        }
    }
    best.map(|b| b.0)
}

#[cfg(test)]
mod tests {
    use super::*;
    const ICS: &str = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//x//y//EN\r\nBEGIN:VEVENT\r\nUID:e1\r\nDTSTAMP:20261101T120000Z\r\nDTSTART;TZID=Europe/Berlin:20261124T090000\r\nDURATION:PT1H\r\nRRULE:FREQ=WEEKLY;COUNT=3;BYDAY=MO,WE\r\nCATEGORIES:a,b\r\nSUMMARY:Lunch\\, then coffee\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";

    #[test]
    fn jcal_roundtrip() {
        let c = super::super::ical::parse(ICS).unwrap();
        let j = to_jcal(&c);
        assert_eq!(j[0], "vcalendar");
        let ev = &j[2][0];
        assert_eq!(ev[0], "vevent");
        let dtstart = ev[1].as_array().unwrap().iter().find(|p| p[0] == "dtstart").unwrap();
        assert_eq!(dtstart[1]["tzid"], "Europe/Berlin");
        assert_eq!(dtstart[3], "2026-11-24T09:00:00");
        let rrule = ev[1].as_array().unwrap().iter().find(|p| p[0] == "rrule").unwrap();
        assert_eq!(rrule[3]["count"], 3);
        let back = super::super::ical::serialize(&from_jcal(&j.to_string()).unwrap());
        assert!(back.contains("DTSTART;TZID=Europe/Berlin:20261124T090000"), "{back}");
        assert!(back.contains("RRULE:FREQ=WEEKLY;COUNT=3;BYDAY=MO,WE") || back.contains("RRULE:FREQ=WEEKLY;BYDAY=MO,WE;COUNT=3") || back.contains("FREQ=WEEKLY"), "{back}");
        assert!(back.contains("SUMMARY:Lunch\\, then coffee"), "{back}");
        assert!(back.contains("CATEGORIES:a,b"), "{back}");
    }

    #[test]
    fn vcard_groups_in_jcard_and_xcard() {
        // RFC 7095 3.3.1.2 and RFC 6351 3.4: a group is a parameter in
        // jCard and an element in xCard, never part of the name.
        let card = super::super::ical::parse("BEGIN:VCARD\r\nVERSION:4.0\r\nFN:A\r\nitem1.EMAIL:a@x.test\r\nitem1.X-ABLabel:Work\r\nTEL:1\r\nEND:VCARD\r\n").unwrap();
        let j = to_jcard(&card);
        let email = j[1].as_array().unwrap().iter().find(|p| p[0] == "email").unwrap();
        assert_eq!(email[1]["group"], "item1", "{j}");
        assert!(!j.to_string().contains("item1.email"), "{j}");
        let back = from_jcard(&j.to_string()).unwrap();
        assert_eq!(back, card);
        let x = to_xcard(&card);
        assert!(x.contains("group name=\"item1\"") && !x.contains("item1.email"), "{x}");
        assert_eq!(x.matches("group name=").count(), 1, "{x}");
        let back = from_xcard(&x).unwrap();
        assert_eq!(super::super::ical::serialize(&back), super::super::ical::serialize(&card), "{x}");
        // A group name that isn't one is dropped, not put in the name.
        let bad = r#"["vcard",[["version",{},"text","4.0"],["email",{"group":"a.b:c"},"text","a@x.test"]]]"#;
        assert_eq!(from_jcard(bad).unwrap().props[1].name, "EMAIL");
    }

    #[test]
    fn xcal_and_jcard() {
        let c = super::super::ical::parse(ICS).unwrap();
        let x = to_xcal(&c);
        assert!(x.contains("icalendar") && x.contains("date-time>2026-11-24T09:00:00</"), "{x}");
        let back = super::super::ical::serialize(&from_xcal(&x).unwrap());
        assert!(back.contains("DTSTART;TZID=Europe/Berlin:20261124T090000"), "{back}");
        let vcf = "BEGIN:VCARD\r\nVERSION:4.0\r\nUID:c1\r\nFN:Ana Ek\r\nN:Ek;Ana;;;\r\nEMAIL;TYPE=work:ana@example.se\r\nBDAY:19800101\r\nEND:VCARD\r\n";
        let card = super::super::ical::parse(vcf).unwrap();
        let j = to_jcard(&card);
        assert_eq!(j[0], "vcard");
        let back = super::super::ical::serialize(&from_jcard(&j.to_string()).unwrap());
        assert!(back.contains("FN:Ana Ek") && back.contains("N:Ek;Ana;;;") && back.contains("EMAIL;TYPE=work:ana@example.se"), "{back}");
        let xc = to_xcard(&card);
        let back = super::super::ical::serialize(&from_xcard(&xc).unwrap());
        assert!(back.contains("FN:Ana Ek") && back.contains("N:Ek;Ana;;;"), "{back}");
        assert_eq!(negotiate(Some("application/calendar+json, text/calendar;q=0.5"), &[CAL_JSON, CAL_XML]), Some(CAL_JSON));
    }
}

#[cfg(test)]
mod iso_tests {
    use super::*;

    #[test]
    fn dates_take_any_text() {
        for (v, ty) in [("20261224", "date"), ("20261224T090000Z", "date-time"), ("090000Z", "time"), ("+0100", "utc-offset")] {
            for v in crate::util::accented(v) {
                assert_eq!(to_iso(&v, ty), v, "kept as it is");
            }
        }
        assert_eq!(to_iso("20261224T090000Z", "date-time"), "2026-12-24T09:00:00Z");
    }
}
