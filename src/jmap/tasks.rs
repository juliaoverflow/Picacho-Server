//! JMAP for Tasks (draft-ietf-jmap-tasks): Task objects are the VTODOs of
//! the CalDAV store, as JSCalendar Tasks (RFC 8984 5.2). On top of what
//! events share, a task has `progress` (VTODO STATUS, with `failed` kept
//! as `X-JMAP-PROGRESS`), `progressUpdated` (COMPLETED or LAST-MODIFIED),
//! and `estimatedDuration`; `priority`, `keywords` and `relatedTo` (for
//! subtasks) are shared with events (src/dav/jscal.rs).
use crate::dav::ical::{Comp, Prop};
use crate::dav::jscal;
use serde_json::{json, Map, Value};

fn prop(name: &str, value: impl Into<String>) -> Prop {
    Prop { name: name.into(), params: vec![], value: value.into() }
}

fn master(cal: &Comp) -> Option<&Comp> {
    cal.comps.iter().find(|c| c.name == "VTODO" && c.prop("RECURRENCE-ID").is_none()).or_else(|| cal.comps.iter().find(|c| c.name == "VTODO"))
}

fn utc_text(v: &str) -> Option<String> {
    let t = crate::dav::ical::parse_utc(v)?;
    Some(t.format("%Y-%m-%dT%H:%M:%SZ").to_string())
}

/// A VTODO calendar object as a JSCalendar Task.
pub fn to_jstask(cal: &Comp) -> Option<Map<String, Value>> {
    let mut o = jscal::to_jscalendar(cal)?;
    let c = master(cal)?;
    o.insert("@type".into(), json!("Task"));
    let status = c.prop("STATUS").map(|s| s.value.to_ascii_uppercase()).unwrap_or_default();
    let failed = c.prop("X-JMAP-PROGRESS").is_some_and(|x| x.value.eq_ignore_ascii_case("failed"));
    let progress = match status.as_str() {
        "COMPLETED" => "completed",
        "IN-PROCESS" => "in-process",
        "CANCELLED" if failed => "failed",
        "CANCELLED" => "cancelled",
        _ if c.prop("COMPLETED").is_some() => "completed",
        _ => "needs-action",
    };
    o.remove("status");
    o.insert("progress".into(), json!(progress));
    let updated = c.prop("COMPLETED").filter(|_| progress == "completed").or(c.prop("LAST-MODIFIED")).and_then(|p| utc_text(&p.value));
    o.insert("progressUpdated".into(), updated.map(Value::from).unwrap_or(Value::Null));
    // priority, keywords and relatedTo come from jscal::to_jscalendar.
    if let Some(d) = c.prop("ESTIMATED-DURATION") {
        o.insert("estimatedDuration".into(), json!(d.value));
    }
    Some(o)
}

/// Write a JSCalendar Task onto a VTODO (new, or `current`, keeping what
/// JSON doesn't describe).
pub fn apply_jstask(current: Option<&Comp>, o: &Map<String, Value>) -> Result<Comp, String> {
    let mut o2 = o.clone();
    o2.insert("@type".into(), json!("Task"));
    let progress = o.get("progress").and_then(|p| p.as_str()).map(String::from);
    if let Some(p) = &progress {
        let status = match p.as_str() {
            "needs-action" | "pending" => "needs-action",
            "in-process" => "in-process",
            "completed" => "completed",
            "failed" | "cancelled" => "cancelled",
            other => return Err(format!("Unknown progress {other}")),
        };
        o2.insert("status".into(), json!(status));
    }
    for k in ["progress", "progressUpdated", "estimatedDuration", "taskListIds"] {
        o2.remove(k);
    }
    let mut cal = jscal::apply_jscalendar(current, &o2)?;
    let c = cal.comps.iter_mut().find(|c| c.name == "VTODO" && c.prop("RECURRENCE-ID").is_none()).ok_or("not a task")?;
    let set = |c: &mut Comp, name: &str, v: Option<Prop>| {
        c.props.retain(|p| !p.name.eq_ignore_ascii_case(name));
        if let Some(v) = v {
            c.props.push(v);
        }
    };
    if let Some(p) = &progress {
        set(c, "X-JMAP-PROGRESS", (p == "failed").then(|| prop("X-JMAP-PROGRESS", "failed")));
        if p == "completed" {
            if c.prop("COMPLETED").is_none() {
                let when = o.get("progressUpdated").and_then(|v| v.as_str()).and_then(|v| chrono::DateTime::parse_from_rfc3339(v).ok()).map(|d| d.with_timezone(&chrono::Utc)).unwrap_or_else(chrono::Utc::now);
                set(c, "COMPLETED", Some(prop("COMPLETED", when.format("%Y%m%dT%H%M%SZ").to_string())));
            }
            set(c, "PERCENT-COMPLETE", Some(prop("PERCENT-COMPLETE", "100")));
        } else {
            set(c, "COMPLETED", None);
        }
    }
    if let Some(v) = o.get("estimatedDuration") {
        set(c, "ESTIMATED-DURATION", v.as_str().map(|d| prop("ESTIMATED-DURATION", d)));
    }
    let now = chrono::Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
    set(c, "LAST-MODIFIED", Some(prop("LAST-MODIFIED", now)));
    Ok(cal)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn tasks_roundtrip() {
        let o: Map<String, Value> = serde_json::from_value(json!({"title": "Buy milk", "due": "2026-12-01T09:00:00", "timeZone": "Europe/Berlin", "progress": "in-process", "priority": 1, "keywords": {"home": true}})).unwrap();
        let cal = apply_jstask(None, &o).unwrap();
        let text = crate::dav::ical::serialize(&cal);
        assert!(text.contains("BEGIN:VTODO") && text.contains("STATUS:IN-PROCESS") && text.contains("PRIORITY:1") && text.contains("CATEGORIES:home"), "{text}");
        let back = to_jstask(&crate::dav::ical::parse(&text).unwrap()).unwrap();
        assert_eq!(back["progress"], "in-process");
        assert_eq!(back["priority"], 1);
        assert_eq!(back["keywords"]["home"], true);
        let done: Map<String, Value> = serde_json::from_value(json!({"progress": "failed"})).unwrap();
        let cal2 = apply_jstask(Some(&cal), &done).unwrap();
        assert_eq!(to_jstask(&cal2).unwrap()["progress"], "failed");
    }
}
