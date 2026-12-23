//! JMAP for Tasks (draft-ietf-jmap-tasks): Task objects are the VTODOs of
//! the CalDAV store, as JSCalendar Tasks (RFC 8984 5.2). On top of what
//! events share, a task has `progress` (VTODO STATUS, with RFC
//! 10051's FAILED and PENDING), `progressUpdated` (COMPLETED or LAST-MODIFIED),
//! `estimatedDuration` and Picacho's `pinal.tech:waiting` (RFC 8984 3.3
//! vendor property: waiting on others, kept as NEEDS-ACTION with
//! `X-PICACHO-TASK-STATUS:WAITING`, as the Picacho app writes over
//! CalDAV). These are mapped for the master and for each changed
//! occurrence (`task_fields`, `apply_task_fields`, called from
//! src/dav/jscal.rs); `priority`, `keywords`, `relatedTo`, `start`, `due`,
//! `recurrenceRule` and `recurrenceOverrides` are in src/dav/jscal.rs.
use crate::dav::ical::{self, Comp, Prop};
use crate::dav::jscal;
use serde_json::{json, Map, Value};

/// The vendor property of a task that waits on others.
pub const WAITING: &str = "pinal.tech:waiting";
/// Its VTODO property (`X-PICACHO-TASK-STATUS:WAITING`).
const TASK_STATUS: &str = "X-PICACHO-TASK-STATUS";

fn prop(name: &str, value: impl Into<String>) -> Prop {
    Prop { name: name.into(), params: vec![], value: value.into() }
}

fn set(c: &mut Comp, name: &str, v: Option<Prop>) {
    c.props.retain(|p| !p.name.eq_ignore_ascii_case(name));
    if let Some(v) = v {
        c.props.push(v);
    }
}

fn utc_text(v: &str) -> Option<String> {
    let t = ical::parse_utc(v)?;
    Some(t.format("%Y-%m-%dT%H:%M:%SZ").to_string())
}

/// Whether a VTODO is still to do and not under way (STATUS NEEDS-ACTION
/// or none, not completed): the only state that can be waiting.
fn to_do(c: &Comp) -> bool {
    let status = c.prop("STATUS").map(|s| s.value.trim().to_ascii_uppercase()).unwrap_or_default();
    matches!(status.as_str(), "" | "NEEDS-ACTION") && c.prop("COMPLETED").is_none()
}

/// The Task properties of one VTODO (the master or a changed occurrence),
/// in place of the Event `status`.
pub(crate) fn task_fields(c: &Comp, o: &mut Map<String, Value>) {
    let status = c.prop("STATUS").map(|s| s.value.trim().to_ascii_uppercase()).unwrap_or_default();
    // How `failed` was kept before STATUS:FAILED.
    let failed = c.prop("X-JMAP-PROGRESS").is_some_and(|x| x.value.trim().eq_ignore_ascii_case("failed"));
    let progress = match status.as_str() {
        "COMPLETED" => "completed",
        "IN-PROCESS" => "in-process",
        "FAILED" => "failed",
        "PENDING" => "pending",
        "CANCELLED" if failed => "failed",
        "CANCELLED" => "cancelled",
        _ if c.prop("COMPLETED").is_some() => "completed",
        _ => "needs-action",
    };
    o.remove("status");
    o.insert("progress".into(), json!(progress));
    let updated = c.prop("COMPLETED").filter(|_| progress == "completed").or(c.prop("LAST-MODIFIED")).and_then(|p| utc_text(&p.value));
    o.insert("progressUpdated".into(), updated.map(Value::from).unwrap_or(Value::Null));
    if let Some(d) = c.prop("ESTIMATED-DURATION").and_then(|d| ical::parse_duration(&d.value)) {
        o.insert("estimatedDuration".into(), json!(jscal::duration_text(d.num_seconds())));
    }
    // Waiting only while still to do: an app that starts or finishes the
    // task changes STATUS, which wins.
    let waiting = c.prop(TASK_STATUS).is_some_and(|x| x.value.trim().eq_ignore_ascii_case("WAITING"));
    if waiting && progress == "needs-action" {
        o.insert(WAITING.into(), json!(true));
    }
}

/// Write the Task properties `o` names onto a VTODO (master or
/// occurrence), after the rest of the JSCalendar object.
pub(crate) fn apply_task_fields(c: &mut Comp, o: &Map<String, Value>) -> Result<(), String> {
    if let Some(v) = o.get("progress") {
        // null resets it to its default (RFC 8984 5.2.5).
        let p = match v {
            Value::Null => "needs-action",
            Value::String(s) => s.as_str(),
            _ => return Err("progress must be a string".into()),
        };
        let status = match p {
            "needs-action" => "NEEDS-ACTION",
            "pending" => "PENDING",
            "in-process" => "IN-PROCESS",
            "completed" => "COMPLETED",
            "failed" => "FAILED",
            "cancelled" => "CANCELLED",
            other => return Err(format!("Unknown progress {}", other.chars().take(64).collect::<String>())),
        };
        set(c, "STATUS", Some(prop("STATUS", status)));
        set(c, "X-JMAP-PROGRESS", None);
        if p == "completed" {
            if c.prop("COMPLETED").is_none() {
                let when = o.get("progressUpdated").and_then(|v| v.as_str()).and_then(|v| chrono::DateTime::parse_from_rfc3339(v).ok()).map(|d| d.with_timezone(&chrono::Utc)).unwrap_or_else(chrono::Utc::now);
                set(c, "COMPLETED", Some(prop("COMPLETED", ical::fmt_utc(when))));
            }
            set(c, "PERCENT-COMPLETE", Some(prop("PERCENT-COMPLETE", "100")));
        } else {
            set(c, "COMPLETED", None);
        }
    }
    if let Some(v) = o.get("estimatedDuration") {
        let d = match v {
            Value::Null => None,
            Value::String(s) => Some(ical::parse_duration(s).filter(|d| *d >= chrono::Duration::zero()).ok_or("Invalid estimatedDuration")?),
            _ => return Err("Invalid estimatedDuration".into()),
        };
        set(c, "ESTIMATED-DURATION", d.map(|d| prop("ESTIMATED-DURATION", jscal::duration_text(d.num_seconds()))));
    }
    if o.contains_key(WAITING) || o.contains_key("progress") {
        let waiting = match o.get(WAITING) {
            Some(v) => v.as_bool().unwrap_or(false),
            None => c.prop(TASK_STATUS).is_some_and(|x| x.value.trim().eq_ignore_ascii_case("WAITING")),
        };
        // A task under way or finished isn't waiting any more.
        let waiting = waiting && to_do(c);
        set(c, TASK_STATUS, waiting.then(|| prop(TASK_STATUS, "WAITING")));
        if waiting && c.prop("STATUS").is_none() {
            c.props.push(prop("STATUS", "NEEDS-ACTION"));
        }
    }
    Ok(())
}

/// A VTODO calendar object as a JSCalendar Task.
pub fn to_jstask(cal: &Comp) -> Option<Map<String, Value>> {
    let mut o = jscal::to_jscalendar(cal)?;
    o.insert("@type".into(), json!("Task"));
    Some(o)
}

/// Write a JSCalendar Task onto a VTODO (new, or `current`, keeping what
/// JSON doesn't describe).
pub fn apply_jstask(current: Option<&Comp>, o: &Map<String, Value>) -> Result<Comp, String> {
    let mut o2 = o.clone();
    o2.insert("@type".into(), json!("Task"));
    o2.remove("taskListIds");
    let cal = jscal::apply_jscalendar(current, &o2)?;
    if !cal.comps.iter().any(|c| c.name == "VTODO" && c.prop("RECURRENCE-ID").is_none()) {
        return Err("not a task".into());
    }
    Ok(cal)
}

#[cfg(test)]
#[path = "tasks_tests.rs"]
mod tasks_tests;
