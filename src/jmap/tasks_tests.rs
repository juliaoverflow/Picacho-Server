//! Unit tests for src/jmap/tasks.rs: Tasks as VTODOs, with what the
//! Picacho app writes (waiting, cleared due dates, one repeat rule and
//! per-occurrence changes, dismissed reminders).
use super::*;

fn obj(v: Value) -> Map<String, Value> {
    serde_json::from_value(v).unwrap()
}

fn text(cal: &Comp) -> String {
    ical::serialize(cal)
}

/// A whole Task as Task/set sees it after a patch: what was read, with the
/// change merged in and patched-out properties as null.
fn patched(cal: &Comp, patch: Value) -> Map<String, Value> {
    let mut o = to_jstask(cal).unwrap();
    for (k, v) in obj(patch) {
        o.insert(k, v);
    }
    o
}

#[test]
fn tasks_roundtrip() {
    let o = obj(json!({"title": "Buy milk", "due": "2026-12-01T09:00:00", "timeZone": "Europe/Berlin", "progress": "in-process", "priority": 1, "keywords": {"home": true}}));
    let cal = apply_jstask(None, &o).unwrap();
    let t = text(&cal);
    assert!(t.contains("BEGIN:VTODO") && t.contains("STATUS:IN-PROCESS") && t.contains("PRIORITY:1") && t.contains("CATEGORIES:home"), "{t}");
    let back = to_jstask(&ical::parse(&t).unwrap()).unwrap();
    assert_eq!(back["progress"], "in-process");
    assert_eq!(back["priority"], 1);
    assert_eq!(back["keywords"]["home"], true);
    assert!(back.get("status").is_none());
    let done = obj(json!({"progress": "failed"}));
    let cal2 = apply_jstask(Some(&cal), &done).unwrap();
    assert_eq!(to_jstask(&cal2).unwrap()["progress"], "failed");
}

/// RFC 10051 §11.2: STATUS has both values of its own.
#[test]
fn failed_and_pending_are_the_same_over_caldav() {
    let cal = apply_jstask(None, &obj(json!({"title": "Deliver", "progress": "in-process"}))).unwrap();
    for (progress, status) in [("failed", "STATUS:FAILED\r\n"), ("pending", "STATUS:PENDING\r\n")] {
        let t = text(&apply_jstask(Some(&cal), &obj(json!({"progress": progress}))).unwrap());
        assert!(t.contains(status) && !t.contains("X-JMAP-PROGRESS"), "{t}");
        assert_eq!(to_jstask(&ical::parse(&t).unwrap()).unwrap()["progress"], progress);
    }
    // As kept before STATUS:FAILED was written.
    let old = text(&cal).replace("STATUS:IN-PROCESS", "STATUS:CANCELLED\r\nX-JMAP-PROGRESS:failed");
    assert_eq!(to_jstask(&ical::parse(&old).unwrap()).unwrap()["progress"], "failed");
}

#[test]
fn waiting_is_bridged_both_ways() {
    // JMAP -> CalDAV: still to do, marked as the app marks it.
    let o = obj(json!({"title": "Hear back", "progress": "needs-action", WAITING: true}));
    let cal = apply_jstask(None, &o).unwrap();
    let t = text(&cal);
    assert!(t.contains("STATUS:NEEDS-ACTION") && t.contains("X-PICACHO-TASK-STATUS:WAITING"), "{t}");
    assert_eq!(to_jstask(&cal).unwrap()[WAITING], true);
    // Patched to null: no longer waiting.
    let cleared = apply_jstask(Some(&cal), &patched(&cal, json!({WAITING: null}))).unwrap();
    assert!(!text(&cleared).contains("X-PICACHO-TASK-STATUS"), "{}", text(&cleared));
    assert!(to_jstask(&cleared).unwrap().get(WAITING).is_none());
    // Finishing it ends the wait.
    let done = apply_jstask(Some(&cal), &patched(&cal, json!({"progress": "completed"}))).unwrap();
    assert!(!text(&done).contains("X-PICACHO-TASK-STATUS") && text(&done).contains("STATUS:COMPLETED"), "{}", text(&done));
    // CalDAV -> JMAP, as the app writes it; not while under way.
    let dav = ical::parse("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VTODO\r\nUID:w\r\nDTSTAMP:20260101T000000Z\r\nSUMMARY:Wait\r\nSTATUS:NEEDS-ACTION\r\nX-PICACHO-TASK-STATUS:WAITING\r\nEND:VTODO\r\nEND:VCALENDAR\r\n").unwrap();
    let j = to_jstask(&dav).unwrap();
    assert_eq!(j["progress"], "needs-action");
    assert_eq!(j[WAITING], true);
    let started = ical::parse(&text(&dav).replace("STATUS:NEEDS-ACTION", "STATUS:IN-PROCESS")).unwrap();
    assert!(to_jstask(&started).unwrap().get(WAITING).is_none());
    // An update that doesn't mention it keeps it.
    let renamed = apply_jstask(Some(&dav), &patched(&dav, json!({"title": "Still waiting"}))).unwrap();
    assert_eq!(text(&renamed).matches("X-PICACHO-TASK-STATUS:WAITING").count(), 1, "{}", text(&renamed));
}

#[test]
fn due_and_start_are_removed_when_null() {
    let o = obj(json!({"title": "Taxes", "start": "2026-11-01T09:00:00", "due": "2026-11-30T17:00:00", "timeZone": "Europe/Berlin"}));
    let cal = apply_jstask(None, &o).unwrap();
    let t = text(&cal);
    assert!(t.contains("DTSTART;TZID=Europe/Berlin:20261101T090000") && t.contains("DUE;TZID=Europe/Berlin:20261130T170000"), "{t}");
    let j = to_jstask(&cal).unwrap();
    assert_eq!(j["start"], "2026-11-01T09:00:00");
    assert_eq!(j["due"], "2026-11-30T17:00:00");
    // due: null takes DUE out, the start stays.
    let no_due = apply_jstask(Some(&cal), &patched(&cal, json!({"due": null}))).unwrap();
    let t = text(&no_due);
    assert!(!t.contains("DUE") && t.contains("DTSTART;TZID=Europe/Berlin:20261101T090000"), "{t}");
    assert!(to_jstask(&no_due).unwrap().get("due").is_none());
    // start: null too, and the zone with it.
    let none = apply_jstask(Some(&no_due), &patched(&no_due, json!({"start": null, "timeZone": null}))).unwrap();
    let todo = none.comps.iter().find(|c| c.name == "VTODO").unwrap();
    assert!(todo.prop("DTSTART").is_none() && todo.prop("DUE").is_none(), "{}", text(&none));
    let j = to_jstask(&none).unwrap();
    assert!(j.get("start").is_none() && j.get("due").is_none());
    // A due date alone (all day), then cleared.
    let day = apply_jstask(None, &obj(json!({"title": "Bins", "due": "2026-12-02T00:00:00", "showWithoutTime": true}))).unwrap();
    assert!(text(&day).contains("DUE;VALUE=DATE:20261202"), "{}", text(&day));
    let cleared = apply_jstask(Some(&day), &patched(&day, json!({"due": null, "showWithoutTime": false}))).unwrap();
    assert!(!text(&cleared).contains("DUE"), "{}", text(&cleared));
    // DTSTART plus DURATION reads as a due time.
    let dur = ical::parse("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VTODO\r\nUID:d\r\nDTSTAMP:20260101T000000Z\r\nDTSTART:20261201T090000Z\r\nDURATION:PT2H\r\nEND:VTODO\r\nEND:VCALENDAR\r\n").unwrap();
    assert_eq!(to_jstask(&dur).unwrap()["due"], "2026-12-01T11:00:00");
    let moved = apply_jstask(Some(&dur), &patched(&dur, json!({"due": "2026-12-01T12:00:00"}))).unwrap();
    let t = text(&moved);
    assert!(t.contains("DUE:20261201T120000Z") && !t.contains("DURATION"), "{t}");
}

#[test]
fn singular_recurrence_rule() {
    let o = obj(json!({"title": "Water plants", "start": "2026-12-01T09:00:00", "timeZone": "Etc/UTC",
        "recurrenceRule": {"@type": "RecurrenceRule", "frequency": "weekly", "byDay": [{"day": "tu"}]}}));
    let cal = apply_jstask(None, &o).unwrap();
    assert!(text(&cal).contains("RRULE:FREQ=WEEKLY;BYDAY=TU"), "{}", text(&cal));
    let j = to_jstask(&cal).unwrap();
    assert_eq!(j["recurrenceRule"]["frequency"], "weekly");
    assert_eq!(j["recurrenceRules"][0]["frequency"], "weekly");
    // A change to the singular rule wins over the (unchanged) list.
    let daily = apply_jstask(Some(&cal), &patched(&cal, json!({"recurrenceRule": {"frequency": "daily", "count": 3}}))).unwrap();
    let t = text(&daily);
    assert!(t.contains("RRULE:FREQ=DAILY;COUNT=3") && !t.contains("WEEKLY"), "{t}");
    // And a change to the list wins over the unchanged singular rule.
    let monthly = apply_jstask(Some(&daily), &patched(&daily, json!({"recurrenceRules": [{"frequency": "monthly"}]}))).unwrap();
    assert!(text(&monthly).contains("RRULE:FREQ=MONTHLY") && !text(&monthly).contains("DAILY"), "{}", text(&monthly));
    // null stops it repeating.
    let once = apply_jstask(Some(&monthly), &patched(&monthly, json!({"recurrenceRule": null}))).unwrap();
    assert!(!text(&once).contains("RRULE"), "{}", text(&once));
    assert!(apply_jstask(None, &obj(json!({"recurrenceRule": [1]}))).is_err());
}

#[test]
fn overrides_of_tasks_due_dates_and_progress() {
    // Repeating on a due date alone (no DTSTART): occurrences are keyed
    // by DUE, all day.
    let dav = ical::parse("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VTODO\r\nUID:r\r\nDTSTAMP:20260101T000000Z\r\nSUMMARY:Rent\r\nDUE;VALUE=DATE:20261201\r\nRRULE:FREQ=MONTHLY;COUNT=12\r\nEND:VTODO\r\nEND:VCALENDAR\r\n").unwrap();
    let mut o = to_jstask(&dav).unwrap();
    assert_eq!(o["due"], "2026-12-01T00:00:00");
    assert_eq!(o["showWithoutTime"], true);
    o.insert("recurrenceOverrides".into(), json!({
        "2026-12-01T00:00:00": {"progress": "completed", "progressUpdated": "2026-12-01T10:00:00Z"},
        "2027-01-01T00:00:00": {"due": "2027-01-03T00:00:00", WAITING: true},
    }));
    let cal = apply_jstask(Some(&dav), &o).unwrap();
    let t = text(&cal);
    assert!(t.contains("RECURRENCE-ID;VALUE=DATE:20261201") && t.contains("RECURRENCE-ID;VALUE=DATE:20270101"), "{t}");
    assert!(t.contains("COMPLETED:20261201T100000Z") && t.contains("DUE;VALUE=DATE:20270103") && t.contains("X-PICACHO-TASK-STATUS:WAITING"), "{t}");
    assert!(!t.contains("DTSTART"), "{t}");
    let back = to_jstask(&ical::parse(&t).unwrap()).unwrap();
    let ov = &back["recurrenceOverrides"];
    assert_eq!(ov["2026-12-01T00:00:00"]["progress"], "completed", "{ov}");
    assert_eq!(ov["2027-01-01T00:00:00"]["due"], "2027-01-03T00:00:00", "{ov}");
    assert_eq!(ov["2027-01-01T00:00:00"][WAITING], true, "{ov}");
    assert_eq!(back["progress"], "needs-action");
    // Written back unchanged, it reads the same.
    let again = apply_jstask(Some(&cal), &back).unwrap();
    assert_eq!(to_jstask(&again).unwrap()["recurrenceOverrides"], back["recurrenceOverrides"]);
}

#[test]
fn override_pointer_patches_and_due_offsets() {
    let dav = ical::parse("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VTODO\r\nUID:p\r\nDTSTAMP:20260101T000000Z\r\nSUMMARY:Report\r\nDTSTART:20261201T090000Z\r\nDUE:20261201T170000Z\r\nRRULE:FREQ=WEEKLY\r\nSTATUS:NEEDS-ACTION\r\nX-PICACHO-TASK-STATUS:WAITING\r\nBEGIN:VALARM\r\nUID:al-1\r\nACTION:DISPLAY\r\nDESCRIPTION:Write it\r\nTRIGGER;RELATED=END:-PT1H\r\nEND:VALARM\r\nEND:VTODO\r\nEND:VCALENDAR\r\n").unwrap();
    let mut o = to_jstask(&dav).unwrap();
    // Pointer keys inside an override patch the master's values.
    o.insert("recurrenceOverrides".into(), json!({"2026-12-08T09:00:00": {
        "alerts/al-1/acknowledged": "2026-12-08T16:00:00Z",
        WAITING: null,
        "progress": "in-process",
        "title": "Report (late)",
        "uid": "ignored",
    }}));
    let cal = apply_jstask(Some(&dav), &o).unwrap();
    let occ = cal.comps.iter().find(|c| c.prop("RECURRENCE-ID").is_some()).unwrap();
    assert_eq!(occ.prop("RECURRENCE-ID").unwrap().value, "20261208T090000Z");
    assert_eq!(occ.prop("DTSTART").unwrap().value, "20261208T090000Z");
    // Due as long after the start as the master's.
    assert_eq!(occ.prop("DUE").unwrap().value, "20261208T170000Z");
    assert_eq!(occ.prop("UID").unwrap().value, "p");
    assert_eq!(occ.prop("STATUS").unwrap().value, "IN-PROCESS");
    assert!(occ.prop("X-PICACHO-TASK-STATUS").is_none());
    let alarm = occ.sub("VALARM").next().unwrap();
    assert_eq!(alarm.prop("ACKNOWLEDGED").unwrap().value, "20261208T160000Z");
    assert_eq!(alarm.prop("DESCRIPTION").unwrap().value, "Write it");
    assert_eq!(alarm.prop("UID").unwrap().value, "al-1");
    // The master is untouched.
    let master = cal.comps.iter().find(|c| c.name == "VTODO" && c.prop("RECURRENCE-ID").is_none()).unwrap();
    assert!(master.sub("VALARM").next().unwrap().prop("ACKNOWLEDGED").is_none());
    assert!(master.prop("X-PICACHO-TASK-STATUS").is_some());
    let back = to_jstask(&cal).unwrap();
    let ov = &back["recurrenceOverrides"]["2026-12-08T09:00:00"];
    assert_eq!(ov["alerts"]["al-1"]["acknowledged"], "2026-12-08T16:00:00Z", "{ov}");
    assert_eq!(ov["progress"], "in-process", "{ov}");
    assert_eq!(ov[WAITING], Value::Null, "{ov}");
    assert_eq!(ov["title"], "Report (late)", "{ov}");
    // Bad pointers are refused, not applied.
    let mut bad = to_jstask(&dav).unwrap();
    bad.insert("recurrenceOverrides".into(), json!({"2026-12-08T09:00:00": {"title/x": "no"}}));
    assert!(apply_jstask(Some(&dav), &bad).is_err());
    bad.insert("recurrenceOverrides".into(), json!({"2026-12-08T09:00:00": {"/": "no"}}));
    assert!(apply_jstask(Some(&dav), &bad).is_err());
}

#[test]
fn alerts_acknowledged() {
    let dav = ical::parse("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VTODO\r\nUID:a\r\nDTSTAMP:20260101T000000Z\r\nDUE:20261130T180000Z\r\nBEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER;RELATED=END:-PT3H\r\nACKNOWLEDGED:20261130T150000Z\r\nX-KEEP:1\r\nEND:VALARM\r\nEND:VTODO\r\nEND:VCALENDAR\r\n").unwrap();
    let o = to_jstask(&dav).unwrap();
    assert_eq!(o["alerts"]["a1"]["acknowledged"], "2026-11-30T15:00:00Z");
    // Unchanged, it's written back, with what the VALARM had besides.
    let same = text(&apply_jstask(Some(&dav), &o).unwrap());
    assert!(same.contains("ACKNOWLEDGED:20261130T150000Z") && same.contains("X-KEEP:1"), "{same}");
    // Dismissed again later, and then not dismissed.
    let mut later = o.clone();
    later["alerts"]["a1"]["acknowledged"] = json!("2026-11-30T15:30:00Z");
    let t = text(&apply_jstask(Some(&dav), &later).unwrap());
    assert!(t.contains("ACKNOWLEDGED:20261130T153000Z") && !t.contains("20261130T150000Z"), "{t}");
    let mut undone = o.clone();
    undone["alerts"]["a1"]["acknowledged"] = Value::Null;
    assert!(!text(&apply_jstask(Some(&dav), &undone).unwrap()).contains("ACKNOWLEDGED"));
    let mut bad = o.clone();
    bad["alerts"]["a1"]["acknowledged"] = json!("yesterday\r\nX-EVIL:1");
    assert!(apply_jstask(Some(&dav), &bad).is_err());
}

#[test]
fn estimated_duration_is_checked() {
    let cal = apply_jstask(None, &obj(json!({"title": "Read", "estimatedDuration": "PT1H30M"}))).unwrap();
    assert!(text(&cal).contains("ESTIMATED-DURATION:PT1H30M"), "{}", text(&cal));
    assert_eq!(to_jstask(&cal).unwrap()["estimatedDuration"], "PT1H30M");
    for bad in [json!("PT1H\r\nX-EVIL:1"), json!("P99999999999999999D"), json!("-PT1H"), json!(5)] {
        assert!(apply_jstask(None, &obj(json!({"title": "Read", "estimatedDuration": bad}))).is_err(), "{bad}");
    }
    let cleared = apply_jstask(Some(&cal), &patched(&cal, json!({"estimatedDuration": null}))).unwrap();
    assert!(!text(&cleared).contains("ESTIMATED-DURATION"));
}
