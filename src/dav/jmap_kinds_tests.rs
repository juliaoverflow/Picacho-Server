//! Which JMAP types a DAV node is logged as: VJOURNAL-only calendars and
//! VJOURNAL objects (the Picacho app's notes) aren't JMAP objects.
use super::*;

fn node(path: &str, collection: bool, kind: &str, comp: &str, components: Option<&str>) -> Node {
    let mut props = Map::new();
    if let Some(c) = components {
        props.insert("components".into(), json!(c));
    }
    Node {
        id: 1,
        principal_id: 1,
        path: path.into(),
        parent: parent_of(path),
        collection,
        kind: kind.into(),
        blob: String::new(),
        size: 0,
        etag: String::new(),
        ctype: String::new(),
        props,
        uid: String::new(),
        comp: comp.into(),
        dtstart: None,
        dtend: None,
        created_at: 0,
        updated_at: 0,
        resource_id: 1,
    }
}

fn calendar(components: Option<&str>) -> Node {
    node("calendars/c", true, "calendar", "", components)
}

#[test]
fn calendars_by_their_components() {
    assert_eq!(jmap_kinds(&calendar(Some("VEVENT,VTODO"))), ["Calendar", "TaskList"]);
    assert_eq!(jmap_kinds(&calendar(None)), ["Calendar", "TaskList"], "no set stored: every component");
    assert_eq!(jmap_kinds(&calendar(Some("VEVENT"))), ["Calendar"]);
    assert_eq!(jmap_kinds(&calendar(Some("VTODO"))), ["TaskList"]);
    assert!(jmap_kinds(&calendar(Some("VJOURNAL"))).is_empty(), "notes calendar");
    assert_eq!(jmap_kinds(&calendar(Some("VJOURNAL,vevent"))), ["Calendar"], "case-insensitive");
    assert_eq!(jmap_kinds(&calendar(Some("VJOURNAL, VTODO"))), ["TaskList"], "spaces tolerated");
}

#[test]
fn objects_by_their_component() {
    let obj = |comp: &str| node("calendars/c/x.ics", false, "", comp, None);
    assert_eq!(jmap_kinds(&obj("VEVENT")), ["CalendarEvent"]);
    assert_eq!(jmap_kinds(&obj("VTODO")), ["CalendarEvent", "Task"]);
    assert!(jmap_kinds(&obj("VJOURNAL")).is_empty());
    assert!(jmap_kinds(&obj("vjournal")).is_empty());
    assert_eq!(jmap_kinds(&node("addressbooks/b/x.vcf", false, "", "VCARD", None)), ["ContactCard"]);
    assert_eq!(jmap_kinds(&node("addressbooks/b", true, "addressbook", "", None)), ["AddressBook"]);
    assert_eq!(jmap_kinds(&node("files/x", false, "", "", None)), ["FileNode"]);
    assert_eq!(jmap_kinds(&node("files/d", true, "", "", None)), ["FileNode"]);
    assert!(jmap_kinds(&node("files", true, "files-home", "", None)).is_empty(), "the root isn't a node");
}

#[test]
fn scheduling_messages_are_not_events() {
    let inbox = node(&format!("{}/m.ics", itip::INBOX), false, "", "VEVENT", None);
    assert!(jmap_kinds(&inbox).is_empty());
    let outbox = node(&format!("{}/m.ics", schedule::OUTBOX), false, "", "VTODO", None);
    assert!(jmap_kinds(&outbox).is_empty());
    assert!(jmap_kinds(&node(itip::INBOX, true, "schedule-inbox", "", None)).is_empty());
    // A calendar merely named like it is still a calendar.
    assert_eq!(jmap_kinds(&node("calendars/inboxes/m.ics", false, "", "VEVENT", None)), ["CalendarEvent"]);
}

#[test]
fn takes_component_reads_the_set() {
    assert!(takes_component(&calendar(None), "VJOURNAL"));
    assert!(takes_component(&calendar(Some("VJOURNAL")), "vjournal"));
    assert!(!takes_component(&calendar(Some("VJOURNAL")), "VEVENT"));
    assert!(!takes_component(&calendar(Some("VEVENTX")), "VEVENT"), "whole names only");
}

#[test]
fn retyping_an_object() {
    // An event rewritten as a note: no longer an event.
    assert_eq!(jmap_retyped(&["CalendarEvent"], &[]), (vec!["CalendarEvent"], vec![]));
    // A note rewritten as a task: a new event and task.
    assert_eq!(jmap_retyped(&[], &["CalendarEvent", "Task"]), (vec![], vec!["CalendarEvent", "Task"]));
    // A task rewritten as an event: the task goes, the event stays.
    assert_eq!(jmap_retyped(&["CalendarEvent", "Task"], &["CalendarEvent"]), (vec!["Task"], vec![]));
    assert_eq!(jmap_retyped(&["CalendarEvent"], &["CalendarEvent"]), (vec![], vec![]));
}
