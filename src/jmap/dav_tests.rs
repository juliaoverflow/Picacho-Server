//! Unit tests for src/jmap/dav.rs (the protocol is exercised in
//! tests/client_extensions.rs and tests/server_extras.rs).
use super::*;

#[test]
fn availability_busy_status_and_times() {
    assert_eq!(busy_status("BUSY"), "confirmed");
    assert_eq!(busy_status("BUSY-TENTATIVE"), "tentative");
    assert_eq!(busy_status("BUSY-UNAVAILABLE"), "unavailable");
    let at = |h| crate::time::parse_rfc3339(&format!("2026-11-24T{h:02}:00:00+00:00")).unwrap();
    assert_eq!(busy_json(at(14), at(15), "confirmed"), json!({"utcStart": "2026-11-24T14:00:00Z", "utcEnd": "2026-11-24T15:00:00Z", "busyStatus": "confirmed", "event": null}));
}

#[test]
fn collections_need_the_kinds_component() {
    assert_eq!(required_component(Kind::Calendar), Some("VEVENT"));
    assert_eq!(required_component(Kind::Event), Some("VEVENT"));
    assert_eq!(required_component(Kind::TaskList), Some("VTODO"));
    assert_eq!(required_component(Kind::Task), Some("VTODO"));
    assert_eq!(required_component(Kind::Book), None);
    assert_eq!(required_component(Kind::Card), None);
}

#[test]
fn journals_are_neither_events_nor_tasks() {
    for apart in [false, true] {
        assert!(!listed_as(Kind::Event, "VJOURNAL", apart));
        assert!(!listed_as(Kind::Event, "vjournal", apart));
        assert!(!listed_as(Kind::Task, "VJOURNAL", apart));
        assert!(listed_as(Kind::Event, "VEVENT", apart));
        assert!(!listed_as(Kind::Task, "VEVENT", apart));
        assert!(listed_as(Kind::Task, "VTODO", apart));
    }
    // VTODOs are events only while JMAP for Tasks isn't in use.
    assert!(listed_as(Kind::Event, "VTODO", false));
    assert!(!listed_as(Kind::Event, "VTODO", true));
    assert!(listed_as(Kind::Card, "VCARD", true));
}

#[test]
fn properties_patched_to_null_are_named_as_null() {
    // Task/set { "due": null, "alerts/a1": null }: due must reach the
    // JSCalendar writer as null (remove DUE), not as missing (keep it).
    let mut o: Map<String, Value> = serde_json::from_value(json!({"title": "T", "due": "2026-12-01T09:00:00", "alerts": {"a1": {}, "a2": {}}})).unwrap();
    let before: Vec<String> = o.keys().cloned().collect();
    let patch: Map<String, Value> = serde_json::from_value(json!({"due": null, "alerts/a1": null})).unwrap();
    apply_patch(&mut o, &patch).unwrap();
    null_removed(&before, &mut o);
    assert_eq!(o["due"], Value::Null);
    assert!(o.contains_key("due"));
    assert_eq!(o["alerts"], json!({"a2": {}}));
    assert_eq!(o["title"], "T");
}

fn calendar(props: Value) -> Node {
    Node {
        id: 7,
        principal_id: 1,
        path: "calendars/work".into(),
        parent: "calendars".into(),
        collection: true,
        kind: "calendar".into(),
        blob: String::new(),
        size: 0,
        etag: String::new(),
        ctype: String::new(),
        props: props.as_object().cloned().unwrap_or_default(),
        uid: String::new(),
        comp: String::new(),
        dtstart: None,
        dtend: None,
        created_at: 0,
        updated_at: 0,
        resource_id: 7,
    }
}

/// Write `patch` through set_collection_prop, as Calendar/set does: the
/// collection's properties into `props`, the person's own into `user`.
fn write_both(kind: Kind, props: &mut Map<String, Value>, user: &mut Map<String, Value>, patch: Value) -> Result<(), String> {
    for (k, v) in patch.as_object().unwrap() {
        set_collection_prop(kind, k, v, props, user)?;
    }
    Ok(())
}

fn write(kind: Kind, props: &mut Map<String, Value>, patch: Value) -> Result<(), String> {
    write_both(kind, props, &mut Map::new(), patch)
}

#[test]
fn collection_properties_roundtrip_on_the_node() {
    let alert = json!({"@type": "Alert", "trigger": {"@type": "OffsetTrigger", "offset": "-PT10M"}, "action": "display"});
    let (mut props, mut user) = (Map::new(), Map::new());
    write_both(Kind::Calendar, &mut props, &mut user, json!({"name": "  Work ", "description": "Job", "color": "#123456", "sortOrder": 4, "isSubscribed": false, "isVisible": false,
        "includeInAvailability": "attending", "timeZone": "Europe/Paris", "defaultAlertsWithTime": {"k": alert.clone()}, "defaultAlertsWithoutTime": {}}))
    .unwrap();
    // Kept where CalDAV reads them.
    assert_eq!(props["displayname"], "Work");
    assert_eq!(props["order"], "4");
    assert_eq!(props["transp"], "opaque");
    assert_eq!(props["timezone_id"], "Europe/Paris");
    assert!(props["timezone"].as_str().unwrap().contains("BEGIN:VTIMEZONE"));
    assert!(props["alarm_vevent_datetime"].as_str().unwrap().contains("X-JMAP-ID:k"));
    assert_eq!(props["alarm_vevent_date"], "");
    assert!(!props.contains_key("alarm_vtodo_datetime"));
    // isSubscribed and isVisible are the person's, not the collection's.
    assert!(!props.contains_key("subscribed") && !props.contains_key("visible"));
    assert_eq!(user, serde_json::from_value::<Map<String, Value>>(json!({"subscribed": false, "visible": false})).unwrap());
    let o = collection_json(Kind::Calendar, &calendar(Value::Object(props.clone())), false, &user);
    assert_eq!(o["name"], "Work");
    assert_eq!(o["description"], "Job");
    assert_eq!(o["color"], "#123456");
    assert_eq!(o["sortOrder"], 4);
    assert_eq!(o["isSubscribed"], false);
    assert_eq!(o["isVisible"], false);
    assert_eq!(o["includeInAvailability"], "attending");
    assert_eq!(o["timeZone"], "Europe/Paris");
    assert_eq!(o["defaultAlertsWithTime"], json!({"k": alert}));
    assert_eq!(o["defaultAlertsWithoutTime"], json!({}));
    // As a task list, the same node has no (VTODO) default alerts yet.
    let l = collection_json(Kind::TaskList, &calendar(Value::Object(props.clone())), false, &user);
    assert_eq!((l["defaultAlertsWithTime"].clone(), l["timeZone"].clone(), l["isVisible"].clone()), (Value::Null, json!("Europe/Paris"), json!(false)));
    // Someone else sees it subscribed and visible.
    let other = collection_json(Kind::Calendar, &calendar(Value::Object(props.clone())), true, &Map::new());
    assert_eq!((other["isSubscribed"].clone(), other["isVisible"].clone(), other["isDefault"].clone()), (json!(true), json!(true), json!(true)));
    // Back to the defaults.
    write_both(Kind::Calendar, &mut props, &mut user, json!({"description": null, "color": null, "sortOrder": null, "isSubscribed": true, "isVisible": true,
        "includeInAvailability": "none", "timeZone": null, "defaultAlertsWithTime": null}))
    .unwrap();
    for k in ["description", "color", "order", "include_in_availability", "timezone", "timezone_id", "alarm_vevent_datetime"] {
        assert!(!props.contains_key(k), "{k}");
    }
    assert!(user.is_empty(), "{user:?}");
    let o = collection_json(Kind::Calendar, &calendar(Value::Object(props.clone())), false, &user);
    assert_eq!((o["includeInAvailability"].clone(), o["isSubscribed"].clone(), o["defaultAlertsWithTime"].clone()), (json!("none"), json!(true), Value::Null));
    write(Kind::Calendar, &mut props, json!({"includeInAvailability": "all"})).unwrap();
    assert_eq!(collection_json(Kind::Calendar, &calendar(Value::Object(props)), false, &user)["includeInAvailability"], "all");
}

#[test]
fn collection_properties_are_validated() {
    let mut props = Map::new();
    for (kind, bad) in [
        (Kind::Calendar, json!({"name": ""})),
        (Kind::Calendar, json!({"name": null})),
        (Kind::Calendar, json!({"name": "a\u{7}b"})),
        (Kind::Calendar, json!({"name": "x".repeat(MAX_NAME + 1)})),
        (Kind::Calendar, json!({"description": 5})),
        (Kind::Calendar, json!({"description": "x".repeat(MAX_DESCRIPTION + 1)})),
        (Kind::Calendar, json!({"color": "x".repeat(MAX_COLOR + 1)})),
        (Kind::Calendar, json!({"sortOrder": -1})),
        (Kind::Calendar, json!({"sortOrder": 1.5})),
        (Kind::Calendar, json!({"sortOrder": 9_007_199_254_740_992u64})),
        (Kind::Calendar, json!({"isSubscribed": "true"})),
        (Kind::Calendar, json!({"isVisible": null})),
        (Kind::Calendar, json!({"includeInAvailability": null})),
        (Kind::Calendar, json!({"includeInAvailability": "busy"})),
        (Kind::Calendar, json!({"timeZone": "Nowhere/Land"})),
        (Kind::Calendar, json!({"timeZone": "x".repeat(65)})),
        (Kind::Calendar, json!({"timeZone": 1})),
        (Kind::Calendar, json!({"defaultAlertsWithTime": []})),
        (Kind::TaskList, json!({"defaultAlertsWithoutTime": {"a": {"trigger": {"offset": "x"}}}})),
        (Kind::Book, json!({"defaultAlertsWithTime": {}})),
    ] {
        assert!(write(kind, &mut props, bad.clone()).is_err(), "{bad}");
    }
    assert!(props.is_empty(), "nothing was written: {props:?}");
}

#[test]
fn writable_properties_per_kind() {
    assert!(writable_props(Kind::Calendar).contains(&"includeInAvailability"));
    assert!(!writable_props(Kind::TaskList).contains(&"includeInAvailability"));
    assert!(writable_props(Kind::TaskList).contains(&"defaultAlertsWithoutTime"));
    assert_eq!(writable_props(Kind::Book), &["name", "description", "sortOrder", "isSubscribed"]);
    assert!(writable_props(Kind::Event).is_empty());
}

fn at_path(path: &str, id: i64) -> Node {
    Node { id, path: path.into(), ..calendar(json!({})) }
}

#[test]
fn the_default_collection_is_chosen_or_built_in_not_first_by_name() {
    // A new calendar's random name sorts before "default".
    let colls = vec![at_path("calendars/0a1b", 9), at_path("calendars/default", 1), at_path("calendars/zz", 4)];
    assert_eq!(default_in(Kind::Calendar, &colls, None), Some(1));
    assert_eq!(default_in(Kind::Calendar, &colls, Some("calendars/zz")), Some(4));
    // A choice that's gone falls back to the built-in one.
    assert_eq!(default_in(Kind::Calendar, &colls, Some("calendars/gone")), Some(1));
    // Without the built-in one: the first.
    assert_eq!(default_in(Kind::Calendar, &colls[2..], None), Some(4));
    assert_eq!(default_in(Kind::Calendar, &[], None), None);
    let books = vec![at_path("addressbooks/0f", 3), at_path("addressbooks/contacts", 2)];
    assert_eq!(default_in(Kind::Book, &books, None), Some(2));
    // Each kind notes its choice in its own place.
    assert_eq!(default_pref(Kind::Calendar), (crate::dav::itip::INBOX, "default-calendar"));
    assert_ne!(default_pref(Kind::TaskList), default_pref(Kind::Calendar));
    assert_eq!(default_pref(Kind::Event), default_pref(Kind::Calendar));
    assert_eq!(default_pref(Kind::Card), default_pref(Kind::Book));
}

#[test]
fn rights_in_shared_accounts_follow_the_grant() {
    let r = sharee_rights(Kind::Calendar, Access::Read, false);
    assert_eq!((r["mayReadItems"].clone(), r["mayWriteAll"].clone(), r["mayShare"].clone(), r["mayDelete"].clone()), (json!(true), json!(false), json!(false), json!(false)));
    assert_eq!(sharee_rights(Kind::Calendar, Access::ReadWrite, false)["mayWriteAll"], true);
    let l = sharee_rights(Kind::TaskList, Access::ReadWrite, false);
    assert_eq!((l["mayWrite"].clone(), l["mayAdmin"].clone(), l["mayDelete"].clone()), (json!(true), json!(false), json!(false)));
    assert_eq!(sharee_rights(Kind::TaskList, Access::Read, false)["mayWrite"], false);
    let b = sharee_rights(Kind::Book, Access::Read, false);
    assert_eq!((b["mayRead"].clone(), b["mayWrite"].clone()), (json!(true), json!(false)));
    // A delegate who runs the owner's calendars shares and destroys them.
    let c = sharee_rights(Kind::Calendar, Access::ReadWrite, true);
    assert_eq!((c["mayShare"].clone(), c["mayDelete"].clone()), (json!(true), json!(true)));
    let l = sharee_rights(Kind::TaskList, Access::ReadWrite, true);
    assert_eq!((l["mayAdmin"].clone(), l["mayDelete"].clone(), l["mayShare"].clone()), (json!(true), json!(true), json!(false)));
    // Someone it's shared with sets only their own view of it.
    for (kind, owners) in [(Kind::Calendar, vec!["description"]), (Kind::TaskList, vec!["description"]), (Kind::Book, vec!["name", "description"])] {
        let left: Vec<&str> = writable_props(kind).iter().copied().filter(|k| !is_personal(kind, k)).collect();
        assert_eq!(left, owners);
    }
    assert!(NOT_INHERITED.iter().all(|k| writable_props(Kind::Calendar).contains(k)));
}

#[test]
fn change_logs_fold_into_created_updated_destroyed() {
    let rows = |v: &[(i64, &str)]| v.iter().map(|(i, o)| (*i, o.to_string())).collect::<Vec<_>>();
    let (c, u, d) = fold_changes(rows(&[(1, "c"), (2, "u"), (3, "c"), (3, "d"), (4, "u"), (4, "d"), (1, "u"), (5, "d")]), 'c');
    // Made and changed: created; made and gone: nothing; changed and gone: destroyed.
    assert_eq!(c, ["c1"]);
    assert_eq!(u, ["c2"]);
    assert_eq!(d, ["c4", "c5"]);
}

fn obj(v: Value) -> Map<String, Value> {
    v.as_object().unwrap().clone()
}

#[test]
fn unknown_collection_properties_are_refused() {
    let current = collection_json(Kind::Calendar, &calendar(json!({"displayname": "Work"})), false, &Map::new());
    // Writable properties and shareWith (whole or by pointer) are checked elsewhere.
    assert!(unsettable_props(Kind::Calendar, &obj(json!({"name": "x", "color": "#fff", "defaultAlertsWithTime/a": null, "shareWith/P2": null, "shareWith": {}})), &current).is_none());
    // Unknown ones are named, each once.
    let e = unsettable_props(Kind::Calendar, &obj(json!({"name": "x", "bogus": 1, "bogus/inner": 2, "shareWithX": {}})), &current).unwrap();
    assert_eq!(e["type"], "invalidProperties");
    let mut named: Vec<String> = serde_json::from_value(e["properties"].clone()).unwrap();
    named.sort();
    assert_eq!(named, vec!["bogus", "shareWithX"]);
    // Properties of other kinds aren't this kind's.
    let book = collection_json(Kind::Book, &Node { kind: "addressbook".into(), ..calendar(json!({})) }, false, &Map::new());
    assert!(unsettable_props(Kind::Book, &obj(json!({"color": "#fff"})), &book).is_some());
    assert!(unsettable_props(Kind::Book, &obj(json!({"timeZone": "Europe/Paris"})), &book).is_some());
    // An invalid pointer is an invalid patch; inside writable properties
    // and shareWith, it's left to where they're set.
    assert_eq!(unsettable_props(Kind::Calendar, &obj(json!({"bogus/a~2": null})), &current).unwrap()["type"], "invalidPatch");
    assert!(unsettable_props(Kind::Calendar, &obj(json!({"shareWith/P~2": null, "defaultAlertsWithTime/a~2": null})), &current).is_none());
}

#[test]
fn server_set_properties_only_as_they_are() {
    let current = collection_json(Kind::Calendar, &calendar(json!({})), true, &Map::new());
    let id = current["id"].clone();
    // Sent back unchanged (as in a whole object from /get): fine.
    assert!(unsettable_props(Kind::Calendar, &obj(json!({"id": id, "isDefault": true, "myRights": rights_calendar(), "myRights/mayDelete": true})), &current).is_none());
    // Changed: refused, by name.
    for patch in [json!({"isDefault": false}), json!({"myRights/mayDelete": false}), json!({"myRights/nothing": true}), json!({"id": "c999"})] {
        let e = unsettable_props(Kind::Calendar, &obj(patch.clone()), &current).unwrap_or_else(|| panic!("{patch}"));
        assert!(e["description"].as_str().unwrap().contains("set by the server"), "{patch}: {e}");
    }
}

#[test]
fn refused_property_lists_are_bounded() {
    let current = collection_json(Kind::Calendar, &calendar(json!({})), false, &Map::new());
    let many: Map<String, Value> = (0..1000).map(|i| (format!("{i}{}", "x".repeat(200)), Value::Null)).collect();
    let e = unsettable_props(Kind::Calendar, &many, &current).unwrap();
    let named = e["properties"].as_array().unwrap();
    assert_eq!(named.len(), MAX_BAD_PROPS);
    assert!(named.iter().all(|n| n.as_str().unwrap().chars().count() <= 64));
}

#[test]
fn json_pointers_reach_inside() {
    let v = json!({"a": {"b/c": {"d": 1}}});
    assert_eq!(pointer_get(&v, &[]), Some(&v));
    assert_eq!(pointer_get(&v, &["a".into(), "b/c".into(), "d".into()]), Some(&json!(1)));
    assert_eq!(pointer_get(&v, &["a".into(), "x".into()]), None);
    assert_eq!(pointer_get(&v, &["a".into(), "b/c".into(), "d".into(), "e".into()]), None);
}

#[test]
fn a_new_collection_previews_as_made() {
    let n = new_collection(Kind::Book, 7, &obj(json!({"displayname": "Friends"})));
    assert!(n.is_addressbook() && n.collection && n.principal_id == 7);
    let o = collection_json(Kind::Book, &n, false, &Map::new());
    assert_eq!(o["name"], "Friends");
    assert_eq!(o["isDefault"], false);
    assert!(new_collection(Kind::TaskList, 7, &Map::new()).is_calendar());
}

#[test]
fn patches_need_valid_pointers() {
    let mut base = obj(json!({"a/b": {"c~d": 1}}));
    apply_patch(&mut base, &obj(json!({"a~1b/c~0d": 2}))).unwrap();
    assert_eq!(base["a/b"]["c~d"], 2);
    assert!(apply_patch(&mut base, &obj(json!({"a~2/x": 1}))).is_err());
    assert!(apply_patch(&mut base, &obj(json!({"x~": 1}))).is_err());
}
