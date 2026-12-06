//! Unit tests for src/dav/bind.rs (the protocol itself is exercised in
//! tests/dav_bind.rs).
use super::*;

#[test]
fn segments_are_single_names() {
    assert!(segment_ok("e1.ics"));
    assert!(segment_ok("a b#c.ics"));
    assert!(segment_ok("abc@google.com.ics"));
    assert!(segment_ok(&"x".repeat(MAX_SEGMENT)));
    assert!(!segment_ok(""));
    assert!(!segment_ok("."));
    assert!(!segment_ok(".."));
    assert!(!segment_ok("a/b"));
    assert!(!segment_ok("a\0b"));
    assert!(!segment_ok("a\nb"));
    assert!(!segment_ok(";add-member"), "would hide the collection's add-member URL");
    assert!(!segment_ok(&"x".repeat(MAX_SEGMENT + 1)));
}

#[test]
fn resource_ids_are_stable_uuid_urns() {
    let a = urn("ns1", "node", 7);
    assert!(a.starts_with("urn:uuid:"), "{a}");
    let u = uuid::Uuid::parse_str(a.trim_start_matches("urn:uuid:")).unwrap();
    assert_eq!(u.get_variant(), uuid::Variant::RFC4122);
    assert_eq!(u.get_version_num(), 8);
    // The same resource always has the same id...
    assert_eq!(a, urn("ns1", "node", 7));
    // ...and no other resource has it: another number, kind or server.
    assert_ne!(a, urn("ns1", "node", 8));
    assert_ne!(a, urn("ns1", "principal", 7));
    assert_ne!(a, urn("ns2", "node", 7));
}

#[test]
fn server_managed_paths_are_reserved() {
    assert!(reserved(attach::COLLECTION));
    assert!(reserved(&format!("{}/x.bin", attach::COLLECTION)));
    assert!(reserved(itip::INBOX));
    assert!(reserved(&format!("{}/m.ics", itip::INBOX)));
    assert!(reserved(schedule::OUTBOX));
    assert!(!reserved("calendars/default/e1.ics"));
    assert!(!reserved("calendars/inboxes"));
}

#[test]
fn sections() {
    assert_eq!(section("calendars/work/e.ics"), "calendars");
    assert_eq!(section("files"), "files");
    assert_ne!(section("files/a.ics"), section("calendars/a.ics"));
}

#[test]
fn imported_bindings_stay_in_user_collections() {
    assert!(importable("calendars/work/e1.ics"));
    assert!(importable("files/a/b/c.txt"));
    assert!(!importable("calendars"), "a home isn't a binding");
    assert!(!importable("principals/x"));
    assert!(!importable("calendars/../x.ics"));
    assert!(!importable("calendars//x.ics"));
    assert!(!importable(&format!("{}/m.ics", itip::INBOX)));
    assert!(!importable(&format!("{}/a.bin", attach::COLLECTION)));
}
