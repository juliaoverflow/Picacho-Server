use super::*;
use chrono::{TimeZone, Utc};

fn at(h: u32) -> chrono::DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 1, h, 0, 0).unwrap()
}

fn node(props: serde_json::Value) -> Node {
    Node {
        id: 1,
        principal_id: 1,
        path: "calendars/default".into(),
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
        resource_id: 1,
    }
}

const FLOATING: &str = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//EN\r\nBEGIN:VEVENT\r\nUID:f\r\nDTSTAMP:20261101T000000Z\r\nDTSTART:20261201T090000\r\nDTEND:20261201T100000\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";

#[test]
fn floating_times_read_in_the_calendar_zone() {
    let busy = object_busy(FLOATING.as_bytes(), Some("America/New_York"), None, at(0), at(23), &mut vec![]);
    assert_eq!(busy, vec![(at(14), at(15), "BUSY".to_string())]);
    // Without a zone a floating time stays as written.
    let busy = object_busy(FLOATING.as_bytes(), None, None, at(0), at(23), &mut vec![]);
    assert_eq!(busy, vec![(at(9), at(10), "BUSY".to_string())]);
}

#[test]
fn objects_that_are_not_calendars_are_never_busy() {
    assert!(object_busy(b"BEGIN:VCARD\r\nVERSION:4.0\r\nFN:A\r\nEND:VCARD\r\n", None, None, at(0), at(23), &mut vec![]).is_empty());
    assert!(object_busy(b"not a calendar", None, None, at(0), at(23), &mut vec![]).is_empty());
    assert!(object_busy(&[0xff, 0xfe, 0x00], Some("Europe/Berlin"), None, at(0), at(23), &mut vec![]).is_empty());
}

#[test]
fn availability_merges_with_event_busy_time() {
    let avail = ical::parse("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//EN\r\nBEGIN:VAVAILABILITY\r\nUID:a\r\nDTSTAMP:20261101T000000Z\r\nBEGIN:AVAILABLE\r\nUID:b\r\nDTSTAMP:20261101T000000Z\r\nDTSTART:20261201T080000Z\r\nDTEND:20261201T160000Z\r\nEND:AVAILABLE\r\nEND:VAVAILABILITY\r\nEND:VCALENDAR\r\n").unwrap();
    let mut periods = object_busy(FLOATING.as_bytes(), Some("UTC"), None, at(0), at(23), &mut vec![]);
    periods.extend(ical::availability_busy(&avail, at(0), at(23)));
    // Two overlapping unavailable stretches of the same type become one.
    periods.push((at(20), at(22), "BUSY-UNAVAILABLE".into()));
    assert_eq!(
        ical::merge_busy(periods),
        vec![(at(0), at(8), "BUSY-UNAVAILABLE".to_string()), (at(9), at(10), "BUSY".to_string()), (at(16), at(23), "BUSY-UNAVAILABLE".to_string())]
    );
}

#[test]
fn calendar_zone_and_transparency() {
    use super::super::schedule::{is_transparent, zone_of};
    let tz = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//EN\r\nBEGIN:VTIMEZONE\r\nTZID:Europe/Berlin\r\nEND:VTIMEZONE\r\nEND:VCALENDAR\r\n";
    assert_eq!(zone_of(&node(serde_json::json!({"timezone": tz}))).as_deref(), Some("Europe/Berlin"));
    assert_eq!(zone_of(&node(serde_json::json!({"timezone_id": "America/New_York"}))).as_deref(), Some("America/New_York"));
    assert_eq!(zone_of(&node(serde_json::json!({"timezone_id": "Not/AZone"}))), None);
    assert_eq!(zone_of(&node(serde_json::json!({}))), None);
    assert!(is_transparent(&node(serde_json::json!({"transp": "<C:transparent/>"}))));
    assert!(!is_transparent(&node(serde_json::json!({"transp": "<C:opaque/>"}))));
    assert!(!is_transparent(&node(serde_json::json!({}))));
}

/// Objects at 9 (the owner's own), 11 (an invitation they declined), 13 (one
/// they accepted) and 15 o'clock (a daily series they accepted, declined for
/// one day by an override).
const INVITES: &str = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//EN\r\n\
BEGIN:VEVENT\r\nUID:own\r\nDTSTAMP:20261101T000000Z\r\nDTSTART:20261201T090000Z\r\nDTEND:20261201T100000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
const DECLINED: &str = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//EN\r\n\
BEGIN:VEVENT\r\nUID:no\r\nDTSTAMP:20261101T000000Z\r\nDTSTART:20261201T110000Z\r\nDTEND:20261201T120000Z\r\nORGANIZER:mailto:boss@x.test\r\nATTENDEE;PARTSTAT=DECLINED:MAILTO:Me@x.test\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
const ACCEPTED: &str = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//EN\r\n\
BEGIN:VEVENT\r\nUID:yes\r\nDTSTAMP:20261101T000000Z\r\nDTSTART:20261201T130000Z\r\nDTEND:20261201T140000Z\r\nORGANIZER:mailto:boss@x.test\r\nATTENDEE;PARTSTAT=ACCEPTED:mailto:me@x.test\r\nATTENDEE:mailto:other@x.test\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
const SERIES: &str = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//EN\r\n\
BEGIN:VEVENT\r\nUID:s\r\nDTSTAMP:20261101T000000Z\r\nDTSTART:20261130T150000Z\r\nDTEND:20261130T160000Z\r\nRRULE:FREQ=DAILY;COUNT=3\r\nORGANIZER:mailto:boss@x.test\r\nATTENDEE;PARTSTAT=ACCEPTED:mailto:me@x.test\r\nEND:VEVENT\r\n\
BEGIN:VEVENT\r\nUID:s\r\nDTSTAMP:20261101T000000Z\r\nRECURRENCE-ID:20261201T150000Z\r\nDTSTART:20261201T150000Z\r\nDTEND:20261201T160000Z\r\nORGANIZER:mailto:boss@x.test\r\nATTENDEE;PARTSTAT=DECLINED:mailto:me@x.test\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";

#[test]
fn attending_calendars_count_only_attended_events() {
    let me = vec!["me@x.test".to_string()];
    let hours = |data: &str, a: Option<&[String]>| object_busy(data.as_bytes(), None, a, at(0), at(23), &mut vec![]).iter().map(|p| chrono::Timelike::hour(&p.0)).collect::<Vec<_>>();
    // "all": everything is busy.
    assert_eq!(hours(INVITES, None), vec![9]);
    assert_eq!(hours(DECLINED, None), vec![11]);
    assert_eq!(hours(SERIES, None), vec![15]);
    // "attending": one's own and accepted events, not declined ones; an
    // occurrence declined on its own stays free, not the series' time.
    assert_eq!(hours(INVITES, Some(&me)), vec![9]);
    assert!(hours(DECLINED, Some(&me)).is_empty());
    assert_eq!(hours(ACCEPTED, Some(&me)), vec![13]);
    assert!(hours(SERIES, Some(&me)).is_empty());
    // Someone else's addresses attend none of the invitations.
    let other = vec!["nobody@x.test".to_string()];
    assert!(hours(ACCEPTED, Some(&other)).is_empty());
    // The organizer attends their own meeting.
    let boss = vec!["boss@x.test".to_string()];
    assert_eq!(hours(DECLINED, Some(&boss)), vec![11]);
}

#[test]
fn attending_is_a_calendar_property() {
    assert!(node(serde_json::json!({"include_in_availability": "attending"})).attending_only());
    assert!(!node(serde_json::json!({})).attending_only());
}
