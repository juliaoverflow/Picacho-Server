use super::*;

fn node(props: Value) -> Node {
    let props = props.as_object().cloned().unwrap();
    Node { id: 1, principal_id: 1, path: "calendars/work".into(), parent: "calendars".into(), collection: true, kind: "calendar".into(), blob: String::new(), size: 0, etag: String::new(), ctype: String::new(), props, uid: String::new(), comp: String::new(), dtstart: None, dtend: None, created_at: 0, updated_at: 0, resource_id: 1 }
}

fn own(v: Value) -> Map<String, Value> {
    v.as_object().cloned().unwrap()
}

#[test]
fn ones_own_stands_in_for_the_owners() {
    let c = node(json!({"displayname": "Work", "color": "#111", "description": "d", "timezone": "Z1", "timezone_id": "Europe/Berlin", "transp": "opaque"}));
    assert_eq!(seen(&c, &Map::new()).props, c.props);
    let s = seen(&c, &own(json!({"displayname": "Bob", "description": "x", "transp": "transparent", "visible": false})));
    assert_eq!(Value::Object(s.props), json!({"displayname": "Bob", "color": "#111", "description": "d", "timezone": "Z1", "timezone_id": "Europe/Berlin", "transp": "opaque"}));
    // Never the owner's zone id beside one's own zone.
    let s = seen(&c, &own(json!({"timezone": "Z2"})));
    assert_eq!((s.prop_str("timezone").as_deref(), s.prop_str("timezone_id")), (Some("Z2"), None));
}

#[test]
fn alerts_and_busy_time_are_never_the_owners() {
    let dead = "{urn:ietf:params:xml:ns:caldav}default-alarm-vevent-date";
    let c = node(json!({"displayname": "Work", "alarm_vevent_datetime": "A", dead: "<x>B</x>", "transp": "opaque", ATTENDING_KEY: "attending"}));
    assert_eq!(Value::Object(seen_over_jmap(&c, &Map::new()).props), json!({"displayname": "Work", "transp": "transparent"}));
    let mine = json!({"alarm_vevent_date": "C", "transp": "opaque", ATTENDING_KEY: "attending"});
    assert_eq!(Value::Object(seen_over_jmap(&node(json!({})), &own(mine.clone())).props), mine);
}

#[test]
fn busy_is_what_one_takes_part_in() {
    let mine = ["amy@example.test".to_string()];
    let event = |lines: &str| format!("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VEVENT\r\nUID:e\r\nDTSTAMP:20261101T000000Z\r\nDTSTART:20261201T090000Z\r\nDTEND:20261201T100000Z\r\n{lines}END:VEVENT\r\nEND:VCALENDAR\r\n");
    let (rs, re) = (jiff::civil::date(2026, 12, 1).at(0, 0, 0, 0).into(), jiff::civil::date(2026, 12, 2).at(0, 0, 0, 0).into());
    let busy = |lines: &str, attending: bool| {
        let mut cal = ical::parse(&event(lines)).unwrap();
        keep_own_busy(&mut cal, &mine, attending);
        !ical::busy(&cal, rs, re).is_empty()
    };
    let me = |stat: &str| format!("ORGANIZER:mailto:bob@example.test\r\nATTENDEE;PARTSTAT={stat}:mailto:Amy@example.test\r\n");
    // (the event, whether "all" counts it, whether "attending" does)
    for (lines, all, attending) in [
        (String::new(), true, false),
        ("ORGANIZER:mailto:bob@example.test\r\nATTENDEE;PARTSTAT=ACCEPTED:mailto:cat@example.test\r\n".into(), true, false),
        (me("ACCEPTED"), true, true),
        (me("tentative"), true, true),
        (me("NEEDS-ACTION"), true, false),
        (me("DECLINED"), false, false),
        (me("DELEGATED"), false, false),
        ("ORGANIZER:mailto:amy@example.test\r\n".into(), true, true),
        (format!("{}TRANSP:TRANSPARENT\r\n", me("ACCEPTED")), false, false),
    ] {
        assert_eq!((busy(&lines, false), busy(&lines, true)), (all, attending), "{lines}");
    }
    let secret = |class: &str| is_secret(&ical::parse(&event(&format!("CLASS:{class}\r\n"))).unwrap());
    assert!(secret("CONFIDENTIAL") && secret("confidential") && !secret("PRIVATE") && !secret("PUBLIC"));
}

#[test]
fn an_occurrence_declined_stays_out() {
    let text = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VEVENT\r\nUID:r\r\nDTSTAMP:20261101T000000Z\r\nDTSTART:20261201T090000Z\r\nDTEND:20261201T100000Z\r\nRRULE:FREQ=DAILY;COUNT=2\r\nATTENDEE;PARTSTAT=ACCEPTED:mailto:amy@example.test\r\nEND:VEVENT\r\nBEGIN:VEVENT\r\nUID:r\r\nDTSTAMP:20261101T000000Z\r\nRECURRENCE-ID:20261202T090000Z\r\nDTSTART:20261202T090000Z\r\nDTEND:20261202T100000Z\r\nATTENDEE;PARTSTAT=DECLINED:mailto:amy@example.test\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
    let mut cal = ical::parse(text).unwrap();
    keep_own_busy(&mut cal, &["amy@example.test".into()], false);
    let (rs, re) = (jiff::civil::date(2026, 12, 1).at(0, 0, 0, 0).into(), jiff::civil::date(2026, 12, 4).at(0, 0, 0, 0).into());
    assert_eq!(ical::busy(&cal, rs, re).len(), 1);
}
