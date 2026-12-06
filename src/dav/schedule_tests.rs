use super::*;
use chrono::TimeZone;

const REQUEST: &str = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//EN\r\nMETHOD:REQUEST\r\nBEGIN:VFREEBUSY\r\nUID:fb-1\r\nDTSTAMP:20261122T000000Z\r\nDTSTART:20261201T000000Z\r\nDTEND:20261202T000000Z\r\nORGANIZER:mailto:bob@example.test\r\nATTENDEE:mailto:amy@example.test\r\nEND:VFREEBUSY\r\nEND:VCALENDAR\r\n";

fn at(h: u32) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 1, h, 0, 0).unwrap()
}

fn freebusy_request(cal: &Comp) -> (String, String, Vec<String>) {
    let req = cal.sub("VFREEBUSY").next().expect("a VFREEBUSY");
    let get = |n: &str| req.prop(n).map(|p| p.value.clone()).unwrap_or_default();
    (get("DTSTART"), get("ORGANIZER"), req.props_named("ATTENDEE").map(|p| p.value.clone()).collect())
}

#[test]
fn takes_icalendar_jcal_and_xcal_alike() {
    let native = ical::parse(REQUEST).unwrap();
    let jcal_body = jcal::to_jcal(&native).to_string();
    let xcal_body = jcal::to_xcal(&native);
    let want = freebusy_request(&native);
    for (ctype, body, ty) in [
        ("text/calendar; charset=utf-8", REQUEST.to_string(), "text/calendar"),
        ("application/calendar+json", jcal_body, CAL_JSON),
        ("Application/Calendar+XML; charset=UTF-8", xcal_body, CAL_XML),
    ] {
        let (got_ty, cal) = parse_request(ctype, body.as_bytes()).expect("a calendar type");
        assert_eq!(got_ty, ty);
        let cal = cal.unwrap_or_else(|e| panic!("{ctype}: {e}"));
        assert_eq!(cal.prop("METHOD").map(|m| m.value.as_str()), Some("REQUEST"), "{ctype}");
        assert_eq!(freebusy_request(&cal), want, "{ctype}");
    }
}

#[test]
fn other_types_and_broken_bodies_are_refused() {
    assert!(parse_request("", REQUEST.as_bytes()).is_none());
    assert!(parse_request("text/plain", REQUEST.as_bytes()).is_none());
    assert!(parse_request("application/json", b"[]").is_none());
    // A calendar type, but not a calendar.
    assert!(parse_request(CAL_JSON, b"{not json").unwrap().1.is_err());
    assert!(parse_request(CAL_JSON, br#"["vcard",[]]"#).unwrap().1.is_err());
    assert!(parse_request(CAL_XML, b"<a><b></a>").unwrap().1.is_err());
    assert!(parse_request(CAL_XML, b"<vcards xmlns=\"urn:ietf:params:xml:ns:vcard-4.0\"><vcard/></vcards>").unwrap().1.is_err());
    assert!(parse_request("text/calendar", b"BEGIN:VCARD\r\nVERSION:4.0\r\nFN:A\r\nEND:VCARD\r\n").unwrap().1.is_err());
    assert!(parse_request(CAL_JSON, &[0xff, 0xfe, 0x00]).unwrap().1.is_err());
}

#[test]
fn replies_follow_accept_then_the_request() {
    assert_eq!(reply_type(None, CAL_JSON), CAL_JSON);
    assert_eq!(reply_type(None, "text/calendar"), "text/calendar");
    // Only the schedule-response's own type asked for: the request's form.
    assert_eq!(reply_type(Some("application/xml, */*"), CAL_XML), CAL_XML);
    assert_eq!(reply_type(Some("application/calendar+json"), "text/calendar"), CAL_JSON);
    assert_eq!(reply_type(Some("text/calendar;q=0.9, application/calendar+xml"), CAL_JSON), CAL_XML);
    assert_eq!(reply_type(Some("text/calendar, application/calendar+json;q=0.5"), CAL_JSON), "text/calendar");
    assert_eq!(reply_type(Some("application/calendar+json;q=0"), CAL_XML), CAL_XML);
}

#[test]
fn replies_render_busy_periods_in_each_form() {
    let cal = ical::parse(REQUEST).unwrap();
    let req = cal.sub("VFREEBUSY").next().unwrap();
    let organizer = req.prop("ORGANIZER").unwrap();
    let busy = vec![(at(10), at(11), "BUSY".to_string()), (at(18), at(23), "BUSY-UNAVAILABLE".to_string())];
    let r = reply(req, organizer, "amy@example.test", at(0), at(23), &busy);

    let ics = render(&r, "text/calendar");
    assert!(ics.contains("METHOD:REPLY") && ics.contains("FREEBUSY:20261201T100000Z/20261201T110000Z"), "{ics}");

    let j: serde_json::Value = serde_json::from_str(&render(&r, CAL_JSON)).unwrap();
    assert_eq!(j[0], "vcalendar");
    let fb = &j[2][0];
    assert_eq!(fb[0], "vfreebusy");
    let periods: Vec<&serde_json::Value> = fb[1].as_array().unwrap().iter().filter(|p| p[0] == "freebusy").collect();
    assert_eq!(periods[0][2], "period");
    assert_eq!(periods[0][3], "2026-12-01T10:00:00Z/2026-12-01T11:00:00Z");
    assert_eq!(periods[1][1]["fbtype"], "BUSY-UNAVAILABLE");

    let x = render(&r, CAL_XML);
    assert!(x.contains("vfreebusy"), "{x}");
    assert!(x.contains(":start>2026-12-01T10:00:00Z</") && x.contains(":end>2026-12-01T11:00:00Z</"), "RFC 6321 3.6.9 periods: {x}");
    // Each form reads back as the same reply.
    for back in [jcal::from_jcal(&j.to_string()).unwrap(), jcal::from_xcal(&x).unwrap()] {
        let s = ical::serialize(&back);
        assert!(s.contains("FREEBUSY:20261201T100000Z/20261201T110000Z"), "{s}");
        assert!(s.contains("FREEBUSY;FBTYPE=BUSY-UNAVAILABLE:20261201T180000Z/20261201T230000Z"), "{s}");
        assert!(s.contains("UID:fb-1") && s.contains("METHOD:REPLY"), "{s}");
    }
}
