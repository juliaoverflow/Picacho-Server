use super::*;

fn filter(inner: &str) -> Element {
    crate::xml::parse(format!(r#"<C:filter xmlns:C="{CALDAV}"><C:comp-filter name="VCALENDAR">{inner}</C:comp-filter></C:filter>"#).as_bytes()).unwrap()
}

const PARTICIPANT_EVENT: &str = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//t//EN\r\nBEGIN:VEVENT\r\nUID:p1\r\nDTSTAMP:20260101T000000Z\r\nDTSTART:20261201T090000Z\r\nDURATION:PT1H\r\nSUMMARY:Panel\r\nBEGIN:PARTICIPANT\r\nUID:part-1\r\nPARTICIPANT-TYPE:SPEAKER\r\nCALENDAR-ADDRESS:mailto:speaker@example.com\r\nBEGIN:VLOCATION\r\nUID:loc-1\r\nNAME:Remote studio\r\nEND:VLOCATION\r\nEND:PARTICIPANT\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";

#[test]
fn participant_allowed_in_event_and_todo() {
    for parent in ["VEVENT", "VTODO", "vevent"] {
        let f = filter(&format!(r#"<C:comp-filter name="{parent}"><C:comp-filter name="PARTICIPANT"><C:prop-filter name="PARTICIPANT-TYPE"><C:text-match>speaker</C:text-match></C:prop-filter></C:comp-filter></C:comp-filter>"#));
        assert!(valid_calendar_filter(&f), "PARTICIPANT inside {parent}");
    }
    let f = filter(r#"<C:comp-filter name="VEVENT"><C:comp-filter name="participant"><C:is-not-defined/></C:comp-filter></C:comp-filter>"#);
    assert!(valid_calendar_filter(&f), "lower-case name, is-not-defined");
}

#[test]
fn rfc9073_components_nest_inside_participant() {
    for sub in ["VLOCATION", "VRESOURCE"] {
        let f = filter(&format!(r#"<C:comp-filter name="VEVENT"><C:comp-filter name="PARTICIPANT"><C:comp-filter name="{sub}"><C:prop-filter name="NAME"/></C:comp-filter></C:comp-filter></C:comp-filter>"#));
        assert!(valid_calendar_filter(&f), "{sub} inside PARTICIPANT");
    }
    // Existing VEVENT/VTODO children are still accepted.
    for sub in ["VALARM", "VLOCATION", "VRESOURCE"] {
        let f = filter(&format!(r#"<C:comp-filter name="VTODO"><C:comp-filter name="{sub}"/></C:comp-filter>"#));
        assert!(valid_calendar_filter(&f), "{sub} inside VTODO");
    }
}

#[test]
fn participant_rejected_elsewhere() {
    let cases = [
        // Not a top-level calendar component.
        r#"<C:comp-filter name="PARTICIPANT"/>"#,
        // Only VEVENT and VTODO take it here.
        r#"<C:comp-filter name="VTIMEZONE"><C:comp-filter name="PARTICIPANT"/></C:comp-filter>"#,
        r#"<C:comp-filter name="VAVAILABILITY"><C:comp-filter name="PARTICIPANT"/></C:comp-filter>"#,
        // VALARM has no RFC 9073 subcomponents.
        r#"<C:comp-filter name="VEVENT"><C:comp-filter name="VALARM"><C:comp-filter name="PARTICIPANT"/></C:comp-filter></C:comp-filter>"#,
        // PARTICIPANT holds only VLOCATION and VRESOURCE.
        r#"<C:comp-filter name="VEVENT"><C:comp-filter name="PARTICIPANT"><C:comp-filter name="PARTICIPANT"/></C:comp-filter></C:comp-filter>"#,
        r#"<C:comp-filter name="VEVENT"><C:comp-filter name="PARTICIPANT"><C:comp-filter name="VALARM"/></C:comp-filter></C:comp-filter>"#,
        // RFC 4791 9.9: time-range doesn't apply to PARTICIPANT.
        r#"<C:comp-filter name="VEVENT"><C:comp-filter name="PARTICIPANT"><C:time-range start="20261201T000000Z" end="20261202T000000Z"/></C:comp-filter></C:comp-filter>"#,
    ];
    for c in cases {
        assert!(!valid_calendar_filter(&filter(c)), "{c}");
    }
}

#[test]
fn participant_filter_matches() {
    let cal = parse(PARTICIPANT_EVENT).unwrap();
    let speaker = filter(r#"<C:comp-filter name="VEVENT"><C:comp-filter name="PARTICIPANT"><C:prop-filter name="PARTICIPANT-TYPE"><C:text-match>speaker</C:text-match></C:prop-filter></C:comp-filter></C:comp-filter>"#);
    assert!(calendar_filter(&speaker, &cal));
    let studio = filter(r#"<C:comp-filter name="VEVENT"><C:comp-filter name="PARTICIPANT"><C:comp-filter name="VLOCATION"><C:prop-filter name="NAME"><C:text-match>studio</C:text-match></C:prop-filter></C:comp-filter></C:comp-filter></C:comp-filter>"#);
    assert!(calendar_filter(&studio, &cal));
    let sponsor = filter(r#"<C:comp-filter name="VEVENT"><C:comp-filter name="PARTICIPANT"><C:prop-filter name="PARTICIPANT-TYPE"><C:text-match>sponsor</C:text-match></C:prop-filter></C:comp-filter></C:comp-filter>"#);
    assert!(!calendar_filter(&sponsor, &cal));
    let none = filter(r#"<C:comp-filter name="VEVENT"><C:comp-filter name="PARTICIPANT"><C:is-not-defined/></C:comp-filter></C:comp-filter>"#);
    assert!(!calendar_filter(&none, &cal));
    let no_resource = filter(r#"<C:comp-filter name="VEVENT"><C:comp-filter name="PARTICIPANT"><C:comp-filter name="VRESOURCE"><C:is-not-defined/></C:comp-filter></C:comp-filter></C:comp-filter>"#);
    assert!(calendar_filter(&no_resource, &cal));
}

#[test]
fn every_cldr_windows_zone_resolves() {
    // The whole CLDR windowsZones.xml territory-001 table, not just a few.
    assert!(WINDOWS_ZONES.len() >= 139, "{}", WINDOWS_ZONES.len());
    let mut seen = std::collections::HashSet::new();
    for (windows, tz) in WINDOWS_ZONES {
        let tz = Tz::named(tz);
        assert!(tz.is_some(), "{windows}");
        assert!(seen.insert(windows.to_ascii_lowercase()), "duplicate {windows}");
        assert!(windows.len() <= WINDOWS_ZONE_MAX_LEN, "{windows}");
        assert_eq!(zone(windows), tz, "{windows}");
        assert_eq!(zone(&windows.to_ascii_uppercase()), tz, "{windows} upper-case");
        assert_eq!(zone(&format!("\"{windows}\"")), tz, "{windows} quoted");
    }
}

#[test]
fn windows_zone_names() {
    let cases = [
        ("Eastern Standard Time", "America/New_York"),
        ("Pacific Standard Time", "America/Los_Angeles"),
        ("W. Europe Standard Time", "Europe/Berlin"),
        ("GMT Standard Time", "Europe/London"),
        ("Tokyo Standard Time", "Asia/Tokyo"),
        ("AUS Eastern Standard Time", "Australia/Sydney"),
        ("India Standard Time", "Asia/Kolkata"),
        ("E. South America Standard Time", "America/Sao_Paulo"),
        ("Romance Standard Time", "Europe/Paris"),
        ("China Standard Time", "Asia/Shanghai"),
        ("Pacific Standard Time (Mexico)", "America/Tijuana"),
        ("Mountain Standard Time (Mexico)", "America/Mazatlan"),
        ("Haiti Standard Time", "America/Port-au-Prince"),
        ("Dateline Standard Time", "Etc/GMT+12"),
        ("UTC-11", "Etc/GMT+11"),
        ("UTC+12", "Etc/GMT-12"),
        ("UTC+13", "Etc/GMT-13"),
        ("Central Asia Standard Time", "Asia/Bishkek"),
        // Names Windows used before.
        ("Mexico Standard Time", "America/Mexico_City"),
        ("Kamchatka Standard Time", "Asia/Kamchatka"),
        ("Mid-Atlantic Standard Time", "Etc/GMT+2"),
        ("Coordinated Universal Time", "UTC"),
        // Any case, surrounding space.
        ("  w. europe standard time ", "Europe/Berlin"),
        // IANA names and the US/* links still work.
        ("US/Eastern", "US/Eastern"),
        ("Europe/Paris", "Europe/Paris"),
        ("/mozilla.org/20050126_1/America/New_York", "America/New_York"),
    ];
    for (tzid, want) in cases {
        assert_eq!(zone(tzid).map(|z| z.name()), Some(want), "{tzid}");
    }
    for bad in ["Nowhere Standard Time", "", "   ", "Standard Time", &"Pacific Standard Time".repeat(10)] {
        assert_eq!(zone(bad), None, "{bad}");
    }
}

/// An Outlook/Exchange event in a Windows zone outside the six the server
/// used to know.
const OUTLOOK_EVENT: &str = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:Microsoft Exchange Server 2010\r\nBEGIN:VTIMEZONE\r\nTZID:AUS Eastern Standard Time\r\nBEGIN:STANDARD\r\nDTSTART:16010101T030000\r\nTZOFFSETFROM:+1100\r\nTZOFFSETTO:+1000\r\nRRULE:FREQ=YEARLY;INTERVAL=1;BYDAY=1SU;BYMONTH=4\r\nEND:STANDARD\r\nBEGIN:DAYLIGHT\r\nDTSTART:16010101T020000\r\nTZOFFSETFROM:+1000\r\nTZOFFSETTO:+1100\r\nRRULE:FREQ=YEARLY;INTERVAL=1;BYDAY=1SU;BYMONTH=10\r\nEND:DAYLIGHT\r\nEND:VTIMEZONE\r\nBEGIN:VEVENT\r\nUID:outlook-1\r\nDTSTAMP:20260101T000000Z\r\nDTSTART;TZID=AUS Eastern Standard Time:20260330T090000\r\nDTEND;TZID=AUS Eastern Standard Time:20260330T100000\r\nRRULE:FREQ=WEEKLY;COUNT=3\r\nSUMMARY:Standup\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";

#[test]
fn outlook_windows_zone_recurrence_follows_dst() {
    let cal = parse(OUTLOOK_EVENT).unwrap();
    let ev = cal.sub("VEVENT").next().unwrap();
    let rs = parse_utc("20260301T000000Z").unwrap();
    let re = parse_utc("20260501T000000Z").unwrap();
    let got: Vec<String> = instances(ev, rs, re, 100).iter().map(|w| fmt_utc(w.utc())).collect();
    // Sydney leaves daylight time on 5 April 2026: 09:00 is 22:00Z, then 23:00Z.
    assert_eq!(got, ["20260329T220000Z", "20260405T230000Z", "20260412T230000Z"]);
}

#[test]
fn outlook_windows_zone_free_busy() {
    let cal = parse(OUTLOOK_EVENT).unwrap();
    let rs = parse_utc("20260301T000000Z").unwrap();
    let re = parse_utc("20260501T000000Z").unwrap();
    let got: Vec<(String, String)> = busy(&cal, rs, re).into_iter().map(|(a, b, _)| (fmt_utc(a), fmt_utc(b))).collect();
    assert_eq!(
        got,
        [
            ("20260329T220000Z".to_string(), "20260329T230000Z".to_string()),
            ("20260405T230000Z".to_string(), "20260406T000000Z".to_string()),
            ("20260412T230000Z".to_string(), "20260413T000000Z".to_string()),
        ]
    );
}

/// Working hours (weekdays 08:00-16:00 UTC, no PRIORITY) and the strings
/// tests below add to them.
fn availability_with(extra: &str) -> Comp {
    parse(&format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//EN\r\nBEGIN:VAVAILABILITY\r\nUID:base\r\nDTSTAMP:20261101T000000Z\r\nBEGIN:AVAILABLE\r\nUID:a\r\nDTSTAMP:20261101T000000Z\r\nDTSTART:20261123T080000Z\r\nDTEND:20261123T160000Z\r\nRRULE:FREQ=WEEKLY;BYDAY=MO,TU,WE,TH,FR\r\nEND:AVAILABLE\r\nEND:VAVAILABILITY\r\n{extra}END:VCALENDAR\r\n"
    ))
    .unwrap()
}

fn avail_busy(cal: &Comp, from: &str, to: &str) -> Vec<(String, String, String)> {
    availability_busy(cal, parse_utc(from).unwrap(), parse_utc(to).unwrap()).into_iter().map(|(a, b, k)| (fmt_utc(a), fmt_utc(b), k)).collect()
}

fn period(a: &str, b: &str, k: &str) -> (String, String, String) {
    (a.into(), b.into(), k.into())
}

#[test]
fn availability_outside_working_hours_is_unavailable() {
    let cal = availability_with("");
    assert_eq!(
        avail_busy(&cal, "20261124T000000Z", "20261125T000000Z"),
        [period("20261124T000000Z", "20261124T080000Z", "BUSY-UNAVAILABLE"), period("20261124T160000Z", "20261125T000000Z", "BUSY-UNAVAILABLE")]
    );
    // The weekend: all of it.
    assert_eq!(avail_busy(&cal, "20261128T000000Z", "20261130T000000Z"), [period("20261128T000000Z", "20261130T000000Z", "BUSY-UNAVAILABLE")]);
    assert!(avail_busy(&cal, "20261124T090000Z", "20261124T100000Z").is_empty());
    assert!(avail_busy(&cal, "20261125T000000Z", "20261124T000000Z").is_empty());
}

#[test]
fn a_stronger_availability_overrides_a_weaker_one() {
    // A trip (PRIORITY 1, BUSY) over Tuesday: busy all day, working hours or not.
    let trip = "BEGIN:VAVAILABILITY\r\nUID:trip\r\nDTSTAMP:20261101T000000Z\r\nPRIORITY:1\r\nBUSYTYPE:BUSY\r\nDTSTART:20261124T000000Z\r\nDTEND:20261125T000000Z\r\nEND:VAVAILABILITY\r\n";
    let cal = availability_with(trip);
    assert_eq!(
        avail_busy(&cal, "20261123T120000Z", "20261125T120000Z"),
        [
            period("20261123T160000Z", "20261124T000000Z", "BUSY-UNAVAILABLE"),
            period("20261124T000000Z", "20261125T000000Z", "BUSY"),
            period("20261125T000000Z", "20261125T080000Z", "BUSY-UNAVAILABLE"),
        ]
    );
    // A Saturday of work (PRIORITY 5): free in its hours, though the
    // weekly hours leave Saturdays out.
    let saturday = "BEGIN:VAVAILABILITY\r\nUID:sat\r\nDTSTAMP:20261101T000000Z\r\nPRIORITY:5\r\nDTSTART:20261128T000000Z\r\nDTEND:20261129T000000Z\r\nBEGIN:AVAILABLE\r\nUID:s\r\nDTSTAMP:20261101T000000Z\r\nDTSTART:20261128T100000Z\r\nDTEND:20261128T140000Z\r\nEND:AVAILABLE\r\nEND:VAVAILABILITY\r\n";
    let cal = availability_with(saturday);
    assert_eq!(
        avail_busy(&cal, "20261128T000000Z", "20261129T000000Z"),
        [period("20261128T000000Z", "20261128T100000Z", "BUSY-UNAVAILABLE"), period("20261128T140000Z", "20261129T000000Z", "BUSY-UNAVAILABLE")]
    );
    // Written first or last, the stronger one wins; PRIORITY 0 is the weakest.
    let weak_first = parse(&format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//EN\r\n{}BEGIN:VAVAILABILITY\r\nUID:base\r\nDTSTAMP:20261101T000000Z\r\nPRIORITY:0\r\nEND:VAVAILABILITY\r\nEND:VCALENDAR\r\n",
        saturday
    ))
    .unwrap();
    assert_eq!(
        avail_busy(&weak_first, "20261128T000000Z", "20261129T000000Z"),
        [period("20261128T000000Z", "20261128T100000Z", "BUSY-UNAVAILABLE"), period("20261128T140000Z", "20261129T000000Z", "BUSY-UNAVAILABLE")]
    );
}

#[test]
fn equal_priorities_combine_by_busy_type_and_free_time_wins() {
    // RFC 7953 4: of one PRIORITY, BUSY > BUSY-UNAVAILABLE > BUSY-TENTATIVE
    // where they overlap; time one of them has available stays free (5:
    // every component's busy time is set before any free time).
    let extra = "BEGIN:VAVAILABILITY\r\nUID:t\r\nDTSTAMP:20261101T000000Z\r\nBUSYTYPE:BUSY-TENTATIVE\r\nDTSTART:20261124T120000Z\r\nDTEND:20261124T180000Z\r\nEND:VAVAILABILITY\r\n\
                 BEGIN:VAVAILABILITY\r\nUID:b\r\nDTSTAMP:20261101T000000Z\r\nBUSYTYPE:BUSY\r\nPRIORITY:0\r\nDTSTART:20261124T190000Z\r\nDTEND:20261124T200000Z\r\nEND:VAVAILABILITY\r\n\
                 BEGIN:VAVAILABILITY\r\nUID:x\r\nDTSTAMP:20261101T000000Z\r\nBUSYTYPE:X-OUT-OF-OFFICE\r\nDTSTART:20261124T210000Z\r\nDTEND:20261124T220000Z\r\nEND:VAVAILABILITY\r\n";
    let cal = availability_with(extra);
    assert_eq!(
        avail_busy(&cal, "20261124T080000Z", "20261125T000000Z"),
        [
            // 12-16: the working hours' free time wins over the tentative block.
            period("20261124T160000Z", "20261124T190000Z", "BUSY-UNAVAILABLE"),
            period("20261124T190000Z", "20261124T200000Z", "BUSY"),
            period("20261124T200000Z", "20261124T210000Z", "BUSY-UNAVAILABLE"),
            // A busy type nobody knows counts as BUSY (RFC 5545 3.2.9).
            period("20261124T210000Z", "20261124T220000Z", "BUSY"),
            period("20261124T220000Z", "20261125T000000Z", "BUSY-UNAVAILABLE"),
        ]
    );
    // Of the same PRIORITY, the order they're written in doesn't matter.
    let cal = parse(&format!("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//EN\r\n{extra}{}END:VCALENDAR\r\n", "BEGIN:VAVAILABILITY\r\nUID:base\r\nDTSTAMP:20261101T000000Z\r\nBEGIN:AVAILABLE\r\nUID:a\r\nDTSTAMP:20261101T000000Z\r\nDTSTART:20261123T080000Z\r\nDTEND:20261123T160000Z\r\nRRULE:FREQ=WEEKLY;BYDAY=MO,TU,WE,TH,FR\r\nEND:AVAILABLE\r\nEND:VAVAILABILITY\r\n")).unwrap();
    assert_eq!(avail_busy(&cal, "20261124T080000Z", "20261125T000000Z")[0], period("20261124T160000Z", "20261124T190000Z", "BUSY-UNAVAILABLE"));
}

#[test]
fn priorities_outside_zero_to_nine_are_the_weakest() {
    let rank = |v: &str| availability_rank(&Comp { name: "VAVAILABILITY".into(), props: vec![Prop { name: "PRIORITY".into(), params: vec![], value: v.into() }], comps: vec![] });
    assert_eq!((rank("1"), rank("9"), rank("0"), rank("42"), rank("high"), rank("-1")), (1, 9, 10, 10, 10, 10));
    // So a PRIORITY:42 trip doesn't override PRIORITY:9 working hours.
    let cal = parse("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//EN\r\n\
        BEGIN:VAVAILABILITY\r\nUID:w\r\nDTSTAMP:20261101T000000Z\r\nPRIORITY:9\r\nBEGIN:AVAILABLE\r\nUID:a\r\nDTSTAMP:20261101T000000Z\r\nDTSTART:20261124T080000Z\r\nDTEND:20261124T160000Z\r\nEND:AVAILABLE\r\nEND:VAVAILABILITY\r\n\
        BEGIN:VAVAILABILITY\r\nUID:t\r\nDTSTAMP:20261101T000000Z\r\nPRIORITY:42\r\nBUSYTYPE:BUSY\r\nEND:VAVAILABILITY\r\nEND:VCALENDAR\r\n").unwrap();
    assert_eq!(avail_busy(&cal, "20261124T090000Z", "20261124T100000Z"), []);
}

/// RFC 7953 5.1.1 (Appendix A): available 8:00-18:00 in Montreal.
#[test]
fn rfc7953_simple_example() {
    let cal = parse("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//EN\r\nBEGIN:VAVAILABILITY\r\nORGANIZER:mailto:bernard@example.com\r\nUID:a1\r\nDTSTAMP:20111005T133225Z\r\nDTSTART;TZID=America/Montreal:20111002T000000\r\n\
        BEGIN:AVAILABLE\r\nUID:a2\r\nSUMMARY:Monday to Friday from 8:00 to 18:00\r\nDTSTART;TZID=America/Montreal:20111002T080000\r\nDTEND;TZID=America/Montreal:20111002T180000\r\nRRULE:FREQ=WEEKLY;BYDAY=MO,TU,WE,TH,FR\r\nEND:AVAILABLE\r\nEND:VAVAILABILITY\r\nEND:VCALENDAR\r\n").unwrap();
    // Monday 6 November 2011, midnight to midnight in Montreal (UTC-5).
    assert_eq!(
        avail_busy(&cal, "20111107T050000Z", "20111108T050000Z"),
        [period("20111107T050000Z", "20111107T130000Z", "BUSY-UNAVAILABLE"), period("20111107T230000Z", "20111108T050000Z", "BUSY-UNAVAILABLE")]
    );
}

/// RFC 7953 5.1.2 (Appendix B): base hours in Montreal, and a week in
/// Denver at PRIORITY 1 that wholly overrides them.
#[test]
fn rfc7953_further_example() {
    let cal = parse("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//EN\r\n\
        BEGIN:VAVAILABILITY\r\nUID:base\r\nDTSTAMP:20111005T133225Z\r\nDTSTART;TZID=America/Montreal:20111002T000000\r\n\
        BEGIN:AVAILABLE\r\nUID:b1\r\nDTSTART;TZID=America/Montreal:20111002T080000\r\nDTEND;TZID=America/Montreal:20111002T180000\r\nRRULE:FREQ=WEEKLY;BYDAY=MO,TU,WE,TH,FR\r\nEND:AVAILABLE\r\nEND:VAVAILABILITY\r\n\
        BEGIN:VAVAILABILITY\r\nUID:denver\r\nDTSTAMP:20111005T133225Z\r\nPRIORITY:1\r\nDTSTART;TZID=America/Denver:20111023T000000\r\nDTEND;TZID=America/Denver:20111030T000000\r\n\
        BEGIN:AVAILABLE\r\nUID:d1\r\nDTSTART;TZID=America/Denver:20111023T080000\r\nDTEND;TZID=America/Denver:20111023T180000\r\nRRULE:FREQ=WEEKLY;BYDAY=MO,TU,WE,TH,FR\r\nEND:AVAILABLE\r\nEND:VAVAILABILITY\r\nEND:VCALENDAR\r\n").unwrap();
    // Monday 24 October 2011 in Montreal (UTC-4); Denver is UTC-6: free 10:00-20:00 Montreal time.
    assert_eq!(
        avail_busy(&cal, "20111024T040000Z", "20111025T040000Z"),
        [period("20111024T040000Z", "20111024T140000Z", "BUSY-UNAVAILABLE"), period("20111025T000000Z", "20111025T040000Z", "BUSY-UNAVAILABLE")]
    );
    // The week after, the base hours again.
    assert_eq!(avail_busy(&cal, "20111031T040000Z", "20111101T040000Z")[0], period("20111031T040000Z", "20111031T120000Z", "BUSY-UNAVAILABLE"));
}

#[test]
fn available_overrides_move_one_instance() {
    // Weekdays 08:00-16:00, but on Wednesday 25 November 10:00-18:00.
    let cal = parse("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//EN\r\nBEGIN:VAVAILABILITY\r\nUID:v\r\nDTSTAMP:20261101T000000Z\r\n\
        BEGIN:AVAILABLE\r\nUID:a\r\nDTSTAMP:20261101T000000Z\r\nDTSTART:20261123T080000Z\r\nDTEND:20261123T160000Z\r\nRRULE:FREQ=DAILY\r\nEND:AVAILABLE\r\n\
        BEGIN:AVAILABLE\r\nUID:a\r\nDTSTAMP:20261101T000000Z\r\nRECURRENCE-ID:20261125T080000Z\r\nDTSTART:20261125T100000Z\r\nDTEND:20261125T180000Z\r\nEND:AVAILABLE\r\n\
        BEGIN:AVAILABLE\r\nUID:a\r\nDTSTAMP:20261101T000000Z\r\nRECURRENCE-ID:20261126T080000Z\r\nDTSTART:20261126T120000Z\r\nEND:AVAILABLE\r\n\
        END:VAVAILABILITY\r\nEND:VCALENDAR\r\n").unwrap();
    assert_eq!(
        avail_busy(&cal, "20261125T000000Z", "20261126T000000Z"),
        [period("20261125T000000Z", "20261125T100000Z", "BUSY-UNAVAILABLE"), period("20261125T180000Z", "20261126T000000Z", "BUSY-UNAVAILABLE")]
    );
    // An override with no end keeps the master's eight hours.
    assert_eq!(
        avail_busy(&cal, "20261126T000000Z", "20261127T000000Z"),
        [period("20261126T000000Z", "20261126T120000Z", "BUSY-UNAVAILABLE"), period("20261126T200000Z", "20261127T000000Z", "BUSY-UNAVAILABLE")]
    );
    let va = cal.sub("VAVAILABILITY").next().unwrap();
    assert!(validate_availability(va, None).is_ok());
}

#[test]
fn vavailability_time_ranges() {
    // RFC 7953 7.2.2's table.
    let at = |s: &str| parse_utc(s).unwrap();
    let va = |props: &str| {
        let cal = parse(&format!("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//EN\r\nBEGIN:VAVAILABILITY\r\nUID:v\r\nDTSTAMP:20261101T000000Z\r\n{props}END:VAVAILABILITY\r\nEND:VCALENDAR\r\n")).unwrap();
        cal
    };
    let hit = |cal: &Comp, a: &str, b: &str| in_range(cal, cal.sub("VAVAILABILITY").next().unwrap(), at(a), at(b));
    let both = va("DTSTART:20261124T080000Z\r\nDTEND:20261124T160000Z\r\n");
    assert!(hit(&both, "20261124T150000Z", "20261124T170000Z"));
    assert!(!hit(&both, "20261124T160000Z", "20261124T170000Z"));
    let dur = va("DTSTART:20261124T080000Z\r\nDURATION:PT8H\r\n");
    assert!(hit(&dur, "20261124T070000Z", "20261124T080001Z"));
    assert!(!hit(&dur, "20261124T160000Z", "20261125T000000Z"));
    let from = va("DTSTART:20261124T080000Z\r\n");
    assert!(hit(&from, "20300101T000000Z", "20300102T000000Z") && !hit(&from, "20261123T000000Z", "20261124T080000Z"));
    let until = va("DTEND:20261124T080000Z\r\n");
    assert!(hit(&until, "20000101T000000Z", "20000102T000000Z") && !hit(&until, "20261124T080000Z", "20261125T000000Z"));
    assert!(hit(&va(""), "19990101T000000Z", "19990102T000000Z"));
}

#[test]
fn vavailability_validation() {
    let check = |va_props: &str, avail: &str| {
        let cal = parse(&format!("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//EN\r\nBEGIN:VAVAILABILITY\r\nUID:v\r\nDTSTAMP:20261101T000000Z\r\n{va_props}{avail}END:VAVAILABILITY\r\nEND:VCALENDAR\r\n")).unwrap();
        let ok = validate_calendar(&cal, &[]).is_ok();
        assert_eq!(ok, validate_availability(cal.sub("VAVAILABILITY").next().unwrap(), Some(&Default::default())).is_ok());
        (ok, valid_availability_property(&cal))
    };
    let a = |p: &str| format!("BEGIN:AVAILABLE\r\nUID:a\r\nDTSTAMP:20261101T000000Z\r\n{p}END:AVAILABLE\r\n");
    let good = a("DTSTART:20261123T080000Z\r\nDTEND:20261123T160000Z\r\nRRULE:FREQ=WEEKLY\r\n");
    assert_eq!(check("PRIORITY:5\r\nBUSYTYPE:BUSY\r\nDTSTART:20261101T000000Z\r\nDURATION:P30D\r\n", &good), (true, true));
    for (va_props, avail) in [
        ("DTSTART;VALUE=DATE:20261101\r\n", good.clone()),
        ("DURATION:P1D\r\n", good.clone()),
        ("DTSTART:20261101T000000Z\r\nDTEND:20261001T000000Z\r\n", good.clone()),
        ("DTSTART:20261101T000000Z\r\nDTEND:20261201T000000Z\r\nDURATION:P1D\r\n", good.clone()),
        ("BUSYTYPE:FREE\r\n", good.clone()),
        ("PRIORITY:10\r\n", good.clone()),
        ("", a("DTEND:20261123T160000Z\r\n")),
        ("", a("DTSTART;VALUE=DATE:20261123\r\n")),
        ("", a("DTSTART:20261123T080000Z\r\nDTEND:20261123T160000Z\r\nDURATION:PT1H\r\n")),
        ("", a("DTSTART:20261123T080000Z\r\nRRULE:FREQ=SOMETIMES\r\n")),
        ("", a("DTSTART:20261123T080000Z\r\nRRULE:FREQ=DAILY\r\n") + &a("RECURRENCE-ID:20261124T090000Z\r\nDTSTART:20261124T100000Z\r\n")),
        ("", "BEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT1M\r\nEND:VALARM\r\n".to_string()),
        ("", (0..=MAX_AVAILABLE).map(|i| a("DTSTART:20261123T080000Z\r\n").replace("UID:a", &format!("UID:a{i}"))).collect()),
    ] {
        assert_eq!(check(va_props, &avail), (false, false), "{va_props} {avail}");
    }
    // A stored object's TZIDs need VTIMEZONEs; the property's are by reference.
    let zoned = a("DTSTART;TZID=Europe/Berlin:20261123T090000\r\nDTEND;TZID=Europe/Berlin:20261123T170000\r\n");
    let cal = parse(&format!("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//EN\r\nBEGIN:VAVAILABILITY\r\nUID:v\r\nDTSTAMP:20261101T000000Z\r\n{zoned}END:VAVAILABILITY\r\nEND:VCALENDAR\r\n")).unwrap();
    assert!(valid_availability_property(&cal) && validate_calendar(&cal, &[]).is_err());
    // The property: VAVAILABILITYs (each with a UID) and VTIMEZONEs only.
    let no_uid = parse(&format!("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//EN\r\nBEGIN:VAVAILABILITY\r\nDTSTAMP:20261101T000000Z\r\n{good}END:VAVAILABILITY\r\nEND:VCALENDAR\r\n")).unwrap();
    assert!(!valid_availability_property(&no_uid));
    let with_event = parse("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//EN\r\nBEGIN:VAVAILABILITY\r\nUID:v\r\nDTSTAMP:20261101T000000Z\r\nEND:VAVAILABILITY\r\nBEGIN:VEVENT\r\nUID:e\r\nDTSTART:20261123T080000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n").unwrap();
    assert!(!valid_availability_property(&with_event));
    let many: String = (0..=MAX_INBOX_AVAILABILITIES).map(|i| format!("BEGIN:VAVAILABILITY\r\nUID:v{i}\r\nDTSTAMP:20261101T000000Z\r\nEND:VAVAILABILITY\r\n")).collect();
    assert!(!valid_availability_property(&parse(&format!("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//EN\r\n{many}END:VCALENDAR\r\n")).unwrap()));
}

#[test]
fn availability_is_bounded() {
    // More components than are counted: the weakest are left out, so the
    // strong trip (written last) still counts.
    let mut text = String::from("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//EN\r\n");
    for i in 0..MAX_AVAILABILITIES + 10 {
        text.push_str(&format!("BEGIN:VAVAILABILITY\r\nUID:w{i}\r\nDTSTAMP:20261101T000000Z\r\nBEGIN:AVAILABLE\r\nUID:a{i}\r\nDTSTART:20261123T080000Z\r\nDTEND:20261123T160000Z\r\nRRULE:FREQ=DAILY\r\nEND:AVAILABLE\r\nEND:VAVAILABILITY\r\n"));
    }
    text.push_str("BEGIN:VAVAILABILITY\r\nUID:trip\r\nDTSTAMP:20261101T000000Z\r\nPRIORITY:1\r\nBUSYTYPE:BUSY\r\nDTSTART:20261124T000000Z\r\nDTEND:20261125T000000Z\r\nEND:VAVAILABILITY\r\nEND:VCALENDAR\r\n");
    let cal = parse(&text).unwrap();
    assert_eq!(avail_busy(&cal, "20261124T000000Z", "20261125T000000Z"), [period("20261124T000000Z", "20261125T000000Z", "BUSY")]);
    // Years of daily hours: expansion stops at its budget instead of running on.
    let t = std::time::Instant::now();
    let busy = avail_busy(&cal, "20261101T000000Z", "20361101T000000Z");
    assert!(!busy.is_empty() && t.elapsed() < std::time::Duration::from_secs(20));
}

#[test]
fn every_windows_display_name_resolves() {
    let mut seen = std::collections::HashMap::new();
    for (display, windows) in WINDOWS_DISPLAY_NAMES {
        let want = windows_zone(windows).unwrap_or_else(|| panic!("{display}: no Windows zone {windows}"));
        if let Some(prev) = seen.insert(display_key(display), *windows) {
            panic!("{display}: listed for {prev} and {windows}");
        }
        assert!(display.len() + 12 <= WINDOWS_DISPLAY_MAX_LEN, "{display}");
        assert_eq!(zone(display), Some(want), "{display}");
        assert_eq!(zone(&format!("(UTC+01:00) {display}")), Some(want), "{display} with offset");
    }
}

#[test]
fn windows_display_name_forms() {
    let cases = [
        ("(UTC-05:00) Eastern Time (US & Canada)", "America/New_York"),
        ("(GMT-05.00) Eastern Time (US & Canada)", "America/New_York"),
        ("(UTC+01:00) Amsterdam, Berlin, Bern, Rome, Stockholm, Vienna", "Europe/Berlin"),
        ("(UTC+10:00) Canberra, Melbourne, Sydney", "Australia/Sydney"),
        ("(UTC) Coordinated Universal Time", "UTC"),
        ("(UTC)", "UTC"),
        ("(UTC+00:00) Dublin, Edinburgh, Lisbon, London", "Europe/London"),
        ("(GMT) Greenwich Mean Time : Dublin, Edinburgh, Lisbon, London", "Europe/London"),
        ("(UTC+02:00) Helsinki, Kyiv, Riga, Sofia, Tallinn, Vilnius", "Europe/Kiev"),
        ("(UTC+12:00) Coordinated Universal Time+12", "Etc/GMT-12"),
        ("(UTC-11:00) Coordinated Universal Time-11", "Etc/GMT+11"),
        ("(UTC+13:00) Nuku'alofa", "Pacific/Tongatapu"),
        ("  (utc-08:00)   pacific time (us & canada) ", "America/Los_Angeles"),
        ("\"(UTC+09:00) Osaka, Sapporo, Tokyo\"", "Asia/Tokyo"),
    ];
    for (tzid, want) in cases {
        assert_eq!(zone(tzid).map(|z| z.name()), Some(want), "{tzid}");
    }
    for bad in ["(UTC+01:00)", "(UTC+01:00) Atlantis", "(GMT", "Eastern Time", &format!("(UTC) {}", "Sydney, ".repeat(30))] {
        assert_eq!(zone(bad), None, "{bad}");
    }
}

#[test]
fn outlook_display_name_event_recurs_in_its_zone() {
    // Outlook quotes the parameter: it holds a colon and commas.
    let text = OUTLOOK_EVENT
        .replace("TZID=AUS Eastern Standard Time:", "TZID=\"(UTC+10:00) Canberra, Melbourne, Sydney\":")
        .replace("TZID:AUS Eastern Standard Time", "TZID:(UTC+10:00) Canberra, Melbourne, Sydney");
    let cal = parse(&text).unwrap();
    let rs = parse_utc("20260301T000000Z").unwrap();
    let re = parse_utc("20260501T000000Z").unwrap();
    let got: Vec<String> = busy(&cal, rs, re).into_iter().map(|(a, _, _)| fmt_utc(a)).collect();
    assert_eq!(got, ["20260329T220000Z", "20260405T230000Z", "20260412T230000Z"]);
}

#[test]
fn translated_display_names_resolve_by_city() {
    let cases = [
        // German, Spanish, French and Dutch Outlook.
        ("(UTC+01:00) Amsterdam, Berlin, Bern, Rom, Stockholm, Wien", "Europe/Berlin"),
        ("(UTC-06:00) Guadalajara, Ciudad de México, Monterrey", "America/Monterrey"),
        ("(UTC+01:00) Bruxelles, Copenhague, Madrid, Paris", "Europe/Paris"),
        ("(UTC+10:00) Canberra, Melbourne, Sydney (aangepast)", "Australia/Sydney"),
        ("(UTC-05:00) Heure de l'Est, New York", "America/New_York"),
        ("(GMT+09.00) 東京, Tokyo", "Asia/Tokyo"),
    ];
    for (tzid, want) in cases {
        assert_eq!(zone(tzid).map(|z| z.name()), Some(want), "{tzid}");
    }
    // The prefix must agree with the city, and there must be one.
    for bad in ["(UTC+05:00) Berlin", "Amsterdam, Berlin, Bern, Rom, Stockholm, Wien", "(UTC+01:00) Nirgendwo", "(UTC+99:00) Berlin", "(UTCX) Berlin"] {
        assert_eq!(zone(bad), None, "{bad}");
    }
    assert_eq!(display_offset("(UTC-03:30) x"), Some(-12_600));
    assert_eq!(display_offset("(GMT+05.45) x"), Some(20_700));
    assert_eq!(display_offset("(UTC) x"), Some(0));
    assert_eq!(display_offset("UTC+01:00 x"), None);
}

fn events(body: &str) -> Comp {
    parse(&format!("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//EN\r\n{body}END:VCALENDAR\r\n")).unwrap()
}

fn between(name: &str, start: &str, end: &str) -> Element {
    filter(&format!(r#"<C:comp-filter name="{name}"><C:time-range start="{start}" end="{end}"/></C:comp-filter>"#))
}

fn alarm_between(name: &str, start: &str, end: &str) -> Element {
    filter(&format!(r#"<C:comp-filter name="{name}"><C:comp-filter name="VALARM"><C:time-range start="{start}" end="{end}"/></C:comp-filter></C:comp-filter>"#))
}

#[test]
fn all_day_events_are_days_of_the_calendar_zone() {
    // RFC 4791 7.3: 2 January in New York is 05:00 to 05:00 UTC.
    let mut cal = events("BEGIN:VEVENT\r\nUID:d\r\nDTSTART;VALUE=DATE:20270102\r\nEND:VEVENT\r\n");
    assert!(calendar_filter(&between("VEVENT", "20270102T000000Z", "20270102T050000Z"), &cal), "as UTC without a zone");
    apply_floating(&mut cal, "America/New_York");
    assert!(!calendar_filter(&between("VEVENT", "20270101T050000Z", "20270102T050000Z"), &cal));
    assert!(calendar_filter(&between("VEVENT", "20270103T040000Z", "20270104T000000Z"), &cal));
    assert!(!calendar_filter(&between("VEVENT", "20270103T050000Z", "20270104T000000Z"), &cal));
    let at = |s: &str| parse_utc(s).unwrap();
    let busy = |a: &str, b: &str| busy(&cal, at(a), at(b)).into_iter().map(|(a, b, t)| (fmt_utc(a), fmt_utc(b), t)).collect::<Vec<_>>();
    assert_eq!(busy("20270101T000000Z", "20270110T000000Z"), [period("20270102T050000Z", "20270103T050000Z", "BUSY")]);
    assert_eq!(busy("20270102T120000Z", "20270102T130000Z"), [period("20270102T120000Z", "20270102T130000Z", "BUSY")]);
    let on = |start: &str, end: &str| filter(&format!(r#"<C:comp-filter name="VEVENT"><C:prop-filter name="DTSTART"><C:time-range start="{start}" end="{end}"/></C:prop-filter></C:comp-filter>"#));
    assert!(calendar_filter(&on("20270102T050000Z", "20270102T050001Z"), &cal) && !calendar_filter(&on("20270102T000000Z", "20270102T010000Z"), &cal));
    // A range open at one end.
    let open = filter(r#"<C:comp-filter name="VEVENT"><C:time-range start="20270103T050000Z"/></C:comp-filter>"#);
    assert!(!calendar_filter(&open, &cal));
}

#[test]
fn all_day_series_expand_as_days() {
    let mut cal = events(
        "BEGIN:VEVENT\r\nUID:d\r\nDTSTART;VALUE=DATE:20271015\r\nDTEND;VALUE=DATE:20271016\r\nRRULE:FREQ=DAILY;COUNT=5\r\nEND:VEVENT\r\n\
         BEGIN:VEVENT\r\nUID:d\r\nRECURRENCE-ID;VALUE=DATE:20271017\r\nDTSTART;VALUE=DATE:20271017\r\nSUMMARY:Changed\r\nEND:VEVENT\r\n",
    );
    apply_floating(&mut cal, "America/Los_Angeles");
    let expanded = |start: &str, end: &str| {
        let e = crate::xml::parse(format!(r#"<C:calendar-data xmlns:C="{CALDAV}"><C:comp name="VCALENDAR"/><C:expand start="{start}" end="{end}"/></C:calendar-data>"#).as_bytes()).unwrap();
        serialize(&select(&e, &cal))
    };
    // 23:00 to 24:00 on the 16th in Los Angeles.
    let one = expanded("20271017T060000Z", "20271017T070000Z");
    assert!(one.contains("DTSTART;VALUE=DATE:20271016") && one.contains("DTEND;VALUE=DATE:20271017") && !one.contains("DTSTART;VALUE=DATE:20271017"), "{one}");
    assert!(!one.contains(DAY_ZONE), "{one}");
    // The changed day comes once.
    let all = expanded("20271001T000000Z", "20271101T000000Z");
    assert_eq!((all.matches("BEGIN:VEVENT").count(), all.matches("SUMMARY:Changed").count()), (5, 1), "{all}");
}

#[test]
fn alarms_match_time_ranges_by_when_they_go_off() {
    let alarm = |t: &str| format!("BEGIN:VALARM\r\nACTION:AUDIO\r\n{t}END:VALARM\r\n");
    let hit = |cal: &Comp, start: &str, end: &str| calendar_filter(&alarm_between("VEVENT", start, end), cal);
    let once = events(&format!("BEGIN:VEVENT\r\nUID:a\r\nDTSTART:20270101T230000Z\r\nDURATION:PT1H\r\n{}END:VEVENT\r\n", alarm("TRIGGER;RELATED=START:-PT1H\r\nREPEAT:5\r\nDURATION:PT10M\r\n")));
    assert!(hit(&once, "20270101T220000Z", "20270101T220001Z"));
    assert!(hit(&once, "20270101T224500Z", "20270101T225001Z"), "its fifth time");
    assert!(!hit(&once, "20270101T224500Z", "20270101T225000Z") && !hit(&once, "20270101T225001Z", "20270102T000000Z"));
    let end = events(&format!("BEGIN:VEVENT\r\nUID:a\r\nDTSTART:20270101T230000Z\r\nDURATION:PT1H\r\n{}END:VEVENT\r\n", alarm("TRIGGER;RELATED=END:PT5M\r\n")));
    assert!(hit(&end, "20270102T000500Z", "20270102T000501Z") && !hit(&end, "20270101T230000Z", "20270102T000500Z"));
    let fixed = events(&format!("BEGIN:VEVENT\r\nUID:a\r\nDTSTART:20270101T230000Z\r\n{}END:VEVENT\r\n", alarm("TRIGGER;VALUE=DATE-TIME:20261224T080000Z\r\n")));
    assert!(hit(&fixed, "20261224T080000Z", "20261224T090000Z") && !hit(&fixed, "20270101T000000Z", "20270102T000000Z"));

    // Of a series, only the instance changed on the 4th has one, or all but it.
    let series = |master: &str, changed: &str| {
        events(&format!(
            "BEGIN:VEVENT\r\nUID:a\r\nDTSTART:20270102T190000Z\r\nDURATION:PT1H\r\nRRULE:FREQ=DAILY;COUNT=5\r\n{master}END:VEVENT\r\n\
             BEGIN:VEVENT\r\nUID:a\r\nRECURRENCE-ID:20270104T190000Z\r\nDTSTART:20270104T210000Z\r\nDURATION:PT1H\r\n{changed}END:VEVENT\r\n"
        ))
    };
    let ten = alarm("TRIGGER:-PT10M\r\n");
    let only = series("", &ten);
    assert!(hit(&only, "20270104T000000Z", "20270105T000000Z") && !hit(&only, "20270103T000000Z", "20270104T000000Z"));
    let others = series(&ten, "");
    assert!(hit(&others, "20270103T000000Z", "20270104T000000Z") && !hit(&others, "20270104T000000Z", "20270105T000000Z"));

    // An all-day event's goes by midnight where the calendar is.
    let mut day = events(&format!("BEGIN:VEVENT\r\nUID:a\r\nDTSTART;VALUE=DATE:20270102\r\n{}END:VEVENT\r\n", alarm("TRIGGER:PT9H\r\n")));
    apply_floating(&mut day, "America/New_York");
    assert!(hit(&day, "20270102T140000Z", "20270102T140001Z") && !hit(&day, "20270102T090000Z", "20270102T100000Z"));

    // Ones that never go off, and more than are looked at.
    for t in ["", "TRIGGER:soon\r\n", "TRIGGER;VALUE=DATE:20270102\r\n"] {
        let cal = events(&format!("BEGIN:VEVENT\r\nUID:a\r\nDTSTART:20270102T000000Z\r\n{}END:VEVENT\r\n", alarm(t)));
        assert!(!hit(&cal, "20260101T000000Z", "20280101T000000Z"), "{t}");
    }
    let huge = alarm("TRIGGER:-P99999999D\r\nREPEAT:4294967295\r\nDURATION:P99999999D\r\n").repeat(MAX_ALARMS * 40);
    let many = events(&format!("BEGIN:VEVENT\r\nUID:a\r\nDTSTART:20270102T000000Z\r\nRRULE:FREQ=SECONDLY\r\n{huge}END:VEVENT\r\n"));
    let t = std::time::Instant::now();
    hit(&many, "20270101T000000Z", "20280101T000000Z");
    assert!(t.elapsed() < std::time::Duration::from_secs(10));
}

#[test]
fn time_ranges_follow_changed_instances_and_repeating_tasks() {
    // The first of a series, moved, isn't found where it was.
    let moved = events(
        "BEGIN:VEVENT\r\nUID:a\r\nDTSTART:20270102T100000Z\r\nDURATION:PT1H\r\nRRULE:FREQ=DAILY;COUNT=2\r\nEND:VEVENT\r\n\
         BEGIN:VEVENT\r\nUID:a\r\nRECURRENCE-ID:20270102T100000Z\r\nDTSTART:20270105T100000Z\r\nDURATION:PT1H\r\nEND:VEVENT\r\n",
    );
    assert!(!calendar_filter(&between("VEVENT", "20270102T000000Z", "20270103T000000Z"), &moved));
    assert!(calendar_filter(&between("VEVENT", "20270105T000000Z", "20270106T000000Z"), &moved));
    // A task with only a DUE repeats by it.
    let task = events("BEGIN:VTODO\r\nUID:t\r\nDUE:20270102T160000Z\r\nRRULE:FREQ=DAILY;COUNT=5\r\nEND:VTODO\r\n");
    assert!(calendar_filter(&between("VTODO", "20270105T000000Z", "20270106T000000Z"), &task));
    assert!(!calendar_filter(&between("VTODO", "20270107T000000Z", "20270108T000000Z"), &task));
}

#[test]
fn a_component_asked_for_by_name_alone_comes_whole() {
    let cal = events("BEGIN:VTIMEZONE\r\nTZID:X\r\nBEGIN:STANDARD\r\nDTSTART:19700101T000000\r\nTZOFFSETFROM:+0100\r\nTZOFFSETTO:+0100\r\nEND:STANDARD\r\nEND:VTIMEZONE\r\nBEGIN:VEVENT\r\nUID:a\r\nDTSTART;TZID=X:20270102T100000\r\nSUMMARY:Left out\r\nEND:VEVENT\r\n");
    let data = |inner: &str| crate::xml::parse(format!(r#"<C:calendar-data xmlns:C="{CALDAV}">{inner}</C:calendar-data>"#).as_bytes()).unwrap();
    // RFC 4791 7.8.1.
    let some = select(&data(r#"<C:comp name="VCALENDAR"><C:prop name="VERSION"/><C:comp name="VEVENT"><C:prop name="UID"/></C:comp><C:comp name="VTIMEZONE"/></C:comp>"#), &cal);
    assert_eq!(some.sub("VTIMEZONE").next(), cal.sub("VTIMEZONE").next());
    let ev = some.sub("VEVENT").next().unwrap();
    assert!(ev.prop("UID").is_some() && ev.prop("SUMMARY").is_none());
    assert_eq!(select(&data(r#"<C:comp name="VCALENDAR"/>"#), &cal), cal);
}
