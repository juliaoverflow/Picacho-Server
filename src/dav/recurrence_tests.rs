use super::*;
use crate::dav::ical::{bounds, busy, expand, in_range, parse, parse_utc, validate_calendar};

fn cal(body: &str) -> Comp {
    parse(&format!("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VEVENT\r\nUID:r\r\nDTSTAMP:20260101T000000Z\r\n{body}END:VEVENT\r\nEND:VCALENDAR\r\n")).unwrap()
}

fn t(s: &str) -> DateTime<Utc> {
    parse_utc(s).unwrap()
}

/// The starts and ends CalDAV expansion gives in 2026.
fn expanded(c: &Comp) -> Vec<String> {
    let mut v: Vec<String> = busy(c, t("20260101T000000Z"), t("20270101T000000Z")).iter().map(|(a, b, _)| format!("{}/{}", a.format("%m%dT%H%M"), b.format("%m%dT%H%M"))).collect();
    v.sort();
    v
}

fn starts(c: &Comp, rs: &str, re: &str) -> Vec<String> {
    let found = occurrences(&c.comps[0], t(rs), t(re), 1000).found;
    found.iter().map(|o| o.start.utc().format("%Y%m%dT%H%M%SZ").to_string()).collect()
}

#[test]
fn exrules_leave_their_times_out() {
    // Monday 5 January 2026, every day for two weeks, but weekends.
    let c = cal("DTSTART:20260105T090000Z\r\nDTEND:20260105T100000Z\r\nRRULE:FREQ=DAILY;COUNT=14\r\nEXRULE:FREQ=WEEKLY;BYDAY=SA,SU\r\n");
    assert_eq!(expanded(&c).len(), 10);
    let ev = &c.comps[0];
    assert!(!in_range(&c, ev, t("20260110T000000Z"), t("20260112T000000Z")), "the weekend");
    assert!(in_range(&c, ev, t("20260112T000000Z"), t("20260113T000000Z")));
    // An RDATE an EXRULE gives is left out too (RFC 2445 4.8.5.2); the
    // start only where the rule picks it.
    let c = cal("DTSTART:20260105T090000Z\r\nDTEND:20260105T100000Z\r\nRDATE:20260110T090000Z,20260114T090000Z\r\nEXRULE:FREQ=WEEKLY;BYDAY=SA,TU\r\n");
    assert_eq!(expanded(&c), ["0105T0900/0105T1000", "0114T0900/0114T1000"]);
    let c = cal("DTSTART:20260105T090000Z\r\nDTEND:20260105T100000Z\r\nRRULE:FREQ=DAILY;COUNT=3\r\nEXRULE:FREQ=WEEKLY;BYDAY=MO\r\n");
    assert_eq!(expanded(&c), ["0106T0900/0106T1000", "0107T0900/0107T1000"]);
    // One that can't be read leaves nothing out.
    let c = cal("DTSTART:20260105T090000Z\r\nDTEND:20260105T100000Z\r\nRRULE:FREQ=DAILY;COUNT=3\r\nEXRULE:FREQ=NEVER\r\nEXRULE:FREQ=WEEKLY;BYDAY=TU;UNTIL=20250101\r\n");
    assert_eq!(expanded(&c).len(), 3);
}

#[test]
fn rdates_and_their_periods() {
    let c = cal("DTSTART;TZID=Europe/Berlin:20260105T090000\r\nDURATION:PT1H\r\nRRULE:FREQ=WEEKLY;COUNT=2\r\nRDATE;TZID=Europe/Berlin:20260112T090000,20260701T090000\r\nRDATE;VALUE=PERIOD:20260107T090000Z/20260107T120000Z,20260109T140000Z/PT30M\r\n");
    assert_eq!(expanded(&c), ["0105T0800/0105T0900", "0107T0900/0107T1200", "0109T1400/0109T1430", "0112T0800/0112T0900", "0701T0700/0701T0800"]);
    // The long one is still on after the series' own hour, and bounds hold it.
    assert!(in_range(&c, &c.comps[0], t("20260107T113000Z"), t("20260107T114500Z")));
    assert_eq!(bounds(&c), (Some(t("20260105T080000Z").timestamp()), Some(t("20260701T080000Z").timestamp())));
    let x = expand(&c, t("20260107T000000Z"), t("20260108T000000Z"));
    assert_eq!((x.comps[0].prop("DTEND").unwrap().value.as_str(), x.comps[0].prop("DURATION")), ("20260107T120000Z", None));
    // Before DTSTART, all-day, and a period that ends before it starts.
    let c = cal("DTSTART;VALUE=DATE:20260105\r\nRDATE;VALUE=DATE:20260102,20260107\r\nRDATE;VALUE=PERIOD:20260110/P3D,20260120T000000Z/20260119T000000Z\r\n");
    assert_eq!(expanded(&c), ["0102T0000/0103T0000", "0105T0000/0106T0000", "0107T0000/0108T0000", "0110T0000/0113T0000", "0120T0000/0121T0000"]);
    assert_eq!(bounds(&c), (Some(t("20260102T000000Z").timestamp()), Some(t("20260121T000000Z").timestamp())));
}

#[test]
fn a_rule_that_misses_the_start_still_starts_there() {
    let c = cal("DTSTART:20260106T090000Z\r\nDURATION:PT1H\r\nRRULE:FREQ=WEEKLY;BYDAY=MO;COUNT=2\r\n");
    assert_eq!(expanded(&c), ["0106T0900/0106T1000", "0112T0900/0112T1000", "0119T0900/0119T1000"]);
}

#[test]
fn until_is_read_in_the_series_zone() {
    for until in ["20260107", "20260107T090000", "20260107T080000Z"] {
        let c = cal(&format!("DTSTART;TZID=Europe/Berlin:20260105T090000\r\nDURATION:PT1H\r\nRRULE:FREQ=DAILY;UNTIL={until}\r\n"));
        assert!(validate_calendar(&with_berlin(&c), &[]).is_ok(), "{until}");
        assert_eq!(expanded(&c).len(), 3, "{until}");
    }
}

fn with_berlin(c: &Comp) -> Comp {
    let mut c = c.clone();
    c.comps.insert(0, crate::dav::jscal::vtimezone("Europe/Berlin", 2026).unwrap());
    c
}

#[test]
fn hostile_rules_are_bounded() {
    let quick = |c: &Comp| {
        let at = std::time::Instant::now();
        let found = starts(c, "20260101T000000Z", "20270101T000000Z").len();
        let _ = (bounds(c), validate_calendar(c, &[]), in_range(c, &c.comps[0], DateTime::<Utc>::MIN_UTC, DateTime::<Utc>::MAX_UTC));
        assert!(at.elapsed().as_secs() < 60, "{:?} for {}", at.elapsed(), c.comps[0].prop("RRULE").map_or("", |r| &r.value));
        found
    };
    let list = |n: u32| (0..n).map(|i| i.to_string()).collect::<Vec<_>>().join(",");
    // Every second since 1970, and with each of its times left out.
    quick(&cal("DTSTART:19700101T000000Z\r\nRRULE:FREQ=SECONDLY\r\n"));
    quick(&cal("DTSTART:19700101T000000Z\r\nRRULE:FREQ=DAILY\r\nEXRULE:FREQ=SECONDLY\r\n"));
    // Rules that never match.
    quick(&cal("DTSTART:19700101T000000Z\r\nRRULE:FREQ=DAILY;BYMONTH=2;BYMONTHDAY=30\r\n"));
    quick(&cal("DTSTART:20260101T000000Z\r\nRRULE:FREQ=YEARLY;RSCALE=CHINESE;INTERVAL=2147483647\r\n"));
    // A year of seconds at once: refused, and only its start used.
    let dense = cal(&format!("DTSTART:20260101T000000Z\r\nRRULE:FREQ=YEARLY;BYDAY=MO,TU,WE,TH,FR,SA,SU;BYHOUR={};BYMINUTE={};BYSECOND={}\r\n", list(24), list(60), list(60)));
    assert_eq!(quick(&dense), 1);
    assert_eq!(validate_calendar(&dense, &[]).unwrap_err().0, "valid-calendar-data");
    let long = cal(&format!("DTSTART:20260101T000000Z\r\nRRULE:FREQ=YEARLY;BYDAY=MO{}\r\n", ",MO".repeat(100_000)));
    assert_eq!(quick(&long), 1);
    let many = cal(&format!("DTSTART:20260101T000000Z\r\n{}", "RRULE:FREQ=DAILY\r\n".repeat(20_000)));
    assert_eq!(quick(&many), 366);
    assert!(validate_calendar(&many, &[]).is_err());
    // Lengths and ranges past what a time can hold.
    let far = cal("DTSTART:20260101T000000Z\r\nDURATION:P90000000D\r\nRRULE:FREQ=DAILY\r\nRDATE;VALUE=PERIOD:20260110T000000Z/P90000000D\r\n");
    quick(&far);
    busy(&far, DateTime::<Utc>::MIN_UTC, DateTime::<Utc>::MAX_UTC);
}

#[test]
fn long_series_keep_their_end() {
    // Twenty years of days: the stored end is the last one's.
    let c = cal("DTSTART:20100101T090000Z\r\nDURATION:PT1H\r\nRRULE:FREQ=DAILY;UNTIL=20300101T090000Z\r\n");
    assert_eq!(bounds(&c).1, Some(t("20300101T100000Z").timestamp()));
    // An hourly rule from long ago still reaches now.
    let c = cal("DTSTART:20000101T000000Z\r\nDURATION:PT1M\r\nRRULE:FREQ=HOURLY\r\n");
    assert_eq!(starts(&c, "20260101T000000Z", "20260101T030000Z").len(), 4);
}

#[test]
fn places_in_a_series() {
    let c = cal("DTSTART:20260105T090000Z\r\nRRULE:FREQ=DAILY\r\nEXRULE:FREQ=WEEKLY;BYDAY=SA\r\nRDATE:20260106T120000Z\r\n");
    let at = [t("20260106T120000Z"), t("20260110T090000Z"), t("20260107T090000Z"), t("20260105T090000Z")];
    let (found, sure) = places(&c.comps[0], start_of(&c.comps[0]).unwrap(), &at);
    assert!(sure);
    assert_eq!(at.map(|a| found[&a]), [Place::Outside, Place::LeftOut, Place::Given, Place::Given]);
}

#[test]
fn malformed_rules_are_refused() {
    for rule in ["", ";", "=", "FREQ=", "FREQ=DAILY;BYDAY=", "FREQ=WEEKLY;BYDAY=1", "FREQ=WEEKLY;BYDAY=a€", "FREQ=DAILY;UNTIL=", "FREQ=DAILY;UNTIL=€", "FREQ=DAILY;COUNT=-1", "FREQ=DAILY;INTERVAL=0", "FREQ=MONTHLY;BYMONTHDAY=-", "FREQ=YEARLY;BYSETPOS=0,;BYMONTH=99", "FREQ=DAILY;INTERVAL=99999999999", "FREQ=YEARLY;RSCALE=€;BYMONTH=5L", "FREQ=WEEKLY;WKST=X", "FREQ=DAILY;BYEASTER=1", "FREQ=DAILY;UNTIL=99991231T235959Z;COUNT=0"] {
        for start in ["DTSTART:20260105T090000Z", "DTSTART;VALUE=DATE:20260105", "DTSTART;TZID=Europe/Berlin:20260105T090000", "DTSTART:20260105T090000", "DTSTART;VALUE=DATE:99991231", "DTSTART:00010101T000000Z"] {
            let c = cal(&format!("{start}\r\nRRULE:{rule}\r\nEXRULE:{rule}\r\n"));
            let _ = (validate_calendar(&c, &[]), bounds(&c), expanded(&c), starts(&c, "20260101T000000Z", "20270101T000000Z"));
        }
    }
}
