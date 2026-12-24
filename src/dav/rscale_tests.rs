use super::*;
use crate::dav::ical::When;
use crate::dav::recurrence::occurrences;
use crate::time::{parse_ical, parse_ical_date, Utc};
use jiff::civil::Date as Day;

/// The first `n` days of a rule for an all-day event.
fn days_of(rule: &str, start: &str, n: usize) -> Vec<String> {
    let c = event(&format!("DTSTART;VALUE=DATE:{start}\r\nRRULE:{rule}\r\n"));
    let found = occurrences(&c, Utc::MIN, Utc::MAX, n).found;
    found.iter().map(|o| match o.start {
        When::Date(d) => d.strftime("%Y%m%d").to_string(),
        w => panic!("{w:?}"),
    }).collect()
}

fn event(lines: &str) -> crate::dav::ical::Comp {
    crate::dav::ical::parse(&format!("BEGIN:VEVENT\r\nUID:r\r\n{lines}END:VEVENT\r\n")).unwrap()
}

fn day(s: &str) -> i64 {
    Utc::from(parse_ical_date(s).unwrap()).timestamp() / 86_400
}

fn scale(name: &str) -> Scale {
    Scale::of(&format!("RSCALE={name};FREQ=DAILY")).unwrap().unwrap()
}

/// RFC 7529 4.3's examples.
#[test]
fn rfc_examples() {
    assert_eq!(days_of("RSCALE=CHINESE;FREQ=YEARLY", "20130210", 5), ["20130210", "20140131", "20150219", "20160208", "20170128"]);
    assert_eq!(days_of("RSCALE=ETHIOPIC;FREQ=MONTHLY;BYMONTH=13", "20130906", 5), ["20130906", "20140906", "20150906", "20160906", "20170906"]);
    assert_eq!(days_of("RSCALE=HEBREW;FREQ=YEARLY;BYMONTH=5L;BYMONTHDAY=8;SKIP=FORWARD", "20140208", 5), ["20140208", "20150227", "20160217", "20170306", "20180223"]);
    assert_eq!(days_of("RSCALE=GREGORIAN;FREQ=YEARLY;SKIP=FORWARD", "20120229", 6), ["20120229", "20130301", "20140301", "20150301", "20160229", "20170301"]);
    assert_eq!(days_of("RSCALE=GREGORIAN;FREQ=YEARLY", "20120229", 3), ["20120229", "20160229", "20200229"]);
}

#[test]
fn skipped_days_and_months() {
    assert_eq!(days_of("RSCALE=GREGORIAN;FREQ=MONTHLY;SKIP=BACKWARD;COUNT=4", "20260131", 9), ["20260131", "20260228", "20260331", "20260430"]);
    assert_eq!(days_of("RSCALE=GREGORIAN;FREQ=MONTHLY;SKIP=FORWARD;COUNT=4", "20260131", 9), ["20260131", "20260301", "20260331", "20260501"]);
    // The 1st that the month before was moved to is there once.
    assert_eq!(days_of("RSCALE=GREGORIAN;FREQ=MONTHLY;SKIP=FORWARD;BYMONTHDAY=1,31;COUNT=5", "20260401", 9), ["20260401", "20260501", "20260531", "20260601", "20260701"]);
    // From the end: February has no 30th day from its end.
    assert_eq!(days_of("RSCALE=GREGORIAN;FREQ=MONTHLY;SKIP=FORWARD;BYMONTHDAY=-30;COUNT=3", "20260102", 9), ["20260102", "20260201", "20260302"]);
    assert_eq!(days_of("RSCALE=GREGORIAN;FREQ=MONTHLY;SKIP=BACKWARD;BYMONTHDAY=-30;COUNT=3", "20260102", 9), ["20260102", "20260131", "20260302"]);
    // The weekday is looked at after the move.
    assert_eq!(days_of("RSCALE=GREGORIAN;FREQ=MONTHLY;SKIP=BACKWARD;BYMONTHDAY=31;BYDAY=SA;COUNT=2", "20260131", 9), ["20260131", "20260228"]);
    // Adar I is Shevat's end or Adar where a year hasn't got it.
    assert_eq!(days_of("RSCALE=HEBREW;FREQ=YEARLY;BYMONTH=5L;BYMONTHDAY=8;SKIP=BACKWARD;COUNT=2", "20140208", 9), ["20140208", "20150128"]);
    assert_eq!(days_of("RSCALE=HEBREW;FREQ=YEARLY;BYMONTH=5L;BYMONTHDAY=8;COUNT=2", "20140208", 9), ["20140208", "20160217"]);
    // Days of the year aren't moved (RFC 8984 4.3.3.1).
    assert_eq!(days_of("RSCALE=GREGORIAN;FREQ=YEARLY;BYYEARDAY=366;SKIP=FORWARD;COUNT=2", "20241231", 9), ["20241231", "20281231"]);
}

/// Every BYxxx part counts in a yearly and monthly rule, by the rule's
/// own calendar.
#[test]
fn parts_of_yearly_and_monthly_rules() {
    // The first Friday of each Islamic month.
    let got = days_of("RSCALE=ISLAMIC-CIVIL;FREQ=MONTHLY;BYDAY=1FR;COUNT=14", "20260102", 20);
    let cal = scale("ISLAMIC-CIVIL");
    assert_eq!(got.len(), 15, "the start, and what the rule gives");
    for d in &got[1..] {
        let at = cal.place(day(d)).unwrap();
        assert!(at.day <= 7, "{d} {at:?}");
        assert_eq!(parse_ical_date(d).unwrap().weekday(), jiff::civil::Weekday::Friday);
    }
    // Rosh Hashanah and Yom Kippur; the last day of the Hebrew year.
    assert_eq!(days_of("RSCALE=HEBREW;FREQ=YEARLY;BYYEARDAY=1,10;COUNT=4", "20250923", 9), ["20250923", "20251002", "20260912", "20260921"]);
    assert_eq!(days_of("RSCALE=HEBREW;FREQ=YEARLY;BYYEARDAY=-1;COUNT=2", "20250922", 9), ["20250922", "20260911"]);
    assert_eq!(days_of("RSCALE=HEBREW;FREQ=YEARLY;BYMONTH=1;BYMONTHDAY=1,10;BYSETPOS=-1;COUNT=2", "20251002", 9), ["20251002", "20260921"]);
    // Week 1 is the first with four days in the Persian year, so with its Thursday.
    let got = days_of("RSCALE=PERSIAN;FREQ=YEARLY;BYWEEKNO=1;BYDAY=TH", "20260326", 5);
    let cal = scale("PERSIAN");
    assert!(got.iter().all(|d| (1..=7).contains(&cal.place(day(d)).unwrap().year_day)), "{got:?}");
    // Times of the day.
    let c = event("DTSTART;TZID=Asia/Jerusalem:20250923T090000\r\nRRULE:RSCALE=HEBREW;FREQ=YEARLY;BYHOUR=9,18;COUNT=4\r\n");
    let got: Vec<String> = occurrences(&c, Utc::MIN, Utc::MAX, 9).found.iter().map(|o| o.start.utc().strftime("%Y%m%dT%H%M").to_string()).collect();
    assert_eq!(got, ["20250923T0600", "20250923T1500", "20260912T0600", "20260912T1500"]);
}

/// Weekly and faster rules leave out months and days of their own calendar.
#[test]
fn rules_by_the_week_day_and_hour() {
    // Every day of Ramadan 1447 (18 February to 19 March 2026).
    let got = days_of("RSCALE=ISLAMIC-UMALQURA;FREQ=DAILY;BYMONTH=9;UNTIL=20261231", "20260218", 99);
    let cal = scale("ISLAMIC-UMALQURA");
    assert!(matches!(got.len(), 29 | 30), "{got:?}");
    assert_eq!((got[0].as_str(), cal.place(day(&got[0])).unwrap().day), ("20260218", 1));
    // Fridays of it, and its last ten nights at 20:00.
    let fridays = days_of("RSCALE=ISLAMIC-UMALQURA;FREQ=WEEKLY;BYDAY=FR;BYMONTH=9;UNTIL=20261231", "20260220", 99);
    assert_eq!(fridays, ["20260220", "20260227", "20260306", "20260313"]);
    let c = event("DTSTART:20260310T200000Z\r\nRRULE:RSCALE=ISLAMIC-UMALQURA;FREQ=HOURLY;BYMONTH=9;BYMONTHDAY=-10,-9,-8,-7,-6,-5,-4,-3,-2,-1;BYHOUR=20;UNTIL=20261231T000000Z\r\n");
    let nights = occurrences(&c, Utc::MIN, Utc::MAX, 99).found;
    assert_eq!(nights.len(), 10, "{nights:?}");
    // The Chinese leap month of 2025, and no Gregorian year has one.
    let leap = days_of("RSCALE=CHINESE;FREQ=DAILY;BYMONTH=6L;UNTIL=20261231", "20250725", 99);
    assert_eq!((leap.len(), leap.last().map(String::as_str)), (29, Some("20250822")));
    // Every other week is the same in any calendar.
    assert_eq!(days_of("RSCALE=HEBREW;FREQ=WEEKLY;INTERVAL=2;COUNT=3", "20260105", 9), days_of("FREQ=WEEKLY;INTERVAL=2;COUNT=3", "20260105", 9));
}

/// By the Gregorian calendar as a scale, rules give what they do without.
#[test]
fn agrees_with_plain_rules() {
    let scaled = |r: &str, start: &str| {
        let start = parse_ical(start).unwrap();
        let by = Scale { calendar: AnyCalendar::new(AnyCalendarKind::Gregorian), skip: Skip::Omit, years: RefCell::default() };
        let times = |s| crate::dav::rrule::Rule::parse_in(r, s).unwrap().dates(start, None).unwrap().take(200).collect::<Vec<_>>();
        assert_eq!(times(Some(by)), times(None), "{r}");
    };
    for r in [
        "FREQ=YEARLY", "FREQ=YEARLY;INTERVAL=3;BYMONTH=2,11;BYMONTHDAY=-1,29", "FREQ=YEARLY;BYDAY=20MO,-1FR", "FREQ=YEARLY;BYWEEKNO=1,53,-1;BYDAY=MO,SU", "FREQ=YEARLY;BYYEARDAY=1,100,-1,366",
        "FREQ=YEARLY;BYMONTH=3;BYDAY=-1SU;BYHOUR=1,2", "FREQ=MONTHLY", "FREQ=MONTHLY;INTERVAL=7;BYMONTHDAY=31,-1", "FREQ=MONTHLY;BYDAY=MO,TU,WE,TH,FR;BYSETPOS=-2", "FREQ=MONTHLY;INTERVAL=25;BYMONTH=1,2,3",
        "FREQ=WEEKLY;INTERVAL=2;BYDAY=TU,SU;WKST=SU;BYMONTH=4", "FREQ=DAILY;BYMONTHDAY=13;BYDAY=FR", "FREQ=HOURLY;INTERVAL=5;BYMONTH=12;BYMONTHDAY=-1", "FREQ=MINUTELY;INTERVAL=700;BYMONTHDAY=2",
    ] {
        scaled(r, "20240131T093000");
        scaled(r, "19991231T000000");
    }
}

/// The years of every calendar follow each other, and hold each day once.
#[test]
fn years_are_whole() {
    for name in SUPPORTED.iter().filter(|n| **n != "GREGORIAN") {
        let cal = scale(name);
        let mut year = cal.year_of(day("19000101")).unwrap();
        for _ in 0..300 {
            let next = cal.year(year.number + 1).unwrap();
            assert_eq!(year.start + i64::from(year.len), next.start, "{name} {}", year.number);
            assert!(year.len <= MAX_YEAR_DAYS && year.months.len() <= MAX_MONTHS as usize && year.months.iter().all(|m| m.len <= 32), "{name} {year:?}");
            for d in [year.start, year.start + 40, next.start - 1] {
                let icu = Date::from_rata_die(RataDie::new(d + EPOCH), Ref(&cal.calendar));
                let at = cal.place(d).unwrap();
                assert_eq!((at.day as u8, at.year_day as u16, at.month.unsigned_abs(), at.month < 0), (icu.day_of_month().0, icu.day_of_year().0, icu.month().number(), icu.month().to_input().is_leap()), "{name}");
            }
            year = next;
        }
    }
}

#[test]
fn until_is_in_the_series_zone() {
    // 08:00 in Auckland on 1 Tishri 5787 is still the day before in UTC.
    for (until, n) in [("20260911T200000Z", 2), ("20260911T195959Z", 1), ("20260912", 2)] {
        let c = event(&format!("DTSTART;TZID=Pacific/Auckland:20250923T080000\r\nRRULE:RSCALE=HEBREW;FREQ=YEARLY;UNTIL={until}\r\n"));
        assert_eq!(occurrences(&c, Utc::MIN, Utc::MAX, 9).found.len(), n, "{until}");
    }
}

#[test]
fn names_and_limits() {
    assert!(supported("FREQ=DAILY") && supported("FREQ=DAILY;rscale=hebrew") && !supported("RSCALE=KLINGON;FREQ=DAILY"));
    assert!(Scale::of("RSCALE=KLINGON;FREQ=DAILY").is_err());
    assert!(Scale::of("RSCALE=GREGORIAN;FREQ=DAILY").unwrap().is_none() && Scale::of("FREQ=DAILY;SKIP=FORWARD").unwrap().is_none());
    assert_eq!(strip("RSCALE=GREGORIAN;FREQ=YEARLY;SKIP=BACKWARD"), "FREQ=YEARLY");
    let start = When::Date(Day::constant(2026, 1, 1));
    for (rule, ok) in [
        ("FREQ=YEARLY;RSCALE=ETHIOPIC;BYMONTH=13", true), ("RSCALE=HEBREW;FREQ=DAILY;BYMONTH=5L", true), ("RSCALE=HEBREW;FREQ=YEARLY;BYYEARDAY=385", true), ("RSCALE=HEBREW;FREQ=YEARLY;BYMONTH=14", false),
        ("RSCALE=HEBREW;FREQ=YEARLY;BYMONTH=L", false), ("RSCALE=HEBREW;FREQ=YEARLY;BYYEARDAY=386", false), ("FREQ=YEARLY;BYMONTH=5L", false), ("RSCALE=HEBREW;FREQ=YEARLY;BYEASTER=1", false),
    ] {
        assert_eq!(crate::dav::recurrence::usable(rule, start), ok, "{rule}");
    }
}

/// Rules that never give anything, to the last year there is.
#[test]
fn rules_without_end_are_bounded() {
    let at = std::time::Instant::now();
    for name in SUPPORTED {
        for rule in ["YEARLY;BYMONTH=1;BYMONTHDAY=31;BYYEARDAY=300", "MONTHLY;BYMONTH=12L", "DAILY;BYMONTH=12L", "SECONDLY;BYMONTH=12L", "YEARLY;INTERVAL=65535", "MONTHLY;INTERVAL=65535"] {
            days_of(&format!("RSCALE={name};SKIP=FORWARD;FREQ={rule}"), "20260101", 50);
        }
    }
    assert!(at.elapsed() < std::time::Duration::from_secs(60), "{:?}", at.elapsed());
}
