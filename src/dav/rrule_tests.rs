use super::*;
use crate::time::{days, utc_date};
use jiff::civil::date;

/// The first `n` times of a rule, as UTC.
fn first(rule: &str, start: &str, zone: Option<&str>, n: usize) -> Vec<String> {
    let dates = Rule::parse(rule).and_then(|r| r.dates(parse_ical(start).unwrap(), zone.map(|z| Tz::named(z).unwrap())));
    dates.unwrap_or_else(|| panic!("{rule}")).take(n).map(|t| utc_date(t.timestamp())).collect()
}

fn days_of(rule: &str, start: &str, n: usize) -> Vec<String> {
    first(rule, start, None, n).iter().map(|t| t[..10].to_string()).collect()
}

/// RFC 5545 3.8.5.3's examples, which start at 09:00 on 1997-09-02.
#[test]
fn rfc_examples() {
    let cases: &[(&str, &[&str])] = &[
        ("FREQ=DAILY;INTERVAL=10;COUNT=5", &["1997-09-02", "1997-09-12", "1997-09-22", "1997-10-02", "1997-10-12"]),
        ("FREQ=WEEKLY;INTERVAL=2;WKST=SU;BYDAY=TU,TH;COUNT=4", &["1997-09-02", "1997-09-04", "1997-09-16", "1997-09-18"]),
        ("FREQ=MONTHLY;INTERVAL=2;COUNT=4;BYDAY=1SU,-1SU", &["1997-09-07", "1997-09-28", "1997-11-02", "1997-11-30"]),
        ("FREQ=MONTHLY;BYMONTHDAY=-3;COUNT=3", &["1997-09-28", "1997-10-29", "1997-11-28"]),
        ("FREQ=MONTHLY;BYDAY=TU,WE,TH;BYSETPOS=3;COUNT=3", &["1997-09-04", "1997-10-07", "1997-11-06"]),
        ("FREQ=MONTHLY;BYDAY=MO,TU,WE,TH,FR;BYSETPOS=-2;COUNT=3", &["1997-09-29", "1997-10-30", "1997-11-27"]),
        ("FREQ=MONTHLY;BYDAY=FR;BYMONTHDAY=13;COUNT=3", &["1998-02-13", "1998-03-13", "1998-11-13"]),
        ("FREQ=YEARLY;INTERVAL=4;BYMONTH=11;BYDAY=TU;BYMONTHDAY=2,3,4,5,6,7,8;COUNT=2", &["1997-11-04", "2001-11-06"]),
        ("FREQ=YEARLY;BYYEARDAY=1,100,200;COUNT=4", &["1998-01-01", "1998-04-10", "1998-07-19", "1999-01-01"]),
        ("FREQ=YEARLY;BYDAY=20MO;COUNT=3", &["1998-05-18", "1999-05-17", "2000-05-15"]),
        ("FREQ=YEARLY;BYWEEKNO=20;BYDAY=MO;COUNT=3", &["1998-05-11", "1999-05-17", "2000-05-15"]),
        ("FREQ=YEARLY;BYMONTH=6,7;COUNT=2", &["1998-06-02", "1998-07-02"]),
    ];
    for (rule, want) in cases {
        assert_eq!(days_of(rule, "19970902T090000", 50), *want, "{rule}");
    }
    // WKST decides which weeks are left out.
    assert_eq!(days_of("FREQ=WEEKLY;INTERVAL=2;COUNT=4;BYDAY=TU,SU;WKST=MO", "19970805T090000", 9), ["1997-08-05", "1997-08-10", "1997-08-19", "1997-08-24"]);
    assert_eq!(days_of("FREQ=WEEKLY;INTERVAL=2;COUNT=4;BYDAY=TU,SU;WKST=SU", "19970805T090000", 9), ["1997-08-05", "1997-08-17", "1997-08-19", "1997-08-31"]);
}

#[test]
fn within_a_day() {
    let times = |rule: &str, n| first(rule, "19970902T090000", None, n).iter().map(|t| t[8..16].to_string()).collect::<Vec<_>>();
    assert_eq!(times("FREQ=MINUTELY;INTERVAL=90;COUNT=4", 9), ["02T09:00", "02T10:30", "02T12:00", "02T13:30"]);
    assert_eq!(times("FREQ=HOURLY;INTERVAL=3;UNTIL=19970902T170000Z", 9), ["02T09:00", "02T12:00", "02T15:00"]);
    // Every 25 minutes from 09:00, whatever hours are left out.
    assert_eq!(times("FREQ=MINUTELY;INTERVAL=25;BYHOUR=15", 4), ["02T15:15", "02T15:40", "03T15:00", "03T15:25"]);
    assert_eq!(times("FREQ=SECONDLY;BYDAY=TH;BYHOUR=8;BYMINUTE=5;BYSECOND=0", 2), ["04T08:05", "11T08:05"]);
}

/// ISO 8601 weeks: 2021-01-01 is in week 53 of 2020, 2022-01-01 in week 52
/// of 2021.
#[test]
fn weeks_across_years() {
    assert_eq!(days_of("FREQ=YEARLY;BYWEEKNO=53", "20201228T000000", 8), ["2020-12-28", "2020-12-29", "2020-12-30", "2020-12-31", "2021-01-01", "2021-01-02", "2021-01-03", "2026-12-28"]);
    assert_eq!(days_of("FREQ=YEARLY;BYWEEKNO=-1;BYDAY=SA", "20210601T000000", 2), ["2022-01-01", "2022-12-31"]);
}

/// Against jiff's own ISO weeks, every day of 60 years.
#[test]
fn week_numbers_agree_with_jiff() {
    let mut d = date(1990, 1, 1);
    while d.year() < 2050 {
        let iso = d.iso_week_date();
        for (n, want) in [(iso.week(), true), (iso.week() - iso.weeks_in_year() - 1, true), (iso.week() % 53 + 1, false)] {
            assert_eq!(Rule::parse(&format!("FREQ=YEARLY;BYWEEKNO={n}")).unwrap().takes_week(d), want, "{d} {n}");
        }
        d = d.tomorrow().unwrap();
    }
}

#[test]
fn clock_changes() {
    // 02:30 on the day clocks go forward moves on; the clock time comes back.
    assert_eq!(
        first("FREQ=DAILY;COUNT=3", "20260307T023000", Some("America/New_York"), 9),
        ["2026-03-07T07:30:00Z", "2026-03-08T07:30:00Z", "2026-03-09T06:30:00Z"]
    );
    // Midnight that doesn't exist is still a day.
    assert_eq!(
        first("FREQ=DAILY;COUNT=3", "20051015T000000", Some("America/Sao_Paulo"), 9),
        ["2005-10-15T03:00:00Z", "2005-10-16T03:00:00Z", "2005-10-17T02:00:00Z"]
    );
    // A start that happens twice is the first of them.
    assert_eq!(first("FREQ=DAILY;COUNT=2", "20261101T013000", Some("America/New_York"), 9), ["2026-11-01T05:30:00Z", "2026-11-02T06:30:00Z"]);
}

#[test]
fn unusable() {
    let bad = [
        "", "COUNT=1", "FREQ=OFTEN", "FREQ=DAILY;FREQ=DAILY", "FREQ=DAILY;BYDAY=MO;BYWEEKDAY=TU", "FREQ=DAILY;X-A=1", "FREQ=DAILY;COUNT", "FREQ=DAILY;COUNT=-1", "FREQ=DAILY;INTERVAL=70000",
        "FREQ=DAILY;UNTIL=20260101T000000", "FREQ=DAILY;UNTIL=x", "FREQ=DAILY;BYHOUR=24", "FREQ=YEARLY;BYMONTH=13", "FREQ=YEARLY;BYWEEKNO=0", "FREQ=MONTHLY;BYWEEKNO=1", "FREQ=WEEKLY;BYMONTHDAY=1",
        "FREQ=MONTHLY;BYYEARDAY=1", "FREQ=MONTHLY;BYDAY=6MO", "FREQ=DAILY;BYDAY=X", "FREQ=DAILY;BYDAY=é", "FREQ=SECONDLY;BYSETPOS=1", "FREQ=MONTHLY;BYDAY=MO;BYSETPOS=0",
    ];
    for r in bad {
        assert!(Rule::parse(r).is_none(), "{r}");
    }
    assert!(Rule::parse("FREQ=DAILY;UNTIL=20200101T000000Z").unwrap().dates(parse_ical("20260101T000000").unwrap(), None).is_none(), "over before it starts");
}

#[test]
fn rules_end() {
    assert!(first("FREQ=DAILY;COUNT=0", "20260101T000000", None, 9).is_empty());
    assert!(first("FREQ=DAILY;INTERVAL=0", "20260101T000000", None, 9).is_empty());
    let started = std::time::Instant::now();
    for never in ["FREQ=YEARLY;BYMONTH=2;BYMONTHDAY=30", "FREQ=DAILY;BYMONTH=2;BYMONTHDAY=30", "FREQ=SECONDLY;BYMONTH=2;BYMONTHDAY=30", "FREQ=HOURLY;INTERVAL=24;BYHOUR=5", "FREQ=SECONDLY;INTERVAL=60;BYSECOND=5"] {
        assert!(first(never, "20260101T000000", None, 9).is_empty(), "{never}");
    }
    assert!(started.elapsed() < std::time::Duration::from_secs(20), "{:?}", started.elapsed());
}

/// Nothing goes past the last date there is.
#[test]
fn the_last_year() {
    for freq in ["YEARLY", "MONTHLY", "WEEKLY", "DAILY", "HOURLY", "MINUTELY", "SECONDLY"] {
        for interval in [1, 7, u16::MAX] {
            for zone in [None, Some("Pacific/Kiritimati"), Some("Etc/GMT+12")] {
                let got = first(&format!("FREQ={freq};INTERVAL={interval}"), "99991231T235000", zone, 1000);
                assert!(!got.is_empty(), "{freq} {interval}");
            }
        }
    }
    for start in ["99991225T000000", "00000101T000000"] {
        for rule in ["FREQ=YEARLY;BYWEEKNO=1,-1,53", "FREQ=WEEKLY;BYDAY=MO,SU;WKST=TH", "FREQ=MONTHLY;BYDAY=-1FR;BYSETPOS=-1", "FREQ=YEARLY;BYYEARDAY=-1,366"] {
            first(rule, start, None, 100);
        }
    }
    assert!(day_at(i64::MAX).is_none() && days(i64::MAX).as_secs() == i64::MAX);
}
