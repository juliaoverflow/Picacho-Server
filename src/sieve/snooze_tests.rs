use super::super::parse::parse;
use super::*;

fn at(now: &str, tz: &str, days: Option<&[&str]>, times: &[&str]) -> String {
    let list = |l: &[&str]| l.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let now = crate::time::parse_rfc3339(now).unwrap().timestamp();
    crate::time::utc_date(next(now, Some(tz), days.map(list).as_deref(), &list(times)).unwrap())
}

/// Tables 1 to 3 of §5.1.2.1, in UTC.
#[test]
fn the_drafts_examples() {
    for (now, want) in [
        ("2020-07-30T00:00:00Z", "2020-07-30T02:00:00Z"),
        ("2020-07-30T04:00:00Z", "2020-07-30T06:00:00Z"),
        ("2020-07-30T08:00:00Z", "2020-07-30T22:00:00Z"),
        ("2020-07-31T12:00:00Z", "2020-08-02T22:00:00Z"),
        ("2020-08-01T16:00:00Z", "2020-08-02T22:00:00Z"),
    ] {
        assert_eq!(at(now, "Australia/Melbourne", Some(&["1", "3", "5", "2", "4"]), &["12:00:00", "08:00:00", "16:00:00"]), want, "{now}");
    }
    for (now, time, want) in [
        ("2020-11-01T05:00:00Z", "01:30:00", "2020-11-01T05:30:00Z"),
        ("2020-11-01T06:00:00Z", "01:30:00", "2020-11-02T06:30:00Z"),
        ("2020-11-01T07:00:00Z", "01:30:00", "2020-11-02T06:30:00Z"),
        ("2021-03-13T06:30:00Z", "02:30:00", "2021-03-13T07:30:00Z"),
        ("2021-03-14T06:30:00Z", "02:30:00", "2021-03-14T07:30:00Z"),
        ("2021-03-14T07:30:00Z", "02:30:00", "2021-03-15T06:30:00Z"),
    ] {
        assert_eq!(at(now, "America/New_York", None, &[time]), want, "{now}");
    }
}

#[test]
fn a_time_just_reached_waits_a_week() {
    assert_eq!(at("2026-12-23T08:00:00Z", "UTC", Some(&["3"]), &["08:00"]), "2026-12-30T08:00:00Z");
    // Samoa had no 30 December 2011: its times fall on the 31st.
    assert_eq!(at("2011-12-30T10:30:00Z", "Pacific/Apia", Some(&["5"]), &["08:00"]), "2011-12-30T18:00:00Z");
}

#[test]
fn scripts_are_checked() {
    let all = "require [\"snooze\", \"imap4flags\", \"mailbox\", \"special-use\", \"mailboxid\", \"variables\", \"copy\"];\r\n";
    for good in [
        "snooze \"08:00:00\";",
        "snooze :removeflags \"\\\\Seen\" :weekdays [\"1\", \"2\"] :tzid \"America/New_York\" [\"09:00\", \"17:00:00\"];",
        "snooze :mailbox \"Work\" :create :specialuse \"\\\\Archive\" \"08:00\";",
        "set \"t\" \"08:00\"; snooze :tzid \"${z}\" \"${t}\";",
    ] {
        parse(&format!("{all}{good}")).unwrap_or_else(|e| panic!("{good}: {e}"));
    }
    for bad in [
        "snooze;",
        "snooze [];",
        "snooze \"8:00\";",
        "snooze \"24:00:00\";",
        "snooze \"08:00:00:00\";",
        "snooze \"08:00\" \"09:00\";",
        "snooze :weekdays \"7\" \"08:00\";",
        "snooze :weekdays [] \"08:00\";",
        "snooze :tzid \"Mars/Olympus\" \"08:00\";",
        "snooze :tzid \"UTC\" :tzid \"UTC\" \"08:00\";",
        "snooze :create \"08:00\";",
        "snooze :copy \"08:00\";",
        "snooze :mailboxid \"m1\" :specialuse \"\\\\Junk\" \"08:00\";",
    ] {
        assert!(parse(&format!("{all}{bad}")).is_err(), "{bad}");
    }
    assert!(parse("snooze \"08:00\";").is_err());
    assert!(parse("require \"snooze\"; snooze :addflags \"\\\\Seen\" \"08:00\";").is_err());
}
