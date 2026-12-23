use super::*;

#[test]
fn the_database_is_the_one_named() {
    // After `cargo update`: TZDB is the sync token and date of /tzdist.
    assert_eq!(jiff_tzdb::VERSION, TZDB.0);
    assert!(Date::strptime("%Y-%m-%d", TZDB.1).is_ok());
}

#[test]
fn zones() {
    assert!(Tz::all().count() > 590);
    for z in Tz::all() {
        assert_eq!(Tz::named(z.name()), Some(z));
        assert!(ZONES.db.get(z.name()).is_ok(), "{z:?}");
    }
    assert!(Tz::named("america/new_york").is_none() && Tz::named("Factory").is_none() && Tz::named("").is_none());
    // 2026b: British Columbia stays on -07.
    let vancouver = Tz::named("America/Vancouver").unwrap();
    assert_eq!(vancouver.offset_at(parse_rfc3339("2027-01-15T12:00:00Z").unwrap()), -7 * 3600);
}

#[test]
fn clock_changes() {
    let ny = Tz::named("America/New_York").unwrap();
    let utc = |s: &str| utc_date(ny.utc(parse_ical(s).unwrap()).timestamp());
    // 02:30 doesn't happen: read in the offset before (RFC 5545 3.3.5).
    assert_eq!(utc("20260308T023000"), "2026-03-08T07:30:00Z");
    // 01:30 happens twice: the first.
    assert_eq!(utc("20261101T013000"), "2026-11-01T05:30:00Z");
    assert_eq!(ny.local(parse_rfc3339("2026-11-01T06:30:00Z").unwrap()), parse_ical("20261101T013000").unwrap());
    // Rules go on after the years a zone lists.
    assert_eq!(utc("21500715T120000"), "2150-07-15T16:00:00Z");
}

#[test]
fn the_ends_of_time() {
    let last = Utc::from(parse_ical("99991231T235959").unwrap());
    assert_eq!(utc_date(last.timestamp()), "9999-12-31T23:59:59Z");
    assert!(last < Utc::MAX && Utc::MIN < Utc::from(DateTime::MIN));
    assert_eq!((Utc::MAX + SignedDuration::MAX, Utc::MIN - SignedDuration::MAX), (Utc::MAX, Utc::MIN));
    assert_eq!((Utc::MAX + SignedDuration::MIN, Utc::MIN - SignedDuration::MIN), (Utc::MIN, Utc::MAX));
    assert_eq!((Utc::MAX.year(), Utc::MIN.year()), (9999, -9999));
    for z in ["Pacific/Kiritimati", "Etc/GMT+12", "America/New_York"].map(|z| Tz::named(z).unwrap()) {
        for t in [Utc::MIN, last, Utc::MAX] {
            z.utc(z.local(t));
        }
        z.utc(DateTime::MIN);
        assert!(z.utc(DateTime::MAX) > parse_rfc3339("9999-12-31T00:00:00Z").unwrap());
    }
    for t in [i64::MIN, i64::MAX] {
        assert!(!rfc2822(t).is_empty() && !http_date(t).is_empty() && !utc_date(t).is_empty());
    }
}

#[test]
fn written() {
    assert_eq!(rfc2822(1_767_225_600), "Thu, 1 Jan 2026 00:00:00 +0000");
    assert_eq!(http_date(1_767_225_600), "Thu, 01 Jan 2026 00:00:00 GMT");
    assert_eq!(utc_date(1_767_225_600), "2026-01-01T00:00:00Z");
}

#[test]
fn rfc3339_and_nothing_more() {
    let ok = [
        ("2026-01-01T00:00:00Z", 1_767_225_600_000),
        ("2026-01-01t00:00:00z", 1_767_225_600_000),
        ("2026-01-01T05:30:00.25+05:30", 1_767_225_600_250),
        ("2026-01-01T00:00:00.1234567890123Z", 1_767_225_600_123),
        ("2026-12-31T23:59:60Z", 1_798_761_599_000),
        ("9999-12-31T23:59:59Z", 253_402_300_799_000),
    ];
    for (s, ms) in ok {
        assert_eq!(parse_rfc3339_ms(s), Some(ms), "{s}");
    }
    assert_eq!(parse_rfc3339("1969-12-31T23:59:59.5Z").unwrap().timestamp(), -1);
    let bad = [
        "", "2026-01-01", "2026-01-01T00:00:00", "2026-01-01T00:00Z", "20260101T000000Z", "2026-01-01T00:00:00+0100", "2026-01-01T00:00:00+01", "2026-01-01T00:00:00Z[UTC]",
        "2026-01-01T00:00:00,5Z", "2026-01-01T00:00:00.Z", "2026-01-01T24:00:00Z", "2026-02-30T00:00:00Z", "2026-01-01T00:00:00+24:00", "2026-01-01T00:00:00é", " 2026-01-01T00:00:00Z",
    ];
    for s in bad {
        assert_eq!(parse_rfc3339(s), None, "{s}");
    }
}

#[test]
fn ical_dates_have_no_sign() {
    assert_eq!(parse_ical_date("20260228"), Some(civil::date(2026, 2, 28)));
    for s in ["+2026011", "-0010101", "20260230", "2026-101"] {
        assert_eq!(parse_ical_date(s), None, "{s}");
    }
    assert_eq!(parse_ical("+20260101T010203"), None);
}
