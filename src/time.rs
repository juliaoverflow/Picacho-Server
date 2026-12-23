//! Dates, times and time zones, on jiff with the IANA database built in.
use jiff::civil::{self, Date, DateTime};
use jiff::tz::{AmbiguousOffset, TimeZone, TimeZoneDatabase};
use jiff::{SignedDuration, Timestamp, ZonedDateTime};
use std::collections::HashMap;
use std::ops::{Add, Sub};
use std::sync::{LazyLock, OnceLock};

const EPOCH: DateTime = civil::date(1970, 1, 1).at(0, 0, 0, 0);
const DAY: i64 = 86_400;

pub const fn days(n: i64) -> SignedDuration {
    SignedDuration::from_secs(n.saturating_mul(DAY))
}

pub fn date(year: i32, month: u8, day: u8) -> Option<Date> {
    Date::new(year.try_into().ok()?, month.try_into().ok()?, day.try_into().ok()?).ok()
}

/// An instant, to the second. Calendars write "for good" as
/// 99991231T235959Z, which is past the end of jiff's `Timestamp`, and its
/// arithmetic panics there; this holds it, and stops at `MIN` and `MAX`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Utc(i64);

impl Utc {
    /// Before and after any date that can be written.
    pub const MIN: Utc = Utc(-8_000_000_000_000);
    pub const MAX: Utc = Utc(8_000_000_000_000);

    pub fn now() -> Utc {
        Utc(Timestamp::now().as_second())
    }

    pub fn from_timestamp(secs: i64) -> Utc {
        Utc(secs.clamp(Utc::MIN.0, Utc::MAX.0))
    }

    pub fn timestamp(self) -> i64 {
        self.0
    }

    pub fn add_secs(self, secs: i64) -> Utc {
        Utc::from_timestamp(self.0.saturating_add(secs))
    }

    /// The UTC date and time, in the years jiff has (-9999 to 9999).
    pub fn civil(self) -> DateTime {
        EPOCH.saturating_add(SignedDuration::from_secs(self.0))
    }

    pub fn year(self) -> i32 {
        self.civil().year().into()
    }

    pub fn strftime(self, format: &str) -> jiff::fmt::strtime::Display<'_> {
        self.civil().strftime(format)
    }
}

/// A date and time taken as UTC.
impl From<DateTime> for Utc {
    fn from(t: DateTime) -> Utc {
        Utc(t.duration_since(EPOCH).as_secs())
    }
}

impl From<Date> for Utc {
    fn from(d: Date) -> Utc {
        d.at(0, 0, 0, 0).into()
    }
}

impl Add<SignedDuration> for Utc {
    type Output = Utc;
    fn add(self, d: SignedDuration) -> Utc {
        self.add_secs(d.as_secs())
    }
}

impl Sub<SignedDuration> for Utc {
    type Output = Utc;
    fn sub(self, d: SignedDuration) -> Utc {
        self.add_secs(d.as_secs().saturating_neg())
    }
}

impl Sub for Utc {
    type Output = SignedDuration;
    fn sub(self, other: Utc) -> SignedDuration {
        SignedDuration::from_secs(self.0 - other.0)
    }
}

/// The version of the time zone database built in, and the day it was
/// released.
pub const TZDB: (&str, &str) = ("2026f", "2026-10-27");

struct Zones {
    db: TimeZoneDatabase,
    list: Vec<(String, OnceLock<TimeZone>)>,
    by_name: HashMap<String, u16>,
}

/// The database built in, never the system's: every server reads calendars
/// the same way. Zones are loaded when first used.
static ZONES: LazyLock<Zones> = LazyLock::new(|| {
    let db = TimeZoneDatabase::bundled();
    // "Factory" stands for a clock nobody has set.
    let mut names: Vec<_> = db.available().map(|n| n.to_string()).filter(|n| n != "Factory").collect();
    names.sort_unstable();
    let list: Vec<_> = names.into_iter().map(|n| (n, OnceLock::new())).collect();
    let by_name = list.iter().zip(0..).map(|((n, _), i)| (n.clone(), i)).collect();
    Zones { db, list, by_name }
});

/// An IANA time zone.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Tz(u16);

impl std::fmt::Debug for Tz {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

impl Tz {
    pub fn named(name: &str) -> Option<Tz> {
        ZONES.by_name.get(name).map(|i| Tz(*i))
    }

    pub fn all() -> impl Iterator<Item = Tz> {
        (0..).take(ZONES.list.len()).map(Tz)
    }

    pub fn name(self) -> &'static str {
        &ZONES.list[self.0 as usize].0
    }

    fn rules(self) -> &'static TimeZone {
        let (name, zone) = &ZONES.list[self.0 as usize];
        zone.get_or_init(|| ZONES.db.get(name).unwrap_or(TimeZone::UTC))
    }

    /// The offset at an instant, in seconds east of UTC.
    pub fn offset_at(self, t: Utc) -> i32 {
        self.rules().to_offset(timestamp(t.0)).seconds()
    }

    pub fn local(self, t: Utc) -> DateTime {
        t.add_secs(self.offset_at(t).into()).civil()
    }

    /// The instant of a local time. Where it happens twice (clocks going
    /// back), the first; where it doesn't happen (clocks going forward),
    /// read with the offset before the change (RFC 5545 3.3.5).
    pub fn utc(self, local: DateTime) -> Utc {
        let offset = match self.rules().to_ambiguous_timestamp(local).offset() {
            AmbiguousOffset::Unambiguous { offset } => offset,
            AmbiguousOffset::Gap { before, .. } | AmbiguousOffset::Fold { before, .. } => before,
        };
        Utc::from(local).add_secs(-i64::from(offset.seconds()))
    }
}

/// The closest jiff `Timestamp`.
fn timestamp(secs: i64) -> Timestamp {
    Timestamp::from_second(secs).unwrap_or(if secs < 0 { Timestamp::MIN } else { Timestamp::MAX })
}

/// An RFC 5322 date in UTC. Years it can't write become the nearest it can.
pub fn rfc2822(secs: i64) -> String {
    timestamp(secs.max(0)).to_zoned_datetime(TimeZone::UTC).strftime("%a, %-d %b %Y %H:%M:%S %z").to_string()
}

pub fn rfc2822_now() -> String {
    rfc2822(Utc::now().0)
}

/// An HTTP date (RFC 9110 5.6.7).
pub fn http_date(secs: i64) -> String {
    Utc::from_timestamp(secs).strftime("%a, %d %b %Y %H:%M:%S GMT").to_string()
}

/// A JMAP UTCDate (RFC 8620 1.4).
pub fn utc_date(secs: i64) -> String {
    Utc::from_timestamp(secs).strftime("%Y-%m-%dT%H:%M:%SZ").to_string()
}

pub fn parse_rfc2822(s: &str) -> Option<ZonedDateTime> {
    jiff::fmt::rfc2822::parse(s).ok()
}

pub fn parse_rfc3339(s: &str) -> Option<Utc> {
    parse_rfc3339_ms(s).map(|ms| Utc(ms.div_euclid(1000)))
}

/// An RFC 3339 date-time in milliseconds. (jiff's own parser takes much
/// more of ISO 8601 and RFC 9557, which JMAP and the rest don't allow.)
pub fn parse_rfc3339_ms(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    let num = |at: usize, len: usize| -> Option<i64> {
        let d = b.get(at..at + len)?;
        d.iter().all(u8::is_ascii_digit).then(|| d.iter().fold(0, |n, c| n * 10 + i64::from(c - b'0')))
    };
    let shape = [(4, b'-'), (7, b'-'), (13, b':'), (16, b':')];
    if !shape.iter().all(|(i, c)| b.get(*i) == Some(c)) || !matches!(b.get(10), Some(b'T' | b't' | b' ')) {
        return None;
    }
    let day = Date::new(num(0, 4)? as i16, num(5, 2)? as i8, num(8, 2)? as i8).ok()?;
    let (h, m, sec) = (num(11, 2)?, num(14, 2)?, num(17, 2)?);
    if h > 23 || m > 59 || sec > 60 {
        return None;
    }
    let mut at = 19;
    let mut ms = 0;
    if b.get(at) == Some(&b'.') {
        let digits = b[at + 1..].iter().take_while(|c| c.is_ascii_digit()).count();
        if digits == 0 {
            return None;
        }
        ms = num(at + 1, digits.min(3))? * 10i64.pow(3 - digits.min(3) as u32);
        at += 1 + digits;
    }
    let offset = match b.get(at..)? {
        [b'Z' | b'z'] => 0,
        [sign @ (b'+' | b'-'), _, _, b':', _, _] => {
            let (oh, om) = (num(at + 1, 2)?, num(at + 4, 2)?);
            if oh > 23 || om > 59 {
                return None;
            }
            (oh * 3600 + om * 60) * if *sign == b'-' { -1 } else { 1 }
        }
        _ => return None,
    };
    // A leap second is the one before it.
    let secs = Utc::from(day).0 + h * 3600 + m * 60 + sec.min(59) - offset;
    Some(secs * 1000 + ms)
}

/// An iCalendar DATE (RFC 5545 3.3.4).
pub fn parse_ical_date(s: &str) -> Option<Date> {
    unsigned(s)?;
    Date::strptime("%Y%m%d", s).ok()
}

/// An iCalendar DATE-TIME (RFC 5545 3.3.5), without its Z.
pub fn parse_ical(s: &str) -> Option<DateTime> {
    unsigned(s)?;
    DateTime::strptime("%Y%m%dT%H%M%S", s).ok()
}

/// (jiff takes a sign before the year.)
fn unsigned(s: &str) -> Option<()> {
    (!s.trim_start().starts_with(['+', '-'])).then_some(())
}

#[cfg(test)]
#[path = "time_tests.rs"]
mod tests;
