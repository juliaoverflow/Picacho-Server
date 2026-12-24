//! Calendar systems for recurrence rules (RSCALE, RFC 7529):
//! `RRULE:RSCALE=HEBREW;FREQ=YEARLY;BYMONTH=5L;BYMONTHDAY=8` repeats by the
//! Hebrew calendar (leap months as `5L`), with `SKIP=OMIT|BACKWARD|FORWARD`
//! for dates a year or month doesn't have. The years and months are ICU4X's;
//! `rrule.rs` reads the rules and counts by them.
use icu_calendar::types::{Month, RataDie};
use icu_calendar::{AnyCalendar, AnyCalendarKind, Date, Ref};
use std::cell::RefCell;
use std::rc::Rc;

/// The calendar systems RSCALE may name (RFC 7529 10.1, CLDR names).
pub const SUPPORTED: &[&str] = &[
    "GREGORIAN", "CHINESE", "DANGI", "HEBREW", "ISLAMIC-CIVIL", "ISLAMIC-TBLA", "ISLAMIC-UMALQURA", "ETHIOPIC", "ETHIOAA", "COPTIC", "PERSIAN", "INDIAN",
    "BUDDHIST", "JAPANESE", "ROC",
];

/// The most days a year, and the most months a year, has in any of them.
pub const MAX_YEAR_DAYS: i16 = 385;
pub const MAX_MONTHS: i8 = 13;

fn kind(scale: &str) -> Option<AnyCalendarKind> {
    Some(match scale {
        "GREGORIAN" => AnyCalendarKind::Gregorian,
        "CHINESE" => AnyCalendarKind::Chinese,
        "DANGI" => AnyCalendarKind::Dangi,
        "HEBREW" => AnyCalendarKind::Hebrew,
        "ISLAMIC-CIVIL" | "ISLAMICC" => AnyCalendarKind::HijriTabularTypeIIFriday,
        "ISLAMIC-TBLA" => AnyCalendarKind::HijriTabularTypeIIThursday,
        "ISLAMIC-UMALQURA" | "ISLAMIC" => AnyCalendarKind::HijriUmmAlQura,
        "ETHIOPIC" => AnyCalendarKind::Ethiopian,
        "ETHIOAA" => AnyCalendarKind::EthiopianAmeteAlem,
        "COPTIC" => AnyCalendarKind::Coptic,
        "PERSIAN" => AnyCalendarKind::Persian,
        "INDIAN" => AnyCalendarKind::Indian,
        "BUDDHIST" => AnyCalendarKind::Buddhist,
        "JAPANESE" => AnyCalendarKind::Japanese,
        "ROC" => AnyCalendarKind::Roc,
        _ => return None,
    })
}

fn is_part(part: &str, name: &str) -> bool {
    part.split_once('=').is_some_and(|(k, _)| k.trim().eq_ignore_ascii_case(name))
}

fn value(rule: &str, name: &str) -> Option<String> {
    rule.split(';').find(|p| is_part(p, name)).and_then(|p| p.split_once('=')).map(|(_, v)| v.trim().to_ascii_uppercase())
}

/// The rule without RSCALE and SKIP.
pub fn strip(rule: &str) -> String {
    rule.split(';').filter(|p| !is_part(p, "RSCALE") && !is_part(p, "SKIP")).collect::<Vec<_>>().join(";")
}

/// Whether a rule's RSCALE is one this server knows.
pub fn supported(rule: &str) -> bool {
    value(rule, "RSCALE").is_none_or(|s| kind(&s).is_some())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Skip {
    Omit,
    Backward,
    Forward,
}

/// A month, leap ones as their number negated (`5L` is -5).
#[derive(Debug, Clone, Copy)]
pub struct ScaleMonth {
    pub code: i8,
    /// Its first day, in days since 1970.
    pub start: i64,
    pub len: i8,
}

#[derive(Debug)]
pub struct Year {
    pub number: i32,
    pub start: i64,
    pub len: i16,
    pub months: Vec<ScaleMonth>,
}

impl Year {
    fn has(&self, code: i8) -> bool {
        self.months.iter().any(|m| m.code == code)
    }
}

/// Where a day is in its month and year.
#[derive(Debug, Clone, Copy)]
pub struct Place {
    pub month: i8,
    pub day: i8,
    pub month_len: i8,
    pub year_day: i16,
    pub year_len: i16,
}

/// The calendar a rule counts by, where it isn't the plain Gregorian one.
#[derive(Debug, Clone)]
pub struct Scale {
    calendar: AnyCalendar,
    pub skip: Skip,
    /// The years last asked for: days are gone through in order.
    years: RefCell<Vec<Rc<Year>>>,
}

/// An RSCALE that isn't in `SUPPORTED`.
#[derive(Debug)]
pub struct UnknownCalendar;

/// 1970-01-01 as ICU4X counts days.
const EPOCH: i64 = 719_163;

impl Scale {
    /// The calendar a rule names; `Ok(None)` when it's counted as any other
    /// rule is.
    pub fn of(rule: &str) -> Result<Option<Scale>, UnknownCalendar> {
        // RFC 7529 4.1: SKIP means nothing without RSCALE.
        let Some(name) = value(rule, "RSCALE") else { return Ok(None) };
        let skip = match value(rule, "SKIP").as_deref() {
            Some("BACKWARD") => Skip::Backward,
            Some("FORWARD") => Skip::Forward,
            _ => Skip::Omit,
        };
        if name == "GREGORIAN" && skip == Skip::Omit {
            return Ok(None);
        }
        Ok(Some(Scale { calendar: AnyCalendar::new(kind(&name).ok_or(UnknownCalendar)?), skip, years: RefCell::default() }))
    }

    pub fn year(&self, number: i32) -> Option<Rc<Year>> {
        if let Some(y) = self.years.borrow().iter().find(|y| y.number == number) {
            return Some(y.clone());
        }
        let first = Date::try_new(number.into(), Month::new(1), 1, Ref(&self.calendar)).ok()?;
        let start = first.to_rata_die().to_i64_date() - EPOCH;
        let mut months = Vec::with_capacity(first.months_in_year().into());
        let (mut at, mut month) = (start, first);
        for _ in 0..first.months_in_year() {
            let (m, len) = (month.month().to_input(), month.days_in_month() as i8);
            months.push(ScaleMonth { code: if m.is_leap() { -(m.number() as i8) } else { m.number() as i8 }, start: at, len });
            at += i64::from(len);
            month = Date::from_rata_die(RataDie::new(at + EPOCH), Ref(&self.calendar));
        }
        let year = Rc::new(Year { number, start, len: (at - start) as i16, months });
        let mut years = self.years.borrow_mut();
        years.truncate(2);
        years.insert(0, year.clone());
        Some(year)
    }

    /// The year a day (since 1970) is in.
    pub fn year_of(&self, day: i64) -> Option<Rc<Year>> {
        if let Some(y) = self.years.borrow().iter().find(|y| (y.start..y.start + i64::from(y.len)).contains(&day)) {
            return Some(y.clone());
        }
        self.year(Date::from_rata_die(RataDie::new(day + EPOCH), Ref(&self.calendar)).year().extended_year())
    }

    pub fn place(&self, day: i64) -> Option<Place> {
        let year = self.year_of(day)?;
        let m = year.months.iter().rev().find(|m| m.start <= day)?;
        Some(Place { month: m.code, day: (day - m.start + 1) as i8, month_len: m.len, year_day: (day - year.start + 1) as i16, year_len: year.len })
    }

    /// The months of `year` that BYMONTH names. A leap month it doesn't have
    /// is the one before or after with SKIP (RFC 7529 4.1).
    pub fn months(&self, year: &Year, named: &[i8]) -> Vec<ScaleMonth> {
        if named.is_empty() {
            return year.months.clone();
        }
        let find = |code: i8| year.months.iter().find(|m| m.code == code).copied();
        let mut out: Vec<ScaleMonth> = named
            .iter()
            .filter_map(|&code| match self.skip {
                Skip::Backward if code < 0 && !year.has(code) => find(-code),
                Skip::Forward if code < 0 && !year.has(code) => find(-code + 1).or_else(|| self.year(year.number + 1)?.months.first().copied()),
                _ => find(code),
            })
            .collect();
        out.sort_by_key(|m| m.start);
        out.dedup_by_key(|m| m.start);
        out
    }

    /// Day `n` (from the end when negative) of a month, or the valid day
    /// SKIP puts in its place.
    pub fn day(&self, month: &ScaleMonth, n: i8) -> Option<i64> {
        let len = i64::from(month.len);
        let at = if n < 0 { len + i64::from(n) } else { i64::from(n) - 1 };
        let at = match self.skip {
            _ if (0..len).contains(&at) => at,
            Skip::Omit => return None,
            Skip::Backward => if at < 0 { -1 } else { len - 1 },
            Skip::Forward => if at < 0 { 0 } else { len },
        };
        Some(month.start + at)
    }
}

#[cfg(test)]
#[path = "rscale_tests.rs"]
mod tests;
