//! Recurrence rules (RFC 5545 3.3.10): a rule read and checked, and the
//! times it gives from a start, in order.
//!
//! Dates and hours are counted on the wall clock of the start's zone, and
//! each time is then read in it. A time a rule gives that doesn't exist
//! there (clocks going forward) moves on by the change. A rule with an
//! RSCALE (RFC 7529) has its years, months and their days in that calendar
//! (`rscale.rs`); weeks and times are the same in all of them.
use super::rscale::{Place, Scale, ScaleMonth, Skip, MAX_MONTHS, MAX_YEAR_DAYS};
use crate::time::{parse_ical, Tz, Utc};
use jiff::civil::{Date, DateTime, Weekday};
use std::collections::VecDeque;
use std::ops::RangeInclusive;
use std::str::FromStr;

/// Most periods in a row that may give nothing before a rule is taken to
/// have ended (`BYMONTH=2;BYMONTHDAY=30`).
const MAX_EMPTY_PERIODS: u32 = 100_000;
const DAY: i64 = 86_400;
/// What a year counts for in `Dates::at` by months of another calendar,
/// whose years don't all have as many.
const MONTH_PLACES: i64 = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Freq {
    Yearly,
    Monthly,
    Weekly,
    Daily,
    Hourly,
    Minutely,
    Secondly,
}

#[derive(Debug, Clone)]
pub struct Rule {
    pub freq: Freq,
    /// 0 gives nothing.
    pub interval: u16,
    pub set_pos: Vec<i32>,
    count: Option<u32>,
    until: Option<Utc>,
    week_start: Weekday,
    months: Vec<i8>,
    month_days: Vec<i8>,
    year_days: Vec<i16>,
    weeks: Vec<i8>,
    /// Which one of the month or year (0: every one), and the day.
    week_days: Vec<(i16, Weekday)>,
    hours: Vec<i8>,
    minutes: Vec<i8>,
    seconds: Vec<i8>,
    /// The calendar it counts by; None: the Gregorian.
    scale: Option<Scale>,
}

/// BYMONTH's months. In other calendars they may be leap ones (`5L`, RFC
/// 7529 4.2), here their number negated.
fn month_list(v: &str, scaled: bool) -> Option<Vec<i8>> {
    if !scaled {
        return list(v, 1..=12);
    }
    let mut out = v
        .split(',')
        .map(|x| {
            let number = x.strip_suffix(['L', 'l']);
            let n = number.unwrap_or(x).parse().ok().filter(|n| (1..=MAX_MONTHS).contains(n))?;
            Some(if number.is_some() { -n } else { n })
        })
        .collect::<Option<Vec<i8>>>()?;
    out.sort_unstable();
    out.dedup();
    Some(out)
}

fn list<T: FromStr + Ord>(v: &str, range: RangeInclusive<T>) -> Option<Vec<T>> {
    if v.is_empty() {
        return Some(vec![]);
    }
    let mut out = v.split(',').map(|x| x.parse().ok().filter(|n| range.contains(n))).collect::<Option<Vec<T>>>()?;
    out.sort_unstable();
    out.dedup();
    Some(out)
}

fn week_day(s: &str) -> Option<Weekday> {
    Some(match s.to_ascii_uppercase().as_str() {
        "MO" => Weekday::Monday,
        "TU" => Weekday::Tuesday,
        "WE" => Weekday::Wednesday,
        "TH" => Weekday::Thursday,
        "FR" => Weekday::Friday,
        "SA" => Weekday::Saturday,
        "SU" => Weekday::Sunday,
        _ => return None,
    })
}

impl Rule {
    /// None: a rule that can't be used. UNTIL must be in UTC.
    pub fn parse(text: &str) -> Option<Rule> {
        Rule::parse_in(text, None)
    }

    /// A rule counted by `scale`, which `text` doesn't name.
    pub fn parse_in(text: &str, scale: Option<Scale>) -> Option<Rule> {
        let scaled = scale.is_some();
        let year_days = if scaled { MAX_YEAR_DAYS } else { 366 };
        let weeks = if scaled { 55 } else { 53 };
        let mut seen: Vec<String> = vec![];
        let mut freq = None;
        let mut r = Rule {
            freq: Freq::Yearly,
            interval: 1,
            set_pos: vec![],
            count: None,
            until: None,
            week_start: Weekday::Monday,
            months: vec![],
            month_days: vec![],
            year_days: vec![],
            weeks: vec![],
            week_days: vec![],
            hours: vec![],
            minutes: vec![],
            seconds: vec![],
            scale,
        };
        for part in text.split(';').filter(|p| !p.is_empty()) {
            let (k, v) = part.split_once('=')?;
            let k = k.to_ascii_uppercase();
            match k.as_str() {
                "FREQ" => {
                    freq = Some(match v.to_ascii_uppercase().as_str() {
                        "YEARLY" => Freq::Yearly,
                        "MONTHLY" => Freq::Monthly,
                        "WEEKLY" => Freq::Weekly,
                        "DAILY" => Freq::Daily,
                        "HOURLY" => Freq::Hourly,
                        "MINUTELY" => Freq::Minutely,
                        "SECONDLY" => Freq::Secondly,
                        _ => return None,
                    })
                }
                "INTERVAL" => r.interval = v.parse().ok()?,
                "COUNT" => r.count = Some(v.parse().ok()?),
                "UNTIL" => r.until = Some(parse_ical(v.strip_suffix('Z')?)?.into()),
                "WKST" => r.week_start = week_day(v)?,
                "BYSETPOS" => r.set_pos = list(v, -i32::from(year_days)..=i32::from(year_days))?,
                "BYMONTH" => r.months = month_list(v, scaled)?,
                "BYMONTHDAY" => r.month_days = list(v, -31..=31)?.into_iter().filter(|d| *d != 0).collect(),
                "BYYEARDAY" => r.year_days = list(v, -year_days..=year_days)?,
                "BYWEEKNO" => r.weeks = list(v, -weeks..=weeks)?,
                "BYDAY" | "BYWEEKDAY" => {
                    r.week_days = v
                        .split(',')
                        .map(|d| {
                            let (n, day) = d.split_at_checked(d.len().checked_sub(2)?)?;
                            Some((n.parse().unwrap_or(0), week_day(day)?))
                        })
                        .collect::<Option<_>>()?
                }
                "BYHOUR" => r.hours = list(v, 0..=23)?,
                "BYMINUTE" => r.minutes = list(v, 0..=59)?,
                "BYSECOND" => r.seconds = list(v, 0..=59)?,
                _ => return None,
            }
            let k = if k == "BYWEEKDAY" { "BYDAY".into() } else { k };
            if seen.contains(&k) {
                return None;
            }
            seen.push(k);
        }
        r.freq = freq?;
        r.valid().then_some(r)
    }

    /// The limits that depend on the frequency (RFC 5545 3.3.10).
    fn valid(&self) -> bool {
        let (positions, nth) = match self.freq {
            Freq::Yearly if self.scale.is_some() => (i32::from(MAX_YEAR_DAYS), -55..=55),
            Freq::Yearly | Freq::Daily => (366, -52..=53),
            Freq::Monthly => (31, -4..=5),
            Freq::Weekly => (53, -7..=8),
            Freq::Hourly => (24, -3..=4),
            Freq::Minutely | Freq::Secondly => (60, -8..=9),
        };
        let selects = self.freq != Freq::Secondly
            || !(self.months.is_empty()
                && self.month_days.is_empty()
                && self.year_days.is_empty()
                && self.week_days.is_empty()
                && self.hours.is_empty()
                && self.minutes.is_empty()
                && self.seconds.is_empty());
        self.set_pos.iter().all(|p| *p != 0 && p.abs() <= positions)
            && (self.set_pos.is_empty() || selects)
            && self.week_days.iter().all(|(n, _)| nth.contains(n))
            && !(self.freq == Freq::Weekly && self.month_days.iter().any(|d| *d > 0))
            && !self.year_days.contains(&0)
            && (self.year_days.is_empty() || !matches!(self.freq, Freq::Monthly | Freq::Weekly | Freq::Daily))
            && !self.weeks.contains(&0)
            && (self.weeks.is_empty() || self.freq == Freq::Yearly)
    }

    /// The times from `start` on, on the clock of `zone` (None: UTC). None
    /// when the rule ends before it starts.
    pub fn dates(mut self, start: DateTime, zone: Option<Tz>) -> Option<Dates> {
        let first = zone.map_or_else(|| start.into(), |z| z.utc(start));
        if self.until.is_some_and(|u| u < first) {
            return None;
        }
        // What the rule doesn't say comes from the start.
        let from = self.place(start.date())?;
        if self.weeks.is_empty() && self.year_days.is_empty() && self.month_days.is_empty() && self.week_days.is_empty() {
            match self.freq {
                Freq::Yearly => {
                    if self.months.is_empty() {
                        self.months = vec![from.month];
                    }
                    self.month_days = vec![from.day];
                }
                Freq::Monthly => self.month_days = vec![from.day],
                Freq::Weekly => self.week_days = vec![(0, start.weekday())],
                _ => {}
            }
        }
        for (list, own, coarser) in [
            (&mut self.hours, start.hour(), self.freq < Freq::Hourly),
            (&mut self.minutes, start.minute(), self.freq < Freq::Minutely),
            (&mut self.seconds, start.second(), self.freq < Freq::Secondly),
        ] {
            if coarser && list.is_empty() {
                list.push(own);
            }
        }
        let day = Utc::from(start.date()).timestamp() / DAY;
        let at = match self.freq {
            Freq::Yearly | Freq::Monthly if self.scale.is_some() => {
                let year = self.scale.as_ref()?.year_of(day)?;
                let month = if self.freq == Freq::Yearly { 0 } else { year.months.partition_point(|m| m.start <= day) as i64 - 1 };
                i64::from(year.number) * MONTH_PLACES + month
            }
            Freq::Yearly => start.year().into(),
            Freq::Monthly => i64::from(start.year()) * 12 + i64::from(start.month()) - 1,
            Freq::Weekly | Freq::Daily => day,
            _ => Utc::from(start).timestamp().div_euclid(self.unit()) * self.unit(),
        };
        let left = self.count;
        let done = self.interval == 0 || left == Some(0);
        Some(Dates { rule: self, first, zone, at, left, last: None, ready: VecDeque::new(), done })
    }

    /// Seconds in an HOURLY, MINUTELY or SECONDLY rule's unit.
    fn unit(&self) -> i64 {
        match self.freq {
            Freq::Hourly => 3600,
            Freq::Minutely => 60,
            _ => 1,
        }
    }

    /// Where a date is in the rule's calendar.
    fn place(&self, d: Date) -> Option<Place> {
        match &self.scale {
            Some(s) => s.place(Utc::from(d).timestamp() / DAY),
            None => Some(Place { month: d.month(), day: d.day(), month_len: d.days_in_month(), year_day: d.day_of_year(), year_len: d.days_in_year() }),
        }
    }

    fn takes(&self, d: Date) -> bool {
        self.place(d).is_some_and(|at| (self.months.is_empty() || self.months.contains(&at.month)) && self.takes_day(d, &at))
    }

    /// `takes`, but for the month.
    fn takes_day(&self, d: Date, at: &Place) -> bool {
        (self.month_days.is_empty() || self.month_days.contains(&at.day) || self.month_days.contains(&(at.day - at.month_len - 1)))
            && (self.year_days.is_empty() || self.year_days.contains(&at.year_day) || self.year_days.contains(&(at.year_day - at.year_len - 1)))
            && self.takes_week_day(d.weekday(), at)
            && (self.weeks.is_empty() || self.takes_week(d))
    }

    fn takes_week_day(&self, day: Weekday, place: &Place) -> bool {
        let mut every = self.week_days.iter().filter(|(n, _)| *n == 0).peekable();
        if every.peek().is_some() && !every.any(|(_, w)| *w == day) {
            return false;
        }
        // A number means nothing but in these (RFC 5545 3.3.10).
        if !matches!(self.freq, Freq::Yearly | Freq::Monthly) || self.week_days.iter().all(|(n, _)| *n == 0) {
            return true;
        }
        let (at, len) = if self.freq == Freq::Monthly || !self.months.is_empty() {
            (i16::from(place.day), i16::from(place.month_len))
        } else {
            (place.year_day, place.year_len)
        };
        let (nth, nth_last) = ((at - 1) / 7 + 1, -((len - at) / 7 + 1));
        self.week_days.iter().any(|(n, w)| *w == day && (*n == nth || *n == nth_last))
    }

    /// The days of the given months of the rule's own calendar that it
    /// takes, in order. SKIP moves days a month doesn't have, unless
    /// BYWEEKNO or BYYEARDAY has already passed them over (RFC 7529 4.1,
    /// RFC 8984 4.3.3.1).
    fn scaled_days(&self, scale: &Scale, months: &[ScaleMonth]) -> Vec<Date> {
        let moves = scale.skip != Skip::Omit && !self.month_days.is_empty() && self.weeks.is_empty() && self.year_days.is_empty();
        let mut days: Vec<i64> = if moves {
            months.iter().flat_map(|m| self.month_days.iter().filter_map(|n| scale.day(m, *n))).collect()
        } else {
            months.iter().flat_map(|m| m.start..m.start + i64::from(m.len)).collect()
        };
        days.sort_unstable();
        days.dedup();
        let takes = |d: &Date| self.place(*d).is_some_and(|at| if moves { self.takes_week_day(d.weekday(), &at) } else { self.takes_day(*d, &at) });
        days.into_iter().filter_map(day_at).filter(takes).collect()
    }

    /// The days of a year or month of the rule's own calendar, and where the
    /// next period is (see `Dates::at`). None: past the last year there is.
    fn scaled_period(&self, scale: &Scale, at: i64) -> Option<(Vec<Date>, i64)> {
        let step = i64::from(self.interval);
        let year = scale.year(i32::try_from(at.div_euclid(MONTH_PLACES)).ok()?)?;
        day_at(year.start)?;
        if self.freq == Freq::Yearly {
            return Some((self.scaled_days(scale, &scale.months(&year, &self.months)), at + step * MONTH_PLACES));
        }
        let place = at.rem_euclid(MONTH_PLACES) as usize;
        // BYMONTH only leaves months out here, so there's none to move.
        let month = year.months.get(place).filter(|m| self.months.is_empty() || self.months.contains(&m.code));
        let days = self.scaled_days(scale, month.map(std::slice::from_ref).unwrap_or_default());
        let (mut year, mut place) = (year, place + usize::from(self.interval));
        while place >= year.months.len() {
            place -= year.months.len();
            let next = year.number + 1;
            match scale.year(next).filter(|y| day_at(y.start).is_some()) {
                Some(y) => year = y,
                None => return Some((days, i64::from(next) * MONTH_PLACES)),
            }
        }
        Some((days, i64::from(year.number) * MONTH_PLACES + place as i64))
    }

    /// BYWEEKNO: week 1 is the first with four days in the year, so a week
    /// is of the year its fourth day is in.
    fn takes_week(&self, d: Date) -> bool {
        let into = d.weekday().since(self.week_start);
        let Ok(fourth) = d.checked_add(crate::time::days(i64::from(3 - into))) else { return false };
        let Some(fourth) = self.place(fourth) else { return false };
        let at = fourth.year_day - 1;
        let week = at / 7 + 1;
        let weeks = (at + (fourth.year_len - 1 - at) / 7 * 7) / 7 + 1;
        self.weeks.iter().any(|n| i16::from(*n) == week || i16::from(*n) == week - weeks - 1)
    }
}

/// The times of a rule.
pub struct Dates {
    rule: Rule,
    first: Utc,
    zone: Option<Tz>,
    /// The period come to: a year, a month since year 0, a day since 1970,
    /// or a second since then on the wall clock. By year or month of
    /// another calendar: the year times `MONTH_PLACES`, plus the month's
    /// place in it.
    at: i64,
    left: Option<u32>,
    /// The last time come to.
    last: Option<Utc>,
    ready: VecDeque<Utc>,
    done: bool,
}

fn day_at(days: i64) -> Option<Date> {
    jiff::civil::date(1970, 1, 1).checked_add(crate::time::days(days)).ok()
}

fn month_days(year: i64, month: i8) -> impl Iterator<Item = Date> {
    let first = i16::try_from(year).ok().and_then(|y| Date::new(y, month, 1).ok());
    first.into_iter().flat_map(|f| (1..=f.days_in_month()).filter_map(move |d| Date::new(f.year(), f.month(), d).ok()))
}

impl Dates {
    /// The days and times of day of this period, both in order, going on
    /// to the next. None: past the last year there is.
    fn period(&mut self) -> Option<(Vec<Date>, Vec<i64>)> {
        let r = &self.rule;
        let step = i64::from(r.interval);
        let at = self.at;
        if let Some(scale) = r.scale.as_ref().filter(|_| r.freq <= Freq::Monthly) {
            let (days, next) = r.scaled_period(scale, at)?;
            self.at = next;
            let times = if days.is_empty() { vec![] } else { times(&r.hours, &r.minutes, &r.seconds) };
            return Some((days, times));
        }
        let mut days: Vec<Date> = match r.freq {
            Freq::Yearly => {
                i16::try_from(at).ok().and_then(|y| Date::new(y, 1, 1).ok())?;
                self.at += step;
                let months = if r.months.is_empty() { (1..=12).collect() } else { r.months.clone() };
                months.into_iter().flat_map(|m| month_days(at, m)).collect()
            }
            Freq::Monthly => {
                let (year, month) = (at.div_euclid(12), at.rem_euclid(12) as i8 + 1);
                i16::try_from(year).ok().and_then(|y| Date::new(y, month, 1).ok())?;
                self.at += step;
                month_days(year, month).collect()
            }
            Freq::Weekly => {
                // The first week starts at the start.
                let into = i64::from(day_at(at)?.weekday().since(r.week_start));
                self.at += step * 7 - into;
                (at..at + 7 - into).filter_map(day_at).collect()
            }
            Freq::Daily => {
                self.at += step;
                vec![day_at(at)?]
            }
            _ => return self.moment(),
        };
        days.retain(|d| r.takes(*d));
        let times = if days.is_empty() { vec![] } else { times(&r.hours, &r.minutes, &r.seconds) };
        Some((days, times))
    }

    /// `period` for rules by the hour, minute or second, passing over the
    /// day, hour or minute the rule leaves out.
    fn moment(&mut self) -> Option<(Vec<Date>, Vec<i64>)> {
        let r = &self.rule;
        let at = self.at;
        let step = i64::from(r.interval) * r.unit();
        let (day, of_day) = (at.div_euclid(DAY), at.rem_euclid(DAY));
        let (h, m, s) = ((of_day / 3600) as i8, (of_day / 60 % 60) as i8, (of_day % 60) as i8);
        let left_out = |list: &[i8], v: i8| !list.is_empty() && !list.contains(&v);
        let date = day_at(day)?;
        let passed = if !r.takes(date) {
            DAY
        } else if left_out(&r.hours, h) {
            3600
        } else if r.freq >= Freq::Minutely && left_out(&r.minutes, m) {
            60
        } else if r.freq == Freq::Secondly && left_out(&r.seconds, s) {
            1
        } else {
            self.at += step;
            let times = match r.freq {
                Freq::Hourly => times(&[h], &r.minutes, &r.seconds),
                Freq::Minutely => times(&[h], &[m], &r.seconds),
                _ => vec![of_day],
            };
            return Some((vec![date], times));
        };
        let next = (at.div_euclid(passed) + 1) * passed;
        self.at += (next - at + step - 1) / step * step;
        Some((vec![], vec![]))
    }

    /// Adds a time; false when the rule has ended.
    fn give(&mut self, day: Date, secs: i64) -> bool {
        let local = day.at((secs / 3600) as i8, (secs / 60 % 60) as i8, (secs % 60) as i8, 0);
        let t = self.zone.map_or_else(|| local.into(), |z| z.utc(local));
        if self.rule.until.is_some_and(|u| t > u) {
            return false;
        }
        // A day SKIP moved may be one of the period before.
        if self.rule.scale.is_some() {
            if self.last.is_some_and(|l| t <= l) {
                return true;
            }
            self.last = Some(t);
        }
        if t >= self.first {
            self.ready.push_back(t);
            if let Some(n) = &mut self.left {
                *n -= 1;
                return *n > 0;
            }
        }
        true
    }

    fn fill(&mut self) {
        for _ in 0..MAX_EMPTY_PERIODS {
            let Some((days, times)) = self.period() else { break };
            let n = days.len() * times.len();
            if self.rule.set_pos.is_empty() {
                for i in 0..n {
                    if !self.give(days[i / times.len()], times[i % times.len()]) {
                        self.done = true;
                        return;
                    }
                }
            } else {
                let mut picked: Vec<usize> = self.rule.set_pos.iter().filter_map(|p| if *p > 0 { Some(*p as usize - 1) } else { n.checked_sub(p.unsigned_abs() as usize) }).filter(|i| *i < n).collect();
                picked.sort_unstable();
                picked.dedup();
                for i in picked {
                    if !self.give(days[i / times.len()], times[i % times.len()]) {
                        self.done = true;
                        return;
                    }
                }
            }
            if !self.ready.is_empty() {
                return;
            }
        }
        self.done = true;
    }
}

fn times(hours: &[i8], minutes: &[i8], seconds: &[i8]) -> Vec<i64> {
    let mut out = Vec::with_capacity(hours.len() * minutes.len() * seconds.len());
    for h in hours {
        for m in minutes {
            out.extend(seconds.iter().map(|s| i64::from(*h) * 3600 + i64::from(*m) * 60 + i64::from(*s)));
        }
    }
    out
}

impl Iterator for Dates {
    type Item = Utc;
    fn next(&mut self) -> Option<Utc> {
        if self.ready.is_empty() && !self.done {
            self.fill();
        }
        self.ready.pop_front()
    }
}

#[cfg(test)]
#[path = "rrule_tests.rs"]
mod tests;
