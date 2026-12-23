//! The times a repeating component happens (RFC 5545 3.8.5): DTSTART, what
//! its RRULEs give and its RDATEs (a PERIOD's with its own length), less
//! its EXDATEs and what its EXRULEs give (RFC 2445 4.8.5.2). Time ranges,
//! free/busy, CalDAV expansion and the JSCalendar conversion all read it
//! here, so they agree.
//!
//! Rules come from anyone: the work is bounded by a budget (`BUDGET`) that
//! counts the times passed over as well as those returned.
use super::ical::{self, parse_duration, parse_when, span, Comp, Prop, When};
use super::rscale;
use chrono::{DateTime, Duration, NaiveDateTime, TimeZone, Utc};

/// Most RRULEs, and most EXRULEs, of one component that are used.
pub const MAX_RULES: usize = 8;
const MAX_RULE_LEN: usize = 4096;
/// Most times one period of a rule may give (a year of every second would
/// be made in memory at once).
const MAX_PER_PERIOD: u64 = 200_000;
/// Most entries in a BYSETPOS.
const MAX_SET_POS: usize = 366;
/// What expanding one component may cost, in times or periods gone through.
const BUDGET: i64 = 1_000_000;
/// The longest an RDATE's PERIOD may last.
const MAX_PERIOD_DAYS: i64 = 100 * 366;

/// One time a component happens.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Occurrence {
    pub start: When,
    /// Its own length, where an RDATE's PERIOD gives one.
    pub length: Option<Duration>,
}

pub struct Expanded {
    pub found: Vec<Occurrence>,
    /// Whether there are no more: `max` and the budget were enough.
    pub complete: bool,
}

/// One RDATE value: its start, and a PERIOD's length when it's usable.
pub fn rdate_value(v: &str, tzid: Option<&str>) -> Option<(When, Option<Duration>)> {
    let Some((a, b)) = v.split_once('/') else { return Some((parse_when(v, tzid)?, None)) };
    let start = parse_when(a, tzid)?;
    let length = match b.trim() {
        d if d.starts_with(['P', '+']) => parse_duration(d),
        e => parse_when(e, tzid).map(|e| e.utc() - start.utc()),
    };
    Some((start, length.filter(|l| *l > Duration::zero() && l.num_days() <= MAX_PERIOD_DAYS)))
}

/// How times are compared while expanding: as instants, or, in a VTIMEZONE
/// no IANA zone matches, as wall-clock times written as if UTC. Values
/// take the series' type: a DATE among date-times is midnight in the
/// series' zone, a date-time among DATEs its day.
#[derive(Clone, Copy)]
pub struct Frame(pub When);

impl Frame {
    pub fn at(self, w: When) -> DateTime<Utc> {
        let midnight = |n: NaiveDateTime| Utc.from_utc_datetime(&n.date().and_hms_opt(0, 0, 0).unwrap_or(n));
        match (self.0, w) {
            (When::Custom(_, z), w) => Utc.from_utc_datetime(&wall(w, z)),
            (When::Date(_), When::Local(n, _) | When::Custom(n, _)) => midnight(n),
            (When::Date(_), When::Utc(t)) => midnight(t.naive_utc()),
            (When::Local(_, Some(tz)), When::Date(d)) => When::Local(d.and_hms_opt(0, 0, 0).unwrap_or_default(), Some(tz)).utc(),
            (_, w) => w.utc(),
        }
    }
    pub fn when(self, t: DateTime<Utc>) -> When {
        match self.0 {
            When::Date(_) => When::Date(t.date_naive()),
            When::Local(_, Some(z)) => When::Local(t.with_timezone(&z).naive_local(), Some(z)),
            When::Utc(_) | When::Local(_, None) => When::Utc(t),
            When::Custom(_, z) => When::Custom(t.naive_utc(), z),
        }
    }
    /// The series' start on its own clock.
    fn local(self) -> NaiveDateTime {
        match self.0 {
            When::Date(d) => d.and_hms_opt(0, 0, 0).unwrap_or_default(),
            When::Utc(t) => t.naive_utc(),
            When::Local(n, _) | When::Custom(n, _) => n,
        }
    }
    /// A time on the series' clock.
    fn of_local(self, n: NaiveDateTime) -> DateTime<Utc> {
        match self.0 {
            When::Local(_, z) => When::Local(n, z).utc(),
            _ => Utc.from_utc_datetime(&n),
        }
    }
}

/// The wall-clock time of `w` in the rules `z` (its own if it's in them).
fn wall(w: When, z: super::tzrules::ZoneRef) -> NaiveDateTime {
    match w {
        When::Custom(n, own) if own == z => n,
        When::Local(n, None) => n,
        When::Date(d) => d.and_hms_opt(0, 0, 0).unwrap_or_default(),
        w => z.local_of(w.utc()),
    }
}

/// The parts of a rule, names in capitals.
fn parts(rule: &str) -> impl Iterator<Item = (String, &str)> {
    rule.split(';').filter_map(|p| p.split_once('=')).map(|(k, v)| (k.trim().to_ascii_uppercase(), v.trim()))
}

/// Whether a rule is too long to read, isn't text a rule has, or gives
/// more times in one period than are worth making.
fn unreadable(rule: &str) -> bool {
    // (The rrule crate panics on text that isn't ASCII.)
    if rule.len() > MAX_RULE_LEN || !rule.is_ascii() {
        return true;
    }
    let count = |name: &str| parts(rule).filter(|(k, _)| k == name).map(|(_, v)| v.split(',').count()).sum::<usize>().max(1) as u64;
    let freq = parts(rule).find(|(k, _)| k == "FREQ").map(|(_, v)| v.to_ascii_uppercase()).unwrap_or_default();
    let days = match freq.as_str() {
        "YEARLY" => 366,
        "MONTHLY" => 31,
        "WEEKLY" => 7,
        _ => 1,
    };
    let (h, m, s) = (count("BYHOUR"), count("BYMINUTE"), count("BYSECOND"));
    let times = match freq.as_str() {
        "HOURLY" => m * s,
        "MINUTELY" => s,
        "SECONDLY" => 1,
        _ => h * m * s,
    };
    days * times > MAX_PER_PERIOD || count("BYSETPOS") as usize > MAX_SET_POS
}

/// The rule as the rrule crate takes it: no RSCALE, and UNTIL in UTC in
/// the frame the start is in (a date's as the end of that day).
fn plain_rule(rule: &str, frame: Frame) -> String {
    rscale::strip(rule)
        .split(';')
        .map(|part| {
            let Some((k, v)) = part.split_once('=').filter(|(k, _)| k.trim().eq_ignore_ascii_case("UNTIL")) else { return part.to_string() };
            let until = match parse_when(v, None) {
                Some(When::Date(d)) => d.and_hms_opt(23, 59, 59).map(|n| frame.of_local(n)),
                Some(When::Utc(t)) => Some(match frame.0 {
                    When::Custom(..) => frame.at(When::Utc(t)),
                    _ => t,
                }),
                Some(When::Local(n, _)) => Some(frame.of_local(n)),
                _ => None,
            };
            match until {
                Some(t) => format!("UNTIL={}", ical::fmt_utc(t)),
                None => format!("{k}={v}"),
            }
        })
        .collect::<Vec<_>>()
        .join(";")
}

/// The times one rule gives, in order, in the frame.
struct RuleDates {
    dates: Box<dyn Iterator<Item = DateTime<Utc>>>,
    next: Option<DateTime<Utc>>,
    last: DateTime<Utc>,
    /// Seconds from one period of the rule to the next, and what going
    /// through one costs.
    period: i64,
    weight: i64,
}

impl RuleDates {
    /// None: a rule that can't be used. `end`: no times are needed past it.
    fn new(rule: &str, frame: Frame, end: DateTime<Utc>) -> Option<RuleDates> {
        if unreadable(rule) {
            return None;
        }
        let first = frame.at(frame.0);
        let (dates, period, weight): (Box<dyn Iterator<Item = DateTime<Utc>>>, i64, i64) = if rscale::needs_expansion(rule) {
            let end = match frame.0 {
                When::Local(_, Some(z)) => end.with_timezone(&z).naive_local(),
                _ => end.naive_utc(),
            };
            let list = rscale::expand(rule, frame.local(), end, ical::MAX_INSTANCES + 1).ok()?;
            (Box::new(list.into_iter().map(move |n| frame.of_local(n))), i64::MAX, 1)
        } else {
            let start = match frame.0 {
                When::Local(n, Some(tz)) => format!("DTSTART;TZID={}:{}", tz.name(), n.format("%Y%m%dT%H%M%S")),
                _ => format!("DTSTART:{}", ical::fmt_utc(first)),
            };
            let set: rrule::RRuleSet = format!("{start}\nRRULE:{}", plain_rule(rule, frame)).parse().ok()?;
            let one = set.get_rrule().first()?;
            let (secs, weight) = match one.get_freq() {
                rrule::Frequency::Secondly => (1, 1),
                rrule::Frequency::Minutely => (60, 1),
                rrule::Frequency::Hourly => (3600, 1),
                rrule::Frequency::Daily => (86_400, 1),
                rrule::Frequency::Weekly => (7 * 86_400, 2),
                rrule::Frequency::Monthly => (28 * 86_400, 8),
                rrule::Frequency::Yearly => (365 * 86_400, 64),
            };
            let (period, weight) = (secs * i64::from(one.get_interval()).max(1), weight * (1 + one.get_by_set_pos().len() as i64 / 8));
            // `limit`: the crate's guard against rules that never match.
            (Box::new((&set.limit()).into_iter().map(|d| d.with_timezone(&Utc))), period, weight)
        };
        Some(RuleDates { dates, next: None, last: first, period, weight })
    }
    fn advance(&mut self, budget: &mut i64) {
        self.next = if *budget > 0 { self.dates.next() } else { None };
        if let Some(t) = self.next {
            let gone = (t - self.last).num_seconds().max(0) / self.period;
            *budget = budget.saturating_sub(1 + gone.saturating_mul(self.weight));
            self.last = t;
        }
    }
    /// Whether the rule gives `t`, going on to there. Asked in order.
    fn gives(&mut self, t: DateTime<Utc>, budget: &mut i64) -> bool {
        while self.next.is_some_and(|n| n < t) {
            self.advance(budget);
        }
        self.next == Some(t)
    }
}

fn rules(c: &Comp, name: &str, frame: Frame, end: DateTime<Utc>, budget: &mut i64) -> Vec<RuleDates> {
    let mut out: Vec<RuleDates> = c.props_named(name).take(MAX_RULES).filter_map(|r| RuleDates::new(&r.value, frame, end)).collect();
    out.iter_mut().for_each(|r| r.advance(budget));
    out
}

/// Whether a rule can be expanded for a component starting at `start`.
pub fn usable(rule: &str, start: When) -> bool {
    RuleDates::new(rule, Frame(start), Frame(start).at(start)).is_some()
}

/// A component's start: DTSTART, or a task's DUE when it has none.
pub fn start_of(c: &Comp) -> Option<When> {
    c.prop("DTSTART").and_then(ical::prop_when).or_else(|| c.prop("DUE").and_then(ical::prop_when))
}

/// Every value of a list property, with its TZID.
fn values<'a>(c: &'a Comp, name: &'a str) -> impl Iterator<Item = (&'a str, Option<&'a str>)> + 'a {
    c.props_named(name).flat_map(|p: &Prop| p.value.split(',').map(|v| (v, p.param("TZID"))))
}

pub fn first_rdate(c: &Comp) -> Option<DateTime<Utc>> {
    let frame = Frame(start_of(c)?);
    values(c, "RDATE").filter_map(|(v, tz)| rdate_value(v, tz)).map(|(w, _)| frame.when(frame.at(w)).utc()).min()
}

pub fn rdates(c: &Comp, frame: Frame) -> std::collections::HashSet<DateTime<Utc>> {
    values(c, "RDATE").filter_map(|(v, tz)| rdate_value(v, tz)).map(|(w, _)| frame.at(w)).collect()
}

pub fn exdates(c: &Comp, frame: Frame) -> std::collections::HashSet<DateTime<Utc>> {
    values(c, "EXDATE").filter_map(|(v, tz)| parse_when(v, tz)).map(|w| frame.at(w)).collect()
}

/// The occurrences of a component that may overlap [rs, re), at most `max`.
pub fn occurrences(c: &Comp, rs: DateTime<Utc>, re: DateTime<Utc>, max: usize) -> Expanded {
    let Some(start) = start_of(c) else { return Expanded { found: vec![], complete: true } };
    if c.prop("RRULE").is_none() && c.prop("RDATE").is_none() {
        return Expanded { found: vec![Occurrence { start, length: None }], complete: true };
    }
    let frame = Frame(start);
    let mut added: Vec<(DateTime<Utc>, Option<Duration>)> = values(c, "RDATE").filter_map(|(v, tz)| rdate_value(v, tz)).map(|(w, l)| (frame.at(w), l)).collect();
    let (s0, e0) = span(c, start);
    let reach = added.iter().filter_map(|a| a.1).fold(e0 - s0, |a, b| a.max(b)).max(Duration::zero());
    let lo = rs.checked_sub_signed(reach + Duration::seconds(1)).unwrap_or(DateTime::<Utc>::MIN_UTC).max(ical::min_date_time() - Duration::days(366));
    let hi = re.min(ical::max_date_time());
    // Wall-clock times are within a day of the instants they stand for.
    let (from, to) = match start {
        When::Custom(_, z) => (Utc.from_utc_datetime(&z.local_of(lo)) - Duration::days(1), Utc.from_utc_datetime(&z.local_of(hi)) + Duration::days(1)),
        _ => (lo, hi),
    };
    // DTSTART is the first occurrence, whether or not a rule gives it.
    added.push((frame.at(start), None));
    // A PERIOD goes before a plain RDATE of the same time, so it's kept.
    added.sort_by_key(|(t, l)| (*t, l.is_none()));
    added.dedup_by_key(|a| a.0);
    let mut added = added.into_iter().peekable();
    let mut budget = BUDGET;
    let mut given = rules(c, "RRULE", frame, to, &mut budget);
    let mut left_out = rules(c, "EXRULE", frame, to, &mut budget);
    let excluded = exdates(c, frame);
    let mut out = Expanded { found: vec![], complete: true };
    loop {
        let rule_next = given.iter().filter_map(|r| r.next).min();
        let Some(t) = rule_next.into_iter().chain(added.peek().map(|a| a.0)).min() else { break };
        if t > to {
            break;
        }
        if budget <= 0 {
            out.complete = false;
            break;
        }
        for r in given.iter_mut().filter(|r| r.next == Some(t)) {
            r.advance(&mut budget);
        }
        let length = added.next_if(|a| a.0 == t).and_then(|a| a.1);
        if t < from || excluded.contains(&t) || left_out.iter_mut().any(|r| r.gives(t, &mut budget)) {
            continue;
        }
        let start = frame.when(t);
        if start.utc() < lo || start.utc() > hi {
            continue;
        }
        if out.found.len() >= max {
            out.complete = false;
            break;
        }
        out.found.push(Occurrence { start, length });
    }
    // Out of budget, a rule stops early: what's left isn't known.
    out.complete &= budget > 0;
    out
}

/// Where a time is in a component's recurrence set, RDATEs and EXDATEs aside.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    /// DTSTART, or given by a rule.
    Given,
    /// An EXRULE leaves it out, whatever else gives it.
    LeftOut,
    Outside,
}

/// The place of each of `at` (`Frame::at` times), and whether the budget
/// was enough to say.
pub fn places(c: &Comp, start: When, at: &[DateTime<Utc>]) -> (std::collections::HashMap<DateTime<Utc>, Place>, bool) {
    let frame = Frame(start);
    let first = frame.at(start);
    let mut sorted = at.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    let Some(end) = sorted.last().copied() else { return (Default::default(), true) };
    let end = end.min(ical::max_date_time());
    let mut budget = BUDGET;
    let mut given = rules(c, "RRULE", frame, end, &mut budget);
    let mut left_out = rules(c, "EXRULE", frame, end, &mut budget);
    let mut out = std::collections::HashMap::with_capacity(sorted.len());
    for t in sorted {
        let hit = given.iter_mut().fold(t == first, |hit, r| r.gives(t, &mut budget) || hit);
        let place = match (left_out.iter_mut().any(|r| r.gives(t, &mut budget)), hit) {
            (true, _) => Place::LeftOut,
            (_, true) => Place::Given,
            _ => Place::Outside,
        };
        out.insert(t, place);
    }
    (out, budget > 0)
}

#[cfg(test)]
#[path = "recurrence_tests.rs"]
mod tests;
