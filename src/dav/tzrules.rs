//! A calendar's own time zone definitions (RFC 5545 3.6.5 VTIMEZONE).
//!
//! A TZID refers to the VTIMEZONE of the same object, so when the name
//! alone says nothing (Outlook's "Customized Time Zone", a vendor's own
//! name) or names a Windows zone whose attached rules differ from the IANA
//! zone CLDR maps it to (a custom or outdated Exchange definition), the
//! VTIMEZONE decides. Its observances are evaluated for the years the
//! object uses and matched against every zone chrono-tz knows; the zone
//! with the same offsets stands for the TZID while the object is
//! evaluated ([`with_zones`]). When no zone has those rules, the
//! VTIMEZONE itself is evaluated, exactly, at every instant ([`Exact`]),
//! with the closest zone kept only as the name to show. IANA names are
//! trusted as they are: clients routinely send them with truncated
//! VTIMEZONEs (RFC 7809).
use super::ical::{iana_zone, zone, Comp};
use chrono::{DateTime, Datelike, Duration, NaiveDate, NaiveDateTime, Offset, TimeZone, Utc};
use chrono_tz::Tz;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeSet, HashMap};
use std::rc::Rc;
use std::sync::{LazyLock, Mutex};

/// Most STANDARD/DAYLIGHT observances read from one VTIMEZONE.
const MAX_OBSERVANCES: usize = 64;
/// Most RDATE values read from one observance.
const MAX_RDATES: usize = 256;
/// Most onsets one observance's RRULE yields.
const MAX_RULE_ONSETS: u16 = 600;
/// Most VTIMEZONEs of one object that are resolved.
const MAX_VTIMEZONES: usize = 32;
/// Most years sampled per VTIMEZONE.
const MAX_YEARS: usize = 8;
/// Most samples compared per VTIMEZONE: each is looked up in every zone.
const MAX_SAMPLES: usize = 512;
/// Years outside these aren't sampled: before, offsets were mostly local
/// mean time; after, chrono-tz's tables stop following DST rules (its
/// zones keep their 2099 offset for good).
const FIRST_YEAR: i32 = 1900;
const LAST_YEAR: i32 = 2099;
/// Years of onsets an [`Exact`] zone remembers; emptied when full.
const MAX_CACHED_YEARS: usize = 64;
/// Resolutions remembered (Exchange repeats the same VTIMEZONE in every
/// object); the cache is emptied when full.
const CACHE_CAP: usize = 1024;
/// VTIMEZONEs serialized longer than this aren't cached.
const CACHE_MAX_KEY: usize = 16 * 1024;
/// TZOFFSETFROM/TZOFFSETTO beyond this are invalid.
const MAX_OFFSET: i32 = 24 * 3600;

/// RFC 5545 3.3.14 UTC-OFFSET ("+hhmm", "-hhmmss") in seconds east of UTC.
pub fn parse_offset(s: &str) -> Option<i32> {
    let s = s.trim();
    let (sign, rest) = match s.as_bytes().first()? {
        b'+' => (1, &s[1..]),
        b'-' => (-1, &s[1..]),
        _ => return None,
    };
    if !(rest.len() == 4 || rest.len() == 6) || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let h: i32 = rest[0..2].parse().ok()?;
    let m: i32 = rest[2..4].parse().ok()?;
    let sec: i32 = if rest.len() == 6 { rest[4..6].parse().ok()? } else { 0 };
    if m > 59 || sec > 59 {
        return None;
    }
    let v = sign * (h * 3600 + m * 60 + sec);
    (v.abs() < MAX_OFFSET).then_some(v)
}

/// One STANDARD or DAYLIGHT subcomponent.
struct Observance {
    /// First onset, in the local time in effect before it.
    start: NaiveDateTime,
    from: i32,
    to: i32,
    rrule: Option<String>,
    /// Further onsets: local times, or UTC.
    rdates: Vec<Onset>,
}

#[derive(Clone, Copy)]
enum Onset {
    Local(NaiveDateTime),
    Utc(NaiveDateTime),
}

fn local_time(v: &str) -> Option<Onset> {
    let v = v.trim();
    let v = v.split_once('/').map_or(v, |(a, _)| a);
    if let Some(u) = v.strip_suffix('Z') {
        return NaiveDateTime::parse_from_str(u, "%Y%m%dT%H%M%S").ok().map(Onset::Utc);
    }
    if v.len() == 8 {
        return NaiveDate::parse_from_str(v, "%Y%m%d").ok().and_then(|d| d.and_hms_opt(0, 0, 0)).map(Onset::Local);
    }
    NaiveDateTime::parse_from_str(v, "%Y%m%dT%H%M%S").ok().map(Onset::Local)
}

fn observances(vtz: &Comp) -> Vec<Observance> {
    let mut out = vec![];
    for o in vtz.comps.iter().filter(|c| c.name == "STANDARD" || c.name == "DAYLIGHT").take(MAX_OBSERVANCES) {
        let Some(Onset::Local(start)) = o.prop("DTSTART").and_then(|p| local_time(&p.value)) else { continue };
        let Some(to) = o.prop("TZOFFSETTO").and_then(|p| parse_offset(&p.value)) else { continue };
        let from = o.prop("TZOFFSETFROM").and_then(|p| parse_offset(&p.value)).unwrap_or(to);
        let rdates = o.props_named("RDATE").flat_map(|p| p.value.split(',')).take(MAX_RDATES).filter_map(local_time).collect();
        // Observances recur yearly (RFC 5545 3.6.5); other rules are left
        // out rather than expanded at length.
        let rrule = o.prop("RRULE").map(|p| p.value.clone()).filter(|r| r.is_ascii() && r.split(';').any(|x| x.trim().eq_ignore_ascii_case("FREQ=YEARLY")));
        out.push(Observance { start, from, to, rrule, rdates });
    }
    out
}

/// The `UNTIL` of a rule as written, and the rule with it as a UTC
/// DATE-TIME (what the rrule crate wants beside a UTC DTSTART).
fn normalize_until(rule: &str) -> (Option<NaiveDateTime>, String) {
    let mut until = None;
    let parts: Vec<String> = rule
        .split(';')
        .map(|part| {
            let Some(v) = part.strip_prefix("UNTIL=") else { return part.to_string() };
            let v = v.trim();
            let n = if v.len() == 8 {
                NaiveDate::parse_from_str(v, "%Y%m%d").ok().and_then(|d| d.and_hms_opt(23, 59, 59))
            } else {
                NaiveDateTime::parse_from_str(v.trim_end_matches('Z'), "%Y%m%dT%H%M%S").ok()
            };
            match n {
                Some(n) => {
                    until = Some(n);
                    format!("UNTIL={}Z", n.format("%Y%m%dT%H%M%S"))
                }
                None => part.to_string(),
            }
        })
        .collect();
    (until, parts.join(";"))
}

/// The onsets of `o` up to `end` (UTC) as (UTC instant, offset after),
/// skipping a yearly rule's run-up: an endless rule is expanded from the
/// year before `lo_year`, as its onsets before don't matter.
fn onsets(o: &Observance, lo_year: i32, end: NaiveDateTime) -> Vec<(NaiveDateTime, i32)> {
    let mut out = vec![(o.start - Duration::seconds(o.from as i64), o.to)];
    for r in &o.rdates {
        let t = match *r {
            Onset::Local(n) => n - Duration::seconds(o.from as i64),
            Onset::Utc(n) => n,
        };
        out.push((t, o.to));
    }
    if let Some(rule) = &o.rrule {
        let (until, rule) = normalize_until(rule);
        let mut start = o.start;
        if !rule.contains("COUNT=") {
            // The last onset before the window must be produced: from the
            // year before it, or before UNTIL when the rule ended earlier;
            // a whole number of INTERVALs on, so the rule keeps its years.
            let interval = rule.split(';').find_map(|x| x.strip_prefix("INTERVAL=")).and_then(|v| v.trim().parse::<i32>().ok()).filter(|n| *n > 0).unwrap_or(1);
            let target = (lo_year - 1).min(until.map_or(i32::MAX, |u| u.year() - 1));
            if start.year() < target {
                let target = start.year() + (target - start.year()) / interval * interval;
                if let Some(s) = start.with_year(target) {
                    start = s;
                }
            }
        }
        let text = format!("DTSTART:{}Z\nRRULE:{rule}", start.format("%Y%m%dT%H%M%S"));
        if let Ok(set) = text.parse::<rrule::RRuleSet>() {
            let utc = rrule::Tz::Tz(chrono_tz::UTC);
            let before = utc.from_utc_datetime(&(end + Duration::seconds(o.from as i64)));
            // (The rrule crate yields DTSTART only where it fits the rule, so
            // a moved one adds no onset.)
            for d in set.before(before).all(MAX_RULE_ONSETS).dates {
                // The wall-clock onset, in the offset before it.
                out.push((d.naive_utc() - Duration::seconds(o.from as i64), o.to));
            }
        }
    }
    out.retain(|(t, _)| *t <= end);
    out
}

/// A VTIMEZONE's offsets over some years.
struct Rules {
    /// (UTC seconds, offset from then on), sorted.
    onsets: Vec<(i64, i32)>,
    /// The offset before the first onset.
    first: i32,
}

impl Rules {
    #[cfg(test)]
    fn new(vtz: &Comp, lo: i32, hi: i32) -> Option<Rules> {
        Rules::of(&observances(vtz), lo, hi)
    }

    /// The onsets through `hi` that decide the offsets from `lo` on.
    fn of(obs: &[Observance], lo: i32, hi: i32) -> Option<Rules> {
        let end = NaiveDate::from_ymd_opt(hi + 1, 1, 3)?.and_hms_opt(0, 0, 0)?;
        let mut all: Vec<(NaiveDateTime, i32, i32)> = vec![];
        for o in obs {
            all.extend(onsets(o, lo, end).into_iter().map(|(t, to)| (t, to, o.from)));
        }
        all.sort_by_key(|(t, _, _)| *t);
        let first = all.first()?.2;
        Some(Rules { onsets: all.iter().map(|(t, to, _)| (t.and_utc().timestamp(), *to)).collect(), first })
    }

    fn offset_at(&self, t: i64) -> i32 {
        match self.onsets.partition_point(|(o, _)| *o <= t) {
            0 => self.first,
            i => self.onsets[i - 1].1,
        }
    }

    /// (instant, offset) pairs to compare zones by: twice a month, and a
    /// day either side of each change, in each year.
    fn samples(&self, years: &[i32]) -> Vec<(i64, i32)> {
        let mut out = vec![];
        for &y in years {
            for m in 1..=12 {
                for d in [1, 15] {
                    if let Some(t) = NaiveDate::from_ymd_opt(y, m, d).and_then(|x| x.and_hms_opt(12, 0, 0)) {
                        let t = t.and_utc().timestamp();
                        out.push((t, self.offset_at(t)));
                    }
                }
            }
            let (lo, hi) = (year_start(y), year_start(y + 1));
            for &(o, _) in self.onsets.iter().filter(|(o, _)| *o >= lo && *o < hi) {
                for t in [o - 26 * 3600, o + 26 * 3600] {
                    if out.len() >= MAX_SAMPLES {
                        return out;
                    }
                    out.push((t, self.offset_at(t)));
                }
            }
        }
        out.truncate(MAX_SAMPLES);
        out
    }
}

fn year_start(y: i32) -> i64 {
    NaiveDate::from_ymd_opt(y, 1, 1).and_then(|d| d.and_hms_opt(0, 0, 0)).map_or(0, |n| n.and_utc().timestamp())
}

fn offset_of(tz: Tz, t: i64) -> Option<i32> {
    let at = DateTime::<Utc>::from_timestamp(t, 0)?;
    Some(tz.offset_from_utc_datetime(&at.naive_utc()).fix().local_minus_utc())
}

/// How far `tz` is from the samples: the sum of the offset differences in
/// seconds, 0 when it agrees with every one.
fn error(tz: Tz, samples: &[(i64, i32)]) -> i64 {
    samples.iter().map(|(t, off)| offset_of(tz, *t).map_or(MAX_OFFSET as i64, |o| (o as i64 - *off as i64).abs())).sum()
}

/// Zones tried, in order: the Windows table's (canonical, and what Outlook
/// and Exchange mean), then every other zone chrono-tz knows.
static CANDIDATES: LazyLock<Vec<Tz>> = LazyLock::new(|| {
    let mut out: Vec<Tz> = vec![];
    for (_, z) in super::ical::WINDOWS_ZONES {
        if !out.contains(z) {
            out.push(*z);
        }
    }
    for z in chrono_tz::TZ_VARIANTS.iter() {
        if !out.contains(z) {
            out.push(*z);
        }
    }
    out
});

/// What a VTIMEZONE's rules come to.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Match {
    /// This zone has the same offsets in the years looked at.
    Zone(Tz),
    /// No zone has: the VTIMEZONE is evaluated itself; this zone, the
    /// closest (or its Windows name's), only names it.
    Rules(Tz),
}

impl Match {
    /// The zone to name it by.
    pub fn zone(self) -> Tz {
        match self {
            Match::Zone(z) | Match::Rules(z) => z,
        }
    }
}

/// Every zone chrono-tz knows, the Windows table's first.
pub fn candidates() -> &'static [Tz] {
    &CANDIDATES
}

static CACHE: LazyLock<Mutex<HashMap<String, Option<Match>>>> = LazyLock::new(|| Mutex::new(HashMap::new()));

/// The years to sample: those given, in range, at most [`MAX_YEARS`] (the
/// earliest and the latest kept), else this year and the next.
fn sample_years(years: &[i32]) -> Vec<i32> {
    let set: BTreeSet<i32> = years.iter().map(|y| (*y).clamp(FIRST_YEAR, LAST_YEAR)).collect();
    let mut v: Vec<i32> = set.into_iter().collect();
    if v.is_empty() {
        let now = Utc::now().year().clamp(FIRST_YEAR, LAST_YEAR - 1);
        v = vec![now, now + 1];
    }
    if v.len() > MAX_YEARS {
        let tail = v.split_off(v.len() - MAX_YEARS / 2);
        v.truncate(MAX_YEARS - tail.len());
        v.extend(tail);
    }
    v
}

/// The IANA zone a VTIMEZONE stands for in the given years, or names it
/// by when no zone has its rules ([`vtimezone_match`]).
pub fn vtimezone_zone(vtz: &Comp, years: &[i32]) -> Option<Tz> {
    vtimezone_match(vtz, years).map(Match::zone)
}

/// What a VTIMEZONE stands for in the given years: its TZID or
/// X-LIC-LOCATION when an IANA name; else the zone whose offsets its
/// observances match, the Windows mapping of its name winning ties; else
/// its own rules, named by that mapping or the closest zone. Without
/// readable observances, the mapping of its name.
pub fn vtimezone_match(vtz: &Comp, years: &[i32]) -> Option<Match> {
    let id = vtz.prop("TZID").map(|p| p.value.as_str()).unwrap_or("");
    if let Some(z) = iana_zone(id) {
        return Some(Match::Zone(z));
    }
    let lic = vtz.prop("X-LIC-LOCATION").map(|p| p.value.as_str());
    if let Some(z) = lic.and_then(iana_zone) {
        return Some(Match::Zone(z));
    }
    let named = zone(id).or_else(|| lic.and_then(zone));
    let years = sample_years(years);
    let key = format!("{years:?}\n{}", super::ical::serialize(vtz));
    if key.len() <= CACHE_MAX_KEY {
        if let Some(hit) = CACHE.lock().ok().and_then(|c| c.get(&key).copied()) {
            return hit;
        }
    }
    let found = match_rules(vtz, &years, named);
    if key.len() <= CACHE_MAX_KEY {
        if let Ok(mut c) = CACHE.lock() {
            if c.len() >= CACHE_CAP {
                c.clear();
            }
            c.insert(key, found);
        }
    }
    found
}

fn match_rules(vtz: &Comp, years: &[i32], named: Option<Tz>) -> Option<Match> {
    let (lo, hi) = (*years.first()?, *years.last()?);
    let Some(rules) = Rules::of(&observances(vtz), lo, hi) else { return named.map(Match::Zone) };
    let samples = rules.samples(years);
    if samples.is_empty() {
        return named.map(Match::Zone);
    }
    if named.is_some_and(|z| error(z, &samples) == 0) {
        return named.map(Match::Zone);
    }
    let mut best: Option<(Tz, i64)> = None;
    for &z in CANDIDATES.iter() {
        let e = error(z, &samples);
        if e == 0 {
            return Some(Match::Zone(z));
        }
        if best.is_none_or(|b| e < b.1) {
            best = Some((z, e));
        }
    }
    // Rules no zone has: evaluated as they are, named by the Windows
    // mapping or else the closest zone (the least offset difference).
    named.or(best.map(|b| b.0)).map(Match::Rules)
}

/// A VTIMEZONE evaluated at any instant, for the rules no zone has. The
/// onsets of each year are worked out once (with the years either side,
/// which decide its first offset) and remembered.
pub struct Exact {
    obs: Vec<Observance>,
    years: RefCell<HashMap<i32, Rc<Rules>>>,
}

impl Exact {
    pub fn new(vtz: &Comp) -> Option<Exact> {
        let obs = observances(vtz);
        (!obs.is_empty()).then(|| Exact { obs, years: RefCell::new(HashMap::new()) })
    }

    fn rules(&self, year: i32) -> Option<Rc<Rules>> {
        if let Some(r) = self.years.borrow().get(&year) {
            return Some(r.clone());
        }
        let r = Rc::new(Rules::of(&self.obs, year - 1, year + 1)?);
        let mut cache = self.years.borrow_mut();
        if cache.len() >= MAX_CACHED_YEARS {
            cache.clear();
        }
        cache.insert(year, r.clone());
        Some(r)
    }

    /// The offset in seconds east of UTC at `t` (UTC seconds).
    pub fn offset_at(&self, t: i64) -> Option<i32> {
        let year = DateTime::<Utc>::from_timestamp(t, 0)?.year();
        Some(self.rules(year)?.offset_at(t))
    }

    /// The instant of a local time. Where it happens twice (clocks going
    /// back), the first; where it doesn't happen (clocks going forward),
    /// read with the offset before the change (RFC 5545 3.3.5).
    pub fn to_utc(&self, local: NaiveDateTime) -> Option<DateTime<Utc>> {
        let base = local.and_utc().timestamp();
        let mut offsets: Vec<i32> = [base - 86_400, base, base + 86_400].iter().filter_map(|t| self.offset_at(*t)).collect();
        offsets.dedup();
        let valid = offsets.iter().map(|o| base - *o as i64).filter(|u| self.offset_at(*u).is_some_and(|o| base - o as i64 == *u)).min();
        let u = match valid {
            Some(u) => u,
            None => base - self.offset_at(base - 86_400)? as i64,
        };
        DateTime::<Utc>::from_timestamp(u, 0)
    }

    /// The local time at an instant.
    pub fn local_of(&self, t: DateTime<Utc>) -> Option<NaiveDateTime> {
        Some(t.naive_utc() + Duration::seconds(self.offset_at(t.timestamp())? as i64))
    }
}

/// How a TZID of the calendar being evaluated reads.
#[derive(Clone)]
enum Resolved {
    Zone(Tz),
    Rules(Rc<Exact>, Tz),
}

impl Resolved {
    fn zone(&self) -> Tz {
        match self {
            Resolved::Zone(z) | Resolved::Rules(_, z) => *z,
        }
    }
}

/// The years `tzid` is used in within `cal` (and the next, as rules recur),
/// and this year; when a rule using it has no end, years ahead too; none
/// when nothing uses it.
fn years_of(cal: &Comp, tzid: &str) -> Vec<i32> {
    fn walk(c: &Comp, tzid: &str, out: &mut BTreeSet<i32>, endless: &mut bool) {
        let mut used = false;
        for p in &c.props {
            if p.param("TZID").is_some_and(|t| t.trim().trim_matches('"') == tzid) {
                used = true;
                for v in p.value.split(',') {
                    if let Some(y) = v.trim().get(..4).and_then(|y| y.parse::<i32>().ok()) {
                        out.insert(y);
                        out.insert(y + 1);
                    }
                }
            }
        }
        if used && c.props_named("RRULE").any(|r| !r.value.contains("UNTIL") && !r.value.contains("COUNT")) {
            *endless = true;
        }
        for s in c.comps.iter().filter(|s| s.name != "VTIMEZONE") {
            walk(s, tzid, out, endless);
        }
    }
    let mut out = BTreeSet::new();
    let mut endless = false;
    walk(cal, tzid, &mut out, &mut endless);
    if out.is_empty() {
        return vec![];
    }
    let now = Utc::now().year();
    out.insert(now);
    if endless {
        out.extend([now + 5, now + 15, now + 30]);
    }
    out.into_iter().collect()
}

/// How each TZID of `cal` that its VTIMEZONE resolves differently from
/// its name ([`zone`]) reads.
fn resolutions(cal: &Comp) -> Vec<(String, Resolved)> {
    let mut out: Vec<(String, Resolved)> = vec![];
    for vtz in cal.comps.iter().filter(|c| c.name == "VTIMEZONE").take(MAX_VTIMEZONES) {
        let Some(id) = vtz.prop("TZID").map(|p| p.value.trim().trim_matches('"')) else { continue };
        // IANA names are taken as they are, whatever the VTIMEZONE says.
        if id.is_empty() || iana_zone(id).is_some() || out.iter().any(|(t, _)| t == id) {
            continue;
        }
        // A VTIMEZONE nothing refers to changes nothing.
        let years = years_of(cal, id);
        if years.is_empty() {
            continue;
        }
        match vtimezone_match(vtz, &years) {
            Some(Match::Zone(z)) if zone(id) != Some(z) => out.push((id.to_string(), Resolved::Zone(z))),
            Some(Match::Rules(z)) => match Exact::new(vtz) {
                Some(e) => out.push((id.to_string(), Resolved::Rules(Rc::new(e), z))),
                None if zone(id) != Some(z) => out.push((id.to_string(), Resolved::Zone(z))),
                None => {}
            },
            _ => {}
        }
    }
    out
}

/// The TZIDs of `cal` its VTIMEZONEs resolve differently from their names
/// ([`zone`]), with the zone each stands for or is named by.
pub fn overrides(cal: &Comp) -> Vec<(String, Tz)> {
    resolutions(cal).into_iter().map(|(id, r)| (id, r.zone())).collect()
}

/// One calendar being evaluated: its address, a number no other context
/// on this thread has had, and its TZIDs.
struct Frame {
    id: u32,
    cal: usize,
    zones: Vec<(String, Resolved)>,
}

thread_local! {
    /// The calendars being evaluated on this thread, innermost last.
    static STACK: RefCell<Vec<Frame>> = const { RefCell::new(Vec::new()) };
    static NEXT_ID: Cell<u32> = const { Cell::new(0) };
}

/// Leaves the context, even if the evaluation panics.
struct Pop(usize);

impl Drop for Pop {
    fn drop(&mut self) {
        STACK.with(|s| s.borrow_mut().truncate(self.0));
    }
}

/// Run `f` with the TZIDs of `cal` resolved by its VTIMEZONEs. Evaluation
/// is synchronous, so the context can't leak across an await; a call for
/// the calendar already in effect reuses it.
pub fn with_zones<R>(cal: &Comp, f: impl FnOnce() -> R) -> R {
    let addr = cal as *const Comp as usize;
    if STACK.with(|s| s.borrow().last().is_some_and(|fr| fr.cal == addr)) {
        return f();
    }
    let zones = resolutions(cal);
    let id = NEXT_ID.with(|n| {
        let v = n.get().wrapping_add(1);
        n.set(v);
        v
    });
    let depth = STACK.with(|s| {
        let mut s = s.borrow_mut();
        s.push(Frame { id, cal: addr, zones });
        s.len() - 1
    });
    let _pop = Pop(depth);
    f()
}

/// A TZID evaluated by its VTIMEZONE's own rules: the context it was read
/// in, its place there, and the zone that names it (and stands in for the
/// rules once that context has ended).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ZoneRef {
    frame: u32,
    index: u16,
    approx: Tz,
}

impl ZoneRef {
    /// The IANA zone that names these rules (JSCalendar `timeZone`).
    pub fn zone(&self) -> Tz {
        self.approx
    }

    fn exact(&self) -> Option<Rc<Exact>> {
        STACK.with(|s| {
            let s = s.borrow();
            let frame = s.iter().rev().find(|f| f.id == self.frame)?;
            match &frame.zones.get(self.index as usize)?.1 {
                Resolved::Rules(e, _) => Some(e.clone()),
                Resolved::Zone(_) => None,
            }
        })
    }

    /// The instant of a local time in these rules.
    pub fn to_utc(&self, local: NaiveDateTime) -> DateTime<Utc> {
        self.exact()
            .and_then(|e| e.to_utc(local))
            .or_else(|| self.approx.from_local_datetime(&local).earliest().map(|t| t.with_timezone(&Utc)))
            .unwrap_or_else(|| Utc.from_utc_datetime(&local))
    }

    /// The local time at an instant in these rules.
    pub fn local_of(&self, t: DateTime<Utc>) -> NaiveDateTime {
        self.exact().and_then(|e| e.local_of(t)).unwrap_or_else(|| t.with_timezone(&self.approx).naive_local())
    }
}

/// How the calendar being evaluated reads a TZID its VTIMEZONE overrides.
pub enum ContextZone {
    Zone(Tz),
    Rules(ZoneRef),
}

/// How the calendar being evaluated reads `tzid`, if its VTIMEZONE
/// overrides the name.
pub fn context_resolve(tzid: &str) -> Option<ContextZone> {
    let t = tzid.trim().trim_matches('"');
    STACK.with(|s| {
        let s = s.borrow();
        let frame = s.last()?;
        let (i, (_, r)) = frame.zones.iter().enumerate().find(|(_, (id, _))| id == t)?;
        Some(match r {
            Resolved::Zone(z) => ContextZone::Zone(*z),
            Resolved::Rules(_, z) => ContextZone::Rules(ZoneRef { frame: frame.id, index: i as u16, approx: *z }),
        })
    })
}

/// The zone the calendar being evaluated gives `tzid` (or names its rules
/// by), if its VTIMEZONE overrides the name.
pub fn context_zone(tzid: &str) -> Option<Tz> {
    context_resolve(tzid).map(|c| match c {
        ContextZone::Zone(z) => z,
        ContextZone::Rules(r) => r.zone(),
    })
}

#[cfg(test)]
#[path = "tzrules_tests.rs"]
mod tzrules_tests;
