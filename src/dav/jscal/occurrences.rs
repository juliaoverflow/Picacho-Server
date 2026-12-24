//! The occurrences of a repeating event or task, each as an object of its
//! own: which there are in a stretch of time, one with its override in
//! place, and a change to one as the override it becomes (RFC 8984 4.3.5,
//! draft-ietf-jmap-calendars 5.7, 5.9 and 5.11).
use super::*;

/// A stretch of time, as instants and as wall-clock times written as if
/// UTC: all-day and floating events are on whichever clock is asked about.
#[derive(Debug, Clone, Copy)]
pub struct Window {
    pub instants: (Utc, Utc),
    pub local: (Utc, Utc),
}

fn is_floating(w: When) -> bool {
    matches!(w, When::Date(_) | When::Local(_, None))
}

impl Window {
    /// The range `c` is compared with.
    pub fn of(&self, c: &Comp) -> (Utc, Utc) {
        if recurrence::start_of(c).is_some_and(is_floating) { self.local } else { self.instants }
    }
}

pub struct Occurrence {
    /// Its recurrence id: a LocalDateTime in the series' zone.
    pub id: String,
    pub start: When,
    /// Whether it has an override of its own.
    pub changed: bool,
}

/// The occurrences can't be worked out: a rule that can't be used, or more
/// of them than asked for.
#[derive(Debug)]
pub struct Unknown;

struct Series<'a> {
    master: &'a Comp,
    frame: Frame,
    zone: Option<String>,
    /// The changed occurrences, by their time in the series.
    changed: HashMap<Utc, &'a Comp>,
}

impl<'a> Series<'a> {
    /// None: `cal` doesn't repeat (single occurrences someone is invited to
    /// have no series here).
    fn of(cal: &'a Comp) -> Option<Series<'a>> {
        let objs = || cal.comps.iter().filter(|c| c.name == "VEVENT" || c.name == "VTODO");
        let master = objs().find(|c| c.prop("RECURRENCE-ID").is_none())?;
        let start = recurrence::start_of(master)?;
        let frame = Frame(start);
        let changed: HashMap<Utc, &Comp> = objs().filter_map(|c| Some((frame.at(ical::prop_when(c.prop("RECURRENCE-ID")?)?), c))).collect();
        (master.prop("RRULE").is_some() || master.prop("RDATE").is_some() || !changed.is_empty()).then(|| Series { master, frame, zone: local_of(start).1, changed })
    }

    fn usable(&self) -> bool {
        self.master.props_named("RRULE").count() <= recurrence::MAX_RULES && self.master.props_named("RRULE").all(|r| recurrence::usable(&r.value, self.frame.0))
    }

    fn id(&self, t: Utc) -> String {
        override_key(self.frame.when(t), self.zone.as_deref())
    }

    /// The time in the series `id` names, if it's written as `id` does.
    fn time(&self, id: &str) -> Option<Utc> {
        let zone = written_zone(self.master, self.zone.as_deref());
        let rid = when_prop("RECURRENCE-ID", &written_local(id, zone.as_deref()), zone.as_deref(), self.frame.0.is_date())?;
        let t = self.frame.at(ical::prop_when(&rid)?);
        (self.id(t) == id).then_some(t)
    }
}

/// The occurrences of `cal` in a window, at most `max`; None when it
/// doesn't repeat.
pub fn occurrences(cal: &Comp, window: &Window, max: usize) -> Result<Option<Vec<Occurrence>>, Unknown> {
    ical::with_zones(cal, || {
        let Some(s) = Series::of(cal) else { return Ok(None) };
        if !s.usable() {
            return Err(Unknown);
        }
        let (rs, re) = window.of(s.master);
        // The changed ones may be among those found.
        let found = recurrence::occurrences(s.master, rs, re, max.saturating_add(s.changed.len()));
        if !found.complete {
            return Err(Unknown);
        }
        let (from, to) = ical::span(s.master, s.frame.0);
        let mut out = vec![];
        for o in found.found {
            let t = s.frame.at(o.start);
            let start = o.start.utc();
            if !s.changed.contains_key(&t) && ical::overlaps(start, start + o.length.unwrap_or(to - from), rs, re) {
                out.push(Occurrence { id: s.id(t), start: o.start, changed: false });
            }
        }
        for (t, c) in &s.changed {
            let start = recurrence::start_of(c).unwrap_or_else(|| s.frame.when(*t));
            let ((from, to), (rs, re)) = (ical::span(c, start), window.of(c));
            if ical::overlaps(from, to, rs, re) {
                out.push(Occurrence { id: s.id(*t), start, changed: true });
            }
        }
        // Clocks going back give two times one LocalDateTime.
        let mut seen = HashSet::new();
        out.retain(|o| seen.insert(o.id.clone()));
        if out.len() > max { Err(Unknown) } else { Ok(Some(out)) }
    })
}

/// Which of `ids` are recurrence ids of `cal`.
pub fn known<'i>(cal: &Comp, ids: &[&'i str]) -> HashSet<&'i str> {
    ical::with_zones(cal, || {
        let Some(s) = Series::of(cal).filter(Series::usable) else { return HashSet::new() };
        let times: Vec<(&str, Utc)> = ids.iter().filter_map(|id| Some((*id, s.time(id)?))).collect();
        let (places, sure) = recurrence::places(s.master, s.frame.0, &times.iter().map(|t| t.1).collect::<Vec<_>>());
        let (added, excluded) = (recurrence::rdates(s.master, s.frame), recurrence::exdates(s.master, s.frame));
        let is = |t: &Utc| {
            let given = match places.get(t) {
                Some(Place::Given) => true,
                Some(Place::Outside) => added.contains(t),
                _ => false,
            };
            s.changed.contains_key(t) || (sure && given && !excluded.contains(t))
        };
        times.into_iter().filter(|(_, t)| is(t)).map(|(id, _)| id).collect()
    })
}

/// What says how a series repeats, which its occurrences don't have.
pub const OF_SERIES: [&str; 4] = ["recurrenceRule", "recurrenceRules", "excludedRecurrenceRules", "recurrenceOverrides"];

/// Whether an occurrence can't have its own value of a property.
pub fn is_the_series_own(key: &str) -> bool {
    NOT_IN_OVERRIDES.contains(&key)
}

/// The occurrence `id` of the series `o`, with its override in place.
pub fn occurrence(o: &Map<String, Value>, id: &str) -> Result<Map<String, Value>, String> {
    let none = Map::new();
    resolved(o, id, o.get("recurrenceOverrides").and_then(|v| v.get(id)).and_then(Value::as_object).unwrap_or(&none))
}

/// An occurrence no override changes.
pub fn plain_occurrence(o: &Map<String, Value>, id: &str) -> Result<Map<String, Value>, String> {
    resolved(o, id, &Map::new())
}

fn resolved(o: &Map<String, Value>, id: &str, patch: &Map<String, Value>) -> Result<Map<String, Value>, String> {
    let anchor = if o.contains_key("start") { "start" } else { "due" };
    let own = override_props(o, id, anchor, patch)?;
    let mut out: Map<String, Value> = o.iter().filter(|(k, _)| !OF_SERIES.contains(&k.as_str())).map(|(k, v)| (k.clone(), v.clone())).collect();
    for (k, v) in own {
        // (`timeZone` null is a floating time.)
        if v.is_null() && k != "timeZone" {
            out.remove(&k);
        } else {
            out.insert(k, v);
        }
    }
    out.insert("recurrenceId".into(), json!(id));
    out.insert("recurrenceIdTimeZone".into(), o.get("timeZone").cloned().unwrap_or(Value::Null));
    Ok(out)
}

/// The override that makes occurrence `id` of `o` into `wanted`: what
/// differs from the series, and null for what it doesn't have.
pub fn override_of(o: &Map<String, Value>, id: &str, wanted: &Map<String, Value>) -> Result<Map<String, Value>, String> {
    let plain = plain_occurrence(o, id)?;
    let keys: std::collections::BTreeSet<&String> = plain.keys().chain(wanted.keys()).filter(|k| !is_the_series_own(k)).collect();
    let value = |m: &Map<String, Value>, k: &String| m.get(k).cloned().unwrap_or(Value::Null);
    Ok(keys.into_iter().filter(|k| value(&plain, k) != value(wanted, k)).map(|k| (k.clone(), value(wanted, k))).collect())
}

#[cfg(test)]
#[path = "occurrences_tests.rs"]
mod occurrences_tests;
