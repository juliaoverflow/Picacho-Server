//! Occurrences of repeating events as CalendarEvents of their own
//! (draft-ietf-jmap-calendars 5.11): CalendarEvent/query lists them with
//! `expandRecurrences`, /get reads and /set changes them by the ids it gave,
//! `v<event>-<recurrence id>`. What's stored is still the one series, and
//! only its id is in /changes.
use super::*;
use crate::dav::jscal::occurrences::{self, Window};
use crate::time::{days, parse_ical, parse_rfc3339, Tz, Utc};
use jiff::civil::DateTime;
use std::cmp::Ordering;
use std::collections::HashSet;

/// The session's `maxExpandedQueryDuration`.
const MAX_DURATION_DAYS: i64 = 400;
/// Most occurrences one query may find, over all pages.
const MAX_FOUND: usize = 50_000;

const LOCAL: &str = "%Y-%m-%dT%H:%M:%S";

/// An occurrence's id: an RFC 8620 1.2 Id, so without the colons.
fn id_of(event: i64, recurrence_id: &str) -> String {
    format!("v{event}-{}", recurrence_id.replace(['-', ':'], ""))
}

/// The event and recurrence id an occurrence's id names.
pub(super) fn parse_id(id: &str) -> Option<(i64, String)> {
    let (event, at) = id.strip_prefix('v')?.split_once('-')?;
    let at = parse_ical(at)?.strftime(LOCAL).to_string();
    let event = event.parse().ok()?;
    (id_of(event, &at) == id).then_some((event, at))
}

pub(super) fn wanted(kind: Kind, args: &Value) -> bool {
    kind == Kind::Event && args.get("expandRecurrences").and_then(|v| v.as_bool()).unwrap_or(false)
}

fn zone_arg(args: &Value) -> Result<Tz, MethodError> {
    match args.get("timeZone") {
        None | Some(Value::Null) => Tz::named("Etc/UTC"),
        Some(z) => z.as_str().and_then(Tz::named),
    }
    .ok_or_else(|| MethodError::invalid("timeZone isn't an IANA time zone"))
}

/// The time a filter asks about, its LocalDateTimes in the `timeZone`
/// argument. A bound that isn't there, or can't be read, is None.
fn bounds(args: &Value, filter: &Value) -> Result<[Option<(Utc, Utc)>; 2], MethodError> {
    let zone = zone_arg(args)?;
    Ok(["after", "before"].map(|k| {
        let s = filter.get(k)?.as_str()?;
        if let Some(t) = parse_rfc3339(s) {
            return Some((t, zone.local(t).into()));
        }
        let local = DateTime::strptime(LOCAL, s).ok()?;
        Some((zone.utc(local), local.into()))
    }))
}

pub(super) fn window(args: &Value, filter: &Value) -> Result<Option<Window>, MethodError> {
    let [after, before] = bounds(args, filter)?;
    if after.is_none() && before.is_none() {
        return Ok(None);
    }
    let (after, before) = (after.unwrap_or((Utc::MIN, Utc::MIN)), before.unwrap_or((Utc::MAX, Utc::MAX)));
    Ok(Some(Window { instants: (after.0, before.0), local: (after.1, before.1) }))
}

/// Whether an object's stored bounds leave it out of a window.
pub(super) fn is_outside(n: &Node, w: &Window) -> bool {
    let (from, to) = (w.instants.0.min(w.local.0), w.instants.1.max(w.local.1));
    n.dtstart.is_some_and(|s| s >= to.timestamp()) || n.dtend.is_some_and(|e| e <= from.timestamp())
}

struct Hit {
    id: String,
    start: Utc,
    uid: String,
    recurrence_id: String,
    created: i64,
    updated: i64,
}

type Compare = fn(&Hit, &Hit) -> Ordering;

fn sorting(args: &Value) -> Result<Vec<(Compare, bool)>, MethodError> {
    let sort = args.get("sort").and_then(|v| v.as_array()).map(Vec::as_slice).unwrap_or_default();
    sort.iter()
        .map(|s| {
            let by: Compare = match s["property"].as_str().unwrap_or("") {
                "start" => |a, b| a.start.cmp(&b.start),
                "uid" => |a, b| a.uid.cmp(&b.uid),
                "recurrenceId" => |a, b| a.recurrence_id.cmp(&b.recurrence_id),
                "created" => |a, b| a.created.cmp(&b.created),
                "updated" => |a, b| a.updated.cmp(&b.updated),
                other => return Err(MethodError("unsupportedSort", format!("Can't sort by {other}"))),
            };
            Ok((by, s["isAscending"].as_bool().unwrap_or(true)))
        })
        .collect()
}

/// The ids of the events and occurrences an expanded query finds, in order.
pub(super) async fn run_query(ctx: &Ctx, args: &Value) -> Result<Vec<String>, MethodError> {
    let filter = args.get("filter").cloned().unwrap_or(Value::Null);
    if filter.get("operator").is_some() {
        return Err(MethodError::invalid("expandRecurrences takes one FilterCondition"));
    }
    let [Some(after), Some(before)] = bounds(args, &filter)? else {
        return Err(MethodError::invalid("expandRecurrences needs after and before"));
    };
    if before.1 - after.1 > days(MAX_DURATION_DAYS) {
        return Err(MethodError("expandDurationTooLarge", format!("At most {MAX_DURATION_DAYS} days between after and before")));
    }
    let (zone, sort) = (zone_arg(args)?, sorting(args)?);
    let window = Window { instants: (after.0, before.0), local: (after.1, before.1) };
    let p = principal(ctx).await?;
    let mut hits: Vec<Hit> = vec![];
    for (c, n) in objects(ctx, &p, Kind::Event).await? {
        if is_outside(&n, &window) {
            continue;
        }
        let Ok(text) = store::read(&ctx.state, &n).await else { continue };
        let Ok(cal) = ical::parse(&text) else { continue };
        let Some(o) = object_json(ctx, Kind::Event, &c, &n).await else { continue };
        let instant = |w: ical::When| match w {
            ical::When::Date(d) => zone.utc(d.at(0, 0, 0, 0)),
            ical::When::Local(t, None) => zone.utc(t),
            w => w.utc(),
        };
        let mut hit = |id: String, recurrence_id: String, start: Utc| {
            let uid = o.get("uid").and_then(|u| u.as_str()).unwrap_or("").to_string();
            hits.push(Hit { id, start, uid, recurrence_id, created: n.created_at, updated: n.updated_at });
            hits.len() <= MAX_FOUND
        };
        // All but the changed ones match alike, whatever their times.
        let plain = || matches(&occurrences::plain_occurrence(&o, "").unwrap_or_default(), &filter, ctx);
        let changed = |id: &str| matches(&occurrences::occurrence(&o, id).unwrap_or_default(), &filter, ctx);
        match occurrences::occurrences(&cal, &window, MAX_FOUND) {
            Ok(Some(found)) => {
                let plain = plain()?;
                for x in found {
                    if (if x.changed { changed(&x.id)? } else { plain }) && !hit(id_of(n.resource_id, &x.id), x.id, instant(x.start)) {
                        return Err(too_many());
                    }
                }
            }
            Ok(None) => {
                let there = cal.comps.iter().filter(|x| matches!(x.name.as_str(), "VEVENT" | "VTODO")).find(|x| {
                    let (from, to) = window.of(x);
                    ical::in_range(&cal, x, from, to)
                });
                let Some(there) = there else { continue };
                if !matches(&o, &filter, ctx)? {
                    continue;
                }
                let start = ical::with_zones(&cal, || crate::dav::recurrence::start_of(there)).map_or(Utc::MIN, instant);
                if !hit(format!("v{}", n.resource_id), String::new(), start) {
                    return Err(too_many());
                }
            }
            Err(occurrences::Unknown) => {
                let mut could = plain()?;
                for id in o.get("recurrenceOverrides").and_then(|v| v.as_object()).into_iter().flat_map(|m| m.keys()) {
                    could = could || changed(id)?;
                }
                if could {
                    return Err(MethodError("cannotCalculateOccurrences", format!("Can't list the occurrences of v{}", n.resource_id)));
                }
            }
        }
    }
    hits.sort_by(|a, b| {
        let by = sort.iter().map(|(by, ascending)| if *ascending { by(a, b) } else { by(b, a) });
        by.fold(Ordering::Equal, Ordering::then).then(a.start.cmp(&b.start)).then_with(|| a.id.cmp(&b.id))
    });
    Ok(hits.into_iter().map(|h| h.id).collect())
}

fn too_many() -> MethodError {
    MethodError("cannotCalculateOccurrences", format!("More than {MAX_FOUND} occurrences. Ask for a shorter time."))
}

/// The occurrences among `ids`, as CalendarEvents. Those of `asked` that an
/// occurrence can't have are null.
pub(super) async fn fetch(ctx: &Ctx, objs: &[(Vec<i64>, Node)], ids: &[String], asked: Option<&[String]>) -> HashMap<String, Map<String, Value>> {
    let mut wanted: HashMap<i64, Vec<String>> = HashMap::new();
    for (event, at) in ids.iter().filter_map(|id| parse_id(id)) {
        wanted.entry(event).or_default().push(at);
    }
    let mut out = HashMap::new();
    if wanted.is_empty() {
        return out;
    }
    for (c, n) in objs {
        let Some(at) = wanted.get(&n.resource_id) else { continue };
        let Some((o, known)) = series(ctx, c, n, at).await else { continue };
        for at in at.iter().filter(|a| known.contains(*a)) {
            let Ok(mut x) = view(&o, n.resource_id, at) else { continue };
            for k in occurrences::OF_SERIES.iter().filter(|k| asked.is_some_and(|a| a.iter().any(|p| p == *k))) {
                x.insert((*k).into(), Value::Null);
            }
            out.insert(id_of(n.resource_id, at), x);
        }
    }
    out
}

/// An event as JSON, and which of the recurrence ids `at` it has.
async fn series(ctx: &Ctx, colls: &[i64], n: &Node, at: &[String]) -> Option<(Map<String, Value>, HashSet<String>)> {
    let cal = ical::parse(&store::read(&ctx.state, n).await.ok()?).ok()?;
    let known = occurrences::known(&cal, &at.iter().map(String::as_str).collect::<Vec<_>>()).into_iter().map(String::from).collect();
    Some((object_json(ctx, Kind::Event, colls, n).await?, known))
}

fn view(o: &Map<String, Value>, event: i64, at: &str) -> Result<Map<String, Value>, String> {
    let mut x = occurrences::occurrence(o, at)?;
    x.insert("id".into(), json!(id_of(event, at)));
    x.insert("baseEventId".into(), json!(format!("v{event}")));
    // The stored file is the whole series.
    x.remove("blobId");
    Ok(x)
}

/// The fields an occurrence has for itself, as a new event's.
pub(super) fn as_an_event(mut x: Map<String, Value>) -> Map<String, Value> {
    for k in ["recurrenceId", "recurrenceIdTimeZone", "baseEventId"] {
        x.remove(k);
    }
    x
}

/// Change occurrence `at` of an event as `patch` says, or with none take it
/// out: an override on the series (draft-ietf-jmap-calendars 5.9).
pub(super) async fn change(ctx: &Ctx, p: &Principal, (event, at): &(i64, String), patch: Option<&Map<String, Value>>, schedule: bool) -> Result<Result<(), Value>, MethodError> {
    let not_found = || set_error("notFound", "No such object");
    let Some((c, n)) = objects(ctx, p, Kind::Event).await?.into_iter().find(|(_, x)| x.resource_id == *event) else { return Ok(Err(not_found())) };
    let Some((mut o, _)) = series(ctx, &c, &n, std::slice::from_ref(at)).await.filter(|(_, known)| known.contains(at)) else { return Ok(Err(not_found())) };
    if !c.iter().all(|x| may_write(ctx, *x)) {
        return Ok(Err(read_only_here()));
    }
    let Some(coll) = collections(ctx, p, Kind::Event).await?.into_iter().find(|x| x.path == n.parent) else { return Ok(Err(not_found())) };
    let own = match patch {
        None => json!({"excluded": true}),
        Some(patch) => match patched(&o, *event, at, patch) {
            Ok(own) => Value::Object(own),
            Err(e) => return Ok(Err(e)),
        },
    };
    let overrides = o.entry("recurrenceOverrides").or_insert_with(|| json!({}));
    overrides[at.as_str()] = own;
    Ok(write_object(ctx, p, Kind::Event, &coll, Some(&n), &o, schedule).await?.map(|_| ()))
}

/// The override occurrence `at` has after `patch`.
fn patched(o: &Map<String, Value>, event: i64, at: &str, patch: &Map<String, Value>) -> Result<Map<String, Value>, Value> {
    let invalid = |e: String| set_error("invalidProperties", e);
    let before = view(o, event, at).map_err(invalid)?;
    let mut after = before.clone();
    apply_patch(&mut after, patch).map_err(|e| set_error("invalidPatch", e))?;
    // (`updated` is the server's to set, and no error: 5.9.)
    let fixed = |k: &str| k != "updated" && (k == "baseEventId" || k == "blobId" || occurrences::is_the_series_own(k));
    let value = |m: &Map<String, Value>, k: &str| m.get(k).cloned().unwrap_or(Value::Null);
    let bad: Vec<String> = after.keys().chain(before.keys().filter(|k| !after.contains_key(*k))).filter(|k| fixed(k) && value(&before, k) != value(&after, k)).cloned().collect();
    if !bad.is_empty() {
        let why = bad.iter().map(|k| format!("{k} can't be changed for one occurrence")).collect();
        return Err(invalid_props(bad, why));
    }
    for k in ["id", "baseEventId"] {
        after.remove(k);
    }
    occurrences::override_of(o, at, &after).map_err(invalid)
}

#[cfg(test)]
#[path = "occurrences_tests.rs"]
mod tests;
