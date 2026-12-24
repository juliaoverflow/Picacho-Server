//! How a person a calendar is shared with set it up for themselves: its
//! name, color, order, time zone, default alerts, and whether it counts as
//! their busy time (draft-ietf-jmap-calendars 4.3, draft-ietf-jmap-tasks
//! 3.3). Kept for them alone (`dav_user_props`), under the keys of the
//! calendar's own properties, and set over JMAP (src/jmap/dav.rs).
//!
//! The name, color, order and time zone are the owner's until someone sets
//! their own, and CalDAV shows them too (`seen`). Alerts and busy time
//! never come from the owner (`seen_over_jmap`). CalDAV keeps showing the
//! owner's `default-alarm-*` and `schedule-calendar-transp`: the alarms are
//! already in the events it serves, and the other is "the owner's busy
//! time information" (RFC 6638 9.1).
use super::ical::Comp;
use super::*;
use crate::time::Utc;

const ZONE: [&str; 2] = ["timezone", "timezone_id"];

impl crate::db::Db {
    /// What a principal chose for one collection (`dav_user_props`).
    async fn dav_user_props_of(&self, principal: i64, node: i64) -> Result<Map<String, Value>> {
        let row = sqlx::query("SELECT props FROM dav_user_props WHERE principal_id = $1 AND node_id = $2").bind(principal).bind(node).fetch_optional(&self.pool).await?;
        Ok(row.and_then(|r| serde_json::from_str(&r.get::<String, _>(0)).ok()).unwrap_or_default())
    }
}

/// `n` under the name, color, order and time zone in `own`.
pub fn seen(n: &Node, own: &Map<String, Value>) -> Node {
    let mut out = n.clone();
    // The zone is one value under two keys: never half the owner's.
    if ZONE.iter().any(|k| own.contains_key(*k)) {
        out.props.retain(|k, _| !ZONE.contains(&k.as_str()));
    }
    for k in ["displayname", "color", "order"].iter().chain(&ZONE) {
        if let Some(v) = own.get(*k) {
            out.props.insert(k.to_string(), v.clone());
        }
    }
    out
}

/// `seen`, with the alerts and busy time of `own`: none where it has none.
pub fn seen_over_jmap(n: &Node, own: &Map<String, Value>) -> Node {
    let mut out = seen(n, own);
    for (_, key) in props::DEFAULT_ALARMS {
        set_default_alarm(&mut out.props, key, own.get(*key).and_then(|v| v.as_str()).map(String::from));
    }
    out.props.insert("transp".into(), own.get("transp").cloned().unwrap_or_else(|| json!("transparent")));
    out.props.remove(ATTENDING_KEY);
    if let Some(v) = own.get(ATTENDING_KEY) {
        out.props.insert(ATTENDING_KEY.into(), v.clone());
    }
    out
}

/// Calendar `n` as CalDAV shows it to the sign-in.
pub async fn shown(ctx: &Ctx, n: &Node) -> Node {
    match &ctx.me {
        Some(me) if n.is_calendar() => seen(n, &ctx.state.db.dav_user_props_of(me.id, n.id).await.unwrap_or_default()),
        _ => n.clone(),
    }
}

/// What of a calendar's busy time someone may know.
#[derive(Debug, PartialEq)]
enum Sight {
    Whole,
    /// What the owner's own busy time says of it.
    AsOwner,
}

/// The `mayReadFreeBusy` of `asker` (draft-ietf-jmap-calendars 2.2: of the
/// one asking, not of the one asked about).
async fn sight(state: &State, cal: &Node, asker: Option<i64>) -> Result<Option<Sight>> {
    if let Some(a) = asker {
        if a == cal.principal_id || share::granted(state, cal, a).await?.is_some() {
            return Ok(Some(Sight::Whole));
        }
    }
    Ok((state.settings().dav.free_busy_lookup && !schedule::is_transparent(cal)).then_some(Sight::AsOwner))
}

/// Leaves out of `cal`, an object in a calendar shared with someone at the
/// addresses `mine`, what isn't their busy time: what they declined and,
/// with `attending`, all they don't take part in.
fn keep_own_busy(cal: &mut Comp, mine: &[String], attending: bool) {
    if attending {
        cal.comps.retain(|c| c.name != "VFREEBUSY");
    }
    for c in cal.comps.iter_mut().filter(|c| c.name == "VEVENT") {
        let says = |of: &[&str]| c.props_named("ATTENDEE").filter(|a| ical::is_one_of(a, mine)).any(|a| a.param("PARTSTAT").is_some_and(|s| of.iter().any(|x| s.eq_ignore_ascii_case(x))));
        let takes_part = says(&["ACCEPTED", "TENTATIVE"]) || c.prop("ORGANIZER").is_some_and(|o| ical::is_one_of(o, mine));
        if says(&["DECLINED", "DELEGATED"]) || (attending && !takes_part) {
            ical::make_transparent(c);
        }
    }
}

/// JSCalendar's `privacy: "secret"`.
fn is_secret(cal: &Comp) -> bool {
    cal.comps.iter().any(|c| c.prop("CLASS").is_some_and(|x| x.value.trim().eq_ignore_ascii_case("CONFIDENTIAL")))
}

/// Busy time in [rs, re) from the calendars shared with `p` that it counts
/// as its own (`includeInAvailability`), as far as `asker` may know it
/// (draft-ietf-jmap-calendars 2.2). The owners' availability (RFC 7953)
/// says nothing of `p`'s.
pub(super) async fn busy(state: &State, p: &Principal, asker: Option<i64>, rs: Utc, re: Utc) -> Result<Vec<(Utc, Utc, String)>> {
    let db = &state.db;
    let mut out = vec![];
    if !state.settings().dav.sharing {
        return Ok(out);
    }
    let mut own = db.dav_user_props(p.id).await?;
    own.retain(|_, o| o.get("transp") == Some(&json!("opaque")) && o.get("subscribed") != Some(&json!(false)));
    if own.is_empty() {
        return Ok(out);
    }
    let mine = itip::own_addresses(state, p).await?;
    // Only what's shared with it now: choices outlast a grant.
    for (id, _, _) in db.dav_shared_collections(p.id).await? {
        let Some(own) = own.get(&id) else { continue };
        let Some(cal) = db.dav_node_by_any_id(id).await?.filter(|n| n.is_calendar()) else { continue };
        // Sealed to its owner.
        if db.dav_za_account(cal.principal_id).await?.is_some() {
            continue;
        }
        let Some(sight) = sight(state, &cal, asker).await? else { continue };
        let Some(owner) = db.dav_principal_by_id(cal.principal_id).await? else { continue };
        let mut cache = None;
        let owners = if sight == Sight::AsOwner { schedule::attending_addrs(state, &owner, &cal, &mut cache).await? } else { None };
        let view = seen_over_jmap(&cal, own);
        let zone = schedule::zone_of(&view);
        for n in db.dav_children(cal.principal_id, &cal.path).await?.into_iter().filter(|n| !n.collection) {
            let Ok(data) = read_blob(state, &n).await else { continue };
            let Ok(mut obj) = ical::parse(&String::from_utf8_lossy(&data)) else { continue };
            if asker != Some(cal.principal_id) && is_secret(&obj) {
                continue;
            }
            if let Some(z) = &zone {
                ical::apply_floating(&mut obj, z);
            }
            if let Some(a) = owners {
                ical::keep_attending(&mut obj, a);
            }
            keep_own_busy(&mut obj, &mine, view.attending_only());
            out.extend(ical::busy(&obj, rs, re));
        }
        out = ical::merge_busy(out);
    }
    Ok(out)
}

#[cfg(test)]
#[path = "personal_tests.rs"]
mod personal_tests;
