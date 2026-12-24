//! CalendarPreferences (draft-ietf-jmap-calendars-09 §8, the last draft to
//! have it): the default calendar and participant identity as one object.
//! They are the `isDefault` of Calendar (src/jmap/dav.rs) and
//! ParticipantIdentity (src/jmap/participants.rs), kept only there. The
//! server always has a default: null leaves the choice to it.
//!
//! In an account shared with the sign-in both are null, as nothing there
//! is anyone's default but the owner's.
use super::dav::{base_state, default_calendar, has_calendar, principal, set_default_calendar};
use super::mail::{ids_arg, pick, props_arg, set_error};
use super::{account_id, Ctx, MethodError};
use crate::dav::participant::{self, Identity};
use crate::dav::Principal;
use serde_json::{json, Map, Value};

const ID: &str = "singleton";
const CALENDAR: &str = "defaultCalendarId";
const IDENTITY: &str = "defaultParticipantIdentityId";

async fn current(ctx: &Ctx, p: &Principal) -> Result<Map<String, Value>, MethodError> {
    let identity = match ctx.view {
        Some(_) => None,
        None => participant::listed(&ctx.state, p).await?.iter().find(|i| i.is_default).map(Identity::id),
    };
    let mut o = Map::new();
    o.insert("id".into(), json!(ID));
    o.insert(CALENDAR.into(), json!(default_calendar(ctx, p).await?));
    o.insert(IDENTITY.into(), json!(identity));
    Ok(o)
}

pub async fn get(ctx: &Ctx, args: &Value) -> Result<Value, MethodError> {
    let now = current(ctx, &principal(ctx).await?).await?;
    let props = props_arg(args, &["id", CALENDAR, IDENTITY]);
    let (mut list, mut not_found) = (vec![], vec![]);
    for id in ids_arg(ctx, args)?.unwrap_or_else(|| vec![ID.into()]) {
        if id != ID {
            not_found.push(id);
        } else if list.is_empty() {
            list.push(pick(now.clone(), &props));
        }
    }
    Ok(json!({"accountId": account_id(&ctx.account), "state": base_state(ctx).await?, "list": list, "notFound": not_found}))
}

/// The draft has no /changes. There's one here, as RFC 8620 §5.2 would have
/// it, for apps told by push that these changed. The state is the calendars'
/// as well, so it may name the object where only those did.
pub async fn changes(ctx: &Ctx, args: &Value) -> Result<Value, MethodError> {
    let new = base_state(ctx).await?;
    let since = args.get("sinceState").and_then(Value::as_str).ok_or_else(|| MethodError("invalidArguments", "sinceState is required.".into()))?;
    if args.get("maxChanges").is_some_and(|m| !m.is_null() && m.as_u64().is_none_or(|n| n == 0)) {
        return Err(MethodError("invalidArguments", "maxChanges must be above 0.".into()));
    }
    let known = |s: &str| s.parse::<i64>().ok();
    let updated = match (known(since), known(&new)) {
        (Some(a), Some(b)) if a == b => json!([]),
        (Some(a), Some(b)) if (0..b).contains(&a) => json!([ID]),
        _ => return Err(MethodError("cannotCalculateChanges", "Unknown state.".into())),
    };
    Ok(json!({"accountId": account_id(&ctx.account), "oldState": since, "newState": new, "hasMoreChanges": false, "created": [], "updated": updated, "destroyed": []}))
}

/// The new defaults `patch` asks for, checked (`Some(None)`: the server's
/// choice), else the SetError.
#[allow(clippy::type_complexity)]
async fn read_patch(ctx: &Ctx, p: &Principal, now: &Map<String, Value>, patch: &Map<String, Value>) -> Result<Result<(Option<Option<String>>, Option<Option<String>>), Value>, MethodError> {
    let (mut calendar, mut identity) = (None, None);
    let mut bad: Vec<String> = vec![];
    for (k, v) in patch {
        if (k == "id" || ctx.view.is_some()) && now.get(k) == Some(v) {
            continue;
        }
        let id = v.as_str().map(|s| ctx.id(s));
        let known = match (k.as_str(), &id) {
            (CALENDAR | IDENTITY, None) => v.is_null(),
            (CALENDAR, Some(id)) => ctx.view.is_some() || has_calendar(ctx, p, id).await?,
            (IDENTITY, Some(id)) => ctx.view.is_some() || participant::listed(&ctx.state, p).await?.iter().any(|i| i.id() == *id),
            _ => false,
        };
        if !known {
            if bad.len() < 8 {
                bad.push(k.chars().take(64).collect());
            }
        } else if k == CALENDAR {
            calendar = Some(id);
        } else {
            identity = Some(id);
        }
    }
    if !bad.is_empty() {
        let mut e = set_error("invalidProperties", format!("Can't be set to that: {}", bad.join(", ")));
        e["properties"] = json!(bad);
        return Ok(Err(e));
    }
    if ctx.view.is_some() && (calendar.is_some() || identity.is_some()) {
        return Ok(Err(set_error("forbidden", "Another's account can't have your defaults")));
    }
    Ok(Ok((calendar, identity)))
}

pub async fn set(ctx: &Ctx, args: &Value) -> Result<Value, MethodError> {
    let p = principal(ctx).await?;
    let old_state = base_state(ctx).await?;
    if args.get("ifInState").and_then(|v| v.as_str()).is_some_and(|s| s != old_state) {
        return Err(MethodError("stateMismatch", "The state has changed.".into()));
    }
    let given = |k: &str| args.get(k).and_then(|v| v.as_object());
    let destroy = args.get("destroy").and_then(|v| v.as_array()).map(Vec::as_slice).unwrap_or_default();
    if given("create").map_or(0, Map::len) + given("update").map_or(0, Map::len) + destroy.len() > super::MAX_OBJECTS {
        return Err(MethodError("requestTooLarge", "Too many objects.".into()));
    }
    // RFC 8620 §5.3's error for objects there is always exactly one of.
    let singleton = || set_error("singleton", "There is always one");
    let not_created: Map<String, Value> = given("create").into_iter().flatten().map(|(k, _)| (k.clone(), singleton())).collect();
    let not_destroyed: Map<String, Value> = destroy.iter().filter_map(|v| v.as_str()).map(|id| (id.to_string(), if id == ID { singleton() } else { set_error("notFound", "No such object") })).collect();
    let (mut updated, mut not_updated) = (Map::new(), Map::new());
    for (id, patch) in given("update").into_iter().flatten() {
        let Some(patch) = patch.as_object().filter(|_| id == ID) else {
            not_updated.insert(id.clone(), if id == ID { set_error("invalidPatch", "not an object") } else { set_error("notFound", "No such object") });
            continue;
        };
        let (calendar, identity) = match read_patch(ctx, &p, &current(ctx, &p).await?, patch).await? {
            Ok(x) => x,
            Err(e) => {
                not_updated.insert(id.clone(), e);
                continue;
            }
        };
        if let Some(c) = &calendar {
            set_default_calendar(ctx, &p, c.as_deref()).await?;
        }
        if let Some(i) = &identity {
            super::participants::set_default(ctx, &p, i.as_deref()).await?;
        }
        // What null came to is the server's to say.
        let mut now = current(ctx, &p).await?;
        now.retain(|k, v| patch.get(k).is_some_and(|sent| sent.is_null() && !v.is_null()));
        updated.insert(id.clone(), if now.is_empty() { Value::Null } else { Value::Object(now) });
    }
    Ok(json!({"accountId": account_id(&ctx.account), "oldState": old_state, "newState": base_state(ctx).await?,
        "created": {}, "notCreated": not_created, "updated": updated, "notUpdated": not_updated,
        "destroyed": [], "notDestroyed": not_destroyed}))
}
