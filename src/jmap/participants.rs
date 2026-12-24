//! ParticipantIdentity (JMAP Calendars): who the sign-in is in events, over
//! src/dav/participant.rs. Ids: `pi1` the account's address, `pi<alias + 1>`
//! an alias, `pa<n>` one added here (a +tag of either). Another person's
//! address is never one, Send As grant or not.
//!
//! Each names its address as `calendarAddress` and, as earlier drafts did,
//! `sendTo`; either is taken.
use super::mail::{ids_arg, pick, props_arg, set_error, state_str};
use super::{account_id, Ctx, MethodError};
use crate::dav::participant::{self, Identity, Origin, MAX_ADDED, MAX_NAME};
use crate::dav::{store, Principal};
use crate::submit::Authority;
use serde_json::{json, Map, Value};

const PROPS: &[&str] = &["id", "name", "calendarAddress", "sendTo", "isDefault"];

async fn me(ctx: &Ctx) -> Result<Principal, MethodError> {
    store::principal(&ctx.state, &ctx.account).await?.ok_or(MethodError("accountNotSupportedByMethod", "Calendars are off for this account.".into()))
}

fn send_to(address: &str) -> Value {
    json!({"imip": format!("mailto:{address}")})
}

fn to_json(i: &Identity) -> Map<String, Value> {
    let v = json!({"id": i.id(), "name": i.name, "calendarAddress": format!("mailto:{}", i.address), "sendTo": send_to(&i.address), "isDefault": i.is_default});
    v.as_object().cloned().unwrap_or_default()
}

pub async fn get(ctx: &mut Ctx, args: &Value) -> Result<Value, MethodError> {
    let all = participant::listed(&ctx.state, &me(ctx).await?).await?;
    let props = props_arg(args, PROPS);
    let wanted = ids_arg(ctx, args)?.unwrap_or_else(|| all.iter().map(Identity::id).collect());
    let (mut list, mut not_found) = (vec![], vec![]);
    for id in wanted {
        match all.iter().find(|i| i.id() == id) {
            Some(i) => list.push(pick(to_json(i), &props)),
            None => not_found.push(id),
        }
    }
    Ok(json!({"accountId": account_id(&ctx.account), "state": state_str(ctx).await?, "list": list, "notFound": not_found}))
}

/// Aliases come and go outside any log of these, so nothing but "no change"
/// can be told.
pub async fn changes(ctx: &Ctx, args: &Value) -> Result<Value, MethodError> {
    let since = args.get("sinceState").and_then(|v| v.as_str()).ok_or_else(|| MethodError::invalid("sinceState is required"))?;
    let now = state_str(ctx).await?;
    if since != now {
        return Err(MethodError("cannotCalculateChanges", "Fetch them again.".into()));
    }
    Ok(json!({"accountId": account_id(&ctx.account), "oldState": since, "newState": now, "hasMoreChanges": false, "created": [], "updated": [], "destroyed": []}))
}

fn name_of(v: &Value) -> Result<Option<String>, String> {
    match v {
        Value::Null => Ok(None),
        Value::String(s) if s.chars().count() <= MAX_NAME && !s.chars().any(char::is_control) => Ok(Some(s.trim().to_string())),
        Value::String(_) => Err(format!("name is at most {MAX_NAME} characters, without control characters")),
        _ => Err("name must be a string".into()),
    }
}

/// The address an object names, by `calendarAddress` or `sendTo.imip`.
fn address_of(o: &Map<String, Value>) -> Result<String, String> {
    let read = |v: &Value| -> Result<String, String> {
        let s = v.as_str().unwrap_or_default().trim();
        let a = s.get(..7).filter(|p| p.eq_ignore_ascii_case("mailto:")).map(|_| &s[7..]).ok_or("The address is a mailto: URI")?;
        crate::util::normalize_address(a).ok_or_else(|| "Invalid address".to_string())
    };
    let current = o.get("calendarAddress").map(read).transpose()?;
    let old = match o.get("sendTo") {
        None => None,
        Some(Value::Object(m)) if m.keys().all(|k| k == "imip") => m.get("imip").map(read).transpose()?,
        Some(_) => return Err("sendTo takes only imip".into()),
    };
    match (current, old) {
        (Some(a), Some(b)) if a != b => Err("calendarAddress and sendTo differ".into()),
        (Some(a), _) | (None, Some(a)) => Ok(a),
        (None, None) => Err("calendarAddress is required".into()),
    }
}

fn check_create(o: &Map<String, Value>) -> Result<(String, Option<String>), String> {
    if let Some(k) = o.keys().find(|k| !matches!(k.as_str(), "name" | "calendarAddress" | "sendTo")) {
        return Err(format!("{} can't be set", k.chars().take(64).collect::<String>()));
    }
    Ok((address_of(o)?, o.get("name").map(name_of).transpose()?.flatten()))
}

/// The name a patch gives (None: the account's); all else must be as it is.
fn check_update(i: &Identity, patch: &Map<String, Value>) -> Result<Option<String>, String> {
    let now = to_json(i);
    for (k, v) in patch.iter().filter(|(k, _)| k.as_str() != "name") {
        if now.get(k) != Some(v) {
            return Err(format!("{} can't be changed", k.chars().take(64).collect::<String>()));
        }
    }
    match patch.get("name") {
        Some(v) => name_of(v),
        None => Ok(Some(i.name.clone())),
    }
}

/// Makes identity `id` the default, or (None) leaves it to the server.
pub(super) async fn set_default(ctx: &Ctx, p: &Principal, id: Option<&str>) -> Result<(), MethodError> {
    let all = participant::listed(&ctx.state, p).await?;
    match id {
        Some(id) => {
            if let Some(i) = all.iter().find(|i| i.id() == id) {
                ctx.state.db.set_default_participant(p.id, &i.address).await?;
            }
        }
        None => ctx.state.db.clear_default_participant(p.id).await?,
    }
    if participant::listed(&ctx.state, p).await?.first().map(Identity::id) != all.first().map(Identity::id) {
        ctx.state.db.log_jmap_change(ctx.account.id, "ParticipantIdentity", 1, "u").await?;
    }
    Ok(())
}

pub async fn set(ctx: &mut Ctx, args: &Value) -> Result<Value, MethodError> {
    let p = me(ctx).await?;
    let old_state = state_str(ctx).await?;
    if args.get("ifInState").and_then(|v| v.as_str()).is_some_and(|s| s != old_state) {
        return Err(MethodError("stateMismatch", "The state has changed.".into()));
    }
    let given = |k: &str| args.get(k).and_then(|v| v.as_object()).map_or(0, |m| m.len());
    if given("create") + given("update") + args.get("destroy").and_then(|v| v.as_array()).map_or(0, |a| a.len()) > super::MAX_OBJECTS {
        return Err(MethodError("requestTooLarge", "Too many objects.".into()));
    }
    let state = ctx.state.clone();
    let (mut created, mut not_created) = (Map::new(), Map::new());
    let (mut updated, mut not_updated) = (Map::new(), Map::new());
    let (mut destroyed, mut not_destroyed) = (vec![], Map::new());
    let mut all = participant::all(&state, &p).await?;
    let default_before = all.iter().find(|i| i.is_default).map(Identity::id);
    for (cid, obj) in args.get("create").and_then(|v| v.as_object()).into_iter().flatten() {
        let (address, name) = match obj.as_object().ok_or("not an object".to_string()).and_then(check_create) {
            Ok(x) => x,
            Err(e) => {
                not_created.insert(cid.clone(), set_error("invalidProperties", e));
                continue;
            }
        };
        if let Some(i) = all.iter().find(|i| i.address == address && !i.removed) {
            let mut e = set_error("alreadyExists", "That address is already yours in events");
            e["existingId"] = json!(i.id());
            not_created.insert(cid.clone(), e);
            continue;
        }
        if !matches!(crate::submit::authority(&state, &ctx.account, &address).await, Some(Authority::Own)) {
            not_created.insert(cid.clone(), set_error("forbidden", "Only your own addresses can be added"));
            continue;
        }
        if all.iter().filter(|i| matches!(i.origin, Origin::Added(_))).count() >= MAX_ADDED {
            not_created.insert(cid.clone(), set_error("overQuota", format!("At most {MAX_ADDED} added addresses")));
            continue;
        }
        state.db.save_participant(p.id, &address, name.as_deref()).await?;
        all = participant::all(&state, &p).await?;
        let Some(i) = all.iter().find(|i| i.address == address) else {
            not_created.insert(cid.clone(), set_error("forbidden", "Only your own addresses can be added"));
            continue;
        };
        ctx.created.insert(cid.clone(), i.id());
        let sent = obj.as_object().cloned().unwrap_or_default();
        created.insert(cid.clone(), Value::Object(to_json(i).into_iter().filter(|(k, v)| sent.get(k) != Some(v)).collect()));
    }
    for (id, patch) in args.get("update").and_then(|v| v.as_object()).into_iter().flatten() {
        let id = ctx.id(id);
        let (Some(i), Some(patch)) = (all.iter_mut().find(|i| i.id() == id && !i.removed), patch.as_object()) else {
            not_updated.insert(id, set_error("notFound", "No such address"));
            continue;
        };
        match check_update(i, patch) {
            Ok(name) => {
                if patch.contains_key("name") {
                    state.db.save_participant(p.id, &i.address, name.as_deref()).await?;
                    i.name = name.unwrap_or_else(|| ctx.account.display_name.clone());
                }
                updated.insert(id, Value::Null);
            }
            Err(e) => {
                not_updated.insert(id, set_error("invalidProperties", e));
            }
        }
    }
    for id in args.get("destroy").and_then(|v| v.as_array()).into_iter().flatten().filter_map(|v| v.as_str()).map(|s| ctx.id(s)).collect::<Vec<_>>() {
        let Some(at) = all.iter().position(|i| i.id() == id && !i.removed) else {
            not_destroyed.insert(id, set_error("notFound", "No such address"));
            continue;
        };
        match all[at].origin {
            Origin::Account => {
                not_destroyed.insert(id, set_error("forbidden", "Your account's own address stays"));
                continue;
            }
            Origin::Alias(_) => state.db.hide_participant(p.id, &all[at].address).await?,
            Origin::Added(row) => state.db.delete_participant(p.id, row).await?,
        }
        all[at].removed = true;
        destroyed.push(id);
    }
    if let Some(id) = args.get("onSuccessSetIsDefault").and_then(|v| v.as_str()).map(|s| ctx.id(s)) {
        let ok = not_created.is_empty() && not_updated.is_empty() && not_destroyed.is_empty();
        if let Some(i) = all.iter().find(|i| ok && i.id() == id && !i.removed) {
            state.db.set_default_participant(p.id, &i.address).await?;
        }
    }
    let default_after = participant::listed(&state, &p).await?.first().map(Identity::id);
    if !(created.is_empty() && updated.is_empty() && destroyed.is_empty()) || default_before != default_after {
        state.db.log_jmap_change(ctx.account.id, "ParticipantIdentity", 1, "u").await?;
    }
    Ok(json!({"accountId": account_id(&ctx.account), "oldState": old_state, "newState": state_str(ctx).await?,
        "created": created, "notCreated": not_created, "updated": updated, "notUpdated": not_updated,
        "destroyed": destroyed, "notDestroyed": not_destroyed}))
}

#[cfg(test)]
#[path = "participants_tests.rs"]
mod tests;
