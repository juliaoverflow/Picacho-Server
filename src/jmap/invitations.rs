//! DAV invitations over JMAP (docs/JMAP-INVITATIONS.md), in a capability of
//! this server's own: `ShareInvitation`, what someone was asked to accept,
//! and `ShareInvitationAnswer`, what people said to the owner. They're the
//! notifications of src/dav/invites.rs, with the same scopes: an app sees
//! those about calendars or contacts as it reaches either, and answers or
//! removes them where it may write.
//!
//! RFC 9670's ShareNotification can't stand for an invitation: it records
//! that rights changed (§3), which they haven't yet, and has no answer.
use super::dav::{principal, sharee_rights, Kind as Collection};
use super::mail::{ids_arg, num_id, pick, props_arg, set_error, state_str, utc};
use super::{account_id, Ctx, MethodError, MAX_OBJECTS};
use crate::auth::{Access, Reach};
use crate::dav::invites::{self, ANSWER, INVITATION, MAX_COMMENT};
use crate::dav::{jmap_account_of, jmap_kinds, Node, Principal};
use crate::db::Account;
use crate::state::State;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap};

type R = Result<Vec<(String, Value)>, MethodError>;
/// A refused change's SetError, inside what the server may fail at.
type Checked<T> = Result<Result<T, Value>, MethodError>;

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Invitation,
    Answer,
}

impl Kind {
    fn name(self) -> &'static str {
        match self {
            Kind::Invitation => INVITATION,
            Kind::Answer => ANSWER,
        }
    }
    fn prefix(self) -> char {
        match self {
            Kind::Invitation => 'I',
            Kind::Answer => 'R',
        }
    }
    fn id(self, n: i64) -> String {
        format!("{}{n}", self.prefix())
    }
    fn properties(self) -> &'static [&'static str] {
        match self {
            Kind::Invitation => &["id", "created", "owner", "objectType", "objectAccountId", "objectId", "name", "rights", "comment"],
            Kind::Answer => &["id", "created", "answeredBy", "objectType", "objectId", "name", "accepted", "comment"],
        }
    }
}

/// Whether the session names the capability: DAV sharing is on, the account
/// has calendars and contacts, and the app reaches some of them.
pub async fn offered(state: &State, account: &Account, reach: Reach) -> bool {
    let dav = &state.settings().dav;
    let on = dav.enabled && dav.sharing && reach.calendars.max(reach.contacts) > Access::None;
    on && (dav.mail_accounts || matches!(state.db.dav_principal_for_account(account.id).await, Ok(Some(_))))
}

pub async fn call(ctx: &mut Ctx, name: &str, args: &Value) -> R {
    let unknown = || MethodError("unknownMethod", format!("Unknown method {name}"));
    let (kind, method) = match name.split_once('/') {
        Some((INVITATION, m)) => (Kind::Invitation, m),
        Some((ANSWER, m)) => (Kind::Answer, m),
        _ => return Err(unknown()),
    };
    if !offered(&ctx.state, &ctx.account, ctx.reach).await {
        return Err(MethodError("accountNotSupportedByMethod", "There are no invitations for this account or app.".into()));
    }
    let me = principal(ctx).await?;
    if !me.active {
        return Err(MethodError("accountNotSupportedByMethod", "Calendars and contacts aren't on for this account.".into()));
    }
    if ctx.read_only && matches!(method, "set" | "respond") {
        return Err(MethodError("forbidden", "This token has read-only access.".into()));
    }
    let out = match method {
        "get" => get(ctx, &me, kind, args).await?,
        "changes" => changes(ctx, &me, kind, args).await?,
        "query" => query(ctx, &me, kind, args).await?,
        "set" => set(ctx, &me, kind, args).await?,
        "respond" if kind == Kind::Invitation => respond(ctx, &me, args).await?,
        _ => return Err(unknown()),
    };
    Ok(vec![(name.to_string(), out)])
}

struct Listed {
    id: i64,
    created: i64,
    reach: Access,
}

/// What the app may see of `kind`, newest first. JMAP never shows a
/// zero-access account's calendars to others (shared.rs), so there'd be
/// nothing here to accept from one.
async fn listed(ctx: &Ctx, me: &Principal, kind: Kind) -> Result<Vec<Listed>, MethodError> {
    let rows = match kind {
        Kind::Invitation => ctx.state.db.dav_invite_ids(me.id).await?,
        Kind::Answer => ctx.state.db.dav_reply_ids(me.id).await?.into_iter().map(|(id, of, at)| (id, of, at, None)).collect(),
    };
    let mut sealed: HashMap<i64, bool> = HashMap::new();
    let mut out = vec![];
    for (id, of, created, owner) in rows {
        if let Some(o) = owner {
            let hidden = match sealed.get(&o) {
                Some(z) => *z,
                None => crate::za::is_zero_access(&ctx.state, o).await,
            };
            sealed.insert(o, hidden);
            if hidden {
                continue;
            }
        }
        let reach = ctx.reach.section(if of == "calendar" { "calendars" } else { "addressbooks" });
        if reach > Access::None {
            out.push(Listed { id, created, reach });
        }
    }
    Ok(out)
}

fn person(p: &Principal) -> Value {
    json!({"name": p.display_name, "email": Some(&p.email).filter(|e| !e.is_empty()), "principalId": p.account_id.map(|a| format!("P{a}"))})
}

/// The JMAP type and id of what's shared. One that takes events and tasks
/// is named as the calendar; one with neither (notes) has no JMAP type.
fn object(n: &Node) -> (Option<Collection>, Value, Value) {
    let c = jmap_kinds(n).first().and_then(|t| Collection::of(t));
    (c, json!(c.map(Collection::type_name)), json!(c.map(|c| format!("{}{}", c.prefix(), n.id))))
}

/// `None`: it went meanwhile.
async fn item(ctx: &Ctx, me: &Principal, kind: Kind, id: i64) -> Result<Option<Map<String, Value>>, MethodError> {
    let db = &ctx.state.db;
    let title = |n: &Node| n.prop_str("displayname").unwrap_or_else(|| n.name().to_string());
    let said = |c: &str| if c.is_empty() { Value::Null } else { json!(c) };
    let v = match kind {
        Kind::Invitation => {
            let Some(i) = db.dav_invite_for(me.id, id).await? else { return Ok(None) };
            let Some(owner) = db.dav_principal_by_id(i.node.principal_id).await? else { return Ok(None) };
            let (c, object_type, object_id) = object(&i.node);
            json!({
                "id": kind.id(i.id),
                "created": utc(i.created_at),
                "owner": person(&owner),
                "objectType": object_type,
                "objectAccountId": format!("a{}", jmap_account_of(&owner)),
                "objectId": object_id,
                "name": title(&i.node),
                "rights": c.map(|c| sharee_rights(c, i.access, false)),
                "comment": said(&i.comment),
            })
        }
        Kind::Answer => {
            let Some(r) = db.dav_reply(me.id, id).await? else { return Ok(None) };
            let (_, object_type, object_id) = object(&r.node);
            json!({
                "id": kind.id(r.id),
                "created": utc(r.created_at),
                "answeredBy": person(&r.sharee),
                "objectType": object_type,
                "objectId": object_id,
                "name": title(&r.node),
                "accepted": r.accepted,
                "comment": said(&r.comment),
            })
        }
    };
    Ok(v.as_object().cloned())
}

async fn get(ctx: &Ctx, me: &Principal, kind: Kind, args: &Value) -> Result<Value, MethodError> {
    let props = props_arg(args, kind.properties());
    if let Some(p) = props.iter().find(|p| !kind.properties().contains(&p.as_str())) {
        return Err(MethodError::invalid(format!("{} has no property {}", kind.name(), p.chars().take(64).collect::<String>())));
    }
    let state = state_str(ctx).await?;
    let all = listed(ctx, me, kind).await?;
    let ids = match ids_arg(ctx, args)? {
        Some(ids) => ids,
        // RFC 8620 §5.1: more than maxObjectsInGet isn't cut short.
        None if all.len() > MAX_OBJECTS => return Err(MethodError("requestTooLarge", format!("Too many: use {}/query.", kind.name()))),
        None => all.iter().map(|l| kind.id(l.id)).collect(),
    };
    let (mut list, mut not_found) = (vec![], vec![]);
    for id in ids {
        let found = match num_id(&id, kind.prefix()).filter(|n| all.iter().any(|l| l.id == *n)) {
            Some(n) => item(ctx, me, kind, n).await?,
            None => None,
        };
        match found {
            Some(o) => list.push(pick(o, &props)),
            None => not_found.push(id),
        }
    }
    Ok(json!({"accountId": account_id(&ctx.account), "state": state, "list": list, "notFound": not_found}))
}

/// An invitation made again after a no keeps its id, so what a change comes
/// to is told by whether it was there before the first and is there now.
fn sort_changes(rows: Vec<(i64, String)>, here: impl Fn(i64) -> bool) -> (Vec<i64>, Vec<i64>, Vec<i64>) {
    let mut before: BTreeMap<i64, bool> = BTreeMap::new();
    for (id, op) in rows {
        before.entry(id).or_insert(op != "c");
    }
    let (mut created, mut updated, mut destroyed) = (vec![], vec![], vec![]);
    for (id, was) in before {
        match (was, here(id)) {
            (false, true) => created.push(id),
            (true, true) => updated.push(id),
            (true, false) => destroyed.push(id),
            (false, false) => {}
        }
    }
    (created, updated, destroyed)
}

async fn changes(ctx: &Ctx, me: &Principal, kind: Kind, args: &Value) -> Result<Value, MethodError> {
    let since_s = args.get("sinceState").and_then(Value::as_str).ok_or_else(|| MethodError::invalid("sinceState is required"))?;
    let max = match args.get("maxChanges") {
        None | Some(Value::Null) => 5000,
        Some(m) => m.as_i64().filter(|n| *n > 0).ok_or_else(|| MethodError::invalid("maxChanges must be above 0"))?.min(50_000),
    };
    let unknown = || MethodError("cannotCalculateChanges", "Unknown state; fetch everything again.".into());
    let since = since_s.parse::<i64>().ok().filter(|s| *s >= 0).ok_or_else(unknown)?;
    if since > ctx.state.db.state_for(ctx.account.id, ctx.reach).await? {
        return Err(unknown());
    }
    let (rows, new_state, more) = ctx.state.db.changes_for(ctx.account.id, ctx.reach, kind.name(), since, max).await?.ok_or_else(unknown)?;
    let all = listed(ctx, me, kind).await?;
    let (created, updated, destroyed) = sort_changes(rows, |id| all.iter().any(|l| l.id == id));
    let ids = |v: Vec<i64>| v.into_iter().map(|n| kind.id(n)).collect::<Vec<_>>();
    Ok(json!({"accountId": account_id(&ctx.account), "oldState": since_s, "newState": new_state.to_string(), "hasMoreChanges": more,
        "created": ids(created), "updated": ids(updated), "destroyed": ids(destroyed)}))
}

async fn query(ctx: &Ctx, me: &Principal, kind: Kind, args: &Value) -> Result<Value, MethodError> {
    if args.get("filter").is_some_and(|f| !f.is_null() && f.as_object().is_none_or(|o| !o.is_empty())) {
        return Err(MethodError("unsupportedFilter", "Only null is supported.".into()));
    }
    let mut oldest_first = false;
    match args.get("sort") {
        None | Some(Value::Null) => {}
        Some(Value::Array(s)) if s.is_empty() => {}
        Some(Value::Array(s)) if s.len() == 1 && s[0]["property"] == "created" => oldest_first = s[0]["isAscending"].as_bool().unwrap_or(true),
        Some(_) => return Err(MethodError("unsupportedSort", "Sort by created.".into())),
    }
    let state = state_str(ctx).await?;
    let mut all = listed(ctx, me, kind).await?;
    if oldest_first {
        all.sort_by_key(|l| (l.created, l.id));
    }
    let ids: Vec<String> = all.iter().map(|l| kind.id(l.id)).collect();
    let int = |k: &str| match args.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v.as_i64().map(Some).ok_or_else(|| MethodError::invalid(format!("{k} must be an integer"))),
    };
    let (mut position, offset, limit) = (int("position")?.unwrap_or(0), int("anchorOffset")?.unwrap_or(0), int("limit")?);
    if limit.is_some_and(|l| l < 0) {
        return Err(MethodError::invalid("limit can't be negative"));
    }
    let total = ids.len() as i64;
    if let Some(anchor) = args.get("anchor").and_then(Value::as_str) {
        let anchor = ctx.id(anchor);
        let at = ids.iter().position(|i| *i == anchor).ok_or_else(|| MethodError("anchorNotFound", "Anchor not in results.".into()))? as i64;
        position = at.saturating_add(offset).max(0);
    } else if position < 0 {
        position = total.saturating_add(position).max(0);
    }
    let size = |n: i64| usize::try_from(n).unwrap_or(usize::MAX);
    let page: Vec<&String> = ids.iter().skip(size(position)).take(limit.map_or(usize::MAX, size)).collect();
    let mut out = json!({"accountId": account_id(&ctx.account), "queryState": state, "canCalculateChanges": false, "position": position, "ids": page});
    if args.get("calculateTotal").and_then(Value::as_bool) == Some(true) {
        out["total"] = json!(total);
    }
    Ok(out)
}

/// The one `id` names, if the app may answer or remove it.
fn writable(kind: Kind, all: &[Listed], id: &str) -> Result<i64, Value> {
    let l = num_id(id, kind.prefix()).and_then(|n| all.iter().find(|l| l.id == n)).ok_or_else(|| set_error("notFound", "It's no longer there"))?;
    if l.reach < Access::Write {
        return Err(set_error("forbidden", "This app may only read this"));
    }
    Ok(l.id)
}

/// Destroy alone: an invitation goes unanswered, and its owner isn't told
/// (draft-pot-webdav-resource-sharing-04 §4.7.2).
async fn set(ctx: &Ctx, me: &Principal, kind: Kind, args: &Value) -> Result<Value, MethodError> {
    let old = state_str(ctx).await?;
    if args.get("ifInState").and_then(Value::as_str).is_some_and(|s| s != old) {
        return Err(MethodError("stateMismatch", "The state has changed.".into()));
    }
    let given = |k: &str| args.get(k).and_then(Value::as_object);
    let destroy = args.get("destroy").and_then(Value::as_array).map(Vec::as_slice).unwrap_or_default();
    if given("create").map_or(0, Map::len) + given("update").map_or(0, Map::len) + destroy.len() > MAX_OBJECTS {
        return Err(MethodError("requestTooLarge", "Too many objects.".into()));
    }
    let refused = |k: &str, why: &str| -> Map<String, Value> { given(k).into_iter().flatten().map(|(id, _)| (id.clone(), set_error("forbidden", why))).collect() };
    let not_created = refused("create", "The server makes these");
    let not_updated = refused("update", if kind == Kind::Invitation { "Answer with ShareInvitation/respond" } else { "Answers can't be changed" });
    let all = listed(ctx, me, kind).await?;
    let (mut destroyed, mut not_destroyed) = (vec![], Map::new());
    for id in destroy.iter().filter_map(Value::as_str).map(|id| ctx.id(id)) {
        if destroyed.contains(&id) {
            continue;
        }
        match writable(kind, &all, &id) {
            Ok(n) => {
                match kind {
                    Kind::Invitation => ctx.state.db.dav_invite_hidden(n).await?,
                    Kind::Answer => ctx.state.db.dav_drop_reply(me.id, n).await?,
                }
                destroyed.push(id);
            }
            Err(e) => {
                not_destroyed.insert(id, e);
            }
        }
    }
    Ok(json!({"accountId": account_id(&ctx.account), "oldState": old, "newState": state_str(ctx).await?, "created": {}, "notCreated": not_created,
        "updated": {}, "notUpdated": not_updated, "destroyed": destroyed, "notDestroyed": not_destroyed}))
}

/// `{"accept": bool, "comment": String|null}`.
fn read_answer(v: &Value) -> Result<(bool, String), Value> {
    let bad = |why: String| set_error("invalidProperties", why);
    let o = v.as_object().ok_or_else(|| bad("An answer is an object".into()))?;
    if let Some(k) = o.keys().find(|k| !matches!(k.as_str(), "accept" | "comment")) {
        return Err(bad(format!("Unknown property {}", k.chars().take(64).collect::<String>())));
    }
    let accept = o.get("accept").and_then(Value::as_bool).ok_or_else(|| bad("accept must be true or false".into()))?;
    let comment = match o.get("comment") {
        None | Some(Value::Null) => "",
        Some(Value::String(c)) => c.trim(),
        Some(_) => return Err(bad("comment must be a string or null".into())),
    };
    if comment.chars().count() > MAX_COMMENT {
        return Err(bad(format!("A comment has at most {MAX_COMMENT} characters")));
    }
    if comment.chars().any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t')) {
        return Err(bad("A comment can't have control characters".into()));
    }
    Ok((accept, comment.to_string()))
}

async fn answer(ctx: &Ctx, me: &Principal, all: &[Listed], id: &str, v: &Value) -> Checked<Value> {
    let checked = writable(Kind::Invitation, all, id).and_then(|n| Ok((n, read_answer(v)?)));
    let (n, (yes, comment)) = match checked {
        Ok(x) => x,
        Err(e) => return Ok(Err(e)),
    };
    let gone = || Ok(Err(set_error("notFound", "It's no longer there")));
    let Some(i) = ctx.state.db.dav_invite_for(me.id, n).await? else { return gone() };
    if !yes {
        invites::decline(&ctx.state, me, &i, &comment).await?;
        return Ok(Ok(Value::Null));
    }
    let Some(owner) = invites::accept(&ctx.state, me, &i, &comment).await? else { return gone() };
    Ok(Ok(json!({"objectAccountId": format!("a{}", jmap_account_of(&owner)), "objectId": object(&i.node).2})))
}

async fn respond(ctx: &Ctx, me: &Principal, args: &Value) -> Result<Value, MethodError> {
    let given = args.get("responses").and_then(Value::as_object).ok_or_else(|| MethodError::invalid("responses must be an object"))?;
    if given.len() > MAX_OBJECTS {
        return Err(MethodError("requestTooLarge", "Too many answers.".into()));
    }
    let old = state_str(ctx).await?;
    let all = listed(ctx, me, Kind::Invitation).await?;
    let (mut responded, mut not_responded) = (Map::new(), Map::new());
    for (id, v) in given {
        match answer(ctx, me, &all, id, v).await? {
            Ok(v) => responded.insert(id.clone(), v),
            Err(e) => not_responded.insert(id.clone(), e),
        };
    }
    Ok(json!({"accountId": account_id(&ctx.account), "oldState": old, "newState": state_str(ctx).await?, "responded": responded, "notResponded": not_responded}))
}

#[cfg(test)]
#[path = "invitations_tests.rs"]
mod tests;
