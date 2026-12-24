//! Mailbox/set in an account shared with the sign-in (RFC 8621 §2.5, with
//! RFC 4314 §4's rights): `k` on a mailbox to make one in it, `x` to rename
//! or destroy one, both to move one. The top level is the owner's alone, as
//! are the mailboxes their mail depends on (Inbox, Sent, ...).
//!
//! A mailbox the sign-in can't see is never named: an id of one is as
//! unknown as one that never was, and where one is in the way (inside the
//! mailbox to change, or holding the name asked for) the answer is the
//! plain refusal any missing right gets.
use super::mail::{display_name, listed_mailboxes, mailbox_json, num_id, parent_name, remove_mailbox, set_error, state_str, subscribed, unsettable};
use super::shared::{is_inside, SharedView};
use super::{account_id, Ctx, MethodError, MAX_OBJECTS};
use crate::db::{Db, Mailbox};
use crate::imap::utf7;
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::sync::Arc;

/// As IMAP's CREATE takes: a whole name, and how many levels it has.
const MAX_NAME: usize = 255;
const MAX_DEPTH: usize = 32;

type Done<T> = Result<Result<T, Value>, MethodError>;

fn refused() -> Value {
    set_error("forbidden", "You may not do that here")
}

fn invalid(property: &str, why: &str) -> Value {
    let mut e = set_error("invalidProperties", why);
    e["properties"] = json!([property]);
    e
}

/// A mailbox's `name` as stored (one level).
fn leaf(name: Option<&Value>) -> Result<String, Value> {
    let name = name.and_then(|v| v.as_str()).unwrap_or("").trim();
    if name.is_empty() || name.len() > MAX_NAME || name.contains('/') || name.chars().any(|c| c.is_control()) {
        return Err(invalid("name", "name must be non-empty and not contain '/'"));
    }
    Ok(utf7::encode(name))
}

pub(crate) fn fits(full: &str) -> bool {
    full.len() <= MAX_NAME && full.split('/').count() <= MAX_DEPTH
}

/// How names are compared: as shown, whatever the case.
pub(crate) fn folded(name: &str) -> String {
    utf7::decode(name).unwrap_or_else(|| name.to_string()).to_ascii_lowercase()
}

pub(super) async fn mailbox_set(ctx: &mut Ctx, args: &Value) -> Result<Value, MethodError> {
    let object = |k: &str| args.get(k).and_then(|v| v.as_object()).cloned().unwrap_or_default();
    let (create_args, update_args) = (object("create"), object("update"));
    let destroy_ids: Vec<String> = args.get("destroy").and_then(|v| v.as_array()).into_iter().flatten().filter_map(|v| v.as_str().map(String::from)).collect();
    if create_args.len() + update_args.len() + destroy_ids.len() > MAX_OBJECTS {
        return Err(MethodError("requestTooLarge", "Too many mailboxes.".into()));
    }
    let old_state = state_str(ctx).await?;
    if args.get("ifInState").and_then(|v| v.as_str()).is_some_and(|s| s != old_state) {
        return Err(MethodError("stateMismatch", "State changed.".into()));
    }
    let (mut created, mut not_created) = (Map::new(), Map::new());
    let (mut updated, mut not_updated) = (Map::new(), Map::new());
    let (mut destroyed, mut not_destroyed) = (vec![], Map::new());
    for (cid, obj) in &create_args {
        match create(ctx, obj).await? {
            Ok((id, made)) => {
                ctx.created.insert(cid.clone(), id);
                created.insert(cid.clone(), made);
            }
            Err(e) => {
                not_created.insert(cid.clone(), e);
            }
        }
    }
    for (id, patch) in &update_args {
        match update(ctx, id, patch).await? {
            Ok(()) => updated.insert(id.clone(), Value::Null),
            Err(e) => not_updated.insert(id.clone(), e),
        };
    }
    let remove_emails = args.get("onDestroyRemoveEmails").and_then(|v| v.as_bool()).unwrap_or(false);
    for id in destroy_ids {
        match remove(ctx, &id, remove_emails).await? {
            Ok(()) => destroyed.push(id),
            Err(e) => {
                not_destroyed.insert(id, e);
            }
        }
    }
    Ok(json!({"accountId": account_id(&ctx.account), "oldState": old_state, "newState": state_str(ctx).await?,
        "created": created, "updated": updated, "destroyed": destroyed,
        "notCreated": not_created, "notUpdated": not_updated, "notDestroyed": not_destroyed}))
}

/// The mailbox `id` names, of those the sign-in sees.
fn seen<'a>(ctx: &Ctx, listed: &'a [Mailbox], id: &str) -> Option<&'a Mailbox> {
    num_id(&ctx.id(id), 'm').and_then(|n| listed.iter().find(|m| m.id == n))
}

async fn create(ctx: &mut Ctx, obj: &Value) -> Done<(String, Value)> {
    let Some(obj) = obj.as_object() else { return Ok(Err(set_error("invalidProperties", "A mailbox is an object"))) };
    // A role or sharing is the owner's to give.
    if let Some((k, _)) = obj.iter().find(|(k, v)| !v.is_null() && !["name", "parentId", "sortOrder", "isSubscribed"].contains(&k.as_str())) {
        return Ok(Err(unsettable(k)));
    }
    let name = match leaf(obj.get("name")) {
        Ok(n) => n,
        Err(e) => return Ok(Err(e)),
    };
    let subscribe = match obj.get("isSubscribed") {
        None => true,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Ok(Err(invalid("isSubscribed", "isSubscribed must be true or false"))),
    };
    let listed = listed_mailboxes(ctx).await?;
    let parent = match obj.get("parentId") {
        None | Some(Value::Null) => return Ok(Err(refused())),
        Some(p) => match p.as_str().and_then(|p| seen(ctx, &listed, p)) {
            Some(m) => m,
            None => return Ok(Err(invalid("parentId", "parentId not found"))),
        },
    };
    let Some(view) = ctx.view.clone().filter(|v| v.has(parent.id, 'k')) else { return Ok(Err(refused())) };
    let (id, full) = match ctx.state.db.create_child_mailbox(parent.id, &name).await? {
        Child::Made(id, full) => (id, full),
        Child::TooLong => return Ok(Err(invalid("name", "The mailbox's full name is too long"))),
        Child::Taken(by) if view.lists(by) => return Ok(Err(set_error("alreadyExists", "A mailbox with that name exists"))),
        Child::Taken(_) | Child::NoParent => return Ok(Err(refused())),
    };
    // Its ACL is its parent's, so the sign-in's rights are too.
    if let Some(v) = ctx.view.as_mut() {
        Arc::make_mut(v).add(id, view.rights(parent.id).unwrap_or_default().to_string());
    }
    let sub = format!("{}{full}", view.prefix);
    if subscribe {
        ctx.state.db.subscribe(view.me, &sub).await?;
    } else {
        ctx.state.db.unsubscribe(view.me, &sub).await?;
    }
    ctx.state.hub.notify(id);
    ctx.state.event("info", "jmap", &format!("account {} made mailbox {id} in account {}", view.me, ctx.account.id));
    let listed = listed_mailboxes(ctx).await?;
    let sid = format!("m{id}");
    let mut made = json!({"id": sid});
    if let Some(m) = listed.iter().find(|m| m.id == id) {
        let subs = subscribed(ctx).await?;
        let now = mailbox_json(ctx, m, &listed, &subs).await?;
        for k in ["totalEmails", "unreadEmails", "totalThreads", "unreadThreads", "sortOrder", "myRights", "isSubscribed"] {
            made[k] = now[k].clone();
        }
    }
    Ok(Ok((sid, made)))
}

async fn update(ctx: &mut Ctx, id: &str, patch: &Value) -> Done<()> {
    let all = ctx.state.db.list_mailboxes(ctx.account.id).await?;
    let Some(view) = ctx.view.clone() else { return Ok(Err(refused())) };
    let listed: Vec<Mailbox> = all.iter().filter(|m| view.lists(m.id)).cloned().collect();
    let Some(m) = seen(ctx, &listed, id) else { return Ok(Err(set_error("notFound", "No such mailbox"))) };
    let Some(patch) = patch.as_object() else { return Ok(Err(set_error("invalidPatch", "Patch must be an object"))) };
    // RFC 8620 §5.3: other properties may be sent back as they are.
    if patch.keys().any(|k| k != "name" && k != "parentId") {
        let subs = subscribed(ctx).await?;
        let now = mailbox_json(ctx, m, &listed, &subs).await?;
        if let Some((k, _)) = patch.iter().find(|(k, v)| *k != "name" && *k != "parentId" && now.get(k.as_str()) != Some(*v)) {
            return Ok(Err(unsettable(k)));
        }
    }
    let kept = m.name.rsplit('/').next().unwrap_or(&m.name);
    let name = match patch.get("name") {
        Some(n) if n.as_str() != Some(&display_name(m)) => match leaf(Some(n)) {
            Ok(n) => n,
            Err(e) => return Ok(Err(e)),
        },
        _ => kept.to_string(),
    };
    // The parent as the sign-in sees it: none, where it isn't shared.
    let shown = parent_name(&m.name).and_then(|p| listed.iter().find(|x| x.name == p));
    let to = match patch.get("parentId") {
        None => None,
        Some(Value::Null) if shown.is_none() => None,
        Some(Value::Null) => return Ok(Err(refused())),
        Some(p) => match p.as_str().and_then(|p| seen(ctx, &listed, p)) {
            Some(p) if p.id == m.id || is_inside(p, m) => return Ok(Err(invalid("parentId", "A mailbox can't go inside itself"))),
            Some(p) => Some(p).filter(|p| shown.map(|s| s.id) != Some(p.id)),
            None => return Ok(Err(invalid("parentId", "parentId not found"))),
        },
    };
    if to.is_none() && name == kept {
        return Ok(Ok(()));
    }
    if !view.can_change(m, &all) || to.is_some_and(|p| !view.has(p.id, 'k')) {
        return Ok(Err(refused()));
    }
    let full = match to.map(|p| p.name.as_str()).or_else(|| parent_name(&m.name)) {
        Some(p) => format!("{p}/{name}"),
        None => name,
    };
    let renamed = match renamed(&view, &all, m, &full) {
        Ok(r) => r,
        Err(Blocked::Taken) => return Ok(Err(invalid("name", "a mailbox with that name exists"))),
        Err(Blocked::Hidden) => return Ok(Err(refused())),
        Err(Blocked::TooLong) => return Ok(Err(invalid("name", "The mailbox's full name is too long"))),
    };
    let db = &ctx.state.db;
    db.rename_mailbox_keep_subscriptions(ctx.account.id, &m.name, &full, '/').await?;
    // The sign-in's own subscriptions are by name too.
    let subs = db.subscriptions(view.me).await?;
    for (x, new) in renamed {
        let old = format!("{}{}", view.prefix, x.name);
        if subs.contains(&old) {
            db.unsubscribe(view.me, &old).await?;
            db.subscribe(view.me, &format!("{}{new}", view.prefix)).await?;
        }
        ctx.state.hub.notify(x.id);
    }
    ctx.state.event("info", "jmap", &format!("account {} renamed or moved mailbox {} of account {}", view.me, m.id, ctx.account.id));
    Ok(Ok(()))
}

/// Why mailboxes can't be renamed.
pub(crate) enum Blocked {
    /// Another mailbox has the name.
    Taken,
    /// As `Taken`, by one the sign-in doesn't see, or the name is INBOX.
    Hidden,
    TooLong,
}

/// `m` and everything inside it, each with its name once `m`'s is `full`.
pub(crate) fn renamed<'a>(view: &SharedView, all: &'a [Mailbox], m: &Mailbox, full: &str) -> Result<Vec<(&'a Mailbox, String)>, Blocked> {
    let (moving, staying): (Vec<&Mailbox>, Vec<&Mailbox>) = all.iter().partition(|x| x.id == m.id || is_inside(x, m));
    let renamed: Vec<(&Mailbox, String)> = moving.iter().map(|x| (*x, format!("{full}{}", &x.name[m.name.len()..]))).collect();
    let taken: HashMap<String, i64> = staying.iter().map(|x| (folded(&x.name), x.id)).collect();
    let clashes: Vec<i64> = renamed.iter().filter_map(|(_, new)| taken.get(&folded(new)).copied()).collect();
    if full.eq_ignore_ascii_case("INBOX") {
        return Err(Blocked::Hidden);
    }
    if !clashes.is_empty() {
        return Err(if clashes.iter().all(|id| view.lists(*id)) { Blocked::Taken } else { Blocked::Hidden });
    }
    if renamed.iter().any(|(_, new)| !fits(new)) {
        return Err(Blocked::TooLong);
    }
    Ok(renamed)
}

async fn remove(ctx: &mut Ctx, id: &str, remove_emails: bool) -> Done<()> {
    let all = ctx.state.db.list_mailboxes(ctx.account.id).await?;
    let Some(view) = ctx.view.clone() else { return Ok(Err(refused())) };
    let Some(m) = seen(ctx, &all, id).filter(|m| view.lists(m.id)) else { return Ok(Err(set_error("notFound", "No such mailbox"))) };
    if !view.can_change(m, &all) {
        return Ok(Err(refused()));
    }
    if all.iter().any(|x| is_inside(x, m)) {
        return Ok(Err(set_error("mailboxHasChild", "Delete child mailboxes first")));
    }
    if ctx.state.db.mailbox_counts(m.id).await?.0 > 0 {
        // Whether there's mail isn't told to someone who can't read it.
        if !view.can_read(m.id) || (remove_emails && !view.can_remove(m.id)) {
            return Ok(Err(refused()));
        }
        if !remove_emails {
            return Ok(Err(set_error("mailboxHasEmail", "Mailbox is not empty")));
        }
    }
    remove_mailbox(ctx, m).await?;
    ctx.state.db.unsubscribe(view.me, &format!("{}{}", view.prefix, m.name)).await?;
    ctx.state.event("info", "jmap", &format!("account {} destroyed mailbox {} of account {}", view.me, m.id, ctx.account.id));
    Ok(Ok(()))
}

/// What came of [`Db::create_child_mailbox`].
pub(crate) enum Child {
    /// Its id and full name.
    Made(i64, String),
    /// The mailbox that has the name.
    Taken(i64),
    TooLong,
    NoParent,
}

impl Db {
    /// Make a mailbox in `parent` with a copy of its ACL, negative entries
    /// included (RFC 4314 §4), so whoever makes it has the rights they had
    /// there and no more. Both at once: it never exists without its ACL.
    pub(crate) async fn create_child_mailbox(&self, parent: i64, leaf: &str) -> anyhow::Result<Child> {
        use sqlx::Row;
        let mut tx = self.begin().await?;
        let Some(p) = sqlx::query("SELECT account_id, name FROM mailboxes WHERE id = $1").bind(parent).fetch_optional(&mut *tx.tx).await? else {
            return Ok(Child::NoParent);
        };
        let (account, full) = (p.get::<i64, _>(0), format!("{}/{leaf}", p.get::<String, _>(1)));
        if !fits(&full) {
            return Ok(Child::TooLong);
        }
        let want = folded(&full);
        let names = sqlx::query("SELECT id, name FROM mailboxes WHERE account_id = $1").bind(account).fetch_all(&mut *tx.tx).await?;
        if let Some(r) = names.iter().find(|r| folded(&r.get::<String, _>(1)) == want) {
            return Ok(Child::Taken(r.get(0)));
        }
        let id: i64 = sqlx::query("INSERT INTO mailboxes (account_id, name, uidvalidity) VALUES ($1, $2, $3) RETURNING id")
            .bind(account)
            .bind(&full)
            .bind(crate::util::next_uidvalidity())
            .fetch_one(&mut *tx.tx)
            .await?
            .get(0);
        sqlx::query("INSERT INTO acl (mailbox_id, identifier, rights) SELECT $1, identifier, rights FROM acl WHERE mailbox_id = $2").bind(id).bind(parent).execute(&mut *tx.tx).await?;
        Self::log_change(&mut tx, account, "Mailbox", id, "c").await?;
        tx.commit().await?;
        Ok(Child::Made(id, full))
    }
}
