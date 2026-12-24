//! Email/copy (RFC 8621 4.7) and Blob/copy (RFC 8620 6.3).
//!
//! Both copy from the account `fromAccountId` names into the sign-in's own
//! account (`accountId`). The source is that account too, or another's
//! account shared with the sign-in (shared.rs): there, only emails in
//! mailboxes where the sign-in has the IMAP `r` right can be copied, and
//! only blobs of such emails.
//!
//! - Email/copy adds a message to the destination mailbox sharing the
//!   original's blob (as IMAP COPY does), keeping its keywords and
//!   `receivedAt` unless the create sets them. Within one account the copy
//!   joins the original's thread; in another, the thread of a message there
//!   it refers to. As each Email is in exactly one mailbox here
//!   (`maxMailboxesPerEmail` = 1), a copy within the account is how an
//!   Email ends up in a second mailbox. `onSuccessDestroyOriginal` then
//!   destroys the originals with an implicit Email/set in the source
//!   account, which in a shared account needs the `t` and `e` rights.
//!   Messages sealed to their owner's keys (zero-access) aren't copied to
//!   another account, and the original owner's private IMAP annotations
//!   stay behind.
//! - Blob/copy within one account changes nothing: a blob the account can
//!   read keeps its id. From another account, the data is stored as an
//!   upload of the sign-in's account (`u<n>`), deduplicated by content.
use super::mail::{blob_bytes, email_set, no_adding, keyword_to_flag, meta_of_row, num_id, parse_utc, set_error, state_str};
use super::shared::SharedView;
use super::{account_id, Ctx, MethodError, MAX_OBJECTS};
use crate::db::{Account, Mailbox, MessageRow};
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};

type R = Result<Vec<(String, Value)>, MethodError>;

/// What an Email/copy create may hold (RFC 8621 4.7).
const COPY_PROPS: &[&str] = &["id", "mailboxIds", "keywords", "receivedAt"];

/// The account a /copy reads from: `fromAccountId`, which must be the
/// sign-in's own or one shared with it (with what it may do there). `ctx`
/// may be working in a shared account itself.
pub(super) async fn from_account(ctx: &Ctx, args: &Value) -> Result<(Account, Option<SharedView>), MethodError> {
    let from = match args.get("fromAccountId") {
        Some(Value::String(s)) => s,
        None | Some(Value::Null) => return Err(MethodError::invalid("fromAccountId is required")),
        Some(_) => return Err(MethodError::invalid("fromAccountId must be a string")),
    };
    let me = match &ctx.view {
        Some(v) => ctx.state.db.get_account(v.me).await?.ok_or_else(|| MethodError("serverFail", "Your account is gone.".into()))?,
        None => ctx.account.clone(),
    };
    if *from == account_id(&me) {
        return Ok((me, None));
    }
    match super::shared::shared_account(&ctx.state, &me, ctx.reach, from).await? {
        Some((owner, view)) => Ok((owner, Some(view))),
        None => Err(MethodError("fromAccountNotFound", "This sign-in can't copy from that account.".into())),
    }
}

/// An optional state argument (`ifInState`, `ifFromInState`, ...): a string or null.
fn state_arg<'a>(args: &'a Value, key: &str) -> Result<Option<&'a str>, MethodError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s)),
        Some(_) => Err(MethodError::invalid(format!("{key} must be a string or null"))),
    }
}

/// One Email/copy create, checked: the original's id, the mailbox to put
/// the copy in, and the flags and date it gets instead of the original's.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct CopyPlan {
    pub email: i64,
    pub mailbox: i64,
    pub flags: Option<String>,
    pub received_at: Option<i64>,
}

/// Check one Email/copy create. `resolve` turns `#creationId` references
/// into ids. Errors are SetErrors for `notCreated`.
pub(super) fn plan_copy(obj: &Value, resolve: &dyn Fn(&str) -> String) -> Result<CopyPlan, Value> {
    let Some(o) = obj.as_object() else {
        return Err(set_error("invalidProperties", "Each create must be an object"));
    };
    let bad: Vec<&String> = o.keys().filter(|k| !COPY_PROPS.contains(&k.as_str())).collect();
    if !bad.is_empty() {
        return Err(invalid_props(&bad, "Only mailboxIds, keywords and receivedAt can be set on a copy"));
    }
    let Some(src) = o.get("id").and_then(|v| v.as_str()) else {
        return Err(invalid_props(&["id"], "id names the Email to copy"));
    };
    let Some(email) = num_id(&resolve(src), 'e') else {
        return Err(set_error("notFound", "No such email"));
    };
    let Some(boxes) = o.get("mailboxIds").and_then(|v| v.as_object()) else {
        return Err(invalid_props(&["mailboxIds"], "mailboxIds must name a mailbox"));
    };
    let mut chosen = vec![];
    for (k, v) in boxes {
        match v {
            Value::Bool(true) => chosen.push(k),
            _ => return Err(invalid_props(&["mailboxIds"], "mailboxIds values must be true")),
        }
    }
    let mailbox = match chosen.as_slice() {
        [] => return Err(invalid_props(&["mailboxIds"], "mailboxIds must name a mailbox")),
        [one] => match num_id(&resolve(one), 'm') {
            Some(m) => m,
            None => return Err(invalid_props(&["mailboxIds"], "mailboxIds must name one of your mailboxes")),
        },
        _ => return Err(set_error("tooManyMailboxes", "An email can be in only one mailbox")),
    };
    let flags = match o.get("keywords") {
        None => None,
        Some(Value::Object(k)) => {
            let mut flags = vec![];
            for (kw, v) in k {
                if v != &Value::Bool(true) {
                    return Err(invalid_props(&["keywords"], "keywords values must be true"));
                }
                match keyword_to_flag(kw) {
                    Some(f) if !flags.contains(&f) => flags.push(f),
                    Some(_) => {}
                    None => return Err(invalid_props(&["keywords"], format!("{kw:?} isn't a valid keyword"))),
                }
            }
            Some(flags.join(" "))
        }
        Some(_) => return Err(invalid_props(&["keywords"], "keywords must be an object")),
    };
    let received_at = match o.get("receivedAt") {
        None => None,
        Some(Value::String(s)) => match parse_utc(s) {
            Some(t) => Some(t),
            None => return Err(invalid_props(&["receivedAt"], "receivedAt must be a UTCDate")),
        },
        Some(_) => return Err(invalid_props(&["receivedAt"], "receivedAt must be a UTCDate")),
    };
    Ok(CopyPlan { email, mailbox, flags, received_at })
}

fn invalid_props<S: AsRef<str>>(props: &[S], desc: impl Into<String>) -> Value {
    let mut e = set_error("invalidProperties", desc);
    e["properties"] = json!(props.iter().map(|p| p.as_ref()).collect::<Vec<_>>());
    e
}

/// Message-IDs a copy into another account threads by: those the message
/// refers to, then its own (so copies of one message share a thread).
pub(super) fn thread_refs(row: &MessageRow) -> Vec<String> {
    let meta = meta_of_row(row);
    let mut refs: Vec<String> = meta.references.into_iter().chain(meta.in_reply_to).collect();
    if !row.msgid.is_empty() {
        refs.push(row.msgid.clone());
    }
    refs.sort();
    refs.dedup();
    refs
}

/// `{}` as null, as /copy responses give "null if none" (RFC 8620 5.4, 6.3).
fn map_or_null(m: Map<String, Value>) -> Value {
    if m.is_empty() {
        Value::Null
    } else {
        Value::Object(m)
    }
}

async fn mailbox_cached(ctx: &Ctx, cache: &mut HashMap<i64, Option<Mailbox>>, id: i64) -> Result<Option<Mailbox>, MethodError> {
    if let Some(m) = cache.get(&id) {
        return Ok(m.clone());
    }
    let m = ctx.state.db.mailbox_by_id(id).await?;
    cache.insert(id, m.clone());
    Ok(m)
}

/// Email/copy, and the Email/set that `onSuccessDestroyOriginal` asks for.
pub async fn email_copy(ctx: &mut Ctx, args: &Value) -> R {
    let (from, view) = from_account(ctx, args).await?;
    let create = match args.get("create") {
        Some(Value::Object(m)) => m,
        _ => return Err(MethodError::invalid("create must be an object")),
    };
    if create.len() > MAX_OBJECTS {
        return Err(MethodError("requestTooLarge", format!("At most {MAX_OBJECTS} emails at a time.")));
    }
    let destroy_original = match args.get("onSuccessDestroyOriginal") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err(MethodError::invalid("onSuccessDestroyOriginal must be a boolean")),
    };
    let destroy_if = state_arg(args, "destroyFromIfInState")?;
    if let Some(s) = state_arg(args, "ifFromInState")? {
        if s != ctx.state.db.jmap_state(from.id).await?.to_string() {
            return Err(MethodError("stateMismatch", "The state of the account copied from has changed.".into()));
        }
    }
    let old_state = state_str(ctx).await?;
    if let Some(s) = state_arg(args, "ifInState")? {
        if s != old_state {
            return Err(MethodError("stateMismatch", "State changed.".into()));
        }
    }
    let plans: Vec<(&String, Result<CopyPlan, Value>)> = create.iter().map(|(cid, obj)| (cid, plan_copy(obj, &|s| ctx.id(s)))).collect();
    // The originals, in one query.
    let wanted: Vec<i64> = plans.iter().filter_map(|(_, p)| p.as_ref().ok().map(|p| p.email)).collect::<HashSet<_>>().into_iter().collect();
    let mut sources: HashMap<i64, MessageRow> = ctx.state.db.messages_by_ids(from.id, &wanted).await?.into_iter().map(|r| (r.id, r)).collect();
    // In a shared account, only what the sign-in may read.
    if let Some(v) = &view {
        sources.retain(|_, r| v.can_read(r.mailbox_id));
    }
    let across = from.id != ctx.account.id;
    // Quota and the message limit, as a copy counts as a new message.
    let dest = ctx.state.db.get_account(ctx.account.id).await?.unwrap_or_else(|| ctx.account.clone());
    let limit = crate::server::message_limit(&ctx.state, ctx.account.id).await?;
    let count = match limit {
        Some(_) => ctx.state.db.quota_usage(ctx.account.id).await?.0,
        None => 0,
    };
    let (mut added_bytes, mut added_count) = (0i64, 0i64);
    let mut mailboxes: HashMap<i64, Option<Mailbox>> = HashMap::new();
    let mut touched: HashSet<i64> = HashSet::new();
    let (mut created, mut not_created) = (Map::new(), Map::new());
    let mut originals: Vec<String> = vec![];
    let mut annotations: HashMap<(i64, i64), Vec<(i64, i64)>> = HashMap::new();
    for (cid, plan) in plans {
        let plan = match plan {
            Ok(p) => p,
            Err(e) => {
                not_created.insert(cid.clone(), e);
                continue;
            }
        };
        let Some(row) = sources.get(&plan.email) else {
            not_created.insert(cid.clone(), set_error("notFound", "No such email"));
            continue;
        };
        let mb = mailbox_cached(ctx, &mut mailboxes, plan.mailbox).await?;
        if let Some(mut e) = no_adding(ctx, mb.as_ref()) {
            if e["type"] == "invalidProperties" {
                e["properties"] = json!(["mailboxIds"]);
            }
            not_created.insert(cid.clone(), e);
            continue;
        }
        let Some(mb) = mb else { continue };
        // In a shared account, the flags the rights there allow.
        let flags = match &ctx.view {
            Some(v) => {
                let all = plan.flags.clone().unwrap_or_else(|| crate::imap::flags_without_recent(&row.flags));
                Some(all.split_whitespace().filter(|f| v.has(mb.id, crate::imap::acl::flag_right(f))).collect::<Vec<_>>().join(" "))
            }
            None => plan.flags.clone(),
        };
        if across && row.blob.starts_with("z/") {
            not_created.insert(cid.clone(), set_error("forbidden", "This email is sealed to its owner's keys."));
            continue;
        }
        if dest.quota_bytes > 0 && dest.used_bytes + added_bytes + row.size > dest.quota_bytes {
            not_created.insert(cid.clone(), set_error("overQuota", "Quota exceeded"));
            continue;
        }
        if limit.is_some_and(|l| count + added_count + 1 > l) {
            not_created.insert(cid.clone(), set_error("overQuota", "Too many messages"));
            continue;
        }
        let refs = if across { thread_refs(row) } else { vec![] };
        let Some(c) = ctx.state.db.copy_message(row.id, from.id, mb.id, flags.as_deref(), plan.received_at, &refs).await? else {
            // Destroyed since it was read.
            not_created.insert(cid.clone(), set_error("notFound", "No such email"));
            continue;
        };
        annotations.entry((c.src_mailbox, mb.id)).or_default().push((c.src_uid, c.uid));
        added_bytes += c.size;
        added_count += 1;
        // Train the spam filter as IMAP COPY does: copies into or out of Junk.
        let src_junk = mailbox_cached(ctx, &mut mailboxes, c.src_mailbox).await?.is_some_and(|m| m.special_use.contains("\\Junk"));
        let dst_junk = mb.special_use.contains("\\Junk");
        if src_junk != dst_junk && !(src_junk && mb.special_use.contains("\\Trash")) {
            crate::filter::bayes::learn_blob(&ctx.state, ctx.account.id, c.blob.clone(), dst_junk);
        }
        touched.insert(mb.id);
        let id = format!("e{}", c.id);
        ctx.created.insert(cid.clone(), id.clone());
        created.insert(cid.clone(), json!({"id": id, "blobId": format!("b{}", c.blob.replace('/', "_")), "threadId": format!("t{}", c.thread_id), "size": c.size}));
        originals.push(format!("e{}", row.id));
    }
    // Written once for the whole request, as IMAP COPY does.
    if added_bytes > 0 {
        ctx.state.db.add_usage(ctx.account.id, added_bytes).await?;
    }
    for ((src, dst), pairs) in &annotations {
        if across {
            ctx.state.db.copy_annotations_for(*src, *dst, pairs, ctx.account.id).await?;
        } else {
            ctx.state.db.copy_annotations(*src, *dst, pairs).await?;
        }
    }
    for mb in touched {
        // Zero-access, Open mode: resealed to the destination mailbox's key.
        crate::za::reseal_soon(&ctx.state, ctx.account.id, crate::za::Scope::Mailbox(mb));
        ctx.state.hub.notify(mb);
    }
    let mut out = vec![(
        "Email/copy".to_string(),
        json!({"fromAccountId": account_id(&from), "accountId": account_id(&ctx.account), "oldState": old_state,
            "newState": state_str(ctx).await?, "created": map_or_null(created), "notCreated": map_or_null(not_created)}),
    )];
    if destroy_original {
        // RFC 8620 5.4: one implicit Email/set in the source account, whose
        // response follows this one's.
        originals.sort();
        originals.dedup();
        let mut set = json!({"accountId": account_id(&from), "destroy": originals});
        if let Some(s) = destroy_if {
            set["ifInState"] = json!(s);
        }
        // By the rights there, where it's a shared account.
        let mut there = super::shared::ctx_in(ctx, from.clone(), view);
        let res = email_set(&mut there, &set).await;
        out.push(match res {
            Ok(v) => ("Email/set".to_string(), v),
            Err(e) => ("error".to_string(), json!({"type": e.0, "description": e.1})),
        });
    }
    Ok(out)
}

/// Whether the account can read `blob`, without reading whole messages
/// where that can be avoided.
async fn blob_exists(ctx: &Ctx, a: &Account, blob: &str) -> anyhow::Result<bool> {
    if let Some(id) = num_id(blob, 'S') {
        return Ok(ctx.reach.settings && ctx.state.db.sieve_script_by_id(a.id, id).await?.is_some());
    }
    if let Some(id) = num_id(blob, 'u') {
        return Ok(ctx.state.db.upload(a.id, ctx.reach, id).await?.is_some());
    }
    if let Some(key) = blob.strip_prefix('b') {
        return Ok(ctx.reach.mail && ctx.state.db.account_owns_blob(a.id, &key.replacen("a_", "a/", 1)).await?);
    }
    Ok(blob_bytes(&ctx.state, a, ctx.reach, blob).await?.is_some())
}

/// The media type a blob copied into another account is stored with.
pub(super) fn blob_type(blob: &str, upload_type: Option<&str>) -> String {
    if let Some(t) = upload_type {
        return t.to_string();
    }
    match blob.chars().next() {
        Some('b') => "message/rfc822",
        Some('S') => "application/sieve",
        _ => "application/octet-stream",
    }
    .into()
}

/// Blob/copy (RFC 8620 6.3).
pub async fn blob_copy(ctx: &mut Ctx, args: &Value) -> Result<Value, MethodError> {
    let (from, view) = from_account(ctx, args).await?;
    let ids = match args.get("blobIds") {
        Some(Value::Array(a)) => a,
        _ => return Err(MethodError::invalid("blobIds must be a list")),
    };
    if ids.len() > MAX_OBJECTS {
        return Err(MethodError("requestTooLarge", format!("At most {MAX_OBJECTS} blobs at a time.")));
    }
    let mut blobs = Vec::with_capacity(ids.len());
    for v in ids {
        match v.as_str() {
            Some(s) if !s.is_empty() && s.len() <= 255 => blobs.push(ctx.id(s)),
            _ => return Err(MethodError::invalid("blobIds must be ids")),
        }
    }
    let same = from.id == ctx.account.id;
    let max = ctx.state.settings().limits.max_message_bytes as usize;
    let (mut copied, mut not_copied) = (Map::new(), Map::new());
    for blob in blobs {
        if copied.contains_key(&blob) || not_copied.contains_key(&blob) {
            continue;
        }
        if same {
            // Already in this account: the same blob, under the same id.
            if blob_exists(ctx, &from, &blob).await? {
                copied.insert(blob.clone(), json!(blob));
            } else {
                not_copied.insert(blob, set_error("notFound", "No such blob"));
            }
            continue;
        }
        let found = match &view {
            Some(v) => super::shared::blob_bytes(&ctx.state, &from, v, ctx.reach, &blob).await?,
            None => blob_bytes(&ctx.state, &from, ctx.reach, &blob).await?,
        };
        let Some(data) = found else {
            not_copied.insert(blob, set_error("notFound", "No such blob"));
            continue;
        };
        if data.len() > max {
            not_copied.insert(blob, set_error("tooLarge", format!("Blobs may be at most {max} bytes")));
            continue;
        }
        // Uploads aren't shared, so only the sign-in's own could be one.
        let upload_type = match num_id(&blob, 'u').filter(|_| view.is_none()) {
            Some(n) => ctx.state.db.upload(from.id, ctx.reach, n).await?.map(|u| u.2),
            None => None,
        };
        let ctype = blob_type(&blob, upload_type.as_deref());
        let key = ctx.state.blobs.put_message(&data).await?;
        let id = format!("u{}", ctx.state.db.add_upload(ctx.account.id, ctx.reach, &key, data.len() as i64, &ctype).await?);
        copied.insert(blob, json!(id));
    }
    Ok(json!({"fromAccountId": account_id(&from), "accountId": account_id(&ctx.account), "copied": map_or_null(copied), "notCopied": map_or_null(not_copied)}))
}

#[cfg(test)]
#[path = "copy_tests.rs"]
mod copy_tests;
