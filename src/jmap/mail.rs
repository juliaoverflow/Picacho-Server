//! JMAP Mail (RFC 8621), Submission and Quota methods.
//!
//! Ids: accounts `a<n>`, mailboxes `m<n>`, emails `e<n>`, threads `t<n>`,
//! identities `i<n>`; blobs `b<hex>` (whole message), `p<email>_<part>`
//! (decoded body part) and `u<n>` (upload). Each Email lives in exactly one
//! mailbox (`maxMailboxesPerEmail` = 1).
use super::mailbox_query::{self, query_state, Query, Tree, TreeFlags};
use super::{account_id, search, Ctx, MethodError, MAX_OBJECTS};
use crate::auth::Access;
use crate::db::{Account, Mailbox, MessageRow};
use crate::imap::utf7;
use crate::mime::{self, EmailAddr, Meta, Part};
use crate::state::State;
use base64::Engine;
use futures::StreamExt;
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};

type R = Result<Vec<(String, Value)>, MethodError>;

pub async fn call(ctx: &mut Ctx, name: &str, args: &Value) -> R {
    let need = |cap: &str| -> Result<(), MethodError> {
        if ctx.using.iter().any(|u| u == cap) {
            Ok(())
        } else {
            Err(MethodError("unknownMethod", format!("{cap} not in 'using'")))
        }
    };
    if name == "Core/echo" {
        return Ok(vec![(name.into(), args.clone())]);
    }
    if !ctx.reach.settings && (name == "Identity/set" || ["VacationResponse/", "SieveScript/", "MaskedEmail/"].iter().any(|t| name.starts_with(t))) {
        return Err(MethodError("forbidden", "This app wasn't given access to mail settings.".into()));
    }
    if !ctx.reach.send && matches!(name, "EmailSubmission/set" | "MDN/send") {
        return Err(MethodError("forbidden", "This app wasn't given permission to send mail.".into()));
    }
    if name.starts_with("VacationResponse/") || name.starts_with("SieveScript/") {
        return super::extra::call(ctx, name, args).await;
    }
    // RFC 8620 7.2: per sign-in, without an accountId.
    if name.starts_with("PushSubscription/") {
        return super::push::call(ctx, name, args).await;
    }
    if name.starts_with("MaskedEmail/") {
        need(super::MASKED_EMAIL)?;
        ctx.check_account(args)?;
        return super::masked::call(ctx, name, args).await;
    }
    if name.starts_with("ShareInvitation") {
        need(super::SHARE_INVITATIONS)?;
        ctx.check_account(args)?;
        return super::invitations::call(ctx, name, args).await;
    }
    if name.starts_with("FileNode/") {
        need(super::FILENODE)?;
        // Another's account sharing folders (filenode_share.rs).
        let shared = super::shared::resolve(ctx, args).await?;
        if shared.is_none() {
            ctx.check_account(args)?;
        }
        if ctx.reach.files == Access::None {
            return Err(MethodError("accountNotSupportedByMethod", "This app wasn't given access to files.".into()));
        }
        let shares = !ctx.read_only && ctx.reach.share_files && name == "FileNode/set" && super::filenode_share::only_shares(args);
        if (ctx.read_only || ctx.reach.files < Access::Write) && !shares && matches!(name, "FileNode/set" | "FileNode/copy") {
            return Err(MethodError("forbidden", "This token has read-only access to files.".into()));
        }
        if let Some((owner, view)) = shared {
            return super::shared::call(ctx, owner, view, name, args).await;
        }
        return super::filenode::call(ctx, name, args).await;
    }
    // JMAP for Calendars and Contacts, and Principals (RFC 9670).
    let dav_cap = match name.split('/').next().unwrap_or("") {
        "Calendar" | "CalendarEvent" | "ParticipantIdentity" | "CalendarEventNotification" => Some(super::CALENDARS),
        // Its own capability in the draft that has it; the calendars' does too.
        "CalendarPreferences" if ctx.using.iter().any(|u| u == super::CALENDAR_PREFERENCES) => Some(super::CALENDAR_PREFERENCES),
        "CalendarPreferences" => Some(super::CALENDARS),
        "AddressBook" | "ContactCard" => Some(super::CONTACTS),
        "Principal" | "ShareNotification" => Some(super::PRINCIPALS),
        "TaskList" | "Task" | "TaskNotification" => Some(super::TASKS),
        _ => None,
    };
    if let Some(cap) = dav_cap {
        need(cap)?;
        // Free/busy is read out of calendars; a ShareNotification names a
        // calendar or an address book.
        let reach = match cap {
            super::CONTACTS => ctx.reach.contacts,
            super::PRINCIPALS if name == "Principal/getAvailability" => ctx.reach.calendars,
            super::PRINCIPALS if name.starts_with("ShareNotification/") && ctx.reach.mail => ctx.reach.calendars.min(ctx.reach.contacts),
            // Each is held to its own data's (notify.rs).
            super::PRINCIPALS if name.starts_with("ShareNotification/") => ctx.reach.calendars.max(ctx.reach.contacts).max(ctx.reach.files),
            super::PRINCIPALS => Access::Write,
            _ => ctx.reach.calendars,
        };
        if reach == Access::None {
            return Err(MethodError("accountNotSupportedByMethod", "This app wasn't given access to this.".into()));
        }
        // Another's account sharing calendars or address books (shared.rs).
        let shared = if super::shared::is_dav_method(name) { super::shared::resolve(ctx, args).await? } else { None };
        if shared.is_none() {
            ctx.check_account(args)?;
        }
        if (ctx.read_only || reach == Access::Read) && (name.ends_with("/set") || name.ends_with("/copy")) {
            return Err(MethodError("forbidden", "This token has read-only access.".into()));
        }
        if let Some((owner, view)) = shared {
            return super::shared::call(ctx, owner, view, name, args).await;
        }
        return super::dav::call(ctx, name, args).await;
    }
    match name {
        "Mailbox/get" | "Mailbox/changes" | "Mailbox/query" | "Mailbox/queryChanges" | "Mailbox/set" | "Email/get"
        | "Email/changes" | "Email/query" | "Email/queryChanges" | "Email/set" | "Email/import" | "Thread/get"
        | "Thread/changes" | "SearchSnippet/get" => need(super::MAIL)?,
        "Identity/get" | "Identity/set" | "Identity/changes" | "EmailSubmission/get" | "EmailSubmission/set" | "EmailSubmission/query"
        | "EmailSubmission/changes" => need(super::SUBMISSION)?,
        "Quota/get" | "Quota/changes" => need(super::QUOTA)?,
        "Blob/upload" | "Blob/get" | "Blob/lookup" => need(super::BLOB)?,
        "Email/parse" | "Email/copy" => need(super::MAIL)?,
        // A core method (RFC 8620 6.3), also asked for alongside mail or blobs.
        "Blob/copy" => need(super::CORE).or_else(|_| need(super::MAIL)).or_else(|_| need(super::BLOB))?,
        "MDN/send" | "MDN/parse" => need(super::MDN)?,
        "Quota/query" => need(super::QUOTA)?,
        "EmailSubmission/queryChanges" => need(super::SUBMISSION)?,
        _ => return Err(MethodError("unknownMethod", format!("Unknown method {name}"))),
    }
    // Another's account shared with this sign-in (shared.rs), or its own.
    let shared = super::shared::resolve(ctx, args).await?;
    if shared.is_none() {
        ctx.check_account(args)?;
    }
    if ctx.read_only && matches!(name, "Mailbox/set" | "Email/set" | "Email/import" | "Email/copy" | "EmailSubmission/set" | "Identity/set" | "Blob/upload" | "Blob/copy" | "MDN/send") {
        return Err(MethodError("forbidden", "This token has read-only access.".into()));
    }
    if let Some((owner, view)) = shared {
        return super::shared::call(ctx, owner, view, name, args).await;
    }
    let one = |v: Value| Ok(vec![(name.to_string(), v)]);
    match name {
        "Mailbox/get" => one(mailbox_get(ctx, args).await?),
        "Mailbox/changes" => one(changes(ctx, args, "Mailbox").await?),
        "Mailbox/query" => one(mailbox_query(ctx, args).await?),
        "Mailbox/set" => one(mailbox_set(ctx, args).await?),
        "Email/get" => one(email_get(ctx, args).await?),
        "Email/changes" => one(changes(ctx, args, "Email").await?),
        "Email/query" => one(email_query(ctx, args).await?),
        "Email/set" => one(email_set(ctx, args).await?),
        "Email/import" => one(email_import(ctx, args).await?),
        "Thread/get" => one(thread_get(ctx, args).await?),
        "Thread/changes" => one(changes(ctx, args, "Thread").await?),
        "SearchSnippet/get" => one(snippets(ctx, args).await?),
        "Identity/get" => one(super::submission::identity_get(ctx, args).await?),
        "Identity/set" => one(super::submission::identity_set(ctx, args).await?),
        "Identity/changes" => one(changes(ctx, args, "Identity").await?),
        "EmailSubmission/changes" => one(changes(ctx, args, "EmailSubmission").await?),
        "Quota/changes" => {
            let st = state_str(ctx).await?;
            let since = args.get("sinceState").and_then(|v| v.as_str()).unwrap_or("");
            one(json!({"accountId": account_id(&ctx.account), "oldState": since, "newState": st,
                "hasMoreChanges": false, "created": [], "updated": [], "destroyed": []}))
        }
        "EmailSubmission/get" => one(super::submission::submission_get(ctx, args).await?),
        "EmailSubmission/query" => one(super::submission::submission_query(ctx, args).await?),
        "EmailSubmission/set" => super::submission::submission_set(ctx, args).await,
        "Blob/upload" => one(super::blob::blob_upload(ctx, args).await?),
        "Blob/get" => one(super::blob::blob_get(ctx, args).await?),
        "Blob/lookup" => one(super::blob::blob_lookup(ctx, args).await?),
        "MDN/parse" => one(super::blob::mdn_parse(ctx, args).await?),
        "Quota/query" if !ctx.reach.mail => one(super::without_mail::quota_query(ctx, args).await?),
        "Quota/query" => {
            let types: Vec<String> = args.get("filter").and_then(|f| f.get("types")).and_then(|t| t.as_array()).into_iter().flatten().filter_map(|x| x.as_str().map(String::from)).collect();
            let ids: Vec<&str> = if types.is_empty() || types.iter().any(|t| t == "Email" || t == "Mail") { vec!["q0"] } else { vec![] };
            one(json!({"accountId": account_id(&ctx.account), "queryState": state_str(ctx).await?, "canCalculateChanges": false, "position": 0, "ids": ids, "total": ids.len()}))
        }
        "Email/copy" => super::copy::email_copy(ctx, args).await,
        "Blob/copy" => one(super::copy::blob_copy(ctx, args).await?),
        "Mailbox/queryChanges" => one(mailbox_query_changes(ctx, args).await?),
        "EmailSubmission/queryChanges" => one(super::submission::submission_query_changes(ctx, args).await?),
        "Email/parse" => one(super::blob::email_parse(ctx, args).await?),
        "MDN/send" => super::blob::mdn_send(ctx, args).await,
        "Quota/get" => one(quota_get(ctx, args).await?),
        "Email/queryChanges" => one(email_query_changes(ctx, args).await?),
        _ => unreachable!(),
    }
}

/// The reading methods a shared account offers (shared.rs); `ctx.view`
/// limits each to what the sign-in may see.
pub(super) async fn read_call(ctx: &mut Ctx, name: &str, args: &Value) -> R {
    let v = match name {
        "Mailbox/get" => mailbox_get(ctx, args).await?,
        "Mailbox/query" => mailbox_query(ctx, args).await?,
        "Mailbox/changes" => changes(ctx, args, "Mailbox").await?,
        "Email/get" => email_get(ctx, args).await?,
        "Email/query" => email_query(ctx, args).await?,
        "Email/changes" => changes(ctx, args, "Email").await?,
        "Thread/get" => thread_get(ctx, args).await?,
        "Thread/changes" => changes(ctx, args, "Thread").await?,
        "SearchSnippet/get" => snippets(ctx, args).await?,
        _ => return Err(MethodError("accountNotSupportedByMethod", format!("{name} isn't offered in shared accounts."))),
    };
    Ok(vec![(name.to_string(), v)])
}

/// The account's mailboxes the request may see: all, or in a shared
/// account those shared with the sign-in.
pub(super) async fn listed_mailboxes(ctx: &Ctx) -> Result<Vec<Mailbox>, MethodError> {
    let mut all = ctx.state.db.list_mailboxes(ctx.account.id).await?;
    if let Some(v) = &ctx.view {
        all.retain(|m| v.lists(m.id));
    }
    Ok(all)
}

/// Names of the subscribed mailboxes: the sign-in's own subscriptions, to
/// `Shared/<owner>/<name>` in a shared account.
pub(super) async fn subscribed(ctx: &Ctx) -> Result<HashSet<String>, MethodError> {
    Ok(match &ctx.view {
        None => ctx.state.db.subscriptions(ctx.account.id).await?.into_iter().collect(),
        Some(v) => ctx.state.db.subscriptions(v.me).await?.into_iter().filter_map(|s| s.strip_prefix(&v.prefix).map(String::from)).collect(),
    })
}

/// The account's messages the request may read.
async fn readable_messages(ctx: &Ctx) -> Result<Vec<MessageRow>, MethodError> {
    Ok(match &ctx.view {
        None => ctx.state.db.account_messages(ctx.account.id).await?,
        Some(v) => ctx.state.db.messages_in_mailboxes(&v.readable()).await?,
    })
}

/// These messages of the account, of those the request may read.
async fn readable_by_ids(ctx: &Ctx, ids: &[i64]) -> Result<Vec<MessageRow>, MethodError> {
    let mut rows = ctx.state.db.messages_by_ids(ctx.account.id, ids).await?;
    if let Some(v) = &ctx.view {
        rows.retain(|r| v.can_read(r.mailbox_id));
    }
    Ok(rows)
}

pub(super) async fn state_str(ctx: &Ctx) -> Result<String, MethodError> {
    Ok(ctx.state.db.state_for(ctx.account.id, ctx.reach).await?.to_string())
}

pub(super) fn num_id(s: &str, prefix: char) -> Option<i64> {
    s.strip_prefix(prefix)?.parse().ok()
}

pub(super) fn utc(ts: i64) -> String {
    crate::time::utc_date(ts)
}

pub(super) fn parse_utc(s: &str) -> Option<i64> {
    crate::time::parse_rfc3339(s).map(|d| d.timestamp())
}

/// Requested ids (`null` means all) and the properties to return.
pub(super) fn ids_arg(ctx: &Ctx, args: &Value) -> Result<Option<Vec<String>>, MethodError> {
    match args.get("ids") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(a)) => {
            if a.len() > MAX_OBJECTS {
                return Err(MethodError("requestTooLarge", "Too many ids.".into()));
            }
            Ok(Some(a.iter().filter_map(|v| v.as_str().map(|s| ctx.id(s))).collect()))
        }
        _ => Err(MethodError::invalid("ids must be an array or null")),
    }
}

pub(super) fn props_arg(args: &Value, default: &[&str]) -> Vec<String> {
    match args.get("properties").and_then(|v| v.as_array()) {
        Some(p) => {
            let mut v: Vec<String> = p.iter().filter_map(|x| x.as_str().map(String::from)).collect();
            if !v.iter().any(|x| x == "id") {
                v.push("id".into());
            }
            v
        }
        None => default.iter().map(|s| s.to_string()).collect(),
    }
}

pub(super) fn pick(obj: Map<String, Value>, props: &[String]) -> Value {
    Value::Object(obj.into_iter().filter(|(k, _)| props.iter().any(|p| p == k)).collect())
}

// ---------------------------------------------------------------- keywords

pub fn flag_to_keyword(f: &str) -> Option<String> {
    Some(match f.to_ascii_lowercase().as_str() {
        "\\seen" => "$seen".into(),
        "\\flagged" => "$flagged".into(),
        "\\answered" => "$answered".into(),
        "\\draft" => "$draft".into(),
        "\\deleted" | "\\recent" => return None,
        other if other.starts_with('\\') => return None,
        other => other.to_string(),
    })
}

pub fn keyword_to_flag(k: &str) -> Option<String> {
    let k = k.to_ascii_lowercase();
    Some(match k.as_str() {
        "$seen" => "\\Seen".into(),
        "$flagged" => "\\Flagged".into(),
        "$answered" => "\\Answered".into(),
        "$draft" => "\\Draft".into(),
        _ => {
            if k.is_empty() || k.len() > 128 || !k.bytes().all(|c| c > b' ' && c < 0x7f && !b"(){%*\"\\]".contains(&c)) {
                return None;
            }
            k
        }
    })
}

fn keywords_of(flags: &str) -> Map<String, Value> {
    flags.split_whitespace().filter_map(flag_to_keyword).map(|k| (k, Value::Bool(true))).collect()
}

fn has_keyword(flags: &str, kw: &str) -> bool {
    keywords_of(flags).contains_key(&kw.to_ascii_lowercase())
}

// ---------------------------------------------------------------- mailboxes

pub(super) fn role_of(m: &Mailbox) -> Option<&'static str> {
    if m.name == "INBOX" {
        return Some("inbox");
    }
    Some(match m.special_use.as_str() {
        "\\Sent" => "sent",
        "\\Drafts" => "drafts",
        "\\Trash" => "trash",
        "\\Junk" => "junk",
        "\\Archive" => "archive",
        "\\All" => "all",
        "\\Flagged" => "flagged",
        crate::snooze::ROLE => "snoozed",
        "\\Memos" => "memos",
        _ => return None,
    })
}

fn special_of(role: &str) -> Option<&'static str> {
    Some(match role {
        "sent" => "\\Sent",
        "drafts" => "\\Drafts",
        "trash" => "\\Trash",
        "junk" => "\\Junk",
        "archive" => "\\Archive",
        "all" => "\\All",
        "flagged" => "\\Flagged",
        "snoozed" => crate::snooze::ROLE,
        "memos" => "\\Memos",
        _ => return None,
    })
}

pub(super) fn sort_order(m: &Mailbox) -> i64 {
    match role_of(m) {
        Some("inbox") => 1,
        Some("drafts") => 2,
        Some("sent") => 3,
        Some("archive") => 4,
        Some("junk") => 5,
        Some("trash") => 6,
        Some(_) => 7,
        None => 10,
    }
}

pub(super) fn parent_name(name: &str) -> Option<&str> {
    name.rsplit_once('/').map(|(p, _)| p)
}

/// A mailbox's JMAP `name`: the last level of its full name (stored in
/// modified UTF-7, as IMAP has it), and "Inbox" for INBOX.
pub(super) fn display_name(m: &Mailbox) -> String {
    if m.name == "INBOX" {
        return "Inbox".into();
    }
    let last = m.name.rsplit('/').next().unwrap_or(&m.name);
    utf7::decode(last).unwrap_or_else(|| last.to_string())
}

/// Whether a mailbox has the (stored) name `full`. Names JMAP and Sieve
/// once stored as plain UTF-8 count as what they show.
fn name_taken(all: &[Mailbox], full: &str) -> bool {
    let shown = |n: &str| utf7::decode(n).unwrap_or_else(|| n.to_string());
    all.iter().any(|m| m.name.eq_ignore_ascii_case(full) || shown(&m.name).eq_ignore_ascii_case(&shown(full)))
}

pub(super) async fn mailbox_json(ctx: &Ctx, m: &Mailbox, all: &[Mailbox], subs: &HashSet<String>) -> Result<Map<String, Value>, MethodError> {
    // Listed but not readable in a shared account: nothing to count.
    let (total, unread, threads, unread_threads) = if ctx.view.as_ref().is_some_and(|v| !v.can_read(m.id)) {
        (0, 0, 0, 0)
    } else {
        let (total, unread, _) = ctx.state.db.mailbox_counts(m.id).await?;
        let (threads, unread_threads) = ctx.state.db.thread_counts(m.id).await?;
        (total, unread, threads, unread_threads)
    };
    // `all` holds only what the request may see, so a parent that isn't
    // shared with a shared account's sign-in leaves this one at the top.
    let parent = parent_name(&m.name).and_then(|p| all.iter().find(|x| x.name == p)).map(|p| format!("m{}", p.id));
    let inbox = m.name == "INBOX";
    let mut o = Map::new();
    o.insert("id".into(), json!(format!("m{}", m.id)));
    o.insert("name".into(), json!(display_name(m)));
    o.insert("parentId".into(), json!(parent));
    o.insert("role".into(), json!(role_of(m)));
    o.insert("sortOrder".into(), json!(sort_order(m)));
    o.insert("totalEmails".into(), json!(total));
    o.insert("unreadEmails".into(), json!(unread));
    o.insert("totalThreads".into(), json!(threads));
    o.insert("unreadThreads".into(), json!(unread_threads));
    let rights = match &ctx.view {
        Some(v) => v.my_rights(m, all),
        None => json!({"mayReadItems": true, "mayAddItems": true, "mayRemoveItems": true, "maySetSeen": true,
               "maySetKeywords": true, "mayCreateChild": true, "mayRename": !inbox, "mayDelete": !inbox, "maySubmit": true, "mayShare": true}),
    };
    o.insert("myRights".into(), rights);
    // RFC 9670 §4: only someone who may share it sees with whom.
    let shared = if ctx.view.is_some() { Value::Null } else { super::mail_sharing::share_with(&ctx.state, m).await? };
    o.insert("shareWith".into(), shared);
    o.insert("isSubscribed".into(), json!(subs.contains(&m.name)));
    Ok(o)
}

async fn mailbox_get(ctx: &mut Ctx, args: &Value) -> Result<Value, MethodError> {
    let all = listed_mailboxes(ctx).await?;
    let subs = subscribed(ctx).await?;
    let props = props_arg(
        args,
        &["id", "name", "parentId", "role", "sortOrder", "totalEmails", "unreadEmails", "totalThreads", "unreadThreads", "myRights", "isSubscribed", "shareWith"],
    );
    let mut list = vec![];
    let mut not_found = vec![];
    match ids_arg(ctx, args)? {
        None => {
            for m in &all {
                list.push(pick(mailbox_json(ctx, m, &all, &subs).await?, &props));
            }
        }
        Some(ids) => {
            for id in ids {
                match num_id(&id, 'm').and_then(|n| all.iter().find(|m| m.id == n)) {
                    Some(m) => list.push(pick(mailbox_json(ctx, m, &all, &subs).await?, &props)),
                    None => not_found.push(id),
                }
            }
        }
    }
    Ok(json!({"accountId": account_id(&ctx.account), "state": state_str(ctx).await?, "list": list, "notFound": not_found}))
}

async fn changes(ctx: &mut Ctx, args: &Value, kind: &str) -> Result<Value, MethodError> {
    let since_s = args.get("sinceState").and_then(|v| v.as_str()).ok_or_else(|| MethodError::invalid("sinceState is required"))?;
    let since: i64 = since_s.parse().map_err(|_| MethodError("cannotCalculateChanges", "Unknown state.".into()))?;
    let max = args.get("maxChanges").and_then(|v| v.as_i64()).unwrap_or(5000).clamp(1, 50_000);
    let Some((rows, new_state, more)) = ctx.state.db.changes_since(ctx.account.id, kind, since, max).await? else {
        return Err(MethodError("cannotCalculateChanges", "State too old; fetch everything again.".into()));
    };
    let prefix = match kind {
        "Mailbox" => "m",
        "Thread" => "t",
        "EmailSubmission" => "s",
        "Identity" => "j",
        _ => "e",
    };
    // Built-in identities' settings are rows too, but keep their own ids.
    let builtin: HashMap<i64, String> = if kind == "Identity" {
        ctx.state.db.identities(ctx.account.id).await?.into_iter().filter(|r| !r.builtin.is_empty()).map(|r| (r.id, r.builtin)).collect()
    } else {
        HashMap::new()
    };
    let mut first_op: HashMap<i64, String> = HashMap::new();
    let mut last_op: HashMap<i64, String> = HashMap::new();
    let mut order = vec![];
    for (id, op) in rows {
        if let std::collections::hash_map::Entry::Vacant(e) = first_op.entry(id) {
            e.insert(op.clone());
            order.push(id);
        }
        last_op.insert(id, op);
    }
    let (mut created, mut updated, mut destroyed) = (vec![], vec![], vec![]);
    for id in order {
        let (f, l) = (first_op[&id].as_str(), last_op[&id].as_str());
        // Send As / on Behalf grants are logged under their id negated.
        let sid = match builtin.get(&id) {
            Some(b) => b.clone(),
            None if kind == "Identity" && id < 0 => crate::delegation::identity_id(ctx.account.id, -id),
            None => format!("{prefix}{id}"),
        };
        // A built-in identity existed before its settings row did.
        let f = if f == "c" && builtin.contains_key(&id) { "u" } else { f };
        match (f, l) {
            ("c", "d") => {}
            ("c", _) => created.push(sid),
            (_, "d") => destroyed.push(sid),
            _ => updated.push(sid),
        }
    }
    if let Some(v) = ctx.view.clone() {
        // A shared account: only what the sign-in may see now.
        let visible: HashSet<String> = match kind {
            "Mailbox" => listed_mailboxes(ctx).await?.into_iter().map(|m| format!("m{}", m.id)).collect(),
            "Email" | "Thread" => {
                let ids: Vec<i64> = [&created, &updated].into_iter().flatten().filter_map(|s| num_id(s, prefix.chars().next().unwrap_or('e'))).collect();
                if kind == "Email" {
                    readable_by_ids(ctx, &ids).await?.into_iter().map(|r| format!("e{}", r.id)).collect()
                } else {
                    let wanted: HashSet<i64> = ids.into_iter().collect();
                    ctx.state.db.messages_in_mailboxes(&v.readable()).await?.into_iter().filter(|r| wanted.contains(&r.thread_id)).map(|r| format!("t{}", r.thread_id)).collect()
                }
            }
            _ => HashSet::new(),
        };
        (created, updated, destroyed) = super::shared::filter_changes(created, updated, destroyed, &|id| visible.contains(id));
    }
    let mut out = json!({
        "accountId": account_id(&ctx.account), "oldState": since_s, "newState": new_state.to_string(),
        "hasMoreChanges": more, "created": created, "updated": updated, "destroyed": destroyed,
    });
    if kind == "Mailbox" {
        out["updatedProperties"] = Value::Null;
    }
    Ok(out)
}

async fn mailbox_query(ctx: &mut Ctx, args: &Value) -> Result<Value, MethodError> {
    let flags = TreeFlags::from_args(args)?;
    let q = Query::parse(args, flags)?;
    let (ids, state, _) = mailbox_query_ids(ctx, &q).await?;
    // The window (RFC 8620 5.5), over the results in their (tree) order.
    let total = ids.len() as i64;
    let mut position = args.get("position").and_then(|v| v.as_i64()).unwrap_or(0);
    if let Some(anchor) = args.get("anchor").and_then(|v| v.as_str()) {
        let a = ctx.id(anchor);
        let idx = ids.iter().position(|x| *x == a).ok_or(MethodError("anchorNotFound", "Anchor not in results.".into()))? as i64;
        position = (idx + args.get("anchorOffset").and_then(|v| v.as_i64()).unwrap_or(0)).max(0);
    } else if position < 0 {
        position = (total + position).max(0);
    }
    let limit = args.get("limit").and_then(|v| v.as_i64()).map(|l| l.max(0));
    let page: Vec<&String> = ids.iter().skip(usize::try_from(position).unwrap_or(usize::MAX)).take(limit.map_or(usize::MAX, |l| usize::try_from(l).unwrap_or(usize::MAX))).collect();
    let mut out = json!({"accountId": account_id(&ctx.account), "queryState": query_state(state, flags), "canCalculateChanges": ctx.view.is_none(),
        "position": position, "ids": page, "total": total});
    if let Some(l) = limit {
        out["limit"] = json!(l);
    }
    Ok(out)
}

/// A Mailbox/query's ids as they are now, the JMAP state they're at and
/// the account's mailboxes.
async fn mailbox_query_ids(ctx: &Ctx, q: &Query<'_>) -> Result<(Vec<String>, i64, Vec<Mailbox>), MethodError> {
    // The state first: a change landing between it and the read is
    // reported again by the next queryChanges rather than missed.
    let state = ctx.state.db.jmap_state(ctx.account.id).await?;
    let all = listed_mailboxes(ctx).await?;
    let subs = subscribed(ctx).await?;
    let ids = mailbox_query::run(&Tree::new(&all), &subs, q, &|s| ctx.id(s));
    Ok((ids.into_iter().map(|id| format!("m{id}")).collect(), state, all))
}

/// Mailbox/queryChanges (RFC 8620 §5.6): every mailbox changed since the
/// state is removed, and added back at its index where it's still in the
/// results. Tree-shaped queries also report what's inside a changed
/// mailbox, whose place or inclusion follows its parent's.
async fn mailbox_query_changes(ctx: &mut Ctx, args: &Value) -> Result<Value, MethodError> {
    let since_s = args.get("sinceQueryState").and_then(|v| v.as_str()).ok_or_else(|| MethodError::invalid("sinceQueryState is required"))?;
    let (since, state_flags) = mailbox_query::parse_query_state(since_s).ok_or_else(|| MethodError("cannotCalculateChanges", "Unknown query state.".into()))?;
    let flags = state_flags.overridden_by(args)?;
    let max = max_changes(args)?;
    let q = Query::parse(args, flags)?;
    // State and results before the log: every change up to the new state
    // is among those read.
    let (ids, state, all) = mailbox_query_ids(ctx, &q).await?;
    let Some((rows, _, more)) = ctx.state.db.changes_since(ctx.account.id, "Mailbox", since, QUERY_CHANGES_SCAN).await? else {
        return Err(MethodError("cannotCalculateChanges", "State too old; run the query again.".into()));
    };
    if more {
        return Err(MethodError("cannotCalculateChanges", "Too many changes; run the query again.".into()));
    }
    let mut changed: HashSet<i64> = rows.into_iter().map(|(id, _)| id).collect();
    if flags.sort || flags.filter {
        changed.extend(Tree::new(&all).descendants(&changed));
    }
    let mut changed: Vec<String> = changed.into_iter().map(|id| format!("m{id}")).collect();
    changed.sort();
    let (removed, added) = query_changes(changed, &ids, max)?;
    let mut out = json!({"accountId": account_id(&ctx.account), "oldQueryState": since_s, "newQueryState": query_state(state, flags),
        "removed": removed, "added": added});
    if args.get("calculateTotal").and_then(|v| v.as_bool()).unwrap_or(false) {
        out["total"] = json!(ids.len());
    }
    Ok(out)
}

/// Changes a /queryChanges reads from the log at most before it gives up
/// with cannotCalculateChanges.
pub(super) const QUERY_CHANGES_SCAN: i64 = 50_000;

/// A /queryChanges `maxChanges`: a positive number, or none.
pub(super) fn max_changes(args: &Value) -> Result<Option<usize>, MethodError> {
    match args.get("maxChanges") {
        None | Some(Value::Null) => Ok(None),
        Some(v) => match v.as_u64() {
            Some(n) if n > 0 => Ok(Some(usize::try_from(n).unwrap_or(usize::MAX))),
            _ => Err(MethodError::invalid("maxChanges must be a positive integer")),
        },
    }
}

/// The `removed` and `added` of a /queryChanges (RFC 8620 §5.6) whose
/// properties may all change: each changed id is removed, and those in the
/// results now are added at their index. Ids that were in neither the old
/// nor the new results are allowed among the removed, and clients ignore
/// them. `upToId` is only for queries on immutable properties, so it isn't
/// read. Errors with tooManyChanges past `max`.
pub(super) fn query_changes(changed: Vec<String>, ids: &[String], max: Option<usize>) -> Result<(Vec<String>, Vec<Value>), MethodError> {
    let set: HashSet<&str> = changed.iter().map(String::as_str).collect();
    let added: Vec<Value> = ids.iter().enumerate().filter(|(_, id)| set.contains(id.as_str())).map(|(index, id)| json!({"id": id, "index": index})).collect();
    if max.is_some_and(|m| changed.len() + added.len() > m) {
        return Err(MethodError("tooManyChanges", "More changes than maxChanges.".into()));
    }
    Ok((changed, added))
}

pub(super) fn set_error(kind: &str, desc: impl Into<String>) -> Value {
    json!({"type": kind, "description": desc.into()})
}

const MAILBOX_SETTABLE: [&str; 6] = ["name", "parentId", "role", "sortOrder", "isSubscribed", "shareWith"];

pub(super) fn unsettable(property: &str) -> Value {
    let mut e = set_error("invalidProperties", format!("{property} can't be set"));
    e["properties"] = json!([property]);
    e
}

/// Delete a mailbox of `ctx.account` and the mail in it.
pub(super) async fn remove_mailbox(ctx: &Ctx, m: &Mailbox) -> anyhow::Result<()> {
    let db = &ctx.state.db;
    let (blobs, freed) = db.delete_mailbox(m.id).await?;
    db.add_usage(ctx.account.id, -freed).await?;
    db.unsubscribe(ctx.account.id, &m.name).await?;
    ctx.state.hub.notify(m.id);
    ctx.state.blobs.delete_all(&blobs).await;
    Ok(())
}

async fn mailbox_set(ctx: &mut Ctx, args: &Value) -> Result<Value, MethodError> {
    let old_state = state_str(ctx).await?;
    if let Some(s) = args.get("ifInState").and_then(|v| v.as_str()) {
        if s != old_state {
            return Err(MethodError("stateMismatch", "State changed.".into()));
        }
    }
    let acc = ctx.account.id;
    let db = ctx.state.db.clone();
    let (mut created, mut not_created) = (Map::new(), Map::new());
    let (mut updated, mut not_updated) = (Map::new(), Map::new());
    let (mut destroyed, mut not_destroyed) = (vec![], Map::new());

    if let Some(c) = args.get("create").and_then(|v| v.as_object()) {
        for (cid, obj) in c {
            let all = db.list_mailboxes(acc).await?;
            let name = obj.get("name").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
            if name.is_empty() || name.contains('/') || name.len() > 255 {
                not_created.insert(cid.clone(), set_error("invalidProperties", "name must be non-empty and not contain '/'"));
                continue;
            }
            if let Some(k) = obj.as_object().into_iter().flatten().find(|(k, v)| !v.is_null() && !MAILBOX_SETTABLE.contains(&k.as_str())).map(|(k, _)| k) {
                not_created.insert(cid.clone(), unsettable(k));
                continue;
            }
            let grants = match super::mail_sharing::plan(&ctx.state, acc, None, obj.as_object().unwrap_or(&Map::new())).await? {
                Ok(g) => g,
                Err(e) => {
                    not_created.insert(cid.clone(), e);
                    continue;
                }
            };
            let subscribed = match obj.get("isSubscribed") {
                None => true,
                Some(v) => match v.as_bool() {
                    Some(b) => b,
                    None => {
                        not_created.insert(cid.clone(), set_error("invalidProperties", "isSubscribed must be true or false"));
                        continue;
                    }
                },
            };
            let parent = match obj.get("parentId").and_then(|v| v.as_str()) {
                Some(p) => match num_id(&ctx.id(p), 'm').and_then(|n| all.iter().find(|m| m.id == n)) {
                    Some(m) => Some(m.name.clone()),
                    None => {
                        not_created.insert(cid.clone(), set_error("invalidProperties", "parentId not found"));
                        continue;
                    }
                },
                None => None,
            };
            let name = utf7::encode(&name);
            let full = match parent {
                Some(p) => format!("{p}/{name}"),
                None => name,
            };
            if name_taken(&all, &full) {
                not_created.insert(cid.clone(), set_error("alreadyExists", "A mailbox with that name exists"));
                continue;
            }
            let special = obj.get("role").and_then(|v| v.as_str()).and_then(special_of).unwrap_or("");
            let id = db.create_mailbox(acc, &full, special).await?;
            // isSubscribed is the new mailbox's own: an IMAP subscription
            // left at that name from before doesn't overrule `false`.
            if subscribed {
                db.subscribe(acc, &full).await?;
            } else {
                db.unsubscribe(acc, &full).await?;
            }
            super::mail_sharing::apply(&ctx.state, acc, id, &grants).await?;
            let sid = format!("m{id}");
            ctx.created.insert(cid.clone(), sid.clone());
            created.insert(cid.clone(), json!({"id": sid, "totalEmails": 0, "unreadEmails": 0, "totalThreads": 0, "unreadThreads": 0,
                "sortOrder": 10, "myRights": {"mayReadItems": true, "mayAddItems": true, "mayRemoveItems": true, "maySetSeen": true,
                "maySetKeywords": true, "mayCreateChild": true, "mayRename": true, "mayDelete": true, "maySubmit": true, "mayShare": true}}));
        }
    }
    if let Some(u) = args.get("update").and_then(|v| v.as_object()) {
        for (id, patch) in u {
            let all = db.list_mailboxes(acc).await?;
            let Some(m) = num_id(&ctx.id(id), 'm').and_then(|n| all.iter().find(|m| m.id == n)).cloned() else {
                not_updated.insert(id.clone(), set_error("notFound", "No such mailbox"));
                continue;
            };
            let patch = match patch.as_object() {
                Some(p) => p,
                None => {
                    not_updated.insert(id.clone(), set_error("invalidPatch", "Patch must be an object"));
                    continue;
                }
            };
            // RFC 8620 §5.3: server-set properties may be sent back as they are.
            let others: Vec<&String> = patch.keys().filter(|k| !MAILBOX_SETTABLE.contains(&k.as_str()) && !k.starts_with("shareWith/")).collect();
            if !others.is_empty() {
                let now = mailbox_json(ctx, &m, &all, &subscribed(ctx).await?).await?;
                if let Some(k) = others.into_iter().find(|k| now.get(k.as_str()) != patch.get(k.as_str())) {
                    not_updated.insert(id.clone(), unsettable(k));
                    continue;
                }
            }
            let grants = match super::mail_sharing::plan(&ctx.state, acc, Some(&m), patch).await? {
                Ok(g) => g,
                Err(e) => {
                    not_updated.insert(id.clone(), e);
                    continue;
                }
            };
            let mut new_name = m.name.clone();
            let mut err = None;
            if patch.get("isSubscribed").is_some_and(|v| !v.is_boolean()) {
                not_updated.insert(id.clone(), set_error("invalidProperties", "isSubscribed must be true or false"));
                continue;
            }
            if let Some(n) = patch.get("name").and_then(|v| v.as_str()) {
                if n.is_empty() || n.contains('/') {
                    err = Some("invalid name");
                } else {
                    let n = utf7::encode(n);
                    new_name = match parent_name(&m.name) {
                        Some(p) => format!("{p}/{n}"),
                        None => n,
                    };
                }
            }
            if let Some(p) = patch.get("parentId") {
                let leaf = new_name.rsplit('/').next().unwrap_or(&new_name).to_string();
                new_name = match p.as_str() {
                    Some(p) => match num_id(&ctx.id(p), 'm').and_then(|n| all.iter().find(|x| x.id == n)) {
                        Some(pm) if !pm.name.starts_with(&format!("{}/", m.name)) && pm.id != m.id => format!("{}/{leaf}", pm.name),
                        _ => {
                            err = Some("invalid parentId");
                            new_name.clone()
                        }
                    },
                    None => leaf,
                };
            }
            if err.is_none() && new_name != m.name {
                if m.name == "INBOX" {
                    err = Some("Inbox can't be renamed");
                } else if all.iter().any(|x| x.name.eq_ignore_ascii_case(&new_name)) {
                    err = Some("a mailbox with that name exists");
                } else {
                    // The mailbox and those inside it keep their subscriptions.
                    db.rename_mailbox_keep_subscriptions(acc, &m.name, &new_name, '/').await?;
                    ctx.state.hub.notify(m.id);
                }
            }
            if let Some(e) = err {
                not_updated.insert(id.clone(), set_error("invalidProperties", e));
                continue;
            }
            if let Some(s) = patch.get("isSubscribed").and_then(|v| v.as_bool()) {
                if s {
                    db.subscribe(acc, &new_name).await?;
                } else {
                    db.unsubscribe(acc, &new_name).await?;
                }
            }
            if let Some(r) = patch.get("role") {
                let special = r.as_str().and_then(special_of).unwrap_or("");
                db.set_special_use(acc, m.id, special).await?;
            }
            super::mail_sharing::apply(&ctx.state, acc, m.id, &grants).await?;
            updated.insert(id.clone(), Value::Null);
        }
    }
    if let Some(d) = args.get("destroy").and_then(|v| v.as_array()) {
        let remove_emails = args.get("onDestroyRemoveEmails").and_then(|v| v.as_bool()).unwrap_or(false);
        for id in d.iter().filter_map(|v| v.as_str()) {
            let all = db.list_mailboxes(acc).await?;
            let Some(m) = num_id(&ctx.id(id), 'm').and_then(|n| all.iter().find(|m| m.id == n)).cloned() else {
                not_destroyed.insert(id.to_string(), set_error("notFound", "No such mailbox"));
                continue;
            };
            if m.name == "INBOX" {
                not_destroyed.insert(id.to_string(), set_error("forbidden", "Inbox can't be deleted"));
                continue;
            }
            if all.iter().any(|x| x.name.starts_with(&format!("{}/", m.name))) {
                not_destroyed.insert(id.to_string(), set_error("mailboxHasChild", "Delete child mailboxes first"));
                continue;
            }
            let (count, _, _) = db.mailbox_counts(m.id).await?;
            if count > 0 && !remove_emails {
                not_destroyed.insert(id.to_string(), set_error("mailboxHasEmail", "Mailbox is not empty"));
                continue;
            }
            remove_mailbox(ctx, &m).await?;
            destroyed.push(id.to_string());
        }
    }
    Ok(json!({"accountId": account_id(&ctx.account), "oldState": old_state, "newState": state_str(ctx).await?,
        "created": created, "updated": updated, "destroyed": destroyed,
        "notCreated": not_created, "notUpdated": not_updated, "notDestroyed": not_destroyed}))
}

// ---------------------------------------------------------------- emails

pub(super) fn meta_of_row(row: &MessageRow) -> Meta {
    meta_of(row)
}

fn meta_of(row: &MessageRow) -> Meta {
    serde_json::from_str(&row.meta).unwrap_or_default()
}

pub(super) fn addrs_json(a: &[EmailAddr]) -> Value {
    if a.is_empty() {
        return Value::Null;
    }
    json!(a.iter().map(|x| json!({"name": x.name, "email": x.email})).collect::<Vec<_>>())
}

pub(super) fn ids_json(v: &[String]) -> Value {
    if v.is_empty() {
        Value::Null
    } else {
        json!(v)
    }
}

const EMAIL_DEFAULT: &[&str] = &[
    "id", "blobId", "threadId", "mailboxIds", "keywords", "size", "receivedAt", "messageId", "inReplyTo", "references",
    "sender", "from", "to", "cc", "bcc", "replyTo", "subject", "sentAt", "hasAttachment", "preview", "bodyValues",
    "textBody", "htmlBody", "attachments",
];
const BODY_PROPS: &[&str] = &["bodyStructure", "bodyValues", "textBody", "htmlBody", "attachments"];

fn part_blob_id(email: i64, path: &[usize]) -> String {
    format!("p{email}_{}", path.iter().map(|n| n.to_string()).collect::<Vec<_>>().join("-"))
}

fn part_name(data: &[u8], p: &Part) -> Option<String> {
    let disp = p.header(data, "content-disposition").and_then(|v| mime::parse_disposition(&v));
    disp.and_then(|(_, params)| mime::param_text(&params, "filename")).or_else(|| mime::param_text(&p.params, "name"))
}

pub(super) fn decoded(data: &[u8], p: &Part) -> Vec<u8> {
    let body = p.body_bytes(data);
    let enc = p.header(data, "content-transfer-encoding").map(|v| String::from_utf8_lossy(&v).trim().to_ascii_lowercase()).unwrap_or_default();
    match enc.as_str() {
        "base64" => mime::decode_base64(body),
        "quoted-printable" => mime::decode_qp(body),
        _ => body.to_vec(),
    }
}

fn text_of(data: &[u8], p: &Part) -> String {
    let bytes = decoded(data, p);
    let cs = p.param("charset").unwrap_or("utf-8").to_ascii_lowercase();
    if std::str::from_utf8(&bytes).is_ok() || cs.contains("utf") {
        String::from_utf8_lossy(&bytes).into_owned()
    } else {
        bytes.iter().map(|&b| b as char).collect()
    }
}

struct BodyPart<'a> {
    path: Vec<usize>,
    part: &'a Part,
}

fn part_json(blob_of: &dyn Fn(&[usize]) -> String, data: &[u8], bp: &BodyPart, with_sub: bool) -> Value {
    let p = bp.part;
    let ctype = format!("{}/{}", p.ctype, p.csub).to_ascii_lowercase();
    let disposition = p.header(data, "content-disposition").and_then(|v| mime::parse_disposition(&v)).map(|(d, _)| d.to_ascii_lowercase());
    let multipart = p.is_multipart();
    let mut o = json!({
        "partId": if multipart { Value::Null } else { json!(bp.path.iter().map(|n| n.to_string()).collect::<Vec<_>>().join(".")) },
        "blobId": if multipart { Value::Null } else { json!(blob_of(&bp.path)) },
        "size": if multipart { 0 } else { decoded(data, p).len() },
        "name": part_name(data, p),
        "type": ctype,
        "charset": if p.ctype.eq_ignore_ascii_case("text") { json!(p.param("charset").unwrap_or("us-ascii")) } else { Value::Null },
        "disposition": disposition,
        "cid": p.header(data, "content-id").map(|v| String::from_utf8_lossy(&v).trim_matches(|c| c == '<' || c == '>').to_string()),
        "language": Value::Null,
        "location": p.header(data, "content-location").map(|v| String::from_utf8_lossy(&v).to_string()),
    });
    if multipart && with_sub {
        let subs: Vec<Value> = p
            .children
            .iter()
            .enumerate()
            .map(|(i, c)| {
                let mut path = bp.path.clone();
                path.push(i + 1);
                part_json(blob_of, data, &BodyPart { path, part: c }, true)
            })
            .collect();
        o["subParts"] = json!(subs);
    }
    o
}

/// RFC 8621 section 4.1.4 body classification.
fn classify<'a>(
    parts: Vec<BodyPart<'a>>,
    multipart_type: &str,
    in_alternative: bool,
    data: &[u8],
    html: &mut Option<Vec<BodyPart<'a>>>,
    text: &mut Option<Vec<BodyPart<'a>>>,
    attachments: &mut Vec<BodyPart<'a>>,
) {
    let text_len = text.as_ref().map(|t| t.len());
    let html_len = html.as_ref().map(|h| h.len());
    let inline_media = |t: &str| t.starts_with("image/") || t.starts_with("audio/") || t.starts_with("video/");
    for (i, bp) in parts.into_iter().enumerate() {
        let p = bp.part;
        let ctype = format!("{}/{}", p.ctype, p.csub).to_ascii_lowercase();
        let disp = p.header(data, "content-disposition").and_then(|v| mime::parse_disposition(&v)).map(|(d, _)| d.to_ascii_lowercase());
        let is_inline = disp.as_deref() != Some("attachment")
            && (ctype == "text/plain" || ctype == "text/html" || inline_media(&ctype))
            && (i == 0 || (multipart_type != "related" && (inline_media(&ctype) || part_name(data, p).is_none())));
        if p.is_multipart() {
            let sub = p.csub.to_ascii_lowercase();
            let children: Vec<BodyPart> = p
                .children
                .iter()
                .enumerate()
                .map(|(k, c)| {
                    let mut path = bp.path.clone();
                    path.push(k + 1);
                    BodyPart { path, part: c }
                })
                .collect();
            let alt = in_alternative || sub == "alternative";
            classify(children, &sub, alt, data, html, text, attachments);
        } else if is_inline {
            if multipart_type == "alternative" {
                match ctype.as_str() {
                    "text/plain" => {
                        if let Some(t) = text {
                            t.push(bp)
                        }
                    }
                    "text/html" => {
                        if let Some(h) = html {
                            h.push(bp)
                        }
                    }
                    _ => attachments.push(bp),
                }
                continue;
            } else if in_alternative {
                if ctype == "text/plain" {
                    *html = None;
                }
                if ctype == "text/html" {
                    *text = None;
                }
            }
            let both = text.is_some() && html.is_some();
            if let Some(t) = text {
                t.push(BodyPart { path: bp.path.clone(), part: bp.part });
            }
            if let Some(h) = html {
                h.push(BodyPart { path: bp.path.clone(), part: bp.part });
            }
            if !both && inline_media(&ctype) {
                attachments.push(bp);
            }
        } else {
            attachments.push(bp);
        }
    }
    if multipart_type == "alternative" {
        if let (Some(t), Some(h)) = (text.as_mut(), html.as_mut()) {
            if Some(t.len()) == text_len && Some(h.len()) != html_len {
                for x in &h[html_len.unwrap_or(0)..] {
                    t.push(BodyPart { path: x.path.clone(), part: x.part });
                }
            }
            if Some(h.len()) == html_len && Some(t.len()) != text_len {
                for x in &t[text_len.unwrap_or(0)..] {
                    h.push(BodyPart { path: x.path.clone(), part: x.part });
                }
            }
        }
    }
}

fn header_value(data: &[u8], root: &Part, spec: &str) -> Option<Value> {
    // header:Name[:asForm][:all]
    let mut it = spec.strip_prefix("header:")?.split(':');
    let name = it.next()?;
    let mut form = "asRaw";
    let mut all = false;
    for x in it {
        if x == "all" {
            all = true;
        } else {
            form = match x {
                "asRaw" | "asText" | "asAddresses" | "asMessageIds" | "asDate" | "asURLs" | "asGroupedAddresses" => x,
                _ => return None,
            };
        }
    }
    let convert = |raw: &[u8]| -> Value {
        match form {
            "asText" => json!(mime::decode_rfc2047(&mime::unfold(raw))),
            "asAddresses" | "asGroupedAddresses" => addrs_json(&mime::email_addrs(Some(mime::unfold(raw)))),
            "asMessageIds" => ids_json(&mime::msg_ids(raw)),
            "asDate" => mime::parse_rfc2822_date(&String::from_utf8_lossy(&mime::unfold(raw))).map(|t| json!(utc(t))).unwrap_or(Value::Null),
            "asURLs" => json!(String::from_utf8_lossy(raw).split(',').filter_map(|u| {
                let u = u.trim();
                u.strip_prefix('<').and_then(|x| x.strip_suffix('>')).map(String::from)
            }).collect::<Vec<_>>()),
            _ => json!(String::from_utf8_lossy(raw)),
        }
    };
    let values: Vec<Value> = root
        .fields
        .iter()
        .filter(|f| f.name.eq_ignore_ascii_case(name))
        .map(|f| convert(data[f.value_start..f.end].strip_suffix(b"\r\n").unwrap_or(&data[f.value_start..f.end])))
        .collect();
    Some(if all { json!(values) } else { values.last().cloned().unwrap_or(Value::Null) })
}

async fn email_get(ctx: &mut Ctx, args: &Value) -> Result<Value, MethodError> {
    let props = props_arg(args, EMAIL_DEFAULT);
    let opts = BodyOpts::from_args(args);
    let ids = match ids_arg(ctx, args)? {
        Some(i) => i,
        None => {
            let rows = readable_messages(ctx).await?;
            if rows.len() > MAX_OBJECTS {
                return Err(MethodError("requestTooLarge", "Use Email/query to select emails.".into()));
            }
            rows.iter().map(|r| format!("e{}", r.id)).collect()
        }
    };
    let nums: Vec<i64> = ids.iter().filter_map(|s| num_id(s, 'e')).collect();
    let rows: HashMap<i64, MessageRow> = readable_by_ids(ctx, &nums).await?.into_iter().map(|r| (r.id, r)).collect();
    let needs_body = props.iter().any(|p| BODY_PROPS.contains(&p.as_str()));
    let needs_header = props.iter().any(|p| p == "headers" || p.starts_with("header:"));
    let snoozed = if props.iter().any(|p| p == "snoozed") { ctx.state.db.snoozes(&nums).await? } else { HashMap::new() };
    let mut list = vec![];
    let mut not_found = vec![];
    for id in ids {
        let Some(row) = num_id(&id, 'e').and_then(|n| rows.get(&n)) else {
            not_found.push(id);
            continue;
        };
        let m = meta_of(row);
        let mut o = Map::new();
        o.insert("id".into(), json!(id));
        o.insert("blobId".into(), json!(format!("b{}", row.blob.replace('/', "_"))));
        o.insert("threadId".into(), json!(format!("t{}", row.thread_id)));
        o.insert("mailboxIds".into(), json!({format!("m{}", row.mailbox_id): true}));
        o.insert("keywords".into(), Value::Object(keywords_of(&row.flags)));
        o.insert("size".into(), json!(row.size));
        o.insert("receivedAt".into(), json!(utc(row.internal_date)));
        o.insert("messageId".into(), m.msgid.as_ref().map(|x| json!([x])).unwrap_or(Value::Null));
        o.insert("inReplyTo".into(), ids_json(&m.in_reply_to));
        o.insert("references".into(), ids_json(&m.references));
        o.insert("sender".into(), addrs_json(&m.sender));
        o.insert("from".into(), addrs_json(&m.from));
        o.insert("to".into(), addrs_json(&m.to));
        o.insert("cc".into(), addrs_json(&m.cc));
        o.insert("bcc".into(), addrs_json(&m.bcc));
        o.insert("replyTo".into(), addrs_json(&m.reply_to));
        o.insert("subject".into(), if m.subject.is_empty() { Value::Null } else { json!(m.subject) });
        o.insert("sentAt".into(), m.sent.map(|t| json!(utc(t))).unwrap_or(Value::Null));
        o.insert("hasAttachment".into(), json!(m.has_attachment));
        o.insert("preview".into(), json!(m.preview));
        o.insert("snoozed".into(), snoozed.get(&row.id).map(|s| s.json()).unwrap_or(Value::Null));
        // RFC 9219: S/MIME signature status, worked out now and at delivery.
        if props.iter().any(|p| p.starts_with("smime")) {
            let (now, at) = smime_of(ctx, row).await;
            o.insert("smimeStatus".into(), now.as_ref().map(|s| json!(s.status)).unwrap_or(Value::Null));
            o.insert("smimeErrors".into(), now.as_ref().filter(|s| !s.errors.is_empty()).map(|s| json!(s.errors)).unwrap_or(Value::Null));
            o.insert("smimeVerifiedAt".into(), if now.as_ref().is_some_and(|s| s.status.ends_with("/verified")) { json!(utc(crate::util::now())) } else { Value::Null });
            o.insert("smimeStatusAtDelivery".into(), at.as_ref().map(|s| json!(s.status)).unwrap_or(Value::Null));
        }
        if needs_body {
            let raw = ctx.state.blobs.get(&row.blob).await?;
            let email = row.id;
            body_into(&mut o, &raw, &props, &opts, &|path: &[usize]| part_blob_id(email, path));
        } else if needs_header {
            let header = ctx.state.blobs.header(&row.blob).await?;
            header_into(&mut o, &header, &mime::parse(&header), &props);
        }
        list.push(pick(o, &props));
    }
    Ok(json!({"accountId": account_id(&ctx.account), "state": state_str(ctx).await?, "list": list, "notFound": not_found}))
}

/// What Email/get and Email/parse return of bodies.
pub(super) struct BodyOpts {
    pub body_props: Vec<String>,
    pub fetch_text: bool,
    pub fetch_html: bool,
    pub fetch_all: bool,
    pub max_bytes: usize,
}

impl BodyOpts {
    pub(super) fn from_args(args: &Value) -> Self {
        BodyOpts {
            body_props: match args.get("bodyProperties").and_then(|v| v.as_array()) {
                Some(b) => b.iter().filter_map(|x| x.as_str().map(String::from)).collect(),
                None => ["partId", "blobId", "size", "name", "type", "charset", "disposition", "cid", "language", "location"].iter().map(|s| s.to_string()).collect(),
            },
            fetch_text: args.get("fetchTextBodyValues").and_then(|v| v.as_bool()).unwrap_or(false),
            fetch_html: args.get("fetchHTMLBodyValues").and_then(|v| v.as_bool()).unwrap_or(false),
            fetch_all: args.get("fetchAllBodyValues").and_then(|v| v.as_bool()).unwrap_or(false),
            max_bytes: args.get("maxBodyValueBytes").and_then(|v| v.as_u64()).unwrap_or(0) as usize,
        }
    }
}

/// Body properties (textBody, htmlBody, attachments, bodyStructure,
/// bodyValues, headers, header:*) of a message, with part blob ids from `blob_of`.
pub(super) fn body_into(o: &mut Map<String, Value>, data: &[u8], props: &[String], opts: &BodyOpts, blob_of: &dyn Fn(&[usize]) -> String) {
    let root = mime::parse(data);
    let top = BodyPart { path: if root.is_multipart() { vec![] } else { vec![1] }, part: &root };
    let filter = |v: Value| -> Value {
        match v {
            Value::Object(m) => Value::Object(
                m.into_iter()
                    .filter(|(k, _)| k == "subParts" || opts.body_props.iter().any(|p| p == k))
                    .collect(),
            ),
            o => o,
        }
    };
    let (mut html, mut text, mut atts) = (Some(vec![]), Some(vec![]), vec![]);
    let start: Vec<BodyPart> = if root.is_multipart() {
        root.children
            .iter()
            .enumerate()
            .map(|(i, c)| BodyPart { path: vec![i + 1], part: c })
            .collect()
    } else {
        vec![BodyPart { path: vec![1], part: &root }]
    };
    let mtype = if root.is_multipart() { root.csub.to_ascii_lowercase() } else { "mixed".into() };
    let alt = mtype == "alternative";
    classify(start, &mtype, alt, data, &mut html, &mut text, &mut atts);
    let text = text.unwrap_or_default();
    let html = html.unwrap_or_default();
    let parts_json = |v: &[BodyPart]| json!(v.iter().map(|b| filter(part_json(blob_of, data, b, false))).collect::<Vec<_>>());
    o.insert("textBody".into(), parts_json(&text));
    o.insert("htmlBody".into(), parts_json(&html));
    o.insert("attachments".into(), parts_json(&atts));
    if props.iter().any(|p| p == "bodyStructure") {
        fn strip(v: Value, keep: &[String]) -> Value {
            match v {
                Value::Object(m) => Value::Object(
                    m.into_iter()
                        .filter(|(k, _)| k == "subParts" || keep.iter().any(|p| p == k))
                        .map(|(k, v)| if k == "subParts" { (k, Value::Array(v.as_array().cloned().unwrap_or_default().into_iter().map(|x| strip(x, keep)).collect())) } else { (k, v) })
                        .collect(),
                ),
                o => o,
            }
        }
        o.insert("bodyStructure".into(), strip(part_json(blob_of, data, &top, true), &opts.body_props));
    }
    let mut values = Map::new();
    let mut want: Vec<&BodyPart> = vec![];
    if opts.fetch_text || opts.fetch_all {
        want.extend(text.iter());
    }
    if opts.fetch_html || opts.fetch_all {
        want.extend(html.iter());
    }
    if opts.fetch_all {
        want.extend(atts.iter().filter(|b| b.part.ctype.eq_ignore_ascii_case("text")));
    }
    for b in want {
        let pid = b.path.iter().map(|n| n.to_string()).collect::<Vec<_>>().join(".");
        if values.contains_key(&pid) || !b.part.ctype.eq_ignore_ascii_case("text") {
            continue;
        }
        let mut t = text_of(data, b.part);
        let mut truncated = false;
        if opts.max_bytes > 0 && t.len() > opts.max_bytes {
            t.truncate(t.floor_char_boundary(opts.max_bytes));
            truncated = true;
        }
        values.insert(pid, json!({"value": t, "isEncodingProblem": false, "isTruncated": truncated}));
    }
    o.insert("bodyValues".into(), Value::Object(values));
    header_into(o, data, &root, props);
}

/// `headers` and `header:*` of a message (its header is enough).
fn header_into(o: &mut Map<String, Value>, data: &[u8], root: &Part, props: &[String]) {
    if props.iter().any(|p| p == "headers") {
        let h: Vec<Value> = root
            .fields
            .iter()
            .filter(|f| !f.name.is_empty())
            .map(|f| json!({"name": f.name, "value": String::from_utf8_lossy(&data[f.value_start..f.end]).trim_end_matches("\r\n")}))
            .collect();
        o.insert("headers".into(), json!(h));
    }
    for p in props.iter().filter(|p| p.starts_with("header:")) {
        if let Some(v) = header_value(data, root, p) {
            o.insert(p.clone(), v);
        }
    }
    }

/// (status now, status at delivery) of a message's S/MIME signature.
type SmimeInfo = (Option<crate::smime::Status>, Option<crate::smime::Status>);

/// A message's S/MIME status now and as found at delivery (RFC 9219).
async fn smime_of(ctx: &Ctx, row: &MessageRow) -> SmimeInfo {
    if !row.bodystructure.is_empty() && !row.bodystructure.to_ascii_lowercase().contains("pkcs7") {
        return (None, None);
    }
    let Ok(raw) = ctx.state.blobs.get(&row.blob).await else { return (None, None) };
    if !crate::smime::looks_signed(&raw) {
        return (None, None);
    }
    let (now, settled) = crate::smime::status(&ctx.state, raw.to_vec()).await.unzip();
    let at = match ctx.state.db.smime_at_delivery(&row.blob).await.ok().flatten() {
        Some((s, _)) => Some(s),
        None => {
            // Mail from before this was kept: what it is now stands for then.
            if let Some(n) = now.as_ref().filter(|_| settled == Some(true)) {
                let _ = ctx.state.db.set_smime_at_delivery(&row.blob, n).await;
            }
            now.clone()
        }
    };
    (now, at)
}

/// What evaluating an Email/query filter needs besides the message itself.
struct FilterEnv<'a> {
    /// Each thread's messages' flags.
    thread_flags: &'a HashMap<i64, Vec<String>>,
    /// S/MIME status of the messages that have a signature.
    smime: &'a HashMap<i64, SmimeInfo>,
    /// For `body`/`text` terms (lowercase) the full-text index could answer:
    /// the messages that may contain them. A message not in the set doesn't.
    fts: &'a HashMap<String, HashSet<i64>>,
}

/// The filter conditions Email/query knows (RFC 8621 §4.4.1, RFC 9219).
const FILTER_KEYS: [&str; 23] = [
    "inMailbox", "inMailboxOtherThan", "before", "after", "minSize", "maxSize", "hasKeyword", "notKeyword",
    "allInThreadHaveKeyword", "someInThreadHaveKeyword", "noneInThreadHaveKeyword", "hasAttachment", "hasSmime",
    "hasVerifiedSmime", "hasVerifiedSmimeAtDelivery", "from", "to", "cc", "bcc", "subject", "body", "text", "header",
];

/// Check a filter for operators and conditions Email/query doesn't know
/// (`unsupportedFilter`), without evaluating it.
fn check_filter(f: &Value) -> Result<(), MethodError> {
    let Some(o) = f.as_object() else { return Ok(()) };
    if let Some(op) = o.get("operator") {
        let op = op.as_str().unwrap_or("");
        if !["AND", "OR", "NOT"].contains(&op) {
            return Err(MethodError("unsupportedFilter", format!("Unknown operator {op}")));
        }
        for c in o.get("conditions").and_then(|v| v.as_array()).into_iter().flatten() {
            check_filter(c)?;
        }
        return Ok(());
    }
    // RFC 8621 §4.4.1: a field name, and text to look for or not.
    if let Some(h) = o.get("header") {
        if !h.as_array().is_some_and(|a| matches!(a.len(), 1 | 2) && a.iter().all(Value::is_string)) {
            return Err(MethodError::invalid("header takes a field name and, optionally, text"));
        }
    }
    match o.keys().find(|k| !FILTER_KEYS.contains(&k.as_str())) {
        Some(k) => Err(MethodError("unsupportedFilter", format!("Unsupported filter {k}"))),
        None => Ok(()),
    }
}

/// What a filter can look at once a message has been read.
#[derive(Default)]
struct Content {
    /// Its body text, lowercased.
    body: String,
    /// Its header fields, decoded, by lowercase name.
    headers: Vec<(String, String)>,
}

/// Evaluate an Email/query filter against a message. `content` is what the
/// message says, where it has been read; without it, `body` and `text`
/// conditions the full-text index can't settle and `header` ones on fields
/// that aren't in its metadata are unknown, and so may be the result: `Ok(None)` means "read the body and
/// ask again". Operators combine unknowns as three-valued logic does, so a
/// body is read only when the answer depends on it.
fn email_matches(ctx: &Ctx, f: &Value, row: &MessageRow, m: &Meta, env: &FilterEnv, content: Option<&Content>) -> Result<Option<bool>, MethodError> {
    if let Some(op) = f.get("operator").and_then(|v| v.as_str()) {
        let conds = f.get("conditions").and_then(|v| v.as_array()).map(Vec::as_slice).unwrap_or_default();
        let (mut any_true, mut any_false, mut any_unknown) = (false, false, false);
        for c in conds {
            match email_matches(ctx, c, row, m, env, content)? {
                Some(true) => any_true = true,
                Some(false) => any_false = true,
                None => any_unknown = true,
            }
        }
        let settled = |decided: bool, then: bool| if decided { Ok(Some(then)) } else if any_unknown { Ok(None) } else { Ok(Some(!then)) };
        return match op {
            "AND" => settled(any_false, false),
            "OR" => settled(any_true, true),
            "NOT" => settled(any_true, false),
            _ => Err(MethodError("unsupportedFilter", format!("Unknown operator {op}"))),
        };
    }
    let Some(obj) = f.as_object() else { return Ok(Some(true)) };
    let text_in = |hay: &str, needle: &str| hay.to_lowercase().contains(&needle.to_lowercase());
    let addr_text = |a: &[EmailAddr]| a.iter().map(|x| format!("{} {}", x.name.clone().unwrap_or_default(), x.email)).collect::<Vec<_>>().join(" ");
    // A term in the body: known from the body text, or ruled out by the index.
    let in_body = |needle: &str| -> Option<bool> {
        let needle = needle.to_lowercase();
        match content {
            Some(c) => Some(c.body.contains(&needle)),
            None if env.fts.get(&needle).is_some_and(|c| !c.contains(&row.id)) => Some(false),
            None => None,
        }
    };
    let mut unknown = false;
    for (k, v) in obj {
        let ok = match k.as_str() {
            "inMailbox" => v.as_str().map(|s| num_id(&ctx.id(s), 'm') == Some(row.mailbox_id)).unwrap_or(false),
            "inMailboxOtherThan" => !v.as_array().map(|a| a.iter().filter_map(|x| x.as_str()).any(|s| num_id(&ctx.id(s), 'm') == Some(row.mailbox_id))).unwrap_or(false),
            "before" => v.as_str().and_then(parse_utc).map(|t| row.internal_date < t).unwrap_or(false),
            "after" => v.as_str().and_then(parse_utc).map(|t| row.internal_date >= t).unwrap_or(false),
            "minSize" => v.as_i64().map(|n| row.size >= n).unwrap_or(false),
            "maxSize" => v.as_i64().map(|n| row.size < n).unwrap_or(false),
            "hasKeyword" => v.as_str().map(|k| has_keyword(&row.flags, k)).unwrap_or(false),
            "notKeyword" => v.as_str().map(|k| !has_keyword(&row.flags, k)).unwrap_or(false),
            "allInThreadHaveKeyword" | "someInThreadHaveKeyword" | "noneInThreadHaveKeyword" => {
                let kw = v.as_str().unwrap_or("");
                let flags = env.thread_flags.get(&row.thread_id).cloned().unwrap_or_default();
                let n = flags.iter().filter(|f| has_keyword(f, kw)).count();
                match k.as_str() {
                    "allInThreadHaveKeyword" => n == flags.len() && n > 0,
                    "someInThreadHaveKeyword" => n > 0,
                    _ => n == 0,
                }
            }
            "hasAttachment" => v.as_bool().map(|b| m.has_attachment == b).unwrap_or(false),
            "hasSmime" | "hasVerifiedSmime" | "hasVerifiedSmimeAtDelivery" => {
                let (now, at) = env.smime.get(&row.id).cloned().unwrap_or((None, None));
                let found = match k.as_str() {
                    "hasSmime" => now.is_some(),
                    "hasVerifiedSmime" => now.is_some_and(|s| s.status.ends_with("/verified")),
                    _ => at.is_some_and(|s| s.status.ends_with("/verified")),
                };
                v.as_bool().map(|b| found == b).unwrap_or(false)
            }
            "from" => v.as_str().map(|s| text_in(&addr_text(&m.from), s)).unwrap_or(false),
            "to" => v.as_str().map(|s| text_in(&addr_text(&m.to), s)).unwrap_or(false),
            "cc" => v.as_str().map(|s| text_in(&addr_text(&m.cc), s)).unwrap_or(false),
            "bcc" => v.as_str().map(|s| text_in(&addr_text(&m.bcc), s)).unwrap_or(false),
            "subject" => v.as_str().map(|s| text_in(&m.subject, s)).unwrap_or(false),
            // RFC 8621: the text of the body parts, all of it.
            "body" => match v.as_str() {
                Some(s) => match in_body(s) {
                    Some(b) => b,
                    None => {
                        unknown = true;
                        continue;
                    }
                },
                None => false,
            },
            // RFC 8621: From, To, Cc, Bcc and Subject, and the body.
            "text" => match v.as_str() {
                Some(s) if text_in(&m.subject, s) || [&m.from, &m.to, &m.cc, &m.bcc].iter().any(|a| text_in(&addr_text(a), s)) => true,
                Some(s) => match in_body(s) {
                    Some(b) => b,
                    None => {
                        unknown = true;
                        continue;
                    }
                },
                None => false,
            },
            "header" => {
                let arr = v.as_array().cloned().unwrap_or_default();
                let name = arr.first().and_then(|x| x.as_str()).unwrap_or("").to_ascii_lowercase();
                let val = arr.get(1).and_then(|x| x.as_str());
                let ids = |l: &[String]| l.iter().map(|i| format!("<{i}>")).collect::<Vec<_>>().join(" ");
                let known = match name.as_str() {
                    "subject" => Some(m.subject.clone()),
                    "from" => Some(addr_text(&m.from)),
                    "to" => Some(addr_text(&m.to)),
                    "cc" => Some(addr_text(&m.cc)),
                    "bcc" => Some(addr_text(&m.bcc)),
                    "reply-to" => Some(addr_text(&m.reply_to)),
                    "message-id" => Some(ids(m.msgid.as_slice())),
                    "in-reply-to" => Some(ids(&m.in_reply_to)),
                    "references" => Some(ids(&m.references)),
                    _ => None,
                };
                match (known, content) {
                    (Some(h), _) => !h.is_empty() && val.is_none_or(|v| text_in(&h, v)),
                    (None, Some(c)) => c.headers.iter().any(|(n, h)| *n == name && val.is_none_or(|v| text_in(h, v))),
                    (None, None) => {
                        unknown = true;
                        continue;
                    }
                }
            }
            _ => return Err(MethodError("unsupportedFilter", format!("Unsupported filter {k}"))),
        };
        if !ok {
            return Ok(Some(false));
        }
    }
    Ok(if unknown { None } else { Some(true) })
}

async fn email_query(ctx: &mut Ctx, args: &Value) -> Result<Value, MethodError> {
    let rows = readable_messages(ctx).await?;
    let metas: HashMap<i64, Meta> = rows.iter().map(|r| (r.id, meta_of(r))).collect();
    let mut thread_flags: HashMap<i64, Vec<String>> = HashMap::new();
    for r in &rows {
        thread_flags.entry(r.thread_id).or_default().push(r.flags.clone());
    }
    let filter = args.get("filter").cloned().unwrap_or(Value::Null);
    check_filter(&filter)?;
    let mut smime: HashMap<i64, SmimeInfo> = HashMap::new();
    if filter.to_string().contains("Smime") {
        for r in &rows {
            let info = smime_of(ctx, r).await;
            if info.0.is_some() || info.1.is_some() {
                smime.insert(r.id, info);
            }
        }
    }
    let no_index = HashMap::new();
    let nothing = Content::default();
    let mut env = FilterEnv { thread_flags: &thread_flags, smime: &smime, fts: &no_index };
    let mut hits: Vec<&MessageRow> = vec![];
    // Messages the filter can't settle without their bodies.
    let mut unsettled: Vec<usize> = vec![];
    for (i, r) in rows.iter().enumerate() {
        if filter.is_null() {
            hits.push(r);
            continue;
        }
        // Zero-access bodies are ciphertext: there's no text to search.
        let sealed = r.blob.starts_with("z/").then_some(&nothing);
        match email_matches(ctx, &filter, r, &metas[&r.id], &env, sealed)? {
            Some(true) => hits.push(r),
            Some(false) => {}
            None => unsettled.push(i),
        }
    }
    // The full-text index rules out messages that don't contain a body or
    // text term, so fewer bodies have to be read.
    let mut fts: HashMap<String, HashSet<i64>> = HashMap::new();
    if !unsettled.is_empty() {
        for t in search::body_terms(&filter).into_iter().take(search::MAX_INDEX_TERMS) {
            if let Some(c) = crate::dbx::fts_account_candidates(&ctx.state.db, ctx.account.id, &t).await {
                fts.insert(t, c);
            }
        }
    }
    env.fts = &fts;
    // (index in rows, blob) of messages whose bodies decide.
    let mut to_read: Vec<(usize, String)> = vec![];
    for i in unsettled {
        let r = &rows[i];
        match if fts.is_empty() { None } else { email_matches(ctx, &filter, r, &metas[&r.id], &env, None)? } {
            Some(true) => hits.push(r),
            Some(false) => {}
            None => to_read.push((i, r.blob.clone())),
        }
    }
    // The rest depend on their bodies: read a few at a time.
    let state = ctx.state.clone();
    let with_body = !search::body_terms(&filter).is_empty();
    let mut bodies = futures::stream::iter(to_read)
        .map(move |(i, blob)| {
            let state = state.clone();
            async move { (i, search_content(&state, &blob, with_body).await) }
        })
        .buffer_unordered(BODY_READS);
    while let Some((i, content)) = bodies.next().await {
        let r = &rows[i];
        if email_matches(ctx, &filter, r, &metas[&r.id], &env, Some(&content))?.unwrap_or(false) {
            hits.push(r);
        }
    }
    let sort: Vec<Value> = args.get("sort").and_then(|v| v.as_array()).cloned().unwrap_or_else(|| vec![json!({"property": "receivedAt", "isAscending": false})]);
    for c in &sort {
        let p = c.get("property").and_then(|v| v.as_str()).unwrap_or("");
        if !["receivedAt", "sentAt", "size", "from", "to", "subject", "hasKeyword"].contains(&p) {
            return Err(MethodError("unsupportedSort", format!("Can't sort by {p}")));
        }
    }
    let first = |a: &[EmailAddr]| a.first().map(|x| x.name.clone().unwrap_or_else(|| x.email.clone()).to_lowercase()).unwrap_or_default();
    hits.sort_by(|a, b| {
        let (ma, mb) = (&metas[&a.id], &metas[&b.id]);
        for c in &sort {
            let asc = c.get("isAscending").and_then(|v| v.as_bool()).unwrap_or(true);
            let o = match c.get("property").and_then(|v| v.as_str()).unwrap_or("") {
                "receivedAt" => a.internal_date.cmp(&b.internal_date),
                "sentAt" => ma.sent.unwrap_or(a.internal_date).cmp(&mb.sent.unwrap_or(b.internal_date)),
                "size" => a.size.cmp(&b.size),
                "from" => first(&ma.from).cmp(&first(&mb.from)),
                "to" => first(&ma.to).cmp(&first(&mb.to)),
                "subject" => ma.base_subject.to_lowercase().cmp(&mb.base_subject.to_lowercase()),
                "hasKeyword" => {
                    let kw = c.get("keyword").and_then(|v| v.as_str()).unwrap_or("");
                    has_keyword(&a.flags, kw).cmp(&has_keyword(&b.flags, kw))
                }
                _ => std::cmp::Ordering::Equal,
            };
            let o = if asc { o } else { o.reverse() };
            if o != std::cmp::Ordering::Equal {
                return o;
            }
        }
        b.id.cmp(&a.id)
    });
    if args.get("collapseThreads").and_then(|v| v.as_bool()).unwrap_or(false) {
        let mut seen = HashSet::new();
        hits.retain(|r| seen.insert(r.thread_id));
    }
    let total = hits.len() as i64;
    let mut position = args.get("position").and_then(|v| v.as_i64()).unwrap_or(0);
    if let Some(anchor) = args.get("anchor").and_then(|v| v.as_str()) {
        let a = num_id(&ctx.id(anchor), 'e');
        let idx = hits.iter().position(|r| Some(r.id) == a).ok_or(MethodError("anchorNotFound", "Anchor not in results.".into()))? as i64;
        position = (idx + args.get("anchorOffset").and_then(|v| v.as_i64()).unwrap_or(0)).max(0);
    } else if position < 0 {
        position = (total + position).max(0);
    }
    let limit = args.get("limit").and_then(|v| v.as_i64()).unwrap_or(1000).clamp(0, 10_000);
    let ids: Vec<String> = hits.iter().skip(position as usize).take(limit as usize).map(|r| format!("e{}", r.id)).collect();
    let mut out = json!({"accountId": account_id(&ctx.account), "queryState": state_str(ctx).await?,
        "canCalculateChanges": ctx.view.is_none() && !args.get("collapseThreads").and_then(|v| v.as_bool()).unwrap_or(false),
        "position": position, "ids": ids});
    if args.get("calculateTotal").and_then(|v| v.as_bool()).unwrap_or(false) {
        out["total"] = json!(total);
    }
    if args.get("limit").is_some() {
        out["limit"] = json!(limit);
    }
    Ok(out)
}

/// Email/queryChanges (RFC 8620 5.6). Every message changed since the old
/// state is reported removed, and re-added at its current index if it still
/// matches; the spec allows this, and it needs no stored results.
async fn email_query_changes(ctx: &mut Ctx, args: &Value) -> Result<Value, MethodError> {
    if args.get("collapseThreads").and_then(|v| v.as_bool()).unwrap_or(false) {
        return Err(MethodError("cannotCalculateChanges", "Collapsed queries can't be followed; run the query again.".into()));
    }
    let since_s = args.get("sinceQueryState").and_then(|v| v.as_str()).ok_or_else(|| MethodError::invalid("sinceQueryState is required"))?;
    let since: i64 = since_s.parse().map_err(|_| MethodError("cannotCalculateChanges", "Unknown state.".into()))?;
    let max = args.get("maxChanges").and_then(|v| v.as_i64()).unwrap_or(5000).clamp(1, 50_000);
    let Some((rows, _, more)) = ctx.state.db.changes_since(ctx.account.id, "Email", since, 50_000).await? else {
        return Err(MethodError("cannotCalculateChanges", "State too old; run the query again.".into()));
    };
    if more {
        return Err(MethodError("cannotCalculateChanges", "Too many changes; run the query again.".into()));
    }
    let mut changed: Vec<String> = vec![];
    for (id, _) in rows {
        let sid = format!("e{id}");
        if !changed.contains(&sid) {
            changed.push(sid);
        }
    }
    // The query as it is now, in full.
    let mut q = args.clone();
    if let Some(o) = q.as_object_mut() {
        for k in ["position", "anchor", "anchorOffset", "sinceQueryState", "maxChanges", "upToId"] {
            o.remove(k);
        }
        o.insert("limit".into(), json!(10_000));
        o.insert("calculateTotal".into(), json!(true));
    }
    let now = email_query(ctx, &q).await?;
    let ids: Vec<String> = now["ids"].as_array().cloned().unwrap_or_default().iter().filter_map(|v| v.as_str().map(String::from)).collect();
    // upToId: changes after that id in the results needn't be reported.
    let up_to = args.get("upToId").and_then(|v| v.as_str()).map(|s| ctx.id(s));
    let cutoff = up_to.as_ref().and_then(|u| ids.iter().position(|i| i == u)).unwrap_or(usize::MAX);
    let mut added = vec![];
    for (index, id) in ids.iter().enumerate() {
        if index <= cutoff && changed.contains(id) {
            added.push(json!({"id": id, "index": index}));
        }
    }
    if (changed.len() + added.len()) as i64 > max {
        return Err(MethodError("tooManyChanges", "More changes than maxChanges.".into()));
    }
    let mut out = json!({"accountId": account_id(&ctx.account), "oldQueryState": since_s, "newQueryState": now["queryState"],
        "removed": changed, "added": added});
    if args.get("calculateTotal").and_then(|v| v.as_bool()).unwrap_or(false) {
        out["total"] = now["total"].clone();
    }
    Ok(out)
}

async fn thread_get(ctx: &mut Ctx, args: &Value) -> Result<Value, MethodError> {
    let rows = readable_messages(ctx).await?;
    let mut threads: HashMap<i64, Vec<&MessageRow>> = HashMap::new();
    for r in &rows {
        threads.entry(r.thread_id).or_default().push(r);
    }
    let ids = ids_arg(ctx, args)?.unwrap_or_else(|| threads.keys().map(|t| format!("t{t}")).collect());
    let mut list = vec![];
    let mut not_found = vec![];
    for id in ids {
        match num_id(&id, 't').and_then(|t| threads.get_mut(&t)) {
            Some(v) => {
                v.sort_by_key(|r| (r.internal_date, r.id));
                list.push(json!({"id": id, "emailIds": v.iter().map(|r| format!("e{}", r.id)).collect::<Vec<_>>()}));
            }
            None => not_found.push(id),
        }
    }
    Ok(json!({"accountId": account_id(&ctx.account), "state": state_str(ctx).await?, "list": list, "notFound": not_found}))
}

/// Bodies read at once when a search or its snippets need them.
const BODY_READS: usize = 8;

/// A message's headers and, for `body` and `text` filters, its body text;
/// empty where there's none to read (zero-access, missing blob).
async fn search_content(state: &State, blob: &str, with_body: bool) -> Content {
    if blob.starts_with("z/") {
        return Content::default();
    }
    match state.blobs.get(blob).await {
        Ok(raw) => tokio::task::spawn_blocking(move || Content {
            body: if with_body { search::body_text(&raw).to_lowercase() } else { String::new() },
            headers: crate::sieve::deliver::headers(&raw),
        })
        .await
        .unwrap_or_default(),
        Err(e) => {
            tracing::debug!("search: can't read {blob}: {e:#}");
            Content::default()
        }
    }
}

/// The marked part of a message's body that `terms` match, if any.
async fn snippet_preview(state: &State, blob: &str, terms: Vec<String>) -> Option<String> {
    if terms.is_empty() || blob.starts_with("z/") {
        return None;
    }
    let raw = match state.blobs.get(blob).await {
        Ok(raw) => raw,
        Err(e) => {
            tracing::debug!("snippet: can't read {blob}: {e:#}");
            return None;
        }
    };
    tokio::task::spawn_blocking(move || search::preview(&search::body_text(&raw), &terms)).await.ok().flatten()
}

/// SearchSnippet/get (RFC 8621 §5.1): for each email, its subject and the
/// part of its body that the filter's text matched, HTML-escaped with the
/// matches in `<mark>` tags; null where nothing matched.
async fn snippets(ctx: &mut Ctx, args: &Value) -> Result<Value, MethodError> {
    let ids: Vec<String> = match args.get("emailIds") {
        Some(Value::Array(a)) => {
            if a.len() > MAX_OBJECTS {
                return Err(MethodError("requestTooLarge", "Too many emailIds.".into()));
            }
            a.iter()
                .map(|x| x.as_str().map(|s| ctx.id(s)).ok_or_else(|| MethodError::invalid("emailIds must be ids")))
                .collect::<Result<_, _>>()?
        }
        _ => return Err(MethodError::invalid("emailIds is required")),
    };
    let filter = args.get("filter").cloned().unwrap_or(Value::Null);
    check_filter(&filter)?;
    let (subject_terms, body_terms) = search::snippet_terms(&filter);
    let nums: Vec<i64> = ids.iter().filter_map(|s| num_id(s, 'e')).collect();
    let rows: HashMap<i64, MessageRow> = readable_by_ids(ctx, &nums).await?.into_iter().map(|r| (r.id, r)).collect();
    let found: Vec<Option<&MessageRow>> = ids.iter().map(|id| num_id(id, 'e').and_then(|n| rows.get(&n))).collect();
    let blobs: Vec<Option<String>> = found.iter().map(|r| r.map(|r| r.blob.clone())).collect();
    let state = ctx.state.clone();
    let previews: Vec<Option<String>> = futures::stream::iter(blobs)
        .map(move |blob| {
            let (state, terms) = (state.clone(), body_terms.clone());
            async move {
                match blob {
                    Some(b) => snippet_preview(&state, &b, terms).await,
                    None => None,
                }
            }
        })
        .buffered(BODY_READS)
        .collect()
        .await;
    let mut list = vec![];
    let mut not_found = vec![];
    for ((id, row), preview) in ids.into_iter().zip(found).zip(previews) {
        match row {
            Some(r) => {
                let subject = search::highlight(&meta_of(r).subject, &subject_terms);
                list.push(json!({"emailId": id, "subject": subject, "preview": preview}));
            }
            None => not_found.push(id),
        }
    }
    Ok(json!({"accountId": account_id(&ctx.account), "list": list, "notFound": not_found}))
}

/// Bytes for a JMAP blob id, if the account may read it.
pub async fn blob_bytes(state: &State, a: &Account, reach: crate::auth::Reach, blob: &str) -> anyhow::Result<Option<Vec<u8>>> {
    if let Some(id) = num_id(blob, 'S') {
        if !reach.settings {
            return Ok(None);
        }
        return Ok(state.db.sieve_script_by_id(a.id, id).await?.map(|s| s.content.into_bytes()));
    }
    if let Some(id) = num_id(blob, 'u') {
        return match state.db.upload(a.id, reach, id).await? {
            Some((key, _, _)) => Ok(Some(state.blobs.get(&key).await?.to_vec())),
            None => Ok(None),
        };
    }
    if !reach.mail && blob.starts_with(['b', 'p']) {
        return Ok(None);
    }
    if let Some(key) = blob.strip_prefix('b') {
        let key = key.replacen("a_", "a/", 1);
        if !state.db.account_owns_blob(a.id, &key).await? {
            return Ok(None);
        }
        return Ok(Some(state.blobs.get(&key).await?.to_vec()));
    }
    // A file's content: F<resource>-<hash>.
    if blob.starts_with('F') {
        if reach.files == Access::None {
            return Ok(None);
        }
        return super::filenode::blob_bytes(state, a, None, blob).await;
    }
    // A calendar or contact resource: D<node>.
    if let Some(id) = num_id(blob, 'D') {
        let Some(p) = crate::dav::store::principal(state, a).await? else { return Ok(None) };
        let Some(n) = state.db.dav_node_by_id(p.id, id).await?.filter(|n| reach.section(n.section()) > Access::None) else { return Ok(None) };
        return Ok(Some(crate::dav::read_blob(state, &n).await?));
    }
    // A part of another blob (Email/parse): P<blob>~<1-2-3>.
    if let Some(rest) = blob.strip_prefix('P') {
        let Some((src, path)) = rest.rsplit_once('~') else { return Ok(None) };
        let path: Vec<usize> = path.split('-').filter_map(|x| x.parse().ok()).collect();
        let Some(raw) = Box::pin(blob_bytes(state, a, reach, src)).await? else { return Ok(None) };
        let root = mime::parse(&raw);
        let Some(p) = mime::find_part(&root, &path) else { return Ok(None) };
        return Ok(Some(if p.message.is_some() { p.body_bytes(&raw).to_vec() } else { decoded(&raw, p) }));
    }
    if let Some(rest) = blob.strip_prefix('p') {
        let Some((eid, path)) = rest.split_once('_') else { return Ok(None) };
        let Ok(eid) = eid.parse::<i64>() else { return Ok(None) };
        let path: Vec<usize> = path.split('-').filter_map(|x| x.parse().ok()).collect();
        let rows = state.db.messages_by_ids(a.id, &[eid]).await?;
        let Some(row) = rows.first() else { return Ok(None) };
        let raw = state.blobs.get(&row.blob).await?;
        let root = mime::parse(&raw);
        let Some(p) = mime::find_part(&root, &path) else { return Ok(None) };
        return Ok(Some(if p.message.is_some() { p.body_bytes(&raw).to_vec() } else { decoded(&raw, p) }));
    }
    Ok(None)
}

/// An Email's `snoozed` as given (draft-ietf-extra-email-snooze §4.2).
fn snooze_of(ctx: &Ctx, v: &Value) -> Result<Option<crate::snooze::Snooze>, &'static str> {
    if v.is_null() {
        return Ok(None);
    }
    let o = v.as_object().ok_or("snoozed must be an object or null")?;
    if o.keys().any(|k| !["until", "moveToMailboxId", "setKeywords"].contains(&k.as_str())) {
        return Err("snoozed has until, moveToMailboxId and setKeywords");
    }
    let until = v["until"].as_str().and_then(parse_utc).ok_or("snoozed needs a time in until")?;
    let move_to = match &v["moveToMailboxId"] {
        Value::Null => None,
        Value::String(s) => Some(num_id(&ctx.id(s), 'm').ok_or("moveToMailboxId isn't a mailbox")?),
        _ => return Err("moveToMailboxId isn't a mailbox"),
    };
    let keywords = match &v["setKeywords"] {
        Value::Null => Map::new(),
        Value::Object(k) if k.len() <= 100 && k.iter().all(|(k, on)| on.is_boolean() && keyword_to_flag(k).is_some()) => k.clone(),
        _ => return Err("setKeywords must be keywords set to true or false"),
    };
    Ok(Some(crate::snooze::Snooze { until, move_to, target: None, keywords }))
}

/// Apply an Email update (keywords, mailboxIds, snoozed). Returns an error object on failure.
async fn update_email(ctx: &mut Ctx, row: &MessageRow, patch: &Map<String, Value>) -> Result<Option<Value>, MethodError> {
    let db = ctx.state.db.clone();
    // Keywords: whole replacement or "keywords/x" patches.
    let mut kws: Map<String, Value> = keywords_of(&row.flags);
    let mut kw_changed = false;
    let mut target_mailboxes: Option<HashSet<i64>> = None;
    let mut mb_patches: Vec<(i64, bool)> = vec![];
    let mut snooze: Option<Option<crate::snooze::Snooze>> = None;
    for (k, v) in patch {
        if k == "keywords" {
            let Some(o) = v.as_object() else { return Ok(Some(set_error("invalidProperties", "keywords must be an object"))) };
            kws = o.iter().filter(|(_, b)| b.as_bool() == Some(true)).map(|(k, _)| (k.to_ascii_lowercase(), Value::Bool(true))).collect();
            kw_changed = true;
        } else if let Some(kw) = k.strip_prefix("keywords/") {
            let kw = kw.replace("~1", "/").replace("~0", "~").to_ascii_lowercase();
            if v.as_bool() == Some(true) {
                kws.insert(kw, Value::Bool(true));
            } else {
                kws.remove(&kw);
            }
            kw_changed = true;
        } else if k == "mailboxIds" {
            let Some(o) = v.as_object() else { return Ok(Some(set_error("invalidProperties", "mailboxIds must be an object"))) };
            let mut set = HashSet::new();
            for (m, b) in o {
                if b.as_bool() == Some(true) {
                    match num_id(&ctx.id(m), 'm') {
                        Some(n) => {
                            set.insert(n);
                        }
                        None => return Ok(Some(set_error("invalidProperties", "unknown mailbox"))),
                    }
                }
            }
            target_mailboxes = Some(set);
        } else if let Some(m) = k.strip_prefix("mailboxIds/") {
            match num_id(&ctx.id(m), 'm') {
                Some(n) => mb_patches.push((n, v.as_bool() == Some(true))),
                None => return Ok(Some(set_error("invalidProperties", "unknown mailbox"))),
            }
        } else if k == "snoozed" {
            match snooze_of(ctx, v) {
                Ok(s) => snooze = Some(s),
                Err(e) => return Ok(Some(set_error("invalidProperties", e))),
            }
        } else {
            return Ok(Some(set_error("invalidProperties", format!("{k} can't be changed"))));
        }
    }
    if !mb_patches.is_empty() {
        let mut set: HashSet<i64> = target_mailboxes.take().unwrap_or_else(|| [row.mailbox_id].into_iter().collect());
        for (m, add) in mb_patches {
            if add {
                set.insert(m);
            } else {
                set.remove(&m);
            }
        }
        target_mailboxes = Some(set);
    }
    // In a shared account, only the keywords the rights allow.
    let old_kws = keywords_of(&row.flags);
    let changed: Vec<String> = old_kws.keys().filter(|k| !kws.contains_key(*k)).chain(kws.keys().filter(|k| !old_kws.contains_key(*k))).filter_map(|k| keyword_to_flag(k)).collect();
    let view = ctx.view.clone();
    let no_reflagging = |mailbox: i64| {
        let refused = view.as_ref().is_some_and(|v| changed.iter().any(|f| !v.has(mailbox, crate::imap::acl::flag_right(f))));
        refused.then(|| set_error("forbidden", "You may not change these keywords in this mailbox."))
    };
    let snoozing = matches!(snooze, Some(Some(_)));
    let not_there = || set_error("invalidProperties", "Snoozed emails are in the mailbox with the snoozed role");
    if target_mailboxes.is_none() {
        if let Some(e) = no_reflagging(row.mailbox_id) {
            return Ok(Some(e));
        }
        if snoozing && !db.mailbox_by_id(row.mailbox_id).await?.is_some_and(|m| m.special_use == crate::snooze::ROLE) {
            return Ok(Some(not_there()));
        }
    }
    let mut mailbox_id = row.mailbox_id;
    let mut uid = row.uid;
    if let Some(set) = target_mailboxes {
        if set.is_empty() {
            return Ok(Some(set_error("invalidProperties", "An email must be in a mailbox")));
        }
        if set.len() > 1 {
            // Moving to a new mailbox via add-then-remove patches: prefer the one that isn't the current.
            let others: Vec<i64> = set.iter().copied().filter(|m| *m != row.mailbox_id).collect();
            if others.len() != 1 {
                return Ok(Some(set_error("tooManyMailboxes", "An email can be in only one mailbox")));
            }
            mailbox_id = others[0];
        } else {
            mailbox_id = *set.iter().next().unwrap();
        }
        let owner = db.mailbox_by_id(mailbox_id).await?;
        if owner.as_ref().is_none_or(|m| m.account_id != ctx.account.id) {
            return Ok(Some(set_error("invalidProperties", "unknown mailbox")));
        }
        if mailbox_id != row.mailbox_id {
            if let Some(e) = no_adding(ctx, owner.as_ref()) {
                return Ok(Some(e));
            }
            if ctx.view.as_ref().is_some_and(|v| !v.can_remove(row.mailbox_id)) {
                return Ok(Some(set_error("forbidden", "You may not remove emails from this mailbox.")));
            }
        }
        if let Some(e) = no_reflagging(mailbox_id) {
            return Ok(Some(e));
        }
        if snoozing && !owner.as_ref().is_some_and(|m| m.special_use == crate::snooze::ROLE) {
            return Ok(Some(not_there()));
        }
        if mailbox_id != row.mailbox_id {
            // Train the spam filter from moves into and out of Junk.
            let src = db.mailbox_by_id(row.mailbox_id).await?;
            let src_junk = src.as_ref().is_some_and(|m| m.special_use.contains("\\Junk"));
            let dst = owner.as_ref().unwrap();
            let dst_junk = dst.special_use.contains("\\Junk");
            if src_junk != dst_junk && !(src_junk && dst.special_use.contains("\\Trash")) {
                crate::filter::bayes::learn_blob(&ctx.state, ctx.account.id, row.blob.clone(), dst_junk);
            }
            uid = db.move_message(row.id, mailbox_id).await?.unwrap_or(uid);
            // Zero-access, Open mode: resealed to the new mailbox's key.
            crate::za::reseal_soon(&ctx.state, ctx.account.id, crate::za::Scope::Mailbox(mailbox_id));
            ctx.state.hub.notify(row.mailbox_id);
            ctx.state.hub.notify(mailbox_id);
        }
    }
    if kw_changed {
        let had = |k: &str| row.flags.split_whitespace().any(|f| f.eq_ignore_ascii_case(k));
        if kws.contains_key("$junk") && !had("$junk") {
            crate::filter::bayes::learn_blob(&ctx.state, ctx.account.id, row.blob.clone(), true);
        } else if kws.contains_key("$notjunk") && !had("$notjunk") {
            crate::filter::bayes::learn_blob(&ctx.state, ctx.account.id, row.blob.clone(), false);
        }
        let mut flags: Vec<String> = vec![];
        for k in kws.keys() {
            match keyword_to_flag(k) {
                Some(f) => flags.push(f),
                None => return Ok(Some(set_error("invalidProperties", format!("invalid keyword {k}")))),
            }
        }
        // Keep IMAP-only flags (\Deleted) that JMAP doesn't model.
        if row.flags.split_whitespace().any(|f| f.eq_ignore_ascii_case("\\Deleted")) {
            flags.push("\\Deleted".into());
        }
        db.modify_flags(mailbox_id, &[uid], '=', &flags, None).await?;
        let new_kws: Vec<String> = flags.iter().filter(|f| !f.starts_with('\\')).cloned().collect();
        if !new_kws.is_empty() {
            if let Some(mb) = db.mailbox_by_id(mailbox_id).await? {
                let mut existing: Vec<String> = mb.keywords.split_whitespace().map(String::from).collect();
                let before = existing.len();
                for k in new_kws {
                    if !existing.iter().any(|x| x.eq_ignore_ascii_case(&k)) {
                        existing.push(k);
                    }
                }
                if existing.len() != before {
                    db.add_keywords(mailbox_id, &existing.join(" ")).await?;
                }
            }
        }
        ctx.state.hub.notify(mailbox_id);
    }
    match snooze {
        Some(Some(s)) => db.set_snooze(row.id, &s).await?,
        // Moved without being snoozed again, it's awake.
        None if mailbox_id == row.mailbox_id => return Ok(None),
        Some(None) | None => db.clear_snooze(row.id).await?,
    }
    if mailbox_id == row.mailbox_id {
        db.log_jmap_change(ctx.account.id, "Email", row.id, "u").await?;
        ctx.state.hub.notify(mailbox_id);
    }
    Ok(None)
}

pub(super) async fn destroy_email(ctx: &Ctx, row: &MessageRow) -> anyhow::Result<()> {
    let (_, blobs, freed) = ctx.state.db.expunge(row.mailbox_id, &[row.uid]).await?;
    ctx.state.db.add_usage(ctx.account.id, -freed).await?;
    ctx.state.hub.notify(row.mailbox_id);
    ctx.state.blobs.delete_all(&blobs).await;
    Ok(())
}

pub(super) fn encode_header_text(s: &str) -> String {
    if s.is_ascii() && !s.contains(['\r', '\n']) {
        return s.to_string();
    }
    let clean: String = s.chars().filter(|c| !c.is_control()).collect();
    format!("=?UTF-8?B?{}?=", base64::engine::general_purpose::STANDARD.encode(clean.as_bytes()))
}

pub(super) async fn email_set(ctx: &mut Ctx, args: &Value) -> Result<Value, MethodError> {
    let old_state = state_str(ctx).await?;
    if let Some(s) = args.get("ifInState").and_then(|v| v.as_str()) {
        if s != old_state {
            return Err(MethodError("stateMismatch", "State changed.".into()));
        }
    }
    let (mut created, mut not_created) = (Map::new(), Map::new());
    let (mut updated, mut not_updated) = (Map::new(), Map::new());
    let (mut destroyed, mut not_destroyed) = (vec![], Map::new());
    if let Some(c) = args.get("create").and_then(|v| v.as_object()) {
        for (cid, given) in c {
            let Some(obj) = given.as_object() else { continue };
            let mailbox = obj
                .get("mailboxIds")
                .and_then(|v| v.as_object())
                .and_then(|m| m.iter().find(|(_, b)| b.as_bool() == Some(true)).map(|(k, _)| ctx.id(k)))
                .and_then(|k| num_id(&k, 'm'));
            let mb = match mailbox {
                Some(id) => ctx.state.db.mailbox_by_id(id).await?,
                None => None,
            };
            if let Some(e) = no_adding(ctx, mb.as_ref()) {
                not_created.insert(cid.clone(), e);
                continue;
            }
            let Some(mb) = mb else { continue };
            let raw = match super::compose::build(ctx, obj).await? {
                Ok(r) => r,
                Err(e) => {
                    not_created.insert(cid.clone(), e);
                    continue;
                }
            };
            let flags = new_flags(ctx, given, mb.id);
            let date = obj.get("receivedAt").and_then(|v| v.as_str()).and_then(parse_utc);
            match crate::server::store_message(&ctx.state, ctx.account.id, &mb, &raw, &flags.join(" "), date).await {
                Ok(uid) => {
                    let row = ctx.state.db.messages_by_uids(mb.id, uid, uid).await?.into_iter().next();
                    if let Some(r) = row {
                        let id = format!("e{}", r.id);
                        ctx.created.insert(cid.clone(), id.clone());
                        created.insert(cid.clone(), json!({"id": id, "blobId": format!("b{}", r.blob.replace('/', "_")), "threadId": format!("t{}", r.thread_id), "size": r.size}));
                    }
                }
                Err(crate::server::StoreError::OverQuota) => {
                    not_created.insert(cid.clone(), set_error("overQuota", "Quota exceeded"));
                }
                Err(crate::server::StoreError::Other(e)) => return Err(e.into()),
            }
        }
    }
    if let Some(u) = args.get("update").and_then(|v| v.as_object()) {
        for (id, patch) in u {
            let rid = ctx.id(id);
            let rows = match num_id(&rid, 'e') {
                Some(n) => readable_by_ids(ctx, &[n]).await?,
                None => vec![],
            };
            let Some(row) = rows.into_iter().next() else {
                not_updated.insert(id.clone(), set_error("notFound", "No such email"));
                continue;
            };
            let Some(patch) = patch.as_object() else {
                not_updated.insert(id.clone(), set_error("invalidPatch", "Patch must be an object"));
                continue;
            };
            match update_email(ctx, &row, patch).await? {
                Some(e) => {
                    not_updated.insert(id.clone(), e);
                }
                None => {
                    updated.insert(id.clone(), Value::Null);
                }
            }
        }
    }
    if let Some(d) = args.get("destroy").and_then(|v| v.as_array()) {
        for id in d.iter().filter_map(|v| v.as_str()) {
            let rows = match num_id(&ctx.id(id), 'e') {
                Some(n) => readable_by_ids(ctx, &[n]).await?,
                None => vec![],
            };
            match rows.first() {
                Some(r) if ctx.view.as_ref().is_some_and(|v| !v.can_remove(r.mailbox_id)) => {
                    not_destroyed.insert(id.to_string(), set_error("forbidden", "You may not remove emails from this mailbox."));
                }
                Some(r) => {
                    destroy_email(ctx, r).await?;
                    destroyed.push(id.to_string());
                }
                None => {
                    not_destroyed.insert(id.to_string(), set_error("notFound", "No such email"));
                }
            }
        }
    }
    Ok(json!({"accountId": account_id(&ctx.account), "oldState": old_state, "newState": state_str(ctx).await?,
        "created": created, "updated": updated, "destroyed": destroyed,
        "notCreated": not_created, "notUpdated": not_updated, "notDestroyed": not_destroyed}))
}

/// A blob the request may read: the account's own, or, in a shared
/// account, what's shared there and the sign-in's own uploads.
pub(super) async fn readable_blob(ctx: &Ctx, blob: &str) -> anyhow::Result<Option<Vec<u8>>> {
    match &ctx.view {
        Some(v) => super::shared::blob_bytes(&ctx.state, &ctx.account, v, ctx.reach, blob).await,
        None => blob_bytes(&ctx.state, &ctx.account, ctx.reach, blob).await,
    }
}

/// Why an email can't be put in `mb`, if it can't. `None` for a mailbox
/// not of the account, or not shown to the sign-in.
pub(super) fn no_adding(ctx: &Ctx, mb: Option<&Mailbox>) -> Option<Value> {
    match (mb.filter(|m| m.account_id == ctx.account.id), &ctx.view) {
        (None, _) => Some(set_error("invalidProperties", "mailboxIds must name one of your mailboxes")),
        (Some(m), Some(v)) if !v.lists(m.id) => Some(set_error("invalidProperties", "mailboxIds must name a mailbox shared with you")),
        (Some(m), Some(v)) if !v.has(m.id, 'i') => Some(set_error("forbidden", "You may not add emails to this mailbox.")),
        _ => None,
    }
}

/// The keywords given for a new email in `mailbox`, as flags: in a shared
/// account those the rights there allow, as IMAP APPEND does.
fn new_flags(ctx: &Ctx, obj: &Value, mailbox: i64) -> Vec<String> {
    obj["keywords"]
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(_, b)| b.as_bool() == Some(true))
        .filter_map(|(k, _)| keyword_to_flag(k))
        .filter(|f| ctx.view.as_ref().is_none_or(|v| v.has(mailbox, crate::imap::acl::flag_right(f))))
        .collect()
}

pub(super) async fn email_import(ctx: &mut Ctx, args: &Value) -> Result<Value, MethodError> {
    let old_state = state_str(ctx).await?;
    let (mut created, mut not_created) = (Map::new(), Map::new());
    if let Some(e) = args.get("emails").and_then(|v| v.as_object()) {
        for (cid, obj) in e {
            let blob = obj.get("blobId").and_then(|v| v.as_str()).map(|s| ctx.id(s)).unwrap_or_default();
            let Some(data) = readable_blob(ctx, &blob).await? else {
                not_created.insert(cid.clone(), set_error("blobNotFound", "Blob not found"));
                continue;
            };
            let mb_id = obj.get("mailboxIds").and_then(|v| v.as_object()).and_then(|m| m.keys().next().map(|k| ctx.id(k))).and_then(|k| num_id(&k, 'm'));
            let mb = match mb_id {
                Some(id) => ctx.state.db.mailbox_by_id(id).await?,
                None => None,
            };
            if let Some(e) = no_adding(ctx, mb.as_ref()) {
                not_created.insert(cid.clone(), e);
                continue;
            }
            let Some(mb) = mb else { continue };
            let flags = new_flags(ctx, obj, mb.id);
            let date = obj.get("receivedAt").and_then(|v| v.as_str()).and_then(parse_utc);
            let raw = crate::util::normalize_crlf(&data);
            match crate::server::store_message(&ctx.state, ctx.account.id, &mb, &raw, &flags.join(" "), date).await {
                Ok(uid) => {
                    if let Some(r) = ctx.state.db.messages_by_uids(mb.id, uid, uid).await?.into_iter().next() {
                        let id = format!("e{}", r.id);
                        ctx.created.insert(cid.clone(), id.clone());
                        created.insert(cid.clone(), json!({"id": id, "blobId": format!("b{}", r.blob.replace('/', "_")), "threadId": format!("t{}", r.thread_id), "size": r.size}));
                    }
                }
                Err(crate::server::StoreError::OverQuota) => {
                    not_created.insert(cid.clone(), set_error("overQuota", "Quota exceeded"));
                }
                Err(crate::server::StoreError::Other(e)) => return Err(e.into()),
            }
        }
    }
    Ok(json!({"accountId": account_id(&ctx.account), "oldState": old_state, "newState": state_str(ctx).await?,
        "created": created, "notCreated": not_created}))
}

// ---------------------------------------------------------------- submission

/// Remove Bcc header fields before sending.
pub(super) fn strip_bcc(raw: &[u8]) -> Vec<u8> {
    let root = mime::parse(raw);
    let mut out = Vec::with_capacity(raw.len());
    let mut pos = 0;
    for f in root.fields.iter().filter(|f| f.name.eq_ignore_ascii_case("bcc")) {
        out.extend_from_slice(&raw[pos..f.start]);
        pos = f.end;
    }
    out.extend_from_slice(&raw[pos..]);
    out
}

async fn quota_get(ctx: &mut Ctx, args: &Value) -> Result<Value, MethodError> {
    let a = ctx.state.db.get_account(ctx.account.id).await?.unwrap_or(ctx.account.clone());
    let q = json!({"id": "q0", "resourceType": "octets", "used": a.used_bytes, "hardLimit": if a.quota_bytes > 0 { json!(a.quota_bytes) } else { Value::Null },
        "scope": "account", "name": "Mail storage", "types": ["Email"], "warnLimit": Value::Null, "softLimit": Value::Null});
    // RFC 9425: the message-count limit as a "count" quota.
    let mut all = if ctx.reach.mail { vec![q] } else { vec![] };
    if let Some(limit) = crate::server::message_limit(&ctx.state, a.id).await?.filter(|_| ctx.reach.mail) {
        let (count, _) = ctx.state.db.quota_usage(a.id).await?;
        all.push(json!({"id": "q1", "resourceType": "count", "used": count, "hardLimit": limit,
            "scope": "account", "name": "Mail messages", "types": ["Email"], "warnLimit": Value::Null, "softLimit": Value::Null}));
    }
    if ctx.reach.files > Access::None || !ctx.reach.mail {
        all.extend(super::filenode::quota(&ctx.state, &a).await?);
    }
    let ids = ids_arg(ctx, args)?;
    let (list, not_found): (Vec<Value>, Vec<String>) = match ids {
        None => (all, vec![]),
        Some(ids) => {
            let mut l = vec![];
            let mut nf = vec![];
            for i in ids {
                match all.iter().find(|x| x["id"] == i.as_str()) {
                    Some(x) => l.push(x.clone()),
                    None => nf.push(i),
                }
            }
            (l, nf)
        }
    };
    Ok(json!({"accountId": account_id(&ctx.account), "state": state_str(ctx).await?, "list": list, "notFound": not_found}))
}
