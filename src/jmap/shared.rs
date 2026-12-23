//! Mail accounts shared with a sign-in, as JMAP accounts (RFC 8620 §1.6.2,
//! `isPersonal` false).
//!
//! Sharing is IMAP's (RFC 4314 ACLs, `src/imap/acl.rs`): an account that
//! has given the sign-in the `l` right on at least one mailbox is listed
//! in the sign-in's session under its own id (`a<n>`), with the Mail
//! capability. What the sign-in sees there follows its rights on each
//! mailbox, as it does over IMAP (`Shared/<owner>/<mailbox>`):
//!
//! - `l`: the mailbox is listed (Mailbox/get, /query, /changes);
//! - `r`: its emails can be read (Email/get, /query, /changes, Thread/get,
//!   SearchSnippet/get, downloads) and copied out of it (Email/copy and
//!   Blob/copy with this account as `fromAccountId`);
//! - `t` and `e`: its emails can be destroyed (Email/set `destroy`, and
//!   Email/copy's `onSuccessDestroyOriginal`, which makes a copy a move).
//!
//! Nothing else is written in a shared account over JMAP: creating and
//! updating there are `forbidden`, and other methods are
//! `accountNotSupportedByMethod`. An account with no mailbox granting `t`
//! and `e` is `isReadOnly`. Zero-access accounts are never listed: their
//! mail is sealed to their owner's keys.
//!
//! Calendars, task lists and address books shared with the sign-in (WebDAV
//! ACL grants, `src/dav/share.rs`) appear the same way: an owner who gave
//! Read or Read-Write on one is an account with the Calendars, Tasks or
//! Contacts capability (merged with its mail entry, if any). There the
//! sign-in sees only what's shared with it, `myRights` as granted, and
//! may (src/jmap/dav.rs):
//!
//! - with Read: read the collection and its events, tasks or cards
//!   (/get, /query, /changes; queryChanges asks for the query again) and
//!   copy them into its own account (/copy with this `fromAccountId`);
//! - with Read-Write: also create, change and destroy them, as over CalDAV
//!   (the owner hears of it through CalendarEventNotification or
//!   TaskNotification; no scheduling messages are sent for the owner);
//! - always: set its own `color`, `sortOrder`, `isSubscribed` and
//!   `isVisible` for the collection, which nobody else sees.
//!
//! The collection itself (name, sharing, ...) stays the owner's to change.
//! Free/busy-only grants aren't listed (as over CalDAV); they count for
//! Principal/getAvailability.
//!
//! A standalone DAV account (no mail account) that shares is an account
//! too, `a-<principal>` (`crate::dav::jmap_account_of`), with only those
//! capabilities.
//!
//! States: what the sign-in changes for itself there (color, ...) is kept
//! apart from the owner's change log (`shared_changes`), so the owner isn't
//! told of it; calendar, task and contact states in a shared account are
//! `<owner's state>.<the sign-in's own>`. Push (EventSource, WebSocket and
//! Web Push) reports shared accounts' states as they move, alongside the
//! sign-in's own (`push_states`).
use super::mail::{num_id, set_error, state_str};
use super::{account_id, Ctx, MethodError, MAX_OBJECTS};
use crate::db::Account;
use crate::state::State;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

/// What a sign-in may see and do in one account shared with it.
#[derive(Debug, Clone, PartialEq)]
pub struct SharedView {
    /// The sign-in's own account.
    pub me: i64,
    /// Where IMAP lists the owner's mailboxes for the sign-in
    /// (`Shared/<owner>/`), which is where its subscriptions to them are.
    pub prefix: String,
    /// Effective rights by mailbox id, for each mailbox with `l`.
    rights: HashMap<i64, String>,
    /// The sign-in's DAV principal, where calendars or address books are
    /// shared with it (its own choices for them are kept under it).
    pub me_principal: Option<i64>,
    /// The grant on each shared calendar or address book, by node id.
    dav: HashMap<i64, crate::dav::share::Access>,
}

impl SharedView {
    pub fn new(me: i64, owner_email: &str, rights: HashMap<i64, String>) -> Self {
        let rights = rights.into_iter().filter(|(_, r)| r.contains('l')).collect();
        SharedView { me, prefix: format!("{}/{owner_email}/", crate::imap::acl::SHARED), rights, me_principal: None, dav: HashMap::new() }
    }

    /// With the calendars and address books shared with principal `me`.
    pub fn with_dav(mut self, me: i64, grants: HashMap<i64, crate::dav::share::Access>) -> Self {
        self.me_principal = Some(me);
        self.dav = grants.into_iter().filter(|(_, a)| *a >= crate::dav::share::Access::Read).collect();
        self
    }

    /// The grant on calendar or address book `node`, if it's shared.
    pub fn dav_access(&self, node: i64) -> Option<crate::dav::share::Access> {
        self.dav.get(&node).copied()
    }

    /// Calendars or address books are shared.
    pub fn has_dav(&self) -> bool {
        !self.dav.is_empty()
    }

    /// Mailboxes are shared.
    pub fn has_mail(&self) -> bool {
        !self.rights.is_empty()
    }

    pub fn rights(&self, mailbox: i64) -> Option<&str> {
        self.rights.get(&mailbox).map(String::as_str)
    }

    /// The mailbox is listed.
    pub fn lists(&self, mailbox: i64) -> bool {
        self.rights.contains_key(&mailbox)
    }

    /// Its emails can be read and copied.
    pub fn can_read(&self, mailbox: i64) -> bool {
        self.rights(mailbox).is_some_and(|r| r.contains('r'))
    }

    /// Its emails can be destroyed.
    pub fn can_remove(&self, mailbox: i64) -> bool {
        self.rights(mailbox).is_some_and(|r| r.contains('r') && r.contains('t') && r.contains('e'))
    }

    /// The mailboxes whose emails can be read, in id order.
    pub fn readable(&self) -> Vec<i64> {
        let mut v: Vec<i64> = self.rights.iter().filter(|(_, r)| r.contains('r')).map(|(m, _)| *m).collect();
        v.sort_unstable();
        v
    }

    /// No mailbox, calendar or address book lets anything be changed (`isReadOnly`).
    pub fn read_only(&self) -> bool {
        !self.rights.keys().any(|m| self.can_remove(*m)) && !self.dav.values().any(|a| *a == crate::dav::share::Access::ReadWrite)
    }

    /// RFC 8621 `myRights`: what JMAP lets the sign-in do here.
    pub fn my_rights(&self, mailbox: i64) -> Value {
        let read = self.can_read(mailbox);
        json!({"mayReadItems": read, "mayAddItems": false, "mayRemoveItems": self.can_remove(mailbox), "maySetSeen": false,
            "maySetKeywords": false, "mayCreateChild": false, "mayRename": false, "mayDelete": false, "maySubmit": false, "mayShare": false})
    }
}

/// Accounts that share mailboxes, calendars or address books with `me`,
/// each with what `me` may do there, by owner id. One query for the
/// mailbox ACL entries, one for the DAV grants, one per owner.
pub async fn shared_accounts(state: &State, me: &Account) -> anyhow::Result<Vec<(Account, SharedView)>> {
    let mut by_owner: BTreeMap<i64, HashMap<i64, String>> = BTreeMap::new();
    for (_, mb, rights) in state.db.shared_with(&me.email, me.id).await? {
        by_owner.entry(mb.account_id).or_default().insert(mb.id, rights);
    }
    let (me_principal, dav) = dav_grants(state, me).await?;
    for owner in dav.keys() {
        by_owner.entry(*owner).or_default();
    }
    let mut out = vec![];
    for (owner, rights) in by_owner {
        if owner == me.id {
            continue;
        }
        let Some(a) = owner_account(state, owner).await? else { continue };
        if !a.active || (a.id > 0 && crate::za::is_zero_access(state, a.id).await) {
            continue;
        }
        let mut view = SharedView::new(me.id, &a.email, rights);
        if let (Some(p), Some(g)) = (me_principal, dav.get(&owner)) {
            view = view.with_dav(p, g.clone());
        }
        if view.has_mail() || view.has_dav() {
            out.push((a, view));
        }
    }
    Ok(out)
}

/// The account `id`: a mail account, or (negative) a standalone DAV
/// account, made to look like one: its user name, display name and address.
async fn owner_account(state: &State, id: i64) -> anyhow::Result<Option<Account>> {
    if id > 0 {
        return state.db.get_account(id).await;
    }
    let Some(p) = state.db.dav_principal_by_id(-id).await?.filter(|p| p.account_id.is_none()) else { return Ok(None) };
    Ok(Some(Account {
        id,
        email: if p.email.is_empty() { p.username.clone() } else { p.email.clone() },
        domain_id: 0,
        password_hash: String::new(),
        display_name: p.display_name.clone(),
        role: "user".into(),
        quota_bytes: 0,
        used_bytes: 0,
        active: p.active,
        can_send_external: false,
        forward_to: String::new(),
        keep_copy: false,
        created_at: p.created_at,
        last_login: None,
        oidc_sub: String::new(),
    }))
}

/// The calendars and address books shared with `me` (while DAV and
/// sharing are on), by owner account: `me`'s principal, and each grant.
async fn dav_grants(state: &State, me: &Account) -> anyhow::Result<(Option<i64>, HashMap<i64, HashMap<i64, crate::dav::share::Access>>)> {
    let mut out: HashMap<i64, HashMap<i64, crate::dav::share::Access>> = HashMap::new();
    if !state.settings().dav.enabled || !state.settings().dav.sharing {
        return Ok((None, out));
    }
    let Some(p) = state.db.dav_principal_for_account(me.id).await?.filter(|p| p.active) else { return Ok((None, out)) };
    for (node, owner, access) in state.db.dav_shared_collections(p.id).await? {
        out.entry(owner).or_default().insert(node, access);
    }
    Ok((Some(p.id), out))
}

/// The shared account `id` names, if it's one `me` reaches.
pub async fn shared_account(state: &State, me: &Account, id: &str) -> anyhow::Result<Option<(Account, SharedView)>> {
    match num_id(id, 'a') {
        Some(n) if n != me.id => Ok(shared_accounts(state, me).await?.into_iter().find(|(a, _)| a.id == n)),
        _ => Ok(None),
    }
}

/// A shared account's calendar, task and contact state: the owner's, and
/// what the sign-in changed for itself there.
pub async fn dav_state(state: &State, owner: &Account, view: &SharedView) -> anyhow::Result<String> {
    Ok(format!("{}.{}", state.db.jmap_state(owner.id).await?, state.db.shared_state(view.me, owner.id).await?))
}

/// The types a shared account offers, at their states, for a StateChange
/// (`wanted`: only these; None: all).
pub async fn push_entry(state: &State, owner: &Account, view: &SharedView, wanted: Option<&[String]>) -> anyhow::Result<Map<String, Value>> {
    let mut m = Map::new();
    let want = |t: &str| wanted.is_none_or(|w| w.iter().any(|x| x == t));
    if view.has_mail() {
        let st = state.db.jmap_state(owner.id).await?.to_string();
        for t in ["Mailbox", "Email", "Thread"].into_iter().filter(|t| want(t)) {
            m.insert(t.into(), json!(st));
        }
    }
    if view.has_dav() {
        let kinds = dav_kinds(state, owner, view).await?;
        let st = dav_state(state, owner, view).await?;
        let types: Vec<&str> = [(kinds.calendars, ["Calendar", "CalendarEvent"]), (kinds.tasks, ["TaskList", "Task"]), (kinds.books, ["AddressBook", "ContactCard"])]
            .into_iter()
            .filter(|(on, _)| *on)
            .flat_map(|(_, t)| t)
            .collect();
        for t in types.into_iter().filter(|t| want(t)) {
            m.insert(t.into(), json!(st));
        }
    }
    Ok(m)
}

/// The StateChange entries of every account shared with `me`, by id.
pub async fn push_states(state: &State, me: &Account, wanted: Option<&[String]>) -> Map<String, Value> {
    let mut out = Map::new();
    let Ok(shared) = shared_accounts(state, me).await else { return out };
    for (owner, view) in shared {
        if let Ok(m) = push_entry(state, &owner, &view, wanted).await {
            if !m.is_empty() {
                out.insert(account_id(&owner), Value::Object(m));
            }
        }
    }
    out
}

/// The longest pushState read back (RFC 8887 4.3.5; Web Push's last state;
/// EventSource's Last-Event-ID).
const MAX_PUSH_STATE: usize = 16 * 1024;

/// The types a pushState names, each by one letter (kept short: clients
/// keep an EventSource id of a limited length).
const PUSH_CODES: &[(char, &str)] = &[
    ('M', "Mailbox"),
    ('E', "Email"),
    ('T', "Thread"),
    ('C', "Calendar"),
    ('V', "CalendarEvent"),
    ('L', "TaskList"),
    ('X', "Task"),
    ('B', "AddressBook"),
    ('K', "ContactCard"),
];

/// A pushState (RFC 8887 4.3.5) that covers accounts shared with the
/// sign-in too: the own account's state, then, where any are shared, their
/// states (`push_states`) after a `~`: `<account>:<types>=<state>|...`
/// for each, `;` between accounts, types by their letters (`PUSH_CODES`).
/// A client that comes back with it is told at once what moved in each.
pub fn push_state_text(own: i64, shared: &Map<String, Value>) -> String {
    let mut accounts = vec![];
    for (acc, types) in shared {
        // Types by state, in a fixed order.
        let mut by_state: Vec<(String, String)> = vec![];
        for (code, name) in PUSH_CODES {
            let Some(st) = types.get(*name).and_then(|v| v.as_str()) else { continue };
            match by_state.iter_mut().find(|(s, _)| s == st) {
                Some((_, codes)) => codes.push(*code),
                None => by_state.push((st.to_string(), code.to_string())),
            }
        }
        if !by_state.is_empty() {
            accounts.push(format!("{acc}:{}", by_state.iter().map(|(st, codes)| format!("{codes}={st}")).collect::<Vec<_>>().join("|")));
        }
    }
    if accounts.is_empty() {
        own.to_string()
    } else {
        format!("{own}~{}", accounts.join(";"))
    }
}

/// A pushState read back: the own account's state, and the shared
/// accounts' where it has them (None: a plain state, from before any was
/// shared, or a client's own). None for one this server didn't give.
pub fn push_state_of(text: &str) -> Option<(i64, Option<Map<String, Value>>)> {
    if text.len() > MAX_PUSH_STATE {
        return None;
    }
    let Some((own, rest)) = text.split_once('~') else { return Some((text.parse().ok()?, None)) };
    let id_ok = |s: &str| s.starts_with('a') && s.len() > 1 && s[1..].trim_start_matches('-').bytes().all(|b| b.is_ascii_digit()) && s.len() <= 24;
    let state_ok = |s: &str| !s.is_empty() && s.len() <= 48 && s.bytes().all(|b| b.is_ascii_digit() || b == b'.');
    let mut out = Map::new();
    for entry in rest.split(';') {
        let (acc, groups) = entry.split_once(':')?;
        if !id_ok(acc) || out.contains_key(acc) {
            return None;
        }
        let mut types = Map::new();
        for g in groups.split('|') {
            let (codes, st) = g.split_once('=')?;
            if codes.is_empty() || !state_ok(st) {
                return None;
            }
            for c in codes.chars() {
                let (_, name) = PUSH_CODES.iter().find(|(x, _)| *x == c)?;
                types.insert(name.to_string(), json!(st));
            }
        }
        out.insert(acc.to_string(), Value::Object(types));
    }
    Some((own.parse().ok()?, Some(out)))
}

/// What moved between two `push_states`: per account, the types whose
/// state changed (all of a newly shared account's). Accounts no longer
/// shared aren't mentioned (there's nothing left to fetch).
pub fn moved(old: &Map<String, Value>, new: &Map<String, Value>) -> Map<String, Value> {
    let mut out = Map::new();
    for (acc, types) in new {
        let Some(types) = types.as_object() else { continue };
        let before = old.get(acc).and_then(|v| v.as_object());
        let changed: Map<String, Value> = types.iter().filter(|(t, st)| before.and_then(|b| b.get(*t)) != Some(*st)).map(|(t, st)| (t.clone(), st.clone())).collect();
        if !changed.is_empty() {
            out.insert(acc.clone(), Value::Object(changed));
        }
    }
    out
}

/// The request's account, where it's a shared one.
pub async fn resolve(ctx: &Ctx, args: &Value) -> Result<Option<(Account, SharedView)>, MethodError> {
    match args.get("accountId").and_then(|v| v.as_str()) {
        Some(a) if a != account_id(&ctx.account) => Ok(shared_account(&ctx.state, &ctx.account, a).await?),
        _ => Ok(None),
    }
}

/// A Ctx for working in a shared account: its owner's data, through `view`.
pub fn ctx_for(ctx: &Ctx, owner: Account, view: SharedView) -> Ctx {
    Ctx { state: ctx.state.clone(), account: owner, created: ctx.created.clone(), using: ctx.using.clone(), read_only: ctx.read_only, view: Some(Arc::new(view)) }
}

/// A method called on a shared account. Only these read, plus Email/set's
/// destroy; everything else isn't offered here.
pub async fn call(ctx: &mut Ctx, owner: Account, view: SharedView, name: &str, args: &Value) -> Result<Vec<(String, Value)>, MethodError> {
    let mut sub = ctx_for(ctx, owner, view);
    match name {
        "Mailbox/get" | "Mailbox/query" | "Mailbox/changes" | "Email/get" | "Email/query" | "Email/changes" | "Thread/get" | "Thread/changes"
        | "SearchSnippet/get" => {
            if !sub.view.as_ref().is_some_and(|v| v.has_mail()) {
                return Err(MethodError("accountNotSupportedByMethod", "No mail is shared with you here.".into()));
            }
            super::mail::read_call(&mut sub, name, args).await
        }
        // Shared calendars, task lists and address books.
        _ if is_dav_method(name) => {
            if !sub.view.as_ref().is_some_and(|v| v.has_dav()) {
                return Err(MethodError("accountNotSupportedByMethod", "Nothing of this kind is shared with you here.".into()));
            }
            super::dav::call(&mut sub, name, args).await
        }
        // Following a query needs the log of what left the shared mailboxes,
        // which isn't kept: the client runs the query again.
        "Mailbox/queryChanges" | "Email/queryChanges" => Err(MethodError("cannotCalculateChanges", "Run the query again in a shared account.".into())),
        "Email/set" => Ok(vec![(name.to_string(), email_set(&mut sub, args).await?)]),
        _ => Err(MethodError("accountNotSupportedByMethod", format!("{name} isn't offered in shared accounts."))),
    }
}

/// A method on shared calendars, task lists and address books or what's
/// in them (Principals, identities and notifications are one's own).
pub fn is_dav_method(name: &str) -> bool {
    matches!(name.split('/').next().unwrap_or(""), "Calendar" | "CalendarEvent" | "TaskList" | "Task" | "AddressBook" | "ContactCard") && !name.ends_with("/parse")
}

/// Email/set in a shared account: destroying, where the rights allow it.
pub async fn email_set(ctx: &mut Ctx, args: &Value) -> Result<Value, MethodError> {
    let Some(view) = ctx.view.clone() else { return Err(MethodError("serverFail", "Not a shared account.".into())) };
    let old_state = state_str(ctx).await?;
    match args.get("ifInState") {
        None | Some(Value::Null) => {}
        Some(Value::String(s)) if *s == old_state => {}
        Some(Value::String(_)) => return Err(MethodError("stateMismatch", "State changed.".into())),
        Some(_) => return Err(MethodError::invalid("ifInState must be a string or null")),
    }
    let forbidden = || set_error("forbidden", "Emails can't be created or changed in a shared account.");
    let not_created: Map<String, Value> = args.get("create").and_then(|v| v.as_object()).into_iter().flatten().map(|(k, _)| (k.clone(), forbidden())).collect();
    let not_updated: Map<String, Value> = args.get("update").and_then(|v| v.as_object()).into_iter().flatten().map(|(k, _)| (k.clone(), forbidden())).collect();
    let ids: Vec<String> = match args.get("destroy") {
        None | Some(Value::Null) => vec![],
        Some(Value::Array(a)) if a.len() <= MAX_OBJECTS => a.iter().filter_map(|v| v.as_str().map(|s| ctx.id(s))).collect(),
        Some(Value::Array(_)) => return Err(MethodError("requestTooLarge", "Too many ids.".into())),
        Some(_) => return Err(MethodError::invalid("destroy must be a list")),
    };
    let nums: Vec<i64> = ids.iter().filter_map(|s| num_id(s, 'e')).collect();
    let rows: HashMap<i64, crate::db::MessageRow> = ctx.state.db.messages_by_ids(ctx.account.id, &nums).await?.into_iter().map(|r| (r.id, r)).collect();
    let (mut destroyed, mut not_destroyed) = (vec![], Map::new());
    for id in ids {
        match num_id(&id, 'e').and_then(|n| rows.get(&n)).filter(|r| view.can_read(r.mailbox_id)) {
            None => {
                not_destroyed.insert(id, set_error("notFound", "No such email"));
            }
            Some(r) if !view.can_remove(r.mailbox_id) => {
                not_destroyed.insert(id, set_error("forbidden", "You may not remove emails from this mailbox."));
            }
            Some(r) => {
                super::mail::destroy_email(ctx, r).await?;
                destroyed.push(id);
            }
        }
    }
    Ok(json!({"accountId": account_id(&ctx.account), "oldState": old_state, "newState": state_str(ctx).await?,
        "created": {}, "updated": {}, "destroyed": destroyed,
        "notCreated": not_created, "notUpdated": not_updated, "notDestroyed": not_destroyed}))
}

/// A blob of a shared account the sign-in may read: a message in a
/// mailbox it may read, or part of one; an event, task or card (`D<node>`)
/// in a calendar or address book shared with it. Uploads and Sieve
/// scripts aren't shared this way.
pub async fn blob_bytes(state: &State, owner: &Account, view: &SharedView, blob: &str) -> anyhow::Result<Option<Vec<u8>>> {
    if let Some(id) = num_id(blob, 'D') {
        let Some(p) = crate::dav::principal_for_account(state, owner).await? else { return Ok(None) };
        let Some(n) = state.db.dav_node_by_id(p.id, id).await?.filter(|n| !n.collection) else { return Ok(None) };
        let Some(c) = state.db.dav_node(p.id, &n.parent).await? else { return Ok(None) };
        if view.dav_access(c.id).is_none() {
            return Ok(None);
        }
        return Ok(Some(crate::dav::read_blob(state, &n).await?));
    }
    if let Some(key) = blob.strip_prefix('b') {
        let key = key.replacen("a_", "a/", 1);
        // Sealed to the owner's keys (zero-access): not for anyone else.
        if key.starts_with("z/") {
            return Ok(None);
        }
        if !state.db.blob_mailboxes(owner.id, &key).await?.into_iter().any(|m| view.can_read(m)) {
            return Ok(None);
        }
        return Ok(Some(state.blobs.get(&key).await?.to_vec()));
    }
    if let Some(rest) = blob.strip_prefix('p') {
        let Some(eid) = rest.split_once('_').and_then(|(e, _)| e.parse::<i64>().ok()) else { return Ok(None) };
        let rows = state.db.messages_by_ids(owner.id, &[eid]).await?;
        if !rows.first().is_some_and(|r| view.can_read(r.mailbox_id) && !r.blob.starts_with("z/")) {
            return Ok(None);
        }
        return super::mail::blob_bytes(state, owner, blob).await;
    }
    if let Some(rest) = blob.strip_prefix('P') {
        let Some((src, path)) = rest.rsplit_once('~') else { return Ok(None) };
        let path: Vec<usize> = path.split('-').filter_map(|x| x.parse().ok()).collect();
        let Some(raw) = Box::pin(blob_bytes(state, owner, view, src)).await? else { return Ok(None) };
        let root = crate::mime::parse(&raw);
        let Some(p) = crate::mime::find_part(&root, &path) else { return Ok(None) };
        return Ok(Some(if p.message.is_some() { p.body_bytes(&raw).to_vec() } else { super::mail::decoded(&raw, p) }));
    }
    Ok(None)
}

/// A shared account's session entry.
pub fn session_account(owner: &Account, view: &SharedView, kinds: &DavKinds, max_upload: i64) -> Value {
    let mut caps = Map::new();
    if view.has_mail() {
        caps.insert(
            super::MAIL.into(),
            json!({
                "maxMailboxesPerEmail": 1,
                "maxMailboxDepth": 32,
                "maxSizeMailboxName": 255,
                "maxSizeAttachmentsPerEmail": max_upload,
                "emailQuerySortOptions": ["receivedAt", "sentAt", "size", "from", "to", "subject", "hasKeyword"],
                "mayCreateTopLevelMailbox": false,
            }),
        );
    }
    // As the sign-in's own account says, except that collections can't be
    // made in another's account, only used.
    if kinds.calendars {
        caps.insert(super::CALENDARS.into(), json!({"maxCalendarsPerEvent": 1, "minDateTime": "1970-01-01T00:00:00", "maxDateTime": "2200-01-01T00:00:00",
            "maxExpandedQueryDuration": "P400D", "maxParticipantsPerEvent": 1000, "mayCreateCalendar": false}));
    }
    if kinds.tasks {
        caps.insert(super::TASKS.into(), json!({"minDateTime": "1970-01-01T00:00:00", "maxDateTime": "2200-01-01T00:00:00", "mayCreateTaskList": false}));
    }
    if kinds.books {
        caps.insert(super::CONTACTS.into(), json!({"maxAddressBooksPerCard": 1, "mayCreateAddressBook": false}));
    }
    json!({
        "name": owner.email,
        "isPersonal": false,
        "isReadOnly": view.read_only(),
        "accountCapabilities": caps,
    })
}

/// Which kinds of collection an account shares with the sign-in.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct DavKinds {
    pub calendars: bool,
    pub tasks: bool,
    pub books: bool,
}

/// What's shared in `owner`'s account: calendars (taking events), task
/// lists (calendars taking tasks), address books.
pub async fn dav_kinds(state: &State, owner: &Account, view: &SharedView) -> anyhow::Result<DavKinds> {
    let mut k = DavKinds::default();
    if !view.has_dav() {
        return Ok(k);
    }
    let Some(p) = crate::dav::principal_for_account(state, owner).await? else { return Ok(k) };
    for home in ["calendars", "addressbooks"] {
        for n in state.db.dav_children(p.id, home).await?.into_iter().filter(|n| n.collection && view.dav_access(n.id).is_some()) {
            if n.is_addressbook() {
                k.books = true;
            } else if n.is_calendar() {
                k.calendars |= crate::dav::takes_component(&n, "VEVENT");
                k.tasks |= crate::dav::takes_component(&n, "VTODO");
            }
        }
    }
    Ok(k)
}

/// Mailbox, Email or Thread changes as a shared account's sign-in sees
/// them: what it can't see now has gone, as far as it's concerned, and
/// what was made and is out of its sight isn't mentioned.
pub fn filter_changes(created: Vec<String>, updated: Vec<String>, destroyed: Vec<String>, visible: &dyn Fn(&str) -> bool) -> (Vec<String>, Vec<String>, Vec<String>) {
    let created: Vec<String> = created.into_iter().filter(|id| visible(id)).collect();
    let (updated, gone): (Vec<String>, Vec<String>) = updated.into_iter().partition(|id| visible(id));
    let mut destroyed = destroyed;
    destroyed.extend(gone);
    (created, updated, destroyed)
}

#[cfg(test)]
#[path = "shared_tests.rs"]
mod shared_tests;
