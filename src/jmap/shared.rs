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
//! - `s` and `w`: its emails' `$seen`, and their other keywords, can be
//!   changed (Email/set);
//! - `i`: emails can be put in it (Email/set, /import and /copy). They
//!   count against the owner's quota;
//! - `t` and `e`: its emails can be destroyed (Email/set `destroy`, and
//!   Email/copy's `onSuccessDestroyOriginal`, which makes a copy a move),
//!   or moved to another mailbox of the account that grants `i`;
//! - `k` and `x`: mailboxes can be made in it, and it can be renamed, moved
//!   to one that grants `k`, or destroyed (Mailbox/set, `shared_mailbox.rs`).
//!
//! Other methods are `accountNotSupportedByMethod`. Files uploaded for a shared
//! account are the sign-in's own: nobody else reads them by their id. An
//! account granting none of `s`, `w`, `i`, `k`, `x` or `t` and `e` is
//! `isReadOnly`.
//! Zero-access accounts are never listed: their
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
//!   (/get, /query, /changes, /queryChanges) and copy them into its own
//!   account (/copy with this `fromAccountId`);
//! - with Read-Write: also create, change and destroy them, as over CalDAV
//!   (the owner hears of it through CalendarEventNotification or
//!   TaskNotification; no scheduling messages are sent for the owner);
//! - always: set up the collection for itself, which nobody else sees:
//!   `sortOrder` and `isSubscribed`, and for calendars and task lists also
//!   `name`, `color`, `timeZone`, `isVisible`, the default alerts and
//!   (calendars) `includeInAvailability` (`src/dav/personal.rs`).
//!
//! The collection itself (description, sharing, ...) stays the owner's to change.
//! With `dav.delegates_manage_calendars` a delegate who may write also
//! makes, shares and destroys the owner's calendars and task lists, and sets
//! their description (`src/dav/manage.rs`), and has the account even with no
//! calendar in it.
//! Free/busy-only grants aren't listed (as over CalDAV); they count for
//! Principal/getAvailability.
//!
//! Folders under `files/` shared with it (src/dav/file_share.rs) make an
//! owner an account with the FileNode capability (filenode_share.rs).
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
use super::mail::num_id;
use super::{account_id, Ctx, MethodError, MAX_OBJECTS};
use crate::db::{Account, Mailbox};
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
    /// The sign-in runs the owner's calendars (src/dav/manage.rs).
    manages: bool,
    /// The folders shared with it (filenode_share.rs).
    pub files: crate::dav::file_share::Grants,
}

impl SharedView {
    pub fn new(me: i64, owner_email: &str, rights: HashMap<i64, String>) -> Self {
        let rights = rights.into_iter().filter(|(_, r)| r.contains('l')).collect();
        SharedView { me, prefix: format!("{}/{owner_email}/", crate::imap::acl::SHARED), rights, me_principal: None, dav: HashMap::new(), manages: false, files: Default::default() }
    }

    /// With the calendars and address books shared with principal `me`.
    pub fn with_dav(mut self, me: i64, grants: HashMap<i64, crate::dav::share::Access>) -> Self {
        self.me_principal = Some(me);
        self.dav = grants.into_iter().filter(|(_, a)| *a >= crate::dav::share::Access::Read).collect();
        self
    }

    /// With the owner's calendars to run, as their delegate.
    pub fn managing(mut self, on: bool) -> Self {
        self.manages = on;
        self
    }

    /// Calendars may be made, shared and destroyed here.
    pub fn manages_calendars(&self) -> bool {
        self.manages
    }

    /// Leaves out what a token without mail doesn't reach.
    async fn within(&mut self, state: &State, owner: &Account, reach: crate::auth::Reach) -> anyhow::Result<()> {
        let none = crate::auth::Access::None;
        self.rights.clear();
        if reach.files == none {
            self.files = Default::default();
        }
        self.manages &= reach.calendars > none;
        if self.dav.is_empty() {
            return Ok(());
        }
        let Some(p) = crate::dav::principal_for_account(state, owner).await? else {
            self.dav.clear();
            return Ok(());
        };
        let mut reached = HashMap::new();
        for home in ["calendars", "addressbooks"].into_iter().filter(|h| reach.section(h) > none) {
            for n in state.db.dav_children(p.id, home).await? {
                reached.extend(self.dav.get(&n.id).map(|a| (n.id, *a)));
            }
        }
        self.dav = reached;
        Ok(())
    }

    /// A calendar made in this request by one who runs them.
    pub(super) fn add_calendar(&mut self, node: i64) {
        self.dav.insert(node, crate::dav::share::Access::ReadWrite);
    }

    /// The grant on calendar or address book `node`, if it's shared.
    pub fn dav_access(&self, node: i64) -> Option<crate::dav::share::Access> {
        self.dav.get(&node).copied()
    }

    /// Calendars or address books are shared, or may be made.
    pub fn has_dav(&self) -> bool {
        self.manages || !self.dav.is_empty()
    }

    /// Folders are shared.
    pub fn has_files(&self) -> bool {
        !self.files.is_empty()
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

    /// The mailbox grants `right` (an RFC 4314 letter).
    pub fn has(&self, mailbox: i64, right: char) -> bool {
        self.rights(mailbox).is_some_and(|r| r.contains(right))
    }

    /// The mailboxes whose emails can be read, in id order.
    pub fn readable(&self) -> Vec<i64> {
        let mut v: Vec<i64> = self.rights.iter().filter(|(_, r)| r.contains('r')).map(|(m, _)| *m).collect();
        v.sort_unstable();
        v
    }

    /// Some mailbox lets mailboxes be made in it, or itself be renamed,
    /// moved or destroyed.
    pub fn changes_mailboxes(&self) -> bool {
        self.rights.values().any(|r| r.contains(['k', 'x']))
    }

    /// `m` can be renamed, moved or destroyed: it and everything inside it
    /// (its path changes too) grant `x`, and none is one the owner's mail
    /// depends on (Inbox, Sent, ...). With `all` the account's mailboxes
    /// this is the rule; with only the listed ones, what can be told.
    pub fn can_change(&self, m: &Mailbox, all: &[Mailbox]) -> bool {
        all.iter().filter(|x| x.id == m.id || is_inside(x, m)).all(|x| self.has(x.id, 'x') && x.name != "INBOX" && x.special_use.is_empty())
    }

    /// A mailbox made in this request, with its rights.
    pub(super) fn add(&mut self, mailbox: i64, rights: String) {
        self.rights.insert(mailbox, rights);
    }

    /// No mailbox, calendar, address book or folder lets anything be changed (`isReadOnly`).
    pub fn read_only(&self) -> bool {
        !self.manages && !self.changes_mailboxes() && !self.rights.keys().any(|m| self.can_remove(*m) || self.has(*m, 'i') || self.can_read(*m) && (self.has(*m, 's') || self.has(*m, 'w'))) && !self.dav.values().any(|a| *a == crate::dav::share::Access::ReadWrite) && !self.files.writes()
    }

    /// RFC 8621 `myRights`: what JMAP lets the sign-in do here. `listed`:
    /// the mailboxes it sees. One it doesn't see inside `m` still stops
    /// changes to `m`, and that isn't told here.
    pub fn my_rights(&self, m: &Mailbox, listed: &[Mailbox]) -> Value {
        let mailbox = m.id;
        let read = self.can_read(mailbox);
        let change = self.can_change(m, listed);
        json!({"mayReadItems": read, "mayAddItems": self.has(mailbox, 'i'), "mayRemoveItems": self.can_remove(mailbox), "maySetSeen": read && self.has(mailbox, 's'),
            "maySetKeywords": read && self.has(mailbox, 'w'), "mayCreateChild": self.has(mailbox, 'k'), "mayRename": change, "mayDelete": change, "maySubmit": false, "mayShare": false})
    }
}

/// `x` is somewhere below `m`.
pub(super) fn is_inside(x: &Mailbox, m: &Mailbox) -> bool {
    x.name.strip_prefix(m.name.as_str()).is_some_and(|r| r.starts_with('/'))
}

/// Accounts that share mailboxes, calendars, address books or folders with `me`,
/// each with what `me` may do there, by owner id. One query for the
/// mailbox ACL entries, one for the DAV grants, one per owner.
/// Without mail in `reach`, only what's shared of the data it has.
pub async fn shared_accounts(state: &State, me: &Account, reach: crate::auth::Reach) -> anyhow::Result<Vec<(Account, SharedView)>> {
    let mut by_owner: BTreeMap<i64, HashMap<i64, String>> = BTreeMap::new();
    for (_, mb, rights) in state.db.shared_with(&me.email, me.id).await? {
        by_owner.entry(mb.account_id).or_default().insert(mb.id, rights);
    }
    let (me_principal, dav) = dav_grants(state, me).await?;
    let managed = match me_principal {
        Some(p) => crate::dav::manage::accounts(state, p).await?,
        None => vec![],
    };
    for owner in dav.keys().chain(&managed) {
        by_owner.entry(*owner).or_default();
    }
    let (reader, folders) = folder_grants(state, me).await?;
    for owner in folders.keys() {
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
        if let Some(p) = me_principal.filter(|_| dav.contains_key(&owner) || managed.contains(&owner)) {
            view = view.with_dav(p, dav.get(&owner).cloned().unwrap_or_default()).managing(managed.contains(&owner));
        }
        if let (Some(p), Some(g)) = (reader, folders.get(&owner)) {
            view.me_principal = Some(p);
            view.files = g.clone();
        }
        if !reach.mail {
            view.within(state, &a, reach).await?;
        }
        if view.has_mail() || view.has_dav() || view.has_files() {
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

/// The folders shared with `me`, by owner account, and `me`'s principal.
async fn folder_grants(state: &State, me: &Account) -> anyhow::Result<(Option<i64>, HashMap<i64, crate::dav::file_share::Grants>)> {
    if !crate::dav::file_share::on(state) {
        return Ok((None, HashMap::new()));
    }
    let Some(p) = state.db.dav_principal_for_account(me.id).await?.filter(|p| p.active) else { return Ok((None, HashMap::new())) };
    Ok((Some(p.id), crate::dav::file_share::shared_with(state, p.id).await?.into_iter().map(|(o, g)| (o.account, g)).collect()))
}

/// The shared account `id` names, if it's one `me` reaches.
pub async fn shared_account(state: &State, me: &Account, reach: crate::auth::Reach, id: &str) -> anyhow::Result<Option<(Account, SharedView)>> {
    match num_id(id, 'a') {
        Some(n) if n != me.id => Ok(shared_accounts(state, me, reach).await?.into_iter().find(|(a, _)| a.id == n)),
        _ => Ok(None),
    }
}

/// A shared account's calendar, task and contact state: the owner's, and
/// what the sign-in changed for itself there.
pub async fn dav_state(state: &State, owner: &Account, view: &SharedView, reach: crate::auth::Reach) -> anyhow::Result<String> {
    Ok(format!("{}.{}", state.db.state_for(owner.id, reach).await?, state.db.shared_state(view.me, owner.id).await?))
}

/// The types a shared account offers, at their states, for a StateChange
/// (`wanted`: only these; None: all).
pub async fn push_entry(state: &State, owner: &Account, view: &SharedView, reach: crate::auth::Reach, wanted: Option<&[String]>) -> anyhow::Result<Map<String, Value>> {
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
        let st = dav_state(state, owner, view, reach).await?;
        let types: Vec<&str> = [(kinds.calendars, ["Calendar", "CalendarEvent"]), (kinds.tasks, ["TaskList", "Task"]), (kinds.books, ["AddressBook", "ContactCard"])]
            .into_iter()
            .filter(|(on, _)| *on)
            .flat_map(|(_, t)| t)
            .collect();
        for t in types.into_iter().filter(|t| want(t)) {
            m.insert(t.into(), json!(st));
        }
    }
    if view.has_files() && want("FileNode") {
        m.insert("FileNode".into(), json!(dav_state(state, owner, view, reach).await?));
    }
    Ok(m)
}

/// The StateChange entries of every account shared with `me`, by id.
pub async fn push_states(state: &State, me: &Account, reach: crate::auth::Reach, wanted: Option<&[String]>) -> Map<String, Value> {
    let mut out = Map::new();
    let Ok(shared) = shared_accounts(state, me, reach).await else { return out };
    for (owner, view) in shared {
        if let Ok(m) = push_entry(state, &owner, &view, reach, wanted).await {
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
    ('F', "FileNode"),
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
        Some(a) if a != account_id(&ctx.account) => Ok(shared_account(&ctx.state, &ctx.account, ctx.reach, a).await?),
        _ => Ok(None),
    }
}

/// A Ctx for working in a shared account: its owner's data, through `view`.
pub fn ctx_for(ctx: &Ctx, owner: Account, view: SharedView) -> Ctx {
    ctx_in(ctx, owner, Some(view))
}

/// A Ctx for `account`: the sign-in's own (no `view`), or a shared one.
pub fn ctx_in(ctx: &Ctx, account: Account, view: Option<SharedView>) -> Ctx {
    Ctx { state: ctx.state.clone(), account, created: ctx.created.clone(), using: ctx.using.clone(), read_only: ctx.read_only, reach: ctx.reach, view: view.map(Arc::new) }
}

/// A method called on a shared account; what isn't here isn't offered.
pub async fn call(ctx: &mut Ctx, owner: Account, view: SharedView, name: &str, args: &Value) -> Result<Vec<(String, Value)>, MethodError> {
    let mut sub = ctx_for(ctx, owner, view);
    let out = call_in(&mut sub, name, args).await;
    // Ids made here can be referred to by the request's later calls.
    ctx.created = sub.created;
    out
}

async fn call_in(sub: &mut Ctx, name: &str, args: &Value) -> Result<Vec<(String, Value)>, MethodError> {
    match name {
        "Mailbox/get" | "Mailbox/query" | "Mailbox/changes" | "Email/get" | "Email/query" | "Email/changes" | "Thread/get" | "Thread/changes"
        | "SearchSnippet/get" => {
            if !sub.view.as_ref().is_some_and(|v| v.has_mail()) {
                return Err(MethodError("accountNotSupportedByMethod", "No mail is shared with you here.".into()));
            }
            super::mail::read_call(sub, name, args).await
        }
        // Shared calendars, task lists and address books.
        _ if is_dav_method(name) => {
            if !sub.view.as_ref().is_some_and(|v| v.has_dav()) {
                return Err(MethodError("accountNotSupportedByMethod", "Nothing of this kind is shared with you here.".into()));
            }
            super::dav::call(sub, name, args).await
        }
        _ if name.starts_with("FileNode/") => {
            if !sub.view.as_ref().is_some_and(|v| v.has_files()) {
                return Err(MethodError("accountNotSupportedByMethod", "No files are shared with you here.".into()));
            }
            super::filenode::call(sub, name, args).await
        }
        // Following a query needs the log of what left the shared mailboxes,
        // which isn't kept: the client runs the query again.
        "Mailbox/queryChanges" | "Email/queryChanges" => Err(MethodError("cannotCalculateChanges", "Run the query again in a shared account.".into())),
        "Mailbox/set" if sub.view.as_ref().is_some_and(|v| v.changes_mailboxes()) => Ok(vec![(name.to_string(), super::shared_mailbox::mailbox_set(sub, args).await?)]),
        "Email/set" => {
            if args.get("destroy").and_then(|d| d.as_array()).is_some_and(|d| d.len() > MAX_OBJECTS) {
                return Err(MethodError("requestTooLarge", "Too many ids.".into()));
            }
            Ok(vec![(name.to_string(), super::mail::email_set(sub, args).await?)])
        }
        "Email/import" => Ok(vec![(name.to_string(), super::mail::email_import(sub, args).await?)]),
        "Email/copy" => super::copy::email_copy(sub, args).await,
        _ => Err(MethodError("accountNotSupportedByMethod", format!("{name} isn't offered in shared accounts."))),
    }
}

/// A method on shared calendars, task lists and address books or what's
/// in them (Principals, identities and notifications are one's own).
pub fn is_dav_method(name: &str) -> bool {
    matches!(name.split('/').next().unwrap_or(""), "Calendar" | "CalendarEvent" | "TaskList" | "Task" | "AddressBook" | "ContactCard" | "CalendarPreferences") && !name.ends_with("/parse")
}

/// A blob of a shared account the sign-in may read: a message in a
/// mailbox it may read, or part of one; an event, task or card (`D<node>`)
/// in a calendar or address book shared with it; or the sign-in's own
/// upload. Sieve scripts aren't shared this way.
pub async fn blob_bytes(state: &State, owner: &Account, view: &SharedView, reach: crate::auth::Reach, blob: &str) -> anyhow::Result<Option<Vec<u8>>> {
    if let Some(id) = num_id(blob, 'u') {
        let Some((key, _, _)) = state.db.upload(view.me, reach, id).await? else { return Ok(None) };
        return Ok(Some(state.blobs.get(&key).await?.to_vec()));
    }
    if blob.starts_with('F') {
        if reach.files == crate::auth::Access::None || !view.has_files() {
            return Ok(None);
        }
        return super::filenode::blob_bytes(state, owner, Some(&view.files), blob).await;
    }
    if let Some(id) = num_id(blob, 'D') {
        let Some(p) = crate::dav::principal_for_account(state, owner).await? else { return Ok(None) };
        let Some(n) = state.db.dav_node_by_id(p.id, id).await?.filter(|n| !n.collection) else { return Ok(None) };
        let Some(c) = state.db.dav_node(p.id, &n.parent).await? else { return Ok(None) };
        if view.dav_access(c.id).is_none() || reach.section(n.section()) == crate::auth::Access::None {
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
        return super::mail::blob_bytes(state, owner, reach, blob).await;
    }
    if let Some(rest) = blob.strip_prefix('P') {
        let Some((src, path)) = rest.rsplit_once('~') else { return Ok(None) };
        let path: Vec<usize> = path.split('-').filter_map(|x| x.parse().ok()).collect();
        let Some(raw) = Box::pin(blob_bytes(state, owner, view, reach, src)).await? else { return Ok(None) };
        let root = crate::mime::parse(&raw);
        let Some(p) = crate::mime::find_part(&root, &path) else { return Ok(None) };
        return Ok(Some(if p.message.is_some() { p.body_bytes(&raw).to_vec() } else { super::mail::decoded(&raw, p) }));
    }
    Ok(None)
}

/// RFC 9670 §1.5.2: `owner`'s principal, as `me` reads it.
pub fn owner_capability(me: &Account, owner: &Account) -> Value {
    json!({"accountIdForPrincipal": super::account_id(me), "principalId": format!("P{}", owner.id)})
}

/// A shared account's session entry.
pub fn session_account(me: &Account, owner: &Account, view: &SharedView, kinds: &DavKinds, max_upload: i64) -> Value {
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
    // made in another's account, only used, unless one runs its calendars.
    let makes = view.manages_calendars();
    if kinds.calendars {
        caps.insert(super::CALENDARS.into(), json!({"maxCalendarsPerEvent": 1, "minDateTime": "1970-01-01T00:00:00", "maxDateTime": "2200-01-01T00:00:00",
            "maxExpandedQueryDuration": "P400D", "maxParticipantsPerEvent": 1000, "mayCreateCalendar": makes}));
        caps.insert(super::CALENDAR_PREFERENCES.into(), json!({}));
    }
    if kinds.tasks {
        caps.insert(super::TASKS.into(), json!({"minDateTime": "1970-01-01T00:00:00", "maxDateTime": "2200-01-01T00:00:00", "mayCreateTaskList": makes}));
    }
    if kinds.books {
        caps.insert(super::CONTACTS.into(), json!({"maxAddressBooksPerCard": 1, "mayCreateAddressBook": false}));
    }
    // A standalone DAV account (negative id) has no principal here.
    if owner.id > 0 {
        caps.insert(super::PRINCIPALS_OWNER.into(), owner_capability(me, owner));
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
    pub files: bool,
}

impl DavKinds {
    /// Leaves out what the sign-in's token doesn't reach.
    pub fn within(&mut self, reach: crate::auth::Reach) {
        let none = crate::auth::Access::None;
        self.calendars &= reach.calendars > none;
        self.tasks &= reach.calendars > none;
        self.books &= reach.contacts > none;
        self.files &= reach.files > none;
    }
}

/// What's shared in `owner`'s account: calendars (taking events), task
/// lists (calendars taking tasks), address books.
pub async fn dav_kinds(state: &State, owner: &Account, view: &SharedView) -> anyhow::Result<DavKinds> {
    let mut k = DavKinds { calendars: view.manages_calendars(), tasks: view.manages_calendars(), files: view.has_files(), ..Default::default() };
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
