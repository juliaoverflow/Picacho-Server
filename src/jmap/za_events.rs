//! Real-time change notifications for zero-access accounts: an event
//! stream (`GET /v1/mail/za/events`, Server-Sent Events) and Web Push
//! subscriptions (`/v1/mail/za/push`). JMAP's EventSource, WebSocket and
//! PushSubscription refuse these accounts, since JMAP serves plaintext;
//! Pinal's apps in Private mode hear about changes here instead of polling.
//!
//! Notifications are opaque: they say which mailboxes moved on (their ids
//! and mod-sequences, which the ciphertext routes show anyway), which are
//! gone, and whether the mailbox list itself changed, plus a `state` token
//! that is a keyed digest of all of it. Never names, roles, counts, sizes,
//! senders or subjects; the app reads what changed through `za_rest.rs`.
//!
//! ```json
//! {"@type": "ZaStateChange", "accountId": "a5", "state": "<opaque>",
//!  "changed": {"m3": 88}, "destroyed": ["m9"], "mailboxesChanged": false}
//! ```
//!
//! **Calendars and contacts.** A stream or subscription may follow the
//! account's calendars and task lists (`calendars`) and address books
//! (`contacts`) too, or instead: `types=mail,calendars,contacts` on the
//! stream, `types: [...]` when subscribing (`mail` alone by default, as
//! before; each type needs its read scope: `calendar.read`, `contacts.read`
//! or their write scopes). Then `changed` also maps each collection whose
//! content changed to its sync token (`"c12": 4711`, from which the app
//! pages `GET /v1/dav/za/collections/{id}/objects?since=`), `destroyed`
//! names collections gone, and `collectionsChanged` is true when one was
//! made, removed or shared with the account, or its (sealed) name, colour
//! or sharing changed: the app reads `GET /v1/dav/za/collections` again.
//! Collections shared with the account (`src/za_collections.rs`) count as
//! its own here. Without those types, events are exactly as before.
//!
//! `changed` maps each mailbox whose content changed (or that is new) to
//! its mod-sequence: the app pages `GET …/mailboxes/{id}/messages?since=`
//! from its own. `mailboxesChanged` is true when a mailbox was created,
//! removed or renamed, or its role or UIDVALIDITY changed: the app reads
//! `GET /v1/mail/za/mailboxes` again. An event that starts from nothing
//! known (a new stream, a reconnect from an unknown state) lists every
//! mailbox in `changed` with `mailboxesChanged` true.
//!
//! **Event stream.** `GET /v1/mail/za/events?ping=<seconds>&closeafter=state`
//! with `Authorization: Bearer` (scope `mail.read` or `mail.metadata`).
//! Each change is `event: state` with the event `id` set to its state; a
//! reconnect with `Last-Event-ID` (or `?since=`) set to the last state seen
//! hears only what is newer, and nothing when nothing changed. `ping` (5 to
//! 300 seconds, 30 by default, 0 for none) sends `event: ping`; without
//! pings, a comment line every minute notices clients that went away.
//! `closeafter=state` ends the stream after the first change, for clients
//! that long-poll.
//!
//! Browsers' `EventSource` can't send an `Authorization` header, so a
//! stream may also open with a ticket: `POST /v1/mail/za/events/ticket`
//! (Bearer, the same scopes) answers `{ticket, expiresIn, url}`, and
//! `GET /v1/mail/za/events?ticket=<ticket>` opens the stream as that token
//! would. A ticket works once, within `TICKET_TTL`; the token itself never
//! goes in a URL. A browser reconnecting gets a new ticket and passes the
//! last state as `since`. The stream ends when the token stops being valid
//! (checked every five minutes), the account stops being zero-access, or
//! its sessions are revoked; an account has at most `MAX_STREAMS` at once.
//!
//! **Web Push.** `POST /v1/mail/za/push` `{deviceClientId, url, keys:
//! {p256dh, auth}, expires?}` subscribes a push endpoint, as JMAP's
//! PushSubscription does (RFC 8620 7.2): it is sent a `PushVerification`
//! with a code, and pushes start once `PATCH /v1/mail/za/push/{id}`
//! `{verificationCode}` sets it. `keys` are required: every push is
//! encrypted (RFC 8291) and padded to `PUSH_PAD` octets, so the push
//! service learns neither what changed nor how much; a change too large
//! for one push is sent as `truncated: true` with `mailboxesChanged`.
//! `GET` lists the subscriptions, `PATCH` can also move `expires` (at most
//! 30 days ahead), `DELETE …/push/{id}` removes one. A new subscription
//! with an existing `deviceClientId` replaces it. Each subscription keeps
//! the mailboxes as it last heard of them, so its pushes say only what
//! changed since, across restarts too. An account is sent at most
//! `push::VERIFICATIONS_PER_HOUR` verification pushes an hour (JMAP's
//! included), so the server can't be made to post to URLs at will.
// Errors are axum responses, as in `rest.rs`.
#![allow(clippy::result_large_err)]
use super::push::{self, Delivered};
use super::rest::{bad, caller, err, Caller};
use super::za_rest::{done, internal};
use crate::db::Db;
use crate::state::State;
use anyhow::{Context, Result};
use axum::body::{Body, Bytes};
use axum::extract::{Path, Query, State as AxState};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{middleware, Json, Router};
use base64::Engine;
use dashmap::DashMap;
use serde_json::{json, Map, Value};
use sqlx::Row;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};
use tokio::sync::broadcast::{self, error::RecvError, error::TryRecvError};

/// Scopes that may follow an account's changes (each type needs its own,
/// [`Types::allowed`]).
const SCOPES: &[&str] = &["mail.read", "mail.metadata", "calendar.read", "calendar.write", "contacts.read", "contacts.write"];
/// Event streams one account may hold open at once.
pub(super) const MAX_STREAMS: usize = 16;
/// Push subscriptions per account.
const MAX_SUBSCRIPTIONS: i64 = 20;
const DEFAULT_PING: u64 = 30;
/// How long a client should wait before reconnecting (the SSE `retry`).
const RETRY_MS: u64 = 5000;
/// Changes arriving together (a delivery to several mailboxes, a large
/// STORE) are announced once.
const DEBOUNCE: Duration = Duration::from_millis(250);
/// The mailboxes are looked at this often (seconds) even without a
/// wakeup, for changes made where nothing announces them.
const FULL_RECHECK: u64 = 30;
/// How often (seconds) a stream checks that the account is still
/// zero-access, and that its token is still valid.
const ZA_RECHECK: u64 = 60;
const AUTH_RECHECK: u64 = 300;
/// Without pings, a comment this often (seconds), so a client that went
/// away is noticed and its stream's slot given back.
const KEEPALIVE: u64 = 60;
/// How often (seconds) the push loop removes expired subscriptions.
const CLEANUP: u64 = 60;
/// The Web Push loop's period.
const PUSH_TICK: Duration = Duration::from_secs(2);
/// Pushes in flight at once, across every account.
const PUSH_IN_FLIGHT: usize = 32;
/// Every push's plaintext is padded to this size; a change that doesn't
/// fit is sent truncated.
pub(super) const PUSH_PAD: usize = 2048;
/// Mailbox changes the push loop remembers between looks before it
/// treats the batch as "anything may have changed".
const PUSH_BATCH: usize = 4096;
/// How long a stream ticket is good for, and how many one account may
/// hold unused (`MAX_TICKETS` across all).
pub(super) const TICKET_TTL: Duration = Duration::from_secs(60);
const MAX_TICKETS_PER_ACCOUNT: usize = MAX_STREAMS;
const MAX_TICKETS: usize = 100_000;
/// The `settings` row holding the key of the state digests.
const KEY_SETTING: &str = "za_events_key";

pub fn routes(state: State) -> Router {
    Router::new()
        .route("/v1/mail/za/events", get(events))
        .route("/v1/mail/za/events/ticket", axum::routing::post(ticket))
        .route("/v1/mail/za/push", get(list_subscriptions).post(subscribe))
        .route("/v1/mail/za/push/{id}", axum::routing::patch(update_subscription).delete(unsubscribe))
        .layer(axum::extract::DefaultBodyLimit::max(16 * 1024))
        .layer(middleware::from_fn(super::rest::cors))
        .with_state(state)
}

// ------------------------------------------------------------------ state

/// What a stream or subscription follows: mail, calendars and task lists,
/// address books. `mail` alone by default (what clients from before know).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct Types {
    pub(super) mail: bool,
    pub(super) calendars: bool,
    pub(super) contacts: bool,
}

impl Default for Types {
    fn default() -> Self {
        Types::MAIL
    }
}

impl Types {
    pub(super) const MAIL: Types = Types { mail: true, calendars: false, contacts: false };

    fn add(&mut self, name: &str) -> Result<(), &'static str> {
        match name.trim() {
            "mail" => self.mail = true,
            "calendars" => self.calendars = true,
            "contacts" => self.contacts = true,
            _ => return Err("types are mail, calendars and contacts."),
        }
        Ok(())
    }

    /// `mail,calendars,contacts` (any of them, comma-separated).
    pub(super) fn parse(text: &str) -> Result<Types, &'static str> {
        let mut t = Types { mail: false, calendars: false, contacts: false };
        for name in text.split(',').filter(|n| !n.trim().is_empty()) {
            t.add(name)?;
        }
        if t.bits() == 0 {
            return Err("types names at least one of mail, calendars and contacts.");
        }
        Ok(t)
    }

    /// A subscription's `types` (a list of names; missing: mail).
    fn from_json(v: Option<&Value>) -> Result<Types, &'static str> {
        let Some(v) = v.filter(|v| !v.is_null()) else { return Ok(Types::MAIL) };
        let list = v.as_array().ok_or("types is a list of mail, calendars and contacts.")?;
        let names: Vec<&str> = list.iter().map(|x| x.as_str().ok_or("types is a list of mail, calendars and contacts.")).collect::<Result<_, _>>()?;
        Types::parse(&names.join(","))
    }

    pub(super) fn to_text(self) -> String {
        let mut out = vec![];
        if self.mail {
            out.push("mail");
        }
        if self.calendars {
            out.push("calendars");
        }
        if self.contacts {
            out.push("contacts");
        }
        out.join(",")
    }

    fn names(self) -> Vec<&'static str> {
        let t = self.to_text();
        ["mail", "calendars", "contacts"].into_iter().filter(|n| t.split(',').any(|x| x == *n)).collect()
    }

    fn bits(self) -> u8 {
        self.mail as u8 | (self.calendars as u8) << 1 | (self.contacts as u8) << 2
    }

    /// Whether calendars or address books are followed.
    pub(super) fn dav(self) -> bool {
        self.calendars || self.contacts
    }

    /// Whether the credential may read every type followed.
    pub(super) fn allowed(self, c: &Caller) -> bool {
        (!self.mail || c.grants("mail.read") || c.grants("mail.metadata"))
            && (!self.calendars || c.grants("calendar.read") || c.grants("calendar.write"))
            && (!self.contacts || c.grants("contacts.read") || c.grants("contacts.write"))
    }
}

/// What a notification knows of one mailbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Entry {
    modseq: i64,
    uidvalidity: i64,
    /// Digest of its name and role: a rename or new role shows, the name doesn't.
    label: [u8; 16],
}

/// What a notification knows of one calendar or address book.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CollEntry {
    /// Its sync token (the newest change in its change log).
    token: i64,
    /// Digest of its kind, stored properties (names and colours sealed for
    /// zero-access accounts) and, when shared with the account, its rights
    /// and keys: a change shows, what changed doesn't.
    label: [u8; 16],
}

/// An account's mailboxes (and calendars and address books, when they're
/// followed), as notifications see them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Snapshot {
    boxes: BTreeMap<i64, Entry>,
    colls: BTreeMap<i64, CollEntry>,
    types: Types,
    /// The DAV principals whose changes concern it (the account's own, the
    /// owners of collections shared with it): not part of its state.
    principals: BTreeSet<i64>,
}

fn label(name: &str, role: &str) -> [u8; 16] {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    h.update((name.len() as u64).to_be_bytes());
    h.update(name.as_bytes());
    h.update(role.as_bytes());
    let d = h.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&d[..16]);
    out
}

fn coll_label(kind: &str, props: &str, extra: &str) -> [u8; 16] {
    label(&format!("{kind}\n{props}"), extra)
}

impl Snapshot {
    pub(super) fn insert(&mut self, id: i64, name: &str, role: &str, uidvalidity: i64, modseq: i64) {
        self.boxes.insert(id, Entry { modseq, uidvalidity, label: label(name, role) });
    }

    pub(super) fn insert_collection(&mut self, id: i64, kind: &str, props: &str, extra: &str, token: i64) {
        self.colls.insert(id, CollEntry { token, label: coll_label(kind, props, extra) });
    }

    pub(super) fn with_types(types: Types) -> Snapshot {
        Snapshot { types, ..Default::default() }
    }

    fn contains(&self, id: i64) -> bool {
        self.boxes.contains_key(&id)
    }

    /// The highest mailbox id: ids only grow, so a change to a higher one
    /// may be a mailbox this account just made.
    fn max_id(&self) -> i64 {
        self.boxes.keys().next_back().copied().unwrap_or(0)
    }

    /// As kept with a push subscription: `[[id, modseq, uidvalidity, label], …]`
    /// for mail alone (as before), else `{"t": types, "m": that list,
    /// "c": [[id, token, label], …], "p": [principal, …]}`.
    pub(super) fn to_text(&self) -> String {
        let list: Vec<Value> = self.boxes.iter().map(|(id, e)| json!([id, e.modseq, e.uidvalidity, hex::encode(e.label)])).collect();
        if self.types == Types::MAIL && self.colls.is_empty() {
            return Value::Array(list).to_string();
        }
        let colls: Vec<Value> = self.colls.iter().map(|(id, e)| json!([id, e.token, hex::encode(e.label)])).collect();
        json!({"t": self.types.to_text(), "m": list, "c": colls, "p": self.principals}).to_string()
    }

    /// What `to_text` made; `None` for anything else (then everything is told).
    pub(super) fn from_text(text: &str) -> Option<Snapshot> {
        fn boxes(list: &[Value], s: &mut Snapshot) -> Option<()> {
            for item in list {
                let [id, modseq, uidvalidity, label] = item.as_array()?.as_slice() else { return None };
                let label: [u8; 16] = hex::decode(label.as_str()?).ok()?.try_into().ok()?;
                s.boxes.insert(id.as_i64()?, Entry { modseq: modseq.as_i64()?, uidvalidity: uidvalidity.as_i64()?, label });
            }
            Some(())
        }
        let mut s = Snapshot::default();
        match serde_json::from_str::<Value>(text).ok()? {
            Value::Array(list) => boxes(&list, &mut s)?,
            Value::Object(o) => {
                s.types = Types::parse(o.get("t")?.as_str()?).ok()?;
                boxes(o.get("m")?.as_array()?, &mut s)?;
                for item in o.get("c")?.as_array()? {
                    let [id, token, label] = item.as_array()?.as_slice() else { return None };
                    let label: [u8; 16] = hex::decode(label.as_str()?).ok()?.try_into().ok()?;
                    s.colls.insert(id.as_i64()?, CollEntry { token: token.as_i64()?, label });
                }
                for p in o.get("p").and_then(Value::as_array).into_iter().flatten() {
                    s.principals.insert(p.as_i64()?);
                }
            }
            _ => return None,
        }
        Some(s)
    }

    /// The opaque state: an HMAC of everything a notification tells, keyed
    /// with this server's secret, so it can't be checked against guesses.
    pub(super) fn state(&self, key: &[u8; 32], account: i64) -> String {
        use hmac::Mac;
        let mut m = <hmac::Hmac<sha2::Sha256> as hmac::KeyInit>::new_from_slice(key).expect("hmac");
        m.update(b"pinal-za-events/v1");
        m.update(&account.to_be_bytes());
        for (id, e) in &self.boxes {
            m.update(&id.to_be_bytes());
            m.update(&e.modseq.to_be_bytes());
            m.update(&e.uidvalidity.to_be_bytes());
            m.update(&e.label);
        }
        // Mail alone digests as it always did, so states from before still match.
        if self.types != Types::MAIL {
            m.update(b"types");
            m.update(&[self.types.bits()]);
            for (id, e) in &self.colls {
                m.update(&id.to_be_bytes());
                m.update(&e.token.to_be_bytes());
                m.update(&e.label);
            }
        }
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&m.finalize().into_bytes()[..16])
    }
}

/// A collection's id, kind, stored properties and sync token.
const COLL_SQL: &str = "SELECT n.id, n.kind, n.props, (SELECT COALESCE(MAX(c.id), 0) FROM dav_changes c WHERE c.collection_id = n.id) FROM dav_nodes n";

/// The account's mailboxes now (one query, on `UNIQUE (account_id, name)`),
/// and its calendars and address books (and those shared with it) when
/// `types` follows them.
async fn snapshot(state: &State, account: i64, types: Types) -> Result<Snapshot> {
    let mut s = Snapshot::with_types(types);
    if types.mail {
        let rows = sqlx::query("SELECT id, name, special_use, uidvalidity, modseq FROM mailboxes WHERE account_id = $1").bind(account).fetch_all(&state.db.pool).await?;
        for r in &rows {
            s.insert(r.get(0), &r.get::<String, _>(1), &r.get::<String, _>(2), r.get(3), r.get(4));
        }
    }
    if !types.dav() {
        return Ok(s);
    }
    let wanted = |kind: &str| (kind == "calendar" && types.calendars) || (kind == "addressbook" && types.contacts);
    if let Some(p) = state.db.dav_principal_for_account(account).await? {
        s.principals.insert(p.id);
        let sql = format!("{COLL_SQL} WHERE n.principal_id = $1 AND n.collection = 1 AND ((n.kind = 'calendar' AND n.parent = 'calendars') OR (n.kind = 'addressbook' AND n.parent = 'addressbooks'))");
        for r in sqlx::query(sqlx::AssertSqlSafe(sql)).bind(p.id).fetch_all(&state.db.pool).await? {
            let kind: String = r.get(1);
            if wanted(&kind) {
                s.insert_collection(r.get(0), &kind, &r.get::<String, _>(2), "", r.get(3));
            }
        }
    }
    for share in crate::za_collections::shared_with(&state.db, account).await? {
        let Some(owner) = crate::za_collections::usable_share(state, &share).await? else { continue };
        let sql = format!("{COLL_SQL} WHERE n.id = $1 AND n.collection = 1");
        let Some(r) = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(share.collection).fetch_optional(&state.db.pool).await? else { continue };
        let kind: String = r.get(1);
        if !wanted(&kind) {
            continue;
        }
        s.principals.insert(owner);
        let keys: Vec<String> = share.keys.iter().map(|k| format!("{}.{}", k.version, k.sharee_version)).collect();
        s.insert_collection(r.get(0), &kind, &r.get::<String, _>(2), &format!("shared:{}:{}", share.rights, keys.join(",")), r.get(3));
    }
    Ok(s)
}

/// The key of the state digests: made once, kept in `settings`.
async fn events_key(state: &State) -> Result<[u8; 32]> {
    async fn read(state: &State) -> Result<Option<[u8; 32]>> {
        let Some(h) = state.db.get_setting(KEY_SETTING).await? else { return Ok(None) };
        let b = hex::decode(h.trim()).context("events key")?;
        Ok(Some(b.try_into().map_err(|_| anyhow::anyhow!("events key"))?))
    }
    if let Some(k) = read(state).await? {
        return Ok(k);
    }
    {
        // Whoever comes first makes it; everyone reads the one kept.
        let _g = state.db.wl().await;
        sqlx::query("INSERT INTO settings (name, value) VALUES ($1, $2) ON CONFLICT (name) DO NOTHING")
            .bind(KEY_SETTING)
            .bind(hex::encode(crate::util::random_bytes::<32>()))
            .execute(&state.db.pool)
            .await?;
    }
    read(state).await?.context("events key missing")
}

/// What changed between two snapshots (`None`: from nothing known).
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Diff {
    pub(super) changed: Vec<(i64, i64)>,
    pub(super) destroyed: Vec<i64>,
    pub(super) list_changed: bool,
    /// Collections changed (id, sync token), gone, and whether the list of
    /// them (or one's properties or sharing) changed.
    pub(super) colls_changed: Vec<(i64, i64)>,
    pub(super) colls_destroyed: Vec<i64>,
    pub(super) colls_list_changed: bool,
    pub(super) types: Types,
}

pub(super) fn diff(old: Option<&Snapshot>, new: &Snapshot) -> Diff {
    let Some(old) = old.filter(|o| o.types == new.types) else {
        return Diff {
            changed: new.boxes.iter().map(|(id, e)| (*id, e.modseq)).collect(),
            destroyed: vec![],
            list_changed: true,
            colls_changed: new.colls.iter().map(|(id, e)| (*id, e.token)).collect(),
            colls_destroyed: vec![],
            colls_list_changed: new.types.dav(),
            types: new.types,
        };
    };
    let mut d = Diff { types: new.types, ..Diff::default() };
    for (id, e) in &new.colls {
        match old.colls.get(id) {
            None => {
                d.colls_changed.push((*id, e.token));
                d.colls_list_changed = true;
            }
            Some(o) => {
                if o.token != e.token {
                    d.colls_changed.push((*id, e.token));
                }
                if o.label != e.label {
                    d.colls_list_changed = true;
                }
            }
        }
    }
    for id in old.colls.keys().filter(|id| !new.colls.contains_key(id)) {
        d.colls_destroyed.push(*id);
        d.colls_list_changed = true;
    }
    for (id, e) in &new.boxes {
        match old.boxes.get(id) {
            None => {
                d.changed.push((*id, e.modseq));
                d.list_changed = true;
            }
            Some(o) => {
                if o.modseq != e.modseq || o.uidvalidity != e.uidvalidity {
                    d.changed.push((*id, e.modseq));
                }
                if o.label != e.label || o.uidvalidity != e.uidvalidity {
                    d.list_changed = true;
                }
            }
        }
    }
    for id in old.boxes.keys().filter(|id| !new.boxes.contains_key(id)) {
        d.destroyed.push(*id);
        d.list_changed = true;
    }
    d
}

pub(super) fn change_json(account: i64, state: &str, d: &Diff) -> Value {
    let mut changed: Map<String, Value> = d.changed.iter().map(|(id, m)| (format!("m{id}"), json!(m))).collect();
    let mut destroyed: Vec<String> = d.destroyed.iter().map(|id| format!("m{id}")).collect();
    changed.extend(d.colls_changed.iter().map(|(id, t)| (format!("c{id}"), json!(t))));
    destroyed.extend(d.colls_destroyed.iter().map(|id| format!("c{id}")));
    let mut v = json!({"@type": "ZaStateChange", "accountId": format!("a{account}"), "state": state, "changed": changed, "destroyed": destroyed, "mailboxesChanged": d.list_changed});
    if d.types.dav() {
        v["collectionsChanged"] = json!(d.colls_list_changed);
    }
    v
}

/// A change as pushed: within `PUSH_PAD`, or truncated to "look again".
pub(super) fn push_json(account: i64, state: &str, d: &Diff) -> Value {
    let v = change_json(account, state, d);
    if v.to_string().len() <= PUSH_PAD {
        return v;
    }
    let mut v = json!({"@type": "ZaStateChange", "accountId": format!("a{account}"), "state": state, "changed": {}, "destroyed": [], "mailboxesChanged": d.types.mail, "truncated": true});
    if d.types.dav() {
        v["collectionsChanged"] = json!(true);
    }
    v
}

// ------------------------------------------------------------------ event stream

/// What a stream was asked for.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Options {
    pub(super) types: Types,
    pub(super) ping: Option<u64>,
    pub(super) close_after_state: bool,
    /// The last state the client saw.
    pub(super) since: Option<String>,
}

/// A state as a client hands it back: what `Snapshot::state` makes.
fn valid_state(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

pub(super) fn options(q: &HashMap<String, String>, last_event_id: Option<&str>) -> Result<Options, &'static str> {
    let types = match q.get("types").map(|s| s.trim()) {
        None | Some("") => Types::MAIL,
        Some(t) => Types::parse(t)?,
    };
    let ping = match q.get("ping").map(|s| s.trim()) {
        None | Some("") => Some(DEFAULT_PING),
        Some(s) => match s.parse::<u64>() {
            Ok(0) => None,
            Ok(n) => Some(n.clamp(5, 300)),
            Err(_) => return Err("ping is a number of seconds (0 for none)."),
        },
    };
    let close_after_state = match q.get("closeafter").map(|s| s.trim()) {
        None | Some("") | Some("no") => false,
        Some("state") => true,
        Some(_) => return Err("closeafter is state or no."),
    };
    // A state that isn't one of ours is as good as none: everything is sent.
    let since = last_event_id.or(q.get("since").map(String::as_str)).map(str::trim).filter(|s| valid_state(s)).map(String::from);
    Ok(Options { types, ping, close_after_state, since })
}

static STREAMS: LazyLock<DashMap<i64, usize>> = LazyLock::new(DashMap::new);

/// One of an account's open streams, given back when the stream ends.
pub(super) struct Slot(i64);

impl Slot {
    pub(super) fn take(account: i64) -> Option<Slot> {
        let mut n = STREAMS.entry(account).or_insert(0);
        if *n >= MAX_STREAMS {
            return None;
        }
        *n += 1;
        Some(Slot(account))
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let empty = match STREAMS.get_mut(&self.0) {
            Some(mut n) => {
                *n = n.saturating_sub(1);
                *n == 0
            }
            None => false,
        };
        if empty {
            STREAMS.remove_if(&self.0, |_, n| *n == 0);
        }
    }
}

fn state_event(account: i64, state: &str, d: &Diff) -> Bytes {
    Bytes::from(format!("id: {state}\nevent: state\ndata: {}\n\n", change_json(account, state, d)))
}

/// A stream in progress.
struct Live {
    state: State,
    account: i64,
    /// The request's `Authorization`, to check it again now and then.
    auth: HeaderMap,
    proof: Option<Arc<crate::dpop::Proof>>,
    key: [u8; 32],
    types: Types,
    /// Mailbox changes (when mail is followed), and calendar and contact
    /// changes by DAV principal (when those are).
    rx: Option<broadcast::Receiver<i64>>,
    dav_rx: Option<broadcast::Receiver<i64>>,
    snap: Snapshot,
    sent: String,
    /// The highest mailbox id known not to be a new one of this account's.
    seen_upto: i64,
    pending: VecDeque<Bytes>,
    finished: bool,
    close_after_state: bool,
    ping: Option<u64>,
    tick: tokio::time::Interval,
    ticks: u64,
    started: Instant,
    _slot: Slot,
}

enum Woken {
    Mailbox(i64),
    Lagged,
    Closed,
}

async fn recv(rx: &mut Option<broadcast::Receiver<i64>>) -> Woken {
    match rx {
        Some(r) => match r.recv().await {
            Ok(id) => Woken::Mailbox(id),
            Err(RecvError::Lagged(_)) => Woken::Lagged,
            Err(RecvError::Closed) => Woken::Closed,
        },
        None => std::future::pending().await,
    }
}

impl Live {
    /// Whether a change to mailbox `id` may concern this account.
    fn relevant(&mut self, id: i64) -> bool {
        if self.snap.contains(id) {
            return true;
        }
        if id > self.seen_upto {
            self.seen_upto = id;
            return true;
        }
        false
    }

    /// Drops wakeups already queued: the next look covers them.
    fn drain(&mut self) {
        if let Some(rx) = self.rx.as_mut() {
            loop {
                match rx.try_recv() {
                    Ok(id) => self.seen_upto = self.seen_upto.max(id),
                    Err(TryRecvError::Lagged(_)) => continue,
                    Err(_) => break,
                }
            }
        }
        if let Some(rx) = self.dav_rx.as_mut() {
            while !matches!(rx.try_recv(), Err(TryRecvError::Empty | TryRecvError::Closed)) {}
        }
    }

    /// Looks at the mailboxes; the event to send when they changed.
    async fn refresh(&mut self) -> Option<Bytes> {
        let new = match snapshot(&self.state, self.account, self.types).await {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!("za events: {e:#}");
                return None;
            }
        };
        self.seen_upto = self.seen_upto.max(new.max_id());
        let st = new.state(&self.key, self.account);
        if st == self.sent {
            self.snap = new;
            return None;
        }
        let d = diff(Some(&self.snap), &new);
        self.snap = new;
        self.sent = st;
        Some(state_event(self.account, &self.sent, &d))
    }

    /// Once a second: whether the stream may go on, pings, the periodic look.
    /// Returns (end, look).
    async fn housekeeping(&mut self) -> (bool, bool) {
        self.ticks += 1;
        if crate::za::kicked_since(&self.state, self.account, self.started) {
            return (true, false);
        }
        if self.ticks.is_multiple_of(ZA_RECHECK) && !crate::za::is_zero_access(&self.state, self.account).await {
            return (true, false);
        }
        if self.ticks.is_multiple_of(AUTH_RECHECK) && !crate::dpop::with(self.proof.clone(), caller(&self.state, &self.auth, SCOPES)).await.is_ok_and(|c| c.ctx.account.id == self.account && self.types.allowed(&c)) {
            return (true, false);
        }
        match self.ping {
            Some(p) if self.ticks.is_multiple_of(p) => self.pending.push_back(Bytes::from(format!("event: ping\ndata: {{\"interval\":{p}}}\n\n"))),
            None if self.ticks.is_multiple_of(KEEPALIVE) => self.pending.push_back(Bytes::from_static(b": keepalive\n\n")),
            _ => {}
        }
        (false, self.ticks.is_multiple_of(FULL_RECHECK))
    }

    async fn next(&mut self) -> Option<Bytes> {
        loop {
            if let Some(b) = self.pending.pop_front() {
                return Some(b);
            }
            if self.finished {
                return None;
            }
            let mut look = false;
            tokio::select! {
                w = recv(&mut self.rx) => match w {
                    Woken::Mailbox(id) => look = self.relevant(id),
                    Woken::Lagged => look = true,
                    // The hub keeps its sender for good; this doesn't happen.
                    Woken::Closed => self.rx = None,
                },
                w = recv(&mut self.dav_rx) => match w {
                    // A principal this stream follows, or one that may have
                    // just shared something with it (the account's own).
                    Woken::Mailbox(principal) => look = self.snap.principals.contains(&principal),
                    Woken::Lagged => look = true,
                    Woken::Closed => self.dav_rx = None,
                },
                _ = self.tick.tick() => {
                    let (end, l) = self.housekeeping().await;
                    if end {
                        return None;
                    }
                    look = l;
                }
            }
            if look {
                tokio::time::sleep(DEBOUNCE).await;
                self.drain();
                if let Some(ev) = self.refresh().await {
                    self.pending.push_back(ev);
                    self.finished = self.close_after_state;
                }
            }
        }
    }
}

/// An unused stream ticket: whose, the credential it stands for, until when.
struct Ticket {
    account: i64,
    auth: HeaderValue,
    /// The proof it was asked for with, which its use needs too.
    proof: Option<Arc<crate::dpop::Proof>>,
    expires: Instant,
}

/// Tickets by the SHA-256 of their value.
static TICKETS: LazyLock<DashMap<String, Ticket>> = LazyLock::new(DashMap::new);

/// A ticket for `account`'s stream, standing for `auth`; `None` when the
/// account (or the server) holds too many unused ones.
pub(super) fn issue_ticket(account: i64, auth: HeaderValue) -> Option<String> {
    let now = Instant::now();
    TICKETS.retain(|_, t| t.expires > now);
    if TICKETS.len() >= MAX_TICKETS || TICKETS.iter().filter(|t| t.account == account).count() >= MAX_TICKETS_PER_ACCOUNT {
        return None;
    }
    let value = crate::util::random_token();
    TICKETS.insert(crate::util::sha256_hex(value.as_bytes()), Ticket { account, auth, proof: crate::dpop::current(), expires: now + TICKET_TTL });
    Some(value)
}

/// Uses a ticket up: its account and credential, if it's valid.
pub(super) fn redeem_ticket(value: &str) -> Option<(i64, HeaderValue, Option<Arc<crate::dpop::Proof>>)> {
    if value.is_empty() || value.len() > 128 {
        return None;
    }
    let (_, t) = TICKETS.remove(&crate::util::sha256_hex(value.as_bytes()))?;
    (t.expires > Instant::now()).then_some((t.account, t.auth, t.proof))
}

/// The caller, whose account must be zero-access.
async fn za_caller(state: &State, headers: &HeaderMap) -> Result<Caller, Response> {
    let c = caller(state, headers, SCOPES).await?;
    if !crate::za::is_zero_access(state, c.ctx.account.id).await {
        return Err(err(StatusCode::CONFLICT, "not_zero_access", "This account isn't zero-access; use the regular routes."));
    }
    Ok(c)
}

/// Refuses types the credential can't read.
fn check_types(c: &Caller, types: Types) -> Result<(), Response> {
    if types.allowed(c) {
        return Ok(());
    }
    let need: Vec<&str> = types
        .names()
        .into_iter()
        .map(|t| match t {
            "mail" => "mail.read",
            "calendars" => "calendar.read",
            _ => "contacts.read",
        })
        .collect();
    Err(err(StatusCode::FORBIDDEN, "insufficient_scope", format!("Following {} requires {}", types.to_text(), need.join(", "))))
}

async fn ticket(AxState(state): AxState<State>, headers: HeaderMap) -> Response {
    done(async {
        let a = za_caller(&state, &headers).await?.ctx.account;
        let auth = headers.get(header::AUTHORIZATION).cloned().ok_or_else(|| internal("no Authorization"))?;
        let Some(t) = issue_ticket(a.id, auth) else {
            return Err(err(StatusCode::TOO_MANY_REQUESTS, "too_many_tickets", "Too many unused stream tickets; use them or wait a minute."));
        };
        let url = format!("{}/v1/mail/za/events?ticket={t}", super::base_url(&state, &headers));
        Ok((StatusCode::CREATED, [(header::CACHE_CONTROL, "no-store")], Json(json!({"ticket": t, "expiresIn": TICKET_TTL.as_secs(), "url": url}))).into_response())
    }
    .await)
}

async fn events(AxState(state): AxState<State>, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    done(async {
        // The credential: the request's own, or the one its ticket stands for.
        let mut auth = HeaderMap::new();
        let mut ticketed = None;
        let mut proof = crate::dpop::current();
        match (headers.get(header::AUTHORIZATION), q.get("ticket")) {
            (Some(v), _) => {
                auth.insert(header::AUTHORIZATION, v.clone());
            }
            (None, Some(t)) => {
                let (account, v, p) = redeem_ticket(t).ok_or_else(|| err(StatusCode::UNAUTHORIZED, "invalid_ticket", "The ticket is unknown, used or expired; get a new one."))?;
                auth.insert(header::AUTHORIZATION, v);
                ticketed = Some(account);
                proof = p;
            }
            (None, None) => {}
        }
        let c = crate::dpop::with(proof.clone(), za_caller(&state, &auth)).await?;
        let a = c.ctx.account.clone();
        if ticketed.is_some_and(|t| t != a.id) {
            return Err(err(StatusCode::UNAUTHORIZED, "invalid_ticket", "The ticket is for another account."));
        }
        let last_id = headers.get("last-event-id").and_then(|v| v.to_str().ok());
        let opts = options(&q, last_id).map_err(bad)?;
        check_types(&c, opts.types)?;
        let Some(slot) = Slot::take(a.id) else {
            return Err(err(StatusCode::TOO_MANY_REQUESTS, "too_many_streams", format!("At most {MAX_STREAMS} event streams per account.")));
        };
        let key = events_key(&state).await.map_err(internal)?;
        // Listening before looking, so no change falls in between.
        let rx = opts.types.mail.then(|| state.hub.subscribe_all());
        let dav_rx = opts.types.dav().then(|| state.hub.subscribe_dav());
        let snap = snapshot(&state, a.id, opts.types).await.map_err(internal)?;
        let st = snap.state(&key, a.id);
        let mut pending = VecDeque::new();
        pending.push_back(Bytes::from(format!("retry: {RETRY_MS}\n: picacho\n\n")));
        let mut finished = false;
        if opts.since.as_deref() != Some(st.as_str()) {
            pending.push_back(state_event(a.id, &st, &diff(None, &snap)));
            finished = opts.close_after_state;
        }
        let second = Duration::from_secs(1);
        let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + second, second);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let live = Live {
            state: state.clone(),
            account: a.id,
            auth,
            proof,
            key,
            types: opts.types,
            rx,
            dav_rx,
            seen_upto: snap.max_id(),
            snap,
            sent: st,
            pending,
            finished,
            close_after_state: opts.close_after_state,
            ping: opts.ping,
            tick,
            ticks: 0,
            started: Instant::now(),
            _slot: slot,
        };
        let stream = futures::stream::unfold(live, |mut l| async move { l.next().await.map(|b| (Ok::<_, std::convert::Infallible>(b), l)) });
        let mut r = Response::new(Body::from_stream(stream));
        let h = r.headers_mut();
        h.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/event-stream"));
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache, no-store"));
        // Proxies (nginx) pass each event on at once.
        h.insert("x-accel-buffering", HeaderValue::from_static("no"));
        Ok(r)
    }
    .await)
}

// ------------------------------------------------------------------ Web Push

#[derive(Debug, Clone)]
struct Sub {
    id: i64,
    account_id: i64,
    device_client_id: String,
    url: String,
    p256dh: String,
    auth: String,
    expires: i64,
    /// SHA-256 of the verification code; the code itself isn't kept.
    code_hash: String,
    verified: bool,
    last_state: String,
    /// The mailboxes as of `last_state` (`Snapshot::to_text`).
    baseline: String,
    /// What it follows.
    types: Types,
}

const COLS: &str = "id, account_id, device_client_id, url, p256dh, auth, expires_at, verification_code, verified, last_state, baseline, types";

fn sub_from(r: &sqlx::any::AnyRow) -> Sub {
    Sub {
        id: r.get(0),
        account_id: r.get(1),
        device_client_id: r.get(2),
        url: r.get(3),
        p256dh: r.get(4),
        auth: r.get(5),
        expires: r.get(6),
        code_hash: r.get(7),
        verified: r.get::<i64, _>(8) != 0,
        last_state: r.get(9),
        baseline: r.get(10),
        // Written by `Types::to_text`; an unreadable value follows mail, as before.
        types: Types::parse(&r.get::<String, _>(11)).unwrap_or_default(),
    }
}

impl Db {
    async fn za_push_subscriptions(&self, account: i64) -> Result<Vec<Sub>> {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!("SELECT {COLS} FROM za_push_subscriptions WHERE account_id = $1 ORDER BY id"))).bind(account).fetch_all(&self.pool).await?;
        Ok(rows.iter().map(sub_from).collect())
    }

    /// Verified subscriptions that haven't expired, every account's.
    async fn za_push_verified(&self, now: i64) -> Result<Vec<Sub>> {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!("SELECT {COLS} FROM za_push_subscriptions WHERE verified = 1 AND expires_at > $1 ORDER BY account_id, id"))).bind(now).fetch_all(&self.pool).await?;
        Ok(rows.iter().map(sub_from).collect())
    }

    #[allow(clippy::too_many_arguments)]
    async fn create_za_push(&self, account: i64, device: &str, url: &str, p256dh: &str, auth: &str, expires: i64, code_hash: &str, types: Types) -> Result<i64> {
        let _g = self.wl().await;
        // A device subscribes again (a new endpoint, new keys): the old one goes.
        sqlx::query("DELETE FROM za_push_subscriptions WHERE account_id = $1 AND device_client_id = $2").bind(account).bind(device).execute(&self.pool).await?;
        let r = sqlx::query(
            "INSERT INTO za_push_subscriptions (account_id, device_client_id, url, p256dh, auth, expires_at, verification_code, verified, last_state, created_at, types)
             VALUES ($1, $2, $3, $4, $5, $6, $7, 0, '', $8, $9) RETURNING id",
        )
        .bind(account)
        .bind(device)
        .bind(url)
        .bind(p256dh)
        .bind(auth)
        .bind(expires)
        .bind(code_hash)
        .bind(crate::util::now())
        .bind(types.to_text())
        .fetch_one(&self.pool)
        .await?;
        Ok(r.get(0))
    }

    async fn update_za_push(&self, s: &Sub) -> Result<()> {
        let _g = self.wl().await;
        sqlx::query("UPDATE za_push_subscriptions SET expires_at = $1, verified = $2, last_state = $3, baseline = $4 WHERE id = $5")
            .bind(s.expires)
            .bind(s.verified as i64)
            .bind(&s.last_state)
            .bind(&s.baseline)
            .bind(s.id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn set_za_push_state(&self, id: i64, last_state: &str, baseline: &str) -> Result<()> {
        let _g = self.wl().await;
        sqlx::query("UPDATE za_push_subscriptions SET last_state = $1, baseline = $2 WHERE id = $3").bind(last_state).bind(baseline).bind(id).execute(&self.pool).await?;
        Ok(())
    }

    async fn delete_za_push(&self, account: i64, id: i64) -> Result<bool> {
        let _g = self.wl().await;
        let r = sqlx::query("DELETE FROM za_push_subscriptions WHERE account_id = $1 AND id = $2").bind(account).bind(id).execute(&self.pool).await?;
        Ok(r.rows_affected() > 0)
    }

    async fn delete_expired_za_push(&self, now: i64) -> Result<()> {
        let _g = self.wl().await;
        sqlx::query("DELETE FROM za_push_subscriptions WHERE expires_at <= $1").bind(now).execute(&self.pool).await?;
        Ok(())
    }
}

fn sub_json(s: &Sub) -> Value {
    // The keys and the code are never returned.
    json!({"id": format!("zp{}", s.id), "deviceClientId": s.device_client_id, "url": s.url, "expires": super::mail::utc(s.expires), "verified": s.verified, "types": s.types.names()})
}

async fn own_sub(state: &State, account: i64, id: &str) -> Result<Sub, Response> {
    let n: Option<i64> = id.strip_prefix("zp").and_then(|n| n.parse().ok());
    let all = state.db.za_push_subscriptions(account).await.map_err(internal)?;
    n.and_then(|n| all.into_iter().find(|s| s.id == n)).ok_or_else(|| err(StatusCode::NOT_FOUND, "not_found", "No such push subscription."))
}

async fn list_subscriptions(AxState(state): AxState<State>, headers: HeaderMap) -> Response {
    done(async {
        let a = za_caller(&state, &headers).await?.ctx.account;
        let list: Vec<Value> = state.db.za_push_subscriptions(a.id).await.map_err(internal)?.iter().map(sub_json).collect();
        Ok(Json(json!({"subscriptions": list})).into_response())
    }
    .await)
}

/// A `deviceClientId`: 1 to 255 printable ASCII characters.
fn valid_device(d: &str) -> bool {
    !d.is_empty() && d.len() <= 255 && d.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
}

async fn subscribe(AxState(state): AxState<State>, headers: HeaderMap, Json(b): Json<Value>) -> Response {
    done(async {
        let c = za_caller(&state, &headers).await?;
        let types = Types::from_json(b.get("types")).map_err(bad)?;
        check_types(&c, types)?;
        let a = c.ctx.account;
        if state.config.crypto.cnsa {
            return Err(err(StatusCode::FORBIDDEN, "forbidden", push::CNSA_OFF));
        }
        let device = b.get("deviceClientId").and_then(|v| v.as_str()).unwrap_or("");
        if !valid_device(device) {
            return Err(bad("deviceClientId is 1 to 255 printable characters."));
        }
        let url = b.get("url").and_then(|v| v.as_str()).unwrap_or("");
        if url.is_empty() || url.len() > 2048 {
            return Err(bad("url is the push endpoint."));
        }
        let keys = b.get("keys");
        let (Some(p256dh), Some(auth)) = (keys.and_then(|k| k.get("p256dh")).and_then(|v| v.as_str()), keys.and_then(|k| k.get("auth")).and_then(|v| v.as_str())) else {
            return Err(bad("keys {p256dh, auth} are required: zero-access pushes are always encrypted."));
        };
        if p256dh.len() > 200 || auth.len() > 100 || !push::valid_keys(p256dh, auth) {
            return Err(bad("keys.p256dh must be a P-256 point and keys.auth 16 bytes, base64url."));
        }
        let expires = push::parse_expires(b.get("expires")).map_err(bad)?;
        push::check_url(url).await.map_err(bad)?;
        let existing = state.db.za_push_subscriptions(a.id).await.map_err(internal)?;
        let replacing = existing.iter().any(|s| s.device_client_id == device);
        if !replacing && existing.len() as i64 >= MAX_SUBSCRIPTIONS {
            return Err(err(StatusCode::CONFLICT, "too_many_subscriptions", format!("At most {MAX_SUBSCRIPTIONS} push subscriptions per account.")));
        }
        if !push::verification_allowed(a.id) {
            return Err(err(StatusCode::TOO_MANY_REQUESTS, "rate_limited", format!("At most {} new push subscriptions an hour.", push::VERIFICATIONS_PER_HOUR)));
        }
        let code = crate::util::random_token();
        let id = state.db.create_za_push(a.id, device, url, p256dh, auth, expires, &crate::util::sha256_hex(code.as_bytes()), types).await.map_err(internal)?;
        // RFC 8620 7.2.2: the code goes to the endpoint, proving the app
        // reads what's sent there. The response may arrive first.
        let st = state.clone();
        let (url, p256dh, auth, account) = (url.to_string(), p256dh.to_string(), auth.to_string(), a.id);
        tokio::spawn(async move {
            let body = json!({"@type": "PushVerification", "pushSubscriptionId": format!("zp{id}"), "verificationCode": code});
            match push::post(&st, &url, &p256dh, &auth, &body, "normal", PUSH_PAD).await {
                Ok(Delivered::Gone) => {
                    let _ = st.db.delete_za_push(account, id).await;
                }
                Ok(_) => {}
                Err(e) => tracing::info!("za push verification for subscription {id}: {e:#}"),
            }
        });
        Ok((StatusCode::CREATED, Json(json!({"id": format!("zp{id}"), "deviceClientId": device, "expires": super::mail::utc(expires), "verified": false, "types": types.names()}))).into_response())
    }
    .await)
}

async fn update_subscription(AxState(state): AxState<State>, headers: HeaderMap, Path(id): Path<String>, Json(b): Json<Value>) -> Response {
    done(async {
        let a = za_caller(&state, &headers).await?.ctx.account;
        let mut s = own_sub(&state, a.id, &id).await?;
        let Some(patch) = b.as_object() else { return Err(bad("A patch is a JSON object.")) };
        for (k, v) in patch {
            match k.as_str() {
                "verificationCode" => {
                    let given = v.as_str().filter(|c| c.len() <= 128).map(|c| crate::util::sha256_hex(c.as_bytes())).unwrap_or_default();
                    if !bool::from(subtle::ConstantTimeEq::ct_eq(given.as_bytes(), s.code_hash.as_bytes())) {
                        return Err(err(StatusCode::BAD_REQUEST, "invalid_verification_code", "The verification code doesn't match."));
                    }
                    if !s.verified {
                        s.verified = true;
                        // Pushes start from now: what's already there isn't
                        // news, and the first push tells only what's newer.
                        let key = events_key(&state).await.map_err(internal)?;
                        let snap = snapshot(&state, a.id, s.types).await.map_err(internal)?;
                        s.last_state = snap.state(&key, a.id);
                        s.baseline = snap.to_text();
                    }
                }
                "expires" => s.expires = push::parse_expires(Some(v)).map_err(bad)?,
                _ => return Err(bad("Only verificationCode and expires can be changed.")),
            }
        }
        state.db.update_za_push(&s).await.map_err(internal)?;
        Ok(Json(sub_json(&s)).into_response())
    }
    .await)
}

async fn unsubscribe(AxState(state): AxState<State>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    done(async {
        let a = za_caller(&state, &headers).await?.ctx.account;
        let s = own_sub(&state, a.id, &id).await?;
        state.db.delete_za_push(a.id, s.id).await.map_err(internal)?;
        Ok(StatusCode::NO_CONTENT.into_response())
    }
    .await)
}

/// What a subscription is pushed: the change since its stored baseline,
/// or everything when that's missing or doesn't match its last state.
pub(super) fn push_body(account: i64, state: &str, new: &Snapshot, last_state: &str, baseline: &str, key: &[u8; 32]) -> Value {
    let old = Snapshot::from_text(baseline).filter(|b| b.state(key, account) == last_state);
    push_json(account, state, &diff(old.as_ref(), new))
}

/// What the push loop last saw of an account's subscriptions following
/// some types: only to decide when to look again (each subscription keeps
/// its own baseline).
struct Watched {
    snap: Snapshot,
    state: String,
    seen_upto: i64,
    looked: Instant,
}

/// Changes since the last look: their ids (mailboxes, or DAV principals),
/// or `None` for "any".
fn take_batch(rx: &mut broadcast::Receiver<i64>) -> Option<HashSet<i64>> {
    let mut ids = HashSet::new();
    let mut all = false;
    loop {
        match rx.try_recv() {
            Ok(id) if ids.len() < PUSH_BATCH => {
                ids.insert(id);
            }
            Ok(_) | Err(TryRecvError::Lagged(_)) => all = true,
            Err(_) => break,
        }
    }
    (!all).then_some(ids)
}

/// Whether the push loop should look at an account's snapshot again, given
/// what changed since: mailboxes (`boxes`) and DAV principals (`dav`), each
/// `None` for "any".
fn worth_a_look(w: Option<&Watched>, types: Types, boxes: &Option<HashSet<i64>>, dav: &Option<HashSet<i64>>, subs: &[Sub]) -> bool {
    let Some(w) = w else { return true };
    if w.looked.elapsed() >= Duration::from_secs(FULL_RECHECK) || subs.iter().any(|s| s.last_state != w.state) {
        return true;
    }
    let mail = types.mail
        && match boxes {
            None => true,
            Some(ids) => ids.iter().any(|&id| w.snap.contains(id) || id > w.seen_upto),
        };
    let colls = types.dav()
        && match dav {
            None => true,
            Some(ids) => ids.iter().any(|p| w.snap.principals.contains(p)),
        };
    mail || colls
}

/// Pushes accounts' changes to their verified subscriptions. Woken by the
/// hub's announcements: only accounts whose mailboxes (or calendars and
/// address books, for subscriptions that follow them) were touched, or
/// that weren't looked at for `FULL_RECHECK` seconds, are read again.
pub fn spawn_push(state: State) {
    crate::util::keep_running("zero-access push", move || {
        let state = state.clone();
        async move {
            let mut rx = state.hub.subscribe_all();
            let mut dav_rx = state.hub.subscribe_dav();
            let slots = Arc::new(tokio::sync::Semaphore::new(PUSH_IN_FLIGHT));
            let mut watched: HashMap<(i64, Types), Watched> = HashMap::new();
            let mut key: Option<[u8; 32]> = None;
            let mut cleaned: Option<Instant> = None;
            loop {
                tokio::select! {
                    _ = state.shutdown.cancelled() => break,
                    _ = tokio::time::sleep(PUSH_TICK) => {}
                }
                let batch = take_batch(&mut rx);
                let dav_batch = take_batch(&mut dav_rx);
                let now = crate::util::now();
                if cleaned.is_none_or(|t| t.elapsed() >= Duration::from_secs(CLEANUP)) {
                    cleaned = Some(Instant::now());
                    if let Err(e) = state.db.delete_expired_za_push(now).await {
                        tracing::debug!("za push: {e:#}");
                    }
                }
                let subs = match state.db.za_push_verified(now).await {
                    Ok(s) => s,
                    Err(e) => {
                        tracing::debug!("za push: {e:#}");
                        continue;
                    }
                };
                let mut groups: BTreeMap<(i64, u8), (Types, Vec<Sub>)> = BTreeMap::new();
                for s in subs {
                    groups.entry((s.account_id, s.types.bits())).or_insert_with(|| (s.types, vec![])).1.push(s);
                }
                watched.retain(|(a, t), _| groups.contains_key(&(*a, t.bits())));
                if groups.is_empty() {
                    continue;
                }
                let k = match key {
                    Some(k) => k,
                    None => match events_key(&state).await {
                        Ok(k) => *key.insert(k),
                        Err(e) => {
                            tracing::debug!("za push: {e:#}");
                            continue;
                        }
                    },
                };
                let batch_max = batch.as_ref().and_then(|b| b.iter().max().copied()).unwrap_or(0);
                for ((account, _), (types, list)) in groups {
                    if !worth_a_look(watched.get(&(account, types)), types, &batch, &dav_batch, &list) || !crate::za::is_zero_access(&state, account).await {
                        continue;
                    }
                    let new = match snapshot(&state, account, types).await {
                        Ok(s) => s,
                        Err(e) => {
                            tracing::debug!("za push: {e:#}");
                            continue;
                        }
                    };
                    let st = new.state(&k, account);
                    let text = new.to_text();
                    for s in list.into_iter().filter(|s| s.last_state != st) {
                        // From what this subscription last heard (kept in its row).
                        let body = push_body(account, &st, &new, &s.last_state, &s.baseline, &k);
                        if let Err(e) = state.db.set_za_push_state(s.id, &st, &text).await {
                            tracing::debug!("za push: {e:#}");
                            continue;
                        }
                        let Ok(permit) = slots.clone().acquire_owned().await else { break };
                        let st2 = state.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            match push::post(&st2, &s.url, &s.p256dh, &s.auth, &body, "normal", PUSH_PAD).await {
                                Ok(Delivered::Gone) => {
                                    let _ = st2.db.delete_za_push(s.account_id, s.id).await;
                                }
                                Ok(Delivered::Accepted) => {}
                                Ok(Delivered::Refused) => tracing::debug!("za push to subscription {}: refused", s.id),
                                Err(e) => tracing::debug!("za push to subscription {}: {e:#}", s.id),
                            }
                        });
                    }
                    let seen_upto = new.max_id().max(batch_max);
                    watched.insert((account, types), Watched { snap: new, state: st, seen_upto, looked: Instant::now() });
                }
            }
        }
    });
}

#[cfg(test)]
#[path = "za_events_tests.rs"]
mod za_events_tests;
