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
use super::rest::{bad, caller, err};
use super::za_rest::{done, internal, za_account};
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
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};
use tokio::sync::broadcast::{self, error::RecvError, error::TryRecvError};

/// Scopes that may follow an account's changes.
const SCOPES: &[&str] = &["mail.read", "mail.metadata"];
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

/// What a notification knows of one mailbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Entry {
    modseq: i64,
    uidvalidity: i64,
    /// Digest of its name and role: a rename or new role shows, the name doesn't.
    label: [u8; 16],
}

/// An account's mailboxes, as notifications see them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Snapshot {
    boxes: BTreeMap<i64, Entry>,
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

impl Snapshot {
    pub(super) fn insert(&mut self, id: i64, name: &str, role: &str, uidvalidity: i64, modseq: i64) {
        self.boxes.insert(id, Entry { modseq, uidvalidity, label: label(name, role) });
    }

    fn contains(&self, id: i64) -> bool {
        self.boxes.contains_key(&id)
    }

    /// The highest mailbox id: ids only grow, so a change to a higher one
    /// may be a mailbox this account just made.
    fn max_id(&self) -> i64 {
        self.boxes.keys().next_back().copied().unwrap_or(0)
    }

    /// As kept with a push subscription: `[[id, modseq, uidvalidity, label], …]`.
    pub(super) fn to_text(&self) -> String {
        let list: Vec<Value> = self.boxes.iter().map(|(id, e)| json!([id, e.modseq, e.uidvalidity, hex::encode(e.label)])).collect();
        Value::Array(list).to_string()
    }

    /// What `to_text` made; `None` for anything else (then everything is told).
    pub(super) fn from_text(text: &str) -> Option<Snapshot> {
        let Ok(Value::Array(list)) = serde_json::from_str::<Value>(text) else { return None };
        let mut s = Snapshot::default();
        for item in list {
            let [id, modseq, uidvalidity, label] = item.as_array()?.as_slice() else { return None };
            let label: [u8; 16] = hex::decode(label.as_str()?).ok()?.try_into().ok()?;
            s.boxes.insert(id.as_i64()?, Entry { modseq: modseq.as_i64()?, uidvalidity: uidvalidity.as_i64()?, label });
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
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&m.finalize().into_bytes()[..16])
    }
}

/// The account's mailboxes now (one query, on `UNIQUE (account_id, name)`).
async fn snapshot(state: &State, account: i64) -> Result<Snapshot> {
    let rows = sqlx::query("SELECT id, name, special_use, uidvalidity, modseq FROM mailboxes WHERE account_id = $1").bind(account).fetch_all(&state.db.pool).await?;
    let mut s = Snapshot::default();
    for r in &rows {
        s.insert(r.get(0), &r.get::<String, _>(1), &r.get::<String, _>(2), r.get(3), r.get(4));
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
}

pub(super) fn diff(old: Option<&Snapshot>, new: &Snapshot) -> Diff {
    let Some(old) = old else {
        return Diff { changed: new.boxes.iter().map(|(id, e)| (*id, e.modseq)).collect(), destroyed: vec![], list_changed: true };
    };
    let mut d = Diff::default();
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
    let changed: Map<String, Value> = d.changed.iter().map(|(id, m)| (format!("m{id}"), json!(m))).collect();
    let destroyed: Vec<String> = d.destroyed.iter().map(|id| format!("m{id}")).collect();
    json!({"@type": "ZaStateChange", "accountId": format!("a{account}"), "state": state, "changed": changed, "destroyed": destroyed, "mailboxesChanged": d.list_changed})
}

/// A change as pushed: within `PUSH_PAD`, or truncated to "look again".
pub(super) fn push_json(account: i64, state: &str, d: &Diff) -> Value {
    let v = change_json(account, state, d);
    if v.to_string().len() <= PUSH_PAD {
        return v;
    }
    json!({"@type": "ZaStateChange", "accountId": format!("a{account}"), "state": state, "changed": {}, "destroyed": [], "mailboxesChanged": true, "truncated": true})
}

// ------------------------------------------------------------------ event stream

/// What a stream was asked for.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Options {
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
    Ok(Options { ping, close_after_state, since })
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
    key: [u8; 32],
    rx: Option<broadcast::Receiver<i64>>,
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
        let Some(rx) = self.rx.as_mut() else { return };
        loop {
            match rx.try_recv() {
                Ok(id) => self.seen_upto = self.seen_upto.max(id),
                Err(TryRecvError::Lagged(_)) => continue,
                Err(_) => break,
            }
        }
    }

    /// Looks at the mailboxes; the event to send when they changed.
    async fn refresh(&mut self) -> Option<Bytes> {
        let new = match snapshot(&self.state, self.account).await {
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
        if self.ticks.is_multiple_of(AUTH_RECHECK) && !caller(&self.state, &self.auth, SCOPES).await.is_ok_and(|c| c.ctx.account.id == self.account) {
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
    TICKETS.insert(crate::util::sha256_hex(value.as_bytes()), Ticket { account, auth, expires: now + TICKET_TTL });
    Some(value)
}

/// Uses a ticket up: its account and credential, if it's valid.
pub(super) fn redeem_ticket(value: &str) -> Option<(i64, HeaderValue)> {
    if value.is_empty() || value.len() > 128 {
        return None;
    }
    let (_, t) = TICKETS.remove(&crate::util::sha256_hex(value.as_bytes()))?;
    (t.expires > Instant::now()).then_some((t.account, t.auth))
}

async fn ticket(AxState(state): AxState<State>, headers: HeaderMap) -> Response {
    done(async {
        let a = za_account(&state, &headers, SCOPES).await?;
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
        match (headers.get(header::AUTHORIZATION), q.get("ticket")) {
            (Some(v), _) => {
                auth.insert(header::AUTHORIZATION, v.clone());
            }
            (None, Some(t)) => {
                let (account, v) = redeem_ticket(t).ok_or_else(|| err(StatusCode::UNAUTHORIZED, "invalid_ticket", "The ticket is unknown, used or expired; get a new one."))?;
                auth.insert(header::AUTHORIZATION, v);
                ticketed = Some(account);
            }
            (None, None) => {}
        }
        let a = za_account(&state, &auth, SCOPES).await?;
        if ticketed.is_some_and(|t| t != a.id) {
            return Err(err(StatusCode::UNAUTHORIZED, "invalid_ticket", "The ticket is for another account."));
        }
        let last_id = headers.get("last-event-id").and_then(|v| v.to_str().ok());
        let opts = options(&q, last_id).map_err(bad)?;
        let Some(slot) = Slot::take(a.id) else {
            return Err(err(StatusCode::TOO_MANY_REQUESTS, "too_many_streams", format!("At most {MAX_STREAMS} event streams per account.")));
        };
        let key = events_key(&state).await.map_err(internal)?;
        // Listening before looking, so no change falls in between.
        let rx = state.hub.subscribe_all();
        let snap = snapshot(&state, a.id).await.map_err(internal)?;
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
            key,
            rx: Some(rx),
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
}

const COLS: &str = "id, account_id, device_client_id, url, p256dh, auth, expires_at, verification_code, verified, last_state, baseline";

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
    async fn create_za_push(&self, account: i64, device: &str, url: &str, p256dh: &str, auth: &str, expires: i64, code_hash: &str) -> Result<i64> {
        let _g = self.wl().await;
        // A device subscribes again (a new endpoint, new keys): the old one goes.
        sqlx::query("DELETE FROM za_push_subscriptions WHERE account_id = $1 AND device_client_id = $2").bind(account).bind(device).execute(&self.pool).await?;
        let r = sqlx::query(
            "INSERT INTO za_push_subscriptions (account_id, device_client_id, url, p256dh, auth, expires_at, verification_code, verified, last_state, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, 0, '', $8) RETURNING id",
        )
        .bind(account)
        .bind(device)
        .bind(url)
        .bind(p256dh)
        .bind(auth)
        .bind(expires)
        .bind(code_hash)
        .bind(crate::util::now())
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
    json!({"id": format!("zp{}", s.id), "deviceClientId": s.device_client_id, "url": s.url, "expires": super::mail::utc(s.expires), "verified": s.verified})
}

async fn own_sub(state: &State, account: i64, id: &str) -> Result<Sub, Response> {
    let n: Option<i64> = id.strip_prefix("zp").and_then(|n| n.parse().ok());
    let all = state.db.za_push_subscriptions(account).await.map_err(internal)?;
    n.and_then(|n| all.into_iter().find(|s| s.id == n)).ok_or_else(|| err(StatusCode::NOT_FOUND, "not_found", "No such push subscription."))
}

async fn list_subscriptions(AxState(state): AxState<State>, headers: HeaderMap) -> Response {
    done(async {
        let a = za_account(&state, &headers, SCOPES).await?;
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
        let a = za_account(&state, &headers, SCOPES).await?;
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
        let id = state.db.create_za_push(a.id, device, url, p256dh, auth, expires, &crate::util::sha256_hex(code.as_bytes())).await.map_err(internal)?;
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
        Ok((StatusCode::CREATED, Json(json!({"id": format!("zp{id}"), "deviceClientId": device, "expires": super::mail::utc(expires), "verified": false}))).into_response())
    }
    .await)
}

async fn update_subscription(AxState(state): AxState<State>, headers: HeaderMap, Path(id): Path<String>, Json(b): Json<Value>) -> Response {
    done(async {
        let a = za_account(&state, &headers, SCOPES).await?;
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
                        let snap = snapshot(&state, a.id).await.map_err(internal)?;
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
        let a = za_account(&state, &headers, SCOPES).await?;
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

/// What the push loop last saw of an account with subscriptions: only to
/// decide when to look again (each subscription keeps its own baseline).
struct Watched {
    snap: Snapshot,
    state: String,
    seen_upto: i64,
    looked: Instant,
}

/// Mailbox changes since the last look: their ids, or `None` for "any".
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

/// Pushes accounts' changes to their verified subscriptions. Woken by the
/// hub's announcements: only accounts whose mailboxes were touched (or
/// that weren't looked at for `FULL_RECHECK` seconds) are read again.
pub fn spawn_push(state: State) {
    tokio::spawn(async move {
        let mut rx = state.hub.subscribe_all();
        let slots = Arc::new(tokio::sync::Semaphore::new(PUSH_IN_FLIGHT));
        let mut watched: HashMap<i64, Watched> = HashMap::new();
        let mut key: Option<[u8; 32]> = None;
        let mut cleaned: Option<Instant> = None;
        loop {
            tokio::select! {
                _ = state.shutdown.cancelled() => break,
                _ = tokio::time::sleep(PUSH_TICK) => {}
            }
            let batch = take_batch(&mut rx);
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
            let mut by_account: BTreeMap<i64, Vec<Sub>> = BTreeMap::new();
            for s in subs {
                by_account.entry(s.account_id).or_default().push(s);
            }
            watched.retain(|a, _| by_account.contains_key(a));
            if by_account.is_empty() {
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
            for (account, list) in by_account {
                let w = watched.get(&account);
                let look = match (w, &batch) {
                    (None, _) | (_, None) => true,
                    (Some(w), Some(ids)) => {
                        w.looked.elapsed() >= Duration::from_secs(FULL_RECHECK)
                            || ids.iter().any(|&id| w.snap.contains(id) || id > w.seen_upto)
                            || list.iter().any(|s| s.last_state != w.state)
                    }
                };
                if !look || !crate::za::is_zero_access(&state, account).await {
                    continue;
                }
                let new = match snapshot(&state, account).await {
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
                watched.insert(account, Watched { snap: new, state: st, seen_upto, looked: Instant::now() });
            }
        }
    });
}

#[cfg(test)]
#[path = "za_events_tests.rs"]
mod za_events_tests;
