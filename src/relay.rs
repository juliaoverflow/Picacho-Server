//! Picacho-to-Picacho relay link, for servers that can't use port 25.
//!
//! A *downstream* server (at home, in an office, behind a provider that
//! blocks port 25) pairs with a public *upstream* Picacho server. Only
//! outbound HTTPS from the downstream is needed:
//!
//! - Outbound: the downstream POSTs each message to the upstream
//!   (`/api/relay/v1/send`), which delivers it by MX. The downstream signs
//!   DKIM itself; the upstream only accepts senders in the peer's domains.
//! - Inbound: the upstream is the MX for the peer's domains (domain mode
//!   `peer`). It verifies SPF/DKIM/DMARC, holds the message, and the
//!   downstream long-polls `/api/relay/v1/pull`, delivers locally and acks.
//!
//! Peers authenticate with a `pmrl_` token created on the upstream.
use crate::db::{Db, QueueItem};
use crate::outbound::{Dsn, RcptOutcome};
use crate::queue::Notice;
use crate::reports::questions::Question;
use crate::settings::Transport;
use crate::state::State;
use crate::util::{now, sha256_hex};
use anyhow::Result;
use axum::extract::{Query, State as AxState};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::Row;
use std::time::Duration;

pub const TOKEN_PREFIX: &str = "pmrl_";
const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

#[derive(Debug, Clone, Serialize)]
pub struct Peer {
    pub id: i64,
    pub name: String,
    pub prefix: String,
    pub domains: Vec<String>,
    pub active: bool,
    pub created_at: i64,
    pub last_seen: Option<i64>,
    /// The classes of solicitations it refuses (RFC 3865), as it last said.
    #[serde(skip)]
    pub no_soliciting: String,
}

fn peer_from(r: &sqlx::any::AnyRow) -> Result<Peer> {
    let d: String = r.try_get("domains")?;
    Ok(Peer {
        id: r.try_get("id")?,
        name: r.try_get("name")?,
        prefix: r.try_get("prefix")?,
        domains: d.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect(),
        active: r.try_get::<i64, _>("active")? != 0,
        created_at: r.try_get("created_at")?,
        last_seen: r.try_get("last_seen")?,
        no_soliciting: r.try_get("no_soliciting")?,
    })
}

const PEER_COLS: &str = "id, name, prefix, domains, active, created_at, last_seen, no_soliciting";

impl Db {
    pub async fn list_peers(&self) -> Result<Vec<Peer>> {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!("SELECT {PEER_COLS} FROM relay_peers ORDER BY name"))).fetch_all(&self.pool).await?;
        rows.iter().map(peer_from).collect()
    }

    pub async fn peer_by_name(&self, name: &str) -> Result<Option<Peer>> {
        let r = sqlx::query(sqlx::AssertSqlSafe(format!("SELECT {PEER_COLS} FROM relay_peers WHERE name = $1"))).bind(name).fetch_optional(&self.pool).await?;
        r.as_ref().map(peer_from).transpose()
    }

    async fn peer_by_token(&self, hash: &str) -> Result<Option<Peer>> {
        let r = sqlx::query(sqlx::AssertSqlSafe(format!("SELECT {PEER_COLS} FROM relay_peers WHERE token_hash = $1 AND active = 1")))
            .bind(hash)
            .fetch_optional(&self.pool)
            .await?;
        r.as_ref().map(peer_from).transpose()
    }

    /// Create a peer; returns (peer, token shown once).
    pub async fn create_peer(&self, name: &str, domains: &[String]) -> Result<(Peer, String)> {
        let token = format!("{TOKEN_PREFIX}{}", crate::util::random_token());
        let prefix: String = token.chars().take(13).collect();
        {
            let _g = self.wl().await;
            sqlx::query("INSERT INTO relay_peers (name, token_hash, prefix, domains, created_at) VALUES ($1, $2, $3, $4, $5)")
                .bind(name)
                .bind(sha256_hex(token.as_bytes()))
                .bind(&prefix)
                .bind(domains.join(","))
                .bind(now())
                .execute(&self.pool)
                .await?;
        }
        let p = self.peer_by_name(name).await?.ok_or_else(|| anyhow::anyhow!("peer vanished"))?;
        Ok((p, token))
    }

    pub async fn update_peer(&self, name: &str, domains: &[String], active: bool) -> Result<bool> {
        let _g = self.wl().await;
        let r = sqlx::query("UPDATE relay_peers SET domains = $1, active = $2 WHERE name = $3")
            .bind(domains.join(","))
            .bind(active as i64)
            .bind(name)
            .execute(&self.pool)
            .await?;
        Ok(r.rows_affected() == 1)
    }

    pub async fn delete_peer(&self, name: &str) -> Result<bool> {
        let _g = self.wl().await;
        let r = sqlx::query("DELETE FROM relay_peers WHERE name = $1").bind(name).execute(&self.pool).await?;
        Ok(r.rows_affected() == 1)
    }

    async fn touch_peer(&self, id: i64) {
        let _g = self.wl().await;
        let _ = sqlx::query("UPDATE relay_peers SET last_seen = $1 WHERE id = $2").bind(now()).bind(id).execute(&self.pool).await;
    }

    async fn set_peer_solicit(&self, id: i64, classes: &str) -> Result<()> {
        let _g = self.wl().await;
        sqlx::query("UPDATE relay_peers SET no_soliciting = $1 WHERE id = $2").bind(classes).bind(id).execute(&self.pool).await?;
        Ok(())
    }

    pub(crate) async fn held_for_peer(&self, peer: &str, limit: i64) -> Result<Vec<QueueItem>> {
        let ids: Vec<i64> = sqlx::query("SELECT id FROM queue WHERE peer = $1 AND status = 'held' ORDER BY id LIMIT $2")
            .bind(peer)
            .bind(limit)
            .fetch_all(&self.pool)
            .await?
            .iter()
            .map(|r| r.get::<i64, _>(0))
            .collect();
        let mut out = vec![];
        for id in ids {
            if let Some(q) = self.get_queue(id).await? {
                out.push(q);
            }
        }
        Ok(out)
    }

    pub async fn held_count(&self, peer: &str) -> Result<i64> {
        let r = sqlx::query("SELECT COUNT(*) FROM queue WHERE peer = $1 AND status = 'held'").bind(peer).fetch_one(&self.pool).await?;
        Ok(r.get(0))
    }
}

// ------------------------------------------------------------------ upstream side

pub fn routes(state: State) -> Router {
    Router::new()
        .route("/api/relay/v1/info", get(info))
        .route("/api/relay/v1/send", post(send).layer(axum::extract::DefaultBodyLimit::max(80 * 1024 * 1024)))
        .route("/api/relay/v1/pull", get(pull))
        .route("/api/relay/v1/ack", post(ack))
        .with_state(state)
}

fn err(code: StatusCode, msg: &str) -> Response {
    (code, Json(json!({"error": msg}))).into_response()
}

// Errors are axum responses, as in `jmap/rest.rs`.
#[allow(clippy::result_large_err)]
async fn peer_auth(state: &State, headers: &HeaderMap) -> Result<Peer, Response> {
    if !state.settings().relay.accept_downstream {
        return Err(err(StatusCode::NOT_FOUND, "This server does not accept relay peers."));
    }
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|t| t.starts_with(TOKEN_PREFIX) && t.len() < 200)
        .ok_or_else(|| err(StatusCode::UNAUTHORIZED, "Relay token required."))?;
    match state.db.peer_by_token(&sha256_hex(token.as_bytes())).await {
        Ok(Some(p)) => {
            state.db.touch_peer(p.id).await;
            Ok(p)
        }
        Ok(None) => Err(err(StatusCode::UNAUTHORIZED, "Invalid relay token.")),
        Err(_) => Err(err(StatusCode::INTERNAL_SERVER_ERROR, "Internal error.")),
    }
}

async fn info(AxState(state): AxState<State>, headers: HeaderMap) -> Response {
    match peer_auth(&state, &headers).await {
        Ok(p) => Json(json!({
            "hostname": state.hostname(),
            "version": env!("CARGO_PKG_VERSION"),
            "peer": p.name,
            "domains": p.domains,
            "held": state.db.held_count(&p.name).await.unwrap_or(0),
        }))
        .into_response(),
        Err(r) => r,
    }
}

#[derive(Deserialize, Serialize)]
pub struct WireMessage {
    #[serde(default)]
    pub id: i64,
    pub from: String,
    pub to: Vec<String>,
    /// Base64 of the raw RFC 5322 message.
    pub raw: String,
    #[serde(default)]
    pub dsn: Option<Dsn>,
    #[serde(default)]
    pub requiretls: bool,
    /// The sending peer reads which recipients are `refused` in the answer.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub refusals: bool,
}

fn peer_owns(p: &Peer, addr: &str) -> bool {
    let d = crate::util::domain_of(addr).to_ascii_lowercase();
    p.domains.iter().any(|x| x.eq_ignore_ascii_case(&d) || d.ends_with(&format!(".{}", x.to_ascii_lowercase())))
}

async fn send(AxState(state): AxState<State>, headers: HeaderMap, Json(m): Json<WireMessage>) -> Response {
    let p = match peer_auth(&state, &headers).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    // Null sender (bounces) is fine; otherwise the sender must be the peer's.
    if !m.from.is_empty() && !peer_owns(&p, &m.from) {
        return err(StatusCode::FORBIDDEN, "Sender domain is not assigned to this relay peer.");
    }
    if m.to.is_empty() || m.to.len() > 1000 {
        return err(StatusCode::BAD_REQUEST, "Between 1 and 1000 recipients are required.");
    }
    let mut rcpts = vec![];
    for r in &m.to {
        match crate::util::normalize_address(r) {
            Some(a) => rcpts.push(a),
            None => return err(StatusCode::BAD_REQUEST, &format!("Invalid recipient {r}.")),
        }
    }
    let Ok(raw) = B64.decode(m.raw.as_bytes()) else { return err(StatusCode::BAD_REQUEST, "raw must be base64.") };
    if raw.len() as u64 > state.settings().limits.max_message_bytes {
        return err(StatusCode::PAYLOAD_TOO_LARGE, "Message too large.");
    }
    let raw = crate::util::normalize_crlf(&raw);
    // Those whose own server (another peer) doesn't take the message's class
    // (RFC 3865). A peer from before can't be told about some of them; then
    // the other server refuses it by mail.
    let classes = crate::solicit::of_message(&raw);
    let mut refused: Vec<(String, &String, String)> = vec![];
    if !classes.is_empty() {
        for (r, as_sent) in rcpts.iter().zip(&m.to) {
            let Ok(targets) = crate::smtp::delivery::resolve(&state, r, true).await else { continue };
            let theirs = refused_by_peers(&state, &targets, &classes).await;
            if !theirs.is_empty() {
                refused.push((r.clone(), as_sent, format!("550 5.7.1 {}", crate::solicit::refusal(&theirs))));
            }
        }
    }
    if m.refusals {
        rcpts.retain(|r| !refused.iter().any(|(x, ..)| x == r));
    } else if refused.len() == rcpts.len() {
        return err(StatusCode::FORBIDDEN, &refused[0].2);
    }
    // Recipients on this server are delivered here; others go out.
    let mut remote = vec![];
    let arrival = crate::keywords::Arrival::default();
    let dsn = Dsn::from_peer(m.dsn);
    let mut notes = vec![];
    for r in rcpts {
        match crate::smtp::delivery::resolve(&state, &r, true).await {
            Ok(targets) => {
                let arrival = crate::keywords::Arrival { masked: crate::keywords::masked(&state, &r).await, ..arrival.clone() };
                let to = (r, targets);
                let (dsn, told) = crate::smtp::expansion::expand(&dsn, std::slice::from_ref(&to));
                notes.extend(told);
                for t in to.1 {
                    if let Err(e) = crate::smtp::deliver_target_with(&state, &m.from, &raw, t, false, &arrival, (&dsn, m.requiretls)).await {
                        tracing::warn!("relay peer {}: {e:#}", p.name);
                        return err(StatusCode::SERVICE_UNAVAILABLE, "Temporary failure, try again.");
                    }
                }
            }
            Err(crate::smtp::delivery::RcptError::Temporary) => return err(StatusCode::SERVICE_UNAVAILABLE, "Temporary lookup failure."),
            Err(_) => remote.push(r),
        }
    }
    let mut id = 0;
    if !remote.is_empty() {
        match crate::queue::enqueue_ext(&state, &m.from, &remote, &raw, "", &dsn, m.requiretls).await {
            Ok(i) => id = i,
            Err(e) => {
                tracing::error!("relay enqueue: {e:#}");
                return err(StatusCode::SERVICE_UNAVAILABLE, "Temporary failure, try again.");
            }
        }
    }
    if let Err(e) = crate::queue::report(&state, &m.from, &raw, &dsn, &notes).await {
        tracing::warn!("relay peer {}: {e:#}", p.name);
    }
    let refused: Vec<_> = refused.iter().filter(|_| m.refusals).map(|(_, to, reply)| json!({"to": to, "reply": reply})).collect();
    state.event("info", "relay", &format!("peer {} relayed <{}> to {} recipient(s)", p.name, m.from, m.to.len() - refused.len()));
    Json(json!({"queued": id, "refused": refused})).into_response()
}

#[derive(Deserialize)]
struct PullQuery {
    #[serde(default)]
    wait: Option<u64>,
    #[serde(default)]
    max: Option<i64>,
    /// The classes of solicitations the peer refuses, comma separated.
    #[serde(default)]
    no_soliciting: String,
    /// The peer answers whether DMARC failures of its mail may be reported.
    #[serde(default)]
    dmarc_failures: bool,
}

async fn pull(AxState(state): AxState<State>, headers: HeaderMap, Query(q): Query<PullQuery>) -> Response {
    let p = match peer_auth(&state, &headers).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    let max = q.max.unwrap_or(20).clamp(1, 100);
    let refused = crate::solicit::parse(&q.no_soliciting).unwrap_or_default().join(",");
    if refused != p.no_soliciting {
        if let Err(e) = state.db.set_peer_solicit(p.id, &refused).await {
            tracing::warn!("relay peer {}: {e:#}", p.name);
        }
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs(q.wait.unwrap_or(0).min(55));
    loop {
        let waker = state.peer_wake.entry(p.name.clone()).or_default().clone();
        let notified = waker.notified();
        let items = match crate::held::take(&state, &p.name, max).await {
            Ok(i) => i,
            Err(_) => return err(StatusCode::INTERNAL_SERVER_ERROR, "Internal error."),
        };
        let failures = if q.dmarc_failures { state.dmarc_questions.ask(&p.name) } else { vec![] };
        if !items.is_empty() || !failures.is_empty() || tokio::time::Instant::now() >= deadline {
            let mut out = vec![];
            let mut bytes = 0usize;
            for it in items {
                let Ok(raw) = state.blobs.get(&it.blob).await else { continue };
                bytes += raw.len();
                out.push(WireMessage {
                    id: it.id,
                    from: it.sender.clone(),
                    to: it.recipients.clone(),
                    raw: B64.encode(raw.as_slice()),
                    dsn: Some(Dsn::from_json(&it.dsn)),
                    requiretls: it.requiretls,
                    refusals: false,
                });
                if bytes > 40 * 1024 * 1024 {
                    break;
                }
            }
            return Json(json!({"messages": out, "dmarc_failures": failures})).into_response();
        }
        tokio::select! {
            _ = notified => {}
            _ = tokio::time::sleep_until(deadline) => {}
            _ = state.shutdown.cancelled() => return Json(json!({"messages": []})).into_response(),
        }
    }
}

#[derive(Deserialize)]
struct AckBody {
    ids: Vec<i64>,
    /// The peer does what the messages' DSN and DELIVERBY parameters ask.
    /// Peers from before don't say so, and don't.
    #[serde(default)]
    dsn: bool,
    /// The `dmarc_failures` it was asked about that may be reported.
    #[serde(default)]
    may_report: Vec<String>,
}

async fn ack(AxState(state): AxState<State>, headers: HeaderMap, Json(b): Json<AckBody>) -> Response {
    let p = match peer_auth(&state, &headers).await {
        Ok(p) => p,
        Err(r) => return r,
    };
    for id in b.may_report.iter().take(crate::reports::questions::MAX) {
        if let Some(failure) = state.dmarc_questions.allowed(&p.name, id) {
            crate::reports::failures::dispatch(&state, failure);
        }
    }
    let mut done = 0;
    for id in b.ids.iter().take(1000) {
        let Ok(Some(q)) = state.db.get_queue(*id).await else { continue };
        if q.peer != p.name {
            continue;
        }
        let (dsn, sent) = (Dsn::from_json(&q.dsn), RcptOutcome::Sent { relayed: !b.dsn, tracked: None, by: b.dsn });
        let outcomes: Vec<_> = q.recipients.iter().map(|r| (r.clone(), sent.clone())).collect();
        crate::held::passed_on(&state, &q, &dsn, &outcomes).await;
        for (r, o) in &outcomes {
            crate::mtrk::update(&state, &dsn, r, o).await;
        }
        if let Ok(Some(blob)) = state.db.delete_queue(*id).await {
            let _ = state.blobs.delete(&blob).await;
        }
        done += 1;
    }
    Json(json!({"acknowledged": done})).into_response()
}

/// Which of the solicitation classes `given` a recipient doesn't take, where
/// every copy would go to a relay peer that refuses it.
pub async fn refused_by_peers(state: &State, targets: &[crate::smtp::delivery::Target], given: &[String]) -> Vec<String> {
    let mut out = vec![];
    if given.is_empty() {
        return out;
    }
    for t in targets {
        let crate::smtp::delivery::Target::Peer(_, name) = t else { return vec![] };
        let classes = state.db.peer_by_name(name).await.ok().flatten().map(|p| p.no_soliciting).unwrap_or_default();
        let refused = crate::solicit::matched(&crate::solicit::parse(&classes).unwrap_or_default(), given);
        if refused.is_empty() {
            return vec![];
        }
        out.extend(refused.into_iter().filter(|r| !out.contains(r)).collect::<Vec<_>>());
    }
    out
}

/// Hold a message for a peer and wake its long-poll.
pub async fn hold_for_peer(state: &State, peer: &str, sender: &str, rcpts: &[String], raw: &[u8], dsn: &Dsn, requiretls: bool) -> Result<()> {
    let mut dsn = dsn.clone();
    // The peer doesn't learn who else the message went to.
    dsn.rcpts.retain(|r, _| rcpts.contains(r));
    let key = state.blobs.put_message(raw).await?;
    state.db.enqueue_ext(sender, rcpts, &key, raw.len() as i64, "", &dsn.to_json(), requiretls, peer).await?;
    if let Some(w) = state.peer_wake.get(peer) {
        w.notify_waiters();
    }
    Ok(())
}

// ------------------------------------------------------------------ downstream side

fn client(insecure: bool, timeout: Duration) -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(timeout)
        .danger_accept_invalid_certs(insecure)
        .user_agent(concat!("PicachoServer/", env!("CARGO_PKG_VERSION")))
        .build()
        .expect("http client")
}

fn upstream_of(t: &Transport) -> (String, String, bool) {
    let url = t.url.clone().unwrap_or_default().trim_end_matches('/').to_string();
    let token = t.password.clone().unwrap_or_default();
    (url, token, t.tls == crate::settings::TlsMode::None)
}

/// The upstream's answer to a message, as far as it's used.
#[derive(Deserialize, Default)]
#[serde(default)]
struct Accepted {
    refused: Vec<Refused>,
}

#[derive(Deserialize)]
struct Refused {
    to: String,
    reply: String,
}

/// Outbound: hand a queued message to the upstream.
pub async fn push(state: &State, t: &Transport, item: &QueueItem, rcpts: &[String], raw: &[u8]) -> Vec<(String, RcptOutcome)> {
    let (url, token, insecure) = upstream_of(t);
    let all = |o: RcptOutcome| rcpts.iter().map(|r| (r.clone(), o.clone())).collect::<Vec<_>>();
    if url.is_empty() || token.is_empty() {
        return all(RcptOutcome::Temporary("relay link is not configured (URL and token)".into()));
    }
    let _ = state;
    let body = WireMessage {
        id: 0,
        from: item.sender.clone(),
        to: rcpts.to_vec(),
        raw: B64.encode(raw),
        dsn: Some(Dsn::from_json(&item.dsn)),
        requiretls: item.requiretls,
        refusals: true,
    };
    let r = client(insecure, Duration::from_secs(120)).post(format!("{url}/api/relay/v1/send")).bearer_auth(&token).json(&body).send().await;
    match r {
        Ok(r) if r.status().is_success() => {
            // Servers from before name nobody.
            let refused = r.json::<Accepted>().await.unwrap_or_default().refused;
            let outcome = |to: &String| match refused.iter().find(|x| x.to == *to) {
                Some(x) => RcptOutcome::Permanent(x.reply.chars().take(300).collect()),
                None => RcptOutcome::Sent { relayed: true, tracked: None, by: true },
            };
            rcpts.iter().map(|r| (r.clone(), outcome(r))).collect()
        }
        Ok(r) => {
            let s = r.status();
            let msg: String = r.text().await.unwrap_or_default().chars().take(300).collect();
            let msg = format!("upstream relay answered HTTP {s}: {msg}");
            if s.is_client_error() && !matches!(s.as_u16(), 401 | 408 | 429) {
                all(RcptOutcome::Permanent(msg))
            } else {
                all(RcptOutcome::Temporary(msg))
            }
        }
        Err(e) => all(RcptOutcome::Temporary(format!("upstream relay: {e}"))),
    }
}

pub async fn test_upstream(_state: &State, t: &Transport) -> Result<String, String> {
    let (url, token, insecure) = upstream_of(t);
    let r = client(insecure, Duration::from_secs(20))
        .get(format!("{url}/api/relay/v1/info"))
        .bearer_auth(token)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if !r.status().is_success() {
        return Err(format!("{url} answered HTTP {}.", r.status()));
    }
    let v: serde_json::Value = r.json().await.map_err(|e| e.to_string())?;
    Ok(format!(
        "Connected to {} as peer '{}' (domains: {}). {} message(s) waiting.",
        v["hostname"].as_str().unwrap_or("?"),
        v["peer"].as_str().unwrap_or("?"),
        v["domains"].as_array().map(|a| a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(", ")).unwrap_or_default(),
        v["held"].as_i64().unwrap_or(0)
    ))
}

/// Inbound: long-poll the upstream for mail addressed to our domains.
pub fn spawn_puller(state: State) {
    crate::util::keep_running("the relay link", move || {
        let state = state.clone();
        async move {
            let mut backoff = 1u64;
            loop {
                if state.shutdown.is_cancelled() {
                    return;
                }
                let Some(up) = state.settings().relay.upstream.clone().filter(|u| u.enabled && u.inbound) else {
                    tokio::select! {
                        _ = tokio::time::sleep(Duration::from_secs(30)) => continue,
                        _ = state.shutdown.cancelled() => return,
                    }
                };
                let url = up.url.trim_end_matches('/').to_string();
                let token = up.token.clone().unwrap_or_default();
                let http = client(up.insecure, Duration::from_secs(90));
                // Refused there, while the sender's server is still on the line.
                let refused: String = url::form_urlencoded::byte_serialize(state.settings().security.no_soliciting.join(",").as_bytes()).collect();
                let failures = state.settings().reports.send_dmarc_failures;
                let res = tokio::select! {
                    r = http.get(format!("{url}/api/relay/v1/pull?wait=50&max=20&no_soliciting={refused}&dmarc_failures={failures}")).bearer_auth(&token).send() => r,
                    _ = state.shutdown.cancelled() => return,
                };
                let (batch, questions): (Vec<WireMessage>, Vec<Question>) = match res {
                    Ok(r) if r.status().is_success() => match r.json::<serde_json::Value>().await {
                        Ok(mut v) => (serde_json::from_value(v["messages"].take()).unwrap_or_default(), serde_json::from_value(v["dmarc_failures"].take()).unwrap_or_default()),
                        Err(e) => {
                            tracing::warn!("relay pull: {e}");
                            Default::default()
                        }
                    },
                    Ok(r) => {
                        tracing::warn!("relay pull: upstream answered HTTP {}", r.status());
                        tokio::time::sleep(Duration::from_secs(backoff)).await;
                        backoff = (backoff * 2).min(300);
                        continue;
                    }
                    Err(e) => {
                        tracing::warn!("relay pull: {e}");
                        tokio::time::sleep(Duration::from_secs(backoff)).await;
                        backoff = (backoff * 2).min(300);
                        continue;
                    }
                };
                backoff = 1;
                let mut acked = vec![];
                for m in batch {
                    let Ok(raw) = B64.decode(m.raw.as_bytes()) else {
                        acked.push(m.id);
                        continue;
                    };
                    match ingest(&state, &m, &raw).await {
                        Ok(()) => acked.push(m.id),
                        Err(e) => tracing::warn!("relay ingest of upstream message {} failed, will retry: {e:#}", m.id),
                    }
                }
                let may_report = crate::reports::questions::allow(&state, &questions).await;
                if !acked.is_empty() || !may_report.is_empty() {
                    let r = http.post(format!("{url}/api/relay/v1/ack")).bearer_auth(&token).json(&json!({"ids": acked, "dsn": true, "may_report": may_report})).send().await;
                    if let Err(e) = r {
                        tracing::warn!("relay ack: {e}");
                    }
                }
            }
        }
    });
}

/// Deliver a message pulled from the upstream: content filter, Sieve and
/// local delivery; unknown recipients bounce back through the relay.
async fn ingest(state: &State, m: &WireMessage, raw: &[u8]) -> Result<()> {
    let (sender, rcpts) = (m.from.as_str(), &m.to);
    let dsn = Dsn::from_peer(m.dsn.clone());
    let failed = |r: &str, status: &str, diag: &str| Notice { rcpt: r.into(), action: "failed", status: status.into(), diag: diag.into() };
    let raw = crate::util::normalize_crlf(raw);
    let refused = crate::solicit::matched(&state.settings().security.no_soliciting, &crate::solicit::of_message(&raw));
    if !refused.is_empty() {
        // The upstream has accepted it, so the sender is told by mail.
        let diag = format!("550 5.7.1 {}", crate::solicit::refusal(&refused));
        report(state, sender, &raw, &dsn, rcpts.iter().map(|r| failed(r, "5.7.1", &diag)).collect()).await?;
        state.event("info", "relay", &format!("refused mail from <{sender}>: {diag}"));
        return Ok(());
    }
    let mut notes = vec![];
    let verdict = crate::filter::scan(state, &crate::filter::Context::relayed(sender, rcpts), &raw).await;
    let raw = crate::filter::apply_headers(&verdict, raw);
    let arrival = crate::keywords::Arrival::default();
    for r in rcpts {
        // RFC 7293 §3.2.
        let since = dsn.rcpt(r).rrvs.split(';').next().and_then(crate::time::parse_rfc3339).map(|t| t.timestamp());
        if let Some(since) = since {
            if crate::smtp::reassigned_since(state, r, since).await {
                notes.push(failed(r, "5.7.17", "550 5.7.17 Mailbox owner has changed"));
                continue;
            }
        }
        match crate::smtp::delivery::resolve(state, r, false).await {
            Ok(targets) => {
                let arrival = crate::keywords::Arrival { masked: crate::keywords::masked(state, r).await, ..arrival.clone() };
                if dsn.rcpt(r).wants("SUCCESS") && targets.iter().any(|t| matches!(t, crate::smtp::delivery::Target::Local(_))) {
                    notes.push(Notice { rcpt: r.clone(), action: "delivered", status: "2.0.0".into(), diag: String::new() });
                }
                let to = (r.clone(), targets);
                let (dsn, told) = crate::smtp::expansion::expand(&dsn, std::slice::from_ref(&to));
                notes.extend(told);
                for t in to.1 {
                    crate::smtp::deliver_target_with(state, sender, &raw, t, verdict.junk, &arrival, (&dsn, m.requiretls)).await?;
                }
            }
            Err(crate::smtp::delivery::RcptError::Temporary) => anyhow::bail!("temporary lookup failure"),
            Err(_) => notes.push(failed(r, "5.1.1", "550 5.1.1 user unknown")),
        }
    }
    report(state, sender, &raw, &dsn, notes).await?;
    state.event("info", "relay", &format!("received <{sender}> for {} recipient(s) via upstream", rcpts.len()));
    Ok(())
}

/// Tells the sender what it asked to hear of.
async fn report(state: &State, sender: &str, raw: &[u8], dsn: &Dsn, mut notes: Vec<Notice>) -> Result<()> {
    notes.retain(|n| n.action != "failed" || dsn.rcpt(&n.rcpt).wants("FAILURE"));
    if sender.is_empty() || notes.is_empty() {
        return Ok(());
    }
    // Failures apart: a report has one subject.
    let (failed, delivered): (Vec<_>, Vec<_>) = notes.into_iter().partition(|n| n.action == "failed");
    for notes in [failed, delivered].iter().filter(|n| !n.is_empty()) {
        crate::queue::report(state, sender, raw, dsn, notes).await?;
    }
    Ok(())
}
