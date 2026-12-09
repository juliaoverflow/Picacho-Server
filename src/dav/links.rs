//! Public, read-only, expiring links to WebDAV files (`/dav/files/`), so
//! a mail app can upload a large attachment and put a download link in the
//! message instead (the Picacho app's "Nextcloud" cloud storage).
//!
//! Live setting `dav.public_links` (off by default) turns them on; turning
//! it off stops every existing link. Links are made, listed, changed and
//! removed through the Nextcloud-compatible OCS share API (src/dav/ocs.rs)
//! and downloaded by anyone holding one at `/s/<token>` (also
//! `/s/<token>/download[/<name>]`, as Nextcloud's links take).
//!
//! - A link is to a resource, not a path: it follows the file through MOVE
//!   and REBIND and serves what an overwrite stored, and stops when the
//!   file's last binding is deleted. A COPY is another file.
//! - Only files (not folders) of the owner's own `files` section, never of
//!   a zero-access account (the server would have to serve plaintext).
//! - Every link expires (`dav.link_default_days` when not said, at most
//!   `dav.link_max_days` ahead); an expiry date is the last day it works
//!   (UTC). Tokens are 256-bit random values; only their SHA-256 is kept,
//!   so a token is shown once, when the link is made.
//! - Downloads are always attachments, sandboxed, uncacheable and not
//!   indexed, with single byte ranges (RFC 9110 14) and validators.
//!   Stored objects are read whole (storage encryption seals them whole),
//!   so public downloads share a memory budget and each address may run a
//!   few at once.
use super::{node_from, read_blob, Node, Principal, N_COLS};
use crate::state::State;
use crate::util::now;
use anyhow::Result;
use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, Path, State as AxState};
use axum::http::{header, HeaderMap, HeaderValue, Method, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Router;
use sqlx::Row;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

/// Characters in a token (32 random bytes, base64url without padding).
pub const TOKEN_LEN: usize = 43;
/// Links a principal may have at once.
pub const MAX_LINKS: i64 = 1000;
/// The longest a label may be (characters).
pub const MAX_LABEL: usize = 255;
/// Memory public downloads may hold at once, in MiB: each takes twice its
/// size (the stored object and what it opens to) while it is sent.
const BUDGET_MIB: u32 = 1024;
/// How long a download waits for room in the budget before a 503.
const BUDGET_WAIT: Duration = Duration::from_secs(30);
/// Public downloads one address may run at once.
const PER_IP: u32 = 4;
/// Pieces a download is sent in.
const CHUNK: usize = 256 * 1024;

/// A link as stored.
#[derive(Debug, Clone, PartialEq)]
pub struct Link {
    pub id: i64,
    pub principal_id: i64,
    pub resource_id: i64,
    /// The token's first characters (to tell links apart; not enough to use one).
    pub prefix: String,
    pub label: String,
    pub created_at: i64,
    /// The first second it no longer works.
    pub expires_at: i64,
}

/// A link with the file it is to now.
#[derive(Debug, Clone)]
pub struct Listed {
    pub link: Link,
    /// The file's node path (`files/…`).
    pub path: String,
    pub ctype: String,
}

/// Which of a principal's links to list.
pub enum Filter<'a> {
    All,
    /// Links to one resource.
    Resource(i64),
    /// Links to the files directly in a folder (node path).
    Parent(&'a str),
}

const L_COLS: &str = "id, principal_id, resource_id, prefix, label, created_at, expires_at";

fn link_from(r: &sqlx::any::AnyRow) -> Result<Link> {
    Ok(Link {
        id: r.try_get("id")?,
        principal_id: r.try_get("principal_id")?,
        resource_id: r.try_get("resource_id")?,
        prefix: r.try_get("prefix")?,
        label: r.try_get("label")?,
        created_at: r.try_get("created_at")?,
        expires_at: r.try_get("expires_at")?,
    })
}

impl crate::db::Db {
    pub async fn dav_link_insert(&self, principal: i64, resource: i64, token_hash: &str, prefix: &str, label: &str, expires_at: i64) -> Result<Link> {
        let _g = self.wl().await;
        let r = sqlx::query(sqlx::AssertSqlSafe(format!(
            "INSERT INTO dav_links (principal_id, resource_id, token_hash, prefix, label, created_at, expires_at) VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING {L_COLS}"
        )))
        .bind(principal)
        .bind(resource)
        .bind(token_hash)
        .bind(prefix)
        .bind(label)
        .bind(now())
        .bind(expires_at)
        .fetch_one(&self.pool)
        .await?;
        link_from(&r)
    }
    /// The link a token's SHA-256 names (expired or not).
    pub async fn dav_link_by_hash(&self, token_hash: &str) -> Result<Option<Link>> {
        let r = sqlx::query(sqlx::AssertSqlSafe(format!("SELECT {L_COLS} FROM dav_links WHERE token_hash = $1"))).bind(token_hash).fetch_optional(&self.pool).await?;
        r.as_ref().map(link_from).transpose()
    }
    /// One of a principal's links that hasn't expired, with its file.
    pub async fn dav_link(&self, principal: i64, id: i64) -> Result<Option<Listed>> {
        Ok(self.dav_links_query(principal, "AND l.id = $3", Some(id), None).await?.pop())
    }
    /// A principal's links that haven't expired and whose files are there,
    /// oldest first (at most `MAX_LINKS`).
    pub async fn dav_links(&self, principal: i64, filter: Filter<'_>) -> Result<Vec<Listed>> {
        match filter {
            Filter::All => self.dav_links_query(principal, "", None, None).await,
            Filter::Resource(r) => self.dav_links_query(principal, "AND l.resource_id = $3", Some(r), None).await,
            Filter::Parent(p) => self.dav_links_query(principal, "AND n.parent = $3", None, Some(p)).await,
        }
    }
    async fn dav_links_query(&self, principal: i64, extra: &str, int: Option<i64>, text: Option<&str>) -> Result<Vec<Listed>> {
        // A resource bound in several places is listed once, at its first path.
        let sql = format!(
            "SELECT l.id, l.principal_id, l.resource_id, l.prefix, l.label, l.created_at, l.expires_at, MIN(n.path) AS path, MIN(n.ctype) AS ctype
             FROM dav_links l JOIN dav_nodes n ON n.resource_id = l.resource_id AND n.principal_id = l.principal_id
             WHERE l.principal_id = $1 AND l.expires_at > $2 AND n.collection = 0 AND n.path LIKE 'files/%' {extra}
             GROUP BY l.id, l.principal_id, l.resource_id, l.prefix, l.label, l.created_at, l.expires_at
             ORDER BY l.id LIMIT {MAX_LINKS}"
        );
        let mut q = sqlx::query(sqlx::AssertSqlSafe(&*sql)).bind(principal).bind(now());
        if let Some(i) = int {
            q = q.bind(i);
        }
        if let Some(t) = text {
            q = q.bind(t);
        }
        let rows = q.fetch_all(&self.pool).await?;
        rows.iter().map(|r| Ok(Listed { link: link_from(r)?, path: r.try_get("path")?, ctype: r.try_get("ctype")? })).collect()
    }
    /// Set a link's expiry and label; false when it isn't the principal's.
    pub async fn dav_link_update(&self, principal: i64, id: i64, expires_at: i64, label: &str) -> Result<bool> {
        let _g = self.wl().await;
        let r = sqlx::query("UPDATE dav_links SET expires_at = $1, label = $2 WHERE id = $3 AND principal_id = $4")
            .bind(expires_at)
            .bind(label)
            .bind(id)
            .bind(principal)
            .execute(&self.pool)
            .await?;
        Ok(r.rows_affected() > 0)
    }
    /// Remove a link; false when it isn't the principal's.
    pub async fn dav_link_delete(&self, principal: i64, id: i64) -> Result<bool> {
        let _g = self.wl().await;
        let r = sqlx::query("DELETE FROM dav_links WHERE id = $1 AND principal_id = $2").bind(id).bind(principal).execute(&self.pool).await?;
        Ok(r.rows_affected() > 0)
    }
    /// How many unexpired links a principal has (some may be to files gone
    /// since; `dav_links_prune` drops those).
    pub async fn dav_links_count(&self, principal: i64) -> Result<i64> {
        let r = sqlx::query("SELECT COUNT(*) FROM dav_links WHERE principal_id = $1 AND expires_at > $2").bind(principal).bind(now()).fetch_one(&self.pool).await?;
        Ok(r.try_get::<i64, _>(0).unwrap_or(0))
    }
    /// Remove the links to resources that are gone.
    pub async fn dav_links_forget(&self, principal: i64, resources: &[i64]) -> Result<()> {
        for chunk in resources.chunks(500) {
            let marks: Vec<String> = (2..chunk.len() + 2).map(|i| format!("${i}")).collect();
            let sql = format!("DELETE FROM dav_links WHERE principal_id = $1 AND resource_id IN ({})", marks.join(","));
            let mut q = sqlx::query(sqlx::AssertSqlSafe(&*sql)).bind(principal);
            for r in chunk {
                q = q.bind(*r);
            }
            let _g = self.wl().await;
            q.execute(&self.pool).await?;
        }
        Ok(())
    }
    /// Remove expired links and links to files that are gone (of one
    /// principal, or everyone's); returns how many.
    pub async fn dav_links_prune(&self, principal: Option<i64>) -> Result<u64> {
        let gone = "(expires_at <= $1 OR NOT EXISTS (SELECT 1 FROM dav_nodes n WHERE n.resource_id = dav_links.resource_id AND n.principal_id = dav_links.principal_id AND n.collection = 0))";
        let _g = self.wl().await;
        let r = match principal {
            Some(p) => sqlx::query(sqlx::AssertSqlSafe(format!("DELETE FROM dav_links WHERE principal_id = $2 AND {gone}"))).bind(now()).bind(p).execute(&self.pool).await?,
            None => sqlx::query(sqlx::AssertSqlSafe(format!("DELETE FROM dav_links WHERE {gone}"))).bind(now()).execute(&self.pool).await?,
        };
        Ok(r.rows_affected())
    }
    /// The file a link is to: the resource's first binding in `files`.
    pub async fn dav_link_file(&self, principal: i64, resource: i64) -> Result<Option<Node>> {
        let r = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {N_COLS} FROM dav_nodes WHERE resource_id = $1 AND principal_id = $2 AND collection = 0 AND path LIKE 'files/%' ORDER BY path LIMIT 1"
        )))
        .bind(resource)
        .bind(principal)
        .fetch_optional(&self.pool)
        .await?;
        r.as_ref().map(node_from).transpose()
    }
}

// ------------------------------------------------------------------ rules

/// Whether `s` looks like a token (before it is looked up).
pub fn valid_token(s: &str) -> bool {
    s.len() == TOKEN_LEN && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

pub fn token_hash(token: &str) -> String {
    crate::util::sha256_hex(token.as_bytes())
}

/// The node path (`files/…`) of a path in someone's files as the share API
/// names it (`/Mail/a.zip`); `files` for the root. None when it can't be one.
pub fn files_path(path: &str) -> Option<String> {
    if path.len() > 4096 || path.chars().any(|c| c.is_control()) {
        return None;
    }
    let mut out = String::from("files");
    for seg in path.split('/').filter(|s| !s.is_empty()) {
        if seg == "." || seg == ".." {
            return None;
        }
        out.push('/');
        out.push_str(seg);
    }
    Some(out)
}

/// A node path as the share API names it (`/Mail/a.zip`).
pub fn api_path(node_path: &str) -> String {
    format!("/{}", node_path.strip_prefix("files").unwrap_or(node_path).trim_start_matches('/'))
}

/// The date in an `expireDate` (`2026-12-31`, also with a time or zone
/// after it, which is ignored).
pub fn parse_date(s: &str) -> Option<chrono::NaiveDate> {
    let s = s.trim();
    let day = s.get(..10)?;
    if s.len() > 10 && !matches!(s.as_bytes()[10], b' ' | b'T' | b't') {
        return None;
    }
    chrono::NaiveDate::parse_from_str(day, "%Y-%m-%d").ok()
}

/// The first second after `last_day` (UTC): when a link that works through
/// that day expires.
pub fn end_of(last_day: chrono::NaiveDate) -> i64 {
    last_day.succ_opt().unwrap_or(last_day).and_hms_opt(0, 0, 0).map(|d| d.and_utc().timestamp()).unwrap_or(i64::MAX)
}

/// The last day a link expiring at `expires_at` works.
pub fn last_day(expires_at: i64) -> chrono::NaiveDate {
    chrono::DateTime::from_timestamp(expires_at - 1, 0).map(|d| d.date_naive()).unwrap_or_default()
}

/// When a link asked to work through `asked` (None: the default) expires,
/// given today's date (UTC) and the settings; or why it can't. A day more
/// than the most is allowed, for apps a time zone ahead of UTC.
pub fn expiry(asked: Option<chrono::NaiveDate>, today: chrono::NaiveDate, default_days: u32, max_days: u32) -> Result<i64, String> {
    let max_days = max_days.clamp(1, crate::settings::DavSettings::LINK_DAYS_LIMIT);
    let Some(day) = asked else {
        return Ok(end_of(today + chrono::Days::new(u64::from(default_days.clamp(1, max_days)))));
    };
    if day < today {
        return Err("Expiration date is in the past".into());
    }
    if day > today + chrono::Days::new(u64::from(max_days) + 1) {
        return Err(format!("Cannot set expiration date more than {max_days} days in the future"));
    }
    Ok(end_of(day))
}

/// A label as kept: no control characters, at most `MAX_LABEL` characters.
pub fn clean_label(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).take(MAX_LABEL).collect::<String>().trim().to_string()
}

/// Why a link can't be made to a file.
#[derive(Debug, PartialEq)]
pub struct Refused(pub StatusCode, pub &'static str);

/// Make a link to `node` (a file of `p`'s) expiring at `expires_at`:
/// the link and its token, shown only now.
pub async fn create(state: &State, p: &Principal, node: &Node, expires_at: i64, label: &str) -> Result<Result<(Link, String), Refused>> {
    if let Some(r) = refusal(state, p, node).await? {
        return Ok(Err(r));
    }
    if state.db.dav_links_count(p.id).await? >= MAX_LINKS {
        state.db.dav_links_prune(Some(p.id)).await?;
        if state.db.dav_links_count(p.id).await? >= MAX_LINKS {
            return Ok(Err(Refused(StatusCode::FORBIDDEN, "Too many links: remove some first")));
        }
    }
    let token = crate::util::random_token();
    let link = state.db.dav_link_insert(p.id, node.resource_id, &token_hash(&token), &token[..6], &clean_label(label), expires_at).await?;
    Ok(Ok((link, token)))
}

/// Why `node` can't be shared by link by `p`, if it can't.
pub async fn refusal(state: &State, p: &Principal, node: &Node) -> Result<Option<Refused>> {
    if node.principal_id != p.id || node.section() != "files" || node.is_home() {
        return Ok(Some(Refused(StatusCode::NOT_FOUND, "Wrong path, file/folder doesn't exist")));
    }
    if node.collection {
        return Ok(Some(Refused(StatusCode::BAD_REQUEST, "Only files can be shared by link here, not folders")));
    }
    if state.db.dav_za_account(p.id).await?.is_some() {
        return Ok(Some(Refused(StatusCode::FORBIDDEN, "Files of a zero-access account can't be shared by public link")));
    }
    Ok(None)
}

/// After nodes were deleted: forget the links to files whose last binding
/// went with them (`dav_delete` clears `blob` of resources still bound).
pub async fn forget_deleted(state: &State, principal: i64, nodes: &[Node]) {
    let mut gone: Vec<i64> = nodes.iter().filter(|n| !n.collection && !n.blob.is_empty() && n.section() == "files").map(|n| n.resource_id).collect();
    if gone.is_empty() {
        return;
    }
    gone.sort_unstable();
    gone.dedup();
    if let Err(e) = state.db.dav_links_forget(principal, &gone).await {
        tracing::warn!("dav links: {e:#}");
    }
}

/// Daily: drop expired links and links to files that are gone.
pub async fn prune(state: &State) {
    match state.db.dav_links_prune(None).await {
        Ok(n) if n > 0 => tracing::debug!("dav links: removed {n} expired or orphaned"),
        Ok(_) => {}
        Err(e) => tracing::warn!("dav links prune: {e:#}"),
    }
}

// ------------------------------------------------------------------ download

/// What a Range header asks of a `len`-byte file (RFC 9110 14.2).
#[derive(Debug, PartialEq)]
pub enum Ranged {
    /// All of it (no Range, one that isn't understood, or several ranges).
    Whole,
    /// Bytes `first..=last`.
    Part(u64, u64),
    /// None of it can be given (416).
    Unsatisfiable,
}

pub fn byte_range(spec: Option<&str>, len: u64) -> Ranged {
    let Some(spec) = spec else { return Ranged::Whole };
    let Some(set) = spec.trim().strip_prefix("bytes=") else { return Ranged::Whole };
    if set.contains(',') {
        return Ranged::Whole;
    }
    let Some((a, b)) = set.trim().split_once('-') else { return Ranged::Whole };
    let (a, b) = (a.trim(), b.trim());
    let digits = |s: &str| !s.is_empty() && s.len() <= 19 && s.bytes().all(|c| c.is_ascii_digit());
    if a.is_empty() {
        // The last `b` bytes.
        if !digits(b) {
            return Ranged::Whole;
        }
        let n: u64 = b.parse().unwrap_or(0);
        if n == 0 || len == 0 {
            return Ranged::Unsatisfiable;
        }
        return Ranged::Part(len.saturating_sub(n), len - 1);
    }
    if !digits(a) || !(b.is_empty() || digits(b)) {
        return Ranged::Whole;
    }
    let first: u64 = a.parse().unwrap_or(u64::MAX);
    let last: u64 = if b.is_empty() { u64::MAX } else { b.parse().unwrap_or(u64::MAX) };
    if last < first {
        return Ranged::Whole;
    }
    if first >= len {
        return Ranged::Unsatisfiable;
    }
    Ranged::Part(first, last.min(len - 1))
}

/// A Content-Disposition that downloads the file as `name` (RFC 6266): an
/// ASCII name for old browsers and the whole one (RFC 8187).
pub fn content_disposition(name: &str) -> String {
    let ascii: String = name.chars().take(200).map(|c| if (c.is_ascii_graphic() && c != '"' && c != '\\') || c == ' ' { c } else { '_' }).collect();
    let mut enc = String::new();
    for b in name.bytes().take(800) {
        if b.is_ascii_alphanumeric() || b"!#$&+-.^_`|~".contains(&b) {
            enc.push(b as char);
        } else {
            enc.push_str(&format!("%{b:02X}"));
        }
    }
    format!("attachment; filename=\"{ascii}\"; filename*=UTF-8''{enc}")
}

fn budget() -> &'static Arc<tokio::sync::Semaphore> {
    static B: OnceLock<Arc<tokio::sync::Semaphore>> = OnceLock::new();
    B.get_or_init(|| Arc::new(tokio::sync::Semaphore::new(BUDGET_MIB as usize)))
}

/// Downloads running per address.
fn running() -> &'static dashmap::DashMap<IpAddr, u32> {
    static R: OnceLock<dashmap::DashMap<IpAddr, u32>> = OnceLock::new();
    R.get_or_init(dashmap::DashMap::new)
}

/// One of an address's download slots, given back when dropped.
pub struct Slot(IpAddr);

impl Slot {
    pub fn take(ip: IpAddr) -> Option<Slot> {
        let mut n = running().entry(ip).or_insert(0);
        if *n >= PER_IP {
            return None;
        }
        *n += 1;
        Some(Slot(ip))
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        running().remove_if_mut(&self.0, |_, n| {
            *n = n.saturating_sub(1);
            *n == 0
        });
    }
}

/// MiB of the budget a file of `size` bytes takes while it is sent.
pub fn budget_units(size: u64) -> u32 {
    (size.saturating_mul(2).div_ceil(1024 * 1024)).clamp(1, u64::from(BUDGET_MIB)) as u32
}

pub fn routes() -> Router<State> {
    Router::new()
        .route("/s/{token}", axum::routing::any(download))
        .route("/s/{token}/download", axum::routing::any(download))
        .route("/s/{token}/download/{*name}", axum::routing::any(download))
}

fn text(code: StatusCode, msg: &'static str) -> Response {
    let mut r = (code, msg).into_response();
    let h = r.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert("x-robots-tag", HeaderValue::from_static("noindex, nofollow"));
    r
}

const NOT_FOUND: &str = "This link doesn't exist or was removed.\n";

/// Who is downloading: the peer, or behind a trusted proxy the address it
/// last added to X-Forwarded-For (as the console's sign-in reads it), so
/// limits fall on the client, not on the proxy everyone shares.
pub fn client_ip(state: &State, peer: SocketAddr, headers: &HeaderMap) -> IpAddr {
    let ip = peer.ip();
    if crate::util::ip_in_list(ip, &state.config.web.trusted_proxies) {
        if let Some(last) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()).and_then(|x| x.split(',').next_back()).and_then(|s| s.trim().parse().ok()) {
            return last;
        }
    }
    ip
}

async fn download(AxState(state): AxState<State>, ConnectInfo(peer): ConnectInfo<SocketAddr>, Path(params): Path<HashMap<String, String>>, req: Request<Body>) -> Response {
    let method = req.method().clone();
    if method != Method::GET && method != Method::HEAD {
        let mut r = text(StatusCode::METHOD_NOT_ALLOWED, "Links can only be downloaded.\n");
        r.headers_mut().insert(header::ALLOW, HeaderValue::from_static("GET, HEAD"));
        return r;
    }
    let s = state.settings().dav.clone();
    if !s.enabled || !s.public_links {
        return text(StatusCode::NOT_FOUND, NOT_FOUND);
    }
    let ip = client_ip(&state, peer, req.headers());
    let sec = state.settings().security.clone();
    let allowed = crate::util::ip_in_list(ip, &sec.allowlist);
    if !allowed && state.limiter.is_banned(ip) {
        return text(StatusCode::TOO_MANY_REQUESTS, "Too many attempts; try again later.\n");
    }
    let token = params.get("token").map(String::as_str).unwrap_or("");
    let found = if valid_token(token) { state.db.dav_link_by_hash(&token_hash(token)).await } else { Ok(None) };
    let link = match found {
        Ok(Some(l)) => l,
        Ok(None) => {
            // Guessing tokens counts against the address like a bad password.
            if !allowed {
                state.limiter.fail(ip, sec.max_auth_failures, sec.auth_failure_window_secs, sec.ban_secs);
            }
            return text(StatusCode::NOT_FOUND, NOT_FOUND);
        }
        Err(e) => {
            tracing::warn!("dav link lookup: {e:#}");
            return text(StatusCode::INTERNAL_SERVER_ERROR, "Something went wrong; try again later.\n");
        }
    };
    if link.expires_at <= now() {
        return text(StatusCode::GONE, "This link has expired.\n");
    }
    match serve(&state, &link, req.headers(), method == Method::HEAD, ip).await {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!("dav link {}: {e:#}", link.id);
            text(StatusCode::INTERNAL_SERVER_ERROR, "Something went wrong; try again later.\n")
        }
    }
}

/// Whether the owner may still share: active, its mail account (if any)
/// enabled, and not zero-access.
async fn owner_ok(state: &State, link: &Link) -> Result<bool> {
    let Some(p) = state.db.dav_principal_by_id(link.principal_id).await? else { return Ok(false) };
    if !p.active {
        return Ok(false);
    }
    if let Some(a) = p.account_id {
        if !state.db.get_account(a).await?.is_some_and(|a| a.active) {
            return Ok(false);
        }
    }
    Ok(state.db.dav_za_account(p.id).await?.is_none())
}

async fn serve(state: &State, link: &Link, h: &HeaderMap, head: bool, ip: IpAddr) -> Result<Response> {
    if !owner_ok(state, link).await? {
        return Ok(text(StatusCode::NOT_FOUND, NOT_FOUND));
    }
    let Some(n) = state.db.dav_link_file(link.principal_id, link.resource_id).await? else {
        // The file was deleted: so is the link.
        let _ = state.db.dav_link_delete(link.principal_id, link.id).await;
        return Ok(text(StatusCode::NOT_FOUND, NOT_FOUND));
    };
    let len = n.size.max(0) as u64;
    let modified = chrono::DateTime::from_timestamp(n.updated_at, 0).map(|d| d.format("%a, %d %b %Y %H:%M:%S GMT").to_string()).unwrap_or_default();
    let header = |name: &str| h.get(name).and_then(|v| v.to_str().ok());
    let not_modified = match header("if-none-match") {
        Some(m) => m.split(',').any(|x| x.trim().trim_start_matches("W/") == n.etag || x.trim() == "*"),
        None => super::not_modified_since(h, n.updated_at),
    };
    let mut r = if not_modified {
        super::empty(StatusCode::NOT_MODIFIED)
    } else {
        // If-Range: the range only while the file is still the one asked about.
        let range_ok = header("if-range").is_none_or(|v| v.trim() == n.etag || (!modified.is_empty() && v.trim() == modified));
        let range = if range_ok { byte_range(header("range"), len) } else { Ranged::Whole };
        if range == Ranged::Unsatisfiable {
            let mut r = text(StatusCode::RANGE_NOT_SATISFIABLE, "That part of the file doesn't exist.\n");
            r.headers_mut().insert(header::CONTENT_RANGE, HeaderValue::from_str(&format!("bytes */{len}"))?);
            r.headers_mut().insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
            return Ok(r);
        }
        let (status, first, last) = match range {
            Ranged::Part(a, b) => (StatusCode::PARTIAL_CONTENT, a, b),
            _ => (StatusCode::OK, 0, len.saturating_sub(1)),
        };
        let size = if len == 0 { 0 } else { last - first + 1 };
        let mut r = if head || len == 0 {
            Response::new(Body::empty())
        } else {
            let Some(slot) = Slot::take(ip) else { return Ok(text(StatusCode::TOO_MANY_REQUESTS, "Too many downloads at once from here; try again shortly.\n")) };
            let permit = match tokio::time::timeout(BUDGET_WAIT, budget().clone().acquire_many_owned(budget_units(len))).await {
                Ok(Ok(p)) => p,
                _ => {
                    let mut r = text(StatusCode::SERVICE_UNAVAILABLE, "The server is busy; try again shortly.\n");
                    r.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from_static("30"));
                    return Ok(r);
                }
            };
            let data = Bytes::from(read_blob(state, &n).await?);
            if data.len() as u64 != len {
                anyhow::bail!("stored size {} differs from the object's {}", len, data.len());
            }
            let part = data.slice(first as usize..=last as usize);
            drop(data);
            Response::new(chunked(part, (permit, slot)))
        };
        *r.status_mut() = status;
        let hd = r.headers_mut();
        hd.insert(header::CONTENT_LENGTH, HeaderValue::from(size));
        if status == StatusCode::PARTIAL_CONTENT {
            hd.insert(header::CONTENT_RANGE, HeaderValue::from_str(&format!("bytes {first}-{last}/{len}"))?);
        }
        let ctype = super::base_type(&n.ctype);
        let ctype = if ctype.is_empty() || ctype.len() > 127 || !ctype.bytes().all(|c| c.is_ascii_graphic() && c != b'"') {
            mime_guess::from_path(n.name()).first_raw().unwrap_or("application/octet-stream")
        } else {
            ctype
        };
        hd.insert(header::CONTENT_TYPE, HeaderValue::from_str(ctype).unwrap_or(HeaderValue::from_static("application/octet-stream")));
        // Always a download, never shown in the server's origin.
        hd.insert(header::CONTENT_DISPOSITION, HeaderValue::from_str(&content_disposition(n.name())).unwrap_or(HeaderValue::from_static("attachment")));
        r
    };
    let hd = r.headers_mut();
    hd.insert(header::ETAG, HeaderValue::from_str(&n.etag).unwrap_or(HeaderValue::from_static("\"\"")));
    if let Ok(v) = HeaderValue::from_str(&modified) {
        hd.insert(header::LAST_MODIFIED, v);
    }
    hd.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    // A revoked or expired link stops working everywhere at once.
    hd.insert(header::CACHE_CONTROL, HeaderValue::from_static("private, no-store"));
    hd.insert("content-security-policy", HeaderValue::from_static("sandbox; default-src 'none'"));
    hd.insert("x-robots-tag", HeaderValue::from_static("noindex, nofollow"));
    Ok(r)
}

/// `data` sent in pieces, holding `hold` (its share of the memory budget
/// and its address's slot) until the last is sent or the client goes.
fn chunked<T: Send + Sync + 'static>(data: Bytes, hold: T) -> Body {
    let pieces = data.len().div_ceil(CHUNK);
    Body::from_stream(futures::stream::iter((0..pieces).map(move |i| {
        let _held = &hold;
        Ok::<_, std::convert::Infallible>(data.slice(i * CHUNK..((i + 1) * CHUNK).min(data.len())))
    })))
}

#[cfg(test)]
#[path = "links_tests.rs"]
mod tests;
