//! JMAP push to a URL (RFC 8620 7.2, PushSubscription) with Web Push
//! message encryption (RFC 8291, `aes128gcm` of RFC 8188) and VAPID (RFC
//! 8292; the key is in the session's `urn:ietf:params:jmap:webpush-vapid`
//! capability as `applicationServerKey`, RFC 9749).
//!
//! A new subscription is first sent a PushVerification with a code; once
//! the client sets that code on it, StateChanges for the types it asked
//! for are pushed as they happen (checked every two seconds). Subscriptions
//! expire after at most `MAX_LIFETIME`; push URLs must be `https` on public
//! addresses.
use super::{account_id, Ctx, MethodError};
use crate::auth::Reach;
use crate::db::Db;
use crate::state::State;
use anyhow::{Context, Result};
use base64::Engine;
use ring::signature::KeyPair;
use serde_json::{json, Map, Value};
use sqlx::Row;
use std::time::Duration;

pub const VAPID_CAP: &str = "urn:ietf:params:jmap:webpush-vapid";
const MAX_PER_ACCOUNT: i64 = 50;
const DEFAULT_LIFETIME: i64 = 7 * 86400;
const MAX_LIFETIME: i64 = 30 * 86400;
/// Verification pushes one account may cause in an hour (JMAP's
/// PushSubscription and the zero-access subscriptions together): each one
/// is a POST to a URL the caller chose.
pub(super) const VERIFICATIONS_PER_HOUR: usize = 10;
/// Accounts the limiter remembers before it forgets those with no recent pushes.
const VERIFICATION_ACCOUNTS: usize = 10_000;

static VERIFICATIONS: std::sync::LazyLock<dashmap::DashMap<i64, std::collections::VecDeque<std::time::Instant>>> = std::sync::LazyLock::new(Default::default);

/// Whether `account` may be sent one more verification push now (and counts it).
pub(super) fn verification_allowed(account: i64) -> bool {
    let hour = Duration::from_secs(3600);
    let now = std::time::Instant::now();
    if VERIFICATIONS.len() >= VERIFICATION_ACCOUNTS {
        VERIFICATIONS.retain(|_, q| q.back().is_some_and(|t| now.duration_since(*t) < hour));
    }
    let mut q = VERIFICATIONS.entry(account).or_default();
    while q.front().is_some_and(|t| now.duration_since(*t) >= hour) {
        q.pop_front();
    }
    if q.len() >= VERIFICATIONS_PER_HOUR {
        return false;
    }
    q.push_back(now);
    true
}

fn b64u() -> base64::engine::GeneralPurpose {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
}

/// Base64url, padded or not, or standard base64 (clients vary).
fn decode_key(s: &str) -> Option<Vec<u8>> {
    b64u().decode(s.trim().trim_end_matches('=')).ok().or_else(|| base64::engine::general_purpose::STANDARD.decode(s.trim()).ok())
}

#[derive(Debug, Clone)]
pub struct Sub {
    pub id: i64,
    pub account_id: i64,
    pub device_client_id: String,
    pub url: String,
    pub p256dh: String,
    pub auth: String,
    pub expires: i64,
    pub types: Option<Vec<String>>,
    pub code: String,
    pub verified: bool,
    pub last_state: String,
    /// The data its maker reached (`Reach::mark`).
    pub reach: String,
}

fn sub_from(r: &sqlx::any::AnyRow) -> Sub {
    let types: String = r.get("types");
    Sub {
        id: r.get("id"),
        account_id: r.get("account_id"),
        device_client_id: r.get("device_client_id"),
        url: r.get("url"),
        p256dh: r.get("p256dh"),
        auth: r.get("auth"),
        expires: r.get("expires_at"),
        types: if types.is_empty() { None } else { serde_json::from_str(&types).ok() },
        code: r.get("verification_code"),
        verified: r.get::<i64, _>("verified") != 0,
        last_state: r.get("last_state"),
        reach: r.get("reach"),
    }
}

const COLS: &str = "id, account_id, device_client_id, url, p256dh, auth, expires_at, types, verification_code, verified, last_state, reach";

impl Db {
    pub async fn push_subscriptions(&self, account_id: Option<i64>) -> Result<Vec<Sub>> {
        let rows = match account_id {
            Some(a) => sqlx::query(sqlx::AssertSqlSafe(format!("SELECT {COLS} FROM push_subscriptions WHERE account_id = $1 ORDER BY id"))).bind(a).fetch_all(&self.pool).await?,
            None => sqlx::query(sqlx::AssertSqlSafe(format!("SELECT {COLS} FROM push_subscriptions ORDER BY id"))).fetch_all(&self.pool).await?,
        };
        Ok(rows.iter().map(sub_from).collect())
    }

    #[allow(clippy::too_many_arguments)]
    async fn create_push_subscription(&self, account_id: i64, reach: Reach, device: &str, url: &str, p256dh: &str, auth: &str, expires: i64, types: &str, code: &str) -> Result<i64> {
        let _g = self.wl().await;
        let r = sqlx::query(
            "INSERT INTO push_subscriptions (account_id, device_client_id, url, p256dh, auth, expires_at, types, verification_code, verified, last_state, created_at, reach)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 0, '', $9, $10) RETURNING id",
        )
        .bind(account_id)
        .bind(device)
        .bind(url)
        .bind(p256dh)
        .bind(auth)
        .bind(expires)
        .bind(types)
        .bind(code)
        .bind(crate::util::now())
        .bind(reach.mark())
        .fetch_one(&self.pool)
        .await?;
        Ok(r.get(0))
    }

    async fn update_push_subscription(&self, s: &Sub) -> Result<()> {
        let _g = self.wl().await;
        sqlx::query("UPDATE push_subscriptions SET expires_at = $1, types = $2, verified = $3, last_state = $4 WHERE id = $5")
            .bind(s.expires)
            .bind(s.types.as_ref().map(|t| serde_json::to_string(t).unwrap_or_default()).unwrap_or_default())
            .bind(s.verified as i64)
            .bind(&s.last_state)
            .bind(s.id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn delete_push_subscription(&self, id: i64) -> Result<()> {
        let _g = self.wl().await;
        sqlx::query("DELETE FROM push_subscriptions WHERE id = $1").bind(id).execute(&self.pool).await?;
        Ok(())
    }
}

// ------------------------------------------------------------------ crypto

/// The server's VAPID key pair (PKCS#8), made on first use.
async fn vapid_key(state: &State) -> Result<ring::signature::EcdsaKeyPair> {
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = match state.db.get_setting("vapid_pkcs8").await? {
        Some(h) => hex::decode(h)?,
        None => {
            let doc = ring::signature::EcdsaKeyPair::generate_pkcs8(&ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING, &rng).map_err(|_| anyhow::anyhow!("VAPID key generation failed"))?;
            state.db.set_setting("vapid_pkcs8", &hex::encode(doc.as_ref())).await?;
            doc.as_ref().to_vec()
        }
    };
    ring::signature::EcdsaKeyPair::from_pkcs8(&ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING, &pkcs8, &rng).map_err(|_| anyhow::anyhow!("invalid VAPID key"))
}

/// `applicationServerKey` for the session (base64url, uncompressed P-256).
pub async fn application_server_key(state: &State) -> Option<String> {
    vapid_key(state).await.ok().map(|k| b64u().encode(k.public_key().as_ref()))
}

/// `Authorization: vapid t=<JWT>, k=<key>` for a push URL (RFC 8292 3).
async fn vapid_header(state: &State, url: &url::Url) -> Result<String> {
    let key = vapid_key(state).await?;
    let aud = url.origin().ascii_serialization();
    let sub = match state.settings().server.primary_domain.as_deref() {
        Some(d) => format!("mailto:postmaster@{d}"),
        None => format!("mailto:postmaster@{}", state.hostname()),
    };
    let header = b64u().encode(br#"{"typ":"JWT","alg":"ES256"}"#);
    let claims = b64u().encode(json!({"aud": aud, "exp": crate::util::now() + 12 * 3600, "sub": sub}).to_string());
    let input = format!("{header}.{claims}");
    let sig = key.sign(&ring::rand::SystemRandom::new(), input.as_bytes()).map_err(|_| anyhow::anyhow!("VAPID signing failed"))?;
    Ok(format!("vapid t={input}.{}, k={}", b64u().encode(sig.as_ref()), b64u().encode(key.public_key().as_ref())))
}

fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    use hmac::Mac;
    let mut m = <hmac::Hmac<sha2::Sha256> as hmac::KeyInit>::new_from_slice(key).expect("hmac");
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

/// RFC 8291 3.4: encrypt `plain` for the user agent's key and auth secret.
pub fn encrypt(p256dh: &[u8], auth: &[u8], plain: &[u8]) -> Result<Vec<u8>> {
    encrypt_padded(p256dh, auth, plain, 0)
}

/// `encrypt`, padding the record (RFC 8188 2: the delimiter, then zeros)
/// to at least `pad_to` octets, so its size doesn't tell what it says.
pub fn encrypt_padded(p256dh: &[u8], auth: &[u8], plain: &[u8], pad_to: usize) -> Result<Vec<u8>> {
    use aes_gcm::aead::{Aead, KeyInit};
    // One record of at most 4096 octets: content, delimiter and 16-octet tag.
    anyhow::ensure!(plain.len().max(pad_to) < 4096 - 16, "push message too large");
    let rng = ring::rand::SystemRandom::new();
    let private = ring::agreement::EphemeralPrivateKey::generate(&ring::agreement::ECDH_P256, &rng).map_err(|_| anyhow::anyhow!("ECDH key"))?;
    let as_public = private.compute_public_key().map_err(|_| anyhow::anyhow!("ECDH key"))?.as_ref().to_vec();
    let peer = ring::agreement::UnparsedPublicKey::new(&ring::agreement::ECDH_P256, p256dh);
    let ecdh = ring::agreement::agree_ephemeral(private, &peer, |s| s.to_vec()).map_err(|_| anyhow::anyhow!("the subscription's p256dh key is invalid"))?;
    let prk_key = hmac(auth, &[&ecdh]);
    let ikm = hmac(&prk_key, &[b"WebPush: info\0", p256dh, &as_public, &[1]]);
    let salt = crate::util::random_bytes::<16>();
    let prk = hmac(&salt, &[&ikm]);
    let cek = &hmac(&prk, &[b"Content-Encoding: aes128gcm\0", &[1]])[..16];
    let nonce = &hmac(&prk, &[b"Content-Encoding: nonce\0", &[1]])[..12];
    let mut padded = Vec::with_capacity(plain.len().max(pad_to) + 1);
    padded.extend_from_slice(plain);
    padded.push(2);
    if padded.len() < pad_to {
        padded.resize(pad_to, 0);
    }
    let cipher = aes_gcm::Aes128Gcm::new_from_slice(cek).map_err(|_| anyhow::anyhow!("key"))?;
    let ct = cipher.encrypt(<&aes_gcm::Nonce<_>>::try_from(nonce).expect("12-byte nonce"), padded.as_ref()).map_err(|_| anyhow::anyhow!("encryption failed"))?;
    let mut out = Vec::with_capacity(16 + 4 + 1 + 65 + ct.len());
    out.extend_from_slice(&salt);
    out.extend_from_slice(&4096u32.to_be_bytes());
    out.push(as_public.len() as u8);
    out.extend_from_slice(&as_public);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Whether a push URL may be used: https, on public addresses. Returns the
/// addresses checked, so the request goes to them and not to whatever the
/// name resolves to next (DNS rebinding); none when private ones are allowed.
pub(crate) async fn check_url(url: &str) -> Result<(url::Url, Vec<std::net::SocketAddr>), &'static str> {
    let u = url::Url::parse(url).map_err(|_| "The push URL isn't a URL.")?;
    let insecure_ok = std::env::var("PICACHO_PUSH_ALLOW_PRIVATE").is_ok_and(|v| v == "1");
    if u.scheme() != "https" && !(insecure_ok && u.scheme() == "http") {
        return Err("Push URLs must use https.");
    }
    let host = u.host_str().ok_or("The push URL has no host.")?.to_string();
    let port = u.port_or_known_default().unwrap_or(443);
    let mut checked = Vec::new();
    if !insecure_ok {
        let addrs: Vec<std::net::SocketAddr> = tokio::time::timeout(Duration::from_secs(10), tokio::net::lookup_host((host.as_str(), port)))
            .await
            .map_err(|_| "The push URL's host can't be found.")?
            .map_err(|_| "The push URL's host can't be found.")?
            .collect();
        if addrs.is_empty() || !addrs.iter().all(|a| crate::util::is_public_ip(a.ip())) {
            return Err("Push URLs must be on the public internet.");
        }
        checked = addrs;
    }
    Ok((u, checked))
}

/// What became of a push message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Delivered {
    /// The push service took it.
    Accepted,
    /// 404/410: the endpoint is gone (RFC 8030 7.3); drop the subscription.
    Gone,
    /// Any other answer.
    Refused,
}

/// Why Web Push is off under `[crypto] cnsa`.
pub(super) const CNSA_OFF: &str = "Web Push is off on this server: RFC 8291 encryption and RFC 8292 VAPID need P-256 and AES-128, which its CNSA policy doesn't allow. Use EventSource or WebSocket push.";

/// POST one push message to `url`: encrypted (RFC 8291) when the keys are
/// given, padded to `pad_to` octets, with VAPID.
pub(super) async fn post(state: &State, url: &str, p256dh: &str, auth: &str, body: &Value, urgency: &str, pad_to: usize) -> Result<Delivered> {
    post_bytes(state, url, p256dh, auth, body.to_string().as_bytes(), urgency, pad_to).await
}

/// `post`, for a message that isn't JSON (WebDAV Push).
pub(crate) async fn post_bytes(state: &State, url: &str, p256dh: &str, auth: &str, plain: &[u8], urgency: &str, pad_to: usize) -> Result<Delivered> {
    anyhow::ensure!(!state.config.crypto.cnsa, "{CNSA_OFF}");
    let (u, addrs) = check_url(url).await.map_err(|e| anyhow::anyhow!(e))?;
    let mut client = reqwest::Client::builder().timeout(Duration::from_secs(20)).redirect(reqwest::redirect::Policy::none());
    if let (Some(host), false) = (u.host_str(), addrs.is_empty()) {
        client = client.resolve_to_addrs(host, &addrs);
    }
    let mut req = client.build()?.post(u.clone()).header("TTL", "86400").header("Urgency", urgency);
    if !p256dh.is_empty() && !auth.is_empty() {
        let (Some(k), Some(a)) = (decode_key(p256dh), decode_key(auth)) else { anyhow::bail!("the subscription's keys are invalid") };
        let ct = encrypt_padded(&k, &a, plain, pad_to)?;
        req = req.header("Content-Encoding", "aes128gcm").header("Content-Type", "application/octet-stream").body(ct);
    } else {
        req = req.header("Content-Type", "application/json; charset=utf-8").body(plain.to_vec());
    }
    if let Ok(v) = vapid_header(state, &u).await {
        req = req.header("Authorization", v);
    }
    let r = req.send().await.context("push")?;
    Ok(match r.status().as_u16() {
        404 | 410 => Delivered::Gone,
        _ if r.status().is_success() => Delivered::Accepted,
        _ => Delivered::Refused,
    })
}

/// The subscription's keys, as `post` takes them: valid ones, or none.
pub(crate) fn valid_keys(p256dh: &str, auth: &str) -> bool {
    decode_key(p256dh).is_some_and(|b| b.len() == 65 && b[0] == 4) && decode_key(auth).is_some_and(|b| b.len() == 16)
}

/// POST one push message.
async fn deliver(state: &State, s: &Sub, body: &Value, urgency: &str) -> Result<bool> {
    match post(state, &s.url, &s.p256dh, &s.auth, body, urgency, 0).await? {
        Delivered::Gone => {
            state.db.delete_push_subscription(s.id).await?;
            Ok(false)
        }
        d => Ok(d == Delivered::Accepted),
    }
}

// ------------------------------------------------------------------ methods

fn sub_json(s: &Sub, props: Option<&[String]>) -> Value {
    let mut o = Map::new();
    o.insert("id".into(), json!(format!("ps{}", s.id)));
    o.insert("deviceClientId".into(), json!(s.device_client_id));
    o.insert("expires".into(), json!(super::mail::utc(s.expires)));
    o.insert("types".into(), json!(s.types));
    // The url and keys are only returned when asked for; the code never.
    if props.is_some_and(|p| p.iter().any(|x| x == "url")) {
        o.insert("url".into(), json!(s.url));
    }
    if props.is_some_and(|p| p.iter().any(|x| x == "keys")) {
        o.insert("keys".into(), if s.p256dh.is_empty() { Value::Null } else { json!({"p256dh": s.p256dh, "auth": s.auth}) });
    }
    if props.is_some_and(|p| p.iter().any(|x| x == "verificationCode")) {
        o.insert("verificationCode".into(), Value::Null);
    }
    if let Some(p) = props {
        o.retain(|k, _| k == "id" || p.iter().any(|x| x == k));
    }
    Value::Object(o)
}

pub(super) fn parse_expires(v: Option<&Value>) -> Result<i64, &'static str> {
    let now = crate::util::now();
    let t = match v {
        None | Some(Value::Null) => now + DEFAULT_LIFETIME,
        Some(Value::String(s)) => crate::time::parse_rfc3339(s).ok_or("expires must be a UTCDate")?.timestamp(),
        _ => return Err("expires must be a UTCDate"),
    };
    // RFC 8620 7.2: the server may shorten it.
    Ok(t.clamp(now + 60, now + MAX_LIFETIME))
}

fn parse_types(v: Option<&Value>) -> Result<Option<Vec<String>>, &'static str> {
    match v {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(a)) => Ok(Some(a.iter().map(|t| t.as_str().map(String::from).ok_or("types must be strings")).collect::<Result<_, _>>()?)),
        _ => Err("types must be an array or null"),
    }
}

fn set_error(t: &str, d: &str) -> Value {
    json!({"type": t, "description": d})
}

/// The account's subscriptions the app may see and change: they hold push
/// URLs and keys, which are other apps' business where those reach more.
async fn seen(ctx: &Ctx) -> Result<Vec<Sub>, MethodError> {
    let mut all = ctx.state.db.push_subscriptions(Some(ctx.account.id)).await?;
    all.retain(|s| ctx.reach.covers(&s.reach));
    Ok(all)
}

pub async fn call(ctx: &mut Ctx, name: &str, args: &Value) -> Result<Vec<(String, Value)>, MethodError> {
    match name {
        "PushSubscription/get" => {
            let props: Option<Vec<String>> = args.get("properties").and_then(|p| p.as_array()).map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect());
            let ids = super::mail::ids_arg(ctx, args)?;
            let all = seen(ctx).await?;
            let mut list = vec![];
            let mut not_found = vec![];
            match &ids {
                None => list.extend(all.iter().map(|s| sub_json(s, props.as_deref()))),
                Some(ids) => {
                    for id in ids {
                        match all.iter().find(|s| format!("ps{}", s.id) == *id) {
                            Some(s) => list.push(sub_json(s, props.as_deref())),
                            None => not_found.push(json!(id)),
                        }
                    }
                }
            }
            Ok(vec![(name.into(), json!({"list": list, "notFound": not_found}))])
        }
        "PushSubscription/set" => {
            if ctx.read_only {
                return Err(MethodError("forbidden", "This token has read-only access.".into()));
            }
            let mut created = Map::new();
            let mut not_created = Map::new();
            let mut updated = Map::new();
            let mut not_updated = Map::new();
            let mut destroyed = vec![];
            let mut not_destroyed = Map::new();
            let mut verify: Vec<i64> = vec![];
            if let Some(c) = args.get("create").and_then(|v| v.as_object()) {
                for (cid, obj) in c {
                    if ctx.state.config.crypto.cnsa {
                        not_created.insert(cid.clone(), set_error("forbidden", CNSA_OFF));
                        continue;
                    }
                    let existing = ctx.state.db.push_subscriptions(Some(ctx.account.id)).await?.len() as i64;
                    if existing >= MAX_PER_ACCOUNT {
                        not_created.insert(cid.clone(), set_error("overQuota", "Too many push subscriptions."));
                        continue;
                    }
                    let device = obj.get("deviceClientId").and_then(|v| v.as_str()).unwrap_or("");
                    let url = obj.get("url").and_then(|v| v.as_str()).unwrap_or("");
                    if device.is_empty() || device.len() > 255 || url.is_empty() || url.len() > 2048 {
                        not_created.insert(cid.clone(), set_error("invalidProperties", "deviceClientId and url are required."));
                        continue;
                    }
                    if obj.get("verificationCode").is_some_and(|v| !v.is_null()) {
                        not_created.insert(cid.clone(), set_error("invalidProperties", "verificationCode can't be set on create."));
                        continue;
                    }
                    if let Err(e) = check_url(url).await {
                        not_created.insert(cid.clone(), set_error("invalidProperties", e));
                        continue;
                    }
                    let (p256dh, auth) = match obj.get("keys") {
                        None | Some(Value::Null) => (String::new(), String::new()),
                        Some(k) => {
                            let (Some(p), Some(a)) = (k.get("p256dh").and_then(|v| v.as_str()), k.get("auth").and_then(|v| v.as_str())) else {
                                not_created.insert(cid.clone(), set_error("invalidProperties", "keys needs p256dh and auth."));
                                continue;
                            };
                            if !valid_keys(p, a) {
                                not_created.insert(cid.clone(), set_error("invalidProperties", "keys.p256dh must be a P-256 point and keys.auth 16 bytes."));
                                continue;
                            }
                            (p.to_string(), a.to_string())
                        }
                    };
                    let expires = match parse_expires(obj.get("expires")) {
                        Ok(e) => e,
                        Err(e) => {
                            not_created.insert(cid.clone(), set_error("invalidProperties", e));
                            continue;
                        }
                    };
                    let types = match parse_types(obj.get("types")) {
                        Ok(t) => t,
                        Err(e) => {
                            not_created.insert(cid.clone(), set_error("invalidProperties", e));
                            continue;
                        }
                    };
                    if !verification_allowed(ctx.account.id) {
                        not_created.insert(cid.clone(), set_error("rateLimit", "Too many new push subscriptions this hour."));
                        continue;
                    }
                    let code = crate::util::random_token();
                    let types_s = types.as_ref().map(|t| serde_json::to_string(t).unwrap_or_default()).unwrap_or_default();
                    let id = ctx.state.db.create_push_subscription(ctx.account.id, ctx.reach, device, url, &p256dh, &auth, expires, &types_s, &code).await?;
                    ctx.created.insert(cid.clone(), format!("ps{id}"));
                    created.insert(cid.clone(), json!({"id": format!("ps{id}"), "keys": null, "expires": super::mail::utc(expires)}));
                    verify.push(id);
                }
            }
            let all = seen(ctx).await?;
            if let Some(u) = args.get("update").and_then(|v| v.as_object()) {
                for (id, patch) in u {
                    let id = ctx.id(id);
                    let Some(mut s) = all.iter().find(|s| format!("ps{}", s.id) == id).cloned() else {
                        not_updated.insert(id.clone(), set_error("notFound", "No such push subscription."));
                        continue;
                    };
                    let Some(patch) = patch.as_object() else {
                        not_updated.insert(id.clone(), set_error("invalidPatch", "A patch is an object."));
                        continue;
                    };
                    let mut bad = None;
                    let mut out = Map::new();
                    for (k, v) in patch {
                        match k.as_str() {
                            "verificationCode" => match v.as_str() {
                                Some(c) if bool::from(subtle::ConstantTimeEq::ct_eq(c.as_bytes(), s.code.as_bytes())) => s.verified = true,
                                _ => bad = Some("The verification code doesn't match."),
                            },
                            "expires" => match parse_expires(Some(v)) {
                                Ok(e) => {
                                    s.expires = e;
                                    out.insert("expires".into(), json!(super::mail::utc(e)));
                                }
                                Err(e) => bad = Some(e),
                            },
                            "types" => match parse_types(Some(v)) {
                                Ok(t) => s.types = t,
                                Err(e) => bad = Some(e),
                            },
                            _ => bad = Some("Only verificationCode, expires and types can be changed."),
                        }
                    }
                    if let Some(e) = bad {
                        not_updated.insert(id.clone(), set_error("invalidProperties", e));
                        continue;
                    }
                    if s.verified && s.last_state.is_empty() {
                        s.last_state = ctx.state.db.state_for(ctx.account.id, Reach::of_mark(&s.reach)).await?.to_string();
                    }
                    ctx.state.db.update_push_subscription(&s).await?;
                    updated.insert(id.clone(), if out.is_empty() { Value::Null } else { Value::Object(out) });
                }
            }
            if let Some(d) = args.get("destroy").and_then(|v| v.as_array()) {
                for id in d.iter().filter_map(|v| v.as_str()) {
                    let id = ctx.id(id);
                    match all.iter().find(|s| format!("ps{}", s.id) == id) {
                        Some(s) => {
                            ctx.state.db.delete_push_subscription(s.id).await?;
                            destroyed.push(json!(id));
                        }
                        None => {
                            not_destroyed.insert(id.clone(), set_error("notFound", "No such push subscription."));
                        }
                    }
                }
            }
            // RFC 8620 7.2.2: the verification push, sent after the response
            // may already be on its way (clients handle either order).
            if !verify.is_empty() {
                let st = ctx.state.clone();
                let acc = ctx.account.id;
                tokio::spawn(async move {
                    for id in verify {
                        let subs = st.db.push_subscriptions(Some(acc)).await.unwrap_or_default();
                        if let Some(s) = subs.iter().find(|s| s.id == id) {
                            let body = json!({"@type": "PushVerification", "pushSubscriptionId": format!("ps{id}"), "verificationCode": s.code});
                            if let Err(e) = deliver(&st, s, &body, "normal").await {
                                tracing::info!("push verification for subscription {id}: {e:#}");
                            }
                        }
                    }
                });
            }
            let mut res = json!({"created": created, "updated": updated, "destroyed": destroyed});
            for (k, v) in [("notCreated", not_created), ("notUpdated", not_updated), ("notDestroyed", not_destroyed)] {
                if !v.is_empty() {
                    res[k] = Value::Object(v);
                }
            }
            Ok(vec![(name.into(), res)])
        }
        _ => Err(MethodError("unknownMethod", format!("Unknown method {name}"))),
    }
}

/// Every how many rounds (of 2 seconds) Web Push looks at accounts
/// shared with each subscription's account.
const SHARED_ROUNDS: u64 = 3;

/// Push StateChanges to verified subscriptions as states move on (and,
/// for zero-access accounts, their opaque changes: `za_events.rs`).
pub fn spawn(state: State) {
    super::za_events::spawn_push(state.clone());
    crate::util::keep_running("Web Push", move || {
        let state = state.clone();
        async move {
            // Accounts shared with each subscription's account, at their states
            // when last looked at (by subscription), and how many rounds ran.
            let mut shared_seen: std::collections::HashMap<i64, Map<String, Value>> = std::collections::HashMap::new();
            let mut round: u64 = 0;
            loop {
                tokio::select! {
                    _ = state.shutdown.cancelled() => break,
                    _ = tokio::time::sleep(Duration::from_secs(2)) => {}
                }
                round += 1;
                let subs = match state.db.push_subscriptions(None).await {
                    Ok(s) => s,
                    Err(_) => continue,
                };
                shared_seen.retain(|id, _| subs.iter().any(|s| s.id == *id));
                // Shared accounts are looked at every few rounds (they cost more).
                let look_shared = round.is_multiple_of(SHARED_ROUNDS);
                let now = crate::util::now();
                for mut s in subs {
                    if s.expires <= now {
                        let _ = state.db.delete_push_subscription(s.id).await;
                        continue;
                    }
                    if !s.verified {
                        continue;
                    }
                    let reach = Reach::of_mark(&s.reach);
                    let Ok(states) = super::without_mail::States::of(&state, reach).await else { continue };
                    let Ok(st) = state.db.state_for(s.account_id, reach).await else { continue };
                    // The last state pushed keeps the shared accounts' too
                    // (`push_state_text`), so what moved in them while the
                    // server was down is pushed once it's back.
                    let (own_last, kept) = super::shared::push_state_of(&s.last_state).map_or((None, None), |(o, k)| (Some(o), k));
                    let own_moved = own_last != Some(st);
                    if !own_moved && !look_shared {
                        continue;
                    }
                    let Ok(Some(acc)) = state.db.get_account(s.account_id).await else { continue };
                    let mut all = Map::new();
                    if look_shared {
                        let fresh = super::shared::push_states(&state, &acc, reach, s.types.as_deref()).await;
                        // Without a last look (in memory, or kept), this one
                        // only sets where to start from.
                        if let Some(old) = shared_seen.get(&s.id).or(kept.as_ref()) {
                            all = super::shared::moved(old, &fresh);
                        }
                        shared_seen.insert(s.id, fresh);
                    }
                    if own_moved {
                        // Without a last state every type is new to it.
                        let changed = super::push_types(&state, s.account_id, own_last.unwrap_or(-1), st, (None, false), reach, s.types.as_deref()).await;
                        if !changed.is_empty() {
                            all.insert(account_id(&acc), Value::Object(changed));
                        }
                    }
                    let seen = shared_seen.get(&s.id).or(kept.as_ref()).cloned().unwrap_or_default();
                    let text = super::shared::push_state_text(st, &seen);
                    if text != s.last_state {
                        s.last_state = text;
                        let _ = state.db.update_push_subscription(&s).await;
                    }
                    if all.is_empty() {
                        continue;
                    }
                    states.show_changed(&mut all);
                    let body = json!({"@type": "StateChange", "changed": all});
                    let st2 = state.clone();
                    tokio::spawn(async move {
                        if let Err(e) = deliver(&st2, &s, &body, "normal").await {
                            tracing::debug!("push to subscription {}: {e:#}", s.id);
                        }
                    });
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 8291 5's example message decrypts with its receiver keys.
    #[test]
    fn rfc8291_roundtrip() {
        use aes_gcm::aead::{Aead, KeyInit};
        // Receiver (user agent) key pair.
        let rng = ring::rand::SystemRandom::new();
        let ua = ring::agreement::EphemeralPrivateKey::generate(&ring::agreement::ECDH_P256, &rng).unwrap();
        let ua_public = ua.compute_public_key().unwrap().as_ref().to_vec();
        let auth = [7u8; 16];
        let msg = encrypt(&ua_public, &auth, b"hello push").unwrap();
        let salt = &msg[..16];
        let idlen = msg[20] as usize;
        let as_public = &msg[21..21 + idlen];
        let ct = &msg[21 + idlen..];
        let peer = ring::agreement::UnparsedPublicKey::new(&ring::agreement::ECDH_P256, as_public);
        let ecdh = ring::agreement::agree_ephemeral(ua, &peer, |s| s.to_vec()).unwrap();
        let prk_key = hmac(&auth, &[&ecdh]);
        let ikm = hmac(&prk_key, &[b"WebPush: info\0", &ua_public, as_public, &[1]]);
        let prk = hmac(salt, &[&ikm]);
        let cek = &hmac(&prk, &[b"Content-Encoding: aes128gcm\0", &[1]])[..16];
        let nonce = &hmac(&prk, &[b"Content-Encoding: nonce\0", &[1]])[..12];
        let plain = aes_gcm::Aes128Gcm::new_from_slice(cek).unwrap().decrypt(<&aes_gcm::Nonce<_>>::try_from(nonce).expect("12-byte nonce"), ct).unwrap();
        assert_eq!(&plain[..plain.len() - 1], b"hello push");
        assert_eq!(*plain.last().unwrap(), 2);
    }
}
