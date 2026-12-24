//! DPoP-bound access tokens (RFC 9449) at the HTTP routes: `Authorization:
//! DPoP <token>` with a proof, signed by the key the identity provider
//! bound the token to (`cnf.jkt`), in the `DPoP` header.
//!
//! The proof is checked before routing ([`layer`]); the handlers then see
//! the token as `Bearer`, and `resource::principal` asks [`binds`] whether
//! the token is that proof's. The proof travels as a task-local, not a
//! header, so a client can't claim one. A bound token without a proof is
//! refused everywhere (§7.2), IMAP and SMTP included: SASL has no place
//! for one.
//!
//! With `auth.oidc.dpop_nonce` a proof must carry a nonce from here (§8,
//! §9): a MAC of the time under a key the servers on one database share, so
//! nothing is kept about the ones given out. Only the request's own proof
//! is asked: what is already open (event streams, WebSockets) stays so.
use crate::state::State;
use axum::body::Body;
use axum::http::{header, HeaderMap, HeaderValue, Request, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use base64::Engine;
use dashmap::DashMap;
use serde_json::Value;
use std::future::Future;
use std::sync::{Arc, LazyLock, OnceLock};

/// Algorithms proofs may be signed with, as advertised (RFC 9728 §2).
pub const ALGS: [&str; 6] = ["ES256", "ES384", "EdDSA", "PS256", "PS384", "RS256"];
/// How far a proof's `iat` may be from now: clocks differ, and §11.1 wants
/// it short.
const WINDOW: i64 = 300;
const MAX_PROOF: usize = 8192;
/// How long, in seconds, one nonce is given out. It's taken for as long
/// again, while answers offer the next.
const NONCE_PERIOD: i64 = 300;
const NONCE_HEADER: &str = "dpop-nonce";

/// A checked proof: its key's thumbprint and its `jti`, used up by the
/// first token it is found to go with.
pub struct Proof {
    jkt: String,
    id: String,
    nonce: Option<String>,
    fresh: OnceLock<bool>,
}

tokio::task_local! {
    static CURRENT: Option<Arc<Proof>>;
}

/// The proof this request came with.
pub fn current() -> Option<Arc<Proof>> {
    CURRENT.try_with(Clone::clone).ok().flatten()
}

/// Runs `f` as part of a request that came with `proof`.
pub async fn with<F: Future>(proof: Option<Arc<Proof>>, f: F) -> F::Output {
    CURRENT.scope(proof, f).await
}

/// Proofs used, by key and `jti` (§11.1), until they'd be too old anyway.
static USED: LazyLock<DashMap<String, i64>> = LazyLock::new(DashMap::new);

fn first_use(id: &str) -> bool {
    let now = crate::util::now();
    if USED.len() > 50_000 {
        USED.retain(|_, until| *until >= now);
    }
    match USED.entry(id.to_string()) {
        dashmap::Entry::Occupied(_) => false,
        dashmap::Entry::Vacant(e) => {
            e.insert(now + 2 * WINDOW);
            true
        }
    }
}

/// Whether a token bound to `jkt` (or to no key) may be used by this
/// request: bound ones with their key's proof, others without any (§7.1).
pub fn binds(jkt: Option<&str>) -> bool {
    match (jkt, current()) {
        (None, None) => true,
        (Some(jkt), Some(p)) => p.jkt == jkt && *p.fresh.get_or_init(|| first_use(&p.id)),
        _ => false,
    }
}

fn b64(s: &str) -> Option<Vec<u8>> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(s).ok()
}

fn sha256(data: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(ring::digest::digest(&ring::digest::SHA256, data))
}

/// A public JWK's thumbprint (RFC 7638).
fn thumbprint(jwk: &Value) -> Option<String> {
    let f = |k: &str| jwk[k].as_str().filter(|v| v.len() <= 2048 && v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));
    let text = match f("kty")? {
        "EC" => format!(r#"{{"crv":"{}","kty":"EC","x":"{}","y":"{}"}}"#, f("crv")?, f("x")?, f("y")?),
        "OKP" => format!(r#"{{"crv":"{}","kty":"OKP","x":"{}"}}"#, f("crv")?, f("x")?),
        "RSA" => format!(r#"{{"e":"{}","kty":"RSA","n":"{}"}}"#, f("e")?, f("n")?),
        _ => return None,
    };
    Some(sha256(text.as_bytes()))
}

/// A path as compared (RFC 3986 §6.2.2): escapes of unreserved characters
/// undone, the others in capitals.
fn path(p: &str) -> String {
    let b = p.as_bytes();
    let mut out = String::with_capacity(p.len());
    let mut i = 0;
    while i < b.len() {
        let hex = (b[i] == b'%').then(|| p.get(i + 1..i + 3)).flatten().and_then(|h| u8::from_str_radix(h, 16).ok());
        match hex {
            Some(c) => {
                if c.is_ascii_alphanumeric() || b"-._~".contains(&c) {
                    out.push(c as char);
                } else {
                    out.push_str(&format!("%{c:02X}"));
                }
                i += 3;
            }
            None if b[i].is_ascii() && b[i] > b' ' => {
                out.push(b[i] as char);
                i += 1;
            }
            None => {
                out.push_str(&format!("%{:02X}", b[i]));
                i += 1;
            }
        }
    }
    out
}

/// Whether `htu` is this request's address (§4.3): one of `bases` and its path.
fn addressed(htu: &str, bases: &[String], request: &str) -> bool {
    let Ok(u) = url::Url::parse(htu) else { return false };
    bases.iter().filter_map(|b| url::Url::parse(b).ok()).any(|b| {
        // A proxy may end TLS without telling us: https where we know http is fine.
        let scheme = match u.scheme() {
            "https" | "wss" => true,
            "http" | "ws" => b.scheme() == "http",
            _ => false,
        };
        let prefix = b.path().trim_end_matches('/');
        scheme && u.host_str() == b.host_str() && u.port() == b.port() && path(u.path()) == path(&format!("{prefix}{request}"))
    })
}

/// Where apps reach this server: the address it's configured with, else
/// what the request says.
fn bases(state: &State, headers: &HeaderMap) -> Vec<String> {
    let mut out = vec![crate::jmap::base_url(state, headers)];
    if state.config.web.public_url.is_some() {
        // DNS records and autoconfiguration name the host itself.
        let port = state.config.web.listen.first().map(|a| a.port()).unwrap_or(443);
        out.push(format!("https://{}", state.hostname()));
        out.push(format!("https://{}:{port}", state.hostname()));
    }
    out
}

/// Checks a proof (§4.3) for `method` at `request` (a path) with `token`.
fn check(proof: &str, method: &str, bases: &[String], request: &str, token: &str) -> Result<Proof, &'static str> {
    if proof.len() > MAX_PROOF {
        return Err("too long");
    }
    let mut parts = proof.split('.');
    let (Some(h), Some(p), Some(s), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else { return Err("not a JWT") };
    let json = |t: &str| b64(t).and_then(|b| serde_json::from_slice::<Value>(&b).ok());
    let (Some(head), Some(claims), Some(sig)) = (json(h), json(p), b64(s)) else { return Err("not a JWT") };
    if !head["typ"].as_str().is_some_and(|t| t.eq_ignore_ascii_case("dpop+jwt")) {
        return Err("typ isn't dpop+jwt");
    }
    let alg = head["alg"].as_str().unwrap_or_default();
    if !ALGS.contains(&alg) {
        return Err("unsupported algorithm");
    }
    let jwk = &head["jwk"];
    if ["d", "p", "q", "k"].iter().any(|k| jwk.get(*k).is_some()) {
        return Err("jwk holds a private key");
    }
    let jkt = thumbprint(jwk).ok_or("no usable jwk")?;
    if !crate::resource::verify_sig(alg, &crate::resource::Jwk::read(jwk), &proof.as_bytes()[..h.len() + 1 + p.len()], &sig) {
        return Err("bad signature");
    }
    if claims["htm"].as_str() != Some(method) {
        return Err("htm is another method");
    }
    if !claims["htu"].as_str().is_some_and(|u| addressed(u, bases, request)) {
        return Err("htu is another address");
    }
    if !claims["iat"].as_f64().is_some_and(|t| (t - crate::util::now() as f64).abs() <= WINDOW as f64) {
        return Err("iat is too far from now");
    }
    if claims["ath"].as_str() != Some(&sha256(token.as_bytes())) {
        return Err("ath is another token's");
    }
    let jti = claims["jti"].as_str().filter(|j| !j.is_empty()).ok_or("no jti")?;
    let id = sha256(format!("{jkt}.{jti}").as_bytes());
    Ok(Proof { jkt, id, nonce: claims["nonce"].as_str().map(String::from), fresh: OnceLock::new() })
}

/// The key nonces are made with, kept in the database.
async fn nonce_key(state: &State) -> anyhow::Result<&ring::hmac::Key> {
    state
        .dpop_nonce_key
        .get_or_try_init(|| async {
            let kept = state.db.setting_or("dpop_nonce_secret", &hex::encode(crate::util::random_bytes::<48>())).await?;
            Ok(ring::hmac::Key::new(ring::hmac::HMAC_SHA384, &hex::decode(kept)?))
        })
        .await
}

fn nonce_text(period: i64) -> [u8; 18] {
    let mut t = *b"dpop-nonce\0\0\0\0\0\0\0\0";
    t[10..].copy_from_slice(&period.to_be_bytes());
    t
}

fn nonce_at(key: &ring::hmac::Key, now: i64) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(ring::hmac::sign(key, &nonce_text(now / NONCE_PERIOD)))
}

/// Whether `nonce` is taken at `now`, and if so whether it's the last
/// period's. The next period's comes from a server whose clock is ahead.
fn nonce_taken(key: &ring::hmac::Key, nonce: &str, now: i64) -> Option<bool> {
    let given = b64(nonce)?;
    // `verify` compares in constant time.
    let of = |period| ring::hmac::verify(key, &nonce_text(period), &given).is_ok();
    let period = now / NONCE_PERIOD;
    if of(period) || of(period + 1) {
        return Some(false);
    }
    of(period - 1).then_some(true)
}

/// Gives the client the nonce for its next proof. A cached one would be
/// stale (§8.2).
fn offer_nonce(h: &mut HeaderMap, key: &ring::hmac::Key) {
    if let Ok(v) = HeaderValue::try_from(nonce_at(key, crate::util::now())) {
        h.insert(NONCE_HEADER, v);
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
}

/// A 401 for a proof that can't be taken. Apps on other sites get to read
/// it, as they do the answers of the routes they may call.
fn refuse(error: &'static str, why: &str, nonces: Option<&ring::hmac::Key>) -> Response {
    let body = serde_json::json!({"error": error, "error_description": why});
    let mut r = (StatusCode::UNAUTHORIZED, axum::Json(body)).into_response();
    let h = r.headers_mut();
    h.insert(header::WWW_AUTHENTICATE, challenge(Some(error)));
    crate::jmap::rest::readable_anywhere(h);
    if let Some(k) = nonces {
        offer_nonce(h, k);
    }
    r
}

fn challenge(error: Option<&str>) -> HeaderValue {
    let error = error.map(|e| format!("error=\"{e}\", ")).unwrap_or_default();
    HeaderValue::from_str(&format!("DPoP {error}algs=\"{}\"", ALGS.join(" "))).unwrap_or(HeaderValue::from_static("DPoP"))
}

/// Checks the proof of a request signed in with `DPoP` and offers the
/// scheme wherever `Bearer` is offered (§7.1).
pub async fn layer(axum::extract::State(state): axum::extract::State<State>, mut req: Request<Body>, next: Next) -> Response {
    let token = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split_once(' '))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("dpop"))
        .map(|(_, t)| t.trim().to_string());
    let settings = state.settings();
    let oidc = &settings.auth.oidc;
    let nonces = if oidc.access_tokens && oidc.dpop_nonce {
        match nonce_key(&state).await {
            Ok(k) => Some(k),
            Err(e) => {
                tracing::error!("DPoP nonces: {e:#}");
                if token.is_some() {
                    return StatusCode::SERVICE_UNAVAILABLE.into_response();
                }
                None
            }
        }
    } else {
        None
    };
    let mut renew = false;
    let proof = match &token {
        None => None,
        Some(token) => {
            let checked = {
                let mut given = req.headers().get_all("dpop").iter();
                match (given.next().and_then(|v| v.to_str().ok()), given.next()) {
                    (Some(p), None) => check(p, req.method().as_str(), &bases(&state, req.headers()), req.uri().path(), token),
                    _ => Err("there must be one DPoP header"),
                }
            };
            match checked.and_then(|p| Ok((p, HeaderValue::from_str(&format!("Bearer {token}")).map_err(|_| "malformed token")?))) {
                Ok((p, bearer)) => {
                    if let Some(k) = nonces {
                        match p.nonce.as_deref().and_then(|n| nonce_taken(k, n, crate::util::now())) {
                            Some(old) => renew = old,
                            None => return refuse("use_dpop_nonce", "The proof needs this server's nonce", Some(k)),
                        }
                    }
                    req.headers_mut().insert(header::AUTHORIZATION, bearer);
                    Some(Arc::new(p))
                }
                Err(why) => {
                    tracing::debug!("DPoP proof refused: {why}");
                    return refuse("invalid_dpop_proof", why, nonces);
                }
            }
        }
    };
    let mut r = with(proof, next.run(req)).await;
    if r.status() == StatusCode::UNAUTHORIZED {
        let bearer = r.headers().get_all(header::WWW_AUTHENTICATE).iter().any(|v| v.as_bytes().starts_with(b"Bearer"));
        if token.is_some() || (bearer && oidc.access_tokens) {
            r.headers_mut().append(header::WWW_AUTHENTICATE, challenge(token.map(|_| "invalid_token")));
            renew = true;
        }
    }
    if let Some(k) = nonces.filter(|_| renew) {
        offer_nonce(r.headers_mut(), k);
    }
    r
}

#[cfg(test)]
#[path = "dpop_tests.rs"]
mod dpop_tests;
