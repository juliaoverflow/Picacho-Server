//! OAuth 2.0 resource server.
//!
//! This server issues no tokens of its own. Apps get access tokens from the
//! identity provider configured under `auth.oidc` (for example Pinal
//! Accounts) by asking for this server's resource identifier (RFC 8707);
//! the provider signs them as JWTs (RFC 9068), and we verify them here
//! against its JWKS: signature, issuer, audience and expiry. The token's
//! `sub` picks the account through the same `issuer|sub` link single
//! sign-on uses, and its scopes decide what each protocol may do.
//!
//! Provider scopes are capability-based (`mail.read`, `mail.send`, …); they
//! are translated into this server's per-protocol scopes by [`map_scopes`].
pub mod endpoints;
pub mod open_clients;

use crate::auth::Principal;
use crate::settings::OidcSettings;
use crate::state::State;
use crate::util::now;
use axum::http::{header, HeaderValue};
use axum::response::Response;
use base64::Engine;
use dashmap::DashMap;
use serde_json::Value;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

/// Marks a scope set as coming from an outside authorization server, so
/// local-only privileges (app passwords, export, Sieve via `imap`) aren't
/// implied by it.
pub const EXTERNAL: &str = "@external";

/// Capability scopes advertised in the protected-resource metadata.
pub const SCOPES: [&str; 10] = [
    "mail.metadata",
    "mail.read",
    "mail.compose",
    "mail.send",
    "mail.labels",
    "mail.settings",
    "contacts.read",
    "contacts.write",
    "calendar.read",
    "calendar.write",
];

/// Scopes for files (WebDAV, JMAP FileNode), of the same kind. Apps ask for
/// all the metadata lists, and a provider may refuse a sign-in over one it
/// doesn't know, so these are named only where files are asked for.
pub const FILE_SCOPES: [&str; 3] = ["files.read", "files.write", "files.share"];

const MAX_TOKEN: usize = 8192;

pub const WELL_KNOWN: &str = "/.well-known/oauth-protected-resource";

/// A compact JWS: three base64url segments, a JSON header first.
pub fn looks_like_jwt(t: &str) -> bool {
    t.len() <= MAX_TOKEN
        && t.starts_with("eyJ")
        && t.split('.').count() == 3
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
}

/// Translate provider scopes into this server's scopes. The provider's own
/// scopes are kept too, for the REST API, which checks them directly.
///
/// - `mail.read` → read-only IMAP and JMAP
/// - `mail.read` + `mail.labels` + `mail.compose` → full IMAP and JMAP (a mail app)
/// - `mail.send` → SMTP submission
/// - `mail.settings` → Sieve filters and account settings (forwarding, vacation)
/// - `calendar.*` → CalDAV, `contacts.*` → CardDAV, `files.*` → WebDAV files;
///   each without mail → JMAP for that data alone (`auth::Reach`)
/// - `files.share` → links to files and sharing folders, next to `files.read` or `files.write`
pub fn map_scopes(raw: &str) -> String {
    let have: Vec<&str> = raw.split_whitespace().collect();
    let has = |s: &str| have.contains(&s);
    let mut out: Vec<&str> = vec![EXTERNAL];
    out.extend(have.iter().filter(|s| SCOPES.contains(s) || FILE_SCOPES.contains(s)).copied());
    if has("mail.read") {
        if has("mail.labels") && has("mail.compose") {
            out.extend(["imap", "jmap"]);
        } else {
            out.extend(["imap:read", "jmap:read"]);
        }
    }
    if has("mail.send") {
        out.push("smtp");
    }
    if has("mail.settings") {
        out.extend(["sieve", "account"]);
    }
    if has("calendar.write") {
        out.push("caldav");
    } else if has("calendar.read") {
        out.push("caldav:read");
    }
    if has("contacts.write") {
        out.push("carddav");
    } else if has("contacts.read") {
        out.push("carddav:read");
    }
    if has("files.write") {
        out.push("files");
    } else if has("files.read") {
        out.push("files:read");
    }
    if has("files.share") {
        out.push("files:share");
    }
    out.join(" ")
}

#[derive(Clone)]
pub(crate) struct Jwk {
    kid: Option<String>,
    kty: String,
    alg: Option<String>,
    crv: Option<String>,
    n: Vec<u8>,
    e: Vec<u8>,
    x: Vec<u8>,
    y: Vec<u8>,
}

impl Jwk {
    pub(crate) fn read(k: &Value) -> Jwk {
        let s = |f: &str| k.get(f).and_then(|x| x.as_str()).map(String::from);
        let bin = |f: &str| s(f).and_then(|x| b64(&x).ok()).unwrap_or_default();
        Jwk {
            kid: s("kid"),
            kty: s("kty").unwrap_or_default(),
            alg: s("alg"),
            crv: s("crv"),
            n: bin("n"),
            e: bin("e"),
            x: bin("x"),
            y: bin("y"),
        }
    }
}

struct KeySet {
    keys: Vec<Jwk>,
    fetched: Instant,
}

fn jwks_cache() -> &'static DashMap<String, KeySet> {
    static C: OnceLock<DashMap<String, KeySet>> = OnceLock::new();
    C.get_or_init(DashMap::new)
}

/// Verified tokens, keyed by SHA-256 of the token: (account id, scopes,
/// exp, the DPoP key it's bound to).
type Verified = (i64, String, i64, Option<String>);
fn token_cache() -> &'static DashMap<String, Verified> {
    static C: OnceLock<DashMap<String, Verified>> = OnceLock::new();
    C.get_or_init(DashMap::new)
}

fn b64(s: &str) -> Result<Vec<u8>, String> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s.trim_end_matches('='))
        .map_err(|_| "Malformed token.".to_string())
}

async fn fetch_jwks(issuer: &str) -> Result<Vec<Jwk>, String> {
    let d = crate::oidc::discover(issuer).await?;
    let uri = d.jwks_uri.ok_or("The provider publishes no jwks_uri.")?;
    let r = crate::oidc::http()
        .get(&uri)
        .send()
        .await
        .map_err(|e| format!("Couldn't reach {uri}: {e}"))?;
    if !r.status().is_success() {
        return Err(format!("{uri} answered HTTP {}", r.status()));
    }
    let v: Value = r.json().await.map_err(|e| format!("Invalid JWKS: {e}"))?;
    let keys = v
        .get("keys")
        .and_then(|k| k.as_array())
        .ok_or("JWKS has no keys")?
        .iter()
        .filter(|k| k["use"].as_str().is_none_or(|u| u == "sig"))
        .map(Jwk::read)
        .collect();
    Ok(keys)
}

/// The provider's keys, refetched hourly, or sooner (at most every 30 s)
/// when a token names a key we haven't seen, so key rotation just works.
async fn keys_for(issuer: &str, kid: Option<&str>) -> Result<Vec<Jwk>, String> {
    let fresh = |ks: &KeySet| ks.fetched.elapsed() < Duration::from_secs(3600);
    let known =
        |ks: &KeySet| kid.is_none_or(|k| ks.keys.iter().any(|j| j.kid.as_deref() == Some(k)));
    if let Some(ks) = jwks_cache().get(issuer) {
        if fresh(&ks) && (known(&ks) || ks.fetched.elapsed() < Duration::from_secs(30)) {
            return Ok(ks.keys.clone());
        }
    }
    let keys = fetch_jwks(issuer).await?;
    jwks_cache().insert(
        issuer.to_string(),
        KeySet {
            keys: keys.clone(),
            fetched: Instant::now(),
        },
    );
    Ok(keys)
}

pub(crate) fn verify_sig(alg: &str, k: &Jwk, msg: &[u8], sig: &[u8]) -> bool {
    use ring::signature as sg;
    if k.alg.as_deref().is_some_and(|a| a != alg) {
        return false;
    }
    match (alg, k.kty.as_str()) {
        ("RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512", "RSA") => {
            let params: &sg::RsaParameters = match alg {
                "RS256" => &sg::RSA_PKCS1_2048_8192_SHA256,
                "RS384" => &sg::RSA_PKCS1_2048_8192_SHA384,
                "RS512" => &sg::RSA_PKCS1_2048_8192_SHA512,
                "PS256" => &sg::RSA_PSS_2048_8192_SHA256,
                "PS384" => &sg::RSA_PSS_2048_8192_SHA384,
                _ => &sg::RSA_PSS_2048_8192_SHA512,
            };
            sg::RsaPublicKeyComponents { n: &k.n, e: &k.e }
                .verify(params, msg, sig)
                .is_ok()
        }
        ("ES256" | "ES384", "EC") => {
            let (params, crv): (&sg::EcdsaVerificationAlgorithm, &str) = if alg == "ES256" {
                (&sg::ECDSA_P256_SHA256_FIXED, "P-256")
            } else {
                (&sg::ECDSA_P384_SHA384_FIXED, "P-384")
            };
            if k.crv.as_deref() != Some(crv) {
                return false;
            }
            let mut point = vec![4u8];
            point.extend_from_slice(&k.x);
            point.extend_from_slice(&k.y);
            sg::UnparsedPublicKey::new(params, point)
                .verify(msg, sig)
                .is_ok()
        }
        ("EdDSA" | "Ed25519", "OKP") if k.crv.as_deref() == Some("Ed25519") => {
            sg::UnparsedPublicKey::new(&sg::ED25519, &k.x)
                .verify(msg, sig)
                .is_ok()
        }
        _ => false,
    }
}

/// Claims of a verified access token.
#[derive(Debug, Clone)]
pub struct Claims {
    pub sub: String,
    pub scope: String,
    pub exp: i64,
    pub client_id: Option<String>,
    /// The endpoints it's for (`endpoints`), when not the whole server.
    pub endpoints: Vec<&'static str>,
    /// The whole verified payload (groups and contact-detail claims).
    pub raw: Value,
}

/// Whether CNSA 1.0/2.0 allow a token signature (`[crypto] cnsa`): ECDSA
/// on P-384 with SHA-384, or RSA of at least 3072 bits with SHA-384/512.
fn cnsa_signature(alg: &str, k: &Jwk) -> bool {
    match alg {
        "ES384" => k.crv.as_deref() == Some("P-384"),
        "RS384" | "RS512" | "PS384" | "PS512" => {
            let n = k.n.iter().skip_while(|b| **b == 0).count();
            n * 8 >= 3072
        }
        _ => false,
    }
}

/// Verify a JWT access token for this resource.
pub async fn verify(cfg: &OidcSettings, token: &str) -> Result<Claims, String> {
    verify_with(cfg, token, false, None).await
}

/// `verify`; `cnsa`: only signatures CNSA approves (`cnsa_signature`).
/// `own`: the endpoints taken as audiences too (`endpoints`).
pub async fn verify_with(cfg: &OidcSettings, token: &str, cnsa: bool, own: Option<&endpoints::Own>) -> Result<Claims, String> {
    let issuer = cfg.issuer.trim().trim_end_matches('/');
    let resource = cfg.resource.trim();
    if issuer.is_empty() || resource.is_empty() {
        return Err("Access tokens aren't configured.".into());
    }
    let mut parts = token.split('.');
    let (Some(h), Some(p), Some(sig)) = (parts.next(), parts.next(), parts.next()) else {
        return Err("Malformed token.".into());
    };
    let header: Value = serde_json::from_slice(&b64(h)?).map_err(|_| "Malformed token.")?;
    let alg = header.get("alg").and_then(|v| v.as_str()).unwrap_or("");
    if alg.is_empty() || alg == "none" || alg.starts_with("HS") {
        return Err("Unsupported token algorithm.".into());
    }
    if let Some(typ) = header.get("typ").and_then(|v| v.as_str()) {
        // RFC 9068 access tokens; plain JWT is fine, ID tokens are not.
        if !matches!(
            typ.to_ascii_lowercase().as_str(),
            "at+jwt" | "application/at+jwt" | "jwt"
        ) {
            return Err("Not an access token.".into());
        }
    }
    let kid = header.get("kid").and_then(|v| v.as_str());
    let sig = b64(sig)?;
    let signed = &token[..h.len() + 1 + p.len()];
    let keys = keys_for(issuer, kid).await?;
    let candidates: Vec<&Jwk> = keys.iter().filter(|k| kid.is_none() || k.kid.as_deref() == kid).collect();
    if cnsa && !candidates.is_empty() && !candidates.iter().any(|k| cnsa_signature(alg, k)) {
        return Err("This server only accepts tokens signed with ES384, or RSA-3072 or larger with SHA-384/512 ([crypto] cnsa).".into());
    }
    let ok = candidates.iter().filter(|k| !cnsa || cnsa_signature(alg, k)).any(|k| verify_sig(alg, k, signed.as_bytes(), &sig));
    if !ok {
        return Err("Bad token signature.".into());
    }
    let c: Value = serde_json::from_slice(&b64(p)?).map_err(|_| "Malformed token.")?;
    let s = |k: &str| c.get(k).and_then(|v| v.as_str());
    if s("iss").map(|i| i.trim_end_matches('/')) != Some(issuer) {
        return Err("Token from another issuer.".into());
    }
    let audiences: Vec<&str> = match c.get("aud") {
        Some(Value::String(a)) => vec![a],
        Some(Value::Array(a)) => a.iter().filter_map(|x| x.as_str()).collect(),
        _ => vec![],
    };
    let whole = audiences.iter().any(|a| a.trim_end_matches('/') == resource.trim_end_matches('/'));
    let endpoints = own.filter(|_| !whole).map(|o| endpoints::named(o, &audiences)).unwrap_or_default();
    if !whole && endpoints.is_empty() {
        return Err("Token is for another resource.".into());
    }
    let t = now();
    let exp = c
        .get("exp")
        .and_then(|v| v.as_i64())
        .ok_or("Token has no expiry.")?;
    if exp + 30 < t {
        return Err("Token expired.".into());
    }
    if c.get("nbf")
        .and_then(|v| v.as_i64())
        .is_some_and(|n| n > t + 30)
    {
        return Err("Token not valid yet.".into());
    }
    let sub = s("sub")
        .filter(|x| !x.is_empty())
        .ok_or("Token has no subject.")?
        .to_string();
    let scope = match c.get("scope").or(c.get("scp")) {
        Some(Value::String(x)) => x.clone(),
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(|x| x.as_str())
            .collect::<Vec<_>>()
            .join(" "),
        _ => String::new(),
    };
    let client_id = s("client_id").or(s("azp")).map(String::from);
    Ok(Claims {
        sub,
        scope,
        exp,
        client_id,
        endpoints,
        raw: c,
    })
}

/// The account and scopes for a provider access token, if valid.
pub async fn principal(state: &State, token: &str) -> Option<Principal> {
    let cfg = state.settings().auth.oidc.clone();
    if !cfg.access_tokens || !looks_like_jwt(token) {
        return None;
    }
    // With what decides the audience and the scopes, so a change there counts
    // at once.
    let own = endpoints::own(state);
    let (origin, host) = own.as_ref().map_or(("", ""), |o| (o.origin.as_str(), o.host.as_deref().unwrap_or("")));
    let key = crate::util::sha256_hex(format!("{token}\n{}\n{origin}\n{host}", cfg.resource).as_bytes());
    let t = now();
    let cached = token_cache().get(&key).map(|c| c.clone());
    let (account_id, scopes, jkt) = match cached {
        Some((id, scopes, exp, jkt)) if exp + 30 >= t => (id, scopes, jkt),
        _ => {
            let claims = match verify_with(&cfg, token, state.config.crypto.cnsa, own.as_ref()).await {
                Ok(c) => c,
                Err(e) => {
                    tracing::debug!("access token refused: {e}");
                    return None;
                }
            };
            let link = format!("{}|{}", cfg.issuer.trim().trim_end_matches('/'), claims.sub);
            let account = state.db.account_by_oidc(&link).await.ok()??;
            let mut scopes = if open_clients::on(state) { open_clients::map_scopes(&claims.scope) } else { map_scopes(&claims.scope) };
            for mark in &claims.endpoints {
                scopes.push_str(&format!(" {mark}"));
            }
            // Tokens rarely carry groups or profile claims; when they do, keep the
            // directory current (absent claims change nothing). Most apps' tokens
            // may carry a filtered groups claim, so they only add. Clients listed
            // in token_groups_clients get the full claim, like sign-in: their
            // groups replace the provider's and empty values clear.
            let trusted = claims.client_id.as_ref().is_some_and(|c| cfg.token_groups_clients.iter().any(|t| t.trim() == c));
            let groups = if cfg.groups_claim.is_empty() { None } else { crate::directory::claim_groups(claims.raw.get(&cfg.groups_claim)).filter(|g| trusted || !g.is_empty()) };
            let details: std::collections::BTreeMap<_, _> = crate::directory::extract(&claims.raw, &cfg.profile_claims).into_iter().filter(|(_, v)| v.as_ref().is_some_and(|v| trusted || !v.is_empty())).collect();
            // What it says is as old as it is (0: of no known age).
            let issued = claims.raw.get("iat").and_then(Value::as_f64).map_or(0, |i| (i as i64).clamp(0, t));
            if trusted {
                // Same as a sign-in: replaces the identity provider's groups.
                crate::directory::sync(state, account.id, "oidc", groups.as_deref(), &details, issued).await;
            } else {
                if let Some(g) = groups.as_deref().filter(|g| !g.is_empty()) {
                    if let Err(e) = state.db.add_account_groups(account.id, "oidc", g, issued).await {
                        tracing::warn!("directory groups from token for account {}: {e:#}", account.id);
                    }
                }
                if !details.is_empty() {
                    crate::directory::sync(state, account.id, "oidc", None, &details, issued).await;
                }
            }
            if token_cache().len() > 50_000 {
                token_cache().retain(|_, v| v.2 + 30 >= t);
            }
            let jkt = claims.raw["cnf"]["jkt"].as_str().map(String::from);
            token_cache().insert(key, (account.id, scopes.clone(), claims.exp, jkt.clone()));
            (account.id, scopes, jkt)
        }
    };
    if !crate::dpop::binds(jkt.as_deref()) {
        tracing::debug!("access token refused: not sent as it's bound (DPoP)");
        return None;
    }
    // The account is re-read every time, so disabling it takes effect at once.
    let account = state.db.get_account(account_id).await.ok()??;
    account.active.then_some(Principal {
        account,
        scopes,
        external: true,
    })
}

/// RFC 9728 protected-resource metadata, when access tokens are on.
pub fn metadata(state: &State) -> Option<Value> {
    let o = state.settings().auth.oidc.clone();
    if !o.access_tokens {
        return None;
    }
    Some(serde_json::json!({
        "resource": o.resource.trim(),
        "authorization_servers": [o.issuer.trim().trim_end_matches('/')],
        "scopes_supported": SCOPES,
        "bearer_methods_supported": ["header"],
        "dpop_signing_alg_values_supported": crate::dpop::ALGS,
        "resource_name": state.settings().branding.name.clone().unwrap_or_else(|| "Picacho Server".into()),
    }))
}

/// The same for one endpoint, when `path` is one's (`endpoints`).
pub fn endpoint_metadata(state: &State, base: &str, path: &str) -> Option<Value> {
    let (resource, scopes) = endpoints::describe(state, base, path)?;
    let mut m = metadata(state)?;
    m["resource"] = resource.into();
    m["scopes_supported"] = scopes.into();
    Some(m)
}

/// The path of the resource identifier, which its metadata's address ends
/// with (RFC 9728 §3.1); empty when it has none.
pub fn path(state: &State) -> String {
    let u = url::Url::parse(state.settings().auth.oidc.resource.trim());
    u.ok().filter(|u| !u.cannot_be_a_base()).map(|u| u.path().trim_end_matches('/').to_string()).unwrap_or_default()
}

/// Where `metadata` is served, on the server reached at `base`.
pub fn metadata_url(state: &State, base: &str) -> Option<String> {
    state.settings().auth.oidc.access_tokens.then(|| format!("{base}{WELL_KNOWN}{}", path(state)))
}

/// Offers the provider's tokens next to the Basic challenge `r` has, when
/// they're accepted (RFC 9728 §5.1). In a field line of its own: older apps
/// read the first one only. For `files`, with the scopes they take.
pub fn offer(state: &State, base: &str, error: Option<&str>, files: bool, r: &mut Response) {
    if !state.settings().auth.oidc.access_tokens {
        return;
    }
    let mut c = challenge(state, base, error);
    if files {
        c.push_str(&format!(", scope=\"{}\"", FILE_SCOPES.join(" ")));
    }
    if let Ok(v) = HeaderValue::from_str(&c) {
        r.headers_mut().append(header::WWW_AUTHENTICATE, v);
    }
}

/// `WWW-Authenticate` for a 401 on a bearer-capable endpoint.
pub fn challenge(state: &State, base: &str, error: Option<&str>) -> String {
    let mut v = String::from("Bearer");
    if let Some(u) = metadata_url(state, base) {
        v.push_str(&format!(" resource_metadata=\"{u}\""));
    }
    if let Some(e) = error {
        v.push_str(&format!(
            "{}error=\"{e}\"",
            if v.len() > 6 { ", " } else { " " }
        ));
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scopes() {
        let m = map_scopes("openid mail.read");
        assert!(m.contains("imap:read") && m.contains("jmap:read") && !m.contains("smtp"));
        let m = map_scopes("mail.read mail.labels mail.compose mail.send");
        let has = |s: &str| m.split(' ').any(|x| x == s);
        assert!(has("imap") && has("jmap") && has("smtp") && has(EXTERNAL) && has("mail.send"));
        assert!(!has("sieve") && !has("account"));
        let m = map_scopes("calendar.read contacts.write mail.settings");
        let has = |s: &str| m.split(' ').any(|x| x == s);
        assert!(has("caldav:read") && has("carddav") && has("sieve") && has("account"));
        assert!(!has("files") && !has("files:read"));
        assert!(map_scopes("files.read").ends_with(" files:read") && map_scopes("files.read files.write").ends_with(" files"));
        // They're the provider's to give, not a token's own words.
        assert!(!map_scopes("files dav files:share").contains("files"));
        assert!(map_scopes("files.read files.share").ends_with(" files:read files:share"));
        assert!(!map_scopes("files.read files.write").contains("share"));
        assert!(!looks_like_jwt("pmk_abc"));
        assert!(looks_like_jwt("eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln"));
    }

    #[test]
    fn cnsa_token_signatures() {
        let jwk = |kty: &str, crv: Option<&str>, n_bytes: usize| Jwk {
            kid: None,
            kty: kty.into(),
            alg: None,
            crv: crv.map(String::from),
            n: [vec![0u8], vec![0xC5; n_bytes]].concat(),
            e: vec![1, 0, 1],
            x: vec![],
            y: vec![],
        };
        assert!(cnsa_signature("ES384", &jwk("EC", Some("P-384"), 0)));
        assert!(!cnsa_signature("ES384", &jwk("EC", Some("P-256"), 0)));
        assert!(!cnsa_signature("ES256", &jwk("EC", Some("P-256"), 0)));
        assert!(!cnsa_signature("EdDSA", &jwk("OKP", Some("Ed25519"), 0)));
        // RSA from 3072 bits (a leading zero byte doesn't count), SHA-384/512 only.
        assert!(cnsa_signature("PS384", &jwk("RSA", None, 384)));
        assert!(cnsa_signature("RS512", &jwk("RSA", None, 512)));
        assert!(!cnsa_signature("RS384", &jwk("RSA", None, 256)));
        assert!(!cnsa_signature("RS256", &jwk("RSA", None, 384)));
    }
}
