//! OpenID Connect sign-in to the web console (relying party).
//!
//! Authorization-code flow with PKCE (S256), `state` and `nonce`. The ID
//! token comes straight from the token endpoint over verified TLS, which
//! OIDC Core 3.1.3.7 accepts in place of a signature check; its issuer,
//! audience, expiry and nonce are still verified. Identities are linked to
//! accounts by `issuer|sub`, so a later email change at the provider doesn't
//! move the person to another mailbox.
use crate::db::Account;
use crate::settings::OidcSettings;
use crate::state::State;
use crate::util::{now, random_token};
use base64::Engine;
use dashmap::DashMap;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct Discovery {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub userinfo_endpoint: Option<String>,
    pub end_session_endpoint: Option<String>,
    pub jwks_uri: Option<String>,
    pub basic_auth: bool,
}

/// A sign-in in progress (between redirect and callback).
pub struct Pending {
    pub nonce: String,
    pub verifier: String,
    pub redirect_uri: String,
    pub next: String,
    pub created: Instant,
    /// Setup data when this sign-in completes first-run setup.
    pub setup: Option<Value>,
    /// The OIDC settings used (setup supplies them before they're saved).
    pub cfg: OidcSettings,
}

#[derive(Debug, Clone)]
pub struct Identity {
    /// "issuer|sub"
    pub key: String,
    pub email: Option<String>,
    pub email_verified: Option<bool>,
    pub name: Option<String>,
    pub groups: Vec<String>,
    /// Whether the groups claim was there at all (absent: stored groups are kept).
    pub groups_present: bool,
    /// Local part for group-domain addresses (`local_part_claim`).
    pub local_part: Option<String>,
    /// Contact details from mapped claims (see `crate::directory::extract`).
    pub details: std::collections::BTreeMap<String, Option<Vec<String>>>,
}

fn pending() -> &'static DashMap<String, Pending> {
    static P: OnceLock<DashMap<String, Pending>> = OnceLock::new();
    P.get_or_init(DashMap::new)
}

fn cache() -> &'static DashMap<String, (Discovery, Instant)> {
    static C: OnceLock<DashMap<String, (Discovery, Instant)>> = OnceLock::new();
    C.get_or_init(DashMap::new)
}

pub(crate) fn http() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent("Picacho-Mail")
        .build()
        .expect("http client")
}

fn allowed_url(u: &str) -> bool {
    u.starts_with("https://") || crate::settings::is_local_http(u)
}

pub async fn discover(issuer: &str) -> Result<Discovery, String> {
    let issuer = issuer.trim().trim_end_matches('/').to_string();
    if !allowed_url(&issuer) {
        return Err("The issuer must be an https:// URL.".into());
    }
    if let Some(c) = cache().get(&issuer) {
        if c.1.elapsed() < Duration::from_secs(3600) {
            return Ok(c.0.clone());
        }
    }
    let url = format!("{issuer}/.well-known/openid-configuration");
    let r = http().get(&url).send().await.map_err(|e| format!("Couldn't reach {url}: {e}"))?;
    if !r.status().is_success() {
        return Err(format!("{url} answered HTTP {}", r.status()));
    }
    let d: Value = r.json().await.map_err(|e| format!("Invalid discovery document: {e}"))?;
    let s = |k: &str| d.get(k).and_then(|v| v.as_str()).map(String::from);
    let found_issuer = s("issuer").ok_or("Discovery document has no issuer")?;
    if found_issuer.trim_end_matches('/') != issuer {
        return Err(format!("Issuer mismatch: the provider says {found_issuer}"));
    }
    let auth = s("authorization_endpoint").ok_or("No authorization_endpoint")?;
    let token = s("token_endpoint").ok_or("No token_endpoint")?;
    if !allowed_url(&auth) || !allowed_url(&token) {
        return Err("Provider endpoints must use https.".into());
    }
    let methods: Vec<String> = d
        .get("token_endpoint_auth_methods_supported")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
        .unwrap_or_else(|| vec!["client_secret_basic".into()]);
    let disc = Discovery {
        issuer: found_issuer,
        authorization_endpoint: auth,
        token_endpoint: token,
        userinfo_endpoint: s("userinfo_endpoint").filter(|u| allowed_url(u)),
        end_session_endpoint: s("end_session_endpoint"),
        jwks_uri: s("jwks_uri").filter(|u| allowed_url(u)),
        basic_auth: methods.iter().any(|m| m == "client_secret_basic"),
    };
    cache().insert(issuer, (disc.clone(), Instant::now()));
    Ok(disc)
}

/// The largest provider discovery document republished.
const MAX_METADATA: usize = 256 * 1024;

/// The provider's discovery document as this server republishes it at
/// `/.well-known/oauth-authorization-server` and
/// `/.well-known/openid-configuration` (RFC 8414, OpenID Connect Discovery),
/// so apps that look for OAuth metadata on the server they sync with find
/// the identity provider's endpoints.
///
/// Kept for an hour; a failed fetch is remembered for a minute, so these
/// unauthenticated paths can't make this server fetch from the provider on
/// every hit while it is unreachable. Only one fetch runs at a time. Only
/// the configured issuer's document is kept, so memory stays bounded.
pub async fn published_metadata(issuer: &str) -> Result<bytes::Bytes, String> {
    const FRESH: Duration = Duration::from_secs(3600);
    const RETRY: Duration = Duration::from_secs(60);
    type Kept = (String, Instant, Result<bytes::Bytes, String>);
    static KEPT: parking_lot::Mutex<Option<Kept>> = parking_lot::Mutex::new(None);
    static FETCH: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let issuer = issuer.trim().trim_end_matches('/').to_string();
    if !allowed_url(&issuer) {
        return Err("The issuer must be an https:// URL.".into());
    }
    let kept = || {
        KEPT.lock()
            .as_ref()
            .filter(|(i, at, r)| *i == issuer && at.elapsed() < if r.is_ok() { FRESH } else { RETRY })
            .map(|(_, _, r)| r.clone())
    };
    if let Some(r) = kept() {
        return r;
    }
    let _one = FETCH.lock().await;
    // Another request may have fetched it while this one waited.
    if let Some(r) = kept() {
        return r;
    }
    let r = fetch_metadata(&issuer).await;
    if let Err(e) = &r {
        tracing::warn!("OAuth metadata from {issuer}: {e}");
    }
    *KEPT.lock() = Some((issuer, Instant::now(), r.clone()));
    r
}

/// The provider's discovery document as it is now.
pub async fn current_metadata(issuer: &str) -> Result<Value, String> {
    let issuer = issuer.trim().trim_end_matches('/');
    if !allowed_url(issuer) {
        return Err("The issuer must be an https:// URL.".into());
    }
    serde_json::from_slice(&fetch_metadata(issuer).await?).map_err(|e| e.to_string())
}

async fn fetch_metadata(issuer: &str) -> Result<bytes::Bytes, String> {
    let url = format!("{issuer}/.well-known/openid-configuration");
    let mut r = http()
        .get(&url)
        .header(reqwest::header::ACCEPT, "application/json")
        .send()
        .await
        .map_err(|e| format!("Couldn't reach {url}: {e}"))?;
    if !r.status().is_success() {
        return Err(format!("{url} answered HTTP {}", r.status()));
    }
    let too_big = || format!("{url} is larger than {} KiB", MAX_METADATA / 1024);
    if r.content_length().is_some_and(|n| n > MAX_METADATA as u64) {
        return Err(too_big());
    }
    let mut body = Vec::new();
    while let Some(chunk) = r.chunk().await.map_err(|e| format!("Couldn't read {url}: {e}"))? {
        if body.len() + chunk.len() > MAX_METADATA {
            return Err(too_big());
        }
        body.extend_from_slice(&chunk);
    }
    republishable(issuer, &body)
}

/// Checks a discovery document fetched from `issuer` before it is served
/// again: a JSON object naming exactly that issuer (OpenID Connect
/// Discovery §4.3, RFC 8414 §3.3), with https authorization and token
/// endpoints (and keys, where listed). Returned re-serialized, so only
/// well-formed JSON is passed on. The issuer is never rewritten: the
/// provider's tokens, ID tokens and RFC 9207 `iss` name it, and apps check
/// them against this document.
pub(crate) fn republishable(issuer: &str, body: &[u8]) -> Result<bytes::Bytes, String> {
    let d: Value = serde_json::from_slice(body).map_err(|e| format!("Invalid discovery document: {e}"))?;
    if !d.is_object() {
        return Err("The discovery document isn't a JSON object.".into());
    }
    let s = |k: &str| d.get(k).and_then(Value::as_str);
    let found = s("issuer").ok_or("Discovery document has no issuer")?;
    if found.trim_end_matches('/') != issuer.trim_end_matches('/') {
        return Err(format!("Issuer mismatch: the provider says {found}"));
    }
    for k in ["authorization_endpoint", "token_endpoint"] {
        if !s(k).is_some_and(allowed_url) {
            return Err(format!("The discovery document has no https {k}."));
        }
    }
    if d.get("jwks_uri").is_some_and(|v| !v.as_str().is_some_and(allowed_url)) {
        return Err("The discovery document's jwks_uri isn't https.".into());
    }
    serde_json::to_vec(&d).map(bytes::Bytes::from).map_err(|e| e.to_string())
}

/// Only same-site relative paths are followed after sign-in.
pub fn safe_next(next: &str) -> String {
    if next.starts_with('/') && !next.starts_with("//") && !next.contains('\\') && next.len() < 2048 {
        next.to_string()
    } else {
        "/".into()
    }
}

/// Start a sign-in; returns the provider URL to redirect to.
pub async fn begin(cfg: &OidcSettings, redirect_uri: &str, next: &str, setup: Option<Value>) -> Result<String, String> {
    let d = discover(&cfg.issuer).await?;
    let p = pending();
    p.retain(|_, v| v.created.elapsed() < Duration::from_secs(600));
    if p.len() > 10_000 {
        return Err("Too many sign-ins in progress; try again shortly.".into());
    }
    let state = random_token();
    let nonce = random_token();
    let verifier = random_token();
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let mut url = url::Url::parse(&d.authorization_endpoint).map_err(|e| e.to_string())?;
    url.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", &cfg.client_id)
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("scope", if cfg.scopes.contains("openid") { &cfg.scopes } else { "openid email profile" })
        .append_pair("state", &state)
        .append_pair("nonce", &nonce)
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256");
    p.insert(
        state,
        Pending {
            nonce,
            verifier,
            redirect_uri: redirect_uri.to_string(),
            next: safe_next(next),
            created: Instant::now(),
            setup,
            cfg: cfg.clone(),
        },
    );
    Ok(url.into())
}

/// Add claims from `extra` that `into` lacks, merging nested objects
/// (so `attributes.title` from userinfo joins an `attributes` object in the ID token).
fn fill_missing(into: &mut Value, extra: &Value) {
    if let (Some(o), Some(i)) = (into.as_object_mut(), extra.as_object()) {
        for (k, v) in i {
            match o.get_mut(k) {
                Some(cur) if cur.is_object() && v.is_object() => fill_missing(cur, v),
                Some(_) => {}
                None => {
                    o.insert(k.clone(), v.clone());
                }
            }
        }
    }
}

fn claim_str(c: &Value, key: &str) -> Option<String> {
    c.get(key).and_then(|v| v.as_str()).map(String::from)
}

fn claim_groups(c: &Value, key: &str) -> Vec<String> {
    match c.get(key) {
        Some(Value::Array(a)) => a.iter().filter_map(|x| x.as_str().map(String::from)).collect(),
        Some(Value::String(s)) => s.split([',', ' ']).filter(|x| !x.is_empty()).map(String::from).collect(),
        _ => vec![],
    }
}

/// Complete a sign-in from the callback's `code` and `state`.
pub async fn finish(code: &str, state_param: &str) -> Result<(Identity, Pending), String> {
    let (_, p) = pending().remove(state_param).ok_or("This sign-in link expired or was already used. Try again.")?;
    if p.created.elapsed() > Duration::from_secs(600) {
        return Err("The sign-in took too long. Try again.".into());
    }
    let cfg = &p.cfg;
    let d = discover(&cfg.issuer).await?;
    let mut form = vec![
        ("grant_type", "authorization_code".to_string()),
        ("code", code.to_string()),
        ("redirect_uri", p.redirect_uri.clone()),
        ("code_verifier", p.verifier.clone()),
        ("client_id", cfg.client_id.clone()),
    ];
    let mut req = http().post(&d.token_endpoint).header("Accept", "application/json");
    match cfg.client_secret.as_deref().filter(|s| !s.is_empty()) {
        Some(secret) if d.basic_auth => req = req.basic_auth(&cfg.client_id, Some(secret)),
        Some(secret) => form.push(("client_secret", secret.to_string())),
        None => {}
    }
    let r = req.form(&form).send().await.map_err(|e| format!("Token request failed: {e}"))?;
    let status = r.status();
    let body: Value = r.json().await.map_err(|e| format!("Invalid token response: {e}"))?;
    if !status.is_success() {
        let err = body.get("error_description").or(body.get("error")).and_then(|v| v.as_str()).unwrap_or("unknown error");
        return Err(format!("The provider refused the sign-in: {err}"));
    }
    let id_token = body.get("id_token").and_then(|v| v.as_str()).ok_or("The provider returned no ID token.")?;
    let payload = id_token.split('.').nth(1).ok_or("Malformed ID token.")?;
    let claims: Value = serde_json::from_slice(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(payload.trim_end_matches('=')).map_err(|_| "Malformed ID token.")?,
    )
    .map_err(|_| "Malformed ID token.")?;
    if claim_str(&claims, "iss").as_deref().map(|i| i.trim_end_matches('/')) != Some(d.issuer.trim_end_matches('/')) {
        return Err("ID token issuer doesn't match.".into());
    }
    let aud_ok = match claims.get("aud") {
        Some(Value::String(a)) => a == &cfg.client_id,
        Some(Value::Array(a)) => {
            a.iter().any(|x| x.as_str() == Some(&cfg.client_id))
                && (a.len() == 1 || claim_str(&claims, "azp").as_deref() == Some(&cfg.client_id))
        }
        _ => false,
    };
    if !aud_ok {
        return Err("ID token was issued to another client.".into());
    }
    let exp = claims.get("exp").and_then(|v| v.as_i64()).unwrap_or(0);
    if exp + 60 < now() {
        return Err("ID token expired.".into());
    }
    if claim_str(&claims, "nonce").as_deref() != Some(p.nonce.as_str()) {
        return Err("ID token nonce doesn't match.".into());
    }
    let sub = claim_str(&claims, "sub").ok_or("ID token has no subject.")?;
    let mut all = claims.clone();
    // Fill missing claims from userinfo.
    if claim_str(&all, &cfg.email_claim).is_none()
        || (!cfg.groups_claim.is_empty() && all.get(&cfg.groups_claim).is_none())
        || crate::directory::claims_missing(&all, &cfg.profile_claims)
    {
        if let (Some(ui), Some(at)) = (&d.userinfo_endpoint, body.get("access_token").and_then(|v| v.as_str())) {
            if let Ok(r) = http().get(ui).bearer_auth(at).send().await {
                if let Ok(info) = r.json::<Value>().await {
                    if claim_str(&info, "sub").as_deref() == Some(sub.as_str()) {
                        fill_missing(&mut all, &info);
                    }
                }
            }
        }
    }
    let id = Identity {
        key: format!("{}|{sub}", d.issuer.trim_end_matches('/')),
        email: claim_str(&all, &cfg.email_claim).map(|e| e.trim().to_ascii_lowercase()),
        email_verified: all.get("email_verified").and_then(|v| v.as_bool().or_else(|| v.as_str().map(|s| s == "true"))),
        name: claim_str(&all, "name").or_else(|| claim_str(&all, "preferred_username")),
        groups: claim_groups(&all, &cfg.groups_claim),
        groups_present: !cfg.groups_claim.is_empty() && all.get(&cfg.groups_claim).is_some(),
        local_part: Some(cfg.local_part_claim.trim()).filter(|c| !c.is_empty()).and_then(|c| claim_str(&all, c)),
        details: crate::directory::extract(&all, &cfg.profile_claims),
    };
    Ok((id, p))
}

/// The addresses an identity should have: with `group_domains`, one per
/// group domain it's a member of (in order; the first is the mailbox), else
/// the email claim.
pub fn group_addresses(cfg: &OidcSettings, id: &Identity) -> Vec<String> {
    if cfg.group_domains.is_empty() {
        return id.email.iter().cloned().collect();
    }
    let before_at = |s: &str| s.trim().split('@').next().unwrap_or("").trim().to_string();
    let Some(local) = id.local_part.as_deref().map(before_at).filter(|l| !l.is_empty()).or_else(|| id.email.as_deref().map(before_at).filter(|l| !l.is_empty())) else {
        return vec![];
    };
    let mut out: Vec<String> = vec![];
    for m in &cfg.group_domains {
        if crate::directory::has_group(&id.groups, &m.group) {
            if let Some(a) = crate::util::normalize_address(&format!("{local}@{}", m.domain.trim())) {
                if !out.contains(&a) {
                    out.push(a);
                }
            }
        }
    }
    out
}

/// Whether groups pass `required_groups`.
pub fn groups_allowed(cfg: &OidcSettings, groups: &[String]) -> bool {
    cfg.required_groups.iter().all(|g| g.trim().is_empty()) || cfg.required_groups.iter().any(|w| crate::directory::has_group(groups, w))
}

/// For accounts linked to the provider while single sign-on requires groups:
/// whether the groups it last reported (at sign-in or in a token) still pass.
/// Mail apps, app passwords and tokens follow this, so leaving the group at
/// the provider locks them out from the next time it reports the groups.
pub async fn account_allowed(state: &State, account: &Account) -> bool {
    let s = state.settings();
    let cfg = &s.auth.oidc;
    if !cfg.enabled || account.oidc_sub.is_empty() || groups_allowed(cfg, &[]) {
        return true;
    }
    match state.db.account_group_sources(account.id).await {
        Ok(g) => groups_allowed(cfg, &g.into_iter().filter(|(_, src)| src == "oidc").map(|(n, _)| n).collect::<Vec<_>>()),
        Err(e) => {
            tracing::warn!("groups of account {}: {e:#}", account.id);
            false
        }
    }
}

/// Keep the aliases made from group domains in step with `want` (the
/// addresses from `group_addresses`): add what's missing, remove what this
/// sign-in no longer gives. Aliases made by hand are never touched.
pub async fn sync_group_aliases(state: &State, account: &Account, want: &[String]) {
    let db = &state.db;
    let me = &account.email;
    let want: Vec<&String> = want.iter().filter(|a| !a.eq_ignore_ascii_case(me)).collect();
    let r: anyhow::Result<()> = async {
        for addr in &want {
            if let Some(al) = db.alias_by_source(addr).await? {
                if db.sso_alias_owner(addr).await? != Some(account.id) && !al.destination.trim().eq_ignore_ascii_case(me) {
                    state.event("warn", "auth", &format!("group address {addr} for {me} is already an alias to {}", al.destination));
                }
                continue;
            }
            if db.account_by_email(addr).await?.is_some() {
                state.event("warn", "auth", &format!("group address {addr} for {me} is already a mailbox"));
                continue;
            }
            match db.domain_by_name(crate::util::domain_of(addr)).await? {
                Some(d) if d.mode == "local" && d.active => {}
                _ => {
                    state.event("warn", "auth", &format!("group address {addr} for {me}: its domain isn't a local mail domain here"));
                    continue;
                }
            }
            db.create_alias(addr, me).await?;
            db.add_sso_alias(addr, account.id).await?;
            state.event("info", "auth", &format!("added alias {addr} \u{2192} {me} from single sign-on groups"));
        }
        for src in db.sso_aliases(account.id).await? {
            if want.iter().any(|w| **w == src) {
                continue;
            }
            // Only remove it while it still points at this mailbox alone.
            if let Some(al) = db.alias_by_source(&src).await? {
                if al.destination.trim().eq_ignore_ascii_case(me) {
                    db.delete_alias(al.id).await?;
                    state.event("info", "auth", &format!("removed alias {src} \u{2192} {me}: no longer in its group"));
                }
            }
            db.remove_sso_alias(&src).await?;
        }
        Ok(())
    }
    .await;
    if let Err(e) = r {
        tracing::warn!("group aliases for {me}: {e:#}");
    }
}

/// Find (or create) the account for an identity and sync its role, groups
/// and group-domain aliases.
pub async fn resolve_account(state: &State, cfg: &OidcSettings, id: &Identity) -> Result<Account, String> {
    let db = &state.db;
    let internal = |e: anyhow::Error| {
        tracing::error!("oidc: {e:#}");
        "Internal error.".to_string()
    };
    if cfg.require_verified_email && id.email_verified == Some(false) {
        return Err("Your email address isn't verified with the identity provider.".into());
    }
    let mapped = !cfg.group_domains.is_empty();
    let addrs = group_addresses(cfg, id);
    let mut account = db.account_by_oidc(&id.key).await.map_err(internal)?;
    if !groups_allowed(cfg, &id.groups) {
        // Record the groups first, so mail apps and tokens stop working too.
        if let (Some(a), true) = (&account, id.groups_present) {
            crate::directory::sync(state, a.id, "oidc", Some(&id.groups), &Default::default(), now()).await;
        }
        return Err("You aren't in a group that may use this server.".into());
    }
    if let Some(primary) = addrs.first() {
        let dom = crate::util::domain_of(primary);
        if !cfg.allowed_domains.is_empty() && !cfg.allowed_domains.iter().any(|d| d.eq_ignore_ascii_case(dom)) {
            return Err(format!("Accounts from {dom} can't sign in here."));
        }
    }
    if account.is_none() {
        // An existing mailbox at one of the addresses (or, with group domains,
        // the provider's email) is linked to this identity.
        let mut candidates = addrs.clone();
        if let Some(e) = id.email.as_ref().filter(|e| mapped && !addrs.contains(e)) {
            candidates.push(e.clone());
        }
        for email in &candidates {
            if let Some(a) = db.account_by_email(email).await.map_err(internal)? {
                if !a.oidc_sub.is_empty() && a.oidc_sub != id.key {
                    return Err("This mailbox is linked to a different single sign-on identity.".into());
                }
                db.set_oidc_sub(a.id, &id.key).await.map_err(internal)?;
                account = Some(a);
                break;
            }
        }
        if let (None, true, Some(email)) = (&account, cfg.auto_create_accounts, addrs.first()) {
            let domain = db.domain_by_name(crate::util::domain_of(email)).await.map_err(internal)?;
            match domain {
                Some(d) if d.mode == "local" && d.active => {
                    let quota = state.settings().limits.default_quota_mb as i64 * 1024 * 1024;
                    let want_admin = !cfg.admin_groups.is_empty() && id.groups.iter().any(|g| cfg.admin_groups.contains(g));
                    let role = if want_admin { "admin" } else { "user" };
                    let new_id = db
                        .create_account(email, d.id, "!", id.name.as_deref().unwrap_or(""), role, quota)
                        .await
                        .map_err(internal)?;
                    db.set_oidc_sub(new_id, &id.key).await.map_err(internal)?;
                    state.event("info", "auth", &format!("created {email} on first single sign-on"));
                    account = db.get_account(new_id).await.map_err(internal)?;
                }
                _ => return Err(format!("{email} isn't on a mail domain hosted here.")),
            }
        }
    }
    let Some(mut a) = account else {
        return Err(match (&id.email, mapped) {
            (_, true) if addrs.is_empty() => "You aren't in a group that has a mail domain here.".into(),
            (_, true) => format!("There's no account for {}. Ask an administrator to create one.", addrs[0]),
            (Some(e), false) => format!("There's no account for {e}. Ask an administrator to create one."),
            (None, false) => "The identity provider didn't share an email address.".into(),
        });
    };
    if !a.active {
        return Err("This account is disabled.".into());
    }
    if !cfg.admin_groups.is_empty() {
        let want_admin = id.groups.iter().any(|g| cfg.admin_groups.contains(g));
        let want = if want_admin { "admin" } else { "user" };
        let last_admin = a.is_admin() && db.count_admins().await.map_err(internal)? <= 1;
        if a.role != want && !(last_admin && want == "user") {
            db.set_role(a.id, want).await.map_err(internal)?;
            a.role = want.into();
        }
    }
    let groups = id.groups_present.then_some(id.groups.as_slice());
    crate::directory::sync(state, a.id, "oidc", groups, &id.details, now()).await;
    // Without a groups claim nothing is known about membership: aliases stay.
    if mapped && id.groups_present {
        sync_group_aliases(state, &a, &addrs).await;
    }
    Ok(a)
}

#[cfg(test)]
#[path = "oidc_tests.rs"]
mod oidc_tests;
