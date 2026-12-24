//! Unauthenticated discovery and operations endpoints:
//!
//! - `/.well-known/acme-challenge/<token>`: ACME HTTP-01.
//! - `/.well-known/mta-sts.txt`: our MTA-STS policy (served on mta-sts.<domain>).
//! - `/.well-known/openpgpkey/...`: the Web Key Directory
//!   (draft-koch-openpgp-webkey-service), accounts' OpenPGP keys by address:
//!   direct on <domain>, advanced on openpgpkey.<domain>.
//! - Thunderbird autoconfig, Outlook Autodiscover, Apple configuration
//!   profiles (.mobileconfig) with IMAP, SMTP, CalDAV and CardDAV.
//! - `/.well-known/user-agent-configuration.json`: PACC (pacc.rs), HTTPS only.
//! - `/.well-known/webfinger`: a domain's identity provider (webfinger.rs),
//!   HTTPS only.
//! - `/healthz` (liveness), `/readyz` (database reachable, not shutting down).
//! - `/metrics` (Prometheus), for allowed addresses or a bearer token.
//! - `/.well-known/oauth-protected-resource` (RFC 9728) and, on the HTTPS
//!   listener only, the identity provider's authorization server metadata
//!   at `/.well-known/oauth-authorization-server` (RFC 8414) and
//!   `/.well-known/openid-configuration`, when its access tokens are accepted.
use crate::state::State;
use axum::body::Body;
use axum::extract::{ConnectInfo, Path, Query, State as AxState};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use std::collections::HashMap;
use std::net::SocketAddr;

pub fn routes(state: State) -> Router {
    Router::new()
        .route("/.well-known/acme-challenge/{token}", get(acme_challenge))
        .route("/.well-known/mta-sts.txt", get(mta_sts))
        .route("/.well-known/openpgpkey/policy", get(wkd_direct_policy))
        .route("/.well-known/openpgpkey/hu/{hash}", get(wkd_direct_key))
        .route("/.well-known/openpgpkey/{domain}/policy", get(wkd_advanced_policy))
        .route("/.well-known/openpgpkey/{domain}/hu/{hash}", get(wkd_advanced_key))
        .route("/.well-known/autoconfig/mail/config-v1.1.xml", get(autoconfig))
        .route("/mail/config-v1.1.xml", get(autoconfig))
        .route("/autodiscover/autodiscover.xml", get(autodiscover).post(autodiscover))
        .route("/Autodiscover/Autodiscover.xml", get(autodiscover).post(autodiscover))
        .route("/.well-known/picacho/mobileconfig", get(mobileconfig))
        .route("/.well-known/picacho", get(discovery))
        .route(crate::resource::WELL_KNOWN, get(protected_resource))
        .route(&format!("{}/{{*path}}", crate::resource::WELL_KNOWN), get(protected_resource_at))
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/metrics", get(metrics))
        .with_state(state)
}

/// The identity provider's authorization server metadata, the domain's
/// configuration (pacc.rs) and WebFinger (webfinger.rs), served on the HTTPS listener only: over plain
/// HTTP they could be altered on the way, so on port 80 these paths redirect to HTTPS like any other.
pub fn https_routes(state: State) -> Router {
    Router::new()
        .route("/.well-known/oauth-authorization-server", get(authorization_server))
        .route("/.well-known/openid-configuration", get(authorization_server))
        .route("/.well-known/user-agent-configuration.json", get(super::pacc::get))
        .route("/.well-known/webfinger", get(super::webfinger::get))
        .with_state(state)
}

/// Port-80 listener for ACME (and MTA-STS / autoconfig when proxied there).
pub async fn serve_http(state: State, addr: SocketAddr) -> Result<SocketAddr, String> {
    let listener = tokio::net::TcpListener::bind(addr).await.map_err(|e| format!("ACME HTTP on {addr}: {e}"))?;
    let bound = listener.local_addr().unwrap_or(addr);
    state.listeners.lock().push(serde_json::json!({"protocol": "HTTP (ACME)", "address": bound.to_string()}));
    let app = routes(state.clone()).fallback(redirect_https);
    let shutdown = state.shutdown.clone();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
            .with_graceful_shutdown(async move { shutdown.cancelled().await })
            .await;
    });
    Ok(bound)
}

async fn redirect_https(headers: HeaderMap, req: axum::http::Request<Body>) -> Response {
    let host = headers.get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or("").split(':').next().unwrap_or("").to_string();
    if host.is_empty() || !crate::util::valid_domain(&host) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let path = req.uri().path_and_query().map(|p| p.as_str()).unwrap_or("/");
    (StatusCode::MOVED_PERMANENTLY, [(header::LOCATION, format!("https://{host}{path}"))]).into_response()
}

fn text(ctype: &'static str, body: String) -> Response {
    ([(header::CONTENT_TYPE, ctype), (header::CACHE_CONTROL, "no-cache")], body).into_response()
}

async fn acme_challenge(AxState(state): AxState<State>, Path(token): Path<String>) -> Response {
    match state.acme_tokens.get(&token) {
        Some(k) => text("application/octet-stream", k.clone()),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

pub(super) fn host_of(headers: &HeaderMap) -> String {
    headers.get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or("").split(':').next().unwrap_or("").to_ascii_lowercase()
}

async fn mta_sts(AxState(state): AxState<State>, headers: HeaderMap) -> Response {
    let mode = state.settings().server.mta_sts_mode.clone().unwrap_or_else(|| "testing".into());
    if mode == "off" {
        return StatusCode::NOT_FOUND.into_response();
    }
    // Served for mta-sts.<local domain> (or the bare host when testing locally).
    let host = host_of(&headers);
    let domain = host.strip_prefix("mta-sts.").unwrap_or(&host).to_string();
    let known = state.db.domain_by_name(&domain).await.ok().flatten().is_some() || domain == state.hostname();
    if !known {
        return StatusCode::NOT_FOUND.into_response();
    }
    let mut body = format!("version: STSv1\nmode: {mode}\nmx: {}\n", state.hostname());
    for extra in &state.settings().server.mta_sts_mx {
        body.push_str(&format!("mx: {extra}\n"));
    }
    body.push_str("max_age: 604800\n");
    text("text/plain", body)
}

/// z-base-32, as WKD hashes local parts with it (the Picacho app's `zbase32`).
fn zbase32(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ybndrfg8ejkmcpqxot1uwisza345h769";
    let mut out = String::new();
    let (mut buffer, mut bits) = (0u32, 0);
    for &b in bytes {
        buffer = (buffer << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            out.push(ALPHABET[((buffer >> (bits - 5)) & 31) as usize] as char);
            bits -= 5;
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((buffer << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// The WKD hash of a local part: z-base-32 of the SHA-1 of it with ASCII
/// letters lowercased (draft-koch-openpgp-webkey-service §3.1).
fn wkd_hash(local: &str) -> String {
    zbase32(ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, local.to_ascii_lowercase().as_bytes()).as_ref())
}

/// A domain the Web Key Directory answers for: a local, active domain here.
pub(super) async fn wkd_domain(state: &State, domain: &str) -> bool {
    state.config.web.wkd && state.db.domain_by_name(domain).await.ok().flatten().is_some_and(|d| d.active && d.mode == "local")
}

/// The address `hash` stands for in `domain`: `l=` when the client sends
/// it and it hashes to `hash`, else found among the domain's accounts and
/// aliases (`l=` is optional, and older clients don't send it).
async fn wkd_address(state: &State, domain: &str, hash: &str, local: Option<&str>) -> Option<String> {
    let hash = hash.to_ascii_lowercase();
    if let Some(l) = local.filter(|l| !l.is_empty() && wkd_hash(l) == hash) {
        return Some(format!("{}@{domain}", l.to_ascii_lowercase()));
    }
    let accounts = state.db.list_accounts().await.ok()?.into_iter().map(|a| a.email);
    let aliases = state.db.list_aliases().await.ok()?.into_iter().map(|a| a.source);
    accounts.chain(aliases).find(|addr| addr.rsplit_once('@').is_some_and(|(l, d)| !l.is_empty() && d == domain && wkd_hash(l) == hash))
}

/// The keys published for `email`: its account's key, or for an alias the
/// keys of the accounts it delivers to, each only where a User ID names
/// `email` (see `encryption::wkd_key`). Binary.
pub(super) async fn wkd_keys(state: &State, email: &str) -> Vec<Vec<u8>> {
    let accounts = match state.db.account_by_email(email).await.ok().flatten() {
        Some(a) => vec![a],
        None => {
            let Some(alias) = state.db.alias_by_source(email).await.ok().flatten().filter(|a| a.active) else {
                return Vec::new();
            };
            let mut found = Vec::new();
            for d in alias.destination.split([',', ' ', '\n']).filter_map(crate::util::normalize_address) {
                if let Some(a) = state.db.account_by_email(&d).await.ok().flatten() {
                    found.push(a);
                }
            }
            found
        }
    };
    let mut out = Vec::new();
    for a in accounts.into_iter().filter(|a| a.active) {
        let Some(armored) = state.db.encryption_key(a.id).await.ok().flatten() else { continue };
        let email = email.to_string();
        if let Ok(Some(key)) = tokio::task::spawn_blocking(move || crate::encryption::wkd_key(&armored, &email)).await {
            out.push(key);
        }
    }
    out
}

async fn wkd_policy(state: &State, domain: &str) -> Response {
    if !wkd_domain(state, domain).await {
        return StatusCode::NOT_FOUND.into_response();
    }
    // An empty policy: keys are published, nothing more is offered.
    ([(header::CONTENT_TYPE, "text/plain"), (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")], "").into_response()
}

async fn wkd_key(state: &State, domain: &str, hash: &str, q: &HashMap<String, String>) -> Response {
    if !wkd_domain(state, domain).await {
        return StatusCode::NOT_FOUND.into_response();
    }
    let Some(email) = wkd_address(state, domain, hash, q.get("l").map(String::as_str)).await else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let keys = wkd_keys(state, &email).await.concat();
    if keys.is_empty() {
        return StatusCode::NOT_FOUND.into_response();
    }
    (
        [(header::CONTENT_TYPE, "application/octet-stream"), (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*"), (header::CACHE_CONTROL, "no-cache")],
        keys,
    )
        .into_response()
}

/// The direct method: requested on the mail domain itself.
async fn wkd_direct_policy(AxState(state): AxState<State>, headers: HeaderMap) -> Response {
    wkd_policy(&state, &host_of(&headers)).await
}

async fn wkd_direct_key(AxState(state): AxState<State>, headers: HeaderMap, Path(hash): Path<String>, Query(q): Query<HashMap<String, String>>) -> Response {
    wkd_key(&state, &host_of(&headers), &hash, &q).await
}

/// The advanced method: on openpgpkey.<domain>, the domain in the path.
fn advanced_domain(headers: &HeaderMap, domain: &str) -> Option<String> {
    let domain = domain.to_ascii_lowercase();
    (host_of(headers).strip_prefix("openpgpkey.") == Some(domain.as_str())).then_some(domain)
}

async fn wkd_advanced_policy(AxState(state): AxState<State>, headers: HeaderMap, Path(domain): Path<String>) -> Response {
    match advanced_domain(&headers, &domain) {
        Some(d) => wkd_policy(&state, &d).await,
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn wkd_advanced_key(AxState(state): AxState<State>, headers: HeaderMap, Path((domain, hash)): Path<(String, String)>, Query(q): Query<HashMap<String, String>>) -> Response {
    match advanced_domain(&headers, &domain) {
        Some(d) => wkd_key(&state, &d, &hash, &q).await,
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

/// Mail and DAV endpoints for an address (`None` when not a local account).
async fn endpoints(state: &State, headers: &HeaderMap, email: &str) -> serde_json::Value {
    let host = state.hostname();
    let l = &state.config.listen;
    let port = |v: &Vec<SocketAddr>, d: u16| v.first().map(|a| a.port()).unwrap_or(d);
    let base = crate::jmap::base_url(state, headers);
    serde_json::json!({
        "email": email,
        "imap": {"host": host, "port": port(&l.imaps, 993), "socket": "SSL", "starttls_port": port(&l.imap, 143), "enabled": !l.imaps.is_empty() || !l.imap.is_empty()},
        "smtp": {"host": host, "port": port(&l.submissions, 465), "socket": "SSL", "starttls_port": port(&l.submission, 587), "enabled": !l.submissions.is_empty() || !l.submission.is_empty()},
        "managesieve": {"host": host, "port": port(&l.managesieve, 4190), "enabled": !l.managesieve.is_empty()},
        "pop3": {"host": host, "port": port(&l.pop3s, 995), "socket": if l.pop3s.is_empty() { "STARTTLS" } else { "SSL" }, "starttls_port": port(&l.pop3, 110), "enabled": !l.pop3s.is_empty() || !l.pop3.is_empty()},
        "jmap": format!("{base}/.well-known/jmap"),
        "caldav": format!("{base}/dav/"),
        "carddav": format!("{base}/dav/"),
        "webdav": format!("{base}/dav/files/"),
        "oauth_resource": crate::resource::metadata_url(state, &base),
        "rest": format!("{base}/v1"),
    })
}

/// RFC 9728: where apps get tokens for this server (the identity provider).
async fn protected_resource(AxState(state): AxState<State>) -> Response {
    match crate::resource::metadata(&state) {
        Some(m) => ([(axum::http::header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")], axum::Json(m)).into_response(),
        None => (axum::http::StatusCode::NOT_FOUND, "").into_response(),
    }
}

/// The same at an address with a path, which is only the metadata's where
/// it's the resource identifier's, or an endpoint's with one of its own:
/// apps must refuse a document that names another resource (RFC 9728 §3.3),
/// and ask without the path after a 404.
async fn protected_resource_at(state: AxState<State>, uri: axum::http::Uri, headers: HeaderMap) -> Response {
    let path = uri.path().strip_prefix(crate::resource::WELL_KNOWN).unwrap_or_default();
    if let Some(m) = crate::resource::endpoint_metadata(&state.0, &crate::jmap::base_url(&state.0, &headers), path) {
        return ([(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")], axum::Json(m)).into_response();
    }
    if path.trim_end_matches('/') != crate::resource::path(&state.0) {
        return StatusCode::NOT_FOUND.into_response();
    }
    protected_resource(state).await
}

/// RFC 8414 / OpenID Connect Discovery: the identity provider's metadata,
/// served here (not redirected: apps such as Picacho don't follow
/// redirects for OAuth metadata) for apps that look for it on the server
/// they sync with, when its access tokens are accepted. The document is the
/// provider's own, issuer included (see `oidc::published_metadata`).
async fn authorization_server(AxState(state): AxState<State>) -> Response {
    let o = state.settings().auth.oidc.clone();
    if !o.access_tokens {
        return StatusCode::NOT_FOUND.into_response();
    }
    match crate::oidc::published_metadata(&o.issuer).await {
        Ok(doc) => (
            [
                (header::CONTENT_TYPE, "application/json"),
                (header::CACHE_CONTROL, "public, max-age=3600"),
                (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*"),
            ],
            doc,
        )
            .into_response(),
        Err(_) => (StatusCode::SERVICE_UNAVAILABLE, [(header::RETRY_AFTER, "60"), (header::CACHE_CONTROL, "no-store")]).into_response(),
    }
}

/// The provider's authorize and token endpoints, for mail-app autoconfig.
/// A failed discovery is remembered for a minute, so unauthenticated
/// autoconfig requests can't make this server fetch the provider's metadata
/// (up to 15 s each) on every hit while it is unreachable.
async fn oauth_endpoints(state: &State) -> Option<(String, String, String)> {
    static FAILED: parking_lot::Mutex<Option<(String, std::time::Instant)>> = parking_lot::Mutex::new(None);
    const RETRY: std::time::Duration = std::time::Duration::from_secs(60);
    let o = state.settings().auth.oidc.clone();
    if !o.access_tokens {
        return None;
    }
    if FAILED.lock().as_ref().is_some_and(|(issuer, at)| *issuer == o.issuer && at.elapsed() < RETRY) {
        return None;
    }
    let found = async {
        let d = crate::oidc::discover(&o.issuer).await.ok()?;
        let host = url::Url::parse(&d.issuer).ok()?.host_str()?.to_string();
        Some((host, d.authorization_endpoint, d.token_endpoint))
    }
    .await;
    *FAILED.lock() = if found.is_none() { Some((o.issuer.clone(), std::time::Instant::now())) } else { None };
    found
}

/// Machine-readable discovery for apps and the identity provider.
async fn discovery(AxState(state): AxState<State>, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    let email = q.get("email").cloned().unwrap_or_default();
    let mut v = endpoints(&state, &headers, &email).await;
    v["hostname"] = serde_json::json!(state.hostname());
    v["version"] = serde_json::json!(env!("CARGO_PKG_VERSION"));
    axum::Json(v).into_response()
}

/// The `<authentication>` lines autoconfig lists for a server, each at
/// `indent`. `password` is the password method's name: `password-cleartext`
/// for mail servers, `http-basic` for CalDAV and CardDAV.
///
/// The password method (first, so apps that take the first entry keep
/// password sign-in) when apps can sign in with a password: the account's
/// own (`mail_password_login`) or its directory password (`ldap.mail_login`).
/// `OAuth2` on every entry, TLS from the start and STARTTLS alike, when the
/// identity provider's access tokens are accepted (IMAP, POP3, SMTP and DAV
/// all take them as bearer tokens). A server listed with `OAuth2` only is
/// what sets single sign-on up in the Picacho app. With neither, the password
/// method stays: app passwords and API tokens still go in the password
/// field, and an entry with no method is unusable.
fn authentication(indent: &str, password: &str, password_login: bool, oauth: bool) -> String {
    let mut out = String::new();
    if password_login || !oauth {
        out.push_str(&format!("{indent}<authentication>{password}</authentication>\n"));
    }
    if oauth {
        out.push_str(&format!("{indent}<authentication>OAuth2</authentication>\n"));
    }
    out
}

/// Whether mail, calendar and contacts apps can sign in with a password:
/// the account's own or its directory password (as `auth::login_service`).
pub(super) fn password_login(state: &State) -> bool {
    let a = &state.settings().auth;
    a.mail_password_login || a.ldap_mail()
}

/// What a Thunderbird autoconfig document says, apart from the request.
struct AutoconfigInput<'a> {
    domain: &'a str,
    brand: &'a str,
    /// From `endpoints`.
    endpoints: &'a serde_json::Value,
    /// POP3 is offered with TLS from the start (else STARTTLS).
    pop3_ssl: bool,
    /// Apps may sign in with a password (account or directory).
    password_login: bool,
    /// The identity provider's host, authorize and token endpoints.
    oauth: Option<&'a (String, String, String)>,
}

fn render_autoconfig(i: &AutoconfigInput) -> String {
    let x = crate::xml::escape;
    let e = i.endpoints;
    let mut body = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<clientConfig version=\"1.1\">\n  <emailProvider id=\"{d}\">\n    <domain>{d}</domain>\n    <displayName>{b}</displayName>\n    <displayShortName>{b}</displayShortName>\n",
        d = x(i.domain),
        b = x(i.brand)
    );
    let host = x(e["imap"]["host"].as_str().unwrap_or(""));
    let auth = authentication("      ", "password-cleartext", i.password_login, i.oauth.is_some());
    let dav_auth = authentication("    ", "http-basic", i.password_login, i.oauth.is_some());
    body.push_str(&format!(
        "    <incomingServer type=\"imap\">\n      <hostname>{host}</hostname>\n      <port>{}</port>\n      <socketType>SSL</socketType>\n{auth}      <username>%EMAILADDRESS%</username>\n    </incomingServer>\n",
        e["imap"]["port"]
    ));
    body.push_str(&format!(
        "    <incomingServer type=\"imap\">\n      <hostname>{host}</hostname>\n      <port>{}</port>\n      <socketType>STARTTLS</socketType>\n{auth}      <username>%EMAILADDRESS%</username>\n    </incomingServer>\n",
        e["imap"]["starttls_port"]
    ));
    // POP3 after IMAP, so apps that pick the first entry still choose IMAP.
    if e["pop3"]["enabled"] == true {
        let (port, socket) = if i.pop3_ssl { (&e["pop3"]["port"], "SSL") } else { (&e["pop3"]["starttls_port"], "STARTTLS") };
        body.push_str(&format!(
            "    <incomingServer type=\"pop3\">\n      <hostname>{host}</hostname>\n      <port>{port}</port>\n      <socketType>{socket}</socketType>\n{auth}      <username>%EMAILADDRESS%</username>\n      <pop3>\n        <leaveMessagesOnServer>true</leaveMessagesOnServer>\n      </pop3>\n    </incomingServer>\n"
        ));
    }
    body.push_str(&format!(
        "    <outgoingServer type=\"smtp\">\n      <hostname>{host}</hostname>\n      <port>{}</port>\n      <socketType>SSL</socketType>\n{auth}      <username>%EMAILADDRESS%</username>\n    </outgoingServer>\n",
        e["smtp"]["port"]
    ));
    body.push_str(&format!(
        "    <outgoingServer type=\"smtp\">\n      <hostname>{host}</hostname>\n      <port>{}</port>\n      <socketType>STARTTLS</socketType>\n{auth}      <username>%EMAILADDRESS%</username>\n    </outgoingServer>\n  </emailProvider>\n",
        e["smtp"]["starttls_port"]
    ));
    body.push_str(&format!(
        "  <addressBook type=\"carddav\">\n    <username>%EMAILADDRESS%</username>\n{dav_auth}    <serverURL>{}</serverURL>\n  </addressBook>\n  <calendar type=\"caldav\">\n    <username>%EMAILADDRESS%</username>\n{dav_auth}    <serverURL>{}</serverURL>\n  </calendar>\n",
        x(e["carddav"].as_str().unwrap_or("")),
        x(e["caldav"].as_str().unwrap_or(""))
    ));
    if let Some((issuer, auth, token)) = i.oauth {
        body.push_str(&format!(
            "  <oAuth2>\n    <issuer>{}</issuer>\n    <scope>openid email offline_access mail.read mail.labels mail.compose mail.send calendar.write contacts.write</scope>\n    <authURL>{}</authURL>\n    <tokenURL>{}</tokenURL>\n  </oAuth2>\n",
            x(issuer),
            x(auth),
            x(token)
        ));
    }
    body.push_str("</clientConfig>\n");
    body
}

async fn autoconfig(AxState(state): AxState<State>, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    let email = q.get("emailaddress").cloned().unwrap_or_default();
    let domain = if email.contains('@') { crate::util::domain_of(&email).to_string() } else { host_of(&headers).trim_start_matches("autoconfig.").to_string() };
    let e = endpoints(&state, &headers, &email).await;
    let settings = state.settings();
    let brand = settings.branding.name.clone().unwrap_or_else(|| "Picacho Server".into());
    let password_login = password_login(&state);
    let oauth = oauth_endpoints(&state).await;
    let body = render_autoconfig(&AutoconfigInput {
        domain: &domain,
        brand: &brand,
        endpoints: &e,
        pop3_ssl: !state.config.listen.pop3s.is_empty(),
        password_login,
        oauth: oauth.as_ref(),
    });
    text("application/xml", body)
}

async fn autodiscover(AxState(state): AxState<State>, headers: HeaderMap, body: axum::body::Bytes) -> Response {
    // Outlook POSTs <Request><EMailAddress>…</EMailAddress></Request>.
    let email = crate::xml::parse(&body).ok().map(|d| d.find_text("Request/EMailAddress")).filter(|s| !s.is_empty()).unwrap_or_default();
    let e = endpoints(&state, &headers, &email).await;
    let x = crate::xml::escape;
    let host = x(e["imap"]["host"].as_str().unwrap_or(""));
    let out = format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<Autodiscover xmlns=\"http://schemas.microsoft.com/exchange/autodiscover/responseschema/2006\">\n  <Response xmlns=\"http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a\">\n    <Account>\n      <AccountType>email</AccountType>\n      <Action>settings</Action>\n      <Protocol>\n        <Type>IMAP</Type>\n        <Server>{host}</Server>\n        <Port>{}</Port>\n        <LoginName>{em}</LoginName>\n        <SPA>off</SPA>\n        <SSL>on</SSL>\n        <AuthRequired>on</AuthRequired>\n      </Protocol>\n      <Protocol>\n        <Type>SMTP</Type>\n        <Server>{host}</Server>\n        <Port>{}</Port>\n        <LoginName>{em}</LoginName>\n        <SPA>off</SPA>\n        <SSL>on</SSL>\n        <AuthRequired>on</AuthRequired>\n        <UsePOPAuth>off</UsePOPAuth>\n        <SMTPLast>off</SMTPLast>\n      </Protocol>\n    </Account>\n  </Response>\n</Autodiscover>\n",
        e["imap"]["port"],
        e["smtp"]["port"],
        em = x(&email)
    );
    text("application/xml", out)
}

/// What an Apple configuration profile says, apart from the request.
struct MobileconfigInput<'a> {
    brand: &'a str,
    email: &'a str,
    /// This server's host name (also the payload identifiers' prefix).
    hostname: &'a str,
    imap_port: &'a serde_json::Value,
    smtp_port: &'a serde_json::Value,
    dav_host: &'a str,
    dav_port: u16,
    /// An app password to install with the profile (made for it when a
    /// signed-in user downloads it). Without one, the device asks.
    password: Option<&'a str>,
    /// Apps may sign in with the account's (or directory) password.
    password_login: bool,
}

/// An Apple configuration profile (.mobileconfig) with Mail (IMAP, SMTP),
/// CalDAV and CardDAV. Apple's mail, CalDAV and CardDAV payloads have no
/// OAuth sign-in (only Exchange's has), so where account passwords don't
/// work in mail apps the profile carries an app password, or tells the
/// person to enter one.
fn render_mobileconfig(i: &MobileconfigInput) -> String {
    let x = crate::xml::escape;
    let id = |s: &str| format!("{}.{}", i.hostname.split('.').rev().collect::<Vec<_>>().join("."), s);
    let uuid = || uuid::Uuid::new_v4().to_string().to_uppercase();
    let (em, brand) = (x(i.email), x(i.brand));
    let secret = |key: &str| i.password.map(|p| format!("<key>{key}</key><string>{}</string>\n", x(p))).unwrap_or_default();
    let description = if i.password.is_some() {
        format!("Sets up Mail, Calendar and Contacts for {em} with an app password made for this profile. Revoke it under App passwords on your account page to remove the access.")
    } else if !i.password_login {
        format!("Sets up Mail, Calendar and Contacts for {em}. Your account password doesn't work in mail apps here: when asked for a password, enter an app password from your account page.")
    } else {
        format!("Sets up Mail, Calendar and Contacts for {em}.")
    };
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>PayloadContent</key><array>
<dict>
<key>EmailAccountDescription</key><string>{brand}</string>
<key>EmailAccountName</key><string>{em}</string>
<key>EmailAccountType</key><string>EmailTypeIMAP</string>
<key>EmailAddress</key><string>{em}</string>
<key>IncomingMailServerAuthentication</key><string>EmailAuthPassword</string>
<key>IncomingMailServerHostName</key><string>{h}</string>
<key>IncomingMailServerPortNumber</key><integer>{ip}</integer>
<key>IncomingMailServerUseSSL</key><true/>
<key>IncomingMailServerUsername</key><string>{em}</string>
{incoming_pw}<key>OutgoingMailServerAuthentication</key><string>EmailAuthPassword</string>
<key>OutgoingMailServerHostName</key><string>{h}</string>
<key>OutgoingMailServerPortNumber</key><integer>{sp}</integer>
<key>OutgoingMailServerUseSSL</key><true/>
<key>OutgoingMailServerUsername</key><string>{em}</string>
{outgoing_pw}<key>OutgoingPasswordSameAsIncomingPassword</key><true/>
<key>PayloadDisplayName</key><string>{brand} Mail</string>
<key>PayloadIdentifier</key><string>{i1}</string>
<key>PayloadType</key><string>com.apple.mail.managed</string>
<key>PayloadUUID</key><string>{u1}</string>
<key>PayloadVersion</key><integer>1</integer>
</dict>
<dict>
<key>CalDAVAccountDescription</key><string>{brand} Calendar</string>
<key>CalDAVHostName</key><string>{dh}</string>
{caldav_pw}<key>CalDAVPort</key><integer>{dp}</integer>
<key>CalDAVPrincipalURL</key><string>/dav/principals/{em}/</string>
<key>CalDAVUseSSL</key><true/>
<key>CalDAVUsername</key><string>{em}</string>
<key>PayloadDisplayName</key><string>{brand} Calendar</string>
<key>PayloadIdentifier</key><string>{i2}</string>
<key>PayloadType</key><string>com.apple.caldav.account</string>
<key>PayloadUUID</key><string>{u2}</string>
<key>PayloadVersion</key><integer>1</integer>
</dict>
<dict>
<key>CardDAVAccountDescription</key><string>{brand} Contacts</string>
<key>CardDAVHostName</key><string>{dh}</string>
{carddav_pw}<key>CardDAVPort</key><integer>{dp}</integer>
<key>CardDAVPrincipalURL</key><string>/dav/principals/{em}/</string>
<key>CardDAVUseSSL</key><true/>
<key>CardDAVUsername</key><string>{em}</string>
<key>PayloadDisplayName</key><string>{brand} Contacts</string>
<key>PayloadIdentifier</key><string>{i3}</string>
<key>PayloadType</key><string>com.apple.carddav.account</string>
<key>PayloadUUID</key><string>{u3}</string>
<key>PayloadVersion</key><integer>1</integer>
</dict>
</array>
<key>PayloadDescription</key><string>{description}</string>
<key>PayloadDisplayName</key><string>{brand} ({em})</string>
<key>PayloadIdentifier</key><string>{i0}</string>
<key>PayloadRemovalDisallowed</key><false/>
<key>PayloadType</key><string>Configuration</string>
<key>PayloadUUID</key><string>{u0}</string>
<key>PayloadVersion</key><integer>1</integer>
</dict></plist>
"#,
        h = x(i.hostname),
        ip = i.imap_port,
        sp = i.smtp_port,
        dh = x(i.dav_host),
        dp = i.dav_port,
        incoming_pw = secret("IncomingPassword"),
        outgoing_pw = secret("OutgoingPassword"),
        caldav_pw = secret("CalDAVPassword"),
        carddav_pw = secret("CardDAVPassword"),
        i0 = id("profile"),
        i1 = id("mail"),
        i2 = id("caldav"),
        i3 = id("carddav"),
        u0 = uuid(),
        u1 = uuid(),
        u2 = uuid(),
        u3 = uuid(),
    )
}

/// The profile for `email` (a normalized address), with `password` (an app
/// password) installed when given.
pub(crate) async fn mobileconfig_profile(state: &State, headers: &HeaderMap, email: &str, password: Option<&str>) -> String {
    let e = endpoints(state, headers, email).await;
    let brand = state.settings().branding.name.clone().unwrap_or_else(|| "Picacho Server".into());
    let host = state.hostname();
    let dav_host = crate::jmap::base_url(state, headers);
    let dav_host = dav_host.trim_start_matches("https://").trim_start_matches("http://").split('/').next().unwrap_or(&host).to_string();
    let (dh, dp) = match dav_host.split_once(':') {
        Some((h, p)) => (h.to_string(), p.parse::<u16>().unwrap_or(443)),
        None => (dav_host.clone(), 443),
    };
    render_mobileconfig(&MobileconfigInput {
        brand: &brand,
        email,
        hostname: e["imap"]["host"].as_str().unwrap_or(&host),
        imap_port: &e["imap"]["port"],
        smtp_port: &e["smtp"]["port"],
        dav_host: &dh,
        dav_port: dp,
        password,
        password_login: password_login(state),
    })
}

/// The file name a profile for `email` is saved as.
pub(crate) fn mobileconfig_filename(email: &str) -> String {
    format!("{}.mobileconfig", email.replace('@', "_at_").replace(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+')), "_"))
}

async fn mobileconfig(AxState(state): AxState<State>, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    let Some(email) = q.get("email").and_then(|e| crate::util::normalize_address(e)) else {
        return (StatusCode::BAD_REQUEST, "email is required").into_response();
    };
    let body = mobileconfig_profile(&state, &headers, &email, None).await;
    (
        [
            (header::CONTENT_TYPE, "application/x-apple-aspen-config".to_string()),
            (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{}\"", mobileconfig_filename(&email))),
        ],
        body,
    )
        .into_response()
}

async fn healthz() -> Response {
    text("text/plain", "ok\n".into())
}

async fn readyz(AxState(state): AxState<State>) -> Response {
    if state.shutdown.is_cancelled() {
        return (StatusCode::SERVICE_UNAVAILABLE, "shutting down\n").into_response();
    }
    match sqlx::query("SELECT 1").execute(&state.db.pool).await {
        Ok(_) => text("text/plain", "ready\n".into()),
        Err(_) => (StatusCode::SERVICE_UNAVAILABLE, "database unavailable\n").into_response(),
    }
}

async fn metrics(AxState(state): AxState<State>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap) -> Response {
    let w = &state.config.web;
    if !w.metrics {
        return StatusCode::NOT_FOUND.into_response();
    }
    let allowed_ip = crate::util::ip_in_list(peer.ip(), &w.metrics_allow);
    let token_ok = match &w.metrics_token_file {
        Some(f) => {
            let want = std::fs::read_to_string(f).unwrap_or_default();
            let want = want.trim();
            let got = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer ")).unwrap_or("");
            !want.is_empty() && subtle::ConstantTimeEq::ct_eq(want.as_bytes(), got.trim().as_bytes()).into()
        }
        None => false,
    };
    if !allowed_ip && !token_ok {
        return StatusCode::FORBIDDEN.into_response();
    }
    text("text/plain; version=0.0.4", crate::metrics::render(&state).await)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wkd_hash_matches_the_draft_example() {
        // draft-koch-openpgp-webkey-service §3.1: Joe.Doe@Example.ORG.
        assert_eq!(wkd_hash("Joe.Doe"), "iy9q119eutrkn8s1mk4r39qejnbu3n5q");
        assert_eq!(wkd_hash("joe.doe"), wkd_hash("JOE.DOE"));
    }
}

#[cfg(test)]
#[path = "wellknown_tests.rs"]
mod wellknown_tests;
