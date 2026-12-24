//! JMAP (RFC 8620 core, RFC 8621 mail, RFC 9425 quota).
//!
//! Endpoints: `/.well-known/jmap` (session), `/jmap/api`, `/jmap/upload/{account}`,
//! `/jmap/download/{account}/{blob}/{name}`, `/jmap/eventsource`,
//! `/jmap/rest/{method}` (one call a request, call.rs),
//! `/jmap/file/{account}/{node}` (filenode_write.rs).
//! Authentication: HTTP Basic (account password or app token) or
//! `Authorization: Bearer` with a token holding the `jmap` scope, or one from
//! the identity provider for mail, calendars, contacts or files (without mail,
//! for that data alone: without_mail.rs). GETs also
//! accept a console session cookie (EventSource can't send headers); POSTs
//! never do, so cookies can't be used for cross-site requests. Over HTTPS
//! with `[tls] client_ca`, a verified client certificate signs in too
//! (without an `Authorization` header, or with Basic and an empty password
//! naming the account), except on requests other sites make.
mod blob;
mod call;
mod compose;
mod copy;
mod dav;
mod extra;
pub(crate) mod filenode;
mod filenode_plan;
mod filenode_share;
mod filenode_write;
mod invitations;
mod mail;
mod mail_sharing;
mod mailbox_query;
mod masked;
mod search;
pub(crate) mod shared;
pub(crate) mod shared_mailbox;
pub mod notify;
mod participants;
mod preferences;
pub mod push;
pub(crate) mod tasks;
mod za_rest;
mod za_dav;
mod za_events;
mod submission;
mod unified_diff;
mod without_mail;
mod ws;
pub(crate) mod rest;

pub(crate) use dav::RememberedQueries;
pub(crate) use mail::{flag_to_keyword, keyword_to_flag};
pub(crate) use without_mail::StateCipher;

use crate::db::Account;
use crate::auth::Reach;
use crate::external::PeerCert;
use crate::state::State;
use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path, Query, State as AxState};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use axum::{Json, Router};
use base64::Engine;
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::net::SocketAddr;

pub const CORE: &str = "urn:ietf:params:jmap:core";
pub const MAIL: &str = "urn:ietf:params:jmap:mail";
pub const SUBMISSION: &str = "urn:ietf:params:jmap:submission";
pub const QUOTA: &str = "urn:ietf:params:jmap:quota";
pub const VACATION: &str = "urn:ietf:params:jmap:vacationresponse";
pub const SIEVE: &str = "urn:ietf:params:jmap:sieve";
pub const BLOB: &str = "urn:ietf:params:jmap:blob";
pub const MDN: &str = "urn:ietf:params:jmap:mdn";
pub const WEBSOCKET: &str = "urn:ietf:params:jmap:websocket";
pub const CALENDARS: &str = "urn:ietf:params:jmap:calendars";
/// CalendarPreferences (draft-ietf-jmap-calendars-09 §1.6.2, the last to have it).
pub const CALENDAR_PREFERENCES: &str = "urn:ietf:params:jmap:calendars:preferences";
pub const CONTACTS: &str = "urn:ietf:params:jmap:contacts";
pub const PRINCIPALS: &str = "urn:ietf:params:jmap:principals";
/// RFC 9670 section 2.2: Principal/getAvailability.
pub const PRINCIPALS_AVAILABILITY: &str = "urn:ietf:params:jmap:principals:availability";
/// RFC 9219: S/MIME signatures checked by the server.
pub const SMIME_VERIFY: &str = "urn:ietf:params:jmap:smimeverify";
/// JMAP for Tasks (draft-ietf-jmap-tasks): task lists and tasks.
pub const TASKS: &str = "urn:ietf:params:jmap:tasks";
/// Fastmail's masked email addresses (aliases made on demand).
pub const MASKED_EMAIL: &str = "https://www.fastmail.com/dev/maskedemail";
/// Files (draft-ietf-jmap-filenode), the ones WebDAV serves.
pub const FILENODE: &str = "urn:ietf:params:jmap:filenode";
/// Mail the server brings back later (src/snooze.rs).
pub const SNOOZE: &str = "urn:ietf:params:jmap:mail:snooze";
/// RFC 9670 §1.5.2: whose account it is, as a principal.
pub const PRINCIPALS_OWNER: &str = "urn:ietf:params:jmap:principals:owner";
pub const REST: &str = "urn:ietf:params:jmap:rest";
pub const BACKEND_INFO: &str = "urn:ietf:params:jmap:backendinfo";
pub const DEBUG: &str = "urn:ietf:params:jmap:debug";
/// DAV invitations and their answers, documented in docs/JMAP-INVITATIONS.md.
/// RFC 8620 §1.8: a URL in the vendor's domain.
pub const SHARE_INVITATIONS: &str = "https://pinal.tech/jmap/share-invitations";
/// Capabilities a request may name in `using`.
const KNOWN: [&str; 25] = [
    SHARE_INVITATIONS,
    CALENDAR_PREFERENCES,
    PRINCIPALS_OWNER, REST, BACKEND_INFO, DEBUG,
    SNOOZE,
    FILENODE,
    CORE, MAIL, SUBMISSION, QUOTA, VACATION, SIEVE, BLOB, MDN, WEBSOCKET, CALENDARS, CONTACTS, PRINCIPALS, PRINCIPALS_AVAILABILITY, SMIME_VERIFY, TASKS, MASKED_EMAIL,
    push::VAPID_CAP,
];
const MAX_CALLS: usize = 64;
const MAX_REQUEST: usize = 10 * 1024 * 1024;
pub const MAX_OBJECTS: usize = 1000;

pub fn routes(state: State) -> Router {
    let upload_limit = state.settings().limits.max_message_bytes as usize + 1024;
    let jmap = Router::new()
        .route("/.well-known/jmap", get(session))
        .route("/jmap/session", get(session))
        .route("/jmap/api", post(api).layer(DefaultBodyLimit::max(MAX_REQUEST)))
        .route("/jmap/rest/{*method}", post(call::post).layer(DefaultBodyLimit::max(MAX_REQUEST)))
        .route("/jmap/upload/{account}", post(upload).layer(DefaultBodyLimit::max(upload_limit)))
        .route("/jmap/upload/{account}/", post(upload).layer(DefaultBodyLimit::max(upload_limit)))
        .route("/jmap/download/{account}/{blob}/{name}", get(download))
        .route("/jmap/eventsource", get(eventsource))
        .route("/jmap/ws", any(ws::upgrade))
        .with_state(state.clone());
    // The Pinal Mail REST API sits on the same engine, with its ciphertext
    // routes for zero-access accounts and their opaque push (JMAP's push
    // refuses those accounts, as all of JMAP does).
    jmap.merge(rest::routes(state.clone())).merge(za_rest::routes(state.clone())).merge(za_events::routes(state.clone())).merge(za_dav::routes(state.clone())).merge(filenode_write::routes(state))
}

fn problem(status: StatusCode, kind: &str, detail: &str) -> Response {
    let body = json!({"type": kind, "status": status.as_u16(), "detail": detail});
    (status, [(header::CONTENT_TYPE, "application/problem+json")], body.to_string()).into_response()
}

fn storage_error(what: &str, e: &anyhow::Error) -> Response {
    tracing::error!("{what}: {e:#}");
    problem(StatusCode::INTERNAL_SERVER_ERROR, "about:blank", "Storage error.")
}

fn unauthorized(state: &State, headers: &HeaderMap) -> Response {
    let mut r = problem(StatusCode::UNAUTHORIZED, "about:blank", "Authentication required.");
    r.headers_mut().insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Basic realm=\"Picacho Server\", charset=\"UTF-8\""));
    crate::resource::offer(state, &base_url(state, headers), None, false, &mut r);
    r
}

const ZERO_ACCESS: &str = "Pinal Mail is zero-access: use an app password from accounts.pinal.tech/account#privacy (Open mode), or the Picacho app.";

fn secure(state: &State, headers: &HeaderMap, peer: SocketAddr) -> bool {
    let sec = state.settings().security.clone();
    state.config.web.tls
        || headers.get("x-forwarded-proto").and_then(|v| v.to_str().ok()) == Some("https")
            && crate::util::ip_in_list(peer.ip(), &state.config.web.trusted_proxies)
        || !sec.require_tls_for_auth
        || (sec.allow_plaintext_localhost && crate::util::is_loopback(peer.ip()))
}

/// Authenticate a JMAP request. `allow_cookie` for GET endpoints only.
#[allow(clippy::result_large_err)]
async fn authenticate(state: &State, headers: &HeaderMap, peer: SocketAddr, cert: &PeerCert, allow_cookie: bool) -> Result<(Account, Reach), Response> {
    authenticate_access(state, headers, peer, cert, allow_cookie).await.map(|x| (x.0, x.2))
}

/// Like `authenticate`, also returning the access level (read-only tokens).
#[allow(clippy::result_large_err)]
async fn authenticate_access(
    state: &State,
    headers: &HeaderMap,
    peer: SocketAddr,
    cert: &PeerCert,
    allow_cookie: bool,
) -> Result<(Account, crate::auth::Access, Reach), Response> {
    use crate::auth::{access, Access, AuthError, Service};
    // A verified client certificate (src/external.rs) signs in with full
    // access, as a password does: here when Basic names the account, after
    // the console cookie when there's no Authorization header.
    let refused = |e: AuthError| match e {
        AuthError::ZeroAccess => problem(StatusCode::FORBIDDEN, "about:blank", ZERO_ACCESS),
        AuthError::NotPermitted => problem(StatusCode::FORBIDDEN, "about:blank", "This client certificate can't sign in here."),
        _ => unauthorized(state, headers),
    };
    if headers.contains_key(header::AUTHORIZATION) {
        if let Some(r) = crate::external::http_login(state, cert, headers, Service::Jmap).await {
            return r.map(|a| (a, Access::Write, Reach::ALL)).map_err(refused);
        }
    }
    let auth = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).unwrap_or("");
    if let Some(t) = auth.strip_prefix("Bearer ").map(str::trim) {
        return match crate::auth::bearer_principal(state, t).await {
            // Tokens can't read a zero-access account's mail (src/auth.rs,
            // `zero_access_login`): its apps use /v1/mail/za/*, push included.
            Some(p) if crate::za::is_zero_access(state, p.account.id).await => Err(problem(StatusCode::FORBIDDEN, "about:blank", ZERO_ACCESS)),
            Some(p) => match access(&p.scopes, Service::Jmap) {
                Access::None => Err(problem(StatusCode::FORBIDDEN, "about:blank", "This token doesn't grant JMAP access.")),
                lvl => Ok((p.account, lvl, Reach::of(&p.scopes))),
            },
            None => {
                let mut r = unauthorized(state, headers);
                let c = crate::resource::challenge(state, &base_url(state, headers), Some("invalid_token"));
                if let Ok(v) = HeaderValue::from_str(&c) {
                    r.headers_mut().insert(header::WWW_AUTHENTICATE, v);
                }
                Err(r)
            }
        };
    }
    if let Some(b) = auth.strip_prefix("Basic ") {
        if !secure(state, headers, peer) {
            return Err(problem(StatusCode::FORBIDDEN, "about:blank", "Basic authentication requires HTTPS."));
        }
        let decoded = base64::engine::general_purpose::STANDARD.decode(b.trim()).map_err(|_| unauthorized(state, headers))?;
        let s = String::from_utf8_lossy(&decoded).to_string();
        let (user, pass) = s.split_once(':').ok_or_else(|| unauthorized(state, headers))?;
        return match crate::auth::login_service(state, user, pass, peer.ip(), Service::Jmap).await {
            Ok((a, lvl)) if crate::auth::is_token(pass) => {
                let scopes = crate::auth::bearer_principal(state, pass).await.map(|p| p.scopes);
                // It may have run out since the line above.
                scopes.map(|s| (a, lvl, Reach::of(&s))).ok_or_else(|| unauthorized(state, headers))
            }
            Ok((a, lvl)) => Ok((a, lvl, Reach::ALL)),
            Err(crate::auth::AuthError::PasswordDisabled) => {
                Err(problem(StatusCode::FORBIDDEN, "about:blank", "Account passwords are turned off; use an app password or OAuth."))
            }
            Err(crate::auth::AuthError::Banned) => Err(problem(StatusCode::TOO_MANY_REQUESTS, "about:blank", "Too many failed logins.")),
            Err(crate::auth::AuthError::ZeroAccess) => Err(problem(StatusCode::FORBIDDEN, "about:blank", ZERO_ACCESS)),
            Err(_) => Err(unauthorized(state, headers)),
        };
    }
    if allow_cookie {
        if let Some(c) = headers.get(header::COOKIE).and_then(|v| v.to_str().ok()) {
            if let Some(tok) = c.split(';').find_map(|x| x.trim().strip_prefix("pm_session=")) {
                if let Ok(Some(id)) = state.db.session_account(&crate::util::sha256_hex(tok.as_bytes())).await {
                    if let Ok(Some(a)) = state.db.get_account(id).await {
                        if a.active && crate::za::is_zero_access(state, a.id).await {
                            return Err(problem(StatusCode::FORBIDDEN, "about:blank", ZERO_ACCESS));
                        }
                        if a.active {
                            return Ok((a, Access::Write, Reach::ALL));
                        }
                    }
                }
            }
        }
    }
    if let Some(r) = crate::external::http_login(state, cert, headers, Service::Jmap).await {
        return r.map(|a| (a, Access::Write, Reach::ALL)).map_err(refused);
    }
    Err(unauthorized(state, headers))
}

pub fn account_id(a: &Account) -> String {
    format!("a{}", a.id)
}

pub fn base_url(state: &State, headers: &HeaderMap) -> String {
    if let Some(u) = &state.config.web.public_url {
        return u.trim_end_matches('/').to_string();
    }
    let host = headers.get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or("localhost");
    let scheme = if state.config.web.tls || headers.get("x-forwarded-proto").and_then(|v| v.to_str().ok()) == Some("https") {
        "https"
    } else {
        "http"
    };
    format!("{scheme}://{host}")
}

async fn session(AxState(state): AxState<State>, ConnectInfo(peer): ConnectInfo<SocketAddr>, cert: PeerCert, headers: HeaderMap) -> Response {
    let (a, level, reach) = match authenticate_access(&state, &headers, peer, &cert, true).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let mut session = session_object(&state, &a, level, reach, &base_url(&state, &headers)).await;
    session["state"] = json!(session_state(&state, &a, level, reach).await);
    Json(session).into_response()
}

/// The Session object's `state`, and what answers give as `sessionState`:
/// it changes when anything in the object does (RFC 8620 §2), and with
/// nothing else, as apps read the session again, over a new connection,
/// when it moves.
async fn session_state(state: &State, a: &Account, level: crate::auth::Access, reach: Reach) -> String {
    use sha2::Digest;
    // The addresses are as the request came in.
    let mut session = session_object(state, a, level, reach, "").await;
    // This one is a time from now, given by the second.
    if let Some(ext) = session.pointer_mut(&format!("/accounts/{}/accountCapabilities/urn:ietf:params:jmap:submission/submissionExtensions", account_id(a))).and_then(Value::as_object_mut) {
        ext.remove("FUTURERELEASE");
    }
    hex::encode(&sha2::Sha256::digest(session.to_string())[..12])
}

/// The Session object (RFC 8620 §2) without its `state`.
async fn session_object(state: &State, a: &Account, level: crate::auth::Access, reach: Reach, base: &str) -> Value {
    let id = account_id(a);
    let max_upload = state.settings().limits.max_message_bytes;
    let mut caps = json!({
            CORE: {
                "maxSizeUpload": max_upload,
                "maxConcurrentUpload": 4,
                "maxSizeRequest": MAX_REQUEST,
                "maxConcurrentRequests": 8,
                "maxCallsInRequest": MAX_CALLS,
                "maxObjectsInGet": MAX_OBJECTS,
                "maxObjectsInSet": MAX_OBJECTS,
                "collationAlgorithms": ["i;ascii-casemap", "i;unicode-casemap"],
            },
            MAIL: {},
            SUBMISSION: {},
            QUOTA: {},
            VACATION: {},
            SIEVE: {"implementation": "Picacho Server"},
            BLOB: {},
            MDN: {},
            WEBSOCKET: {"url": ws_url(base), "supportsPush": true},
            CALENDARS: {},
            CALENDAR_PREFERENCES: {},
            CONTACTS: {},
            PRINCIPALS: {},
            PRINCIPALS_AVAILABILITY: {},
            SMIME_VERIFY: {},
            TASKS: {},
            MASKED_EMAIL: {},
            SNOOZE: {},
            REST: {},
            BACKEND_INFO: {"product": {"name": "Picacho Server", "version": env!("CARGO_PKG_VERSION")}, "backend": null, "environment": null, "capabilityOverrides": null},
            DEBUG: {},
    });
    if let Some(k) = push::application_server_key(state).await {
        caps[push::VAPID_CAP] = json!({"applicationServerKey": k});
    }
    let files = if reach.files > crate::auth::Access::None {
        filenode::capability(state, base, a).await.unwrap_or_else(|e| {
            tracing::warn!("jmap: files of {}: {e:#}", a.id);
            None
        })
    } else {
        None
    };
    if files.is_some() {
        caps[FILENODE] = json!({});
    }
    // Accounts that share mailboxes with this one (shared.rs).
    let shared = shared::shared_accounts(state, a, reach).await.unwrap_or_else(|e| {
        tracing::warn!("jmap: shared accounts of {}: {e:#}", a.id);
        vec![]
    });
    let mut session = json!({
        "capabilities": caps,
        "accounts": {
            id.clone(): {
                "name": a.email,
                "isPersonal": true,
                "isReadOnly": !reach.mail && level < crate::auth::Access::Write,
                "accountCapabilities": {
                    MAIL: {
                        "maxMailboxesPerEmail": 1,
                        "maxMailboxDepth": 32,
                        "maxSizeMailboxName": 255,
                        "maxSizeAttachmentsPerEmail": max_upload,
                        "emailQuerySortOptions": ["receivedAt", "sentAt", "size", "from", "to", "subject", "hasKeyword"],
                        "mayCreateTopLevelMailbox": true,
                    },
                    SUBMISSION: submission_caps(state),
                    QUOTA: {},
                    VACATION: {},
                    BLOB: {
                        "maxSizeBlobSet": max_upload,
                        "maxDataSources": blob::MAX_DATA_SOURCES,
                        "supportedTypeNames": ["Email", "Thread", "Mailbox"],
                        "supportedDigestAlgorithms": ["sha", "sha-256"],
                    },
                    MDN: {},
                    CALENDARS: {"maxCalendarsPerEvent": 1, "minDateTime": "1970-01-01T00:00:00", "maxDateTime": "2200-01-01T00:00:00",
                        "maxExpandedQueryDuration": "P400D", "maxParticipantsPerEvent": 1000, "mayCreateCalendar": true},
                    CALENDAR_PREFERENCES: {},
                    CONTACTS: {"maxAddressBooksPerCard": 1, "mayCreateAddressBook": true},
                    PRINCIPALS: {"currentUserPrincipalId": format!("P{}", a.id)},
                    // Principal/getAvailability takes at most 370 days.
                    PRINCIPALS_AVAILABILITY: {"maxAvailabilityDuration": "P370D"},
                    SMIME_VERIFY: {},
                    TASKS: {"minDateTime": "1970-01-01T00:00:00", "maxDateTime": "2200-01-01T00:00:00", "mayCreateTaskList": true},
                    MASKED_EMAIL: {},
                    PRINCIPALS_OWNER: shared::owner_capability(a, a),
                    SNOOZE: {},
                    REST: {},
                    DEBUG: {},
                    SIEVE: {
                        "maxSizeScriptName": 128,
                        "maxSizeScript": crate::sieve::MAX_SCRIPT_BYTES,
                        "maxNumberScripts": crate::sieve::MAX_SCRIPTS,
                        "maxNumberRedirects": 8,
                        "sieveExtensions": crate::sieve::parse::EXTENSIONS,
                        "notificationMethods": ["mailto"],
                        "externalLists": ["urn"],
                    },
                },
            },
        },
        "primaryAccounts": {MAIL: id, SUBMISSION: id, QUOTA: id, CORE: id, VACATION: id, SIEVE: id, BLOB: id, MDN: id, CALENDARS: id, CALENDAR_PREFERENCES: id, CONTACTS: id, PRINCIPALS: id, PRINCIPALS_AVAILABILITY: id, SMIME_VERIFY: id, TASKS: id, MASKED_EMAIL: id, SNOOZE: id},
        "username": a.email,
        "apiUrl": format!("{base}/jmap/api"),
        "apiUrlRest": call::url(base),
        "downloadUrl": format!("{base}/jmap/download/{{accountId}}/{{blobId}}/{{name}}?type={{type}}"),
        "uploadUrl": format!("{base}/jmap/upload/{{accountId}}/"),
        "eventSourceUrl": format!("{base}/jmap/eventsource?types={{types}}&closeafter={{closeafter}}&ping={{ping}}"),
    });
    if let Some(f) = files {
        let own = account_id(a);
        session["accounts"][&own]["accountCapabilities"][FILENODE] = f;
        session["primaryAccounts"][FILENODE] = json!(own);
    }
    if invitations::offered(state, a, reach).await {
        let own = account_id(a);
        session["capabilities"][SHARE_INVITATIONS] = json!({});
        session["accounts"][&own]["accountCapabilities"][SHARE_INVITATIONS] = json!({"maxCommentLength": crate::dav::invites::MAX_COMMENT});
        session["primaryAccounts"][SHARE_INVITATIONS] = json!(own);
    }
    let none = crate::auth::Access::None;
    let (calendars, contacts) = (reach.calendars > none, reach.contacts > none);
    let offered = [(calendars, CALENDARS), (calendars, CALENDAR_PREFERENCES), (calendars, TASKS), (calendars, PRINCIPALS_AVAILABILITY), (contacts, CONTACTS), (reach.send, SUBMISSION), (reach.settings, VACATION), (reach.settings, SIEVE), (reach.settings, MASKED_EMAIL)];
    for (_, cap) in offered.iter().filter(|(on, _)| !on) {
        let own = account_id(a);
        for listed in ["/capabilities".to_string(), "/primaryAccounts".into(), format!("/accounts/{own}/accountCapabilities")] {
            if let Some(o) = session.pointer_mut(&listed).and_then(Value::as_object_mut) {
                o.remove(*cap);
            }
        }
    }
    without_mail::trim_session(&mut session, &account_id(a), reach);
    for (owner, view) in &shared {
        let mut kinds = shared::dav_kinds(state, owner, view).await.unwrap_or_else(|e| {
            tracing::warn!("jmap: shared collections of {}: {e:#}", owner.id);
            Default::default()
        });
        kinds.within(reach);
        if !view.has_mail() && kinds == Default::default() && reach != Reach::ALL {
            continue;
        }
        session["accounts"][account_id(owner)] = shared::session_account(a, owner, view, &kinds, max_upload as i64);
        if kinds.files {
            session["accounts"][account_id(owner)]["accountCapabilities"][FILENODE] = filenode::offered(base, owner, false);
            session["capabilities"][FILENODE] = json!({});
        }
    }
    session
}

/// `wss://` (or `ws://` for local http) for the WebSocket endpoint.
fn ws_url(base: &str) -> String {
    let rest = base.strip_prefix("https://").map(|r| format!("wss://{r}")).or_else(|| base.strip_prefix("http://").map(|r| format!("ws://{r}")));
    format!("{}/jmap/ws", rest.unwrap_or_else(|| base.to_string()))
}

/// The submission capability: holding for later (FUTURERELEASE) and the
/// envelope parameters EmailSubmission accepts.
fn submission_caps(state: &State) -> Value {
    let hold = crate::submit::max_hold_secs(state);
    let mut ext = serde_json::Map::new();
    ext.insert("DSN".into(), json!([]));
    ext.insert("REQUIRETLS".into(), json!([]));
    ext.insert("DELIVERBY".into(), json!(["60"]));
    ext.insert("MT-PRIORITY".into(), json!(["MIXER"]));
    ext.insert("SIZE".into(), json!([state.settings().limits.max_message_bytes.to_string()]));
    if hold > 0 {
        let until = crate::time::Utc::now() + jiff::SignedDuration::from_secs(hold);
        ext.insert("FUTURERELEASE".into(), json!([hold.to_string(), until.strftime("%Y-%m-%dT%H:%M:%SZ").to_string()]));
    }
    json!({"maxDelayedSend": hold, "submissionExtensions": ext})
}

/// A method error (`["error", {...}, callId]`).
#[derive(Debug)]
pub struct MethodError(pub &'static str, pub String);

impl MethodError {
    pub fn invalid(d: impl Into<String>) -> Self {
        MethodError("invalidArguments", d.into())
    }
}

impl From<anyhow::Error> for MethodError {
    fn from(e: anyhow::Error) -> Self {
        // The error's own text can hold paths, SQL or someone's mail, so the
        // client gets only what finds it in the log.
        let reference = hex::encode(crate::util::random_bytes::<6>());
        tracing::error!("jmap: {e:#} (reference {reference})");
        MethodError("serverFail", format!("Internal error, reference {reference}."))
    }
}

pub struct Ctx {
    pub state: State,
    pub account: Account,
    /// Creation id -> server id, shared by every method in the request.
    pub created: HashMap<String, String>,
    pub using: Vec<String>,
    /// `jmap:read` tokens may not change anything.
    pub read_only: bool,
    pub reach: Reach,
    /// Set when `account` is another's, shared with the sign-in: the
    /// mailboxes it may see and what it may do in them (`shared.rs`).
    pub view: Option<std::sync::Arc<shared::SharedView>>,
}

impl Ctx {
    /// Resolve `#creationId` references.
    pub fn id(&self, s: &str) -> String {
        match s.strip_prefix('#') {
            Some(c) => self.created.get(c).cloned().unwrap_or_else(|| s.to_string()),
            None => s.to_string(),
        }
    }

    pub fn check_account(&self, args: &Value) -> Result<(), MethodError> {
        match args.get("accountId").and_then(|v| v.as_str()) {
            Some(a) if a == account_id(&self.account) => Ok(()),
            Some(_) => Err(MethodError("accountNotFound", "No such account.".into())),
            None => Err(MethodError::invalid("accountId is required")),
        }
    }
}

/// Evaluate a JSON Pointer with JMAP's `*` (map over arrays, flattening).
fn pointer(v: &Value, path: &str) -> Option<Value> {
    if path.is_empty() || path == "/" {
        return Some(v.clone());
    }
    let mut parts = path.trim_start_matches('/').splitn(2, '/');
    let head = parts.next()?.replace("~1", "/").replace("~0", "~");
    let rest = parts.next().map(|r| format!("/{r}")).unwrap_or_default();
    match v {
        Value::Array(arr) if head == "*" => {
            let mut out = vec![];
            for x in arr {
                match pointer(x, &rest)? {
                    Value::Array(inner) if !rest.is_empty() => out.extend(inner),
                    other => out.push(other),
                }
            }
            Some(Value::Array(out))
        }
        Value::Array(arr) => pointer(arr.get(head.parse::<usize>().ok()?)?, &rest),
        Value::Object(o) => pointer(o.get(&head)?, &rest),
        _ => None,
    }
}

/// Replace `#arg: {resultOf, name, path}` with the referenced values.
fn resolve_refs(args: &mut Map<String, Value>, responses: &[Value]) -> Result<(), MethodError> {
    let keys: Vec<String> = args.keys().filter(|k| k.starts_with('#')).cloned().collect();
    for k in keys {
        let r = args.remove(&k).unwrap();
        let (Some(of), Some(name), Some(path)) =
            (r.get("resultOf").and_then(|v| v.as_str()), r.get("name").and_then(|v| v.as_str()), r.get("path").and_then(|v| v.as_str()))
        else {
            return Err(MethodError("invalidResultReference", "Malformed result reference.".into()));
        };
        let src = responses
            .iter()
            .find(|resp| resp[2].as_str() == Some(of) && resp[0].as_str() == Some(name))
            .ok_or_else(|| MethodError("invalidResultReference", format!("No {name} result for {of}.")))?;
        let v = pointer(&src[1], path).ok_or_else(|| MethodError("invalidResultReference", format!("Path {path} not found.")))?;
        let plain = k.trim_start_matches('#').to_string();
        if args.contains_key(&plain) {
            return Err(MethodError::invalid(format!("{plain} given twice")));
        }
        args.insert(plain, v);
    }
    Ok(())
}

async fn api(
    AxState(state): AxState<State>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    cert: PeerCert,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (account, level, reach) = match authenticate_access(&state, &headers, peer, &cert, false).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let req: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => return problem(StatusCode::BAD_REQUEST, "urn:ietf:params:jmap:error:notJSON", &e.to_string()),
    };
    match call::run(&state, account, level, reach, &req).await {
        Ok(out) => Json(out).into_response(),
        Err((kind, detail)) => problem(StatusCode::BAD_REQUEST, kind, &detail),
    }
}

/// Run a JMAP request object (HTTP POST or a WebSocket Request). An error
/// is a request-level problem: (type, detail).
pub async fn process(state: &State, account: Account, level: crate::auth::Access, reach: Reach, req: &Value) -> Result<Value, (&'static str, String)> {
    let (Some(using), Some(calls)) = (req.get("using").and_then(|v| v.as_array()), req.get("methodCalls").and_then(|v| v.as_array())) else {
        return Err(("urn:ietf:params:jmap:error:notRequest", "using and methodCalls are required".into()));
    };
    let using: Vec<String> = using.iter().filter_map(|u| u.as_str().map(String::from)).collect();
    for u in &using {
        if !KNOWN.contains(&u.as_str()) {
            return Err(("urn:ietf:params:jmap:error:unknownCapability", format!("Unknown capability {u}")));
        }
    }
    if calls.len() > MAX_CALLS {
        return Err(("urn:ietf:params:jmap:error:limit", "Too many method calls".into()));
    }
    let mut ctx = Ctx { state: state.clone(), account, created: HashMap::new(), using, read_only: level == crate::auth::Access::Read, reach, view: None };
    if let Some(c) = req.get("createdIds").and_then(|v| v.as_object()) {
        for (k, v) in c {
            if let Some(v) = v.as_str() {
                ctx.created.insert(k.clone(), v.to_string());
            }
        }
    }
    // The one error here is the key of the states: each call's then.
    let states = without_mail::States::of(state, reach).await.map_err(MethodError::from);
    let mut responses: Vec<Value> = vec![];
    for call in calls {
        let (Some(name), Some(args), Some(call_id)) = (call.get(0).and_then(|v| v.as_str()), call.get(1), call.get(2).and_then(|v| v.as_str())) else {
            return Err(("urn:ietf:params:jmap:error:notRequest", "Malformed method call".into()));
        };
        let mut args = match args.as_object() {
            Some(o) => o.clone(),
            None => {
                responses.push(json!(["error", {"type": "invalidArguments"}, call_id]));
                continue;
            }
        };
        if let Err(e) = resolve_refs(&mut args, &responses) {
            responses.push(json!(["error", {"type": e.0, "description": e.1}, call_id]));
            continue;
        }
        let checked = match &states {
            Ok(s) => without_mail::check(reach, name).and_then(|()| if name == "Core/echo" { Ok(()) } else { s.read_args(&mut args) }).map(|()| s),
            Err(e) => Err(MethodError(e.0, e.1.clone())),
        };
        let states = match checked {
            Ok(s) => s,
            Err(e) => {
                responses.push(json!(["error", {"type": e.0, "description": e.1}, call_id]));
                continue;
            }
        };
        let args = Value::Object(args);
        match mail::call(&mut ctx, name, &args).await {
            Ok(outs) => {
                for (n, mut v) in outs {
                    if n != "Core/echo" {
                        states.show_in(&mut v);
                    }
                    responses.push(json!([n, v, call_id]));
                }
            }
            Err(e) => responses.push(json!(["error", {"type": e.0, "description": e.1}, call_id])),
        }
    }
    let mut out = json!({"methodResponses": responses, "sessionState": session_state(state, &ctx.account, level, reach).await});
    if req.get("createdIds").is_some() {
        out["createdIds"] = json!(ctx.created);
    }
    Ok(out)
}

async fn upload(
    AxState(state): AxState<State>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    cert: PeerCert,
    Path(account): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (a, reach) = match authenticate(&state, &headers, peer, &cert, false).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    if !reach.adds() {
        return problem(StatusCode::FORBIDDEN, "about:blank", "This token has read-only access.");
    }
    // For an account shared with the sign-in, it's still the sign-in's own
    // upload (shared.rs, `blob_bytes`).
    if account != account_id(&a) {
        match shared::shared_account(&state, &a, reach, &account).await {
            Ok(Some((_, view))) if !view.read_only() => {}
            Ok(Some(_)) => return problem(StatusCode::FORBIDDEN, "about:blank", "You may only read this account."),
            Ok(None) => return problem(StatusCode::NOT_FOUND, "about:blank", "No such account."),
            Err(e) => {
                tracing::error!("upload: {e:#}");
                return problem(StatusCode::INTERNAL_SERVER_ERROR, "about:blank", "Storage error.");
            }
        }
    }
    let ctype = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/octet-stream")
        .chars()
        .take(200)
        .collect::<String>();
    let key = match state.blobs.put_message(&body).await {
        Ok(k) => k,
        Err(e) => {
            tracing::error!("upload: {e:#}");
            return problem(StatusCode::INTERNAL_SERVER_ERROR, "about:blank", "Storage error.");
        }
    };
    let id = match state.db.add_upload(a.id, reach, &key, body.len() as i64, &ctype).await {
        Ok(id) => id,
        Err(e) => {
            tracing::error!("upload: {e:#}");
            return problem(StatusCode::INTERNAL_SERVER_ERROR, "about:blank", "Storage error.");
        }
    };
    (StatusCode::CREATED, Json(json!({"accountId": account, "blobId": format!("u{id}"), "type": ctype, "size": body.len()}))).into_response()
}

#[derive(serde::Deserialize)]
struct DownloadQuery {
    #[serde(rename = "type")]
    ctype: Option<String>,
}

async fn download(
    AxState(state): AxState<State>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    cert: PeerCert,
    Path((account, blob, name)): Path<(String, String, String)>,
    Query(q): Query<DownloadQuery>,
    headers: HeaderMap,
) -> Response {
    let (a, reach) = match authenticate(&state, &headers, peer, &cert, true).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    // The sign-in's own account, or one sharing mailboxes with it.
    let found = if account == account_id(&a) {
        mail::blob_bytes(&state, &a, reach, &blob).await
    } else {
        match shared::shared_account(&state, &a, reach, &account).await {
            Ok(Some((owner, view))) => shared::blob_bytes(&state, &owner, &view, reach, &blob).await,
            Ok(None) => return problem(StatusCode::NOT_FOUND, "about:blank", "No such account."),
            Err(e) => Err(e),
        }
    };
    let data = match found {
        Ok(Some(d)) => d,
        Ok(None) => return problem(StatusCode::NOT_FOUND, "about:blank", "Blob not found."),
        Err(e) => {
            tracing::error!("download: {e:#}");
            return problem(StatusCode::INTERNAL_SERVER_ERROR, "about:blank", "Storage error.");
        }
    };
    let ctype = q
        .ctype
        .filter(|t| t.len() < 128 && t.chars().all(|c| c.is_ascii_graphic() && c != ';' && c != '"'))
        .unwrap_or_else(|| "application/octet-stream".into());
    let safe_name: String = name.chars().filter(|c| !c.is_control() && *c != '"' && *c != '\\').take(200).collect();
    Response::builder()
        .header(header::CONTENT_TYPE, ctype)
        // Always a download, never rendered in the console's origin.
        .header(header::CONTENT_DISPOSITION, format!("attachment; filename=\"{safe_name}\""))
        .header("content-security-policy", "sandbox; default-src 'none'")
        .header(header::CACHE_CONTROL, "private, immutable, max-age=31536000")
        .body(Body::from(data))
        .unwrap()
}

#[derive(serde::Deserialize)]
struct EventQuery {
    ping: Option<u64>,
    closeafter: Option<String>,
    /// Comma-separated type names, or "*" (RFC 8620 7.3).
    types: Option<String>,
}

/// How often (in seconds) push looks at accounts shared with the sign-in.
pub(crate) const SHARED_EVERY: u64 = 3;

/// Every type a StateChange can name.
const PUSH_TYPES: &[&str] = &[
    "Email", "Mailbox", "Thread", "EmailDelivery", "EmailSubmission", "Identity", "Calendar", "CalendarEvent", "AddressBook", "ContactCard", "TaskList", "Task",
    "CalendarEventNotification", "TaskNotification", "ShareNotification", "MaskedEmail",
    "FileNode", "ParticipantIdentity", "CalendarPreferences",
    crate::dav::invites::INVITATION, crate::dav::invites::ANSWER,
];

/// The StateChange `changed` map for one account that moved from `since` to
/// `st`: the types that did (RFC 8620 §7.1), not every type whose state
/// string is another now, or an app that follows calendars would read them
/// again for each email. Contacts states carry the directory's (see
/// jmap/dav.rs), which moves by itself (`dir_moved`); `wanted` limits the
/// types (None: all).
/// Without mail in `reach`, only the types it may hear of.
pub(crate) async fn push_types(state: &State, account: i64, since: i64, st: i64, (dir, dir_moved): (Option<i64>, bool), reach: Reach, wanted: Option<&[String]>) -> serde_json::Map<String, Value> {
    let mut m = serde_json::Map::new();
    let kinds = match since.cmp(&st) {
        std::cmp::Ordering::Equal => Some(vec![]),
        std::cmp::Ordering::Less => state.db.kinds_changed(account, since).await.ok().flatten(),
        // Not a state of ours (the database was restored, say).
        std::cmp::Ordering::Greater => None,
    };
    let moved = |t: &str| {
        let Some(kinds) = &kinds else { return true };
        let any = |kind: &str, ops: &[&str]| kinds.iter().any(|(k, op)| k == kind && (ops.is_empty() || ops.contains(&op.as_str())));
        match t {
            "EmailDelivery" => any("Email", &["c"]),
            "Thread" => any("Thread", &[]) || any("Email", &["c", "d"]),
            "CalendarPreferences" => any("Calendar", &[]) || any("ParticipantIdentity", &[]),
            "AddressBook" | "ContactCard" => dir_moved || any(t, &[]),
            _ => any(t, &[]),
        }
    };
    let own = (!reach.mail).then(|| without_mail::types(reach));
    for t in PUSH_TYPES.iter().filter(|t| own.as_ref().is_none_or(|own| own.contains(t))) {
        if wanted.is_some_and(|w| !w.iter().any(|x| x == t)) || !moved(t) {
            continue;
        }
        let v = match (dir, *t) {
            (Some(d), "AddressBook" | "ContactCard") => format!("{st}.{d}"),
            _ => st.to_string(),
        };
        m.insert(t.to_string(), json!(v));
    }
    m
}

async fn eventsource(
    AxState(state): AxState<State>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    cert: PeerCert,
    Query(q): Query<EventQuery>,
    headers: HeaderMap,
) -> Response {
    let (a, reach) = match authenticate(&state, &headers, peer, &cert, true).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let states = match without_mail::States::of(&state, reach).await {
        Ok(s) => s,
        Err(e) => return storage_error("eventsource", &e),
    };
    let ping = q.ping.filter(|p| *p > 0).map(|p| p.clamp(5, 300));
    let close_after_state = q.closeafter.as_deref() == Some("state");
    let wanted: Option<Vec<String>> = q.types.as_deref().map(str::trim).filter(|t| !t.is_empty() && *t != "*").map(|t| t.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect());
    let mut start = state.db.state_for(a.id, reach).await.unwrap_or(0);
    // HTML's event source sends the id of the last event it had (each is
    // a pushState, `shared::push_state_text`): what moved since then, in
    // the sign-in's account and those shared with it, is sent at once.
    let resume = headers.get("last-event-id").and_then(|v| v.to_str().ok()).and_then(|id| shared::push_state_of(&states.read(id)?));
    if let Some((own, _)) = &resume {
        start = *own;
    }
    let wants_contacts = (reach.mail || reach.contacts > crate::auth::Access::None) && wanted.as_ref().is_none_or(|w| w.iter().any(|t| t == "AddressBook" || t == "ContactCard"));
    let dir_start = if wants_contacts && state.settings().directory.enabled && crate::directory::refresh(&state, &a).await.is_ok() { state.db.directory_state(a.id).await.ok() } else { None };
    // Accounts shared with the sign-in, at their states (shared.rs), or as
    // the last event had them (then looked at again at once).
    let (shared_start, look_shared) = match resume.and_then(|(_, m)| m) {
        Some(m) => (m, true),
        None => (shared::push_states(&state, &a, reach, wanted.as_deref()).await, false),
    };
    struct S {
        state: State,
        account: crate::db::Account,
        reach: Reach,
        states: without_mail::States,
        last: i64,
        dir: Option<i64>,
        shared: serde_json::Map<String, Value>,
        look_shared: bool,
        wanted: Option<Vec<String>>,
        wants_contacts: bool,
        ticks: u64,
        ping: Option<u64>,
        done: bool,
        close_after_state: bool,
        first: bool,
        started: std::time::Instant,
    }
    let init = S { state, account: a, reach, states, last: start, dir: dir_start, shared: shared_start, look_shared, wanted, wants_contacts, ticks: 0, ping, done: false, close_after_state, first: true, started: std::time::Instant::now() };
    let stream = futures::stream::unfold(init, |mut s| async move {
        if s.done {
            return None;
        }
        if s.first {
            s.first = false;
            return Some((Ok::<_, std::convert::Infallible>(Bytes::from_static(b": picacho\n\n")), s));
        }
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            s.ticks += 1;
            // Zero-access revocation ends the stream.
            if crate::za::kicked_since(&s.state, s.account.id, s.started) {
                return None;
            }
            let now = s.state.db.state_for(s.account.id, s.reach).await.unwrap_or(s.last);
            // The directory changes when other people do; look every few seconds.
            let mut dir = s.dir;
            if s.wants_contacts && s.state.settings().directory.enabled && s.ticks.is_multiple_of(5) && crate::directory::refresh(&s.state, &s.account).await.is_ok() {
                dir = s.state.db.directory_state(s.account.id).await.ok();
            }
            if !s.state.settings().directory.enabled {
                dir = None;
            }
            // Shared accounts move with their owners; look every few seconds.
            let mut shared_moved = serde_json::Map::new();
            if s.look_shared || s.ticks.is_multiple_of(SHARED_EVERY) {
                s.look_shared = false;
                let fresh = shared::push_states(&s.state, &s.account, s.reach, s.wanted.as_deref()).await;
                shared_moved = shared::moved(&s.shared, &fresh);
                s.shared = fresh;
            }
            if now != s.last || dir != s.dir || !shared_moved.is_empty() {
                let mut all = shared_moved;
                let changed = push_types(&s.state, s.account.id, s.last, now, (dir, dir != s.dir), s.reach, s.wanted.as_deref()).await;
                s.last = now;
                s.dir = dir;
                if !changed.is_empty() {
                    all.insert(account_id(&s.account), Value::Object(changed));
                }
                if all.is_empty() {
                    continue;
                }
                s.states.show_changed(&mut all);
                let ev = json!({"@type": "StateChange", "changed": all});
                if s.close_after_state {
                    s.done = true;
                }
                // The id resumes from here (Last-Event-ID).
                let id = s.states.show(shared::push_state_text(now, &s.shared));
                return Some((Ok(Bytes::from(format!("event: state\nid: {id}\ndata: {ev}\n\n"))), s));
            }
            if let Some(p) = s.ping {
                if s.ticks % p == 0 {
                    return Some((Ok(Bytes::from(format!("event: ping\ndata: {{\"interval\":{p}}}\n\n"))), s));
                }
            }
        }
    });
    Response::builder()
        .header(header::CONTENT_TYPE, "text/event-stream")
        .header(header::CACHE_CONTROL, "no-cache")
        .body(Body::from_stream(stream))
        .unwrap()
}
