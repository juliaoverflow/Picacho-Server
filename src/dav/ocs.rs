//! The parts of Nextcloud's (and ownCloud's) API that mail apps use to put
//! large attachments in the cloud and send links instead, so they can use
//! this server as a "Nextcloud" storage:
//!
//! - `/remote.php/dav/…`: the WebDAV tree under Nextcloud's address (the
//!   same as `/dav/…`; hrefs in answers name it the way it was asked).
//! - The OCS share API, `/ocs/v1.php/…` and `/ocs/v2.php/…`:
//!   `apps/files_sharing/api/v1/shares` (POST makes a public link, GET
//!   lists them) and `…/shares/<id>` (GET, PUT, DELETE), and
//!   `cloud/capabilities`. Only public read-only links (shareType 3,
//!   permissions 1), with a password if one is given; see src/dav/links.rs.
//!   Answers are XML unless `format=json` or `Accept: application/json`;
//!   v1 answers HTTP 200 with the OCS status code 100 for success, v2 the
//!   HTTP status itself (200 for success). Every OCS request must carry
//!   `OCS-APIRequest: true`, which other sites can't send (so a browser's
//!   remembered Basic credentials can't be used to make links).
//!
//! Sign-in is the same as for DAV (passwords, app passwords, DAV
//! passwords, tokens); making, changing or removing links needs a token
//! that may share files (`dav`, or `files.share` from the identity provider).
use super::{link_kept, link_password};
use super::links::{self, Filter, Listed, Refused};
use super::Principal;
use crate::state::State;
use axum::body::Body;
use axum::extract::{ConnectInfo, State as AxState};
use axum::http::{header, HeaderMap, HeaderValue, Method, Request, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::Router;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::SocketAddr;

/// Largest OCS request body.
const MAX_BODY: usize = 64 * 1024;
/// Most parameters, longest name and value taken in an OCS request.
const MAX_PARAMS: usize = 64;
const MAX_NAME: usize = 64;
const MAX_VALUE: usize = 8192;
/// Largest DAV answer whose hrefs are rewritten for `/remote.php/dav/`.
const MAX_REWRITE: usize = 64 * 1024 * 1024;

const SHARES: &str = "apps/files_sharing/api/v1/shares";

pub fn routes() -> Router<State> {
    let mut r = Router::new();
    for v in ["v1.php", "v2.php"] {
        r = r
            .route(&format!("/ocs/{v}/{SHARES}"), axum::routing::any(shares))
            .route(&format!("/ocs/{v}/{SHARES}/{{id}}"), axum::routing::any(share))
            .route(&format!("/ocs/{v}/cloud/capabilities"), axum::routing::any(capabilities));
    }
    r.layer(axum::extract::DefaultBodyLimit::max(MAX_BODY))
}

/// `/remote.php/dav/…`: the DAV tree (src/dav/mod.rs) at Nextcloud's address.
pub fn remote_routes() -> Router<State> {
    Router::new()
        .route("/remote.php/dav", axum::routing::any(remote_dav))
        .route("/remote.php/dav/", axum::routing::any(remote_dav))
        .route("/remote.php/dav/{*rest}", axum::routing::any(remote_dav))
}

// ------------------------------------------------------------------ answers

/// How an OCS request wants its answer.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Form {
    pub v2: bool,
    pub json: bool,
}

impl Form {
    pub fn of(uri: &Uri, headers: &HeaderMap) -> Form {
        let v2 = uri.path().starts_with("/ocs/v2.php/");
        let format = uri.query().and_then(|q| url::form_urlencoded::parse(q.as_bytes()).find(|(k, _)| k == "format").map(|(_, v)| v.to_ascii_lowercase()));
        let json = match format.as_deref() {
            Some("json") => true,
            Some(_) => false,
            None => headers.get(header::ACCEPT).and_then(|v| v.to_str().ok()).is_some_and(|a| a.to_ascii_lowercase().contains("application/json")),
        };
        Form { v2, json }
    }

    pub fn ok(&self, data: Value) -> Response {
        self.answer(StatusCode::OK, true, "OK", data)
    }

    pub fn fail(&self, code: StatusCode, message: &str) -> Response {
        self.answer(code, false, message, json!([]))
    }

    fn answer(&self, code: StatusCode, ok: bool, message: &str, data: Value) -> Response {
        let statuscode = match (ok, self.v2) {
            (true, true) => 200,
            (true, false) => 100,
            _ => code.as_u16(),
        };
        let meta = json!({"status": if ok { "ok" } else { "failure" }, "statuscode": statuscode, "message": message, "totalitems": "", "itemsperpage": ""});
        let doc = json!({"ocs": {"meta": meta, "data": data}});
        let (ctype, body) = if self.json { ("application/json; charset=utf-8", doc.to_string()) } else { ("text/xml; charset=UTF-8", to_xml(&doc)) };
        // v1 reports failures in the document only.
        let status = if self.v2 { code } else { StatusCode::OK };
        let mut r = (status, body).into_response();
        let h = r.headers_mut();
        h.insert(header::CONTENT_TYPE, HeaderValue::from_static(ctype));
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        r
    }
}

/// An OCS document as XML: objects as elements, list items as `element`,
/// true as 1 and false and null as empty (as Nextcloud writes them).
pub fn to_xml(doc: &Value) -> String {
    fn put(out: &mut String, name: &str, v: &Value) {
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') || name.as_bytes()[0].is_ascii_digit() {
            return;
        }
        out.push('<');
        out.push_str(name);
        out.push('>');
        match v {
            Value::Object(m) => m.iter().for_each(|(k, v)| put(out, k, v)),
            Value::Array(a) => a.iter().for_each(|v| put(out, "element", v)),
            Value::String(s) => out.push_str(&crate::xml::escape(s)),
            Value::Number(n) => out.push_str(&n.to_string()),
            Value::Bool(true) => out.push('1'),
            Value::Bool(false) | Value::Null => {}
        }
        out.push_str("</");
        out.push_str(name);
        out.push('>');
    }
    let mut out = String::from("<?xml version=\"1.0\"?>\n");
    if let Value::Object(m) = doc {
        m.iter().for_each(|(k, v)| put(&mut out, k, v));
    }
    out.push('\n');
    out
}

// ------------------------------------------------------------------ requests

/// An OCS request's parameters: the query's, then the body's (a form or a
/// JSON object of plain values) over them.
pub fn params(query: &str, ctype: &str, body: &[u8]) -> Result<HashMap<String, String>, &'static str> {
    let mut out = HashMap::new();
    let mut add = |k: String, v: String| -> Result<(), &'static str> {
        if k.len() > MAX_NAME || v.len() > MAX_VALUE {
            return Err("A parameter is too long");
        }
        out.insert(k, v);
        if out.len() > MAX_PARAMS {
            return Err("Too many parameters");
        }
        Ok(())
    };
    for (k, v) in url::form_urlencoded::parse(query.as_bytes()) {
        add(k.into_owned(), v.into_owned())?;
    }
    if body.iter().all(u8::is_ascii_whitespace) {
        return Ok(out);
    }
    if super::base_type(ctype).eq_ignore_ascii_case("application/json") {
        let Ok(Value::Object(m)) = serde_json::from_slice::<Value>(body) else { return Err("The request body isn't a JSON object") };
        for (k, v) in m {
            let v = match v {
                Value::String(s) => s,
                Value::Bool(b) => b.to_string(),
                Value::Number(n) => n.to_string(),
                Value::Null => String::new(),
                _ => return Err("Parameters must be plain values"),
            };
            add(k, v)?;
        }
    } else {
        for (k, v) in url::form_urlencoded::parse(body) {
            add(k.into_owned(), v.into_owned())?;
        }
    }
    Ok(out)
}

/// Whether `permissions` (absent: read) asks for a read-only link: read,
/// optionally with Nextcloud's share bit, and nothing else.
pub fn read_only_permissions(p: Option<&str>) -> bool {
    match p.map(str::trim).filter(|p| !p.is_empty()) {
        None => true,
        Some(p) => p.parse::<u32>().is_ok_and(|n| n & 1 == 1 && n & !(1 | 16) == 0),
    }
}

fn truthy(v: Option<&String>) -> bool {
    v.is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "true" | "1" | "yes" | "on"))
}

/// A signed-in OCS request.
struct Asked {
    form: Form,
    principal: Principal,
    /// May make, change and remove links.
    may_share: bool,
    /// May change files, whether or not it may share them.
    may_write: bool,
    method: Method,
    base: String,
    params: HashMap<String, String>,
}

/// Check, sign in and read an OCS request (or the answer to give instead).
async fn open(state: &State, peer: SocketAddr, req: Request<Body>) -> Result<Asked, Box<Response>> {
    let form = Form::of(req.uri(), req.headers());
    if !state.settings().dav.enabled {
        return Err(Box::new(super::empty(StatusCode::NOT_FOUND)));
    }
    let headers = req.headers().clone();
    if !headers.get("ocs-apirequest").and_then(|v| v.to_str().ok()).is_some_and(|v| v.trim().eq_ignore_ascii_case("true")) {
        return Err(Box::new(form.fail(StatusCode::UNAUTHORIZED, "CSRF check failed: send the header OCS-APIRequest: true")));
    }
    let cert = crate::external::PeerCert(req.extensions().get::<crate::external::ClientCert>().cloned());
    let (principal, read_only, grant) = match super::authenticate(state, &headers, peer, &cert).await {
        Ok(p) => p,
        Err(mut r) => {
            if r.status() == StatusCode::UNAUTHORIZED {
                let bearer = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).is_some_and(|v| v.starts_with("Bearer "));
                crate::resource::offer(state, &crate::jmap::base_url(state, &headers), bearer.then_some("invalid_token"), true, &mut r);
            }
            return Err(Box::new(r));
        }
    };
    let files = grant.as_deref().map(|s| crate::auth::dav_access(s, "files")).unwrap_or(crate::auth::Access::Write);
    if files == crate::auth::Access::None {
        return Err(Box::new(form.fail(StatusCode::FORBIDDEN, "This sign-in can't reach files")));
    }
    let may_write = !read_only && files == crate::auth::Access::Write;
    let may_share = grant.as_deref().map_or(!read_only, crate::auth::shares_files);
    let method = req.method().clone();
    let query = req.uri().query().unwrap_or("").to_string();
    let ctype = headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let body = axum::body::to_bytes(req.into_body(), MAX_BODY).await.map_err(|_| Box::new(form.fail(StatusCode::PAYLOAD_TOO_LARGE, "The request is too large")))?;
    let params = params(&query, &ctype, &body).map_err(|m| Box::new(form.fail(StatusCode::BAD_REQUEST, m)))?;
    let base = crate::jmap::base_url(state, &headers);
    Ok(Asked { form, principal, may_share, may_write, method, base, params })
}

impl Asked {
    fn get(&self, k: &str) -> Option<&str> {
        self.params.get(k).map(String::as_str)
    }

    fn refuse_sign_in(&self) -> Option<Response> {
        let why = if self.may_write { "This sign-in may not share files" } else { "This sign-in may only read files" };
        (!self.may_share).then(|| self.form.fail(StatusCode::FORBIDDEN, why))
    }

    /// Why this request can't change links, if it can't.
    fn refuse_change(&self, state: &State) -> Option<Response> {
        if let Some(r) = self.refuse_sign_in() {
            return Some(r);
        }
        if !state.settings().dav.public_links {
            return Some(self.form.fail(StatusCode::FORBIDDEN, "Public link sharing is turned off on this server"));
        }
        None
    }

    /// Refusals common to making and changing a link: what only read-only
    /// links can't have.
    fn refuse_options(&self) -> Option<Response> {
        if !read_only_permissions(self.get("permissions")) || truthy(self.params.get("publicUpload")) {
            return Some(self.form.fail(StatusCode::BAD_REQUEST, "Only read-only links can be made here"));
        }
        if self.get("password").is_some_and(|p| p.len() > link_password::MAX_PASSWORD) {
            return Some(self.form.fail(StatusCode::BAD_REQUEST, "The password is too long"));
        }
        None
    }

    /// The expiry `expireDate` asks for (none or empty: the default).
    fn expiry(&self, state: &State) -> Result<i64, Box<Response>> {
        let s = state.settings().dav.clone();
        let asked = match self.get("expireDate").map(str::trim).filter(|d| !d.is_empty()) {
            None => None,
            Some(d) => Some(links::parse_date(d).ok_or_else(|| Box::new(self.form.fail(StatusCode::BAD_REQUEST, "Invalid date, date format must be YYYY-MM-DD")))?),
        };
        let today = crate::time::Utc::now().civil().date();
        links::expiry(asked, today, s.link_default_days, s.link_max_days).map_err(|m| Box::new(self.form.fail(StatusCode::BAD_REQUEST, &m)))
    }
}

/// `share_json` for a link made before, with its address where that's kept
/// and the sign-in may share: passing one on is sharing.
fn kept_json(state: &State, a: &Asked, l: &Listed) -> Value {
    let token = if a.may_share { link_kept::token(state, &l.link) } else { None };
    share_json(a, l, token.as_deref())
}

/// A link as the share API describes it; `token` where it can be told.
fn share_json(a: &Asked, l: &Listed, token: Option<&str>) -> Value {
    let p = &a.principal;
    let display = if p.display_name.is_empty() { p.username.clone() } else { p.display_name.clone() };
    let name = l.path.rsplit('/').next().unwrap_or("");
    let mimetype = match super::base_type(&l.ctype) {
        _ if l.folder => "httpd/unix-directory".to_string(),
        "" => mime_guess::from_path(name).first_raw().unwrap_or("application/octet-stream").to_string(),
        t => t.to_string(),
    };
    // Nextcloud's clients read either as "has a password"; not even its hash is told.
    let password = (!l.link.password_hash.is_empty()).then_some("***redacted***");
    json!({
        "id": l.link.id.to_string(),
        "share_type": 3,
        "uid_owner": p.username,
        "displayname_owner": display,
        "permissions": 1,
        "can_edit": true,
        "can_delete": true,
        "stime": l.link.created_at,
        "parent": null,
        "expiration": format!("{} 00:00:00", links::last_day(l.link.expires_at).strftime("%Y-%m-%d")),
        "token": token,
        "uid_file_owner": p.username,
        "displayname_file_owner": display,
        "note": "",
        "label": l.link.label,
        "path": links::api_path(&l.path),
        "item_type": if l.folder { "folder" } else { "file" },
        "mimetype": mimetype,
        "has_preview": false,
        "storage_id": format!("home::{}", p.username),
        "item_source": l.link.resource_id,
        "file_source": l.link.resource_id,
        "file_target": format!("/{name}"),
        "share_with": password,
        "share_with_displayname": password.map(|_| "(Shared link)"),
        "password": password,
        "send_password_by_talk": false,
        "url": token.map(|t| format!("{}/s/{t}", a.base)),
        "mail_send": 0,
        "hide_download": 0,
        "attributes": null,
    })
}

fn server_error(form: Form, e: anyhow::Error) -> Response {
    tracing::warn!("ocs: {e:#}");
    form.fail(StatusCode::INTERNAL_SERVER_ERROR, "Something went wrong")
}

const WRONG_PATH: &str = "Wrong path, file/folder doesn't exist";
const WRONG_ID: &str = "Wrong share ID, share doesn't exist";

/// `…/shares`: GET lists links, POST makes one.
async fn shares(AxState(state): AxState<State>, ConnectInfo(peer): ConnectInfo<SocketAddr>, req: Request<Body>) -> Response {
    let a = match open(&state, peer, req).await {
        Ok(a) => a,
        Err(r) => return *r,
    };
    let r = match a.method.as_str() {
        "GET" | "HEAD" => list(&state, &a).await,
        "POST" => make(&state, &a).await,
        _ => Ok(a.form.fail(StatusCode::METHOD_NOT_ALLOWED, "Method not allowed")),
    };
    r.unwrap_or_else(|e| server_error(a.form, e))
}

async fn list(state: &State, a: &Asked) -> anyhow::Result<Response> {
    let pid = a.principal.id;
    let found = match a.get("path").filter(|p| !p.is_empty()) {
        None => state.db.dav_links(pid, Filter::All).await?,
        Some(p) => {
            let Some(path) = links::files_path(p) else { return Ok(a.form.fail(StatusCode::NOT_FOUND, WRONG_PATH)) };
            let Some(n) = state.db.dav_node(pid, &path).await? else { return Ok(a.form.fail(StatusCode::NOT_FOUND, WRONG_PATH)) };
            if n.collection && truthy(a.params.get("subfiles")) {
                state.db.dav_links(pid, Filter::Parent(&n.path)).await?
            } else {
                state.db.dav_links(pid, Filter::Resource(n.resource_id)).await?
            }
        }
    };
    Ok(a.form.ok(Value::Array(found.iter().map(|l| kept_json(state, a, l)).collect())))
}

async fn make(state: &State, a: &Asked) -> anyhow::Result<Response> {
    if let Some(r) = a.refuse_change(state).or_else(|| a.refuse_options()) {
        return Ok(r);
    }
    if a.get("shareType").is_some_and(|t| t.trim() != "3") {
        return Ok(a.form.fail(StatusCode::BAD_REQUEST, "Only public links (shareType 3) can be made here"));
    }
    let Some(asked) = a.get("path").filter(|p| !p.is_empty()) else { return Ok(a.form.fail(StatusCode::NOT_FOUND, "Please specify a file or folder path")) };
    let Some(path) = links::files_path(asked) else { return Ok(a.form.fail(StatusCode::NOT_FOUND, WRONG_PATH)) };
    let Some(node) = state.db.dav_node(a.principal.id, &path).await? else { return Ok(a.form.fail(StatusCode::NOT_FOUND, WRONG_PATH)) };
    let expires_at = match a.expiry(state) {
        Ok(e) => e,
        Err(r) => return Ok(*r),
    };
    let asked = links::Asked { expires_at, label: a.get("label").unwrap_or("").to_string(), password_hash: link_password::hash(a.get("password").unwrap_or("")).await? };
    match links::create(state, &a.principal, &node, &asked).await? {
        Ok((link, token)) => {
            let l = Listed { link, path: node.path.clone(), ctype: node.ctype.clone(), folder: node.collection };
            Ok(a.form.ok(share_json(a, &l, Some(&token))))
        }
        Err(Refused(code, m)) => Ok(a.form.fail(code, m)),
    }
}

/// `…/shares/<id>`: GET shows a link, PUT changes it, DELETE removes it.
async fn share(AxState(state): AxState<State>, ConnectInfo(peer): ConnectInfo<SocketAddr>, axum::extract::Path(id): axum::extract::Path<String>, req: Request<Body>) -> Response {
    let a = match open(&state, peer, req).await {
        Ok(a) => a,
        Err(r) => return *r,
    };
    let Some(id) = id.parse::<i64>().ok().filter(|i| *i > 0) else { return a.form.fail(StatusCode::NOT_FOUND, WRONG_ID) };
    let r = async {
        let Some(l) = state.db.dav_link(a.principal.id, id).await? else { return Ok(a.form.fail(StatusCode::NOT_FOUND, WRONG_ID)) };
        match a.method.as_str() {
            "GET" | "HEAD" => Ok(a.form.ok(json!([kept_json(&state, &a, &l)]))),
            "PUT" => change(&state, &a, l).await,
            "DELETE" => {
                if let Some(r) = a.refuse_sign_in() {
                    return Ok(r);
                }
                state.db.dav_link_delete(a.principal.id, id).await?;
                Ok(a.form.ok(json!([])))
            }
            _ => Ok(a.form.fail(StatusCode::METHOD_NOT_ALLOWED, "Method not allowed")),
        }
    }
    .await;
    r.unwrap_or_else(|e: anyhow::Error| server_error(a.form, e))
}

async fn change(state: &State, a: &Asked, mut l: Listed) -> anyhow::Result<Response> {
    if let Some(r) = a.refuse_change(state).or_else(|| a.refuse_options()) {
        return Ok(r);
    }
    // Only what is sent changes.
    if a.params.contains_key("expireDate") {
        l.link.expires_at = match a.expiry(state) {
            Ok(e) => e,
            Err(r) => return Ok(*r),
        };
    }
    if let Some(label) = a.get("label") {
        l.link.label = links::clean_label(label);
    }
    // An empty one takes the password off.
    if let Some(p) = a.get("password") {
        l.link.password_hash = link_password::hash(p).await?;
    }
    if !state.db.dav_link_update(a.principal.id, &l.link).await? {
        return Ok(a.form.fail(StatusCode::NOT_FOUND, WRONG_ID));
    }
    Ok(a.form.ok(kept_json(state, a, &l)))
}

/// `cloud/capabilities`: what sharing can do here.
async fn capabilities(AxState(state): AxState<State>, ConnectInfo(peer): ConnectInfo<SocketAddr>, req: Request<Body>) -> Response {
    let a = match open(&state, peer, req).await {
        Ok(a) => a,
        Err(r) => return *r,
    };
    let s = state.settings().dav.clone();
    let version = env!("CARGO_PKG_VERSION");
    let mut parts = version.split('.').map(|p| p.parse::<u64>().unwrap_or(0));
    let (major, minor, micro) = (parts.next().unwrap_or(0), parts.next().unwrap_or(0), parts.next().unwrap_or(0));
    a.form.ok(json!({
        "version": {"major": major, "minor": minor, "micro": micro, "string": version, "edition": "", "extendedSupport": false},
        "capabilities": {
            "files_sharing": {
                "api_enabled": true,
                "public": {
                    "enabled": s.public_links,
                    "password": {"enforced": false, "askForOptionalPassword": false},
                    "expire_date": {"enabled": true, "days": s.link_default_days, "enforced": true},
                    "multiple_links": true,
                    "upload": false,
                    "upload_files_drop": false,
                    "send_mail": false,
                },
                "resharing": false,
                "group_sharing": false,
                "user": {"send_mail": false},
                "default_permissions": 1,
            }
        }
    }))
}

// ------------------------------------------------------------------ /remote.php/dav

const REMOTE: &str = "/remote.php";

/// A request header naming DAV addresses (Destination, If) as the DAV
/// handler reads them: `/remote.php/dav/` becomes `/dav/`.
pub fn unprefix(v: &str) -> String {
    v.replace("/remote.php/dav/", "/dav/").replace("/remote.php/dav>", "/dav>")
}

/// A DAV answer's hrefs as `/remote.php/dav/` addresses: those that are
/// paths (`>/dav/…`) and those under `base` (`>https://host/dav/…`). Text
/// in the XML always has `>` escaped, so only element contents starting
/// with the address change.
pub fn prefix_hrefs(xml: &str, base: &str) -> String {
    let out = xml.replace(">/dav/", ">/remote.php/dav/");
    if base.is_empty() {
        return out;
    }
    out.replace(&format!(">{base}/dav/"), &format!(">{base}/remote.php/dav/"))
}

/// A Location or Content-Location as a `/remote.php/dav/` address.
fn prefix_location(v: &str, base: &str) -> Option<String> {
    if let Some(rest) = v.strip_prefix("/dav/") {
        return Some(format!("/remote.php/dav/{rest}"));
    }
    v.strip_prefix(base).and_then(|r| r.strip_prefix("/dav/")).map(|rest| format!("{base}/remote.php/dav/{rest}"))
}

async fn remote_dav(state: AxState<State>, peer: ConnectInfo<SocketAddr>, mut req: Request<Body>) -> Response {
    let base = crate::jmap::base_url(&state.0, req.headers());
    let pq = req.uri().path_and_query().map(|p| p.as_str()).unwrap_or("/");
    let Some(rest) = pq.strip_prefix(REMOTE) else { return super::empty(StatusCode::NOT_FOUND) };
    let Ok(uri) = rest.parse::<Uri>() else { return super::empty(StatusCode::BAD_REQUEST) };
    *req.uri_mut() = uri;
    for name in ["destination", "if"] {
        if let Some(v) = req.headers().get(name).and_then(|v| v.to_str().ok()).map(unprefix) {
            if let Ok(v) = HeaderValue::from_str(&v) {
                req.headers_mut().insert(name, v);
            }
        }
    }
    let method = req.method().clone();
    let mut r = super::handle(state, peer, req).await;
    for name in [header::LOCATION, header::CONTENT_LOCATION] {
        if let Some(v) = r.headers().get(&name).and_then(|v| v.to_str().ok()).and_then(|v| prefix_location(v, &base)) {
            if let Ok(v) = HeaderValue::from_str(&v) {
                r.headers_mut().insert(name, v);
            }
        }
    }
    // Only DAV's own XML answers name addresses; files (GET), what a PUT
    // or POST sends back and anything else are passed on as they are.
    let xml = r.headers().get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).is_some_and(|t| {
        let t = super::base_type(t);
        t.eq_ignore_ascii_case("application/xml") || t.eq_ignore_ascii_case("text/xml")
    });
    if !xml || matches!(method.as_str(), "GET" | "HEAD" | "PUT" | "POST" | "OPTIONS") {
        return r;
    }
    let (mut parts, body) = r.into_parts();
    let Ok(bytes) = axum::body::to_bytes(body, MAX_REWRITE).await else { return super::empty(StatusCode::INTERNAL_SERVER_ERROR) };
    let text = prefix_hrefs(&String::from_utf8_lossy(&bytes), &base);
    parts.headers.insert(header::CONTENT_LENGTH, HeaderValue::from(text.len()));
    Response::from_parts(parts, Body::from(text))
}

#[cfg(test)]
#[path = "ocs_tests.rs"]
mod tests;
