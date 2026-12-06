//! Ciphertext routes for a zero-access account's calendars and contacts
//! (`/v1/dav/za/*`): what Pinal's own apps use in Private mode, when
//! CalDAV and CardDAV can't read them (ZERO-ACCESS.md 4.3, phase 6).
//!
//! Objects are sealed on the device, in the format the server seals DAV
//! objects in (`za::seal_dav`: `PZD1` with the content key sealed to the
//! mail service key, `PZD2` to a collection's folder key, bound to a random
//! object id), and stored as they come; in
//! Open mode CalDAV and CardDAV open them like any other sealed object.
//! Collections, their names and colours, object names, sizes and change
//! tokens stay readable metadata, as mailboxes and flags do for mail.
//!
//! | Route | |
//! |---|---|
//! | `GET /v1/dav/za/collections` | calendars and address books, with sync tokens |
//! | `POST /v1/dav/za/collections`, `PATCH`, `DELETE …/collections/{id}` | create, rename/recolour, remove one |
//! | `GET /v1/dav/za/collections/{id}/objects?since=&after=&limit=` | sealed objects (inline up to `INLINE`), and names gone since |
//! | `GET …/collections/{id}/objects/{name}` | one sealed object |
//! | `PUT …/collections/{id}/objects/{name}` | store a sealed object (`ifMatch`, `ifNoneMatch`) |
//! | `DELETE …/collections/{id}/objects/{name}` | remove one (`If-Match`) |
//! | `GET /v1/dav/za/folders`, `PUT …/folders/{folder}/{version}` | collections' folder key records (create-only) |
//! | `POST …/folders/{folder}/{version}/challenge` | a challenge proving the service key, for `ZA-Proof` |
//!
//! Calendars need `calendar.read` / `calendar.write`, address books
//! `contacts.read` / `contacts.write`.
//!
//! Folder keys (ZERO-ACCESS.md 3) work as for mail: a calendar or address
//! book `c<id>` may have a folder key (folder `c<id>`, registered here with
//! the collection's write scope and a `ZA-Proof`); objects the server seals
//! there go to it (`PZD2`, naming the folder), else to the service key
//! (`PZD1`). Each collection's `sealTo` names the key its objects should be
//! sealed to, and each listed object its `fv` (and `folder`). An object
//! bound into collections with different keys is sealed to the service key.
// Errors are axum responses, as in `rest.rs`.
#![allow(clippy::result_large_err)]
use super::rest::{bad, caller, err, Caller};
use crate::dav::{NewNode, Node, Principal};
use crate::state::State;
use axum::body::Body;
use axum::extract::{Path, Query, State as AxState};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{middleware, Json, Router};
use base64::Engine;
use serde_json::{json, Map, Value};
use std::collections::HashMap;

/// Sealed objects up to this size come inline in listings; larger ones
/// are fetched one by one.
const INLINE: i64 = 1024 * 1024;
/// The most sealed bytes one listing page carries inline.
const PAGE_BYTES: i64 = 6 * 1024 * 1024;
/// The largest sealed object these routes store (calendar objects and
/// cards; files keep to WebDAV).
const MAX_OBJECT: usize = 8 * 1024 * 1024;

pub fn routes(state: State) -> Router {
    Router::new()
        .route("/v1/dav/za/collections", get(collections).post(create_collection))
        .route("/v1/dav/za/collections/{id}", axum::routing::patch(update_collection).delete(delete_collection))
        .route("/v1/dav/za/collections/{id}/objects", get(objects))
        .route("/v1/dav/za/collections/{id}/objects/{name}", get(object).put(put_object).delete(delete_object))
        .route("/v1/dav/za/folders", get(folders))
        .route("/v1/dav/za/folders/{folder}/{version}", put(put_folder))
        .route("/v1/dav/za/folders/{folder}/{version}/challenge", post(folder_challenge))
        // Base64 of the largest object, and its JSON around it.
        .layer(axum::extract::DefaultBodyLimit::max(MAX_OBJECT * 4 / 3 + 64 * 1024))
        .layer(middleware::from_fn(super::rest::cors))
        .with_state(state)
}

type Res = Result<Response, Response>;

fn done(r: Res) -> Response {
    match r {
        Ok(r) | Err(r) => r,
    }
}

fn internal(e: impl std::fmt::Display) -> Response {
    tracing::error!("za dav: {e}");
    err(StatusCode::INTERNAL_SERVER_ERROR, "server_error", "Internal error.")
}

/// Which kind of collection, and the scopes to read and write it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Calendar,
    AddressBook,
}

impl Kind {
    fn of(n: &Node) -> Option<Self> {
        match n.kind.as_str() {
            "calendar" if n.section() == "calendars" => Some(Self::Calendar),
            "addressbook" if n.section() == "addressbooks" => Some(Self::AddressBook),
            _ => None,
        }
    }
    fn parse(s: &str) -> Option<Self> {
        match s {
            "calendar" => Some(Self::Calendar),
            "addressbook" => Some(Self::AddressBook),
            _ => None,
        }
    }
    fn name(self) -> &'static str {
        match self {
            Self::Calendar => "calendar",
            Self::AddressBook => "addressbook",
        }
    }
    fn section(self) -> &'static str {
        match self {
            Self::Calendar => "calendars",
            Self::AddressBook => "addressbooks",
        }
    }
    fn read(self) -> [&'static str; 2] {
        match self {
            Self::Calendar => ["calendar.read", "calendar.write"],
            Self::AddressBook => ["contacts.read", "contacts.write"],
        }
    }
    fn write(self) -> &'static str {
        match self {
            Self::Calendar => "calendar.write",
            Self::AddressBook => "contacts.write",
        }
    }
    fn extension(self) -> &'static str {
        match self {
            Self::Calendar => ".ics",
            Self::AddressBook => ".vcf",
        }
    }
    fn content_type(self) -> &'static str {
        match self {
            Self::Calendar => "text/calendar; charset=utf-8",
            Self::AddressBook => "text/vcard; charset=utf-8",
        }
    }
}

const ALL_SCOPES: [&str; 4] = ["calendar.read", "calendar.write", "contacts.read", "contacts.write"];

/// The caller, their zero-access account's DAV principal.
async fn za_principal(state: &State, headers: &HeaderMap) -> Result<(Caller, Principal), Response> {
    let c = caller(state, headers, &ALL_SCOPES).await?;
    if !crate::za::is_zero_access(state, c.ctx.account.id).await {
        return Err(err(StatusCode::CONFLICT, "not_zero_access", "These calendars and contacts aren't zero-access; use CalDAV and CardDAV."));
    }
    let p = crate::dav::principal_for_account(state, &c.ctx.account)
        .await
        .map_err(internal)?
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "not_found", "This server doesn't keep calendars and contacts for this account."))?;
    Ok((c, p))
}

fn readable(c: &Caller, kind: Kind) -> bool {
    kind.read().iter().any(|s| c.grants(s))
}

fn forbidden(scope: &str) -> Response {
    err(StatusCode::FORBIDDEN, "insufficient_scope", format!("Requires {scope}"))
}

fn collection_json(state_token: i64, n: &Node, kind: Kind) -> Value {
    json!({
        "id": format!("c{}", n.id),
        "kind": kind.name(),
        "name": n.prop_str("displayname").unwrap_or_default(),
        "color": n.prop_str("color").unwrap_or_default(),
        "description": n.prop_str("description").unwrap_or_default(),
        "components": n.prop_str("components").unwrap_or_default(),
        "syncToken": state_token,
    })
}

/// `{fv}` for the service key, `{fv, folder}` for a folder key.
fn key_json(k: &crate::za::KeyRef) -> Value {
    match k.folder() {
        Some(f) => json!({"fv": k.version(), "folder": f}),
        None => json!({"fv": k.version()}),
    }
}

/// The key the objects of collection `n` should be sealed to, when the
/// account's mail key is known.
async fn seal_to(state: &State, c: &Caller, p: &Principal, mail: Option<&crate::za::MailKey>, n: &Node) -> Result<Option<crate::za::KeyRef>, Response> {
    let Some(mail) = mail else { return Ok(None) };
    let to = crate::za::dav_target(state, c.ctx.account.id, mail, p.id, &[format!("{}/-", n.path)]).await.map_err(internal)?;
    Ok(Some(to.key))
}

async fn collections(AxState(state): AxState<State>, headers: HeaderMap) -> Response {
    done(async {
        let (c, p) = za_principal(&state, &headers).await?;
        let mail = crate::za::mail_key(&state, &c.ctx.account).await.ok().flatten();
        let mut list = Vec::new();
        for section in ["calendars", "addressbooks"] {
            for n in state.db.dav_children(p.id, section).await.map_err(internal)? {
                let Some(kind) = Kind::of(&n).filter(|k| n.collection && readable(&c, *k)) else { continue };
                let token = state.db.dav_sync_token(n.id).await.map_err(internal)?;
                let mut o = collection_json(token, &n, kind);
                if let Some(k) = seal_to(&state, &c, &p, mail.as_ref(), &n).await? {
                    o["sealTo"] = key_json(&k);
                }
                list.push(o);
            }
        }
        Ok(Json(json!({"accountId": super::account_id(&c.ctx.account), "collections": list})).into_response())
    }
    .await)
}

/// Displayed properties an app may set: name, colour, description.
fn set_props(props: &mut Map<String, Value>, b: &Value) -> Result<(), Response> {
    for (key, prop, most) in [("name", "displayname", 256), ("color", "color", 32), ("description", "description", 4096)] {
        if let Some(v) = b.get(key) {
            let s = v.as_str().ok_or_else(|| bad(format!("{key} is text.")))?.trim();
            if s.len() > most || s.chars().any(|c| c.is_control() && c != '\n') {
                return Err(bad(format!("{key} is too long or has control characters.")));
            }
            if key == "color" && !s.is_empty() && !(s.starts_with('#') && s[1..].bytes().all(|b| b.is_ascii_hexdigit()) && matches!(s.len(), 4 | 7 | 9)) {
                return Err(bad("color is #rgb, #rrggbb or #rrggbbaa."));
            }
            props.insert(prop.into(), json!(s));
        }
    }
    Ok(())
}

async fn create_collection(AxState(state): AxState<State>, headers: HeaderMap, Json(b): Json<Value>) -> Response {
    done(async {
        let (c, p) = za_principal(&state, &headers).await?;
        let kind = b.get("kind").and_then(|v| v.as_str()).and_then(Kind::parse).ok_or_else(|| bad("kind is \"calendar\" or \"addressbook\"."))?;
        if !c.grants(kind.write()) {
            return Err(forbidden(kind.write()));
        }
        let mut props = Map::new();
        set_props(&mut props, &b)?;
        if props.get("displayname").and_then(|v| v.as_str()).is_none_or(str::is_empty) {
            return Err(bad("name is required."));
        }
        if kind == Kind::Calendar {
            let components = b.get("components").and_then(|v| v.as_str()).unwrap_or("VEVENT,VTODO");
            if components.split(',').any(|x| !matches!(x.trim(), "VEVENT" | "VTODO" | "VJOURNAL")) {
                return Err(bad("components lists VEVENT, VTODO and VJOURNAL."));
            }
            props.insert("components".into(), json!(components));
        }
        crate::dav::ensure_homes(&state, &p).await.map_err(internal)?;
        let path = format!("{}/{}", kind.section(), uuid::Uuid::new_v4().simple());
        state
            .db
            .dav_put(p.id, &NewNode { path: &path, collection: true, kind: kind.name(), blob: "", size: 0, etag: "", ctype: "", props: &props, uid: "", comp: "", dtstart: None, dtend: None })
            .await
            .map_err(internal)?;
        crate::dav::record_change(&state, p.id, &path, false).await;
        let n = state.db.dav_node(p.id, &path).await.map_err(internal)?.ok_or_else(|| internal("collection vanished"))?;
        Ok((StatusCode::CREATED, Json(collection_json(0, &n, kind))).into_response())
    }
    .await)
}

/// One of the principal's calendars or address books, by `c<id>`.
async fn own_collection(state: &State, p: &Principal, id: &str) -> Result<(Node, Kind), Response> {
    let not_found = || err(StatusCode::NOT_FOUND, "not_found", "No such calendar or address book.");
    let n: i64 = id.strip_prefix('c').and_then(|n| n.parse().ok()).ok_or_else(not_found)?;
    let node = state.db.dav_node_by_id(p.id, n).await.map_err(internal)?.filter(|n| n.collection).ok_or_else(not_found)?;
    let kind = Kind::of(&node).ok_or_else(not_found)?;
    Ok((node, kind))
}

async fn update_collection(AxState(state): AxState<State>, headers: HeaderMap, Path(id): Path<String>, Json(b): Json<Value>) -> Response {
    done(async {
        let (c, p) = za_principal(&state, &headers).await?;
        let (n, kind) = own_collection(&state, &p, &id).await?;
        if !c.grants(kind.write()) {
            return Err(forbidden(kind.write()));
        }
        let mut props = n.props.clone();
        set_props(&mut props, &b)?;
        state.db.dav_set_props(n.id, &props).await.map_err(internal)?;
        crate::dav::jmap_change(&state, p.id, &n, "u").await;
        let token = state.db.dav_sync_token(n.id).await.map_err(internal)?;
        let n = Node { props, ..n };
        Ok(Json(collection_json(token, &n, kind)).into_response())
    }
    .await)
}

async fn delete_collection(AxState(state): AxState<State>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    done(async {
        let (c, p) = za_principal(&state, &headers).await?;
        let (n, kind) = own_collection(&state, &p, &id).await?;
        if !c.grants(kind.write()) {
            return Err(forbidden(kind.write()));
        }
        let nodes = state.db.dav_delete(p.id, &n.path).await.map_err(internal)?;
        let mut freed = 0;
        for x in &nodes {
            crate::dav::delete_blob(&state, x.section(), &x.blob).await;
            freed += x.size;
            crate::dav::jmap_change(&state, p.id, x, "d").await;
        }
        state.db.dav_usage(p.id, -freed).await.map_err(internal)?;
        crate::dav::record_change(&state, p.id, &n.path, true).await;
        crate::dav::locks::drop_locks(&state, p.id, &n.path).await;
        Ok(StatusCode::NO_CONTENT.into_response())
    }
    .await)
}

fn b64(data: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(data)
}

/// A listed object: inline when small and sealed, else for fetching alone.
async fn object_json(state: &State, n: &Node) -> Result<(Value, i64), Response> {
    let mut o = json!({"name": n.name(), "etag": n.etag, "size": n.size, "updated": n.updated_at});
    if n.size > INLINE {
        o["inline"] = json!(false);
        return Ok((o, 0));
    }
    let data = crate::dav::read_stored_blob(state, n).await.map_err(internal)?;
    if !crate::za::is_sealed_dav(&data) {
        // Stored before the account became zero-access, not sealed yet.
        o["sealed"] = json!(false);
        return Ok((o, 0));
    }
    let len = data.len() as i64;
    o["sealed"] = json!(true);
    if let Ok(k) = crate::za::dav_key_ref(&data) {
        o["fv"] = json!(k.version());
        if let Some(f) = k.folder() {
            o["folder"] = json!(f);
        }
    }
    o["data"] = json!(b64(&data));
    Ok((o, len))
}

/// Object names: a safe file name with the collection's extension.
fn valid_object_name(name: &str, kind: Kind) -> bool {
    (5..=255).contains(&name.len())
        && name.ends_with(kind.extension())
        && name.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'@'))
}

async fn objects(AxState(state): AxState<State>, headers: HeaderMap, Path(id): Path<String>, Query(q): Query<HashMap<String, String>>) -> Response {
    done(async {
        let (c, p) = za_principal(&state, &headers).await?;
        let (coll, kind) = own_collection(&state, &p, &id).await?;
        if !readable(&c, kind) {
            return Err(forbidden(kind.read()[0]));
        }
        let limit: usize = q.get("limit").and_then(|s| s.parse().ok()).unwrap_or(100).clamp(1, 500);
        let since: i64 = q.get("since").and_then(|s| s.parse().ok()).unwrap_or(0).max(0);
        let after = q.get("after").cloned().unwrap_or_default();
        if after.len() > 255 {
            return Err(bad("after is an object name."));
        }
        // Taken first: a change made while listing is listed again next time.
        let token = state.db.dav_sync_token(coll.id).await.map_err(internal)?;
        if since > token {
            return Err(err(StatusCode::GONE, "invalid_sync_token", "That sync token isn't this collection's; list it again from the start."));
        }
        let mut out = Vec::new();
        let mut deleted = Vec::new();
        let mut bytes = 0i64;
        let mut next: Option<String> = None;
        if since == 0 {
            let prefix = format!("{}/", coll.path);
            let after_path = if after.is_empty() { prefix.clone() } else { format!("{prefix}{after}") };
            let page = state.db.dav_children_page(p.id, &coll.path, &after_path, limit as i64 + 1).await.map_err(internal)?;
            for n in page.iter().filter(|n| !n.collection) {
                if out.len() >= limit || (bytes >= PAGE_BYTES && !out.is_empty()) {
                    break;
                }
                let (o, len) = object_json(&state, n).await?;
                bytes += len;
                next = Some(n.name().to_string());
                out.push(o);
            }
            let more = page.iter().filter(|n| !n.collection).count() > out.len();
            if !more {
                next = None;
            }
        } else {
            // Names changed since, latest state each, in name order for paging.
            let mut changed = state.db.dav_changes_since(coll.id, since).await.map_err(internal)?;
            changed.retain(|(name, _)| !name.is_empty() && name.as_str() > after.as_str());
            changed.sort_by(|a, b| a.0.cmp(&b.0));
            let mut taken = 0;
            for (name, gone) in &changed {
                if taken >= limit || (bytes >= PAGE_BYTES && taken > 0) {
                    break;
                }
                taken += 1;
                next = Some(name.clone());
                let node = if *gone { None } else { state.db.dav_node(p.id, &format!("{}/{name}", coll.path)).await.map_err(internal)? };
                match node {
                    Some(n) if !n.collection => {
                        let (o, len) = object_json(&state, &n).await?;
                        bytes += len;
                        out.push(o);
                    }
                    _ => deleted.push(name.clone()),
                }
            }
            if taken >= changed.len() {
                next = None;
            }
        }
        let mut body = json!({"accountId": super::account_id(&c.ctx.account), "collection": format!("c{}", coll.id), "syncToken": token, "objects": out, "deleted": deleted});
        if let Some(n) = next {
            body["after"] = json!(n);
        }
        Ok(Json(body).into_response())
    }
    .await)
}

async fn object(AxState(state): AxState<State>, headers: HeaderMap, Path((id, name)): Path<(String, String)>) -> Response {
    done(async {
        let (c, p) = za_principal(&state, &headers).await?;
        let (coll, kind) = own_collection(&state, &p, &id).await?;
        if !readable(&c, kind) {
            return Err(forbidden(kind.read()[0]));
        }
        if !valid_object_name(&name, kind) {
            return Err(err(StatusCode::NOT_FOUND, "not_found", "No such object."));
        }
        let n = state
            .db
            .dav_node(p.id, &format!("{}/{name}", coll.path))
            .await
            .map_err(internal)?
            .filter(|n| !n.collection)
            .ok_or_else(|| err(StatusCode::NOT_FOUND, "not_found", "No such object."))?;
        let data = crate::dav::read_stored_blob(&state, &n).await.map_err(internal)?;
        if !crate::za::is_sealed_dav(&data) {
            return Err(err(StatusCode::CONFLICT, "not_sealed", "This object isn't sealed yet; try again soon."));
        }
        Ok(([(header::CONTENT_TYPE, "application/octet-stream".to_string()), (header::ETAG, n.etag.clone())], Body::from(data)).into_response())
    }
    .await)
}

fn hex40(s: &str) -> bool {
    s.len() == 42 && s.starts_with("z:") && s[2..].bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

async fn put_object(AxState(state): AxState<State>, headers: HeaderMap, Path((id, name)): Path<(String, String)>, Json(b): Json<Value>) -> Response {
    done(async {
        let (c, p) = za_principal(&state, &headers).await?;
        let (coll, kind) = own_collection(&state, &p, &id).await?;
        if !c.grants(kind.write()) {
            return Err(forbidden(kind.write()));
        }
        if !valid_object_name(&name, kind) {
            return Err(bad(format!("Object names are letters, digits, . _ - and @, ending in {}.", kind.extension())));
        }
        let data = b
            .get("data")
            .and_then(|v| v.as_str())
            .and_then(|s| base64::engine::general_purpose::STANDARD.decode(s).ok())
            .ok_or_else(|| bad("data is the sealed object, base64."))?;
        if data.len() > MAX_OBJECT || data.len() as u64 > state.settings().dav.max_resource_bytes {
            return Err(err(StatusCode::PAYLOAD_TOO_LARGE, "too_large", "The object is too large."));
        }
        let Ok(sealed_to) = crate::za::dav_key_ref(&data) else { return Err(bad("data must be sealed on the device (PZD1, or PZD2 for a folder key).")) };
        // A folder key it names must be one of the account's records.
        if let crate::za::KeyRef::Folder(f, v) = &sealed_to {
            let known = sqlx::query("SELECT 1 FROM za_folders WHERE account_id = $1 AND folder = $2 AND version = $3")
                .bind(c.ctx.account.id)
                .bind(f)
                .bind(*v as i64)
                .fetch_optional(&state.db.pool)
                .await
                .map_err(internal)?
                .is_some();
            if !known {
                return Err(err(StatusCode::BAD_REQUEST, "unknown_folder_key", "No folder key record has that folder and version."));
            }
        }
        let uid = b.get("uidHash").and_then(|v| v.as_str()).unwrap_or("");
        if !hex40(uid) {
            return Err(bad("uidHash is z: and 40 lowercase hex characters."));
        }
        let comp = b.get("comp").and_then(|v| v.as_str()).unwrap_or("");
        let comp_ok = match kind {
            Kind::Calendar => matches!(comp, "VEVENT" | "VTODO" | "VJOURNAL"),
            Kind::AddressBook => comp.is_empty() || comp == "VCARD",
        };
        if !comp_ok {
            return Err(bad("comp is the object's component (VEVENT, VTODO, VJOURNAL; empty for cards)."));
        }
        let path = format!("{}/{name}", coll.path);
        let existing = state.db.dav_node(p.id, &path).await.map_err(internal)?;
        if existing.as_ref().is_some_and(|n| n.collection) {
            return Err(err(StatusCode::CONFLICT, "exists", "That name is a collection."));
        }
        // Optimistic concurrency, as If-Match / If-None-Match.
        if let Some(m) = b.get("ifMatch").and_then(|v| v.as_str()) {
            if existing.as_ref().is_none_or(|n| m != "*" && n.etag != m) {
                return Err(err(StatusCode::PRECONDITION_FAILED, "changed", "The object changed since it was read."));
            }
        }
        if b.get("ifNoneMatch").and_then(|v| v.as_str()) == Some("*") && existing.is_some() {
            return Err(err(StatusCode::PRECONDITION_FAILED, "exists", "An object with that name exists."));
        }
        // One object per UID in a collection (CalDAV no-uid-conflict).
        if let Some(other) = state.db.dav_by_uid(p.id, &coll.path, uid).await.map_err(internal)? {
            if other.path != path {
                return Err(err(StatusCode::CONFLICT, "uid_conflict", "Another object in this collection has that UID."));
            }
        }
        let old_size = existing.as_ref().map(|n| n.size).unwrap_or(0);
        let used = state.db.dav_principal_by_id(p.id).await.map_err(internal)?.map(|x| x.used_bytes).unwrap_or(0);
        if p.quota_bytes > 0 && used - old_size + data.len() as i64 > p.quota_bytes {
            return Err(err(StatusCode::INSUFFICIENT_STORAGE, "over_quota", "Your calendars and contacts are full."));
        }
        let key = crate::dav::write_sealed_blob(&state, kind.section(), &data).await.map_err(internal)?;
        let etag = crate::dav::etag_of(&data);
        let props = existing.as_ref().map(|n| n.props.clone()).unwrap_or_default();
        let ctype = kind.content_type();
        state
            .db
            .dav_put(p.id, &NewNode { path: &path, collection: false, kind: "", blob: &key, size: data.len() as i64, etag: &etag, ctype, props: &props, uid, comp, dtstart: None, dtend: None })
            .await
            .map_err(internal)?;
        if let Some(old) = &existing {
            crate::dav::delete_blob(&state, kind.section(), &old.blob).await;
        }
        state.db.dav_usage(p.id, data.len() as i64 - old_size).await.map_err(internal)?;
        if let Some(old) = &existing {
            crate::dav::jmap_retype(&state, p.id, old, comp).await;
        }
        crate::dav::record_change(&state, p.id, &path, false).await;
        // Sealed to another key than this collection's: an Open-mode session
        // reseals it, and the next pass at unlock looks again.
        let mail = crate::za::mail_key(&state, &c.ctx.account).await.ok().flatten();
        let target = seal_to(&state, &c, &p, mail.as_ref(), &coll).await?;
        if target.as_ref().is_some_and(|t| *t != sealed_to) {
            crate::za::dirty(c.ctx.account.id);
            crate::za::reseal_soon(&state, c.ctx.account.id, crate::za::Scope::Collection(coll.id));
        }
        let status = if existing.is_some() { StatusCode::OK } else { StatusCode::CREATED };
        let mut out = json!({"name": name, "etag": etag, "size": data.len()});
        if let Some(t) = target {
            out["sealTo"] = key_json(&t);
        }
        Ok((status, Json(out)).into_response())
    }
    .await)
}

async fn delete_object(AxState(state): AxState<State>, headers: HeaderMap, Path((id, name)): Path<(String, String)>) -> Response {
    done(async {
        let (c, p) = za_principal(&state, &headers).await?;
        let (coll, kind) = own_collection(&state, &p, &id).await?;
        if !c.grants(kind.write()) {
            return Err(forbidden(kind.write()));
        }
        if !valid_object_name(&name, kind) {
            return Err(err(StatusCode::NOT_FOUND, "not_found", "No such object."));
        }
        let path = format!("{}/{name}", coll.path);
        let Some(n) = state.db.dav_node(p.id, &path).await.map_err(internal)?.filter(|n| !n.collection) else {
            return Err(err(StatusCode::NOT_FOUND, "not_found", "No such object."));
        };
        if let Some(m) = headers.get(header::IF_MATCH).and_then(|v| v.to_str().ok()) {
            if m.trim() != "*" && m.trim() != n.etag {
                return Err(err(StatusCode::PRECONDITION_FAILED, "changed", "The object changed since it was read."));
            }
        }
        let nodes = state.db.dav_delete(p.id, &path).await.map_err(internal)?;
        let mut freed = 0;
        for x in &nodes {
            crate::dav::delete_blob(&state, x.section(), &x.blob).await;
            freed += x.size;
            crate::dav::jmap_change(&state, p.id, x, "d").await;
        }
        state.db.dav_usage(p.id, -freed).await.map_err(internal)?;
        crate::dav::record_change(&state, p.id, &path, true).await;
        crate::dav::locks::drop_locks(&state, p.id, &path).await;
        Ok(StatusCode::NO_CONTENT.into_response())
    }
    .await)
}

// ------------------------------------------------------------------ folder keys

/// The calendar or address book a folder key is for (`c<id>`, the caller's),
/// when the caller may write it.
async fn writable_folder(state: &State, c: &Caller, p: &Principal, folder: &str) -> Result<(), Response> {
    if !crate::za::is_collection_folder(folder) {
        return Err(bad("Folder keys here are a calendar's or address book's, named by its id (c<id>)."));
    }
    let (_, kind) = own_collection(state, p, folder).await?;
    if !c.grants(kind.write()) {
        return Err(forbidden(kind.write()));
    }
    Ok(())
}

async fn folders(AxState(state): AxState<State>, headers: HeaderMap) -> Response {
    done(async {
        let (c, p) = za_principal(&state, &headers).await?;
        // The records of the collections the caller may read.
        let mut readable_ids = std::collections::HashSet::new();
        for section in ["calendars", "addressbooks"] {
            for n in state.db.dav_children(p.id, section).await.map_err(internal)? {
                if Kind::of(&n).is_some_and(|k| n.collection && readable(&c, k)) {
                    readable_ids.insert(crate::za::collection_folder(n.id));
                }
            }
        }
        super::za_rest::folder_listing(&state, &c.ctx.account, |f| readable_ids.contains(f)).await
    }
    .await)
}

async fn folder_challenge(AxState(state): AxState<State>, headers: HeaderMap, Path((folder, version)): Path<(String, i64)>) -> Response {
    done(async {
        let (c, p) = za_principal(&state, &headers).await?;
        let version = super::za_rest::folder_path(&folder, version)?;
        writable_folder(&state, &c, &p, &folder).await?;
        super::za_rest::challenge_answer(&state, &c.ctx.account, &folder, version).await
    }
    .await)
}

async fn put_folder(AxState(state): AxState<State>, headers: HeaderMap, Path((folder, version)): Path<(String, i64)>, Json(record): Json<Value>) -> Response {
    done(async {
        let (c, p) = za_principal(&state, &headers).await?;
        let version = super::za_rest::folder_path(&folder, version)?;
        writable_folder(&state, &c, &p, &folder).await?;
        super::za_rest::register_folder(&state, &c.ctx.account, &headers, &folder, version, &record).await
    }
    .await)
}
