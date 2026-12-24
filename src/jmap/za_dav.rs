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
//! | `GET`, `PATCH /v1/dav/za/settings` | `sealProps`: seal collection properties written in plaintext |
//! | `GET`, `PUT`, `DELETE /v1/dav/za/freebusy` | the busy periods free/busy lookups answer from |
//! | `GET /v1/dav/za/keys/{address}` | another zero-access account's service public key, to share with it |
//! | `GET …/collections/{id}/shares`, `PUT`, `DELETE …/shares/{accountId}` | whom a collection is shared with, and their sealed folder keys |
//!
//! Calendars need `calendar.read` / `calendar.write`, address books
//! `contacts.read` / `contacts.write`; published free/busy the calendar
//! scopes.
//!
//! **Sealed properties** (`src/za_collections.rs`). A collection's name,
//! colour, description and time zone may be sealed on the device, each as
//! a sealed object (`PZD1`, or `PZD2` to the collection's folder key) whose
//! plaintext is its text: `sealedProps: {"name": "<base64url>", "color":
//! …, "description": …, "timeZone": …, "timeZoneId": …}` (null removes
//! one) when creating or changing a collection. A collection is created
//! before it has a folder key, so only `PZD1` then. Listings give
//! `sealedProps` back, and `name`, `color` and `description` only for
//! properties that aren't sealed. With `sealProps` on, plaintext written
//! here or over CalDAV and CardDAV (Open mode) is sealed as it arrives.
//!
//! **Published free/busy.** `PUT /v1/dav/za/freebusy` `{start, end, busy:
//! [{start, end, type?}]}` (RFC 3339 times; `type` BUSY, BUSY-TENTATIVE or
//! BUSY-UNAVAILABLE) replaces what free/busy lookups (CalDAV's scheduling
//! outbox, JMAP Principal/getAvailability) answer for the account: at most
//! 400 days and 10000 periods. Outside `start`..`end` nothing is busy.
//! `DELETE` withdraws it. With the keys open (Open mode), what the server
//! reads from the calendars counts too.
//!
//! **Sharing.** The owner's app looks up the other account's service key
//! (`GET /v1/dav/za/keys/{address}`: `{accountId, fv, publicKey}`), seals
//! the collection's folder private key to it (HPKE, info
//! `pinal-za/v1 folder-share`, AAD `folder-share:<owner account>:c<id>:
//! <folder key version>:<sharee account>:<sharee fv>`) and sends `PUT
//! …/collections/{id}/shares/a<sharee>` `{rights: "read"|"write", keys:
//! [{version, fv, sealed}]}` (more key versions may follow later; at least
//! one to start). The folder key must be a proven record of the
//! collection's, and `fv` the sharee's current key version. The sharee
//! must be zero-access, and sharing on (`dav.sharing`). The sharee then
//! finds it under `shared` in `GET /v1/dav/za/collections` (with `owner`,
//! `myRights`, its `keys` and `sealTo`), and reads its objects with the
//! object routes above; with `write`, stores and removes them too, sealed
//! to the collection's folder key (`PZD2`, a version shared with them;
//! `uidHash` with the owner's account number). `DELETE
//! …/shares/a<sharee>` stops sharing (the owner, or the sharee leaving):
//! the server stops serving it at once, but the sharee may have kept the
//! folder key, so the owner's app should register a new folder key version
//! (and reseal) after taking someone off. An object bound into collections
//! with different keys comes to a sharee under the shared collection's
//! (src/za_bindings.rs), unless an app stored it since. Objects the server
//! seals after the owner's service key rotates, until a folder key is
//! registered under it, are sealed to that service key, which sharees can't
//! open. While both use Open mode, CalDAV and CardDAV may show shared
//! collections too (src/za_dav_shares.rs).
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
use crate::za_collections::usable_share;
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
        .route("/v1/dav/za/settings", get(get_settings).patch(patch_settings))
        .route("/v1/dav/za/freebusy", get(get_freebusy).put(put_freebusy).delete(delete_freebusy))
        .route("/v1/dav/za/keys/{address}", get(key_of))
        .route("/v1/dav/za/collections/{id}/shares", get(list_shares))
        .route("/v1/dav/za/collections/{id}/shares/{sharee}", put(put_share).delete(delete_share))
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
    let sealed = crate::za_collections::sealed_values(&n.props);
    // A sealed property's plaintext (opened in Open mode) is never listed.
    let plain = |key: &str| if sealed.is_some_and(|s| s.contains_key(key)) { String::new() } else { n.prop_str(key).unwrap_or_default() };
    let mut o = json!({
        "id": format!("c{}", n.id),
        "kind": kind.name(),
        "name": plain("displayname"),
        "color": plain("color"),
        "description": plain("description"),
        "components": n.prop_str("components").unwrap_or_default(),
        "syncToken": state_token,
    });
    if let Some(s) = sealed {
        let m: Map<String, Value> = s.iter().filter_map(|(k, v)| Some((crate::za_collections::api_name(k)?.to_string(), v.clone()))).collect();
        o["sealedProps"] = Value::Object(m);
    }
    o
}

/// `{fv}` for the service key, `{fv, folder}` for a folder key.
fn key_json(k: &crate::za::KeyRef) -> Value {
    match k.folder() {
        Some(f) => json!({"fv": k.version(), "folder": f}),
        None => json!({"fv": k.version()}),
    }
}

/// The key the objects of collection `n` (of `account`, principal `p`)
/// should be sealed to, when the account's mail key is known.
async fn seal_to(state: &State, account: i64, p: &Principal, mail: Option<&crate::za::MailKey>, n: &Node) -> Result<Option<crate::za::KeyRef>, Response> {
    let Some(mail) = mail else { return Ok(None) };
    let to = crate::za::dav_target(state, account, mail, p.id, &[format!("{}/-", n.path)]).await.map_err(internal)?;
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
                if let Some(k) = seal_to(&state, c.ctx.account.id, &p, mail.as_ref(), &n).await? {
                    o["sealTo"] = key_json(&k);
                }
                list.push(o);
            }
        }
        // Collections other zero-access accounts shared with this one.
        let mut shared = Vec::new();
        for share in crate::za_collections::shared_with(&state.db, c.ctx.account.id).await.map_err(internal)? {
            let Some(owner_pid) = usable_share(&state, &share).await.map_err(internal)? else { continue };
            let Some(n) = state.db.dav_node_by_id(owner_pid, share.collection).await.map_err(internal)?.filter(|n| n.collection) else { continue };
            let Some(kind) = Kind::of(&n).filter(|k| readable(&c, *k)) else { continue };
            let token = state.db.dav_sync_token(n.id).await.map_err(internal)?;
            let mut o = collection_json(token, &n, kind);
            let owner = state.db.get_account(share.owner).await.map_err(internal)?;
            o["owner"] = json!(format!("a{}", share.owner));
            o["ownerAddress"] = json!(owner.as_ref().map(|a| a.email.clone()).unwrap_or_default());
            o["myRights"] = json!(share.rights);
            o["keys"] = share_keys_json(&share);
            if let Some(owner) = owner {
                let owner_mail = crate::za::mail_key(&state, &owner).await.ok().flatten();
                let owner_p = state.db.dav_principal_by_id(owner_pid).await.map_err(internal)?.ok_or_else(|| internal("owner principal vanished"))?;
                if let Some(k) = seal_to(&state, share.owner, &owner_p, owner_mail.as_ref(), &n).await? {
                    o["sealTo"] = key_json(&k);
                }
            }
            shared.push(o);
        }
        Ok(Json(json!({"accountId": super::account_id(&c.ctx.account), "collections": list, "shared": shared})).into_response())
    }
    .await)
}

/// Displayed properties an app may set: name, colour, description, in
/// plaintext or sealed (`sealedProps`), for collection `coll` of `account`
/// (None while it's being made: only `PZD1` then).
async fn apply_props(state: &State, account: i64, coll: Option<i64>, props: &mut Map<String, Value>, b: &Value) -> Result<(), Response> {
    set_props(props, b)?;
    let Some(sealed) = b.get("sealedProps").filter(|v| !v.is_null()) else { return Ok(()) };
    let sealed = sealed.as_object().ok_or_else(|| bad("sealedProps is an object of sealed properties."))?;
    for (api, v) in sealed {
        let key = crate::za_collections::prop_key(api).ok_or_else(|| bad(format!("sealedProps takes {}.", crate::za_collections::SEALED_PROPS.iter().map(|(_, a)| *a).collect::<Vec<_>>().join(", "))))?;
        if b.get(api).is_some() {
            return Err(bad(format!("{api} is sent either plain or sealed.")));
        }
        let value = match v {
            Value::Null => None,
            Value::String(text) => {
                let data = crate::za::unb64(text).ok().filter(|d| d.len() <= 64 * 1024).ok_or_else(|| bad(format!("sealedProps.{api} is a sealed object, base64url.")))?;
                let k = crate::za::dav_key_ref(&data).map_err(|_| bad(format!("sealedProps.{api} must be sealed on the device (PZD1, or PZD2 for the collection's folder key).")))?;
                if let crate::za::KeyRef::Folder(f, v) = &k {
                    if coll.map(crate::za::collection_folder).as_deref() != Some(f.as_str()) || !folder_record_known(state, account, f, *v).await? {
                        return Err(err(StatusCode::BAD_REQUEST, "unknown_folder_key", format!("sealedProps.{api} is sealed to a folder key that isn't this collection's.")));
                    }
                }
                Some(crate::za::b64(&data))
            }
            _ => return Err(bad(format!("sealedProps.{api} is a sealed object, base64url, or null."))),
        };
        crate::za_collections::set_sealed(props, account, key, value);
    }
    Ok(())
}

/// Whether the account has a folder key record of that folder and version.
async fn folder_record_known(state: &State, account: i64, folder: &str, version: u64) -> Result<bool, Response> {
    Ok(sqlx::query("SELECT 1 FROM za_folders WHERE account_id = $1 AND folder = $2 AND version = $3")
        .bind(account)
        .bind(folder)
        .bind(version as i64)
        .fetch_optional(&state.db.pool)
        .await
        .map_err(internal)?
        .is_some())
}

/// Displayed properties in plaintext: name, colour, description.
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
        apply_props(&state, c.ctx.account.id, None, &mut props, &b).await?;
        let sealed_name = crate::za_collections::sealed_values(&props).is_some_and(|s| s.contains_key("displayname"));
        if !sealed_name && props.get("displayname").and_then(|v| v.as_str()).is_none_or(str::is_empty) {
            return Err(bad("name (or sealedProps.name) is required."));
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

/// A calendar or address book the caller reaches: their own, or one shared
/// with them.
struct Reached {
    node: Node,
    kind: Kind,
    /// Whose it is: account and DAV principal.
    account: i64,
    owner: Principal,
    /// The share it's reached through, when it isn't the caller's.
    share: Option<crate::za_collections::Share>,
}

impl Reached {
    fn may_write(&self) -> bool {
        self.share.as_ref().is_none_or(|s| s.may_write())
    }
}

/// One of the principal's calendars or address books, or one shared with
/// the caller, by `c<id>`.
async fn reachable_collection(state: &State, c: &Caller, p: &Principal, id: &str) -> Result<Reached, Response> {
    if let Ok((node, kind)) = own_collection(state, p, id).await {
        return Ok(Reached { node, kind, account: c.ctx.account.id, owner: p.clone(), share: None });
    }
    let not_found = || err(StatusCode::NOT_FOUND, "not_found", "No such calendar or address book.");
    let n: i64 = id.strip_prefix('c').and_then(|n| n.parse().ok()).ok_or_else(not_found)?;
    let share = crate::za_collections::share(&state.db, n, c.ctx.account.id).await.map_err(internal)?.ok_or_else(not_found)?;
    let owner_pid = usable_share(state, &share).await.map_err(internal)?.ok_or_else(not_found)?;
    let owner = state.db.dav_principal_by_id(owner_pid).await.map_err(internal)?.ok_or_else(not_found)?;
    let (node, kind) = own_collection(state, &owner, id).await?;
    Ok(Reached { node, kind, account: share.owner, owner, share: Some(share) })
}

fn read_only() -> Response {
    err(StatusCode::FORBIDDEN, "read_only", "This collection is shared with you to read only.")
}

async fn update_collection(AxState(state): AxState<State>, headers: HeaderMap, Path(id): Path<String>, Json(b): Json<Value>) -> Response {
    done(async {
        let (c, p) = za_principal(&state, &headers).await?;
        let (n, kind) = own_collection(&state, &p, &id).await?;
        if !c.grants(kind.write()) {
            return Err(forbidden(kind.write()));
        }
        let mut props = n.props.clone();
        apply_props(&state, c.ctx.account.id, Some(n.id), &mut props, &b).await?;
        state.db.dav_set_props(n.id, &props).await.map_err(internal)?;
        crate::dav::jmap_change(&state, p.id, &n, "u").await;
        let token = state.db.dav_sync_token(n.id).await.map_err(internal)?;
        // As stored (sealed where it should be).
        let n = state.db.dav_node_by_id(p.id, n.id).await.map_err(internal)?.ok_or_else(|| internal("collection vanished"))?;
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
/// `sharing`: the collection, when it's someone else's.
async fn object_json(state: &State, n: &Node, sharing: Option<i64>) -> Result<(Value, i64), Response> {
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
    let data = match sharing {
        Some(coll) => crate::za_bindings::for_sharee(state, coll, &n.blob, data).await.map_err(internal)?,
        None => data,
    };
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
        let r = reachable_collection(&state, &c, &p, &id).await?;
        let sharing = r.share.as_ref().map(|s| s.collection);
        let (coll, kind, p) = (r.node, r.kind, r.owner);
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
                let (o, len) = object_json(&state, n, sharing).await?;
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
                        let (o, len) = object_json(&state, &n, sharing).await?;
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
        let r = reachable_collection(&state, &c, &p, &id).await?;
        let sharing = r.share.as_ref().map(|s| s.collection);
        let (coll, kind, p) = (r.node, r.kind, r.owner);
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
        let data = match sharing {
            Some(coll) => crate::za_bindings::for_sharee(&state, coll, &n.blob, data).await.map_err(internal)?,
            None => data,
        };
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
        let r = reachable_collection(&state, &c, &p, &id).await?;
        if !c.grants(r.kind.write()) {
            return Err(forbidden(r.kind.write()));
        }
        if !r.may_write() {
            return Err(read_only());
        }
        let (coll, kind, p, owner, share) = (r.node, r.kind, r.owner, r.account, r.share);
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
        // Shared with the caller: sealed to the collection's folder key, a
        // version shared with them (the owner's service key isn't theirs).
        if let Some(sh) = &share {
            let ok = match &sealed_to {
                crate::za::KeyRef::Folder(f, v) => *f == crate::za::collection_folder(coll.id) && sh.keys.iter().any(|k| k.version == *v),
                crate::za::KeyRef::Service(_) => false,
            };
            if !ok {
                return Err(err(StatusCode::BAD_REQUEST, "wrong_key", "Objects in a collection shared with you are sealed to its folder key (PZD2), a version shared with you."));
            }
        }
        // A folder key it names must be one of the owner's records.
        if let crate::za::KeyRef::Folder(f, v) = &sealed_to {
            if !folder_record_known(&state, owner, f, *v).await? {
                return Err(err(StatusCode::BAD_REQUEST, "unknown_folder_key", "No folder key record has that folder and version."));
            }
        }
        let uid = b.get("uidHash").and_then(|v| v.as_str()).unwrap_or("");
        if !hex40(uid) {
            return Err(bad("uidHash is z: and 40 lowercase hex characters."));
        }
        // The component isn't kept: calendar objects are indexed as VCALENDAR
        // (events, tasks and notes alike, src/za_collections.rs), cards as VCARD.
        let comp = b.get("comp").and_then(|v| v.as_str()).unwrap_or("");
        let comp_ok = match kind {
            Kind::Calendar => matches!(comp, "" | "VEVENT" | "VTODO" | "VJOURNAL" | "VCALENDAR"),
            Kind::AddressBook => comp.is_empty() || comp == "VCARD",
        };
        if !comp_ok {
            return Err(bad("comp, if sent, is the object's component (VEVENT, VTODO, VJOURNAL; empty or VCARD for cards)."));
        }
        let comp = match kind {
            Kind::Calendar => "VCALENDAR",
            Kind::AddressBook => "VCARD",
        };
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
        // (the owner's) reseals it, and the next pass at unlock looks again.
        let owner_account = match &share {
            None => Some(c.ctx.account.clone()),
            Some(_) => state.db.get_account(owner).await.map_err(internal)?,
        };
        let mail = match &owner_account {
            Some(a) => crate::za::mail_key(&state, a).await.ok().flatten(),
            None => None,
        };
        let target = seal_to(&state, owner, &p, mail.as_ref(), &coll).await?;
        if target.as_ref().is_some_and(|t| *t != sealed_to) {
            crate::za::dirty(owner);
            crate::za::reseal_soon(&state, owner, crate::za::Scope::Collection(coll.id));
        }
        // In other collections too, which have keys of their own.
        if let Some(old) = &existing {
            if state.db.dav_bindings(p.id, old.resource_id).await.map_err(internal)?.len() > 1 {
                crate::za::dirty(owner);
                crate::za::reseal_soon(&state, owner, crate::za::Scope::All);
            }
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
        let r = reachable_collection(&state, &c, &p, &id).await?;
        if !c.grants(r.kind.write()) {
            return Err(forbidden(r.kind.write()));
        }
        if !r.may_write() {
            return Err(read_only());
        }
        let (coll, kind, p) = (r.node, r.kind, r.owner);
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

// ------------------------------------------------------------------ settings

async fn get_settings(AxState(state): AxState<State>, headers: HeaderMap) -> Response {
    done(async {
        let (c, _) = za_principal(&state, &headers).await?;
        let on = crate::za_collections::seal_props_on(&state.db, c.ctx.account.id).await.map_err(internal)?;
        Ok(Json(json!({"sealProps": on})).into_response())
    }
    .await)
}

async fn patch_settings(AxState(state): AxState<State>, headers: HeaderMap, Json(b): Json<Value>) -> Response {
    done(async {
        let (c, _) = za_principal(&state, &headers).await?;
        if !c.grants("calendar.write") && !c.grants("contacts.write") {
            return Err(forbidden("calendar.write"));
        }
        let Some(patch) = b.as_object() else { return Err(bad("A patch is a JSON object.")) };
        let mut sealed = 0;
        for (k, v) in patch {
            match (k.as_str(), v) {
                ("sealProps", Value::Bool(on)) => {
                    crate::za_collections::set_seal_props(&state.db, c.ctx.account.id, *on).await.map_err(internal)?;
                    // What's already there in plaintext is sealed now.
                    if *on {
                        sealed = crate::za_collections::seal_all_props(&state, c.ctx.account.id).await.map_err(internal)?;
                    }
                }
                ("sealProps", _) => return Err(bad("sealProps is true or false.")),
                _ => return Err(bad("Only sealProps can be changed.")),
            }
        }
        let on = crate::za_collections::seal_props_on(&state.db, c.ctx.account.id).await.map_err(internal)?;
        Ok(Json(json!({"sealProps": on, "sealed": sealed})).into_response())
    }
    .await)
}

// ------------------------------------------------------------------ published free/busy

fn utc(t: i64) -> String {
    crate::time::utc_date(t)
}

fn time_of(v: Option<&Value>, what: &str) -> Result<i64, Response> {
    v.and_then(|v| v.as_str())
        .and_then(|s| crate::time::parse_rfc3339(s.trim()))
        .map(|d| d.timestamp())
        .ok_or_else(|| bad(format!("{what} is an RFC 3339 date-time.")))
}

fn published_json(p: Option<&crate::za_collections::Published>) -> Value {
    match p {
        None => json!({"published": false}),
        Some(p) => json!({
            "published": true,
            "start": utc(p.start),
            "end": utc(p.end),
            "busy": p.busy.iter().map(|(s, e, t)| json!({"start": utc(*s), "end": utc(*e), "type": t})).collect::<Vec<_>>(),
            "updated": utc(p.updated),
        }),
    }
}

async fn get_freebusy(AxState(state): AxState<State>, headers: HeaderMap) -> Response {
    done(async {
        let (c, _) = za_principal(&state, &headers).await?;
        if !readable(&c, Kind::Calendar) {
            return Err(forbidden("calendar.read"));
        }
        let p = crate::za_collections::published(&state.db, c.ctx.account.id).await.map_err(internal)?;
        Ok(Json(published_json(p.as_ref())).into_response())
    }
    .await)
}

async fn put_freebusy(AxState(state): AxState<State>, headers: HeaderMap, Json(b): Json<Value>) -> Response {
    done(async {
        let (c, _) = za_principal(&state, &headers).await?;
        if !c.grants("calendar.write") {
            return Err(forbidden("calendar.write"));
        }
        let start = time_of(b.get("start"), "start")?;
        let end = time_of(b.get("end"), "end")?;
        let list = b.get("busy").and_then(|v| v.as_array()).ok_or_else(|| bad("busy is a list of {start, end, type}."))?;
        if list.len() > crate::za_collections::MAX_PERIODS {
            return Err(bad("At most 10000 busy periods."));
        }
        let mut periods = Vec::with_capacity(list.len());
        for item in list {
            let ty = match item.get("type") {
                None | Some(Value::Null) => "BUSY".to_string(),
                Some(Value::String(t)) => t.trim().to_ascii_uppercase(),
                Some(_) => return Err(bad("type is BUSY, BUSY-TENTATIVE or BUSY-UNAVAILABLE.")),
            };
            periods.push((time_of(item.get("start"), "Each period's start")?, time_of(item.get("end"), "Each period's end")?, ty));
        }
        let p = crate::za_collections::Published::new(start, end, periods).map_err(bad)?;
        crate::za_collections::publish(&state.db, c.ctx.account.id, &p).await.map_err(internal)?;
        Ok(Json(published_json(Some(&p))).into_response())
    }
    .await)
}

async fn delete_freebusy(AxState(state): AxState<State>, headers: HeaderMap) -> Response {
    done(async {
        let (c, _) = za_principal(&state, &headers).await?;
        if !c.grants("calendar.write") {
            return Err(forbidden("calendar.write"));
        }
        crate::za_collections::withdraw(&state.db, c.ctx.account.id).await.map_err(internal)?;
        Ok(StatusCode::NO_CONTENT.into_response())
    }
    .await)
}

// ------------------------------------------------------------------ sharing

fn sharing_off() -> Response {
    err(StatusCode::FORBIDDEN, "sharing_off", "Sharing calendars and address books is turned off on this server.")
}

/// Another zero-access account's service public key, for sealing a folder
/// key to it: a local, active, zero-access account with that address.
async fn key_of(AxState(state): AxState<State>, headers: HeaderMap, Path(address): Path<String>) -> Response {
    done(async {
        let _ = za_principal(&state, &headers).await?;
        if !state.settings().dav.sharing {
            return Err(sharing_off());
        }
        let not_found = || err(StatusCode::NOT_FOUND, "not_found", "No zero-access account here has that address.");
        let address = address.trim().to_ascii_lowercase();
        if address.len() > 320 {
            return Err(not_found());
        }
        let a = state.db.account_by_email(&address).await.map_err(internal)?.filter(|a| a.active).ok_or_else(not_found)?;
        let key = crate::za::mail_key(&state, &a).await.ok().flatten().ok_or_else(not_found)?;
        Ok(Json(json!({"accountId": format!("a{}", a.id), "address": a.email, "fv": key.version, "publicKey": crate::za::b64(&key.public)})).into_response())
    }
    .await)
}

fn share_keys_json(s: &crate::za_collections::Share) -> Value {
    Value::Array(s.keys.iter().map(|k| json!({"version": k.version, "fv": k.sharee_version, "sealed": k.sealed})).collect())
}

async fn share_json(state: &State, s: &crate::za_collections::Share) -> Result<Value, Response> {
    let address = state.db.get_account(s.sharee).await.map_err(internal)?.map(|a| a.email).unwrap_or_default();
    Ok(json!({"sharee": format!("a{}", s.sharee), "address": address, "rights": s.rights, "keys": share_keys_json(s)}))
}

async fn list_shares(AxState(state): AxState<State>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    done(async {
        let (c, p) = za_principal(&state, &headers).await?;
        let (n, kind) = own_collection(&state, &p, &id).await?;
        if !readable(&c, kind) {
            return Err(forbidden(kind.read()[0]));
        }
        let mut out = Vec::new();
        for s in crate::za_collections::shares_of(&state.db, n.id).await.map_err(internal)? {
            out.push(share_json(&state, &s).await?);
        }
        Ok(Json(json!({"collection": format!("c{}", n.id), "shares": out})).into_response())
    }
    .await)
}

fn sharee_id(s: &str) -> Option<i64> {
    s.strip_prefix('a').filter(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())).and_then(|n| n.parse().ok())
}

/// Tells both sides' change notifications that a share moved.
async fn share_changed(state: &State, owner_principal: i64, sharee: i64) {
    state.hub.notify_dav(owner_principal);
    if let Ok(Some(p)) = state.db.dav_principal_for_account(sharee).await {
        state.hub.notify_dav(p.id);
    }
}

async fn put_share(AxState(state): AxState<State>, headers: HeaderMap, Path((id, sharee)): Path<(String, String)>, Json(b): Json<Value>) -> Response {
    use crate::za_collections::{ShareKey, MAX_SHAREES};
    done(async {
        let (c, p) = za_principal(&state, &headers).await?;
        let (n, kind) = own_collection(&state, &p, &id).await?;
        if !c.grants(kind.write()) {
            return Err(forbidden(kind.write()));
        }
        if !state.settings().dav.sharing {
            return Err(sharing_off());
        }
        let invalid = |m: &str| err(StatusCode::BAD_REQUEST, "invalid_sharee", m);
        let sharee = sharee_id(&sharee).ok_or_else(|| invalid("Share with an account by its id (a<number>, from /v1/dav/za/keys)."))?;
        if sharee == c.ctx.account.id {
            return Err(invalid("A collection isn't shared with its owner."));
        }
        let account = state.db.get_account(sharee).await.map_err(internal)?.filter(|a| a.active).ok_or_else(|| invalid("No active account has that id."))?;
        let Some(sharee_key) = crate::za::mail_key(&state, &account).await.ok().flatten() else {
            return Err(err(StatusCode::BAD_REQUEST, "sharee_not_zero_access", "Zero-access collections are shared with zero-access accounts only."));
        };
        let rights = b.get("rights").and_then(|v| v.as_str()).filter(|r| matches!(*r, "read" | "write")).ok_or_else(|| bad("rights is \"read\" or \"write\"."))?;
        let list = match b.get("keys") {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Array(l)) if l.len() <= 64 => l.clone(),
            Some(_) => return Err(bad("keys is a list of at most 64 {version, fv, sealed}.")),
        };
        let folder = crate::za::collection_folder(n.id);
        let mut keys = Vec::with_capacity(list.len());
        for k in &list {
            let version = k.get("version").and_then(|v| v.as_u64()).filter(|v| (1..=crate::za::MAX_VERSION).contains(v)).ok_or_else(|| bad("Each key has its folder key version."))?;
            let fv = k.get("fv").and_then(|v| v.as_u64()).ok_or_else(|| bad("Each key has fv, the sharee's service key version it's sealed to."))?;
            let sealed = k.get("sealed").and_then(|v| v.as_str()).and_then(|s| crate::za::unb64(s).ok()).filter(|s| (32 + 32 + 16..=512).contains(&s.len())).ok_or_else(|| bad("Each key's sealed is the folder private key sealed to the sharee, base64url."))?;
            if fv != sharee_key.version {
                return Err(err(StatusCode::CONFLICT, "stale_key", format!("The sharee's service key is version {}; seal to it.", sharee_key.version)));
            }
            // A proven record of this collection's, not refused.
            let proven = sqlx::query("SELECT 1 FROM za_folders WHERE account_id = $1 AND folder = $2 AND version = $3 AND verified = 1")
                .bind(c.ctx.account.id)
                .bind(&folder)
                .bind(version as i64)
                .fetch_optional(&state.db.pool)
                .await
                .map_err(internal)?
                .is_some();
            if !proven {
                return Err(err(StatusCode::BAD_REQUEST, "unknown_folder_key", format!("Folder key {folder} version {version} isn't a proven record of this collection's.")));
            }
            keys.push(ShareKey { version, sharee_version: fv, sealed: crate::za::b64(&sealed) });
        }
        let existing = crate::za_collections::shares_of(&state.db, n.id).await.map_err(internal)?;
        let known = existing.iter().any(|s| s.sharee == sharee);
        if !known {
            if keys.is_empty() {
                return Err(bad("A new share needs at least one key."));
            }
            if existing.len() >= MAX_SHAREES {
                return Err(err(StatusCode::CONFLICT, "too_many_sharees", format!("A collection is shared with at most {MAX_SHAREES} people.")));
            }
        }
        let new = crate::za_collections::put_share(&state.db, c.ctx.account.id, n.id, sharee, rights, &keys).await.map_err(internal)?;
        share_changed(&state, p.id, sharee).await;
        let s = crate::za_collections::share(&state.db, n.id, sharee).await.map_err(internal)?.ok_or_else(|| internal("share vanished"))?;
        let status = if new { StatusCode::CREATED } else { StatusCode::OK };
        Ok((status, Json(share_json(&state, &s).await?)).into_response())
    }
    .await)
}

/// Stops sharing: the owner taking someone off, or the sharee leaving.
async fn delete_share(AxState(state): AxState<State>, headers: HeaderMap, Path((id, sharee)): Path<(String, String)>) -> Response {
    done(async {
        let (c, p) = za_principal(&state, &headers).await?;
        let not_found = || err(StatusCode::NOT_FOUND, "not_found", "No such share.");
        let sharee = sharee_id(&sharee).ok_or_else(not_found)?;
        let n: i64 = id.strip_prefix('c').and_then(|n| n.parse().ok()).ok_or_else(not_found)?;
        let owner_principal = match own_collection(&state, &p, &id).await {
            Ok((_, kind)) => {
                if !c.grants(kind.write()) {
                    return Err(forbidden(kind.write()));
                }
                p.id
            }
            // Not the caller's: they may leave a share of their own.
            Err(_) if sharee == c.ctx.account.id => {
                let s = crate::za_collections::share(&state.db, n, sharee).await.map_err(internal)?.ok_or_else(not_found)?;
                match state.db.dav_principal_for_account(s.owner).await.map_err(internal)? {
                    Some(op) => op.id,
                    None => 0,
                }
            }
            Err(_) => return Err(not_found()),
        };
        if !crate::za_collections::delete_share(&state.db, n, sharee).await.map_err(internal)? {
            return Err(not_found());
        }
        share_changed(&state, owner_principal, sharee).await;
        Ok(StatusCode::NO_CONTENT.into_response())
    }
    .await)
}
