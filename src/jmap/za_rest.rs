//! Ciphertext routes of the Pinal Mail REST API for zero-access accounts
//! (`/v1/mail/za/*`, ZERO-ACCESS.md 4.3). Pinal's own apps use them in
//! Private mode, when nothing here can read the mail: they fetch sealed
//! content keys and indexes and encrypted blobs, decrypt on the device,
//! store their own encrypted messages (drafts, Sent copies), reseal keys,
//! and hand plaintext over only to be sent (`/za/send`). Flags, mailboxes
//! and mod-sequences stay readable metadata.
//!
//! | Route | |
//! |---|---|
//! | `GET /v1/mail/za/folders`, `PUT …/folders/{folder}/{version}` | folder key records (create-only) and which are sealed to |
//! | `POST /v1/mail/za/folders/{folder}/{version}/challenge` | a challenge proving the service key, for `ZA-Proof` |
//! | `GET /v1/mail/za/mailboxes` | mailboxes with their mod-sequences and counts; Mail's mode and key version |
//! | `POST /v1/mail/za/mailboxes`, `PATCH`, `DELETE …/mailboxes/{id}` | create, rename, remove a mailbox |
//! | `GET /v1/mail/za/mailboxes/{id}/messages?since=&limit=&cursor=` | `{id, uid, fv, ek, idx, size, flags, modseq}` pages, and UIDs gone since |
//! | `GET /v1/mail/za/mailboxes/{id}/messages?before=<uid>&limit=` | the same, newest (highest UID) first, below `before` |
//! | `GET /v1/mail/za/messages/{id}/blob` | the encrypted message (byte ranges) |
//! | `POST /v1/mail/za/messages` | store an app-encrypted message |
//! | `PATCH`, `DELETE /v1/mail/za/messages/{id}` | keywords, mailbox, removal |
//! | `POST /v1/mail/za/messages/{id}/key` | reseal its content key |
//! | `POST /v1/mail/za/send` | submit a message for delivery |
//! | `GET /v1/mail/za/submissions/{id}` | what became of it, as this server saw it |
//! | `GET /v1/mail/za/events` | opaque change notifications (Server-Sent Events, `za_events.rs`) |
//! | `GET`, `POST /v1/mail/za/push`, `PATCH`, `DELETE …/push/{id}` | Web Push subscriptions for the same |
//!
//! An app-stored message names its blob id (32 hex characters) itself:
//! its content key is sealed with `item:z/<account>/<blobId>` as the AAD,
//! and its index wrapped with `meta:z/<account>/<blobId>`, as the server
//! does for mail arriving. `<account>` is the number in the `accountId`
//! (`a<number>`) that the mailbox routes answer with.
//!
//! Folder keys (ZERO-ACCESS.md 3): a record for folder `m<mailbox id>`
//! registered with a `ZA-Proof` (the answer to its challenge, which only
//! the service private key opens) is *proven*; arriving mail is sealed to
//! the mailbox's newest proven folder key made under the current service
//! key version, else to the service key. A message's key is named by `fv`
//! and, for a folder key, `folder`; each mailbox's `sealTo` names the key
//! its new mail gets. A move answers `rekey: true` (with `sealTo`) when the
//! app should reseal the content key; in Open mode the server does it.
// Errors are axum responses, as in `rest.rs`.
#![allow(clippy::result_large_err)]
use super::rest::{bad, caller, err};
use crate::db::NewMessage;
use crate::smtp::delivery::RcptError;
use crate::state::State;
use axum::body::{Body, Bytes};
use axum::extract::{Path, Query, State as AxState};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{middleware, Json, Router};
use serde_json::{json, Value};
use sqlx::Row;
use std::collections::HashMap;

pub fn routes(state: State) -> Router {
    let max = state.settings().limits.max_message_bytes as usize * 2 + 4096;
    Router::new()
        .route("/v1/mail/za/folders", get(folders))
        .route("/v1/mail/za/folders/{folder}/{version}", put(put_folder))
        .route("/v1/mail/za/folders/{folder}/{version}/challenge", post(folder_challenge))
        .route("/v1/mail/za/mailboxes", get(mailboxes).post(create_mailbox))
        .route("/v1/mail/za/mailboxes/{id}", axum::routing::patch(rename_mailbox).delete(delete_mailbox))
        .route("/v1/mail/za/mailboxes/{id}/messages", get(messages))
        .route("/v1/mail/za/messages", post(append))
        .route("/v1/mail/za/messages/{id}", axum::routing::patch(patch).delete(remove))
        .route("/v1/mail/za/messages/{id}/blob", get(blob))
        .route("/v1/mail/za/messages/{id}/key", post(rekey))
        .route("/v1/mail/za/send", post(send))
        .route("/v1/mail/za/submissions/{id}", get(submission))
        .layer(axum::extract::DefaultBodyLimit::max(max))
        .layer(middleware::from_fn(super::rest::cors))
        .with_state(state)
}

pub(super) type Res = Result<Response, Response>;

pub(super) fn done(r: Res) -> Response {
    match r {
        Ok(r) | Err(r) => r,
    }
}

/// The caller's account, which must be zero-access.
pub(super) async fn za_account(state: &State, headers: &HeaderMap, scopes: &[&str]) -> Result<crate::db::Account, Response> {
    let c = caller(state, headers, scopes).await?;
    if !crate::za::is_zero_access(state, c.ctx.account.id).await {
        return Err(err(StatusCode::CONFLICT, "not_zero_access", "This mailbox isn't zero-access; use the regular routes."));
    }
    Ok(c.ctx.account)
}

// ------------------------------------------------------------------ folders

/// Mail's folder keys: any folder name but a calendar's or address book's
/// (`c<id>`, registered over `/v1/dav/za/folders` with their scopes).
fn mail_folder(folder: &str) -> Result<(), Response> {
    if crate::za::is_collection_folder(folder) {
        return Err(bad("Calendars' and address books' folder keys are registered at /v1/dav/za/folders."));
    }
    Ok(())
}

async fn folders(AxState(state): AxState<State>, headers: HeaderMap) -> Response {
    done(async {
        let a = za_account(&state, &headers, &["mail.read", "mail.metadata"]).await?;
        folder_listing(&state, &a, |f| !crate::za::is_collection_folder(f)).await
    }
    .await)
}

/// The account's folder key records that `keep` takes, as the apps wrote
/// them (their MAC covers them), and beside them what this server does
/// with each: whether it's proven, under which service key version, and
/// whether new content is sealed to it.
pub(super) async fn folder_listing(state: &State, a: &crate::db::Account, keep: impl Fn(&str) -> bool) -> Res {
    let rows = sqlx::query("SELECT folder, version, record, verified, service_version FROM za_folders WHERE account_id = $1 ORDER BY folder, version")
        .bind(a.id)
        .fetch_all(&state.db.pool)
        .await
        .map_err(internal)?;
    // Which keys are sealed to needs the current service key version; the
    // records are listed even when it can't be had.
    let current = crate::za::mail_key(state, a).await.ok().flatten().map(|k| k.version);
    let active = match current {
        Some(v) => crate::za::active_folders(state, a.id, v).await.map_err(internal)?,
        None => HashMap::new(),
    };
    let mut list = Vec::with_capacity(rows.len());
    let mut keys = Vec::with_capacity(rows.len());
    for r in &rows {
        let folder = r.get::<String, _>(0);
        if !keep(&folder) {
            continue;
        }
        let Ok(record) = serde_json::from_str::<Value>(&r.get::<String, _>(2)) else { continue };
        let (version, state_code, sv) = (r.get::<i64, _>(1), r.get::<i64, _>(3), r.get::<i64, _>(4));
        let verified = state_code == 1;
        let sealing = active.get(&folder).is_some_and(|(v, _)| *v as i64 == version);
        let mut k = json!({"folder": folder, "version": version, "verified": verified, "serviceVersion": verified.then_some(sv), "sealing": sealing});
        // Opened in Open mode, its pub or MAC was wrong: never used again.
        if state_code == crate::za::REFUSED {
            k["refused"] = json!(true);
        }
        keys.push(k);
        list.push(record);
    }
    Ok(Json(json!({"folders": list, "keys": keys, "serviceVersion": current})).into_response())
}

/// The account's current mail key (Pinal Accounts', cached a minute).
async fn current_key(state: &State, a: &crate::db::Account) -> Result<crate::za::MailKey, Response> {
    crate::za::mail_key(state, a)
        .await
        .map_err(|e| {
            tracing::warn!("za rest: mail key: {e:#}");
            err(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable", "The account's mail key can't be checked right now.")
        })?
        .ok_or_else(|| err(StatusCode::CONFLICT, "not_zero_access", "This mailbox isn't zero-access; use the regular routes."))
}

pub(super) fn folder_path(folder: &str, version: i64) -> Result<u64, Response> {
    if !crate::za::valid_folder(folder) || version < 1 || version as u64 > crate::za::MAX_VERSION {
        return Err(bad("Folder names are 1 to 64 letters, digits, - and _; versions run from 1 to 4294967295."));
    }
    Ok(version as u64)
}

/// A challenge to register this folder key with: a nonce sealed to the
/// current service key, opened by the app and sent back as `ZA-Proof:
/// <expires>.<nonce>` with the `PUT`.
async fn folder_challenge(AxState(state): AxState<State>, headers: HeaderMap, Path((folder, version)): Path<(String, i64)>) -> Response {
    done(async {
        let a = za_account(&state, &headers, &["mail.compose"]).await?;
        let version = folder_path(&folder, version)?;
        mail_folder(&folder)?;
        challenge_answer(&state, &a, &folder, version).await
    }
    .await)
}

/// The challenge for registering folder key `folder`.`version` (checked).
pub(super) async fn challenge_answer(state: &State, a: &crate::db::Account, folder: &str, version: u64) -> Res {
    let mail = current_key(state, a).await?;
    let (sealed, expires) = crate::za::folder_challenge(a.id, folder, version, &mail, crate::util::now()).map_err(internal)?;
    Ok(Json(json!({"challenge": crate::za::b64(&sealed), "serviceVersion": mail.version, "expires": expires,
        "aad": format!("folder-challenge:{}:{folder}:{version}:{}:{expires}", a.id, mail.version)}))
    .into_response())
}

async fn put_folder(AxState(state): AxState<State>, headers: HeaderMap, Path((folder, version)): Path<(String, i64)>, Json(record): Json<Value>) -> Response {
    done(async {
        let a = za_account(&state, &headers, &["mail.compose"]).await?;
        let version = folder_path(&folder, version)?;
        mail_folder(&folder)?;
        let r = register_folder(&state, &a, &headers, &folder, version, &record).await?;
        // Event streams hear of it: the mailbox's new mail changes key.
        if let Some(crate::za::Scope::Mailbox(m)) = crate::za::folder_scope(&folder) {
            if state.db.mailbox_by_id(m).await.map_err(internal)?.is_some_and(|mb| mb.account_id == a.id) {
                state.hub.notify(m);
            }
        }
        Ok(r)
    }
    .await)
}

/// Stores folder key record `folder`.`version` (create-only), proven when
/// `ZA-Proof` answers its challenge; the same record again with a proof
/// proves one stored without. The folder name and version are checked.
pub(super) async fn register_folder(state: &State, a: &crate::db::Account, headers: &HeaderMap, folder: &str, version: u64, record: &Value) -> Res {
    // A record names its folder and version, and carries its MAC (checked
    // in Open mode with the service key; in Private mode it can't be).
    if record.to_string().len() > 16 * 1024 {
        return Err(bad("A folder record is at most 16 KiB."));
    }
    let public = crate::za::check_folder_record(folder, version, record).map_err(bad)?;
    // With a proof of the service key, the key is sealed to.
    let proven = match headers.get("za-proof") {
        Some(p) => {
            let mail = current_key(state, a).await?;
            let p = p.to_str().unwrap_or("");
            if !crate::za::check_folder_proof(a.id, folder, version, mail.version, p, crate::util::now()) {
                return Err(err(StatusCode::FORBIDDEN, "bad_proof", "ZA-Proof doesn't answer a current challenge for this folder key."));
            }
            Some(mail.version)
        }
        None => None,
    };
    let text = record.to_string();
    let g = state.db.wl().await;
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM za_folders WHERE account_id = $1").bind(a.id).fetch_one(&state.db.pool).await.map_err(internal)?;
    if count >= crate::za::MAX_FOLDER_RECORDS {
        return Err(err(StatusCode::INSUFFICIENT_STORAGE, "too_many_folder_keys", "The account holds as many folder key records as it may."));
    }
    let r = sqlx::query(
        "INSERT INTO za_folders (account_id, folder, version, record, created_at, public_key, verified, service_version)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT DO NOTHING",
    )
    .bind(a.id)
    .bind(folder)
    .bind(version as i64)
    .bind(&text)
    .bind(crate::util::now())
    .bind(crate::za::b64(&public))
    .bind(proven.is_some() as i64)
    .bind(proven.unwrap_or(0) as i64)
    .execute(&state.db.pool)
    .await
    .map_err(internal)?;
    let status = if r.rows_affected() > 0 {
        StatusCode::CREATED
    } else {
        // The same record again, with a proof, proves it (a record from
        // before proofs, or one first stored without); never one refused.
        let stored = match proven {
            Some(_) => sqlx::query("SELECT record, verified FROM za_folders WHERE account_id = $1 AND folder = $2 AND version = $3")
                .bind(a.id)
                .bind(folder)
                .bind(version as i64)
                .fetch_optional(&state.db.pool)
                .await
                .map_err(internal)?
                .map(|r| (r.get::<String, _>(0), r.get::<i64, _>(1))),
            None => None,
        };
        let same = stored.as_ref().is_some_and(|(t, _)| serde_json::from_str::<Value>(t).is_ok_and(|old| old == *record));
        if !same {
            return Err(err(StatusCode::CONFLICT, "exists", "That folder version exists; records are never replaced."));
        }
        if stored.is_some_and(|(_, v)| v == crate::za::REFUSED) {
            return Err(err(StatusCode::CONFLICT, "refused", "That folder key record was refused (its pub or MAC is wrong); register a new version."));
        }
        sqlx::query("UPDATE za_folders SET verified = 1, service_version = $1, public_key = $2 WHERE account_id = $3 AND folder = $4 AND version = $5")
            .bind(proven.unwrap_or(0) as i64)
            .bind(crate::za::b64(&public))
            .bind(a.id)
            .bind(folder)
            .bind(version as i64)
            .execute(&state.db.pool)
            .await
            .map_err(internal)?;
        StatusCode::OK
    };
    drop(g);
    if proven.is_some() {
        crate::za::folder_registered(state, a.id, folder, version, record).await;
    }
    Ok((status, Json(record.clone())).into_response())
}

/// `{fv}` for the service key, `{fv, folder}` for a folder key.
fn key_json(k: &crate::za::KeyRef) -> Value {
    match k.folder() {
        Some(f) => json!({"fv": k.version(), "folder": f}),
        None => json!({"fv": k.version()}),
    }
}

/// The key an app names for a message (`fv`, and `folder` for a folder
/// key): a version in range, and for a folder key a record of the account's.
async fn named_key(state: &State, account: i64, b: &Value) -> Result<crate::za::KeyRef, Response> {
    let fv = b.get("fv").and_then(|v| v.as_u64()).filter(|v| *v <= crate::za::MAX_VERSION).ok_or_else(|| bad("fv is the key version (0 to 4294967295)."))?;
    match b.get("folder") {
        None | Some(Value::Null) => Ok(crate::za::KeyRef::Service(fv)),
        Some(Value::String(f)) if crate::za::valid_folder(f) => {
            let known = sqlx::query("SELECT 1 FROM za_folders WHERE account_id = $1 AND folder = $2 AND version = $3")
                .bind(account)
                .bind(f)
                .bind(fv as i64)
                .fetch_optional(&state.db.pool)
                .await
                .map_err(internal)?
                .is_some();
            if !known {
                return Err(err(StatusCode::BAD_REQUEST, "unknown_folder_key", "No folder key record has that folder and version."));
            }
            Ok(crate::za::KeyRef::Folder(f.clone(), fv))
        }
        Some(_) => Err(bad("folder is a folder key's name.")),
    }
}

/// The sealed content key an app sends: base64url, of a plausible length.
fn sealed_key(ek: Option<&str>) -> Result<(String, Vec<u8>), Response> {
    let ek = ek.ok_or_else(|| bad("ek is required."))?;
    match crate::za::unb64(ek) {
        Ok(bytes) if (crate::za::MIN_EK..=crate::za::MAX_EK).contains(&bytes.len()) => Ok((ek.to_string(), bytes)),
        _ => Err(bad("ek is a sealed content key, base64url.")),
    }
}

pub(super) fn internal(e: impl std::fmt::Display) -> Response {
    tracing::error!("za rest: {e}");
    err(StatusCode::INTERNAL_SERVER_ERROR, "server_error", "Internal error.")
}

// ------------------------------------------------------------------ reading

fn mailbox_json(m: &crate::db::Mailbox) -> Value {
    json!({"id": format!("m{}", m.id), "name": crate::imap::utf7::decode(&m.name).unwrap_or(m.name.clone()), "role": m.special_use.trim_start_matches('\\').to_ascii_lowercase(),
        "uidValidity": m.uidvalidity, "uidNext": m.uidnext, "modseq": m.modseq})
}

async fn mailboxes(AxState(state): AxState<State>, headers: HeaderMap) -> Response {
    done(async {
        let a = za_account(&state, &headers, &["mail.read", "mail.metadata"]).await?;
        // Mail's mode and current key version, as Pinal Accounts says (cached
        // a minute): apps show the mode, and ask for a fresh key grant when
        // the version is newer than theirs.
        let key = crate::za::mail_key(&state, &a).await.ok().flatten();
        let active = match &key {
            Some(k) => crate::za::active_folders(&state, a.id, k.version).await.map_err(internal)?,
            None => HashMap::new(),
        };
        let mut list = Vec::new();
        for m in state.db.list_mailboxes(a.id).await.map_err(internal)? {
            // Counts are metadata too: how far an app's listing has come.
            let (total, unread, _) = state.db.mailbox_counts(m.id).await.map_err(internal)?;
            let mut o = mailbox_json(&m);
            o["total"] = json!(total);
            o["unread"] = json!(unread);
            // The key its new mail is sealed to (and moved mail should be).
            if let Some(k) = &key {
                let folder = crate::za::mailbox_folder(m.id);
                o["sealTo"] = match active.get(&folder) {
                    Some((v, _)) => key_json(&crate::za::KeyRef::Folder(folder, *v)),
                    None => key_json(&crate::za::KeyRef::Service(k.version)),
                };
            }
            list.push(o);
        }
        let mut out = json!({"accountId": super::account_id(&a), "mailboxes": list});
        if let Some(k) = key {
            out["mode"] = json!(k.mode);
            out["version"] = json!(k.version);
        }
        Ok(Json(out).into_response())
    }
    .await)
}

/// A mailbox name as an app gives it: Unicode, `/` between levels, no
/// empty levels, wildcards or control characters.
fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 512
        && !name.starts_with('/')
        && !name.ends_with('/')
        && !name.contains("//")
        && !name.chars().any(|c| c.is_control() || c == '*' || c == '%')
}

/// Makes the parents of mailbox `wire` that don't exist yet, as IMAP CREATE does.
async fn make_parents(state: &State, account: i64, all: &[crate::db::Mailbox], wire: &str) -> Result<(), Response> {
    let parts: Vec<&str> = wire.split(crate::imap::DELIM).collect();
    for i in 1..parts.len() {
        let parent = parts[..i].join(&crate::imap::DELIM.to_string());
        if !all.iter().any(|m| m.name.eq_ignore_ascii_case(&parent)) {
            state.db.create_mailbox(account, &parent, "").await.map_err(internal)?;
            state.db.subscribe(account, &parent).await.map_err(internal)?;
        }
    }
    Ok(())
}

async fn create_mailbox(AxState(state): AxState<State>, headers: HeaderMap, Json(b): Json<Value>) -> Response {
    done(async {
        let a = za_account(&state, &headers, &["mail.labels", "mail.compose"]).await?;
        let name = b.get("name").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
        if !valid_name(&name) || name.eq_ignore_ascii_case("INBOX") {
            return Err(bad("name is the mailbox's full name, with / between levels."));
        }
        let wire = crate::imap::utf7::encode(&name);
        let all = state.db.list_mailboxes(a.id).await.map_err(internal)?;
        if all.iter().any(|m| m.name.eq_ignore_ascii_case(&wire)) {
            return Err(err(StatusCode::CONFLICT, "exists", "A mailbox with that name exists."));
        }
        make_parents(&state, a.id, &all, &wire).await?;
        let id = state.db.create_mailbox(a.id, &wire, "").await.map_err(internal)?;
        state.db.subscribe(a.id, &wire).await.map_err(internal)?;
        // Event streams and pushes hear about the new mailbox (and parents).
        state.hub.notify(id);
        let m = state.db.mailbox_by_id(id).await.map_err(internal)?.ok_or_else(|| internal("mailbox vanished"))?;
        Ok((StatusCode::CREATED, Json(mailbox_json(&m))).into_response())
    }
    .await)
}

async fn own_mailbox(state: &State, account: i64, id: &str) -> Result<crate::db::Mailbox, Response> {
    let found = match num(id, 'm') {
        Some(n) => state.db.mailbox_by_id(n).await.map_err(internal)?.filter(|m| m.account_id == account),
        None => None,
    };
    found.ok_or_else(|| err(StatusCode::NOT_FOUND, "not_found", "No such mailbox."))
}

async fn rename_mailbox(AxState(state): AxState<State>, headers: HeaderMap, Path(id): Path<String>, Json(b): Json<Value>) -> Response {
    done(async {
        let a = za_account(&state, &headers, &["mail.labels", "mail.compose"]).await?;
        let m = own_mailbox(&state, a.id, &id).await?;
        let name = b.get("name").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
        if !valid_name(&name) || name.eq_ignore_ascii_case("INBOX") {
            return Err(bad("name is the mailbox's new full name, with / between levels."));
        }
        if m.name.eq_ignore_ascii_case("INBOX") || !m.special_use.is_empty() {
            return Err(err(StatusCode::FORBIDDEN, "forbidden", "Inbox and special mailboxes keep their names."));
        }
        let wire = crate::imap::utf7::encode(&name);
        if wire == m.name {
            return Ok(Json(mailbox_json(&m)).into_response());
        }
        if wire.starts_with(&format!("{}{}", m.name, crate::imap::DELIM)) {
            return Err(bad("A mailbox can't move inside itself."));
        }
        let all = state.db.list_mailboxes(a.id).await.map_err(internal)?;
        if all.iter().any(|x| x.name.eq_ignore_ascii_case(&wire)) {
            return Err(err(StatusCode::CONFLICT, "exists", "A mailbox with that name exists."));
        }
        make_parents(&state, a.id, &all, &wire).await?;
        // The mailbox and those inside it keep their subscriptions.
        state.db.rename_mailbox_keep_subscriptions(a.id, &m.name, &wire, crate::imap::DELIM).await.map_err(internal)?;
        state.hub.notify(m.id);
        let renamed = state.db.mailbox_by_id(m.id).await.map_err(internal)?.ok_or_else(|| internal("mailbox vanished"))?;
        Ok(Json(mailbox_json(&renamed)).into_response())
    }
    .await)
}

async fn delete_mailbox(AxState(state): AxState<State>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    done(async {
        let a = za_account(&state, &headers, &["mail.labels", "mail.compose"]).await?;
        let m = own_mailbox(&state, a.id, &id).await?;
        if m.name.eq_ignore_ascii_case("INBOX") || !m.special_use.is_empty() {
            return Err(err(StatusCode::FORBIDDEN, "forbidden", "Inbox and special mailboxes can't be removed."));
        }
        let all = state.db.list_mailboxes(a.id).await.map_err(internal)?;
        if all.iter().any(|x| x.name.starts_with(&format!("{}{}", m.name, crate::imap::DELIM))) {
            return Err(err(StatusCode::CONFLICT, "has_children", "Remove the mailboxes inside it first."));
        }
        let (blobs, freed) = state.db.delete_mailbox(m.id).await.map_err(internal)?;
        state.db.add_usage(a.id, -freed).await.map_err(internal)?;
        state.db.unsubscribe(a.id, &m.name).await.map_err(internal)?;
        state.hub.notify(m.id);
        state.blobs.delete_all(&blobs).await;
        Ok(StatusCode::NO_CONTENT.into_response())
    }
    .await)
}

fn num(id: &str, prefix: char) -> Option<i64> {
    id.strip_prefix(prefix)?.parse().ok()
}

/// Columns of a listed message: id, uid, envelope, blob, size, date, flags, modseq, thread.
type Listed = (i64, i64, String, String, i64, i64, String, i64, i64);

const LISTED: &str = "SELECT id, uid, envelope, blob, size, internal_date, flags, modseq, thread_id FROM messages";

fn listed_row(r: &sqlx::any::AnyRow) -> Listed {
    (r.get(0), r.get(1), r.get(2), r.get(3), r.get(4), r.get(5), r.get(6), r.get(7), r.get(8))
}

fn listed_json(r: &Listed) -> Value {
    let (id, uid, env, blob, size, date, flags, modseq, thread) = r;
    let mut o = json!({"id": format!("e{id}"), "uid": uid, "size": size, "receivedAt": super::mail::utc(*date), "flags": flags.split_whitespace().collect::<Vec<_>>(),
        "modseq": modseq, "threadId": format!("t{thread}"), "blobId": blob.rsplit('/').next().unwrap_or("")});
    match crate::za::row_parts(env) {
        Some((k, ek, idx)) => {
            o["fv"] = json!(k.version());
            if let Some(f) = k.folder() {
                o["folder"] = json!(f);
            }
            o["ek"] = json!(ek);
            o["idx"] = json!(idx);
            o["sealed"] = json!(true);
        }
        // Not sealed yet (the move-over still running).
        None => o["sealed"] = json!(false),
    }
    o
}

async fn messages(AxState(state): AxState<State>, headers: HeaderMap, Path(id): Path<String>, Query(q): Query<HashMap<String, String>>) -> Response {
    done(async {
        let a = za_account(&state, &headers, &["mail.read", "mail.metadata"]).await?;
        let mb = own_mailbox(&state, a.id, &id).await?;
        let limit: i64 = q.get("limit").and_then(|s| s.parse().ok()).unwrap_or(500).clamp(1, 5000);
        let modseq = state.db.mailbox_modseq(mb.id).await.map_err(internal)?.unwrap_or(0);
        let mut out = json!({"accountId": super::account_id(&a), "mailbox": format!("m{}", mb.id), "uidValidity": mb.uidvalidity, "modseq": modseq});
        // Newest first, below a UID: the first listing of a large mailbox,
        // so its recent mail shows before the rest. Paged in SQL (the
        // UNIQUE (mailbox_id, uid) index).
        if let Some(before) = q.get("before") {
            let before: i64 = before.parse().map_err(|_| bad("before is a UID."))?;
            let rows: Vec<Listed> = sqlx::query(sqlx::AssertSqlSafe(format!("{LISTED} WHERE mailbox_id = $1 AND uid < $2 ORDER BY uid DESC LIMIT $3")))
                .bind(mb.id)
                .bind(before)
                .bind(limit + 1)
                .fetch_all(&state.db.pool)
                .await
                .map_err(internal)?
                .iter()
                .map(listed_row)
                .collect();
            let more = rows.len() as i64 > limit;
            let page = &rows[..rows.len().min(limit as usize)];
            out["messages"] = Value::Array(page.iter().map(listed_json).collect());
            out["vanished"] = json!([]);
            if more {
                if let Some(l) = page.last() {
                    out["before"] = json!(l.1);
                }
            }
            return Ok(Json(out).into_response());
        }
        let since: i64 = q.get("since").and_then(|s| s.parse().ok()).unwrap_or(0).max(0);
        // Cursor: "<modseq>.<uid>" of the last message of the previous page.
        // Paged in SQL (`messages_modseq`), never the whole mailbox at once.
        let cursor: Option<(i64, i64)> = q.get("cursor").and_then(|c| c.split_once('.')).and_then(|(m, u)| Some((m.parse().ok()?, u.parse().ok()?)));
        let query = match cursor {
            Some(_) => format!("{LISTED} WHERE mailbox_id = $1 AND modseq > $2 AND (modseq > $3 OR (modseq = $3 AND uid > $4)) ORDER BY modseq, uid LIMIT $5"),
            None => format!("{LISTED} WHERE mailbox_id = $1 AND modseq > $2 ORDER BY modseq, uid LIMIT $3"),
        };
        let mut sql = sqlx::query(sqlx::AssertSqlSafe(&*query)).bind(mb.id).bind(since);
        if let Some((m, u)) = cursor {
            sql = sql.bind(m).bind(u);
        }
        let rows: Vec<Listed> = sql.bind(limit + 1).fetch_all(&state.db.pool).await.map_err(internal)?.iter().map(listed_row).collect();
        let more = rows.len() as i64 > limit;
        let page = &rows[..rows.len().min(limit as usize)];
        out["messages"] = Value::Array(page.iter().map(listed_json).collect());
        // UIDs gone since `since`, with the first page only.
        let vanished = if since > 0 && cursor.is_none() { state.db.vanished_since(mb.id, since).await.map_err(internal)? } else { vec![] };
        out["vanished"] = json!(vanished);
        if more {
            if let Some(l) = page.last() {
                out["cursor"] = json!(format!("{}.{}", l.7, l.1));
            }
        }
        Ok(Json(out).into_response())
    }
    .await)
}

/// A message of the caller's: (row id, mailbox id, uid, blob key, envelope).
async fn own_message(state: &State, account: i64, id: &str) -> Result<(i64, i64, i64, String, String), Response> {
    let n = num(id, 'e').ok_or_else(|| err(StatusCode::NOT_FOUND, "not_found", "No such message."))?;
    let r = sqlx::query("SELECT m.id, m.mailbox_id, m.uid, m.blob, m.envelope FROM messages m JOIN mailboxes b ON b.id = m.mailbox_id WHERE m.id = $1 AND b.account_id = $2")
        .bind(n)
        .bind(account)
        .fetch_optional(&state.db.pool)
        .await
        .map_err(internal)?
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "not_found", "No such message."))?;
    Ok((r.get(0), r.get(1), r.get(2), r.get(3), r.get(4)))
}

async fn blob(AxState(state): AxState<State>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    done(async {
        let a = za_account(&state, &headers, &["mail.read"]).await?;
        let (_, _, _, key, _) = own_message(&state, a.id, &id).await?;
        if !key.starts_with(crate::za::BLOB_PREFIX) {
            return Err(err(StatusCode::CONFLICT, "not_sealed", "This message isn't sealed yet; try again soon."));
        }
        let data = state.blobs.get_sealed(&key).await.map_err(internal)?;
        let total = data.len();
        // RFC 9110 14: one byte range.
        if let Some(range) = headers.get(header::RANGE).and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("bytes=")) {
            let (a, b) = range.split_once('-').unwrap_or((range, ""));
            let (start, end) = match (a.parse::<usize>().ok(), b.parse::<usize>().ok()) {
                (Some(s), Some(e)) => (s, e.min(total.saturating_sub(1))),
                (Some(s), None) => (s, total.saturating_sub(1)),
                (None, Some(n)) => (total.saturating_sub(n), total.saturating_sub(1)),
                _ => (0, total.saturating_sub(1)),
            };
            if start >= total || start > end {
                return Ok((StatusCode::RANGE_NOT_SATISFIABLE, [(header::CONTENT_RANGE, format!("bytes */{total}"))]).into_response());
            }
            let part = data[start..=end].to_vec();
            return Ok((
                StatusCode::PARTIAL_CONTENT,
                [(header::CONTENT_TYPE, "application/octet-stream".to_string()), (header::CONTENT_RANGE, format!("bytes {start}-{end}/{total}")), (header::ACCEPT_RANGES, "bytes".into())],
                Body::from(part),
            )
                .into_response());
        }
        Ok(([(header::CONTENT_TYPE, "application/octet-stream"), (header::ACCEPT_RANGES, "bytes")], Body::from(data)).into_response())
    }
    .await)
}

// ------------------------------------------------------------------ writing

fn b64std(s: &str) -> Option<Vec<u8>> {
    crate::za::unb64(s).ok().or_else(|| {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.decode(s).ok()
    })
}

async fn append(AxState(state): AxState<State>, headers: HeaderMap, Json(b): Json<Value>) -> Response {
    done(async {
        let a = za_account(&state, &headers, &["mail.compose"]).await?;
        let mb = match b.get("mailboxId").and_then(|v| v.as_str()).and_then(|m| num(m, 'm')) {
            Some(n) => state.db.mailbox_by_id(n).await.map_err(internal)?.filter(|m| m.account_id == a.id),
            None => None,
        };
        let Some(mb) = mb else { return Err(bad("mailboxId must name one of your mailboxes.")) };
        let blob_id = b.get("blobId").and_then(|v| v.as_str()).unwrap_or("");
        if blob_id.len() != 32 || !blob_id.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()) {
            return Err(bad("blobId is 32 lowercase hex characters, chosen by the app."));
        }
        let key = format!("{}{}/{blob_id}", crate::za::BLOB_PREFIX, a.id);
        let Some(idx) = b.get("idx").and_then(|v| v.as_str()) else { return Err(bad("fv, ek and idx are required.")) };
        let (ek, ek_bytes) = sealed_key(b.get("ek").and_then(|v| v.as_str()))?;
        if crate::za::unb64(idx).is_err() {
            return Err(bad("idx is base64url."));
        }
        let fk = named_key(&state, a.id, &b).await?;
        let Some(file) = b.get("message").and_then(|v| v.as_str()).and_then(b64std) else { return Err(bad("message is the encrypted file, base64.")) };
        let stored = crate::za::blob_for(&fk, &ek_bytes, &file).map_err(|e| bad(e.to_string()))?;
        let size = file.len() as i64;
        if size as u64 > state.settings().limits.max_message_bytes * 2 {
            return Err(err(StatusCode::PAYLOAD_TOO_LARGE, "too_large", "The message is too large."));
        }
        if a.quota_bytes > 0 && a.used_bytes + size > a.quota_bytes {
            return Err(err(StatusCode::INSUFFICIENT_STORAGE, "over_quota", "The mailbox is full."));
        }
        if !crate::server::message_room(&state, a.id, 1).await.map_err(internal)? {
            return Err(err(StatusCode::INSUFFICIENT_STORAGE, "over_quota", "The mailbox holds as many messages as it may."));
        }
        if sqlx::query("SELECT 1 FROM blob_refs WHERE key = $1").bind(&key).fetch_optional(&state.db.pool).await.map_err(internal)?.is_some() {
            return Err(err(StatusCode::CONFLICT, "exists", "That blobId is in use; choose another."));
        }
        let flags = app_flags(b.get("flags"))?;
        let msgid = b.get("messageIdHash").and_then(|v| v.as_str()).filter(|h| h.starts_with("z:")).unwrap_or("").to_string();
        let refs: Vec<String> = b.get("referenceHashes").and_then(|v| v.as_array()).into_iter().flatten().filter_map(|r| r.as_str()).filter(|h| h.starts_with("z:")).map(String::from).collect();
        let date = b.get("receivedAt").and_then(|v| v.as_str()).and_then(crate::time::parse_rfc3339).map(|d| d.timestamp()).unwrap_or_else(crate::util::now);
        state.blobs.put_sealed(&key, stored).await.map_err(internal)?;
        let row = crate::za::row_for(a.id, &fk, &ek, idx);
        let nm = NewMessage { blob: &key, size, internal_date: date, flags: &flags.join(" "), envelope: &row, bodystructure: "", body: "", subject: "", from_addr: "", meta: "", msgid: &msgid, refs: &refs, thread_id: 0 };
        let (uid, _, _) = match state.db.insert_message(mb.id, &nm).await {
            Ok(x) => x,
            Err(e) => {
                if state.db.release_blob(&key).await.unwrap_or(false) {
                    let _ = state.blobs.delete(&key).await;
                }
                return Err(internal(e));
            }
        };
        state.db.add_usage(a.id, size).await.map_err(internal)?;
        register_keywords(&state, mb.id, &flags).await?;
        state.hub.notify(mb.id);
        // Sealed to another key than the mailbox's: an Open-mode session
        // reseals it, and the next pass at unlock looks again.
        if let Ok(Some(mail)) = crate::za::mail_key(&state, &a).await {
            if crate::za::seal_target(&state, a.id, &mail, mb.id).await.map_err(internal)?.key != fk {
                crate::za::dirty(a.id);
                crate::za::reseal_soon(&state, a.id, crate::za::Scope::Mailbox(mb.id));
            }
        }
        let id = state.db.messages_by_uids(mb.id, uid, uid).await.map_err(internal)?.first().map(|r| r.id).unwrap_or(0);
        Ok((StatusCode::CREATED, Json(json!({"id": format!("e{id}"), "uid": uid, "mailbox": format!("m{}", mb.id), "blobId": blob_id}))).into_response())
    }
    .await)
}

async fn patch(AxState(state): AxState<State>, headers: HeaderMap, Path(id): Path<String>, Json(b): Json<Value>) -> Response {
    done(async {
        let a = za_account(&state, &headers, &["mail.labels", "mail.compose"]).await?;
        let (row, mbid, uid, _, _) = own_message(&state, a.id, &id).await?;
        let mut moved_to = None;
        if let Some(m) = b.get("mailboxId").and_then(|v| v.as_str()) {
            let dst = num(m, 'm').filter(|&n| n != mbid);
            if let Some(d) = dst {
                let Some(dm) = state.db.mailbox_by_id(d).await.map_err(internal)?.filter(|x| x.account_id == a.id) else { return Err(bad("mailboxId must name one of your mailboxes.")) };
                moved_to = Some(dm.id);
            }
        }
        let flags = match b.get("flags") {
            Some(v @ Value::Array(_)) => Some(app_flags(Some(v))?),
            _ => None,
        };
        if let Some(list) = &flags {
            // Custom keywords join the mailbox's list first, as IMAP STORE
            // does, so a client reading FLAGS after the change sees them.
            register_keywords(&state, mbid, list).await?;
            state.db.modify_flags(mbid, &[uid], '=', list, None).await.map_err(internal)?;
            state.hub.notify(mbid);
        }
        if let Some(d) = moved_to {
            // The message's keywords come along to the destination.
            let carried = match flags {
                Some(list) => list,
                None => {
                    let f: Option<String> = sqlx::query_scalar("SELECT flags FROM messages WHERE id = $1").bind(row).fetch_optional(&state.db.pool).await.map_err(internal)?;
                    crate::imap::seq::split_flags(&f.unwrap_or_default())
                }
            };
            register_keywords(&state, d, &carried).await?;
            state.db.move_message(row, d).await.map_err(internal)?;
            state.hub.notify(mbid);
            state.hub.notify(d);
            let mut out = json!({"id": id, "rekey": false});
            if let Some(to) = after_move(&state, &a, row, d).await? {
                out["rekey"] = json!(true);
                out["sealTo"] = key_json(&to);
            }
            return Ok(Json(out).into_response());
        }
        Ok(Json(json!({"id": id})).into_response())
    }
    .await)
}

/// After a move into mailbox `dst`: the key the app should reseal the
/// message's content key to, or `None` when it's already sealed to the
/// mailbox's key or this server resealed it (its keys are open: Open mode).
async fn after_move(state: &State, a: &crate::db::Account, row: i64, dst: i64) -> Result<Option<crate::za::KeyRef>, Response> {
    let Some(r) = sqlx::query("SELECT blob, envelope FROM messages WHERE id = $1").bind(row).fetch_optional(&state.db.pool).await.map_err(internal)? else { return Ok(None) };
    let (blob, env): (String, String) = (r.get(0), r.get(1));
    let Some((from, _, _)) = crate::za::row_parts(&env) else { return Ok(None) };
    // The move is done; without the current key it can't be told which key
    // to reseal to (the listing's `sealTo` tells it later).
    let Ok(Some(mail)) = crate::za::mail_key(state, a).await else { return Ok(None) };
    let to = crate::za::seal_target(state, a.id, &mail, dst).await.map_err(internal)?;
    if from == to.key {
        return Ok(None);
    }
    if crate::za::is_unlocked(a.id) {
        match crate::za::reseal_message(state, a.id, row, &blob, &env, &to).await {
            Ok(true) => return Ok(None),
            Ok(false) => {}
            Err(e) => tracing::warn!(account = a.id, row, error = %e, "za rest: reseal after a move failed"),
        }
    }
    crate::za::dirty(a.id);
    Ok(Some(to.key))
}

async fn remove(AxState(state): AxState<State>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    done(async {
        let a = za_account(&state, &headers, &["mail.labels", "mail.compose"]).await?;
        let (_, mbid, uid, _, _) = own_message(&state, a.id, &id).await?;
        let (_, blobs, freed) = state.db.expunge(mbid, &[uid]).await.map_err(internal)?;
        state.db.add_usage(a.id, -freed).await.map_err(internal)?;
        state.blobs.delete_all(&blobs).await;
        state.hub.notify(mbid);
        Ok(StatusCode::NO_CONTENT.into_response())
    }
    .await)
}

/// A new sealed content key (key rotation; moves under per-folder keys):
/// `{fv, ek}` for the service key, `{fv, folder, ek}` for a folder key.
async fn rekey(AxState(state): AxState<State>, headers: HeaderMap, Path(id): Path<String>, Json(b): Json<Value>) -> Response {
    done(async {
        let a = za_account(&state, &headers, &["mail.compose", "mail.labels"]).await?;
        let (row_id, mbid, _, key, env) = own_message(&state, a.id, &id).await?;
        if b.get("fv").is_none() || b.get("ek").is_none() {
            return Err(bad("fv and ek are required."));
        }
        let (ek, ek_bytes) = sealed_key(b.get("ek").and_then(|v| v.as_str()))?;
        let to = named_key(&state, a.id, &b).await?;
        if crate::za::row_parts(&env).is_none() {
            return Err(err(StatusCode::CONFLICT, "not_sealed", "This message isn't sealed yet."));
        }
        let data = state.blobs.get_sealed(&key).await.map_err(internal)?;
        let new = crate::za::rekey_blob(&data, &to, &ek_bytes).map_err(|e| bad(e.to_string()))?;
        drop(data);
        state.blobs.replace_sealed(&key, new).await.map_err(internal)?;
        // Copies of the message share its blob and content key. Resealed to
        // the service key, every copy sealed to a service key follows (a
        // rotation); to a folder key, the copies in this mailbox only, as
        // the others belong with their own mailbox's key.
        let copies = sqlx::query("SELECT id, mailbox_id, envelope FROM messages WHERE blob = $1").bind(&key).fetch_all(&state.db.pool).await.map_err(internal)?;
        let _g = state.db.wl().await;
        for c in &copies {
            let (cid, cmb, cenv): (i64, i64, String) = (c.get(0), c.get(1), c.get(2));
            let Some((ck, _, idx)) = crate::za::row_parts(&cenv) else { continue };
            let follows = cid == row_id
                || match &to {
                    crate::za::KeyRef::Service(_) => ck.folder().is_none(),
                    crate::za::KeyRef::Folder(..) => cmb == mbid,
                };
            if follows {
                let row = crate::za::row_for(a.id, &to, &ek, &idx);
                sqlx::query("UPDATE messages SET envelope = $1 WHERE id = $2").bind(&row).bind(cid).execute(&state.db.pool).await.map_err(internal)?;
            }
        }
        crate::za::dirty(a.id);
        let mut out = key_json(&to);
        out["id"] = json!(id);
        Ok(Json(out).into_response())
    }
    .await)
}

/// Private mode's sending (4.6): the app built the message and keeps its
/// own encrypted copy; this delivers the plaintext, which goes once sent.
async fn send(AxState(state): AxState<State>, headers: HeaderMap, body: Bytes) -> Response {
    done(async {
        let c = caller(&state, &headers, &["mail.send"]).await?;
        let a = c.ctx.account;
        let b: Value = serde_json::from_slice(&body).map_err(|_| bad("Send JSON: {mailFrom, rcptTo, message}."))?;
        let Some(raw) = b.get("message").and_then(|v| v.as_str()).and_then(b64std) else { return Err(bad("message is the RFC 5322 message, base64.")) };
        if raw.len() as u64 > state.settings().limits.max_message_bytes {
            return Err(err(StatusCode::PAYLOAD_TOO_LARGE, "too_large", "The message is too large."));
        }
        let from = b.get("mailFrom").and_then(|v| v.as_str()).map(String::from).unwrap_or_else(|| a.email.clone());
        let Some(from) = crate::util::normalize_address(&from) else { return Err(bad("mailFrom isn't an address.")) };
        if state.settings().security.enforce_sender_ownership && !a.is_admin() && !crate::submit::owns_address(&state, &a, &from).await {
            return Err(err(StatusCode::FORBIDDEN, "forbidden_from", "You can't send from that address."));
        }
        // From and Sender, as SMTP submission checks them (Send As and Send
        // on Behalf grants included).
        if state.settings().security.enforce_sender_ownership && !a.is_admin() {
            if let Err(m) = crate::submit::check_authors(&state, &a, &crate::submit::authors(&raw)).await {
                return Err(err(StatusCode::FORBIDDEN, "forbidden_from", &m));
            }
        }
        let rcpts = recipients(b.get("rcptTo"), state.settings().limits.max_recipients)?;
        // Held for later only as far ahead as this server holds messages
        // (limits.max_hold_days), as FUTURERELEASE and HOLDUNTIL are.
        let hold_until = send_at(b.get("sendAt"), crate::util::now(), crate::submit::max_hold_secs(&state)).map_err(|e| err(StatusCode::BAD_REQUEST, "invalid_send_at", e))?;
        // Every recipient must pass before anything is sent (submit's
        // precondition): unknown or disabled local mailboxes, and outside
        // addresses when the account may not send outside.
        if let Some((r, e)) = crate::submit::refused_recipient(&state, &a, &rcpts).await {
            let desc = crate::submit::describe_refusal(&r, &e);
            let (status, code) = match e {
                RcptError::Temporary => (StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable"),
                RcptError::RelayDenied => (StatusCode::FORBIDDEN, "forbidden_recipient"),
                RcptError::NoSuchUser | RcptError::Disabled => (StatusCode::BAD_REQUEST, "invalid_recipients"),
            };
            return Err((status, Json(json!({"error": code, "error_description": desc, "invalidRecipients": [r]}))).into_response());
        }
        if let Some((r, why)) = crate::submit::refused_solicitation(&state, &a, &rcpts, &raw).await {
            return Err((StatusCode::BAD_REQUEST, Json(json!({"error": "invalid_recipients", "error_description": why, "invalidRecipients": [r]}))).into_response());
        }
        let limit = state.settings().limits.send_rate_per_hour;
        if limit > 0 && state.db.record_send(a.id).await.map_err(internal)? > limit as i64 {
            return Err(err(StatusCode::TOO_MANY_REQUESTS, "rate_limited", "Hourly sending limit reached."));
        }
        let o = crate::submit::Outgoing {
            identity: String::new(),
            email_id: 0,
            thread_id: 0,
            sender: from,
            rcpts,
            message: crate::util::normalize_crlf(&raw),
            dsn: Default::default(),
            requiretls: b.get("requireTls").and_then(|v| v.as_bool()).unwrap_or(false),
            hold_until,
        };
        let s = crate::submit::submit(&state, &a, o).await.map_err(internal)?;
        Ok((StatusCode::ACCEPTED, Json(json!({"submissionId": format!("s{}", s.id), "sendAt": super::mail::utc(s.send_at)}))).into_response())
    }
    .await)
}

/// What this server knows of a message it was given to send: delivered
/// here, taken or refused by the next server, or still queued. Reports and
/// read receipts aren't counted (src/submission_reports.rs): they're in the
/// mailbox, sealed, for the app to read, so `displayed` isn't given.
async fn submission(AxState(state): AxState<State>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    done(async {
        let a = za_account(&state, &headers, &["mail.send", "mail.read"]).await?;
        let s = match num(&id, 's') {
            Some(n) => state.db.submission(n).await.map_err(internal)?.filter(|s| s.account_id == a.id),
            None => None,
        };
        let Some(s) = s else { return Err(err(StatusCode::NOT_FOUND, "not_found", "No such submission.")) };
        let stored: serde_json::Map<String, Value> = serde_json::from_str(&s.delivery).unwrap_or_default();
        let delivery: serde_json::Map<String, Value> = stored.into_iter().map(|(rcpt, v)| (rcpt, json!({"delivered": v["delivered"], "smtpReply": v["smtpReply"]}))).collect();
        Ok(Json(json!({"submissionId": format!("s{}", s.id), "sendAt": super::mail::utc(s.send_at), "undoStatus": s.undo_status, "deliveryStatus": delivery})).into_response())
    }
    .await)
}

/// The recipients of `/za/send`: `rcptTo`, a list of 1 to `max` addresses.
/// An entry that isn't an address refuses the whole send rather than being
/// dropped; repeats (in any case) are sent to once.
fn recipients(v: Option<&Value>, max: usize) -> Result<Vec<String>, Response> {
    let list = v.and_then(|v| v.as_array()).filter(|l| !l.is_empty()).ok_or_else(|| bad("rcptTo lists the recipients."))?;
    if list.len() > max {
        return Err(err(StatusCode::BAD_REQUEST, "too_many_recipients", format!("At most {max} recipients.")));
    }
    let mut out: Vec<String> = Vec::with_capacity(list.len());
    for r in list {
        let Some(a) = r.as_str().and_then(crate::util::normalize_address) else {
            let shown = r.as_str().map(|s| s.chars().take(320).collect::<String>()).unwrap_or_else(|| r.to_string().chars().take(320).collect());
            return Err((StatusCode::BAD_REQUEST, Json(json!({"error": "invalid_recipients", "error_description": format!("{shown}: not an address"), "invalidRecipients": [shown]}))).into_response());
        };
        if !out.iter().any(|x| x.eq_ignore_ascii_case(&a)) {
            out.push(a);
        }
    }
    Ok(out)
}

/// When `/za/send` should send (`sendAt`, an RFC 3339 date-time): `None`
/// for now. A time already past sends now; one more than `max_hold`
/// seconds ahead is refused (0: this server doesn't hold messages).
fn send_at(v: Option<&Value>, now: i64, max_hold: i64) -> Result<Option<i64>, String> {
    let s = match v {
        None | Some(Value::Null) => return Ok(None),
        Some(Value::String(s)) => s,
        Some(_) => return Err("sendAt is an RFC 3339 date-time.".into()),
    };
    let at = crate::time::parse_rfc3339(s.trim()).ok_or_else(|| "sendAt is an RFC 3339 date-time.".to_string())?.timestamp();
    if at - now > max_hold {
        return Err(if max_hold <= 0 {
            "This server doesn't hold messages to send later.".into()
        } else {
            format!("sendAt is further ahead than this server holds messages (at most {} days).", max_hold / 86_400)
        });
    }
    Ok(Some(at))
}

/// Flags as an app gives them: canonical, each once (in any case); others
/// are left out. At most `MAX_FLAGS`.
fn app_flags(v: Option<&Value>) -> Result<Vec<String>, Response> {
    let mut out: Vec<String> = Vec::new();
    for f in v.and_then(|v| v.as_array()).into_iter().flatten().filter_map(|f| f.as_str().and_then(crate::imap::seq::canonical_flag)) {
        if !out.iter().any(|x| x.eq_ignore_ascii_case(&f)) {
            if out.len() == MAX_FLAGS {
                return Err(bad(format!("A message has at most {MAX_FLAGS} flags.")));
            }
            out.push(f);
        }
    }
    Ok(out)
}

/// How many flags one message may carry through these routes.
const MAX_FLAGS: usize = 100;

/// The mailbox's keyword list (its IMAP PERMANENTFLAGS / FLAGS) with the
/// custom keywords among `flags` added, or `None` when it has them all.
fn merged_keywords(existing: &str, flags: &[String]) -> Option<String> {
    let mut kws: Vec<&str> = existing.split_whitespace().collect();
    let before = kws.len();
    for k in flags.iter().filter(|f| !f.starts_with('\\')) {
        if !kws.iter().any(|x| x.eq_ignore_ascii_case(k)) {
            kws.push(k);
        }
    }
    (kws.len() != before).then(|| kws.join(" "))
}

/// Records custom keywords (`$Pinned`, labels) on the mailbox, as IMAP
/// STORE and JMAP Email/set do, so IMAP clients see them in FLAGS.
async fn register_keywords(state: &State, mailbox_id: i64, flags: &[String]) -> Result<(), Response> {
    if flags.iter().all(|f| f.starts_with('\\')) {
        return Ok(());
    }
    let Some(mb) = state.db.mailbox_by_id(mailbox_id).await.map_err(internal)? else { return Ok(()) };
    if let Some(kws) = merged_keywords(&mb.keywords, flags) {
        state.db.add_keywords(mailbox_id, &kws).await.map_err(internal)?;
    }
    Ok(())
}

#[cfg(test)]
#[path = "za_rest_tests.rs"]
mod za_rest_tests;
