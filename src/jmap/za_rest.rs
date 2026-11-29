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
//! | `GET /v1/mail/za/folders`, `PUT …/folders/{folder}/{version}` | folder key records (create-only) |
//! | `GET /v1/mail/za/mailboxes` | mailboxes with their mod-sequences |
//! | `GET /v1/mail/za/mailboxes/{id}/messages?since=&limit=&cursor=` | `{id, uid, fv, ek, idx, size, flags, modseq}` pages, and UIDs gone since |
//! | `GET /v1/mail/za/messages/{id}/blob` | the encrypted message (byte ranges) |
//! | `POST /v1/mail/za/messages` | store an app-encrypted message |
//! | `PATCH`, `DELETE /v1/mail/za/messages/{id}` | keywords, mailbox, removal |
//! | `POST /v1/mail/za/messages/{id}/key` | reseal its content key |
//! | `POST /v1/mail/za/send` | submit a message for delivery |
//!
//! An app-stored message names its blob id (32 hex characters) itself:
//! its content key is sealed with `item:z/<account>/<blobId>` as the AAD,
//! and its index wrapped with `meta:z/<account>/<blobId>`, as the server
//! does for mail arriving.
use super::rest::{bad, caller, err};
use crate::db::NewMessage;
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
        .route("/v1/mail/za/mailboxes", get(mailboxes))
        .route("/v1/mail/za/mailboxes/{id}/messages", get(messages))
        .route("/v1/mail/za/messages", post(append))
        .route("/v1/mail/za/messages/{id}", axum::routing::patch(patch).delete(remove))
        .route("/v1/mail/za/messages/{id}/blob", get(blob))
        .route("/v1/mail/za/messages/{id}/key", post(rekey))
        .route("/v1/mail/za/send", post(send))
        .layer(axum::extract::DefaultBodyLimit::max(max))
        .layer(middleware::from_fn(super::rest::cors))
        .with_state(state)
}

type Res = Result<Response, Response>;

fn done(r: Res) -> Response {
    match r {
        Ok(r) | Err(r) => r,
    }
}

/// The caller's account, which must be zero-access.
async fn za_account(state: &State, headers: &HeaderMap, scopes: &[&str]) -> Result<crate::db::Account, Response> {
    let c = caller(state, headers, scopes).await?;
    if !crate::za::is_zero_access(state, c.ctx.account.id).await {
        return Err(err(StatusCode::CONFLICT, "not_zero_access", "This mailbox isn't zero-access; use the regular routes."));
    }
    Ok(c.ctx.account)
}

// ------------------------------------------------------------------ folders

async fn folders(AxState(state): AxState<State>, headers: HeaderMap) -> Response {
    done(async {
        let a = za_account(&state, &headers, &["mail.read", "mail.metadata"]).await?;
        let rows = sqlx::query("SELECT record FROM za_folders WHERE account_id = $1 ORDER BY folder, version").bind(a.id).fetch_all(&state.db.pool).await.map_err(internal)?;
        let list: Vec<Value> = rows.iter().filter_map(|r| serde_json::from_str(&r.get::<String, _>(0)).ok()).collect();
        Ok(Json(json!({"folders": list})).into_response())
    }
    .await)
}

async fn put_folder(AxState(state): AxState<State>, headers: HeaderMap, Path((folder, version)): Path<(String, i64)>, Json(record): Json<Value>) -> Response {
    done(async {
        let a = za_account(&state, &headers, &["mail.compose"]).await?;
        if folder.is_empty() || folder.len() > 64 || !folder.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') || version < 1 {
            return Err(bad("Folder names are letters, digits, - and _; versions start at 1."));
        }
        // A record names its folder and version, and carries its MAC (checked
        // by apps with the service key; the server can't).
        let ok = record.get("folder").and_then(|v| v.as_str()) == Some(folder.as_str())
            && record.get("version").and_then(|v| v.as_i64()) == Some(version)
            && record.get("service").and_then(|v| v.as_str()) == Some("mail")
            && record.get("mac").and_then(|v| v.as_str()).is_some()
            && record.get("pub").and_then(|v| v.as_str()).is_some();
        if !ok || record.to_string().len() > 16 * 1024 {
            return Err(bad("A folder record has service \"mail\", its folder, version, pub, sealed and mac."));
        }
        let _g = state.db.wl().await;
        let r = sqlx::query("INSERT INTO za_folders (account_id, folder, version, record, created_at) VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING")
            .bind(a.id)
            .bind(&folder)
            .bind(version)
            .bind(record.to_string())
            .bind(crate::util::now())
            .execute(&state.db.pool)
            .await
            .map_err(internal)?;
        if r.rows_affected() == 0 {
            return Err(err(StatusCode::CONFLICT, "exists", "That folder version exists; records are never replaced."));
        }
        Ok((StatusCode::CREATED, Json(record)).into_response())
    }
    .await)
}

fn internal(e: impl std::fmt::Display) -> Response {
    tracing::error!("za rest: {e}");
    err(StatusCode::INTERNAL_SERVER_ERROR, "server_error", "Internal error.")
}

// ------------------------------------------------------------------ reading

async fn mailboxes(AxState(state): AxState<State>, headers: HeaderMap) -> Response {
    done(async {
        let a = za_account(&state, &headers, &["mail.read", "mail.metadata"]).await?;
        let list: Vec<Value> = state
            .db
            .list_mailboxes(a.id)
            .await
            .map_err(internal)?
            .into_iter()
            .map(|m| {
                json!({"id": format!("m{}", m.id), "name": crate::imap::utf7::decode(&m.name).unwrap_or(m.name.clone()), "role": m.special_use.trim_start_matches('\\').to_ascii_lowercase(),
                    "uidValidity": m.uidvalidity, "uidNext": m.uidnext, "modseq": m.modseq})
            })
            .collect();
        Ok(Json(json!({"mailboxes": list})).into_response())
    }
    .await)
}

fn num(id: &str, prefix: char) -> Option<i64> {
    id.strip_prefix(prefix)?.parse().ok()
}

async fn messages(AxState(state): AxState<State>, headers: HeaderMap, Path(id): Path<String>, Query(q): Query<HashMap<String, String>>) -> Response {
    done(async {
        let a = za_account(&state, &headers, &["mail.read", "mail.metadata"]).await?;
        let mb = match num(&id, 'm') {
            Some(n) => state.db.mailbox_by_id(n).await.map_err(internal)?.filter(|m| m.account_id == a.id),
            None => None,
        };
        let Some(mb) = mb else { return Err(err(StatusCode::NOT_FOUND, "not_found", "No such mailbox.")) };
        let since: i64 = q.get("since").and_then(|s| s.parse().ok()).unwrap_or(0);
        let limit: usize = q.get("limit").and_then(|s| s.parse().ok()).unwrap_or(500).clamp(1, 5000);
        // Cursor: "<modseq>.<uid>" of the last message of the previous page.
        let after: (i64, i64) = q.get("cursor").and_then(|c| c.split_once('.')).and_then(|(m, u)| Some((m.parse().ok()?, u.parse().ok()?))).unwrap_or((since, 0));
        let mut rows: Vec<(i64, i64, String, String, i64, i64, String, i64, i64)> = sqlx::query(
            "SELECT id, uid, envelope, blob, size, internal_date, flags, modseq, thread_id FROM messages WHERE mailbox_id = $1 AND modseq > $2 ORDER BY modseq, uid",
        )
        .bind(mb.id)
        .bind(since)
        .fetch_all(&state.db.pool)
        .await
        .map_err(internal)?
        .iter()
        .map(|r| (r.get(0), r.get(1), r.get(2), r.get(3), r.get(4), r.get(5), r.get(6), r.get(7), r.get(8)))
        .collect();
        rows.retain(|r| (r.7, r.1) > after);
        let more = rows.len() > limit;
        rows.truncate(limit);
        let list: Vec<Value> = rows
            .iter()
            .map(|(id, uid, env, blob, size, date, flags, modseq, thread)| {
                let mut o = json!({"id": format!("e{id}"), "uid": uid, "size": size, "receivedAt": super::mail::utc(*date), "flags": flags.split_whitespace().collect::<Vec<_>>(),
                    "modseq": modseq, "threadId": format!("t{thread}"), "blobId": blob.rsplit('/').next().unwrap_or("")});
                match crate::za::row_parts(env) {
                    Some((v, ek, idx)) => {
                        o["fv"] = json!(v);
                        o["ek"] = json!(ek);
                        o["idx"] = json!(idx);
                        o["sealed"] = json!(true);
                    }
                    // Not sealed yet (the move-over still running).
                    None => o["sealed"] = json!(false),
                }
                o
            })
            .collect();
        let vanished = if since > 0 { state.db.vanished_since(mb.id, since).await.map_err(internal)? } else { vec![] };
        let mut out = json!({"mailbox": format!("m{}", mb.id), "uidValidity": mb.uidvalidity, "modseq": state.db.mailbox_modseq(mb.id).await.map_err(internal)?.unwrap_or(0),
            "messages": list, "vanished": vanished});
        if more {
            if let Some(l) = rows.last() {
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
        let (Some(fv), Some(ek), Some(idx)) = (b.get("fv").and_then(|v| v.as_u64()), b.get("ek").and_then(|v| v.as_str()), b.get("idx").and_then(|v| v.as_str())) else {
            return Err(bad("fv, ek and idx are required."));
        };
        let (Some(ek_bytes), Some(_)) = (crate::za::unb64(ek).ok(), crate::za::unb64(idx).ok()) else { return Err(bad("ek and idx are base64url.")) };
        let Some(file) = b.get("message").and_then(|v| v.as_str()).and_then(b64std) else { return Err(bad("message is the encrypted file, base64.")) };
        let stored = crate::za::blob_for(fv, &ek_bytes, &file).map_err(|e| bad(e.to_string()))?;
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
        let flags: Vec<String> = b.get("flags").and_then(|v| v.as_array()).into_iter().flatten().filter_map(|f| f.as_str().and_then(crate::imap::seq::canonical_flag)).collect();
        let msgid = b.get("messageIdHash").and_then(|v| v.as_str()).filter(|h| h.starts_with("z:")).unwrap_or("").to_string();
        let refs: Vec<String> = b.get("referenceHashes").and_then(|v| v.as_array()).into_iter().flatten().filter_map(|r| r.as_str()).filter(|h| h.starts_with("z:")).map(String::from).collect();
        let date = b.get("receivedAt").and_then(|v| v.as_str()).and_then(|d| chrono::DateTime::parse_from_rfc3339(d).ok()).map(|d| d.timestamp()).unwrap_or_else(crate::util::now);
        state.blobs.put_sealed(&key, stored).await.map_err(internal)?;
        let row = crate::za::row_for(a.id, fv, ek, idx);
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
        state.hub.notify(mb.id);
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
            let dst = num(m, 'm').and_then(|n| if n == mbid { None } else { Some(n) });
            if let Some(d) = dst {
                let Some(dm) = state.db.mailbox_by_id(d).await.map_err(internal)?.filter(|x| x.account_id == a.id) else { return Err(bad("mailboxId must name one of your mailboxes.")) };
                moved_to = Some(dm.id);
            }
        }
        if let Some(flags) = b.get("flags").and_then(|v| v.as_array()) {
            let list: Vec<String> = flags.iter().filter_map(|f| f.as_str().and_then(crate::imap::seq::canonical_flag)).collect();
            state.db.modify_flags(mbid, &[uid], '=', &list, None).await.map_err(internal)?;
            state.hub.notify(mbid);
        }
        if let Some(d) = moved_to {
            state.db.move_message(row, d).await.map_err(internal)?;
            state.hub.notify(mbid);
            state.hub.notify(d);
        }
        Ok(Json(json!({"id": id})).into_response())
    }
    .await)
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

/// A new sealed content key (key rotation; moves under per-folder keys).
async fn rekey(AxState(state): AxState<State>, headers: HeaderMap, Path(id): Path<String>, Json(b): Json<Value>) -> Response {
    done(async {
        let a = za_account(&state, &headers, &["mail.compose", "mail.labels"]).await?;
        let (_, _, _, key, env) = own_message(&state, a.id, &id).await?;
        let (Some(fv), Some(ek)) = (b.get("fv").and_then(|v| v.as_u64()), b.get("ek").and_then(|v| v.as_str())) else { return Err(bad("fv and ek are required.")) };
        let Ok(ek_bytes) = crate::za::unb64(ek) else { return Err(bad("ek is base64url.")) };
        let Some((_, _, idx)) = crate::za::row_parts(&env) else { return Err(err(StatusCode::CONFLICT, "not_sealed", "This message isn't sealed yet.")) };
        let data = state.blobs.get_sealed(&key).await.map_err(internal)?;
        let new = crate::za::rekey_blob(&data, fv, &ek_bytes).map_err(|e| bad(e.to_string()))?;
        state.blobs.replace_sealed(&key, new).await.map_err(internal)?;
        // Every copy of the message shares its blob, and so its key.
        let row = crate::za::row_for(a.id, fv, ek, &idx);
        let _g = state.db.wl().await;
        sqlx::query("UPDATE messages SET envelope = $1 WHERE blob = $2").bind(&row).bind(&key).execute(&state.db.pool).await.map_err(internal)?;
        Ok(Json(json!({"id": id, "fv": fv})).into_response())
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
        let rcpts: Vec<String> = b.get("rcptTo").and_then(|v| v.as_array()).into_iter().flatten().filter_map(|r| r.as_str().and_then(crate::util::normalize_address)).collect();
        if rcpts.is_empty() || rcpts.len() > state.settings().limits.max_recipients {
            return Err(bad("rcptTo lists the recipients."));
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
            hold_until: b.get("sendAt").and_then(|v| v.as_str()).and_then(|d| chrono::DateTime::parse_from_rfc3339(d).ok()).map(|d| d.timestamp()),
        };
        let s = crate::submit::submit(&state, &a, o).await.map_err(internal)?;
        Ok((StatusCode::ACCEPTED, Json(json!({"submissionId": format!("s{}", s.id), "sendAt": super::mail::utc(s.send_at)}))).into_response())
    }
    .await)
}
