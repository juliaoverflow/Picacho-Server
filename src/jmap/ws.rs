//! JMAP over WebSocket (RFC 8887), subprotocol `jmap`: Request objects in,
//! Response objects out (with the request's `id`), and pushed StateChange
//! objects after WebSocketPushEnable until WebSocketPushDisable.
use super::{authenticate_access, process};
use crate::state::State;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, State as AxState};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::time::Duration;

pub async fn upgrade(
    AxState(state): AxState<State>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    cert: crate::external::PeerCert,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    let (account, level) = match authenticate_access(&state, &headers, peer, &cert, false).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let files = super::filenode::allowed(&headers);
    ws.protocols(["jmap"])
        .max_message_size(super::MAX_REQUEST)
        .on_upgrade(move |socket| session(state, account, level, files, socket))
        .into_response()
}

fn problem(kind: &str, detail: &str, id: Option<&Value>) -> String {
    let mut p = json!({"@type": "RequestError", "type": kind, "status": 400, "detail": detail});
    if let Some(id) = id {
        p["requestId"] = id.clone();
    }
    p.to_string()
}

async fn session(state: State, account: crate::db::Account, level: crate::auth::Access, files: bool, mut socket: WebSocket) {
    let mut push: Option<i64> = None;
    // The contact directory changes when other people do; look every few seconds.
    let mut dir_seen: Option<i64> = None;
    let mut ticks: u64 = 0;
    // Accounts shared with the sign-in, at their states when last looked
    // at (or as a pushState given back had them), and whether to look at
    // them on the next tick rather than in a few seconds.
    let mut shared_seen = serde_json::Map::new();
    let mut look_shared_now = false;
    // RFC 8887 4.3.5 `dataTypes`: the types pushed (None: all).
    let mut data_types: Option<Vec<String>> = None;
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    let shutdown = state.shutdown.clone();
    let started = std::time::Instant::now();
    loop {
        // Zero-access revocation ends push connections too (the tick below
        // comes round every second).
        if crate::za::kicked_since(&state, account.id, started) {
            let _ = socket.send(Message::Close(None)).await;
            return;
        }
        tokio::select! {
            m = socket.recv() => {
                let text = match m {
                    Some(Ok(Message::Text(t))) => t.to_string(),
                    Some(Ok(Message::Ping(p))) => {
                        let _ = socket.send(Message::Pong(p)).await;
                        continue;
                    }
                    Some(Ok(Message::Binary(_))) => {
                        let _ = socket.send(Message::Text(problem("urn:ietf:params:jmap:error:notJSON", "Send text messages.", None).into())).await;
                        continue;
                    }
                    Some(Ok(_)) => continue,
                    _ => return,
                };
                let v: Value = match serde_json::from_str(&text) {
                    Ok(v) => v,
                    Err(e) => {
                        let _ = socket.send(Message::Text(problem("urn:ietf:params:jmap:error:notJSON", &e.to_string(), None).into())).await;
                        continue;
                    }
                };
                let reply = match v.get("@type").and_then(|t| t.as_str()) {
                    Some("Request") => {
                        let id = v.get("id").cloned();
                        // Accounts can be disabled while connected.
                        let fresh = state.db.get_account(account.id).await.ok().flatten().filter(|a| a.active);
                        let Some(acc) = fresh else { return };
                        match process(&state, acc, level, files, &v).await {
                            Ok(mut out) => {
                                out["@type"] = json!("Response");
                                if let Some(id) = &id {
                                    out["requestId"] = id.clone();
                                }
                                out.to_string()
                            }
                            Err((kind, detail)) => problem(kind, &detail, id.as_ref()),
                        }
                    }
                    Some("WebSocketPushEnable") => {
                        data_types = v.get("dataTypes").and_then(|t| t.as_array()).map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).take(64).collect());
                        push = Some(state.db.jmap_state(account.id).await.unwrap_or(0));
                        shared_seen = super::shared::push_states(&state, &account, data_types.as_deref()).await;
                        // pushState given: send at once what moved since, in
                        // the sign-in's account and in those shared with it.
                        if let Some((own, shared)) = v.get("pushState").and_then(|p| p.as_str()).and_then(super::shared::push_state_of) {
                            push = Some(own);
                            if let Some(shared) = shared {
                                shared_seen = shared;
                                look_shared_now = true;
                            }
                        }
                        continue;
                    }
                    Some("WebSocketPushDisable") => {
                        push = None;
                        continue;
                    }
                    _ => problem("urn:ietf:params:jmap:error:notRequest", "Unknown @type.", v.get("id")),
                };
                if socket.send(Message::Text(reply.into())).await.is_err() {
                    return;
                }
            }
            _ = tick.tick(), if push.is_some() => {
                ticks += 1;
                let now = state.db.jmap_state(account.id).await.unwrap_or(0);
                let dir_on = state.settings().directory.enabled;
                let mut dir_now = dir_seen;
                if dir_on && (ticks.is_multiple_of(5) || dir_seen.is_none()) && crate::directory::refresh(&state, &account).await.is_ok() {
                    dir_now = state.db.directory_state(account.id).await.ok();
                }
                let dir_moved = dir_seen.is_some() && dir_now != dir_seen;
                if dir_seen.is_none() {
                    dir_seen = dir_now;
                }
                // Accounts shared with the sign-in (shared.rs), every few seconds.
                let mut shared_moved = serde_json::Map::new();
                if look_shared_now || ticks.is_multiple_of(super::SHARED_EVERY) {
                    look_shared_now = false;
                    let fresh = super::shared::push_states(&state, &account, data_types.as_deref()).await;
                    shared_moved = super::shared::moved(&shared_seen, &fresh);
                    shared_seen = fresh;
                }
                if Some(now) != push || dir_moved || !shared_moved.is_empty() {
                    let mut changed = shared_moved;
                    let own = super::push_types(now, dir_now.filter(|_| dir_on), data_types.as_deref());
                    if (Some(now) != push || dir_moved) && !own.is_empty() {
                        changed.insert(super::account_id(&account), Value::Object(own));
                    }
                    push = Some(now);
                    dir_seen = dir_now;
                    if changed.is_empty() {
                        continue;
                    }
                    let ev = json!({"@type": "StateChange", "changed": changed, "pushState": super::shared::push_state_text(now, &shared_seen)});
                    if socket.send(Message::Text(ev.to_string().into())).await.is_err() {
                        return;
                    }
                }
            }
            _ = shutdown.cancelled() => {
                let _ = socket.send(Message::Close(None)).await;
                return;
            }
        }
    }
}
