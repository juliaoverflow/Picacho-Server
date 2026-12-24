//! Web console: embedded Svelte app plus a JSON API.
//!
//! Security: session tokens are random 256-bit values stored hashed;
//! cookies are HttpOnly + SameSite=Strict (+ Secure over HTTPS); every
//! state-changing request must carry `X-Picacho: 1`, which cross-site forms
//! can't send; strict CSP and frame denial on every response.
mod api;
mod dns_suggestions;
mod pacc;
mod webfinger;
pub mod wellknown;

use crate::state::State;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{header, HeaderMap, HeaderValue, Method, Request, Response, StatusCode};
use axum::middleware::{self, Next};
use axum::response::IntoResponse;
use axum::Router;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rust_embed::RustEmbed;
use std::net::SocketAddr;
use tower::Service;

#[derive(RustEmbed)]
#[folder = "web/dist"]
#[allow_missing = true]
struct Assets;

pub fn router(state: State) -> Router {
    api::routes(state.clone())
        .merge(crate::jmap::routes(state.clone()))
        .merge(crate::relay::routes(state.clone()))
        .merge(crate::cloudflare::routes(state.clone()))
        .merge(wellknown::routes(state.clone()))
        .merge(wellknown::https_routes(state.clone()))
        .merge(crate::dav::routes(state.clone()))
        .fallback(static_file)
        .layer(axum::extract::DefaultBodyLimit::max(2 * 1024 * 1024))
        .layer(middleware::from_fn_with_state(state.clone(), crate::resource::endpoints::layer))
        .layer(middleware::from_fn_with_state(state.clone(), crate::dpop::layer))
        .layer(middleware::from_fn_with_state(state, guard))
}

/// CSRF check and security headers.
async fn guard(
    axum::extract::State(state): axum::extract::State<State>,
    req: Request<Body>,
    next: Next,
) -> Response<Body> {
    crate::metrics::HTTP_REQUESTS.inc();
    // Extended CONNECT opens WebSockets (RFC 8441); nothing is tunnelled.
    if req.method() == Method::CONNECT && req.uri().path() != "/jmap/ws" {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    // Relay peers and the Cloudflare Worker sign their requests instead.
    let is_api = req.uri().path().starts_with("/api/") && !req.uri().path().starts_with("/api/relay/") && !req.uri().path().starts_with("/api/inbound/");
    if is_api && req.method() != Method::GET && req.method() != Method::HEAD {
        // Token-authenticated calls carry no ambient credentials, so they
        // can't be forged cross-site; cookie sessions need the header.
        let ok = req.headers().get("x-picacho").map(|v| v == "1").unwrap_or(false)
            || req.headers().contains_key(header::AUTHORIZATION);
        if !ok {
            return (StatusCode::FORBIDDEN, axum::Json(serde_json::json!({"error": "missing request header"}))).into_response();
        }
    }
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    let set = |h: &mut HeaderMap, k: &'static str, v: &'static str| {
        h.insert(k, HeaderValue::from_static(v));
    };
    // Downloads of stored content set a stricter policy of their own (a
    // sandbox); keep it.
    if !h.contains_key("content-security-policy") {
        set(
            h,
            "content-security-policy",
            "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; font-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'",
        );
    }
    set(h, "x-content-type-options", "nosniff");
    set(h, "x-frame-options", "DENY");
    set(h, "referrer-policy", "no-referrer");
    set(h, "permissions-policy", "camera=(), microphone=(), geolocation=(), payment=()");
    set(h, "cross-origin-opener-policy", "same-origin");
    if state.config.web.tls {
        set(h, "strict-transport-security", "max-age=31536000");
    }
    if is_api {
        set(h, "cache-control", "no-store");
    }
    resp
}

async fn static_file(req: Request<Body>) -> Response<Body> {
    let path = req.uri().path().trim_start_matches('/');
    let (file, path) = match Assets::get(path) {
        Some(f) if !path.is_empty() => (f, path.to_string()),
        _ => {
            if path.starts_with("api/") {
                return (StatusCode::NOT_FOUND, axum::Json(serde_json::json!({"error": "not found"}))).into_response();
            }
            match Assets::get("index.html") {
                Some(f) => (f, "index.html".to_string()),
                None => {
                    return (StatusCode::OK, [(header::CONTENT_TYPE, "text/plain")], "Web console not built. Run `npm run build` in web/.")
                        .into_response()
                }
            }
        }
    };
    let mime = mime_guess::from_path(&path).first_or_octet_stream();
    let cache = if path.starts_with("assets/") { "public, max-age=31536000, immutable" } else { "no-cache" };
    Response::builder()
        .header(header::CONTENT_TYPE, mime.as_ref())
        .header(header::CACHE_CONTROL, cache)
        .body(Body::from(file.data.into_owned()))
        .unwrap()
}

/// Serve the console on one address (HTTP or HTTPS).
pub async fn serve(state: State, addr: SocketAddr) -> Result<SocketAddr, String> {
    let listener = tokio::net::TcpListener::bind(addr).await.map_err(|e| format!("Web on {addr}: {e}"))?;
    let addr = listener.local_addr().unwrap_or(addr);
    let tls = state.config.web.tls;
    state
        .listeners
        .lock()
        .push(serde_json::json!({"protocol": if tls { "HTTPS" } else { "HTTP" }, "address": addr.to_string()}));
    let app = router(state.clone());
    let proxy_header = match &state.config.web.client_cert_header {
        Some(h) => Some(axum::http::HeaderName::from_bytes(h.trim().as_bytes()).map_err(|_| format!("[web] client_cert_header: {h:?} isn't a header name"))?),
        None => None,
    };
    tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                a = listener.accept() => a,
                _ = state.shutdown.cancelled() => break,
            };
            let Ok((tcp, peer)) = accepted else { continue };
            let _ = tcp.set_nodelay(true);
            let app = app.clone();
            let state = state.clone();
            let proxy_header = proxy_header.clone();
            tokio::spawn(async move {
                // `cert`: the connection's verified client certificate
                // (only asked for with `[tls] client_ca`), read once.
                let svc_state = state.clone();
                let svc = move |cert: Option<crate::external::ClientCert>| {
                    let state = svc_state.clone();
                    let proxy_header = proxy_header.clone();
                    hyper::service::service_fn(move |mut req: Request<hyper::body::Incoming>| {
                        req.extensions_mut().insert(ConnectInfo(peer));
                        // HTTP/2 names the host in `:authority`, not Host
                        // (RFC 9113 8.3.1): give handlers one place to look
                        // (public URLs, the Origin check of src/external.rs).
                        if !req.headers().contains_key(header::HOST) {
                            if let Some(h) = req.uri().authority().and_then(|a| HeaderValue::from_str(a.as_str()).ok()) {
                                req.headers_mut().insert(header::HOST, h);
                            }
                        }
                        // Behind a proxy that ends TLS, each request
                        // carries its own client's certificate (one upstream
                        // connection serves many clients).
                        let forwarded = proxy_header.as_ref().and_then(|h| crate::external::take_forwarded(&state, peer, h, req.headers_mut()));
                        if let Some(c) = forwarded.unwrap_or_else(|| cert.clone()) {
                            req.extensions_mut().insert(c);
                        }
                        let mut app = app.clone();
                        async move { app.call(req.map(Body::new)).await }
                    })
                };
                let mut builder = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
                builder.http2().enable_connect_protocol();
                if tls {
                    let Ok(Ok(s)) = tokio::time::timeout(std::time::Duration::from_secs(15), state.tls.web_acceptor.accept(tcp)).await else {
                        return;
                    };
                    let cert = if state.tls.web_client_auth {
                        s.get_ref().1.peer_certificates().and_then(|c| c.first()).map(|c| crate::external::ClientCert::from_der(c))
                    } else {
                        None
                    };
                    let _ = builder.serve_connection_with_upgrades(TokioIo::new(s), svc(cert)).await;
                } else {
                    let _ = builder.serve_connection_with_upgrades(TokioIo::new(tcp), svc(None)).await;
                }
            });
        }
    });
    Ok(addr)
}
