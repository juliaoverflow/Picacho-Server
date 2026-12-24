//! Passwords on public links (src/dav/links.rs). A browser gets a page
//! asking for the password and then a cookie for that link alone; an app
//! sends it with Basic (any user name), as Nextcloud's clients do. Wrong
//! ones count against the address like a failed sign-in, and nothing about
//! the file is said before the right one.
use super::links::{text, Link};
use super::*;
use crate::xml::escape;
use std::net::IpAddr;

/// The longest password taken, in bytes: hashing takes time with length.
pub const MAX_PASSWORD: usize = 1024;
/// The form a browser sends: a password, percent-encoded.
const MAX_FORM: usize = 4 * MAX_PASSWORD;
/// How long a browser isn't asked again.
const OPEN_SECS: i64 = 12 * 3600;

/// The hash kept for `password` (none for an empty one: no password).
pub async fn hash(password: &str) -> Result<String> {
    if password.is_empty() {
        return Ok(String::new());
    }
    let p = zeroize::Zeroizing::new(password.to_string());
    tokio::task::spawn_blocking(move || crate::auth::hash_password(&p)).await?
}

async fn right(link: &Link, password: &str) -> bool {
    if password.is_empty() || password.len() > MAX_PASSWORD {
        return false;
    }
    let (p, h) = (zeroize::Zeroizing::new(password.to_string()), link.password_hash.clone());
    tokio::task::spawn_blocking(move || crate::auth::verify_password(&p, &h)).await.unwrap_or(false)
}

fn cookie_name(link: &Link) -> String {
    format!("picacho_link_{}", link.prefix)
}

async fn key(state: &State) -> Result<ring::hmac::Key> {
    let kept = state.db.setting_or("dav_link_secret", &hex::encode(crate::util::random_bytes::<48>())).await?;
    Ok(ring::hmac::Key::new(ring::hmac::HMAC_SHA384, &hex::decode(kept)?))
}

/// What a cookie vouches for: this link with this password, so another
/// password ends it.
fn vouched(link: &Link, until: i64) -> String {
    format!("dav-link\0{}\0{until}\0{}", link.id, link.password_hash)
}

fn cookie_value(key: &ring::hmac::Key, link: &Link, until: i64) -> String {
    format!("{until}.{}", hex::encode(ring::hmac::sign(key, vouched(link, until).as_bytes())))
}

fn cookie_opens(key: &ring::hmac::Key, link: &Link, value: &str, now: i64) -> bool {
    let Some((until, mac)) = value.split_once('.') else { return false };
    let (Ok(until), Ok(mac)) = (until.parse::<i64>(), hex::decode(mac)) else { return false };
    // `verify` compares in constant time.
    until > now && ring::hmac::verify(key, vouched(link, until).as_bytes(), &mac).is_ok()
}

fn cookie_of<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a str> {
    h.get_all(header::COOKIE).iter().filter_map(|v| v.to_str().ok()).flat_map(|c| c.split(';')).find_map(|c| c.trim().strip_prefix(name)?.strip_prefix('='))
}

fn basic_password(h: &HeaderMap) -> Option<String> {
    use base64::Engine;
    let b = header_str(h, "authorization")?.strip_prefix("Basic ")?;
    if b.len() > MAX_FORM {
        return None;
    }
    let s = String::from_utf8(base64::engine::general_purpose::STANDARD.decode(b.trim()).ok()?).ok()?;
    Some(s.split_once(':')?.1.to_string())
}

/// The page asking for the password. 403, not 401: a browser would put its
/// own box, with a user name, over the page (RFC 9110 15.5.2).
fn ask(wrong: bool) -> Response {
    let wrong = if wrong { "<p role=\"alert\">Wrong password.</p>" } else { "" };
    let body = format!("<h1>Password needed</h1>{wrong}<form method=\"post\"><label for=\"p\">Password</label> <input id=\"p\" name=\"password\" type=\"password\" autocomplete=\"off\" required autofocus> <button>Open</button></form>");
    page(StatusCode::FORBIDDEN, "Password needed", &body)
}

/// A page of the server's own under `/s/`; `title` is escaped here, `body` isn't.
pub fn page(code: StatusCode, title: &str, body: &str) -> Response {
    let html = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width\"><title>{}</title><style>:root{{color-scheme:light dark}}body{{font:16px/1.5 system-ui,sans-serif;max-width:48rem;margin:3rem auto;padding:0 1rem}}table{{width:100%;border-collapse:collapse}}td,th{{text-align:left;padding:.3rem .5rem .3rem 0;border-bottom:1px solid #8884;overflow-wrap:anywhere}}input,button{{font:inherit;padding:.3rem .5rem}}</style></head><body>{body}</body></html>",
        escape(title)
    );
    let mut r = text(code, "");
    *r.body_mut() = Body::from(html);
    let h = r.headers_mut();
    h.remove(header::CONTENT_LENGTH);
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html; charset=utf-8"));
    h.insert("content-security-policy", HeaderValue::from_static("default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"));
    r
}

/// Whether a request may go on to what `link` (with `token`) is to: None,
/// or the answer to give instead.
pub async fn check(state: &State, link: &Link, token: &str, ip: IpAddr, peer: SocketAddr, req: Request<Body>) -> Result<Option<Response>> {
    let h = req.headers().clone();
    let to = req.uri().path_and_query().map(|p| p.as_str().to_string()).unwrap_or_default();
    if !secure(state, &h, peer) {
        return Ok(Some(text(StatusCode::FORBIDDEN, "This link needs HTTPS.\n")));
    }
    let browser = header_str(&h, "accept").is_some_and(|a| a.contains("text/html"));
    let posted = req.method() == Method::POST;
    let key = key(state).await?;
    let given = if posted {
        let Ok(b) = axum::body::to_bytes(req.into_body(), MAX_FORM).await else { return Ok(Some(text(StatusCode::PAYLOAD_TOO_LARGE, "That's too long.\n"))) };
        Some(url::form_urlencoded::parse(&b).find(|(k, _)| k == "password").map(|(_, v)| v.into_owned()).unwrap_or_default())
    } else {
        if cookie_of(&h, &cookie_name(link)).is_some_and(|v| cookie_opens(&key, link, v, now())) {
            return Ok(None);
        }
        basic_password(&h)
    };
    let Some(given) = given else {
        return Ok(Some(if browser { ask(false) } else { unauthorized_link() }));
    };
    if !right(link, &given).await {
        crate::metrics::AUTH_FAILURES.inc();
        let sec = state.settings().security.clone();
        if !crate::util::ip_in_list(ip, &sec.allowlist) {
            state.limiter.fail(ip, sec.max_auth_failures, sec.auth_failure_window_secs, sec.ban_secs);
        }
        return Ok(Some(if posted || browser { ask(true) } else { unauthorized_link() }));
    }
    // The address's failures stay counted: someone with a link of their own
    // could clear them between guesses at another's.
    if !posted {
        return Ok(None);
    }
    let https = crate::jmap::base_url(state, &h).starts_with("https://");
    Ok(Some(let_in(&key, link, token, &to, https)?))
}

fn unauthorized_link() -> Response {
    let mut r = text(StatusCode::UNAUTHORIZED, "This link needs a password.\n");
    r.headers_mut().insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Basic realm=\"Shared link\", charset=\"UTF-8\""));
    r
}

/// Send a browser that gave the password back to `to` with its cookie, kept
/// to the link's own address.
fn let_in(key: &ring::hmac::Key, link: &Link, token: &str, to: &str, https: bool) -> Result<Response> {
    let until = (now() + OPEN_SECS).min(link.expires_at);
    // Lax: a link followed from a mail app is a navigation from another site.
    let cookie = format!(
        "{}={}; Path=/s/{token}; Max-Age={}; HttpOnly; SameSite=Lax{}",
        cookie_name(link),
        cookie_value(key, link, until),
        until - now(),
        if https { "; Secure" } else { "" }
    );
    let mut r = text(StatusCode::SEE_OTHER, "");
    r.headers_mut().insert(header::SET_COOKIE, HeaderValue::from_str(&cookie)?);
    r.headers_mut().insert(header::LOCATION, HeaderValue::from_str(to)?);
    Ok(r)
}

#[cfg(test)]
#[path = "link_password_tests.rs"]
mod tests;
