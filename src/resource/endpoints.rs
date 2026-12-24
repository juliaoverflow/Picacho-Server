//! This server's endpoints as protected resources of their own (live setting
//! `auth.oidc.endpoint_resources`), for apps that take metadata only when it
//! names the exact address they asked (RFC 9728 §3.3).
//!
//! Such an app asks the identity provider for a token for that address, so
//! these identifiers are accepted in `aud` too. They're a fixed list at the
//! configured resource's origin, never at a request's `Host`: with that, a
//! token for someone else's `/dav/` could be replayed here. A token for one
//! of them alone opens that endpoint and nothing else (RFC 8707 §2).
//!
//! For open public clients (`open_clients`) the server's bare host name is one
//! too, for IMAP, POP3, submission and ManageSieve.
use super::{metadata_url, FILE_SCOPES, SCOPES, WELL_KNOWN};
use crate::state::State;
use axum::body::Body;
use axum::extract::State as AxState;
use axum::http::{header, HeaderMap, HeaderValue, Request, StatusCode};
use axum::middleware::Next;
use axum::response::Response;

/// In a token's scopes: it is for these endpoints alone (`auth::access`).
pub const DAV: &str = "@dav";
pub const FILES: &str = "@files";
pub const JMAP: &str = "@jmap";
pub const HOST: &str = "@host";
const MARKS: [&str; 4] = [DAV, FILES, JMAP, HOST];

/// Path without a trailing slash, and what a token for it opens.
const ENDPOINTS: [(&str, &str); 4] = [("/dav", DAV), ("/dav/files", FILES), ("/.well-known/jmap", JMAP), ("/jmap/session", JMAP)];

fn origin_of(url: &str) -> Option<String> {
    let u = url::Url::parse(url.trim()).ok()?;
    matches!(u.scheme(), "https" | "http").then(|| u.origin().ascii_serialization())
}

/// Where the endpoints are, when they have identifiers of their own: the
/// configured resource's origin, unless apps reach this server elsewhere.
pub(super) fn origin(state: &State) -> Option<String> {
    let settings = state.settings();
    let o = &settings.auth.oidc;
    if !(o.access_tokens && o.endpoint_resources) {
        return None;
    }
    let origin = origin_of(&o.resource)?;
    state.config.web.public_url.as_deref().is_none_or(|p| is_at(p, &origin)).then_some(origin)
}

/// Whether `base` is `origin` itself, with no path after it.
pub(super) fn is_at(base: &str, origin: &str) -> bool {
    origin_of(base).as_deref() == Some(origin) && url::Url::parse(base.trim()).is_ok_and(|u| u.path() == "/")
}

fn at_path(path: &str) -> Option<&'static str> {
    let path = path.strip_suffix('/').unwrap_or(path);
    ENDPOINTS.iter().find(|(p, _)| *p == path).map(|(_, mark)| *mark)
}

/// What tokens may be for besides the whole server.
pub struct Own {
    /// Where the endpoints are.
    pub origin: String,
    /// The name of the mail protocols' host, where that's taken.
    pub host: Option<String>,
}

pub(super) fn own(state: &State) -> Option<Own> {
    let origin = origin(state)?;
    Some(Own { origin, host: super::open_clients::on(state).then(|| state.hostname()) })
}

/// The endpoints of `own` that a token's audiences name.
pub(super) fn named(own: &Own, audiences: &[&str]) -> Vec<&'static str> {
    let mut out: Vec<&'static str> = audiences.iter().filter_map(|a| a.strip_prefix(own.origin.as_str())).filter_map(at_path).collect();
    if own.host.as_ref().is_some_and(|h| audiences.iter().any(|a| a.eq_ignore_ascii_case(h))) {
        out.push(HOST);
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// Whether a token with `scopes` is for some endpoints alone.
pub fn limited(scopes: &str) -> bool {
    scopes.split([',', ' ']).any(|s| MARKS.contains(&s))
}

/// `scopes` as they count at an endpoint the token was let in at.
pub fn unmarked(scopes: &str) -> String {
    scopes.split([',', ' ']).filter(|s| !MARKS.contains(s)).collect::<Vec<_>>().join(" ")
}

/// The identifier and scopes for the metadata of the endpoint at `path`, on
/// the server reached at `base`.
pub(super) fn describe(state: &State, base: &str, path: &str) -> Option<(String, Vec<&'static str>)> {
    let mark = at_path(path)?;
    let origin = origin(state).filter(|o| is_at(base, o))?;
    let scopes = match mark {
        FILES => FILE_SCOPES.to_vec(),
        DAV => SCOPES.into_iter().filter(|s| s.starts_with("calendar.") || s.starts_with("contacts.")).collect(),
        _ => SCOPES.to_vec(),
    };
    Some((format!("{origin}{path}"), scopes))
}

/// Points the Bearer challenge of a 401 at an endpoint to that endpoint's
/// metadata (RFC 9728 §5.1).
pub async fn layer(AxState(state): AxState<State>, req: Request<Body>, next: Next) -> Response {
    // §3.3 compares the whole address asked, query included.
    let asked: Option<(String, HeaderMap)> =
        (req.uri().query().is_none() && at_path(req.uri().path()).is_some()).then(|| (req.uri().path().to_string(), req.headers().clone()));
    let mut r = next.run(req).await;
    let Some((path, headers)) = asked.filter(|_| r.status() == StatusCode::UNAUTHORIZED) else { return r };
    let base = crate::jmap::base_url(&state, &headers);
    if describe(&state, &base, &path).is_none() {
        return r;
    }
    let Some(whole) = metadata_url(&state, &base) else { return r };
    let (whole, own) = (format!("resource_metadata=\"{whole}\""), format!("resource_metadata=\"{base}{WELL_KNOWN}{path}\""));
    if let header::Entry::Occupied(mut challenges) = r.headers_mut().entry(header::WWW_AUTHENTICATE) {
        for v in challenges.iter_mut() {
            let changed = v.to_str().ok().filter(|c| c.contains(&whole)).and_then(|c| HeaderValue::from_str(&c.replace(&whole, &own)).ok());
            if let Some(c) = changed {
                *v = c;
            }
        }
    }
    r
}

#[cfg(test)]
#[path = "endpoints_tests.rs"]
mod tests;
