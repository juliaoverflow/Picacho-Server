//! WebFinger (RFC 7033) at `/.well-known/webfinger`: which identity
//! provider signs a domain's people in, by the issuer relation of OpenID
//! Connect Discovery 1.0 §2.
//!
//! The answer is made from the domain and the settings alone. No account is
//! looked up, so it can't tell which addresses exist.
use crate::state::State;
use axum::extract::{RawQuery, State as AxState};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::json;

const ISSUER: &str = "http://openid.net/specs/connect/1.0/issuer";
/// An address of 254 bytes, each encoded for its URI and again for the
/// query, takes 1270.
const MAX_QUERY: usize = 8192;

#[derive(Debug, PartialEq)]
struct Asked {
    resource: String,
    /// The domain `resource` belongs to; none when it's of a kind (or at an
    /// IP address) nothing is known about here.
    domain: Option<String>,
    /// Whether `rel`, if given, asks for the issuer.
    issuer: bool,
}

/// Percent-decoding that refuses broken sequences. `+` is itself: §4.1
/// encodes as RFC 3986 does, not as forms do.
fn decode(s: &str) -> Option<String> {
    let mut out = Vec::with_capacity(s.len());
    let mut bytes = s.bytes();
    while let Some(b) = bytes.next() {
        out.push(if b == b'%' {
            let mut digit = || (bytes.next()? as char).to_digit(16);
            (digit()? * 16 + digit()?) as u8
        } else {
            b
        });
    }
    String::from_utf8(out).ok()
}

/// The request's parameters (§4.1), or `None` when `resource` is missing,
/// repeated or not a URI.
fn parse(query: &str) -> Option<Asked> {
    if query.len() > MAX_QUERY {
        return None;
    }
    let (mut resource, mut rel) = (None, None);
    for (name, value) in query.split('&').filter_map(|p| p.split_once('=')) {
        match name {
            "resource" if resource.is_some() => return None,
            "resource" => resource = Some(decode(value)?),
            "rel" => rel = Some(rel == Some(true) || decode(value).as_deref() == Some(ISSUER)),
            _ => {}
        }
    }
    let resource = resource?;
    let domain = domain(&resource)?;
    Some(Asked { resource, domain, issuer: rel.unwrap_or(true) })
}

/// The domain of an `acct:` (RFC 7565) or `https:` URI; the outer `None` is
/// for what isn't a URI.
fn domain(uri: &str) -> Option<Option<String>> {
    if !uri.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._~:/?#[]@!$&'()*+,;=%".contains(&b)) {
        return None;
    }
    let (scheme, rest) = uri.split_once(':')?;
    if !scheme.starts_with(|c: char| c.is_ascii_alphabetic()) || !scheme.bytes().all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b)) {
        return None;
    }
    let host = match scheme.to_ascii_lowercase().as_str() {
        "acct" => {
            let (user, host) = rest.split_once('@')?;
            if user.is_empty() || user.contains([':', '/', '?', '#', '[', ']']) {
                return None;
            }
            decode(user)?;
            url::Host::parse(host).ok()?
        }
        "https" => url::Url::parse(uri).ok()?.host()?.to_owned(),
        _ => return Some(None),
    };
    Some(match host {
        url::Host::Domain(d) => Some(d.strip_suffix('.').unwrap_or(&d).to_string()).filter(|d| crate::util::valid_domain(d)),
        _ => None,
    })
}

/// The issuer that signs `domain`'s people in here.
async fn issuer(state: &State, domain: &str) -> Option<String> {
    let o = state.settings().auth.oidc.clone();
    let issuer = o.issuer.trim().trim_end_matches('/');
    let allowed = o.allowed_domains.is_empty() || o.allowed_domains.iter().any(|d| d.eq_ignore_ascii_case(domain));
    if !(o.enabled || o.access_tokens) || issuer.is_empty() || !allowed {
        return None;
    }
    let served = state.db.domain_by_name(domain).await.ok().flatten().is_some_and(|d| d.active && d.mode == "local");
    served.then(|| issuer.to_string())
}

/// Asked on the mail domain itself (§4), or wherever it redirects to (§7):
/// `resource` says which domain it's about, so the host asked doesn't matter.
pub async fn get(AxState(state): AxState<State>, RawQuery(query): RawQuery) -> Response {
    let mut r = match parse(&query.unwrap_or_default()) {
        None => StatusCode::BAD_REQUEST.into_response(),
        Some(asked) => {
            let issuer = match &asked.domain {
                Some(d) => issuer(&state, d).await,
                None => None,
            };
            match issuer {
                None => StatusCode::NOT_FOUND.into_response(),
                Some(href) => {
                    let links = if asked.issuer { json!([{"rel": ISSUER, "href": href}]) } else { json!([]) };
                    let jrd = json!({"subject": asked.resource, "links": links});
                    ([(header::CONTENT_TYPE, "application/jrd+json"), (header::CACHE_CONTROL, "no-cache")], jrd.to_string()).into_response()
                }
            }
        }
    };
    // §5: on every answer.
    r.headers_mut().insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, header::HeaderValue::from_static("*"));
    r
}

#[cfg(test)]
#[path = "webfinger_tests.rs"]
mod tests;
