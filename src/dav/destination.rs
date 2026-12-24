//! Which server a Destination header names (RFC 4918 10.3). COPY and MOVE
//! to another one are answered 502 (9.8.5).
//!
//! This server is whatever the client calls it: the request's Host, or
//! behind a proxy the name the proxy says it was asked for, or
//! `web.public_url`. http and https are the same server, as a proxy that
//! ends TLS may not say it did.
use super::*;

/// An authority as compared: without user, default port and case.
fn host_of(authority: &str) -> String {
    let a = authority.trim().rsplit('@').next().unwrap_or("").to_ascii_lowercase();
    a.strip_suffix(":443").or(a.strip_suffix(":80")).map(String::from).unwrap_or(a)
}

fn host_in(url: &str) -> Option<String> {
    let (_, rest) = url.split_once("://")?;
    rest.split(['/', '?', '#']).next().map(host_of)
}

/// An address, or a name without a dot: what a proxy may have put in Host
/// for the server behind it (nginx does unless told otherwise), which says
/// nothing of the name the client used.
fn internal(host: &str) -> bool {
    let name = host.split(':').next().unwrap_or("");
    host.starts_with('[') || name.parse::<std::net::Ipv4Addr>().is_ok() || !name.contains('.')
}

/// The hosts a proxy says the client asked for (RFC 7239 5.3, and
/// `X-Forwarded-Host`). Taken from anyone: whoever makes one up only
/// answers for their own Destination.
fn forwarded(h: &HeaderMap) -> Vec<String> {
    let values = |name: &str| h.get_all(name).iter().filter_map(|v| v.to_str().ok()).map(String::from).collect::<Vec<_>>();
    let plain = values("x-forwarded-host").iter().flat_map(|v| v.split(',').map(host_of).collect::<Vec<_>>()).collect::<Vec<_>>();
    let host = |p: &str| p.split_once('=').filter(|(k, _)| k.trim().eq_ignore_ascii_case("host")).map(|(_, v)| host_of(v.trim().trim_matches('"')));
    let standard = values("forwarded").iter().flat_map(|v| v.split([',', ';']).filter_map(host).collect::<Vec<_>>()).collect::<Vec<_>>();
    plain.into_iter().chain(standard).filter(|x| !x.is_empty()).collect()
}

/// Whether the request's Destination is on another server. Where the
/// client's name for this one can't be known, it's taken to be here.
pub fn elsewhere(public_url: Option<&str>, h: &HeaderMap) -> bool {
    let Some(to) = header_str(h, "destination") else { return false };
    if to.starts_with('/') {
        return false;
    }
    let Some(to) = host_in(to) else { return true };
    let own = host_of(header_str(h, "host").unwrap_or_default());
    let forwarded = forwarded(h);
    if to == own || forwarded.contains(&to) || public_url.and_then(host_in).is_some_and(|p| p == to) {
        return false;
    }
    !(forwarded.is_empty() && internal(&own))
}

#[cfg(test)]
#[path = "destination_tests.rs"]
mod tests;
