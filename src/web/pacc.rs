//! PACC, a domain's configuration for mail, calendar and contacts apps
//! (draft-ietf-mailmaint-pacc-05), at
//! `https://ua-auto-config.<domain>/.well-known/user-agent-configuration.json`.
//! Its SHA-256 is published in DNS, so it's made of settings alone: the
//! same bytes for every request, until one of them changes.
//!
//! The identity provider is named in `oauth-public` only where an
//! administrator says it follows draft-ietf-mailmaint-oauth-public
//! (src/resource/open_clients.rs). ManageSieve isn't named: it has no port
//! with TLS from the start (§4.2, §5.4.3).
use crate::state::State;
use axum::extract::State as AxState;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use mail_auth::hickory_resolver::proto::rr::{RData, RecordType};
use mail_auth::hickory_resolver::TokioResolver;
use base64::Engine;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

pub const PREFIX: &str = "ua-auto-config.";

struct Input<'a> {
    host: &'a str,
    /// Where the web server is reached, without a trailing `/`.
    web: Option<String>,
    imap: bool,
    pop3: bool,
    submit: bool,
    dav: bool,
    password: bool,
    name: &'a str,
    help: Option<&'a str>,
    oauth: Option<Value>,
}

/// §4.2: an https address without a port.
fn web_address(url: &str) -> Option<String> {
    let u = url::Url::parse(url).ok()?;
    (u.scheme() == "https" && u.port().is_none() && u.domain().is_some()).then(|| url.trim_end_matches('/').to_string())
}

fn render(i: &Input) -> Option<String> {
    let mut protocols = Map::new();
    if let Some(web) = &i.web {
        protocols.insert("jmap".into(), json!({"url": format!("{web}/.well-known/jmap")}));
        if i.dav {
            for p in ["caldav", "carddav"] {
                protocols.insert(p.into(), json!({"url": format!("{web}/.well-known/{p}")}));
            }
            // §6: the profile's scopes must open every server here, and
            // none of them is for files.
            if i.oauth.is_none() {
                protocols.insert("webdav".into(), json!({"url": format!("{web}/dav/files/")}));
            }
        }
    }
    for (name, on) in [("imap", i.imap), ("pop3", i.pop3), ("submit", i.submit)] {
        if on {
            protocols.insert(name.into(), json!({"host": i.host}));
        }
    }
    if protocols.is_empty() {
        return None;
    }
    let mut info = json!({"provider": {"name": i.name}});
    if let Some(h) = i.help {
        info["help"] = json!({"documentation": h});
    }
    let mut authentication = json!({"password": i.password});
    if let Some(o) = &i.oauth {
        authentication["oauth-public"] = o.clone();
    }
    let doc = json!({"protocols": protocols, "authentication": authentication, "info": info});
    serde_json::to_string_pretty(&doc).ok()
}

fn document(state: &State) -> Option<String> {
    let (config, settings) = (&state.config, state.settings());
    let host = state.hostname();
    // The usual ports alone can be named (§4.2).
    let at = |addrs: &[SocketAddr], port: u16| addrs.iter().any(|a| a.port() == port);
    let web = match &config.web.public_url {
        Some(u) => web_address(u),
        None => (config.web.tls && at(&config.web.listen, 443)).then(|| format!("https://{host}")),
    };
    let oauth = settings.auth.oidc.access_tokens;
    render(&Input {
        host: &host,
        oauth: web.as_deref().and_then(|w| crate::resource::open_clients::named_in_configuration(state, w)),
        web,
        imap: at(&config.listen.imaps, 993),
        pop3: at(&config.listen.pop3s, 995),
        submit: at(&config.listen.submissions, 465),
        dav: settings.dav.enabled,
        // As autoconfig: with neither, app passwords go where passwords do.
        password: super::wellknown::password_login(state) || !oauth,
        name: settings.branding.name.as_deref().filter(|n| !n.is_empty()).unwrap_or("Picacho Server"),
        help: settings.branding.support_url.as_deref().filter(|u| u.starts_with("https://")),
    })
}

fn txt(document: &str) -> String {
    format!("v=UAAC1; a=sha256; d={}", base64::engine::general_purpose::STANDARD.encode(Sha256::digest(document)))
}

/// The records `domain` needs for its apps to find the document.
pub fn dns_records(state: &State, domain: &str) -> Vec<Value> {
    let Some(doc) = document(state) else { return vec![] };
    vec![
        json!({"type": "CNAME", "name": format!("{PREFIX}{domain}"), "value": format!("{}.", state.hostname()), "purpose": "App setup, PACC (needs a certificate for this name)"}),
        json!({"type": "TXT", "name": format!("_{PREFIX}{domain}"), "value": txt(&doc), "purpose": "App setup, PACC: vouches for the configuration (changes with the listeners, sign-in, name and support link)"}),
    ]
}

/// The digest in a TXT record that apps would take (§5.2.2.2): tags in any
/// order, unknown ones ignored, names and values case-sensitive.
fn digest_in(record: &str) -> Option<Vec<u8>> {
    let (mut version, mut algorithm, mut digest) = (None, None, None);
    let record = record.trim_end_matches([' ', '\t']);
    for tag in record.strip_suffix(';').unwrap_or(record).split(';') {
        let (name, value) = tag.split_once('=')?;
        let value = value.trim_matches([' ', '\t']);
        match name.trim_matches([' ', '\t']) {
            "v" => version = Some(value),
            "a" => algorithm = Some(value),
            "d" => digest = Some(value),
            _ => {}
        }
    }
    if (version, algorithm) != (Some("UAAC1"), Some("sha256")) {
        return None;
    }
    base64::engine::general_purpose::STANDARD.decode(digest?).ok()
}

const LOOKUP_FAILED: &str = "The DNS lookup failed. Try again.";

/// How the records at `_ua-auto-config.<domain>` go with `document`. One
/// that matches is enough: §5.2.2.3 keeps the old one through a change.
fn record_status(document: &str, records: Result<Vec<String>, ()>) -> Value {
    let Ok(records) = records else { return json!({"found": null, "ok": false, "error": LOOKUP_FAILED}) };
    let digests: Vec<_> = records.iter().filter_map(|r| digest_in(r)).collect();
    let ok = digests.iter().any(|d| d[..] == Sha256::digest(document)[..]);
    let issue = match (ok, records.is_empty(), digests.is_empty()) {
        (true, ..) | (_, true, _) => None,
        (_, _, true) => Some("Apps can't read this record."),
        _ => Some("This record is for another configuration. Apps ignore this one until it's updated."),
    };
    json!({"found": if records.is_empty() { None } else { Some(records) }, "ok": ok, "issues": issue.into_iter().collect::<Vec<_>>()})
}

/// Whether the configuration's host name leads here: by the CNAME
/// suggested, or to an address this server's name has.
fn host_status(hostname: &str, alias: Result<Option<String>, ()>, there: Result<Vec<IpAddr>, ()>, here: Result<Vec<IpAddr>, ()>) -> Value {
    let alias = alias.unwrap_or_default();
    if alias.as_deref().is_some_and(|a| a.eq_ignore_ascii_case(hostname)) {
        return json!({"found": alias, "ok": true, "issues": []});
    }
    let Ok(there) = there else { return json!({"found": alias, "ok": false, "error": LOOKUP_FAILED}) };
    if alias.is_none() && there.is_empty() {
        return json!({"found": null, "ok": false, "issues": []});
    }
    let Ok(here) = here else { return json!({"found": alias, "ok": false, "error": LOOKUP_FAILED}) };
    let ok = there.iter().any(|a| here.contains(a));
    let found = alias.unwrap_or_else(|| there.iter().map(IpAddr::to_string).collect::<Vec<_>>().join(", "));
    let issue = (!ok).then_some("This name leads to another server. It has to send apps on to this one.");
    json!({"found": found, "ok": ok, "issues": issue.into_iter().collect::<Vec<_>>()})
}

const LOOKUP: Duration = Duration::from_secs(8);
/// The most addresses compared, of those a name has.
const MAX_ADDRESSES: usize = 32;

async fn addresses(r: &TokioResolver, name: &str) -> Result<Vec<IpAddr>, ()> {
    match tokio::time::timeout(LOOKUP, r.lookup_ip(format!("{name}."))).await {
        Ok(Ok(l)) => Ok(l.iter().take(MAX_ADDRESSES).collect()),
        Ok(Err(e)) if e.is_no_records_found() || e.is_nx_domain() => Ok(vec![]),
        _ => Err(()),
    }
}

async fn alias(r: &TokioResolver, name: &str) -> Result<Option<String>, ()> {
    match tokio::time::timeout(LOOKUP, r.lookup(format!("{name}."), RecordType::CNAME)).await {
        Ok(Ok(l)) => Ok(l.answers().iter().find_map(|rec| match &rec.data {
            RData::CNAME(c) => Some(c.0.to_string().trim_end_matches('.').to_string()),
            _ => None,
        })),
        Ok(Err(e)) if e.is_no_records_found() || e.is_nx_domain() => Ok(None),
        _ => Err(()),
    }
}

/// How `domain`'s published records compare with `dns_records`: `host` and
/// `record`, or null when there's no document to find.
pub async fn check(state: &State, r: &TokioResolver, domain: &str) -> Value {
    let Some(doc) = document(state) else { return Value::Null };
    let (hostname, name) = (state.hostname(), format!("{PREFIX}{domain}"));
    let at = format!("_{name}");
    let (records, alias, there, here) = tokio::join!(crate::bimi::txt(r, &at), alias(r, &name), addresses(r, &name), addresses(r, &hostname));
    let mut record = record_status(&doc, records.map_err(|_| ()));
    let mut host = host_status(&hostname, alias, there, here);
    // Neither is needed for mail, but each is no use without the other.
    let (no_record, no_host) = (record["found"].is_null(), host["found"].is_null());
    record["optional"] = json!(no_host);
    host["optional"] = json!(no_record);
    json!({"host": host, "record": record})
}

pub async fn get(AxState(state): AxState<State>, headers: HeaderMap) -> Response {
    let host = super::wellknown::host_of(&headers);
    let domain = host.strip_prefix(PREFIX).unwrap_or(&host);
    let known = domain == state.hostname() || state.db.domain_by_name(domain).await.ok().flatten().is_some();
    match document(&state).filter(|_| known) {
        Some(doc) => ([(header::CONTENT_TYPE, "application/json"), (header::CACHE_CONTROL, "no-cache"), (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")], doc).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

#[cfg(test)]
#[path = "pacc_tests.rs"]
mod tests;
