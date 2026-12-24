//! PACC, a domain's configuration for mail, calendar and contacts apps
//! (draft-ietf-mailmaint-pacc-05), at
//! `https://ua-auto-config.<domain>/.well-known/user-agent-configuration.json`.
//! Its SHA-256 is published in DNS, so it's made of settings alone: the
//! same bytes for every request, until one of them changes.
//!
//! The identity provider isn't named in `oauth-public`: that asks for a
//! username endpoint and an OAuth profile it isn't known to have. Nor is
//! ManageSieve, which has no TLS from the start here (§4.2).
use crate::state::State;
use axum::extract::State as AxState;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::net::SocketAddr;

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
            protocols.insert("webdav".into(), json!({"url": format!("{web}/dav/files/")}));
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
    let doc = json!({"protocols": protocols, "authentication": {"password": i.password}, "info": info});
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
