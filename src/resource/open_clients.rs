//! The OAuth profile for open public clients
//! (draft-ietf-mailmaint-oauth-public-08): apps this server and the identity
//! provider have never heard of find the provider in the domain's
//! configuration (src/web/pacc.rs), register there, and sign in here.
//!
//! Live setting `auth.oidc.open_clients`, because half of it is the
//! provider's to do, which this server can't vouch for (`missing` compares
//! what the provider publishes). This server's half:
//!
//! - the scopes for mail, contacts and calendars (§10.1.5), each opening JMAP
//!   for its own data (src/jmap/without_mail.rs);
//! - `openid-configuration` in failed OAUTHBEARER answers (§2.2);
//! - OAUTHBEARER without a user name: the token says who it is (§7.3);
//! - tokens for its bare host name, at the mail protocols alone (§5.2;
//!   `endpoints`), next to those for each web address.
use super::endpoints;
use crate::settings::OidcSettings;
use crate::state::State;
use base64::Engine;
use serde_json::{json, Value};

pub const MAIL: &str = "urn:ietf:params:oauth:scope:mail";
pub const CONTACTS: &str = "urn:ietf:params:oauth:scope:contacts";
pub const CALENDARS: &str = "urn:ietf:params:oauth:scope:calendars";

/// Whether the profile is offered: it's on, and the web addresses name
/// themselves (§2.1), which takes a server that's at its resource's origin.
pub fn on(state: &State) -> bool {
    state.settings().auth.oidc.open_clients && endpoints::origin(state).is_some()
}

/// `resource::map_scopes`, knowing the profile's scopes too.
pub(super) fn map_scopes(raw: &str) -> String {
    let has = |s: &str| raw.split_whitespace().any(|x| x == s);
    let mut known = raw.to_string();
    if has(MAIL) {
        known.push_str(" mail.metadata mail.read mail.labels mail.compose mail.send");
    }
    if has(CONTACTS) {
        known.push_str(" contacts.read contacts.write");
    }
    if has(CALENDARS) {
        known.push_str(" calendar.read calendar.write");
    }
    let mut mapped = super::map_scopes(&known);
    // Filters, without the account settings `mail.settings` opens as well.
    if has(MAIL) {
        mapped.push_str(" sieve");
    }
    mapped
}

fn metadata_url(o: &OidcSettings) -> String {
    format!("{}/.well-known/openid-configuration", o.issuer.trim().trim_end_matches('/'))
}

/// The challenge that tells an app why OAUTHBEARER failed and where to get a
/// token (RFC 7628 §3.2.2), in base64. The app answers it before the
/// failure itself is sent (§3.2.3). None: say no more than the failure.
pub fn failure(state: &State, mech: &str) -> Option<String> {
    if !mech.eq_ignore_ascii_case("OAUTHBEARER") || !on(state) {
        return None;
    }
    let why = json!({"status": "invalid_token", "scope": MAIL, "openid-configuration": metadata_url(&state.settings().auth.oidc)});
    Some(base64::engine::general_purpose::STANDARD.encode(why.to_string()))
}

/// The user and token in a client's OAUTHBEARER or XOAUTH2 response. With
/// the profile on, OAUTHBEARER may leave the user out: then it's the token's,
/// or empty, which signs nobody in.
pub async fn credentials(state: &State, mech: &str, raw: &[u8]) -> Option<(String, String)> {
    let (user, token) = crate::auth::parse_oauth_sasl(mech, raw)?;
    if !mech.eq_ignore_ascii_case("OAUTHBEARER") || !on(state) {
        return Some((user?, token));
    }
    if let Some(user) = user.filter(|u| !u.is_empty()) {
        return Some((user, token));
    }
    let user = crate::auth::bearer_principal(state, &token).await.map(|p| p.account.email).unwrap_or_default();
    Some((user, token))
}

/// `oauth-public` in a domain's configuration
/// (draft-ietf-mailmaint-pacc-05 §4.3) on the server at `web`. The JMAP
/// session answers whose token it is, as §6.1 there allows.
pub fn named_in_configuration(state: &State, web: &str) -> Option<Value> {
    let o = state.settings().auth.oidc.clone();
    let issuer = o.issuer.trim();
    let here = endpoints::origin(state).is_some_and(|origin| endpoints::is_at(web, &origin));
    (on(state) && here && issuer.starts_with("https://")).then(|| json!({"issuer": issuer, "usernameEndpoint": format!("{web}/jmap/session")}))
}

/// Whether `entry` of `protected_resources` stands for the web address
/// `at` (§5.2): the same origin, and its path or one above it.
fn covers(entry: &str, at: &url::Url) -> bool {
    let Ok(e) = url::Url::parse(entry) else { return false };
    let above = e.path().trim_end_matches('/');
    e.origin() == at.origin() && at.path().strip_prefix(above).is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// What §3.2 and §3.3 ask of the provider and its metadata lacks. `web`: this
/// server's origin; `host`: its name for the mail protocols. That tokens for
/// each scope and address are issued, only a sign-in shows.
pub fn missing(metadata: &Value, issuer: &str, web: &str, host: &str, dav: bool) -> Vec<String> {
    let text = |k: &str| metadata[k].as_str().unwrap_or("");
    let lists = |k: &str, v: &str| metadata[k].as_array().is_some_and(|a| a.iter().any(|x| x == v));
    let mut out = vec![];
    if text("issuer") != issuer.trim() {
        out.push(format!("issuer: enter it as the provider writes it, {}", text("issuer").chars().take(200).collect::<String>()));
    }
    for k in ["registration_endpoint", "authorization_endpoint", "token_endpoint"] {
        if !text(k).starts_with("https://") {
            out.push(k.to_string());
        }
    }
    let mut wanted = vec![
        ("response_types_supported", "code"),
        ("grant_types_supported", "authorization_code"),
        ("grant_types_supported", "refresh_token"),
        ("token_endpoint_auth_methods_supported", "none"),
        ("code_challenge_methods_supported", "S256"),
        ("scopes_supported", MAIL),
    ];
    if dav {
        wanted.extend([("scopes_supported", CONTACTS), ("scopes_supported", CALENDARS)]);
    }
    out.extend(wanted.into_iter().filter(|(k, v)| !lists(k, v)).map(|(k, v)| format!("{k}: {v}")));
    if metadata["authorization_response_iss_parameter_supported"] != true {
        out.push("authorization_response_iss_parameter_supported: true".into());
    }
    let resources = metadata["protected_resources"].as_array();
    let registrable = |h: &str| psl::domain_str(h).map(str::to_ascii_lowercase);
    let provider = url::Url::parse(issuer.trim()).ok().and_then(|u| u.host_str().and_then(registrable));
    let web_host = url::Url::parse(web).ok().and_then(|u| u.host_str().and_then(registrable));
    // §7.1: without the list, apps send tokens only within the provider's own domain.
    let needed = resources.is_some() || provider.is_none() || provider != web_host || provider != registrable(host);
    if needed {
        let entries: Vec<&str> = resources.into_iter().flatten().filter_map(Value::as_str).collect();
        let mut paths = vec!["/.well-known/jmap", "/jmap/session"];
        if dav {
            paths.push("/dav/");
        }
        for at in paths.iter().filter_map(|p| url::Url::parse(&format!("{web}{p}")).ok()) {
            if !entries.iter().any(|e| covers(e, &at)) {
                out.push(format!("protected_resources: {at}"));
            }
        }
        if !entries.iter().any(|e| e.eq_ignore_ascii_case(host)) {
            out.push(format!("protected_resources: {host}"));
        }
    }
    out
}

#[cfg(test)]
#[path = "open_clients_tests.rs"]
mod tests;
