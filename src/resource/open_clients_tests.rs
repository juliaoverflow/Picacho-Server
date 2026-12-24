use super::*;
use crate::auth::{access, Access, Reach, Service};

#[test]
fn each_scope_opens_its_own_data() {
    let opens = |s: &str| -> Vec<Service> {
        let m = map_scopes(s);
        [Service::Imap, Service::Smtp, Service::Jmap, Service::Sieve, Service::Dav, Service::Account].into_iter().filter(|v| access(&m, *v) == Access::Write).collect()
    };
    assert_eq!(opens(MAIL), [Service::Imap, Service::Smtp, Service::Jmap, Service::Sieve]);
    assert_eq!(opens(CONTACTS), [Service::Jmap, Service::Dav]);
    assert_eq!(opens(CALENDARS), [Service::Jmap, Service::Dav]);
    assert!(opens("openid offline_access urn:ietf:params:oauth:scope:other").is_empty());
    let reach = |s: &str| Reach::of(&map_scopes(s));
    assert_eq!((reach(MAIL).calendars, reach(MAIL).contacts, reach(MAIL).files), (Access::None, Access::None, Access::None));
    assert!(reach(MAIL).mail && reach(MAIL).send && reach(MAIL).settings);
    assert_eq!((reach(CONTACTS).mark(), reach(CALENDARS).mark()), ("addressbooks".into(), "calendars".into()));
    // The provider's own scopes still count, and those here don't.
    assert_eq!(opens("calendar.write"), [Service::Jmap, Service::Dav]);
    assert!(opens("sieve imap jmap").is_empty());
    // Without the profile they open nothing.
    assert_eq!(access(&super::super::map_scopes(MAIL), Service::Imap), Access::None);
}

#[test]
fn a_resource_stands_for_the_addresses_below_it() {
    let at = |entry: &str, at: &str| covers(entry, &url::Url::parse(at).unwrap());
    assert!(at("https://mail.example.com", "https://mail.example.com/dav/"));
    assert!(at("https://MAIL.example.com:443/dav/", "https://mail.example.com/dav/"));
    assert!(at("https://mail.example.com/dav", "https://mail.example.com/dav/"));
    for (entry, a) in [
        ("https://mail.example.com/dav", "https://mail.example.com/davenport"),
        ("https://mail.example.com", "https://mail.example.com.evil.example/dav/"),
        ("https://mail.example.com", "https://mail.example.com:8443/dav/"),
        ("http://mail.example.com", "https://mail.example.com/dav/"),
        ("mail.example.com", "https://mail.example.com/dav/"),
    ] {
        assert!(!at(entry, a), "{entry} {a}");
    }
}

fn provider() -> Value {
    json!({
        "issuer": "https://id.example.com",
        "registration_endpoint": "https://id.example.com/register",
        "authorization_endpoint": "https://id.example.com/authorize",
        "token_endpoint": "https://id.example.com/token",
        "scopes_supported": ["openid", MAIL, CONTACTS, CALENDARS],
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "token_endpoint_auth_methods_supported": ["none"],
        "code_challenge_methods_supported": ["S256"],
        "authorization_response_iss_parameter_supported": true,
    })
}

#[test]
fn what_the_provider_lacks_is_named() {
    let of = |m: &Value| missing(m, "https://id.example.com", "https://mail.example.com", "mx.example.com", true);
    assert!(of(&provider()).is_empty());
    for (k, v, want) in [
        ("registration_endpoint", Value::Null, "registration_endpoint"),
        ("token_endpoint", json!("http://id.example.com/token"), "token_endpoint"),
        ("grant_types_supported", json!(["authorization_code"]), "grant_types_supported: refresh_token"),
        ("token_endpoint_auth_methods_supported", json!(["client_secret_basic"]), "token_endpoint_auth_methods_supported: none"),
        ("scopes_supported", json!([MAIL, CONTACTS]), "scopes_supported: urn:ietf:params:oauth:scope:calendars"),
        ("authorization_response_iss_parameter_supported", json!("true"), "authorization_response_iss_parameter_supported: true"),
        ("protected_resources", json!(["https://mail.example.com"]), "protected_resources: mx.example.com"),
    ] {
        let mut m = provider();
        m[k] = v;
        assert_eq!(of(&m), [want], "{k}");
    }
    // Without calendars and contacts here, their scopes aren't needed.
    let mut m = provider();
    m["scopes_supported"] = json!([MAIL]);
    assert!(missing(&m, "https://id.example.com", "https://mail.example.com", "mx.example.com", false).is_empty());
    // The issuer is compared as it's written.
    assert_eq!(missing(&provider(), "https://id.example.com/", "https://mail.example.com", "mx.example.com", true).len(), 1);
    // A provider elsewhere has to list this server.
    let mut m = provider();
    m["issuer"] = json!("https://id.example.net");
    let elsewhere = |m: &Value| missing(m, "https://id.example.net", "https://mail.example.com", "mx.example.com", true);
    assert_eq!(elsewhere(&m).len(), 4);
    m["protected_resources"] = json!(["https://mail.example.com", "MX.example.com"]);
    assert!(elsewhere(&m).is_empty());
}
