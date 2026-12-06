//! Thunderbird autoconfig: which sign-in methods each mail server lists
//! (password, OAuth2 for single sign-on, or both), for mail and DAV; and
//! Apple configuration profiles.
use super::*;
use crate::xml::Element;

fn endpoints(pop3: bool) -> serde_json::Value {
    serde_json::json!({
        "imap": {"host": "mx.example.com", "port": 993, "starttls_port": 143},
        "smtp": {"host": "mx.example.com", "port": 465, "starttls_port": 587},
        "pop3": {"port": 995, "starttls_port": 110, "enabled": pop3},
        "caldav": "https://mx.example.com/dav/",
        "carddav": "https://mx.example.com/dav/",
    })
}

fn idp() -> (String, String, String) {
    (
        "login.example.com".into(),
        "https://login.example.com/realms/staff/protocol/openid-connect/auth".into(),
        "https://login.example.com/realms/staff/protocol/openid-connect/token".into(),
    )
}

fn render(password_login: bool, oauth: Option<&(String, String, String)>, pop3: bool) -> Element {
    let e = endpoints(pop3);
    let xml = render_autoconfig(&AutoconfigInput { domain: "example.com", brand: "Example <Mail>", endpoints: &e, pop3_ssl: true, password_login, oauth });
    crate::xml::parse(xml.as_bytes()).expect("autoconfig is well-formed XML")
}

/// Every mail server entry as (element name, type, socketType, methods).
fn servers(doc: &Element) -> Vec<(String, String, String, Vec<String>)> {
    doc.find("emailProvider")
        .unwrap()
        .elements()
        .filter(|e| e.name == "incomingServer" || e.name == "outgoingServer")
        .map(|s| {
            (
                s.name.clone(),
                s.attr("type").unwrap_or("").to_string(),
                s.find_text("socketType"),
                s.children_named("", "authentication").map(|a| a.text().trim().to_string()).collect(),
            )
        })
        .collect()
}

#[test]
fn password_only_without_an_identity_provider() {
    let doc = render(true, None, true);
    let all = servers(&doc);
    assert_eq!(all.len(), 5);
    for (_, _, _, methods) in &all {
        assert_eq!(methods, &["password-cleartext"]);
    }
    assert!(doc.find("oAuth2").is_none());
}

#[test]
fn oauth2_on_tls_and_starttls_entries_alike() {
    let o = idp();
    let doc = render(true, Some(&o), true);
    let all = servers(&doc);
    assert_eq!(all.len(), 5);
    let sockets: Vec<_> = all.iter().map(|(n, t, s, _)| format!("{n}/{t}/{s}")).collect();
    assert_eq!(
        sockets,
        [
            "incomingServer/imap/SSL",
            "incomingServer/imap/STARTTLS",
            "incomingServer/pop3/SSL",
            "outgoingServer/smtp/SSL",
            "outgoingServer/smtp/STARTTLS"
        ]
    );
    for (name, _, socket, methods) in &all {
        // Password first, so apps that take the first method keep it.
        assert_eq!(methods, &["password-cleartext", "OAuth2"], "{name} {socket}");
    }
    assert_eq!(doc.find_text("oAuth2/issuer"), "login.example.com");
    assert_eq!(doc.find_text("oAuth2/authURL"), o.1);
    assert_eq!(doc.find_text("oAuth2/tokenURL"), o.2);
}

#[test]
fn oidc_only_deployment_lists_only_oauth2() {
    // mail_password_login off and no directory passwords: the Picacho app
    // sets single sign-on up only when the incoming server lists OAuth2 alone.
    let o = idp();
    let doc = render(false, Some(&o), true);
    let all = servers(&doc);
    assert_eq!(all.len(), 5);
    for (name, _, socket, methods) in &all {
        assert_eq!(methods, &["OAuth2"], "{name} {socket}");
    }
    assert!(!format!("{doc:?}").contains("password-cleartext"));
    assert!(doc.find("oAuth2/authURL").is_some());
}

#[test]
fn password_stays_when_no_oauth2_can_be_offered() {
    // Password sign-in off but the provider's tokens aren't accepted (or its
    // metadata couldn't be fetched): app passwords still go as a password.
    let doc = render(false, None, false);
    let all = servers(&doc);
    assert_eq!(all.len(), 4, "POP3 is left out when it isn't enabled");
    for (_, _, _, methods) in &all {
        assert_eq!(methods, &["password-cleartext"]);
    }
    assert!(doc.find("oAuth2").is_none());
}

/// The methods the address book and calendar entries list.
fn dav(doc: &Element) -> Vec<Vec<String>> {
    ["addressBook", "calendar"]
        .iter()
        .map(|n| doc.find(n).unwrap().children_named("", "authentication").map(|a| a.text().trim().to_string()).collect())
        .collect()
}

#[test]
fn dav_entries_follow_the_same_rule() {
    let o = idp();
    assert_eq!(dav(&render(true, None, false)), [["http-basic"], ["http-basic"]]);
    assert_eq!(dav(&render(true, Some(&o), false)), [["http-basic", "OAuth2"], ["http-basic", "OAuth2"]]);
    assert_eq!(dav(&render(false, Some(&o), false)), [["OAuth2"], ["OAuth2"]]);
    assert_eq!(dav(&render(false, None, false)), [["http-basic"], ["http-basic"]]);
}

#[test]
fn authentication_lines() {
    let pw = "      <authentication>password-cleartext</authentication>\n";
    let oa = "      <authentication>OAuth2</authentication>\n";
    let a = |p, o| authentication("      ", "password-cleartext", p, o);
    assert_eq!(a(true, false), pw);
    assert_eq!(a(false, false), pw);
    assert_eq!(a(true, true), format!("{pw}{oa}"));
    assert_eq!(a(false, true), oa);
    assert_eq!(authentication("    ", "http-basic", true, false), "    <authentication>http-basic</authentication>\n");
}

#[test]
fn names_are_escaped() {
    let doc = render(true, None, false);
    assert_eq!(doc.find_text("emailProvider/displayName"), "Example <Mail>");
}

fn profile(password: Option<&str>, password_login: bool) -> String {
    let (ip, sp) = (serde_json::json!(993), serde_json::json!(465));
    render_mobileconfig(&MobileconfigInput {
        brand: "Example",
        email: "sam@example.com",
        hostname: "mx.example.com",
        imap_port: &ip,
        smtp_port: &sp,
        dav_host: "mx.example.com",
        dav_port: 443,
        password,
        password_login,
    })
}

const PASSWORD_KEYS: [&str; 4] = ["IncomingPassword", "OutgoingPassword", "CalDAVPassword", "CardDAVPassword"];

#[test]
fn profile_without_a_password_asks_on_the_device() {
    let p = profile(None, true);
    crate::xml::parse(p.as_bytes()).expect("well-formed plist");
    for k in PASSWORD_KEYS {
        assert!(!p.contains(&format!("<key>{k}</key>")), "{k}");
    }
    assert!(!p.contains("app password"));
}

#[test]
fn profile_says_to_use_an_app_password_when_passwords_are_off() {
    let p = profile(None, false);
    crate::xml::parse(p.as_bytes()).expect("well-formed plist");
    assert!(p.contains("enter an app password"));
    for k in PASSWORD_KEYS {
        assert!(!p.contains(&format!("<key>{k}</key>")), "{k}");
    }
}

#[test]
fn profile_carries_the_app_password_for_every_payload() {
    let p = profile(Some("pmk_a<b&c"), false);
    let doc = crate::xml::parse(p.as_bytes()).expect("well-formed plist");
    for k in PASSWORD_KEYS {
        assert!(p.contains(&format!("<key>{k}</key><string>pmk_a&lt;b&amp;c</string>")), "{k}");
    }
    assert!(doc.find_text("dict").contains("Revoke it under App passwords"));
}

#[test]
fn profile_file_names_are_safe() {
    assert_eq!(mobileconfig_filename("sam@example.com"), "sam_at_example.com.mobileconfig");
    assert_eq!(mobileconfig_filename("a\"b;c@example.com"), "a_b_c_at_example.com.mobileconfig");
}
