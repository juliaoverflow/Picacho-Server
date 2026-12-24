use super::*;

fn input() -> Input<'static> {
    Input { host: "mx.example.com", web: Some("https://mail.example.com".into()), imap: true, pop3: false, submit: true, dav: true, password: true, name: "Example", help: None }
}

#[test]
fn it_names_what_is_offered() {
    let doc: Value = serde_json::from_str(&render(&input()).unwrap()).unwrap();
    let p = &doc["protocols"];
    assert_eq!(p["jmap"]["url"], "https://mail.example.com/.well-known/jmap");
    assert_eq!(p["caldav"]["url"], "https://mail.example.com/.well-known/caldav");
    assert_eq!((&p["imap"]["host"], &p["submit"]["host"]), (&json!("mx.example.com"), &json!("mx.example.com")));
    assert!(p.get("pop3").is_none() && doc["info"].get("help").is_none());
    assert_eq!((&doc["authentication"]["password"], &doc["info"]["provider"]["name"]), (&json!(true), &json!("Example")));
    assert!(render(&Input { web: None, imap: false, submit: false, ..input() }).is_none());
}

#[test]
fn only_plain_https_addresses_are_named() {
    assert_eq!(web_address("https://mail.example.com/").as_deref(), Some("https://mail.example.com"));
    for bad in ["http://mail.example.com", "https://mail.example.com:8443", "https://192.0.2.1", "mail"] {
        assert_eq!(web_address(bad), None, "{bad}");
    }
}

#[test]
fn the_record_has_the_digest() {
    assert_eq!(txt("{}"), "v=UAAC1; a=sha256; d=RBNvo1WzZ4oRRq0W9+hknpT7T8If536DEMBg9hyq/4o=");
}
