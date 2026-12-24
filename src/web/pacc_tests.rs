use super::*;

fn input() -> Input<'static> {
    Input { host: "mx.example.com", web: Some("https://mail.example.com".into()), imap: true, pop3: false, submit: true, dav: true, password: true, name: "Example", help: None, oauth: None }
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
fn the_provider_is_named_without_files() {
    let oauth = json!({"issuer": "https://id.example.com", "usernameEndpoint": "https://mail.example.com/jmap/session"});
    let doc: Value = serde_json::from_str(&render(&Input { oauth: Some(oauth.clone()), ..input() }).unwrap()).unwrap();
    assert_eq!(doc["authentication"], json!({"password": true, "oauth-public": oauth}));
    assert!(doc["protocols"].get("webdav").is_none() && doc["protocols"].get("caldav").is_some());
    let doc: Value = serde_json::from_str(&render(&input()).unwrap()).unwrap();
    assert!(doc["authentication"].get("oauth-public").is_none() && doc["protocols"].get("webdav").is_some());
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

#[test]
fn records_are_read_as_apps_read_them() {
    let d = Some(Sha256::digest("{}").to_vec());
    assert_eq!(digest_in(&txt("{}")), d);
    let b64 = "RBNvo1WzZ4oRRq0W9+hknpT7T8If536DEMBg9hyq/4o=";
    assert_eq!(digest_in(&format!("d = {b64} ;\ta=sha256;x=new;v=UAAC1 ; ")), d);
    for bad in [
        format!("v=uaac1; a=sha256; d={b64}"),
        format!("V=UAAC1; a=sha256; d={b64}"),
        format!("v=UAAC1; a=SHA256; d={b64}"),
        format!("v=UAAC1; d={b64}"),
        "v=UAAC1; a=sha256".into(),
        "v=UAAC1; a=sha256; d=!".into(),
        "v=spf1 -all".into(),
        String::new(),
    ] {
        assert_eq!(digest_in(&bad), None, "{bad}");
    }
}

#[test]
fn a_matching_record_among_others_is_enough() {
    let issues = |v: &Value| v["issues"].as_array().unwrap().len();
    let v = record_status("{}", Ok(vec![txt("old"), txt("{}")]));
    assert_eq!((&v["ok"], issues(&v)), (&json!(true), 0));
    for other in [txt("old"), "v=UAAC1".into()] {
        let v = record_status("{}", Ok(vec![other]));
        assert_eq!((&v["ok"], issues(&v)), (&json!(false), 1), "{v}");
    }
    let v = record_status("{}", Ok(vec![]));
    assert_eq!((&v["found"], &v["ok"], issues(&v)), (&Value::Null, &json!(false), 0));
    assert_eq!(record_status("{}", Err(()))["error"], LOOKUP_FAILED);
}

#[test]
fn the_host_leads_here_by_name_or_address() {
    let ip = |s: &str| s.parse::<IpAddr>().unwrap();
    let (a, b) = (ip("192.0.2.1"), ip("2001:db8::2"));
    let ok = |alias: Option<&str>, there: Vec<IpAddr>, here: Vec<IpAddr>| host_status("mx.example.com", Ok(alias.map(String::from)), Ok(there), Ok(here));
    assert_eq!(ok(Some("MX.example.com"), vec![], vec![])["ok"], true);
    assert_eq!(ok(Some("alias.example.net"), vec![b], vec![a, b])["ok"], true);
    assert_eq!(ok(None, vec![a], vec![a])["ok"], true);
    let v = ok(None, vec![a], vec![b]);
    assert_eq!((&v["ok"], &v["found"], v["issues"].as_array().unwrap().len()), (&json!(false), &json!("192.0.2.1"), 1));
    assert_eq!(ok(None, vec![], vec![a])["found"], Value::Null);
    assert_eq!(host_status("mx.example.com", Err(()), Err(()), Ok(vec![]))["error"], LOOKUP_FAILED);
}
