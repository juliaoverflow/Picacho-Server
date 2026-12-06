//! Unit tests for src/dav/ocs.rs: OCS answer forms, request parameters,
//! permissions and the `/remote.php/dav/` address rewriting. The API end
//! to end is in tests/dav_links.rs.
use super::*;

fn form(path: &str, accept: Option<&str>) -> Form {
    let mut h = HeaderMap::new();
    if let Some(a) = accept {
        h.insert(header::ACCEPT, HeaderValue::from_str(a).unwrap());
    }
    Form::of(&path.parse::<Uri>().unwrap(), &h)
}

#[test]
fn answer_forms() {
    assert_eq!(form("/ocs/v2.php/apps/files_sharing/api/v1/shares?format=json", None), Form { v2: true, json: true });
    assert_eq!(form("/ocs/v1.php/apps/files_sharing/api/v1/shares", None), Form { v2: false, json: false });
    assert_eq!(form("/ocs/v2.php/x", Some("application/json, text/plain")), Form { v2: true, json: true });
    // format= wins over Accept.
    assert_eq!(form("/ocs/v2.php/x?format=xml", Some("application/json")), Form { v2: true, json: false });
}

#[tokio::test]
async fn v1_and_v2_status_codes() {
    let body = |r: Response| async move { String::from_utf8(axum::body::to_bytes(r.into_body(), usize::MAX).await.unwrap().to_vec()).unwrap() };
    let v2 = Form { v2: true, json: true };
    let r = v2.fail(StatusCode::NOT_FOUND, "Wrong path");
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
    let v: Value = serde_json::from_str(&body(r).await).unwrap();
    assert_eq!(v["ocs"]["meta"]["statuscode"], 404);
    assert_eq!(v["ocs"]["meta"]["status"], "failure");
    assert_eq!(v["ocs"]["meta"]["message"], "Wrong path");
    let r = v2.ok(json!({"id": "1"}));
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(serde_json::from_str::<Value>(&body(r).await).unwrap()["ocs"]["meta"]["statuscode"], 200);
    // v1: always HTTP 200, success is 100.
    let v1 = Form { v2: false, json: true };
    let r = v1.fail(StatusCode::NOT_FOUND, "x");
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(serde_json::from_str::<Value>(&body(r).await).unwrap()["ocs"]["meta"]["statuscode"], 404);
    assert_eq!(serde_json::from_str::<Value>(&body(v1.ok(json!([]))).await).unwrap()["ocs"]["meta"]["statuscode"], 100);
    let r = Form { v2: true, json: false }.ok(json!({"url": "https://h/s/a&b"}));
    assert!(r.headers()[header::CONTENT_TYPE].to_str().unwrap().starts_with("text/xml"));
    assert!(body(r).await.contains("<data><url>https://h/s/a&amp;b</url></data>"));
}

#[test]
fn xml_like_nextclouds() {
    let x = to_xml(&json!({"ocs": {"meta": {"status": "ok", "statuscode": 100}, "data": [{"a": true, "b": false, "c": null, "d": "<x>"}]}}));
    assert!(x.starts_with("<?xml version=\"1.0\"?>"));
    assert!(x.contains("<data><element><a>1</a><b></b><c></c><d>&lt;x&gt;</d></element></data>"), "{x}");
    assert!(x.contains("<statuscode>100</statuscode>"));
    // Names that aren't element names are left out.
    let x = to_xml(&json!({"ocs": {"a b": 1, "<x": 2, "9x": 3, "ok": 4}}));
    assert_eq!(x, "<?xml version=\"1.0\"?>\n<ocs><ok>4</ok></ocs>\n");
}

#[test]
fn parameters_from_query_form_and_json() {
    let p = params("format=json&path=%2Fa", "application/x-www-form-urlencoded", b"path=%2FMail%2Fb+c.zip&shareType=3").unwrap();
    assert_eq!(p["path"], "/Mail/b c.zip");
    assert_eq!(p["shareType"], "3");
    assert_eq!(p["format"], "json");
    let p = params("", "application/json; charset=utf-8", br#"{"path": "/a", "shareType": 3, "publicUpload": false, "password": null}"#).unwrap();
    assert_eq!((p["path"].as_str(), p["shareType"].as_str(), p["publicUpload"].as_str(), p["password"].as_str()), ("/a", "3", "false", ""));
    assert!(params("", "application/json", br#"{"path": ["/a"]}"#).is_err());
    assert!(params("", "application/json", b"[1]").is_err());
    assert!(params("", "", b"   ").unwrap().is_empty());
    let many: String = (0..100).map(|i| format!("k{i}=v&")).collect();
    assert!(params(&many, "", b"").is_err());
    assert!(params(&format!("path={}", "a".repeat(MAX_VALUE + 1)), "", b"").is_err());
    assert!(params(&format!("{}=1", "a".repeat(MAX_NAME + 1)), "", b"").is_err());
}

#[test]
fn only_read_only_links() {
    assert!(read_only_permissions(None));
    assert!(read_only_permissions(Some("")));
    assert!(read_only_permissions(Some("1")));
    assert!(read_only_permissions(Some("17")));
    for p in ["0", "15", "4", "31", "16", "-1", "x", "3"] {
        assert!(!read_only_permissions(Some(p)), "{p}");
    }
}

#[test]
fn remote_addresses_map_to_dav() {
    assert_eq!(unprefix("https://h/remote.php/dav/files/sam/a.zip"), "https://h/dav/files/sam/a.zip");
    assert_eq!(unprefix("(<http://h/remote.php/dav/files/u/a> (<opaquelocktoken:b>))"), "(<http://h/dav/files/u/a> (<opaquelocktoken:b>))");
    let xml = "<D:multistatus><D:response><D:href>/dav/files/sam/Mail/</D:href></D:response><D:response><D:href>https://h/dav/files/sam/Mail/a.zip</D:href><D:prop><D:displayname>/dav/ in a name&gt;/dav/</D:displayname></D:prop></D:response></D:multistatus>";
    let out = prefix_hrefs(xml, "https://h");
    assert!(out.contains("<D:href>/remote.php/dav/files/sam/Mail/</D:href>"), "{out}");
    assert!(out.contains("<D:href>https://h/remote.php/dav/files/sam/Mail/a.zip</D:href>"), "{out}");
    // Text that only contains the address (an escaped > before it) stays.
    assert!(out.contains("<D:displayname>/remote.php/dav/ in a name&gt;/dav/</D:displayname>"), "{out}");
    assert_eq!(prefix_location("/dav/files/u/a", "https://h").as_deref(), Some("/remote.php/dav/files/u/a"));
    assert_eq!(prefix_location("https://h/dav/files/u/a", "https://h").as_deref(), Some("https://h/remote.php/dav/files/u/a"));
    assert_eq!(prefix_location("https://other/dav/x", "https://h"), None);
}
