//! Unit tests for src/dav/link_password.rs: the cookie, and reading what
//! apps and browsers send. End to end: tests/dav_links.rs.
use super::*;

fn link(id: i64, hash: &str) -> Link {
    Link { id, principal_id: 1, resource_id: 1, prefix: "aB-_12".into(), label: String::new(), created_at: 0, expires_at: i64::MAX, token_sealed: String::new(), password_hash: hash.into() }
}

#[test]
fn a_cookie_opens_its_link_until_the_password_changes() {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA384, &[7; 48]);
    let l = link(1, "$argon2id$one");
    let v = cookie_value(&key, &l, 1000);
    assert!(cookie_opens(&key, &l, &v, 999));
    assert!(!cookie_opens(&key, &l, &v, 1000), "over");
    assert!(!cookie_opens(&key, &link(2, "$argon2id$one"), &v, 999), "another link");
    assert!(!cookie_opens(&key, &link(1, "$argon2id$two"), &v, 999), "another password");
    assert!(!cookie_opens(&ring::hmac::Key::new(ring::hmac::HMAC_SHA384, &[8; 48]), &l, &v, 999));
    let later = v.replacen("1000", "9999", 1);
    assert!(!cookie_opens(&key, &l, &later, 999), "a longer life");
    for bad in ["", "1000", "1000.", "1000.zz", ".00"] {
        assert!(!cookie_opens(&key, &l, bad, 0), "{bad}");
    }
}

#[test]
fn credentials_are_read() {
    let mut h = HeaderMap::new();
    h.append(header::COOKIE, HeaderValue::from_static("a=b; picacho_link_x1=nope; picacho_link_x=yes"));
    assert_eq!(cookie_of(&h, "picacho_link_x"), Some("yes"));
    assert_eq!(cookie_of(&h, "picacho_link"), None);
    assert_eq!(basic_password(&h), None);
    // "anyone:pass:word"
    h.insert(header::AUTHORIZATION, HeaderValue::from_static("Basic YW55b25lOnBhc3M6d29yZA=="));
    assert_eq!(basic_password(&h).as_deref(), Some("pass:word"));
    h.insert(header::AUTHORIZATION, HeaderValue::from_static("Bearer YW55b25lOnBhc3M6d29yZA=="));
    assert_eq!(basic_password(&h), None);
}

#[tokio::test]
async fn passwords_are_hashed() {
    assert_eq!(hash("").await.unwrap(), "");
    let h = hash("open sesame").await.unwrap();
    assert!(h.starts_with("$argon2"));
    let l = link(1, &h);
    assert!(right(&l, "open sesame").await);
    assert!(!right(&l, "open").await && !right(&l, "").await);
    assert!(!right(&l, &"a".repeat(MAX_PASSWORD + 1)).await);
}
