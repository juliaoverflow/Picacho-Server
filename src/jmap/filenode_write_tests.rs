//! Unit tests for src/jmap/filenode_write.rs: the headers it reads. End to
//! end: tests/files_extras.rs.
use super::*;

fn h(pairs: &[(&'static str, &str)]) -> HeaderMap {
    let mut h = HeaderMap::new();
    for (k, v) in pairs {
        h.append(*k, HeaderValue::from_str(v).unwrap());
    }
    h
}

#[test]
fn content_types_follow_the_grammar() {
    for good in ["text/plain", "text/plain; charset=utf-8", "text/plain;charset=\"utf-8; x\"", "a/b ; c=d ;", "image/svg+xml"] {
        assert!(valid_content_type(good), "{good}");
    }
    for bad in ["", "text", "text/", "/plain", "text/plain; charset", "text/plain; a=\"b", "text/plain, text/html", "te xt/plain", "text/plain; =b"] {
        assert!(!valid_content_type(bad), "{bad}");
    }
}

#[test]
fn if_match_is_strong() {
    assert!(matches(&h(&[]), "F1-a"));
    assert!(matches(&h(&[("if-match", "*")]), "F1-a"));
    assert!(matches(&h(&[("if-match", "\"x\", \"F1-a\"")]), "F1-a"));
    assert!(matches(&h(&[("if-match", "\"x\""), ("if-match", "\"F1-a\"")]), "F1-a"));
    for no in ["\"F1-b\"", "W/\"F1-a\"", "F1-a", ""] {
        assert!(!matches(&h(&[("if-match", no)]), "F1-a"), "{no}");
    }
}

#[test]
fn digests_are_checked() {
    let b64 = |d: Vec<u8>| base64::engine::general_purpose::STANDARD.encode(d);
    let right = format!("sha-256=:{}:", b64(digest("sha-256", b"x").unwrap()));
    let wrong = format!("sha-512=:{}:", b64(digest("sha-512", b"y").unwrap()));
    let bad = |f: &[(&'static str, &str)]| digest_mismatch(&h(f), b"x").is_some();
    assert!(!bad(&[]));
    assert!(!bad(&[("repr-digest", &right)]));
    assert!(!bad(&[("content-digest", &format!("md5=:AAAA:, {right}"))]), "one known is enough");
    assert!(bad(&[("content-digest", "md5=:AAAA:")]), "none known");
    assert!(bad(&[("content-digest", &right), ("repr-digest", &wrong)]));
    assert!(bad(&[("content-digest", "sha-256=AAAA")]));
    assert!(bad(&[("content-digest", "nonsense")]));
}
