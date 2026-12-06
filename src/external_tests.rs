//! Unit tests for the HTTP side of src/external.rs (the listener is
//! exercised in tests/client_certificates.rs).
use super::*;
use axum::http::HeaderValue;
use base64::Engine;

fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
    let mut h = HeaderMap::new();
    for (k, v) in pairs {
        h.insert(*k, HeaderValue::from_str(v).unwrap());
    }
    h
}

fn basic(user_pass: &str) -> String {
    format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(user_pass))
}

#[test]
fn no_authorization_asks_for_the_certificates_own_account() {
    assert_eq!(http_request(&HeaderMap::new()), Some(CertRequest::Own));
}

#[test]
fn basic_with_an_empty_password_names_the_account() {
    let h = headers(&[("authorization", &basic("Bob@Example.test:"))]);
    assert_eq!(http_request(&h), Some(CertRequest::As("bob@example.test".into())));
    // No user either: the certificate's own.
    let h = headers(&[("authorization", &basic(":"))]);
    assert_eq!(http_request(&h), Some(CertRequest::Own));
}

#[test]
fn other_credentials_leave_the_certificate_alone() {
    for v in [
        basic("bob@example.test:secret"),
        basic("bob@example.test"),
        basic("bob\0@example.test:"),
        "Basic !!not base64!!".to_string(),
        "Bearer abc".to_string(),
        "Digest username=\"bob\"".to_string(),
    ] {
        assert_eq!(http_request(&headers(&[("authorization", &v)])), None, "{v}");
    }
    // A header that isn't text isn't a request for the certificate either.
    let mut h = HeaderMap::new();
    h.insert(header::AUTHORIZATION, HeaderValue::from_bytes(b"Basic \xff").unwrap());
    assert_eq!(http_request(&h), None);
    // Nor is Basic whose credentials aren't UTF-8.
    let raw = base64::engine::general_purpose::STANDARD.encode(b"b\xffb:");
    assert_eq!(http_request(&headers(&[("authorization", &format!("Basic {raw}"))])), None);
}

#[test]
fn apps_and_same_origin_pages_may_use_the_certificate() {
    assert!(same_origin(&HeaderMap::new()));
    assert!(same_origin(&headers(&[("sec-fetch-site", "same-origin")])));
    assert!(same_origin(&headers(&[("sec-fetch-site", "none")])));
    assert!(same_origin(&headers(&[("origin", "https://mail.example.test:8443"), ("host", "Mail.Example.test:8443")])));
}

#[test]
fn other_sites_may_not_use_the_certificate() {
    for site in ["cross-site", "same-site", "bogus"] {
        assert!(!same_origin(&headers(&[("sec-fetch-site", site)])), "{site}");
    }
    // Sec-Fetch-Site decides even when Origin matches.
    assert!(!same_origin(&headers(&[("sec-fetch-site", "cross-site"), ("origin", "https://h.test"), ("host", "h.test")])));
    assert!(!same_origin(&headers(&[("origin", "https://evil.test"), ("host", "mail.example.test")])));
    assert!(!same_origin(&headers(&[("origin", "https://mail.example.test:444"), ("host", "mail.example.test")])));
    assert!(!same_origin(&headers(&[("origin", "null"), ("host", "mail.example.test")])));
    assert!(!same_origin(&headers(&[("origin", "file://mail.example.test"), ("host", "mail.example.test")])));
    // No Host to compare with (HTTP/2 without one).
    assert!(!same_origin(&headers(&[("origin", "https://mail.example.test")])));
}

#[test]
fn client_cert_reads_the_addresses_once() {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut p = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    p.subject_alt_names = vec![rcgen::SanType::Rfc822Name("bob@example.test".try_into().unwrap())];
    let cert = p.self_signed(&key).unwrap();
    let c = ClientCert::from_der(cert.der());
    assert_eq!(&*c.addresses, &["bob@example.test".to_string()]);
    assert!(ClientCert::from_der(b"not a certificate").addresses.is_empty());
}

#[tokio::test]
async fn peer_cert_comes_only_from_the_request_extension() {
    use axum::extract::FromRequestParts;
    let (mut parts, ()) = axum::http::Request::builder().header("x-client-cert", "bob@example.test").body(()).unwrap().into_parts();
    assert!(PeerCert::from_request_parts(&mut parts, &()).await.unwrap().0.is_none());
    parts.extensions.insert(ClientCert { addresses: vec!["bob@example.test".to_string()].into() });
    let c = PeerCert::from_request_parts(&mut parts, &()).await.unwrap().0.unwrap();
    assert_eq!(&*c.addresses, &["bob@example.test".to_string()]);
}
