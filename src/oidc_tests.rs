//! Republishing the identity provider's discovery document (RFC 8414 /
//! OpenID Connect Discovery) at this server's well-known paths.
use super::*;

const ISSUER: &str = "https://login.example.com/realms/staff";

fn doc(v: Value) -> Vec<u8> {
    serde_json::to_vec(&v).unwrap()
}

fn good() -> Value {
    serde_json::json!({
        "issuer": ISSUER,
        "authorization_endpoint": format!("{ISSUER}/protocol/openid-connect/auth"),
        "token_endpoint": format!("{ISSUER}/protocol/openid-connect/token"),
        "jwks_uri": format!("{ISSUER}/protocol/openid-connect/certs"),
        "registration_endpoint": format!("{ISSUER}/clients-registrations/openid-connect"),
        "code_challenge_methods_supported": ["S256"],
    })
}

#[test]
fn passes_the_provider_document_on_unchanged() {
    let out = republishable(ISSUER, &doc(good())).unwrap();
    let v: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(v, good());
    // The issuer is the provider's, never rewritten to this server.
    assert_eq!(v["issuer"], ISSUER);
}

#[test]
fn a_trailing_slash_on_either_issuer_is_the_same_issuer() {
    let mut d = good();
    d["issuer"] = format!("{ISSUER}/").into();
    assert!(republishable(ISSUER, &doc(d)).is_ok());
    assert!(republishable(&format!("{ISSUER}/"), &doc(good())).is_ok());
}

#[test]
fn refuses_a_document_for_another_issuer() {
    let mut d = good();
    d["issuer"] = "https://evil.example.net".into();
    assert!(republishable(ISSUER, &doc(d)).unwrap_err().contains("mismatch"));
    let mut d = good();
    d.as_object_mut().unwrap().remove("issuer");
    assert!(republishable(ISSUER, &doc(d)).is_err());
}

#[test]
fn refuses_missing_or_plain_http_endpoints() {
    for k in ["authorization_endpoint", "token_endpoint"] {
        let mut d = good();
        d.as_object_mut().unwrap().remove(k);
        assert!(republishable(ISSUER, &doc(d)).unwrap_err().contains(k));
        let mut d = good();
        d[k] = "http://login.example.com/x".into();
        assert!(republishable(ISSUER, &doc(d)).is_err(), "{k}");
        let mut d = good();
        d[k] = 7.into();
        assert!(republishable(ISSUER, &doc(d)).is_err(), "{k}");
    }
    let mut d = good();
    d["jwks_uri"] = "http://login.example.com/certs".into();
    assert!(republishable(ISSUER, &doc(d)).is_err());
    let mut d = good();
    d["jwks_uri"] = Value::Null;
    assert!(republishable(ISSUER, &doc(d)).is_err());
}

#[test]
fn local_http_providers_are_allowed_for_development() {
    let issuer = "http://127.0.0.1:9000";
    let d = serde_json::json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/authorize"),
        "token_endpoint": format!("{issuer}/token"),
    });
    assert!(republishable(issuer, &doc(d)).is_ok());
}

#[test]
fn refuses_what_isnt_a_json_object() {
    assert!(republishable(ISSUER, b"<html>sign in</html>").is_err());
    assert!(republishable(ISSUER, b"[]").is_err());
    assert!(republishable(ISSUER, b"\"issuer\"").is_err());
    assert!(republishable(ISSUER, b"").is_err());
}

#[tokio::test]
async fn a_non_https_issuer_is_never_fetched() {
    assert!(published_metadata("http://login.example.com").await.is_err());
    assert!(published_metadata("ftp://login.example.com").await.is_err());
}
