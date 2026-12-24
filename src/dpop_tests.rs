//! Unit tests for src/dpop.rs (requests are in tests/access_tokens.rs).
use super::*;

/// RFC 7638 §3.1's example key.
#[test]
fn thumbprints() {
    let jwk = serde_json::json!({"kty": "RSA", "alg": "RS256", "kid": "2011-04-29", "e": "AQAB",
        "n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw"});
    assert_eq!(thumbprint(&jwk).unwrap(), "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs");
    assert!(thumbprint(&serde_json::json!({"kty": "EC", "crv": "P-256", "x": "a\"b", "y": "c"})).is_none());
}

#[test]
fn addresses() {
    let on = |bases: &[&str], htu: &str, path: &str| addressed(htu, &bases.iter().map(|b| b.to_string()).collect::<Vec<_>>(), path);
    let base = ["https://mx.a.test"];
    assert!(on(&base, "https://mx.a.test/jmap/api", "/jmap/api"));
    assert!(on(&base, "https://MX.a.test:443/jmap/api", "/jmap/api"));
    assert!(on(&base, "https://mx.a.test/a%7eb/%c3%bc", "/a~b/%C3%BC"));
    for other in ["http://mx.a.test/jmap/api", "https://evil.test/jmap/api", "https://mx.a.test:8443/jmap/api", "https://mx.a.test/jmap", "https://mx.a.test/jmap%2Fapi", "/jmap/api"] {
        assert!(!on(&base, other, "/jmap/api"), "{other}");
    }
    assert!(on(&["http://localhost:8080"], "https://localhost:8080/x", "/x"));
    assert!(on(&["https://a.test/mail/"], "https://a.test/mail/jmap", "/jmap"));
}

#[tokio::test]
async fn a_proof_goes_with_its_tokens_once() {
    let proof = |jkt: &str, id: &str| Some(Arc::new(Proof { jkt: jkt.into(), id: id.into(), nonce: None, fresh: OnceLock::new() }));
    assert!(binds(None) && !binds(Some("k")));
    with(proof("k", "dpop-test-1"), async {
        assert!(binds(Some("k")) && binds(Some("k")), "asked twice in one request");
        assert!(!binds(Some("other")) && !binds(None));
    })
    .await;
    with(proof("k", "dpop-test-1"), async { assert!(!binds(Some("k")), "replayed") }).await;
}

#[test]
fn nonces_last_two_periods() {
    let key = |s: &[u8]| ring::hmac::Key::new(ring::hmac::HMAC_SHA384, s);
    let (k, t) = (key(b"one"), 1_800_000_000 / NONCE_PERIOD * NONCE_PERIOD);
    let n = nonce_at(&k, t);
    assert_eq!(n, nonce_at(&key(b"one"), t + NONCE_PERIOD - 1), "the same on every server, all period long");
    assert_ne!(n, nonce_at(&k, t + NONCE_PERIOD));
    assert!(n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));
    for (at, taken) in [(-NONCE_PERIOD - 1, None), (-1, Some(false)), (0, Some(false)), (NONCE_PERIOD - 1, Some(false)), (NONCE_PERIOD, Some(true)), (2 * NONCE_PERIOD - 1, Some(true)), (2 * NONCE_PERIOD, None)] {
        assert_eq!(nonce_taken(&k, &n, t + at), taken, "{at}");
    }
    for other in ["", "x", "not base64!", &n[..63], &nonce_at(&key(b"two"), t)] {
        assert_eq!(nonce_taken(&k, other, t), None, "{other}");
    }
}
