//! Signed mail through delivery and JMAP, with certificates and revocation
//! lists made here.
use super::*;
use crate::revocation::tests::{Authority, LEAF};
use base64::Engine;
use rcgen::{KeyPair, SanType, SigningKey};
use serde_json::{json, Value};

const PW: &str = "Correct-Horse-9";

fn der(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let body = parts.concat();
    let mut out = vec![tag];
    match body.len() {
        n if n < 128 => out.push(n as u8),
        n => out.extend([0x82, (n >> 8) as u8, n as u8]),
    }
    out.extend(body);
    out
}

/// A message from amy@example.test, signed with a certificate of `a`'s.
fn signed(a: &Authority) -> Vec<u8> {
    signed_with(a, a.params())
}

fn signed_with(a: &Authority, mut p: rcgen::CertificateParams) -> Vec<u8> {
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    p.subject_alt_names = vec![SanType::Rfc822Name("amy@example.test".try_into().unwrap())];
    let cert = p.signed_by(&key, &a.issuing).unwrap();
    let content = b"Content-Type: text/plain\r\n\r\nhi";
    let id = |o: &str| der(6, &[&oid(o)]);
    let sha256 = der(0x30, &[&id("2.16.840.1.101.3.4.2.1")]);
    let attribute = |o: &str, v: Vec<u8>| der(0x30, &[&id(o), &der(0x31, &[&v])]);
    let digest = attribute("1.2.840.113549.1.9.4", der(4, &[&Digest::Sha256.hash(content)]));
    let kind = attribute("1.2.840.113549.1.9.3", id("1.2.840.113549.1.7.1"));
    let signature = key.sign(&der(0x31, &[&kind, &digest])).unwrap();
    let (_, parsed) = parse_x509_certificate(cert.der()).unwrap();
    let sid = der(0x30, &[parsed.issuer().as_raw(), &der(2, &[parsed.raw_serial()])]);
    let info = der(0x30, &[&[2, 1, 1], &sid, &sha256, &der(0xa0, &[&kind, &digest]), &der(0x30, &[&id("1.2.840.10045.4.3.2")]), &der(4, &[&signature])]);
    let data = der(0x30, &[&[2, 1, 1], &der(0x31, &[&sha256]), &der(0x30, &[&id("1.2.840.113549.1.7.1")]), &der(0xa0, &[cert.der(), a.issuing.der()]), &der(0x31, &[&info])]);
    let cms = base64::engine::general_purpose::STANDARD.encode(der(0x30, &[&id("1.2.840.113549.1.7.2"), &der(0xa0, &[&data])]));
    let content = std::str::from_utf8(content).unwrap();
    format!("From: amy@example.test\r\nSubject: signed\r\nMIME-Version: 1.0\r\nContent-Type: multipart/signed; protocol=\"application/pkcs7-signature\"; micalg=sha-256; boundary=b\r\n\r\n--b\r\n{content}\r\n--b\r\nContent-Type: application/pkcs7-signature\r\nContent-Transfer-Encoding: base64\r\n\r\n{cms}\r\n--b--\r\n").into_bytes()
}

struct Srv {
    state: State,
    bob: i64,
    base: String,
    _dir: tempfile::TempDir,
}

async fn server() -> Srv {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = crate::config::Config { hostname: Some("mx.example.test".into()), ..Default::default() };
    cfg.storage.data_dir = dir.path().to_path_buf();
    let state = crate::state::AppState::new(cfg).await.unwrap();
    let d = state.db.create_domain("example.test", "local", "").await.unwrap();
    let hash = crate::auth::hash_password(PW).unwrap();
    let bob = state.db.create_account("bob@example.test", d, &hash, "Bob", "user", 0).await.unwrap();
    let addr = crate::web::serve(state.clone(), "127.0.0.1:0".parse().unwrap()).await.unwrap();
    Srv { state, bob, base: format!("http://{addr}"), _dir: dir }
}

impl Srv {
    async fn settings(&self, on: bool, required: bool) {
        let mut s = (*self.state.settings()).clone();
        s.server.setup_complete = true;
        s.security.smime_revocation = on;
        s.security.smime_revocation_required = required;
        self.state.save_settings(s).await.unwrap();
    }

    async fn ocsp(&self, revocation: bool, ocsp: bool) {
        self.settings(revocation, revocation).await;
        let mut s = (*self.state.settings()).clone();
        s.security.smime_ocsp = ocsp;
        self.state.save_settings(s).await.unwrap();
    }

    async fn deliver(&self, raw: &[u8]) {
        crate::smtp::deliver_local(&self.state, self.bob, raw, false).await.unwrap();
    }

    /// The newest message's (smimeStatus, smimeErrors, smimeStatusAtDelivery),
    /// and how many `hasVerifiedSmime` finds.
    async fn seen(&self) -> (String, Value, String, usize) {
        let me = format!("a{}", self.bob);
        let calls = json!([
            ["Email/query", {"accountId": me, "sort": [{"property": "receivedAt", "isAscending": false}]}, "0"],
            ["Email/get", {"accountId": me, "#ids": {"resultOf": "0", "name": "Email/query", "path": "/ids"}, "properties": ["id", "smimeStatus", "smimeErrors", "smimeStatusAtDelivery"]}, "1"],
            ["Email/query", {"accountId": me, "filter": {"hasVerifiedSmime": true}}, "2"]
        ]);
        let body = json!({"using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail", crate::jmap::SMIME_VERIFY], "methodCalls": calls});
        let r: Value = reqwest::Client::new().post(format!("{}/jmap/api", self.base)).basic_auth("bob@example.test", Some(PW)).json(&body).send().await.unwrap().json().await.unwrap();
        let list = r["methodResponses"][1][1]["list"].as_array().unwrap_or_else(|| panic!("{r}"));
        let id = |e: &Value| e["id"].as_str().unwrap()[1..].parse::<i64>().unwrap();
        let m = list.iter().max_by_key(|e| id(e)).unwrap();
        let text = |k: &str| m[k].as_str().unwrap_or("").to_string();
        (text("smimeStatus"), m["smimeErrors"].clone(), text("smimeStatusAtDelivery"), r["methodResponses"][2][1]["ids"].as_array().unwrap().len())
    }

    async fn recorded(&self) -> i64 {
        sqlx::query_scalar("SELECT COUNT(*) FROM smime_status").fetch_one(&self.state.db.pool).await.unwrap()
    }
}

const VERIFIED: &str = "signed/verified";
const FAILED: &str = "signed/failed";

#[tokio::test]
async fn revoked_signers_fail_where_thats_checked() {
    let (a, gone, asked) = (Authority::new("signer"), Authority::new("nolist"), Authority::new("answered"));
    // The one test here that sets the anchors, which are read once.
    let ca = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(ca.path(), format!("{}{}{}", a.root.pem(), gone.root.pem(), asked.root.pem())).unwrap();
    load_anchors(&[ca.path().to_path_buf()]);
    let s = server().await;

    // Off, as it comes: a revoked certificate isn't noticed.
    s.settings(false, false).await;
    a.publish(&[], &[LEAF]);
    s.deliver(&signed(&a)).await;
    assert_eq!(s.seen().await, (VERIFIED.into(), Value::Null, VERIFIED.into(), 1));

    // On: it is, and what it was at delivery stays.
    s.settings(true, false).await;
    let (now, errors, then, verified) = s.seen().await;
    assert_eq!((now.as_str(), then.as_str(), verified), (FAILED, VERIFIED, 0));
    assert!(errors[0].as_str().unwrap().contains("revoked"), "{errors}");
    s.deliver(&signed(&a)).await;
    let (now, _, then, verified) = s.seen().await;
    assert_eq!((now.as_str(), then.as_str(), verified), (FAILED, FAILED, 0));
    a.publish(&[], &[]);
    s.deliver(&signed(&a)).await;
    let (now, errors, then, verified) = s.seen().await;
    assert_eq!((now.as_str(), errors, then.as_str(), verified), (VERIFIED, Value::Null, VERIFIED, 1));

    // No list to be had: as before, unless one is required. Then nothing is
    // kept as the status at delivery, as it may yet be had.
    gone.publish(&[], &[]);
    crate::revocation::preload(&gone.address(), vec![]);
    let before = s.recorded().await;
    s.settings(true, true).await;
    s.deliver(&signed(&gone)).await;
    let (now, errors, then, _) = s.seen().await;
    assert_eq!((now.as_str(), then.as_str()), (FAILED, FAILED));
    assert!(errors[0].as_str().unwrap().contains("couldn't be checked"), "{errors}");
    assert_eq!(s.recorded().await, before);
    s.settings(true, false).await;
    let (now, _, then, _) = s.seen().await;
    assert_eq!((now.as_str(), then.as_str()), (VERIFIED, VERIFIED));
    assert_eq!(s.recorded().await, before + 1);

    // No list named: asked about by OCSP, where that's on too.
    use crate::ocsp::tests::{params, say, times_asked, GOOD, REVOKED};
    asked.publish(&[], &[]);
    say(&asked, REVOKED);
    s.deliver(&signed_with(&asked, params(&asked))).await;
    assert_eq!(s.seen().await.0, VERIFIED);
    s.settings(true, true).await;
    let (now, errors, ..) = s.seen().await;
    assert_eq!(now, FAILED);
    assert!(errors[0].as_str().unwrap().contains("doesn't say where"), "{errors}");
    s.ocsp(false, true).await;
    assert_eq!(s.seen().await.0, VERIFIED);
    assert_eq!(times_asked(&asked), 0, "asked though it's off");
    s.ocsp(true, true).await;
    let (now, errors, then, _) = s.seen().await;
    assert_eq!((now.as_str(), then.as_str()), (FAILED, VERIFIED));
    assert!(errors[0].as_str().unwrap().contains("revoked"), "{errors}");
    assert_eq!(times_asked(&asked), 1);
    say(&asked, GOOD);
    s.deliver(&signed_with(&asked, params(&asked))).await;
    let (now, errors, then, _) = s.seen().await;
    assert_eq!((now.as_str(), errors, then.as_str()), (VERIFIED, Value::Null, VERIFIED));
}
