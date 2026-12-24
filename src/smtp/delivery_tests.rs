use super::*;
use crate::bimi::tests::{authenticator, fake_dns};
use crate::state::AppState;
use mail_auth::{AuthenticatedMessage, DkimResult};
use std::collections::HashMap;

const MESSAGE: &str = "From: Bob <bob@example.test>\r\nTo: amy@elsewhere.test\r\nSubject: Hi\r\nMessage-ID: <1@example.test>\r\n\r\nHello\r\n";

/// A server for example.test with both keys, and an admin for abuse@.
async fn server(cnsa: bool) -> (State, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = crate::config::Config { hostname: Some("mx.example.test".into()), ..Default::default() };
    cfg.storage.data_dir = dir.path().to_path_buf();
    cfg.crypto.cnsa = cnsa;
    let state = AppState::new(cfg).await.unwrap();
    let id = state.db.create_domain("example.test", "local", "").await.unwrap();
    state.db.create_account("bob@example.test", id, "!", "Bob", "admin", 0).await.unwrap();
    let mut d = state.db.get_domain(id).await.unwrap().unwrap();
    (d.dkim_private, d.dkim_public) = generate_dkim(2048).unwrap();
    d.dkim_selector = "r".into();
    (d.dkim_ed25519_private, d.dkim_ed25519_public) = generate_dkim_ed25519().unwrap();
    d.dkim_ed25519_selector = "e".into();
    state.db.update_domain(&d).await.unwrap();
    (state, dir)
}

async fn sign(state: &State, message: &str) -> String {
    String::from_utf8(dkim_sign(state, "example.test", message.as_bytes().to_vec()).await).unwrap()
}

/// The selectors of the signatures on `message`, each checked against the
/// domain's published keys, with the names they cover.
async fn verified(state: &State, message: &str) -> Vec<(String, Vec<String>)> {
    let d = state.db.domain_by_name("example.test").await.unwrap().unwrap();
    let zone = HashMap::from([
        ("r._domainkey.example.test".to_string(), vec![format!("v=DKIM1; k=rsa; p={}", published_rsa_key(&d.dkim_public))]),
        ("e._domainkey.example.test".to_string(), vec![format!("v=DKIM1; k=ed25519; p={}", d.dkim_ed25519_public)]),
    ]);
    let auth = authenticator(fake_dns(zone).await);
    let msg = AuthenticatedMessage::parse(message.as_bytes()).unwrap();
    let out = auth.verify_dkim(&msg).await;
    out.iter()
        .map(|o| {
            assert_eq!(o.result(), &DkimResult::Pass, "{message}");
            let s = o.signature().unwrap();
            assert_eq!(s.d, "example.test");
            (s.s.clone(), s.h.iter().map(|h| h.to_ascii_lowercase()).collect())
        })
        .collect()
}

async fn set(state: &State, change: impl FnOnce(&mut crate::settings::LiveSettings)) {
    let mut s = (*state.settings()).clone();
    change(&mut s);
    state.save_settings(s).await.unwrap();
}

#[test]
fn rsa_keys_are_published_as_subject_public_key_infos() {
    use base64::Engine;
    use x509_parser::prelude::FromDer;
    let b = base64::engine::general_purpose::STANDARD;
    for bits in [2048, 3072] {
        let (_, bare) = generate_dkim(bits).unwrap();
        let published = published_rsa_key(&bare);
        let der = b.decode(&published).unwrap();
        let (rest, key) = x509_parser::x509::SubjectPublicKeyInfo::from_der(&der).unwrap();
        assert!(rest.is_empty() && matches!(key.parsed(), Ok(x509_parser::public_key::PublicKey::RSA(k)) if k.key_size() == bits), "{published}");
        assert_eq!(key.subject_public_key.data.as_ref(), b.decode(&bare).unwrap());
        assert_eq!(published_rsa_key(&published), published);
    }
    assert_eq!(published_rsa_key("kept!"), "kept!", "not a key");
}

#[tokio::test]
async fn both_keys_sign_and_verify() {
    let (state, _dir) = server(false).await;
    let signed = sign(&state, MESSAGE).await;
    let found = verified(&state, &signed).await;
    assert_eq!(found.iter().map(|f| f.0.as_str()).collect::<Vec<_>>(), ["r", "e"]);
    assert!(signed.contains("a=ed25519-sha256") && signed.contains("a=rsa-sha256"), "{signed}");
    assert!(signed.ends_with(MESSAGE), "{signed}");
    for (_, h) in found {
        assert!(h.contains(&"reply-to".to_string()), "absent names stay signed: {h:?}");
    }
}

#[tokio::test]
async fn a_broken_key_leaves_the_other_signing() {
    let (state, _dir) = server(false).await;
    let good = state.db.domain_by_name("example.test").await.unwrap().unwrap();
    for bad in ["not base64!", "AAAA"] {
        let mut d = good.clone();
        d.dkim_private = bad.into();
        state.db.update_domain(&d).await.unwrap();
        assert_eq!(verified(&state, &sign(&state, MESSAGE).await).await.iter().map(|f| f.0.as_str()).collect::<Vec<_>>(), ["e"]);
        let mut d = good.clone();
        d.dkim_ed25519_private = bad.into();
        state.db.update_domain(&d).await.unwrap();
        assert_eq!(verified(&state, &sign(&state, MESSAGE).await).await.iter().map(|f| f.0.as_str()).collect::<Vec<_>>(), ["r"]);
        // Neither: sent as it is, without an address nothing vouches for.
        d.dkim_private = bad.into();
        state.db.update_domain(&d).await.unwrap();
        assert_eq!(sign(&state, MESSAGE).await, MESSAGE);
    }
}

#[tokio::test]
async fn cnsa_signs_with_rsa_only() {
    let (state, _dir) = server(true).await;
    assert_eq!(verified(&state, &sign(&state, MESSAGE).await).await.len(), 1);
    let mut d = state.db.domain_by_name("example.test").await.unwrap().unwrap();
    d.dkim_private.clear();
    state.db.update_domain(&d).await.unwrap();
    assert_eq!(sign(&state, MESSAGE).await, MESSAGE);
}

#[tokio::test]
async fn unsubscribe_fields_are_signed_when_present_only() {
    let (state, _dir) = server(false).await;
    let plain = sign(&state, MESSAGE).await;
    for (_, h) in verified(&state, &plain).await {
        assert!(!h.iter().any(|n| n.starts_with("list-") || n == "cfbl-feedback-id"), "{h:?}");
    }
    // A mailing list's fields don't break the signature...
    verified(&state, &format!("List-Unsubscribe: <https://list.test/u>\r\nList-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n{plain}")).await;
    // ...and the sender's are covered.
    let with = format!("list-unsubscribe: <https://example.test/u>\r\nList-Unsubscribe-Post: List-Unsubscribe=One-Click\r\nCFBL-Feedback-ID: 1:2\r\n{MESSAGE}");
    let found = verified(&state, &sign(&state, &with).await).await;
    assert_eq!(found.len(), 2);
    for (_, h) in found {
        for name in ["list-unsubscribe", "list-unsubscribe-post", "cfbl-feedback-id", "cfbl-address"] {
            assert_eq!(h.iter().filter(|n| *n == name).count(), 1, "{name}: {h:?}");
        }
    }
}

#[tokio::test]
async fn complaints_go_to_an_address_that_takes_them() {
    let (state, _dir) = server(false).await;
    let field = "CFBL-Address: abuse@example.test; report=arf\r\n";
    let signed = sign(&state, MESSAGE).await;
    assert_eq!(signed.matches("\r\nCFBL-Address:").count(), 1, "{signed}");
    assert!(signed.contains(&format!("\r\n{field}From:")), "{signed}");
    assert!(verified(&state, &signed).await.iter().all(|(_, h)| h.contains(&"cfbl-address".into())));

    // The sender's own is kept, and signed.
    let own = sign(&state, &format!("CFBL-Address: fbl@example.test\r\n{MESSAGE}")).await;
    assert_eq!(own.matches("\r\nCFBL-Address:").count(), 1, "{own}");
    assert!(verified(&state, &own).await.iter().all(|(_, h)| h.contains(&"cfbl-address".into())));

    // Not for another From domain, several authors, or without anything a
    // report could name the message by.
    for m in [
        MESSAGE.replace("bob@example.test", "bob@sub.example.test"),
        MESSAGE.replace("bob@example.test>", "bob@example.test>, <cy@example.test>"),
        MESSAGE.replace("From:", "From: <cy@elsewhere.test>\r\nFrom:"),
        MESSAGE.replace("Message-ID", "X-Other"),
    ] {
        let signed = sign(&state, &m).await;
        assert!(signed.starts_with("DKIM-Signature:") && !signed.contains("CFBL-Address:"), "{signed}");
    }

    // Not an address that bounces.
    set(&state, |s| s.delivery.cfbl_local_part = "complaints".into()).await;
    assert!(!sign(&state, MESSAGE).await.contains("CFBL-Address:"));
    state.db.create_alias("complaints@example.test", "bob@example.test").await.unwrap();
    assert!(sign(&state, MESSAGE).await.contains("CFBL-Address: complaints@example.test; report=arf\r\n"));
    set(&state, |s| s.delivery.cfbl_local_part = String::new()).await;
    assert!(!sign(&state, MESSAGE).await.contains("CFBL-Address:"));

    // Relayed domains' mail is accepted unseen.
    set(&state, |s| s.delivery.cfbl_local_part = "abuse".into()).await;
    let mut d = state.db.domain_by_name("example.test").await.unwrap().unwrap();
    d.mode = "relay".into();
    state.db.update_domain(&d).await.unwrap();
    assert!(!sign(&state, MESSAGE).await.contains("CFBL-Address:"));
}

#[test]
fn the_complaint_address_is_a_plain_local_part() {
    let check = |v: &str| {
        let mut s = crate::settings::LiveSettings::default();
        s.delivery.cfbl_local_part = v.into();
        s.validate().is_ok()
    };
    for good in ["", "abuse", "fbl.reports", "abuse+cfbl"] {
        assert!(check(good), "{good}");
    }
    for bad in ["abuse@example.test", "a b", "a\r\nBcc: x", ".a", "a..b", "a;b", "ü", &"a".repeat(65)] {
        assert!(!check(bad), "{bad}");
    }
    // Settings stored before there was one.
    let old: crate::settings::LiveSettings = serde_json::from_str(r#"{"delivery":{"dkim_sign":false}}"#).unwrap();
    assert_eq!(old.delivery.cfbl_local_part, "abuse");
}
