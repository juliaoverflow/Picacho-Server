//! Unit tests for src/acme.rs: the move to P-384 keys without breaking DANE.
use super::*;
use sha2::Digest;

fn ee(spki: &[u8]) -> dane::Tlsa {
    dane::Tlsa { usage: 3, selector: 1, matching: 1, data: sha2::Sha256::digest(spki).to_vec() }
}

#[test]
fn new_keys_are_p384_and_their_spki_is_the_certificates() {
    let k = rcgen::KeyPair::generate_for(KEY_ALG).unwrap();
    assert!(is_current_kind(&k));
    assert!(!is_current_kind(&rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap()));
    // The record suggested for a key before it has a certificate is the one
    // its certificate will match.
    let cert = rcgen::CertificateParams::new(vec!["mx.example.test".into()]).unwrap().self_signed(&k).unwrap();
    let t = ee(&k.subject_public_key_info());
    assert!(dane::matches(&t, cert.der()));
    assert!(dane::matches_spki(&t, &k.subject_public_key_info()));
    assert_eq!(crate::tls::key_kind(cert.der()), Some(crate::tls::KeyKind::Ec("P-384")));
}

#[test]
fn the_key_changes_only_when_dns_allows() {
    let (cur, next) = (b"current-spki".to_vec(), b"next-spki".to_vec());
    // No DANE, or records that don't pin this key: change now.
    assert_eq!(rollover_decision(&[], &cur, &next), Rollover::Now);
    assert_eq!(rollover_decision(&[ee(b"someone-else")], &cur, &next), Rollover::Now);
    // A trust-anchor record or one on the whole certificate doesn't pin the key.
    let ta = dane::Tlsa { usage: 2, ..ee(&cur) };
    let full = dane::Tlsa { selector: 0, ..ee(&cur) };
    assert_eq!(rollover_decision(&[ta, full], &cur, &next), Rollover::Now);
    // Pinned: wait for the next key's record, then for it to spread.
    assert_eq!(rollover_decision(&[ee(&cur)], &cur, &next), Rollover::Wait);
    assert_eq!(rollover_decision(&[ee(&cur), ee(&next)], &cur, &next), Rollover::Published);
    let sha512 = dane::Tlsa { matching: 2, data: sha2::Sha512::digest(&next).to_vec(), ..ee(&next) };
    assert_eq!(rollover_decision(&[ee(&cur), sha512], &cur, &next), Rollover::Published);
}
