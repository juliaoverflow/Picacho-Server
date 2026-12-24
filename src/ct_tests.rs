//! Live mark certificates (tests/fixtures/bimi), and ones made here with a
//! log of their own for the refusals.
use super::*;
use rcgen::{Certificate, CertificateParams, CustomExtension, Issuer, KeyPair, PublicKeyData, SigningKey, PKCS_ECDSA_P256_SHA256};

const NOW: u64 = 1_796_083_200;

/// A log, and what it signs with.
pub(crate) struct TestLog(KeyPair);

impl TestLog {
    pub(crate) fn new() -> TestLog {
        TestLog(KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap())
    }

    pub(crate) fn known(&self) -> Log {
        Log::new(self.0.subject_public_key_info().into())
    }

    /// An SCT for a certificate without any (RFC 6962 §3.2).
    fn sct(&self, cert: &[u8], issuer: &[u8], at: u64) -> Vec<u8> {
        let tbs = children(&ber(cert).unwrap().0)[0].raw;
        let mut signed = vec![0, 0];
        signed.extend((at * 1000).to_be_bytes());
        signed.extend([0, 1]);
        signed.extend(digest(&SHA256, issuer).as_ref());
        signed.extend(&(tbs.len() as u32).to_be_bytes()[1..]);
        signed.extend(tbs);
        signed.extend([0, 0]);
        let signature = self.0.sign(&signed).unwrap();
        let mut sct = vec![0];
        sct.extend(self.known().id);
        sct.extend((at * 1000).to_be_bytes());
        sct.extend([0, 0, 4, 3]);
        sct.extend((signature.len() as u16).to_be_bytes());
        sct.extend(signature);
        sct
    }

    /// The certificate `p` describes, with this log's proof from `at` in it.
    pub(crate) fn issue(&self, mut p: CertificateParams, issuer: &Issuer<'_, impl SigningKey>, issuer_key: &[u8], at: u64) -> Certificate {
        let key = KeyPair::generate().unwrap();
        let sct = self.sct(p.signed_by(&key, issuer).unwrap().der(), issuer_key, at);
        p.custom_extensions.push(list(&[sct]));
        p.signed_by(&key, issuer).unwrap()
    }
}

fn list(scts: &[Vec<u8>]) -> CustomExtension {
    let prefixed = |b: &[u8]| [&(b.len() as u16).to_be_bytes(), b].concat();
    let all: Vec<u8> = scts.iter().flat_map(|s| prefixed(s)).collect();
    CustomExtension::from_oid_content(&[1, 3, 6, 1, 4, 1, 11129, 2, 4, 2], der(4, &[&prefixed(&all)]))
}

/// A live chain's certificate, and its issuer's key.
fn live(pem: &[u8]) -> (CertificateDer<'static>, SubjectPublicKeyInfoDer<'static>) {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(pem).map(Result::unwrap).collect();
    let issuer = webpki::anchor_from_trusted_cert(&certs[1]).map(|a| webpki::spki_for_anchor(&a)).unwrap();
    (certs[0].clone(), issuer)
}

#[test]
fn the_logs_are_loaded() {
    let ids: Vec<String> = logs().iter().map(|l| hex::encode(&l.id)).collect();
    assert_eq!(ids, ["555953ae309600806cd2eb5208a6c99e931828ac1056b4421c5536154c5f75ac"]);
}

#[test]
fn live_mark_certificates_are_logged() {
    let digicert = live(include_bytes!("../tests/fixtures/bimi/paypal-vmc.pem"));
    let sslcom = live(include_bytes!("../tests/fixtures/bimi/sslcom-cmc.pem"));
    for (cert, issuer) in [&digicert, &sslcom] {
        assert!(proven(cert, issuer, logs(), NOW));
        assert!(!proven(cert, issuer, &[], NOW), "no log known");
        assert!(!proven(cert, issuer, &[TestLog::new().known()], NOW), "another log");
        assert!(!proven(cert, issuer, logs(), 1_600_000_000), "from the future");
    }
    assert!(!proven(&digicert.0, &sslcom.1, logs(), NOW), "another authority's");
    // Any change to what was logged, the signature or the log's name.
    let (cert, issuer) = &digicert;
    let tbs = children(&ber(cert).unwrap().0)[0].raw.len();
    for i in (0..tbs + 4).step_by(7) {
        let mut changed = cert.to_vec();
        changed[i] ^= 1;
        assert!(!proven(&changed.into(), issuer, logs(), NOW), "changed at {i}");
    }
    for n in (0..cert.len()).step_by(97) {
        assert!(!proven(&cert[..n].to_vec().into(), issuer, logs(), NOW), "cut at {n}");
    }
}

#[test]
fn one_good_proof_is_enough_and_none_is_not() {
    let (log, other) = (TestLog::new(), TestLog::new());
    let ca = KeyPair::generate().unwrap();
    let spki: SubjectPublicKeyInfoDer<'static> = ca.subject_public_key_info().into();
    let issuer = Issuer::new(CertificateParams::default(), ca);
    let key = KeyPair::generate().unwrap();
    let issue = |scts: Option<&[Vec<u8>]>| {
        let mut p = CertificateParams::new(vec!["example.com".to_string()]).unwrap();
        p.serial_number = Some(1u64.into());
        p.custom_extensions = scts.map(list).into_iter().collect();
        p.signed_by(&key, &issuer).unwrap().der().clone()
    };
    let bare = issue(None);
    let known = [log.known()];
    let check = |scts: &[Vec<u8>]| proven(&issue(Some(scts)), &spki, &known, NOW);
    let good = log.sct(&bare, &spki, NOW - 5);
    let unknown = other.sct(&bare, &spki, NOW - 5);
    let mut broken = good.clone();
    *broken.last_mut().unwrap() ^= 1;
    assert!(!proven(&bare, &spki, &known, NOW));
    assert!(check(std::slice::from_ref(&good)));
    assert!(check(&[unknown.clone(), broken.clone(), good.clone()]));
    assert!(!check(&[unknown]));
    assert!(!check(&[]));
    assert!(!check(&[log.sct(&bare, &spki, NOW + 5)]), "from the future");
    assert!(!check(&[log.sct(&bare, b"another issuer", NOW - 5)]));
    assert!(!check(&[log.sct(&issue(Some(&[])), &spki, NOW - 5)]), "for another certificate");
    for (i, b) in [(0, 1), (43, 2), (44, 1)] {
        let mut s = good.clone();
        s[i] = b;
        assert!(!check(&[s]), "another version, hash or key kind");
    }
    let mut many = vec![broken; MAX_SCTS];
    many.push(good);
    assert!(!check(&many), "after too many");
}
