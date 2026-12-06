//! Unit tests for src/client_cert.rs (the listeners are exercised in
//! tests/client_certificates.rs).
use super::*;
use base64::Engine;
use rcgen::{BasicConstraints, CertificateParams, CertificateRevocationListParams, CertifiedIssuer, IsCa, KeyIdMethod, KeyPair, KeyUsagePurpose, RevokedCertParams, SanType, SerialNumber};

struct Pki {
    issuer: CertifiedIssuer<'static, KeyPair>,
}

impl Pki {
    fn new() -> Self {
        let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
        p.distinguished_name.push(rcgen::DnType::CommonName, "Unit CA");
        p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign, KeyUsagePurpose::DigitalSignature];
        Self { issuer: CertifiedIssuer::self_signed(p, KeyPair::generate().unwrap()).unwrap() }
    }

    fn leaf(&self, serial: u64) -> rcgen::Certificate {
        let key = KeyPair::generate().unwrap();
        let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
        p.serial_number = Some(SerialNumber::from(serial));
        p.subject_alt_names = vec![SanType::Rfc822Name("bob@example.test".try_into().unwrap())];
        p.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
        p.signed_by(&key, &self.issuer).unwrap()
    }

    fn crl(&self, revoked: &[u64]) -> rcgen::CertificateRevocationList {
        self.crl_until(revoked, 2099)
    }

    fn crl_until(&self, revoked: &[u64], year: i32) -> rcgen::CertificateRevocationList {
        CertificateRevocationListParams {
            this_update: rcgen::date_time_ymd(2020, 1, 1),
            next_update: rcgen::date_time_ymd(year, 1, 1),
            crl_number: SerialNumber::from(1u64),
            issuing_distribution_point: None,
            revoked_certs: revoked
                .iter()
                .map(|s| RevokedCertParams { serial_number: SerialNumber::from(*s), revocation_time: rcgen::date_time_ymd(2025, 1, 1), reason_code: None, invalidity_date: None })
                .collect(),
            key_identifier_method: KeyIdMethod::Sha256,
        }
        .signed_by(&self.issuer)
        .unwrap()
    }

    fn verifier(&self, dir: &Path, crls: &[String], required: bool) -> Arc<ClientVerifier> {
        let ca = dir.join("ca.pem");
        std::fs::write(&ca, self.issuer.pem()).unwrap();
        let cfg = TlsConfig { client_crl: crls.to_vec(), client_crl_required: required, ..Default::default() };
        ClientVerifier::load(&cfg, &ca, dir.join("cache")).unwrap()
    }
}

fn der(c: &rcgen::Certificate) -> Vec<CertificateDer<'static>> {
    vec![c.der().clone()]
}

#[test]
fn crls_parse_as_pem_or_der_and_garbage_is_refused() {
    let pki = Pki::new();
    let crl = pki.crl(&[7]);
    assert_eq!(parse_crls(crl.pem().unwrap().as_bytes()).unwrap().len(), 1);
    assert_eq!(parse_crls(crl.der()).unwrap().len(), 1);
    let two = format!("{}{}", crl.pem().unwrap(), pki.crl(&[]).pem().unwrap());
    assert_eq!(parse_crls(two.as_bytes()).unwrap().len(), 2);
    assert!(parse_crls(b"not a crl").is_err());
    assert!(parse_crls(b"-----BEGIN X509 CRL-----\nAAAA\n-----END X509 CRL-----\n").is_err());
    assert!(parse_crls(b"").is_err());
}

#[test]
fn revoked_certificates_fail_verification() {
    let pki = Pki::new();
    let dir = tempfile::tempdir().unwrap();
    let crl = dir.path().join("ca.crl");
    std::fs::write(&crl, pki.crl(&[7]).pem().unwrap()).unwrap();
    let v = pki.verifier(dir.path(), &[crl.display().to_string()], false);
    assert!(v.verify_chain(&der(&pki.leaf(6))));
    assert!(!v.verify_chain(&der(&pki.leaf(7))));
    assert!(!v.verify_chain(&[]));
    assert!(v.stale_sources().is_empty());
}

#[test]
fn changed_crl_files_are_reloaded() {
    let pki = Pki::new();
    let dir = tempfile::tempdir().unwrap();
    let crl = dir.path().join("ca.crl");
    std::fs::write(&crl, pki.crl(&[]).der()).unwrap();
    let v = pki.verifier(dir.path(), &[crl.display().to_string()], false);
    let leaf = pki.leaf(9);
    assert!(v.verify_chain(&der(&leaf)));
    // Unchanged: nothing happens.
    assert_eq!(v.reload_files(), (vec![], vec![]));
    std::fs::write(&crl, pki.crl(&[9]).der()).unwrap();
    let later = SystemTime::now() + Duration::from_secs(5);
    std::fs::File::options().write(true).open(&crl).unwrap().set_modified(later).unwrap();
    let (done, failed) = v.reload_files();
    assert_eq!(done.len(), 1, "{failed:?}");
    assert!(!v.verify_chain(&der(&leaf)));
    // A broken file keeps the CRLs it had.
    std::fs::write(&crl, b"garbage").unwrap();
    std::fs::File::options().write(true).open(&crl).unwrap().set_modified(later + Duration::from_secs(5)).unwrap();
    let (done, failed) = v.reload_files();
    assert!(done.is_empty() && failed.len() == 1, "{failed:?}");
    assert!(!v.verify_chain(&der(&leaf)));
    // And isn't retried until it changes again.
    assert_eq!(v.reload_files(), (vec![], vec![]));
}

#[test]
fn required_crls_refuse_certificates_from_cas_without_one() {
    let pki = Pki::new();
    let dir = tempfile::tempdir().unwrap();
    // A URL never fetched yet: no CRL for this CA.
    let v = pki.verifier(dir.path(), &["http://127.0.0.1:9/ca.crl".into()], true);
    assert!(!v.verify_chain(&der(&pki.leaf(1))));
    let v = pki.verifier(dir.path(), &["http://127.0.0.1:9/ca.crl".into()], false);
    assert!(v.verify_chain(&der(&pki.leaf(1))));
    // A downloaded CRL kept from an earlier run is used at once.
    std::fs::create_dir_all(dir.path().join("cache")).unwrap();
    std::fs::write(cache_file(&dir.path().join("cache"), "http://127.0.0.1:9/ca.crl"), pki.crl(&[1]).der()).unwrap();
    let v = pki.verifier(dir.path(), &["http://127.0.0.1:9/ca.crl".into()], true);
    assert!(!v.verify_chain(&der(&pki.leaf(1))));
    assert!(v.verify_chain(&der(&pki.leaf(2))));
}

#[test]
fn stale_crls_are_reported_and_refused_only_when_required() {
    let pki = Pki::new();
    let dir = tempfile::tempdir().unwrap();
    let crl = dir.path().join("old.crl");
    std::fs::write(&crl, pki.crl_until(&[], 2021).der()).unwrap();
    let name = crl.display().to_string();
    let v = pki.verifier(dir.path(), std::slice::from_ref(&name), false);
    assert_eq!(v.stale_sources(), vec![name.clone()]);
    assert!(v.verify_chain(&der(&pki.leaf(4))));
    let v = pki.verifier(dir.path(), &[name], true);
    assert!(!v.verify_chain(&der(&pki.leaf(4))));
}

#[test]
fn unreadable_crl_files_fail_at_startup() {
    let pki = Pki::new();
    let dir = tempfile::tempdir().unwrap();
    let ca = dir.path().join("ca.pem");
    std::fs::write(&ca, pki.issuer.pem()).unwrap();
    let cfg = TlsConfig { client_crl: vec![dir.path().join("missing.crl").display().to_string()], ..Default::default() };
    assert!(ClientVerifier::load(&cfg, &ca, dir.path().into()).is_err());
}

// ------------------------------------------------------------------ headers

fn pem_of(c: &rcgen::Certificate) -> String {
    c.pem()
}

fn escape(s: &str) -> String {
    s.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect()
}

#[test]
fn forwarded_certificates_in_each_proxys_format() {
    let pki = Pki::new();
    let leaf = pki.leaf(3);
    let want = vec![leaf.der().to_vec()];
    let pem = pem_of(&leaf);
    // nginx $ssl_client_escaped_cert.
    assert_eq!(forwarded_chain(escape(&pem).as_bytes()), Some(want.clone()));
    // PEM with its line breaks made spaces or tabs (Apache, old nginx).
    assert_eq!(forwarded_chain(pem.replace('\n', " ").as_bytes()), Some(want.clone()));
    assert_eq!(forwarded_chain(pem.replace('\n', "\n\t").trim_end().as_bytes()), Some(want.clone()));
    // Base64 DER (HAProxy), comma separated chains (Traefik).
    let b64 = base64::engine::general_purpose::STANDARD.encode(leaf.der());
    assert_eq!(forwarded_chain(b64.as_bytes()), Some(want.clone()));
    let ca64 = base64::engine::general_purpose::STANDARD.encode(pki.issuer.der());
    assert_eq!(forwarded_chain(escape(&format!("{b64},{ca64}")).as_bytes()).unwrap().len(), 2);
    // Envoy XFCC, one element.
    let x = format!("By=spiffe://proxy;Hash=abc;Cert=\"{}\";Subject=\"CN=client,O=\\\"x\\\"\";URI=", escape(&pem));
    assert_eq!(forwarded_chain(x.as_bytes()), Some(want.clone()));
    let chain = format!("{pem}{}", pki.issuer.pem());
    let x = format!("Hash=abc;Cert={};Chain=\"{}\"", escape(&pem), escape(&chain));
    assert_eq!(forwarded_chain(x.as_bytes()).unwrap().len(), 2);
}

#[test]
fn forwarded_headers_that_cant_be_taken() {
    let pki = Pki::new();
    let pem = pem_of(&pki.leaf(3));
    for v in ["", "  ", "(null)", "-", "%zz", "not base64!", "-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----", "-----BEGIN CERTIFICATE-----\nAAAA"] {
        assert_eq!(forwarded_chain(v.as_bytes()), None, "{v:?}");
    }
    // XFCC with several elements (proxies in between) or unbalanced quotes.
    let one = format!("Hash=a;Cert=\"{}\"", escape(&pem));
    assert_eq!(forwarded_chain(format!("{one},{one}").as_bytes()), None);
    assert_eq!(forwarded_chain(format!("Hash=a;Cert=\"{}", escape(&pem)).as_bytes()), None);
    // XFCC without a certificate.
    assert_eq!(forwarded_chain(b"Hash=abc;Subject=\"CN=x\""), None);
    // Too big, too many certificates, not UTF-8.
    assert_eq!(forwarded_chain(&vec![b'A'; MAX_HEADER + 4]), None);
    assert_eq!(forwarded_chain(pem.repeat(MAX_CHAIN + 1).as_bytes()), None);
    assert_eq!(forwarded_chain(b"\xff\xfe"), None);
}
