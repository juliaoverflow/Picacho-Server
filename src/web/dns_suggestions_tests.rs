use super::*;

#[test]
fn authorities_are_known_by_their_acme_directory() {
    for (url, ca) in [
        ("https://acme-v02.api.letsencrypt.org/directory", Some("letsencrypt.org")),
        ("https://dv.acme-v02.api.pki.goog/directory", Some("pki.goog")),
        ("https://acme.zerossl.com/v2/DV90", Some("sectigo.com")),
        ("https://letsencrypt.org.evil.test/directory", None),
        ("https://notletsencrypt.org/directory", None),
        ("https://ca.internal/acme/directory", None),
        ("not a url", None),
    ] {
        assert_eq!(acme_issuer(url), ca, "{url}");
    }
}

fn certificate(org: Option<&str>) -> Vec<u8> {
    use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair};
    let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
    if let Some(o) = org {
        p.distinguished_name.push(DnType::OrganizationName, o);
    }
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let issuer = CertifiedIssuer::self_signed(p, KeyPair::generate().unwrap()).unwrap();
    let mut leaf = CertificateParams::new(vec!["mx.example.test".into()]).unwrap();
    leaf.distinguished_name.push(DnType::CommonName, "mx.example.test");
    leaf.signed_by(&KeyPair::generate().unwrap(), &issuer).unwrap().der().to_vec()
}

#[test]
fn authorities_are_known_by_their_certificates() {
    assert_eq!(certificate_issuer(&certificate(Some("Let's Encrypt"))), Some("letsencrypt.org"));
    assert_eq!(certificate_issuer(&certificate(Some("DigiCert Inc"))), Some("digicert.com"));
    assert_eq!(certificate_issuer(&certificate(Some("SSL Corporation"))), Some("ssl.com"));
    assert_eq!(certificate_issuer(&certificate(Some("Example Internal CA"))), None);
    assert_eq!(certificate_issuer(&certificate(None)), None);
    assert_eq!(certificate_issuer(b"junk"), None);
    let mut own = rcgen::CertificateParams::new(vec!["mx.example.test".into()]).unwrap();
    own.distinguished_name.push(rcgen::DnType::OrganizationName, "Let's Encrypt");
    let own = own.self_signed(&rcgen::KeyPair::generate().unwrap()).unwrap();
    assert_eq!(certificate_issuer(own.der()), None, "self-signed");
}

#[test]
fn keys_are_where_rfc_7929_and_the_app_look() {
    // RFC 7929 §3's example, and the app's `hashed_name` test.
    assert_eq!(openpgpkey_name("hugh", "example.com"), "c93f1e400f26708f98cb19d936620da35eec8f72e57f9eec01c1afd6._openpgpkey.example.com");
}
