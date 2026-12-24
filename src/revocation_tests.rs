use super::*;
use rcgen::{
    BasicConstraints, CertificateParams, CertificateRevocationListParams, CertifiedIssuer, CrlDistributionPoint, CrlIssuingDistributionPoint, CrlScope, DnType, IsCa, KeyIdMethod, KeyPair, KeyUsagePurpose, RevokedCertParams,
    SerialNumber,
};

/// A root and an issuing authority under it. Each test names its own, so
/// that their addresses don't meet in the lists kept in memory.
pub(crate) struct Authority {
    pub root: CertifiedIssuer<'static, KeyPair>,
    pub issuing: CertifiedIssuer<'static, KeyPair>,
    name: &'static str,
}

pub(crate) const INTERMEDIATE: u64 = 7;
pub(crate) const LEAF: u64 = 42;

impl Authority {
    pub(crate) fn new(name: &'static str) -> Authority {
        Authority::issuing_with(name, |_| ())
    }

    /// With changes to the issuing authority's certificate.
    pub(crate) fn issuing_with(name: &'static str, change: impl FnOnce(&mut CertificateParams)) -> Authority {
        let ca = |what: &str| {
            let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
            p.distinguished_name.push(DnType::CommonName, format!("{name} {what}"));
            p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
            p
        };
        let root = CertifiedIssuer::self_signed(ca("root"), KeyPair::generate().unwrap()).unwrap();
        let mut p = ca("issuing");
        p.serial_number = Some(SerialNumber::from(INTERMEDIATE));
        p.crl_distribution_points = vec![CrlDistributionPoint { uris: vec![format!("http://{name}.example.com/root.crl")] }];
        change(&mut p);
        let issuing = CertifiedIssuer::signed_by(p, KeyPair::generate().unwrap(), &root).unwrap();
        Authority { root, issuing, name }
    }

    pub(crate) fn address(&self) -> String {
        format!("http://{}.example.com/issuing.crl", self.name)
    }

    /// A certificate's parameters, naming its list.
    pub(crate) fn params(&self) -> CertificateParams {
        let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
        p.distinguished_name.push(DnType::CommonName, "leaf");
        p.serial_number = Some(SerialNumber::from(LEAF));
        p.crl_distribution_points = vec![CrlDistributionPoint { uris: vec!["ldap://example.com/x".into(), self.address()] }];
        p
    }

    pub(crate) fn chain(&self, p: CertificateParams) -> Chain {
        let leaf = p.signed_by(&KeyPair::generate().unwrap(), &self.issuing).unwrap();
        let anchor = webpki::anchor_from_trusted_cert(self.root.der()).unwrap().to_owned();
        Chain { certs: vec![leaf.der().clone(), self.issuing.der().clone()], anchors: vec![anchor], at: crate::util::now() as u64 }
    }

    /// Has both authorities' lists in memory, revoking these.
    pub(crate) fn publish(&self, intermediates: &[u64], leaves: &[u64]) {
        preload(&format!("http://{}.example.com/root.crl", self.name), crl(&self.root, intermediates, 2099, None));
        preload(&self.address(), crl(&self.issuing, leaves, 2099, None));
    }

    /// The root's list, revoking nothing.
    pub(crate) fn root_list(&self) -> Vec<u8> {
        crl(&self.root, &[], 2099, None)
    }

    /// Has the root's list in memory, for the certificates that name `uri`,
    /// and of those for one kind only.
    pub(crate) fn publish_scoped(&self, revoked: &[u64], uri: &str, kind: Option<CrlScope>) {
        preload(&format!("http://{}.example.com/root.crl", self.name), scoped(&self.root, revoked, 2099, Some((uri, kind))));
    }
}

fn crl(by: &CertifiedIssuer<'static, KeyPair>, revoked: &[u64], until: i32, scope: Option<&str>) -> Vec<u8> {
    scoped(by, revoked, until, scope.map(|u| (u, None)))
}

fn scoped(by: &CertifiedIssuer<'static, KeyPair>, revoked: &[u64], until: i32, scope: Option<(&str, Option<CrlScope>)>) -> Vec<u8> {
    let day = rcgen::date_time_ymd(2025, 1, 1);
    CertificateRevocationListParams {
        this_update: day,
        next_update: rcgen::date_time_ymd(until, 1, 1),
        crl_number: SerialNumber::from(1u64),
        issuing_distribution_point: scope.map(|(u, scope)| CrlIssuingDistributionPoint { distribution_point: CrlDistributionPoint { uris: vec![u.into()] }, scope }),
        revoked_certs: revoked.iter().map(|s| RevokedCertParams { serial_number: SerialNumber::from(*s), revocation_time: day, reason_code: None, invalidity_date: None }).collect(),
        key_identifier_method: KeyIdMethod::Sha256,
    }
    .signed_by(by)
    .unwrap()
    .der()
    .to_vec()
}

#[tokio::test]
async fn a_revoked_certificate_anywhere_in_the_chain_is_found() {
    let a = Authority::new("found");
    a.publish(&[], &[1, 2]);
    assert_eq!(check(a.chain(a.params()), false).await, Status::Good);
    a.publish(&[], &[1, LEAF]);
    let chain = a.chain(a.params());
    assert_eq!(check(chain.clone(), false).await, Status::Revoked);
    a.publish(&[INTERMEDIATE], &[]);
    assert_eq!(check(a.chain(a.params()), false).await, Status::Revoked);
    // What was found is kept a while.
    assert_eq!(check(chain, false).await, Status::Revoked);
    // A trusted certificate itself: nothing to ask.
    assert_eq!(check(Chain::default(), false).await, Status::Good);
}

#[tokio::test]
async fn lists_that_prove_nothing_leave_it_unknown() {
    let a = Authority::new("unknown");
    let other = Authority::new("other");
    let status = |der: Vec<u8>| {
        a.publish(&[], &[]);
        preload(&a.address(), der);
        check(a.chain(a.params()), false)
    };
    assert_eq!(status(vec![]).await, Status::Unknown, "none");
    assert_eq!(status(b"<html>".to_vec()).await, Status::Unknown, "not a list");
    assert_eq!(status(crl(&a.issuing, &[LEAF], 2026, None)).await, Status::Unknown, "past its nextUpdate");
    assert_eq!(status(crl(&other.issuing, &[LEAF], 2099, None)).await, Status::Unknown, "another authority's");
    assert_eq!(status(crl(&a.issuing, &[], 2099, Some("http://example.com/other.crl"))).await, Status::Unknown, "for other certificates");
    assert_eq!(status(crl(&a.issuing, &[LEAF], 2099, Some(&a.address()))).await, Status::Revoked);
    // The right name, but another key.
    let forged = Authority::new("unknown");
    assert_eq!(status(crl(&forged.issuing, &[LEAF], 2099, None)).await, Status::Unknown, "forged");
    let mut broken = crl(&a.issuing, &[], 2099, None);
    *broken.last_mut().unwrap() ^= 1;
    assert_eq!(status(broken).await, Status::Unknown, "a broken signature");
}

#[tokio::test]
async fn trouble_with_one_list_hides_nothing_in_another() {
    let a = Authority::new("hidden");
    a.publish(&[], &[LEAF]);
    preload("http://hidden.example.com/root.crl", crl(&Authority::new("hidden").root, &[], 2099, None));
    assert_eq!(check(a.chain(a.params()), false).await, Status::Revoked);
    a.publish(&[INTERMEDIATE], &[]);
    preload(&a.address(), vec![]);
    assert_eq!(check(a.chain(a.params()), false).await, Status::Revoked);
}

#[tokio::test]
async fn certificates_that_name_no_list_or_have_expired() {
    let a = Authority::new("unlisted");
    a.publish(&[], &[]);
    for points in [vec![], vec!["ldap://example.com/x".to_string()], vec![format!("http://example.com/{}", "x".repeat(MAX_ADDRESS))]] {
        let mut p = a.params();
        p.crl_distribution_points = points.into_iter().map(|u| CrlDistributionPoint { uris: vec![u] }).collect();
        assert_eq!(check(a.chain(p), false).await, Status::Unlisted);
    }
    // Expired since it was used: lists may have dropped it, or still say it.
    let expired = || {
        let mut p = a.params();
        (p.not_before, p.not_after) = (rcgen::date_time_ymd(2024, 1, 1), rcgen::date_time_ymd(2025, 1, 1));
        Chain { at: 1_720_000_000, ..a.chain(p) }
    };
    assert_eq!(check(expired(), false).await, Status::Unknown);
    a.publish(&[], &[LEAF]);
    assert_eq!(check(expired(), false).await, Status::Revoked);
    // No path to the anchor: nothing it names is asked for.
    let mut stray = a.chain(a.params());
    stray.certs.truncate(1);
    assert_eq!(check(stray, false).await, Status::Unknown);
}

#[tokio::test]
async fn lists_come_from_the_public_internet_only() {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    for address in ["http://127.0.0.1/x.crl", "http://[::1]/x.crl", "http://10.0.0.1/x.crl", "http://localhost/x.crl", "ftp://example.com/x.crl", "file:///etc/passwd", "http://a:b@example.com/x.crl", "http://example.com:8080/x.crl"] {
        assert!(!address_ok(&url::Url::parse(address).unwrap()), "{address}");
        assert!(fetch(address).await.is_err());
    }
    assert!(address_ok(&url::Url::parse("http://crl.example.com:80/x.crl").unwrap()));
    // Names that resolve inside are refused by the resolver.
    assert!(fetch("http://localhost.localdomain./x.crl").await.is_err());
    assert!(fetch(&format!("http://localhost.localdomain.:{port}/x.crl")).await.is_err());
    assert!(tokio::time::timeout(Duration::from_millis(50), l.accept()).await.is_err(), "nothing connected");
}

#[tokio::test]
async fn an_address_that_failed_is_left_alone_and_memory_is_bounded() {
    let failed = "http://localhost.localdomain./once.crl";
    assert!(list(failed).await.is_none());
    let slot = slots().lock().get(failed).cloned().unwrap();
    let at = slot.lock().await.failed.unwrap();
    assert!(list(failed).await.is_none());
    assert_eq!(slot.lock().await.failed, Some(at), "not tried again yet");
    // Apart from the shared map, where other tests keep theirs.
    let a = Authority::new("bounded");
    let l = Arc::new(List::read(crl(&a.root, &[], 2099, None)).unwrap());
    assert!(l.current() && List::read(crl(&a.root, &[], 2026, None)).is_some_and(|l| !l.current()));
    let mut map = Slots::new();
    let start = Instant::now();
    for i in 0..MAX_LISTS + 20 {
        let slot = Slot { list: Some((l.clone(), start + Duration::from_secs(i as u64))), failed: None };
        map.insert(format!("{i}"), Arc::new(tokio::sync::Mutex::new(slot)));
    }
    let busy = map["0"].clone();
    let _busy = busy.lock().await;
    shrink(&mut map, MAX_KEPT);
    assert_eq!(map.len(), MAX_LISTS);
    assert!(map.contains_key("0") && !map.contains_key("1") && map.contains_key("21"), "the oldest go, but none in use");
    shrink(&mut map, l.der.len() * 10);
    assert_eq!(map.len(), 11);
}
