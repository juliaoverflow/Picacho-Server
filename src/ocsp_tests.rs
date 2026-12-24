//! Responses made here for the refusals, and OpenSSL's (tests/fixtures/ocsp-*.der,
//! from `openssl ocsp`) to agree with another implementation.
use super::*;
use crate::revocation::preload;
use crate::revocation::tests::{Authority, INTERMEDIATE, LEAF};
use rcgen::{CertificateParams, CrlScope, CustomExtension, DnType, ExtendedKeyUsagePurpose, KeyPair, KeyUsagePurpose, SerialNumber, SigningKey};

/// Responses by address, in place of a responder, and how often each was
/// asked.
type Canned = Mutex<HashMap<String, (Vec<u8>, usize)>>;

fn canned() -> &'static Canned {
    static CANNED: OnceLock<Canned> = OnceLock::new();
    CANNED.get_or_init(Default::default)
}

pub(super) fn prepared(address: &str) -> Option<Vec<u8>> {
    let mut map = canned().lock();
    let (r, asked) = map.get_mut(address)?;
    *asked += 1;
    Some(r.clone())
}

/// Has the authority's responder say this, forgetting what it said before.
pub(crate) fn say(a: &Authority, status: &[u8]) {
    let r = Reply { status: status.to_vec(), ..Reply::good() }.by_issuer(a);
    prepare(&address(a), r);
}

fn prepare(address: &str, response: Vec<u8>) {
    canned().lock().insert(address.to_string(), (response, 0));
    let r = responder(address);
    *r.try_lock().unwrap() = Responder::default();
}

pub(crate) fn times_asked(a: &Authority) -> usize {
    canned().lock().get(&address(a)).map_or(0, |(_, n)| *n)
}

pub(crate) const GOOD: &[u8] = &[0x80, 0];
/// RevokedInfo { 20260101000000Z }
pub(crate) const REVOKED: &[u8] = b"\xa1\x11\x18\x0f20260101000000Z";
const UNKNOWN: &[u8] = &[0x82, 0];

fn address(a: &Authority) -> String {
    a.address().replace("issuing.crl", "ocsp")
}

fn responder_at(address: &str) -> CustomExtension {
    let id = [6, 8, 0x2b, 6, 1, 5, 5, 7, 0x30, 1];
    CustomExtension::from_oid_content(&[1, 3, 6, 1, 5, 5, 7, 1, 1], der(0x30, &[&der(0x30, &[&id, &der(0x86, &[address.as_bytes()])])]))
}

/// A certificate's parameters, naming a responder and no list.
pub(crate) fn params(a: &Authority) -> CertificateParams {
    let mut p = a.params();
    p.crl_distribution_points.clear();
    p.custom_extensions = vec![responder_at(&address(a))];
    p
}

fn anchor(cert: &CertificateDer<'_>) -> TrustAnchor<'static> {
    webpki::anchor_from_trusted_cert(cert).unwrap().to_owned()
}

fn question(a: &Authority) -> Question {
    Question::of(&a.chain(params(a)).certs[0], anchor(a.issuing.der())).unwrap()
}

fn time(at: i64) -> Vec<u8> {
    let t = jiff::Timestamp::from_second(at).unwrap().strftime("%Y%m%d%H%M%SZ").to_string();
    der(0x18, &[t.as_bytes()])
}

fn critical(oid: &[u8]) -> Vec<u8> {
    der(0xa1, &[&der(0x30, &[&der(0x30, &[&der(6, &[oid]), &[1, 1, 0xff], &der(4, &[&[5, 0]])])])])
}

fn response(outcome: u8, data: &[u8], key: &KeyPair, certs: &[&CertificateDer<'_>]) -> Vec<u8> {
    let signature = der(3, &[&[0], &key.sign(data).unwrap()]);
    let ecdsa_sha384 = [0x30, 10, 6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 3];
    let certs: Vec<&[u8]> = certs.iter().map(|c| c.as_ref()).collect();
    let basic = der(0x30, &[data, &ecdsa_sha384, &signature, &der(0xa0, &[&der(0x30, &certs)])]);
    let id_basic = [6, 9, 0x2b, 6, 1, 5, 5, 7, 0x30, 1, 1];
    der(0x30, &[&[0x0a, 1, outcome], &der(0xa0, &[&der(0x30, &[&id_basic, &der(4, &[&basic])])])])
}

struct Reply {
    outcome: u8,
    status: Vec<u8>,
    serial: u64,
    this_update: i64,
    next_update: Option<i64>,
    single_extensions: Vec<u8>,
    extensions: Vec<u8>,
    copies: usize,
}

impl Reply {
    fn good() -> Reply {
        let now = crate::util::now();
        Reply { outcome: 0, status: GOOD.to_vec(), serial: LEAF, this_update: now - 60, next_update: Some(now + 86400), single_extensions: vec![], extensions: vec![], copies: 1 }
    }

    /// Signed by `key`, whose owner's name or key hash `id` is.
    fn signed(&self, about: &Authority, id: &[u8], key: &KeyPair, certs: &[&CertificateDer<'_>]) -> Vec<u8> {
        let mut q = question(about);
        q.serial = vec![self.serial as u8];
        let next = self.next_update.map(|t| der(0xa0, &[&time(t)])).unwrap_or_default();
        let single = der(0x30, &[&q.cert_id(), &self.status, &time(self.this_update), &next, &self.single_extensions]);
        let data = der(0x30, &[id, &time(crate::util::now()), &der(0x30, &[&single.repeat(self.copies)]), &self.extensions]);
        response(self.outcome, &data, key, certs)
    }

    fn by_issuer(&self, a: &Authority) -> Vec<u8> {
        self.signed(a, &by_name(a.issuing.der()), a.issuing.key(), &[])
    }

    fn by(&self, a: &Authority, responder: &(CertificateDer<'static>, KeyPair)) -> Vec<u8> {
        self.signed(a, &by_name(&responder.0), &responder.1, &[&responder.0])
    }
}

fn by_name(cert: &CertificateDer<'_>) -> Vec<u8> {
    let (_, c) = x509_parser::parse_x509_certificate(cert).unwrap();
    der(0xa1, &[c.subject().as_raw()])
}

fn by_key(cert: &CertificateDer<'_>) -> Vec<u8> {
    der(0xa2, &[&der(4, &[&key_hash(&EndEntityCert::try_from(cert).unwrap().subject_public_key_info()).unwrap()])])
}

/// A responder's certificate from `by`, changed by `change`.
fn delegated(by: &Authority, change: impl FnOnce(&mut CertificateParams)) -> (CertificateDer<'static>, KeyPair) {
    let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
    p.distinguished_name.push(DnType::CommonName, "responder");
    p.serial_number = Some(SerialNumber::from(RESPONDER));
    p.extended_key_usages = vec![ExtendedKeyUsagePurpose::OcspSigning];
    p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    p.custom_extensions = vec![CustomExtension::from_oid_content(&[1, 3, 6, 1, 5, 5, 7, 48, 1, 5], vec![5, 0])];
    change(&mut p);
    let key = KeyPair::generate().unwrap();
    (p.signed_by(&key, &by.issuing).unwrap().der().clone(), key)
}

const RESPONDER: u64 = 9;

#[test]
fn openssl_agrees() {
    let file = |n: &str| std::fs::read(format!("{}/tests/fixtures/ocsp-{n}.der", env!("CARGO_MANIFEST_DIR"))).unwrap();
    let (ca, leaf) = (CertificateDer::from(file("ca")), CertificateDer::from(file("leaf")));
    let q = Question::of(&leaf, anchor(&ca)).unwrap();
    assert_eq!(q.addresses, ["http://ocsp.example.com/"]);
    assert_eq!(q.request(), file("request"));
    let made = 1_798_084_596;
    for (name, status) in [("good", Status::Good), ("good-key", Status::Good), ("direct", Status::Good), ("revoked", Status::Revoked)] {
        let r = file(name);
        let a = q.read(&r, made + 10).unwrap_or_else(|| panic!("{name}"));
        assert_eq!(a.status, status, "{name}");
        // The responder's certificate has id-pkix-ocsp-nocheck.
        assert!(a.responder.is_none() && a.until == made + 10 + 3600, "{name}");
        assert!(q.read(&r, made + 8 * 86400).is_none(), "{name}: past its nextUpdate");
        assert!(q.read(&r, made - 86400).is_none(), "{name}: not yet");
        for n in 0..r.len() {
            assert!(q.read(&r[..n], made + 10).is_none(), "{name}: cut at {n}");
        }
        for i in 0..r.len() {
            let mut r = r.clone();
            r[i] ^= 0x55;
            assert!(q.read(&r, made + 10).is_none_or(|a| a.status == status), "{name}: changed at {i}");
        }
    }
}

#[test]
fn only_current_answers_about_the_certificate_count() {
    let a = Authority::new("answers");
    let q = question(&a);
    let now = crate::util::now();
    let read = |r: Reply| q.read(&r.by_issuer(&a), now).map(|a| a.status);
    let good = Reply::good;
    assert_eq!(read(good()), Some(Status::Good));
    assert_eq!(read(Reply { status: REVOKED.to_vec(), ..good() }), Some(Status::Revoked));
    assert_eq!(read(Reply { status: UNKNOWN.to_vec(), ..good() }), Some(Status::Unknown));
    assert_eq!(read(Reply { outcome: 3, ..good() }), None, "tryLater");
    assert_eq!(read(Reply { serial: 43, ..good() }), None, "another certificate");
    assert_eq!(read(Reply { copies: 0, ..good() }), None, "no certificate");
    assert_eq!(read(Reply { copies: 2, ..good() }), None, "two answers");
    assert_eq!(read(Reply { next_update: Some(now - 1), ..good() }), None, "past its nextUpdate");
    assert_eq!(read(Reply { this_update: now + 3600, ..good() }), None, "from the future");
    assert_eq!(read(Reply { next_update: None, ..good() }), Some(Status::Good));
    assert_eq!(read(Reply { next_update: None, this_update: now - 7200, ..good() }), None, "old, without nextUpdate");
    assert_eq!(read(Reply { extensions: critical(&[0x2a, 3]), ..good() }), None);
    assert_eq!(read(Reply { single_extensions: critical(&[0x2a, 3]), ..good() }), None);
    let nonce = critical(&[0x2b, 6, 1, 5, 5, 7, 0x30, 1, 2]);
    assert_eq!(read(Reply { extensions: nonce, ..good() }), Some(Status::Good), "a nonce is ignored");
    // Kept an hour at most, and not past nextUpdate.
    let until = |r: Reply| q.read(&r.by_issuer(&a), now).unwrap().until;
    assert_eq!(until(good()), now + 3600);
    assert_eq!(until(Reply { next_update: Some(now + 60), ..good() }), now + 60);
    assert_eq!(until(Reply { next_update: None, this_update: now - 60, ..good() }), now - 60 + 3600);
    // The same serial number of another authority's.
    let other = Authority::new("answers");
    assert!(q.read(&good().signed(&other, &by_name(a.issuing.der()), a.issuing.key(), &[]), now).is_none());
}

#[test]
fn only_the_issuer_and_those_it_certified_may_answer() {
    let a = Authority::new("signers");
    let q = question(&a);
    let now = crate::util::now();
    let read = |r: Vec<u8>| q.read(&r, now).map(|a| (a.status, a.responder.is_some()));
    let good = Reply::good();
    let trusted = Some((Status::Good, false));
    let issuer = a.issuing.der();
    assert_eq!(read(good.signed(&a, &by_key(issuer), a.issuing.key(), &[])), trusted);
    // Another authority of the same name, with its certificate or without.
    let forged = Authority::new("signers");
    assert_eq!(read(good.signed(&a, &by_name(issuer), forged.issuing.key(), &[forged.issuing.der()])), None);
    assert_eq!(read(good.signed(&a, &by_key(forged.issuing.der()), forged.issuing.key(), &[forged.issuing.der()])), None);
    assert_eq!(read(good.signed(&a, &by_name(a.root.der()), a.root.key(), &[a.root.der()])), None, "the root didn't issue it");

    let ok = delegated(&a, |_| ());
    assert_eq!(read(good.by(&a, &ok)), trusted);
    assert_eq!(read(good.signed(&a, &by_key(&ok.0), &ok.1, &[issuer, &ok.0])), trusted);
    assert_eq!(read(good.signed(&a, &by_name(issuer), &ok.1, &[&ok.0])), None, "in another's name");
    assert_eq!(read(good.signed(&a, &by_name(&ok.0), &ok.1, &[])), None, "without its certificate");
    assert_eq!(read(good.signed(&a, &by_name(&ok.0), a.root.key(), &[&ok.0])), None, "with another key");
    let many: Vec<&CertificateDer<'_>> = std::iter::repeat_n(issuer, MAX_CERTS).chain([&ok.0]).collect();
    assert_eq!(read(good.signed(&a, &by_name(&ok.0), &ok.1, &many)), None, "after too many certificates");
    let refused = |change: fn(&mut CertificateParams)| read(good.by(&a, &delegated(&a, change)));
    assert_eq!(refused(|p| p.extended_key_usages.clear()), None);
    assert_eq!(refused(|p| p.extended_key_usages = vec![ExtendedKeyUsagePurpose::EmailProtection]), None);
    assert_eq!(refused(|p| p.extended_key_usages = vec![ExtendedKeyUsagePurpose::Any]), None);
    assert_eq!(refused(|p| p.key_usages = vec![KeyUsagePurpose::KeyEncipherment]), None);
    assert_eq!(refused(|p| (p.not_before, p.not_after) = (rcgen::date_time_ymd(2024, 1, 1), rcgen::date_time_ymd(2025, 1, 1))), None);
    assert_eq!(read(good.by(&a, &delegated(&forged, |_| ()))), None, "another authority's");
    assert_eq!(refused(|p| p.key_usages.clear()), trusted, "no keyUsage, no limits");
    // Without id-pkix-ocsp-nocheck it's to be checked itself.
    assert_eq!(refused(|p| p.custom_extensions.clear()), Some((Status::Good, true)));
}

#[tokio::test]
async fn responders_are_checked_for_revocation_themselves() {
    let a = Authority::new("responders");
    let status = |change: fn(&mut CertificateParams, &Authority)| {
        prepare(&address(&a), Reply::good().by(&a, &delegated(&a, |p| change(p, &a))));
        check(a.chain(params(&a)), true)
    };
    let listed: fn(&mut CertificateParams, &Authority) = |p, a| {
        p.custom_extensions.clear();
        p.crl_distribution_points = a.params().crl_distribution_points;
    };
    a.publish(&[], &[]);
    assert_eq!(status(|_, _| ()).await, Status::Good);
    assert_eq!(status(listed).await, Status::Good);
    a.publish(&[], &[RESPONDER]);
    assert_eq!(status(listed).await, Status::Unknown);
    preload(&a.address(), vec![]);
    assert_eq!(status(listed).await, Status::Unknown);
    // Nor by asking it about itself.
    assert_eq!(status(|p, a| p.custom_extensions = vec![responder_at(&address(a))]).await, Status::Unknown);
}

#[tokio::test]
async fn its_asked_only_where_allowed_and_no_list_is_named() {
    let a = Authority::new("asked");
    a.publish(&[], &[]);
    say(&a, REVOKED);
    assert_eq!(check(a.chain(params(&a)), false).await, Status::Unlisted);
    let mut p = a.params();
    p.custom_extensions = params(&a).custom_extensions;
    assert_eq!(check(a.chain(p), true).await, Status::Good, "by its list");
    let mut none = params(&a);
    none.custom_extensions.clear();
    assert_eq!(check(a.chain(none), true).await, Status::Unlisted);
    assert_eq!(times_asked(&a), 0);
    let chain = a.chain(params(&a));
    assert_eq!(check(chain.clone(), true).await, Status::Revoked);
    assert_eq!(check(chain.clone(), true).await, Status::Revoked);
    assert_eq!(check(chain, false).await, Status::Unlisted, "what was asked isn't used where it's off");
    // The same serial number again, in another chain.
    assert_eq!(check(a.chain(params(&a)), true).await, Status::Revoked);
    assert_eq!(times_asked(&a), 1, "an answer is kept");
    for (said, status) in [(GOOD, Status::Good), (UNKNOWN, Status::Unknown)] {
        say(&a, said);
        assert_eq!(check(a.chain(params(&a)), true).await, status);
    }
    prepare(&address(&a), b"<html>".to_vec());
    assert_eq!(check(a.chain(params(&a)), true).await, Status::Unknown);
}

#[tokio::test]
async fn answers_and_lists_together_cover_the_chain() {
    let a = Authority::new("mixed");
    let status = || check(a.chain(params(&a)), true);
    say(&a, GOOD);
    a.publish(&[], &[]);
    assert_eq!(status().await, Status::Good);
    a.publish(&[INTERMEDIATE], &[]);
    assert_eq!(status().await, Status::Revoked);
    preload("http://mixed.example.com/root.crl", vec![]);
    assert_eq!(status().await, Status::Unknown);
    // Another authority's list, under this one's name.
    preload("http://mixed.example.com/root.crl", Authority::new("mixed").root_list());
    assert_eq!(status().await, Status::Unknown);

    // The authority by an answer, the signer by its list.
    let b = Authority::issuing_with("byanswer", |p| {
        p.crl_distribution_points.clear();
        p.custom_extensions = vec![responder_at("http://byanswer.example.com/root")];
    });
    let q = Question::of(b.issuing.der(), anchor(b.root.der())).unwrap();
    let root = |status: &[u8]| {
        let now = time(crate::util::now());
        let data = der(0x30, &[&by_name(b.root.der()), &now, &der(0x30, &[&der(0x30, &[&q.cert_id(), status, &now])])]);
        prepare("http://byanswer.example.com/root", response(0, &data, b.root.key(), &[]));
    };
    let status = || check(b.chain(b.params()), true);
    root(GOOD);
    b.publish(&[], &[]);
    assert_eq!(status().await, Status::Good);
    b.publish(&[], &[LEAF]);
    assert_eq!(status().await, Status::Revoked);
    preload(&b.address(), vec![]);
    assert_eq!(status().await, Status::Unknown);
    b.publish(&[], &[]);
    root(REVOKED);
    assert_eq!(status().await, Status::Revoked);
}

/// Which lists count for an authority is worked out in `covered_by`, as
/// webpki doesn't say. The signer's own list has webpki judge the same one.
#[tokio::test]
async fn an_authoritys_list_counts_where_webpki_takes_it() {
    let a = Authority::issuing_with("scoped", |p| p.crl_distribution_points[0].uris.insert(0, "ldap://example.com/root".into()));
    let own = "http://scoped.example.com/root.crl";
    a.publish(&[], &[]);
    say(&a, GOOD);
    for (uri, kind, covered) in [
        (own, None, true),
        ("ldap://example.com/root", None, true),
        ("http://scoped.example.com/other.crl", None, false),
        (own, Some(CrlScope::CaCertsOnly), true),
        (own, Some(CrlScope::UserCertsOnly), false),
    ] {
        for (revoked, status) in [(&[][..], Status::Good), (&[INTERMEDIATE][..], Status::Revoked)] {
            a.publish_scoped(revoked, uri, kind);
            let status = if covered { status } else { Status::Unknown };
            assert_eq!(check(a.chain(a.params()), false).await, status, "webpki: {uri} {kind:?} {revoked:?}");
            assert_eq!(check(a.chain(params(&a)), true).await, status, "{uri} {kind:?} {revoked:?}");
        }
    }
}

#[tokio::test]
async fn its_asked_where_the_list_cant_be_had() {
    let a = Authority::new("fallback");
    let both = || {
        let mut p = params(&a);
        p.crl_distribution_points = a.params().crl_distribution_points;
        a.chain(p)
    };
    a.publish(&[], &[LEAF]);
    say(&a, GOOD);
    assert_eq!(check(both(), true).await, Status::Revoked, "by its list");
    assert_eq!(times_asked(&a), 0);
    for list in [vec![], b"<html>".to_vec(), a.root_list()] {
        preload(&a.address(), list);
        for (said, status) in [(GOOD, Status::Good), (REVOKED, Status::Revoked), (UNKNOWN, Status::Unknown)] {
            say(&a, said);
            assert_eq!(check(both(), false).await, Status::Unknown);
            assert_eq!(times_asked(&a), 0, "only where allowed");
            assert_eq!(check(both(), true).await, status);
            assert_eq!(times_asked(&a), 1);
        }
    }
    // An authority still needs a list or an answer of its own.
    say(&a, GOOD);
    preload("http://fallback.example.com/root.crl", vec![]);
    assert_eq!(check(both(), true).await, Status::Unknown);
    // Nor does an answer hide what a list says.
    a.publish(&[INTERMEDIATE], &[]);
    preload(&a.address(), vec![]);
    assert_eq!(check(both(), true).await, Status::Revoked);
}

#[tokio::test(start_paused = true)]
async fn a_list_that_never_comes_leaves_time_to_ask() {
    let a = Authority::new("slow");
    a.publish(&[], &[]);
    say(&a, REVOKED);
    let _held = crate::revocation::hold(&a.address()).await;
    let mut p = params(&a);
    p.crl_distribution_points = a.params().crl_distribution_points;
    let start = tokio::time::Instant::now();
    assert_eq!(check(a.chain(p), true).await, Status::Revoked);
    assert_eq!(start.elapsed().as_secs(), 10);
}

#[tokio::test]
async fn responders_are_on_the_public_internet_only() {
    let a = Authority::new("inside");
    for address in ["http://127.0.0.1/", "http://localhost.localdomain./ocsp", "http://example.com:8080/"] {
        let mut q = question(&a);
        q.addresses = vec![address.into()];
        assert_eq!(q.ask().await.0, Status::Unknown);
        let failed = responder(address).lock().await.failed;
        assert!(failed.is_some());
        assert_eq!(q.ask().await.0, Status::Unknown);
        assert_eq!(responder(address).lock().await.failed, failed, "not tried again yet");
    }
    let mut p = params(&a);
    p.custom_extensions = vec![responder_at("ldap://example.com/x")];
    assert!(Question::of(&a.chain(p).certs[0], anchor(a.issuing.der())).is_none());
}
