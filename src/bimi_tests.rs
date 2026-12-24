use super::*;
use mail_auth::dmarc::Policy;

const PAYPAL: &[u8] = include_bytes!("../tests/fixtures/bimi/paypal-vmc.pem");
const SSLCOM: &[u8] = include_bytes!("../tests/fixtures/bimi/sslcom-cmc.pem");
/// 2026-12-01 and 2026-01-01, in Unix seconds.
const DECEMBER_2026: u64 = 1_796_083_200;
const JANUARY_2026: u64 = 1_767_225_600;

#[test]
fn records_are_read_with_their_tags() {
    let r = parse_record("v=BIMI1; l=https://a.example/logo.svg; a=https://a.example/vmc.pem;").unwrap();
    assert_eq!(r.location, "https://a.example/logo.svg");
    assert_eq!(r.authority, "https://a.example/vmc.pem");
    // Split TXT strings, joined with a space.
    let r = parse_record("v=BIMI1;l=https://www.apple.com/bimi/v2/apple.svg; a=https://www.apple.com/bimi/v2/ap ple.pem;").unwrap();
    assert_eq!(r.authority, "https://www.apple.com/bimi/v2/apple.pem");
    let r = parse_record("V=bimi1; L=https://bimigroup.org/bimi-sq.svg; a=").unwrap();
    assert_eq!(r.location, "https://bimigroup.org/bimi-sq.svg");
    assert!(r.authority.is_empty());
    assert!(!r.declined());
    assert!(parse_record("v=BIMI1; l=; a=;").unwrap().declined());
    assert!(parse_record("v=BIMI1;").unwrap().declined());
    assert!(parse_record("v=spf1 -all").is_none());
    assert!(parse_record("l=https://x/; v=BIMI1").is_none());
    assert!(parse_record("").is_none());
}

#[test]
fn only_bimi_txt_records_count() {
    assert!(is_bimi("v=BIMI1; l=https://a.example/l.svg"));
    assert!(is_bimi("v=BIMI1"));
    assert!(is_bimi("  v=bimi1 ;"));
    assert!(!is_bimi("v=BIMI10; l=x"));
    assert!(!is_bimi("v=spf1 -all"));
    assert!(!is_bimi("v=BIM"));
    assert!(!is_bimi("é=BIMI1"));
    let at = "example.com";
    assert_eq!(classify(vec!["google-site-verification=x".into()], at), None);
    match classify(vec!["v=BIMI1; l=https://example.com/l.svg; a=".into(), "other".into()], at) {
        Some(Lookup::Found { record, at, .. }) => {
            assert_eq!(record.location, "https://example.com/l.svg");
            assert_eq!(at, "example.com");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(classify(vec!["v=BIMI1; l=https://a.com/a.svg".into(), "v=BIMI1; l=https://a.com/b.svg".into()], at), Some(Lookup::Multiple { at: at.into() }));
}

#[test]
fn logo_and_certificate_addresses_are_https() {
    assert!(location_valid("https://example.com/logo.svg"));
    assert!(location_valid("https://example.com/LOGO.SVG?v=2"));
    assert!(!location_valid("http://example.com/logo.svg"));
    assert!(!location_valid("https://example.com/logo.png"));
    assert!(!location_valid("logo.svg"));
    assert!(!location_valid("https://192.0.2.1/logo.svg"));
    assert!(!location_valid("https://user:pw@example.com/logo.svg"));
    assert!(!location_valid("https://example.com/a.svg,https://example.com/b.svg"));
    assert!(!location_valid("https://example.com/\"logo.svg"));
    assert!(!location_valid(&format!("https://example.com/{}.svg", "a".repeat(MAX_URI))));
    assert!(authority_valid("https://example.com/vmc.pem"));
    assert!(!authority_valid("http://example.com/vmc.pem"));
    assert!(!authority_valid("https://localhost/vmc.pem"));
    assert!(!authority_valid("https://[::1]/vmc.pem"));
    assert!(!authority_valid(""));
}

#[test]
fn names_are_checked() {
    assert!(selector_ok("default"));
    assert!(selector_ok("brand.2024_x"));
    assert!(!selector_ok(""));
    assert!(!selector_ok("a..b"));
    assert!(!selector_ok("a b"));
    assert!(!selector_ok(&"a".repeat(64)));
    assert!(domain_ok("mail.example.co.uk"));
    assert!(!domain_ok("Example.com"));
    assert!(!domain_ok("exa mple.com"));
    assert!(!domain_ok("example.com\r\nX: y"));
    assert_eq!(org_domain("mail.example.co.uk").as_deref(), Some("example.co.uk"));
    assert_eq!(org_domain("example.com"), None);
    assert!(same_org("mail.example.com", "example.com"));
    assert!(!same_org("example.net", "example.com"));
}

#[test]
fn a_verified_mark_certificate_checks_out_for_its_domain() {
    let mark = verify_chain(PAYPAL, &["paypal.com"], DECEMBER_2026).unwrap();
    assert_eq!(mark.kind, MarkKind::Verified);
    assert_eq!(mark.holder, "PayPal, Inc.");
    assert!(mark.not_after > DECEMBER_2026 as i64);
    // Found at the organizational domain for a subdomain's mail.
    assert!(verify_chain(PAYPAL, &["mail.paypal.com", "paypal.com"], DECEMBER_2026).is_ok());
    // Another domain's mail can't use it.
    assert!(verify_chain(PAYPAL, &["paypal.example"], DECEMBER_2026).is_err());
    // Nor before it was issued.
    assert!(verify_chain(PAYPAL, &["paypal.com"], JANUARY_2026).is_err());
}

#[test]
fn common_mark_certificates_are_told_apart_and_expire() {
    let mark = verify_chain(SSLCOM, &["ssl.com"], JANUARY_2026).unwrap();
    assert_eq!(mark.kind, MarkKind::Common);
    assert!(verify_chain(SSLCOM, &["ssl.com"], DECEMBER_2026).is_err(), "expired in June 2026");
}

#[test]
fn a_chain_to_another_root_is_refused() {
    assert!(verify_chain_with(PAYPAL, &["paypal.com"], DECEMBER_2026, &[], ct::logs()).is_err());
    // Only the certificate, without its issuers.
    let pem = String::from_utf8_lossy(PAYPAL);
    let end = pem.find("-----END CERTIFICATE-----").unwrap() + "-----END CERTIFICATE-----".len();
    assert!(verify_chain(pem[..end].as_bytes(), &["paypal.com"], DECEMBER_2026).is_err());
    assert!(verify_chain(b"not a certificate", &["paypal.com"], DECEMBER_2026).is_err());
    assert!(verify_chain(b"", &["paypal.com"], DECEMBER_2026).is_err());
    // A chain too long to be real.
    assert!(verify_chain(PAYPAL.repeat(3).as_slice(), &["paypal.com"], DECEMBER_2026).is_err());
}

/// draft-fetch-validation-vmc-wchuang §5.1 step 4.
#[test]
fn a_certificate_no_known_log_has_is_refused() {
    let e = verify_chain_with(PAYPAL, &["paypal.com"], DECEMBER_2026, trust_anchors(), &[]).unwrap_err();
    assert!(e.contains("transparency log"), "{e}");
}

#[test]
fn the_roots_are_loaded() {
    assert_eq!(trust_anchors().len(), 3);
}

#[test]
fn receiver_only_headers_are_stripped() {
    let raw = b"From: a@example.com\r\nBIMI-Location: v=BIMI1;\r\n l=https://evil.example/l.svg\r\nSubject: hi\r\nbimi-indicator: PHN2Zz4=\r\n\r\nBIMI-Location: in the body stays\r\n";
    let out = strip_receiver_headers(raw).unwrap();
    assert_eq!(out, b"From: a@example.com\r\nSubject: hi\r\n\r\nBIMI-Location: in the body stays\r\n");
    assert!(strip_receiver_headers(b"From: a@example.com\r\n\r\nbody").is_none());
    // Bare LF line ends.
    assert_eq!(strip_receiver_headers(b"BIMI-Location: x\nTo: b\n\nbody").unwrap(), b"To: b\n\nbody");
}

#[test]
fn a_signed_bimi_selector_is_honored() {
    let raw = b"From: a@example.com\r\nBIMI-Selector: v=BIMI1;\r\n s=Brand\r\n\r\nbody";
    let signed = vec!["From".to_string(), "BIMI-Selector".to_string()];
    let unsigned = vec!["From".to_string()];
    assert_eq!(selector_from(raw, &[("example.com", &signed)], "example.com"), "brand");
    // A signature from the organizational domain covers a subdomain.
    assert_eq!(selector_from(raw, &[("example.com", &signed)], "news.example.com"), "brand");
    // Not covered, or signed by someone else: the default.
    assert_eq!(selector_from(raw, &[("example.com", &unsigned)], "example.com"), DEFAULT_SELECTOR);
    assert_eq!(selector_from(raw, &[("example.net", &signed)], "example.com"), DEFAULT_SELECTOR);
    assert_eq!(selector_from(raw, &[], "example.com"), DEFAULT_SELECTOR);
    // Two headers, a bad version or a bad selector: the default.
    let two = b"BIMI-Selector: v=BIMI1; s=a\r\nBIMI-Selector: v=BIMI1; s=b\r\n\r\n";
    assert_eq!(selector_from(two, &[("example.com", &signed)], "example.com"), DEFAULT_SELECTOR);
    let bad = b"BIMI-Selector: v=BIMI2; s=a\r\n\r\n";
    assert_eq!(selector_from(bad, &[("example.com", &signed)], "example.com"), DEFAULT_SELECTOR);
    let evil = b"BIMI-Selector: v=BIMI1; s=a/../b\r\n\r\n";
    assert_eq!(selector_from(evil, &[("example.com", &signed)], "example.com"), DEFAULT_SELECTOR);
}

#[test]
fn only_enforced_dmarc_passes_are_eligible() {
    assert!(eligible(true, Policy::Reject, Some((Policy::Reject, false))));
    assert!(eligible(true, Policy::Quarantine, Some((Policy::Quarantine, false))));
    assert!(!eligible(false, Policy::Reject, Some((Policy::Reject, false))));
    assert!(!eligible(true, Policy::None, Some((Policy::None, false))));
    // sp=reject under p=none: the organizational domain doesn't enforce.
    assert!(!eligible(true, Policy::Reject, Some((Policy::None, false))));
    // Test mode.
    assert!(!eligible(true, Policy::Quarantine, Some((Policy::Reject, true))));
    assert!(!eligible(true, Policy::Reject, None));
}

#[test]
fn published_dmarc_records_are_graded_for_bimi() {
    assert!(dmarc_record_enforced("v=DMARC1; p=quarantine; rua=mailto:x@example.com", false));
    assert!(dmarc_record_enforced("v=DMARC1; p=reject", false));
    assert!(!dmarc_record_enforced("v=DMARC1; p=none", false));
    assert!(!dmarc_record_enforced("v=DMARC1; p=reject; t=y", false));
    assert!(!dmarc_record_enforced("v=DMARC1; p=reject; pct=50", false));
    assert!(dmarc_record_enforced("v=DMARC1; p=reject; pct=100", false));
    assert!(!dmarc_record_enforced("v=DMARC1; p=reject; sp=none", true));
    assert!(dmarc_record_enforced("v=DMARC1; p=reject; sp=none", false));
    assert!(!dmarc_record_enforced("v=DMARC1", false));
}

fn judged(record: &str, cert: CertCheck) -> Outcome {
    let record = parse_record(record).unwrap();
    futures::executor::block_on(judge(&record, "example.com", "example.com", "default", move |_, _| async move { cert }))
}

#[test]
fn results_follow_the_record_and_certificate() {
    let valid = CertCheck::Valid(Mark { kind: MarkKind::Verified, holder: "Example".into(), not_after: 0 });
    let o = judged("v=BIMI1; l=https://example.com/l.svg; a=https://example.com/vmc.pem", valid.clone());
    assert_eq!(o.verdict, Verdict::Pass);
    assert_eq!(o.authority, Some(Authority::Pass));
    assert_eq!(o.entry(), "pass header.d=example.com header.selector=default policy.authority=pass policy.authority-uri=\"https://example.com/vmc.pem\"");
    // Self-asserted: a pass the certificate didn't vouch for.
    let o = judged("v=BIMI1; l=https://example.com/l.svg", valid.clone());
    assert_eq!(o.verdict, Verdict::Pass);
    assert_eq!(o.entry(), "pass header.d=example.com header.selector=default policy.authority=none");
    let o = judged("v=BIMI1; l=https://example.com/l.svg; a=https://example.com/vmc.pem", CertCheck::Invalid("x".into()));
    assert_eq!(o.verdict, Verdict::Fail);
    assert_eq!(o.authority, Some(Authority::Fail));
    assert!(o.entry().starts_with("fail (mark certificate not valid) header.d=example.com"));
    let o = judged("v=BIMI1; l=https://example.com/l.svg; a=https://example.com/vmc.pem", CertCheck::Unavailable("x".into()));
    assert_eq!(o.verdict, Verdict::TempError);
    assert_eq!(judged("v=BIMI1; l=http://example.com/l.svg", valid.clone()).verdict, Verdict::Fail);
    assert_eq!(judged("v=BIMI1; l=https://example.com/l.svg; a=http://example.com/vmc.pem", valid.clone()).verdict, Verdict::Fail);
    assert_eq!(judged("v=BIMI1; l=; a=", valid).verdict, Verdict::Declined);
}

#[test]
fn entries_never_carry_unchecked_values() {
    let o = Outcome {
        verdict: Verdict::Pass,
        reason: "",
        domain: "evil.example\r\nX-Injected: 1".into(),
        selector: "a;b".into(),
        authority: Some(Authority::Pass),
        authority_uri: "https://example.com/\"x".into(),
    };
    assert_eq!(o.entry(), "pass policy.authority=pass");
    assert_eq!(Outcome::new(Verdict::None, "no BIMI record", "example.com", "default").entry(), "none (no BIMI record) header.d=example.com header.selector=default");
    assert_eq!(Outcome::new(Verdict::Skipped, "DMARC not passed with an enforcing policy", "example.com", "").entry(), "skipped (DMARC not passed with an enforcing policy) header.d=example.com");
}

#[test]
fn entries_join_the_authentication_results_header() {
    let o = Outcome::new(Verdict::None, "no BIMI record", "example.com", "default");
    assert_eq!(header("mx.example.net", &o), "Authentication-Results: mx.example.net;\r\n\tbimi=none (no BIMI record) header.d=example.com header.selector=default\r\n");
    let ar = mail_auth::AuthenticationResults::new("mx.example.net").with_raw_result("bimi", &o.entry());
    assert!(mail_auth::headers::HeaderWriter::to_header(&ar).ends_with(";\r\n\tbimi=none (no BIMI record) header.d=example.com header.selector=default\r\n"));
}

#[test]
fn certificates_are_fetched_from_the_public_internet_only() {
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async {
        for uri in ["http://example.com/vmc.pem", "https://127.0.0.1/vmc.pem", "https://[::1]/vmc.pem", "https://10.0.0.1/vmc.pem", "file:///etc/passwd"] {
            assert!(matches!(fetch(uri).await, Err((false, _))), "{uri}");
        }
        // Names that resolve inside are refused by the resolver.
        assert!(fetch("https://localhost.localdomain./vmc.pem").await.is_err());
    });
    assert!(private_literal(&url::Url::parse("https://192.168.1.1/").unwrap()));
    assert!(!private_literal(&url::Url::parse("https://example.com/").unwrap()));
}

/// draft-fetch-validation-vmc-wchuang §5.1.
#[tokio::test]
async fn revoked_mark_certificates_are_refused() {
    use crate::revocation::tests::{Authority, LEAF};
    use rcgen::{CustomExtension, ExtendedKeyUsagePurpose, PublicKeyData, SanType};
    let a = Authority::new("mark");
    let log = ct::tests::TestLog::new();
    let logs = [log.known()];
    let anchors = vec![webpki::anchor_from_trusted_cert(a.root.der()).unwrap().to_owned()];
    // Each has a key of its own, so what was found of one isn't used for another.
    let issue = |listed: bool| {
        let mut p = a.params();
        p.subject_alt_names = vec![SanType::DnsName("example.com".try_into().unwrap())];
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::Other(vec![1, 3, 6, 1, 5, 5, 7, 3, 31])];
        p.custom_extensions = vec![CustomExtension::from_oid_content(&[1, 3, 6, 1, 5, 5, 7, 1, 12], b"\x16\x1adata:image/svg+xml;base64,".to_vec())];
        if !listed {
            p.crl_distribution_points.clear();
        }
        let leaf = log.issue(p, &a.issuing, &a.issuing.key().subject_public_key_info(), now() - 60);
        format!("{}{}", leaf.pem(), a.issuing.pem()).into_bytes()
    };
    let check = |pem: Vec<u8>, domain: &'static str| {
        let (anchors, logs) = (&anchors, &logs);
        async move { check_chain(&pem, &[domain], anchors, logs).await }
    };
    a.publish(&[], &[1]);
    assert!(matches!(check(issue(true), "example.com").await, CertCheck::Valid(_)));
    assert!(matches!(check(issue(true), "other.example").await, CertCheck::Invalid(e) if e.contains("another domain")));
    assert!(matches!(check(issue(false), "example.com").await, CertCheck::Invalid(e) if e.contains("where to check")));
    a.publish(&[], &[LEAF]);
    assert!(matches!(check(issue(true), "example.com").await, CertCheck::Invalid(e) if e.contains("revoked")));
    // A list out of reach is no pass.
    crate::revocation::preload(&a.address(), vec![]);
    assert!(matches!(check(issue(true), "example.com").await, CertCheck::Unavailable(_)));
}

#[test]
fn the_certificate_cache_is_bounded() {
    for i in 0..(CACHE_ENTRIES + 10) {
        cache_put(format!("https://example.com/{i}.pem\nexample.com"), CertCheck::Invalid("x".into()));
    }
    assert!(cache().lock().len() <= CACHE_ENTRIES);
}

// --- end to end, against a local DNS server

/// A DNS server on 127.0.0.1 answering TXT queries from `zone` (names
/// without the trailing dot) and NXDOMAIN for everything else.
pub(crate) async fn fake_dns(zone: HashMap<String, Vec<String>>) -> u16 {
    let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = sock.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut buf = [0u8; 1500];
        loop {
            let Ok((n, peer)) = sock.recv_from(&mut buf).await else { return };
            let q = &buf[..n];
            if q.len() < 12 {
                continue;
            }
            // The question: QNAME labels, QTYPE, QCLASS.
            let mut i = 12;
            let mut labels = Vec::new();
            while i < q.len() && q[i] != 0 {
                let l = q[i] as usize;
                labels.push(String::from_utf8_lossy(&q[i + 1..(i + 1 + l).min(q.len())]).to_ascii_lowercase());
                i += 1 + l;
            }
            let qend = i + 5;
            if qend > q.len() {
                continue;
            }
            let qtype = u16::from_be_bytes([q[i + 1], q[i + 2]]);
            let name = labels.join(".");
            let answers: Vec<String> = if qtype == 16 { zone.get(&name).cloned().unwrap_or_default() } else { vec![] };
            let known = zone.contains_key(&name);
            let mut r = Vec::with_capacity(512);
            r.extend_from_slice(&q[0..2]);
            r.extend_from_slice(&[0x81, if known { 0x80 } else { 0x83 }]);
            r.extend_from_slice(&[0, 1]);
            r.extend_from_slice(&(answers.len() as u16).to_be_bytes());
            r.extend_from_slice(&[0, 0, 0, 0]);
            r.extend_from_slice(&q[12..qend]);
            for a in &answers {
                let mut rdata = Vec::new();
                for chunk in a.as_bytes().chunks(255) {
                    rdata.push(chunk.len() as u8);
                    rdata.extend_from_slice(chunk);
                }
                r.extend_from_slice(&[0xc0, 0x0c, 0, 16, 0, 1, 0, 0, 0, 60]);
                r.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
                r.extend_from_slice(&rdata);
            }
            let _ = sock.send_to(&r, peer).await;
        }
    });
    port
}

pub(crate) fn authenticator(port: u16) -> mail_auth::MessageAuthenticator {
    use mail_auth::hickory_resolver::config::{ConnectionConfig, NameServerConfig, ResolverConfig, ResolverOpts};
    let mut conn = ConnectionConfig::udp();
    conn.port = port;
    let mut ns = NameServerConfig::udp("127.0.0.1".parse().unwrap());
    ns.connections = vec![conn];
    let mut opts = ResolverOpts::default();
    opts.timeout = Duration::from_secs(2);
    opts.attempts = 1;
    opts.edns0 = false;
    mail_auth::MessageAuthenticator::new(ResolverConfig::from_name_servers(vec![ns]), opts).unwrap()
}

fn zone() -> HashMap<String, Vec<String>> {
    let spf = || vec!["v=spf1 ip4:192.0.2.1 -all".to_string()];
    let mut z: HashMap<String, Vec<String>> = HashMap::new();
    for d in ["example.com", "news.example.com", "example.org", "example.net", "twice.example"] {
        z.insert(d.into(), spf());
    }
    z.insert("_dmarc.example.com".into(), vec!["v=DMARC1; p=reject".into()]);
    z.insert("_dmarc.example.org".into(), vec!["v=DMARC1; p=quarantine".into()]);
    z.insert("_dmarc.example.net".into(), vec!["v=DMARC1; p=none".into()]);
    z.insert("_dmarc.twice.example".into(), vec!["v=DMARC1; p=reject".into()]);
    z.insert("default._bimi.example.com".into(), vec!["v=BIMI1; l=https://example.com/logo.svg;".into(), "unrelated".into()]);
    z.insert("brand._bimi.example.com".into(), vec!["v=BIMI1; l=; a=;".into()]);
    z.insert("default._bimi.twice.example".into(), vec!["v=BIMI1; l=https://twice.example/a.svg".into(), "v=BIMI1; l=https://twice.example/b.svg".into()]);
    z
}

/// The Authentication-Results `bimi` entry inbound SMTP would add for a
/// message from `sender` (also its From) sent from 192.0.2.1.
async fn bimi_entry(auth: &mail_auth::MessageAuthenticator, sender: &str) -> String {
    use mail_auth::spf::verify::SpfParameters;
    let raw = format!("From: <{sender}>\r\nTo: <bob@example.test>\r\nSubject: hi\r\n\r\nHello\r\n");
    let msg = mail_auth::AuthenticatedMessage::parse(raw.as_bytes()).unwrap();
    let ip = "192.0.2.1".parse().unwrap();
    let spf = auth.verify_spf(SpfParameters::mail_from(ip, "mail.example.com", "mx.example.test", sender)).await;
    let dkim = auth.verify_dkim(&msg).await;
    let domain = sender.rsplit_once('@').unwrap().1;
    let dmarc = auth.verify_dmarc(mail_auth::dmarc::verify::DmarcParameters::new(&msg, &dkim, domain, &spf)).await;
    evaluate(auth.resolver(), raw.as_bytes(), Some(&dmarc), &dkim).await.entry()
}

#[tokio::test]
async fn inbound_mail_gets_a_bimi_result() {
    let auth = authenticator(fake_dns(zone()).await);
    // DMARC p=reject passed and a self-asserted record: pass, without a
    // certificate's word for it.
    assert_eq!(bimi_entry(&auth, "a@example.com").await, "pass header.d=example.com header.selector=default policy.authority=none");
    // A subdomain's mail finds the organizational domain's record.
    assert_eq!(bimi_entry(&auth, "a@news.example.com").await, "pass header.d=example.com header.selector=default policy.authority=none");
    // Enforcing DMARC but no record.
    assert_eq!(bimi_entry(&auth, "a@example.org").await, "none (no BIMI record) header.d=example.org header.selector=default");
    // DMARC p=none: not looked up.
    assert_eq!(bimi_entry(&auth, "a@example.net").await, "skipped (DMARC not passed with an enforcing policy) header.d=example.net");
    // Two records: none applies.
    assert_eq!(bimi_entry(&auth, "a@twice.example").await, "fail (more than one BIMI record) header.d=twice.example header.selector=default");
    // DMARC fails (SPF fails from another address): skipped.
    let raw = b"From: <a@example.com>\r\n\r\nHi\r\n";
    let msg = mail_auth::AuthenticatedMessage::parse(raw).unwrap();
    let spf = auth.verify_spf(mail_auth::spf::verify::SpfParameters::mail_from("198.51.100.7".parse().unwrap(), "x", "mx.example.test", "a@example.com")).await;
    let dkim = auth.verify_dkim(&msg).await;
    let dmarc = auth.verify_dmarc(mail_auth::dmarc::verify::DmarcParameters::new(&msg, &dkim, "example.com", &spf)).await;
    assert_eq!(evaluate(auth.resolver(), raw, Some(&dmarc), &dkim).await.verdict, Verdict::Skipped);
    // DMARC not evaluated in time.
    assert_eq!(evaluate(auth.resolver(), raw, None, &dkim).await.verdict, Verdict::TempError);
    // Another selector: a declining record.
    match lookup(auth.resolver(), "brand", "example.com").await {
        Lookup::Found { record, .. } => assert!(record.declined()),
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn domain_health_reports_the_published_record() {
    let auth = authenticator(fake_dns(zone()).await);
    let r = auth.resolver();
    let v = health(r, "example.com", Some("v=DMARC1; p=reject"), "https://example.com/logo.svg", "").await;
    assert_eq!(v["found"], "v=BIMI1; l=https://example.com/logo.svg;");
    assert_eq!(v["found_at"], "example.com");
    assert_eq!(v["dmarc_enforced"], true);
    assert_eq!(v["matches"], true);
    assert_eq!(v["optional"], true);
    assert_eq!(v["ok"], true);
    assert!(v["certificate"].is_null());
    // Set up differently from what's published, and DMARC not enforcing.
    let v = health(r, "example.com", Some("v=DMARC1; p=none"), "https://example.com/other.svg", "").await;
    assert_eq!(v["ok"], false);
    assert_eq!(v["matches"], false);
    assert_eq!(v["dmarc_enforced"], false);
    assert!(v["issues"].as_array().unwrap().len() >= 2);
    // Nothing published and nothing set up: optional, not a problem.
    let v = health(r, "example.org", Some("v=DMARC1; p=quarantine"), "", "").await;
    assert!(v["found"].is_null());
    assert_eq!(v["ok"], false);
    assert!(v["issues"].as_array().unwrap().is_empty());
    // Set up but not published.
    let v = health(r, "example.org", Some("v=DMARC1; p=quarantine"), "https://example.org/l.svg", "").await;
    assert_eq!(v["issues"].as_array().unwrap().len(), 1);
    // A subdomain without its own DMARC record uses the organizational
    // domain's, and its BIMI record.
    let v = health(r, "news.example.com", None, "", "").await;
    assert_eq!(v["dmarc_enforced"], true);
    assert_eq!(v["found_at"], "example.com");
    let v = health(r, "twice.example", Some("v=DMARC1; p=reject"), "", "").await;
    assert_eq!(v["ok"], false);
    assert_eq!(v["found_at"], "twice.example");
}

#[tokio::test]
async fn concurrent_checks_share_one_fetch() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static FETCHES: AtomicUsize = AtomicUsize::new(0);
    let key = "https://shared.example/vmc.pem\nshared.example".to_string();
    let check = || async {
        FETCHES.fetch_add(1, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(50)).await;
        CertCheck::Invalid("x".into())
    };
    let all = futures::future::join_all((0..20).map(|_| check_once(key.clone(), check))).await;
    assert!(all.iter().all(|c| *c == CertCheck::Invalid("x".into())));
    assert_eq!(FETCHES.load(Ordering::SeqCst), 1);
    assert!(!in_flight().lock().contains_key(&key), "nothing left in flight");
    // Then from the cache.
    check_once(key.clone(), check).await;
    assert_eq!(FETCHES.load(Ordering::SeqCst), 1);
    // A caller that gives up hands the check to the next.
    let key = "https://cancel.example/vmc.pem\ncancel.example".to_string();
    let slow = || async {
        tokio::time::sleep(Duration::from_secs(5)).await;
        CertCheck::Invalid("slow".into())
    };
    assert!(tokio::time::timeout(Duration::from_millis(20), check_once(key.clone(), slow)).await.is_err());
    assert!(!in_flight().lock().contains_key(&key), "a lone caller that gave up leaves nothing behind");
    let r = check_once(key.clone(), || async { CertCheck::Unavailable("fast".into()) }).await;
    assert_eq!(r, CertCheck::Unavailable("fast".into()));
}

#[tokio::test]
async fn mail_through_cloudflare_gets_a_bimi_result() {
    let auth = authenticator(fake_dns(zone()).await);
    let raw = b"Authentication-Results: mx.cloudflare.net; spf=pass smtp.mailfrom=example.com; dmarc=pass\r\nFrom: <a@example.com>\r\nSubject: hi\r\n\r\nHello\r\n";
    // Cloudflare's DMARC pass, on its SPF pass: evaluated here as well.
    let o = evaluate_relayed(&auth, raw, "a@example.com", "pass", "pass").await;
    assert_eq!(o.entry(), "pass header.d=example.com header.selector=default policy.authority=none");
    assert_eq!(header("mx.example.test", &o), "Authentication-Results: mx.example.test;\r\n\tbimi=pass header.d=example.com header.selector=default policy.authority=none\r\n");
    // Cloudflare's DMARC didn't pass: nothing looked up.
    let o = evaluate_relayed(&auth, raw, "a@example.com", "pass", "fail").await;
    assert_eq!(o.verdict, Verdict::Skipped);
    assert_eq!(o.domain, "example.com");
    // Cloudflare says pass but nothing here supports it (SPF failed, no
    // DKIM): our own DMARC fails, so no logo.
    assert_eq!(evaluate_relayed(&auth, raw, "a@example.com", "fail", "pass").await.verdict, Verdict::Skipped);
    // A bounce (no envelope sender) and no DKIM: no aligned pass.
    assert_eq!(evaluate_relayed(&auth, raw, "", "pass", "pass").await.verdict, Verdict::Skipped);
    // p=none.
    let raw = b"From: <a@example.net>\r\n\r\nHi\r\n";
    assert_eq!(evaluate_relayed(&auth, raw, "a@example.net", "pass", "pass").await.verdict, Verdict::Skipped);
}

#[test]
fn only_results_in_our_name_are_stripped() {
    let raw = b"Authentication-Results: mx.a.test; dmarc=pass\r\nAUTHENTICATION-RESULTS: (a (b;) \\)) \"MX.a.test\" 1;\r\n\tspf=pass\r\nAuthentication-Results: mx.a.test.evil.test; dkim=pass\r\nAuthentication-Results: evil.test (mx.a.test); dkim=pass\r\nTo: b\r\n\r\nAuthentication-Results: mx.a.test; x";
    let out = String::from_utf8(strip_own_results(raw, "mx.a.test").unwrap()).unwrap();
    assert_eq!(out, "Authentication-Results: mx.a.test.evil.test; dkim=pass\r\nAuthentication-Results: evil.test (mx.a.test); dkim=pass\r\nTo: b\r\n\r\nAuthentication-Results: mx.a.test; x");
    assert!(strip_own_results(b"To: b\r\n\r\nx", "mx.a.test").is_none());
}
