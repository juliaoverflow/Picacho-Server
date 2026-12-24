use super::*;
use crate::bimi::tests::{authenticator, fake_dns};

const KEY: &[u8] = b"key";

fn sample(head: &str) -> Failure {
    Failure {
        about: About::Dmarc,
        row: Row {
            source_ip: "2001:db8::1".into(),
            disposition: "reject".into(),
            header_from: "example.com".into(),
            spf: Some(("example.com".into(), "fail".into())),
            ..Default::default()
        },
        author: Some("Ann.Lee@example.com".into()),
        sender: "bounce+bob=here.test@example.com".into(),
        signature: Some(Broken { domain: "example.com".into(), identity: "ann.lee@example.com".into(), selector: "s1".into(), result: "fail", failure: "signature" }),
        spf_records: true,
        head: head.as_bytes().to_vec(),
        arrived: 0,
        incidents: 3,
    }
}

pub(crate) fn pending() -> Pending {
    let record = mail_auth::dns::TxtRecordParser::parse(b"v=DMARC1; p=none").unwrap();
    Pending { failure: sample("From: x@example.com\r\n\r\n"), author: "example.com".into(), record: Arc::new(record) }
}

#[test]
fn alike_failures_are_told_once_and_counted() {
    let mut l = Limits::default();
    assert_eq!(l.admit(0, "a", false), Some(1));
    assert_eq!([l.admit(5, "a", false), l.admit(ALIKE_SECS - 1, "a", false)], [None, None]);
    assert_eq!(l.admit(ALIKE_SECS, "a", false), Some(3), "the two held back, and this one");
    assert_eq!(l.admit(2 * ALIKE_SECS, "a", false), Some(1));
    // So many an hour, whatever they are.
    let t = 10 * ALIKE_SECS;
    let n = (0..500).filter(|i| l.admit(t, &format!("k{i}"), false).is_some()).count();
    assert_eq!(n, MAX_PER_HOUR);
    assert_eq!(l.admit(t + 3599, "late", false), None);
    assert_eq!(l.admit(t + 3600, "late", false), Some(1));
    // And to each address.
    assert_eq!((0..50).filter(|_| l.admit_to(t, "x@y.test", false)).count(), MAX_PER_ADDRESS);
    assert!(l.admit_to(t, "z@y.test", false) && !l.admit_to(t + 3599, "x@y.test", false) && l.admit_to(t + 3600, "x@y.test", false));
}

#[test]
fn mail_that_passed_leaves_room_for_the_rest() {
    let mut l = Limits::default();
    let n = |l: &mut Limits, partial| (0..500).filter(|i| l.admit(0, &format!("{partial}{i}"), partial).is_some()).count();
    assert_eq!((n(&mut l, true), n(&mut l, false)), (MAX_PARTIAL_PER_HOUR, MAX_PER_HOUR - MAX_PARTIAL_PER_HOUR));
    assert_eq!(l.admit(5, "late", true), None);
    let n = |l: &mut Limits, partial| (0..50).filter(|_| l.admit_to(0, "x@y.test", partial)).count();
    assert_eq!((n(&mut l, true), n(&mut l, false)), (MAX_PARTIAL_PER_ADDRESS, MAX_PER_ADDRESS - MAX_PARTIAL_PER_ADDRESS));
}

#[test]
fn what_is_kept_of_kinds_is_bounded() {
    let mut l = Limits::default();
    for i in 0..MAX_ALIKE {
        l.alike.insert(format!("k{i}"), (100, 0));
    }
    assert_eq!(l.admit(200, "new", false), None);
    assert_eq!(l.alike.len(), MAX_ALIKE);
    assert_eq!(l.admit(100 + ALIKE_SECS, "new", false), Some(1), "old kinds are forgotten");
    assert_eq!(l.alike.len(), 1);
}

#[test]
fn headers_keep_no_people_or_content() {
    let long = "A".repeat(3000);
    let head = format!(
        "Received: from x by y for <bob@here.test>\r\nDKIM-Signature: v=1; a=rsa-sha256; d=example.com; s=s1;\r\n\ti=ann.lee@example.com; z=Subject:Secret=20plans; h=From:Subject; b={long}\r\n\
         From: Ann Lee <Ann.Lee@example.com>\r\nTo: Bob <bob@here.test>\r\nSubject: Secret plans\r\nX-Note: carol@here.test\r\nDate: Tue, 1 Jan 2026 00:00:00 +0000\r\nMessage-ID: <1@example.com>\r\n --fail-x\r\n\r\n"
    );
    let block = header_block(&sample(&head), KEY);
    let author = hide(KEY, "ann.lee@example.com").unwrap();
    for no in ["bob", "here.test", "carol", "Ann", "ann.lee", "Secret"] {
        assert!(!block.contains(no), "{no}: {block}");
    }
    for yes in ["Received: [REDACTED]\r\n", "To: [REDACTED]\r\n", "Subject: [REDACTED]\r\n", "X-Note: [REDACTED]\r\n", "Date: Tue, 1 Jan 2026 00:00:00 +0000\r\n", "Message-ID: <1@example.com>", "d=example.com;", "h=From:Subject;"] {
        assert!(block.contains(yes), "{yes}: {block}");
    }
    assert!(block.contains(&format!("From: <{author}>\r\n")) && block.contains(&format!("i={author};")), "{block}");
    assert!(block.split("\r\n").all(|l| l.len() < 998 && !l.starts_with("--")), "{block}");
    // The same person looks the same, and nobody else does.
    assert_eq!(hide(KEY, "ANN.LEE@example.com").unwrap(), author);
    assert_ne!(hide(b"other", "ann.lee@example.com").unwrap(), author);
    assert!(author.ends_with("@example.com") && hide(KEY, "nobody").is_none() && hide(KEY, "a@b c").is_none());

    let huge: String = (0..100_000).map(|i| format!("X-{i}: y\r\n")).collect();
    assert!(header_block(&sample(&huge), KEY).len() <= MAX_HEADER + 200);
}

#[test]
fn reports_have_the_fields_asked_for() {
    let f = sample("From: x@example.com\r\n\r\n");
    let mail = String::from_utf8(message(&f, KEY, "mx.here.test", "postmaster@here.test", "fail@example.com", &[("example.com".into(), "v=spf1 exp=\"\\ -all".into())])).unwrap();
    let hidden = |a: &str| hide(KEY, a).unwrap();
    for part in [
        "Content-Type: multipart/report; report-type=feedback-report;",
        "Auto-Submitted: auto-generated\r\n",
        "Feedback-Type: auth-failure\r\n",
        "Version: 1\r\n",
        "Auth-Failure: dmarc\r\n",
        "Authentication-Results: mx.here.test;\r\n\tdmarc=fail header.from=example.com\r\n",
        "Identity-Alignment: dkim, spf\r\n",
        &format!("DKIM-Domain: example.com\r\nDKIM-Identity: {}\r\nDKIM-Selector: s1\r\n", hidden("ann.lee@example.com")),
        "SPF-DNS: txt : example.com :\r\n\t\"v=spf1 exp=\\\"\\\\ -all\"\r\n",
        &format!("Original-Mail-From: <{}>\r\n", hidden("bounce+bob=here.test@example.com")),
        "Source-IP: 2001:db8::1\r\n",
        "Reported-Domain: example.com\r\n",
        "Incidents: 3\r\n",
        "Delivery-Result: reject\r\n",
        "Content-Type: text/rfc822-headers\r\n",
    ] {
        assert!(mail.contains(part), "{part}: {mail}");
    }
    assert!(automatic(mail.as_bytes()), "no report about a report");
    assert!(automatic(b"Auto-Submitted: auto-replied\r\n\r\n") && !automatic(b"Auto-Submitted: no\r\nSubject: x\r\n\r\n"));
}

#[tokio::test]
async fn spf_records_follow_includes_and_stop() {
    let mut zone: std::collections::HashMap<String, Vec<String>> = Default::default();
    zone.insert("example.com".into(), vec!["unrelated".into(), "v=spf1 include:_spf.example.com include:%{i}.example.com ~all".into()]);
    zone.insert("_spf.example.com".into(), vec!["v=spf1 include:example.com ip4:192.0.2.1 redirect=gone.example.com".into()]);
    for i in 0..30 {
        zone.insert(format!("n{i}.test"), vec![format!("v=spf1 include:n{}.test -all", i + 1)]);
    }
    let auth = authenticator(fake_dns(zone).await);
    let names = async |d: &str| spf_records(&auth, d).await.into_iter().map(|r| r.0).collect::<Vec<_>>();
    assert_eq!(names("example.com").await, ["example.com", "_spf.example.com"]);
    assert_eq!(names("n0.test").await.len(), MAX_SPF_RECORDS);
    assert!(names("nowhere.test").await.is_empty());
}

/// What's wanted of a message from `ip` with these DKIM signatures, and the
/// machine-readable part of each report.
async fn asked(auth: &MessageAuthenticator, ip: &str, raw: &str, partial: bool) -> Vec<(About, String)> {
    use mail_auth::spf::verify::SpfParameters;
    let msg = mail_auth::AuthenticatedMessage::parse(raw.as_bytes()).unwrap();
    let ip = ip.parse().unwrap();
    let sender = crate::dav::imip::author_of(raw.as_bytes()).unwrap();
    let domain = crate::util::domain_of(&sender);
    let spf = auth.verify_spf(SpfParameters::mail_from(ip, "helo.test", "mx.here.test", &sender)).await;
    let dkim = auth.verify_dkim(&msg).await;
    let dmarc = auth.verify_dmarc(mail_auth::dmarc::verify::DmarcParameters::new(&msg, &dkim, domain, &spf)).await;
    let seen = Seen { ip, dmarc: &dmarc, dkim: &dkim, spf: &spf, envelope_from: domain, spf_domain: domain, applied: mail_auth::dmarc::Policy::None };
    let rec = dmarc.record().unwrap();
    let told = |a| feedback(&failure(a, &seen, rec, &sender, raw.as_bytes()).unwrap(), KEY, "mx.here.test", &[]);
    wanted(&seen, rec, partial).into_iter().map(|a| (a, told(a))).collect()
}

#[tokio::test]
async fn fo_decides_what_is_reported() {
    use base64::Engine;
    let (private, public) = crate::smtp::delivery::generate_dkim_ed25519().unwrap();
    let mut zone: HashMap<String, Vec<String>> = HashMap::new();
    let domains = [("f0.test", "0"), ("f1.test", "1"), ("fd.test", "d"), ("fs.test", "s"), ("fds.test", "d:s")];
    for (d, fo) in domains {
        zone.insert(format!("_dmarc.{d}"), vec![format!("v=DMARC1; p=none; fo={fo}; ruf=mailto:r@{d}")]);
        zone.insert(d.into(), vec!["v=spf1 ip4:192.0.2.1 -all".into()]);
        zone.insert(format!("k._domainkey.{d}"), vec![format!("v=DKIM1; k=ed25519; p={public}")]);
    }
    zone.insert("k._domainkey.list.test".into(), vec![format!("v=DKIM1; k=ed25519; p={public}")]);
    let auth = authenticator(fake_dns(zone).await);
    let sign = |d: &str, raw: String| {
        let der = base64::engine::general_purpose::STANDARD.decode(&private).unwrap();
        let key = mail_auth::crypto::Ed25519Key::from_pkcs8_der(&der).unwrap();
        let s = mail_auth::dkim::DkimSigner::from_key(key).domain(d).selector("k").headers(["From", "Subject"]).sign(raw.as_bytes()).unwrap();
        mail_auth::headers::HeaderWriter::to_header(&s) + &raw
    };
    let plain = |d: &str| format!("From: <ann@{d}>\r\nSubject: hi\r\n\r\nHello\r\n");
    let changed = |raw: String| raw.replace("Hello", "Hullo");
    use About::*;
    let (home, away) = ("192.0.2.1", "192.0.2.9");
    type Case<'a> = (&'a str, &'a str, &'a dyn Fn(&str) -> String, [&'a [About]; 5]);
    let cases: [Case<'_>; 6] = [
        ("both pass", home, &|d| sign(d, plain(d)), [&[], &[], &[], &[], &[]]),
        ("forwarded", away, &|d| sign(d, plain(d)), [&[], &[Dmarc], &[], &[Spf], &[Spf]]),
        ("changed", home, &|d| changed(sign(d, plain(d))), [&[], &[Dmarc], &[Dkim], &[], &[Dkim]]),
        ("unsigned", home, &plain, [&[], &[Dmarc], &[], &[], &[]]),
        ("a list's signature broken", home, &|d| sign(d, changed(sign("list.test", plain(d)))), [&[], &[], &[Dkim], &[], &[Dkim]]),
        ("nothing passes", away, &|d| changed(sign(d, plain(d))), [&[Dmarc], &[Dmarc], &[Dmarc], &[Dmarc], &[Dmarc]]),
    ];
    let mut told: HashMap<(&str, &str), String> = HashMap::new();
    for (name, ip, raw, wants) in cases {
        for ((d, _), want) in domains.iter().zip(wants) {
            let got = asked(&auth, ip, &raw(d), true).await;
            assert_eq!(got.iter().map(|g| g.0).collect::<Vec<_>>(), want, "{name} {d}");
            let off = asked(&auth, ip, &raw(d), false).await;
            assert_eq!(off.len(), usize::from(name == "nothing passes"), "{name} {d}");
            told.extend(got.into_iter().map(|g| ((name, *d), g.1)));
        }
    }
    for (case, parts) in [
        (("forwarded", "f1.test"), ["Auth-Failure: dmarc\r\n", "\tdmarc=pass header.from=f1.test\r\n", "Identity-Alignment: spf\r\n"]),
        (("forwarded", "fs.test"), ["Auth-Failure: spf\r\n", "\tspf=fail smtp.mailfrom=fs.test\r\n", "Identity-Alignment: spf\r\n"]),
        (("changed", "f1.test"), ["Auth-Failure: dmarc\r\n", "DKIM-Domain: f1.test\r\nDKIM-Identity: @f1.test\r\nDKIM-Selector: k\r\n", "Identity-Alignment: dkim\r\n"]),
        (("changed", "fd.test"), ["Auth-Failure: bodyhash\r\n", "\tdkim=neutral header.d=fd.test header.s=k\r\n", "DKIM-Domain: fd.test\r\n"]),
        (("a list's signature broken", "fd.test"), ["Auth-Failure: bodyhash\r\n", "DKIM-Domain: list.test\r\n", "Identity-Alignment: none\r\n"]),
        (("nothing passes", "fd.test"), ["Auth-Failure: dmarc\r\n", "\tdmarc=fail header.from=fd.test\r\n", "Identity-Alignment: dkim, spf\r\n"]),
    ] {
        for part in parts {
            assert!(told[&case].contains(part), "{case:?} {part}: {}", told[&case]);
        }
    }
}
