use super::*;
use crate::bimi::tests::{authenticator, fake_dns};
use mail_auth::dmarc::verify::DmarcParameters;
use mail_auth::spf::verify::SpfParameters;
use mail_auth::AuthenticatedMessage;
use std::collections::HashMap;

fn zone(records: &[(&str, &str)]) -> HashMap<String, Vec<String>> {
    let mut z: HashMap<String, Vec<String>> = HashMap::new();
    for (name, txt) in records {
        z.entry(name.to_string()).or_default().push(txt.to_string());
    }
    z
}

async fn dns(records: &[(&str, &str)]) -> MessageAuthenticator {
    authenticator(fake_dns(zone(records)).await)
}

const GOOD: &str = "192.0.2.1";

/// Mail from `from` (also the envelope sender) at `ip`, as it's counted:
/// the policy domain and the row.
async fn seen(auth: &MessageAuthenticator, ip: &str, from: &str, headers: &str, applied: Policy) -> Option<(String, Row, Published)> {
    let raw = format!("{headers}From: <{from}>\r\nTo: <bob@example.test>\r\nSubject: hi\r\n\r\nHello\r\n");
    let msg = AuthenticatedMessage::parse(raw.as_bytes()).unwrap();
    let ip: IpAddr = ip.parse().unwrap();
    let domain = crate::util::domain_of(from);
    let spf = auth.verify_spf(SpfParameters::mail_from(ip, "helo.test", "mx.example.test", from)).await;
    let dkim = auth.verify_dkim(&msg).await;
    let dmarc = auth.verify_dmarc(DmarcParameters::new(&msg, &dkim, domain, &spf)).await;
    let rec = dmarc.record()?.clone();
    let found = walk(auth, dmarc.domain()).await.unwrap();
    let at = policy_domain(&found, dmarc.domain(), &rec)?.to_string();
    let row = row(&Seen { ip, dmarc: &dmarc, dkim: &dkim, spf: &spf, envelope_from: domain, spf_domain: domain, applied }, &rec, &at)?;
    Some((at, row, Published::of(&rec)))
}

#[test]
fn tree_walks_skip_to_seven_labels() {
    assert_eq!(walk_names("mail.example.com"), ["mail.example.com", "example.com", "com"]);
    assert_eq!(walk_names("com"), Vec::<&str>::new());
    // RFC 9989 §4.10's example.
    let names = walk_names("a.b.c.d.e.f.g.h.i.j.mail.example.com");
    assert_eq!(names.len(), 8);
    assert_eq!((names[1], names[7]), ("g.h.i.j.mail.example.com", "com"));
    assert_eq!(walk_names("a.b.c.d.e.f.g.com")[1], "b.c.d.e.f.g.com");
}

#[tokio::test]
async fn reports_are_for_the_domain_whose_record_applied() {
    let auth = dns(&[
        ("_dmarc.example.com", "v=DMARC1; p=reject; sp=quarantine; rua=mailto:d@example.com"),
        ("_dmarc.own.example.com", "v=DMARC1; p=none; rua=mailto:d@example.com"),
        ("_dmarc.mid.example.com", "v=DMARC1; p=none; rua=mailto:mid@example.com"),
        ("_dmarc.bank", "v=DMARC1; p=reject; psd=y; rua=mailto:d@bank"),
        ("_dmarc.giant.bank", "v=DMARC1; p=quarantine; rua=mailto:d@giant.bank"),
        ("_dmarc.dept.big.test", "v=DMARC1; p=quarantine; psd=n; rua=mailto:d@big.test"),
        ("_dmarc.big.test", "v=DMARC1; p=reject; rua=mailto:d@big.test"),
        ("_dmarc.twin.test", "v=DMARC1; p=reject; rua=mailto:d@twin.test"),
        ("_dmarc.a.twin.test", "v=DMARC1; p=reject; rua=mailto:d@twin.test"),
    ])
    .await;
    for (from, at) in [
        ("example.com", "example.com"),
        ("news.example.com", "example.com"),
        ("own.example.com", "own.example.com"),
        // Under a domain with a record, still the organization's.
        ("x.mid.example.com", "example.com"),
        ("a.b.c.d.e.f.g.h.i.example.com", "example.com"),
        // The organization's under a public suffix with a record, else the suffix's.
        ("mail.giant.bank", "giant.bank"),
        ("small.bank", "bank"),
        ("mail.dept.big.test", "dept.big.test"),
        ("b.a.twin.test", "twin.test"),
    ] {
        assert_eq!(seen(&auth, GOOD, &format!("a@{from}"), "", Policy::None).await.unwrap().0, at, "{from}");
    }
    assert!(seen(&auth, GOOD, "a@elsewhere.test", "", Policy::None).await.is_none());
}

#[tokio::test]
async fn rows_tell_alignment_and_what_was_done() {
    let auth = dns(&[
        ("example.com", "v=spf1 ip4:192.0.2.1 -all"),
        ("_dmarc.example.com", "v=DMARC1; p=reject; rua=mailto:d@example.com"),
        ("_dmarc.test.example", "v=DMARC1; p=quarantine; sp=none; t=y; adkim=s; fo=d:s; rua=mailto:d@test.example"),
        ("other.example", "v=spf1 ip4:192.0.2.1 -all"),
        ("_dmarc.norecord.example", "v=DMARC1; rua=mailto:d@norecord.example"),
    ])
    .await;
    let (_, row, policy) = seen(&auth, GOOD, "a@example.com", "", Policy::None).await.unwrap();
    assert_eq!((row.disposition.as_str(), row.spf_aligned, row.dkim_aligned), ("pass", true, false));
    assert_eq!(row.spf, Some(("example.com".into(), "pass".into())));
    assert!(row.reasons.is_empty());
    assert_eq!((policy.p.as_str(), policy.sp.as_str(), policy.np.as_str(), policy.fo.as_str(), policy.testing), ("reject", "reject", "reject", "0", false));

    let (_, row, _) = seen(&auth, "198.51.100.7", "a@example.com", "", Policy::Reject).await.unwrap();
    assert_eq!((row.disposition.as_str(), row.spf_aligned), ("reject", false));
    assert_eq!(row.spf, Some(("example.com".into(), "fail".into())));
    assert!(row.reasons.is_empty());
    // Our settings didn't apply it.
    for applied in [Policy::Quarantine, Policy::None] {
        let (_, row, _) = seen(&auth, "198.51.100.7", "a@example.com", "", applied).await.unwrap();
        assert_eq!(row.disposition, applied.to_string());
        assert_eq!(row.reasons, [("local_policy".to_string(), String::new())]);
    }
    // Test mode did.
    let (_, row, policy) = seen(&auth, GOOD, "a@test.example", "", Policy::None).await.unwrap();
    assert_eq!((row.disposition.as_str(), row.reasons[0].0.as_str(), row.reasons.len()), ("none", "policy_test_mode", 1));
    assert!(policy.testing);
    assert_eq!((policy.adkim.as_str(), policy.aspf.as_str(), policy.fo.as_str(), policy.sp.as_str()), ("s", "r", "d:s", "none"));
    // A subdomain's policy was none anyway.
    let (_, row, _) = seen(&auth, GOOD, "a@sub.test.example", "", Policy::None).await.unwrap();
    assert!(row.reasons.is_empty(), "{row:?}");
    // Reports only: counts as p=none.
    let (_, row, policy) = seen(&auth, GOOD, "a@norecord.example", "", Policy::None).await.unwrap();
    assert_eq!((policy.p.as_str(), row.disposition.as_str(), row.reasons.len()), ("none", "none", 0));
}

#[tokio::test]
async fn signatures_come_by_priority_and_only_with_real_names() {
    let (private, public) = crate::smtp::delivery::generate_dkim_ed25519().unwrap();
    let key = format!("v=DKIM1; k=ed25519; p={public}");
    let auth = dns(&[
        ("_dmarc.example.com", "v=DMARC1; p=none; rua=mailto:d@example.com"),
        ("s._domainkey.example.com", &key),
        ("s._domainkey.mail.example.com", &key),
        ("s._domainkey.other.test", &key),
    ])
    .await;
    let body = "From: <a@example.com>\r\nTo: <bob@example.test>\r\nSubject: hi\r\n\r\nHello\r\n";
    let sign = |domain: &str| {
        use base64::Engine;
        let der = base64::engine::general_purpose::STANDARD.decode(&private).unwrap();
        let key = mail_auth::crypto::Ed25519Key::from_pkcs8_der(&der).unwrap();
        let s = mail_auth::dkim::DkimSigner::from_key(key).domain(domain).selector("s").headers(["From", "Subject"]).sign(body.as_bytes()).unwrap();
        mail_auth::headers::HeaderWriter::to_header(&s)
    };
    let headers = [sign("gone.example.com"), sign("evil name<x>.test"), sign("other.test"), sign("mail.example.com"), sign("Example.COM")].concat();
    let (_, row, _) = seen(&auth, GOOD, "a@example.com", &headers, Policy::None).await.unwrap();
    let got: Vec<_> = row.signatures.iter().map(|s| (s.domain.as_str(), s.selector.as_str(), s.result.as_str())).collect();
    assert_eq!(got, [("example.com", "s", "pass"), ("mail.example.com", "s", "pass"), ("other.test", "s", "pass"), ("gone.example.com", "s", "permerror")]);
    assert!(row.dkim_aligned && !row.spf_aligned);
}

#[tokio::test]
async fn others_get_reports_only_if_they_agreed() {
    let auth = dns(&[
        ("_dmarc.example.com", "v=DMARC1; p=none"),
        ("example.com._report._dmarc.agreed.test", "v=DMARC1"),
        ("example.com._report._dmarc.moved.test", "v=DMARC1; rua=mailto:new@moved.test"),
        ("example.com._report._dmarc.passed-on.test", "v=DMARC1; rua=mailto:victim@elsewhere.test"),
        ("example.com._report._dmarc.wrong.test", "v=spf1 -all"),
        ("_dmarc.bank", "v=DMARC1; p=none; psd=y"),
    ])
    .await;
    let to = async |domain: &str, org: &str, to: &str| destination(&auth, domain, Some(org), to, DmarcRecord::rua).await;
    let here = async |a: &str| to("example.com", "example.com", a).await;
    assert_eq!(here("d@example.com").await.as_deref(), Some("d@example.com"));
    assert_eq!(here("d@reports.example.com").await.as_deref(), Some("d@reports.example.com"));
    assert_eq!(here("d@agreed.test").await.as_deref(), Some("d@agreed.test"));
    assert_eq!(here("d@moved.test").await.as_deref(), Some("new@moved.test"));
    for no in ["d@passed-on.test", "d@wrong.test", "victim@elsewhere.test", "d@notexample.com", "d@com", "nobody", "a b@example.com"] {
        assert_eq!(here(no).await, None, "{no}");
    }
    // Failure reports go by the other record's ruf (RFC 9991 §5).
    let auth2 = dns(&[("example.com._report._dmarc.moved.test", "v=DMARC1; rua=mailto:new@moved.test; ruf=mailto:fail@moved.test"), ("_dmarc.example.com", "v=DMARC1; p=none")]).await;
    assert_eq!(destination(&auth2, "example.com", Some("example.com"), "d@moved.test", DmarcRecord::ruf).await.as_deref(), Some("fail@moved.test"));
    // Two organizations under one public suffix are strangers; a subdomain's
    // policy may name the organization's address.
    assert_eq!(to("a.bank", "a.bank", "d@b.bank").await, None);
    assert_eq!(to("sub.example.com", "example.com", "d@example.com").await.as_deref(), Some("d@example.com"));
    let long = format!("{}.example.com", vec!["a".repeat(60); 3].join("."));
    assert_eq!(to(&long, "example.com", &format!("d@{}.test", "b".repeat(60))).await, None);
    // Many addresses: the first few, each once.
    let many: Vec<String> = (0..20).map(|i| format!("mailto:d{}@example.com", i / 2)).collect();
    let auth = dns(&[("_dmarc.example.com", &format!("v=DMARC1; p=none; rua={}", many.join(",")))]).await;
    let rec = record_at(&auth, "example.com").await.unwrap().unwrap();
    assert_eq!(destinations(&auth, "example.com", &rec, DmarcRecord::rua).await, ["d0@example.com", "d1@example.com", "d2@example.com"]);
}

/// A report with everything in it.
fn sample() -> String {
    let policy = Published { p: "reject".into(), sp: "quarantine".into(), np: "reject".into(), adkim: "r".into(), aspf: "s".into(), fo: "1".into(), testing: true };
    let signature = |domain: &str, selector: &str, result: &str| Signature { domain: domain.into(), selector: selector.into(), result: result.into() };
    let rows = [
        (
            Row {
                source_ip: "192.0.2.1".into(),
                disposition: "pass".into(),
                dkim_aligned: true,
                spf_aligned: false,
                reasons: vec![],
                header_from: "news.example.com".into(),
                envelope_from: "bounce.example.com".into(),
                signatures: vec![signature("example.com", "s1", "pass"), signature("other.test", "s2", "fail")],
                spf: Some(("bounce.example.com".into(), "softfail".into())),
            },
            7,
        ),
        (
            Row {
                source_ip: "2001:db8::1".into(),
                disposition: "none".into(),
                reasons: vec![("policy_test_mode".into(), "t=y".into()), ("local_policy".into(), String::new())],
                header_from: "example.com".into(),
                ..Default::default()
            },
            2,
        ),
    ];
    to_xml(&Report { org_name: "Mail & <Co>", email: "postmaster@example.test", report_id: "20261222.example.com.1", begin: 1, end: 86400, domain: "example.com", policy: &policy, rows: &rows })
}

#[test]
fn reports_follow_the_schema() {
    let xml = sample();
    let version = env!("CARGO_PKG_VERSION");
    let want = format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<feedback xmlns=\"urn:ietf:params:xml:ns:dmarc-2.0\"><version>1.0</version>\
         <report_metadata><org_name>Mail &amp; &lt;Co&gt;</org_name><email>postmaster@example.test</email><report_id>20261222.example.com.1</report_id>\
         <date_range><begin>1</begin><end>86400</end></date_range><generator>Picacho Server {version}</generator></report_metadata>\
         <policy_published><domain>example.com</domain><discovery_method>treewalk</discovery_method><p>reject</p><sp>quarantine</sp><np>reject</np><fo>1</fo><adkim>r</adkim><aspf>s</aspf><testing>y</testing></policy_published>\
         <record><row><source_ip>192.0.2.1</source_ip><count>7</count><policy_evaluated><disposition>pass</disposition><dkim>pass</dkim><spf>fail</spf></policy_evaluated></row>\
         <identifiers><header_from>news.example.com</header_from><envelope_from>bounce.example.com</envelope_from></identifiers>\
         <auth_results><dkim><domain>example.com</domain><selector>s1</selector><result>pass</result></dkim><dkim><domain>other.test</domain><selector>s2</selector><result>fail</result></dkim>\
         <spf><domain>bounce.example.com</domain><scope>mfrom</scope><result>softfail</result></spf></auth_results></record>\
         <record><row><source_ip>2001:db8::1</source_ip><count>2</count><policy_evaluated><disposition>none</disposition><dkim>fail</dkim><spf>fail</spf>\
         <reason><type>policy_test_mode</type><comment>t=y</comment></reason><reason><type>local_policy</type></reason></policy_evaluated></row>\
         <identifiers><header_from>example.com</header_from><envelope_from></envelope_from></identifiers><auth_results></auth_results></record></feedback>"
    );
    assert_eq!(xml, want);
    // And our own reading of it.
    let doc = crate::xml::parse(xml.as_bytes()).unwrap();
    let (org, id, domain, begin, end, summary) = crate::reports::summarize_dmarc(&doc).unwrap();
    assert_eq!((org.as_str(), id.as_str(), domain.as_str(), begin, end), ("Mail & <Co>", "20261222.example.com.1", "example.com", 1, 86400));
    assert_eq!((&summary["messages"], &summary["passed"]), (&serde_json::json!(9), &serde_json::json!(7)));
    assert_eq!(summary["records"][0]["disposition"], "pass");
}

#[tokio::test]
async fn rows_are_counted_and_bounded() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = crate::config::Config::default();
    cfg.storage.data_dir = dir.path().to_path_buf();
    let state = crate::state::AppState::new(cfg).await.unwrap();
    let row = |ip: &str| Row { source_ip: ip.into(), header_from: "example.com".into(), ..Default::default() };
    let (old, new) = (Published { p: "none".into(), ..Default::default() }, Published { p: "reject".into(), ..Default::default() });
    for _ in 0..3 {
        count(&state, "2026-01-01", "example.com", &row("192.0.2.1"), &old).await.unwrap();
    }
    sqlx::query("UPDATE dmarc_rows SET last_seen = last_seen - 60").execute(&state.db.pool).await.unwrap();
    count(&state, "2026-01-01", "example.com", &row("192.0.2.2"), &new).await.unwrap();
    let (got, policy) = rows(&state, "2026-01-01", "example.com").await.unwrap();
    assert_eq!(got, [(row("192.0.2.1"), 3), (row("192.0.2.2"), 1)]);
    assert_eq!(policy, new, "the last policy seen");

    // Full: new rows are left out, known ones still count.
    let fill = format!(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < {MAX_ROWS_PER_DOMAIN}) INSERT INTO dmarc_rows (day, domain, hash, data, policy, count, last_seen) SELECT '2026-01-01', 'example.com', 'h' || i, '{{}}', '{{}}', 1, 0 FROM n"
    );
    sqlx::query(sqlx::AssertSqlSafe(fill)).execute(&state.db.pool).await.unwrap();
    count(&state, "2026-01-01", "example.com", &row("192.0.2.3"), &new).await.unwrap();
    count(&state, "2026-01-01", "example.com", &row("192.0.2.1"), &new).await.unwrap();
    count(&state, "2026-01-01", "example.org", &row("192.0.2.3"), &new).await.unwrap();
    let n = |ip: &'static str, domain: &'static str| {
        let (pool, data) = (state.db.pool.clone(), serde_json::to_string(&row(ip)).unwrap());
        async move { sqlx::query("SELECT count FROM dmarc_rows WHERE data = $1 AND domain = $2").bind(data).bind(domain).fetch_optional(&pool).await.unwrap().map(|r| r.get::<i64, _>(0)) }
    };
    assert_eq!((n("192.0.2.3", "example.com").await, n("192.0.2.1", "example.com").await, n("192.0.2.3", "example.org").await), (None, Some(4), Some(1)));
}

#[test]
fn counts_in_reports_cant_overflow() {
    let record = |n: &str| format!("<record><row><count>{n}</count><policy_evaluated><dkim>pass</dkim></policy_evaluated></row></record>");
    let xml = format!("<feedback>{}{}{}</feedback>", record("9223372036854775807"), record("5"), record("-9223372036854775808"));
    let (.., summary) = crate::reports::summarize_dmarc(&crate::xml::parse(xml.as_bytes()).unwrap()).unwrap();
    assert_eq!((&summary["messages"], &summary["failed"]), (&serde_json::json!(i64::MAX), &serde_json::json!(0)));
}

/// What strangers choose of a report we send, and all of one we get.
#[test]
fn fuzzed() {
    use crate::fuzz;
    const TEXTS: &[&str] = &["example.com", "Mail & <Co>", "]]>", "<!--", "&amp;", "&#0;", "\0\u{b}\u{1f}", "\u{fffe}\u{ffff}", "é\u{85}\u{2028}", "\r", "\r\n", "\t", "\"'", "<?xml", "a..b", "", " x ", "\u{202e}", "_dmarc.x", "-a.com"];
    const WORDS: &[&[u8]] = &[
        b"<", b">", b"/>", b"</record>", b"<record>", b"<row>", b"<count>", b"9223372036854775807", b"-9223372036854775808", b"&", b"&#x10FFFF;", b"&#xD800;", b"&#0;", b"&a;", b"<![CDATA[", b"]]>", b"<!--", b"-->", b"<!DOCTYPE a [<!ENTITY a \"b\">]>", b"<?xml version=\"1.0\"?>", b"xmlns:a=\"b\" ",
        b"xmlns=\"\"", b"a=\"b\" ", b"<a:b>", b"\0", b"\xff", b"\xef\xbb\xbf", b"\xff\xfe",
    ];
    let sample = sample();
    let record = &sample[sample.find("<record>").unwrap()..sample.find("</feedback>").unwrap()];
    fuzz::run("dmarc", 600, |r| {
        let text = |r: &mut fuzz::Rng| (0..r.below(4)).map(|_| r.pick(TEXTS)).collect::<String>();
        let named = |r: &mut fuzz::Rng| {
            let t = text(r);
            dns_name(&t).inspect(|n| assert!(!n.is_empty() && n.is_ascii() && !n.contains(|c: char| c.is_control() || " <>&\"'".contains(c)), "{t:?}: {n:?}"))
        };
        let rows: Vec<(Row, i64)> = (0..r.below(4))
            .map(|_| {
                let signatures = (0..r.below(4)).filter_map(|_| Some(Signature { domain: named(r)?, selector: named(r)?, result: "pass".into() })).collect();
                let row = Row { source_ip: "192.0.2.1".into(), disposition: "none".into(), header_from: named(r).unwrap_or_default(), envelope_from: named(r).unwrap_or_default(), signatures, spf: named(r).map(|d| (d, "fail".into())), reasons: vec![("other".into(), text(r))], ..Default::default() };
                assert_eq!(serde_json::from_str::<Row>(&serde_json::to_string(&row).unwrap()).unwrap(), row);
                (row, 1 + r.below(1000) as i64)
            })
            .collect();
        let (org, domain) = (text(r), named(r).unwrap_or_default());
        let xml = to_xml(&Report { org_name: &org, email: "a@b.example", report_id: "1", begin: 1, end: 2, domain: &domain, policy: &Published::default(), rows: &rows });
        // Only what XML 1.0 allows, and it reads back as it was.
        assert!(xml.chars().all(|c| matches!(c, '\t' | '\n' | '\r' | ' '..='\u{d7ff}' | '\u{e000}'..='\u{fffd}' | '\u{10000}'..)), "{org:?}");
        let doc = crate::xml::parse(xml.as_bytes()).unwrap();
        let (_, id, d, begin, end, summary) = crate::reports::summarize_dmarc(&doc).unwrap();
        assert_eq!((id.as_str(), &d, begin, end), ("1", &domain, 1, 2));
        assert_eq!(summary["messages"], rows.iter().map(|(_, n)| n).sum::<i64>());
        let records = summary["records"].as_array().unwrap();
        assert!(records.len() == rows.len() && records.iter().zip(&rows).all(|(s, (row, _))| s["header_from"] == *row.header_from));

        let mut hostile = if r.one_in(2) { xml.into_bytes() } else { sample.clone().into_bytes() };
        if r.one_in(10) {
            let most = if fuzz::long() { 1 << (12 + r.below(8)) } else { 1 << 15 };
            let many = fuzz::repeated(r, record.as_bytes(), WORDS, most);
            let at = r.below(hostile.len());
            hostile.splice(at..at, many);
        }
        fuzz::mutate(r, &mut hostile, WORDS, &[record.as_bytes()]);
        let hostile = String::from_utf8_lossy(&hostile).into_owned();
        if let Ok(doc) = fuzz::bounded("xml", hostile.len(), 200, || crate::xml::parse(hostile.as_bytes())) {
            fuzz::bounded("summary", hostile.len(), 400, || crate::reports::summarize_dmarc(&doc));
            // Written out, it's read as the same again, but for characters
            // XML can't have, which are left out the first time.
            let read = |xml: &str| crate::xml::parse(xml.as_bytes()).unwrap_or_else(|e| panic!("{e}: {xml}")).to_xml();
            let again = read(&doc.to_xml());
            assert_eq!(read(&again), again);
        }
        let packed = if r.one_in(2) { crate::reports::gzip(hostile.as_bytes()) } else { hostile.into_bytes() };
        let _ = crate::reports::decompress(r.pick(&["r.xml.gz", "r.zip", "r.xml"]), r.pick(&["application/gzip", "application/zip", "text/xml"]), &packed);
    });
}
