//! WebFinger queries: what is a URI, which domain it belongs to, `rel`.
use super::*;

fn of(resource: &str) -> Option<Option<String>> {
    parse(&format!("resource={resource}")).map(|a| a.domain)
}

#[test]
fn the_apps_query() {
    // As ../Picacho/src/sync/webfinger.rs writes it.
    let asked = parse("resource=acct%3Aa%252Bb%2526c%253Dd%40Example.com&rel=http%3A%2F%2Fopenid.net%2Fspecs%2Fconnect%2F1.0%2Fissuer").unwrap();
    assert_eq!(asked, Asked { resource: "acct:a%2Bb%26c%3Dd@Example.com".into(), domain: Some("example.com".into()), issuer: true });
}

#[test]
fn domains_of_resources() {
    let ours = |r: &str| of(r).unwrap().as_deref() == Some("example.com");
    for r in [
        "acct:ana@example.com",
        "acct:ana+tag@example.com",
        "ACCT:ana@EXAMPLE.com.",
        "acct%3Aana%40example.com",
        "acct:ana@ex%2561mple.com",
        "https://example.com",
        "https://example.com:8443/ana%3Fx",
        "https://ana@example.com/",
    ] {
        assert!(ours(r), "{r}");
    }
    assert_eq!(of("acct:ana@b%25C3%25BCcher.example"), Some(Some("xn--bcher-kva.example".into())));
    assert_eq!(of("https://example.com@evil.example/"), Some(Some("evil.example".into())));
    // Hosts, but no domain names.
    for r in ["acct:ana@...", "acct:ana@example..com", "https://-a.example/"] {
        assert_eq!(of(r), Some(None), "{r}");
    }
    // URIs nothing is known about.
    for r in ["mailto:ana@example.com", "http://example.com/", "urn:x:example.com", "acct:ana@192.0.2.1", "https://[::1]/"] {
        assert_eq!(of(r), Some(None), "{r}");
    }
}

#[test]
fn malformed_requests() {
    for r in [
        "",
        "ana@example.com",
        "/ana",
        ":ana@example.com",
        "1cct:ana@example.com",
        "acct:",
        "acct:ana",
        "acct:@example.com",
        "acct:ana@",
        "acct:ana@example.com/x",
        "acct:ana@evil.example@example.com",
        "acct:a:b@example.com",
        "acct:%25zz@example.com",
        "acct:%25ff@example.com",
        "acct:ana%0d%0a@example.com",
        "acct:%22ana%22@example.com",
        "acct:%C3%BC@example.com",
        "https://",
        "https://exa%20mple.com/",
        "acct:ana@example.com%",
        "acct:ana@example.com%4",
        "acct:ana@example.com%ff",
    ] {
        assert_eq!(of(r), None, "{r}");
    }
    for q in ["", "resource", "rel=x", "Resource=acct:ana@example.com", "resource=acct:ana@example.com&resource=acct:ana@example.com"] {
        assert_eq!(parse(q), None, "{q}");
    }
    assert!(parse(&format!("resource=acct:ana@example.com&x={}", "x".repeat(MAX_QUERY))).is_none());
}

#[test]
fn rel_filters_links() {
    let issuer = |rels: &str| parse(&format!("resource=acct:ana@example.com{rels}")).unwrap().issuer;
    let ours = "&rel=http://openid.net/specs/connect/1.0/issuer";
    assert!(issuer(""));
    assert!(issuer(ours));
    assert!(issuer(&format!("&rel=avatar{ours}")));
    assert!(issuer(&format!("{ours}&rel=avatar")));
    for other in ["&rel=avatar", "&rel=", "&rel=%zz", "&rel=http://openid.net/specs/connect/1.0/issuer/"] {
        assert!(!issuer(other), "{other}");
    }
}

#[test]
fn fuzzed() {
    use crate::fuzz;
    const QUERIES: &[&str] = &[
        "resource=acct%3Aa%252Bb%2526c%253Dd%40Example.com&rel=http%3A%2F%2Fopenid.net%2Fspecs%2Fconnect%2F1.0%2Fissuer",
        "resource=acct:ana@example.com", "resource=https://ana@example.com:8443/ana%3Fx", "resource=acct:ana@b%25C3%25BCcher.example", "resource=https://[::1]/", "rel=avatar&resource=mailto:ana@example.com", "resource=acct:ana@192.0.2.1",
    ];
    const WORDS: &[&[u8]] = &[b"%", b"%25", b"%0d%0a", b"%C3%BC", b"@", b":", b"/", b"&", b"=", b"resource=", b"rel=", b"acct:", b"https://", b"[", b"]", b".", b"xn--", b"\xc3\xa9", b"\\", b"?", b"#", b"%2525"];
    fuzz::run("webfinger", 8000, |r| {
        let mut q = r.pick(QUERIES).as_bytes().to_vec();
        if r.one_in(20) {
            let many = fuzz::repeated(r, &q, WORDS, MAX_QUERY);
            q = [&b"resource=acct:ana@"[..], &many].concat();
            q.truncate(MAX_QUERY + r.below(2));
        }
        let other = r.pick(QUERIES).as_bytes();
        fuzz::mutate(r, &mut q, WORDS, &[other]);
        let q = String::from_utf8_lossy(&q);
        let Some(asked) = fuzz::bounded("webfinger", q.len(), 100, || parse(&q)) else { return };
        // It goes back in the answer, and the domain to the database.
        assert!(q.len() <= MAX_QUERY && asked.resource.is_ascii() && !asked.resource.contains(|c: char| c.is_control() || c == ' ' || c == '"' || c == '\\' || c == '<'));
        if let Some(d) = &asked.domain {
            assert!(!d.is_empty() && d.is_ascii() && !d.contains(|c: char| c.is_ascii_uppercase() || c.is_whitespace() || c.is_control() || "@:/?#[]%\\<>".contains(c)), "{d:?} of {q}");
        }
        // Asked for as an app writes it, it's the same.
        let again: String = asked.resource.bytes().map(|b| format!("%{b:02X}")).collect();
        assert_eq!(parse(&format!("resource={again}")).map(|a| (a.resource, a.domain)), (3 * asked.resource.len() + 9 <= MAX_QUERY).then_some((asked.resource, asked.domain)));
    });
}
