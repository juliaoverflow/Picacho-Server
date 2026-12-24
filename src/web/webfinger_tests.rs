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
