use super::*;
use crate::auth::{access, dav_access, Access, Reach, Service};

const ORIGIN: &str = "https://mail.example.com";

#[test]
fn audiences_are_exact() {
    let own = |host: Option<&str>| Own { origin: ORIGIN.into(), host: host.map(String::from) };
    let of = |a: &[&str]| named(&own(None), a);
    assert_eq!(of(&["https://mail.example.com/dav/"]), [DAV]);
    assert_eq!(of(&["https://mail.example.com/dav"]), [DAV]);
    assert_eq!(of(&["https://mail.example.com/dav/files/"]), [FILES]);
    assert_eq!(of(&["https://mail.example.com/.well-known/jmap", "https://mail.example.com/jmap/session", "https://mail.example.com/dav/"]), [DAV, JMAP]);
    for other in [
        "https://mail.example.com",
        "https://mail.example.com/",
        "https://mail.example.com/dav//",
        "https://mail.example.com/davenport",
        "https://mail.example.com/dav/calendars/sam@example.com/",
        "https://mail.example.com/dav/?x=1",
        "https://mail.example.com/jmap/api",
        "https://mail.example.com.evil.example/dav/",
        "https://mail.example.com:8443/dav/",
        "https://mail.example.com@evil.example/dav/",
        "https://evil.example/dav/",
        "http://mail.example.com/dav/",
        "/dav/",
        "",
    ] {
        assert!(of(&[other]).is_empty(), "{other}");
    }
    // The host name, only where it's taken, and only whole.
    let with_host = |a: &[&str]| named(&own(Some("mx.example.com")), a);
    assert!(of(&["mx.example.com"]).is_empty());
    assert_eq!(with_host(&["MX.example.com"]), [HOST]);
    assert_eq!(with_host(&["mx.example.com", "https://mail.example.com/dav/"]), [DAV, HOST]);
    for other in ["https://mx.example.com", "mx.example.com:993", "example.com", "a.mx.example.com", "mx.example.com.evil.example", ""] {
        assert!(with_host(&[other]).is_empty(), "{other}");
    }
}

#[test]
fn the_server_is_reached_at_the_origin() {
    assert!(is_at(ORIGIN, ORIGIN) && is_at("https://MAIL.example.com:443/", ORIGIN));
    for other in ["https://mail.example.com/mail", "http://mail.example.com", "https://mail.example.com:8080", "mail.example.com", ""] {
        assert!(!is_at(other, ORIGIN), "{other}");
    }
}

#[test]
fn a_token_for_an_endpoint_opens_it_alone() {
    let all = crate::resource::map_scopes("mail.read mail.labels mail.compose mail.send mail.settings calendar.write contacts.read files.write");
    let with = |marks: &[&str]| format!("{all} {}", marks.join(" "));
    let opens = |scopes: &str| -> Vec<Service> {
        [Service::Imap, Service::Smtp, Service::Jmap, Service::Sieve, Service::Dav, Service::Account].into_iter().filter(|s| access(scopes, *s) > Access::None).collect()
    };
    assert_eq!(opens(&all).len(), 6);
    assert_eq!(opens(&with(&[DAV])), [Service::Dav]);
    assert_eq!(opens(&with(&[FILES])), [Service::Dav]);
    assert_eq!(opens(&with(&[JMAP])), [Service::Jmap]);
    assert_eq!(opens(&with(&[DAV, JMAP])), [Service::Jmap, Service::Dav]);
    assert_eq!(opens(&with(&[HOST])), [Service::Imap, Service::Smtp, Service::Sieve]);
    assert_eq!(opens(&with(&[HOST, JMAP])), [Service::Imap, Service::Smtp, Service::Jmap, Service::Sieve]);
    // The files endpoint isn't the calendars'.
    let sections = |scopes: &str| ["files", "calendars", "addressbooks"].map(|s| dav_access(scopes, s));
    assert_eq!(sections(&with(&[FILES])), [Access::Write, Access::None, Access::None]);
    assert_eq!(sections(&with(&[DAV])), [Access::Write, Access::Write, Access::Read]);
    // Over JMAP, the token's own scopes count, as they do without a mark.
    assert_eq!(Reach::of(&with(&[JMAP])), Reach::of(&all));
    assert!(limited(&with(&[JMAP])) && !limited(&all));
    // A provider can't make the marks up.
    assert!(!limited(&crate::resource::map_scopes("@dav @jmap mail.read")));
}
