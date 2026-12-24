//! Unit tests for src/dav/destination.rs. End to end: tests/file_sharing.rs.
use super::*;

fn asked(to: &str, more: &[(&'static str, &str)]) -> bool {
    let mut h = HeaderMap::new();
    h.insert("destination", HeaderValue::from_str(to).unwrap());
    for (k, v) in more {
        h.append(*k, HeaderValue::from_str(v).unwrap());
    }
    elsewhere(Some("https://mail.example.test/"), &h)
}

#[test]
fn destinations_on_other_servers_are_told_apart() {
    let host = ("host", "proxy.example.test:8443");
    for here in ["/dav/files/a/x", "https://mail.example.test/dav/files/a/x", "http://MAIL.example.test:443/x", "https://proxy.example.test:8443/x", "https://me@mail.example.test/x"] {
        assert!(!asked(here, &[host]), "{here}");
    }
    for there in ["https://other.test/dav/files/a/x", "https://mail.example.test:8443/x", "https://mail.example.test@other.test/x", "https://other.test?https://mail.example.test/", "dav/files/a/x", ""] {
        assert!(asked(there, &[host]), "{there}");
    }
    assert!(!elsewhere(None, &HeaderMap::new()), "no Destination is no other server");
}

#[test]
fn proxies_may_hide_the_name() {
    let to = "https://dav.example.test/x";
    for own in ["127.0.0.1:8080", "[::1]:8080", "[2001:db8::1]", "backend", "backend:8080", "localhost", ""] {
        assert!(!asked(to, &[("host", own)]), "{own}");
        // It said who was asked for, and that isn't it.
        assert!(asked(to, &[("host", own), ("x-forwarded-host", "other.test")]), "{own}");
    }
    assert!(asked(to, &[("host", "backend.example.test")]));
    for (k, v) in [
        ("x-forwarded-host", "dav.example.test"),
        ("x-forwarded-host", "edge.test, DAV.example.test:443"),
        ("forwarded", "for=192.0.2.1;host=dav.example.test;proto=https"),
        ("forwarded", "for=\"[2001:db8::1]:4711\", for=192.0.2.1; Host=\"dav.example.test:443\""),
    ] {
        assert!(!asked(to, &[("host", "backend.example.test"), (k, v)]), "{k}: {v}");
    }
}
