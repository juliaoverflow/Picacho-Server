use super::*;

#[test]
fn groups_are_below_their_principal() {
    assert_eq!(target("/dav/principals/Bob@example.test/calendar-proxy-read/"), Some(Target::Proxy("bob@example.test".into(), false)));
    assert_eq!(target(&href_group("bob@example.test", true)), Some(Target::Proxy("bob@example.test".into(), true)));
    for path in ["/dav/principals/bob/calendar-proxy", "/dav/principals/bob/calendar-proxy-read/x", "/dav/principals/bob/calendar-proxy-read/calendar-proxy-write"] {
        assert_eq!(target(path), None, "{path}");
    }
}
