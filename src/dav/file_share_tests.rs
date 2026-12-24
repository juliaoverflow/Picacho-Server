//! Unit tests for src/dav/file_share.rs: what grants reach. End to end:
//! tests/file_sharing.rs.
use super::*;

#[test]
fn grants_hold_beneath_and_show_the_way() {
    let g = Grants(vec![("files/a/b".into(), Access::Read), ("files/a/b/c".into(), Access::ReadWrite), ("files/x%_".into(), Access::ReadWrite)]);
    let r = |p: &str| g.reach(p);
    assert_eq!((r("files"), r("files/a")), (Some(Access::List), Some(Access::List)));
    assert_eq!((r("files/a/b"), r("files/a/b/new")), (Some(Access::Read), Some(Access::Read)));
    assert_eq!((r("files/a/b/c"), r("files/a/b/c/d/e")), (Some(Access::ReadWrite), Some(Access::ReadWrite)));
    // Names that only start alike, or that LIKE would match.
    for out in ["files/a/bc", "files/a/other", "files/A/b", "files/xab", "files/x", "calendars", "file"] {
        assert_eq!(r(out), None, "{out}");
    }
    assert_eq!(g.at("files/a"), None);
    assert!(g.writes() && g.holds("files/a") && g.holds("files/a/b/c") && !g.holds("files/a/b/c/d"));
    // More above isn't taken away below.
    let g = Grants(vec![("files/a".into(), Access::ReadWrite), ("files/a/b".into(), Access::Read)]);
    assert_eq!(g.at("files/a/b/f"), Some(Access::ReadWrite));
}
