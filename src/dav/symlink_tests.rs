//! Unit tests for src/dav/symlink.rs. End to end: tests/files_extras.rs.
use super::*;

fn t(s: &[&str]) -> Vec<String> {
    s.iter().map(|x| x.to_string()).collect()
}

#[test]
fn targets_are_paths() {
    for good in [&["a"][..], &["", "a", "b"], &["..", "..", "a"], &[""], &["nowhere", "at all"]] {
        assert_eq!(refused(&t(good)), None, "{good:?}");
        assert_eq!(target_of(&content(&t(good))), t(good));
    }
    for bad in [&[][..], &["a", ""], &["a/b"], &["."], &["a\nb"], &["a\0"]] {
        assert!(refused(&t(bad)).is_some(), "{bad:?}");
    }
    assert!(refused(&vec!["a".to_string(); MAX_ELEMENTS + 1]).is_some());
    assert!(refused(&["a".repeat(MAX_TARGET)]).is_some());
    assert_eq!(content(&t(&["", "a", "b"])), "/a/b");
    assert_eq!(content(&t(&[""])), "/");
}
