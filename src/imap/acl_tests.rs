use super::*;

#[test]
fn rights() {
    assert_eq!(normalize("rl").as_deref(), Some("lr"));
    assert_eq!(normalize("c").as_deref(), Some("kx"));
    assert_eq!(normalize("lrd").as_deref(), Some("lrte"));
    assert!(normalize("lrQ").is_none());
    assert!(valid_entry("/private/comment"));
    assert!(!valid_entry("/other/x"));
    assert!(!valid_entry("/shared/a//b"));
}

#[test]
fn negative_identifiers() {
    assert!(is_negative("-anyone"));
    assert!(!is_negative("anyone"));
    assert_eq!(subject("-bob@example.test"), "bob@example.test");
    assert_eq!(subject("bob@example.test"), "bob@example.test");
}

#[test]
fn effective_rights_subtract_negative_entries() {
    // Union of positive entries.
    assert_eq!(effective([("anyone", "lr"), ("bob@example.test", "ws")]), "lrsw");
    // Minus the union of negative ones (RFC 4314 §2).
    assert_eq!(effective([("anyone", "lrswi"), ("-bob@example.test", "wi")]), "lrs");
    assert_eq!(effective([("bob@example.test", "lrswi"), ("-anyone", "s"), ("-authenticated", "i")]), "lrw");
    // A negative entry wins over a positive one for the same identifier.
    assert_eq!(effective([("bob@example.test", "lr"), ("-bob@example.test", "lr")]), "");
    // Obsolete letters expand on both sides.
    assert_eq!(effective([("anyone", "lrc"), ("-anyone", "x")]), "lrk");
    // Negative entries alone grant nothing.
    assert_eq!(effective([("-anyone", "l")]), "");
    assert_eq!(effective(std::iter::empty()), "");
}
