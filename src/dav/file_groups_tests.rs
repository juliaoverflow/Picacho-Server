//! Unit tests for src/dav/file_groups.rs. End to end: tests/file_sharing.rs.
use super::*;

#[test]
fn a_groups_id_is_its_name_whatever_the_case() {
    let g = |n: &str| Group { key: key(n), name: n.into() };
    assert_eq!(g("Käse Team").id(), g(" käse TEAM ").id());
    assert_ne!(g("a").id(), g("b").id());
    let id = g("a, b/c").id();
    // RFC 8620 1.2.
    assert!(id.len() == 33 && id.bytes().all(|b| b.is_ascii_alphanumeric()), "{id}");
    assert_eq!(target(&g("a").href()), Some(Target::Group(g("a").id())));
}

#[test]
fn only_what_changed_is_told() {
    let v = |n: &[&str]| n.iter().map(|n| n.to_string()).collect::<Vec<_>>();
    assert_eq!(differing(&v(&["A", "b"]), &v(&["B ", "a"])), Vec::<String>::new());
    assert_eq!(differing(&v(&["A", "b"]), &v(&["b", "C"])), v(&["a", "c"]));
}
