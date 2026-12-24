//! Unit tests for src/dav/copy_across.rs. End to end: tests/file_sharing.rs.
use super::*;

#[test]
fn destinations_on_other_servers_are_told_apart() {
    let ours = ["https://mail.example.test", "https://proxy.example.test:8443"];
    for here in ["/dav/files/a/x", "https://mail.example.test/dav/files/a/x", "https://MAIL.example.test:443/x", "https://proxy.example.test:8443/x", "https://me@mail.example.test/x"] {
        assert!(!elsewhere(here, &ours), "{here}");
    }
    for there in ["https://other.test/dav/files/a/x", "https://mail.example.test:8443/x", "https://mail.example.test@other.test/x", "https://other.test?https://mail.example.test/", "dav/files/a/x", ""] {
        assert!(elsewhere(there, &ours), "{there}");
    }
}
