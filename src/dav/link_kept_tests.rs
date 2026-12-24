//! Unit tests for src/dav/link_kept.rs. End to end: tests/dav_links.rs.
use super::*;

#[test]
fn tokens_open_only_where_they_belong() {
    let (key, token) = ([7u8; 32], crate::util::random_token());
    let kept = seal(&key, &token, &place(1, 2)).unwrap();
    assert!(!kept.contains(&token) && !kept.contains(&hex::encode(&token)));
    assert_ne!(seal(&key, &token, &place(1, 2)).unwrap(), kept, "never the same twice");
    assert_eq!(open(&key, &kept, &place(1, 2)).as_deref(), Some(token.as_str()));
    assert_eq!(open(&key, &kept, &place(2, 2)), None);
    assert_eq!(open(&key, &kept, &place(1, 3)), None);
    assert_eq!(open(&[8u8; 32], &kept, &place(1, 2)), None);
    for bad in ["", "00", "zz", &kept[..24], &kept[..kept.len() - 2]] {
        assert_eq!(open(&key, bad, &place(1, 2)), None, "{bad}");
    }
}
