//! Unit tests for src/za_collections.rs; the routes are exercised in
//! tests/server_extras.rs.
use super::*;

#[test]
fn hidden_comp_hides_events_tasks_and_notes_only() {
    for c in ["VEVENT", "VTODO", "vjournal"] {
        assert_eq!(hidden_comp(c), "VCALENDAR");
    }
    assert_eq!(hidden_comp("VCARD"), "VCARD");
    assert_eq!(hidden_comp(""), "");
}

#[test]
fn sealed_property_names_map_both_ways() {
    for (key, api) in SEALED_PROPS {
        assert_eq!(api_name(key), Some(*api));
        assert_eq!(prop_key(api), Some(*key));
    }
    assert_eq!(api_name("order"), None);
    assert_eq!(prop_key("displayname"), None);
}

#[test]
fn set_sealed_drops_plaintext_and_what_was_opened() {
    let mut props = Map::new();
    props.insert("displayname".into(), json!("Work"));
    props.insert("color".into(), json!("#336699"));
    props.insert(OPENED.into(), json!({"displayname": "Work"}));
    set_sealed(&mut props, 7, "displayname", Some("c2VhbGVk".into()));
    assert!(props.get("displayname").is_none());
    assert_eq!(props[OPENED], json!({}));
    assert_eq!(props[SEALED], json!({"account": 7, "props": {"displayname": "c2VhbGVk"}}));
    assert_eq!(props["color"], "#336699");
    set_sealed(&mut props, 7, "displayname", None);
    assert!(props.get(SEALED).is_none());
}

#[test]
fn published_free_busy_is_clipped_sorted_and_merged() {
    let p = Published::new(
        100,
        1000,
        vec![
            (50, 150, "BUSY".into()),
            (140, 200, "BUSY".into()),
            (300, 400, "BUSY-TENTATIVE".into()),
            (900, 2000, "BUSY".into()),
            (2000, 3000, "BUSY".into()),
        ],
    )
    .unwrap();
    assert_eq!(p.busy, vec![(100, 200, "BUSY".to_string()), (300, 400, "BUSY-TENTATIVE".to_string()), (900, 1000, "BUSY".to_string())]);
    let at = |t: i64| DateTime::from_timestamp(t, 0).unwrap();
    let w = p.within(at(150), at(350));
    assert_eq!(w, vec![(at(150), at(200), "BUSY".to_string()), (at(300), at(350), "BUSY-TENTATIVE".to_string())]);
    assert!(p.within(at(1000), at(5000)).is_empty());
}

#[test]
fn published_free_busy_refuses_what_isnt_one() {
    assert!(Published::new(100, 100, vec![]).is_err());
    assert!(Published::new(0, MAX_SPAN_DAYS * 86_400 + 1, vec![]).is_err());
    assert!(Published::new(0, 1000, vec![(10, 5, "BUSY".into())]).is_err());
    assert!(Published::new(0, 1000, vec![(1, 5, "FREE".into())]).is_err());
    assert!(Published::new(0, 1000, vec![(1, 5, "BUSY".into()); MAX_PERIODS + 1]).is_err());
    assert!(Published::new(0, MAX_SPAN_DAYS * 86_400, vec![]).is_ok());
}

#[test]
fn shared_folder_keys_open_with_the_sharee_key_and_label_only() {
    use hpke::{Kem, Serializable};
    let (sk, pk) = hpke::kem::X25519HkdfSha256::derive_keypair(&[3u8; 32]);
    let (sk, pk): ([u8; 32], [u8; 32]) = (sk.to_bytes().as_slice().try_into().unwrap(), pk.to_bytes().as_slice().try_into().unwrap());
    let folder_private = [5u8; 32];
    let label = share_label(4, "c12", 1, 9, 2);
    assert_eq!(label, "folder-share:4:c12:1:9:2");
    let sealed = seal_share(&pk, &folder_private, &label).unwrap();
    assert_eq!(open_share(&sk, &sealed, &label).unwrap().as_slice(), folder_private);
    // Bound to whom and what it's for.
    assert!(open_share(&sk, &sealed, &share_label(4, "c12", 1, 10, 2)).is_err());
    assert!(open_share(&[6u8; 32], &sealed, &label).is_err());
}
