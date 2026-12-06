//! Unit tests for src/delegation.rs (grants against a database, and how
//! submission honors them, are exercised in tests/client_extensions.rs).
use super::*;

#[test]
fn kind_round_trips_through_its_stored_name() {
    for k in [Kind::SendAs, Kind::SendOnBehalf] {
        assert_eq!(Kind::parse(k.as_str()), Some(k));
        assert_eq!(serde_json::to_value(k).unwrap(), serde_json::json!(k.as_str()));
    }
}

#[test]
fn kind_parse_is_lenient_about_case_and_dashes_only() {
    assert_eq!(Kind::parse(" Send-As "), Some(Kind::SendAs));
    assert_eq!(Kind::parse("SEND_ON_BEHALF"), Some(Kind::SendOnBehalf));
    assert_eq!(Kind::parse("on_behalf"), Some(Kind::SendOnBehalf));
    for bad in ["", "send", "full_access", "sendas", "send as"] {
        assert_eq!(Kind::parse(bad), None, "{bad}");
    }
}

#[test]
fn kind_jmap_names() {
    assert_eq!(Kind::SendAs.jmap(), "sendAs");
    assert_eq!(Kind::SendOnBehalf.jmap(), "onBehalf");
}

#[test]
fn identity_ids_are_built_in_and_distinct_from_alias_ids() {
    assert_eq!(identity_id(12, 3), "i12d3");
    assert!(!identity_id(12, 3).contains('x'));
}
