use super::*;

#[test]
fn ids() {
    let id = id_of(12, "2026-01-05T09:00:00");
    assert_eq!(id, "v12-20260105T090000");
    assert!(id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'), "RFC 8620 1.2");
    assert_eq!(parse_id(&id), Some((12, "2026-01-05T09:00:00".into())));
    for bad in ["v12", "12-20260105T090000", "v-20260105T090000", "v12-20260105", "v+12-20260105T090000", "v012-20260105T090000", "v12-20260105T090000Z", "v12-20261305T090000", "v12--0260105T090000", "x12-20260105T090000", "v12-é"] {
        assert_eq!(parse_id(bad), None, "{bad}");
    }
}

#[test]
fn windows_are_in_the_zone_asked_for() {
    let filter = json!({"after": "2026-10-13T00:00:00", "before": "2026-10-14T00:00:00Z"});
    let w = window(&json!({"timeZone": "Pacific/Auckland"}), &filter).unwrap().unwrap();
    let text = |t: Utc| t.strftime("%m-%dT%H:%M").to_string();
    assert_eq!((text(w.instants.0), text(w.local.0)), ("10-12T11:00".into(), "10-13T00:00".into()));
    assert_eq!((text(w.instants.1), text(w.local.1)), ("10-14T00:00".into(), "10-14T13:00".into()));
    // UTC where nothing says otherwise.
    let w = window(&json!({}), &filter).unwrap().unwrap();
    assert_eq!(w.instants, w.local);
    assert!(window(&json!({}), &Value::Null).unwrap().is_none());
    assert!(window(&json!({"timeZone": "Mars/Olympus"}), &Value::Null).is_err());
}
