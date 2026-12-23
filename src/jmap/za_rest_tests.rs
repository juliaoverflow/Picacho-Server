//! Unit tests for src/jmap/za_rest.rs (the routes are exercised in
//! tests/server_extras.rs).
use super::*;

const DAY: i64 = 86_400;
const NOW: i64 = 1_800_000_000;

fn iso(t: i64) -> Value {
    json!(chrono::DateTime::from_timestamp(t, 0).unwrap().to_rfc3339())
}

#[test]
fn send_at_absent_or_null_sends_now() {
    assert_eq!(send_at(None, NOW, 30 * DAY), Ok(None));
    assert_eq!(send_at(Some(&Value::Null), NOW, 30 * DAY), Ok(None));
}

#[test]
fn send_at_within_the_hold_limit_is_kept() {
    assert_eq!(send_at(Some(&iso(NOW + DAY)), NOW, 30 * DAY), Ok(Some(NOW + DAY)));
    assert_eq!(send_at(Some(&iso(NOW + 30 * DAY)), NOW, 30 * DAY), Ok(Some(NOW + 30 * DAY)));
    // The app sends offsets as +00:00; other offsets name the same instant.
    let utc = chrono::DateTime::parse_from_rfc3339("2027-01-15T08:00:00Z").unwrap().timestamp();
    assert_eq!(send_at(Some(&json!("2027-01-15T10:00:00+02:00")), utc - DAY, 30 * DAY), Ok(Some(utc)));
    // Already past: sent now.
    assert_eq!(send_at(Some(&iso(NOW - 60)), NOW, 0), Ok(Some(NOW - 60)));
}

#[test]
fn send_at_beyond_max_hold_days_is_refused() {
    let e = send_at(Some(&iso(NOW + 30 * DAY + 1)), NOW, 30 * DAY).unwrap_err();
    assert!(e.contains("30 days"), "{e}");
    // max_hold_days = 0: nothing is held.
    let e = send_at(Some(&iso(NOW + 60)), NOW, 0).unwrap_err();
    assert!(e.contains("doesn't hold"), "{e}");
}

#[test]
fn send_at_that_isnt_a_date_time_is_refused() {
    for v in [json!("tomorrow"), json!("2026-12-01"), json!(1_800_000_000), json!(true), json!({})] {
        assert!(send_at(Some(&v), NOW, 30 * DAY).is_err(), "{v}");
    }
}

#[test]
fn recipients_refuse_bad_entries_instead_of_dropping_them() {
    assert!(recipients(None, 10).is_err());
    assert!(recipients(Some(&json!([])), 10).is_err());
    assert!(recipients(Some(&json!("amy@example.test")), 10).is_err());
    assert_eq!(recipients(Some(&json!(["not an address", "amy@example.test"])), 10).unwrap_err().status(), StatusCode::BAD_REQUEST);
    assert_eq!(recipients(Some(&json!([42])), 10).unwrap_err().status(), StatusCode::BAD_REQUEST);
    assert_eq!(recipients(Some(&json!(["a@x.test", "b@x.test", "c@x.test"])), 2).unwrap_err().status(), StatusCode::BAD_REQUEST);
}

#[test]
fn recipients_are_sent_to_once() {
    let r = recipients(Some(&json!(["amy@example.test", "AMY@example.test", "sam@example.test"])), 10).unwrap();
    assert_eq!(r.len(), 2);
    assert!(r[0].eq_ignore_ascii_case("amy@example.test"));
    assert!(r[1].eq_ignore_ascii_case("sam@example.test"));
}

#[test]
fn keywords_merge_custom_flags_only() {
    let f = |l: &[&str]| l.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    assert_eq!(merged_keywords("", &f(&["\\Seen", "$Pinned"])), Some("$Pinned".into()));
    assert_eq!(merged_keywords("$Junk", &f(&["$pinned", "Work"])), Some("$Junk $pinned Work".into()));
    // Already known (in any case), or system flags only: unchanged.
    assert_eq!(merged_keywords("$Pinned Work", &f(&["$PINNED", "work"])), None);
    assert_eq!(merged_keywords("", &f(&["\\Seen", "\\Flagged"])), None);
}

#[test]
fn app_flags_are_canonical_unique_and_bounded() {
    let v = app_flags(Some(&json!(["\\seen", "\\Seen", "$Pinned", "$pinned", "bad flag", 7, "(x"]))).unwrap();
    assert_eq!(v, vec!["\\Seen".to_string(), "$Pinned".to_string()]);
    assert!(app_flags(None).unwrap().is_empty());
    let many: Vec<String> = (0..=MAX_FLAGS).map(|i| format!("k{i}")).collect();
    assert!(app_flags(Some(&json!(many))).is_err());
    let enough: Vec<String> = (0..MAX_FLAGS).map(|i| format!("k{i}")).collect();
    assert_eq!(app_flags(Some(&json!(enough))).unwrap().len(), MAX_FLAGS);
}

#[test]
fn cors_allows_what_the_ciphertext_routes_use() {
    let methods: Vec<&str> = super::super::rest::CORS_METHODS.split(", ").collect();
    for m in ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"] {
        assert!(methods.contains(&m), "{m}");
    }
    let headers: Vec<String> = super::super::rest::CORS_REQUEST_HEADERS.split(", ").map(|h| h.to_ascii_lowercase()).collect();
    for h in ["authorization", "content-type", "if-match", "range", "za-proof", "dpop"] {
        assert!(headers.iter().any(|x| x == h), "{h}");
    }
    let exposed = super::super::rest::CORS_EXPOSED_HEADERS.to_ascii_lowercase();
    assert!(exposed.contains("etag") && exposed.contains("content-range"));
}
