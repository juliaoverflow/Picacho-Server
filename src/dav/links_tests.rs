//! Unit tests for src/dav/links.rs: tokens, paths, expiry rules, byte
//! ranges, download names and the download limits. Links end to end
//! (OCS, downloads, MOVE, delete, expiry) are in tests/dav_links.rs.
use super::*;
use chrono::NaiveDate;

fn day(s: &str) -> NaiveDate {
    NaiveDate::parse_from_str(s, "%Y-%m-%d").unwrap()
}

#[test]
fn tokens_are_checked_before_lookup() {
    let t = crate::util::random_token();
    assert!(valid_token(&t), "{t}");
    assert_eq!(t.len(), TOKEN_LEN);
    assert!(!valid_token(&t[1..]));
    assert!(!valid_token(&format!("{t}a")));
    assert!(!valid_token(&format!("{}%", &t[1..])));
    assert!(!valid_token(&format!("{}/", &t[1..])));
    assert!(!valid_token(""));
    // Only the hash is kept, and it isn't the token.
    assert_eq!(token_hash(&t).len(), 64);
    assert_ne!(token_hash(&t), t);
}

#[test]
fn share_paths_stay_in_the_files() {
    assert_eq!(files_path("/Mail/Large/a b.zip").as_deref(), Some("files/Mail/Large/a b.zip"));
    assert_eq!(files_path("Mail//a.zip/").as_deref(), Some("files/Mail/a.zip"));
    assert_eq!(files_path("/").as_deref(), Some("files"));
    assert_eq!(files_path(""), Some("files".into()));
    assert_eq!(files_path("/Mail/../../calendars/x"), None);
    assert_eq!(files_path("/./a"), None);
    assert_eq!(files_path("/a\0b"), None);
    assert_eq!(files_path("/a\nb"), None);
    assert_eq!(files_path(&"a/".repeat(3000)), None);
    assert_eq!(api_path("files/Mail/a.zip"), "/Mail/a.zip");
    assert_eq!(api_path("files"), "/");
}

#[test]
fn expire_dates_parse_like_nextclouds() {
    assert_eq!(parse_date("2026-12-31"), Some(day("2026-12-31")));
    assert_eq!(parse_date(" 2026-12-31 00:00:00 "), Some(day("2026-12-31")));
    assert_eq!(parse_date("2026-12-31T10:00:00+01:00"), Some(day("2026-12-31")));
    assert_eq!(parse_date("2026-12-31x"), None);
    assert_eq!(parse_date("2026-13-01"), None);
    assert_eq!(parse_date("31.12.2026"), None);
    assert_eq!(parse_date("2026-1-1"), None);
    assert_eq!(parse_date("é"), None);
}

#[test]
fn links_work_through_their_last_day() {
    let end = end_of(day("2026-12-31"));
    assert_eq!(end, day("2027-01-01").and_hms_opt(0, 0, 0).unwrap().and_utc().timestamp());
    assert_eq!(last_day(end), day("2026-12-31"));
}

#[test]
fn every_link_expires_within_the_limit() {
    let today = day("2026-12-06");
    // Not said: the default.
    assert_eq!(expiry(None, today, 7, 30), Ok(end_of(day("2026-12-13"))));
    // A default over the most is the most.
    assert_eq!(expiry(None, today, 90, 30), Ok(end_of(day("2027-01-05"))));
    assert_eq!(expiry(Some(today), today, 7, 30), Ok(end_of(today)));
    assert_eq!(expiry(Some(day("2027-01-05")), today, 7, 30), Ok(end_of(day("2027-01-05"))));
    // One day over, for apps ahead of UTC; not two.
    assert!(expiry(Some(day("2027-01-06")), today, 7, 30).is_ok());
    assert_eq!(expiry(Some(day("2027-01-07")), today, 7, 30), Err("Cannot set expiration date more than 30 days in the future".into()));
    assert_eq!(expiry(Some(day("2026-12-05")), today, 7, 30), Err("Expiration date is in the past".into()));
}

#[test]
fn labels_are_bounded_and_plain() {
    assert_eq!(clean_label("  Q3 report\u{7}\n "), "Q3 report");
    assert_eq!(clean_label(&"é".repeat(400)).chars().count(), MAX_LABEL);
}

#[test]
fn single_byte_ranges() {
    assert_eq!(byte_range(None, 10), Ranged::Whole);
    assert_eq!(byte_range(Some("bytes=0-3"), 10), Ranged::Part(0, 3));
    assert_eq!(byte_range(Some("bytes=4-"), 10), Ranged::Part(4, 9));
    assert_eq!(byte_range(Some("bytes=-3"), 10), Ranged::Part(7, 9));
    assert_eq!(byte_range(Some("bytes=-30"), 10), Ranged::Part(0, 9));
    assert_eq!(byte_range(Some("bytes=5-500"), 10), Ranged::Part(5, 9));
    assert_eq!(byte_range(Some("bytes=10-"), 10), Ranged::Unsatisfiable);
    assert_eq!(byte_range(Some("bytes=-0"), 10), Ranged::Unsatisfiable);
    assert_eq!(byte_range(Some("bytes=0-"), 0), Ranged::Unsatisfiable);
    // Not understood or several ranges: the whole file (RFC 9110 14.2).
    assert_eq!(byte_range(Some("bytes=0-1,4-5"), 10), Ranged::Whole);
    assert_eq!(byte_range(Some("items=0-1"), 10), Ranged::Whole);
    assert_eq!(byte_range(Some("bytes=3-1"), 10), Ranged::Whole);
    assert_eq!(byte_range(Some("bytes=a-b"), 10), Ranged::Whole);
    assert_eq!(byte_range(Some("bytes=+1-2"), 10), Ranged::Whole);
    assert_eq!(byte_range(Some("bytes=99999999999999999999-"), 10), Ranged::Whole);
}

#[test]
fn downloads_keep_their_names_safely() {
    assert_eq!(content_disposition("Résumé \"v2\".pdf"), "attachment; filename=\"R_sum_ _v2_.pdf\"; filename*=UTF-8''R%C3%A9sum%C3%A9%20%22v2%22.pdf");
    let d = content_disposition("a\r\nSet-Cookie: x.zip");
    assert!(!d.contains('\r') && !d.contains('\n'), "{d}");
    assert!(HeaderValue::from_str(&content_disposition("日本語.zip")).is_ok());
}

#[test]
fn downloads_share_a_memory_budget() {
    assert_eq!(budget_units(0), 1);
    assert_eq!(budget_units(1), 1);
    assert_eq!(budget_units(512 * 1024), 1);
    assert_eq!(budget_units(10 * 1024 * 1024), 20);
    // A file larger than the budget takes all of it, not more.
    assert_eq!(budget_units(4 * 1024 * 1024 * 1024), BUDGET_MIB);
}

#[test]
fn each_address_runs_a_few_downloads() {
    let ip: IpAddr = "192.0.2.77".parse().unwrap();
    let held: Vec<Slot> = (0..PER_IP).map(|_| Slot::take(ip).expect("a slot")).collect();
    assert!(Slot::take(ip).is_none());
    assert!(Slot::take("192.0.2.78".parse().unwrap()).is_some());
    drop(held);
    assert!(Slot::take(ip).is_some());
    // Given back in full: nothing left counted for it.
    assert!(!running().contains_key(&ip));
}

#[tokio::test]
async fn pieces_hold_their_permit_until_sent() {
    let sem = Arc::new(tokio::sync::Semaphore::new(4));
    let permit = sem.clone().acquire_many_owned(4).await.unwrap();
    let data = Bytes::from(vec![7u8; CHUNK * 2 + 5]);
    let body = chunked(data.clone(), permit);
    assert_eq!(sem.available_permits(), 0);
    let got = axum::body::to_bytes(body, usize::MAX).await.unwrap();
    assert_eq!(got, data);
    assert_eq!(sem.available_permits(), 4);
}
