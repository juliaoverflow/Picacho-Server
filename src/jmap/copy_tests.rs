//! Unit tests for src/jmap/copy.rs (the protocol is exercised in
//! tests/api_jmap.rs).
use super::*;

fn plain(s: &str) -> String {
    s.to_string()
}

#[test]
fn a_copy_names_the_email_and_one_mailbox() {
    let p = plan_copy(&json!({"id": "e7", "mailboxIds": {"m3": true}}), &plain).unwrap();
    assert_eq!(p, CopyPlan { email: 7, mailbox: 3, flags: None, received_at: None });
    // Creation ids resolve, for the email and the mailbox.
    let resolve = |s: &str| match s {
        "#e" => "e9".to_string(),
        "#m" => "m4".to_string(),
        o => o.to_string(),
    };
    let p = plan_copy(&json!({"id": "#e", "mailboxIds": {"#m": true}}), &resolve).unwrap();
    assert_eq!((p.email, p.mailbox), (9, 4));
}

#[test]
fn keywords_and_received_at_replace_the_originals() {
    let p = plan_copy(&json!({"id": "e1", "mailboxIds": {"m1": true}, "keywords": {"$seen": true, "$Flagged": true, "Work": true}, "receivedAt": "2026-01-02T03:04:05Z"}), &plain).unwrap();
    let flags = p.flags.unwrap();
    let mut flags: Vec<&str> = flags.split(' ').collect();
    flags.sort();
    assert_eq!(flags, ["\\Flagged", "\\Seen", "work"]);
    assert_eq!(p.received_at, Some(1767323045));
    // An empty keywords object clears them.
    let p = plan_copy(&json!({"id": "e1", "mailboxIds": {"m1": true}, "keywords": {}}), &plain).unwrap();
    assert_eq!(p.flags.as_deref(), Some(""));
}

#[test]
fn other_properties_are_refused() {
    let e = plan_copy(&json!({"id": "e1", "mailboxIds": {"m1": true}, "subject": "x", "threadId": "t1"}), &plain).unwrap_err();
    assert_eq!(e["type"], "invalidProperties");
    let mut props: Vec<&str> = e["properties"].as_array().unwrap().iter().map(|p| p.as_str().unwrap()).collect();
    props.sort();
    assert_eq!(props, ["subject", "threadId"]);
    assert_eq!(plan_copy(&json!("e1"), &plain).unwrap_err()["type"], "invalidProperties");
    assert_eq!(plan_copy(&json!({"mailboxIds": {"m1": true}}), &plain).unwrap_err()["properties"], json!(["id"]));
}

#[test]
fn bad_mailboxes_keywords_and_dates_are_refused() {
    let err = |o: Value| plan_copy(&o, &plain).unwrap_err();
    assert_eq!(err(json!({"id": "e1"}))["properties"], json!(["mailboxIds"]));
    assert_eq!(err(json!({"id": "e1", "mailboxIds": {}}))["properties"], json!(["mailboxIds"]));
    assert_eq!(err(json!({"id": "e1", "mailboxIds": {"m1": false}}))["properties"], json!(["mailboxIds"]));
    assert_eq!(err(json!({"id": "e1", "mailboxIds": {"x1": true}}))["properties"], json!(["mailboxIds"]));
    assert_eq!(err(json!({"id": "e1", "mailboxIds": {"m1": true, "m2": true}}))["type"], "tooManyMailboxes");
    assert_eq!(err(json!({"id": "e1", "mailboxIds": {"m1": true}, "keywords": {"$seen": false}}))["properties"], json!(["keywords"]));
    assert_eq!(err(json!({"id": "e1", "mailboxIds": {"m1": true}, "keywords": {"bad word": true}}))["properties"], json!(["keywords"]));
    assert_eq!(err(json!({"id": "e1", "mailboxIds": {"m1": true}, "keywords": ["$seen"]}))["properties"], json!(["keywords"]));
    assert_eq!(err(json!({"id": "e1", "mailboxIds": {"m1": true}, "receivedAt": "yesterday"}))["properties"], json!(["receivedAt"]));
    assert_eq!(err(json!({"id": "e1", "mailboxIds": {"m1": true}, "receivedAt": 5}))["properties"], json!(["receivedAt"]));
    // Not an Email id: nothing to copy.
    assert_eq!(err(json!({"id": "m1", "mailboxIds": {"m1": true}}))["type"], "notFound");
}

#[test]
fn copied_blobs_keep_a_sensible_type() {
    assert_eq!(blob_type("u5", Some("image/png")), "image/png");
    assert_eq!(blob_type("babc", None), "message/rfc822");
    assert_eq!(blob_type("S3", None), "application/sieve");
    assert_eq!(blob_type("p1_2", None), "application/octet-stream");
}

#[test]
fn empty_results_are_null() {
    assert_eq!(map_or_null(Map::new()), Value::Null);
    let mut m = Map::new();
    m.insert("a".into(), json!(1));
    assert_eq!(map_or_null(m), json!({"a": 1}));
}

#[test]
fn state_arguments_are_strings_or_null() {
    assert_eq!(state_arg(&json!({}), "ifInState").unwrap(), None);
    assert_eq!(state_arg(&json!({"ifInState": null}), "ifInState").unwrap(), None);
    assert_eq!(state_arg(&json!({"ifInState": "5"}), "ifInState").unwrap(), Some("5"));
    assert_eq!(state_arg(&json!({"ifInState": 5}), "ifInState").unwrap_err().0, "invalidArguments");
}

#[test]
fn copies_into_another_account_thread_by_references() {
    let meta = serde_json::to_string(&crate::mime::Meta {
        references: vec!["a@x".into(), "b@x".into()],
        in_reply_to: vec!["b@x".into()],
        ..Default::default()
    })
    .unwrap();
    let row = MessageRow {
        id: 1,
        uid: 1,
        blob: String::new(),
        size: 0,
        internal_date: 0,
        flags: String::new(),
        envelope: String::new(),
        bodystructure: String::new(),
        body: String::new(),
        modseq: 0,
        meta,
        msgid: "c@x".into(),
        thread_id: 1,
        mailbox_id: 1,
        saved_at: 0,
    };
    assert_eq!(thread_refs(&row), ["a@x", "b@x", "c@x"]);
}
