//! Unit tests for src/jmap/za_events.rs (the routes and the push loop are
//! exercised in tests/server_extras.rs).
use super::*;

const KEY: [u8; 32] = [3u8; 32];

fn snap(boxes: &[(i64, &str, &str, i64, i64)]) -> Snapshot {
    let mut s = Snapshot::default();
    for (id, name, role, uv, ms) in boxes {
        s.insert(*id, name, role, *uv, *ms);
    }
    s
}

fn base() -> Snapshot {
    snap(&[(1, "INBOX", "", 100, 10), (2, "Sent", "\\Sent", 100, 4), (5, "Projects/Secret", "", 100, 7)])
}

#[test]
fn state_is_stable_and_opaque() {
    let s = base();
    let st = s.state(&KEY, 9);
    assert_eq!(st, base().state(&KEY, 9));
    assert_eq!(st.len(), 22);
    assert!(valid_state(&st));
    assert!(!st.contains("INBOX") && !st.contains("Secret"));
}

#[test]
fn state_moves_with_every_change_a_notification_tells() {
    let st = base().state(&KEY, 9);
    let variants = [
        snap(&[(1, "INBOX", "", 100, 11), (2, "Sent", "\\Sent", 100, 4), (5, "Projects/Secret", "", 100, 7)]),
        snap(&[(1, "INBOX", "", 100, 10), (2, "Sent", "\\Sent", 100, 4), (5, "Projects/Open", "", 100, 7)]),
        snap(&[(1, "INBOX", "", 100, 10), (2, "Sent", "\\Archive", 100, 4), (5, "Projects/Secret", "", 100, 7)]),
        snap(&[(1, "INBOX", "", 101, 10), (2, "Sent", "\\Sent", 100, 4), (5, "Projects/Secret", "", 100, 7)]),
        snap(&[(1, "INBOX", "", 100, 10), (2, "Sent", "\\Sent", 100, 4)]),
    ];
    for v in &variants {
        assert_ne!(v.state(&KEY, 9), st, "{v:?}");
    }
    // Keyed per server and per account.
    assert_ne!(base().state(&[4u8; 32], 9), st);
    assert_ne!(base().state(&KEY, 10), st);
}

#[test]
fn diff_from_nothing_lists_every_mailbox() {
    let d = diff(None, &base());
    assert_eq!(d.changed, vec![(1, 10), (2, 4), (5, 7)]);
    assert!(d.destroyed.is_empty());
    assert!(d.list_changed);
}

#[test]
fn diff_of_new_mail_names_only_its_mailbox() {
    let new = snap(&[(1, "INBOX", "", 100, 12), (2, "Sent", "\\Sent", 100, 4), (5, "Projects/Secret", "", 100, 7)]);
    assert_eq!(diff(Some(&base()), &new), Diff { changed: vec![(1, 12)], destroyed: vec![], list_changed: false, ..Diff::default() });
    assert_eq!(diff(Some(&base()), &base()), Diff::default());
}

#[test]
fn diff_of_list_changes() {
    // Renamed: the list changed, no content did.
    let renamed = snap(&[(1, "INBOX", "", 100, 10), (2, "Sent", "\\Sent", 100, 4), (5, "Projects/Done", "", 100, 7)]);
    assert_eq!(diff(Some(&base()), &renamed), Diff { changed: vec![], destroyed: vec![], list_changed: true, ..Diff::default() });
    // Created and removed.
    let moved = snap(&[(1, "INBOX", "", 100, 10), (2, "Sent", "\\Sent", 100, 4), (8, "New", "", 200, 1)]);
    assert_eq!(diff(Some(&base()), &moved), Diff { changed: vec![(8, 1)], destroyed: vec![5], list_changed: true, ..Diff::default() });
    // A new UIDVALIDITY: everything in it is new, even at the same modseq.
    let reset = snap(&[(1, "INBOX", "", 101, 10), (2, "Sent", "\\Sent", 100, 4), (5, "Projects/Secret", "", 100, 7)]);
    assert_eq!(diff(Some(&base()), &reset), Diff { changed: vec![(1, 10)], destroyed: vec![], list_changed: true, ..Diff::default() });
}

#[test]
fn change_json_tells_ids_and_modseqs_only() {
    let new = snap(&[(1, "INBOX", "", 100, 12), (2, "Sent", "\\Sent", 100, 4)]);
    let d = diff(Some(&base()), &new);
    let v = change_json(9, "st", &d);
    assert_eq!(v, json!({"@type": "ZaStateChange", "accountId": "a9", "state": "st", "changed": {"m1": 12}, "destroyed": ["m5"], "mailboxesChanged": true}));
    let text = v.to_string();
    for word in ["INBOX", "Sent", "Secret", "Projects"] {
        assert!(!text.contains(word), "{text}");
    }
}

#[test]
fn push_json_fits_a_push_or_says_look_again() {
    let small = diff(None, &base());
    let v = push_json(9, "st", &small);
    assert_eq!(v["changed"]["m5"], 7);
    assert!(v.get("truncated").is_none());
    let mut many = Snapshot::default();
    for id in 1..500 {
        many.insert(id * 1000, "x", "", 1, id * 1_000_000);
    }
    let v = push_json(9, "st", &diff(None, &many));
    assert_eq!(v["truncated"], true);
    assert_eq!(v["mailboxesChanged"], true);
    assert_eq!(v["changed"], json!({}));
    assert!(v.to_string().len() <= PUSH_PAD);
}

#[test]
fn pushes_are_padded_to_one_size() {
    let rng = ring::rand::SystemRandom::new();
    let ua = ring::agreement::EphemeralPrivateKey::generate(&ring::agreement::ECDH_P256, &rng).unwrap();
    let ua_pub = ua.compute_public_key().unwrap().as_ref().to_vec();
    let auth = [1u8; 16];
    let a = push::encrypt_padded(&ua_pub, &auth, b"{}", PUSH_PAD).unwrap();
    let b = push::encrypt_padded(&ua_pub, &auth, &[b'x'; 1500], PUSH_PAD).unwrap();
    assert_eq!(a.len(), b.len());
    // Header (salt, record size, key) + padded content + tag.
    assert_eq!(a.len(), 16 + 4 + 1 + 65 + PUSH_PAD + 16);
    // Nothing larger than one record.
    assert!(push::encrypt_padded(&ua_pub, &auth, &[b'x'; 4096], 0).is_err());
}

fn q(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
}

#[test]
fn stream_options() {
    assert_eq!(options(&q(&[]), None), Ok(Options { types: Types::MAIL, ping: Some(30), close_after_state: false, since: None }));
    assert_eq!(options(&q(&[("ping", "0")]), None).unwrap().ping, None);
    assert_eq!(options(&q(&[("ping", "1")]), None).unwrap().ping, Some(5));
    assert_eq!(options(&q(&[("ping", "100000")]), None).unwrap().ping, Some(300));
    assert!(options(&q(&[("ping", "-1")]), None).is_err());
    assert!(options(&q(&[("ping", "soon")]), None).is_err());
    assert!(options(&q(&[("closeafter", "state")]), None).unwrap().close_after_state);
    assert!(!options(&q(&[("closeafter", "no")]), None).unwrap().close_after_state);
    assert!(options(&q(&[("closeafter", "always")]), None).is_err());
}

#[test]
fn stream_resumes_from_last_event_id_or_since() {
    assert_eq!(options(&q(&[("since", "abc_DEF-1")]), None).unwrap().since.as_deref(), Some("abc_DEF-1"));
    // The header wins over the query.
    assert_eq!(options(&q(&[("since", "old")]), Some("new")).unwrap().since.as_deref(), Some("new"));
    // Something that isn't a state of ours is ignored (everything is sent).
    assert_eq!(options(&q(&[]), Some("a b")).unwrap().since, None);
    assert_eq!(options(&q(&[("since", &"x".repeat(65))]), None).unwrap().since, None);
    assert_eq!(options(&q(&[("since", "")]), None).unwrap().since, None);
}

#[test]
fn streams_per_account_are_capped_and_given_back() {
    // An account id no real account has.
    let account = -4242;
    let held: Vec<Slot> = (0..MAX_STREAMS).map(|_| Slot::take(account).expect("a slot")).collect();
    assert!(Slot::take(account).is_none());
    // Others aren't affected.
    assert!(Slot::take(-4243).is_some());
    drop(held);
    assert!(STREAMS.get(&account).is_none(), "an account with no streams is forgotten");
    assert!(Slot::take(account).is_some());
}

#[test]
fn push_batches_fall_back_to_everything_when_lagging() {
    let (tx, mut rx) = broadcast::channel(4);
    tx.send(1).unwrap();
    tx.send(2).unwrap();
    assert_eq!(take_batch(&mut rx), Some(HashSet::from([1, 2])));
    assert_eq!(take_batch(&mut rx), Some(HashSet::new()));
    for i in 0..10 {
        tx.send(i).unwrap();
    }
    assert_eq!(take_batch(&mut rx), None);
}

#[test]
fn device_ids() {
    assert!(valid_device("Pixel 9 (work)"));
    assert!(!valid_device(""));
    assert!(!valid_device(&"d".repeat(256)));
    assert!(!valid_device("tab\there"));
    assert!(!valid_device("caf\u{e9}"));
}

#[test]
fn snapshots_survive_being_stored() {
    let s = base();
    let text = s.to_text();
    assert_eq!(Snapshot::from_text(&text), Some(s.clone()));
    assert_eq!(Snapshot::from_text(&text).unwrap().state(&KEY, 9), s.state(&KEY, 9));
    // Names aren't stored, only their digests.
    assert!(!text.contains("INBOX") && !text.contains("Secret"), "{text}");
    assert_eq!(Snapshot::from_text("[]"), Some(Snapshot::default()));
    for bad in ["", "{}", "[[1,2,3]]", "[[1,2,3,\"zz\"]]", "[[1,2,3,\"00\"]]", "[[\"1\",2,3,\"000102030405060708090a0b0c0d0e0f\"]]", "[1]"] {
        assert_eq!(Snapshot::from_text(bad), None, "{bad}");
    }
}

#[test]
fn a_push_after_a_restart_tells_only_what_changed() {
    // The subscription's row holds its last state and baseline; nothing
    // else is remembered (as after a restart).
    let old = base();
    let (last, baseline) = (old.state(&KEY, 9), old.to_text());
    let new = snap(&[(1, "INBOX", "", 100, 11), (2, "Sent", "\\Sent", 100, 4), (5, "Projects/Secret", "", 100, 7)]);
    let v = push_body(9, &new.state(&KEY, 9), &new, &last, &baseline, &KEY);
    assert_eq!(v["changed"], json!({"m1": 11}));
    assert_eq!(v["mailboxesChanged"], false);
    // A baseline that doesn't match the last state (or is missing): everything.
    for (l, b) in [("other", baseline.as_str()), (last.as_str(), ""), (last.as_str(), "junk")] {
        let v = push_body(9, "st", &new, l, b, &KEY);
        assert_eq!(v["changed"].as_object().unwrap().len(), 3, "{v}");
        assert_eq!(v["mailboxesChanged"], true);
    }
}

#[test]
fn tickets_work_once_for_their_account() {
    let account = -5151;
    let auth = HeaderValue::from_static("Bearer t");
    let t = issue_ticket(account, auth.clone()).unwrap();
    assert_eq!(redeem_ticket(&t).map(|(a, h, _)| (a, h)), Some((account, auth.clone())));
    assert!(redeem_ticket(&t).is_none(), "used up");
    assert!(redeem_ticket("nope").is_none());
    assert!(redeem_ticket("").is_none());
    assert!(redeem_ticket(&"x".repeat(129)).is_none());
    // Unused tickets per account are capped.
    let held: Vec<String> = (0..MAX_TICKETS_PER_ACCOUNT).map(|_| issue_ticket(account, auth.clone()).unwrap()).collect();
    assert!(issue_ticket(account, auth.clone()).is_none());
    assert!(issue_ticket(-5152, auth.clone()).is_some(), "other accounts aren't affected");
    assert!(redeem_ticket(&held[0]).is_some());
    assert!(issue_ticket(account, auth.clone()).is_some(), "a used one makes room");
}

#[test]
fn expired_tickets_are_refused() {
    let auth = HeaderValue::from_static("Bearer t");
    let t = issue_ticket(-5153, auth).unwrap();
    TICKETS.get_mut(&crate::util::sha256_hex(t.as_bytes())).unwrap().expires = Instant::now() - Duration::from_secs(1);
    assert!(redeem_ticket(&t).is_none());
}

#[test]
fn verification_pushes_are_rate_limited_per_account() {
    let account = -6161;
    for _ in 0..push::VERIFICATIONS_PER_HOUR {
        assert!(push::verification_allowed(account));
    }
    assert!(!push::verification_allowed(account));
    assert!(push::verification_allowed(-6162));
}

fn with_colls(types: Types, colls: &[(i64, &str, &str, i64)]) -> Snapshot {
    let mut s = base();
    s.types = types;
    for (id, kind, props, token) in colls {
        s.insert_collection(*id, kind, props, "", *token);
    }
    s
}

const ALL: Types = Types { mail: true, calendars: true, contacts: true };

#[test]
fn types_parse_and_say_what_they_need() {
    assert_eq!(Types::parse("mail"), Ok(Types::MAIL));
    assert_eq!(Types::parse("calendars, contacts").unwrap().to_text(), "calendars,contacts");
    assert!(Types::parse("").is_err());
    assert!(Types::parse("mail,files").is_err());
    assert_eq!(Types::from_json(None), Ok(Types::MAIL));
    assert_eq!(Types::from_json(Some(&json!(["calendars"]))).unwrap().to_text(), "calendars");
    assert!(Types::from_json(Some(&json!("calendars"))).is_err());
    assert!(Types::from_json(Some(&json!([]))).is_err());
    assert_eq!(options(&q(&[("types", "mail,calendars")]), None).unwrap().types, Types { mail: true, calendars: true, contacts: false });
    assert!(options(&q(&[("types", "nope")]), None).is_err());
}

#[test]
fn mail_alone_is_as_before() {
    // States, stored baselines and events of mail-only followers don't change.
    let s = base();
    assert!(s.to_text().starts_with('['));
    let v = change_json(9, "st", &diff(None, &s));
    assert!(v.get("collectionsChanged").is_none(), "{v}");
}

#[test]
fn collections_are_told_by_id_and_sync_token() {
    let old = with_colls(ALL, &[(20, "calendar", "{}", 5), (21, "addressbook", "{}", 2)]);
    assert_ne!(old.state(&KEY, 9), base().state(&KEY, 9), "following collections changes the state");
    // An object written: its collection's sync token moves.
    let new = with_colls(ALL, &[(20, "calendar", "{}", 6), (21, "addressbook", "{}", 2)]);
    assert_ne!(old.state(&KEY, 9), new.state(&KEY, 9));
    let d = diff(Some(&old), &new);
    assert_eq!((d.colls_changed.clone(), d.colls_list_changed), (vec![(20, 6)], false));
    let v = change_json(9, "st", &d);
    assert_eq!(v["changed"], json!({"c20": 6}));
    assert_eq!(v["collectionsChanged"], false);
    // Renamed (its sealed name changed), made, removed: the list changed.
    let renamed = with_colls(ALL, &[(20, "calendar", "{\"za_sealed\":1}", 6), (21, "addressbook", "{}", 2)]);
    assert!(diff(Some(&new), &renamed).colls_list_changed);
    let gone = with_colls(ALL, &[(20, "calendar", "{}", 6), (22, "calendar", "{}", 0)]);
    let d = diff(Some(&new), &gone);
    assert_eq!((d.colls_changed.clone(), d.colls_destroyed.clone(), d.colls_list_changed), (vec![(22, 0)], vec![21], true));
    let v = change_json(9, "st", &d);
    assert_eq!(v["destroyed"], json!(["c21"]));
    // From nothing known: every collection, and look at the list.
    let v = change_json(9, "st", &diff(None, &new));
    assert_eq!(v["changed"]["c21"], 2);
    assert_eq!(v["collectionsChanged"], true);
    // Stored with a push subscription and read back, state and all.
    let text = new.to_text();
    assert_eq!(Snapshot::from_text(&text), Some(new.clone()));
    assert_eq!(Snapshot::from_text(&text).unwrap().state(&KEY, 9), new.state(&KEY, 9));
    // A baseline following other types is no baseline.
    let mail_only = base();
    assert!(diff(Some(&mail_only), &new).colls_list_changed);
}

#[test]
fn a_collections_push_too_large_says_look_again() {
    let mut many = Snapshot::with_types(Types { mail: false, calendars: true, contacts: false });
    for i in 0..400 {
        many.insert_collection(i, "calendar", "{}", "", i * 1000);
    }
    let v = push_json(9, "st", &diff(None, &many));
    assert_eq!(v["truncated"], true);
    assert_eq!(v["collectionsChanged"], true);
    assert_eq!(v["mailboxesChanged"], false);
}
