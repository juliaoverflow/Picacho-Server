use super::*;

fn list(ids: &str) -> Vec<String> {
    ids.split(' ').filter(|i| !i.is_empty()).map(String::from).collect()
}

/// RFC 8620 5.6: what a client does with the answer.
fn applied(old: &str, removed: &[String], added: &[Value]) -> Vec<String> {
    let mut ids = list(old);
    ids.retain(|id| !removed.contains(id));
    for a in added {
        ids.insert(a["index"].as_u64().unwrap() as usize, a["id"].as_str().unwrap().to_string());
    }
    ids
}

#[test]
fn a_client_ends_up_with_the_new_list() {
    let changed = HashSet::from([1]);
    for (old, new) in [
        ("v1-a v2 v1-b v3-a", "v1-a v2 v1-b v3-a"),
        ("v1-a v2 v1-b v3-a", "v2 v1-c v3-a v1-a"),
        ("v1-a v2 v1-b", "v2"),
        ("v1-a v1-b", ""),
        ("", "v1-a v1-b"),
        ("v2 v3-a", "v2 v1-a v3-a"),
        // Gone or new with no change to the event in the log.
        ("v2 v3-a v3-b", "v2 v3-b v3-c"),
        // Repeating before, once now.
        ("v1-a v2 v1-b", "v1 v2"),
    ] {
        let was = list(old);
        let was: Vec<&str> = was.iter().map(String::as_str).collect();
        let (removed, added) = difference('v', &was, &list(new), &changed).unwrap();
        assert_eq!(applied(old, &removed, &added), list(new), "{old} -> {new}");
        for id in list(new).iter().filter(|id| id.starts_with("v1")) {
            assert!(removed.contains(id) && added.iter().any(|a| a["id"] == json!(id)), "{id} in both: {old} -> {new}");
        }
    }
    assert_eq!(difference('v', &["v2", "v3"], &list("v2 v3"), &changed), Some((vec![], vec![])));
    assert_eq!(difference('v', &["v2", "v3"], &list("v3 v2"), &changed), None);
}

#[test]
fn tasks_and_cards_are_told_apart_by_their_ids() {
    let changed = HashSet::from([1]);
    let (removed, added) = difference('x', &["x1", "x2"], &list("x1 x2"), &changed).unwrap();
    assert_eq!((removed, added), (vec!["x1".to_string()], vec![json!({"id": "x1", "index": 0})]));
    assert_eq!(difference('k', &["k2", "k1"], &list("k1 k2"), &changed).unwrap().0, ["k1"]);
}

#[test]
fn a_state_is_of_one_kind_of_query() {
    let s = state_of('e', 7, "v1-a v2");
    let (change, hash) = parse_state('e', &s).unwrap();
    assert_eq!((change, hash.len()), (7, 32));
    assert_eq!(state_of('e', 7, "v1-a v2"), s, "the same results are the same state");
    assert_ne!(state_of('e', 8, "v1-a v2"), s);
    assert_ne!(state_of('e', 7, "v2 v1-a"), s);
    for (query, state) in [('v', s.as_str()), ('e', ""), ('e', "e7"), ('e', "e-0"), ('e', "7-0"), ('v', "12.3"), ('é', "e7-0")] {
        assert_eq!(parse_state(query, state), None, "{query} {state}");
    }
}

#[test]
fn remembered_by_sign_in_account_and_state() {
    let q = RememberedQueries::default();
    assert!(q.remember(1, 1, "e7-x", "v1-a v2".into()));
    assert_eq!(q.find(1, 1, "e7-x").as_deref(), Some("v1-a v2"));
    assert_eq!((q.find(2, 1, "e7-x"), q.find(1, 2, "e7-x"), q.find(1, 1, "e7-y")), (None, None, None));
    // Another sign-in's results in the same account are its own.
    q.remember(2, 1, "e7-x", "v2".into());
    assert_eq!((q.find(1, 1, "e7-x").as_deref(), q.find(2, 1, "e7-x").as_deref()), (Some("v1-a v2"), Some("v2")));
    q.remember(1, 1, "e7-x", "v1-a v2".into());
    assert_eq!(q.0.lock().len(), 2, "once each");
}

#[test]
fn what_is_remembered_is_bounded() {
    let q = RememberedQueries::default();
    let state = |i: usize| format!("e{i}-x");
    q.remember(2, 1, "e0-x", String::new());
    q.remember(1, 5, "e0-x", String::new());
    for i in 0..=MAX_QUERIES {
        q.remember(1, 1, &state(i), String::new());
    }
    assert!(q.find(1, 1, &state(0)).is_none() && q.find(1, 1, &state(1)).is_some());
    assert!(q.find(2, 1, "e0-x").is_some() && q.find(1, 5, "e0-x").is_some(), "another sign-in's and another account's stay");

    // The longest expanded list fits, and only so many of them, whichever
    // accounts they're of.
    let long = vec![format!("v{}-20260101T000000", i64::MAX); 50_000].join(" ");
    for account in 0..4 {
        assert!(q.remember(1, 10 + account, "e0-x", long.clone()));
    }
    assert!(q.find(1, 13, "e0-x").is_some() && q.find(1, 10, "e0-x").is_none());
    assert!(q.0.lock().iter().filter(|x| x.viewer == 1).map(Remembered::bytes).sum::<usize>() <= MAX_VIEWER_BYTES);
    // One that's too long isn't kept, and pushes nothing out.
    let count = q.0.lock().len();
    assert!(!q.remember(1, 13, "v0-x", "v".repeat(MAX_VIEWER_BYTES)));
    assert!(q.0.lock().len() == count && q.find(1, 13, "v0-x").is_none());
    for viewer in 3..60 {
        q.remember(viewer, 1, "e0-x", long.clone());
    }
    assert!(q.0.lock().iter().map(Remembered::bytes).sum::<usize>() <= MAX_BYTES);
    assert!(q.find(2, 1, "e0-x").is_none(), "the oldest went first");

    let q = RememberedQueries::default();
    q.remember(1, 1, "e0-x", String::new());
    if let Some(past) = Instant::now().checked_sub(MAX_AGE) {
        q.0.lock()[0].at = past;
        assert!(q.find(1, 1, "e0-x").is_none());
    }
}
