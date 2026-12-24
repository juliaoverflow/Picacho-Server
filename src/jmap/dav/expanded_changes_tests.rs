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
        let (removed, added) = difference(&was, &list(new), &changed).unwrap();
        assert_eq!(applied(old, &removed, &added), list(new), "{old} -> {new}");
        for id in list(new).iter().filter(|id| id.starts_with("v1")) {
            assert!(removed.contains(id) && added.iter().any(|a| a["id"] == json!(id)), "{id} in both: {old} -> {new}");
        }
    }
    assert_eq!(difference(&["v2", "v3"], &list("v2 v3"), &changed), Some((vec![], vec![])));
    assert_eq!(difference(&["v2", "v3"], &list("v3 v2"), &changed), None);
}

#[test]
fn remembered_by_account_and_state() {
    let q = ExpandedQueries::default();
    let a = q.remember(1, 7, &list("v1-a v2"));
    assert_eq!(q.find(1, &a), Some((7, "v1-a v2".into())));
    assert_eq!(q.find(2, &a), None);
    assert_eq!(q.find(1, "e7-0"), None);
    assert_eq!(q.remember(1, 7, &list("v1-a v2")), a, "the same results are the same state");
    assert_eq!(q.0.lock().len(), 1);
    assert_ne!(q.remember(1, 8, &list("v1-a v2")), a);
    assert_ne!(q.remember(1, 7, &list("v2 v1-a")), a);
}

#[test]
fn what_is_remembered_is_bounded() {
    let q = ExpandedQueries::default();
    let other = q.remember(2, 0, &[]);
    let states: Vec<String> = (0..=MAX_PER_ACCOUNT as i64).map(|i| q.remember(1, i, &[])).collect();
    assert!(q.find(1, &states[0]).is_none() && q.find(1, &states[1]).is_some());
    assert!(q.find(2, &other).is_some(), "another account's stay");

    // The longest list fits, and only so many of them.
    let id = format!("v{}-20260101T000000", i64::MAX);
    let long = vec![id; 50_000];
    let states: Vec<String> = (0..4).map(|i| q.remember(1, i, &long)).collect();
    assert!(q.find(1, &states[3]).is_some() && q.find(1, &states[0]).is_none());
    let mine = |q: &ExpandedQueries| q.0.lock().iter().filter(|x| x.account == 1).map(Remembered::bytes).sum::<usize>();
    assert!(mine(&q) <= MAX_ACCOUNT_BYTES);
    for account in 3..60 {
        q.remember(account, 0, &long);
    }
    assert!(q.0.lock().iter().map(Remembered::bytes).sum::<usize>() <= MAX_BYTES);
    assert!(q.find(2, &other).is_none(), "the oldest went first");

    let q = ExpandedQueries::default();
    let s = q.remember(1, 0, &[]);
    if let Some(past) = Instant::now().checked_sub(MAX_AGE) {
        q.0.lock()[0].at = past;
        assert!(q.find(1, &s).is_none());
    }
}
