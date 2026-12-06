//! Unit tests for src/jmap/mailbox_query.rs (Mailbox/query and
//! Mailbox/queryChanges over HTTP are exercised in
//! tests/client_extensions.rs).
use super::*;
use serde_json::json;

fn mb(id: i64, name: &str, special: &str) -> Mailbox {
    Mailbox {
        id,
        account_id: 1,
        name: name.into(),
        uidvalidity: 1,
        uidnext: 1,
        modseq: 1,
        recent_uid: 0,
        special_use: special.into(),
        keywords: String::new(),
    }
}

fn fixture() -> Vec<Mailbox> {
    vec![
        mb(1, "INBOX", ""),
        mb(2, "Projects", ""),
        mb(3, "Projects/beta", ""),
        mb(4, "Projects/Alpha", ""),
        mb(5, "Projects/Alpha/notes", ""),
        mb(6, "Archive", "\\Archive"),
        mb(7, "Zed", ""),
        mb(8, "Trash", "\\Trash"),
        mb(9, "INBOX/Receipts", ""),
    ]
}

fn subs(names: &[&str]) -> HashSet<String> {
    names.iter().map(|s| s.to_string()).collect()
}

fn ids_of(all: &[Mailbox], s: &HashSet<String>, args: Value) -> Vec<i64> {
    let flags = TreeFlags::from_args(&args).unwrap();
    let q = Query::parse(&args, flags).unwrap();
    run(&Tree::new(all), s, &q, &|x| x.to_string())
}

fn err_of(args: Value) -> &'static str {
    match TreeFlags::from_args(&args).and_then(|f| Query::parse(&args, f).map(|_| ())) {
        Err(MethodError(kind, _)) => kind,
        Ok(()) => panic!("accepted {args}"),
    }
}

const BY_ROLE_THEN_NAME: &str = r#"[{"property": "sortOrder"}, {"property": "name"}]"#;

fn sort() -> Value {
    serde_json::from_str(BY_ROLE_THEN_NAME).unwrap()
}

#[test]
fn query_state_carries_the_tree_flags() {
    for flags in [
        TreeFlags::default(),
        TreeFlags { sort: true, filter: false },
        TreeFlags { sort: false, filter: true },
        TreeFlags { sort: true, filter: true },
    ] {
        let s = query_state(42, flags);
        assert_eq!(parse_query_state(&s), Some((42, flags)), "{s}");
    }
    assert_eq!(query_state(7, TreeFlags::default()), "7", "a flat query's state is the JMAP state");
    for bad in ["", "t", "-1", "12x", "12ft", "12tt", " 12", "99999999999999999999", "１２"] {
        assert_eq!(parse_query_state(bad), None, "{bad:?}");
    }
}

#[test]
fn arguments_override_the_flags_in_the_state() {
    let from_state = TreeFlags { sort: true, filter: true };
    assert_eq!(from_state.overridden_by(&json!({})).unwrap(), from_state);
    assert_eq!(from_state.overridden_by(&json!({"sortAsTree": false})).unwrap(), TreeFlags { sort: false, filter: true });
    assert!(TreeFlags::from_args(&json!({"sortAsTree": "yes"})).is_err());
}

#[test]
fn sort_as_tree_puts_children_under_their_parents() {
    let all = fixture();
    let got = ids_of(&all, &subs(&[]), json!({"sort": sort(), "sortAsTree": true}));
    // Inbox (1) with Receipts inside, archive (4), trash (6), then the
    // rest by name, each followed by what's inside it, by name.
    assert_eq!(got, vec![1, 9, 6, 8, 2, 4, 5, 3, 7]);
}

#[test]
fn flat_sorts_compare_the_names_mailboxes_show() {
    let all = fixture();
    let got = ids_of(&all, &subs(&[]), json!({"sort": [{"property": "name"}]}));
    // Alpha, Archive, beta, Inbox, notes, Projects, Receipts, Trash, Zed.
    assert_eq!(got, vec![4, 6, 3, 1, 5, 2, 9, 8, 7]);
    let desc = ids_of(&all, &subs(&[]), json!({"sort": [{"property": "name", "isAscending": false}]}));
    assert_eq!(desc, got.iter().rev().copied().collect::<Vec<_>>());
}

#[test]
fn descending_tree_sorts_keep_parents_first() {
    let all = fixture();
    let got = ids_of(&all, &subs(&[]), json!({"sort": [{"property": "name", "isAscending": false}], "sortAsTree": true}));
    assert_eq!(got, vec![7, 8, 2, 3, 4, 5, 1, 9, 6]);
}

#[test]
fn unsorted_queries_go_by_role_then_name() {
    let all = fixture();
    let got = ids_of(&all, &subs(&[]), json!({}));
    assert_eq!(got, vec![1, 6, 8, 4, 3, 5, 2, 9, 7]);
}

#[test]
fn filter_as_tree_drops_mailboxes_under_ones_that_dont_match() {
    let all = fixture();
    // Projects isn't subscribed; what's inside it is.
    let s = subs(&["INBOX", "Projects/beta", "Projects/Alpha", "Projects/Alpha/notes", "Zed"]);
    let flat = ids_of(&all, &s, json!({"filter": {"isSubscribed": true}, "sort": sort(), "sortAsTree": true}));
    assert_eq!(flat, vec![1, 4, 5, 3, 7], "without filterAsTree the children still sort under their parent");
    let tree = ids_of(&all, &s, json!({"filter": {"isSubscribed": true}, "sort": sort(), "sortAsTree": true, "filterAsTree": true}));
    assert_eq!(tree, vec![1, 7]);
    let unsubscribed = ids_of(&all, &s, json!({"filter": {"isSubscribed": false}, "filterAsTree": true}));
    assert_eq!(unsubscribed, vec![6, 8, 2]);
}

#[test]
fn filter_conditions_and_operators() {
    let all = fixture();
    let s = subs(&["INBOX", "Zed"]);
    assert_eq!(ids_of(&all, &s, json!({"filter": {"parentId": "m2"}, "sort": sort()})), vec![4, 3]);
    assert_eq!(ids_of(&all, &s, json!({"filter": {"parentId": null}, "sort": sort()})), vec![1, 6, 8, 2, 7]);
    assert_eq!(ids_of(&all, &s, json!({"filter": {"role": "trash"}})), vec![8]);
    assert_eq!(ids_of(&all, &s, json!({"filter": {"hasAnyRole": true}})), vec![1, 6, 8]);
    assert_eq!(ids_of(&all, &s, json!({"filter": {"name": "ALPHA"}})), vec![4, 5]);
    let or = json!({"operator": "OR", "conditions": [{"role": "trash"}, {"isSubscribed": true}]});
    assert_eq!(ids_of(&all, &s, json!({"filter": or})), vec![1, 8, 7]);
    let not = json!({"operator": "NOT", "conditions": [{"hasAnyRole": true}, {"parentId": "m2"}]});
    assert_eq!(ids_of(&all, &s, json!({"filter": not})), vec![5, 2, 9, 7]);
    let and = json!({"operator": "AND", "conditions": [{"hasAnyRole": false}, {"isSubscribed": true}]});
    assert_eq!(ids_of(&all, &s, json!({"filter": and})), vec![7]);
}

#[test]
fn unknown_sorts_and_filters_are_refused() {
    assert_eq!(err_of(json!({"sort": [{"property": "totalEmails"}]})), "unsupportedSort");
    assert_eq!(err_of(json!({"sort": [{"isAscending": true}]})), "invalidArguments");
    assert_eq!(err_of(json!({"sort": {"property": "name"}})), "invalidArguments");
    assert_eq!(err_of(json!({"sort": vec![json!({"property": "name"}); 9]})), "unsupportedSort");
    assert_eq!(err_of(json!({"filter": {"unread": true}})), "unsupportedFilter");
    assert_eq!(err_of(json!({"filter": {"isSubscribed": "yes"}})), "invalidArguments");
    assert_eq!(err_of(json!({"filter": {"operator": "XOR", "conditions": []}})), "unsupportedFilter");
    assert_eq!(err_of(json!({"filter": {"operator": "AND"}})), "invalidArguments");
    assert_eq!(err_of(json!({"filter": [1]})), "invalidArguments");
    assert_eq!(err_of(json!({"filterAsTree": 1})), "invalidArguments");
    // Deep nesting is refused before it's walked.
    let mut deep = json!({"role": "inbox"});
    for _ in 0..40 {
        deep = json!({"operator": "NOT", "conditions": [deep]});
    }
    assert_eq!(err_of(json!({"filter": deep})), "unsupportedFilter");
    let wide = json!({"operator": "OR", "conditions": vec![json!({"role": "inbox"}); 300]});
    assert_eq!(err_of(json!({"filter": wide})), "unsupportedFilter");
}

#[test]
fn descendants_reach_every_level() {
    let all = fixture();
    let tree = Tree::new(&all);
    let mut d = tree.descendants(&HashSet::from([2]));
    d.sort();
    assert_eq!(d, vec![3, 4, 5]);
    assert!(tree.descendants(&HashSet::from([7])).is_empty());
}

#[test]
fn mailboxes_whose_parent_is_missing_are_top_level() {
    let all = vec![mb(1, "INBOX", ""), mb(2, "Gone/child", ""), mb(3, "Alpha", "")];
    let got = ids_of(&all, &subs(&[]), json!({"filter": {"parentId": null}, "sort": [{"property": "name"}], "sortAsTree": true}));
    assert_eq!(got, vec![3, 2, 1]);
}

#[test]
fn query_changes_removes_every_change_and_adds_back_what_matches() {
    let ids: Vec<String> = ["m1", "m2", "m3"].iter().map(|s| s.to_string()).collect();
    let changed = vec!["m3".to_string(), "m9".to_string()];
    let (removed, added) = super::super::mail::query_changes(changed.clone(), &ids, None).unwrap();
    assert_eq!(removed, changed);
    assert_eq!(added, vec![json!({"id": "m3", "index": 2})]);
    assert!(super::super::mail::query_changes(changed.clone(), &ids, Some(3)).is_ok());
    let e = super::super::mail::query_changes(changed, &ids, Some(2)).unwrap_err();
    assert_eq!(e.0, "tooManyChanges");
}

#[test]
fn max_changes_must_be_positive() {
    use super::super::mail::max_changes;
    assert_eq!(max_changes(&json!({})).unwrap(), None);
    assert_eq!(max_changes(&json!({"maxChanges": 5})).unwrap(), Some(5));
    for bad in [json!(0), json!(-1), json!("5"), json!(1.5)] {
        assert!(max_changes(&json!({"maxChanges": bad})).is_err(), "{bad}");
    }
}
