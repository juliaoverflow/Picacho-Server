//! Unit tests for src/dav/share.rs: JMAP `shareWith` patches (RFC 8620
//! 5.3). The protocol itself is exercised in tests/server_extras.rs.
use super::*;

fn patch(v: Value) -> Map<String, Value> {
    v.as_object().unwrap().clone()
}

fn err_type(r: std::result::Result<Option<ShareEdit>, SetErr>) -> &'static str {
    r.unwrap_err().0
}

#[test]
fn pointer_tokens_unescape() {
    assert_eq!(unescape_pointer("P1").as_deref(), Some("P1"));
    assert_eq!(unescape_pointer("a~1b").as_deref(), Some("a/b"));
    assert_eq!(unescape_pointer("a~0b").as_deref(), Some("a~b"));
    // "~01" is "~1", not "/" (RFC 6901 4: ~1 first, then ~0).
    assert_eq!(unescape_pointer("~01").as_deref(), Some("~1"));
    assert_eq!(unescape_pointer("").as_deref(), Some(""));
    assert_eq!(unescape_pointer("a~"), None);
    assert_eq!(unescape_pointer("a~2"), None);
}

#[test]
fn whole_share_with_replaces() {
    let e = parse_share_patch(&patch(json!({"name": "x", "shareWith": {"P2": {"mayReadItems": true}}}))).unwrap();
    assert_eq!(e, Some(ShareEdit::Replace(patch(json!({"P2": {"mayReadItems": true}})))));
    assert_eq!(parse_share_patch(&patch(json!({"shareWith": null}))).unwrap(), Some(ShareEdit::Replace(Map::new())));
    assert_eq!(err_type(parse_share_patch(&patch(json!({"shareWith": "everyone"})))), "invalidProperties");
}

#[test]
fn no_share_with_leaves_it() {
    assert_eq!(parse_share_patch(&patch(json!({"name": "x", "color": "#fff"}))).unwrap(), None);
    // Only the property itself and pointers inside it count.
    assert_eq!(parse_share_patch(&patch(json!({"shareWithX": {}}))).unwrap(), None);
}

#[test]
fn entries_add_change_and_remove() {
    let e = parse_share_patch(&patch(json!({"shareWith/P2": {"mayReadItems": true}, "shareWith/P3": null}))).unwrap();
    let Some(ShareEdit::Entries(mut v)) = e else { panic!("{e:?}") };
    v.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(v, vec![("P2".into(), EntryEdit::Set(patch(json!({"mayReadItems": true})))), ("P3".into(), EntryEdit::Remove)]);
}

#[test]
fn entry_ids_are_unescaped() {
    let e = parse_share_patch(&patch(json!({"shareWith/a~1b~0c": null}))).unwrap();
    assert_eq!(e, Some(ShareEdit::Entries(vec![("a/b~c".into(), EntryEdit::Remove)])));
    assert_eq!(err_type(parse_share_patch(&patch(json!({"shareWith/a~2": null})))), "invalidPatch");
}

#[test]
fn single_rights_are_patched() {
    let e = parse_share_patch(&patch(json!({"shareWith/P2/mayWriteAll": true, "shareWith/P2/mayWriteOwn": null}))).unwrap();
    let Some(ShareEdit::Entries(v)) = e else { panic!("{e:?}") };
    assert_eq!(v.len(), 1);
    let EntryEdit::Rights(mut r) = v[0].1.clone() else { panic!("{v:?}") };
    r.sort();
    assert_eq!(r, vec![("mayWriteAll".into(), Some(true)), ("mayWriteOwn".into(), None)]);
    assert_eq!(err_type(parse_share_patch(&patch(json!({"shareWith/P2/mayWriteAll": "yes"})))), "invalidProperties");
    assert_eq!(err_type(parse_share_patch(&patch(json!({"shareWith/P2/mayWriteAll/x": true})))), "invalidPatch");
}

#[test]
fn overlapping_pointers_are_refused() {
    // RFC 8620 5.3: no pointer may be the prefix of another.
    assert_eq!(err_type(parse_share_patch(&patch(json!({"shareWith": {}, "shareWith/P2": null})))), "invalidPatch");
    assert_eq!(err_type(parse_share_patch(&patch(json!({"shareWith/P2": {}, "shareWith/P2/mayRead": true})))), "invalidPatch");
}

#[test]
fn entry_values_are_checked() {
    assert_eq!(err_type(parse_share_patch(&patch(json!({"shareWith/P2": true})))), "invalidProperties");
    assert_eq!(err_type(parse_share_patch(&patch(json!({"shareWith/P2": [1]})))), "invalidProperties");
}

#[test]
fn entries_are_bounded() {
    let mut m = Map::new();
    for i in 0..=MAX_SHARE_ENTRIES {
        m.insert(format!("shareWith/P{i}"), Value::Null);
    }
    assert_eq!(err_type(parse_share_patch(&m)), "invalidProperties");
    let whole: Map<String, Value> = (0..=MAX_SHARE_ENTRIES).map(|i| (format!("P{i}"), json!({}))).collect();
    let mut m = Map::new();
    m.insert("shareWith".into(), Value::Object(whole));
    assert_eq!(err_type(parse_share_patch(&m)), "invalidProperties");
}

#[test]
fn rights_amount_to_access() {
    let r = |v: Value| access_of_rights(v.as_object().unwrap(), true);
    assert_eq!(r(json!({"mayReadFreeBusy": true, "mayReadItems": true, "mayWriteAll": true})), Some(Access::ReadWrite));
    assert_eq!(r(json!({"mayReadItems": true, "mayWriteAll": false})), Some(Access::Read));
    assert_eq!(r(json!({"mayReadFreeBusy": true})), Some(Access::FreeBusy));
    assert_eq!(r(json!({"mayReadFreeBusy": "true"})), None);
    assert_eq!(r(json!({})), None);
    // Address books have no free/busy.
    assert_eq!(access_of_rights(json!({"mayReadFreeBusy": true}).as_object().unwrap(), false), None);
    assert_eq!(access_of_rights(json!({"mayRead": true, "mayWrite": true}).as_object().unwrap(), false), Some(Access::ReadWrite));
    // A grant's own rights, read back, are the same grant.
    for a in [Access::FreeBusy, Access::Read, Access::ReadWrite] {
        assert_eq!(access_of_rights(a.jmap_rights(true).as_object().unwrap(), true), Some(a));
    }
    for a in [Access::Read, Access::ReadWrite] {
        assert_eq!(access_of_rights(a.jmap_rights(false).as_object().unwrap(), false), Some(a));
    }
}

#[test]
fn rights_that_cant_be_given_as_asked_are_refused() {
    let r = |v: Value| access_of_rights(v.as_object().unwrap(), true);
    let bad = |v: Value, calendar: bool| unsupported_right(v.as_object().unwrap(), calendar);
    // Writing one's own events or replying doesn't give write access.
    assert_eq!(r(json!({"mayReadItems": true, "mayWriteOwn": true})), Some(Access::Read));
    assert_eq!(r(json!({"mayRSVP": true})), None);
    assert!(bad(json!({"mayReadItems": true, "mayWriteOwn": true}), true).is_some_and(|e| e.contains("mayWriteOwn")));
    assert!(bad(json!({"mayReadItems": true, "mayRSVP": true}), true).is_some());
    // ...only along with writing everything.
    assert_eq!(bad(json!({"mayReadItems": true, "mayWriteAll": true, "mayWriteOwn": true, "mayRSVP": true, "mayUpdatePrivate": true}), true), None);
    // Resharing and deleting stay the owner's.
    for k in ["mayShare", "mayAdmin", "mayDelete"] {
        assert!(bad(json!({"mayReadItems": true, "mayWriteAll": true, k: true}), true).is_some(), "{k}");
        assert!(bad(json!({"mayRead": true, k: true}), false).is_some(), "{k}");
        assert_eq!(bad(json!({"mayRead": true, k: false}), false), None, "{k}");
    }
    // mayUpdatePrivate is taken (it changes nothing); not booleans aren't.
    assert_eq!(bad(json!({"mayReadFreeBusy": true, "mayReadItems": true, "mayUpdatePrivate": true}), true), None);
    assert!(bad(json!({"mayReadItems": "yes"}), true).is_some());
    // What a grant says of itself is always taken back as it is.
    for a in [Access::FreeBusy, Access::Read, Access::ReadWrite] {
        assert_eq!(bad(a.jmap_rights(true), true), None);
    }
    for a in [Access::Read, Access::ReadWrite] {
        assert_eq!(bad(a.jmap_rights(false), false), None);
    }
    // The Picacho app's three kinds of access (sync/jscal.rs share_rights).
    let app_read = json!({"mayReadFreeBusy": true, "mayReadItems": true, "mayUpdatePrivate": true, "mayWriteAll": false, "mayWriteOwn": false, "mayRSVP": false, "mayShare": false});
    assert_eq!((bad(app_read.clone(), true), r(app_read)), (None, Some(Access::Read)));
    let app_write = json!({"mayReadFreeBusy": true, "mayReadItems": true, "mayUpdatePrivate": true, "mayWriteAll": true, "mayWriteOwn": true, "mayRSVP": true, "mayShare": false, "mayDelete": false});
    assert_eq!((bad(app_write.clone(), true), r(app_write)), (None, Some(Access::ReadWrite)));
}
