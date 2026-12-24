//! FileNode's names, times, media types, glob matching and filters.
use super::*;

fn node(path: &str, dir: bool, props: Value) -> Node {
    Node {
        id: 7,
        principal_id: 1,
        path: format!("files/{path}"),
        parent: format!("files/{path}").rsplit_once('/').unwrap().0.into(),
        collection: dir,
        kind: String::new(),
        blob: String::new(),
        size: if dir { 0 } else { 5 },
        etag: if dir { String::new() } else { "\"abc\"".into() },
        ctype: "text/plain; charset=utf-8".into(),
        props: props.as_object().cloned().unwrap_or_default(),
        uid: String::new(),
        comp: String::new(),
        dtstart: None,
        dtend: None,
        created_at: 1000,
        updated_at: 2000,
        resource_id: 3,
    }
}

#[test]
fn names_are_checked() {
    assert!(["a.txt", "Größe (2).pdf", ".hidden", "a b"].iter().all(|n| name_refused(n).is_none()));
    let long = "a".repeat(256);
    for n in ["", ".", "..", "a/b", "../x", "a\\b", "a\0b", "a\nb", "a:b", "what?", ";add-member", "e\u{301}", long.as_str()] {
        assert!(name_refused(n).is_some(), "{n:?}");
    }
}

#[test]
fn what_webdav_wrote_reads_as_a_node() {
    let f = node_json(&node("d/a.txt", false, json!({})), Some(4), true, &Sight::whole(), None);
    assert_eq!(f["@type"], "File");
    assert_eq!((&f["id"], &f["parentId"], &f["name"]), (&json!("f7"), &json!("f4"), &json!("a.txt")));
    assert_eq!((&f["blobId"], &f["size"], &f["mediaType"]), (&json!("F3-abc"), &json!(5), &json!("text/plain")));
    assert_eq!(f["created"], "1970-01-01T00:16:40Z");
    assert_eq!(f["modified"], f["changed"]);
    assert!(DIRECTORY.iter().all(|k| !f.contains_key(*k)));
    let d = node_json(&node("d", true, json!({})), None, true, &Sight::whole(), None);
    assert_eq!((&d["@type"], &d["parentId"], &d["role"], &d["shareWith"]), (&json!("Directory"), &Value::Null, &Value::Null, &Value::Null));
    assert!(FILE.iter().all(|k| !d.contains_key(*k)));
    let mut odd = node("a", false, json!({}));
    odd.ctype = "nonsense".into();
    assert_eq!(media_type(&odd), DEFAULT_TYPE);
}

#[test]
fn a_kept_time_is_of_the_content_it_was_set_with() {
    let mut n = node("a", false, json!({}));
    n.props = keep(&n.props, &Kept { created: 1, modified: 1500, accessed: 3, executable: true, role: None, target: None }, &n.etag);
    assert_eq!((kept(&n).modified, kept(&n).executable), (1500, true));
    assert_eq!(utc_ms(1500), "1970-01-01T00:00:01.5Z");
    // Written over WebDAV since.
    n.etag = "\"new\"".into();
    assert_eq!(kept(&n).modified, 2_000_000);
    assert_eq!(kept(&n).created, 1);
}

#[test]
fn times_are_utc() {
    assert_eq!(parse_ms("2026-09-30T16:42:10.25Z").map(utc_ms).as_deref(), Some("2026-09-30T16:42:10.25Z"));
    for t in ["2026-09-30T16:42:10+02:00", "2026-09-30", "", "Z"] {
        assert_eq!(parse_ms(t), None, "{t}");
    }
}

#[test]
fn globs() {
    let m = |p: &str, t: &str| like(&plan::fold(p).chars().collect::<Vec<_>>(), t);
    assert!(m("*.PDF", "Report.pdf") && m("r?port*", "Report.pdf") && m("*", "") && m("[a]", "[a]"));
    assert!(!m("*.pdf", "report.pdf.txt") && !m("?", "") && !m("[a]", "a"));
    // Backtracking stays bounded.
    assert!(!m(&"*a".repeat(200), &"a".repeat(150)));
    let started = std::time::Instant::now();
    assert!(!m(&format!("{}b", "a*".repeat(60)), &"a".repeat(255)));
    assert!(started.elapsed().as_millis() < 500);
}

#[test]
fn conditions_of_the_other_type_match_neither_way() {
    let (f, d) = (node("a", false, json!({})), node("d", true, json!({})));
    let none: Vec<HashSet<i64>> = vec![];
    for b in [true, false] {
        assert!(!matches(&d, &Filter::Executable(b), &none, &HashSet::new()));
        assert!(!matches(&f, &Filter::AnyRole(b), &none, &HashSet::new()));
    }
    assert!(matches(&d, &Filter::AnyRole(false), &none, &HashSet::new()) && matches(&f, &Filter::Executable(false), &none, &HashSet::new()));
    assert!(!matches(&d, &Filter::MinSize(0), &none, &HashSet::new()) && !matches(&d, &Filter::MaxSize(9), &none, &HashSet::new()));
}

#[test]
fn sorting_puts_what_lacks_the_property_first() {
    let mut big = node("big", false, json!({}));
    big.id = 1;
    big.size = 9;
    let mut dir = node("dir", true, json!({}));
    dir.id = 2;
    let mut inside = node("dir/x", false, json!({}));
    inside.id = 3;
    let all = vec![big, dir, inside];
    let order = |sort: Value| {
        let mut v = all.clone();
        sort_nodes(&mut v, &all, &HashSet::new(), &comparators(&json!({ "sort": sort })).unwrap());
        v.iter().map(|n| n.id).collect::<Vec<_>>()
    };
    assert_eq!(order(json!([{"property": "size"}])), [2, 3, 1]);
    assert_eq!(order(json!([{"property": "size", "isAscending": false}])), [1, 3, 2]);
    assert_eq!(order(json!([{"property": "nodeType"}, {"property": "name", "isAscending": false}])), [2, 3, 1]);
    let mut link = node("a", false, json!({}));
    link.kind = symlink::KIND.into();
    // §3.6.2: Directories, then SymLinks, then Files; a link has no size.
    let mut v = vec![all[0].clone(), link, all[1].clone()];
    sort_nodes(&mut v, &all, &HashSet::new(), &comparators(&json!({"sort": [{"property": "nodeType"}]})).unwrap());
    assert_eq!(v.iter().map(|n| Type::of(n).name()).collect::<Vec<_>>(), ["Directory", "SymLink", "File"]);
    assert!(!matches(&v[1], &Filter::MinSize(0), &[], &HashSet::new()) && matches(&v[1], &Filter::Type("SymLink".into()), &[], &HashSet::new()));
    assert_eq!(order(json!([{"property": "tree"}])), [1, 2, 3]);
    assert_eq!(order(json!([{"property": "tree", "isAscending": false}])), [2, 3, 1]);
    assert_eq!(comparators(&json!({"sort": [{"property": "shoeSize"}]})).err().map(|e| e.0), Some("unsupportedSort"));
}
