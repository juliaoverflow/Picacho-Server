//! What a FileNode/set comes to, judged by the whole of it
//! (draft-ietf-jmap-filenode-22 §3.4).
use super::*;

/// `a/`, `a/b/`, `a/b/one.txt`, `a/two.txt`, `docs/` (documents), `z.txt`.
fn tree() -> Tree {
    tree_with(false)
}

fn tree_with(any_case: bool) -> Tree {
    let row = |id: i64, path: &str, dir: bool, size: i64| Row { id, path: format!("files/{path}"), dir, size, resource: id, role: (path == "docs").then(|| "documents".into()) };
    Tree::new(vec![row(1, "a", true, 0), row(2, "a/b", true, 0), row(3, "a/b/one.txt", false, 10), row(4, "a/two.txt", false, 20), row(5, "docs", true, 0), row(6, "z.txt", false, 30)], any_case, 60)
}

fn rules() -> Rules {
    Rules { on_exists: OnExists::Refuse, remove_children: false, quota: 0, locks: vec![] }
}

fn moved(id: i64, parent: Option<Parent>, name: Option<&str>) -> Op {
    Op::Update { id, parent, name: name.map(String::from), role: None, size: None, writes: false }
}

fn file(parent: Parent, name: &str, size: i64) -> Op {
    Op::Create { parent, name: name.into(), dir: false, role: None, size, copy_of: None, reach: (0, 0) }
}

fn dir(parent: Parent, name: &str) -> Op {
    Op::Create { parent, name: name.into(), dir: true, role: None, size: 0, copy_of: None, reach: (0, 0) }
}

/// The paths there are after a plan, and why operations were refused.
fn result(mut t: Tree, ops: &[Op], rules: &Rules) -> (Vec<String>, HashMap<usize, Refusal>) {
    let p = plan(&t, ops, rules);
    for s in &p.steps {
        // Each step alone leaves names unique and every parent there.
        if let Step::Create { parent, name, .. } | Step::Update { parent, name, .. } = s {
            assert!(*parent == TOP || t.is_dir(*parent) == Some(true), "{s:?}");
            let me = if let Step::Update { id, .. } = s { Some(*id) } else { None };
            assert!(t.names.get(&t.key(*parent, name)).into_iter().flatten().all(|x| Some(*x) == me), "{s:?}");
        }
        apply(&mut t, ops, s);
    }
    let mut paths: Vec<String> = t.entries.keys().map(|id| t.path(*id).unwrap()["files/".len()..].to_string()).collect();
    paths.sort();
    assert!(!paths.iter().any(|p| p.contains(".moving-")), "{paths:?}");
    (paths, p.refused)
}

fn kinds(refused: &HashMap<usize, Refusal>) -> Vec<(usize, &'static str)> {
    let mut v: Vec<_> = refused.iter().map(|(i, r)| (*i, r.kind)).collect();
    v.sort();
    v
}

#[test]
fn names_can_be_swapped() {
    let (paths, refused) = result(tree(), &[moved(4, None, Some("b")), moved(2, None, Some("two.txt"))], &rules());
    assert!(refused.is_empty(), "{refused:?}");
    assert_eq!(paths, ["a", "a/b", "a/two.txt", "a/two.txt/one.txt", "docs", "z.txt"]);
}

#[test]
fn a_parent_and_child_can_change_places() {
    // b out of a, taking its name; a into b.
    let (paths, refused) = result(tree(), &[moved(1, Some(Parent::Node(2)), None), moved(2, Some(Parent::Top), Some("a"))], &rules());
    assert!(refused.is_empty(), "{refused:?}");
    assert_eq!(paths, ["a", "a/a", "a/a/two.txt", "a/one.txt", "docs", "z.txt"]);
}

#[test]
fn a_name_given_up_in_the_same_request_is_free() {
    let ops = [file(Parent::Top, "z.txt", 1), Op::Destroy { id: 6 }];
    let (paths, refused) = result(tree(), &ops, &rules());
    assert!(refused.is_empty(), "{refused:?}");
    assert!(paths.contains(&"z.txt".to_string()));
    // Taken by a node that stays: the change is refused, and so is what
    // counted on it.
    let ops = [moved(4, Some(Parent::Top), Some("z.txt")), moved(6, None, Some("docs"))];
    let (paths, refused) = result(tree(), &ops, &rules());
    assert_eq!(kinds(&refused), [(0, "alreadyExists"), (1, "alreadyExists")]);
    assert_eq!(refused[&1].existing, Some(5));
    assert_eq!(paths, ["a", "a/b", "a/b/one.txt", "a/two.txt", "docs", "z.txt"]);
}

#[test]
fn a_node_with_nowhere_to_go_stays_where_it_was() {
    // 4 and 6 swap names, but a third wants one of them as well.
    let ops = [moved(4, Some(Parent::Top), Some("z.txt")), moved(6, Some(Parent::Node(1)), Some("two.txt")), moved(3, Some(Parent::Node(1)), Some("two.txt"))];
    let (paths, refused) = result(tree(), &ops, &rules());
    assert_eq!(refused.len(), 1, "{refused:?}");
    assert_eq!(paths.len(), 6);
    assert!(paths.contains(&"z.txt".to_string()) && paths.contains(&"a/two.txt".to_string()), "{paths:?}");
}

#[test]
fn cycles_are_refused() {
    let (paths, refused) = result(tree(), &[moved(1, Some(Parent::Node(2)), None)], &rules());
    assert_eq!(kinds(&refused), [(0, "invalidProperties")]);
    assert_eq!(paths.len(), 6);
    let (_, refused) = result(tree(), &[moved(1, Some(Parent::Node(1)), None)], &rules());
    assert_eq!(kinds(&refused), [(0, "invalidProperties")]);
    // Two directories each into the other: one goes, the other can't.
    let t = Tree::new(vec![Row { id: 1, path: "files/x".into(), dir: true, size: 0, resource: 1, role: None }, Row { id: 2, path: "files/y".into(), dir: true, size: 0, resource: 2, role: None }], false, 0);
    let (paths, refused) = result(t, &[moved(1, Some(Parent::Node(2)), None), moved(2, Some(Parent::Node(1)), None)], &rules());
    assert_eq!(kinds(&refused), [(1, "invalidProperties")]);
    assert_eq!(paths, ["y", "y/x"]);
}

#[test]
fn new_directories_hold_what_follows() {
    // As listed, or not (a JSON object has no order).
    let ops = [file(Parent::Made(2), "f", 1), moved(6, Some(Parent::Made(2)), None), dir(Parent::Made(3), "in"), dir(Parent::Top, "out")];
    let (paths, refused) = result(tree(), &ops, &rules());
    assert!(refused.is_empty(), "{refused:?}");
    assert!(["out/in/f", "out/in/z.txt"].iter().all(|p| paths.contains(&p.to_string())), "{paths:?}");
    // A directory that can't be made takes what's in it along.
    let (_, refused) = result(tree(), &[dir(Parent::Top, "a"), file(Parent::Made(0), "f", 1)], &rules());
    assert_eq!(kinds(&refused), [(0, "alreadyExists"), (1, "invalidProperties")]);
    // In each other: neither.
    let (_, refused) = result(tree(), &[dir(Parent::Made(1), "p"), dir(Parent::Made(0), "q")], &rules());
    assert_eq!(refused.len(), 2);
    // A file holds nothing.
    let (_, refused) = result(tree(), &[file(Parent::Node(6), "f", 1), file(Parent::Node(99), "f", 1)], &rules());
    assert_eq!(kinds(&refused), [(0, "invalidProperties"), (1, "invalidProperties")]);
}

#[test]
fn directories_go_empty_or_whole() {
    let (_, refused) = result(tree(), &[Op::Destroy { id: 1 }], &rules());
    assert_eq!(kinds(&refused), [(0, "nodeHasChildren")]);
    // Everything in it goes too, in any order.
    let ops: Vec<Op> = [1, 2, 3, 4].map(|id| Op::Destroy { id }).to_vec();
    let (paths, refused) = result(tree(), &ops, &rules());
    assert!(refused.is_empty(), "{refused:?}");
    assert_eq!(paths, ["docs", "z.txt"]);
    // With onDestroyRemoveChildren, but not what's moved out of it.
    let all = Rules { remove_children: true, ..rules() };
    let (paths, refused) = result(tree(), &[Op::Destroy { id: 1 }, Op::Destroy { id: 3 }, moved(4, Some(Parent::Top), None)], &all);
    assert!(refused.is_empty(), "{refused:?}");
    assert_eq!(paths, ["docs", "two.txt", "z.txt"]);
    let p = plan(&tree(), &[Op::Destroy { id: 1 }], &all);
    assert_eq!(p.steps, [Step::Remove { op: 0, gone: vec![1, 2, 4, 3] }]);
}

#[test]
fn replace_takes_only_what_it_may() {
    let replace = |remove_children| Rules { on_exists: OnExists::Replace, remove_children, ..rules() };
    let (paths, refused) = result(tree(), &[file(Parent::Top, "z.txt", 1)], &replace(false));
    assert!(refused.is_empty() && paths.len() == 6, "{refused:?}");
    let (_, refused) = result(tree(), &[file(Parent::Top, "a", 1)], &replace(false));
    assert_eq!(kinds(&refused), [(0, "nodeHasChildren")]);
    let (paths, _) = result(tree(), &[file(Parent::Top, "a", 1)], &replace(true));
    assert_eq!(paths, ["a", "docs", "z.txt"]);
    // A directory with a role, the directory a node is in, and a node this
    // request makes or moves all stay.
    let (_, refused) = result(tree(), &[file(Parent::Top, "docs", 1)], &replace(true));
    assert_eq!(kinds(&refused), [(0, "forbidden")]);
    let (_, refused) = result(tree(), &[moved(3, Some(Parent::Top), Some("a"))], &replace(true));
    assert_eq!(kinds(&refused), [(0, "invalidProperties")]);
    let (_, refused) = result(tree(), &[file(Parent::Top, "n", 1), file(Parent::Top, "n", 1)], &replace(true));
    assert_eq!(kinds(&refused), [(1, "alreadyExists")]);
    let (paths, refused) = result(tree(), &[file(Parent::Top, "z.txt", 1), moved(6, Some(Parent::Node(1)), Some("two.txt"))], &replace(true));
    assert!(refused.is_empty(), "it's moved out of the way: {refused:?}");
    assert_eq!(paths.iter().filter(|p| p.ends_with(".txt")).count(), 3, "{paths:?}");
}

#[test]
fn rename_finds_a_free_name() {
    let r = Rules { on_exists: OnExists::Rename, ..rules() };
    let (paths, refused) = result(tree(), &[file(Parent::Top, "z.txt", 1), file(Parent::Top, "z.txt", 1), dir(Parent::Top, "a")], &r);
    assert!(refused.is_empty());
    assert!(["z (2).txt", "z (3).txt", "a (2)"].iter().all(|p| paths.contains(&p.to_string())), "{paths:?}");
    // Still a name that fits, whole characters only.
    let long = format!("{}.txt", "é".repeat(125));
    let (paths, _) = result(tree(), &[file(Parent::Top, &long, 1), file(Parent::Top, &long, 1)], &r);
    assert!(paths.iter().all(|p| p.len() <= MAX_NAME) && paths.iter().any(|p| p.ends_with("é (2).txt")), "{paths:?}");
}

#[test]
fn names_can_be_compared_without_case() {
    assert_eq!(fold("Straße ΑΣ"), fold("STRASSE ας"));
    assert_ne!(fold("file1"), fold("file①"));
    let (_, refused) = result(tree(), &[file(Parent::Top, "Z.TXT", 1)], &rules());
    assert!(refused.is_empty());
    let (_, refused) = result(tree_with(true), &[file(Parent::Top, "Z.TXT", 1), moved(6, None, Some("Z.txt"))], &rules());
    assert_eq!(kinds(&refused), [(0, "alreadyExists")], "a node may change its own case");
}

#[test]
fn trees_stay_shallow() {
    let mut ops = vec![dir(Parent::Top, "d")];
    for i in 0..MAX_DEPTH {
        ops.push(dir(Parent::Made(i), "d"));
    }
    let (_, refused) = result(tree(), &ops, &rules());
    assert_eq!(kinds(&refused), [(MAX_DEPTH, "invalidProperties")]);
    // Moving counts what's beneath.
    ops.truncate(MAX_DEPTH - 1);
    ops.push(moved(1, Some(Parent::Made(MAX_DEPTH - 2)), None));
    let (_, refused) = result(tree(), &ops, &rules());
    assert_eq!(kinds(&refused), [(MAX_DEPTH - 1, "invalidProperties")]);
    let long = "n".repeat(MAX_NAME);
    let ops: Vec<Op> = (0..8).map(|i| dir(if i == 0 { Parent::Top } else { Parent::Made(i - 1) }, &long)).collect();
    let (_, refused) = result(tree(), &ops, &rules());
    assert_eq!(refused[&5].property, Some("name"), "a path has to fit PostgreSQL's index");
    // One already deeper (made over WebDAV) can be renamed where it is.
    let mut path = String::from("files");
    let rows = (1..=40).map(|id| {
        path.push_str("/d");
        Row { id, path: path.clone(), dir: true, size: 0, resource: id, role: None }
    });
    let (_, refused) = result(Tree::new(rows.collect(), false, 0), &[moved(40, None, Some("e"))], &rules());
    assert!(refused.is_empty(), "{refused:?}");
}

#[test]
fn quota_counts_what_goes() {
    let r = Rules { quota: 70, ..rules() };
    let (_, refused) = result(tree(), &[file(Parent::Top, "n", 11)], &r);
    assert_eq!(kinds(&refused), [(0, "overQuota")]);
    let (_, refused) = result(tree(), &[file(Parent::Top, "n", 40), Op::Destroy { id: 6 }], &r);
    assert!(refused.is_empty());
    let (_, refused) = result(tree(), &[file(Parent::Top, "n", 41), Op::Destroy { id: 6 }], &r);
    assert_eq!(kinds(&refused), [(0, "overQuota")]);
    let grow = |size| Op::Update { id: 3, parent: None, name: None, role: None, size: Some(size), writes: true };
    assert!(result(tree(), &[grow(20)], &r).1.is_empty());
    assert_eq!(kinds(&result(tree(), &[grow(21)], &r).1), [(0, "overQuota")]);
    // A file bound twice (RFC 5842) takes its space once, until both go.
    let twice = |id, path: &str| Row { id, path: format!("files/{path}"), dir: false, size: 50, resource: 7, role: None };
    let t = Tree::new(vec![twice(7, "one"), twice(8, "two")], false, 50);
    let (_, refused) = result(t, &[Op::Destroy { id: 7 }, file(Parent::Top, "n", 21)], &r);
    assert_eq!(kinds(&refused), [(1, "overQuota")]);
}

#[test]
fn roles_are_held_once_and_protect() {
    let role = |id, r: Option<&str>| Op::Update { id, parent: None, name: None, role: Some(r.map(String::from)), size: None, writes: true };
    let (_, refused) = result(tree(), &[role(1, Some("documents"))], &rules());
    assert_eq!(kinds(&refused), [(0, "alreadyExists")]);
    assert_eq!(refused[&0].existing, Some(5));
    // Handed on in one request, whichever comes first.
    assert!(result(tree(), &[role(1, Some("documents")), role(5, None)], &rules()).1.is_empty());
    for op in [Op::Destroy { id: 5 }, moved(5, None, Some("d")), moved(5, Some(Parent::Node(1)), None)] {
        assert_eq!(kinds(&result(tree(), &[op], &rules()).1), [(0, "forbidden")]);
    }
    let cleared = Op::Update { id: 5, parent: None, name: Some("d".into()), role: Some(None), size: None, writes: true };
    assert!(result(tree(), &[cleared], &rules()).1.is_empty());
}

#[test]
fn locks_hold() {
    let lock = |path: &str, depth_infinite| crate::dav::locks::Lock { token: "t".into(), path: format!("files/{path}"), depth_infinite, exclusive: true, owner: String::new(), expires_at: i64::MAX };
    let with = |l| Rules { locks: vec![l], remove_children: true, on_exists: OnExists::Replace, ..rules() };
    let write = |id| Op::Update { id, parent: None, name: None, role: None, size: Some(1), writes: true };
    // On a file: neither it nor a directory it's in goes or moves.
    for op in [write(3), Op::Destroy { id: 3 }, Op::Destroy { id: 1 }, moved(1, None, Some("n")), moved(3, Some(Parent::Top), None)] {
        assert_eq!(kinds(&result(tree(), std::slice::from_ref(&op), &with(lock("a/b/one.txt", false))).1), [(0, "forbidden")], "{op:?}");
    }
    assert!(result(tree(), &[write(4)], &with(lock("a/b/one.txt", false))).1.is_empty());
    // On a directory: what's in it, new files too, also where it's replaced.
    for op in [file(Parent::Node(2), "n", 1), write(3), moved(6, Some(Parent::Node(2)), None), file(Parent::Top, "a", 1)] {
        assert_eq!(kinds(&result(tree(), std::slice::from_ref(&op), &with(lock("a", true))).1), [(0, "forbidden")], "{op:?}");
    }
    assert_eq!(result(tree(), &[dir(Parent::Node(1), "n"), file(Parent::Made(0), "f", 1)], &with(lock("a", true))).1.len(), 2);
}

#[test]
fn many_changes_are_planned_quickly() {
    // Each takes the next one's name, the last the first's.
    let n = 500;
    let rows = (0..n).map(|i| Row { id: i + 1, path: format!("files/{i}"), dir: false, size: 0, resource: i + 1, role: None });
    let ops: Vec<Op> = (0..n).map(|i| moved(i + 1, None, Some(&((i + 1) % n).to_string()))).collect();
    let started = std::time::Instant::now();
    let (paths, refused) = result(Tree::new(rows.collect(), false, 0), &ops, &rules());
    assert!(refused.is_empty() && paths.len() == n as usize);
    assert!(started.elapsed().as_secs() < 20, "{:?}", started.elapsed());
}
