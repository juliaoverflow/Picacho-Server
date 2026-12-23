use super::super::sort::Item;
use super::*;
use crate::mime::Meta;

fn context(sorted: bool) -> Context {
    Context {
        tag: "B01".into(),
        correlator: None,
        fresh: false,
        uid: true,
        key: Key::All,
        order: sorted.then(|| (vec![(Crit::Size, true)], vec![])),
        cmp: None,
        follows_changes: false,
        follows_last: false,
        ages: vec![],
        members: vec![],
        modseq: 0,
        last_uid: 0,
        checked: 0,
    }
}

/// Largest first.
fn sized(uid: i64, size: i64) -> Member {
    let item = Item { msn: uid, uid, size, internal: 0, meta: Meta::default(), ann: vec![] };
    Member { key: SortKey::new(&item, &[(Crit::Size, true)], None), uid }
}

fn plain(uid: i64) -> Member {
    Member { key: SortKey::default(), uid }
}

/// What a client that follows 4.3.3 and 4.3.4 to the letter ends up with.
fn follow(mut list: Vec<i64>, removed: &Runs, added: &Runs) -> Vec<i64> {
    for (at, run) in removed {
        for uid in run {
            assert_eq!(list.remove(at - 1), *uid, "REMOVEFROM names what is at its position");
        }
    }
    for (at, run) in added {
        for (i, uid) in run.iter().enumerate() {
            list.insert(at - 1 + i, *uid);
        }
    }
    list
}

#[test]
fn positions_rebuild_the_order() {
    let mut c = context(true);
    c.insert((1..=40).map(|u| sized(u, (u * 37) % 101)).collect());
    let mut client: Vec<i64> = c.members.iter().map(|m| m.uid).collect();
    for round in 0..20i64 {
        let gone: HashSet<i64> = c.members.iter().map(|m| m.uid).filter(|u| (u + round) % 3 == 0).collect();
        let removed = c.remove(&gone);
        let added = c.insert((0..7).map(|i| sized(100 + round * 10 + i, (round * 13 + i * 29) % 101)).collect());
        client = follow(client, &removed, &added);
        assert_eq!(client, c.members.iter().map(|m| m.uid).collect::<Vec<_>>());
        assert!(c.members.is_sorted());
    }
}

#[test]
fn searches_need_no_positions() {
    let mut c = context(false);
    assert_eq!(c.insert(vec![plain(5), plain(3), plain(4), plain(9)]), [(0, vec![3, 4, 5, 9])]);
    let removed = c.remove(&HashSet::from([3, 9]));
    let added = c.insert(vec![plain(12)]);
    assert_eq!(c.update_line(&[], removed, added).unwrap(), "* ESEARCH (TAG \"B01\") UID REMOVEFROM (0 3,9) ADDTO (0 12)\r\n");
    assert_eq!(c.remove(&HashSet::from([77])), []);
    assert_eq!(c.update_line(&[], vec![], vec![]), None);
}

#[test]
fn few_reads_cover_scattered_messages() {
    assert_eq!(spans(&[1, 2, 60, 5000]), [(1, 60), (5000, 5000)]);
    let many: Vec<i64> = (0..1000).map(|i| i * 100).collect();
    let s = spans(&many);
    assert!(s.len() <= 32);
    assert!(many.iter().all(|u| s.iter().any(|(a, b)| a <= u && u <= b)));
}
