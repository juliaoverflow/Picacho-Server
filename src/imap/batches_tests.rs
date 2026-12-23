use super::*;

fn ask(s: &str) -> Result<(usize, Range), String> {
    let args: Vec<Arg> = s.split(' ').map(|a| Arg::Atom(a.into())).collect();
    parse(&args).map_err(|r| match r {
        Resp::Ok(t) => format!("OK {t}"),
        Resp::No(t) => format!("NO {t}"),
        Resp::Bad(t) => format!("BAD {t}"),
    })
}

#[test]
fn requests_are_checked() {
    assert_eq!(ask("2000"), Ok((2000, None)));
    assert_eq!(ask("500 1:1"), Ok((500, Some((1, 1)))));
    assert_eq!(ask("2000 1:50"), Ok((2000, Some((1, 50)))));
    assert!(ask("499").unwrap_err().starts_with("NO [TOOFEW]"));
    assert!(ask("2000 4:1").unwrap_err().starts_with("BAD [CLIENTBUG]"));
    assert!(ask("2000 1:51").unwrap_err().starts_with("NO [TOOMANY]"));
    assert!(ask("4294967295 1:4294967295").unwrap_err().starts_with("NO [TOOMANY]"));
    for bad in ["0", "x", "+600", "600 1", "600 0:1", "600 1:*", "600 1:2 3", "99999999999"] {
        assert!(ask(bad).unwrap_err().starts_with("BAD "), "{bad}");
    }
}

#[test]
fn batches_split_the_mailbox() {
    // Every third UID, 3 to 6000: 2000 messages.
    let uids: Vec<i64> = (1..=2000).map(|i| i * 3).collect();
    let all = batches(&uids, 600, None);
    assert_eq!(all, [(6000, 4203), (4202, 2403), (2402, 603), (602, 1)]);
    let held = |&(high, low): &(i64, i64)| uids.iter().filter(|u| (low..=high).contains(*u)).count();
    assert_eq!(all.iter().map(held).collect::<Vec<_>>(), [600, 600, 600, 200]);
    assert_eq!(batches(&uids, 600, Some((2, 3))), all[1..3]);
    assert_eq!(batches(&uids, 600, Some((4, 9))), all[3..]);
    assert_eq!(batches(&uids, 600, Some((5, 9))), []);
    assert_eq!(batches(&uids, 2000, None), [(6000, 1)]);
    assert_eq!(batches(&uids, 1000, None), [(6000, 3003), (3002, 1)]);
    assert_eq!(batches(&[], 600, None), []);
    assert_eq!(batches(&uids, 4_000_000_000, Some((u32::MAX as usize, u32::MAX as usize))), []);
}
