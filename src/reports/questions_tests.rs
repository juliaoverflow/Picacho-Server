use super::*;
use crate::reports::failures::tests::pending;

fn peers(list: &[(&str, &str)]) -> BTreeMap<String, Vec<String>> {
    list.iter().map(|(p, to)| (p.to_string(), vec![to.to_string()])).collect()
}

#[test]
fn every_peer_has_to_agree() {
    let q = Questions::default();
    q.add(peers(&[("home", "ana@home.test"), ("shop", "cy@shop.test")]), pending());
    let home = q.ask("home");
    assert_eq!((home.len(), &home[0].to, home[0].partial), (1, &vec!["ana@home.test".to_string()], false), "only its own recipients");
    assert!(q.ask("home").is_empty(), "asked once");
    let id = &home[0].id;
    assert!(q.allowed("shop", id).is_none(), "it wasn't asked yet");
    assert!(q.allowed("stranger", id).is_none() && q.allowed("home", "x").is_none());
    assert!(q.allowed("home", id).is_none(), "the other one has to as well");
    assert!(q.allowed("home", id).is_none());
    assert_eq!(q.ask("shop")[0].id, *id);
    assert!(q.allowed("shop", id).is_some());
    assert!(q.allowed("shop", id).is_none(), "once");
}

#[test]
fn questions_are_bounded_and_forgotten() {
    let q = Questions::default();
    for i in 0..MAX + 5 {
        q.add(peers(&[("home", &format!("u{i}@home.test"))]), pending());
    }
    let asked = q.ask("home");
    assert_eq!((asked.len(), asked[0].to[0].as_str()), (MAX, "u5@home.test"));
    for w in q.0.lock().iter_mut() {
        w.since -= WAIT_SECS;
    }
    assert!(q.allowed("home", &asked[9].id).is_none(), "too late");
    q.add(peers(&[("home", "new@home.test")]), pending());
    assert_eq!(q.0.lock().len(), 1);
}
