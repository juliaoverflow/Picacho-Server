use super::*;

fn names(s: &str) -> Vec<String> {
    s.split(' ').map(String::from).collect()
}

#[test]
fn members_move_beside_each_other() {
    let mut n = names("a b c d");
    for (m, place, want) in [
        ("d", Place::First, "d a b c"),
        ("d", Place::After("b".into()), "a b d c"),
        ("a", Place::Before("c".into()), "b d a c"),
        ("b", Place::Last, "d a c b"),
    ] {
        put(&mut n, m, &place).unwrap();
        assert_eq!(n, names(want));
    }
    assert_eq!(put(&mut n, "x", &Place::First), Err(NO_MEMBER));
    // Beside itself is beside nothing.
    assert_eq!(put(&mut n, "a", &Place::After("a".into())), Err(NO_MEMBER));
}

#[test]
fn an_orderpatch_is_read() {
    let body = "<orderpatch xmlns=\"DAV:\"><order-member><segment>my%20cal/</segment><position><after><segment>b</segment></after></position></order-member><order-member><segment>c</segment><position><first/></position></order-member></orderpatch>";
    let doc = crate::xml::parse(body.as_bytes()).unwrap();
    assert_eq!(moves(&doc), Some(vec![("my cal".into(), Place::After("b".into())), ("c".into(), Place::First)]));
    for bad in ["<order-member><segment>c</segment></order-member>", "<order-member><segment>c</segment><position><before/></position></order-member>", "<order-member><position><first/></position></order-member>"] {
        let doc = crate::xml::parse(format!("<orderpatch xmlns=\"DAV:\">{bad}</orderpatch>").as_bytes()).unwrap();
        assert_eq!(moves(&doc), None, "{bad}");
    }
}

#[test]
fn the_position_header() {
    let of = |v: &'static str| {
        let mut h = HeaderMap::new();
        h.insert("position", HeaderValue::from_static(v));
        position(&h)
    };
    assert_eq!(of("First"), Some(Ok(Place::First)));
    assert_eq!(of("after my%20cal"), Some(Ok(Place::After("my cal".into()))));
    assert_eq!(of("before"), Some(Err(())));
    assert_eq!(position(&HeaderMap::new()), None);
}
