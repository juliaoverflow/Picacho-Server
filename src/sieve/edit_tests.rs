use super::*;

const RAW: &[u8] = b"Received: one\r\nX-Hello: a\r\nSubject: long\r\n  folded\r\nX-Hello: b\r\nX-Hello: c\r\n\r\nX-Hello: body\r\n";

fn text(h: &Header) -> String {
    String::from_utf8(with_header(RAW, &h.bytes())).unwrap()
}

#[test]
fn an_unchanged_header_keeps_its_bytes() {
    assert_eq!(text(&Header::of(RAW)).as_bytes(), RAW);
    let mut h = Header::of(b"\r\nbody");
    h.add("X-A", "b", true).unwrap();
    assert_eq!(with_header(b"\r\nbody", &h.bytes()), b"X-A: b\r\n\r\nbody");
    assert_eq!(with_header(b"A: b", &Header::of(b"A: b").bytes()), b"A: b\r\n");
}

#[test]
fn fields_are_added_and_deleted_by_position() {
    let mut h = Header::of(RAW);
    // RFC 5293 §7: this deletes the first and third.
    h.delete("X-Hello", Some(1), false, |_| true).unwrap();
    h.delete("x-hello", Some(2), false, |_| true).unwrap();
    h.add("X-New", "first", false).unwrap();
    h.add("X-New", "last", true).unwrap();
    assert_eq!(text(&h), "X-New: first\r\nReceived: one\r\nSubject: long\r\n  folded\r\nX-Hello: b\r\nX-New: last\r\n\r\nX-Hello: body\r\n");
    let mut h = Header::of(RAW);
    h.delete("X-Hello", Some(1), true, |v| v == "c").unwrap();
    h.delete("X-Hello", Some(1), false, |v| v == "b").unwrap();
    h.delete("X-Hello", Some(9), true, |_| true).unwrap();
    h.delete("Subject", None, false, |v| v == "long folded").unwrap();
    assert_eq!(text(&h), "Received: one\r\nX-Hello: a\r\nX-Hello: b\r\n\r\nX-Hello: body\r\n");
}

#[test]
fn some_fields_stay() {
    let mut h = Header::of(RAW);
    h.delete("Received", None, false, |_| true).unwrap();
    assert_eq!(text(&h).as_bytes(), RAW);
}

#[test]
fn values_cant_make_fields_of_their_own() {
    let mut h = Header::of(b"\r\nno header\r\n");
    h.add("X-A", "one\r\nX-B: two", false).unwrap();
    assert!(h.bytes().starts_with(b"X-A: one X-B: two\r\n"));
    assert!(h.add("X A", "x", false).is_err());
    assert!(h.add("X-A", &"a".repeat(MAX_VALUE + 1), false).is_err());
    let long = "Grüße ".repeat(30);
    h.add("Subject", &long, false).unwrap();
    let out = String::from_utf8(h.bytes()).unwrap();
    assert!(out.is_ascii() && out.lines().all(|l| l.len() <= 80), "{out}");
    assert_eq!(super::super::deliver::headers(out.as_bytes())[0].1, long.trim());
}

#[test]
fn changes_are_limited() {
    let mut h = Header::of(RAW);
    assert!((0..MAX_CHANGES).all(|_| h.add("X-A", "x", false).is_ok()));
    assert!(h.add("X-A", "x", false).is_err());
}
