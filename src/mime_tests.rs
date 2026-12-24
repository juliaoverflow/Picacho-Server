//! Hostile mail against the parser, and what's read with it.
use super::*;
use crate::fuzz::{self, Rng, MAIL};

fn holds_together(p: &Part, within: (usize, usize)) {
    assert!(within.0 <= p.start && p.start <= p.body_start && p.body_start <= p.end && p.end <= within.1, "{p:?}");
    let mut at = p.start;
    for f in &p.fields {
        assert!(f.start == at && f.start <= f.value_start && f.value_start <= f.end, "{p:?}");
        at = f.end;
    }
    assert!(at <= p.body_start);
    let mut from = p.body_start;
    for c in &p.children {
        holds_together(c, (from, p.end));
        from = c.end;
    }
    if let Some(m) = &p.message {
        assert_eq!((m.start, m.end), (p.body_start, p.end));
        holds_together(m, (m.start, m.end));
    }
}

fn read(raw: &[u8]) {
    let n = raw.len();
    let root = fuzz::bounded("parse", n, 100, || parse(raw));
    holds_together(&root, (0, n));
    let s = fuzz::bounded("summarize", n, 400, || summarize(raw));
    assert!(s.subject.chars().count() <= 300);
    fuzz::bounded("text", n, 40, || crate::sieve::deliver::body_text(raw));
    fuzz::bounded("headers", n, 100, || crate::sieve::deliver::headers(raw));
    let _ = fuzz::bounded("binary", n, 200, || parse(&encode_binary_parts(raw)));
}

#[test]
fn a_comment_may_end_in_a_backslash() {
    for v in ["a@(\\", "a@b (\\", "<a@(\\", "(\\", "g:(\\", "a (\\"] {
        parse_addresses(v.as_bytes());
        summarize(format!("From: {v}\r\nContent-Type: text/plain{v}\r\nContent-Disposition: {v}\r\n\r\n").as_bytes());
    }
    assert_eq!(parse_addresses(b"a@b (\\")[0].host.as_deref(), Some(&b"b"[..]));
}

#[test]
fn long_fields_are_read_in_time_and_part() {
    let many = |s: &str| s.repeat(300_000 / s.len());
    fuzz::bounded("words begun", 300_000, 40, || decode_rfc2047((many("=?u?Q?x") + "?=").as_bytes()));
    fuzz::bounded("words of base64", 300_000, 40, || decode_rfc2047((many("=?u?B?eA") + "?=").as_bytes()));
    for (piece, base) in [("re:", ""), ("[a]", "[a]"), ("[a]re:", ""), ("(fwd)", ""), ("fwd: ", "")] {
        assert_eq!(fuzz::bounded(piece, 300_000, 40, || base_subject(&many(piece))), base, "{piece}");
    }
    fuzz::bounded("forwards", 300_000, 40, || base_subject(&(many("[fwd:") + &many("]"))));
    assert!(parse_addresses(("g:".to_string() + &many("a@b,")).as_bytes()).len() <= MAX_ADDRESSES + 2);
    let ids = msg_ids((0..5000).map(|i| format!("<{i}@x> ")).collect::<String>().as_bytes());
    assert_eq!((ids.len(), ids[MAX_IDS - 1].as_str()), (MAX_IDS, "4999@x"));
}

#[test]
fn fuzzed() {
    fuzz::run("mime", 400, |r: &mut Rng| {
        let raw = fuzz::mail(r);
        read(&raw);
        if r.one_in(20) {
            // One thing over and over: in a field, as fields, as the body.
            let most = if fuzz::long() { 1 << (12 + r.below(8)) } else { 1 << 14 };
            let many = fuzz::repeated(r, &raw, MAIL, most);
            let head = r.pick(&["Subject: ", "From: ", "To: g:", "References: ", "Content-Type: multipart/mixed; boundary=b\r\n\r\n", "Content-Type: a/b; ", "Content-Disposition: a; ", "Content-Language: ", "Content-Type: text/html\r\n\r\n", "\r\n", ""]);
            read(&[head.as_bytes(), &many].concat());
            fuzz::bounded("words", many.len(), 40, || decode_rfc2047(&many));
            fuzz::bounded("addresses", many.len(), 200, || parse_addresses(&many));
            let text = String::from_utf8_lossy(&many);
            fuzz::bounded("subject", many.len(), 40, || base_subject(&text));
            fuzz::bounded("sieve addresses", many.len(), 200, || crate::sieve::interp::addresses(&text));
        }
    });
}
