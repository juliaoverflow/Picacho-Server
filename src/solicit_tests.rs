use super::*;

fn list(s: &str) -> Vec<String> {
    s.split(',').map(String::from).collect()
}

#[test]
fn lists_are_words_and_commas() {
    assert_eq!(parse("net.example:ADV,org.example:ADV:ADLT").unwrap(), ["net.example:ADV", "org.example:ADV:ADLT"]);
    for bad in ["", ",", "a,", "a,,b", "9a", ":a", "a b", "a;b", "a, b", "é", "a\r\nX: y", "a(b)"] {
        assert!(parse(bad).is_none(), "{bad:?}");
    }
    assert!(parse(&"a".repeat(MAX)).is_some() && parse(&"a".repeat(MAX + 1)).is_none());
}

#[test]
fn a_messages_keywords_are_the_well_formed_ones() {
    let raw = b"solicitation: net.example:ADV,\r\n Net.Example:adv, 9bad, x y, org.example:ADV\r\nSolicitation: c.d:E\r\n\r\nSolicitation: body\r\n";
    assert_eq!(of_message(raw), ["net.example:ADV", "org.example:ADV", "c.d:E"]);
    assert!(of_message(b"Subject: x\r\n\r\nSolicitation: a\r\n").is_empty());
    let many = format!("Solicitation: {}\r\n\r\n", (0..5000).map(|i| format!("a.b:{i}")).collect::<Vec<_>>().join(","));
    assert!(parse(&of_message(many.as_bytes()).join(",")).is_some());
}

#[test]
fn matches_name_what_was_given() {
    let refused = list("net.example:ADV,org.example:X");
    assert_eq!(matched(&refused, &list("Net.Example:adv,c.d:E")), ["Net.Example:adv"]);
    assert!(matched(&refused, &list("net.example:ADV:ADLT")).is_empty() && matched(&[], &refused).is_empty());
}

#[test]
fn long_comments_are_folded() {
    assert_eq!(comment(&list("a:b,c:d")), "(SOLICIT=a:b,c:d)");
    let long = comment(&(0..140).map(|i| format!("a.b:{i:03}")).collect::<Vec<_>>());
    assert!(long.contains(",\r\n\t") && long.split("\r\n").all(|l| l.len() < 998));
}

#[test]
fn words_too_long_for_a_line_and_too_many_are_left_out() {
    let long = "a".repeat(MAX);
    assert_eq!(parse(&long).unwrap().len(), 1);
    assert_eq!(comment(&list(&long)), "(SOLICIT=)");
    assert_eq!(comment(&list(&format!("b,{},c", &long[..LINE + 1]))), "(SOLICIT=b,c)");
    let again = format!("Solicitation: a,{}b\r\n\r\n", "a,".repeat(MAX_READ));
    assert_eq!(of_message(again.as_bytes()), ["a"]);
}

#[test]
fn fuzzed() {
    use crate::fuzz;
    const WORDS: &[&[u8]] = &[b"Solicitation: ", b"net.example:ADV", b"a.b:C", b"a", b"B", b"9", b",", b", ", b":", b"\r\n ", b"\r\n", b"(", b")", b"\xc3\xa9", b"\0"];
    fuzz::run("solicit", 3000, |r| {
        let mut raw = b"Subject: x\r\nSolicitation: net.example:ADV,\r\n Net.Example:adv, 9bad, x y, org.example:ADV\r\nSolicitation: c.d:E\r\n\r\nhi\r\n".to_vec();
        if r.one_in(3) {
            raw = fuzz::mail(r);
        } else if r.one_in(5) {
            // All words there's room for, then some again and again.
            let few: Vec<String> = (0..r.below(400)).map(|i| format!("{}{}", (b'a' + (i % 26) as u8) as char, i / 26)).collect();
            let most = if fuzz::long() { 1 << (12 + r.below(9)) } else { 1 << 15 };
            raw = [b"Solicitation: ", few.join(",").as_bytes(), b",", &fuzz::repeated(r, b"a0,", WORDS, most)].concat();
        } else if r.one_in(5) {
            raw = format!("Solicitation: {}, b\r\n\r\n", "a".repeat(r.below(MAX + 10))).into_bytes();
        }
        fuzz::mutate(r, &mut raw, WORDS, &[]);
        let found = fuzz::bounded("of_message", raw.len(), 100, || of_message(&raw));
        if !found.is_empty() {
            assert_eq!(parse(&found.join(",")).as_ref(), Some(&found), "a list as SOLICIT= takes it");
        }
        let c = comment(&found);
        assert!(c.is_ascii() && c.bytes().filter(|b| *b == b'(').count() == 1 && c.ends_with(')'));
        // In the Received field as smtp/mod.rs writes it.
        for (i, l) in format!("Received: from a\r\n\t{c}\r\n\tid x").split("\r\n").enumerate() {
            assert!(l.len() <= 998 && !l.contains(['\r', '\n']) && (i == 0 || l.starts_with('\t')), "{l}");
        }
        assert_eq!(matched(&found, &found), found);
        assert!(!refusal(&found).contains(['\r', '\n']));
        let text = String::from_utf8_lossy(&raw);
        if let Some(l) = parse(&text) {
            assert!(l.join(",") == text && text.len() <= MAX);
        }
    });
}
