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
