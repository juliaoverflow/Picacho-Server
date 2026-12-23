use super::*;

fn opaque(s: &str) -> Option<String> {
    opaque_string(s).map(|p| p.to_string())
}

fn all(s: &str) -> Vec<String> {
    forms(s).iter().map(|p| p.to_string()).collect()
}

/// RFC 8265 4.3's examples.
#[test]
fn opaque_strings_are_as_rfc_8265_has_them() {
    for (given, prepared) in [
        ("correct horse battery staple", "correct horse battery staple"),
        ("Correct Horse Battery Staple", "Correct Horse Battery Staple"),
        ("πßå", "πßå"),
        ("Jack of ♦s", "Jack of ♦s"),
        ("foo\u{1680}bar", "foo bar"),
    ] {
        assert_eq!(opaque(given).as_deref(), Some(prepared));
    }
    assert_eq!(opaque(""), None);
    assert_eq!(opaque("my cat is a \tby"), None);
}

/// RFC 4013 3's examples.
#[test]
fn saslprep_is_as_rfc_4013_has_it() {
    for (given, prepared) in [("I\u{AD}X", "IX"), ("user", "user"), ("USER", "USER"), ("ª", "a"), ("Ⅸ", "IX")] {
        assert_eq!(saslprep(given).unwrap().as_str(), prepared);
    }
    assert!(saslprep("\u{7}").is_none());
    assert!(saslprep("\u{AD}\u{200B}").is_none(), "nothing left");
}

#[test]
fn a_password_is_tried_as_typed_first_and_each_form_once() {
    assert_eq!(all("pencil"), ["pencil"]);
    assert_eq!(all("été"), ["été"]);
    assert_eq!(all("e\u{301}te\u{301}"), ["e\u{301}te\u{301}", "été"]);
    assert_eq!(all("½ price"), ["½ price", "1\u{2044}2 price"]);
    assert_eq!(all("a\u{A0}½"), ["a\u{A0}½", "a ½", "a 1\u{2044}2"]);
    assert_eq!(all("pass\u{AD}word"), ["pass\u{AD}word", "password"]);
    assert_eq!(all("tab\there"), ["tab\there"]);
    assert_eq!(all(""), [""]);
}

#[test]
fn new_passwords_are_kept_prepared() {
    for (given, kept) in [("e\u{301}", "é"), ("ﬁsh", "ﬁsh"), ("pass\u{AD}word", "password"), ("tab\there", "tab\there"), ("\u{AD}", "\u{AD}"), ("", "")] {
        assert_eq!(prepared(given).as_str(), kept);
        assert_eq!(prepared(kept).as_str(), kept);
    }
}

/// Checks that look at the whole password for each character stay cheap.
#[test]
fn long_passwords_are_taken_as_typed() {
    let long = "٣".repeat(4 << 20);
    assert_eq!(forms(&long).len(), 1);
    assert_eq!(prepared(&long).len(), long.len());
}

/// RFC 8264 8's categories.
#[test]
fn characters_are_classed_in_the_rfcs_order() {
    for c in ['~', 'é', 'Σ', '漢', 'ǅ', 'Ⅳ', '①', '∞', '€', '«', '\u{3000}'] {
        assert_eq!(derived(c), Derived::Valid, "{c:?}");
    }
    for c in ['\0', '\t', '\u{85}', '\u{AD}', '\u{640}', '\u{1100}', '\u{2028}', '\u{202E}', '\u{FE0F}', '\u{E000}', '\u{FDD0}', '\u{FFFF}', '\u{378}', '\u{E0041}'] {
        assert_eq!(derived(c), Derived::Disallowed, "{c:?}");
    }
}

/// RFC 5892 Appendix A.
#[test]
fn some_characters_need_their_context() {
    for ok in ["col·lecció", "\u{375}α", "א\u{5F3}", "ア・イ", "نامه\u{200C}ای", "क\u{94D}\u{200D}ष", "٣٤", "۳۴"] {
        assert!(freeform(ok), "{ok:?}");
    }
    for bad in ["a·b", "\u{375}a", "a\u{5F3}", "a・b", "a\u{200C}b", "a\u{200D}b", "٣۴"] {
        assert!(!freeform(bad), "{bad:?}");
    }
}
