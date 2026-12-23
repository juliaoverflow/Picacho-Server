use super::super::proto::Parser;
use super::*;

fn target(s: &str) -> Option<Target> {
    parse_target(&Parser::new(s.as_bytes()).arg().ok()?)
}

#[test]
fn targets_are_read_as_the_app_writes_them() {
    assert_eq!(target("(NIL)"), Some(Target::default()));
    assert_eq!(target("(\"application/PDF\")").unwrap().to.as_deref(), Some("application/pdf"));
    let t = target("(\"text/plain\" (\"charset\" \"utf-8\" \"Unknown-Character-Replacement\" \"?\"))").unwrap();
    assert_eq!(t.params, [("charset".into(), "utf-8".into()), ("unknown-character-replacement".to_string(), "?".to_string())]);
    for bad in ["()", "NIL", "(text/plain)", "(\"text\")", "(\"text/*\")", "(\"a/b\" ())", "(\"a/b\" (\"x\"))", "(\"a/b\" (\"x\" \"1\" \"X\" \"2\"))", "(NIL NIL)"] {
        assert_eq!(target(bad), None, "{bad}");
    }
}

#[test]
fn items_and_types() {
    assert!(matches!(Item::parse("BINARY[1.2]<5.10>"), Ok(Item::Binary(p, Some((5, 10)), l)) if p == [1, 2] && l == "1.2"));
    assert!(matches!(Item::parse("binary.size[3]"), Ok(Item::Size(p, _)) if p == [3]));
    assert!(matches!(Item::parse("AvailableConversions[2]"), Ok(Item::Available(p, _)) if p == [2]));
    assert!(matches!(Item::parse("BODY[1.MIME]"), Ok(Item::Header(p, Spec::Mime, _)) if p == [1]));
    for bad in ["FLAGS", "BODY[TEXT]", "BODY[]", "BINARY.PEEK[1]", "BODYPARTSTRUCTURE", "BODYPARTSTRUCTURE.PEEK[1]", "AVAILABLECONVERSIONS[1]<0.1>", "AVAILABLECONVERSIONS.SIZE[1]"] {
        assert!(Item::parse(bad).is_err(), "{bad}");
    }
    assert!(type_matches("*", "text/plain") && type_matches("text/*", "text/plain") && type_matches("text/plain", "text/plain"));
    assert!(!type_matches("tex*", "text/plain") && !type_matches("text/*", "application/pdf"));
    assert!(valid_type("text/*", true) && !valid_type("*/plain", true) && !valid_type("a/b\"c", true));
}
