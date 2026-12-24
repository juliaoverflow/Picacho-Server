//! ihave (RFC 5463), editheader (RFC 5293), duplicate (RFC 7352),
//! mboxmetadata and servermetadata (RFC 5490).
use super::super::parse::parse;
use super::*;

const RAW: &[u8] = b"From: a@example.com\r\nSubject: Hi\r\nMessage-ID: <1@x>\r\n\r\nbody\r\n";

fn go_with(script: &str, seen: Option<SeenReader>) -> Outcome {
    let s = parse(script).unwrap_or_else(|e| panic!("{script}: {e}"));
    let annotation = |folder: Option<&str>, entry: &str| match (folder, entry) {
        (Some("INBOX"), "/private/vendor/x/away") => Ok(Some("on".to_string())),
        (None, "/shared/comment") => Ok(Some("Hello".to_string())),
        (None, "/shared/broken") => Err("no database".to_string()),
        _ => Ok(None),
    };
    let env = Env {
        headers: crate::sieve::deliver::headers(RAW),
        body_text: "body",
        raw: RAW,
        size: RAW.len() as u64,
        envelope_from: "a@example.com".into(),
        envelope_to: "b@example.org".into(),
        folders: vec!["INBOX".into()],
        special_uses: vec![],
        scripts: HashMap::new(),
        spamtest: 0,
        virustest: 0,
        now: jiff::Timestamp::now(),
        environment: HashMap::new(),
        initial_flags: vec![],
        mailbox_ids: vec![],
        address_book: None,
        calendar: None,
        annotation: Some(&annotation),
        seen,
        owner: "b@example.org".into(),
        convert: None,
        message_as_part: false,
    };
    run(&s, &env)
}

fn go(script: &str) -> Outcome {
    go_with(script, Some(&|_| Ok(false)))
}

fn discards(script: &str) -> bool {
    let o = go(script);
    assert!(o.errors.is_empty(), "{script}: {:?}", o.errors);
    o.actions == [Action::Discard]
}

fn head(e: &Option<Edit>) -> String {
    String::from_utf8(e.as_ref().unwrap().header.as_ref().unwrap().to_vec()).unwrap()
}

#[test]
fn ihave_turns_extensions_on_from_there() {
    let o = go("require \"ihave\"; if ihave \"fileinto\" { fileinto \"A\"; } fileinto \"B\";");
    assert!(o.errors.is_empty() && o.actions.len() == 2, "{:?}", o.errors);
    // Not before the test, and not where it wasn't evaluated.
    let o = go("require \"ihave\"; fileinto \"A\"; if ihave \"fileinto\" { stop; }");
    assert!(o.keep && o.actions.is_empty() && !o.errors.is_empty());
    let o = go("require \"ihave\"; if anyof (true, ihave \"fileinto\") { fileinto \"A\"; }");
    assert!(o.keep && !o.errors.is_empty());
    let o = go("require \"ihave\"; if not ihave [\"fileinto\", \"vnd.example.none\"] { fileinto \"A\"; }");
    assert!(o.keep && !o.errors.is_empty());
}

#[test]
fn ihave_guards_what_isnt_known_here() {
    assert!(discards("require \"ihave\"; if ihave \"vnd.example.none\" { vnd_command :tag \"x\"; if vnd_test 3 { stop; } } else { discard; }"));
    // It can't change how the script is read.
    assert!(discards("require \"ihave\"; if ihave \"variables\" { stop; } else { discard; }"));
    assert!(discards("require [\"ihave\", \"variables\"]; if ihave \"variables\" { discard; }"));
    for bad in [
        "if ihave \"fileinto\" { stop; }",
        "require \"ihave\"; fileinto \"A\";",
        "require \"ihave\"; if ihave \"fileinto\" { vnd_command; }",
        "require [\"ihave\", \"variables\"]; if ihave \"${x}\" { stop; }",
        "error \"x\";",
    ] {
        assert!(parse(bad).is_err(), "{bad}");
    }
}

#[test]
fn error_ends_in_a_keep() {
    let o = go("require \"ihave\"; discard; error \"Not today.\"; stop;");
    assert_eq!((o.keep, &o.errors[..], o.actions.len()), (true, &["Not today.".to_string()][..], 0));
}

#[test]
fn header_changes_show_in_tests_and_actions() {
    let o = go("require [\"editheader\", \"fileinto\"]; keep; addheader \"X-Hello\" \"World\";
        if header :contains \"X-Hello\" \"World\" { fileinto \"A\"; } deleteheader \"Subject\";
        if exists \"Subject\" { discard; } redirect \"c@example.net\";");
    assert!(o.errors.is_empty() && o.actions.len() == 3, "{:?}", o.actions);
    assert!(o.edited[0].is_none());
    assert_eq!(head(&o.edited[1]), "X-Hello: World\r\nFrom: a@example.com\r\nSubject: Hi\r\nMessage-ID: <1@x>\r\n");
    assert_eq!(head(&o.edited[2]), "X-Hello: World\r\nFrom: a@example.com\r\nMessage-ID: <1@x>\r\n");
}

#[test]
fn an_edited_message_is_still_the_same_one() {
    let o = go("require \"editheader\"; keep; addheader \"X-Flavor\" \"vanilla\"; keep;");
    assert_eq!(o.actions.len(), 1);
    // After an error, the keep has the original header.
    let o = go("require [\"editheader\", \"variables\"]; addheader \"X-A\" \"b\"; set \"n\" \"a b\"; addheader \"${n}\" \"c\";");
    assert!(o.keep && o.kept.is_none() && !o.errors.is_empty());
    let o = go("require \"editheader\"; deleteheader :matches \"Subject\" [\"no\", \"h*\"];");
    assert_eq!(head(&o.kept), "From: a@example.com\r\nMessage-ID: <1@x>\r\n");
    for bad in [
        "addheader \"X-A\" \"b\";",
        "require \"editheader\"; addheader \"X-A\";",
        "require \"editheader\"; addheader \"X A\" \"b\";",
        "require \"editheader\"; deleteheader :last \"X-A\";",
        "require \"editheader\"; deleteheader :index 0 \"X-A\";",
        "require \"editheader\"; deleteheader :regex \"X-A\" \"b\";",
    ] {
        assert!(parse(bad).is_err(), "{bad}");
    }
}

#[test]
fn duplicates_are_told_by_id_and_handle() {
    let known = super::super::stored::key(None, "<1@x>");
    let seen = |k: &str| Ok(k == known);
    let run = |s: &str| go_with(&format!("require [\"duplicate\", \"variables\"]; if {s} {{ discard; }}"), Some(&seen));
    for (test, want) in [
        ("duplicate", true),
        ("duplicate :header \"message-id\"", true),
        ("duplicate :uniqueid \"<1@x>\"", true),
        ("duplicate :handle \"h\"", false),
        ("duplicate :header \"X-None\"", false),
        ("duplicate :seconds 0", false),
    ] {
        assert_eq!(run(test).actions == [Action::Discard], want, "{test}");
    }
    let o = run("duplicate :seconds 999999999 :last");
    assert_eq!(o.seen, [Seen { key: known.clone(), seconds: MAX_SECONDS, last: true }]);
    assert!(run("duplicate :header \"X-None\"").seen.is_empty());
    // A script that fails notes nothing; asking twice gives one answer.
    assert!(go("require [\"duplicate\", \"ihave\"]; if duplicate { stop; } error \"x\";").seen.is_empty());
    assert_eq!(go("require \"duplicate\"; if anyof (duplicate, duplicate) { discard; }").seen.len(), 1);
    // Not on mail already stored (RFC 7352 §3.4).
    assert!(!go_with("require \"duplicate\"; if duplicate { discard; }", None).errors.is_empty());
    assert_eq!(go_with("require \"ihave\"; if not ihave \"duplicate\" { discard; }", None).actions, [Action::Discard]);
    assert!(parse("require \"duplicate\"; if duplicate :header \"a\" :uniqueid \"b\" { stop; }").is_err());
}

#[test]
fn annotations_are_compared() {
    let q = "require [\"mboxmetadata\", \"servermetadata\"]; if";
    for yes in [
        "metadata :is \"INBOX\" \"/private/vendor/x/away\" \"ON\"",
        "metadataexists \"INBOX\" [\"/private/vendor/x/away\"]",
        "servermetadata :contains \"/shared/comment\" [\"nope\", \"ell\"]",
        "servermetadataexists \"/shared/comment\"",
        "not metadata \"Other\" \"/private/vendor/x/away\" \"on\"",
        "not servermetadataexists [\"/shared/comment\", \"/shared/admin\"]",
    ] {
        assert!(discards(&format!("{q} {yes} {{ discard; }}")), "{yes}");
    }
    let o = go(&format!("{q} servermetadataexists \"/shared/broken\" {{ discard; }}"));
    assert!(o.keep && !o.errors.is_empty());
    assert!(parse("if metadata \"INBOX\" \"/shared/x\" \"y\" { stop; }").is_err());
}
