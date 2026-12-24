//! extracttext, replace and enclose (RFC 5703), convert (RFC 6558).
use super::super::parse::parse;
use super::*;
use crate::imap::transcode::convert_part;
use crate::mime;
use std::cell::Cell;

const MIXED: &str = "From: \"Boss\" <boss@example.org>\r\nTo: b@example.org\r\nSubject: Plans\r\nMessage-ID: <1@x>\r\nDate: Tue, 1 Jul 2025 10:00:00 +0200\r\nMIME-Version: 1.0\r\n\
Content-Type: multipart/mixed; boundary=\"b\"\r\n\r\npre\r\n--b\r\nContent-Type: text/plain; charset=iso-8859-1\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nCaf=E9 at noon\r\n\
--b\r\nContent-Type: application/exe; name=\"a.com\"\r\nContent-Disposition: attachment; filename=\"a.com\"\r\n\r\nMZ\r\n--b\r\nContent-Type: text/html\r\n\r\n<p>last</p>\r\n--b--\r\nafter\r\n";

fn go_on(raw: &str, script: &str) -> Outcome {
    let s = parse(script).unwrap_or_else(|e| panic!("{script}: {e}"));
    let body = crate::sieve::deliver::body_text(raw.as_bytes());
    let convert = |raw: &[u8], part: &mime::Part, want: &crate::imap::transcode::Target| convert_part(raw, part, want).ok();
    run(&s, &Env { convert: Some(&convert), ..env(raw, &body) })
}

fn env<'a>(raw: &'a str, body: &'a str) -> Env<'a> {
    Env {
        headers: crate::sieve::deliver::headers(raw.as_bytes()),
        body_text: body,
        raw: raw.as_bytes(),
        size: raw.len() as u64,
        envelope_from: "boss@example.org".into(),
        envelope_to: "b@example.org".into(),
        folders: vec!["INBOX".into()],
        special_uses: vec![],
        scripts: HashMap::new(),
        spamtest: 0,
        virustest: 0,
        now: jiff::Timestamp::from_second(1_750_000_000).unwrap(),
        environment: HashMap::new(),
        initial_flags: vec![],
        mailbox_ids: vec![],
        address_book: None,
        calendar: None,
        annotation: None,
        seen: None,
        owner: "bob@example.org".into(),
        convert: None,
        message_as_part: false,
    }
}

const ALL: &str = "require [\"mime\", \"foreverypart\", \"variables\", \"extracttext\", \"replace\", \"enclose\", \"convert\", \"fileinto\", \"imap4flags\", \"body\", \"editheader\", \"copy\", \"relational\", \"enotify\", \"vacation\"];\r\n";

fn go(script: &str) -> Outcome {
    let o = go_on(MIXED, &format!("{ALL}{script}"));
    assert!(o.errors.is_empty(), "{script}: {:?}", o.errors);
    o
}

fn made(raw: &str, e: &Option<Edit>) -> String {
    String::from_utf8(e.as_ref().map_or(raw.as_bytes().to_vec(), |e| e.apply(raw.as_bytes()).into_owned())).unwrap()
}

fn kept(script: &str) -> String {
    let o = go(script);
    assert!(o.keep);
    made(MIXED, &o.kept)
}

/// The types of a message's parts, depth first.
fn types(raw: &str) -> Vec<String> {
    body::mime_parts(raw.as_bytes()).unwrap().iter().map(|p| format!("{}/{}", p.ctype, p.csub)).collect()
}

#[test]
fn rfc_5703_example_1_replaces_executables() {
    let m = kept("foreverypart { if anyof (header :mime :contenttype :is \"Content-Type\" \"application/exe\",
        header :mime :param \"filename\" :matches [\"Content-Type\", \"Content-Disposition\"] \"*.com\") { replace \"Executable attachment removed by user filter\"; } }");
    let new = "Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 7bit\r\n\r\nExecutable attachment removed by user filter";
    let old = "Content-Type: application/exe; name=\"a.com\"\r\nContent-Disposition: attachment; filename=\"a.com\"\r\n\r\nMZ";
    assert_eq!(m, MIXED.replace(old, new));
}

#[test]
fn rfc_5703_example_2_encloses_with_a_warning() {
    let o = go("foreverypart { if header :mime :param \"filename\" :matches [\"Content-Type\", \"Content-Disposition\"] [\"*.com\", \"*.exe\"] {
        enclose :subject \"Warning\" text:\r\nWARNING! The enclosed message contains executable attachments.\r\n.\r\n; break; } }
        if header :is \"subject\" \"Warning\" { addflag \"$new\"; } if header :contains \"message-id\" \"1@x\" { addflag \"$old\"; }");
    let m = made(MIXED, &o.kept);
    assert_eq!(o.flags, ["$new"]);
    assert_eq!(types(&m)[..4], ["multipart/mixed", "text/plain", "message/rfc822", "multipart/mixed"]);
    let root = mime::parse(m.as_bytes());
    let inner = root.children[1].message.as_ref().unwrap();
    assert_eq!(&m[inner.start..inner.end], MIXED, "byte for byte");
    let h = |n: &str| String::from_utf8(root.header(m.as_bytes(), n).unwrap()).unwrap();
    assert_eq!((h("from").as_str(), h("subject").as_str(), h("date").as_str()), ("<bob@example.org>", "Warning", "Sun, 15 Jun 2025 15:06:40 +0000"));
    assert!(h("message-id").ends_with("@example.org>") && root.header(m.as_bytes(), "to").is_none());
}

#[test]
fn rfc_5703_example_3_extracts_text() {
    let o = go("if header :contains \"from\" \"boss@example.org\" { if header :matches \"Subject\" \"*\" { set \"subject\" \"${1}\"; }
        foreverypart { if header :mime :type :is \"Content-Type\" \"text\" { extracttext :first 100 \"msgcontent\"; break; } }
        if not header :contains \"subject\" \"FYI:\" { notify :message \"${subject}: ${msgcontent}\" \"mailto:b@example.org\"; } }");
    let [Action::Notify(n)] = &o.actions[..] else { panic!("{:?}", o.actions) };
    assert_eq!(n.message.as_deref(), Some("Plans: Café at noon"));
}

#[test]
fn text_is_extracted_as_its_modifiers_say() {
    let text = |raw: &str, how: &str| {
        let o = go_on(raw, &format!("{ALL}foreverypart {{ extracttext {how} \"T\"; fileinto \"=${{t}}\"; }}"));
        assert!(o.errors.is_empty(), "{:?}", o.errors);
        o.actions.iter().map(|a| if let Action::FileInto { folder, .. } = a { folder[1..].to_string() } else { panic!() }).collect::<Vec<_>>()
    };
    assert_eq!(text(MIXED, ""), ["Café at noon", "", "<p>last</p>"]);
    assert_eq!(text(MIXED, ":first 4 :upper"), ["CAFé", "", "<P>L"]);
    assert_eq!(text(MIXED, ":length :first 6"), ["6", "0"]);
    // A message without parts is the one part it has.
    let one = |ctype: &str, body: &str| text(&format!("Subject: x\r\n{ctype}\r\n\r\n{body}"), "");
    assert_eq!(one("X-A: b", "plain"), ["plain"]);
    assert_eq!(one("Content-Type: text/plain; charset=x-klingon", "nuqneH"), [""]);
    assert_eq!(one("Content-Type: text/plain\r\nContent-Transfer-Encoding: x-rot13", "uv"), [""]);
    assert_eq!(one("Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64", "/w=="), [""], "not UTF-8");
    assert_eq!(one("Content-Type: text/plain; charset=utf-7", "+AGE-"), [""]);
}

#[test]
fn variables_are_cut_between_characters() {
    let doubled = "set \"a\" \"é123456789\"; ".to_string() + &"set \"a\" \"${a}${a}\"; ".repeat(40);
    let o = go(&format!("{doubled} fileinto \"${{a}}\";"));
    let Action::FileInto { folder, .. } = &o.actions[0] else { panic!() };
    assert!(folder.len() <= MAX_VARIABLE && folder.len() > MAX_VARIABLE - 2, "{}", folder.len());
    // Nor does one string, or all variables together, take more.
    let o = go(&format!("{doubled} set \"b\" \"{}\"; fileinto \"{}\";", "${a}".repeat(20_000), "${a}".repeat(20_000)));
    let Action::FileInto { folder, .. } = &o.actions[0] else { panic!() };
    assert!(folder.len() <= MAX_EXPANDED + MAX_VARIABLE);
    let many: String = (0..300).map(|i| format!("set \"v{i}\" \"${{a}}\"; ")).collect();
    assert!(go(&format!("{doubled}{many}")).keep);
    let long = format!("Subject: x\r\n\r\n{}", "é".repeat(MAX_VARIABLE));
    let o = go_on(&long, &format!("{ALL}foreverypart {{ extracttext \"t\"; fileinto \"${{t}}\"; }}"));
    assert!(matches!(&o.actions[..], [Action::FileInto { folder, .. }] if folder.len() == MAX_VARIABLE), "{:?}", o.errors);
}

#[test]
fn a_message_replaced_whole_keeps_its_other_fields() {
    let m = kept("replace :subject \"Grüße\" :from \"\\\"R. Obot\\\" <r@example.org>, x@example.org\" \"Gone\";");
    assert_eq!(m, "From: \"R. Obot\" <r@example.org>,\r\n <x@example.org>\r\nOriginal-From: \"Boss\" <boss@example.org>\r\nTo: b@example.org\r\nSubject: =?utf-8?B?R3LDvMOfZQ==?=\r\nOriginal-Subject: Plans\r\n\
Message-ID: <1@x>\r\nDate: Tue, 1 Jul 2025 10:00:00 +0200\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 7bit\r\n\r\nGone\r\n");
    // editheader can't touch what was kept, or make it up.
    let m = kept("replace :subject \"New\" \"Gone\"; deleteheader \"Original-Subject\"; addheader \"Original-Subject\" \"Fake\"; addheader \"original-from\" \"Fake\"; deleteheader \"To\";");
    assert!(m.contains("Subject: New\r\nOriginal-Subject: Plans\r\n") && !m.contains("Fake") && !m.contains("To: "), "{m}");
    // A message with no such fields gets them.
    let o = go_on("X-A: b\r\n\r\nhi\r\n", "require \"replace\"; replace :subject \"S\" :from \"a@b.example\" \"é\";");
    assert_eq!(made("", &o.kept), "X-A: b\r\nSubject: S\r\nFrom: <a@b.example>\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\nw6k=\r\n");
}

#[test]
fn only_content_fields_come_from_a_mime_replacement() {
    let part = "replace :mime text:\r\nContent-Type: text/html; charset=utf-8\r\nX-Evil: 1\r\nSubject: other\r\nContent-Language: de\r\n\r\n<b>é</b>\r\n.\r\n;";
    let m = kept(part);
    assert!(m.contains("Subject: Plans\r\n") && !m.contains("X-Evil") && !m.contains("other") && !m.contains("multipart"), "{m}");
    assert!(m.ends_with("Content-Type: text/html; charset=utf-8\r\nContent-Language: de\r\nContent-Transfer-Encoding: 8bit\r\n\r\n<b>é</b>\r\n"), "{m}");
    let m = kept(&format!("foreverypart {{ {part} }}"));
    assert_eq!(types(&m), ["multipart/mixed", "text/html", "text/html", "text/html"]);
}

#[test]
fn text_cant_get_out_of_its_part_or_header() {
    let evil = "x\r\n--b\r\nContent-Type: text/evil\r\n\r\nhi\r\n--b--";
    for how in ["", ":mime"] {
        let head = if how.is_empty() { "" } else { "Content-Type: text/plain\r\n\r\n" };
        let m = kept(&format!("foreverypart {{ replace {how} \"{head}{evil}\"; }}"));
        assert_eq!(types(&m), ["multipart/mixed", "text/plain", "text/plain", "text/plain"], "{m}");
    }
    let o = go_on(MIXED, &format!("{ALL}foreverypart {{ replace :mime \"Content-Type: multipart/mixed; boundary=c\r\n\r\n--c\r\n\r\n{evil}\r\n--c--\"; }}"));
    assert!(o.keep && o.kept.is_none() && !o.errors.is_empty());
    let bad = "set \"v\" \"a\r\nX-Evil: 1\r\n\r\nbody\"; ";
    for s in ["replace :subject \"${v}\" \"t\";", "enclose :subject \"${v}\" \"t\";", "enclose :headers [\"${v}\", \"To\r\nX-Evil: 1\"] \"t\";"] {
        let m = kept(&format!("{bad}{s}"));
        assert!(!body::mime_parts(m.as_bytes()).unwrap()[0].headers(m.as_bytes()).iter().any(|(n, _)| n == "x-evil"), "{m}");
    }
    let o = go_on(MIXED, &format!("{ALL}{bad}replace :from \"\\\"${{v}}\\\" <a@b.example>\" \"t\";"));
    assert!(!made(MIXED, &o.kept).contains("\r\nX-Evil"));
    for from in ["nobody", "a@b.example\r\nX-Evil: 1", "Group: a@b.example;", "a@b.example, ", "<a b@c.example>", ""] {
        let o = go_on(MIXED, &format!("{ALL}set \"f\" \"{from}\"; replace :from \"${{f}}\" \"t\";"));
        assert!(!made(MIXED, &o.kept).contains("\r\nX-Evil"), "{from}");
        if !from.ends_with(", ") {
            assert!(o.kept.is_none() && !o.errors.is_empty(), "{from}");
        }
    }
}

#[test]
fn what_makes_no_sense_isnt_compiled() {
    for bad in [
        "replace :mime :subject \"s\" \"t\";",
        "replace :mime :from \"a@b.example\" \"t\";",
        "replace :from \"nobody\" \"t\";",
        "replace;",
        "replace \"a\" \"b\";",
        "replace :subject \"a\" :subject \"b\" \"t\";",
        "enclose :mime \"t\";",
        "enclose :headers 3 \"t\";",
        "extracttext \"v\";",
        "foreverypart { extracttext \"a b\"; }",
        "foreverypart { extracttext :first \"a\" \"v\"; }",
        "if true { extracttext \"v\"; }",
        "convert \"a/b\" \"c/d\";",
        "if convert \"a/b\" { stop; }",
    ] {
        assert!(parse(&format!("{ALL}{bad}")).is_err(), "{bad}");
    }
    for (without, script) in [
        ("replace", "replace \"t\";"),
        ("enclose", "enclose \"t\";"),
        ("convert", "convert \"a/b\" \"c/d\" [\"x=y\"];"),
        ("variables", "foreverypart { extracttext \"v\"; }"),
        ("extracttext", "foreverypart { extracttext \"v\"; }"),
    ] {
        assert!(parse(&format!("{}{script}", ALL.replace(&format!("\"{without}\", "), ""))).is_err(), "{without}");
    }
    parse(&format!("{ALL}foreverypart {{ if true {{ extracttext \"v\"; }} }}")).unwrap();
}

#[test]
fn tests_see_the_message_as_changed() {
    let o = go("if size :over 450 { addflag \"big\"; } if body :contains \"noon\" { addflag \"noon\"; }
        replace :subject \"New\" \"tiny words\";
        if size :over 450 { addflag \"stillbig\"; } if body :contains \"noon\" { addflag \"stillnoon\"; }
        if body :contains \"tiny\" { addflag \"tiny\"; } if body :raw :contains \"tiny words\" { addflag \"raw\"; }
        if header \"subject\" \"new\" { addflag \"subject\"; } if header \"original-subject\" \"plans\" { addflag \"original\"; }
        if header :mime :anychild :type \"content-type\" \"application\" { addflag \"stillexe\"; }
        foreverypart { addflag \"part\"; }");
    assert_eq!(o.flags, ["big", "noon", "original", "part", "raw", "subject", "tiny"]);
}

#[test]
fn each_action_has_the_message_of_its_time() {
    let o = go("fileinto \"A\"; replace \"one\"; fileinto \"A\"; addheader \"X-N\" \"2\"; fileinto \"A\"; fileinto \"B\"; replace \"three\"; keep; redirect :copy \"c@example.net\";");
    let got: Vec<String> = o.edited.iter().map(|e| made(MIXED, e)).collect();
    // A changed header doesn't make another message (RFC 5293 §7).
    assert_eq!(o.actions.len(), 5, "{:?}", o.actions);
    assert_eq!(got[0], MIXED);
    assert!(got[1].ends_with("\r\n\r\none\r\n") && !got[1].contains("X-N"));
    assert!(got[2].ends_with("\r\n\r\none\r\n") && got[2].starts_with("X-N: 2\r\n"));
    assert!(got[3].starts_with("X-N: 2\r\n") && got[3].ends_with("\r\n\r\nthree\r\n") && got[4] == got[3]);
    // After an error, the keep is of the message that came.
    let o = go_on(MIXED, &format!("{ALL}replace \"one\"; fileinto \"A\"; replace :from \"${{none}}\" \"two\";"));
    assert!(o.keep && o.kept.is_none() && o.errors.len() == 1 && made(MIXED, &o.edited[0]).ends_with("one\r\n"));
}

#[test]
fn what_is_sent_on_isnt_enclosed() {
    let o = go("addheader \"X-A\" \"b\"; enclose :headers [\"To\", \"Content-Type\", \"from\", \"To\"] \"Read this\"; addheader \"X-C\" \"d\"; replace \"all\"; enclose \"again\";
        redirect \"c@example.net\"; vacation \"away\"; notify \"mailto:b@example.org\"; fileinto \"A\";");
    let got: Vec<String> = o.edited.iter().map(|e| made(MIXED, e)).collect();
    assert_eq!(o.actions.len(), 4);
    assert!(got[..3].iter().all(|m| *m == format!("X-A: b\r\n{MIXED}")));
    assert_eq!(types(&got[3]), ["multipart/mixed", "text/plain", "message/rfc822", "text/plain"]);
    // `:headers` are copied, once, but for the MIME ones.
    let m = kept("enclose :headers [\"To\", \"Content-Type\", \"from\", \"To\"] \"Read this\";");
    assert!(m.starts_with("From: \"Boss\" <boss@example.org>\r\nDate: Sun, 15 Jun 2025 15:06:40 +0000\r\nMessage-ID: <"), "{m}");
    let head = &m[..m.find("\r\n\r\n").unwrap()];
    assert!(head.matches("To: ").count() == 1 && head.matches("Content-Type").count() == 1 && head.contains("Subject: Plans\r\n"));
}

#[test]
fn running_loops_keep_their_place() {
    // Each part is visited once, whatever is done to it.
    let count = |body: &str, raw: &str| {
        let o = go_on(raw, &format!("{ALL}foreverypart {{ set \"n\" \"${{n}}x\"; {body} }} fileinto \"${{n}}\";"));
        assert!(o.errors.is_empty(), "{:?}", o.errors);
        let Some(Action::FileInto { folder, .. }) = o.actions.last() else { panic!() };
        (folder.len(), made(raw, o.edited.last().unwrap()))
    };
    let two = "Content-Type: multipart/mixed; boundary=n\r\n\r\n--n\r\n\r\na\r\n--n\r\n\r\nb\r\n--n--";
    assert_eq!(count("", MIXED).0, 3);
    let (n, m) = count(&format!("replace :mime \"{two}\";"), MIXED);
    assert_eq!((n, types(&m).len()), (3, 10), "new children aren't entered");
    assert_eq!(count("enclose \"x\";", MIXED).0, 3);
    assert_eq!(count("enclose \"x\"; replace \"y\";", MIXED).0, 3);
    assert_eq!(count(&format!("replace :mime \"{two}\"; foreverypart {{ set \"n\" \"${{n}}x\"; }}"), MIXED).0, 9, "a loop started since goes into them");
    // The children of a multipart that's replaced are gone.
    let nested = format!("Content-Type: multipart/mixed; boundary=o\r\n\r\n--o\r\n{two}\r\n--o\r\n\r\nc\r\n--o--\r\n");
    assert_eq!(count("", &nested).0, 4);
    let (n, m) = count("if header :mime :type \"content-type\" \"multipart\" { replace \"gone\"; }", &nested);
    assert_eq!((n, types(&m).len()), (2, 3));
    // An outer loop doesn't enter what an inner one put in, either.
    let (n, m) = count(&format!("if header :mime :param \"boundary\" \"content-type\" \"n\" {{ foreverypart {{ replace :mime \"{}\"; }} }}", two.replace("boundary=n", "boundary=q").replace("--n", "--q")), &nested);
    assert_eq!(n, 4);
    assert_eq!(types(&m).len(), 9);
    assert!(count("foreverypart { enclose \"x\"; }", &nested).0 == 4);
    // The one part of a message without any.
    let (n, m) = count(&format!("replace :mime \"{two}\";"), "Subject: x\r\n\r\nhi\r\n");
    assert!(n == 1 && types(&m).len() == 3 && m.starts_with("Subject: x\r\n"), "{m}");
}

#[test]
fn a_message_in_a_message_keeps_its_own_fields() {
    let raw = "Subject: out\r\nContent-Type: message/rfc822\r\n\r\nSubject: in\r\nContent-Type: text/html\r\n\r\n<p>\r\n";
    let o = go_on(raw, &format!("{ALL}foreverypart {{ if header :mime :subtype \"content-type\" \"html\" {{ replace \"text\"; }} }}"));
    let m = made(raw, &o.kept);
    assert!(m.starts_with("Subject: out\r\nContent-Type: message/rfc822\r\n\r\nSubject: in\r\nMIME-Version: 1.0\r\nContent-Type: text/plain"), "{m}");
}

#[test]
fn hostile_messages_dont_break_it() {
    let deep: String = (0..60).map(|i| format!("Content-Type: multipart/mixed; boundary=\"b{i}\"\r\n\r\n--b{i}\r\n")).collect();
    let wide = format!("Content-Type: multipart/mixed; boundary=\"b\"\r\n\r\n{}", "--b\r\n\r\nx\r\n".repeat(2500));
    for raw in ["", "\r\n", "\r\n\r\n", "x", "Content-Type: multipart/mixed; boundary=\"\"\r\n\r\n--\r\n\r\n--\r\n", "Content-Type: message/rfc822\r\n\r\n", "Content-Type: multipart/mixed; boundary=b\r\n\r\n--b", "a\r\n b\r\n: c\r\n\r\nd", &deep, &wide] {
        for script in [
            "foreverypart { replace \"x\"; }",
            "foreverypart { enclose \"x\"; replace :mime \"Content-Type: multipart/mixed; boundary=z\r\n\r\n--z\r\n\r\n1\r\n--z--\"; foreverypart { enclose \"y\"; extracttext \"v\"; } }",
            "enclose \"x\"; foreverypart { convert \"text/plain\" \"text/plain\" \"charset=utf-8\"; foreverypart { replace \"q\"; } }",
            "addheader \"Content-Type\" \"multipart/mixed; boundary=b\"; foreverypart { extracttext \"v\"; replace \"x\"; if header :mime :anychild \"a\" \"b\" { stop; } }",
        ] {
            let script = parse(&format!("{ALL}{script}")).unwrap();
            for message_as_part in [false, true] {
                assert!(run(&script, &Env { message_as_part, ..env(raw, "") }).keep, "{raw}");
            }
        }
    }
}

#[test]
fn many_parts_are_all_replaced() {
    let raw = format!("Content-Type: multipart/mixed; boundary=b\r\n\r\n{}--b--\r\n", "--b\r\nContent-Type: application/exe\r\n\r\nMZ\r\n".repeat(400));
    let o = go_on(&raw, &format!("{ALL}foreverypart {{ if header :mime :subtype \"content-type\" \"exe\" {{ replace \"gone\"; }} }}"));
    assert!(o.errors.is_empty() && !made(&raw, &o.kept).contains("MZ"), "{:?}", o.errors);
}

#[test]
fn work_and_size_are_limited() {
    let o = go_on(MIXED, &format!("{ALL}{}", "replace \"x\"; ".repeat(513)));
    assert!(o.keep && o.kept.is_none() && o.errors[0].contains("512"), "{:?}", o.errors);
    // Header changes count over body changes.
    let o = go_on(MIXED, &format!("{ALL}{}", "replace \"x\"; addheader \"X-A\" \"b\"; addheader \"X-A\" \"b\"; addheader \"X-A\" \"b\"; ".repeat(30)));
    assert!(o.errors.first().is_some_and(|e| e.contains("header changes")), "{:?}", o.errors);
    let big = format!("Subject: x\r\n\r\n{}", "0123456789abcdef\r\n".repeat(25 << 20 >> 4));
    let o = go_on(&big, &format!("{ALL}enclose \"1\"; enclose \"2\"; enclose \"3\";"));
    assert!(o.kept.is_some() && o.errors.is_empty(), "nothing holds on to the first two");
    let o = go_on(&big, &format!("{ALL}enclose \"1\"; fileinto \"A\"; enclose \"2\"; fileinto \"B\"; enclose \"3\"; fileinto \"C\";"));
    assert!(o.kept.is_none() && o.errors.first().is_some_and(|e| e.contains("too large")), "{:?}", o.errors);
}

#[test]
fn a_script_out_of_time_leaves_the_message() {
    let go = |script: &str, started| run_on(&parse(&format!("{ALL}{script}")).unwrap(), &env(MIXED, ""), body::Clock::since(started));
    let long_ago = Instant::now().checked_sub(Duration::from_secs(60)).unwrap();
    for script in ["replace \"x\";", "enclose \"x\"; fileinto \"A\";", "discard;", "deleteheader \"to\" \"b@example.org\"; discard;", "if header :is \"to\" \"b@example.org\" { discard; }"] {
        let o = go(script, long_ago);
        assert!(o.keep && o.kept.is_none() && o.actions.is_empty() && o.errors == ["script ran too long"], "{script}: {:?}", o.errors);
        assert!(go(script, Instant::now()).errors.is_empty(), "{script}");
    }
}

#[test]
fn over_any_limit_the_message_stays_as_it_came() {
    let flat = format!("Subject: x\r\n\r\n{}", "x".repeat(30 << 20));
    let fields = |n: usize| "X-A: b\r\n".repeat(n);
    let part_fields = format!("Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n{}\r\nx\r\n--b--\r\n", fields(100_001));
    let deep: String = (0..12).map(|i| format!("Content-Type: multipart/mixed; boundary=\"b{i}\"\r\n\r\n--b{i}\r\n")).collect();
    let changed = "replace \"changed\"; fileinto :copy \"A\"; ";
    for (raw, script, why) in [
        (MIXED, format!("{changed}{}", "replace \"x\"; ".repeat(512)), "more than 512 changes"),
        (MIXED, format!("{changed}{}", "addheader \"X-A\" \"b\"; ".repeat(65)), "more than 64 header changes"),
        (MIXED, format!("{changed}{}", (0..64).map(|i| format!("fileinto \"{i}\"; ")).collect::<String>()), "too many actions"),
        (&deep, format!("addheader \"X-A\" \"b\"; {}stop;{}", "foreverypart { ".repeat(9), "}".repeat(9)), "nested too deeply"),
        (MIXED, format!("{changed}{}", "if false { stop; } ".repeat(50_001)), "ran too long"),
        (&flat, "enclose \"x\"; ".repeat(40), "too large"),
        (&flat, "enclose \"x\"; fileinto \"B\"; ".repeat(3), "too large"),
        (&format!("{}\r\nhi", fields(100_001)), changed.into(), "header fields"),
        (&part_fields, changed.into(), "header fields"),
    ] {
        let o = go_on(raw, &format!("{ALL}{script}"));
        assert!(o.errors.len() == 1 && o.errors[0].contains(why), "{why}: {:?}", o.errors);
        assert!(o.keep && o.kept.is_none(), "{why}");
    }
    // Just within, it's as any other.
    assert!(go_on(&format!("{}\r\nhi", fields(99_000)), &format!("{ALL}{changed}")).errors.is_empty());
}

#[test]
fn hostile_messages_are_done_with_soon() {
    let parts = |n: usize, each: &str| format!("Content-Type: multipart/mixed; boundary=b\r\n\r\n{}--b--\r\n", format!("--b\r\n{each}\r\n").repeat(n));
    let deep: String = (0..30).map(|i| format!("Content-Type: multipart/mixed; boundary=\"b{i}\"\r\n\r\n--b{i}\r\n")).collect();
    let list: String = (0..500).map(|i| format!("\"a{i}@b.example\",")).collect();
    for (what, raw, script) in [
        ("fields in each part", parts(450, &format!("{}\r\nx", "Subject: =?utf-8?Q?a?=\r\n".repeat(100))), "foreverypart { replace \"x\"; if header :mime :anychild \"subject\" \"zq\" { stop; } }".to_string()),
        ("short lines, deep", format!("{deep}\r\n{}", "--\r\n".repeat(50_000)), "enclose \"x\"; ".repeat(100)),
        ("many senders", format!("From: {}\r\n\r\nhi", "a@b.c, ".repeat(5_000)), format!("if address :is \"from\" [{}] {{ discard; }}", list.trim_end_matches(','))),
        ("wildcards", format!("Subject: x\r\n\r\n{}", "a".repeat(300_000)), "if body :matches \"*b*\" { discard; } if body :matches \"*a*a*a*b\" { discard; }".into()),
        ("fields to delete", format!("{}\r\nhi", "X-A: b\r\n".repeat(80_000)), "deleteheader \"x-a\";".into()),
        ("fields without end", format!("{}\r\nhi", "a:\r\n".repeat(120_000)), "discard;".into()),
    ] {
        let started = Instant::now();
        let o = go_on(&raw, &format!("{ALL}{script}"));
        assert!(o.keep, "{what}");
        assert!(started.elapsed() < Duration::from_secs(30), "{what}: {:?} {:?}", started.elapsed(), o.errors);
    }
}

#[test]
fn long_patterns_match_without_running_out_of_stack() {
    let long = "a?\\\\".repeat(10_000);
    let o = go_on(&format!("Subject: {}\r\n\r\n", "ab\\".repeat(10_000)), &format!("{ALL}if header :matches \"subject\" \"{}\" {{ fileinto \"${{1}}${{2}}\"; }}", long.replace('\\', "\\\\")));
    assert!(matches!(&o.actions[..], [Action::FileInto { folder, .. }] if folder == "bb"), "{:?} {:?}", o.actions, o.errors);
}

#[test]
fn messages_cut_short_keep_their_parts_apart() {
    let types_of = |raw: &str, script: &str| types(&made(raw, &go_on(raw, &format!("{ALL}{script}")).kept));
    let each = "foreverypart { replace \"x\"; }";
    // An empty part has no line break before the next delimiter, one at the
    // end none after its own, and a digest's messages may have no header.
    assert_eq!(types_of("Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n--b\r\n\r\nhi\r\n--b--\r\n", each), ["multipart/mixed", "text/plain", "text/plain"]);
    assert_eq!(types_of("Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n\r\nhi\r\n--b", each), ["multipart/mixed", "text/plain", "text/plain"]);
    let digest = "Content-Type: multipart/digest; boundary=b\r\n\r\n--b\r\n\r\n--b--\r\n";
    let inner = "foreverypart { if header :mime :subtype \"content-type\" \"plain\" { replace \"x\"; } }";
    assert_eq!(types_of(digest, inner), ["multipart/digest", "message/rfc822", "text/plain"]);
    assert_eq!(types_of(digest, "foreverypart { replace :mime \"\r\nno type\"; break; }"), ["multipart/digest", "text/plain"]);
}

#[test]
fn stray_lines_stay_out_of_new_headers() {
    let part = |entity: &str| kept(&format!("foreverypart {{ replace :mime \"{entity}\"; }}"));
    let m = part("Content-Type: text/html;\r\n--b\r\nX-Evil: 1\r\n\r\n<b>");
    assert!(types(&m) == ["multipart/mixed", "text/html", "text/html", "text/html"] && !m.contains("X-Evil"), "{m}");
    // One that starts with a space isn't more of the field before it.
    let m = kept("replace :mime \" Content-Type: text/html\r\n\r\n<b>\";");
    assert_eq!(types(&m), ["text/html"], "{m}");
    let raw = " Subject: x\r\nstray\r\nTo: a@b.example\r\n\r\nhi\r\n";
    let m = made(raw, &go_on(raw, &format!("{ALL}enclose :headers [\"\", \"To\"] \"t\";")).kept);
    assert!(m.contains("\r\nSubject: x\r\nTo: a@b.example\r\n"), "{m}");
    let m = made(raw, &go_on(raw, &format!("{ALL}addheader \"X-A\" \"b\";")).kept);
    assert!(m.starts_with("X-A: b\r\nSubject: x\r\n"), "{m}");
}

#[test]
fn far_away_vacations_are_cut_short() {
    let o = go("vacation :days 9223372036854775807 \"x\"; vacation :seconds 18446744073709551615 \"y\";");
    assert!(o.actions.iter().all(|a| matches!(a, Action::Vacation(v) if v.seconds == 365 * 86400)), "{:?}", o.actions);
}

const TEXTS: &str = "Subject: t\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"b\"\r\n\r\n--b\r\nContent-Type: text/plain; charset=iso-8859-1; name=\"a.txt\"\r\nContent-Transfer-Encoding: 8bit\r\nContent-ID: <1>\r\n\r\none\r\n--b\r\nContent-Type: text/plain; charset=utf-8\r\n\r\ntwo é\r\n--b--\r\n";

#[test]
fn convert_changes_all_matching_parts_or_none() {
    let to = |charset: &str| format!("\"text/plain\" \"text/plain\" [\"charset={charset}\"]");
    let o = go_on(TEXTS, &format!("{ALL}if convert {} {{ addflag \"ok\"; }}", to("iso-8859-15")));
    let m = made(TEXTS, &o.kept);
    assert_eq!(o.flags, ["ok"]);
    let part = "Content-ID: <1>\r\nContent-Type: text/plain;\r\n charset=\"iso-8859-15\";\r\n name=\"a.txt\"\r\nContent-Transfer-Encoding: base64\r\n\r\nb25l\r\n\r\n--b\r\nContent-Type: text/plain;\r\n charset=\"iso-8859-15\"\r\nContent-Transfer-Encoding: base64\r\n\r\ndHdvIOk=\r\n";
    assert!(m.contains(part), "{m}");
    // The second part doesn't fit US-ASCII: the first stays too.
    let o = go_on(TEXTS, &format!("{ALL}if convert {} {{ addflag \"ok\"; }} convert {}; fileinto \"A\";", to("us-ascii"), to("us-ascii")));
    assert!(o.flags.is_empty() && o.errors.is_empty() && o.edited == [None]);
    // In a loop, only the part it's on.
    let o = go_on(TEXTS, &format!("{ALL}foreverypart {{ if convert {} {{ addflag \"ok\"; }} else {{ addflag \"no\"; }} }}", to("us-ascii")));
    let m = made(TEXTS, &o.kept);
    assert_eq!(o.flags, ["no", "ok"]);
    assert!(m.contains("charset=\"us-ascii\"") && m.contains("two é"), "{m}");
}

#[test]
fn convert_as_rfc_6558_has_it() {
    let flags = |script: &str| go_on(TEXTS, &format!("{ALL}{script}")).flags;
    // §2.2: false only where a conversion failed.
    assert_eq!(flags("if convert \"image/tiff\" \"image/jpeg\" [\"pix-x=320\", \"pix-y=240\"] { addflag \"none\"; }"), ["none"]);
    for failing in ["\"text/plain\" \"image/jpeg\" [\"pix-x=320\"]", "\"text/plain\" \"text/plain\" [\"charset=x-none\"]", "\"text/plain\" \"text/plain\" [\"charset\"]", "\"multipart/mixed\" \"text/plain\" [\"charset=utf-8\"]"] {
        assert_eq!(flags(&format!("if not convert {failing} {{ addflag \"failed\"; }}")), ["failed"], "{failing}");
    }
    // §3.4: each fileinto has the conversions before it, and tests see them.
    let o = go_on(TEXTS, &format!("{ALL}convert \"text/plain\" \"text/plain\" [\"charset=iso-8859-1\"]; fileinto \"A\"; convert \"text/plain\" \"text/plain\" [\"charset=utf-8\"]; fileinto \"A\";
        if header :mime :anychild :param \"charset\" \"content-type\" \"iso-8859-1\" {{ discard; }}"));
    assert_eq!(o.actions.len(), 2);
    assert!(made(TEXTS, &o.edited[0]).contains("\"iso-8859-1\"") && made(TEXTS, &o.edited[1]).contains("\"utf-8\""));
}

#[test]
fn converted_documents_are_named_for_their_new_type() {
    use base64::Engine;
    use std::io::Write;
    let mut z = zip::ZipWriter::new(std::io::Cursor::new(vec![]));
    z.start_file("QuickLook/Preview.pdf", zip::write::SimpleFileOptions::default()).unwrap();
    z.write_all(b"%PDF-1.7 plan").unwrap();
    let b64 = base64::engine::general_purpose::STANDARD.encode(z.finish().unwrap().into_inner());
    let raw = format!("Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: application/octet-stream; name=\"Plan \\\"1\\\".pages\"\r\nContent-Disposition: attachment;\r\n filename*=utf-8''Pl%C3%A4ne%0D%0AX-Evil%3A%201.pages; size=9\r\nContent-Transfer-Encoding: base64\r\n\r\n{b64}\r\n--b--\r\n");
    let o = go_on(&raw, "require \"convert\"; convert \"application/vnd.apple.pages\" \"application/pdf\" \"\";");
    let m = made(&raw, &o.kept);
    let want = "Content-Type: application/pdf;\r\n name=\"Plan \\\"1\\\".pdf\"\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: attachment;\r\n filename*=utf-8''Pl%C3%A4neX-Evil%3A%201.pdf\r\n\r\nJVBERi0xLjcgcGxhbg==\r\n";
    assert!(m.contains(want), "{m}");
}

#[test]
fn pictures_are_converted_and_made_smaller() {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD;
    let mut tiff = std::io::Cursor::new(vec![]);
    image::DynamicImage::from(image::RgbImage::new(640, 480)).write_to(&mut tiff, image::ImageFormat::Tiff).unwrap();
    let lines = b64.encode(tiff.into_inner()).as_bytes().chunks(76).map(|l| String::from_utf8_lossy(l).into_owned()).collect::<Vec<_>>().join("\r\n");
    let raw = format!("Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: image/tiff; name=scan.tiff\r\nContent-Transfer-Encoding: base64\r\n\r\n{lines}\r\n--b--\r\n");
    // RFC 6558 §3.1.
    let o = go_on(&raw, "require \"convert\"; convert \"image/tiff\" \"image/jpeg\" [\"pix-x=320\",\"pix-y=240\"];");
    let m = made(&raw, &o.kept);
    let (head, body) = m.split_once("name=\"scan.jpg\"").unwrap_or_else(|| panic!("{}", &m[..300]));
    assert!(head.contains("Content-Type: image/jpeg") && !m.contains("tiff"));
    let body: String = body.split_once("\r\n\r\n").unwrap().1.split("\r\n--b").next().unwrap().split_whitespace().collect();
    let made = image::load_from_memory_with_format(&b64.decode(body).unwrap(), image::ImageFormat::Jpeg).unwrap();
    assert_eq!((made.width(), made.height()), (320, 240));
}

#[test]
fn conversions_are_limited() {
    let runs = Cell::new(0);
    let convert = |raw: &[u8], part: &mime::Part, want: &crate::imap::transcode::Target| {
        runs.set(runs.get() + 1);
        convert_part(raw, part, want).ok()
    };
    let s = parse(&format!("{ALL}foreverypart {{ {} }} addflag \"end\";", "convert \"text/plain\" \"text/plain\" \"charset=utf-8\"; ".repeat(20))).unwrap();
    let o = run(&s, &Env { convert: Some(&convert), ..env(TEXTS, "") });
    assert!(o.errors.is_empty() && o.flags == ["end"] && runs.get() == 16, "{:?} {}", o.errors, runs.get());
    // Where nothing converts, that's a conversion that failed.
    let s = parse("require [\"convert\", \"imap4flags\"]; if not convert \"text/plain\" \"text/plain\" \"charset=utf-8\" { addflag \"no\"; }").unwrap();
    assert_eq!(run(&s, &env(TEXTS, "")).flags, ["no"]);
}

#[test]
fn scripts_cant_set_the_servers_keywords_on_waking() {
    let o = go_on(MIXED, "require [\"snooze\", \"imap4flags\"]; snooze :addflags [\"$istrusted\", \"$new\"] :removeflags \"$CanUnsubscribe\" \"12:00\";");
    assert!(matches!(&o.actions[..], [Action::Snooze(s)] if s.add == ["$new"] && s.remove.is_empty()), "{:?}", o.actions);
}

#[test]
fn foreverypart_starts_with_the_message_where_its_set_to() {
    let with = |raw: &str, script: &str| run(&parse(&format!("{ALL}{script}")).unwrap(), &Env { message_as_part: true, ..env(raw, "") });
    let seen = |o: &Outcome| match o.actions.last() {
        Some(Action::FileInto { folder, .. }) => folder.clone(),
        _ => panic!("{:?} {:?}", o.actions, o.errors),
    };
    let nested = "X-T: a\r\nContent-Type: multipart/mixed; boundary=o\r\n\r\n--o\r\nX-T: b\r\nContent-Type: multipart/mixed; boundary=n\r\n\r\n--n\r\nX-T: c\r\n\r\n1\r\n--n\r\nX-T: d\r\n\r\n2\r\n--n--\r\n--o\r\nX-T: e\r\n\r\n3\r\n--o--\r\n";
    // Dovecot's order, in one loop and in two (its foreverypart.svtest).
    let add = "if header :mime :matches \"X-T\" \"*\" { set \"n\" \"${n}${1}\"; }";
    assert_eq!(seen(&with(nested, &format!("foreverypart {{ {add} }} fileinto \"${{n}}\";"))), "abcde");
    assert_eq!(seen(&with(nested, &format!("foreverypart {{ {add} foreverypart {{ {add} }} }} fileinto \"${{n}}\";"))), "abcdebcdcde");
    assert_eq!(seen(&go_on(nested, &format!("{ALL}foreverypart {{ {add} }} fileinto \"${{n}}\";"))), "bcde");
    // Without parts, it's visited once either way.
    assert_eq!(seen(&with("X-T: a\r\n\r\nhi\r\n", &format!("foreverypart {{ {add} }} fileinto \"${{n}}\";"))), "a");
    // Replaced whole, there are no parts to go on to; enclosed, there are.
    let o = with(nested, "foreverypart { set \"n\" \"${n}x\"; replace \"gone\"; } fileinto \"${n}\";");
    assert_eq!((seen(&o).as_str(), types(&made(nested, &o.edited[0])).len()), ("x", 1));
    let o = with(nested, &format!("foreverypart {{ if header :mime \"X-T\" \"a\" {{ enclose \"look\"; }} {add} }} fileinto \"${{n}}\";"));
    assert_eq!(seen(&o), "abcde");
    // The message has no text of its own to take.
    let o = with(nested, "foreverypart { extracttext \"t\"; set \"n\" \"${n}[${t}]\"; } fileinto \"${n}\";");
    assert_eq!(seen(&o), "[][][1][2][3]");
}

/// Fuzzing. No message has an X-Evil field; scripts try to make one.
mod fuzzed {
    use super::*;
    use crate::fuzz::{self, Rng};
    use crate::imap::transcode::Converted;
    use crate::sieve::compose::{self, Cover, Entity, Renamed};

    const TEXTS: &[&str] = &[
        "x", "", "Grüße", "two words", "a\r\nX-Evil: 1", "a\r\n\r\nX-Evil: 1", "a\nX-Evil: 1", "a\rX-Evil: 1", "\r\nX-Evil: 1\r\n", "x\r\n--b\r\nX-Evil: 1\r\n\r\ny\r\n--b--", "--", "--bb--\r\n", "a\u{85}X-Evil: 1\u{2028}X-Evil: 1", "\0", "=?utf-8?Q?=0D=0AX-Evil:_1?=",
        "${a}", "${t}", "${1}\r\n${t}", "${a}${a}${a}", "=?utf-8?Q?a", "\\*?", ".\r\n..", "\u{feff}", " lead", "\"", "From x",
    ];
    const ENTITIES: &[&str] = &[
        "Content-Type: text/html; charset=utf-8\r\n\r\n<b>é</b>", " Content-Type: text/html\r\n\r\nx", "\tContent-Type: text/html\r\n\r\nx", "Content-Type: multipart/mixed; boundary=z\r\n\r\n--z\r\n\r\n1\r\n--z\r\nContent-Type: text/html\r\n\r\n2\r\n--z--", "Content-Type: text/plain;\r\n--b\r\nX-Evil: 1\r\n\r\nx",
        "Content-Type: text/plain\r\nno colon\r\nX-Evil: 1\r\n\r\nx", "X-Evil: 1\r\n\r\n", "nothing", "\r\nbody", "Content-Type: message/rfc822\r\n\r\nSubject: in\r\n\r\nx", "Content-Transfer-Encoding: base64\r\n\r\nLS1i", "Content-Transfer-Encoding: x\r\n\r\n--b", "Content-Type: a/b\r\nContent-Type: c/d\r\n\r\n", "Content-X:\r\n X-Evil: 1\r\n\r\n${t}",
    ];
    const FROMS: &[&str] = &["a@b.example", "\"R. Obot\" <r@example.org>, x@example.org", "é <a@b.example>", "\"a\r\nX-Evil: 1\" <a@b.example>", "a@b.example\r\nX-Evil: 1", "Group: a@b.example;", "${a}", "<a@(\\", "=?utf-8?Q?=0D=0AX-Evil:_1?= <a@b.example>", "a@b.example (x\r\nX-Evil: 1)"];

    fn text(r: &mut Rng) -> String {
        match r.below(12) {
            0 => "w".repeat(r.size(9000)),
            1 => "é".repeat(r.size(5000)),
            2 => r.pick(ENTITIES).into(),
            _ => (0..1 + r.below(2)).map(|_| r.pick(TEXTS)).collect(),
        }
    }

    fn quoted(s: &str) -> String {
        format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
    }

    fn test(r: &mut Rng, depth: usize) -> String {
        let key = quoted(&text(r));
        let how = r.pick(&["", ":is", ":contains", ":matches", ":regex", ":count \"gt\" :comparator \"i;ascii-numeric\"", ":value \"lt\" :comparator \"i;octet\""]);
        let part = r.pick(&["", ":mime", ":mime :anychild", ":mime :type", ":mime :anychild :param \"name\"", ":mime :contenttype"]);
        let field = r.pick(&["subject", "content-type", "x-a", "from", "content-disposition"]);
        match r.below(12) {
            0 | 1 if depth < 3 => format!("{}({}, {})", r.pick(&["allof", "anyof"]), test(r, depth + 1), test(r, depth + 1)),
            2 if depth < 3 => format!("not {}", test(r, depth + 1)),
            3 => format!("header {part} {how} {} {key}", quoted(field)),
            4 => format!("header {part} :matches {} [\"*\", {key}]", quoted(field)),
            5 => format!("address {part} {how} {} {key}", r.pick(&["\"from\"", "[\"to\", \"x-a\"]"])),
            6 => format!("body {} {} {key}", r.pick(&["", ":raw", ":text"]), how),
            7 => format!("size :{} {}", r.pick(&["over", "under"]), r.below(2000)),
            8 => format!("exists {part} {}", quoted(field)),
            9 => format!("convert {}", conversion(r)),
            10 => format!("string {how} \"${{n}}\" {key}"),
            _ => "true".into(),
        }
    }

    fn conversion(r: &mut Rng) -> String {
        let from = r.pick(&["text/plain", "text/html", "image/png", "application/exe"]);
        let to = r.pick(&["text/plain", "text/plain", "image/jpeg"]);
        let how = r.pick(&["charset=utf-8", "charset=us-ascii", "charset=iso-8859-1\", \"unknown-character-replacement=?", "charset", "charset= utf-8\r\nX-Evil: 1", "charset=iso-2022-jp", "pix-x=3", ""]);
        format!("\"{from}\" \"{to}\" [\"{how}\"]")
    }

    fn block(r: &mut Rng, depth: usize, looped: bool) -> String {
        let mut out = String::new();
        for _ in 0..1 + r.below(4) {
            let t = quoted(&text(r));
            let c = match r.below(18) {
                0 | 1 if depth < 4 => format!("foreverypart {} {{ {} }}", r.pick(&["", ":name \"o\""]), block(r, depth + 1, true)),
                2 if depth < 4 => format!("if {} {{ {} }} else {{ {} }}", test(r, 0), block(r, depth + 1, looped), block(r, depth + 1, looped)),
                3 | 4 => format!("replace {t};"),
                5 => format!("replace :subject {} :from {} {t};", quoted(&text(r)), quoted(r.pick(FROMS))),
                6 | 7 => format!("replace :mime {};", if r.one_in(5) { quoted(&String::from_utf8_lossy(&fuzz::mail(r))) } else { quoted(r.pick(ENTITIES)) }),
                8 => format!("enclose {t};"),
                9 => format!("enclose :subject {} :headers [\"To\", {}, \"content-type\", \"From\", \"subject\"] {t};", quoted(&text(r)), quoted(&text(r))),
                10 | 11 if looped => format!("extracttext {} \"{}\";", r.pick(&["", ":first 5", ":upper :encodeurl", ":length", ":quotewildcard :lowerfirst"]), r.pick(&["a", "t", "1a"])),
                12 => format!("convert {};", conversion(r)),
                13 => format!("addheader {} \"{}\" {t};", r.pick(&["", ":last"]), r.pick(&["X-A", "Content-Type", "Subject", "${a}", "MIME-Version"])),
                14 => format!("deleteheader {} \"{}\" {};", r.pick(&["", ":index 1", ":index 2 :last"]), r.pick(&["X-A", "Content-Type", "Subject", "To", "MIME-Version"]), if r.one_in(2) { format!(":matches {t}") } else { String::new() }),
                15 => format!("set \"{}\" {t};", r.pick(&["a", "n", "t"])),
                16 => format!("{};", r.pick(&["fileinto \"A\"", "keep", "redirect :copy \"c@example.net\"", "stop", "vacation :days 9223372036854775807 \"x\"", "notify \"mailto:b@example.org\""])),
                _ if looped => format!("break{};", r.pick(&["", "", " :name \"o\""])),
                _ => "keep;".into(),
            };
            out.push_str(&c);
            out.push(' ');
        }
        out
    }

    fn is_evil(m: &[u8]) -> bool {
        mime::parse(m).fields.iter().any(|f| f.name.eq_ignore_ascii_case("x-evil")) || crate::sieve::deliver::headers(m).iter().any(|(n, _)| n == "x-evil")
    }

    #[test]
    fn scripts() {
        fuzz::run("sieve", 600, |r| {
            // As mail comes in: its lines end in CRLF.
            let raw = crate::util::normalize_crlf(&fuzz::mail(r));
            let mut source = format!("{ALL}{}", block(r, 0, false));
            if r.one_in(10) {
                let mut b = source.into_bytes();
                fuzz::mutate(r, &mut b, &[b"\"", b"{", b"}", b";", b"[", b"text:\r\n", b"\r\n.\r\n", b":", b"/*", b"*/", b"#", b"9999999999G"], &[MIXED.as_bytes()]);
                source = String::from_utf8_lossy(&b).into_owned();
            }
            let Ok(script) = parse(&source) else { return };
            let text = crate::sieve::deliver::body_text(&raw);
            let convert = |raw: &[u8], part: &mime::Part, want: &crate::imap::transcode::Target| convert_part(raw, part, want).ok();
            let e = Env { headers: crate::sieve::deliver::headers(&raw), raw: &raw, size: raw.len() as u64, convert: Some(&convert), message_as_part: r.one_in(2), ..env("", &text) };
            let o = run(&script, &e);
            assert_eq!(o.actions.len(), o.edited.len());
            if !o.errors.is_empty() {
                assert!(o.keep && o.kept.is_none(), "{:?}", o.errors);
            }
            for edit in o.edited.iter().chain([&o.kept]).flatten() {
                let m = edit.apply(&raw);
                assert!(!is_evil(&m), "{source}\n---\n{}", String::from_utf8_lossy(&m));
                let _ = mime::summarize(&m);
            }
        });
    }

    /// The parts, each as its type, header and what's in it.
    fn seen(raw: &[u8], parts: &[body::MimePart]) -> Vec<(String, Vec<u8>, Vec<u8>)> {
        parts.iter().map(|p| (format!("{}/{}", p.ctype, p.csub), p.part.header_bytes(raw).trim_ascii_end().to_vec(), if p.part.is_multipart() || p.end > 0 && p.part.csub == "rfc822" { vec![] } else { p.part.body_bytes(raw).to_vec() })).collect()
    }

    /// Checks that `made` is `raw` with the part at `at` changed and no other.
    fn only_changed(raw: &[u8], made: &[u8], at: usize, inside: usize) -> body::MimePart {
        let (old, mut new) = (body::mime_parts(raw).unwrap(), body::mime_parts(made).unwrap());
        let show = || format!("part {at}\n{}\n--- became\n{}", String::from_utf8_lossy(raw), String::from_utf8_lossy(made));
        assert_eq!(new.len(), old.len() - (old[at].end - at) + inside, "{}", show());
        let (a, b) = (seen(raw, &old), seen(made, &new));
        for i in 0..at {
            assert!(a[i].0 == b[i].0 && a[i].1 == b[i].1, "{i} before {}", show());
        }
        for (x, y) in a[old[at].end..].iter().zip(&b[at + inside..]) {
            // The end of what isn't closed may have got a line break.
            assert!(x.0 == y.0 && x.1 == y.1 && (x.2 == y.2 || [&x.2[..], b"\r\n"].concat() == y.2), "after {}", show());
        }
        new.swap_remove(at)
    }

    #[test]
    fn bodies() {
        fuzz::run("bodies", 1500, |r| {
            let raw = crate::util::normalize_crlf(&fuzz::mail(r));
            let parts = body::mime_parts(&raw).unwrap();
            if parts.len() > 1000 {
                return;
            }
            let at = r.below(parts.len());
            let part = &parts[at];
            let around: Vec<String> = parts[..at].iter().filter(|p| p.end > at).filter_map(|p| p.part.param("boundary")).map(String::from).collect();
            let t = text(r);
            let lines = crate::util::normalize_crlf(t.as_bytes());
            let same = |b: &[u8]| b == lines || b == [&lines[..], b"\r\n"].concat();

            let renamed = Renamed { subject: r.one_in(2).then(|| text(r)), from: if r.one_in(2) { compose::mailboxes(r.pick(FROMS)) } else { None } };
            let made = compose::replaced(&raw, &part.part, part.message, &Entity::text(&t, &around), &renamed);
            let new = only_changed(&raw, &made, at, 1);
            assert!((new.ctype.as_str(), new.csub.as_str()) == ("text", "plain") && same(&crate::imap::fetch::part_bytes(&made, &new.part).unwrap()), "{t:?} at {at} of\n{}\n---\n{}", String::from_utf8_lossy(&raw), String::from_utf8_lossy(&made));
            assert!(!is_evil(&made) && !new.headers(&made).iter().any(|(n, _)| n == "x-evil"));

            let source = if r.one_in(3) { String::from_utf8_lossy(&fuzz::mail(r)).into_owned() } else { r.pick(ENTITIES).to_string() };
            if let Ok(entity) = Entity::mime(&source, &around) {
                let source_raw = crate::util::normalize_crlf(source.as_bytes());
                let own = body::mime_parts(&source_raw).unwrap();
                let made = compose::replaced(&raw, &part.part, part.message, &entity, &Renamed::default());
                // Lines that aren't a field's are left out, whatever they'd make of it.
                let clean = own[0].part.fields.iter().all(|f| source_raw[f.start..f.end].split_inclusive(|b| *b == b'\n').skip(1).all(|l| l.starts_with(b" ") || l.starts_with(b"\t")));
                if !clean {
                    assert!(!is_evil(&made));
                    return;
                }
                let new = only_changed(&raw, &made, at, own.len());
                assert!((&new.ctype, &new.csub) == (&own[0].ctype, &own[0].csub), "{source:?} at {at} of\n{}\n---\n{}", String::from_utf8_lossy(&raw), String::from_utf8_lossy(&made));
                assert!(!new.headers(&made).iter().any(|(n, _)| n == "x-evil"));
            }

            let n = r.below(100);
            let data = r.bytes(n);
            let c = |params| Converted { to: ["image/png", "text/plain"][data.len() % 2], params, data: data.clone() };
            let made = compose::converted(&raw, &[(&part.part, part.message, c(vec![("charset".into(), text(r)), ("format".into(), "flowed".into())]))]);
            let new = only_changed(&raw, &made, at, 1);
            assert!(format!("{}/{}", new.ctype, new.csub) == ["image/png", "text/plain"][data.len() % 2] && crate::imap::fetch::part_bytes(&made, &new.part) == Ok(data));
            assert!(!is_evil(&made));

            let names = [text(r), "To".into(), "X-A".into(), "Content-Type".into(), "Subject".into()];
            let subject = r.one_in(2).then(|| text(r));
            let cover = Cover { text: &t, subject: subject.as_deref(), headers: &names[r.below(5)..], owner: "bob@example.org", now: 1_750_000_000 };
            let made = compose::enclosed(&raw, &cover);
            let root = mime::parse(&made);
            let show = || format!("{}\n--- became\n{}", String::from_utf8_lossy(&raw), String::from_utf8_lossy(&made));
            let [words, old] = &root.children[..] else { panic!("{}", show()) };
            assert!(root.csub == "mixed" && old.body_bytes(&made) == raw && old.csub == "rfc822", "byte for byte: {}", show());
            assert!(same(&crate::imap::fetch::part_bytes(&made, words).unwrap()) && !is_evil(&made), "{}", show());
            let field = |n: &str| root.fields.iter().filter(|f| f.name.eq_ignore_ascii_case(n)).count();
            assert!(field("message-id") == 1 && field("mime-version") == 1 && field("content-type") == 1 && field("from") >= 1, "{}", show());
            if let Some(s) = &subject {
                let words = |s: &str| s.split(|c: char| c.is_whitespace() || c.is_control()).filter(|w| !w.is_empty()).collect::<Vec<_>>().join(" ");
                let (got, s) = (words(&mime::decode_rfc2047(&root.header(&made, "subject").unwrap())), compose::cut(s, crate::sieve::edit::MAX_VALUE));
                // Encoded words a script gives are left as they are.
                assert!(got == words(s) || got == words(&mime::decode_rfc2047(s.as_bytes())), "{got:?} {s:?}");
            }
        });
    }
}
