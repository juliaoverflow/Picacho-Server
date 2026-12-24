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
    body::mime_parts(raw.as_bytes()).iter().map(|p| format!("{}/{}", p.ctype, p.csub)).collect()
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
        assert!(!body::mime_parts(m.as_bytes())[0].headers.iter().any(|(n, _)| n == "x-evil"), "{m}");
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
    let big = format!("Subject: x\r\n\r\n{}", "0123456789abcdef\r\n".repeat(50 << 20 >> 4));
    let o = go_on(&big, &format!("{ALL}enclose \"1\"; enclose \"2\"; enclose \"3\";"));
    assert!(o.kept.is_some() && o.errors.is_empty(), "nothing holds on to the first two");
    let o = go_on(&big, &format!("{ALL}enclose \"1\"; fileinto \"A\"; enclose \"2\"; fileinto \"B\"; enclose \"3\"; fileinto \"C\";"));
    assert!(o.kept.is_none() && o.errors.first().is_some_and(|e| e.contains("too large")), "{:?}", o.errors);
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
