use super::*;
use base64::Engine;
use std::io::Write;

fn zipped(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut z = zip::ZipWriter::new(Cursor::new(vec![]));
    for (name, data) in files {
        z.start_file(*name, zip::write::SimpleFileOptions::default()).unwrap();
        z.write_all(data).unwrap();
    }
    z.finish().unwrap().into_inner()
}

fn attached(ctype: &str, name: &str, data: &[u8]) -> Vec<u8> {
    let b64 = base64::engine::general_purpose::STANDARD.encode(data);
    format!("Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n\r\nhi\r\n--b\r\nContent-Type: {ctype}\r\nContent-Disposition: attachment; filename=\"{name}\"\r\nContent-Transfer-Encoding: base64\r\n\r\n{b64}\r\n--b--\r\n").into_bytes()
}

fn text(charset: &str, body: &[u8]) -> Vec<u8> {
    [format!("Content-Type: text/plain{charset}; format=flowed\r\nContent-Transfer-Encoding: 8bit\r\n\r\n").as_bytes(), body].concat()
}

fn to(to: &str, params: &[(&str, &str)]) -> Target {
    Target { to: (to != "NIL").then(|| to.into()), params: params.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect() }
}

const APP: &[(&str, &str)] = &[("charset", "utf-8"), ("unknown-character-replacement", "?")];

fn why(r: Result<Converted, Failure>) -> (&'static str, Vec<(String, String)>) {
    match r {
        Err(Failure::Bad { why, params, .. }) => (why, params),
        other => panic!("{other:?}"),
    }
}

#[test]
fn text_from_the_required_charsets() {
    // RFC 5259 7.1. ISO-8859-8 is read as its logical form.
    for (charset, byte, wanted) in [
        ("iso-8859-1", 0xe9, "é"),
        ("iso-8859-2", 0xb1, "ą"),
        ("iso-8859-3", 0xf8, "ĝ"),
        ("iso-8859-4", 0xe0, "ā"),
        ("iso-8859-5", 0xd6, "ж"),
        ("iso-8859-6", 0xc8, "ب"),
        ("iso-8859-7", 0xe1, "α"),
        ("iso-8859-8", 0xe0, "א"),
        ("iso-8859-15", 0xa4, "€"),
        ("koi8-r", 0xd6, "ж"),
    ] {
        let raw = text(&format!("; charset={charset}"), &[b'a', byte, b'\r', b'\n']);
        let c = convert(&raw, &[1], &to("text/plain", APP)).unwrap();
        assert_eq!(String::from_utf8(c.data).unwrap(), format!("a{wanted}\r\n"), "{charset}");
        assert_eq!(c.params, [("charset".into(), "utf-8".into()), ("format".to_string(), "flowed".to_string())]);
    }
    let raw = text("; charset=nonsense", b"x");
    assert_eq!(why(convert(&raw, &[1], &to("text/plain", APP))).0, "The part's charset isn't known.");
}

#[test]
fn characters_outside_the_charset_fail_or_are_replaced() {
    let raw = text("; charset=utf-8", "naïve €5".as_bytes());
    let ascii = [("charset", "US-ASCII")];
    let (_, params) = why(convert(&raw, &[1], &to("text/plain", &ascii)));
    assert_eq!(params, [("charset".to_string(), "US-ASCII".to_string())]);
    let with = |charset, r| convert(&raw, &[1], &to("NIL", &[("charset", charset), ("unknown-character-replacement", r)])).map(|c| c.data);
    assert_eq!(with("us-ascii", "?").unwrap(), b"na?ve ?5");
    // The web's idea of these charsets has a euro sign; ISO's doesn't.
    assert_eq!(with("iso-8859-1", "EUR ").unwrap(), b"na\xefve EUR 5");
    assert_eq!(with("iso-8859-9", "").unwrap(), b"na\xefve 5");
    assert_eq!(with("iso-8859-15", "?").unwrap(), b"na\xefve \xa45");
    assert_eq!(with("windows-1252", "?").unwrap(), b"na\xefve \x805");
    for (charset, r) in [("us-ascii", "€"), ("us-ascii", "far too long"), ("utf-16", "?"), ("x", "?")] {
        assert!(with(charset, r).is_err(), "{charset} {r}");
    }
    let (_, params) = why(convert(&raw, &[1], &to("text/plain", &[("charset", "utf-8"), ("pix-x", "9")])));
    assert_eq!(params, [("pix-x".to_string(), "9".to_string())]);
}

#[test]
fn what_switches_iso_2022_jp_isnt_text_in_it() {
    let raw = text("; charset=utf-8", "a\u{1b}(Bあ".as_bytes());
    assert_eq!(why(convert(&raw, &[1], &to("NIL", &[("charset", "iso-2022-jp")]))).0, "Some characters aren't in that charset.");
    let c = convert(&raw, &[1], &to("NIL", &[("charset", " ISO-2022-JP\r\n"), ("unknown-character-replacement", "?")])).unwrap();
    assert_eq!((c.data.as_slice(), c.params[0].1.as_str()), (&b"a?(B\x1b$B$\"\x1b(B"[..], "iso-2022-jp"));
}

#[test]
fn iwork_documents_give_their_preview() {
    let pages = zipped(&[("index.xml", b"<x/>"), ("QuickLook/Preview.pdf", b"%PDF-1.7 plan")]);
    for (ctype, name) in [("application/vnd.apple.pages", "plan"), ("application/octet-stream", "Plan.PAGES"), ("application/x-iwork-keynote-sffkey", "k.key")] {
        let raw = attached(ctype, name, &pages);
        assert_eq!(available(&raw, &[2], &to("NIL", &[])), Ok(vec!["application/pdf"]), "{ctype}");
        assert_eq!(convert(&raw, &[2], &to("application/pdf", &[])).unwrap().data, b"%PDF-1.7 plan");
        assert_eq!(convert(&raw, &[2], &to("NIL", &[])).unwrap().to, "application/pdf");
        assert!(convert(&raw, &[2], &to("text/plain", &[])).is_err());
    }
    for (name, data) in [
        ("no preview", zipped(&[("Index/Document.iwa", b"x")])),
        ("not a zip", b"PK\x03\x04 broken".to_vec()),
        ("not a PDF", zipped(&[("QuickLook/Preview.pdf", b"<script>")])),
    ] {
        assert!(convert(&attached("application/vnd.apple.pages", "p.pages", &data), &[2], &to("application/pdf", &[])).is_err(), "{name}");
    }
    let none = attached("application/vnd.apple.pages", "p.pages", &zipped(&[("Index/Document.iwa", b"x")]));
    assert_eq!(available(&none, &[2], &to("NIL", &[])), Ok(vec![]));
}

fn book(chapters: &[(&str, &[u8])], spine: &str) -> Vec<u8> {
    let items: String = chapters.iter().enumerate().map(|(i, (n, _))| format!("<item id='c{i}' href='{n}' media-type='application/xhtml+xml'/>")).collect();
    let opf = format!("<package xmlns='http://www.idpf.org/2007/opf'><manifest>{items}</manifest><spine>{spine}</spine></package>");
    let paths: Vec<String> = chapters.iter().map(|(n, _)| format!("OEBPS/{}", n.replace("%20", " "))).collect();
    let mut files: Vec<(&str, &[u8])> = vec![
        ("META-INF/container.xml", b"<container xmlns='urn:oasis:names:tc:opendocument:xmlns:container'><rootfiles><rootfile full-path='OEBPS/book.opf'/></rootfiles></container>"),
        ("OEBPS/book.opf", opf.as_bytes()),
    ];
    files.extend(paths.iter().zip(chapters).map(|(p, (_, d))| (p.as_str(), *d)));
    zipped(&files)
}

#[test]
fn books_give_their_text_in_reading_order() {
    let one = "<html><head><title>t</title></head><body><h1>One</h1><p>Caf&eacute; &amp; cr\u{e8}me</p></body></html>";
    let epub = book(
        &[("two.xhtml", b"<html><body><p>Second</p></body></html>"), ("text/one%20a.xhtml", one.as_bytes()), ("locked.xhtml", b"\x8f\x00\x13noise")],
        "<itemref idref='c1'/><itemref idref='c2'/><itemref idref='gone'/><itemref idref='c0'/>",
    );
    let raw = attached("application/epub+zip", "b.epub", &epub);
    assert_eq!(available(&raw, &[2], &to("NIL", &[])), Ok(vec!["text/plain"]));
    let got = String::from_utf8(convert(&raw, &[2], &to("text/plain", APP)).unwrap().data).unwrap();
    assert!(got.starts_with("One\r\n") && got.contains("Café & crème") && got.ends_with("Second\r\n"), "{got:?}");
    assert!(!got.contains("noise"));
}

#[test]
fn bombs_are_refused() {
    let big = [b"<p>".to_vec(), vec![b'a'; 15 << 20]].concat();
    // One small file, read over and over.
    let epub = book(&[("a.xhtml", &big)], &"<itemref idref='c0'/>".repeat(5000));
    assert!(epub.len() < 1 << 20);
    let start = Instant::now();
    assert!(convert(&attached("application/epub+zip", "b.epub", &epub), &[2], &to("text/plain", APP)).is_err());
    assert!(start.elapsed() < 2 * TIME);
    let pdf = [b"%PDF-".to_vec(), vec![0; MAX_OUTPUT]].concat();
    let raw = attached("application/vnd.apple.pages", "p.pages", &zipped(&[("QuickLook/Preview.pdf", &pdf)]));
    assert!(convert(&raw, &[2], &to("application/pdf", &[])).is_err());
    let crowded = b"PK\x01\x02".repeat(MAX_FILES + 1);
    assert_eq!(why(convert(&attached("application/epub+zip", "b.epub", &crowded), &[2], &to("text/plain", APP))).0, "This document has too many files in it.");
}

#[test]
fn what_cant_be_converted_says_so() {
    let raw = attached("application/x-thing", "t.bin", b"x");
    assert_eq!(available(&raw, &[2], &to("NIL", &[])), Ok(vec![]));
    assert!(available(&raw, &[2], &to("application/pdf", &[])).is_err());
    match convert(&raw, &[7], &to("application/pdf", &[])) {
        Err(Failure::Bad { from: None, to, .. }) => assert_eq!(to, "application/pdf"),
        other => panic!("{other:?}"),
    }
    for path in [&[][..], &[1, 1, 1], &[9, 9]] {
        let _ = convert(&raw, path, &to("NIL", &[]));
        let _ = available(&raw, path, &to("NIL", &[]));
    }
}

#[test]
fn pictures_are_told_by_name_and_list_their_conversions() {
    let part = |ctype, name| {
        let raw = attached(ctype, name, b"x");
        let root = mime::parse(&raw);
        source_type(&raw, mime::find_part(&root, &[2]).unwrap())
    };
    assert_eq!(part("application/octet-stream", "Logo.SVG"), "image/svg+xml");
    assert_eq!(part("application/octet-stream", "a.avif"), "image/avif");
    // What the sender did know stays.
    assert_eq!(part("image/png", "a.svg"), "image/png");
    let targets = |from: &str| CONVERSIONS.iter().filter(|c| c.from == from).map(|c| c.to).collect::<Vec<_>>();
    assert_eq!(targets("image/svg+xml"), ["image/png", "image/jpeg"]);
    assert_eq!(targets("image/gif"), ["image/png", "image/jpeg", "image/gif", "image/apng"]);
    // Without a program to read them, they wait for a server that has one.
    let raw = attached("image/avif", "a.avif", b"x");
    assert_eq!(convert(&raw, &[2], &to("NIL", &[])), Err(Failure::Temporary));
}

#[test]
fn encoded_words_change_charset() {
    let utf8 = Charset::find("utf-8").unwrap();
    let h = b"From: =?KOI8-R?Q?=D7=C1=D3=D1_?= <v@x.test>\r\nSubject: =?iso-8859-1*fr?B?6Q==?= =?x-none?Q?a?= =?utf-8?Q?ok?= =? b\r\n\r\n";
    let out = String::from_utf8(convert_header(h, "utf-8", utf8, None)).unwrap();
    assert_eq!(out, "From: =?utf-8?B?0LLQsNGB0Y8g?= <v@x.test>\r\nSubject: =?utf-8*fr?B?w6k=?= =?x-none?Q?a?= =?utf-8?Q?ok?= =? b\r\n\r\n");
    assert_eq!(crate::mime::decode_rfc2047(out.lines().next().unwrap().as_bytes()), "From: вася  <v@x.test>");
    // Long words are cut at characters, within RFC 2047's 75.
    let long = format!("Subject: =?koi8-r?B?{}?=\r\n", base64::engine::general_purpose::STANDARD.encode([0xd6; 200]));
    let out = String::from_utf8(convert_header(long.as_bytes(), "utf-8", utf8, None)).unwrap();
    assert!(out.lines().count() > 3 && out.lines().skip(1).all(|l| l.trim().len() <= 75), "{out}");
    assert_eq!(crate::mime::decode_rfc2047(out.replace("\r\n", "").as_bytes()).matches('ж').count(), 200);
    // What doesn't fit stays.
    let ascii = Charset::find("us-ascii").unwrap();
    assert_eq!(convert_header(b"=?utf-8?Q?=C3=A9?=", "us-ascii", ascii, None), b"=?utf-8?Q?=C3=A9?=");
    assert_eq!(convert_header(b"=?utf-8?Q?=C3=A9?=", "us-ascii", ascii, Some("?")), b"=?us-ascii?B?Pw==?=");
}

#[test]
fn fuzzed() {
    use crate::fuzz::{self, MAIL};
    const CHARSETS: &[&str] = &["utf-8", "us-ascii", "iso-8859-1", "ISO-8859-15", "windows-1252", "koi8-r", "shift_jis", "iso-2022-jp", "euc-kr", "gb18030", "big5", "utf-16", "utf-16le", "x-user-defined", "replacement", "utf-7", "", " utf-8 ", "utf-8\r\nX-Evil: 1", "x\u{e9}"];
    const TEXTS: &[&[u8]] = &["naïve €5 ж\u{1f600}\u{feff}".as_bytes(), b"caf\xe9 \x80\x9f", b"\xff\xfea\0b\0", b"\xef\xbb\xbfx", b"\x1b$B$\"\x1b(B \x1b(J~\\", b"\x82\xa0\x81", b"\x84\x31\xa4\x37", b"", b"plain\r\n"];
    const PAGES: &[&[u8]] = &[b"<p>", b"</p>", b"<html>", b"&amp;", b"&#x10FFFF;", b"&#99999999999;", b"&", b"<", b">", b"\xc3\xa9", b"\xff", b"<!--", b"-->", b"<br/>", b"<style>", b"a ", b"\r\n", b"<itemref idref='c0'/>", b"<item id='c0' href='../../a.xhtml#x'/>", b"%2e%", b"PK\x01\x02"];
    let epub = book(&[("a.xhtml", b"<html><body><p>One &amp; two</p></body></html>"), ("b.xhtml", b"<p>b</p>")], "<itemref idref='c1'/><itemref idref='c0'/>");
    let pages = zipped(&[("index.xml", b"<x/>"), ("QuickLook/Preview.pdf", b"%PDF-1.7 plan")]);
    fuzz::run("transcode", 500, |r| {
        let given = |r: &mut fuzz::Rng, name: &str| to("NIL", &[("charset", name), ("unknown-character-replacement", r.pick(&["?", "", "é", "123456789"]))]);
        match r.below(4) {
            // Any mail, any part of it.
            0 => {
                let raw = fuzz::mail(r);
                let path: Vec<usize> = (0..r.below(4)).map(|_| r.below(4)).collect();
                let name = r.pick(CHARSETS);
                let want = if r.one_in(2) { given(r, name) } else { to(r.pick(&["text/plain", "NIL", "image/png"]), &[]) };
                let can = available(&raw, &path, &want);
                let made = fuzz::bounded("convert", raw.len(), 400, || convert(&raw, &path, &want));
                assert!(made.is_err() || can.is_ok_and(|c| c.contains(&made.as_ref().unwrap().to)));
            }
            // Text there and back again.
            1 => {
                let mut body = [r.pick(TEXTS), r.pick(TEXTS)].concat();
                if r.one_in(3) {
                    fuzz::mutate(r, &mut body, TEXTS, &[]);
                }
                let raw = text(&format!("; charset=\"{}\"", r.pick(CHARSETS).replace("\r\n", "")), &body);
                let name = r.pick(CHARSETS);
                let plain = convert(&raw, &[1], &to("NIL", &[("charset", "utf-8")]));
                if let (Ok(plain), Ok(made)) = (plain, convert(&raw, &[1], &to("NIL", &[("charset", name)]))) {
                    let label = &made.params[0].1;
                    assert!(!label.contains(|c: char| c.is_whitespace() || c.is_control()), "{label:?}");
                    let back = match label.as_str() {
                        "iso-8859-1" => made.data.iter().map(|b| *b as char).collect(),
                        l => Encoding::for_label(l.as_bytes()).unwrap().decode_without_bom_handling(&made.data).0.into_owned(),
                    };
                    // These have one code for ¥ and \\, and for wide and narrow signs.
                    let plain = String::from_utf8(plain.data).unwrap();
                    if ["shift_jis", "iso-2022-jp"].contains(&label.as_str()) {
                        assert_eq!(back.chars().count(), plain.chars().count(), "{name}: {plain}");
                    } else {
                        assert_eq!(back, plain, "{name}");
                    }
                }
                let _ = convert(&raw, &[1], &given(r, name));
            }
            // Archives: broken ones, and whole ones that hold broken files.
            2 => {
                let mut page = b"<html><body><p>x</p>".to_vec();
                if r.one_in(4) {
                    let most = if fuzz::long() { 1 << (12 + r.below(8)) } else { 1 << 13 };
                    page.extend(fuzz::repeated(r, b"<p>&eacute;</p>", PAGES, most));
                }
                fuzz::mutate(r, &mut page, PAGES, &[]);
                let mut spine = b"<itemref idref='c0'/><itemref idref='c1'/>".to_vec();
                fuzz::mutate(r, &mut spine, PAGES, &[]);
                let mut z = match r.below(4) {
                    0 => pages.clone(),
                    1 => zipped(&[("a/QuickLook/Preview.pdf", &[&b"%PDF-"[..], &page].concat())]),
                    2 => epub.clone(),
                    _ => book(&[("a.xhtml", &page), ("../b.xhtml", b"<p>b</p>")], &String::from_utf8_lossy(&spine)),
                };
                if r.one_in(2) {
                    fuzz::mutate(r, &mut z, &[b"PK\x01\x02", b"PK\x03\x04", b"PK\x05\x06", b"PK\x06\x06", b"\xff\xff\xff\xff", b"\0\0\0\0", b"QuickLook/Preview.pdf"], &[&epub, &pages]);
                }
                let ctype = r.pick(&["application/epub+zip", "application/vnd.apple.pages"]);
                let raw = attached(ctype, "a", &z);
                let made = fuzz::bounded("archive", raw.len() + page.len(), 400, || convert(&raw, &[2], &to("NIL", &[])));
                assert!(made.is_err() || made.is_ok_and(|m| m.to != "application/pdf" || m.data.starts_with(b"%PDF-")));
            }
            // Headers.
            _ => {
                let mut head = b"From: =?KOI8-R?Q?=D7=C1=D3=D1_?= <v@x.test>\r\nSubject: =?iso-8859-1*fr?B?6Q==?= =?x-none?Q?a?= =?utf-8?Q?=0D=0AX-Evil:_1?=\r\n\r\n".to_vec();
                if r.one_in(4) {
                    let most = if fuzz::long() { 1 << (12 + r.below(8)) } else { 1 << 14 };
                    head = fuzz::repeated(r, &head, MAIL, most);
                }
                fuzz::mutate(r, &mut head, MAIL, &[]);
                let label = r.pick(&["utf-8", "iso-8859-1", "us-ascii", "koi8-r", "gb18030"]);
                let to = Charset::find(label).unwrap();
                let made = fuzz::bounded("header", head.len(), 100, || convert_header(&head, label, to, [None, Some("?")][r.below(2)]));
                let fields = |h: &[u8]| h.split(|b| *b == b'\n').filter(|l| !l.starts_with(b" ") && !l.starts_with(b"\t")).count();
                assert_eq!(fields(&made), fields(&head), "{}\n---\n{}", String::from_utf8_lossy(&head), String::from_utf8_lossy(&made));
            }
        }
    });
}
