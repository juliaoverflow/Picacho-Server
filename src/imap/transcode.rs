//! What CONVERT (RFC 5259) can make of a body part: text/plain in another
//! charset (7.1 requires it), the PDF preview iWork documents carry, an
//! EPUB's text, and pictures (picture.rs). The Picacho app asks for a PDF or text of attachments it
//! can't show itself. Parts are hostile: everything read or made is bounded.
use super::{apart, fetch, picture};
use crate::mime::{self, Part};
use encoding_rs::Encoding;
use std::collections::HashMap;
use std::io::{Cursor, Read};
use std::time::{Duration, Instant};

/// Largest document converted, decoded, and largest text.
const MAX_DOCUMENT: usize = 64 << 20;
const MAX_TEXT: usize = 16 << 20;
/// Largest result.
const MAX_OUTPUT: usize = 32 << 20;
/// Files in an archive, and what all files read from one may inflate to.
const MAX_FILES: usize = 10_000;
const MAX_INFLATED: u64 = 48 << 20;
const MAX_CHAPTERS: usize = 5_000;
/// How long one conversion may run.
const TIME: Duration = Duration::from_secs(15);
/// Longest `unknown-character-replacement`, in bytes.
const MAX_REPLACEMENT: usize = 8;

const TEXT_PARAMS: &[&str] = &["charset", "unknown-character-replacement"];

pub struct Conversion {
    pub from: &'static str,
    pub to: &'static str,
    pub params: &'static [&'static str],
}

const fn picture(from: &'static str, to: &'static str) -> Conversion {
    Conversion { from, to, params: picture::PARAMS }
}

/// A type's first one is its default conversion.
pub const CONVERSIONS: [Conversion; 28] = [
    Conversion { from: "text/plain", to: "text/plain", params: TEXT_PARAMS },
    Conversion { from: "application/vnd.apple.pages", to: "application/pdf", params: &[] },
    Conversion { from: "application/vnd.apple.numbers", to: "application/pdf", params: &[] },
    Conversion { from: "application/vnd.apple.keynote", to: "application/pdf", params: &[] },
    Conversion { from: "application/x-iwork-pages-sffpages", to: "application/pdf", params: &[] },
    Conversion { from: "application/x-iwork-numbers-sffnumbers", to: "application/pdf", params: &[] },
    Conversion { from: "application/x-iwork-keynote-sffkey", to: "application/pdf", params: &[] },
    Conversion { from: "application/epub+zip", to: "text/plain", params: TEXT_PARAMS },
    picture("image/jpeg", "image/jpeg"),
    picture("image/jpeg", "image/png"),
    picture("image/png", "image/png"),
    picture("image/png", "image/jpeg"),
    picture("image/gif", "image/png"),
    picture("image/gif", "image/jpeg"),
    picture("image/gif", "image/gif"),
    picture("image/gif", "image/apng"),
    picture("image/webp", "image/jpeg"),
    picture("image/webp", "image/png"),
    picture("image/webp", "image/gif"),
    picture("image/webp", "image/apng"),
    picture("image/tiff", "image/jpeg"),
    picture("image/tiff", "image/png"),
    picture("image/bmp", "image/png"),
    picture("image/bmp", "image/jpeg"),
    picture("image/avif", "image/jpeg"),
    picture("image/avif", "image/png"),
    picture("image/svg+xml", "image/png"),
    picture("image/svg+xml", "image/jpeg"),
];

/// What was asked for: a type (None is the default conversion) and its
/// parameters, names in lower case.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Target {
    pub to: Option<String>,
    pub params: Vec<(String, String)>,
}

#[derive(Debug, PartialEq)]
pub struct Converted {
    pub to: &'static str,
    /// Content-Type parameters.
    pub params: Vec<(String, String)>,
    pub data: Vec<u8>,
}

/// Why there's no result (RFC 5259 9).
#[derive(Debug, PartialEq)]
pub enum Failure {
    /// `from` is None when there's no such part; `params` are those at fault.
    Bad { why: &'static str, from: Option<String>, to: String, params: Vec<(String, String)> },
    /// It may work later.
    Temporary,
}

/// The part's type, told by its name where the sender didn't know it.
pub(crate) fn source_type(raw: &[u8], part: &Part) -> String {
    let declared = format!("{}/{}", part.ctype, part.csub).to_ascii_lowercase();
    if !matches!(declared.as_str(), "application/octet-stream" | "application/zip" | "application/x-zip-compressed") {
        return declared;
    }
    let name = part
        .header(raw, "content-disposition")
        .and_then(|v| mime::parse_disposition(&v))
        .and_then(|(_, p)| mime::param_text(&p, "filename"))
        .or_else(|| mime::param_text(&part.params, "name"))
        .unwrap_or_default()
        .to_ascii_lowercase();
    match name.rsplit_once('.').map(|(_, e)| e) {
        Some("pages") => "application/vnd.apple.pages".into(),
        Some("numbers") => "application/vnd.apple.numbers".into(),
        Some("key") => "application/vnd.apple.keynote".into(),
        Some("epub") => "application/epub+zip".into(),
        Some("jpg" | "jpeg") => "image/jpeg".into(),
        Some("tif" | "tiff") => "image/tiff".into(),
        Some("svg") => "image/svg+xml".into(),
        Some(e @ ("png" | "gif" | "webp" | "bmp" | "avif")) => format!("image/{e}"),
        _ => declared,
    }
}

/// A part, how it converts, and what it holds.
struct Source<'a> {
    from: String,
    conversion: &'static Conversion,
    part: &'a Part,
    body: Vec<u8>,
}

impl Source<'_> {
    fn bad(&self, why: &'static str) -> Failure {
        Failure::Bad { why, from: Some(self.from.clone()), to: self.conversion.to.into(), params: vec![] }
    }
}

fn named<'a>(root: &'a Part, path: &[usize], want: &Target) -> Result<&'a Part, Failure> {
    let to = want.to.clone().unwrap_or_else(|| "text/plain".into());
    match path {
        [] => Err(Failure::Bad { why: "Whole messages can't be converted.", from: Some("message/rfc822".into()), to, params: vec![] }),
        _ => mime::find_part(root, path).ok_or(Failure::Bad { why: "No such part.", from: None, to, params: vec![] }),
    }
}

fn source<'a>(raw: &[u8], part: &'a Part, want: &Target) -> Result<Source<'a>, Failure> {
    let to = want.to.clone().unwrap_or_else(|| "text/plain".into());
    let from = source_type(raw, part);
    let bad = |why, params| Failure::Bad { why, from: Some(from.clone()), to: to.clone(), params };
    let conversion = CONVERSIONS
        .iter()
        .find(|c| c.from == from && want.to.as_deref().is_none_or(|t| t == c.to))
        .ok_or_else(|| bad("This part can't be converted to that.", vec![]))?;
    let unknown: Vec<(String, String)> = want.params.iter().filter(|(n, _)| !conversion.params.contains(&n.as_str())).cloned().collect();
    if !unknown.is_empty() {
        return Err(Failure::Bad { why: "These parameters don't apply.", from: Some(from), to: conversion.to.into(), params: unknown });
    }
    let most = if from.starts_with("text/") { MAX_TEXT } else { MAX_DOCUMENT };
    // Base64 with its line breaks is under half as large again.
    if part.body_bytes(raw).len() > most + most / 2 {
        return Err(bad("This part is too large to convert.", vec![]));
    }
    let body = match fetch::part_bytes(raw, part) {
        Ok(b) if b.len() <= most => b,
        Ok(_) => return Err(bad("This part is too large to convert.", vec![])),
        _ => return Err(bad("Unknown Content-Transfer-Encoding.", vec![])),
    };
    Ok(Source { from, conversion, part, body })
}

/// The types a part can be converted to (8.4). Reads no more than it must.
pub fn available(raw: &[u8], path: &[usize], want: &Target) -> Result<Vec<&'static str>, Failure> {
    let root = mime::parse(raw);
    let s = match named(&root, path, want).and_then(|p| source(raw, p, want)) {
        Ok(s) => s,
        // An empty list, unless it's the request that rules everything out.
        Err(Failure::Bad { from: Some(_), ref params, .. }) if want.to.is_none() && params.is_empty() => return Ok(vec![]),
        Err(e) => return Err(e),
    };
    if s.conversion.to == "application/pdf" && preview_name(&mut open(&s)?).is_none() {
        return if want.to.is_none() { Ok(vec![]) } else { Err(s.bad(NO_PREVIEW)) };
    }
    if s.conversion.params == picture::PARAMS && !picture::readable(&s.body, &s.from) {
        return if want.to.is_none() { Ok(vec![]) } else { Err(s.bad("This picture can't be read.")) };
    }
    Ok(CONVERSIONS.iter().filter(|c| c.from == s.from && want.to.as_deref().is_none_or(|t| t == c.to)).map(|c| c.to).collect())
}

pub fn convert(raw: &[u8], path: &[usize], want: &Target) -> Result<Converted, Failure> {
    convert_part(raw, named(&mime::parse(raw), path, want)?, want)
}

/// `convert` for a part already found.
pub fn convert_part(raw: &[u8], part: &Part, want: &Target) -> Result<Converted, Failure> {
    let s = source(raw, part, want)?;
    if s.conversion.to == "application/pdf" {
        return Ok(Converted { to: s.conversion.to, params: vec![], data: iwork_preview(&s)? });
    }
    if s.conversion.params == picture::PARAMS {
        let data = picture::convert(&s.body, &s.from, s.conversion.to, &want.params).map_err(|why| if why == apart::BUSY { Failure::Temporary } else { s.bad(why) })?;
        return if data.len() > MAX_OUTPUT { Err(s.bad("The result is too large.")) } else { Ok(Converted { to: s.conversion.to, params: vec![], data }) };
    }
    let (text, mut params) = if s.from == "text/plain" {
        // How lines are wrapped (RFC 3676) stays as it was.
        let kept = s.part.params.iter().filter(|(n, _)| n.eq_ignore_ascii_case("format") || n.eq_ignore_ascii_case("delsp"));
        (decode_text(&s)?, kept.cloned().collect())
    } else {
        (epub_text(&s)?, vec![])
    };
    let get = |n: &str| want.params.iter().find(|(k, _)| k == n).map(|(_, v)| v.as_str());
    let label = get("charset").unwrap_or("utf-8").trim();
    let blame = |why, name: &str| Failure::Bad {
        why,
        from: Some(s.from.clone()),
        to: s.conversion.to.into(),
        params: want.params.iter().filter(|(k, _)| k == name).cloned().collect(),
    };
    let charset = Charset::find(label).ok_or_else(|| blame("Unsupported charset.", "charset"))?;
    let replacement = get("unknown-character-replacement");
    if replacement.is_some_and(|r| r.len() > MAX_REPLACEMENT || charset.encode(r, None).is_none()) {
        return Err(blame("Unusable replacement.", "unknown-character-replacement"));
    }
    let data = charset.encode(&text, replacement).ok_or_else(|| blame("Some characters aren't in that charset.", "charset"))?;
    if data.len() > MAX_OUTPUT {
        return Err(s.bad("The result is too large."));
    }
    params.insert(0, ("charset".into(), label.to_ascii_lowercase()));
    Ok(Converted { to: s.conversion.to, params, data })
}

// --------------------------------------------------------------- charsets

/// A charset to write text in.
#[derive(Clone, Copy)]
pub enum Charset {
    /// Characters up to this one, a byte each: US-ASCII and ISO-8859-1,
    /// which the web's encodings take for windows-1252.
    UpTo(u32),
    /// `iso` leaves out what windows code pages add to an ISO 8859 charset.
    Web { encoding: &'static Encoding, iso: bool },
}

impl Charset {
    pub fn find(label: &str) -> Option<Charset> {
        let label = label.trim().to_ascii_lowercase();
        match label.as_str() {
            "us-ascii" | "ascii" | "ansi_x3.4-1968" => return Some(Charset::UpTo(0x7f)),
            "iso-8859-1" | "iso8859-1" | "latin1" => return Some(Charset::UpTo(0xff)),
            _ => {}
        }
        let encoding = Encoding::for_label_no_replacement(label.as_bytes())?;
        // UTF-16 is only ever read.
        (encoding.output_encoding() == encoding).then_some(Charset::Web { encoding, iso: label.starts_with("iso") })
    }

    /// `text` in this charset, with `replacement` for what isn't in it; None
    /// if something isn't and there's no replacement.
    pub fn encode(self, text: &str, replacement: Option<&str>) -> Option<Vec<u8>> {
        let mut known: HashMap<char, bool> = HashMap::new();
        let mut has = |c: char| match self {
            // ISO-2022-JP has no place for these three: they switch it.
            _ if c.is_ascii() && !matches!(c, '\u{e}' | '\u{f}' | '\u{1b}') => true,
            Charset::UpTo(last) => c as u32 <= last,
            Charset::Web { encoding, .. } if encoding == encoding_rs::UTF_8 => true,
            Charset::Web { encoding, iso } => *known.entry(c).or_insert_with(|| {
                let mut one = [0; 4];
                let (b, _, bad) = encoding.encode(c.encode_utf8(&mut one));
                !bad && !(iso && matches!(b[..], [0x80..=0x9f]))
            }),
        };
        let mut fitted = String::with_capacity(text.len());
        for c in text.chars() {
            if has(c) {
                fitted.push(c);
            } else {
                fitted.push_str(replacement?);
            }
            if fitted.len() > 2 * MAX_OUTPUT {
                break;
            }
        }
        Some(match self {
            Charset::UpTo(_) => fitted.chars().map(|c| c as u8).collect(),
            Charset::Web { encoding, .. } => encoding.encode(&fitted).0.into_owned(),
        })
    }
}

/// The part's text. Without a charset it's UTF-8 if it reads as such, else
/// windows-1252, as most mail without one is.
fn decode_text(s: &Source) -> Result<String, Failure> {
    let label = s.part.param("charset").unwrap_or("us-ascii").trim().to_ascii_lowercase();
    if matches!(label.as_str(), "us-ascii" | "ascii" | "") {
        return Ok(match std::str::from_utf8(&s.body) {
            Ok(t) => t.to_string(),
            Err(_) => encoding_rs::WINDOWS_1252.decode(&s.body).0.into_owned(),
        });
    }
    let encoding = Encoding::for_label_no_replacement(label.as_bytes()).ok_or_else(|| s.bad("The part's charset isn't known."))?;
    Ok(encoding.decode(&s.body).0.into_owned())
}

// --------------------------------------------------------------- archives

const NO_PREVIEW: &str = "This document holds no preview.";

struct Archive<'a> {
    zip: zip::ZipArchive<Cursor<&'a [u8]>>,
    left: u64,
}

fn open<'a>(s: &'a Source) -> Result<Archive<'a>, Failure> {
    // Counted first: the reader keeps an entry for each before it says how
    // many there are.
    if s.body.windows(4).filter(|w| w == b"PK\x01\x02").count() > MAX_FILES {
        return Err(s.bad("This document has too many files in it."));
    }
    let zip = zip::ZipArchive::new(Cursor::new(&s.body[..])).map_err(|_| s.bad("This document is damaged."))?;
    Ok(Archive { zip, left: MAX_INFLATED })
}

impl Archive<'_> {
    /// A file of at most `most` bytes.
    fn read(&mut self, name: &str, most: u64) -> Option<Vec<u8>> {
        let most = most.min(self.left);
        let mut out = vec![];
        self.zip.by_name(name).ok()?.take(most + 1).read_to_end(&mut out).ok()?;
        self.left = self.left.saturating_sub(out.len() as u64);
        (out.len() as u64 <= most).then_some(out)
    }
}

/// iWork '09 and later exports keep a PDF of the document inside, some in a
/// folder named after it.
fn preview_name(a: &mut Archive) -> Option<String> {
    a.zip.file_names().flatten().find(|n| n == "QuickLook/Preview.pdf" || n.ends_with("/QuickLook/Preview.pdf")).map(|n| n.into_owned())
}

fn iwork_preview(s: &Source) -> Result<Vec<u8>, Failure> {
    let mut a = open(s)?;
    let name = preview_name(&mut a).ok_or_else(|| s.bad(NO_PREVIEW))?;
    a.read(&name, MAX_OUTPUT as u64).filter(|d| d.starts_with(b"%PDF-")).ok_or_else(|| s.bad("The document's preview can't be read."))
}

/// `href` (percent-encoded, maybe with a fragment) against the folder of the
/// file naming it.
fn resolve(base: &str, href: &str) -> String {
    let href = super::pct_decode(href.split('#').next().unwrap_or(""));
    let mut parts: Vec<&str> = base.split('/').collect();
    parts.pop();
    for p in href.split('/') {
        match p {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            p => parts.push(p),
        }
    }
    parts.join("/")
}

/// The chapters' text, in reading order.
fn epub_text(s: &Source) -> Result<String, Failure> {
    let deadline = Instant::now() + TIME;
    let damaged = || s.bad("This book can't be read.");
    let mut a = open(s)?;
    let container = a.read("META-INF/container.xml", 1 << 20).and_then(|x| crate::xml::parse(&x).ok()).ok_or_else(damaged)?;
    let package = container.find("rootfiles/rootfile").and_then(|e| e.attr("full-path")).ok_or_else(damaged)?.to_string();
    let opf = a.read(&package, 4 << 20).and_then(|x| crate::xml::parse(&x).ok()).ok_or_else(damaged)?;
    let files: HashMap<&str, &str> =
        opf.find("manifest").into_iter().flat_map(|m| m.elements()).filter_map(|i| Some((i.attr("id")?, i.attr("href")?))).collect();
    let mut text = String::new();
    for item in opf.find("spine").into_iter().flat_map(|e| e.elements()).take(MAX_CHAPTERS) {
        if Instant::now() > deadline {
            return Err(Failure::Temporary);
        }
        let Some(href) = item.attr("idref").and_then(|id| files.get(id)) else { continue };
        let Some(html) = a.read(&resolve(&package, href), MAX_TEXT as u64) else {
            if a.left == 0 {
                return Err(s.bad("The result is too large."));
            }
            continue;
        };
        let html = encoding_rs::UTF_8.decode(&html).0;
        // Encrypted chapters (DRM) are noise.
        if !html.trim_start().starts_with('<') {
            continue;
        }
        let chapter = mail_parser::decoders::html::html_to_text(&html);
        if !chapter.trim().is_empty() {
            if !text.is_empty() {
                text.push_str("\r\n\r\n");
            }
            text.push_str(&chapter.trim().replace("\r\n", "\n").replace('\n', "\r\n"));
        }
        if text.len() > MAX_TEXT {
            return Err(s.bad("The result is too large."));
        }
    }
    if text.is_empty() {
        return Err(s.bad("This book has no text that can be read."));
    }
    text.push_str("\r\n");
    Ok(text)
}

// ---------------------------------------------------------------- headers

/// The length of the encoded word `b` starts with, its charset with any
/// language, and the bytes it holds.
fn encoded_word(b: &[u8]) -> Option<(usize, &str, Vec<u8>)> {
    let end = b.iter().take(1000).position(|c| c.is_ascii_whitespace()).unwrap_or(b.len().min(1000));
    let word = std::str::from_utf8(&b[..end]).ok()?.strip_prefix("=?")?;
    let (charset, rest) = word.split_once('?')?;
    let (kind, rest) = rest.split_once('?')?;
    let (text, _) = rest.split_once("?=")?;
    let data = match kind {
        "B" | "b" => mime::decode_base64(text.as_bytes()),
        "Q" | "q" => mime::decode_qp(text.replace('_', "=20").as_bytes()),
        _ => return None,
    };
    Some((2 + charset.len() + 1 + kind.len() + 1 + text.len() + 2, charset, data))
}

/// Header fields with their encoded words in `label` (6): words that can't
/// be read, or don't fit it, stay as they are.
pub fn convert_header(header: &[u8], label: &str, charset: Charset, replacement: Option<&str>) -> Vec<u8> {
    use base64::Engine;
    let mut out = Vec::with_capacity(header.len());
    let mut i = 0;
    while i < header.len() {
        let word = if header[i..].starts_with(b"=?") { encoded_word(&header[i..]) } else { None };
        let Some((len, from, data)) = word else {
            out.push(header[i]);
            i += 1;
            continue;
        };
        let (name, lang) = from.split_once('*').map_or((from, String::new()), |(n, l)| (n, format!("*{l}")));
        // RFC 2047 2: a word is at most 75 characters.
        let room = 75usize.saturating_sub("=??B??=".len() + label.len() + lang.len()) / 4 * 3;
        let words = (|| {
            if name.eq_ignore_ascii_case(label) || room < 8 {
                return None;
            }
            let text = Encoding::for_label_no_replacement(name.as_bytes())?.decode_without_bom_handling(&data).0;
            let mut chunks: Vec<Vec<u8>> = vec![];
            let mut chunk = String::new();
            for c in text.chars() {
                chunk.push(c);
                if charset.encode(&chunk, replacement)?.len() > room {
                    chunk.pop();
                    chunks.push(charset.encode(&chunk, replacement)?);
                    chunk = c.to_string();
                }
            }
            chunks.push(charset.encode(&chunk, replacement)?);
            let b64 = base64::engine::general_purpose::STANDARD;
            Some(chunks.iter().map(|c| format!("=?{label}{lang}?B?{}?=", b64.encode(c))).collect::<Vec<_>>().join("\r\n "))
        })();
        match words {
            Some(w) => out.extend_from_slice(w.as_bytes()),
            None => out.extend_from_slice(&header[i..i + len]),
        }
        i += len;
    }
    out
}

#[cfg(test)]
#[path = "transcode_tests.rs"]
mod tests;
