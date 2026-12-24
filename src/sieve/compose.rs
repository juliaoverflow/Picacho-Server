//! The bytes of the messages that `replace` and `enclose` (RFC 5703) and
//! `convert` (RFC 6558) make. What isn't changed keeps its bytes.
use super::edit::{folded, MAX_VALUE};
use super::interp::is_field_name;
use crate::imap::transcode::Converted;
use crate::mime::{self, HeaderField, Part};
use base64::Engine;

/// The longest line of a body sent as it is (RFC 5322 §2.1.1).
const LINE: usize = 998;
/// The longest file name a converted part is given, in characters.
const MAX_NAME: usize = 200;

/// `s` as far as `max` bytes, on a character boundary.
pub fn cut(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// What stands in place of a part: its `Content-*` fields, and its body.
pub struct Entity {
    fields: Vec<u8>,
    body: Vec<u8>,
}

fn base64_lines(body: &[u8]) -> Vec<u8> {
    let enc = base64::engine::general_purpose::STANDARD.encode(body);
    let mut out = Vec::with_capacity(enc.len() + enc.len() / 38 + 2);
    for line in enc.as_bytes().chunks(76) {
        out.extend_from_slice(line);
        out.extend_from_slice(b"\r\n");
    }
    out
}

/// Whether a line of `body` reads as the delimiter of a multipart around it.
fn delimits(body: &[u8], boundaries: &[String]) -> bool {
    body.split(|b| *b == b'\n').filter_map(|l| l.strip_prefix(b"--")).any(|l| boundaries.iter().any(|b| l.starts_with(b.trim_end().as_bytes())))
}

fn is_content(name: &str) -> bool {
    name.get(..8).is_some_and(|n| n.eq_ignore_ascii_case("content-"))
}

fn push_line(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(bytes);
    if !bytes.ends_with(b"\n") {
        out.extend_from_slice(b"\r\n");
    }
}

/// Field `f` of `raw` for a place in another header: without what would
/// make it part of the field before it there, and without lines that aren't
/// its own, which may be delimiters.
fn field(raw: &[u8], f: &HeaderField) -> Vec<u8> {
    let mut lines = raw[f.start..f.end].trim_ascii_start().split_inclusive(|b| *b == b'\n');
    let mut out = lines.next().unwrap_or_default().to_vec();
    out.extend(lines.filter(|l| l.starts_with(b" ") || l.starts_with(b"\t")).flatten());
    if !out.ends_with(b"\n") {
        out.extend_from_slice(b"\r\n");
    }
    out
}

impl Entity {
    /// `text` as text/plain, for a place inside `boundaries`.
    pub fn text(text: &str, boundaries: &[String]) -> Self {
        let body = crate::util::normalize_crlf(text.as_bytes());
        let plain = body.is_ascii() && !body.contains(&0) && body.split(|b| *b == b'\n').all(|l| l.len() <= LINE) && !delimits(&body, boundaries);
        let (encoding, body) = if plain { ("7bit", body) } else { ("base64", base64_lines(&body)) };
        Entity { fields: format!("Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: {encoding}\r\n").into_bytes(), body }
    }

    /// A MIME entity as a script gives it, of which only `Content-*` fields
    /// are taken. A leaf that holds a delimiter of what's around it is
    /// encoded; a multipart can't be.
    pub fn mime(entity: &str, boundaries: &[String]) -> Result<Self, String> {
        let raw = crate::util::normalize_crlf(entity.as_bytes());
        let root = mime::parse(&raw);
        let mut body = root.body_bytes(&raw).to_vec();
        let mut encoding = root.header(&raw, "content-transfer-encoding").map(|v| String::from_utf8_lossy(&v).to_ascii_lowercase());
        let mut keep_encoding = true;
        let nested = root.is_multipart() || root.is_message();
        if delimits(&body, boundaries) || (!nested && body.contains(&0)) {
            if nested {
                return Err("replace: the new part holds a delimiter of the message around it".into());
            }
            body = base64_lines(&crate::imap::fetch::part_bytes(&raw, &root).map_err(|_| "replace: unknown Content-Transfer-Encoding".to_string())?);
            (encoding, keep_encoding) = (Some("base64".into()), false);
        } else if encoding.is_none() && !body.is_ascii() {
            (encoding, keep_encoding) = (Some("8bit".into()), false);
        }
        let mut fields = vec![];
        // Without a type it's text, but in a digest it wouldn't be.
        if !root.explicit_type {
            fields.extend_from_slice(b"Content-Type: text/plain\r\n");
        }
        let anew = |name: &str| (!keep_encoding && name.eq_ignore_ascii_case("content-transfer-encoding")) || (!root.explicit_type && name.eq_ignore_ascii_case("content-type"));
        for f in root.fields.iter().filter(|f| is_content(&f.name) && !anew(&f.name)) {
            fields.extend(field(&raw, f));
        }
        if let Some(e) = encoding.filter(|_| !keep_encoding) {
            fields.extend_from_slice(format!("Content-Transfer-Encoding: {e}\r\n").as_bytes());
        }
        Ok(Entity { fields, body })
    }
}

/// A mailbox-list (RFC 5322 §3.4) written out anew; `None` where it isn't
/// one.
pub fn mailboxes(list: &str) -> Option<String> {
    if list.len() > MAX_VALUE || list.chars().any(|c| c.is_control() && !c.is_whitespace()) {
        return None;
    }
    let all = mime::parse_addresses(list.as_bytes());
    let written: Option<Vec<String>> = all
        .iter()
        .map(|a| {
            let addr = format!("{}@{}", std::str::from_utf8(a.mailbox.as_deref()?).ok()?, std::str::from_utf8(a.host.as_deref()?).ok()?);
            // The parser joins what's apart (`<a b@c>`).
            crate::util::normalize_address(&addr).filter(|_| list.contains(&addr) && !addr.contains(['"', '(', ')', ';', ':', '\\']))?;
            let name = a.name.as_deref().map(mime::decode_rfc2047).unwrap_or_default();
            let name: String = name.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
            Some(match name.trim() {
                "" => format!("<{addr}>"),
                n if n.is_ascii() => format!("\"{}\" <{addr}>", n.replace('\\', "\\\\").replace('"', "\\\"")),
                n => format!("{} <{addr}>", folded(n, 6)),
            })
        })
        .collect();
    written.filter(|w| !w.is_empty()).map(|w| w.join(",\r\n "))
}

/// New values for the fields of a message replaced whole.
#[derive(Default)]
pub struct Renamed {
    pub subject: Option<String>,
    /// As [`mailboxes`] writes it.
    pub from: Option<String>,
}

/// `raw` with `new` in place of `part`. Where that's a message rather than a
/// part of one (`message`), its other fields stay, the old Subject and From
/// as Original-Subject and Original-From where `renamed` has new ones.
pub fn replaced(raw: &[u8], part: &Part, message: bool, new: &Entity, renamed: &Renamed) -> Vec<u8> {
    let mut head = opening(raw, part, message).to_vec();
    if message {
        let subject = renamed.subject.as_deref().map(|s| format!("Subject: {}\r\n", folded(cut(s, MAX_VALUE), 9)));
        let from = renamed.from.as_deref().map(|f| format!("From: {f}\r\n"));
        let mut anew = [("subject", "Original-Subject", subject), ("from", "Original-From", from)].map(|(name, old, new)| (name, old, new.is_some(), new));
        for f in part.fields.iter().filter(|f| !is_content(&f.name)) {
            match anew.iter_mut().find(|(name, _, given, _)| *given && f.name.eq_ignore_ascii_case(name)) {
                Some((_, old, _, new)) => {
                    head.extend_from_slice(new.take().unwrap_or_default().as_bytes());
                    head.extend_from_slice(format!("{old}:").as_bytes());
                    push_line(&mut head, &raw[f.value_start..f.end]);
                }
                None => push_line(&mut head, &raw[f.start..f.end]),
            }
        }
        for (_, _, _, new) in anew {
            head.extend_from_slice(new.unwrap_or_default().as_bytes());
        }
        if !part.fields.iter().any(|f| f.name.eq_ignore_ascii_case("mime-version")) {
            head.extend_from_slice(b"MIME-Version: 1.0\r\n");
        }
    }
    head.extend_from_slice(&new.fields);
    splice(raw, &[(part, head, &new.body)])
}

/// What ends the delimiter before a part, or the header of the part around a
/// message, where the message that came was cut short there.
fn opening(raw: &[u8], part: &Part, message: bool) -> &'static [u8] {
    match &raw[..part.start] {
        [] | [.., b'\n', b'\n'] | [.., b'\n', b'\r', b'\n'] => b"",
        [.., b'\n'] if !message => b"",
        _ if !message => b"\r\n",
        [.., b'\n'] => b"\r\n",
        _ => b"\r\n\r\n",
    }
}

/// `raw` with new headers and bodies for these parts, in message order.
fn splice(raw: &[u8], parts: &[(&Part, Vec<u8>, &Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len() + parts.iter().map(|(_, h, b)| h.len() + b.len() + 2).sum::<usize>());
    let mut at = 0;
    for (part, head, body) in parts {
        out.extend_from_slice(&raw[at..part.start]);
        out.extend_from_slice(head);
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(body);
        at = part.end;
        // An empty part has no line break before the delimiter after it.
        if at < raw.len() && !raw[at..].starts_with(b"\r\n") && !raw[at..].starts_with(b"\n") {
            out.extend_from_slice(b"\r\n");
        }
    }
    out.extend_from_slice(&raw[at..]);
    if !out.ends_with(b"\n") {
        out.extend_from_slice(b"\r\n");
    }
    out
}

/// `; name=value`, in RFC 2231's form where it isn't ASCII.
fn param(name: &str, value: &str) -> String {
    let value: String = value.chars().filter(|c| !c.is_control()).take(MAX_NAME).collect();
    if value.is_ascii() {
        return format!(";\r\n {name}=\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""));
    }
    let encoded: String = value.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-._".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect();
    format!(";\r\n {name}*=utf-8''{encoded}")
}

/// `name` with the ending of files of type `to`.
fn renamed(name: &str, to: &str) -> String {
    let ending = match to {
        "application/pdf" => "pdf",
        "image/jpeg" => "jpg",
        "image/png" => "png",
        _ => "txt",
    };
    let stem = name.rsplit_once('.').map_or(name, |(s, _)| s);
    let stem: String = stem.chars().take(MAX_NAME - 4).collect();
    format!("{stem}.{ending}")
}

/// `raw` with these parts converted; `message` as for [`replaced`].
pub fn converted(raw: &[u8], parts: &[(&Part, bool, Converted)]) -> Vec<u8> {
    const REMADE: [&str; 5] = ["content-type", "content-transfer-encoding", "content-disposition", "content-md5", "content-length"];
    let bodies: Vec<Vec<u8>> = parts.iter().map(|(_, _, c)| base64_lines(&c.data)).collect();
    let made: Vec<(&Part, Vec<u8>, &Vec<u8>)> = parts
        .iter()
        .zip(&bodies)
        .map(|((part, message, c), body)| {
            let mut head = opening(raw, part, *message).to_vec();
            for f in part.fields.iter().filter(|f| !REMADE.iter().any(|n| f.name.eq_ignore_ascii_case(n))) {
                push_line(&mut head, &raw[f.start..f.end]);
            }
            if *message && !part.fields.iter().any(|f| f.name.eq_ignore_ascii_case("mime-version")) {
                head.extend_from_slice(b"MIME-Version: 1.0\r\n");
            }
            let same = format!("{}/{}", part.ctype, part.csub).eq_ignore_ascii_case(c.to);
            let name = |params: &[(String, String)], n: &str| mime::param_text(params, n).map(|v| if same { v } else { renamed(&v, c.to) });
            let mut ctype = format!("Content-Type: {}", c.to);
            for (k, v) in &c.params {
                ctype.push_str(&param(&k.to_ascii_lowercase(), v));
            }
            if let Some(n) = name(&part.params, "name") {
                ctype.push_str(&param("name", &n));
            }
            head.extend_from_slice(ctype.as_bytes());
            head.extend_from_slice(b"\r\nContent-Transfer-Encoding: base64\r\n");
            if let Some((kind, params)) = part.header(raw, "content-disposition").and_then(|v| mime::parse_disposition(&v)) {
                let mut disposition = format!("Content-Disposition: {}", if kind.eq_ignore_ascii_case("inline") { "inline" } else { "attachment" });
                if let Some(n) = name(&params, "filename") {
                    disposition.push_str(&param("filename", &n));
                }
                head.extend_from_slice(disposition.as_bytes());
                head.extend_from_slice(b"\r\n");
            }
            (*part, head, body)
        })
        .collect();
    splice(raw, &made)
}

/// What `enclose` puts around a message.
pub struct Cover<'a> {
    pub text: &'a str,
    pub subject: Option<&'a str>,
    /// Names of the fields copied from the message.
    pub headers: &'a [String],
    pub owner: &'a str,
    pub now: i64,
}

/// `raw`, byte for byte, as an attachment of a new message (RFC 5703 §6).
pub fn enclosed(raw: &[u8], cover: &Cover) -> Vec<u8> {
    // Only its header, however much there is in it.
    let root = mime::parse(&raw[..crate::submit::header_end(raw)]);
    let copy = |name: &str| -> Vec<u8> { root.fields.iter().filter(|f| f.name.eq_ignore_ascii_case(name)).flat_map(|f| field(raw, f)).collect() };
    let mut head = vec![];
    let mut done: Vec<String> = vec!["mime-version".into()];
    let own = [
        ("from", format!("From: <{}>\r\n", cover.owner)),
        ("date", format!("Date: {}\r\n", crate::time::rfc2822(cover.now))),
        ("message-id", format!("Message-ID: <{}@{}>\r\n", uuid::Uuid::new_v4().simple(), crate::util::domain_of(cover.owner))),
    ];
    for (name, made) in own {
        let copied = if cover.headers.iter().any(|h| h.eq_ignore_ascii_case(name)) { copy(name) } else { vec![] };
        head.extend(if copied.is_empty() { made.into_bytes() } else { copied });
        done.push(name.into());
    }
    head.extend(match cover.subject {
        Some(s) => format!("Subject: {}\r\n", folded(cut(s, MAX_VALUE), 9)).into_bytes(),
        None => copy("subject"),
    });
    done.push("subject".into());
    for name in cover.headers.iter().map(|h| h.to_ascii_lowercase()) {
        if is_field_name(&name) && !is_content(&name) && !done.contains(&name) {
            head.extend(copy(&name));
            done.push(name);
        }
    }
    let boundary = format!("sieve-{}", crate::util::random_token());
    let eight = if raw.is_ascii() { "" } else { "Content-Transfer-Encoding: 8bit\r\n" };
    let text = Entity::text(cover.text, std::slice::from_ref(&boundary));
    let mut out = Vec::with_capacity(raw.len() + head.len() + text.body.len() + 512);
    out.extend_from_slice(&head);
    out.extend_from_slice(format!("MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"{boundary}\"\r\n{eight}\r\n--{boundary}\r\n").as_bytes());
    out.extend_from_slice(&text.fields);
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(&text.body);
    out.extend_from_slice(format!("\r\n--{boundary}\r\nContent-Type: message/rfc822\r\n{eight}\r\n").as_bytes());
    out.extend_from_slice(raw);
    out.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    out
}
