//! The message an Email/set `create` object describes (RFC 8621 §4.6):
//! header fields as convenience properties (`from`, `subject`) or
//! `header:<name>` in any of the parsed forms (§4.1.2), and the body as
//! `bodyStructure` or as `textBody`, `htmlBody` and `attachments`.
//!
//! What can't be used is refused by name rather than left out: a client
//! told `created` takes the message to be all it asked for.
use super::mail::{blob_bytes, encode_header_text, set_error};
use super::{Ctx, MethodError};
use base64::Engine;
use serde_json::{json, Map, Value};
use std::collections::HashMap;

/// As deep and as many as `crate::mime` reads back.
const MAX_DEPTH: usize = 30;
const MAX_PARTS: usize = 1000;
const MAX_NAME: usize = 300;
/// RFC 5322 §2.1.1, without the CRLF.
const MAX_LINE: usize = 998;

const PART_KEYS: [&str; 11] = ["partId", "blobId", "size", "name", "type", "charset", "disposition", "cid", "language", "location", "subParts"];
/// Properties of a new Email that aren't header fields.
const EMAIL_KEYS: [&str; 9] = ["mailboxIds", "keywords", "receivedAt", "bodyStructure", "bodyValues", "textBody", "htmlBody", "attachments", "headers"];

fn invalid(property: &str, why: impl Into<String>) -> Value {
    let mut e = set_error("invalidProperties", why);
    e["properties"] = json!([property]);
    e
}

/// The message, or the SetError for why there is none.
pub(super) async fn build(ctx: &Ctx, obj: &Map<String, Value>) -> Result<Result<Vec<u8>, Value>, MethodError> {
    let (mut head, claimed) = match message_headers(ctx, obj) {
        Ok(h) => h,
        Err(e) => return Ok(Err(e)),
    };
    let (property, root, extra) = match structure(obj) {
        Ok(s) => s,
        Err(e) => return Ok(Err(e)),
    };
    let mut wanted = vec![];
    if let Err(e) = blob_ids(&root, 0, &mut 0, &mut wanted) {
        return Ok(Err(invalid(property, e)));
    }
    let max = ctx.state.settings().limits.max_message_bytes;
    let mut blobs: HashMap<String, Vec<u8>> = HashMap::new();
    let (mut missing, mut total) = (vec![], 0u64);
    for id in wanted {
        if !blobs.contains_key(&id) {
            match blob_bytes(&ctx.state, &ctx.account, &ctx.id(&id)).await? {
                Some(b) => {
                    blobs.insert(id.clone(), b);
                }
                None => {
                    if !missing.contains(&id) {
                        missing.push(id);
                    }
                    continue;
                }
            }
        }
        // Counted each time it's used: one blob may be in many parts.
        total += blobs[&id].len() as u64;
        if total > max {
            return Ok(Err(set_error("tooLarge", "The attachments are larger than maxSizeAttachmentsPerEmail")));
        }
    }
    if !missing.is_empty() {
        let mut e = set_error("blobNotFound", "Blob not found");
        e["notFound"] = json!(missing);
        return Ok(Err(e));
    }
    let values = extra.as_ref().or_else(|| obj.get("bodyValues").and_then(Value::as_object));
    let (part_head, body) = match part(&root, values, &blobs, &claimed) {
        Ok(p) => p,
        Err(e) => return Ok(Err(invalid(property, e))),
    };
    head.push_str("MIME-Version: 1.0\r\n");
    head.push_str(&part_head);
    head.push_str("\r\n");
    let mut out = head.into_bytes();
    out.extend_from_slice(&body);
    if !out.ends_with(b"\r\n") {
        out.extend_from_slice(b"\r\n");
    }
    Ok(Ok(out))
}

/// The message's own header fields, and the lowercase names given.
fn message_headers(ctx: &Ctx, obj: &Map<String, Value>) -> Result<(String, Vec<String>), Value> {
    let mut h = String::new();
    let mut claimed: Vec<String> = vec![];
    for (key, name, form) in [
        ("from", "From", "asAddresses"),
        ("to", "To", "asAddresses"),
        ("cc", "Cc", "asAddresses"),
        ("bcc", "Bcc", "asAddresses"),
        ("replyTo", "Reply-To", "asAddresses"),
        ("sender", "Sender", "asAddresses"),
        ("subject", "Subject", "asText"),
        ("sentAt", "Date", "asDate"),
        ("messageId", "Message-ID", "asMessageIds"),
        ("inReplyTo", "In-Reply-To", "asMessageIds"),
        ("references", "References", "asMessageIds"),
    ] {
        let Some(v) = obj.get(key).filter(|v| !v.is_null()) else { continue };
        if let Some(line) = field(name, form, v).map_err(|e| invalid(key, e))? {
            h.push_str(&line);
            claimed.push(name.to_ascii_lowercase());
        }
    }
    for (key, v) in obj.iter().filter(|(_, v)| !v.is_null()) {
        if EMAIL_KEYS.contains(&key.as_str()) || ["from", "to", "cc", "bcc", "replyTo", "sender", "subject", "sentAt", "messageId", "inReplyTo", "references"].contains(&key.as_str()) {
            continue;
        }
        if !key.starts_with("header:") {
            return Err(invalid(key, format!("{key} can't be set")));
        }
        let (name, lines) = header_property(key, v).map_err(|e| invalid(key, e))?;
        if name.starts_with("content-") || name == "mime-version" {
            return Err(invalid(key, "Content fields go on the body parts"));
        }
        if claimed.contains(&name) {
            return Err(invalid(key, format!("{name} is given twice")));
        }
        if !lines.is_empty() {
            h.push_str(&lines);
            claimed.push(name);
        }
    }
    // Not allowed on creation (RFC 8621 §4.6), but taken before `header:`
    // properties were.
    for x in obj.get("headers").and_then(Value::as_array).into_iter().flatten() {
        let (Some(n), Some(v)) = (x["name"].as_str(), x["value"].as_str()) else { continue };
        let (name, line) = header_property(&format!("header:{n}"), &json!(v.replace(['\r', '\n'], " "))).map_err(|e| invalid("headers", e))?;
        if !claimed.contains(&name) && name != "from" && name != "mime-version" && !name.starts_with("content-") {
            h.push_str(&line);
        }
    }
    if !claimed.iter().any(|c| c == "from") {
        h.push_str(&format!("From: {}\r\n", ctx.account.email));
    }
    if !claimed.iter().any(|c| c == "date") {
        h.push_str(&format!("Date: {}\r\n", chrono::Utc::now().to_rfc2822()));
    }
    if !claimed.iter().any(|c| c == "message-id") {
        h.push_str(&format!("Message-ID: <{}@{}>\r\n", uuid::Uuid::new_v4().simple(), ctx.state.hostname()));
    }
    Ok((h, claimed))
}

/// A `header:<name>[:<form>][:all]` property: the lowercase name and the
/// lines it stands for.
fn header_property(key: &str, v: &Value) -> Result<(String, String), String> {
    let mut it = key.strip_prefix("header:").unwrap_or_default().split(':');
    let name = it.next().unwrap_or_default();
    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_graphic()) {
        return Err("not a header field name".into());
    }
    let rest: Vec<&str> = it.collect();
    let (form, all) = match rest[..] {
        [] => ("asRaw", false),
        ["all"] => ("asRaw", true),
        [f] => (f, false),
        [f, "all"] => (f, true),
        _ => return Err("not a header property".into()),
    };
    let mut lines = String::new();
    let one = std::slice::from_ref(v);
    for v in if all { v.as_array().ok_or("needs an array")?.as_slice() } else { one } {
        lines.push_str(&field(name, form, v)?.unwrap_or_default());
    }
    Ok((name.to_ascii_lowercase(), lines))
}

/// One header field line from its value in `form` (RFC 8621 §4.1.2); none
/// for an empty list.
fn field(name: &str, form: &str, v: &Value) -> Result<Option<String>, String> {
    let string = || v.as_str().ok_or_else(|| "needs a string".to_string());
    let strings = || v.as_array().and_then(|a| a.iter().map(Value::as_str).collect::<Option<Vec<_>>>()).ok_or_else(|| "needs an array of strings".to_string());
    let bracketed = |sep: &str| -> Result<String, String> {
        Ok(strings()?.iter().map(|x| format!("<{}>", x.replace(['<', '>', '\r', '\n', ' '], ""))).collect::<Vec<_>>().join(sep))
    };
    let value = match form {
        "asRaw" => string()?.to_string(),
        "asText" => encode_header_text(string()?),
        "asAddresses" => addresses(v)?,
        "asGroupedAddresses" => {
            let mut groups = vec![];
            for g in v.as_array().ok_or("needs an array")? {
                let list = addresses(&g["addresses"])?;
                groups.push(match g["name"].as_str() {
                    Some(n) => format!("{}: {list};", phrase(n)),
                    None => list,
                });
            }
            groups.join(", ")
        }
        "asMessageIds" => bracketed(" ")?,
        "asURLs" => bracketed(", ")?,
        "asDate" => chrono::DateTime::parse_from_rfc3339(string()?).map_err(|_| "needs a date")?.to_rfc2822(),
        _ => return Err(format!("no such form {form}")),
    };
    if value.is_empty() && form != "asRaw" && form != "asText" {
        return Ok(None);
    }
    // A line break that isn't folding would start another field, or the body.
    let b = value.as_bytes();
    let fits = b.iter().enumerate().all(|(i, c)| match c {
        0 => false,
        b'\r' => b.get(i + 1) == Some(&b'\n'),
        b'\n' => i > 0 && b[i - 1] == b'\r' && matches!(b.get(i + 1), Some(b' ' | b'\t')),
        _ => true,
    });
    if !fits {
        return Err("has a line break or NUL".into());
    }
    let space = if value.starts_with([' ', '\t']) { "" } else { " " };
    Ok(Some(format!("{name}:{space}{value}\r\n")))
}

fn phrase(name: &str) -> String {
    if name.is_ascii() {
        format!("\"{}\"", name.replace(|c: char| c == '"' || c == '\\' || c.is_control(), ""))
    } else {
        encode_header_text(name)
    }
}

fn addresses(v: &Value) -> Result<String, String> {
    let mut out = vec![];
    for x in v.as_array().ok_or("needs an array of addresses")? {
        let email = x["email"].as_str().ok_or("address needs an email")?;
        let email = crate::util::normalize_address(email).ok_or_else(|| format!("invalid address {email}"))?;
        out.push(match x["name"].as_str().filter(|n| !n.trim().is_empty()) {
            Some(n) => format!("{} <{email}>", phrase(n)),
            None => email,
        });
    }
    Ok(out.join(", "))
}

/// The body as one EmailBodyPart, the property it came from, and body
/// values of its own where the Email's don't apply.
#[allow(clippy::type_complexity)]
fn structure(obj: &Map<String, Value>) -> Result<(&'static str, Value, Option<Map<String, Value>>), Value> {
    let given = |k: &str| obj.get(k).filter(|v| !v.is_null());
    if let Some(root) = given("bodyStructure") {
        return match ["textBody", "htmlBody", "attachments"].iter().find(|k| given(k).is_some()) {
            Some(k) => Err(invalid(k, format!("{k} can't be given with bodyStructure"))),
            None => Ok(("bodyStructure", root.clone(), None)),
        };
    }
    let list = |k: &'static str| -> Result<Vec<Value>, Value> {
        match given(k) {
            None => Ok(vec![]),
            Some(Value::Array(a)) if a.iter().all(Value::is_object) => Ok(a.clone()),
            Some(_) => Err(invalid(k, format!("{k} needs an array of parts"))),
        }
    };
    let mut texts = vec![];
    for (key, kind) in [("textBody", "text/plain"), ("htmlBody", "text/html")] {
        let mut l = list(key)?;
        if l.len() > 1 {
            return Err(invalid(key, format!("{key} takes one part")));
        }
        if let Some(mut p) = l.pop() {
            match p["type"].as_str() {
                None => p["type"] = json!(kind),
                Some(t) if t.eq_ignore_ascii_case(kind) => {}
                Some(_) => return Err(invalid(key, format!("{key} must be {kind}"))),
            }
            texts.push(p);
        }
    }
    let mut attached = list("attachments")?;
    for a in &mut attached {
        if a["type"].is_null() {
            a["type"] = json!("application/octet-stream");
        }
        if a["disposition"].is_null() {
            a["disposition"] = json!("attachment");
        }
    }
    let property = if attached.is_empty() { "textBody" } else { "attachments" };
    let mut own = None;
    let main = match texts.len() {
        0 => {
            own = Some(Map::from_iter([("empty".to_string(), json!({"value": ""}))]));
            json!({"type": "text/plain", "partId": "empty"})
        }
        1 => texts.remove(0),
        _ => json!({"type": "multipart/alternative", "subParts": texts}),
    };
    if attached.is_empty() {
        return Ok((property, main, own));
    }
    attached.insert(0, main);
    Ok((property, json!({"type": "multipart/mixed", "subParts": attached}), own))
}

fn blob_ids(p: &Value, depth: usize, count: &mut usize, out: &mut Vec<String>) -> Result<(), String> {
    *count += 1;
    if depth > MAX_DEPTH || *count > MAX_PARTS {
        return Err("too many parts".into());
    }
    if let Some(b) = p["blobId"].as_str() {
        if !p["partId"].is_null() {
            return Err("a part has a partId or a blobId, not both".into());
        }
        out.push(b.to_string());
    }
    for s in p["subParts"].as_array().into_iter().flatten() {
        blob_ids(s, depth + 1, count, out)?;
    }
    Ok(())
}

/// A MIME parameter: quoted, or RFC 2231 where it isn't ASCII.
fn parameter(name: &str, value: &str) -> String {
    if value.is_ascii() {
        let v: String = value.chars().filter(|c| !c.is_control()).collect();
        return format!(";\r\n\t{name}=\"{}\"", v.replace('\\', "\\\\").replace('"', "\\\""));
    }
    let mut out = format!(";\r\n\t{name}*=UTF-8''");
    for b in value.bytes().filter(|b| !b.is_ascii_control()) {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn token(s: &str) -> bool {
    !s.is_empty() && s.len() <= 100 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$&-^_.+".contains(&b))
}

/// An EmailBodyPart's header lines and encoded body. `claimed`: fields the
/// message itself has, which its outermost part can't have too.
fn part(p: &Value, values: Option<&Map<String, Value>>, blobs: &HashMap<String, Vec<u8>>, claimed: &[String]) -> Result<(String, Vec<u8>), String> {
    let o = p.as_object().ok_or("a part must be an object")?;
    let get = |k: &str| o.get(k).filter(|v| !v.is_null());
    let string = |k: &str| get(k).map(|v| v.as_str().ok_or_else(|| format!("{k} must be a string"))).transpose();
    if let Some((k, _)) = o.iter().find(|(k, v)| !v.is_null() && !PART_KEYS.contains(&k.as_str()) && !k.starts_with("header:")) {
        return Err(format!("{k} can't be set on a part"));
    }
    let subs = get("subParts").map(|v| v.as_array().ok_or("subParts must be an array")).transpose()?;
    let kind = string("type")?.unwrap_or(if subs.is_some() { "multipart/mixed" } else { "text/plain" }).to_ascii_lowercase();
    if !kind.split_once('/').is_some_and(|(a, b)| token(a) && token(b)) {
        return Err("not a media type".into());
    }
    let mut h = format!("Content-Type: {kind}");
    let mut seen: Vec<String> = claimed.to_vec();
    seen.extend(["content-type".to_string(), "content-transfer-encoding".to_string()]);

    let name = string("name")?;
    if name.is_some_and(|n| n.len() > MAX_NAME) {
        return Err("name is too long".into());
    }
    let (body, encoding) = match (subs, string("partId")?, string("blobId")?) {
        (Some(subs), None, None) => {
            if !kind.starts_with("multipart/") || subs.is_empty() {
                return Err("subParts are for a multipart, which needs some".into());
            }
            let boundary = format!("=_picacho_{}", uuid::Uuid::new_v4().simple());
            h.push_str(&parameter("boundary", &boundary));
            let mut body = vec![];
            for s in subs {
                let (head, content) = part(s, values, blobs, &[])?;
                body.extend_from_slice(format!("--{boundary}\r\n{head}\r\n").as_bytes());
                body.extend_from_slice(&content);
                body.extend_from_slice(b"\r\n");
            }
            body.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
            (body, None)
        }
        _ if kind.starts_with("multipart/") => return Err("a multipart needs subParts".into()),
        (None, Some(id), None) => {
            if !kind.starts_with("text/") {
                return Err("only text can be in bodyValues".into());
            }
            let v = values.and_then(|m| m.get(id)).ok_or_else(|| format!("no body value {id}"))?;
            if v["isTruncated"] == true || v["isEncodingProblem"] == true {
                return Err(format!("body value {id} isn't whole"));
            }
            let text = v["value"].as_str().ok_or_else(|| format!("no body value {id}"))?;
            h.push_str("; charset=utf-8");
            (quoted_printable(text).into_bytes(), Some("quoted-printable"))
        }
        (None, None, Some(id)) => {
            let data = blobs.get(id).ok_or("blob not found")?;
            if let Some(c) = string("charset")?.filter(|_| kind.starts_with("text/")) {
                if !token(c) {
                    return Err("not a charset".into());
                }
                h.push_str(&format!("; charset={c}"));
            }
            if kind == "message/rfc822" {
                // RFC 2046 §5.2.1: only 7bit, 8bit or binary.
                let data = crate::util::normalize_crlf(data);
                let lines = data.split(|b| *b == b'\n').all(|l| l.len() <= MAX_LINE + 1 && !l.strip_suffix(b"\r").unwrap_or(l).iter().any(|b| *b == b'\r' || *b == 0));
                if !lines {
                    return Err("the attached message can't be sent unencoded".into());
                }
                let encoding = if data.is_ascii() { "7bit" } else { "8bit" };
                (data, Some(encoding))
            } else {
                let enc = base64::engine::general_purpose::STANDARD.encode(data);
                let mut body = Vec::with_capacity(enc.len() + enc.len() / 38);
                for (i, l) in enc.as_bytes().chunks(76).enumerate() {
                    if i > 0 {
                        body.extend_from_slice(b"\r\n");
                    }
                    body.extend_from_slice(l);
                }
                (body, Some("base64"))
            }
        }
        _ => return Err("a part needs one of partId, blobId and subParts".into()),
    };
    if let Some(n) = name {
        h.push_str(&parameter("name", n));
    }
    h.push_str("\r\n");
    if let Some(e) = encoding {
        h.push_str(&format!("Content-Transfer-Encoding: {e}\r\n"));
    }
    if let Some(d) = string("disposition")? {
        if !token(d) {
            return Err("not a disposition".into());
        }
        let file = name.map(|n| parameter("filename", n)).unwrap_or_default();
        h.push_str(&format!("Content-Disposition: {d}{file}\r\n"));
        seen.push("content-disposition".into());
    }
    if let Some(c) = string("cid")? {
        let c = c.trim_matches(['<', '>']);
        if c.is_empty() || !c.bytes().all(|b| b.is_ascii_graphic() && !b"<>".contains(&b)) {
            return Err("not a cid".into());
        }
        h.push_str(&format!("Content-ID: <{c}>\r\n"));
        seen.push("content-id".into());
    }
    if let Some(l) = get("language") {
        let tags: Option<Vec<&str>> = l.as_array().and_then(|a| a.iter().map(Value::as_str).collect());
        let tags = tags.filter(|t| t.iter().all(|t| token(t))).ok_or("language needs language tags")?;
        if !tags.is_empty() {
            h.push_str(&format!("Content-Language: {}\r\n", tags.join(", ")));
            seen.push("content-language".into());
        }
    }
    if let Some(l) = string("location")? {
        if l.is_empty() || !l.bytes().all(|b| b.is_ascii_graphic()) {
            return Err("not a location".into());
        }
        h.push_str(&format!("Content-Location: {l}\r\n"));
        seen.push("content-location".into());
    }
    for (k, v) in o.iter().filter(|(k, v)| k.starts_with("header:") && !v.is_null()) {
        let (name, lines) = header_property(k, v).map_err(|e| format!("{k}: {e}"))?;
        if seen.contains(&name) {
            return Err(format!("{name} is given twice, or is the server's to set"));
        }
        h.push_str(&lines);
        seen.push(name);
    }
    Ok((h, body))
}

/// `s` in quoted-printable (RFC 2045 §6.7), its line breaks as CRLF.
fn quoted_printable(s: &str) -> String {
    let mut out = String::new();
    for (n, line) in s.replace("\r\n", "\n").split('\n').enumerate() {
        if n > 0 {
            out.push_str("\r\n");
        }
        let mut width = 0;
        let bytes = line.as_bytes();
        for (i, &b) in bytes.iter().enumerate() {
            let last = i + 1 == bytes.len();
            let enc = if ((b == b' ' || b == b'\t') && last) || b == b'=' || b >= 0x7f || (b < 0x20 && b != b'\t') {
                format!("={b:02X}")
            } else {
                (b as char).to_string()
            };
            if width + enc.len() > 75 {
                out.push_str("=\r\n");
                width = 0;
            }
            width += enc.len();
            out.push_str(&enc);
        }
    }
    out
}
