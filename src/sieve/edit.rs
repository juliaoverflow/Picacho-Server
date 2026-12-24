//! Changes a script makes to a message: to its header (`editheader`, RFC
//! 5293), whose untouched fields keep their bytes, so signatures over them
//! still hold, or to all of it (compose.rs).
use super::interp::is_field_name;
use std::borrow::Cow;
use std::sync::Arc;

/// A script may loop over parts: without a limit, it could grow the header
/// for as long as it's let run.
const MAX_CHANGES: usize = 64;
/// The longest value `addheader` takes (RFC 5293 §4: at least 998).
pub(super) const MAX_VALUE: usize = 8 * 1024;
/// A line folded before this many characters (RFC 5322 §2.1.1).
const LINE: usize = 76;

/// Fields a script can't delete: RFC 5293 §6 names the first two, and
/// Delivered-To is how a forwarding loop is noticed (RFC 9228).
const KEPT: [&str; 3] = ["received", "auto-submitted", "delivered-to"];
/// What `replace` keeps the old fields as, which a script can't touch (RFC
/// 5703 §5).
const ORIGINALS: [&str; 2] = ["original-subject", "original-from"];

/// A message as a script changed it: another header on the message that
/// came, or a new message, whose header may have been changed again.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Edit {
    pub(crate) message: Option<Arc<Vec<u8>>>,
    pub(crate) header: Option<Arc<Vec<u8>>>,
    /// How often its body was changed. With only the header changed it's
    /// still the same message (RFC 5293 §7).
    pub version: usize,
}

impl Edit {
    /// The message, where `raw` is the one that came.
    pub fn apply<'a>(&'a self, raw: &'a [u8]) -> Cow<'a, [u8]> {
        let message = self.message.as_ref().map_or(raw, |m| m.as_slice());
        self.header.as_ref().map_or(Cow::Borrowed(message), |h| Cow::Owned(with_header(message, h)))
    }
}

pub struct Header {
    fields: Vec<(String, Vec<u8>)>,
    pub(super) changes: usize,
}

/// Where the header's lines end: before the empty line.
pub(super) fn end_of(raw: &[u8]) -> usize {
    if raw.starts_with(b"\r\n") {
        return 0;
    }
    raw.windows(4).position(|w| w == b"\r\n\r\n").map_or(raw.len(), |p| p + 2)
}

impl Header {
    pub fn of(raw: &[u8]) -> Self {
        let mut fields: Vec<(String, Vec<u8>)> = vec![];
        for line in raw[..end_of(raw)].split_inclusive(|b| *b == b'\n') {
            match fields.last_mut() {
                // One without a colon isn't a field: it stays with the one before.
                Some((_, bytes)) if line.starts_with(b" ") || line.starts_with(b"\t") || !line.contains(&b':') => bytes.extend_from_slice(line),
                _ => {
                    let name = line.split(|b| *b == b':').next().unwrap_or_default();
                    fields.push((String::from_utf8_lossy(name).trim().to_ascii_lowercase(), line.to_vec()));
                }
            }
        }
        if let Some((_, last)) = fields.last_mut().filter(|(_, l)| !l.ends_with(b"\n")) {
            last.extend_from_slice(b"\r\n");
        }
        Header { fields, changes: 0 }
    }

    pub fn bytes(&self) -> Vec<u8> {
        self.fields.iter().flat_map(|(_, b)| b.iter().copied()).collect()
    }

    fn count(&mut self) -> Result<(), String> {
        self.changes += 1;
        if self.changes > MAX_CHANGES { Err(format!("more than {MAX_CHANGES} header changes")) } else { Ok(()) }
    }

    pub fn add(&mut self, name: &str, value: &str, last: bool) -> Result<(), String> {
        self.count()?;
        if !is_field_name(name) {
            return Err(format!("addheader: \"{name}\" isn't a header field name"));
        }
        if value.len() > MAX_VALUE {
            return Err(format!("addheader: the value is longer than {MAX_VALUE} bytes"));
        }
        if ORIGINALS.iter().any(|n| name.eq_ignore_ascii_case(n)) {
            return Ok(());
        }
        let field = (name.to_ascii_lowercase(), format!("{name}: {}\r\n", folded(value, name.len() + 2)).into_bytes());
        if last {
            self.fields.push(field);
            return Ok(());
        }
        // A first line that starts with a space isn't a field's, but would
        // be this one's.
        if let Some((_, first)) = self.fields.first_mut() {
            let spaces = first.iter().take_while(|b| b" \t".contains(b)).count();
            first.drain(..spaces);
            if first.starts_with(b"\r\n") {
                self.fields.remove(0);
            }
        }
        self.fields.insert(0, field);
        Ok(())
    }

    /// Deletes the fields called `name` whose value `matches`: all of them,
    /// or only the `index`th, counted from the end with `last`.
    pub fn delete(&mut self, name: &str, index: Option<usize>, last: bool, mut matches: impl FnMut(&str) -> bool) -> Result<(), String> {
        self.count()?;
        if !is_field_name(name) {
            return Err(format!("deleteheader: \"{name}\" isn't a header field name"));
        }
        let name = name.to_ascii_lowercase();
        if KEPT.contains(&name.as_str()) || ORIGINALS.contains(&name.as_str()) {
            return Ok(());
        }
        let mut at: Vec<usize> = (0..self.fields.len()).filter(|i| self.fields[*i].0 == name).collect();
        if let Some(n) = index {
            // §5: counted first, matched after.
            let i = if last { at.len().checked_sub(n) } else { n.checked_sub(1) };
            at = i.and_then(|i| at.get(i).copied()).into_iter().collect();
        }
        let (mut i, mut at) = (0, at.into_iter().peekable());
        self.fields.retain(|(_, field)| {
            let looked_at = at.next_if_eq(&i).is_some();
            i += 1;
            !looked_at || !matches(&super::deliver::headers(field).pop().map(|(_, v)| v).unwrap_or_default())
        });
        Ok(())
    }
}

/// `value` as a header field's: on one line or folded, and encoded (RFC
/// 2047) where it isn't ASCII. `used` is what its first line already has.
pub(super) fn folded(value: &str, used: usize) -> String {
    use base64::Engine;
    let value: String = value.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    let words: Vec<String> = if value.is_ascii() {
        value.split_whitespace().map(String::from).collect()
    } else {
        let mut chunks = vec![String::new()];
        for c in value.trim().chars() {
            if chunks.last().is_some_and(|l| l.len() + c.len_utf8() > 36) {
                chunks.push(String::new());
            }
            chunks.last_mut().expect("starts with one").push(c);
        }
        chunks.iter().map(|c| format!("=?utf-8?B?{}?=", base64::engine::general_purpose::STANDARD.encode(c))).collect()
    };
    let (mut out, mut line) = (String::new(), used);
    for (i, w) in words.iter().enumerate() {
        if i > 0 {
            let fold = line + 1 + w.len() > LINE;
            out.push_str(if fold { "\r\n " } else { " " });
            line = if fold { 1 } else { line + 1 };
        }
        out.push_str(w);
        line += w.len();
    }
    out
}

/// `raw` with `header` in place of its own.
pub fn with_header(raw: &[u8], header: &[u8]) -> Vec<u8> {
    let rest = &raw[end_of(raw)..];
    let mut out = Vec::with_capacity(header.len() + rest.len());
    out.extend_from_slice(header);
    out.extend_from_slice(rest);
    out
}

#[cfg(test)]
#[path = "edit_tests.rs"]
mod tests;
