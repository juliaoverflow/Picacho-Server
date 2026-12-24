//! Changes a script makes to a message's header (`editheader`, RFC 5293).
//! Fields that aren't touched keep their bytes, so signatures over them
//! still hold.
use super::interp::is_field_name;

/// A script may loop over parts: without a limit, it could grow the header
/// for as long as it's let run.
const MAX_CHANGES: usize = 64;
/// The longest value `addheader` takes (RFC 5293 §4: at least 998).
const MAX_VALUE: usize = 8 * 1024;
/// A line folded before this many characters (RFC 5322 §2.1.1).
const LINE: usize = 76;

/// Fields a script can't delete: RFC 5293 §6 names the first two, and
/// Delivered-To is how a forwarding loop is noticed (RFC 9228).
const KEPT: [&str; 3] = ["received", "auto-submitted", "delivered-to"];

pub struct Header {
    fields: Vec<(String, Vec<u8>)>,
    changes: usize,
}

/// Where the header's lines end: before the empty line.
fn end_of(raw: &[u8]) -> usize {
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
                Some((_, bytes)) if line.starts_with(b" ") || line.starts_with(b"\t") => bytes.extend_from_slice(line),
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
        let field = (name.to_ascii_lowercase(), format!("{name}: {}\r\n", folded(value, name.len() + 2)).into_bytes());
        if last { self.fields.push(field) } else { self.fields.insert(0, field) }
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
        if KEPT.contains(&name.as_str()) {
            return Ok(());
        }
        let mut at: Vec<usize> = (0..self.fields.len()).filter(|i| self.fields[*i].0 == name).collect();
        if let Some(n) = index {
            // §5: counted first, matched after.
            let i = if last { at.len().checked_sub(n) } else { n.checked_sub(1) };
            at = i.and_then(|i| at.get(i).copied()).into_iter().collect();
        }
        for i in at.into_iter().rev() {
            let value = super::deliver::headers(&self.fields[i].1).pop().map(|(_, v)| v).unwrap_or_default();
            if matches(&value) {
                self.fields.remove(i);
            }
        }
        Ok(())
    }
}

/// `value` as a header field's: on one line or folded, and encoded (RFC
/// 2047) where it isn't ASCII. `used` is what its first line already has.
fn folded(value: &str, used: usize) -> String {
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
