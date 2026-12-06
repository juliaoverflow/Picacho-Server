//! Full-text pieces of JMAP mail search (RFC 8621 §4.4.1 and §5): the text
//! of a message's body as `body`/`text` filters see it, the search terms a
//! filter holds, and SearchSnippet highlighting.
//!
//! Matching is case-insensitive substring matching, the same as IMAP SEARCH
//! and the trigram full-text index (`message_fts`, src/dbx.rs), so the index
//! can rule messages out without changing what matches.
use serde_json::Value;
use std::ops::Range;

/// Most body text searched per message, as for IMAP SEARCH and the index.
pub(super) const MAX_BODY: usize = 4 << 20;
/// Most distinct terms looked up in the full-text index per query.
pub(super) const MAX_INDEX_TERMS: usize = 16;
/// Most terms highlighted in a snippet.
const MAX_SNIPPET_TERMS: usize = 32;
/// Snippet previews: about this many characters of text (RFC 8621 §5.1
/// "SHOULD be around 200 characters")...
const PREVIEW_CHARS: usize = 200;
/// ...and never more than this many octets, markup and escapes included.
pub(super) const PREVIEW_BYTES: usize = 255;
/// How much text before the first match a preview starts with.
const LEAD_CHARS: usize = 40;
/// Bytes of body around the first match considered when marking a preview.
const WINDOW_BYTES: usize = 2048;

/// The text of a message's body: its text parts, HTML parts converted to
/// text where there's no plain version, at most [`MAX_BODY`] bytes.
pub(super) fn body_text(raw: &[u8]) -> String {
    let mut body = String::new();
    let Some(m) = mail_parser::MessageParser::default().parse(raw) else { return body };
    for t in m.text_bodies() {
        body.push_str(&t);
        body.push('\n');
        if body.len() > MAX_BODY {
            break;
        }
    }
    if body.len() > MAX_BODY {
        body.truncate(body.floor_char_boundary(MAX_BODY));
    }
    body
}

/// The distinct `body` and `text` terms anywhere in `filter`, lowercased,
/// for full-text index lookups (whether under NOT or not: the index answers
/// "may contain", which is just as useful to negate).
pub(super) fn body_terms(filter: &Value) -> Vec<String> {
    fn walk(f: &Value, out: &mut Vec<String>) {
        let Some(o) = f.as_object() else { return };
        for k in ["body", "text"] {
            if let Some(s) = o.get(k).and_then(|v| v.as_str()) {
                let t = s.to_lowercase();
                if !t.is_empty() && !out.contains(&t) {
                    out.push(t);
                }
            }
        }
        for c in o.get("conditions").and_then(|c| c.as_array()).into_iter().flatten() {
            walk(c, out);
        }
    }
    let mut out = vec![];
    walk(filter, &mut out);
    out
}

/// The terms a snippet marks: (in the subject, in the body). `subject`
/// terms mark subjects, `body` terms bodies and `text` terms both; terms
/// under a NOT don't mark anything, since matching them isn't why a message
/// was found.
pub(super) fn snippet_terms(filter: &Value) -> (Vec<String>, Vec<String>) {
    fn add(list: &mut Vec<String>, s: &str) {
        let t = s.to_lowercase();
        if !t.is_empty() && !list.contains(&t) && list.len() < MAX_SNIPPET_TERMS {
            list.push(t);
        }
    }
    fn walk(f: &Value, negated: bool, subject: &mut Vec<String>, body: &mut Vec<String>) {
        let Some(o) = f.as_object() else { return };
        if let Some(op) = o.get("operator").and_then(|v| v.as_str()) {
            let negated = negated ^ (op == "NOT");
            for c in o.get("conditions").and_then(|c| c.as_array()).into_iter().flatten() {
                walk(c, negated, subject, body);
            }
            return;
        }
        if negated {
            return;
        }
        if let Some(s) = o.get("subject").and_then(|v| v.as_str()) {
            add(subject, s);
        }
        if let Some(s) = o.get("body").and_then(|v| v.as_str()) {
            add(body, s);
        }
        if let Some(s) = o.get("text").and_then(|v| v.as_str()) {
            add(subject, s);
            add(body, s);
        }
    }
    let (mut subject, mut body) = (vec![], vec![]);
    walk(filter, false, &mut subject, &mut body);
    (subject, body)
}

/// Escape text for HTML (the only markup in a snippet is `<mark>`).
pub(super) fn escape_html(s: &str, out: &mut String) {
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
}

/// Where the (lowercased) `terms` occur in `text`, ignoring case: sorted,
/// non-overlapping byte ranges of `text`, adjacent or overlapping matches
/// merged.
pub(super) fn match_ranges(text: &str, terms: &[String]) -> Vec<Range<usize>> {
    // The lowercased text, and for each of its bytes the byte offset of the
    // character of `text` it came from (lowercasing can change lengths).
    let mut lower = String::with_capacity(text.len());
    let mut origin: Vec<usize> = Vec::with_capacity(text.len());
    for (i, ch) in text.char_indices() {
        for lc in ch.to_lowercase() {
            let before = lower.len();
            lower.push(lc);
            origin.extend(std::iter::repeat_n(i, lower.len() - before));
        }
    }
    let char_end = |i: usize| i + text[i..].chars().next().map(char::len_utf8).unwrap_or(0);
    let mut ranges: Vec<Range<usize>> = vec![];
    for t in terms.iter().filter(|t| !t.is_empty()) {
        for (at, m) in lower.match_indices(t.as_str()) {
            ranges.push(origin[at]..char_end(origin[at + m.len() - 1]));
        }
    }
    ranges.sort_by_key(|r| (r.start, r.end));
    let mut merged: Vec<Range<usize>> = Vec::with_capacity(ranges.len());
    for r in ranges {
        match merged.last_mut() {
            Some(last) if r.start <= last.end => last.end = last.end.max(r.end),
            _ => merged.push(r),
        }
    }
    merged
}

/// `text`, HTML-escaped, with the matches of `terms` in `<mark>` tags; None
/// when nothing matches.
pub(super) fn highlight(text: &str, terms: &[String]) -> Option<String> {
    let ranges = match_ranges(text, terms);
    if ranges.is_empty() {
        return None;
    }
    let mut out = String::with_capacity(text.len() + ranges.len() * 13);
    let mut at = 0;
    for r in ranges {
        escape_html(&text[at..r.start], &mut out);
        out.push_str("<mark>");
        escape_html(&text[r.clone()], &mut out);
        out.push_str("</mark>");
        at = r.end;
    }
    escape_html(&text[at..], &mut out);
    Some(out)
}

/// The byte offset in `text` of the character that byte `lower_at` of
/// `text.to_lowercase()` came from.
fn original_offset(text: &str, lower_at: usize) -> usize {
    let mut lower_len = 0;
    for (i, ch) in text.char_indices() {
        lower_len += ch.to_lowercase().map(char::len_utf8).sum::<usize>();
        if lower_len > lower_at {
            return i;
        }
    }
    text.len()
}

/// A SearchSnippet preview (RFC 8621 §5.1): the part of `body` around the
/// first match of `terms`, whitespace collapsed, HTML-escaped and with the
/// matches in `<mark>` tags; about [`PREVIEW_CHARS`] characters and at
/// most [`PREVIEW_BYTES`] octets. None when nothing matches.
pub(super) fn preview(body: &str, terms: &[String]) -> Option<String> {
    let terms: Vec<&String> = terms.iter().filter(|t| !t.is_empty()).collect();
    if terms.is_empty() {
        return None;
    }
    let flat = body.split_whitespace().collect::<Vec<_>>().join(" ");
    let lower = flat.to_lowercase();
    let first = terms.iter().filter_map(|t| lower.find(t.as_str())).min()?;
    let first = original_offset(&flat, first);
    // Start a little before the match, at the beginning of a word.
    let mut start = flat[..first].char_indices().rev().nth(LEAD_CHARS.saturating_sub(1)).map(|(i, _)| i).unwrap_or(0);
    if start > 0 {
        if let Some(sp) = flat[start..first].find(' ') {
            start += sp + 1;
        }
    }
    let end = flat.floor_char_boundary((first + WINDOW_BYTES).min(flat.len()));
    let window = &flat[start..end];
    let owned: Vec<String> = terms.into_iter().cloned().collect();
    let ranges = match_ranges(window, &owned);
    Some(render_marked(window, &ranges, PREVIEW_CHARS, PREVIEW_BYTES))
}

/// `text` from its start with `ranges` marked, escaped, stopping after
/// `max_chars` characters or before the output would pass `max_bytes`
/// (a mark that is open is always closed within the limit).
fn render_marked(text: &str, ranges: &[Range<usize>], max_chars: usize, max_bytes: usize) -> String {
    const OPEN: &str = "<mark>";
    const CLOSE: &str = "</mark>";
    let mut out = String::new();
    let mut next = ranges.iter().peekable();
    let mut open: Option<usize> = None;
    // Whether `out` ends inside a mark.
    let mut out_open = false;
    let mut piece = String::new();
    for (n, (i, ch)) in text.char_indices().enumerate() {
        if n >= max_chars {
            break;
        }
        piece.clear();
        if open.is_some_and(|end| i >= end) {
            piece.push_str(CLOSE);
            open = None;
        }
        while next.peek().is_some_and(|r| r.end <= i) {
            next.next();
        }
        if open.is_none() {
            if let Some(r) = next.peek().filter(|r| r.start == i) {
                piece.push_str(OPEN);
                open = Some(r.end);
                next.next();
            }
        }
        escape_html(ch.encode_utf8(&mut [0; 4]), &mut piece);
        let reserve = if open.is_some() { CLOSE.len() } else { 0 };
        if out.len() + piece.len() + reserve > max_bytes {
            // This character doesn't fit; close the mark the output has
            // open (room for that was kept).
            if out_open {
                out.push_str(CLOSE);
            }
            return out;
        }
        out.push_str(&piece);
        out_open = open.is_some();
    }
    if out_open {
        out.push_str(CLOSE);
    }
    out
}

#[cfg(test)]
#[path = "search_tests.rs"]
mod search_tests;
