//! Solicitation class keywords (RFC 3865): what a message's sender says it
//! is (`Solicitation:`, SOLICIT=), and what this server doesn't take
//! (`security.no_soliciting`).

/// The most characters of a list of keywords (§2.2).
pub const MAX: usize = 1000;
/// The most looked at in a message, which may repeat them for megabytes.
const MAX_READ: usize = 5000;
/// Longer lines of a Received comment are folded.
const LINE: usize = 900;

fn is_word(w: &str) -> bool {
    w.starts_with(|c: char| c.is_ascii_alphabetic()) && w.bytes().all(|b| b.is_ascii_alphanumeric() || b".-_:".contains(&b))
}

/// `word *("," word)`.
pub fn parse(list: &str) -> Option<Vec<String>> {
    (list.len() <= MAX && list.split(',').all(is_word)).then(|| list.split(',').map(String::from).collect())
}

/// The well-formed keywords of a message's `Solicitation:` fields, each
/// once, as many as a list may have.
pub fn of_message(raw: &[u8]) -> Vec<String> {
    let head = &raw[..crate::submit::header_end(raw)];
    let (mut out, mut length, mut read) = (Vec::<String>::new(), 0, 0);
    for f in crate::mime::parse(head).fields.iter().filter(|f| f.name.eq_ignore_ascii_case("solicitation")) {
        let value = String::from_utf8_lossy(&crate::mime::unfold(&head[f.value_start..f.end])).into_owned();
        for w in value.split(',').map(str::trim).filter(|w| is_word(w)) {
            read += 1;
            if read > MAX_READ {
                return out;
            }
            if out.iter().any(|o| o.eq_ignore_ascii_case(w)) {
                continue;
            }
            length += w.len() + usize::from(!out.is_empty());
            if length > MAX {
                return out;
            }
            out.push(w.into());
        }
    }
    out
}

/// Those of `given` that `refused` has. Their domain part is a domain name,
/// so case doesn't count.
pub fn matched(refused: &[String], given: &[String]) -> Vec<String> {
    given.iter().filter(|g| refused.iter().any(|r| r.eq_ignore_ascii_case(g))).cloned().collect()
}

/// The reply's text, naming the keywords (§2.4).
pub fn refusal(matched: &[String]) -> String {
    format!("Solicitations of this class aren't accepted here SOLICIT={}", matched.join(","))
}

/// The Received comment (§2.6), without what doesn't fit a line.
pub fn comment(keywords: &[String]) -> String {
    let (mut out, mut line) = (String::from("(SOLICIT="), 0);
    for (i, k) in keywords.iter().filter(|k| k.len() <= LINE).enumerate() {
        if i > 0 {
            out.push(',');
            line += 1;
            if line + k.len() > LINE {
                out.push_str("\r\n\t");
                line = 0;
            }
        }
        out.push_str(k);
        line += k.len();
    }
    out + ")"
}

#[cfg(test)]
#[path = "solicit_tests.rs"]
mod tests;
