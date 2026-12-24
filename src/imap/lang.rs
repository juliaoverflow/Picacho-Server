//! IMAP LANGUAGE (RFC 5255 3): the human-readable text of replies in the
//! language a client asks for. Every reply is a `Text`: an English template
//! from the source and its values, kept apart so that a translation
//! (lang_catalog.rs) is looked up by the template alone. Response codes
//! (`[NONEXISTENT]` …), command names and values never change.
use super::lang_catalog::CATALOG;

/// The languages offered, `en` first (the default).
pub const LANGUAGES: [&str; 4] = ["en", "de", "fr", "es"];

/// The best offered language for a requested tag (`de-AT` -> `de`), or
/// `en` for `default`/`i-default`.
pub fn pick(tag: &str) -> Option<&'static str> {
    let t = tag.trim().to_ascii_lowercase();
    if t == "default" || t == "i-default" {
        return Some("en");
    }
    let primary = t.split(['-', '_']).next().unwrap_or("");
    LANGUAGES.iter().copied().find(|l| *l == t || *l == primary)
}

/// A reply's text, in no language yet.
#[derive(Debug, Clone, PartialEq)]
pub struct Text {
    /// The response code with its brackets, or empty.
    code: String,
    /// The template, with a `{}` for each value.
    english: &'static str,
    values: Vec<Value>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Is(String),
    /// A text of its own, translated too.
    Says(Text),
}

/// A `Text` with values: `say!("[BADURL {}] Unknown source {}.", url, kind)`.
/// Its template needs a row in lang_catalog.rs.
macro_rules! say {
    ($template:literal $(, $value:expr)+ $(,)?) => {{
        const { assert!($crate::imap::lang::places($template) == [$(stringify!($value)),+].len(), "as many values as places") };
        $crate::imap::lang::Text::new($template, vec![$($crate::imap::lang::Value::from($value)),+])
    }};
}
pub(crate) use say;

/// How many values a template takes.
pub const fn places(template: &str) -> usize {
    let b = template.as_bytes();
    let (mut i, mut n) = (1, 0);
    while i < b.len() {
        if b[i - 1] == b'{' && b[i] == b'}' {
            n += 1;
        }
        i += 1;
    }
    n
}

fn fill<'a>(template: &str, mut values: impl Iterator<Item = &'a Value>, language: &str) -> String {
    let mut out = String::new();
    for (i, part) in template.split("{}").enumerate() {
        if i > 0 {
            match values.next() {
                Some(Value::Is(s)) => out.push_str(s),
                Some(Value::Says(t)) => out.push_str(&t.render(language)),
                None => {}
            }
        }
        out.push_str(part);
    }
    out
}

impl Text {
    pub fn new(template: &'static str, mut values: Vec<Value>) -> Self {
        let (code, english) = match template.strip_prefix('[').and_then(|t| t.find("] ")) {
            Some(end) => (&template[..end + 2], &template[end + 3..]),
            None => ("", template),
        };
        let words = values.split_off(places(code).min(values.len()));
        Text { code: fill(code, values.iter(), LANGUAGES[0]), english, values: words }
    }

    /// With this response code, brackets and all; none where it's empty.
    pub fn coded(mut self, code: &str) -> Self {
        self.code = code.trim_end().to_string();
        self
    }

    pub fn has_code(&self) -> bool {
        !self.code.is_empty()
    }

    /// Other words behind the same response code.
    pub fn reworded(self, english: &'static str) -> Self {
        Text { code: self.code, english, values: vec![] }
    }

    pub fn render(&self, language: &str) -> String {
        let row = CATALOG.iter().find(|r| r.0 == self.english);
        let template = match (language, row) {
            ("de", Some(r)) => r.1,
            ("fr", Some(r)) => r.2,
            ("es", Some(r)) => r.3,
            _ => self.english,
        };
        let words = fill(template, self.values.iter(), language);
        if self.code.is_empty() { words } else { format!("{} {words}", self.code) }
    }
}

/// Only text written in the source converts: one put together at run time
/// has no translation, and is `say!`'s to make.
impl From<&'static str> for Text {
    fn from(template: &'static str) -> Self {
        Text::new(template, vec![])
    }
}

/// In English, for logs and tests.
impl std::fmt::Display for Text {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.render(LANGUAGES[0]))
    }
}

impl From<Text> for Value {
    fn from(t: Text) -> Self {
        Value::Says(t)
    }
}

macro_rules! values {
    ($($t:ty),+) => {$(
        impl From<$t> for Value {
            fn from(v: $t) -> Self {
                Value::Is(v.to_string())
            }
        }
    )+};
}
values!(&str, String, &String, usize, i64);

#[cfg(test)]
#[path = "lang_tests.rs"]
mod tests;
