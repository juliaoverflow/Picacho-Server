use super::super::lang_catalog::CATALOG;
use super::*;
use std::collections::BTreeSet;

#[test]
fn languages() {
    assert_eq!(pick("de-AT"), Some("de"));
    assert_eq!(pick("i-default"), Some("en"));
    assert_eq!(pick("ja"), None);
    let t = Text::from("[NONEXISTENT] Mailbox doesn't exist.");
    assert_eq!(t.render("de"), "[NONEXISTENT] Postfach existiert nicht.");
    assert_eq!(t.to_string(), "[NONEXISTENT] Mailbox doesn't exist.");
    assert_eq!(Text::from("Fetch completed.").render("fr"), "Récupération terminée.");
}

#[test]
fn values_and_codes_stay_as_they_are() {
    let t = say!("[BADEVENT ({})] Unknown event {}.", "MESSAGENEW FLAGCHANGE", "Fetch completed.");
    assert_eq!(t.render("en"), "[BADEVENT (MESSAGENEW FLAGCHANGE)] Unknown event Fetch completed..");
    assert_eq!(t.render("de"), "[BADEVENT (MESSAGENEW FLAGCHANGE)] Unbekanntes Ereignis Fetch completed..");
    // A value that looks like a place for one isn't.
    assert_eq!(say!("Error in IMAP command {}: {}", "{}", Text::from("Missing space")).render("es"), "Error en el comando IMAP {}: Falta un espacio");
    let t = Text::from("Append completed.").coded("[APPENDUID 1 2] ");
    assert_eq!(t.clone().reworded("Replace completed.").render("de"), "[APPENDUID 1 2] Ersetzen abgeschlossen.");
    assert_eq!(t.coded("").render("de"), "Hinzufügen abgeschlossen.");
}

#[test]
fn translations_are_whole() {
    let mut seen = BTreeSet::new();
    for (en, de, fr, es) in CATALOG {
        assert!(seen.insert(en), "twice: {en}");
        assert!(en.is_ascii(), "i-default is US-ASCII: {en}");
        for t in [de, fr, es] {
            assert_eq!(places(en), places(t), "{en}: {t}");
            // RFC 5255 §3.5, UTF8-TEXT-CHAR.
            assert!(!t.is_empty() && !t.contains(['[', '\r', '\n']) && t.trim() == *t, "{en}: {t}");
            assert_eq!(en.ends_with('.'), t.ends_with('.'), "{en}: {t}");
        }
    }
}

/// Calls whose string arguments are for people to read.
const REPLIES: [&str; 13] =
    ["Resp::Ok", "Resp::No", "Resp::Bad", "say!", ".say", "Err", ".ok_or", ".ok_or_else", ".map_err", "perr", "ParseError", "Text::from", ".reworded"];
/// Calls whose string arguments never reach a client.
const OTHER: [&str; 12] = ["sqlx::query", "sqlx::AssertSqlSafe", ".event", "tracing::warn!", "tracing::debug!", "tracing::info!", "tracing::error!", "anyhow::anyhow!", "anyhow::bail!", ".expect", ".context", "crate::ops::audit"];

/// The string literals in `source` outside comments, each with the calls it's inside.
fn literals(source: &str) -> Vec<(String, Vec<String>)> {
    let c: Vec<char> = source.chars().collect();
    let (mut out, mut calls, mut i) = (vec![], Vec::<String>::new(), 0);
    while i < c.len() {
        match c[i] {
            '/' if c.get(i + 1) == Some(&'/') => {
                while i < c.len() && c[i] != '\n' {
                    i += 1;
                }
            }
            // A character, not a lifetime.
            '\'' if c.get(i + 1) == Some(&'\\') || c.get(i + 2) == Some(&'\'') => {
                i += 2;
                while c[i] != '\'' {
                    i += 1;
                }
            }
            'r' if c.get(i + 1) == Some(&'#') && c.get(i + 2) == Some(&'"') => {
                i += 3;
                while !(c[i] == '"' && c[i + 1] == '#') {
                    i += 1;
                }
                i += 1;
            }
            '"' => {
                let mut s = String::new();
                i += 1;
                while c[i] != '"' {
                    if c[i] == '\\' {
                        i += 1;
                        match c[i] {
                            'r' => s.push('\r'),
                            'n' => s.push('\n'),
                            '\n' => {
                                while c[i + 1].is_whitespace() {
                                    i += 1;
                                }
                            }
                            x => s.push(x),
                        }
                    } else {
                        s.push(c[i]);
                    }
                    i += 1;
                }
                out.push((s, calls.clone()));
            }
            '(' => {
                let from = (0..i).rev().find(|&k| !(c[k].is_alphanumeric() || "_:!.".contains(c[k]))).map_or(0, |k| k + 1);
                let path: String = c[from..i].iter().collect();
                // `self.conn.say` is `.say`.
                calls.push(match path.rfind('.') {
                    Some(dot) => path[dot..].to_string(),
                    None => path,
                });
            }
            ')' => {
                calls.pop();
            }
            _ => {}
        }
        i += 1;
    }
    out
}

/// Reads like a sentence, wherever it is.
fn prose(s: &str) -> bool {
    s.starts_with(|c: char| c.is_ascii_uppercase()) && s.split(' ').skip(1).any(|w| w.len() > 1 && w.trim_end_matches(['.', ',']).chars().all(|c| c.is_ascii_lowercase() || c == '\''))
}

/// Every text the IMAP server's source can send, by its template.
fn sent() -> BTreeSet<String> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut sources: Vec<(String, String)> = std::fs::read_dir(root.join("imap"))
        .unwrap()
        .map(|f| f.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "rs"))
        .map(|p| (p.file_name().unwrap().to_string_lossy().into_owned(), std::fs::read_to_string(&p).unwrap()))
        .filter(|(name, _)| !name.ends_with("_tests.rs") && !name.starts_with("lang"))
        .collect();
    // AUTHENTICATE passes on why a SCRAM exchange didn't start.
    let scram = std::fs::read_to_string(root.join("scram.rs")).unwrap();
    let start = scram.split("pub async fn start(").nth(1).unwrap();
    sources.push(("scram.rs".into(), start.split("\n    }\n").next().unwrap().into()));
    let mut out = BTreeSet::new();
    for (name, source) in sources {
        for (text, calls) in literals(source.split("#[cfg(test)]").next().unwrap()) {
            if calls.iter().any(|c| OTHER.contains(&c.as_str())) {
                continue;
            }
            for status in ["* OK ", "* NO ", "* BAD ", "* BYE ", "+ "] {
                assert!(text.strip_prefix(status).is_none_or(|t| t.starts_with('{')), "{name}: send this with Conn::say: {text}");
            }
            let words = match text.strip_prefix('[').and_then(|t| t.split_once("] ")) {
                Some((_, words)) => words,
                None => &text,
            };
            // `say`'s status isn't text.
            let status = ["* ", "+", "{tag} "].iter().any(|s| words.starts_with(s));
            let reply = calls.last().is_some_and(|c| REPLIES.contains(&c.as_str())) && !status;
            if reply || prose(words) {
                out.insert(words.to_string());
            }
        }
    }
    out
}

#[test]
fn every_reply_is_translated() {
    let sent = sent();
    assert!(sent.len() > 200, "the source is read: {}", sent.len());
    let known: BTreeSet<String> = CATALOG.iter().map(|r| r.0.to_string()).collect();
    let missing: Vec<&String> = sent.difference(&known).collect();
    assert!(missing.is_empty(), "no row in lang_catalog.rs for:\n{missing:#?}");
    let unused: Vec<&String> = known.difference(&sent).collect();
    assert!(unused.is_empty(), "no reply says:\n{unused:#?}");
}
