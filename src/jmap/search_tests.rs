//! Unit tests for src/jmap/search.rs (Email/query and SearchSnippet/get are
//! exercised in tests/client_extensions.rs).
use super::*;
use serde_json::json;

fn terms(t: &[&str]) -> Vec<String> {
    t.iter().map(|s| s.to_string()).collect()
}

/// The text of a snippet, entities read and marks dropped, with the marked
/// parts.
fn unmark(html: &str) -> (String, Vec<String>) {
    let mut marked = vec![];
    for part in html.split("<mark>").skip(1) {
        marked.push(part.split("</mark>").next().unwrap().to_string());
    }
    let text = html.replace("<mark>", "").replace("</mark>", "").replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&#39;", "'").replace("&amp;", "&");
    (text, marked)
}

#[test]
fn body_text_reads_every_text_part_and_converts_html() {
    let raw = "From: a@b.test\r\nSubject: x\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nfirst part\r\n--b\r\nContent-Type: text/plain\r\n\r\nsecond part\r\n--b--\r\n";
    let t = body_text(raw.as_bytes());
    assert!(t.contains("first part") && t.contains("second part"), "{t}");
    let html = "From: a@b.test\r\nContent-Type: text/html\r\n\r\n<p>Hello <b>trail</b> map</p>\r\n";
    let t = body_text(html.as_bytes());
    assert!(t.contains("trail") && !t.contains("<b>"), "{t}");
}

#[test]
fn body_text_is_bounded() {
    let mut raw = String::from("From: a@b.test\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n");
    let line = "é".repeat(500) + "\r\n";
    while raw.len() < MAX_BODY + 64 * 1024 {
        raw.push_str(&line);
    }
    let t = body_text(raw.as_bytes());
    assert!(t.len() <= MAX_BODY && t.is_char_boundary(t.len()));
}

#[test]
fn index_terms_are_distinct_and_lowercase() {
    let f = json!({"operator": "AND", "conditions": [{"body": "Trail"}, {"text": "trail"}, {"operator": "NOT", "conditions": [{"text": "Spam"}]}, {"body": ""}, {"subject": "s"}]});
    assert_eq!(body_terms(&f), terms(&["trail", "spam"]));
}

#[test]
fn snippet_terms_skip_negated_conditions() {
    let f = json!({"operator": "AND", "conditions": [
        {"text": "Map"}, {"subject": "Hike"}, {"body": "ridge"},
        {"operator": "NOT", "conditions": [{"text": "spam"}, {"operator": "NOT", "conditions": [{"body": "twice"}]}]},
    ]});
    let (subject, body) = snippet_terms(&f);
    assert_eq!(subject, terms(&["map", "hike"]));
    // NOT of NOT is a positive match again.
    assert_eq!(body, terms(&["map", "ridge", "twice"]));
    assert_eq!(snippet_terms(&json!({"inMailbox": "m1"})), (vec![], vec![]));
}

#[test]
fn ranges_ignore_case_and_merge() {
    assert_eq!(match_ranges("Trail map, TRAIL", &terms(&["trail"])), vec![0..5, 11..16]);
    // Overlapping and adjacent matches become one.
    assert_eq!(match_ranges("abcdef", &terms(&["abc", "bcd", "ef"])), vec![0..6]);
    // Lowercasing that changes lengths maps back to the original text.
    let t = "İstanbul and ÉTÉ";
    let r = match_ranges(t, &terms(&["été"]));
    assert_eq!(r.len(), 1);
    assert_eq!(&t[r[0].clone()], "ÉTÉ");
    assert!(match_ranges("x", &terms(&[""])).is_empty());
}

#[test]
fn highlight_escapes_and_marks() {
    assert_eq!(highlight("Tom & Jerry <3 trail", &terms(&["jerry"])).unwrap(), "Tom &amp; <mark>Jerry</mark> &lt;3 trail");
    assert_eq!(highlight("a \"<b>\" c", &terms(&["<b>"])).unwrap(), "a &quot;<mark>&lt;b&gt;</mark>&quot; c");
    assert_eq!(highlight("nothing here", &terms(&["map"])), None);
    assert_eq!(highlight("anything", &[]), None);
}

#[test]
fn preview_shows_the_match_past_the_message_preview() {
    let body = format!("{}\n\nThe trail map is   attached.\n{}", "Filler words go here. ".repeat(40), "More text after. ".repeat(40));
    let p = preview(&body, &terms(&["trail map"])).unwrap();
    let (text, marked) = unmark(&p);
    assert_eq!(marked, vec!["trail map"]);
    // Starts at a word, a little before the match, whitespace collapsed.
    assert!(text.contains("The trail map is attached."), "{text}");
    assert!(!text.starts_with(' ') && text.find("trail").unwrap() <= LEAD_CHARS, "{text}");
    assert!(p.len() <= PREVIEW_BYTES && text.chars().count() <= PREVIEW_CHARS, "{p}");
    assert_eq!(preview("no match", &terms(&["trail"])), None);
    assert_eq!(preview("anything", &[]), None);
}

#[test]
fn preview_marks_every_term_in_view_and_starts_at_the_text() {
    let p = preview("Hike the Ridge, then the RIDGE trail.", &terms(&["ridge", "trail"])).unwrap();
    assert_eq!(p, "Hike the <mark>Ridge</mark>, then the <mark>RIDGE</mark> <mark>trail</mark>.");
}

#[test]
fn preview_never_passes_255_octets() {
    // Escapes, multibyte text and many marks all count.
    for body in [
        "<&>\"' ".repeat(200),
        "ü<b>é".repeat(300),
        "ab ".repeat(400),
        "日本語のテキスト".repeat(100),
    ] {
        for t in [&["<"][..], &["é"], &["ab"], &["本"], &["b", "a"]] {
            let Some(p) = preview(&body, &terms(t)) else { continue };
            assert!(p.len() <= PREVIEW_BYTES, "{} bytes: {p}", p.len());
            assert_eq!(p.matches("<mark>").count(), p.matches("</mark>").count(), "{p}");
            assert!(p.contains("<mark>"), "{p}");
        }
    }
}

#[test]
fn render_closes_a_mark_cut_by_the_limit() {
    let text = "aaaaaaaaaaaaaaaaaaaa";
    let mark = std::slice::from_ref(&(2..20));
    let out = render_marked(text, mark, 200, 20);
    assert!(out.len() <= 20 && out.starts_with("aa<mark>") && out.ends_with("</mark>"), "{out}");
    let out = render_marked(text, mark, 5, 255);
    assert_eq!(out, "aa<mark>aaa</mark>");
}
