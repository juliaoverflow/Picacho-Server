//! Unit tests for src/jmap/unified_diff.rs. Over HTTP: tests/files_extras.rs.
use super::*;

const MAX: usize = 1 << 20;

fn patched(base: &str, diff: &str) -> Result<String, Failed> {
    apply(base.as_bytes(), diff.as_bytes(), MAX).map(|v| String::from_utf8(v).unwrap())
}

#[test]
fn hunks_change_the_lines_they_name() {
    let base = "a\nb\nc\nd\ne\n";
    assert_eq!(patched(base, "--- x\n+++ y\n@@ -2,3 +2,3 @@ title\n b\n-c\n+C\n d\n").unwrap(), "a\nb\nC\nd\ne\n");
    assert_eq!(patched(base, "diff --git a/x b/x\nindex 1..2 100644\n--- a/x\n+++ b/x\n@@ -1 +0,0 @@\n-a\n@@ -5 +4,2 @@\n e\n+f\n").unwrap(), "b\nc\nd\ne\nf\n");
    assert_eq!(patched(base, "@@ -3,0 +4,1 @@\n+c2\n").unwrap(), "a\nb\nc\nc2\nd\ne\n");
    assert_eq!(patched(base, "@@ -0,0 +1 @@\n+top\n").unwrap(), "top\na\nb\nc\nd\ne\n");
    assert_eq!(patched("", "--- /dev/null\n+++ b/x\n@@ -0,0 +1,2 @@\n+a\n+b\n").unwrap(), "a\nb\n");
    assert_eq!(patched("a\n", "@@ -1 +0,0 @@\n-a\n").unwrap(), "");
    // Lines that look like headers, and CRLF.
    assert_eq!(patched("-- x\n", "--- f\n+++ f\n@@ -1 +1 @@\n--- x\n+++ y\n").unwrap(), "++ y\n");
    assert_eq!(patched("a\r\nb\r\n", "@@ -1,2 +1,2 @@\n-a\r\n+A\r\n b\r\n").unwrap(), "A\r\nb\r\n");
    assert_eq!(apply(b"\xff\n\0\n", b"@@ -1,2 +1,2 @@\n-\xff\n+\xfe\n \0\n", MAX).unwrap(), b"\xfe\n\0\n");
}

#[test]
fn a_missing_last_line_break_counts() {
    let none = "\\ No newline at end of file\n";
    assert_eq!(patched("a\nb", &format!("@@ -2 +2 @@\n-b\n{none}+c\n")).unwrap(), "a\nc\n");
    assert_eq!(patched("a\nb\n", &format!("@@ -2 +2 @@\n-b\n+c\n{none}")).unwrap(), "a\nc");
    assert_eq!(patched("a\nb", &format!("@@ -1,2 +1,2 @@\n-a\n+A\n b\n{none}")).unwrap(), "A\nb");
    assert_eq!(patched("a\nb", "@@ -2 +2 @@\n-b\n+c\n"), Err(Failed::Conflict));
    assert_eq!(patched("a\nb\n", &format!("@@ -2 +2 @@\n-b\n{none}+c\n")), Err(Failed::Conflict));
    // It would join two lines.
    assert_eq!(patched("a\nb\n", &format!("@@ -1 +1 @@\n-a\n+c\n{none}")), Err(Failed::Conflict));
    assert_eq!(patched("a\nb", "@@ -2,0 +3 @@\n+c\n"), Err(Failed::Conflict));
}

#[test]
fn what_doesnt_fit_exactly_is_a_conflict() {
    let base = "a\nb\nc\n";
    for diff in [
        "@@ -1,2 +1,2 @@\n a\n-B\n+x\n",
        // No fuzz, no offset.
        "@@ -1,3 +1,3 @@\n z\n-b\n+x\n c\n",
        "@@ -1 +1 @@\n-b\n+x\n",
        "@@ -3,2 +3,2 @@\n c\n-d\n+x\n",
        "@@ -9 +9 @@\n-b\n+x\n",
        "@@ -9,0 +10 @@\n+x\n",
        "@@ -18446744073709551615 +1 @@\n-b\n+x\n",
        "@@ -1 +1 @@\n-a \n+x\n",
    ] {
        assert_eq!(patched(base, diff), Err(Failed::Conflict), "{diff}");
    }
}

#[test]
fn what_isnt_a_diff_is_malformed() {
    for diff in [
        "",
        "hello",
        "--- a\n+++ b\n",
        "@@ -1 +1 @@",
        "@@ -1 +1 @@\n-a\n",
        "@@ -1 +1 @@\n-a\n+b",
        "@@ -1 +1 @@\n-a\n+b\n+c\n",
        "@@ -1 +1 @@\n-a\n-b\n+c\n",
        "@@ -1 +1 @@\n-a\n*b\n",
        "@@ -0 +1 @@\n-a\n+b\n",
        "@@ -1,x +1 @@\n-a\n+b\n",
        "@@ -+1 +1 @@\n-a\n+b\n",
        "@@ -99999999999999999999 +1 @@\n-a\n+b\n",
        "@@ -2 +2 @@\n-b\n+x\n@@ -1 +1 @@\n-a\n+y\n",
        "@@ -1 +1 @@\n-a\n+b\n--- c\n+++ c\n@@ -1 +1 @@\n-a\n+b\n",
        "@@ -1 +1 @@\n\\ No newline at end of file\n-a\n+b\n",
    ] {
        assert!(matches!(patched("a\nb\n", diff), Err(Failed::Malformed(_))), "{diff:?}: {:?}", patched("a\nb\n", diff));
    }
}

#[test]
fn the_result_is_bounded() {
    let diff = b"@@ -1 +1,2 @@\n a\n+bbbb\n";
    assert_eq!(apply(b"a\n", diff, 7).unwrap(), b"a\nbbbb\n");
    assert_eq!(apply(b"a\n", diff, 6), Err(Failed::TooLarge));
    assert_eq!(apply(b"a\nb\n", b"@@ -1 +1 @@\n-a\n+c\n", 3), Err(Failed::TooLarge));
}
