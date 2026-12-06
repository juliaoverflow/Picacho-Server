//! Unit tests for src/submit.rs (owns_address against a database is
//! exercised in tests/client_extensions.rs).
use super::*;

#[test]
fn untagged_strips_the_tag_at_the_first_plus() {
    assert_eq!(untagged("sales+eu@example.test").as_deref(), Some("sales@example.test"));
    assert_eq!(untagged("sales+eu+x@example.test").as_deref(), Some("sales@example.test"));
    assert_eq!(untagged("sales+@example.test").as_deref(), Some("sales@example.test"));
    // A plus in the domain isn't a tag.
    assert_eq!(untagged("sales@ex+ample.test"), None);
}

#[test]
fn untagged_is_none_without_a_tag_or_a_base() {
    assert_eq!(untagged("sales@example.test"), None);
    assert_eq!(untagged("+eu@example.test"), None);
    assert_eq!(untagged("sales+eu"), None);
    assert_eq!(untagged(""), None);
}

#[test]
fn matches_identity_takes_the_address_or_a_tag_of_it() {
    assert!(matches_identity("sales@example.test", "sales@example.test"));
    assert!(matches_identity("Sales@Example.test", "sales@example.test"));
    assert!(matches_identity("sales+eu@example.test", "sales@example.test"));
    assert!(matches_identity("SALES+EU@example.test", "sales@example.test"));
    // An identity with a tag of its own matches only itself.
    assert!(matches_identity("bob+news@example.test", "bob+news@example.test"));
    assert!(!matches_identity("bob+other@example.test", "bob+news@example.test"));
    assert!(!matches_identity("bob@example.test", "bob+news@example.test"));
}

#[test]
fn matches_identity_refuses_other_addresses() {
    assert!(!matches_identity("salesx@example.test", "sales@example.test"));
    assert!(!matches_identity("sales+eu@other.test", "sales@example.test"));
    assert!(!matches_identity("other+sales@example.test", "sales@example.test"));
    assert!(!matches_identity("", "sales@example.test"));
}

/// `delivers_to` against an alias table (source, destination, active);
/// returns the answer and how many lookups it took.
async fn reaches(table: &[(&str, &str, bool)], destination: &str, email: &str) -> (bool, usize) {
    let mut n = 0;
    let found = delivers_to(destination, email, |s| {
        n += 1;
        let hit = table.iter().find(|(src, _, _)| *src == s).map(|(src, dst, active)| crate::db::Alias {
            id: 1,
            source: src.to_string(),
            destination: dst.to_string(),
            active: *active,
            created_at: 0,
        });
        std::future::ready(Ok(hit))
    })
    .await;
    (found, n)
}

#[tokio::test]
async fn delivers_to_reads_the_destination_list() {
    for (dest, want) in [
        ("amy@example.test", true),
        ("bob@example.test, amy@example.test", true),
        ("bob@example.test AMY@example.test", true),
        ("bob@example.test\namy@example.test", true),
        // A tagged destination still reaches the account.
        ("amy+lists@example.test", true),
        ("bob@example.test", false),
        ("", false),
        (" , ", false),
    ] {
        assert_eq!(reaches(&[], dest, "amy@example.test").await.0, want, "{dest}");
    }
    // The account's own address is answered without a lookup.
    assert_eq!(reaches(&[], "amy@example.test", "amy@example.test").await, (true, 0));
}

#[tokio::test]
async fn delivers_to_follows_alias_chains() {
    let t = [
        ("team@example.test", "sales@example.test", true),
        ("sales@example.test", "bob@example.test, amy@example.test", true),
        ("old@example.test", "amy@example.test", false),
        ("via-old@example.test", "old@example.test", true),
        ("tagged@example.test", "sales+eu@example.test", true),
        // A destination that is itself an alias goes where that alias goes,
        // even when it looks like a tag of the mailbox.
        ("amy+fwd@example.test", "carol@example.test", true),
        ("fwd@example.test", "amy+fwd@example.test", true),
    ];
    let amy = "amy@example.test";
    assert!(reaches(&t, "team@example.test", amy).await.0);
    assert!(reaches(&t, "tagged@example.test", amy).await.0, "an untagged alias carries its tags");
    assert!(!reaches(&t, "via-old@example.test", amy).await.0, "an inactive alias goes nowhere");
    assert!(!reaches(&t, "fwd@example.test", amy).await.0);
    assert!(!reaches(&t, "team@example.test", "carol@example.test").await.0);
}

#[tokio::test]
async fn delivers_to_stops_at_loops_depth_and_lookup_limits() {
    let looped = [("a@example.test", "b@example.test", true), ("b@example.test", "a@example.test", true)];
    let (found, n) = reaches(&looped, "a@example.test", "amy@example.test").await;
    assert!(!found);
    assert_eq!(n, 2, "each address is looked up once");
    // A chain within the depth limit is followed; one beyond it isn't.
    let names: Vec<String> = (0..=MAX_ALIAS_DEPTH).map(|i| format!("hop{i}@example.test")).collect();
    let chain = |end: usize| -> Vec<(String, String)> {
        (0..end).map(|i| (names[i].clone(), if i + 1 == end { "amy@example.test".into() } else { names[i + 1].clone() })).collect()
    };
    let as_table = |c: &[(String, String)]| -> Vec<(String, String, bool)> { c.iter().map(|(a, b)| (a.clone(), b.clone(), true)).collect() };
    for (len, want) in [(MAX_ALIAS_DEPTH - 1, true), (MAX_ALIAS_DEPTH, false)] {
        let owned = as_table(&chain(len));
        let t: Vec<(&str, &str, bool)> = owned.iter().map(|(a, b, c)| (a.as_str(), b.as_str(), *c)).collect();
        assert_eq!(reaches(&t, &names[0], "amy@example.test").await.0, want, "{len} hops");
    }
    // A wide fan-out is cut off after MAX_ALIAS_LOOKUPS lookups.
    let wide: Vec<String> = (0..MAX_ALIAS_LOOKUPS + 10).map(|i| format!("w{i}@example.test")).collect();
    let (found, n) = reaches(&[], &wide.join(","), "amy@example.test").await;
    assert!(!found);
    assert_eq!(n, MAX_ALIAS_LOOKUPS);
}

#[test]
fn authors_reads_from_and_sender() {
    let a = authors(b"From: \"Boss\" <Boss@Example.test>\r\nSender: Bob <bob@example.test>\r\nTo: amy@example.test\r\n\r\nFrom: eve@evil.test\r\n");
    // As written; lookups ignore case.
    assert_eq!(a.from, vec!["Boss@Example.test"]);
    assert_eq!(a.sender, vec!["bob@example.test".to_string()]);
    assert!(!a.empty_from);
}

#[test]
fn authors_takes_every_from_field_and_address() {
    // A second From field (or a second address) can't hide behind the first.
    let a = authors(b"From: bob@example.test\r\nSubject: x\r\nFrom: eve@evil.test,\r\n  mallory@evil.test\r\n\r\nbody\r\n");
    assert_eq!(a.from, vec!["bob@example.test", "eve@evil.test", "mallory@evil.test"]);
    assert!(a.sender.is_empty());
}

#[test]
fn authors_ignores_the_body_and_reads_bare_lf_headers() {
    let a = authors(b"Subject: none\n\nFrom: eve@evil.test\n");
    assert_eq!(a, Authors::default());
    let a = authors(b"From: bob@example.test\nTo: amy@example.test\n\nhi\n");
    assert_eq!(a.from, vec!["bob@example.test"]);
}

#[test]
fn authors_flags_a_from_without_an_address() {
    assert!(authors(b"From: undisclosed-recipients:;\r\n\r\n").empty_from);
    assert!(authors(b"From: \r\n\r\n").empty_from);
    // A bare name is read as a mailbox without a domain: still something
    // to check, which no account owns.
    let a = authors(b"From: Just A Name\r\n\r\n");
    assert!(a.empty_from || a.from.iter().all(|f| crate::util::normalize_address(f).is_none()), "{a:?}");
    assert!(!authors(b"To: amy@example.test\r\n\r\n").empty_from);
}

#[test]
fn authors_of_a_resent_message_are_its_newest_resenders() {
    // RFC 5322 3.6.6: the topmost Resent- block is the newest.
    let m = b"Resent-From: bob@example.test\r\nResent-Sender: bob+r@example.test\r\nResent-From: old@example.test\r\nFrom: amy@example.test\r\nSender: amy@example.test\r\n\r\n";
    let a = authors(m);
    assert_eq!(a.from, vec!["bob@example.test"]);
    assert_eq!(a.sender, vec!["bob+r@example.test"]);
    let a = authors(b"Resent-From: \r\nFrom: amy@example.test\r\n\r\n");
    assert!(a.empty_from && a.from.is_empty());
}

#[test]
fn header_end_is_the_first_empty_line() {
    assert_eq!(header_end(b"A: 1\r\nB: 2\r\n\r\nbody\r\n\r\n"), 14);
    assert_eq!(header_end(b"A: 1\nB: 2\n\nbody\r\n\r\n"), 11);
    // A bare-LF header ends before a later CRLF blank line in the body.
    assert_eq!(header_end(b"A: 1\n\nFrom: x\r\n\r\n"), 6);
    assert_eq!(header_end(b"A: 1\n\rB: 2\r\n\r\n"), 14);
    assert_eq!(header_end(b"\r\nFrom: x\r\n"), 0);
    assert_eq!(header_end(b"A: 1\r\nB: 2"), 10);
    assert_eq!(header_end(b""), 0);
}

#[test]
fn authors_of_a_resent_message_keep_the_original_and_its_message_id() {
    let m = b"Resent-From: bob@example.test\r\nFrom: Amy <amy@example.test>\r\nSender: amy+s@example.test\r\nMessage-ID: <orig@example.test>\r\nResent-Message-ID: <r@example.test>\r\n\r\n";
    let a = authors(m);
    assert!(a.resent);
    assert_eq!(a.from, vec!["bob@example.test"]);
    assert_eq!(a.original, vec!["amy@example.test", "amy+s@example.test"]);
    assert_eq!(a.message_id.as_deref(), Some("orig@example.test"));
    // Not resent: nothing kept on the side.
    let a = authors(b"From: bob@example.test\r\nMessage-ID: <x@example.test>\r\n\r\n");
    assert!(!a.resent && a.original.is_empty());
    // A Message-ID longer than a line can't be looked up.
    let long = format!("Resent-From: bob@example.test\r\nFrom: amy@example.test\r\nMessage-ID: <{}@example.test>\r\n\r\n", "x".repeat(1000));
    assert_eq!(authors(long.as_bytes()).message_id, None);
}
