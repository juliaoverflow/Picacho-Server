//! Unit tests for src/submission_reports.rs (linking is exercised in
//! tests/jmap_extras.rs).
use super::*;

fn report(kind: &str, machine: &str, original: &str) -> Vec<u8> {
    format!(
        "From: x@y.test\r\nContent-Type: multipart/report;\r\n report-type={kind}; boundary=\"b\"\r\n\r\n--b\r\n\r\nSorry\r\n--b\r\nContent-Type: message/{kind}\r\n\r\n{machine}\r\n--b\r\n{original}\r\n--b--\r\n"
    )
    .into_bytes()
}

#[test]
fn a_delivery_report_names_its_message_and_recipients() {
    let r = parse(&report(
        "delivery-status",
        "Reporting-MTA: dns; mx.y.test\r\nOriginal-Envelope-Id: a+2Bb\r\n\r\nOriginal-Recipient: rfc822;Bob@Y.test\r\nFinal-Recipient: RFC822;\r\n <robert@y.test>\r\nAction: Failed\r\nStatus: 5.1.1\r\n\r\n\r\nFinal-Recipient: rfc822; cy@y.test\r\nAction: delayed\r\n\r\nAction: failed\r\n",
        "Content-Type: text/rfc822-headers\r\n\r\nMessage-ID: <m1@x>\r\nSubject: hi\r\n",
    ))
    .unwrap();
    assert_eq!((r.kind, r.envids, r.msgids), (Kind::Dsn, vec!["a+2Bb".into(), "a+b".into()], vec!["m1@x".into()]));
    assert_eq!(
        r.said,
        [
            Said { addresses: vec!["bob@y.test".into(), "robert@y.test".into()], action: "failed".into() },
            Said { addresses: vec!["cy@y.test".into()], action: "delayed".into() }
        ]
    );
}

#[test]
fn a_read_receipt_names_its_message_and_reader() {
    let fields = "Reporting-UA: x\r\nFinal-Recipient: rfc822; bob@y.test\r\nOriginal-Message-ID: <m1@x>\r\nDisposition: manual-action/MDN-sent-manually; Displayed/error\r\n";
    let r = parse(&report("disposition-notification", fields, "")).unwrap();
    assert_eq!((r.kind, r.msgids, r.said[0].action.as_str()), (Kind::Mdn, vec!["m1@x".to_string()], "displayed"));
    // Its original's id can come from the returned message alone, encoded or not.
    let fields = fields.replace("Original-Message-ID: <m1@x>\r\n", "");
    assert!(parse(&report("disposition-notification", &fields, "")).is_none());
    use base64::Engine;
    let original = format!("Content-Type: message/rfc822\r\nContent-Transfer-Encoding: base64\r\n\r\n{}\r\n", base64::engine::general_purpose::STANDARD.encode("Message-ID: <m2@x>\r\n\r\nMessage-ID: <no@x>\r\n"));
    assert_eq!(parse(&report("disposition-notification", &fields, &original)).unwrap().msgids, ["m2@x"]);
}

#[test]
fn other_mail_and_broken_reports_are_none() {
    let dsn = String::from_utf8(report("delivery-status", "Reporting-MTA: dns; x\r\n\r\nFinal-Recipient: rfc822; a@y\r\nAction: failed\r\n", "Content-Type: text/rfc822-headers\r\n\r\nMessage-ID: <m1@x>\r\n")).unwrap();
    assert!(parse(dsn.as_bytes()).is_some());
    for (from, to) in [("multipart/report", "multipart/mixed"), ("Final-Recipient", "X-Recipient"), ("Action", "X-Action"), ("<m1@x>", "m1"), ("message/delivery-status", "text/plain"), ("boundary=\"b\"", "x=y")] {
        assert!(parse(dsn.replace(from, to).as_bytes()).is_none(), "{from}");
    }
    for raw in ["", "\r\n", "Content-Type: multipart/report", "Content-Type: multipart/report; boundary=\"\"\r\n\r\n--\r\n----"] {
        assert!(parse(raw.as_bytes()).is_none(), "{raw}");
    }
    // Cut anywhere, it's read or it isn't.
    for i in 0..dsn.len() {
        let _ = parse(&dsn.as_bytes()[..i]);
    }
    // Many recipients, and an endless field: only so much is read.
    let many = "Final-Recipient: rfc822; a@y\r\nAction: failed\r\n\r\n".repeat(20_000);
    assert!(parse(&report("delivery-status", &format!("X: y\r\n\r\n{many}"), "Content-Type: text/rfc822-headers\r\n\r\nMessage-ID: <m1@x>\r\n")).unwrap().said.len() <= MAX_RCPTS);
    assert!(parse(&report("delivery-status", &format!("X: {}\r\n", "y".repeat(2_000_000)), "")).is_none());
}

#[test]
fn reports_never_replace_what_the_server_saw() {
    let status = |delivered: &str, known: bool| {
        let mut v = json!({"smtpReply": "r", "delivered": delivered, "displayed": "unknown"});
        if known {
            v["known"] = json!(true);
        }
        v
    };
    let says = |kind: Kind, action: &str| Linked { kind, rcpt: "a@y".into(), action: action.into(), blob: None };
    let (failed, ok, read) = (says(Kind::Dsn, "failed"), says(Kind::Dsn, "delivered"), says(Kind::Mdn, "displayed"));
    for (before, known, reports, delivered, displayed) in [
        // Taken by another server: a report says what came of it.
        ("yes", false, vec![failed.clone()], "no", "unknown"),
        ("yes", false, vec![read.clone()], "yes", "yes"),
        ("queued", false, vec![ok.clone()], "yes", "unknown"),
        ("yes", false, vec![failed.clone(), ok.clone()], "no", "unknown"),
        ("yes", false, vec![says(Kind::Dsn, "delayed"), says(Kind::Mdn, "deleted")], "yes", "unknown"),
        // Delivered here, refused, or still in the queue: known.
        ("yes", true, vec![failed.clone(), read.clone()], "yes", "yes"),
        ("no", true, vec![ok.clone(), read.clone()], "no", "unknown"),
        ("queued", true, vec![ok.clone(), failed.clone(), read.clone()], "queued", "unknown"),
    ] {
        let mut d = json!({"a@y": status(before, known), "b@y": status(before, known)}).as_object().unwrap().clone();
        apply(&mut d, &reports);
        assert_eq!((&d["a@y"]["delivered"], &d["a@y"]["displayed"]), (&json!(delivered), &json!(displayed)), "{before} {known} {reports:?}");
        assert_eq!(d["b@y"], status(before, false), "another recipient's stays, and what's known isn't shown");
    }
}
