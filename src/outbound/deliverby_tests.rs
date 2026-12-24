//! DELIVERBY (RFC 2852) and SOLICIT= (RFC 3865) as the next server is told
//! of them.
use super::*;
use crate::util::now;

const TO: &str = "ana@far.test";

fn dsn(by: &str, notify: &str) -> Dsn {
    let mut d = Dsn::default();
    assert!(d.set_by(by), "{by}");
    if !notify.is_empty() {
        d.rcpts.insert(TO.into(), RcptDsn { notify: notify.into(), ..Default::default() });
    }
    d
}

/// Sends a message to a server with these EHLO keywords; its MAIL and RCPT
/// lines, and the outcome.
async fn relayed(keywords: &str, dsn: &Dsn) -> (String, String, RcptOutcome) {
    relay(keywords, dsn, b"Subject: x\r\n\r\nbody\r\n").await
}

async fn relay(keywords: &str, dsn: &Dsn, raw: &[u8]) -> (String, String, RcptOutcome) {
    let (ours, theirs) = tokio::io::duplex(16 * 1024);
    let ehlo = format!("250-far.test\r\n{}", keywords.split(',').map(|k| format!("250-{k}\r\n")).collect::<String>()) + "250 8BITMIME\r\n";
    let server = tokio::spawn(async move {
        let mut s = BufReader::new(theirs);
        let (mut mail, mut rcpt, mut line) = (String::new(), String::new(), String::new());
        while s.read_line(&mut line).await.unwrap_or(0) > 0 {
            let l = std::mem::take(&mut line);
            let answer = match l.split([' ', '\r']).next().unwrap() {
                "EHLO" => ehlo.as_str(),
                "MAIL" => {
                    mail = l.trim_end().to_string();
                    "250 OK\r\n"
                }
                "RCPT" => {
                    rcpt = l.trim_end().to_string();
                    "250 OK\r\n"
                }
                "DATA" => "354 go\r\n",
                "." => "250 OK\r\n",
                _ => continue,
            };
            s.get_mut().write_all(answer.as_bytes()).await.unwrap();
        }
        (mail, rcpt)
    });
    let mut c = Client::over(crate::net::Stream::Duplex(ours), "far.test");
    c.ehlo("mx.test").await.unwrap();
    let rcpts = [TO.to_string()];
    let m = Message { sender: "bob@example.test", rcpts: &rcpts, raw, dsn, requiretls: false };
    let out = c.transaction(&m).await.unwrap().remove(0).1;
    drop(c);
    let (mail, rcpt) = server.await.unwrap();
    (mail, rcpt, out)
}

#[tokio::test]
async fn the_time_left_goes_to_the_next_server() {
    for (by, want) in [("7200;R", "R"), ("7200;RT", "RT"), ("7200;N", "N"), ("7200;NT", "NT")] {
        let (mail, _, out) = relayed("DELIVERBY", &dsn(by, "")).await;
        let value = mail.split(" BY=").nth(1).unwrap();
        let (left, mode) = value.split_once(';').unwrap();
        assert!((7190..=7200).contains(&left.parse::<i64>().unwrap()) && mode == want, "{mail}");
        assert!(matches!(out, RcptOutcome::Sent { by: true, .. }));
    }
    // RFC 2852 4.1.4: past times stay below zero.
    let (mail, _, _) = relayed("DELIVERBY 60", &dsn("-300;N", "")).await;
    assert!(mail.contains(" BY=-30") && mail.ends_with(";N"), "{mail}");
    let mut old = dsn("-1;N", "");
    old.by = Some(now() - 5_000_000_000);
    assert!(relayed("DELIVERBY", &old).await.0.ends_with(" BY=-999999999;N"));
}

#[tokio::test]
async fn a_server_without_deliverby_is_asked_to_report_delays() {
    for (by, notify, want) in [
        ("7200;N", "", " NOTIFY=FAILURE,DELAY"),
        ("7200;N", "SUCCESS", " NOTIFY=SUCCESS,DELAY"),
        ("7200;N", "DELAY", " NOTIFY=DELAY"),
        ("7200;N", "NEVER", " NOTIFY=NEVER"),
        ("-5;N", "", ""),
        ("7200;R", "", ""),
    ] {
        let (mail, rcpt, out) = relayed("DSN", &dsn(by, notify)).await;
        assert!(!mail.contains("BY="), "{mail}");
        assert_eq!(rcpt, format!("RCPT TO:<{TO}>{want}"));
        assert!(matches!(out, RcptOutcome::Sent { by: false, .. }));
    }
    let (_, rcpt, _) = relayed("DSN,DELIVERBY", &dsn("7200;N", "SUCCESS")).await;
    assert!(rcpt.ends_with(" NOTIFY=SUCCESS"), "{rcpt}");
}

#[test]
fn which_relays_are_reported() {
    for (by, notify, passed_on, reported) in [
        ("60;RT", "", true, true),
        ("60;NT", "SUCCESS", true, true),
        ("60;NT", "NEVER", true, false),
        ("60;N", "", true, false),
        ("60;N", "FAILURE", false, true),
        ("60;N", "NEVER", false, false),
        ("-60;N", "", false, false),
        ("60;R", "", false, false),
    ] {
        assert_eq!(dsn(by, notify).reports_relay(TO, passed_on), reported, "{by} {notify} {passed_on}");
    }
    assert!(!Dsn::default().reports_relay(TO, false));
}

#[test]
fn queued_limits_from_before_traces_still_read() {
    let d = Dsn::from_json(r#"{"by":1,"by_mode":"N"}"#);
    assert!(d.late() && !d.by_trace && !d.by_notified);
    assert_eq!(d.to_json(), r#"{"by":1,"by_mode":"N"}"#);
}

#[tokio::test]
async fn solicitations_are_named_where_thats_understood() {
    let raw = b"Subject: x\r\nSolicitation: net.example:ADV,\r\n org.example:ADV:ADLT, a b>SIZE=1\r\n\r\nSolicitation: c.d:E\r\n";
    let mail = |keywords: &'static str, raw: &'static [u8]| async move { relay(keywords, &Dsn::default(), raw).await.0 };
    assert_eq!(mail("NO-SOLICITING com.example:X", raw).await, "MAIL FROM:<bob@example.test> SOLICIT=net.example:ADV,org.example:ADV:ADLT");
    assert_eq!(mail("DSN", raw).await, "MAIL FROM:<bob@example.test>");
    assert_eq!(mail("NO-SOLICITING", b"Subject: x\r\n\r\nSolicitation: c.d:E\r\n").await, "MAIL FROM:<bob@example.test>");
}
