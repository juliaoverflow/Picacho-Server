use super::*;
use crate::config::Config;
use crate::smtp::deliver_vouched;
use crate::state::AppState;

const BOB: &str = "bob@example.test";
const KEY: &str = "s1._domainkey.news.test";

/// A DNS server that knows one TXT record, and one that never answers.
async fn dns(record: Option<String>) -> mail_auth::MessageAuthenticator {
    use mail_auth::hickory_resolver::config::{ConnectionConfig, NameServerConfig, ResolverConfig, ResolverOpts};
    let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut conn = ConnectionConfig::udp();
    conn.port = sock.local_addr().unwrap().port();
    let mut server = NameServerConfig::udp("127.0.0.1".parse().unwrap());
    server.connections = vec![conn];
    let mut opts = ResolverOpts::default();
    (opts.timeout, opts.attempts, opts.edns0) = (Duration::from_secs(2), 1, false);
    tokio::spawn(async move {
        let mut buf = [0u8; 1500];
        while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
            let Some(record) = &record else { continue };
            let end = 12 + buf[12..n].iter().position(|b| *b == 0).unwrap() + 5;
            let name: Vec<u8> = KEY.split('.').flat_map(|l| [&[l.len() as u8], l.as_bytes()].concat()).collect();
            let known = buf[12..end].to_ascii_lowercase().starts_with(&name);
            let mut r = buf[..2].to_vec();
            r.extend([0x81, if known { 0x80 } else { 0x83 }, 0, 1, 0, known as u8, 0, 0, 0, 0]);
            r.extend(&buf[12..end]);
            if known {
                let data: Vec<u8> = record.as_bytes().chunks(255).flat_map(|c| [&[c.len() as u8], c].concat()).collect();
                r.extend([0xc0, 0x0c, 0, 16, 0, 1, 0, 0, 0, 60]);
                r.extend((data.len() as u16).to_be_bytes());
                r.extend(data);
            }
            sock.send_to(&r, peer).await.unwrap();
        }
    });
    mail_auth::MessageAuthenticator::new(ResolverConfig::from_name_servers(vec![server]), opts).unwrap()
}

struct Srv {
    state: State,
    bob: i64,
    key: Vec<u8>,
    _dir: tempfile::TempDir,
}

async fn server(answers: bool) -> Srv {
    use base64::Engine;
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config { hostname: Some("mx.example.test".into()), ..Default::default() };
    cfg.storage.data_dir = dir.path().to_path_buf();
    let mut state = AppState::new(cfg).await.unwrap();
    let (private, public) = crate::smtp::delivery::generate_dkim(2048).unwrap();
    Arc::get_mut(&mut state).unwrap().resolver = Some(dns(answers.then(|| format!("v=DKIM1; k=rsa; p={public}"))).await);
    let mut s = (*state.settings()).clone();
    s.filter.enabled = false;
    s.server.primary_domain = Some("example.test".into());
    state.save_settings(s).await.unwrap();
    let d = state.db.create_domain("example.test", "local", "").await.unwrap();
    let bob = state.db.create_account(BOB, d, "!", "Bob", "user", 0).await.unwrap();
    Srv { state, bob, key: base64::engine::general_purpose::STANDARD.decode(private).unwrap(), _dir: dir }
}

const LIST: &str = "List-Unsubscribe: <mailto:u@news.test>, <https://news.test/u?1>\r\nList-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n";

impl Srv {
    fn signed(&self, message: &str, covered: &[&str], length: bool) -> String {
        let key = mail_auth::crypto::RsaKey::<mail_auth::crypto::Sha256>::from_key_der(rustls::pki_types::PrivateKeyDer::Pkcs1(self.key.clone().into())).unwrap();
        let mut signer = mail_auth::dkim::DkimSigner::from_key(key).domain("news.test").selector("s1").headers(covered.iter().copied());
        if length {
            signer = signer.body_length(true);
        }
        mail_auth::headers::HeaderWriter::to_header(&signer.sign(message.as_bytes()).unwrap()) + message
    }

    /// The flags of the newest message in a folder.
    async fn flags(&self, folder: &str) -> Vec<String> {
        let mb = self.state.db.mailbox(self.bob, folder).await.unwrap().unwrap_or_else(|| panic!("no {folder}"));
        let row = self.state.db.messages_by_uids(mb.id, 1, i64::MAX).await.unwrap().pop().unwrap();
        row.flags.split_whitespace().map(String::from).collect()
    }

    async fn unsubscribes(&self, message: &str, junk: bool) -> bool {
        deliver_vouched(&self.state, self.bob, "", "", message.as_bytes(), junk, &Arrival::default()).await.unwrap();
        self.flags(if junk { "Junk" } else { "INBOX" }).await.contains(&CAN_UNSUBSCRIBE.to_string())
    }

    async fn script(&self, script: &str) {
        crate::sieve::check(script).unwrap();
        self.state.db.sieve_put(self.bob, "main", script).await.unwrap();
        self.state.db.sieve_activate(self.bob, Some("main")).await.unwrap();
    }
}

fn news(list: &str) -> String {
    format!("From: News <n@news.test>\r\nTo: {BOB}\r\nSubject: News\r\n{list}\r\nRead\r\n")
}

const COVERED: [&str; 3] = ["From", "List-Unsubscribe", "List-Unsubscribe-Post"];

#[tokio::test]
async fn one_click_counts_where_a_signature_covers_it() {
    let s = server(true).await;
    let good = s.signed(&news(LIST), &COVERED, false);
    assert!(s.unsubscribes(&good, false).await);
    assert!(!s.unsubscribes(&good, true).await, "junk");
    assert!(!s.unsubscribes(&news(LIST), false).await, "unsigned");
    assert!(!s.unsubscribes(&good.replace("u?1", "u?2"), false).await, "changed");
    assert!(!s.unsubscribes(&good.replace("Read", "Reap"), false).await, "another body");
    for covered in [&["From"][..], &["From", "List-Unsubscribe"], &["From", "List-Unsubscribe-Post"]] {
        assert!(!s.unsubscribes(&s.signed(&news(LIST), covered, false), false).await, "{covered:?}");
    }
    assert!(!s.unsubscribes(&s.signed(&news(LIST), &COVERED, true), false).await, "l=");
    // One put on top isn't signed, whatever an app would show.
    assert!(!s.unsubscribes(&format!("List-Unsubscribe: <https://evil.test/>\r\n{good}"), false).await);
    let failed = "Authentication-Results: mx.example.test; spf=pass;\r\n\tdmarc=fail header.from=news.test\r\n";
    assert!(!s.unsubscribes(&format!("{failed}{good}"), false).await);
    assert!(s.unsubscribes(&format!("{}{good}", failed.replace("dmarc=fail", "dmarc=pass")), false).await);
}

#[tokio::test]
async fn one_click_is_checked_however_mail_arrives() {
    let s = server(true).await;
    let good = s.signed(&news(LIST), &COVERED, false);
    let has = |f: Vec<String>| f.contains(&CAN_UNSUBSCRIBE.to_string());
    assert!(matches!(crate::cloudflare::ingest(&s.state, "n@news.test", BOB, good.as_bytes()).await.unwrap(), crate::cloudflare::Ingested::Accepted));
    assert!(has(s.flags("INBOX").await));
    let target = crate::smtp::delivery::Target::Local(s.bob);
    crate::smtp::deliver_target(&s.state, "", news("").as_bytes(), target.clone(), false, &Arrival::default()).await.unwrap();
    assert!(!has(s.flags("INBOX").await));
    crate::smtp::deliver_target(&s.state, "", good.as_bytes(), target, false, &Arrival::default()).await.unwrap();
    assert!(has(s.flags("INBOX").await));
    // Cloudflare's own verdict counts.
    let failed = format!("Authentication-Results: mx.cloudflare.net; dkim=pass; dmarc=fail\r\n{good}");
    crate::cloudflare::ingest(&s.state, "n@news.test", BOB, failed.as_bytes()).await.unwrap();
    assert!(!has(s.flags("Junk").await));
}

#[tokio::test]
async fn mail_is_delivered_when_dns_isnt() {
    let s = server(false).await;
    assert!(!s.unsubscribes(&s.signed(&news(LIST), &COVERED, false), false).await);
}

#[tokio::test]
async fn scripts_change_what_the_keywords_say_not_the_keywords() {
    let s = server(true).await;
    let good = s.signed(&news(LIST), &COVERED, false);
    let go = |script: &'static str, raw: String| {
        let s = &s;
        async move {
            let trusted = Arrival { trusted: true, ..Default::default() };
            s.script(script).await;
            deliver_vouched(&s.state, s.bob, "", "", raw.as_bytes(), false, &trusted).await.unwrap();
            let mut f = s.flags("INBOX").await;
            f.sort();
            f
        }
    };
    let all = [CAN_UNSUBSCRIBE, NO_ATTACHMENT, IS_TRUSTED];
    assert_eq!(go("keep;", good.clone()).await, all);
    assert_eq!(go("require \"imap4flags\"; setflag [\"$HasAttachment\", \"$autosent $imported\", \"$MaskedEmail\", \"Mine\"]; removeflag \"$istrusted\";", good.clone()).await, [CAN_UNSUBSCRIBE, NO_ATTACHMENT, IS_TRUSTED, "Mine"]);
    assert_eq!(go("require \"editheader\"; addheader \"X-A\" \"b\";", good.clone()).await, all);
    assert_eq!(go("require \"editheader\"; deleteheader \"Subject\";", good.clone()).await, [CAN_UNSUBSCRIBE, NO_ATTACHMENT]);
    assert_eq!(go("require \"editheader\"; addheader \"List-Unsubscribe\" \"<https://x.test/>\";", good.clone()).await, [NO_ATTACHMENT, IS_TRUSTED]);
    let part = "Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n\r\nhi\r\n--b\r\nContent-Type: application/pdf; name=a.pdf\r\nContent-Disposition: attachment; filename=a.pdf\r\n\r\nx\r\n--b--";
    let with = good.replace("\r\n\r\nRead", &format!("\r\n{part}"));
    assert_eq!(go("keep;", with.clone()).await, [HAS_ATTACHMENT, IS_TRUSTED]);
    // What's stored counts.
    assert_eq!(go("require \"replace\"; replace \"nothing\";", with).await, [NO_ATTACHMENT]);
}

#[test]
fn others_flags_are_kept_but_the_servers() {
    let m = Marks { attachments: true, keywords: vec![IS_TRUSTED] };
    assert_eq!(m.on("\\Seen $ISTRUSTED $hasattachment Mine", Some(false)), "\\Seen Mine $hasnoattachment $istrusted");
    assert_eq!(m.on("\\Seen $IsTrusted", None), "\\Seen", "sealed");
    assert_eq!(Marks::imported().on("$canunsubscribe a", Some(true)), "a $imported");
}

#[test]
fn stored_mail_keeps_the_servers_keywords() {
    let list = |l: &[&str]| l.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let raw = b"From: a@b.example\r\nSubject: x\r\n\r\nhi\r\n";
    let before = list(&["\\Seen", "$istrusted", "$hasattachment", "$canunsubscribe"]);
    assert_eq!(kept(&before, &list(&["Mine", "$autosent"]), raw, None), ["Mine", "$istrusted", "$hasattachment", "$canunsubscribe"]);
    let replaced = Edit { message: Some(Arc::new(b"From: a@b.example\r\nSubject: x\r\n\r\nother\r\n".to_vec())), header: None, version: 1 };
    assert_eq!(kept(&before, &[], raw, Some(&replaced)), ["$hasnoattachment", "$canunsubscribe"]);
}

#[test]
fn one_click_needs_https_and_its_post_field() {
    let ok = |l: &str| offered(news(l).as_bytes()).is_some();
    assert!(ok(LIST) && ok(&LIST.replace("<https", "\r\n <HTTPS")));
    for bad in [
        "",
        "List-Unsubscribe: <https://news.test/u>\r\n",
        "List-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n",
        "List-Unsubscribe: <http://news.test/u>\r\nList-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n",
        "List-Unsubscribe: <mailto:u@news.test>\r\nList-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n",
        "List-Unsubscribe: https://news.test/u\r\nList-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n",
        "List-Unsubscribe: <https://>\r\nList-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n",
        "List-Unsubscribe: <https://news.test/u>\r\nList-Unsubscribe-Post: yes\r\n",
    ] {
        assert!(!ok(bad), "{bad}");
    }
    assert!(offered(b"List-Unsubscribe: <h\xc3\xa9ttps://>\r\nList-Unsubscribe-Post: \xff\r\n\r\n").is_none());
}

#[test]
fn fuzzed() {
    use crate::fuzz::{self, MAIL};
    const FLAGS: &[&str] = &["\\Seen", "$istrusted", "$HasAttachment", "$hasnoattachment", "$CANUNSUBSCRIBE", "Mine", "", "$autosent $maskedemail", "$imported\t$x"];
    fuzz::run("keywords", 400, |r| {
        let mut raw = fuzz::mail(r);
        if r.one_in(2) {
            raw = [LIST.as_bytes(), &raw].concat();
            fuzz::mutate(r, &mut raw, MAIL, &[b"List-Unsubscribe: <mailto:a@b.example>,<HTTPS://\xc3\xa9.example/>\r\n\r\n", b"Authentication-Results: a;\r\n dmarc = FAIL\r\n"]);
        }
        if r.one_in(20) {
            let most = if fuzz::long() { 1 << (12 + r.below(8)) } else { 1 << 14 };
            let many = fuzz::repeated(r, &raw, &[b"<https://xn--a/>", b"<https://a.example/>", b"<", b">", b",", b"https://", b"\r\n ", b"List-Unsubscribe: <https://a/>\r\n"], most);
            raw = [b"List-Unsubscribe: <https://a.example/>", &many[..], b"\r\nList-Unsubscribe-Post: List-Unsubscribe=One-Click\r\n\r\n"].concat();
        }
        let n = raw.len();
        let got = fuzz::bounded("offered", n, 200, || offered(&raw));
        // As many as there are fields of each, and none where there's none.
        if let Some(count) = got {
            assert_eq!(count, LIST_FIELDS.map(|f| values(&raw, f).len()));
            assert!(count.iter().all(|c| *c > 0));
        }
        fuzz::bounded("dmarc", n, 200, || fails_dmarc(&raw));
        // A failure put on top is seen, whatever the rest is.
        assert!(fails_dmarc(&[b"Authentication-Results: a;\r\n\tdmarc=fail\r\n", &raw[..]].concat()));
        let list = |r: &mut fuzz::Rng| (0..r.below(5)).map(|_| r.pick(FLAGS).to_string()).collect::<Vec<_>>();
        let (before, flags) = (list(r), list(r));
        let mut header = crate::sieve::edit::Header::of(&raw);
        let _ = header.add(r.pick(&["X-A", "From", "List-Unsubscribe"]), "x", r.one_in(2));
        let edit = Edit { message: r.one_in(2).then(|| Arc::new(fuzz::mail(r))), header: r.one_in(2).then(|| Arc::new(header.bytes())), version: r.below(2) };
        for e in [None, Some(&edit)] {
            let out = fuzz::bounded("kept", 2 * n + edit.apply(&raw).len(), 400, || kept(&before, &flags, &raw, e));
            // Only the server's that were there, or the other of the two.
            for f in out.iter().filter(|f| is_servers(f)) {
                let has = |k: &str| before.iter().any(|b| b.eq_ignore_ascii_case(k));
                assert!(has(f) || ([HAS_ATTACHMENT, NO_ATTACHMENT].contains(&f.as_str()) && (has(HAS_ATTACHMENT) || has(NO_ATTACHMENT))), "{before:?} {flags:?} {out:?}");
            }
        }
        let on = Marks::bounce().on(&flags.join(" "), Some(r.one_in(2)));
        assert_eq!(on.split(' ').filter(|f| is_servers(f)).count(), 2, "{on}");
    });
}
