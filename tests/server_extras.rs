//! The server extensions the Picacho app uses since 0.2.0 (see its
//! docs/SYNCHRONIZATION.md, "More recent additions"): IMAP MESSAGELIMIT,
//! UNAUTHENTICATE, LANGUAGE/COMPARATOR, LIST-METADATA and LIST-MYRIGHTS,
//! FILTERS, ANNOTATE, URLAUTH=BINARY, referrals, IMAPSIEVE and SCRAM; SMTP
//! Delivered-To, SUBMITTER/CONPERM/RRVS, MTRK with MTQP, ETRN and ODMR;
//! JMAP push subscriptions, tasks, masked addresses, S/MIME status and
//! notifications; DAV sharing, Schedule-Tag, Prefer, add-member, REBIND,
//! jCal/jCard, TZDIST, RSCALE and availability; and zero-access ciphertext.
use base64::Engine;
use picacho_server::config::Config;
use picacho_server::server::{spawn_listener, Proto};
use picacho_server::state::{AppState, State};
use serde_json::{json, Value};
use std::net::SocketAddr;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

const PW: &str = "Correct-Horse-9";

struct Srv {
    state: State,
    imap: SocketAddr,
    smtp: SocketAddr,
    submission: SocketAddr,
    web: SocketAddr,
    mtqp: SocketAddr,
    odmr: SocketAddr,
    managesieve: SocketAddr,
    _dir: tempfile::TempDir,
}

async fn server() -> Srv {
    server_with(|_| {}).await
}

async fn server_with(tweak: impl FnOnce(&mut Config)) -> Srv {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config { hostname: Some("mx.example.test".into()), ..Default::default() };
    cfg.storage.data_dir = dir.path().to_path_buf();
    tweak(&mut cfg);
    let state = AppState::new(cfg).await.unwrap();
    let mut s = (*state.settings()).clone();
    s.server.setup_complete = true;
    s.server.primary_domain = Some("example.test".into());
    s.security.verify_inbound = false;
    s.security.require_tls_for_auth = false;
    s.filter.bayes = false;
    s.filter.enabled = false;
    state.save_settings(s).await.unwrap();
    let d = state.db.create_domain("example.test", "local", "").await.unwrap();
    let hash = picacho_server::auth::hash_password(PW).unwrap();
    state.db.create_account("bob@example.test", d, &hash, "Bob", "user", 0).await.unwrap();
    state.db.create_account("amy@example.test", d, &hash, "Amy", "user", 0).await.unwrap();
    let any: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let imap = spawn_listener(state.clone(), any, Proto::Imap).await.unwrap();
    let smtp = spawn_listener(state.clone(), any, Proto::Smtp).await.unwrap();
    let submission = spawn_listener(state.clone(), any, Proto::Submission).await.unwrap();
    let mtqp = spawn_listener(state.clone(), any, Proto::Mtqp).await.unwrap();
    let odmr = spawn_listener(state.clone(), any, Proto::Odmr).await.unwrap();
    let managesieve = spawn_listener(state.clone(), any, Proto::ManageSieve).await.unwrap();
    picacho_server::jmap::push::spawn(state.clone());
    let web = picacho_server::web::serve(state.clone(), any).await.unwrap();
    Srv { state, imap, smtp, submission, web, mtqp, odmr, managesieve, _dir: dir }
}

// ------------------------------------------------------------ IMAP client

struct Imap {
    r: BufReader<tokio::net::tcp::OwnedReadHalf>,
    w: tokio::net::tcp::OwnedWriteHalf,
    n: u32,
    greeting: String,
}

impl Imap {
    async fn connect(addr: SocketAddr) -> Self {
        let (r, w) = TcpStream::connect(addr).await.unwrap().into_split();
        let mut s = Imap { r: BufReader::new(r), w, n: 0, greeting: String::new() };
        s.r.read_line(&mut s.greeting).await.unwrap();
        s
    }
    async fn login(addr: SocketAddr, user: &str) -> Self {
        let mut s = Self::connect(addr).await;
        let r = s.cmd(&format!("LOGIN {user} {PW}")).await;
        assert!(r.contains(" OK "), "{r}");
        s
    }
    async fn line(&mut self) -> String {
        let mut l = String::new();
        if self.r.read_line(&mut l).await.unwrap() == 0 {
            panic!("connection closed");
        }
        l
    }
    async fn cmd(&mut self, c: &str) -> String {
        self.n += 1;
        let tag = format!("a{}", self.n);
        self.w.write_all(format!("{tag} {c}\r\n").as_bytes()).await.unwrap();
        self.until(&tag).await
    }
    async fn until(&mut self, tag: &str) -> String {
        let mut all = String::new();
        loop {
            let l = self.line().await;
            if let Some(n) = l.trim_end().strip_suffix('}').and_then(|x| x.rsplit_once('{')).and_then(|(_, n)| n.trim_end_matches('+').parse::<usize>().ok()) {
                all.push_str(&l);
                let mut buf = vec![0u8; n];
                self.r.read_exact(&mut buf).await.unwrap();
                all.push_str(&String::from_utf8_lossy(&buf));
                continue;
            }
            all.push_str(&l);
            if l.starts_with(&format!("{tag} ")) {
                return all;
            }
        }
    }
    async fn append(&mut self, mailbox: &str, msg: &str) -> String {
        self.cmd(&format!("APPEND {mailbox} {{{}+}}\r\n{msg}", msg.len())).await
    }
}

fn msg(subject: &str, body: &str) -> String {
    format!("From: Amy <amy@example.test>\r\nTo: bob@example.test\r\nSubject: {subject}\r\nMessage-ID: <{subject}@example.test>\r\n\r\n{body}\r\n")
}

fn tagged_ok(r: &str) -> bool {
    r.lines().last().is_some_and(|l| l.split(' ').nth(1) == Some("OK"))
}

// ------------------------------------------------------------ IMAP tests

#[tokio::test]
async fn imap_limits_language_unauthenticate_and_listing_extras() {
    let s = server_with(|c| {
        c.limits.imap_message_limit = 3;
        c.limits.imap_save_limit = 2;
    })
    .await;
    let mut c = Imap::connect(s.imap).await;
    // LANGUAGE before signing in (RFC 5255): replies in German.
    let r = c.cmd("LANGUAGE").await;
    assert!(r.contains("* LANGUAGE (en de fr es)"), "{r}");
    let r = c.cmd("LANGUAGE de-AT").await;
    assert!(r.contains("* LANGUAGE (de)") && r.contains("Sprache geändert"), "{r}");
    assert!(c.cmd("LANGUAGE ja").await.contains(" NO "));
    let r = c.cmd(&format!("LOGIN bob@example.test {PW}")).await;
    assert!(r.contains(" OK ") && r.contains("Angemeldet"), "{r}");
    let caps = c.cmd("CAPABILITY").await;
    for cap in ["MESSAGELIMIT=3", "SAVELIMIT=2", "UNAUTHENTICATE", "LANGUAGE", "I18NLEVEL=2", "LIST-METADATA", "FILTERS", "ANNOTATE-EXPERIMENT-1", "URLAUTH=BINARY", "LOGIN-REFERRALS", "MAILBOX-REFERRALS", "IMAPSIEVE=sieve://mx.example.test"] {
        assert!(caps.contains(cap), "{cap}: {caps}");
    }
    c.cmd("LANGUAGE en").await;
    for i in 1..=5 {
        assert!(tagged_ok(&c.append("INBOX", &msg(&format!("m{i}"), "x")).await));
    }
    c.cmd("SELECT INBOX").await;
    // MESSAGELIMIT (RFC 9738): the highest UIDs, and where it stopped.
    let r = c.cmd("UID FETCH 1:* (UID FLAGS)").await;
    assert!(r.contains("UID 5") && r.contains("UID 3") && !r.contains("UID 2 ") && r.contains("[MESSAGELIMIT 3 3]"), "{r}");
    let r = c.cmd("UID FETCH 1:2 (UID)").await;
    assert!(r.contains("UID 1") && r.contains("UID 2") && !r.contains("MESSAGELIMIT"), "{r}");
    let r = c.cmd("FETCH 1:5 (UID)").await;
    assert!(r.contains("NO [MESSAGELIMIT 3]"), "{r}");
    c.cmd("CREATE Archive").await;
    let r = c.cmd("UID COPY 1:* Archive").await;
    assert!(r.contains("[MESSAGELIMIT 2 4]") && tagged_ok(&r), "{r}");
    // COMPARATOR (RFC 5255 4.7).
    let r = c.cmd("COMPARATOR").await;
    assert!(r.contains("* COMPARATOR \"i;unicode-casemap\""), "{r}");
    let r = c.cmd("COMPARATOR \"i;octet\"").await;
    assert!(r.contains("* COMPARATOR \"i;octet\"") && tagged_ok(&r), "{r}");
    let r = c.cmd("UID SEARCH SUBJECT M1").await;
    assert!(r.contains("* SEARCH\r\n"), "octet is case-sensitive: {r}");
    c.cmd("COMPARATOR \"i;unicode-casemap\"").await;
    let r = c.cmd("UID SEARCH SUBJECT M1").await;
    assert!(r.contains("* SEARCH 1"), "{r}");
    assert!(c.cmd("COMPARATOR \"i;nope\"").await.contains("BADCOMPARATOR"));
    // LIST-MYRIGHTS and LIST-METADATA (RFC 8440, RFC 9590).
    c.cmd("SETMETADATA INBOX (/shared/comment \"Main\")").await;
    let r = c.cmd("LIST \"\" \"*\" RETURN (MYRIGHTS METADATA (/shared/comment /private/comment) MAXSIZE 4096)").await;
    assert!(r.contains("* MYRIGHTS \"INBOX\" lrswipkxtea") && r.contains("* METADATA \"INBOX\" (\"/shared/comment\" \"Main\" \"/private/comment\" NIL)"), "{r}");
    // UNAUTHENTICATE (RFC 8437): signed out, still connected.
    let r = c.cmd("UNAUTHENTICATE").await;
    assert!(tagged_ok(&r), "{r}");
    assert!(c.cmd("SELECT INBOX").await.contains("BAD"));
    let plain = base64::engine::general_purpose::STANDARD.encode(format!("\0amy@example.test\0{PW}"));
    assert!(tagged_ok(&c.cmd(&format!("AUTHENTICATE PLAIN {plain}")).await));
    let r = c.cmd("SELECT INBOX").await;
    assert!(r.contains("* 0 EXISTS"), "now Amy's inbox: {r}");
}

#[tokio::test]
async fn imap_filters_annotations_urlauth_binary_and_referrals() {
    let s = server().await;
    let mut c = Imap::login(s.imap, "bob@example.test").await;
    c.append("INBOX", &msg("hello", "first")).await;
    c.append("INBOX", "From: x@y\r\nSubject: att\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nhi\r\n--b\r\nContent-Type: application/octet-stream\r\nContent-Transfer-Encoding: base64\r\n\r\naGVsbG8=\r\n--b--\r\n").await;
    c.cmd("SELECT INBOX").await;
    // FILTERS (RFC 5466): a named search kept on the server.
    let r = c.cmd("SETMETADATA \"\" (/private/filters/values/greet \"SUBJECT hello\")").await;
    assert!(tagged_ok(&r), "{r}");
    let r = c.cmd("UID SEARCH FILTER greet").await;
    assert!(r.contains("* SEARCH 1\r\n"), "{r}");
    assert!(c.cmd("UID SEARCH FILTER nope").await.contains("UNDEFINED-FILTER"));
    // ANNOTATE (RFC 5257): a private note on a message.
    let r = c.cmd("UID STORE 1 ANNOTATION (/comment (\"value.priv\" \"Call back\"))").await;
    assert!(tagged_ok(&r), "{r}");
    let r = c.cmd("UID FETCH 1 (ANNOTATION ((/comment) (\"value.priv\" \"value.shared\")))").await;
    assert!(r.contains("ANNOTATION (\"/comment\" (\"value.priv\" \"Call back\" \"value.shared\" NIL))"), "{r}");
    let r = c.cmd("UID SEARCH ANNOTATION /comment value.priv \"call\"").await;
    assert!(r.contains("* SEARCH 1\r\n"), "{r}");
    // Amy doesn't see Bob's private note on her own copy... annotations
    // follow a copy, and private ones stay the owner's.
    c.cmd("CREATE Keep").await;
    c.cmd("UID COPY 1 Keep").await;
    c.cmd("SELECT Keep").await;
    let r = c.cmd("UID FETCH 1 (ANNOTATION (/comment value.priv))").await;
    assert!(r.contains("Call back"), "copied: {r}");
    c.cmd("SELECT INBOX").await;
    // URLAUTH=BINARY (RFC 5524): a part decoded.
    let r = c.cmd("GENURLAUTH \"imap://bob%40example.test@mx.example.test/INBOX/;UID=2/;SECTION=2;urlauth=user+bob%40example.test\" INTERNAL").await;
    let url = r.split('"').nth(1).unwrap().to_string();
    let r = c.cmd(&format!("URLFETCH (\"{url}\" BINARY BODYPARTSTRUCTURE)")).await;
    assert!(r.contains("(BINARY {5}\r\nhello") && r.to_ascii_uppercase().contains("BODYPARTSTRUCTURE (\"APPLICATION\" \"OCTET-STREAM\""), "{r}");
    // MAILBOX-REFERRALS (RFC 2193) and LOGIN-REFERRALS (RFC 2221).
    let bob = s.state.db.account_by_email("bob@example.test").await.unwrap().unwrap();
    s.state.db.set_account_pref(bob.id, "mailbox_referrals", json!({"Old": "imap://old.example.test/Old"})).await.unwrap();
    let r = c.cmd("RLIST \"\" \"*\"").await;
    assert!(r.contains("\"/\" Old") || r.contains("\"/\" \"Old\""), "{r}");
    assert!(!c.cmd("LIST \"\" \"*\"").await.contains(" Old"));
    let r = c.cmd("SELECT Old").await;
    assert!(r.contains("NO [REFERRAL imap://old.example.test/Old]"), "{r}");
    s.state.db.set_account_pref(bob.id, "imap_referral", json!("imap://bob@elsewhere.example.test/")).await.unwrap();
    let mut d = Imap::connect(s.imap).await;
    let r = d.cmd(&format!("LOGIN bob@example.test {PW}")).await;
    assert!(r.contains("NO [REFERRAL imap://bob@elsewhere.example.test/]"), "{r}");
}

#[tokio::test]
async fn imapsieve_runs_the_junk_folders_script() {
    let s = server().await;
    let bob = s.state.db.account_by_email("bob@example.test").await.unwrap().unwrap();
    s.state.db.sieve_put(bob.id, "learn", "require [\"imapsieve\", \"environment\", \"imap4flags\"];\nif environment :is \"imap.cause\" \"COPY\" { addflag \"$Junk\"; removeflag \"$NotJunk\"; }\n").await.unwrap();
    let mut c = Imap::login(s.imap, "bob@example.test").await;
    c.cmd("CREATE Junk (USE (\\Junk))").await;
    c.append("INBOX", &msg("spammy", "buy now")).await;
    // The client sets the script on Junk (RFC 6785 3.1).
    let r = c.cmd("SETMETADATA Junk (/shared/imapsieve/script \"learn\")").await;
    assert!(tagged_ok(&r), "{r}");
    c.cmd("SELECT INBOX").await;
    c.cmd("UID STORE 1 +FLAGS ($NotJunk)").await;
    c.cmd("UID MOVE 1 Junk").await;
    c.cmd("SELECT Junk").await;
    let r = c.cmd("UID FETCH 1:* FLAGS").await;
    assert!(r.contains("$Junk") && !r.contains("$NotJunk"), "{r}");
}

#[tokio::test]
async fn message_limit_is_reported_and_enforced() {
    let s = server().await;
    let bob = s.state.db.account_by_email("bob@example.test").await.unwrap().unwrap();
    let mut set = (*s.state.settings()).clone();
    set.limits.max_messages_per_account = 5;
    s.state.save_settings(set).await.unwrap();
    // Bob's own limit wins over the default.
    s.state.db.set_account_pref(bob.id, "quota_messages", json!(2)).await.unwrap();
    let mut c = Imap::login(s.imap, "bob@example.test").await;
    assert!(c.cmd("CAPABILITY").await.contains("QUOTA=RES-MESSAGE"));
    assert!(tagged_ok(&c.append("INBOX", &msg("one", "1")).await));
    assert!(tagged_ok(&c.append("INBOX", &msg("two", "2")).await));
    let r = c.append("INBOX", &msg("three", "3")).await;
    assert!(r.contains("NO [OVERQUOTA]"), "{r}");
    let r = c.cmd("GETQUOTA \"\"").await;
    assert!(r.contains("MESSAGE 2 2"), "{r}");
    c.cmd("CREATE Keep").await;
    c.cmd("SELECT INBOX").await;
    let r = c.cmd("UID COPY 1 Keep").await;
    assert!(r.contains("NO [OVERQUOTA]"), "{r}");
    // Moves within the account don't add messages.
    assert!(tagged_ok(&c.cmd("UID MOVE 1 Keep").await));
    // Mail from outside waits (452) rather than being lost.
    let mut m = Smtp::connect(s.smtp).await;
    m.cmd("EHLO c.example").await;
    m.cmd("MAIL FROM:<x@other.example>").await;
    let r = m.cmd("RCPT TO:<bob@example.test>").await;
    assert!(r.starts_with("452"), "{r}");
    // Back to the default (5), then no limit.
    s.state.db.set_account_pref(bob.id, "quota_messages", serde_json::Value::Null).await.unwrap();
    assert!(c.cmd("GETQUOTA \"\"").await.contains("MESSAGE 2 5"));
    assert!(tagged_ok(&c.append("INBOX", &msg("three", "3")).await));
    s.state.db.set_account_pref(bob.id, "quota_messages", json!(0)).await.unwrap();
    assert!(!c.cmd("GETQUOTA \"\"").await.contains("MESSAGE"));
}

#[tokio::test]
async fn scram_sha256_for_imap_smtp_and_managesieve() {
    let s = server().await;
    // Keys for the password come with it (here: set again).
    let bob = s.state.db.account_by_email("bob@example.test").await.unwrap().unwrap();
    picacho_server::scram::remember(&s.state, bob.id, "password", PW).await;
    let mut set = (*s.state.settings()).clone();
    set.security.scram = "on".into();
    s.state.save_settings(set).await.unwrap();
    let b64 = base64::engine::general_purpose::STANDARD;
    let mut c = Imap::connect(s.imap).await;
    assert!(c.greeting.contains("AUTH=SCRAM-SHA-256"), "{}", c.greeting);
    let cnonce = "fyko+d2lbbFgONRv9qkxdawL";
    let first = format!("n,,n=bob@example.test,r={cnonce}");
    c.w.write_all(format!("s1 AUTHENTICATE SCRAM-SHA-256 {}\r\n", b64.encode(&first)).as_bytes()).await.unwrap();
    let l = c.line().await;
    let server_first = String::from_utf8(b64.decode(l.trim_start_matches("+ ").trim()).unwrap()).unwrap();
    let (fin, expected) = scram_final(&first[3..], &server_first, PW);
    c.w.write_all(format!("{}\r\n", b64.encode(&fin)).as_bytes()).await.unwrap();
    let l = c.line().await;
    let server_final = String::from_utf8(b64.decode(l.trim_start_matches("+ ").trim()).unwrap()).unwrap();
    assert_eq!(server_final, format!("v={expected}"));
    c.w.write_all(b"\r\n").await.unwrap();
    let r = c.until("s1").await;
    assert!(tagged_ok(&r), "{r}");
    // A wrong password fails.
    let mut d = Imap::connect(s.imap).await;
    let first = format!("n,,n=bob@example.test,r={cnonce}");
    d.w.write_all(format!("s1 AUTHENTICATE SCRAM-SHA-256 {}\r\n", b64.encode(&first)).as_bytes()).await.unwrap();
    let l = d.line().await;
    let sf = String::from_utf8(b64.decode(l.trim_start_matches("+ ").trim()).unwrap()).unwrap();
    let (fin, _) = scram_final(&first[3..], &sf, "wrong-password");
    d.w.write_all(format!("{}\r\n", b64.encode(&fin)).as_bytes()).await.unwrap();
    assert!(d.until("s1").await.contains("NO [AUTHENTICATIONFAILED]"));
    // SMTP submission.
    let mut m = Smtp::connect(s.submission).await;
    assert!(m.cmd("EHLO c").await.contains("SCRAM-SHA-256"));
    let first = format!("n,,n=bob@example.test,r={cnonce}");
    let r = m.cmd(&format!("AUTH SCRAM-SHA-256 {}", b64.encode(&first))).await;
    let sf = String::from_utf8(b64.decode(r[4..].trim()).unwrap()).unwrap();
    let (fin, expected) = scram_final(&first[3..], &sf, PW);
    let r = m.cmd(&b64.encode(&fin)).await;
    assert_eq!(String::from_utf8(b64.decode(r[4..].trim()).unwrap()).unwrap(), format!("v={expected}"));
    assert!(m.cmd("").await.starts_with("235"));
    // ManageSieve: the proof comes in the OK (RFC 5804).
    let (r, mut w) = TcpStream::connect(s.managesieve).await.unwrap().into_split();
    let mut r = BufReader::new(r);
    let mut hello = String::new();
    while !hello.contains("OK ") {
        r.read_line(&mut hello).await.unwrap();
    }
    assert!(hello.contains("SCRAM-SHA-256"), "{hello}");
    let first = format!("n,,n=bob@example.test,r={cnonce}");
    w.write_all(format!("AUTHENTICATE \"SCRAM-SHA-256\" \"{}\"\r\n", b64.encode(&first)).as_bytes()).await.unwrap();
    let mut l = String::new();
    r.read_line(&mut l).await.unwrap();
    let sf = String::from_utf8(b64.decode(l.trim().trim_matches('"')).unwrap()).unwrap();
    let (fin, expected) = scram_final(&first[3..], &sf, PW);
    w.write_all(format!("\"{}\"\r\n", b64.encode(&fin)).as_bytes()).await.unwrap();
    let mut ok = String::new();
    r.read_line(&mut ok).await.unwrap();
    assert!(ok.starts_with("OK (SASL \"") && ok.contains(&b64.encode(format!("v={expected}"))), "{ok}");
}

#[tokio::test]
async fn scram_sha512_once_every_account_has_keys() {
    let s = server().await;
    let bob = s.state.db.account_by_email("bob@example.test").await.unwrap().unwrap();
    picacho_server::scram::remember(&s.state, bob.id, "password", PW).await;
    let b64 = base64::engine::general_purpose::STANDARD;
    // Amy has no keys yet: no SHA-512 (nor SHA-256) in "auto".
    let c = Imap::connect(s.imap).await;
    assert!(!c.greeting.contains("SCRAM-SHA-512"), "{}", c.greeting);
    let amy = s.state.db.account_by_email("amy@example.test").await.unwrap().unwrap();
    picacho_server::scram::remember(&s.state, amy.id, "password", PW).await;
    let mut c = Imap::connect(s.imap).await;
    assert!(c.greeting.contains("AUTH=SCRAM-SHA-512") && c.greeting.contains("AUTH=SCRAM-SHA-256") && c.greeting.contains("AUTH=SCRAM-SHA-1"), "{}", c.greeting);
    // Not TLS: no -PLUS, and a client asking to bind is refused.
    assert!(!c.greeting.contains("-PLUS"), "{}", c.greeting);
    let cnonce = "rOprNGfwEbeRWgbNEkqO";
    let first = format!("n,,n=bob@example.test,r={cnonce}");
    c.w.write_all(format!("s1 AUTHENTICATE SCRAM-SHA-512 {}\r\n", b64.encode(&first)).as_bytes()).await.unwrap();
    let l = c.line().await;
    let server_first = String::from_utf8(b64.decode(l.trim_start_matches("+ ").trim()).unwrap()).unwrap();
    let (fin, expected) = scram512_final(&first[3..], &server_first, PW);
    c.w.write_all(format!("{}\r\n", b64.encode(&fin)).as_bytes()).await.unwrap();
    let l = c.line().await;
    let server_final = String::from_utf8(b64.decode(l.trim_start_matches("+ ").trim()).unwrap()).unwrap();
    assert_eq!(server_final, format!("v={expected}"));
    c.w.write_all(b"\r\n").await.unwrap();
    assert!(tagged_ok(&c.until("s1").await));
    let mut d = Imap::connect(s.imap).await;
    let first = format!("p=tls-server-end-point,,n=bob@example.test,r={cnonce}");
    d.w.write_all(format!("s1 AUTHENTICATE SCRAM-SHA-512 {}\r\n", b64.encode(&first)).as_bytes()).await.unwrap();
    assert!(d.until("s1").await.contains("NO [AUTHENTICATIONFAILED]"));
}

fn scram512_final(client_first_bare: &str, server_first: &str, password: &str) -> (String, String) {
    use ring::{digest, hmac, pbkdf2};
    let b64 = base64::engine::general_purpose::STANDARD;
    let field = |k: &str| server_first.split(',').find_map(|f| f.strip_prefix(k)).unwrap().to_string();
    let (nonce, salt, it) = (field("r="), b64.decode(field("s=")).unwrap(), field("i=").parse::<u32>().unwrap());
    let mac = |k: &[u8], d: &[u8]| hmac::sign(&hmac::Key::new(hmac::HMAC_SHA512, k), d).as_ref().to_vec();
    let mut salted = [0u8; 64];
    pbkdf2::derive(pbkdf2::PBKDF2_HMAC_SHA512, std::num::NonZeroU32::new(it).unwrap(), &salt, password.as_bytes(), &mut salted);
    let client_key = mac(&salted, b"Client Key");
    let stored = digest::digest(&digest::SHA512, &client_key);
    let without = format!("c=biws,r={nonce}");
    let am = format!("{client_first_bare},{server_first},{without}");
    let sig = mac(stored.as_ref(), am.as_bytes());
    let proof: Vec<u8> = client_key.iter().zip(sig.iter()).map(|(a, b)| a ^ b).collect();
    let server_sig = mac(&mac(&salted, b"Server Key"), am.as_bytes());
    (format!("{without},p={}", b64.encode(proof)), b64.encode(server_sig))
}

/// The client's final message and the server signature to expect.
fn scram_final(client_first_bare: &str, server_first: &str, password: &str) -> (String, String) {
    use hmac::{Hmac, Mac};
    use sha2::{Digest, Sha256};
    let b64 = base64::engine::general_purpose::STANDARD;
    let mut nonce = "";
    let mut salt = vec![];
    let mut it = 4096u32;
    for f in server_first.split(',') {
        if let Some(r) = f.strip_prefix("r=") {
            nonce = r;
        } else if let Some(x) = f.strip_prefix("s=") {
            salt = b64.decode(x).unwrap();
        } else if let Some(x) = f.strip_prefix("i=") {
            it = x.parse().unwrap();
        }
    }
    let hmac = |k: &[u8], d: &[u8]| -> Vec<u8> {
        let mut m = <Hmac<Sha256> as Mac>::new_from_slice(k).unwrap();
        m.update(d);
        m.finalize().into_bytes().to_vec()
    };
    let mut salted = [0u8; 32];
    ring::pbkdf2::derive(ring::pbkdf2::PBKDF2_HMAC_SHA256, std::num::NonZeroU32::new(it).unwrap(), &salt, password.as_bytes(), &mut salted);
    let client_key = hmac(&salted, b"Client Key");
    let stored = Sha256::digest(&client_key);
    let without = format!("c=biws,r={nonce}");
    let am = format!("{client_first_bare},{server_first},{without}");
    let sig = hmac(&stored, am.as_bytes());
    let proof: Vec<u8> = client_key.iter().zip(sig.iter()).map(|(a, b)| a ^ b).collect();
    let server_key = hmac(&salted, b"Server Key");
    (format!("{without},p={}", b64.encode(proof)), b64.encode(hmac(&server_key, am.as_bytes())))
}

// ------------------------------------------------------------ SMTP

struct Smtp {
    r: BufReader<tokio::net::tcp::OwnedReadHalf>,
    w: tokio::net::tcp::OwnedWriteHalf,
}

impl Smtp {
    async fn connect(addr: SocketAddr) -> Self {
        let (r, w) = TcpStream::connect(addr).await.unwrap().into_split();
        let mut s = Smtp { r: BufReader::new(r), w };
        assert!(s.reply().await.starts_with("220"));
        s
    }
    async fn reply(&mut self) -> String {
        let mut all = String::new();
        loop {
            let mut l = String::new();
            self.r.read_line(&mut l).await.unwrap();
            all.push_str(&l);
            if l.len() < 4 || l.as_bytes()[3] == b' ' {
                return all;
            }
        }
    }
    async fn cmd(&mut self, c: &str) -> String {
        self.w.write_all(format!("{c}\r\n").as_bytes()).await.unwrap();
        self.reply().await
    }
    async fn login(&mut self, user: &str) {
        let t = base64::engine::general_purpose::STANDARD.encode(format!("\0{user}\0{PW}"));
        let r = self.cmd(&format!("AUTH PLAIN {t}")).await;
        assert!(r.starts_with("235"), "{r}");
    }
    async fn data(&mut self, msg: &str) -> String {
        assert!(self.cmd("DATA").await.starts_with("354"));
        self.w.write_all(format!("{msg}\r\n.\r\n").as_bytes()).await.unwrap();
        self.reply().await
    }
}

#[tokio::test]
async fn smtp_delivered_to_rrvs_submitter_conperm_and_tracking() {
    let s = server().await;
    let mut m = Smtp::connect(s.smtp).await;
    let ehlo = m.cmd("EHLO client.example").await;
    for ext in ["SUBMITTER", "CONPERM", "RRVS", "ETRN", "MTRK"] {
        assert!(ehlo.contains(ext), "{ext}: {ehlo}");
    }
    // RRVS (RFC 7293): Bob's mailbox was made just now, after 2001.
    assert!(m.cmd("MAIL FROM:<x@elsewhere.test> SUBMITTER=x@elsewhere.test CONPERM").await.starts_with("250"));
    let r = m.cmd("RCPT TO:<bob@example.test> RRVS=2001-01-01T00:00:00Z").await;
    assert!(r.starts_with("550 5.7.17"), "{r}");
    let r = m.cmd("RCPT TO:<bob@example.test> RRVS=2099-01-01T00:00:00Z;C").await;
    assert!(r.starts_with("250"), "{r}");
    assert!(m.data(&msg("dt", "x")).await.starts_with("250"));
    // Delivered-To (RFC 9228) on the stored copy.
    let mut c = Imap::login(s.imap, "bob@example.test").await;
    c.cmd("SELECT INBOX").await;
    let r = c.cmd("UID FETCH 1 BODY.PEEK[HEADER.FIELDS (DELIVERED-TO)]").await;
    assert!(r.contains("Delivered-To: bob@example.test"), "{r}");

    // MTRK (RFC 3885) with MTQP (RFC 3887): track what became of a message.
    let b64 = base64::engine::general_purpose::STANDARD;
    let secret = b64.encode(b"0123456789abcdef0123456789abcdef");
    let cert = b64.encode(ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, b"0123456789abcdef0123456789abcdef").as_ref());
    let mut sub = Smtp::connect(s.submission).await;
    sub.cmd("EHLO client").await;
    sub.login("bob@example.test").await;
    assert!(sub.cmd(&format!("MAIL FROM:<bob@example.test> MTRK={cert}")).await.starts_with("501"), "MTRK needs ENVID");
    assert!(sub.cmd("RSET").await.starts_with("250"));
    assert!(sub.cmd(&format!("MAIL FROM:<bob@example.test> ENVID=t1@example.test MTRK={cert}:3600")).await.starts_with("250"));
    assert!(sub.cmd("RCPT TO:<amy@example.test> NOTIFY=SUCCESS").await.starts_with("250"));
    assert!(sub.data("From: bob@example.test\r\nTo: amy@example.test\r\nSubject: tracked\r\n\r\nhi").await.starts_with("250"));
    let (r, mut w) = TcpStream::connect(s.mtqp).await.unwrap().into_split();
    let mut r = BufReader::new(r);
    let mut l = String::new();
    r.read_line(&mut l).await.unwrap();
    assert!(l.starts_with("+OK+/MTQP"), "{l}");
    loop {
        let mut x = String::new();
        r.read_line(&mut x).await.unwrap();
        if x.trim() == "." {
            break;
        }
    }
    w.write_all(format!("TRACK t1@example.test {secret}\r\n").as_bytes()).await.unwrap();
    let mut out = String::new();
    loop {
        let mut x = String::new();
        r.read_line(&mut x).await.unwrap();
        if x.trim() == "." {
            break;
        }
        out.push_str(&x);
    }
    assert!(out.starts_with("+OK+") && out.contains("message/tracking-status") && out.contains("Final-Recipient: rfc822; amy@example.test") && out.contains("Action: delivered"), "{out}");
    w.write_all(b"TRACK t1@example.test d3Jvbmc=\r\n").await.unwrap();
    let mut x = String::new();
    r.read_line(&mut x).await.unwrap();
    assert!(x.starts_with("-ERR/noinfo"), "{x}");
}

#[tokio::test]
async fn etrn_and_odmr_hand_over_waiting_mail() {
    let s = server().await;
    // A relay domain with mail stuck in the queue, and an on-demand domain.
    let d = s.state.db.create_domain("ondemand.test", "odmr", "bob@example.test").await.unwrap();
    let _ = d;
    let mut m = Smtp::connect(s.smtp).await;
    m.cmd("EHLO relay.example").await;
    assert!(m.cmd("MAIL FROM:<x@elsewhere.test>").await.starts_with("250"));
    assert!(m.cmd("RCPT TO:<ana@ondemand.test>").await.starts_with("250"));
    assert!(m.data("From: x@elsewhere.test\r\nTo: ana@ondemand.test\r\nSubject: waiting\r\n\r\n..dotted line\r\nbody").await.starts_with("250"));
    // ETRN (RFC 1985): not for on-demand domains, and nothing for others.
    assert!(m.cmd("ETRN ondemand.test").await.starts_with("459"));
    assert!(m.cmd("ETRN nowhere.test").await.starts_with("251"));
    // ODMR (RFC 2645): sign in, ATRN, and the connection turns around.
    let (r, mut w) = TcpStream::connect(s.odmr).await.unwrap().into_split();
    let mut r = BufReader::new(r);
    assert!(read(&mut r).await.starts_with("220"));
    w.write_all(b"EHLO ana.ondemand.test\r\n").await.unwrap();
    assert!(read(&mut r).await.contains("ATRN"));
    w.write_all(b"MAIL FROM:<a@b>\r\n").await.unwrap();
    assert!(read(&mut r).await.starts_with("502"));
    w.write_all(b"ATRN ondemand.test\r\n").await.unwrap();
    assert!(read(&mut r).await.starts_with("530"), "sign in first");
    let t = base64::engine::general_purpose::STANDARD.encode(format!("\0amy@example.test\0{PW}"));
    w.write_all(format!("AUTH PLAIN {t}\r\n").as_bytes()).await.unwrap();
    assert!(read(&mut r).await.starts_with("235"));
    w.write_all(b"ATRN ondemand.test\r\n").await.unwrap();
    assert!(read(&mut r).await.starts_with("530"), "Amy may not collect it");
    w.write_all(b"QUIT\r\n").await.unwrap();
    let (r, mut w) = TcpStream::connect(s.odmr).await.unwrap().into_split();
    let mut r = BufReader::new(r);
    assert!(read(&mut r).await.starts_with("220"));
    w.write_all(b"EHLO ana.ondemand.test\r\n").await.unwrap();
    read(&mut r).await;
    let t = base64::engine::general_purpose::STANDARD.encode(format!("\0bob@example.test\0{PW}"));
    w.write_all(format!("AUTH PLAIN {t}\r\n").as_bytes()).await.unwrap();
    assert!(read(&mut r).await.starts_with("235"));
    w.write_all(b"ATRN ondemand.test\r\n").await.unwrap();
    assert!(read(&mut r).await.starts_with("250"));
    // Now we're the server.
    w.write_all(b"220 ana.ondemand.test ready\r\n").await.unwrap();
    let mut got = String::new();
    loop {
        let mut l = String::new();
        if r.read_line(&mut l).await.unwrap() == 0 {
            break;
        }
        let up = l.to_ascii_uppercase();
        if up.starts_with("EHLO") {
            w.write_all(b"250-ana.ondemand.test\r\n250 8BITMIME\r\n").await.unwrap();
        } else if up.starts_with("MAIL") || up.starts_with("RCPT") {
            got.push_str(&l);
            w.write_all(b"250 OK\r\n").await.unwrap();
        } else if up.starts_with("DATA") {
            w.write_all(b"354 go\r\n").await.unwrap();
            loop {
                let mut d = String::new();
                r.read_line(&mut d).await.unwrap();
                if d == ".\r\n" {
                    break;
                }
                got.push_str(&d);
            }
            w.write_all(b"250 OK\r\n").await.unwrap();
        } else if up.starts_with("QUIT") {
            w.write_all(b"221 bye\r\n").await.unwrap();
            break;
        } else {
            w.write_all(b"250 OK\r\n").await.unwrap();
        }
    }
    assert!(got.contains("RCPT TO:<ana@ondemand.test>") && got.contains("Subject: waiting") && got.contains("..dotted line"), "{got}");
    assert_eq!(s.state.db.held_count("odmr:ondemand.test").await.unwrap(), 0);
}

// ------------------------------------------------------------ JMAP

struct Jmap {
    base: String,
    user: String,
    c: reqwest::Client,
    account: String,
}

impl Jmap {
    async fn new(s: &Srv, user: &str) -> (Self, Value) {
        let base = format!("http://{}", s.web);
        let c = reqwest::Client::new();
        let session: Value = c.get(format!("{base}/.well-known/jmap")).basic_auth(user, Some(PW)).send().await.unwrap().json().await.unwrap();
        let account = session["primaryAccounts"]["urn:ietf:params:jmap:mail"].as_str().unwrap().to_string();
        (Jmap { base, user: user.into(), c, account }, session)
    }
    async fn call(&self, calls: Value) -> Vec<Value> {
        let using = [
            "urn:ietf:params:jmap:core",
            "urn:ietf:params:jmap:mail",
            "urn:ietf:params:jmap:calendars",
            "urn:ietf:params:jmap:contacts",
            "urn:ietf:params:jmap:principals",
            "urn:ietf:params:jmap:tasks",
            "urn:ietf:params:jmap:smimeverify",
            "https://www.fastmail.com/dev/maskedemail",
        ];
        let r: Value = self.c.post(format!("{}/jmap/api", self.base)).basic_auth(&self.user, Some(PW)).json(&json!({"using": using, "methodCalls": calls})).send().await.unwrap().json().await.unwrap();
        r["methodResponses"].as_array().cloned().unwrap_or_else(|| panic!("{r}"))
    }
    async fn one(&self, method: &str, mut args: Value) -> Value {
        if !method.starts_with("PushSubscription/") {
            args["accountId"] = json!(self.account);
        }
        let r = self.call(json!([[method, args, "0"]])).await;
        assert_eq!(r[0][0], method, "{}", r[0]);
        r[0][1].clone()
    }
}

#[tokio::test]
async fn jmap_push_subscriptions_with_web_push_encryption() {
    std::env::set_var("PICACHO_PUSH_ALLOW_PRIVATE", "1");
    let s = server().await;
    // A push service that keeps what it's sent.
    type Pushes = std::sync::Arc<parking_lot::Mutex<Vec<(axum::http::HeaderMap, Vec<u8>)>>>;
    let got: Pushes = Default::default();
    let g2 = got.clone();
    let app = axum::Router::new().route(
        "/push",
        axum::routing::post(move |h: axum::http::HeaderMap, b: axum::body::Bytes| {
            let g = g2.clone();
            async move {
                g.lock().push((h, b.to_vec()));
                axum::http::StatusCode::CREATED
            }
        }),
    );
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    let (bob, session) = Jmap::new(&s, "bob@example.test").await;
    let vapid = session["capabilities"]["urn:ietf:params:jmap:webpush-vapid"]["applicationServerKey"].as_str().unwrap().to_string();
    assert_eq!(base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&vapid).unwrap().len(), 65);
    // The app's Web Push keys.
    let rng = ring::rand::SystemRandom::new();
    let ua = ring::agreement::EphemeralPrivateKey::generate(&ring::agreement::ECDH_P256, &rng).unwrap();
    let ua_pub = ua.compute_public_key().unwrap().as_ref().to_vec();
    let auth = [9u8; 16];
    let u = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let r = bob
        .one("PushSubscription/set", json!({"create": {"p": {"deviceClientId": "dev1", "url": format!("http://127.0.0.1:{port}/push"),
            "keys": {"p256dh": u.encode(&ua_pub), "auth": u.encode(auth)}, "types": ["Email", "Mailbox"]}}}))
        .await;
    let id = r["created"]["p"]["id"].as_str().unwrap_or_else(|| panic!("{r}")).to_string();
    // The verification push arrives encrypted (RFC 8291) with VAPID.
    for _ in 0..50 {
        if !got.lock().is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let (h, body) = got.lock()[0].clone();
    assert_eq!(h.get("content-encoding").unwrap(), "aes128gcm");
    assert!(h.get("authorization").unwrap().to_str().unwrap().starts_with("vapid t="));
    let plain = decrypt_push(ua, &ua_pub, &auth, &body);
    let v: Value = serde_json::from_slice(&plain).unwrap();
    assert_eq!(v["@type"], "PushVerification");
    assert_eq!(v["pushSubscriptionId"], id);
    let r = bob.one("PushSubscription/set", json!({"update": {&id: {"verificationCode": "wrong"}}})).await;
    assert!(r["notUpdated"][&id].is_object(), "{r}");
    let r = bob.one("PushSubscription/set", json!({"update": {&id: {"verificationCode": v["verificationCode"]}}})).await;
    assert!(r["updated"].get(&id).is_some(), "{r}");
    let g = bob.one("PushSubscription/get", json!({})).await;
    assert_eq!(g["list"][0]["deviceClientId"], "dev1");
    assert!(g["list"][0].get("keys").is_none(), "keys aren't returned unless asked");
    // A change is pushed as a StateChange (the key was used once: a new one per message).
    got.lock().clear();
    let mut c = Imap::login(s.imap, "bob@example.test").await;
    c.append("INBOX", &msg("pushed", "x")).await;
    for _ in 0..80 {
        if !got.lock().is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(!got.lock().is_empty(), "no StateChange pushed");
    let r = bob.one("PushSubscription/set", json!({"destroy": [&id]})).await;
    assert_eq!(r["destroyed"][0], id);
}

fn decrypt_push(ua: ring::agreement::EphemeralPrivateKey, ua_pub: &[u8], auth: &[u8], msg: &[u8]) -> Vec<u8> {
    use aes_gcm::aead::{Aead, KeyInit};
    use hmac::{Hmac, Mac};
    let hmac = |k: &[u8], parts: &[&[u8]]| -> Vec<u8> {
        let mut m = <Hmac<sha2::Sha256> as Mac>::new_from_slice(k).unwrap();
        for p in parts {
            m.update(p);
        }
        m.finalize().into_bytes().to_vec()
    };
    let salt = &msg[..16];
    let idlen = msg[20] as usize;
    let as_pub = &msg[21..21 + idlen];
    let ct = &msg[21 + idlen..];
    let ecdh = ring::agreement::agree_ephemeral(ua, &ring::agreement::UnparsedPublicKey::new(&ring::agreement::ECDH_P256, as_pub), |s| s.to_vec()).unwrap();
    let prk_key = hmac(auth, &[&ecdh]);
    let ikm = hmac(&prk_key, &[b"WebPush: info\0", ua_pub, as_pub, &[1]]);
    let prk = hmac(salt, &[&ikm]);
    let cek = hmac(&prk, &[b"Content-Encoding: aes128gcm\0", &[1]]);
    let nonce = hmac(&prk, &[b"Content-Encoding: nonce\0", &[1]]);
    let mut plain = aes_gcm::Aes128Gcm::new_from_slice(&cek[..16]).unwrap().decrypt(aes_gcm::Nonce::from_slice(&nonce[..12]), ct).unwrap();
    assert_eq!(plain.pop(), Some(2));
    plain
}

#[tokio::test]
async fn jmap_tasks_masked_addresses_smime_and_sharing() {
    let s = server().await;
    let (bob, session) = Jmap::new(&s, "bob@example.test").await;
    for cap in ["urn:ietf:params:jmap:tasks", "urn:ietf:params:jmap:smimeverify", "https://www.fastmail.com/dev/maskedemail"] {
        assert!(session["capabilities"].get(cap).is_some(), "{cap}");
    }
    // Tasks (JMAP for Tasks) on the CalDAV store.
    let lists = bob.one("TaskList/get", json!({"ids": null})).await;
    let list = lists["list"][0]["id"].as_str().unwrap_or_else(|| panic!("{lists}")).to_string();
    let st = bob.one("Task/get", json!({"ids": []})).await["state"].as_str().unwrap().to_string();
    let r = bob.one("Task/set", json!({"create": {"t": {"taskListIds": {&list: true}, "title": "Buy milk", "due": "2026-12-01T09:00:00", "timeZone": "Europe/Berlin", "progress": "needs-action", "priority": 1, "keywords": {"home": true}}}})).await;
    let task = r["created"]["t"]["id"].as_str().unwrap_or_else(|| panic!("{r}")).to_string();
    let q = bob.one("Task/query", json!({"filter": {"progress": ["needs-action", "in-process"]}})).await;
    assert_eq!(q["ids"], json!([task]));
    let ch = bob.one("Task/changes", json!({"sinceState": st})).await;
    assert_eq!(ch["created"], json!([task]), "{ch}");
    bob.one("Task/set", json!({"update": {&task: {"progress": "completed"}}})).await;
    let g = bob.one("Task/get", json!({"ids": [&task]})).await;
    assert_eq!(g["list"][0]["progress"], "completed");
    assert_eq!(g["list"][0]["keywords"]["home"], true);
    assert!(bob.one("Task/query", json!({"filter": {"progress": ["needs-action"]}})).await["ids"].as_array().unwrap().is_empty());
    // The same task over CalDAV is a VTODO.
    let (_, body) = http(&s, "bob@example.test", "REPORT", "/dav/calendars/bob@example.test/default/", "1", "application/xml", "<C:calendar-query xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:prop><C:calendar-data/></D:prop><C:filter><C:comp-filter name=\"VCALENDAR\"><C:comp-filter name=\"VTODO\"/></C:comp-filter></C:filter></C:calendar-query>").await;
    assert!(body.contains("SUMMARY:Buy milk") && body.contains("STATUS:COMPLETED") && body.contains("PRIORITY:1"), "{body}");

    // Masked addresses: an alias made on demand, delivering to Bob.
    let r = bob.one("MaskedEmail/set", json!({"create": {"m": {"forDomain": "shop.example", "description": "Shop", "emailPrefix": "shop"}}})).await;
    let email = r["created"]["m"]["email"].as_str().unwrap_or_else(|| panic!("{r}")).to_string();
    let mid = r["created"]["m"]["id"].as_str().unwrap().to_string();
    assert!(email.starts_with("shop.") && email.ends_with("@example.test"), "{email}");
    let mut m = Smtp::connect(s.smtp).await;
    m.cmd("EHLO shop.example").await;
    m.cmd("MAIL FROM:<news@shop.example>").await;
    assert!(m.cmd(&format!("RCPT TO:<{email}>")).await.starts_with("250"));
    assert!(m.data(&format!("From: news@shop.example\r\nTo: {email}\r\nSubject: deals\r\n\r\nx")).await.starts_with("250"));
    let g = bob.one("MaskedEmail/get", json!({})).await;
    assert_eq!(g["list"][0]["state"], "enabled", "{g}");
    bob.one("MaskedEmail/set", json!({"update": {&mid: {"state": "deleted"}}})).await;
    m.cmd("MAIL FROM:<news@shop.example>").await;
    assert!(m.cmd(&format!("RCPT TO:<{email}>")).await.starts_with("550"));

    // S/MIME status (RFC 9219): a signature that doesn't check out.
    let mut c = Imap::login(s.imap, "bob@example.test").await;
    c.append("INBOX", "From: amy@example.test\r\nSubject: signed\r\nContent-Type: multipart/signed; protocol=\"application/pkcs7-signature\"; micalg=sha-256; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nhi\r\n--b\r\nContent-Type: application/pkcs7-signature\r\nContent-Transfer-Encoding: base64\r\n\r\nMIIB\r\n--b--\r\n").await;
    let q = bob.one("Email/query", json!({"filter": {"hasSmime": true}})).await;
    let eid = q["ids"][0].as_str().unwrap_or_else(|| panic!("{q}")).to_string();
    let g = bob.one("Email/get", json!({"ids": [&eid], "properties": ["smimeStatus", "smimeErrors", "smimeStatusAtDelivery"]})).await;
    assert_eq!(g["list"][0]["smimeStatus"], "signed/failed", "{g}");
    assert!(g["list"][0]["smimeErrors"].is_array());
    assert!(bob.one("Email/query", json!({"filter": {"hasVerifiedSmime": true}})).await["ids"].as_array().unwrap().is_empty());

    // Sharing (JMAP shareWith / RFC 9670 ShareNotification).
    let amy = s.state.db.account_by_email("amy@example.test").await.unwrap().unwrap();
    let cals = bob.one("Calendar/get", json!({})).await;
    let cal = cals["list"][0]["id"].as_str().unwrap().to_string();
    let r = bob.one("Calendar/set", json!({"update": {&cal: {"shareWith": {format!("P{}", amy.id): {"mayReadItems": true, "mayWriteAll": true}}}}})).await;
    assert!(r["updated"].get(&cal).is_some(), "{r}");
    let g = bob.one("Calendar/get", json!({"ids": [&cal]})).await;
    assert_eq!(g["list"][0]["shareWith"][format!("P{}", amy.id)]["mayWriteAll"], true, "{g}");
    let (amy_j, _) = Jmap::new(&s, "amy@example.test").await;
    let n = amy_j.one("ShareNotification/get", json!({})).await;
    assert_eq!(n["list"][0]["objectType"], "Calendar", "{n}");
    assert_eq!(n["list"][0]["newRights"]["mayWriteAll"], true);
    let nid = n["list"][0]["id"].as_str().unwrap().to_string();
    let r = amy_j.one("ShareNotification/set", json!({"destroy": [&nid]})).await;
    assert_eq!(r["destroyed"][0], nid);
}

// ------------------------------------------------------------ DAV

async fn http(s: &Srv, user: &str, method: &str, path: &str, depth: &str, ctype: &str, body: &str) -> (u16, String) {
    let (st, _, b) = http_h(s, user, method, path, &[("depth", depth), ("content-type", ctype)], body).await;
    (st, b)
}

async fn http_h(s: &Srv, user: &str, method: &str, path: &str, headers: &[(&str, &str)], body: &str) -> (u16, reqwest::header::HeaderMap, String) {
    let mut r = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
        .request(method.parse().unwrap(), format!("http://{}{path}", s.web))
        .basic_auth(user, Some(PW))
        .body(body.to_string());
    for (k, v) in headers {
        if !v.is_empty() {
            r = r.header(*k, *v);
        }
    }
    let r = r.send().await.unwrap();
    let st = r.status().as_u16();
    let h = r.headers().clone();
    (st, h, r.text().await.unwrap())
}

const EVENT: &str = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//t//EN\r\nBEGIN:VEVENT\r\nUID:e1\r\nDTSTAMP:20261101T120000Z\r\nDTSTART:20261124T090000Z\r\nDTEND:20261124T100000Z\r\nSUMMARY:Lunch\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";

#[tokio::test]
async fn dav_sharing_acl_and_discovery() {
    let s = server().await;
    let bob = "bob@example.test";
    let amy = "amy@example.test";
    // Both have DAV homes.
    http(&s, amy, "PROPFIND", &format!("/dav/calendars/{amy}/"), "0", "application/xml", "").await;
    let (st, _) = http(&s, bob, "PUT", &format!("/dav/calendars/{bob}/default/e1.ics"), "", "text/calendar", EVENT).await;
    assert_eq!(st, 201);
    // Amy can't see Bob's calendar yet.
    let (st, _) = http(&s, amy, "PROPFIND", &format!("/dav/calendars/{bob}/default/"), "1", "application/xml", "").await;
    assert_eq!(st, 403);
    // Bob shares it (RFC 3744 ACL): read and write.
    let acl = format!("<D:acl xmlns:D=\"DAV:\"><D:ace><D:principal><D:href>/dav/principals/{amy}/</D:href></D:principal><D:grant><D:privilege><D:read/></D:privilege><D:privilege><D:write/></D:privilege></D:grant></D:ace></D:acl>");
    let (st, b) = http(&s, bob, "ACL", &format!("/dav/calendars/{bob}/default/"), "", "application/xml", &acl).await;
    assert_eq!(st, 200, "{b}");
    let deny = format!("<D:acl xmlns:D=\"DAV:\"><D:ace><D:principal><D:href>/dav/principals/{amy}/</D:href></D:principal><D:deny><D:privilege><D:read/></D:privilege></D:deny></D:ace></D:acl>");
    let (st, b) = http(&s, bob, "ACL", &format!("/dav/calendars/{bob}/default/"), "", "application/xml", &deny).await;
    assert!(st == 403 && b.contains("grant-only"), "{b}");
    let (_, b) = http(&s, bob, "PROPFIND", &format!("/dav/calendars/{bob}/default/"), "0", "application/xml", "<D:propfind xmlns:D=\"DAV:\"><D:prop><D:acl/></D:prop></D:propfind>").await;
    assert!(b.contains(&format!("/dav/principals/{amy}/")) && b.contains("<D:write/>"), "{b}");
    let (_, b) = http(&s, bob, "REPORT", &format!("/dav/calendars/{bob}/default/"), "0", "application/xml", "<D:acl-principal-prop-set xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:prop><D:displayname/><C:calendar-user-address-set/></D:prop></D:acl-principal-prop-set>").await;
    assert!(b.contains("Amy") && b.contains(&format!("mailto:{amy}")), "{b}");
    // Amy finds it through her calendar-home-set, and reads and writes it.
    let (_, b) = http(&s, amy, "PROPFIND", &format!("/dav/principals/{amy}/"), "0", "application/xml", "<D:propfind xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:prop><C:calendar-home-set/></D:prop></D:propfind>").await;
    assert!(b.contains(&format!("/dav/calendars/{bob}/")), "{b}");
    let (st, b) = http(&s, amy, "PROPFIND", &format!("/dav/calendars/{bob}/"), "1", "application/xml", "<D:propfind xmlns:D=\"DAV:\"><D:prop><D:current-user-privilege-set/><D:current-user-principal/></D:prop></D:propfind>").await;
    assert_eq!(st, 207);
    assert!(b.contains("/default/") && b.contains("<D:write/>") && b.contains(&format!("/dav/principals/{amy}/")), "{b}");
    let (st, b) = http(&s, amy, "GET", &format!("/dav/calendars/{bob}/default/e1.ics"), "", "", "").await;
    assert!(st == 200 && b.contains("SUMMARY:Lunch"));
    let (st, _) = http(&s, amy, "PUT", &format!("/dav/calendars/{bob}/default/e2.ics"), "", "text/calendar", &EVENT.replace("UID:e1", "UID:e2")).await;
    assert_eq!(st, 201);
    let (st, _) = http(&s, amy, "DELETE", &format!("/dav/calendars/{bob}/default/"), "", "", "").await;
    assert_eq!(st, 403, "the calendar itself isn't hers to delete");
    // Bob is told (CalendarEventNotification).
    let (bobj, _) = Jmap::new(&s, bob).await;
    let n = bobj.one("CalendarEventNotification/get", json!({})).await;
    assert_eq!(n["list"][0]["type"], "created", "{n}");
    assert_eq!(n["list"][0]["changedBy"]["email"], amy);
    // Read-only: no writes.
    let ro = format!("<D:acl xmlns:D=\"DAV:\"><D:ace><D:principal><D:href>/dav/principals/{amy}/</D:href></D:principal><D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace></D:acl>");
    http(&s, bob, "ACL", &format!("/dav/calendars/{bob}/default/"), "", "application/xml", &ro).await;
    let (st, _) = http(&s, amy, "PUT", &format!("/dav/calendars/{bob}/default/e3.ics"), "", "text/calendar", &EVENT.replace("UID:e1", "UID:e3")).await;
    assert_eq!(st, 403);
    // Free/busy only: the calendar isn't listed, but free-busy answers.
    let fb = format!("<D:acl xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:ace><D:principal><D:href>/dav/principals/{amy}/</D:href></D:principal><D:grant><D:privilege><C:read-free-busy/></D:privilege></D:grant></D:ace></D:acl>");
    http(&s, bob, "ACL", &format!("/dav/calendars/{bob}/default/"), "", "application/xml", &fb).await;
    let (st, _) = http(&s, amy, "GET", &format!("/dav/calendars/{bob}/default/e1.ics"), "", "", "").await;
    assert_eq!(st, 403);
    let (st, b) = http(&s, amy, "REPORT", &format!("/dav/calendars/{bob}/default/"), "1", "application/xml", "<C:free-busy-query xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><C:time-range start=\"20261124T000000Z\" end=\"20261125T000000Z\"/></C:free-busy-query>").await;
    assert!(st == 200 && b.contains("FREEBUSY:20261124T090000Z/20261124T100000Z"), "{b}");
    // Unshared.
    http(&s, bob, "ACL", &format!("/dav/calendars/{bob}/default/"), "", "application/xml", "<D:acl xmlns:D=\"DAV:\"/>").await;
    let (st, _) = http(&s, amy, "REPORT", &format!("/dav/calendars/{bob}/default/"), "1", "application/xml", "<C:free-busy-query xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><C:time-range start=\"20261124T000000Z\" end=\"20261125T000000Z\"/></C:free-busy-query>").await;
    assert_eq!(st, 403);
}

#[tokio::test]
async fn dav_writes_schedule_tag_prefer_add_member_and_rebind() {
    let s = server().await;
    let bob = "bob@example.test";
    let path = format!("/dav/calendars/{bob}/default/e1.ics");
    let (st, h, _) = http_h(&s, bob, "PUT", &path, &[("content-type", "text/calendar"), ("prefer", "return=representation")], EVENT).await;
    assert_eq!(st, 201);
    let tag = h.get("schedule-tag").unwrap().to_str().unwrap().to_string();
    assert!(h.get("content-location").is_some() && h.get("preference-applied").unwrap() == "return=representation");
    // If-Schedule-Tag-Match (RFC 6638 8.3).
    let (st, _, _) = http_h(&s, bob, "PUT", &path, &[("content-type", "text/calendar"), ("if-schedule-tag-match", "\"nope\"")], EVENT).await;
    assert_eq!(st, 412);
    let (st, h, _) = http_h(&s, bob, "PUT", &path, &[("content-type", "text/calendar"), ("if-schedule-tag-match", &tag)], &EVENT.replace("Lunch", "Brunch")).await;
    assert_eq!(st, 204);
    assert_ne!(h.get("schedule-tag").unwrap().to_str().unwrap(), tag);
    // Prefer: return=minimal leaves out properties not found (RFC 8144).
    let body = "<D:propfind xmlns:D=\"DAV:\"><D:prop><D:getetag/><D:nonexistent/></D:prop></D:propfind>";
    let (_, h, b) = http_h(&s, bob, "PROPFIND", &path, &[("depth", "0"), ("prefer", "return=minimal")], body).await;
    assert!(b.contains("getetag") && !b.contains("nonexistent") && h.get("preference-applied").is_some(), "{b}");
    let (_, _, b) = http_h(&s, bob, "PROPFIND", &format!("/dav/calendars/{bob}/default/"), &[("depth", "1"), ("prefer", "depth-noroot")], body).await;
    assert!(!b.contains(&format!("<D:href>/dav/calendars/{bob}/default/</D:href>")), "{b}");
    // add-member (RFC 5995).
    let (_, b) = http(&s, bob, "PROPFIND", &format!("/dav/calendars/{bob}/default/"), "0", "application/xml", "<D:propfind xmlns:D=\"DAV:\"><D:prop><D:add-member/></D:prop></D:propfind>").await;
    let am = b.split("<D:add-member><D:href>").nth(1).unwrap().split('<').next().unwrap().to_string();
    let (st, h, _) = http_h(&s, bob, "POST", &am, &[("content-type", "text/calendar")], &EVENT.replace("UID:e1", "UID:e9")).await;
    assert_eq!(st, 201);
    let loc = h.get("location").unwrap().to_str().unwrap().to_string();
    assert!(loc.ends_with(".ics"));
    let (st, _) = http(&s, bob, "GET", &loc, "", "", "").await;
    assert_eq!(st, 200);
    // REBIND (RFC 5842): moved to another calendar under a new name.
    http(&s, bob, "MKCALENDAR", &format!("/dav/calendars/{bob}/work/"), "", "", "").await;
    let (st, _) = http(&s, bob, "OPTIONS", &format!("/dav/calendars/{bob}/"), "", "", "").await;
    assert_eq!(st, 200);
    let rebind = format!("<D:rebind xmlns:D=\"DAV:\"><D:segment>moved.ics</D:segment><D:href>{path}</D:href></D:rebind>");
    let (st, _) = http(&s, bob, "REBIND", &format!("/dav/calendars/{bob}/work/"), "", "application/xml", &rebind).await;
    assert_eq!(st, 201);
    assert_eq!(http(&s, bob, "GET", &path, "", "", "").await.0, 404);
    assert_eq!(http(&s, bob, "GET", &format!("/dav/calendars/{bob}/work/moved.ics"), "", "", "").await.0, 200);
    let unbind = "<D:unbind xmlns:D=\"DAV:\"><D:segment>moved.ics</D:segment></D:unbind>";
    assert_eq!(http(&s, bob, "UNBIND", &format!("/dav/calendars/{bob}/work/"), "", "application/xml", unbind).await.0, 200);
    let bind = format!("<D:bind xmlns:D=\"DAV:\"><D:segment>x.ics</D:segment><D:href>{loc}</D:href></D:bind>");
    assert_eq!(http(&s, bob, "BIND", &format!("/dav/calendars/{bob}/work/"), "", "application/xml", &bind).await.0, 403);
}

#[tokio::test]
async fn dav_jcal_jcard_timezones_rscale_and_availability() {
    let s = server().await;
    let bob = "bob@example.test";
    // jCal in, iCalendar stored, jCal or xCal out.
    let jcal = json!(["vcalendar", [["version", {}, "text", "2.0"], ["prodid", {}, "text", "-//t//t//EN"]], [["vevent", [
        ["uid", {}, "text", "j1"], ["dtstamp", {}, "date-time", "2026-11-01T12:00:00Z"],
        ["dtstart", {"tzid": "Europe/Berlin"}, "date-time", "2026-11-24T09:00:00"], ["duration", {}, "duration", "PT1H"],
        ["summary", {}, "text", "From JSON"]], []]]]);
    let (st, b) = http(&s, bob, "PUT", &format!("/dav/calendars/{bob}/default/j1.ics"), "", "application/calendar+json", &jcal.to_string()).await;
    assert_eq!(st, 201, "{b}");
    let (_, b) = http(&s, bob, "GET", &format!("/dav/calendars/{bob}/default/j1.ics"), "", "", "").await;
    assert!(b.contains("SUMMARY:From JSON") && b.contains("DTSTART;TZID=Europe/Berlin:20261124T090000"), "{b}");
    let (_, h, b) = http_h(&s, bob, "GET", &format!("/dav/calendars/{bob}/default/j1.ics"), &[("accept", "application/calendar+json")], "").await;
    assert!(h.get("content-type").unwrap().to_str().unwrap().starts_with("application/calendar+json"));
    let v: Value = serde_json::from_str(&b).unwrap();
    assert_eq!(v[0], "vcalendar");
    let (_, b) = http(&s, bob, "REPORT", &format!("/dav/calendars/{bob}/default/"), "1", "application/xml", "<C:calendar-multiget xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:prop><C:calendar-data content-type=\"application/calendar+xml\" version=\"2.0\"/></D:prop><D:href>/dav/calendars/bob@example.test/default/j1.ics</D:href></C:calendar-multiget>").await;
    assert!(b.contains("icalendar") && b.contains("From JSON"), "{b}");
    let (_, b) = http(&s, bob, "PROPFIND", &format!("/dav/calendars/{bob}/default/"), "0", "application/xml", "<D:propfind xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:prop><C:supported-calendar-data/><C:supported-rscale-set/><C:timezone-service-set/></D:prop></D:propfind>").await;
    assert!(b.contains("application/calendar+json") && b.contains("HEBREW") && b.contains("/.well-known/timezone"), "{b}");
    // jCard.
    let jcard = json!(["vcard", [["version", {}, "text", "4.0"], ["uid", {}, "text", "c1"], ["fn", {}, "text", "Ana Ek"], ["email", {"type": "work"}, "text", "ana@example.se"]]]);
    let (st, b) = http(&s, bob, "PUT", &format!("/dav/addressbooks/{bob}/contacts/c1.vcf"), "", "application/vcard+json", &jcard.to_string()).await;
    assert_eq!(st, 201, "{b}");
    let (_, b) = http(&s, bob, "GET", &format!("/dav/addressbooks/{bob}/contacts/c1.vcf"), "", "", "").await;
    assert!(b.contains("FN:Ana Ek") && b.contains("EMAIL;TYPE=work:ana@example.se"), "{b}");
    // CalDAV-Timezones: F leaves standard VTIMEZONEs out (RFC 7809).
    let with_tz = EVENT.replace("BEGIN:VEVENT", "BEGIN:VTIMEZONE\r\nTZID:Europe/Berlin\r\nBEGIN:STANDARD\r\nDTSTART:19701025T030000\r\nTZOFFSETFROM:+0200\r\nTZOFFSETTO:+0100\r\nEND:STANDARD\r\nEND:VTIMEZONE\r\nBEGIN:VEVENT").replace("DTSTART:20261124T090000Z", "DTSTART;TZID=Europe/Berlin:20261124T090000").replace("UID:e1", "UID:tz1");
    http(&s, bob, "PUT", &format!("/dav/calendars/{bob}/default/tz1.ics"), "", "text/calendar", &with_tz).await;
    let (_, _, b) = http_h(&s, bob, "GET", &format!("/dav/calendars/{bob}/default/tz1.ics"), &[("caldav-timezones", "F")], "").await;
    assert!(!b.contains("VTIMEZONE") && b.contains("TZID=Europe/Berlin"), "{b}");
    let (_, _, b) = http_h(&s, bob, "GET", &format!("/dav/calendars/{bob}/default/tz1.ics"), &[], "").await;
    assert!(b.contains("VTIMEZONE"), "{b}");
    // calendar-timezone-id (RFC 7809 5.2).
    let pp = "<D:propertyupdate xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:set><D:prop><C:calendar-timezone-id>America/New_York</C:calendar-timezone-id></D:prop></D:set></D:propertyupdate>";
    let (st, b) = http(&s, bob, "PROPPATCH", &format!("/dav/calendars/{bob}/default/"), "", "application/xml", pp).await;
    assert!(st == 207 && b.contains("200 OK"), "{b}");
    let (_, b) = http(&s, bob, "PROPFIND", &format!("/dav/calendars/{bob}/default/"), "0", "application/xml", "<D:propfind xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:prop><C:calendar-timezone-id/><C:calendar-timezone/></D:prop></D:propfind>").await;
    assert!(b.contains("America/New_York") && b.contains("BEGIN:VTIMEZONE"), "{b}");
    // TZDIST (RFC 7808).
    let (st, h, _) = http_h(&s, bob, "GET", "/.well-known/timezone", &[], "").await;
    assert_eq!(st, 301);
    assert_eq!(h.get("location").unwrap(), "/tzdist/");
    let (_, b) = http(&s, bob, "GET", "/tzdist/capabilities", "", "", "").await;
    let caps: Value = serde_json::from_str(&b).unwrap();
    assert!(caps["actions"].as_array().unwrap().iter().any(|a| a["name"] == "get"));
    let (_, b) = http(&s, bob, "GET", "/tzdist/zones?pattern=Europe/Ber*", "", "", "").await;
    assert!(b.contains("\"tzid\":\"Europe/Berlin\""), "{b}");
    let (st, b) = http(&s, bob, "GET", "/tzdist/zones/Europe%2FBerlin", "", "", "").await;
    assert!(st == 200 && b.contains("TZID:Europe/Berlin") && b.contains("BEGIN:DAYLIGHT"), "{b}");
    assert_eq!(http(&s, bob, "GET", "/tzdist/zones/Nowhere%2FLand", "", "", "").await.0, 404);
    // RSCALE (RFC 7529): Chinese New Year, found by a time-range query.
    let cny = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//t//EN\r\nBEGIN:VEVENT\r\nUID:cny\r\nDTSTAMP:20250101T000000Z\r\nDTSTART;VALUE=DATE:20250129\r\nRRULE:RSCALE=CHINESE;FREQ=YEARLY\r\nSUMMARY:Chinese New Year\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
    let (st, b) = http(&s, bob, "PUT", &format!("/dav/calendars/{bob}/default/cny.ics"), "", "text/calendar", cny).await;
    assert_eq!(st, 201, "{b}");
    let q = |start: &str, end: &str| format!("<C:calendar-query xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:prop><D:getetag/></D:prop><C:filter><C:comp-filter name=\"VCALENDAR\"><C:comp-filter name=\"VEVENT\"><C:time-range start=\"{start}\" end=\"{end}\"/></C:comp-filter></C:comp-filter></C:filter></C:calendar-query>");
    let (_, b) = http(&s, bob, "REPORT", &format!("/dav/calendars/{bob}/default/"), "1", "application/xml", &q("20270206T000000Z", "20270207T000000Z")).await;
    assert!(b.contains("cny.ics"), "2027's Chinese New Year is 6 February: {b}");
    let (_, b) = http(&s, bob, "REPORT", &format!("/dav/calendars/{bob}/default/"), "1", "application/xml", &q("20270129T000000Z", "20270130T000000Z")).await;
    assert!(!b.contains("cny.ics"), "{b}");
    let bad = cny.replace("CHINESE", "KLINGON").replace("UID:cny", "UID:k");
    let (st, b) = http(&s, bob, "PUT", &format!("/dav/calendars/{bob}/default/k.ics"), "", "text/calendar", &bad).await;
    assert!(st == 403 && b.contains("supported-rscale"), "{b}");
    // Availability (RFC 7953) on the scheduling inbox, counted in free/busy.
    let avail = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//t//EN\r\nBEGIN:VAVAILABILITY\r\nUID:a1\r\nDTSTAMP:20261101T000000Z\r\nBEGIN:AVAILABLE\r\nUID:a2\r\nDTSTAMP:20261101T000000Z\r\nDTSTART:20261123T080000Z\r\nDTEND:20261123T160000Z\r\nRRULE:FREQ=WEEKLY;BYDAY=MO,TU,WE,TH,FR\r\nEND:AVAILABLE\r\nEND:VAVAILABILITY\r\nEND:VCALENDAR\r\n";
    let pp = format!("<D:propertyupdate xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:set><D:prop><C:calendar-availability>{}</C:calendar-availability></D:prop></D:set></D:propertyupdate>", avail.replace('\r', "&#13;"));
    let (st, b) = http(&s, bob, "PROPPATCH", &format!("/dav/calendars/{bob}/inbox/"), "", "application/xml", &pp).await;
    assert!(st == 207 && b.contains("200 OK"), "{b}");
    let (_, b) = http(&s, bob, "PROPFIND", &format!("/dav/calendars/{bob}/inbox/"), "0", "application/xml", "<D:propfind xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:prop><C:calendar-availability/></D:prop></D:propfind>").await;
    assert!(b.contains("VAVAILABILITY"), "{b}");
    let (bobj, _) = Jmap::new(&s, bob).await;
    let bob_acc = s.state.db.account_by_email(bob).await.unwrap().unwrap();
    let a = bobj.one("Principal/getAvailability", json!({"id": format!("P{}", bob_acc.id), "utcStart": "2026-11-24T00:00:00Z", "utcEnd": "2026-11-25T00:00:00Z"})).await;
    let list = a["list"].as_array().unwrap();
    assert!(list.iter().any(|x| x["busyStatus"] == "unavailable" && x["utcStart"] == "2026-11-24T00:00:00Z" && x["utcEnd"] == "2026-11-24T08:00:00Z"), "{a}");
    assert!(list.iter().any(|x| x["busyStatus"] == "unavailable" && x["utcStart"] == "2026-11-24T16:00:00Z"), "{a}");
}

// ------------------------------------------------------------ zero-access

#[tokio::test]
async fn zero_access_ciphertext_routes_and_revocation() {
    let s = server().await;
    let bob = s.state.db.account_by_email("bob@example.test").await.unwrap().unwrap();
    // Bob is zero-access: his mail key's public half, as Pinal Accounts publishes it.
    let (sk, pk) = {
        use hpke::{Kem, Serializable};
        let (sk, pk) = hpke::kem::X25519HkdfSha256::derive_keypair(&[7u8; 32]);
        (sk.to_bytes().to_vec(), pk.to_bytes().to_vec())
    };
    let _ = sk;
    sqlx::query("INSERT INTO za_accounts (account_id, version, public_key, mode, updated) VALUES ($1, 1, $2, 'private', 0)")
        .bind(bob.id)
        .bind(picacho_server::za::b64(&pk))
        .execute(&s.state.db.pool)
        .await
        .unwrap();
    // Mail arriving is sealed.
    let mut m = Smtp::connect(s.smtp).await;
    m.cmd("EHLO c").await;
    m.cmd("MAIL FROM:<amy@example.test>").await;
    m.cmd("RCPT TO:<bob@example.test>").await;
    assert!(m.data("From: amy@example.test\r\nSubject: secret plans\r\n\r\nthe code is 1234").await.starts_with("250"));
    // An API token stands in for Pinal's access token.
    let (tok, hash, prefix) = picacho_server::auth::generate_token();
    s.state.db.create_token(bob.id, "app", &hash, &prefix, "jmap,smtp", None).await.unwrap();
    let c = reqwest::Client::new();
    let base = format!("http://{}", s.web);
    let boxes: Value = c.get(format!("{base}/v1/mail/za/mailboxes")).bearer_auth(&tok).send().await.unwrap().json().await.unwrap();
    let inbox = boxes["mailboxes"].as_array().unwrap().iter().find(|m| m["name"] == "INBOX").unwrap()["id"].as_str().unwrap().to_string();
    let page: Value = c.get(format!("{base}/v1/mail/za/mailboxes/{inbox}/messages?since=0")).bearer_auth(&tok).send().await.unwrap().json().await.unwrap();
    let first = &page["messages"][0];
    assert_eq!(first["sealed"], true, "{page}");
    assert!(first["ek"].as_str().is_some() && first["idx"].as_str().is_some() && first["fv"] == 1);
    assert!(!page.to_string().contains("secret plans"));
    let id = first["id"].as_str().unwrap().to_string();
    let r = c.get(format!("{base}/v1/mail/za/messages/{id}/blob")).bearer_auth(&tok).header("range", "bytes=0-3").send().await.unwrap();
    assert_eq!(r.status().as_u16(), 206);
    assert_eq!(r.bytes().await.unwrap().as_ref(), b"PZM1");
    let whole = c.get(format!("{base}/v1/mail/za/messages/{id}/blob")).bearer_auth(&tok).send().await.unwrap().bytes().await.unwrap();
    assert!(!whole.windows(12).any(|w| w == b"secret plans"));
    // An app-encrypted message (a Sent copy).
    let ck = [5u8; 32];
    let blob_id = "00112233445566778899aabbccddeeff";
    let item = format!("item:z/{}/{blob_id}", bob.id);
    let mut pkb = [0u8; 32];
    pkb.copy_from_slice(&pk);
    let ek = picacho_server::za::seal(&pkb, &ck, "pinal-za/v1 content-key", &item).unwrap();
    let idx = picacho_server::za::wrap(&picacho_server::za::hkdf(&ck, "pinal-za/v1 meta"), br#"{"envelope":"","bodystructure":"","body":"","subject":"s","from":"","meta":"","msgid":""}"#, &format!("meta:z/{}/{blob_id}", bob.id));
    let file = picacho_server::za::encrypt_file(&ck, "original", b"From: bob@example.test\r\nSubject: s\r\n\r\nsent\r\n");
    let sent = boxes["mailboxes"].as_array().unwrap()[0]["id"].as_str().unwrap().to_string();
    let r: Value = c
        .post(format!("{base}/v1/mail/za/messages"))
        .bearer_auth(&tok)
        .json(&json!({"mailboxId": sent, "blobId": blob_id, "fv": 1, "ek": picacho_server::za::b64(&ek), "idx": picacho_server::za::b64(&idx), "message": base64::engine::general_purpose::STANDARD.encode(&file), "flags": ["\\Seen"]}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let new_id = r["id"].as_str().unwrap_or_else(|| panic!("{r}")).to_string();
    // Reseal its key (rotation).
    let ek2 = picacho_server::za::seal(&pkb, &ck, "pinal-za/v1 content-key", &item).unwrap();
    let r = c.post(format!("{base}/v1/mail/za/messages/{new_id}/key")).bearer_auth(&tok).json(&json!({"fv": 2, "ek": picacho_server::za::b64(&ek2)})).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let stored = c.get(format!("{base}/v1/mail/za/messages/{new_id}/blob")).bearer_auth(&tok).send().await.unwrap().bytes().await.unwrap();
    assert_eq!(&stored[4..8], &2u32.to_be_bytes());
    // Folder records are create-only.
    let rec = json!({"v": 1, "service": "mail", "folder": "inbox", "version": 1, "pub": "x", "sealed": "y", "mac": "z"});
    assert_eq!(c.put(format!("{base}/v1/mail/za/folders/inbox/1")).bearer_auth(&tok).json(&rec).send().await.unwrap().status().as_u16(), 201);
    assert_eq!(c.put(format!("{base}/v1/mail/za/folders/inbox/1")).bearer_auth(&tok).json(&rec).send().await.unwrap().status().as_u16(), 409);
    let f: Value = c.get(format!("{base}/v1/mail/za/folders")).bearer_auth(&tok).send().await.unwrap().json().await.unwrap();
    assert_eq!(f["folders"][0]["folder"], "inbox");
    // Sending in Private mode.
    let r = c
        .post(format!("{base}/v1/mail/za/send"))
        .bearer_auth(&tok)
        .json(&json!({"rcptTo": ["amy@example.test"], "message": base64::engine::general_purpose::STANDARD.encode("From: bob@example.test\r\nTo: amy@example.test\r\nSubject: via za\r\n\r\nhi\r\n")}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 202);
    // IMAP refuses the account in Private mode.
    let mut i = Imap::connect(s.imap).await;
    assert!(i.cmd(&format!("LOGIN bob@example.test {PW}")).await.contains("zero-access"));
    // Revocation needs an administrator.
    let (atok, ahash, apre) = picacho_server::auth::generate_token();
    let admin_id = {
        let d = s.state.db.domain_by_name("example.test").await.unwrap().unwrap().id;
        let h = picacho_server::auth::hash_password(PW).unwrap();
        s.state.db.create_account("root@example.test", d, &h, "Root", "admin", 0).await.unwrap()
    };
    s.state.db.create_token(admin_id, "pinal", &ahash, &apre, "admin", None).await.unwrap();
    let r = c.post(format!("{base}/api/v1/za/sessions/bob@example.test/revoke")).bearer_auth(&tok).header("x-picacho", "1").send().await.unwrap();
    assert_eq!(r.status().as_u16(), 403);
    let r = c.post(format!("{base}/api/v1/za/sessions/bob@example.test/revoke")).bearer_auth(&atok).header("x-picacho", "1").send().await.unwrap();
    assert_eq!(r.status().as_u16(), 200, "{}", r.text().await.unwrap());
}

async fn read(r: &mut BufReader<tokio::net::tcp::OwnedReadHalf>) -> String {
    let mut all = String::new();
    loop {
        let mut l = String::new();
        r.read_line(&mut l).await.unwrap();
        all.push_str(&l);
        if l.len() < 4 || l.as_bytes()[3] == b' ' {
            return all;
        }
    }
}
