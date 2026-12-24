//! Protocol extensions the Picacho mail app uses (see ../Picacho's
//! docs/SYNCHRONIZATION.md): IMAP OBJECTID, SAVEDATE, PREVIEW, APPENDLIMIT,
//! SEARCHRES and REPLACE; SMTP FUTURERELEASE and LIMITS; JMAP submissions,
//! identities, blobs, Email/parse and MDN/send; Pinal Mail's encryption at
//! rest; the Web Key Directory the app looks keys up in; CalDAV free/busy
//! with working hours (VAVAILABILITY); full-body JMAP search; and JMAP
//! mailbox subscriptions and trees.
use picacho_server::config::Config;
use picacho_server::server::{spawn_listener, Proto};
use picacho_server::state::{AppState, State};
use std::net::SocketAddr;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

pub struct Srv {
    pub state: State,
    pub imap: SocketAddr,
    pub smtp: SocketAddr,
    pub submission: SocketAddr,
    pub web: SocketAddr,
    pub pop3: SocketAddr,
    _dir: tempfile::TempDir,
}

pub async fn server() -> Srv {
    server_with(|_| {}).await
}

/// A server whose configuration `tweak` adjusts first.
pub async fn server_with(tweak: impl FnOnce(&mut Config)) -> Srv {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config { hostname: Some("mx.example.test".into()), ..Default::default() };
    cfg.storage.data_dir = dir.path().to_path_buf();
    // `PICACHO_TEST_POSTGRES=postgres://user@host:port` runs these tests on
    // PostgreSQL instead of SQLite, each in a database of its own.
    if let Ok(admin) = std::env::var("PICACHO_TEST_POSTGRES") {
        use sqlx::Connection;
        let admin = admin.trim_end_matches('/');
        let name = format!("picacho_test_{}", uuid::Uuid::new_v4().simple());
        let mut conn = sqlx::PgConnection::connect(&format!("{admin}/postgres")).await.unwrap();
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}"))).execute(&mut conn).await.unwrap();
        cfg.storage.database.kind = picacho_server::config::DatabaseKind::Postgres;
        cfg.storage.database.url = Some(format!("{admin}/{name}"));
        cfg.storage.database.max_connections = 4;
    }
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
    let hash = picacho_server::auth::hash_password("Correct-Horse-9").unwrap();
    state.db.create_account("bob@example.test", d, &hash, "Bob", "user", 0).await.unwrap();
    state.db.create_account("amy@example.test", d, &hash, "Amy", "user", 0).await.unwrap();
    let any: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let imap = spawn_listener(state.clone(), any, Proto::Imap).await.unwrap();
    let smtp = spawn_listener(state.clone(), any, Proto::Smtp).await.unwrap();
    let submission = spawn_listener(state.clone(), any, Proto::Submission).await.unwrap();
    let web = picacho_server::web::serve(state.clone(), any).await.unwrap();
    let pop3 = spawn_listener(state.clone(), any, Proto::Pop3).await.unwrap();
    Srv { state, imap, smtp, submission, web, pop3, _dir: dir }
}

// ------------------------------------------------------------ IMAP

pub struct Imap {
    pub r: BufReader<tokio::net::tcp::OwnedReadHalf>,
    pub w: tokio::net::tcp::OwnedWriteHalf,
    n: u32,
}

impl Imap {
    pub async fn login(addr: SocketAddr, user: &str) -> Self {
        let (r, w) = TcpStream::connect(addr).await.unwrap().into_split();
        let mut s = Imap { r: BufReader::new(r), w, n: 0 };
        let mut greeting = String::new();
        s.r.read_line(&mut greeting).await.unwrap();
        assert!(greeting.starts_with("* OK"), "{greeting}");
        let r = s.cmd(&format!("LOGIN {user} Correct-Horse-9")).await;
        assert!(r.contains(" OK "), "{r}");
        s
    }

    /// Send a command (literals as `{n+}`) and read up to its tagged reply.
    pub async fn cmd(&mut self, c: &str) -> String {
        self.n += 1;
        let tag = format!("a{}", self.n);
        self.w.write_all(format!("{tag} {c}\r\n").as_bytes()).await.unwrap();
        let mut all = String::new();
        loop {
            let mut l = String::new();
            if self.r.read_line(&mut l).await.unwrap() == 0 {
                panic!("connection closed after: {all}");
            }
            // Literals in responses: read their bytes too.
            if let Some(n) = l.trim_end().strip_suffix('}').and_then(|x| x.rsplit_once('{')).and_then(|(_, n)| n.parse::<usize>().ok()) {
                all.push_str(&l);
                let mut buf = vec![0u8; n];
                tokio::io::AsyncReadExt::read_exact(&mut self.r, &mut buf).await.unwrap();
                all.push_str(&String::from_utf8_lossy(&buf));
                continue;
            }
            all.push_str(&l);
            if l.starts_with(&format!("{tag} ")) {
                return all;
            }
        }
    }

    pub async fn append(&mut self, cmd_prefix: &str, msg: &str) -> String {
        self.cmd(&format!("{cmd_prefix} {{{}+}}\r\n{msg}", msg.len())).await
    }
}

fn msg(subject: &str, body: &str) -> String {
    format!("From: Amy <amy@example.test>\r\nTo: bob@example.test\r\nSubject: {subject}\r\nMessage-ID: <{subject}@example.test>\r\n\r\n{body}\r\n")
}

/// A message Bob wrote, to Amy (what Bob may submit: his own From).
fn bob_msg(subject: &str, body: &str) -> String {
    format!("From: Bob <bob@example.test>\r\nTo: amy@example.test\r\nSubject: {subject}\r\nMessage-ID: <{subject}@example.test>\r\n\r\n{body}\r\n")
}

fn tagged_ok(r: &str) -> bool {
    r.lines().last().is_some_and(|l| l.split(' ').nth(1) == Some("OK"))
}

#[tokio::test]
async fn imap_object_ids_preview_savedate_appendlimit() {
    let s = server().await;
    let mut c = Imap::login(s.imap, "bob@example.test").await;
    let caps = c.cmd("CAPABILITY").await;
    for cap in ["OBJECTID", "SAVEDATE", "PREVIEW", "REPLACE", "SEARCHRES", "APPENDLIMIT="] {
        assert!(caps.contains(cap), "{cap} missing: {caps}");
    }
    let r = c.cmd("CREATE Projects").await;
    assert!(r.contains("[MAILBOXID (m"), "{r}");
    let r = c.cmd("STATUS Projects (MAILBOXID APPENDLIMIT MESSAGES)").await;
    assert!(r.contains("MAILBOXID (m") && r.contains("APPENDLIMIT "), "{r}");

    let r = c.append("APPEND INBOX", &msg("hello", "First line of the body\r\nsecond line")).await;
    assert!(tagged_ok(&r), "{r}");
    let r = c.cmd("SELECT INBOX").await;
    assert!(r.contains("[MAILBOXID (m"), "{r}");
    let r = c.cmd("UID FETCH 1 (EMAILID THREADID SAVEDATE PREVIEW)").await;
    assert!(r.contains("EMAILID (e") && r.contains("THREADID (t"), "{r}");
    assert!(r.contains("SAVEDATE \""), "{r}");
    assert!(r.contains("PREVIEW \"First line of the body second line\""), "{r}");
    let r = c.cmd("UID FETCH 1 (PREVIEW (LAZY))").await;
    assert!(r.contains("PREVIEW \"First line"), "{r}");
    let email_id = r.split("EMAILID (").nth(1).map(|x| x.split(')').next().unwrap().to_string());
    let r = c.cmd("UID FETCH 1 EMAILID").await;
    let eid = r.split("EMAILID (").nth(1).unwrap().split(')').next().unwrap().to_string();
    assert!(email_id.is_none() || email_id.as_deref() == Some(eid.as_str()));
    let r = c.cmd(&format!("UID SEARCH EMAILID {eid}")).await;
    assert!(r.contains("* SEARCH 1"), "{r}");
    let r = c.cmd("UID SEARCH SAVEDSINCE 1-Jan-2020 SAVEDATESUPPORTED").await;
    assert!(r.contains("* SEARCH 1"), "{r}");

    // MOVE keeps the message's EMAILID (RFC 8474).
    let r = c.cmd("UID MOVE 1 Projects").await;
    assert!(r.contains("COPYUID") && tagged_ok(&r), "{r}");
    c.cmd("SELECT Projects").await;
    let r = c.cmd("UID FETCH 1:* EMAILID").await;
    assert!(r.contains(&format!("EMAILID ({eid})")), "EMAILID changed on MOVE: {r}");

    // APPENDLIMIT is the server's message size limit.
    let limit: usize = caps.split("APPENDLIMIT=").nth(1).unwrap().split_whitespace().next().unwrap().parse().unwrap();
    assert_eq!(limit as u64, s.state.settings().limits.max_message_bytes as u64);
}

#[tokio::test]
async fn imap_inprogress_reports_on_long_commands() {
    // Reports start at once with no interval, so a short mailbox shows them.
    let s = server_with(|c| c.limits.imap_progress_ms = 0).await;
    let mut c = Imap::login(s.imap, "bob@example.test").await;
    assert!(c.cmd("CAPABILITY").await.contains(" INPROGRESS"));
    c.cmd("CREATE Archive").await;
    for i in 1..=3 {
        assert!(tagged_ok(&c.append("APPEND INBOX", &msg(&format!("p{i}"), "x")).await));
    }
    c.cmd("SELECT INBOX").await;
    let r = c.cmd("UID SEARCH ALL").await;
    // The command's tag, from its tagged reply.
    let tag = r.lines().last().unwrap().split(' ').next().unwrap().to_string();
    assert!(r.contains(&format!("* OK [INPROGRESS (\"{tag}\" 0 3)]")), "{r}");
    assert!(r.contains(&format!("* OK [INPROGRESS (\"{tag}\" 2 3)]")), "{r}");
    let tagged = r.find(&format!("{tag} OK")).unwrap();
    assert!(r.rfind("INPROGRESS").unwrap() < tagged, "nothing after the tagged reply: {r}");
    let r = c.cmd("SORT (SUBJECT) UTF-8 ALL").await;
    assert!(r.contains("[INPROGRESS (") && r.contains("* SORT 1 2 3"), "{r}");
    let r = c.cmd("UID COPY 1:* Archive").await;
    assert!(tagged_ok(&r) && r.contains("COPYUID"), "{r}");

    // With the default interval, quick commands say nothing extra.
    let s = server().await;
    let mut c = Imap::login(s.imap, "bob@example.test").await;
    c.append("APPEND INBOX", &msg("q", "x")).await;
    c.cmd("SELECT INBOX").await;
    let r = c.cmd("UID SEARCH ALL").await;
    assert!(!r.contains("INPROGRESS"), "{r}");
}

#[tokio::test]
async fn imap_searchres_and_replace() {
    let s = server().await;
    let mut c = Imap::login(s.imap, "bob@example.test").await;
    c.cmd("CREATE Archive").await;
    for i in 1..=4 {
        let r = c.append(if i % 2 == 0 { "APPEND INBOX (\\Flagged)" } else { "APPEND INBOX" }, &msg(&format!("m{i}"), "x")).await;
        assert!(tagged_ok(&r), "{r}");
    }
    c.cmd("SELECT INBOX").await;
    // What the app does when a snoozed message wakes: search, save, act on `$`.
    let r = c.cmd("UID SEARCH RETURN (SAVE ALL) FLAGGED").await;
    assert!(r.contains("ESEARCH") && r.contains("ALL 2,4"), "{r}");
    let r = c.cmd("UID STORE $ +FLAGS.SILENT (\\Seen)").await;
    assert!(tagged_ok(&r), "{r}");
    let r = c.cmd("UID SEARCH SEEN").await;
    assert!(r.contains("* SEARCH 2 4"), "{r}");
    // SAVE alone returns nothing but keeps the result.
    let r = c.cmd("UID SEARCH RETURN (SAVE) UNFLAGGED").await;
    assert!(!r.contains("ESEARCH") && tagged_ok(&r), "{r}");
    let r = c.cmd("UID SEARCH $").await;
    assert!(r.contains("* SEARCH 1 3"), "{r}");
    let r = c.cmd("UID MOVE $ Archive").await;
    assert!(tagged_ok(&r), "{r}");
    let r = c.cmd("UID SEARCH ALL").await;
    assert!(r.contains("* SEARCH 2 4"), "{r}");

    // REPLACE: a draft's new version replaces its copy in one step.
    c.cmd("CREATE Drafts").await;
    let r = c.append("APPEND Drafts (\\Draft)", &msg("draft", "v1")).await;
    assert!(tagged_ok(&r), "{r}");
    c.cmd("SELECT Drafts").await;
    let v2 = msg("draft", "version two");
    let r = c.append("UID REPLACE 1 Drafts (\\Draft \\Seen)", &v2).await;
    assert!(r.contains("[APPENDUID ") && tagged_ok(&r), "{r}");
    assert!(r.contains("* 1 EXPUNGE") || r.contains("VANISHED"), "old copy reported gone: {r}");
    let r = c.cmd("UID FETCH 1:* (FLAGS BODY.PEEK[TEXT])").await;
    assert!(r.contains("version two") && !r.contains("v1\r\n"), "{r}");
    assert!(r.contains("\\Draft") && r.contains("\\Seen"), "{r}");
    // A failed REPLACE removes nothing.
    let r = c.append("UID REPLACE 2 Nowhere", &v2).await;
    assert!(r.contains("TRYCREATE"), "{r}");
    let r = c.cmd("UID SEARCH ALL").await;
    assert!(r.contains("* SEARCH 2"), "{r}");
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
        use base64::Engine;
        let t = base64::engine::general_purpose::STANDARD.encode(format!("\0{user}\0Correct-Horse-9"));
        let r = self.cmd(&format!("AUTH PLAIN {t}")).await;
        assert!(r.starts_with("235"), "{r}");
    }
    async fn data(&mut self, msg: &str) -> String {
        assert!(self.cmd("DATA").await.starts_with("354"));
        self.w.write_all(format!("{msg}\r\n.\r\n").as_bytes()).await.unwrap();
        self.reply().await
    }
}

async fn inbox_count(s: &Srv, email: &str) -> usize {
    let a = s.state.db.account_by_email(email).await.unwrap().unwrap();
    let mb = s.state.db.mailbox(a.id, "INBOX").await.unwrap().unwrap();
    s.state.db.view(mb.id).await.unwrap().len()
}

#[tokio::test]
async fn smtp_futurerelease_and_limits() {
    let s = server().await;
    let mut c = Smtp::connect(s.submission).await;
    let ehlo = c.cmd("EHLO client.test").await;
    assert!(ehlo.contains("FUTURERELEASE 2678400 "), "{ehlo}");
    assert!(ehlo.contains("LIMITS RCPTMAX=100"), "{ehlo}");
    // Not before signing in.
    assert!(c.cmd("MAIL FROM:<bob@example.test> HOLDFOR=60").await.starts_with("530"));
    c.login("bob@example.test").await;
    let r = c.cmd("MAIL FROM:<bob@example.test> HOLDFOR=99999999").await;
    assert!(r.starts_with("501"), "too far ahead: {r}");
    assert!(c.cmd("MAIL FROM:<bob@example.test> HOLDFOR=2").await.starts_with("250"));
    assert!(c.cmd("RCPT TO:<amy@example.test>").await.starts_with("250"));
    let r = c.data(&bob_msg("later", "Sent later")).await;
    assert!(r.starts_with("250") && r.contains("held until"), "{r}");
    // Held: not delivered yet, even to a local mailbox.
    assert_eq!(inbox_count(&s, "amy@example.test").await, 0);
    let bob = s.state.db.account_by_email("bob@example.test").await.unwrap().unwrap();
    let subs = s.state.db.submissions(bob.id).await.unwrap();
    assert_eq!(subs.len(), 1);
    assert_eq!(subs[0].undo_status, "pending");
    assert_eq!(picacho_server::submit::release_due(&s.state).await.unwrap(), 0, "not due yet");
    tokio::time::sleep(std::time::Duration::from_millis(2500)).await;
    assert_eq!(picacho_server::submit::release_due(&s.state).await.unwrap(), 1);
    assert_eq!(inbox_count(&s, "amy@example.test").await, 1);
    let sub = s.state.db.submission(subs[0].id).await.unwrap().unwrap();
    assert_eq!(sub.undo_status, "final");
    assert!(sub.blob.is_empty(), "held copy released");
    assert!(sub.delivery.contains("\"delivered\":\"yes\""), "{}", sub.delivery);

    // A held message canceled before its time is never sent.
    assert!(c.cmd("MAIL FROM:<bob@example.test> HOLDUNTIL=2099-01-01T00:00:00Z").await.starts_with("501"));
    let until = (picacho_server::time::Utc::now() + jiff::SignedDuration::from_hours(1)).strftime("%Y-%m-%dT%H:%M:%SZ").to_string();
    assert!(c.cmd(&format!("MAIL FROM:<bob@example.test> HOLDUNTIL={until}")).await.starts_with("250"));
    assert!(c.cmd("RCPT TO:<amy@example.test>").await.starts_with("250"));
    assert!(c.data(&bob_msg("never", "Canceled")).await.starts_with("250"));
    let held = s.state.db.submissions(bob.id).await.unwrap().into_iter().find(|x| x.undo_status == "pending").unwrap();
    assert!(picacho_server::submit::cancel(&s.state, held.id).await.unwrap());
    assert!(!picacho_server::submit::cancel(&s.state, held.id).await.unwrap(), "only once");

    // The MX port doesn't hold mail for anyone.
    let mut mx = Smtp::connect(s.smtp).await;
    let ehlo = mx.cmd("EHLO peer.test").await;
    assert!(!ehlo.contains("FUTURERELEASE"), "{ehlo}");
    assert!(mx.cmd("MAIL FROM:<x@peer.test> HOLDFOR=60").await.starts_with("554"));
}

// ------------------------------------------------------------ JMAP

struct Jmap {
    base: String,
    user: String,
    c: reqwest::Client,
    account: String,
}

impl Jmap {
    async fn new(s: &Srv, user: &str) -> (Self, serde_json::Value) {
        let base = format!("http://{}", s.web);
        let c = reqwest::Client::new();
        let session: serde_json::Value =
            c.get(format!("{base}/.well-known/jmap")).basic_auth(user, Some("Correct-Horse-9")).send().await.unwrap().json().await.unwrap();
        let account = session["primaryAccounts"]["urn:ietf:params:jmap:mail"].as_str().unwrap().to_string();
        (Jmap { base, user: user.into(), c, account }, session)
    }

    /// One request; returns the method responses.
    async fn call(&self, calls: serde_json::Value) -> Vec<serde_json::Value> {
        let using = [
            "urn:ietf:params:jmap:core",
            "urn:ietf:params:jmap:mail",
            "urn:ietf:params:jmap:submission",
            "urn:ietf:params:jmap:blob",
            "urn:ietf:params:jmap:mdn",
            "urn:ietf:params:jmap:calendars",
            "urn:ietf:params:jmap:contacts",
            "urn:ietf:params:jmap:principals",
            // The app names this whenever it asks for free/busy (sync/jmap.rs).
            "urn:ietf:params:jmap:principals:availability",
        ];
        let r: serde_json::Value = self
            .c
            .post(format!("{}/jmap/api", self.base))
            .basic_auth(&self.user, Some("Correct-Horse-9"))
            .json(&serde_json::json!({"using": using, "methodCalls": calls}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        r["methodResponses"].as_array().cloned().unwrap_or_else(|| panic!("{r}"))
    }

    async fn one(&self, method: &str, mut args: serde_json::Value) -> serde_json::Value {
        args["accountId"] = serde_json::json!(self.account);
        let r = self.call(serde_json::json!([[method, args, "0"]])).await;
        assert_eq!(r[0][0], method, "{}", r[0]);
        r[0][1].clone()
    }

    async fn mailbox(&self, role: &str) -> String {
        let r = self.one("Mailbox/get", serde_json::json!({})).await;
        r["list"].as_array().unwrap().iter().find(|m| m["role"] == role).unwrap()["id"].as_str().unwrap().to_string()
    }

    /// Upload a message and import it into the mailbox with that role.
    async fn import(&self, role: &str, raw: &str, keywords: serde_json::Value) -> (String, String) {
        let mb = self.mailbox(role).await;
        let up = self.one("Blob/upload", serde_json::json!({"create": {"m": {"data": [{"data:asText": raw}], "type": "message/rfc822"}}})).await;
        let blob = up["created"]["m"]["id"].as_str().unwrap_or_else(|| panic!("{up}")).to_string();
        let r = self.one("Email/import", serde_json::json!({"emails": {"e": {"blobId": blob, "mailboxIds": {mb: true}, "keywords": keywords}}})).await;
        (r["created"]["e"]["id"].as_str().unwrap_or_else(|| panic!("{r}")).to_string(), blob)
    }
}

#[tokio::test]
async fn jmap_held_submissions_undo_and_delivery_status() {
    use serde_json::json;
    let s = server().await;
    let (bob, session) = Jmap::new(&s, "bob@example.test").await;
    let sub = &session["accounts"][&bob.account]["accountCapabilities"]["urn:ietf:params:jmap:submission"];
    assert_eq!(sub["maxDelayedSend"], 31 * 86400);
    assert!(sub["submissionExtensions"]["FUTURERELEASE"].is_array(), "{sub}");
    assert!(session["capabilities"]["urn:ietf:params:jmap:blob"].is_object());
    assert!(session["capabilities"]["urn:ietf:params:jmap:mdn"].is_object());
    let ident = bob.one("Identity/get", json!({})).await["list"][0]["id"].as_str().unwrap().to_string();
    let draft_raw = "From: Bob <bob@example.test>\r\nTo: amy@example.test\r\nBcc: friend@elsewhere.test\r\nSubject: held\r\nMessage-ID: <held@example.test>\r\n\r\nWait for it\r\n";
    let (draft, _) = bob.import("drafts", draft_raw, json!({"$draft": true})).await;

    // Held for an hour, then taken back.
    let until = (picacho_server::time::Utc::now() + jiff::SignedDuration::from_hours(1)).strftime("%Y-%m-%dT%H:%M:%SZ").to_string();
    let r = bob
        .one(
            "EmailSubmission/set",
            json!({"create": {"s1": {"identityId": ident, "emailId": draft,
                "envelope": {"mailFrom": {"email": "bob@example.test", "parameters": {"HOLDUNTIL": until}}, "rcptTo": [{"email": "amy@example.test"}]}}}}),
        )
        .await;
    let sid = r["created"]["s1"]["id"].as_str().unwrap_or_else(|| panic!("{r}")).to_string();
    assert_eq!(r["created"]["s1"]["undoStatus"], "pending");
    let pending = json!({"filter": {"undoStatus": "pending"}, "sort": [{"property": "sendAt", "isAscending": false}]});
    let q = bob.one("EmailSubmission/query", pending.clone()).await;
    assert_eq!(q["ids"], json!([sid]));
    assert_eq!(q["canCalculateChanges"], true);
    let state = bob.one("EmailSubmission/get", json!({"ids": [sid]})).await["state"].clone();
    let r = bob.one("EmailSubmission/set", json!({"update": {&sid: {"undoStatus": "canceled"}}})).await;
    assert!(r["updated"].get(&sid).is_some(), "{r}");
    // Followed by EmailSubmission/queryChanges, as the app does: the
    // canceled submission leaves the pending list.
    let mut since = pending.clone();
    since["sinceQueryState"] = q["queryState"].clone();
    since["calculateTotal"] = json!(true);
    let ch = bob.one("EmailSubmission/queryChanges", since).await;
    assert_eq!(ch["removed"], json!([sid]), "{ch}");
    assert_eq!(ch["added"], json!([]), "{ch}");
    assert_eq!(ch["total"], 0);
    let mut stale = pending.clone();
    stale["sinceQueryState"] = json!("not-a-state");
    stale["accountId"] = json!(bob.account);
    let r = bob.call(json!([["EmailSubmission/queryChanges", stale, "0"]])).await;
    assert_eq!(r[0][0], "error");
    assert_eq!(r[0][1]["type"], "cannotCalculateChanges");
    let r = bob.one("EmailSubmission/set", json!({"update": {&sid: {"undoStatus": "canceled"}}})).await;
    assert_eq!(r["notUpdated"][&sid]["type"], "cannotUnsend");
    let g = bob.one("EmailSubmission/get", json!({"ids": [sid], "properties": ["undoStatus", "emailId"]})).await;
    assert_eq!(g["list"][0]["undoStatus"], "canceled");
    assert_eq!(g["list"][0]["emailId"], draft);
    let ch = bob.one("EmailSubmission/changes", json!({"sinceState": state})).await;
    assert!(ch["updated"].as_array().unwrap().iter().any(|x| x == &json!(sid)), "{ch}");
    picacho_server::submit::release_due(&s.state).await.unwrap();
    assert_eq!(inbox_count(&s, "amy@example.test").await, 0, "canceled mail isn't sent");

    // Sent now: final, with each recipient's delivery status.
    let r = bob
        .one(
            "EmailSubmission/set",
            json!({"create": {"s2": {"identityId": ident, "emailId": draft}},
                "onSuccessUpdateEmail": {"#s2": {"keywords/$draft": null}}}),
        )
        .await;
    let sid = r["created"]["s2"]["id"].as_str().unwrap_or_else(|| panic!("{r}")).to_string();
    assert_eq!(r["created"]["s2"]["undoStatus"], "final");
    let g = bob.one("EmailSubmission/get", json!({"ids": [sid]})).await;
    assert_eq!(g["list"][0]["deliveryStatus"]["amy@example.test"]["delivered"], "yes", "{g}");
    // Remote recipients wait in the queue (no worker runs in this test).
    assert_eq!(g["list"][0]["deliveryStatus"]["friend@elsewhere.test"]["delivered"], "queued", "{g}");
    let q = s.state.db.due_queue(10).await.unwrap();
    assert_eq!(q.len(), 1);
    assert!(q[0].submission_id > 0, "the queue entry reports back to the submission");
    let queued = s.state.blobs.get(&q[0].blob).await.unwrap();
    assert!(!String::from_utf8_lossy(&queued).contains("Bcc:"), "Bcc is removed before sending");
    assert_eq!(inbox_count(&s, "amy@example.test").await, 1);
    // Unknown recipients send nothing at all.
    let r = bob
        .one(
            "EmailSubmission/set",
            json!({"create": {"s3": {"identityId": ident, "emailId": draft,
                "envelope": {"mailFrom": {"email": "bob@example.test"}, "rcptTo": [{"email": "amy@example.test"}, {"email": "nobody@example.test"}]}}}}),
        )
        .await;
    assert_eq!(r["notCreated"]["s3"]["type"], "invalidRecipients", "{r}");
    assert_eq!(inbox_count(&s, "amy@example.test").await, 1);
}

#[tokio::test]
async fn plus_addressed_aliases_and_jmap_mail_from() {
    use picacho_server::submit::owns_address;
    use serde_json::json;
    let s = server().await;
    let sales = s.state.db.create_alias("sales@example.test", "bob@example.test").await.unwrap();
    // A tagged source of its own decides for itself, as at delivery.
    s.state.db.create_alias("sales+amy@example.test", "amy@example.test").await.unwrap();
    let off = s.state.db.create_alias("old@example.test", "bob@example.test").await.unwrap();
    s.state.db.update_alias(off, "bob@example.test", false).await.unwrap();
    // Chains: an alias to an alias reaches its mailbox, as at delivery,
    // unless a link in it is inactive.
    s.state.db.create_alias("team@example.test", "sales@example.test").await.unwrap();
    s.state.db.create_alias("via-old@example.test", "old@example.test").await.unwrap();
    s.state.db.create_alias("loop-a@example.test", "loop-b@example.test").await.unwrap();
    s.state.db.create_alias("loop-b@example.test", "loop-a@example.test").await.unwrap();
    let bob_acc = s.state.db.account_by_email("bob@example.test").await.unwrap().unwrap();
    let amy_acc = s.state.db.account_by_email("amy@example.test").await.unwrap().unwrap();
    for (addr, bob_owns, amy_owns) in [
        ("bob@example.test", true, false),
        ("bob+news@example.test", true, false),
        ("sales@example.test", true, false),
        ("sales+eu@example.test", true, false),
        ("SALES+EU@example.test", true, false),
        ("sales+amy@example.test", false, true),
        ("old@example.test", false, false),
        ("old+x@example.test", false, false),
        ("nobody+sales@example.test", false, false),
        ("sales+eu@other.test", false, false),
        ("team@example.test", true, false),
        ("team+eu@example.test", true, false),
        ("via-old@example.test", false, false),
        ("loop-a@example.test", false, false),
    ] {
        assert_eq!(owns_address(&s.state, &bob_acc, addr).await, bob_owns, "bob: {addr}");
        assert_eq!(owns_address(&s.state, &amy_acc, addr).await, amy_owns, "amy: {addr}");
    }

    let (bob, _) = Jmap::new(&s, "bob@example.test").await;
    let list = bob.one("Identity/get", json!({})).await["list"].as_array().unwrap().clone();
    let ident = |email: &str| list.iter().find(|i| i["email"] == email).unwrap_or_else(|| panic!("{email}: {list:?}"))["id"].as_str().unwrap().to_string();
    let (own, alias) = (ident("bob@example.test"), ident("sales@example.test"));
    let team = ident("team@example.test");
    assert!(!list.iter().any(|i| i["email"] == "via-old@example.test" || i["email"] == "loop-a@example.test"), "{list:?}");
    // The app's list of addresses to send from agrees.
    let (token, h, p) = picacho_server::auth::generate_token();
    s.state.db.create_token(bob_acc.id, "addresses", &h, &p, "account", None).await.unwrap();
    let r: serde_json::Value =
        reqwest::Client::new().get(format!("http://{}/api/v1/me/addresses", s.web)).bearer_auth(&token).send().await.unwrap().json().await.unwrap();
    let mut from: Vec<&str> = r["aliases"].as_array().unwrap_or_else(|| panic!("{r}")).iter().filter_map(|v| v.as_str()).collect();
    from.sort();
    assert_eq!(from, ["sales@example.test", "team@example.test"], "{r}");
    let raw = "From: Bob <sales+eu@example.test>\r\nTo: amy@example.test\r\nSubject: tagged\r\nMessage-ID: <tagged@example.test>\r\n\r\nHi\r\n";
    let (draft, _) = bob.import("drafts", raw, json!({"$draft": true})).await;
    let send = |identity: String, from: &str| {
        json!({"create": {"s": {"identityId": identity, "emailId": draft,
            "envelope": {"mailFrom": {"email": from}, "rcptTo": [{"email": "amy@example.test"}]}}}})
    };

    // Replying from alias+tag@domain, and from the account's own +tag.
    for (identity, from) in [(&alias, "sales+eu@example.test"), (&alias, "Sales+EU@example.test"), (&own, "bob+news@example.test"), (&alias, "sales@example.test"), (&team, "team+eu@example.test")] {
        let r = bob.one("EmailSubmission/set", send(identity.clone(), from)).await;
        let sid = r["created"]["s"]["id"].as_str().unwrap_or_else(|| panic!("{from}: {r}")).to_string();
        let g = bob.one("EmailSubmission/get", json!({"ids": [sid], "properties": ["envelope"]})).await;
        assert_eq!(g["list"][0]["envelope"]["mailFrom"]["email"], from.to_ascii_lowercase(), "{g}");
    }
    assert_eq!(inbox_count(&s, "amy@example.test").await, 5);

    // The envelope sender must be the identity's address or a tag of it,
    // and the account's own.
    for (identity, from) in [
        (&own, "sales+eu@example.test"),
        (&alias, "bob+news@example.test"),
        (&own, "amy+x@example.test"),
        (&alias, "sales+amy@example.test"),
        (&own, "bobby@example.test"),
        (&own, ""),
    ] {
        let r = bob.one("EmailSubmission/set", send(identity.clone(), from)).await;
        assert_eq!(r["notCreated"]["s"]["type"], "forbiddenMailFrom", "{from}: {r}");
    }
    // Not an address at all (no smuggling commands into MAIL FROM).
    for from in ["bob+x\r\nRCPT TO:<eve@evil.test>@example.test", "bob+x", "bob+<x>@example.test"] {
        let r = bob.one("EmailSubmission/set", send(own.clone(), from)).await;
        assert_eq!(r["notCreated"]["s"]["type"], "invalidProperties", "{from}: {r}");
    }
    assert_eq!(inbox_count(&s, "amy@example.test").await, 5);

    // An identity on a tagged alias address can be made; once the alias
    // is gone, it no longer sends.
    let r = bob.one("Identity/set", json!({"create": {"n": {"email": "sales+news@example.test", "name": "Sales News"}}})).await;
    let news = r["created"]["n"]["id"].as_str().unwrap_or_else(|| panic!("{r}")).to_string();
    let r = bob.one("EmailSubmission/set", send(news.clone(), "sales+news@example.test")).await;
    assert!(r["created"]["s"]["id"].is_string(), "{r}");
    s.state.db.delete_alias(sales).await.unwrap();
    let r = bob.one("EmailSubmission/set", send(news, "sales+news@example.test")).await;
    assert_eq!(r["notCreated"]["s"]["type"], "forbiddenMailFrom", "{r}");
    // The chain through it is broken too: its identity is gone.
    let r = bob.one("EmailSubmission/set", send(team, "team@example.test")).await;
    assert_eq!(r["notCreated"]["s"]["description"], "identityId not found", "{r}");
    assert!(!owns_address(&s.state, &bob_acc, "team@example.test").await);
    assert_eq!(inbox_count(&s, "amy@example.test").await, 6);
}

/// Send As and Send on Behalf: grants through the admin API, honored by
/// SMTP submission (MAIL FROM, From and Sender), JMAP Identity/get and
/// EmailSubmission/set, and gone with the mailbox.
#[tokio::test]
async fn send_as_and_send_on_behalf_delegation() {
    use picacho_server::submit::{authority, owns_address, Authority};
    use serde_json::{json, Value};
    let s = server().await;
    let d = s.state.db.domain_by_name("example.test").await.unwrap().unwrap().id;
    let hash = picacho_server::auth::hash_password("Correct-Horse-9").unwrap();
    let boss_id = s.state.db.create_account("boss@example.test", d, &hash, "The Boss", "user", 0).await.unwrap();
    let root = s.state.db.create_account("root@example.test", d, &hash, "Root", "admin", 0).await.unwrap();
    s.state.db.create_alias("team@example.test", "amy@example.test").await.unwrap();
    let (token, h, p) = picacho_server::auth::generate_token();
    s.state.db.create_token(root, "test", &h, &p, "admin", None).await.unwrap();
    let http = reqwest::Client::new();
    let api = |method: reqwest::Method, path: &str, body: Option<Value>| {
        let mut r = http.request(method, format!("http://{}/api/v1{path}", s.web)).bearer_auth(&token).header("X-Picacho", "1");
        if let Some(b) = body {
            r = r.json(&b);
        }
        async move {
            let r = r.send().await.unwrap();
            let status = r.status().as_u16();
            (status, r.json::<Value>().await.unwrap_or(Value::Null))
        }
    };

    // Granting: only mailboxes here, not the account's own, known kinds.
    for (body, why) in [
        (json!({"address": "nobody@example.test", "kind": "send_as"}), "no such mailbox"),
        (json!({"address": "bob+x@example.test", "kind": "send_as"}), "its own"),
        (json!({"address": "boss@example.test", "kind": "full_access"}), "unknown kind"),
        (json!({"address": "@example.test", "kind": "send_as"}), "not an address"),
    ] {
        let (st, r) = api(reqwest::Method::POST, "/accounts/bob@example.test/delegations", Some(body)).await;
        assert_eq!(st, 400, "{why}: {r}");
    }
    // An alias has no Sent folder to keep copies in.
    let (st, r) = api(reqwest::Method::POST, "/accounts/bob@example.test/delegations", Some(json!({"address": "team@example.test", "kind": "send_as", "copy_to_sent": true}))).await;
    assert_eq!(st, 400, "{r}");
    let (st, r) = api(reqwest::Method::POST, "/accounts/bob@example.test/delegations", Some(json!({"address": "Team@Example.test", "kind": "send_as"}))).await;
    assert_eq!(st, 200, "{r}");
    let (st, r) = api(reqwest::Method::POST, "/accounts/bob@example.test/delegations", Some(json!({"address": "boss@example.test", "kind": "send_on_behalf", "copy_to_sent": true}))).await;
    assert_eq!(st, 200, "{r}");
    let grants = r["grants"].as_array().unwrap().clone();
    assert_eq!(grants.len(), 2, "{r}");
    let grant = |addr: &str| grants.iter().find(|g| g["address"] == addr).unwrap_or_else(|| panic!("{addr}: {grants:?}")).clone();
    assert_eq!(grant("team@example.test")["kind"], "send_as");
    assert_eq!((grant("boss@example.test")["kind"].clone(), grant("boss@example.test")["name"].clone()), (json!("send_on_behalf"), json!("The Boss")));
    assert_eq!((grant("boss@example.test")["copy_to_sent"].clone(), grant("team@example.test")["copy_to_sent"].clone()), (json!(true), json!(false)));
    assert_eq!(grant("team@example.test")["mailbox_account"], Value::Null);
    let (_, r) = api(reqwest::Method::GET, &format!("/accounts/{boss_id}/delegations"), None).await;
    assert_eq!(r["delegates"][0]["delegate"], "bob@example.test", "{r}");

    let bob_acc = s.state.db.account_by_email("bob@example.test").await.unwrap().unwrap();
    let amy_acc = s.state.db.account_by_email("amy@example.test").await.unwrap().unwrap();
    for (addr, bob, amy) in [
        ("team@example.test", Some(Authority::SendAs), Some(Authority::Own)),
        ("team+eu@example.test", Some(Authority::SendAs), Some(Authority::Own)),
        ("boss@example.test", Some(Authority::OnBehalf), None),
        ("BOSS+x@example.test", Some(Authority::OnBehalf), None),
        ("bossy@example.test", None, None),
    ] {
        assert_eq!(authority(&s.state, &bob_acc, addr).await, bob, "bob: {addr}");
        assert_eq!(authority(&s.state, &amy_acc, addr).await, amy, "amy: {addr}");
    }
    // Send on Behalf doesn't make the mailbox the account's envelope sender.
    assert!(owns_address(&s.state, &bob_acc, "team@example.test").await);
    assert!(!owns_address(&s.state, &bob_acc, "boss@example.test").await);

    // SMTP submission.
    let mut c = Smtp::connect(s.submission).await;
    c.cmd("EHLO client.test").await;
    c.login("bob@example.test").await;
    /// One transaction to Amy; the reply that ended it (RSET after).
    async fn send_one(c: &mut Smtp, mail_from: &str, headers: &str) -> String {
        let mut r = c.cmd(&format!("MAIL FROM:<{mail_from}>")).await;
        if r.starts_with("250") {
            assert!(c.cmd("RCPT TO:<amy@example.test>").await.starts_with("250"));
            r = c.data(&format!("{headers}To: amy@example.test\r\nSubject: delegated\r\n\r\nHi\r\n")).await;
        }
        c.cmd("RSET").await;
        r
    }
    let before = inbox_count(&s, "amy@example.test").await;
    // Send As: the mailbox in the envelope and in From.
    let r = send_one(&mut c, "team@example.test", "From: Team <team@example.test>\r\n").await;
    assert!(r.starts_with("250"), "{r}");
    // On behalf: From the mailbox, Sender and the envelope the account.
    let r = send_one(&mut c, "bob@example.test", "From: The Boss <boss@example.test>\r\nSender: Bob <bob@example.test>\r\n").await;
    assert!(r.starts_with("250"), "{r}");
    // Also on behalf with Send As's mailbox naming itself as Sender.
    let r = send_one(&mut c, "team@example.test", "From: Team <team@example.test>\r\nSender: bob+out@example.test\r\n").await;
    assert!(r.starts_with("250"), "{r}");
    assert_eq!(inbox_count(&s, "amy@example.test").await, before + 3);
    for (mail_from, headers, code, says) in [
        ("boss@example.test", "From: boss@example.test\r\nSender: bob@example.test\r\n", "553", "not owned"),
        ("bob@example.test", "From: The Boss <boss@example.test>\r\n", "550", "SendOnBehalfDenied"),
        ("bob@example.test", "From: boss@example.test\r\nSender: team@example.test\r\n", "550", "SendOnBehalfDenied"),
        ("bob@example.test", "From: Amy <amy@example.test>\r\n", "550", "SendAsDenied"),
        ("bob@example.test", "From: bob@example.test\r\nSender: amy@example.test\r\n", "550", "SendAsDenied"),
        ("bob@example.test", "From: bob@example.test\r\nFrom: amy@example.test\r\n", "550", "not allowed to send as amy@example.test"),
        ("bob@example.test", "From: bob@example.test, boss@example.test\r\n", "550", "SendOnBehalfDenied"),
        ("bob@example.test", "From: undisclosed-recipients:;\r\n", "550", "SendAsDenied"),
    ] {
        let r = send_one(&mut c, mail_from, headers).await;
        assert!(r.starts_with(code) && r.contains(says), "{mail_from} / {headers}: {r}");
    }
    // Resent (RFC 5322 3.6.6): whoever resends is the author checked, and
    // a message from someone else must be one the account holds.
    let (bob, _) = Jmap::new(&s, "bob@example.test").await;
    bob.import("inbox", "From: Amy <amy@example.test>\r\nTo: bob@example.test\r\nSubject: fwd me\r\nMessage-ID: <fromamy@example.test>\r\n\r\nHi\r\n", json!({})).await;
    let r = send_one(&mut c, "bob@example.test", "Resent-From: bob@example.test\r\nFrom: Amy <amy@example.test>\r\nMessage-ID: <fromamy@example.test>\r\n").await;
    assert!(r.starts_with("250"), "a real redirect: {r}");
    for headers in [
        "Resent-From: bob@example.test\r\nFrom: Amy <amy@example.test>\r\n",
        "Resent-From: bob@example.test\r\nFrom: Amy <amy@example.test>\r\nMessage-ID: <forged@example.test>\r\n",
        "Resent-From: bob@example.test\r\nFrom: eve@evil.test\r\nMessage-ID: <fromamy@example.test>\r\n",
        "Resent-From: bob@example.test\r\nFrom: Amy <amy@example.test>\r\nSender: eve@evil.test\r\nMessage-ID: <fromamy@example.test>\r\n",
    ] {
        let r = send_one(&mut c, "bob@example.test", headers).await;
        assert!(r.starts_with("550") && r.contains("SendAsDenied"), "{headers}: {r}");
    }
    // Resending its own (or a delegated mailbox's) mail needs nothing held.
    let r = send_one(&mut c, "bob@example.test", "Resent-From: bob@example.test\r\nFrom: The Boss <boss@example.test>\r\n").await;
    assert!(r.starts_with("250"), "{r}");
    assert_eq!(inbox_count(&s, "amy@example.test").await, before + 5);

    // JMAP: the grants are identities, saying how.
    let g = bob.one("Identity/get", json!({})).await;
    let state = g["state"].clone();
    let list = g["list"].as_array().unwrap().clone();
    let ident = |email: &str| list.iter().find(|i| i["email"] == email).unwrap_or_else(|| panic!("{email}: {list:?}")).clone();
    let (own, team, boss) = (ident("bob@example.test"), ident("team@example.test"), ident("boss@example.test"));
    assert_eq!(own["pinal.tech:delegation"], Value::Null);
    assert_eq!(team["pinal.tech:delegation"], "sendAs");
    assert_eq!((boss["pinal.tech:delegation"].clone(), boss["name"].clone(), boss["mayDelete"].clone()), (json!("onBehalf"), json!("The Boss"), json!(false)));
    let (team_id, boss_id_j) = (team["id"].as_str().unwrap().to_string(), boss["id"].as_str().unwrap().to_string());
    let r = bob.one("Identity/set", json!({"destroy": [&boss_id_j]})).await;
    assert_eq!(r["notDestroyed"][&boss_id_j]["type"], "forbidden", "{r}");
    let r = bob.one("Identity/get", json!({"ids": [&boss_id_j], "properties": ["pinal.tech:delegation"]})).await;
    assert_eq!(r["list"][0], json!({"id": boss_id_j, "pinal.tech:delegation": "onBehalf"}));

    let draft = |from: &str, sender: &str, id: &str| {
        let sender = if sender.is_empty() { String::new() } else { format!("Sender: {sender}\r\n") };
        format!("From: {from}\r\n{sender}To: amy@example.test\r\nSubject: jmap delegated\r\nMessage-ID: <{id}@example.test>\r\n\r\nHi\r\n")
    };
    let (on_behalf, _) = bob.import("drafts", &draft("The Boss <boss@example.test>", "Bob <bob@example.test>", "ob"), json!({"$draft": true})).await;
    let (no_sender, _) = bob.import("drafts", &draft("The Boss <boss@example.test>", "", "ns"), json!({"$draft": true})).await;
    let (as_team, _) = bob.import("drafts", &draft("Team <team@example.test>", "", "tm"), json!({"$draft": true})).await;
    let submit = |identity: &str, email: &str, mail_from: Option<&str>| {
        let mut c = json!({"identityId": identity, "emailId": email});
        if let Some(m) = mail_from {
            c["envelope"] = json!({"mailFrom": {"email": m}, "rcptTo": [{"email": "amy@example.test"}]});
        }
        json!({"create": {"s": c}})
    };
    // On behalf, without an envelope: mailFrom is the account's own address.
    let r = bob.one("EmailSubmission/set", submit(&boss_id_j, &on_behalf, None)).await;
    let sid = r["created"]["s"]["id"].as_str().unwrap_or_else(|| panic!("{r}")).to_string();
    let g = bob.one("EmailSubmission/get", json!({"ids": [sid], "properties": ["envelope", "identityId"]})).await;
    assert_eq!(g["list"][0]["envelope"]["mailFrom"]["email"], "bob@example.test", "{g}");
    assert_eq!(g["list"][0]["identityId"], json!(boss_id_j));
    // ... or one of the account's own given explicitly.
    let r = bob.one("EmailSubmission/set", submit(&boss_id_j, &on_behalf, Some("bob+boss@example.test"))).await;
    assert!(r["created"]["s"]["id"].is_string(), "{r}");
    // Never the mailbox itself, nor someone else's.
    for m in ["boss@example.test", "amy@example.test", "team@example.test"] {
        let r = bob.one("EmailSubmission/set", submit(&boss_id_j, &on_behalf, Some(m))).await;
        assert_eq!(r["notCreated"]["s"]["type"], "forbiddenMailFrom", "{m}: {r}");
    }
    // Without Sender naming the account, it isn't sent on behalf.
    let r = bob.one("EmailSubmission/set", submit(&boss_id_j, &no_sender, None)).await;
    assert_eq!(r["notCreated"]["s"]["type"], "forbiddenFrom", "{r}");
    assert!(r["notCreated"]["s"]["description"].as_str().unwrap().contains("SendOnBehalfDenied"), "{r}");
    // Send As: the mailbox in the envelope (the default) and From.
    let r = bob.one("EmailSubmission/set", submit(&team_id, &as_team, None)).await;
    let sid = r["created"]["s"]["id"].as_str().unwrap_or_else(|| panic!("{r}")).to_string();
    let g = bob.one("EmailSubmission/get", json!({"ids": [sid], "properties": ["envelope"]})).await;
    assert_eq!(g["list"][0]["envelope"]["mailFrom"]["email"], "team@example.test", "{g}");
    // Bob's own identity can't carry a From that isn't his.
    let r = bob.one("EmailSubmission/set", submit(own["id"].as_str().unwrap(), &no_sender, None)).await;
    assert_eq!(r["notCreated"]["s"]["type"], "forbiddenFrom", "{r}");
    assert_eq!(inbox_count(&s, "amy@example.test").await, before + 8);
    // The message Amy got names Bob as Sender, on behalf of the Boss.
    let amy_inbox = s.state.db.mailbox(amy_acc.id, "INBOX").await.unwrap().unwrap();
    let rows = s.state.db.messages_by_uids(amy_inbox.id, 1, 1_000_000).await.unwrap();
    let mut seen = false;
    for row in rows {
        let raw = String::from_utf8_lossy(&s.state.blobs.get(&row.blob).await.unwrap()).into_owned();
        if raw.contains("Message-ID: <ob@example.test>") {
            assert!(raw.contains("From: The Boss <boss@example.test>") && raw.contains("Sender: Bob <bob@example.test>"), "{raw}");
            seen = true;
        }
    }
    assert!(seen);
    // What Bob sent on behalf of the Boss is in the Boss's Sent, read
    // (SMTP once, JMAP twice); what he sent as Team (an alias) isn't kept.
    let boss_sent = s.state.db.list_mailboxes(boss_id).await.unwrap().into_iter().find(|m| m.special_use.contains("\\Sent")).expect("a Sent folder");
    let rows = s.state.db.messages_by_uids(boss_sent.id, 1, 1_000_000).await.unwrap();
    assert_eq!(rows.len(), 3, "{rows:?}");
    assert!(rows.iter().all(|r| r.flags.contains("\\Seen")), "{rows:?}");
    for row in &rows {
        let raw = String::from_utf8_lossy(&s.state.blobs.get(&row.blob).await.unwrap()).into_owned();
        assert!(raw.contains("boss@example.test") && raw.contains("Sender: Bob <bob@example.test>"), "{raw}");
    }

    // Changing a grant's kind and revoking it show in Identity/changes.
    let team_grant = grant("team@example.test")["id"].as_i64().unwrap();
    let (st, _) = api(reqwest::Method::DELETE, &format!("/accounts/bob@example.test/delegations/{team_grant}"), None).await;
    assert_eq!(st, 200);
    let (st, _) = api(reqwest::Method::DELETE, &format!("/accounts/bob@example.test/delegations/{team_grant}"), None).await;
    assert_eq!(st, 404, "only once");
    let (st, _) = api(reqwest::Method::POST, "/accounts/bob@example.test/delegations", Some(json!({"address": "boss@example.test", "kind": "send_as"}))).await;
    assert_eq!(st, 200);
    let ch = bob.one("Identity/changes", json!({"sinceState": state})).await;
    assert!(ch["destroyed"].as_array().unwrap().contains(&json!(team_id)), "{ch}");
    assert!(ch["updated"].as_array().unwrap().contains(&json!(boss_id_j)), "{ch}");
    let list = bob.one("Identity/get", json!({})).await["list"].as_array().unwrap().clone();
    assert!(!list.iter().any(|i| i["email"] == "team@example.test"), "{list:?}");
    assert_eq!(list.iter().find(|i| i["id"] == json!(boss_id_j)).unwrap()["pinal.tech:delegation"], "sendAs");
    assert!(!owns_address(&s.state, &bob_acc, "team@example.test").await);
    assert!(owns_address(&s.state, &bob_acc, "boss@example.test").await);
    let r = send_one(&mut c, "team@example.test", "From: team@example.test\r\n").await;
    assert!(r.starts_with("553"), "{r}");

    // A disabled mailbox grants nothing until it's enabled again.
    let mut boss_acc = s.state.db.get_account(boss_id).await.unwrap().unwrap();
    boss_acc.active = false;
    s.state.db.update_account(&boss_acc).await.unwrap();
    assert_eq!(authority(&s.state, &bob_acc, "boss@example.test").await, None);
    assert!(!bob.one("Identity/get", json!({})).await["list"].as_array().unwrap().iter().any(|i| i["email"] == "boss@example.test"));
    boss_acc.active = true;
    s.state.db.update_account(&boss_acc).await.unwrap();
    assert_eq!(authority(&s.state, &bob_acc, "boss@example.test").await, Some(Authority::SendAs));

    // The grant goes with the mailbox: whoever gets the address next
    // comes without delegates.
    s.state.db.delete_account(boss_id).await.unwrap();
    assert!(s.state.db.delegations_of(bob_acc.id).await.unwrap().is_empty());
    s.state.db.create_account("boss@example.test", d, &hash, "New Boss", "user", 0).await.unwrap();
    assert_eq!(authority(&s.state, &bob_acc, "boss@example.test").await, None);
    let ch = bob.one("Identity/changes", json!({"sinceState": state})).await;
    assert!(ch["destroyed"].as_array().unwrap().contains(&json!(boss_id_j)), "{ch}");
}

#[tokio::test]
async fn jmap_identities_blobs_parse_and_receipts() {
    use serde_json::json;
    let s = server().await;
    let (bob, _) = Jmap::new(&s, "bob@example.test").await;
    let (amy, _) = Jmap::new(&s, "amy@example.test").await;

    // Identity/set: own addresses only; built-ins can be renamed, not removed.
    let g = bob.one("Identity/get", json!({})).await;
    let (builtin, state) = (g["list"][0]["id"].as_str().unwrap().to_string(), g["state"].clone());
    let r = bob
        .one(
            "Identity/set",
            json!({"create": {"n": {"email": "bob+news@example.test", "name": "Bob's News", "textSignature": "-- \nBob"},
                "x": {"email": "amy@example.test"}},
                "update": {&builtin: {"name": "Robert", "replyTo": [{"name": null, "email": "bob@example.test"}]}},
                "destroy": [&builtin]}),
        )
        .await;
    let news = r["created"]["n"]["id"].as_str().unwrap_or_else(|| panic!("{r}")).to_string();
    assert_eq!(r["notCreated"]["x"]["type"], "forbiddenFrom");
    assert!(r["updated"].get(&builtin).is_some(), "{r}");
    assert_eq!(r["notDestroyed"][&builtin]["type"], "forbidden");
    let g = bob.one("Identity/get", json!({})).await;
    let list = g["list"].as_array().unwrap();
    let b = list.iter().find(|i| i["id"] == json!(builtin)).unwrap();
    assert_eq!(b["name"], "Robert");
    assert_eq!(b["replyTo"][0]["email"], "bob@example.test");
    let n = list.iter().find(|i| i["id"] == json!(news)).unwrap();
    assert_eq!((n["email"].clone(), n["mayDelete"].clone()), (json!("bob+news@example.test"), json!(true)));
    let ch = bob.one("Identity/changes", json!({"sinceState": state})).await;
    assert!(ch["created"].as_array().unwrap().contains(&json!(news)), "{ch}");
    assert!(ch["updated"].as_array().unwrap().contains(&json!(builtin)), "{ch}");
    let r = bob.one("Identity/set", json!({"destroy": [&news]})).await;
    assert_eq!(r["destroyed"], json!([news]));

    // Blob/upload from several sources, then ranged Blob/get with digests.
    let up = bob
        .one("Blob/upload", json!({"create": {"a": {"data": [{"data:asText": "Hello, "}, {"data:asBase64": "d29ybGQh"}], "type": "text/plain"}}}))
        .await;
    let a = up["created"]["a"]["id"].as_str().unwrap().to_string();
    assert_eq!(up["created"]["a"]["size"], 13);
    let g = bob.one("Blob/get", json!({"ids": [&a], "properties": ["data:asText", "digest:sha-256", "size"], "offset": 7, "length": 5})).await;
    assert_eq!(g["list"][0]["data:asText"], "world");
    assert_eq!(g["list"][0]["size"], 13);
    assert_eq!(g["list"][0]["isTruncated"], false);
    assert!(g["list"][0]["digest:sha-256"].as_str().is_some_and(|d| d.len() == 44));
    let g = bob.one("Blob/get", json!({"ids": [&a, "u999999"], "offset": 10, "length": 50})).await;
    assert_eq!(g["list"][0]["data:asText"], "ld!");
    assert_eq!(g["list"][0]["isTruncated"], true);
    assert_eq!(g["notFound"], json!(["u999999"]));
    // A blob built from a range of another one.
    let up = bob.one("Blob/upload", json!({"create": {"b": {"data": [{"blobId": &a, "offset": 0, "length": 5}]}}})).await;
    let b = up["created"]["b"]["id"].as_str().unwrap().to_string();
    assert_eq!(bob.one("Blob/get", json!({"ids": [b]})).await["list"][0]["data:asText"], "Hello");

    // Email/parse: a message too large to keep, read without storing it.
    let raw = "From: Ann <ann@example.org>\r\nTo: bob@example.test\r\nSubject: Parsed\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nInside text\r\n--b\r\nContent-Type: application/pdf; name=x.pdf\r\nContent-Disposition: attachment; filename=x.pdf\r\n\r\n%PDF\r\n--b--\r\n";
    let up = bob.one("Blob/upload", json!({"create": {"m": {"data": [{"data:asText": raw}], "type": "message/rfc822"}}})).await;
    let m = up["created"]["m"]["id"].as_str().unwrap().to_string();
    let p = bob.one("Email/parse", json!({"blobIds": [&m, "u424242"], "fetchTextBodyValues": true})).await;
    let e = &p["parsed"][&m];
    assert_eq!(e["subject"], "Parsed");
    assert_eq!(e["from"][0]["email"], "ann@example.org");
    let part = e["textBody"][0]["partId"].as_str().unwrap();
    assert_eq!(e["bodyValues"][part]["value"].as_str().unwrap().trim(), "Inside text");
    assert_eq!(e["attachments"][0]["name"], "x.pdf");
    assert_eq!(p["notFound"], json!(["u424242"]));
    let att_blob = e["attachments"][0]["blobId"].as_str().unwrap().to_string();
    assert!(att_blob.starts_with('P'), "{att_blob}");
    let g = bob.one("Blob/get", json!({"ids": [att_blob]})).await;
    assert_eq!(g["list"][0]["data:asText"].as_str().unwrap().trim(), "%PDF");

    // MDN/send: Amy reads Bob's message and sends the receipt he asked for.
    let asking = "From: Bob <bob@example.test>\r\nTo: amy@example.test\r\nSubject: Please confirm\r\nMessage-ID: <ask@example.test>\r\nDisposition-Notification-To: bob@example.test\r\n\r\nDid you get it?\r\n";
    let (eid, _) = amy.import("inbox", asking, json!({})).await;
    let aid = amy.one("Identity/get", json!({})).await["list"][0]["id"].as_str().unwrap().to_string();
    let before = inbox_count(&s, "bob@example.test").await;
    let send = json!({"identityId": aid, "send": {"r": {"forEmailId": eid, "disposition": {"actionMode": "manual-action", "sendingMode": "mdn-sent-manually", "type": "displayed"}}}});
    let mut args = send.clone();
    args["accountId"] = json!(amy.account);
    let r = amy.call(json!([["MDN/send", args, "0"]])).await;
    assert!(r[0][1]["sent"].get("r").is_some(), "{r:?}");
    assert_eq!(r[1][0], "Email/set", "the receipt is recorded on the message");
    assert_eq!(inbox_count(&s, "bob@example.test").await, before + 1);
    let kw = amy.one("Email/get", json!({"ids": [&eid], "properties": ["keywords"]})).await;
    assert_eq!(kw["list"][0]["keywords"]["$mdnsent"], true);
    // The receipt Bob got is a disposition notification for his message.
    let bob_acc = s.state.db.account_by_email("bob@example.test").await.unwrap().unwrap();
    let mb = s.state.db.mailbox(bob_acc.id, "INBOX").await.unwrap().unwrap();
    let rows = s.state.db.messages_by_uids(mb.id, 1, 1_000_000).await.unwrap();
    let raw = s.state.blobs.get(&rows.last().unwrap().blob).await.unwrap();
    let text = String::from_utf8_lossy(&raw);
    assert!(text.contains("report-type=disposition-notification") && text.contains("Original-Message-ID: <ask@example.test>"), "{text}");
    assert!(text.contains("Disposition: manual-action/mdn-sent-manually; displayed"), "{text}");
    let mut args = send;
    args["accountId"] = json!(amy.account);
    let r = amy.call(json!([["MDN/send", args, "0"]])).await;
    assert_eq!(r[0][1]["notSent"]["r"]["type"], "mdnAlreadySent");
}

// ------------------------------------------------------------ Pinal encryption at rest

fn test_key() -> pgp::composed::SignedSecretKey {
    use pgp::composed::{EncryptionCaps, KeyType, SecretKeyParamsBuilder, SubkeyParamsBuilder};
    use pgp::crypto::ecc_curve::ECCCurve;
    let mut encrypt = SubkeyParamsBuilder::default();
    encrypt.key_type(KeyType::ECDH(ECCCurve::Curve25519Legacy)).can_sign(false).can_encrypt(EncryptionCaps::All);
    let mut params = SecretKeyParamsBuilder::default();
    params
        .key_type(KeyType::Ed25519Legacy)
        .can_certify(true)
        .can_sign(true)
        .can_encrypt(EncryptionCaps::None)
        .primary_user_id("Amy <amy@example.test>".into())
        .subkeys(vec![encrypt.build().unwrap()]);
    params.build().unwrap().generate(&mut rand::rng()).unwrap()
}

/// Open a stored message as the Picacho app does (manage/crypto.rs
/// `open_message`): the outer headers without Content-Type, then the
/// decrypted part. Panics if it isn't the expected PGP/MIME shape.
fn open_like_the_app(stored: &[u8], key: &pgp::composed::SignedSecretKey) -> String {
    use pgp::composed::Message;
    use pgp::types::Password;
    let text = String::from_utf8_lossy(stored).to_string();
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    assert!(head.contains("Content-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\""), "{head}");
    let boundary = head.split("boundary=\"").nth(1).unwrap().split('"').next().unwrap();
    let parts: Vec<&str> = body.split(&format!("--{boundary}")).skip(1).filter(|p| !p.starts_with("--")).collect();
    assert_eq!(parts.len(), 2, "two parts: version and payload");
    assert!(parts[0].contains("Content-Type: application/pgp-encrypted") && parts[0].contains("Version: 1"));
    assert!(parts[1].contains("Content-Type: application/octet-stream"));
    let armored = parts[1].split_once("\r\n\r\n").unwrap().1.trim();
    assert!(armored.starts_with("-----BEGIN PGP MESSAGE-----"));
    let (message, _) = Message::from_string(armored).unwrap();
    let passwords = [Password::empty()];
    let mut opened = message.decrypt_with_keys(passwords.iter().collect(), vec![key]).unwrap();
    assert!(!opened.is_compressed(), "the app refuses compressed data");
    let inner = String::from_utf8(opened.as_data_vec().unwrap()).unwrap();
    let outer: String = head
        .split("\r\n")
        .filter(|l| !l.to_ascii_lowercase().starts_with("content-type:"))
        .map(|l| format!("{l}\r\n"))
        .collect();
    format!("{outer}{inner}")
}

#[tokio::test]
async fn pinal_encryption_at_rest() {
    let s = server().await;
    let key = test_key();
    let public = pgp::composed::SignedPublicKey::from(key.clone()).to_armored_string(Default::default()).unwrap();
    let amy = s.state.db.account_by_email("amy@example.test").await.unwrap().unwrap();
    let (token, h, p) = picacho_server::auth::generate_token();
    s.state.db.create_token(amy.id, "settings", &h, &p, "account", None).await.unwrap();
    let c = reqwest::Client::new();
    let url = format!("http://{}/api/v1/me/encryption", s.web);
    let r: serde_json::Value = c.get(&url).bearer_auth(&token).send().await.unwrap().json().await.unwrap();
    assert_eq!(r["encrypted"], false);
    let r = c.put(&url).bearer_auth(&token).header("x-picacho", "1").json(&serde_json::json!({"public_key": "not a key"})).send().await.unwrap();
    assert_eq!(r.status(), 400);
    let r = c.put(&url).bearer_auth(&token).header("x-picacho", "1").json(&serde_json::json!({"public_key": public})).send().await.unwrap();
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap());
    let r: serde_json::Value = c.get(&url).bearer_auth(&token).send().await.unwrap().json().await.unwrap();
    assert_eq!(r["encrypted"], true);
    assert_eq!(r["fingerprint"].as_str().unwrap().len(), 40);

    // Delivered mail is stored encrypted; listing headers stay readable.
    let mut mx = Smtp::connect(s.smtp).await;
    mx.cmd("EHLO peer.test").await;
    assert!(mx.cmd("MAIL FROM:<ann@peer.test>").await.starts_with("250"));
    assert!(mx.cmd("RCPT TO:<amy@example.test>").await.starts_with("250"));
    let original = "From: Ann <ann@peer.test>\r\nTo: amy@example.test\r\nSubject: Secret plans\r\nMessage-ID: <plans@peer.test>\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\nMeet at the old mill at nine. \u{2615}\r\n";
    assert!(mx.data(original).await.starts_with("250"));
    let mb = s.state.db.mailbox(amy.id, "INBOX").await.unwrap().unwrap();
    let rows = s.state.db.messages_by_uids(mb.id, 1, 1_000_000).await.unwrap();
    assert_eq!(rows.len(), 1);
    let stored = s.state.blobs.get(&rows[0].blob).await.unwrap();
    let stored_text = String::from_utf8_lossy(&stored);
    assert!(!stored_text.contains("old mill"), "the body isn't readable on the server");
    assert!(stored_text.contains("Subject: Secret plans"), "headers stay outside");
    assert!(rows[0].envelope.contains("Secret plans"), "ENVELOPE still works");
    let opened = open_like_the_app(&stored, &key);
    assert!(opened.contains("Subject: Secret plans\r\n"), "{opened}");
    assert!(opened.contains("Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\nMeet at the old mill at nine. \u{2615}"), "{opened}");
    assert_eq!(opened.matches("Content-Type:").count(), 1, "{opened}");

    // Mail its sender encrypted is kept as it came.
    assert!(mx.cmd("MAIL FROM:<ann@peer.test>").await.starts_with("250"));
    assert!(mx.cmd("RCPT TO:<amy@example.test>").await.starts_with("250"));
    let pgp_mail = "From: ann@peer.test\r\nTo: amy@example.test\r\nSubject: Already\r\nMIME-Version: 1.0\r\nContent-Type: multipart/encrypted; protocol=\"application/pgp-encrypted\"; boundary=x\r\n\r\n--x\r\nContent-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n--x\r\nContent-Type: application/octet-stream\r\n\r\n-----BEGIN PGP MESSAGE-----\r\nabc\r\n-----END PGP MESSAGE-----\r\n--x--\r\n";
    assert!(mx.data(pgp_mail).await.starts_with("250"));
    let rows = s.state.db.messages_by_uids(mb.id, 1, 1_000_000).await.unwrap();
    let stored = s.state.blobs.get(&rows[1].blob).await.unwrap();
    assert_eq!(String::from_utf8_lossy(&stored).matches("multipart/encrypted").count(), 1, "not wrapped twice");
    assert!(String::from_utf8_lossy(&stored).contains("boundary=x"));

    // Turned off: mail is stored as it arrives again.
    let r = c.delete(&url).bearer_auth(&token).header("x-picacho", "1").send().await.unwrap();
    assert_eq!(r.status(), 200);
    assert!(mx.cmd("MAIL FROM:<ann@peer.test>").await.starts_with("250"));
    assert!(mx.cmd("RCPT TO:<amy@example.test>").await.starts_with("250"));
    assert!(mx.data(&msg("plain", "Readable again")).await.starts_with("250"));
    let rows = s.state.db.messages_by_uids(mb.id, 1, 1_000_000).await.unwrap();
    let stored = s.state.blobs.get(&rows[2].blob).await.unwrap();
    assert!(String::from_utf8_lossy(&stored).contains("Readable again"));
}

// ------------------------------------------------------------ Web Key Directory

/// The WKD hash of a local part, as the Picacho app computes it
/// (sync/keys.rs `wkd_urls`).
fn wkd_hash(local: &str) -> String {
    const ALPHABET: &[u8; 32] = b"ybndrfg8ejkmcpqxot1uwisza345h769";
    let digest = ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, local.to_ascii_lowercase().as_bytes());
    let (mut out, mut buffer, mut bits) = (String::new(), 0u32, 0);
    for &b in digest.as_ref() {
        buffer = (buffer << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            out.push(ALPHABET[((buffer >> (bits - 5)) & 31) as usize] as char);
            bits -= 5;
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((buffer << (5 - bits)) & 31) as usize] as char);
    }
    out
}

#[tokio::test]
async fn web_key_directory_publishes_account_keys() {
    use pgp::composed::{Deserializable, EncryptionCaps, KeyType, SecretKeyParamsBuilder, SignedPublicKey, SubkeyParamsBuilder};
    use pgp::crypto::ecc_curve::ECCCurve;
    use pgp::types::KeyDetails as _;
    let s = server().await;
    let mut encrypt = SubkeyParamsBuilder::default();
    encrypt.key_type(KeyType::ECDH(ECCCurve::Curve25519Legacy)).can_sign(false).can_encrypt(EncryptionCaps::All);
    let mut params = SecretKeyParamsBuilder::default();
    params
        .key_type(KeyType::Ed25519Legacy)
        .can_certify(true)
        .can_sign(true)
        .can_encrypt(EncryptionCaps::None)
        .primary_user_id("Amy <amy@example.test>".into())
        .user_ids(vec!["Amy Sales <sales@example.test>".into(), "amy@home.test".into()])
        .subkeys(vec![encrypt.build().unwrap()]);
    let public = SignedPublicKey::from(params.build().unwrap().generate(&mut rand::rng()).unwrap());
    let amy = s.state.db.account_by_email("amy@example.test").await.unwrap().unwrap();
    let (token, h, p) = picacho_server::auth::generate_token();
    s.state.db.create_token(amy.id, "settings", &h, &p, "account", None).await.unwrap();
    let c = reqwest::Client::new();
    let r = c
        .put(format!("http://{}/api/v1/me/encryption", s.web))
        .bearer_auth(&token)
        .header("x-picacho", "1")
        .json(&serde_json::json!({"public_key": public.to_armored_string(Default::default()).unwrap()}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    s.state.db.create_alias("sales@example.test", "amy@example.test").await.unwrap();
    s.state.db.create_alias("team@example.test", "amy@example.test").await.unwrap();

    let get = |host: &str, path: String| {
        let req = c.get(format!("http://{}{path}", s.web)).header("host", host);
        async move {
            let r = req.send().await.unwrap();
            let ctype = r.headers().get("content-type").map(|v| v.to_str().unwrap().to_string()).unwrap_or_default();
            (r.status().as_u16(), ctype, r.bytes().await.unwrap().to_vec())
        }
    };
    let user_ids = |bytes: &[u8]| -> Vec<String> {
        let key = SignedPublicKey::from_bytes(bytes).unwrap();
        key.verify_bindings().unwrap();
        assert_eq!(key.fingerprint(), public.fingerprint());
        key.details.users.iter().map(|u| String::from_utf8_lossy(u.id.id()).into_owned()).collect()
    };

    // The direct method, as the app asks: binary key, its User ID only.
    let (status, ctype, body) = get("example.test", format!("/.well-known/openpgpkey/hu/{}?l=Amy", wkd_hash("amy"))).await;
    assert_eq!((status, ctype.as_str()), (200, "application/octet-stream"));
    assert_eq!(user_ids(&body), ["Amy <amy@example.test>"]);
    // `l=` is optional.
    let (status, _, body) = get("example.test", format!("/.well-known/openpgpkey/hu/{}", wkd_hash("amy"))).await;
    assert_eq!(status, 200);
    assert_eq!(user_ids(&body), ["Amy <amy@example.test>"]);
    assert_eq!(get("example.test", "/.well-known/openpgpkey/policy".into()).await.0, 200);

    // The advanced method, on openpgpkey.<domain>; an alias gets its owner's key.
    let (status, ctype, body) = get("openpgpkey.example.test", format!("/.well-known/openpgpkey/example.test/hu/{}?l=sales", wkd_hash("sales"))).await;
    assert_eq!((status, ctype.as_str()), (200, "application/octet-stream"));
    assert_eq!(user_ids(&body), ["Amy Sales <sales@example.test>"]);
    assert_eq!(get("openpgpkey.example.test", "/.well-known/openpgpkey/example.test/policy".into()).await.0, 200);
    // The path's domain must be the host's.
    assert_eq!(get("example.test", "/.well-known/openpgpkey/example.test/policy".into()).await.0, 404);
    assert_eq!(get("openpgpkey.other.test", format!("/.well-known/openpgpkey/other.test/hu/{}?l=amy", wkd_hash("amy"))).await.0, 404);

    // Nothing for addresses the key doesn't name, accounts without a key,
    // unknown users, or domains not hosted here.
    assert_eq!(get("example.test", format!("/.well-known/openpgpkey/hu/{}?l=team", wkd_hash("team"))).await.0, 404);
    assert_eq!(get("example.test", format!("/.well-known/openpgpkey/hu/{}?l=bob", wkd_hash("bob"))).await.0, 404);
    assert_eq!(get("example.test", format!("/.well-known/openpgpkey/hu/{}?l=nobody", wkd_hash("nobody"))).await.0, 404);
    assert_eq!(get("home.test", format!("/.well-known/openpgpkey/hu/{}?l=amy", wkd_hash("amy"))).await.0, 404);
    assert_eq!(get("home.test", "/.well-known/openpgpkey/policy".into()).await.0, 404);

    // Turned off in the configuration ([web] wkd = false): nothing is published.
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.storage.data_dir = dir.path().to_path_buf();
    cfg.web.wkd = false;
    let off = AppState::new(cfg).await.unwrap();
    let d = off.db.create_domain("example.test", "local", "").await.unwrap();
    let id = off.db.create_account("amy@example.test", d, "!", "Amy", "user", 0).await.unwrap();
    let armored = public.to_armored_string(Default::default()).unwrap();
    off.db.set_encryption_key(id, Some((&armored, "fp"))).await.unwrap();
    let web = picacho_server::web::serve(off, "127.0.0.1:0".parse().unwrap()).await.unwrap();
    let r = c.get(format!("http://{web}/.well-known/openpgpkey/hu/{}?l=amy", wkd_hash("amy"))).header("host", "example.test").send().await.unwrap();
    assert_eq!(r.status(), 404);
}

// ------------------------------------------------------------ CalDAV free/busy

async fn dav(s: &Srv, user: &str, method: &str, path: &str, ctype: &str, body: &str) -> (u16, String) {
    // PROPFIND on a collection lists its members (Depth: 1).
    let depth = if matches!(method, "PROPFIND" | "REPORT") && path.ends_with('/') && !path.contains("/principals/") && path != "/dav/" { "1" } else { "0" };
    let r = reqwest::Client::new()
        .request(reqwest::Method::from_bytes(method.as_bytes()).unwrap(), format!("http://{}{path}", s.web))
        .basic_auth(user, Some("Correct-Horse-9"))
        .header("content-type", ctype)
        .header("depth", depth)
        .body(body.to_string())
        .send()
        .await
        .unwrap();
    (r.status().as_u16(), r.text().await.unwrap())
}

#[tokio::test]
async fn caldav_free_busy_through_the_scheduling_outbox() {
    let s = server().await;
    // Amy has two events: one busy, one marked free (transparent).
    let event = |uid: &str, start: &str, end: &str, transp: &str| {
        format!("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\nBEGIN:VEVENT\r\nUID:{uid}\r\nDTSTAMP:20261101T000000Z\r\nDTSTART:{start}\r\nDTEND:{end}\r\nSUMMARY:Private dentist\r\nTRANSP:{transp}\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n")
    };
    let (st, _) = dav(&s, "amy@example.test", "PROPFIND", "/dav/", "application/xml", "<propfind xmlns=\"DAV:\"><prop><resourcetype/></prop></propfind>").await;
    assert_eq!(st, 207);
    for (n, e) in [("a", event("a", "20261201T100000Z", "20261201T110000Z", "OPAQUE")), ("b", event("b", "20261201T140000Z", "20261201T150000Z", "TRANSPARENT"))] {
        let (st, body) = dav(&s, "amy@example.test", "PUT", &format!("/dav/calendars/amy@example.test/default/{n}.ics"), "text/calendar", &e).await;
        assert!(st == 201 || st == 204, "{st} {body}");
    }

    // Bob finds his outbox, then asks when Amy (and a stranger) are busy.
    let (st, body) = dav(&s, "bob@example.test", "PROPFIND", "/dav/principals/bob@example.test/", "application/xml",
        "<propfind xmlns=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><prop><C:schedule-outbox-URL/></prop></propfind>").await;
    assert_eq!(st, 207);
    assert!(body.contains("/dav/calendars/bob@example.test/outbox/"), "{body}");
    let request = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\nMETHOD:REQUEST\r\nBEGIN:VFREEBUSY\r\nUID:fb-1\r\nDTSTAMP:20261122T000000Z\r\nDTSTART:20261201T000000Z\r\nDTEND:20261202T000000Z\r\nORGANIZER:mailto:bob@example.test\r\nATTENDEE:mailto:amy@example.test\r\nATTENDEE:mailto:someone@elsewhere.test\r\nEND:VFREEBUSY\r\nEND:VCALENDAR\r\n";
    let (st, body) = dav(&s, "bob@example.test", "POST", "/dav/calendars/bob@example.test/outbox/", "text/calendar; charset=utf-8", request).await;
    assert_eq!(st, 200, "{body}");
    assert!(body.contains("schedule-response"), "{body}");
    assert!(body.contains("mailto:amy@example.test") && body.contains("2.0;Success"), "{body}");
    assert!(body.contains("FREEBUSY:20261201T100000Z/20261201T110000Z"), "the busy hour: {body}");
    assert!(!body.contains("20261201T140000Z"), "transparent events don't count: {body}");
    assert!(!body.contains("dentist"), "only times are shared: {body}");
    assert!(body.contains("METHOD:REPLY") && body.contains("UID:fb-1"), "{body}");
    assert!(body.contains("3.7;Invalid calendar user"), "unknown attendee: {body}");

    // Nobody can ask in someone else's name, or post elsewhere.
    let forged = request.replace("ORGANIZER:mailto:bob@", "ORGANIZER:mailto:amy@");
    let (st, _) = dav(&s, "bob@example.test", "POST", "/dav/calendars/bob@example.test/outbox/", "text/calendar", &forged).await;
    assert_eq!(st, 403);
    let (st, _) = dav(&s, "bob@example.test", "POST", "/dav/calendars/amy@example.test/outbox/", "text/calendar", request).await;
    assert_eq!(st, 403);
    let (st, _) = dav(&s, "bob@example.test", "POST", "/dav/calendars/bob@example.test/default/", "text/calendar", request).await;
    assert_eq!(st, 405);
    // The scheduling server never claims to send invitations itself.
    let r = reqwest::Client::new().request(reqwest::Method::OPTIONS, format!("http://{}/dav/", s.web)).send().await.unwrap();
    assert!(!r.headers()["dav"].to_str().unwrap().contains("calendar-auto-schedule"));

    // Turned off: only one's own busy time.
    let mut set = (*s.state.settings()).clone();
    set.dav.free_busy_lookup = false;
    s.state.save_settings(set).await.unwrap();
    let (_, body) = dav(&s, "bob@example.test", "POST", "/dav/calendars/bob@example.test/outbox/", "text/calendar", request).await;
    assert!(!body.contains("2.0;Success"), "{body}");
}

/// The outbox takes jCal and xCal requests too, and answers in the form
/// Accept prefers, else the request's own.
#[tokio::test]
async fn caldav_scheduling_outbox_jcal_and_xcal() {
    let s = server().await;
    let amy = "amy@example.test";
    let (st, _) = dav(&s, amy, "PROPFIND", "/dav/", "application/xml", "<propfind xmlns=\"DAV:\"><prop><resourcetype/></prop></propfind>").await;
    assert_eq!(st, 207);
    let event = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\nBEGIN:VEVENT\r\nUID:a\r\nDTSTAMP:20261101T000000Z\r\nDTSTART:20261201T100000Z\r\nDTEND:20261201T110000Z\r\nSUMMARY:Private\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
    let (st, body) = dav(&s, amy, "PUT", &format!("/dav/calendars/{amy}/default/a.ics"), "text/calendar", event).await;
    assert!(st == 201 || st == 204, "{st} {body}");

    let outbox = "/dav/calendars/bob@example.test/outbox/";
    let post = |ctype: &'static str, accept: Option<&'static str>, body: String| {
        let mut r = reqwest::Client::new()
            .post(format!("http://{}{outbox}", s.web))
            .basic_auth("bob@example.test", Some("Correct-Horse-9"))
            .header("content-type", ctype)
            .body(body);
        if let Some(a) = accept {
            r = r.header("accept", a);
        }
        async move {
            let r = r.send().await.unwrap();
            let vary = r.headers().get("vary").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
            (r.status().as_u16(), vary, r.text().await.unwrap())
        }
    };
    let jcal = r#"["vcalendar",[["version",{},"text","2.0"],["prodid",{},"text","-//test//EN"],["method",{},"text","REQUEST"]],[["vfreebusy",[["uid",{},"text","fb-j"],["dtstamp",{},"date-time","2026-11-22T00:00:00Z"],["dtstart",{},"date-time","2026-12-01T00:00:00Z"],["dtend",{},"date-time","2026-12-02T00:00:00Z"],["organizer",{},"cal-address","mailto:bob@example.test"],["attendee",{},"cal-address","mailto:amy@example.test"]],[]]]]"#;
    let xcal = "<?xml version=\"1.0\" encoding=\"utf-8\"?><icalendar xmlns=\"urn:ietf:params:xml:ns:icalendar-2.0\"><vcalendar><properties><version><text>2.0</text></version><prodid><text>-//test//EN</text></prodid><method><text>REQUEST</text></method></properties><components><vfreebusy><properties><uid><text>fb-x</text></uid><dtstamp><date-time>2026-11-22T00:00:00Z</date-time></dtstamp><dtstart><date-time>2026-12-01T00:00:00Z</date-time></dtstart><dtend><date-time>2026-12-02T00:00:00Z</date-time></dtend><organizer><cal-address>mailto:bob@example.test</cal-address></organizer><attendee><cal-address>mailto:amy@example.test</cal-address></attendee></properties></vfreebusy></components></vcalendar></icalendar>";

    // jCal in, no calendar type in Accept: jCal out, marked as such.
    let (st, vary, body) = post("application/calendar+json", Some("application/xml"), jcal.to_string()).await;
    assert_eq!(st, 200, "{body}");
    assert_eq!(vary, "Accept");
    assert!(body.contains("2.0;Success"), "{body}");
    assert!(body.contains("content-type=\"application/calendar+json\""), "{body}");
    assert!(body.contains("2026-12-01T10:00:00Z/2026-12-01T11:00:00Z") && body.contains("fb-j"), "{body}");
    assert!(!body.contains("Private"), "only times are shared: {body}");

    // xCal in: xCal out, with RFC 6321 periods.
    let (st, _, body) = post("application/calendar+xml; charset=utf-8", None, xcal.to_string()).await;
    assert_eq!(st, 200, "{body}");
    assert!(body.contains("content-type=\"application/calendar+xml\"") && body.contains("fb-x"), "{body}");
    assert!(body.contains("start&gt;2026-12-01T10:00:00Z") && body.contains("end&gt;2026-12-01T11:00:00Z"), "{body}");

    // Accept wins over the request's form, both ways.
    let (_, _, body) = post("application/calendar+json", Some("text/calendar"), jcal.to_string()).await;
    assert!(body.contains("FREEBUSY:20261201T100000Z/20261201T110000Z") && !body.contains("content-type="), "{body}");
    let request = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\nMETHOD:REQUEST\r\nBEGIN:VFREEBUSY\r\nUID:fb-i\r\nDTSTAMP:20261122T000000Z\r\nDTSTART:20261201T000000Z\r\nDTEND:20261202T000000Z\r\nORGANIZER:mailto:bob@example.test\r\nATTENDEE:mailto:amy@example.test\r\nEND:VFREEBUSY\r\nEND:VCALENDAR\r\n";
    let (_, _, body) = post("text/calendar", Some("application/calendar+json, text/calendar;q=0.5"), request.to_string()).await;
    assert!(body.contains("content-type=\"application/calendar+json\"") && body.contains("fb-i"), "{body}");

    // The same rules for every form: forged organizers, broken bodies, other types.
    let (st, _, _) = post("application/calendar+json", None, jcal.replace("mailto:bob@", "mailto:amy@")).await;
    assert_eq!(st, 403);
    let (st, _, body) = post("application/calendar+json", None, "[\"vcalendar\"".into()).await;
    assert_eq!(st, 400);
    assert!(body.contains("valid-calendar-data"), "{body}");
    let (st, _, _) = post("application/calendar+xml", None, "<icalendar>".into()).await;
    assert_eq!(st, 400);
    let (st, _, _) = post("application/json", None, jcal.to_string()).await;
    assert_eq!(st, 415);
    let (st, _, body) = post("application/calendar+json", None, " ".repeat(2 * 1024 * 1024)).await;
    assert_eq!(st, 403);
    assert!(body.contains("max-resource-size"), "{body}");
}

#[tokio::test]
async fn caldav_free_busy_query_working_hours_floating_and_transparent() {
    let s = server().await;
    let amy = "amy@example.test";
    let home = format!("/dav/calendars/{amy}/");
    let (st, _) = dav(&s, amy, "PROPFIND", "/dav/", "application/xml", "<propfind xmlns=\"DAV:\"><prop><resourcetype/></prop></propfind>").await;
    assert_eq!(st, 207);
    let event = |uid: &str, start: &str, end: &str| {
        format!("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\nBEGIN:VEVENT\r\nUID:{uid}\r\nDTSTAMP:20261101T000000Z\r\nDTSTART:{start}\r\nDTEND:{end}\r\nSUMMARY:Secret\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n")
    };
    // The default calendar is in New York: a floating 09:00 is 14:00 UTC.
    let pp = "<D:propertyupdate xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:set><D:prop><C:calendar-timezone-id>America/New_York</C:calendar-timezone-id></D:prop></D:set></D:propertyupdate>";
    let (st, b) = dav(&s, amy, "PROPPATCH", &format!("{home}default/"), "application/xml", pp).await;
    assert!(st == 207 && b.contains("200 OK"), "{b}");
    let (st, _) = dav(&s, amy, "PUT", &format!("{home}default/f.ics"), "text/calendar", &event("f", "20261201T090000", "20261201T100000")).await;
    assert_eq!(st, 201);
    // A calendar marked transparent: its events don't make Amy busy.
    let (st, _) = dav(&s, amy, "MKCALENDAR", &format!("{home}side/"), "", "").await;
    assert_eq!(st, 201);
    let pp = "<D:propertyupdate xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:set><D:prop><C:schedule-calendar-transp><C:transparent/></C:schedule-calendar-transp></D:prop></D:set></D:propertyupdate>";
    let (st, b) = dav(&s, amy, "PROPPATCH", &format!("{home}side/"), "application/xml", pp).await;
    assert!(st == 207 && b.contains("200 OK"), "{b}");
    let (_, b) = dav(&s, amy, "PROPFIND", &format!("{home}side/"), "application/xml", "<D:propfind xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:prop><C:schedule-calendar-transp/></D:prop></D:propfind>").await;
    assert!(b.contains("transparent/>"), "{b}");
    // Only <C:opaque/> or <C:transparent/> (RFC 6638 9.1).
    let bad = pp.replace("<C:transparent/>", "<C:invisible/>");
    let (_, b) = dav(&s, amy, "PROPPATCH", &format!("{home}side/"), "application/xml", &bad).await;
    assert!(b.contains("403"), "{b}");
    let (st, _) = dav(&s, amy, "PUT", &format!("{home}side/t.ics"), "text/calendar", &event("t", "20261201T160000Z", "20261201T170000Z")).await;
    assert_eq!(st, 201);
    // Working hours on the scheduling inbox: weekdays 13:00-22:00 UTC.
    let avail = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//t//EN\r\nBEGIN:VAVAILABILITY\r\nUID:a1\r\nDTSTAMP:20261101T000000Z\r\nBEGIN:AVAILABLE\r\nUID:a2\r\nDTSTAMP:20261101T000000Z\r\nDTSTART:20261130T130000Z\r\nDTEND:20261130T220000Z\r\nRRULE:FREQ=WEEKLY;BYDAY=MO,TU,WE,TH,FR\r\nEND:AVAILABLE\r\nEND:VAVAILABILITY\r\nEND:VCALENDAR\r\n";
    let pp = format!("<D:propertyupdate xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:set><D:prop><C:calendar-availability>{}</C:calendar-availability></D:prop></D:set></D:propertyupdate>", avail.replace('\r', "&#13;"));
    let (st, b) = dav(&s, amy, "PROPPATCH", &format!("{home}inbox/"), "application/xml", &pp).await;
    assert!(st == 207 && b.contains("200 OK"), "{b}");

    // What the app's Find a Time sends to each calendar (sync/caldav.rs `own_free_busy`).
    let fbq = "<?xml version=\"1.0\" encoding=\"utf-8\"?><c:free-busy-query xmlns:c=\"urn:ietf:params:xml:ns:caldav\"><c:time-range start=\"20261201T000000Z\" end=\"20261202T000000Z\"/></c:free-busy-query>";
    let (st, b) = dav(&s, amy, "REPORT", &format!("{home}default/"), "application/xml", fbq).await;
    assert_eq!(st, 200, "{b}");
    assert!(b.contains("FREEBUSY:20261201T140000Z/20261201T150000Z"), "floating time in the calendar's zone: {b}");
    assert!(b.contains("FREEBUSY;FBTYPE=BUSY-UNAVAILABLE:20261201T000000Z/20261201T130000Z"), "before working hours: {b}");
    assert!(b.contains("FREEBUSY;FBTYPE=BUSY-UNAVAILABLE:20261201T220000Z/20261202T000000Z"), "after working hours: {b}");
    assert!(!b.contains("Secret"), "{b}");

    // The home: transparent calendars left out, working hours in.
    let (st, b) = dav(&s, amy, "REPORT", &home, "application/xml", fbq).await;
    assert_eq!(st, 200, "{b}");
    assert!(b.contains("FREEBUSY:20261201T140000Z/20261201T150000Z"), "{b}");
    assert!(!b.contains("20261201T160000Z"), "transparent calendar: {b}");
    assert!(b.contains("FBTYPE=BUSY-UNAVAILABLE:20261201T000000Z/20261201T130000Z"), "{b}");

    // Asked directly, a transparent calendar still answers for its own events.
    let (_, b) = dav(&s, amy, "REPORT", &format!("{home}side/"), "application/xml", fbq).await;
    assert!(b.contains("FREEBUSY:20261201T160000Z/20261201T170000Z"), "{b}");

    // One event: its own busy time, still in its calendar's zone, no working hours.
    let (st, b) = dav(&s, amy, "REPORT", &format!("{home}default/f.ics"), "application/xml", fbq).await;
    assert_eq!(st, 200, "{b}");
    assert!(b.contains("FREEBUSY:20261201T140000Z/20261201T150000Z") && !b.contains("BUSY-UNAVAILABLE"), "{b}");

    // Not a calendar.
    let (st, _) = dav(&s, amy, "REPORT", &format!("{home}inbox/"), "application/xml", fbq).await;
    assert_eq!(st, 403);
}

/// All-day events are days where the calendar (or the query) is, alarms
/// match by when they go off, and a property keeps its language.
#[tokio::test]
async fn caldav_queries_read_days_alarms_and_languages() {
    let s = server().await;
    let amy = "amy@example.test";
    let cal = format!("/dav/calendars/{amy}/default/");
    let (st, _) = dav(&s, amy, "PROPFIND", "/dav/", "application/xml", "<propfind xmlns=\"DAV:\"><prop><resourcetype/></prop></propfind>").await;
    assert_eq!(st, 207);
    let pp = "<D:propertyupdate xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:set><D:prop xml:lang=\"fr\"><C:calendar-timezone-id>America/New_York</C:calendar-timezone-id><X:motto xmlns:X=\"urn:x\">Bonjour</X:motto></D:prop></D:set></D:propertyupdate>";
    let (st, b) = dav(&s, amy, "PROPPATCH", &cal, "application/xml", pp).await;
    assert!(st == 207 && !b.contains("403"), "{b}");
    let (_, b) = dav(&s, amy, "PROPFIND", &cal, "application/xml", "<D:propfind xmlns:D=\"DAV:\"><D:prop><X:motto xmlns:X=\"urn:x\"/></D:prop></D:propfind>").await;
    assert!(b.contains(" xml:lang=\"fr\">Bonjour<"), "{b}");

    let day = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\nBEGIN:VEVENT\r\nUID:day\r\nDTSTAMP:20261101T000000Z\r\nDTSTART;VALUE=DATE:20261202\r\nSUMMARY:Holiday\r\nBEGIN:VALARM\r\nACTION:DISPLAY\r\nDESCRIPTION:x\r\nTRIGGER:PT9H\r\nEND:VALARM\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
    assert_eq!(dav(&s, amy, "PUT", &format!("{cal}day.ics"), "text/calendar", day).await.0, 201);
    let query = |from: &str, to: &str, zone: &str, alarm: bool| {
        let range = format!("<C:time-range start=\"{from}\" end=\"{to}\"/>");
        let range = if alarm { format!("<C:comp-filter name=\"VALARM\">{range}</C:comp-filter>") } else { range };
        let zone = if zone.is_empty() { String::new() } else { format!("<C:timezone>BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VTIMEZONE\r\nTZID:{zone}\r\nX-LIC-LOCATION:{zone}\r\nBEGIN:STANDARD\r\nDTSTART:19700101T000000\r\nTZOFFSETFROM:+0900\r\nTZOFFSETTO:+0900\r\nEND:STANDARD\r\nEND:VTIMEZONE\r\nEND:VCALENDAR\r\n</C:timezone>") };
        format!("<C:calendar-query xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:prop><C:calendar-data><C:comp name=\"VCALENDAR\"/><C:expand start=\"{from}\" end=\"{to}\"/></C:calendar-data></D:prop><C:filter><C:comp-filter name=\"VCALENDAR\"><C:comp-filter name=\"VEVENT\">{range}</C:comp-filter></C:comp-filter></C:filter>{zone}</C:calendar-query>")
    };
    // 2 December is 05:00 to 05:00 UTC in New York, from 15:00 UTC the day before in Tokyo.
    for (from, to, zone, alarm, found) in [
        ("20261202T000000Z", "20261202T050000Z", "", false, false),
        ("20261203T040000Z", "20261203T050000Z", "", false, true),
        ("20261201T140000Z", "20261201T150000Z", "Asia/Tokyo", false, false),
        ("20261201T150000Z", "20261201T160000Z", "Asia/Tokyo", false, true),
        ("20261202T140000Z", "20261202T140100Z", "", true, true),
        ("20261202T090000Z", "20261202T140000Z", "", true, false),
    ] {
        let (st, b) = dav(&s, amy, "REPORT", &cal, "application/xml", &query(from, to, zone, alarm)).await;
        assert_eq!((st, b.contains("day.ics"), b.contains("DTSTART;VALUE=DATE:20261202")), (207, found, found), "{from} {zone}: {b}");
        assert!(!b.contains("X-PICACHO"), "{b}");
    }
    let fbq = "<C:free-busy-query xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><C:time-range start=\"20261201T000000Z\" end=\"20261205T000000Z\"/></C:free-busy-query>";
    let (_, b) = dav(&s, amy, "REPORT", &cal, "application/xml", fbq).await;
    assert!(b.contains("FREEBUSY:20261202T050000Z/20261203T050000Z"), "{b}");
}

/// VAVAILABILITY as the app writes it (RFC 7953): weekly hours in the
/// person's own zone, and a trip with a stronger PRIORITY and BUSYTYPE:BUSY
/// that overrides them (§4). The free-busy-query REPORT, the scheduling
/// outbox and JMAP Principal/getAvailability give the same answer, also for
/// a range that starts in the middle of a working day.
#[tokio::test]
async fn caldav_free_busy_query_vavailability_priorities_zones_and_mid_day_ranges() {
    use serde_json::json;
    let s = server().await;
    let amy = "amy@example.test";
    let home = format!("/dav/calendars/{amy}/");
    let (st, _) = dav(&s, amy, "PROPFIND", "/dav/", "application/xml", "<propfind xmlns=\"DAV:\"><prop><resourcetype/></prop></propfind>").await;
    assert_eq!(st, 207);
    let ev = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\nBEGIN:VEVENT\r\nUID:m\r\nDTSTAMP:20261101T000000Z\r\nDTSTART:20261201T130000Z\r\nDTEND:20261201T140000Z\r\nSUMMARY:Secret\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
    assert_eq!(dav(&s, amy, "PUT", &format!("{home}default/m.ics"), "text/calendar", ev).await.0, 201);
    // Weekdays 09:00-17:00 in Berlin (08:00-16:00 UTC in December), and a
    // trip on Wednesday 2 December that takes the whole day.
    let avail = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//t//EN\r\n\
        BEGIN:VAVAILABILITY\r\nUID:hours\r\nDTSTAMP:20261101T000000Z\r\nBEGIN:AVAILABLE\r\nUID:h1\r\nDTSTAMP:20261101T000000Z\r\n\
        DTSTART;TZID=Europe/Berlin:20261130T090000\r\nDTEND;TZID=Europe/Berlin:20261130T170000\r\nRRULE:FREQ=WEEKLY;BYDAY=MO,TU,WE,TH,FR\r\nEND:AVAILABLE\r\nEND:VAVAILABILITY\r\n\
        BEGIN:VAVAILABILITY\r\nUID:trip\r\nDTSTAMP:20261101T000000Z\r\nPRIORITY:1\r\nBUSYTYPE:BUSY\r\nDTSTART:20261202T000000Z\r\nDTEND:20261203T000000Z\r\nSUMMARY:Trip\r\nEND:VAVAILABILITY\r\n\
        END:VCALENDAR\r\n";
    let pp = format!("<D:propertyupdate xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:set><D:prop><C:calendar-availability>{}</C:calendar-availability></D:prop></D:set></D:propertyupdate>", avail.replace('\r', "&#13;"));
    let (st, b) = dav(&s, amy, "PROPPATCH", &format!("{home}inbox/"), "application/xml", &pp).await;
    assert!(st == 207 && b.contains("200 OK"), "{b}");

    // From 12:00 UTC on Tuesday: the rest of Tuesday's working hours are free.
    let fbq = "<c:free-busy-query xmlns:c=\"urn:ietf:params:xml:ns:caldav\"><c:time-range start=\"20261201T120000Z\" end=\"20261203T120000Z\"/></c:free-busy-query>";
    let want = [
        "FREEBUSY:20261201T130000Z/20261201T140000Z",
        "FREEBUSY;FBTYPE=BUSY-UNAVAILABLE:20261201T160000Z/20261202T000000Z",
        "FREEBUSY:20261202T000000Z/20261203T000000Z",
        "FREEBUSY;FBTYPE=BUSY-UNAVAILABLE:20261203T000000Z/20261203T080000Z",
    ];
    let lines = |b: &str| b.lines().map(|l| l.trim_end().to_string()).filter(|l| l.starts_with("FREEBUSY")).collect::<Vec<_>>();
    for path in [format!("{home}default/"), home.clone()] {
        let (st, b) = dav(&s, amy, "REPORT", &path, "application/xml", fbq).await;
        assert_eq!(st, 200, "{b}");
        assert_eq!(lines(&b), want, "{path}: {b}");
        assert!(!b.contains("Trip") && !b.contains("Secret"), "{b}");
    }

    // Bob, with read-free-busy on Amy's calendar, sees her hours too.
    assert_eq!(dav(&s, "bob@example.test", "PROPFIND", "/dav/", "application/xml", "<propfind xmlns=\"DAV:\"><prop><resourcetype/></prop></propfind>").await.0, 207);
    let acl = "<D:acl xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:ace><D:principal><D:href>/dav/principals/bob@example.test/</D:href></D:principal><D:grant><D:privilege><C:read-free-busy/></D:privilege></D:grant></D:ace></D:acl>";
    assert_eq!(dav(&s, amy, "ACL", &format!("{home}default/"), "application/xml", acl).await.0, 200);
    let (st, b) = dav(&s, "bob@example.test", "REPORT", &format!("{home}default/"), "application/xml", fbq).await;
    assert_eq!(st, 200, "{b}");
    assert_eq!(lines(&b), want, "{b}");

    // The scheduling outbox answers the same.
    let request = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\nMETHOD:REQUEST\r\nBEGIN:VFREEBUSY\r\nUID:fb-v\r\nDTSTAMP:20261122T000000Z\r\nDTSTART:20261201T120000Z\r\nDTEND:20261203T120000Z\r\nORGANIZER:mailto:bob@example.test\r\nATTENDEE:mailto:amy@example.test\r\nEND:VFREEBUSY\r\nEND:VCALENDAR\r\n";
    let (st, b) = dav(&s, "bob@example.test", "POST", "/dav/calendars/bob@example.test/outbox/", "text/calendar", request).await;
    assert_eq!(st, 200, "{b}");
    assert_eq!(lines(&b), want, "{b}");

    // JMAP: the trip is confirmed busy time, the rest of the hours unavailable.
    let (bob, _) = Jmap::new(&s, "bob@example.test").await;
    let amy_id = s.state.db.account_by_email(amy).await.unwrap().unwrap().id;
    let a = bob.one("Principal/getAvailability", json!({"id": format!("P{amy_id}"), "utcStart": "2026-12-01T12:00:00Z", "utcEnd": "2026-12-03T12:00:00Z"})).await;
    let got: Vec<(String, String, String)> = a["list"]
        .as_array()
        .unwrap_or_else(|| panic!("{a}"))
        .iter()
        .map(|x| (x["utcStart"].as_str().unwrap().into(), x["utcEnd"].as_str().unwrap().into(), x["busyStatus"].as_str().unwrap().into()))
        .collect();
    let p = |a: &str, b: &str, k: &str| (a.to_string(), b.to_string(), k.to_string());
    assert_eq!(
        got,
        [
            p("2026-12-01T13:00:00Z", "2026-12-01T14:00:00Z", "confirmed"),
            p("2026-12-01T16:00:00Z", "2026-12-02T00:00:00Z", "unavailable"),
            p("2026-12-02T00:00:00Z", "2026-12-03T00:00:00Z", "confirmed"),
            p("2026-12-03T00:00:00Z", "2026-12-03T08:00:00Z", "unavailable"),
        ],
        "{a}"
    );
}

#[tokio::test]
async fn caldav_managed_attachments() {
    let s = server().await;
    let c = reqwest::Client::new();
    let base = format!("http://{}", s.web);
    let ev = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\nBEGIN:VEVENT\r\nUID:att-1\r\nDTSTAMP:20261101T000000Z\r\nDTSTART:20261201T100000Z\r\nDTEND:20261201T110000Z\r\nSUMMARY:Review\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
    let href = "/dav/calendars/bob@example.test/default/att-1.ics";
    let (st, _) = dav(&s, "bob@example.test", "PUT", href, "text/calendar", ev).await;
    assert_eq!(st, 201);
    // What the app checks first (sync/dav.rs `manages_attachments`, `attachment_limits`).
    let r = c.request(reqwest::Method::OPTIONS, format!("{base}/dav/calendars/bob@example.test/default/")).send().await.unwrap();
    assert!(r.headers()["dav"].to_str().unwrap().contains("calendar-managed-attachments"));
    let (_, body) = dav(&s, "bob@example.test", "PROPFIND", "/dav/calendars/bob@example.test/default/", "application/xml",
        "<propfind xmlns=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><prop><C:max-attachment-size/><C:max-attachments-per-resource/></prop></propfind>").await;
    assert!(body.contains("max-attachment-size>") && body.contains("max-attachments-per-resource>20<"), "{body}");

    let etag = |r: &reqwest::Response| r.headers().get("etag").map(|v| v.to_str().unwrap().to_string()).unwrap_or_default();
    let (_, before) = dav(&s, "bob@example.test", "GET", href, "", "").await;
    let current = c.get(format!("{base}{href}")).basic_auth("bob@example.test", Some("Correct-Horse-9")).send().await.unwrap();
    let tag = etag(&current);
    assert!(!before.contains("ATTACH"));
    // Add, as the app sends it.
    let r = c
        .post(format!("{base}{href}?action=attachment-add"))
        .basic_auth("bob@example.test", Some("Correct-Horse-9"))
        .header("content-type", "application/pdf")
        .header("content-disposition", "attachment;filename=\"plan.pdf\";filename*=UTF-8''pl%C3%A4n.pdf")
        .header("if-match", &tag)
        .body("%PDF-1.4 hello")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 201);
    let id = r.headers()["cal-managed-id"].to_str().unwrap().to_string();
    let tag = etag(&r);
    let (_, ics) = dav(&s, "bob@example.test", "GET", href, "", "").await;
    let unfolded = ics.replace("\r\n ", "");
    assert!(unfolded.contains(&format!("MANAGED-ID={id}")) && unfolded.contains("FILENAME=plän.pdf") && unfolded.contains("SIZE=14") && unfolded.contains("FMTTYPE=application/pdf"), "{ics}");
    let url = unfolded.lines().find(|l| l.starts_with("ATTACH")).unwrap().rsplit_once(':').map(|x| x.1).unwrap();
    let url = format!("{base}{}", &url[url.find("/dav/").unwrap()..]);
    // The file, for the owner and for a guest signed in here; nobody else.
    for user in ["bob@example.test", "amy@example.test"] {
        let r = c.get(&url).basic_auth(user, Some("Correct-Horse-9")).send().await.unwrap();
        assert_eq!(r.status(), 200, "{user}");
        assert!(r.headers()["content-disposition"].to_str().unwrap().contains("pl%C3%A4n.pdf"));
        assert_eq!(r.text().await.unwrap(), "%PDF-1.4 hello");
    }
    assert_eq!(c.get(&url).send().await.unwrap().status(), 401);
    // Clients can't write the files directly.
    let (st, _) = dav(&s, "bob@example.test", "PUT", &url[url.find("/dav/").unwrap()..], "application/pdf", "x").await;
    assert_eq!(st, 403);
    // A stale ETag is refused; an unknown id too.
    let r = c.post(format!("{base}{href}?action=attachment-remove&managed-id={id}")).basic_auth("bob@example.test", Some("Correct-Horse-9")).header("if-match", "\"old\"").send().await.unwrap();
    assert_eq!(r.status(), 412);
    let r = c.post(format!("{base}{href}?action=attachment-remove&managed-id=nope")).basic_auth("bob@example.test", Some("Correct-Horse-9")).send().await.unwrap();
    assert_eq!(r.status(), 403);
    assert!(r.text().await.unwrap().contains("valid-managed-id"));
    // Update replaces the file and its id; then remove takes it off and away.
    let r = c
        .post(format!("{base}{href}?action=attachment-update&managed-id={id}"))
        .basic_auth("bob@example.test", Some("Correct-Horse-9"))
        .header("content-type", "text/plain")
        .header("content-disposition", "attachment;filename=\"notes.txt\"")
        .header("if-match", &tag)
        .body("v2")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 201);
    let id2 = r.headers()["cal-managed-id"].to_str().unwrap().to_string();
    assert_ne!(id, id2);
    assert_eq!(c.get(&url).basic_auth("bob@example.test", Some("Correct-Horse-9")).send().await.unwrap().status(), 404, "the old file is gone");
    let r = c.post(format!("{base}{href}?action=attachment-remove&managed-id={id2}")).basic_auth("bob@example.test", Some("Correct-Horse-9")).send().await.unwrap();
    assert_eq!(r.status(), 204);
    let (_, ics) = dav(&s, "bob@example.test", "GET", href, "", "").await;
    assert!(!ics.contains("ATTACH"), "{ics}");
    let (_, list) = dav(&s, "bob@example.test", "PROPFIND", "/dav/calendars/bob@example.test/attachments/", "application/xml", "<propfind xmlns=\"DAV:\"><prop><getetag/></prop></propfind>").await;
    assert!(!list.contains(&id2), "{list}");

    // Deleting the event takes its files along; an unknown occurrence is refused.
    let r = c.post(format!("{base}{href}?action=attachment-add")).basic_auth("bob@example.test", Some("Correct-Horse-9")).body("x").send().await.unwrap();
    let id3 = r.headers()["cal-managed-id"].to_str().unwrap().to_string();
    let r = c.post(format!("{base}{href}?action=attachment-add&rid=20261202T100000Z")).basic_auth("bob@example.test", Some("Correct-Horse-9")).body("x").send().await.unwrap();
    assert_eq!(r.status(), 403);
    assert!(r.text().await.unwrap().contains("valid-rid"));
    let (st, _) = dav(&s, "bob@example.test", "DELETE", href, "", "").await;
    assert_eq!(st, 204);
    let r = c.get(format!("{base}/dav/calendars/bob@example.test/attachments/{id3}")).basic_auth("bob@example.test", Some("Correct-Horse-9")).send().await.unwrap();
    assert_eq!(r.status(), 404);
}

#[tokio::test]
async fn caldav_server_scheduling() {
    let s = server().await;
    let c = reqwest::Client::new();
    let base = format!("http://{}", s.web);
    let opts = |c: &reqwest::Client| c.request(reqwest::Method::OPTIONS, format!("{base}/dav/calendars/bob@example.test/"));
    assert!(!opts(&c).send().await.unwrap().headers()["dav"].to_str().unwrap().contains("calendar-auto-schedule"), "off by default");
    let mut set = (*s.state.settings()).clone();
    set.dav.server_scheduling = true;
    s.state.save_settings(set).await.unwrap();
    s.state.db.domain_by_name("example.test").await.unwrap().unwrap();
    // As the app finds out (sync/caldav.rs `schedules`, `scheduling_identity`).
    assert!(opts(&c).send().await.unwrap().headers()["dav"].to_str().unwrap().contains("calendar-auto-schedule"));
    for who in ["bob@example.test", "amy@example.test"] {
        let (st, body) = dav(&s, who, "PROPFIND", &format!("/dav/principals/{who}/"), "application/xml",
            "<propfind xmlns=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><prop><C:schedule-inbox-URL/></prop></propfind>").await;
        assert_eq!(st, 207);
        assert!(body.contains(&format!("/dav/calendars/{who}/inbox/")), "{body}");
    }
    let (_, body) = dav(&s, "amy@example.test", "PROPFIND", "/dav/calendars/amy@example.test/inbox/", "application/xml",
        "<propfind xmlns=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><prop><resourcetype/><C:schedule-default-calendar-URL/></prop></propfind>").await;
    assert!(body.contains("<C:schedule-inbox/>") && body.contains("schedule-default-calendar-URL><D:href>/dav/calendars/amy@example.test/default/"), "{body}");

    // Bob invites Amy (here) and Cy (elsewhere).
    let ev = |seq: &str, start: &str, extra: &str| format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\nBEGIN:VEVENT\r\nUID:meet-1\r\nDTSTAMP:20261101T000000Z\r\nDTSTART:{start}\r\nDURATION:PT1H\r\nSUMMARY:Planning\r\n{seq}\
         ORGANIZER;CN=Bob:mailto:bob@example.test\r\nATTENDEE;PARTSTAT=ACCEPTED:mailto:bob@example.test\r\nATTENDEE;PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:amy@example.test\r\n{extra}END:VEVENT\r\nEND:VCALENDAR\r\n");
    let bob_href = "/dav/calendars/bob@example.test/default/meet-1.ics";
    let (st, _) = dav(&s, "bob@example.test", "PUT", bob_href, "text/calendar", &ev("", "20261201T100000Z", "ATTENDEE:mailto:cy@elsewhere.test\r\n")).await;
    assert_eq!(st, 201);
    let (_, ics) = dav(&s, "bob@example.test", "GET", bob_href, "", "").await;
    let ics = ics.replace("\r\n ", "");
    assert!(ics.contains("SCHEDULE-STATUS=1.2:mailto:amy@example.test"), "{ics}");
    assert!(ics.contains("SCHEDULE-STATUS=1.1:mailto:cy@elsewhere.test"), "{ics}");
    // Cy gets an iMIP email from Bob's address.
    let q = s.state.db.due_queue(10).await.unwrap();
    assert_eq!(q.len(), 1);
    assert_eq!(q[0].recipients, ["cy@elsewhere.test"]);
    let mail = String::from_utf8_lossy(&s.state.blobs.get(&q[0].blob).await.unwrap()).to_string();
    assert!(mail.contains("From: \"Bob\" <bob@example.test>") && mail.contains("text/calendar; charset=utf-8; method=REQUEST"), "{mail}");
    // Amy: the request in her inbox, the event in her calendar.
    let inbox = "<C:calendar-query xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:prop><D:getetag/><C:calendar-data/></D:prop><C:filter><C:comp-filter name=\"VCALENDAR\"/></C:filter></C:calendar-query>";
    let (st, body) = dav(&s, "amy@example.test", "REPORT", "/dav/calendars/amy@example.test/inbox/", "application/xml", inbox).await;
    assert_eq!(st, 207);
    assert!(body.contains("METHOD:REQUEST") && body.contains("UID:meet-1") && !body.contains("SCHEDULE-STATUS"), "{body}");
    let amy_href = "/dav/calendars/amy@example.test/default/meet-1.ics";
    let (st, amy_ics) = dav(&s, "amy@example.test", "GET", amy_href, "", "").await;
    assert_eq!(st, 200, "the invitation is in Amy's calendar");
    assert!(amy_ics.contains("SUMMARY:Planning") && !amy_ics.contains("METHOD"), "{amy_ics}");
    // She clears her inbox, as the app does after reading it.
    let item = body.split("<D:href>").nth(1).unwrap().split("</D:href>").next().unwrap().to_string();
    let (st, _) = dav(&s, "amy@example.test", "DELETE", &item, "", "").await;
    assert_eq!(st, 204);
    let (st, _) = dav(&s, "amy@example.test", "PUT", "/dav/calendars/amy@example.test/inbox/x.ics", "text/calendar", &ev("", "20261201T100000Z", "")).await;
    assert_eq!(st, 403, "clients don't put things in the inbox");

    // Amy accepts: Bob gets a REPLY and his copy says so.
    let accepted = amy_ics.replace("PARTSTAT=NEEDS-ACTION", "PARTSTAT=ACCEPTED");
    let (st, _) = dav(&s, "amy@example.test", "PUT", amy_href, "text/calendar", &accepted).await;
    assert_eq!(st, 204);
    let (_, body) = dav(&s, "bob@example.test", "REPORT", "/dav/calendars/bob@example.test/inbox/", "application/xml", inbox).await;
    assert!(body.contains("METHOD:REPLY") && body.contains("PARTSTAT=ACCEPTED"), "{body}");
    let (_, ics) = dav(&s, "bob@example.test", "GET", bob_href, "", "").await;
    assert!(ics.replace("\r\n ", "").contains("PARTSTAT=ACCEPTED;SCHEDULE-STATUS=2.0:mailto:amy@example.test"), "{ics}");

    // Bob changes only the summary: Amy's answer stays. Moving it asks again.
    let (_, ics) = dav(&s, "bob@example.test", "GET", bob_href, "", "").await;
    let (st, _) = dav(&s, "bob@example.test", "PUT", bob_href, "text/calendar", &ics.replace("SUMMARY:Planning", "SUMMARY:Planning v2")).await;
    assert_eq!(st, 204);
    let (_, a) = dav(&s, "amy@example.test", "GET", amy_href, "", "").await;
    assert!(a.contains("SUMMARY:Planning v2") && a.contains("PARTSTAT=ACCEPTED:mailto:amy@example.test"), "{a}");
    assert!(a.contains("SEQUENCE:1"), "{a}");
    let (_, ics) = dav(&s, "bob@example.test", "GET", bob_href, "", "").await;
    dav(&s, "bob@example.test", "PUT", bob_href, "text/calendar", &ics.replace("DTSTART:20261201T100000Z", "DTSTART:20261202T100000Z")).await;
    let (_, a) = dav(&s, "amy@example.test", "GET", amy_href, "", "").await;
    assert!(a.contains("DTSTART:20261202T100000Z") && a.contains("NEEDS-ACTION"), "{a}");

    // Schedule-Reply: F keeps an answer to oneself.
    let (_, before) = dav(&s, "bob@example.test", "REPORT", "/dav/calendars/bob@example.test/inbox/", "application/xml", inbox).await;
    let r = c.put(format!("{base}{amy_href}")).basic_auth("amy@example.test", Some("Correct-Horse-9")).header("content-type", "text/calendar").header("schedule-reply", "F")
        .body(a.replace("PARTSTAT=NEEDS-ACTION", "PARTSTAT=TENTATIVE")).send().await.unwrap();
    assert_eq!(r.status(), 204);
    let (_, after) = dav(&s, "bob@example.test", "REPORT", "/dav/calendars/bob@example.test/inbox/", "application/xml", inbox).await;
    assert_eq!(before.matches("<D:response>").count(), after.matches("<D:response>").count());

    // Bob cancels: Amy's copy is marked cancelled, Cy is mailed again.
    let (st, _) = dav(&s, "bob@example.test", "DELETE", bob_href, "", "").await;
    assert_eq!(st, 204);
    let (_, a) = dav(&s, "amy@example.test", "GET", amy_href, "", "").await;
    assert!(a.contains("STATUS:CANCELLED"), "{a}");
    let mut cancelled = false;
    for x in s.state.db.due_queue(20).await.unwrap() {
        cancelled |= String::from_utf8_lossy(&s.state.blobs.get(&x.blob).await.unwrap()).contains("method=CANCEL");
    }
    assert!(cancelled, "Cy is told it's off");
    // Amy removing the cancelled event sends Bob nothing.
    let (_, before) = dav(&s, "bob@example.test", "REPORT", "/dav/calendars/bob@example.test/inbox/", "application/xml", inbox).await;
    let (st, _) = dav(&s, "amy@example.test", "DELETE", amy_href, "", "").await;
    assert_eq!(st, 204);
    let (_, after) = dav(&s, "bob@example.test", "REPORT", "/dav/calendars/bob@example.test/inbox/", "application/xml", inbox).await;
    assert_eq!(before.matches("<D:response>").count(), after.matches("<D:response>").count());

    // A client that schedules itself (SCHEDULE-AGENT=CLIENT) sends nothing.
    let quiet = ev("", "20261205T100000Z", "").replace("ATTENDEE;PARTSTAT=NEEDS-ACTION;RSVP=TRUE:", "ATTENDEE;SCHEDULE-AGENT=CLIENT;PARTSTAT=NEEDS-ACTION:").replace("ORGANIZER;CN=Bob:", "ORGANIZER;SCHEDULE-AGENT=CLIENT;CN=Bob:").replace("meet-1", "meet-2");
    dav(&s, "bob@example.test", "PUT", "/dav/calendars/bob@example.test/default/meet-2.ics", "text/calendar", &quiet).await;
    let (st, _) = dav(&s, "amy@example.test", "GET", "/dav/calendars/amy@example.test/default/meet-2.ics", "", "").await;
    assert_eq!(st, 404);

    // JMAP: sendSchedulingMessages has the server invite (sync/jscal.rs `save_event_scheduled`).
    let (bob, _) = Jmap::new(&s, "bob@example.test").await;
    let cal = bob.one("Calendar/get", serde_json::json!({"ids": null})).await["list"][0]["id"].as_str().unwrap().to_string();
    let e = serde_json::json!({"@type": "Event", "uid": "jmap-meet", "title": "Sync", "start": "2026-12-09T10:00:00", "timeZone": "Etc/UTC", "duration": "PT30M",
        "calendarIds": {&cal: true},
        "participants": {"o": {"@type": "Participant", "sendTo": {"imip": "mailto:bob@example.test"}, "roles": {"owner": true, "attendee": true}, "scheduleAgent": "server"},
                         "a": {"@type": "Participant", "sendTo": {"imip": "mailto:amy@example.test"}, "roles": {"attendee": true}, "participationStatus": "needs-action", "scheduleAgent": "server"}}});
    let r = bob.one("CalendarEvent/set", serde_json::json!({"create": {"e": e}, "sendSchedulingMessages": true})).await;
    assert!(r["created"]["e"]["id"].is_string(), "{r}");
    let (_, body) = dav(&s, "amy@example.test", "REPORT", "/dav/calendars/amy@example.test/default/", "application/xml", inbox).await;
    assert!(body.contains("UID:jmap-meet"), "{body}");
}

// ------------------------------------------------------------ Cloudflare Email Service

#[tokio::test]
async fn cloudflare_email_worker_delivers_inbound_mail() {
    let s = server().await;
    let c = reqwest::Client::new();
    let url = format!("http://{}/api/inbound/v1/cloudflare", s.web);
    let msg = "Authentication-Results: mx.cloudflare.net; dkim=pass header.d=elsewhere.test; spf=pass smtp.mailfrom=elsewhere.test; dmarc=pass\r\nFrom: Cy <cy@elsewhere.test>\r\nTo: bob@example.test\r\nSubject: Via Cloudflare\r\nMessage-ID: <cf-1@elsewhere.test>\r\n\r\nHello\r\n";
    let post = |secret: &str, to: &str, body: &str| {
        let ts = picacho_server::time::Utc::now().timestamp().to_string();
        c.post(&url)
            .header("content-type", "message/rfc822")
            .header("x-picacho-timestamp", &ts)
            .header("x-picacho-signature", picacho_server::cloudflare::signature(secret, &ts, body.as_bytes()))
            .header("x-picacho-from", "cy@elsewhere.test")
            .header("x-picacho-to", to)
            .body(body.to_string())
            .send()
    };
    // Off until set up.
    assert_eq!(post("whatever-secret-123", "bob@example.test", msg).await.unwrap().status(), 404);
    // As the console sets it up.
    let mut a = s.state.db.account_by_email("bob@example.test").await.unwrap().unwrap();
    a.role = "admin".into();
    s.state.db.update_account(&a).await.unwrap();
    let (token, h, p) = picacho_server::auth::generate_token();
    s.state.db.create_token(a.id, "admin", &h, &p, "admin", None).await.unwrap();
    let r: serde_json::Value = c.post(format!("http://{}/api/admin/cloudflare/worker", s.web)).bearer_auth(&token).send().await.unwrap().json().await.unwrap();
    let secret = r["secret"].as_str().unwrap_or_else(|| panic!("{r}")).to_string();
    assert!(r["worker"].as_str().unwrap().contains("/api/inbound/v1/cloudflare"));
    assert_ne!(r["settings"]["relay"]["cloudflare_inbound"]["secret"], secret, "shown once, then redacted");

    // Signed: delivered, with a Received line and Cloudflare's results kept.
    let r = post(&secret, "bob@example.test", msg).await.unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.json::<serde_json::Value>().await.unwrap()["action"], "accept");
    assert_eq!(inbox_count(&s, "bob@example.test").await, 1);
    // A sender's BIMI-Location and BIMI-Indicator don't reach the mailbox.
    let with_bimi = msg.replace("Subject: Via Cloudflare", "BIMI-Location: v=BIMI1; l=https://elsewhere.test/fake.svg\r\nBIMI-Indicator: PHN2Zy8+\r\nSubject: Via Cloudflare").replace("cf-1@", "cf-b@");
    assert_eq!(post(&secret, "bob@example.test", &with_bimi).await.unwrap().status(), 200);
    let bob = s.state.db.account_by_email("bob@example.test").await.unwrap().unwrap();
    let mb = s.state.db.mailbox(bob.id, "INBOX").await.unwrap().unwrap();
    let rows = s.state.db.messages_by_uids(mb.id, 1, 1_000_000).await.unwrap();
    let stored = String::from_utf8_lossy(&s.state.blobs.get(&rows.last().unwrap().blob).await.unwrap()).into_owned();
    assert!(stored.contains("Message-ID: <cf-b@") && !stored.contains("BIMI-Location") && !stored.contains("BIMI-Indicator"), "{stored}");
    assert_eq!(inbox_count(&s, "bob@example.test").await, 2);
    // Wrong secret, stale or tampered: refused, nothing delivered.
    assert_eq!(post("not-the-secret-at-all", "bob@example.test", msg).await.unwrap().status(), 401);
    let ts = (picacho_server::time::Utc::now().timestamp() - 3600).to_string();
    let r = c.post(&url).header("x-picacho-timestamp", &ts).header("x-picacho-signature", picacho_server::cloudflare::signature(&secret, &ts, msg.as_bytes()))
        .header("x-picacho-from", "cy@elsewhere.test").header("x-picacho-to", "bob@example.test").body(msg).send().await.unwrap();
    assert_eq!(r.status(), 401);
    // Unknown here: the Worker rejects it at Cloudflare. Other domains too (no open relay).
    for to in ["nobody@example.test", "someone@elsewhere.test"] {
        let r = post(&secret, to, msg).await.unwrap();
        assert_eq!(r.status(), 200);
        assert_eq!(r.json::<serde_json::Value>().await.unwrap()["action"], "reject", "{to}");
    }
    assert_eq!(inbox_count(&s, "bob@example.test").await, 2);
    // A DMARC failure Cloudflare reports goes to Junk (when quarantining).
    let mut set = (*s.state.settings()).clone();
    set.security.quarantine_to_junk = true;
    s.state.save_settings(set).await.unwrap();
    let failing = msg.replace("dmarc=pass", "dmarc=fail").replace("cf-1@", "cf-2@");
    assert_eq!(post(&secret, "bob@example.test", &failing).await.unwrap().status(), 200);
    assert_eq!(inbox_count(&s, "bob@example.test").await, 2, "not in the inbox");
}

#[test]
fn cloudflare_transport_settings() {
    use picacho_server::settings::{LiveSettings, Transport, TransportKind};
    let mut s = LiveSettings::default();
    s.delivery.transports.push(Transport { id: "cf".into(), name: "Cloudflare".into(), kind: TransportKind::Cloudflare, ..Default::default() });
    assert!(s.validate().unwrap_err().contains("API token"));
    s.delivery.transports[0].password = Some("token".into());
    assert!(s.validate().is_ok());
    let json = serde_json::to_value(&s.delivery.transports[0]).unwrap();
    assert_eq!(json["kind"], "cloudflare");
    assert_eq!(s.redacted().delivery.transports[0].password.as_deref(), Some(picacho_server::settings::REDACTED));
}

// ------------------------------------------------------------ POP3

struct Pop {
    r: BufReader<tokio::net::tcp::OwnedReadHalf>,
    w: tokio::net::tcp::OwnedWriteHalf,
}

impl Pop {
    async fn connect(addr: SocketAddr) -> Self {
        let (r, w) = TcpStream::connect(addr).await.unwrap().into_split();
        let mut p = Pop { r: BufReader::new(r), w };
        assert!(p.line().await.starts_with("+OK"));
        p
    }
    async fn line(&mut self) -> String {
        let mut l = String::new();
        self.r.read_line(&mut l).await.unwrap();
        l
    }
    async fn cmd(&mut self, c: &str) -> String {
        self.w.write_all(format!("{c}\r\n").as_bytes()).await.unwrap();
        self.line().await
    }
    /// A multi-line reply's body, un-stuffed.
    async fn multi(&mut self, c: &str) -> (String, String) {
        let status = self.cmd(c).await;
        assert!(status.starts_with("+OK"), "{c}: {status}");
        let mut body = String::new();
        loop {
            let l = self.line().await;
            if l == ".\r\n" {
                return (status, body);
            }
            body.push_str(l.strip_prefix('.').filter(|_| l.starts_with("..")).unwrap_or(&l));
        }
    }
}

#[tokio::test]
async fn pop3_download_and_delete() {
    let s = server().await;
    let mut c = Imap::login(s.imap, "bob@example.test").await;
    for (i, body) in ["First", ".dotted line\r\nend"].iter().enumerate() {
        assert!(tagged_ok(&c.append("APPEND INBOX", &msg(&format!("p{i}"), body)).await));
    }
    let mut p = Pop::connect(s.pop3).await;
    let (_, capa) = p.multi("CAPA").await;
    for cap in ["UIDL", "TOP", "USER", "SASL PLAIN XOAUTH2 OAUTHBEARER", "RESP-CODES"] {
        assert!(capa.contains(cap), "{capa}");
    }
    assert!(p.cmd("STAT").await.starts_with("-ERR"), "not before signing in");
    assert!(p.cmd("USER bob@example.test").await.starts_with("+OK"));
    assert!(p.cmd("PASS wrong").await.starts_with("-ERR [AUTH]"));
    assert!(p.cmd("USER bob@example.test").await.starts_with("+OK"));
    assert!(p.cmd("PASS Correct-Horse-9").await.starts_with("+OK 2 messages"));
    let stat = p.cmd("STAT").await;
    assert!(stat.starts_with("+OK 2 "), "{stat}");
    let (_, uidl) = p.multi("UIDL").await;
    let ids: Vec<&str> = uidl.lines().map(|l| l.split(' ').nth(1).unwrap()).collect();
    assert_eq!(ids.len(), 2);
    assert!(ids.iter().all(|i| (1..=70).contains(&i.len()) && i.bytes().all(|b| (0x21..=0x7e).contains(&b))), "{uidl}");
    assert_ne!(ids[0], ids[1]);
    let (_, list) = p.multi("LIST").await;
    assert_eq!(list.lines().count(), 2);
    let (st, m) = p.multi("RETR 2").await;
    assert!(st.contains("octets"));
    assert!(m.contains("\r\n.dotted line\r\nend"), "dot-stuffing undone: {m:?}");
    let (_, top) = p.multi("TOP 2 0").await;
    assert!(top.contains("Subject: p1") && !top.contains("dotted"), "{top}");
    assert!(p.cmd("RETR 9").await.starts_with("-ERR"));
    // DELE then a dropped connection: nothing removed.
    assert!(p.cmd("DELE 1").await.starts_with("+OK"));
    assert!(p.cmd("RETR 1").await.starts_with("-ERR"), "deleted in this session");
    drop(p);
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert_eq!(inbox_count(&s, "bob@example.test").await, 2);

    // AUTH PLAIN, DELE, RSET, DELE again, QUIT: removed once QUIT confirms.
    use base64::Engine;
    let mut p = Pop::connect(s.pop3).await;
    let t = base64::engine::general_purpose::STANDARD.encode("\0bob@example.test\0Correct-Horse-9");
    assert!(p.cmd(&format!("AUTH PLAIN {t}")).await.starts_with("+OK"));
    let (_, again) = p.multi("UIDL").await;
    assert_eq!(again, uidl, "identities stay the same across sessions");
    assert!(p.cmd("DELE 1").await.starts_with("+OK"));
    assert!(p.cmd("RSET").await.starts_with("+OK"));
    assert!(p.cmd("STAT").await.starts_with("+OK 2 "));
    assert!(p.cmd("DELE 1").await.starts_with("+OK"));
    assert!(p.cmd("QUIT").await.starts_with("+OK"));
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert_eq!(inbox_count(&s, "bob@example.test").await, 1);

    // Account passwords off for apps: refused with the AUTH response code.
    let mut set = (*s.state.settings()).clone();
    set.auth.mail_password_login = false;
    s.state.save_settings(set).await.unwrap();
    let mut p = Pop::connect(s.pop3).await;
    p.cmd("USER bob@example.test").await;
    assert!(p.cmd("PASS Correct-Horse-9").await.starts_with("-ERR [AUTH]"));
}

// ------------------------------------------------------------ IMAP4rev2, UTF-8, UIDONLY, PARTIAL, NOTIFY

#[tokio::test]
async fn imap4rev2_utf8_and_uidonly() {
    let s = server().await;
    let mut c = Imap::login(s.imap, "bob@example.test").await;
    let caps = c.cmd("CAPABILITY").await;
    for cap in ["IMAP4rev2", "UTF8=ACCEPT", "UIDONLY", "PARTIAL", "NOTIFY", "URLAUTH"] {
        assert!(caps.contains(cap), "{cap}: {caps}");
    }
    for i in 1..=3 {
        assert!(tagged_ok(&c.append("APPEND INBOX", &msg(&format!("r{i}"), "x")).await));
    }
    // rev1 sessions are unchanged: RECENT, plain SEARCH.
    let r = c.cmd("SELECT INBOX").await;
    assert!(r.contains(" RECENT"), "{r}");
    assert!(c.cmd("UID SEARCH ALL").await.contains("* SEARCH 1 2 3"));

    let mut c = Imap::login(s.imap, "bob@example.test").await;
    let r = c.cmd("ENABLE IMAP4rev2 UIDONLY").await;
    assert!(r.contains("* ENABLED IMAP4rev2 UIDONLY"), "{r}");
    // UTF-8 mailbox names, stored as modified UTF-7 for older clients.
    assert!(tagged_ok(&c.cmd("CREATE \"Entwürfe\"").await));
    let r = c.cmd("LIST \"\" \"*\"").await;
    assert!(r.contains("\"Entwürfe\""), "{r}");
    let r = c.cmd("SELECT INBOX").await;
    assert!(!r.contains("RECENT") && r.contains("* LIST () \"/\" \"INBOX\""), "rev2 SELECT: {r}");
    // SEARCH answers as ESEARCH.
    let r = c.cmd("UID SEARCH ALL").await;
    assert!(r.contains("* ESEARCH (TAG") && r.contains("ALL 1:3"), "{r}");
    // UIDONLY: sequence numbers refused, replies as UIDFETCH.
    assert!(c.cmd("FETCH 1 FLAGS").await.contains("UIDREQUIRED"));
    let r = c.cmd("UID FETCH 2 (FLAGS)").await;
    assert!(r.contains("* 2 UIDFETCH (FLAGS ())") && !r.contains("UID 2"), "{r}");
    let r = c.cmd("UID STORE 3 +FLAGS (\\Seen)").await;
    assert!(r.contains("* 3 UIDFETCH (FLAGS (\\Seen))"), "{r}");
    // Expunges are reported as VANISHED.
    c.cmd("UID STORE 1 +FLAGS.SILENT (\\Deleted)").await;
    let r = c.cmd("UID EXPUNGE 1").await;
    assert!(r.contains("* VANISHED 1") && !r.contains("EXPUNGE\r"), "{r}");

    // An older client sees the same folder in modified UTF-7.
    let mut old = Imap::login(s.imap, "bob@example.test").await;
    let r = old.cmd("LIST \"\" \"*\"").await;
    assert!(r.contains("Entw&APw-rfe"), "{r}");
    assert!(tagged_ok(&old.cmd("SELECT \"Entw&APw-rfe\"").await));
}

#[tokio::test]
async fn imap_partial_and_notify() {
    let s = server().await;
    let mut c = Imap::login(s.imap, "bob@example.test").await;
    c.cmd("CREATE Lists").await;
    for i in 1..=10 {
        c.append("APPEND INBOX", &msg(&format!("n{i}"), "x")).await;
    }
    c.cmd("SELECT INBOX").await;
    // PARTIAL: the newest three of ten, with the count.
    let r = c.cmd("UID SEARCH RETURN (COUNT PARTIAL -1:-3) ALL").await;
    assert!(r.contains("PARTIAL (-1:-3 8:10)") && r.contains("COUNT 10"), "{r}");
    let r = c.cmd("UID SEARCH RETURN (PARTIAL 1:2) ALL").await;
    assert!(r.contains("PARTIAL (1:2 1:2)"), "{r}");
    assert!(c.cmd("UID SEARCH RETURN (PARTIAL 0:2) ALL").await.contains("BAD"));

    // NOTIFY: other mailboxes' changes arrive as STATUS, here during IDLE.
    let r = c.cmd("NOTIFY SET STATUS (SELECTED (MessageNew MessageExpunge FlagChange)) (PERSONAL (MessageNew MessageExpunge FlagChange))").await;
    assert!(tagged_ok(&r) && r.contains("* STATUS \"Lists\""), "initial STATUS: {r}");
    assert!(c.cmd("NOTIFY SET (PERSONAL (Bogus))").await.contains("BADEVENT"));
    // RFC 5465 3.1: HIGHESTMODSEQ with flag changes, though CONDSTORE isn't on.
    assert!(r.contains("HIGHESTMODSEQ"), "{r}");
    let r = c.cmd("NOTIFY SET STATUS (PERSONAL (MessageNew MessageExpunge))").await;
    assert!(r.contains("* STATUS \"Lists\"") && !r.contains("HIGHESTMODSEQ"), "{r}");
    c.cmd("NOTIFY SET (SELECTED (MessageNew)) (PERSONAL (MessageNew MessageExpunge FlagChange))").await;
    let mut other = Imap::login(s.imap, "bob@example.test").await;
    c.w.write_all(b"i1 IDLE\r\n").await.unwrap();
    let mut l = String::new();
    c.r.read_line(&mut l).await.unwrap();
    assert!(l.starts_with('+'), "{l}");
    other.append("APPEND Lists", &msg("list-mail", "x")).await;
    let mut heard = String::new();
    loop {
        let mut l = String::new();
        tokio::time::timeout(std::time::Duration::from_secs(5), c.r.read_line(&mut l)).await.expect("STATUS during IDLE").unwrap();
        heard.push_str(&l);
        if l.starts_with("* STATUS") {
            break;
        }
    }
    assert!(heard.contains("* STATUS \"Lists\" (MESSAGES 1"), "{heard}");
    c.w.write_all(b"DONE\r\n").await.unwrap();
    let mut l = String::new();
    c.r.read_line(&mut l).await.unwrap();
    assert!(l.starts_with("i1 OK"), "{l}");
    assert!(tagged_ok(&c.cmd("NOTIFY NONE").await));
}

// ------------------------------------------------------------ URLAUTH and BURL

/// RFC 6851 3.3: moved to where it is, a message gets a new UID, as COPY
/// and EXPUNGE would give it.
#[tokio::test]
async fn imap_move_within_a_mailbox_and_unreadable_commands() {
    let s = server().await;
    let mut c = Imap::login(s.imap, "bob@example.test").await;
    c.cmd("CREATE Lists").await;
    for i in 1..=2 {
        c.append("APPEND Lists", &msg(&format!("m{i}"), "x")).await;
    }
    c.cmd("SELECT Lists").await;
    let id = |r: &str| r.split("EMAILID (").nth(1).unwrap().split(')').next().unwrap().to_string();
    let before = id(&c.cmd("UID FETCH 1 (EMAILID)").await);
    let r = c.cmd("MOVE 1 Lists").await;
    assert!(tagged_ok(&r) && r.contains(" 1 3] Moved") && r.contains("* 1 EXPUNGE") && r.contains("* 2 EXISTS"), "{r}");
    let r = c.cmd("FETCH 1:* (UID EMAILID)").await;
    assert!(r.contains("* 1 FETCH (UID 2 ") && r.contains("* 2 FETCH (UID 3 ") && r.contains(&before), "{r}");

    // A command that can't be read is answered by its tag, or the client waits for it.
    let r = c.cmd("[x] 100").await;
    assert!(!tagged_ok(&r) && r.contains(" BAD ") && !r.contains("* BAD"), "{r}");
    assert!(tagged_ok(&c.cmd("NOOP").await));
}

#[tokio::test]
async fn urlauth_and_burl_send_from_the_mailbox() {
    let s = server().await;
    let mut c = Imap::login(s.imap, "bob@example.test").await;
    let body = bob_msg("by-reference", "A large attachment, sent once");
    assert!(tagged_ok(&c.append("APPEND Sent", &body).await));
    let r = c.cmd("SELECT Sent").await;
    let validity: String = r.split("UIDVALIDITY ").nth(1).unwrap().split(']').next().unwrap().to_string();
    // What the Picacho app asks for (manage/connection.rs `submit_url`).
    let url = format!("imap://bob%40example.test@mx.example.test/Sent;UIDVALIDITY={validity}/;UID=1;urlauth=submit+bob%40example.test");
    let r = c.cmd(&format!("GENURLAUTH \"{url}\" INTERNAL")).await;
    assert!(tagged_ok(&r), "{r}");
    let authorized = r.lines().find(|l| l.starts_with("* GENURLAUTH")).unwrap().split('"').nth(1).unwrap().to_string();
    assert!(authorized.starts_with(&url) && authorized.contains(":internal:"), "{authorized}");
    // Only the submission server may fetch a submit+ URL, not even its owner.
    let r = c.cmd(&format!("URLFETCH \"{authorized}\"")).await;
    assert!(r.contains(" NIL"), "{r}");
    let user_url = format!("imap://bob%40example.test@mx.example.test/Sent;UIDVALIDITY={validity}/;UID=1;urlauth=user+bob%40example.test");
    let r = c.cmd(&format!("GENURLAUTH \"{user_url}\" INTERNAL")).await;
    let user_auth = r.lines().find(|l| l.starts_with("* GENURLAUTH")).unwrap().split('"').nth(1).unwrap().to_string();
    let r = c.cmd(&format!("URLFETCH \"{user_auth}\"")).await;
    assert!(r.contains("A large attachment, sent once"), "{r}");
    // Someone else can't authorize Bob's URLs.
    let mut amy = Imap::login(s.imap, "amy@example.test").await;
    assert!(amy.cmd(&format!("GENURLAUTH \"{url}\" INTERNAL")).await.contains("NO [BADURL]"));

    // BURL on submission: the message comes from the mailbox.
    let mut sm = Smtp::connect(s.submission).await;
    sm.cmd("EHLO client.test").await;
    sm.login("bob@example.test").await;
    let ehlo = sm.cmd("EHLO client.test").await;
    assert!(ehlo.contains("BURL imap") && ehlo.contains("BINARYMIME"), "{ehlo}");
    assert!(sm.cmd("MAIL FROM:<bob@example.test>").await.starts_with("250"));
    assert!(sm.cmd("RCPT TO:<amy@example.test>").await.starts_with("250"));
    // A different last character (a token already ending in 0 must not
    // stay the same).
    let last = if authorized.ends_with('0') { '1' } else { '0' };
    let tampered = format!("{}{last}", &authorized[..authorized.len() - 1]);
    assert!(sm.cmd(&format!("BURL {tampered} LAST")).await.starts_with("554"), "a changed token is refused");
    let r = sm.cmd(&format!("BURL {authorized} LAST")).await;
    assert!(r.starts_with("250"), "{r}");
    assert_eq!(inbox_count(&s, "amy@example.test").await, 1);
    // RESETKEY: every URL issued before stops working.
    assert!(tagged_ok(&c.cmd("RESETKEY").await));
    assert!(sm.cmd("MAIL FROM:<bob@example.test>").await.starts_with("250"));
    assert!(sm.cmd("RCPT TO:<amy@example.test>").await.starts_with("250"));
    assert!(sm.cmd(&format!("BURL {authorized} LAST")).await.starts_with("554"));
}

// ------------------------------------------------------------ JMAP queryChanges and WebSocket

#[tokio::test]
async fn jmap_query_changes_and_websocket_push() {
    use serde_json::json;
    let s = server().await;
    let (bob, session) = Jmap::new(&s, "bob@example.test").await;
    assert_eq!(session["capabilities"]["urn:ietf:params:jmap:websocket"]["supportsPush"], true);
    let inbox = bob.mailbox("inbox").await;
    for i in 1..=3 {
        bob.import("inbox", &msg(&format!("q{i}"), "x"), json!({})).await;
    }
    let filter = json!({"inMailbox": inbox});
    let sort = json!([{"property": "receivedAt", "isAscending": false}]);
    let q = bob.one("Email/query", json!({"filter": filter, "sort": sort})).await;
    assert_eq!(q["canCalculateChanges"], true);
    let state = q["queryState"].as_str().unwrap().to_string();
    let first = q["ids"][2].as_str().unwrap().to_string();
    // One message leaves the mailbox, another arrives.
    let archive = bob.mailbox("archive").await;
    bob.one("Email/set", json!({"update": {&first: {"mailboxIds": {archive: true}}}})).await;
    let (new_id, _) = bob.import("inbox", &msg("q4", "x"), json!({})).await;
    let ch = bob.one("Email/queryChanges", json!({"filter": filter, "sort": sort, "sinceQueryState": state, "calculateTotal": true})).await;
    assert!(ch["removed"].as_array().unwrap().contains(&json!(first)), "{ch}");
    assert!(ch["added"].as_array().unwrap().iter().any(|a| a["id"] == json!(new_id)), "{ch}");
    assert_eq!(ch["total"], 3);

    // WebSocket: a Request over the socket, then pushed StateChanges.
    let url = session["capabilities"]["urn:ietf:params:jmap:websocket"]["url"].as_str().unwrap().replace("ws://", "");
    let (host, path) = url.split_once('/').unwrap();
    let tcp = TcpStream::connect(host).await.unwrap();
    use base64::Engine;
    let auth = base64::engine::general_purpose::STANDARD.encode("bob@example.test:Correct-Horse-9");
    let req = format!("GET /{path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: jmap\r\nAuthorization: Basic {auth}\r\n\r\n");
    let (r, mut w) = tcp.into_split();
    let mut r = BufReader::new(r);
    w.write_all(req.as_bytes()).await.unwrap();
    let mut head = String::new();
    loop {
        let mut l = String::new();
        r.read_line(&mut l).await.unwrap();
        head.push_str(&l);
        if l == "\r\n" {
            break;
        }
    }
    assert!(head.starts_with("HTTP/1.1 101") && head.to_ascii_lowercase().contains("sec-websocket-protocol: jmap"), "{head}");
    // Minimal client frames (masked text) and server frames (unmasked).
    async fn send(w: &mut tokio::net::tcp::OwnedWriteHalf, text: &str) {
        let b = text.as_bytes();
        let mut f = vec![0x81u8];
        if b.len() < 126 {
            f.push(0x80 | b.len() as u8);
        } else {
            f.push(0x80 | 126);
            f.extend_from_slice(&(b.len() as u16).to_be_bytes());
        }
        let mask = [1u8, 2, 3, 4];
        f.extend_from_slice(&mask);
        f.extend(b.iter().enumerate().map(|(i, c)| c ^ mask[i % 4]));
        w.write_all(&f).await.unwrap();
    }
    async fn recv(r: &mut BufReader<tokio::net::tcp::OwnedReadHalf>) -> serde_json::Value {
        use tokio::io::AsyncReadExt;
        loop {
            let mut h = [0u8; 2];
            tokio::time::timeout(std::time::Duration::from_secs(5), r.read_exact(&mut h)).await.expect("frame").unwrap();
            let mut len = (h[1] & 0x7f) as usize;
            if len == 126 {
                let mut l = [0u8; 2];
                r.read_exact(&mut l).await.unwrap();
                len = u16::from_be_bytes(l) as usize;
            } else if len == 127 {
                let mut l = [0u8; 8];
                r.read_exact(&mut l).await.unwrap();
                len = u64::from_be_bytes(l) as usize;
            }
            let mut body = vec![0u8; len];
            r.read_exact(&mut body).await.unwrap();
            if h[0] & 0x0f == 1 {
                return serde_json::from_slice(&body).unwrap();
            }
        }
    }
    send(&mut w, &json!({"@type": "Request", "id": "r1", "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
        "methodCalls": [["Mailbox/get", {"accountId": bob.account, "properties": ["role"]}, "0"]]}).to_string()).await;
    let resp = recv(&mut r).await;
    assert_eq!((resp["@type"].clone(), resp["requestId"].clone()), (json!("Response"), json!("r1")), "{resp}");
    assert!(resp["methodResponses"][0][1]["list"].as_array().unwrap().len() >= 5);
    send(&mut w, &json!({"@type": "WebSocketPushEnable", "dataTypes": ["Email", "Mailbox"]}).to_string()).await;
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    bob.import("inbox", &msg("pushed", "x"), json!({})).await;
    let push = recv(&mut r).await;
    assert_eq!(push["@type"], "StateChange", "{push}");
    assert!(push["changed"][&bob.account]["Email"].is_string(), "{push}");

    // Only the types asked for are pushed (RFC 8887 4.3.5 dataTypes): a
    // calendar change isn't, until every type is asked for (null).
    send(&mut w, &json!({"@type": "WebSocketPushEnable", "dataTypes": null}).to_string()).await;
    // Amy shares a calendar with Bob and adds to it: Bob hears of it under
    // her account (shared accounts are looked at every few seconds).
    let (amy, _) = Jmap::new(&s, "amy@example.test").await;
    let pb = format!("P{}", s.state.db.account_by_email("bob@example.test").await.unwrap().unwrap().id);
    let made = amy.one("Calendar/set", json!({"create": {"t": {"name": "Team", "shareWith": {&pb: {"mayReadFreeBusy": true, "mayReadItems": true}}}}})).await;
    let team = made["created"]["t"]["id"].as_str().unwrap_or_else(|| panic!("{made}")).to_string();
    amy.one("CalendarEvent/set", json!({"create": {"e": {"@type": "Event", "title": "Standup", "start": "2026-12-03T09:00:00", "duration": "PT15M", "calendarIds": {&team: true}}}})).await;
    let mut resume = None;
    for _ in 0..4 {
        let push = recv(&mut r).await;
        if push["changed"][&amy.account]["CalendarEvent"].is_string() {
            resume = push["pushState"].as_str().map(str::to_owned);
            break;
        }
    }
    let resume = resume.expect("no StateChange for Amy's shared account");
    assert!(resume.contains('~'), "the pushState covers the shared account: {resume}");

    // Coming back with that pushState: what moved in Amy's account
    // meanwhile is told at once (RFC 8887 4.3.5).
    send(&mut w, &json!({"@type": "WebSocketPushDisable"}).to_string()).await;
    drop((r, w));
    amy.one("CalendarEvent/set", json!({"create": {"e": {"@type": "Event", "title": "Retro", "start": "2026-12-04T09:00:00", "duration": "PT30M", "calendarIds": {&team: true}}}})).await;
    let tcp = TcpStream::connect(host).await.unwrap();
    let (r2, mut w) = tcp.into_split();
    let mut r = BufReader::new(r2);
    w.write_all(req.as_bytes()).await.unwrap();
    loop {
        let mut l = String::new();
        r.read_line(&mut l).await.unwrap();
        if l == "\r\n" {
            break;
        }
    }
    send(&mut w, &json!({"@type": "WebSocketPushEnable", "pushState": resume}).to_string()).await;
    let push = recv(&mut r).await;
    assert!(push["changed"][&amy.account]["CalendarEvent"].is_string(), "{push}");
}

trait Io: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> Io for T {}

/// A connection to `addr`, over TLS (offering `alpn`) where asked.
async fn web_io(addr: SocketAddr, tls: bool, alpn: &[u8]) -> Box<dyn Io> {
    let tcp = TcpStream::connect(addr).await.unwrap();
    if !tls {
        return Box::new(tcp);
    }
    let mut cfg = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(std::sync::Arc::new(picacho_server::outbound::dane::AnyCert::default()))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![alpn.to_vec()];
    let name = rustls::pki_types::ServerName::try_from("mx.example.test").unwrap();
    let s = tokio_rustls::TlsConnector::from(std::sync::Arc::new(cfg)).connect(name, tcp).await.unwrap();
    assert_eq!(s.get_ref().1.alpn_protocol(), Some(alpn));
    Box::new(s)
}

type H2 = hyper::client::conn::http2::SendRequest<axum::body::Body>;

/// An HTTP/2 connection whose SETTINGS have come.
async fn h2(addr: SocketAddr, tls: bool) -> H2 {
    let io = hyper_util::rt::TokioIo::new(web_io(addr, tls, b"h2").await);
    let (mut send, conn) = hyper::client::conn::http2::handshake(hyper_util::rt::TokioExecutor::new(), io).await.unwrap();
    tokio::spawn(conn);
    let r = axum::http::Request::get(format!("http://{addr}/healthz")).body(axum::body::Body::empty()).unwrap();
    send.send_request(r).await.unwrap();
    send
}

fn bob_basic() -> String {
    use base64::Engine;
    format!("Basic {}", base64::engine::general_purpose::STANDARD.encode("bob@example.test:Correct-Horse-9"))
}

/// Extended CONNECT (RFC 8441), as the app sends it.
async fn connect(h2: &mut H2, addr: SocketAddr, path: &str, protocol: &'static str, headers: &[(&str, &str)]) -> axum::http::Response<hyper::body::Incoming> {
    let mut r = axum::http::Request::builder().method("CONNECT").uri(format!("http://{addr}{path}")).header("sec-websocket-version", "13").header("sec-websocket-protocol", "jmap");
    for (k, v) in headers {
        r = r.header(*k, *v);
    }
    let mut r = r.body(axum::body::Body::empty()).unwrap();
    r.extensions_mut().insert(hyper::ext::Protocol::from_static(protocol));
    h2.send_request(r).await.unwrap()
}

/// What the app offers.
const APP_OFFER: &str = "permessage-deflate; client_no_context_takeover; server_no_context_takeover";
const SMALL_OFFER: &str = "permessage-deflate; client_no_context_takeover; server_no_context_takeover; server_max_window_bits=10";

struct Ws {
    io: Box<dyn Io>,
    deflate: bool,
}

impl Ws {
    async fn over_h1(addr: SocketAddr, tls: bool, offer: Option<&str>) -> Ws {
        let mut io = web_io(addr, tls, b"http/1.1").await;
        let offer = offer.map(|o| format!("Sec-WebSocket-Extensions: {o}\r\n")).unwrap_or_default();
        let auth = bob_basic();
        io.write_all(format!("GET /jmap/ws HTTP/1.1\r\nHost: {addr}\r\nUpgrade: websocket\r\nConnection: keep-alive, Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: jmap\r\n{offer}Authorization: {auth}\r\n\r\n").as_bytes()).await.unwrap();
        let head = http_head(&mut io).await;
        assert!(head.starts_with("http/1.1 101") && head.contains("sec-websocket-accept: s3pplmbitxaq9kygzzhzrbk+xoo=") && head.contains("sec-websocket-protocol: jmap"), "{head}");
        let deflate = [APP_OFFER, SMALL_OFFER].iter().any(|o| head.contains(&format!("sec-websocket-extensions: {o}\r\n")));
        assert_eq!(deflate, head.contains("sec-websocket-extensions"), "{head}");
        Ws { io, deflate }
    }

    async fn over_h2(h2: &mut H2, addr: SocketAddr, offer: Option<&str>) -> Ws {
        let auth = bob_basic();
        let mut headers = vec![("authorization", auth.as_str())];
        headers.extend(offer.map(|o| ("sec-websocket-extensions", o)));
        let r = connect(h2, addr, "/jmap/ws", "websocket", &headers).await;
        assert_eq!(r.status(), 200);
        assert_eq!(r.headers()["sec-websocket-protocol"], "jmap");
        assert!(r.headers().get("sec-websocket-accept").is_none());
        let deflate = r.headers().get("sec-websocket-extensions").map(|v| v.to_str().unwrap().to_string());
        assert!(deflate.as_deref().is_none_or(|d| d == if offer == Some(SMALL_OFFER) { SMALL_OFFER } else { APP_OFFER }), "{deflate:?}");
        Ws { io: Box::new(hyper_util::rt::TokioIo::new(hyper::upgrade::on(r).await.unwrap())), deflate: deflate.is_some() }
    }

    async fn frame(&mut self, b0: u8, payload: &[u8]) {
        let mut f = vec![b0];
        match payload.len() {
            n if n < 126 => f.push(0x80 | n as u8),
            n if n <= 0xffff => {
                f.push(0x80 | 126);
                f.extend_from_slice(&(n as u16).to_be_bytes());
            }
            n => {
                f.push(0x80 | 127);
                f.extend_from_slice(&(n as u64).to_be_bytes());
            }
        }
        let mask = [9u8, 8, 7, 6];
        f.extend_from_slice(&mask);
        f.extend(payload.iter().enumerate().map(|(i, c)| c ^ mask[i % 4]));
        self.io.write_all(&f).await.unwrap();
        self.io.flush().await.unwrap();
    }

    /// Sends `v` in three fragments with a ping among them, compressed
    /// where that was agreed.
    async fn send(&mut self, v: &serde_json::Value) {
        let mut data = v.to_string().into_bytes();
        if self.deflate {
            data = ws_deflate(&data);
        }
        let third = data.len() / 3;
        self.frame(if self.deflate { 0x41 } else { 0x01 }, &data[..third]).await;
        self.frame(0x89, b"among").await;
        self.frame(0x00, &data[third..2 * third]).await;
        self.frame(0x80, &data[2 * third..]).await;
        assert_eq!(self.read().await, (0x8a, b"among".to_vec()), "a Pong before the answer");
    }

    /// The next frame, as it came.
    async fn read(&mut self) -> (u8, Vec<u8>) {
        use tokio::io::AsyncReadExt;
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            let b0 = self.io.read_u8().await.unwrap();
            let len = match self.io.read_u8().await.unwrap() {
                126 => self.io.read_u16().await.unwrap() as usize,
                127 => self.io.read_u64().await.unwrap() as usize,
                n => n as usize,
            };
            assert!(len < 1 << 24, "server frames aren't masked");
            let mut payload = vec![0u8; len];
            self.io.read_exact(&mut payload).await.unwrap();
            (b0, payload)
        })
        .await
        .expect("a frame")
    }

    /// The next message, and whether it came compressed.
    async fn json(&mut self) -> (serde_json::Value, bool) {
        let (b0, mut payload) = self.read().await;
        if b0 == 0xc1 {
            use std::io::Read;
            assert!(self.deflate);
            payload.extend_from_slice(&[0, 0, 0xff, 0xff]);
            let mut out = vec![];
            // Ends without a final block, which the reader calls an error.
            let _ = flate2::read::DeflateDecoder::new(&payload[..]).read_to_end(&mut out);
            payload = out;
        } else {
            assert_eq!(b0, 0x81);
        }
        (serde_json::from_slice(&payload).unwrap(), b0 == 0xc1)
    }

    /// The server's Close code, after which it ends the connection.
    async fn closed(&mut self) -> u16 {
        let (b0, payload) = self.read().await;
        assert_eq!(b0, 0x88, "{:?}", String::from_utf8_lossy(&payload));
        let mut rest = vec![];
        use tokio::io::AsyncReadExt;
        tokio::time::timeout(std::time::Duration::from_secs(5), self.io.read_to_end(&mut rest)).await.expect("closed").unwrap();
        assert!(rest.is_empty());
        u16::from_be_bytes([payload[0], payload[1]])
    }
}

fn ws_deflate(data: &[u8]) -> Vec<u8> {
    let mut z = flate2::write::DeflateEncoder::new(vec![], flate2::Compression::default());
    std::io::Write::write_all(&mut z, data).unwrap();
    std::io::Write::flush(&mut z).unwrap();
    let out = z.get_ref().clone();
    out.strip_suffix(&[0, 0, 0xff, 0xff]).unwrap().to_vec()
}

/// An HTTP/1.1 answer's head, in lower case.
async fn http_head(io: &mut Box<dyn Io>) -> String {
    use tokio::io::AsyncReadExt;
    let mut head = vec![];
    while !head.ends_with(b"\r\n\r\n") {
        head.push(tokio::time::timeout(std::time::Duration::from_secs(5), io.read_u8()).await.unwrap().unwrap());
    }
    String::from_utf8(head).unwrap().to_ascii_lowercase()
}

/// RFC 8887 over HTTP/1.1 and HTTP/2 (RFC 8441), plain and over TLS, with
/// and without permessage-deflate (RFC 7692).
#[tokio::test]
async fn jmap_websocket_over_both_http_versions_compressed_or_not() {
    use serde_json::json;
    for tls in [false, true] {
        let s = server_with(|c| c.web.tls = tls).await;
        let inbox_id = s.state.db.account_by_email("bob@example.test").await.unwrap().unwrap().id;
        let account = format!("a{inbox_id}");
        let mut conn = h2(s.web, tls).await;
        for (over_h2, offer) in [(false, None), (false, Some(APP_OFFER)), (true, None), (true, Some(APP_OFFER)), (false, Some(SMALL_OFFER)), (true, Some(SMALL_OFFER)), (true, Some("permessage-deflate; server_max_window_bits=8"))] {
            let what = format!("tls {tls}, HTTP/2 {over_h2}, {offer:?}");
            let mut ws = if over_h2 { Ws::over_h2(&mut conn, s.web, offer).await } else { Ws::over_h1(s.web, tls, offer).await };
            assert_eq!(ws.deflate, matches!(offer, Some(APP_OFFER | SMALL_OFFER)), "{what}");
            // Larger than any window or buffer on the way, both ways.
            let filler = "Mañana ".repeat(60_000);
            ws.send(&json!({"@type": "Request", "id": "r1", "using": ["urn:ietf:params:jmap:core"], "methodCalls": [["Core/echo", {"x": filler}, "0"]]})).await;
            let (r, compressed) = ws.json().await;
            assert_eq!((r["requestId"].as_str(), r["methodResponses"][0][1]["x"].as_str()), (Some("r1"), Some(filler.as_str())), "{what}");
            assert_eq!(compressed, ws.deflate, "{what}");
            // Pushed to while nothing is asked.
            ws.send(&json!({"@type": "WebSocketPushEnable", "dataTypes": ["Email"]})).await;
            ws.send(&json!({"@type": "Request", "id": "r2", "using": [], "methodCalls": []})).await;
            assert_eq!(ws.json().await.0["requestId"], "r2", "{what}");
            s.state.db.log_jmap_change(inbox_id, "Email", 1, "u").await.unwrap();
            let (push, _) = ws.json().await;
            assert!(push["@type"] == "StateChange" && push["changed"][&account]["Email"].is_string(), "{what}: {push}");
            ws.frame(0x82, b"binary").await;
            assert_eq!(ws.json().await.0["type"], "urn:ietf:params:jmap:error:notJSON", "{what}");
            ws.frame(0x88, &[&4000u16.to_be_bytes()[..], b"done"].concat()).await;
            assert_eq!(ws.closed().await, 4000, "{what}");
        }
        // Each WebSocket was a stream of one connection, which goes on.
        assert!(conn.is_ready());
        let mut ws = Ws::over_h2(&mut conn, s.web, None).await;
        s.state.shutdown.cancel();
        assert_eq!(ws.closed().await, 1001);
    }
}

#[tokio::test]
async fn jmap_websocket_refuses_bombs_and_bad_frames() {
    let s = server().await;
    let mut conn = h2(s.web, false).await;
    let bomb = ws_deflate(&vec![b' '; 200 << 20]);
    assert!(bomb.len() < 1 << 20);
    let long_header = [0x81, 0xff, 0, 0, 0, 0, 0x10, 0, 0, 0, 1, 2, 3, 4];
    for over_h2 in [false, true] {
        for (what, code) in [("bomb", 1009), ("long", 1009), ("unmasked", 1002), ("rsv", 1002), ("utf-8", 1007), ("fragmented control", 1002)] {
            let mut ws = if over_h2 { Ws::over_h2(&mut conn, s.web, Some(APP_OFFER)).await } else { Ws::over_h1(s.web, false, Some(APP_OFFER)).await };
            match what {
                "bomb" => ws.frame(0xc1, &bomb).await,
                "long" => ws.io.write_all(&long_header).await.unwrap(),
                "unmasked" => ws.io.write_all(b"\x81\x02{}").await.unwrap(),
                "rsv" => ws.frame(0xa1, b"{}").await,
                "utf-8" => ws.frame(0x81, b"\"\xff\"").await,
                _ => ws.frame(0x09, b"").await,
            }
            assert_eq!(ws.closed().await, code, "{what}, HTTP/2 {over_h2}");
        }
    }
    // Zero-access revocation ends a WebSocket that is pushed to.
    let mut ws = Ws::over_h2(&mut conn, s.web, None).await;
    ws.send(&serde_json::json!({"@type": "WebSocketPushEnable", "dataTypes": null})).await;
    let bob = s.state.db.account_by_email("bob@example.test").await.unwrap().unwrap().id;
    s.state.za_kicked.insert(bob, std::time::Instant::now());
    assert_eq!(ws.closed().await, 1008);
}

/// What isn't a WebSocket handshake, and CONNECT anywhere else.
#[tokio::test]
async fn connect_opens_only_the_jmap_websocket() {
    let s = server().await;
    let auth = bob_basic();
    let mut conn = h2(s.web, false).await;
    for path in ["/", "/index.html", "/jmap/api", "/jmap/ws/x", "/.well-known/jmap", "/dav/calendars/bob@example.test/", "/api/v1/me", "/v1/mail/labels"] {
        assert_eq!(connect(&mut conn, s.web, path, "websocket", &[("authorization", &auth)]).await.status(), 405, "{path}");
    }
    let signed = ("authorization", auth.as_str());
    assert_eq!(connect(&mut conn, s.web, "/jmap/ws", "connect-udp", &[signed]).await.status(), 501);
    assert_eq!(connect(&mut conn, s.web, "/jmap/ws", "websocket", &[]).await.status(), 401);
    assert_eq!(connect(&mut conn, s.web, "/jmap/ws", "websocket", &[signed, ("sec-websocket-extensions", "permessage-deflate; =")]).await.status(), 400);
    // Several offers in several headers: the first that can be had.
    let r = connect(&mut conn, s.web, "/jmap/ws", "websocket", &[signed, ("sec-websocket-extensions", "permessage-deflate; server_max_window_bits=8"), ("sec-websocket-extensions", "x, permessage-deflate; server_max_window_bits=15")]).await;
    assert_eq!(r.headers()["sec-websocket-extensions"], format!("{APP_OFFER}; server_max_window_bits=15"));
    let get = axum::http::Request::get(format!("http://{}/jmap/ws", s.web)).header("authorization", &auth).body(axum::body::Body::empty()).unwrap();
    assert_eq!(conn.send_request(get).await.unwrap().status(), 405);

    let good = "Host: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n";
    for (line, headers, status) in [
        ("CONNECT mx.example.test:25 HTTP/1.1", "Host: x\r\n".to_string(), "405"),
        ("GET /jmap/ws HTTP/1.1", "Host: x\r\n".into(), "400"),
        ("POST /jmap/ws HTTP/1.1", good.into(), "405"),
        ("GET /jmap/ws HTTP/1.1", good.into(), "401"),
        ("GET /jmap/ws HTTP/1.1", good.replace("13", "8"), "426"),
        ("GET /jmap/ws HTTP/1.1", good.replace("dGhlIHNhbXBsZSBub25jZQ==", "c2hvcnQ="), "400"),
    ] {
        let mut io = web_io(s.web, false, b"").await;
        io.write_all(format!("{line}\r\n{headers}\r\n").as_bytes()).await.unwrap();
        let head = http_head(&mut io).await;
        assert!(head.starts_with(&format!("http/1.1 {status}")), "{line}: {head}");
        assert!(status != "426" || head.contains("sec-websocket-version: 13"), "{head}");
    }
}

// ------------------------------------------------------------ JMAP full-body search and SearchSnippet

#[tokio::test]
async fn jmap_mailbox_subscriptions_trees_and_query_changes() {
    use serde_json::json;
    let s = server().await;
    let (bob, _) = Jmap::new(&s, "bob@example.test").await;
    let r = bob
        .one(
            "Mailbox/set",
            json!({"create": {"p": {"name": "Projects"}, "l": {"name": "Loose", "isSubscribed": false}}}),
        )
        .await;
    let id = |r: &serde_json::Value, k: &str| r["created"][k]["id"].as_str().unwrap_or_else(|| panic!("{r}")).to_string();
    let (projects, loose) = (id(&r, "p"), id(&r, "l"));
    let r = bob
        .one(
            "Mailbox/set",
            json!({"create": {"a": {"name": "Alpha", "parentId": projects}, "b": {"name": "Beta", "parentId": projects, "isSubscribed": false}}}),
        )
        .await;
    let (alpha, beta) = (id(&r, "a"), id(&r, "b"));
    let inbox = bob.mailbox("inbox").await;

    // The app's subscribed-folder query: subscribed only, as a tree.
    let filter = json!({"isSubscribed": true});
    let sort = json!([{"property": "sortOrder"}, {"property": "name"}]);
    let q = bob.one("Mailbox/query", json!({"filter": filter, "sort": sort, "sortAsTree": true})).await;
    assert_eq!(q["canCalculateChanges"], true);
    let ids: Vec<&str> = q["ids"].as_array().unwrap().iter().map(|v| v.as_str().unwrap()).collect();
    assert_eq!(ids[0], inbox, "{q}");
    let (p_at, a_at) = (ids.iter().position(|i| *i == projects).unwrap(), ids.iter().position(|i| *i == alpha).unwrap());
    assert_eq!(a_at, p_at + 1, "Alpha comes right after its parent: {q}");
    assert!(!ids.contains(&beta.as_str()) && !ids.contains(&loose.as_str()), "{q}");
    let query_state = q["queryState"].as_str().unwrap().to_string();
    let state = bob.one("Mailbox/get", json!({"ids": []})).await["state"].as_str().unwrap().to_string();

    // Subscribing is a change Mailbox/changes reports.
    let r = bob.one("Mailbox/set", json!({"update": {&beta: {"isSubscribed": true}}})).await;
    assert!(r["updated"].get(&beta).is_some(), "{r}");
    let ch = bob.one("Mailbox/changes", json!({"sinceState": state})).await;
    assert_eq!(ch["updated"], json!([beta]), "{ch}");

    // Mailbox/queryChanges without sortAsTree, as the app asks it: the
    // query state remembers the tree order.
    let ch = bob.one("Mailbox/queryChanges", json!({"filter": filter, "sort": sort, "sinceQueryState": query_state, "calculateTotal": true})).await;
    assert_eq!(ch["removed"], json!([beta]), "{ch}");
    assert_eq!(ch["added"], json!([{"id": beta, "index": a_at + 1}]), "Beta goes in after Alpha: {ch}");
    assert_eq!(ch["total"], ids.len() + 1);
    let now = bob.one("Mailbox/query", json!({"filter": filter, "sort": sort, "sortAsTree": true})).await;
    assert_eq!(now["queryState"], ch["newQueryState"]);
    assert_eq!(now["ids"].as_array().unwrap()[a_at + 1], json!(beta));
    let r = bob.call(json!([["Mailbox/queryChanges", {"accountId": bob.account, "filter": filter, "sinceQueryState": query_state, "maxChanges": 1}, "0"]])).await;
    assert_eq!(r[0][1]["type"], "tooManyChanges", "{r:?}");
    let r = bob.call(json!([["Mailbox/queryChanges", {"accountId": bob.account, "filter": filter, "sinceQueryState": "x1"}, "0"]])).await;
    assert_eq!(r[0][1]["type"], "cannotCalculateChanges", "{r:?}");
    let r = bob.call(json!([["Mailbox/query", {"accountId": bob.account, "sort": [{"property": "totalEmails"}]}, "0"]])).await;
    assert_eq!(r[0][1]["type"], "unsupportedSort", "{r:?}");

    // filterAsTree: unsubscribing Projects takes what's inside it out too.
    let state = bob.one("Mailbox/get", json!({"ids": []})).await["state"].as_str().unwrap().to_string();
    let tree_q = bob.one("Mailbox/query", json!({"filter": filter, "sort": sort, "sortAsTree": true, "filterAsTree": true})).await;
    bob.one("Mailbox/set", json!({"update": {&projects: {"isSubscribed": false}}})).await;
    let ch = bob.one("Mailbox/queryChanges", json!({"filter": filter, "sort": sort, "sinceQueryState": tree_q["queryState"]})).await;
    let removed = ch["removed"].as_array().unwrap();
    for m in [&projects, &alpha, &beta] {
        assert!(removed.contains(&json!(m)), "{m} leaves: {ch}");
    }
    assert_eq!(ch["added"], json!([]), "{ch}");

    // Renames and moves keep each mailbox's subscription, children's too.
    bob.one("Mailbox/set", json!({"update": {&alpha: {"isSubscribed": false}}})).await;
    let r = bob.one("Mailbox/set", json!({"update": {&projects: {"name": "Work"}, &loose: {"parentId": inbox}}})).await;
    assert!(r["updated"].get(&projects).is_some() && r["updated"].get(&loose).is_some(), "{r}");
    let g = bob.one("Mailbox/get", json!({"ids": [&projects, &alpha, &beta, &loose], "properties": ["isSubscribed", "parentId"]})).await;
    let sub = |m: &str| g["list"].as_array().unwrap().iter().find(|x| x["id"] == m).unwrap()["isSubscribed"].clone();
    assert_eq!(sub(&projects), false, "{g}");
    assert_eq!(sub(&alpha), false, "{g}");
    assert_eq!(sub(&beta), true, "{g}");
    assert_eq!(sub(&loose), false, "a moved mailbox that wasn't subscribed still isn't: {g}");
    let subs = s.state.db.subscriptions(s.state.db.account_by_email("bob@example.test").await.unwrap().unwrap().id).await.unwrap();
    assert!(subs.contains(&"Work/Beta".to_string()) && !subs.iter().any(|n| n.starts_with("Projects")), "{subs:?}");
    let ch = bob.one("Mailbox/changes", json!({"sinceState": state})).await;
    for m in [&projects, &alpha, &beta, &loose] {
        assert!(ch["updated"].as_array().unwrap().contains(&json!(m)), "{m}: {ch}");
    }

    // IMAP SUBSCRIBE and UNSUBSCRIBE are Mailbox changes too.
    let state = bob.one("Mailbox/get", json!({"ids": []})).await["state"].as_str().unwrap().to_string();
    let mut imap = Imap::login(s.imap, "bob@example.test").await;
    assert!(tagged_ok(&imap.cmd("SUBSCRIBE Work/Alpha").await));
    let ch = bob.one("Mailbox/changes", json!({"sinceState": state})).await;
    assert_eq!(ch["updated"], json!([alpha]), "{ch}");
    let state = ch["newState"].as_str().unwrap().to_string();
    assert!(tagged_ok(&imap.cmd("SUBSCRIBE Work/Alpha").await));
    assert!(tagged_ok(&imap.cmd("SUBSCRIBE Nowhere").await));
    let ch = bob.one("Mailbox/changes", json!({"sinceState": state})).await;
    assert_eq!(ch["updated"], json!([]), "no change when nothing changed: {ch}");
    assert!(tagged_ok(&imap.cmd("UNSUBSCRIBE Work/Alpha").await));
    let ch = bob.one("Mailbox/changes", json!({"sinceState": state})).await;
    assert_eq!(ch["updated"], json!([alpha]), "{ch}");
}

/// The edges of JMAP mailbox subscriptions: `isSubscribed` on create
/// wins over an IMAP subscription left at that name, is a boolean or
/// refused, and a destroyed mailbox takes its subscription along (a change
/// Mailbox/changes and Mailbox/queryChanges report). sortAsTree pages with
/// position, anchor and limit over the tree order.
#[tokio::test]
async fn jmap_mailbox_subscription_edges_and_paged_trees() {
    use serde_json::json;
    let s = server().await;
    let (bob, _) = Jmap::new(&s, "bob@example.test").await;
    let acc = s.state.db.account_by_email("bob@example.test").await.unwrap().unwrap().id;
    let mut imap = Imap::login(s.imap, "bob@example.test").await;
    assert!(tagged_ok(&imap.cmd("SUBSCRIBE Later").await));
    assert!(tagged_ok(&imap.cmd("SUBSCRIBE Soon").await));
    let r = bob.one("Mailbox/set", json!({"create": {"l": {"name": "Later", "isSubscribed": false}, "s": {"name": "Soon"}, "x": {"name": "Bad", "isSubscribed": "yes"}}})).await;
    let id = |k: &str| r["created"][k]["id"].as_str().unwrap_or_else(|| panic!("{r}")).to_string();
    let (later, soon) = (id("l"), id("s"));
    assert_eq!(r["notCreated"]["x"]["type"], "invalidProperties", "{r}");
    let g = bob.one("Mailbox/get", json!({"ids": [&later, &soon], "properties": ["isSubscribed"]})).await;
    let sub = |m: &str| g["list"].as_array().unwrap().iter().find(|x| x["id"] == m).unwrap()["isSubscribed"].clone();
    assert_eq!(sub(&later), false, "asked for false, though IMAP had subscribed the name: {g}");
    assert_eq!(sub(&soon), true, "{g}");
    let subs = s.state.db.subscriptions(acc).await.unwrap();
    assert!(!subs.contains(&"Later".to_string()) && subs.contains(&"Soon".to_string()) && !subs.contains(&"Bad".to_string()), "{subs:?}");
    let r = bob.one("Mailbox/set", json!({"update": {&later: {"isSubscribed": 1, "name": "Renamed"}}})).await;
    assert_eq!(r["notUpdated"][&later]["type"], "invalidProperties", "{r}");
    let g = bob.one("Mailbox/get", json!({"ids": [&later], "properties": ["name", "isSubscribed"]})).await;
    assert_eq!((g["list"][0]["name"].clone(), g["list"][0]["isSubscribed"].clone()), (json!("Later"), json!(false)), "nothing applied: {g}");

    // Destroyed: the subscription goes with it, and the query says so.
    let filter = json!({"isSubscribed": true});
    let q = bob.one("Mailbox/query", json!({"filter": filter, "sortAsTree": true})).await;
    assert!(q["ids"].as_array().unwrap().contains(&json!(soon)), "{q}");
    let state = bob.one("Mailbox/get", json!({"ids": []})).await["state"].as_str().unwrap().to_string();
    let r = bob.one("Mailbox/set", json!({"destroy": [&soon]})).await;
    assert_eq!(r["destroyed"], json!([soon]), "{r}");
    assert!(!s.state.db.subscriptions(acc).await.unwrap().contains(&"Soon".to_string()));
    let ch = bob.one("Mailbox/changes", json!({"sinceState": state})).await;
    assert_eq!(ch["destroyed"], json!([soon]), "{ch}");
    let qc = bob.one("Mailbox/queryChanges", json!({"filter": filter, "sinceQueryState": q["queryState"]})).await;
    assert_eq!(qc["removed"], json!([soon]), "{qc}");
    assert_eq!(qc["added"], json!([]), "{qc}");
    // A mailbox made again under that name starts unsubscribed when asked.
    let r = bob.one("Mailbox/set", json!({"create": {"s": {"name": "Soon", "isSubscribed": false}}})).await;
    let again = r["created"]["s"]["id"].as_str().unwrap_or_else(|| panic!("{r}")).to_string();
    assert_ne!(again, soon);
    let g = bob.one("Mailbox/get", json!({"ids": [&again], "properties": ["isSubscribed"]})).await;
    assert_eq!(g["list"][0]["isSubscribed"], false, "{g}");

    // Paging through the tree: a parent, its children, then the next.
    let r = bob.one("Mailbox/set", json!({"create": {"p": {"name": "Projects"}}})).await;
    let projects = r["created"]["p"]["id"].as_str().unwrap_or_else(|| panic!("{r}")).to_string();
    let r = bob.one("Mailbox/set", json!({"create": {"a": {"name": "Alpha", "parentId": &projects}, "b": {"name": "Beta", "parentId": &projects}}})).await;
    let (alpha, beta) = (r["created"]["a"]["id"].as_str().unwrap().to_string(), r["created"]["b"]["id"].as_str().unwrap().to_string());
    let sort = json!([{"property": "name"}]);
    let all = bob.one("Mailbox/query", json!({"sort": sort, "sortAsTree": true, "calculateTotal": true})).await;
    let ids: Vec<String> = all["ids"].as_array().unwrap().iter().map(|v| v.as_str().unwrap().to_string()).collect();
    let at = ids.iter().position(|i| *i == projects).unwrap();
    assert_eq!(&ids[at + 1..at + 3], &[alpha.clone(), beta.clone()], "{all}");
    assert_eq!(all["total"], ids.len());
    let page = bob.one("Mailbox/query", json!({"sort": sort, "sortAsTree": true, "position": at, "limit": 2})).await;
    assert_eq!(page["ids"], json!([projects, alpha]), "{page}");
    assert_eq!(page["position"], at);
    let page = bob.one("Mailbox/query", json!({"sort": sort, "sortAsTree": true, "anchor": &alpha, "anchorOffset": 0, "limit": 2})).await;
    assert_eq!(page["ids"], json!([alpha, beta]), "{page}");
    assert_eq!(page["position"], at + 1);
    assert_eq!(page["queryState"], all["queryState"]);
    let page = bob.one("Mailbox/query", json!({"sort": sort, "sortAsTree": true, "position": -1})).await;
    assert_eq!(page["ids"], json!([ids.last().unwrap()]), "{page}");
    let r = bob.call(json!([["Mailbox/query", {"accountId": bob.account, "anchor": "m999999"}, "0"]])).await;
    assert_eq!(r[0][1]["type"], "anchorNotFound", "{r:?}");
}

#[tokio::test]
async fn jmap_body_search_and_search_snippets() {
    use serde_json::json;
    let s = server().await;
    let (bob, _) = Jmap::new(&s, "bob@example.test").await;
    // The match is far past the 256-character preview.
    let filler = "Notes about the weekend and other things. ".repeat(20);
    let (hike, _) = bob.import("inbox", &msg("Hike plans", &format!("{filler}\r\nThe Trail Map is attached & <ready>.\r\n")), json!({})).await;
    let (lunch, _) = bob.import("inbox", &msg("Lunch", "Nothing about hiking."), json!({})).await;
    let (news, _) = bob.import("inbox", &msg("Trail news", "Short."), json!({})).await;
    let ids = |q: &serde_json::Value| -> Vec<String> {
        let mut v: Vec<String> = q["ids"].as_array().unwrap_or_else(|| panic!("{q}")).iter().map(|x| x.as_str().unwrap().to_string()).collect();
        v.sort();
        v
    };
    let sorted = |mut v: Vec<&String>| {
        v.sort();
        v.into_iter().cloned().collect::<Vec<_>>()
    };
    let queries = [
        (json!({"body": "trail map"}), vec![&hike]),
        (json!({"text": "TRAIL MAP"}), vec![&hike]),
        // Subject for one, body for the other.
        (json!({"text": "trail"}), vec![&hike, &news]),
        (json!({"operator": "NOT", "conditions": [{"body": "trail map"}]}), vec![&lunch, &news]),
        (json!({"operator": "OR", "conditions": [{"body": "attached"}, {"subject": "lunch"}]}), vec![&hike, &lunch]),
        (json!({"operator": "AND", "conditions": [{"subject": "hike"}, {"body": "missing words"}]}), vec![]),
        // Terms shorter than a trigram: the index scans its text instead.
        (json!({"body": "& "}), vec![&hike]),
        (json!({"body": "ik"}), vec![&lunch]),
        (json!({"text": "IK"}), vec![&hike, &lunch]),
        // Bcc and the rest of the headers count for text, not body.
        (json!({"body": "amy@example.test"}), vec![]),
        (json!({"text": "amy@example.test"}), vec![&hike, &lunch, &news]),
    ];
    for (f, want) in &queries {
        let q = bob.one("Email/query", json!({"filter": f})).await;
        assert_eq!(ids(&q), sorted(want.clone()), "{f}: {q}");
    }
    let r = bob.call(json!([["Email/query", {"accountId": bob.account, "filter": {"bodyish": "x"}}, "0"]])).await;
    assert_eq!((r[0][0].clone(), r[0][1]["type"].clone()), (json!("error"), json!("unsupportedFilter")), "{r:?}");

    // Snippets: the part of the body that matched, marked and escaped.
    let sn = bob.one("SearchSnippet/get", json!({"filter": {"text": "trail map"}, "emailIds": [&hike, &lunch, "e999999"]})).await;
    let list = sn["list"].as_array().unwrap();
    assert_eq!(list.len(), 2, "{sn}");
    assert_eq!(list[0]["emailId"], json!(hike));
    assert_eq!(list[0]["subject"], serde_json::Value::Null);
    let preview = list[0]["preview"].as_str().unwrap_or_else(|| panic!("{sn}"));
    assert!(preview.contains("The <mark>Trail Map</mark> is attached &amp; &lt;ready&gt;."), "{preview}");
    assert!(preview.len() <= 255, "{preview}");
    assert_eq!((list[1]["subject"].clone(), list[1]["preview"].clone()), (serde_json::Value::Null, serde_json::Value::Null));
    assert_eq!(sn["notFound"], json!(["e999999"]));
    let sn = bob.one("SearchSnippet/get", json!({"filter": {"operator": "AND", "conditions": [{"text": "trail"}, {"operator": "NOT", "conditions": [{"text": "short"}]}]}, "emailIds": [&news]})).await;
    assert_eq!(sn["list"][0]["subject"], json!("<mark>Trail</mark> news"), "{sn}");
    assert_eq!(sn["list"][0]["preview"], serde_json::Value::Null, "negated terms aren't marked: {sn}");
    let too_many: Vec<String> = (0..1001).map(|i| format!("e{i}")).collect();
    let r = bob.call(json!([["SearchSnippet/get", {"accountId": bob.account, "filter": {"text": "x"}, "emailIds": too_many}, "0"]])).await;
    assert_eq!(r[0][1]["type"], "requestTooLarge", "{r:?}");
    let r = bob.call(json!([["SearchSnippet/get", {"accountId": bob.account, "filter": {"text": "x"}}, "0"]])).await;
    assert_eq!(r[0][1]["type"], "invalidArguments", "{r:?}");

    // Once indexed, the index rules messages out and results stay the same.
    picacho_server::dbx::spawn_indexer(s.state.clone());
    for _ in 0..200 {
        let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM message_fts").fetch_one(&s.state.db.pool).await.unwrap();
        if n >= 3 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let acc = s.state.db.account_by_email("bob@example.test").await.unwrap().unwrap().id;
    let c = picacho_server::dbx::fts_account_candidates(&s.state.db, acc, "trail map").await.expect("index answers");
    let num = |id: &str| id[1..].parse::<i64>().unwrap();
    assert!(c.contains(&num(&hike)) && !c.contains(&num(&lunch)) && !c.contains(&num(&news)), "{c:?}");
    // Short terms are answered from the indexed text too ("ik": Hike's
    // subject, Lunch's "hiking").
    let c = picacho_server::dbx::fts_account_candidates(&s.state.db, acc, "ik").await.expect("index answers short terms");
    assert!(c.contains(&num(&hike)) && c.contains(&num(&lunch)) && !c.contains(&num(&news)), "{c:?}");
    let c = picacho_server::dbx::fts_account_candidates(&s.state.db, acc, "&").await.expect("index answers short terms");
    assert!(c.contains(&num(&hike)) && !c.contains(&num(&lunch)) && !c.contains(&num(&news)), "{c:?}");
    for (f, want) in &queries {
        let q = bob.one("Email/query", json!({"filter": f})).await;
        assert_eq!(ids(&q), sorted(want.clone()), "indexed, {f}: {q}");
    }
}

/// Email/query `body` and `text` search the decoded text of the body, as
/// IMAP SEARCH BODY does: base64 and quoted-printable (a soft line break
/// inside a word included), other charsets, HTML-only messages without
/// their markup, and the text part of multipart/alternative, but not the
/// names or contents of attachments. Results are the same once indexed.
#[tokio::test]
async fn jmap_body_search_decodes_transfer_encodings_charsets_and_html() {
    use base64::Engine;
    use serde_json::json;
    let s = server().await;
    let (bob, _) = Jmap::new(&s, "bob@example.test").await;
    let head = |subject: &str, rest: &str| format!("From: Amy <amy@example.test>\r\nTo: bob@example.test\r\nSubject: {subject}\r\nMessage-ID: <{subject}@example.test>\r\nMIME-Version: 1.0\r\n{rest}");
    let b64 = base64::engine::general_purpose::STANDARD.encode(format!("{}\r\nThe launch code is periwinkle.\r\n", "padding text ".repeat(40)));
    let wrapped: String = b64.as_bytes().chunks(76).map(|c| format!("{}\r\n", std::str::from_utf8(c).unwrap())).collect();
    let (base64_id, _) = bob.import("inbox", &head("b64", &format!("Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n{wrapped}")), json!({})).await;
    let (qp_id, _) = bob
        .import("inbox", &head("qp", "Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nMeet at the caf=C3=A9 by the aque=\r\nduct at noon.\r\n"), json!({}))
        .await;
    let (latin_id, _) = bob.import("inbox", &head("latin", "Content-Type: text/plain; charset=iso-8859-1\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nGr=FC=DFe aus K=F6ln\r\n"), json!({})).await;
    let (html_id, _) = bob
        .import("inbox", &head("html", "Content-Type: text/html; charset=utf-8\r\n\r\n<html><body><p>Quarterly <b>numbers</b> attached</p><div class=\"marmalade\"></div></body></html>\r\n"), json!({}))
        .await;
    let alt = "Content-Type: multipart/mixed; boundary=\"m\"\r\n\r\n--m\r\nContent-Type: multipart/alternative; boundary=\"a\"\r\n\r\n--a\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nPlain words: tangerine\r\n--a\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<p>Plain words: <i>tangerine</i></p>\r\n--a--\r\n--m\r\nContent-Type: application/octet-stream; name=\"pomegranate.bin\"\r\nContent-Disposition: attachment; filename=\"pomegranate.bin\"\r\nContent-Transfer-Encoding: base64\r\n\r\nc2VjcmV0IGtpd2k=\r\n--m--\r\n";
    let (alt_id, _) = bob.import("inbox", &head("alt", alt), json!({})).await;
    let ids = |q: &serde_json::Value| -> Vec<String> {
        let mut v: Vec<String> = q["ids"].as_array().unwrap_or_else(|| panic!("{q}")).iter().map(|x| x.as_str().unwrap().to_string()).collect();
        v.sort();
        v
    };
    let one = |id: &String| vec![id.clone()];
    let queries: Vec<(serde_json::Value, Vec<String>)> = vec![
        // Past the preview, inside base64.
        (json!({"body": "PERIWINKLE"}), one(&base64_id)),
        // Decoded quoted-printable, across a soft line break.
        (json!({"body": "café by the aqueduct"}), one(&qp_id)),
        (json!({"body": "=C3=A9"}), vec![]),
        // Latin-1 read as such.
        (json!({"text": "grüße aus köln"}), one(&latin_id)),
        // HTML as text: words across tags, but not the markup.
        (json!({"body": "quarterly numbers attached"}), one(&html_id)),
        (json!({"body": "marmalade"}), vec![]),
        // multipart/alternative: the text once; attachments aren't body text.
        (json!({"body": "tangerine"}), one(&alt_id)),
        (json!({"body": "pomegranate"}), vec![]),
        (json!({"body": "secret kiwi"}), vec![]),
    ];
    for (f, want) in &queries {
        let q = bob.one("Email/query", json!({"filter": f})).await;
        assert_eq!(&ids(&q), want, "{f}: {q}");
    }
    // The snippet is cut from the decoded text.
    let sn = bob.one("SearchSnippet/get", json!({"filter": {"body": "aqueduct"}, "emailIds": [&qp_id]})).await;
    let preview = sn["list"][0]["preview"].as_str().unwrap_or_else(|| panic!("{sn}"));
    assert!(preview.contains("café by the <mark>aqueduct</mark> at noon"), "{preview}");

    picacho_server::dbx::spawn_indexer(s.state.clone());
    for _ in 0..200 {
        let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM message_fts").fetch_one(&s.state.db.pool).await.unwrap();
        if n >= 5 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let indexed: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM message_fts").fetch_one(&s.state.db.pool).await.unwrap();
    assert!(indexed >= 5, "{indexed} messages indexed");
    for (f, want) in &queries {
        let q = bob.one("Email/query", json!({"filter": f})).await;
        assert_eq!(&ids(&q), want, "indexed, {f}: {q}");
    }
}

/// RFC 7953 7: VAVAILABILITY kept in calendars, as well as on the inbox.
/// The server says so (DAV: calendar-availability, the component set of
/// new calendars), checks what's stored, finds it with time-range queries,
/// and counts it with the inbox's in every free/busy answer, combined by
/// PRIORITY; JMAP doesn't take it for an event.
#[tokio::test]
async fn caldav_vavailability_in_calendars() {
    use serde_json::json;
    let s = server().await;
    let amy = "amy@example.test";
    let home = format!("/dav/calendars/{amy}/");
    assert_eq!(dav(&s, amy, "PROPFIND", "/dav/", "application/xml", "<propfind xmlns=\"DAV:\"><prop><resourcetype/></prop></propfind>").await.0, 207);
    assert_eq!(dav(&s, "bob@example.test", "PROPFIND", "/dav/", "application/xml", "<propfind xmlns=\"DAV:\"><prop><resourcetype/></prop></propfind>").await.0, 207);
    // 7.2.1: advertised.
    let r = reqwest::Client::new().request(reqwest::Method::OPTIONS, format!("http://{}{home}", s.web)).send().await.unwrap();
    assert!(r.headers()["dav"].to_str().unwrap().split(',').any(|c| c.trim() == "calendar-availability"));
    // 7.1: a new calendar takes VAVAILABILITY and says so.
    assert_eq!(dav(&s, amy, "MKCALENDAR", &format!("{home}hours/"), "", "").await.0, 201);
    let (_, b) = dav(&s, amy, "PROPFIND", &format!("{home}hours/"), "application/xml", "<D:propfind xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:prop><C:supported-calendar-component-set/></D:prop></D:propfind>").await;
    assert!(b.contains("name=\"VAVAILABILITY\""), "{b}");

    // Base hours (weekdays 08:00-16:00 UTC) in a calendar...
    let hours = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//EN\r\nBEGIN:VAVAILABILITY\r\nUID:hours\r\nDTSTAMP:20261101T000000Z\r\nSUMMARY:Office\r\nBEGIN:AVAILABLE\r\nUID:h1\r\nDTSTAMP:20261101T000000Z\r\nDTSTART:20261130T080000Z\r\nDTEND:20261130T160000Z\r\nRRULE:FREQ=WEEKLY;BYDAY=MO,TU,WE,TH,FR\r\nEND:AVAILABLE\r\nEND:VAVAILABILITY\r\nEND:VCALENDAR\r\n";
    let (st, b) = dav(&s, amy, "PUT", &format!("{home}hours/hours.ics"), "text/calendar", hours).await;
    assert_eq!(st, 201, "{b}");
    // ...and checked as it's stored.
    let bad = hours.replace("DTSTART:20261130T080000Z", "DTSTART;VALUE=DATE:20261130").replace("UID:hours", "UID:bad");
    let (st, b) = dav(&s, amy, "PUT", &format!("{home}hours/bad.ics"), "text/calendar", &bad).await;
    assert!(st == 403 && b.contains("valid-calendar-data"), "{st} {b}");
    let free = hours.replace("SUMMARY:Office", "BUSYTYPE:FREE").replace("UID:hours", "UID:free");
    assert_eq!(dav(&s, amy, "PUT", &format!("{home}hours/free.ics"), "text/calendar", &free).await.0, 403);
    // ...not in a calendar that doesn't take it.
    let mk = "<C:mkcalendar xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:set><D:prop><C:supported-calendar-component-set><C:comp name=\"VEVENT\"/></C:supported-calendar-component-set></D:prop></D:set></C:mkcalendar>";
    assert_eq!(dav(&s, amy, "MKCALENDAR", &format!("{home}events/"), "application/xml", mk).await.0, 201);
    let (st, b) = dav(&s, amy, "PUT", &format!("{home}events/hours.ics"), "text/calendar", &hours.replace("UID:hours", "UID:h2")).await;
    assert!(st == 403 && b.contains("supported-calendar-component"), "{b}");

    // A trip on Wednesday (PRIORITY 1, BUSY) on the inbox overrides them.
    let trip = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//EN\r\nBEGIN:VAVAILABILITY\r\nUID:trip\r\nDTSTAMP:20261101T000000Z\r\nPRIORITY:1\r\nBUSYTYPE:BUSY\r\nDTSTART:20261202T000000Z\r\nDTEND:20261203T000000Z\r\nEND:VAVAILABILITY\r\nEND:VCALENDAR\r\n";
    let pp = |text: &str| format!("<D:propertyupdate xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:set><D:prop><C:calendar-availability>{}</C:calendar-availability></D:prop></D:set></D:propertyupdate>", text.replace('\r', "&#13;"));
    let (st, b) = dav(&s, amy, "PROPPATCH", &format!("{home}inbox/"), "application/xml", &pp(trip)).await;
    assert!(st == 207 && b.contains("200 OK"), "{b}");
    // The property is checked the same way.
    let (_, b) = dav(&s, amy, "PROPPATCH", &format!("{home}inbox/"), "application/xml", &pp(&trip.replace("PRIORITY:1", "PRIORITY:11"))).await;
    assert!(b.contains("403"), "{b}");
    let (_, b) = dav(&s, amy, "PROPPATCH", &format!("{home}inbox/"), "application/xml", &pp(&trip.replace("DTSTART:20261202T000000Z", "DURATION:P1D").replace("DTEND:20261203T000000Z\r\n", ""))).await;
    assert!(b.contains("403"), "{b}");

    let want = [
        "FREEBUSY;FBTYPE=BUSY-UNAVAILABLE:20261201T000000Z/20261201T080000Z",
        "FREEBUSY;FBTYPE=BUSY-UNAVAILABLE:20261201T160000Z/20261202T000000Z",
        "FREEBUSY:20261202T000000Z/20261203T000000Z",
        "FREEBUSY;FBTYPE=BUSY-UNAVAILABLE:20261203T000000Z/20261203T080000Z",
        "FREEBUSY;FBTYPE=BUSY-UNAVAILABLE:20261203T160000Z/20261204T000000Z",
    ];
    let lines = |b: &str| b.lines().map(|l| l.trim_end().to_string()).filter(|l| l.starts_with("FREEBUSY")).collect::<Vec<_>>();
    let fbq = "<c:free-busy-query xmlns:c=\"urn:ietf:params:xml:ns:caldav\"><c:time-range start=\"20261201T000000Z\" end=\"20261204T000000Z\"/></c:free-busy-query>";
    for path in [format!("{home}hours/"), home.clone()] {
        let (st, b) = dav(&s, amy, "REPORT", &path, "application/xml", fbq).await;
        assert_eq!(st, 200, "{b}");
        assert_eq!(lines(&b), want, "{path}: {b}");
        assert!(!b.contains("Office"), "no properties leak into free/busy (RFC 7953 9): {b}");
    }
    // On the object alone: only its own availability.
    let (_, b) = dav(&s, amy, "REPORT", &format!("{home}hours/hours.ics"), "application/xml", fbq).await;
    assert!(lines(&b).contains(&"FREEBUSY;FBTYPE=BUSY-UNAVAILABLE:20261202T160000Z/20261203T080000Z".to_string()), "{b}");
    // The scheduling outbox and JMAP agree.
    let request = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\nMETHOD:REQUEST\r\nBEGIN:VFREEBUSY\r\nUID:fb-c\r\nDTSTAMP:20261122T000000Z\r\nDTSTART:20261201T000000Z\r\nDTEND:20261204T000000Z\r\nORGANIZER:mailto:bob@example.test\r\nATTENDEE:mailto:amy@example.test\r\nEND:VFREEBUSY\r\nEND:VCALENDAR\r\n";
    let (st, b) = dav(&s, "bob@example.test", "POST", "/dav/calendars/bob@example.test/outbox/", "text/calendar", request).await;
    assert_eq!(st, 200, "{b}");
    assert_eq!(lines(&b), want, "{b}");
    let (bob, _) = Jmap::new(&s, "bob@example.test").await;
    let amy_id = s.state.db.account_by_email(amy).await.unwrap().unwrap().id;
    let a = bob.one("Principal/getAvailability", json!({"id": format!("P{amy_id}"), "utcStart": "2026-12-01T00:00:00Z", "utcEnd": "2026-12-04T00:00:00Z"})).await;
    let statuses: Vec<(String, String)> = a["list"].as_array().unwrap_or_else(|| panic!("{a}")).iter().map(|x| (x["utcStart"].as_str().unwrap().into(), x["busyStatus"].as_str().unwrap().into())).collect();
    assert_eq!(statuses.len(), 5, "{a}");
    assert_eq!(statuses[2], ("2026-12-02T00:00:00Z".to_string(), "confirmed".to_string()), "{a}");
    // A transparent calendar's availability doesn't count on the home.
    let transp = "<D:propertyupdate xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:set><D:prop><C:schedule-calendar-transp><C:transparent/></C:schedule-calendar-transp></D:prop></D:set></D:propertyupdate>";
    assert_eq!(dav(&s, amy, "PROPPATCH", &format!("{home}hours/"), "application/xml", transp).await.0, 207);
    let (_, b) = dav(&s, amy, "REPORT", &home, "application/xml", fbq).await;
    assert_eq!(lines(&b), ["FREEBUSY:20261202T000000Z/20261203T000000Z"], "{b}");

    // 7.2.2: time-range queries on VAVAILABILITY and AVAILABLE.
    let q = |comp: &str, start: &str, end: &str| format!("<C:calendar-query xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:prop><D:getetag/></D:prop><C:filter><C:comp-filter name=\"VCALENDAR\"><C:comp-filter name=\"VAVAILABILITY\">{comp}</C:comp-filter></C:comp-filter></C:filter></C:calendar-query>").replace("{s}", start).replace("{e}", end);
    let (_, b) = dav(&s, amy, "REPORT", &format!("{home}hours/"), "application/xml", &q("<C:time-range start=\"{s}\" end=\"{e}\"/>", "20300101T000000Z", "20300102T000000Z")).await;
    assert!(b.contains("hours.ics"), "unbounded: {b}");
    let avail_q = |start: &str, end: &str| q("<C:comp-filter name=\"AVAILABLE\"><C:time-range start=\"{s}\" end=\"{e}\"/></C:comp-filter>", start, end);
    let (_, b) = dav(&s, amy, "REPORT", &format!("{home}hours/"), "application/xml", &avail_q("20261202T090000Z", "20261202T100000Z")).await;
    assert!(b.contains("hours.ics"), "a weekday's hours: {b}");
    let (_, b) = dav(&s, amy, "REPORT", &format!("{home}hours/"), "application/xml", &avail_q("20261205T090000Z", "20261205T100000Z")).await;
    assert!(!b.contains("hours.ics"), "Saturday: {b}");

    // JMAP: availability isn't an event, and writing it logs none.
    let (amy_j, _) = Jmap::new(&s, amy).await;
    let evs = amy_j.one("CalendarEvent/get", json!({})).await;
    assert!(evs["list"].as_array().unwrap().is_empty(), "{evs}");
    let st = evs["state"].as_str().unwrap().to_string();
    assert_eq!(dav(&s, amy, "PUT", &format!("{home}hours/hours.ics"), "text/calendar", &hours.replace("Office", "Desk")).await.0, 204);
    let ch = amy_j.one("CalendarEvent/changes", json!({"sinceState": st})).await;
    assert_eq!((ch["created"].clone(), ch["updated"].clone()), (json!([]), json!([])), "{ch}");
}

// ------------------------------------------------------------ JMAP Calendars and Contacts

#[tokio::test]
async fn jmap_calendars_and_contacts_share_the_dav_store() {
    use serde_json::json;
    let s = server().await;
    let (bob, session) = Jmap::new(&s, "bob@example.test").await;
    for cap in ["calendars", "contacts", "principals", "principals:availability"] {
        assert!(session["capabilities"][format!("urn:ietf:params:jmap:{cap}")].is_object(), "{cap}");
    }
    let caps = &session["accounts"][&bob.account]["accountCapabilities"];
    assert_eq!(caps["urn:ietf:params:jmap:principals:availability"]["maxAvailabilityDuration"], "P370D");
    assert_eq!(caps["urn:ietf:params:jmap:blob"]["supportedTypeNames"], json!(["Email", "Thread", "Mailbox"]));
    // The default calendar, as the app lists it.
    let cals = bob.one("Calendar/get", json!({"ids": null})).await;
    let cal = cals["list"][0]["id"].as_str().unwrap().to_string();
    assert_eq!(cals["list"][0]["myRights"]["mayWriteAll"], true);
    let state = cals["state"].as_str().unwrap().to_string();

    // Create an event the way the app does (sync/jscal.rs `save_event_scheduled`).
    let ev = json!({"@type": "Event", "uid": "jmap-1", "title": "Planning", "start": "2026-12-07T10:00:00", "timeZone": "Europe/Berlin",
        "duration": "PT1H", "showWithoutTime": false, "calendarIds": {&cal: true},
        "recurrenceRules": [{"@type": "RecurrenceRule", "frequency": "weekly", "count": 4}],
        "recurrenceOverrides": {"2026-12-14T10:00:00": {"excluded": true}},
        "participants": {"organizer": {"@type": "Participant", "sendTo": {"imip": "mailto:bob@example.test"}, "roles": {"owner": true}, "scheduleAgent": "client"},
                         "p1": {"@type": "Participant", "sendTo": {"imip": "mailto:amy@example.test"}, "roles": {"attendee": true}, "participationStatus": "needs-action", "scheduleAgent": "client"}},
        "alerts": {"a1": {"@type": "Alert", "trigger": {"@type": "OffsetTrigger", "offset": "-PT10M"}, "action": "display"}}});
    let r = bob.one("CalendarEvent/set", json!({"create": {"e": ev}, "sendSchedulingMessages": false})).await;
    let id = r["created"]["e"]["id"].as_str().unwrap_or_else(|| panic!("{r}")).to_string();

    // CalDAV sees the same event, with a VTIMEZONE and SCHEDULE-AGENT=CLIENT.
    let (st, body) = dav(&s, "bob@example.test", "PROPFIND", "/dav/calendars/bob@example.test/default/", "application/xml",
        "<propfind xmlns=\"DAV:\"><prop><getetag/></prop></propfind>").await;
    assert_eq!(st, 207);
    let href = body.split("<D:href>").filter_map(|x| x.split("</D:href>").next()).find(|h| h.ends_with(".ics")).unwrap().to_string();
    let (_, ics) = dav(&s, "bob@example.test", "GET", &href, "", "").await;
    assert!(ics.contains("SUMMARY:Planning") && ics.contains("BEGIN:VTIMEZONE") && ics.contains("TZID=Europe/Berlin"), "{ics}");
    assert!(ics.contains("RRULE:FREQ=WEEKLY;COUNT=4") && ics.contains("EXDATE;TZID=Europe/Berlin:20261214T100000"), "{ics}");
    assert!(ics.contains("SCHEDULE-AGENT=CLIENT") && ics.contains("TRIGGER:-PT10M"), "{ics}");

    // Query by time range, then read it back as the app does.
    let q = bob.one("CalendarEvent/query", json!({"filter": {"inCalendar": cal, "after": "2026-12-20T00:00:00Z", "before": "2026-12-22T00:00:00Z"}})).await;
    assert_eq!(q["ids"], json!([id]), "the third occurrence is in range");
    let q = bob.one("CalendarEvent/query", json!({"filter": {"inCalendar": cal, "after": "2026-12-14T00:00:00Z", "before": "2026-12-15T00:00:00Z"}})).await;
    assert_eq!(q["ids"], json!([]), "the excluded one isn't");
    let g = bob.one("CalendarEvent/get", json!({"ids": [&id]})).await;
    let e = &g["list"][0];
    assert_eq!((e["title"].clone(), e["start"].clone(), e["timeZone"].clone()), (json!("Planning"), json!("2026-12-07T10:00:00"), json!("Europe/Berlin")));
    assert_eq!(e["participants"]["p1"]["sendTo"]["imip"], "mailto:amy@example.test");

    // A CalDAV edit shows up in CalendarEvent/changes; a JMAP patch keeps unknown properties.
    let edited = ics.replace("SUMMARY:Planning", "SUMMARY:Planning (moved)\r\nX-OTHER-APP:keep");
    let (st, _) = dav(&s, "bob@example.test", "PUT", &href, "text/calendar", &edited).await;
    assert!(st == 204 || st == 201, "{st}");
    let ch = bob.one("CalendarEvent/changes", json!({"sinceState": state})).await;
    assert!(ch["created"].as_array().unwrap().contains(&json!(id)) || ch["updated"].as_array().unwrap().contains(&json!(id)), "{ch}");
    let r = bob.one("CalendarEvent/set", json!({"update": {&id: {"title": "Planning v2", "participants/p1/participationStatus": "accepted"}}})).await;
    assert!(r["updated"].get(&id).is_some(), "{r}");
    let (_, ics) = dav(&s, "bob@example.test", "GET", &href, "", "").await;
    assert!(ics.contains("SUMMARY:Planning v2") && ics.contains("X-OTHER-APP:keep") && ics.contains("PARTSTAT=ACCEPTED"), "{ics}");

    // Free/busy for another person (sync/jscal.rs `availability`).
    let (amy, _) = Jmap::new(&s, "amy@example.test").await;
    let pq = amy.one("Principal/query", json!({"filter": {"email": "bob@example.test"}, "limit": 1})).await;
    let pid = pq["ids"][0].as_str().unwrap().to_string();
    let av = amy.one("Principal/getAvailability", json!({"id": pid, "utcStart": "2026-12-07T00:00:00Z", "utcEnd": "2026-12-08T00:00:00Z"})).await;
    assert_eq!(av["list"][0]["utcStart"], "2026-12-07T09:00:00Z", "{av}");

    // Calendars: create, rename, delete (only when empty unless asked).
    let r = bob.one("Calendar/set", json!({"create": {"c": {"name": "Work", "color": "#3a7"}}})).await;
    let work = r["created"]["c"]["id"].as_str().unwrap().to_string();
    let r = bob.one("Calendar/set", json!({"update": {&work: {"name": "Office"}}})).await;
    assert!(r["updated"].get(&work).is_some());
    let r = bob.one("CalendarEvent/set", json!({"update": {&id: {"calendarIds": {&work: true}}}})).await;
    assert!(r["updated"].get(&id).is_some(), "move between calendars: {r}");
    let r = bob.one("Calendar/set", json!({"destroy": [&work]})).await;
    assert_eq!(r["notDestroyed"][&work]["type"], "calendarHasEvent");
    let r = bob.one("Calendar/set", json!({"destroy": [&work], "onDestroyRemoveEvents": true})).await;
    assert_eq!(r["destroyed"], json!([work]));

    // Contacts: the app's card, then CardDAV sees it.
    let books = bob.one("AddressBook/get", json!({"ids": null})).await;
    let book = books["list"][0]["id"].as_str().unwrap().to_string();
    let card = json!({"@type": "Card", "version": "2.0", "uid": "card-1", "addressBookIds": {&book: true},
        "name": {"@type": "Name", "full": "Amy Lee", "components": [{"kind": "given", "value": "Amy"}, {"kind": "surname", "value": "Lee"}]},
        "emails": {"emails1": {"@type": "EmailAddress", "address": "amy@example.test"}},
        "phones": {"phones1": {"@type": "Phone", "number": "+1 555 0100"}},
        "anniversaries": {"b": {"@type": "Anniversary", "kind": "birth", "date": {"@type": "PartialDate", "month": 4, "day": 5}}}});
    let r = bob.one("ContactCard/set", json!({"create": {"k": card}})).await;
    let kid = r["created"]["k"]["id"].as_str().unwrap_or_else(|| panic!("{r}")).to_string();
    let q = bob.one("ContactCard/query", json!({"filter": {"email": "amy@"}})).await;
    assert_eq!(q["ids"], json!([kid]));
    let (st, body) = dav(&s, "bob@example.test", "PROPFIND", "/dav/addressbooks/bob@example.test/contacts/", "application/xml",
        "<propfind xmlns=\"DAV:\"><prop><getetag/></prop></propfind>").await;
    assert_eq!(st, 207);
    let vhref = body.split("<D:href>").filter_map(|x| x.split("</D:href>").next()).find(|h| h.ends_with(".vcf")).unwrap().to_string();
    let (_, vcf) = dav(&s, "bob@example.test", "GET", &vhref, "", "").await;
    assert!(vcf.contains("FN:Amy Lee") && vcf.contains("EMAIL:amy@example.test") && vcf.contains("BDAY:--0405"), "{vcf}");
    let r = bob.one("ContactCard/set", json!({"destroy": [&kid]})).await;
    assert_eq!(r["destroyed"], json!([kid]));
}

/// vCard PHONETIC (RFC 9554 4.6) and DERIVED=TRUE (4.4) through JMAP for
/// Contacts (RFC 9555): a card a CardDAV app wrote reads with phonetic name
/// components and no derived full name, and a JMAP edit keeps both lines.
#[tokio::test]
async fn jmap_contacts_phonetic_and_derived() {
    use serde_json::json;
    let s = server().await;
    let (bob, _) = Jmap::new(&s, "bob@example.test").await;
    let books = bob.one("AddressBook/get", json!({"ids": null})).await;
    let book = books["list"][0]["id"].as_str().unwrap().to_string();
    let vcf = "BEGIN:VCARD\r\nVERSION:4.0\r\nUID:phon-1\r\nFN;DERIVED=TRUE:Taro Yamada\r\nN;ALTID=1;PHONETIC=script;SCRIPT=Kana:やまだ;たろう;;;\r\nN;ALTID=1:Yamada;Taro;;;\r\nTEL:+81 3 0000\r\nEND:VCARD\r\n";
    let href = "/dav/addressbooks/bob@example.test/contacts/phon-1.vcf";
    let (st, _) = dav(&s, "bob@example.test", "PUT", href, "text/vcard", vcf).await;
    assert!(st == 201 || st == 204, "{st}");
    let q = bob.one("ContactCard/query", json!({})).await;
    let id = q["ids"][0].as_str().unwrap().to_string();
    let g = bob.one("ContactCard/get", json!({"ids": [&id]})).await;
    let name = &g["list"][0]["name"];
    assert!(name.get("full").is_none(), "{name}");
    assert_eq!(name["phoneticScript"], "Kana", "{name}");
    assert_eq!(name["components"][0], json!({"kind": "given", "value": "Taro", "phonetic": "たろう"}));
    assert_eq!(name["components"][1], json!({"kind": "surname", "value": "Yamada", "phonetic": "やまだ"}));
    // An edit elsewhere keeps the derived full name and the pronunciation.
    let r = bob.one("ContactCard/set", json!({"update": {&id: {"phones/t1/number": "+81 3 1111"}}})).await;
    assert!(r["updated"].get(&id).is_some(), "{r}");
    let (_, out) = dav(&s, "bob@example.test", "GET", href, "", "").await;
    assert!(out.contains("FN;DERIVED=TRUE:Taro Yamada") && out.contains("PHONETIC=script;SCRIPT=Kana:やまだ;たろう") && out.contains("TEL:+81 3 1111"), "{out}");
    // A new card with phonetics is written as vCard 4.0 with them.
    let card = json!({"@type": "Card", "uid": "phon-2", "addressBookIds": {&book: true},
        "name": {"@type": "Name", "components": [{"kind": "given", "value": "Ana", "phonetic": "ˈana"}], "phoneticSystem": "ipa"}});
    let r = bob.one("ContactCard/set", json!({"create": {"k": card}})).await;
    let kid = r["created"]["k"]["id"].as_str().unwrap_or_else(|| panic!("{r}")).to_string();
    let g = bob.one("ContactCard/get", json!({"ids": [&kid]})).await;
    assert_eq!(g["list"][0]["name"]["phoneticSystem"], "ipa", "{g}");
    assert_eq!(g["list"][0]["name"]["components"][0]["phonetic"], "ˈana", "{g}");

    // A vCard 3.0 card: Apple's organization pronunciation is a vendor
    // property, and a JMAP edit of it writes X-PHONETIC-ORG back.
    let vcf3 = "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:phon-3\r\nFN:Ikea Store\r\nN:Store;Ikea;;;\r\nORG:Ikea\r\nX-PHONETIC-ORG:ee-KAY-uh\r\nEND:VCARD\r\n";
    let href3 = "/dav/addressbooks/bob@example.test/contacts/phon-3.vcf";
    let (st, _) = dav(&s, "bob@example.test", "PUT", href3, "text/vcard", vcf3).await;
    assert!(st == 201 || st == 204, "{st}");
    let q = bob.one("ContactCard/query", json!({"filter": {"text": "Ikea"}})).await;
    let id3 = q["ids"].as_array().unwrap().iter().filter_map(|v| v.as_str()).find(|i| *i != id && *i != kid).unwrap().to_string();
    let g = bob.one("ContactCard/get", json!({"ids": [&id3]})).await;
    assert_eq!(g["list"][0]["organizations"]["o1"]["pinal.tech:phonetic"], "ee-KAY-uh", "{g}");
    let r = bob.one("ContactCard/set", json!({"update": {&id3: {"organizations/o1/pinal.tech:phonetic": "ih-KEE-uh"}}})).await;
    assert!(r["updated"].get(&id3).is_some(), "{r}");
    let (_, out) = dav(&s, "bob@example.test", "GET", href3, "", "").await;
    assert!(out.contains("ORG:Ikea") && out.contains("X-PHONETIC-ORG:ih-KEE-uh"), "{out}");

    // Other languages' names over JMAP, on the 4.0 card.
    let r = bob.one("ContactCard/set", json!({"update": {&id: {"localizations": {"en": {"name/full": "Taro Yamada (en)"}}}}})).await;
    assert!(r["updated"].get(&id).is_some(), "{r}");
    let (_, out) = dav(&s, "bob@example.test", "GET", href, "", "").await;
    assert!(out.contains("FN;ALTID=1;LANGUAGE=en:Taro Yamada (en)") && out.contains("FN;ALTID=1;DERIVED=TRUE:Taro Yamada"), "{out}");
    let g = bob.one("ContactCard/get", json!({"ids": [&id]})).await;
    assert_eq!(g["list"][0]["localizations"]["en"]["name/full"], "Taro Yamada (en)", "{g}");
    assert!(g["list"][0]["name"].get("full").is_none(), "{g}");

    // An Apple card's grouped lines and labels, and a title with its French
    // version (RFC 9553 2.7.1's example), as the app patches them.
    let vcf4 = "BEGIN:VCARD\r\nVERSION:4.0\r\nUID:phon-4\r\nFN:Sophie Chen\r\nitem1.EMAIL:sophie@example.test\r\nitem1.X-ABLabel:Lab\r\nTITLE:Researcher\r\nEND:VCARD\r\n";
    let href4 = "/dav/addressbooks/bob@example.test/contacts/phon-4.vcf";
    let (st, _) = dav(&s, "bob@example.test", "PUT", href4, "text/vcard", vcf4).await;
    assert!(st == 201 || st == 204, "{st}");
    let q = bob.one("ContactCard/query", json!({"filter": {"email": "sophie@"}})).await;
    let id4 = q["ids"][0].as_str().unwrap().to_string();
    let g = bob.one("ContactCard/get", json!({"ids": [&id4]})).await;
    let c4 = &g["list"][0];
    assert_eq!(c4["emails"]["e1"]["label"], "Lab", "{c4}");
    assert_eq!(c4["titles"]["t1"]["name"], "Researcher", "{c4}");
    let r = bob.one("ContactCard/set", json!({"update": {&id4: {"localizations": {"fr": {"titles/t1/name": "Chercheuse"}}}}})).await;
    assert!(r["updated"].get(&id4).is_some(), "{r}");
    let (_, out) = dav(&s, "bob@example.test", "GET", href4, "", "").await;
    assert!(out.contains("TITLE;ALTID=1:Researcher") && out.contains("TITLE;ALTID=1;LANGUAGE=fr:Chercheuse"), "{out}");
    // The address and its label keep their group (names are case-insensitive).
    assert!(out.contains("item1.EMAIL:sophie@example.test") && out.to_ascii_lowercase().contains("item1.x-ablabel:lab"), "{out}");
    let g = bob.one("ContactCard/get", json!({"ids": [&id4]})).await;
    assert_eq!(g["list"][0]["localizations"]["fr"]["titles/t1/name"], "Chercheuse", "{g}");
    assert_eq!(g["list"][0]["titles"]["t1"]["name"], "Researcher", "{g}");
}

/// Servers on one database that make a secret at once end up with the same.
#[tokio::test]
async fn a_shared_secret_is_kept_once() {
    let s = server().await;
    let db = &s.state.db;
    let (a, b, c) = tokio::join!(db.setting_or("secret_x", "a"), db.setting_or("secret_x", "b"), db.setting_or("secret_x", "c"));
    let kept = db.get_setting("secret_x").await.unwrap().unwrap();
    assert_eq!([a.unwrap(), b.unwrap(), c.unwrap()], [kept.clone(), kept.clone(), kept.clone()]);
    assert_eq!(db.setting_or("secret_x", "d").await.unwrap(), kept);
}
