//! What the Picacho app can use of a server and this one was missing, each
//! in the form the app sends it (its docs/SYNCHRONIZATION.md): Sieve's
//! ihave, editheader, duplicate and annotations; OBJECTID+, SETQUOTA and
//! Memos; the JMAP session's owners, REST calls and logs; PACC; and
//! calendars shared by invitation and kept in order.
use picacho_server::config::Config;
use picacho_server::server::{spawn_listener, Proto};
use picacho_server::state::{AppState, State};
use serde_json::{json, Value};
use std::net::SocketAddr;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

const PASSWORD: &str = "Correct-Horse-9";
const BOB: &str = "bob@example.test";
const AMY: &str = "amy@example.test";

struct Srv {
    state: State,
    imap: SocketAddr,
    base: String,
    http: reqwest::Client,
    _dir: tempfile::TempDir,
}

async fn server() -> Srv {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config { hostname: Some("mx.example.test".into()), ..Default::default() };
    cfg.storage.data_dir = dir.path().to_path_buf();
    cfg.web.public_url = Some("https://mail.example.test".into());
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
    let state = AppState::new(cfg).await.unwrap();
    let mut s = (*state.settings()).clone();
    s.server.setup_complete = true;
    s.server.primary_domain = Some("example.test".into());
    s.security.require_tls_for_auth = false;
    s.filter.enabled = false;
    s.filter.bayes = false;
    state.save_settings(s).await.unwrap();
    let d = state.db.create_domain("example.test", "local", "").await.unwrap();
    let hash = picacho_server::auth::hash_password(PASSWORD).unwrap();
    for (email, name, role) in [(BOB, "Bob", "user"), (AMY, "Amy", "user"), ("root@example.test", "Root", "admin")] {
        state.db.create_account(email, d, &hash, name, role, 0).await.unwrap();
    }
    let any: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let imap = spawn_listener(state.clone(), any, Proto::Imap).await.unwrap();
    let web = picacho_server::web::serve(state.clone(), any).await.unwrap();
    Srv { state, imap, base: format!("http://{web}"), http: reqwest::Client::new(), _dir: dir }
}

impl Srv {
    async fn id(&self, email: &str) -> i64 {
        self.state.db.account_by_email(email).await.unwrap().unwrap().id
    }

    async fn dav(&self, user: &str, method: &str, path: &str, headers: &[(&str, &str)], body: &str) -> (u16, reqwest::header::HeaderMap, String) {
        let mut r = self.http.request(reqwest::Method::from_bytes(method.as_bytes()).unwrap(), format!("{}{path}", self.base)).basic_auth(user, Some(PASSWORD)).body(body.to_string());
        for (k, v) in headers {
            r = r.header(*k, *v);
        }
        let r = r.send().await.unwrap();
        (r.status().as_u16(), r.headers().clone(), r.text().await.unwrap())
    }

    async fn props(&self, user: &str, path: &str, depth: &str, props: &str) -> String {
        let body = format!("<d:propfind xmlns:d=\"DAV:\" xmlns:c=\"urn:ietf:params:xml:ns:caldav\" xmlns:cr=\"urn:ietf:params:xml:ns:carddav\" xmlns:a=\"http://apple.com/ns/ical/\"><d:prop>{props}</d:prop></d:propfind>");
        let (st, _, out) = self.dav(user, "PROPFIND", path, &[("depth", depth)], &body).await;
        assert_eq!(st, 207, "{path}: {out}");
        out
    }

    async fn deliver(&self, rcpt: &str, raw: &str) {
        let id = self.id(rcpt).await;
        picacho_server::smtp::deliver_local_from(&self.state, id, "amy@example.test", rcpt, raw.as_bytes(), false).await.unwrap();
    }

    async fn folder(&self, email: &str, folder: &str) -> Vec<String> {
        let Some(m) = self.state.db.mailbox(self.id(email).await, folder).await.unwrap() else { return vec![] };
        let mut out = vec![];
        for row in self.state.db.messages_by_uids(m.id, 0, i64::from(u32::MAX)).await.unwrap() {
            out.push(String::from_utf8_lossy(&self.state.blobs.get(&row.blob).await.unwrap()).into_owned());
        }
        out
    }

    async fn script(&self, email: &str, script: &str) {
        picacho_server::sieve::check(script).unwrap();
        let id = self.id(email).await;
        self.state.db.sieve_put(id, "main", script).await.unwrap();
        self.state.db.sieve_activate(id, Some("main")).await.unwrap();
    }
}

struct Imap {
    r: BufReader<tokio::net::tcp::OwnedReadHalf>,
    w: tokio::net::tcp::OwnedWriteHalf,
    n: u32,
}

impl Imap {
    async fn login(s: &Srv, user: &str) -> Self {
        let (r, w) = TcpStream::connect(s.imap).await.unwrap().into_split();
        let mut c = Imap { r: BufReader::new(r), w, n: 0 };
        c.r.read_line(&mut String::new()).await.unwrap();
        c.ok(&format!("LOGIN {user} {PASSWORD}")).await;
        c
    }
    async fn cmd(&mut self, c: &str) -> String {
        self.n += 1;
        let tag = format!("a{} ", self.n);
        self.w.write_all(format!("{tag}{c}\r\n").as_bytes()).await.unwrap();
        let mut all = String::new();
        loop {
            let mut l = String::new();
            assert!(self.r.read_line(&mut l).await.unwrap() > 0, "closed after {all}");
            all.push_str(&l);
            if l.starts_with(&tag) {
                return all;
            }
        }
    }
    async fn ok(&mut self, c: &str) -> String {
        let r = self.cmd(c).await;
        assert!(r.lines().last().unwrap().contains(" OK "), "{c}: {r}");
        r
    }
}

fn mail(subject: &str, id: &str) -> String {
    format!("From: Amy <amy@example.test>\r\nTo: bob@example.test\r\nSubject: {subject}\r\nMessage-ID: <{id}@x>\r\n\r\nhi\r\n")
}

#[tokio::test]
async fn sieve_edits_headers_and_tells_duplicates() {
    let s = server().await;
    s.script(BOB, "require [\"ihave\", \"editheader\", \"fileinto\", \"mailbox\"];
if ihave \"duplicate\" { if duplicate { fileinto :create \"Again\"; stop; } }
deleteheader \"Subject\"; addheader \"Subject\" \"Grüße\"; fileinto :create \"New\"; redirect \"c@elsewhere.test\";").await;
    s.deliver(BOB, &mail("one", "1")).await;
    s.deliver(BOB, &mail("two", "2")).await;
    s.deliver(BOB, &mail("one", "1")).await;
    let new = s.folder(BOB, "New").await;
    assert_eq!(new.len(), 2);
    assert!(new[0].starts_with("Subject: =?utf-8?B?") && !new[0].contains("Subject: one") && new[0].ends_with("\r\n\r\nhi\r\n"), "{}", new[0]);
    // The duplicate comes as it was sent.
    let again = s.folder(BOB, "Again").await;
    assert!(again.len() == 1 && again[0].contains("Subject: one"), "{again:?}");
    let q = s.state.db.list_queue().await.unwrap();
    let sent = s.state.blobs.get(&q[0].blob).await.unwrap();
    assert!(String::from_utf8_lossy(&sent).contains("Subject: =?utf-8?B?"));
}

#[tokio::test]
async fn a_duplicate_is_forgotten_after_its_time() {
    use picacho_server::sieve::stored::{key, Seen};
    let s = server().await;
    let id = s.id(BOB).await;
    let note = |k: &str, seconds: i64, last: bool| Seen { key: key(None, k), seconds, last };
    s.state.db.sieve_note_seen(id, &[note("a", 100, false), note("b", -1, false)]).await.unwrap();
    assert!(s.state.db.sieve_seen(id, &key(None, "a")).await.unwrap());
    assert!(!s.state.db.sieve_seen(id, &key(None, "b")).await.unwrap());
    // Seen again, only `:last` changes how long it's kept.
    s.state.db.sieve_note_seen(id, &[note("a", -1, false)]).await.unwrap();
    assert!(s.state.db.sieve_seen(id, &key(None, "a")).await.unwrap());
    s.state.db.sieve_note_seen(id, &[note("a", -1, true)]).await.unwrap();
    assert!(!s.state.db.sieve_seen(id, &key(None, "a")).await.unwrap());
    s.state.db.sieve_prune_seen().await.unwrap();
}

#[tokio::test]
async fn sieve_reads_imap_annotations() {
    let s = server().await;
    let mut c = Imap::login(&s, BOB).await;
    c.ok("CREATE Away").await;
    c.ok("SETMETADATA Away (/private/vendor/picacho/on \"yes\" /shared/comment \"team\")").await;
    let mut root = Imap::login(&s, "root@example.test").await;
    root.ok("SETMETADATA \"\" (/shared/comment \"Closed today\")").await;
    s.script(BOB, "require [\"mboxmetadata\", \"servermetadata\", \"fileinto\"];
if allof (metadata \"Away\" \"/private/vendor/picacho/on\" \"yes\", metadataexists \"Away\" \"/shared/comment\", servermetadata :contains \"/shared/comment\" \"closed\",
  not metadataexists \"INBOX\" \"/shared/comment\") { fileinto \"Away\"; }").await;
    s.deliver(BOB, &mail("x", "1")).await;
    assert_eq!(s.folder(BOB, "Away").await.len(), 1);
}

#[tokio::test]
async fn imapsieve_edits_copies_not_the_message() {
    let s = server().await;
    let mut c = Imap::login(&s, BOB).await;
    c.ok("CREATE Copies").await;
    s.state.db.sieve_put(s.id(BOB).await, "tag", "require [\"imapsieve\", \"editheader\", \"fileinto\", \"copy\"]; addheader \"X-Tag\" \"1\"; fileinto :copy \"Copies\";").await.unwrap();
    c.ok("SETMETADATA INBOX (/shared/imapsieve/script \"tag\")").await;
    let m = mail("a", "1");
    c.ok(&format!("APPEND INBOX (\\Seen) {{{}+}}\r\n{m}", m.len())).await;
    let copies = s.folder(BOB, "Copies").await;
    assert!(copies.len() == 1 && copies[0].starts_with("X-Tag: 1\r\n"), "{copies:?}");
    assert_eq!(s.folder(BOB, "INBOX").await, [m]);
}

#[tokio::test]
async fn object_ids_come_with_their_account() {
    let s = server().await;
    s.deliver(BOB, &mail("x", "1")).await;
    let (bob, amy) = (s.id(BOB).await, s.id(AMY).await);
    let mut c = Imap::login(&s, BOB).await;
    assert!(c.ok("CAPABILITY").await.contains(" OBJECTID+ "));
    // RFC 8474 until it's turned on, which any use of it does, once.
    assert!(c.ok("SELECT INBOX").await.contains("* OK [MAILBOXID (m"));
    let r = c.ok("STATUS INBOX (OBJECTID)").await;
    let inbox = s.state.db.mailbox(bob, "INBOX").await.unwrap().unwrap().id;
    let bundle = format!("OBJECTID (MAILBOXID m{inbox} ACCOUNTID a{bob})");
    assert!(r.starts_with("* ENABLED OBJECTID+\r\n") && r.contains(&format!("({bundle})")), "{r}");
    let r = c.ok("SELECT INBOX").await;
    assert!(r.contains(&format!("* OK [{bundle}]")) && !r.contains("ENABLED") && !r.contains("[MAILBOXID"), "{r}");
    let r = c.ok("FETCH 1 (UID OBJECTID)").await;
    assert!(r.contains("OBJECTID (EMAILID e") && r.contains(" THREADID t"), "{r}");

    let made = c.ok("CREATE Old").await;
    let old = made.split("MAILBOXID ").nth(1).unwrap().split(' ').next().unwrap().to_string();
    assert!(c.ok("RENAME Old New").await.contains(&format!("[OBJECTID (MAILBOXID {old} ACCOUNTID a{bob})]")));
    // By id, whatever it's called now; by name where there's no such id.
    c.ok("ENABLE IMAP4rev2").await;
    let r = c.ok(&format!("SELECT Old (OBJECTID (MAILBOXID {old} ACCOUNTID a{bob}))")).await;
    assert!(r.contains(&format!("MAILBOXID {old} ")), "{r}");
    assert!(c.ok("SELECT New (OBJECTID (MAILBOXID m999999))").await.contains(&format!("MAILBOXID {old} ")));
    assert!(c.cmd("SELECT New (OBJECTID (MAILBOXID m1 MAILBOXID m1))").await.contains(" BAD "));
    let r = c.ok("LIST \"\" * RETURN (OBJECTID STATUS (OBJECTID))").await;
    assert!(r.contains(&format!("(\"OBJECTID\" (MAILBOXID m{inbox} ACCOUNTID a{bob}))")) && r.contains(&format!("({bundle})")), "{r}");

    // Another's mailbox: only with the right to read it.
    let team = s.state.db.create_mailbox(amy, "Team", "").await.unwrap();
    let by_id = format!("SELECT New (OBJECTID (MAILBOXID m{team} ACCOUNTID a{amy}))");
    assert!(c.ok(&by_id).await.contains(&format!("MAILBOXID {old} ")));
    Imap::login(&s, AMY).await.ok(&format!("SETACL Team {BOB} lr")).await;
    assert!(c.ok(&by_id).await.contains(&format!("[OBJECTID (MAILBOXID m{team} ACCOUNTID a{amy})]")));
}

#[tokio::test]
async fn administrators_set_their_quota_over_imap() {
    let s = server().await;
    let mut bob = Imap::login(&s, BOB).await;
    assert!(!bob.ok("CAPABILITY").await.contains("QUOTASET"));
    assert!(bob.cmd("SETQUOTA \"\" (STORAGE 10)").await.contains("[NOPERM]"));
    let mut root = Imap::login(&s, "root@example.test").await;
    assert!(root.ok("CAPABILITY").await.contains(" QUOTASET"));
    let r = root.ok("SETQUOTA \"\" (STORAGE 2048 MESSAGE 50)").await;
    assert!(r.contains("STORAGE 0 2048") && r.contains("MESSAGE 0 50"), "{r}");
    let r = root.ok("SETQUOTA \"\" (STORAGE 4096)").await;
    assert!(r.contains("STORAGE 0 4096") && !r.contains("MESSAGE"), "{r}");
    assert!(root.cmd("SETQUOTA bob@example.test (STORAGE 1)").await.contains("[NONEXISTENT]"));
    assert_eq!(s.state.db.account_by_email("root@example.test").await.unwrap().unwrap().quota_bytes, 4096 * 1024);
}

#[tokio::test]
async fn memos_have_a_mailbox_of_their_own() {
    let s = server().await;
    let mut c = Imap::login(&s, BOB).await;
    c.ok("CREATE Memos (USE (\\Memos))").await;
    assert!(c.ok("LIST \"\" Memos").await.contains("\\Memos"));
    let r = jmap(&s, BOB, json!([["Mailbox/query", {"accountId": format!("a{}", s.id(BOB).await), "filter": {"role": "memos"}}, "0"]]), &[]).await;
    assert_eq!(r["methodResponses"][0][1]["ids"].as_array().unwrap().len(), 1, "{r}");
}

async fn session(s: &Srv, user: &str) -> Value {
    s.http.get(format!("{}/.well-known/jmap", s.base)).basic_auth(user, Some(PASSWORD)).send().await.unwrap().json().await.unwrap()
}

async fn jmap(s: &Srv, user: &str, calls: Value, more: &[&str]) -> Value {
    let mut using = vec!["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail", "urn:ietf:params:jmap:principals"];
    using.extend(more);
    s.http.post(format!("{}/jmap/api", s.base)).basic_auth(user, Some(PASSWORD)).json(&json!({"using": using, "methodCalls": calls})).send().await.unwrap().json().await.unwrap()
}

#[tokio::test]
async fn jmap_names_owners_whatever_lookups_allow() {
    let s = server().await;
    let mut st = (*s.state.settings()).clone();
    st.dav.free_busy_lookup = false;
    s.state.save_settings(st).await.unwrap();
    let mut amy = Imap::login(&s, AMY).await;
    amy.ok("CREATE Team").await;
    amy.ok(&format!("SETACL Team {BOB} lr")).await;
    let (bob, amy) = (format!("a{}", s.id(BOB).await), s.id(AMY).await);
    let v = session(&s, BOB).await;
    let owner = &v["accounts"][format!("a{amy}")]["accountCapabilities"]["urn:ietf:params:jmap:principals:owner"];
    assert_eq!(*owner, json!({"accountIdForPrincipal": bob, "principalId": format!("P{amy}")}));
    let r = jmap(&s, BOB, json!([["Principal/get", {"accountId": bob, "ids": [owner["principalId"], format!("P{}", s.id("root@example.test").await)]}, "0"]]), &[]).await;
    let got = &r["methodResponses"][0][1];
    assert_eq!((&got["list"][0]["name"], &got["list"][0]["email"], got["notFound"].as_array().unwrap().len()), (&json!("Amy"), &json!(AMY), 1), "{r}");
}

#[tokio::test]
async fn jmap_calls_by_url_and_says_what_it_logged() {
    let s = server().await;
    let v = session(&s, BOB).await;
    let caps = &v["capabilities"];
    assert_eq!(caps["urn:ietf:params:jmap:backendinfo"]["product"]["name"], "Picacho Server");
    assert_eq!(v["apiUrlRest"], "https://mail.example.test/jmap/rest/<methodCall>?using=<using>&accountId=<accountId>");
    let me = format!("a{}", s.id(BOB).await);
    // As the app fills it in, and with a body that leaves out what it says.
    let url = format!("{}/jmap/rest/Mailbox/get?using=urn%3Aietf%3Aparams%3Ajmap%3Acore%2Curn%3Aietf%3Aparams%3Ajmap%3Amail&accountId={me}", s.base);
    let post = |body: Option<Value>| {
        let r = s.http.post(&url).basic_auth(BOB, Some(PASSWORD));
        async move { body.map_or(r.try_clone().unwrap(), |b| r.json(&b)).send().await.unwrap() }
    };
    let r: Value = post(None).await.json().await.unwrap();
    assert_eq!((&r["methodResponses"][0][0], &r["methodResponses"][0][2]), (&json!("Mailbox/get"), &json!("")), "{r}");
    assert!(!r["methodResponses"][0][1]["list"].as_array().unwrap().is_empty());
    let r: Value = post(Some(json!({"methodCalls": [["Mailbox/get", {"ids": []}, "7"]]}))).await.json().await.unwrap();
    assert_eq!((&r["methodResponses"][0][1]["list"], &r["methodResponses"][0][2]), (&json!([]), &json!("7")));
    assert_eq!(post(Some(json!({"methodCalls": [["Email/get", {}, "7"]]}))).await.status(), 400);
    assert_eq!(s.http.post(&url).send().await.unwrap().status(), 401);

    let bad = json!([["Mailbox/get", {"accountId": "a0"}, "0"]]);
    let r = jmap(&s, BOB, bad.clone(), &["urn:ietf:params:jmap:debug"]).await;
    assert_eq!(r["logs"][0]["level"], "warning");
    assert!(r["logs"][0]["message"].as_str().unwrap().starts_with("Mailbox/get: accountNotFound"), "{r}");
    assert!(jmap(&s, BOB, bad, &[]).await.get("logs").is_none());
}

#[tokio::test]
async fn a_domains_configuration_matches_its_record() {
    use base64::Engine;
    use sha2::Digest;
    let s = server().await;
    let get = |host: &'static str| s.http.get(format!("{}/.well-known/user-agent-configuration.json", s.base)).header("host", host).send();
    let r = get("ua-auto-config.example.test").await.unwrap();
    assert_eq!((r.status().as_u16(), r.headers()["content-type"].to_str().unwrap()), (200, "application/json"));
    let body = r.bytes().await.unwrap();
    let doc: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(doc["protocols"]["jmap"]["url"], "https://mail.example.test/.well-known/jmap");
    assert_eq!((&doc["protocols"]["imap"]["host"], &doc["authentication"]["password"]), (&json!("mx.example.test"), &json!(true)));
    assert_eq!(get("ua-auto-config.other.test").await.unwrap().status(), 404);

    let root = s.id("root@example.test").await;
    let (token, hash, prefix) = picacho_server::auth::generate_token();
    s.state.db.create_token(root, "test", &hash, &prefix, "admin", None).await.unwrap();
    let d = s.state.db.domain_by_name("example.test").await.unwrap().unwrap().id;
    let dns = s.http.get(format!("{}/api/v1/domains/{d}", s.base)).bearer_auth(token).send().await.unwrap().text().await.unwrap();
    let digest = base64::engine::general_purpose::STANDARD.encode(sha2::Sha256::digest(&body));
    assert!(dns.contains("_ua-auto-config.example.test") && dns.contains(&format!("v=UAAC1; a=sha256; d={digest}")), "{dns}");
}

const SHARING: (&str, &str) = ("content-type", "application/davsharing+xml; charset=utf-8");
const CAL: &str = "/dav/calendars/amy@example.test/default/";

fn share_body(href: &str, access: &str) -> String {
    format!("<?xml version=\"1.0\" encoding=\"utf-8\"?><d:share-resource xmlns:d=\"DAV:\"><d:sharee><d:href>{href}</d:href><d:share-access><d:{access}/></d:share-access></d:sharee></d:share-resource>")
}

fn reply(answer: &str) -> String {
    format!("<?xml version=\"1.0\" encoding=\"utf-8\"?><d:invite-reply xmlns:d=\"DAV:\"><d:{answer}/><d:create-in><d:href>/dav/calendars/bob@example.test/</d:href></d:create-in></d:invite-reply>")
}

/// Bob's invitations, by href.
async fn invitations(s: &Srv) -> Vec<String> {
    let out = s.props(BOB, "/dav/principals/bob@example.test/notifications/", "1", "<d:resourcetype/><d:getetag/>").await;
    out.split("href>").filter(|h| h.contains(".xml<")).map(|h| h.split('<').next().unwrap().to_string()).collect()
}

#[tokio::test]
async fn calendars_are_shared_by_invitation() {
    let s = server().await;
    s.props(BOB, "/dav/calendars/bob@example.test/", "0", "<d:resourcetype/>").await;
    let (_, h, _) = s.dav(AMY, "OPTIONS", CAL, &[], "").await;
    assert!(h["dav"].to_str().unwrap().split(", ").any(|c| c == "resource-sharing"));
    let out = s.props(BOB, "/dav/principals/bob@example.test/", "0", "<d:notification-URL/>").await;
    assert!(out.contains("/dav/principals/bob@example.test/notifications/"), "{out}");

    let (st, _, _) = s.dav(AMY, "POST", CAL, &[SHARING], &share_body("mailto:nobody@example.test", "read")).await;
    assert_eq!(st, 403);
    let (st, _, out) = s.dav(AMY, "POST", CAL, &[SHARING], &share_body("mailto:bob@example.test", "read-write")).await;
    assert_eq!(st, 204, "{out}");
    let invite = |s: &'static str| format!("<D:{s}/>");
    let seen = s.props(AMY, CAL, "0", "<d:invite/><d:share-access/>").await;
    assert!(seen.contains("/dav/principals/bob@example.test/") && seen.contains(&invite("invite-noresponse")) && seen.contains(&invite("shared-owner")), "{seen}");
    // Nothing is shared before Bob says so.
    assert_eq!(s.dav(BOB, "PROPFIND", CAL, &[("depth", "0")], "").await.0, 403);

    let at = invitations(&s).await;
    assert_eq!(at.len(), 1);
    let (st, h, text) = s.dav(BOB, "GET", &at[0], &[], "").await;
    assert!(st == 200 && h["content-type"].to_str().unwrap().starts_with("application/davnotification+xml"));
    for part in ["share-invite-notification", "invite-noresponse", "mailto:amy@example.test", CAL, "read-write", "calendar", ">Amy<"] {
        assert!(text.contains(part), "{part}: {text}");
    }
    assert_eq!(s.dav(AMY, "GET", &at[0], &[], "").await.0, 404);
    assert_eq!(s.dav(BOB, "POST", &at[0], &[SHARING], &reply("invite-accepted").replace("/calendars/", "/addressbooks/")).await.0, 403);
    let (st, h, _) = s.dav(BOB, "POST", &at[0], &[SHARING], &reply("invite-accepted")).await;
    assert_eq!((st, h["location"].to_str().unwrap()), (201, &*format!("https://mail.example.test{CAL}")));
    assert!(invitations(&s).await.is_empty());
    assert!(s.props(AMY, CAL, "0", "<d:invite/>").await.contains(&invite("invite-accepted")));
    // The app tells someone else's calendar by this.
    assert!(s.props(BOB, CAL, "0", "<d:share-access/>").await.contains(&invite("read-write")));
    let home = s.props(BOB, "/dav/principals/bob@example.test/", "0", "<c:calendar-home-set/>").await;
    assert!(home.contains("/dav/calendars/amy@example.test/"), "{home}");

    // Changed without asking again.
    assert_eq!(s.dav(AMY, "POST", CAL, &[SHARING], &share_body("/dav/principals/bob@example.test/", "read")).await.0, 204);
    assert!(invitations(&s).await.is_empty());
    assert!(s.props(BOB, CAL, "0", "<d:share-access/>").await.contains(&invite("read")));
    // Bob leaves; the calendar stays.
    assert_eq!(s.dav(BOB, "DELETE", CAL, &[], "").await.0, 204);
    assert_eq!(s.dav(BOB, "PROPFIND", CAL, &[("depth", "0")], "").await.0, 403);
    assert_eq!(s.dav(BOB, "DELETE", CAL, &[], "").await.0, 403);
    assert!(s.props(AMY, CAL, "0", "<d:invite/>").await.contains(&invite("invite-declined")));
}

#[tokio::test]
async fn invitations_are_declined_ignored_and_withdrawn() {
    let s = server().await;
    let share = |access: &'static str| {
        let s = &s;
        async move { assert_eq!(s.dav(AMY, "POST", CAL, &[SHARING], &share_body("mailto:bob@example.test", access)).await.0, 204) }
    };
    s.props(AMY, CAL, "0", "<d:invite/>").await;
    share("read").await;
    share("read").await;
    let at = invitations(&s).await;
    assert_eq!(at.len(), 1, "one, however often it's sent");
    assert_eq!(s.dav(BOB, "POST", &at[0], &[SHARING], &reply("invite-declined")).await.0, 204);
    assert!(invitations(&s).await.is_empty());
    assert!(s.props(AMY, CAL, "0", "<d:invite/>").await.contains("invite-declined"));
    // Asked again, and removed unanswered: Amy isn't told.
    share("read").await;
    let at = invitations(&s).await;
    assert_eq!(s.dav(BOB, "DELETE", &at[0], &[], "").await.0, 204);
    assert!(invitations(&s).await.is_empty());
    assert!(s.props(AMY, CAL, "0", "<d:invite/>").await.contains("invite-noresponse"));
    share("read").await;
    share("no-access").await;
    assert!(invitations(&s).await.is_empty());
    let seen = s.props(AMY, CAL, "0", "<d:invite/><d:share-access/>").await;
    assert!(!seen.contains("sharee") && seen.contains("not-shared"), "{seen}");
    // A grant made through the ACL answers the invitation.
    share("read").await;
    let acl = "<d:acl xmlns:d=\"DAV:\"><d:ace><d:principal><d:href>/dav/principals/bob@example.test/</d:href></d:principal><d:grant><d:privilege><d:read/></d:privilege></d:grant></d:ace></d:acl>";
    assert_eq!(s.dav(AMY, "ACL", CAL, &[], acl).await.0, 200);
    assert!(invitations(&s).await.is_empty());
    assert!(s.props(AMY, CAL, "0", "<d:invite/>").await.contains("invite-accepted"));
    // Not Bob's to share on, and off with sharing.
    assert_eq!(s.dav(BOB, "POST", CAL, &[SHARING], &share_body("mailto:root@example.test", "read")).await.0, 403);
    let mut st = (*s.state.settings()).clone();
    st.dav.sharing = false;
    s.state.save_settings(st).await.unwrap();
    assert_eq!(s.dav(AMY, "POST", CAL, &[SHARING], &share_body("mailto:bob@example.test", "read")).await.0, 403);
    assert_eq!(s.dav(BOB, "PROPFIND", "/dav/principals/bob@example.test/notifications/", &[("depth", "0")], "").await.0, 404);
}

#[tokio::test]
async fn calendars_keep_one_order() {
    let s = server().await;
    let home = "/dav/calendars/amy@example.test/";
    for c in ["a", "b", "c"] {
        assert_eq!(s.dav(AMY, "MKCALENDAR", &format!("{home}{c}/"), &[], "").await.0, 201);
    }
    let listed = || async {
        let out = s.props(AMY, home, "1", "<d:ordering-type/>").await;
        assert!(out.contains("DAV:custom"), "{out}");
        let at = |c: &str| out.find(&format!("amy@example.test/{c}/<")).unwrap();
        let mut names = ["a", "b", "c", "default"];
        names.sort_by_key(|c| at(c));
        names.join(" ")
    };
    assert_eq!(listed().await, "a b c default");
    let (_, h, _) = s.dav(AMY, "OPTIONS", home, &[], "").await;
    assert!(h["dav"].to_str().unwrap().contains("ordered-collections"));
    let patch = |member: &str, place: &str| format!("<?xml version=\"1.0\" encoding=\"utf-8\"?><d:orderpatch xmlns:d=\"DAV:\"><d:order-member><d:segment>{member}</d:segment><d:position>{place}</d:position></d:order-member></d:orderpatch>");
    let after_b = "<d:after><d:segment>b</d:segment></d:after>";
    assert_eq!(s.dav(AMY, "ORDERPATCH", home, &[], &patch("a", after_b)).await.0, 200);
    assert_eq!(listed().await, "b a c default");
    // Apple's number and JMAP's say the same.
    assert!(s.props(AMY, &format!("{home}a/"), "0", "<a:calendar-order/>").await.contains(">1<"));
    let r = jmap(&s, AMY, json!([["Calendar/get", {"accountId": format!("a{}", s.id(AMY).await)}, "0"]]), &["urn:ietf:params:jmap:calendars"]).await;
    let orders: Vec<i64> = r["methodResponses"][0][1]["list"].as_array().unwrap().iter().filter(|c| c["name"] == "c").map(|c| c["sortOrder"].as_i64().unwrap()).collect();
    assert_eq!(orders, [2], "{r}");
    let number = "<d:propertyupdate xmlns:d=\"DAV:\" xmlns:a=\"http://apple.com/ns/ical/\"><d:set><d:prop><a:calendar-order>-5</a:calendar-order></d:prop></d:set></d:propertyupdate>";
    assert_eq!(s.dav(AMY, "PROPPATCH", &format!("{home}default/"), &[], number).await.0, 207);
    assert_eq!(listed().await, "default b a c");

    let (st, _, out) = s.dav(AMY, "ORDERPATCH", home, &[], &patch("nope", "<d:first/>")).await;
    assert!(st == 403 && out.contains("segment-must-identify-member"), "{out}");
    let (st, _, out) = s.dav(AMY, "ORDERPATCH", "/dav/files/amy@example.test/", &[], &patch("a", "<d:first/>")).await;
    assert!(st == 403 && out.contains("collection-must-be-ordered"), "{out}");
    assert_eq!(s.dav(AMY, "DELETE", &format!("{home}c/"), &[], "").await.0, 204);
    assert_eq!(s.dav(AMY, "MKCALENDAR", &format!("{home}c/"), &[("position", "before a")], "").await.0, 201);
    assert_eq!(listed().await, "default b c a");
    assert_eq!(s.dav(AMY, "MKCALENDAR", &format!("{home}d/"), &[("position", "after nope")], "").await.0, 403);
    assert_eq!(s.dav(AMY, "PUT", "/dav/files/amy@example.test/x.txt", &[("position", "first")], "x").await.0, 409);
}

#[tokio::test]
async fn the_directory_can_be_for_searching_only() {
    let s = server().await;
    let of = || async {
        (
            s.props(BOB, "/dav/principals/bob@example.test/", "0", "<cr:directory-gateway/>").await.contains("/dav/addressbooks/bob@example.test/directory/"),
            s.props(BOB, "/dav/addressbooks/bob@example.test/directory/", "0", "<d:resourcetype/>").await.contains("CR:directory/"),
        )
    };
    let mut st = (*s.state.settings()).clone();
    st.directory.enabled = true;
    s.state.save_settings(st.clone()).await.unwrap();
    assert_eq!(of().await, (false, false));
    st.directory.search_only = true;
    s.state.save_settings(st).await.unwrap();
    assert_eq!(of().await, (true, true));
}

// ------------------------------------------------- Sieve body actions

const WITH_EXE: &str = "From: Amy <amy@example.test>\r\nTo: bob@example.test\r\nSubject: tool\r\nMessage-ID: <x@x>\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"b\"\r\n\r\n--b\r\nContent-Type: text/plain; charset=iso-8859-1\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nGr=FC=DFe\r\n--b\r\nContent-Type: application/x-msdownload\r\nContent-Disposition: attachment; filename=\"a.exe\"\r\n\r\nMZ\r\n--b--\r\n";

async fn flags(s: &Srv, email: &str, folder: &str) -> Vec<String> {
    let m = s.state.db.mailbox(s.id(email).await, folder).await.unwrap().unwrap();
    s.state.db.messages_by_uids(m.id, 0, i64::from(u32::MAX)).await.unwrap().into_iter().map(|r| r.flags).collect()
}

#[tokio::test]
async fn sieve_changes_message_bodies() {
    let s = server().await;
    let v = session(&s, BOB).await;
    let mail_caps = v["accounts"].as_object().unwrap().values().next().unwrap()["accountCapabilities"].to_string();
    let sieve = spawn_listener(s.state.clone(), "127.0.0.1:0".parse().unwrap(), Proto::ManageSieve).await.unwrap();
    let mut r = BufReader::new(TcpStream::connect(sieve).await.unwrap());
    let mut greeting = String::new();
    while !greeting.lines().last().is_some_and(|l| l.starts_with("OK")) {
        assert!(r.read_line(&mut greeting).await.unwrap() > 0, "{greeting}");
    }
    for e in ["extracttext", "replace", "enclose", "convert"] {
        assert!(mail_caps.contains(&format!("\"{e}\"")) && greeting.contains(&format!(" {e}")), "{e}: {greeting} {mail_caps}");
    }
    s.script(BOB, "require [\"foreverypart\", \"mime\", \"variables\", \"extracttext\", \"replace\", \"enclose\", \"convert\", \"fileinto\", \"mailbox\", \"copy\", \"imap4flags\"];
foreverypart {
  if header :mime :type \"Content-Type\" \"text\" { extracttext :first 5 :upper \"said\"; }
  if header :mime :param \"filename\" :matches \"Content-Disposition\" \"*.exe\" { replace \"Removed.\"; }
}
if not convert \"text/plain\" \"text/plain\" [\"charset=utf-8\"] { addflag \"Failed\"; }
fileinto :create \"Clean/${said}\";
redirect :copy \"c@elsewhere.test\";
enclose :subject \"Look out\" \"This had a program in it.\";
redirect :copy \"d@elsewhere.test\";
keep;").await;
    s.deliver(BOB, WITH_EXE).await;
    let clean = s.folder(BOB, "Clean/GR&ANw-SSE").await.remove(0);
    assert!(clean.contains("Subject: tool\r\n") && clean.contains("R3LDvMOfZQ==") && clean.contains("UmVtb3ZlZC4=") && !clean.contains("a.exe"), "{clean}");
    let inbox = s.folder(BOB, "INBOX").await.remove(0);
    assert!(inbox.starts_with(&format!("From: <{BOB}>\r\n")) && inbox.contains("Subject: Look out\r\n") && inbox.contains(&clean), "{inbox}");
    // Bob sent himself nothing: the server's words don't speak for Amy.
    assert_eq!(flags(&s, BOB, "INBOX").await, ["$hasattachment"]);
    // Neither redirect has the cover.
    let q = s.state.db.list_queue().await.unwrap();
    assert_eq!(q.len(), 2);
    for item in q {
        assert_eq!(String::from_utf8_lossy(&s.state.blobs.get(&item.blob).await.unwrap()), clean);
    }
    // A script that fails leaves the message as it came.
    s.script(BOB, "require [\"replace\", \"variables\"]; replace \"x\"; set \"f\" \"nobody\"; replace :from \"${f}\" \"y\";").await;
    s.deliver(BOB, WITH_EXE).await;
    assert!(s.folder(BOB, "INBOX").await[1].ends_with(WITH_EXE));
}

#[tokio::test]
async fn imapsieve_changes_bodies_of_copies_only() {
    let s = server().await;
    let mut c = Imap::login(&s, BOB).await;
    c.ok("CREATE Copies").await;
    let script = "require [\"imapsieve\", \"replace\", \"enclose\", \"fileinto\", \"copy\", \"imap4flags\"]; replace \"short\"; fileinto :copy :flags [\"$istrusted\", \"Mine\"] \"Copies\"; enclose \"e\"; setflag \"$autosent\";";
    s.state.db.sieve_put(s.id(BOB).await, "cut", script).await.unwrap();
    c.ok("SETMETADATA INBOX (/shared/imapsieve/script \"cut\")").await;
    c.ok(&format!("APPEND INBOX (\\Seen $hasattachment $istrusted) {{{}+}}\r\n{WITH_EXE}", WITH_EXE.len())).await;
    let copies = s.folder(BOB, "Copies").await;
    assert!(copies.len() == 1 && copies[0].contains("Subject: tool\r\n") && copies[0].ends_with("\r\n\r\nshort\r\n"), "{copies:?}");
    assert_eq!(flags(&s, BOB, "Copies").await, ["Mine $hasnoattachment"]);
    assert_eq!(s.folder(BOB, "INBOX").await, [WITH_EXE]);
    assert_eq!(flags(&s, BOB, "INBOX").await, ["$hasattachment $istrusted"]);
}
