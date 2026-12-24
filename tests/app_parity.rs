//! What the Picacho app can use of a server and this one was missing, each
//! in the form the app sends it (its docs/SYNCHRONIZATION.md): Sieve's
//! ihave, editheader, duplicate and annotations; OBJECTID+, SETQUOTA and
//! Memos; the JMAP session's owners, REST calls and logs; PACC; and
//! calendars shared by invitation (over JMAP too) and kept in order.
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

    // An error inside the server: a reference to its log, not its text.
    sqlx::query("DROP TABLE vacation").execute(&s.state.db.pool).await.unwrap();
    let broken = json!([["VacationResponse/get", {"accountId": me, "ids": null}, "0"]]);
    let r = jmap(&s, BOB, broken, &["urn:ietf:params:jmap:debug", "urn:ietf:params:jmap:vacationresponse"]).await;
    let e = &r["methodResponses"][0][1];
    let said = e["description"].as_str().unwrap_or_else(|| panic!("{r}"));
    assert!(e["type"] == "serverFail" && said.starts_with("Internal error, reference "), "{r}");
    assert_eq!((&r["logs"][0]["level"], r["logs"][0]["message"].as_str()), (&json!("error"), Some(format!("VacationResponse/get: serverFail: {said}").as_str())));
    assert!(!r.to_string().contains("no such table"), "{r}");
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

/// The answers among Amy's notifications, by href.
async fn answers(s: &Srv) -> Vec<String> {
    let out = s.props(AMY, "/dav/principals/amy@example.test/notifications/", "1", "<d:notificationtype/>").await;
    out.split("<D:response>").filter(|r| r.contains("<D:share-reply-notification/>")).map(|r| r.split("href>").nth(1).unwrap().split('<').next().unwrap().to_string()).collect()
}

#[tokio::test]
async fn owners_hear_what_was_answered() {
    let s = server().await;
    // A database from before there were answers gets its table on start.
    sqlx::query("DROP TABLE dav_invite_replies").execute(&s.state.db.pool).await.unwrap();
    picacho_server::dbx::migrate(&s.state.db, false).await.unwrap();
    s.props(AMY, CAL, "0", "<d:invite/>").await;
    s.props(BOB, "/dav/calendars/bob@example.test/", "0", "<d:resourcetype/>").await;
    let answer = |what: &'static str, comment: String| {
        let s = &s;
        async move {
            assert_eq!(s.dav(AMY, "POST", CAL, &[SHARING], &share_body("mailto:bob@example.test", "read")).await.0, 204);
            let at = invitations(s).await;
            let body = reply(what).replace("</d:invite-reply>", &format!("<d:comment>{comment}</d:comment></d:invite-reply>"));
            assert!(matches!(s.dav(BOB, "POST", &at[0], &[SHARING], &body).await.0, 201 | 204));
        }
    };
    answer("invite-declined", "Not &lt;now&gt;".into()).await;
    let first = answers(&s).await;
    assert_eq!(first.len(), 1);
    let (st, h, text) = s.dav(AMY, "GET", &first[0], &[], "").await;
    assert!(st == 200 && h["content-type"].to_str().unwrap().starts_with("application/davnotification+xml") && h.contains_key("etag"));
    for part in ["<D:share-reply-notification>", "<D:href>mailto:bob@example.test</D:href>", "<D:invite-declined/>", CAL, "Not &lt;now&gt;"] {
        assert!(text.contains(part), "{part}: {text}");
    }
    // Hers alone, and there's nothing to answer.
    let as_bob = first[0].replace(AMY, BOB);
    for (user, path) in [(BOB, &first[0]), (BOB, &as_bob)] {
        assert_eq!(s.dav(user, "GET", path, &[], "").await.0, 404);
        assert_eq!(s.dav(user, "DELETE", path, &[], "").await.0, 404);
    }
    assert_eq!(s.dav(AMY, "POST", &first[0], &[SHARING], &reply("invite-accepted")).await.0, 405);

    // A new answer takes the last one's place; a long comment is cut.
    answer("invite-accepted", "x".repeat(5000)).await;
    let second = answers(&s).await;
    assert!(second.len() == 1 && second != first, "{second:?}");
    let text = s.dav(AMY, "GET", &second[0], &[], "").await.2;
    assert!(text.contains("<D:invite-accepted/>") && text.contains(&"x".repeat(1000)) && !text.contains(&"x".repeat(1001)), "{text}");
    // Read-only calendar apps see it and can't remove it; contacts apps don't.
    let token = |scopes: &'static str| {
        let s = &s;
        async move {
            let (token, hash, prefix) = picacho_server::auth::generate_token();
            s.state.db.create_token(s.id(AMY).await, "app", &hash, &prefix, scopes, None).await.unwrap();
            token
        }
    };
    for (scopes, get, delete) in [("caldav:read", 200, 403), ("carddav", 404, 404)] {
        let t = token(scopes).await;
        let ask = |m: reqwest::Method| s.http.request(m, format!("{}{}", s.base, second[0])).bearer_auth(&t).send();
        assert_eq!((ask(reqwest::Method::GET).await.unwrap().status().as_u16(), ask(reqwest::Method::DELETE).await.unwrap().status().as_u16()), (get, delete), "{scopes}");
    }
    assert_eq!(s.dav(AMY, "DELETE", &second[0], &[], "").await.0, 204);
    assert!(answers(&s).await.is_empty());

    // Removed unanswered: she isn't told (§4.7.2).
    assert_eq!(s.dav(BOB, "DELETE", CAL, &[], "").await.0, 204);
    assert_eq!(s.dav(AMY, "POST", CAL, &[SHARING], &share_body("mailto:bob@example.test", "read")).await.0, 204);
    assert_eq!(s.dav(BOB, "DELETE", &invitations(&s).await[0], &[], "").await.0, 204);
    assert!(answers(&s).await.is_empty());
}

fn acl(who: &str, privileges: &str) -> String {
    format!("<d:acl xmlns:d=\"DAV:\" xmlns:c=\"urn:ietf:params:xml:ns:caldav\"><d:ace><d:principal><d:href>/dav/principals/{who}/</d:href></d:principal><d:grant>{privileges}</d:grant></d:ace></d:acl>")
}

const READ: &str = "<d:privilege><d:read/></d:privilege>";

/// `dav.ask_before_sharing`: what's shared by ACL or JMAP waits for a yes.
#[tokio::test]
async fn people_can_be_asked_before_sharing() {
    let s = server().await;
    s.props(AMY, CAL, "0", "<d:invite/>").await;
    s.props(BOB, "/dav/calendars/bob@example.test/", "0", "<d:resourcetype/>").await;
    let mut st = (*s.state.settings()).clone();
    assert!(!st.dav.ask_before_sharing, "off unless turned on");
    st.dav.ask_before_sharing = true;
    s.state.save_settings(st).await.unwrap();
    let (amy, pb, pr) = (format!("a{}", s.id(AMY).await), format!("P{}", s.id(BOB).await), format!("P{}", s.id("root@example.test").await));
    let bob_reads = || async { s.dav(BOB, "PROPFIND", CAL, &[("depth", "0")], "").await.0 == 207 };

    // The ACL method: 202, and not in the ACL yet.
    assert_eq!(s.dav(AMY, "ACL", CAL, &[], &acl(BOB, READ)).await.0, 202);
    let seen = s.props(AMY, CAL, "0", "<d:acl/><d:invite/>").await;
    assert!(seen.contains("invite-noresponse") && !seen.contains("<D:ace><D:principal><D:href>"), "{seen}");
    assert!(!bob_reads().await);
    let at = invitations(&s).await;
    assert_eq!(at.len(), 1);
    // Sent again it's the same one, and what Bob removed stays removed.
    assert_eq!(s.dav(AMY, "ACL", CAL, &[], &acl(BOB, READ)).await.0, 202);
    assert_eq!(invitations(&s).await, at);
    assert_eq!(s.dav(BOB, "DELETE", &at[0], &[], "").await.0, 204);
    assert_eq!(s.dav(AMY, "ACL", CAL, &[], &acl(BOB, READ)).await.0, 202);
    assert!(invitations(&s).await.is_empty());
    // Free/busy alone isn't an invitation, and takes one back.
    assert_eq!(s.dav(AMY, "ACL", CAL, &[], &acl(BOB, "<d:privilege><c:read-free-busy/></d:privilege>")).await.0, 200);
    let seen = s.props(AMY, CAL, "0", "<d:acl/><d:invite/>").await;
    assert!(seen.contains("read-free-busy") && !seen.contains("<D:sharee>"), "{seen}");
    assert_eq!(s.dav(AMY, "ACL", CAL, &[], "<d:acl xmlns:d=\"DAV:\"/>").await.0, 200);

    // JMAP says who it's shared with so far.
    let cals = ["urn:ietf:params:jmap:calendars"];
    let id = jmap(&s, AMY, json!([["Calendar/get", {"accountId": amy, "ids": null}, "0"]]), &cals).await["methodResponses"][0][1]["list"][0]["id"].as_str().unwrap().to_string();
    let set = |patch: Value| {
        let (s, id, amy) = (&s, &id, &amy);
        async move { jmap(s, AMY, json!([["Calendar/set", {"accountId": amy, "update": {id: patch}}, "0"]]), &cals).await["methodResponses"][0][1].take() }
    };
    let read = json!({"mayReadItems": true});
    let r = set(json!({"shareWith": {&pb: read}})).await;
    assert_eq!(r["updated"][&id], json!({"shareWith": null}), "{r}");
    assert!(!bob_reads().await && invitations(&s).await.len() == 1);
    // Someone else is asked too: a list without Bob, who isn't shown, keeps his.
    let r = set(json!({"shareWith": {&pr: read}})).await;
    assert_eq!(r["updated"][&id], json!({"shareWith": null}), "{r}");
    assert_eq!(invitations(&s).await.len(), 1);
    // Taken back by name, or with everyone's.
    let r = set(json!({format!("shareWith/{pb}"): null})).await;
    assert_eq!(r["updated"][&id], Value::Null, "{r}");
    assert!(invitations(&s).await.is_empty() && s.props(AMY, CAL, "0", "<d:invite/>").await.contains("root@example.test"));
    set(json!({"shareWith": {&pb: read}})).await;
    set(json!({"shareWith": null})).await;
    assert!(invitations(&s).await.is_empty() && !s.props(AMY, CAL, "0", "<d:invite/>").await.contains("<D:sharee>"));

    // Accepted, it's his, and changing it asks nothing more.
    set(json!({"shareWith": {&pb: read}})).await;
    assert_eq!(s.dav(BOB, "POST", &invitations(&s).await[0], &[SHARING], &reply("invite-accepted")).await.0, 201);
    assert!(bob_reads().await && answers(&s).await.len() == 1);
    let r = set(json!({format!("shareWith/{pb}/mayWriteAll"): true})).await;
    assert_eq!(r["updated"][&id], Value::Null, "{r}");
    assert!(invitations(&s).await.is_empty() && s.props(BOB, CAL, "0", "<d:share-access/>").await.contains("read-write"));

    // Made shared: the answer says it isn't yet. Address books alike.
    for (kind, read) in [("Calendar", "mayReadItems"), ("AddressBook", "mayRead")] {
        let r = jmap(&s, AMY, json!([[format!("{kind}/set"), {"accountId": amy, "create": {"n": {"name": "New", "shareWith": {&pb: {read: true}}}}}, "0"]]), &["urn:ietf:params:jmap:calendars", "urn:ietf:params:jmap:contacts"]).await;
        let made = &r["methodResponses"][0][1]["created"]["n"];
        assert!(made["id"].is_string() && made["shareWith"].is_null() && made.get("shareWith").is_some(), "{r}");
    }
    assert_eq!(invitations(&s).await.len(), 2);
}

/// What someone accepted is an account of theirs over JMAP, as its grant
/// says, and gone when they leave.
#[tokio::test]
async fn accepted_calendars_are_reached_over_jmap() {
    let s = server().await;
    let event = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VEVENT\r\nUID:e@x\r\nDTSTAMP:20261101T120000Z\r\nDTSTART:20261124T090000Z\r\nDTEND:20261124T100000Z\r\nSUMMARY:Plan\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
    assert_eq!(s.dav(AMY, "PUT", &format!("{CAL}e.ics"), &[("content-type", "text/calendar")], event).await.0, 201);
    assert_eq!(s.dav(AMY, "MKCALENDAR", "/dav/calendars/amy@example.test/private/", &[], "").await.0, 201);
    let amy = format!("a{}", s.id(AMY).await);
    let calls = json!([["Calendar/get", {"accountId": amy, "ids": null}, "0"], ["CalendarEvent/query", {"accountId": amy}, "1"], ["CalendarEvent/get", {"accountId": amy, "ids": null}, "2"]]);
    let cals = ["urn:ietf:params:jmap:calendars"];
    s.props(BOB, "/dav/calendars/bob@example.test/", "0", "<d:resourcetype/>").await;
    assert_eq!(s.dav(AMY, "POST", CAL, &[SHARING], &share_body("mailto:bob@example.test", "read")).await.0, 204);
    assert!(session(&s, BOB).await["accounts"].get(&amy).is_none(), "not before he accepts");
    assert_eq!(s.dav(BOB, "POST", &invitations(&s).await[0], &[SHARING], &reply("invite-accepted")).await.0, 201);

    let account = session(&s, BOB).await["accounts"][&amy].take();
    assert!(account["isPersonal"] == false && account["isReadOnly"] == true && account["accountCapabilities"].get(cals[0]).is_some(), "{account}");
    let r = jmap(&s, BOB, calls.clone(), &cals).await["methodResponses"].take();
    let (list, events) = (r[0][1]["list"].as_array().unwrap(), r[2][1]["list"].as_array().unwrap());
    assert!(list.len() == 1 && list[0]["myRights"]["mayReadItems"] == true && list[0]["myRights"]["mayWriteAll"] == false, "{r}");
    assert!(events.len() == 1 && events[0]["title"] == "Plan" && r[1][1]["ids"] == json!([events[0]["id"]]), "{r}");
    let id = events[0]["id"].as_str().unwrap();
    let rename = json!([["CalendarEvent/set", {"accountId": amy, "update": {id: {"title": "Changed"}}}, "0"]]);
    assert_eq!(jmap(&s, BOB, rename.clone(), &cals).await["methodResponses"][0][1]["notUpdated"][id]["type"], "forbidden");
    assert_eq!(s.dav(AMY, "POST", CAL, &[SHARING], &share_body("mailto:bob@example.test", "read-write")).await.0, 204);
    assert!(jmap(&s, BOB, rename, &cals).await["methodResponses"][0][1]["updated"].get(id).is_some());
    assert!(s.dav(AMY, "GET", &format!("{CAL}e.ics"), &[], "").await.2.contains("SUMMARY:Changed"));

    assert_eq!(s.dav(BOB, "DELETE", CAL, &[], "").await.0, 204);
    assert_eq!(jmap(&s, BOB, calls, &cals).await["methodResponses"][0][1]["type"], "accountNotFound");
}

const INVITES: &str = "https://pinal.tech/jmap/share-invitations";
const USING: [&str; 4] = [INVITES, "urn:ietf:params:jmap:calendars", "urn:ietf:params:jmap:contacts", "urn:ietf:params:jmap:tasks"];

/// One method on the sign-in's own account.
async fn one(s: &Srv, user: &str, method: &str, mut args: Value) -> Value {
    args["accountId"] = json!(format!("a{}", s.id(user).await));
    jmap(s, user, json!([[method, args, "0"]]), &USING).await["methodResponses"][0][1].take()
}

async fn invite_bob(s: &Srv, access: &'static str) {
    assert_eq!(s.dav(AMY, "POST", CAL, &[SHARING], &share_body("mailto:bob@example.test", access)).await.0, 204);
}

async fn all(s: &Srv, user: &str, kind: &str) -> Vec<Value> {
    one(s, user, &format!("{kind}/get"), json!({"ids": null})).await["list"].as_array().unwrap().clone()
}

/// Asked, answered and told of it, all over JMAP.
#[tokio::test]
async fn invitations_are_answered_over_jmap() {
    let s = server().await;
    let mut st = (*s.state.settings()).clone();
    st.dav.ask_before_sharing = true;
    s.state.save_settings(st.clone()).await.unwrap();
    let (amy, pb) = (format!("a{}", s.id(AMY).await), format!("P{}", s.id(BOB).await));
    let v = session(&s, BOB).await;
    let bob = v["primaryAccounts"][INVITES].as_str().unwrap().to_string();
    assert!(v["capabilities"][INVITES].is_object() && v["accounts"][&bob]["accountCapabilities"][INVITES]["maxCommentLength"] == 1000, "{v}");
    // Only for apps that ask for it, and in one's own account.
    let r = jmap(&s, BOB, json!([["ShareInvitation/get", {"accountId": bob, "ids": null}, "0"]]), &USING[1..]).await;
    assert_eq!(r["methodResponses"][0][1]["type"], "unknownMethod");
    let r = jmap(&s, BOB, json!([["ShareInvitation/get", {"accountId": amy, "ids": null}, "0"]]), &USING).await;
    assert_eq!(r["methodResponses"][0][1]["type"], "accountNotFound");

    let (bobs, amys) = (one(&s, BOB, "ShareInvitation/get", json!({"ids": []})).await["state"].take(), one(&s, AMY, "ShareInvitationAnswer/get", json!({"ids": []})).await["state"].take());
    let cal = one(&s, AMY, "Calendar/get", json!({"ids": null})).await["list"][0]["id"].as_str().unwrap().to_string();
    one(&s, AMY, "Calendar/set", json!({"update": {&cal: {"shareWith": {&pb: {"mayReadItems": true, "mayWriteAll": true}}}}})).await;
    let r = one(&s, BOB, "ShareInvitation/changes", json!({"sinceState": bobs})).await;
    let id = r["created"][0].as_str().unwrap().to_string();
    assert!(r["created"].as_array().unwrap().len() == 1 && r["updated"] == json!([]) && r["destroyed"] == json!([]), "{r}");
    assert_eq!(one(&s, BOB, "ShareInvitation/query", json!({"calculateTotal": true})).await["ids"], json!([id]));
    // Pushed to whoever listens, from where they left off.
    let events = s.http.get(format!("{}/jmap/eventsource?types=ShareInvitation&closeafter=state&ping=0", s.base)).header("last-event-id", bobs.as_str().unwrap()).basic_auth(BOB, Some(PASSWORD)).send().await.unwrap().text().await.unwrap();
    assert!(events.contains("StateChange") && events.contains("\"ShareInvitation\":"), "{events}");
    let i = all(&s, BOB, "ShareInvitation").await.remove(0);
    assert!(i["id"] == json!(id) && i["owner"] == json!({"name": "Amy", "email": AMY, "principalId": format!("P{}", &amy[1..])}) && i["comment"].is_null(), "{i}");
    assert!(i["objectType"] == "Calendar" && i["objectAccountId"] == json!(amy) && i["objectId"] == json!(cal) && i["rights"]["mayWriteAll"] == true && i["rights"]["mayShare"] == false, "{i}");
    // No right has changed, so the standard type says nothing.
    assert_eq!(all(&s, BOB, "ShareNotification").await, Vec::<Value>::new());
    assert!(session(&s, BOB).await["accounts"].get(&amy).is_none());

    // Nobody else's to see or answer.
    let yes = json!({"accept": true, "comment": " Yes <please> "});
    for who in [AMY, "root@example.test"] {
        assert_eq!(one(&s, who, "ShareInvitation/get", json!({"ids": [id]})).await["notFound"], json!([id]));
        assert_eq!(one(&s, who, "ShareInvitation/respond", json!({"responses": {&id: yes}})).await["notResponded"][&id]["type"], "notFound");
        assert_eq!(one(&s, who, "ShareInvitation/set", json!({"destroy": [id]})).await["notDestroyed"][&id]["type"], "notFound");
    }
    let r = one(&s, BOB, "ShareInvitation/set", json!({"create": {"n": {}}, "update": {&id: {"accept": true}}})).await;
    assert!(r["notCreated"]["n"]["type"] == "forbidden" && r["notUpdated"][&id]["type"] == "forbidden", "{r}");
    let r = one(&s, BOB, "ShareInvitation/respond", json!({"responses": {&id: {"accept": "yes"}, "I0": yes, "x": yes}})).await;
    assert!(r["responded"] == json!({}) && r["notResponded"][&id]["type"] == "invalidProperties" && r["notResponded"]["I0"]["type"] == "notFound" && r["notResponded"]["x"]["type"] == "notFound", "{r}");

    let before = one(&s, BOB, "ShareInvitation/get", json!({"ids": []})).await["state"].take();
    let r = one(&s, BOB, "ShareInvitation/respond", json!({"responses": {&id: yes}})).await;
    assert_eq!(r["responded"][&id], json!({"objectAccountId": amy, "objectId": cal}), "{r}");
    assert!(r["oldState"] == before && r["newState"] != before, "{r}");
    assert!(session(&s, BOB).await["accounts"].get(&amy).is_some() && invitations(&s).await.is_empty());
    assert_eq!(all(&s, BOB, "ShareNotification").await[0]["newRights"]["mayWriteAll"], true);
    assert_eq!(one(&s, BOB, "ShareInvitation/changes", json!({"sinceState": before})).await["destroyed"], json!([id]));
    // It came and went since the first look.
    let r = one(&s, BOB, "ShareInvitation/changes", json!({"sinceState": bobs})).await;
    assert!(r["created"] == json!([]) && r["destroyed"] == json!([]), "{r}");
    assert_eq!(one(&s, BOB, "ShareInvitation/respond", json!({"responses": {&id: yes}})).await["notResponded"][&id]["type"], "notFound");

    // Amy hears, over both protocols.
    let r = one(&s, AMY, "ShareInvitationAnswer/changes", json!({"sinceState": amys})).await;
    let a = all(&s, AMY, "ShareInvitationAnswer").await.remove(0);
    assert!(r["created"] == json!([a["id"]]) && a["accepted"] == true && a["comment"] == "Yes <please>" && a["objectId"] == json!(cal), "{r} {a}");
    assert_eq!(a["answeredBy"], json!({"name": "Bob", "email": BOB, "principalId": pb}));
    assert_eq!(answers(&s).await.len(), 1);
    assert!(all(&s, BOB, "ShareInvitationAnswer").await.is_empty());
    assert_eq!(one(&s, BOB, "ShareInvitationAnswer/set", json!({"destroy": [a["id"]]})).await["notDestroyed"][a["id"].as_str().unwrap()]["type"], "notFound");
    assert_eq!(one(&s, AMY, "ShareInvitationAnswer/respond", json!({"responses": {}})).await["type"], "unknownMethod");
    assert_eq!(one(&s, AMY, "ShareInvitationAnswer/set", json!({"destroy": [a["id"]]})).await["destroyed"], json!([a["id"]]));
    assert!(answers(&s).await.is_empty());

    // Off with sharing.
    st.dav.sharing = false;
    s.state.save_settings(st).await.unwrap();
    assert!(session(&s, BOB).await["capabilities"].get(INVITES).is_none());
    assert_eq!(one(&s, BOB, "ShareInvitation/get", json!({"ids": null})).await["type"], "accountNotSupportedByMethod");
}

#[tokio::test]
async fn jmap_follows_invitations_as_they_change() {
    let s = server().await;
    s.props(BOB, "/dav/calendars/bob@example.test/", "0", "<d:resourcetype/>").await;
    s.props(AMY, CAL, "0", "<d:invite/>").await;
    let since = |user: &'static str, kind: &'static str, state: Value| {
        let s = &s;
        async move {
            let r = one(s, user, &format!("{kind}/changes"), json!({"sinceState": state})).await;
            let n = |k: &str| r[k].as_array().unwrap_or_else(|| panic!("{r}")).len();
            ((n("created"), n("updated"), n("destroyed")), r["newState"].clone())
        }
    };
    let start = one(&s, BOB, "ShareInvitation/get", json!({"ids": null})).await["state"].take();
    invite_bob(&s, "read").await;
    let id = all(&s, BOB, "ShareInvitation").await[0]["id"].as_str().unwrap().to_string();
    let (n, state) = since(BOB, "ShareInvitation", start).await;
    assert_eq!(n, (1, 0, 0));
    // More offered, then the calendar renamed.
    invite_bob(&s, "read-write").await;
    let (n, state) = since(BOB, "ShareInvitation", state).await;
    assert_eq!(n, (0, 1, 0));
    let name = "<d:propertyupdate xmlns:d=\"DAV:\"><d:set><d:prop><d:displayname>Plans</d:displayname></d:prop></d:set></d:propertyupdate>";
    assert_eq!(s.dav(AMY, "PROPPATCH", CAL, &[], name).await.0, 207);
    let (n, state) = since(BOB, "ShareInvitation", state).await;
    assert_eq!(n, (0, 1, 0));
    let i = all(&s, BOB, "ShareInvitation").await.remove(0);
    assert!(i["name"] == "Plans" && i["rights"]["mayWriteAll"] == true, "{i}");
    // Declined: Amy hears; asked again it comes back.
    let r = one(&s, BOB, "ShareInvitation/respond", json!({"responses": {&id: {"accept": false, "comment": "Not now"}}})).await;
    assert!(r["responded"].get(&id).is_some_and(Value::is_null), "{r}");
    let a = all(&s, AMY, "ShareInvitationAnswer").await.remove(0);
    assert!(a["accepted"] == false && a["comment"] == "Not now", "{a}");
    assert!(s.props(AMY, CAL, "0", "<d:invite/>").await.contains("invite-declined"));
    let (n, state) = since(BOB, "ShareInvitation", state).await;
    assert_eq!(n, (0, 0, 1));
    invite_bob(&s, "read").await;
    let (n, state) = since(BOB, "ShareInvitation", state).await;
    assert_eq!(n, (1, 0, 0));
    // Withdrawn; removed unanswered, which Amy doesn't hear of; given it by ACL.
    invite_bob(&s, "no-access").await;
    let (n, state) = since(BOB, "ShareInvitation", state).await;
    assert_eq!(n, (0, 0, 1));
    let heard = one(&s, AMY, "ShareInvitationAnswer/get", json!({"ids": []})).await["state"].take();
    invite_bob(&s, "read").await;
    let i = all(&s, BOB, "ShareInvitation").await.remove(0);
    assert_eq!(one(&s, BOB, "ShareInvitation/set", json!({"destroy": [i["id"]]})).await["destroyed"], json!([i["id"]]));
    let (n, state) = since(BOB, "ShareInvitation", state).await;
    assert!(n == (0, 0, 0) && since(AMY, "ShareInvitationAnswer", heard).await.0 == (0, 0, 0));
    invite_bob(&s, "read").await;
    let (_, state) = since(BOB, "ShareInvitation", state).await;
    assert_eq!(s.dav(AMY, "ACL", CAL, &[], &acl(BOB, READ)).await.0, 200);
    let (n, state) = since(BOB, "ShareInvitation", state).await;
    assert_eq!(n, (0, 0, 1));

    // Gone with what it was to, or with the one who asked.
    let work = "/dav/calendars/amy@example.test/work/";
    assert_eq!(s.dav(AMY, "MKCALENDAR", work, &[], "").await.0, 201);
    assert_eq!(s.dav(AMY, "MKCALENDAR", "/dav/calendars/amy@example.test/more/", &[], "").await.0, 201);
    for c in ["work", "more"] {
        assert_eq!(s.dav(AMY, "POST", &format!("/dav/calendars/amy@example.test/{c}/"), &[SHARING], &share_body("mailto:bob@example.test", "read")).await.0, 204);
    }
    let (n, state) = since(BOB, "ShareInvitation", state).await;
    assert_eq!(n, (2, 0, 0));
    let r = one(&s, BOB, "ShareInvitation/query", json!({"limit": 1, "position": -1, "sort": [{"property": "created"}]})).await;
    assert!(r["ids"].as_array().unwrap().len() == 1 && r["position"] == 1, "{r}");
    assert_eq!(one(&s, BOB, "ShareInvitation/query", json!({"filter": {"objectType": "Calendar"}})).await["type"], "unsupportedFilter");
    assert_eq!(s.dav(AMY, "DELETE", work, &[], "").await.0, 204);
    let (n, state) = since(BOB, "ShareInvitation", state).await;
    assert_eq!(n, (0, 0, 1));
    s.state.db.delete_account(s.id(AMY).await).await.unwrap();
    let (n, _) = since(BOB, "ShareInvitation", state).await;
    assert!(n == (0, 0, 1) && all(&s, BOB, "ShareInvitation").await.is_empty());
    for bad in ["x", "-1", "99999999"] {
        assert_eq!(one(&s, BOB, "ShareInvitation/changes", json!({"sinceState": bad})).await["type"], "cannotCalculateChanges", "{bad}");
    }
}

/// An app is shown, and may answer, what its scopes reach.
#[tokio::test]
async fn invitations_over_jmap_keep_to_an_apps_scopes() {
    let s = server().await;
    s.props(BOB, "/dav/calendars/bob@example.test/", "0", "<d:resourcetype/>").await;
    s.props(AMY, CAL, "0", "<d:invite/>").await;
    invite_bob(&s, "read").await;
    assert_eq!(s.dav(AMY, "POST", "/dav/addressbooks/amy@example.test/contacts/", &[SHARING], &share_body("mailto:bob@example.test", "read")).await.0, 204);
    let list = all(&s, BOB, "ShareInvitation").await;
    let id = |t: &str| list.iter().find(|i| i["objectType"] == t).unwrap()["id"].as_str().unwrap().to_string();
    let (cal, book) = (id("Calendar"), id("AddressBook"));
    assert!(list.len() == 2 && list.iter().any(|i| i["rights"]["mayRead"] == true && i["rights"]["mayWrite"] == false), "{list:?}");

    let bob = s.id(BOB).await;
    let ask = |scopes: &'static str, method: &'static str, mut args: Value| {
        let s = &s;
        async move {
            let (token, hash, prefix) = picacho_server::auth::generate_token();
            s.state.db.create_token(bob, "app", &hash, &prefix, scopes, None).await.unwrap();
            args["accountId"] = json!(format!("a{bob}"));
            let call = |url: String| s.http.get(format!("{}{url}", s.base)).bearer_auth(&token).send();
            let offered = call("/.well-known/jmap".into()).await.unwrap().json::<Value>().await.unwrap()["capabilities"].get(INVITES).is_some();
            let body = json!({"using": ["urn:ietf:params:jmap:core", INVITES], "methodCalls": [[method, args, "0"]]});
            let r: Value = s.http.post(format!("{}/jmap/api", s.base)).bearer_auth(&token).json(&body).send().await.unwrap().json().await.unwrap();
            (offered, r["methodResponses"][0][1].clone())
        }
    };
    let every = || json!({"ids": null});
    let yes = json!({"responses": {&cal: {"accept": true}, &book: {"accept": true}}});
    // As the identity provider's tokens come: mail, and what else they name.
    let (offered, r) = ask("@external,jmap", "ShareInvitation/get", every()).await;
    assert!(!offered && r["type"] == "accountNotSupportedByMethod", "{r}");
    let (offered, r) = ask("@external,jmap,carddav", "ShareInvitation/get", every()).await;
    assert!(offered && r["list"].as_array().unwrap().len() == 1 && r["list"][0]["id"] == json!(book), "{r}");
    let r = ask("@external,jmap,carddav", "ShareInvitation/get", json!({"ids": [cal]})).await.1;
    assert_eq!(r["notFound"], json!([cal]));
    let r = ask("@external,jmap,caldav:read", "ShareInvitation/respond", yes.clone()).await.1;
    assert!(r["notResponded"][&cal]["type"] == "forbidden" && r["notResponded"][&book]["type"] == "notFound", "{r}");
    let r = ask("@external,jmap,caldav:read", "ShareInvitation/set", json!({"destroy": [cal]})).await.1;
    assert_eq!(r["notDestroyed"][&cal]["type"], "forbidden");
    for (method, args) in [("ShareInvitation/respond", yes.clone()), ("ShareInvitation/set", json!({"destroy": [cal]}))] {
        assert_eq!(ask("jmap:read", method, args).await.1["type"], "forbidden", "{method}");
    }
    assert_eq!(all(&s, BOB, "ShareInvitation").await.len(), 2);
    let r = ask("@external,jmap,carddav", "ShareInvitation/respond", yes).await.1;
    assert!(r["responded"][&book]["objectId"].as_str().unwrap().starts_with('b') && r["notResponded"][&cal]["type"] == "notFound", "{r}");
    assert_eq!(all(&s, AMY, "ShareInvitationAnswer").await[0]["objectType"], "AddressBook");

    // A zero-access owner's calendars aren't on JMAP for anyone else.
    let zero = |id: i64| sqlx::query("INSERT INTO za_accounts (account_id, version, public_key, mode, updated) VALUES ($1, 1, $2, 'private', 0)").bind(id).bind(picacho_server::za::b64(&[7u8; 32])).execute(&s.state.db.pool);
    zero(s.id(AMY).await).await.unwrap();
    assert!(all(&s, BOB, "ShareInvitation").await.is_empty());
    let r = one(&s, BOB, "ShareInvitation/respond", json!({"responses": {&cal: {"accept": true}}})).await;
    assert_eq!(r["notResponded"][&cal]["type"], "notFound");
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
    let clean = s.folder(BOB, "Clean/GR&APwA3w-E").await.remove(0);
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

/// draft-ietf-extra-email-snooze §5.1: snooze is a delayed fileinto.
#[tokio::test]
async fn imapsieve_snoozes_the_message_as_changed() {
    let s = server().await;
    let mut c = Imap::login(&s, BOB).await;
    let script = "require [\"imapsieve\", \"replace\", \"snooze\", \"imap4flags\"]; setflag \"Mine\"; replace \"short\"; snooze \"08:00:00\"; keep;";
    s.state.db.sieve_put(s.id(BOB).await, "cut", script).await.unwrap();
    c.ok("SETMETADATA INBOX (/shared/imapsieve/script \"cut\")").await;
    let append = format!("APPEND INBOX ($hasattachment) {{{}+}}\r\n{WITH_EXE}", WITH_EXE.len());
    c.ok(&append).await;
    let snoozed = s.folder(BOB, "Snoozed").await;
    assert!(snoozed.len() == 1 && snoozed[0].contains("Subject: tool\r\n") && snoozed[0].ends_with("\r\n\r\nshort\r\n"), "{snoozed:?}");
    assert_eq!(flags(&s, BOB, "Snoozed").await, ["Mine $hasnoattachment"]);
    // RFC 6785 §3.1: what's kept is the message as it came.
    assert_eq!(s.folder(BOB, "INBOX").await, [WITH_EXE]);
    sqlx::query("UPDATE snoozes SET until = 0").execute(&s.state.db.pool).await.unwrap();
    assert_eq!(picacho_server::snooze::wake_due(&s.state).await.unwrap(), 1);
    assert_eq!(s.folder(BOB, "INBOX").await, [WITH_EXE.to_string(), snoozed[0].clone()]);
    // Where the copy can't be stored, the message stays.
    s.state.db.sieve_put(s.id(BOB).await, "cut", &script.replace(" keep;", "")).await.unwrap();
    s.state.db.set_account_pref(s.id(BOB).await, "quota_messages", json!(3)).await.unwrap();
    c.ok(&append).await;
    assert_eq!((s.folder(BOB, "INBOX").await.len(), s.folder(BOB, "Snoozed").await.len()), (3, 0));
}

#[tokio::test]
async fn foreverypart_visits_the_message_only_where_its_set_to() {
    let s = server().await;
    let script = "require [\"imapsieve\", \"foreverypart\", \"mime\", \"fileinto\", \"mailbox\", \"copy\"]; foreverypart { if header :mime :type \"Content-Type\" \"multipart\" { fileinto :copy :create \"Whole\"; } }";
    s.script(BOB, script).await;
    let mut c = Imap::login(&s, BOB).await;
    c.ok("CREATE Other").await;
    c.ok("SETMETADATA Other (/shared/imapsieve/script \"main\")").await;
    let append = format!("APPEND Other {{{}+}}\r\n{WITH_EXE}", WITH_EXE.len());
    s.deliver(BOB, WITH_EXE).await;
    c.ok(&append).await;
    assert!(s.folder(BOB, "Whole").await.is_empty());
    let mut set = (*s.state.settings()).clone();
    assert!(!set.sieve.foreverypart_message);
    set.sieve.foreverypart_message = true;
    s.state.save_settings(set).await.unwrap();
    s.deliver(BOB, WITH_EXE).await;
    assert_eq!(s.folder(BOB, "Whole").await.len(), 1);
    c.ok(&append).await;
    assert_eq!(s.folder(BOB, "Whole").await.len(), 2);
}
