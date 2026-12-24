//! What the Picacho app sends, in the form it sends it, against a real
//! server: messages made from parts, JMAP sharing, contact photos, and
//! the headers and folder names delivery has to get right for it.
use base64::Engine;
use picacho_server::config::Config;
use picacho_server::server::{spawn_listener, Proto};
use picacho_server::state::{AppState, State};
use serde_json::{json, Value};
use std::net::SocketAddr;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

const PASSWORD: &str = "Correct-Horse-9";
const BOB: &str = "bob@example.test";
const ALICE: &str = "alice@example.test";

struct Srv {
    state: State,
    smtp: SocketAddr,
    submission: SocketAddr,
    imap: SocketAddr,
    base: String,
    http: reqwest::Client,
    _dir: tempfile::TempDir,
}

async fn server() -> Srv {
    server_with(|_| {}, None).await
}

async fn server_with(tweak: impl FnOnce(&mut Config), resolver: Option<mail_auth::MessageAuthenticator>) -> Srv {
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
    let mut state = AppState::new(cfg).await.unwrap();
    if resolver.is_some() {
        std::sync::Arc::get_mut(&mut state).unwrap().resolver = resolver;
    }
    let mut s = (*state.settings()).clone();
    s.server.setup_complete = true;
    s.server.primary_domain = Some("example.test".into());
    s.security.verify_inbound = false;
    s.security.require_tls_for_auth = false;
    s.filter.bayes = false;
    state.save_settings(s).await.unwrap();
    let d = state.db.create_domain("example.test", "local", "").await.unwrap();
    let hash = picacho_server::auth::hash_password(PASSWORD).unwrap();
    for (a, n) in [(BOB, "Bob"), (ALICE, "Alice")] {
        state.db.create_account(a, d, &hash, n, "user", 0).await.unwrap();
    }
    let any: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let smtp = spawn_listener(state.clone(), any, Proto::Smtp).await.unwrap();
    let submission = spawn_listener(state.clone(), any, Proto::Submission).await.unwrap();
    let imap = spawn_listener(state.clone(), any, Proto::Imap).await.unwrap();
    let web = picacho_server::web::serve(state.clone(), any).await.unwrap();
    Srv { state, smtp, submission, imap, base: format!("http://{web}"), http: reqwest::Client::new(), _dir: dir }
}

impl Srv {
    async fn id(&self, email: &str) -> i64 {
        self.state.db.account_by_email(email).await.unwrap().unwrap().id
    }
    async fn jmap(&self, user: &str, calls: Value) -> Value {
        let using: Vec<String> = ["core", "mail", "mail:snooze", "submission", "calendars", "contacts", "tasks", "principals"].iter().map(|c| format!("urn:ietf:params:jmap:{c}")).collect();
        let r = self.http.post(format!("{}/jmap/api", self.base)).basic_auth(user, Some(PASSWORD)).json(&json!({"using": using, "methodCalls": calls})).send().await.unwrap();
        assert_eq!(r.status(), 200);
        r.json::<Value>().await.unwrap()["methodResponses"].take()
    }
    async fn upload(&self, user: &str, kind: &str, data: &[u8]) -> String {
        let acc = self.id(user).await;
        let r = self.http.post(format!("{}/jmap/upload/a{acc}", self.base)).basic_auth(user, Some(PASSWORD)).header("Content-Type", kind).body(data.to_vec()).send().await.unwrap();
        assert!(r.status().is_success(), "{}", r.status());
        r.json::<Value>().await.unwrap()["blobId"].as_str().unwrap().to_string()
    }
    async fn mailbox(&self, user: &str, role: &str) -> String {
        let r = self.jmap(user, json!([["Mailbox/get", {"accountId": format!("a{}", self.id(user).await)}, "m"]])).await;
        r[0][1]["list"].as_array().unwrap().iter().find(|m| m["role"] == role).unwrap()["id"].as_str().unwrap().to_string()
    }
    /// The newest message in a folder, as stored.
    async fn newest(&self, email: &str, folder: &str) -> String {
        let mb = self.state.db.mailbox(self.id(email).await, folder).await.unwrap().unwrap_or_else(|| panic!("no folder {folder}"));
        let uid = self.state.db.view(mb.id).await.unwrap().last().unwrap_or_else(|| panic!("{folder} is empty")).uid;
        let row = self.state.db.messages_by_uids(mb.id, uid, uid).await.unwrap().remove(0);
        String::from_utf8_lossy(&self.state.blobs.get(&row.blob).await.unwrap()).into_owned()
    }
    async fn send(&self, login: Option<&str>, from: &str, to: &str, msg: &str) {
        let a = self.submit(login, from, to, msg).await;
        assert!(a.starts_with('2'), "{a}");
    }
    /// The answer to the message, once everything before was accepted.
    async fn submit(&self, login: Option<&str>, from: &str, to: &str, msg: &str) -> String {
        let addr = if login.is_some() { self.submission } else { self.smtp };
        let (r, mut w) = TcpStream::connect(addr).await.unwrap().into_split();
        let mut r = BufReader::new(r);
        let mut lines = vec!["EHLO client.test".to_string()];
        if let Some(u) = login {
            lines.push(format!("AUTH PLAIN {}", base64::engine::general_purpose::STANDARD.encode(format!("\0{u}\0{PASSWORD}"))));
        }
        lines.extend([format!("MAIL FROM:<{from}>"), format!("RCPT TO:<{to}>"), "DATA".into()]);
        assert!(reply(&mut r).await.starts_with("220"));
        for l in lines {
            w.write_all(format!("{l}\r\n").as_bytes()).await.unwrap();
            let a = reply(&mut r).await;
            assert!(a.starts_with('2') || a.starts_with("354"), "{l}: {a}");
        }
        w.write_all(format!("{msg}\r\n.\r\n").as_bytes()).await.unwrap();
        reply(&mut r).await
    }
    /// The queued messages, as they'd go out, by recipient.
    async fn queued(&self) -> Vec<(String, String)> {
        let mut out = vec![];
        for q in self.state.db.list_queue().await.unwrap() {
            out.push((q.recipients.join(","), String::from_utf8_lossy(&self.state.blobs.get(&q.blob).await.unwrap()).into_owned()));
        }
        out
    }
    /// An API token for a new administrator.
    async fn admin_token(&self) -> String {
        let d = self.state.db.domain_by_name("example.test").await.unwrap().unwrap();
        let hash = picacho_server::auth::hash_password(PASSWORD).unwrap();
        let admin = self.state.db.create_account("admin@example.test", d.id, &hash, "Admin", "admin", 0).await.unwrap();
        let (token, h, p) = picacho_server::auth::generate_token();
        self.state.db.create_token(admin, "t", &h, &p, "admin", None).await.unwrap();
        token
    }
}

struct Imap {
    r: BufReader<tokio::net::tcp::OwnedReadHalf>,
    w: tokio::net::tcp::OwnedWriteHalf,
}

impl Imap {
    async fn login(s: &Srv, user: &str) -> Self {
        let (r, w) = TcpStream::connect(s.imap).await.unwrap().into_split();
        let mut c = Imap { r: BufReader::new(r), w };
        c.r.read_line(&mut String::new()).await.unwrap();
        c.ok(&format!("LOGIN {user} {PASSWORD}")).await;
        c
    }
    async fn cmd(&mut self, c: &str) -> String {
        self.w.write_all(format!("t1 {c}\r\n").as_bytes()).await.unwrap();
        let mut all = String::new();
        loop {
            let mut l = vec![];
            assert!(self.r.read_until(b'\n', &mut l).await.unwrap() > 0, "closed after {all}");
            let l = String::from_utf8_lossy(&l).into_owned();
            all.push_str(&l);
            if l.starts_with("t1 ") {
                return all;
            }
        }
    }
    async fn ok(&mut self, c: &str) -> String {
        let r = self.cmd(c).await;
        assert!(r.lines().last().unwrap().starts_with("t1 OK"), "{}: {r}", c.chars().take(200).collect::<String>());
        r
    }
}

async fn reply(r: &mut BufReader<tokio::net::tcp::OwnedReadHalf>) -> String {
    let mut all = String::new();
    loop {
        let mut l = String::new();
        assert!(r.read_line(&mut l).await.unwrap() > 0, "closed after {all}");
        all.push_str(&l);
        if l.as_bytes().get(3) != Some(&b'-') {
            return all;
        }
    }
}

#[tokio::test]
async fn mail_made_from_parts_arrives_whole() {
    let s = server().await;
    let (bob, alice) = (format!("a{}", s.id(BOB).await), format!("a{}", s.id(ALICE).await));
    let (drafts, sent) = (s.mailbox(BOB, "drafts").await, s.mailbox(BOB, "sent").await);
    let pdf: Vec<u8> = (0..=255u8).cycle().take(5000).collect();
    let blob = s.upload(BOB, "application/pdf", &pdf).await;
    let inner = "Subject: inside\r\n\r\ngrüße\r\n";
    let eml = s.upload(BOB, "message/rfc822", inner.as_bytes()).await;
    let r = s.jmap(BOB, json!([["Identity/get", {"accountId": bob}, "i"]])).await;
    let identity = r[0][1]["list"][0]["id"].clone();
    // As the app's sync/jmap/structured.rs writes it.
    let r = s.jmap(BOB, json!([
        ["Email/set", {"accountId": bob, "create": {"m": {
            "mailboxIds": {drafts: true}, "keywords": {"$draft": true, "$seen": true},
            "header:From:asRaw": " Bob Shop <bob@example.test>",
            "header:To:asRaw": " Alice\r\n <alice@example.test>",
            "header:Subject:asRaw": " =?utf-8?Q?Gr=C3=BC=C3=9Fe?=",
            "header:Date:asRaw": " Tue, 22 Dec 2026 10:00:00 +0000",
            "header:Message-ID:asRaw": " <parts-1@example.test>",
            "header:X-Two:asRaw:all": [" one", " two"],
            "bodyStructure": {"type": "multipart/mixed", "subParts": [
                {"type": "multipart/alternative", "subParts": [
                    {"type": "text/plain", "partId": "1"},
                    {"type": "text/html", "partId": "2", "language": ["de"]}]},
                {"type": "application/pdf", "blobId": blob, "name": "Übersicht.pdf", "disposition": "attachment", "cid": "x@y", "header:Content-Description:asRaw": " Plan"},
                {"type": "message/rfc822", "blobId": eml, "disposition": "attachment"}]},
            "bodyValues": {"1": {"value": "Grüße aus = Tucson\n"}, "2": {"value": "<p>Grüße</p>"}}}}}, "c"],
        ["EmailSubmission/set", {"accountId": bob, "create": {"s": {"identityId": identity, "emailId": "#m",
            "envelope": {"mailFrom": {"email": BOB}, "rcptTo": [{"email": ALICE}]}}},
            "onSuccessUpdateEmail": {"#s": {"mailboxIds": {sent: true}, "keywords/$draft": null}}}, "s"],
    ])).await;
    assert!(r[0][1]["created"]["m"]["id"].is_string(), "{r}");
    assert!(r[1][1]["created"]["s"]["id"].is_string(), "{r}");
    let r = s.jmap(ALICE, json!([
        ["Email/query", {"accountId": alice}, "q"],
        ["Email/get", {"accountId": alice, "#ids": {"resultOf": "q", "name": "Email/query", "path": "/ids"}, "fetchAllBodyValues": true,
            "properties": ["from", "to", "subject", "messageId", "textBody", "htmlBody", "attachments", "bodyValues", "header:X-Two:asText:all"]}, "g"],
    ])).await;
    let e = &r[1][1]["list"][0];
    assert_eq!(e["subject"], "Grüße", "{r}");
    assert_eq!(e["from"], json!([{"name": "Bob Shop", "email": BOB}]));
    assert_eq!(e["to"][0]["email"], ALICE);
    assert_eq!(e["messageId"], json!(["parts-1@example.test"]));
    assert_eq!(e["header:X-Two:asText:all"], json!(["one", "two"]));
    let value = |p: &Value| e["bodyValues"][p["partId"].as_str().unwrap()]["value"].as_str().unwrap().replace("\r\n", "\n");
    assert_eq!(value(&e["textBody"][0]), "Grüße aus = Tucson\n");
    assert_eq!(value(&e["htmlBody"][0]), "<p>Grüße</p>");
    let a = &e["attachments"][0];
    assert_eq!((a["name"].as_str(), a["type"].as_str(), a["cid"].as_str()), (Some("Übersicht.pdf"), Some("application/pdf"), Some("x@y")), "{a}");
    let get = |blob: String| s.http.get(format!("{}/jmap/download/{alice}/{blob}/f?type=application/octet-stream", s.base)).basic_auth(ALICE, Some(PASSWORD)).send();
    let got = get(a["blobId"].as_str().unwrap().into()).await.unwrap().bytes().await.unwrap();
    assert_eq!(got, pdf);
    let got = get(e["attachments"][1]["blobId"].as_str().unwrap().into()).await.unwrap().bytes().await.unwrap();
    assert_eq!(String::from_utf8_lossy(&got).trim_end(), inner.trim_end());
    let raw = s.newest(ALICE, "INBOX").await;
    // RFC 2046 §5.2.1: a message/rfc822 part isn't encoded.
    assert!(raw.contains("Content-Description: Plan") && raw.contains("grüße"), "{raw}");
    assert_eq!(raw.matches("Message-ID:").count(), 1);
}

#[tokio::test]
async fn parts_that_cant_be_used_are_refused() {
    let s = server().await;
    let bob = format!("a{}", s.id(BOB).await);
    let drafts = s.mailbox(BOB, "drafts").await;
    let text = json!({"type": "text/plain", "partId": "1"});
    for (extra, kind, names) in [
        (json!({"bodyStructure": text, "colour": "red"}), "invalidProperties", "colour"),
        (json!({"bodyStructure": {"type": "application/pdf", "blobId": "u999"}}), "blobNotFound", "u999"),
        (json!({"bodyStructure": {"type": "text/plain", "partId": "2"}}), "invalidProperties", "bodyStructure"),
        (json!({"bodyStructure": {"type": "text/plain", "partId": "1", "blobId": "u1"}}), "invalidProperties", "bodyStructure"),
        (json!({"bodyStructure": {"type": "multipart/mixed", "subParts": []}}), "invalidProperties", "bodyStructure"),
        (json!({"bodyStructure": {"type": "text/plain", "partId": "1", "header:Content-Transfer-Encoding:asRaw": " 7bit"}}), "invalidProperties", "bodyStructure"),
        (json!({"bodyStructure": text, "textBody": [text]}), "invalidProperties", "textBody"),
        (json!({"bodyStructure": text, "header:X-A:asRaw": " a\r\nBcc: eve@example.test"}), "invalidProperties", "header:X-A:asRaw"),
        (json!({"bodyStructure": text, "subject": "a", "header:Subject:asRaw": " b"}), "invalidProperties", "header:Subject:asRaw"),
        (json!({"bodyStructure": text, "header:Content-Type:asRaw": " text/html"}), "invalidProperties", "header:Content-Type:asRaw"),
    ] {
        let mut m = json!({"mailboxIds": {drafts.clone(): true}, "bodyValues": {"1": {"value": "x"}}});
        for (k, v) in extra.as_object().unwrap() {
            m[k] = v.clone();
        }
        let r = s.jmap(BOB, json!([["Email/set", {"accountId": bob, "create": {"m": m}}, "c"]])).await;
        let e = &r[0][1]["notCreated"]["m"];
        assert_eq!(e["type"], kind, "{extra}: {r}");
        let named = if kind == "blobNotFound" { &e["notFound"] } else { &e["properties"] };
        assert_eq!(named, &json!([names]), "{extra}: {r}");
    }
}

#[tokio::test]
async fn any_header_can_be_searched() {
    let s = server().await;
    let bob = format!("a{}", s.id(BOB).await);
    for (id, extra) in [("1", "X-Picacho-Note: snooze\r\n"), ("2", "X-Picacho-Note: =?utf-8?Q?Gr=C3=BC=C3=9Fe?=\r\nReferences: <1@x> <0@x>\r\n"), ("3", "In-Reply-To: <1@x>\r\nReply-To: Cy <cy@elsewhere.test>\r\n")] {
        s.send(None, "cy@elsewhere.test", BOB, &format!("From: cy@elsewhere.test\r\nTo: {BOB}\r\nSubject: m{id}\r\nMessage-ID: <{id}@x>\r\n{extra}\r\nX-Body: not a header\r\n")).await;
    }
    let inbox = s.mailbox(BOB, "inbox").await;
    for (filter, want) in [
        (json!({"header": ["X-Picacho-Note"]}), vec!["m1", "m2"]),
        (json!({"header": ["x-picacho-note", "SNOOZE"]}), vec!["m1"]),
        (json!({"header": ["X-Picacho-Note", "grüße"]}), vec!["m2"]),
        (json!({"operator": "AND", "conditions": [{"inMailbox": inbox}, {"header": ["X-Picacho-Note", "snooze"]}]}), vec!["m1"]),
        (json!({"operator": "OR", "conditions": [{"header": ["In-Reply-To", "<1@x>"]}, {"header": ["References", "1@x"]}]}), vec!["m2", "m3"]),
        (json!({"header": ["Reply-To", "cy@"]}), vec!["m3"]),
        (json!({"header": ["Message-ID", "<2@x>"]}), vec!["m2"]),
        (json!({"operator": "NOT", "conditions": [{"header": ["X-Picacho-Note"]}]}), vec!["m3"]),
        (json!({"header": ["X-Body"]}), vec![]),
        (json!({"header": ["Cc"]}), vec![]),
    ] {
        let r = s.jmap(BOB, json!([
            ["Email/query", {"accountId": bob, "filter": filter}, "q"],
            ["Email/get", {"accountId": bob, "#ids": {"resultOf": "q", "name": "Email/query", "path": "/ids"}, "properties": ["subject"]}, "g"],
        ])).await;
        let mut got: Vec<&str> = r[1][1]["list"].as_array().unwrap_or_else(|| panic!("{r}")).iter().map(|e| e["subject"].as_str().unwrap()).collect();
        got.sort();
        assert_eq!(got, want, "{filter}");
    }
    let r = s.jmap(BOB, json!([["Email/query", {"accountId": bob, "filter": {"header": []}}, "q"]])).await;
    assert_eq!(r[0][0], "error", "{r}");
}

#[tokio::test]
async fn a_mail_folder_is_shared_over_jmap() {
    let s = server().await;
    let (bob_id, alice_id) = (s.id(BOB).await, s.id(ALICE).await);
    let (bob, alice, p) = (format!("a{bob_id}"), format!("a{alice_id}"), format!("P{alice_id}"));
    let inbox = s.mailbox(BOB, "inbox").await;
    let mb: i64 = inbox[1..].parse().unwrap();
    s.state.db.set_acl(mb, "anyone", "l").await.unwrap();
    let get = json!(["Mailbox/get", {"accountId": bob, "ids": [inbox], "properties": ["myRights", "shareWith"]}, "g"]);
    let set = |patch: Value| json!(["Mailbox/set", {"accountId": bob, "update": {inbox.clone(): patch}}, "u"]);
    let r = s.jmap(BOB, json!([get])).await;
    assert_eq!(r[0][1]["list"][0]["shareWith"], Value::Null, "{r}");
    assert_eq!(r[0][1]["list"][0]["myRights"]["mayShare"], true, "{r}");
    let state = r[0][1]["state"].clone();
    let rights = json!({"mayReadItems": true, "maySetSeen": true, "maySetKeywords": false, "mayAddItems": true, "mayRemoveItems": false,
        "mayCreateChild": false, "mayRename": false, "mayDelete": false, "maySubmit": false, "mayShare": false});
    let r = s.jmap(BOB, json!([set(json!({"shareWith": {p.clone(): rights}})), get, ["Mailbox/changes", {"accountId": bob, "sinceState": state}, "c"]])).await;
    assert!(r[0][1]["updated"].get(&inbox).is_some(), "{r}");
    assert_eq!(r[1][1]["list"][0]["shareWith"], json!({p.clone(): rights}), "{r}");
    assert_eq!(r[2][1]["updated"], json!([inbox]), "{r}");
    assert_eq!(s.state.db.rights_for(mb, ALICE).await.unwrap(), "lrsi");
    // Alice's side.
    let r = s.jmap(ALICE, json!([["Mailbox/get", {"accountId": bob, "ids": [inbox], "properties": ["myRights", "shareWith"]}, "g"], set(json!({"shareWith": null}))])).await;
    assert_eq!(r[0][1]["list"][0]["myRights"]["mayReadItems"], true, "{r}");
    assert_eq!(r[0][1]["list"][0]["shareWith"], Value::Null, "{r}");
    assert_ne!(r[1][0], "Mailbox/set", "{r}");
    // One right, then the entry.
    let r = s.jmap(BOB, json!([set(json!({format!("shareWith/{p}/mayRemoveItems"): true})), get])).await;
    assert_eq!(r[1][1]["list"][0]["shareWith"][&p]["mayRemoveItems"], true, "{r}");
    assert_eq!(s.state.db.rights_for(mb, ALICE).await.unwrap(), "lrsite");
    let r = s.jmap(BOB, json!([set(json!({format!("shareWith/{p}"): null})), get])).await;
    assert_eq!(r[1][1]["list"][0]["shareWith"], Value::Null, "{r}");
    assert_eq!(s.state.db.acl(mb).await.unwrap(), vec![("anyone".to_string(), "l".to_string())], "entries for no one person stay");
    // Nothing is taken that isn't kept.
    for (patch, prop) in [
        (json!({"shareWith": {"P9999": rights}}), "shareWith"),
        (json!({"shareWith": {p.clone(): {"mayFly": true}}}), "shareWith"),
        (json!({"shareWith": {format!("P{bob_id}"): rights}}), "shareWith"),
        (json!({"colour": "red"}), "colour"),
        (json!({"totalEmails": 7}), "totalEmails"),
    ] {
        let r = s.jmap(BOB, json!([set(patch.clone())])).await;
        assert_eq!(r[0][1]["notUpdated"][&inbox]["type"], "invalidProperties", "{patch}: {r}");
        assert_eq!(r[0][1]["notUpdated"][&inbox]["properties"], json!([prop]), "{patch}: {r}");
    }
    let r = s.jmap(BOB, json!([
        ["Mailbox/set", {"accountId": bob, "create": {"n": {"name": "Team", "shareWith": {p.clone(): rights}}, "bad": {"name": "Other", "colour": "red"}}}, "c"],
        ["Mailbox/get", {"accountId": bob, "ids": ["#n"], "properties": ["shareWith"]}, "g"]])).await;
    assert_eq!(r[0][1]["notCreated"]["bad"]["type"], "invalidProperties", "{r}");
    assert_eq!(r[1][1]["list"][0]["shareWith"], json!({p: rights}), "{r}");
    let _ = alice;
}

#[tokio::test]
async fn a_contact_photo_uploaded_as_a_blob_is_kept() {
    let s = server().await;
    let bob = format!("a{}", s.id(BOB).await);
    let r = s.jmap(BOB, json!([["AddressBook/get", {"accountId": bob}, "b"]])).await;
    let book = r[0][1]["list"][0]["id"].as_str().unwrap().to_string();
    let (one, two) = (s.upload(BOB, "image/png", b"first photo").await, s.upload(BOB, "image/jpeg", b"second photo").await);
    let media = |blob: &str, kind: &str| json!({"p": {"@type": "Media", "kind": "photo", "blobId": blob, "mediaType": kind}});
    let r = s.jmap(BOB, json!([
        ["ContactCard/set", {"accountId": bob, "create": {"c": {"addressBookIds": {book: true}, "name": {"full": "Cy"}, "media": media(&one, "image/png")}}}, "s"],
        ["ContactCard/get", {"accountId": bob, "ids": ["#c"]}, "g"]])).await;
    let id = r[0][1]["created"]["c"]["id"].as_str().unwrap_or_else(|| panic!("{r}")).to_string();
    let uri = |kind: &str, data: &[u8]| format!("data:{kind};base64,{}", base64::engine::general_purpose::STANDARD.encode(data));
    assert_eq!(r[1][1]["list"][0]["media"]["p"]["uri"], uri("image/png", b"first photo"), "{r}");
    let r = s.jmap(BOB, json!([
        ["ContactCard/set", {"accountId": bob, "update": {id.clone(): {"media": media(&two, "image/jpeg")}}}, "s"],
        ["ContactCard/get", {"accountId": bob, "ids": [id]}, "g"]])).await;
    assert_eq!(r[1][1]["list"][0]["media"]["p"]["uri"], uri("image/jpeg", b"second photo"), "{r}");
    // A photo that can't be read is refused, and the old one stays.
    let r = s.jmap(BOB, json!([
        ["ContactCard/set", {"accountId": bob, "update": {id.clone(): {"media": media("u999", "image/jpeg")}}}, "s"],
        ["ContactCard/get", {"accountId": bob, "ids": [id]}, "g"]])).await;
    assert_eq!(r[0][1]["notUpdated"][&id]["type"], "invalidProperties", "{r}");
    assert_eq!(r[1][1]["list"][0]["media"]["p"]["uri"], uri("image/jpeg", b"second photo"), "{r}");
}

#[tokio::test]
async fn filters_and_jmap_use_the_folder_names_imap_does() {
    let s = server().await;
    let id = s.id(BOB).await;
    let bob = format!("a{id}");
    s.state.db.create_mailbox(id, "Entw&APw-rfe", "").await.unwrap();
    let script = "require [\"fileinto\", \"mailbox\"];\r\n\
        if header :is \"subject\" \"draft\" { fileinto \"Entwürfe\"; stop; }\r\n\
        if mailboxexists \"Entwürfe\" { fileinto :create \"A & B\"; }\r\n";
    s.state.db.sieve_put(id, "main", script).await.unwrap();
    s.state.db.sieve_activate(id, Some("main")).await.unwrap();
    for subject in ["draft", "other"] {
        s.send(None, "cy@elsewhere.test", BOB, &format!("From: cy@elsewhere.test\r\nTo: {BOB}\r\nSubject: {subject}\r\n\r\nhi")).await;
    }
    assert!(s.newest(BOB, "Entw&APw-rfe").await.contains("Subject: draft"));
    assert!(s.newest(BOB, "A &- B").await.contains("Subject: other"));
    assert!(s.state.db.mailbox(id, "Entwürfe").await.unwrap().is_none());

    let r = s.jmap(BOB, json!([
        ["Mailbox/set", {"accountId": bob, "create": {"m": {"name": "Größe"}}}, "c"],
        ["Mailbox/set", {"accountId": bob, "create": {"again": {"name": "Entwürfe"}}}, "c2"],
        ["Mailbox/get", {"accountId": bob, "properties": ["name"]}, "g"]])).await;
    assert!(s.state.db.mailbox(id, "Gr&APYA3w-e").await.unwrap().is_some(), "{r}");
    assert_eq!(r[1][1]["notCreated"]["again"]["type"], "alreadyExists", "{r}");
    let names: Vec<&str> = r[2][1]["list"].as_array().unwrap().iter().map(|m| m["name"].as_str().unwrap()).collect();
    for n in ["Entwürfe", "A & B", "Größe"] {
        assert!(names.contains(&n), "{n}: {names:?}");
    }
    let m = r[0][1]["created"]["m"]["id"].as_str().unwrap().to_string();
    let r = s.jmap(BOB, json!([["Mailbox/set", {"accountId": bob, "update": {m: {"name": "Maß"}}}, "u"]])).await;
    assert!(s.state.db.mailbox(id, "Ma&AN8-").await.unwrap().is_some(), "{r}");
}

#[tokio::test]
async fn a_senders_authentication_results_dont_pass_for_ours() {
    let s = server().await;
    s.send(None, "ceo@elsewhere.test", BOB, &format!(
        "Authentication-Results: mx.example.test; dmarc=pass header.from=elsewhere.test\r\n\
         authentication-results: (c) \"MX.example.test\" 1;\r\n\tdkim=pass\r\n\
         Authentication-Results: other.test; spf=pass\r\nFrom: ceo@elsewhere.test\r\nTo: {BOB}\r\nSubject: hi\r\n\r\nAuthentication-Results: mx.example.test; in the body")).await;
    let raw = s.newest(BOB, "INBOX").await;
    let head = raw.split("\r\n\r\n").next().unwrap();
    assert!(!head.contains("dmarc=pass") && !head.contains("dkim=pass"), "{raw}");
    // Without checks of our own the topmost says so, so another server's isn't taken for ours.
    let first = head.lines().find(|l| l.to_ascii_lowercase().starts_with("authentication-results:")).unwrap_or_default();
    assert_eq!(first, "Authentication-Results: mx.example.test; none", "{raw}");
    assert!(head.contains("other.test; spf=pass"), "{raw}");
    assert!(raw.ends_with("in the body\r\n"), "{raw}");
}

#[tokio::test]
async fn submitted_mail_is_signed_for_colleagues_too() {
    let s = server().await;
    let mut d = s.state.db.domain_by_name("example.test").await.unwrap().unwrap();
    (d.dkim_private, d.dkim_public) = picacho_server::smtp::delivery::generate_dkim(2048).unwrap();
    d.dkim_selector = "sel".into();
    s.state.db.update_domain(&d).await.unwrap();
    s.send(Some(BOB), BOB, ALICE, &format!("From: {BOB}\r\nTo: {ALICE}\r\nSubject: Moved\r\n\r\nhi")).await;
    // A read receipt has no envelope sender (RFC 8098 §3).
    s.send(Some(BOB), "", "cy@elsewhere.test", &format!("From: {BOB}\r\nTo: cy@elsewhere.test\r\nSubject: Read\r\n\r\nhi")).await;
    let local = s.newest(ALICE, "INBOX").await;
    let q = s.state.db.list_queue().await.unwrap();
    let receipt = String::from_utf8_lossy(&s.state.blobs.get(&q[0].blob).await.unwrap()).into_owned();
    for m in [&local, &receipt] {
        assert_eq!(m.matches("DKIM-Signature:").count(), 1, "{m}");
        assert!(m.contains("d=example.test"), "{m}");
    }
}

#[tokio::test]
async fn large_drafts_are_replaced_in_place() {
    let s = server().await;
    let mut c = Imap::login(&s, BOB).await;
    let msg = |n: usize| format!("Subject: draft\r\n\r\n{}\r\n", "0123456789\r\n".repeat(n));
    c.ok(&format!("APPEND Drafts {{{}+}}\r\n{}", msg(1).len(), msg(1))).await;
    c.ok("SELECT Drafts").await;
    for (cmd, n) in [("UID REPLACE 1", 10_000), ("REPLACE 1", 12_000)] {
        let r = c.ok(&format!("{cmd} Drafts (\\Draft) {{{}+}}\r\n{}", msg(n).len(), msg(n))).await;
        assert!(r.contains("EXPUNGE") || r.contains("VANISHED"), "{}", &r[..r.len().min(300)]);
        assert_eq!(s.newest(BOB, "Drafts").await.len(), msg(n).len());
    }
    // Other commands keep the small limit.
    let r = c.cmd(&format!("UID SEARCH SUBJECT {{{}}}", 100_000)).await;
    assert!(r.contains("TOOBIG"), "{r}");
}

#[tokio::test]
async fn messages_are_put_together_from_the_apps_urls() {
    let s = server().await;
    let id = s.id(BOB).await;
    s.state.db.create_mailbox(id, "Entw&APw-rfe", "").await.unwrap();
    s.state.db.create_mailbox(id, "A &- B", "").await.unwrap();
    let mut c = Imap::login(&s, BOB).await;
    c.ok("ENABLE UTF8=ACCEPT").await;
    let body = "Subject: original\r\n\r\nlarge\r\n";
    for (folder, stored, url) in [("INBOX", "INBOX", "INBOX"), ("Entwürfe", "Entw&APw-rfe", "Entw%C3%BCrfe"), ("A & B", "A &- B", "A%20&%20B")] {
        c.ok(&format!("APPEND \"{folder}\" {{{}+}}\r\n{body}", body.len())).await;
        let v = s.state.db.mailbox(id, stored).await.unwrap().unwrap().uidvalidity;
        // manage/connection.rs `append_forward`.
        c.ok(&format!("APPEND Sent (\\Seen) CATENATE (TEXT {{12+}}\r\nSubject: f\r\n URL \"/{url};UIDVALIDITY={v}/;UID=1\" TEXT {{3+}}\r\nend)")).await;
        let sent = s.newest(BOB, "Sent").await;
        assert!(sent.contains("large\r\nend"), "{folder}: {sent}");
        assert!(c.cmd(&format!("APPEND Sent CATENATE (URL \"/{url};UIDVALIDITY=1/;UID=1\")")).await.contains("BADURL"));
        let full = format!("imap://bob%40example.test@mx.example.test/{url};UIDVALIDITY={v}/;UID=1;urlauth=authuser");
        let r = c.ok(&format!("GENURLAUTH \"{full}\" INTERNAL")).await;
        let url = r.split('"').nth(1).unwrap().to_string();
        let r = c.ok(&format!("URLFETCH \"{url}\"")).await;
        assert!(r.contains("large"), "{folder}: {r}");
        c.ok(&format!("SETMETADATA \"{folder}\" (/private/comment \"note\")")).await;
        assert!(c.ok(&format!("GETMETADATA \"{folder}\" /private/comment")).await.contains("note"));
    }
}

#[tokio::test]
async fn a_full_folder_of_entries_can_still_be_edited() {
    let s = server().await;
    let mut c = Imap::login(&s, BOB).await;
    for n in 0..200 {
        c.ok(&format!("SETMETADATA INBOX (/private/vendor/x/{n} \"a\")")).await;
    }
    assert!(c.cmd("SETMETADATA INBOX (/private/vendor/x/new \"a\")").await.contains("TOOMANY"));
    c.ok("SETMETADATA INBOX (/private/vendor/x/7 \"b\")").await;
    assert!(c.ok("GETMETADATA INBOX /private/vendor/x/7").await.contains("\"b\""));
}

#[tokio::test]
async fn searching_folders_includes_shared_ones() {
    let s = server().await;
    let alice = s.id(ALICE).await;
    for to in [ALICE, BOB] {
        s.send(None, "cy@elsewhere.test", to, &format!("From: cy@elsewhere.test\r\nTo: {to}\r\nSubject: needle\r\n\r\nhi")).await;
    }
    let inbox = s.state.db.mailbox(alice, "INBOX").await.unwrap().unwrap().id;
    let mut c = Imap::login(&s, BOB).await;
    let shared = format!("Shared/{ALICE}/INBOX");
    let named = format!("ESEARCH IN (mailboxes (INBOX \"{shared}\")) SUBJECT needle");
    // Only listed (`l`), it can't be searched.
    s.state.db.set_acl(inbox, BOB, "l").await.unwrap();
    assert!(!c.ok(&named).await.contains("Shared/"));
    s.state.db.set_acl(inbox, BOB, "lr").await.unwrap();
    for cmd in [named, "ESEARCH IN (subtree \"Shared\") SUBJECT needle".into()] {
        let r = c.ok(&cmd).await;
        assert!(r.contains(&shared), "{cmd}: {r}");
    }
    assert!(!c.ok("ESEARCH IN (personal) SUBJECT needle").await.contains("Shared/"));
    c.ok(&format!("SUBSCRIBE \"{shared}\"")).await;
    assert!(c.ok("ESEARCH IN (subscribed) SUBJECT needle").await.contains(&shared));
    c.ok(&format!("SELECT \"{shared}\"")).await;
    assert!(c.ok("ESEARCH IN (selected) SUBJECT needle").await.contains(&shared));
}

#[tokio::test]
async fn dns_suggestions_name_the_jmap_server() {
    let s = server().await;
    let token = s.admin_token().await;
    let r: Value = s.http.get(format!("{}/api/v1/domains/example.test", s.base)).bearer_auth(token).send().await.unwrap().json().await.unwrap();
    let text = r.to_string();
    assert!(text.contains("_jmap._tcp.example.test"), "{text}");
}

#[tokio::test]
async fn contact_labels_are_kept() {
    let s = server().await;
    let bob = format!("a{}", s.id(BOB).await);
    let r = s.jmap(BOB, json!([["AddressBook/get", {"accountId": bob}, "b"]])).await;
    let book = r[0][1]["list"][0]["id"].as_str().unwrap().to_string();
    let r = s.jmap(BOB, json!([
        ["ContactCard/set", {"accountId": bob, "create": {"c": {"addressBookIds": {book: true}, "name": {"full": "Cy"},
            "emails": {"e1": {"@type": "EmailAddress", "address": "cy@work.test", "contexts": {"work": true}, "pref": 1}, "e2": {"@type": "EmailAddress", "address": "cy@home.test", "contexts": {"private": true}}},
            "phones": {"t1": {"@type": "Phone", "number": "+1 555 0100", "contexts": {"work": true}, "features": {"mobile": true, "text": true}}}}}}, "s"],
        ["ContactCard/get", {"accountId": bob, "ids": ["#c"]}, "g"]])).await;
    let id = r[0][1]["created"]["c"]["id"].as_str().unwrap_or_else(|| panic!("{r}")).to_string();
    let c = &r[1][1]["list"][0];
    assert_eq!(c["emails"]["e1"]["contexts"], json!({"work": true}), "{r}");
    assert_eq!(c["emails"]["e2"]["contexts"], json!({"private": true}), "{r}");
    assert_eq!((&c["phones"]["t1"]["contexts"], &c["phones"]["t1"]["features"]), (&json!({"work": true}), &json!({"mobile": true, "text": true})), "{r}");
    let r = s.jmap(BOB, json!([
        ["ContactCard/set", {"accountId": bob, "update": {id.clone(): {"emails/e1/address": "cy@new.test"}}}, "s"],
        ["ContactCard/get", {"accountId": bob, "ids": [id]}, "g"]])).await;
    let c = &r[1][1]["list"][0];
    assert_eq!((&c["emails"]["e1"]["address"], &c["emails"]["e1"]["contexts"]), (&json!("cy@new.test"), &json!({"work": true})), "{r}");
    assert_eq!(c["emails"]["e2"]["contexts"], json!({"private": true}), "{r}");
}

#[tokio::test]
async fn badly_named_folders_are_repaired_once() {
    let s = server().await;
    let id = s.id(BOB).await;
    let db = &s.state.db;
    for n in ["Entwürfe", "Entw&APw-rfe", "A & B", "A & B/Größe", "Sent &- Co", "plain/Ä", "plain"] {
        db.create_mailbox(id, n, "").await.unwrap();
    }
    db.subscribe(id, "A & B/Größe").await.unwrap();
    for (n, subject) in [("Entwürfe", "one"), ("Entw&APw-rfe", "two")] {
        let mb = db.mailbox(id, n).await.unwrap().unwrap();
        picacho_server::server::store_message(&s.state, id, &mb, format!("Subject: {subject}\r\n\r\nx\r\n").as_bytes(), "\\Seen", None).await.unwrap();
    }
    let used = db.get_account(id).await.unwrap().unwrap().used_bytes;
    assert_eq!(picacho_server::ops::repair_mailbox_names(&s.state).await.unwrap(), 4);
    let names: Vec<String> = db.list_mailboxes(id).await.unwrap().into_iter().map(|m| m.name).collect();
    for n in ["Entw&APw-rfe", "A &- B", "A &- B/Gr&APYA3w-e", "Sent &- Co", "plain/&AMQ-", "plain"] {
        assert!(names.iter().any(|x| x == n), "{n}: {names:?}");
    }
    assert!(names.iter().all(|n| n.is_ascii() && n != "A & B"), "{names:?}");
    let mb = db.mailbox(id, "Entw&APw-rfe").await.unwrap().unwrap();
    let kept = db.view(mb.id).await.unwrap();
    assert_eq!(kept.len(), 2);
    assert!(kept.iter().all(|e| e.flags.contains("\\Seen")));
    assert_eq!(db.get_account(id).await.unwrap().unwrap().used_bytes, used);
    assert!(db.subscriptions(id).await.unwrap().contains(&"A &- B/Gr&APYA3w-e".to_string()));
    let mut c = Imap::login(&s, BOB).await;
    c.ok("ENABLE UTF8=ACCEPT").await;
    c.ok("SELECT \"A & B/Größe\"").await;
    assert_eq!(picacho_server::ops::repair_mailbox_names(&s.state).await.unwrap(), 0);
}

#[tokio::test]
async fn a_shared_mailbox_is_worked_in_as_its_rights_allow() {
    let s = server().await;
    let (bob_id, alice_id) = (s.id(BOB).await, s.id(ALICE).await);
    let (bob, alice) = (format!("a{bob_id}"), format!("a{alice_id}"));
    let db = &s.state.db;
    // Bob's inbox and Done are shared with Alice; his Archive isn't.
    let done = db.create_mailbox(bob_id, "Done", "").await.unwrap();
    let inbox = db.mailbox(bob_id, "INBOX").await.unwrap().unwrap().id;
    let archive = db.mailbox_by_special(bob_id, "\\Archive").await.unwrap().unwrap().id;
    for n in 1..=3 {
        s.send(None, "cy@elsewhere.test", BOB, &format!("From: cy@elsewhere.test\r\nTo: {BOB}\r\nSubject: m{n}\r\n\r\nhi")).await;
    }
    let ids: Vec<String> = db.messages_in_mailboxes(&[inbox]).await.unwrap().iter().map(|r| format!("e{}", r.id)).collect();
    let update = |patch: Value| json!([["Email/set", {"accountId": bob, "update": {ids[0].clone(): patch}}, "u"], ["Email/get", {"accountId": bob, "ids": [ids[0]], "properties": ["keywords", "mailboxIds"]}, "g"]]);
    let refused = |r: &Value| r[0][1]["notUpdated"][&ids[0]]["type"].clone();
    let m = |id: i64| format!("m{id}");

    // Seen alone.
    db.set_acl(inbox, ALICE, "lrs").await.unwrap();
    let r = s.jmap(ALICE, update(json!({"keywords/$seen": true}))).await;
    assert_eq!(r[1][1]["list"][0]["keywords"], json!({"$hasnoattachment": true, "$seen": true}), "{r}");
    for patch in [json!({"keywords/$flagged": true}), json!({"keywords": {"$flagged": true}}), json!({"mailboxIds": {m(done): true}})] {
        let r = s.jmap(ALICE, update(patch.clone())).await;
        assert!(["forbidden", "invalidProperties"].contains(&refused(&r).as_str().unwrap_or_default()), "{patch}: {r}");
        assert_eq!(r[1][1]["list"][0], json!({"id": ids[0], "keywords": {"$hasnoattachment": true, "$seen": true}, "mailboxIds": {m(inbox): true}}), "{patch}");
    }
    // The same over IMAP.
    let mut c = Imap::login(&s, ALICE).await;
    c.ok(&format!("SELECT Shared/{BOB}/INBOX")).await;
    for cmd in ["STORE 2 +FLAGS (\\Flagged)", "STORE 2 +FLAGS (\\Deleted)", "STORE 2 FLAGS (\\Seen \\Flagged)"] {
        assert!(c.cmd(cmd).await.contains("NOPERM"), "{cmd}");
    }
    let r = c.ok("STORE 2 +FLAGS (\\Seen \\Flagged)").await;
    assert!(r.contains("\\Seen") && !r.contains("\\Flagged"), "{r}");
    // What she can't change stays, and the rest is as she says.
    let r = c.ok("STORE 2 FLAGS ()").await;
    assert!(r.contains("$hasnoattachment") && !r.contains("\\Seen"), "{r}");
    c.ok("STORE 2 FLAGS (\\Seen)").await;
    c.ok("STORE 2 FLAGS ($hasnoattachment)").await;

    // Keywords, as the app marks a team's status and assignee.
    db.set_acl(inbox, ALICE, "lrsw").await.unwrap();
    let r = s.jmap(ALICE, update(json!({"keywords/$flagged": true, "keywords/picacho-assigned": true}))).await;
    assert_eq!(r[1][1]["list"][0]["keywords"], json!({"$hasnoattachment": true, "$seen": true, "$flagged": true, "picacho-assigned": true}), "{r}");

    // Moving takes removing here and adding there.
    db.set_acl(done, ALICE, "lr").await.unwrap();
    db.set_acl(inbox, ALICE, "lrswte").await.unwrap();
    let r = s.jmap(ALICE, update(json!({"mailboxIds": {m(done): true}}))).await;
    assert_eq!(refused(&r), "forbidden", "{r}");
    db.set_acl(done, ALICE, "lri").await.unwrap();
    let r = s.jmap(ALICE, update(json!({"mailboxIds": {m(archive): true}}))).await;
    assert_eq!(refused(&r), "invalidProperties", "not shown to her: {r}");
    let r = s.jmap(ALICE, update(json!({"mailboxIds": {m(done): true}}))).await;
    assert_eq!(r[1][1]["list"][0]["mailboxIds"], json!({m(done): true}), "{r}");

    // Adding: made there, uploaded and imported, and copied from her own.
    let session: Value = s.http.get(format!("{}/.well-known/jmap", s.base)).basic_auth(ALICE, Some(PASSWORD)).send().await.unwrap().json().await.unwrap();
    assert_eq!(session["accounts"][&bob]["isReadOnly"], false, "{session}");
    let r = s.http.post(format!("{}/jmap/upload/{bob}", s.base)).basic_auth(ALICE, Some(PASSWORD)).body("Subject: imported\r\n\r\nx\r\n").send().await.unwrap();
    let blob = r.json::<Value>().await.unwrap()["blobId"].as_str().unwrap().to_string();
    assert!(!blob.is_empty());
    s.send(None, "cy@elsewhere.test", ALICE, &format!("From: cy@elsewhere.test\r\nTo: {ALICE}\r\nSubject: hers\r\n\r\nhi")).await;
    let own = db.mailbox(alice_id, "INBOX").await.unwrap().unwrap().id;
    let hers = format!("e{}", db.messages_in_mailboxes(&[own]).await.unwrap()[0].id);
    let text = json!({"bodyStructure": {"type": "text/plain", "partId": "1"}, "bodyValues": {"1": {"value": "x"}}, "subject": "made", "keywords": {"$flagged": true}});
    let made = |to: i64| {
        let mut e = text.clone();
        e["mailboxIds"] = json!({m(to): true});
        e
    };
    let r = s.jmap(ALICE, json!([
        ["Email/set", {"accountId": bob, "create": {"a": made(done), "b": made(inbox)}}, "c"],
        ["Email/import", {"accountId": bob, "emails": {"i": {"blobId": blob, "mailboxIds": {m(done): true}}, "j": {"blobId": blob, "mailboxIds": {m(inbox): true}}}}, "i"],
        ["Email/copy", {"fromAccountId": alice, "accountId": bob, "onSuccessDestroyOriginal": true, "create": {"k": {"id": hers, "mailboxIds": {m(done): true}}}}, "k"],
        ["Email/get", {"accountId": bob, "ids": ["#a", "#i", "#k"], "properties": ["subject", "keywords"]}, "g"],
    ])).await;
    assert_eq!(r[0][1]["notCreated"]["b"]["type"], "forbidden", "{r}");
    assert_eq!(r[1][1]["notCreated"]["j"]["type"], "forbidden", "{r}");
    assert_eq!(r[3][1]["destroyed"], json!([hers]), "{r}");
    let subjects: Vec<&str> = r[4][1]["list"].as_array().unwrap().iter().map(|e| e["subject"].as_str().unwrap()).collect();
    assert_eq!(subjects, ["made", "imported", "hers"], "{r}");
    assert_eq!(r[4][1]["list"][0]["keywords"], json!({}), "no right to flag in Done: {r}");
    // Her upload isn't Bob's to read.
    let r = s.http.get(format!("{}/jmap/download/{bob}/{blob}/x", s.base)).basic_auth(BOB, Some(PASSWORD)).send().await.unwrap();
    assert_eq!(r.status(), 404);

    // With no rights left there's no account.
    db.set_acl(inbox, ALICE, "").await.unwrap();
    db.set_acl(done, ALICE, "").await.unwrap();
    let r = s.jmap(ALICE, update(json!({"keywords/$seen": null}))).await;
    assert_eq!(r[0][0], "error", "{r}");
}

#[tokio::test]
async fn snoozed_mail_comes_back_by_itself() {
    let s = server().await;
    let id = s.id(BOB).await;
    let bob = format!("a{id}");
    let session: Value = s.http.get(format!("{}/.well-known/jmap", s.base)).basic_auth(BOB, Some(PASSWORD)).send().await.unwrap().json().await.unwrap();
    assert!(session["accounts"][&bob]["accountCapabilities"]["urn:ietf:params:jmap:mail:snooze"].is_object(), "{session}");
    for n in 1..=3 {
        s.send(None, "cy@elsewhere.test", BOB, &format!("From: cy@elsewhere.test\r\nTo: {BOB}\r\nSubject: m{n}\r\n\r\nhi")).await;
    }
    let inbox = s.mailbox(BOB, "inbox").await;
    // sync/jmap.rs `snoozed_mailbox` and `snooze`.
    let r = s.jmap(BOB, json!([
        ["Mailbox/set", {"accountId": bob, "create": {"p": {"name": "Picacho"}}}, "p"],
        ["Mailbox/set", {"accountId": bob, "create": {"z": {"name": "Snoozed", "parentId": "#p", "role": "snoozed"}}}, "z"],
        ["Mailbox/get", {"accountId": bob, "ids": ["#z"], "properties": ["role"]}, "g"],
        ["Email/query", {"accountId": bob, "sort": [{"property": "subject"}]}, "q"]])).await;
    assert_eq!(r[2][1]["list"][0]["role"], "snoozed", "{r}");
    let z = r[1][1]["created"]["z"]["id"].as_str().unwrap().to_string();
    let ids: Vec<String> = r[3][1]["ids"].as_array().unwrap().iter().map(|i| i.as_str().unwrap().to_string()).collect();
    let at = |secs: i64| (picacho_server::time::Utc::now() + jiff::SignedDuration::from_secs(secs)).strftime("%Y-%m-%dT%H:%M:%SZ").to_string();
    let snooze = |until: String| json!({"mailboxIds": {z.clone(): true}, "snoozed": {"until": until, "moveToMailboxId": inbox, "setKeywords": {"$seen": false, "$flagged": true}}});
    let get = json!(["Email/get", {"accountId": bob, "ids": ids, "properties": ["mailboxIds", "keywords", "snoozed"]}, "g"]);
    let (due, later) = (at(-5), at(3600));
    let r = s.jmap(BOB, json!([
        ["Email/set", {"accountId": bob, "update": {ids[0].clone(): {"keywords/$seen": true}, ids[1].clone(): {"snoozed": {"until": later}}, ids[2].clone(): {"mailboxIds": {z.clone(): true}, "snoozed": {"until": "soon"}}}}, "k"],
        ["Email/set", {"accountId": bob, "update": {ids[0].clone(): snooze(due.clone()), ids[1].clone(): snooze(later.clone()), ids[2].clone(): snooze(due)}}, "s"], get])).await;
    // Not in the snoozed mailbox, or no time: refused.
    assert_eq!(r[0][1]["notUpdated"].as_object().unwrap().len(), 2, "{r}");
    assert_eq!(r[1][1]["updated"].as_object().unwrap().len(), 3, "{r}");
    assert_eq!(r[2][1]["list"][1]["snoozed"], json!({"until": later, "moveToMailboxId": inbox, "setKeywords": {"$seen": false, "$flagged": true}}), "{r}");
    assert_eq!(r[2][1]["list"][0]["mailboxIds"], json!({z.clone(): true}));
    // Taken out by hand over IMAP, the third is awake already.
    let mut c = Imap::login(&s, BOB).await;
    c.ok("SELECT Picacho/Snoozed").await;
    c.ok("MOVE 3 Archive").await;
    assert_eq!(picacho_server::snooze::wake_due(&s.state).await.unwrap(), 1);
    assert_eq!(picacho_server::snooze::wake_due(&s.state).await.unwrap(), 0);
    let r = s.jmap(BOB, json!([get])).await;
    let l = &r[0][1]["list"];
    assert_eq!((&l[0]["mailboxIds"], &l[0]["keywords"]), (&json!({inbox.clone(): true}), &json!({"$flagged": true, "$hasnoattachment": true})), "{r}");
    assert!(l[0]["snoozed"]["until"].is_string(), "a record of it stays: {r}");
    assert_eq!(l[1]["mailboxIds"], json!({z.clone(): true}), "{r}");
    assert_eq!((&l[2]["snoozed"], &l[2]["keywords"]), (&Value::Null, &json!({"$hasnoattachment": true})), "{r}");
    // Unsnoozed by moving it, as the app does.
    let r = s.jmap(BOB, json!([["Email/set", {"accountId": bob, "update": {ids[1].clone(): {"mailboxIds": {inbox.clone(): true}}}}, "u"], get])).await;
    assert_eq!(r[1][1]["list"][1]["snoozed"], Value::Null, "{r}");
}

#[tokio::test]
async fn moving_snoozed_mail_by_hand_forgets_its_time() {
    let s = server().await;
    let id = s.id(BOB).await;
    let bob = format!("a{id}");
    s.send(None, "cy@elsewhere.test", BOB, &format!("From: cy@elsewhere.test\r\nTo: {BOB}\r\nSubject: m\r\n\r\nhi")).await;
    let z = s.state.db.create_mailbox(id, "Snoozed", "\\Snoozed").await.unwrap();
    let r = s.jmap(BOB, json!([["Email/query", {"accountId": bob}, "q"]])).await;
    let mail = r[0][1]["ids"][0].as_str().unwrap().to_string();
    let r = s.jmap(BOB, json!([["Email/set", {"accountId": bob, "update": {mail.clone(): {"mailboxIds": {format!("m{z}"): true}, "snoozed": {"until": "2020-01-01T00:00:00Z"}}}}, "s"]])).await;
    assert!(r[0][1]["updated"].get(&mail).is_some(), "{r}");
    let mut c = Imap::login(&s, BOB).await;
    c.ok("SELECT Snoozed").await;
    c.ok("MOVE 1 Archive").await;
    c.ok("SELECT Archive").await;
    c.ok("MOVE 1 Snoozed").await;
    assert_eq!(picacho_server::snooze::wake_due(&s.state).await.unwrap(), 0, "its old time came back with it");
    let r = s.jmap(BOB, json!([["Email/get", {"accountId": bob, "ids": [mail], "properties": ["mailboxIds", "snoozed"]}, "g"]])).await;
    assert_eq!(r[0][1]["list"][0]["snoozed"], Value::Null, "{r}");
    assert_eq!(r[0][1]["list"][0]["mailboxIds"], json!({format!("m{z}"): true}), "{r}");
}

async fn set_imap_snooze(s: &Srv, on: bool) {
    let mut st = (*s.state.settings()).clone();
    st.imap.snooze = on;
    s.state.save_settings(st).await.unwrap();
}

const PAST: &str = "\"01-Jan-2020 08:00:00 +0100\"";
const FUTURE: &str = "\"01-Jan-2099 08:00:00 +0100\"";

#[tokio::test]
async fn imap_snooze_is_off_unless_turned_on() {
    let s = server().await;
    let id = s.id(BOB).await;
    s.state.db.create_mailbox(id, "Snoozed", "\\Snoozed").await.unwrap();
    s.send(None, "cy@elsewhere.test", BOB, &format!("From: cy@elsewhere.test\r\nTo: {BOB}\r\nSubject: m\r\n\r\nhi")).await;
    let mut c = Imap::login(&s, BOB).await;
    assert!(!c.ok("CAPABILITY").await.contains("SNOOZE"));
    c.ok("SELECT INBOX").await;
    for cmd in ["SNOOZE", "UID SNOOZE"] {
        let r = c.cmd(&format!("{cmd} 1 {FUTURE}")).await;
        assert!(r.contains("t1 BAD"), "{r}");
    }
    c.ok("COPY 1 Snoozed").await;
    c.ok("MOVE 1 Snoozed").await;
    let r = c.cmd("APPEND Snoozed {13+}\r\nSubject: x\r\n\r\n").await;
    assert!(r.contains("t1 OK"), "{r}");
}

#[tokio::test]
async fn imap_snooze_brings_mail_back() {
    let s = server().await;
    set_imap_snooze(&s, true).await;
    let id = s.id(BOB).await;
    let db = &s.state.db;
    // A folder that only has the name isn't taken over.
    db.create_mailbox(id, "Snoozed", "").await.unwrap();
    let work = db.create_mailbox(id, "Work", "").await.unwrap();
    for n in 1..=3 {
        s.send(None, "cy@elsewhere.test", BOB, &format!("From: cy@elsewhere.test\r\nTo: {BOB}\r\nSubject: m{n}\r\n\r\nhi")).await;
    }
    let mut c = Imap::login(&s, BOB).await;
    assert!(c.ok("CAPABILITY").await.contains(" SNOOZE"));
    assert!(c.cmd(&format!("SNOOZE 1 {FUTURE}")).await.contains("t1 BAD"), "nothing is selected");
    c.ok("SELECT INBOX").await;
    for (bad, want) in [
        ("SNOOZE 1".to_string(), "BAD"),
        ("SNOOZE 1 \"tomorrow\"".into(), "BAD"),
        (format!("SNOOZE 1 {FUTURE} +FLAGS \\Seen"), "BAD"),
        (format!("SNOOZE 1 {FUTURE} +FLAGS (\\Recent)"), "BAD"),
        (format!("SNOOZE 1 {FUTURE} Work Archive"), "BAD"),
        (format!("SNOOZE 1 {FUTURE} Nowhere"), "NO [TRYCREATE]"),
    ] {
        let r = c.cmd(&bad).await;
        assert!(r.contains(&format!("t1 {want}")), "{bad}: {r}");
    }
    assert!(db.mailbox_by_special(id, "\\Snoozed").await.unwrap().is_none(), "made only when it's needed");

    let r = c.ok(&format!("SNOOZE 1 {PAST} +FLAGS (\\Flagged $Later) -FLAGS (\\Seen) Work")).await;
    let z = db.mailbox_by_special(id, "\\Snoozed").await.unwrap().unwrap();
    assert_eq!(z.name, "Snoozed 2");
    assert!(r.contains(&format!("* OK [COPYUID {} 1 1]", z.uidvalidity)) && r.contains("* 1 EXPUNGE"), "{r}");
    c.ok(&format!("UID SNOOZE 2:3 {FUTURE}")).await;
    assert_eq!(picacho_server::snooze::wake_due(&s.state).await.unwrap(), 1);
    let back = db.view(work).await.unwrap();
    assert_eq!(back.len(), 1);
    assert!(back[0].flags.contains("\\Flagged") && back[0].flags.contains("$later"), "{}", back[0].flags);

    // Snoozed again where it is, to INBOX by default.
    c.ok("SELECT \"Snoozed 2\"").await;
    let r = c.ok(&format!("SNOOZE 1 {PAST}")).await;
    assert!(r.contains(" 2 4] ") && r.contains("* 1 EXPUNGE"), "{r}");
    assert_eq!(picacho_server::snooze::wake_due(&s.state).await.unwrap(), 1);
    let inbox = db.mailbox(id, "INBOX").await.unwrap().unwrap();
    assert_eq!(db.view(inbox.id).await.unwrap().len(), 1);

    // Only SNOOZE puts mail there; taking it out is as ever.
    c.ok("SELECT INBOX").await;
    for cmd in ["COPY 1 \"Snoozed 2\"", "MOVE 1 \"Snoozed 2\"", "APPEND \"Snoozed 2\" {13+}\r\nSubject: x\r\n\r\n", "REPLACE 1 \"Snoozed 2\" {13+}\r\nSubject: x\r\n\r\n"] {
        let r = c.cmd(cmd).await;
        assert!(r.contains("t1 NO [CANNOT]"), "{cmd}: {r}");
    }
    assert_eq!(db.view(inbox.id).await.unwrap().len(), 1, "a refused REPLACE keeps the message");
    c.ok("SELECT \"Snoozed 2\"").await;
    c.ok("COPY 1 Archive").await;
    c.ok("MOVE 1 Archive").await;
    let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM snoozes WHERE woken = 0").fetch_one(&db.pool).await.unwrap();
    assert_eq!(left, 0);
    c.ok("EXAMINE INBOX").await;
    assert!(c.cmd(&format!("SNOOZE 1 {FUTURE}")).await.contains("t1 NO [READ-ONLY]"));
}

#[tokio::test]
async fn imap_snooze_keeps_to_the_rights_on_shared_folders() {
    let s = server().await;
    set_imap_snooze(&s, true).await;
    let db = &s.state.db;
    let alice = s.id(ALICE).await;
    s.send(None, "cy@elsewhere.test", ALICE, &format!("From: cy@elsewhere.test\r\nTo: {ALICE}\r\nSubject: m\r\n\r\nhi")).await;
    let inbox = db.mailbox(alice, "INBOX").await.unwrap().unwrap().id;
    let archive = db.mailbox(alice, "Archive").await.unwrap().unwrap().id;
    db.set_acl(inbox, BOB, "lrte").await.unwrap();
    db.set_acl(archive, BOB, "lri").await.unwrap();
    let mut c = Imap::login(&s, BOB).await;
    c.ok(&format!("SELECT Shared/{ALICE}/INBOX")).await;
    let mut refused = async |cmd: String, want: &str| {
        let r = c.cmd(&cmd).await;
        assert!(r.contains(&format!("t1 NO [{want}]")), "{cmd}: {r}");
    };
    refused(format!("SNOOZE 1 {PAST}"), "NOPERM").await;
    refused(format!("SNOOZE 1 {PAST} INBOX"), "CANNOT").await;
    refused(format!("SNOOZE 1 {PAST} +FLAGS (\\Flagged) Shared/{ALICE}/Archive"), "NOPERM").await;
    // She has no snoozed mailbox, and one isn't made for her.
    refused(format!("SNOOZE 1 {PAST} Shared/{ALICE}/Archive"), "NOPERM").await;
    let z = db.create_mailbox(alice, "Snoozed", "\\Snoozed").await.unwrap();
    refused(format!("SNOOZE 1 {PAST} Shared/{ALICE}/Archive"), "NOPERM").await;
    db.set_acl(z, BOB, "lri").await.unwrap();
    c.ok(&format!("SNOOZE 1 {PAST} Shared/{ALICE}/Archive")).await;
    assert_eq!(picacho_server::snooze::wake_due(&s.state).await.unwrap(), 1);
    assert_eq!(db.view(archive).await.unwrap().len(), 1);
}

#[tokio::test]
async fn filters_snooze_mail() {
    let s = server().await;
    let id = s.id(BOB).await;
    let db = &s.state.db;
    let script = "require [\"snooze\", \"imap4flags\", \"mailbox\"];\r\nif header :contains \"subject\" \"work\" {\r\n  setflag \"$Held\";\r\n  snooze :mailbox \"Work\" :create :addflags \"\\\\Flagged\" :removeflags \"$Held\" :weekdays [\"1\", \"2\", \"3\", \"4\", \"5\"] :tzid \"America/New_York\" \"08:00:00\";\r\n} else {\r\n  snooze \"08:00:00\";\r\n}\r\n";
    db.sieve_put(id, "main", script).await.unwrap();
    db.sieve_activate(id, Some("main")).await.unwrap();
    for subject in ["work", "other"] {
        s.send(None, "cy@elsewhere.test", BOB, &format!("From: cy@elsewhere.test\r\nTo: {BOB}\r\nSubject: {subject}\r\n\r\nhi")).await;
    }
    // Junk isn't brought to INBOX by a filter that names no folder.
    picacho_server::smtp::deliver_local(&s.state, id, format!("From: x@spam.test\r\nTo: {BOB}\r\nSubject: pills\r\n\r\nhi\r\n").as_bytes(), true).await.unwrap();
    let count = async |name: &str| db.view(db.mailbox(id, name).await.unwrap().unwrap().id).await.unwrap();
    assert_eq!((count("INBOX").await.len(), count("Junk").await.len()), (0, 1));
    let held = count("Snoozed").await;
    assert_eq!(held.len(), 2);
    assert!(held[0].flags.contains("$Held"), "{}", held[0].flags);
    let bob = format!("a{id}");
    let z = db.mailbox_by_special(id, "\\Snoozed").await.unwrap().unwrap().id;
    let r = s.jmap(BOB, json!([["Email/query", {"accountId": bob, "filter": {"inMailbox": format!("m{z}"), "subject": "work"}}, "q"],
        ["Email/get", {"accountId": bob, "#ids": {"resultOf": "q", "name": "Email/query", "path": "/ids"}, "properties": ["snoozed"]}, "g"]])).await;
    let snoozed = &r[1][1]["list"][0]["snoozed"];
    let until = picacho_server::time::parse_rfc3339(snoozed["until"].as_str().unwrap()).unwrap();
    assert!(until > picacho_server::time::Utc::now(), "{r}");
    assert_eq!(snoozed["setKeywords"], json!({"$flagged": true, "$held": false}), "{r}");
    assert!(db.mailbox(id, "Work").await.unwrap().is_none() && snoozed.get("moveToMailboxId").is_none(), "it's made on waking: {r}");

    assert_eq!(picacho_server::snooze::wake_due(&s.state).await.unwrap(), 0);
    sqlx::query("UPDATE snoozes SET until = 0").execute(&db.pool).await.unwrap();
    assert_eq!(picacho_server::snooze::wake_due(&s.state).await.unwrap(), 2);
    assert_eq!((count("INBOX").await.len(), count("Snoozed").await.len()), (1, 0));
    let work = count("Work").await;
    assert_eq!(work.len(), 1);
    assert_eq!(work[0].flags, "$hasnoattachment \\Flagged");
    let w = db.mailbox(id, "Work").await.unwrap().unwrap().id;
    let r = s.jmap(BOB, json!([["Email/get", {"accountId": bob, "ids": r[0][1]["ids"], "properties": ["snoozed"]}, "g"]])).await;
    assert_eq!(r[0][1]["list"][0]["snoozed"]["moveToMailboxId"], format!("m{w}"), "where it went: {r}");
}

/// draft-ietf-extra-email-snooze §5.1.1: what counts is the folders there
/// are when it wakes.
#[tokio::test]
async fn snoozed_mail_goes_to_the_folder_there_is_when_it_wakes() {
    let s = server().await;
    let id = s.id(BOB).await;
    let bob = format!("a{id}");
    let db = &s.state.db;
    let gone = db.create_mailbox(id, "Gone", "").await.unwrap();
    let byid = db.create_mailbox(id, "By id", "").await.unwrap();
    let mut n = 0;
    let mut arrive = async |args: String| {
        n += 1;
        let script = format!("require [\"snooze\", \"mailbox\", \"special-use\", \"mailboxid\"]; snooze {args} \"08:00:00\";");
        picacho_server::sieve::check(&script).unwrap();
        db.sieve_put(id, "main", &script).await.unwrap();
        db.sieve_activate(id, Some("main")).await.unwrap();
        s.send(None, "cy@elsewhere.test", BOB, &format!("From: cy@elsewhere.test\r\nTo: {BOB}\r\nSubject: m{n}\r\n\r\nhi")).await;
    };
    arrive(":mailbox \"Später\"".into()).await;
    arrive(":mailbox \"Gone\"".into()).await;
    arrive(format!(":mailboxid \"m{byid}\" :mailbox \"Nowhere\"")).await;
    arrive(":mailbox \"Mine\" :specialuse \"\\\\Memos\" :create".into()).await;
    arrive(":mailbox \"No*ne\" :create".into()).await;
    arrive(":mailbox \"Snoozed\" :create".into()).await;
    arrive(":mailbox \"Mine\" :create".into()).await;
    let snoozed = async || {
        let r = s.jmap(BOB, json!([["Email/query", {"accountId": bob, "sort": [{"property": "subject"}]}, "q"],
            ["Email/get", {"accountId": bob, "#ids": {"resultOf": "q", "name": "Email/query", "path": "/ids"}, "properties": ["snoozed"]}, "g"]])).await;
        r[1][1]["list"].as_array().unwrap().iter().map(|e| e["snoozed"]["moveToMailboxId"].as_str().map(String::from)).collect::<Vec<_>>()
    };
    let to = |m: i64| Some(format!("m{m}"));
    assert_eq!(snoozed().await, [None, to(gone), to(byid), None, None, None, None]);
    // Meanwhile: one is made, one goes, one gets another name.
    let later = db.create_mailbox(id, "Sp&AOQ-ter", "").await.unwrap();
    db.delete_mailbox(gone).await.unwrap();
    db.rename_mailbox(id, "By id", "Other", '/').await.unwrap();
    assert_eq!(snoozed().await, [to(later), None, to(byid), None, None, None, None]);
    sqlx::query("UPDATE snoozes SET until = 0").execute(&db.pool).await.unwrap();
    assert_eq!(picacho_server::snooze::wake_due(&s.state).await.unwrap(), 7);
    let boxes = db.list_mailboxes(id).await.unwrap();
    let named = |name: &str| boxes.iter().find(|m| m.name == name).unwrap_or_else(|| panic!("no {name}"));
    let (inbox, mine) = (named("INBOX").id, named("Mine"));
    assert_eq!(mine.special_use, "\\Memos");
    assert_eq!(snoozed().await, [to(later), to(inbox), to(byid), to(mine.id), to(inbox), to(inbox), to(mine.id)]);
    assert_eq!((db.view(inbox).await.unwrap().len(), db.view(mine.id).await.unwrap().len(), db.view(later).await.unwrap().len()), (3, 2, 1));
    assert!(!boxes.iter().any(|m| m.name.contains('*') || m.name == "Nowhere"));
}

#[tokio::test]
async fn mail_snoozed_before_an_upgrade_still_comes_back() {
    let s = server().await;
    let id = s.id(BOB).await;
    let db = &s.state.db;
    let work = db.create_mailbox(id, "Work", "").await.unwrap();
    db.sieve_put(id, "main", "require \"snooze\"; snooze \"08:00:00\";").await.unwrap();
    db.sieve_activate(id, Some("main")).await.unwrap();
    s.send(None, "cy@elsewhere.test", BOB, &format!("From: cy@elsewhere.test\r\nTo: {BOB}\r\nSubject: m\r\n\r\nhi")).await;
    // As the version before wrote it.
    sqlx::query("ALTER TABLE snoozes DROP COLUMN target").execute(&db.pool).await.unwrap();
    sqlx::query("UPDATE snoozes SET until = 0, move_to = $1").bind(work).execute(&db.pool).await.unwrap();
    for _ in 0..2 {
        picacho_server::dbx::migrate(db, false).await.unwrap();
    }
    assert_eq!(picacho_server::snooze::wake_due(&s.state).await.unwrap(), 1);
    assert_eq!(db.view(work).await.unwrap().len(), 1);
}

#[tokio::test]
async fn filters_put_verified_invitations_in_the_calendar() {
    let s = server().await;
    let (bob, alice) = (s.id(BOB).await, s.id(ALICE).await);
    let acc = s.state.db.get_account(alice).await.unwrap().unwrap();
    s.state.db.sieve_put(alice, "main", "require [\"processcalendar\"];\r\nprocesscalendar :deletecancelled;\r\n").await.unwrap();
    s.state.db.sieve_activate(alice, Some("main")).await.unwrap();
    let mail = |from: &str, method: &str, seq: u32, extra: &str| {
        format!(
            "From: {from}\r\nTo: {ALICE}\r\nSubject: Invitation\r\nMIME-Version: 1.0\r\nContent-Type: text/calendar; method={method}; charset=utf-8\r\n\r\nBEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nMETHOD:{method}\r\nBEGIN:VEVENT\r\nUID:inv-1\r\nDTSTAMP:2027010{seq}T000000Z\r\nSEQUENCE:{seq}\r\nDTSTART:20270105T1{seq}0000Z\r\nSUMMARY:Plan {seq}\r\nORGANIZER:mailto:{BOB}\r\nATTENDEE;PARTSTAT=NEEDS-ACTION:mailto:{BOB}\r\nATTENDEE;PARTSTAT=ACCEPTED:mailto:{ALICE}\r\n{extra}BEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT5M\r\nDESCRIPTION:x\r\nEND:VALARM\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
        )
    };
    let db = s.state.db.clone();
    let there = || {
        let (st, db, acc) = (s.state.clone(), db.clone(), acc.clone());
        async move {
            let p = picacho_server::dav::principal_for_account(&st, &acc).await.unwrap().unwrap();
            match db.dav_by_uid(p.id, "calendars/default", "inv-1").await.unwrap() {
                Some(n) => picacho_server::dav::store::read(&st, &n).await.unwrap(),
                None => String::new(),
            }
        }
    };
    // From outside without a DMARC pass, though it says it's from Bob.
    s.send(None, BOB, ALICE, &mail(BOB, "REQUEST", 1, "")).await;
    assert_eq!(there().await, "");
    // From Bob, signed in. Alice's answer is hers to give, and no alarm.
    s.send(Some(BOB), BOB, ALICE, &mail(BOB, "REQUEST", 1, "")).await;
    let e = there().await;
    assert!(e.contains("SUMMARY:Plan 1") && !e.contains("VALARM") && !e.contains("METHOD"), "{e}");
    assert!(!e.contains("PARTSTAT=ACCEPTED"), "{e}");
    // Older news, and someone else's, change nothing.
    s.send(Some(BOB), BOB, ALICE, &mail(BOB, "REQUEST", 0, "")).await;
    let d = db.domain_by_name("example.test").await.unwrap().unwrap().id;
    let hash = picacho_server::auth::hash_password(PASSWORD).unwrap();
    db.create_account("eve@example.test", d, &hash, "Eve", "user", 0).await.unwrap();
    s.send(Some("eve@example.test"), "eve@example.test", ALICE, &mail("eve@example.test", "REQUEST", 3, "")).await;
    s.send(Some("eve@example.test"), "eve@example.test", ALICE, &mail("eve@example.test", "CANCEL", 3, "")).await;
    assert!(there().await.contains("SUMMARY:Plan 1"));
    s.send(Some(BOB), BOB, ALICE, &mail(BOB, "REQUEST", 2, "")).await;
    let e = there().await;
    assert!(e.contains("SUMMARY:Plan 2") && !e.contains("PARTSTAT=ACCEPTED"), "{e}");
    s.send(Some(BOB), BOB, ALICE, &mail(BOB, "CANCEL", 3, "STATUS:CANCELLED\r\n")).await;
    assert_eq!(there().await, "");
    // Each message is kept as well.
    let inbox = db.mailbox(alice, "INBOX").await.unwrap().unwrap();
    assert_eq!(db.view(inbox.id).await.unwrap().len(), 7);
    let _ = bob;
}

#[tokio::test]
async fn filters_know_the_address_book_and_notify() {
    let s = server().await;
    let id = s.id(BOB).await;
    let bob = format!("a{id}");
    let r = s.jmap(BOB, json!([["AddressBook/get", {"accountId": bob}, "b"]])).await;
    let book = r[0][1]["list"][0]["id"].as_str().unwrap().to_string();
    let script = "require [\"extlists\", \"imap4flags\", \"enotify\", \"redirect-dsn\", \"copy\"];\r\n\
        if address :list \"from\" \":addrbook:default\" { addflag \"\\\\Flagged\"; }\r\n\
        else { notify :message \"New sender\" \"mailto:pager@elsewhere.test\"; notify \"mailto:alice@example.test\"; redirect :copy :notify \"NEVER\" \"copy@elsewhere.test\"; }\r\n";
    let r = s.jmap(BOB, json!([["ContactCard/set", {"accountId": bob, "create": {"c": {"addressBookIds": {book: true}, "name": {"full": "Cy"}, "emails": {"e": {"address": "Cy@Elsewhere.test"}}}}}, "s"]])).await;
    assert!(r[0][1]["created"]["c"]["id"].is_string(), "{r}");
    s.state.db.sieve_put(id, "main", script).await.unwrap();
    s.state.db.sieve_activate(id, Some("main")).await.unwrap();
    for (from, extra) in [("cy@elsewhere.test", ""), ("new@elsewhere.test", ""), ("bot@elsewhere.test", "Auto-Submitted: auto-replied\r\n")] {
        s.send(None, from, BOB, &format!("From: <{from}>\r\nTo: {BOB}\r\nSubject: about you\r\nMessage-ID: <{from}>\r\n{extra}\r\nsecret text")).await;
    }
    let inbox = s.state.db.mailbox(id, "INBOX").await.unwrap().unwrap();
    let flags: Vec<bool> = s.state.db.view(inbox.id).await.unwrap().iter().map(|e| e.flags.contains("\\Flagged")).collect();
    assert_eq!(flags, [true, false, false]);
    let q = s.state.db.list_queue().await.unwrap();
    let to = |a: &str| q.iter().filter(|i| i.recipients == [a.to_string()]).collect::<Vec<_>>();
    // One notice, about the one that wasn't automatic itself.
    let notices = to("pager@elsewhere.test");
    assert_eq!(notices.len(), 1);
    let raw = String::from_utf8_lossy(&s.state.blobs.get(&notices[0].blob).await.unwrap()).into_owned();
    assert!(raw.contains("Auto-Submitted: auto-notified") && raw.contains("Subject: New sender") && raw.contains("References: <new@elsewhere.test>") && !raw.contains("secret"), "{raw}");
    let local = s.newest(ALICE, "INBOX").await;
    assert!(local.contains("Subject: about you") && local.contains("auto-notified"), "{local}");
    let sent_on = to("copy@elsewhere.test");
    assert_eq!(sent_on.len(), 2);
    let dsn: String = sqlx::query_scalar("SELECT dsn FROM queue WHERE id = $1").bind(sent_on[0].id).fetch_one(&s.state.db.pool).await.unwrap();
    assert!(dsn.contains("NEVER"), "{dsn}");
}

#[tokio::test]
async fn an_ed25519_key_joins_the_rsa_key() {
    let s = server().await;
    let token = s.admin_token().await;
    let url = format!("{}/api/v1/domains", s.base);
    let post = async |path: &str, body: Value| s.http.post(format!("{url}{path}")).bearer_auth(&token).json(&body).send().await.unwrap();
    let names = |d: &Value, what: &str| d["dns"].as_array().unwrap().iter().filter(|r| r["value"].as_str().unwrap().starts_with(what)).map(|r| r["name"].as_str().unwrap().to_string()).collect::<Vec<_>>();
    let (rsa, ed25519) = ("v=DKIM1; k=rsa; p=", "v=DKIM1; k=ed25519; p=");

    // An older domain: RSA alone.
    let d: Value = post("/example.test/dkim?algorithm=rsa", json!({})).await.json().await.unwrap();
    assert_eq!((names(&d, rsa).len(), names(&d, ed25519).len()), (1, 0), "{d}");
    assert_eq!(d["dkim_ed25519_allowed"], true);
    let public = d["dkim_public"].clone();
    // The form RFC 6376's examples have, which every verifier reads.
    assert!(d["dns"].to_string().contains("k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEF"), "{}", d["dns"]);
    let d: Value = post("/example.test/dkim?algorithm=ed25519", json!({})).await.json().await.unwrap();
    assert_eq!(d["dkim_public"], public, "the RSA key stays");
    assert_eq!((names(&d, rsa).len(), names(&d, ed25519).len()), (1, 1), "{d}");
    assert_ne!(names(&d, rsa), names(&d, ed25519), "a selector each");
    assert_eq!(base64::engine::general_purpose::STANDARD.decode(d["dkim_ed25519_public"].as_str().unwrap()).unwrap().len(), 32);
    assert_eq!(post("/example.test/dkim?algorithm=dsa", json!({})).await.status(), 400);
    // A new domain and a plain "new key" get both.
    let d: Value = post("", json!({"name": "new.test"})).await.json().await.unwrap();
    assert!(!d["dkim_public"].as_str().unwrap().is_empty() && !d["dkim_ed25519_public"].as_str().unwrap().is_empty(), "{d}");
    let r: Value = post("/new.test/dkim", json!({})).await.json().await.unwrap();
    assert!(r["dkim_public"] != d["dkim_public"] && r["dkim_ed25519_public"] != d["dkim_ed25519_public"], "{r}");
    // The private keys stay inside.
    let stored = s.state.db.domain_by_name("new.test").await.unwrap().unwrap();
    let all = s.http.get(&url).bearer_auth(&token).send().await.unwrap().text().await.unwrap() + &r.to_string();
    assert!(!all.contains("private") && !all.contains(&stored.dkim_ed25519_private) && !all.contains(&stored.dkim_private), "{all}");

    // Submitted mail has both signatures and says where complaints go.
    s.send(Some(BOB), BOB, "cy@elsewhere.test", &format!("From: {BOB}\r\nTo: cy@elsewhere.test\r\nSubject: Hi\r\nMessage-ID: <both@example.test>\r\nList-Unsubscribe: <https://example.test/u>\r\n\r\nhi")).await;
    let (_, m) = s.queued().await.remove(0);
    assert_eq!((m.matches("DKIM-Signature:").count(), m.matches("a=ed25519-sha256").count()), (2, 1), "{m}");
    assert!(m.contains("\r\nCFBL-Address: abuse@example.test; report=arf\r\n"), "{m}");
    assert!(!picacho_server::cloudflare::for_sending(m.as_bytes()).windows(13).any(|w| w == b"CFBL-Address:"), "Cloudflare signs for itself");
}

#[tokio::test]
async fn older_databases_gain_the_second_key() {
    let s = server().await;
    let pool = &s.state.db.pool;
    for sql in [
        "ALTER TABLE domains DROP COLUMN dkim_ed25519_selector",
        "ALTER TABLE domains DROP COLUMN dkim_ed25519_private",
        "ALTER TABLE domains DROP COLUMN dkim_ed25519_public",
        "UPDATE domains SET dkim_selector = 'old', dkim_public = 'kept'",
        "CREATE TABLE dmarc_records (day TEXT NOT NULL)",
    ] {
        sqlx::query(sql).execute(pool).await.unwrap();
    }
    let again = AppState::new(s.state.config.clone()).await.unwrap();
    let d = again.db.domain_by_name("example.test").await.unwrap().unwrap();
    assert_eq!((d.dkim_selector.as_str(), d.dkim_public.as_str(), d.dkim_ed25519_public.as_str()), ("old", "kept", ""));
    assert!(sqlx::query("SELECT day FROM dmarc_records").fetch_optional(&again.db.pool).await.is_err(), "RFC 7489's counts are gone");
}

#[tokio::test]
async fn cnsa_makes_no_ed25519_keys() {
    let s = server_with(|c| c.crypto.cnsa = true, None).await;
    let token = s.admin_token().await;
    let post = async |q: &str| s.http.post(format!("{}/api/v1/domains/example.test/dkim{q}", s.base)).bearer_auth(&token).send().await.unwrap();
    assert_eq!(post("?algorithm=ed25519").await.status(), 400);
    let d: Value = post("").await.json().await.unwrap();
    assert!(!d["dkim_public"].as_str().unwrap().is_empty() && d["dkim_ed25519_public"] == "" && d["dkim_ed25519_allowed"] == false, "{d}");
    assert!(!d["dns"].to_string().contains("ed25519"), "{d}");
}

#[tokio::test]
async fn dns_suggestions_name_the_authority_and_published_keys() {
    let s = server_with(|c| c.tls.acme = Some(Default::default()), None).await;
    let token = s.admin_token().await;
    let records = async |domain: &str| -> Vec<(String, String, String)> {
        let d: Value = s.http.get(format!("{}/api/v1/domains/{domain}", s.base)).bearer_auth(&token).send().await.unwrap().json().await.unwrap();
        let text = |r: &Value, k: &str| r[k].as_str().unwrap().to_string();
        d["dns"].as_array().unwrap().iter().filter(|r| r["type"] == "CAA" || r["type"] == "OPENPGPKEY").map(|r| (text(r, "type"), text(r, "name"), text(r, "value"))).collect()
    };
    let caa = |r: &[(String, String, String)]| r.iter().filter(|r| r.0 == "CAA").map(|r| format!("{} {}", r.1, r.2)).collect::<Vec<_>>();
    let r = records("example.test").await;
    assert_eq!(caa(&r), ["mx.example.test 0 issue \"letsencrypt.org\"", "example.test 0 issuemail \";\""]);
    assert_eq!(r.len(), 2, "no keys yet: {r:?}");

    // Bob's key, under his address only: the alias has no User ID in it.
    let (armored, fingerprint) = openpgp_key("Bob <bob@example.test>");
    s.state.db.set_encryption_key(s.id(BOB).await, Some((&armored, &fingerprint))).await.unwrap();
    s.state.db.create_alias("sales@example.test", BOB).await.unwrap();
    let r = records("example.test").await;
    let keys: Vec<_> = r.iter().filter(|r| r.0 == "OPENPGPKEY").collect();
    assert_eq!(keys.len(), 1, "{r:?}");
    // SHA-256 of "bob", 28 octets of it.
    assert_eq!(keys[0].1, "81b637d8fcd2c6da6359e6963113a1170de795e4b725b84d1e0b4cfd._openpgpkey.example.test");
    assert_eq!(base64::engine::general_purpose::STANDARD.decode(&keys[0].2).unwrap(), picacho_server::encryption::wkd_key(&armored, BOB).unwrap());
    // Not for accounts turned off.
    sqlx::query("UPDATE accounts SET active = 0 WHERE email = $1").bind(BOB).execute(&s.state.db.pool).await.unwrap();
    assert_eq!(records("example.test").await.len(), 2);
    // The first addresses only.
    let d = s.state.db.domain_by_name("example.test").await.unwrap().unwrap();
    for i in 0..22 {
        let email = format!("p{i}@example.test");
        let id = s.state.db.create_account(&email, d.id, "!", "P", "user", 0).await.unwrap();
        let (armored, fingerprint) = openpgp_key(&format!("P <{email}>"));
        s.state.db.set_encryption_key(id, Some((&armored, &fingerprint))).await.unwrap();
    }
    assert_eq!(records("example.test").await.iter().filter(|r| r.0 == "OPENPGPKEY").count(), 20);
}

/// An OpenPGP key for `user`, armored, and its fingerprint.
fn openpgp_key(user: &str) -> (String, String) {
    use pgp::composed::{ArmorOptions, EncryptionCaps, KeyType, SecretKeyParamsBuilder, SignedPublicKey, SubkeyParamsBuilder};
    let mut encrypt = SubkeyParamsBuilder::default();
    encrypt.key_type(KeyType::X25519).can_encrypt(EncryptionCaps::All);
    let mut params = SecretKeyParamsBuilder::default();
    params.key_type(KeyType::Ed25519).can_certify(true).can_sign(true).primary_user_id(user.into()).subkeys(vec![encrypt.build().unwrap()]);
    let armored = SignedPublicKey::from(params.build().unwrap().generate(&mut rand::rng()).unwrap()).to_armored_string(ArmorOptions::default()).unwrap();
    let (_, fingerprint) = picacho_server::encryption::parse_key(&armored).unwrap();
    (armored, fingerprint)
}

/// The app saves its filters as one script, made and turned on in one
/// request (RFC 9661 §2.4), and only over what it showed.
#[tokio::test]
async fn filters_are_turned_on_as_they_are_saved() {
    let s = server().await;
    let acc = format!("a{}", s.id(BOB).await);
    let call = async |method: &str, args: Value| -> Value {
        let mut args = args;
        args["accountId"] = json!(acc);
        let body = json!({"using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:sieve", "urn:ietf:params:jmap:vacationresponse"], "methodCalls": [[method, args, "0"]]});
        let r: Value = s.http.post(format!("{}/jmap/api", s.base)).basic_auth(BOB, Some(PASSWORD)).json(&body).send().await.unwrap().json().await.unwrap();
        r["methodResponses"][0][1].clone()
    };
    let mut blobs = vec![];
    for folder in ["One", "Two"] {
        blobs.push(s.upload(BOB, "application/sieve", format!("require \"fileinto\";\r\nfileinto \"{folder}\";\r\n").as_bytes()).await);
    }
    let shown = call("SieveScript/get", json!({"ids": null})).await["state"].clone();
    let r = call("SieveScript/set", json!({"ifInState": shown, "create": {"s": {"name": "picacho", "blobId": blobs[0]}}, "onSuccessActivateScript": "#s"})).await;
    let first = r["created"]["s"]["id"].clone();
    assert!(r["created"]["s"]["isActive"] == true && r["oldState"] == shown && r["newState"] != shown, "{r}");
    assert_eq!(s.state.db.sieve_active(s.id(BOB).await).await.unwrap().unwrap().name, "picacho");
    // Another app's change since is told, not undone.
    let r = call("SieveScript/set", json!({"ifInState": shown, "update": {first.as_str().unwrap(): {"blobId": blobs[1]}}})).await;
    assert_eq!(r["type"], "stateMismatch", "{r}");
    // Another script in its place: both are reported.
    let r = call("SieveScript/set", json!({"create": {"s": {"name": "other", "blobId": blobs[1]}}, "onSuccessActivateScript": "#s"})).await;
    let second = r["created"]["s"]["id"].clone();
    assert!(r["created"]["s"]["isActive"] == true && r["updated"] == json!({first.as_str().unwrap(): {"isActive": false}}), "{r}");
    // Not when something in the request failed, nor for an unknown script.
    let r = call("SieveScript/set", json!({"destroy": ["S999"], "onSuccessActivateScript": first})).await;
    assert!(r["notDestroyed"]["S999"].is_object() && r["updated"] == json!({}), "{r}");
    for unknown in ["#nope", "S999", "nope", ""] {
        let r = call("SieveScript/set", json!({"onSuccessActivateScript": unknown})).await;
        assert!(r["updated"] == json!({}) && r["oldState"] == r["newState"], "{r}");
    }
    assert_eq!(s.state.db.sieve_active(s.id(BOB).await).await.unwrap().unwrap().name, "other");
    // Off, then on again.
    let r = call("SieveScript/set", json!({"onSuccessDeactivateScript": true})).await;
    assert_eq!(r["updated"], json!({second.as_str().unwrap(): {"isActive": false}}), "{r}");
    assert!(s.state.db.sieve_active(s.id(BOB).await).await.unwrap().is_none());
    let r = call("SieveScript/set", json!({"onSuccessDeactivateScript": true, "onSuccessActivateScript": first})).await;
    assert_eq!(r["updated"], json!({first.as_str().unwrap(): {"isActive": true}}), "{r}");

    // The away reply likewise.
    let shown = call("VacationResponse/get", json!({"ids": null})).await["state"].clone();
    let away = json!({"ifInState": shown, "update": {"singleton": {"isEnabled": true, "textBody": "Away"}}});
    assert!(call("VacationResponse/set", away.clone()).await["updated"].get("singleton").is_some());
    assert_eq!(call("VacationResponse/set", away).await["type"], "stateMismatch");
    assert_eq!(call("VacationResponse/changes", json!({"sinceState": shown})).await["type"], "cannotCalculateChanges");
}

/// The app's filters refuse mail with a reason of several lines. The report
/// is from the host's address, so the domain signs it.
#[tokio::test]
async fn refusals_by_filter_say_why_and_are_signed() {
    let s = server().await;
    let mut d = s.state.db.domain_by_name("example.test").await.unwrap().unwrap();
    (d.dkim_private, d.dkim_public) = picacho_server::smtp::delivery::generate_dkim(2048).unwrap();
    d.dkim_selector = "r".into();
    s.state.db.update_domain(&d).await.unwrap();
    let id = s.id(BOB).await;
    s.state.db.sieve_put(id, "picacho", "require \"reject\";\r\nreject \"Not wanted.\r\nReally.\";\r\n").await.unwrap();
    s.state.db.sieve_activate(id, Some("picacho")).await.unwrap();
    s.send(None, "x@elsewhere.test", BOB, &format!("From: x@elsewhere.test\r\nTo: {BOB}\r\nSubject: Buy\r\n\r\nhi")).await;
    let (to, report) = s.queued().await.remove(0);
    assert_eq!(to, "x@elsewhere.test");
    assert!(report.contains("Diagnostic-Code: smtp; 550 5.7.1 Not wanted. Really.\r\n"), "{report}");
    assert!(report.starts_with("DKIM-Signature: ") && report.contains(" d=example.test;") && report.contains("From: Mail Delivery System <MAILER-DAEMON@mx.example.test>"), "{report}");
}

/// A filter on the address book, by someone who has never opened their
/// contacts, matches nobody, and the rest of the script runs.
#[tokio::test]
async fn filters_work_before_there_is_an_address_book() {
    let s = server().await;
    let id = s.id(BOB).await;
    let script = "require [\"extlists\", \"fileinto\", \"mailbox\"];\r\nif address :list \"from\" \"urn:ietf:params:sieve:addrbook:default\" { discard; }\r\nif header :contains \"subject\" \"bill\" { fileinto :create \"Bills\"; }\r\n";
    s.state.db.sieve_put(id, "picacho", script).await.unwrap();
    s.state.db.sieve_activate(id, Some("picacho")).await.unwrap();
    s.send(None, "x@elsewhere.test", BOB, "From: x@elsewhere.test\r\nSubject: Your bill\r\n\r\nhi").await;
    assert!(s.newest(BOB, "Bills").await.contains("Your bill"));
}

/// A contact made, changed and deleted within a second: an app that saw it
/// in between hears that it's gone.
#[tokio::test]
async fn quick_changes_to_a_contact_dont_hide_its_deletion() {
    let s = server().await;
    let acc = format!("a{}", s.id(BOB).await);
    let one = async |method: &str, mut args: Value| -> Value {
        args["accountId"] = json!(acc);
        s.jmap(BOB, json!([[method, args, "0"]])).await[0][1].take()
    };
    let book = one("AddressBook/get", json!({"ids": null})).await["list"][0]["id"].as_str().unwrap().to_string();
    let calendar = one("Calendar/get", json!({"ids": null})).await["list"][0]["id"].as_str().unwrap().to_string();
    for (kind, made) in [
        ("ContactCard", json!({"@type": "Card", "version": "2.0", "name": {"full": "Cy"}, "addressBookIds": {book: true}})),
        ("CalendarEvent", json!({"@type": "Event", "title": "Lunch", "start": "2026-12-24T12:00:00", "duration": "PT1H", "calendarIds": {calendar: true}})),
    ] {
        let before = one(&format!("{kind}/get"), json!({"ids": []})).await["state"].clone();
        let r = one(&format!("{kind}/set"), json!({"create": {"c": made}})).await;
        let id = r["created"]["c"]["id"].as_str().unwrap_or_else(|| panic!("{r}")).to_string();
        let seen = r["newState"].clone();
        let r = one(&format!("{kind}/set"), json!({"update": {&id: {"keywords": {"friend": true}}}})).await;
        assert!(r["updated"].get(&id).is_some(), "{r}");
        assert_eq!(one(&format!("{kind}/changes"), json!({"sinceState": seen})).await["updated"], json!([id]));
        assert_eq!(one(&format!("{kind}/changes"), json!({"sinceState": before})).await["created"], json!([id]));
        one(&format!("{kind}/set"), json!({"destroy": [id]})).await;
        assert_eq!(one(&format!("{kind}/changes"), json!({"sinceState": seen})).await["destroyed"], json!([id]));
        let r = one(&format!("{kind}/changes"), json!({"sinceState": before})).await;
        assert!(r["created"] == json!([]) && r["destroyed"] == json!([]), "{r}");
    }
}

/// Apps read the session again, over a new connection, when an answer's
/// `sessionState` isn't its `state` (RFC 8620 §3.4): only its own changes
/// may move it.
#[tokio::test]
async fn the_session_state_moves_with_the_session_alone() {
    let s = server().await;
    let session = async |user: &str| -> Value { s.http.get(format!("{}/jmap/session", s.base)).basic_auth(user, Some(PASSWORD)).send().await.unwrap().json().await.unwrap() };
    let answered = async |user: &str, calls: Value| -> Value {
        let body = json!({"using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"], "methodCalls": calls});
        let r: Value = s.http.post(format!("{}/jmap/api", s.base)).basic_auth(user, Some(PASSWORD)).json(&body).send().await.unwrap().json().await.unwrap();
        r["sessionState"].clone()
    };
    let echo = || json!([["Core/echo", {}, "e"]]);
    let first = session(BOB).await["state"].clone();
    assert!(first.is_string());
    // Mail that arrives or changes, and time, don't.
    s.send(None, "x@elsewhere.test", BOB, "From: x@elsewhere.test\r\nSubject: One\r\n\r\nhi").await;
    let inbox = s.mailbox(BOB, "inbox").await;
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let made = json!([["Mailbox/set", {"accountId": format!("a{}", s.id(BOB).await), "create": {"n": {"name": "New"}}}, "m"]]);
    assert_eq!(answered(BOB, made).await, first);
    assert_eq!(answered(BOB, echo()).await, first);
    assert_eq!(session(BOB).await["state"], first);
    // Another's mailbox shared with the sign-in is another account.
    let alice = format!("a{}", s.id(ALICE).await);
    let shared = s.mailbox(ALICE, "inbox").await;
    let patch = |rights: Value| json!([["Mailbox/set", {"accountId": alice, "update": {&shared: {"shareWith": rights}}}, "s"]]);
    let bob = format!("P{}", s.id(BOB).await);
    let r = s.jmap(ALICE, patch(json!({&bob: {"mayReadItems": true}}))).await;
    assert!(r[0][1]["updated"].get(&shared).is_some(), "{r}");
    let second = answered(BOB, echo()).await;
    assert_ne!(second, first);
    let now = session(BOB).await;
    assert!(now["accounts"].get(&alice).is_some() && now["state"] == second, "{now}");
    s.jmap(ALICE, patch(Value::Null)).await;
    assert_eq!(answered(BOB, echo()).await, first);
    // So do limits the session names.
    let mut set = (*s.state.settings()).clone();
    set.limits.max_message_bytes += 1;
    s.state.save_settings(set).await.unwrap();
    let third = answered(BOB, echo()).await;
    assert!(third != first && session(BOB).await["state"] == third && !inbox.is_empty());
}

/// RFC 8620 §7.1: a StateChange has the types that changed, so mail doesn't
/// have an app read its calendars and contacts again.
#[tokio::test]
async fn pushes_name_the_types_that_changed() {
    let s = server().await;
    let acc = format!("a{}", s.id(BOB).await);
    let listen = async |last: Option<String>| {
        let mut r = s.http.get(format!("{}/jmap/eventsource?types=*&closeafter=state&ping=0", s.base)).basic_auth(BOB, Some(PASSWORD));
        if let Some(l) = last {
            r = r.header("Last-Event-ID", l);
        }
        let r = r.send().await.unwrap();
        assert_eq!(r.status(), 200);
        r
    };
    let read = async |r: reqwest::Response| {
        let text = tokio::time::timeout(std::time::Duration::from_secs(15), r.text()).await.expect("a push").unwrap();
        let of = |p: &str| text.lines().find_map(|l| l.strip_prefix(p)).unwrap_or_else(|| panic!("{text}")).to_string();
        let v: Value = serde_json::from_str(&of("data: ")).unwrap();
        (v["changed"][&acc].as_object().unwrap().keys().cloned().collect::<Vec<_>>(), of("id: "))
    };
    s.jmap(BOB, json!([["Calendar/get", {"accountId": acc, "ids": null}, "c"], ["AddressBook/get", {"accountId": acc, "ids": null}, "a"]])).await;
    let mail = |subject: &str| format!("From: x@elsewhere.test\r\nSubject: {subject}\r\n\r\nhi");
    let l = listen(None).await;
    s.send(None, "x@elsewhere.test", BOB, &mail("One")).await;
    let (types, id) = read(l).await;
    assert_eq!(types, ["Email", "EmailDelivery", "Mailbox", "Thread"]);
    // While away: read, and an event.
    let inbox = s.mailbox(BOB, "inbox").await;
    let r = s.jmap(BOB, json!([["Email/query", {"accountId": acc, "filter": {"inMailbox": inbox}}, "q"], ["Calendar/get", {"accountId": acc, "ids": null}, "c"]])).await;
    let (email, calendar) = (r[0][1]["ids"][0].as_str().unwrap(), r[1][1]["list"][0]["id"].as_str().unwrap());
    s.jmap(BOB, json!([["Email/set", {"accountId": acc, "update": {email: {"keywords/$seen": true}}}, "s"]])).await;
    let (types, id) = read(listen(Some(id)).await).await;
    assert_eq!(types, ["Email", "Mailbox"]);
    let r = s.jmap(BOB, json!([["CalendarEvent/set", {"accountId": acc, "create": {"e": {"@type": "Event", "title": "Lunch", "start": "2026-12-24T12:00:00", "duration": "PT1H", "calendarIds": {calendar: true}}}}, "e"]])).await;
    assert!(r[0][1]["created"]["e"].is_object(), "{r}");
    let (types, _) = read(listen(Some(id)).await).await;
    assert!(types.contains(&"CalendarEvent".into()) && !types.iter().any(|t| t.starts_with("Email") || t == "Mailbox" || t == "ContactCard"), "{types:?}");
    // From a state that was never given, every type.
    let (types, _) = read(listen(Some("999999".into())).await).await;
    assert!(["Email", "CalendarEvent", "ContactCard", "FileNode"].iter().all(|t| types.contains(&t.to_string())), "{types:?}");
}

/// A resolver answering TXT queries from `zone`, SERVFAIL for names whose
/// record is "SERVFAIL", NXDOMAIN for everything else, and to any query with
/// the alias for names whose record is "CNAME <target>".
async fn resolver(zone: &[(&str, &str)]) -> mail_auth::MessageAuthenticator {
    use mail_auth::hickory_resolver::config::{ConnectionConfig, NameServerConfig, ResolverConfig, ResolverOpts};
    let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = sock.local_addr().unwrap().port();
    let zone: std::collections::HashMap<String, String> = zone.iter().map(|(n, t)| (n.to_string(), t.to_string())).collect();
    tokio::spawn(async move {
        let mut buf = [0u8; 1500];
        while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
            let q = &buf[..n];
            let (mut i, mut labels) = (12, vec![]);
            while q[i] != 0 {
                let l = q[i] as usize;
                labels.push(String::from_utf8_lossy(&q[i + 1..i + 1 + l]).to_ascii_lowercase());
                i += 1 + l;
            }
            let found = zone.get(&labels.join("."));
            let alias = found.and_then(|t| t.strip_prefix("CNAME "));
            let txt = found.filter(|t| q[i + 2] == 16 && *t != "SERVFAIL" && alias.is_none());
            let rcode = match found {
                Some(t) if t == "SERVFAIL" => 2,
                Some(_) => 0,
                None => 3,
            };
            let mut r = [&q[..2], &[0x81, 0x80 | rcode, 0, 1, 0, u8::from(txt.is_some() || alias.is_some()), 0, 0, 0, 0], &q[12..i + 5]].concat();
            if let Some(t) = txt {
                r.extend([0xc0, 0x0c, 0, 16, 0, 1, 0, 0, 0, 0, 0, t.len() as u8 + 1, t.len() as u8]);
                r.extend(t.as_bytes());
            }
            if let Some(target) = alias {
                let name: Vec<u8> = target.split('.').flat_map(|l| [&[l.len() as u8], l.as_bytes()].concat()).chain([0]).collect();
                r.extend([0xc0, 0x0c, 0, 5, 0, 1, 0, 0, 0, 0, 0, name.len() as u8]);
                r.extend(name);
            }
            let _ = sock.send_to(&r, peer).await;
        }
    });
    let mut conn = ConnectionConfig::udp();
    conn.port = port;
    let mut ns = NameServerConfig::udp("127.0.0.1".parse().unwrap());
    ns.connections = vec![conn];
    let mut opts = ResolverOpts::default();
    opts.timeout = std::time::Duration::from_secs(2);
    opts.attempts = 1;
    opts.edns0 = false;
    mail_auth::MessageAuthenticator::new(ResolverConfig::from_name_servers(vec![ns]), opts).unwrap()
}

#[tokio::test]
async fn dmarc_reports_go_to_the_policy_domain() {
    let dns = resolver(&[
        ("_dmarc.sender.test", "v=DMARC1; p=reject; rua=mailto:dmarc@sender.test,mailto:victim@elsewhere.test"),
        ("news.sender.test", "v=spf1 ip4:127.0.0.1 -all"),
        ("spoof.sender.test", "v=spf1 -all"),
        ("_dmarc.quiet.test", "v=DMARC1; p=none"),
        ("_dmarc.broken.test", "SERVFAIL"),
    ])
    .await;
    let s = server_with(|_| {}, Some(dns)).await;
    let mut set = (*s.state.settings()).clone();
    set.security.verify_inbound = true;
    set.reports.send_dmarc = true;
    set.reports.org_name = Some("Example Mail, Inc.".into());
    s.state.save_settings(set).await.unwrap();
    let msg = |from: &str| format!("From: <{from}>\r\nTo: {BOB}\r\nSubject: Hi\r\n\r\nhi");
    for from in ["a@news.sender.test", "b@news.sender.test", "a@quiet.test"] {
        s.send(None, from, BOB, &msg(from)).await;
    }
    let refused = s.submit(None, "a@spoof.sender.test", BOB, &msg("a@spoof.sender.test")).await;
    assert!(refused.starts_with("550"), "{refused}");
    let pool = &s.state.db.pool;
    let count = async |sql: &'static str| -> i64 { sqlx::Row::get(&sqlx::query(sql).fetch_one(pool).await.unwrap(), 0) };
    assert_eq!(count("SELECT COUNT(*) FROM dmarc_rows WHERE domain = 'sender.test'").await, 2, "two rows");
    assert_eq!(count("SELECT COUNT(*) FROM dmarc_rows").await, 2, "none for a domain that asked for no reports");

    // Today's wait for the day to end.
    picacho_server::reports::run(&s.state).await;
    assert!(s.queued().await.is_empty());
    let yesterday = (picacho_server::time::Utc::now() - picacho_server::time::days(1)).strftime("%Y-%m-%d").to_string();
    sqlx::query("UPDATE dmarc_rows SET day = $1").bind(&yesterday).execute(pool).await.unwrap();
    sqlx::query("INSERT INTO dmarc_rows (day, domain, hash, data, policy, count, last_seen) SELECT day, 'broken.test', hash, data, policy, count, last_seen FROM dmarc_rows").execute(pool).await.unwrap();
    picacho_server::reports::run(&s.state).await;
    let mut q = s.queued().await;
    assert_eq!(q.iter().map(|q| q.0.as_str()).collect::<Vec<_>>(), ["dmarc@sender.test"], "the stranger never agreed");
    let mail = q.remove(0).1;
    assert!(mail.contains("Subject: Report Domain: sender.test\r\n Submitter: mx.example.test\r\n Report-ID: <"), "{mail}");
    let b64: String = mail.split("filename=\"mx.example.test!sender.test!").nth(1).unwrap().split("\r\n\r\n").nth(1).unwrap().split("--").next().unwrap().split_whitespace().collect();
    let gz = base64::engine::general_purpose::STANDARD.decode(b64).unwrap();
    let mut xml = String::new();
    std::io::Read::read_to_string(&mut flate2::read::GzDecoder::new(&gz[..]), &mut xml).unwrap();
    let report = picacho_server::xml::parse(xml.as_bytes()).unwrap();
    assert_eq!(report.ns, "urn:ietf:params:xml:ns:dmarc-2.0");
    assert_eq!(report.find_text("report_metadata/org_name"), "Example Mail, Inc.");
    assert_eq!((report.find_text("policy_published/domain"), report.find_text("policy_published/p")), ("sender.test".into(), "reject".into()));
    let records: Vec<_> = report
        .elements()
        .filter(|e| e.name == "record")
        .map(|r| ["row/count", "row/policy_evaluated/disposition", "row/policy_evaluated/spf", "identifiers/header_from", "identifiers/envelope_from", "auth_results/spf/result"].map(|p| r.find_text(p)))
        .collect();
    assert_eq!(records, [["2", "pass", "pass", "news.sender.test", "news.sender.test", "pass"], ["1", "reject", "fail", "spoof.sender.test", "spoof.sender.test", "fail"]]);

    // Sent once; what DNS didn't answer for waits.
    picacho_server::reports::run(&s.state).await;
    assert_eq!(s.queued().await.len(), 1);
    assert_eq!((count("SELECT COUNT(*) FROM dmarc_rows").await, count("SELECT COUNT(*) FROM dmarc_rows WHERE domain = 'broken.test'").await), (2, 2));
}

#[tokio::test]
async fn dmarc_failures_are_reported_if_turned_on() {
    let dns = resolver(&[
        ("_dmarc.fails.test", "v=DMARC1; p=none; ruf=mailto:fail@fails.test,mailto:victim@elsewhere.test"),
        ("fails.test", "v=spf1 ip4:192.0.2.1 -all"),
        ("_dmarc.strict.test", "v=DMARC1; p=reject; ruf=mailto:fail@strict.test"),
        ("_dmarc.sigs.test", "v=DMARC1; p=none; fo=d; ruf=mailto:fail@sigs.test"),
        ("_dmarc.suffix.test", "v=DMARC1; p=none; psd=y; ruf=mailto:fail@suffix.test"),
        ("_dmarc.passes.test", "v=DMARC1; p=none; fo=1; ruf=mailto:fail@passes.test"),
        ("passes.test", "v=spf1 ip4:127.0.0.1 -all"),
        ("_dmarc.broken.test", "SERVFAIL"),
    ])
    .await;
    let s = server_with(|_| {}, Some(dns)).await;
    let mut set = (*s.state.settings()).clone();
    // Settings stored before this existed still load, with it off.
    let mut old = serde_json::to_value(&set).unwrap();
    for name in ["send_dmarc_failures", "send_partial_dmarc_failures"] {
        assert_eq!(old["reports"].as_object_mut().unwrap().remove(name), Some(json!(false)));
    }
    assert_eq!(serde_json::from_value::<picacho_server::settings::LiveSettings>(old).unwrap(), set);
    set.security.verify_inbound = true;
    s.state.save_settings(set.clone()).await.unwrap();
    let settled = async || {
        s.state.tasks.close();
        s.state.tasks.wait().await;
        s.state.tasks.reopen();
        s.queued().await
    };
    let msg = |from: &str, extra: &str| format!("{extra}From: Ann Lee <{from}>\r\nTo: Bob <{BOB}>\r\nSubject: Secret plans\r\nMessage-ID: <m1@fails.test>\r\n\r\nMeet me at noon");
    let (ann, bad) = ("ann@fails.test", "DKIM-Signature: v=1; a=rsa-sha256; d=fails.test; s=gone; i=ann@fails.test; c=relaxed/relaxed; h=From; bh=AAAA; b=AAAA\r\n");
    s.send(None, ann, BOB, &msg(ann, bad)).await;
    assert!(settled().await.is_empty(), "off by default");
    set.reports.send_dmarc_failures = true;
    s.state.save_settings(set).await.unwrap();
    s.send(None, ann, BOB, &msg(ann, bad)).await;
    assert!(settled().await.is_empty(), "nothing unsigned goes out");

    let mut d = s.state.db.domain_by_name("example.test").await.unwrap().unwrap();
    (d.dkim_private, d.dkim_public) = picacho_server::smtp::delivery::generate_dkim(2048).unwrap();
    d.dkim_selector = "s1".into();
    s.state.db.update_domain(&d).await.unwrap();
    let other = "eve@fails.test";
    // Not about automatic mail, nor what passed or can't be told, nor for
    // zero-access accounts or people elsewhere.
    let zero = s.id(ALICE).await;
    sqlx::query("INSERT INTO za_accounts (account_id, version, public_key, mode, updated) VALUES ($1, 1, $2, 'private', 0)").bind(zero).bind(picacho_server::za::b64(&[7u8; 32])).execute(&s.state.db.pool).await.unwrap();
    s.state.db.create_alias("both@example.test", &format!("{BOB},{ALICE}")).await.unwrap();
    s.state.db.create_alias("away@example.test", &format!("{BOB},carol@far.test")).await.unwrap();
    let bounce = msg(ann, "Auto-Submitted: auto-replied\r\n");
    s.send(None, other, BOB, &bounce).await;
    s.send(None, "", BOB, &msg(ann, "")).await;
    s.send(None, "a@suffix.test", BOB, &msg("a@suffix.test", "")).await;
    s.send(None, "a@passes.test", BOB, &msg("a@passes.test", "")).await;
    s.send(None, "a@broken.test", BOB, &msg("a@broken.test", "")).await;
    s.send(None, "a@sigs.test", BOB, &msg("a@sigs.test", "")).await;
    s.send(None, other, "both@example.test", &msg(other, "")).await;
    s.send(None, other, "away@example.test", &msg(other, "")).await;
    let q = settled().await;
    assert_eq!(q.iter().map(|q| q.0.as_str()).collect::<Vec<_>>(), ["carol@far.test"], "only the forwarded copy");
    for q in s.state.db.list_queue().await.unwrap() {
        s.state.db.delete_queue(q.id).await.unwrap();
    }

    // Told once, to the address of the domain's own.
    for _ in 0..3 {
        s.send(None, other, BOB, &msg(other, "")).await;
    }
    let q = settled().await;
    assert_eq!(q.iter().map(|q| q.0.as_str()).collect::<Vec<_>>(), ["fail@fails.test"], "the stranger never agreed");
    let mail = &q[0].1;
    assert!(s.state.db.list_queue().await.unwrap()[0].sender.is_empty());
    assert!(mail.starts_with("DKIM-Signature: ") && mail.contains("Feedback-Type: auth-failure\r\n"), "{mail}");
    for part in ["Reported-Domain: fails.test\r\n", "Source-IP: 127.0.0.1\r\n", "SPF-DNS: txt : fails.test :\r\n\t\"v=spf1 ip4:192.0.2.1 -all\"\r\n", "Subject: [REDACTED]\r\n", "Message-ID: <m1@fails.test>\r\n"] {
        assert!(mail.contains(part), "{part}: {mail}");
    }
    for no in ["Secret", "noon", "bob@", "Bob", "Ann", "eve@"] {
        assert!(!mail.contains(no), "{no}: {mail}");
    }
    // Refused mail is told of too, as refused.
    let r = s.submit(None, "a@strict.test", BOB, &msg("a@strict.test", "")).await;
    assert!(r.starts_with("550"), "{r}");
    let q = settled().await;
    let mail = &q.iter().find(|q| q.0 == "fail@strict.test").unwrap().1;
    assert!(mail.contains("Delivery-Result: reject\r\n"), "{mail}");

    // What passed by SPF alone has its own setting.
    let mut set = (*s.state.settings()).clone();
    set.reports.send_partial_dmarc_failures = true;
    s.state.save_settings(set).await.unwrap();
    s.send(None, "a@passes.test", BOB, &msg("a@passes.test", "")).await;
    s.send(None, "a@passes.test", ALICE, &msg("a@passes.test", "")).await;
    let q = settled().await;
    let told: Vec<_> = q.iter().filter(|q| q.0 == "fail@passes.test").collect();
    assert_eq!(told.len(), 1, "not for the zero-access account");
    let mail = &told[0].1;
    assert!(mail.contains("\tdmarc=pass header.from=passes.test\r\nIdentity-Alignment: dkim\r\n") && !mail.contains("bob@") && !mail.contains("Incidents"), "{mail}");
}

/// Mail for a relay peer: this server saw the connection, and the peer says
/// whether its people's mail may be told of.
#[tokio::test]
async fn dmarc_failures_of_a_peers_mail_are_reported_if_it_agrees() {
    let domains = ["one.test", "two.test", "zero.test", "gone.test", "off.test", "refused.test", "partly.test", "split.test"];
    let mut zone: Vec<(String, String)> = domains
        .iter()
        .map(|d| (format!("_dmarc.{d}"), format!("v=DMARC1; p={}; fo=1; ruf=mailto:fail@{d}", if *d == "refused.test" { "reject" } else { "none" })))
        .collect();
    zone.push(("partly.test".into(), "v=spf1 ip4:127.0.0.1 -all".into()));
    let zone: Vec<(&str, &str)> = zone.iter().map(|(n, v)| (n.as_str(), v.as_str())).collect();
    let up = server_with(|_| {}, Some(resolver(&zone).await)).await;
    let (_, token) = up.state.db.create_peer("home", &["example.test".to_string()]).await.unwrap();
    let (_, other) = up.state.db.create_peer("shop", &["shop.test".to_string()]).await.unwrap();
    up.state.db.create_domain("shop.test", "peer", "shop").await.unwrap();
    let id = up.state.db.create_domain("up.test", "local", "").await.unwrap();
    let mut d = up.state.db.domain_by_name("up.test").await.unwrap().unwrap();
    assert_eq!(d.id, id);
    (d.dkim_private, d.dkim_public) = picacho_server::smtp::delivery::generate_dkim(2048).unwrap();
    d.dkim_selector = "s1".into();
    up.state.db.update_domain(&d).await.unwrap();
    let mut d = up.state.db.domain_by_name("example.test").await.unwrap().unwrap();
    (d.mode, d.transport) = ("peer".into(), "home".into());
    up.state.db.update_domain(&d).await.unwrap();
    let mut set = (*up.state.settings()).clone();
    set.security.verify_inbound = true;
    set.relay.accept_downstream = true;
    set.reports.contact = Some("postmaster@up.test".into());
    set.reports.send_dmarc_failures = true;
    set.reports.send_partial_dmarc_failures = true;
    up.state.save_settings(set).await.unwrap();
    let msg = |from: &str| format!("From: <{from}>\r\nTo: <{BOB}>\r\nSubject: Secret plans\r\n\r\nMeet me at noon");
    let reported = async || {
        up.state.tasks.close();
        up.state.tasks.wait().await;
        up.state.tasks.reopen();
        let mut to: Vec<_> = up.queued().await.into_iter().map(|q| q.0).filter(|to| to.starts_with("fail@")).collect();
        to.sort();
        to
    };

    // The questions themselves.
    let relay = format!("{}/api/relay/v1", up.base);
    let pull = async |token: &str, query: &str| up.http.get(format!("{relay}/pull{query}")).bearer_auth(token).send().await.unwrap().json::<Value>().await.unwrap();
    let ack = async |token: &str, id: &Value| {
        let r = up.http.post(format!("{relay}/ack")).bearer_auth(token).json(&json!({"ids": [], "may_report": [id]})).send().await.unwrap();
        assert_eq!(r.status(), 200);
    };
    up.send(None, "a@one.test", BOB, &msg("a@one.test")).await;
    assert!(reported().await.is_empty());
    assert_eq!(pull(&token, "").await["dmarc_failures"], json!([]), "older peers aren't asked");
    assert_eq!(pull(&other, "?dmarc_failures=true").await["dmarc_failures"], json!([]));
    let q = pull(&token, "?dmarc_failures=true").await["dmarc_failures"].take();
    assert_eq!((&q[0]["to"], &q[0]["partial"], q[0].as_object().unwrap().len()), (&json!([BOB]), &json!(false), 3), "nothing of the mail: {q}");
    ack(&other, &q[0]["id"]).await;
    assert!(reported().await.is_empty(), "another peer's to answer");
    ack(&token, &q[0]["id"]).await;
    ack(&token, &q[0]["id"]).await;
    assert_eq!(reported().await, ["fail@one.test"]);
    // For people of two peers, both are asked, each about its own.
    let (r, mut w) = TcpStream::connect(up.smtp).await.unwrap().into_split();
    let mut r = BufReader::new(r);
    reply(&mut r).await;
    for l in ["EHLO c", "MAIL FROM:<a@split.test>", &format!("RCPT TO:<{BOB}>"), "RCPT TO:<cy@shop.test>", "DATA", &format!("{}\r\n.", msg("a@split.test"))] {
        w.write_all(format!("{l}\r\n").as_bytes()).await.unwrap();
        assert!(reply(&mut r).await.starts_with(['2', '3']), "{l}");
    }
    drop((r, w));
    let (home, shop) = (pull(&token, "?dmarc_failures=true").await["dmarc_failures"].take(), pull(&other, "?dmarc_failures=true").await["dmarc_failures"].take());
    assert_eq!((&home[0]["to"], &shop[0]["to"]), (&json!([BOB]), &json!(["cy@shop.test"])));
    ack(&token, &home[0]["id"]).await;
    assert_eq!(reported().await.len(), 1);
    ack(&other, &shop[0]["id"]).await;
    assert_eq!(reported().await, ["fail@one.test", "fail@split.test"]);
    for m in pull(&token, "").await["messages"].as_array().unwrap() {
        up.state.db.delete_queue(m["id"].as_i64().unwrap()).await.unwrap();
    }

    // A real peer, whose Alice has a zero-access account.
    let down = server().await;
    let zero = down.id(ALICE).await;
    sqlx::query("INSERT INTO za_accounts (account_id, version, public_key, mode, updated) VALUES ($1, 1, $2, 'private', 0)").bind(zero).bind(picacho_server::za::b64(&[7u8; 32])).execute(&down.state.db.pool).await.unwrap();
    down.state.db.create_alias("away@example.test", &format!("{BOB},carol@far.test")).await.unwrap();
    let mut set = (*down.state.settings()).clone();
    set.reports.send_dmarc_failures = true;
    set.relay.upstream = Some(picacho_server::settings::UpstreamRelay { enabled: true, url: up.base.replace("127.0.0.1", "localhost"), token: Some(token), outbound: false, inbound: true, insecure: false });
    down.state.save_settings(set.clone()).await.unwrap();
    picacho_server::relay::spawn_puller(down.state.clone());
    let until = async |to: &str| {
        for _ in 0..100 {
            if reported().await.iter().any(|r| r == to) {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        panic!("{to} wasn't told");
    };
    up.send(None, "a@zero.test", ALICE, &msg("a@zero.test")).await;
    up.send(None, "a@gone.test", "away@example.test", &msg("a@gone.test")).await;
    up.send(None, "a@off.test", "nobody@example.test", &msg("a@off.test")).await;
    up.send(None, "a@partly.test", BOB, &msg("a@partly.test")).await;
    up.send(None, "a@two.test", BOB, &msg("a@two.test")).await;
    until("fail@two.test").await;
    // Refused by its policy: the peer never gets the mail, but is asked.
    assert!(up.submit(None, "a@refused.test", BOB, &msg("a@refused.test")).await.starts_with("550"));
    until("fail@refused.test").await;
    set.reports.send_partial_dmarc_failures = true;
    down.state.save_settings(set).await.unwrap();
    assert_eq!(reported().await, ["fail@one.test", "fail@refused.test", "fail@split.test", "fail@two.test"], "nor what passed by SPF, without that setting there");
    for (_, mail) in up.queued().await.iter().filter(|q| q.0.starts_with("fail@")) {
        assert!(!mail.contains(BOB) && !mail.contains("Secret"), "{mail}");
    }
    up.send(None, "a@partly.test", BOB, &msg("a@partly.test")).await;
    until("fail@partly.test").await;
}

/// The console's check of the records apps set themselves up from (PACC).
#[tokio::test]
async fn the_configurations_records_are_checked() {
    // The document's digest, from the record suggested, goes into the zone.
    let s = server().await;
    let token = s.admin_token().await;
    let d: Value = s.http.get(format!("{}/api/v1/domains/example.test", s.base)).bearer_auth(&token).send().await.unwrap().json().await.unwrap();
    let record = d["dns"].as_array().unwrap().iter().find(|r| r["name"] == "_ua-auto-config.example.test").unwrap()["value"].as_str().unwrap().to_string();
    let old = "v=UAAC1; a=sha256; d=47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=";
    let (host, at) = ("ua-auto-config.example.test", "_ua-auto-config.example.test");
    let check = async |zone: &[(&str, &str)]| -> Value {
        let s = server_with(|_| {}, Some(resolver(zone).await)).await;
        let token = s.admin_token().await;
        let r = s.http.get(format!("{}/api/v1/domains/example.test/dns", s.base)).send().await.unwrap();
        assert_eq!(r.status(), 401);
        s.http.get(format!("{}/api/v1/domains/example.test/dns", s.base)).bearer_auth(&token).send().await.unwrap().json::<Value>().await.unwrap()["pacc"].clone()
    };

    let v = check(&[(host, "CNAME mx.example.test"), (at, &record)]).await;
    assert_eq!((&v["host"]["ok"], &v["host"]["found"], &v["record"]["ok"]), (&json!(true), &json!("mx.example.test"), &json!(true)), "{v}");
    // Through an alias of its own (§5.2.2.4), to another server, and out of date.
    let v = check(&[(host, "CNAME web.example.net"), (at, "CNAME _pacc.example.net"), ("_pacc.example.net", old)]).await;
    assert_eq!((&v["host"]["ok"], &v["host"]["found"], &v["record"]["ok"], &v["record"]["found"]), (&json!(false), &json!("web.example.net"), &json!(false), &json!([old])), "{v}");
    assert_eq!((v["host"]["issues"].as_array().unwrap().len(), v["record"]["issues"].as_array().unwrap().len()), (1, 1), "{v}");
    // Neither: nobody has to. One alone is no use.
    let v = check(&[]).await;
    assert_eq!([&v["host"]["found"], &v["record"]["found"], &v["host"]["optional"], &v["record"]["optional"]], [&Value::Null, &Value::Null, &json!(true), &json!(true)], "{v}");
    let v = check(&[(host, "CNAME mx.example.test")]).await;
    assert_eq!((&v["record"]["found"], &v["record"]["optional"]), (&Value::Null, &json!(false)), "{v}");
    let v = check(&[(host, "SERVFAIL"), (at, "SERVFAIL")]).await;
    assert!(v["host"]["error"].is_string() && v["record"]["error"].is_string(), "{v}");
}
