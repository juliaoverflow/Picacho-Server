//! What tokens from the identity provider open over HTTP without mail
//! (src/jmap/without_mail.rs; its unit tests go through every method), and
//! the OAuth profile for open public clients (src/resource/open_clients.rs).
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use picacho_server::config::Config;
use picacho_server::server::{spawn_listener, Proto};
use picacho_server::state::{AppState, State};
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

const SAM: &str = "sam@example.test";
const HOST: &str = "mx.example.test";
const SECRET: &str = "sekret";
const PASSWORD: &str = "Correct-Horse-9";

fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

struct Idp {
    issuer: String,
    key: EcdsaKeyPair,
}

impl Idp {
    async fn start() -> Idp {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng).unwrap();
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let issuer = format!("http://{}", l.local_addr().unwrap());
        let pt = key.public_key().as_ref().to_vec();
        let jwks = json!({"keys": [{"kty": "EC", "crv": "P-256", "kid": "k1", "alg": "ES256", "use": "sig", "x": b64(&pt[1..33]), "y": b64(&pt[33..])}]});
        let discovery = json!({"issuer": issuer, "authorization_endpoint": format!("{issuer}/authorize"), "token_endpoint": format!("{issuer}/token"), "jwks_uri": format!("{issuer}/jwks"), "scopes_supported": ["openid"]});
        let app = Router::new().route("/.well-known/openid-configuration", get(move || async move { Json(discovery) })).route("/jwks", get(move || async move { Json(jwks) }));
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        Idp { issuer, key }
    }

    fn token(&self, aud: Value, scope: &str) -> String {
        self.token_until(aud, scope, 600)
    }

    fn token_until(&self, aud: Value, scope: &str, secs: i64) -> String {
        let now = picacho_server::time::Utc::now().timestamp();
        let msg = format!(
            "{}.{}",
            b64(json!({"alg": "ES256", "typ": "at+jwt", "kid": "k1"}).to_string().as_bytes()),
            b64(json!({"iss": self.issuer, "aud": aud, "sub": "user-sam", "scope": scope, "iat": now, "exp": now + secs}).to_string().as_bytes())
        );
        format!("{msg}.{}", b64(self.key.sign(&SystemRandom::new(), msg.as_bytes()).unwrap().as_ref()))
    }
}

struct Srv {
    state: State,
    base: String,
    web: SocketAddr,
    http: reqwest::Client,
    sam: i64,
    _dir: tempfile::TempDir,
}

async fn start(idp: &Idp) -> Srv {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config { hostname: Some(HOST.into()), ..Default::default() };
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
    let state = AppState::new(cfg).await.unwrap();
    let d = state.db.create_domain("example.test", "local", "").await.unwrap();
    let hash = picacho_server::auth::hash_password(PASSWORD).unwrap();
    let sam = state.db.create_account(SAM, d, &hash, "Sam", "admin", 0).await.unwrap();
    state.db.set_oidc_sub(sam, &format!("{}|user-sam", idp.issuer)).await.unwrap();
    let web = picacho_server::web::serve(state.clone(), "127.0.0.1:0".parse().unwrap()).await.unwrap();
    let base = format!("http://{web}");
    let mut s = (*state.settings()).clone();
    s.server.setup_complete = true;
    s.server.primary_domain = Some("example.test".into());
    s.security.verify_inbound = false;
    s.security.require_tls_for_auth = false;
    s.security.max_auth_failures = 1000;
    s.filter.bayes = false;
    s.auth.oidc.issuer = idp.issuer.clone();
    s.auth.oidc.access_tokens = true;
    s.auth.oidc.resource = base.clone();
    s.validate().unwrap();
    state.save_settings(s).await.unwrap();
    Srv { state, base, web, http: reqwest::Client::new(), sam, _dir: dir }
}

impl Srv {
    fn me(&self) -> String {
        format!("a{}", self.sam)
    }

    async fn mail_arrives(&self) -> String {
        let inbox = self.state.db.mailbox(self.sam, "INBOX").await.unwrap().unwrap();
        let raw = format!("From: cy@elsewhere.test\r\nTo: {SAM}\r\nSubject: {SECRET}-mail\r\n\r\n{SECRET}\r\n");
        assert!(picacho_server::server::store_message(&self.state, self.sam, &inbox, raw.as_bytes(), "", None).await.is_ok());
        self.state.db.account_messages(self.sam).await.unwrap()[0].blob.replace('/', "_")
    }

    async fn send(&self, method: &str, path: &str, token: &str, body: &str) -> (u16, String) {
        let r = self.http.request(method.parse().unwrap(), format!("{}{path}", self.base)).header("depth", "0").bearer_auth(token).body(body.to_string()).send().await.unwrap();
        (r.status().as_u16(), r.text().await.unwrap())
    }

    async fn call(&self, token: &str, name: &str, args: Value) -> Value {
        let mut args = args;
        args["accountId"] = json!(self.me());
        let using = ["core", "mail", "blob", "calendars", "contacts"].map(|c| format!("urn:ietf:params:jmap:{c}"));
        let (status, body) = self.send("POST", "/jmap/api", token, &json!({"using": using, "methodCalls": [[name, args, "0"]]}).to_string()).await;
        assert_eq!(status, 200, "{body}");
        serde_json::from_str::<Value>(&body).unwrap()["methodResponses"][0].take()
    }

    async fn new_calendar(&self, token: &str, name: &str) {
        let v = self.call(token, "Calendar/set", json!({"create": {"c": {"name": name}}})).await;
        assert!(v[1]["created"]["c"].is_object(), "{v}");
    }

    async fn settings(&self, change: impl FnOnce(&mut picacho_server::settings::OidcSettings)) {
        let mut s = (*self.state.settings()).clone();
        change(&mut s.auth.oidc);
        s.validate().unwrap();
        self.state.save_settings(s).await.unwrap();
    }
}

#[tokio::test]
async fn every_route_with_every_scope() {
    let idp = Idp::start().await;
    let s = start(&idp).await;
    let me = s.me();
    let blob = s.mail_arrives().await;
    let mail = idp.token(json!(s.base), "mail.read mail.labels mail.compose");
    let (status, uploaded) = s.send("POST", &format!("/jmap/upload/{me}"), &mail, &format!("{SECRET}-attachment")).await;
    assert_eq!(status, 201);
    let upload = serde_json::from_str::<Value>(&uploaded).unwrap()["blobId"].as_str().unwrap().to_string();
    let row = s.state.db.account_messages(s.sam).await.unwrap()[0].id;
    let hidden = [format!("b{blob}"), format!("Pb{blob}~1"), format!("p{row}_1"), upload];
    let echo = json!({"using": ["urn:ietf:params:jmap:core"], "methodCalls": [["Core/echo", {}, "0"]]}).to_string();

    // (scope, opens JMAP, may write)
    let scopes = [
        ("calendar.read", true, false), ("calendar.write", true, true), ("contacts.read", true, false), ("contacts.write", true, true),
        ("files.read", true, false), ("files.write", true, true), ("files.share", false, false),
        ("mail.metadata", false, false), ("mail.compose", false, false), ("mail.send", false, false), ("mail.labels", false, false), ("mail.settings", false, false),
        ("openid", false, false),
    ];
    for (scope, opens, writes) in scopes {
        let t = idp.token(json!(s.base), scope);
        let open = if opens { 200 } else { 403 };
        for path in ["/.well-known/jmap", "/jmap/session"] {
            let (status, body) = s.send("GET", path, &t, "").await;
            assert_eq!(status, open, "{scope} {path}: {body}");
            if opens {
                let v: Value = serde_json::from_str(&body).unwrap();
                assert_eq!((&v["username"], v["accounts"].as_object().unwrap().len()), (&json!(SAM), 1));
                assert_eq!(v["accounts"][&me]["isReadOnly"], !writes, "{scope}");
                for cap in ["mail", "submission", "vacationresponse", "sieve", "mdn", "smimeverify"] {
                    assert!(!body.contains(&format!("urn:ietf:params:jmap:{cap}\"")), "{scope}: {cap}");
                }
                for (cap, of) in [("calendars", "calendar"), ("contacts", "contacts"), ("filenode", "files")] {
                    assert_eq!(v["primaryAccounts"].get(format!("urn:ietf:params:jmap:{cap}")).is_some(), scope.starts_with(of), "{scope}: {cap}");
                }
            }
        }
        assert_eq!(s.send("POST", "/jmap/api", &t, &echo).await.0, open, "{scope}");
        let (status, body) = s.send("POST", &format!("/jmap/rest/Email/query?using=urn:ietf:params:jmap:mail&accountId={me}"), &t, "").await;
        assert_eq!(status, open, "{scope}");
        assert!(!opens || body.contains("accountNotSupportedByMethod"), "{scope}: {body}");
        for path in [format!("/jmap/upload/{me}"), format!("/jmap/upload/{me}/")] {
            assert_eq!(s.send("POST", &path, &t, "x").await.0, if writes { 201 } else { 403 }, "{scope} {path}");
        }
        for id in &hidden {
            let (status, body) = s.send("GET", &format!("/jmap/download/{me}/{id}/x"), &t, "").await;
            assert_eq!(status, if opens { 404 } else { 403 }, "{scope} {id}: {body}");
            assert!(!body.contains(SECRET));
        }
        let r = s.http.get(format!("{}/jmap/eventsource", s.base)).bearer_auth(&t).send().await.unwrap();
        assert_eq!(r.status(), open, "{scope}");
        assert_eq!(Ws::open(&s, &t).await.is_some(), opens, "{scope}");
        for method in ["PUT", "PATCH"] {
            let status = s.send(method, &format!("/jmap/file/{me}/f1"), &t, "x").await.0;
            assert_eq!(status, if scope.starts_with("files.") && opens { 404 } else { 403 }, "{scope} {method}");
        }
        // A token in place of a password opens the same.
        let r = s.http.get(format!("{}/jmap/session", s.base)).basic_auth(SAM, Some(&t)).send().await.unwrap();
        assert_eq!(r.status(), if opens { 200 } else { 401 }, "{scope}");
        // The mail API keeps to its own scopes.
        if !scope.starts_with("mail.") {
            for (method, path) in [
                ("GET", "/v1/mail/labels".to_string()), ("GET", "/v1/mail/messages".into()), ("GET", format!("/v1/mail/messages/e{row}")), ("PATCH", format!("/v1/mail/messages/e{row}")),
                ("POST", "/v1/mail/messages".into()), ("POST", "/v1/mail/drafts".into()), ("GET", "/v1/mail/za/mailboxes".into()), ("GET", "/v1/mail/za/folders".into()),
                ("GET", "/api/v1/me/vacation".into()),
            ] {
                let (status, body) = s.send(method, &path, &t, "{}").await;
                assert!((400..500).contains(&status) && !body.contains(SECRET), "{scope} {path}: {status} {body}");
            }
        }
    }
    for id in &hidden {
        assert_eq!(s.send("GET", &format!("/jmap/download/{me}/{id}/x"), &mail, "").await.0, 200, "{id}");
    }
    // One that ran out opens nothing.
    let old = idp.token_until(json!(s.base), "calendar.read", -600);
    assert_eq!(s.send("GET", "/jmap/session", &old, "").await.0, 401);
    // Tokens made here open the protocols they name.
    let (token, hash, prefix) = picacho_server::auth::generate_token();
    s.state.db.create_token(s.sam, "dav", &hash, &prefix, "dav", None).await.unwrap();
    assert_eq!(s.send("GET", "/jmap/session", &token, "").await.0, 403);
}

struct Ws(TcpStream);

impl Ws {
    async fn open(s: &Srv, token: &str) -> Option<Ws> {
        let mut io = TcpStream::connect(s.web).await.unwrap();
        let head = format!("GET /jmap/ws HTTP/1.1\r\nHost: {}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: jmap\r\nAuthorization: Bearer {token}\r\n\r\n", s.web);
        io.write_all(head.as_bytes()).await.unwrap();
        let mut got = vec![];
        while !got.ends_with(b"\r\n\r\n") {
            got.push(io.read_u8().await.unwrap());
        }
        got.starts_with(b"HTTP/1.1 101").then_some(Ws(io))
    }

    async fn send(&mut self, v: Value) {
        let text = v.to_string();
        let mut f = vec![0x81];
        if text.len() < 126 {
            f.push(0x80 | text.len() as u8);
        } else {
            f.push(0x80 | 126);
            f.extend((text.len() as u16).to_be_bytes());
        }
        // A mask of zeros leaves the text as it is.
        f.extend([0; 4]);
        f.extend(text.as_bytes());
        self.0.write_all(&f).await.unwrap();
    }

    async fn read(&mut self) -> Value {
        let (kind, len) = (self.0.read_u8().await.unwrap(), self.0.read_u8().await.unwrap());
        let len = match len {
            126 => self.0.read_u16().await.unwrap() as usize,
            127 => self.0.read_u64().await.unwrap() as usize,
            n => n as usize,
        };
        let mut data = vec![0; len];
        self.0.read_exact(&mut data).await.unwrap();
        assert_eq!(kind, 0x81, "{data:?}");
        serde_json::from_slice(&data).unwrap()
    }
}

/// The types in a StateChange for `account`, which must be calendar data's.
fn only_calendars(change: &Value, account: &str) {
    let types: Vec<&String> = change["changed"][account].as_object().unwrap_or_else(|| panic!("{change}")).keys().collect();
    assert!(types.iter().any(|t| *t == "Calendar"), "{change}");
    for t in types {
        assert!(["Calendar", "CalendarEvent", "TaskList", "Task", "CalendarEventNotification", "TaskNotification", "ParticipantIdentity", "CalendarPreferences", "ShareNotification", "ShareInvitation", "ShareInvitationAnswer"].contains(&t.as_str()), "{change}");
    }
}

const QUIET: Duration = Duration::from_secs(5);

/// The next event of an event source: (id, data).
async fn event(r: &mut reqwest::Response) -> (String, Value) {
    let mut text = String::new();
    loop {
        text.push_str(std::str::from_utf8(&r.chunk().await.unwrap().unwrap()).unwrap());
        if text.contains("event: state") && text.ends_with("\n\n") {
            let line = |k: &str| text.lines().find_map(|l| l.strip_prefix(k)).unwrap().to_string();
            return (line("id: "), serde_json::from_str(&line("data: ")).unwrap());
        }
    }
}

#[tokio::test]
async fn push_tells_of_calendars_and_never_of_mail() {
    std::env::set_var("PICACHO_PUSH_ALLOW_PRIVATE", "1");
    let idp = Idp::start().await;
    let s = start(&idp).await;
    let me = s.me();
    let cal = idp.token(json!(s.base), "calendar.write");
    s.new_calendar(&cal, "One").await;
    let source = async |last: Option<&str>| {
        let mut q = s.http.get(format!("{}/jmap/eventsource?types=*", s.base)).bearer_auth(&cal);
        if let Some(id) = last {
            q = q.header("last-event-id", id);
        }
        q.send().await.unwrap()
    };
    let mut es = source(None).await;
    let mut ws = Ws::open(&s, &cal).await.unwrap();
    ws.send(json!({"@type": "WebSocketPushEnable", "dataTypes": null})).await;
    // A subscription as this token would have made it, and one of a mail app.
    let (tx, mut pushed) = tokio::sync::mpsc::unbounded_channel::<(String, Value)>();
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = l.local_addr().unwrap();
    let app = Router::new().route(
        "/{who}",
        post(move |axum::extract::Path(who): axum::extract::Path<String>, Json(v): Json<Value>| async move {
            let _ = tx.send((who, v));
        }),
    );
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    let start = s.state.db.jmap_state(s.sam).await.unwrap();
    for (who, reach) in [("cal", "calendars"), ("mail", "")] {
        sqlx::query("INSERT INTO push_subscriptions (account_id, device_client_id, url, expires_at, verification_code, verified, last_state, created_at, reach) VALUES ($1, $2, $3, $4, 'c', 1, $5, 0, $6)")
            .bind(s.sam).bind(who).bind(format!("http://{at}/{who}")).bind(picacho_server::time::Utc::now().timestamp() + 3600).bind(start.to_string()).bind(reach)
            .execute(&s.state.db.pool).await.unwrap();
    }
    picacho_server::jmap::push::spawn(s.state.clone());

    // Mail: the mail app hears of it, the calendar app of nothing.
    s.mail_arrives().await;
    let (who, v) = tokio::time::timeout(Duration::from_secs(15), pushed.recv()).await.unwrap().unwrap();
    assert!(who == "mail" && v["changed"][&me].get("Email").is_some(), "{who} {v}");
    assert!(tokio::time::timeout(QUIET, event(&mut es)).await.is_err());
    assert!(tokio::time::timeout(Duration::from_millis(200), ws.read()).await.is_err());
    assert!(pushed.try_recv().is_err());

    // A calendar: it's told, in states its methods know.
    s.new_calendar(&cal, "Two").await;
    let state = s.call(&cal, "Calendar/get", json!({"ids": []})).await[1]["state"].clone();
    let (id, v) = tokio::time::timeout(Duration::from_secs(15), event(&mut es)).await.unwrap();
    only_calendars(&v, &me);
    assert_eq!(v["changed"][&me]["Calendar"], state);
    let w = tokio::time::timeout(Duration::from_secs(15), ws.read()).await.unwrap();
    only_calendars(&w, &me);
    assert_eq!((&w["changed"][&me]["Calendar"], &w["pushState"]), (&state, &json!(id)));
    loop {
        let (who, v) = tokio::time::timeout(Duration::from_secs(15), pushed.recv()).await.unwrap().unwrap();
        if who == "cal" {
            only_calendars(&v, &me);
            assert_eq!(v["changed"][&me]["Calendar"], state);
            break;
        }
    }

    // Coming back with the last event's id: nothing for mail, then what's new.
    drop(es);
    s.mail_arrives().await;
    let mut es = source(Some(&id)).await;
    assert!(tokio::time::timeout(QUIET, event(&mut es)).await.is_err());
    drop(es);
    s.new_calendar(&cal, "Three").await;
    let mut es = source(Some(&id)).await;
    only_calendars(&tokio::time::timeout(Duration::from_secs(15), event(&mut es)).await.unwrap().1, &me);

    // Requests over the WebSocket are held to the same.
    ws.send(json!({"@type": "WebSocketPushDisable"})).await;
    ws.send(json!({"@type": "Request", "id": "r", "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"], "methodCalls": [["Email/query", {"accountId": me}, "0"]]})).await;
    let v = loop {
        let v = tokio::time::timeout(Duration::from_secs(15), ws.read()).await.unwrap();
        if v["@type"] == "Response" {
            break v;
        }
    };
    assert_eq!(v["methodResponses"][0][1]["type"], "accountNotSupportedByMethod", "{v}");
}

struct Line {
    r: BufReader<tokio::net::tcp::OwnedReadHalf>,
    w: tokio::net::tcp::OwnedWriteHalf,
}

impl Line {
    async fn open(at: SocketAddr) -> Line {
        let (r, w) = TcpStream::connect(at).await.unwrap().into_split();
        Line { r: BufReader::new(r), w }
    }
    async fn say(&mut self, l: &str) {
        self.w.write_all(format!("{l}\r\n").as_bytes()).await.unwrap();
    }
    /// Reads up to the first line `done` takes.
    async fn until(&mut self, done: impl Fn(&str) -> bool) -> String {
        loop {
            let mut l = String::new();
            let n = tokio::time::timeout(Duration::from_secs(10), self.r.read_line(&mut l)).await.unwrap().unwrap();
            assert!(n > 0, "the connection closed");
            if done(&l) {
                return l.trim_end().to_string();
            }
        }
    }
}

/// Signs in with OAUTHBEARER: the challenge before a failure, if any, and
/// whether it worked.
async fn oauthbearer(s: &Srv, proto: Proto, user: Option<&str>, token: &str) -> (Option<Value>, bool) {
    let sieve = matches!(proto, Proto::ManageSieve);
    let (greeting, command, challenge, answer, good, bad) = match proto {
        Proto::Imap => ("* OK", "a AUTHENTICATE OAUTHBEARER ", "+ ", "AQ==", "a OK", "a "),
        Proto::Pop3 => ("+OK", "AUTH OAUTHBEARER ", "+ ", "AQ==", "+OK", "-ERR"),
        Proto::Submission => ("220", "AUTH OAUTHBEARER ", "334 ", "AQ==", "235", "5"),
        _ => ("OK", "AUTHENTICATE \"OAUTHBEARER\" ", "\"", "\"AQ==\"", "OK", "NO"),
    };
    let smtp = matches!(proto, Proto::Submission);
    let at = spawn_listener(s.state.clone(), "127.0.0.1:0".parse().unwrap(), proto).await.unwrap();
    let mut c = Line::open(at).await;
    c.until(|l| l.starts_with(greeting)).await;
    if smtp {
        c.say("EHLO app.test").await;
        c.until(|l| l.starts_with("250 ")).await;
    }
    let user = user.map(|u| format!("a={u}")).unwrap_or_default();
    let first = base64::engine::general_purpose::STANDARD.encode(format!("n,{user},\x01host={HOST}\x01auth=Bearer {token}\x01\x01"));
    if matches!(proto, Proto::Pop3) {
        // Too long for a command there (RFC 5034 §4).
        c.say(command.trim_end()).await;
        c.until(|l| l.starts_with("+ ")).await;
        c.say(&first).await;
    } else {
        c.say(&format!("{command}{}", if sieve { format!("\"{first}\"") } else { first })).await;
    }
    let of = |l: &str| l.starts_with(challenge) || l.starts_with(good) || l.starts_with(bad);
    let mut l = c.until(of).await;
    let mut told = None;
    if l.starts_with(challenge) {
        let text = l[challenge.len()..].trim_matches('"');
        told = Some(serde_json::from_slice(&base64::engine::general_purpose::STANDARD.decode(text).unwrap()).unwrap());
        c.say(answer).await;
        l = c.until(|l| l.starts_with(good) || l.starts_with(bad)).await;
    }
    (told, l.starts_with(good))
}

const MAIL: &str = "urn:ietf:params:oauth:scope:mail";
const CONTACTS: &str = "urn:ietf:params:oauth:scope:contacts";
const CALENDARS: &str = "urn:ietf:params:oauth:scope:calendars";

fn protocols() -> [Proto; 4] {
    [Proto::Imap, Proto::Pop3, Proto::Submission, Proto::ManageSieve]
}

#[tokio::test]
async fn apps_nobody_registered() {
    let idp = Idp::start().await;
    let s = start(&idp).await;
    let everything = format!("{MAIL} {CONTACTS} {CALENDARS}");
    let whole = idp.token(json!(s.base), &everything);
    // Off: the scopes mean nothing, a user name is needed, and a failure says
    // what it did before.
    assert_eq!(s.send("GET", "/jmap/session", &whole, "").await.0, 403);
    let known = idp.token(json!(s.base), "mail.read mail.send mail.settings");
    for p in protocols() {
        let imap = matches!(p, Proto::Imap);
        let name = p.name();
        let (told, ok) = oauthbearer(&s, p, Some(SAM), "eyJx.x.x").await;
        assert_eq!((told, ok), (imap.then(|| json!({"status": "invalid_token", "scope": "imap"})), false), "{name}");
    }
    for p in protocols() {
        let name = p.name();
        assert_eq!(oauthbearer(&s, p, Some(SAM), &known).await, (None, true), "{name}");
    }
    for p in protocols() {
        let name = p.name();
        assert_eq!(oauthbearer(&s, p, None, &known).await, (None, false), "{name}");
    }

    // It takes addresses that name themselves.
    let mut set = (*s.state.settings()).clone();
    set.auth.oidc.open_clients = true;
    assert!(set.validate().is_err());
    s.settings(|o| (o.endpoint_resources, o.open_clients) = (true, true)).await;

    let (status, body) = s.send("GET", "/jmap/session", &whole, "").await;
    assert_eq!(status, 200);
    let session: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(session["username"], SAM);
    for cap in ["mail", "submission", "sieve", "contacts", "calendars"] {
        assert!(session["primaryAccounts"].get(format!("urn:ietf:params:jmap:{cap}")).is_some(), "{cap}");
    }
    let only = idp.token(json!(s.base), CONTACTS);
    assert_eq!(s.call(&only, "ContactCard/query", json!({})).await[0], "ContactCard/query");
    assert_eq!(s.call(&only, "Email/query", json!({})).await[1]["type"], "accountNotSupportedByMethod");
    assert_eq!(s.call(&only, "Calendar/get", json!({})).await[1]["type"], "accountNotSupportedByMethod");

    // Tokens for the bare host name open the mail protocols, and no web address.
    let (host, other) = (idp.token(json!("MX.example.test"), &everything), idp.token(json!("imap.example.test"), &everything));
    let failure = json!({"status": "invalid_token", "scope": MAIL, "openid-configuration": format!("{}/.well-known/openid-configuration", idp.issuer)});
    for p in protocols() {
        let name = p.name();
        assert_eq!(oauthbearer(&s, p, None, &host).await, (None, true), "{name}");
    }
    for p in protocols() {
        let name = p.name();
        assert_eq!(oauthbearer(&s, p, Some(SAM), &whole).await, (None, true), "{name}");
    }
    for (user, token) in [(None, other.as_str()), (None, "invalid"), (Some(SAM), "invalid"), (Some("bob@example.test"), host.as_str()), (None, only.as_str())] {
        for p in protocols() {
            let name = p.name();
            assert_eq!(oauthbearer(&s, p, user, token).await, (Some(failure.clone()), false), "{name} {user:?}");
        }
    }
    assert_eq!(s.send("GET", "/jmap/session", &host, "").await.0, 403);
    assert_eq!(s.send("PROPFIND", "/dav/", &host, "").await.0, 403);
    assert_eq!(s.send("GET", "/v1/mail/labels", &host, "").await.0, 403);
    // One for several addresses opens each.
    let several = idp.token(json!([HOST, format!("{}/.well-known/jmap", s.base), format!("{}/dav/", s.base)]), &everything);
    assert_eq!(s.send("GET", "/jmap/session", &several, "").await.0, 200);
    assert_eq!(s.send("PROPFIND", "/dav/", &several, "").await.0, 207);
    assert!(oauthbearer(&s, Proto::Imap, None, &several).await.1);

    // The console says what the provider lacks.
    let ask = |t: Option<&str>| {
        let r = s.http.post(format!("{}/api/oidc/open-clients", s.base)).header("x-picacho", "1").json(&json!({"issuer": idp.issuer, "resource": s.base}));
        if let Some(t) = t { r.bearer_auth(t) } else { r }.send()
    };
    assert_eq!(ask(None).await.unwrap().status(), 401);
    let (admin, hash, prefix) = picacho_server::auth::generate_token();
    s.state.db.create_token(s.sam, "admin", &hash, &prefix, "admin", None).await.unwrap();
    let v: Value = ask(Some(&admin)).await.unwrap().json().await.unwrap();
    let missing: Vec<&str> = v["missing"].as_array().unwrap().iter().filter_map(Value::as_str).collect();
    assert!(missing.contains(&"registration_endpoint") && missing.contains(&"scopes_supported: urn:ietf:params:oauth:scope:mail"), "{v}");

    // Off again: at once, for tokens already seen too.
    s.settings(|o| o.open_clients = false).await;
    assert_eq!(s.send("GET", "/jmap/session", &whole, "").await.0, 403);
    assert!(!oauthbearer(&s, Proto::Imap, Some(SAM), &host).await.1);
}

#[tokio::test]
async fn the_configuration_names_the_provider_when_asked() {
    let idp = Idp::start().await;
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config { hostname: Some(HOST.into()), ..Default::default() };
    cfg.storage.data_dir = dir.path().to_path_buf();
    cfg.web.public_url = Some("https://mail.example.test".into());
    let state = AppState::new(cfg).await.unwrap();
    state.db.create_domain("example.test", "local", "").await.unwrap();
    let web = picacho_server::web::serve(state.clone(), "127.0.0.1:0".parse().unwrap()).await.unwrap();
    let document = async |issuer: &str, resource: &str, open: bool| {
        let mut s = (*state.settings()).clone();
        s.server.setup_complete = true;
        s.auth.oidc.access_tokens = true;
        s.auth.oidc.endpoint_resources = true;
        s.auth.oidc.open_clients = open;
        s.auth.oidc.issuer = issuer.into();
        s.auth.oidc.resource = resource.into();
        s.validate().unwrap();
        state.save_settings(s).await.unwrap();
        let r = reqwest::Client::new().get(format!("http://{web}/.well-known/user-agent-configuration.json")).header("host", "ua-auto-config.example.test").send().await.unwrap();
        r.json::<Value>().await.unwrap()
    };
    let here = "https://mail.example.test";
    let v = document("https://id.example.test", here, true).await;
    assert_eq!(v["authentication"]["oauth-public"], json!({"issuer": "https://id.example.test", "usernameEndpoint": "https://mail.example.test/jmap/session"}));
    assert!(v["protocols"].get("webdav").is_none() && v["protocols"].get("carddav").is_some(), "{v}");
    // Off, where the addresses can't name themselves, or without https.
    for (issuer, resource, open) in [("https://id.example.test", here, false), ("https://id.example.test", "https://elsewhere.example.test", true), (idp.issuer.as_str(), here, true)] {
        let v = document(issuer, resource, open).await;
        assert!(v["authentication"].get("oauth-public").is_none() && v["protocols"].get("webdav").is_some(), "{issuer} {resource}: {v}");
    }
}
