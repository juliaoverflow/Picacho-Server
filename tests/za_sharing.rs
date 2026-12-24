//! Zero-access accounts in Open mode, signed in with Pinal app passwords a
//! stand-in for Pinal Accounts checks: calendars and address books shared
//! between them over CalDAV and CardDAV (src/za_dav_shares.rs), objects in
//! several of them (src/za_bindings.rs), and what became of mail sent over
//! `/v1/mail/za/send`.
use axum::extract::State as AxState;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use picacho_server::config::Config;
use picacho_server::db::Account;
use picacho_server::state::{AppState, State};
use picacho_server::za::{self, KeyRef, SealKey};
use picacho_server::za_collections::{seal_share, share_label};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

const BOB: &str = "bob@example.test";
const AMY: &str = "amy@example.test";
const SECRET: &str = "between-servers";

/// Open keys live in one map per process, by account id.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn keypair(seed: u8) -> ([u8; 32], [u8; 32]) {
    use hpke::{Kem, Serializable};
    let (sk, pk) = hpke::kem::X25519HkdfSha256::derive_keypair(&[seed; 32]);
    (sk.to_bytes().as_slice().try_into().unwrap(), pk.to_bytes().as_slice().try_into().unwrap())
}

struct Person {
    password: String,
    open: bool,
    private: [u8; 32],
    public: [u8; 32],
}

/// Pinal Accounts: people by user id.
type Pinal = Arc<Mutex<HashMap<String, Person>>>;

async fn service(AxState(p): AxState<Pinal>, headers: HeaderMap, axum::Json(b): axum::Json<Value>) -> Response {
    assert_eq!(headers["x-za-internal"], SECRET);
    match p.lock().unwrap().get(b["userId"].as_str().unwrap()) {
        Some(x) => axum::Json(json!({"publicKey": za::b64(&x.public), "version": 1, "mode": if x.open { "open" } else { "private" }})).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn app_password(AxState(p): AxState<Pinal>, axum::Json(b): axum::Json<Value>) -> Response {
    let user = b["userId"].as_str().unwrap();
    let p = p.lock().unwrap();
    let Some(x) = p.get(user).filter(|x| x.open && b["auth"] == za::b64(za::hkdf(x.password.as_bytes(), "pinal-za/v1 app-pw-auth").as_ref())) else { return StatusCode::UNAUTHORIZED.into_response() };
    let key = za::hkdf(x.password.as_bytes(), "pinal-za/v1 app-pw-wrap");
    axum::Json(json!({"userId": user, "wrapped": {"1": za::b64(&za::wrap(&key, &x.private, "pinal-za/v1 app-pw:mail:1"))}})).into_response()
}

struct Srv {
    state: State,
    base: String,
    pinal: Pinal,
    _dir: tempfile::TempDir,
}

struct User {
    account: Account,
    token: String,
    password: String,
    private: [u8; 32],
    public: [u8; 32],
}

async fn server() -> Srv {
    let any: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let pinal = Pinal::default();
    let l = tokio::net::TcpListener::bind(any).await.unwrap();
    let accounts = format!("http://{}", l.local_addr().unwrap());
    let app = axum::Router::new().route("/api/internal/za/service", axum::routing::post(service)).route("/api/internal/za/app-password", axum::routing::post(app_password)).with_state(pinal.clone());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });

    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config { hostname: Some("mx.example.test".into()), ..Default::default() };
    cfg.storage.data_dir = dir.path().to_path_buf();
    cfg.zero_access.accounts_url = Some(accounts);
    cfg.zero_access.secret = Some(SECRET.into());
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
    s.dav.zero_access_sharing = true;
    state.save_settings(s).await.unwrap();
    state.db.create_domain("example.test", "local", "").await.unwrap();
    let web = picacho_server::web::serve(state.clone(), any).await.unwrap();
    Srv { state, base: format!("http://{web}"), pinal, _dir: dir }
}

impl Srv {
    async fn person(&self, email: &str, seed: u8, open: bool) -> User {
        let db = &self.state.db;
        let d = db.domain_by_name("example.test").await.unwrap().unwrap().id;
        let id = db.create_account(email, d, &picacho_server::auth::hash_password("Correct-Horse-9").unwrap(), email, "user", 0).await.unwrap();
        let user = format!("u{seed}");
        sqlx::query("UPDATE accounts SET oidc_sub = $1 WHERE id = $2").bind(format!("https://accounts.test|{user}")).bind(id).execute(&db.pool).await.unwrap();
        let (private, public) = keypair(seed);
        let password = format!("{0}{0}{0}{0}-abcdefgh-abcdefgh-abcdefgh", ["aa", "bb", "cc", "dd"][seed as usize % 4]);
        self.pinal.lock().unwrap().insert(user, Person { password: password.clone(), open, private, public });
        let account = db.get_account(id).await.unwrap().unwrap();
        za::revoke(&self.state, id);
        assert!(za::mail_key(&self.state, &account).await.unwrap().is_some());
        let (token, hash, prefix) = picacho_server::auth::generate_token();
        db.create_token(id, "app", &hash, &prefix, "jmap,smtp,dav", None).await.unwrap();
        User { account, token, password, private, public }
    }

    /// Pinal Accounts switches Mail's mode, and tells this server.
    fn mode(&self, u: &User, open: bool) {
        for p in self.pinal.lock().unwrap().values_mut().filter(|p| p.public == u.public) {
            p.open = open;
        }
        za::revoke(&self.state, u.account.id);
    }

    async fn dav(&self, u: &User, method: &str, path: &str, headers: &[(&str, &str)], body: &str) -> (u16, String) {
        let mut r = reqwest::Client::new().request(method.parse().unwrap(), format!("{}{path}", self.base)).basic_auth(&u.account.email, Some(&u.password)).body(body.to_string());
        for (k, v) in headers {
            r = r.header(*k, *v);
        }
        let r = r.send().await.unwrap();
        (r.status().as_u16(), r.text().await.unwrap())
    }

    async fn propfind(&self, u: &User, path: &str, depth: &str, props: &str) -> (u16, String) {
        let body = format!("<D:propfind xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\" xmlns:R=\"urn:ietf:params:xml:ns:carddav\"><D:prop>{props}</D:prop></D:propfind>");
        self.dav(u, "PROPFIND", path, &[("depth", depth), ("content-type", "application/xml")], &body).await
    }

    async fn rest(&self, u: &User, method: &str, path: &str, body: Value) -> (u16, Value) {
        let mut r = reqwest::Client::new().request(method.parse().unwrap(), format!("{}{path}", self.base)).bearer_auth(&u.token);
        if !body.is_null() {
            r = r.json(&body);
        }
        let r = r.send().await.unwrap();
        (r.status().as_u16(), serde_json::from_str(&r.text().await.unwrap()).unwrap_or(Value::Null))
    }

    /// The person's app is no longer connected.
    fn away(&self, u: &User) {
        za::lock(&self.state, u.account.id);
        assert!(!za::is_unlocked(u.account.id));
    }

    /// A new calendar or address book with a folder key, and its URL.
    async fn collection(&self, u: &User, kind: &str, name: &str, seed: u8) -> (String, String) {
        let (st, c) = self.rest(u, "POST", "/v1/dav/za/collections", json!({"kind": kind, "name": name})).await;
        assert_eq!(st, 201, "{c}");
        let id = c["id"].as_str().unwrap().to_string();
        self.folder_key(u, &id, 1, seed).await;
        let node = self.state.db.dav_node_by_any_id(id[1..].parse().unwrap()).await.unwrap().unwrap();
        let (section, own) = node.path.split_once('/').unwrap();
        (id, format!("/dav/{section}/{}/{own}/", u.account.email))
    }

    async fn folder_key(&self, u: &User, folder: &str, version: u64, seed: u8) {
        let (private, public) = keypair(seed);
        let sealed = za::seal(&u.public, &private, "pinal-za/v1 folder", &format!("folder:mail:{folder}:{version}")).unwrap();
        let mut record = json!({"v": 1, "service": "mail", "folder": folder, "version": version, "pub": za::b64(&public), "sealed": za::b64(&sealed), "created": 1});
        record["mac"] = json!(za::b64(&za::folder_mac(&u.private, &record).unwrap()));
        let at = format!("/v1/dav/za/folders/{folder}/{version}");
        let (_, ch) = self.rest(u, "POST", &format!("{at}/challenge"), json!({})).await;
        let nonce = za::open(&u.private, &za::unb64(ch["challenge"].as_str().unwrap()).unwrap(), "pinal-za/v1 folder-challenge", ch["aad"].as_str().unwrap()).unwrap();
        let r = reqwest::Client::new().put(format!("{}{at}", self.base)).bearer_auth(&u.token).header("za-proof", format!("{}.{}", ch["expires"], za::b64(&nonce))).json(&record).send().await.unwrap();
        assert_eq!(r.status().as_u16(), 201);
    }

    /// `owner`'s app shares version `version` (its private key from `seed`).
    async fn share(&self, owner: &User, coll: &str, to: &User, rights: &str, version: u64, seed: u8) {
        let label = share_label(owner.account.id, coll, version, to.account.id, 1);
        let sealed = za::b64(&seal_share(&to.public, &keypair(seed).0, &label).unwrap());
        let (st, r) = self.rest(owner, "PUT", &format!("/v1/dav/za/collections/{coll}/shares/a{}", to.account.id), json!({"rights": rights, "keys": [{"version": version, "fv": 1, "sealed": sealed}]})).await;
        assert!(st == 200 || st == 201, "{r}");
    }

    async fn object(&self, u: &User, coll: &str, name: &str) -> Vec<u8> {
        let (_, page) = self.rest(u, "GET", &format!("/v1/dav/za/collections/{coll}/objects"), Value::Null).await;
        let o = page["objects"].as_array().unwrap().iter().find(|o| o["name"] == name).unwrap_or_else(|| panic!("{name}: {page}"));
        base64::engine::general_purpose::STANDARD.decode(o["data"].as_str().unwrap()).unwrap()
    }

    async fn count(&self, table: &str) -> i64 {
        use sqlx::Row;
        sqlx::query(sqlx::AssertSqlSafe(format!("SELECT COUNT(*) FROM {table}"))).fetch_one(&self.state.db.pool).await.unwrap().get(0)
    }
}

fn event(uid: &str, summary: &str) -> String {
    format!("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//t//EN\r\nBEGIN:VEVENT\r\nUID:{uid}\r\nDTSTAMP:20261201T000000Z\r\nDTSTART:20261210T100000Z\r\nDTEND:20261210T110000Z\r\nSUMMARY:{summary}\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n")
}

const ICS: (&str, &str) = ("content-type", "text/calendar");
const HOMES: &str = "<C:calendar-home-set/><R:addressbook-home-set/>";
const BOBS_HOME: &str = "/dav/calendars/bob@example.test/";

#[tokio::test]
async fn shared_calendars_work_in_calendar_apps() {
    let _one = SERIAL.lock().await;
    let s = server().await;
    let (bob, amy) = (s.person(BOB, 40, true).await, s.person(AMY, 41, true).await);
    assert_eq!(s.rest(&bob, "PATCH", "/v1/dav/za/settings", json!({"sealProps": true})).await.0, 200);
    let (cal, url) = s.collection(&bob, "calendar", "Team plans", 50).await;
    let (_, other) = s.collection(&bob, "calendar", "Diary", 51).await;
    let (book, book_url) = s.collection(&bob, "addressbook", "Suppliers", 52).await;
    // Named again now that they have keys, so whoever has the key reads it.
    for (id, name) in [(&cal, "Team plans"), (&book, "Suppliers")] {
        assert_eq!(s.rest(&bob, "PATCH", &format!("/v1/dav/za/collections/{id}"), json!({"name": name})).await.0, 200);
    }
    assert_eq!(s.dav(&bob, "PUT", &format!("{url}e1.ics"), &[ICS], &event("e1", "Launch")).await.0, 201);
    assert_eq!(s.dav(&bob, "PUT", &format!("{other}d1.ics"), &[ICS], &event("d1", "Dentist")).await.0, 201);
    let card = "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:k1\r\nFN:Ann Supplier\r\nN:Supplier;Ann;;;\r\nEND:VCARD\r\n";
    assert_eq!(s.dav(&bob, "PUT", &format!("{book_url}k1.vcf"), &[("content-type", "text/vcard")], card).await.0, 201);
    s.share(&bob, &cal, &amy, "read", 1, 50).await;
    s.share(&bob, &book, &amy, "read", 1, 52).await;
    s.away(&bob);

    // Off: as before, there's nothing here.
    let principal = "/dav/principals/amy@example.test/";
    let set = |on: bool| {
        let mut st = (*s.state.settings()).clone();
        st.dav.zero_access_sharing = on;
        s.state.save_settings(st)
    };
    set(false).await.unwrap();
    assert!(!s.propfind(&amy, principal, "0", HOMES).await.1.contains(BOB));
    assert_eq!(s.dav(&amy, "GET", &format!("{url}e1.ics"), &[], "").await.0, 403);
    set(true).await.unwrap();

    // Found, by name, with nothing else of Bob's.
    let (_, homes) = s.propfind(&amy, principal, "0", HOMES).await;
    assert!(homes.contains(BOBS_HOME) && homes.contains("/dav/addressbooks/bob@example.test/"), "{homes}");
    let (st, list) = s.propfind(&amy, BOBS_HOME, "1", "<D:displayname/><D:current-user-privilege-set/><D:share-access/>").await;
    assert_eq!(st, 207, "{list}");
    assert!(list.contains("Team plans") && list.contains(&url) && !list.contains(&other) && !list.contains("Diary"), "{list}");
    assert!(!list.contains("write-content") && list.contains("<D:share-access><D:read/>"), "{list}");
    let (_, books) = s.propfind(&amy, "/dav/addressbooks/bob@example.test/", "1", "<D:displayname/>").await;
    assert!(books.contains("Suppliers"), "{books}");
    // Read every way there is, while Bob's own apps are away.
    let (st, got) = s.dav(&amy, "GET", &format!("{url}e1.ics"), &[], "").await;
    assert!(st == 200 && got.contains("SUMMARY:Launch"), "{st} {got}");
    assert!(s.dav(&amy, "GET", &format!("{book_url}k1.vcf"), &[], "").await.1.contains("Ann Supplier"));
    let ns = "xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"";
    let data = "<D:prop><D:getetag/><C:calendar-data/></D:prop>";
    for report in [
        format!("<C:calendar-query {ns}>{data}<C:filter><C:comp-filter name=\"VCALENDAR\"><C:comp-filter name=\"VEVENT\"><C:time-range start=\"20261210T000000Z\" end=\"20261211T000000Z\"/></C:comp-filter></C:comp-filter></C:filter></C:calendar-query>"),
        format!("<C:calendar-multiget {ns}>{data}<D:href>{url}e1.ics</D:href></C:calendar-multiget>"),
        format!("<D:sync-collection {ns}><D:sync-token/><D:sync-level>1</D:sync-level>{data}</D:sync-collection>"),
    ] {
        let (st, got) = s.dav(&amy, "REPORT", &url, &[("depth", "1"), ("content-type", "application/xml")], &report).await;
        assert!(st == 207 && got.contains("SUMMARY:Launch"), "{report}: {got}");
    }
    assert!(!za::is_unlocked(bob.account.id), "Bob's keys weren't opened");

    // Only what's shared, only to read, only with an app password.
    assert_eq!(s.dav(&amy, "GET", &format!("{other}d1.ics"), &[], "").await.0, 403);
    assert_eq!(s.dav(&amy, "PUT", &format!("{url}a1.ics"), &[ICS], &event("a1", "Mine")).await.0, 403);
    assert_eq!(s.dav(&amy, "DELETE", &format!("{url}e1.ics"), &[], "").await.0, 403);
    assert!(za::is_unlocked(amy.account.id));
    let by_token = |path: String| reqwest::Client::new().get(format!("{}{path}", s.base)).bearer_auth(&amy.token).send();
    assert_eq!(by_token(format!("{url}e1.ics")).await.unwrap().status().as_u16(), 403);

    // With write: sealed to the calendar's key, and Bob's to read.
    s.share(&bob, &cal, &amy, "write", 1, 50).await;
    assert!(s.propfind(&amy, &url, "0", "<D:current-user-privilege-set/>").await.1.contains("write-content"));
    let (st, got) = s.dav(&amy, "PUT", &format!("{url}a1.ics"), &[ICS], &event("a1", "From Amy")).await;
    assert_eq!(st, 201, "{got}");
    let stored = s.object(&bob, &cal, "a1.ics").await;
    assert_eq!(za::dav_key_ref(&stored).unwrap(), KeyRef::Folder(cal.clone(), 1));
    assert!(s.dav(&bob, "GET", &format!("{url}a1.ics"), &[], "").await.1.contains("From Amy"));
    s.away(&bob);
    assert_eq!(s.dav(&amy, "PUT", &format!("{url}a1.ics"), &[ICS], &event("a1", "Moved")).await.0, 204);
    assert_eq!(s.dav(&amy, "DELETE", &format!("{url}a1.ics"), &[], "").await.0, 204);
    let (st, _) = s.dav(&amy, "POST", &format!("{url}e1.ics?action=attachment-add"), &[("content-type", "text/plain")], "x").await;
    assert_eq!(st, 403, "a file she couldn't read back");
    assert_eq!(s.dav(&amy, "MKCALENDAR", &format!("{BOBS_HOME}new/"), &[], "").await.0, 403);
    assert_eq!(s.count("jmap_notifications").await, 0, "no readable copy is left of what changed");

    // She may follow it (WebDAV Push) while it's hers to read.
    std::env::set_var("PICACHO_PUSH_ALLOW_PRIVATE", "1");
    let key = |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
    let rng = ring::rand::SystemRandom::new();
    let public = ring::agreement::EphemeralPrivateKey::generate(&ring::agreement::ECDH_P256, &rng).unwrap().compute_public_key().unwrap();
    let register = format!("<P:push-register xmlns:D=\"DAV:\" xmlns:P=\"https://bitfire.at/webdav-push\"><P:subscription><P:web-push-subscription><P:push-resource>http://127.0.0.1:9/x</P:push-resource><P:content-encoding>aes128gcm</P:content-encoding><P:subscription-public-key type=\"p256dh\">{}</P:subscription-public-key><P:auth-secret>{}</P:auth-secret></P:web-push-subscription></P:subscription><P:trigger><P:content-update><D:depth>1</D:depth></P:content-update></P:trigger></P:push-register>", key(public.as_ref()), key(&[9u8; 16]));
    let follow = |at: String| {
        let (s, amy, register) = (&s, &amy, &register);
        async move { s.dav(amy, "POST", &at, &[("content-type", "application/xml")], register).await }
    };
    let r = follow(url.clone()).await;
    assert_eq!(r.0, 204, "{r:?}");
    assert_eq!(follow(other.clone()).await.0, 403);

    // Either in Private mode: gone at the next request, and back.
    s.mode(&bob, false);
    assert_eq!(follow(url.clone()).await.0, 403);
    assert_eq!(s.dav(&amy, "GET", &format!("{url}e1.ics"), &[], "").await.0, 403);
    assert!(!s.propfind(&amy, principal, "0", HOMES).await.1.contains(BOB));
    s.mode(&bob, true);
    assert_eq!(s.dav(&amy, "GET", &format!("{url}e1.ics"), &[], "").await.0, 200);
    s.mode(&amy, false);
    assert!(matches!(s.dav(&amy, "GET", &format!("{url}e1.ics"), &[], "").await.0, 401 | 403));
    s.mode(&amy, true);

    // Taken back, and left.
    let shares = format!("/v1/dav/za/collections/{cal}/shares/a{}", amy.account.id);
    assert_eq!(s.rest(&bob, "DELETE", &shares, Value::Null).await.0, 204);
    assert_eq!(s.dav(&amy, "GET", &format!("{url}e1.ics"), &[], "").await.0, 403);
    s.share(&bob, &cal, &amy, "read", 1, 50).await;
    assert_eq!(s.dav(&amy, "DELETE", &url, &[], "").await.0, 204);
    assert_eq!(s.dav(&amy, "GET", &format!("{url}e1.ics"), &[], "").await.0, 403);
    assert!(s.dav(&bob, "GET", &format!("{url}e1.ics"), &[], "").await.1.contains("Launch"), "still Bob's");
}

#[tokio::test]
async fn a_shared_key_must_be_the_owners_proven_one() {
    let _one = SERIAL.lock().await;
    let s = server().await;
    let (bob, amy) = (s.person(BOB, 42, true).await, s.person(AMY, 43, true).await);
    let (cal, url) = s.collection(&bob, "calendar", "Team", 60).await;
    assert_eq!(s.dav(&bob, "PUT", &format!("{url}e1.ics"), &[ICS], &event("e1", "Launch")).await.0, 201);
    let e1 = format!("{url}e1.ics");
    let get = || s.dav(&amy, "GET", &e1, &[], "");
    // A key that isn't the record's, sealed to her as the real one would be.
    s.share(&bob, &cal, &amy, "write", 1, 61).await;
    assert_eq!(get().await.0, 403);
    s.share(&bob, &cal, &amy, "write", 1, 60).await;
    assert_eq!(get().await.0, 200);
    // A newer key she hasn't got: she reads, and writes nothing to the old one.
    s.folder_key(&bob, &cal, 2, 62).await;
    s.away(&bob);
    assert_eq!(get().await.0, 200);
    assert_eq!(s.dav(&amy, "PUT", &format!("{url}a1.ics"), &[ICS], &event("a1", "x")).await.0, 403);
    assert!(!s.propfind(&amy, &url, "0", "<D:current-user-privilege-set/>").await.1.contains("write-content"));
    s.share(&bob, &cal, &amy, "write", 2, 62).await;
    assert_eq!(s.dav(&amy, "PUT", &format!("{url}a1.ics"), &[ICS], &event("a1", "x")).await.0, 201);
    assert_eq!(za::dav_key_ref(&s.object(&bob, &cal, "a1.ics").await).unwrap(), KeyRef::Folder(cal.clone(), 2));
    // Records found forged in Open mode are used by no one.
    sqlx::query("UPDATE za_folders SET verified = $1").bind(za::REFUSED).execute(&s.state.db.pool).await.unwrap();
    assert_eq!(get().await.0, 403);
}

#[tokio::test]
async fn objects_in_several_calendars_open_in_the_shared_one() {
    let _one = SERIAL.lock().await;
    let s = server().await;
    let (bob, amy) = (s.person(BOB, 44, true).await, s.person(AMY, 45, true).await);
    let (cal, url) = s.collection(&bob, "calendar", "Team", 70).await;
    let (second, second_url) = s.collection(&bob, "calendar", "Second", 71).await;
    s.share(&bob, &cal, &amy, "write", 1, 70).await;
    assert_eq!(s.dav(&bob, "PUT", &format!("{url}e1.ics"), &[ICS], &event("e1", "Launch")).await.0, 201);
    let bind = format!("<D:bind xmlns:D=\"DAV:\"><D:segment>e1.ics</D:segment><D:href>{url}e1.ics</D:href></D:bind>");
    assert_eq!(s.dav(&bob, "BIND", &second_url, &[("content-type", "application/xml")], &bind).await.0, 201);
    let resealed = || async {
        for _ in 0..100 {
            if s.count("za_dav_extra_keys").await == 2 {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        panic!("the content key wasn't sealed to both calendars");
    };
    resealed().await;
    s.away(&bob);
    let folder = keypair(70).0;
    let opens = |data: Vec<u8>| {
        assert_eq!(za::dav_key_ref(&data).unwrap(), KeyRef::Folder(cal.clone(), 1));
        String::from_utf8(za::open_dav_with(&folder, &data).unwrap()).unwrap()
    };
    // The app and calendar apps of whoever it's shared with; Bob's app gets
    // it as it's stored.
    assert!(opens(s.object(&amy, &cal, "e1.ics").await).contains("Launch"));
    let r = reqwest::Client::new().get(format!("{}/v1/dav/za/collections/{cal}/objects/e1.ics", s.base)).bearer_auth(&amy.token).send().await.unwrap();
    assert!(opens(r.bytes().await.unwrap().to_vec()).contains("Launch"));
    assert_eq!(za::dav_key_ref(&s.object(&bob, &cal, "e1.ics").await).unwrap(), KeyRef::Service(1));
    assert!(s.dav(&amy, "GET", &format!("{url}e1.ics"), &[], "").await.1.contains("Launch"));
    // Written by her, both calendars have it, and it still opens.
    assert_eq!(s.dav(&amy, "PUT", &format!("{url}e1.ics"), &[ICS], &event("e1", "Later")).await.0, 204);
    assert!(s.dav(&amy, "GET", &format!("{url}e1.ics"), &[], "").await.1.contains("Later"));
    assert_eq!(s.count("za_dav_extra_keys").await, 2, "the old object's went with it");
    assert!(s.dav(&bob, "GET", &format!("{second_url}e1.ics"), &[], "").await.1.contains("Later"));
    s.away(&bob);

    // Stored by Bob's app through the other calendar: hers again once Bob's
    // keys are open.
    let sealed = za::seal_dav(&SealKey { key: KeyRef::Folder(second.clone(), 1), public: keypair(71).1 }, event("e1", "By the app").as_bytes()).unwrap();
    let body = json!({"data": base64::engine::general_purpose::STANDARD.encode(&sealed), "uidHash": za::hash_uid(bob.account.id, "e1")});
    assert_eq!(s.rest(&bob, "PUT", &format!("/v1/dav/za/collections/{second}/objects/e1.ics"), body).await.0, 200);
    assert_eq!(s.dav(&amy, "GET", &format!("{url}e1.ics"), &[], "").await.0, 403);
    za::unlock_with_keys(&s.state, bob.account.id, HashMap::from([(1u64, Zeroizing::new(bob.private))]), None).await.unwrap();
    resealed().await;
    assert!(s.dav(&amy, "GET", &format!("{url}e1.ics"), &[], "").await.1.contains("By the app"));

    // One that opens with Bob's service key only stays closed to her, his
    // apps connected or not, and she can't overwrite or remove it blind.
    sqlx::query("DELETE FROM za_dav_extra_keys").execute(&s.state.db.pool).await.unwrap();
    assert!(za::is_unlocked(bob.account.id));
    for (method, body) in [("GET", String::new()), ("PUT", event("e1", "x")), ("DELETE", String::new())] {
        assert_eq!(s.dav(&amy, method, &format!("{url}e1.ics"), &[ICS], &body).await.0, 403, "{method}");
    }
}

/// What an app leaves out of a card is kept beside it (src/dav/card_parts.rs)
/// for other accounts only, though in Open mode the server could read it.
#[tokio::test]
async fn nothing_is_kept_beside_a_zero_access_card() {
    use sqlx::Row;
    let _one = SERIAL.lock().await;
    let s = server().await;
    let bob = s.person(BOB, 40, true).await;
    let (_, book) = s.collection(&bob, "addressbook", "Friends", 52).await;
    let at = format!("{book}ana.vcf");
    let card = |more: &str| format!("BEGIN:VCARD\r\nVERSION:3.0\r\nUID:ana\r\nFN:Ana Ek\r\nN:Ek;Ana;;;\r\nADR:;;5 Storgatan;Lund;;;\r\n{more}END:VCARD\r\n");
    let left = card("");
    for (card, status) in [(card("X-JSCONTACT-ADR:;;;Lund;;;;;;;5;Storgatan\r\n"), 201), (left.clone(), 204)] {
        assert_eq!(s.dav(&bob, "PUT", &at, &[("content-type", "text/vcard")], &card).await.0, status);
        assert_eq!(s.dav(&bob, "GET", &at, &[], "").await, (200, card));
    }
    let props: Vec<String> = sqlx::query("SELECT props FROM dav_nodes WHERE collection = 0").fetch_all(&s.state.db.pool).await.unwrap().iter().map(|r| r.get(0)).collect();
    assert_eq!(props, ["{}"]);
}

/// Attachments go when no event links to them. Someone who can't read all
/// the owner's calendars doesn't settle that.
#[tokio::test]
async fn a_sharees_write_keeps_the_owners_other_attachments() {
    let _one = SERIAL.lock().await;
    let s = server().await;
    let (bob, amy) = (s.person(BOB, 46, true).await, s.person(AMY, 47, true).await);
    let (cal, url) = s.collection(&bob, "calendar", "Team", 80).await;
    let (_, diary) = s.collection(&bob, "calendar", "Diary", 81).await;
    s.share(&bob, &cal, &amy, "write", 1, 80).await;
    for (at, uid) in [(&url, "e1"), (&diary, "d1")] {
        assert_eq!(s.dav(&bob, "PUT", &format!("{at}{uid}.ics"), &[ICS], &event(uid, "x")).await.0, 201);
    }
    let (st, _) = s.dav(&bob, "POST", &format!("{diary}d1.ics?action=attachment-add"), &[("content-type", "text/plain"), ("content-disposition", "attachment;filename=\"a.txt\"")], "keep me").await;
    assert_eq!(st, 201);
    s.away(&bob);
    let files = || async { s.state.db.dav_children(s.state.db.dav_principal(BOB).await.unwrap().unwrap().id, "calendars/attachments").await.unwrap().len() };
    assert_eq!(files().await, 1);
    assert_eq!(s.dav(&amy, "PUT", &format!("{url}e1.ics"), &[ICS], &event("e1", "y")).await.0, 204);
    assert_eq!(s.dav(&amy, "DELETE", &format!("{url}e1.ics"), &[], "").await.0, 204);
    assert_eq!(files().await, 1);
    // Bob can: it goes with its event.
    assert_eq!(s.dav(&bob, "DELETE", &format!("{diary}d1.ics"), &[], "").await.0, 204);
    assert_eq!(files().await, 0);
}

#[tokio::test]
async fn sent_mail_says_what_this_server_saw_of_it() {
    let _one = SERIAL.lock().await;
    let s = server().await;
    let (bob, amy) = (s.person(BOB, 48, false).await, s.person(AMY, 49, false).await);
    let far = "cy@elsewhere.test";
    let message = base64::engine::general_purpose::STANDARD.encode(format!("From: {BOB}\r\nTo: {AMY}\r\nSubject: hi\r\nMessage-ID: <m1@example.test>\r\n\r\nhi\r\n"));
    let (st, sent) = s.rest(&bob, "POST", "/v1/mail/za/send", json!({"rcptTo": [AMY, far], "message": message})).await;
    assert_eq!(st, 202, "{sent}");
    let id = sent["submissionId"].as_str().unwrap().to_string();
    let at = format!("/v1/mail/za/submissions/{id}");
    let (st, v) = s.rest(&bob, "GET", &at, Value::Null).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["undoStatus"], "final");
    assert_eq!(v["deliveryStatus"], json!({AMY: {"delivered": "yes", "smtpReply": "250 2.0.0 Delivered"}, far: {"delivered": "queued", "smtpReply": "250 2.0.0 Queued for delivery"}}));
    picacho_server::submit::queue_outcome(&s.state, id[1..].parse().unwrap(), far, false, "550 5.1.1 No such user").await;
    assert_eq!(s.rest(&bob, "GET", &at, Value::Null).await.1["deliveryStatus"][far], json!({"delivered": "no", "smtpReply": "550 5.1.1 No such user"}));
    // Its sender's only, and nothing is kept to link reports by.
    assert_eq!(s.rest(&amy, "GET", &at, Value::Null).await.0, 404);
    for bad in ["s999999", "x1", "s"] {
        assert_eq!(s.rest(&bob, "GET", &format!("/v1/mail/za/submissions/{bad}"), Value::Null).await.0, 404);
    }
    assert_eq!((s.count("submission_refs").await, s.count("submission_reports").await), (0, 0));
}

/// WebDAV between two people's files: a zero-access account may take what's
/// shared with it, sealed on the way, and its own files go to no one.
#[tokio::test]
async fn zero_access_files_arent_copied_to_others() {
    let _one = SERIAL.lock().await;
    let s = server().await;
    let mut set = (*s.state.settings()).clone();
    set.dav.file_sharing = true;
    s.state.save_settings(set).await.unwrap();
    let bob = s.person(BOB, 40, true).await;
    let d = s.state.db.domain_by_name("example.test").await.unwrap().unwrap().id;
    let c = s.state.db.create_account("cal@example.test", d, &picacho_server::auth::hash_password("Correct-Horse-9").unwrap(), "Cal", "user", 0).await.unwrap();
    // The keys kept in memory go by account id, which other tests here use too.
    za::revoke(&s.state, c);
    let cal = async |method: &str, path: &str, body: &str| {
        let r = reqwest::Client::new().request(method.parse().unwrap(), format!("{}/dav/files/cal@example.test/{path}", s.base)).basic_auth("cal@example.test", Some("Correct-Horse-9")).body(body.to_string()).send().await.unwrap();
        (r.status().as_u16(), r.text().await.unwrap())
    };
    let own = |p: &str| format!("/dav/files/{BOB}/{p}");
    let theirs = |p: &str| format!("/dav/files/cal@example.test/{p}");
    assert_eq!(s.propfind(&bob, &own(""), "0", "<D:displayname/>").await.0, 207);
    assert_eq!(cal("MKCOL", "ours", "").await.0, 201);
    assert_eq!(cal("PUT", "ours/a.txt", "from Cal").await.0, 201);
    let acl = format!("<D:acl xmlns:D=\"DAV:\"><D:ace><D:principal><D:href>/dav/principals/{BOB}/</D:href></D:principal><D:grant><D:privilege><D:read/></D:privilege><D:privilege><D:write/></D:privilege></D:grant></D:ace></D:acl>");
    assert_eq!(cal("ACL", "ours", &acl).await.0, 200);

    assert_eq!(s.dav(&bob, "COPY", &theirs("ours"), &[("destination", &own("got"))], "").await.0, 201);
    assert_eq!(s.dav(&bob, "GET", &own("got/a.txt"), &[], "").await, (200, "from Cal".into()));
    let p = s.state.db.dav_principal(BOB).await.unwrap().unwrap();
    let blob = s.state.db.dav_node(p.id, "files/got/a.txt").await.unwrap().unwrap().blob;
    let raw = s.state.blobs.open_bytes(s.state.dav.files.get_raw(&blob).await.unwrap()).unwrap();
    assert!(za::is_sealed_dav(&raw));

    assert_eq!(s.dav(&bob, "PUT", &own("mine.txt"), &[], "Bob's").await.0, 201);
    for method in ["COPY", "MOVE"] {
        assert_eq!(s.dav(&bob, method, &own("mine.txt"), &[("destination", &theirs("ours/mine.txt"))], "").await.0, 403, "{method}");
    }
    assert_eq!(cal("GET", "ours/mine.txt", "").await.0, 404);
    assert_eq!(s.dav(&bob, "GET", &own("mine.txt"), &[], "").await, (200, "Bob's".into()));
}
