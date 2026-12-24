//! Public read-only links to WebDAV files, used the way the Picacho app's
//! "Nextcloud" cloud storage uses a Nextcloud server for large attachments
//! (src/manage/outgoing.rs in the app): folders and the file over
//! `/remote.php/dav/files/<user>/`, then a link from the OCS share API,
//! downloaded by anyone at `/s/<token>`. Also what links refuse, who may
//! see and change them, and how they follow, expire and go.
use picacho_server::config::Config;
use picacho_server::state::{AppState, State};
use serde_json::Value;
use std::net::SocketAddr;

const PW: &str = "Correct-Horse-9";
const BOB: &str = "bob@example.test";
const AMY: &str = "amy@example.test";
const SHARES: &str = "/ocs/v2.php/apps/files_sharing/api/v1/shares";

struct Srv {
    state: State,
    web: SocketAddr,
    _dir: tempfile::TempDir,
}

async fn server(public_links: bool) -> Srv {
    server_with(public_links, false).await
}

async fn server_with(public_links: bool, encrypt: bool) -> Srv {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config { hostname: Some("mx.example.test".into()), ..Default::default() };
    cfg.storage.data_dir = dir.path().to_path_buf();
    cfg.storage.encrypt = encrypt;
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
    let mut s = (*state.settings()).clone();
    s.server.setup_complete = true;
    s.server.primary_domain = Some("example.test".into());
    s.security.verify_inbound = false;
    s.security.require_tls_for_auth = false;
    s.dav.public_links = public_links;
    state.save_settings(s).await.unwrap();
    let d = state.db.create_domain("example.test", "local", "").await.unwrap();
    let hash = picacho_server::auth::hash_password(PW).unwrap();
    state.db.create_account(BOB, d, &hash, "Bob", "user", 0).await.unwrap();
    state.db.create_account(AMY, d, &hash, "Amy", "user", 0).await.unwrap();
    let web = picacho_server::web::serve(state.clone(), "127.0.0.1:0".parse().unwrap()).await.unwrap();
    Srv { state, web, _dir: dir }
}

async fn set(s: &Srv, f: impl FnOnce(&mut picacho_server::settings::LiveSettings)) {
    let mut v = (*s.state.settings()).clone();
    f(&mut v);
    s.state.save_settings(v).await.unwrap();
}

struct Answer {
    status: u16,
    headers: reqwest::header::HeaderMap,
    body: Vec<u8>,
}

impl Answer {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or_else(|_| panic!("not JSON: {}", self.text()))
    }
    fn header(&self, k: &str) -> &str {
        self.headers.get(k).map(|v| v.to_str().unwrap()).unwrap_or("")
    }
}

enum Auth<'a> {
    None,
    Basic(&'a str),
    Bearer(&'a str),
}

async fn send(s: &Srv, auth: Auth<'_>, method: &str, path: &str, headers: &[(&str, &str)], body: Vec<u8>) -> Answer {
    let url = if path.starts_with("http") { path.to_string() } else { format!("http://{}{path}", s.web) };
    let mut r = reqwest::Client::new().request(method.parse().unwrap(), url).body(body);
    r = match auth {
        Auth::None => r,
        Auth::Basic(u) => r.basic_auth(u, Some(PW)),
        Auth::Bearer(t) => r.bearer_auth(t),
    };
    for (k, v) in headers {
        r = r.header(*k, *v);
    }
    let r = r.send().await.unwrap();
    let status = r.status().as_u16();
    let headers = r.headers().clone();
    Answer { status, headers, body: r.bytes().await.unwrap().to_vec() }
}

async fn dav(s: &Srv, user: &str, method: &str, path: &str, headers: &[(&str, &str)], body: &[u8]) -> Answer {
    send(s, Auth::Basic(user), method, path, headers, body.to_vec()).await
}

/// An OCS call as the app makes it (JSON answers, the CSRF header, a form).
async fn ocs(s: &Srv, auth: Auth<'_>, method: &str, path: &str, form: &[(&str, &str)]) -> Answer {
    let body = url::form_urlencoded::Serializer::new(String::new()).extend_pairs(form).finish();
    let sep = if path.contains('?') { '&' } else { '?' };
    let headers = [("ocs-apirequest", "true"), ("accept", "application/json"), ("content-type", "application/x-www-form-urlencoded")];
    send(s, auth, method, &format!("{path}{sep}format=json"), &headers, body.into_bytes()).await
}

fn days_ahead(n: u64) -> String {
    (picacho_server::time::Utc::now() + picacho_server::time::days(n as i64)).strftime("%Y-%m-%d").to_string()
}

fn content(n: usize, seed: u8) -> Vec<u8> {
    (0..n).map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed)).collect()
}

/// Upload `data` at `path` (under Bob's files) and make a link to it: its URL.
async fn shared(s: &Srv, path: &str, data: &[u8]) -> (String, Value) {
    let put = dav(s, BOB, "PUT", &format!("/remote.php/dav/files/{BOB}{path}"), &[("content-type", "application/zip")], data).await;
    assert!(matches!(put.status, 201 | 204), "PUT {path}: {}", put.status);
    let a = ocs(s, Auth::Basic(BOB), "POST", SHARES, &[("path", path), ("shareType", "3"), ("permissions", "1")]).await;
    assert_eq!(a.status, 200, "{}", a.text());
    let v = a.json();
    (v["ocs"]["data"]["url"].as_str().unwrap().to_string(), v)
}

async fn fail_message(a: &Answer, status: u16) -> String {
    assert_eq!(a.status, status, "{}", a.text());
    let v = a.json();
    assert_eq!(v["ocs"]["meta"]["status"], "failure");
    assert_eq!(v["ocs"]["meta"]["statuscode"], status);
    v["ocs"]["meta"]["message"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn files_uploaded_as_to_nextcloud_get_working_links() {
    let s = server(true).await;
    let root = format!("/remote.php/dav/files/{BOB}");
    // The app checks the storage, then makes the message's folders.
    assert_eq!(dav(&s, BOB, "PROPFIND", &format!("{root}/"), &[("depth", "0")], b"").await.status, 207);
    for f in ["Mail", "Mail/Large", "Mail/Large/2026-12-06-ab12cd34"] {
        assert_eq!(dav(&s, BOB, "MKCOL", &format!("{root}/{f}"), &[], b"").await.status, 201, "{f}");
    }
    // Made already: 405, which the app takes as there.
    assert_eq!(dav(&s, BOB, "MKCOL", &format!("{root}/Mail"), &[], b"").await.status, 405);
    let data = content(4096, 3);
    let file = "/Mail/Large/2026-12-06-ab12cd34/big file.zip";
    let put = dav(&s, BOB, "PUT", &format!("{root}/Mail/Large/2026-12-06-ab12cd34/big%20file.zip"), &[("content-type", "application/zip")], &data).await;
    assert_eq!(put.status, 201);
    // The same file over /dav/.
    assert_eq!(dav(&s, BOB, "GET", &format!("/dav/files/{BOB}/Mail/Large/2026-12-06-ab12cd34/big%20file.zip"), &[], b"").await.body, data);

    // The share as the app asks for it.
    let expire = days_ahead(7);
    let a = ocs(&s, Auth::Basic(BOB), "POST", SHARES, &[("path", file), ("shareType", "3"), ("permissions", "1"), ("expireDate", &expire)]).await;
    assert_eq!(a.status, 200, "{}", a.text());
    let v = a.json();
    assert_eq!(v["ocs"]["meta"]["status"], "ok");
    assert_eq!(v["ocs"]["meta"]["statuscode"], 200);
    let d = &v["ocs"]["data"];
    let url = d["url"].as_str().unwrap().to_string();
    let token = d["token"].as_str().unwrap().to_string();
    assert_eq!(url, format!("http://{}/s/{token}", s.web));
    assert_eq!(token.len(), 43);
    assert_eq!(d["share_type"], 3);
    assert_eq!(d["permissions"], 1);
    assert_eq!(d["path"], file);
    assert_eq!(d["item_type"], "file");
    assert_eq!(d["mimetype"], "application/zip");
    assert_eq!(d["file_target"], "/big file.zip");
    assert_eq!(d["uid_owner"], BOB);
    assert_eq!(d["expiration"], format!("{expire} 00:00:00"));
    // Only the token's hash is stored.
    let stored: Vec<String> = sqlx::query_scalar("SELECT token_hash FROM dav_links").fetch_all(&s.state.db.pool).await.unwrap();
    assert_eq!(stored, vec![picacho_server::util::sha256_hex(token.as_bytes())]);

    // Anyone with the link downloads the file, as an attachment.
    let g = send(&s, Auth::None, "GET", &url, &[], vec![]).await;
    assert_eq!(g.status, 200, "{}", g.text());
    assert_eq!(g.body, data);
    assert_eq!(g.header("content-type"), "application/zip");
    assert_eq!(g.header("content-disposition"), "attachment; filename=\"big file.zip\"; filename*=UTF-8''big%20file.zip");
    assert_eq!(g.header("content-security-policy"), "sandbox; default-src 'none'");
    assert_eq!(g.header("cache-control"), "private, no-store");
    assert_eq!(g.header("x-robots-tag"), "noindex, nofollow");
    assert_eq!(g.header("referrer-policy"), "no-referrer");
    assert_eq!(g.header("accept-ranges"), "bytes");
    let etag = g.header("etag").to_string();
    assert!(!etag.is_empty());
    // Nextcloud's download addresses work too.
    assert_eq!(send(&s, Auth::None, "GET", &format!("{url}/download"), &[], vec![]).await.body, data);
    assert_eq!(send(&s, Auth::None, "GET", &format!("{url}/download/big%20file.zip"), &[], vec![]).await.body, data);
    // Ranges, HEAD and validators.
    let r = send(&s, Auth::None, "GET", &url, &[("range", "bytes=10-19")], vec![]).await;
    assert_eq!(r.status, 206);
    assert_eq!(r.header("content-range"), "bytes 10-19/4096");
    assert_eq!(r.body, data[10..20]);
    let r = send(&s, Auth::None, "GET", &url, &[("range", "bytes=-5")], vec![]).await;
    assert_eq!((r.status, r.body.as_slice()), (206, &data[4091..]));
    let r = send(&s, Auth::None, "GET", &url, &[("range", "bytes=5000-")], vec![]).await;
    assert_eq!((r.status, r.header("content-range")), (416, "bytes */4096"));
    // A range of an older version: the whole file.
    let r = send(&s, Auth::None, "GET", &url, &[("range", "bytes=0-9"), ("if-range", "\"old\"")], vec![]).await;
    assert_eq!((r.status, r.body.len()), (200, 4096));
    let h = send(&s, Auth::None, "HEAD", &url, &[], vec![]).await;
    assert_eq!((h.status, h.header("content-length"), h.body.len()), (200, "4096", 0));
    assert_eq!(send(&s, Auth::None, "GET", &url, &[("if-none-match", &etag)], vec![]).await.status, 304);
    assert_eq!(send(&s, Auth::None, "POST", &url, &[], vec![]).await.status, 405);
    assert_eq!(send(&s, Auth::None, "PUT", &url, &[], b"x".to_vec()).await.status, 405);

    // The app lists folders by path under /remote.php/dav/ (backups).
    let p = dav(&s, BOB, "PROPFIND", &format!("{root}/Mail/Large/2026-12-06-ab12cd34/"), &[("depth", "1")], b"").await;
    assert_eq!(p.status, 207);
    let body = p.text();
    assert!(body.contains(&format!("<D:href>/remote.php/dav/files/{BOB}/Mail/Large/2026-12-06-ab12cd34/</D:href>")), "{body}");
    assert!(body.contains(&format!("<D:href>/remote.php/dav/files/{BOB}/Mail/Large/2026-12-06-ab12cd34/big%20file.zip</D:href>")), "{body}");
    assert!(!body.contains("<D:href>/dav/"), "{body}");
    // Over /dav/ hrefs stay as they were.
    let p = dav(&s, BOB, "PROPFIND", &format!("/dav/files/{BOB}/Mail/"), &[("depth", "1")], b"").await;
    assert!(p.text().contains(&format!("<D:href>/dav/files/{BOB}/Mail/</D:href>")));

    // Listing: no token or URL (only the hash is kept).
    let l = ocs(&s, Auth::Basic(BOB), "GET", SHARES, &[]).await.json();
    let list = l["ocs"]["data"].as_array().unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0]["path"], file);
    assert!(list[0]["token"].is_null() && list[0]["url"].is_null());
    let id = list[0]["id"].as_str().unwrap().to_string();
    let by_path = ocs(&s, Auth::Basic(BOB), "GET", &format!("{SHARES}?path={}", url::form_urlencoded::byte_serialize(file.as_bytes()).collect::<String>()), &[]).await.json();
    assert_eq!(by_path["ocs"]["data"].as_array().unwrap().len(), 1);
    let sub = ocs(&s, Auth::Basic(BOB), "GET", &format!("{SHARES}?path=/Mail/Large/2026-12-06-ab12cd34&subfiles=true"), &[]).await.json();
    assert_eq!(sub["ocs"]["data"].as_array().unwrap().len(), 1);
    let folder = ocs(&s, Auth::Basic(BOB), "GET", &format!("{SHARES}?path=/Mail"), &[]).await.json();
    assert_eq!(folder["ocs"]["data"].as_array().unwrap().len(), 0);
    let one = ocs(&s, Auth::Basic(BOB), "GET", &format!("{SHARES}/{id}"), &[]).await.json();
    assert_eq!(one["ocs"]["data"][0]["id"], id.as_str());

    // MOVE (Destination under /remote.php/dav/): the link follows the file.
    let dest = format!("http://{}/remote.php/dav/files/{BOB}/Mail/moved.zip", s.web);
    let m = dav(&s, BOB, "MOVE", &format!("{root}/Mail/Large/2026-12-06-ab12cd34/big%20file.zip"), &[("destination", &dest)], b"").await;
    assert_eq!(m.status, 201);
    let g = send(&s, Auth::None, "GET", &url, &[], vec![]).await;
    assert_eq!(g.body, data);
    assert!(g.header("content-disposition").contains("moved.zip"));
    let l = ocs(&s, Auth::Basic(BOB), "GET", SHARES, &[]).await.json();
    assert_eq!(l["ocs"]["data"][0]["path"], "/Mail/moved.zip");
    // An overwrite: the link serves the new content.
    let newer = content(1000, 9);
    assert_eq!(dav(&s, BOB, "PUT", &format!("{root}/Mail/moved.zip"), &[], &newer).await.status, 204);
    assert_eq!(send(&s, Auth::None, "GET", &url, &[], vec![]).await.body, newer);
    // A copy is another file; deleting the shared one ends the link.
    let copy = format!("http://{}/remote.php/dav/files/{BOB}/Mail/copy.zip", s.web);
    assert_eq!(dav(&s, BOB, "COPY", &format!("{root}/Mail/moved.zip"), &[("destination", &copy)], b"").await.status, 201);
    assert_eq!(dav(&s, BOB, "DELETE", &format!("{root}/Mail/moved.zip"), &[], b"").await.status, 204);
    assert_eq!(send(&s, Auth::None, "GET", &url, &[], vec![]).await.status, 404);
    assert_eq!(ocs(&s, Auth::Basic(BOB), "GET", SHARES, &[]).await.json()["ocs"]["data"].as_array().unwrap().len(), 0);
    let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM dav_links").fetch_one(&s.state.db.pool).await.unwrap();
    assert_eq!(left, 0);
    // A new file at the old path doesn't revive it.
    assert_eq!(dav(&s, BOB, "PUT", &format!("{root}/Mail/moved.zip"), &[], &data).await.status, 201);
    assert_eq!(send(&s, Auth::None, "GET", &url, &[], vec![]).await.status, 404);
}

#[tokio::test]
async fn links_refuse_what_they_cant_be() {
    let s = server(false).await;
    let root = format!("/remote.php/dav/files/{BOB}");
    assert_eq!(dav(&s, BOB, "MKCOL", &format!("{root}/Mail"), &[], b"").await.status, 201);
    assert_eq!(dav(&s, BOB, "PUT", &format!("{root}/Mail/a.zip"), &[], b"abc").await.status, 201);
    let make = |form: Vec<(&'static str, String)>| {
        let s = &s;
        async move {
            let f: Vec<(&str, &str)> = form.iter().map(|(k, v)| (*k, v.as_str())).collect();
            ocs(s, Auth::Basic(BOB), "POST", SHARES, &f).await
        }
    };
    let base = || vec![("path", "/Mail/a.zip".to_string()), ("shareType", "3".to_string())];

    // Off: refused with a reason the app shows, and capabilities say so.
    assert_eq!(fail_message(&make(base()).await, 403).await, "Public link sharing is turned off on this server");
    let c = ocs(&s, Auth::Basic(BOB), "GET", "/ocs/v2.php/cloud/capabilities", &[]).await.json();
    assert_eq!(c["ocs"]["data"]["capabilities"]["files_sharing"]["public"]["enabled"], false);
    set(&s, |v| v.dav.public_links = true).await;
    let c = ocs(&s, Auth::Basic(BOB), "GET", "/ocs/v2.php/cloud/capabilities", &[]).await.json();
    let public = &c["ocs"]["data"]["capabilities"]["files_sharing"]["public"];
    assert_eq!((public["enabled"].clone(), public["expire_date"]["enforced"].clone(), public["expire_date"]["days"].clone()), (Value::Bool(true), Value::Bool(true), Value::from(7)));

    // Without the CSRF header, a wrong password, or no DAV access at all.
    let a = send(&s, Auth::Basic(BOB), "POST", &format!("{SHARES}?format=json"), &[("content-type", "application/x-www-form-urlencoded")], b"path=/Mail/a.zip&shareType=3".to_vec()).await;
    assert!(fail_message(&a, 401).await.contains("OCS-APIRequest"));
    let wrong = send(&s, Auth::None, "POST", &format!("{SHARES}?format=json"), &[("ocs-apirequest", "true"), ("authorization", "Basic Ym9iQGV4YW1wbGUudGVzdDpub3Bl")], vec![]).await;
    assert_eq!(wrong.status, 401);
    assert_eq!(send(&s, Auth::None, "GET", &format!("{SHARES}?format=json"), &[("ocs-apirequest", "true")], vec![]).await.status, 401);

    // Only read-only links, to files that are there.
    let with = |k: &'static str, v: &str| {
        let mut f = base();
        f.retain(|(x, _)| *x != k);
        f.push((k, v.to_string()));
        f
    };
    assert_eq!(fail_message(&make(with("password", &"p".repeat(1025))).await, 400).await, "The password is too long");
    assert_eq!(fail_message(&make(with("permissions", "15")).await, 400).await, "Only read-only links can be made here");
    assert_eq!(fail_message(&make(with("publicUpload", "true")).await, 400).await, "Only read-only links can be made here");
    assert_eq!(fail_message(&make(with("shareType", "0")).await, 400).await, "Only public links (shareType 3) can be made here");
    assert_eq!(fail_message(&make(with("path", "/Mail")).await, 400).await, "Only files can be shared by link here, not folders");
    assert_eq!(fail_message(&make(with("path", "/")).await, 404).await, "Wrong path, file/folder doesn't exist");
    assert_eq!(fail_message(&make(with("path", "/Mail/nope.zip")).await, 404).await, "Wrong path, file/folder doesn't exist");
    assert_eq!(fail_message(&make(with("path", "/Mail/../../calendars/default")).await, 404).await, "Wrong path, file/folder doesn't exist");
    assert_eq!(fail_message(&make(vec![("shareType", "3".into())]).await, 404).await, "Please specify a file or folder path");
    assert_eq!(fail_message(&make(with("expireDate", &days_ahead(40))).await, 400).await, "Cannot set expiration date more than 30 days in the future");
    let past = (picacho_server::time::Utc::now() - picacho_server::time::days(2)).strftime("%Y-%m-%d").to_string();
    assert_eq!(fail_message(&make(with("expireDate", &past)).await, 400).await, "Expiration date is in the past");
    assert_eq!(fail_message(&make(with("expireDate", "next week")).await, 400).await, "Invalid date, date format must be YYYY-MM-DD");
    // permissions 17 (read + share) is still read-only; a JSON body works too.
    assert_eq!(make(with("permissions", "17")).await.status, 200);
    let j = send(&s, Auth::Basic(BOB), "POST", &format!("{SHARES}?format=json"), &[("ocs-apirequest", "true"), ("content-type", "application/json")], br#"{"path":"/Mail/a.zip","shareType":3,"permissions":1}"#.to_vec()).await;
    assert_eq!(j.status, 200, "{}", j.text());

    // v1 and XML (the defaults): HTTP 200 with the code in the document.
    let x = send(&s, Auth::Basic(BOB), "POST", "/ocs/v1.php/apps/files_sharing/api/v1/shares", &[("ocs-apirequest", "true"), ("content-type", "application/x-www-form-urlencoded")], b"path=/Mail/none.zip&shareType=3".to_vec()).await;
    assert_eq!(x.status, 200);
    assert!(x.header("content-type").starts_with("text/xml"));
    let body = x.text();
    assert!(body.contains("<status>failure</status>") && body.contains("<statuscode>404</statuscode>"), "{body}");
    let x = send(&s, Auth::Basic(BOB), "POST", "/ocs/v1.php/apps/files_sharing/api/v1/shares", &[("ocs-apirequest", "true"), ("content-type", "application/x-www-form-urlencoded")], b"path=/Mail/a.zip&shareType=3".to_vec()).await;
    let body = x.text();
    assert!(body.contains("<statuscode>100</statuscode>") && body.contains(&format!("<url>http://{}/s/", s.web)), "{body}");

    // Others' links and files are out of reach.
    let (url, v) = shared(&s, "/Mail/b.zip", b"bob's").await;
    let id = v["ocs"]["data"]["id"].as_str().unwrap().to_string();
    assert_eq!(fail_message(&ocs(&s, Auth::Basic(AMY), "GET", &format!("{SHARES}/{id}"), &[]).await, 404).await, "Wrong share ID, share doesn't exist");
    assert_eq!(ocs(&s, Auth::Basic(AMY), "DELETE", &format!("{SHARES}/{id}"), &[]).await.status, 404);
    assert_eq!(ocs(&s, Auth::Basic(AMY), "PUT", &format!("{SHARES}/{id}"), &[("label", "mine")]).await.status, 404);
    assert_eq!(ocs(&s, Auth::Basic(AMY), "GET", SHARES, &[]).await.json()["ocs"]["data"].as_array().unwrap().len(), 0);
    // Amy's "/Mail/b.zip" is in her own files, where there is none.
    assert_eq!(ocs(&s, Auth::Basic(AMY), "POST", SHARES, &[("path", "/Mail/b.zip"), ("shareType", "3")]).await.status, 404);
    assert_eq!(ocs(&s, Auth::Basic(BOB), "GET", &format!("{SHARES}/abc"), &[]).await.status, 404);
    assert_eq!(send(&s, Auth::None, "GET", &url, &[], vec![]).await.body, b"bob's");

    // Tokens: dav:read may list but not make; tokens without DAV get nothing.
    let bob = s.state.db.account_by_email(BOB).await.unwrap().unwrap().id;
    let token = |scopes: &'static str| {
        let s = &s;
        async move {
            let (secret, h, p) = picacho_server::auth::generate_token();
            s.state.db.create_token(bob, "t", &h, &p, scopes, None).await.unwrap();
            secret
        }
    };
    let read = token("dav:read").await;
    assert_eq!(fail_message(&ocs(&s, Auth::Bearer(&read), "POST", SHARES, &[("path", "/Mail/a.zip"), ("shareType", "3")]).await, 403).await, "This sign-in may only read files");
    assert_eq!(ocs(&s, Auth::Bearer(&read), "DELETE", &format!("{SHARES}/{id}"), &[]).await.status, 403);
    assert_eq!(ocs(&s, Auth::Bearer(&read), "GET", SHARES, &[]).await.status, 200);
    let caldav = token("caldav").await;
    assert_eq!(ocs(&s, Auth::Bearer(&caldav), "GET", SHARES, &[]).await.status, 403);
    let imap = token("imap").await;
    assert_eq!(ocs(&s, Auth::Bearer(&imap), "GET", SHARES, &[]).await.status, 403);
    let full = token("dav").await;
    assert_eq!(ocs(&s, Auth::Bearer(&full), "POST", SHARES, &[("path", "/Mail/a.zip"), ("shareType", "3")]).await.status, 200);

    // Tokens that aren't links.
    assert_eq!(send(&s, Auth::None, "GET", "/s/nope", &[], vec![]).await.status, 404);
    let fake = format!("/s/{}", "A".repeat(43));
    assert_eq!(send(&s, Auth::None, "GET", &fake, &[], vec![]).await.status, 404);
}

#[tokio::test]
async fn links_expire_change_and_stop() {
    let s = server(true).await;
    assert_eq!(dav(&s, BOB, "MKCOL", &format!("/dav/files/{BOB}/Mail"), &[], b"").await.status, 201);
    let (url, v) = shared(&s, "/Mail/a.zip", b"first").await;
    let id = v["ocs"]["data"]["id"].as_str().unwrap().to_string();
    // No expireDate: the default.
    assert_eq!(v["ocs"]["data"]["expiration"], format!("{} 00:00:00", days_ahead(7)));

    // Changing a link: only what is sent.
    let later = days_ahead(20);
    let c = ocs(&s, Auth::Basic(BOB), "PUT", &format!("{SHARES}/{id}"), &[("expireDate", &later)]).await;
    assert_eq!(c.status, 200, "{}", c.text());
    assert_eq!(c.json()["ocs"]["data"]["expiration"], format!("{later} 00:00:00"));
    let c = ocs(&s, Auth::Basic(BOB), "PUT", &format!("{SHARES}/{id}"), &[("label", "Quarterly\u{7} report")]).await.json();
    assert_eq!(c["ocs"]["data"]["label"], "Quarterly report");
    assert_eq!(c["ocs"]["data"]["expiration"], format!("{later} 00:00:00"));
    assert_eq!(ocs(&s, Auth::Basic(BOB), "PUT", &format!("{SHARES}/{id}"), &[("permissions", "15")]).await.status, 400);
    assert_eq!(ocs(&s, Auth::Basic(BOB), "PUT", &format!("{SHARES}/{id}"), &[("expireDate", &days_ahead(400))]).await.status, 400);
    assert_eq!(send(&s, Auth::None, "GET", &url, &[], vec![]).await.body, b"first");

    // Expired: 410, no longer listed, and pruned.
    sqlx::query("UPDATE dav_links SET expires_at = $1").bind(picacho_server::time::Utc::now().timestamp() - 1).execute(&s.state.db.pool).await.unwrap();
    let g = send(&s, Auth::None, "GET", &url, &[], vec![]).await;
    assert_eq!((g.status, g.text().as_str()), (410, "This link has expired.\n"));
    assert_eq!(ocs(&s, Auth::Basic(BOB), "GET", SHARES, &[]).await.json()["ocs"]["data"].as_array().unwrap().len(), 0);
    assert_eq!(ocs(&s, Auth::Basic(BOB), "GET", &format!("{SHARES}/{id}"), &[]).await.status, 404);
    assert_eq!(s.state.db.dav_links_prune(None).await.unwrap(), 1);

    // Turned off: every link stops; on again, they work again.
    let (url, v) = shared(&s, "/Mail/b.zip", b"second").await;
    set(&s, |v| v.dav.public_links = false).await;
    assert_eq!(send(&s, Auth::None, "GET", &url, &[], vec![]).await.status, 404);
    set(&s, |v| v.dav.public_links = true).await;
    assert_eq!(send(&s, Auth::None, "GET", &url, &[], vec![]).await.body, b"second");
    // A disabled account's links stop too.
    let bob = s.state.db.account_by_email(BOB).await.unwrap().unwrap();
    sqlx::query("UPDATE accounts SET active = 0 WHERE id = $1").bind(bob.id).execute(&s.state.db.pool).await.unwrap();
    assert_eq!(send(&s, Auth::None, "GET", &url, &[], vec![]).await.status, 404);
    sqlx::query("UPDATE accounts SET active = 1 WHERE id = $1").bind(bob.id).execute(&s.state.db.pool).await.unwrap();
    assert_eq!(send(&s, Auth::None, "GET", &url, &[], vec![]).await.status, 200);

    // Revoked.
    let id = v["ocs"]["data"]["id"].as_str().unwrap().to_string();
    let d = ocs(&s, Auth::Basic(BOB), "DELETE", &format!("{SHARES}/{id}"), &[]).await;
    assert_eq!(d.status, 200, "{}", d.text());
    assert_eq!(send(&s, Auth::None, "GET", &url, &[], vec![]).await.status, 404);
    assert_eq!(ocs(&s, Auth::Basic(BOB), "DELETE", &format!("{SHARES}/{id}"), &[]).await.status, 404);

    // Deleting the DAV principal takes its links.
    let (_, _) = shared(&s, "/Mail/c.zip", b"third").await;
    let p = s.state.db.dav_principal(BOB).await.unwrap().unwrap();
    s.state.db.delete_dav_principal(p.id).await.unwrap();
    let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM dav_links").fetch_one(&s.state.db.pool).await.unwrap();
    assert_eq!(left, 0);
}

#[tokio::test]
async fn link_settings_are_checked() {
    let s = server(true).await;
    let mut v = (*s.state.settings()).clone();
    v.dav.link_max_days = 0;
    assert!(v.validate().is_err());
    v.dav.link_max_days = 10;
    v.dav.link_default_days = 11;
    assert!(v.validate().is_err());
    v.dav.link_default_days = 10;
    assert!(v.validate().is_ok());
}

#[tokio::test]
async fn passwords_keep_links_shut() {
    let s = server(true).await;
    assert_eq!(dav(&s, BOB, "MKCOL", &format!("/dav/files/{BOB}/Mail"), &[], b"").await.status, 201);
    assert_eq!(dav(&s, BOB, "PUT", &format!("/dav/files/{BOB}/Mail/secret plans.zip"), &[], b"plans").await.status, 201);
    let made = ocs(&s, Auth::Basic(BOB), "POST", SHARES, &[("path", "/Mail/secret plans.zip"), ("shareType", "3"), ("password", "open sesame")]).await;
    assert_eq!(made.status, 200, "{}", made.text());
    let d = made.json()["ocs"]["data"].clone();
    let (url, id) = (d["url"].as_str().unwrap().to_string(), d["id"].as_str().unwrap().to_string());
    // Told it has one, never which, nor its hash.
    assert!(d["password"].is_string() && d["share_with"].is_string());
    let hash: String = sqlx::query_scalar("SELECT password_hash FROM dav_links").fetch_one(&s.state.db.pool).await.unwrap();
    assert!(hash.starts_with("$argon2"));
    assert!(!made.text().contains("sesame") && !made.text().contains("argon2"));
    let get = |headers: Vec<(&'static str, String)>| {
        let (s, url) = (&s, &url);
        async move {
            let h: Vec<(&str, &str)> = headers.iter().map(|(k, v)| (*k, v.as_str())).collect();
            send(s, Auth::None, "GET", url, &h, vec![]).await
        }
    };
    let basic = |p: &str| {
        use base64::Engine;
        format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(format!("anyone:{p}")))
    };

    // An app is asked with Basic, a browser with a page; neither learns the name.
    let a = get(vec![]).await;
    assert_eq!((a.status, a.header("www-authenticate").starts_with("Basic ")), (401, true));
    assert!(!a.text().contains("plans"));
    let b = get(vec![("accept", "text/html,*/*".into())]).await;
    assert_eq!((b.status, b.header("content-type")), (403, "text/html; charset=utf-8"));
    assert!(b.text().contains("type=\"password\"") && !b.text().contains("plans") && !b.headers.contains_key("www-authenticate"));
    assert!(b.header("content-security-policy").contains("form-action 'self'"));
    assert_eq!(send(&s, Auth::None, "HEAD", &url, &[], vec![]).await.status, 401);
    assert_eq!(send(&s, Auth::None, "GET", &format!("{url}/download"), &[("range", "bytes=0-1")], vec![]).await.status, 401);
    // The owner's own password isn't the link's.
    assert_eq!(get(vec![("authorization", basic(PW))]).await.status, 401);
    let g = get(vec![("authorization", basic("open sesame"))]).await;
    assert_eq!((g.status, g.body.as_slice()), (200, b"plans".as_slice()));

    // The form: back to the same address with a cookie of that link's.
    let browser = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).build().unwrap();
    let form = |p: &str| browser.post(&url).header("accept", "text/html").header("content-type", "application/x-www-form-urlencoded").body(format!("password={}", p.replace(' ', "+"))).send();
    let wrong = form("open").await.unwrap();
    assert_eq!(wrong.status(), 403);
    assert!(!wrong.headers().contains_key("set-cookie") && wrong.text().await.unwrap().contains("Wrong password."));
    let right = form("open sesame").await.unwrap();
    assert_eq!(right.status(), 303);
    let to = right.headers()["location"].to_str().unwrap().to_string();
    assert!(url.ends_with(&to) && to.starts_with("/s/"), "{to}");
    let cookie = right.headers()["set-cookie"].to_str().unwrap().to_string();
    assert!(cookie.contains(&format!("Path={to};")) && cookie.contains("HttpOnly") && cookie.contains("SameSite=Lax"), "{cookie}");
    let cookie = cookie.split(';').next().unwrap().to_string();
    assert_eq!(get(vec![("cookie", cookie.clone())]).await.body, b"plans");

    // Another password ends it; none opens the link; POST is only for passwords.
    let put = |p: &'static str| {
        let (s, id) = (&s, &id);
        async move { assert_eq!(ocs(s, Auth::Basic(BOB), "PUT", &format!("{SHARES}/{id}"), &[("password", p)]).await.status, 200) }
    };
    put("changed").await;
    assert_eq!(get(vec![("cookie", cookie.clone())]).await.status, 401);
    assert_eq!(get(vec![("authorization", basic("open sesame"))]).await.status, 401);
    assert_eq!(get(vec![("authorization", basic("changed"))]).await.status, 200);
    // Changing something else leaves it.
    assert_eq!(ocs(&s, Auth::Basic(BOB), "PUT", &format!("{SHARES}/{id}"), &[("label", "x")]).await.status, 200);
    assert_eq!(get(vec![]).await.status, 401);
    put("").await;
    assert_eq!(get(vec![]).await.status, 200);
    assert_eq!(send(&s, Auth::None, "POST", &url, &[("content-type", "application/x-www-form-urlencoded")], b"password=x".to_vec()).await.status, 405);

    // Guesses are counted as failed sign-ins are, right ones between them or not.
    put("last").await;
    set(&s, |v| {
        v.security.max_auth_failures = 4;
        v.security.allowlist.clear();
    })
    .await;
    s.state.limiter.success("127.0.0.1".parse().unwrap());
    for _ in 0..3 {
        assert_eq!(get(vec![("authorization", basic("guess"))]).await.status, 401);
        assert_eq!(get(vec![("authorization", basic("last"))]).await.status, 200);
    }
    assert_eq!(get(vec![("authorization", basic("guess"))]).await.status, 401);
    assert_eq!(get(vec![("authorization", basic("last"))]).await.status, 429);
}

#[tokio::test]
async fn folder_links_show_the_folder_and_nothing_else() {
    let s = server(true).await;
    let root = format!("/dav/files/{BOB}");
    for f in ["Trip", "Trip/Day 1", "Trip/Day 1/deep", "Trips"] {
        assert_eq!(dav(&s, BOB, "MKCOL", &format!("{root}/{}", f.replace(' ', "%20")), &[], b"").await.status, 201, "{f}");
    }
    for (f, data) in [("private.txt", "private"), ("Trips/other.txt", "other"), ("Trip/%3Cb%3E%26.txt", "odd"), ("Trip/Day%201/a.txt", "aaaa"), ("Trip/Day%201/deep/b.txt", "bb")] {
        assert_eq!(dav(&s, BOB, "PUT", &format!("{root}/{f}"), &[("content-type", "text/plain")], data.as_bytes()).await.status, 201, "{f}");
    }
    let make = || ocs(&s, Auth::Basic(BOB), "POST", SHARES, &[("path", "/Trip"), ("shareType", "3")]);
    // Off unless turned on.
    assert_eq!(fail_message(&make().await, 400).await, "Only files can be shared by link here, not folders");
    set(&s, |v| v.dav.public_folder_links = true).await;
    let a = make().await;
    assert_eq!(a.status, 200, "{}", a.text());
    let d = a.json()["ocs"]["data"].clone();
    assert_eq!((&d["item_type"], &d["mimetype"], &d["path"]), (&Value::from("folder"), &Value::from("httpd/unix-directory"), &Value::from("/Trip")));
    let url = d["url"].as_str().unwrap().to_string();
    let get = |more: &str| {
        let (s, u) = (&s, format!("{url}{more}"));
        async move { send(s, Auth::None, "GET", &u, &[], vec![]).await }
    };
    assert_eq!(fail_message(&ocs(&s, Auth::Basic(BOB), "POST", SHARES, &[("path", "/"), ("shareType", "3")]).await, 404).await, "Wrong path, file/folder doesn't exist");
    // Listed by its path.
    let l = ocs(&s, Auth::Basic(BOB), "GET", &format!("{SHARES}?path=/Trip"), &[]).await.json();
    assert_eq!(l["ocs"]["data"].as_array().unwrap().len(), 1);

    let page = get("").await;
    let text = page.text();
    assert_eq!((page.status, page.header("content-type")), (200, "text/html; charset=utf-8"));
    assert!(page.header("content-security-policy").starts_with("default-src 'none'"));
    assert_eq!((page.header("cache-control"), page.header("x-robots-tag")), ("no-store", "noindex, nofollow"));
    assert!(text.contains("Day 1/") && text.contains("&lt;b&gt;&amp;.txt") && !text.contains("<b>&"), "{text}");
    assert!(!text.contains("private") && !text.contains("other") && !text.contains("deep") && !text.contains(">Up<"), "{text}");
    let sub = get("?path=/Day+1").await.text();
    assert!(sub.contains("a.txt") && sub.contains("deep/") && sub.contains(">Up<"), "{sub}");
    let f = get("/download?path=/Day+1&files=a.txt").await;
    assert_eq!((f.status, f.body.as_slice()), (200, b"aaaa".as_slice()));
    assert!(f.header("content-disposition").starts_with("attachment; filename=\"a.txt\""));
    assert_eq!(get("/download?files=%3Cb%3E%26.txt").await.body, b"odd");

    // No way out.
    for out in [
        "?path=/..", "?path=..", "?path=/../Trips", "?path=/Day+1/../..", "?path=/nope", "?path=s", "/download?path=/..", "/download?path=/../Trips&files=other.txt",
        "/download?files=../private.txt", "/download?files=..", "/download?files=Day+1/a.txt", "/download?path=%2F%2e%2e%2f&files=private.txt", "?path=/Day+1/a.txt",
    ] {
        let r = get(out).await;
        assert_eq!(r.status, 404, "{out}: {}", r.text());
    }

    // Zips: all of it, or a folder in it.
    let names = |a: &Answer| {
        assert_eq!((a.status, a.header("content-type")), (200, "application/zip"));
        let mut z = zip::ZipArchive::new(std::io::Cursor::new(a.body.clone())).unwrap();
        (0..z.len())
            .map(|i| {
                let mut f = z.by_index(i).unwrap();
                let mut text = String::new();
                std::io::Read::read_to_string(&mut f, &mut text).unwrap();
                (f.name().unwrap().to_string(), text)
            })
            .collect::<std::collections::BTreeMap<_, _>>()
    };
    let z = get("/download").await;
    assert!(z.header("content-disposition").contains("Trip.zip"));
    let all = names(&z);
    assert_eq!(all.keys().collect::<Vec<_>>(), ["<b>&.txt", "Day 1/", "Day 1/a.txt", "Day 1/deep/", "Day 1/deep/b.txt"]);
    assert_eq!((all["Day 1/a.txt"].as_str(), all["Day 1/deep/b.txt"].as_str()), ("aaaa", "bb"));
    assert_eq!(names(&get("/download?files=Day+1").await).keys().collect::<Vec<_>>(), ["a.txt", "deep/", "deep/b.txt"]);
    // Too large: said before anything is sent.
    sqlx::query("UPDATE dav_nodes SET size = 5000000000 WHERE path = 'files/Trip/Day 1/a.txt'").execute(&s.state.db.pool).await.unwrap();
    assert_eq!(get("/download").await.status, 413);
    sqlx::query("UPDATE dav_nodes SET size = 4 WHERE path = 'files/Trip/Day 1/a.txt'").execute(&s.state.db.pool).await.unwrap();

    // It follows the folder, stops with the setting, and goes with the folder.
    let to = format!("{root}/Moved");
    assert_eq!(dav(&s, BOB, "MOVE", &format!("{root}/Trip"), &[("destination", &to)], b"").await.status, 201);
    assert_eq!(get("/download?path=/Day+1&files=a.txt").await.body, b"aaaa");
    set(&s, |v| v.dav.public_folder_links = false).await;
    assert_eq!((get("").await.status, get("/download").await.status), (404, 404));
    set(&s, |v| v.dav.public_folder_links = true).await;
    assert_eq!(s.state.db.dav_links_prune(None).await.unwrap(), 0);
    // A password holds for all of it.
    let id = d["id"].as_str().unwrap();
    assert_eq!(ocs(&s, Auth::Basic(BOB), "PUT", &format!("{SHARES}/{id}"), &[("password", "pw")]).await.status, 200);
    for more in ["", "?path=/Day+1", "/download", "/download?path=/Day+1&files=a.txt", "?path=/nope"] {
        assert_eq!(get(more).await.status, 401, "{more}");
    }
    assert_eq!(dav(&s, BOB, "DELETE", &to, &[], b"").await.status, 204);
    assert_eq!(get("").await.status, 404);
    let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM dav_links").fetch_one(&s.state.db.pool).await.unwrap();
    assert_eq!(left, 0);
}

/// `dav.public_links_kept`: the address of a link made earlier, for those
/// who may share, and not from the database alone.
#[tokio::test]
async fn kept_links_can_be_shown_again() {
    let s = server_with(true, true).await;
    assert_eq!(dav(&s, BOB, "MKCOL", &format!("/dav/files/{BOB}/Mail"), &[], b"").await.status, 201);
    let bob = s.state.db.account_by_email(BOB).await.unwrap().unwrap().id;
    let url_of = async |auth: Auth<'_>, id: &str| {
        let one = ocs(&s, auth, "GET", &format!("{SHARES}/{id}"), &[]).await.json()["ocs"]["data"][0].clone();
        assert_eq!(one["id"], id);
        assert_eq!(one["url"].is_null(), one["token"].is_null());
        one["url"].as_str().map(String::from)
    };
    let id_of = |v: &Value| v["ocs"]["data"]["id"].as_str().unwrap().to_string();
    let sealed = async || sqlx::query_scalar::<_, String>("SELECT token_sealed FROM dav_links ORDER BY id").fetch_all(&s.state.db.pool).await.unwrap();

    // Off, nothing is kept, and turning it on doesn't bring it back.
    let (_, old) = shared(&s, "/Mail/old.zip", b"old").await;
    assert_eq!(sealed().await, [""]);
    set(&s, |v| v.dav.public_links_kept = true).await;
    assert_eq!(url_of(Auth::Basic(BOB), &id_of(&old)).await, None);

    let (url, v) = shared(&s, "/Mail/a.zip", b"first").await;
    let (id, token) = (id_of(&v), url.rsplit('/').next().unwrap().to_string());
    assert_eq!(url_of(Auth::Basic(BOB), &id).await.as_ref(), Some(&url));
    let list = ocs(&s, Auth::Basic(BOB), "GET", SHARES, &[]).await.json();
    assert_eq!((&list["ocs"]["data"][0]["url"], &list["ocs"]["data"][1]["url"]), (&Value::Null, &Value::from(url.as_str())));
    assert_eq!(ocs(&s, Auth::Basic(BOB), "PUT", &format!("{SHARES}/{id}"), &[("label", "x")]).await.json()["ocs"]["data"]["url"], url.as_str());
    assert_eq!(send(&s, Auth::None, "GET", &url, &[], vec![]).await.body, b"first");
    // Someone else's link, and a sign-in that only reads: passing a link on is sharing.
    assert_eq!(ocs(&s, Auth::Basic(AMY), "GET", &format!("{SHARES}/{id}"), &[]).await.status, 404);
    let (reads, hash, prefix) = picacho_server::auth::generate_token();
    s.state.db.create_token(bob, "t", &hash, &prefix, "dav:read", None).await.unwrap();
    assert_eq!(url_of(Auth::Bearer(&reads), &id).await, None);

    // The database holds neither the token nor what opens it.
    let kept = sealed().await[1].clone();
    assert!(!kept.is_empty() && !kept.contains(&token) && !kept.contains(&hex::encode(&token)));
    let key = std::fs::read_to_string(s._dir.path().join("storage.key")).unwrap();
    let settings: Vec<String> = sqlx::query_scalar("SELECT value FROM settings").fetch_all(&s.state.db.pool).await.unwrap();
    assert!(!settings.iter().any(|v| v.contains(key.trim())));
    // Put in another's row, it isn't opened for them.
    assert_eq!(dav(&s, AMY, "PUT", &format!("/dav/files/{AMY}/b.zip"), &[], b"hers").await.status, 201);
    let hers = ocs(&s, Auth::Basic(AMY), "POST", SHARES, &[("path", "/b.zip"), ("shareType", "3")]).await.json();
    sqlx::query("UPDATE dav_links SET token_sealed = $1 WHERE id = $2").bind(&kept).bind(id_of(&hers).parse::<i64>().unwrap()).execute(&s.state.db.pool).await.unwrap();
    assert_eq!(url_of(Auth::Basic(AMY), &id_of(&hers)).await, None);

    // Off again: not shown, and forgotten, while the links go on working.
    set(&s, |v| v.dav.public_links_kept = false).await;
    assert_eq!(url_of(Auth::Basic(BOB), &id).await, None);
    picacho_server::dav::links::prune(&s.state).await;
    assert_eq!(sealed().await, ["", "", ""]);
    assert_eq!(send(&s, Auth::None, "GET", &url, &[], vec![]).await.body, b"first");
}

/// Without storage encryption there's no key outside the database.
#[tokio::test]
async fn links_arent_kept_without_a_key() {
    let s = server(true).await;
    set(&s, |v| v.dav.public_links_kept = true).await;
    assert_eq!(dav(&s, BOB, "MKCOL", &format!("/dav/files/{BOB}/Mail"), &[], b"").await.status, 201);
    shared(&s, "/Mail/a.zip", b"first").await;
    let kept: String = sqlx::query_scalar("SELECT token_sealed FROM dav_links").fetch_one(&s.state.db.pool).await.unwrap();
    assert_eq!(kept, "");
    assert!(ocs(&s, Auth::Basic(BOB), "GET", SHARES, &[]).await.json()["ocs"]["data"][0]["url"].is_null());
}

/// A database from before links had passwords, and tokens that are kept.
#[tokio::test]
async fn old_links_keep_working() {
    let s = server(true).await;
    assert_eq!(dav(&s, BOB, "MKCOL", &format!("/dav/files/{BOB}/Mail"), &[], b"").await.status, 201);
    let (url, _) = shared(&s, "/Mail/a.zip", b"old").await;
    for column in ["password_hash", "token_sealed"] {
        sqlx::query(sqlx::AssertSqlSafe(format!("ALTER TABLE dav_links DROP COLUMN {column}"))).execute(&s.state.db.pool).await.unwrap();
    }
    assert_eq!(send(&s, Auth::None, "GET", &url, &[], vec![]).await.status, 500);
    picacho_server::dbx::migrate(&s.state.db, false).await.unwrap();
    assert_eq!(send(&s, Auth::None, "GET", &url, &[], vec![]).await.body, b"old");
}
