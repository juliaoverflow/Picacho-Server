//! Folders shared with other people here (`dav.file_sharing`), over WebDAV
//! (RFC 3744 ACLs, src/dav/file_share.rs) and JMAP FileNode (shareWith,
//! draft-ietf-jmap-filenode-22 §6, src/jmap/filenode_share.rs): what a
//! sharee reaches, and above all what they don't.
use picacho_server::config::Config;
use picacho_server::state::{AppState, State};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::net::SocketAddr;

const PW: &str = "Correct-Horse-9";
const BOB: &str = "bob@example.test";
const AMY: &str = "amy@example.test";
const CAL: &str = "cal@example.test";
const FILENODE: &str = "urn:ietf:params:jmap:filenode";

struct Srv {
    state: State,
    web: SocketAddr,
    http: reqwest::Client,
    _dir: tempfile::TempDir,
}

async fn server(file_sharing: bool) -> Srv {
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
    let state = AppState::new(cfg).await.unwrap();
    let mut s = (*state.settings()).clone();
    s.server.setup_complete = true;
    s.server.primary_domain = Some("example.test".into());
    s.security.verify_inbound = false;
    s.security.require_tls_for_auth = false;
    s.dav.file_sharing = file_sharing;
    state.save_settings(s).await.unwrap();
    let d = state.db.create_domain("example.test", "local", "").await.unwrap();
    let hash = picacho_server::auth::hash_password(PW).unwrap();
    for (email, name) in [(BOB, "Bob"), (AMY, "Amy"), (CAL, "Cal")] {
        state.db.create_account(email, d, &hash, name, "user", 0).await.unwrap();
    }
    let web = picacho_server::web::serve(state.clone(), "127.0.0.1:0".parse().unwrap()).await.unwrap();
    let s = Srv { state, web, http: reqwest::Client::new(), _dir: dir };
    // Their homes are made on first use.
    for u in [BOB, AMY, CAL] {
        assert_eq!(dav(&s, u, "PROPFIND", &format!("/dav/files/{u}/"), &[("depth", "0")], "").await.0, 207);
    }
    s
}

async fn dav(s: &Srv, user: &str, method: &str, path: &str, headers: &[(&str, &str)], body: &str) -> (u16, String) {
    let mut r = s.http.request(method.parse().unwrap(), format!("http://{}{path}", s.web)).basic_auth(user, Some(PW)).body(body.to_string());
    for (k, v) in headers {
        r = r.header(*k, *v);
    }
    let r = r.send().await.unwrap();
    (r.status().as_u16(), r.text().await.unwrap())
}

/// A path in Bob's files.
fn at(path: &str) -> String {
    format!("/dav/files/{BOB}/{path}")
}

async fn id_of(s: &Srv, email: &str) -> i64 {
    s.state.db.account_by_email(email).await.unwrap().unwrap().id
}

/// Bob's tree: `top/shared/in/deep.txt`, `top/shared/a.txt`, `top/secret.txt`, `private/p.txt`.
async fn fill(s: &Srv) {
    for d in ["top", "top/shared", "top/shared/in", "private"] {
        assert_eq!(dav(s, BOB, "MKCOL", &at(d), &[], "").await.0, 201);
    }
    for f in ["top/shared/a.txt", "top/shared/in/deep.txt", "top/secret.txt", "private/p.txt"] {
        assert_eq!(dav(s, BOB, "PUT", &at(f), &[("content-type", "text/plain")], &format!("text of {f}")).await.0, 201);
    }
}

fn acl(grants: &[(&str, &[&str])]) -> String {
    let aces: String = grants
        .iter()
        .map(|(who, privs)| {
            let p: String = privs.iter().map(|p| format!("<D:privilege><D:{p}/></D:privilege>")).collect();
            format!("<D:ace><D:principal><D:href>/dav/principals/{who}/</D:href></D:principal><D:grant>{p}</D:grant></D:ace>")
        })
        .collect();
    format!("<D:acl xmlns:D=\"DAV:\">{aces}</D:acl>")
}

async fn share(s: &Srv, path: &str, grants: &[(&str, &[&str])]) {
    assert_eq!(dav(s, BOB, "ACL", &at(path), &[], &acl(grants)).await.0, 200);
}

struct Client<'a> {
    s: &'a Srv,
    user: &'a str,
}

impl Client<'_> {
    async fn session(&self) -> Value {
        self.s.http.get(format!("http://{}/.well-known/jmap", self.s.web)).basic_auth(self.user, Some(PW)).send().await.unwrap().json().await.unwrap()
    }

    async fn calls(&self, calls: Value) -> Vec<Value> {
        let body = json!({"using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:principals", FILENODE], "methodCalls": calls});
        let r = self.s.http.post(format!("http://{}/jmap/api", self.s.web)).basic_auth(self.user, Some(PW)).json(&body).send().await.unwrap();
        r.json::<Value>().await.unwrap()["methodResponses"].as_array().unwrap().clone()
    }

    async fn call(&self, account: &str, name: &str, mut args: Value) -> Value {
        args["accountId"] = json!(account);
        self.calls(json!([[name, args, "0"]])).await[0][1].clone()
    }

    async fn tree(&self, account: &str) -> BTreeMap<String, Value> {
        let v = self.call(account, "FileNode/get", json!({"ids": null})).await;
        let list = v["list"].as_array().unwrap_or_else(|| panic!("{v}"));
        list.iter()
            .map(|n| {
                let (mut path, mut at) = (n["name"].as_str().unwrap().to_string(), &n["parentId"]);
                while let Some(p) = list.iter().find(|x| x["id"] == *at) {
                    path = format!("{}/{path}", p["name"].as_str().unwrap());
                    at = &p["parentId"];
                }
                assert!(at.is_null(), "every parent is in sight");
                (path, n.clone())
            })
            .collect()
    }

    async fn upload(&self, account: &str, data: &'static [u8]) -> (u16, Value) {
        let r = self.s.http.post(format!("http://{}/jmap/upload/{account}/", self.s.web)).basic_auth(self.user, Some(PW)).body(data).send().await.unwrap();
        (r.status().as_u16(), r.json::<Value>().await.unwrap()["blobId"].clone())
    }

    async fn download(&self, account: &str, blob: &Value) -> (u16, String) {
        let r = self.s.http.get(format!("http://{}/jmap/download/{account}/{}/x", self.s.web, blob.as_str().unwrap())).basic_auth(self.user, Some(PW)).send().await.unwrap();
        (r.status().as_u16(), r.text().await.unwrap())
    }
}

fn sorted(v: &Value) -> Vec<String> {
    let mut v: Vec<String> = v.as_array().unwrap_or_else(|| panic!("{v}")).iter().map(|x| x.as_str().unwrap().to_string()).collect();
    v.sort();
    v
}

const READ: &[&str] = &["read"];
const WRITE: &[&str] = &["read", "write"];

#[tokio::test]
async fn off_nothing_is_shared() {
    let s = server(false).await;
    fill(&s).await;
    assert_eq!(dav(&s, BOB, "ACL", &at("top/shared"), &[], &acl(&[(AMY, READ)])).await.0, 403);
    let bob = Client { s: &s, user: BOB };
    let b = format!("a{}", id_of(&s, BOB).await);
    let t = bob.tree(&b).await;
    assert_eq!((&t["top"]["myRights"]["mayShare"], &t["top"]["shareWith"]), (&json!(false), &Value::Null));
    let amy = id_of(&s, AMY).await;
    let v = bob.call(&b, "FileNode/set", json!({"update": {t["top"]["id"].as_str().unwrap(): {"shareWith": {format!("P{amy}"): {"mayRead": true}}}}})).await;
    assert_eq!(v["notUpdated"][t["top"]["id"].as_str().unwrap()]["type"], "forbidden", "{v}");

    // Shared while on, out of reach once off, and there again after.
    let set = |on: bool| {
        let mut v = (*s.state.settings()).clone();
        v.dav.file_sharing = on;
        s.state.save_settings(v)
    };
    set(true).await.unwrap();
    share(&s, "top/shared", &[(AMY, READ)]).await;
    assert_eq!(dav(&s, AMY, "GET", &at("top/shared/a.txt"), &[], "").await.0, 200);
    set(false).await.unwrap();
    assert_eq!(dav(&s, AMY, "GET", &at("top/shared/a.txt"), &[], "").await.0, 403);
    assert_eq!(dav(&s, AMY, "PROPFIND", &at(""), &[("depth", "1")], "").await.0, 403);
    assert!(Client { s: &s, user: AMY }.session().await["accounts"].get(&b).is_none());
    set(true).await.unwrap();
    assert_eq!(dav(&s, AMY, "GET", &at("top/shared/a.txt"), &[], "").await.0, 200);
    // Nor what a zero-access account shared before it was one.
    sqlx::query("INSERT INTO za_accounts (account_id, version, public_key, mode, updated) VALUES ($1, 1, '', 'open', 0)").bind(id_of(&s, BOB).await).execute(&s.state.db.pool).await.unwrap();
    assert_eq!(dav(&s, AMY, "GET", &at("top/shared/a.txt"), &[], "").await.0, 403);
    assert!(Client { s: &s, user: AMY }.session().await["accounts"].get(&b).is_none());
    sqlx::query("DELETE FROM za_accounts").execute(&s.state.db.pool).await.unwrap();
    assert_eq!(dav(&s, AMY, "GET", &at("top/shared/a.txt"), &[], "").await.0, 200);
    // An account turned off shares nothing.
    sqlx::query("UPDATE accounts SET active = 0 WHERE email = $1").bind(BOB).execute(&s.state.db.pool).await.unwrap();
    assert_eq!(dav(&s, AMY, "GET", &at("top/shared/a.txt"), &[], "").await.0, 403);
}

#[tokio::test]
async fn webdav_readers_read_the_folder_only() {
    let s = server(true).await;
    fill(&s).await;
    share(&s, "top/shared", &[(AMY, READ)]).await;
    for (path, status) in [("top/shared/a.txt", 200), ("top/shared/in/deep.txt", 200), ("top/shared/", 200), ("top/shared/none", 404), ("top/secret.txt", 403), ("top/", 403), ("private/p.txt", 403), ("private/none", 403), ("", 403)] {
        assert_eq!(dav(&s, AMY, "GET", &at(path), &[], "").await.0, status, "{path}");
        assert_eq!(dav(&s, CAL, "GET", &at(path), &[], "").await.0, 403, "{path}");
    }
    // The way there shows names only, and only of what leads there.
    let (status, home) = dav(&s, AMY, "PROPFIND", "/dav/files/", &[("depth", "1")], "").await;
    assert!(status == 207 && home.contains(&format!("<D:href>{}</D:href>", at(""))), "{home}");
    assert!(!dav(&s, CAL, "PROPFIND", "/dav/files/", &[("depth", "1")], "").await.1.contains(BOB));
    let (status, top) = dav(&s, AMY, "PROPFIND", &at(""), &[("depth", "1")], "").await;
    assert!(status == 207 && top.contains(&at("top/")) && !top.contains("private"), "{top}");
    assert!(!top.contains("getlastmodified") && !top.contains("quota"), "{top}");
    let (_, top) = dav(&s, AMY, "PROPFIND", &at("top/"), &[("depth", "1")], "").await;
    assert!(top.contains(&at("top/shared/")) && !top.contains("secret"), "{top}");
    assert_eq!(top.matches("getlastmodified").count(), 2, "of the shared folder: {top}");
    assert_eq!(dav(&s, AMY, "PROPFIND", &at("top/"), &[("depth", "infinity")], "").await.0, 403);
    let (status, all) = dav(&s, AMY, "PROPFIND", &at("top/shared/"), &[("depth", "infinity")], "").await;
    assert!(status == 207 && all.contains("deep.txt"), "{all}");

    // Nothing is written, by any method.
    let to = at("top/shared/new");
    let own = format!("/dav/files/{AMY}/x");
    for (method, path, headers) in [
        ("PUT", "top/shared/a.txt", vec![]),
        ("PUT", "top/shared/new", vec![]),
        ("DELETE", "top/shared/a.txt", vec![]),
        ("MKCOL", "top/shared/new", vec![]),
        ("PROPPATCH", "top/shared/a.txt", vec![]),
        ("LOCK", "top/shared/a.txt", vec![]),
        ("UNLOCK", "top/shared/a.txt", vec![]),
        ("ACL", "top/shared", vec![]),
        ("BIND", "top/shared", vec![]),
        ("UNBIND", "top/shared", vec![]),
        ("REBIND", "top/shared", vec![]),
        ("POST", "top/shared/;add-member", vec![]),
        ("COPY", "top/shared/a.txt", vec![("destination", to.as_str())]),
        ("MOVE", "top/shared/a.txt", vec![("destination", to.as_str())]),
        ("MOVE", "top/shared/a.txt", vec![("destination", own.as_str())]),
        ("COPY", "private/p.txt", vec![("destination", own.as_str())]),
        ("COPY", "top", vec![("destination", own.as_str())]),
        ("REPORT", "top", vec![]),
    ] {
        let r = dav(&s, AMY, method, &at(path), &headers, "x").await;
        assert_eq!(r.0, 403, "{method} {path}: {}", r.1);
    }
    // From one's own files into another's, or by naming another's.
    assert_eq!(dav(&s, AMY, "PUT", &own, &[], "mine").await.0, 201);
    assert_eq!(dav(&s, AMY, "MOVE", &own, &[("destination", &to)], "").await.0, 403);
    assert_eq!(dav(&s, BOB, "GET", &at("top/shared/a.txt"), &[], "").await, (200, "text of top/shared/a.txt".into()));

    // Reports can't name what isn't shared.
    let sync = "<D:sync-collection xmlns:D=\"DAV:\"><D:sync-token/><D:sync-level>1</D:sync-level><D:prop><D:getetag/></D:prop></D:sync-collection>";
    let (status, body) = dav(&s, AMY, "REPORT", &at("top/shared/"), &[], sync).await;
    assert!(status == 207 && body.contains("a.txt"), "{body}");
    let ics = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VEVENT\r\nUID:u1\r\nDTSTAMP:20260101T000000Z\r\nDTSTART:20260101T000000Z\r\nSUMMARY:Private matter\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
    let event = format!("/dav/calendars/{BOB}/default/e.ics");
    assert_eq!(dav(&s, BOB, "PUT", &event, &[("content-type", "text/calendar")], ics).await.0, 201);
    let multiget = format!("<C:calendar-multiget xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:prop><D:getetag/><C:calendar-data/></D:prop><D:href>{event}</D:href><D:href>{}</D:href></C:calendar-multiget>", at("top/secret.txt"));
    let (_, body) = dav(&s, AMY, "REPORT", &at("top/shared/"), &[], &multiget).await;
    assert!(!body.contains("Private matter") && !body.contains("getetag>\""), "{body}");
    assert_eq!(body.matches("404 Not Found").count(), 2, "{body}");
    // The same through a shared calendar: another of the owner's stays shut.
    assert_eq!(dav(&s, BOB, "MKCALENDAR", &format!("/dav/calendars/{BOB}/open/"), &[], "").await.0, 201);
    assert_eq!(dav(&s, BOB, "ACL", &format!("/dav/calendars/{BOB}/open/"), &[], &acl(&[(AMY, READ)])).await.0, 200);
    let (_, body) = dav(&s, AMY, "REPORT", &format!("/dav/calendars/{BOB}/open/"), &[], &multiget).await;
    assert!(!body.contains("Private matter"), "{body}");
    assert!(dav(&s, BOB, "REPORT", &format!("/dav/calendars/{BOB}/default/"), &[], &multiget).await.1.contains("Private matter"));

    // Where else a shared file is bound isn't told.
    let bind = format!("<D:bind xmlns:D=\"DAV:\"><D:segment>alias.txt</D:segment><D:href>{}</D:href></D:bind>", at("top/shared/a.txt"));
    assert_eq!(dav(&s, BOB, "BIND", &at("private/"), &[], &bind).await.0, 201);
    let parents = "<D:propfind xmlns:D=\"DAV:\"><D:prop><D:parent-set/></D:prop></D:propfind>";
    let (_, body) = dav(&s, AMY, "PROPFIND", &at("top/shared/a.txt"), &[("depth", "0")], parents).await;
    assert!(body.contains("a.txt") && !body.contains("private"), "{body}");

    // Only folders are shared, not the whole of someone's files.
    assert_eq!(dav(&s, BOB, "ACL", &at(""), &[], &acl(&[(AMY, READ)])).await.0, 403);
    assert_eq!(dav(&s, BOB, "ACL", &at("private/p.txt"), &[], &acl(&[(AMY, READ)])).await.0, 403);
}

#[tokio::test]
async fn webdav_writers_write_in_the_folder_only() {
    let s = server(true).await;
    fill(&s).await;
    share(&s, "top/shared", &[(AMY, WRITE)]).await;
    let used = || async { (s.state.db.dav_principal(BOB).await.unwrap().unwrap().used_bytes, s.state.db.dav_principal(AMY).await.unwrap().unwrap().used_bytes) };
    let before = used().await.0;
    assert_eq!(dav(&s, AMY, "PUT", &at("top/shared/new.txt"), &[], "12345").await.0, 201);
    assert_eq!(used().await, (before + 5, 0), "the owner's space");
    assert_eq!(dav(&s, AMY, "MKCOL", &at("top/shared/dir"), &[], "").await.0, 201);
    assert_eq!(dav(&s, AMY, "MOVE", &at("top/shared/new.txt"), &[("destination", &at("top/shared/dir/new.txt"))], "").await.0, 201);
    assert_eq!(dav(&s, AMY, "COPY", &at("top/shared/dir"), &[("destination", &at("top/shared/dir2"))], "").await.0, 201);
    assert_eq!(dav(&s, AMY, "DELETE", &at("top/shared/dir"), &[], "").await.0, 204);
    assert_eq!(dav(&s, BOB, "GET", &at("top/shared/dir2/new.txt"), &[], "").await, (200, "12345".into()));
    // Out of it, onto it, or in from beside it.
    for (method, path, to) in [
        ("MOVE", "top/shared/a.txt", Some("top/a.txt")),
        ("COPY", "top/shared/a.txt", Some("private/p.txt")),
        ("COPY", "private/p.txt", Some("top/shared/p.txt")),
        ("MOVE", "top/secret.txt", Some("top/shared/s.txt")),
        ("MOVE", "top/shared", Some("top/renamed")),
        ("MOVE", "top/shared/dir2", Some("top/shared")),
        ("COPY", "top/shared/a.txt", Some("top/shared/../secret.txt")),
        ("PUT", "top/new", None),
        ("MKCOL", "top/new", None),
        ("PROPPATCH", "top/shared", None),
        ("LOCK", "top/shared", None),
        ("ACL", "top/shared/dir2", None),
    ] {
        let to = to.map(at);
        let h: Vec<(&str, &str)> = to.iter().map(|t| ("destination", t.as_str())).collect();
        let r = dav(&s, AMY, method, &at(path), &h, "x").await.0;
        assert!(matches!(r, 403 | 502), "{method} {path} {to:?}: {r}");
    }
    // A file bound from where one only reads can't be made writable.
    share(&s, "private", &[(AMY, READ)]).await;
    let bind = format!("<D:bind xmlns:D=\"DAV:\"><D:segment>b.txt</D:segment><D:href>{}</D:href></D:bind>", at("private/p.txt"));
    assert_eq!(dav(&s, AMY, "BIND", &at("top/shared/"), &[], &bind).await.0, 403);
    assert_eq!(dav(&s, AMY, "COPY", &at("private/p.txt"), &[("destination", &at("top/shared/p.txt"))], "").await.0, 201);
    // Locks hold for both.
    let lock = "<D:lockinfo xmlns:D=\"DAV:\"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockinfo>";
    assert_eq!(dav(&s, AMY, "LOCK", &at("top/shared/a.txt"), &[], lock).await.0, 200);
    assert_eq!(dav(&s, BOB, "PUT", &at("top/shared/a.txt"), &[], "x").await.0, 423);
    sqlx::query("DELETE FROM dav_locks").execute(&s.state.db.pool).await.unwrap();
    // Bob's quota stops Amy.
    let mut p = s.state.db.dav_principal(BOB).await.unwrap().unwrap();
    p.quota_bytes = p.used_bytes + 3;
    s.state.db.update_dav_principal(&p).await.unwrap();
    assert_eq!(dav(&s, AMY, "PUT", &at("top/shared/big"), &[], "1234").await.0, 507);

    // The owner reads who it's shared with, also from above; a rename keeps it.
    let prop = "<D:propfind xmlns:D=\"DAV:\"><D:prop><D:acl/><D:inherited-acl-set/></D:prop></D:propfind>";
    let (_, body) = dav(&s, BOB, "PROPFIND", &at("top/shared/in/deep.txt"), &[("depth", "0")], prop).await;
    assert!(body.contains(&format!("/dav/principals/{AMY}/")) && body.contains(&format!("<D:inherited><D:href>{}</D:href></D:inherited>", at("top/shared/"))), "{body}");
    assert!(!dav(&s, AMY, "PROPFIND", &at("top/shared/in/deep.txt"), &[("depth", "0")], prop).await.1.contains("principals"));
    assert_eq!(dav(&s, BOB, "MOVE", &at("top/shared"), &[("destination", &at("moved"))], "").await.0, 201);
    assert_eq!(dav(&s, AMY, "GET", &at("moved/in/deep.txt"), &[], "").await.0, 200);
    assert_eq!(dav(&s, AMY, "PROPFIND", &at("top"), &[("depth", "0")], "").await.0, 403);
    // A copy isn't shared.
    assert_eq!(dav(&s, BOB, "MOVE", &at("moved"), &[("destination", &at("private/moved"))], "").await.0, 201);
    p.quota_bytes = 0;
    s.state.db.update_dav_principal(&p).await.unwrap();
    assert_eq!(dav(&s, BOB, "COPY", &at("private/moved"), &[("destination", &at("copy"))], "").await.0, 201);
    assert_eq!(dav(&s, AMY, "GET", &at("copy/in/deep.txt"), &[], "").await.0, 403);

    // Deleting the shared folder itself is leaving it.
    assert_eq!(dav(&s, AMY, "DELETE", &at("private"), &[], "").await.0, 204);
    assert_eq!(dav(&s, AMY, "GET", &at("private/p.txt"), &[], "").await.0, 403);
    assert_eq!(dav(&s, AMY, "GET", &at("private/moved/in/deep.txt"), &[], "").await.0, 200);
    assert_eq!(dav(&s, AMY, "DELETE", &at("private/moved"), &[], "").await.0, 204);
    assert_eq!(dav(&s, AMY, "DELETE", &at("private/moved"), &[], "").await.0, 403);
    assert_eq!(dav(&s, BOB, "GET", &at("private/moved/in/deep.txt"), &[], "").await.0, 200);
}

fn full() -> Value {
    json!({"mayRead": true, "mayAddChildren": true, "mayRename": true, "mayDelete": true, "mayModifyContent": true, "mayShare": false})
}

#[tokio::test]
async fn jmap_shares_and_unshares() {
    let s = server(true).await;
    fill(&s).await;
    let (bob, amy) = (Client { s: &s, user: BOB }, Client { s: &s, user: AMY });
    let (b, pa, pc) = (format!("a{}", id_of(&s, BOB).await), format!("P{}", id_of(&s, AMY).await), format!("P{}", id_of(&s, CAL).await));
    let t = bob.tree(&b).await;
    let id = t["top/shared"]["id"].as_str().unwrap().to_string();
    assert_eq!((&t["top/shared"]["myRights"]["mayShare"], &t["top/shared"]["shareWith"]), (&json!(true), &Value::Null));
    let set = |patch: Value| bob.call(&b, "FileNode/set", json!({"update": {&id: patch}}));
    let with = || async { bob.tree(&b).await["top/shared"]["shareWith"].clone() };

    for (bad, kind) in [
        (json!({"shareWith": {&pa: {"mayRead": true, "mayDelete": true}}}), "invalidProperties"),
        (json!({"shareWith": {&pa: {"mayRead": true, "mayShare": true}}}), "forbidden"),
        (json!({"shareWith": {"P999999": {"mayRead": true}}}), "invalidProperties"),
        (json!({"shareWith": {b.replace('a', "P"): {"mayRead": true}}}), "invalidProperties"),
        (json!({"shareWith": {&pa: true}}), "invalidProperties"),
        (json!({"shareWith": 5}), "invalidProperties"),
        (json!({format!("shareWith/{pa}"): {"mayRead": true}}), "invalidPatch"),
    ] {
        let v = set(bad.clone()).await;
        assert_eq!(v["notUpdated"][&id]["type"], kind, "{bad}: {v}");
    }
    assert_eq!(with().await, Value::Null);
    assert!(amy.session().await["accounts"].get(&b).is_none());

    let v = set(json!({"shareWith": {&pa: full(), &pc: {"mayRead": true}}})).await;
    assert_eq!(v["notUpdated"], Value::Null, "{v}");
    let mut read = file_rights();
    read["mayRead"] = json!(true);
    assert_eq!(with().await, json!({&pa: full(), &pc: read}));
    // Each is told.
    let n = amy.calls(json!([["ShareNotification/get", {"accountId": pa.replace('P', "a"), "ids": null}, "0"]])).await;
    let n = &n[0][1]["list"][0];
    assert_eq!((&n["objectType"], &n["objectId"], &n["newRights"]["mayAddChildren"]), (&json!("FileNode"), &json!(id), &json!(true)), "{n}");
    // Pointers change one, and one right of a kind can't be changed alone.
    assert_eq!(set(json!({format!("shareWith/{pa}/mayDelete"): false})).await["notUpdated"][&id]["type"], "invalidProperties");
    assert_eq!(set(json!({format!("shareWith/{pc}"): null, format!("shareWith/{pa}"): {"mayRead": true}})).await["notUpdated"], Value::Null);
    assert_eq!(with().await, json!({&pa: read}));
    assert_eq!(set(json!({"shareWith": null})).await["notUpdated"], Value::Null);
    assert_eq!(with().await, Value::Null);
    assert_eq!(dav(&s, AMY, "GET", &at("top/shared/a.txt"), &[], "").await.0, 403);

    // Made shared; a file can't be; a copy isn't.
    let v = bob.call(&b, "FileNode/set", json!({"create": {
        "d": {"@type": "Directory", "name": "made", "shareWith": {&pa: full()}},
        "l": {"@type": "SymLink", "name": "l", "target": ["x"], "shareWith": {&pa: full()}},
    }})).await;
    assert_eq!(v["notCreated"]["l"]["type"], "invalidProperties", "{v}");
    let made = v["created"]["d"]["id"].as_str().unwrap_or_else(|| panic!("{v}")).to_string();
    assert_eq!(dav(&s, AMY, "PUT", &at("made/x"), &[], "x").await.0, 201);
    bob.call(&b, "FileNode/copy", json!({"fromAccountId": b, "create": {"c": {"id": made, "name": "copied"}}})).await;
    let t = bob.tree(&b).await;
    assert_eq!((&t["made"]["shareWith"], &t["copied"]["shareWith"]), (&json!({&pa: full()}), &Value::Null));
    assert_eq!(dav(&s, AMY, "GET", &at("copied/x"), &[], "").await.0, 403);
}

fn file_rights() -> Value {
    json!({"mayRead": false, "mayAddChildren": false, "mayRename": false, "mayDelete": false, "mayModifyContent": false, "mayShare": false})
}

#[tokio::test]
async fn jmap_sharees_see_and_do_what_they_may() {
    let s = server(true).await;
    fill(&s).await;
    share(&s, "top/shared", &[(AMY, WRITE), (CAL, READ)]).await;
    let (bob, amy, cal) = (Client { s: &s, user: BOB }, Client { s: &s, user: AMY }, Client { s: &s, user: CAL });
    let b = format!("a{}", id_of(&s, BOB).await);
    let a = format!("a{}", id_of(&s, AMY).await);
    let session = amy.session().await;
    let account = &session["accounts"][&b];
    let caps = &account["accountCapabilities"][FILENODE];
    assert_eq!((&account["isPersonal"], &account["isReadOnly"], &caps["mayCreateTopLevelFileNode"]), (&json!(false), &json!(false), &json!(false)));
    assert_eq!(cal.session().await["accounts"][&b]["isReadOnly"], true);

    let all = bob.tree(&b).await;
    let id = |p: &str| all[p]["id"].as_str().unwrap().to_string();
    let t = amy.tree(&b).await;
    assert_eq!(t.keys().collect::<Vec<_>>(), ["top", "top/shared", "top/shared/a.txt", "top/shared/in", "top/shared/in/deep.txt"]);
    // §6: of the way there, only what it is and is called.
    let top = &t["top"];
    assert_eq!((&top["myRights"], &top["created"], &top["changed"], &top["role"], &top["isSubscribed"]), (&file_rights(), &Value::Null, &Value::Null, &Value::Null, &json!(true)));
    assert_eq!((&t["top/shared"]["myRights"], &t["top/shared"]["shareWith"]), (&full(), &Value::Null));
    assert_eq!(cal.tree(&b).await["top/shared/in"]["myRights"]["mayRead"], true);
    assert_eq!(cal.tree(&b).await["top/shared/in"]["myRights"]["mayDelete"], false);
    let v = amy.call(&b, "FileNode/get", json!({"ids": [id("top/secret.txt"), id("private"), id("private/p.txt")]})).await;
    assert_eq!(v["notFound"].as_array().unwrap().len(), 3, "{v}");
    let q = |f: Value| amy.call(&b, "FileNode/query", json!({ "filter": f }));
    assert_eq!(q(json!({"parentId": id("top")})).await["ids"], json!([id("top/shared")]));
    assert_eq!(q(json!({"text": "secret"})).await["ids"], json!([]));
    assert_eq!(q(json!({"body": "text of"})).await["ids"].as_array().unwrap().len(), 2);
    assert_eq!(q(json!({"hasAnyRole": false})).await["ids"].as_array().unwrap().len(), 2, "not the one it can't read");
    // Contents, by blob id.
    assert_eq!(amy.download(&b, &all["top/shared/a.txt"]["blobId"]).await, (200, "text of top/shared/a.txt".into()));
    assert_eq!(amy.download(&b, &all["top/secret.txt"]["blobId"]).await.0, 404);
    assert_eq!(amy.download(&a, &all["top/shared/a.txt"]["blobId"]).await.0, 404);

    // What Cal, a reader, can't.
    let (dir, file) = (id("top/shared"), id("top/shared/a.txt"));
    let v = cal.call(&b, "FileNode/set", json!({"create": {"d": {"@type": "Directory", "name": "d", "parentId": dir}}, "update": {&file: {"name": "x"}, &dir: {"isSubscribed": false}}, "destroy": [id("top/shared/in/deep.txt"), id("private")]})).await;
    assert_eq!((&v["notCreated"]["d"]["type"], &v["notUpdated"][&file]["type"]), (&json!("forbidden"), &json!("forbidden")), "{v}");
    assert_eq!((&v["notDestroyed"][id("top/shared/in/deep.txt")]["type"], &v["notDestroyed"][id("private")]["type"]), (&json!("forbidden"), &json!("notFound")), "{v}");
    assert!(v["updated"].get(&dir).is_some(), "one's own choice: {v}");
    assert_eq!((&cal.tree(&b).await["top/shared"]["isSubscribed"], &amy.tree(&b).await["top/shared"]["isSubscribed"], &bob.tree(&b).await["top/shared"]["isSubscribed"]), (&json!(false), &json!(true), &json!(true)));
    assert_eq!(cal.upload(&b, b"x").await.0, 403);

    // What Amy, a writer, can and can't.
    let (_, blob) = amy.upload(&b, b"hello").await;
    let secret = all["top/secret.txt"]["blobId"].clone();
    let v = amy.call(&b, "FileNode/set", json!({"create": {
        "ok": {"@type": "File", "name": "new.txt", "parentId": dir, "blobId": blob},
        "top": {"@type": "Directory", "name": "x"},
        "way": {"@type": "Directory", "name": "x", "parentId": id("top")},
        "hidden": {"@type": "Directory", "name": "x", "parentId": id("private")},
        "steal": {"@type": "File", "name": "s", "parentId": dir, "blobId": secret},
        "role": {"@type": "Directory", "name": "r", "parentId": dir, "role": "trash"},
        "share": {"@type": "Directory", "name": "r", "parentId": dir, "shareWith": {a.replace('a', "P"): {"mayRead": true}}},
    }, "update": {
        &file: {"parentId": null},
        id("top/shared/in"): {"parentId": id("top")},
        id("top"): {"name": "mine"},
        &dir: {"shareWith": null, format!("shareWith/{}", a.replace('a', "P")): null},
        id("private"): {"name": "mine"},
    }, "destroy": [id("top"), id("top/secret.txt")]})).await;
    assert!(v["created"]["ok"]["id"].is_string(), "{v}");
    let kinds: BTreeMap<&str, &str> = v["notCreated"].as_object().unwrap().iter().map(|(k, e)| (k.as_str(), e["type"].as_str().unwrap())).collect();
    assert_eq!(kinds, BTreeMap::from([("top", "forbidden"), ("way", "forbidden"), ("hidden", "invalidProperties"), ("steal", "blobNotFound"), ("role", "forbidden"), ("share", "forbidden")]));
    let of = |x: &str| v["notUpdated"][id(x)]["type"].clone();
    assert_eq!((of("top/shared/a.txt"), of("top/shared/in"), of("top"), of("top/shared"), of("private")), (json!("forbidden"), json!("forbidden"), json!("willDestroy"), json!("forbidden"), json!("notFound")), "{v}");
    assert_eq!((&v["notDestroyed"][id("top")]["type"], &v["notDestroyed"][id("top/secret.txt")]["type"]), (&json!("forbidden"), &json!("notFound")));
    assert_eq!(v["destroyed"], Value::Null);
    let v = amy.call(&b, "FileNode/set", json!({"update": {id("top"): {"name": "mine"}}})).await;
    assert_eq!(v["notUpdated"][id("top")]["type"], "forbidden", "{v}");
    // The space is Bob's.
    assert_eq!(s.state.db.dav_principal(AMY).await.unwrap().unwrap().used_bytes, 0);

    // PUT at the write URL, by the same rules.
    let template = caps["webWriteUrlTemplate"].as_str().unwrap();
    let put = |user: &'static str, node: String| s.http.put(template.replace("{id}", &node)).basic_auth(user, Some(PW)).body("written").send();
    assert_eq!(put(AMY, file.clone()).await.unwrap().status(), 200);
    assert_eq!(put(CAL, file.clone()).await.unwrap().status(), 403);
    assert_eq!(put(AMY, dir.clone()).await.unwrap().status(), 400);
    assert_eq!(put(AMY, id("top/secret.txt")).await.unwrap().status(), 404);
    assert_eq!(dav(&s, BOB, "GET", &at("top/shared/a.txt"), &[], "").await.1, "written");

    // Copies between the two accounts; not of what's only on the way.
    let v = amy.call(&a, "FileNode/copy", json!({"fromAccountId": b, "create": {"c": {"id": dir, "name": "from bob"}, "t": {"id": id("top")}, "p": {"id": id("private")}}})).await;
    assert!(v["created"]["c"]["id"].is_string(), "{v}");
    assert_eq!((&v["notCreated"]["t"]["type"], &v["notCreated"]["p"]["type"]), (&json!("forbidden"), &json!("notFound")), "{v}");
    let mine = amy.tree(&a).await;
    assert_eq!(mine.keys().collect::<Vec<_>>(), ["from bob", "from bob/a.txt", "from bob/in", "from bob/in/deep.txt", "from bob/new.txt"]);
    assert_eq!(dav(&s, AMY, "GET", &format!("/dav/files/{AMY}/from%20bob/a.txt"), &[], "").await.1, "written");
    let back = json!({"accountId": b, "fromAccountId": a, "onSuccessDestroyOriginal": true, "create": {"c": {"id": mine["from bob/in"]["id"], "name": "back", "parentId": dir}, "n": {"id": mine["from bob/a.txt"]["id"]}}});
    let r = amy.calls(json!([["FileNode/copy", back, "0"]])).await;
    assert!(r[0][1]["created"]["c"]["id"].is_string(), "{r:?}");
    assert_eq!(r[0][1]["notCreated"]["n"]["type"], "forbidden", "to the top level: {r:?}");
    assert_eq!((&r[1][1]["accountId"], r[1][1]["destroyed"].as_array().unwrap().len()), (&json!(a), 2), "{r:?}");
    assert!(bob.tree(&b).await.contains_key("top/shared/back/deep.txt"));
    let v = cal.call(&b, "FileNode/copy", json!({"fromAccountId": b, "create": {"c": {"id": file, "name": "x"}}})).await;
    assert_eq!(v["notCreated"]["c"]["type"], "forbidden", "{v}");
    // Not an account that shares nothing with them.
    assert_eq!(cal.call(&a, "FileNode/get", json!({"ids": null})).await["type"], "accountNotFound");
}

#[tokio::test]
async fn jmap_sharees_hear_of_changes() {
    let s = server(true).await;
    fill(&s).await;
    share(&s, "top/shared", &[(AMY, WRITE)]).await;
    let (bob, amy) = (Client { s: &s, user: BOB }, Client { s: &s, user: AMY });
    let b = format!("a{}", id_of(&s, BOB).await);
    let all = bob.tree(&b).await;
    let id = |p: &str| all[p]["id"].as_str().unwrap().to_string();
    let state = || async { amy.call(&b, "FileNode/get", json!({"ids": []})).await["state"].as_str().unwrap().to_string() };
    let since = |st: String| amy.call(&b, "FileNode/changes", json!({ "sinceState": st }));
    let bobs = |update: Value| bob.call(&b, "FileNode/set", json!({ "update": update }));

    let st = state().await;
    assert_eq!(dav(&s, BOB, "PUT", &at("top/shared/n.txt"), &[], "n").await.0, 201);
    assert_eq!(dav(&s, BOB, "PUT", &at("private/n.txt"), &[], "n").await.0, 201);
    assert_eq!(dav(&s, BOB, "PUT", &at("top/shared/a.txt"), &[], "changed").await.0, 204);
    let v = since(st.clone()).await;
    let n = bob.tree(&b).await["top/shared/n.txt"]["id"].clone();
    assert_eq!((&v["created"], &v["updated"], &v["destroyed"]), (&json!([n]), &json!([id("top/shared/a.txt")]), &json!([])), "{v}");
    assert_eq!(since(v["newState"].as_str().unwrap().to_string()).await["updated"], json!([]));
    // ifInState holds against what's in sight.
    assert_eq!(amy.call(&b, "FileNode/set", json!({ "ifInState": st })).await["type"], "stateMismatch");
    let st = state().await;
    assert_eq!(dav(&s, BOB, "PUT", &at("private/n2.txt"), &[], "n").await.0, 201);
    assert!(amy.call(&b, "FileNode/set", json!({ "ifInState": st })).await["newState"].is_string());

    // Moves that change rights without changing the nodes: read all again.
    let st = state().await;
    assert_eq!(bobs(json!({id("private"): {"parentId": id("top/shared")}})).await["notUpdated"], Value::Null);
    assert_eq!(since(st).await["type"], "cannotCalculateChanges");
    assert!(amy.tree(&b).await.contains_key("top/shared/private/p.txt"));
    let st = state().await;
    assert_eq!(bobs(json!({id("private"): {"parentId": null}})).await["notUpdated"], Value::Null);
    assert_eq!(since(st).await["type"], "cannotCalculateChanges");
    assert!(!amy.tree(&b).await.contains_key("private"));
    // The shared folder itself: shared where it goes, under what's then above it.
    let st = state().await;
    assert_eq!(bobs(json!({id("top/shared"): {"parentId": id("private"), "name": "s"}})).await["notUpdated"], Value::Null);
    assert_eq!(since(st).await["type"], "cannotCalculateChanges");
    assert_eq!(amy.tree(&b).await.keys().take(2).collect::<Vec<_>>(), ["private", "private/s"]);
    // Within what's shared, a move is a change like another.
    let st = state().await;
    assert_eq!(amy.call(&b, "FileNode/set", json!({"update": {id("top/shared/in"): {"name": "inside"}}})).await["notUpdated"], Value::Null);
    assert_eq!(since(st).await["updated"], json!([id("top/shared/in")]));
    // Renamed by the sharee, who may (mayRename), it's still theirs to use.
    let v = amy.call(&b, "FileNode/set", json!({"update": {id("top/shared"): {"name": "ours"}}})).await;
    assert_eq!(v["notUpdated"], Value::Null, "{v}");
    assert_eq!(sorted(&amy.call(&b, "FileNode/query", json!({"filter": {"name": "ours"}})).await["ids"]), [id("top/shared")]);

    // Pushed, and gone when it's no longer shared.
    let r = s.http.get(format!("http://{}/jmap/eventsource?types=FileNode&closeafter=state&ping=0", s.web)).basic_auth(AMY, Some(PW)).send().await.unwrap();
    assert_eq!(dav(&s, BOB, "PUT", &at("private/ours/pushed"), &[], "x").await.0, 201);
    let events = tokio::time::timeout(std::time::Duration::from_secs(20), r.text()).await.unwrap().unwrap();
    assert!(events.contains(&format!("\"{b}\":{{\"FileNode\":")), "{events}");
    share(&s, "private/ours", &[]).await;
    assert_eq!(amy.call(&b, "FileNode/get", json!({"ids": null})).await["type"], "accountNotFound");
}

/// Folders have no invitations, so asking first is for calendars alone.
#[tokio::test]
async fn folders_are_shared_without_asking() {
    let s = server(true).await;
    fill(&s).await;
    let mut set = (*s.state.settings()).clone();
    set.dav.ask_before_sharing = true;
    s.state.save_settings(set).await.unwrap();
    assert_eq!(dav(&s, BOB, "ACL", &at("top/shared/"), &[], &acl(&[(AMY, READ)])).await.0, 200);
    assert_eq!(dav(&s, AMY, "GET", &at("top/shared/a.txt"), &[], "").await.0, 200);
    assert_eq!(dav(&s, BOB, "MKCALENDAR", &format!("/dav/calendars/{BOB}/open/"), &[], "").await.0, 201);
    assert_eq!(dav(&s, BOB, "ACL", &format!("/dav/calendars/{BOB}/open/"), &[], &acl(&[(AMY, READ)])).await.0, 202);
}

/// Every node of someone's files: path, content (None: a folder), and the
/// properties kept for it.
async fn stored(s: &Srv, user: &str) -> BTreeMap<String, Option<String>> {
    let p = s.state.db.dav_principal(user).await.unwrap().unwrap();
    let mut out = BTreeMap::new();
    // Files bound twice take their space once.
    let mut sizes = BTreeMap::new();
    for n in s.state.db.dav_subtree(p.id, "files").await.unwrap() {
        let content = if n.collection { None } else { Some(String::from_utf8(picacho_server::dav::read_blob(&s.state, &n).await.unwrap()).unwrap()) };
        sizes.insert(n.resource_id, content.as_ref().map_or(0, String::len));
        out.insert(n.path, content);
    }
    // What's kept as used is what's there.
    let size: usize = sizes.values().sum();
    assert_eq!(p.used_bytes, size as i64, "{user}");
    out
}

/// Stored objects no node has.
async fn orphans(s: &Srv) -> usize {
    let used: Vec<String> = sqlx::query_scalar("SELECT blob FROM dav_nodes").fetch_all(&s.state.db.pool).await.unwrap();
    s.state.dav.files.list().await.unwrap().iter().filter(|k| !used.contains(k)).count()
}

/// RFC 4918 9.8, 9.9 between two people's files (src/dav/copy_across.rs).
#[tokio::test]
async fn webdav_copies_and_moves_between_people() {
    let s = server(true).await;
    fill(&s).await;
    share(&s, "top/shared", &[(AMY, WRITE), (CAL, READ)]).await;
    let mine = |p: &str| format!("/dav/files/{AMY}/{p}");
    let go = async |user: &str, method: &str, from: String, to: String, more: &[(&str, &str)]| {
        let mut h = vec![("destination", to.as_str())];
        h.extend_from_slice(more);
        dav(&s, user, method, &from, &h, "").await.0
    };
    let (bob, amy) = (Client { s: &s, user: BOB }, Client { s: &s, user: AMY });
    let (b, a) = (format!("a{}", id_of(&s, BOB).await), format!("a{}", id_of(&s, AMY).await));
    let set = "<D:propertyupdate xmlns:D=\"DAV:\"><D:set><D:prop><X:note xmlns:X=\"urn:x\">kept</X:note></D:prop></D:set></D:propertyupdate>";
    assert_eq!(dav(&s, BOB, "PROPPATCH", &at("top/shared/a.txt"), &[], set).await.0, 207);

    // Out of a shared folder: a copy of one's own, with its properties.
    assert_eq!(go(AMY, "COPY", at("top/shared"), mine("got"), &[]).await, 201);
    assert_eq!(go(AMY, "COPY", at("top/shared"), mine("empty"), &[("depth", "0")]).await, 201);
    assert_eq!(stored(&s, AMY).await.keys().collect::<Vec<_>>(), ["files", "files/empty", "files/got", "files/got/a.txt", "files/got/in", "files/got/in/deep.txt"]);
    assert_eq!(dav(&s, AMY, "GET", &mine("got/in/deep.txt"), &[], "").await, (200, "text of top/shared/in/deep.txt".into()));
    let ask = "<D:propfind xmlns:D=\"DAV:\"><D:prop><X:note xmlns:X=\"urn:x\"/><D:getcontenttype/></D:prop></D:propfind>";
    let (_, body) = dav(&s, AMY, "PROPFIND", &mine("got/a.txt"), &[("depth", "0")], ask).await;
    assert!(body.contains(">kept<") && body.contains("text/plain"), "{body}");
    // It's Amy's alone.
    assert_eq!(dav(&s, BOB, "GET", &mine("got/a.txt"), &[], "").await.0, 403);
    assert_eq!(amy.tree(&a).await["got"]["shareWith"], Value::Null);
    assert_eq!(go(CAL, "COPY", at("top/shared/a.txt"), format!("/dav/files/{CAL}/a.txt"), &[]).await, 201, "reading is enough");

    // Overwrite, and where nothing is above it.
    assert_eq!(go(AMY, "COPY", at("top/shared/a.txt"), mine("got/in/deep.txt"), &[("overwrite", "F")]).await, 412);
    assert_eq!(go(AMY, "COPY", at("top/shared/a.txt"), mine("got/in/deep.txt"), &[]).await, 204);
    assert_eq!(dav(&s, AMY, "GET", &mine("got/in/deep.txt"), &[], "").await.1, "text of top/shared/a.txt");
    assert_eq!(go(AMY, "COPY", at("top/shared/a.txt"), mine("none/a.txt"), &[]).await, 409);
    assert_eq!(go(AMY, "COPY", at("top/shared/none"), mine("x"), &[]).await, 404);
    assert_eq!(go(AMY, "MOVE", at("top/shared/in"), mine("x"), &[("depth", "0")]).await, 400);

    // Refused, and nothing changes: out of reach, read only, one's home,
    // someone unknown, and another server.
    let before = (stored(&s, BOB).await, stored(&s, AMY).await, stored(&s, CAL).await);
    let cals = |p: &str| format!("/dav/files/{CAL}/{p}");
    for (user, method, from, to, status) in [
        (AMY, "COPY", at("top/secret.txt"), mine("x"), 403),
        (AMY, "MOVE", at("private/p.txt"), mine("x"), 403),
        (AMY, "COPY", at("top"), mine("x"), 403),
        (AMY, "MOVE", at("top/shared"), mine("x"), 403),
        (AMY, "MOVE", mine("got"), at("top/got"), 403),
        (AMY, "COPY", mine("got"), at("top/shared"), 403),
        (AMY, "COPY", mine("got"), at("x"), 403),
        (AMY, "COPY", mine("got"), at(""), 403),
        (AMY, "COPY", mine(""), at("top/shared/x"), 403),
        (AMY, "COPY", mine("got"), at("top/shared/../secret.txt"), 502),
        (AMY, "COPY", mine("got"), cals("x"), 403),
        (AMY, "COPY", mine("got"), "/dav/files/nobody/x".into(), 403),
        (AMY, "COPY", mine("got"), format!("/dav/calendars/{BOB}/default/x"), 502),
        (CAL, "MOVE", at("top/shared/a.txt"), cals("b.txt"), 403),
        (CAL, "COPY", cals("a.txt"), at("top/shared/x"), 403),
        (CAL, "MOVE", cals("a.txt"), at("top/shared/a.txt"), 403),
    ] {
        assert_eq!(go(user, method, from.clone(), to.clone(), &[]).await, status, "{user} {method} {from} {to}");
    }
    assert_eq!(go(AMY, "COPY", mine("got"), format!("https://other.example{}", at("top/shared/x")), &[("host", "dav.example.test")]).await, 502);
    assert_eq!((stored(&s, BOB).await, stored(&s, AMY).await, stored(&s, CAL).await), before);

    // Into the shared folder: the owner's from then on, and theirs to pay for.
    let here = format!("http://{}{}", s.web, at("top/shared/from amy").replace(' ', "%20"));
    assert_eq!(go(AMY, "MOVE", mine("got"), here, &[]).await, 201);
    assert_eq!(stored(&s, AMY).await.keys().collect::<Vec<_>>(), ["files", "files/empty"]);
    assert_eq!(stored(&s, BOB).await["files/top/shared/from amy/a.txt"].as_deref(), Some("text of top/shared/a.txt"));
    assert!(bob.tree(&b).await.contains_key("top/shared/from amy/in/deep.txt"));
    assert_eq!(dav(&s, CAL, "GET", &at("top/shared/from%20amy/a.txt"), &[], "").await.0, 200, "shared as the folder is");
    // Both hear of it.
    let states = async || (bob.call(&b, "FileNode/get", json!({"ids": []})).await["state"].clone(), amy.call(&a, "FileNode/get", json!({"ids": []})).await["state"].clone());
    let (sb, sa) = states().await;
    let gone = bob.tree(&b).await["top/shared/from amy/a.txt"]["id"].clone();
    assert_eq!(go(AMY, "MOVE", at("top/shared/from%20amy/a.txt"), mine("back.txt"), &[]).await, 201);
    assert_eq!(bob.call(&b, "FileNode/changes", json!({"sinceState": sb})).await["destroyed"], json!([gone]));
    let made = amy.tree(&a).await["back.txt"]["id"].clone();
    assert_eq!(amy.call(&a, "FileNode/changes", json!({"sinceState": sa})).await["created"], json!([made]));
    stored(&s, BOB).await;
    assert_eq!(orphans(&s).await, 0);

    // The owner takes and gives as well, where the other shares.
    let gives = acl(&[(BOB, WRITE), (CAL, WRITE)]);
    assert_eq!(dav(&s, AMY, "ACL", &mine("empty"), &[], &gives).await.0, 200);
    assert_eq!(go(BOB, "MOVE", at("private"), mine("empty/private"), &[]).await, 201);
    assert!(!stored(&s, BOB).await.contains_key("files/private"));
    // Between two others' folders, by someone both share with.
    assert_eq!(go(CAL, "COPY", at("top/shared/in"), mine("empty/in"), &[]).await, 201);
    assert_eq!(go(CAL, "MOVE", mine("empty/in"), at("top/shared/in2"), &[]).await, 403);
    assert_eq!(stored(&s, AMY).await["files/empty/in/deep.txt"].as_deref(), Some("text of top/shared/in/deep.txt"));

    // Turned off, it's as if they were on different servers.
    let mut v = (*s.state.settings()).clone();
    v.dav.file_sharing = false;
    s.state.save_settings(v).await.unwrap();
    assert_eq!(go(BOB, "COPY", at("top/shared"), mine("empty/x"), &[]).await, 502);
}

async fn quota(s: &Srv, user: &str, bytes: i64) {
    let mut p = s.state.db.dav_principal(user).await.unwrap().unwrap();
    p.quota_bytes = bytes;
    s.state.db.update_dav_principal(&p).await.unwrap();
}

/// COPY and MOVE within one's own files: the space a copy takes, and what
/// an overwrite gives back. `stored` checks that what's counted is what's there.
#[tokio::test]
async fn copies_in_ones_own_files_count_against_the_quota() {
    let s = server(false).await;
    let go = async |method: &str, from: &str, to: &str| dav(&s, BOB, method, &at(from), &[("destination", &at(to))], "").await;
    for d in ["d", "d/in"] {
        assert_eq!(dav(&s, BOB, "MKCOL", &at(d), &[], "").await.0, 201);
    }
    for (f, text) in [("d/a", "0123456789"), ("d/in/b", "0123456789"), ("small", "1234")] {
        assert_eq!(dav(&s, BOB, "PUT", &at(f), &[], text).await.0, 201);
    }
    // 24 bytes are used. One too few for a copy of the folder.
    quota(&s, BOB, 43).await;
    let before = stored(&s, BOB).await;
    let (status, body) = go("COPY", "d", "e").await;
    assert!(status == 507 && body.contains("quota-not-exceeded"), "{status} {body}");
    // What's in the way isn't removed for a copy that doesn't fit.
    quota(&s, BOB, 29).await;
    assert_eq!(go("COPY", "d/a", "small").await.0, 507);
    assert_eq!(stored(&s, BOB).await, before);
    assert_eq!(orphans(&s).await, 0);
    // Moving takes no space, nor does an empty copy.
    assert_eq!(go("MOVE", "d/in", "in").await.0, 201);
    assert_eq!(dav(&s, BOB, "COPY", &at("d"), &[("destination", &at("empty")), ("depth", "0")], "").await.0, 201);
    // What the overwritten file gives back counts.
    quota(&s, BOB, 30).await;
    assert_eq!(go("COPY", "d/a", "small").await.0, 204);
    assert_eq!(go("COPY", "in", "d").await.0, 204);
    assert_eq!(stored(&s, BOB).await["files/d/b"].as_deref(), Some("0123456789"));
    // Not when it's still bound elsewhere: nothing is given back then.
    let bind = |to: &str, from: &str| format!("<D:bind xmlns:D=\"DAV:\"><D:segment>{to}</D:segment><D:href>{}</D:href></D:bind>", at(from));
    assert_eq!(dav(&s, BOB, "BIND", &at("empty"), &[], &bind("x", "small")).await.0, 201);
    assert_eq!(go("COPY", "in/b", "small").await.0, 507);
    assert_eq!(dav(&s, BOB, "BIND", &at("empty"), &[], &bind("y", "small")).await.0, 201);
    assert_eq!(dav(&s, BOB, "DELETE", &at("small"), &[], "").await.0, 204);
    stored(&s, BOB).await;
    // Two bindings of one file gone at once: its space comes back once.
    assert_eq!(go("COPY", "in/b", "empty").await.0, 204);
    stored(&s, BOB).await;
    assert_eq!(orphans(&s).await, 0);

    // Several at once don't get past it together.
    quota(&s, BOB, 50).await;
    let to: Vec<String> = (0..6).map(|i| format!("c{i}")).collect();
    let all = futures::future::join_all(to.iter().map(|t| go("COPY", "in/b", t))).await;
    let status: Vec<u16> = all.iter().map(|r| r.0).collect();
    assert!(status.iter().filter(|c| **c == 201).count() == 2 && status.iter().filter(|c| **c == 507).count() == 4, "{status:?}");
    stored(&s, BOB).await;

    // Calendars are the same account's.
    let event = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//t//EN\r\nBEGIN:VEVENT\r\nUID:u1\r\nDTSTAMP:20261101T120000Z\r\nDTSTART:20261124T090000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
    let cal = |p: &str| format!("/dav/calendars/{BOB}/{p}");
    quota(&s, BOB, 50 + event.len() as i64).await;
    assert_eq!(dav(&s, BOB, "PUT", &cal("default/u1.ics"), &[("content-type", "text/calendar")], event).await.0, 201);
    assert_eq!(dav(&s, BOB, "MKCALENDAR", &cal("two/"), &[], "").await.0, 201);
    assert_eq!(dav(&s, BOB, "COPY", &cal("default/u1.ics"), &[("destination", &cal("two/u1.ics"))], "").await.0, 507);
    assert_eq!(dav(&s, BOB, "MOVE", &cal("default/u1.ics"), &[("destination", &cal("two/u1.ics"))], "").await.0, 201);
}

/// Replacing a folder with something in it would delete that something.
#[tokio::test]
async fn nothing_replaces_the_folder_its_in() {
    let s = server(false).await;
    fill(&s).await;
    let before = stored(&s, BOB).await;
    for (method, from, to) in [("COPY", "top/shared", "top"), ("MOVE", "top/shared", "top"), ("MOVE", "top/shared/a.txt", "top"), ("COPY", "top/shared/a.txt", "top/shared"), ("COPY", "top", "top/shared"), ("MOVE", "top", "top")] {
        assert_eq!(dav(&s, BOB, method, &at(from), &[("destination", &at(to))], "").await.0, 403, "{method} {from} {to}");
    }
    assert_eq!(stored(&s, BOB).await, before);
}

/// RFC 4918 9.8.5: a Destination on another server is 502, whichever way
/// this one is reached.
#[tokio::test]
async fn copies_to_other_servers_are_refused() {
    let s = server(false).await;
    assert_eq!(dav(&s, BOB, "PUT", &at("a.txt"), &[], "a").await.0, 201);
    let copy = async |to: &str, more: &[(&str, &str)]| {
        let to = format!("{to}{}", at("b.txt"));
        let mut h = vec![("destination", to.as_str())];
        h.extend_from_slice(more);
        dav(&s, BOB, "COPY", &at("a.txt"), &h, "").await.0
    };
    let here = format!("http://{}", s.web);
    assert_eq!(copy(&here, &[]).await, 201);
    assert_eq!(copy("", &[]).await, 204);
    assert_eq!(copy(&here.replace("http:", "https:"), &[]).await, 204);
    // A proxy that ends TLS and passes Host on, with or without saying so.
    let host = ("host", "dav.example.test");
    assert_eq!(copy("https://dav.example.test", &[host]).await, 204);
    assert_eq!(copy("http://dav.example.test", &[host, ("x-forwarded-proto", "https")]).await, 204);
    assert_eq!(copy("https://DAV.example.test:443", &[host]).await, 204);
    // One that puts its own name for this server in Host.
    assert_eq!(copy("https://dav.example.test", &[("host", "127.0.0.1:8080")]).await, 204);
    assert_eq!(copy("https://dav.example.test", &[("host", "backend.internal.test"), ("x-forwarded-host", "dav.example.test")]).await, 204);
    assert_eq!(copy("https://dav.example.test", &[("host", "backend.internal.test"), ("forwarded", "for=192.0.2.1;proto=https;host=\"dav.example.test\"")]).await, 204);

    let before = stored(&s, BOB).await;
    for there in ["https://other.example", "https://dav.example.test:8443", "https://dav.example.test@other.example", "//other.example"] {
        assert_eq!(copy(there, &[host]).await, 502, "{there}");
    }
    assert_eq!(copy("https://other.example", &[("host", "127.0.0.1:8080"), ("x-forwarded-host", "dav.example.test")]).await, 502);
    let to = format!("https://other.example{}", at("gone.txt"));
    assert_eq!(dav(&s, BOB, "MOVE", &at("a.txt"), &[("destination", &to), host], "").await.0, 502);
    assert_eq!(stored(&s, BOB).await, before);
}

/// What a move between people leaves behind, and what stops it.
#[tokio::test]
async fn webdav_moves_between_people_leave_shares_and_locks_behind() {
    let s = server(true).await;
    fill(&s).await;
    let mut set = (*s.state.settings()).clone();
    set.dav.public_links = true;
    s.state.save_settings(set).await.unwrap();
    share(&s, "top/shared", &[(AMY, WRITE)]).await;
    share(&s, "top/shared/in", &[(CAL, READ)]).await;
    let mine = |p: &str| format!("/dav/files/{AMY}/{p}");
    let go = async |method: &str, from: String, to: String, more: &[(&str, &str)]| {
        let mut h = vec![("destination", to.as_str())];
        h.extend_from_slice(more);
        dav(&s, AMY, method, &from, &h, "").await.0
    };
    let links = async || sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM dav_links").fetch_one(&s.state.db.pool).await.unwrap();
    let r = s.http.post(format!("http://{}/ocs/v2.php/apps/files_sharing/api/v1/shares", s.web)).basic_auth(BOB, Some(PW)).header("ocs-apirequest", "true");
    assert_eq!(r.form(&[("path", "/top/shared/in/deep.txt"), ("shareType", "3")]).send().await.unwrap().status(), 200);
    assert_eq!(links().await, 1);
    // A role, a link that's followed nowhere, and a file bound outside too.
    let bob = Client { s: &s, user: BOB };
    let b = format!("a{}", id_of(&s, BOB).await);
    let t = bob.tree(&b).await;
    let dir = t["top/shared/in"]["id"].as_str().unwrap();
    let v = bob.call(&b, "FileNode/set", json!({"update": {dir: {"role": "documents"}}, "create": {"l": {"@type": "SymLink", "name": "l", "parentId": dir, "target": ["..", "..", "secret.txt"]}}})).await;
    assert!(v["created"]["l"].is_object() && v["notUpdated"].is_null(), "{v}");
    let bind = format!("<D:bind xmlns:D=\"DAV:\"><D:segment>alias.txt</D:segment><D:href>{}</D:href></D:bind>", at("top/shared/in/deep.txt"));
    assert_eq!(dav(&s, BOB, "BIND", &at("private/"), &[], &bind).await.0, 201);

    // Locks hold on both sides, each opened by its token.
    let lock = "<D:lockinfo xmlns:D=\"DAV:\"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockinfo>";
    let token = |body: &str| body.split("opaquelocktoken:").nth(1).unwrap().split('<').next().unwrap().to_string();
    let (status, body) = dav(&s, BOB, "LOCK", &at("top/shared/in/deep.txt"), &[], lock).await;
    assert_eq!(status, 200);
    let theirs = token(&body);
    let (status, body) = dav(&s, AMY, "LOCK", &mine("in"), &[], lock).await;
    assert_eq!(status, 201);
    let own = token(&body);
    let both = format!("<{}> (<opaquelocktoken:{theirs}>) <{}> (<opaquelocktoken:{own}>)", at("top/shared/in/deep.txt"), mine("in"));
    let wrong = format!("<{}> (<opaquelocktoken:{theirs}>)", mine("in"));
    let one = format!("<{}> (<opaquelocktoken:{own}>)", mine("in"));
    let before = (stored(&s, BOB).await.len(), stored(&s, AMY).await);
    assert_eq!(go("MOVE", at("top/shared/in"), mine("in"), &[]).await, 423);
    assert_eq!(go("COPY", at("top/shared/in"), mine("in"), &[]).await, 423);
    assert_eq!(go("MOVE", at("top/shared/in"), mine("in"), &[("if", &one)]).await, 423);
    assert_eq!(go("MOVE", at("top/shared/in"), mine("in"), &[("if", &wrong)]).await, 412);
    // Amy's quota.
    let mut p = s.state.db.dav_principal(AMY).await.unwrap().unwrap();
    p.quota_bytes = 10;
    s.state.db.update_dav_principal(&p).await.unwrap();
    assert_eq!(go("MOVE", at("top/shared/in"), mine("in"), &[("if", &both)]).await, 507);
    assert_eq!((stored(&s, BOB).await.len(), stored(&s, AMY).await), before);
    p.quota_bytes = 0;
    s.state.db.update_dav_principal(&p).await.unwrap();

    assert_eq!(go("MOVE", at("top/shared/in"), mine("in"), &[("if", &both)]).await, 204);
    let locks: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM dav_locks").fetch_one(&s.state.db.pool).await.unwrap();
    assert_eq!((locks, links().await), (0, 1), "the link follows the file still bound at Bob's");
    assert_eq!(dav(&s, CAL, "GET", &mine("in/deep.txt"), &[], "").await.0, 403);
    let amy = Client { s: &s, user: AMY };
    let t = amy.tree(&format!("a{}", id_of(&s, AMY).await)).await;
    assert_eq!((&t["in"]["role"], &t["in"]["shareWith"], &t["in/l"]["target"]), (&Value::Null, &Value::Null, &json!(["..", "..", "secret.txt"])));
    // Bob's other binding is untouched, and another resource now.
    assert_eq!(stored(&s, AMY).await["files/in/deep.txt"].as_deref(), Some("text of top/shared/in/deep.txt"));
    assert_eq!(dav(&s, AMY, "PUT", &mine("in/deep.txt"), &[], "Amy's").await.0, 204);
    assert_eq!(dav(&s, BOB, "GET", &at("private/alias.txt"), &[], "").await, (200, "text of top/shared/in/deep.txt".into()));
    // Its last binding goes, and the link with it.
    share(&s, "private", &[(AMY, WRITE)]).await;
    assert_eq!(go("MOVE", at("private/alias.txt"), mine("alias.txt"), &[]).await, 201);
    assert_eq!(links().await, 0);
    assert_eq!(orphans(&s).await, 0);

    // Two at once for the same file: one gets it, and it's nowhere twice.
    let moves = futures::future::join_all((0..6).map(|i| go("MOVE", at("top/shared/a.txt"), mine(&format!("m{i}")), &[]))).await;
    assert_eq!(moves.iter().filter(|m| **m == 201).count(), 1, "{moves:?}");
    assert!(moves.iter().all(|m| matches!(m, 201 | 404 | 409)), "{moves:?}");
    assert_eq!(stored(&s, AMY).await.keys().filter(|k| k.starts_with("files/m")).count(), 1);
    assert!(!stored(&s, BOB).await.contains_key("files/top/shared/a.txt"));
}

/// The administrator's API.
struct Admin<'a> {
    s: &'a Srv,
    token: String,
}

impl Admin<'_> {
    async fn new(s: &Srv) -> Admin<'_> {
        let d = s.state.db.domain_by_name("example.test").await.unwrap().unwrap().id;
        let id = s.state.db.create_account("admin@example.test", d, &picacho_server::auth::hash_password(PW).unwrap(), "Admin", "admin", 0).await.unwrap();
        let (token, hash, prefix) = picacho_server::auth::generate_token();
        s.state.db.create_token(id, "t", &hash, &prefix, "admin", None).await.unwrap();
        Admin { s, token }
    }

    async fn send(&self, method: &str, path: &str, body: Value) -> (u16, Value) {
        let r = self.s.http.request(method.parse().unwrap(), format!("http://{}/api/v1{path}", self.s.web)).bearer_auth(&self.token).json(&body).send().await.unwrap();
        (r.status().as_u16(), r.json().await.unwrap_or_default())
    }

    /// The groups set here for someone.
    async fn groups(&self, who: &str, names: &[&str]) {
        assert_eq!(self.send("PUT", &format!("/accounts/{who}/groups"), json!({ "groups": names })).await.0, 200);
    }

    /// The groups folders can be shared with.
    async fn list(&self, names: &[&str]) -> u16 {
        let mut v = self.send("GET", "/settings", Value::Null).await.1["settings"].clone();
        v["dav"]["file_sharing_groups"] = json!(names);
        self.send("PUT", "/settings", v).await.0
    }
}

/// `dav.file_sharing_groups` (src/dav/file_groups.rs): who's in a group now
/// has what it's given, and no one else.
#[tokio::test]
async fn folders_are_shared_with_groups() {
    let s = server(true).await;
    fill(&s).await;
    let admin = Admin::new(&s).await;
    let (bob, amy, cal) = (Client { s: &s, user: BOB }, Client { s: &s, user: AMY }, Client { s: &s, user: CAL });
    let b = format!("a{}", id_of(&s, BOB).await);
    let pa = format!("P{}", id_of(&s, AMY).await);
    let reads = async |who: &str| dav(&s, who, "GET", &at("top/shared/a.txt"), &[], "").await.0;
    let writes = async |who: &str| dav(&s, who, "PUT", &at("top/shared/w.txt"), &[], "x").await.0;
    let groups = async |c: &Client<'_>, filter: Value| {
        let me = format!("a{}", id_of(&s, c.user).await);
        let ids = c.call(&me, "Principal/query", json!({ "filter": filter })).await["ids"].clone();
        let v = c.call(&me, "Principal/get", json!({ "ids": ids })).await;
        assert_eq!(v["notFound"], json!([]), "{v}");
        v["list"].as_array().unwrap().iter().filter(|p| p["type"] == "group").cloned().collect::<Vec<_>>()
    };

    // Nothing until the administrator lists one.
    admin.groups(AMY, &["Team", "secret plans"]).await;
    admin.groups(BOB, &["Team"]).await;
    assert!(groups(&bob, json!({})).await.is_empty());
    for bad in [vec!["a", "A "], vec![" "], vec!["a\nb"]] {
        assert_eq!(admin.list(&bad).await, 400, "{bad:?}");
    }
    assert_eq!(admin.list(&["Other"]).await, 200);
    let other = groups(&bob, json!({})).await[0]["id"].as_str().unwrap().to_string();
    assert_eq!(admin.list(&["team", "Unused"]).await, 200);
    let found = groups(&bob, json!({"text": "TEA"})).await;
    assert_eq!((found.len(), &found[0]["name"], &found[0]["accounts"]), (1, &json!("team"), &json!({})), "{found:?}");
    let team = found[0]["id"].as_str().unwrap().to_string();
    assert_eq!(groups(&bob, json!({"type": "group"})).await.len(), 2);
    assert!(groups(&bob, json!({"type": "individual"})).await.is_empty());
    assert!(groups(&bob, json!({"email": "team"})).await.is_empty());

    // Over JMAP, by the rules people have.
    let t = bob.tree(&b).await;
    let id = t["top/shared"]["id"].as_str().unwrap().to_string();
    let set = |patch: Value| bob.call(&b, "FileNode/set", json!({"update": {&id: patch}}));
    let with = async || bob.tree(&b).await["top/shared"]["shareWith"].clone();
    assert_eq!(set(json!({"shareWith": {&other: {"mayRead": true}}})).await["notUpdated"][&id]["type"], "invalidProperties", "not listed");
    assert_eq!(set(json!({"shareWith": {&team: {"mayRead": true, "mayDelete": true}}})).await["notUpdated"][&id]["type"], "invalidProperties");
    assert_eq!(set(json!({"shareWith": {&team: {"mayRead": true}}})).await["notUpdated"], Value::Null);
    let mut read = file_rights();
    read["mayRead"] = json!(true);
    assert_eq!(with().await, json!({&team: read}));
    assert_eq!((reads(AMY).await, writes(AMY).await, reads(CAL).await), (200, 403, 403));
    assert_eq!(amy.tree(&b).await["top/shared"]["myRights"], read);
    assert_eq!(amy.tree(&b).await["top/shared"]["shareWith"], Value::Null);
    assert!(cal.session().await["accounts"].get(&b).is_none());
    assert!(bob.session().await["accounts"].as_object().unwrap().keys().all(|a| *a == b), "one's own isn't shared with oneself");
    let n = amy.calls(json!([["ShareNotification/get", {"accountId": pa.replace('P', "a"), "ids": null}, "0"]])).await;
    assert_eq!((&n[0][1]["list"][0]["objectId"], &n[0][1]["list"][0]["newRights"]["mayRead"]), (&json!(id), &json!(true)), "{n:?}");
    // What someone has themselves and through a group, whichever is more.
    assert_eq!(set(json!({format!("shareWith/{pa}"): full()})).await["notUpdated"], Value::Null);
    assert_eq!(writes(AMY).await, 201);
    assert_eq!(set(json!({format!("shareWith/{pa}"): null, format!("shareWith/{team}"): full()})).await["notUpdated"], Value::Null);
    assert_eq!((with().await, writes(AMY).await), (json!({&team: full()}), 204));
    assert_eq!(dav(&s, AMY, "DELETE", &at("top/shared"), &[], "").await.0, 403, "only an administrator takes someone out of a group");

    // Joining and leaving count at once, and the app reads all again.
    share(&s, "private", &[(AMY, READ), (CAL, READ)]).await;
    let state = async |c: &Client<'_>| c.call(&b, "FileNode/get", json!({"ids": []})).await["state"].clone();
    let (sa, sc) = (state(&amy).await, state(&cal).await);
    admin.groups(AMY, &["secret plans"]).await;
    admin.groups(CAL, &["TEAM"]).await;
    assert_eq!((reads(AMY).await, writes(AMY).await, writes(CAL).await), (403, 403, 204));
    for (c, st) in [(&amy, sa), (&cal, sc)] {
        assert_eq!(c.call(&b, "FileNode/changes", json!({ "sinceState": st })).await["type"], "cannotCalculateChanges", "{}", c.user);
    }
    // Groups from elsewhere are as old as the last sign-in there, and off.
    let a = id_of(&s, AMY).await;
    for source in ["oidc", "ldap"] {
        s.state.db.set_account_groups(a, source, &["team".into()]).await.unwrap();
    }
    assert_eq!(reads(AMY).await, 403);

    // Off the list it's hidden, not forgotten.
    let sc = state(&cal).await;
    assert_eq!(admin.list(&[]).await, 200);
    assert_eq!((reads(CAL).await, with().await), (403, Value::Null));
    assert_eq!(cal.call(&b, "FileNode/changes", json!({ "sinceState": sc })).await["type"], "cannotCalculateChanges");
    assert!(groups(&bob, json!({})).await.is_empty());
    assert_eq!(admin.list(&["Team"]).await, 200);
    assert_eq!((reads(CAL).await, with().await), (200, json!({&team: full()})));
    // A move in one's own files keeps it, a copy doesn't have it.
    assert_eq!(dav(&s, BOB, "MOVE", &at("top/shared"), &[("destination", &at("moved"))], "").await.0, 201);
    assert_eq!(dav(&s, CAL, "GET", &at("moved/a.txt"), &[], "").await.0, 200);
    assert_eq!(dav(&s, BOB, "COPY", &at("moved"), &[("destination", &at("copied"))], "").await.0, 201);
    assert_eq!(dav(&s, CAL, "GET", &at("copied/a.txt"), &[], "").await.0, 403);
    // An account that shares nothing any more, or is zero-access by now.
    sqlx::query("INSERT INTO za_accounts (account_id, version, public_key, mode, updated) VALUES ($1, 1, '', 'open', 0)").bind(id_of(&s, BOB).await).execute(&s.state.db.pool).await.unwrap();
    assert_eq!(dav(&s, CAL, "GET", &at("moved/a.txt"), &[], "").await.0, 403);
}

/// `dav.file_sharing_sso_hours` (src/dav/outside_groups.rs): what single
/// sign-on said of someone counts for that long, and not a moment more.
#[tokio::test]
async fn single_sign_on_groups_count_for_a_time() {
    let s = server(true).await;
    fill(&s).await;
    let admin = Admin::new(&s).await;
    let (bob, amy) = (Client { s: &s, user: BOB }, Client { s: &s, user: AMY });
    let b = format!("a{}", id_of(&s, BOB).await);
    let (a, c) = (id_of(&s, AMY).await, id_of(&s, CAL).await);
    let reads = async |who: &str| dav(&s, who, "GET", &at("top/shared/a.txt"), &[], "").await.0;
    let now = || picacho_server::time::Utc::now().timestamp();
    let told = async |who: i64, at: i64| s.state.db.set_account_groups_told(who, "oidc", &["Team".into()], at).await.unwrap();
    let hours = async |h: u32| {
        let mut v = admin.send("GET", "/settings", Value::Null).await.1["settings"].clone();
        v["dav"]["file_sharing_sso_hours"] = json!(h);
        admin.send("PUT", "/settings", v).await.0
    };
    let mut v = (*s.state.settings()).clone();
    v.auth.oidc.enabled = true;
    v.auth.oidc.issuer = "https://id.example.test/".into();
    v.auth.oidc.client_id = "mail".into();
    s.state.save_settings(v).await.unwrap();
    assert_eq!(admin.list(&["team"]).await, 200);
    s.state.db.set_oidc_sub(a, "https://id.example.test|amy").await.unwrap();
    told(a, now()).await;
    told(c, now()).await;
    let id = bob.tree(&b).await["top/shared"]["id"].as_str().unwrap().to_string();
    let team = bob.call(&format!("a{}", id_of(&s, BOB).await), "Principal/query", json!({"filter": {"type": "group"}})).await["ids"][0].as_str().unwrap().to_string();
    let with_team = json!({"update": {&id: {"shareWith": {&team: {"mayRead": true}}}}});
    assert_eq!(bob.call(&b, "FileNode/set", with_team).await["notUpdated"], Value::Null);

    // Off unless set, and within bounds.
    assert_eq!(reads(AMY).await, 403);
    assert_eq!(hours(721).await, 400);
    assert_eq!(hours(2).await, 200);
    assert_eq!(reads(AMY).await, 200);
    assert_eq!(reads(CAL).await, 403, "never linked to the provider");
    assert!(amy.tree(&b).await.contains_key("top/shared/a.txt"));

    // Her own share keeps her in the account, so its state has to tell her.
    share(&s, "private", &[(AMY, READ)]).await;
    let state = async || amy.call(&b, "FileNode/get", json!({"ids": []})).await["state"].clone();
    let before = state().await;
    let changes = async |since: Value| amy.call(&b, "FileNode/changes", json!({ "sinceState": since })).await["type"].clone();
    assert_eq!(changes(before.clone()).await, Value::Null);
    // Two hours after the provider last said so it's over, on its own.
    told(a, now() - 7201).await;
    assert_eq!(reads(AMY).await, 403);
    assert!(!amy.tree(&b).await.contains_key("top/shared/a.txt"));
    assert_eq!(changes(before).await, "cannotCalculateChanges");
    // Said again, it's back, and she hears of that too.
    let before = state().await;
    for age in [7000, 7300] {
        // As an app's token says it, a newer one and then an older.
        s.state.db.add_account_groups(a, "oidc", &["Team".into(), "more".into()], now() - age).await.unwrap();
        assert_eq!(reads(AMY).await, 200);
    }
    assert_eq!(changes(before).await, "cannotCalculateChanges");
    assert_eq!(changes(state().await).await, Value::Null, "told once");

    // She left there: the next sign-in says so, and it ends at once.
    s.state.db.set_account_groups_told(a, "oidc", &["other".into()], now()).await.unwrap();
    assert_eq!(reads(AMY).await, 403);
    told(a, now()).await;
    assert_eq!(reads(AMY).await, 200);
    // Groups of no known age, another provider's people, the provider off.
    sqlx::query("UPDATE account_groups SET told_at = 0").execute(&s.state.db.pool).await.unwrap();
    assert_eq!(reads(AMY).await, 403);
    told(a, now()).await;
    s.state.db.set_oidc_sub(a, "https://old.example.test|amy").await.unwrap();
    assert_eq!(reads(AMY).await, 403);
    s.state.db.set_oidc_sub(a, "https://id.example.test|amy").await.unwrap();
    assert_eq!(reads(AMY).await, 200);
    let mut v = (*s.state.settings()).clone();
    v.auth.oidc.enabled = false;
    s.state.save_settings(v.clone()).await.unwrap();
    assert_eq!(reads(AMY).await, 403);
    v.auth.oidc.enabled = true;
    s.state.save_settings(v).await.unwrap();
    assert_eq!(reads(AMY).await, 200);

    // A share made when she may have left tells her nothing about it.
    let heard = async || amy.call(&format!("a{a}"), "ShareNotification/get", json!({"ids": null})).await["list"].as_array().unwrap().len();
    let set = async |folder: &str, patch: Value| {
        let id = bob.tree(&b).await[folder]["id"].as_str().unwrap().to_string();
        assert_eq!(bob.call(&b, "FileNode/set", json!({"update": {&id: patch}})).await["notUpdated"], Value::Null);
    };
    let n = heard().await;
    set("top/shared/in", json!({"shareWith": {&team: {"mayRead": true}}})).await;
    assert_eq!(heard().await, n + 1);
    told(a, now() - 7201).await;
    set("private", json!({format!("shareWith/{team}"): {"mayRead": true}})).await;
    assert_eq!(heard().await, n + 1);

    // Off again.
    told(a, now()).await;
    assert_eq!(reads(AMY).await, 200);
    assert_eq!(hours(0).await, 200);
    assert_eq!(reads(AMY).await, 403);
}

/// A database from before groups had an age: what it says of them counts
/// for nothing until the provider says it again.
#[tokio::test]
async fn groups_from_before_have_no_age() {
    let s = server(true).await;
    let a = id_of(&s, AMY).await;
    s.state.db.set_account_groups(a, "oidc", &["team".into()]).await.unwrap();
    sqlx::query("ALTER TABLE account_groups DROP COLUMN told_at").execute(&s.state.db.pool).await.unwrap();
    sqlx::query("DROP TABLE dav_group_seen").execute(&s.state.db.pool).await.unwrap();
    picacho_server::dbx::migrate(&s.state.db, false).await.unwrap();
    assert_eq!(sqlx::query_scalar::<_, i64>("SELECT told_at FROM account_groups").fetch_all(&s.state.db.pool).await.unwrap(), [0]);
    assert_eq!(sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM dav_group_seen").fetch_one(&s.state.db.pool).await.unwrap(), 0);
    assert_eq!(s.state.db.account_groups(a).await.unwrap(), ["team"]);
}

/// The same over WebDAV: groups as principals in ACLs (RFC 3744).
#[tokio::test]
async fn webdav_acls_name_groups() {
    let s = server(true).await;
    fill(&s).await;
    let admin = Admin::new(&s).await;
    assert_eq!(admin.list(&["Team", "Board"]).await, 200);
    admin.groups(AMY, &["team"]).await;
    // Lookups between people off: sharing is what makes them known.
    let mut v = (*s.state.settings()).clone();
    v.dav.free_busy_lookup = false;
    s.state.save_settings(v).await.unwrap();
    let ask = |props: &str| format!("<D:propfind xmlns:D=\"DAV:\"><D:prop>{props}</D:prop></D:propfind>");
    let href_in = |body: &str| body.split("/dav/principals/groups/").nth(1).map(|x| format!("groups/{}", x.split('/').next().unwrap()));

    // Found by searching, and by who's in it.
    let search = "<D:principal-property-search xmlns:D=\"DAV:\"><D:property-search><D:prop><D:displayname/></D:prop><D:match>tea</D:match></D:property-search><D:prop><D:displayname/></D:prop></D:principal-property-search>";
    let (status, body) = dav(&s, BOB, "REPORT", "/dav/principals/", &[], search).await;
    assert!(status == 207 && body.contains(">Team<") && !body.contains("Board"), "{body}");
    let team = href_in(&body).unwrap();
    let member = ask("<D:group-membership/>");
    let (_, body) = dav(&s, AMY, "PROPFIND", &format!("/dav/principals/{AMY}/"), &[("depth", "0")], &member).await;
    assert_eq!(href_in(&body).as_ref(), Some(&team), "{body}");
    assert_eq!(href_in(&dav(&s, BOB, "PROPFIND", &format!("/dav/principals/{BOB}/"), &[("depth", "0")], &member).await.1), None);
    let (status, body) = dav(&s, BOB, "PROPFIND", &format!("/dav/principals/{team}/"), &[("depth", "0")], &ask("<D:resourcetype/><D:displayname/><D:group-member-set/>")).await;
    assert!(status == 207 && body.contains("<D:principal/>") && body.contains(">Team<") && body.contains("404") && !body.contains(AMY), "{body}");
    assert_eq!(dav(&s, BOB, "PROPFIND", "/dav/principals/groups/G00/", &[("depth", "0")], "").await.0, 404);
    assert_eq!(dav(&s, BOB, "PROPPATCH", &format!("/dav/principals/{team}/"), &[], "").await.0, 403);

    assert_eq!(dav(&s, AMY, "PROPFIND", &format!("/dav/principals/{BOB}/"), &[("depth", "0")], "").await.0, 403);
    share(&s, "top/shared", &[(&team, WRITE), (CAL, READ)]).await;
    assert_eq!(dav(&s, AMY, "PUT", &at("top/shared/n.txt"), &[], "x").await.0, 201);
    assert_eq!(dav(&s, AMY, "PROPFIND", &format!("/dav/principals/{BOB}/"), &[("depth", "0")], "").await.0, 207);
    assert!(dav(&s, AMY, "PROPFIND", "/dav/files/", &[("depth", "1")], "").await.1.contains(&at("")));
    // The owner's app reads it, also from below, and can send it back.
    let (_, body) = dav(&s, BOB, "PROPFIND", &at("top/shared/in"), &[("depth", "0")], &ask("<D:acl/>")).await;
    assert!(body.contains(&team) && body.contains(CAL) && body.matches("<D:inherited>").count() == 2, "{body}");
    let (_, body) = dav(&s, BOB, "PROPFIND", &at("top/shared"), &[("depth", "0")], &ask("<D:acl/>")).await;
    let again = format!("<D:acl xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\">{}</D:acl>", body.split_once("<D:acl>").unwrap().1.split_once("</D:acl>").unwrap().0);
    let r = dav(&s, BOB, "ACL", &at("top/shared"), &[], &again).await;
    assert_eq!(r.0, 200, "{} {again}", r.1);
    assert_eq!(dav(&s, AMY, "PUT", &at("top/shared/n.txt"), &[], "x").await.0, 204);
    let set = "<D:acl-principal-prop-set xmlns:D=\"DAV:\"><D:prop><D:displayname/></D:prop></D:acl-principal-prop-set>";
    let (status, body) = dav(&s, BOB, "REPORT", &at("top/shared"), &[], set).await;
    assert!(status == 207 && body.contains(">Team<") && body.contains(">Cal<"), "{body}");

    // Refused, and then nothing is changed.
    for (path, who, why) in [
        (at("top/shared"), "groups/G00", "recognized-principal"),
        (format!("/dav/calendars/{BOB}/default/"), team.as_str(), "allowed-principal"),
    ] {
        let (status, body) = dav(&s, BOB, "ACL", &path, &[], &acl(&[(who, READ)])).await;
        assert!(status == 403 && body.contains(why), "{path}: {status} {body}");
    }
    assert_eq!(dav(&s, BOB, "ACL", &at("top/shared"), &[], &acl(&[(&team, READ), (&team, WRITE)])).await.0, 403);
    assert_eq!(dav(&s, AMY, "ACL", &at("top/shared"), &[], &acl(&[(&team, READ)])).await.0, 403);
    assert_eq!(dav(&s, AMY, "PUT", &at("top/shared/n.txt"), &[], "x").await.0, 204);
    // An ACL without it takes it away.
    share(&s, "top/shared", &[(CAL, READ)]).await;
    assert_eq!(dav(&s, AMY, "GET", &at("top/shared/a.txt"), &[], "").await.0, 403);
    assert_eq!(dav(&s, CAL, "GET", &at("top/shared/a.txt"), &[], "").await.0, 200);
}
