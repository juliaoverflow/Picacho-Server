//! JMAP files and contacts as the Picacho app uses them: attachments kept
//! on the server and attached from it (FileNode, src/sync/jmap/filenode.rs
//! in the app), over the same files WebDAV serves; and contacts whose
//! further fields (src/sync/jscal/card_fields.rs there) survive edits over
//! JMAP and CardDAV.
use picacho_server::config::Config;
use picacho_server::state::{AppState, State};
use serde_json::{json, Value};
use std::net::SocketAddr;

const PW: &str = "Correct-Horse-9";
const BOB: &str = "bob@example.test";
const AMY: &str = "amy@example.test";
const FILENODE: &str = "urn:ietf:params:jmap:filenode";

struct Srv {
    state: State,
    web: SocketAddr,
    _dir: tempfile::TempDir,
}

async fn server() -> Srv {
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
    state.save_settings(s).await.unwrap();
    let d = state.db.create_domain("example.test", "local", "").await.unwrap();
    let hash = picacho_server::auth::hash_password(PW).unwrap();
    state.db.create_account(BOB, d, &hash, "Bob", "user", 0).await.unwrap();
    state.db.create_account(AMY, d, &hash, "Amy", "user", 0).await.unwrap();
    let web = picacho_server::web::serve(state.clone(), "127.0.0.1:0".parse().unwrap()).await.unwrap();
    Srv { state, web, _dir: dir }
}

/// Someone signed in over JMAP and WebDAV.
struct Client<'a> {
    s: &'a Srv,
    user: &'a str,
    account: String,
    http: reqwest::Client,
}

impl<'a> Client<'a> {
    async fn new(s: &'a Srv, user: &'a str) -> Self {
        let mut c = Client { s, user, account: String::new(), http: reqwest::Client::new() };
        c.account = c.session().await["primaryAccounts"][FILENODE].as_str().expect("files on").to_string();
        c
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{path}", self.s.web)
    }

    async fn session(&self) -> Value {
        self.http.get(self.url("/.well-known/jmap")).basic_auth(self.user, Some(PW)).send().await.unwrap().json().await.unwrap()
    }

    async fn calls(&self, calls: Value) -> Vec<Value> {
        let using = json!(["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail", "urn:ietf:params:jmap:blob", "urn:ietf:params:jmap:quota", "urn:ietf:params:jmap:contacts", FILENODE]);
        let r = self.http.post(self.url("/jmap/api")).basic_auth(self.user, Some(PW)).json(&json!({"using": using, "methodCalls": calls})).send().await.unwrap();
        assert_eq!(r.status(), 200);
        let v: Value = r.json().await.unwrap();
        v["methodResponses"].as_array().unwrap().clone()
    }

    /// One call for the account; its answer, or the method error.
    async fn call(&self, name: &str, mut args: Value) -> Value {
        args["accountId"] = json!(self.account);
        let r = self.calls(json!([[name, args, "0"]])).await;
        r[0][1].clone()
    }

    async fn upload(&self, data: &[u8]) -> String {
        let r = self.http.post(self.url(&format!("/jmap/upload/{}/", self.account))).basic_auth(self.user, Some(PW)).header("content-type", "application/pdf").body(data.to_vec()).send().await.unwrap();
        assert_eq!(r.status(), 201);
        r.json::<Value>().await.unwrap()["blobId"].as_str().unwrap().to_string()
    }

    async fn download(&self, blob: &str) -> (u16, Vec<u8>) {
        let r = self.http.get(self.url(&format!("/jmap/download/{}/{blob}/x?type=application/pdf", self.account))).basic_auth(self.user, Some(PW)).send().await.unwrap();
        (r.status().as_u16(), r.bytes().await.unwrap().to_vec())
    }

    /// A WebDAV request on one's own files; the status and body.
    async fn dav(&self, method: &str, path: &str, headers: &[(&str, &str)], body: &str) -> (u16, String) {
        let mut r = self.http.request(method.parse().unwrap(), self.url(&format!("/dav/files/{}/{path}", self.user))).basic_auth(self.user, Some(PW)).body(body.to_string());
        for (k, v) in headers {
            r = r.header(*k, *v);
        }
        let r = r.send().await.unwrap();
        (r.status().as_u16(), r.text().await.unwrap())
    }

    /// The nodes there are, by path.
    async fn tree(&self) -> std::collections::BTreeMap<String, Value> {
        let v = self.call("FileNode/get", json!({"ids": null})).await;
        let list = v["list"].as_array().unwrap_or_else(|| panic!("{v}"));
        let by_id = |id: &Value| list.iter().find(|n| n["id"] == *id);
        list.iter()
            .map(|n| {
                let mut path = n["name"].as_str().unwrap().to_string();
                let mut at = &n["parentId"];
                while let Some(p) = by_id(at) {
                    path = format!("{}/{path}", p["name"].as_str().unwrap());
                    at = &p["parentId"];
                }
                (path, n.clone())
            })
            .collect()
    }

    async fn state(&self) -> String {
        self.call("FileNode/get", json!({"ids": []})).await["state"].as_str().unwrap().to_string()
    }

    /// Make directories and files (`name/` or `name`, one level) at the top.
    async fn make(&self, names: &[&str]) -> Vec<String> {
        let blob = self.upload(b"text").await;
        let mut create = json!({});
        for (i, n) in names.iter().enumerate() {
            create[format!("c{i}")] = match n.strip_suffix('/') {
                Some(d) => json!({"@type": "Directory", "name": d}),
                None => json!({"@type": "File", "name": n, "blobId": blob, "mediaType": "text/plain"}),
            };
        }
        let v = self.call("FileNode/set", json!({ "create": create })).await;
        (0..names.len()).map(|i| v["created"][format!("c{i}")]["id"].as_str().unwrap_or_else(|| panic!("{v}")).to_string()).collect()
    }
}

fn list(v: &Value) -> Vec<String> {
    v.as_array().unwrap_or_else(|| panic!("{v}")).iter().map(|x| x.as_str().unwrap().to_string()).collect()
}

/// *Keep on Server* and *Attach from Server Files*, call by call.
#[tokio::test]
async fn attachments_are_kept_and_attached() {
    let s = server().await;
    let bob = Client::new(&s, BOB).await;
    let session = bob.session().await;
    assert_eq!(session["capabilities"][FILENODE], json!({}));
    let caps = &session["accounts"][&bob.account]["accountCapabilities"][FILENODE];
    assert_eq!(caps["mayCreateTopLevelFileNode"], true);
    assert!(caps["maxSizeFileNodeName"].as_u64().unwrap() >= 100);
    assert!(caps["supportedNodeTypes"].as_array().unwrap().contains(&json!("File")));
    assert!(caps["fileNodeQuerySortOptions"].as_array().unwrap().contains(&json!("modified")));

    let blob = bob.upload(b"%PDF-1.7 one").await;
    let v = bob.call("FileNode/query", json!({"filter": {"role": "documents"}, "limit": 1})).await;
    assert_eq!(v["ids"], json!([]));
    let attachments = json!({"create": {"d": {"@type": "Directory", "name": "Mail Attachments", "parentId": null}}});
    let v = bob.call("FileNode/set", attachments.clone()).await;
    let dir = v["created"]["d"]["id"].as_str().unwrap_or_else(|| panic!("{v}")).to_string();
    // The next time it's there, and the app takes its id from the error.
    let v = bob.call("FileNode/set", attachments).await;
    assert_eq!((&v["notCreated"]["d"]["type"], &v["notCreated"]["d"]["existingId"]), (&json!("alreadyExists"), &json!(dir)));

    let keep = json!({"onExists": "rename", "create": {"f": {"@type": "File", "name": "Report.pdf", "parentId": dir, "blobId": blob, "mediaType": "application/pdf"}}});
    let v = bob.call("FileNode/set", keep.clone()).await;
    let made = &v["created"]["f"];
    assert!(made["id"].is_string() && made.get("name").is_none(), "{v}");
    assert_eq!((&made["size"], &made["executable"]), (&json!(12), &json!(false)));
    let v = bob.call("FileNode/set", keep).await;
    assert_eq!(v["created"]["f"]["name"], "Report (2).pdf", "{v}");

    // The same files over WebDAV.
    let (status, body) = bob.dav("GET", "Mail%20Attachments/Report%20(2).pdf", &[], "").await;
    assert_eq!((status, body.as_str()), (200, "%PDF-1.7 one"));
    assert_eq!(bob.dav("PUT", "Mail%20Attachments/notes.txt", &[("content-type", "text/plain; charset=utf-8")], "over WebDAV").await.0, 201);

    let v = bob.call("FileNode/query", json!({"filter": {"nodeType": "File"}, "limit": 200, "sort": [{"property": "modified", "isAscending": false}]})).await;
    assert_eq!(list(&v["ids"]).len(), 3, "{v}");
    let v = bob.call("FileNode/get", json!({"ids": v["ids"], "properties": ["id", "name", "size", "mediaType", "blobId"]})).await;
    let notes = v["list"].as_array().unwrap().iter().find(|n| n["name"] == "notes.txt").unwrap();
    assert_eq!((&notes["size"], &notes["mediaType"], &notes["@type"]), (&json!(11), &json!("text/plain"), &json!("File")));
    assert!(notes.get("parentId").is_none());
    assert_eq!(bob.download(notes["blobId"].as_str().unwrap()).await, (200, b"over WebDAV".to_vec()));

    let v = bob.call("Quota/get", json!({"ids": null})).await;
    let q = v["list"].as_array().unwrap().iter().find(|q| q["types"].as_array().unwrap().contains(&json!("FileNode"))).unwrap();
    assert_eq!(q["used"], 12 + 12 + 11);
}

#[tokio::test]
async fn webdav_changes_are_seen() {
    let s = server().await;
    let bob = Client::new(&s, BOB).await;
    let start = bob.state().await;
    let b = &bob;
    let since = |st: String| async move { b.call("FileNode/changes", json!({ "sinceState": st })).await };
    assert_eq!(bob.dav("MKCOL", "d", &[], "").await.0, 201);
    assert_eq!(bob.dav("PUT", "d/a.txt", &[], "one").await.0, 201);
    let t = bob.tree().await;
    let (d, a) = (t["d"]["id"].clone(), t["d/a.txt"].clone());
    let v = since(start.clone()).await;
    assert_eq!((&v["created"], &v["updated"], &v["destroyed"]), (&json!([d, a["id"]]), &json!([]), &json!([])));

    // Other content is another blob; the file is the same node. Written in
    // the second it was made, it's still a change to a client that has it.
    let state = v["newState"].as_str().unwrap().to_string();
    assert_eq!(bob.dav("PUT", "d/a.txt", &[], "two").await.0, 204);
    let v = since(state.clone()).await;
    assert_eq!((&v["created"], &v["updated"]), (&json!([]), &json!([a["id"]])));
    let now = bob.tree().await["d/a.txt"].clone();
    assert_eq!(now["id"], a["id"]);
    assert_eq!(bob.download(now["blobId"].as_str().unwrap()).await, (200, b"two".to_vec()));
    assert_eq!(bob.download(a["blobId"].as_str().unwrap()).await.0, 404);
    assert_eq!(bob.dav("DELETE", "d/a.txt", &[], "").await.0, 204);
    let v = since(state).await;
    assert_eq!((&v["created"], &v["updated"], &v["destroyed"]), (&json!([]), &json!([]), &json!([a["id"]])));

    // A WebDAV MOVE makes new nodes; both ends are told.
    assert_eq!(bob.dav("PUT", "d/b.txt", &[], "b").await.0, 201);
    let (state, before) = (bob.state().await, bob.tree().await);
    let to = format!("/dav/files/{BOB}/e");
    assert_eq!(bob.dav("MOVE", "d", &[("destination", &to)], "").await.0, 201);
    let (v, after) = (since(state).await, bob.tree().await);
    assert_eq!(after.keys().collect::<Vec<_>>(), ["e", "e/b.txt"]);
    let sorted = |v: &Value| {
        let mut l = list(v);
        l.sort();
        l
    };
    assert_eq!(sorted(&v["created"]), sorted(&json!([after["e"]["id"], after["e/b.txt"]["id"]])));
    assert_eq!(sorted(&v["destroyed"]), sorted(&json!([before["d"]["id"], before["d/b.txt"]["id"]])));
    let v = since(start).await;
    assert_eq!(sorted(&v["created"]).len(), 2);
    assert_eq!(v["destroyed"], json!([]));
    assert_eq!(bob.call("FileNode/changes", json!({"sinceState": "nonsense"})).await["type"], "cannotCalculateChanges");
}

#[tokio::test]
async fn nodes_are_renamed_moved_and_removed() {
    let s = server().await;
    let bob = Client::new(&s, BOB).await;
    let ids = bob.make(&["one", "two", "d/"]).await;
    let (one, two, d) = (&ids[0], &ids[1], &ids[2]);
    let state = bob.state().await;
    // Swap two names, and move one of the files into a directory made here.
    let v = bob.call("FileNode/set", json!({
        "create": {"n": {"@type": "Directory", "name": "new", "parentId": d}},
        "update": {one: {"name": "two", "parentId": "#n"}, two: {"name": "one"}},
    })).await;
    assert_eq!((&v["notCreated"], &v["notUpdated"]), (&Value::Null, &Value::Null), "{v}");
    let v = bob.call("FileNode/set", json!({"update": {one: {"parentId": null}, two: {"name": "x"}}})).await;
    assert_eq!(v["notUpdated"], Value::Null, "{v}");
    let v = bob.call("FileNode/set", json!({"update": {one: {"name": "x"}, two: {"name": "two"}}})).await;
    assert_eq!(v["notUpdated"], Value::Null, "{v}");
    let t = bob.tree().await;
    assert_eq!(t.keys().collect::<Vec<_>>(), ["d", "d/new", "two", "x"]);
    assert_eq!((&t["x"]["id"], &t["two"]["id"]), (&json!(one), &json!(two)), "nodes keep their ids");
    assert_eq!(bob.dav("GET", "x", &[], "").await, (200, "text".into()));
    let v = bob.call("FileNode/changes", json!({ "sinceState": state })).await;
    assert_eq!((list(&v["created"]).len(), list(&v["updated"]).len(), list(&v["destroyed"]).len()), (1, 2, 0), "{v}");

    // Into itself; not empty; whole; what isn't there.
    let v = bob.call("FileNode/set", json!({"update": {d: {"parentId": t["d/new"]["id"]}}})).await;
    assert_eq!(v["notUpdated"][d]["type"], "invalidProperties");
    let v = bob.call("FileNode/set", json!({"destroy": [d, "f999999", "nonsense"]})).await;
    assert_eq!(v["notDestroyed"][d]["type"], "nodeHasChildren", "{v}");
    assert_eq!((&v["notDestroyed"]["f999999"]["type"], &v["notDestroyed"]["nonsense"]["type"]), (&json!("notFound"), &json!("notFound")));
    let v = bob.call("FileNode/set", json!({"destroy": [d], "onDestroyRemoveChildren": true})).await;
    assert_eq!(list(&v["destroyed"]), [d.clone(), t["d/new"]["id"].as_str().unwrap().to_string()]);
    assert_eq!(bob.dav("PROPFIND", "d", &[("depth", "0")], "").await.0, 404);

    // Replaced: the old node is destroyed, the new one has its name.
    let blob = bob.upload(b"newer").await;
    let v = bob.call("FileNode/set", json!({"onExists": "replace", "create": {"f": {"@type": "File", "name": "x", "blobId": blob}}})).await;
    assert_eq!(v["destroyed"], json!([one]), "{v}");
    assert_eq!(v["created"]["f"]["mediaType"], "application/octet-stream");
    assert_eq!(bob.dav("GET", "x", &[], "").await.1, "newer");
    // Used space follows.
    assert_eq!(s.state.db.dav_principal(BOB).await.unwrap().unwrap().used_bytes, 4 + 5);
}

#[tokio::test]
async fn properties_are_kept_and_checked() {
    let s = server().await;
    let bob = Client::new(&s, BOB).await;
    let ids = bob.make(&["f.sh", "docs/"]).await;
    let (f, d) = (&ids[0], &ids[1]);
    let v = bob.call("FileNode/set", json!({"update": {
        f: {"modified": "2020-01-02T03:04:05.25Z", "created": "2019-01-01T00:00:00Z", "executable": true, "mediaType": "text/x-sh"},
        d: {"role": "documents", "isSubscribed": false, "blobId": null},
    }})).await;
    assert_eq!(v["notUpdated"], Value::Null, "{v}");
    // Renaming leaves `modified` as it is (§11.1).
    bob.call("FileNode/set", json!({"update": {f: {"name": "g.sh"}}})).await;
    let t = bob.tree().await;
    let g = &t["g.sh"];
    assert_eq!((&g["modified"], &g["created"]), (&json!("2020-01-02T03:04:05.25Z"), &json!("2019-01-01T00:00:00Z")));
    assert_eq!((&g["executable"], &g["mediaType"]), (&json!(true), &json!("text/x-sh")));
    assert_eq!((&t["docs"]["role"], &t["docs"]["isSubscribed"]), (&json!("documents"), &json!(false)));
    assert_eq!(bob.call("FileNode/query", json!({"filter": {"role": "documents"}})).await["ids"], json!([d]));
    // A WebDAV copy of the directory doesn't have its role; a PUT modifies.
    let to = format!("/dav/files/{BOB}/copy");
    assert_eq!(bob.dav("COPY", "docs", &[("destination", &to)], "").await.0, 201);
    assert_eq!(bob.dav("PUT", "g.sh", &[], "changed").await.0, 204);
    let t = bob.tree().await;
    assert_eq!(t["copy"]["role"], Value::Null);
    assert_ne!(t["g.sh"]["modified"], json!("2020-01-02T03:04:05.25Z"));
    assert_eq!(t["g.sh"]["executable"], true);

    let blob = bob.upload(b"b").await;
    let file = |more: Value| {
        let mut o = json!({"@type": "File", "name": "n", "blobId": blob});
        for (k, v) in more.as_object().unwrap() {
            o[k] = v.clone();
        }
        o
    };
    let long = "n".repeat(256);
    for (bad, kind) in [
        (json!({"@type": "SymLink", "name": "n"}), "invalidProperties"),
        (json!({"@type": "SymLink", "name": "n", "target": null}), "invalidProperties"),
        (json!({"@type": "SymLink", "name": "n", "target": "x"}), "invalidProperties"),
        (json!({"@type": "SymLink", "name": "n", "target": []}), "invalidProperties"),
        (json!({"@type": "SymLink", "name": "n", "target": ["a/b"]}), "invalidProperties"),
        (json!({"@type": "SymLink", "name": "n", "target": ["a", ""]}), "invalidProperties"),
        (json!({"@type": "SymLink", "name": "n", "target": ["x"], "blobId": blob}), "invalidProperties"),
        (json!({"@type": "Pipe", "name": "n"}), "invalidProperties"),
        (file(json!({"target": ["x"]})), "invalidProperties"),
        (json!({"name": "n", "blobId": blob}), "invalidProperties"),
        (json!({"@type": "Directory", "name": "n", "blobId": blob}), "invalidProperties"),
        (json!({"@type": "File", "name": "n"}), "invalidProperties"),
        (file(json!({"name": ".."})), "invalidProperties"),
        (file(json!({"name": "../../etc/passwd"})), "invalidProperties"),
        (file(json!({"name": "a/b"})), "invalidProperties"),
        (file(json!({"name": "a\\b"})), "invalidProperties"),
        (file(json!({"name": "a\u{0}"})), "invalidProperties"),
        (file(json!({"name": "e\u{301}"})), "invalidProperties"),
        (file(json!({ "name": long })), "invalidProperties"),
        (file(json!({"parentId": f})), "invalidProperties"),
        (file(json!({"parentId": "f999999"})), "invalidProperties"),
        (file(json!({"parentId": "#nothing"})), "invalidProperties"),
        (file(json!({"mediaType": "text/plain; charset=utf-8"})), "invalidProperties"),
        (file(json!({"modified": "yesterday"})), "invalidProperties"),
        (file(json!({"size": 99})), "invalidProperties"),
        (file(json!({"role": "trash"})), "invalidProperties"),
        (file(json!({"colour": "red"})), "invalidProperties"),
        (file(json!({"id": "f1"})), "invalidProperties"),
        (file(json!({"blobId": "u999999"})), "blobNotFound"),
        (json!({"@type": "Directory", "name": "n", "shareWith": {"P2": {"mayRead": true}}}), "forbidden"),
        (json!({"@type": "Directory", "name": "n", "role": "documents"}), "alreadyExists"),
        (json!({"@type": "Directory", "name": "n", "role": "home"}), "forbidden"),
        (json!("nonsense"), "invalidProperties"),
    ] {
        let v = bob.call("FileNode/set", json!({"create": {"c": bad}})).await;
        assert_eq!(v["notCreated"]["c"]["type"], kind, "{bad}: {v}");
    }
    let v = bob.call("FileNode/set", json!({"update": {f: {"@type": "Directory"}, d: {"name": "other"}}})).await;
    assert_eq!((&v["notUpdated"][f]["type"], &v["notUpdated"][d]["type"]), (&json!("invalidProperties"), &json!("forbidden")), "{v}");
    let v = bob.call("FileNode/set", json!({"update": {f: {"name": "other"}}, "destroy": [f]})).await;
    assert_eq!((&v["notUpdated"][f]["type"], &v["destroyed"]), (&json!("willDestroy"), &json!([f])));
    assert_eq!(bob.call("FileNode/set", json!({"onExists": "newest"})).await["type"], "invalidArguments");
    assert_eq!(bob.call("FileNode/get", json!({"ids": [], "properties": ["colour"]})).await["type"], "invalidArguments");
    // Nothing of it was made.
    assert_eq!(bob.tree().await.keys().collect::<Vec<_>>(), ["copy", "docs"]);
}

#[tokio::test]
async fn files_are_their_owners() {
    let s = server().await;
    let (bob, amy) = (Client::new(&s, BOB).await, Client::new(&s, AMY).await);
    let f = bob.make(&["secret.txt"]).await.remove(0);
    let blob = bob.tree().await["secret.txt"]["blobId"].as_str().unwrap().to_string();
    let upload = bob.upload(b"mine").await;
    // Not by node id, nor by either kind of blob id, nor through his account.
    assert_eq!(amy.call("FileNode/get", json!({"ids": [f]})).await["notFound"], json!([f]));
    let v = amy.call("FileNode/set", json!({"update": {&f: {"name": "x"}}, "destroy": [f], "create": {
        "a": {"@type": "File", "name": "a", "blobId": blob}, "b": {"@type": "File", "name": "b", "blobId": upload}, "c": {"@type": "Directory", "name": "c", "parentId": f},
    }})).await;
    assert_eq!((&v["created"], &v["updated"], &v["destroyed"]), (&Value::Null, &Value::Null, &Value::Null), "{v}");
    assert_eq!((&v["notCreated"]["a"]["type"], &v["notCreated"]["a"]["notFound"]), (&json!("blobNotFound"), &json!([blob])));
    assert_eq!(amy.download(&blob).await.0, 404);
    let r = amy.calls(json!([
        ["FileNode/get", {"accountId": bob.account, "ids": null}, "0"],
        ["FileNode/copy", {"accountId": amy.account, "fromAccountId": bob.account, "create": {"c": {"id": f}}}, "1"],
    ])).await;
    assert_eq!((&r[0][1]["type"], &r[1][1]["type"]), (&json!("accountNotFound"), &json!("fromAccountNotFound")));
    // His own blobs can be named again: the same content, under another node.
    let v = bob.call("FileNode/set", json!({"create": {"c": {"@type": "File", "name": "again", "blobId": blob}}})).await;
    assert_eq!(v["created"]["c"]["size"], 4, "{v}");

    // A read-only token reads.
    let acc = s.state.db.dav_principal(BOB).await.unwrap().unwrap().account_id.unwrap();
    let (secret, hash, prefix) = picacho_server::auth::generate_token();
    s.state.db.create_token(acc, "ro", &hash, &prefix, "jmap:read", None).await.unwrap();
    let body = json!({"using": [FILENODE], "methodCalls": [["FileNode/get", {"accountId": bob.account, "ids": null}, "0"], ["FileNode/set", {"accountId": bob.account, "destroy": [f]}, "1"]]});
    let v: Value = bob.http.post(bob.url("/jmap/api")).bearer_auth(&secret).json(&body).send().await.unwrap().json().await.unwrap();
    assert_eq!(v["methodResponses"][0][1]["list"].as_array().unwrap().len(), 2, "{v}");
    assert_eq!(v["methodResponses"][1][1]["type"], "forbidden");
}

#[tokio::test]
async fn locks_and_quota_hold() {
    let s = server().await;
    let bob = Client::new(&s, BOB).await;
    let ids = bob.make(&["held.txt", "d/"]).await;
    let lock = "<D:lockinfo xmlns:D=\"DAV:\"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockinfo>";
    assert_eq!(bob.dav("LOCK", "held.txt", &[], lock).await.0, 200);
    let blob = bob.upload(b"new").await;
    let v = bob.call("FileNode/set", json!({"update": {&ids[0]: {"blobId": blob}}})).await;
    assert_eq!(v["notUpdated"][&ids[0]]["type"], "forbidden", "{v}");
    let v = bob.call("FileNode/set", json!({"destroy": [ids[0]]})).await;
    assert_eq!(v["notDestroyed"][&ids[0]]["type"], "forbidden", "{v}");
    let v = bob.call("FileNode/set", json!({"onExists": "replace", "create": {"c": {"@type": "File", "name": "held.txt", "blobId": blob}}})).await;
    assert_eq!(v["notCreated"]["c"]["type"], "forbidden", "{v}");
    assert_eq!(bob.dav("GET", "held.txt", &[], "").await.1, "text");

    let mut p = s.state.db.dav_principal(BOB).await.unwrap().unwrap();
    p.quota_bytes = 10;
    s.state.db.update_dav_principal(&p).await.unwrap();
    let big = bob.upload(b"1234567").await;
    let make = json!({"create": {"c": {"@type": "File", "name": "big", "parentId": ids[1], "blobId": big}}});
    let v = bob.call("FileNode/set", make.clone()).await;
    assert_eq!(v["notCreated"]["c"]["type"], "overQuota", "{v}");
    p.quota_bytes = 11;
    s.state.db.update_dav_principal(&p).await.unwrap();
    assert!(bob.call("FileNode/set", make).await["created"]["c"]["id"].is_string());
    assert_eq!(s.state.db.dav_principal(BOB).await.unwrap().unwrap().used_bytes, 11);
}

#[tokio::test]
async fn queries_filter_sort_and_follow() {
    let s = server().await;
    let bob = Client::new(&s, BOB).await;
    for (path, body) in [("d/", ""), ("d/e/", ""), ("d/e/deep.TXT", "needle in the hay"), ("d/a.txt", "a"), ("b.pdf", "%PDF needle"), ("C.txt", "ccc")] {
        let r = match path.strip_suffix('/') {
            Some(dir) => bob.dav("MKCOL", dir, &[], "").await,
            None => bob.dav("PUT", path, &[("content-type", if path.ends_with("pdf") { "application/pdf" } else { "text/plain" })], body).await,
        };
        assert_eq!(r.0, 201);
    }
    let t = bob.tree().await;
    let id = |p: &str| t[p]["id"].clone();
    let names = |v: Value| -> Vec<String> { list(&v["ids"]).iter().map(|i| t.iter().find(|(_, n)| n["id"] == json!(i)).unwrap().0.clone()).collect() };
    let q = |filter: Value, more: Value| {
        let mut a = json!({"filter": filter, "sort": [{"property": "name"}]});
        for (k, v) in more.as_object().unwrap() {
            a[k] = v.clone();
        }
        bob.call("FileNode/query", a)
    };
    for (filter, want) in [
        (json!(null), vec!["d/a.txt", "b.pdf", "C.txt", "d", "d/e/deep.TXT", "d/e"]),
        (json!({"isTopLevel": true}), vec!["b.pdf", "C.txt", "d"]),
        (json!({"parentId": id("d")}), vec!["d/a.txt", "d/e"]),
        (json!({"ancestorId": id("d")}), vec!["d/a.txt", "d/e/deep.TXT", "d/e"]),
        (json!({"descendantId": id("d/e/deep.TXT")}), vec!["d", "d/e"]),
        (json!({"nodeType": "Directory"}), vec!["d", "d/e"]),
        (json!({"nameMatch": "*.txt"}), vec!["d/a.txt", "C.txt", "d/e/deep.TXT"]),
        (json!({"mediaTypeMatch": "application/*"}), vec!["b.pdf"]),
        (json!({"name": "C.txt"}), vec!["C.txt"]),
        (json!({"minSize": 3, "maxSize": 11}), vec!["C.txt"]),
        (json!({"blobId": t["C.txt"]["blobId"]}), vec!["C.txt"]),
        (json!({"body": "Needle"}), vec!["d/e/deep.TXT"]),
        (json!({"text": "PDF"}), vec!["b.pdf"]),
        (json!({"modifiedBefore": "2020-01-01T00:00:00Z"}), vec![]),
        (json!({"operator": "NOT", "conditions": [{"nodeType": "Directory"}, {"nameMatch": "*.txt"}]}), vec!["b.pdf"]),
        (json!({"parentId": "f999999"}), vec![]),
    ] {
        assert_eq!(names(q(filter.clone(), json!({})).await), want, "{filter}");
    }
    assert_eq!(names(q(json!({}), json!({"depth": 0})).await), ["b.pdf", "C.txt", "d"]);
    assert_eq!(names(q(json!({}), json!({"sort": [{"property": "tree"}]})).await), ["b.pdf", "C.txt", "d", "d/a.txt", "d/e", "d/e/deep.TXT"]);
    let v = q(json!({}), json!({"position": -2, "limit": 1, "calculateTotal": true})).await;
    assert_eq!((&v["position"], &v["total"], names(v.clone())), (&json!(4), &json!(6), vec!["d/e/deep.TXT".to_string()]));
    assert_eq!(names(q(json!({}), json!({"anchor": id("C.txt"), "anchorOffset": -1, "limit": 2})).await), ["b.pdf", "C.txt"]);
    for (args, error) in [
        (json!({"filter": {"shoeSize": 9}}), "unsupportedFilter"),
        (json!({"filter": {"isTopLevel": "yes"}}), "invalidArguments"),
        (json!({"sort": [{"property": "shoeSize"}]}), "unsupportedSort"),
        (json!({"anchor": "f999999"}), "anchorNotFound"),
        (json!({"limit": -1}), "invalidArguments"),
    ] {
        assert_eq!(bob.call("FileNode/query", args.clone()).await["type"], error, "{args}");
    }

    // Followed from the change log, but for queries on where nodes are.
    let texts = json!({"nameMatch": "*.txt"});
    let v = q(texts.clone(), json!({})).await;
    assert_eq!(v["canCalculateChanges"], true);
    let since = v["queryState"].clone();
    assert_eq!(bob.dav("PUT", "aa.txt", &[], "x").await.0, 201);
    assert_eq!(bob.dav("DELETE", "C.txt", &[], "").await.0, 204);
    let v = bob.call("FileNode/queryChanges", json!({"filter": texts, "sort": [{"property": "name"}], "sinceQueryState": since})).await;
    let new = bob.tree().await["aa.txt"]["id"].clone();
    assert_eq!(v["added"], json!([{"id": new, "index": 1}]), "{v}");
    assert!(v["removed"].as_array().unwrap().contains(&id("C.txt")));
    let beneath = json!({"ancestorId": id("d")});
    assert_eq!(q(beneath.clone(), json!({})).await["canCalculateChanges"], false);
    assert_eq!(bob.call("FileNode/queryChanges", json!({"filter": beneath, "sinceQueryState": since})).await["type"], "cannotCalculateChanges");

    let v = bob.call("FileNode/get", json!({"ids": [id("d/e/deep.TXT")], "properties": ["name"], "fetchParents": true})).await;
    assert_eq!(v["list"].as_array().unwrap().iter().map(|n| n["name"].as_str().unwrap()).collect::<Vec<_>>(), ["deep.TXT", "e", "d"]);
}

#[tokio::test]
async fn trees_are_copied() {
    let s = server().await;
    let bob = Client::new(&s, BOB).await;
    let d = bob.make(&["d/"]).await.remove(0);
    assert_eq!(bob.dav("PUT", "d/a.txt", &[], "a").await.0, 201);
    assert_eq!(bob.dav("MKCOL", "d/e", &[], "").await.0, 201);
    assert_eq!(bob.dav("PUT", "d/e/b.txt", &[], "b").await.0, 201);
    bob.call("FileNode/set", json!({"update": {&d: {"role": "documents", "modified": "2020-01-01T00:00:00Z"}}})).await;
    let copy = |args: Value| {
        let mut a = args;
        a["fromAccountId"] = json!(bob.account);
        bob.call("FileNode/copy", a)
    };
    let v = copy(json!({"create": {"c": {"id": d}}})).await;
    assert_eq!(v["notCreated"]["c"]["type"], "alreadyExists", "{v}");
    let v = copy(json!({"create": {"c": {"id": d, "parentId": d}}})).await;
    assert_eq!(v["notCreated"]["c"]["type"], "invalidProperties", "{v}");
    let v = copy(json!({"onExists": "rename", "create": {"c": {"id": d}}})).await;
    assert!(v["created"]["c"]["id"].is_string(), "{v}");
    let t = bob.tree().await;
    assert_eq!(t.keys().collect::<Vec<_>>(), ["d", "d (2)", "d (2)/a.txt", "d (2)/e", "d (2)/e/b.txt", "d/a.txt", "d/e", "d/e/b.txt"]);
    assert_eq!((&t["d (2)"]["role"], &t["d (2)"]["modified"]), (&Value::Null, &json!("2020-01-01T00:00:00Z")));
    // A copy that ends the original is a move, here into another name.
    let from = t["d (2)"]["id"].clone();
    let r = bob.calls(json!([["FileNode/copy", {"accountId": bob.account, "fromAccountId": bob.account, "onSuccessDestroyOriginal": true, "create": {"c": {"id": from, "name": "moved"}}}, "0"]])).await;
    assert_eq!((&r[1][0], r[1][1]["destroyed"].as_array().map(Vec::len)), (&json!("FileNode/set"), Some(4)), "{r:?}");
    let t = bob.tree().await;
    assert!(t.contains_key("moved/e/b.txt") && !t.contains_key("d (2)"));
    assert_eq!(s.state.db.dav_principal(BOB).await.unwrap().unwrap().used_bytes, 4);
}

/// Two apps saving at once: each file is kept, under its own name.
#[tokio::test]
async fn saving_at_once_loses_nothing() {
    let s = server().await;
    let bob = Client::new(&s, BOB).await;
    let blobs = futures::future::join_all((0..6).map(|i| bob.upload(if i % 2 == 0 { b"even" } else { b"odd" }))).await;
    let saves = blobs.iter().map(|b| bob.call("FileNode/set", json!({"onExists": "rename", "create": {"f": {"@type": "File", "name": "same.txt", "blobId": b}}})));
    let made = futures::future::join_all(saves).await;
    assert!(made.iter().all(|v| v["created"]["f"]["id"].is_string()), "{made:?}");
    assert_eq!(bob.tree().await.len(), 6);
}

#[tokio::test]
async fn changes_are_pushed() {
    let s = server().await;
    let bob = Client::new(&s, BOB).await;
    let r = bob.http.get(bob.url("/jmap/eventsource?types=FileNode&closeafter=state&ping=0")).basic_auth(BOB, Some(PW)).send().await.unwrap();
    assert_eq!(bob.dav("PUT", "a.txt", &[], "a").await.0, 201);
    let events = tokio::time::timeout(std::time::Duration::from_secs(20), r.text()).await.unwrap().unwrap();
    assert!(events.contains("\"FileNode\":"), "{events}");
}

/// The longest path taken is one PostgreSQL's indexes hold.
#[tokio::test]
async fn long_paths_are_stored_or_refused() {
    let s = server().await;
    let bob = Client::new(&s, BOB).await;
    let name = || (0..8).map(|_| uuid::Uuid::new_v4().simple().to_string()).collect::<String>()[..255].to_string();
    let mut create = json!({});
    for i in 0..5 {
        let parent = if i == 0 { Value::Null } else { json!(format!("#c{}", i - 1)) };
        create[format!("c{i}")] = json!({"@type": "Directory", "name": name(), "parentId": parent});
    }
    let v = bob.call("FileNode/set", json!({ "create": create })).await;
    assert!(v["notCreated"].is_null(), "{v}");
    let last = v["created"]["c4"]["id"].as_str().unwrap();
    let v = bob.call("FileNode/set", json!({"create": {"fits": {"@type": "Directory", "name": &name()[..14], "parentId": last}, "not": {"@type": "Directory", "name": name(), "parentId": last}}})).await;
    assert!(v["created"]["fits"]["id"].is_string(), "{v}");
    assert_eq!(v["notCreated"]["not"]["type"], "invalidProperties", "{v}");
}

/// Links are kept as they are, whatever they point to, and never followed.
#[tokio::test]
async fn symbolic_links_are_kept_and_not_followed() {
    let s = server().await;
    let bob = Client::new(&s, BOB).await;
    let ids = bob.make(&["d/", "real.txt"]).await;
    let v = bob.call("FileNode/set", json!({"create": {
        "l": {"@type": "SymLink", "name": "latest", "target": ["d", "report.pdf"], "blobId": null},
        "up": {"@type": "SymLink", "name": "up", "parentId": ids[0], "target": ["..", "..", "..", "etc", "passwd"]},
        "abs": {"@type": "SymLink", "name": "loop", "parentId": ids[0], "target": ["", "d", "loop"]},
    }})).await;
    assert_eq!(v["notCreated"], Value::Null, "{v}");
    let l = v["created"]["l"]["id"].as_str().unwrap().to_string();
    let t = bob.tree().await;
    assert_eq!((&t["latest"]["@type"], &t["latest"]["target"]), (&json!("SymLink"), &json!(["d", "report.pdf"])));
    assert!(["blobId", "size", "mediaType", "role", "myRights"].iter().all(|k| t["latest"].get(*k).is_none()));
    assert!(t["real.txt"].get("target").is_none() && t["d"].get("target").is_none());

    // Over WebDAV: a small file naming its target, that a PUT can't turn into one.
    assert_eq!(bob.dav("GET", "latest", &[], "").await, (200, "d/report.pdf".into()));
    assert_eq!(bob.dav("GET", "d/loop", &[], "").await, (200, "/d/loop".into()));
    let (status, body) = bob.dav("PROPFIND", "latest", &[("depth", "0")], "").await;
    assert!(status == 207 && body.contains("inode/symlink") && !body.contains("collection"), "{body}");
    assert_eq!(bob.dav("PUT", "latest", &[], "content").await.0, 403);
    // Nothing is beneath one, wherever it points.
    assert_eq!(bob.dav("GET", "d/up/x", &[], "").await.0, 404);
    assert_eq!(bob.dav("PUT", "latest/x", &[], "x").await.0, 409);

    let set = |patch: Value| bob.call("FileNode/set", json!({"update": {&l: patch}}));
    assert_eq!(set(json!({"target": ["real.txt"], "modified": "2020-01-01T00:00:00Z"})).await["notUpdated"], Value::Null);
    assert_eq!(set(json!({"name": "newest"})).await["notUpdated"], Value::Null);
    for (bad, kind) in [(json!({"target": null}), "invalidProperties"), (json!({"target": ["."]}), "invalidProperties"), (json!({"mediaType": "text/plain"}), "invalidProperties"), (json!({"@type": "File"}), "invalidProperties")] {
        let v = set(bad.clone()).await;
        assert_eq!(v["notUpdated"][&l]["type"], kind, "{bad}: {v}");
    }
    let t = bob.tree().await;
    assert_eq!((&t["newest"]["id"], &t["newest"]["target"], &t["newest"]["modified"]), (&json!(l), &json!(["real.txt"]), &json!("2020-01-01T00:00:00Z")));
    let q = |filter: Value| bob.call("FileNode/query", json!({ "filter": filter }));
    assert_eq!(list(&q(json!({"nodeType": "SymLink"})).await["ids"]).len(), 3);
    assert_eq!(q(json!({"body": "real"})).await["ids"], json!([]));
    assert_eq!(list(&q(json!({"minSize": 0})).await["ids"]), [ids[1].clone()]);

    // Moved and copied as links, by both; counted, and given back.
    assert_eq!(bob.dav("MOVE", "newest", &[("destination", &format!("/dav/files/{BOB}/d/moved"))], "").await.0, 201);
    assert_eq!(bob.dav("COPY", "d", &[("destination", &format!("/dav/files/{BOB}/e"))], "").await.0, 201);
    let v = bob.call("FileNode/copy", json!({"fromAccountId": bob.account, "create": {"c": {"id": ids[0], "name": "f"}}})).await;
    assert!(v["created"]["c"]["id"].is_string(), "{v}");
    let t = bob.tree().await;
    for dir in ["d", "e", "f"] {
        assert_eq!((&t[&format!("{dir}/moved")]["target"], &t[&format!("{dir}/loop")]["target"]), (&json!(["real.txt"]), &json!(["", "d", "loop"])), "{dir}");
    }
    let used: i64 = sqlx::query_scalar("SELECT CAST(SUM(size) AS BIGINT) FROM dav_nodes WHERE path LIKE 'files/%'").fetch_one(&s.state.db.pool).await.unwrap();
    assert_eq!(s.state.db.dav_principal(BOB).await.unwrap().unwrap().used_bytes, used);

    // An export holds them, and an import makes links again.
    let acc = |email: &'static str| {
        let s = &s;
        async move { s.state.db.account_by_email(email).await.unwrap().unwrap().id }
    };
    let amy = Client::new(&s, AMY).await;
    let mut z = zip::ZipWriter::new(std::io::Cursor::new(vec![]));
    picacho_server::dav::export_into(&s.state, acc(BOB).await, &mut z, Default::default()).await.unwrap();
    let mut z = zip::ZipArchive::new(z.finish().unwrap()).unwrap();
    for i in 0..z.len() {
        let (name, data) = {
            let mut f = z.by_index(i).unwrap();
            let mut data = vec![];
            std::io::Read::read_to_end(&mut f, &mut data).unwrap();
            (f.name().unwrap().to_string(), data)
        };
        if name.starts_with("dav/files/") || name.ends_with(".json") {
            picacho_server::dav::import_entry(&s.state, acc(AMY).await, &name, &data).await.unwrap();
        }
    }
    let theirs = amy.tree().await;
    assert_eq!((&theirs["d/loop"]["@type"], &theirs["d/loop"]["target"]), (&json!("SymLink"), &json!(["", "d", "loop"])));
    assert_eq!(theirs["real.txt"]["@type"], "File");
}

/// §5: PUT at the write URL.
#[tokio::test]
async fn files_are_written_directly() {
    let s = server().await;
    let bob = Client::new(&s, BOB).await;
    let ids = bob.make(&["a.txt", "d/"]).await;
    let template = bob.session().await["accounts"][&bob.account]["accountCapabilities"][FILENODE]["webWriteUrlTemplate"].as_str().unwrap().to_string();
    let send = |method: &'static str, user: &'static str, id: String, headers: Vec<(&'static str, String)>, body: &'static [u8]| {
        let mut r = bob.http.request(method.parse().unwrap(), template.replace("{id}", &id)).basic_auth(user, Some(PW)).body(body);
        for (k, v) in headers {
            r = r.header(k, v);
        }
        async move {
            let r = r.send().await.unwrap();
            let (status, etag) = (r.status().as_u16(), r.headers().get("etag").map(|v| v.to_str().unwrap().to_string()).unwrap_or_default());
            (status, etag, r.json::<Value>().await.unwrap_or_default())
        }
    };
    let put = |headers: Vec<(&'static str, String)>, body: &'static [u8]| send("PUT", BOB, ids[0].clone(), headers, body);
    let blob = |t: &std::collections::BTreeMap<String, Value>| t["a.txt"]["blobId"].as_str().unwrap().to_string();
    bob.call("FileNode/set", json!({"update": {&ids[0]: {"modified": "2020-01-01T00:00:00Z", "executable": true}}})).await;
    let first = blob(&bob.tree().await);
    let state = bob.state().await;

    let digest = "sha-256=:LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=:".to_string();
    let (status, etag, v) = put(vec![("if-match", format!("\"{first}\"")), ("content-type", "text/x-notes; charset=utf-8".into()), ("repr-digest", digest.clone()), ("want-repr-digest", "sha-256=1, md5=3".into())], b"hello").await;
    assert_eq!(status, 200, "{v}");
    let t = bob.tree().await;
    let now = blob(&t);
    assert_eq!(etag, format!("\"{now}\""));
    assert_eq!(v, json!({"blobId": now, "size": 5, "mediaType": "text/x-notes", "digest:sha-256": "LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ="}));
    assert_eq!((&t["a.txt"]["id"], &t["a.txt"]["size"], &t["a.txt"]["executable"]), (&json!(ids[0]), &json!(5), &json!(true)));
    assert_ne!(t["a.txt"]["modified"], "2020-01-01T00:00:00Z");
    assert_eq!(bob.dav("GET", "a.txt", &[], "").await, (200, "hello".into()));
    assert_eq!(bob.call("FileNode/changes", json!({ "sinceState": state })).await["updated"], json!([ids[0]]));
    assert_eq!(s.state.db.dav_principal(BOB).await.unwrap().unwrap().used_bytes, 5);

    // The same tag again: the content is another. Unchanged content keeps it.
    assert_eq!(put(vec![("if-match", format!("\"{first}\""))], b"lost").await.0, 412);
    assert_eq!(put(vec![("if-none-match", "*".into())], b"lost").await.0, 412);
    let again = put(vec![("if-match", etag.clone())], b"hello").await;
    assert_eq!((again.0, &again.1, &again.2["mediaType"]), (200, &etag, &json!("application/octet-stream")));
    // Written over WebDAV meanwhile.
    assert_eq!(bob.dav("PUT", "a.txt", &[], "theirs").await.0, 204);
    assert_eq!(put(vec![("if-match", etag.clone())], b"lost").await.0, 412);

    for (headers, status) in [
        (vec![("content-type", "nonsense".to_string())], 400),
        (vec![("content-digest", digest.clone())], 400),
        (vec![("content-digest", "md5=:AAAA:".to_string())], 400),
        (vec![("content-range", "bytes 0-3/9".to_string())], 400),
        (vec![("content-encoding", "gzip".to_string())], 415),
    ] {
        assert_eq!(put(headers.clone(), b"lost").await.0, status, "{headers:?}");
    }
    let link = bob.call("FileNode/set", json!({"create": {"l": {"@type": "SymLink", "name": "l", "target": ["a.txt"]}}})).await["created"]["l"]["id"].as_str().unwrap().to_string();
    for (method, id, status) in [("PUT", ids[1].clone(), 400), ("PUT", link, 400), ("PUT", "f999999".into(), 404), ("PUT", "x".into(), 404), ("PATCH", ids[1].clone(), 400), ("PATCH", "f999999".into(), 404), ("POST", ids[0].clone(), 405)] {
        assert_eq!(send(method, BOB, id.clone(), vec![("content-type", "text/x-diff".into())], b"lost").await.0, status, "{method} {id}");
    }
    // Someone else, no one, and a cookie-bearing browser.
    assert_eq!(send("PUT", AMY, ids[0].clone(), vec![], b"lost").await.0, 404);
    let url = template.replace("{id}", &ids[0]);
    assert_eq!(bob.http.put(&url).body("lost").send().await.unwrap().status(), 401);
    assert_eq!(bob.http.put(&url).header("cookie", "pm_session=x").body("lost").send().await.unwrap().status(), 401);
    let acc = s.state.db.dav_principal(BOB).await.unwrap().unwrap().account_id.unwrap();
    let (secret, hash, prefix) = picacho_server::auth::generate_token();
    s.state.db.create_token(acc, "ro", &hash, &prefix, "jmap:read", None).await.unwrap();
    assert_eq!(bob.http.put(&url).bearer_auth(&secret).body("lost").send().await.unwrap().status(), 403);
    // Locked, over quota, too large.
    let lock = "<D:lockinfo xmlns:D=\"DAV:\"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockinfo>";
    assert_eq!(bob.dav("LOCK", "a.txt", &[("timeout", "Second-60")], lock).await.0, 200);
    assert_eq!(put(vec![], b"lost").await.0, 423);
    sqlx::query("DELETE FROM dav_locks").execute(&s.state.db.pool).await.unwrap();
    let mut p = s.state.db.dav_principal(BOB).await.unwrap().unwrap();
    p.quota_bytes = p.used_bytes + 1;
    s.state.db.update_dav_principal(&p).await.unwrap();
    assert_eq!(put(vec![], b"two more").await.0, 507);
    assert_eq!(bob.dav("GET", "a.txt", &[], "").await, (200, "theirs".into()), "nothing refused was written");
    assert_eq!(put(vec![], b"one mor").await.0, 200);

    // Of many at once with one tag, one wins.
    let tag = format!("\"{}\"", blob(&bob.tree().await));
    let bodies: [&'static [u8]; 6] = [b"1", b"2", b"3", b"4", b"5", b"6"];
    let all = futures::future::join_all(bodies.map(|b| put(vec![("if-match", tag.clone())], b))).await;
    assert_eq!(all.iter().filter(|r| r.0 == 200).count(), 1, "{all:?}");
    assert!(all.iter().all(|r| r.0 == 200 || r.0 == 412));
}

/// §5.3: PATCH at the write URL, by a unified diff.
#[tokio::test]
async fn files_are_patched_directly() {
    let s = server().await;
    let bob = Client::new(&s, BOB).await;
    let id = bob.make(&["a.txt"]).await.remove(0);
    let url = bob.session().await["accounts"][&bob.account]["accountCapabilities"][FILENODE]["webWriteUrlTemplate"].as_str().unwrap().replace("{id}", &id);
    let patch = |headers: Vec<(&'static str, String)>, diff: &str| {
        let mut r = bob.http.patch(&url).basic_auth(BOB, Some(PW)).body(diff.to_string());
        if !headers.iter().any(|(k, _)| *k == "content-type") {
            r = r.header("content-type", "text/x-diff; charset=utf-8");
        }
        for (k, v) in headers {
            r = r.header(k, v);
        }
        async move {
            let r = r.send().await.unwrap();
            let header = |k: &str| r.headers().get(k).map(|v| v.to_str().unwrap().to_string()).unwrap_or_default();
            (r.status().as_u16(), header("etag"), header("accept-patch"), r.json::<Value>().await.unwrap_or_default())
        }
    };
    let used = || async { s.state.db.dav_principal(BOB).await.unwrap().unwrap().used_bytes };
    let content = || async { bob.dav("GET", "a.txt", &[], "").await.1 };
    assert_eq!(bob.dav("PUT", "a.txt", &[("content-type", "text/x-notes")], "one\ntwo\nthree\n").await.0, 204);
    let tag = |v: &Value| format!("\"{}\"", v["blobId"].as_str().unwrap());
    let before = bob.tree().await["a.txt"].clone();
    let state = bob.state().await;

    let diff = "--- a/a.txt\n+++ b/a.txt\n@@ -1,3 +1,3 @@\n one\n-two\n+2\n three\n";
    let (status, etag, _, v) = patch(vec![("if-match", tag(&before)), ("want-repr-digest", "sha-256=1".into())], diff).await;
    assert_eq!((status, content().await), (200, "one\n2\nthree\n".into()), "{v}");
    let after = bob.tree().await["a.txt"].clone();
    assert_eq!((etag, &after["id"], &after["mediaType"]), (tag(&after), &before["id"], &json!("text/x-notes")));
    use base64::Engine;
    let sha = base64::engine::general_purpose::STANDARD.encode(<sha2::Sha256 as sha2::Digest>::digest(b"one\n2\nthree\n"));
    assert_eq!(v, json!({"blobId": after["blobId"], "size": 12, "mediaType": "text/x-notes", "digest:sha-256": sha}));
    assert_eq!(used().await, 12);
    assert_eq!(bob.call("FileNode/changes", json!({ "sinceState": state })).await["updated"], json!([id]));

    // Made for content that's gone; not a diff; nothing changes.
    assert_eq!(patch(vec![("if-match", tag(&before))], diff).await.0, 412);
    assert_eq!(patch(vec![], diff).await.0, 409);
    for (diff, status) in [("", 400), ("hello", 400), ("@@ -1 +1 @@\n-one\n", 400), ("@@ -2 +2 @@\n-one\n+x\n", 409)] {
        assert_eq!(patch(vec![], diff).await.0, status, "{diff:?}");
    }
    let ok = "@@ -1 +1 @@\n-one\n+1\n";
    // The digest is the patch's, not the result's.
    let digest = |b: &[u8]| format!("sha-256=:{}:", base64::engine::general_purpose::STANDARD.encode(<sha2::Sha256 as sha2::Digest>::digest(b)));
    assert_eq!(patch(vec![("content-digest", digest(b"1\n2\nthree\n"))], ok).await.0, 400);
    for other in ["application/x-rdiff-delta", "application/json-patch+json", "text/plain"] {
        let r = patch(vec![("content-type", other.into())], ok).await;
        assert_eq!((r.0, r.2.as_str()), (415, "text/x-diff"), "{other}");
    }
    let r = bob.http.request("OPTIONS".parse().unwrap(), &url).send().await.unwrap();
    assert_eq!((r.status().as_u16(), r.headers()["accept-patch"].to_str().unwrap()), (204, "text/x-diff"));
    // Someone else, no one, a token that only reads.
    let raw = || bob.http.patch(&url).header("content-type", "text/x-diff").body(ok);
    assert_eq!(raw().basic_auth(AMY, Some(PW)).send().await.unwrap().status(), 404);
    assert_eq!(raw().send().await.unwrap().status(), 401);
    let acc = s.state.db.dav_principal(BOB).await.unwrap().unwrap().account_id.unwrap();
    let (secret, hash, prefix) = picacho_server::auth::generate_token();
    s.state.db.create_token(acc, "ro", &hash, &prefix, "jmap:read", None).await.unwrap();
    assert_eq!(raw().bearer_auth(&secret).send().await.unwrap().status(), 403);
    // Locked, over quota, and over the largest file.
    let lock = "<D:lockinfo xmlns:D=\"DAV:\"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockinfo>";
    assert_eq!(bob.dav("LOCK", "a.txt", &[("timeout", "Second-60")], lock).await.0, 200);
    assert_eq!(patch(vec![], ok).await.0, 423);
    sqlx::query("DELETE FROM dav_locks").execute(&s.state.db.pool).await.unwrap();
    let longer = "@@ -1 +1,2 @@\n one\n+more\n";
    let mut p = s.state.db.dav_principal(BOB).await.unwrap().unwrap();
    p.quota_bytes = 16;
    s.state.db.update_dav_principal(&p).await.unwrap();
    assert_eq!(patch(vec![], longer).await.0, 507);
    let mut set = (*s.state.settings()).clone();
    set.dav.max_resource_bytes = 40;
    s.state.save_settings(set).await.unwrap();
    assert_eq!(patch(vec![], &format!("{longer}{}", " ".repeat(40))).await.0, 413, "the diff");
    assert_eq!((content().await, used().await), ("one\n2\nthree\n".into(), 12), "nothing refused was written");

    // Many at once, each to a line of its own: none undoes another's.
    let mut set = (*s.state.settings()).clone();
    set.dav.max_resource_bytes = 1 << 20;
    s.state.save_settings(set).await.unwrap();
    let diffs = ["@@ -1 +1 @@\n-one\n+A\n", "@@ -2 +2 @@\n-2\n+B\n", "@@ -3 +3 @@\n-three\n+C\n"];
    let all = futures::future::join_all(diffs.map(|d| patch(vec![], d))).await;
    assert!(all.iter().all(|r| r.0 == 200), "{all:?}");
    assert_eq!(content().await, "A\nB\nC\n");
}

/// A CardDAV request on Bob's contacts; the status and body.
async fn carddav(c: &Client<'_>, method: &str, path: &str, body: &str) -> (u16, String) {
    let r = c.http.request(method.parse().unwrap(), c.url(&format!("/dav/addressbooks/{}/contacts/{path}", c.user))).basic_auth(c.user, Some(PW)).header("content-type", "text/vcard").body(body.to_string()).send().await.unwrap();
    (r.status().as_u16(), r.text().await.unwrap().replace("\r\n ", ""))
}

/// The only contact there is.
async fn contact(c: &Client<'_>) -> Value {
    let v = c.call("ContactCard/get", json!({"ids": null})).await;
    // The directory lists people here as well.
    v["list"].as_array().unwrap().iter().find(|x| x["addressBookIds"].get("bdir").is_none()).unwrap_or_else(|| panic!("{v}")).clone()
}

/// Keys, personal information and the rest, as the app writes them.
#[tokio::test]
async fn contact_fields_survive_both_ways() {
    let s = server().await;
    let bob = Client::new(&s, BOB).await;
    let photo = bob.upload(b"photo").await;
    let v = bob.call("ContactCard/set", json!({"create": {"c": {
        "@type": "Card", "version": "2.0", "uid": "11111111-2222-3333-4444-555555555555",
        "name": {"@type": "Name", "full": "Ana Ek", "components": [{"kind": "given", "value": "Ana"}, {"kind": "surname", "value": "Ek"}]},
        "emails": {"emails1": {"@type": "EmailAddress", "address": "ana@x.test", "contexts": {"work": true}}},
        "cryptoKeys": {"k1": {"@type": "CryptoKey", "uri": "data:application/pgp-keys;base64,AAAA", "mediaType": "application/pgp-keys"}},
        "personalInfo": {"i1": {"@type": "PersonalInfo", "kind": "expertise", "value": "chemistry", "level": "high"}},
        "keywords": {"friends": true},
        "media": {"p": {"@type": "Media", "kind": "photo", "blobId": photo, "mediaType": "image/png"}},
        "vCardProps": [["gender", {}, "text", ["F", "woman"]]],
        "example.com:foo": {"bar": 1},
    }}})).await;
    let id = v["created"]["c"]["id"].as_str().unwrap_or_else(|| panic!("{v}")).to_string();
    let c = contact(&bob).await;
    assert_eq!((&c["cryptoKeys"]["k1"]["uri"], &c["personalInfo"]["e1"]["level"]), (&json!("data:application/pgp-keys;base64,AAAA"), &json!("high")));
    assert_eq!((&c["keywords"]["friends"], &c["example.com:foo"]["bar"]), (&json!(true), &json!(1)));
    assert_eq!(c["vCardProps"], json!([["gender", {}, "text", ["F", "woman"]]]));
    assert_eq!(c["media"]["p"]["uri"], "data:image/png;base64,cGhvdG8=");

    // The same card over CardDAV, where another app adds what it knows.
    let name = "11111111-2222-3333-4444-555555555555.vcf";
    let (status, text) = carddav(&bob, "GET", name, "").await;
    assert_eq!(status, 200);
    for want in ["KEY;ENCODING=b;TYPE=PGP:AAAA\r\n", "EXPERTISE;LEVEL=expert:chemistry\r\n", "CATEGORIES:friends\r\n", "GENDER:F;woman\r\n", "JSPROP;JSPTR=\"example.com:foo\":"] {
        assert!(text.contains(want), "{want}: {text}");
    }
    let edited = text.replace("END:VCARD", "X-OTHER-APP;X-P=1:kept\r\nHOBBY;LEVEL=low;INDEX=2:sailing\r\nEND:VCARD");
    assert_eq!(carddav(&bob, "PUT", name, &edited).await.0, 204);
    let c = contact(&bob).await;
    assert_eq!((&c["personalInfo"]["h1"]["listAs"], &c["example.com:foo"]["bar"]), (&json!(2), &json!(1)));

    // Edits here leave all of it, by property and by path.
    let v = bob.call("ContactCard/set", json!({"update": {&id: {"nicknames": {"n1": {"@type": "Nickname", "name": "Annie"}}, "personalInfo/e1/level": "low", "example.com:foo/bar": 2}}})).await;
    assert!(v["notUpdated"].as_object().unwrap().is_empty(), "{v}");
    let (_, text) = carddav(&bob, "GET", name, "").await;
    for want in ["X-OTHER-APP;X-P=1:kept\r\n", "HOBBY;LEVEL=low;INDEX=2:sailing\r\n", "EXPERTISE;LEVEL=beginner:chemistry\r\n", "KEY;ENCODING=b;TYPE=PGP:AAAA\r\n", "NICKNAME:Annie\r\n", "GENDER:F;woman\r\n"] {
        assert!(text.contains(want), "{want}: {text}");
    }
    assert_eq!(contact(&bob).await["example.com:foo"]["bar"], 2);

    // Null takes a property off, as the app sends it.
    let v = bob.call("ContactCard/set", json!({"update": {&id: {"cryptoKeys": null, "emails": null, "keywords": null, "example.com:foo": null}}})).await;
    assert!(v["notUpdated"].as_object().unwrap().is_empty(), "{v}");
    let c = contact(&bob).await;
    assert!(["cryptoKeys", "emails", "keywords", "example.com:foo"].iter().all(|k| c.get(*k).is_none()), "{c}");
    assert_eq!((&c["personalInfo"]["h1"]["value"], &c["media"]["p"]["kind"]), (&json!("sailing"), &json!("photo")));

    // A sound uploaded as a photo is, and one that isn't there.
    let sound = bob.upload(b"sound").await;
    let v = bob.call("ContactCard/set", json!({"update": {&id: {"media/s": {"@type": "Media", "kind": "sound", "blobId": sound, "mediaType": "audio/ogg"}}}})).await;
    assert!(v["notUpdated"].as_object().unwrap().is_empty(), "{v}");
    assert_eq!(contact(&bob).await["media"]["sound"]["uri"], "data:audio/ogg;base64,c291bmQ=");
    let v = bob.call("ContactCard/set", json!({"update": {&id: {"media/s": {"@type": "Media", "kind": "sound", "blobId": "u999999"}}}})).await;
    assert_eq!(v["notUpdated"][&id]["type"], "invalidProperties");
}

/// RFC 9982: cards are JSContact 2.0; 1.0 ones are taken and said to have
/// become 2.0, and no uid is made up for a vCard without one.
#[tokio::test]
async fn cards_are_jscontact_2() {
    let s = server().await;
    let bob = Client::new(&s, BOB).await;
    let card = |version: Value| json!({"@type": "Card", "version": version, "uid": "v-1", "name": {"@type": "Name", "full": "Ana Ek"}});
    for bad in [json!("1.1"), json!("3.0"), json!(""), json!(2.0), Value::Null] {
        let v = bob.call("ContactCard/set", json!({"create": {"c": card(bad.clone())}})).await;
        assert_eq!((&v["notCreated"]["c"]["type"], &v["notCreated"]["c"]["properties"]), (&json!("invalidProperties"), &json!(["version"])), "{bad}: {v}");
    }
    let v = bob.call("ContactCard/set", json!({"create": {"c": card(json!("1.0"))}})).await;
    assert_eq!((&v["created"]["c"]["version"], &v["created"]["c"]["uid"]), (&json!("2.0"), &json!("v-1")), "{v}");
    let id = v["created"]["c"]["id"].as_str().unwrap().to_string();
    assert_eq!(contact(&bob).await["version"], "2.0");
    let set = |patch: Value| bob.call("ContactCard/set", json!({"update": {&id: patch}}));
    assert_eq!(set(json!({"version": "1.0", "keywords": {"x": true}})).await["updated"][&id], json!({"version": "2.0"}));
    assert_eq!(set(json!({"version": "2.0", "keywords": null})).await["updated"][&id], Value::Null);
    for bad in [json!({"version": "9.0"}), json!({"version": null}), json!({"version/x": "2.0"})] {
        let v = set(bad.clone()).await;
        assert_eq!(v["notUpdated"][&id]["properties"], json!(["version"]), "{bad}: {v}");
    }
    let v = bob.call("ContactCard/set", json!({"destroy": [&id]})).await;
    assert_eq!(v["destroyed"], json!([id]));

    // Without a uid: 2.0 needs none, and one is made for storing it.
    let v = bob.call("ContactCard/set", json!({"create": {"c": {"@type": "Card", "version": "2.0", "name": {"full": "Bo"}}}})).await;
    let made = &v["created"]["c"];
    assert!(made["uid"].as_str().is_some_and(|u| u.len() == 36) && made.get("version").is_none(), "{v}");
    bob.call("ContactCard/set", json!({"destroy": [made["id"]]})).await;
    assert_eq!(carddav(&bob, "PUT", "no-uid.vcf", "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Cy\r\nN:Cy;;;;\r\nEND:VCARD\r\n").await.0, 201);
    let c = contact(&bob).await;
    assert!(c.get("uid").is_none() && c["version"] == "2.0", "{c}");
    assert_eq!(contact(&bob).await, c, "the same each time it's read");
    let id = c["id"].as_str().unwrap();
    let v = bob.call("ContactCard/set", json!({"update": {id: {"keywords": {"x": true}}}})).await;
    let uid = v["updated"][id]["uid"].as_str().unwrap_or_else(|| panic!("{v}")).to_string();
    assert_eq!(contact(&bob).await["uid"], json!(uid));
    assert!(carddav(&bob, "GET", "no-uid.vcf", "").await.1.contains(&format!("UID:{uid}\r\n")));

    // The directory's cards.
    let v = bob.call("ContactCard/get", json!({"ids": null})).await;
    assert!(v["list"].as_array().unwrap().iter().all(|c| c["version"] == "2.0"), "{v}");
}
