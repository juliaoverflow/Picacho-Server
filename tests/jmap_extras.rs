//! JMAP mail features added for the Picacho app, against a real server:
//! mailboxes changed in someone else's account, what became of sent mail,
//! and listings that ask for header fields.
use picacho_server::config::Config;
use picacho_server::db::Mailbox;
use picacho_server::server::{spawn_listener, Proto};
use picacho_server::state::{AppState, State};
use serde_json::{json, Value};
use std::net::SocketAddr;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

const PASSWORD: &str = "Correct-Horse-9";
const BOB: &str = "bob@example.test";
const ALICE: &str = "alice@example.test";
const CAROL: &str = "carol@example.test";

struct Srv {
    state: State,
    smtp: SocketAddr,
    base: String,
    http: reqwest::Client,
    _dir: tempfile::TempDir,
}

async fn server() -> Srv {
    server_with(|_| {}).await
}

async fn server_with(change: impl FnOnce(&mut Config)) -> Srv {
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
    change(&mut cfg);
    let state = AppState::new(cfg).await.unwrap();
    let mut s = (*state.settings()).clone();
    s.server.setup_complete = true;
    s.server.primary_domain = Some("example.test".into());
    s.security.verify_inbound = false;
    s.security.require_tls_for_auth = false;
    s.filter.bayes = false;
    state.save_settings(s).await.unwrap();
    let d = state.db.create_domain("example.test", "local", "").await.unwrap();
    let hash = picacho_server::auth::hash_password(PASSWORD).unwrap();
    for (a, n) in [(BOB, "Bob"), (ALICE, "Alice"), (CAROL, "Carol")] {
        state.db.create_account(a, d, &hash, n, "user", 0).await.unwrap();
    }
    let any: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let smtp = spawn_listener(state.clone(), any, Proto::Smtp).await.unwrap();
    let web = picacho_server::web::serve(state.clone(), any).await.unwrap();
    Srv { state, smtp, base: format!("http://{web}"), http: reqwest::Client::new(), _dir: dir }
}

impl Srv {
    async fn id(&self, email: &str) -> i64 {
        self.state.db.account_by_email(email).await.unwrap().unwrap().id
    }
    async fn acc(&self, email: &str) -> String {
        format!("a{}", self.id(email).await)
    }
    async fn jmap(&self, user: &str, calls: Value) -> Value {
        let using: Vec<String> = ["core", "mail", "submission", "mdn"].iter().map(|c| format!("urn:ietf:params:jmap:{c}")).collect();
        let r = self.http.post(format!("{}/jmap/api", self.base)).basic_auth(user, Some(PASSWORD)).json(&json!({"using": using, "methodCalls": calls})).send().await.unwrap();
        assert_eq!(r.status(), 200);
        r.json::<Value>().await.unwrap()["methodResponses"].take()
    }
    async fn one(&self, user: &str, name: &str, args: Value) -> Value {
        let mut r = self.jmap(user, json!([[name, args, "c"]])).await;
        assert_eq!(r[0][0], name, "{r}");
        r[0][1].take()
    }
    /// A mailbox of `owner` with these ACL entries.
    async fn mailbox(&self, owner: &str, name: &str, acl: &[(&str, &str)]) -> String {
        let acc = self.id(owner).await;
        let id = match self.state.db.mailbox(acc, name).await.unwrap() {
            Some(m) => m.id,
            None => self.state.db.create_mailbox(acc, name, "").await.unwrap(),
        };
        for (who, rights) in acl {
            self.state.db.set_acl(id, who, rights).await.unwrap();
        }
        format!("m{id}")
    }
    async fn named(&self, owner: &str, name: &str) -> Option<Mailbox> {
        self.state.db.mailbox(self.id(owner).await, name).await.unwrap()
    }
    async fn put(&self, owner: &str, mailbox: &str, raw: &str) -> String {
        let mb = self.state.db.mailbox_by_id(mailbox[1..].parse().unwrap()).await.unwrap().unwrap();
        let uid = picacho_server::server::store_message(&self.state, self.id(owner).await, &mb, raw.as_bytes(), "", None).await.unwrap_or_else(|_| panic!("not stored"));
        format!("e{}", self.state.db.messages_by_uids(mb.id, uid, uid).await.unwrap()[0].id)
    }
    /// Mail from outside, as another server hands it over.
    async fn arrives(&self, from: &str, to: &str, msg: &str) {
        let (r, mut w) = TcpStream::connect(self.smtp).await.unwrap().into_split();
        let mut r = BufReader::new(r);
        assert!(reply(&mut r).await.starts_with("220"));
        for l in ["EHLO client.test".to_string(), format!("MAIL FROM:<{from}>"), format!("RCPT TO:<{to}>"), "DATA".into(), format!("{msg}\r\n.")] {
            w.write_all(format!("{l}\r\n").as_bytes()).await.unwrap();
            let a = reply(&mut r).await;
            assert!(a.starts_with('2') || a.starts_with("354"), "{l}: {a}");
        }
    }
}

async fn reply(r: &mut BufReader<tokio::net::tcp::OwnedReadHalf>) -> String {
    let mut all = String::new();
    loop {
        let mut l = String::new();
        r.read_line(&mut l).await.unwrap();
        all.push_str(&l);
        if l.is_empty() || l.as_bytes().get(3) != Some(&b'-') {
            return all;
        }
    }
}

const MAIL: &str = "From: cy@elsewhere.test\r\nTo: bob@example.test\r\nSubject: hi\r\n\r\nhello\r\n";

/// As the app sends it: Mailbox/set with `ifInState`, in the owner's account.
async fn set(s: &Srv, user: &str, owner: &str, change: Value) -> Value {
    let acc = s.acc(owner).await;
    let state = s.one(user, "Mailbox/get", json!({"accountId": acc, "ids": []})).await["state"].clone();
    let mut args = change;
    args["accountId"] = json!(acc);
    args["ifInState"] = state;
    s.one(user, "Mailbox/set", args).await
}

#[tokio::test]
async fn a_shared_folder_is_made_renamed_moved_and_destroyed() {
    let s = server().await;
    let bob = s.acc(BOB).await;
    let work = s.mailbox(BOB, "Work", &[(ALICE, "lrswitekx"), (CAROL, "lr"), ("anyone", "lk"), ("-carol@example.test", "k")]).await;
    let plans = s.mailbox(BOB, "Plans", &[(ALICE, "lrkx")]).await;
    let states = [s.one(BOB, "Mailbox/get", json!({"accountId": bob})).await["state"].clone(), s.one(CAROL, "Mailbox/get", json!({"accountId": bob})).await["state"].clone()];

    // Made with its parent's ACL, negative entries included.
    let r = set(&s, ALICE, BOB, json!({"create": {"n": {"name": "Größe", "parentId": work}}})).await;
    let made = r["created"]["n"].clone();
    let id = made["id"].as_str().unwrap_or_else(|| panic!("{r}")).to_string();
    assert_eq!((&made["myRights"]["mayCreateChild"], &made["myRights"]["mayDelete"], &made["myRights"]["mayShare"]), (&json!(true), &json!(true), &json!(false)), "{r}");
    assert_eq!(made["isSubscribed"], true, "{r}");
    let n: i64 = id[1..].parse().unwrap();
    assert_eq!(s.state.db.acl(n).await.unwrap(), s.state.db.acl(work[1..].parse().unwrap()).await.unwrap());
    assert_eq!(s.state.db.rights_for(n, ALICE).await.unwrap(), "lrswikxte");
    assert_eq!(s.state.db.rights_for(n, CAROL).await.unwrap(), "lr");
    assert_eq!(s.named(BOB, "Work/Gr&APYA3w-e").await.unwrap().id, n);
    // The subscription is Alice's, not Bob's.
    assert!(s.state.db.subscriptions(s.id(ALICE).await).await.unwrap().contains(&format!("Shared/{BOB}/Work/Gr&APYA3w-e")));
    assert!(!s.state.db.subscriptions(s.id(BOB).await).await.unwrap().iter().any(|x| x.contains("Gr&")));
    // The owner and another sharee hear of it.
    for (user, since) in [(BOB, &states[0]), (CAROL, &states[1])] {
        let c = s.one(user, "Mailbox/changes", json!({"accountId": bob, "sinceState": since})).await;
        assert_eq!(c["created"], json!([id]), "{user}: {c}");
    }

    // Renamed: same id, its own ACL, Alice still subscribed.
    s.state.db.set_acl(n, CAROL, "").await.unwrap();
    let acl = s.state.db.acl(n).await.unwrap();
    let r = set(&s, ALICE, BOB, json!({"update": {&id: {"name": "Sizes"}}})).await;
    assert!(r["updated"].get(&id).is_some(), "{r}");
    let r = set(&s, ALICE, BOB, json!({"update": {&id: {"parentId": plans}}})).await;
    assert!(r["updated"].get(&id).is_some(), "{r}");
    assert_eq!(s.named(BOB, "Plans/Sizes").await.unwrap().id, n);
    assert_eq!(s.state.db.acl(n).await.unwrap(), acl);
    let m = s.one(ALICE, "Mailbox/get", json!({"accountId": bob, "ids": [id]})).await["list"][0].clone();
    assert_eq!((&m["name"], &m["parentId"], &m["isSubscribed"]), (&json!("Sizes"), &json!(plans), &json!(true)), "{m}");
    // Sent back as it is (RFC 8620 §5.3): nothing changes.
    let r = set(&s, ALICE, BOB, json!({"update": {&id: {"name": "Sizes", "parentId": plans, "role": null, "myRights": m["myRights"]}}})).await;
    assert!(r["updated"].get(&id).is_some(), "{r}");

    // One made in one made in the same request, and what's inside moves too.
    let r = set(&s, ALICE, BOB, json!({"create": {"a": {"name": "A", "parentId": work}}})).await;
    let a = r["created"]["a"]["id"].as_str().unwrap().to_string();
    let r = s.jmap(ALICE, json!([
        ["Mailbox/set", {"accountId": bob, "create": {"b": {"name": "B", "parentId": a, "isSubscribed": false}}}, "1"],
        ["Mailbox/set", {"accountId": bob, "update": {&a: {"parentId": plans, "name": "A2"}}}, "2"],
        ["Mailbox/get", {"accountId": bob, "ids": ["#b"]}, "3"]])).await;
    assert_eq!(r[2][1]["list"][0]["parentId"], json!(a), "{r}");
    assert_eq!(r[2][1]["list"][0]["isSubscribed"], false, "{r}");
    assert!(s.named(BOB, "Plans/A2/B").await.is_some(), "{r}");

    let r = set(&s, ALICE, BOB, json!({"destroy": [a]})).await;
    assert_eq!(r["notDestroyed"][&a]["type"], "mailboxHasChild", "{r}");
    let r = set(&s, ALICE, BOB, json!({"destroy": [id], "onDestroyRemoveEmails": false})).await;
    assert_eq!(r["destroyed"], json!([id]), "{r}");
    let c = s.one(BOB, "Mailbox/changes", json!({"accountId": bob, "sinceState": r["oldState"]})).await;
    assert_eq!(c["destroyed"], json!([id]), "{c}");
}

#[tokio::test]
async fn a_shared_folder_changes_only_as_its_rights_allow() {
    let s = server().await;
    let bob = s.acc(BOB).await;
    let all = [(ALICE, "lrswitekx")];
    let seen = s.mailbox(BOB, "Seen", &[(ALICE, "lr")]).await;
    let k = s.mailbox(BOB, "Nest", &[(ALICE, "lrk")]).await;
    let x = s.mailbox(BOB, "Loose", &[(ALICE, "lrx")]).await;
    let full = s.mailbox(BOB, "Full", &all).await;
    let inbox = s.mailbox(BOB, "INBOX", &all).await;
    let sent = s.mailbox(BOB, "Sent", &all).await;
    let refused = json!({"type": "forbidden", "description": "You may not do that here"});

    // The top level, and mailboxes without `k`.
    for parent in [Value::Null, json!(seen), json!(x)] {
        let r = set(&s, ALICE, BOB, json!({"create": {"n": {"name": "New", "parentId": parent}}})).await;
        assert_eq!(r["notCreated"]["n"], refused, "{parent}: {r}");
    }
    // Renaming needs `x`; moving, `k` on the new parent too.
    for (id, patch) in [(&seen, json!({"name": "N"})), (&k, json!({"name": "N"})), (&x, json!({"parentId": seen})), (&seen, json!({"parentId": k})), (&full, json!({"parentId": x}))] {
        let r = set(&s, ALICE, BOB, json!({"update": {id: patch}})).await;
        assert_eq!(r["notUpdated"][id], refused, "{patch}: {r}");
    }
    for id in [&seen, &k, &inbox, &sent] {
        let r = set(&s, ALICE, BOB, json!({"destroy": [id], "onDestroyRemoveEmails": true})).await;
        assert_eq!(r["notDestroyed"][id], refused, "{r}");
    }
    // Mailboxes the owner's mail depends on stay put, whatever the rights.
    for id in [&inbox, &sent] {
        for patch in [json!({"name": "Mine"}), json!({"parentId": full})] {
            let r = set(&s, ALICE, BOB, json!({"update": {id: patch}})).await;
            assert_eq!(r["notUpdated"][id], refused, "{patch}: {r}");
        }
    }
    // Moved out of a mailbox to the top: refused.
    let child = s.mailbox(BOB, "Nest/Child", &[(ALICE, "lrx")]).await;
    let r = set(&s, ALICE, BOB, json!({"update": {&child: {"parentId": null}}})).await;
    assert_eq!(r["notUpdated"][&child], refused, "{r}");
    // A role and sharing are the owner's to give.
    for (key, v) in [("role", json!("archive")), ("shareWith", json!({})), ("isSubscribed", json!(true))] {
        let r = set(&s, ALICE, BOB, json!({"update": {&full: {key: v}}})).await;
        assert_eq!(r["notUpdated"][&full]["properties"], json!([key]), "{r}");
    }
    let r = set(&s, ALICE, BOB, json!({"create": {"n": {"name": "New", "parentId": full, "role": "trash"}}, "update": {&full: {"parentId": full}}})).await;
    assert_eq!(r["notCreated"]["n"]["properties"], json!(["role"]), "{r}");
    assert_eq!(r["notUpdated"][&full]["type"], "invalidProperties", "{r}");
    for name in ["", "a/b", "tab\there", &"x".repeat(256), &"y".repeat(254)] {
        let r = set(&s, ALICE, BOB, json!({"create": {"n": {"name": name, "parentId": full}}})).await;
        assert_eq!(r["notCreated"]["n"]["type"], "invalidProperties", "{name}: {r}");
    }
    // myRights says the same.
    let list = s.one(ALICE, "Mailbox/get", json!({"accountId": bob})).await["list"].clone();
    // What shared accounts can't be asked for isn't promised (RFC 8620 5.5).
    for of in ["Mailbox/query", "Email/query"] {
        assert_eq!(s.one(ALICE, of, json!({"accountId": bob})).await["canCalculateChanges"], false, "{of}");
        assert_eq!(s.one(BOB, of, json!({"accountId": bob})).await["canCalculateChanges"], true, "{of}");
    }
    let right = |id: &str| {
        let m = list.as_array().unwrap().iter().find(|m| m["id"] == id).unwrap();
        let r = &m["myRights"];
        assert_eq!(r["mayRename"], r["mayDelete"]);
        (r["mayCreateChild"] == true, r["mayRename"] == true)
    };
    assert_eq!([right(&seen), right(&k), right(&x), right(&full), right(&inbox), right(&sent)], [(false, false), (true, false), (false, true), (true, true), (true, false), (true, false)]);
    // Nothing changed.
    let bobs = s.one(BOB, "Mailbox/get", json!({"accountId": bob})).await;
    assert_eq!(bobs["list"].as_array().unwrap().len(), 6 + 5, "{bobs}");
}

#[tokio::test]
async fn mail_in_a_shared_folder_goes_only_with_rights_to_it() {
    let s = server().await;
    let refused = json!({"type": "forbidden", "description": "You may not do that here"});
    for (rights, asked, want) in [
        ("lrx", false, "mailboxHasEmail"),
        ("lrx", true, "forbidden"),
        ("lrxt", true, "forbidden"),
        ("lx", false, "forbidden"),
        ("lxte", true, "forbidden"),
        ("lrxte", false, "mailboxHasEmail"),
        ("lrxte", true, ""),
    ] {
        let id = s.mailbox(BOB, "Box", &[(ALICE, rights)]).await;
        let e = s.put(BOB, &id, MAIL).await;
        let r = set(&s, ALICE, BOB, json!({"destroy": [id], "onDestroyRemoveEmails": asked})).await;
        if want.is_empty() {
            assert_eq!(r["destroyed"], json!([id]), "{r}");
            assert!(s.state.db.messages_by_ids(s.id(BOB).await, &[e[1..].parse().unwrap()]).await.unwrap().is_empty());
            assert_eq!(s.state.db.get_account(s.id(BOB).await).await.unwrap().unwrap().used_bytes, 0);
        } else {
            assert_eq!(r["notDestroyed"][&id]["type"], want, "{rights} {asked}: {r}");
            if want == "forbidden" {
                assert_eq!(r["notDestroyed"][&id], refused, "{r}");
            }
            assert_eq!(s.state.db.messages_by_ids(s.id(BOB).await, &[e[1..].parse().unwrap()]).await.unwrap().len(), 1);
            s.state.db.delete_mailbox(id[1..].parse().unwrap()).await.unwrap();
            s.state.db.add_usage(s.id(BOB).await, -(MAIL.len() as i64)).await.unwrap();
        }
    }
}

#[tokio::test]
async fn folders_that_arent_shared_are_neither_told_of_nor_changed() {
    let s = server().await;
    let bob = s.acc(BOB).await;
    let all = [(ALICE, "lrswitekx")];
    let work = s.mailbox(BOB, "Work", &all).await;
    let secret = s.mailbox(BOB, "Work/Secret", &[]).await;
    let open = s.mailbox(BOB, "Open", &all).await;
    let kept = s.mailbox(BOB, "Open/Kept", &[(ALICE, "lr")]).await;
    let taken = s.mailbox(BOB, "Taken", &all).await;
    let loose = s.mailbox(BOB, "Hidden/Loose", &all).await;
    let before = s.state.db.list_mailboxes(s.id(BOB).await).await.unwrap().iter().map(|m| (m.id, m.name.clone())).collect::<Vec<_>>();
    let refused = json!({"type": "forbidden", "description": "You may not do that here"});

    // An id of one answers as one that never was.
    let gone = "m99999".to_string();
    let r = set(&s, ALICE, BOB, json!({
        "create": {"a": {"name": "N", "parentId": secret}, "b": {"name": "N", "parentId": gone}},
        "update": {&secret: {"name": "N"}, &gone: {"name": "N"}},
        "destroy": [secret, gone]})).await;
    assert_eq!(r["notCreated"]["a"], r["notCreated"]["b"], "{r}");
    assert_eq!(r["notUpdated"][&secret], r["notUpdated"][&gone], "{r}");
    assert_eq!(r["notDestroyed"][&secret], r["notDestroyed"][&gone], "{r}");
    assert_eq!(r["notDestroyed"][&gone]["type"], "notFound", "{r}");
    let r = set(&s, ALICE, BOB, json!({"update": {&taken: {"parentId": secret}, &open: {"parentId": gone}}})).await;
    assert_eq!(r["notUpdated"][&taken], r["notUpdated"][&open], "{r}");

    // One hidden inside, or one inside without `x`: the plain refusal,
    // though myRights can only tell of the second.
    for id in [&work, &open] {
        for change in [json!({"update": {id: {"name": "N"}}}), json!({"update": {id: {"parentId": taken}}}), json!({"destroy": [id], "onDestroyRemoveEmails": true})] {
            let r = set(&s, ALICE, BOB, change.clone()).await;
            let e = if change.get("destroy").is_some() { &r["notDestroyed"][id] } else { &r["notUpdated"][id] };
            assert_eq!(*e, refused, "{change}: {r}");
        }
    }
    let list = s.one(ALICE, "Mailbox/get", json!({"accountId": bob, "ids": [work, open, loose, secret]})).await;
    assert_eq!([&list["list"][0]["myRights"]["mayRename"], &list["list"][1]["myRights"]["mayRename"]], [true, false], "{list}");
    assert_eq!(list["notFound"], json!([secret]), "{list}");

    // A name a hidden mailbox has, in any case: the same refusal. One a
    // listed mailbox has is named as taken.
    for name in ["Secret", "sECRET"] {
        let r = set(&s, ALICE, BOB, json!({"create": {"n": {"name": name, "parentId": work}}, "update": {&taken: {"parentId": work, "name": name}}})).await;
        assert_eq!((&r["notCreated"]["n"], &r["notUpdated"][&taken]), (&refused, &refused), "{r}");
    }
    let r = set(&s, ALICE, BOB, json!({"create": {"n": {"name": "kept", "parentId": open}}, "update": {&taken: {"parentId": open, "name": "Kept"}}})).await;
    assert_eq!(r["notCreated"]["n"]["type"], "alreadyExists", "{r}");
    assert_eq!(r["notUpdated"][&taken]["type"], "invalidProperties", "{r}");
    // A top-level name only its owner sees.
    s.mailbox(BOB, "Diary", &[]).await;
    let r = set(&s, ALICE, BOB, json!({"update": {&taken: {"name": "diary"}}})).await;
    assert_eq!(r["notUpdated"][&taken], refused, "{r}");
    let r = set(&s, ALICE, BOB, json!({"update": {&taken: {"name": "inbox"}}})).await;
    assert_eq!(r["notUpdated"][&taken], refused, "{r}");
    let mut after = s.state.db.list_mailboxes(s.id(BOB).await).await.unwrap().iter().map(|m| (m.id, m.name.clone())).collect::<Vec<_>>();
    after.retain(|(_, n)| n != "Diary");
    assert_eq!(before, after);

    // Its parent isn't shared: shown at the top, renamed where it is.
    let r = set(&s, ALICE, BOB, json!({"update": {&loose: {"name": "Free", "parentId": null}}})).await;
    assert!(r["updated"].get(&loose).is_some(), "{r}");
    assert!(s.named(BOB, "Hidden/Free").await.is_some());
    let _ = kept;

    // Nothing shared with rights over mailboxes, or nothing at all.
    for (user, kind) in [(CAROL, "accountNotFound"), (CAROL, "accountNotSupportedByMethod")] {
        if kind != "accountNotFound" {
            s.mailbox(BOB, "Open", &[(CAROL, "lrswite")]).await;
        }
        let r = s.jmap(user, json!([["Mailbox/set", {"accountId": bob, "destroy": [open]}, "c"]])).await;
        assert_eq!((&r[0][0], &r[0][1]["type"]), (&json!("error"), &json!(kind)), "{r}");
    }
}

#[tokio::test]
async fn owner_and_sharees_are_pushed_a_shared_folders_changes() {
    use futures::StreamExt;
    let s = server().await;
    let bob = s.acc(BOB).await;
    let work = s.mailbox(BOB, "Work", &[(ALICE, "lrkx"), (CAROL, "lr")]).await;
    let mut streams = vec![];
    for user in [BOB, CAROL] {
        let r = s.http.get(format!("{}/jmap/eventsource?types=Mailbox&closeafter=state&ping=0", s.base)).basic_auth(user, Some(PASSWORD)).send().await.unwrap();
        assert_eq!(r.status(), 200);
        let mut stream = r.bytes_stream();
        stream.next().await.unwrap().unwrap();
        streams.push((user, stream));
    }
    let r = set(&s, ALICE, BOB, json!({"create": {"n": {"name": "New", "parentId": work}}})).await;
    assert!(r["created"]["n"]["id"].is_string(), "{r}");
    for (user, stream) in streams {
        let rest: Vec<_> = tokio::time::timeout(std::time::Duration::from_secs(30), stream.collect()).await.unwrap_or_else(|_| panic!("{user} heard nothing"));
        let text: String = rest.into_iter().map(|b| String::from_utf8_lossy(&b.unwrap()).into_owned()).collect();
        assert!(text.contains(&format!("\"{bob}\":{{\"Mailbox\"")), "{user}: {text}");
    }
}

/// Bob sends a message as the app does; its submission id and Message-ID.
async fn sent(s: &Srv, to: &[&str], extra: &str, params: Value) -> (String, String) {
    let bob = s.acc(BOB).await;
    let mid = format!("{}@example.test", uuid::Uuid::new_v4().simple());
    let raw = format!("From: {BOB}\r\nTo: {}\r\nSubject: Offer\r\nMessage-ID: <{mid}>\r\nDisposition-Notification-To: {BOB}\r\n{extra}\r\nhi\r\n", to.join(", "));
    let e = s.put(BOB, &s.mailbox(BOB, "Sent", &[]).await, &raw).await;
    let r = s.one(BOB, "EmailSubmission/set", json!({"accountId": bob, "create": {"s": {"emailId": e, "identityId": format!("i{}", &bob[1..]),
        "envelope": {"mailFrom": {"email": BOB, "parameters": params}, "rcptTo": to.iter().map(|t| json!({"email": t})).collect::<Vec<_>>()}}}})).await;
    (r["created"]["s"]["id"].as_str().unwrap_or_else(|| panic!("{r}")).to_string(), mid)
}

/// As the app follows it, and the blobs of the reports.
async fn status(s: &Srv, id: &str) -> Value {
    let args = json!({"accountId": s.acc(BOB).await, "ids": [id], "properties": ["id", "undoStatus", "deliveryStatus", "dsnBlobIds", "mdnBlobIds"]});
    s.one(BOB, "EmailSubmission/get", args).await["list"][0].take()
}

async fn submission_changes(s: &Srv, since: &Value) -> Value {
    s.one(BOB, "EmailSubmission/changes", json!({"accountId": s.acc(BOB).await, "sinceState": since, "maxChanges": 200})).await
}

fn bounce(action: &str, rcpt: &str, envid: &str, mid: &str) -> String {
    let envid = if envid.is_empty() { String::new() } else { format!("Original-Envelope-Id: {envid}\r\n") };
    format!("From: MAILER-DAEMON@elsewhere.test\r\nTo: {BOB}\r\nSubject: Undelivered\r\nMIME-Version: 1.0\r\nContent-Type: multipart/report; report-type=delivery-status; boundary=\"b\"\r\n\r\n--b\r\n\r\nSorry.\r\n--b\r\nContent-Type: message/delivery-status\r\n\r\nReporting-MTA: dns; mx.elsewhere.test\r\n{envid}\r\nFinal-Recipient: rfc822; {rcpt}\r\nAction: {action}\r\nStatus: 5.1.1\r\n\r\n--b\r\nContent-Type: text/rfc822-headers\r\n\r\nFrom: {BOB}\r\nMessage-ID: <{mid}>\r\n\r\n--b--\r\n")
}

fn receipt(kind: &str, rcpt: &str, mid: &str) -> String {
    format!("From: {rcpt}\r\nTo: {BOB}\r\nSubject: Read: Offer\r\nMIME-Version: 1.0\r\nContent-Type: multipart/report; report-type=disposition-notification; boundary=\"b\"\r\n\r\n--b\r\n\r\nRead.\r\n--b\r\nContent-Type: message/disposition-notification\r\n\r\nReporting-UA: phone\r\nFinal-Recipient: rfc822; {rcpt}\r\nOriginal-Message-ID: <{mid}>\r\nDisposition: manual-action/MDN-sent-manually; {kind}\r\n\r\n--b--\r\n")
}

/// Another server took it, as the queue records it.
async fn taken(s: &Srv, id: &str, rcpt: &str) {
    picacho_server::submit::queue_outcome(&s.state, id[1..].parse().unwrap(), rcpt, true, "250 2.0.0 Relayed").await;
}

async fn kept(s: &Srv) -> i64 {
    use sqlx::Row;
    sqlx::query("SELECT COUNT(*) FROM submission_reports").fetch_one(&s.state.db.pool).await.unwrap().get(0)
}

const CY: &str = "cy@elsewhere.test";
const DEE: &str = "dee@elsewhere.test";

#[tokio::test]
async fn bounces_and_read_receipts_say_what_became_of_sent_mail() {
    let s = server().await;
    let bob = s.acc(BOB).await;
    let (id, mid) = sent(&s, &[CY, DEE], "", json!({"ENVID": "offer+1"})).await;
    let st = status(&s, &id).await;
    assert_eq!(st["deliveryStatus"][CY], json!({"smtpReply": "250 2.0.0 Queued for delivery", "delivered": "queued", "displayed": "unknown"}), "{st}");
    assert_eq!((&st["dsnBlobIds"], &st["mdnBlobIds"]), (&json!([]), &json!([])), "{st}");
    taken(&s, &id, CY).await;
    taken(&s, &id, DEE).await;
    let state = s.one(BOB, "EmailSubmission/get", json!({"accountId": bob, "ids": []})).await["state"].clone();

    // By envelope id (xtext, RFC 3461 §4), without the original's header.
    s.arrives("", BOB, &bounce("failed", CY, "offer+2B1", "other@x")).await;
    let st = status(&s, &id).await;
    assert_eq!((&st["deliveryStatus"][CY]["delivered"], &st["deliveryStatus"][DEE]["delivered"]), (&json!("no"), &json!("yes")), "{st}");
    assert_eq!(st["deliveryStatus"][CY]["smtpReply"], "250 2.0.0 Relayed", "{st}");
    let c = submission_changes(&s, &state).await;
    assert_eq!(c["updated"], json!([id]), "{c}");
    // By Message-ID.
    s.arrives(DEE, BOB, &receipt("displayed", "Dee@Elsewhere.test", &mid)).await;
    let st = status(&s, &id).await;
    assert_eq!((&st["deliveryStatus"][CY]["displayed"], &st["deliveryStatus"][DEE]["displayed"]), (&json!("unknown"), &json!("yes")), "{st}");
    let c = submission_changes(&s, &c["newState"]).await;
    assert_eq!(c["updated"], json!([id]), "{c}");

    // The blobs are the reports as they came, until they're deleted.
    let (dsn, mdn) = (st["dsnBlobIds"][0].as_str().unwrap().to_string(), st["mdnBlobIds"][0].as_str().unwrap().to_string());
    for (blob, has) in [(&dsn, "Reporting-MTA: dns; mx.elsewhere.test"), (&mdn, "Reporting-UA: phone")] {
        let r = s.http.get(format!("{}/jmap/download/{bob}/{blob}/report", s.base)).basic_auth(BOB, Some(PASSWORD)).send().await.unwrap();
        assert!(r.status().is_success());
        assert!(r.text().await.unwrap().contains(has));
    }
    let inbox = s.named(BOB, "INBOX").await.unwrap().id;
    let uids: Vec<i64> = s.state.db.view(inbox).await.unwrap().iter().map(|m| m.uid).collect();
    s.state.db.expunge(inbox, &uids).await.unwrap();
    let st = status(&s, &id).await;
    assert_eq!((&st["dsnBlobIds"], &st["mdnBlobIds"]), (&json!([]), &json!([])), "{st}");
    assert_eq!((&st["deliveryStatus"][CY]["delivered"], &st["deliveryStatus"][DEE]["displayed"]), (&json!("no"), &json!("yes")), "{st}");
    // Forgotten with the submission.
    s.one(BOB, "EmailSubmission/set", json!({"accountId": bob, "destroy": [id]})).await;
    assert_eq!(kept(&s).await, 0);
}

#[tokio::test]
async fn a_colleague_reads_it_and_the_sender_hears() {
    let s = server().await;
    let (id, _) = sent(&s, &[ALICE], "", Value::Null).await;
    let alice = s.acc(ALICE).await;
    let e = s.one(ALICE, "Email/query", json!({"accountId": alice})).await["ids"][0].clone();
    // As the app sends a receipt.
    let r = s.one(ALICE, "MDN/send", json!({"accountId": alice, "identityId": format!("i{}", &alice[1..]), "send": {"r": {"forEmailId": e, "subject": "Read: Offer",
        "textBody": "Read.", "disposition": {"actionMode": "manual-action", "sendingMode": "mdn-sent-manually", "type": "displayed"}}}})).await;
    assert!(r["sent"]["r"].is_object(), "{r}");
    let st = status(&s, &id).await;
    assert_eq!(st["deliveryStatus"][ALICE], json!({"smtpReply": "250 2.0.0 Delivered", "delivered": "yes", "displayed": "yes"}), "{st}");
    assert_eq!(st["mdnBlobIds"].as_array().unwrap().len(), 1, "{st}");
}

#[tokio::test]
async fn forged_reports_change_nothing() {
    let s = server().await;
    let (id, mid) = sent(&s, &[CY, ALICE], "", json!({"ENVID": "e1"})).await;
    let first = status(&s, &id).await;
    let state = s.one(BOB, "EmailSubmission/get", json!({"accountId": s.acc(BOB).await, "ids": []})).await["state"].clone();
    // Another message, another recipient, none, or someone else's submission.
    for msg in [bounce("failed", CY, "", "guess@example.test"), bounce("failed", DEE, "e1", &mid), bounce("failed", "", "e1", &mid), receipt("displayed", DEE, &mid), receipt("displayed", CY, "guess@example.test")] {
        s.arrives("x@evil.test", BOB, &msg).await;
    }
    s.arrives("x@evil.test", CAROL, &bounce("failed", CY, "e1", &mid)).await;
    assert_eq!(kept(&s).await, 0, "nothing is kept of them");
    assert_eq!(submission_changes(&s, &state).await["updated"], json!([]));
    // About it, but the server knows better: it's still in the queue here,
    // and Alice's copy was delivered here.
    for msg in [bounce("delivered", CY, "e1", &mid), receipt("displayed", CY, &mid), bounce("failed", ALICE, "e1", &mid)] {
        s.arrives("x@evil.test", BOB, &msg).await;
    }
    assert_eq!(status(&s, &id).await["deliveryStatus"], first["deliveryStatus"]);
    // Refused by the other server: no one displayed it.
    picacho_server::submit::queue_outcome(&s.state, id[1..].parse().unwrap(), CY, false, "550 5.1.1 No such user").await;
    let st = status(&s, &id).await;
    assert_eq!(st["deliveryStatus"][CY], json!({"smtpReply": "550 5.1.1 No such user", "delivered": "no", "displayed": "unknown"}), "{st}");

    // Held, then canceled: never sent, so nothing can come back about it.
    let until = picacho_server::util::now() + 3600;
    let (held, held_mid) = sent(&s, &[CY], "", json!({"HOLDUNTIL": picacho_server::time::utc_date(until)})).await;
    let before = kept(&s).await;
    s.arrives(CY, BOB, &receipt("displayed", CY, &held_mid)).await;
    s.one(BOB, "EmailSubmission/set", json!({"accountId": s.acc(BOB).await, "update": {&held: {"undoStatus": "canceled"}}})).await;
    s.arrives(CY, BOB, &receipt("displayed", CY, &held_mid)).await;
    assert_eq!(kept(&s).await, before);
    assert_eq!(status(&s, &held).await["deliveryStatus"][CY]["displayed"], "unknown");

    // The same report again is one report.
    let one = bounce("failed", ALICE, "e1", &mid);
    for _ in 0..3 {
        picacho_server::smtp::deliver_local_from(&s.state, s.id(BOB).await, "", BOB, one.as_bytes(), false).await.unwrap();
        assert_eq!(kept(&s).await, before + 1);
    }
}

#[tokio::test]
async fn mail_the_queue_gives_up_on_is_told_of() {
    use picacho_server::settings::{Route, TlsMode, Transport, TransportKind};
    let s = server().await;
    // A relay that isn't there.
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let mut set = (*s.state.settings()).clone();
    set.delivery.transports.push(Transport { id: "gone".into(), kind: TransportKind::Smtp, host: "127.0.0.1".into(), port, tls: TlsMode::None, ..Default::default() });
    set.delivery.routes.push(Route { pattern: "elsewhere.test".into(), transport: "gone".into() });
    s.state.save_settings(set).await.unwrap();
    let (id, _) = sent(&s, &[CY], "", Value::Null).await;
    sqlx::query("UPDATE queue SET created_at = 0").execute(&s.state.db.pool).await.unwrap();
    picacho_server::queue::spawn_worker(s.state.clone());
    let mut st = Value::Null;
    for _ in 0..100 {
        st = status(&s, &id).await;
        if st["dsnBlobIds"] != json!([]) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    s.state.shutdown.cancel();
    assert_eq!(st["deliveryStatus"][CY]["delivered"], "no", "{st}");
    assert_eq!(st["dsnBlobIds"].as_array().unwrap().len(), 1, "the server's own bounce: {st}");
}

/// Mail sent before reports were linked: named by its ENVID or by its
/// message still here, once, and the reports already here are read then.
#[tokio::test]
async fn reports_about_older_mail_are_linked_once() {
    use picacho_server::submission_reports::catch_up;
    let s = server().await;
    let (by_id, mid) = sent(&s, &[CY, ALICE], "", Value::Null).await;
    let (by_envid, _) = sent(&s, &[DEE], "", json!({"ENVID": "old+1"})).await;
    let (lost, lost_mid) = sent(&s, &[CY], "", Value::Null).await;
    let (junk, junk_mid) = sent(&s, &[CY], "", Value::Null).await;
    for (id, to) in [(&by_id, CY), (&by_envid, DEE), (&lost, CY), (&junk, CY)] {
        taken(&s, id, to).await;
    }
    // As they were kept then.
    let db = &s.state.db;
    sqlx::query("DELETE FROM submission_refs").execute(&db.pool).await.unwrap();
    sqlx::query("UPDATE submissions SET delivery = REPLACE(REPLACE(delivery, ',\"known\":true', ''), '\"known\":true,', '')").execute(&db.pool).await.unwrap();
    for x in [&by_envid, &lost] {
        sqlx::query("DELETE FROM messages WHERE id = (SELECT email_id FROM submissions WHERE id = $1)").bind(x[1..].parse::<i64>().unwrap()).execute(&db.pool).await.unwrap();
    }
    s.arrives(CY, BOB, &receipt("displayed", CY, &mid)).await;
    s.arrives("", BOB, &bounce("failed", DEE, "old+1", "other@x")).await;
    s.arrives(CY, BOB, &receipt("displayed", CY, &lost_mid)).await;
    // Alice's copy was delivered here: a bounce from her changes nothing.
    s.arrives(ALICE, BOB, &bounce("failed", ALICE, "", &mid)).await;
    picacho_server::smtp::deliver_local_from(&s.state, s.id(BOB).await, CY, BOB, receipt("displayed", CY, &junk_mid).as_bytes(), true).await.unwrap();
    assert_eq!(kept(&s).await, 0);

    assert_eq!(catch_up(&s.state).await.unwrap(), 3);
    let st = status(&s, &by_id).await;
    assert_eq!((&st["deliveryStatus"][CY]["displayed"], &st["deliveryStatus"][ALICE]["delivered"]), (&json!("yes"), &json!("yes")), "{st}");
    assert_eq!(st["mdnBlobIds"].as_array().unwrap().len(), 1, "{st}");
    let st = status(&s, &by_envid).await;
    assert_eq!(st["deliveryStatus"][DEE]["delivered"], "no", "{st}");
    for x in [&lost, &junk] {
        assert_eq!(status(&s, x).await["deliveryStatus"][CY]["displayed"], "unknown");
    }
    // What comes now finds it too; the pass doesn't run again.
    s.arrives(CY, BOB, &receipt("displayed", CY, &junk_mid)).await;
    assert_eq!(status(&s, &junk).await["deliveryStatus"][CY]["displayed"], "yes");
    sqlx::query("DELETE FROM submission_refs").execute(&db.pool).await.unwrap();
    assert_eq!(catch_up(&s.state).await.unwrap(), 0);
}

#[tokio::test]
async fn older_zero_access_mail_is_left_alone() {
    let s = server().await;
    let (_, mid) = sent(&s, &[CY], "", json!({"ENVID": "e9"})).await;
    s.arrives(CY, BOB, &receipt("displayed", CY, &mid)).await;
    for sql in ["DELETE FROM submission_refs", "DELETE FROM submission_reports"] {
        sqlx::query(sql).execute(&s.state.db.pool).await.unwrap();
    }
    sqlx::query("INSERT INTO za_accounts (account_id, version, public_key, mode, updated) VALUES ($1, 1, $2, 'open', 0)")
        .bind(s.id(BOB).await)
        .bind(picacho_server::za::b64(&[9u8; 32]))
        .execute(&s.state.db.pool)
        .await
        .unwrap();
    assert_eq!(picacho_server::submission_reports::catch_up(&s.state).await.unwrap(), 0);
    assert_eq!(kept(&s).await, 0);
}

fn public_key() -> String {
    use pgp::composed::{EncryptionCaps, KeyType, SecretKeyParamsBuilder, SignedPublicKey, SubkeyParamsBuilder};
    use pgp::crypto::ecc_curve::ECCCurve;
    let mut encrypt = SubkeyParamsBuilder::default();
    encrypt.key_type(KeyType::ECDH(ECCCurve::Curve25519Legacy)).can_sign(false).can_encrypt(EncryptionCaps::All);
    let mut params = SecretKeyParamsBuilder::default();
    params.key_type(KeyType::Ed25519Legacy).can_certify(true).can_sign(true).can_encrypt(EncryptionCaps::None).primary_user_id(format!("Bob <{BOB}>")).subkeys(vec![encrypt.build().unwrap()]);
    SignedPublicKey::from(params.build().unwrap().generate(&mut rand::rng()).unwrap()).to_armored_string(Default::default()).unwrap()
}

/// The server can't say what's in mail it keeps encrypted.
#[tokio::test]
async fn encrypted_mail_isnt_said_to_have_attachments() {
    let s = server().await;
    let id = s.id(BOB).await;
    s.state.db.set_encryption_key(id, Some((&public_key(), "fp"))).await.unwrap();
    let mail = format!("From: {CY}\r\nTo: {BOB}\r\nSubject: x\r\n\r\nhi\r\n");
    picacho_server::smtp::deliver_local_from(&s.state, id, CY, BOB, mail.as_bytes(), false).await.unwrap();
    let inbox = s.state.db.mailbox(id, "INBOX").await.unwrap().unwrap();
    let row = s.state.db.messages_by_uids(inbox.id, 1, i64::MAX).await.unwrap().remove(0);
    let raw = s.state.blobs.get(&row.blob).await.unwrap();
    assert!(String::from_utf8_lossy(&raw).contains("BEGIN PGP MESSAGE") && row.flags.is_empty(), "{}", row.flags);
}

#[tokio::test]
async fn reports_in_encrypted_junk_and_zero_access_mail() {
    let s = server().await;
    let id = s.id(BOB).await;
    // Filed as junk: not believed.
    let (sub, mid) = sent(&s, &[CY], "", Value::Null).await;
    taken(&s, &sub, CY).await;
    picacho_server::smtp::deliver_local_from(&s.state, id, CY, BOB, receipt("displayed", CY, &mid).as_bytes(), true).await.unwrap();
    assert_eq!(kept(&s).await, 0);
    // Encrypted to its owner's key when stored: read as it arrives, and the
    // blob is the encrypted report.
    s.state.db.set_encryption_key(id, Some((&public_key(), "fp"))).await.unwrap();
    s.arrives(CY, BOB, &receipt("displayed", CY, &mid)).await;
    let st = status(&s, &sub).await;
    assert_eq!(st["deliveryStatus"][CY]["displayed"], "yes", "{st}");
    let r = s.http.get(format!("{}/jmap/download/a{id}/{}/report", s.base, st["mdnBlobIds"][0].as_str().unwrap())).basic_auth(BOB, Some(PASSWORD)).send().await.unwrap();
    let text = r.text().await.unwrap();
    assert!(text.contains("multipart/encrypted") && !text.contains("disposition-notification"), "{text}");
    // Zero-access: nothing to link by, before or after it's turned on.
    sqlx::query("INSERT INTO za_accounts (account_id, version, public_key, mode, updated) VALUES ($1, 1, $2, 'private', 0)")
        .bind(id)
        .bind(picacho_server::za::b64(&[9u8; 32]))
        .execute(&s.state.db.pool)
        .await
        .unwrap();
    let account = s.state.db.get_account(id).await.unwrap().unwrap();
    picacho_server::za::migrate(&s.state, &account).await.unwrap();
    let o = picacho_server::submit::Outgoing {
        identity: String::new(),
        email_id: 0,
        thread_id: 0,
        sender: BOB.into(),
        rcpts: vec![CY.into()],
        message: b"From: bob@example.test\r\nMessage-ID: <za@example.test>\r\n\r\nhi\r\n".to_vec(),
        dsn: Default::default(),
        requiretls: false,
        hold_until: None,
    };
    picacho_server::submit::submit(&s.state, &account, o).await.unwrap();
    s.arrives(CY, BOB, &receipt("displayed", CY, "za@example.test")).await;
    use sqlx::Row;
    let refs: i64 = sqlx::query("SELECT COUNT(*) FROM submission_refs").fetch_one(&s.state.db.pool).await.unwrap().get(0);
    assert_eq!((refs, kept(&s).await), (0, 0));
}

/// The header fields the app's listings ask for.
const LISTED: &[&str] = &[
    "header:List-Unsubscribe:asURLs",
    "header:List-Unsubscribe-Post:asText",
    "header:Disposition-Notification-To:asText",
    "header:Auto-Submitted:asText",
    "header:X-Priority:asText",
    "header:Importance:asText",
    "header:Priority:asText",
    "header:X-MSMail-Priority:asText",
    "header:MT-Priority:asText",
    "header:Delivered-To:asText",
    "header:X-Spam-Status:asText:all",
    "header:X-Spam-Flag:asText:all",
    "header:X-Spam-Score:asText:all",
    "header:X-Spamd-Result:asText:all",
    "header:X-Rspamd-Score:asText:all",
    "header:X-Spam:asText:all",
    "header:Authentication-Results:asText:all",
    "header:Expires:asDate",
    "header:List-Id:asRaw",
    "header:Author:asRaw:all",
    "header:SIO-Label:asRaw:all",
    "header:Message-Context:asRaw:all",
];

#[tokio::test]
async fn a_listings_header_fields_are_the_same_without_the_body() {
    for mode in ["local", "encrypted", "database"] {
        let s = server_with(|c| {
            c.storage.encrypt = mode == "encrypted";
            if mode == "database" {
                c.storage.messages.kind = picacho_server::config::BlobKind::Database;
            }
            c.storage.attachments = Some(toml::from_str("kind = \"local\"\nthreshold_bytes = 4096").unwrap());
        })
        .await;
        let bob = s.acc(BOB).await;
        let inbox = s.mailbox(BOB, "INBOX", &[(ALICE, "lr")]).await;
        let head = "From: a@b.test\r\nTo: bob@example.test\r\nSubject: =?utf-8?Q?Gr=C3=BC=C3=9Fe?=\r\nList-Unsubscribe: <mailto:u@b.test>,\r\n <https://b.test/u>\r\nX-Spam-Status: No\r\nX-Spam-Status: Yes\r\nExpires: Wed, 03 Dec 2025 17:22:57 +0000\r\nList-Id: Users\r\n <users.b.test>\r\n";
        let pdf = format!("{}\r\n", "QUJD".repeat(19)).repeat(500);
        let mut ids = vec![];
        for raw in [
            format!("{head}\r\nX-Spam-Status: body\r\n"),
            format!("{head}{}Importance: high\r\n\r\nbody\r\n", format!("X-Pad: {}\r\n", "p".repeat(80)).repeat(1000)),
            format!("{head}MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"b\"\r\n\r\n--b\r\nX-Priority: 1\r\n\r\nhi\r\n--b\r\nContent-Type: application/pdf\r\nContent-Disposition: attachment\r\nContent-Transfer-Encoding: base64\r\n\r\n{pdf}\r\n--b--\r\n"),
            head.to_string(),
            "\r\nX-Priority: 1\r\n".to_string(),
        ] {
            ids.push(s.put(BOB, &inbox, &raw).await);
        }
        s.state.db.set_encryption_key(s.id(BOB).await, Some((&public_key(), "fp"))).await.unwrap();
        s.arrives("a@b.test", BOB, &format!("{head}\r\nsecret")).await;
        let newest = s.state.db.view(inbox[1..].parse().unwrap()).await.unwrap().last().unwrap().uid;
        ids.push(format!("e{}", s.state.db.messages_by_uids(inbox[1..].parse().unwrap(), newest, newest).await.unwrap()[0].id));
        let mut props: Vec<&str> = LISTED.to_vec();
        props.extend(["id", "subject", "headers"]);
        for user in [BOB, ALICE] {
            // Read for the header alone first, before the whole is in memory.
            s.state.blobs.forget_prefix("");
            let alone = s.one(user, "Email/get", json!({"accountId": bob, "ids": ids, "properties": props})).await["list"].take();
            let mut with_body = props.clone();
            with_body.push("textBody");
            let mut whole = s.one(user, "Email/get", json!({"accountId": bob, "ids": ids, "properties": with_body})).await["list"].take();
            for e in whole.as_array_mut().unwrap() {
                e.as_object_mut().unwrap().remove("textBody");
            }
            assert_eq!(alone, whole, "{mode}: {user}");
            assert_eq!(alone.as_array().unwrap().len(), 6);
            for i in [0, 1, 2, 3, 5] {
                let e = &alone[i];
                assert_eq!(e["header:List-Unsubscribe:asURLs"], json!(["mailto:u@b.test", "https://b.test/u"]), "{e}");
                // The last one came through this server's own filter.
                assert_eq!(e["header:X-Spam-Status:asText:all"].as_array().unwrap().len(), if i == 5 { 3 } else { 2 }, "{e}");
                assert_eq!(e["header:Expires:asDate"], "2025-12-03T17:22:57Z", "{e}");
            }
            assert_eq!((&alone[1]["header:Importance:asText"], &alone[2]["header:X-Priority:asText"]), (&json!("high"), &Value::Null));
        }
    }
}
