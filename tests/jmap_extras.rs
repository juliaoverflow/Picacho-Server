//! JMAP mail features added for the Picacho app, against a real server:
//! mailboxes changed in someone else's account.
use picacho_server::config::Config;
use picacho_server::db::Mailbox;
use picacho_server::state::{AppState, State};
use serde_json::{json, Value};
use std::net::SocketAddr;

const PASSWORD: &str = "Correct-Horse-9";
const BOB: &str = "bob@example.test";
const ALICE: &str = "alice@example.test";
const CAROL: &str = "carol@example.test";

struct Srv {
    state: State,
    base: String,
    http: reqwest::Client,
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
    s.filter.bayes = false;
    state.save_settings(s).await.unwrap();
    let d = state.db.create_domain("example.test", "local", "").await.unwrap();
    let hash = picacho_server::auth::hash_password(PASSWORD).unwrap();
    for (a, n) in [(BOB, "Bob"), (ALICE, "Alice"), (CAROL, "Carol")] {
        state.db.create_account(a, d, &hash, n, "user", 0).await.unwrap();
    }
    let any: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let web = picacho_server::web::serve(state.clone(), any).await.unwrap();
    Srv { state, base: format!("http://{web}"), http: reqwest::Client::new(), _dir: dir }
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
