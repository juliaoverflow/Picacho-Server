//! Admin REST API (bearer tokens) and JMAP, against a real server.
use picacho_server::config::Config;
use picacho_server::state::AppState;
use serde_json::{json, Value};

struct Srv {
    base: String,
    _dir: tempfile::TempDir,
    admin_token: String,
    state: picacho_server::state::State,
}

async fn start() -> Srv {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config { hostname: Some("mx.test".into()), ..Default::default() };
    cfg.storage.data_dir = dir.path().to_path_buf();
    let state = AppState::new(cfg).await.unwrap();
    let mut s = (*state.settings()).clone();
    s.server.setup_complete = true;
    s.server.primary_domain = Some("example.test".into());
    s.security.verify_inbound = false;
    state.save_settings(s).await.unwrap();
    let d = state.db.create_domain("example.test", "local", "").await.unwrap();
    let hash = picacho_server::auth::hash_password("Correct-Horse-9").unwrap();
    let admin = state.db.create_account("root@example.test", d, &hash, "Root", "admin", 0).await.unwrap();
    state.db.create_account("bob@example.test", d, &hash, "Bob", "user", 0).await.unwrap();
    state.db.create_account("alice@example.test", d, &hash, "Alice", "user", 0).await.unwrap();
    let (secret, h, prefix) = picacho_server::auth::generate_token();
    state.db.create_token(admin, "ci", &h, &prefix, "admin", None).await.unwrap();
    let addr = picacho_server::web::serve(state.clone(), "127.0.0.1:0".parse().unwrap()).await.unwrap();
    Srv { base: format!("http://{addr}"), _dir: dir, admin_token: secret, state }
}

#[tokio::test]
async fn rest_api_with_tokens() {
    let s = start().await;
    let c = reqwest::Client::new();
    // No credentials, bad token.
    assert_eq!(c.get(format!("{}/api/v1/accounts", s.base)).send().await.unwrap().status(), 401);
    let r = c.get(format!("{}/api/v1/accounts", s.base)).bearer_auth("pmk_nope").send().await.unwrap();
    assert_eq!(r.status(), 401);
    // List, create, read by email, update, password, delete.
    let list: Value = c.get(format!("{}/api/v1/accounts", s.base)).bearer_auth(&s.admin_token).send().await.unwrap().json().await.unwrap();
    assert_eq!(list.as_array().unwrap().len(), 3);
    let r = c
        .post(format!("{}/api/v1/accounts", s.base))
        .bearer_auth(&s.admin_token)
        .json(&json!({"email": "carol@example.test", "password": "Another-Passw0rd", "display_name": "Carol", "quota_mb": 100}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap());
    let a: Value = c.get(format!("{}/api/v1/accounts/carol@example.test", s.base)).bearer_auth(&s.admin_token).send().await.unwrap().json().await.unwrap();
    assert_eq!(a["quota_bytes"], 100 * 1024 * 1024);
    let r = c
        .patch(format!("{}/api/v1/accounts/carol@example.test", s.base))
        .bearer_auth(&s.admin_token)
        .json(&json!({"active": false, "forward_to": "x@elsewhere.test"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let r = c
        .post(format!("{}/api/v1/accounts/carol@example.test/password", s.base))
        .bearer_auth(&s.admin_token)
        .json(&json!({"password": "short"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400);
    let r = c.delete(format!("{}/api/v1/accounts/carol@example.test", s.base)).bearer_auth(&s.admin_token).send().await.unwrap();
    assert_eq!(r.status(), 200);
    let d: Value = c.get(format!("{}/api/v1/domains/example.test", s.base)).bearer_auth(&s.admin_token).send().await.unwrap().json().await.unwrap();
    assert_eq!(d["name"], "example.test");
    let spec: Value = c.get(format!("{}/api/v1/openapi.json", s.base)).bearer_auth(&s.admin_token).send().await.unwrap().json().await.unwrap();
    assert_eq!(spec["openapi"], "3.1.0");
    // Cookie-less POST without the CSRF header but with a token is fine; with neither it's refused.
    let r = c.post(format!("{}/api/v1/aliases", s.base)).json(&json!({})).send().await.unwrap();
    assert_eq!(r.status(), 403);
}

#[tokio::test]
async fn every_console_page_opens_at_its_own_address() {
    let s = start().await;
    let shell = include_str!("../web/src/pages/Shell.svelte");
    let pages: Vec<&str> = shell.split("{ path: '").skip(1).filter_map(|p| p.split('\'').next()).collect();
    assert!(pages.len() > 15 && pages.contains(&"/calendars"), "{pages:?}");
    // Reloading a page asks the server for it, so no protocol may answer there
    // (the calendars page was once at /dav, and asked for a password).
    for page in pages {
        let r = reqwest::get(format!("{}{page}", s.base)).await.unwrap();
        assert_eq!(r.status(), 200, "{page}");
        assert!(r.headers().get("www-authenticate").is_none(), "{page}");
    }
}

#[tokio::test]
async fn a_refused_body_says_which_field() {
    let s = start().await;
    let c = reqwest::Client::new();
    let url = format!("{}/api/v1/settings", s.base);
    let mut set: Value = c.get(&url).bearer_auth(&s.admin_token).send().await.unwrap().json().await.unwrap();
    // An emptied number field, as the console sends it.
    set["settings"]["security"]["ban_secs"] = Value::Null;
    let r = c.put(&url).bearer_auth(&s.admin_token).json(&set["settings"]).send().await.unwrap();
    assert_eq!(r.status(), 422);
    let e: Value = r.json().await.unwrap();
    assert_eq!(e, json!({"error": "security.ban_secs: invalid type: null, expected u64"}));
    assert_eq!(s.state.settings().security.ban_secs, 3600);
    for (kind, body, status) in [("application/json", "{\"a\":", 400), ("text/plain", "{}", 415)] {
        let r = c.put(&url).bearer_auth(&s.admin_token).header("content-type", kind).body(body).send().await.unwrap();
        assert_eq!(r.status(), status, "{kind}");
        assert!(!r.json::<Value>().await.unwrap()["error"].as_str().unwrap().is_empty(), "{kind}");
    }
}

#[tokio::test]
async fn domain_bimi_guidance() {
    let s = start().await;
    let c = reqwest::Client::new();
    let url = format!("{}/api/v1/domains/example.test", s.base);
    let bimi = |d: &Value| d["dns"].as_array().unwrap().iter().find(|r| r["name"] == "default._bimi.example.test").cloned();
    // Nothing set up: no BIMI record suggested.
    let d: Value = c.get(&url).bearer_auth(&s.admin_token).send().await.unwrap().json().await.unwrap();
    assert_eq!(d["bimi_logo"], "");
    assert!(bimi(&d).is_none());
    // Bad addresses are refused.
    for body in [
        json!({"bimi_logo": "http://example.test/logo.svg"}),
        json!({"bimi_logo": "https://example.test/logo.png"}),
        json!({"bimi_logo": "https://example.test/logo.svg; a=x"}),
        json!({"bimi_certificate": "https://example.test/vmc.pem"}),
        json!({"bimi_logo": "https://example.test/logo.svg", "bimi_certificate": "ftp://example.test/vmc.pem"}),
    ] {
        let r = c.patch(&url).bearer_auth(&s.admin_token).json(&body).send().await.unwrap();
        assert_eq!(r.status(), 400, "{body}");
    }
    // A logo and certificate: the record to publish, marked optional.
    let r = c
        .patch(&url)
        .bearer_auth(&s.admin_token)
        .json(&json!({"bimi_logo": " https://example.test/bimi/logo.svg ", "bimi_certificate": "https://example.test/bimi/vmc.pem"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let d: Value = r.json().await.unwrap();
    let rec = bimi(&d).expect("BIMI record suggested");
    assert_eq!(rec["type"], "TXT");
    assert_eq!(rec["value"], "v=BIMI1; l=https://example.test/bimi/logo.svg; a=https://example.test/bimi/vmc.pem");
    assert_eq!(rec["optional"], true);
    let d: Value = c.get(&url).bearer_auth(&s.admin_token).send().await.unwrap().json().await.unwrap();
    assert_eq!(d["bimi_logo"], "https://example.test/bimi/logo.svg");
    assert!(bimi(&d).is_some());
    // Other changes keep it; clearing both removes it.
    let r = c.patch(&url).bearer_auth(&s.admin_token).json(&json!({"catch_all": ""})).send().await.unwrap();
    let d: Value = r.json().await.unwrap();
    assert_eq!(d["bimi_certificate"], "https://example.test/bimi/vmc.pem");
    let r = c.patch(&url).bearer_auth(&s.admin_token).json(&json!({"bimi_logo": "", "bimi_certificate": ""})).send().await.unwrap();
    assert_eq!(r.status(), 200);
    let d: Value = r.json().await.unwrap();
    assert!(bimi(&d).is_none());
}

async fn jmap(c: &reqwest::Client, base: &str, user: &str, calls: Value) -> Value {
    let using = json!(["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail", "urn:ietf:params:jmap:submission", "urn:ietf:params:jmap:quota"]);
    let r = c
        .post(format!("{base}/jmap/api"))
        .basic_auth(user, Some("Correct-Horse-9"))
        .json(&json!({"using": using, "methodCalls": calls}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    r.json().await.unwrap()
}

#[tokio::test]
async fn jmap_compose_send_and_receive() {
    let s = start().await;
    let c = reqwest::Client::new();
    let r = c.get(format!("{}/.well-known/jmap", s.base)).basic_auth("bob@example.test", Some("wrong")).send().await.unwrap();
    assert_eq!(r.status(), 401);
    let session: Value = c
        .get(format!("{}/.well-known/jmap", s.base))
        .basic_auth("bob@example.test", Some("Correct-Horse-9"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let acc = session["primaryAccounts"]["urn:ietf:params:jmap:mail"].as_str().unwrap().to_string();

    // Mailboxes, with a result reference feeding Mailbox/get.
    let r = jmap(&c, &s.base, "bob@example.test", json!([
        ["Mailbox/query", {"accountId": acc, "filter": {"role": "drafts"}}, "q"],
        ["Mailbox/get", {"accountId": acc, "#ids": {"resultOf": "q", "name": "Mailbox/query", "path": "/ids"}}, "g"],
        ["Mailbox/get", {"accountId": acc, "ids": null, "properties": ["name", "role"]}, "all"],
        ["Identity/get", {"accountId": acc}, "i"],
    ])).await;
    let drafts = r["methodResponses"][1][1]["list"][0]["id"].as_str().unwrap().to_string();
    assert_eq!(r["methodResponses"][1][1]["list"][0]["role"], "drafts");
    let mailboxes = r["methodResponses"][2][1]["list"].as_array().unwrap().clone();
    let sent = mailboxes.iter().find(|m| m["role"] == "sent").unwrap()["id"].as_str().unwrap().to_string();
    let identity = r["methodResponses"][3][1]["list"][0]["id"].as_str().unwrap().to_string();
    let state0 = r["methodResponses"][1][1]["state"].as_str().unwrap().to_string();

    // Create a draft and send it, moving it to Sent on success.
    let r = jmap(&c, &s.base, "bob@example.test", json!([
        ["Email/set", {"accountId": acc, "create": {"d1": {
            "mailboxIds": {drafts.clone(): true}, "keywords": {"$draft": true, "$seen": true},
            "from": [{"name": "Bob", "email": "bob@example.test"}],
            "to": [{"name": "Alice Ünïcode", "email": "alice@example.test"}],
            "subject": "Lunch on Friday? ☀️",
            "textBody": [{"partId": "t", "type": "text/plain"}],
            "bodyValues": {"t": {"value": "Shall we try the new place = near the trailhead?"}}
        }}}, "c"],
        ["EmailSubmission/set", {"accountId": acc, "create": {"s1": {"identityId": identity, "emailId": "#d1"}},
            "onSuccessUpdateEmail": {"#s1": {"mailboxIds": {sent.clone(): true}, "keywords/$draft": null}}}, "s"],
    ])).await;
    let resp = &r["methodResponses"];
    assert!(resp[0][1]["created"]["d1"]["id"].is_string(), "{r}");
    assert!(resp[1][1]["created"]["s1"]["id"].is_string(), "{r}");
    assert_eq!(resp[2][0], "Email/set", "{r}");
    let email_id = resp[0][1]["created"]["d1"]["id"].as_str().unwrap().to_string();

    // Bob's copy moved to Sent without $draft; changes since the first state include it.
    let r = jmap(&c, &s.base, "bob@example.test", json!([
        ["Email/get", {"accountId": acc, "ids": [email_id], "properties": ["mailboxIds", "keywords", "subject"]}, "g"],
        ["Email/changes", {"accountId": acc, "sinceState": state0}, "ch"],
    ])).await;
    let e = &r["methodResponses"][0][1]["list"][0];
    assert_eq!(e["mailboxIds"][&sent], true, "{r}");
    assert!(e["keywords"].get("$draft").is_none(), "{r}");
    assert_eq!(e["subject"], "Lunch on Friday? ☀️");
    assert!(r["methodResponses"][1][1]["created"].as_array().unwrap().iter().any(|x| x == &json!(email_id)));

    // Alice received it; read body values, mark seen.
    let session: Value = c.get(format!("{}/.well-known/jmap", s.base)).basic_auth("alice@example.test", Some("Correct-Horse-9")).send().await.unwrap().json().await.unwrap();
    let alice = session["primaryAccounts"]["urn:ietf:params:jmap:mail"].as_str().unwrap().to_string();
    let r = jmap(&c, &s.base, "alice@example.test", json!([
        ["Email/query", {"accountId": alice, "filter": {"subject": "Lunch"}, "calculateTotal": true}, "q"],
        ["Email/get", {"accountId": alice, "#ids": {"resultOf": "q", "name": "Email/query", "path": "/ids"},
            "properties": ["from", "to", "subject", "textBody", "bodyValues", "preview", "keywords"], "fetchTextBodyValues": true}, "g"],
    ])).await;
    assert_eq!(r["methodResponses"][0][1]["total"], 1, "{r}");
    let e = &r["methodResponses"][1][1]["list"][0];
    assert_eq!(e["to"][0]["name"], "Alice Ünïcode", "{r}");
    let part = e["textBody"][0]["partId"].as_str().unwrap();
    assert!(e["bodyValues"][part]["value"].as_str().unwrap().contains("new place = near"), "{r}");
    assert_eq!(e["keywords"], json!({"$hasnoattachment": true}));
    let id = e["id"].as_str().unwrap().to_string();
    let r = jmap(&c, &s.base, "alice@example.test", json!([
        ["Email/set", {"accountId": alice, "update": {id.clone(): {"keywords/$seen": true}}}, "u"],
        ["Email/get", {"accountId": alice, "ids": [id], "properties": ["keywords"]}, "g"],
        ["Quota/get", {"accountId": alice, "ids": null}, "qq"],
    ])).await;
    assert_eq!(r["methodResponses"][1][1]["list"][0]["keywords"]["$seen"], true, "{r}");
    assert!(r["methodResponses"][2][1]["list"][0]["used"].as_i64().unwrap() > 0);

    // Accounts are isolated: Bob can't read Alice's email.
    let r = jmap(&c, &s.base, "bob@example.test", json!([["Email/get", {"accountId": alice, "ids": ["e1"]}, "x"]])).await;
    assert_eq!(r["methodResponses"][0][0], "error");
}

#[tokio::test]
async fn jmap_email_and_blob_copy_within_the_account() {
    let s = start().await;
    let c = reqwest::Client::new();
    let bob = "bob@example.test";
    let session: Value = c.get(format!("{}/.well-known/jmap", s.base)).basic_auth(bob, Some("Correct-Horse-9")).send().await.unwrap().json().await.unwrap();
    let acc = session["primaryAccounts"]["urn:ietf:params:jmap:mail"].as_str().unwrap().to_string();
    let session: Value = c.get(format!("{}/.well-known/jmap", s.base)).basic_auth("alice@example.test", Some("Correct-Horse-9")).send().await.unwrap().json().await.unwrap();
    let alice = session["primaryAccounts"]["urn:ietf:params:jmap:mail"].as_str().unwrap().to_string();
    let r = jmap(&c, &s.base, bob, json!([["Mailbox/get", {"accountId": acc, "ids": null, "properties": ["role"]}, "m"]])).await;
    let boxes = r["methodResponses"][0][1]["list"].as_array().unwrap().clone();
    let role = |r: &str| boxes.iter().find(|m| m["role"] == r).unwrap()["id"].as_str().unwrap().to_string();
    let (drafts, inbox, archive) = (role("drafts"), role("inbox"), role("archive"));

    // An email, then a copy of it in the inbox with other keywords, made
    // in the same request through its creation id.
    let r = jmap(&c, &s.base, bob, json!([
        ["Email/set", {"accountId": acc, "create": {"d": {
            "mailboxIds": {drafts.clone(): true}, "keywords": {"$draft": true},
            "from": [{"email": "bob@example.test"}], "subject": "Copy me",
            "textBody": [{"partId": "t", "type": "text/plain"}], "bodyValues": {"t": {"value": "Hello"}}}}}, "s"],
        ["Email/copy", {"fromAccountId": acc, "accountId": acc, "create": {
            "c1": {"id": "#d", "mailboxIds": {inbox.clone(): true}, "keywords": {"$seen": true}, "receivedAt": "2026-01-02T03:04:05Z"},
            "c2": {"id": "#d", "mailboxIds": {inbox.clone(): true}, "subject": "Not allowed"},
            "c3": {"id": "e999999", "mailboxIds": {inbox.clone(): true}},
            "c4": {"id": "#d", "mailboxIds": {inbox.clone(): true, archive.clone(): true}}}}, "c"],
        ["Quota/get", {"accountId": acc, "ids": null}, "q"],
    ])).await;
    let resp = &r["methodResponses"];
    let orig = resp[0][1]["created"]["d"].clone();
    assert_eq!(resp[1][0], "Email/copy", "{r}");
    let copy = &resp[1][1];
    assert_eq!(copy["fromAccountId"], acc);
    assert_eq!(copy["accountId"], acc);
    assert_ne!(copy["oldState"], copy["newState"], "{r}");
    let c1 = &copy["created"]["c1"];
    assert_ne!(c1["id"], orig["id"], "{r}");
    assert_eq!(c1["blobId"], orig["blobId"], "the copy shares the blob: {r}");
    assert_eq!(c1["threadId"], orig["threadId"], "the copy stays in the thread: {r}");
    assert_eq!(c1["size"], orig["size"]);
    assert_eq!(copy["notCreated"]["c2"]["type"], "invalidProperties", "{r}");
    assert_eq!(copy["notCreated"]["c2"]["properties"], json!(["subject"]));
    assert_eq!(copy["notCreated"]["c3"]["type"], "notFound", "{r}");
    assert_eq!(copy["notCreated"]["c4"]["type"], "tooManyMailboxes", "{r}");
    let used_after = resp[2][1]["list"][0]["used"].as_i64().unwrap();
    let (orig_id, copy_id) = (orig["id"].as_str().unwrap().to_string(), c1["id"].as_str().unwrap().to_string());

    // Both are there, each in its own mailbox; the copy has its own keywords
    // and date, and counts against the quota.
    let r = jmap(&c, &s.base, bob, json!([
        ["Email/get", {"accountId": acc, "ids": [orig_id.clone(), copy_id.clone()], "properties": ["mailboxIds", "keywords", "receivedAt", "subject"]}, "g"],
    ])).await;
    let list = r["methodResponses"][0][1]["list"].as_array().unwrap();
    let get = |id: &str| list.iter().find(|e| e["id"] == id).unwrap().clone();
    let (o, k) = (get(&orig_id), get(&copy_id));
    assert_eq!(o["mailboxIds"], json!({drafts.clone(): true}), "{r}");
    assert_eq!(o["keywords"], json!({"$draft": true}), "{r}");
    assert_eq!(k["mailboxIds"], json!({inbox.clone(): true}), "{r}");
    assert_eq!(k["keywords"], json!({"$seen": true}), "{r}");
    assert_eq!(k["receivedAt"], "2026-01-02T03:04:05Z");
    assert_eq!(k["subject"], "Copy me");
    assert!(used_after >= 2 * orig["size"].as_i64().unwrap(), "{used_after}");

    // Without keywords the copy keeps the original's; onSuccessDestroyOriginal
    // follows with an Email/set destroying the original.
    let r = jmap(&c, &s.base, bob, json!([
        ["Email/copy", {"fromAccountId": acc, "accountId": acc, "onSuccessDestroyOriginal": true,
            "create": {"m": {"id": orig_id.clone(), "mailboxIds": {archive.clone(): true}}}}, "c"],
    ])).await;
    let resp = &r["methodResponses"];
    let moved = resp[0][1]["created"]["m"]["id"].as_str().unwrap().to_string();
    assert_eq!(resp[1][0], "Email/set", "{r}");
    assert_eq!(resp[1][2], "c");
    assert_eq!(resp[1][1]["destroyed"], json!([orig_id.clone()]), "{r}");
    let r = jmap(&c, &s.base, bob, json!([["Email/get", {"accountId": acc, "ids": [orig_id.clone(), moved.clone()], "properties": ["keywords", "mailboxIds"]}, "g"]])).await;
    assert_eq!(r["methodResponses"][0][1]["notFound"], json!([orig_id]), "{r}");
    assert_eq!(r["methodResponses"][0][1]["list"][0]["keywords"], json!({"$draft": true}), "{r}");
    assert_eq!(r["methodResponses"][0][1]["list"][0]["mailboxIds"], json!({archive.clone(): true}), "{r}");

    // States are checked; another account can't be copied from.
    let r = jmap(&c, &s.base, bob, json!([
        ["Email/copy", {"fromAccountId": acc, "accountId": acc, "ifFromInState": "0", "create": {"x": {"id": moved.clone(), "mailboxIds": {inbox.clone(): true}}}}, "a"],
        ["Email/copy", {"fromAccountId": acc, "accountId": acc, "ifInState": "0", "create": {"x": {"id": moved.clone(), "mailboxIds": {inbox.clone(): true}}}}, "b"],
        ["Email/copy", {"fromAccountId": alice.clone(), "accountId": acc, "create": {"x": {"id": "e1", "mailboxIds": {inbox.clone(): true}}}}, "c"],
        ["Email/copy", {"accountId": acc, "create": {}}, "d"],
        ["Blob/copy", {"fromAccountId": alice.clone(), "accountId": acc, "blobIds": ["b1"]}, "e"],
    ])).await;
    let resp = &r["methodResponses"];
    assert_eq!(resp[0][1]["type"], "stateMismatch", "{r}");
    assert_eq!(resp[1][1]["type"], "stateMismatch", "{r}");
    assert_eq!(resp[2][1]["type"], "fromAccountNotFound", "{r}");
    assert_eq!(resp[3][1]["type"], "invalidArguments", "{r}");
    assert_eq!(resp[4][1]["type"], "fromAccountNotFound", "{r}");

    // Blob/copy within the account: the blob is already there, under its id.
    let blob = orig["blobId"].as_str().unwrap().to_string();
    let r = jmap(&c, &s.base, bob, json!([
        ["Blob/copy", {"fromAccountId": acc, "accountId": acc, "blobIds": [blob.clone(), "bnope", "u999999"]}, "b"],
    ])).await;
    let b = &r["methodResponses"][0][1];
    assert_eq!(r["methodResponses"][0][0], "Blob/copy", "{r}");
    assert_eq!(b["copied"], json!({blob.clone(): blob.clone()}), "{r}");
    assert_eq!(b["notCopied"]["bnope"]["type"], "notFound", "{r}");
    assert_eq!(b["notCopied"]["u999999"]["type"], "notFound", "{r}");
    // Nothing found: copied is null.
    let r = jmap(&c, &s.base, bob, json!([["Blob/copy", {"fromAccountId": acc, "accountId": acc, "blobIds": ["bnope"]}, "b"]])).await;
    assert_eq!(r["methodResponses"][0][1]["copied"], Value::Null, "{r}");

    // Alice's messages stay out of reach of Bob's copies.
    let r = jmap(&c, &s.base, bob, json!([["Email/copy", {"fromAccountId": acc, "accountId": alice, "create": {"x": {"id": moved, "mailboxIds": {inbox: true}}}}, "c"]])).await;
    assert_eq!(r["methodResponses"][0][1]["type"], "accountNotFound", "{r}");
}

/// Email/copy's store step into another account (for accounts shared with
/// a sign-in): the copy shares the blob, keeps or replaces the keywords and
/// date, starts its own thread there, and later copies of the same message
/// join that thread.
#[tokio::test]
async fn copying_a_message_into_another_account() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config { hostname: Some("mx.test".into()), ..Default::default() };
    cfg.storage.data_dir = dir.path().to_path_buf();
    let state = AppState::new(cfg).await.unwrap();
    let d = state.db.create_domain("example.test", "local", "").await.unwrap();
    let hash = picacho_server::auth::hash_password("Correct-Horse-9").unwrap();
    let bob = state.db.create_account("bob@example.test", d, &hash, "Bob", "user", 0).await.unwrap();
    let alice = state.db.create_account("alice@example.test", d, &hash, "Alice", "user", 0).await.unwrap();
    let inbox = |a: i64| {
        let state = state.clone();
        async move { state.db.list_mailboxes(a).await.unwrap().into_iter().find(|m| m.name.eq_ignore_ascii_case("INBOX")).unwrap() }
    };
    let (bob_in, alice_in) = (inbox(bob).await, inbox(alice).await);
    let raw = b"From: bob@example.test\r\nTo: alice@example.test\r\nSubject: Shared\r\nMessage-ID: <m1@example.test>\r\n\r\nHello\r\n";
    let uid = picacho_server::server::store_message(&state, bob, &bob_in, raw, "\\Seen", Some(1_000_000)).await.unwrap();
    let orig = state.db.messages_by_uids(bob_in.id, uid, uid).await.unwrap().remove(0);

    // Not Bob's message, or not there: nothing copied.
    assert!(state.db.copy_message(orig.id, alice, alice_in.id, None, None, &[]).await.unwrap().is_none());
    assert!(state.db.copy_message(orig.id + 1000, bob, alice_in.id, None, None, &[]).await.unwrap().is_none());

    let refs = vec!["m1@example.test".to_string()];
    let c = state.db.copy_message(orig.id, bob, alice_in.id, None, None, &refs).await.unwrap().unwrap();
    assert_eq!((c.blob.as_str(), c.size, c.src_mailbox, c.src_uid), (orig.blob.as_str(), orig.size, bob_in.id, uid));
    assert_ne!(c.thread_id, orig.thread_id, "a thread of Alice's own");
    let row = state.db.messages_by_ids(alice, &[c.id]).await.unwrap().remove(0);
    assert_eq!((row.flags.as_str(), row.internal_date, row.thread_id), ("\\Seen", 1_000_000, c.thread_id));
    let again = state.db.copy_message(orig.id, bob, alice_in.id, Some("\\Flagged"), Some(5), &refs).await.unwrap().unwrap();
    assert_eq!(again.thread_id, c.thread_id, "copies of one message share a thread");
    let row = state.db.messages_by_ids(alice, &[again.id]).await.unwrap().remove(0);
    assert_eq!((row.flags.as_str(), row.internal_date), ("\\Flagged", 5));
    // The blob outlives the original: its copies hold references to it.
    let (_, blobs, _) = state.db.expunge(bob_in.id, &[uid]).await.unwrap();
    assert!(blobs.is_empty(), "{blobs:?}");
    assert!(state.blobs.get(&c.blob).await.is_ok());
}

/// Accounts sharing mailboxes with a sign-in (IMAP ACL) are JMAP accounts
/// of its session: readable as the rights allow, and copied from.
#[tokio::test]
async fn jmap_copies_from_a_shared_account() {
    let s = start().await;
    let c = reqwest::Client::new();
    let (bob, alice) = ("bob@example.test", "alice@example.test");
    let db = &s.state.db;
    let bob_acc = db.account_by_email(bob).await.unwrap().unwrap();
    let alice_acc = db.account_by_email(alice).await.unwrap().unwrap();
    let (bid, aid) = (format!("a{}", bob_acc.id), format!("a{}", alice_acc.id));
    let boxes = db.list_mailboxes(alice_acc.id).await.unwrap();
    let a_inbox = boxes.iter().find(|m| m.name == "INBOX").unwrap().clone();
    let a_private = boxes.iter().find(|m| m.special_use.contains("\\Archive")).unwrap().clone();
    let raw = |subject: &str| format!("From: carol@example.test\r\nTo: alice@example.test\r\nSubject: {subject}\r\nMessage-ID: <{subject}@example.test>\r\n\r\nBody of {subject}\r\n").into_bytes();
    let store = |mb: picacho_server::db::Mailbox, subject: &'static str| {
        let state = s.state.clone();
        let raw = raw(subject);
        async move {
            let uid = picacho_server::server::store_message(&state, mb.account_id, &mb, &raw, "\\Seen $label1", Some(1_700_000_000)).await.unwrap();
            state.db.messages_by_uids(mb.id, uid, uid).await.unwrap().remove(0)
        }
    };
    let shared_msg = store(a_inbox.clone(), "shared").await;
    let private_msg = store(a_private.clone(), "private").await;
    let (sid, pid) = (format!("e{}", shared_msg.id), format!("e{}", private_msg.id));
    let session = |user: &'static str| {
        let (c, base) = (c.clone(), s.base.clone());
        async move { c.get(format!("{base}/.well-known/jmap")).basic_auth(user, Some("Correct-Horse-9")).send().await.unwrap().json::<Value>().await.unwrap() }
    };

    // Nothing shared yet: no other account, nothing to copy from.
    assert!(session(bob).await["accounts"].get(&aid).is_none());
    let r = jmap(&c, &s.base, bob, json!([["Email/copy", {"fromAccountId": aid, "accountId": bid, "create": {"x": {"id": sid, "mailboxIds": {"m1": true}}}}, "c"]])).await;
    assert_eq!(r["methodResponses"][0][1]["type"], "fromAccountNotFound", "{r}");

    // Alice lets Bob read her inbox.
    db.set_acl(a_inbox.id, bob, "lr").await.unwrap();
    let sess = session(bob).await;
    let entry = &sess["accounts"][&aid];
    assert_eq!(entry["name"], alice, "{sess}");
    assert_eq!(entry["isPersonal"], false);
    assert_eq!(entry["isReadOnly"], true);
    assert!(entry["accountCapabilities"]["urn:ietf:params:jmap:mail"].is_object());
    assert_eq!(sess["primaryAccounts"]["urn:ietf:params:jmap:mail"], bid, "the primary account stays Bob's own");
    // Alice's session doesn't list Bob.
    assert!(session(alice).await["accounts"].get(&bid).is_none());

    // Bob sees the shared inbox and its email, nothing else.
    let r = jmap(&c, &s.base, bob, json!([
        ["Mailbox/get", {"accountId": aid, "ids": null}, "m"],
        ["Email/query", {"accountId": aid, "calculateTotal": true}, "q"],
        ["Email/get", {"accountId": aid, "ids": [sid, pid], "properties": ["subject", "mailboxIds", "keywords", "blobId", "threadId"]}, "g"],
        ["Thread/get", {"accountId": aid, "ids": [format!("t{}", shared_msg.thread_id), format!("t{}", private_msg.thread_id)]}, "t"],
        ["Mailbox/get", {"accountId": aid, "ids": [format!("m{}", a_private.id)]}, "mp"],
    ])).await;
    let resp = &r["methodResponses"];
    let list = resp[0][1]["list"].as_array().unwrap();
    assert_eq!(list.len(), 1, "{r}");
    assert_eq!(list[0]["id"], format!("m{}", a_inbox.id));
    assert_eq!(list[0]["totalEmails"], 1);
    assert_eq!(list[0]["myRights"]["mayReadItems"], true);
    assert_eq!(list[0]["myRights"]["mayAddItems"], false);
    assert_eq!(resp[0][1]["accountId"], aid);
    assert_eq!(resp[1][1]["ids"], json!([sid]), "{r}");
    assert_eq!(resp[1][1]["total"], 1);
    assert_eq!(resp[2][1]["list"][0]["subject"], "shared", "{r}");
    assert_eq!(resp[2][1]["notFound"], json!([pid]), "{r}");
    assert_eq!(resp[3][1]["list"].as_array().unwrap().len(), 1, "{r}");
    assert_eq!(resp[3][1]["notFound"], json!([format!("t{}", private_msg.thread_id)]));
    assert_eq!(resp[4][1]["notFound"], json!([format!("m{}", a_private.id)]), "{r}");
    let blob = resp[2][1]["list"][0]["blobId"].as_str().unwrap().to_string();
    let private_blob = format!("b{}", private_msg.blob.replace('/', "_"));

    // Downloads follow the same rights.
    let dl = |acc: String, blob: String| {
        let (c, base) = (c.clone(), s.base.clone());
        async move { c.get(format!("{base}/jmap/download/{acc}/{blob}/m.eml")).basic_auth(bob, Some("Correct-Horse-9")).send().await.unwrap() }
    };
    let r = dl(aid.clone(), blob.clone()).await;
    assert_eq!(r.status(), 200);
    assert!(r.text().await.unwrap().contains("Body of shared"));
    assert_eq!(dl(aid.clone(), private_blob.clone()).await.status(), 404);

    // Reading is all Bob may do there; following queries means running them again.
    let r = jmap(&c, &s.base, bob, json!([
        ["Email/set", {"accountId": aid, "create": {"n": {"mailboxIds": {format!("m{}", a_inbox.id): true}, "subject": "x"}}, "update": {sid.clone(): {"keywords/$flagged": true}}}, "s"],
        ["Mailbox/set", {"accountId": aid, "create": {"n": {"name": "x"}}}, "ms"],
        ["Email/queryChanges", {"accountId": aid, "sinceQueryState": "1"}, "qc"],
        ["Email/copy", {"fromAccountId": bid, "accountId": aid, "create": {}}, "into"],
    ])).await;
    let resp = &r["methodResponses"];
    assert_eq!(resp[0][1]["notCreated"]["n"]["type"], "forbidden", "{r}");
    assert_eq!(resp[0][1]["notUpdated"][&sid]["type"], "forbidden", "{r}");
    assert_eq!(resp[1][1]["type"], "accountNotSupportedByMethod", "{r}");
    assert_eq!(resp[2][1]["type"], "cannotCalculateChanges", "{r}");
    assert_eq!(resp[3][0], "Email/copy", "{r}");

    // Email/changes: an email arriving where Bob can't look isn't mentioned.
    let state0 = jmap(&c, &s.base, bob, json!([["Email/get", {"accountId": aid, "ids": []}, "g"]])).await["methodResponses"][0][1]["state"].as_str().unwrap().to_string();
    let later_private = store(a_private.clone(), "later-private").await;
    let later_shared = store(a_inbox.clone(), "later-shared").await;
    let r = jmap(&c, &s.base, bob, json!([["Email/changes", {"accountId": aid, "sinceState": state0}, "ch"]])).await;
    let ch = &r["methodResponses"][0][1];
    assert_eq!(ch["created"], json!([format!("e{}", later_shared.id)]), "{r}");
    assert!(!r.to_string().contains(&format!("\"e{}\"", later_private.id)), "{r}");

    // Copies into Bob's inbox: the shared email, not the private one.
    let r = jmap(&c, &s.base, bob, json!([["Mailbox/get", {"accountId": bid, "ids": null, "properties": ["role"]}, "m"]])).await;
    let b_inbox = r["methodResponses"][0][1]["list"].as_array().unwrap().iter().find(|m| m["role"] == "inbox").unwrap()["id"].as_str().unwrap().to_string();
    let r = jmap(&c, &s.base, bob, json!([
        ["Email/copy", {"fromAccountId": aid, "accountId": bid, "onSuccessDestroyOriginal": true, "create": {
            "a": {"id": sid, "mailboxIds": {b_inbox.clone(): true}},
            "b": {"id": pid, "mailboxIds": {b_inbox.clone(): true}},
            "c": {"id": sid, "mailboxIds": {format!("m{}", a_inbox.id): true}}}}, "c"],
        ["Email/get", {"accountId": bid, "ids": ["#a"], "properties": ["subject", "keywords", "mailboxIds", "receivedAt", "threadId", "blobId"]}, "g"],
    ])).await;
    let resp = &r["methodResponses"];
    let copy = &resp[0][1];
    assert_eq!(copy["fromAccountId"], aid, "{r}");
    assert_eq!(copy["accountId"], bid);
    assert!(copy["created"]["a"]["id"].is_string(), "{r}");
    assert_eq!(copy["created"]["a"]["blobId"], blob, "the stored body is shared");
    assert_ne!(copy["created"]["a"]["threadId"], format!("t{}", shared_msg.thread_id), "a thread of Bob's own");
    assert_eq!(copy["notCreated"]["b"]["type"], "notFound", "{r}");
    assert_eq!(copy["notCreated"]["c"]["properties"], json!(["mailboxIds"]), "only into Bob's own mailboxes: {r}");
    // Reading isn't removing: the implicit Email/set refuses to destroy.
    assert_eq!(resp[1][0], "Email/set", "{r}");
    assert_eq!(resp[1][1]["accountId"], aid);
    assert_eq!(resp[1][1]["notDestroyed"][&sid]["type"], "forbidden", "{r}");
    let e = &resp[2][1]["list"][0];
    assert_eq!(e["subject"], "shared", "{r}");
    assert_eq!(e["keywords"], json!({"$seen": true, "$label1": true}));
    assert_eq!(e["mailboxIds"], json!({b_inbox.clone(): true}));
    assert_eq!(e["receivedAt"], "2023-11-14T22:13:20Z");

    // With the rights to remove, a copy with onSuccessDestroyOriginal is a move.
    db.set_acl(a_inbox.id, bob, "lrte").await.unwrap();
    assert_eq!(session(bob).await["accounts"][&aid]["isReadOnly"], false);
    let lid = format!("e{}", later_shared.id);
    let r = jmap(&c, &s.base, bob, json!([
        ["Email/copy", {"fromAccountId": aid, "accountId": bid, "onSuccessDestroyOriginal": true, "create": {"m": {"id": lid, "mailboxIds": {b_inbox.clone(): true}, "keywords": {}}}}, "c"],
    ])).await;
    let resp = &r["methodResponses"];
    assert!(resp[0][1]["created"]["m"]["id"].is_string(), "{r}");
    assert_eq!(resp[1][1]["destroyed"], json!([lid.clone()]), "{r}");
    assert!(db.messages_by_ids(alice_acc.id, &[later_shared.id]).await.unwrap().is_empty());
    // Email/set destroy in the shared account, by the same rights; private mail stays out of reach.
    let r = jmap(&c, &s.base, bob, json!([["Email/set", {"accountId": aid, "destroy": [pid.clone()]}, "d"]])).await;
    assert_eq!(r["methodResponses"][0][1]["notDestroyed"][&pid]["type"], "notFound", "{r}");

    // Blob/copy: the shared email's blob becomes an upload of Bob's; the private one isn't found.
    let r = jmap(&c, &s.base, bob, json!([["Blob/copy", {"fromAccountId": aid, "accountId": bid, "blobIds": [blob.clone(), private_blob.clone()]}, "b"]])).await;
    let b = &r["methodResponses"][0][1];
    let new_blob = b["copied"][&blob].as_str().unwrap().to_string();
    assert!(new_blob.starts_with('u'), "{r}");
    assert_eq!(b["notCopied"][&private_blob]["type"], "notFound", "{r}");
    let r = dl(bid.clone(), new_blob).await;
    assert_eq!(r.status(), 200);
    assert!(r.text().await.unwrap().contains("Body of shared"));

    // Alice takes the share back: gone from the session, no more copies.
    db.set_acl(a_inbox.id, bob, "").await.unwrap();
    assert!(session(bob).await["accounts"].get(&aid).is_none());
    let r = jmap(&c, &s.base, bob, json!([
        ["Email/copy", {"fromAccountId": aid, "accountId": bid, "create": {"x": {"id": sid, "mailboxIds": {b_inbox: true}}}}, "c"],
        ["Email/get", {"accountId": aid, "ids": [sid]}, "g"],
    ])).await;
    assert_eq!(r["methodResponses"][0][1]["type"], "fromAccountNotFound", "{r}");
    assert_eq!(r["methodResponses"][1][1]["type"], "accountNotFound", "{r}");
    assert_eq!(dl(aid, blob).await.status(), 404);
}
