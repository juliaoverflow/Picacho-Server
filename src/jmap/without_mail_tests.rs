use super::*;
use crate::resource::map_scopes;
use std::collections::HashMap;

/// Every method, with the data that opens it: `c` calendars, `k` contacts,
/// `f` files, `-` no data needed, nothing for mail alone. A `!` needs writing.
const METHODS: &[(&str, &str)] = &[
    ("Core/echo", "-"),
    ("PushSubscription/get", "ckf"), ("PushSubscription/set", "ckf!"),
    ("Quota/get", "ckf"), ("Quota/changes", "ckf"), ("Quota/query", "ckf"),
    ("Blob/get", "ckf"), ("Blob/upload", "ckf!"), ("Blob/copy", "ckf!"), ("Blob/lookup", ""),
    ("Principal/get", "ckf"), ("Principal/query", "ckf"), ("Principal/changes", "ckf"), ("Principal/getAvailability", "c"), ("Principal/set", ""),
    ("ShareNotification/get", "ckf"), ("ShareNotification/changes", "ckf"), ("ShareNotification/query", "ckf"), ("ShareNotification/set", "ckf!"),
    ("ShareInvitation/get", "ck"), ("ShareInvitation/changes", "ck"), ("ShareInvitation/query", "ck"), ("ShareInvitation/set", "ck!"), ("ShareInvitation/respond", "ck!"),
    ("ShareInvitationAnswer/get", "ck"), ("ShareInvitationAnswer/changes", "ck"), ("ShareInvitationAnswer/query", "ck"), ("ShareInvitationAnswer/set", "ck!"),
    ("Calendar/get", "c"), ("Calendar/changes", "c"), ("Calendar/set", "c!"),
    ("CalendarEvent/get", "c"), ("CalendarEvent/changes", "c"), ("CalendarEvent/query", "c"), ("CalendarEvent/queryChanges", "c"),
    ("CalendarEvent/set", "c!"), ("CalendarEvent/copy", "c!"), ("CalendarEvent/parse", "c"),
    ("CalendarEventNotification/get", "c"), ("CalendarEventNotification/changes", "c"), ("CalendarEventNotification/query", "c"), ("CalendarEventNotification/set", "c!"),
    ("ParticipantIdentity/get", "c"), ("ParticipantIdentity/changes", "c"), ("ParticipantIdentity/set", "c!"),
    ("CalendarPreferences/get", "c"), ("CalendarPreferences/changes", "c"), ("CalendarPreferences/set", "c!"),
    ("TaskList/get", "c"), ("TaskList/changes", "c"), ("TaskList/set", "c!"),
    ("Task/get", "c"), ("Task/changes", "c"), ("Task/query", "c"), ("Task/queryChanges", "c"), ("Task/set", "c!"), ("Task/copy", "c!"),
    ("TaskNotification/get", "c"), ("TaskNotification/changes", "c"), ("TaskNotification/query", "c"), ("TaskNotification/set", "c!"),
    ("AddressBook/get", "k"), ("AddressBook/changes", "k"), ("AddressBook/set", "k!"),
    ("ContactCard/get", "k"), ("ContactCard/changes", "k"), ("ContactCard/query", "k"), ("ContactCard/queryChanges", "k"), ("ContactCard/set", "k!"), ("ContactCard/copy", "k!"),
    ("FileNode/get", "f"), ("FileNode/changes", "f"), ("FileNode/query", "f"), ("FileNode/queryChanges", "f"), ("FileNode/set", "f!"), ("FileNode/copy", "f!"),
    ("Mailbox/get", ""), ("Mailbox/changes", ""), ("Mailbox/query", ""), ("Mailbox/queryChanges", ""), ("Mailbox/set", ""),
    ("Email/get", ""), ("Email/changes", ""), ("Email/query", ""), ("Email/queryChanges", ""), ("Email/set", ""), ("Email/import", ""), ("Email/copy", ""), ("Email/parse", ""),
    ("Thread/get", ""), ("Thread/changes", ""), ("SearchSnippet/get", ""),
    ("Identity/get", ""), ("Identity/changes", ""), ("Identity/set", ""),
    ("EmailSubmission/get", ""), ("EmailSubmission/changes", ""), ("EmailSubmission/query", ""), ("EmailSubmission/queryChanges", ""), ("EmailSubmission/set", ""),
    ("MDN/send", ""), ("MDN/parse", ""),
    ("VacationResponse/get", ""), ("VacationResponse/changes", ""), ("VacationResponse/set", ""),
    ("SieveScript/get", ""), ("SieveScript/changes", ""), ("SieveScript/query", ""), ("SieveScript/set", ""), ("SieveScript/validate", ""),
    ("MaskedEmail/get", ""), ("MaskedEmail/set", ""),
];

/// The scopes a token may hold, and what each opens without mail.
const SCOPES: &[(&str, &str)] = &[
    ("calendar.read", "c"), ("calendar.write", "c!"),
    ("contacts.read", "k"), ("contacts.write", "k!"),
    ("files.read", "f"), ("files.write", "f!"), ("files.share", ""),
    ("mail.metadata", ""), ("mail.compose", ""), ("mail.send", ""), ("mail.labels", ""), ("mail.settings", ""),
];

fn reach(scopes: &str) -> Reach {
    Reach::of(&map_scopes(scopes))
}

#[test]
fn every_method_in_the_source_has_its_line() {
    for (name, _) in METHODS {
        assert!(needs(name).is_some(), "{name}");
    }
    // The kinds dispatched by their type's name are spelled in full nowhere.
    for kind in ["Calendar", "CalendarEvent", "TaskList", "Task", "AddressBook", "ContactCard"] {
        for method in ["get", "changes", "set"] {
            assert!(needs(&format!("{kind}/{method}")).is_some(), "{kind}/{method}");
        }
    }
    let named = regex::Regex::new(r#""([A-Z][A-Za-z]+/[a-z][A-Za-z]+)""#).unwrap();
    let mut seen = 0;
    for source in [
        include_str!("mail.rs"), include_str!("dav.rs"), include_str!("extra.rs"), include_str!("masked.rs"), include_str!("push.rs"), include_str!("filenode.rs"),
        include_str!("shared.rs"), include_str!("copy.rs"), include_str!("blob.rs"), include_str!("submission.rs"), include_str!("invitations.rs"),
    ] {
        for m in named.captures_iter(source) {
            seen += 1;
            assert!(METHODS.iter().any(|(n, _)| *n == &m[1]), "{} has no line here or in `needs`", &m[1]);
        }
    }
    assert!(seen > 80, "the sources name their methods some other way now: {seen}");
    // New ones are refused until they get theirs.
    let new = check(reach("calendar.write contacts.write files.write files.share"), "Email/new").unwrap_err();
    assert_eq!(new.0, "unknownMethod");
}

#[test]
fn a_scope_opens_the_methods_of_its_own_data() {
    for (scope, opens) in SCOPES {
        let r = reach(scope);
        for (name, by) in METHODS {
            let open = *by == "-" || by.chars().any(|c| c != '!' && opens.contains(c));
            // Whether it may write is the method's to check, but for these.
            let open = open && (!matches!(*name, "Blob/upload" | "Blob/copy") || opens.contains('!'));
            assert_eq!(check(r, name).is_ok(), open, "{scope}: {name}");
        }
    }
    for (name, _) in METHODS {
        assert!(check(reach("mail.read"), name).is_ok() && check(Reach::MAIL, name).is_ok(), "{name}: unchanged with mail");
    }
}

#[test]
fn changes_are_told_of_ones_own_data() {
    for (scope, opens) in SCOPES {
        let t = types(reach(scope));
        for mail in ["Email", "Mailbox", "Thread", "EmailDelivery", "EmailSubmission", "Identity", "MaskedEmail"] {
            assert!(!t.contains(&mail), "{scope}");
        }
        assert_eq!((t.contains(&"CalendarEvent"), t.contains(&"ContactCard"), t.contains(&"FileNode")), (opens.contains('c'), opens.contains('k'), opens.contains('f')), "{scope}");
    }
}

#[test]
fn a_session_names_what_opens() {
    let caps = || Value::Object(crate::jmap::KNOWN.iter().map(|c| (c.to_string(), json!({}))).collect());
    let full = json!({"capabilities": caps(), "primaryAccounts": caps(), "accounts": {"a1": {"accountCapabilities": caps()}}});
    let trimmed = |scope: &str| {
        let mut s = full.clone();
        trim_session(&mut s, "a1", reach(scope));
        let of = |v: &Value| v.as_object().unwrap().keys().map(|k| k.trim_start_matches("urn:ietf:params:jmap:").to_string()).collect::<Vec<_>>();
        let all = [of(&s["capabilities"]), of(&s["primaryAccounts"]), of(&s["accounts"]["a1"]["accountCapabilities"])];
        assert!(all[0] == all[1] && all[1] == all[2]);
        all[0].clone()
    };
    let shared = ["backendinfo", "blob", "core", "debug", "principals", "principals:owner", "quota", "rest", "webpush-vapid", "websocket"];
    let with = |own: &[&str]| {
        let mut v: Vec<String> = shared.iter().chain(own).map(|s| s.to_string()).collect();
        v.sort();
        v
    };
    let sorted = |mut v: Vec<String>| {
        v.sort();
        v
    };
    let invitations = crate::jmap::SHARE_INVITATIONS;
    assert_eq!(sorted(trimmed("contacts.read")), with(&["contacts", invitations]));
    assert_eq!(sorted(trimmed("calendar.read mail.send")), with(&["calendars", "calendars:preferences", "tasks", "principals:availability", invitations]));
    assert_eq!(sorted(trimmed("files.write")), with(&["filenode"]));
    assert_eq!(trimmed("mail.read").len(), crate::jmap::KNOWN.len());
}

#[test]
fn states_say_only_whether_theyre_the_same() {
    let key: Vec<u8> = (0..64).collect();
    let c = StateCipher::new(&key).unwrap();
    let long = format!("9~{}", vec!["a12:CV=34.5"; 200].join(";"));
    for s in ["0", "7", "123456789", "12.3", "e5-0123456789abcdef0123456789abcdef", &long] {
        let shown = c.seal(s);
        assert_eq!(c.open(&shown).as_deref(), Some(s));
        assert_eq!(shown, c.seal(s));
        assert!(!shown.contains(s) || s.len() < 2, "{shown}");
    }
    assert_ne!(c.seal("7"), c.seal("8"));
    assert_eq!(c.seal("7").len(), c.seal("123456789").len());
    let shown = c.seal("7");
    let mut other = shown.clone().into_bytes();
    other[20] = if other[20] == b'A' { b'B' } else { b'A' };
    for bad in ["7", "", "a", "!!", &shown[..shown.len() - 2], std::str::from_utf8(&other).unwrap(), &"A".repeat(MAX_SHOWN + 1)] {
        assert_eq!(c.open(bad), None, "{bad:.40}");
    }
    assert_eq!(StateCipher::new(&key.iter().rev().copied().collect::<Vec<_>>()).unwrap().open(&shown), None);
    assert!(StateCipher::new(&key[..32]).is_err());
}

const SECRET: &str = "sekret";

struct Srv {
    state: State,
    amy: crate::db::Account,
    /// Mail blobs, and an upload a mail app made.
    hidden: Vec<String>,
    _dir: tempfile::TempDir,
}

/// Amy has a message, an upload, a push subscription, an identity, a filter
/// and an automatic reply, a folder Bob shares with her, and one event,
/// contact and file.
async fn server() -> Srv {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = crate::config::Config { hostname: Some("mx.example.test".into()), ..Default::default() };
    cfg.storage.data_dir = dir.path().to_path_buf();
    let state = crate::state::AppState::new(cfg).await.unwrap();
    let db = &state.db;
    let d = db.create_domain("example.test", "local", "").await.unwrap();
    let amy = db.create_account("amy@example.test", d, "", "Amy", "user", 0).await.unwrap();
    let bob = db.create_account("bob@example.test", d, "", "Bob", "user", 0).await.unwrap();
    let amy = db.get_account(amy).await.unwrap().unwrap();
    arrives(&state, amy.id).await;
    let row = db.account_messages(amy.id).await.unwrap().remove(0);
    let folder = db.create_mailbox(bob, &format!("{SECRET}-folder"), "").await.unwrap();
    db.set_acl(folder, &amy.email, "lr").await.unwrap();
    let key = state.blobs.put_message(format!("{SECRET}-upload").as_bytes()).await.unwrap();
    let upload = db.add_upload(amy.id, Reach::ALL, &key, 13, "text/plain").await.unwrap();
    let whole = format!("b{}", row.blob.replace('/', "_"));
    let hidden = vec![whole.clone(), format!("P{whole}~1"), format!("p{}_1", row.id), format!("u{upload}")];
    let s = Srv { state, amy, hidden, _dir: dir };
    let me = s.me();
    for (name, args) in [
        ("Identity/set", json!({"accountId": me, "create": {"i": {"email": "amy@example.test", "name": "Amy", "textSignature": format!("{SECRET}-signature")}}})),
        ("VacationResponse/set", json!({"accountId": me, "update": {"singleton": {"isEnabled": true, "subject": format!("{SECRET}-reply")}}})),
        ("CalendarEvent/set", json!({"accountId": me, "create": {"e": {"@type": "Event", "title": "Lunch", "start": "2026-05-01T12:00:00", "duration": "PT1H", "timeZone": "Etc/UTC"}}})),
        ("ContactCard/set", json!({"accountId": me, "create": {"c": {"@type": "Card", "version": "1.0", "name": {"full": "Zoe"}}}})),
        ("FileNode/set", json!({"accountId": me, "create": {"f": {"@type": "Directory", "name": "Papers"}}})),
    ] {
        let v = s.call(Reach::ALL, name, args).await;
        assert!(v[1]["notCreated"].as_object().is_none_or(Map::is_empty) && v[0] != "error", "{v}");
    }
    s
}

async fn arrives(state: &State, account: i64) {
    let inbox = state.db.mailbox(account, "INBOX").await.unwrap().unwrap();
    let raw = format!("From: cy@elsewhere.test\r\nTo: amy@example.test\r\nSubject: {SECRET}-mail\r\n\r\n{SECRET}\r\n");
    assert!(crate::server::store_message(state, account, &inbox, raw.as_bytes(), "", None).await.is_ok());
}

impl Srv {
    fn me(&self) -> String {
        crate::jmap::account_id(&self.amy)
    }

    async fn request(&self, reach: Reach, calls: Value) -> Value {
        let level = if reach.mail || reach.adds() || reach.share_files { Access::Write } else { Access::Read };
        crate::jmap::process(&self.state, self.amy.clone(), level, reach, &json!({"using": crate::jmap::KNOWN, "methodCalls": calls})).await.unwrap()
    }

    async fn call(&self, reach: Reach, name: &str, args: Value) -> Value {
        self.request(reach, json!([[name, args, "0"]])).await["methodResponses"][0].take()
    }
}

#[tokio::test]
async fn no_scope_reaches_mail_through_any_method() {
    let s = server().await;
    let bob = format!("a{}", s.state.db.account_by_email("bob@example.test").await.unwrap().unwrap().id);
    let mut everything: Vec<(&str, &str)> = SCOPES.to_vec();
    everything.push(("calendar.write contacts.write files.write files.share mail.send mail.settings mail.metadata mail.compose mail.labels", "ckf!"));
    for (scope, opens) in everything {
        let r = reach(scope);
        let state = json!(States::of(&s.state, r).await.unwrap().show(s.state.db.state_for(s.amy.id, r).await.unwrap().to_string()));
        for (name, by) in METHODS {
            let args = json!({
                "accountId": s.me(), "fromAccountId": s.me(), "ids": if name.starts_with("Blob/") { json!(s.hidden) } else { Value::Null }, "blobIds": s.hidden,
                "sinceState": state, "sinceQueryState": state, "create": {}, "update": {}, "destroy": [], "typeNames": ["Email"], "responses": {},
                "id": format!("P{}", s.amy.id), "utcStart": "2026-05-01T00:00:00Z", "utcEnd": "2026-05-02T00:00:00Z",
            });
            let v = s.call(r, name, if *name == "Core/echo" { json!({"state": "x"}) } else { args.clone() }).await;
            let open = *by == "-" || by.chars().any(|c| c != '!' && opens.contains(c)) && (!by.contains('!') || opens.contains('!'));
            let refused = matches!(v[1]["type"].as_str(), Some("accountNotSupportedByMethod" | "forbidden" | "unknownMethod"));
            assert_eq!(refused, !open, "{scope}: {name}: {v}");
            assert!(open || v[0] == "error", "{scope}: {name}: {v}");
            assert!(!v.to_string().contains(SECRET), "{scope}: {name}: {v}");
            if name.starts_with("Blob/get") && open {
                assert_eq!(v[1]["notFound"], json!(s.hidden), "{scope}");
            }
            // An account that shares only mail isn't there.
            let mut theirs = args;
            theirs["accountId"] = json!(bob);
            let v = s.call(r, name, theirs).await;
            assert!(matches!(name.split('/').next(), Some("Core" | "PushSubscription")) || v[0] == "error", "{scope}: {name}: {v}");
            assert!(!open || v[0] != "error" || v[1]["type"] == "accountNotFound", "{scope}: {name}: {v}");
        }
        // Nor do blobs come in through another method's arguments.
        for id in &s.hidden {
            let v = s.call(r, "Blob/upload", json!({"accountId": s.me(), "create": {"b": {"data": [{"blobId": id}]}}})).await;
            assert!(v[0] == "error" || v[1]["notCreated"]["b"]["type"] == "blobNotFound", "{scope}: {v}");
            let v = s.call(r, "FileNode/set", json!({"accountId": s.me(), "create": {"f": {"@type": "File", "name": "x", "blobId": id}}})).await;
            assert!(v[0] == "error" || v[1]["notCreated"]["f"].is_object(), "{scope}: {v}");
            let v = s.call(r, "Blob/copy", json!({"accountId": s.me(), "fromAccountId": s.me(), "blobIds": [id]})).await;
            assert!(v[0] == "error" || v[1]["notCopied"][id].is_object(), "{scope}: {v}");
        }
    }
    // As a check on the checks: with mail it's all there.
    let v = s.call(Reach::ALL, "Blob/get", json!({"accountId": s.me(), "ids": s.hidden})).await;
    assert_eq!(v[1]["notFound"], json!([]), "{v}");
    assert!(v.to_string().contains(SECRET));
    assert_eq!(s.call(Reach::ALL, "Mailbox/get", json!({"accountId": bob, "ids": null})).await[0], "Mailbox/get");
}

#[tokio::test]
async fn mail_that_comes_isnt_told() {
    let s = server().await;
    for scope in ["calendar.write", "contacts.write", "files.write"] {
        let r = reach(scope);
        let kind = match scope {
            "calendar.write" => "Calendar",
            "contacts.write" => "AddressBook",
            _ => "FileNode",
        };
        let get = || s.request(r, json!([[format!("{kind}/get"), {"accountId": s.me(), "ids": []}, "0"]]));
        let before = get().await;
        arrives(&s.state, s.amy.id).await;
        s.state.db.log_jmap_change(s.amy.id, "Identity", 1, "u").await.unwrap();
        let after = get().await;
        assert_eq!(before, after, "{scope}");
        // Its own changes are, from that state.
        let state = &before["methodResponses"][0][1]["state"];
        let create = json!({"accountId": s.me(), "create": {"n": if kind == "FileNode" { json!({"@type": "Directory", "name": "New"}) } else { json!({"name": "New"}) }}});
        let made = s.call(r, &format!("{kind}/set"), create).await;
        assert_eq!((&made[1]["oldState"], made[1]["created"]["n"].is_object()), (state, true), "{made}");
        let changes = s.call(r, &format!("{kind}/changes"), json!({"accountId": s.me(), "sinceState": state})).await;
        assert_eq!((&changes[1]["newState"], &changes[1]["created"]), (&made[1]["newState"], &json!([made[1]["created"]["n"]["id"]])), "{changes}");
        // A state from elsewhere isn't one of these.
        let plain = s.state.db.jmap_state(s.amy.id).await.unwrap().to_string();
        let v = s.call(r, &format!("{kind}/changes"), json!({"accountId": s.me(), "sinceState": plain})).await;
        assert_eq!(v[1]["type"], "cannotCalculateChanges", "{v}");
        let v = s.call(r, &format!("{kind}/set"), json!({"accountId": s.me(), "ifInState": plain})).await;
        assert_eq!(v[1]["type"], "stateMismatch", "{v}");
        // With mail, states are as they were.
        let v = s.call(Reach::ALL, &format!("{kind}/get"), json!({"accountId": s.me(), "ids": []})).await;
        assert!(v[1]["state"].as_str().unwrap().starts_with(&plain), "{v}");
    }
    // An echo is one, whatever it holds: nothing gets encrypted on request.
    let v = s.call(reach("calendar.read"), "Core/echo", json!({"state": "7"})).await;
    assert_eq!(v[1], json!({"state": "7"}));
}

/// A push names what moved, and only what the sign-in may hear of.
#[tokio::test]
async fn pushes_name_ones_own_data_that_moved() {
    let s = server().await;
    let pushed = |r: Reach, since: i64| {
        let s = &s;
        async move {
            let now = s.state.db.state_for(s.amy.id, r).await.unwrap();
            let m = crate::jmap::push_types(&s.state, s.amy.id, since, now, (None, false), r, None).await;
            (now, m.keys().cloned().collect::<Vec<_>>())
        }
    };
    // A sign-in's first look, or a state this server never gave: everything it may hear of.
    for (scope, _) in SCOPES {
        let (_, mut all) = pushed(reach(scope), i64::MAX).await;
        let mut own: Vec<String> = types(reach(scope)).into_iter().map(String::from).collect();
        all.sort();
        own.sort();
        assert_eq!(all, own, "{scope}");
    }
    let cal = reach("calendar.write");
    let ((mine, _), (whole, _)) = (pushed(cal, 0).await, pushed(Reach::ALL, 0).await);
    arrives(&s.state, s.amy.id).await;
    assert_eq!(pushed(cal, mine).await, (mine, vec![]));
    let (after_mail, told) = pushed(Reach::ALL, whole).await;
    assert!(told.iter().any(|t| t == "Email") && !told.iter().any(|t| t.starts_with("Calendar") || t == "ContactCard"), "{told:?}");
    s.call(cal, "Calendar/set", json!({"accountId": s.me(), "create": {"n": {"name": "New"}}})).await;
    for (r, since) in [(cal, mine), (Reach::ALL, after_mail)] {
        let (_, told) = pushed(r, since).await;
        assert!(told.iter().any(|t| t == "Calendar") && !told.iter().any(|t| t == "Email" || t == "FileNode"), "{told:?}");
    }
}

#[tokio::test]
async fn states_outlast_the_log() {
    let s = server().await;
    let (cal, me) = (reach("calendar.write"), s.me());
    let state = s.call(cal, "Calendar/get", json!({"accountId": me, "ids": []})).await[1]["state"].clone();
    let changes = |since: Value| s.call(cal, "Calendar/changes", json!({"accountId": me, "sinceState": since}));
    // The log's rows as old as can be, and pruned.
    let age = || sqlx::query("UPDATE changes SET ts = 1").execute(&s.state.db.pool);
    age().await.unwrap();
    s.state.db.prune_changes(30).await.unwrap();
    let kept: HashMap<String, i64> = sqlx::query_as::<_, (String, i64)>("SELECT kind, COUNT(*) FROM changes GROUP BY account_id, kind").fetch_all(&s.state.db.pool).await.unwrap().into_iter().collect();
    assert!(kept.values().all(|n| *n == 1), "{kept:?}");
    assert_eq!(s.call(cal, "Calendar/get", json!({"accountId": me, "ids": []})).await[1]["state"], state);
    let v = changes(state.clone()).await;
    assert_eq!((&v[1]["newState"], &v[1]["created"]), (&state, &json!([])), "{v}");
    // Changes that were pruned since are missed, and it says so.
    for name in ["One", "Two"] {
        s.call(cal, "Calendar/set", json!({"accountId": me, "create": {"n": {"name": name}}})).await;
    }
    age().await.unwrap();
    s.state.db.prune_changes(30).await.unwrap();
    assert_eq!(changes(state).await[1]["type"], "cannotCalculateChanges");
    // What's pruned below never goes back, or lost changes would be hidden.
    let below = || async { s.state.db.get_setting("changes_pruned_below").await.unwrap().unwrap().parse::<i64>().unwrap() };
    let first = below().await;
    sqlx::query("DELETE FROM changes WHERE id = (SELECT MAX(id) FROM changes)").execute(&s.state.db.pool).await.unwrap();
    s.state.db.prune_changes(30).await.unwrap();
    assert_eq!(below().await, first);
}

#[tokio::test]
async fn uploads_and_subscriptions_stay_with_their_data() {
    let s = server().await;
    let me = s.me();
    let upload = |r: Reach| s.call(r, "Blob/upload", json!({"accountId": me, "create": {"b": {"data": [{"data:asText": "x"}]}}}));
    let made = |v: &Value| v[1]["created"]["b"]["id"].as_str().unwrap().to_string();
    let (cal, card, both, all) = (reach("calendar.write"), reach("contacts.write"), reach("calendar.write contacts.write"), Reach::ALL);
    let (by_cal, by_both, by_mail) = (made(&upload(cal).await), made(&upload(both).await), made(&upload(all).await));
    let sees = |r: Reach| {
        let ids = [by_cal.clone(), by_both.clone(), by_mail.clone()];
        let s = &s;
        async move { s.call(r, "Blob/get", json!({"accountId": s.me(), "ids": ids})).await[1]["list"].as_array().unwrap().len() }
    };
    assert_eq!((sees(cal).await, sees(card).await, sees(both).await, sees(all).await, sees(reach("files.read")).await), (1, 0, 2, 3, 0));

    let db = &s.state.db;
    for (r, url) in [(all, "https://push.example/sekret"), (cal, "https://push.example/cal")] {
        sqlx::query("INSERT INTO push_subscriptions (account_id, device_client_id, url, expires_at, verification_code, created_at, reach) VALUES ($1, 'd', $2, $3, 'c', 0, $4)")
            .bind(s.amy.id).bind(url).bind(crate::util::now() + 3600).bind(r.mark()).execute(&db.pool).await.unwrap();
    }
    let urls = |r: Reach| {
        let s = &s;
        async move {
            let v = s.call(r, "PushSubscription/get", json!({"ids": null, "properties": ["url"]})).await;
            v[1]["list"].as_array().unwrap().iter().map(|x| (x["url"].as_str().unwrap().rsplit('/').next().unwrap().to_string(), x["id"].clone())).collect::<Vec<_>>()
        }
    };
    let every = urls(all).await;
    assert_eq!(every.len(), 2);
    assert_eq!(urls(cal).await, [every[1].clone()]);
    assert!(urls(card).await.is_empty());
    // It can't be changed or ended either.
    let v = s.call(cal, "PushSubscription/set", json!({"update": {every[0].1.as_str().unwrap(): {"types": []}}, "destroy": [every[0].1]})).await;
    assert_eq!((v[1]["notUpdated"].as_object().unwrap().len(), v[1]["notDestroyed"].as_object().unwrap().len()), (1, 1), "{v}");
    assert_eq!(urls(all).await.len(), 2);
}

#[tokio::test]
async fn notifications_of_other_data_arent_told() {
    let s = server().await;
    for kind in ["Calendar", "AddressBook", "FileNode", "Mailbox"] {
        crate::jmap::notify::add(&s.state, s.amy.id, "ShareNotification", json!({"objectType": kind, "name": kind})).await;
    }
    let told = |scope: &'static str| {
        let s = &s;
        async move {
            let r = reach(scope);
            let v = s.request(r, json!([
                ["ShareNotification/get", {"accountId": s.me(), "ids": null}, "0"],
                ["ShareNotification/query", {"accountId": s.me()}, "1"],
            ])).await;
            let list = v["methodResponses"][0][1]["list"].as_array().unwrap().clone();
            assert_eq!(v["methodResponses"][1][1]["ids"].as_array().unwrap().len(), list.len(), "{v}");
            list.iter().map(|n| n["objectType"].as_str().unwrap().to_string()).collect::<Vec<_>>()
        }
    };
    assert_eq!(told("calendar.read").await, ["Calendar"]);
    assert_eq!(told("contacts.write").await, ["AddressBook"]);
    assert_eq!(told("files.read calendar.read").await, ["Calendar", "FileNode"]);
    // Nor ended, by a guessed id.
    let all = s.call(Reach::ALL, "ShareNotification/query", json!({"accountId": s.me()})).await[1]["ids"].clone();
    assert_eq!(all.as_array().unwrap().len(), 4);
    let v = s.call(reach("contacts.write"), "ShareNotification/set", json!({"accountId": s.me(), "destroy": all})).await;
    assert_eq!((v[1]["destroyed"].as_array().unwrap().len(), v[1]["notDestroyed"].as_object().unwrap().len()), (1, 3), "{v}");
}

/// Bob shares his inbox, a calendar and an address book with Amy: her
/// calendar app sees the one calendar, and nothing of the others.
#[tokio::test]
async fn accounts_shared_with_one_are_cut_down_too() {
    let mut s = server().await;
    let mut set = (*s.state.settings()).clone();
    (set.dav.enabled, set.dav.sharing) = (true, true);
    s.state.save_settings(set).await.unwrap();
    let bob = s.state.db.account_by_email("bob@example.test").await.unwrap().unwrap();
    let inbox = s.state.db.mailbox(bob.id, "INBOX").await.unwrap().unwrap().id;
    s.state.db.set_acl(inbox, &s.amy.email, "lrswite").await.unwrap();
    let (amy, theirs) = (std::mem::replace(&mut s.amy, bob.clone()), format!("a{}", bob.id));
    let mut made = vec![];
    for (kind, rights) in [("Calendar", json!({"mayReadFreeBusy": true, "mayReadItems": true})), ("AddressBook", json!({"mayRead": true}))] {
        let v = s.call(Reach::ALL, &format!("{kind}/set"), json!({"accountId": theirs, "create": {"c": {"name": "Shared", "shareWith": {format!("P{}", amy.id): rights}}}})).await;
        made.push(v[1]["created"]["c"]["id"].as_str().unwrap_or_else(|| panic!("{v}")).to_string());
    }
    s.amy = amy;
    let cal = reach("calendar.write");
    let shared = |r: Reach| {
        let s = &s;
        async move { super::super::shared::shared_accounts(&s.state, &s.amy, r).await.unwrap() }
    };
    let view = shared(cal).await.remove(0).1;
    assert!(!view.has_mail() && view.has_dav() && view.read_only(), "the inbox it may write to doesn't count");
    assert!(shared(reach("files.write")).await.is_empty());
    assert!(shared(Reach::ALL).await[0].1.has_mail());

    let get = |kind: &'static str| s.call(cal, kind, json!({"accountId": theirs, "ids": null}));
    let before = get("Calendar/get").await;
    let ids: Vec<&Value> = before[1]["list"].as_array().unwrap().iter().map(|c| &c["id"]).collect();
    assert_eq!(ids, [&json!(made[0])], "{before}");
    for refused in ["Mailbox/get", "Email/get", "AddressBook/get", "FileNode/get"] {
        assert_eq!(get(refused).await[0], "error", "{refused}");
    }
    let states = super::super::shared::push_states(&s.state, &s.amy, cal, None).await;
    assert_eq!(states[&theirs].as_object().unwrap().keys().filter(|t| !t.starts_with("Calendar") && !t.starts_with("Task")).count(), 0, "{states:?}");
    // Bob's mail and contacts move neither.
    arrives(&s.state, bob.id).await;
    s.state.db.log_jmap_change(bob.id, "ContactCard", 1, "u").await.unwrap();
    assert_eq!(get("Calendar/get").await, before);
    assert_eq!(super::super::shared::push_states(&s.state, &s.amy, cal, None).await, states);
}
