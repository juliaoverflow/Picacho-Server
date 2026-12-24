//! Calendars as the Picacho app uses them over CalDAV and JMAP at once:
//! added dates and excluded rules, who the sign-in is in events, all its
//! addresses, and delegates.
use picacho_server::config::Config;
use picacho_server::state::{AppState, State};
use serde_json::{json, Value};
use std::net::SocketAddr;

const PW: &str = "Correct-Horse-9";
const BOB: &str = "bob@example.test";
const AMY: &str = "amy@example.test";
const CAT: &str = "cat@example.test";

struct Srv {
    state: State,
    web: SocketAddr,
    http: reqwest::Client,
    _dir: tempfile::TempDir,
}

struct Answer {
    status: u16,
    headers: reqwest::header::HeaderMap,
    body: String,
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
    s.dav.server_scheduling = true;
    state.save_settings(s).await.unwrap();
    let d = state.db.create_domain("example.test", "local", "").await.unwrap();
    let hash = picacho_server::auth::hash_password(PW).unwrap();
    for (a, n) in [(BOB, "Bob"), (AMY, "Amy"), (CAT, "Cat")] {
        state.db.create_account(a, d, &hash, n, "user", 0).await.unwrap();
    }
    let web = picacho_server::web::serve(state.clone(), "127.0.0.1:0".parse().unwrap()).await.unwrap();
    Srv { state, web, http: reqwest::Client::new(), _dir: dir }
}

impl Srv {
    async fn req(&self, user: &str, method: &str, path: &str, headers: &[(&str, &str)], body: &str) -> Answer {
        let mut r = self.http.request(method.parse().unwrap(), format!("http://{}{path}", self.web)).basic_auth(user, Some(PW)).body(body.to_string());
        for (k, v) in headers {
            r = r.header(*k, *v);
        }
        let r = r.send().await.unwrap();
        let (status, headers) = (r.status().as_u16(), r.headers().clone());
        Answer { status, headers, body: r.text().await.unwrap() }
    }
    async fn put(&self, user: &str, path: &str, body: &str) -> u16 {
        self.req(user, "PUT", path, &[("content-type", "text/calendar; charset=utf-8")], body).await.status
    }
    async fn get(&self, user: &str, path: &str) -> Answer {
        self.req(user, "GET", path, &[], "").await
    }
    async fn id(&self, email: &str) -> i64 {
        self.state.db.account_by_email(email).await.unwrap().unwrap().id
    }
    /// One JMAP call in the user's own account; its answer.
    async fn jmap(&self, user: &str, method: &str, args: Value) -> Value {
        let mut args = args;
        args["accountId"] = json!(format!("a{}", self.id(user).await));
        let using: Vec<String> = ["core", "calendars", "principals"].iter().map(|c| format!("urn:ietf:params:jmap:{c}")).chain(["https://www.fastmail.com/dev/maskedemail".into()]).collect();
        let r = self.http.post(format!("http://{}/jmap/api", self.web)).basic_auth(user, Some(PW)).json(&json!({"using": using, "methodCalls": [[method, args, "0"]]})).send().await.unwrap();
        assert_eq!(r.status(), 200);
        r.json::<Value>().await.unwrap()["methodResponses"][0][1].take()
    }
    async fn propfind(&self, user: &str, path: &str, depth: &str, props: &str) -> Answer {
        let body = format!("<?xml version=\"1.0\" encoding=\"utf-8\"?><d:propfind xmlns:d=\"DAV:\" xmlns:c=\"urn:ietf:params:xml:ns:caldav\" xmlns:cs=\"http://calendarserver.org/ns/\"><d:prop>{props}</d:prop></d:propfind>");
        self.req(user, "PROPFIND", path, &[("depth", depth), ("content-type", "application/xml; charset=utf-8")], &body).await
    }
}

fn cal(user: &str, name: &str) -> String {
    format!("/dav/calendars/{user}/{name}/")
}

/// The text of every `<…:name>` element in an answer.
fn texts(body: &str, name: &str) -> Vec<String> {
    body.split('<').filter_map(|p| p.split_once('>')).filter(|(tag, _)| tag.rsplit(':').next() == Some(name) && !tag.starts_with('/')).map(|(_, t)| t.to_string()).collect()
}

#[tokio::test]
async fn added_dates_and_excluded_rules_survive_jmap() {
    let s = server().await;
    // As the app writes them (its sync/ical.rs).
    let ics = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Pinal Technologies//Picacho 0.1.0//EN\r\nBEGIN:VEVENT\r\nUID:shift@x\r\nDTSTAMP:20260101T000000Z\r\nDTSTART:20260105T090000Z\r\nDTEND:20260105T100000Z\r\nRRULE:FREQ=DAILY;COUNT=14\r\nEXRULE:FREQ=WEEKLY;BYDAY=SA,SU\r\nEXDATE:20260106T090000Z\r\nRDATE;VALUE=PERIOD:20260202T090000Z/20260202T120000Z\r\nRDATE:20260203T090000Z,20260204T090000Z\r\nSUMMARY:Shift\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
    let path = format!("{}shift.ics", cal(BOB, "default"));
    assert_eq!(s.put(BOB, &path, ics).await, 201);
    let e = s.jmap(BOB, "CalendarEvent/get", json!({"ids": null})).await["list"][0].take();
    assert_eq!(e["excludedRecurrenceRules"][0]["byDay"][0]["day"], "sa", "{e}");
    assert_eq!(e["recurrenceOverrides"], json!({"2026-01-06T09:00:00": {"excluded": true}, "2026-02-02T09:00:00": {"duration": "PT3H"}, "2026-02-03T09:00:00": {}, "2026-02-04T09:00:00": {}}));

    // A new title, one added date gone and another one added.
    let id = e["id"].as_str().unwrap();
    let r = s.jmap(BOB, "CalendarEvent/set", json!({"update": {id: {"title": "Late shift", "recurrenceOverrides/2026-02-04T09:00:00": null, "recurrenceOverrides/2026-02-05T09:00:00": {}}}})).await;
    assert!(r["updated"].get(id).is_some(), "{r}");
    let got = s.get(BOB, &path).await.body;
    for line in ["RRULE:FREQ=DAILY;COUNT=14", "EXRULE:FREQ=WEEKLY;BYDAY=SA,SU", "EXDATE:20260106T090000Z", "RDATE;VALUE=PERIOD:20260202T090000Z/20260202T120000Z", "RDATE:20260203T090000Z\r\n", "RDATE:20260205T090000Z", "SUMMARY:Late shift"] {
        assert!(got.contains(line), "{line} missing: {got}");
    }
    assert!(!got.contains("20260204"), "{got}");

    // Free/busy, time ranges and JMAP queries agree on when it is.
    let fb = "<c:free-busy-query xmlns:c=\"urn:ietf:params:xml:ns:caldav\"><c:time-range start=\"20260110T000000Z\" end=\"20260301T000000Z\"/></c:free-busy-query>";
    let busy = s.req(BOB, "REPORT", &cal(BOB, "default"), &[("depth", "1")], fb).await.body.replace("\r\n ", "");
    let periods: Vec<&str> = busy.lines().filter_map(|l| l.strip_prefix("FREEBUSY").and_then(|l| l.split_once(':'))).flat_map(|(_, v)| v.trim().split(',')).collect();
    assert_eq!(
        periods,
        [
            "20260112T090000Z/20260112T100000Z",
            "20260113T090000Z/20260113T100000Z",
            "20260114T090000Z/20260114T100000Z",
            "20260115T090000Z/20260115T100000Z",
            "20260116T090000Z/20260116T100000Z",
            "20260202T090000Z/20260202T120000Z",
            "20260203T090000Z/20260203T100000Z",
            "20260205T090000Z/20260205T100000Z"
        ],
        "{busy}"
    );
    for (after, before, hit) in [("2026-01-17T00:00:00Z", "2026-01-19T00:00:00Z", false), ("2026-02-02T11:00:00Z", "2026-02-02T11:30:00Z", true), ("2026-02-05T09:00:00Z", "2026-02-05T09:30:00Z", true), ("2026-02-04T00:00:00Z", "2026-02-05T00:00:00Z", false)] {
        let r = s.jmap(BOB, "CalendarEvent/query", json!({"filter": {"after": after, "before": before}})).await;
        assert_eq!(r["ids"].as_array().unwrap().len(), hit as usize, "{after}: {r}");
        let (a, b) = (after.replace(['-', ':'], ""), before.replace(['-', ':'], ""));
        let q = format!("<c:calendar-query xmlns:d=\"DAV:\" xmlns:c=\"urn:ietf:params:xml:ns:caldav\"><d:prop><d:getetag/></d:prop><c:filter><c:comp-filter name=\"VCALENDAR\"><c:comp-filter name=\"VEVENT\"><c:time-range start=\"{a}\" end=\"{b}\"/></c:comp-filter></c:comp-filter></c:filter></c:calendar-query>");
        let r = s.req(BOB, "REPORT", &cal(BOB, "default"), &[("depth", "1")], &q).await;
        assert_eq!(r.body.contains("shift.ics"), hit, "{after}: {}", r.body);
    }
    // An open-ended range.
    let r = s.jmap(BOB, "CalendarEvent/query", json!({"filter": {"before": "2026-01-06T00:00:00Z"}})).await;
    assert_eq!(r["ids"].as_array().unwrap().len(), 1, "{r}");
}

fn defaults(list: &Value) -> Vec<(String, bool)> {
    list.as_array().unwrap().iter().map(|i| (i["calendarAddress"].as_str().unwrap().trim_start_matches("mailto:").to_string(), i["isDefault"] == true)).collect()
}

/// Bob with the alias `b.jones`, reached by `boss` too; `amy.w` is Amy's.
async fn with_aliases() -> Srv {
    let s = server().await;
    s.state.db.create_alias("b.jones@example.test", BOB).await.unwrap();
    s.state.db.create_alias("boss@example.test", "b.jones@example.test").await.unwrap();
    s.state.db.create_alias("amy.w@example.test", AMY).await.unwrap();
    s
}

#[tokio::test]
async fn participant_identities_are_added_named_removed_and_chosen() {
    let s = with_aliases().await;
    let r = s.jmap(BOB, "ParticipantIdentity/get", json!({"ids": null})).await;
    let list = &r["list"];
    assert_eq!(defaults(list), [(BOB.into(), true), ("b.jones@example.test".into(), false), ("boss@example.test".into(), false)], "{r}");
    assert_eq!(list[1]["sendTo"]["imip"], "mailto:b.jones@example.test", "the older form too");
    assert_eq!(list[1]["name"], "Bob");
    let (main, jones, boss) = (list[0]["id"].as_str().unwrap().to_string(), list[1]["id"].as_str().unwrap().to_string(), list[2]["id"].as_str().unwrap().to_string());
    let state = r["state"].clone();
    assert_eq!(s.jmap(BOB, "ParticipantIdentity/changes", json!({"sinceState": state})).await["updated"], json!([]));

    // Added in either form, as the app sends them; never another's address,
    // even one Bob may send mail as.
    s.state.db.grant_delegation(s.id(BOB).await, AMY, picacho_server::delegation::Kind::SendAs, None).await.unwrap();
    let r = s.jmap(BOB, "ParticipantIdentity/set", json!({"create": {"p": {"name": "Bob at work", "calendarAddress": "mailto:bob+work@example.test"}}})).await;
    let work = r["created"]["p"]["id"].as_str().unwrap_or_else(|| panic!("{r}")).to_string();
    assert_ne!(r["newState"], r["oldState"]);
    assert_eq!(s.jmap(BOB, "ParticipantIdentity/changes", json!({"sinceState": state})).await["type"], "cannotCalculateChanges");
    for (address, why) in [(AMY, "forbidden"), ("amy.w@example.test", "forbidden"), ("amy.w+x@example.test", "forbidden"), ("nobody@example.test", "forbidden"), ("bob@elsewhere.test", "forbidden"), (BOB, "alreadyExists"), ("boss@example.test", "alreadyExists")] {
        for o in [json!({"name": "", "calendarAddress": format!("mailto:{address}")}), json!({"name": "", "sendTo": {"imip": format!("mailto:{address}")}})] {
            let r = s.jmap(BOB, "ParticipantIdentity/set", json!({"create": {"p": o}})).await;
            assert_eq!(r["notCreated"]["p"]["type"], why, "{address}: {r}");
        }
    }

    // Renamed; the address and isDefault aren't settable.
    let r = s.jmap(BOB, "ParticipantIdentity/set", json!({"update": {jones.clone(): {"name": "B. Jones"}, main.clone(): {"calendarAddress": format!("mailto:{AMY}")}, boss.clone(): {"isDefault": true}}})).await;
    assert!(r["updated"].get(&jones).is_some() && r["updated"].as_object().unwrap().len() == 1, "{r}");
    assert_eq!(r["notUpdated"][&main]["type"], "invalidProperties");
    assert_eq!(r["notUpdated"][&boss]["type"], "invalidProperties");

    // One default at a time, chosen as the app does it.
    for id in [&jones, &work, &jones] {
        s.jmap(BOB, "ParticipantIdentity/set", json!({"onSuccessSetIsDefault": id})).await;
        let r = s.jmap(BOB, "ParticipantIdentity/get", json!({"ids": null, "properties": ["id", "isDefault"]})).await;
        let marked: Vec<&Value> = r["list"].as_array().unwrap().iter().filter(|i| i["isDefault"] == true).collect();
        assert_eq!(marked.len(), 1, "{r}");
        assert_eq!(marked[0]["id"], json!(id));
        assert!(marked[0].get("name").is_none());
    }
    // Not when something failed, nor one that isn't there.
    s.jmap(BOB, "ParticipantIdentity/set", json!({"destroy": ["pi999"], "onSuccessSetIsDefault": main})).await;
    s.jmap(BOB, "ParticipantIdentity/set", json!({"onSuccessSetIsDefault": "pi999"})).await;
    let r = s.jmap(BOB, "ParticipantIdentity/get", json!({"ids": [jones, "pi999"]})).await;
    assert_eq!((&r["list"][0]["isDefault"], &r["list"][0]["name"], &r["notFound"][0]), (&json!(true), &json!("B. Jones"), &json!("pi999")));

    // Removing the default leaves the account's address the default; that
    // one stays; a removed alias can be added again.
    let r = s.jmap(BOB, "ParticipantIdentity/set", json!({"destroy": [jones, work, main]})).await;
    assert_eq!(r["destroyed"], json!([jones, work]), "{r}");
    assert_eq!(r["notDestroyed"][&main]["type"], "forbidden");
    let r = s.jmap(BOB, "ParticipantIdentity/get", json!({"ids": null})).await;
    assert_eq!(defaults(&r["list"]), [(BOB.into(), true), ("boss@example.test".into(), false)]);
    let r = s.jmap(BOB, "ParticipantIdentity/set", json!({"create": {"p": {"calendarAddress": "mailto:b.jones@example.test"}}, "onSuccessSetIsDefault": "#p"})).await;
    assert_eq!(r["created"]["p"]["id"], json!(jones), "{r}");
    let r = s.jmap(BOB, "ParticipantIdentity/get", json!({"ids": null})).await;
    assert_eq!(defaults(&r["list"])[0], ("b.jones@example.test".into(), true));

    // An alias given to someone else is no longer Bob's, default or not.
    let id = s.state.db.alias_by_source("b.jones@example.test").await.unwrap().unwrap().id;
    s.state.db.delete_alias(id).await.unwrap();
    s.state.db.create_alias("b.jones@example.test", AMY).await.unwrap();
    let r = s.jmap(BOB, "ParticipantIdentity/get", json!({"ids": null})).await;
    assert_eq!(defaults(&r["list"]), [(BOB.into(), true)]);
    let r = s.jmap(AMY, "ParticipantIdentity/get", json!({"ids": null})).await;
    assert!(defaults(&r["list"]).contains(&("b.jones@example.test".into(), false)), "{r}");
}

/// The iTIP messages in someone's scheduling inbox.
async fn inbox(s: &Srv, user: &str) -> Vec<String> {
    let list = s.propfind(user, &cal(user, "inbox"), "1", "<d:getetag/>").await.body;
    let mut out = vec![];
    for href in texts(&list, "href").iter().filter(|h| h.ends_with(".ics")) {
        out.push(s.get(user, href).await.body.replace("\r\n ", ""));
    }
    out
}

#[tokio::test]
async fn the_default_identity_organizes_and_answers() {
    let s = with_aliases().await;
    let r = s.jmap(BOB, "ParticipantIdentity/get", json!({"ids": null})).await;
    let boss = r["list"].as_array().unwrap().iter().find(|i| i["calendarAddress"] == "mailto:boss@example.test").unwrap()["id"].clone();
    s.jmap(BOB, "ParticipantIdentity/set", json!({"update": {boss.as_str().unwrap(): {"name": "The boss"}}, "onSuccessSetIsDefault": boss})).await;

    // A new event with guests only: Bob's default organizes it.
    let guests = json!({"a": {"@type": "Participant", "sendTo": {"imip": "mailto:amy.w@example.test"}, "roles": {"attendee": true}}});
    let new = json!({"@type": "Event", "uid": "plan", "title": "Plan", "start": "2026-12-28T09:00:00", "timeZone": "Etc/UTC", "duration": "PT1H", "calendarIds": {}, "participants": guests});
    let calendar = s.jmap(BOB, "Calendar/get", json!({"ids": null})).await["list"][0]["id"].clone();
    let mut e = new.clone();
    e["calendarIds"] = json!({calendar.as_str().unwrap(): true});
    let r = s.jmap(BOB, "CalendarEvent/set", json!({"create": {"e": e}, "sendSchedulingMessages": true})).await;
    let made = &r["created"]["e"];
    let owner = made["participants"].as_object().unwrap_or_else(|| panic!("{r}")).values().find(|p| p["roles"]["owner"] == true).unwrap();
    assert_eq!((&owner["sendTo"]["imip"], &owner["name"]), (&json!("mailto:boss@example.test"), &json!("The boss")));
    // It reached Amy at her alias, and is in her calendar.
    let got = inbox(&s, AMY).await;
    assert!(got.len() == 1 && got[0].contains("METHOD:REQUEST") && got[0].contains("ORGANIZER;CN=The boss:mailto:boss@example.test"), "{got:?}");
    let hers = s.jmap(AMY, "CalendarEvent/get", json!({"ids": null})).await["list"][0].clone();
    assert_eq!(hers["title"], "Plan");
    // An event with no guests, or one organized by someone named, is as sent.
    let mut e = new.clone();
    e["uid"] = json!("alone");
    e["calendarIds"] = json!({calendar.as_str().unwrap(): true});
    e.as_object_mut().unwrap().remove("participants");
    let r = s.jmap(BOB, "CalendarEvent/set", json!({"create": {"e": e}})).await;
    assert!(r["created"]["e"]["id"].is_string() && r["created"]["e"].get("participants").is_none(), "{r}");

    // Amy accepts at her alias; the answer goes to Bob's.
    let id = hers["id"].as_str().unwrap();
    let key = hers["participants"].as_object().unwrap().iter().find(|(_, p)| p["sendTo"]["imip"] == "mailto:amy.w@example.test").unwrap().0.clone();
    let r = s.jmap(AMY, "CalendarEvent/set", json!({"update": {id: {format!("participants/{key}/participationStatus"): "accepted"}}, "sendSchedulingMessages": true})).await;
    assert!(r["updated"].get(id).is_some(), "{r}");
    let got = inbox(&s, BOB).await;
    assert!(got.len() == 1 && got[0].contains("METHOD:REPLY") && got[0].contains("PARTSTAT=ACCEPTED:mailto:amy.w@example.test"), "{got:?}");

    // Invited at two addresses, Bob answers from the preferred one.
    let invite = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VEVENT\r\nUID:two\r\nDTSTAMP:20261201T000000Z\r\nDTSTART:20261229T090000Z\r\nDURATION:PT1H\r\nSUMMARY:Two\r\nORGANIZER:mailto:amy@example.test\r\nATTENDEE;PARTSTAT=NEEDS-ACTION:mailto:bob@example.test\r\nATTENDEE;PARTSTAT=NEEDS-ACTION:mailto:boss@example.test\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
    assert_eq!(s.put(AMY, &format!("{}two.ics", cal(AMY, "default")), invite).await, 201);
    let path = format!("{}two.ics", cal(BOB, "default"));
    let mine = s.get(BOB, &path).await;
    assert_eq!(mine.status, 200, "invited at an alias of an alias");
    let yes = mine.body.replace("\r\n ", "").replace("PARTSTAT=NEEDS-ACTION", "PARTSTAT=ACCEPTED");
    assert_eq!(s.put(BOB, &path, &yes).await, 204);
    let got = inbox(&s, AMY).await;
    let reply = got.iter().find(|m| m.contains("METHOD:REPLY")).unwrap_or_else(|| panic!("{got:?}"));
    assert!(reply.contains("ACCEPTED:mailto:boss@example.test") && !reply.contains("mailto:bob@example.test"), "{reply}");
}

#[tokio::test]
async fn calendar_addresses_list_aliases_preferred_first() {
    let s = with_aliases().await;
    let me = format!("/dav/principals/{BOB}/");
    let props = "<c:calendar-user-address-set/><cs:email-address-set/>";
    let addresses = |body: &str| -> Vec<String> { texts(body, "href").into_iter().filter(|h| h.starts_with("mailto:")).collect() };
    let b = s.propfind(BOB, &me, "0", props).await.body;
    let all = ["mailto:bob@example.test", "mailto:b.jones@example.test", "mailto:boss@example.test"];
    assert_eq!(addresses(&b), [all, all].concat(), "{b}");
    assert_eq!(texts(&b, "email-address"), all.map(|a| a.trim_start_matches("mailto:").to_string()));
    let r = s.jmap(BOB, "ParticipantIdentity/get", json!({"ids": null})).await;
    s.jmap(BOB, "ParticipantIdentity/set", json!({"onSuccessSetIsDefault": r["list"][2]["id"]})).await;
    let b = s.propfind(BOB, &me, "0", props).await.body;
    assert_eq!(addresses(&b)[..2], ["mailto:boss@example.test", "mailto:bob@example.test"], "{b}");
    // Others see the main address; aliases may be private (masked email).
    let b = s.propfind(AMY, &me, "0", props).await.body;
    assert_eq!(addresses(&b), ["mailto:bob@example.test", "mailto:bob@example.test"], "{b}");

    // Free/busy asked of an alias, by an organizer at an alias.
    assert_eq!(s.put(BOB, &format!("{}m.ics", cal(BOB, "default")), "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VEVENT\r\nUID:m\r\nDTSTAMP:20261201T000000Z\r\nDTSTART:20261228T090000Z\r\nDURATION:PT1H\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n").await, 201);
    let ask = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nMETHOD:REQUEST\r\nBEGIN:VFREEBUSY\r\nUID:f\r\nDTSTAMP:20261201T000000Z\r\nDTSTART:20261228T000000Z\r\nDTEND:20261229T000000Z\r\nORGANIZER:mailto:amy.w@example.test\r\nATTENDEE:mailto:boss@example.test\r\nEND:VFREEBUSY\r\nEND:VCALENDAR\r\n";
    let r = s.req(AMY, "POST", &cal(AMY, "outbox"), &[("content-type", "text/calendar; charset=utf-8")], ask).await;
    assert!(r.status == 200 && r.body.contains("20261228T090000Z/20261228T100000Z"), "{}", r.body);
}

#[tokio::test]
async fn masked_addresses_are_their_owners_alone() {
    let s = with_aliases().await;
    let r = s.jmap(BOB, "MaskedEmail/set", json!({"create": {"m": {"state": "enabled", "forDomain": "https://shop.test", "emailPrefix": "shop"}}})).await;
    let masked = r["created"]["m"]["email"].as_str().unwrap_or_else(|| panic!("{r}")).to_string();
    let tagged = masked.replace('@', "+x@");
    let r = s.jmap(BOB, "ParticipantIdentity/set", json!({"create": {"t": {"calendarAddress": format!("mailto:{tagged}")}}, "onSuccessSetIsDefault": "#t"})).await;
    assert!(r["created"]["t"].is_object(), "{r}");
    // Amy shares with Bob and the other way round.
    for (owner, other) in [(BOB, AMY), (AMY, BOB)] {
        let acl = format!("<?xml version=\"1.0\" encoding=\"utf-8\"?><d:acl xmlns:d=\"DAV:\"><d:ace><d:principal><d:href>/dav/principals/{other}/</d:href></d:principal><d:grant><d:privilege><d:read/></d:privilege></d:grant></d:ace></d:acl>");
        assert_eq!(s.propfind(other, "/dav/", "0", "<d:current-user-principal/>").await.status, 207);
        let a = s.req(owner, "ACL", &cal(owner, "default"), &[("content-type", "application/xml")], &acl).await;
        assert_eq!(a.status, 200, "{}", a.body);
    }
    let me = format!("/dav/principals/{BOB}/");
    let props = "<c:calendar-user-address-set/><cs:email-address-set/>";
    let own = s.propfind(BOB, &me, "0", props).await.body;
    assert!(own.contains(&masked) && own.contains(&tagged), "{own}");
    let seen = s.propfind(AMY, &me, "0", props).await.body;
    assert!(seen.contains("boss@example.test"), "still the other aliases: {seen}");
    assert!(!seen.contains(&masked) && !seen.contains(&tagged), "{seen}");

    // Nor can whose it is be asked: it answers like an address nobody has.
    let ask = |from: &str, of: &str| format!("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nMETHOD:REQUEST\r\nBEGIN:VFREEBUSY\r\nUID:f\r\nDTSTAMP:20261201T000000Z\r\nDTSTART:20261228T000000Z\r\nDTEND:20261229T000000Z\r\nORGANIZER:mailto:{from}\r\nATTENDEE:mailto:{of}\r\nEND:VFREEBUSY\r\nEND:VCALENDAR\r\n");
    let mut said = vec![];
    for (who, of) in [(BOB, masked.as_str()), (AMY, "boss@example.test"), (AMY, masked.as_str()), (AMY, "nobody@example.test")] {
        let r = s.req(who, "POST", &cal(who, "outbox"), &[("content-type", "text/calendar; charset=utf-8")], &ask(who, of)).await;
        said.push(texts(&r.body, "request-status"));
    }
    assert_eq!(said[..2], [["2.0;Success"], ["2.0;Success"]]);
    assert_eq!(said[2], said[3]);
    for (who, of, n) in [(AMY, "boss@example.test", 1), (AMY, masked.as_str(), 0), (AMY, tagged.as_str(), 0), (BOB, masked.as_str(), 1)] {
        let r = s.jmap(who, "Principal/query", json!({"filter": {"email": of}})).await;
        assert_eq!(r["ids"].as_array().unwrap().len(), n, "{who} {of}: {r}");
    }
    let bob = s.id(BOB).await;
    let entries = picacho_server::directory::load_entries(&s.state).await.unwrap();
    let listed = &entries.iter().find(|e| e.id == bob).unwrap().aliases;
    assert!(listed.contains(&"b.jones@example.test".to_string()) && !listed.contains(&masked), "{listed:?}");
}

const CS: &str = "xmlns:cs=\"http://calendarserver.org/ns/\"";

fn principal(user: &str) -> String {
    format!("/dav/principals/{user}/")
}

/// Replace a group's members, as the app does; the propstat statuses.
async fn set_members(s: &Srv, user: &str, group: &str, members: &[&str]) -> Answer {
    let hrefs: String = members.iter().map(|m| format!("<d:href>{m}</d:href>")).collect();
    let body = format!("<?xml version=\"1.0\" encoding=\"utf-8\"?><d:propertyupdate xmlns:d=\"DAV:\"><d:set><d:prop><d:group-member-set>{hrefs}</d:group-member-set></d:prop></d:set></d:propertyupdate>");
    s.req(user, "PROPPATCH", group, &[("depth", "0"), ("content-type", "application/xml; charset=utf-8")], &body).await
}

/// `expand-property` for `property` of `path`, as the app asks it.
async fn expanded(s: &Srv, user: &str, path: &str, property: &str, ns: &str) -> Vec<String> {
    let body = format!("<?xml version=\"1.0\" encoding=\"utf-8\"?><d:expand-property xmlns:d=\"DAV:\"><d:property name=\"{property}\" namespace=\"{ns}\"><d:property name=\"displayname\" namespace=\"DAV:\"/><d:property name=\"calendar-home-set\" namespace=\"urn:ietf:params:xml:ns:caldav\"/></d:property></d:expand-property>");
    let a = s.req(user, "REPORT", path, &[("depth", "0"), ("content-type", "application/xml; charset=utf-8")], &body).await;
    assert_eq!(a.status, 207, "{}", a.body);
    // The response's own href comes first.
    texts(&a.body, "href").into_iter().skip(1).collect()
}

fn event(uid: &str) -> String {
    format!("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//t//EN\r\nBEGIN:VEVENT\r\nUID:{uid}\r\nDTSTAMP:20261101T120000Z\r\nDTSTART:20261124T090000Z\r\nDTEND:20261124T100000Z\r\nSUMMARY:{uid}\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n")
}

/// Everyone's principals made, lookups between people off.
async fn office() -> Srv {
    let s = server().await;
    let mut st = (*s.state.settings()).clone();
    st.dav.free_busy_lookup = false;
    s.state.save_settings(st).await.unwrap();
    for u in [BOB, AMY, CAT] {
        assert_eq!(s.propfind(u, "/dav/", "0", "<d:current-user-principal/>").await.status, 207);
    }
    assert_eq!(s.req(BOB, "MKCALENDAR", &cal(BOB, "work"), &[], "").await.status, 201);
    assert_eq!(s.put(BOB, &format!("{}e1.ics", cal(BOB, "default")), &event("e1")).await, 201);
    s
}

async fn jmap_accounts(s: &Srv, user: &str) -> Value {
    s.http.get(format!("http://{}/.well-known/jmap", s.web)).basic_auth(user, Some(PW)).send().await.unwrap().json::<Value>().await.unwrap()["accounts"].take()
}

#[tokio::test]
async fn delegates_read_or_write_the_owners_calendars() {
    let s = office().await;
    let opts = s.req(BOB, "OPTIONS", &principal(BOB), &[], "").await;
    assert!(opts.headers["dav"].to_str().unwrap().split(',').any(|c| c.trim() == "calendar-proxy"));

    // The two groups, found as the app finds them.
    let b = s.propfind(BOB, &principal(BOB), "1", "<d:resourcetype/>").await.body;
    let (read, write) = (format!("{}calendar-proxy-read/", principal(BOB)), format!("{}calendar-proxy-write/", principal(BOB)));
    for (group, kind) in [(&read, "calendar-proxy-read"), (&write, "calendar-proxy-write")] {
        let one = b.split("response>").find(|r| r.contains(&format!("href>{group}</"))).unwrap_or_else(|| panic!("{group}: {b}"));
        assert!(one.contains(&format!("CS:{kind}/>")), "{one}");
        assert!(expanded(&s, BOB, group, "group-member-set", "DAV:").await.is_empty());
    }
    assert_eq!(s.get(AMY, &format!("{}e1.ics", cal(BOB, "default"))).await.status, 403);

    // Amy may read.
    let r = set_members(&s, BOB, &read, &[&principal(AMY)]).await;
    assert!(r.status == 207 && r.body.contains("200 OK") && !r.body.contains("403"), "{}", r.body);
    assert_eq!(texts(&s.propfind(BOB, &read, "0", "<d:group-member-set/>").await.body, "href"), [read.clone(), principal(AMY)]);
    let ns = "http://calendarserver.org/ns/";
    assert_eq!(expanded(&s, AMY, &principal(AMY), "calendar-proxy-read-for", ns).await, [principal(BOB)]);
    assert!(expanded(&s, AMY, &principal(AMY), "calendar-proxy-write-for", ns).await.is_empty());
    let b = s.propfind(AMY, &principal(AMY), "0", "<d:group-membership/>").await.body;
    assert_eq!(texts(&b, "href"), [principal(AMY), read.clone()]);
    // Each sees who the other is, though lookups are off; Cat doesn't.
    let info = "<d:displayname/><c:calendar-user-address-set/><c:calendar-home-set/>";
    let b = s.propfind(AMY, &principal(BOB), "0", info).await.body;
    assert!(b.contains(">Bob<") && b.contains("mailto:bob@example.test") && texts(&b, "href").contains(&format!("/dav/calendars/{BOB}/")), "{b}");
    assert_eq!(s.propfind(BOB, &principal(AMY), "0", info).await.status, 207);
    assert_eq!(s.propfind(CAT, &principal(BOB), "0", info).await.status, 403);

    // All his calendars, read-only, at their own addresses; Amy's own home
    // list stays hers. Not his contacts or files.
    let home = format!("/dav/calendars/{BOB}/");
    let b = s.propfind(AMY, &home, "1", "<d:resourcetype/><d:current-user-privilege-set/>").await.body;
    for c in ["default", "work"] {
        assert!(texts(&b, "href").contains(&cal(BOB, c)), "{b}");
    }
    assert!(!b.contains("inbox") && !b.contains("D:write"), "{b}");
    assert!(!s.propfind(AMY, &principal(AMY), "0", "<c:calendar-home-set/>").await.body.contains(BOB));
    let e1 = format!("{}e1.ics", cal(BOB, "default"));
    assert_eq!(s.get(AMY, &e1).await.status, 200);
    let refused = async |method: &str, path: &str| {
        let a = s.req(AMY, method, path, &[("content-type", "text/calendar")], &event("x")).await;
        assert_eq!(a.status, 403, "{method} {path}");
    };
    for (m, p) in [("PUT", e1.clone()), ("PUT", format!("{}new.ics", cal(BOB, "work"))), ("DELETE", e1.clone()), ("DELETE", cal(BOB, "work")), ("MKCALENDAR", cal(BOB, "mine")), ("PROPPATCH", cal(BOB, "work")), ("ACL", cal(BOB, "work")), ("PROPFIND", format!("/dav/addressbooks/{BOB}/")), ("PROPFIND", format!("/dav/files/{BOB}/")), ("PROPFIND", cal(BOB, "inbox")), ("PROPFIND", read.clone()), ("PROPPATCH", write.clone())] {
        refused(m, &p).await;
    }
    // The same over JMAP.
    let bob = format!("a{}", s.id(BOB).await);
    let account = jmap_accounts(&s, AMY).await[&bob].clone();
    assert!(account["isReadOnly"] == true && account["accountCapabilities"].get("urn:ietf:params:jmap:contacts").is_none(), "{account}");
    let jmap = async |user: &str, method: &str, mut args: Value| {
        args["accountId"] = json!(bob);
        let r = s.http.post(format!("http://{}/jmap/api", s.web)).basic_auth(user, Some(PW)).json(&json!({"using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:calendars"], "methodCalls": [[method, args, "0"]]})).send().await.unwrap();
        r.json::<Value>().await.unwrap()["methodResponses"][0][1].take()
    };
    let list = jmap(AMY, "CalendarEvent/get", json!({"ids": null})).await;
    let id = list["list"][0]["id"].as_str().unwrap_or_else(|| panic!("{list}")).to_string();
    let r = jmap(AMY, "CalendarEvent/set", json!({"update": {id.clone(): {"title": "Mine"}}})).await;
    assert_eq!(r["notUpdated"][&id]["type"], "forbidden", "{r}");
    // She's told each calendar is shared with her.
    let told = s.jmap(AMY, "ShareNotification/get", json!({"ids": null})).await;
    assert_eq!(told["list"].as_array().unwrap().len(), 2, "{told}");
    // Amy can ask when Bob is busy.
    let r = s.jmap(AMY, "Principal/getAvailability", json!({"id": format!("P{}", s.id(BOB).await), "utcStart": "2026-11-24T00:00:00Z", "utcEnd": "2026-11-25T00:00:00Z"})).await;
    assert_eq!(r["list"].as_array().unwrap().len(), 1, "{r}");

    // Now she may write: out of one group, then into the other.
    set_members(&s, BOB, &read, &[]).await;
    set_members(&s, BOB, &write, &[&format!("http://{}{}", s.web, principal(AMY))]).await;
    assert_eq!(expanded(&s, AMY, &principal(AMY), "calendar-proxy-write-for", ns).await, [principal(BOB)]);
    let new = format!("{}new.ics", cal(BOB, "work"));
    assert_eq!(s.put(AMY, &new, &event("new")).await, 201);
    assert_eq!(s.get(BOB, &new).await.status, 200);
    let r = jmap(AMY, "CalendarEvent/set", json!({"update": {id.clone(): {"title": "Mine"}}})).await;
    assert!(r["updated"].get(&id).is_some(), "{r}");
    assert_eq!(s.req(AMY, "DELETE", &new, &[], "").await.status, 204);
    // What's in the calendars, not the calendars nor who else gets in.
    for (m, p) in [("DELETE", cal(BOB, "work")), ("MKCALENDAR", cal(BOB, "mine")), ("PROPPATCH", cal(BOB, "work")), ("ACL", cal(BOB, "work")), ("PROPFIND", format!("/dav/addressbooks/{BOB}/")), ("PROPFIND", write.clone())] {
        refused(m, &p).await;
    }
    assert_eq!(set_members(&s, AMY, &write, &[&principal(AMY), &principal(CAT)]).await.status, 403);

    // Taken away: out at once, everywhere.
    set_members(&s, BOB, &write, &[]).await;
    refused("GET", &e1).await;
    refused("PUT", &new).await;
    refused("PROPFIND", &home).await;
    assert!(expanded(&s, AMY, &principal(AMY), "calendar-proxy-write-for", ns).await.is_empty());
    assert!(jmap_accounts(&s, AMY).await.get(&bob).is_none());
    assert_eq!(jmap(AMY, "CalendarEvent/get", json!({"ids": null})).await["type"], "accountNotFound");
}

async fn delegates_manage(s: &Srv, on: bool) {
    let mut st = (*s.state.settings()).clone();
    st.dav.delegates_manage_calendars = on;
    s.state.save_settings(st).await.unwrap();
}

fn acl(who: &[(&str, &str)]) -> String {
    let aces: String = who.iter().map(|(u, p)| format!("<d:ace><d:principal><d:href>{}</d:href></d:principal><d:grant><d:privilege><d:{p}/></d:privilege><d:privilege><d:read/></d:privilege></d:grant></d:ace>", principal(u))).collect();
    format!("<d:acl xmlns:d=\"DAV:\">{aces}</d:acl>")
}

fn invite(who: &str, access: &str) -> String {
    format!("<d:share-resource xmlns:d=\"DAV:\"><d:sharee><d:href>mailto:{who}</d:href><d:share-access><d:{access}/></d:share-access></d:sharee></d:share-resource>")
}

const SHARING: (&str, &str) = ("content-type", "application/davsharing+xml");

/// `dav.delegates_manage_calendars`: those who may write make, share and
/// delete the owner's calendars, and nothing more.
#[tokio::test]
async fn delegates_can_be_let_manage_calendars() {
    let s = office().await;
    let (read, write) = (format!("{}calendar-proxy-read/", principal(BOB)), format!("{}calendar-proxy-write/", principal(BOB)));
    let (work, team) = (cal(BOB, "work"), cal(BOB, "team"));
    let status = async |user: &str, method: &str, path: &str, headers: &[(&str, &str)], body: &str| s.req(user, method, path, headers, body).await.status;
    let nothing = async |why: &str| {
        for (m, p, h, b) in [("MKCALENDAR", &team, vec![], String::new()), ("MKCOL", &team, vec![], String::new()), ("DELETE", &work, vec![], String::new()), ("ACL", &work, vec![], acl(&[(CAT, "read")])), ("POST", &work, vec![SHARING], invite(CAT, "read"))] {
            assert_eq!(status(AMY, m, p, &h, &b).await, 403, "{why}: {m}");
        }
        let b = s.propfind(AMY, &work, "0", "<d:acl/><d:invite/><d:current-user-privilege-set/>").await.body;
        assert!(!b.contains("D:ace") && !b.contains("D:share/") && !b.contains("D:sharee"), "{why}: {b}");
    };
    set_members(&s, BOB, &write, &[&principal(AMY)]).await;
    nothing("off").await;
    delegates_manage(&s, true).await;
    set_members(&s, BOB, &write, &[]).await;
    set_members(&s, BOB, &read, &[&principal(AMY)]).await;
    nothing("may only read").await;
    set_members(&s, BOB, &read, &[]).await;
    assert_eq!(status(BOB, "ACL", &work, &[], &acl(&[(AMY, "write")])).await, 200);
    // Shared with, not a delegate: she can only leave it.
    for (m, p, b) in [("MKCALENDAR", &team, String::new()), ("ACL", &work, acl(&[(CAT, "read")]))] {
        assert_eq!(status(AMY, m, p, &[], &b).await, 403, "{m}");
    }
    assert_eq!(status(AMY, "DELETE", &work, &[], "").await, 204);
    assert_eq!(status(BOB, "PROPFIND", &work, &[("depth", "0")], "").await, 207);
    set_members(&s, BOB, &write, &[&principal(AMY)]).await;

    // Makes one, which is Bob's.
    let mk = "<c:mkcalendar xmlns:d=\"DAV:\" xmlns:c=\"urn:ietf:params:xml:ns:caldav\"><d:set><d:prop><d:displayname>Team</d:displayname></d:prop></d:set></c:mkcalendar>";
    assert_eq!(status(AMY, "MKCALENDAR", &team, &[], mk).await, 201);
    assert_eq!(status(AMY, "MKCALENDAR", &team, &[], mk).await, 403, "it's there");
    assert!(s.propfind(BOB, &team, "0", "<d:displayname/><d:owner/>").await.body.contains(">Team<"));
    assert!(!s.propfind(CAT, &principal(CAT), "0", "<c:calendar-home-set/>").await.body.contains(BOB));

    // Shares it: sees with whom, and never with herself.
    assert_eq!(status(AMY, "ACL", &team, &[], &acl(&[(CAT, "write")])).await, 200);
    assert_eq!(status(CAT, "PROPFIND", &team, &[("depth", "0")], "").await, 207);
    let b = s.propfind(AMY, &team, "0", "<d:acl/><d:invite/><d:current-user-privilege-set/>").await.body;
    assert!(b.contains("D:ace") && b.contains("invite-accepted") && b.contains("<D:share/>") && b.contains(&principal(CAT)), "{b}");
    assert!(s.propfind(AMY, &format!("/dav/calendars/{BOB}/"), "0", "<d:current-user-privilege-set/>").await.body.contains("<D:unbind/>"));
    let told = s.jmap(CAT, "ShareNotification/get", json!({"ids": null})).await;
    assert_eq!(told["list"][0]["changedBy"]["email"], AMY, "{told}");
    for body in [acl(&[(AMY, "read")]), acl(&[(CAT, "write"), (AMY, "write")])] {
        let r = s.req(AMY, "ACL", &team, &[], &body).await;
        assert!(r.status == 403 && r.body.contains("allowed-principal"), "{}", r.body);
    }
    assert_eq!(status(AMY, "POST", &team, &[SHARING], &invite(AMY, "read-write")).await, 403);
    assert_eq!(status(AMY, "POST", &team, &[SHARING], &invite(CAT, "no-access")).await, 204);
    assert_eq!(status(CAT, "PROPFIND", &team, &[("depth", "0")], "").await, 403);
    // An answer goes to the owner, not to the delegate who asked.
    assert_eq!(status(AMY, "POST", &team, &[SHARING], &invite(CAT, "read")).await, 204);
    let notes = |u: &str| format!("{}notifications/", principal(u));
    let at = texts(&s.propfind(CAT, &notes(CAT), "1", "<d:notificationtype/>").await.body, "href").remove(1);
    assert_eq!(status(CAT, "POST", &at, &[SHARING], "<d:invite-reply xmlns:d=\"DAV:\"><d:invite-declined/></d:invite-reply>").await, 204);
    assert!(s.propfind(BOB, &notes(BOB), "1", "<d:notificationtype/>").await.body.contains("share-reply-notification"));
    assert!(!s.propfind(AMY, &notes(AMY), "1", "<d:notificationtype/>").await.body.contains("share-reply-notification"));

    // Not the groups, contacts, files, the inbox or the home.
    assert_eq!(set_members(&s, AMY, &write, &[&principal(AMY), &principal(CAT)]).await.status, 403);
    for (m, p) in [
        ("MKCOL", format!("/dav/addressbooks/{BOB}/x/")),
        ("DELETE", format!("/dav/addressbooks/{BOB}/contacts/")),
        ("MKCOL", format!("/dav/files/{BOB}/x/")),
        ("DELETE", cal(BOB, "inbox")),
        ("ACL", cal(BOB, "inbox")),
        ("DELETE", format!("/dav/calendars/{BOB}/")),
        ("MKCALENDAR", format!("{team}inside/")),
    ] {
        assert_eq!(status(AMY, m, &p, &[], "").await, 403, "{m} {p}");
    }

    // Read-only apps of hers can't either.
    let (token, hash, prefix) = picacho_server::auth::generate_token();
    s.state.db.create_token(s.id(AMY).await, "app", &hash, &prefix, "caldav:read", None).await.unwrap();
    let r = s.http.delete(format!("http://{}{team}", s.web)).bearer_auth(&token).send().await.unwrap();
    assert_eq!(r.status(), 403);

    // Deleted as Bob would: guests are told, and so is he of each event.
    let meet = event("meet").replace("SUMMARY", "ORGANIZER:mailto:bob@example.test\r\nATTENDEE:mailto:cat@example.test\r\nSUMMARY");
    assert_eq!(s.put(BOB, &format!("{team}meet.ics"), &meet).await, 201);
    let state = s.jmap(BOB, "Calendar/get", json!({"ids": []})).await["state"].clone();
    assert_eq!(status(AMY, "DELETE", &team, &[], "").await, 204);
    assert_eq!(status(BOB, "PROPFIND", &team, &[("depth", "0")], "").await, 404);
    assert!(inbox(&s, CAT).await.iter().any(|m| m.contains("METHOD:CANCEL") && m.contains("ORGANIZER:mailto:bob@example.test")));
    let told = s.jmap(BOB, "CalendarEventNotification/get", json!({"ids": null})).await;
    let last = told["list"].as_array().unwrap().last().unwrap();
    assert_eq!((&last["type"], &last["changedBy"]["email"], &last["event"]["title"]), (&json!("destroyed"), &json!(AMY), &json!("meet")), "{told}");
    assert_eq!(s.jmap(BOB, "Calendar/changes", json!({"sinceState": state})).await["destroyed"].as_array().unwrap().len(), 1);

    // Shared with her as well, she leaves first; it stays Bob's.
    assert_eq!(status(BOB, "ACL", &work, &[], &acl(&[(AMY, "read")])).await, 200);
    assert_eq!(status(AMY, "DELETE", &work, &[], "").await, 204);
    assert_eq!(status(BOB, "PROPFIND", &work, &[("depth", "0")], "").await, 207);
    // Off again: at once.
    delegates_manage(&s, false).await;
    nothing("off again").await;
}

fn patch(set: &str, remove: &str) -> String {
    let part = |op: &str, props: &str| if props.is_empty() { String::new() } else { format!("<d:{op}><d:prop>{props}</d:prop></d:{op}>") };
    format!("<d:propertyupdate xmlns:d=\"DAV:\" xmlns:c=\"urn:ietf:params:xml:ns:caldav\" xmlns:a=\"http://apple.com/ns/ical/\" xmlns:x=\"urn:x\">{}{}</d:propertyupdate>", part("set", set), part("remove", remove))
}

/// The name, description and time zone are the calendar's; the color and
/// order each person's; alarms, busy time and the default the owner's.
#[tokio::test]
async fn delegates_change_calendar_settings() {
    let s = office().await;
    let (read, write, work) = (format!("{}calendar-proxy-read/", principal(BOB)), format!("{}calendar-proxy-write/", principal(BOB)), cal(BOB, "work"));
    let set = async |user: &str, path: &str, set: &str, remove: &str| s.req(user, "PROPPATCH", path, &[], &patch(set, remove)).await;
    let seen = async |user: &str| s.propfind(user, &work, "0", "<d:displayname/><c:calendar-description/><c:calendar-timezone-id/><a:calendar-color xmlns:a=\"http://apple.com/ns/ical/\"/><a:calendar-order xmlns:a=\"http://apple.com/ns/ical/\"/><cs:getctag/>").await.body;
    let has = |body: &str, name: &str, value: &str| texts(body, name) == [value];
    let name = "<d:displayname>Office</d:displayname>";
    assert_eq!(set(BOB, &work, "<d:displayname>Work</d:displayname><a:calendar-color>#111111</a:calendar-color><a:calendar-order>1</a:calendar-order><c:schedule-calendar-transp><c:transparent/></c:schedule-calendar-transp>", "").await.status, 207);
    assert_eq!(s.req(BOB, "ACL", &work, &[], &acl(&[(CAT, "write")])).await.status, 200);

    // Off, to read only, and shared with but not a delegate: none of it.
    set_members(&s, BOB, &write, &[&principal(AMY)]).await;
    assert_eq!(set(AMY, &work, name, "").await.status, 403, "off");
    delegates_manage(&s, true).await;
    set_members(&s, BOB, &write, &[]).await;
    set_members(&s, BOB, &read, &[&principal(AMY)]).await;
    for (who, props) in [(AMY, name), (CAT, name), (AMY, "<a:calendar-color>#222222</a:calendar-color>")] {
        let r = set(who, &work, props, "").await;
        assert!(r.status == 403 && r.body.contains("need-privileges"), "{who}: {}", r.body);
    }
    set_members(&s, BOB, &read, &[]).await;
    set_members(&s, BOB, &write, &[&principal(AMY)]).await;

    // The calendar's: Bob's apps hear of it, over CalDAV and JMAP.
    let state = s.jmap(BOB, "Calendar/get", json!({"ids": []})).await["state"].clone();
    let ctag = texts(&seen(BOB).await, "getctag");
    let r = set(AMY, &work, &format!("{name}<c:calendar-description>Rooms</c:calendar-description><c:calendar-timezone-id>Europe/Madrid</c:calendar-timezone-id><x:note>hi</x:note>"), "").await;
    assert!(r.status == 207 && r.body.contains("200 OK") && !r.body.contains("403"), "{}", r.body);
    for who in [BOB, AMY, CAT] {
        let b = seen(who).await;
        assert!(has(&b, "displayname", "Office") && has(&b, "calendar-description", "Rooms") && has(&b, "calendar-timezone-id", "Europe/Madrid"), "{who}: {b}");
    }
    assert_ne!(texts(&seen(BOB).await, "getctag"), ctag);
    let ch = s.jmap(BOB, "Calendar/changes", json!({"sinceState": state})).await;
    assert_eq!(ch["updated"].as_array().unwrap().len(), 1, "{ch}");
    assert_eq!(set(AMY, &work, "", "<c:calendar-description/>").await.status, 207);
    assert!(texts(&seen(BOB).await, "calendar-description").iter().all(String::is_empty));

    // Her own: the same as over JMAP, and nothing for Bob to fetch.
    let (bob, bob_sees) = (format!("a{}", s.id(BOB).await), seen(BOB).await);
    let jmap = async |user: &str, method: &str, mut args: Value| {
        args["accountId"] = json!(bob);
        let r = s.http.post(format!("http://{}/jmap/api", s.web)).basic_auth(user, Some(PW)).json(&json!({"using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:calendars"], "methodCalls": [[method, args, "0"]]})).send().await.unwrap();
        r.json::<Value>().await.unwrap()["methodResponses"][0][1].take()
    };
    let office = async |user: &str| jmap(user, "Calendar/get", json!({"ids": null})).await["list"].as_array().unwrap().iter().find(|c| c["name"] == "Office").unwrap().clone();
    let (his, hers) = (jmap(BOB, "Calendar/get", json!({"ids": []})).await["state"].clone(), jmap(AMY, "Calendar/get", json!({"ids": []})).await["state"].clone());
    let own = "<a:calendar-color>#222222</a:calendar-color><a:calendar-order>7</a:calendar-order>";
    let r = s.req(AMY, "PROPPATCH", &work, &[("prefer", "return=minimal")], &patch(own, "")).await;
    assert!(r.status == 200 && r.body.is_empty(), "{}", r.body);
    let b = seen(AMY).await;
    assert!(has(&b, "calendar-color", "#222222") && has(&b, "calendar-order", "7"), "{b}");
    assert_eq!(seen(BOB).await, bob_sees);
    assert!(has(&seen(CAT).await, "calendar-color", "#111111"));
    assert_eq!((office(AMY).await["color"].clone(), office(AMY).await["sortOrder"].clone(), office(BOB).await["color"].clone()), (json!("#222222"), json!(7), json!("#111111")));
    assert_eq!(jmap(BOB, "Calendar/get", json!({"ids": []})).await["state"], his);
    let ch = jmap(AMY, "Calendar/changes", json!({"sinceState": hers})).await;
    assert_eq!(ch["updated"], json!([office(AMY).await["id"]]), "{ch}");
    assert_eq!(set(AMY, &work, "", "<a:calendar-color/>").await.status, 207);
    assert!(has(&seen(AMY).await, "calendar-color", "#111111"));

    // Bob's alone, and nothing else in the request is kept.
    let alarm = "<c:default-alarm-vevent-datetime>BEGIN:VALARM\nACTION:AUDIO\nTRIGGER:-PT5M\nEND:VALARM</c:default-alarm-vevent-datetime>";
    let busy = "<c:schedule-calendar-transp><c:opaque/></c:schedule-calendar-transp>";
    for (add, remove, error) in [
        (busy, "", "need-privileges"),
        (alarm, "", "need-privileges"),
        ("", "<c:schedule-calendar-transp/>", "need-privileges"),
        ("<c:calendar-availability/>", "", "need-privileges"),
        ("<c:supported-calendar-component-set><c:comp name=\"VTODO\"/></c:supported-calendar-component-set>", "", "cannot-modify-protected-property"),
        ("<d:owner/>", "", "cannot-modify-protected-property"),
    ] {
        let r = set(AMY, &work, &format!("<d:displayname>No</d:displayname><a:calendar-color>#333333</a:calendar-color>{add}"), remove).await;
        assert!(r.status == 207 && r.body.contains("424") && r.body.contains("403") && r.body.contains(error), "{add}{remove}: {}", r.body);
    }
    let b = seen(AMY).await;
    assert!(has(&b, "displayname", "Office") && has(&b, "calendar-color", "#111111"), "{b}");
    assert!(s.propfind(BOB, &work, "0", "<c:schedule-calendar-transp/>").await.body.contains("transparent"));
    // Nor where invitations go, the home, contacts, or who the delegates are.
    let default = format!("<c:schedule-default-calendar-URL><d:href>{work}</d:href></c:schedule-default-calendar-URL>");
    for (path, props) in [(cal(BOB, "inbox"), default.as_str()), (format!("/dav/calendars/{BOB}/"), name), (format!("/dav/addressbooks/{BOB}/contacts/"), name), (write.clone(), name)] {
        assert_eq!(set(AMY, &path, props, "").await.status, 403, "{path}");
    }
    assert!(matches!(set(AMY, &cal(BOB, "nowhere"), name, "").await.status, 403 | 404));
    // Read-only apps of hers can't either.
    let (token, hash, prefix) = picacho_server::auth::generate_token();
    s.state.db.create_token(s.id(AMY).await, "app", &hash, &prefix, "caldav:read", None).await.unwrap();
    let r = s.http.request("PROPPATCH".parse().unwrap(), format!("http://{}{work}", s.web)).bearer_auth(&token).body(patch(name, "")).send().await.unwrap();
    assert_eq!(r.status(), 403);

    // A name and time zone of her own, set over JMAP: an app that sends them
    // back with something else doesn't make them everyone's.
    let id = office(AMY).await["id"].as_str().unwrap().to_string();
    let r = jmap(AMY, "Calendar/set", json!({"update": {&id: {"name": "Bob at work", "timeZone": "Asia/Tokyo"}}})).await;
    assert!(r["updated"].get(&id).is_some(), "{r}");
    let b = s.propfind(AMY, &work, "0", "<d:displayname/><c:calendar-timezone/><c:calendar-timezone-id/>").await.body;
    let zone = texts(&b, "calendar-timezone").remove(0);
    assert!(has(&b, "displayname", "Bob at work") && has(&b, "calendar-timezone-id", "Asia/Tokyo") && zone.contains("Asia/Tokyo"), "{b}");
    let echo = format!("<d:displayname>Bob at work</d:displayname><c:calendar-timezone>{zone}</c:calendar-timezone><c:calendar-timezone-id>Asia/Tokyo</c:calendar-timezone-id><c:calendar-description>New</c:calendar-description>");
    let r = set(AMY, &work, &echo, "").await;
    assert!(r.status == 207 && !r.body.contains("403"), "{}", r.body);
    for (who, name, zone) in [(BOB, "Office", "Europe/Madrid"), (CAT, "Office", "Europe/Madrid"), (AMY, "Bob at work", "Asia/Tokyo")] {
        let b = seen(who).await;
        assert!(has(&b, "displayname", name) && has(&b, "calendar-timezone-id", zone) && has(&b, "calendar-description", "New"), "{who}: {b}");
    }
    // Another name is for everyone, her too.
    assert_eq!(set(AMY, &work, "<d:displayname>HQ</d:displayname>", "").await.status, 207);
    for (who, zone) in [(BOB, "Europe/Madrid"), (CAT, "Europe/Madrid"), (AMY, "Asia/Tokyo")] {
        let b = seen(who).await;
        assert!(has(&b, "displayname", "HQ") && has(&b, "calendar-timezone-id", zone), "{who}: {b}");
    }

    // Off again: her color stays hers, and no more changes.
    assert_eq!(set(AMY, &work, own, "").await.status, 207);
    delegates_manage(&s, false).await;
    assert_eq!(set(AMY, &work, name, "").await.status, 403);
    assert!(has(&seen(AMY).await, "calendar-color", "#222222") && has(&seen(BOB).await, "calendar-color", "#111111"));
}

#[tokio::test]
async fn delegates_manage_calendars_over_jmap() {
    let s = office().await;
    let write = format!("{}calendar-proxy-write/", principal(BOB));
    set_members(&s, BOB, &write, &[&principal(AMY)]).await;
    let (bob, pa, pc) = (format!("a{}", s.id(BOB).await), format!("P{}", s.id(AMY).await), format!("P{}", s.id(CAT).await));
    let jmap = async |user: &str, method: &str, mut args: Value| {
        args["accountId"] = json!(bob);
        let using: Vec<String> = ["core", "calendars", "contacts", "tasks"].iter().map(|c| format!("urn:ietf:params:jmap:{c}")).collect();
        let r = s.http.post(format!("http://{}/jmap/api", s.web)).basic_auth(user, Some(PW)).json(&json!({"using": using, "methodCalls": [[method, args, "0"]]})).send().await.unwrap();
        r.json::<Value>().await.unwrap()["methodResponses"][0][1].take()
    };
    let all = jmap(BOB, "Calendar/get", json!({"ids": null})).await;
    let work = all["list"].as_array().unwrap().iter().find(|c| c["isDefault"] == false).unwrap()["id"].as_str().unwrap().to_string();
    let read = json!({"mayReadItems": true});
    let caps = |a: &Value| a[&bob]["accountCapabilities"]["urn:ietf:params:jmap:calendars"]["mayCreateCalendar"].clone();

    // Off: none of it.
    assert_eq!(caps(&jmap_accounts(&s, AMY).await), false);
    let r = jmap(AMY, "Calendar/set", json!({"create": {"n": {"name": "New"}}, "update": {&work: {"shareWith": {&pc: read}}}, "destroy": [work]})).await;
    assert_eq!((&r["notCreated"]["n"]["type"], &r["notUpdated"][&work]["type"], &r["notDestroyed"][&work]["type"]), (&json!("forbidden"), &json!("forbidden"), &json!("forbidden")), "{r}");

    delegates_manage(&s, true).await;
    assert_eq!(caps(&jmap_accounts(&s, AMY).await), true);
    let r = jmap(AMY, "Calendar/set", json!({"create": {"n": {"name": "New", "color": "#123456", "isSubscribed": false, "shareWith": {&pc: read}}, "me": {"name": "Me", "shareWith": {&pa: read}}}})).await;
    let made = &r["created"]["n"];
    let new = made["id"].as_str().unwrap_or_else(|| panic!("{r}")).to_string();
    assert!(made["myRights"]["mayDelete"] == true && made["shareWith"][&pc]["mayReadItems"] == true && made["isDefault"] == false, "{r}");
    assert_eq!(r["notCreated"]["me"]["type"], "forbidden", "{r}");
    // Bob's too, by its name and color; how Amy sees it is hers.
    let seen = jmap(BOB, "Calendar/get", json!({"ids": [new]})).await["list"][0].take();
    assert_eq!((&seen["name"], &seen["color"], &seen["isSubscribed"]), (&json!("New"), &json!("#123456"), &json!(true)), "{seen}");
    assert_eq!(jmap(BOB, "Calendar/get", json!({"ids": null})).await["list"].as_array().unwrap().len(), 3, "the refused one is gone");
    let hers = jmap(AMY, "Calendar/get", json!({"ids": [new]})).await["list"][0].take();
    assert!(hers["isSubscribed"] == false && hers["myRights"]["mayShare"] == true && hers["shareWith"].get(&pc).is_some(), "{hers}");
    assert!(jmap_accounts(&s, CAT).await.get(&bob).is_some());

    // Shares by pointer, with her own view in the same patch; not with herself.
    let r = jmap(AMY, "Calendar/set", json!({"update": {&new: {format!("shareWith/{pc}/mayWriteAll"): true, "color": "#000000"}}})).await;
    assert!(r["updated"].get(&new).is_some(), "{r}");
    let seen = jmap(BOB, "Calendar/get", json!({"ids": [new]})).await["list"][0].take();
    assert!(seen["shareWith"][&pc]["mayWriteAll"] == true && seen["color"] == "#123456", "{seen}");
    for (patch, why) in [(json!({format!("shareWith/{pa}"): read}), "herself"), (json!({"shareWith": {&pa: read, &pc: read}}), "herself in a list"), (json!({"name": "Mine", "shareWith": {&pa: read}}), "with a name")] {
        let r = jmap(AMY, "Calendar/set", json!({"update": {&new: patch}})).await;
        assert_eq!(r["notUpdated"][&new]["type"], "forbidden", "{why}: {r}");
    }
    assert!(jmap(BOB, "Calendar/get", json!({"ids": [new]})).await["list"][0]["shareWith"].get(&pc).is_some());
    // The description is the calendar's; the rest is her own.
    let state = jmap(BOB, "Calendar/get", json!({"ids": []})).await["state"].clone();
    let r = jmap(AMY, "Calendar/set", json!({"update": {&new: {"description": "Rooms", "color": "#222222"}}})).await;
    assert!(r["updated"].get(&new).is_some(), "{r}");
    let seen = jmap(BOB, "Calendar/get", json!({"ids": [new]})).await["list"][0].take();
    assert_eq!((&seen["description"], &seen["color"]), (&json!("Rooms"), &json!("#123456")), "{seen}");
    assert_eq!(jmap(BOB, "Calendar/changes", json!({"sinceState": state})).await["updated"], json!([new]));
    let r = jmap(AMY, "Calendar/set", json!({"update": {&new: {"name": "Mine", "timeZone": "Europe/Madrid", "includeInAvailability": "all", "defaultAlertsWithTime": {"a": alert("-PT5M")}}}})).await;
    assert!(r["updated"].get(&new).is_some(), "{r}");
    assert_eq!(jmap(BOB, "Calendar/get", json!({"ids": [new]})).await["list"][0], seen);
    // Made with alerts and busy time: hers, and Bob's are the defaults.
    let r = jmap(AMY, "Calendar/set", json!({"create": {"a": {"name": "Alerts", "timeZone": "Asia/Tokyo", "includeInAvailability": "attending", "defaultAlertsWithTime": {"a": alert("-PT5M")}}}})).await;
    let made = r["created"]["a"]["id"].as_str().unwrap_or_else(|| panic!("{r}")).to_string();
    let of = async |user: &str| {
        let c = jmap(user, "Calendar/get", json!({"ids": [made]})).await["list"][0].take();
        (c["name"].clone(), c["timeZone"].clone(), c["includeInAvailability"].clone(), c["defaultAlertsWithTime"]["a"]["trigger"]["offset"].clone())
    };
    assert_eq!(of(AMY).await, (json!("Alerts"), json!("Asia/Tokyo"), json!("attending"), json!("-PT5M")));
    assert_eq!(of(BOB).await, (json!("Alerts"), json!("Asia/Tokyo"), json!("all"), Value::Null));
    assert_eq!(jmap(AMY, "Calendar/set", json!({"destroy": [made]})).await["destroyed"], json!([made]));
    for (patch, why) in [(json!({"description": "No", format!("shareWith/{pa}"): read}), "forbidden"), (json!({"description": 1}), "invalidProperties"), (json!({"description": "x".repeat(20_000)}), "invalidProperties")] {
        let r = jmap(AMY, "Calendar/set", json!({"update": {&new: patch}})).await;
        assert_eq!(r["notUpdated"][&new]["type"], why, "{r}");
    }
    let r = jmap(CAT, "Calendar/set", json!({"update": {&new: {"description": "No"}}})).await;
    assert_eq!(r["notUpdated"][&new]["type"], "forbidden", "{r}");
    assert_eq!(jmap(BOB, "Calendar/get", json!({"ids": [new]})).await["list"][0]["description"], "Rooms");
    // Contacts aren't calendars, and Cat isn't a delegate.
    let r = jmap(AMY, "AddressBook/set", json!({"create": {"n": {"name": "New"}}})).await;
    assert_eq!(r["notCreated"]["n"]["type"], "forbidden", "{r}");
    let r = jmap(CAT, "Calendar/set", json!({"destroy": [new]})).await;
    assert_eq!(r["notDestroyed"][&new]["type"], "forbidden", "{r}");

    // Destroyed by the owner's rules: not with events in it, unless asked.
    let r = jmap(AMY, "CalendarEvent/set", json!({"create": {"e": {"@type": "Event", "uid": "u", "title": "Plan", "start": "2026-12-28T09:00:00", "timeZone": "Etc/UTC", "duration": "PT1H", "calendarIds": {&new: true}}}})).await;
    assert!(r["created"]["e"]["id"].is_string(), "{r}");
    let r = jmap(AMY, "Calendar/set", json!({"destroy": [new]})).await;
    assert_eq!(r["notDestroyed"][&new]["type"], "calendarHasEvent", "{r}");
    let r = jmap(AMY, "Calendar/set", json!({"destroy": [new], "onDestroyRemoveEvents": true})).await;
    assert_eq!(r["destroyed"], json!([new]), "{r}");
    let told = jmap(BOB, "CalendarEventNotification/get", json!({"ids": null})).await;
    let last = told["list"].as_array().unwrap().last().unwrap();
    assert_eq!((&last["type"], &last["changedBy"]["email"]), (&json!("destroyed"), &json!(AMY)), "{told}");

    // With no calendar left, she can still make one; the default follows.
    let left: Vec<Value> = jmap(AMY, "Calendar/get", json!({"ids": null})).await["list"].as_array().unwrap().iter().map(|c| c["id"].clone()).collect();
    let r = jmap(AMY, "Calendar/set", json!({"destroy": left, "onDestroyRemoveEvents": true})).await;
    assert_eq!(r["destroyed"].as_array().unwrap().len(), 2, "{r}");
    assert_eq!(caps(&jmap_accounts(&s, AMY).await), true);
    let r = jmap(AMY, "TaskList/set", json!({"create": {"t": {"name": "To do"}}})).await;
    assert_eq!((&r["created"]["t"]["myRights"]["mayDelete"], &r["created"]["t"]["myRights"]["mayAdmin"]), (&json!(true), &json!(true)), "{r}");

    // Bob's account becomes zero-access: she's out, whatever the setting.
    sqlx::query("INSERT INTO za_accounts (account_id, version, public_key, mode, updated) VALUES ($1, 1, $2, 'private', 0)").bind(s.id(BOB).await).bind(picacho_server::za::b64(&[7u8; 32])).execute(&s.state.db.pool).await.unwrap();
    assert!(jmap_accounts(&s, AMY).await.get(&bob).is_none());
    assert_eq!(s.req(AMY, "MKCALENDAR", &cal(BOB, "more"), &[], "").await.status, 403);
}

fn alert(offset: &str) -> Value {
    json!({"@type": "Alert", "trigger": {"@type": "OffsetTrigger", "offset": offset, "relativeTo": "start"}, "action": "display"})
}

/// One JMAP call in Bob's account, by anyone.
async fn at_bobs(s: &Srv, user: &str, method: &str, mut args: Value) -> Value {
    args["accountId"] = json!(format!("a{}", s.id(BOB).await));
    let using: Vec<String> = ["core", "calendars", "contacts", "tasks"].iter().map(|c| format!("urn:ietf:params:jmap:{c}")).collect();
    let r = s.http.post(format!("http://{}/jmap/api", s.web)).basic_auth(user, Some(PW)).json(&json!({"using": using, "methodCalls": [[method, args, "0"]]})).send().await.unwrap();
    r.json::<Value>().await.unwrap()["methodResponses"][0][1].take()
}

/// Bob's calendar "work", which Amy may read and Cat write, and its JMAP id.
async fn shared_work() -> (Srv, String) {
    let s = office().await;
    assert_eq!(s.req(BOB, "ACL", &cal(BOB, "work"), &[], &acl(&[(AMY, "read"), (CAT, "write")])).await.status, 200);
    let id = at_bobs(&s, AMY, "Calendar/get", json!({"ids": null})).await["list"][0]["id"].as_str().unwrap().to_string();
    (s, id)
}

/// draft-ietf-jmap-calendars 4.3: the name, time zone, alerts and whether
/// it counts as busy are each person's own.
#[tokio::test]
async fn people_set_up_shared_calendars_for_themselves() {
    let (s, id) = shared_work().await;
    let s = &s;
    let work = cal(BOB, "work");
    let set = |user: &'static str, patch: Value| {
        let id = id.clone();
        async move { at_bobs(s, user, "Calendar/set", json!({"update": {id: patch}})).await }
    };
    let get = |user: &'static str| {
        let id = id.clone();
        async move { at_bobs(s, user, "Calendar/get", json!({"ids": [id]})).await["list"][0].take() }
    };
    let dav = async |user: &str| s.propfind(user, &work, "0", "<d:displayname/><c:calendar-timezone-id/><c:default-alarm-vevent-datetime/><c:schedule-calendar-transp/><a:calendar-color xmlns:a=\"http://apple.com/ns/ical/\"/><cs:getctag/>").await.body;
    let states = async |user: &str| at_bobs(s, user, "Calendar/get", json!({"ids": []})).await["state"].clone();
    let r = set(BOB, json!({"name": "Work", "color": "#111111", "timeZone": "Europe/Berlin", "defaultAlertsWithTime": {"his": alert("-PT15M")}})).await;
    assert!(r["updated"].get(&id).is_some(), "{r}");

    // At first Bob's name and zone, but not his alerts or busy time.
    for user in [AMY, CAT] {
        let c = get(user).await;
        assert_eq!((&c["name"], &c["timeZone"], &c["includeInAvailability"], &c["defaultAlertsWithTime"]), (&json!("Work"), &json!("Europe/Berlin"), &json!("none"), &Value::Null), "{c}");
    }

    // Amy may only read, and sets it all: nobody else sees or hears of it.
    let (bob, cat, bob_dav, cat_dav) = (get(BOB).await, get(CAT).await, dav(BOB).await, dav(CAT).await);
    let (his, hers) = (states(BOB).await, states(AMY).await);
    let r = set(AMY, json!({"name": " Bob at work ", "color": "#222222", "timeZone": "America/New_York", "includeInAvailability": "attending", "defaultAlertsWithTime": {"hers": alert("-PT5M")}, "defaultAlertsWithoutTime": {}})).await;
    assert_eq!(r["updated"][&id], Value::Null, "{r}");
    let c = get(AMY).await;
    assert_eq!((&c["name"], &c["color"], &c["timeZone"], &c["includeInAvailability"], &c["defaultAlertsWithoutTime"]), (&json!("Bob at work"), &json!("#222222"), &json!("America/New_York"), &json!("attending"), &json!({})), "{c}");
    assert!(c["defaultAlertsWithTime"]["hers"]["trigger"]["offset"] == "-PT5M" && c["defaultAlertsWithTime"].get("his").is_none(), "{c}");
    assert!(get(BOB).await == bob && get(CAT).await == cat && dav(BOB).await == bob_dav && dav(CAT).await == cat_dav);
    assert_eq!(states(BOB).await, his);
    assert_eq!(at_bobs(s, AMY, "Calendar/changes", json!({"sinceState": hers})).await["updated"], json!([id]));
    // The same calendar as a task list, and over CalDAV, where the alarms
    // and busy time stay Bob's.
    let lists = at_bobs(s, AMY, "TaskList/get", json!({"ids": null})).await;
    assert_eq!((&lists["list"][0]["name"], &lists["list"][0]["timeZone"], &lists["list"][0]["defaultAlertsWithTime"]), (&json!("Bob at work"), &json!("America/New_York"), &Value::Null), "{lists}");
    let b = dav(AMY).await;
    assert!(texts(&b, "displayname") == ["Bob at work"] && texts(&b, "calendar-timezone-id") == ["America/New_York"] && texts(&b, "calendar-color") == ["#222222"], "{b}");
    assert!(b.contains("-PT15M") && !b.contains("-PT5M") && b.contains("opaque"), "{b}");
    assert_eq!(texts(&b, "getctag"), texts(&bob_dav, "getctag"));
    // Told by the owner's name.
    assert_eq!(s.req(BOB, "ACL", &work, &[], &acl(&[(AMY, "write"), (CAT, "write")])).await.status, 200);
    let told = s.jmap(AMY, "ShareNotification/get", json!({"ids": null})).await;
    assert_eq!(told["list"].as_array().unwrap().last().unwrap()["name"], "Work", "{told}");

    // One alert more, by pointer, among hers.
    set(AMY, json!({"defaultAlertsWithTime/more": alert("-PT1H")})).await;
    let c = get(AMY).await;
    let mut keys: Vec<&String> = c["defaultAlertsWithTime"].as_object().unwrap().keys().collect();
    keys.sort();
    assert_eq!(keys, ["hers", "more"]);
    // Bob renames it: Cat sees that, Amy keeps hers.
    set(BOB, json!({"name": "Office", "timeZone": "Europe/Madrid"})).await;
    assert_eq!((get(CAT).await["name"].clone(), get(CAT).await["timeZone"].clone()), (json!("Office"), json!("Europe/Madrid")));
    assert_eq!((get(AMY).await["name"].clone(), get(AMY).await["timeZone"].clone()), (json!("Bob at work"), json!("America/New_York")));

    // Refused whole.
    let before = get(AMY).await;
    for (patch, why, bad) in [
        (json!({"color": "#333333", "name": ""}), "invalidProperties", "name"),
        (json!({"color": "#333333", "name": "x".repeat(300)}), "invalidProperties", "name"),
        (json!({"color": "#333333", "timeZone": "Mars/Olympus"}), "invalidProperties", "timeZone"),
        (json!({"color": "#333333", "includeInAvailability": null}), "invalidProperties", "includeInAvailability"),
        (json!({"color": "#333333", "defaultAlertsWithTime": {"a": {"trigger": 1}}}), "invalidProperties", "defaultAlertsWithTime"),
        (json!({"color": "#333333", "description": "Mine"}), "forbidden", "description"),
        (json!({"color": "#333333", "shareWith": null}), "forbidden", "shareWith"),
    ] {
        let r = set(AMY, patch).await;
        assert!(r["notUpdated"][&id]["type"] == why && r["notUpdated"][&id]["properties"] == json!([bad]), "{r}");
        assert_eq!(get(AMY).await, before);
    }
    // An address book's name is its owner's (RFC 9610).
    assert_eq!(s.req(BOB, "ACL", &format!("/dav/addressbooks/{BOB}/contacts/"), &[], &acl(&[(AMY, "write")])).await.status, 200);
    let book = at_bobs(s, AMY, "AddressBook/get", json!({"ids": null})).await["list"][0]["id"].as_str().unwrap().to_string();
    let r = at_bobs(s, AMY, "AddressBook/set", json!({"update": {&book: {"name": "Mine"}}})).await;
    assert_eq!(r["notUpdated"][&book]["type"], "forbidden", "{r}");

    // Null: Bob's again, which the answer says; no alerts, which are nobody's.
    let r = set(AMY, json!({"name": null, "timeZone": null, "color": null, "defaultAlertsWithTime": null})).await;
    assert_eq!(r["updated"][&id], json!({"name": "Office", "timeZone": "Europe/Madrid", "color": "#111111"}), "{r}");
    let c = get(AMY).await;
    assert_eq!((&c["name"], &c["timeZone"], &c["defaultAlertsWithTime"]), (&json!("Office"), &json!("Europe/Madrid"), &Value::Null));
    assert_eq!(texts(&dav(AMY).await, "displayname"), ["Office"]);
    set(BOB, json!({"name": "HQ"})).await;
    assert_eq!(get(AMY).await["name"], "HQ");
}

/// Floating times over CalDAV are read in the zone the sign-in is shown.
#[tokio::test]
async fn floating_times_follow_ones_own_zone() {
    let (s, id) = shared_work().await;
    let work = cal(BOB, "work");
    at_bobs(&s, BOB, "Calendar/set", json!({"update": {&id: {"timeZone": "Europe/Berlin"}}})).await;
    at_bobs(&s, AMY, "Calendar/set", json!({"update": {&id: {"timeZone": "America/New_York"}}})).await;
    let floating = event("float").lines().map(|l| if l.starts_with("DTSTART") { "DTSTART:20261201T090000" } else if l.starts_with("DTEND") { "DTEND:20261201T100000" } else { l }).collect::<Vec<_>>().join("\r\n") + "\r\n";
    assert_eq!(s.put(BOB, &format!("{work}float.ics"), &floating).await, 201);
    for (who, at) in [(BOB, "08"), (CAT, "08"), (AMY, "14")] {
        let hour = |h: &str| format!("start=\"20261201T{h}0000Z\" end=\"20261201T{h}5900Z\"");
        for h in ["08", "14"] {
            let q = format!("<c:calendar-query xmlns:d=\"DAV:\" xmlns:c=\"urn:ietf:params:xml:ns:caldav\"><d:prop><d:getetag/></d:prop><c:filter><c:comp-filter name=\"VCALENDAR\"><c:comp-filter name=\"VEVENT\"><c:time-range {}/></c:comp-filter></c:comp-filter></c:filter></c:calendar-query>", hour(h));
            assert_eq!(s.req(who, "REPORT", &work, &[("depth", "1")], &q).await.body.contains("float.ics"), h == at, "{who} {h}");
            let fb = format!("<c:free-busy-query xmlns:c=\"urn:ietf:params:xml:ns:caldav\"><c:time-range {}/></c:free-busy-query>", hour(h));
            assert_eq!(s.req(who, "REPORT", &work, &[("depth", "1")], &fb).await.body.contains("FREEBUSY:"), h == at, "{who} {h}");
        }
    }
}

/// draft-ietf-jmap-calendars 2.2: a calendar shared with Amy is her busy
/// time only if she says so, and only to those who may know it.
#[tokio::test]
async fn shared_calendars_count_as_ones_own_busy_time_by_choice() {
    let (s, id) = shared_work().await;
    let s = &s;
    let work = cal(BOB, "work");
    let at = |uid: &str, hour: u32, lines: &str| format!("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VEVENT\r\nUID:{uid}\r\nDTSTAMP:20261101T000000Z\r\nDTSTART:20261201T{hour:02}0000Z\r\nDTEND:20261201T{hour:02}3000Z\r\nSUMMARY:{uid}\r\n{lines}END:VEVENT\r\nEND:VCALENDAR\r\n");
    // Bob's copies: no invitations are sent for these.
    let guest = |stat: &str| format!("ORGANIZER:mailto:boss@elsewhere.test\r\nATTENDEE;PARTSTAT={stat}:mailto:amy@example.test\r\n");
    for (uid, hour, lines) in [("plain", 8, String::new()), ("going", 9, guest("ACCEPTED")), ("not", 10, guest("DECLINED")), ("secret", 11, "CLASS:CONFIDENTIAL\r\n".into())] {
        assert_eq!(s.put(BOB, &format!("{work}{uid}.ics"), &at(uid, hour, &lines)).await, 201, "{uid}");
    }
    let amy = format!("P{}", s.id(AMY).await);
    // The hours Amy is busy, as `who` is told over JMAP and by the outbox.
    let busy = |who: &'static str| {
        let amy = amy.clone();
        async move {
            let r = s.jmap(who, "Principal/getAvailability", json!({"id": amy, "utcStart": "2026-12-01T00:00:00Z", "utcEnd": "2026-12-02T00:00:00Z"})).await;
            let ask = format!("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nMETHOD:REQUEST\r\nBEGIN:VFREEBUSY\r\nUID:f\r\nDTSTAMP:20261122T000000Z\r\nDTSTART:20261201T000000Z\r\nDTEND:20261202T000000Z\r\nORGANIZER:mailto:{who}\r\nATTENDEE:mailto:{AMY}\r\nEND:VFREEBUSY\r\nEND:VCALENDAR\r\n");
            let outbox = s.req(who, "POST", &cal(who, "outbox"), &[("content-type", "text/calendar; charset=utf-8")], &ask).await.body.replace("\r\n ", "");
            let Some(list) = r["list"].as_array() else {
                assert!(r["type"] == "forbidden" && outbox.contains("3.7;"), "{r} {outbox}");
                return None;
            };
            let hours: Vec<u32> = list.iter().map(|p| p["utcStart"].as_str().unwrap()[11..13].parse().unwrap()).collect();
            let told: Vec<u32> = outbox.lines().filter(|l| l.starts_with("FREEBUSY")).map(|l| l.split('T').nth(1).unwrap()[..2].parse().unwrap()).collect();
            assert_eq!(hours, told, "{outbox}");
            Some(hours)
        }
    };
    let choose = |patch: Value| {
        let id = id.clone();
        async move {
            let r = at_bobs(s, AMY, "Calendar/set", json!({"update": {&id: patch}})).await;
            assert!(r["updated"].get(&id).is_some(), "{r}");
        }
    };
    assert_eq!(busy(AMY).await.unwrap(), [0; 0]);
    choose(json!({"includeInAvailability": "all"})).await;
    // Not what she declined, nor what only its owner may know.
    assert_eq!(busy(AMY).await.unwrap(), [8, 9]);
    choose(json!({"includeInAvailability": "attending"})).await;
    assert_eq!(busy(AMY).await.unwrap(), [9]);
    choose(json!({"isSubscribed": false})).await;
    assert_eq!(busy(AMY).await.unwrap(), [0; 0]);
    choose(json!({"isSubscribed": true, "includeInAvailability": "all"})).await;

    // Cat may ask about Amy, and has work herself; without it she isn't told.
    assert_eq!(busy(CAT).await, None);
    assert_eq!(s.put(AMY, &format!("{}own.ics", cal(AMY, "default")), &at("own", 14, "")).await, 201);
    assert_eq!(s.req(AMY, "ACL", &cal(AMY, "default"), &[], &acl(&[(CAT, "read"), (BOB, "read")])).await.status, 200);
    assert_eq!(busy(CAT).await.unwrap(), [8, 9, 14]);
    // Bob owns it, so he may know the secret one too.
    assert_eq!(busy(BOB).await.unwrap(), [8, 9, 11, 14]);
    assert_eq!(s.req(BOB, "ACL", &work, &[], &acl(&[(AMY, "read")])).await.status, 200);
    assert_eq!(busy(CAT).await.unwrap(), [14]);

    // Lookups on: what anyone can ask of Bob, and no more.
    let mut st = (*s.state.settings()).clone();
    st.dav.free_busy_lookup = true;
    s.state.save_settings(st).await.unwrap();
    assert_eq!(busy(CAT).await.unwrap(), [8, 9, 14]);
    at_bobs(s, BOB, "Calendar/set", json!({"update": {&id: {"includeInAvailability": "attending"}}})).await;
    assert_eq!(busy(CAT).await.unwrap(), [8, 14], "Bob isn't going to the other");
    at_bobs(s, BOB, "Calendar/set", json!({"update": {&id: {"includeInAvailability": "none"}}})).await;
    assert_eq!(busy(CAT).await.unwrap(), [14]);
    assert_eq!(busy(AMY).await.unwrap(), [8, 9, 14], "her own choice, not Bob's");

    // Hers no more once it isn't shared, whatever she chose.
    assert_eq!(s.req(BOB, "ACL", &work, &[], &acl(&[])).await.status, 200);
    assert_eq!(busy(AMY).await.unwrap(), [14]);
    // Nor of an owner who became zero-access.
    assert_eq!(s.req(BOB, "ACL", &work, &[], &acl(&[(AMY, "read")])).await.status, 200);
    assert_eq!(busy(AMY).await.unwrap(), [8, 9, 14]);
    sqlx::query("INSERT INTO za_accounts (account_id, version, public_key, mode, updated) VALUES ($1, 1, $2, 'private', 0)").bind(s.id(BOB).await).bind(picacho_server::za::b64(&[7u8; 32])).execute(&s.state.db.pool).await.unwrap();
    assert_eq!(busy(AMY).await.unwrap(), [14]);
}

#[tokio::test]
async fn delegation_is_between_people_and_stops_there() {
    let s = office().await;
    let group = |u: &str, w: &str| format!("{}calendar-proxy-{w}/", principal(u));
    // Not oneself, a group, a stranger, a calendar, or anything else set.
    for (href, why) in [(principal(BOB), "your own delegate"), (group(AMY, "read"), "not groups"), (principal("nobody@example.test"), "No such principal"), (cal(AMY, "default"), "No such principal"), (String::new(), "No such principal")] {
        let r = set_members(&s, BOB, &group(BOB, "write"), &[&principal(CAT), &href]).await;
        assert!(r.status == 207 && r.body.contains("403 Forbidden") && r.body.contains(why), "{href}: {}", r.body);
    }
    let many: Vec<String> = vec![principal(AMY); 101];
    assert!(set_members(&s, BOB, &group(BOB, "write"), &many.iter().map(String::as_str).collect::<Vec<_>>()).await.body.contains("Too many"));
    let mixed = format!("<d:propertyupdate xmlns:d=\"DAV:\" {CS}><d:set><d:prop><d:group-member-set><d:href>{}</d:href></d:group-member-set><d:displayname>x</d:displayname></d:prop></d:set></d:propertyupdate>", principal(CAT));
    let r = s.req(BOB, "PROPPATCH", &group(BOB, "write"), &[], &mixed).await;
    assert!(r.body.contains("424") && r.body.contains("403"), "{}", r.body);
    assert_eq!(s.req(BOB, "PROPPATCH", &group(BOB, "write"), &[], "<x").await.status, 400);
    assert_eq!(texts(&s.propfind(BOB, &group(BOB, "write"), "0", "<d:group-member-set/>").await.body, "href").len(), 1, "nothing was kept");

    // Bob lets Amy write, Amy lets Cat: Cat reaches Amy's, not Bob's.
    set_members(&s, BOB, &group(BOB, "write"), &[&principal(AMY)]).await;
    set_members(&s, AMY, &group(AMY, "write"), &[&principal(CAT)]).await;
    assert_eq!(s.put(CAT, &format!("{}c.ics", cal(AMY, "default")), &event("c")).await, 201);
    assert_eq!(s.get(CAT, &format!("{}e1.ics", cal(BOB, "default"))).await.status, 403);
    assert_eq!(s.propfind(CAT, &format!("/dav/calendars/{BOB}/"), "1", "<d:resourcetype/>").await.status, 403);
    // Nor does it go back: Bob isn't Amy's.
    assert_eq!(s.get(BOB, &format!("{}c.ics", cal(AMY, "default"))).await.status, 403);

    // In both groups, writing counts; one grant doesn't take from the other.
    set_members(&s, BOB, &group(BOB, "read"), &[&principal(AMY)]).await;
    assert_eq!(s.put(AMY, &format!("{}a.ics", cal(BOB, "default")), &event("a")).await, 201);
    set_members(&s, BOB, &group(BOB, "write"), &[]).await;
    assert_eq!(s.put(AMY, &format!("{}b.ics", cal(BOB, "default")), &event("b")).await, 403);
    assert_eq!(s.get(AMY, &format!("{}a.ics", cal(BOB, "default"))).await.status, 200);

    // Meetings a delegate makes are the owner's.
    set_members(&s, BOB, &group(BOB, "write"), &[&principal(AMY)]).await;
    let meet = event("meet").replace("SUMMARY", "ORGANIZER:mailto:bob@example.test\r\nATTENDEE:mailto:cat@example.test\r\nSUMMARY");
    assert_eq!(s.put(AMY, &format!("{}meet.ics", cal(BOB, "default")), &meet).await, 201);
    let got = inbox(&s, CAT).await;
    assert!(got.len() == 1 && got[0].contains("METHOD:REQUEST") && got[0].contains("ORGANIZER:mailto:bob@example.test"), "{got:?}");

    // With sharing off there are no delegates.
    let mut st = (*s.state.settings()).clone();
    st.dav.sharing = false;
    s.state.save_settings(st.clone()).await.unwrap();
    assert_eq!(s.get(AMY, &format!("{}a.ics", cal(BOB, "default"))).await.status, 403);
    assert_eq!(s.propfind(BOB, &group(BOB, "write"), "0", "<d:group-member-set/>").await.status, 404);
    assert!(!s.req(BOB, "OPTIONS", "/dav/", &[], "").await.headers["dav"].to_str().unwrap().contains("calendar-proxy"));
    st.dav.sharing = true;
    s.state.save_settings(st).await.unwrap();
    assert_eq!(s.get(AMY, &format!("{}a.ics", cal(BOB, "default"))).await.status, 200);
}

#[tokio::test]
async fn zero_access_calendars_cant_be_delegated() {
    let s = office().await;
    let write = format!("{}calendar-proxy-write/", principal(BOB));
    set_members(&s, BOB, &write, &[&principal(AMY)]).await;
    let e1 = format!("{}e1.ics", cal(BOB, "default"));
    assert_eq!(s.get(AMY, &e1).await.status, 200);
    // Bob's account becomes zero-access: the delegate is out at once.
    let bob = s.id(BOB).await;
    sqlx::query("INSERT INTO za_accounts (account_id, version, public_key, mode, updated) VALUES ($1, 1, $2, 'private', 0)").bind(bob).bind(picacho_server::za::b64(&[7u8; 32])).execute(&s.state.db.pool).await.unwrap();
    assert_eq!(s.get(AMY, &e1).await.status, 403);
    assert_eq!(s.put(AMY, &e1, &event("e1")).await, 403);
    assert!(texts(&s.propfind(AMY, &principal(AMY), "0", "<cs:calendar-proxy-write-for/>").await.body, "href").iter().all(|h| !h.contains("bob")));
    assert!(jmap_accounts(&s, AMY).await.get(format!("a{bob}")).is_none());
    // And no one new is let in.
    let (token, hash, prefix) = picacho_server::auth::generate_token();
    s.state.db.create_token(bob, "app", &hash, &prefix, "dav,calendar.write", None).await.unwrap();
    let body = format!("<d:propertyupdate xmlns:d=\"DAV:\"><d:set><d:prop><d:group-member-set><d:href>{}</d:href></d:group-member-set></d:prop></d:set></d:propertyupdate>", principal(CAT));
    let r = s.http.request("PROPPATCH".parse().unwrap(), format!("http://{}{write}", s.web)).bearer_auth(&token).body(body).send().await.unwrap();
    let (status, text) = (r.status().as_u16(), r.text().await.unwrap());
    assert!(status == 207 && text.contains("Zero-access calendars can") && text.contains("be delegated") && text.contains("403 Forbidden"), "{status} {text}");
}

/// CalendarPreferences is the isDefault of calendars and identities, seen
/// from the other side: over JMAP and CalDAV, whichever way it's set.
#[tokio::test]
async fn calendar_preferences_are_the_defaults() {
    let s = with_aliases().await;
    let made = s.jmap(BOB, "Calendar/set", json!({"create": {"w": {"name": "Work"}}})).await;
    let work = made["created"]["w"]["id"].as_str().unwrap_or_else(|| panic!("{made}")).to_string();
    // What each view says: (calendar, identity), then the states.
    let views = || async {
        let p = s.jmap(BOB, "CalendarPreferences/get", json!({"ids": ["singleton"]})).await;
        let c = s.jmap(BOB, "Calendar/get", json!({"ids": null})).await;
        let i = s.jmap(BOB, "ParticipantIdentity/get", json!({"ids": null})).await;
        let marked = |v: &Value| v["list"].as_array().unwrap().iter().filter(|x| x["isDefault"] == true).map(|x| x["id"].clone()).collect::<Vec<_>>();
        assert_eq!(marked(&c), [p["list"][0]["defaultCalendarId"].clone()], "{p} {c}");
        assert_eq!(marked(&i), [p["list"][0]["defaultParticipantIdentityId"].clone()], "{p} {i}");
        assert!(p["state"] == c["state"] && p["state"] == i["state"], "{p} {c} {i}");
        (marked(&c).remove(0).as_str().unwrap().to_string(), marked(&i).remove(0).as_str().unwrap().to_string(), p["state"].clone())
    };
    let set = |patch: Value| s.jmap(BOB, "CalendarPreferences/set", json!({"update": {"singleton": patch}}));
    let (own, main, state) = views().await;
    assert_ne!(own, work);
    let r = s.jmap(BOB, "ParticipantIdentity/get", json!({"ids": null})).await;
    let boss = r["list"][2]["id"].as_str().unwrap().to_string();

    // As the app sends it.
    let r = set(json!({"defaultCalendarId": work, "defaultParticipantIdentityId": boss})).await;
    assert_eq!((&r["updated"], &r["oldState"]), (&json!({"singleton": null}), &state), "{r}");
    let (c, i, now) = views().await;
    assert_eq!((&c, &i, &now), (&work, &boss, &r["newState"]));
    assert_ne!(now, state);
    let ch = s.jmap(BOB, "CalendarPreferences/changes", json!({"sinceState": state})).await;
    assert!(ch["updated"] == json!(["singleton"]) && ch["newState"] == now && ch["hasMoreChanges"] == false, "{ch}");
    let ch = s.jmap(BOB, "CalendarPreferences/changes", json!({"sinceState": now})).await;
    assert_eq!(ch["updated"], json!([]), "{ch}");
    let ch = s.jmap(BOB, "CalendarPreferences/changes", json!({"sinceState": "x"})).await;
    assert_eq!(ch["type"], "cannotCalculateChanges", "{ch}");
    let ch = s.jmap(BOB, "Calendar/changes", json!({"sinceState": state})).await;
    let mut both: Vec<&str> = ch["updated"].as_array().unwrap().iter().map(|v| v.as_str().unwrap()).collect();
    both.sort_unstable();
    let mut want = [own.as_str(), work.as_str()];
    want.sort_unstable();
    assert_eq!(both, want, "{ch}");
    let inbox = s.propfind(BOB, &cal(BOB, "inbox"), "0", "<c:schedule-default-calendar-URL/>").await.body;
    assert!(!inbox.contains("/default/</"), "CalDAV has it too: {inbox}");

    // Set the older ways, and over CalDAV.
    s.jmap(BOB, "Calendar/set", json!({"onSuccessSetIsDefault": own})).await;
    s.jmap(BOB, "ParticipantIdentity/set", json!({"onSuccessSetIsDefault": main})).await;
    let (c, i, before) = views().await;
    assert_eq!((&c, &i), (&own, &main));
    let href = texts(&inbox, "href").into_iter().find(|h| !h.contains("/inbox/")).unwrap();
    let body = format!("<d:propertyupdate xmlns:d=\"DAV:\" xmlns:c=\"urn:ietf:params:xml:ns:caldav\"><d:set><d:prop><c:schedule-default-calendar-URL><d:href>{href}</d:href></c:schedule-default-calendar-URL></d:prop></d:set></d:propertyupdate>");
    assert_eq!(s.req(BOB, "PROPPATCH", &cal(BOB, "inbox"), &[("content-type", "application/xml")], &body).await.status, 207);
    let (c, _, after) = views().await;
    assert_eq!(c, work);
    assert_ne!(after, before, "JMAP clients hear of it");

    // Refused as a whole, naming what's wrong.
    for (patch, bad) in [
        (json!({"defaultCalendarId": "c999999", "defaultParticipantIdentityId": boss}), json!(["defaultCalendarId"])),
        (json!({"defaultCalendarId": own, "defaultParticipantIdentityId": "pi999"}), json!(["defaultParticipantIdentityId"])),
        (json!({"defaultCalendarId": 7}), json!(["defaultCalendarId"])),
        (json!({"defaultCalendarId": boss}), json!(["defaultCalendarId"])),
        (json!({"defaultTaskListId": "x", "defaultCalendarId": own}), json!(["defaultTaskListId"])),
        (json!({"id": "other"}), json!(["id"])),
    ] {
        let r = set(patch.clone()).await;
        assert_eq!((&r["notUpdated"]["singleton"]["type"], &r["notUpdated"]["singleton"]["properties"]), (&json!("invalidProperties"), &bad), "{patch}: {r}");
        assert_eq!(views().await, (work.clone(), main.clone(), after.clone()), "{patch}");
    }
    let r = s.jmap(BOB, "CalendarPreferences/set", json!({"create": {"n": {}}, "update": {"other": {}}, "destroy": ["singleton", "other"]})).await;
    assert_eq!((&r["notCreated"]["n"]["type"], &r["notUpdated"]["other"]["type"]), (&json!("singleton"), &json!("notFound")), "{r}");
    assert_eq!((&r["notDestroyed"]["singleton"]["type"], &r["notDestroyed"]["other"]["type"]), (&json!("singleton"), &json!("notFound")), "{r}");
    assert_eq!(s.jmap(BOB, "CalendarPreferences/set", json!({"ifInState": state, "update": {}})).await["type"], "stateMismatch");
    let r = s.jmap(BOB, "CalendarPreferences/get", json!({"ids": ["x", "singleton", "singleton"], "properties": ["defaultCalendarId"]})).await;
    assert_eq!((&r["list"], &r["notFound"]), (&json!([{"id": "singleton", "defaultCalendarId": work}]), &json!(["x"])));

    // Null leaves it to the server, which says what it takes.
    set(json!({"defaultParticipantIdentityId": boss})).await;
    let r = set(json!({"defaultCalendarId": null, "defaultParticipantIdentityId": null})).await;
    assert_eq!(r["updated"]["singleton"], json!({"defaultCalendarId": own, "defaultParticipantIdentityId": main}), "{r}");
    views().await;
    // The default destroyed: another one is.
    set(json!({"defaultCalendarId": work})).await;
    s.jmap(BOB, "Calendar/set", json!({"destroy": [work]})).await;
    assert_eq!(views().await.0, own);

    // In an account shared with one, nothing is one's default.
    let (bob, amy) = (s.id(BOB).await, s.id(AMY).await);
    s.jmap(BOB, "Calendar/set", json!({"update": {&own: {"shareWith": {format!("P{amy}"): {"mayReadItems": true, "mayWriteAll": true}}}}})).await;
    let s = &s;
    let post = |using: Value, calls: Value| async move { s.http.post(format!("http://{}/jmap/api", s.web)).basic_auth(AMY, Some(PW)).json(&json!({"using": using, "methodCalls": calls})).send().await.unwrap().json::<Value>().await.unwrap()["methodResponses"].take() };
    let shared = format!("a{bob}");
    let r = post(json!(["urn:ietf:params:jmap:calendars:preferences"]), json!([
        ["CalendarPreferences/get", {"accountId": shared, "ids": null}, "0"],
        ["CalendarPreferences/set", {"accountId": shared, "update": {"singleton": {"defaultCalendarId": own}}}, "1"],
        ["CalendarPreferences/set", {"accountId": shared, "update": {"singleton": {"defaultCalendarId": null}}}, "2"],
        ["CalendarPreferences/get", {"accountId": format!("a{}", s.id(CAT).await)}, "3"],
        ["Calendar/get", {"accountId": shared}, "4"],
    ])).await;
    assert_eq!(r[0][1]["list"], json!([{"id": "singleton", "defaultCalendarId": null, "defaultParticipantIdentityId": null}]), "{r}");
    assert_eq!((&r[1][1]["notUpdated"]["singleton"]["type"], &r[2][1]["updated"]), (&json!("forbidden"), &json!({"singleton": null})), "{r}");
    assert_eq!((&r[3][1]["type"], &r[4][1]["type"]), (&json!("accountNotFound"), &json!("unknownMethod")), "{r}");
    let r = post(json!(["urn:ietf:params:jmap:core"]), json!([["CalendarPreferences/get", {"accountId": format!("a{amy}")}, "0"]])).await;
    assert_eq!(r[0][1]["type"], "unknownMethod", "RFC 8620 3.3: only what `using` names");
    assert_eq!(views().await.0, own);
}
