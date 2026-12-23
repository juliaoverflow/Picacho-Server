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
        let using: Vec<String> = ["core", "calendars", "principals"].iter().map(|c| format!("urn:ietf:params:jmap:{c}")).collect();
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
