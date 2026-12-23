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
