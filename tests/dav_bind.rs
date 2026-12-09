//! WebDAV bindings (RFC 5842) as the Picacho app uses them to show one
//! event in several calendars ("Also in"): BIND, UNBIND, REBIND,
//! DAV:resource-id and DAV:parent-set, and how bindings share content,
//! locks, sync changes, storage, scheduling, export/import and
//! concurrent writes.
use picacho_server::config::Config;
use picacho_server::state::{AppState, State};
use std::net::SocketAddr;

const PW: &str = "Correct-Horse-9";
const BOB: &str = "bob@example.test";
const AMY: &str = "amy@example.test";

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
    // PostgreSQL instead of SQLite, each in a database of its own (the
    // concurrent tests below then check its row locking).
    if let Ok(admin) = std::env::var("PICACHO_TEST_POSTGRES") {
        use sqlx::Connection;
        let admin = admin.trim_end_matches('/');
        let name = format!("picacho_test_{}", uuid::Uuid::new_v4().simple());
        let mut conn = sqlx::PgConnection::connect(&format!("{admin}/postgres")).await.unwrap();
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}"))).execute(&mut conn).await.unwrap();
        cfg.storage.database.kind = picacho_server::config::DatabaseKind::Postgres;
        cfg.storage.database.url = Some(format!("{admin}/{name}"));
        cfg.storage.database.max_connections = 8;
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

struct Answer {
    status: u16,
    headers: reqwest::header::HeaderMap,
    body: String,
}

async fn req(s: &Srv, user: &str, method: &str, path: &str, headers: &[(&str, &str)], body: &str) -> Answer {
    let mut r = reqwest::Client::new().request(method.parse().unwrap(), format!("http://{}{path}", s.web)).basic_auth(user, Some(PW)).body(body.to_string());
    for (k, v) in headers {
        r = r.header(*k, *v);
    }
    let r = r.send().await.unwrap();
    let status = r.status().as_u16();
    let headers = r.headers().clone();
    Answer { status, headers, body: r.text().await.unwrap() }
}

fn cal(name: &str) -> String {
    format!("/dav/calendars/{BOB}/{name}/")
}

fn event(uid: &str, summary: &str) -> String {
    format!("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//t//EN\r\nBEGIN:VEVENT\r\nUID:{uid}\r\nDTSTAMP:20261101T120000Z\r\nDTSTART:20261124T090000Z\r\nDTEND:20261124T100000Z\r\nSUMMARY:{summary}\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n")
}

async fn put(s: &Srv, path: &str, body: &str) -> u16 {
    req(s, BOB, "PUT", path, &[("content-type", "text/calendar")], body).await.status
}

async fn get(s: &Srv, path: &str) -> Answer {
    req(s, BOB, "GET", path, &[], "").await
}

/// BIND `href` into `collection` as `segment` (Overwrite: F, as the app sends it).
async fn bind(s: &Srv, collection: &str, segment: &str, href: &str) -> Answer {
    let body = format!("<D:bind xmlns:D=\"DAV:\"><D:segment>{segment}</D:segment><D:href>{href}</D:href></D:bind>");
    req(s, BOB, "BIND", collection, &[("content-type", "application/xml"), ("overwrite", "F")], &body).await
}

async fn unbind(s: &Srv, collection: &str, segment: &str, headers: &[(&str, &str)]) -> Answer {
    let body = format!("<D:unbind xmlns:D=\"DAV:\"><D:segment>{segment}</D:segment></D:unbind>");
    req(s, BOB, "UNBIND", collection, headers, &body).await
}

async fn rebind(s: &Srv, collection: &str, segment: &str, href: &str, headers: &[(&str, &str)]) -> Answer {
    let body = format!("<D:rebind xmlns:D=\"DAV:\"><D:segment>{segment}</D:segment><D:href>{href}</D:href></D:rebind>");
    req(s, BOB, "REBIND", collection, headers, &body).await
}

async fn prop(s: &Srv, path: &str, name: &str) -> String {
    let body = format!("<D:propfind xmlns:D=\"DAV:\"><D:prop><D:{name}/></D:prop></D:propfind>");
    let a = req(s, BOB, "PROPFIND", path, &[("depth", "0")], &body).await;
    assert_eq!(a.status, 207, "{}", a.body);
    a.body
}

/// DAV:resource-id's href.
async fn resource_id(s: &Srv, path: &str) -> String {
    let b = prop(s, path, "resource-id").await;
    b.split("<D:resource-id><D:href>").nth(1).unwrap_or_else(|| panic!("no resource-id: {b}")).split('<').next().unwrap().to_string()
}

async fn sync_token(s: &Srv, path: &str) -> String {
    let b = prop(s, path, "sync-token").await;
    b.split("<D:sync-token>").nth(1).unwrap().split('<').next().unwrap().to_string()
}

async fn used_bytes(s: &Srv) -> i64 {
    s.state.db.dav_principal(BOB).await.unwrap().unwrap().used_bytes
}

async fn lock(s: &Srv, path: &str) -> String {
    let body = "<D:lockinfo xmlns:D=\"DAV:\"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype><D:owner>picacho</D:owner></D:lockinfo>";
    let a = req(s, BOB, "LOCK", path, &[("depth", "0"), ("timeout", "Second-300")], body).await;
    assert_eq!(a.status, 200, "{}", a.body);
    a.headers["lock-token"].to_str().unwrap().trim_matches(|c| c == '<' || c == '>').to_string()
}

#[tokio::test]
async fn bind_shows_one_event_in_two_calendars() {
    let s = server().await;
    let opts = req(&s, BOB, "OPTIONS", &cal("default"), &[], "").await;
    assert!(opts.headers["dav"].to_str().unwrap().split(',').any(|c| c.trim() == "bind"), "bind is advertised");
    assert!(opts.headers["allow"].to_str().unwrap().contains("BIND"));
    let home = format!("{}e1.ics", cal("default"));
    let work = format!("{}e1.ics", cal("work"));
    assert_eq!(put(&s, &home, &event("e1", "Lunch")).await, 201);
    assert_eq!(req(&s, BOB, "MKCALENDAR", &cal("work"), &[], "").await.status, 201);
    let rid = resource_id(&s, &home).await;
    assert!(rid.starts_with("urn:uuid:"), "{rid}");
    let used = used_bytes(&s).await;
    let work_token = sync_token(&s, &cal("work")).await;

    // The same resource at a second address.
    let a = bind(&s, &cal("work"), "e1.ics", &format!("http://{}{home}", s.web)).await;
    assert_eq!(a.status, 201, "{}", a.body);
    let (h, w) = (get(&s, &home).await, get(&s, &work).await);
    assert_eq!(w.status, 200);
    assert_eq!(w.body, h.body);
    assert_eq!(w.headers["etag"], h.headers["etag"], "one resource, one ETag");
    assert_eq!(resource_id(&s, &work).await, rid, "the same resource-id in each binding");
    assert_eq!(used_bytes(&s).await, used, "a binding takes no space of its own");
    assert_ne!(sync_token(&s, &cal("work")).await, work_token, "the calendar's members changed");
    let parents = prop(&s, &work, "parent-set").await;
    for c in ["default", "work"] {
        assert!(parents.contains(&format!("<D:href>{}</D:href><D:segment>e1.ics</D:segment>", cal(c))), "{parents}");
    }
    // Another resource has another id; collections and principals have theirs.
    assert_eq!(put(&s, &format!("{}e2.ics", cal("default")), &event("e2", "Other")).await, 201);
    let other = resource_id(&s, &format!("{}e2.ics", cal("default"))).await;
    assert_ne!(other, rid);
    assert_ne!(resource_id(&s, &cal("work")).await, rid);
    assert!(resource_id(&s, &format!("/dav/principals/{BOB}/")).await.starts_with("urn:uuid:"));

    // A change through one binding is the other's.
    let home_token = sync_token(&s, &cal("default")).await;
    assert_eq!(put(&s, &work, &event("e1", "Brunch")).await, 204);
    let (h, w) = (get(&s, &home).await, get(&s, &work).await);
    assert!(h.body.contains("SUMMARY:Brunch"), "{}", h.body);
    assert_eq!(w.headers["etag"], h.headers["etag"]);
    assert_ne!(sync_token(&s, &cal("default")).await, home_token, "the other calendar sees the change");
    let pp = "<D:propertyupdate xmlns:D=\"DAV:\" xmlns:X=\"urn:x\"><D:set><D:prop><X:note>kept</X:note></D:prop></D:set></D:propertyupdate>";
    assert_eq!(req(&s, BOB, "PROPPATCH", &work, &[], pp).await.status, 207);
    let b = req(&s, BOB, "PROPFIND", &home, &[("depth", "0")], "<D:propfind xmlns:D=\"DAV:\" xmlns:X=\"urn:x\"><D:prop><X:note/></D:prop></D:propfind>").await.body;
    assert!(b.contains(">kept<"), "properties are the resource's: {b}");

    // UNBIND takes one binding away; the resource stays in the other.
    let a = unbind(&s, &cal("default"), "e1.ics", &[]).await;
    assert_eq!(a.status, 200, "{}", a.body);
    assert_eq!(get(&s, &home).await.status, 404);
    let w = get(&s, &work).await;
    assert!(w.status == 200 && w.body.contains("SUMMARY:Brunch"), "its content is still there: {}", w.body);
    assert_eq!(resource_id(&s, &work).await, rid);
    let parents = prop(&s, &work, "parent-set").await;
    assert!(!parents.contains(&cal("default")), "{parents}");
    // The last binding takes the resource and its space with it.
    let before = used_bytes(&s).await;
    assert_eq!(req(&s, BOB, "DELETE", &work, &[], "").await.status, 204);
    assert!(used_bytes(&s).await < before);
    let a = unbind(&s, &cal("work"), "e1.ics", &[]).await;
    assert!(a.status == 404 && a.body.contains("unbind-source-exists"), "{}", a.body);
}

#[tokio::test]
async fn bind_refusals() {
    let s = server().await;
    let home = format!("{}e1.ics", cal("default"));
    assert_eq!(put(&s, &home, &event("e1", "Lunch")).await, 201);
    req(&s, BOB, "MKCALENDAR", &cal("work"), &[], "").await;
    req(&s, AMY, "PROPFIND", &format!("/dav/calendars/{AMY}/"), &[("depth", "0")], "").await;
    let refused = |a: &Answer, status: u16, condition: &str| assert!(a.status == status && a.body.contains(condition), "{condition}: {} {}", a.status, a.body);

    assert_eq!(bind(&s, &cal("work"), "e1.ics", &home).await.status, 201);
    // The resource must exist.
    refused(&bind(&s, &cal("work"), "n.ics", &format!("{}x.ics", cal("default"))).await, 409, "bind-source-exists");
    // Overwrite: F never replaces a binding there.
    assert_eq!(put(&s, &format!("{}e3.ics", cal("default")), &event("e3", "Three")).await, 201);
    refused(&bind(&s, &cal("work"), "e1.ics", &format!("{}e3.ics", cal("default"))).await, 403, "can-overwrite");
    // A calendar holds one event per UID.
    refused(&bind(&s, &cal("default"), "again.ics", &home).await, 403, "no-uid-conflict");
    // Collections aren't bound twice; nothing crosses sections.
    refused(&bind(&s, &cal("work"), "cal", &cal("default")).await, 403, "binding-allowed");
    let file = format!("/dav/files/{BOB}/a.ics");
    assert_eq!(req(&s, BOB, "PUT", &file, &[("content-type", "text/calendar")], &event("f1", "File")).await.status, 201);
    refused(&bind(&s, &cal("work"), "f.ics", &file).await, 403, "binding-allowed");
    // A calendar only takes calendar data where it belongs.
    refused(&bind(&s, &format!("/dav/calendars/{BOB}/"), "loose.ics", &home).await, 403, "");
    // Only the owner's own data, and only into a collection.
    refused(&bind(&s, &cal("work"), "amy.ics", &format!("/dav/calendars/{AMY}/default/x.ics")).await, 403, "cross-server-binding");
    refused(&bind(&s, &format!("{}e1.ics", cal("work")), "x.ics", &home).await, 403, "bind-into-collection");
    refused(&unbind(&s, &home, "x.ics", &[]).await, 403, "unbind-from-collection");
    for bad in ["a/b", "..", ";add-member"] {
        refused(&bind(&s, &cal("work"), bad, &home).await, 403, "name-allowed");
    }
    // The server's own collections.
    refused(&bind(&s, &format!("/dav/calendars/{BOB}/"), "inbox", &home).await, 403, "need-privileges");
    refused(&rebind(&s, &format!("/dav/calendars/{BOB}/"), "attachments", &cal("work"), &[]).await, 403, "need-privileges");
    let a = req(&s, BOB, "BIND", &cal("work"), &[], "<D:unbind xmlns:D=\"DAV:\"><D:segment>x</D:segment></D:unbind>").await;
    assert_eq!(a.status, 400, "the body must be a DAV:bind");
    // Sharees don't bind in what's shared with them.
    let acl = format!("<D:acl xmlns:D=\"DAV:\"><D:ace><D:principal><D:href>/dav/principals/{AMY}/</D:href></D:principal><D:grant><D:privilege><D:read/></D:privilege><D:privilege><D:write/></D:privilege></D:grant></D:ace></D:acl>");
    assert_eq!(req(&s, BOB, "ACL", &cal("work"), &[], &acl).await.status, 200);
    let body = format!("<D:bind xmlns:D=\"DAV:\"><D:segment>s.ics</D:segment><D:href>{}e3.ics</D:href></D:bind>", cal("default"));
    assert_eq!(req(&s, AMY, "BIND", &cal("work"), &[], &body).await.status, 403);
}

#[tokio::test]
async fn bound_resources_check_every_calendars_rules() {
    let s = server().await;
    let home = format!("{}t1.ics", cal("default"));
    assert_eq!(put(&s, &home, &event("t1", "Event")).await, 201);
    let mk = "<C:mkcalendar xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:set><D:prop><C:supported-calendar-component-set><C:comp name=\"VEVENT\"/></C:supported-calendar-component-set></D:prop></D:set></C:mkcalendar>";
    assert_eq!(req(&s, BOB, "MKCALENDAR", &cal("events"), &[], mk).await.status, 201);
    assert_eq!(bind(&s, &cal("events"), "t1.ics", &home).await.status, 201);
    // Turned into a task through the binding in a calendar that takes
    // tasks: refused, as the events-only calendar holds it too.
    let todo = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//t//EN\r\nBEGIN:VTODO\r\nUID:t1\r\nDTSTAMP:20261101T120000Z\r\nSUMMARY:Task\r\nEND:VTODO\r\nEND:VCALENDAR\r\n";
    let a = req(&s, BOB, "PUT", &home, &[("content-type", "text/calendar")], todo).await;
    assert_eq!(a.status, 403, "{}", a.body);
    assert!(get(&s, &home).await.body.contains("VEVENT"));
}

#[tokio::test]
async fn rebind_keeps_the_resource_its_etag_and_its_locks() {
    let s = server().await;
    let src = format!("{}e2.ics", cal("default"));
    let dst = format!("{}moved.ics", cal("work"));
    assert_eq!(put(&s, &src, &event("e2", "Standup")).await, 201);
    req(&s, BOB, "MKCALENDAR", &cal("work"), &[], "").await;
    let etag = get(&s, &src).await.headers["etag"].clone();
    let rid = resource_id(&s, &src).await;
    let token = lock(&s, &src).await;
    let jmap_id = s.state.db.dav_node(s.state.db.dav_principal(BOB).await.unwrap().unwrap().id, "calendars/default/e2.ics").await.unwrap().unwrap().id;

    // The lock on the source must be submitted to move it.
    assert_eq!(rebind(&s, &cal("work"), "moved.ics", &src, &[]).await.status, 423);
    let ifh = format!("(<{token}>)");
    let a = rebind(&s, &cal("work"), "moved.ics", &src, &[("if", &format!("<http://{}{src}> {ifh}", s.web))]).await;
    assert_eq!(a.status, 201, "{}", a.body);
    assert_eq!(get(&s, &src).await.status, 404);
    let moved = get(&s, &dst).await;
    assert_eq!(moved.status, 200);
    assert_eq!(moved.headers["etag"], etag, "REBIND doesn't change the resource");
    assert_eq!(resource_id(&s, &dst).await, rid);
    let pid = s.state.db.dav_principal(BOB).await.unwrap().unwrap().id;
    assert_eq!(s.state.db.dav_node(pid, "calendars/work/moved.ics").await.unwrap().unwrap().id, jmap_id, "the same node");
    // The lock came along, rooted at the new address.
    let ld = prop(&s, &dst, "lockdiscovery").await;
    assert!(ld.contains(&token) && ld.contains(&format!("<D:lockroot><D:href>{dst}</D:href>")), "{ld}");
    assert_eq!(put(&s, &dst, &event("e2", "Standup v2")).await, 423, "still locked");
    let a = req(&s, BOB, "PUT", &dst, &[("content-type", "text/calendar"), ("if", &ifh)], &event("e2", "Standup v2")).await;
    assert_eq!(a.status, 204, "{}", a.body);
    let a = req(&s, BOB, "UNLOCK", &dst, &[("lock-token", &format!("<{token}>"))], "").await;
    assert_eq!(a.status, 204);

    // Over an existing binding only with Overwrite: T, and then 200.
    assert_eq!(put(&s, &src, &event("e3", "Three")).await, 201);
    let a = rebind(&s, &cal("work"), "moved.ics", &src, &[("overwrite", "F")]).await;
    assert!(a.status == 403 && a.body.contains("can-overwrite"), "{}", a.body);
    let a = rebind(&s, &cal("work"), "moved.ics", &src, &[]).await;
    assert_eq!(a.status, 200, "{}", a.body);
    assert!(get(&s, &dst).await.body.contains("UID:e3"));
    assert_eq!(rebind(&s, &cal("work"), "x.ics", &src, &[]).await.status, 409, "the source is gone");

    // Collections: no cycles; what's inside keeps its resource-ids.
    let files = format!("/dav/files/{BOB}/");
    for c in ["a/", "a/b/"] {
        assert_eq!(req(&s, BOB, "MKCOL", &format!("{files}{c}"), &[], "").await.status, 201);
    }
    assert_eq!(req(&s, BOB, "PUT", &format!("{files}a/b/f.txt"), &[("content-type", "text/plain")], "hello").await.status, 201);
    let fid = resource_id(&s, &format!("{files}a/b/f.txt")).await;
    let a = rebind(&s, &format!("{files}a/b/"), "loop", &format!("{files}a/"), &[]).await;
    assert!(a.status == 403 && a.body.contains("cycle-allowed"), "{}", a.body);
    let a = rebind(&s, &files, "c", &format!("{files}a/"), &[]).await;
    assert_eq!(a.status, 201, "{}", a.body);
    assert_eq!(resource_id(&s, &format!("{files}c/b/f.txt")).await, fid);
    assert_eq!(req(&s, BOB, "GET", &format!("{files}c/b/f.txt"), &[], "").await.body, "hello");
}

#[tokio::test]
async fn a_lock_covers_every_binding_of_the_resource() {
    let s = server().await;
    let home = format!("{}e4.ics", cal("default"));
    let work = format!("{}e4.ics", cal("work"));
    assert_eq!(put(&s, &home, &event("e4", "Review")).await, 201);
    req(&s, BOB, "MKCALENDAR", &cal("work"), &[], "").await;
    assert_eq!(bind(&s, &cal("work"), "e4.ics", &home).await.status, 201);
    let token = lock(&s, &home).await;
    assert!(prop(&s, &work, "lockdiscovery").await.contains(&token), "the other binding shows the lock");
    let a = req(&s, BOB, "LOCK", &work, &[("depth", "0")], "<D:lockinfo xmlns:D=\"DAV:\"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockinfo>").await;
    assert_eq!(a.status, 423, "one exclusive lock per resource");
    assert_eq!(put(&s, &work, &event("e4", "Changed")).await, 423);
    let pp = "<D:propertyupdate xmlns:D=\"DAV:\" xmlns:X=\"urn:x\"><D:set><D:prop><X:n>1</X:n></D:prop></D:set></D:propertyupdate>";
    assert_eq!(req(&s, BOB, "PROPPATCH", &work, &[], pp).await.status, 423);
    let ifh = format!("(<{token}>)");
    assert_eq!(req(&s, BOB, "PUT", &work, &[("content-type", "text/calendar"), ("if", &ifh)], &event("e4", "Changed")).await.status, 204);
    assert!(get(&s, &home).await.body.contains("SUMMARY:Changed"));
    // Taking one binding away leaves the locked resource alone.
    assert_eq!(unbind(&s, &cal("work"), "e4.ics", &[]).await.status, 200);
    assert!(prop(&s, &home, "lockdiscovery").await.contains(&token));
}

#[tokio::test]
async fn unbinding_a_shared_event_doesnt_cancel_it() {
    let s = server().await;
    let mut set = (*s.state.settings()).clone();
    set.dav.server_scheduling = true;
    s.state.save_settings(set).await.unwrap();
    req(&s, AMY, "PROPFIND", &format!("/dav/calendars/{AMY}/"), &[("depth", "0")], "").await;
    let ev = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//t//EN\r\nBEGIN:VEVENT\r\nUID:meet-9\r\nDTSTAMP:20261101T000000Z\r\nDTSTART:20261201T100000Z\r\nDURATION:PT1H\r\nSUMMARY:Planning\r\n\
              ORGANIZER;CN=Bob:mailto:bob@example.test\r\nATTENDEE;PARTSTAT=ACCEPTED:mailto:bob@example.test\r\nATTENDEE;PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:amy@example.test\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
    let home = format!("{}meet-9.ics", cal("default"));
    assert_eq!(put(&s, &home, ev).await, 201);
    let amy = format!("/dav/calendars/{AMY}/default/meet-9.ics");
    assert_eq!(req(&s, AMY, "GET", &amy, &[], "").await.status, 200, "Amy is invited");
    req(&s, BOB, "MKCALENDAR", &cal("work"), &[], "").await;
    assert_eq!(bind(&s, &cal("work"), "meet-9.ics", &home).await.status, 201);
    // Out of one calendar: the meeting is still on.
    assert_eq!(unbind(&s, &cal("default"), "meet-9.ics", &[]).await.status, 200);
    assert!(!req(&s, AMY, "GET", &amy, &[], "").await.body.contains("STATUS:CANCELLED"));
    // Deleted from the last one: it's called off.
    assert_eq!(req(&s, BOB, "DELETE", &format!("{}meet-9.ics", cal("work")), &[], "").await.status, 204);
    assert!(req(&s, AMY, "GET", &amy, &[], "").await.body.contains("STATUS:CANCELLED"));
}

#[tokio::test]
async fn move_and_copy_of_a_bound_resource() {
    let s = server().await;
    let home = format!("{}e5.ics", cal("default"));
    assert_eq!(put(&s, &home, &event("e5", "Lunch")).await, 201);
    req(&s, BOB, "MKCALENDAR", &cal("work"), &[], "").await;
    req(&s, BOB, "MKCALENDAR", &cal("side"), &[], "").await;
    assert_eq!(bind(&s, &cal("work"), "e5.ics", &home).await.status, 201);
    let rid = resource_id(&s, &home).await;
    // MOVE moves a binding: still the same resource as the other one.
    let side = format!("{}e5.ics", cal("side"));
    let a = req(&s, BOB, "MOVE", &home, &[("destination", &format!("http://{}{side}", s.web))], "").await;
    assert_eq!(a.status, 201, "{}", a.body);
    assert_eq!(resource_id(&s, &side).await, rid);
    assert_eq!(put(&s, &side, &event("e5", "Moved")).await, 204);
    assert!(get(&s, &format!("{}e5.ics", cal("work"))).await.body.contains("SUMMARY:Moved"));
    // Deleting the moved binding leaves the other's content in place.
    assert_eq!(req(&s, BOB, "DELETE", &side, &[], "").await.status, 204);
    assert!(get(&s, &format!("{}e5.ics", cal("work"))).await.body.contains("SUMMARY:Moved"));
    // COPY makes a new resource.
    let copy = format!("{}e5.ics", cal("default"));
    let a = req(&s, BOB, "COPY", &format!("{}e5.ics", cal("work")), &[("destination", &format!("http://{}{copy}", s.web))], "").await;
    assert_eq!(a.status, 201, "{}", a.body);
    assert_ne!(resource_id(&s, &copy).await, rid);
    assert_eq!(put(&s, &copy, &event("e5", "Copy")).await, 204);
    assert!(get(&s, &format!("{}e5.ics", cal("work"))).await.body.contains("SUMMARY:Moved"));
}

#[tokio::test]
async fn deleting_a_calendar_cancels_the_meetings_only_it_held() {
    let s = server().await;
    let mut set = (*s.state.settings()).clone();
    set.dav.server_scheduling = true;
    s.state.save_settings(set).await.unwrap();
    req(&s, AMY, "PROPFIND", &format!("/dav/calendars/{AMY}/"), &[("depth", "0")], "").await;
    let meeting = |uid: &str| {
        format!(
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//t//EN\r\nBEGIN:VEVENT\r\nUID:{uid}\r\nDTSTAMP:20261101T000000Z\r\nDTSTART:20261201T100000Z\r\nDURATION:PT1H\r\nSUMMARY:{uid}\r\n\
             ORGANIZER;CN=Bob:mailto:bob@example.test\r\nATTENDEE;PARTSTAT=ACCEPTED:mailto:bob@example.test\r\nATTENDEE;PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:amy@example.test\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
        )
    };
    assert_eq!(req(&s, BOB, "MKCALENDAR", &cal("trip"), &[], "").await.status, 201);
    // Only in Trip; in Trip and in the default calendar; a plain event.
    assert_eq!(put(&s, &format!("{}m1.ics", cal("trip")), &meeting("m1")).await, 201);
    assert_eq!(put(&s, &format!("{}m2.ics", cal("default")), &meeting("m2")).await, 201);
    assert_eq!(bind(&s, &cal("trip"), "m2.ics", &format!("{}m2.ics", cal("default"))).await.status, 201);
    assert_eq!(put(&s, &format!("{}p.ics", cal("trip")), &event("p", "Plain")).await, 201);
    let amy = |uid: &str| format!("/dav/calendars/{AMY}/default/{uid}.ics");
    for uid in ["m1", "m2"] {
        let a = req(&s, AMY, "GET", &amy(uid), &[], "").await;
        assert!(a.status == 200 && !a.body.contains("STATUS:CANCELLED"), "{uid} is on: {}", a.body);
    }
    assert_eq!(req(&s, BOB, "DELETE", &cal("trip"), &[], "").await.status, 204);
    assert!(req(&s, AMY, "GET", &amy("m1"), &[], "").await.body.contains("STATUS:CANCELLED"), "m1 went with the calendar");
    assert!(!req(&s, AMY, "GET", &amy("m2"), &[], "").await.body.contains("STATUS:CANCELLED"), "m2 is still in Bob's default calendar");
    assert_eq!(get(&s, &format!("{}m2.ics", cal("default"))).await.status, 200);
}

#[tokio::test]
async fn export_and_import_keep_bindings() {
    let s = server().await;
    let home = format!("{}e1.ics", cal("default"));
    assert_eq!(put(&s, &home, &event("e1", "Lunch")).await, 201);
    assert_eq!(put(&s, &format!("{}e7.ics", cal("default")), &event("e7", "Alone")).await, 201);
    req(&s, BOB, "MKCALENDAR", &cal("work"), &[], "").await;
    assert_eq!(bind(&s, &cal("work"), "e1.ics", &home).await.status, 201);
    let bob = s.state.db.account_by_email(BOB).await.unwrap().unwrap();
    let amy = s.state.db.account_by_email(AMY).await.unwrap().unwrap();
    let zip = s._dir.path().join("bob.zip");
    picacho_server::ops::export_account(&s.state, bob.id, &zip).await.unwrap();
    let data = std::fs::read(&zip).unwrap();
    // Every binding is a file (any importer gets them all), and the manifest
    // says which are one resource.
    let mut z = zip::ZipArchive::new(std::io::Cursor::new(data.clone())).unwrap();
    for f in ["dav/calendars/default/e1.ics", "dav/calendars/work/e1.ics", "dav/.bindings.json"] {
        assert!(z.by_name(f).is_ok(), "{f}");
    }
    picacho_server::ops::import_account(&s.state, amy.id, data, "INBOX").await.unwrap();
    let path = |c: &str| format!("/dav/calendars/{AMY}/{c}/e1.ics");
    let (a, b) = (amy_resource_id(&s, &path("default")).await, amy_resource_id(&s, &path("work")).await);
    assert_eq!(a, b, "one resource again, in both calendars");
    assert_ne!(amy_resource_id(&s, &format!("/dav/calendars/{AMY}/default/e7.ics")).await, a);
    let used_amy = s.state.db.dav_principal(AMY).await.unwrap().unwrap().used_bytes;
    assert_eq!(used_amy, used_bytes(&s).await, "the copy and its space are gone");
    // A change through one binding is the other's.
    let a = req(&s, AMY, "PUT", &path("work"), &[("content-type", "text/calendar")], &event("e1", "Moved lunch")).await;
    assert_eq!(a.status, 204, "{}", a.body);
    assert!(req(&s, AMY, "GET", &path("default"), &[], "").await.body.contains("Moved lunch"));
}

async fn amy_resource_id(s: &Srv, p: &str) -> String {
    let a = req(s, AMY, "PROPFIND", p, &[("depth", "0")], "<D:propfind xmlns:D=\"DAV:\"><D:prop><D:resource-id/></D:prop></D:propfind>").await;
    assert_eq!(a.status, 207, "{}", a.body);
    a.body.split("<D:resource-id><D:href>").nth(1).unwrap_or_else(|| panic!("{}", a.body)).split('<').next().unwrap().to_string()
}

/// Writes racing each other on one resource leave every binding with an
/// object that exists (run with `PICACHO_TEST_POSTGRES` to check
/// PostgreSQL's row locks; SQLite serializes them).
#[tokio::test]
async fn concurrent_binds_deletes_and_writes_keep_objects() {
    let s = server().await;
    req(&s, BOB, "MKCALENDAR", &cal("work"), &[], "").await;
    for i in 0..25 {
        let src = format!("{}r{i}.ics", cal("default"));
        let dst = format!("{}r{i}.ics", cal("work"));
        assert_eq!(put(&s, &src, &event(&format!("r{i}"), "Race")).await, 201);
        // BIND against the deletion of the resource's only binding.
        let (work, seg) = (cal("work"), format!("r{i}.ics"));
        let (b, d) = tokio::join!(bind(&s, &work, &seg, &src), req(&s, BOB, "DELETE", &src, &[], ""));
        assert!(matches!(b.status, 201 | 409) && d.status == 204, "{} {}", b.status, b.body);
        let g = get(&s, &dst).await;
        assert!(g.status == 404 || (g.status == 200 && g.body.contains(&format!("UID:r{i}"))), "a binding without its object: {} {}", g.status, g.body);
        // BIND against a write giving the resource a new object.
        let src = format!("{}w{i}.ics", cal("default"));
        let dst = format!("{}w{i}.ics", cal("work"));
        assert_eq!(put(&s, &src, &event(&format!("w{i}"), "Old")).await, 201);
        let (work, seg, new) = (cal("work"), format!("w{i}.ics"), event(&format!("w{i}"), "New"));
        let (b, w) = tokio::join!(bind(&s, &work, &seg, &src), put(&s, &src, &new));
        assert!(b.status == 201 && w == 204, "{} {}", b.status, b.body);
        let (x, y) = (get(&s, &src).await, get(&s, &dst).await);
        assert!(x.status == 200 && y.status == 200, "{} {}", x.body, y.body);
        assert_eq!(x.body, y.body, "both bindings have the new content");
        assert!(y.body.contains("SUMMARY:New"));
    }
}
