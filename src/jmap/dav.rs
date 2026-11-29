//! JMAP for Calendars and JMAP for Contacts (RFC 9610) over the CalDAV and
//! CardDAV store, and JMAP Sharing's Principal (RFC 9670) for free/busy.
//!
//! Ids: calendars `c<node>`, events `v<node>`, address books `b<node>`,
//! cards `k<node>`; the principal is `P<account>`. Each event lives in one
//! calendar and each card in one address book. Writes go through the same
//! validation, quota and sync-token bookkeeping as CalDAV/CardDAV, so both
//! protocols always see the same data.
//!
//! The contact directory (`crate::directory`) appears as one more, read-only
//! address book `bdir` with cards `kd<account>`. Its changes are tracked per
//! viewer, so AddressBook/ContactCard states are `<state>.<directory state>`.
use super::mail::{ids_arg, num_id, pick, set_error, state_str};
use super::{account_id, Ctx, MethodError};
use crate::dav::jscal;
use crate::dav::{ical, store, Node, Principal};
use serde_json::{json, Map, Value};
use std::collections::HashMap;

type R = Result<Vec<(String, Value)>, MethodError>;

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Calendar,
    Event,
    Book,
    Card,
    /// JMAP for Tasks: calendars that take VTODOs (`l<node>`), and their
    /// VTODOs (`x<node>`).
    TaskList,
    Task,
}

impl Kind {
    fn of(name: &str) -> Option<Kind> {
        Some(match name.split('/').next()? {
            "Calendar" => Kind::Calendar,
            "CalendarEvent" => Kind::Event,
            "AddressBook" => Kind::Book,
            "ContactCard" => Kind::Card,
            "TaskList" => Kind::TaskList,
            "Task" => Kind::Task,
            _ => return None,
        })
    }
    fn prefix(self) -> char {
        match self {
            Kind::Calendar => 'c',
            Kind::Event => 'v',
            Kind::Book => 'b',
            Kind::Card => 'k',
            Kind::TaskList => 'l',
            Kind::Task => 'x',
        }
    }
    fn type_name(self) -> &'static str {
        match self {
            Kind::Calendar => "Calendar",
            Kind::Event => "CalendarEvent",
            Kind::Book => "AddressBook",
            Kind::Card => "ContactCard",
            Kind::TaskList => "TaskList",
            Kind::Task => "Task",
        }
    }
    fn home(self) -> &'static str {
        match self {
            Kind::Calendar | Kind::Event | Kind::TaskList | Kind::Task => "calendars",
            Kind::Book | Kind::Card => "addressbooks",
        }
    }
    fn collection(self) -> bool {
        matches!(self, Kind::Calendar | Kind::Book | Kind::TaskList)
    }
    /// The property naming an object's collection, and the collections' prefix.
    fn membership(self) -> (&'static str, char) {
        match self {
            Kind::Event | Kind::Calendar => ("calendarIds", 'c'),
            Kind::Task | Kind::TaskList => ("taskListIds", 'l'),
            _ => ("addressBookIds", 'b'),
        }
    }
}

async fn principal(ctx: &Ctx) -> Result<Principal, MethodError> {
    store::principal(&ctx.state, &ctx.account).await?.ok_or_else(|| MethodError("accountNotSupportedByMethod", "Calendars and contacts aren't on for this account.".into()))
}

async fn collections(ctx: &Ctx, p: &Principal, kind: Kind) -> Result<Vec<Node>, MethodError> {
    let want = if kind.home() == "calendars" { "calendar" } else { "addressbook" };
    let tasks = matches!(kind, Kind::TaskList | Kind::Task);
    Ok(ctx
        .state
        .db
        .dav_children(p.id, kind.home())
        .await?
        .into_iter()
        .filter(|n| n.collection && n.kind == want)
        // Task lists are the calendars that take VTODOs.
        .filter(|n| !tasks || n.prop_str("components").is_none_or(|c| c.split(',').any(|x| x.eq_ignore_ascii_case("VTODO"))))
        .collect())
}

/// All objects of a kind: (collection id, node). Tasks are the VTODOs; with
/// JMAP for Tasks in use, calendar events leave them out.
async fn objects(ctx: &Ctx, p: &Principal, kind: Kind) -> Result<Vec<(i64, Node)>, MethodError> {
    let mut out = vec![];
    let tasks_apart = ctx.using.iter().any(|u| u == super::TASKS);
    for c in collections(ctx, p, kind).await? {
        for n in ctx.state.db.dav_children(p.id, &c.path).await?.into_iter().filter(|n| !n.collection) {
            let todo = n.comp.eq_ignore_ascii_case("VTODO");
            match kind {
                Kind::Task if !todo => continue,
                Kind::Event if todo && tasks_apart => continue,
                _ => {}
            }
            out.push((c.id, n));
        }
    }
    Ok(out)
}

// ---- the contact directory as a read-only address book

const DIR_BOOK: &str = "bdir";
const DIR_CARD: &str = "kd";

fn is_dir_id(id: &str) -> bool {
    id == DIR_BOOK || id.starts_with(DIR_CARD)
}

/// The viewer's directory cards, or None when it's off for them (or a real
/// address book named "directory" hides it, as over CardDAV).
async fn dir_book(ctx: &Ctx, p: &Principal) -> Result<Option<crate::directory::Book>, MethodError> {
    if !ctx.state.settings().directory.enabled || ctx.state.db.dav_node(p.id, "addressbooks/directory").await?.is_some() {
        return Ok(None);
    }
    Ok(Some(crate::directory::refresh(&ctx.state, &ctx.account).await?))
}

fn dir_book_json() -> Map<String, Value> {
    let mut o = Map::new();
    o.insert("id".into(), json!(DIR_BOOK));
    o.insert("name".into(), json!("Directory"));
    o.insert("description".into(), json!("People you can see on this server (read-only)"));
    o.insert("sortOrder".into(), json!(1000));
    o.insert("isSubscribed".into(), json!(true));
    o.insert("isDefault".into(), json!(false));
    o.insert("shareWith".into(), Value::Null);
    o.insert("myRights".into(), json!({"mayRead": true, "mayWrite": false, "mayShare": false, "mayDelete": false}));
    o
}

fn dir_card_json(id: i64, text: &str) -> Option<Map<String, Value>> {
    let comp = ical::parse(text).ok()?;
    let mut o = jscal::to_jscontact(&comp);
    o.insert("id".into(), json!(format!("{DIR_CARD}{id}")));
    o.insert("addressBookIds".into(), json!({DIR_BOOK: true}));
    Some(o)
}

/// State for address books and cards: the account's plus the directory's.
async fn contacts_state(ctx: &Ctx) -> Result<String, MethodError> {
    let base = state_str(ctx).await?;
    if !ctx.state.settings().directory.enabled {
        return Ok(base);
    }
    // Bring the directory's change log up to date so the state is current.
    crate::directory::refresh(&ctx.state, &ctx.account).await?;
    Ok(format!("{base}.{}", ctx.state.db.directory_state(ctx.account.id).await?))
}

/// Split a contacts state into (account state, directory state).
fn split_state(s: &str) -> Option<(i64, i64)> {
    match s.split_once('.') {
        Some((a, d)) => Some((a.parse().ok()?, d.parse().ok()?)),
        None => Some((s.parse().ok()?, 0)),
    }
}

fn rights_calendar() -> Value {
    json!({"mayReadFreeBusy": true, "mayReadItems": true, "mayWriteAll": true, "mayWriteOwn": true, "mayUpdatePrivate": true,
        "mayRSVP": true, "mayShare": true, "mayDelete": true})
}

fn collection_json(kind: Kind, n: &Node, default: bool) -> Map<String, Value> {
    let mut o = Map::new();
    o.insert("id".into(), json!(format!("{}{}", kind.prefix(), n.id)));
    o.insert("name".into(), json!(n.prop_str("displayname").unwrap_or_else(|| n.name().to_string())));
    o.insert("description".into(), n.prop_str("description").map(Value::from).unwrap_or(Value::Null));
    o.insert("sortOrder".into(), json!(n.prop_str("order").and_then(|s| s.parse::<i64>().ok()).unwrap_or(0)));
    o.insert("isSubscribed".into(), json!(true));
    o.insert("isDefault".into(), json!(default));
    o.insert("shareWith".into(), Value::Null);
    if kind == Kind::TaskList {
        o.insert("color".into(), n.prop_str("color").map(Value::from).unwrap_or(Value::Null));
        o.insert("isVisible".into(), json!(true));
        o.insert("role".into(), Value::Null);
        o.insert("timeZone".into(), n.prop_str("timezone").and_then(|t| ical::timezone_of(&t)).map(Value::from).unwrap_or(Value::Null));
        o.insert("workflowStatuses".into(), json!(["completed", "failed", "in-process", "needs-action", "cancelled", "pending"]));
        o.insert("defaultAlertsWithTime".into(), Value::Null);
        o.insert("defaultAlertsWithoutTime".into(), Value::Null);
        o.insert("myRights".into(), json!({"mayReadItems": true, "mayRead": true, "mayWrite": true, "mayWriteAll": true, "mayWriteOwn": true, "mayUpdatePrivate": true, "mayAdmin": true, "mayDelete": true, "mayShare": false}));
    } else if kind == Kind::Calendar {
        o.insert("color".into(), n.prop_str("color").map(Value::from).unwrap_or(Value::Null));
        o.insert("isVisible".into(), json!(true));
        o.insert("includeInAvailability".into(), json!(if n.prop_str("transp").is_some_and(|t| t.contains("transparent")) { "none" } else { "all" }));
        o.insert("timeZone".into(), n.prop_str("timezone").and_then(|t| ical::timezone_of(&t)).map(Value::from).unwrap_or(Value::Null));
        o.insert("myRights".into(), rights_calendar());
    } else {
        o.insert("myRights".into(), json!({"mayRead": true, "mayWrite": true, "mayShare": true, "mayDelete": true}));
    }
    o
}

async fn object_json(ctx: &Ctx, kind: Kind, coll: i64, n: &Node) -> Option<Map<String, Value>> {
    let text = store::read(&ctx.state, n).await.ok()?;
    let comp = ical::parse(&text).ok()?;
    let mut o = match kind {
        Kind::Event => jscal::to_jscalendar(&comp)?,
        Kind::Task => super::tasks::to_jstask(&comp)?,
        _ => jscal::to_jscontact(&comp),
    };
    o.insert("id".into(), json!(format!("{}{}", kind.prefix(), n.id)));
    if kind == Kind::Task {
        o.insert("taskListIds".into(), json!({format!("l{coll}"): true}));
        o.insert("created".into(), json!(utc(n.created_at)));
        o.insert("updated".into(), json!(utc(n.updated_at)));
    } else if kind == Kind::Event {
        o.insert("calendarIds".into(), json!({format!("c{coll}"): true}));
        o.insert("created".into(), json!(utc(n.created_at)));
        o.insert("updated".into(), json!(utc(n.updated_at)));
    } else {
        o.insert("addressBookIds".into(), json!({format!("b{coll}"): true}));
        o.insert("updated".into(), json!(utc(n.updated_at)));
    }
    o.insert("blobId".into(), json!(format!("D{}", n.id)));
    Some(o)
}

fn utc(t: i64) -> String {
    chrono::DateTime::from_timestamp(t, 0).unwrap_or_default().format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

pub async fn call(ctx: &mut Ctx, name: &str, args: &Value) -> R {
    let one = |v: Value| Ok(vec![(name.to_string(), v)]);
    match name {
        "Principal/get" => one(principal_get(ctx, args).await?),
        "Principal/query" => one(principal_query(ctx, args).await?),
        "Principal/set" => one(principal_set(ctx, args).await?),
        "Principal/changes" => one(no_changes(ctx, args).await?),
        "ShareNotification/changes" | "CalendarEventNotification/changes" | "TaskNotification/changes" => one(super::notify::changes(ctx, name, args).await?),
        "ShareNotification/query" | "CalendarEventNotification/query" | "TaskNotification/query" => one(super::notify::query(ctx, name, args).await?),
        "Principal/getAvailability" => one(availability(ctx, args).await?),
        "ParticipantIdentity/get" => {
            let st = state_str(ctx).await?;
            let mut list = vec![json!({"id": "pi1", "name": ctx.account.display_name, "sendTo": {"imip": format!("mailto:{}", ctx.account.email)}})];
            for a in ctx.state.db.list_aliases().await? {
                if a.active && !a.source.starts_with('@') && a.destination.split([',', ' ']).any(|d| d.trim().eq_ignore_ascii_case(&ctx.account.email)) {
                    list.push(json!({"id": format!("pi{}", a.id + 1), "name": ctx.account.display_name, "sendTo": {"imip": format!("mailto:{}", a.source)}}));
                }
            }
            one(json!({"accountId": account_id(&ctx.account), "state": st, "list": list, "notFound": []}))
        }
        "ShareNotification/get" | "CalendarEventNotification/get" | "TaskNotification/get" => one(super::notify::get(ctx, name, args).await?),
        "ShareNotification/set" | "CalendarEventNotification/set" | "TaskNotification/set" => one(super::notify::set(ctx, name, args).await?),
        "CalendarEvent/parse" => one(event_parse(ctx, args).await?),
        _ => {
            let kind = Kind::of(name).ok_or_else(|| MethodError("unknownMethod", format!("Unknown method {name}")))?;
            let method = name.rsplit('/').next().unwrap_or("");
            match method {
                "get" => one(get(ctx, kind, args).await?),
                "changes" => one(changes(ctx, kind, args).await?),
                "query" if !kind.collection() => one(query(ctx, kind, args).await?),
                "queryChanges" if !kind.collection() => one(query_changes(ctx, kind, args).await?),
                "set" => set(ctx, kind, args).await,
                "copy" if !kind.collection() => one(copy(ctx, kind, args).await?),
                _ => Err(MethodError("unknownMethod", format!("Unknown method {name}"))),
            }
        }
    }
}

async fn no_changes(ctx: &Ctx, args: &Value) -> Result<Value, MethodError> {
    let st = state_str(ctx).await?;
    let since = args.get("sinceState").and_then(|v| v.as_str()).unwrap_or("");
    Ok(json!({"accountId": account_id(&ctx.account), "oldState": since, "newState": st, "hasMoreChanges": false, "created": [], "updated": [], "destroyed": []}))
}

async fn get(ctx: &mut Ctx, kind: Kind, args: &Value) -> Result<Value, MethodError> {
    let p = principal(ctx).await?;
    let dir = if kind.home() == "addressbooks" { dir_book(ctx, &p).await? } else { None };
    let st = if kind.home() == "addressbooks" { contacts_state(ctx).await? } else { state_str(ctx).await? };
    let ids = ids_arg(ctx, args)?;
    let props: Option<Vec<String>> = args.get("properties").and_then(|v| v.as_array()).map(|a| {
        let mut v: Vec<String> = a.iter().filter_map(|x| x.as_str().map(String::from)).collect();
        v.push("id".into());
        v
    });
    let filter = |o: Map<String, Value>| match &props {
        Some(pr) => pick(o, pr),
        None => Value::Object(o),
    };
    let (mut list, mut not_found) = (vec![], vec![]);
    if kind.collection() {
        let colls = collections(ctx, &p, kind).await?;
        let first = colls.first().map(|c| c.id);
        let mut all: Vec<Value> = vec![];
        for c in &colls {
            let mut o = collection_json(kind, c, Some(c.id) == first);
            if kind != Kind::TaskList {
                o.insert("shareWith".into(), crate::dav::share::share_with_json(&ctx.state, c).await);
            }
            all.push(filter(o));
        }
        if dir.is_some() {
            all.push(filter(dir_book_json()));
        }
        match ids {
            None => list = all,
            Some(ids) => {
                for id in ids {
                    match all.iter().find(|v| v["id"] == json!(id)) {
                        Some(v) => list.push(v.clone()),
                        None => not_found.push(id),
                    }
                }
            }
        }
    } else {
        let objs = objects(ctx, &p, kind).await?;
        let by_id: HashMap<i64, &(i64, Node)> = objs.iter().map(|o| (o.1.id, o)).collect();
        let dir_cards: HashMap<String, &String> = dir.as_ref().map(|b| b.cards.iter().map(|c| (format!("{DIR_CARD}{}", c.0), &c.2)).collect()).unwrap_or_default();
        let wanted: Vec<String> = ids.unwrap_or_else(|| {
            let mut v: Vec<String> = objs.iter().map(|(_, n)| format!("{}{}", kind.prefix(), n.id)).collect();
            v.extend(dir.iter().flat_map(|b| b.cards.iter().map(|c| format!("{DIR_CARD}{}", c.0))));
            v
        });
        if wanted.len() > super::MAX_OBJECTS {
            return Err(MethodError("requestTooLarge", "Too many ids.".into()));
        }
        for id in wanted {
            if let Some(text) = dir_cards.get(&id) {
                match dir_card_json(id[DIR_CARD.len()..].parse().unwrap_or(0), text) {
                    Some(o) => list.push(filter(o)),
                    None => not_found.push(id),
                }
                continue;
            }
            match num_id(&id, kind.prefix()).and_then(|n| by_id.get(&n)) {
                Some((c, n)) => match object_json(ctx, kind, *c, n).await {
                    Some(o) => list.push(filter(o)),
                    None => not_found.push(id),
                },
                None => not_found.push(id),
            }
        }
    }
    Ok(json!({"accountId": account_id(&ctx.account), "state": st, "list": list, "notFound": not_found}))
}

async fn changes(ctx: &mut Ctx, kind: Kind, args: &Value) -> Result<Value, MethodError> {
    let since_s = args.get("sinceState").and_then(|v| v.as_str()).ok_or_else(|| MethodError::invalid("sinceState is required"))?;
    let contacts = kind.home() == "addressbooks";
    let (since, dir_since) = if contacts { split_state(since_s) } else { since_s.parse().ok().map(|s| (s, 0)) }.ok_or_else(|| MethodError("cannotCalculateChanges", "Unknown state.".into()))?;
    let max = args.get("maxChanges").and_then(|v| v.as_i64()).unwrap_or(5000).clamp(1, 50_000);
    let Some((rows, new_state, more)) = ctx.state.db.changes_since(ctx.account.id, kind.type_name(), since, max).await? else {
        return Err(MethodError("cannotCalculateChanges", "State too old; fetch everything again.".into()));
    };
    let (mut first, mut last, mut order): (HashMap<i64, String>, HashMap<i64, String>, Vec<i64>) = Default::default();
    for (id, op) in rows {
        first.entry(id).or_insert_with(|| {
            order.push(id);
            op.clone()
        });
        last.insert(id, op);
    }
    let (mut created, mut updated, mut destroyed) = (vec![], vec![], vec![]);
    for id in order {
        let sid = format!("{}{id}", kind.prefix());
        match (first[&id].as_str(), last[&id].as_str()) {
            ("c", "d") => {}
            ("c", _) => created.push(sid),
            (_, "d") => destroyed.push(sid),
            _ => updated.push(sid),
        }
    }
    let mut new_state = new_state.to_string();
    if contacts {
        let p = principal(ctx).await?;
        match dir_book(ctx, &p).await? {
            Some(b) => {
                if kind == Kind::Card && !more {
                    // Each change knows when the person became visible: after the
                    // client's state means "created", before means "updated"; a
                    // removal is only reported if the client could have had the card.
                    for c in ctx.state.db.directory_changes_detail(ctx.account.id, dir_since).await? {
                        let sid = format!("{DIR_CARD}{}", c.person);
                        if c.deleted {
                            if c.added == 0 || c.added <= dir_since {
                                destroyed.push(sid);
                            }
                        } else if dir_since == 0 || c.added > dir_since {
                            created.push(sid);
                        } else {
                            updated.push(sid);
                        }
                    }
                }
                // A state from before the directory was on (no ".n" part) hasn't seen the book.
                if kind == Kind::Book && !since_s.contains('.') && !more {
                    created.push(DIR_BOOK.into());
                }
                // With more account changes pending, keep the directory state so
                // its changes are reported once the account's are done.
                new_state = format!("{new_state}.{}", if more { dir_since } else { b.state });
            }
            None if since_s.contains('.') => {
                // The directory was turned off: its book and cards are gone.
                if kind == Kind::Book {
                    destroyed.push(DIR_BOOK.into());
                }
                if kind == Kind::Card {
                    return Err(MethodError("cannotCalculateChanges", "The directory changed; fetch everything again.".into()));
                }
            }
            None => {}
        }
    }
    let mut out = json!({"accountId": account_id(&ctx.account), "oldState": since_s, "newState": new_state,
        "hasMoreChanges": more, "created": created, "updated": updated, "destroyed": destroyed});
    if kind.collection() {
        out["updatedProperties"] = Value::Null;
    }
    Ok(out)
}

fn text_has(hay: &Value, needle: &str) -> bool {
    hay.to_string().to_lowercase().contains(&needle.to_lowercase())
}

/// Whether an object matches a filter (FilterCondition or FilterOperator).
fn matches(o: &Map<String, Value>, f: &Value, ctx: &Ctx) -> Result<bool, MethodError> {
    if let Some(op) = f.get("operator").and_then(|v| v.as_str()) {
        let conds = f.get("conditions").and_then(|v| v.as_array()).cloned().unwrap_or_default();
        let mut r = vec![];
        for c in &conds {
            r.push(matches(o, c, ctx)?);
        }
        return Ok(match op {
            "AND" => r.iter().all(|x| *x),
            "OR" => r.iter().any(|x| *x),
            "NOT" => !r.iter().any(|x| *x),
            _ => return Err(MethodError("unsupportedFilter", format!("Unknown operator {op}"))),
        });
    }
    let Some(f) = f.as_object() else { return Ok(true) };
    let v = Value::Object(o.clone());
    for (k, want) in f {
        let s = want.as_str().unwrap_or("");
        let ok = match k.as_str() {
            "inCalendar" => o.get("calendarIds").and_then(|c| c.get(ctx.id(s))).is_some(),
            "inCalendars" => want.as_array().into_iter().flatten().filter_map(|x| x.as_str()).any(|c| o.get("calendarIds").and_then(|ids| ids.get(ctx.id(c))).is_some()),
            "inAddressBook" => o.get("addressBookIds").and_then(|c| c.get(ctx.id(s))).is_some(),
            "inTaskList" => o.get("taskListIds").and_then(|c| c.get(ctx.id(s))).is_some(),
            "progress" => {
                let p = o.get("progress").and_then(|x| x.as_str()).unwrap_or("needs-action");
                match want {
                    Value::Array(a) => a.iter().any(|x| x.as_str() == Some(p)),
                    _ => s == p,
                }
            }
            "keyword" => o.get("keywords").and_then(|k| k.get(s)).is_some(),
            "hasKeyword" => o.get("keywords").and_then(|k| k.get(s)).is_some(),
            "uid" => o.get("uid").and_then(|u| u.as_str()) == Some(s),
            "text" => text_has(&v, s),
            "title" => o.get("title").is_some_and(|t| text_has(t, s)),
            "description" => o.get("description").is_some_and(|t| text_has(t, s)),
            "location" => o.get("locations").is_some_and(|t| text_has(t, s)),
            "owner" | "attendee" | "participant" => o.get("participants").is_some_and(|t| text_has(t, s)),
            "name" => o.get("name").is_some_and(|t| text_has(t, s)),
            "email" => o.get("emails").is_some_and(|t| text_has(t, s)),
            "phone" => o.get("phones").is_some_and(|t| text_has(t, s)),
            "organization" => o.get("organizations").is_some_and(|t| text_has(t, s)),
            "kind" => o.get("kind").and_then(|x| x.as_str()).unwrap_or("individual") == s,
            "hasMember" => o.get("members").and_then(|m| m.get(s)).is_some(),
            "before" | "after" => true, // checked with the event's occurrences below
            other => return Err(MethodError("unsupportedFilter", format!("Unsupported filter {other}"))),
        };
        if !ok {
            return Ok(false);
        }
    }
    Ok(true)
}

/// The UTC range a time filter asks about.
fn time_range(f: &Value) -> (Option<chrono::DateTime<chrono::Utc>>, Option<chrono::DateTime<chrono::Utc>>) {
    let parse = |k: &str| {
        let s = f.get(k)?.as_str()?;
        chrono::DateTime::parse_from_rfc3339(s).ok().map(|d| d.with_timezone(&chrono::Utc)).or_else(|| jscal::to_utc(s.trim_end_matches('Z'), None))
    };
    (parse("after"), parse("before"))
}

/// Objects matching a query, sorted, as (id, sort key) pairs.
async fn run_query(ctx: &mut Ctx, kind: Kind, args: &Value) -> Result<Vec<String>, MethodError> {
    let p = principal(ctx).await?;
    let filter = args.get("filter").cloned().unwrap_or(Value::Null);
    let (after, before) = time_range(&filter);
    let mut hits: Vec<(String, String, i64)> = vec![];
    for (c, n) in objects(ctx, &p, kind).await? {
        if kind == Kind::Event && (after.is_some() || before.is_some()) {
            let rs = after.unwrap_or(chrono::DateTime::<chrono::Utc>::MIN_UTC);
            let re = before.unwrap_or(chrono::DateTime::<chrono::Utc>::MAX_UTC);
            // Prefilter on stored bounds, then check occurrences.
            if n.dtstart.is_some_and(|s| s >= re.timestamp()) || n.dtend.is_some_and(|e| e <= rs.timestamp()) {
                continue;
            }
            let Ok(text) = store::read(&ctx.state, &n).await else { continue };
            let Ok(cal) = ical::parse(&text) else { continue };
            let hit = cal.comps.iter().filter(|x| x.name == "VEVENT" || x.name == "VTODO").any(|x| ical::in_range(&cal, x, rs, re));
            if !hit {
                continue;
            }
        }
        let Some(o) = object_json(ctx, kind, c, &n).await else { continue };
        if !filter.is_null() && !matches(&o, &filter, ctx)? {
            continue;
        }
        if kind == Kind::Task && (after.is_some() || before.is_some()) {
            let when = o.get("due").or(o.get("start")).and_then(|d| d.as_str()).and_then(|d| jscal::to_utc(d, o.get("timeZone").and_then(|z| z.as_str())));
            let Some(w) = when else { continue };
            if after.is_some_and(|a| w < a) || before.is_some_and(|b| w >= b) {
                continue;
            }
        }
        let key = if kind == Kind::Task {
            match args.get("sort").and_then(|v| v.as_array()).and_then(|a| a.first()).and_then(|s| s.get("property")).and_then(|v| v.as_str()) {
                Some("title") => o.get("title").and_then(|s| s.as_str()).unwrap_or("").to_lowercase(),
                Some("priority") => format!("{:02}", o.get("priority").and_then(|p| p.as_u64()).filter(|p| *p > 0).unwrap_or(10)),
                Some("start") => o.get("start").and_then(|s| s.as_str()).unwrap_or("").to_string(),
                _ => o.get("due").and_then(|s| s.as_str()).map(String::from).unwrap_or_else(|| "~".into()),
            }
        } else if kind == Kind::Event {
            o.get("start").and_then(|s| s.as_str()).unwrap_or("").to_string()
        } else {
            o.get("name").and_then(|x| x["full"].as_str()).unwrap_or("").to_lowercase()
        };
        hits.push((format!("{}{}", kind.prefix(), n.id), key, n.updated_at));
    }
    if kind == Kind::Card {
        for (id, _, text) in dir_book(ctx, &p).await?.map(|b| b.cards).unwrap_or_default() {
            let Some(o) = dir_card_json(id, &text) else { continue };
            if !filter.is_null() && !matches(&o, &filter, ctx)? {
                continue;
            }
            let key = o.get("name").and_then(|x| x["full"].as_str()).unwrap_or("").to_lowercase();
            hits.push((format!("{DIR_CARD}{id}"), key, 0));
        }
    }
    let sort = args.get("sort").and_then(|v| v.as_array()).and_then(|a| a.first()).cloned();
    let asc = sort.as_ref().and_then(|s| s.get("isAscending")).and_then(|v| v.as_bool()).unwrap_or(true);
    match sort.as_ref().and_then(|s| s.get("property")).and_then(|v| v.as_str()) {
        None | Some("start" | "name" | "uid" | "due" | "title" | "priority") => hits.sort_by(|a, b| a.1.cmp(&b.1).then(a.0.cmp(&b.0))),
        Some("updated" | "created") => hits.sort_by_key(|h| h.2),
        Some(other) => return Err(MethodError("unsupportedSort", format!("Can't sort by {other}"))),
    }
    if !asc {
        hits.reverse();
    }
    Ok(hits.into_iter().map(|h| h.0).collect())
}

async fn query(ctx: &mut Ctx, kind: Kind, args: &Value) -> Result<Value, MethodError> {
    let ids = run_query(ctx, kind, args).await?;
    let total = ids.len();
    let mut position = args.get("position").and_then(|v| v.as_i64()).unwrap_or(0);
    if position < 0 {
        position = (total as i64 + position).max(0);
    }
    if let Some(anchor) = args.get("anchor").and_then(|v| v.as_str()) {
        let a = ctx.id(anchor);
        let i = ids.iter().position(|x| *x == a).ok_or(MethodError("anchorNotFound", "Anchor not in results.".into()))? as i64;
        position = (i + args.get("anchorOffset").and_then(|v| v.as_i64()).unwrap_or(0)).max(0);
    }
    let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(10_000).min(10_000) as usize;
    let page: Vec<String> = ids.into_iter().skip(position as usize).take(limit).collect();
    let qs = if kind == Kind::Card { contacts_state(ctx).await? } else { state_str(ctx).await? };
    let mut out = json!({"accountId": account_id(&ctx.account), "queryState": qs, "canCalculateChanges": true, "position": position, "ids": page});
    if args.get("calculateTotal").and_then(|v| v.as_bool()).unwrap_or(false) {
        out["total"] = json!(total);
    }
    Ok(out)
}

/// Like Email/queryChanges: what changed since then is removed and, if it
/// still matches, added at its current index (RFC 8620 5.6 allows it).
async fn query_changes(ctx: &mut Ctx, kind: Kind, args: &Value) -> Result<Value, MethodError> {
    let since_s = args.get("sinceQueryState").and_then(|v| v.as_str()).ok_or_else(|| MethodError::invalid("sinceQueryState is required"))?;
    let (since, dir_since) = split_state(since_s).ok_or_else(|| MethodError("cannotCalculateChanges", "Unknown state.".into()))?;
    let Some((rows, _, more)) = ctx.state.db.changes_since(ctx.account.id, kind.type_name(), since, 50_000).await? else {
        return Err(MethodError("cannotCalculateChanges", "State too old; run the query again.".into()));
    };
    if more {
        return Err(MethodError("cannotCalculateChanges", "Too many changes; run the query again.".into()));
    }
    let mut removed: Vec<String> = vec![];
    for (id, _) in rows {
        let s = format!("{}{id}", kind.prefix());
        if !removed.contains(&s) {
            removed.push(s);
        }
    }
    if kind == Kind::Card && ctx.state.settings().directory.enabled {
        for (person, _) in ctx.state.db.directory_changes_since(ctx.account.id, dir_since).await? {
            removed.push(format!("{DIR_CARD}{person}"));
        }
    }
    let ids = run_query(ctx, kind, args).await?;
    let up_to = args.get("upToId").and_then(|v| v.as_str()).map(|s| ctx.id(s));
    let cutoff = up_to.and_then(|u| ids.iter().position(|i| *i == u)).unwrap_or(usize::MAX);
    let added: Vec<Value> = ids.iter().enumerate().filter(|(i, id)| *i <= cutoff && removed.contains(id)).map(|(i, id)| json!({"id": id, "index": i})).collect();
    let max = args.get("maxChanges").and_then(|v| v.as_u64()).unwrap_or(u64::MAX) as usize;
    if removed.len() + added.len() > max {
        return Err(MethodError("tooManyChanges", "More changes than maxChanges.".into()));
    }
    let nqs = if kind == Kind::Card { contacts_state(ctx).await? } else { state_str(ctx).await? };
    let mut out = json!({"accountId": account_id(&ctx.account), "oldQueryState": since_s, "newQueryState": nqs, "removed": removed, "added": added});
    if args.get("calculateTotal").and_then(|v| v.as_bool()).unwrap_or(false) {
        out["total"] = json!(ids.len());
    }
    Ok(out)
}

/// Apply an RFC 8620 PatchObject ("a/b/c": value) to a JSON object.
fn apply_patch(base: &mut Map<String, Value>, patch: &Map<String, Value>) -> Result<(), String> {
    for (path, v) in patch {
        let parts: Vec<String> = path.split('/').map(|s| s.replace("~1", "/").replace("~0", "~")).collect();
        let mut cur = &mut *base;
        for (i, key) in parts.iter().enumerate() {
            if i + 1 == parts.len() {
                if v.is_null() {
                    cur.remove(key);
                } else {
                    cur.insert(key.clone(), v.clone());
                }
            } else {
                let next = cur.entry(key.clone()).or_insert_with(|| json!({}));
                if !next.is_object() {
                    *next = json!({});
                }
                cur = next.as_object_mut().ok_or("invalid patch path")?;
            }
        }
    }
    Ok(())
}

/// The collection named by calendarIds/addressBookIds (exactly one).
fn target_collection(kind: Kind, o: &Map<String, Value>, colls: &[Node], ctx: &Ctx) -> Option<Node> {
    let (key, prefix) = kind.membership();
    match o.get(key).and_then(|v| v.as_object()) {
        Some(m) => {
            let on: Vec<&String> = m.iter().filter(|(_, v)| v.as_bool().unwrap_or(false)).map(|(k, _)| k).collect();
            if on.len() != 1 {
                return None;
            }
            let id = num_id(&ctx.id(on[0]), prefix)?;
            colls.iter().find(|c| c.id == id).cloned()
        }
        None => colls.first().cloned(),
    }
}

async fn write_object(ctx: &Ctx, p: &Principal, kind: Kind, coll: &Node, existing: Option<&Node>, o: &Map<String, Value>, schedule: bool) -> Result<Result<Node, Value>, MethodError> {
    let current = match existing {
        Some(n) => ical::parse(&store::read(&ctx.state, n).await?).ok(),
        None => None,
    };
    let comp = match kind {
        Kind::Event => jscal::apply_jscalendar(current.as_ref(), o),
        Kind::Task => super::tasks::apply_jstask(current.as_ref(), o),
        _ => jscal::apply_jscontact(current.as_ref(), o),
    };
    let comp = match comp {
        Ok(c) => c,
        Err(e) => return Ok(Err(set_error("invalidProperties", e))),
    };
    // sendSchedulingMessages: the server tells the participants (RFC 6638).
    let comp = if schedule && kind == Kind::Event && crate::dav::itip::on(&ctx.state) {
        match crate::dav::itip::on_change(&ctx.state, p, crate::dav::itip::Change { old: current.as_ref(), new: Some(&comp), no_reply: false }).await {
            Ok(Some(c)) => c,
            Ok(None) => comp,
            Err(e) => {
                tracing::warn!("scheduling: {e:#}");
                comp
            }
        }
    } else {
        comp
    };
    let text = ical::serialize(&comp);
    // A move to another collection: store there, then remove the old one.
    let name = existing.filter(|e| e.parent == coll.path).map(|e| e.name().to_string()).unwrap_or_else(|| {
        let uid = comp.comps.iter().find_map(|c| c.prop("UID")).or(comp.prop("UID")).map(|u| u.value.clone()).unwrap_or_default();
        let safe: String = uid.chars().filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '@')).take(100).collect();
        format!("{}.{}", if safe.is_empty() { uuid::Uuid::new_v4().to_string() } else { safe }, if kind.home() == "calendars" { "ics" } else { "vcf" })
    });
    let path = format!("{}/{name}", coll.path);
    match store::put(&ctx.state, p, &path, text.as_bytes()).await? {
        Ok(n) => {
            if let Some(e) = existing.filter(|e| e.parent != coll.path) {
                store::delete(&ctx.state, p, &e.path).await?;
            }
            Ok(Ok(n))
        }
        Err(e) if e == "overQuota" => Ok(Err(set_error("overQuota", "Not enough storage"))),
        Err(e) => Ok(Err(set_error("invalidProperties", e))),
    }
}

async fn set(ctx: &mut Ctx, kind: Kind, args: &Value) -> R {
    let name = format!("{}/set", kind.type_name());
    let p = principal(ctx).await?;
    let contacts = kind.home() == "addressbooks";
    let old_state = if contacts { contacts_state(ctx).await? } else { state_str(ctx).await? };
    if let Some(s) = args.get("ifInState").and_then(|v| v.as_str()) {
        // The directory can't be written here, so only the account's part counts.
        let own = |x: &str| x.split('.').next().unwrap_or(x).to_string();
        if own(s) != own(&old_state) {
            return Err(MethodError("stateMismatch", "The state has changed.".into()));
        }
    }
    let (mut created, mut not_created) = (Map::new(), Map::new());
    let (mut updated, mut not_updated) = (Map::new(), Map::new());
    let (mut destroyed, mut not_destroyed) = (vec![], Map::new());
    let colls = collections(ctx, &p, kind).await?;
    let schedule = args.get("sendSchedulingMessages").and_then(|v| v.as_bool()).unwrap_or(false);
    if let Some(c) = args.get("create").and_then(|v| v.as_object()) {
        for (cid, obj) in c {
            let Some(o) = obj.as_object() else {
                not_created.insert(cid.clone(), set_error("invalidProperties", "not an object"));
                continue;
            };
            if kind.collection() {
                let label = o.get("name").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
                if label.is_empty() {
                    not_created.insert(cid.clone(), set_error("invalidProperties", "name is required"));
                    continue;
                }
                let mut props = Map::new();
                props.insert("displayname".into(), json!(label));
                if let Some(d) = o.get("description").and_then(|v| v.as_str()) {
                    props.insert("description".into(), json!(d));
                }
                if let Some(col) = o.get("color").and_then(|v| v.as_str()) {
                    props.insert("color".into(), json!(col));
                }
                if kind == Kind::Calendar {
                    props.insert("components".into(), json!("VEVENT,VTODO"));
                }
                if kind == Kind::TaskList {
                    props.insert("components".into(), json!("VTODO"));
                }
                let path = format!("{}/{}", kind.home(), uuid::Uuid::new_v4().simple());
                store::make_collection(&ctx.state, &p, &path, if kind.home() == "calendars" { "calendar" } else { "addressbook" }, &props).await?;
                let n = ctx.state.db.dav_node(p.id, &path).await?.ok_or_else(|| anyhow::anyhow!("collection vanished"))?;
                crate::dav::jmap_change(&ctx.state, p.id, &n, "c").await;
                let id = format!("{}{}", kind.prefix(), n.id);
                ctx.created.insert(cid.clone(), id.clone());
                created.insert(cid.clone(), json!({"id": id, "myRights": if kind == Kind::Calendar { rights_calendar() } else { json!({"mayRead": true, "mayWrite": true, "mayShare": false, "mayDelete": true}) }}));
                continue;
            }
            // Resolve "#creationId" references to collections made above.
            let mut o = o.clone();
            for key in ["calendarIds", "addressBookIds", "taskListIds"] {
                if let Some(m) = o.get(key).and_then(|v| v.as_object()).cloned() {
                    o.insert(key.into(), Value::Object(m.into_iter().map(|(k, v)| (ctx.id(&k), v)).collect()));
                }
            }
            if o.get("addressBookIds").and_then(|m| m.get(DIR_BOOK)).is_some() {
                not_created.insert(cid.clone(), set_error("forbidden", "The directory is read-only"));
                continue;
            }
            let colls = collections(ctx, &p, kind).await?;
            let Some(coll) = target_collection(kind, &o, &colls, ctx) else {
                not_created.insert(cid.clone(), set_error("invalidProperties", "Name exactly one calendar or address book"));
                continue;
            };
            match write_object(ctx, &p, kind, &coll, None, &o, schedule).await? {
                Ok(n) => {
                    let id = format!("{}{}", kind.prefix(), n.id);
                    ctx.created.insert(cid.clone(), id.clone());
                    let uid = object_json(ctx, kind, coll.id, &n).await.and_then(|j| j.get("uid").cloned()).unwrap_or(Value::Null);
                    created.insert(cid.clone(), json!({"id": id, "uid": uid, "blobId": format!("D{}", n.id)}));
                }
                Err(e) => {
                    not_created.insert(cid.clone(), e);
                }
            }
        }
    }
    if let Some(u) = args.get("update").and_then(|v| v.as_object()) {
        for (id, patch) in u {
            let id = ctx.id(id);
            if is_dir_id(&id) || patch.get("addressBookIds").and_then(|m| m.get(DIR_BOOK)).is_some() || patch.get(format!("addressBookIds/{DIR_BOOK}")).is_some() {
                not_updated.insert(id, set_error("forbidden", "The directory is read-only"));
                continue;
            }
            let Some(patch) = patch.as_object() else {
                not_updated.insert(id, set_error("invalidPatch", "not an object"));
                continue;
            };
            let Some(n) = num_id(&id, kind.prefix()) else {
                not_updated.insert(id, set_error("notFound", "No such object"));
                continue;
            };
            if kind.collection() {
                let Some(c) = colls.iter().find(|c| c.id == n) else {
                    not_updated.insert(id, set_error("notFound", "No such collection"));
                    continue;
                };
                let mut props = c.props.clone();
                // RFC 9670 / JMAP Calendars: shareWith maps to the collection's ACL.
                if let Some(sw) = patch.get("shareWith") {
                    match crate::dav::share::set_share_with(&ctx.state, &p, c, sw).await? {
                        Ok(()) => {}
                        Err(e) => {
                            not_updated.insert(id, set_error("invalidProperties", e));
                            continue;
                        }
                    }
                }
                for (k, v) in patch {
                    let key = match k.as_str() {
                        "name" => "displayname",
                        "description" => "description",
                        "color" => "color",
                        "sortOrder" => "order",
                        _ => continue,
                    };
                    match v {
                        Value::Null => {
                            props.remove(key);
                        }
                        Value::Number(x) => {
                            props.insert(key.into(), json!(x.to_string()));
                        }
                        other => {
                            props.insert(key.into(), other.clone());
                        }
                    }
                }
                ctx.state.db.dav_set_props(c.id, &props).await?;
                crate::dav::jmap_change(&ctx.state, p.id, c, "u").await;
                updated.insert(id, Value::Null);
                continue;
            }
            let objs = objects(ctx, &p, kind).await?;
            let Some((c, node)) = objs.into_iter().find(|(_, x)| x.id == n) else {
                not_updated.insert(id, set_error("notFound", "No such object"));
                continue;
            };
            let Some(mut current) = object_json(ctx, kind, c, &node).await else {
                not_updated.insert(id, set_error("notFound", "Unreadable"));
                continue;
            };
            let mut patch = patch.clone();
            for key in ["calendarIds", "addressBookIds", "taskListIds"] {
                if let Some(m) = patch.get(key).and_then(|v| v.as_object()).cloned() {
                    patch.insert(key.into(), Value::Object(m.into_iter().map(|(k, v)| (ctx.id(&k), v)).collect()));
                }
            }
            if let Err(e) = apply_patch(&mut current, &patch) {
                not_updated.insert(id, set_error("invalidPatch", e));
                continue;
            }
            let colls = collections(ctx, &p, kind).await?;
            let Some(coll) = target_collection(kind, &current, &colls, ctx) else {
                not_updated.insert(id, set_error("invalidProperties", "Name exactly one calendar or address book"));
                continue;
            };
            match write_object(ctx, &p, kind, &coll, Some(&node), &current, schedule).await? {
                Ok(n) if n.id != node.id => {
                    // Moved to another collection: a new resource there.
                    updated.insert(id, json!({"id": format!("{}{}", kind.prefix(), n.id)}));
                }
                Ok(_) => {
                    updated.insert(id, Value::Null);
                }
                Err(e) => {
                    not_updated.insert(id, e);
                }
            }
        }
    }
    if let Some(d) = args.get("destroy").and_then(|v| v.as_array()) {
        let remove_contents = args.get("onDestroyRemoveEvents").or(args.get("onDestroyRemoveContents")).or(args.get("onDestroyRemoveTasks")).and_then(|v| v.as_bool()).unwrap_or(false);
        for id in d.iter().filter_map(|v| v.as_str()).map(|s| ctx.id(s)) {
            if is_dir_id(&id) {
                not_destroyed.insert(id, set_error("forbidden", "The directory is read-only"));
                continue;
            }
            let n = num_id(&id, kind.prefix()).unwrap_or(-1);
            let node = if kind.collection() {
                colls.iter().find(|c| c.id == n).cloned()
            } else {
                objects(ctx, &p, kind).await?.into_iter().find(|(_, x)| x.id == n).map(|x| x.1)
            };
            let Some(node) = node else {
                not_destroyed.insert(id, set_error("notFound", "No such object"));
                continue;
            };
            if kind.collection() && !remove_contents && !ctx.state.db.dav_children(p.id, &node.path).await?.is_empty() {
                not_destroyed.insert(id, set_error(match kind { Kind::Calendar => "calendarHasEvent", Kind::TaskList => "taskListHasTask", _ => "addressBookHasContents" }, "It isn't empty"));
                continue;
            }
            let before = if schedule && kind == Kind::Event && crate::dav::itip::on(&ctx.state) { ical::parse(&store::read(&ctx.state, &node).await?).ok() } else { None };
            if store::delete(&ctx.state, &p, &node.path).await? {
                if let Some(old) = &before {
                    if let Err(e) = crate::dav::itip::on_change(&ctx.state, &p, crate::dav::itip::Change { old: Some(old), new: None, no_reply: false }).await {
                        tracing::warn!("scheduling: {e:#}");
                    }
                }
                destroyed.push(id);
            } else {
                not_destroyed.insert(id, set_error("forbidden", "Can't be removed"));
            }
        }
    }
    Ok(vec![(
        name,
        json!({"accountId": account_id(&ctx.account), "oldState": old_state, "newState": if contacts { contacts_state(ctx).await? } else { state_str(ctx).await? },
            "created": created, "notCreated": not_created, "updated": updated, "notUpdated": not_updated,
            "destroyed": destroyed, "notDestroyed": not_destroyed}),
    )])
}

/// CalendarEvent/copy and ContactCard/copy: copies within this account
/// (the only account a sign-in reaches here).
async fn copy(ctx: &mut Ctx, kind: Kind, args: &Value) -> Result<Value, MethodError> {
    let from = args.get("fromAccountId").and_then(|v| v.as_str()).unwrap_or("");
    if from != account_id(&ctx.account) {
        return Err(MethodError("fromAccountNotFound", "Only this account can be copied from.".into()));
    }
    let p = principal(ctx).await?;
    let (mut created, mut not_created) = (Map::new(), Map::new());
    let objs = objects(ctx, &p, kind).await?;
    let colls = collections(ctx, &p, kind).await?;
    for (cid, obj) in args.get("create").and_then(|v| v.as_object()).into_iter().flatten() {
        let src = obj.get("id").and_then(|v| v.as_str()).map(|s| ctx.id(s)).unwrap_or_default();
        let found = if kind == Kind::Card && src.starts_with(DIR_CARD) {
            // From the directory into one's own address book ("save contact").
            let cards = dir_book(ctx, &p).await?.map(|b| b.cards).unwrap_or_default();
            cards.into_iter().find(|c| format!("{DIR_CARD}{}", c.0) == src).and_then(|c| dir_card_json(c.0, &c.2)).map(|mut o| {
                o.remove("addressBookIds");
                o
            })
        } else {
            match num_id(&src, kind.prefix()).and_then(|x| objs.iter().find(|(_, o)| o.id == x)) {
                Some((c, n)) => object_json(ctx, kind, *c, n).await,
                None => None,
            }
        };
        let Some(mut o) = found else {
            not_created.insert(cid.clone(), set_error("notFound", "No such object"));
            continue;
        };
        if let Some(extra) = obj.as_object() {
            for (k, v) in extra.iter().filter(|(k, _)| *k != "id") {
                o.insert(k.clone(), v.clone());
            }
        }
        // A copy is a new object: a new UID.
        o.insert("uid".into(), json!(uuid::Uuid::new_v4().to_string()));
        if o.get("addressBookIds").and_then(|m| m.get(DIR_BOOK)).is_some() {
            not_created.insert(cid.clone(), set_error("forbidden", "The directory is read-only"));
            continue;
        }
        let Some(coll) = target_collection(kind, &o, &colls, ctx) else {
            not_created.insert(cid.clone(), set_error("invalidProperties", "Name exactly one calendar or address book"));
            continue;
        };
        match write_object(ctx, &p, kind, &coll, None, &o, false).await? {
            Ok(n) => {
                let id = format!("{}{}", kind.prefix(), n.id);
                ctx.created.insert(cid.clone(), id.clone());
                created.insert(cid.clone(), json!({"id": id}));
            }
            Err(e) => {
                not_created.insert(cid.clone(), e);
            }
        }
    }
    let st = state_str(ctx).await?;
    Ok(json!({"fromAccountId": from, "accountId": account_id(&ctx.account), "oldState": st, "newState": st, "created": created, "notCreated": not_created}))
}

/// CalendarEvent/parse: iCalendar blobs (an invitation's attachment) as events.
async fn event_parse(ctx: &mut Ctx, args: &Value) -> Result<Value, MethodError> {
    let ids: Vec<String> = args.get("blobIds").and_then(|v| v.as_array()).into_iter().flatten().filter_map(|x| x.as_str().map(|s| ctx.id(s))).collect();
    let (mut parsed, mut not_parsable, mut not_found) = (Map::new(), vec![], vec![]);
    for id in ids {
        let Some(raw) = super::mail::blob_bytes(&ctx.state, &ctx.account, &id).await? else {
            not_found.push(id);
            continue;
        };
        let Ok(cal) = ical::parse(&String::from_utf8_lossy(&raw)) else {
            not_parsable.push(id);
            continue;
        };
        // One event per UID.
        let mut uids: Vec<String> = vec![];
        for c in cal.comps.iter().filter(|c| c.name == "VEVENT" || c.name == "VTODO") {
            if let Some(u) = c.prop("UID").map(|u| u.value.clone()) {
                if !uids.contains(&u) {
                    uids.push(u);
                }
            }
        }
        let events: Vec<Value> = uids
            .iter()
            .filter_map(|u| {
                let one = ical::Comp { comps: cal.comps.iter().filter(|c| c.prop("UID").map(|x| &x.value) == Some(u) || c.name == "VTIMEZONE").cloned().collect(), ..cal.clone() };
                jscal::to_jscalendar(&one).map(Value::Object)
            })
            .collect();
        if events.is_empty() {
            not_parsable.push(id);
        } else {
            parsed.insert(id, if events.len() == 1 { events.into_iter().next().unwrap() } else { Value::Array(events) });
        }
    }
    Ok(json!({"accountId": account_id(&ctx.account), "parsed": parsed, "notParsable": not_parsable, "notFound": not_found}))
}

// ------------------------------------------------------------------ principals

fn principal_json(a: &crate::db::Account) -> Value {
    json!({"id": format!("P{}", a.id), "type": "individual", "name": if a.display_name.is_empty() { a.email.clone() } else { a.display_name.clone() },
        "description": Value::Null, "email": a.email, "timeZone": Value::Null, "capabilities": {}, "accounts": {account_id(a): {}}})
}

async fn principal_get(ctx: &mut Ctx, args: &Value) -> Result<Value, MethodError> {
    let ids = ids_arg(ctx, args)?;
    let lookups = ctx.state.settings().dav.free_busy_lookup;
    let all: Vec<crate::db::Account> = if lookups {
        ctx.state.db.list_accounts().await?.into_iter().filter(|a| a.active).collect()
    } else {
        vec![ctx.account.clone()]
    };
    let (mut list, mut nf) = (vec![], vec![]);
    match ids {
        None => list = all.iter().map(principal_json).collect(),
        Some(ids) => {
            for id in ids {
                match num_id(&id, 'P').and_then(|n| all.iter().find(|a| a.id == n)) {
                    Some(a) => list.push(principal_json(a)),
                    None => nf.push(id),
                }
            }
        }
    }
    Ok(json!({"accountId": account_id(&ctx.account), "state": state_str(ctx).await?, "list": list, "notFound": nf}))
}

async fn principal_query(ctx: &mut Ctx, args: &Value) -> Result<Value, MethodError> {
    let f = args.get("filter").cloned().unwrap_or(Value::Null);
    let lookups = ctx.state.settings().dav.free_busy_lookup;
    let mut ids = vec![];
    for a in ctx.state.db.list_accounts().await?.into_iter().filter(|a| a.active) {
        if !lookups && a.id != ctx.account.id {
            continue;
        }
        if let Some(e) = f.get("email").and_then(|v| v.as_str()) {
            let owns = a.email.eq_ignore_ascii_case(e) || crate::submit::owns_address(&ctx.state, &a, &e.to_ascii_lowercase()).await;
            if !owns {
                continue;
            }
        }
        if let Some(t) = f.get("text").or(f.get("name")).and_then(|v| v.as_str()) {
            let t = t.to_lowercase();
            if !a.email.to_lowercase().contains(&t) && !a.display_name.to_lowercase().contains(&t) {
                continue;
            }
        }
        ids.push(format!("P{}", a.id));
    }
    let total = ids.len();
    let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(1000) as usize;
    let ids: Vec<String> = ids.into_iter().take(limit).collect();
    let mut out = json!({"accountId": account_id(&ctx.account), "queryState": state_str(ctx).await?, "canCalculateChanges": false, "position": 0, "ids": ids});
    if args.get("calculateTotal").and_then(|v| v.as_bool()).unwrap_or(false) {
        out["total"] = json!(total);
    }
    Ok(out)
}

/// Principal/set: only one's own name and description.
async fn principal_set(ctx: &mut Ctx, args: &Value) -> Result<Value, MethodError> {
    let st = state_str(ctx).await?;
    let (mut updated, mut not_updated) = (Map::new(), Map::new());
    for (id, patch) in args.get("update").and_then(|v| v.as_object()).into_iter().flatten() {
        if num_id(id, 'P') != Some(ctx.account.id) {
            not_updated.insert(id.clone(), set_error("forbidden", "Only your own entry can change"));
            continue;
        }
        let mut a = ctx.account.clone();
        if let Some(n) = patch.get("name").and_then(|v| v.as_str()) {
            a.display_name = n.chars().filter(|c| !c.is_control()).take(200).collect();
        }
        ctx.state.db.update_account(&a).await?;
        ctx.account = a;
        updated.insert(id.clone(), Value::Null);
    }
    let mut nc = Map::new();
    for (cid, _) in args.get("create").and_then(|v| v.as_object()).into_iter().flatten() {
        nc.insert(cid.clone(), set_error("forbidden", "Principals are made by the administrator"));
    }
    Ok(json!({"accountId": account_id(&ctx.account), "oldState": st, "newState": state_str(ctx).await?, "created": {}, "notCreated": nc,
        "updated": updated, "notUpdated": not_updated, "destroyed": [], "notDestroyed": {}}))
}

/// Principal/getAvailability: busy periods, as the scheduling outbox gives.
async fn availability(ctx: &mut Ctx, args: &Value) -> Result<Value, MethodError> {
    let id = args.get("id").and_then(|v| v.as_str()).unwrap_or("");
    let n = num_id(id, 'P').ok_or(MethodError("notFound", "No such principal".into()))?;
    if n != ctx.account.id && !ctx.state.settings().dav.free_busy_lookup {
        return Err(MethodError("forbidden", "Availability isn't shared here".into()));
    }
    let Some(a) = ctx.state.db.get_account(n).await?.filter(|a| a.active) else { return Err(MethodError("notFound", "No such principal".into())) };
    let parse = |k: &str| args.get(k).and_then(|v| v.as_str()).and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok()).map(|d| d.with_timezone(&chrono::Utc));
    let (Some(rs), Some(re)) = (parse("utcStart"), parse("utcEnd")) else { return Err(MethodError::invalid("utcStart and utcEnd are required")) };
    if re <= rs || re - rs > chrono::Duration::days(370) {
        return Err(MethodError::invalid("The range must be positive and at most a year"));
    }
    let Some(p) = store::principal(&ctx.state, &a).await? else { return Err(MethodError("notFound", "No calendars".into())) };
    let mut list = vec![];
    for cal in ctx.state.db.dav_children(p.id, "calendars").await?.into_iter().filter(|c| c.collection && c.is_calendar()) {
        if cal.prop_str("transp").is_some_and(|t| t.contains("transparent")) {
            continue;
        }
        for node in ctx.state.db.dav_children(p.id, &cal.path).await?.into_iter().filter(|x| !x.collection) {
            let Ok(text) = store::read(&ctx.state, &node).await else { continue };
            let Ok(obj) = ical::parse(&text) else { continue };
            for (s, e, kind) in ical::busy(&obj, rs, re) {
                let busy = match kind.as_str() {
                    "BUSY-TENTATIVE" => "tentative",
                    "BUSY-UNAVAILABLE" => "unavailable",
                    _ => "confirmed",
                };
                list.push(json!({"utcStart": s.format("%Y-%m-%dT%H:%M:%SZ").to_string(), "utcEnd": e.format("%Y-%m-%dT%H:%M:%SZ").to_string(), "busyStatus": busy, "event": Value::Null}));
            }
        }
    }
    // RFC 7953: hours outside the account's availability are busy.
    if let Some(a) = ctx.state.db.dav_node(p.id, crate::dav::itip::INBOX).await?.and_then(|n| n.prop_str("availability")) {
        if let Ok(cal) = ical::parse(&a) {
            for (s, e, _) in ical::availability_busy(&cal, rs, re) {
                list.push(json!({"utcStart": s.format("%Y-%m-%dT%H:%M:%SZ").to_string(), "utcEnd": e.format("%Y-%m-%dT%H:%M:%SZ").to_string(), "busyStatus": "unavailable", "event": Value::Null}));
            }
        }
    }
    list.sort_by(|a, b| a["utcStart"].as_str().cmp(&b["utcStart"].as_str()));
    Ok(json!({"accountId": account_id(&ctx.account), "list": list}))
}
