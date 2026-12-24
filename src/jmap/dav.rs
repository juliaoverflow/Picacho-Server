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
use crate::dav::share::Access;
use crate::dav::{ical, personal, store, Node, Principal};
use serde_json::{json, Map, Value};
use std::collections::HashMap;

mod occurrences;
mod remembered_queries;

pub(crate) use remembered_queries::RememberedQueries;

type R = Result<Vec<(String, Value)>, MethodError>;

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Kind {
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
    pub(super) fn of(name: &str) -> Option<Kind> {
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
    pub(super) fn prefix(self) -> char {
        match self {
            Kind::Calendar => 'c',
            Kind::Event => 'v',
            Kind::Book => 'b',
            Kind::Card => 'k',
            Kind::TaskList => 'l',
            Kind::Task => 'x',
        }
    }
    pub(super) fn type_name(self) -> &'static str {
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

pub(super) async fn principal(ctx: &Ctx) -> Result<Principal, MethodError> {
    store::principal(&ctx.state, &ctx.account).await?.ok_or_else(|| MethodError("accountNotSupportedByMethod", "Calendars and contacts aren't on for this account.".into()))
}

/// The component a calendar must take to be listed as a kind's collection:
/// Calendars (and their events) are the calendars that take VEVENTs, task
/// lists (and their tasks) those that take VTODOs. VJOURNAL-only calendars
/// (notes) are neither.
fn required_component(kind: Kind) -> Option<&'static str> {
    match kind {
        Kind::Calendar | Kind::Event => Some("VEVENT"),
        Kind::TaskList | Kind::Task => Some("VTODO"),
        Kind::Book | Kind::Card => None,
    }
}

// ---- shared accounts (src/jmap/shared.rs)
//
// In another's account the sign-in reaches only the calendars and address
// books shared with it: `collections` leaves out the rest, so everything
// built on it (objects, get, query, changes, set, copy) does too. What the
// grant allows is checked where something is written.

/// What the sign-in may do with collection `id` here: everything in its
/// own account; in a shared one, what it was granted (None: not shared).
fn access_of(ctx: &Ctx, id: i64) -> Option<Access> {
    match &ctx.view {
        None => Some(Access::ReadWrite),
        Some(v) => v.dav_access(id),
    }
}

/// Whether the sign-in may change what's in collection `id`.
fn may_write(ctx: &Ctx, id: i64) -> bool {
    access_of(ctx, id) == Some(Access::ReadWrite)
}

/// The principal whose own choices (isSubscribed, ...) apply: the sign-in's.
fn viewer(ctx: &Ctx, p: &Principal) -> i64 {
    ctx.view.as_ref().and_then(|v| v.me_principal).unwrap_or(p.id)
}

/// The sign-in's principal when this is another's account (a sharee).
async fn sharee(ctx: &Ctx) -> Result<Option<Principal>, MethodError> {
    match ctx.view.as_ref().and_then(|v| v.me_principal) {
        Some(id) => Ok(ctx.state.db.dav_principal_by_id(id).await?),
        None => Ok(None),
    }
}

/// Whether the sign-in is a delegate who runs the calendars here
/// (src/dav/manage.rs): task lists are calendars, address books aren't.
fn manages(ctx: &Ctx, kind: Kind) -> bool {
    kind.home() == "calendars" && ctx.view.as_ref().is_some_and(|v| v.manages_calendars())
}

/// The error for writing where the grant only lets one read.
fn read_only_here() -> Value {
    set_error("forbidden", "This is shared with you to read only")
}

/// Tell the owner of a shared calendar what the sign-in changed in it
/// (CalendarEventNotification or TaskNotification), as over CalDAV.
async fn announce(ctx: &Ctx, p: &Principal, path: &str, what: &str, text: &str) -> Result<(), MethodError> {
    if let Some(me) = sharee(ctx).await? {
        crate::dav::share::announce_change_by(&ctx.state, p, &me, path, what, text).await;
    }
    Ok(())
}

async fn collections(ctx: &Ctx, p: &Principal, kind: Kind) -> Result<Vec<Node>, MethodError> {
    let want = if kind.home() == "calendars" { "calendar" } else { "addressbook" };
    let comp = required_component(kind);
    Ok(ctx
        .state
        .db
        .dav_children(p.id, kind.home())
        .await?
        .into_iter()
        .filter(|n| n.collection && n.kind == want)
        .filter(|n| comp.is_none_or(|c| crate::dav::takes_component(n, c)))
        .filter(|n| access_of(ctx, n.id).is_some())
        .collect())
}

/// Whether an object of a collection is listed as `kind`: tasks are the
/// VTODOs; with JMAP for Tasks in use, calendar events leave them out;
/// VJOURNALs (notes), VAVAILABILITYs and VFREEBUSYs are neither events
/// nor tasks.
fn listed_as(kind: Kind, comp: &str, tasks_apart: bool) -> bool {
    let todo = comp.eq_ignore_ascii_case("VTODO");
    match kind {
        Kind::Task => todo,
        // Not notes (VJOURNAL), availability (VAVAILABILITY) or VFREEBUSY.
        Kind::Event => (comp.is_empty() || comp.eq_ignore_ascii_case("VEVENT") || todo) && !(todo && tasks_apart),
        _ => true,
    }
}

/// All objects of a kind, as `listed_as` picks them: one per resource
/// (RFC 5842: an event bound into several calendars is one event), with
/// the collections of this kind holding a binding of it and the binding it
/// is read through (the oldest). Its JMAP id is the resource's id, which
/// is the node's own for a resource bound once.
async fn objects(ctx: &Ctx, p: &Principal, kind: Kind) -> Result<Vec<(Vec<i64>, Node)>, MethodError> {
    let mut out: Vec<(Vec<i64>, Node)> = vec![];
    let mut at: HashMap<i64, usize> = HashMap::new();
    let tasks_apart = ctx.using.iter().any(|u| u == super::TASKS);
    for c in collections(ctx, p, kind).await? {
        for n in ctx.state.db.dav_children(p.id, &c.path).await?.into_iter().filter(|n| !n.collection && listed_as(kind, &n.comp, tasks_apart)) {
            match at.get(&n.resource_id) {
                Some(&i) => {
                    let (colls, rep) = &mut out[i];
                    if !colls.contains(&c.id) {
                        colls.push(c.id);
                    }
                    if n.id < rep.id {
                        *rep = n;
                    }
                }
                None => {
                    at.insert(n.resource_id, out.len());
                    out.push((vec![c.id], n));
                }
            }
        }
    }
    for (colls, _) in &mut out {
        colls.sort_unstable();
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
    // The directory is one's own view of the server, not shared.
    if ctx.view.is_some() || !ctx.state.settings().directory.enabled || ctx.state.db.dav_node(p.id, "addressbooks/directory").await?.is_some() {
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
    let base = base_state(ctx).await?;
    if ctx.view.is_some() || !ctx.state.settings().directory.enabled {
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

// ---- collection properties
//
// What JMAP says about a calendar, task list or address book is kept on its
// DAV node, where CalDAV and CardDAV see the same values: name, description,
// color and sortOrder are `displayname`, `calendar-description` /
// `addressbook-description`, `calendar-color` and `calendar-order`;
// timeZone is `calendar-timezone` (with `calendar-timezone-id`, RFC 7809);
// includeInAvailability is `schedule-calendar-transp` (RFC 6638 9.1:
// "none" is transparent, "all" and "attending" opaque, "attending" noted
// besides); the default alerts are the `default-alarm-*` properties
// (draft-daboo-valarm-extensions 9: VEVENT ones for calendars, VTODO ones
// for task lists). isSubscribed and isVisible have no DAV counterpart and
// are each person's own choice: kept per principal (`dav_user_props`) as
// `subscribed` and `visible`, present only when false. There, too, is what
// people a calendar or task list is shared with set for themselves
// (src/dav/personal.rs).
//
// isDefault: the calendar is the scheduling inbox's
// `schedule-default-calendar-URL` (RFC 6638 9.2, where invitations go);
// the task list and address book are noted on their home. Without a
// choice, it's the one made with the account, else the first.

/// The per-person properties isSubscribed and isVisible are kept in.
const SUBSCRIBED: &str = "subscribed";
const VISIBLE: &str = "visible";

/// Where the chosen default of a kind is noted: (node path, property).
fn default_pref(kind: Kind) -> (&'static str, &'static str) {
    match kind {
        Kind::Calendar | Kind::Event => (crate::dav::itip::INBOX, "default-calendar"),
        Kind::TaskList | Kind::Task => ("calendars", "default-tasklist"),
        Kind::Book | Kind::Card => ("addressbooks", "default-addressbook"),
    }
}

/// The collection of a kind made with the account.
fn builtin_default(kind: Kind) -> &'static str {
    if kind.home() == "calendars" {
        "calendars/default"
    } else {
        "addressbooks/contacts"
    }
}

/// The path of the default a principal chose for a kind, if any.
async fn chosen_default(ctx: &Ctx, p: &Principal, kind: Kind) -> Result<Option<String>, MethodError> {
    let (node, prop) = default_pref(kind);
    Ok(ctx.state.db.dav_node(p.id, node).await?.and_then(|n| n.prop_str(prop)))
}

/// The id of the default among `colls` (collections of `kind`).
fn default_in(kind: Kind, colls: &[Node], chosen: Option<&str>) -> Option<i64> {
    crate::dav::pick_default(colls, chosen, builtin_default(kind)).map(|c| c.id)
}

/// Make `coll` the default of its kind (`onSuccessSetIsDefault`).
async fn set_default(ctx: &Ctx, p: &Principal, kind: Kind, coll: &Node) -> Result<(), MethodError> {
    let (node, prop) = default_pref(kind);
    let Some(n) = ctx.state.db.dav_node(p.id, node).await? else { return Ok(()) };
    if n.prop_str(prop).as_deref() == Some(coll.path.as_str()) {
        return Ok(());
    }
    let mut props = n.props.clone();
    props.insert(prop.into(), json!(coll.path));
    ctx.state.db.dav_set_props(n.id, &props).await?;
    let _ = ctx.state.db.dav_change(n.id, "", false).await;
    Ok(())
}

/// Notes that a kind's default is another collection than `before`: both
/// changed, for Calendar/changes and the like.
async fn default_moved(ctx: &Ctx, p: &Principal, kind: Kind, colls: &[Node], before: Option<i64>) -> Result<(), MethodError> {
    let after = default_in(kind, colls, chosen_default(ctx, p, kind).await?.as_deref());
    for c in colls.iter().filter(|c| after != before && (Some(c.id) == after || Some(c.id) == before)) {
        crate::dav::jmap_collection_updated(&ctx.state, p.id, c).await;
    }
    Ok(())
}

/// The id of the calendar with `isDefault` (none in another's account),
/// for CalendarPreferences.
pub(super) async fn default_calendar(ctx: &Ctx, p: &Principal) -> Result<Option<String>, MethodError> {
    if ctx.view.is_some() {
        return Ok(None);
    }
    let colls = collections(ctx, p, Kind::Calendar).await?;
    Ok(default_in(Kind::Calendar, &colls, chosen_default(ctx, p, Kind::Calendar).await?.as_deref()).map(|n| format!("c{n}")))
}

/// Whether `id` is one of the account's calendars.
pub(super) async fn has_calendar(ctx: &Ctx, p: &Principal, id: &str) -> Result<bool, MethodError> {
    let id = num_id(id, 'c');
    Ok(collections(ctx, p, Kind::Calendar).await?.iter().any(|c| Some(c.id) == id))
}

/// Makes calendar `id` the default, or (None) leaves it to the server.
pub(super) async fn set_default_calendar(ctx: &Ctx, p: &Principal, id: Option<&str>) -> Result<(), MethodError> {
    let colls = collections(ctx, p, Kind::Calendar).await?;
    let before = default_in(Kind::Calendar, &colls, chosen_default(ctx, p, Kind::Calendar).await?.as_deref());
    match id {
        Some(id) => {
            if let Some(c) = colls.iter().find(|c| Some(c.id) == num_id(id, 'c')) {
                set_default(ctx, p, Kind::Calendar, c).await?;
            }
        }
        None => {
            let (node, prop) = default_pref(Kind::Calendar);
            if let Some(mut n) = ctx.state.db.dav_node(p.id, node).await?.filter(|n| n.props.contains_key(prop)) {
                n.props.remove(prop);
                ctx.state.db.dav_set_props(n.id, &n.props).await?;
                let _ = ctx.state.db.dav_change(n.id, "", false).await;
            }
        }
    }
    default_moved(ctx, p, Kind::Calendar, &colls, before).await
}

/// The longest name, description and color a collection takes.
const MAX_NAME: usize = 255;
const MAX_DESCRIPTION: usize = 16 * 1024;
const MAX_COLOR: usize = 64;

/// The collection properties a client may set, per kind.
fn writable_props(kind: Kind) -> &'static [&'static str] {
    match kind {
        Kind::Calendar => &["name", "description", "color", "sortOrder", "isSubscribed", "isVisible", "includeInAvailability", "timeZone", "defaultAlertsWithTime", "defaultAlertsWithoutTime"],
        Kind::TaskList => &["name", "description", "color", "sortOrder", "isSubscribed", "isVisible", "timeZone", "defaultAlertsWithTime", "defaultAlertsWithoutTime"],
        Kind::Book => &["name", "description", "sortOrder", "isSubscribed"],
        _ => &[],
    }
}

/// The keys of a kind's default alarms: (with a time of day, without).
fn alarm_keys(kind: Kind) -> Option<(&'static str, &'static str)> {
    match kind {
        Kind::Calendar => Some(("alarm_vevent_datetime", "alarm_vevent_date")),
        Kind::TaskList => Some(("alarm_vtodo_datetime", "alarm_vtodo_date")),
        _ => None,
    }
}

/// A per-person flag, kept only when false.
fn flag(user: &Map<String, Value>, key: &str) -> bool {
    user.get(key).and_then(|v| v.as_bool()).unwrap_or(true)
}

/// The IANA zone of a calendar: its `calendar-timezone-id`, or the TZID of
/// its `calendar-timezone`.
fn time_zone(n: &Node) -> Value {
    n.prop_str("timezone_id").filter(|t| !t.is_empty()).or_else(|| n.prop_str("timezone").and_then(|t| ical::timezone_of(&t))).map(Value::from).unwrap_or(Value::Null)
}

fn include_in_availability(n: &Node) -> &'static str {
    if n.prop_str("transp").is_some_and(|t| t.contains("transparent")) {
        "none"
    } else if n.attending_only() {
        "attending"
    } else {
        "all"
    }
}

/// Default alerts kept under `key`: null when none were set (or what's kept
/// can't be read as alerts).
fn default_alerts(n: &Node, key: &str) -> Value {
    crate::dav::default_alarm_text(n, key).and_then(|t| jscal::default_alerts_of(&t)).map(Value::Object).unwrap_or(Value::Null)
}

/// Write the value of collection property `key` (one of `writable_props`)
/// into the node's properties, or the person's own (`user`) for
/// isSubscribed and isVisible. Null puts the property back to its default.
fn set_collection_prop(kind: Kind, key: &str, v: &Value, props: &mut Map<String, Value>, user: &mut Map<String, Value>) -> Result<(), String> {
    let text = |max: usize| -> Result<Option<String>, String> {
        match v {
            Value::Null => Ok(None),
            Value::String(s) if s.chars().count() > max => Err(format!("{key} is too long")),
            Value::String(s) => Ok(Some(s.clone())),
            _ => Err(format!("{key} must be a String or null")),
        }
    };
    let put = |props: &mut Map<String, Value>, k: &str, val: Option<Value>| match val {
        Some(x) => props.insert(k.into(), x),
        None => props.remove(k),
    };
    match key {
        "name" => {
            let s = v.as_str().ok_or("name must be a String")?.trim();
            if s.is_empty() {
                return Err("name is required".into());
            }
            if s.chars().count() > MAX_NAME || s.chars().any(char::is_control) {
                return Err("name is too long or has control characters".into());
            }
            props.insert("displayname".into(), json!(s));
        }
        "description" => {
            put(props, "description", text(MAX_DESCRIPTION)?.map(Value::from));
        }
        "color" => {
            let c = text(MAX_COLOR)?;
            if c.as_deref().is_some_and(|c| c.chars().any(char::is_control)) {
                return Err("color has control characters".into());
            }
            put(props, "color", c.map(Value::from));
        }
        "sortOrder" => match v {
            Value::Null => {
                props.remove("order");
            }
            // UnsignedInt (RFC 8620 1.3): at most 2^53 - 1.
            _ => match v.as_u64().filter(|x| *x < (1 << 53)) {
                Some(x) => {
                    props.insert("order".into(), json!(x.to_string()));
                }
                None => return Err("sortOrder must be an UnsignedInt".into()),
            },
        },
        "isSubscribed" | "isVisible" => {
            let on = v.as_bool().ok_or_else(|| format!("{key} must be a Boolean"))?;
            put(user, if key == "isSubscribed" { SUBSCRIBED } else { VISIBLE }, (!on).then_some(json!(false)));
        }
        "includeInAvailability" => {
            let (transp, attending) = match v.as_str() {
                Some("all") => ("opaque", false),
                Some("attending") => ("opaque", true),
                Some("none") => ("transparent", false),
                _ => return Err("includeInAvailability must be \"all\", \"attending\" or \"none\"".into()),
            };
            props.insert("transp".into(), json!(transp));
            put(props, crate::dav::ATTENDING_KEY, attending.then_some(json!("attending")));
        }
        "timeZone" => match v {
            Value::Null => {
                props.remove("timezone");
                props.remove("timezone_id");
            }
            Value::String(id) => {
                let z = Some(id.as_str()).filter(|id| id.len() <= 64).and_then(crate::dav::calendar_timezone).ok_or("timeZone isn't a known time zone")?;
                props.insert("timezone".into(), json!(z));
                props.insert("timezone_id".into(), json!(id));
            }
            _ => return Err("timeZone must be a String or null".into()),
        },
        "defaultAlertsWithTime" | "defaultAlertsWithoutTime" => {
            let (with, without) = alarm_keys(kind).ok_or_else(|| format!("{key} can't be set here"))?;
            let k = if key == "defaultAlertsWithTime" { with } else { without };
            let t = match v {
                Value::Null => None,
                Value::Object(m) => Some(jscal::default_alarms_text(m)?),
                _ => return Err(format!("{key} must be an Id[Alert] or null")),
            };
            crate::dav::set_default_alarm(props, k, t);
        }
        _ => return Err(format!("{key} can't be set")),
    }
    Ok(())
}

/// Most refused properties one error names.
const MAX_BAD_PROPS: usize = 32;

/// What a JSON Pointer's reference tokens point at inside `v`, if anything.
fn pointer_get<'a>(v: &'a Value, tokens: &[String]) -> Option<&'a Value> {
    tokens.iter().try_fold(v, |cur, t| cur.as_object()?.get(t))
}

/// RFC 8620 5.3: the properties a collection create or patch (`o`) names
/// that it can't set, as an invalidProperties error: unknown ones, and
/// server-set ones (id, myRights, isDefault, ...) given anything other than
/// what they are in `current`. Writable properties and shareWith are
/// checked where they're set.
fn unsettable_props(kind: Kind, o: &Map<String, Value>, current: &Map<String, Value>) -> Option<Value> {
    let writable = writable_props(kind);
    let (mut bad, mut why): (Vec<String>, Vec<String>) = (vec![], vec![]);
    for (k, v) in o {
        // Their names have no `~`: what's in them is checked where they're set.
        let raw = k.split('/').next().unwrap_or("");
        if raw == "shareWith" || writable.contains(&raw) {
            continue;
        }
        let Some(tokens) = k.split('/').map(crate::dav::share::unescape_pointer).collect::<Option<Vec<String>>>() else {
            return Some(set_error("invalidPatch", format!("Invalid pointer {}", k.chars().take(64).collect::<String>())));
        };
        let top = tokens[0].as_str();
        let shown: String = top.chars().take(64).collect();
        if bad.contains(&shown) {
            continue;
        }
        match current.get(top) {
            Some(cur) if pointer_get(cur, &tokens[1..]) == Some(v) => continue,
            Some(_) => why.push(format!("{shown} is set by the server")),
            None => why.push(format!("{shown} isn't a {} property", kind.type_name())),
        }
        bad.push(shown);
        if bad.len() >= MAX_BAD_PROPS {
            break;
        }
    }
    (!bad.is_empty()).then(|| invalid_props(bad, why))
}

/// A collection about to be made, to show what it would be (`props`: its
/// node properties).
fn new_collection(kind: Kind, owner: i64, props: &Map<String, Value>) -> Node {
    Node {
        id: 0,
        principal_id: owner,
        path: String::new(),
        parent: kind.home().into(),
        collection: true,
        kind: if kind.home() == "calendars" { "calendar" } else { "addressbook" }.into(),
        blob: String::new(),
        size: 0,
        etag: String::new(),
        ctype: String::new(),
        props: props.clone(),
        uid: String::new(),
        comp: String::new(),
        dtstart: None,
        dtend: None,
        created_at: 0,
        updated_at: 0,
        resource_id: 0,
    }
}

/// The error for collection properties that can't be set as given.
fn invalid_props(bad: Vec<String>, why: Vec<String>) -> Value {
    let mut e = set_error("invalidProperties", why.join("; "));
    e["properties"] = json!(bad);
    e
}

/// Whether a writable property is each person's own, which nobody else sees
/// (draft-ietf-jmap-calendars 4.3, draft-ietf-jmap-tasks 3.3). The rest are
/// the owner's to change: the description, and the name of an address book,
/// which RFC 9610 doesn't keep for each person.
fn is_personal(kind: Kind, key: &str) -> bool {
    key != "description" && (kind != Kind::Book || key != "name")
}

/// The personal properties that aren't taken from the owner: whoever makes a
/// calendar in another's account sets them for themselves alone.
const NOT_INHERITED: &[&str] = &["includeInAvailability", "defaultAlertsWithTime", "defaultAlertsWithoutTime"];

/// The owner's collection properties a delegate who runs their calendars may
/// set.
const DELEGATE_PROPS: &[&str] = &["description"];

/// A collection as the sign-in sees it here (`user`: its own choices). In
/// its own account: as kept, with whom it's shared (a task list is a
/// calendar: its grants are the calendar's). In another's: as the sign-in
/// set it up for itself, rights as granted, never the default, and without
/// the owner's sharing, unless the sign-in runs the owner's calendars.
async fn shown_json(ctx: &Ctx, kind: Kind, c: &Node, default: bool, user: &Map<String, Value>) -> Map<String, Value> {
    let Some(v) = &ctx.view else {
        let mut o = collection_json(kind, c, default, user);
        o.insert("shareWith".into(), crate::dav::share::share_with_json(&ctx.state, c).await);
        return o;
    };
    let mut o = collection_json(kind, &personal::seen_over_jmap(c, user), false, user);
    let a = v.dav_access(c.id).unwrap_or(Access::Read);
    let runs = manages(ctx, kind);
    o.insert("myRights".into(), sharee_rights(kind, a, runs));
    o.insert("shareWith".into(), if runs { crate::dav::share::share_with_json(&ctx.state, c).await } else { Value::Null });
    o
}

/// `myRights` of a collection shared at `a`; `runs`: and it's the
/// sign-in's to share and destroy.
pub(super) fn sharee_rights(kind: Kind, a: Access, runs: bool) -> Value {
    let (r, w) = (a >= Access::Read, a == Access::ReadWrite);
    let mut rights = match kind {
        Kind::TaskList => json!({"mayReadItems": r, "mayRead": r, "mayWrite": w, "mayWriteAll": w, "mayWriteOwn": w, "mayUpdatePrivate": w, "mayAdmin": false, "mayDelete": false, "mayShare": false}),
        Kind::Calendar => a.jmap_rights(true),
        _ => a.jmap_rights(false),
    };
    if runs {
        rights["mayDelete"] = json!(true);
        // JMAP for Tasks has mayAdmin for sharing, as the owner's own lists say.
        rights[if kind == Kind::TaskList { "mayAdmin" } else { "mayShare" }] = json!(true);
    }
    rights
}

/// Calendar/set (TaskList/set, AddressBook/set) update in another's
/// account: what's each person's own (`is_personal`), kept for the sign-in
/// alone; the rest is the owner's (`forbidden`), but for shareWith and
/// `DELEGATE_PROPS` where the sign-in runs the owner's calendars. What
/// `updated` says of it.
async fn sharee_update(ctx: &Ctx, p: &Principal, kind: Kind, c: &Node, patch: &Map<String, Value>, mine: &mut HashMap<i64, Map<String, Value>>) -> Result<Result<Value, Value>, MethodError> {
    let top = |k: &str| k.split('/').next().unwrap_or("").replace("~1", "/").replace("~0", "~");
    let writable = writable_props(kind);
    if let Some(e) = unsettable_props(kind, patch, &shown_json(ctx, kind, c, false, mine.get(&c.id).unwrap_or(&Map::new())).await) {
        return Ok(Err(e));
    }
    let runs = manages(ctx, kind);
    let delegates = |k: &str| runs && DELEGATE_PROPS.contains(&k);
    let mut owners: Vec<String> = patch.keys().map(|k| top(k)).filter(|k| (k == "shareWith" && !runs) || (writable.contains(&k.as_str()) && !is_personal(kind, k) && !delegates(k))).collect();
    owners.sort();
    owners.dedup();
    if !owners.is_empty() {
        let mut e = set_error("forbidden", format!("Only the owner may change {}", owners.join(", ")));
        e["properties"] = json!(owners);
        return Ok(Err(e));
    }
    let own: Map<String, Value> = patch.iter().filter(|(k, _)| writable.contains(&top(k).as_str())).map(|(k, v)| (k.clone(), v.clone())).collect();
    let before = mine.get(&c.id).cloned().unwrap_or_default();
    let mut user = before.clone();
    let mut props = c.props.clone();
    let mut answer = Map::new();
    if !own.is_empty() {
        let mut current = shown_json(ctx, kind, c, false, &before).await;
        if let Err(e) = apply_patch(&mut current, &own) {
            return Ok(Err(set_error("invalidPatch", e)));
        }
        let mut touched: Vec<String> = own.keys().map(|k| top(k)).collect();
        touched.sort();
        touched.dedup();
        let (mut bad, mut why) = (vec![], vec![]);
        let mut reset = vec![];
        for key in touched {
            let v = current.get(&key).unwrap_or(&Value::Null);
            if v.is_null() {
                reset.push(key.clone());
            }
            // The owner's name again.
            if key == "name" && v.is_null() {
                user.remove("displayname");
                continue;
            }
            let set = if delegates(&key) {
                set_collection_prop(kind, &key, v, &mut props, &mut user)
            } else {
                // The sign-in's own are kept under the node's keys.
                let mut own = user.clone();
                let set = set_collection_prop(kind, &key, v, &mut own, &mut user);
                if !matches!(key.as_str(), "isSubscribed" | "isVisible") {
                    user = own;
                }
                set
            };
            if let Err(e) = set {
                why.push(e);
                bad.push(key);
            }
        }
        if !bad.is_empty() {
            return Ok(Err(invalid_props(bad, why)));
        }
        // RFC 8620 5.3: what a null became, where that's the owner's value.
        let mut now = shown_json(ctx, kind, &Node { props: props.clone(), ..c.clone() }, false, &user).await;
        answer.extend(reset.into_iter().filter_map(|k| now.remove(&k).filter(|v| !v.is_null()).map(|v| (k, v))));
    }
    if patch.keys().any(|k| top(k) == "shareWith") {
        let Some(me) = sharee(ctx).await? else { return Ok(Err(set_error("forbidden", "Only the owner may change shareWith"))) };
        match crate::dav::share::patch_share_with(&ctx.state, &me, p, c, patch).await? {
            Ok(asked) => {
                if let Value::Object(share) = updated_share(ctx, c, asked).await {
                    answer.extend(share);
                }
            }
            Err((ty, e)) => return Ok(Err(set_error(ty, e))),
        }
        crate::dav::jmap_collection_updated(&ctx.state, p.id, c).await;
        crate::dav::manage::note(&ctx.state, &p.username, &me.username, "changed who shares");
    }
    if props != c.props {
        ctx.state.db.dav_set_props(c.id, &props).await?;
        let _ = ctx.state.db.dav_change(c.id, "", false).await;
        crate::dav::jmap_collection_updated(&ctx.state, p.id, c).await;
        if let Some(me) = sharee(ctx).await? {
            crate::dav::manage::note(&ctx.state, &p.username, &me.username, "changed the settings of");
        }
    }
    if user != before {
        ctx.state.db.dav_set_user_props(viewer(ctx, p), c.id, &user).await?;
        mine.insert(c.id, user);
        // Logged for the sign-in alone: the owner has nothing to fetch.
        if let Some(v) = &ctx.view {
            for k in crate::dav::jmap_kinds(c) {
                ctx.state.db.log_shared_change(v.me, ctx.account.id, k, c.id).await?;
            }
        }
    }
    Ok(Ok(if answer.is_empty() { Value::Null } else { Value::Object(answer) }))
}

/// What `updated` says after a change to shareWith: null, or where people
/// were asked first, who it's shared with so far (RFC 8620 5.3: it isn't
/// what the client set).
async fn updated_share(ctx: &Ctx, c: &Node, asked: bool) -> Value {
    if !asked {
        return Value::Null;
    }
    json!({"shareWith": crate::dav::share::share_with_json(&ctx.state, c).await})
}

/// A collection as JMAP shows it to the person whose own choices are `user`.
fn collection_json(kind: Kind, n: &Node, default: bool, user: &Map<String, Value>) -> Map<String, Value> {
    let mut o = Map::new();
    o.insert("id".into(), json!(format!("{}{}", kind.prefix(), n.id)));
    o.insert("name".into(), json!(n.prop_str("displayname").unwrap_or_else(|| n.name().to_string())));
    o.insert("description".into(), n.prop_str("description").map(Value::from).unwrap_or(Value::Null));
    o.insert("sortOrder".into(), json!(n.prop_str("order").and_then(|s| s.parse::<i64>().ok()).unwrap_or(0)));
    o.insert("isSubscribed".into(), json!(flag(user, SUBSCRIBED)));
    o.insert("isDefault".into(), json!(default));
    o.insert("shareWith".into(), Value::Null);
    if let Some((with, without)) = alarm_keys(kind) {
        o.insert("color".into(), n.prop_str("color").map(Value::from).unwrap_or(Value::Null));
        o.insert("isVisible".into(), json!(flag(user, VISIBLE)));
        o.insert("timeZone".into(), time_zone(n));
        o.insert("defaultAlertsWithTime".into(), default_alerts(n, with));
        o.insert("defaultAlertsWithoutTime".into(), default_alerts(n, without));
    }
    if kind == Kind::TaskList {
        o.insert("role".into(), Value::Null);
        o.insert("workflowStatuses".into(), json!(["completed", "failed", "in-process", "needs-action", "cancelled", "pending"]));
        o.insert("myRights".into(), json!({"mayReadItems": true, "mayRead": true, "mayWrite": true, "mayWriteAll": true, "mayWriteOwn": true, "mayUpdatePrivate": true, "mayAdmin": true, "mayDelete": true, "mayShare": false}));
    } else if kind == Kind::Calendar {
        o.insert("includeInAvailability".into(), json!(include_in_availability(n)));
        o.insert("myRights".into(), rights_calendar());
    } else {
        o.insert("myRights".into(), json!({"mayRead": true, "mayWrite": true, "mayShare": true, "mayDelete": true}));
    }
    o
}

async fn object_json(ctx: &Ctx, kind: Kind, colls: &[i64], n: &Node) -> Option<Map<String, Value>> {
    let text = store::read(&ctx.state, n).await.ok()?;
    let comp = ical::parse(&text).ok()?;
    let mut o = match kind {
        Kind::Event => jscal::to_jscalendar(&comp)?,
        Kind::Task => super::tasks::to_jstask(&comp)?,
        _ => jscal::to_jscontact(&crate::dav::card_parts::with(&ctx.state, n, comp)),
    };
    o.insert("id".into(), json!(format!("{}{}", kind.prefix(), n.resource_id)));
    let (key, prefix) = kind.membership();
    o.insert(key.into(), Value::Object(colls.iter().map(|c| (format!("{prefix}{c}"), Value::Bool(true))).collect()));
    if matches!(kind, Kind::Task | Kind::Event) {
        o.insert("created".into(), json!(utc(n.created_at)));
    }
    o.insert("updated".into(), json!(utc(n.updated_at)));
    o.insert("blobId".into(), json!(format!("D{}", n.id)));
    Some(o)
}

fn utc(t: i64) -> String {
    crate::time::utc_date(t)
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
        "ParticipantIdentity/get" => one(super::participants::get(ctx, args).await?),
        "ParticipantIdentity/changes" => one(super::participants::changes(ctx, args).await?),
        "ParticipantIdentity/set" => one(super::participants::set(ctx, args).await?),
        "CalendarPreferences/get" => one(super::preferences::get(ctx, args).await?),
        "CalendarPreferences/changes" => one(super::preferences::changes(ctx, args).await?),
        "CalendarPreferences/set" => one(super::preferences::set(ctx, args).await?),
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
    let st = base_state(ctx).await?;
    let since = args.get("sinceState").and_then(|v| v.as_str()).unwrap_or("");
    Ok(json!({"accountId": account_id(&ctx.account), "oldState": since, "newState": st, "hasMoreChanges": false, "created": [], "updated": [], "destroyed": []}))
}

async fn get(ctx: &mut Ctx, kind: Kind, args: &Value) -> Result<Value, MethodError> {
    let p = principal(ctx).await?;
    let dir = if kind.home() == "addressbooks" { dir_book(ctx, &p).await? } else { None };
    let st = if kind.home() == "addressbooks" { contacts_state(ctx).await? } else { base_state(ctx).await? };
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
        let default = default_in(kind, &colls, chosen_default(ctx, &p, kind).await?.as_deref());
        let mine = ctx.state.db.dav_user_props(viewer(ctx, &p)).await?;
        let none = Map::new();
        let mut all: Vec<Value> = vec![];
        for c in &colls {
            all.push(filter(shown_json(ctx, kind, c, Some(c.id) == default, mine.get(&c.id).unwrap_or(&none)).await));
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
        let by_id: HashMap<i64, &(Vec<i64>, Node)> = objs.iter().map(|o| (o.1.resource_id, o)).collect();
        let dir_cards: HashMap<String, &String> = dir.as_ref().map(|b| b.cards.iter().map(|c| (format!("{DIR_CARD}{}", c.0), &c.2)).collect()).unwrap_or_default();
        let wanted: Vec<String> = ids.unwrap_or_else(|| {
            let mut v: Vec<String> = objs.iter().map(|(_, n)| format!("{}{}", kind.prefix(), n.resource_id)).collect();
            v.extend(dir.iter().flat_map(|b| b.cards.iter().map(|c| format!("{DIR_CARD}{}", c.0))));
            v
        });
        if wanted.len() > super::MAX_OBJECTS {
            return Err(MethodError("requestTooLarge", "Too many ids.".into()));
        }
        let single = if kind == Kind::Event { occurrences::fetch(ctx, &objs, &wanted, props.as_deref()).await } else { HashMap::new() };
        for id in wanted {
            if let Some(o) = single.get(&id) {
                list.push(filter(o.clone()));
                continue;
            }
            if let Some(text) = dir_cards.get(&id) {
                match dir_card_json(id[DIR_CARD.len()..].parse().unwrap_or(0), text) {
                    Some(o) => list.push(filter(o)),
                    None => not_found.push(id),
                }
                continue;
            }
            match num_id(&id, kind.prefix()).and_then(|n| by_id.get(&n)) {
                Some((c, n)) => match object_json(ctx, kind, c, n).await {
                    Some(o) => list.push(filter(o)),
                    None => not_found.push(id),
                },
                None => not_found.push(id),
            }
        }
    }
    Ok(json!({"accountId": account_id(&ctx.account), "state": st, "list": list, "notFound": not_found}))
}

/// The state of calendars, tasks and contacts here (contacts in one's own
/// account add the directory's: `contacts_state`): the account's, or in
/// an account shared with the sign-in `<owner's>.<the sign-in's own>`.
pub(super) async fn base_state(ctx: &Ctx) -> Result<String, MethodError> {
    match &ctx.view {
        Some(v) if v.has_dav() => Ok(super::shared::dav_state(&ctx.state, &ctx.account, v, ctx.reach).await?),
        _ => state_str(ctx).await,
    }
}

/// Fold a change log's rows (object, op), oldest first, into what was
/// created, updated and destroyed since: made and gone again is nothing.
fn fold_changes(rows: Vec<(i64, String)>, prefix: char) -> (Vec<String>, Vec<String>, Vec<String>) {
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
        let sid = format!("{prefix}{id}");
        match (first[&id].as_str(), last[&id].as_str()) {
            ("c", "d") => {}
            ("c", _) => created.push(sid),
            (_, "d") => destroyed.push(sid),
            _ => updated.push(sid),
        }
    }
    (created, updated, destroyed)
}

/// /changes in an account shared with the sign-in: the owner's changes to
/// what's shared with it (what it no longer sees is gone, as far as it's
/// concerned), and what it changed for itself there (`shared_changes`).
/// States are `<owner's>.<own>`.
async fn changes_shared(ctx: &mut Ctx, kind: Kind, args: &Value) -> Result<Value, MethodError> {
    let Some(view) = ctx.view.clone() else { return Err(MethodError("serverFail", "Not a shared account.".into())) };
    let since_s = args.get("sinceState").and_then(|v| v.as_str()).ok_or_else(|| MethodError::invalid("sinceState is required"))?;
    let unknown = || MethodError("cannotCalculateChanges", "State too old or unknown; fetch everything again.".into());
    let (since, own_since) = split_state(since_s).filter(|_| since_s.contains('.')).ok_or_else(unknown)?;
    let max = args.get("maxChanges").and_then(|v| v.as_i64()).unwrap_or(5000).clamp(1, 50_000);
    let (rows, owner_state, more) = ctx.state.db.changes_for(ctx.account.id, ctx.reach, kind.type_name(), since, max).await?.ok_or_else(unknown)?;
    let (mut created, mut updated, mut destroyed) = fold_changes(rows, kind.prefix());
    // One's own changes are told once the owner's are done.
    let own_state = if more {
        own_since
    } else {
        let (ids, upto) = ctx.state.db.shared_changes_since(view.me, ctx.account.id, kind.type_name(), own_since, 50_000).await?.ok_or_else(unknown)?;
        for id in ids {
            let sid = format!("{}{id}", kind.prefix());
            if !created.contains(&sid) && !updated.contains(&sid) && !destroyed.contains(&sid) {
                updated.push(sid);
            }
        }
        upto
    };
    let p = principal(ctx).await?;
    let visible: std::collections::HashSet<String> = if kind.collection() {
        collections(ctx, &p, kind).await?.iter().map(|c| format!("{}{}", kind.prefix(), c.id)).collect()
    } else {
        objects(ctx, &p, kind).await?.iter().map(|(_, n)| format!("{}{}", kind.prefix(), n.resource_id)).collect()
    };
    (created, updated, destroyed) = super::shared::filter_changes(created, updated, destroyed, &|id| visible.contains(id));
    let mut out = json!({"accountId": account_id(&ctx.account), "oldState": since_s, "newState": format!("{owner_state}.{own_state}"),
        "hasMoreChanges": more, "created": created, "updated": updated, "destroyed": destroyed});
    if kind.collection() {
        out["updatedProperties"] = Value::Null;
    }
    Ok(out)
}

async fn changes(ctx: &mut Ctx, kind: Kind, args: &Value) -> Result<Value, MethodError> {
    if ctx.view.is_some() {
        return changes_shared(ctx, kind, args).await;
    }
    let since_s = args.get("sinceState").and_then(|v| v.as_str()).ok_or_else(|| MethodError::invalid("sinceState is required"))?;
    let contacts = kind.home() == "addressbooks";
    let (since, dir_since) = if contacts { split_state(since_s) } else { since_s.parse().ok().map(|s| (s, 0)) }.ok_or_else(|| MethodError("cannotCalculateChanges", "Unknown state.".into()))?;
    let max = args.get("maxChanges").and_then(|v| v.as_i64()).unwrap_or(5000).clamp(1, 50_000);
    let Some((rows, new_state, more)) = ctx.state.db.changes_for(ctx.account.id, ctx.reach, kind.type_name(), since, max).await? else {
        return Err(MethodError("cannotCalculateChanges", "State too old; fetch everything again.".into()));
    };
    let (mut created, mut updated, mut destroyed) = fold_changes(rows, kind.prefix());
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

/// The UTC range a time filter (a task's) asks about.
fn time_range(f: &Value) -> (Option<crate::time::Utc>, Option<crate::time::Utc>) {
    let parse = |k: &str| {
        let s = f.get(k)?.as_str()?;
        crate::time::parse_rfc3339(s).or_else(|| jscal::to_utc(s.trim_end_matches('Z'), None))
    };
    (parse("after"), parse("before"))
}

/// Objects matching a query, sorted, as (id, sort key) pairs.
async fn run_query(ctx: &mut Ctx, kind: Kind, args: &Value) -> Result<Vec<String>, MethodError> {
    let p = principal(ctx).await?;
    let filter = args.get("filter").cloned().unwrap_or(Value::Null);
    let (after, before) = time_range(&filter);
    let window = if kind == Kind::Event { occurrences::window(args, &filter)? } else { None };
    let mut hits: Vec<(String, String, i64)> = vec![];
    for (c, n) in objects(ctx, &p, kind).await? {
        if let Some(window) = &window {
            // Prefilter on stored bounds, then check occurrences.
            if occurrences::is_outside(&n, window) {
                continue;
            }
            let Ok(text) = store::read(&ctx.state, &n).await else { continue };
            let Ok(cal) = ical::parse(&text) else { continue };
            let hit = cal.comps.iter().filter(|x| x.name == "VEVENT" || x.name == "VTODO").any(|x| {
                let (rs, re) = window.of(x);
                ical::in_range(&cal, x, rs, re)
            });
            if !hit {
                continue;
            }
        }
        let Some(o) = object_json(ctx, kind, &c, &n).await else { continue };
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
            let by = args.get("sort").and_then(|v| v.as_array()).and_then(|a| a.first()).and_then(|s| s.get("property")).and_then(|v| v.as_str());
            o.get(by.filter(|b| matches!(*b, "uid" | "recurrenceId")).unwrap_or("start")).and_then(|s| s.as_str()).unwrap_or("").to_string()
        } else {
            o.get("name").and_then(|x| x["full"].as_str()).unwrap_or("").to_lowercase()
        };
        hits.push((format!("{}{}", kind.prefix(), n.resource_id), key, n.updated_at));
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
        Some("recurrenceId") if kind == Kind::Event => hits.sort_by(|a, b| a.1.cmp(&b.1).then(a.0.cmp(&b.0))),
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
    let (ids, remembered) = if remembered_queries::wanted(ctx, kind, args) {
        let (ids, state, kept) = remembered_queries::query(ctx, kind, args).await?;
        (ids, Some((state, kept)))
    } else {
        (run_query(ctx, kind, args).await?, None)
    };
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
    let (qs, can_follow) = match remembered {
        Some(r) => r,
        None if kind == Kind::Card => (contacts_state(ctx).await?, true),
        None => (base_state(ctx).await?, true),
    };
    let mut out = json!({"accountId": account_id(&ctx.account), "queryState": qs, "canCalculateChanges": can_follow, "position": position, "ids": page});
    if args.get("calculateTotal").and_then(|v| v.as_bool()).unwrap_or(false) {
        out["total"] = json!(total);
    }
    Ok(out)
}

/// Like Email/queryChanges: what changed since then is removed and, if it
/// still matches, added at its current index (RFC 8620 5.6 allows it).
async fn query_changes(ctx: &mut Ctx, kind: Kind, args: &Value) -> Result<Value, MethodError> {
    if remembered_queries::wanted(ctx, kind, args) {
        return remembered_queries::query_changes(ctx, kind, args).await;
    }
    let since_s = args.get("sinceQueryState").and_then(|v| v.as_str()).ok_or_else(|| MethodError::invalid("sinceQueryState is required"))?;
    let (since, dir_since) = split_state(since_s).ok_or_else(|| MethodError("cannotCalculateChanges", "Unknown state.".into()))?;
    let Some((rows, _, more)) = ctx.state.db.changes_for(ctx.account.id, ctx.reach, kind.type_name(), since, 50_000).await? else {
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
    let nqs = if kind == Kind::Card { contacts_state(ctx).await? } else { base_state(ctx).await? };
    let mut out = json!({"accountId": account_id(&ctx.account), "oldQueryState": since_s, "newQueryState": nqs, "removed": removed, "added": added});
    if args.get("calculateTotal").and_then(|v| v.as_bool()).unwrap_or(false) {
        out["total"] = json!(ids.len());
    }
    Ok(out)
}

/// Apply an RFC 8620 PatchObject ("a/b/c": value) to a JSON object.
fn apply_patch(base: &mut Map<String, Value>, patch: &Map<String, Value>) -> Result<(), String> {
    for (path, v) in patch {
        // RFC 6901 4: `~1` is `/`, `~0` is `~`, and no other `~` is valid.
        let parts: Vec<String> = path.split('/').map(crate::dav::share::unescape_pointer).collect::<Option<_>>().ok_or("invalid pointer")?;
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

/// RFC 8620 5.3: a property patched to null goes back to its default,
/// which for JSCalendar means taking it out of the iCalendar (DUE, DTSTART,
/// RRULE, `pinal.tech:waiting`, ...), and for JSContact out of the vCard.
/// Their writers keep what an object leaves out, so the properties the patch removed are named as
/// null instead.
fn null_removed(before: &[String], after: &mut Map<String, Value>) {
    for k in before {
        if !after.contains_key(k) {
            after.insert(k.clone(), Value::Null);
        }
    }
}

/// The collections calendarIds/taskListIds/addressBookIds name (an object
/// may be in several: its resource is bound into each, RFC 5842), in id
/// order; the default collection (`chosen`, see `default_in`) when it
/// doesn't say.
fn target_collections(kind: Kind, o: &Map<String, Value>, colls: &[Node], chosen: Option<&str>, ctx: &Ctx) -> Result<Vec<Node>, String> {
    let (key, prefix) = kind.membership();
    let Some(v) = o.get(key) else {
        let d = default_in(kind, colls, chosen);
        return colls.iter().find(|c| Some(c.id) == d).cloned().map(|c| vec![c]).ok_or_else(|| "There's no collection to put it in".to_string());
    };
    let m = v.as_object().ok_or_else(|| format!("{key} must be an object"))?;
    let mut out: Vec<Node> = vec![];
    for (k, v) in m {
        if v != &Value::Bool(true) {
            return Err(format!("{key} values must be true"));
        }
        let c = num_id(&ctx.id(k), prefix).and_then(|id| colls.iter().find(|c| c.id == id)).ok_or_else(|| format!("No such collection {}", k.chars().take(64).collect::<String>()))?;
        if !out.iter().any(|x| x.id == c.id) {
            out.push(c.clone());
        }
    }
    if out.is_empty() {
        return Err(format!("{key} names no collection"));
    }
    if out.len() > crate::dav::MAX_BINDINGS {
        return Err(format!("At most {} collections", crate::dav::MAX_BINDINGS));
    }
    out.sort_by_key(|c| c.id);
    Ok(out)
}

/// Why one of `wanted` can't take an object (of component `comp`, with
/// `uid`, of resource `resource` when it exists) it isn't in yet: a
/// calendar that doesn't take that component, or holds another object
/// with that UID. Checked before writing, so a refusal changes nothing.
async fn placement_refused(ctx: &Ctx, p: &Principal, wanted: &[Node], comp: Option<&str>, uid: Option<&str>, resource: Option<i64>) -> Result<Option<String>, MethodError> {
    for w in wanted {
        if let Some(c) = comp.filter(|c| !c.is_empty()) {
            if w.is_calendar() && !crate::dav::takes_component(w, c) {
                return Ok(Some(format!("{} doesn't take {c}", w.prop_str("displayname").unwrap_or_else(|| w.name().to_string()))));
            }
        }
        if let Some(u) = uid.filter(|u| !u.is_empty()) {
            if let Some(other) = ctx.state.db.dav_by_uid(p.id, &w.path, u).await? {
                if Some(other.resource_id) != resource {
                    return Ok(Some("Another object there has the same UID".into()));
                }
            }
        }
    }
    Ok(None)
}

/// Make the collections of this kind holding `n`'s resource exactly
/// `wanted`: bound into those it isn't in yet, then unbound from the
/// others (never its last binding, nor those in collections of other
/// kinds). Unbinding keeps the resource, so scheduling isn't told.
async fn place(ctx: &Ctx, p: &Principal, kind: Kind, n: &Node, wanted: &[Node]) -> Result<Result<(), Value>, MethodError> {
    let bindings = ctx.state.db.dav_bindings(p.id, n.resource_id).await?;
    for w in wanted.iter().filter(|w| !bindings.iter().any(|b| b.parent == w.path)) {
        if let Err(e) = store::bind(&ctx.state, p, n, &w.path).await? {
            return Ok(Err(set_error("invalidProperties", e)));
        }
    }
    let colls = collections(ctx, p, kind).await?;
    for b in bindings.iter().filter(|b| colls.iter().any(|c| c.path == b.parent) && !wanted.iter().any(|w| w.path == b.parent)) {
        store::delete(&ctx.state, p, &b.path).await?;
    }
    Ok(Ok(()))
}

/// A card's uploaded photo, logo or sound (RFC 9610 §3: `media` with a
/// `blobId`) as the `data:` URI a vCard keeps it in. One that can't be read
/// is refused: the card would lose the photo it has.
async fn embed_media(ctx: &Ctx, o: &mut Map<String, Value>) -> Result<Result<(), Value>, MethodError> {
    use base64::Engine;
    let refuse = |why: &str| Ok(Err(invalid_props(vec!["media".into()], vec![why.into()])));
    for m in o.get_mut("media").and_then(Value::as_object_mut).into_iter().flat_map(|m| m.values_mut()) {
        let (class, default) = match m["kind"].as_str() {
            Some("photo" | "logo") => ("image/", "image/jpeg"),
            Some("sound") => ("audio/", "audio/mpeg"),
            _ => continue,
        };
        if m["uri"].is_string() {
            continue;
        }
        let Some(blob) = m["blobId"].as_str().map(|b| ctx.id(b)) else { return refuse("Media needs a uri or blobId") };
        let kind = m["mediaType"].as_str().unwrap_or(default).to_ascii_lowercase();
        if !kind.strip_prefix(class).is_some_and(|k| !k.is_empty() && k.len() <= 64 && k.bytes().all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b))) {
            return refuse("The mediaType is an image's, or a sound's for a sound");
        }
        let Some(data) = super::mail::readable_blob(ctx, &blob).await? else { return refuse("The media's blob wasn't found") };
        m["uri"] = json!(format!("data:{kind};base64,{}", base64::engine::general_purpose::STANDARD.encode(data)));
    }
    Ok(Ok(()))
}

/// RFC 8620 5.3: a card's version where it isn't what the client `sent`.
fn note_card_version(sent: Option<&Value>, server_set: &mut Value) {
    if sent.and_then(Value::as_str) != Some(jscal::CARD_VERSION) {
        server_set["version"] = json!(jscal::CARD_VERSION);
    }
}

async fn write_object(ctx: &Ctx, p: &Principal, kind: Kind, coll: &Node, existing: Option<&Node>, o: &Map<String, Value>, schedule: bool) -> Result<Result<Node, Value>, MethodError> {
    if kind == Kind::Card && o.get("version").is_some_and(|v| !jscal::takes_card_version(v)) {
        return Ok(Err(invalid_props(vec!["version".into()], vec![format!("version must be \"1.0\" or \"{}\"", jscal::CARD_VERSION)])));
    }
    let mut o = std::borrow::Cow::Borrowed(o);
    if kind == Kind::Card && o.contains_key("media") {
        if let Err(e) = embed_media(ctx, o.to_mut()).await? {
            return Ok(Err(e));
        }
    }
    let o = o.as_ref();
    let current = match existing {
        Some(n) => ical::parse(&store::read(&ctx.state, n).await?).ok().map(|c| crate::dav::card_parts::with(&ctx.state, n, c)),
        None => None,
    };
    let comp = match kind {
        Kind::Event => jscal::apply_jscalendar(current.as_ref(), o),
        Kind::Task => super::tasks::apply_jstask(current.as_ref(), o),
        _ => match &current {
            Some(card) => jscal::update_jscontact(card, o),
            None => jscal::apply_jscontact(None, o),
        },
    };
    let mut comp = match comp {
        Ok(c) => c,
        Err(e) => return Ok(Err(set_error("invalidProperties", e))),
    };
    // A new event with guests and no organizer is the default identity's;
    // replyTo names someone else's.
    if kind == Kind::Event && existing.is_none() && ctx.view.is_none() && o.get("replyTo").is_none_or(Value::is_null) {
        if let Some(i) = crate::dav::participant::listed(&ctx.state, p).await?.first() {
            crate::dav::participant::add_organizer(&mut comp, i);
        }
    }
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
    // useDefaultAlerts: the alarms CalDAV sees are the calendar's defaults.
    let mut comp = comp;
    if matches!(kind, Kind::Event | Kind::Task) {
        jscal::apply_default_alarms(&mut comp, coll);
    }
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
            announce(ctx, p, &n.path, if existing.is_some() { "updated" } else { "created" }, &text).await?;
            Ok(Ok(n))
        }
        Err(e) if e == "overQuota" => Ok(Err(set_error("overQuota", "Not enough storage"))),
        // RFC 8620 5.3: tooLarge.
        Err(e) if e == store::TOO_LARGE => Ok(Err(set_error("tooLarge", "Larger than the server's maximum resource size"))),
        Err(e) => Ok(Err(set_error("invalidProperties", e))),
    }
}

async fn set(ctx: &mut Ctx, kind: Kind, args: &Value) -> R {
    let name = format!("{}/set", kind.type_name());
    let p = principal(ctx).await?;
    let contacts = kind.home() == "addressbooks";
    let old_state = if contacts { contacts_state(ctx).await? } else { base_state(ctx).await? };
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
    let chosen = chosen_default(ctx, &p, kind).await?;
    // isDefault before: a change (made or implied) is logged at the end.
    let default_before = if kind.collection() { default_in(kind, &colls, chosen.as_deref()) } else { None };
    let mut mine = if kind.collection() { ctx.state.db.dav_user_props(viewer(ctx, &p)).await? } else { HashMap::new() };
    // In another's account no scheduling messages go out: they would be
    // sent as its owner.
    let shared = ctx.view.is_some();
    let schedule = !shared && args.get("sendSchedulingMessages").and_then(|v| v.as_bool()).unwrap_or(false);
    if let Some(c) = args.get("create").and_then(|v| v.as_object()) {
        for (cid, obj) in c {
            let Some(o) = obj.as_object() else {
                not_created.insert(cid.clone(), set_error("invalidProperties", "not an object"));
                continue;
            };
            if kind.collection() {
                if shared && !manages(ctx, kind) {
                    not_created.insert(cid.clone(), set_error("forbidden", "Collections can't be made in another's account"));
                    continue;
                }
                let (mut props, mut user, mut own) = (Map::new(), Map::new(), Map::new());
                let (mut bad, mut why) = (vec![], vec![]);
                if !o.contains_key("name") {
                    bad.push("name".to_string());
                    why.push("name is required".to_string());
                }
                for key in writable_props(kind).iter().filter(|k| o.contains_key(**k)) {
                    let into = if shared && NOT_INHERITED.contains(key) { &mut own } else { &mut props };
                    if let Err(e) = set_collection_prop(kind, key, &o[*key], into, &mut user) {
                        bad.push(key.to_string());
                        why.push(e);
                    }
                }
                if !bad.is_empty() {
                    not_created.insert(cid.clone(), invalid_props(bad, why));
                    continue;
                }
                user.extend(own);
                // Unknown properties are refused, and server-set ones unless
                // they say what the new collection will be (pointers inside
                // shareWith are refused below).
                let mut preview = collection_json(kind, &new_collection(kind, p.id, &props), false, &user);
                if shared {
                    preview.insert("myRights".into(), sharee_rights(kind, Access::ReadWrite, true));
                }
                let rest: Map<String, Value> = o.iter().filter(|(k, _)| !k.starts_with("shareWith/") && k.as_str() != "id").map(|(k, v)| (k.clone(), v.clone())).collect();
                if let Some(e) = o.contains_key("id").then(|| invalid_props(vec!["id".into()], vec!["id is set by the server".into()])).or_else(|| unsettable_props(kind, &rest, &preview)) {
                    not_created.insert(cid.clone(), e);
                    continue;
                }
                // shareWith given on create is applied, not dropped: checked
                // first, so a refusal makes nothing.
                if let Err((ty, e)) = crate::dav::share::check_new_share_with(&ctx.state, o, kind.home() == "calendars").await? {
                    not_created.insert(cid.clone(), set_error(ty, e));
                    continue;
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
                let me = sharee(ctx).await?;
                if let Some(share) = o.get("shareWith").filter(|v| v.as_object().is_some_and(|m| !m.is_empty())) {
                    // Checked above, but a grantee may have gone meanwhile: the
                    // create fails whole rather than making it unshared.
                    if let Err((ty, e)) = crate::dav::share::set_share_with(&ctx.state, me.as_ref().unwrap_or(&p), &p, &n, share).await? {
                        for (g, _) in ctx.state.db.dav_grants(n.id).await? {
                            ctx.state.db.dav_set_grant(n.id, g, None).await?;
                        }
                        store::delete(&ctx.state, &p, &n.path).await?;
                        not_created.insert(cid.clone(), set_error(ty, e));
                        continue;
                    }
                }
                if let Some(v) = ctx.view.as_mut() {
                    std::sync::Arc::make_mut(v).add_calendar(n.id);
                }
                if let Some(me) = &me {
                    crate::dav::manage::note(&ctx.state, &p.username, &me.username, "made");
                }
                ctx.state.db.dav_set_user_props(viewer(ctx, &p), n.id, &user).await?;
                mine.insert(n.id, user.clone());
                crate::dav::jmap_change(&ctx.state, p.id, &n, "c").await;
                let id = format!("{}{}", kind.prefix(), n.id);
                ctx.created.insert(cid.clone(), id.clone());
                // RFC 8620 5.3: the id and what the server set or defaulted
                // (shareWith as granted: rights that give nothing aren't kept).
                let default = default_in(kind, &collections(ctx, &p, kind).await?, chosen.as_deref());
                let mut full = if shared { shown_json(ctx, kind, &n, false, &user).await } else { collection_json(kind, &n, default == Some(n.id), &user) };
                full.retain(|k, _| !o.contains_key(k) || k == "id");
                if o.contains_key("shareWith") {
                    full.insert("shareWith".into(), crate::dav::share::share_with_json(&ctx.state, &n).await);
                }
                created.insert(cid.clone(), Value::Object(full));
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
            let wanted = match target_collections(kind, &o, &colls, chosen.as_deref(), ctx) {
                Ok(w) => w,
                Err(e) => {
                    not_created.insert(cid.clone(), set_error("invalidProperties", e));
                    continue;
                }
            };
            if !wanted.iter().all(|w| may_write(ctx, w.id)) {
                not_created.insert(cid.clone(), read_only_here());
                continue;
            }
            let comp = if kind == Kind::Event && o.get("@type").and_then(|t| t.as_str()) == Some("Task") { Some("VTODO") } else { required_component(kind) };
            if let Some(e) = placement_refused(ctx, &p, &wanted, comp, o.get("uid").and_then(|u| u.as_str()), None).await? {
                not_created.insert(cid.clone(), set_error("invalidProperties", e));
                continue;
            }
            match write_object(ctx, &p, kind, &wanted[0], None, &o, schedule).await? {
                Ok(n) => {
                    // In more than one collection: bound into the others.
                    if wanted.len() > 1 {
                        if let Err(e) = place(ctx, &p, kind, &n, &wanted).await? {
                            for b in ctx.state.db.dav_bindings(p.id, n.resource_id).await? {
                                store::delete(&ctx.state, &p, &b.path).await?;
                            }
                            not_created.insert(cid.clone(), e);
                            continue;
                        }
                    }
                    let id = format!("{}{}", kind.prefix(), n.resource_id);
                    ctx.created.insert(cid.clone(), id.clone());
                    let ids: Vec<i64> = wanted.iter().map(|w| w.id).collect();
                    let stored = object_json(ctx, kind, &ids, &n).await.unwrap_or_default();
                    let mut made = json!({"id": id, "uid": stored.get("uid"), "blobId": format!("D{}", n.id)});
                    // The organizer, where the server put one in.
                    let organizers = |m: Option<&Value>| m.and_then(|v| v.as_object()).map_or(0, |m| m.values().filter(|p| p["roles"]["owner"] == true).count());
                    if organizers(stored.get("participants")) > organizers(o.get("participants")) {
                        made["participants"] = stored["participants"].clone();
                    }
                    if kind == Kind::Card {
                        note_card_version(o.get("version"), &mut made);
                    }
                    created.insert(cid.clone(), made);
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
            if let Some(one) = occurrences::parse_id(&id).filter(|_| kind == Kind::Event) {
                match occurrences::change(ctx, &p, &one, Some(patch), schedule).await? {
                    Ok(()) => updated.insert(id, Value::Null),
                    Err(e) => not_updated.insert(id, e),
                };
                continue;
            }
            let Some(n) = num_id(&id, kind.prefix()) else {
                not_updated.insert(id, set_error("notFound", "No such object"));
                continue;
            };
            if kind.collection() {
                let Some(c) = colls.iter().find(|c| c.id == n) else {
                    not_updated.insert(id, set_error("notFound", "No such collection"));
                    continue;
                };
                if shared {
                    match sharee_update(ctx, &p, kind, c, patch, &mut mine).await? {
                        Ok(answer) => {
                            updated.insert(id, answer);
                        }
                        Err(e) => {
                            not_updated.insert(id, e);
                        }
                    }
                    continue;
                }
                // The writable properties, patched whole or by path (RFC 8620
                // 5.3, `defaultAlertsWithTime/<id>`), then written back.
                let writable = writable_props(kind);
                let top = |k: &str| k.split('/').next().unwrap_or("").replace("~1", "/").replace("~0", "~");
                // Unknown properties and changed server-set ones are refused
                // (RFC 8620 5.3), not ignored.
                let is_default = default_before == Some(c.id);
                if let Some(e) = unsettable_props(kind, patch, &shown_json(ctx, kind, c, is_default, mine.get(&c.id).unwrap_or(&Map::new())).await) {
                    not_updated.insert(id, e);
                    continue;
                }
                let own: Map<String, Value> = patch.iter().filter(|(k, _)| writable.contains(&top(k).as_str())).map(|(k, v)| (k.clone(), v.clone())).collect();
                let mut props = c.props.clone();
                let user_before = mine.get(&c.id).cloned().unwrap_or_default();
                let mut user = user_before.clone();
                if !own.is_empty() {
                    let mut current = collection_json(kind, c, false, &user_before);
                    if let Err(e) = apply_patch(&mut current, &own) {
                        not_updated.insert(id, set_error("invalidPatch", e));
                        continue;
                    }
                    let mut touched: Vec<String> = own.keys().map(|k| top(k)).collect();
                    touched.sort();
                    touched.dedup();
                    let (mut bad, mut why) = (vec![], vec![]);
                    for key in touched {
                        if let Err(e) = set_collection_prop(kind, &key, current.get(&key).unwrap_or(&Value::Null), &mut props, &mut user) {
                            why.push(e);
                            bad.push(key);
                        }
                    }
                    if !bad.is_empty() {
                        not_updated.insert(id, invalid_props(bad, why));
                        continue;
                    }
                }
                // RFC 9670 / JMAP Calendars: shareWith maps to the collection's ACL,
                // set whole or one person at a time (`shareWith/<id>`, RFC 8620 5.3).
                let asked = match crate::dav::share::patch_share_with(&ctx.state, &p, &p, c, patch).await? {
                    Ok(asked) => asked,
                    Err((ty, e)) => {
                        not_updated.insert(id, set_error(ty, e));
                        continue;
                    }
                };
                if props != c.props {
                    ctx.state.db.dav_set_props(c.id, &props).await?;
                    // CalDAV/CardDAV clients see the collection changed (ctag, sync-token).
                    let _ = ctx.state.db.dav_change(c.id, "", false).await;
                    // Events and tasks using the defaults take the new ones.
                    if kind != Kind::Book && crate::dav::default_alarms_changed(&c.props, &props) {
                        store::refresh_default_alarms(&ctx.state, &p, &Node { props: props.clone(), ..c.clone() }).await?;
                    }
                }
                // One's own choices change nothing others (or CalDAV) see.
                if user != user_before {
                    ctx.state.db.dav_set_user_props(p.id, c.id, &user).await?;
                    mine.insert(c.id, user);
                }
                crate::dav::jmap_collection_updated(&ctx.state, p.id, c).await;
                updated.insert(id, updated_share(ctx, c, asked).await);
                continue;
            }
            let objs = objects(ctx, &p, kind).await?;
            let Some((c, node)) = objs.into_iter().find(|(_, x)| x.resource_id == n) else {
                not_updated.insert(id, set_error("notFound", "No such object"));
                continue;
            };
            let Some(mut current) = object_json(ctx, kind, &c, &node).await else {
                not_updated.insert(id, set_error("notFound", "Unreadable"));
                continue;
            };
            let mut patch = patch.clone();
            for key in ["calendarIds", "addressBookIds", "taskListIds"] {
                if let Some(m) = patch.get(key).and_then(|v| v.as_object()).cloned() {
                    patch.insert(key.into(), Value::Object(m.into_iter().map(|(k, v)| (ctx.id(&k), v)).collect()));
                }
            }
            let before: Vec<String> = current.keys().cloned().collect();
            if let Err(e) = apply_patch(&mut current, &patch) {
                not_updated.insert(id, set_error("invalidPatch", e));
                continue;
            }
            null_removed(&before, &mut current);
            let colls = collections(ctx, &p, kind).await?;
            let wanted = match target_collections(kind, &current, &colls, chosen.as_deref(), ctx) {
                Ok(w) => w,
                Err(e) => {
                    not_updated.insert(id, set_error("invalidProperties", e));
                    continue;
                }
            };
            // Its content is the same in every collection it's in, and it may
            // leave those not wanted: each must let the sign-in write.
            if !c.iter().copied().chain(wanted.iter().map(|w| w.id)).all(|x| may_write(ctx, x)) {
                not_updated.insert(id, read_only_here());
                continue;
            }
            let fresh: Vec<Node> = wanted.iter().filter(|w| !c.contains(&w.id)).cloned().collect();
            let uid = current.get("uid").and_then(|u| u.as_str()).map(String::from);
            if let Some(e) = placement_refused(ctx, &p, &fresh, Some(&node.comp), uid.as_deref(), Some(node.resource_id)).await? {
                not_updated.insert(id, set_error("invalidProperties", e));
                continue;
            }
            // Written through a binding that stays (all share the content),
            // then bound and unbound to match: the id stays the same.
            let bindings = ctx.state.db.dav_bindings(p.id, node.resource_id).await?;
            let through = bindings.iter().find(|b| wanted.iter().any(|w| w.path == b.parent)).cloned().unwrap_or_else(|| node.clone());
            let Some(through_coll) = colls.iter().find(|x| x.path == through.parent).cloned() else {
                not_updated.insert(id, set_error("notFound", "No such object"));
                continue;
            };
            match write_object(ctx, &p, kind, &through_coll, Some(&through), &current, schedule).await? {
                Ok(n) => match place(ctx, &p, kind, &n, &wanted).await? {
                    Ok(()) => {
                        let mut server_set = json!({});
                        if kind == Kind::Card {
                            if patch.contains_key("version") {
                                note_card_version(patch.get("version"), &mut server_set);
                            }
                            // Writing gives a card without a uid one.
                            if !before.iter().any(|k| k == "uid") {
                                server_set["uid"] = object_json(ctx, kind, &c, &n).await.and_then(|o| o.get("uid").cloned()).unwrap_or_default();
                            }
                        }
                        updated.insert(id, if server_set == json!({}) { Value::Null } else { server_set });
                    }
                    Err(e) => {
                        not_updated.insert(id, e);
                    }
                },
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
            if let Some(one) = occurrences::parse_id(&id).filter(|_| kind == Kind::Event) {
                match occurrences::change(ctx, &p, &one, None, schedule).await? {
                    Ok(()) => destroyed.push(id),
                    Err(e) => {
                        not_destroyed.insert(id, e);
                    }
                }
                continue;
            }
            let n = num_id(&id, kind.prefix()).unwrap_or(-1);
            let (holders, node) = if kind.collection() {
                (vec![], colls.iter().find(|c| c.id == n).cloned())
            } else {
                match objects(ctx, &p, kind).await?.into_iter().find(|(_, x)| x.resource_id == n) {
                    Some((h, x)) => (h, Some(x)),
                    None => (vec![], None),
                }
            };
            let Some(node) = node else {
                not_destroyed.insert(id, set_error("notFound", "No such object"));
                continue;
            };
            // A shared collection stays its owner's, or their delegate's to
            // run; what's in it goes where the grant allows writing.
            if (kind.collection() && shared && !manages(ctx, kind)) || !holders.iter().all(|h| may_write(ctx, *h)) {
                not_destroyed.insert(id, if kind.collection() { set_error("forbidden", "Only the owner may remove it") } else { read_only_here() });
                continue;
            }
            let old_text = if shared && !kind.collection() { store::read(&ctx.state, &node).await.ok() } else { None };
            if kind.collection() && !remove_contents && !ctx.state.db.dav_children(p.id, &node.path).await?.is_empty() {
                not_destroyed.insert(id, set_error(match kind { Kind::Calendar => "calendarHasEvent", Kind::TaskList => "taskListHasTask", _ => "addressBookHasContents" }, "It isn't empty"));
                continue;
            }
            let before = if schedule && kind == Kind::Event && crate::dav::itip::on(&ctx.state) { ical::parse(&store::read(&ctx.state, &node).await?).ok() } else { None };
            // An object goes from every collection it's in (of this kind:
            // a binding in a collection JMAP doesn't list as one stays).
            let mut gone = true;
            if !kind.collection() {
                let colls = collections(ctx, &p, kind).await?;
                for b in ctx.state.db.dav_bindings(p.id, node.resource_id).await?.into_iter().filter(|b| b.id != node.id && colls.iter().any(|c| c.path == b.parent)) {
                    gone &= store::delete(&ctx.state, &p, &b.path).await?;
                }
            }
            let me = if kind.collection() { sharee(ctx).await? } else { None };
            let going = if me.is_some() { crate::dav::manage::going(&ctx.state, p.id, &node.path).await? } else { vec![] };
            if gone && store::delete(&ctx.state, &p, &node.path).await? {
                if let Some(me) = &me {
                    crate::dav::manage::announce_gone(&ctx.state, &p, me, &going).await;
                    crate::dav::manage::note(&ctx.state, &p.username, &me.username, "deleted");
                }
                if let Some(t) = &old_text {
                    announce(ctx, &p, &node.path, "destroyed", t).await?;
                }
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
    if kind.collection() && (!shared || manages(ctx, kind)) {
        let colls = collections(ctx, &p, kind).await?;
        // onSuccessSetIsDefault (JMAP Calendars, RFC 9610): once everything
        // above went through, the named collection becomes the default.
        if let Some(want) = args.get("onSuccessSetIsDefault").and_then(|v| v.as_str()).filter(|_| !shared) {
            let all_ok = not_created.is_empty() && not_updated.is_empty() && not_destroyed.is_empty();
            if let Some(c) = num_id(&ctx.id(want), kind.prefix()).and_then(|n| colls.iter().find(|c| c.id == n)).filter(|_| all_ok) {
                set_default(ctx, &p, kind, c).await?;
            }
        }
        // Chosen, or the default was destroyed.
        default_moved(ctx, &p, kind, &colls, default_before).await?;
    }
    Ok(vec![(
        name,
        json!({"accountId": account_id(&ctx.account), "oldState": old_state, "newState": if contacts { contacts_state(ctx).await? } else { base_state(ctx).await? },
            "created": created, "notCreated": not_created, "updated": updated, "notUpdated": not_updated,
            "destroyed": destroyed, "notDestroyed": not_destroyed}),
    )])
}

/// CalendarEvent/copy, Task/copy and ContactCard/copy: within this
/// account, or into one's own account from another's sharing with it
/// (what the sign-in may read there).
async fn copy(ctx: &mut Ctx, kind: Kind, args: &Value) -> Result<Value, MethodError> {
    let from = args.get("fromAccountId").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let not_found = || MethodError("fromAccountNotFound", "No such account to copy from.".into());
    let from_ctx: Option<Ctx> = if from == account_id(&ctx.account) {
        None
    } else if ctx.view.is_none() {
        match super::shared::shared_account(&ctx.state, &ctx.account, ctx.reach, &from).await? {
            Some((owner, view)) if view.has_dav() => Some(super::shared::ctx_for(ctx, owner, view)),
            _ => return Err(not_found()),
        }
    } else {
        return Err(not_found());
    };
    let p = principal(ctx).await?;
    let (mut created, mut not_created) = (Map::new(), Map::new());
    let objs = match &from_ctx {
        Some(f) => objects(f, &principal(f).await?, kind).await?,
        None => objects(ctx, &p, kind).await?,
    };
    let colls = collections(ctx, &p, kind).await?;
    let chosen = chosen_default(ctx, &p, kind).await?;
    for (cid, obj) in args.get("create").and_then(|v| v.as_object()).into_iter().flatten() {
        let src = obj.get("id").and_then(|v| v.as_str()).map(|s| ctx.id(s)).unwrap_or_default();
        let found = if kind == Kind::Card && from_ctx.is_none() && src.starts_with(DIR_CARD) {
            // From the directory into one's own address book ("save contact").
            let cards = dir_book(ctx, &p).await?.map(|b| b.cards).unwrap_or_default();
            cards.into_iter().find(|c| format!("{DIR_CARD}{}", c.0) == src).and_then(|c| dir_card_json(c.0, &c.2)).map(|mut o| {
                o.remove("addressBookIds");
                o
            })
        } else {
            match num_id(&src, kind.prefix()).and_then(|x| objs.iter().find(|(_, o)| o.resource_id == x)) {
                Some((c, n)) => object_json(from_ctx.as_ref().unwrap_or(ctx), kind, c, n).await,
                None if kind == Kind::Event => occurrences::fetch(from_ctx.as_ref().unwrap_or(ctx), &objs, std::slice::from_ref(&src), None).await.remove(&src).map(occurrences::as_an_event),
                None => None,
            }
        };
        let Some(mut o) = found else {
            not_created.insert(cid.clone(), set_error("notFound", "No such object"));
            continue;
        };
        // From another account its collections aren't here: it goes where
        // the copy says, else to the default.
        if from_ctx.is_some() {
            o.remove(kind.membership().0);
        }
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
        let wanted = match target_collections(kind, &o, &colls, chosen.as_deref(), ctx) {
            Ok(w) => w,
            Err(e) => {
                not_created.insert(cid.clone(), set_error("invalidProperties", e));
                continue;
            }
        };
        if !wanted.iter().all(|w| may_write(ctx, w.id)) {
            not_created.insert(cid.clone(), read_only_here());
            continue;
        }
        let comp = if kind == Kind::Card { None } else { o.get("@type").and_then(|t| t.as_str()).map(|t| if t == "Task" { "VTODO" } else { "VEVENT" }) };
        if let Some(e) = placement_refused(ctx, &p, &wanted, comp, None, None).await? {
            not_created.insert(cid.clone(), set_error("invalidProperties", e));
            continue;
        }
        match write_object(ctx, &p, kind, &wanted[0], None, &o, false).await? {
            Ok(n) => {
                if wanted.len() > 1 {
                    if let Err(e) = place(ctx, &p, kind, &n, &wanted).await? {
                        for b in ctx.state.db.dav_bindings(p.id, n.resource_id).await? {
                            store::delete(&ctx.state, &p, &b.path).await?;
                        }
                        not_created.insert(cid.clone(), e);
                        continue;
                    }
                }
                let id = format!("{}{}", kind.prefix(), n.resource_id);
                ctx.created.insert(cid.clone(), id.clone());
                let mut made = json!({"id": id});
                if kind == Kind::Card {
                    note_card_version(o.get("version"), &mut made);
                }
                created.insert(cid.clone(), made);
            }
            Err(e) => {
                not_created.insert(cid.clone(), e);
            }
        }
    }
    let st = base_state(ctx).await?;
    Ok(json!({"fromAccountId": from, "accountId": account_id(&ctx.account), "oldState": st, "newState": st, "created": created, "notCreated": not_created}))
}

/// CalendarEvent/parse: iCalendar blobs (an invitation's attachment) as events.
async fn event_parse(ctx: &mut Ctx, args: &Value) -> Result<Value, MethodError> {
    let ids: Vec<String> = args.get("blobIds").and_then(|v| v.as_array()).into_iter().flatten().filter_map(|x| x.as_str().map(|s| ctx.id(s))).collect();
    let (mut parsed, mut not_parsable, mut not_found) = (Map::new(), vec![], vec![]);
    for id in ids {
        let Some(raw) = super::mail::blob_bytes(&ctx.state, &ctx.account, ctx.reach, &id).await? else {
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

/// The other accounts this one may look up (Principal/get, Principal/query,
/// Principal/getAvailability), as the scheduling outbox allows
/// (src/dav/schedule.rs): `None` when lookups between people are on (all
/// of them), otherwise those who shared a calendar with this account.
async fn visible_principals(ctx: &Ctx) -> Result<Option<Vec<i64>>, MethodError> {
    if ctx.state.settings().dav.free_busy_lookup {
        return Ok(None);
    }
    let Some(me) = ctx.state.db.dav_principal_for_account(ctx.account.id).await? else { return Ok(Some(vec![])) };
    let mut out = vec![];
    for owner in crate::dav::share::free_busy_owners(&ctx.state, me.id).await {
        if let Some(acc) = ctx.state.db.dav_principal_by_id(owner).await?.filter(|p| p.active).and_then(|p| p.account_id) {
            if !out.contains(&acc) {
                out.push(acc);
            }
        }
    }
    Ok(Some(out))
}

fn principal_json(a: &crate::db::Account) -> Value {
    json!({"id": format!("P{}", a.id), "type": "individual", "name": if a.display_name.is_empty() { a.email.clone() } else { a.display_name.clone() },
        "description": Value::Null, "email": a.email, "timeZone": Value::Null, "capabilities": {}, "accounts": {account_id(a): {}}})
}

/// The groups folders can be shared with, for a sign-in that may share.
fn visible_groups(ctx: &Ctx) -> Vec<crate::dav::file_groups::Group> {
    if ctx.reach.share_files { crate::dav::file_groups::listed(&ctx.state) } else { vec![] }
}

fn group_json(g: &crate::dav::file_groups::Group) -> Value {
    json!({"id": g.id(), "type": "group", "name": g.name, "description": Value::Null, "email": Value::Null, "timeZone": Value::Null, "capabilities": {}, "accounts": {}})
}

async fn principal_get(ctx: &mut Ctx, args: &Value) -> Result<Value, MethodError> {
    let ids = ids_arg(ctx, args)?;
    let visible = visible_principals(ctx).await?;
    let all: Vec<crate::db::Account> = match visible {
        None => ctx.state.db.list_accounts().await?.into_iter().filter(|a| a.active).collect(),
        Some(mut ids) => {
            // The session names these as owners, whatever lookups allow.
            ids.extend(super::shared::shared_accounts(&ctx.state, &ctx.account, ctx.reach).await?.into_iter().map(|(o, _)| o.id).filter(|id| *id > 0));
            ids.sort_unstable();
            ids.dedup();
            let mut v = vec![ctx.account.clone()];
            for id in ids.into_iter().filter(|i| *i != ctx.account.id) {
                if let Some(a) = ctx.state.db.get_account(id).await?.filter(|a| a.active) {
                    v.push(a);
                }
            }
            v
        }
    };
    let groups = visible_groups(ctx);
    let (mut list, mut nf) = (vec![], vec![]);
    match ids {
        None => list = all.iter().map(principal_json).chain(groups.iter().map(group_json)).collect(),
        Some(ids) => {
            for id in ids {
                match num_id(&id, 'P').and_then(|n| all.iter().find(|a| a.id == n)) {
                    Some(a) => list.push(principal_json(a)),
                    None => match groups.iter().find(|g| g.id() == id) {
                        Some(g) => list.push(group_json(g)),
                        None => nf.push(id),
                    },
                }
            }
        }
    }
    Ok(json!({"accountId": account_id(&ctx.account), "state": base_state(ctx).await?, "list": list, "notFound": nf}))
}

async fn principal_query(ctx: &mut Ctx, args: &Value) -> Result<Value, MethodError> {
    let f = args.get("filter").cloned().unwrap_or(Value::Null);
    let visible = visible_principals(ctx).await?;
    let mut ids = vec![];
    let of_type = |t: &str| f.get("type").and_then(|v| v.as_str()).is_none_or(|x| x == t);
    for a in ctx.state.db.list_accounts().await?.into_iter().filter(|a| a.active && of_type("individual")) {
        if a.id != ctx.account.id && visible.as_ref().is_some_and(|v| !v.contains(&a.id)) {
            continue;
        }
        if let Some(e) = f.get("email").and_then(|v| v.as_str()) {
            let e = e.to_ascii_lowercase();
            let hidden = a.id != ctx.account.id && ctx.state.db.is_masked(&e).await?;
            let owns = a.email.eq_ignore_ascii_case(&e) || (!hidden && crate::submit::owns_address(&ctx.state, &a, &e).await);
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
    // Groups have no address, time zone or accounts to find them by.
    if of_type("group") && ["email", "timeZone", "accountIds"].iter().all(|k| f.get(k).is_none()) {
        let text = f.get("text").or(f.get("name")).and_then(|v| v.as_str()).unwrap_or("").to_lowercase();
        ids.extend(visible_groups(ctx).iter().filter(|g| g.name.to_lowercase().contains(&text)).map(|g| g.id()));
    }
    let total = ids.len();
    let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(1000) as usize;
    let ids: Vec<String> = ids.into_iter().take(limit).collect();
    let mut out = json!({"accountId": account_id(&ctx.account), "queryState": base_state(ctx).await?, "canCalculateChanges": false, "position": 0, "ids": ids});
    if args.get("calculateTotal").and_then(|v| v.as_bool()).unwrap_or(false) {
        out["total"] = json!(total);
    }
    Ok(out)
}

/// Principal/set: only one's own name and description.
async fn principal_set(ctx: &mut Ctx, args: &Value) -> Result<Value, MethodError> {
    let st = base_state(ctx).await?;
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
    Ok(json!({"accountId": account_id(&ctx.account), "oldState": st, "newState": base_state(ctx).await?, "created": {}, "notCreated": nc,
        "updated": updated, "notUpdated": not_updated, "destroyed": [], "notDestroyed": {}}))
}

/// Principal/getAvailability: busy periods, by the scheduling outbox's
/// rules (src/dav/schedule.rs): anyone while lookups between people are
/// on, otherwise oneself and those who shared a calendar with this
/// account; floating times read in each calendar's time zone.
async fn availability(ctx: &mut Ctx, args: &Value) -> Result<Value, MethodError> {
    let id = args.get("id").and_then(|v| v.as_str()).unwrap_or("");
    let n = num_id(id, 'P').ok_or(MethodError("notFound", "No such principal".into()))?;
    let parse = |k: &str| args.get(k).and_then(|v| v.as_str()).and_then(crate::time::parse_rfc3339);
    let (Some(rs), Some(re)) = (parse("utcStart"), parse("utcEnd")) else { return Err(MethodError::invalid("utcStart and utcEnd are required")) };
    if re <= rs || re - rs > crate::time::days(370) {
        return Err(MethodError::invalid("The range must be positive and at most a year"));
    }
    // Lookups off: one answer for "no such account" and "not shared with
    // you", so account numbers can't be probed.
    let forbidden = || MethodError("forbidden", "Availability isn't shared here".into());
    let lookups = ctx.state.settings().dav.free_busy_lookup;
    let Some(a) = ctx.state.db.get_account(n).await?.filter(|a| a.active) else {
        return Err(if lookups || n == ctx.account.id { MethodError("notFound", "No such principal".into()) } else { forbidden() });
    };
    if n != ctx.account.id && !lookups {
        // Checked before `store::principal`, which may create the target's
        // DAV principal: someone who shared a calendar already has one.
        let (Some(me), Some(them)) = (ctx.state.db.dav_principal_for_account(ctx.account.id).await?, ctx.state.db.dav_principal_for_account(n).await?) else {
            return Err(forbidden());
        };
        if !crate::dav::share::may_query_free_busy(&ctx.state, me.id, them.id).await {
            return Err(forbidden());
        }
    }
    let Some(p) = store::principal(&ctx.state, &a).await?.filter(|p| p.active) else { return Err(MethodError("notFound", "No calendars".into())) };
    // The same busy time the scheduling outbox gives (src/dav/schedule.rs):
    // calendars by includeInAvailability, floating times in each calendar's
    // zone, time outside availability (RFC 7953) busy, and overlapping
    // periods of one kind merged, so each busy stretch is listed once.
    let asker = ctx.state.db.dav_principal_for_account(ctx.account.id).await?.map(|p| p.id);
    let mut list: Vec<Value> = crate::dav::busy_of(&ctx.state, &p, asker, rs, re).await?.into_iter().map(|(s, e, kind)| busy_json(s, e, busy_status(&kind))).collect();
    list.sort_by(|a, b| a["utcStart"].as_str().cmp(&b["utcStart"].as_str()));
    Ok(json!({"accountId": account_id(&ctx.account), "list": list}))
}

/// RFC 9670 busyStatus for an iCalendar FBTYPE.
fn busy_status(fbtype: &str) -> &'static str {
    match fbtype {
        "BUSY-TENTATIVE" => "tentative",
        "BUSY-UNAVAILABLE" => "unavailable",
        _ => "confirmed",
    }
}

fn busy_json(s: crate::time::Utc, e: crate::time::Utc, status: &str) -> Value {
    json!({"utcStart": s.strftime("%Y-%m-%dT%H:%M:%SZ").to_string(), "utcEnd": e.strftime("%Y-%m-%dT%H:%M:%SZ").to_string(), "busyStatus": status, "event": Value::Null})
}

#[cfg(test)]
#[path = "dav_tests.rs"]
mod dav_tests;
