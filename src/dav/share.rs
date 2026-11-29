//! Sharing calendars and address books (WebDAV ACL, RFC 3744). The owner
//! keeps every right; each grant gives another principal CalDAV's
//! `read-free-busy` (RFC 4791 6.1.1), `read`, or `read` and `write` on one
//! calendar or address book. The ACL method replaces a collection's grants
//! (only the owner may: `grant-only`, `no-invert`, principals by URL).
//!
//! Shared collections are reached at their owner's URLs. A person they're
//! shared with finds them through their own `calendar-home-set` and
//! `addressbook-home-set`, which list the owners' homes as well; listing
//! such a home shows only what's shared with them (free/busy-only grants
//! aren't listed, they only answer free-busy queries and lookups through
//! the scheduling outbox).
//!
//! Changes a sharee makes are announced to the owner (JMAP
//! CalendarEventNotification and TaskNotification), and new or changed
//! grants to the sharee (ShareNotification).
use super::*;
use crate::xml::Element;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Access {
    FreeBusy,
    Read,
    ReadWrite,
}

impl Access {
    pub fn name(self) -> &'static str {
        match self {
            Access::FreeBusy => "freebusy",
            Access::Read => "read",
            Access::ReadWrite => "readwrite",
        }
    }
    pub fn parse(s: &str) -> Option<Access> {
        Some(match s {
            "freebusy" => Access::FreeBusy,
            "read" => Access::Read,
            "readwrite" => Access::ReadWrite,
            _ => return None,
        })
    }
    /// The privileges this access is reported as (current-user-privilege-set, acl).
    pub fn privileges(self) -> Vec<(&'static str, &'static str)> {
        match self {
            Access::FreeBusy => vec![(CALDAV, "read-free-busy")],
            Access::Read => vec![(DAV, "read"), (DAV, "read-current-user-privilege-set"), (CALDAV, "read-free-busy")],
            Access::ReadWrite => vec![
                (DAV, "read"),
                (DAV, "write"),
                (DAV, "write-content"),
                (DAV, "write-properties"),
                (DAV, "bind"),
                (DAV, "unbind"),
                (DAV, "read-current-user-privilege-set"),
                (CALDAV, "read-free-busy"),
            ],
        }
    }
    /// What an ACE's granted privileges amount to.
    fn of(privs: &[(String, String)]) -> Result<Access, &'static str> {
        let has = |ns: &str, n: &str| privs.iter().any(|(a, b)| a == ns && b == n);
        for (ns, n) in privs {
            let known = (ns == DAV && matches!(n.as_str(), "read" | "write" | "write-content" | "write-properties" | "bind" | "unbind" | "all" | "read-current-user-privilege-set" | "unlock"))
                || (ns == CALDAV && matches!(n.as_str(), "read-free-busy" | "schedule-deliver" | "schedule-send"));
            if !known {
                return Err("not-supported-privilege");
            }
        }
        if has(DAV, "all") || (has(DAV, "read") && (has(DAV, "write") || has(DAV, "write-content") || has(DAV, "bind"))) {
            Ok(Access::ReadWrite)
        } else if has(DAV, "read") {
            Ok(Access::Read)
        } else if has(CALDAV, "read-free-busy") {
            Ok(Access::FreeBusy)
        } else {
            Err("not-supported-privilege")
        }
    }
    fn jmap_rights(self, calendar: bool) -> Value {
        let w = self == Access::ReadWrite;
        let r = self >= Access::Read;
        if calendar {
            json!({"mayReadFreeBusy": true, "mayReadItems": r, "mayWriteAll": w, "mayWriteOwn": w, "mayUpdatePrivate": w, "mayRSVP": w, "mayShare": false, "mayDelete": false})
        } else {
            json!({"mayRead": r, "mayWrite": w, "mayShare": false, "mayDelete": false})
        }
    }
}

impl crate::db::Db {
    pub async fn dav_grants(&self, node_id: i64) -> Result<Vec<(i64, Access)>> {
        let rows = sqlx::query("SELECT grantee_id, access FROM dav_acl WHERE node_id = $1 ORDER BY grantee_id").bind(node_id).fetch_all(&self.pool).await?;
        Ok(rows.iter().filter_map(|r| Some((r.get::<i64, _>(0), Access::parse(&r.get::<String, _>(1))?))).collect())
    }
    pub async fn dav_set_grant(&self, node_id: i64, grantee: i64, access: Option<Access>) -> Result<()> {
        let _g = self.wl().await;
        match access {
            Some(a) => {
                sqlx::query("INSERT INTO dav_acl (node_id, grantee_id, access) VALUES ($1, $2, $3) ON CONFLICT (node_id, grantee_id) DO UPDATE SET access = excluded.access")
                    .bind(node_id)
                    .bind(grantee)
                    .bind(a.name())
                    .execute(&self.pool)
                    .await?;
            }
            None => {
                sqlx::query("DELETE FROM dav_acl WHERE node_id = $1 AND grantee_id = $2").bind(node_id).bind(grantee).execute(&self.pool).await?;
            }
        }
        Ok(())
    }
    /// What's shared with a principal: (collection node, its owner, access).
    pub async fn dav_shared_with(&self, grantee: i64) -> Result<Vec<(Node, i64, Access)>> {
        let rows = sqlx::query("SELECT node_id, access FROM dav_acl WHERE grantee_id = $1").bind(grantee).fetch_all(&self.pool).await?;
        let mut out = vec![];
        for r in rows {
            let id: i64 = r.get(0);
            let Some(a) = Access::parse(&r.get::<String, _>(1)) else { continue };
            let row = sqlx::query(&format!("SELECT {N_COLS} FROM dav_nodes WHERE id = $1")).bind(id).fetch_optional(&self.pool).await?;
            if let Some(row) = row {
                let n = node_from(&row)?;
                let owner = n.principal_id;
                out.push((n, owner, a));
            }
        }
        Ok(out)
    }
    /// Grants made by an owner (anything shared by them).
    pub async fn dav_grants_by(&self, owner: i64) -> Result<Vec<(i64, i64, Access)>> {
        let rows = sqlx::query("SELECT a.node_id, a.grantee_id, a.access FROM dav_acl a JOIN dav_nodes n ON n.id = a.node_id WHERE n.principal_id = $1").bind(owner).fetch_all(&self.pool).await?;
        Ok(rows.iter().filter_map(|r| Some((r.get::<i64, _>(0), r.get::<i64, _>(1), Access::parse(&r.get::<String, _>(2))?))).collect())
    }
}

/// The collection a path is in: `calendars/<name>` of `calendars/<name>/<x>`.
pub fn collection_of(path: &str) -> Option<String> {
    let mut it = path.split('/');
    let (a, b) = (it.next()?, it.next()?);
    Some(format!("{a}/{b}"))
}

/// What `me` may do at `path` of `owner`'s: the grant on its collection,
/// or, for the owner's calendar or address book home, Read when anything
/// in it is shared with them (for listing).
pub async fn access(state: &State, owner: &Principal, me: &Principal, path: &str) -> Result<Option<Access>> {
    if !state.settings().dav.sharing {
        return Ok(None);
    }
    if !path.contains('/') {
        if !matches!(path, "calendars" | "addressbooks") {
            return Ok(None);
        }
        let any = state.db.dav_shared_with(me.id).await?.into_iter().any(|(n, o, a)| o == owner.id && n.section() == path && a >= Access::Read);
        return Ok(any.then_some(Access::Read));
    }
    let Some(coll) = collection_of(path) else { return Ok(None) };
    let Some(n) = state.db.dav_node(owner.id, &coll).await? else { return Ok(None) };
    if !(n.is_calendar() || n.is_addressbook()) {
        return Ok(None);
    }
    Ok(state.db.dav_grants(n.id).await?.into_iter().find(|(g, _)| *g == me.id).map(|x| x.1))
}

/// Whether a request is within a grant: `depth` is the number of path
/// segments (1: the home, 2: the collection, 3+: a member).
pub fn allowed(method: &str, path: &str, access: Access, body: &[u8]) -> bool {
    let depth = path.split('/').count();
    let fb_report = || method == "REPORT" && String::from_utf8_lossy(body).contains("free-busy-query");
    if depth == 1 {
        return method == "PROPFIND";
    }
    match access {
        Access::FreeBusy => depth == 2 && (method == "PROPFIND" || fb_report()),
        Access::Read => matches!(method, "GET" | "HEAD" | "PROPFIND" | "REPORT"),
        Access::ReadWrite => {
            matches!(method, "GET" | "HEAD" | "PROPFIND" | "REPORT") || (depth >= 3 && matches!(method, "PUT" | "DELETE" | "PROPPATCH" | "LOCK" | "UNLOCK" | "POST"))
        }
    }
}

/// Homes shared with a principal in a section (owner user names).
pub async fn shared_homes(state: &State, me: &Principal, section: &str) -> Vec<String> {
    let mut out: Vec<String> = vec![];
    if !state.settings().dav.sharing {
        return out;
    }
    for (n, owner, a) in state.db.dav_shared_with(me.id).await.unwrap_or_default() {
        if n.section() != section || a < Access::Read {
            continue;
        }
        if let Ok(Some(o)) = state.db.dav_principal_by_id(owner).await {
            if o.active && !out.contains(&o.username) {
                out.push(o.username);
            }
        }
    }
    out
}

/// Collections of an owner's home a sharee may list.
pub async fn visible_in_home(state: &State, owner: i64, me: i64, section: &str) -> Vec<i64> {
    state.db.dav_shared_with(me).await.unwrap_or_default().into_iter().filter(|(n, o, a)| *o == owner && n.section() == section && *a >= Access::Read).map(|x| x.0.id).collect()
}

/// Whether `me` may see another principal's properties: one of them shares
/// with the other, or lookups between people are on.
pub async fn may_see(state: &State, me: &Principal, other: &Principal) -> bool {
    // The contact directory's rules, where it's on, say who sees whom.
    if state.settings().dav.free_busy_lookup && !state.settings().directory.enabled {
        return true;
    }
    let mine = state.db.dav_grants_by(me.id).await.unwrap_or_default();
    if mine.iter().any(|(_, g, _)| *g == other.id) {
        return true;
    }
    state.db.dav_shared_with(me.id).await.unwrap_or_default().iter().any(|(_, o, _)| *o == other.id)
}

/// Whether one of them shares something with the other.
pub async fn shares_with(state: &State, me: &Principal, other: &Principal) -> bool {
    state.db.dav_grants_by(me.id).await.unwrap_or_default().iter().any(|(_, g, _)| *g == other.id) || state.db.dav_shared_with(me.id).await.unwrap_or_default().iter().any(|(_, o, _)| *o == other.id)
}

/// Whether `me` may ask `owner`'s free/busy (outbox lookups): any grant.
pub async fn may_query_free_busy(state: &State, me: i64, owner: i64) -> bool {
    state.db.dav_shared_with(me).await.unwrap_or_default().iter().any(|(n, o, _)| *o == owner && n.is_calendar())
}

/// The ACL method (RFC 3744 8.1) on one's own calendar or address book.
pub async fn acl_method(ctx: &Ctx, t: &Target, body: &[u8]) -> Result<Response> {
    let Target::Node(_, path) = t else { return Ok(precondition(StatusCode::FORBIDDEN, DAV, "need-privileges")) };
    if ctx.me.is_some() || !ctx.state.settings().dav.sharing {
        return Ok(precondition(StatusCode::FORBIDDEN, DAV, "need-privileges"));
    }
    let Some(n) = ctx.state.db.dav_node(ctx.principal.id, path).await? else { return Ok(empty(StatusCode::NOT_FOUND)) };
    if !(n.is_calendar() || n.is_addressbook()) || super::directory::is_virtual(&n) {
        return Ok(precondition(StatusCode::FORBIDDEN, DAV, "no-ace-conflict"));
    }
    let doc = match crate::xml::parse(body) {
        Ok(d) if d.is(DAV, "acl") => d,
        _ => return Ok(empty(StatusCode::BAD_REQUEST)),
    };
    let mut want: Vec<(Principal, Access)> = vec![];
    for ace in doc.children_named(DAV, "ace") {
        if ace.child(DAV, "invert").is_some() {
            return Ok(precondition(StatusCode::FORBIDDEN, DAV, "no-invert"));
        }
        if ace.child(DAV, "deny").is_some() {
            return Ok(precondition(StatusCode::FORBIDDEN, DAV, "grant-only"));
        }
        if ace.child(DAV, "protected").is_some() || ace.child(DAV, "inherited").is_some() {
            continue;
        }
        let Some(pr) = ace.child(DAV, "principal") else { return Ok(empty(StatusCode::BAD_REQUEST)) };
        let privs: Vec<(String, String)> = ace
            .child(DAV, "grant")
            .map(|g| g.children_named(DAV, "privilege").flat_map(|p| p.elements().map(|e| (e.ns.clone(), e.name.clone())).collect::<Vec<_>>()).collect())
            .unwrap_or_default();
        // The owner's own entry (as sent back by clients) changes nothing.
        let owner_entry = pr.child(DAV, "property").and_then(|p| p.child(DAV, "owner")).is_some() || pr.child(DAV, "self").is_some();
        if owner_entry {
            continue;
        }
        let Some(href) = pr.child(DAV, "href").map(|h| h.text()) else { return Ok(precondition(StatusCode::FORBIDDEN, DAV, "allowed-principal")) };
        let who = match target(href.trim()) {
            Some(Target::Principal(u)) => ctx.state.db.dav_principal(&u).await?,
            _ => None,
        };
        let Some(who) = who.filter(|p| p.active) else { return Ok(precondition(StatusCode::FORBIDDEN, DAV, "recognized-principal")) };
        if who.id == ctx.principal.id {
            continue;
        }
        let a = match Access::of(&privs) {
            Ok(a) => a,
            Err(cond) => return Ok(precondition(StatusCode::FORBIDDEN, DAV, cond)),
        };
        if a == Access::FreeBusy && !n.is_calendar() {
            return Ok(precondition(StatusCode::FORBIDDEN, DAV, "not-supported-privilege"));
        }
        if want.iter().any(|(p, _)| p.id == who.id) {
            return Ok(precondition(StatusCode::FORBIDDEN, DAV, "no-ace-conflict"));
        }
        want.push((who, a));
    }
    let old = ctx.state.db.dav_grants(n.id).await?;
    for (g, a) in &old {
        if !want.iter().any(|(p, _)| p.id == *g) {
            ctx.state.db.dav_set_grant(n.id, *g, None).await?;
            announce_share(&ctx.state, &ctx.principal, &n, *g, Some(*a), None).await;
        }
    }
    for (p, a) in &want {
        let before = old.iter().find(|(g, _)| *g == p.id).map(|x| x.1);
        if before != Some(*a) {
            ctx.state.db.dav_set_grant(n.id, p.id, Some(*a)).await?;
            announce_share(&ctx.state, &ctx.principal, &n, p.id, before, Some(*a)).await;
        }
    }
    let _ = ctx.state.db.dav_change(n.id, "", false).await;
    jmap_change(&ctx.state, ctx.principal.id, &n, "u").await;
    Ok(empty(StatusCode::OK))
}

/// A ShareNotification (RFC 9670 5) for the person a grant changed for.
pub async fn announce_share(state: &State, owner: &Principal, n: &Node, grantee: i64, old: Option<Access>, new: Option<Access>) {
    let Ok(Some(g)) = state.db.dav_principal_by_id(grantee).await else { return };
    let Some(acc) = g.account_id else { return };
    let cal = n.is_calendar();
    let none = || if cal { json!({"mayReadFreeBusy": false, "mayReadItems": false, "mayWriteAll": false, "mayWriteOwn": false, "mayUpdatePrivate": false, "mayRSVP": false, "mayShare": false, "mayDelete": false}) } else { json!({"mayRead": false, "mayWrite": false, "mayShare": false, "mayDelete": false}) };
    let data = json!({
        "changedBy": crate::jmap::notify::changed_by(&owner.display_name, &owner.email, owner.account_id),
        "objectType": if cal { "Calendar" } else { "AddressBook" },
        "objectAccountId": owner.account_id.map(|a| format!("a{a}")),
        "objectId": format!("{}{}", if cal { 'c' } else { 'b' }, n.id),
        "oldRights": old.map(|a| a.jmap_rights(cal)).unwrap_or_else(none),
        "newRights": new.map(|a| a.jmap_rights(cal)).unwrap_or_else(none),
        "name": n.prop_str("displayname").unwrap_or_else(|| n.name().to_string()),
    });
    crate::jmap::notify::add(state, acc, "ShareNotification", data).await;
}

/// A sharee changed something of the owner's: tell the owner (JMAP
/// CalendarEventNotification or TaskNotification). `kind`: created,
/// updated or destroyed.
pub async fn announce_change(ctx: &Ctx, path: &str, kind: &str, text: &str) {
    let Some(me) = &ctx.me else { return };
    let Some(acc) = ctx.principal.account_id else { return };
    if !path.starts_with("calendars/") {
        return;
    }
    let Ok(cal) = ical::parse(text) else { return };
    let todo = cal.comps.iter().any(|c| c.name == "VTODO");
    let node = ctx.state.db.dav_node(ctx.principal.id, path).await.ok().flatten();
    let mut o = Map::new();
    o.insert("changedBy".into(), crate::jmap::notify::changed_by(&me.display_name, &me.email, me.account_id));
    o.insert("type".into(), json!(kind));
    o.insert("isDraft".into(), json!(false));
    o.insert(if todo { "taskId" } else { "calendarEventId" }.into(), node.map(|n| json!(format!("{}{}", if todo { 'x' } else { 'v' }, n.id))).unwrap_or(Value::Null));
    o.insert(if todo { "task" } else { "event" }.into(), jscal::to_jscalendar(&cal).map(Value::Object).unwrap_or(Value::Null));
    crate::jmap::notify::add(&ctx.state, acc, if todo { "TaskNotification" } else { "CalendarEventNotification" }, Value::Object(o)).await;
}

/// The DAV:acl property of a shared collection, as its owner sees it.
pub async fn write_acl(ctx: &Ctx, n: &Node, w: &mut crate::xml::Writer) {
    w.open(DAV, "acl");
    w.open(DAV, "ace");
    w.open(DAV, "principal");
    w.open(DAV, "property");
    w.empty(DAV, "owner");
    w.close(DAV, "property");
    w.close(DAV, "principal");
    w.open(DAV, "grant");
    w.open(DAV, "privilege");
    w.empty(DAV, "all");
    w.close(DAV, "privilege");
    w.close(DAV, "grant");
    w.empty(DAV, "protected");
    w.close(DAV, "ace");
    for (g, a) in ctx.state.db.dav_grants(n.id).await.unwrap_or_default() {
        let Ok(Some(p)) = ctx.state.db.dav_principal_by_id(g).await else { continue };
        w.open(DAV, "ace");
        w.open(DAV, "principal");
        w.text_el(DAV, "href", &href_principal(&p.username));
        w.close(DAV, "principal");
        w.open(DAV, "grant");
        for (ns, name) in a.privileges().into_iter().filter(|(_, n)| *n != "read-current-user-privilege-set") {
            w.open(DAV, "privilege");
            w.empty(ns, name);
            w.close(DAV, "privilege");
        }
        w.close(DAV, "grant");
        w.close(DAV, "ace");
    }
    w.close(DAV, "acl");
}

/// The principals a collection's ACL names (acl-principal-prop-set).
pub async fn acl_principals(ctx: &Ctx, path: &str) -> Result<Vec<Principal>> {
    let Some(coll) = collection_of(path).or_else(|| (!path.contains('/')).then(|| path.to_string())) else { return Ok(vec![]) };
    let mut out = vec![ctx.principal.clone()];
    if let Some(n) = ctx.state.db.dav_node(ctx.principal.id, &coll).await? {
        for (g, _) in ctx.state.db.dav_grants(n.id).await? {
            if let Some(p) = ctx.state.db.dav_principal_by_id(g).await? {
                out.push(p);
            }
        }
    }
    Ok(out)
}

/// RFC 3744 9.2: the requested properties of each principal in the ACL.
pub async fn acl_principal_prop_set(ctx: &Ctx, t: &Target, doc: &Element) -> Result<Response> {
    let Target::Node(_, path) = t else { return Ok(empty(StatusCode::NOT_FOUND)) };
    if ctx.me.is_some() {
        return Ok(precondition(StatusCode::FORBIDDEN, DAV, "need-privileges"));
    }
    let want = match doc.child(DAV, "prop") {
        Some(p) => super::props::Want::Props(p.elements().cloned().collect()),
        None => super::props::Want::All(vec![]),
    };
    let mut w = super::props::multistatus();
    for p in acl_principals(ctx, path).await? {
        super::props::response(ctx, &super::props::Res::Principal(p), &want, &mut w).await;
    }
    w.close(DAV, "multistatus");
    Ok(xml_response(StatusCode::MULTI_STATUS, w.finish()))
}

/// JMAP `shareWith` of a collection: principal id -> rights.
pub async fn share_with_json(state: &State, n: &Node) -> Value {
    let grants = state.db.dav_grants(n.id).await.unwrap_or_default();
    if grants.is_empty() {
        return Value::Null;
    }
    let mut m = Map::new();
    for (g, a) in grants {
        if let Ok(Some(p)) = state.db.dav_principal_by_id(g).await {
            if let Some(acc) = p.account_id {
                m.insert(format!("P{acc}"), a.jmap_rights(n.is_calendar()));
            }
        }
    }
    Value::Object(m)
}

/// Set a collection's grants from JMAP `shareWith` (principal id -> rights).
pub async fn set_share_with(state: &State, owner: &Principal, n: &Node, v: &Value) -> Result<std::result::Result<(), String>> {
    let mut want: Vec<(i64, Access)> = vec![];
    for (pid, rights) in v.as_object().into_iter().flatten() {
        let Some(acc) = pid.strip_prefix('P').and_then(|x| x.parse::<i64>().ok()) else { return Ok(Err(format!("Unknown principal {pid}"))) };
        let Some(a) = state.db.get_account(acc).await?.filter(|a| a.active) else { return Ok(Err(format!("Unknown principal {pid}"))) };
        let Some(p) = principal_for_account(state, &a).await? else { return Ok(Err(format!("{pid} has no calendars or contacts"))) };
        if p.id == owner.id {
            continue;
        }
        let r = |k: &str| rights.get(k).and_then(|x| x.as_bool()).unwrap_or(false);
        let access = if r("mayWriteAll") || r("mayWrite") || r("mayWriteOwn") {
            Access::ReadWrite
        } else if r("mayReadItems") || r("mayRead") {
            Access::Read
        } else if r("mayReadFreeBusy") && n.is_calendar() {
            Access::FreeBusy
        } else {
            continue;
        };
        want.push((p.id, access));
    }
    let old = state.db.dav_grants(n.id).await?;
    for (g, a) in &old {
        if !want.iter().any(|(p, _)| p == g) {
            state.db.dav_set_grant(n.id, *g, None).await?;
            announce_share(state, owner, n, *g, Some(*a), None).await;
        }
    }
    for (p, a) in &want {
        let before = old.iter().find(|(g, _)| g == p).map(|x| x.1);
        if before != Some(*a) {
            state.db.dav_set_grant(n.id, *p, Some(*a)).await?;
            announce_share(state, owner, n, *p, before, Some(*a)).await;
        }
    }
    Ok(Ok(()))
}
