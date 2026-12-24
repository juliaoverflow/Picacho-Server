//! Sharing calendars and address books (WebDAV ACL, RFC 3744). The owner
//! keeps every right; each grant gives another principal CalDAV's
//! `read-free-busy` (RFC 4791 6.1.1), `read`, or `read` and `write` on one
//! calendar or address book. The ACL method replaces a collection's grants
//! (only the owner may, or a delegate who runs their calendars, manage.rs:
//! `grant-only`, `no-invert`, principals by URL).
//!
//! Shared collections are reached at their owner's URLs. A person they're
//! shared with finds them through their own `calendar-home-set` and
//! `addressbook-home-set`, which list the owners' homes as well; listing
//! such a home shows only what's shared with them (free/busy-only grants
//! aren't listed, they only answer free-busy queries and lookups through
//! the scheduling outbox).
//!
//! A calendar delegate (proxy.rs) reaches all the owner's calendars the
//! same way, but finds them through `calendar-proxy-read-for` and
//! `calendar-proxy-write-for` instead: `granted` counts both.
//!
//! Changes a sharee makes are announced to the owner (JMAP
//! CalendarEventNotification and TaskNotification), and new or changed
//! grants to the sharee (ShareNotification).
use super::file_groups::Grantee;
use super::*;
use crate::xml::Element;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Access {
    /// A folder on the way to a shared one: its name, and which way
    /// (file_share.rs). Never a grant.
    List,
    FreeBusy,
    Read,
    ReadWrite,
}

impl Access {
    pub fn name(self) -> &'static str {
        match self {
            Access::List => "list",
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
            Access::List => vec![(DAV, "read-current-user-privilege-set")],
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
    /// JMAP `myRights` of a calendar (`calendar`) or address book a grant gives.
    pub fn jmap_rights(self, calendar: bool) -> Value {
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
                // However it was given, it answers an invitation to it.
                if a >= Access::Read {
                    sqlx::query("DELETE FROM dav_invites WHERE node_id = $1 AND grantee_id = $2").bind(node_id).bind(grantee).execute(&self.pool).await?;
                }
            }
            None => {
                sqlx::query("DELETE FROM dav_acl WHERE node_id = $1 AND grantee_id = $2").bind(node_id).bind(grantee).execute(&self.pool).await?;
            }
        }
        Ok(())
    }
    /// The calendars and address books shared with a principal at Read or
    /// more, or reached as a delegate, by active owners: (node id, owner's JMAP account, access; see
    /// `jmap_account_of`). One query, by the grantee index; for JMAP shared
    /// accounts.
    pub async fn dav_shared_collections(&self, grantee: i64) -> Result<Vec<(i64, i64, Access)>> {
        let rows = sqlx::query(
            "SELECT a.node_id, p.id, p.account_id, a.access FROM dav_acl a JOIN dav_nodes n ON n.id = a.node_id JOIN dav_principals p ON p.id = n.principal_id \
             WHERE a.grantee_id = $1 AND n.collection = 1 AND n.kind IN ('calendar', 'addressbook') AND a.access IN ('read', 'readwrite') \
             AND p.active = 1 ORDER BY a.node_id",
        )
        .bind(grantee)
        .fetch_all(&self.pool)
        .await?;
        let mut out: Vec<(i64, i64, Access)> = rows
            .iter()
            .filter_map(|r| {
                let owner = r.try_get::<Option<i64>, _>(2).ok().flatten().unwrap_or(-r.get::<i64, _>(1));
                Some((r.get::<i64, _>(0), owner, Access::parse(&r.get::<String, _>(3))?))
            })
            .collect();
        for (node, owner, account, access) in self.dav_delegated_calendars(grantee).await? {
            match out.iter_mut().find(|x| x.0 == node) {
                Some(x) => x.2 = x.2.max(access),
                None => out.push((node, account.unwrap_or(-owner), access)),
            }
        }
        Ok(out)
    }
    /// What's shared with a principal: (collection node, its owner, access).
    pub async fn dav_shared_with(&self, grantee: i64) -> Result<Vec<(Node, i64, Access)>> {
        let rows = sqlx::query("SELECT node_id, access FROM dav_acl WHERE grantee_id = $1").bind(grantee).fetch_all(&self.pool).await?;
        let mut out = vec![];
        for r in rows {
            let id: i64 = r.get(0);
            let Some(a) = Access::parse(&r.get::<String, _>(1)) else { continue };
            let row = sqlx::query(sqlx::AssertSqlSafe(format!("SELECT {N_COLS} FROM dav_nodes WHERE id = $1"))).bind(id).fetch_optional(&self.pool).await?;
            if let Some(row) = row {
                let n = node_from(&row)?;
                let owner = n.principal_id;
                out.push((n, owner, a));
            }
        }
        Ok(out)
    }
    /// The owners (principal ids) who shared at least one calendar with a
    /// principal, at any access: one indexed query (`dav_acl_grantee`).
    pub async fn dav_calendar_sharers(&self, grantee: i64) -> Result<Vec<i64>> {
        let rows = sqlx::query(
            "SELECT DISTINCT n.principal_id FROM dav_acl a JOIN dav_nodes n ON n.id = a.node_id \
             WHERE a.grantee_id = $1 AND n.kind = 'calendar' AND a.access IN ('freebusy', 'read', 'readwrite')",
        )
        .bind(grantee)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(|r| r.get::<i64, _>(0)).collect())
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
    if file_share::in_files(path) {
        return Ok(file_share::grants(state, owner.id, me.id).await?.reach(path));
    }
    if !path.contains('/') {
        if !matches!(path, "calendars" | "addressbooks") {
            return Ok(None);
        }
        let any = state.db.dav_shared_with(me.id).await?.into_iter().any(|(n, o, a)| o == owner.id && n.section() == path && a >= Access::Read);
        let delegate = path == "calendars" && state.db.dav_proxy_access(owner.id, me.id).await?.is_some();
        let sealed = !crate::za_dav_shares::collections_in(path).is_empty();
        return Ok((any || delegate || sealed).then_some(Access::Read));
    }
    let Some(coll) = collection_of(path) else { return Ok(None) };
    let Some(n) = state.db.dav_node(owner.id, &coll).await? else { return Ok(None) };
    if !(n.is_calendar() || n.is_addressbook()) {
        return Ok(None);
    }
    Ok(granted(state, &n, me.id).await?.max(crate::za_dav_shares::access(&n)))
}

/// What `who` may do in someone else's calendar or address book: its
/// grant, or what the owner lets a delegate do, whichever is more.
pub async fn granted(state: &State, n: &Node, who: i64) -> Result<Option<Access>> {
    let grant = state.db.dav_grants(n.id).await?.into_iter().find(|(g, _)| *g == who).map(|x| x.1);
    let delegate = if n.is_calendar() { state.db.dav_proxy_access(n.principal_id, who).await? } else { None };
    Ok(grant.max(delegate))
}

/// Whether a request is within a grant: `depth` is the number of path
/// segments (1: the home, 2: the collection, 3+: a member).
pub fn allowed(method: &str, path: &str, access: Access, body: &[u8]) -> bool {
    let depth = path.split('/').count();
    // The root element, which picks the report (report.rs): the name alone
    // could stand in a comment of one that reads whole events.
    let fb_report = || method == "REPORT" && crate::xml::parse(body).is_ok_and(|d| d.is(CALDAV, "free-busy-query"));
    if depth == 1 {
        return method == "PROPFIND";
    }
    match access {
        Access::List => false,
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
    for o in crate::za_dav_shares::homes(state, me, section).await.unwrap_or_default() {
        if !out.contains(&o.username) {
            out.push(o.username);
        }
    }
    out
}

/// Collections of an owner's home a sharee may list: for a delegate, every
/// calendar.
pub async fn visible_in_home(state: &State, owner: i64, me: i64, section: &str) -> Vec<i64> {
    if section == "calendars" && proxy::on(state) && matches!(state.db.dav_proxy_access(owner, me).await, Ok(Some(_))) {
        return state.db.dav_children(owner, section).await.unwrap_or_default().into_iter().filter(|c| c.is_calendar()).map(|c| c.id).collect();
    }
    let mut ids: Vec<i64> = state.db.dav_shared_with(me).await.unwrap_or_default().into_iter().filter(|(n, o, a)| *o == owner && n.section() == section && *a >= Access::Read).map(|x| x.0.id).collect();
    ids.extend(crate::za_dav_shares::collections_in(section));
    ids
}

/// Whether `me` may see another principal's properties: one of them shares
/// with the other, or lookups between people are on.
pub async fn may_see(state: &State, me: &Principal, other: &Principal) -> bool {
    // The contact directory's rules, where it's on, say who sees whom.
    if state.settings().dav.free_busy_lookup && !state.settings().directory.enabled {
        return true;
    }
    shares_with(state, me, other).await
}

/// Whether one of them shares something with the other, or is the other's
/// delegate.
pub async fn shares_with(state: &State, me: &Principal, other: &Principal) -> bool {
    if proxy::between(state, me.id, other.id).await || crate::za_dav_shares::between(state, me, other).await {
        return true;
    }
    if file_share::between(state, me.id, other.id).await.unwrap_or(false) {
        return true;
    }
    state.db.dav_grants_by(me.id).await.unwrap_or_default().iter().any(|(_, g, _)| *g == other.id) || state.db.dav_shared_with(me.id).await.unwrap_or_default().iter().any(|(_, o, _)| *o == other.id)
}

/// Whether `me` may ask `owner`'s free/busy (outbox lookups and JMAP
/// Principal/getAvailability) while lookups between people are off: any
/// grant on one of the owner's calendars, while sharing is on. Errors
/// count as no.
pub async fn may_query_free_busy(state: &State, me: i64, owner: i64) -> bool {
    free_busy_owners(state, me).await.contains(&owner)
}

/// The principals `me` may ask free/busy of because they shared a calendar
/// with `me` (see `may_query_free_busy`).
pub async fn free_busy_owners(state: &State, me: i64) -> Vec<i64> {
    if !state.settings().dav.sharing {
        return vec![];
    }
    let mut out = state.db.dav_calendar_sharers(me).await.unwrap_or_default();
    out.extend(state.db.dav_proxy_for(me).await.unwrap_or_default().into_iter().map(|x| x.0));
    out.sort_unstable();
    out.dedup();
    out
}

/// The ACL method (RFC 3744 8.1) on one's own calendar, address book or
/// folder, or a calendar one runs as a delegate (manage.rs). Where people
/// are asked first (`dav.ask_before_sharing`) it answers 202: the ACL says
/// so once they accept.
pub async fn acl_method(ctx: &Ctx, t: &Target, body: &[u8]) -> Result<Response> {
    let Target::Node(_, path) = t else { return Ok(precondition(StatusCode::FORBIDDEN, DAV, "need-privileges")) };
    if !ctx.state.settings().dav.sharing {
        return Ok(precondition(StatusCode::FORBIDDEN, DAV, "need-privileges"));
    }
    let Some(n) = ctx.state.db.dav_node(ctx.principal.id, path).await? else { return Ok(empty(StatusCode::NOT_FOUND)) };
    if !manage::runs(ctx, &n).await {
        return Ok(precondition(StatusCode::FORBIDDEN, DAV, "need-privileges"));
    }
    if !(n.is_calendar() || n.is_addressbook() || file_share::shareable(&ctx.state, &n).await?) || super::directory::is_virtual(&n) {
        return Ok(precondition(StatusCode::FORBIDDEN, DAV, "no-ace-conflict"));
    }
    let doc = match crate::xml::parse(body) {
        Ok(d) if d.is(DAV, "acl") => d,
        _ => return Ok(empty(StatusCode::BAD_REQUEST)),
    };
    let mut want: Vec<(Principal, Access)> = vec![];
    let mut groups: Vec<(file_groups::Group, Access)> = vec![];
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
            Some(Target::Group(id)) => {
                let Some(g) = file_groups::by_id(&ctx.state, &id) else { return Ok(precondition(StatusCode::FORBIDDEN, DAV, "recognized-principal")) };
                if !file_share::in_files(&n.path) {
                    return Ok(precondition(StatusCode::FORBIDDEN, DAV, "allowed-principal"));
                }
                match Access::of(&privs) {
                    Ok(Access::FreeBusy) => return Ok(precondition(StatusCode::FORBIDDEN, DAV, "not-supported-privilege")),
                    Ok(_) if groups.iter().any(|(x, _)| *x == g) => return Ok(precondition(StatusCode::FORBIDDEN, DAV, "no-ace-conflict")),
                    Ok(a) => groups.push((g, a)),
                    Err(cond) => return Ok(precondition(StatusCode::FORBIDDEN, DAV, cond)),
                }
                continue;
            }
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
    let gone = old.iter().filter(|(g, _)| !want.iter().any(|(p, _)| p.id == *g)).map(|(g, _)| (*g, None));
    let want: Vec<(i64, Option<Access>)> = gone.chain(want.iter().map(|(p, a)| (p.id, Some(*a)))).collect();
    if raises_own(ctx.me(), &ctx.principal, &old, &want) {
        return Ok(precondition(StatusCode::FORBIDDEN, DAV, "allowed-principal"));
    }
    // Only files get here read-only (`shares_files`): what a sign-in can't
    // change, it can't let others change.
    let old_groups = if file_share::in_files(&n.path) { file_groups::grants_on(&ctx.state, n.id).await? } else { vec![] };
    let more = want.iter().any(|(g, a)| *a == Some(Access::ReadWrite) && !old.contains(&(*g, Access::ReadWrite)));
    if ctx.read_only && (more || groups.iter().any(|g| g.1 == Access::ReadWrite && !old_groups.contains(g))) {
        return Ok(precondition(StatusCode::FORBIDDEN, DAV, "need-privileges"));
    }
    if want.iter().all(|(_, a)| a.is_none()) {
        withdraw_all(&ctx.state, &n).await?;
    }
    let asked = apply_grants(&ctx.state, ctx.me(), &ctx.principal, &n, &old, &want).await?;
    for (g, _) in old_groups.iter().filter(|(g, _)| !groups.iter().any(|(x, _)| x == g)) {
        file_groups::set_grant(&ctx.state, &ctx.principal, &n, &g.key, None).await?;
    }
    for (g, a) in &groups {
        file_groups::set_grant(&ctx.state, &ctx.principal, &n, &g.key, Some(*a)).await?;
    }
    let _ = ctx.state.db.dav_change(n.id, "", false).await;
    jmap_change(&ctx.state, ctx.principal.id, &n, "u").await;
    Ok(empty(if asked { StatusCode::ACCEPTED } else { StatusCode::OK }))
}

/// A ShareNotification (RFC 9670 5) for the person a grant changed for;
/// `by` changed it (the owner, or a delegate of theirs).
pub async fn announce_share(state: &State, by: &Principal, owner: &Principal, n: &Node, grantee: i64, old: Option<Access>, new: Option<Access>) {
    let Ok(Some(g)) = state.db.dav_principal_by_id(grantee).await else { return };
    let Some(acc) = g.account_id else { return };
    if file_share::in_files(&n.path) {
        return file_share::announce(state, owner, n, acc, old, new).await;
    }
    let cal = n.is_calendar();
    let none = || if cal { json!({"mayReadFreeBusy": false, "mayReadItems": false, "mayWriteAll": false, "mayWriteOwn": false, "mayUpdatePrivate": false, "mayRSVP": false, "mayShare": false, "mayDelete": false}) } else { json!({"mayRead": false, "mayWrite": false, "mayShare": false, "mayDelete": false}) };
    let manages = cal && manage::manages(state, owner.id, grantee).await;
    let rights = |a: Access| {
        let mut r = a.jmap_rights(cal);
        if manages && a == Access::ReadWrite {
            r["mayShare"] = json!(true);
            r["mayDelete"] = json!(true);
        }
        r
    };
    let data = json!({
        "changedBy": crate::jmap::notify::changed_by(&by.display_name, &by.email, by.account_id),
        "objectType": if cal { "Calendar" } else { "AddressBook" },
        "objectAccountId": owner.account_id.map(|a| format!("a{a}")),
        "objectId": format!("{}{}", if cal { 'c' } else { 'b' }, n.id),
        "oldRights": old.map(rights).unwrap_or_else(none),
        "newRights": new.map(rights).unwrap_or_else(none),
        "name": n.prop_str("displayname").unwrap_or_else(|| n.name().to_string()),
    });
    crate::jmap::notify::add(state, acc, "ShareNotification", data).await;
}

/// A sharee changed something of the owner's: tell the owner (JMAP
/// CalendarEventNotification or TaskNotification). `kind`: created,
/// updated or destroyed.
pub async fn announce_change(ctx: &Ctx, path: &str, kind: &str, text: &str) {
    let Some(me) = &ctx.me else { return };
    announce_change_by(&ctx.state, &ctx.principal, me, path, kind, text).await;
}

/// `announce_change` for a change `me` made to `owner`'s `path` (over
/// CalDAV, or JMAP in a shared account).
pub async fn announce_change_by(state: &State, owner: &Principal, me: &Principal, path: &str, kind: &str, text: &str) {
    let Some(acc) = owner.account_id else { return };
    // The notification holds the event, which a zero-access owner's isn't
    // kept readable (and JMAP refuses them, so no one would see it).
    if !path.starts_with("calendars/") || crate::za::is_zero_access(state, acc).await {
        return;
    }
    let Ok(cal) = ical::parse(text) else { return };
    let todo = cal.comps.iter().any(|c| c.name == "VTODO");
    let node = state.db.dav_node(owner.id, path).await.ok().flatten();
    let mut o = Map::new();
    o.insert("changedBy".into(), crate::jmap::notify::changed_by(&me.display_name, &me.email, me.account_id));
    o.insert("type".into(), json!(kind));
    o.insert("isDraft".into(), json!(false));
    o.insert(if todo { "taskId" } else { "calendarEventId" }.into(), node.map(|n| json!(format!("{}{}", if todo { 'x' } else { 'v' }, n.resource_id))).unwrap_or(Value::Null));
    o.insert(if todo { "task" } else { "event" }.into(), jscal::to_jscalendar(&cal).map(Value::Object).unwrap_or(Value::Null));
    crate::jmap::notify::add(state, acc, if todo { "TaskNotification" } else { "CalendarEventNotification" }, Value::Object(o)).await;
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
    let own = ctx.state.db.dav_grants(n.id).await.unwrap_or_default().into_iter().map(|(g, a)| (Grantee::Person(g), a, None));
    let groups = if file_share::in_files(&n.path) { file_groups::grants_on(&ctx.state, n.id).await.unwrap_or_default() } else { vec![] };
    let own = own.chain(groups.into_iter().map(|(g, a)| (Grantee::Group(g.key), a, None)));
    let above = file_share::inherited(ctx, n).await.into_iter().map(|(g, a, from)| (g, a, Some(from)));
    for (g, a, from) in own.chain(above) {
        let href = match g {
            Grantee::Person(id) => ctx.state.db.dav_principal_by_id(id).await.ok().flatten().map(|p| href_principal(&p.username)),
            Grantee::Group(k) => file_groups::by_key(&ctx.state, &k).map(|g| g.href()),
        };
        let Some(href) = href else { continue };
        w.open(DAV, "ace");
        w.open(DAV, "principal");
        w.text_el(DAV, "href", &href);
        w.close(DAV, "principal");
        w.open(DAV, "grant");
        for (ns, name) in a.privileges().into_iter().filter(|(_, n)| *n != "read-current-user-privilege-set") {
            w.open(DAV, "privilege");
            w.empty(ns, name);
            w.close(DAV, "privilege");
        }
        w.close(DAV, "grant");
        // RFC 3744 5.5.4.
        if let Some(from) = from {
            w.open(DAV, "inherited");
            w.text_el(DAV, "href", &href_node(&ctx.principal.username, &from, true));
            w.close(DAV, "inherited");
        }
        w.close(DAV, "ace");
    }
    w.close(DAV, "acl");
}

/// The principals a collection's ACL names (acl-principal-prop-set).
pub async fn acl_principals(ctx: &Ctx, path: &str) -> Result<Vec<Principal>> {
    let Some(coll) = collection_of(path).or_else(|| (!path.contains('/')).then(|| path.to_string())) else { return Ok(vec![]) };
    let mut out = vec![ctx.principal.clone()];
    if file_share::in_files(path) {
        for id in file_share::grantees(ctx, path).await? {
            out.extend(ctx.state.db.dav_principal_by_id(id).await?);
        }
        return Ok(out);
    }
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
    let node = match collection_of(path) {
        Some(c) if ctx.me.is_some() => ctx.state.db.dav_node(ctx.principal.id, &c).await?,
        _ => None,
    };
    let reads = match &node {
        Some(n) => manage::runs(ctx, n).await,
        None => ctx.me.is_none(),
    };
    if !reads {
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
    if file_share::in_files(path) {
        for g in file_share::groups_at(ctx, path).await? {
            super::props::response(ctx, &super::props::Res::Group(g), &want, &mut w).await;
        }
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

/// Most `shareWith` entries one update may name (each costs lookups).
pub const MAX_SHARE_ENTRIES: usize = 1000;

/// A `Calendar/set`, `TaskList/set` or `AddressBook/set` error: (JMAP
/// SetError type, description).
pub type SetErr = (&'static str, String);

/// What an update's patch does to `shareWith` (RFC 8620 5.3 PatchObject).
#[derive(Debug, Clone, PartialEq)]
pub enum ShareEdit {
    /// `shareWith` itself: the whole map (null: shared with no one).
    Replace(Map<String, Value>),
    /// `shareWith/<principal>` and `shareWith/<principal>/<right>`
    /// pointers, by unescaped principal id.
    Entries(Vec<(String, EntryEdit)>),
}

/// A change to one principal's entry in `shareWith`.
#[derive(Debug, Clone, PartialEq)]
pub enum EntryEdit {
    /// `shareWith/<id>`: an object, their rights now.
    Set(Map<String, Value>),
    /// `shareWith/<id>`: null, no longer shared with them.
    Remove,
    /// `shareWith/<id>/<right>`: one right (null takes it away), applied
    /// in order.
    Rights(Vec<(String, Option<bool>)>),
}

/// One reference token of a JSON Pointer (RFC 6901 4): `~1` is `/` and
/// `~0` is `~`; any other `~` makes it invalid.
pub fn unescape_pointer(s: &str) -> Option<String> {
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars();
    while let Some(c) = it.next() {
        if c != '~' {
            out.push(c);
            continue;
        }
        match it.next() {
            Some('0') => out.push('~'),
            Some('1') => out.push('/'),
            _ => return None,
        }
    }
    Some(out)
}

/// The `shareWith` part of a collection's PatchObject, checked: values of
/// the right type, valid pointers, no pointer the prefix of another (RFC
/// 8620 5.3). `None` where the patch leaves `shareWith` alone.
pub fn parse_share_patch(patch: &Map<String, Value>) -> std::result::Result<Option<ShareEdit>, SetErr> {
    let mut whole: Option<Map<String, Value>> = None;
    let mut entries: Vec<(String, EntryEdit)> = vec![];
    for (key, v) in patch {
        let rest = match key.strip_prefix("shareWith") {
            Some("") => {
                whole = Some(match v {
                    Value::Null => Map::new(),
                    Value::Object(m) => m.clone(),
                    _ => return Err(("invalidProperties", "shareWith must be an object or null".into())),
                });
                continue;
            }
            Some(r) => match r.strip_prefix('/') {
                Some(r) => r,
                // e.g. "shareWithX": not shareWith.
                None => continue,
            },
            None => continue,
        };
        if entries.len() >= MAX_SHARE_ENTRIES {
            return Err(("invalidProperties", format!("At most {MAX_SHARE_ENTRIES} shareWith entries")));
        }
        let mut tokens = rest.splitn(3, '/');
        let who = tokens.next().and_then(unescape_pointer).ok_or_else(|| ("invalidPatch", format!("Invalid pointer {key}")))?;
        let right = match tokens.next() {
            Some(t) => Some(unescape_pointer(t).ok_or_else(|| ("invalidPatch", format!("Invalid pointer {key}")))?),
            None => None,
        };
        if tokens.next().is_some() {
            return Err(("invalidPatch", format!("{key}: rights are booleans, nothing is inside them")));
        }
        let at = entries.iter().position(|(p, _)| *p == who);
        match right {
            None => {
                let edit = match v {
                    Value::Null => EntryEdit::Remove,
                    Value::Object(m) => EntryEdit::Set(m.clone()),
                    _ => return Err(("invalidProperties", format!("{key} must be an object or null"))),
                };
                if at.is_some() {
                    return Err(("invalidPatch", format!("{key} overlaps another patch of the same entry")));
                }
                entries.push((who, edit));
            }
            Some(right) => {
                let val = match v {
                    Value::Null => None,
                    Value::Bool(b) => Some(*b),
                    _ => return Err(("invalidProperties", format!("{key} must be a boolean or null"))),
                };
                match at.map(|i| &mut entries[i].1) {
                    Some(EntryEdit::Rights(list)) => list.push((right, val)),
                    Some(_) => return Err(("invalidPatch", format!("{key} overlaps another patch of the same entry"))),
                    None => entries.push((who, EntryEdit::Rights(vec![(right, val)]))),
                }
            }
        }
    }
    match (whole, entries.is_empty()) {
        (Some(_), false) => Err(("invalidPatch", "shareWith and a pointer inside it in the same patch".into())),
        (Some(m), true) if m.len() > MAX_SHARE_ENTRIES => Err(("invalidProperties", format!("At most {MAX_SHARE_ENTRIES} shareWith entries"))),
        (Some(m), true) => Ok(Some(ShareEdit::Replace(m))),
        (None, false) => Ok(Some(ShareEdit::Entries(entries))),
        (None, true) => Ok(None),
    }
}

/// The access JMAP rights amount to on a collection (`calendar`: a
/// calendar or task list), if any. Grants here are free/busy, read or
/// read-write (DAV:read-free-busy, DAV:read, DAV:write), so only rights
/// that give one of those whole count: mayWriteOwn or mayRSVP alone don't
/// give write access (`unsupported_right` refuses them).
pub fn access_of_rights(rights: &Map<String, Value>, calendar: bool) -> Option<Access> {
    let r = |k: &str| rights.get(k).and_then(|x| x.as_bool()).unwrap_or(false);
    if r("mayWriteAll") || r("mayWrite") {
        Some(Access::ReadWrite)
    } else if r("mayReadItems") || r("mayRead") {
        Some(Access::Read)
    } else if r("mayReadFreeBusy") && calendar {
        Some(Access::FreeBusy)
    } else {
        None
    }
}

/// A right asked for in `shareWith` that grants here can't give as asked,
/// so the change is refused rather than granting more or less: writing
/// one's own events or only replying (mayWriteOwn, mayRSVP) without
/// writing all of them, resharing (mayShare, mayAdmin) and deleting the
/// collection (mayDelete), which stay the owner's. mayUpdatePrivate is
/// taken and changes nothing (no per-user properties are kept); a right
/// that isn't a boolean is refused too. Rights not named are ignored.
pub fn unsupported_right(rights: &Map<String, Value>, calendar: bool) -> Option<String> {
    if let Some((k, _)) = rights.iter().find(|(_, v)| !v.is_boolean()) {
        return Some(format!("{} must be true or false", k.chars().take(64).collect::<String>()));
    }
    let r = |k: &str| rights.get(k).and_then(|x| x.as_bool()).unwrap_or(false);
    if let Some(k) = ["mayShare", "mayAdmin", "mayDelete"].into_iter().find(|k| r(k)) {
        return Some(format!("{k} isn't given to others here: only the owner shares or deletes a collection"));
    }
    let writes = r("mayWriteAll") || (!calendar && r("mayWrite"));
    if let Some(k) = ["mayWriteOwn", "mayRSVP"].into_iter().find(|k| calendar && r(k) && !writes) {
        return Some(format!("{k} is only given with mayWriteAll: grants here are free/busy, read or read-write"));
    }
    None
}

/// The principal (`P<account id>`) a grant may go to: an active account
/// with calendars and contacts.
pub(crate) async fn grantee_for(state: &State, pid: &str) -> Result<std::result::Result<i64, SetErr>> {
    let unknown = || ("invalidProperties", format!("Unknown principal {}", pid.chars().take(64).collect::<String>()));
    let Some(acc) = pid.strip_prefix('P').filter(|x| !x.is_empty() && x.bytes().all(|b| b.is_ascii_digit())).and_then(|x| x.parse::<i64>().ok()) else { return Ok(Err(unknown())) };
    let Some(a) = state.db.get_account(acc).await?.filter(|a| a.active) else { return Ok(Err(unknown())) };
    let Some(p) = principal_for_account(state, &a).await? else { return Ok(Err(("invalidProperties", format!("{pid} has no calendars or contacts")))) };
    Ok(Ok(p.id))
}

/// Note a wanted grant; a later one for the same person (`P1` and `P01`
/// name the same account) wins.
fn want_grant(want: &mut Vec<(i64, Option<Access>)>, g: i64, a: Option<Access>) {
    match want.iter_mut().find(|(p, _)| *p == g) {
        Some(w) => w.1 = a,
        None => want.push((g, a)),
    }
}

/// Whether `want` gives `by`, a delegate, more of `owner`'s collection than
/// their own grant does now: it would outlast their delegation.
fn raises_own(by: &Principal, owner: &Principal, old: &[(i64, Access)], want: &[(i64, Option<Access>)]) -> bool {
    let had = old.iter().find(|(g, _)| *g == by.id).map(|x| x.1);
    by.id != owner.id && want.iter().any(|(g, a)| *g == by.id && *a > had)
}

fn not_oneself() -> SetErr {
    ("forbidden", "A delegate can't share a calendar with themselves".into())
}

/// Shared with no one takes back the invitations not answered as well. A
/// list that names someone doesn't: `DAV:acl` and `shareWith` leave out
/// those asked, so whoever sent it may not know of them.
async fn withdraw_all(state: &State, n: &Node) -> Result<()> {
    if state.settings().dav.ask_before_sharing {
        state.db.dav_uninvite_all(n.id).await?;
    }
    Ok(())
}

/// Make a collection's grants `want` (grantee, access; None: no grant),
/// telling each person whose grant changes. With `dav.ask_before_sharing`,
/// people it's new to are invited instead (invites.rs); true when some were.
async fn apply_grants(state: &State, by: &Principal, owner: &Principal, n: &Node, old: &[(i64, Access)], want: &[(i64, Option<Access>)]) -> Result<bool> {
    let ask = state.settings().dav.ask_before_sharing && !file_share::in_files(&n.path);
    let mut asked = false;
    for (g, a) in want {
        let before = old.iter().find(|(o, _)| o == g).map(|x| x.1);
        if let Some(a) = a.filter(|a| ask && *a >= Access::Read && before < Some(Access::Read)) {
            state.db.dav_ask(n.id, *g, a).await?;
            asked = true;
            continue;
        }
        if ask && *a < Some(Access::Read) {
            state.db.dav_uninvite(n.id, *g).await?;
        }
        if before != *a {
            state.db.dav_set_grant(n.id, *g, *a).await?;
            announce_share(state, by, owner, n, *g, before, *a).await;
        }
    }
    Ok(asked)
}

/// Check the `shareWith` a JMAP /set create gives (an object or null),
/// before the collection is made: each entry's rights an object, for a
/// principal grants may go to, while sharing is on. Pointers
/// (`shareWith/<id>`) only patch existing collections.
pub async fn check_new_share_with(state: &State, o: &Map<String, Value>, calendar: bool) -> Result<std::result::Result<(), SetErr>> {
    if o.keys().any(|k| k.starts_with("shareWith/")) {
        return Ok(Err(("invalidProperties", "shareWith/<id> patches an existing collection; give shareWith whole".into())));
    }
    let m = match o.get("shareWith") {
        None | Some(Value::Null) => return Ok(Ok(())),
        Some(Value::Object(m)) => m,
        Some(_) => return Ok(Err(("invalidProperties", "shareWith must be an object or null".into()))),
    };
    if m.is_empty() {
        return Ok(Ok(()));
    }
    if !state.settings().dav.sharing {
        return Ok(Err(("forbidden", "Sharing is off on this server".into())));
    }
    if m.len() > MAX_SHARE_ENTRIES {
        return Ok(Err(("invalidProperties", format!("At most {MAX_SHARE_ENTRIES} shareWith entries"))));
    }
    for (pid, rights) in m {
        let Some(r) = rights.as_object() else {
            return Ok(Err(("invalidProperties", format!("The rights of {} are an object", pid.chars().take(64).collect::<String>()))));
        };
        if let Some(e) = unsupported_right(r, calendar) {
            return Ok(Err(("invalidProperties", e)));
        }
        if let Err(e) = grantee_for(state, pid).await? {
            return Ok(Err(e));
        }
    }
    Ok(Ok(()))
}

/// Set a collection's grants from JMAP `shareWith` (principal id -> rights),
/// as `by` asks. True when someone was invited rather than given it.
pub async fn set_share_with(state: &State, by: &Principal, owner: &Principal, n: &Node, v: &Value) -> Result<std::result::Result<bool, SetErr>> {
    let mut want: Vec<(i64, Option<Access>)> = vec![];
    for (pid, rights) in v.as_object().into_iter().flatten() {
        let g = match grantee_for(state, pid).await? {
            Ok(g) => g,
            Err(e) => return Ok(Err(e)),
        };
        if g == owner.id {
            continue;
        }
        let Some(r) = rights.as_object() else { return Ok(Err(("invalidProperties", format!("The rights of {} are an object", pid.chars().take(64).collect::<String>())))) };
        if let Some(e) = unsupported_right(r, n.is_calendar()) {
            return Ok(Err(("invalidProperties", e)));
        }
        let Some(access) = access_of_rights(r, n.is_calendar()) else { continue };
        want_grant(&mut want, g, Some(access));
    }
    let old = state.db.dav_grants(n.id).await?;
    for (g, _) in &old {
        if !want.iter().any(|(p, _)| p == g) {
            want.push((*g, None));
        }
    }
    if raises_own(by, owner, &old, &want) {
        return Ok(Err(not_oneself()));
    }
    if want.iter().all(|(_, a)| a.is_none()) {
        withdraw_all(state, n).await?;
    }
    Ok(Ok(apply_grants(state, by, owner, n, &old, &want).await?))
}

/// Apply the `shareWith` part of a JMAP collection update: the whole map,
/// or `shareWith/<principal>` (an object or null) and
/// `shareWith/<principal>/<right>` pointers (RFC 8620 5.3), which add,
/// change or take away one person's grant and leave the others as they
/// are. Nothing changes unless the whole patch is valid. True when someone
/// was invited rather than given it (`dav.ask_before_sharing`).
pub async fn patch_share_with(state: &State, by: &Principal, owner: &Principal, n: &Node, patch: &Map<String, Value>) -> Result<std::result::Result<bool, SetErr>> {
    let edit = match parse_share_patch(patch) {
        Ok(Some(e)) => e,
        Ok(None) => return Ok(Ok(false)),
        Err(e) => return Ok(Err(e)),
    };
    if !state.settings().dav.sharing {
        return Ok(Err(("forbidden", "Sharing is off on this server".into())));
    }
    let entries = match edit {
        ShareEdit::Replace(m) => {
            return set_share_with(state, by, owner, n, &Value::Object(m)).await;
        }
        ShareEdit::Entries(e) => e,
    };
    let calendar = n.is_calendar();
    let old = state.db.dav_grants(n.id).await?;
    // RFC 8620 5.3: the parts before the last must exist; shared with no
    // one, shareWith is null. Taking back an invitation still goes: those
    // asked aren't in it.
    let taking_back = state.settings().dav.ask_before_sharing && entries.iter().all(|(_, e)| *e == EntryEdit::Remove);
    if old.is_empty() && !taking_back {
        return Ok(Err(("invalidPatch", "shareWith is null: set the whole of it".into())));
    }
    // The current entries as shareWith names them.
    let mut current: Vec<(String, i64, Access)> = Vec::with_capacity(old.len());
    for (g, a) in &old {
        if let Some(acc) = state.db.dav_principal_by_id(*g).await?.and_then(|p| p.account_id) {
            current.push((format!("P{acc}"), *g, *a));
        }
    }
    let mut want: Vec<(i64, Option<Access>)> = vec![];
    for (pid, edit) in entries {
        let had = current.iter().find(|(p, _, _)| *p == pid);
        let change = match edit {
            EntryEdit::Remove => match had {
                Some((_, g, _)) => Some((*g, None)),
                // Asked, and not in shareWith: this takes it back.
                None if state.settings().dav.ask_before_sharing => grantee_for(state, &pid).await?.ok().map(|g| (g, None)),
                None => None,
            },
            EntryEdit::Set(rights) => {
                let g = match had {
                    Some((_, g, _)) => *g,
                    None => match grantee_for(state, &pid).await? {
                        Ok(g) => g,
                        Err(e) => return Ok(Err(e)),
                    },
                };
                if let Some(e) = unsupported_right(&rights, calendar) {
                    return Ok(Err(("invalidProperties", e)));
                }
                (g != owner.id).then(|| (g, access_of_rights(&rights, calendar)))
            }
            EntryEdit::Rights(list) => {
                let Some((_, g, a)) = had else { return Ok(Err(("invalidPatch", format!("shareWith has no entry for {pid}")))) };
                let mut rights = match a.jmap_rights(calendar) {
                    Value::Object(m) => m,
                    _ => Map::new(),
                };
                for (k, v) in list {
                    let on = v.unwrap_or(false);
                    // A grant is free/busy, read or read-write: taking away
                    // one right of a level takes that level (and those above
                    // it) away, or the others of the level would keep it.
                    if !on {
                        let cleared: &[&str] = match k.as_str() {
                            "mayReadFreeBusy" => &["mayReadFreeBusy", "mayReadItems", "mayRead", "mayWriteAll", "mayWriteOwn", "mayWrite", "mayUpdatePrivate", "mayRSVP"],
                            "mayReadItems" | "mayRead" => &["mayReadItems", "mayRead", "mayWriteAll", "mayWriteOwn", "mayWrite", "mayUpdatePrivate", "mayRSVP"],
                            "mayWriteAll" | "mayWriteOwn" | "mayWrite" | "mayUpdatePrivate" | "mayRSVP" => &["mayWriteAll", "mayWriteOwn", "mayWrite", "mayUpdatePrivate", "mayRSVP"],
                            _ => &[],
                        };
                        for c in cleared {
                            if rights.contains_key(*c) {
                                rights.insert((*c).to_string(), Value::Bool(false));
                            }
                        }
                    }
                    rights.insert(k, Value::Bool(on));
                }
                if let Some(e) = unsupported_right(&rights, calendar) {
                    return Ok(Err(("invalidProperties", e)));
                }
                Some((*g, access_of_rights(&rights, calendar)))
            }
        };
        if let Some((g, a)) = change {
            want_grant(&mut want, g, a);
        }
    }
    if raises_own(by, owner, &old, &want) {
        return Ok(Err(not_oneself()));
    }
    Ok(Ok(apply_grants(state, by, owner, n, &old, &want).await?))
}

#[cfg(test)]
#[path = "share_tests.rs"]
mod tests;
