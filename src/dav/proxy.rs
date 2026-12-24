//! Calendar delegates (caldav-proxy, as Apple's Calendar Server defined it
//! and the Picacho app uses it): the people an account lets read, or read
//! and change, all its calendars.
//!
//! Below each principal are two group principals, `calendar-proxy-read` and
//! `calendar-proxy-write`, whose `DAV:group-member-set` (RFC 3744 4.3) is
//! the delegates; only the account itself sees and changes them. A
//! principal's `calendar-proxy-read-for` and `calendar-proxy-write-for`
//! name those it's a delegate of, whose calendars it reaches at their own
//! URLs, as shared ones (share.rs): to read, or to change what's in them.
//!
//! Members are people, never groups, so being a delegate of a delegate
//! gives nothing. Nothing is cached: a delegate taken away is out at the
//! next request. With `dav.delegates_manage_calendars` those who may write
//! also make, delete, share and rename the calendars (manage.rs). Zero-access calendars are sealed to their owner, so they
//! can't be delegated.
use super::share::Access;
use super::*;
use crate::xml::{Element, Writer};
use sqlx::Row as _;

pub const READ: &str = "calendar-proxy-read";
pub const WRITE: &str = "calendar-proxy-write";
/// Most delegates in one group.
const MAX_DELEGATES: usize = 100;
/// Most calendars a delegate is told of one by one.
const MAX_ANNOUNCED: usize = 50;

pub fn group_name(writes: bool) -> &'static str {
    if writes { WRITE } else { READ }
}

pub fn href_group(user: &str, writes: bool) -> String {
    format!("{}{}/", href_principal(user), group_name(writes))
}

/// Whether delegation is offered: it's a kind of sharing.
pub fn on(state: &State) -> bool {
    state.settings().dav.sharing
}

fn access_of(writes: i64) -> Access {
    if writes != 0 { Access::ReadWrite } else { Access::Read }
}

/// Owners whose calendars aren't sealed: a zero-access account's
/// delegates, from before it was one, have no access.
pub(super) const OPEN_OWNER: &str = "p.active = 1 AND NOT EXISTS (SELECT 1 FROM za_accounts z WHERE z.account_id = p.account_id)";

impl crate::db::Db {
    /// The members of one of an owner's groups.
    pub async fn dav_proxies(&self, owner: i64, writes: bool) -> Result<Vec<i64>> {
        let rows = sqlx::query("SELECT delegate_id FROM dav_proxies WHERE owner_id = $1 AND writes = $2 ORDER BY delegate_id").bind(owner).bind(writes as i64).fetch_all(&self.pool).await?;
        Ok(rows.iter().map(|r| r.get::<i64, _>(0)).collect())
    }
    /// Replace the members of one of an owner's groups.
    async fn dav_set_proxies(&self, owner: i64, writes: bool, members: &[i64]) -> Result<()> {
        let mut tx = self.begin().await?;
        sqlx::query("DELETE FROM dav_proxies WHERE owner_id = $1 AND writes = $2").bind(owner).bind(writes as i64).execute(&mut *tx.tx).await?;
        for m in members {
            sqlx::query("INSERT INTO dav_proxies (owner_id, delegate_id, writes) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING").bind(owner).bind(m).bind(writes as i64).execute(&mut *tx.tx).await?;
        }
        tx.commit().await
    }
    /// What an owner lets a delegate do with their calendars.
    pub async fn dav_proxy_access(&self, owner: i64, delegate: i64) -> Result<Option<Access>> {
        let r = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT d.writes FROM dav_proxies d JOIN dav_principals p ON p.id = d.owner_id WHERE d.owner_id = $1 AND d.delegate_id = $2 AND {OPEN_OWNER} ORDER BY d.writes DESC"
        )))
        .bind(owner)
        .bind(delegate)
        .fetch_optional(&self.pool)
        .await?;
        Ok(r.map(|r| access_of(r.get::<i64, _>(0))))
    }
    /// Those a principal is a delegate of: (owner's id, user name, the
    /// group is the writing one).
    pub async fn dav_proxy_for(&self, delegate: i64) -> Result<Vec<(i64, String, bool)>> {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT p.id, p.username, d.writes FROM dav_proxies d JOIN dav_principals p ON p.id = d.owner_id WHERE d.delegate_id = $1 AND {OPEN_OWNER} ORDER BY p.username, d.writes"
        )))
        .bind(delegate)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(|r| (r.get::<i64, _>(0), r.get::<String, _>(1), r.get::<i64, _>(2) != 0)).collect())
    }
    /// The calendars a principal reaches as a delegate: (node, owner's
    /// principal, owner's account, access).
    pub async fn dav_delegated_calendars(&self, delegate: i64) -> Result<Vec<(i64, i64, Option<i64>, Access)>> {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT n.id, p.id, p.account_id, MAX(d.writes) FROM dav_proxies d JOIN dav_principals p ON p.id = d.owner_id \
             JOIN dav_nodes n ON n.principal_id = p.id AND n.collection = 1 AND n.kind = 'calendar' \
             WHERE d.delegate_id = $1 AND {OPEN_OWNER} GROUP BY n.id, p.id, p.account_id ORDER BY n.id"
        )))
        .bind(delegate)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(|r| (r.get::<i64, _>(0), r.get::<i64, _>(1), r.try_get::<Option<i64>, _>(2).ok().flatten(), access_of(r.get::<i64, _>(3)))).collect())
    }
}

/// Whether one of them is the other's delegate.
pub async fn between(state: &State, a: i64, b: i64) -> bool {
    on(state) && (matches!(state.db.dav_proxy_access(a, b).await, Ok(Some(_))) || matches!(state.db.dav_proxy_access(b, a).await, Ok(Some(_))))
}

/// `calendar-proxy-read-for`, `calendar-proxy-write-for` and (`None`) the
/// groups `p` is in (`DAV:group-membership`), for `p` itself.
pub async fn write_for(state: &State, p: &Principal, writes: Option<bool>, w: &mut Writer) {
    if !on(state) {
        return;
    }
    for (_, owner, writing) in state.db.dav_proxy_for(p.id).await.unwrap_or_default() {
        match writes {
            None => w.text_el(DAV, "href", &href_group(&owner, writing)),
            Some(x) if x == writing => w.text_el(DAV, "href", &href_principal(&owner)),
            _ => {}
        }
    }
}

/// The delegates in one of `p`'s groups.
pub async fn write_members(state: &State, p: &Principal, writes: bool, w: &mut Writer) {
    for id in state.db.dav_proxies(p.id, writes).await.unwrap_or_default() {
        if let Ok(Some(d)) = state.db.dav_principal_by_id(id).await {
            w.text_el(DAV, "href", &href_principal(&d.username));
        }
    }
}

/// The people `group-member-set` names, or why it can't be.
async fn members_of(ctx: &Ctx, e: &Element) -> Result<std::result::Result<Vec<i64>, &'static str>> {
    let mut out = vec![];
    let hrefs: Vec<String> = e.children_named(DAV, "href").map(|h| h.text().trim().to_string()).collect();
    if hrefs.len() > MAX_DELEGATES {
        return Ok(Err("Too many delegates"));
    }
    for h in hrefs {
        let who = match target(&h) {
            Some(Target::Principal(u)) => ctx.state.db.dav_principal(&u).await?.filter(|p| p.active),
            Some(Target::Proxy(..)) => return Ok(Err("Delegates are people, not groups")),
            _ => None,
        };
        let Some(who) = who else { return Ok(Err("No such principal")) };
        if who.id == ctx.principal.id {
            return Ok(Err("You can't be your own delegate"));
        }
        if !out.contains(&who.id) {
            out.push(who.id);
        }
    }
    Ok(Ok(out))
}

/// PROPPATCH of one of the signed-in principal's own groups: only
/// `group-member-set` can be set.
pub async fn proppatch(ctx: &Ctx, writes: bool, body: &[u8]) -> Result<Response> {
    let doc = match crate::xml::parse(body) {
        Ok(d) if d.is(DAV, "propertyupdate") => d,
        _ => return Ok(empty(StatusCode::BAD_REQUEST)),
    };
    let sealed = ctx.state.db.dav_za_account(ctx.principal.id).await?.is_some();
    let mut members: Option<Vec<i64>> = None;
    let mut results: Vec<(String, String, Option<&'static str>)> = vec![];
    for op in doc.elements() {
        let set = op.is(DAV, "set");
        if !set && !op.is(DAV, "remove") {
            continue;
        }
        for e in op.child(DAV, "prop").into_iter().flat_map(|p| p.elements()) {
            let refused = if !e.is(DAV, "group-member-set") {
                Some("Only group-member-set can be set")
            } else if sealed {
                Some("Zero-access calendars can't be delegated")
            } else if !set {
                members = Some(vec![]);
                None
            } else {
                match members_of(ctx, e).await? {
                    Ok(m) => {
                        members = Some(m);
                        None
                    }
                    Err(why) => Some(why),
                }
            };
            results.push((e.ns.clone(), e.name.clone(), refused));
        }
    }
    let failed = results.iter().any(|r| r.2.is_some());
    if let Some(m) = members.filter(|_| !failed) {
        replace(ctx, writes, &m).await?;
        if ctx.minimal {
            return Ok(empty(StatusCode::OK));
        }
    }
    let mut w = props::multistatus();
    w.open(DAV, "response");
    w.text_el(DAV, "href", &href_group(&ctx.principal.username, writes));
    for (ns, name, refused) in results {
        // RFC 4918 9.2: all or nothing.
        let code = match (refused, failed) {
            (Some(_), _) => StatusCode::FORBIDDEN,
            (None, true) => StatusCode::FAILED_DEPENDENCY,
            _ => StatusCode::OK,
        };
        w.open(DAV, "propstat");
        w.open(DAV, "prop");
        w.empty(&ns, &name);
        w.close(DAV, "prop");
        w.text_el(DAV, "status", &status_line(code));
        if let Some(why) = refused {
            w.text_el(DAV, "responsedescription", why);
        }
        w.close(DAV, "propstat");
    }
    w.close(DAV, "response");
    w.close(DAV, "multistatus");
    Ok(xml_response(StatusCode::MULTI_STATUS, w.finish()))
}

async fn replace(ctx: &Ctx, writes: bool, members: &[i64]) -> Result<()> {
    let (state, owner) = (&ctx.state, &ctx.principal);
    let before = state.db.dav_proxies(owner.id, writes).await?;
    let changed: Vec<i64> = before.iter().filter(|m| !members.contains(m)).chain(members.iter().filter(|m| !before.contains(m))).copied().collect();
    if changed.is_empty() {
        return Ok(());
    }
    let calendars: Vec<Node> = state.db.dav_children(owner.id, "calendars").await?.into_iter().filter(|c| c.collection && c.is_calendar()).take(MAX_ANNOUNCED).collect();
    let mut old = vec![];
    for c in &calendars {
        for m in &changed {
            old.push(share::granted(state, c, *m).await?);
        }
    }
    state.db.dav_set_proxies(owner.id, writes, members).await?;
    // Told as of a calendar shared with them, or no longer.
    let mut old = old.into_iter();
    for c in &calendars {
        for m in &changed {
            let (was, is) = (old.next().flatten(), share::granted(state, c, *m).await?);
            if was != is {
                share::announce_share(state, owner, owner, c, *m, was, is).await;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "proxy_tests.rs"]
mod tests;
