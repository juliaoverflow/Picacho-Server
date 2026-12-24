//! Delegates who run the owner's calendars (`dav.delegates_manage_calendars`,
//! off by default): a write delegate (proxy.rs) may then also make the
//! owner's calendars, delete them, say who they're shared with and change
//! their settings, over CalDAV and JMAP. What they do is done as the owner
//! would: the same change logs, and the same cancellations to guests over
//! CalDAV.
//!
//! Whose a setting is over CalDAV (`setting`): the name, description and
//! time zone are the calendar's, for everyone who hasn't set their own. The
//! color and order are each person's own, as over JMAP: a delegate sets how
//! they see it, and the owner's stay. Default alarms and whether the
//! calendar counts as busy are the owner's alone. Over JMAP all of these
//! but the description are a delegate's own, as anyone's it's shared with
//! (personal.rs, src/jmap/dav.rs).
//!
//! Who the delegates are stays the owner's alone (proxy.rs). A delegate
//! can't grant themselves anything: it would outlast their delegation.
use super::share::Access;
use super::*;

/// Most events of a deleted calendar its owner is told of one by one.
const MAX_ANNOUNCED: usize = 50;

impl crate::db::Db {
    /// The JMAP accounts of those whose calendars `delegate` may write
    /// (`jmap_account_of`).
    async fn dav_write_delegators(&self, delegate: i64) -> Result<Vec<i64>> {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT p.id, p.account_id FROM dav_proxies d JOIN dav_principals p ON p.id = d.owner_id WHERE d.delegate_id = $1 AND d.writes = 1 AND {} ORDER BY p.id",
            proxy::OPEN_OWNER
        )))
        .bind(delegate)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(|r| r.try_get::<Option<i64>, _>(1).ok().flatten().unwrap_or(-r.get::<i64, _>(0))).collect())
    }
}

fn on(state: &State) -> bool {
    proxy::on(state) && state.settings().dav.delegates_manage_calendars
}

/// Whether `who` runs the calendars of `owner` (another principal).
/// Errors count as no.
pub async fn manages(state: &State, owner: i64, who: i64) -> bool {
    on(state) && matches!(state.db.dav_proxy_access(owner, who).await, Ok(Some(Access::ReadWrite)))
}

/// The JMAP accounts whose calendars `who` runs.
pub async fn accounts(state: &State, who: i64) -> Result<Vec<i64>> {
    if !on(state) {
        return Ok(vec![]);
    }
    state.db.dav_write_delegators(who).await
}

/// Whether the sign-in may share and delete `n`: its owner, or for a
/// calendar a delegate who runs them.
pub async fn runs(ctx: &Ctx, n: &Node) -> bool {
    match &ctx.me {
        None => true,
        Some(me) => n.is_calendar() && manages(&ctx.state, ctx.principal.id, me.id).await,
    }
}

/// Whose a property of the owner's calendar is, when a delegate who runs it
/// sets it with PROPPATCH.
pub enum Setting {
    /// The calendar's, for everyone.
    Shared,
    /// The delegate's own, kept under this key (`dav_user_props`).
    Own(&'static str),
    /// The owner's alone.
    Owners,
}

pub fn setting(ns: &str, name: &str) -> Setting {
    match (ns, name) {
        (CALDAV, "calendar-description" | "calendar-timezone" | "calendar-timezone-id") => Setting::Shared,
        (APPLE, "calendar-color") => Setting::Own("color"),
        (APPLE, "calendar-order") => Setting::Own("order"),
        // Default alarms ring on the owner's devices, and
        // schedule-calendar-transp is "the owner's busy time information"
        // (RFC 6638 9.1, which lets it be protected).
        (CALDAV, _) => Setting::Owners,
        // The name, and dead properties: DAV:write-properties, which
        // delegates have, is for those (RFC 3744 3.3).
        _ => Setting::Shared,
    }
}

/// The keys a delegate's own name or time zone, set over JMAP, is kept under
/// (personal.rs) for the property `e`: its value's first.
fn own_keys(e: &crate::xml::Element) -> &'static [&'static str] {
    match (e.ns.as_str(), e.name.as_str()) {
        (DAV, "displayname") => &["displayname"],
        (CALDAV, "calendar-timezone") => &["timezone", "timezone_id"],
        (CALDAV, "calendar-timezone-id") => &["timezone_id", "timezone"],
        _ => &[],
    }
}

/// Whether `e` sets the name or time zone the delegate is shown as their
/// own: an app saving a calendar whole sends it back, and that mustn't make
/// it everyone's.
pub fn is_own_echoed(own: &Map<String, Value>, e: &crate::xml::Element) -> bool {
    let shown = own_keys(e).first().and_then(|k| own.get(*k)).and_then(|v| v.as_str());
    // XML turns the VTIMEZONE's CRLFs into LFs.
    shown.is_some_and(|s| s.split_whitespace().eq(e.text().split_whitespace()))
}

/// A name or time zone a delegate sets for everyone is theirs too: their
/// own would hide it from them.
pub fn drop_own(own: &mut Map<String, Value>, e: &crate::xml::Element) {
    for k in own_keys(e) {
        own.remove(*k);
    }
}

/// Keeps delegate `me`'s own choices for the owner's calendar `n`. The
/// owner has nothing to fetch: it's logged for the delegate alone.
pub async fn set_own(ctx: &Ctx, me: &Principal, n: &Node, own: &Map<String, Value>) -> Result<()> {
    ctx.state.db.dav_set_user_props(me.id, n.id, own).await?;
    if let Some(acc) = me.account_id {
        for k in jmap_kinds(n) {
            ctx.state.db.log_shared_change(acc, jmap_account_of(&ctx.principal), k, n.id).await?;
        }
    }
    Ok(())
}

/// Whether a request by `me` on `path` of `owner`'s makes, deletes, shares
/// or changes the settings of a calendar, and they may. `shares`: it's a
/// POST that shares (invites.rs).
pub async fn request(state: &State, owner: &Principal, me: &Principal, method: &str, path: &str, shares: bool) -> bool {
    let calendar = path.starts_with("calendars/") && path.split('/').count() == 2;
    calendar && (matches!(method, "MKCALENDAR" | "MKCOL" | "DELETE" | "ACL" | "PROPPATCH") || shares) && manages(state, owner.id, me.id).await
}

/// The server's own log of what a delegate did.
pub fn note(state: &State, owner: &str, me: &str, did: &str) {
    state.event("info", "dav", &format!("{me} {did} a calendar of {owner} as a delegate"));
}

/// The events and tasks that go with the calendar at `path`, for
/// `announce_gone` once they have.
pub async fn going(state: &State, owner: i64, path: &str) -> Result<Vec<(String, String)>> {
    let mut out = vec![];
    for n in state.db.dav_children(owner, path).await?.into_iter().filter(|n| !n.collection) {
        if out.len() >= MAX_ANNOUNCED {
            break;
        }
        // Still in another calendar (RFC 5842): it isn't going.
        if !bind::others(state, owner, &n).await?.is_empty() {
            continue;
        }
        if let Ok(b) = read_blob(state, &n).await {
            out.push((n.path, String::from_utf8_lossy(&b).into_owned()));
        }
    }
    Ok(out)
}

/// Tells the owner of each event or task a delegate deleted with a
/// calendar, as when it's deleted alone.
pub async fn announce_gone(state: &State, owner: &Principal, me: &Principal, gone: &[(String, String)]) {
    for (path, text) in gone {
        share::announce_change_by(state, owner, me, path, "destroyed", text).await;
    }
}
