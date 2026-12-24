//! Sharing by invitation (draft-pot-webdav-resource-sharing-04). The owner
//! POSTs `share-resource` to a calendar or address book; people it isn't
//! shared with yet get an invitation, at `principals/<them>/notifications/`,
//! and only their answer makes it a grant (`dav_acl`, share.rs). Grants made
//! otherwise (the ACL method, JMAP) need no answer and are listed as
//! accepted.
//!
//! What's shared stays at its owner's address, so accepting answers with
//! that as Location, and `create-in` only has to name one's own home. The
//! owner sees answers in `DAV:invite`; they get no reply notification
//! (§4.7.1, a SHOULD). Changes to a grant and its end are told over JMAP
//! (ShareNotification).
use super::share::{self, Access};
use super::*;
use crate::xml::{Element, Writer};

pub const NOTIFICATIONS: &str = "notifications";
const CONTENT_TYPE: &str = "application/davsharing+xml";
/// Listed at once, newest first.
const MOST_LISTED: i64 = 500;
const MAX_COMMENT: usize = 1000;

/// An invitation not answered yet, as its receiver sees it.
#[derive(Debug, Clone)]
pub struct Invite {
    pub id: i64,
    node: Node,
    access: Access,
    comment: String,
    pub created_at: i64,
}

impl Invite {
    fn section(&self) -> &str {
        self.node.section()
    }
    pub fn etag(&self) -> String {
        format!("\"i{}-{}-{}\"", self.id, self.created_at, self.access.name())
    }
}

impl crate::db::Db {
    /// Invites `grantee`, or changes the invitation they have; one they
    /// declined is made again.
    async fn dav_invite(&self, node: i64, grantee: i64, access: Access, comment: &str) -> Result<()> {
        let _g = self.wl().await;
        sqlx::query(
            "INSERT INTO dav_invites (node_id, grantee_id, access, declined, hidden, comment, created_at) VALUES ($1, $2, $3, 0, 0, $4, $5)
             ON CONFLICT (node_id, grantee_id) DO UPDATE SET access = excluded.access, declined = 0, hidden = 0, comment = excluded.comment, created_at = excluded.created_at",
        )
        .bind(node)
        .bind(grantee)
        .bind(access.name())
        .bind(comment)
        .bind(now())
        .execute(&self.pool)
        .await?;
        Ok(())
    }
    async fn dav_uninvite(&self, node: i64, grantee: i64) -> Result<()> {
        let _g = self.wl().await;
        sqlx::query("DELETE FROM dav_invites WHERE node_id = $1 AND grantee_id = $2").bind(node).bind(grantee).execute(&self.pool).await?;
        Ok(())
    }
    async fn dav_invite_declined(&self, node: i64, grantee: i64, access: Access) -> Result<()> {
        let _g = self.wl().await;
        sqlx::query(
            "INSERT INTO dav_invites (node_id, grantee_id, access, declined, hidden, comment, created_at) VALUES ($1, $2, $3, 1, 0, '', $4)
             ON CONFLICT (node_id, grantee_id) DO UPDATE SET declined = 1",
        )
        .bind(node)
        .bind(grantee)
        .bind(access.name())
        .bind(now())
        .execute(&self.pool)
        .await?;
        Ok(())
    }
    /// Removed unanswered: the owner isn't told (§4.7.2).
    async fn dav_invite_hidden(&self, id: i64) -> Result<()> {
        let _g = self.wl().await;
        sqlx::query("UPDATE dav_invites SET hidden = 1 WHERE id = $1").bind(id).execute(&self.pool).await?;
        Ok(())
    }
    /// (grantee, access, declined) of a collection's invitations.
    async fn dav_invites_of(&self, node: i64) -> Result<Vec<(i64, Access, bool)>> {
        let rows = sqlx::query("SELECT grantee_id, access, declined FROM dav_invites WHERE node_id = $1 ORDER BY grantee_id").bind(node).fetch_all(&self.pool).await?;
        Ok(rows.iter().filter_map(|r| Some((r.get::<i64, _>(0), Access::parse(&r.get::<String, _>(1))?, r.get::<i64, _>(2) != 0))).collect())
    }
    async fn dav_invites_for(&self, grantee: i64) -> Result<Vec<Invite>> {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT id, node_id, access, comment, created_at FROM dav_invites WHERE grantee_id = $1 AND declined = 0 AND hidden = 0 ORDER BY id DESC LIMIT {MOST_LISTED}"
        )))
        .bind(grantee)
        .fetch_all(&self.pool)
        .await?;
        let mut out = vec![];
        for r in rows {
            let (Some(access), Some(node)) = (Access::parse(&r.get::<String, _>(2)), self.dav_node_by_any_id(r.get(1)).await?) else { continue };
            out.push(Invite { id: r.get(0), node, access, comment: r.get(3), created_at: r.get(4) });
        }
        Ok(out)
    }
}

pub fn href_notifications(user: &str) -> String {
    format!("{}{NOTIFICATIONS}/", href_principal(user))
}

pub fn href_notification(user: &str, id: i64) -> String {
    format!("{}{id}.xml", href_notifications(user))
}

/// The notification a path segment names.
pub fn notification_id(segment: &str) -> Option<i64> {
    segment.strip_suffix(".xml")?.parse().ok()
}

fn in_element(w: &mut Writer, name: &str, value: &str) {
    w.open(DAV, name);
    w.empty(DAV, value);
    w.close(DAV, name);
}

fn access_name(a: Access) -> &'static str {
    if a == Access::ReadWrite { "read-write" } else { "read" }
}

fn display_name(p: &Principal) -> &str {
    if p.display_name.is_empty() { &p.username } else { &p.display_name }
}

fn is_share_request(h: &HeaderMap) -> bool {
    header_str(h, "content-type").is_some_and(|c| base_type(c).eq_ignore_ascii_case(CONTENT_TYPE))
}

/// Whether this POST shares a collection; `share` answers it.
pub fn shares(t: &Target, h: &HeaderMap) -> bool {
    matches!(t, Target::Node(..)) && is_share_request(h)
}

/// The person `href` names: a principal here, or an address that delivers
/// to one. A masked address names nobody: it would give its owner away.
async fn sharee(state: &State, href: &str) -> Result<Option<Principal>> {
    let href = href.trim();
    if let Some(addr) = href.get(..7).filter(|p| p.eq_ignore_ascii_case("mailto:")).map(|_| pct_decode(&href[7..]).to_ascii_lowercase()) {
        if state.db.is_masked(&addr).await? {
            return Ok(None);
        }
        return itip::local_principal(state, &addr).await;
    }
    match target(href) {
        Some(Target::Principal(u)) => Ok(state.db.dav_principal(&u).await?.filter(|p| p.active)),
        _ => Ok(None),
    }
}

/// `share-resource` (§4.3): everyone it names is checked before anything
/// changes.
pub async fn share(ctx: &Ctx, t: &Target, body: &[u8]) -> Result<Response> {
    let Target::Node(_, path) = t else { return Ok(precondition(StatusCode::FORBIDDEN, DAV, "need-privileges")) };
    if ctx.me.is_some() || !ctx.state.settings().dav.sharing {
        return Ok(precondition(StatusCode::FORBIDDEN, DAV, "need-privileges"));
    }
    let db = &ctx.state.db;
    let Some(n) = directory::lookup(ctx, path).await? else { return Ok(empty(StatusCode::NOT_FOUND)) };
    if !(n.is_calendar() || n.is_addressbook()) || directory::is_virtual(&n) {
        return Ok(precondition(StatusCode::FORBIDDEN, DAV, "need-privileges"));
    }
    let doc = match crate::xml::parse(body) {
        Ok(d) if d.is(DAV, "share-resource") => d,
        _ => return Ok(empty(StatusCode::BAD_REQUEST)),
    };
    let mut want: Vec<(Principal, Option<Access>, String)> = vec![];
    for s in doc.children_named(DAV, "sharee") {
        if want.len() >= share::MAX_SHARE_ENTRIES {
            return Ok(precondition(StatusCode::FORBIDDEN, DAV, "number-of-sharees-within-limits"));
        }
        let given = |name: &str| s.child(DAV, "share-access").is_some_and(|a| a.child(DAV, name).is_some());
        let access = match (given("read-write"), given("read"), given("no-access")) {
            (true, false, false) => Some(Access::ReadWrite),
            (false, true, false) => Some(Access::Read),
            (false, false, true) => None,
            _ => return Ok(empty(StatusCode::BAD_REQUEST)),
        };
        let Some(href) = s.child(DAV, "href").map(Element::text) else { return Ok(empty(StatusCode::BAD_REQUEST)) };
        let Some(who) = sharee(&ctx.state, &href).await?.filter(|p| p.id != ctx.principal.id) else {
            return Ok(precondition(StatusCode::FORBIDDEN, DAV, "recognized-principal"));
        };
        let comment = s.child(DAV, "comment").map(Element::text).unwrap_or_default().trim().chars().take(MAX_COMMENT).collect();
        want.push((who, access, comment));
    }
    if want.is_empty() {
        return Ok(empty(StatusCode::BAD_REQUEST));
    }
    let grants = db.dav_grants(n.id).await?;
    for (who, access, comment) in want {
        let had = grants.iter().find(|(g, _)| *g == who.id).map(|x| x.1);
        match access {
            // Accepted already, it only changes (§4.5.1); free/busy alone
            // was never an invitation.
            Some(a) if had >= Some(Access::Read) => {
                if had != Some(a) {
                    db.dav_set_grant(n.id, who.id, Some(a)).await?;
                    share::announce_share(&ctx.state, &ctx.principal, &n, who.id, had, Some(a)).await;
                }
            }
            Some(a) => db.dav_invite(n.id, who.id, a, &comment).await?,
            None => {
                db.dav_uninvite(n.id, who.id).await?;
                if had.is_some() {
                    db.dav_set_grant(n.id, who.id, None).await?;
                    share::announce_share(&ctx.state, &ctx.principal, &n, who.id, had, None).await;
                }
            }
        }
    }
    changed(&ctx.state, &n).await;
    Ok(empty(StatusCode::NO_CONTENT))
}

async fn changed(state: &State, n: &Node) {
    let _ = state.db.dav_change(n.id, "", false).await;
    jmap_change(state, n.principal_id, n, "u").await;
}

/// DELETE on something shared with the sign-in: they leave it, and it stays
/// its owner's (§4.7.4). `None` where it wasn't shared with them as such (a
/// delegate's calendars).
pub async fn leave(state: &State, me: &Principal, owner: &Principal, path: &str) -> Result<Option<Response>> {
    let Some(n) = state.db.dav_node(owner.id, path).await? else { return Ok(None) };
    let Some((_, access)) = state.db.dav_grants(n.id).await?.into_iter().find(|(g, a)| *g == me.id && *a >= Access::Read) else { return Ok(None) };
    state.db.dav_set_grant(n.id, me.id, None).await?;
    state.db.dav_invite_declined(n.id, me.id, access).await?;
    changed(state, &n).await;
    Ok(Some(empty(StatusCode::NO_CONTENT)))
}

/// `DAV:invite`, for the owner: who it's shared with, and what they said.
pub async fn write_invite(ctx: &Ctx, n: &Node, w: &mut Writer) {
    let db = &ctx.state.db;
    let granted = db.dav_grants(n.id).await.unwrap_or_default().into_iter().filter(|(_, a)| *a >= Access::Read).map(|(g, a)| (g, a, "invite-accepted"));
    let invited = db.dav_invites_of(n.id).await.unwrap_or_default().into_iter().map(|(g, a, no)| (g, a, if no { "invite-declined" } else { "invite-noresponse" }));
    let all: Vec<(i64, Access, &str)> = granted.chain(invited).collect();
    w.open(DAV, "invite");
    for (g, access, status) in all {
        let Ok(Some(p)) = db.dav_principal_by_id(g).await else { continue };
        w.open(DAV, "sharee");
        w.text_el(DAV, "href", &href_principal(&p.username));
        w.empty(DAV, status);
        in_element(w, "share-access", access_name(access));
        w.open(DAV, "prop");
        w.text_el(DAV, "displayname", display_name(&p));
        w.close(DAV, "prop");
        w.close(DAV, "sharee");
    }
    w.close(DAV, "invite");
}

/// `DAV:share-access` (§4.4.1).
pub async fn write_share_access(ctx: &Ctx, n: &Node, w: &mut Writer) -> bool {
    let Ok(grants) = ctx.state.db.dav_grants(n.id).await else { return false };
    let value = match &ctx.me {
        // A delegate reads the owner's own calendar, not a share of it.
        Some(me) => match grants.iter().find(|(g, a)| *g == me.id && *a >= Access::Read) {
            Some((_, a)) => access_name(*a),
            None => return false,
        },
        None if grants.iter().any(|(_, a)| *a >= Access::Read) || !ctx.state.db.dav_invites_of(n.id).await.unwrap_or_default().is_empty() => "shared-owner",
        None => "not-shared",
    };
    in_element(w, "share-access", value);
    true
}

fn notification(owner: &Principal, i: &Invite) -> String {
    let mut w = Writer::new().prefix("D", DAV).prefix("C", CALDAV).prefix("CR", CARDDAV);
    w.open(DAV, "notification");
    w.text_el(DAV, "dtstamp", &crate::time::utc_date(i.created_at));
    w.open(DAV, "share-invite-notification");
    w.open(DAV, "principal");
    w.text_el(DAV, "href", &if owner.email.is_empty() { href_principal(&owner.username) } else { format!("mailto:{}", owner.email) });
    w.open(DAV, "prop");
    w.text_el(DAV, "displayname", display_name(owner));
    w.close(DAV, "prop");
    w.close(DAV, "principal");
    w.empty(DAV, "invite-noresponse");
    w.open(DAV, "sharer-resource-uri");
    w.text_el(DAV, "href", &href_node(&owner.username, &i.node.path, true));
    w.close(DAV, "sharer-resource-uri");
    in_element(&mut w, "share-access", access_name(i.access));
    w.open(DAV, "prop");
    w.text_el(DAV, "displayname", &i.node.prop_str("displayname").unwrap_or_else(|| i.node.name().to_string()));
    w.open(DAV, "resourcetype");
    w.empty(DAV, "collection");
    if i.node.is_calendar() {
        w.empty(CALDAV, "calendar");
    } else {
        w.empty(CARDDAV, "addressbook");
    }
    w.close(DAV, "resourcetype");
    w.close(DAV, "prop");
    w.open(DAV, "reply-url");
    w.text_el(DAV, "href", &format!("{}.xml", i.id));
    w.close(DAV, "reply-url");
    if !i.comment.is_empty() {
        w.text_el(DAV, "comment", &i.comment);
    }
    w.close(DAV, "share-invite-notification");
    w.close(DAV, "notification");
    w.finish()
}

/// Requests to one's notifications (`id`: one of them). `reach` is what the
/// sign-in's token gives in a section: invitations to others aren't shown.
pub async fn notifications(ctx: &Ctx, id: Option<i64>, method: &str, h: &HeaderMap, body: &[u8], reach: &(dyn Fn(&str) -> crate::auth::Access + Sync)) -> Result<Response> {
    use crate::auth::Access as Reach;
    if !ctx.state.settings().dav.sharing {
        return Ok(empty(StatusCode::NOT_FOUND));
    }
    let mut all = ctx.state.db.dav_invites_for(ctx.principal.id).await?;
    all.retain(|i| reach(i.section()) > Reach::None);
    let one = match id {
        Some(id) => match all.iter().find(|i| i.id == id) {
            Some(i) => Some(i.clone()),
            None => return Ok(empty(StatusCode::NOT_FOUND)),
        },
        None => None,
    };
    match (method, one) {
        ("PROPFIND", one) => {
            let want = match props::parse_want(body) {
                Ok(w) => w,
                Err(r) => return Ok(r),
            };
            let depth = header_str(h, "depth").unwrap_or("infinity").trim().to_ascii_lowercase();
            let mut w = props::multistatus();
            match one {
                Some(i) => props::response(ctx, &props::Res::Notification(i), &want, &mut w).await,
                None if !matches!(depth.as_str(), "0" | "1") => return Ok(precondition(StatusCode::FORBIDDEN, DAV, "propfind-finite-depth")),
                None => {
                    props::response(ctx, &props::Res::Notifications, &want, &mut w).await;
                    if depth == "0" {
                        all.clear();
                    }
                    for i in all {
                        props::response(ctx, &props::Res::Notification(i), &want, &mut w).await;
                    }
                }
            }
            w.close(DAV, "multistatus");
            Ok(xml_response(StatusCode::MULTI_STATUS, w.finish()))
        }
        ("GET" | "HEAD", Some(i)) => {
            let Some(owner) = ctx.state.db.dav_principal_by_id(i.node.principal_id).await? else { return Ok(empty(StatusCode::NOT_FOUND)) };
            let mut r = if method == "HEAD" { empty(StatusCode::OK) } else { notification(&owner, &i).into_response() };
            r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/davnotification+xml; charset=utf-8"));
            r.headers_mut().insert(header::ETAG, HeaderValue::from_str(&i.etag())?);
            r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("private, no-cache"));
            Ok(r)
        }
        ("POST" | "DELETE", Some(i)) if ctx.read_only || reach(i.section()) < Reach::Write => Ok(precondition(StatusCode::FORBIDDEN, DAV, "need-privileges")),
        ("DELETE", Some(i)) => {
            ctx.state.db.dav_invite_hidden(i.id).await?;
            Ok(empty(StatusCode::NO_CONTENT))
        }
        ("POST", Some(_)) if !is_share_request(h) => Ok(empty(StatusCode::UNSUPPORTED_MEDIA_TYPE)),
        ("POST", Some(i)) => answer(ctx, &i, body).await,
        _ => Ok(empty(StatusCode::METHOD_NOT_ALLOWED)),
    }
}

/// `invite-reply` (§4.7.1).
async fn answer(ctx: &Ctx, i: &Invite, body: &[u8]) -> Result<Response> {
    let doc = match crate::xml::parse(body) {
        Ok(d) if d.is(DAV, "invite-reply") => d,
        _ => return Ok(empty(StatusCode::BAD_REQUEST)),
    };
    let db = &ctx.state.db;
    let me = &ctx.principal;
    match (doc.child(DAV, "invite-accepted").is_some(), doc.child(DAV, "invite-declined").is_some()) {
        (false, true) => {
            db.dav_invite_declined(i.node.id, me.id, i.access).await?;
            changed(&ctx.state, &i.node).await;
            return Ok(empty(StatusCode::NO_CONTENT));
        }
        (true, false) => {}
        _ => return Ok(empty(StatusCode::BAD_REQUEST)),
    }
    if let Some(at) = doc.child(DAV, "create-in").and_then(|c| c.child(DAV, "href")).map(Element::text) {
        if target(at.trim()) != Some(Target::Node(me.username.clone(), i.section().to_string())) {
            let (ns, name) = if i.node.is_calendar() { (CALDAV, "calendar-collection-location-ok") } else { (CARDDAV, "addressbook-collection-location-ok") };
            return Ok(precondition(StatusCode::FORBIDDEN, ns, name));
        }
    }
    let Some(owner) = db.dav_principal_by_id(i.node.principal_id).await?.filter(|p| p.active) else { return Ok(empty(StatusCode::NOT_FOUND)) };
    let before = db.dav_grants(i.node.id).await?.into_iter().find(|(g, _)| *g == me.id).map(|x| x.1);
    db.dav_set_grant(i.node.id, me.id, Some(i.access)).await?;
    share::announce_share(&ctx.state, &owner, &i.node, me.id, before, Some(i.access)).await;
    changed(&ctx.state, &i.node).await;
    let mut r = empty(StatusCode::CREATED);
    r.headers_mut().insert(header::LOCATION, HeaderValue::from_str(&format!("{}{}", ctx.base, href_node(&owner.username, &i.node.path, true)))?);
    Ok(r)
}
