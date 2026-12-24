//! Sharing by invitation (draft-pot-webdav-resource-sharing-04). The owner
//! POSTs `share-resource` to a calendar or address book; people it isn't
//! shared with yet get an invitation, at `principals/<them>/notifications/`,
//! and only their answer makes it a grant (`dav_acl`, share.rs). Grants made
//! otherwise (the ACL method, JMAP) need no answer and are listed as
//! accepted, unless `dav.ask_before_sharing` is on: then they're invitations
//! too.
//!
//! What's shared stays at its owner's address, so accepting answers with
//! that as Location, and `create-in` only has to name one's own home. The
//! owner sees answers in `DAV:invite`, and is told of each by a
//! `share-reply-notification` among their own notifications (§4.6.2,
//! §4.7.1); not of an invitation removed unanswered. Changes to a grant and
//! its end are told over JMAP (ShareNotification).
//!
//! JMAP shows both too (src/jmap/invitations.rs), so whatever makes, changes
//! or removes one is in the change log of the account it's for.
use super::share::{self, Access};
use super::*;
use crate::db::WriteTx;
use crate::xml::{Element, Writer};

pub const NOTIFICATIONS: &str = "notifications";
const CONTENT_TYPE: &str = "application/davsharing+xml";
/// Listed at once, newest first.
const MOST_LISTED: i64 = 500;
pub(crate) const MAX_COMMENT: usize = 1000;
/// How long owners keep answers they don't remove, as JMAP notifications.
const KEEP_REPLIES: i64 = 30 * 86400;
/// Their JMAP types, as the change log names them.
pub(crate) const INVITATION: &str = "ShareInvitation";
pub(crate) const ANSWER: &str = "ShareInvitationAnswer";

/// Which notification: `<id>.xml` is an invitation, `r<id>.xml` an answer.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum NoteId {
    Invite(i64),
    Reply(i64),
}

/// A notification: an invitation to its receiver, or an answer to its owner.
#[derive(Debug, Clone)]
pub enum Note {
    Invite(Invite),
    Reply(Reply),
}

/// What someone answered to an invitation, as the collection's owner sees it.
#[derive(Debug, Clone)]
pub struct Reply {
    pub id: i64,
    pub node: Node,
    pub sharee: Principal,
    pub accepted: bool,
    pub comment: String,
    pub created_at: i64,
}

/// An invitation not answered yet, as its receiver sees it.
#[derive(Debug, Clone)]
pub struct Invite {
    pub id: i64,
    pub node: Node,
    pub access: Access,
    pub comment: String,
    pub created_at: i64,
}

impl Note {
    pub fn id(&self) -> NoteId {
        match self {
            Note::Invite(i) => NoteId::Invite(i.id),
            Note::Reply(r) => NoteId::Reply(r.id),
        }
    }
    fn section(&self) -> &str {
        match self {
            Note::Invite(i) => i.node.section(),
            Note::Reply(r) => r.node.section(),
        }
    }
    pub fn etag(&self) -> String {
        match self {
            Note::Invite(i) => format!("\"i{}-{}-{}\"", i.id, i.created_at, i.access.name()),
            Note::Reply(r) => format!("\"r{}-{}\"", r.id, r.created_at),
        }
    }
    /// The element `DAV:notificationtype` names.
    pub fn kind(&self) -> &'static str {
        match self {
            Note::Invite(_) => "share-invite-notification",
            Note::Reply(_) => "share-reply-notification",
        }
    }
}

/// Log `op` for one of `principal`'s, where they have a mail account (JMAP
/// needs one).
async fn log(tx: &mut WriteTx<'_>, principal: i64, kind: &str, id: i64, op: &str) -> Result<()> {
    let account: Option<i64> = sqlx::query("SELECT account_id FROM dav_principals WHERE id = $1").bind(principal).fetch_optional(&mut *tx.tx).await?.and_then(|r| r.try_get(0).ok().flatten());
    match account {
        Some(a) => crate::db::Db::log_change(tx, a, kind, id, op).await,
        None => Ok(()),
    }
}

/// Log the end of the invitations a statement removed (`id, grantee_id,
/// declined, hidden`): of those still waiting, as JMAP shows no others.
async fn log_ended(tx: &mut WriteTx<'_>, rows: Vec<sqlx::any::AnyRow>) -> Result<()> {
    for r in rows {
        if r.get::<i64, _>(2) == 0 && r.get::<i64, _>(3) == 0 {
            log(tx, r.get(1), INVITATION, r.get(0), "d").await?;
        }
    }
    Ok(())
}

/// Log the end of the answers a statement removed (`id, owner_id`).
async fn log_dropped(tx: &mut WriteTx<'_>, rows: Vec<sqlx::any::AnyRow>) -> Result<()> {
    for r in rows {
        log(tx, r.get(1), ANSWER, r.get(0), "d").await?;
    }
    Ok(())
}

/// The invitations to a collection and the answers about it, before it goes.
pub(super) async fn forget_node(tx: &mut WriteTx<'_>, node: i64) -> Result<()> {
    let gone = sqlx::query("DELETE FROM dav_invites WHERE node_id = $1 RETURNING id, grantee_id, declined, hidden").bind(node).fetch_all(&mut *tx.tx).await?;
    log_ended(tx, gone).await?;
    let gone = sqlx::query("DELETE FROM dav_invite_replies WHERE node_id = $1 RETURNING id, owner_id").bind(node).fetch_all(&mut *tx.tx).await?;
    log_dropped(tx, gone).await
}

/// Those by and to a principal, before it goes.
pub(crate) async fn forget_principal(tx: &mut WriteTx<'_>, id: i64) -> Result<()> {
    let gone = sqlx::query("DELETE FROM dav_invites WHERE grantee_id = $1 OR node_id IN (SELECT id FROM dav_nodes WHERE principal_id = $1) RETURNING id, grantee_id, declined, hidden")
        .bind(id)
        .fetch_all(&mut *tx.tx)
        .await?;
    log_ended(tx, gone).await?;
    let gone = sqlx::query("DELETE FROM dav_invite_replies WHERE owner_id = $1 OR sharee_id = $1 RETURNING id, owner_id").bind(id).fetch_all(&mut *tx.tx).await?;
    log_dropped(tx, gone).await
}

impl crate::db::Db {
    /// Whether someone's invitation to a collection waits for an answer.
    async fn dav_invite_open(tx: &mut WriteTx<'_>, node: i64, grantee: i64) -> Result<bool> {
        let r = sqlx::query("SELECT 1 FROM dav_invites WHERE node_id = $1 AND grantee_id = $2 AND declined = 0 AND hidden = 0").bind(node).bind(grantee).fetch_optional(&mut *tx.tx).await?;
        Ok(r.is_some())
    }
    /// Invites `grantee`, or changes the invitation they have; one they
    /// declined is made again.
    async fn dav_invite(&self, node: i64, grantee: i64, access: Access, comment: &str) -> Result<()> {
        let mut tx = self.begin().await?;
        let waiting = Self::dav_invite_open(&mut tx, node, grantee).await?;
        let id = sqlx::query(
            "INSERT INTO dav_invites (node_id, grantee_id, access, declined, hidden, comment, created_at) VALUES ($1, $2, $3, 0, 0, $4, $5)
             ON CONFLICT (node_id, grantee_id) DO UPDATE SET access = excluded.access, declined = 0, hidden = 0, comment = excluded.comment, created_at = excluded.created_at RETURNING id",
        )
        .bind(node)
        .bind(grantee)
        .bind(access.name())
        .bind(comment)
        .bind(now())
        .fetch_one(&mut *tx.tx)
        .await?
        .get(0);
        log(&mut tx, grantee, INVITATION, id, if waiting { "u" } else { "c" }).await?;
        tx.commit().await
    }
    /// `dav_invite` for a grant made otherwise (`dav.ask_before_sharing`):
    /// someone asked the same already isn't asked again, or a client that
    /// repeats itself would bring back what they removed.
    pub(super) async fn dav_ask(&self, node: i64, grantee: i64, access: Access) -> Result<()> {
        let same = sqlx::query("SELECT 1 FROM dav_invites WHERE node_id = $1 AND grantee_id = $2 AND access = $3 AND declined = 0").bind(node).bind(grantee).bind(access.name()).fetch_optional(&self.pool).await?;
        if same.is_some() {
            return Ok(());
        }
        self.dav_invite(node, grantee, access, "").await
    }
    /// Take back a collection's invitations not answered yet.
    pub(super) async fn dav_uninvite_all(&self, node: i64) -> Result<()> {
        let mut tx = self.begin().await?;
        let gone = sqlx::query("DELETE FROM dav_invites WHERE node_id = $1 AND declined = 0 RETURNING id, grantee_id, declined, hidden").bind(node).fetch_all(&mut *tx.tx).await?;
        log_ended(&mut tx, gone).await?;
        tx.commit().await
    }
    /// Keep an answer for the owner, in place of that person's last one to
    /// the same collection.
    async fn dav_add_reply(&self, n: &Node, sharee: i64, accepted: bool, comment: &str) -> Result<()> {
        let now = now();
        let mut tx = self.begin().await?;
        let gone = sqlx::query("DELETE FROM dav_invite_replies WHERE created_at < $1 OR (node_id = $2 AND sharee_id = $3) RETURNING id, owner_id")
            .bind(now - KEEP_REPLIES)
            .bind(n.id)
            .bind(sharee)
            .fetch_all(&mut *tx.tx)
            .await?;
        log_dropped(&mut tx, gone).await?;
        let id = sqlx::query("INSERT INTO dav_invite_replies (owner_id, node_id, sharee_id, accepted, comment, created_at) VALUES ($1, $2, $3, $4, $5, $6) RETURNING id")
            .bind(n.principal_id)
            .bind(n.id)
            .bind(sharee)
            .bind(accepted as i64)
            .bind(comment)
            .bind(now)
            .fetch_one(&mut *tx.tx)
            .await?
            .get(0);
        log(&mut tx, n.principal_id, ANSWER, id, "c").await?;
        tx.commit().await
    }
    pub(crate) async fn dav_drop_reply(&self, owner: i64, id: i64) -> Result<()> {
        let mut tx = self.begin().await?;
        let gone = sqlx::query("DELETE FROM dav_invite_replies WHERE id = $1 AND owner_id = $2 RETURNING id, owner_id").bind(id).bind(owner).fetch_all(&mut *tx.tx).await?;
        log_dropped(&mut tx, gone).await?;
        tx.commit().await
    }
    /// The answers `owner` hasn't removed, newest first.
    async fn dav_replies_to(&self, owner: i64) -> Result<Vec<Reply>> {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT id, node_id, sharee_id, accepted, comment, created_at FROM dav_invite_replies WHERE owner_id = $1 AND created_at >= $2 ORDER BY id DESC LIMIT {MOST_LISTED}"
        )))
        .bind(owner)
        .bind(now() - KEEP_REPLIES)
        .fetch_all(&self.pool)
        .await?;
        let mut out = vec![];
        for r in rows {
            out.extend(self.dav_reply_from(&r).await?);
        }
        Ok(out)
    }
    async fn dav_reply_from(&self, r: &sqlx::any::AnyRow) -> Result<Option<Reply>> {
        let (Some(node), Some(sharee)) = (self.dav_node_by_any_id(r.get(1)).await?, self.dav_principal_by_id(r.get(2)).await?) else { return Ok(None) };
        Ok(Some(Reply { id: r.get(0), node, sharee, accepted: r.get::<i64, _>(3) != 0, comment: r.get(4), created_at: r.get(5) }))
    }
    /// One of `owner`'s answers.
    pub(crate) async fn dav_reply(&self, owner: i64, id: i64) -> Result<Option<Reply>> {
        let r = sqlx::query("SELECT id, node_id, sharee_id, accepted, comment, created_at FROM dav_invite_replies WHERE owner_id = $1 AND id = $2 AND created_at >= $3")
            .bind(owner)
            .bind(id)
            .bind(now() - KEEP_REPLIES)
            .fetch_optional(&self.pool)
            .await?;
        match r {
            Some(r) => self.dav_reply_from(&r).await,
            None => Ok(None),
        }
    }
    /// The answers `owner` hasn't removed, newest first: (id, the
    /// collection's kind, when).
    pub(crate) async fn dav_reply_ids(&self, owner: i64) -> Result<Vec<(i64, String, i64)>> {
        let rows = sqlx::query("SELECT r.id, n.kind, r.created_at FROM dav_invite_replies r JOIN dav_nodes n ON n.id = r.node_id WHERE r.owner_id = $1 AND r.created_at >= $2 ORDER BY r.created_at DESC, r.id DESC")
            .bind(owner)
            .bind(now() - KEEP_REPLIES)
            .fetch_all(&self.pool)
            .await?;
        Ok(rows.iter().map(|r| (r.get(0), r.get(1), r.get(2))).collect())
    }
    pub(super) async fn dav_uninvite(&self, node: i64, grantee: i64) -> Result<()> {
        let mut tx = self.begin().await?;
        let gone = sqlx::query("DELETE FROM dav_invites WHERE node_id = $1 AND grantee_id = $2 RETURNING id, grantee_id, declined, hidden").bind(node).bind(grantee).fetch_all(&mut *tx.tx).await?;
        log_ended(&mut tx, gone).await?;
        tx.commit().await
    }
    async fn dav_invite_declined(&self, node: i64, grantee: i64, access: Access) -> Result<()> {
        let mut tx = self.begin().await?;
        let waiting = Self::dav_invite_open(&mut tx, node, grantee).await?;
        let id = sqlx::query(
            "INSERT INTO dav_invites (node_id, grantee_id, access, declined, hidden, comment, created_at) VALUES ($1, $2, $3, 1, 0, '', $4)
             ON CONFLICT (node_id, grantee_id) DO UPDATE SET declined = 1 RETURNING id",
        )
        .bind(node)
        .bind(grantee)
        .bind(access.name())
        .bind(now())
        .fetch_one(&mut *tx.tx)
        .await?
        .get(0);
        if waiting {
            log(&mut tx, grantee, INVITATION, id, "d").await?;
        }
        tx.commit().await
    }
    /// Removed unanswered: the owner isn't told (§4.7.2).
    pub(crate) async fn dav_invite_hidden(&self, id: i64) -> Result<()> {
        let mut tx = self.begin().await?;
        let hid = sqlx::query("UPDATE dav_invites SET hidden = 1 WHERE id = $1 AND declined = 0 AND hidden = 0 RETURNING grantee_id").bind(id).fetch_optional(&mut *tx.tx).await?;
        if let Some(r) = hid {
            log(&mut tx, r.get(0), INVITATION, id, "d").await?;
        }
        tx.commit().await
    }
    /// The collection's name is shown in its invitations and answers.
    pub(super) async fn dav_invites_renamed(&self, node: i64) -> Result<()> {
        let mut tx = self.begin().await?;
        for (sql, kind) in [
            ("SELECT id, grantee_id FROM dav_invites WHERE node_id = $1 AND declined = 0 AND hidden = 0", INVITATION),
            ("SELECT id, owner_id FROM dav_invite_replies WHERE node_id = $1", ANSWER),
        ] {
            for r in sqlx::query(sql).bind(node).fetch_all(&mut *tx.tx).await? {
                log(&mut tx, r.get(1), kind, r.get(0), "u").await?;
            }
        }
        tx.commit().await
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
            out.extend(self.dav_invite_from(&r).await?);
        }
        Ok(out)
    }
    async fn dav_invite_from(&self, r: &sqlx::any::AnyRow) -> Result<Option<Invite>> {
        let (Some(access), Some(node)) = (Access::parse(&r.get::<String, _>(2)), self.dav_node_by_any_id(r.get(1)).await?) else { return Ok(None) };
        Ok(Some(Invite { id: r.get(0), node, access, comment: r.get(3), created_at: r.get(4) }))
    }
    /// One of the invitations waiting for `grantee`'s answer.
    pub(crate) async fn dav_invite_for(&self, grantee: i64, id: i64) -> Result<Option<Invite>> {
        let r = sqlx::query("SELECT id, node_id, access, comment, created_at FROM dav_invites WHERE grantee_id = $1 AND id = $2 AND declined = 0 AND hidden = 0").bind(grantee).bind(id).fetch_optional(&self.pool).await?;
        match r {
            Some(r) => self.dav_invite_from(&r).await,
            None => Ok(None),
        }
    }
    /// The invitations waiting for `grantee`'s answer, newest first: (id,
    /// the collection's kind, when, its owner's account).
    pub(crate) async fn dav_invite_ids(&self, grantee: i64) -> Result<Vec<(i64, String, i64, Option<i64>)>> {
        let rows = sqlx::query(
            "SELECT i.id, n.kind, i.created_at, p.account_id FROM dav_invites i JOIN dav_nodes n ON n.id = i.node_id JOIN dav_principals p ON p.id = n.principal_id
             WHERE i.grantee_id = $1 AND i.declined = 0 AND i.hidden = 0 AND p.active = 1 ORDER BY i.created_at DESC, i.id DESC",
        )
        .bind(grantee)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(|r| (r.get(0), r.get(1), r.get(2), r.try_get(3).ok().flatten())).collect())
    }
}

pub fn href_notifications(user: &str) -> String {
    format!("{}{NOTIFICATIONS}/", href_principal(user))
}

pub fn href_notification(user: &str, id: NoteId) -> String {
    let home = href_notifications(user);
    match id {
        NoteId::Invite(id) => format!("{home}{id}.xml"),
        NoteId::Reply(id) => format!("{home}r{id}.xml"),
    }
}

/// The notification a path segment names.
pub fn notification_id(segment: &str) -> Option<NoteId> {
    let id = segment.strip_suffix(".xml")?;
    match id.strip_prefix('r') {
        Some(id) => id.parse().ok().map(NoteId::Reply),
        None => id.parse().ok().map(NoteId::Invite),
    }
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

/// Someone in a notification: by address, else by principal.
fn href_person(p: &Principal) -> String {
    if p.email.is_empty() { href_principal(&p.username) } else { format!("mailto:{}", p.email) }
}

/// The comment of a share or an answer, cut to `MAX_COMMENT`.
fn comment_in(e: &Element) -> String {
    e.child(DAV, "comment").map(Element::text).unwrap_or_default().trim().chars().take(MAX_COMMENT).collect()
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
    if !ctx.state.settings().dav.sharing {
        return Ok(precondition(StatusCode::FORBIDDEN, DAV, "need-privileges"));
    }
    let db = &ctx.state.db;
    let Some(n) = directory::lookup(ctx, path).await? else { return Ok(empty(StatusCode::NOT_FOUND)) };
    if !(n.is_calendar() || n.is_addressbook()) || directory::is_virtual(&n) || !manage::runs(ctx, &n).await {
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
        let Some(who) = sharee(&ctx.state, &href).await?.filter(|p| p.id != ctx.principal.id && p.id != ctx.me().id) else {
            return Ok(precondition(StatusCode::FORBIDDEN, DAV, "recognized-principal"));
        };
        let comment = comment_in(s);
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
                    share::announce_share(&ctx.state, ctx.me(), &ctx.principal, &n, who.id, had, Some(a)).await;
                }
            }
            Some(a) => db.dav_invite(n.id, who.id, a, &comment).await?,
            None => {
                db.dav_uninvite(n.id, who.id).await?;
                if had.is_some() {
                    db.dav_set_grant(n.id, who.id, None).await?;
                    share::announce_share(&ctx.state, ctx.me(), &ctx.principal, &n, who.id, had, None).await;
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
    let Some((_, access)) = state.db.dav_grants(n.id).await?.into_iter().find(|(g, a)| *g == me.id && *a >= Access::Read) else {
        return Ok(crate::za_dav_shares::leave(state, me, &n).await?.then(|| empty(StatusCode::NO_CONTENT)));
    };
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
            None => match crate::za_dav_shares::access(n) {
                Some(a) => access_name(a),
                None => return false,
            },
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
    w.text_el(DAV, "href", &href_person(owner));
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

/// §4.6.2, in the order of its example.
fn reply_notification(owner: &Principal, r: &Reply) -> String {
    let mut w = Writer::new().prefix("D", DAV);
    w.open(DAV, "notification");
    w.text_el(DAV, "dtstamp", &crate::time::utc_date(r.created_at));
    w.open(DAV, "share-reply-notification");
    w.open(DAV, "sharee");
    w.text_el(DAV, "href", &href_person(&r.sharee));
    w.empty(DAV, if r.accepted { "invite-accepted" } else { "invite-declined" });
    w.close(DAV, "sharee");
    w.text_el(DAV, "href", &href_node(&owner.username, &r.node.path, true));
    if !r.comment.is_empty() {
        w.text_el(DAV, "comment", &r.comment);
    }
    w.close(DAV, "share-reply-notification");
    w.close(DAV, "notification");
    w.finish()
}

/// Requests to one's notifications (`id`: one of them). `reach` is what the
/// sign-in's token gives in a section: those about others aren't shown.
pub async fn notifications(ctx: &Ctx, id: Option<NoteId>, method: &str, h: &HeaderMap, body: &[u8], reach: &(dyn Fn(&str) -> crate::auth::Access + Sync)) -> Result<Response> {
    use crate::auth::Access as Reach;
    if !ctx.state.settings().dav.sharing {
        return Ok(empty(StatusCode::NOT_FOUND));
    }
    // Invitations first: apps read only so many, and these wait for an answer.
    let mut all: Vec<Note> = ctx.state.db.dav_invites_for(ctx.principal.id).await?.into_iter().map(Note::Invite).collect();
    all.extend(ctx.state.db.dav_replies_to(ctx.principal.id).await?.into_iter().map(Note::Reply));
    all.retain(|i| reach(i.section()) > Reach::None);
    let one = match id {
        Some(id) => match all.iter().find(|i| i.id() == id) {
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
            let text = match &i {
                Note::Invite(i) => {
                    let Some(owner) = ctx.state.db.dav_principal_by_id(i.node.principal_id).await? else { return Ok(empty(StatusCode::NOT_FOUND)) };
                    notification(&owner, i)
                }
                Note::Reply(r) => reply_notification(&ctx.principal, r),
            };
            let mut r = if method == "HEAD" { empty(StatusCode::OK) } else { text.into_response() };
            r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/davnotification+xml; charset=utf-8"));
            r.headers_mut().insert(header::ETAG, HeaderValue::from_str(&i.etag())?);
            r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("private, no-cache"));
            Ok(r)
        }
        ("POST" | "DELETE", Some(i)) if ctx.read_only || reach(i.section()) < Reach::Write => Ok(precondition(StatusCode::FORBIDDEN, DAV, "need-privileges")),
        ("DELETE", Some(i)) => {
            match i.id() {
                NoteId::Invite(id) => ctx.state.db.dav_invite_hidden(id).await?,
                NoteId::Reply(id) => ctx.state.db.dav_drop_reply(ctx.principal.id, id).await?,
            }
            Ok(empty(StatusCode::NO_CONTENT))
        }
        ("POST", Some(Note::Invite(_))) if !is_share_request(h) => Ok(empty(StatusCode::UNSUPPORTED_MEDIA_TYPE)),
        ("POST", Some(Note::Invite(i))) => answer(ctx, &i, body).await,
        _ => Ok(empty(StatusCode::METHOD_NOT_ALLOWED)),
    }
}

/// `invite-reply` (§4.7.1).
async fn answer(ctx: &Ctx, i: &Invite, body: &[u8]) -> Result<Response> {
    let doc = match crate::xml::parse(body) {
        Ok(d) if d.is(DAV, "invite-reply") => d,
        _ => return Ok(empty(StatusCode::BAD_REQUEST)),
    };
    let me = &ctx.principal;
    match (doc.child(DAV, "invite-accepted").is_some(), doc.child(DAV, "invite-declined").is_some()) {
        (false, true) => {
            decline(&ctx.state, me, i, &comment_in(&doc)).await?;
            return Ok(empty(StatusCode::NO_CONTENT));
        }
        (true, false) => {}
        _ => return Ok(empty(StatusCode::BAD_REQUEST)),
    }
    if let Some(at) = doc.child(DAV, "create-in").and_then(|c| c.child(DAV, "href")).map(Element::text) {
        if target(at.trim()) != Some(Target::Node(me.username.clone(), i.node.section().to_string())) {
            let (ns, name) = if i.node.is_calendar() { (CALDAV, "calendar-collection-location-ok") } else { (CARDDAV, "addressbook-collection-location-ok") };
            return Ok(precondition(StatusCode::FORBIDDEN, ns, name));
        }
    }
    let Some(owner) = accept(&ctx.state, me, i, &comment_in(&doc)).await? else { return Ok(empty(StatusCode::NOT_FOUND)) };
    let mut r = empty(StatusCode::CREATED);
    r.headers_mut().insert(header::LOCATION, HeaderValue::from_str(&format!("{}{}", ctx.base, href_node(&owner.username, &i.node.path, true)))?);
    Ok(r)
}

/// `me` says no to `i`.
pub(crate) async fn decline(state: &State, me: &Principal, i: &Invite, comment: &str) -> Result<()> {
    state.db.dav_invite_declined(i.node.id, me.id, i.access).await?;
    state.db.dav_add_reply(&i.node, me.id, false, comment).await?;
    changed(state, &i.node).await;
    Ok(())
}

/// `me` says yes to `i`, which makes it a grant. The owner, or `None` if
/// they're no longer here.
pub(crate) async fn accept(state: &State, me: &Principal, i: &Invite, comment: &str) -> Result<Option<Principal>> {
    let db = &state.db;
    let Some(owner) = db.dav_principal_by_id(i.node.principal_id).await?.filter(|p| p.active) else { return Ok(None) };
    let before = db.dav_grants(i.node.id).await?.into_iter().find(|(g, _)| *g == me.id).map(|x| x.1);
    db.dav_set_grant(i.node.id, me.id, Some(i.access)).await?;
    db.dav_add_reply(&i.node, me.id, true, comment).await?;
    share::announce_share(state, &owner, &owner, &i.node, me.id, before, Some(i.access)).await;
    changed(state, &i.node).await;
    Ok(Some(owner))
}

#[cfg(test)]
#[path = "invites_tests.rs"]
mod tests;
