//! Sharing folders under `files/` with other people here
//! (`dav.file_sharing`, off by default; it needs `dav.sharing` too). A grant
//! is a row of `dav_acl` on a folder, Read or ReadWrite, made with the ACL
//! method (share.rs) or JMAP FileNode `shareWith` (src/jmap/filenode_share.rs).
//!
//! It holds for everything in the folder: what someone may do at a path is
//! the most any folder above it gives them, and nothing below takes it away
//! (draft-ietf-jmap-filenode-22 §6). Folders on the way to a shared one can
//! be listed (`Access::List`), showing only their names and what leads on.
//!
//! Shared folders stay at their owner's address, and what's put in them
//! counts against the owner's quota. Over WebDAV a sharee may change what's
//! in a folder shared for writing; the folder itself is a member of one that
//! isn't theirs (RFC 3744 3.10), so deleting it only leaves the share. BIND
//! stays the owner's: bound from a folder one may only read into one they
//! may write, a file could be changed in both. Files of zero-access
//! accounts aren't shared.
//!
//! Folders can be shared with groups of people too (file_groups.rs).
use super::file_groups::{self, Grantee};
use super::share::Access;
use super::*;
use crate::xml::Writer;
use std::collections::BTreeMap;

pub fn on(state: &State) -> bool {
    let s = &state.settings().dav;
    s.enabled && s.sharing && s.file_sharing
}

pub fn in_files(path: &str) -> bool {
    path == "files" || path.starts_with("files/")
}

fn is_beneath(path: &str, folder: &str) -> bool {
    path.strip_prefix(folder).is_some_and(|r| r.starts_with('/'))
}

/// The folders of one owner's that are shared with one person.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Grants(Vec<(String, Access)>);

impl Grants {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// What's granted at `path`, there or on a folder above it.
    pub fn at(&self, path: &str) -> Option<Access> {
        self.0.iter().filter(|(p, _)| p == path || is_beneath(path, p)).map(|x| x.1).max()
    }

    /// `at`, or List where a shared folder is beneath.
    pub fn reach(&self, path: &str) -> Option<Access> {
        self.at(path).or_else(|| self.0.iter().any(|(p, _)| is_beneath(p, path)).then_some(Access::List))
    }

    pub fn may_write(&self, path: &str) -> bool {
        self.at(path) == Some(Access::ReadWrite)
    }

    pub(super) fn extend(&mut self, more: Grants) {
        self.0.extend(more.0);
    }

    pub fn writes(&self) -> bool {
        self.0.iter().any(|x| x.1 == Access::ReadWrite)
    }

    /// A shared folder is `path` or beneath it.
    fn holds(&self, path: &str) -> bool {
        self.0.iter().any(|(p, _)| p == path || is_beneath(p, path))
    }
}

/// An owner who shares folders: their principal and JMAP account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Owner {
    pub principal: i64,
    pub account: i64,
}

impl crate::db::Db {
    /// The folders shared with `grantee`, by owner: active ones, whose mail
    /// account (if any) is active and not zero-access.
    async fn dav_folders_shared_with(&self, grantee: i64) -> Result<BTreeMap<Owner, Grants>> {
        self.dav_folders_granted("dav_acl", "a.grantee_id = $1", grantee, &[]).await
    }

    /// The folders shared with any of these groups but `member`'s own, by owner.
    pub(super) async fn dav_folders_shared_with_groups(&self, groups: &[String], member: i64) -> Result<BTreeMap<Owner, Grants>> {
        let marks: Vec<String> = (2..groups.len() + 2).map(|i| format!("${i}")).collect();
        self.dav_folders_granted("dav_group_acl", &format!("n.principal_id <> $1 AND a.group_key IN ({})", marks.join(",")), member, groups).await
    }

    async fn dav_folders_granted(&self, table: &str, to: &str, who: i64, groups: &[String]) -> Result<BTreeMap<Owner, Grants>> {
        let sql = format!(
            "SELECT p.id, p.account_id, n.path, a.access FROM {table} a JOIN dav_nodes n ON n.id = a.node_id JOIN dav_principals p ON p.id = n.principal_id
             LEFT JOIN accounts ac ON ac.id = p.account_id LEFT JOIN za_accounts z ON z.account_id = p.account_id
             WHERE {to} AND n.collection = 1 AND n.path LIKE 'files/%' AND p.active = 1 AND z.account_id IS NULL AND (p.account_id IS NULL OR ac.active = 1)"
        );
        let mut q = sqlx::query(sqlx::AssertSqlSafe(&*sql)).bind(who);
        for g in groups {
            q = q.bind(g);
        }
        let rows = q.fetch_all(&self.pool).await?;
        let mut out: BTreeMap<Owner, Grants> = BTreeMap::new();
        for r in rows {
            let Some(access) = Access::parse(&r.get::<String, _>(3)).filter(|a| *a >= Access::Read) else { continue };
            let principal: i64 = r.get(0);
            let account = r.try_get::<Option<i64>, _>(1)?.unwrap_or(-principal);
            out.entry(Owner { principal, account }).or_default().0.push((r.get(2), access));
        }
        Ok(out)
    }

    /// Every grant on an owner's folders: (folder's path, grantee, access).
    async fn dav_folder_grants(&self, owner: i64) -> Result<Vec<(String, i64, Access)>> {
        let rows = sqlx::query("SELECT n.path, a.grantee_id, a.access FROM dav_acl a JOIN dav_nodes n ON n.id = a.node_id WHERE n.principal_id = $1 AND n.collection = 1 AND n.path LIKE 'files/%' ORDER BY n.path, a.grantee_id")
            .bind(owner)
            .fetch_all(&self.pool)
            .await?;
        Ok(rows.iter().filter_map(|r| Some((r.get(0), r.get(1), Access::parse(&r.get::<String, _>(2))?))).collect())
    }

    /// A WebDAV MOVE makes a folder's node anew: its grants go with it.
    pub(super) async fn dav_move_grants(&self, from: i64, to: i64) -> Result<()> {
        let _g = self.wl().await;
        sqlx::query("UPDATE dav_acl SET node_id = $1 WHERE node_id = $2").bind(to).bind(from).execute(&self.pool).await?;
        sqlx::query("UPDATE dav_group_acl SET node_id = $1 WHERE node_id = $2").bind(to).bind(from).execute(&self.pool).await?;
        Ok(())
    }
}

/// Everyone who shares folders with `me`, and which.
pub async fn shared_with(state: &State, me: i64) -> Result<BTreeMap<Owner, Grants>> {
    if !on(state) {
        return Ok(BTreeMap::new());
    }
    let mut all = state.db.dav_folders_shared_with(me).await?;
    file_groups::add_shared(state, me, &mut all).await?;
    Ok(all)
}

/// Whether one of them shares a folder with the other, themselves or
/// through a group.
pub async fn between(state: &State, a: i64, b: i64) -> Result<bool> {
    let shares = async |to: i64, owner: i64| anyhow::Ok(shared_with(state, to).await?.keys().any(|o| o.principal == owner));
    Ok(shares(a, b).await? || shares(b, a).await?)
}

/// What `owner` shares with `me`.
pub async fn grants(state: &State, owner: i64, me: i64) -> Result<Grants> {
    Ok(shared_with(state, me).await?.into_iter().find(|(o, _)| o.principal == owner).map(|x| x.1).unwrap_or_default())
}

/// Whether `n` can be shared.
pub async fn shareable(state: &State, n: &Node) -> Result<bool> {
    Ok(on(state) && n.collection && in_files(&n.path) && !n.is_home() && state.db.dav_za_account(n.principal_id).await?.is_none())
}

/// Whether a sharee's request (`ctx.principal`, who has `access` at `path`
/// of `owner`'s) may go on: None, or the answer to it.
pub async fn enter(ctx: &Ctx, owner: &Principal, user: &str, path: &str, access: Access, method: &str, h: &HeaderMap) -> Result<Option<Response>> {
    let g = grants(&ctx.state, owner.id, ctx.principal.id).await?;
    let member = |p: &str| g.may_write(&parent_of(p));
    let ok = match method {
        "PROPFIND" => true,
        "GET" | "HEAD" | "REPORT" => access >= Access::Read,
        "DELETE" if !member(path) => return leave(ctx, owner, path).await,
        "PUT" | "DELETE" | "PROPPATCH" | "MKCOL" | "LOCK" | "UNLOCK" => member(path),
        "POST" => path.ends_with("/;add-member") && member(path),
        "COPY" | "MOVE" => {
            let to = header_str(h, "destination").and_then(target);
            let fits = match &to {
                Some(Target::Node(u, dst)) if u == user => in_files(dst) && member(dst),
                // Someone else's files (copy_across.rs).
                _ => true,
            };
            fits && access >= Access::Read && (method == "COPY" || member(path))
        }
        _ => false,
    };
    Ok((!ok).then(|| precondition(StatusCode::FORBIDDEN, DAV, "need-privileges")))
}

/// DELETE on a folder shared with the sign-in: they leave it, and it stays
/// its owner's, as with calendars (invites.rs). It ends a share, so it takes
/// a sign-in that may share.
async fn leave(ctx: &Ctx, owner: &Principal, path: &str) -> Result<Option<Response>> {
    if !ctx.shares_files {
        return Ok(Some(precondition(StatusCode::FORBIDDEN, DAV, "need-privileges")));
    }
    let (st, me) = (&ctx.state, ctx.principal.id);
    let shared = match st.db.dav_node(owner.id, path).await?.filter(|n| n.collection) {
        Some(n) => st.db.dav_grants(n.id).await?.iter().any(|(g, _)| *g == me).then_some(n),
        None => None,
    };
    let Some(n) = shared else { return Ok(Some(precondition(StatusCode::FORBIDDEN, DAV, "need-privileges"))) };
    st.db.dav_set_grant(n.id, me, None).await?;
    let _ = st.db.dav_change(n.id, "", false).await;
    jmap_collection_updated(st, owner.id, &n).await;
    tell(st, owner, &[me]).await;
    Ok(Some(empty(StatusCode::NO_CONTENT)))
}

/// What a sharee sees in a folder on the way to a shared one: what leads on.
pub async fn listed(ctx: &Ctx, n: &Node) -> Result<Vec<Node>> {
    let g = grants(&ctx.state, ctx.principal.id, ctx.me().id).await?;
    let mut next: Vec<&str> = g.0.iter().filter(|(p, _)| is_beneath(p, &n.path)).map(|(p, _)| &p[..p[n.path.len() + 1..].find('/').map_or(p.len(), |i| n.path.len() + 1 + i)]).collect();
    next.sort_unstable();
    next.dedup();
    let mut out = vec![];
    for p in next {
        out.extend(ctx.state.db.dav_node(ctx.principal.id, p).await?);
    }
    Ok(out)
}

/// Whether a sharee listing a folder on the way sees this property of
/// `node`: of those they can't read, only what they are and are called.
pub async fn shown(ctx: &Ctx, node: Option<&Node>, ns: &str, name: &str) -> bool {
    let Some(n) = node else { return true };
    ns == DAV && matches!(name, "resourcetype" | "displayname" | "owner" | "current-user-principal" | "current-user-privilege-set" | "principal-collection-set")
        || grants(&ctx.state, ctx.principal.id, ctx.me().id).await.is_ok_and(|g| g.at(&n.path).is_some())
}

/// `/dav/files/` also lists the homes of people who share folders with the
/// sign-in, which is how WebDAV apps can find them.
pub async fn write_homes(ctx: &Ctx, want: &props::Want, w: &mut Writer) -> Result<()> {
    for owner in shared_with(&ctx.state, ctx.me().id).await?.into_keys() {
        let (Some(p), Some(home)) = (ctx.state.db.dav_principal_by_id(owner.principal).await?, ctx.state.db.dav_node(owner.principal, "files").await?) else { continue };
        let theirs = Ctx { state: ctx.state.clone(), principal: p, read_only: true, shares_files: false, base: ctx.base.clone(), me: Some(ctx.me().clone()), share: Some(Access::List), minimal: ctx.minimal, no_tz: ctx.no_tz };
        props::response(&theirs, &props::Res::Node(home), want, w).await;
    }
    Ok(())
}

/// Grants on folders above `n`: (grantee, access, the folder's path).
pub async fn inherited(ctx: &Ctx, n: &Node) -> Vec<(Grantee, Access, String)> {
    if !in_files(&n.path) || !on(&ctx.state) {
        return vec![];
    }
    let all = ctx.state.db.dav_folder_grants(ctx.principal.id).await.unwrap_or_default();
    let groups = file_groups::grants_by(&ctx.state, ctx.principal.id).await.unwrap_or_default();
    let mut out: Vec<(Grantee, Access, String)> = all.into_iter().map(|(p, g, a)| (Grantee::Person(g), a, p)).chain(groups.into_iter().map(|(_, p, g, a)| (Grantee::Group(g.key), a, p))).filter(|(.., p)| is_beneath(&n.path, p)).collect();
    out.sort_by(|a, b| (&a.2, &a.0).cmp(&(&b.2, &b.0)));
    out
}

/// The people with a grant at `path`, there or above it.
pub async fn grantees(ctx: &Ctx, path: &str) -> Result<Vec<i64>> {
    let mut out: Vec<i64> = ctx.state.db.dav_folder_grants(ctx.principal.id).await?.into_iter().filter(|(p, ..)| p == path || is_beneath(path, p)).map(|x| x.1).collect();
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

/// FileNodeRights (draft-ietf-jmap-filenode-22 §3.1.2). Changing what's
/// there is one right here, reported as each of those it gives.
pub fn jmap_rights(access: Option<Access>, share: bool) -> Value {
    let (r, w) = (access >= Some(Access::Read), access == Some(Access::ReadWrite));
    json!({"mayRead": r, "mayAddChildren": w, "mayRename": w, "mayDelete": w, "mayModifyContent": w, "mayShare": share})
}

/// The groups with a grant at `path`, there or above it.
pub async fn groups_at(ctx: &Ctx, path: &str) -> Result<Vec<file_groups::Group>> {
    let mut out: Vec<file_groups::Group> = vec![];
    for (_, p, g, _) in file_groups::grants_by(&ctx.state, ctx.principal.id).await? {
        if (p == path || is_beneath(path, &p)) && !out.contains(&g) {
            out.push(g);
        }
    }
    Ok(out)
}

/// Whose rights or sight a change at `path` alters beyond the nodes the
/// change log will name: asked before it, told after it (`tell`). `kept`:
/// where a folder goes with its nodes as they are, so what's in it isn't
/// logged; None for a deletion, or a MOVE, which makes new nodes.
pub async fn affected(state: &State, owner: &Principal, path: &str, kept: Option<&str>) -> Result<Vec<i64>> {
    if !in_files(path) || !on(state) {
        return Ok(vec![]);
    }
    let mut by_person: BTreeMap<i64, Grants> = BTreeMap::new();
    let through_groups = file_groups::grants_by_person(state, owner.id).await?;
    for (p, g, a) in state.db.dav_folder_grants(owner.id).await?.into_iter().chain(through_groups) {
        by_person.entry(g).or_default().0.push((p, a));
    }
    // With a shared folder go the folders on the way to it, too.
    Ok(by_person.into_iter().filter(|(_, g)| g.holds(path) || kept.is_some_and(|to| g.at(&parent_of(path)) != g.at(&parent_of(to)))).map(|x| x.0).collect())
}

/// The object of a FileNode entry in `shared_changes` that stands for all
/// of them: what the viewer sees of the owner's files must be read again.
pub const ALL: i64 = 0;

/// Have `people` read what they see of `owner`'s files again.
pub async fn tell(state: &State, owner: &Principal, people: &[i64]) {
    for g in people {
        let Ok(Some(Some(acc))) = state.db.dav_principal_by_id(*g).await.map(|p| p.map(|p| p.account_id)) else { continue };
        if let Err(e) = state.db.log_shared_change(acc, jmap_account_of(owner), "FileNode", ALL).await {
            tracing::warn!("shared files: {e:#}");
        }
    }
}

/// `share::announce_share` for folder `n`, to account `to`.
pub async fn announce(state: &State, owner: &Principal, n: &Node, to: i64, old: Option<Access>, new: Option<Access>) {
    if let Err(e) = state.db.log_shared_change(to, jmap_account_of(owner), "FileNode", ALL).await {
        tracing::warn!("shared files: {e:#}");
    }
    let data = json!({
        "changedBy": crate::jmap::notify::changed_by(&owner.display_name, &owner.email, owner.account_id),
        "objectType": "FileNode",
        "objectAccountId": format!("a{}", jmap_account_of(owner)),
        "objectId": format!("f{}", n.id),
        "oldRights": jmap_rights(old, false),
        "newRights": jmap_rights(new, false),
        "name": n.name(),
    });
    crate::jmap::notify::add(state, to, "ShareNotification", data).await;
}

#[cfg(test)]
#[path = "file_share_tests.rs"]
mod tests;
