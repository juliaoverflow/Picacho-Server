//! Sharing folders with groups (`dav.file_sharing_groups`), besides people
//! (file_share.rs). A grant is a row of `dav_group_acl`, and counts for
//! whoever is in the group when they ask.
//!
//! Groups set here for each account count at once (`account_groups` with the
//! source `manual`, src/directory.rs). Those of LDAP and single sign-on
//! count only where the administrator lets them (outside_groups.rs): the
//! copies made at sign-in may be old, and someone who left would keep
//! what's shared.
//!
//! An administrator lists the groups by name, as everyone who can share
//! sees them: over WebDAV as principals under `/dav/principals/groups/`
//! (RFC 3744), over JMAP as Principals of type `group` (RFC 9670). Who is
//! in one isn't told. One taken off the list hides what's shared with it
//! without forgetting it.
use super::file_share::{self, Grants, Owner};
use super::outside_groups;
use super::share::Access;
use super::*;
use std::collections::{BTreeMap, BTreeSet};

/// The source of the groups set here.
const SOURCE: &str = "manual";
const HREF: &str = "/dav/principals/groups/";

/// Whom a folder is shared with: a principal, or a group by its key.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Grantee {
    Person(i64),
    Group(String),
}

/// A group on the list.
#[derive(Debug, Clone, PartialEq)]
pub struct Group {
    /// Its name in lower case, as names differ in nothing else.
    pub key: String,
    pub name: String,
}

pub fn key(name: &str) -> String {
    name.trim().to_lowercase()
}

impl Group {
    /// Its JMAP Principal id, and the last segment of its WebDAV URL.
    pub fn id(&self) -> String {
        format!("G{}", &crate::util::sha256_hex(self.key.as_bytes())[..32])
    }

    pub fn href(&self) -> String {
        format!("{HREF}{}/", self.id())
    }
}

/// The groups folders can be shared with.
pub fn listed(state: &State) -> Vec<Group> {
    if !file_share::on(state) {
        return vec![];
    }
    state.settings().dav.file_sharing_groups.iter().map(|n| Group { key: key(n), name: n.trim().to_string() }).collect()
}

pub fn by_id(state: &State, id: &str) -> Option<Group> {
    listed(state).into_iter().find(|g| g.id() == id)
}

pub fn by_key(state: &State, key: &str) -> Option<Group> {
    listed(state).into_iter().find(|g| g.key == key)
}

impl crate::db::Db {
    /// The names of the groups set here for a principal's account.
    async fn groups_set_for(&self, principal: i64) -> Result<Vec<String>> {
        let rows = sqlx::query("SELECT g.name FROM account_groups g JOIN dav_principals p ON p.account_id = g.account_id WHERE p.id = $1 AND g.source = $2").bind(principal).bind(SOURCE).fetch_all(&self.pool).await?;
        Ok(rows.iter().map(|r| r.get(0)).collect())
    }

    /// Everyone active in a group set here: (group's name, principal).
    async fn groups_set(&self) -> Result<Vec<(String, i64)>> {
        let rows = sqlx::query(
            "SELECT g.name, p.id FROM account_groups g JOIN dav_principals p ON p.account_id = g.account_id JOIN accounts a ON a.id = g.account_id
             WHERE g.source = $1 AND a.active = 1 AND p.active = 1 ORDER BY p.id",
        )
        .bind(SOURCE)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(|r| (r.get(0), r.get(1))).collect())
    }

    pub async fn dav_group_grants(&self, node: i64) -> Result<Vec<(String, Access)>> {
        let rows = sqlx::query("SELECT group_key, access FROM dav_group_acl WHERE node_id = $1 ORDER BY group_key").bind(node).fetch_all(&self.pool).await?;
        Ok(rows.iter().filter_map(|r| Some((r.get(0), Access::parse(&r.get::<String, _>(1))?))).collect())
    }

    /// Every grant to a group on an owner's folders: (folder's id, its path, group, access).
    async fn dav_folder_group_grants(&self, owner: i64) -> Result<Vec<(i64, String, String, Access)>> {
        let rows = sqlx::query("SELECT n.id, n.path, a.group_key, a.access FROM dav_group_acl a JOIN dav_nodes n ON n.id = a.node_id WHERE n.principal_id = $1 ORDER BY n.path, a.group_key").bind(owner).fetch_all(&self.pool).await?;
        Ok(rows.iter().filter_map(|r| Some((r.get(0), r.get(1), r.get(2), Access::parse(&r.get::<String, _>(3))?))).collect())
    }

    async fn dav_set_group_grant(&self, node: i64, key: &str, access: Option<Access>) -> Result<()> {
        let _g = self.wl().await;
        match access {
            Some(a) => {
                sqlx::query("INSERT INTO dav_group_acl (node_id, group_key, access) VALUES ($1, $2, $3) ON CONFLICT (node_id, group_key) DO UPDATE SET access = excluded.access")
                    .bind(node)
                    .bind(key)
                    .bind(a.name())
                    .execute(&self.pool)
                    .await?;
            }
            None => {
                sqlx::query("DELETE FROM dav_group_acl WHERE node_id = $1 AND group_key = $2").bind(node).bind(key).execute(&self.pool).await?;
            }
        }
        Ok(())
    }

    /// The groups anything is shared with.
    async fn dav_groups_shared_with(&self) -> Result<Vec<String>> {
        let rows = sqlx::query("SELECT DISTINCT group_key FROM dav_group_acl").fetch_all(&self.pool).await?;
        Ok(rows.iter().map(|r| r.get(0)).collect())
    }

    /// The owners who share a folder with a group.
    async fn dav_group_sharers(&self, key: &str) -> Result<Vec<i64>> {
        let rows = sqlx::query("SELECT DISTINCT n.principal_id FROM dav_group_acl a JOIN dav_nodes n ON n.id = a.node_id WHERE a.group_key = $1").bind(key).fetch_all(&self.pool).await?;
        Ok(rows.iter().map(|r| r.get(0)).collect())
    }
}

/// The listed groups `who` is in now.
pub async fn of(state: &State, who: i64) -> Result<Vec<Group>> {
    let mut all = listed(state);
    if all.is_empty() {
        return Ok(all);
    }
    let mut theirs: BTreeSet<String> = state.db.groups_set_for(who).await?.iter().map(|n| key(n)).collect();
    theirs.extend(outside_groups::of(state, who, &all).await?);
    all.retain(|g| theirs.contains(&g.key));
    Ok(all)
}

/// Who is in the listed groups, those from elsewhere as last seen.
async fn members(state: &State) -> Result<BTreeMap<String, BTreeSet<i64>>> {
    let all = listed(state);
    let mut out: BTreeMap<String, BTreeSet<i64>> = BTreeMap::new();
    if all.is_empty() {
        return Ok(out);
    }
    for (name, who) in state.db.groups_set().await?.into_iter().chain(outside_groups::seen(state).await?) {
        let k = key(&name);
        if all.iter().any(|g| g.key == k) {
            out.entry(k).or_default().insert(who);
        }
    }
    Ok(out)
}

/// Add what's shared with `me` through groups to `all`, by owner.
pub async fn add_shared(state: &State, me: i64, all: &mut BTreeMap<Owner, Grants>) -> Result<()> {
    // Nothing to find: no need to ask a directory who is where.
    if listed(state).is_empty() || state.db.dav_groups_shared_with().await?.iter().all(|k| by_key(state, k).is_none()) {
        return Ok(());
    }
    let groups: Vec<String> = of(state, me).await?.into_iter().map(|g| g.key).collect();
    if groups.is_empty() {
        return Ok(());
    }
    for (owner, grants) in state.db.dav_folders_shared_with_groups(&groups, me).await? {
        all.entry(owner).or_default().extend(grants);
    }
    Ok(())
}

/// The listed groups a folder itself is shared with.
pub async fn grants_on(state: &State, node: i64) -> Result<Vec<(Group, Access)>> {
    let all = listed(state);
    if all.is_empty() {
        return Ok(vec![]);
    }
    let on = state.db.dav_group_grants(node).await?;
    Ok(all.into_iter().filter_map(|g| on.iter().find(|(k, _)| *k == g.key).map(|(_, a)| (g.clone(), *a))).collect())
}

/// The listed groups an owner's folders are shared with: (folder's id, its path, group, access).
pub async fn grants_by(state: &State, owner: i64) -> Result<Vec<(i64, String, Group, Access)>> {
    let all = listed(state);
    if all.is_empty() {
        return Ok(vec![]);
    }
    let on = state.db.dav_folder_group_grants(owner).await?;
    Ok(on.into_iter().filter_map(|(id, path, k, a)| Some((id, path, all.iter().find(|g| g.key == k)?.clone(), a))).collect())
}

/// `grants_by` for each person in them: (folder's path, person, access).
pub async fn grants_by_person(state: &State, owner: i64) -> Result<Vec<(String, i64, Access)>> {
    let grants = grants_by(state, owner).await?;
    if grants.is_empty() {
        return Ok(vec![]);
    }
    let members = members(state).await?;
    Ok(grants.iter().flat_map(|(_, path, g, a)| members.get(&g.key).into_iter().flatten().filter(|m| **m != owner).map(|m| (path.clone(), *m, *a))).collect())
}

/// Share folder `n` with a group, or no longer, telling those in it.
pub async fn set_grant(state: &State, owner: &Principal, n: &Node, key: &str, access: Option<Access>) -> Result<()> {
    let old = state.db.dav_group_grants(n.id).await?.into_iter().find(|(k, _)| k == key).map(|x| x.1);
    if old == access {
        return Ok(());
    }
    state.db.dav_set_group_grant(n.id, key, access).await?;
    let set_here = state.db.groups_set().await?.into_iter().filter(|(g, _)| self::key(g) == key).map(|x| x.1);
    let mut now = outside_groups::known(state, key).await?;
    now.extend(set_here);
    // Someone who may have left isn't told whose folder it is, or its name.
    let maybe: Vec<i64> = members(state).await?.remove(key).unwrap_or_default().into_iter().filter(|m| *m != owner.id && !now.contains(m)).collect();
    file_share::tell(state, owner, &maybe).await;
    for m in now.into_iter().filter(|m| *m != owner.id) {
        share::announce_share(state, owner, owner, n, m, old, access).await;
    }
    Ok(())
}

/// Tell `people` that what's shared with the groups `keys` is to be read
/// again: they came into one or left, or it was put on the list or taken off.
pub(super) async fn tell(state: &State, keys: &[String], people: &BTreeSet<i64>) -> Result<()> {
    let mut owners = BTreeSet::new();
    for k in keys {
        owners.extend(state.db.dav_group_sharers(k).await?);
    }
    for o in owners {
        let Some(owner) = state.db.dav_principal_by_id(o).await? else { continue };
        let others: Vec<i64> = people.iter().copied().filter(|p| *p != o).collect();
        file_share::tell(state, &owner, &others).await;
    }
    Ok(())
}

fn differing(a: &[String], b: &[String]) -> Vec<String> {
    let (a, b): (BTreeSet<String>, BTreeSet<String>) = (a.iter().map(|n| key(n)).collect(), b.iter().map(|n| key(n)).collect());
    a.symmetric_difference(&b).cloned().collect()
}

/// An account's groups set here were changed: from these names to those.
pub async fn regrouped(state: &State, account: i64, before: &[String], after: &[String]) -> Result<()> {
    let changed: Vec<String> = differing(before, after).into_iter().filter(|k| by_key(state, k).is_some()).collect();
    match state.db.dav_principal_for_account(account).await? {
        Some(p) if !changed.is_empty() => tell(state, &changed, &BTreeSet::from([p.id])).await,
        _ => Ok(()),
    }
}

/// The list was changed from `before`.
pub async fn relisted(state: &State, before: &[String]) -> Result<()> {
    let changed = differing(before, &state.settings().dav.file_sharing_groups);
    if changed.is_empty() {
        return Ok(());
    }
    let people = state.db.groups_set().await?.into_iter().chain(outside_groups::seen(state).await?).filter(|(n, _)| changed.contains(&key(n))).map(|x| x.1).collect();
    tell(state, &changed, &people).await
}

#[cfg(test)]
#[path = "file_groups_tests.rs"]
mod tests;
