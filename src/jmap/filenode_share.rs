//! Who sees and does what with FileNodes (draft-ietf-jmap-filenode-22 §6),
//! and `shareWith`, over the grants WebDAV keeps (src/dav/file_share.rs).
//!
//! A grant is to read, or to read and write. The four rights writing gives
//! are one here, so `shareWith` must give them the same value (§3.1.2).
//! Groups are shared with as people are (src/dav/file_groups.rs).
//! Only the owner shares, sets roles and puts nodes at the top level.
use super::filenode_plan::{Parent, Tree};
use super::mail::set_error;
use super::{Ctx, MethodError};
use crate::dav::file_groups::{self, Grantee};
use crate::dav::file_share::{self, Grants};
use crate::dav::share::{self, Access, EntryEdit, SetErr, ShareEdit};
use crate::dav::{Node, Principal};
use serde_json::{json, Map, Value};
use std::collections::HashMap;

const WRITING: [&str; 4] = ["mayAddChildren", "mayRename", "mayDelete", "mayModifyContent"];

/// What the sign-in sees of the account's files.
pub(super) struct Sight {
    /// What's shared with it, in another's account.
    grants: Option<Grants>,
    /// The principal its own choices (`isSubscribed`) are kept under.
    pub me: i64,
    read_only: bool,
    /// The owner may share folders, and so may this sign-in.
    pub may_share: bool,
}

impl Sight {
    pub async fn of(ctx: &Ctx, p: &Principal) -> Result<Sight, MethodError> {
        let read_only = ctx.read_only || ctx.reach.files < crate::auth::Access::Write;
        let Some(v) = &ctx.view else {
            return Ok(Sight { grants: None, me: p.id, read_only, may_share: file_share::on(&ctx.state) && !ctx.read_only && ctx.reach.share_files });
        };
        let me = v.me_principal.ok_or_else(|| MethodError("accountNotSupportedByMethod", "No files are shared with you here.".into()))?;
        Ok(Sight { grants: Some(file_share::grants(&ctx.state, p.id, me).await?), me, read_only, may_share: false })
    }

    #[cfg(test)]
    pub fn whole() -> Sight {
        Sight { grants: None, me: 1, read_only: false, may_share: false }
    }

    pub fn is_owner(&self) -> bool {
        self.grants.is_none()
    }

    /// What it may do at `path`; None where it sees nothing.
    pub fn access(&self, path: &str) -> Option<Access> {
        match &self.grants {
            None => Some(Access::ReadWrite),
            Some(g) => g.reach(path),
        }
    }

    pub fn reads(&self, path: &str) -> bool {
        self.access(path) >= Some(Access::Read)
    }

    pub fn writes(&self, path: &str) -> bool {
        self.access(path) == Some(Access::ReadWrite)
    }

    pub fn rights(&self, path: &str) -> Value {
        let a = self.access(path);
        file_share::jmap_rights(if self.read_only { a.min(Some(Access::Read)) } else { a }, self.may_share)
    }

    /// Why nothing can be put in `parent`, if it can't.
    pub fn no_adding(&self, tree: &Tree, parent: Parent) -> Option<Value> {
        let path = match parent {
            _ if self.is_owner() => return None,
            Parent::Top => return Some(set_error("forbidden", "Only the owner puts anything at the top level")),
            // Judged itself.
            Parent::Made(_) => return None,
            Parent::Node(id) => tree.path(id),
        };
        match path.map(|p| self.access(&p)) {
            Some(Some(Access::ReadWrite)) => None,
            Some(Some(_)) => Some(set_error("forbidden", "You may not add to this directory")),
            // As one that isn't there (§3.4).
            _ => {
                let mut e = set_error("invalidProperties", "There's no such directory");
                e["properties"] = json!(["parentId"]);
                Some(e)
            }
        }
    }
}

/// `shareWith` of the owner's folders, by node id: all of them, or `only` one's.
pub(super) async fn share_with(ctx: &Ctx, p: &Principal, sight: &Sight, only: Option<i64>) -> Result<HashMap<i64, Value>, MethodError> {
    let mut out: HashMap<i64, Value> = HashMap::new();
    if !sight.may_share {
        return Ok(out);
    }
    let db = &ctx.state.db;
    let grants = match only {
        Some(id) => db.dav_grants(id).await?.into_iter().map(|(g, a)| (id, g, a)).collect(),
        None => db.dav_grants_by(p.id).await?,
    };
    let mut names: HashMap<i64, Option<i64>> = HashMap::new();
    for (node, g, a) in grants {
        if let std::collections::hash_map::Entry::Vacant(e) = names.entry(g) {
            e.insert(db.dav_principal_by_id(g).await?.and_then(|p| p.account_id));
        }
        if let Some(acc) = names[&g] {
            out.entry(node).or_insert_with(|| json!({}))[format!("P{acc}")] = file_share::jmap_rights(Some(a), false);
        }
    }
    let groups = match only {
        Some(id) => file_groups::grants_on(&ctx.state, id).await?.into_iter().map(|(g, a)| (id, g, a)).collect(),
        None => file_groups::grants_by(&ctx.state, p.id).await?.into_iter().map(|(id, _, g, a)| (id, g, a)).collect::<Vec<_>>(),
    };
    for (node, g, a) in groups {
        out.entry(node).or_insert_with(|| json!({}))[g.id()] = file_share::jmap_rights(Some(a), false);
    }
    Ok(out)
}

/// Whether a FileNode/set changes nothing but who directories are shared with.
pub(super) fn only_shares(args: &Value) -> bool {
    let none = |k: &str| match args.get(k) {
        None | Some(Value::Null) => true,
        Some(v) => v.as_object().is_some_and(Map::is_empty) || v.as_array().is_some_and(Vec::is_empty),
    };
    let shares = |patch: &Value| patch.as_object().is_some_and(|o| o.keys().all(|k| k == "shareWith" || k.starts_with("shareWith/")));
    none("create") && none("destroy") && (none("update") || args["update"].as_object().is_some_and(|u| u.values().all(shares)))
}

/// The grant FileNodeRights ask for, if any.
fn access_of(rights: &Map<String, Value>) -> Result<Option<Access>, SetErr> {
    let invalid = |why: String| Err(("invalidProperties", why));
    for (k, v) in rights {
        let k: String = k.chars().take(64).collect();
        if !WRITING.contains(&k.as_str()) && k != "mayRead" && k != "mayShare" {
            return invalid(format!("There's no right {k}"));
        }
        if !v.is_boolean() {
            return invalid(format!("{k} must be a Boolean"));
        }
    }
    let on = |k: &str| rights.get(k) == Some(&Value::Bool(true));
    if on("mayShare") {
        return Err(("forbidden", "Only the owner shares a directory".into()));
    }
    let writes = WRITING.iter().filter(|k| on(k)).count();
    match (on("mayRead"), writes) {
        (false, 0) => Ok(None),
        (true, 0) => Ok(Some(Access::Read)),
        (true, n) if n == WRITING.len() => Ok(Some(Access::ReadWrite)),
        (false, _) => invalid("The other rights are only given with mayRead".into()),
        _ => invalid(format!("{} are only given together", WRITING.join(", "))),
    }
}

/// Grants to change: (grantee, access; None: no longer).
pub(super) type Grantees = Vec<(Grantee, Option<Access>)>;

/// What `patch`, the `shareWith` part of a create or of an update of
/// `node`, changes. People shared with who have no account here, and groups
/// no longer listed, can't be named, and stay as they are (§3.1.2).
pub(super) async fn changes(ctx: &Ctx, owner: &Principal, node: Option<&Node>, patch: &Map<String, Value>) -> Result<Result<Grantees, Value>, MethodError> {
    let refused = |e: SetErr| {
        let mut v = set_error(e.0, e.1);
        if e.0 == "invalidProperties" {
            v["properties"] = json!(["shareWith"]);
        }
        Ok(Err(v))
    };
    let edit = match share::parse_share_patch(patch) {
        Ok(Some(e)) => e,
        Ok(None) => return Ok(Ok(vec![])),
        Err(e) => return refused(e),
    };
    let db = &ctx.state.db;
    let mut now: Vec<(String, Grantee, Access)> = vec![];
    if let Some(n) = node {
        for (g, a) in db.dav_grants(n.id).await? {
            if let Some(acc) = db.dav_principal_by_id(g).await?.and_then(|p| p.account_id) {
                now.push((format!("P{acc}"), Grantee::Person(g), a));
            }
        }
        now.extend(file_groups::grants_on(&ctx.state, n.id).await?.into_iter().map(|(g, a)| (g.id(), Grantee::Group(g.key), a)));
    }
    let mut out: Grantees = vec![];
    let entries = match edit {
        ShareEdit::Replace(m) => {
            out.extend(now.iter().filter(|(p, ..)| !m.contains_key(p)).map(|(_, g, _)| (g.clone(), None)));
            let mut entries = vec![];
            for (p, v) in m {
                let Value::Object(r) = v else { return refused(("invalidProperties", "Rights are an object".into())) };
                entries.push((p, EntryEdit::Set(r)));
            }
            entries
        }
        // RFC 8620 5.3: what a pointer goes through must be there.
        ShareEdit::Entries(_) if now.is_empty() => return refused(("invalidPatch", "shareWith is null: set the whole of it".into())),
        ShareEdit::Entries(e) => e,
    };
    for (p, edit) in entries {
        let had = now.iter().find(|(x, ..)| *x == p).map(|(_, g, a)| (g.clone(), *a));
        let rights = match (edit, &had) {
            (EntryEdit::Remove, had) => {
                out.extend(had.iter().map(|(g, _)| (g.clone(), None)));
                continue;
            }
            (EntryEdit::Set(r), _) => r,
            (EntryEdit::Rights(_), None) => return refused(("invalidPatch", format!("shareWith has no entry for {}", p.chars().take(64).collect::<String>()))),
            (EntryEdit::Rights(list), Some((_, a))) => {
                let mut r = file_share::jmap_rights(Some(*a), false).as_object().cloned().unwrap_or_default();
                r.extend(list.into_iter().map(|(k, v)| (k, Value::Bool(v.unwrap_or(false)))));
                r
            }
        };
        let access = match access_of(&rights) {
            Ok(a) => a,
            Err(e) => return refused(e),
        };
        let g = match had {
            Some((g, _)) => g,
            None => match file_groups::by_id(&ctx.state, &p) {
                Some(g) => Grantee::Group(g.key),
                None => match share::grantee_for(&ctx.state, &p).await? {
                    Ok(g) => Grantee::Person(g),
                    Err(e) => return refused(e),
                },
            },
        };
        if g == Grantee::Person(owner.id) {
            return refused(("invalidProperties", "A directory isn't shared with its owner".into()));
        }
        // `P1` and `P01` name the same account.
        if out.iter().any(|(x, a)| *x == g && a.is_some()) {
            return refused(("invalidProperties", "Someone is named twice".into()));
        }
        out.push((g, access));
    }
    let had = |g: &Grantee| now.iter().any(|(_, x, a)| x == g && *a == Access::ReadWrite);
    if ctx.reach.files < crate::auth::Access::Write && out.iter().any(|(g, a)| *a == Some(Access::ReadWrite) && !had(g)) {
        return refused(("forbidden", "This app may only read files, so it can't let others change them".into()));
    }
    Ok(Ok(out))
}

/// Make those changes to directory `n`, telling the people they're for.
pub(super) async fn apply(ctx: &Ctx, owner: &Principal, n: &Node, want: &Grantees) -> Result<(), MethodError> {
    let old = ctx.state.db.dav_grants(n.id).await?;
    for (g, a) in want {
        let g = match g {
            Grantee::Person(g) => g,
            Grantee::Group(k) => {
                file_groups::set_grant(&ctx.state, owner, n, k, *a).await?;
                continue;
            }
        };
        let before = old.iter().find(|(o, _)| o == g).map(|x| x.1);
        if before != *a {
            ctx.state.db.dav_set_grant(n.id, *g, *a).await?;
            share::announce_share(&ctx.state, owner, owner, n, *g, before, *a).await;
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "filenode_share_tests.rs"]
mod tests;
