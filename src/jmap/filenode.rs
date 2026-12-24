//! JMAP FileNode (draft-ietf-jmap-filenode-22): the files WebDAV serves
//! under `/dav/files/<user>/`, as the Picacho app keeps attachments on the
//! server (*Keep on Server*) and attaches from them.
//!
//! A node (`f<n>`) is a `dav_nodes` row, so names, content, quota, locks
//! and change log are WebDAV's own: what one protocol writes the other
//! shows. The WebDAV root isn't a node; what's in it is top-level. A file
//! bound at several paths (RFC 5842) is a node at each. A move here keeps
//! the id; a WebDAV MOVE makes a new node, as it does a new resource.
//!
//! What WebDAV has no place for (role, executable, and the times clients
//! set) is kept in the node's properties under `filenode`. `changed` is
//! WebDAV's getlastmodified.
//!
//! Folders are shared where `dav.file_sharing` is on (filenode_share.rs):
//! others reach them in the owner's account. Symbolic links are kept as
//! they are and never followed (src/dav/symlink.rs). Files can be written
//! with a PUT as well (filenode_write.rs).
use super::filenode_share::{self as sharing, Sight};
use super::filenode_plan::{self as plan, made_id, OnExists, Op, Parent, Plan, Refusal, Row, Rules, Step, Tree};
use super::mail::{ids_arg, num_id, readable_blob, set_error};
use super::{account_id, Ctx, MethodError, MAX_OBJECTS};
use crate::dav::file_share::{self, Grants};
use crate::dav::{store, symlink, NewNode, Node, Principal};
use crate::state::State;
use serde_json::{json, Map, Value};
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};

type R = Result<Vec<(String, Value)>, MethodError>;

/// §11.3: characters some platform's file names can't have.
const FORBIDDEN_CHARS: &str = "/<>:\"\\|?*";
const SORTS: [&str; 10] = ["id", "name", "tree", "nodeType", "mediaType", "size", "created", "modified", "accessed", "changed"];
/// §8.4's roles but `root` and `home`, which the top level is.
const ROLES: [&str; 7] = ["temp", "trash", "documents", "downloads", "music", "pictures", "videos"];
/// The node property holding what only JMAP knows of a file.
const KEPT: &str = "filenode";
pub(super) const DEFAULT_TYPE: &str = "application/octet-stream";
/// The most results one query returns.
const MAX_RESULTS: usize = 10_000;
/// What a `body` or `text` condition reads: files up to a size, and at
/// most so much of them altogether.
const SEARCHED_FILE: i64 = 1024 * 1024;
const SEARCHED_BYTES: i64 = 64 * 1024 * 1024;
const SEARCHED_FILES: usize = 5000;

/// One FileNode/set or /copy at a time per person (by principal id).
static WRITING: [tokio::sync::Mutex<()>; 64] = [const { tokio::sync::Mutex::const_new(()) }; 64];

pub(super) async fn turn(p: &Principal) -> tokio::sync::MutexGuard<'static, ()> {
    WRITING[p.id.rem_euclid(WRITING.len() as i64) as usize].lock().await
}

/// The account's capability, where it has files.
pub async fn capability(state: &State, base: &str, a: &crate::db::Account) -> anyhow::Result<Option<Value>> {
    let s = state.settings().dav.clone();
    if !s.enabled {
        return Ok(None);
    }
    let on = match state.db.dav_principal_for_account(a.id).await? {
        Some(p) => p.active,
        // Made on first use, unless a DAV account has the name.
        None => s.mail_accounts && state.db.dav_principal(&a.email).await?.is_none(),
    };
    Ok(on.then(|| offered(base, a, true)))
}

/// The capability of an account with files, the sign-in's `own` or one
/// that shares folders with it.
pub(super) fn offered(base: &str, a: &crate::db::Account, own: bool) -> Value {
    json!({
        "maxFileNodeDepth": plan::MAX_DEPTH,
        "maxSizeFileNodeName": plan::MAX_NAME,
        "forbiddenNameChars": FORBIDDEN_CHARS,
        "supportedNodeTypes": ["Directory", "File", "SymLink"],
        "fileNodeQuerySortOptions": SORTS,
        "mayCreateTopLevelFileNode": own,
        "webTrashUrl": null,
        "caseInsensitiveNames": false,
        "webUrlTemplate": null,
        "webWriteUrlTemplate": super::filenode_write::url(base, a),
    })
}

/// The storage calendars, contacts and files share, as a Quota (RFC 9425).
pub async fn quota(state: &State, a: &crate::db::Account) -> anyhow::Result<Option<Value>> {
    if !state.settings().dav.enabled {
        return Ok(None);
    }
    Ok(state.db.dav_principal_for_account(a.id).await?.filter(|p| p.active && p.quota_bytes > 0).map(|p| {
        json!({"id": "q2", "resourceType": "octets", "used": p.used_bytes, "hardLimit": p.quota_bytes, "scope": "account",
            "name": "Files, calendars and contacts", "types": ["FileNode", "CalendarEvent", "ContactCard"], "warnLimit": null, "softLimit": null})
    }))
}

/// A WebDAV COPY's files don't take the role with them: one directory has it.
pub(crate) fn drop_role(props: &mut Map<String, Value>) {
    if let Some(k) = props.get_mut(KEPT).and_then(Value::as_object_mut) {
        k.remove("role");
    }
}

pub async fn call(ctx: &mut Ctx, name: &str, args: &Value) -> R {
    let p = store::principal(&ctx.state, &ctx.account).await?.ok_or_else(|| MethodError("accountNotSupportedByMethod", "Files aren't on for this account.".into()))?;
    let sight = Sight::of(ctx, &p).await?;
    let one = |v: Value| Ok(vec![(name.to_string(), v)]);
    match name {
        "FileNode/get" => one(get(ctx, &p, &sight, args).await?),
        "FileNode/changes" => one(changes(ctx, &p, &sight, args).await?),
        "FileNode/query" => one(query(ctx, &p, &sight, args).await?),
        "FileNode/queryChanges" => one(query_changes(ctx, &p, &sight, args).await?),
        "FileNode/set" => one(set(ctx, &p, &sight, args).await?),
        "FileNode/copy" => copy(ctx, &p, &sight, args).await,
        _ => Err(MethodError("unknownMethod", format!("Unknown method {name}"))),
    }
}

fn fid(id: i64) -> String {
    format!("f{id}")
}

/// The state of the account's files; in a shared account, with what only
/// the sign-in is told of (shared.rs).
async fn state_str(ctx: &Ctx) -> Result<String, MethodError> {
    match &ctx.view {
        Some(v) => Ok(super::shared::dav_state(&ctx.state, &ctx.account, v, ctx.reach).await?),
        None => super::mail::state_str(ctx).await,
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Type {
    File,
    Directory,
    SymLink,
}

impl Type {
    fn of(n: &Node) -> Type {
        match n.collection {
            true => Type::Directory,
            false if n.is_symlink() => Type::SymLink,
            false => Type::File,
        }
    }

    fn named(s: &str) -> Option<Type> {
        [Type::File, Type::Directory, Type::SymLink].into_iter().find(|t| t.name() == s)
    }

    fn name(self) -> &'static str {
        match self {
            Type::File => "File",
            Type::Directory => "Directory",
            Type::SymLink => "SymLink",
        }
    }

    /// The properties only nodes of this type have.
    fn properties(self) -> &'static [&'static str] {
        match self {
            Type::File => &FILE,
            Type::Directory => &DIRECTORY,
            Type::SymLink => &["target"],
        }
    }
}

// ---- what a node shows

/// A node's own times, in milliseconds, flags, and a link's target.
struct Kept {
    created: i64,
    modified: i64,
    accessed: i64,
    executable: bool,
    role: Option<String>,
    target: Option<Vec<String>>,
}

fn kept(n: &Node) -> Kept {
    let k = n.props.get(KEPT);
    let time = |key: &str| k.and_then(|k| k[key].as_i64());
    Kept {
        created: time("created").unwrap_or(n.created_at * 1000),
        // Kept for the content it was set with: a WebDAV PUT modifies the file.
        modified: time("modified").filter(|_| k.is_some_and(|k| k["of"].as_str().unwrap_or("") == n.etag)).unwrap_or(n.updated_at * 1000),
        accessed: time("accessed").unwrap_or(n.created_at * 1000),
        executable: !n.collection && k.is_some_and(|k| k["executable"] == true),
        role: k.filter(|_| n.collection).and_then(|k| k["role"].as_str()).map(String::from),
        target: k.filter(|_| n.is_symlink()).and_then(|k| k["target"].as_array()).map(|t| t.iter().filter_map(|e| e.as_str().map(String::from)).collect()),
    }
}

/// The node properties holding `k`, for content with `etag`.
fn keep(props: &Map<String, Value>, k: &Kept, etag: &str) -> Map<String, Value> {
    let mut o = json!({"created": k.created, "modified": k.modified, "of": etag, "accessed": k.accessed});
    if k.executable {
        o["executable"] = json!(true);
    }
    if let Some(r) = &k.role {
        o["role"] = json!(r);
    }
    if let Some(t) = &k.target {
        o["target"] = json!(t);
    }
    let mut props = props.clone();
    props.insert(KEPT.into(), o);
    props
}

/// The properties of a file whose content (now `etag`) was written at `now`.
pub(super) fn props_written(n: &Node, now: i64, etag: &str) -> Map<String, Value> {
    keep(&n.props, &Kept { modified: now, ..kept(n) }, etag)
}

/// Note a link's target in the properties of a node being made one.
pub(crate) fn set_target(props: &mut Map<String, Value>, target: &[String]) {
    let k = props.entry(KEPT).or_insert_with(|| json!({}));
    k["target"] = json!(target);
}

fn utc_ms(t: i64) -> String {
    let d = crate::time::Utc::from_timestamp(t.div_euclid(1000));
    // RFC 8620 1.4: no fraction when it's zero.
    if t % 1000 == 0 {
        d.strftime("%Y-%m-%dT%H:%M:%SZ").to_string()
    } else {
        format!("{}.{}Z", d.strftime("%Y-%m-%dT%H:%M:%S"), format!("{:03}", t.rem_euclid(1000)).trim_end_matches('0'))
    }
}

/// A UTCDate in milliseconds.
fn parse_ms(s: &str) -> Option<i64> {
    s.ends_with('Z').then(|| crate::time::parse_rfc3339_ms(s))?
}

/// `type/subtype` as RFC 6838 §4.2 writes one.
pub(super) fn valid_media_type(t: &str) -> bool {
    let name = |s: &str| s.len() <= 127 && s.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$&-^_.+".contains(&b));
    t.split_once('/').is_some_and(|(a, b)| name(a) && name(b))
}

/// The media type of a file: its WebDAV content type without parameters.
fn media_type(n: &Node) -> &str {
    media_type_of(&n.ctype)
}

pub(super) fn media_type_of(ctype: &str) -> &str {
    let t = ctype.split(';').next().unwrap_or("").trim();
    if valid_media_type(t) {
        t
    } else {
        DEFAULT_TYPE
    }
}

/// A file's content as a blob: it names what's in the file, so other
/// content is another blob, and the file's bindings share it.
pub(super) fn blob_id(n: &Node) -> String {
    blob_id_of(n.resource_id, &n.etag)
}

pub(super) fn blob_id_of(resource: i64, etag: &str) -> String {
    format!("F{resource}-{}", etag.trim_matches('"'))
}

/// The file a blob id names, while it still has that content; for a sharee
/// (`shared`), one it's in reach of.
async fn blob_node(state: &State, a: &crate::db::Account, shared: Option<&Grants>, blob: &str) -> anyhow::Result<Option<Node>> {
    let Some((resource, etag)) = blob.strip_prefix('F').and_then(|b| b.split_once('-')) else { return Ok(None) };
    let Ok(resource) = resource.parse::<i64>() else { return Ok(None) };
    let Some(p) = store::principal(state, a).await? else { return Ok(None) };
    Ok(state.db.dav_bindings(p.id, resource).await?.into_iter().find(|n| Type::of(n) == Type::File && n.section() == "files" && shared.is_none_or(|g| g.at(&n.path).is_some()) && n.etag.trim_matches('"') == etag))
}

/// The content of an `F` blob of the account's.
pub async fn blob_bytes(state: &State, a: &crate::db::Account, shared: Option<&Grants>, blob: &str) -> anyhow::Result<Option<Vec<u8>>> {
    match blob_node(state, a, shared, blob).await? {
        Some(n) => Ok(Some(crate::dav::read_blob(state, &n).await?)),
        None => Ok(None),
    }
}

const COMMON: [&str; 8] = ["@type", "id", "parentId", "name", "created", "modified", "accessed", "changed"];
const FILE: [&str; 4] = ["blobId", "size", "mediaType", "executable"];
const DIRECTORY: [&str; 4] = ["isSubscribed", "myRights", "shareWith", "role"];

fn known_property(k: &str) -> bool {
    COMMON.contains(&k) || FILE.contains(&k) || DIRECTORY.contains(&k) || k == "target"
}

/// `share_with`: the directory's own, where the owner reads it.
fn node_json(n: &Node, parent: Option<i64>, subscribed: bool, sight: &Sight, share_with: Option<&Value>) -> Map<String, Value> {
    let k = kept(n);
    let t = Type::of(n);
    let mut o = Map::new();
    o.insert("@type".into(), json!(t.name()));
    o.insert("id".into(), json!(fid(n.id)));
    o.insert("parentId".into(), json!(parent.map(fid)));
    o.insert("name".into(), json!(n.name()));
    o.insert("created".into(), json!(utc_ms(k.created)));
    o.insert("modified".into(), json!(utc_ms(k.modified)));
    o.insert("accessed".into(), json!(utc_ms(k.accessed)));
    o.insert("changed".into(), json!(utc_ms(n.updated_at * 1000)));
    match t {
        Type::Directory => {
            o.insert("isSubscribed".into(), json!(subscribed));
            o.insert("myRights".into(), sight.rights(&n.path));
            o.insert("shareWith".into(), share_with.cloned().unwrap_or(Value::Null));
            o.insert("role".into(), json!(k.role));
        }
        Type::File => {
            o.insert("blobId".into(), json!(blob_id(n)));
            o.insert("size".into(), json!(n.size));
            o.insert("mediaType".into(), json!(media_type(n)));
            o.insert("executable".into(), json!(k.executable));
        }
        Type::SymLink => {
            o.insert("target".into(), json!(k.target.unwrap_or_default()));
        }
    }
    // §6: seen only as the way to a shared directory.
    if !sight.reads(&n.path) {
        for hidden in ["created", "modified", "accessed", "changed", "role"] {
            o.insert(hidden.into(), Value::Null);
        }
    }
    o
}

/// Directories someone chose not to see (`isSubscribed` false).
async fn unsubscribed(ctx: &Ctx, sight: &Sight) -> Result<HashSet<i64>, MethodError> {
    Ok(ctx.state.db.dav_user_props(sight.me).await?.into_iter().filter(|(_, m)| m.get("subscribed") == Some(&json!(false))).map(|(id, _)| id).collect())
}

/// Every node in sight, the WebDAV root left out.
async fn all_nodes(ctx: &Ctx, p: &Principal, sight: &Sight) -> Result<Vec<Node>, MethodError> {
    Ok(ctx.state.db.dav_subtree(p.id, "files").await?.into_iter().filter(|n| !n.is_home() && sight.access(&n.path).is_some()).collect())
}

// ---- get and changes

async fn get(ctx: &mut Ctx, p: &Principal, sight: &Sight, args: &Value) -> Result<Value, MethodError> {
    let props: Option<Vec<&str>> = match args.get("properties") {
        None | Some(Value::Null) => None,
        Some(Value::Array(a)) => {
            let names: Vec<&str> = a.iter().filter_map(Value::as_str).collect();
            if let Some(k) = names.iter().find(|k| !known_property(k)) {
                return Err(MethodError::invalid(format!("Unknown property {}", k.chars().take(64).collect::<String>())));
            }
            Some(names)
        }
        _ => return Err(MethodError::invalid("properties must be an array or null")),
    };
    let state = state_str(ctx).await?;
    let mut nodes: Vec<Node> = vec![];
    let mut not_found: Vec<String> = vec![];
    let mut seen: HashSet<i64> = HashSet::new();
    match ids_arg(ctx, args)? {
        None => {
            nodes = all_nodes(ctx, p, sight).await?;
            if nodes.len() > MAX_OBJECTS {
                return Err(MethodError("requestTooLarge", "Too many files: ask for some of them.".into()));
            }
            seen.extend(nodes.iter().map(|n| n.id));
        }
        Some(ids) => {
            for id in ids {
                match find(ctx, p, sight, &id).await? {
                    Some(n) if seen.insert(n.id) => nodes.push(n),
                    Some(_) => {}
                    None if not_found.contains(&id) => {}
                    None => not_found.push(id),
                }
            }
        }
    }
    let fetch_parents = args.get("fetchParents").and_then(Value::as_bool).unwrap_or(false);
    // The id of each parent, by its path.
    let mut at: HashMap<String, Option<i64>> = nodes.iter().filter(|n| n.collection).map(|n| (n.path.clone(), Some(n.id))).collect();
    let mut i = 0;
    while i < nodes.len() {
        let up = nodes[i].parent.clone();
        if up != "files" && !at.contains_key(&up) {
            let found = ctx.state.db.dav_node(p.id, &up).await?;
            at.insert(up, found.as_ref().map(|n| n.id));
            if let Some(n) = found.filter(|n| fetch_parents && seen.insert(n.id)) {
                nodes.push(n);
            }
        }
        i += 1;
    }
    let hidden = unsubscribed(ctx, sight).await?;
    let shares = sharing::share_with(ctx, p, sight, None).await?;
    let list: Vec<Value> = nodes
        .iter()
        .map(|n| {
            let mut o = node_json(n, at.get(&n.parent).copied().flatten(), !hidden.contains(&n.id), sight, shares.get(&n.id));
            if let Some(want) = &props {
                o.retain(|k, _| k == "id" || k == "@type" || want.contains(&k.as_str()));
            }
            Value::Object(o)
        })
        .collect();
    Ok(json!({"accountId": account_id(&ctx.account), "state": state, "list": list, "notFound": not_found}))
}

pub(super) async fn find(ctx: &Ctx, p: &Principal, sight: &Sight, id: &str) -> Result<Option<Node>, MethodError> {
    let Some(n) = num_id(id, 'f') else { return Ok(None) };
    Ok(ctx.state.db.dav_node_by_id(p.id, n).await?.filter(|n| n.section() == "files" && !n.is_home() && sight.access(&n.path).is_some()))
}

impl crate::db::Db {
    /// Of the FileNodes logged as made at or before change `upto`, those in `ids`.
    async fn file_nodes_known(&self, account: i64, upto: i64, ids: &HashSet<i64>) -> anyhow::Result<HashSet<i64>> {
        use sqlx::Row as _;
        let rows = sqlx::query("SELECT obj_id FROM changes WHERE account_id = $1 AND kind = 'FileNode' AND id <= $2 AND op = 'c'").bind(account).bind(upto).fetch_all(&self.pool).await?;
        Ok(rows.iter().map(|r| r.get::<i64, _>(0)).filter(|i| ids.contains(i)).collect())
    }

    /// The names, sizes and roles of a person's files.
    async fn file_tree_rows(&self, principal: i64) -> anyhow::Result<Vec<Row>> {
        use sqlx::Row as _;
        let rows = sqlx::query("SELECT id, path, collection, size, resource_id, CASE WHEN collection = 1 THEN props ELSE '' END AS dir_props FROM dav_nodes WHERE principal_id = $1 AND path LIKE 'files/%'")
            .bind(principal)
            .fetch_all(&self.pool)
            .await?;
        Ok(rows
            .iter()
            .map(|r| {
                let dir = r.get::<i64, _>(2) != 0;
                let props: Value = serde_json::from_str(&r.get::<String, _>(5)).unwrap_or(Value::Null);
                Row { id: r.get(0), path: r.get(1), dir, size: r.get(3), resource: r.get(4), role: props[KEPT]["role"].as_str().map(String::from) }
            })
            // LIKE ignores case in SQLite.
            .filter(|r: &Row| r.path.starts_with("files/"))
            .collect())
    }
}

/// What became of the nodes changed since a state: (created, updated, destroyed).
type Changed = (Vec<i64>, Vec<i64>, Vec<i64>);

/// The changes since `since`, the state they reach, and whether there are more.
async fn changed(ctx: &Ctx, p: &Principal, sight: &Sight, since: &str, max: i64) -> Result<(Changed, String, bool), MethodError> {
    let gone = || MethodError("cannotCalculateChanges", "State too old or unknown; fetch everything again.".into());
    let Some(view) = &ctx.view else { return logged(ctx, since, max).await };
    let (theirs, own) = since.split_once('.').and_then(|(a, b)| Some((a, b.parse::<i64>().ok()?))).ok_or_else(gone)?;
    let ((created, updated, destroyed), state, more) = logged(ctx, theirs, max).await?;
    let (mine, upto) = ctx.state.db.shared_changes_since(view.me, ctx.account.id, "FileNode", own, 50_000).await?.ok_or_else(gone)?;
    if mine.contains(&file_share::ALL) {
        return Err(gone());
    }
    // What came into sight or went out of it another way than by being made
    // or destroyed is told as a change to all (file_share.rs `affected`).
    let seen: HashSet<i64> = all_nodes(ctx, p, sight).await?.into_iter().map(|n| n.id).collect();
    let (created, mut updated): (Vec<i64>, Vec<i64>) = (created.into_iter().filter(|i| seen.contains(i)).collect(), updated.into_iter().filter(|i| seen.contains(i)).collect());
    if !more {
        for i in mine {
            if seen.contains(&i) && !created.contains(&i) && !updated.contains(&i) {
                updated.push(i);
            }
        }
    }
    Ok(((created, updated, destroyed), format!("{state}.{}", if more { own } else { upto }), more))
}

/// `changed`, from the account's own change log.
async fn logged(ctx: &Ctx, since: &str, max: i64) -> Result<(Changed, String, bool), MethodError> {
    let gone = || MethodError("cannotCalculateChanges", "State too old or unknown; fetch everything again.".into());
    let from: i64 = since.parse().map_err(|_| gone())?;
    let (rows, state, more) = ctx.state.db.changes_for(ctx.account.id, ctx.reach, "FileNode", from, max).await?.ok_or_else(gone)?;
    let mut order: Vec<i64> = vec![];
    let mut ops: HashMap<i64, (bool, bool)> = HashMap::new();
    for (id, op) in rows {
        let e = ops.entry(id).or_insert_with(|| {
            order.push(id);
            (op == "c", false)
        });
        e.1 = op == "d";
    }
    // A change within the second a node was made is logged as its making.
    let made: HashSet<i64> = ops.iter().filter(|(_, (c, _))| *c).map(|(id, _)| *id).collect();
    let known = if made.is_empty() { HashSet::new() } else { ctx.state.db.file_nodes_known(ctx.account.id, from, &made).await? };
    let mut out: Changed = (vec![], vec![], vec![]);
    for id in order {
        let (made, gone) = ops[&id];
        match (made && !known.contains(&id), gone) {
            (true, true) => {}
            (true, false) => out.0.push(id),
            (false, true) => out.2.push(id),
            (false, false) => out.1.push(id),
        }
    }
    Ok((out, state.to_string(), more))
}

async fn changes(ctx: &mut Ctx, p: &Principal, sight: &Sight, args: &Value) -> Result<Value, MethodError> {
    let since = args.get("sinceState").and_then(Value::as_str).ok_or_else(|| MethodError::invalid("sinceState is required"))?;
    let max = match args.get("maxChanges") {
        None | Some(Value::Null) => 5000,
        Some(m) => m.as_i64().filter(|m| *m > 0).ok_or_else(|| MethodError::invalid("maxChanges must be more than 0"))?.min(50_000),
    };
    let ((created, updated, destroyed), state, more) = changed(ctx, p, sight, since, max).await?;
    let ids = |v: Vec<i64>| v.into_iter().map(fid).collect::<Vec<_>>();
    Ok(json!({"accountId": account_id(&ctx.account), "oldState": since, "newState": state, "hasMoreChanges": more,
        "created": ids(created), "updated": ids(updated), "destroyed": ids(destroyed)}))
}

// ---- query

/// A filter, checked, with what it asks for looked up.
enum Filter {
    And(Vec<Filter>),
    Or(Vec<Filter>),
    Not(Vec<Filter>),
    TopLevel(bool),
    Parent(String),
    /// Beneath a node (its path; None: there's none).
    Below(Option<String>),
    Above(Option<String>),
    Type(String),
    Role(String),
    AnyRole(bool),
    Blob(String),
    Executable(bool),
    Before(Time, i64),
    After(Time, i64),
    MinSize(i64),
    MaxSize(i64),
    Name(String),
    NameLike(Vec<char>),
    Media(String),
    MediaLike(Vec<char>),
    /// In the content (an index into the words looked for).
    Body(usize),
    Text(usize, String),
}

#[derive(Clone, Copy)]
enum Time {
    Created,
    Modified,
    Accessed,
}

/// `*` any characters, `?` one; without case (§3.6.1). One star is gone
/// back to at a time, so it takes at most pattern times text steps.
fn like(pattern: &[char], text: &str) -> bool {
    let text: Vec<char> = plan::fold(text).chars().collect();
    let (mut p, mut t) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while t < text.len() {
        if pattern.get(p) == Some(&'*') {
            star = Some((p, t));
            p += 1;
        } else if pattern.get(p).is_some_and(|c| *c == '?' || *c == text[t]) {
            p += 1;
            t += 1;
        } else if let Some((sp, st)) = star {
            star = Some((sp, st + 1));
            p = sp + 1;
            t = st + 1;
        } else {
            return false;
        }
    }
    pattern[p..].iter().all(|c| *c == '*')
}

struct Compiled {
    filter: Filter,
    /// What `body` and `text` look for, lowercase.
    words: Vec<String>,
    /// Nodes match by where others are, so a move changes results of
    /// nodes that didn't change themselves.
    by_place: bool,
}

fn compile(ctx: &Ctx, at: &HashMap<String, &Node>, f: &Value, c: &mut Compiled) -> Result<Filter, MethodError> {
    let Some(o) = f.as_object() else { return Err(MethodError::invalid("A filter is an object")) };
    if let Some(op) = o.get("operator") {
        let conds = o.get("conditions").and_then(Value::as_array).ok_or_else(|| MethodError::invalid("conditions must be an array"))?;
        let all = conds.iter().map(|x| compile(ctx, at, x, c)).collect::<Result<Vec<_>, _>>()?;
        return match op.as_str() {
            Some("AND") => Ok(Filter::And(all)),
            Some("OR") => Ok(Filter::Or(all)),
            Some("NOT") => Ok(Filter::Not(all)),
            _ => Err(MethodError("unsupportedFilter", "Unknown operator".into())),
        };
    }
    let mut all = vec![];
    for (k, v) in o {
        let wrong = |what: &str| MethodError::invalid(format!("{k} must be {what}"));
        let text = || v.as_str().map(String::from).ok_or_else(|| wrong("a String"));
        let yes = || v.as_bool().ok_or_else(|| wrong("a Boolean"));
        let time = || v.as_str().and_then(parse_ms).ok_or_else(|| wrong("a UTCDate"));
        let size = || v.as_u64().and_then(|n| i64::try_from(n).ok()).ok_or_else(|| wrong("an UnsignedInt"));
        let node = || text().map(|t| at.get(&ctx.id(&t)).map(|n| n.path.clone()));
        all.push(match k.as_str() {
            "isTopLevel" => Filter::TopLevel(yes()?),
            "parentId" => Filter::Parent(node()?.unwrap_or_default()),
            "ancestorId" => {
                c.by_place = true;
                Filter::Below(node()?)
            }
            "descendantId" => {
                c.by_place = true;
                Filter::Above(node()?)
            }
            "nodeType" => Filter::Type(text()?),
            "role" => Filter::Role(text()?),
            "hasAnyRole" => Filter::AnyRole(yes()?),
            "blobId" => Filter::Blob(ctx.id(&text()?)),
            "isExecutable" => Filter::Executable(yes()?),
            "createdBefore" => Filter::Before(Time::Created, time()?),
            "createdAfter" => Filter::After(Time::Created, time()?),
            "modifiedBefore" => Filter::Before(Time::Modified, time()?),
            "modifiedAfter" => Filter::After(Time::Modified, time()?),
            "accessedBefore" => Filter::Before(Time::Accessed, time()?),
            "accessedAfter" => Filter::After(Time::Accessed, time()?),
            "minSize" => Filter::MinSize(size()?),
            "maxSize" => Filter::MaxSize(size()?),
            "name" => Filter::Name(text()?),
            "nameMatch" => Filter::NameLike(plan::fold(&text()?).chars().collect()),
            "mediaType" => Filter::Media(text()?),
            "mediaTypeMatch" => Filter::MediaLike(plan::fold(&text()?).chars().collect()),
            "body" | "text" => {
                let t = text()?.to_lowercase();
                c.words.push(t.clone());
                if k == "body" {
                    Filter::Body(c.words.len() - 1)
                } else {
                    Filter::Text(c.words.len() - 1, t)
                }
            }
            _ => return Err(MethodError("unsupportedFilter", format!("Unsupported filter {}", k.chars().take(64).collect::<String>()))),
        });
    }
    Ok(Filter::And(all))
}

fn time_of(n: &Node, t: Time) -> i64 {
    let k = kept(n);
    match t {
        Time::Created => k.created,
        Time::Modified => k.modified,
        Time::Accessed => k.accessed,
    }
}

/// `found`: per word looked for, the nodes whose content has it. `unread`:
/// the nodes in sight only as the way to a shared one, which no condition
/// on what's null for them matches (§3.6.1).
fn matches(n: &Node, f: &Filter, found: &[HashSet<i64>], unread: &HashSet<i64>) -> bool {
    let t = Type::of(n);
    let file = t == Type::File;
    match f {
        Filter::Role(_) | Filter::AnyRole(_) | Filter::Before(..) | Filter::After(..) if unread.contains(&n.id) => false,
        Filter::And(v) => v.iter().all(|f| matches(n, f, found, unread)),
        Filter::Or(v) => v.iter().any(|f| matches(n, f, found, unread)),
        Filter::Not(v) => !v.iter().any(|f| matches(n, f, found, unread)),
        Filter::TopLevel(b) => (n.parent == "files") == *b,
        Filter::Parent(p) => n.parent == *p,
        Filter::Below(p) => p.as_ref().is_some_and(|p| n.path.strip_prefix(p.as_str()).is_some_and(|r| r.starts_with('/'))),
        Filter::Above(p) => p.as_ref().is_some_and(|p| p.strip_prefix(n.path.as_str()).is_some_and(|r| r.starts_with('/'))),
        Filter::Type(want) => want == t.name(),
        Filter::Role(r) => kept(n).role.as_ref() == Some(r),
        Filter::AnyRole(b) => n.collection && kept(n).role.is_some() == *b,
        Filter::Blob(b) => file && blob_id(n) == *b,
        Filter::Executable(b) => file && kept(n).executable == *b,
        Filter::Before(t, x) => time_of(n, *t) < *x,
        Filter::After(t, x) => time_of(n, *t) >= *x,
        Filter::MinSize(s) => file && n.size >= *s,
        Filter::MaxSize(s) => file && n.size < *s,
        Filter::Name(s) => n.name() == s,
        Filter::NameLike(p) => like(p, n.name()),
        Filter::Media(t) => file && media_type(n) == t,
        Filter::MediaLike(p) => file && like(p, media_type(n)),
        Filter::Body(i) => found[*i].contains(&n.id),
        Filter::Text(i, t) => found[*i].contains(&n.id) || n.name().to_lowercase().contains(t) || (file && media_type(n).to_lowercase().contains(t)),
    }
}

/// The nodes whose content has each of `words`: plain text files, up to a
/// size. Refused rather than left half done where there's too much to read.
async fn search_content(ctx: &Ctx, nodes: &[Node], words: &[String]) -> Result<Vec<HashSet<i64>>, MethodError> {
    let mut found = vec![HashSet::new(); words.len()];
    if words.is_empty() {
        return Ok(found);
    }
    let readable = |n: &&Node| {
        let t = media_type(n);
        Type::of(n) == Type::File && n.size <= SEARCHED_FILE && (t.starts_with("text/") || matches!(t, "application/json" | "application/xml") || t.ends_with("+json") || t.ends_with("+xml"))
    };
    let files: Vec<&Node> = nodes.iter().filter(readable).collect();
    if files.len() > SEARCHED_FILES || files.iter().map(|n| n.size).sum::<i64>() > SEARCHED_BYTES {
        return Err(MethodError("unsupportedFilter", "There's too much text here to search in files.".into()));
    }
    for n in files {
        let text = String::from_utf8_lossy(&crate::dav::read_blob(&ctx.state, n).await?).to_lowercase();
        for (w, hits) in words.iter().zip(&mut found) {
            if text.contains(w.as_str()) {
                hits.insert(n.id);
            }
        }
    }
    Ok(found)
}

struct Comparator {
    by: String,
    ascending: bool,
    /// Names compared by every character's case (`i;unicode-casemap`).
    unicode: bool,
}

fn comparators(args: &Value) -> Result<Vec<Comparator>, MethodError> {
    let list = match args.get("sort") {
        None | Some(Value::Null) => return Ok(vec![]),
        Some(Value::Array(a)) => a,
        _ => return Err(MethodError::invalid("sort must be an array or null")),
    };
    if list.len() > SORTS.len() {
        return Err(MethodError("unsupportedSort", "Too many sort comparators.".into()));
    }
    list.iter()
        .map(|c| {
            let by = c["property"].as_str().ok_or_else(|| MethodError::invalid("A comparator needs a property"))?;
            if !SORTS.contains(&by) {
                return Err(MethodError("unsupportedSort", format!("Can't sort by {}", by.chars().take(64).collect::<String>())));
            }
            let unicode = match c.get("collation").and_then(Value::as_str) {
                None | Some("i;ascii-casemap") => false,
                Some("i;unicode-casemap") => true,
                Some(_) => return Err(MethodError("unsupportedSort", "Unknown collation.".into())),
            };
            Ok(Comparator { by: by.into(), ascending: c.get("isAscending").and_then(Value::as_bool).unwrap_or(true), unicode })
        })
        .collect()
}

fn collate(name: &str, unicode: bool) -> String {
    if unicode {
        plan::fold(name)
    } else {
        name.to_ascii_lowercase()
    }
}

/// Where each node comes in the tree read from the top: a directory, then
/// what's in it, by name.
fn tree_ranks(nodes: &[Node], c: &Comparator) -> HashMap<i64, usize> {
    let mut inside: HashMap<&str, Vec<(String, &Node)>> = HashMap::new();
    for n in nodes {
        inside.entry(n.parent.as_str()).or_default().push((collate(n.name(), c.unicode), n));
    }
    for v in inside.values_mut() {
        v.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.name().cmp(b.1.name())));
        // Taken from the end below.
        if c.ascending {
            v.reverse();
        }
    }
    let mut ranks = HashMap::new();
    let mut todo: Vec<&Node> = inside.remove("files").into_iter().flatten().map(|x| x.1).collect();
    while let Some(n) = todo.pop() {
        ranks.insert(n.id, ranks.len());
        todo.extend(inside.remove(n.path.as_str()).into_iter().flatten().map(|x| x.1));
    }
    ranks
}

/// What a node is sorted by: nothing where its type doesn't have the property, which comes first.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Key {
    Text(String),
    Number(i64),
}

fn sort_nodes(nodes: &mut Vec<Node>, all: &[Node], unread: &HashSet<i64>, sort: &[Comparator]) {
    let ranks: Vec<HashMap<i64, usize>> = sort.iter().map(|c| if c.by == "tree" { tree_ranks(all, c) } else { HashMap::new() }).collect();
    let key = |n: &Node, c: &Comparator, ranks: &HashMap<i64, usize>| -> Option<Key> {
        Some(match c.by.as_str() {
            "id" => Key::Text(fid(n.id)),
            "name" => Key::Text(collate(n.name(), c.unicode)),
            "tree" => Key::Number(ranks.get(&n.id).map_or(i64::MAX, |r| *r as i64)),
            "nodeType" => Key::Number(match Type::of(n) {
                Type::Directory => 0,
                Type::SymLink => 1,
                Type::File => 2,
            }),
            // Null for these (§3.6.2).
            _ if unread.contains(&n.id) => return None,
            "mediaType" if Type::of(n) == Type::File => Key::Text(media_type(n).to_ascii_lowercase()),
            "size" if Type::of(n) == Type::File => Key::Number(n.size),
            "created" => Key::Number(time_of(n, Time::Created)),
            "modified" => Key::Number(time_of(n, Time::Modified)),
            "accessed" => Key::Number(time_of(n, Time::Accessed)),
            "changed" => Key::Number(n.updated_at),
            _ => return None,
        })
    };
    let mut keyed: Vec<(Vec<Option<Key>>, Node)> = nodes.drain(..).map(|n| (sort.iter().zip(&ranks).map(|(c, r)| key(&n, c, r)).collect(), n)).collect();
    keyed.sort_by(|a, b| {
        for (i, c) in sort.iter().enumerate() {
            let o = a.0[i].cmp(&b.0[i]);
            // The ranks already run the way asked for.
            let o = if c.ascending || c.by == "tree" { o } else { o.reverse() };
            if o != Ordering::Equal {
                return o;
            }
        }
        a.1.id.cmp(&b.1.id)
    });
    nodes.extend(keyed.into_iter().map(|k| k.1));
}

/// The ids matching a query in order, and whether its changes can be told
/// from the change log alone.
async fn run_query(ctx: &Ctx, p: &Principal, sight: &Sight, args: &Value) -> Result<(Vec<String>, bool), MethodError> {
    let sort = comparators(args)?;
    let depth = match args.get("depth") {
        None | Some(Value::Null) => None,
        Some(d) => Some(d.as_u64().ok_or_else(|| MethodError::invalid("depth must be an UnsignedInt or null"))?),
    };
    let nodes = all_nodes(ctx, p, sight).await?;
    let unread: HashSet<i64> = nodes.iter().filter(|n| !sight.reads(&n.path)).map(|n| n.id).collect();
    let mut c = Compiled { filter: Filter::And(vec![]), words: vec![], by_place: depth.is_some() || sort.iter().any(|s| s.by == "tree") };
    if let Some(f) = args.get("filter").filter(|f| !f.is_null()) {
        let at: HashMap<String, &Node> = nodes.iter().map(|n| (fid(n.id), n)).collect();
        c.filter = compile(ctx, &at, f, &mut c)?;
    }
    let found = search_content(ctx, &nodes, &c.words).await?;
    // Top-level nodes (`files/a`) are at depth 0.
    let mut hits: Vec<Node> = nodes.iter().filter(|n| depth.is_none_or(|d| n.path.matches('/').count() as u64 <= d.saturating_add(1)) && matches(n, &c.filter, &found, &unread)).cloned().collect();
    sort_nodes(&mut hits, &nodes, &unread, &sort);
    Ok((hits.iter().map(|n| fid(n.id)).collect(), !c.by_place))
}

async fn query(ctx: &mut Ctx, p: &Principal, sight: &Sight, args: &Value) -> Result<Value, MethodError> {
    let int = |k: &str| match args.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v.as_i64().map(Some).ok_or_else(|| MethodError::invalid(format!("{k} must be an Int"))),
    };
    let (position, offset, limit) = (int("position")?.unwrap_or(0), int("anchorOffset")?.unwrap_or(0), int("limit")?);
    if limit.is_some_and(|l| l < 0) {
        return Err(MethodError::invalid("limit must not be negative"));
    }
    // Read first: what changes meanwhile is in the changes since it.
    let state = state_str(ctx).await?;
    let (ids, followed) = run_query(ctx, p, sight, args).await?;
    let start = match args.get("anchor").and_then(Value::as_str) {
        Some(a) => {
            let a = ctx.id(a);
            let i = ids.iter().position(|x| *x == a).ok_or_else(|| MethodError("anchorNotFound", "The anchor isn't in the results.".into()))?;
            (i as i64).saturating_add(offset).max(0)
        }
        None if position < 0 => (ids.len() as i64).saturating_add(position).max(0),
        None => position,
    };
    let most = limit.map_or(MAX_RESULTS, |l| (l as usize).min(MAX_RESULTS));
    let page: Vec<&String> = ids.iter().skip(start as usize).take(most).collect();
    let mut out = json!({"accountId": account_id(&ctx.account), "queryState": state, "canCalculateChanges": followed, "position": start, "ids": page});
    if limit != Some(most as i64) {
        out["limit"] = json!(most);
    }
    if args.get("calculateTotal").and_then(Value::as_bool).unwrap_or(false) {
        out["total"] = json!(ids.len());
    }
    Ok(out)
}

/// As the server's other /queryChanges: whatever changed is removed and,
/// where it still matches, added where it is now (RFC 8620 5.6).
async fn query_changes(ctx: &mut Ctx, p: &Principal, sight: &Sight, args: &Value) -> Result<Value, MethodError> {
    let since = args.get("sinceQueryState").and_then(Value::as_str).ok_or_else(|| MethodError::invalid("sinceQueryState is required"))?;
    let state = state_str(ctx).await?;
    let ((created, updated, destroyed), _, more) = changed(ctx, p, sight, since, 50_000).await?;
    let (ids, followed) = run_query(ctx, p, sight, args).await?;
    if more || !followed {
        return Err(MethodError("cannotCalculateChanges", "Run the query again.".into()));
    }
    let touched: HashSet<String> = created.into_iter().chain(updated).chain(destroyed).map(fid).collect();
    let cutoff = args.get("upToId").and_then(Value::as_str).map(|s| ctx.id(s)).and_then(|u| ids.iter().position(|i| *i == u)).unwrap_or(usize::MAX);
    let added: Vec<Value> = ids.iter().enumerate().filter(|(i, id)| *i <= cutoff && touched.contains(*id)).map(|(i, id)| json!({"id": id, "index": i})).collect();
    if args.get("maxChanges").and_then(Value::as_u64).is_some_and(|m| (touched.len() + added.len()) as u64 > m) {
        return Err(MethodError("tooManyChanges", "More changes than maxChanges.".into()));
    }
    let mut out = json!({"accountId": account_id(&ctx.account), "oldQueryState": since, "newQueryState": state, "removed": touched, "added": added});
    if args.get("calculateTotal").and_then(Value::as_bool).unwrap_or(false) {
        out["total"] = json!(ids.len());
    }
    Ok(out)
}

// ---- set and copy

/// The properties a client gives, checked. None: not given.
#[derive(Default)]
struct Want {
    parent: Option<Parent>,
    name: Option<String>,
    blob: Option<String>,
    size: Option<i64>,
    media: Option<String>,
    created: Option<i64>,
    modified: Option<i64>,
    accessed: Option<i64>,
    executable: Option<bool>,
    subscribed: Option<bool>,
    role: Option<Option<String>>,
    target: Option<Vec<String>>,
    /// Who a directory is shared with, where that changes.
    share: Option<sharing::Grantees>,
    /// The node this one is a copy of.
    copy_of: Option<i64>,
}

impl Want {
    /// Something everyone sees, but for the name and parent.
    fn writes(&self) -> bool {
        self.target.is_some() || self.share.is_some() || self.blob.is_some() || self.media.is_some() || self.created.is_some() || self.modified.is_some() || self.accessed.is_some() || self.executable.is_some() || self.role.is_some()
    }
}

fn invalid(property: &str, why: impl Into<String>) -> Value {
    let mut e = set_error("invalidProperties", why);
    e["properties"] = json!([property]);
    e
}

fn no_blob(id: &str) -> Value {
    let mut e = set_error("blobNotFound", "There's no such blob");
    e["notFound"] = json!([id]);
    e
}

/// Why a name can't be given (§3.1.1), if it can't.
fn name_refused(name: &str) -> Option<&'static str> {
    use unicode_normalization::is_nfc;
    if name.is_empty() {
        return Some("A name is needed");
    }
    if name.len() > plan::MAX_NAME {
        return Some("The name is too long");
    }
    // `;add-member` is an address WebDAV gives every folder (RFC 5995).
    if name == "." || name == ".." || name == ";add-member" {
        return Some("The name can't be used");
    }
    if name.chars().any(|c| c.is_control() || FORBIDDEN_CHARS.contains(c)) {
        return Some("The name has a character it can't have");
    }
    if !is_nfc(name) {
        return Some("The name isn't in Unicode Normalization Form C");
    }
    None
}

/// Sizes of the blobs a request names, each read once.
type Sizes = HashMap<String, Option<i64>>;

async fn blob_size(ctx: &Ctx, blob: &str, sizes: &mut Sizes) -> Result<Option<i64>, MethodError> {
    if let Some(s) = sizes.get(blob) {
        return Ok(*s);
    }
    let size = if let Some(id) = num_id(blob, 'u') {
        // In a shared account, uploads are still the sign-in's own.
        ctx.state.db.upload(ctx.view.as_ref().map_or(ctx.account.id, |v| v.me), ctx.reach, id).await?.map(|u| u.1)
    } else if blob.starts_with('F') {
        blob_node(&ctx.state, &ctx.account, ctx.view.as_ref().map(|v| &v.files), blob).await?.map(|n| n.size)
    } else {
        readable_blob(ctx, blob).await?.map(|b| b.len() as i64)
    };
    sizes.insert(blob.to_string(), size);
    Ok(size)
}

/// A request being answered: what's in it refers to by creation id.
struct Request<'a> {
    /// The operation each creation id stands for.
    made: HashMap<&'a str, usize>,
    /// Milliseconds: what null means for a time.
    now: i64,
    sizes: Sizes,
}

impl Request<'_> {
    fn parent(&self, ctx: &Ctx, v: &Value) -> Result<Parent, Value> {
        let missing = || invalid("parentId", "There's no such directory");
        match v {
            Value::Null => Ok(Parent::Top),
            Value::String(s) => match s.strip_prefix('#').and_then(|c| self.made.get(c)) {
                Some(op) => Ok(Parent::Made(*op)),
                None => num_id(&ctx.id(s), 'f').filter(|n| *n > 0).map(Parent::Node).ok_or_else(missing),
            },
            _ => Err(invalid("parentId", "parentId must be an Id or null")),
        }
    }

    /// Check what's given for a node of type `t`. `current`: the node as it
    /// is, where the client may repeat what it can't set.
    async fn want(&mut self, ctx: &Ctx, o: &Map<String, Value>, t: Type, current: Option<&Map<String, Value>>) -> Result<Result<Want, Value>, MethodError> {
        let mut w = Want::default();
        let mut size = None;
        for (k, v) in o {
            // `share` checks these.
            if k.starts_with("shareWith/") && t == Type::Directory {
                continue;
            }
            if k.contains('/') {
                return Ok(Err(set_error("invalidPatch", "Nothing can be patched inside a property")));
            }
            if !known_property(k) {
                return Ok(Err(invalid(&k.chars().take(64).collect::<String>(), "There's no such property")));
            }
            // §3.1: another type's property is no property of this one.
            if !COMMON.contains(&k.as_str()) && !t.properties().contains(&k.as_str()) {
                if v.is_null() {
                    continue;
                }
                return Ok(Err(invalid(k, format!("A {} doesn't have this", t.name()))));
            }
            let time = || if v.is_null() { Ok(self.now) } else { v.as_str().and_then(parse_ms).ok_or_else(|| invalid(k, format!("{k} must be a UTCDate"))) };
            let yes = |default: bool| if v.is_null() { Ok(default) } else { v.as_bool().ok_or_else(|| invalid(k, format!("{k} must be a Boolean"))) };
            let done: Result<(), Value> = (|| {
                match k.as_str() {
                    "parentId" => w.parent = Some(self.parent(ctx, v)?),
                    "name" => {
                        let n = v.as_str().ok_or_else(|| invalid(k, "A name is needed"))?;
                        // Names made over WebDAV may break the rules; one that stays may stay.
                        if current.is_none_or(|c| c["name"] != *v) {
                            if let Some(why) = name_refused(n) {
                                return Err(invalid(k, why));
                            }
                        }
                        w.name = Some(n.to_string());
                    }
                    "blobId" => w.blob = Some(ctx.id(v.as_str().ok_or_else(|| invalid(k, "A File needs a blobId"))?)),
                    "size" => size = Some(v.clone()),
                    "mediaType" => {
                        let t = v.as_str().unwrap_or(if v.is_null() { DEFAULT_TYPE } else { "" });
                        if !valid_media_type(t) {
                            return Err(invalid(k, "That isn't a media type"));
                        }
                        w.media = Some(t.to_string());
                    }
                    "created" => w.created = Some(time()?),
                    "modified" => w.modified = Some(time()?),
                    "accessed" => w.accessed = Some(time()?),
                    "executable" => w.executable = Some(yes(false)?),
                    "isSubscribed" => w.subscribed = Some(yes(true)?),
                    "role" => {
                        w.role = Some(match v {
                            Value::Null => None,
                            Value::String(r) if ROLES.contains(&r.as_str()) => Some(r.clone()),
                            Value::String(r) if r == "root" || r == "home" => return Err(set_error("forbidden", "The top level is the only root here")),
                            _ => return Err(invalid(k, "There's no such role")),
                        })
                    }
                    "shareWith" => {}
                    "target" => {
                        let target: Option<Vec<String>> = v.as_array().and_then(|t| t.iter().map(|e| e.as_str().map(String::from)).collect());
                        let target = target.ok_or_else(|| invalid(k, "target must be a String[]"))?;
                        if let Some(why) = symlink::refused(&target) {
                            return Err(invalid(k, why));
                        }
                        // What it takes up: its path, as WebDAV shows it.
                        w.size = Some(symlink::content(&target).len() as i64);
                        w.target = Some(target);
                    }
                    // The server's own: only as they are.
                    _ => {
                        if current.is_none_or(|c| c.get(k) != Some(v)) && !(k == "@type" && current.is_none()) {
                            return Err(invalid(k, format!("{k} is set by the server")));
                        }
                    }
                }
                Ok(())
            })();
            if let Err(e) = done {
                return Ok(Err(e));
            }
        }
        if let Some(b) = &w.blob {
            match blob_size(ctx, b, &mut self.sizes).await? {
                Some(s) if s as u64 > ctx.state.settings().dav.max_resource_bytes => return Ok(Err(set_error("tooLarge", "The file is larger than the server takes"))),
                Some(s) => w.size = Some(s),
                None => return Ok(Err(no_blob(b))),
            }
        }
        let is = w.size.map(Value::from).or_else(|| current.and_then(|c| c.get("size").cloned())).unwrap_or(Value::Null);
        if size.is_some_and(|s| !s.is_null() && s != is) {
            return Ok(Err(invalid("size", "That isn't the blob's size")));
        }
        Ok(Ok(w))
    }
}

/// Take the `shareWith` part of what's given for directory `node` (None: a
/// new one) into `w`: Some(SetError) when it can't be done.
async fn share(ctx: &Ctx, p: &Principal, sight: &Sight, node: Option<i64>, o: &Map<String, Value>, w: &mut Want) -> Result<Option<Value>, MethodError> {
    let patch: Map<String, Value> = o.iter().filter(|(k, _)| *k == "shareWith" || k.starts_with("shareWith/")).map(|(k, v)| (k.clone(), v.clone())).collect();
    let nobody = patch.iter().all(|(k, v)| k == "shareWith" && (v.is_null() || v.as_object().is_some_and(Map::is_empty)));
    if patch.is_empty() || (nobody && (node.is_none() || !sight.may_share)) {
        return Ok(None);
    }
    if !sight.is_owner() {
        return Ok(Some(set_error("forbidden", "Only the owner shares a directory")));
    }
    if !file_share::on(&ctx.state) {
        return Ok(Some(set_error("forbidden", "Files aren't shared with other people here")));
    }
    if !sight.may_share {
        return Ok(Some(set_error("forbidden", "This app wasn't given permission to share files")));
    }
    let node = match node {
        Some(id) => ctx.state.db.dav_node_by_id(p.id, id).await?,
        None => None,
    };
    match sharing::changes(ctx, p, node.as_ref(), &patch).await? {
        Ok(g) if g.is_empty() => {}
        Ok(g) => w.share = Some(g),
        Err(e) => return Ok(Some(e)),
    }
    Ok(None)
}

/// `onExists`, `onDestroyRemoveChildren` and `compareCaseInsensitively`.
fn arguments(args: &Value) -> Result<(OnExists, bool, bool), MethodError> {
    let yes = |k: &str| match args.get(k) {
        None | Some(Value::Null) => Ok(false),
        Some(v) => v.as_bool().ok_or_else(|| MethodError::invalid(format!("{k} must be a Boolean"))),
    };
    let on_exists = match args.get("onExists") {
        None | Some(Value::Null) => OnExists::Refuse,
        Some(v) if v == "replace" => OnExists::Replace,
        Some(v) if v == "rename" => OnExists::Rename,
        _ => return Err(MethodError::invalid("onExists must be null, \"replace\" or \"rename\"")),
    };
    Ok((on_exists, yes("onDestroyRemoveChildren")?, yes("compareCaseInsensitively")?))
}

/// The state is `expected`, as far as files go: the account's state moves
/// with its mail too.
async fn in_state(ctx: &Ctx, p: &Principal, sight: &Sight, expected: Option<&Value>) -> Result<(), MethodError> {
    let Some(s) = expected.filter(|s| !s.is_null()) else { return Ok(()) };
    let mismatch = || MethodError("stateMismatch", "The files have changed.".into());
    // Of a sharee's, the first may be out of its sight.
    let max = if sight.is_owner() { 1 } else { 50_000 };
    let ((c, u, d), _, more) = changed(ctx, p, sight, s.as_str().ok_or_else(|| MethodError::invalid("A state is a String"))?, max).await.map_err(|_| mismatch())?;
    if c.is_empty() && u.is_empty() && d.is_empty() && !more {
        return Ok(());
    }
    Err(mismatch())
}

/// Carries out a plan, step by step.
struct Doing<'a> {
    ctx: &'a Ctx,
    p: &'a Principal,
    sight: &'a Sight,
    /// Whose files are copied, where it isn't `p`.
    source: Option<&'a Principal>,
    ops: &'a [Op],
    wants: &'a [Want],
    /// The tree as it is after the steps done.
    tree: Tree,
    /// Database ids of the nodes made here, by plan id.
    made: HashMap<i64, i64>,
    failed: HashMap<usize, Value>,
    destroyed: Vec<i64>,
    /// Nodes moved aside and not placed yet, with the path they had.
    aside: HashMap<i64, String>,
}

fn moved_on() -> Value {
    set_error("forbidden", "It was changed meanwhile. Try again.")
}

impl Doing<'_> {
    fn real(&self, id: i64) -> Option<i64> {
        if id < 0 {
            self.made.get(&id).copied()
        } else {
            Some(id)
        }
    }

    /// The node a step is about, if it's still where the plan has it.
    async fn node(&self, id: i64) -> Result<Option<Node>, MethodError> {
        let (Some(real), Some(path)) = (self.real(id), self.tree.path(id)) else { return Ok(None) };
        Ok(self.ctx.state.db.dav_node_by_id(self.p.id, real).await?.filter(|n| n.path == path))
    }

    /// Where a step puts something: free, in a directory that's there.
    async fn spot(&self, parent: i64, name: &str) -> Result<Result<String, Value>, MethodError> {
        let db = &self.ctx.state.db;
        let Some(dir) = self.tree.path(parent) else { return Ok(Err(moved_on())) };
        if db.dav_node(self.p.id, &dir).await?.is_none_or(|n| !n.collection) {
            return Ok(Err(moved_on()));
        }
        let path = format!("{dir}/{name}");
        if let Some(n) = db.dav_node(self.p.id, &path).await? {
            let mut e = set_error("alreadyExists", "There's already something with this name");
            e["existingId"] = json!(fid(n.id));
            return Ok(Err(e));
        }
        Ok(Ok(path))
    }

    async fn run(&mut self, plan: &Plan) -> Result<(), MethodError> {
        for step in &plan.steps {
            let op = match step {
                Step::Create { op, .. } | Step::Update { op, .. } | Step::Aside { op, .. } | Step::Remove { op, .. } => *op,
            };
            if self.failed.contains_key(&op) {
                continue;
            }
            let done = match step {
                Step::Create { op, parent, name } => self.create(*op, *parent, name).await?,
                Step::Update { op, id, parent, name } => self.update(*op, *id, *parent, name).await?,
                Step::Aside { id, name, .. } => self.set_aside(*id, name).await?,
                Step::Remove { gone, .. } => self.remove(gone).await?,
            };
            match done {
                Ok(()) => plan::apply(&mut self.tree, self.ops, step),
                Err(e) => {
                    self.failed.insert(op, e);
                }
            }
        }
        self.put_back().await
    }

    /// Nodes moved aside whose change then failed (someone else changed the
    /// files meanwhile) go back, if their place is still free.
    async fn put_back(&mut self) -> Result<(), MethodError> {
        let st = &self.ctx.state;
        for (id, was) in self.aside.drain() {
            let Some(n) = st.db.dav_node_by_id(self.p.id, id).await? else { continue };
            let dir = was.rsplit_once('/').map_or("files", |x| x.0);
            let back = st.db.dav_node(self.p.id, dir).await?.is_some_and(|d| d.collection) && st.db.dav_node(self.p.id, &was).await?.is_none();
            if back {
                rebind(st, self.p, &n, &was).await?;
            }
            crate::dav::note_change(st, self.p.id, if back { &was } else { &n.path }, false, false).await;
        }
        Ok(())
    }

    async fn remove(&mut self, gone: &[i64]) -> Result<Result<(), Value>, MethodError> {
        let Some(n) = self.node(gone[0]).await? else { return Ok(Err(moved_on())) };
        store::delete(&self.ctx.state, self.p, &n.path).await?;
        let ids: Vec<i64> = gone.iter().filter_map(|g| self.real(*g)).collect();
        self.destroyed.extend(ids);
        Ok(Ok(()))
    }

    async fn set_aside(&mut self, id: i64, name: &str) -> Result<Result<(), Value>, MethodError> {
        let Some(n) = self.node(id).await? else { return Ok(Err(moved_on())) };
        rebind(&self.ctx.state, self.p, &n, &format!("files/{name}")).await?;
        crate::dav::note_change(&self.ctx.state, self.p.id, &n.path, true, false).await;
        self.aside.insert(id, n.path);
        Ok(Ok(()))
    }

    async fn content(&self, w: &Want) -> Result<Result<Vec<u8>, Value>, MethodError> {
        let blob = w.blob.as_deref().unwrap_or("");
        Ok(readable_blob(self.ctx, blob).await?.ok_or_else(|| no_blob(blob)))
    }

    async fn write(&self, path: &str, media: &str, content: &[u8], props: &Map<String, Value>) -> Result<Result<Node, Value>, MethodError> {
        Ok(store::put_file(&self.ctx.state, self.p, path, media, content, props).await?.map_err(|e| match e.as_str() {
            store::TOO_LARGE => set_error("tooLarge", "The file is larger than the server takes"),
            _ => set_error("overQuota", "Not enough storage"),
        }))
    }

    async fn create(&mut self, op: usize, parent: i64, name: &str) -> Result<Result<(), Value>, MethodError> {
        let Op::Create { dir, .. } = &self.ops[op] else { return Ok(Err(moved_on())) };
        let path = match self.spot(parent, name).await? {
            Ok(p) => p,
            Err(e) => return Ok(Err(e)),
        };
        let w = &self.wants[op];
        let now = crate::util::now() * 1000;
        let k = Kept {
            created: w.created.unwrap_or(now),
            modified: w.modified.unwrap_or(now),
            accessed: w.accessed.unwrap_or(now),
            executable: w.executable.unwrap_or(false),
            role: w.role.clone().flatten(),
            target: w.target.clone(),
        };
        let made = if let Some(from) = w.copy_of {
            match self.copy(from, &path, w).await? {
                Ok(n) => n,
                Err(e) => return Ok(Err(e)),
            }
        } else if let Some(t) = &w.target {
            match self.link(&path, t, &k, &Map::new()).await? {
                Ok(n) => n,
                Err(e) => return Ok(Err(e)),
            }
        } else if *dir {
            store::make_collection(&self.ctx.state, self.p, &path, "", &keep(&Map::new(), &k, "")).await?;
            self.ctx.state.db.dav_node(self.p.id, &path).await?.ok_or_else(|| anyhow::anyhow!("directory vanished"))?
        } else {
            let content = match self.content(w).await? {
                Ok(c) => c,
                Err(e) => return Ok(Err(e)),
            };
            match self.write(&path, w.media.as_deref().unwrap_or(DEFAULT_TYPE), &content, &keep(&Map::new(), &k, &crate::dav::etag_of(&content))).await? {
                Ok(n) => n,
                Err(e) => return Ok(Err(e)),
            }
        };
        if w.subscribed == Some(false) {
            self.subscribe(&made, false).await?;
        }
        if let Some(g) = &w.share {
            sharing::apply(self.ctx, self.p, &made, g).await?;
        }
        self.made.insert(made_id(op), made.id);
        Ok(Ok(()))
    }

    /// Store link `path` to `target`, with the properties `props` and `k`.
    async fn link(&self, path: &str, target: &[String], k: &Kept, props: &Map<String, Value>) -> Result<Result<Node, Value>, MethodError> {
        let props = keep(props, k, &crate::dav::etag_of(symlink::content(target).as_bytes()));
        Ok(symlink::put(&self.ctx.state, self.p, path, target, &props).await?.map_err(|_| set_error("overQuota", "Not enough storage")))
    }

    /// Copy node `from` and what's beneath it to `path` (§3.5): new nodes
    /// with the originals' times, without their roles. All or nothing.
    async fn copy(&self, from: i64, path: &str, w: &Want) -> Result<Result<Node, Value>, MethodError> {
        let st = &self.ctx.state;
        let owner = self.source.unwrap_or(self.p).id;
        let top = match self.source {
            None => self.node(from).await?,
            Some(s) => st.db.dav_node_by_id(s.id, from).await?,
        };
        let Some(top) = top else { return Ok(Err(moved_on())) };
        for n in st.db.dav_subtree(owner, &top.path).await? {
            let mut k = kept(&n);
            let mut media = media_type(&n).to_string();
            k.role = None;
            if n.id == top.id {
                k.created = w.created.unwrap_or(k.created);
                k.modified = w.modified.unwrap_or(k.modified);
                k.accessed = w.accessed.unwrap_or(k.accessed);
                k.executable = w.executable.unwrap_or(k.executable);
                k.role = w.role.clone().flatten();
                media = w.media.clone().unwrap_or(media);
                k.target = w.target.clone().or(k.target);
            }
            let to = format!("{path}{}", &n.path[top.path.len()..]);
            // WebDAV's own properties of the file go along.
            let props = keep(&n.props, &k, &n.etag);
            if n.collection {
                store::make_collection(st, self.p, &to, "", &props).await?;
                continue;
            }
            if n.is_symlink() {
                if let Err(e) = self.link(&to, &k.target.clone().unwrap_or_default(), &k, &n.props).await? {
                    store::delete(st, self.p, path).await?;
                    return Ok(Err(e));
                }
                continue;
            }
            let content = if n.id == top.id && w.blob.is_some() { self.content(w).await? } else { Ok(crate::dav::read_blob(st, &n).await?) };
            let written = match content {
                Ok(c) => self.write(&to, &media, &c, &keep(&n.props, &k, &crate::dav::etag_of(&c))).await?,
                Err(e) => Err(e),
            };
            if let Err(e) = written {
                store::delete(st, self.p, path).await?;
                return Ok(Err(e));
            }
        }
        Ok(Ok(st.db.dav_node(self.p.id, path).await?.ok_or_else(|| anyhow::anyhow!("copy vanished"))?))
    }

    async fn subscribe(&self, n: &Node, on: bool) -> Result<(), MethodError> {
        let mut mine = self.ctx.state.db.dav_user_props(self.sight.me).await?.remove(&n.id).unwrap_or_default();
        if on {
            mine.remove("subscribed");
        } else {
            mine.insert("subscribed".into(), json!(false));
        }
        self.ctx.state.db.dav_set_user_props(self.sight.me, n.id, &mine).await?;
        match &self.ctx.view {
            Some(v) => self.ctx.state.db.log_shared_change(v.me, self.ctx.account.id, "FileNode", n.id).await?,
            None => crate::dav::jmap_collection_updated(&self.ctx.state, self.p.id, n).await,
        }
        Ok(())
    }

    async fn update(&mut self, op: usize, id: i64, parent: i64, name: &str) -> Result<Result<(), Value>, MethodError> {
        let st = &self.ctx.state;
        let w = &self.wants[op];
        let Some(n) = self.node(id).await? else { return Ok(Err(moved_on())) };
        let to = match self.tree.path(parent) {
            Some(dir) => format!("{dir}/{name}"),
            None => return Ok(Err(moved_on())),
        };
        // Read before anything changes: a blob that went refuses it all.
        let content = match &w.blob {
            Some(_) => match self.content(w).await? {
                Ok(c) => Some(c),
                Err(e) => return Ok(Err(e)),
            },
            None => None,
        };
        let moves = to != n.path;
        if moves {
            if let Err(e) = self.spot(parent, name).await? {
                return Ok(Err(e));
            }
            rebind(st, self.p, &n, &to).await?;
            // Its old place was announced when it was moved aside.
            if self.aside.remove(&id).is_none() {
                crate::dav::note_change(st, self.p.id, &n.path, true, false).await;
            }
        }
        if moves || w.writes() {
            // As it was where not given, as `modified` follows WebDAV's
            // time of the last change until it's kept.
            let was = kept(&n);
            let k = Kept {
                created: w.created.unwrap_or(was.created),
                modified: w.modified.unwrap_or(was.modified),
                accessed: w.accessed.unwrap_or(was.accessed),
                executable: w.executable.unwrap_or(was.executable),
                role: w.role.clone().unwrap_or(was.role),
                target: w.target.clone().or(was.target),
            };
            if let Some(t) = &w.target {
                if let Err(e) = self.link(&to, t, &k, &n.props).await? {
                    if moves {
                        rebind(st, self.p, &Node { path: to, ..n.clone() }, &n.path).await?;
                        crate::dav::note_change(st, self.p.id, &n.path, false, false).await;
                    }
                    return Ok(Err(e));
                }
            } else if let Some(c) = content {
                let media = w.media.clone().unwrap_or_else(|| n.ctype.clone());
                if let Err(e) = self.write(&to, &media, &c, &keep(&n.props, &k, &crate::dav::etag_of(&c))).await? {
                    if moves {
                        rebind(st, self.p, &Node { path: to, ..n.clone() }, &n.path).await?;
                        crate::dav::note_change(st, self.p.id, &n.path, false, false).await;
                    }
                    return Ok(Err(e));
                }
            } else {
                let props = keep(&n.props, &k, &n.etag);
                match &w.media {
                    Some(m) => {
                        let same = NewNode { path: &to, collection: false, kind: &n.kind, blob: &n.blob, size: n.size, etag: &n.etag, ctype: m, props: &props, uid: &n.uid, comp: &n.comp, dtstart: n.dtstart, dtend: n.dtend };
                        st.db.dav_put(self.p.id, &same).await?;
                    }
                    None => st.db.dav_set_props(n.id, &props).await?,
                }
                crate::dav::record_change(st, self.p.id, &to, false).await;
            }
        }
        let n = Node { path: to, ..n };
        if let Some(on) = w.subscribed {
            self.subscribe(&n, on).await?;
        }
        if let Some(g) = &w.share {
            sharing::apply(self.ctx, self.p, &n, g).await?;
        }
        Ok(Ok(()))
    }
}

/// Move `n` with everything beneath it to `to`; those whose rights that
/// changes hear of it.
async fn rebind(st: &State, p: &Principal, n: &Node, to: &str) -> anyhow::Result<()> {
    let sharees = file_share::affected(st, p, &n.path, Some(to)).await?;
    st.db.dav_rebind(p.id, &n.path, to).await?;
    file_share::tell(st, p, &sharees).await;
    Ok(())
}

/// Plan and do `ops`: what was done, and why the rest wasn't.
async fn perform<'a>(ctx: &'a Ctx, (p, sight, source): (&'a Principal, &'a Sight, Option<&'a Principal>), ops: &'a [Op], wants: &'a [Want], tree: Tree, rules: &Rules) -> Result<(Doing<'a>, HashMap<usize, Value>), MethodError> {
    let made = plan::plan(&tree, ops, rules);
    let mut d = Doing { ctx, p, sight, source, ops, wants, tree, made: HashMap::new(), failed: HashMap::new(), destroyed: vec![], aside: HashMap::new() };
    d.run(&made).await?;
    let mut refused: HashMap<usize, Value> = made.refused.iter().map(|(i, r)| (*i, refusal_json(r, &d))).collect();
    refused.extend(d.failed.drain());
    Ok((d, refused))
}

fn refusal_json(r: &Refusal, d: &Doing) -> Value {
    let mut e = set_error(r.kind, r.why);
    if let Some(p) = r.property {
        e["properties"] = json!([p]);
    }
    if let Some(id) = r.existing.and_then(|id| d.real(id)) {
        e["existingId"] = json!(fid(id));
    }
    e
}

/// The node as FileNode/get shows it now.
async fn shown(ctx: &Ctx, p: &Principal, sight: &Sight, id: i64) -> Result<Map<String, Value>, MethodError> {
    let v = get_one(ctx, p, sight, id).await?;
    Ok(v.unwrap_or_default())
}

async fn get_one(ctx: &Ctx, p: &Principal, sight: &Sight, id: i64) -> Result<Option<Map<String, Value>>, MethodError> {
    let Some(n) = find(ctx, p, sight, &fid(id)).await? else { return Ok(None) };
    let parent = if n.parent == "files" { None } else { ctx.state.db.dav_node(p.id, &n.parent).await?.map(|x| x.id) };
    let hidden = n.collection && unsubscribed(ctx, sight).await?.contains(&n.id);
    let shares = if n.collection { sharing::share_with(ctx, p, sight, Some(n.id)).await? } else { HashMap::new() };
    Ok(Some(node_json(&n, parent, !hidden, sight, shares.get(&n.id))))
}

async fn rules_for(ctx: &Ctx, p: &Principal, on_exists: OnExists, remove_children: bool, any_case: bool) -> Result<(Tree, Rules), MethodError> {
    // The quota and use as they are now, not when the sign-in was read.
    let now = ctx.state.db.dav_principal_by_id(p.id).await?.unwrap_or_else(|| p.clone());
    let rows = ctx.state.db.file_tree_rows(p.id).await?;
    let locks = crate::dav::locks::all_locks(&ctx.state, p.id).await;
    Ok((Tree::new(rows, any_case, now.used_bytes), Rules { on_exists, remove_children, quota: now.quota_bytes, locks }))
}

async fn set(ctx: &mut Ctx, p: &Principal, sight: &Sight, args: &Value) -> Result<Value, MethodError> {
    let (on_exists, remove_children, any_case) = arguments(args)?;
    let none = Map::new();
    let part = |k: &str| match args.get(k) {
        None | Some(Value::Null) => Ok(&none),
        Some(v) => v.as_object().ok_or_else(|| MethodError::invalid(format!("{k} must be an object or null"))),
    };
    let (create, update) = (part("create")?, part("update")?);
    let destroy: Vec<String> = match args.get("destroy") {
        None | Some(Value::Null) => vec![],
        Some(Value::Array(a)) => a.iter().filter_map(|v| v.as_str().map(|s| ctx.id(s))).collect(),
        _ => return Err(MethodError::invalid("destroy must be an array or null")),
    };
    if create.len() + update.len() + destroy.len() > MAX_OBJECTS {
        return Err(MethodError("requestTooLarge", "Too many changes.".into()));
    }
    let _turn = turn(p).await;
    in_state(ctx, p, sight, args.get("ifInState")).await?;
    let old_state = state_str(ctx).await?;
    let (tree, rules) = rules_for(ctx, p, on_exists, remove_children, any_case).await?;

    let (mut not_created, mut not_updated, mut not_destroyed) = (Map::new(), Map::new(), Map::new());
    let mut req = Request { made: create.keys().enumerate().map(|(i, c)| (c.as_str(), i)).collect(), now: crate::util::now() * 1000, sizes: HashMap::new() };
    // Operation `i` is the i-th create, refused or not (`Request::made`).
    let (mut ops, mut wants): (Vec<Op>, Vec<Want>) = (vec![], vec![]);
    for (cid, o) in create {
        let checked = match o.as_object() {
            None => Err(set_error("invalidProperties", "A FileNode is an object")),
            Some(o) => match o.get("@type").and_then(Value::as_str).and_then(Type::named) {
                Some(t) => match req.want(ctx, o, t, None).await? {
                    Ok(w) if w.name.is_none() => Err(invalid("name", "A name is needed")),
                    Ok(w) if t == Type::File && w.blob.is_none() => Err(invalid("blobId", "A File needs a blobId")),
                    Ok(w) if t == Type::SymLink && w.target.is_none() => Err(invalid("target", "A SymLink needs a target")),
                    Ok(mut w) => match refused_to_sharee(sight, &tree, &w, Some(w.parent.unwrap_or(Parent::Top))) {
                        Some(e) => Err(e),
                        None => share(ctx, p, sight, None, o, &mut w).await?.map_or(Ok((t, w)), Err),
                    },
                    Err(e) => Err(e),
                },
                _ => Err(invalid("@type", "@type must be \"File\", \"Directory\" or \"SymLink\"")),
            },
        };
        match checked {
            Ok((t, w)) => {
                ops.push(Op::Create {
                    parent: w.parent.unwrap_or(Parent::Top),
                    name: w.name.clone().unwrap_or_default(),
                    dir: t == Type::Directory,
                    role: w.role.clone().flatten(),
                    size: w.size.unwrap_or(0),
                    copy_of: None,
                    reach: (0, 0),
                });
                wants.push(w);
            }
            Err(e) => {
                not_created.insert(cid.clone(), e);
                ops.push(Op::Refused);
                wants.push(Want::default());
            }
        }
    }
    let doomed: HashSet<&String> = destroy.iter().collect();
    let mut updates: Vec<(String, i64, usize, Map<String, Value>)> = vec![];
    for (id, o) in update {
        let id = ctx.id(id);
        let Some(o) = o.as_object() else {
            not_updated.insert(id, set_error("invalidPatch", "A patch is an object"));
            continue;
        };
        if doomed.contains(&id) {
            not_updated.insert(id, set_error("willDestroy", "It's destroyed in the same request"));
            continue;
        }
        let node = num_id(&id, 'f').filter(|n| tree.is_dir(*n).is_some());
        let Some((node, before)) = (match node {
            Some(n) => get_one(ctx, p, sight, n).await?.map(|b| (n, b)),
            None => None,
        }) else {
            not_updated.insert(id, set_error("notFound", "No such node"));
            continue;
        };
        if updates.iter().any(|u| u.1 == node) {
            continue;
        }
        let t = before["@type"].as_str().and_then(Type::named).unwrap_or(Type::File);
        let checked = match req.want(ctx, o, t, Some(&before)).await? {
            Ok(mut w) => {
                // Repeating where it is isn't moving it.
                let there = |p: &Parent| if let Parent::Node(x) = p { *x } else { plan::TOP };
                if w.parent.as_ref().is_some_and(|p| !matches!(p, Parent::Made(_)) && Some(there(p)) == tree.parent(node)) {
                    w.parent = None;
                }
                // Repeated by someone who can't change it.
                if w.role.as_ref().is_some_and(|r| json!(r) == before["role"]) {
                    w.role = None;
                }
                let changes = w.writes() || w.name.is_some() || w.parent.is_some();
                let may = tree.path(node).is_some_and(|path| sight.writes(&path));
                match refused_to_sharee(sight, &tree, &w, w.parent) {
                    _ if changes && !may => Err(set_error("forbidden", "You may only read this")),
                    Some(e) => Err(e),
                    None => match t {
                        Type::Directory => share(ctx, p, sight, Some(node), o, &mut w).await?.map_or(Ok(w), Err),
                        _ => Ok(w),
                    },
                }
            }
            Err(e) => Err(e),
        };
        match checked {
            Ok(w) => {
                updates.push((id, node, ops.len(), before));
                ops.push(Op::Update { id: node, parent: w.parent, name: w.name.clone(), role: w.role.clone(), size: w.size, writes: w.writes() });
                wants.push(w);
            }
            Err(e) => {
                not_updated.insert(id, e);
            }
        }
    }
    let mut destroys: Vec<(String, usize)> = vec![];
    for id in &destroy {
        match num_id(id, 'f').filter(|n| tree.is_dir(*n).is_some()) {
            Some(_) if destroys.iter().any(|d| d.0 == *id) => {}
            Some(n) if tree.path(n).is_none_or(|path| !sight.writes(&path)) => {
                let seen = tree.path(n).is_some_and(|path| sight.access(&path).is_some());
                not_destroyed.insert(id.clone(), if seen { set_error("forbidden", "You may only read this") } else { set_error("notFound", "No such node") });
            }
            Some(n) => {
                destroys.push((id.clone(), ops.len()));
                ops.push(Op::Destroy { id: n });
                wants.push(Want::default());
            }
            None => {
                not_destroyed.insert(id.clone(), set_error("notFound", "No such node"));
            }
        }
    }
    let (done, mut refused) = perform(ctx, (p, sight, None), &ops, &wants, tree, &rules).await?;
    let (made, destroyed) = (done.made, done.destroyed);
    // A shared directory renamed here is shared under its new name.
    let sight = &Sight::of(ctx, p).await?;

    let (mut created, mut updated) = (Map::new(), Map::new());
    for (i, (cid, given)) in create.iter().enumerate() {
        if not_created.contains_key(cid) {
            continue;
        }
        if let Some(e) = refused.remove(&i) {
            not_created.insert(cid.clone(), e);
        } else if let Some(id) = made.get(&made_id(i)) {
            ctx.created.insert(cid.clone(), fid(*id));
            // What the server set or chose (§4.2), its name if it isn't the one given.
            let mut o = shown(ctx, p, sight, *id).await?;
            o.retain(|k, v| k == "id" || (given.get(k) != Some(&*v) && !(k == "parentId" && given.get(k).is_some())));
            o.insert("id".into(), json!(fid(*id)));
            created.insert(cid.clone(), Value::Object(o));
        }
    }
    for (id, node, op, before) in updates {
        if let Some(e) = refused.remove(&op) {
            not_updated.insert(id, e);
            continue;
        }
        let given = update.iter().find(|(k, _)| ctx.id(k) == id).map(|x| x.1);
        let mut o = shown(ctx, p, sight, node).await?;
        // What changed other than as the client said.
        o.retain(|k, v| before.get(k) != Some(&*v) && given.and_then(|g| g.get(k)) != Some(&*v) && k != "parentId");
        updated.insert(id, if o.is_empty() { Value::Null } else { Value::Object(o) });
    }
    for (id, op) in destroys {
        if let Some(e) = refused.remove(&op) {
            not_destroyed.insert(id, e);
        }
    }
    let destroyed: Vec<String> = destroyed.into_iter().map(fid).collect();
    let or_null = |m: Map<String, Value>| if m.is_empty() { Value::Null } else { Value::Object(m) };
    Ok(json!({"accountId": account_id(&ctx.account), "oldState": old_state, "newState": state_str(ctx).await?,
        "created": or_null(created), "updated": or_null(updated), "destroyed": if destroyed.is_empty() { Value::Null } else { json!(destroyed) },
        "notCreated": or_null(not_created), "notUpdated": or_null(not_updated), "notDestroyed": or_null(not_destroyed)}))
}

/// Why someone the files are shared with can't do this, if they can't:
/// what's put in `parent` needs its rights, and roles are the owner's.
fn refused_to_sharee(sight: &Sight, tree: &Tree, w: &Want, parent: Option<Parent>) -> Option<Value> {
    if !sight.is_owner() && w.role.is_some() {
        return Some(set_error("forbidden", "Only the owner gives directories roles"));
    }
    sight.no_adding(tree, parent?)
}

/// FileNode/copy, within the account (§3.5 allows it) or between two: the
/// sign-in's own, and those that share folders with it.
async fn copy(ctx: &mut Ctx, p: &Principal, sight: &Sight, args: &Value) -> R {
    let me = account_id(&ctx.account);
    let (from_account, view) = super::copy::from_account(ctx, args).await?;
    // Another account's files: whose, and what's in sight there.
    let mut other = None;
    if from_account.id != ctx.account.id {
        let none = || MethodError("fromAccountNotSupportedByMethod", "No files are shared with you there.".into());
        if view.as_ref().is_some_and(|v| !v.has_files()) {
            return Err(none());
        }
        let theirs = super::shared::ctx_in(ctx, from_account, view);
        let q = store::principal(&ctx.state, &theirs.account).await?.ok_or_else(none)?;
        let seen = Sight::of(&theirs, &q).await?;
        other = Some((theirs, q, seen));
    }
    let (on_exists, remove_children, any_case) = arguments(args)?;
    let create = args.get("create").and_then(Value::as_object).ok_or_else(|| MethodError::invalid("create is required"))?;
    if create.len() > MAX_OBJECTS {
        return Err(MethodError("requestTooLarge", "Too many copies.".into()));
    }
    let turn = turn(p).await;
    let (from_ctx, from_p, from_sight): (&Ctx, &Principal, &Sight) = other.as_ref().map_or((ctx, p, sight), |(c, q, s)| (c, q, s));
    in_state(from_ctx, from_p, from_sight, args.get("ifFromInState")).await?;
    in_state(ctx, p, sight, args.get("ifInState")).await?;
    let old_state = state_str(ctx).await?;
    let (tree, rules) = rules_for(ctx, p, on_exists, remove_children, any_case).await?;
    let from_tree = match &other {
        Some((_, q, _)) => Tree::new(ctx.state.db.file_tree_rows(q.id).await?, false, 0),
        None => tree.clone(),
    };
    let mut not_created = Map::new();
    let mut req = Request { made: create.keys().enumerate().map(|(i, c)| (c.as_str(), i)).collect(), now: crate::util::now() * 1000, sizes: HashMap::new() };
    let (mut ops, mut wants, mut from): (Vec<Op>, Vec<Want>, Vec<String>) = (vec![], vec![], vec![]);
    for (cid, o) in create {
        let src = o.get("id").and_then(Value::as_str).map(|s| ctx.id(s)).unwrap_or_default();
        // What a node is, where it's in sight.
        let node = match num_id(&src, 'f') {
            Some(n) => get_one(from_ctx, from_p, from_sight, n).await?.map(|b| (n, b)),
            None => None,
        };
        let checked = match (node, o.as_object()) {
            (Some((n, _)), _) if !from_tree.path(n).is_some_and(|path| from_sight.reads(&path)) => Err(set_error("forbidden", "You may not read this")),
            (Some((n, before)), Some(o)) => {
                let mut o = o.clone();
                o.remove("id");
                let t = before["@type"].as_str().and_then(Type::named).unwrap_or(Type::File);
                match req.want(ctx, &o, t, Some(&before)).await? {
                    Ok(mut w) => {
                        // Its parent in another account is no parent here.
                        let there = || before["parentId"].as_str().filter(|_| other.is_none()).and_then(|s| num_id(s, 'f')).map_or(Parent::Top, Parent::Node);
                        let parent = w.parent.unwrap_or_else(there);
                        w.parent = Some(parent);
                        w.copy_of = Some(n);
                        match refused_to_sharee(sight, &tree, &w, Some(parent)) {
                            Some(e) => Err(e),
                            None if t == Type::Directory => share(ctx, p, sight, None, &o, &mut w).await?.map_or(Ok((n, true, before, w)), Err),
                            None => Ok((n, false, before, w)),
                        }
                    }
                    Err(e) => Err(e),
                }
            }
            _ => Err(set_error("notFound", "No such node")),
        };
        from.push(src);
        match checked {
            Ok((n, dir, before, w)) => {
                let all = from_tree.subtree(n);
                ops.push(Op::Create {
                    parent: w.parent.unwrap_or(Parent::Top),
                    name: w.name.clone().unwrap_or_else(|| before["name"].as_str().unwrap_or("").to_string()),
                    dir,
                    role: w.role.clone().flatten(),
                    size: w.size.unwrap_or_else(|| from_tree.size_of(&all)),
                    copy_of: other.is_none().then_some(n),
                    reach: from_tree.reach(n),
                });
                wants.push(w);
            }
            Err(e) => {
                not_created.insert(cid.clone(), e);
                ops.push(Op::Refused);
                wants.push(Want::default());
            }
        }
    }
    let (done, mut refused) = perform(ctx, (p, sight, other.as_ref().map(|o| &o.1)), &ops, &wants, tree, &rules).await?;
    let (made, destroyed) = (done.made, done.destroyed);
    let mut created = Map::new();
    let mut originals: Vec<&String> = vec![];
    for (i, cid) in create.keys().enumerate() {
        if not_created.contains_key(cid) {
            continue;
        }
        if let Some(e) = refused.remove(&i) {
            not_created.insert(cid.clone(), e);
        } else if let Some(id) = made.get(&made_id(i)) {
            ctx.created.insert(cid.clone(), fid(*id));
            created.insert(cid.clone(), json!({"id": fid(*id)}));
            originals.push(&from[i]);
        }
    }
    drop(turn);
    let destroyed: Vec<String> = destroyed.into_iter().map(fid).collect();
    let mut out = vec![(
        "FileNode/copy".to_string(),
        json!({"fromAccountId": args["fromAccountId"], "accountId": me, "oldState": old_state, "newState": state_str(ctx).await?,
            "created": created, "notCreated": not_created, "destroyed": if destroyed.is_empty() { Value::Null } else { json!(destroyed) }}),
    )];
    if args.get("onSuccessDestroyOriginal").and_then(Value::as_bool).unwrap_or(false) && !originals.is_empty() {
        let then = json!({"accountId": args["fromAccountId"], "destroy": originals, "onDestroyRemoveChildren": true, "ifInState": args.get("destroyFromIfInState")});
        let destroyed = match &mut other {
            Some((c, q, s)) => set(c, q, s, &then).await?,
            None => set(ctx, p, sight, &then).await?,
        };
        out.push(("FileNode/set".to_string(), destroyed));
    }
    Ok(out)
}

#[cfg(test)]
#[path = "filenode_tests.rs"]
mod filenode_tests;
