//! Bindings (RFC 5842): one resource reachable at several paths, such as
//! an event shown in two calendars.
//!
//! Each `dav_nodes` row is a binding: a path bound to the resource named
//! by its `resource_id` (the id of the row that first held the resource;
//! row ids are never reused). The rows of one resource carry its content,
//! ETag, properties and times, and every write updates them all
//! (`Db::dav_put_as`, `Db::dav_set_props`), so reading through any binding
//! gives the same resource. The stored object and the space it takes go
//! with the resource's last binding (`Db::dav_delete`).
//!
//! - BIND adds a binding to a resource that isn't a collection, in a
//!   collection of the same owner and section where that content may be
//!   (a calendar object only in a calendar that takes its component and
//!   doesn't already hold its UID).
//! - UNBIND removes one binding (`remove_binding`, as DELETE does).
//! - REBIND moves a binding, with everything below it for a collection.
//!   The rows stay, so the resource keeps its id, ETag, properties,
//!   sharing grants and sync history, and locks rooted there move with it.
//!
//! DAV:resource-id names the resource with a UUID URN, the same in each
//! of its bindings, and DAV:parent-set lists the bindings.
use super::*;

/// The most bindings one resource may have: each write updates all of them.
pub const MAX_BINDINGS: usize = 64;
/// The longest binding name, in bytes.
pub const MAX_SEGMENT: usize = 255;
/// The settings entry holding the installation's resource-id namespace.
const NS_SETTING: &str = "dav_resource_ns";
/// The export entry (under `dav/`) listing the paths bound to one resource.
pub const MANIFEST: &str = ".bindings.json";
/// The most groups an imported manifest may list.
const MAX_GROUPS: usize = 100_000;

impl crate::db::Db {
    /// Lock the rows of `resources` until the transaction ends, so that
    /// whatever adds, removes or rewrites a binding of one of them waits for
    /// the others: a BIND copying a resource's object while its last other
    /// binding is deleted (the object would be deleted under it), or while
    /// a write gives all its bindings a new one (the new binding would keep
    /// the old, deleted object). Rows are locked in id order, so two
    /// writers never wait for each other. Statements after this see the
    /// bindings committed while it waited (PostgreSQL READ COMMITTED takes
    /// a snapshot per statement). SQLite needs nothing: its writers are
    /// already serialized by `Db::begin`.
    pub(crate) async fn dav_lock_resources(&self, conn: &mut sqlx::AnyConnection, resources: &[i64]) -> Result<()> {
        if self.kind != crate::config::DatabaseKind::Postgres {
            return Ok(());
        }
        for chunk in resources.chunks(500) {
            let marks: Vec<String> = (1..=chunk.len()).map(|i| format!("${i}")).collect();
            let sql = format!("SELECT id FROM dav_nodes WHERE resource_id IN ({}) ORDER BY id FOR UPDATE", marks.join(","));
            let mut q = sqlx::query(sqlx::AssertSqlSafe(&*sql));
            for r in chunk {
                q = q.bind(*r);
            }
            q.fetch_all(&mut *conn).await?;
        }
        Ok(())
    }

    /// Of `resources`, those with a binding outside `path` and its subtree.
    pub async fn dav_bound_outside(&self, principal: i64, path: &str, resources: &[i64]) -> Result<std::collections::HashSet<i64>> {
        let under = format!("{path}/");
        let mut out = std::collections::HashSet::new();
        for chunk in resources.chunks(500) {
            let marks: Vec<String> = (2..=chunk.len() + 1).map(|i| format!("${i}")).collect();
            let sql = format!("SELECT resource_id, path FROM dav_nodes WHERE principal_id = $1 AND resource_id IN ({})", marks.join(","));
            let mut q = sqlx::query(sqlx::AssertSqlSafe(&*sql)).bind(principal);
            for r in chunk {
                q = q.bind(*r);
            }
            for row in q.fetch_all(&self.pool).await? {
                let p: String = row.get(1);
                if p != path && !p.starts_with(&under) {
                    out.insert(row.get::<i64, _>(0));
                }
            }
        }
        Ok(out)
    }

    /// The bindings of resource `resource` (RFC 5842), in path order.
    pub async fn dav_bindings(&self, principal: i64, resource: i64) -> Result<Vec<Node>> {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!("SELECT {N_COLS} FROM dav_nodes WHERE resource_id = $1 AND principal_id = $2 ORDER BY path LIMIT $3")))
            .bind(resource)
            .bind(principal)
            .bind(2 * MAX_BINDINGS as i64)
            .fetch_all(&self.pool)
            .await?;
        rows.iter().map(node_from).collect()
    }

    /// The paths of the other bindings of the resource at `path`, when it
    /// isn't a collection.
    pub async fn dav_aliases(&self, principal: i64, path: &str) -> Result<Vec<String>> {
        let rows = sqlx::query(
            "SELECT b.path FROM dav_nodes n JOIN dav_nodes b ON b.resource_id = n.resource_id AND b.id <> n.id
             WHERE n.principal_id = $1 AND n.path = $2 AND n.collection = 0 AND b.principal_id = $1 LIMIT $3",
        )
        .bind(principal)
        .bind(path)
        .bind(2 * MAX_BINDINGS as i64)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(|r| r.get::<String, _>(0)).collect())
    }

    /// Add a binding at `path` to the resource of node `src`, which isn't a
    /// collection: a row with its resource, content, properties and times.
    /// None when `src` is gone.
    pub async fn dav_bind(&self, principal: i64, src: i64, path: &str) -> Result<Option<i64>> {
        let mut tx = self.begin().await?;
        let Some(rid) = sqlx::query("SELECT resource_id FROM dav_nodes WHERE id = $1 AND principal_id = $2 AND collection = 0")
            .bind(src)
            .bind(principal)
            .fetch_optional(&mut *tx.tx)
            .await?
            .map(|r| r.get::<i64, _>(0))
        else {
            return Ok(None);
        };
        self.dav_lock_resources(&mut tx.tx, &[rid]).await?;
        // After the lock: the source as it is now (gone, if deleted meanwhile).
        let r = sqlx::query(
            "INSERT INTO dav_nodes (principal_id, path, parent, collection, kind, blob, size, etag, ctype, props, uid, comp, dtstart, dtend, created_at, updated_at, resource_id)
             SELECT principal_id, CAST($1 AS TEXT), CAST($2 AS TEXT), collection, kind, blob, size, etag, ctype, props, uid, comp, dtstart, dtend, created_at, updated_at, resource_id
             FROM dav_nodes WHERE id = $3 AND principal_id = $4 AND collection = 0",
        )
        .bind(path)
        .bind(parent_of(path))
        .bind(src)
        .bind(principal)
        .execute(&mut *tx.tx)
        .await?;
        if r.rows_affected() == 0 {
            return Ok(None);
        }
        let id: i64 = sqlx::query("SELECT id FROM dav_nodes WHERE principal_id = $1 AND path = $2").bind(principal).bind(path).fetch_one(&mut *tx.tx).await?.get(0);
        tx.commit().await?;
        Ok(Some(id))
    }

    /// Move the binding at `src`, and everything below it, to `dst` (which
    /// must be free). The rows stay, so ids, resources, content and times
    /// are kept, and the locks rooted there move along.
    pub async fn dav_rebind(&self, principal: i64, src: &str, dst: &str) -> Result<()> {
        let nodes = self.dav_subtree(principal, src).await?;
        let under = format!("{src}/");
        let mut tx = self.begin().await?;
        for n in &nodes {
            let path = format!("{dst}{}", &n.path[src.len()..]);
            sqlx::query("UPDATE dav_nodes SET path = $1, parent = $2 WHERE id = $3").bind(&path).bind(parent_of(&path)).bind(n.id).execute(&mut *tx.tx).await?;
        }
        let locks = sqlx::query("SELECT token, path FROM dav_locks WHERE principal_id = $1 AND (path = $2 OR path LIKE $3 ESCAPE '\\')")
            .bind(principal)
            .bind(src)
            .bind(format!("{}/%", like_escape(src)))
            .fetch_all(&mut *tx.tx)
            .await?;
        for l in locks {
            let (token, path): (String, String) = (l.get(0), l.get(1));
            // LIKE ignores case in SQLite: only the exact subtree moves.
            if path != src && !path.starts_with(&under) {
                continue;
            }
            let moved = format!("{dst}{}", &path[src.len()..]);
            sqlx::query("UPDATE dav_locks SET path = $1 WHERE token = $2").bind(&moved).bind(&token).execute(&mut *tx.tx).await?;
        }
        tx.commit().await?;
        Ok(())
    }
}

/// The other bindings of `n`'s resource (none for a collection, which is
/// never bound twice).
pub async fn others(state: &State, principal: i64, n: &Node) -> Result<Vec<Node>> {
    if n.collection || n.id <= 0 {
        return Ok(vec![]);
    }
    Ok(state.db.dav_bindings(principal, n.resource_id).await?.into_iter().filter(|b| b.id != n.id).collect())
}

/// Content written through one binding of `n`'s resource must suit the
/// collections holding the others too (a calendar's components, the UIDs
/// in it). Some(response) when one refuses it.
pub async fn validate_others(ctx: &Ctx, user: &str, n: &Node, ctype: &str, body: &[u8]) -> Result<Option<Response>> {
    for b in others(&ctx.state, ctx.principal.id, n).await? {
        let Some(parent) = ctx.state.db.dav_node(ctx.principal.id, &b.parent).await? else { continue };
        if let Err(r) = validate_content(ctx, user, &parent, &b.path, ctype, body, Some(&b)).await? {
            return Ok(Some(r));
        }
    }
    Ok(None)
}

/// The content of `n`, or None when it went meanwhile (a request racing
/// its DELETE). A write that gave it a new object meanwhile: that one.
pub async fn content_of(st: &State, n: &Node) -> Result<Option<Vec<u8>>> {
    let e = match read_blob(st, n).await {
        Ok(d) => return Ok(Some(d)),
        Err(e) => e,
    };
    match st.db.dav_node_by_id(n.principal_id, n.id).await? {
        None => Ok(None),
        Some(cur) if cur.blob == n.blob => Err(e),
        Some(cur) => read_blob(st, &cur).await.map(Some),
    }
}

/// Whether `s` may name a binding (RFC 5842 4: one path segment).
pub fn segment_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_SEGMENT && s != "." && s != ".." && s != ";add-member" && !s.contains('/') && !s.chars().any(char::is_control)
}

/// Paths only the server changes: managed attachments, the scheduling
/// inbox and outbox.
fn reserved(path: &str) -> bool {
    attach::touches(path) || path == itip::INBOX || path.starts_with(&format!("{}/", itip::INBOX)) || path == schedule::OUTBOX || path.starts_with(&format!("{}/", schedule::OUTBOX))
}

fn section(path: &str) -> &str {
    path.split('/').next().unwrap_or("")
}

/// The DAV:resource-id URN (RFC 5842 3.1) of `kind` ("node" or
/// "principal") number `n` in namespace `ns`: a name-based UUID, so never
/// another resource's, on this server or any other.
pub fn urn(ns: &str, kind: &str, n: i64) -> String {
    use sha2::Digest;
    let digest = sha2::Sha256::digest(format!("picacho-dav-resource\0{ns}\0{kind}\0{n}").as_bytes());
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    uuid::Builder::from_custom_bytes(bytes).into_uuid().urn().to_string()
}

/// The installation's resource-id namespace: made once, kept in the
/// settings table (so it travels with the data), cached for the process.
async fn namespace(state: &State) -> Result<String> {
    let ns = state
        .dav
        .resource_ns
        .get_or_try_init(|| async {
            if let Some(v) = state.db.get_setting(NS_SETTING).await?.filter(|v| !v.is_empty()) {
                return Ok::<String, anyhow::Error>(v);
            }
            let fresh = uuid::Uuid::new_v4().simple().to_string();
            {
                let _g = state.db.wl().await;
                // Another server process may make one at the same time: the first stays.
                sqlx::query("INSERT INTO settings (name, value) VALUES ($1, $2) ON CONFLICT (name) DO NOTHING").bind(NS_SETTING).bind(&fresh).execute(&state.db.pool).await?;
            }
            Ok(state.db.get_setting(NS_SETTING).await?.unwrap_or(fresh))
        })
        .await?;
    Ok(ns.clone())
}

/// DAV:resource-id of resource number `n` of `kind`.
pub async fn resource_id(state: &State, kind: &str, n: i64) -> Result<String> {
    Ok(urn(&namespace(state).await?, kind, n))
}

/// Whether `rel` is a path an imported binding may have: a member of a
/// collection in a user section, not the server's own.
fn importable(rel: &str) -> bool {
    let segs: Vec<&str> = rel.split('/').collect();
    segs.len() >= 2 && matches!(segs[0], "calendars" | "addressbooks" | "files") && segs[1..].iter().all(|s| segment_ok(s)) && !reserved(rel)
}

/// Import an export's binding manifest (`dav/.bindings.json`, written
/// after its files): `{"version": 1, "groups": [[path, ...], ...]}`, each
/// group the paths of one resource. The files came in as resources of
/// their own; each path in a group whose content is exactly the first's
/// (the same ETag) and that isn't bound anywhere else becomes a binding of
/// the first's resource again, its copy (object and space) removed. A path
/// with other content, or bound elsewhere, is left alone; a missing one is
/// bound where its collection exists and takes it. Returns how many paths
/// were bound.
pub async fn import_manifest(state: &State, p: &Principal, data: &[u8]) -> Result<usize> {
    let Ok(doc) = serde_json::from_slice::<Value>(data) else { return Ok(0) };
    if doc["version"].as_i64() != Some(1) {
        return Ok(0);
    }
    let ctx = Ctx { state: state.clone(), principal: p.clone(), read_only: false, shares_files: true, base: String::new(), me: None, share: None, minimal: false, no_tz: false };
    let mut bound = 0;
    for g in doc["groups"].as_array().into_iter().flatten().take(MAX_GROUPS) {
        let paths: Vec<&str> = g.as_array().into_iter().flatten().filter_map(|v| v.as_str()).take(MAX_BINDINGS).collect();
        let Some(first) = paths.first() else { continue };
        if !paths.iter().all(|x| importable(x) && section(x) == section(first)) {
            continue;
        }
        // The resource the others join: the first path that came in.
        let mut primary = None;
        for x in &paths {
            if let Some(n) = state.db.dav_node(p.id, x).await?.filter(|n| !n.collection) {
                primary = Some(n);
                break;
            }
        }
        let Some(primary) = primary else { continue };
        let mut content: Option<Vec<u8>> = None;
        for x in paths.iter().filter(|x| **x != primary.path) {
            match state.db.dav_node(p.id, x).await? {
                Some(n) if n.collection || n.resource_id == primary.resource_id => continue,
                Some(n) if n.etag != primary.etag || !others(state, p.id, &n).await?.is_empty() => continue,
                Some(_) => remove_tree(&ctx, x).await?,
                None => {}
            }
            let Some(parent) = state.db.dav_node(p.id, &parent_of(x)).await?.filter(|c| c.collection) else { continue };
            if state.db.dav_bindings(p.id, primary.resource_id).await?.len() >= MAX_BINDINGS {
                break;
            }
            if content.is_none() {
                let Some(c) = content_of(state, &primary).await? else { break };
                content = Some(c);
            }
            let body = content.as_deref().unwrap_or_default();
            if validate_content(&ctx, &p.username, &parent, x, &primary.ctype, body, None).await?.is_err() {
                continue;
            }
            if state.db.dav_bind(p.id, primary.id, x).await?.is_some() {
                note_change(state, p.id, x, false, false).await;
                za_reseal(state, p, Some(parent.id));
                bound += 1;
            }
        }
    }
    Ok(bound)
}

/// BIND, UNBIND and REBIND (RFC 5842 4-6), sent to the collection that
/// gets or loses the binding.
pub async fn binding(ctx: &Ctx, t: &Target, h: &HeaderMap, body: &[u8], method: &str) -> Result<Response> {
    let Target::Node(user, coll) = t else { return Ok(empty(StatusCode::METHOD_NOT_ALLOWED)) };
    let into = match method {
        "BIND" => "bind-into-collection",
        "UNBIND" => "unbind-from-collection",
        _ => "rebind-into-collection",
    };
    let Some(c) = ctx.state.db.dav_node(ctx.principal.id, coll).await? else { return Ok(empty(StatusCode::NOT_FOUND)) };
    if !c.collection {
        return Ok(precondition(StatusCode::FORBIDDEN, DAV, into));
    }
    let doc = match crate::xml::parse(body) {
        Ok(d) if d.is(DAV, &method.to_ascii_lowercase()) => d,
        _ => return Ok(empty(StatusCode::BAD_REQUEST)),
    };
    let Some(segment) = doc.child(DAV, "segment").map(|s| s.text().trim().to_string()) else { return Ok(empty(StatusCode::BAD_REQUEST)) };
    if !segment_ok(&segment) {
        return Ok(precondition(StatusCode::FORBIDDEN, DAV, "name-allowed"));
    }
    let member = format!("{coll}/{segment}");
    if reserved(&member) {
        return Ok(precondition(StatusCode::FORBIDDEN, DAV, "need-privileges"));
    }
    if method == "UNBIND" {
        let Some(n) = ctx.state.db.dav_node(ctx.principal.id, &member).await? else { return Ok(precondition(StatusCode::NOT_FOUND, DAV, "unbind-source-exists")) };
        let r = remove_binding(ctx, user, &member, &n, h).await?;
        return Ok(if r.status() == StatusCode::NO_CONTENT { empty(StatusCode::OK) } else { r });
    }
    let Some(href) = doc.child(DAV, "href").map(|x| x.text().trim().to_string()) else { return Ok(empty(StatusCode::BAD_REQUEST)) };
    // Bindings stay within one owner's data, which is all this server binds.
    let src = match target(&href) {
        Some(Target::Node(su, src)) if su == *user => src,
        _ => return Ok(precondition(StatusCode::FORBIDDEN, DAV, "cross-server-binding")),
    };
    if reserved(&src) {
        return Ok(precondition(StatusCode::FORBIDDEN, DAV, "need-privileges"));
    }
    let overwrite = header_str(h, "overwrite").map(|o| !o.trim().eq_ignore_ascii_case("F")).unwrap_or(true);
    if method == "BIND" {
        bind(ctx, user, &c, &member, &src, overwrite, h).await
    } else {
        rebind(ctx, user, &c, &member, &src, overwrite, h).await
    }
}

/// BIND (RFC 5842 4): `member` becomes a binding to the resource at `src`.
async fn bind(ctx: &Ctx, user: &str, coll: &Node, member: &str, src: &str, overwrite: bool, h: &HeaderMap) -> Result<Response> {
    let st = &ctx.state;
    let pid = ctx.principal.id;
    let Some(node) = st.db.dav_node(pid, src).await? else { return Ok(precondition(StatusCode::CONFLICT, DAV, "bind-source-exists")) };
    // Collections aren't bound twice (no cycles, one parent each), nor is
    // anything bound into another section (a calendar object among files).
    if node.collection || section(src) != section(member) {
        return Ok(precondition(StatusCode::FORBIDDEN, DAV, "binding-allowed"));
    }
    let existing = st.db.dav_node(pid, member).await?;
    if existing.is_some() && !overwrite {
        return Ok(precondition(StatusCode::FORBIDDEN, DAV, "can-overwrite"));
    }
    // Already a binding of this resource: nothing to do.
    if existing.as_ref().is_some_and(|e| !e.collection && e.resource_id == node.resource_id) {
        return Ok(empty(StatusCode::OK));
    }
    if st.db.dav_bindings(pid, node.resource_id).await?.len() >= MAX_BINDINGS {
        return Ok(precondition(StatusCode::FORBIDDEN, DAV, "binding-allowed"));
    }
    if let Some(r) = locks::check_write(ctx, user, member, h, existing.as_ref().is_some_and(|e| e.collection)).await? {
        return Ok(r);
    }
    // The calendar or address book rules of the collection it goes into.
    let Some(data) = content_of(st, &node).await? else { return Ok(precondition(StatusCode::CONFLICT, DAV, "bind-source-exists")) };
    if let Err(r) = validate_content(ctx, user, coll, member, &node.ctype, &data, None).await? {
        return Ok(r);
    }
    if existing.is_some() {
        remove_tree(ctx, member).await?;
    }
    let Some(id) = st.db.dav_bind(pid, node.id, member).await? else { return Ok(precondition(StatusCode::CONFLICT, DAV, "bind-source-exists")) };
    let _ = st.db.dav_change(coll.id, member.rsplit('/').next().unwrap_or(""), false).await;
    // Zero-access: bound into another collection, it's resealed to what they share.
    super::za_reseal(st, &ctx.principal, Some(coll.id));
    if let Some(n) = st.db.dav_node_by_id(pid, id).await? {
        jmap_change(st, pid, &n, "c").await;
    }
    Ok(empty(if existing.is_some() { StatusCode::OK } else { StatusCode::CREATED }))
}

/// REBIND (RFC 5842 6): the binding at `src` moves to `member`, keeping
/// the resource as it is (id, ETag, properties) and its locks.
async fn rebind(ctx: &Ctx, user: &str, coll: &Node, member: &str, src: &str, overwrite: bool, h: &HeaderMap) -> Result<Response> {
    let st = &ctx.state;
    let pid = ctx.principal.id;
    if section(src) != section(member) || src == member {
        return Ok(empty(StatusCode::FORBIDDEN));
    }
    let Some(node) = st.db.dav_node(pid, src).await? else { return Ok(precondition(StatusCode::CONFLICT, DAV, "rebind-source-exists")) };
    if node.is_home() {
        return Ok(empty(StatusCode::FORBIDDEN));
    }
    if member.starts_with(&format!("{src}/")) {
        return Ok(precondition(StatusCode::FORBIDDEN, DAV, "cycle-allowed"));
    }
    // Replacing a collection the source is in would remove the source.
    if src.starts_with(&format!("{member}/")) {
        return Ok(precondition(StatusCode::FORBIDDEN, DAV, "can-overwrite"));
    }
    if node.collection && (coll.is_calendar() || coll.is_addressbook()) {
        return Ok(empty(StatusCode::FORBIDDEN));
    }
    let existing = st.db.dav_node(pid, member).await?;
    if existing.is_some() && !overwrite {
        return Ok(precondition(StatusCode::FORBIDDEN, DAV, "can-overwrite"));
    }
    if let Some(r) = locks::check_write(ctx, user, src, h, node.collection).await? {
        return Ok(r);
    }
    if let Some(r) = locks::check_write(ctx, user, member, h, existing.as_ref().is_some_and(|e| e.collection)).await? {
        return Ok(r);
    }
    // The destination collection's rules (a rename in place keeps its UID there).
    if !node.collection && coll.path != node.parent {
        let Some(data) = content_of(st, &node).await? else { return Ok(precondition(StatusCode::CONFLICT, DAV, "rebind-source-exists")) };
        if let Err(r) = validate_content(ctx, user, coll, member, &node.ctype, &data, None).await? {
            return Ok(r);
        }
    }
    if existing.is_some() {
        remove_tree(ctx, member).await?;
    }
    // JMAP: a rebound object keeps its id, but may stop (or start) being an
    // event or task in the collection it went to.
    let types_before = if node.collection { vec![] } else { super::resource_types(st, pid, node.resource_id).await };
    let sharees = if node.collection { file_share::affected(st, &ctx.principal, src, Some(member)).await? } else { vec![] };
    st.db.dav_rebind(pid, src, member).await?;
    file_share::tell(st, &ctx.principal, &sharees).await;
    if !node.collection {
        super::jmap_rebound(st, pid, node.resource_id, &types_before, true).await;
    }
    note_change(st, pid, src, true, false).await;
    note_change(st, pid, member, false, false).await;
    // Zero-access: an object rebound into another collection is resealed to
    // its key (a collection keeps its id, and so its key).
    if !node.collection && coll.path != node.parent {
        super::za_reseal(st, &ctx.principal, Some(coll.id));
    }
    Ok(empty(if existing.is_some() { StatusCode::OK } else { StatusCode::CREATED }))
}

#[cfg(test)]
#[path = "bind_tests.rs"]
mod tests;
