//! COPY and MOVE between two people's files (RFC 4918 9.8, 9.9), where one
//! shares a folder with the other or both share one with the sign-in
//! (file_share.rs). It takes what doing it by hand would: reading the
//! source, for MOVE deleting it, and writing where it goes. What's made
//! counts against that place's owner.
//!
//! The files are new ones there, with their content, type and WebDAV
//! properties. Who a folder was shared with, public links, locks and JMAP
//! roles were its old owner's doing and don't come along. A zero-access
//! account's files don't go to anyone, as they aren't shared either.
//!
//! Everything changes in one transaction, or nothing does.
use super::*;

/// What came of the transaction.
enum Outcome {
    /// The nodes gone at the destination, and at the source.
    Done(Vec<Node>, Vec<Node>),
    OverQuota,
    /// What it was decided on has changed since.
    Changed,
}

/// Where a copy goes, and what was there.
struct Place<'a> {
    owner: i64,
    path: &'a str,
    existing: Option<i64>,
}

/// A node as it will be.
struct Made {
    path: String,
    blob: String,
    props: Map<String, Value>,
}

fn space(nodes: &[Node]) -> i64 {
    nodes.iter().map(|n| n.size).sum()
}

impl crate::db::Db {
    /// Put `nodes`, as `made` has them, at `to` in place of what's there;
    /// for a MOVE (`from`, their owner and path) take them away there.
    async fn dav_put_across(&self, to: &Place<'_>, nodes: &[Node], made: &[Made], from: Option<(i64, &str)>) -> Result<Outcome> {
        let mut old = match to.existing {
            Some(_) => self.dav_subtree(to.owner, to.path).await?,
            None => vec![],
        };
        let mut tx = self.begin().await?;
        // Both sides at once and in one order, so two of these can't each
        // wait for the other.
        let mut resources: Vec<i64> = old.iter().chain(nodes).map(|n| n.resource_id).collect();
        resources.sort_unstable();
        resources.dedup();
        self.dav_lock_resources(&mut tx.tx, &resources).await?;
        let row = "SELECT id, collection FROM dav_nodes WHERE principal_id = $1 AND path = $2";
        let there = sqlx::query(row).bind(to.owner).bind(to.path).fetch_optional(&mut *tx.tx).await?.map(|r| r.get::<i64, _>(0));
        let parent = sqlx::query(row).bind(to.owner).bind(parent_of(to.path)).fetch_optional(&mut *tx.tx).await?;
        if there != to.existing || !parent.is_some_and(|r| r.get::<i64, _>(1) != 0) {
            return Ok(Outcome::Changed);
        }
        let mut source = vec![];
        if let Some((owner, path)) = from {
            let sql = format!("SELECT {N_COLS} FROM dav_nodes WHERE principal_id = $1 AND (path = $2 OR path LIKE $3 ESCAPE '\\') ORDER BY path");
            let rows = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(owner).bind(path).bind(format!("{}/%", like_escape(path))).fetch_all(&mut *tx.tx).await?;
            source = rows.iter().map(node_from).collect::<Result<Vec<Node>>>()?;
            // LIKE ignores case in SQLite.
            source.retain(|n| n.path == path || n.path.starts_with(&format!("{path}/")));
            // What goes away is what was copied, no more and no less.
            let same = |(a, b): (&Node, &Node)| a.id == b.id && a.blob == b.blob && a.props == b.props;
            if source.len() != nodes.len() || !source.iter().zip(nodes).all(same) {
                return Ok(Outcome::Changed);
            }
            self.dav_delete_nodes(&mut tx, &mut source).await?;
        }
        self.dav_delete_nodes(&mut tx, &mut old).await?;
        let mut usage = vec![(to.owner, space(nodes) - space(&old), true)];
        if let Some((owner, _)) = from {
            usage.push((owner, -space(&source), false));
        }
        usage.sort_unstable();
        for (owner, delta, bounded) in usage {
            let done = sqlx::query(
                "UPDATE dav_principals SET used_bytes = CASE WHEN used_bytes + $1 < 0 THEN 0 ELSE used_bytes + $1 END
                 WHERE id = $2 AND ($3 = 0 OR quota_bytes <= 0 OR used_bytes + $1 <= quota_bytes)",
            )
            .bind(delta)
            .bind(owner)
            .bind(bounded as i64)
            .execute(&mut *tx.tx)
            .await?;
            if done.rows_affected() == 0 {
                return Ok(Outcome::OverQuota);
            }
        }
        let t = now();
        for (n, m) in nodes.iter().zip(made) {
            let id: i64 = sqlx::query(
                "INSERT INTO dav_nodes (principal_id, path, parent, collection, kind, blob, size, etag, ctype, props, uid, comp, created_at, updated_at, resource_id)
                 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'','',$11,$11,0) RETURNING id",
            )
            .bind(to.owner)
            .bind(&m.path)
            .bind(parent_of(&m.path))
            .bind(n.collection as i64)
            .bind(&n.kind)
            .bind(&m.blob)
            .bind(n.size)
            .bind(&n.etag)
            .bind(&n.ctype)
            .bind(Value::Object(m.props.clone()).to_string())
            .bind(t)
            .fetch_one(&mut *tx.tx)
            .await?
            .get(0);
            sqlx::query("UPDATE dav_nodes SET resource_id = $1 WHERE id = $1").bind(id).execute(&mut *tx.tx).await?;
        }
        tx.commit().await?;
        Ok(Outcome::Done(old, source))
    }
}

/// Whether Destination `to` is on another server (RFC 4918 9.8.5).
fn elsewhere(to: &str, ours: &[&str]) -> bool {
    let host = |url: &str| {
        let (scheme, rest) = url.split_once("://")?;
        let authority = rest.split(['/', '?', '#']).next()?.rsplit('@').next()?.to_ascii_lowercase();
        let port = if scheme.eq_ignore_ascii_case("https") { ":443" } else { ":80" };
        Some(authority.strip_suffix(port).map(String::from).unwrap_or(authority))
    };
    !to.starts_with('/') && !host(to).is_some_and(|h| ours.iter().any(|o| host(o).as_ref() == Some(&h)))
}

/// COPY or MOVE of `src`, of `user`'s (`ctx.principal`), to `dst` of `to`'s.
/// That the sign-in may take `src` was asked before (`file_share::enter`).
pub async fn copy_move(ctx: &Ctx, (user, src): (&str, &str), (to, dst): (&str, &str), h: &HeaderMap, mv: bool) -> Result<Response> {
    let st = &ctx.state;
    let host = format!("{}://{}", ctx.base.split("://").next().unwrap_or("https"), header_str(h, "host").unwrap_or_default());
    let files = file_share::in_files(src) && file_share::in_files(dst) && file_share::on(st);
    if !files || header_str(h, "destination").is_none_or(|d| elsewhere(d, &[&ctx.base, &host])) {
        return Ok(empty(StatusCode::BAD_GATEWAY));
    }
    let refused = || Ok(precondition(StatusCode::FORBIDDEN, DAV, "need-privileges"));
    let parent = parent_of(dst);
    // Someone who isn't here and someone who shares nothing look the same.
    let Some(owner) = st.db.dav_principal(to).await?.filter(|p| p.active) else { return refused() };
    let writes = owner.id == ctx.me().id || file_share::grants(st, owner.id, ctx.me().id).await?.may_write(&parent);
    if !writes || !dst.contains('/') || st.db.dav_za_account(ctx.principal.id).await?.is_some() {
        return refused();
    }
    let Some(node) = st.db.dav_node(ctx.principal.id, src).await? else { return Ok(empty(StatusCode::NOT_FOUND)) };
    if node.is_home() {
        return Ok(empty(StatusCode::FORBIDDEN));
    }
    let whole = !matches!(header_str(h, "depth"), Some("0"));
    if mv && !whole && node.collection {
        return Ok(empty(StatusCode::BAD_REQUEST));
    }
    if !st.db.dav_node(owner.id, &parent).await?.is_some_and(|p| p.collection) {
        return Ok(empty(StatusCode::CONFLICT));
    }
    let existing = st.db.dav_node(owner.id, dst).await?;
    if existing.is_some() && header_str(h, "overwrite").is_some_and(|o| o.trim().eq_ignore_ascii_case("F")) {
        return Ok(empty(StatusCode::PRECONDITION_FAILED));
    }
    let sides = [
        locks::Side { user, principal: ctx.principal.id, path: src, writes: mv.then_some(node.collection) },
        locks::Side { user: to, principal: owner.id, path: dst, writes: Some(existing.as_ref().is_some_and(|e| e.collection)) },
    ];
    if let Some(r) = locks::check_sides(st, &sides, h).await? {
        return Ok(r);
    }
    let nodes = if node.collection && whole { st.db.dav_subtree(ctx.principal.id, src).await? } else { vec![node] };
    let full = || Ok(precondition(StatusCode::INSUFFICIENT_STORAGE, DAV, "quota-not-exceeded"));
    // Before anything is stored, as far as it's sure; the transaction decides.
    let replaced = match &existing {
        Some(_) => space(&st.db.dav_subtree(owner.id, dst).await?),
        None => 0,
    };
    if owner.quota_bytes > 0 && owner.used_bytes - replaced + space(&nodes) > owner.quota_bytes {
        return full();
    }
    let sharees = (
        if existing.is_some() { file_share::affected(st, &owner, dst, None).await? } else { vec![] },
        if mv { file_share::affected(st, &ctx.principal, src, None).await? } else { vec![] },
    );
    let place = Place { owner: owner.id, path: dst, existing: existing.as_ref().map(|e| e.id) };
    let mut made: Vec<Made> = Vec::with_capacity(nodes.len());
    let done = match prepare(st, &owner, (src, dst), &nodes, &mut made).await {
        Ok(()) => st.db.dav_put_across(&place, &nodes, &made, mv.then_some((ctx.principal.id, src))).await,
        Err(e) => Err(e),
    };
    let (old, source) = match done {
        Ok(Outcome::Done(old, source)) => (old, source),
        failed => {
            for m in &made {
                delete_blob(st, "files", &m.blob).await;
            }
            return match failed? {
                Outcome::OverQuota => full(),
                _ => Ok(empty(StatusCode::CONFLICT)),
            };
        }
    };
    if existing.is_some() {
        after_removal(st, &owner, dst, &old, &sharees.0).await;
    }
    for m in &made {
        note_change(st, owner.id, &m.path, false, false).await;
    }
    if mv {
        after_removal(st, &ctx.principal, src, &source, &sharees.1).await;
    }
    Ok(empty(if existing.is_some() { StatusCode::NO_CONTENT } else { StatusCode::CREATED }))
}

/// Store the content of `nodes` for `owner`, filling `made` as it goes.
async fn prepare(st: &State, owner: &Principal, (src, dst): (&str, &str), nodes: &[Node], made: &mut Vec<Made>) -> Result<()> {
    for n in nodes {
        let path = format!("{dst}{}", &n.path[src.len()..]);
        let blob = match n.blob.is_empty() {
            true => String::new(),
            false => write_blob(st, owner.id, "files", &path, &read_blob(st, n).await?).await?,
        };
        let mut props = n.props.clone();
        crate::jmap::filenode::drop_role(&mut props);
        if n.collection {
            crate::za_collections::seal_props(&st.db, owner.id, None, &mut props).await?;
        }
        made.push(Made { path, blob, props });
    }
    Ok(())
}

#[cfg(test)]
#[path = "copy_across_tests.rs"]
mod tests;
