//! Replacing a file's content only while it's the content a client knows
//! (JMAP FileNode's direct writes, src/jmap/filenode_write.rs).
use super::*;

/// What came of it.
pub enum Outcome {
    /// The resource now holds it.
    Done(i64),
    /// The content isn't one that may be replaced.
    Changed,
    /// The file is gone, or isn't one.
    Gone,
    OverQuota,
}

/// The new content as it's stored.
struct Content<'a> {
    blob: &'a str,
    size: i64,
    etag: &'a str,
    ctype: &'a str,
}

impl crate::db::Db {
    /// Replace the content of file `id` in all its bindings where `may`
    /// takes the node as it is: that node, or None. Checked and written in
    /// one transaction with the resource's rows locked, as every other
    /// write of a file locks them (`dav_put_as`).
    async fn dav_replace(&self, principal: i64, id: i64, new: &Content<'_>, may: &(dyn Fn(&Node) -> bool + Sync), props: &(dyn Fn(&Node) -> Map<String, Value> + Sync)) -> Result<Option<Node>> {
        let mut tx = self.begin().await?;
        let Some(rid) = sqlx::query("SELECT resource_id FROM dav_nodes WHERE id = $1 AND principal_id = $2").bind(id).bind(principal).fetch_optional(&mut *tx.tx).await?.map(|r| r.get::<i64, _>(0)) else { return Ok(None) };
        self.dav_lock_resources(&mut tx.tx, &[rid]).await?;
        let row = sqlx::query(sqlx::AssertSqlSafe(format!("SELECT {N_COLS} FROM dav_nodes WHERE id = $1 AND collection = 0"))).bind(id).fetch_optional(&mut *tx.tx).await?;
        let Some(old) = row.as_ref().map(node_from).transpose()?.filter(|n| may(n)) else { return Ok(None) };
        sqlx::query("UPDATE dav_nodes SET blob = $1, size = $2, etag = $3, ctype = $4, props = $5, updated_at = $6 WHERE resource_id = $7 AND collection = 0")
            .bind(new.blob)
            .bind(new.size)
            .bind(new.etag)
            .bind(new.ctype)
            .bind(Value::Object(props(&old)).to_string())
            .bind(now())
            .bind(rid)
            .execute(&mut *tx.tx)
            .await?;
        tx.commit().await?;
        Ok(Some(old))
    }
}

/// Give file `id` of `p`'s the content `body` while `may` takes what it is;
/// `props` makes its new properties of the node replaced.
pub async fn file(state: &State, p: &Principal, id: i64, ctype: &str, body: &[u8], may: &(dyn Fn(&Node) -> bool + Sync), props: &(dyn Fn(&Node) -> Map<String, Value> + Sync)) -> Result<Outcome> {
    let is_file = |n: &Node| !n.collection && !n.is_symlink() && file_share::in_files(&n.path);
    let Some(n) = state.db.dav_node_by_id(p.id, id).await?.filter(is_file) else { return Ok(Outcome::Gone) };
    if !may(&n) {
        return Ok(Outcome::Changed);
    }
    let size = body.len() as i64;
    let now = state.db.dav_principal_by_id(p.id).await?.unwrap_or_else(|| p.clone());
    if now.quota_bytes > 0 && now.used_bytes - n.size + size > now.quota_bytes {
        return Ok(Outcome::OverQuota);
    }
    let blob = write_blob(state, p.id, "files", &n.path, body).await?;
    let new = Content { blob: &blob, size, etag: &etag_of(body), ctype };
    let done = state.db.dav_replace(p.id, id, &new, &|n| is_file(n) && may(n), props).await;
    let Ok(Some(old)) = done else {
        delete_blob(state, "files", &blob).await;
        done?;
        return Ok(Outcome::Changed);
    };
    delete_blob(state, "files", &old.blob).await;
    state.db.dav_usage(p.id, size - old.size).await?;
    record_change(state, p.id, &old.path, false).await;
    Ok(Outcome::Done(old.resource_id))
}
