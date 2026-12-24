//! Zero-access objects bound into several calendars or address books (RFC
//! 5842) with different folder keys. The object itself is sealed to the
//! owner's service key, which the people a collection is shared with don't
//! have. So its content key is also sealed to the folder key of each
//! collection it's in, kept beside it (`za_dav_extra_keys`), and whoever
//! reaches it through a shared collection gets the same `PZA1` file under a
//! `PZD2` header with that collection's: the format of any other object
//! there. Its owner still gets the object as it's stored.
//!
//! Sealing the content key again takes the plaintext or the owner's open
//! keys, so this covers what the server seals (Open mode, scheduling, the
//! move-over), not an object an app stores in Private mode.
use crate::state::State;
use crate::za::{self, DavReseal, ExtraKey, KeyRef, MailKey, SealKey};
use anyhow::Result;
use sqlx::Row;

/// The folder keys an object bound at `paths` and sealed to `target` is
/// sealed to besides: none unless `target` is the service key.
pub(crate) async fn extra_targets(state: &State, account: i64, mail: &MailKey, principal: i64, target: &SealKey, paths: &[String]) -> Result<Vec<SealKey>> {
    if paths.len() < 2 || target.key.folder().is_some() {
        return Ok(Vec::new());
    }
    let mut out: Vec<SealKey> = Vec::new();
    for path in paths {
        let to = za::dav_target(state, account, mail, principal, std::slice::from_ref(path)).await?;
        if to.key.folder().is_some() && !out.iter().any(|k| k.key == to.key) {
            out.push(to);
        }
    }
    Ok(out)
}

/// Keeps `extra` as the further sealed content keys of `blob`.
pub(crate) async fn store(state: &State, blob: &str, extra: &[ExtraKey]) -> Result<()> {
    if extra.is_empty() {
        return Ok(());
    }
    let mut tx = state.db.begin().await?;
    sqlx::query("DELETE FROM za_dav_extra_keys WHERE blob = $1").bind(blob).execute(&mut *tx.tx).await?;
    for (key, ek) in extra {
        let KeyRef::Folder(folder, version) = key else { continue };
        sqlx::query("INSERT INTO za_dav_extra_keys (blob, folder, version, ek) VALUES ($1, $2, $3, $4)")
            .bind(blob)
            .bind(folder)
            .bind(*version as i64)
            .bind(za::b64(ek))
            .execute(&mut *tx.tx)
            .await?;
    }
    tx.commit().await
}

/// Sees that `blob`'s content key (`data`: the object) is sealed to each of
/// `also`, with the account's keys open.
pub(crate) async fn keep(state: &State, account: i64, blob: &str, data: &[u8], also: &[SealKey]) -> Result<DavReseal> {
    if also.is_empty() {
        return Ok(DavReseal::Already);
    }
    let rows = sqlx::query("SELECT folder, version FROM za_dav_extra_keys WHERE blob = $1").bind(blob).fetch_all(&state.db.pool).await?;
    let have: Vec<KeyRef> = rows.iter().map(|r| KeyRef::Folder(r.get(0), r.get::<i64, _>(1) as u64)).collect();
    if have.len() == also.len() && also.iter().all(|k| have.contains(&k.key)) {
        return Ok(DavReseal::Already);
    }
    let Some(extra) = za::dav_extra_keys(account, data, also)? else { return Ok(DavReseal::Left) };
    store(state, blob, &extra).await?;
    Ok(DavReseal::Resealed)
}

/// The object `data` (stored as `blob`) for someone who reaches it through
/// the shared collection `coll`: under that collection's key when its
/// content key is sealed to it too, else as it is.
pub(crate) async fn for_sharee(state: &State, coll: i64, blob: &str, data: Vec<u8>) -> Result<Vec<u8>> {
    if za::dav_key_ref(&data)?.folder().is_some() {
        return Ok(data);
    }
    let folder = za::collection_folder(coll);
    let Some(r) = sqlx::query("SELECT version, ek FROM za_dav_extra_keys WHERE blob = $1 AND folder = $2").bind(blob).bind(&folder).fetch_optional(&state.db.pool).await? else { return Ok(data) };
    za::dav_under(&data, &KeyRef::Folder(folder, r.get::<i64, _>(0) as u64), &za::unb64(&r.get::<String, _>(1))?)
}

/// The object is gone.
pub(crate) async fn forget(state: &State, blob: &str) -> Result<()> {
    sqlx::query("DELETE FROM za_dav_extra_keys WHERE blob = $1").bind(blob).execute(&state.db.pool).await?;
    Ok(())
}
