//! Calendars and address books zero-access accounts share with each other
//! (src/za_collections.rs), over CalDAV and CardDAV. Live setting
//! `dav.zero_access_sharing`, off by default.
//!
//! Someone signed in with a Pinal app password (Open mode) has their
//! service key open in memory. That opens the folder key the owner's app
//! sealed to them, which opens the shared collection.
//!
//! - **Both in Open mode.** The owner of a Private mode account was told
//!   nothing on this server opens their data, whoever they share it with,
//!   so what they share stays on `/v1/dav/za`.
//! - **For one request.** Shared folder keys are held in the request's own
//!   task ([`scoped`]), never in the process-wide key map: no other request
//!   or background pass can use them, and a share taken back, or either
//!   side leaving Open mode, counts at the next request. While they're held
//!   nothing else of the owner's opens, even if the owner is connected.
//! - **The owner's key, proven.** A folder record's MAC takes the owner's
//!   service key to check. In its place, a shared private key must be the
//!   one whose public half is in the owner's proven record (`verified`:
//!   registered by answering a challenge only their service key opens).
//! - **Writing** needs the key the collection is sealed to now. While that
//!   one isn't shared with them (a rotation, a new version), a sharee with
//!   `write` reads only, rather than sealing to a key being replaced or
//!   storing what they couldn't read back.
use crate::dav::share::Access;
use crate::dav::{Node, Principal};
use crate::state::State;
use crate::za::{self, KeyRef};
use crate::za_collections::{self, open_share, share_label};
use anyhow::Result;
use parking_lot::Mutex;
use sqlx::Row;
use std::cell::{Cell, OnceCell};
use std::collections::HashMap;
use std::future::Future;
use std::sync::Arc;
use zeroize::Zeroizing;

type Key = Zeroizing<[u8; 32]>;

#[derive(Default)]
struct Scope {
    app_password: Cell<bool>,
    shared: OnceCell<Arc<Shared>>,
}

tokio::task_local! {
    static SCOPE: Scope;
}

/// What one owner shares with the person making the request.
struct Shared {
    owner: i64,
    sharee: i64,
    collections: HashMap<i64, Collection>,
    /// Folder keys tried so far, by folder and version.
    opened: Mutex<HashMap<(String, u64), Option<Key>>>,
}

struct Collection {
    section: String,
    writes: bool,
    keys: Vec<SharedKey>,
}

struct SharedKey {
    version: u64,
    sharee_version: u64,
    sealed: String,
    /// The public half in the owner's record.
    public: String,
    /// What the collection is sealed to now.
    current: bool,
}

impl Shared {
    fn open(&self, key: &KeyRef) -> Option<Key> {
        let KeyRef::Folder(folder, version) = key else { return None };
        let at = (folder.clone(), *version);
        if let Some(k) = self.opened.lock().get(&at) {
            return k.clone();
        }
        let k = self.unseal(folder, *version);
        self.opened.lock().insert(at, k.clone());
        k
    }

    fn unseal(&self, folder: &str, version: u64) -> Option<Key> {
        let id: i64 = folder.strip_prefix('c')?.parse().ok()?;
        let k = self.collections.get(&id)?.keys.iter().find(|k| k.version == version)?;
        let mine = za::peek_keys(self.sharee, &KeyRef::Service(k.sharee_version))?;
        let label = share_label(self.owner, folder, version, self.sharee, k.sharee_version);
        let private: Key = Zeroizing::new(za::array32(&open_share(&mine, &za::unb64(&k.sealed).ok()?, &label).ok()?).ok()?);
        (za::public_of(&private)?.as_slice() == za::unb64(&k.public).ok()?).then_some(private)
    }

    fn access(&self, id: i64) -> Option<Access> {
        let c = self.collections.get(&id)?;
        let opens = |k: &&SharedKey| self.open(&KeyRef::Folder(za::collection_folder(id), k.version)).is_some();
        if c.writes && c.keys.iter().filter(|k| k.current).any(|k| opens(&k)) {
            return Some(Access::ReadWrite);
        }
        c.keys.iter().rev().any(|k| opens(&k)).then_some(Access::Read)
    }
}

fn shared() -> Option<Arc<Shared>> {
    SCOPE.try_with(|s| s.shared.get().cloned()).ok().flatten()
}

/// Runs a DAV request with room for the keys shared with whoever makes it.
pub(crate) async fn scoped<F: Future>(request: F) -> F::Output {
    SCOPE.scope(Scope::default(), request).await
}

/// The request's sign-in was a password. For a zero-access account that's
/// an app password; its tokens don't reach what others share with it.
pub(crate) fn signed_in_with_password() {
    let _ = SCOPE.try_with(|s| s.app_password.set(true));
}

fn on(state: &State) -> bool {
    let dav = &state.settings().dav;
    dav.sharing && dav.zero_access_sharing
}

/// Whether `me` may be given what's shared with them in this request.
fn may_open(state: &State, me: &Principal) -> Option<i64> {
    let account = me.account_id?;
    (on(state) && SCOPE.try_with(|s| s.app_password.get()).unwrap_or(false) && za::is_unlocked(account)).then_some(account)
}

/// The account's mail key while it's in Open mode. One that can't be told
/// isn't.
async fn in_open_mode(state: &State, account: i64) -> Option<za::MailKey> {
    let a = state.db.get_account(account).await.ok()??;
    let key = za::mail_key(state, &a).await.ok()??;
    (a.active && key.mode == "open").then_some(key)
}

/// Holds what `owner` shares with `me` for the rest of the request.
pub(crate) async fn enter(state: &State, owner: &Principal, me: &Principal) -> Result<()> {
    let (Some(sharee), Some(account)) = (may_open(state, me), owner.account_id) else { return Ok(()) };
    let rows = sqlx::query(
        "SELECT n.id, n.path, s.rights, k.version, k.sharee_version, k.sealed, f.public_key, f.service_version
         FROM za_shares s JOIN dav_nodes n ON n.id = s.collection_id JOIN za_share_keys k ON k.share_id = s.id
         JOIN za_folders f ON f.account_id = s.owner_account AND f.folder = 'c' || CAST(s.collection_id AS TEXT) AND f.version = k.version
         WHERE s.sharee_account = $1 AND s.owner_account = $2 AND n.principal_id = $3 AND n.collection = 1 AND f.verified = 1
         ORDER BY n.id, k.version",
    )
    .bind(sharee)
    .bind(account)
    .bind(owner.id)
    .fetch_all(&state.db.pool)
    .await?;
    if rows.is_empty() || !owner.active {
        return Ok(());
    }
    let Some(mail) = in_open_mode(state, account).await else { return Ok(()) };
    let sealing = za::active_folders(state, account, mail.version).await?;
    let mut collections: HashMap<i64, Collection> = HashMap::new();
    for r in rows {
        let (id, path, version): (i64, String, u64) = (r.get(0), r.get(1), r.get::<i64, _>(3) as u64);
        let current = sealing.get(&za::collection_folder(id)).is_some_and(|(v, _)| *v == version);
        let c = collections.entry(id).or_insert_with(|| Collection { section: path.split('/').next().unwrap_or("").to_string(), writes: r.get::<String, _>(2) == "write", keys: Vec::new() });
        c.keys.push(SharedKey { version, sharee_version: r.get::<i64, _>(4) as u64, sealed: r.get(5), public: r.get(6), current });
    }
    let found = Arc::new(Shared { owner: account, sharee, collections, opened: Mutex::new(HashMap::new()) });
    let _ = SCOPE.try_with(|s| s.shared.set(found).is_ok());
    Ok(())
}

/// Whether this request holds what `account` shares.
pub(crate) fn holds(account: i64) -> bool {
    shared().is_some_and(|s| s.owner == account)
}

/// A key of `account`'s in a request that holds what they share: only a
/// folder key shared with whoever makes it. `None` in any other request.
pub(crate) fn key(account: i64, key: &KeyRef) -> Option<Option<Key>> {
    shared().filter(|s| s.owner == account).map(|s| s.open(key))
}

/// What the request may do in a collection shared this way.
pub(crate) fn access(collection: &Node) -> Option<Access> {
    shared()?.access(collection.id)
}

/// The owner's collections in a section of their home that the request reads.
pub(crate) fn collections_in(section: &str) -> Vec<i64> {
    let Some(s) = shared() else { return vec![] };
    s.collections.iter().filter(|(id, c)| c.section == section && s.access(**id).is_some()).map(|(id, _)| *id).collect()
}

/// The owners (principals) sharing something in `section` with `me`.
pub(crate) async fn homes(state: &State, me: &Principal, section: &str) -> Result<Vec<Principal>> {
    let Some(sharee) = may_open(state, me) else { return Ok(vec![]) };
    let rows = sqlx::query(
        "SELECT DISTINCT s.owner_account, n.principal_id FROM za_shares s JOIN dav_nodes n ON n.id = s.collection_id
         WHERE s.sharee_account = $1 AND n.collection = 1 AND n.parent = $2 ORDER BY n.principal_id",
    )
    .bind(sharee)
    .bind(section)
    .fetch_all(&state.db.pool)
    .await?;
    let mut out = vec![];
    for r in rows {
        if in_open_mode(state, r.get(0)).await.is_none() {
            continue;
        }
        out.extend(state.db.dav_principal_by_id(r.get(1)).await?.filter(|p| p.active));
    }
    Ok(out)
}

/// Whether one of them shares something with the other this way.
pub(crate) async fn between(state: &State, me: &Principal, other: &Principal) -> bool {
    let (Some(a), Some(b)) = (may_open(state, me), other.account_id) else { return false };
    let shares = sqlx::query("SELECT 1 FROM za_shares WHERE (owner_account = $1 AND sharee_account = $2) OR (owner_account = $2 AND sharee_account = $1) LIMIT 1")
        .bind(a)
        .bind(b)
        .fetch_optional(&state.db.pool)
        .await;
    matches!(shares, Ok(Some(_))) && in_open_mode(state, a).await.is_some() && in_open_mode(state, b).await.is_some()
}

/// Whether `account` may be told that `collection` changed (WebDAV Push
/// says nothing else): it's shared with them this way.
pub(crate) async fn follows(state: &State, account: Option<i64>, collection: i64) -> Result<bool> {
    let Some(account) = account.filter(|_| on(state)) else { return Ok(false) };
    let Some(share) = za_collections::share(&state.db, collection, account).await? else { return Ok(false) };
    Ok(za_collections::usable_share(state, &share).await?.is_some() && in_open_mode(state, share.owner).await.is_some() && in_open_mode(state, share.sharee).await.is_some())
}

/// The object `data` of node `n`, under a key the request holds if there's
/// one (src/za_bindings.rs).
pub(crate) async fn object(state: &State, n: &Node, data: Vec<u8>) -> Result<Vec<u8>> {
    if shared().is_none() {
        return Ok(data);
    }
    match state.db.dav_node(n.principal_id, &n.parent).await? {
        Some(c) => crate::za_bindings::for_sharee(state, c.id, &n.blob, data).await,
        None => Ok(data),
    }
}

/// Whether the request must be refused though its share allows it: the
/// object at `path` is sealed to a key that isn't shared, or it would add
/// an attachment, which is sealed to the owner's service key.
pub(crate) async fn refused(state: &State, owner: &Principal, path: &str, method: &str, query: &str) -> Result<bool> {
    let Some(coll) = crate::dav::share::collection_of(path).filter(|c| c != path) else { return Ok(false) };
    let Some(c) = state.db.dav_node(owner.id, &coll).await? else { return Ok(false) };
    if access(&c).is_none() {
        return Ok(false);
    }
    if query.contains("action=attachment-") {
        return Ok(true);
    }
    if matches!(method, "PROPFIND" | "REPORT") {
        return Ok(false);
    }
    let Some(n) = state.db.dav_node(owner.id, path).await?.filter(|n| !n.collection) else { return Ok(false) };
    let data = object(state, &n, crate::dav::read_stored_blob(state, &n).await?).await?;
    Ok(za::dav_key_ref(&data).is_ok_and(|k| shared().is_none_or(|s| s.open(&k).is_none())))
}

/// The person it's shared with removes it from their calendars.
pub(crate) async fn leave(state: &State, me: &Principal, collection: &Node) -> Result<bool> {
    let Some(account) = me.account_id.filter(|_| access(collection).is_some()) else { return Ok(false) };
    if !za_collections::delete_share(&state.db, collection.id, account).await? {
        return Ok(false);
    }
    state.hub.notify_dav(collection.principal_id);
    state.hub.notify_dav(me.id);
    Ok(true)
}

#[cfg(test)]
#[path = "za_dav_shares_tests.rs"]
mod tests;
