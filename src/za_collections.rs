//! Zero-access calendars, task lists, notes and address books beyond their
//! objects (which `src/za.rs` seals): what else about them stays private.
//!
//! - **Collection properties.** A collection's name, colour, description
//!   and time zone ([`SEALED_PROPS`]) are kept sealed, each on its own, in
//!   the format of a sealed DAV object (`PZD1` to the service key, `PZD2` to
//!   the collection's folder key, so the people it's shared with open them
//!   too); the plaintext is the property's text. Pinal's apps seal them on
//!   the device (`sealedProps` on `/v1/dav/za/collections`); with
//!   `sealProps` on (`/v1/dav/za/settings`), what's written in plaintext is
//!   sealed as it arrives (from older apps, and CalDAV and CardDAV in Open
//!   mode). A sealed property stays sealed. In Open mode they're opened as
//!   collections load ([`open_props`]), so CalDAV and CardDAV clients see
//!   them as usual; every write seals them again ([`seal_props`]).
//! - **Object kinds.** Calendar objects of zero-access accounts are indexed
//!   as `VCALENDAR` ([`hidden_comp`]): whether one is an event, a task or a
//!   note isn't kept readable.
//! - **Published free/busy.** In Private mode the server can't read when
//!   someone is busy. The app may publish its busy periods (times and busy
//!   types only, [`Published`]), which free/busy lookups and JMAP
//!   Principal/getAvailability then answer from (`dav::schedule::busy_of`).
//! - **Sharing.** An owner shares a calendar or address book with another
//!   zero-access account by sealing the collection's folder private key to
//!   that account's service key on the device ([`share_label`]); the server
//!   keeps the sealed key and lets the sharee read (and, with write rights,
//!   store) the collection's sealed objects. It never holds the folder key.
use crate::db::Db;
use crate::state::State;
use crate::za::{self, MailKey, SealKey};
use anyhow::{Context, Result};
use crate::time::Utc;
use serde_json::{json, Map, Value};
use sqlx::Row;

// ── Collection properties ────────────────────────────────────────────────────

/// Collection properties kept sealed: (stored key, the name the ciphertext
/// routes use for it).
pub const SEALED_PROPS: &[(&str, &str)] = &[("displayname", "name"), ("color", "color"), ("description", "description"), ("timezone", "timeZone"), ("timezone_id", "timeZoneId")];

/// The stored property holding the sealed ones:
/// `{"account": <id>, "props": {<key>: <base64url PZD1/PZD2>}}`.
pub const SEALED: &str = "za_sealed";
/// In memory only, never stored: the sealed properties a load opened, with
/// the text each opened to (their plaintext sits beside them under their
/// own keys), so a write tells a removed or changed one from one kept.
pub const OPENED: &str = "za_opened";

/// The ciphertext routes' name for a sealed property's key.
pub fn api_name(key: &str) -> Option<&'static str> {
    SEALED_PROPS.iter().find(|(k, _)| *k == key).map(|(_, a)| *a)
}

/// The stored key for a ciphertext routes' property name.
pub fn prop_key(api: &str) -> Option<&'static str> {
    SEALED_PROPS.iter().find(|(_, a)| *a == api).map(|(k, _)| *k)
}

/// The sealed properties as stored (key → base64url sealed object).
pub fn sealed_values(props: &Map<String, Value>) -> Option<&Map<String, Value>> {
    props.get(SEALED)?.get("props")?.as_object()
}

/// Opens a collection's sealed properties with the account's keys held in
/// memory (Open mode), putting their plaintext beside them; with the keys
/// locked, nothing changes. Called as collections load.
pub fn open_props(props: &mut Map<String, Value>) {
    let Some(s) = props.get(SEALED) else { return };
    let Some(account) = s.get("account").and_then(Value::as_i64) else { return };
    if !za::is_unlocked(account) && !crate::za_dav_shares::holds(account) {
        return;
    }
    let Some(values) = s.get("props").and_then(Value::as_object) else { return };
    let mut opened = Map::new();
    for (k, v) in values {
        let Some(data) = v.as_str().and_then(|b| za::unb64(b).ok()) else { continue };
        if let Some(text) = za::peek_open_dav(account, &data).and_then(|p| String::from_utf8(p).ok()) {
            opened.insert(k.clone(), json!(text));
        }
    }
    if opened.is_empty() {
        return;
    }
    for (k, v) in &opened {
        props.insert(k.clone(), v.clone());
    }
    props.insert(OPENED.into(), Value::Object(opened));
}

/// Sets (Some) or removes (None) one sealed property as an app sealed it,
/// dropping any plaintext of it, so [`seal_props`] keeps it as it is.
pub fn set_sealed(props: &mut Map<String, Value>, account: i64, key: &str, sealed: Option<String>) {
    props.remove(key);
    if let Some(Value::Object(o)) = props.get_mut(OPENED) {
        o.remove(key);
    }
    let mut values = sealed_values(props).cloned().unwrap_or_default();
    match sealed {
        Some(s) => values.insert(key.to_string(), json!(s)),
        None => values.remove(key),
    };
    store_sealed(props, account, values);
}

fn store_sealed(props: &mut Map<String, Value>, account: i64, values: Map<String, Value>) {
    if values.is_empty() {
        props.remove(SEALED);
    } else {
        props.insert(SEALED.into(), json!({"account": account, "props": values}));
    }
}

/// Whether the account seals collection properties written in plaintext.
pub async fn seal_props_on(db: &Db, account: i64) -> Result<bool> {
    let r = sqlx::query("SELECT seal_props FROM za_dav_settings WHERE account_id = $1").bind(account).fetch_optional(&db.pool).await?;
    Ok(r.is_some_and(|r| r.get::<i64, _>(0) != 0))
}

pub async fn set_seal_props(db: &Db, account: i64, on: bool) -> Result<()> {
    let _g = db.wl().await;
    sqlx::query(
        "INSERT INTO za_dav_settings (account_id, seal_props, updated) VALUES ($1, $2, $3)
         ON CONFLICT (account_id) DO UPDATE SET seal_props = excluded.seal_props, updated = excluded.updated",
    )
    .bind(account)
    .bind(on as i64)
    .bind(crate::util::now())
    .execute(&db.pool)
    .await?;
    Ok(())
}

/// What collection `node` (None: not made yet) has its properties sealed to:
/// its folder key when one is in use (so the people it's shared with open
/// them), else the service key.
async fn props_target(db: &Db, account: i64, mail: &MailKey, node: Option<i64>) -> Result<SealKey> {
    match node {
        Some(id) => za::seal_target_folder_db(db, account, mail, &za::collection_folder(id)).await,
        None => Ok(SealKey::service(mail)),
    }
}

/// Before a collection's properties are stored (collection `node` of
/// `principal`; None when it's being made): for a zero-access account,
/// seals what should be sealed. A property already sealed is sealed again
/// when its text changed; one written in plaintext is sealed when the
/// account seals properties or it was sealed before; one that was opened
/// and is gone now is removed. The in-memory [`OPENED`] never goes in.
pub async fn seal_props(db: &Db, principal: i64, node: Option<i64>, props: &mut Map<String, Value>) -> Result<()> {
    let opened = match props.remove(OPENED) {
        Some(Value::Object(o)) => o,
        _ => Map::new(),
    };
    let Some(account) = db.dav_za_account(principal).await? else { return Ok(()) };
    let Some(mail) = za::stored_key_db(db, account).await? else { return Ok(()) };
    let opt_in = seal_props_on(db, account).await?;
    let mut values = sealed_values(props).cloned().unwrap_or_default();
    let mut target: Option<SealKey> = None;
    for (key, _) in SEALED_PROPS {
        let text = props.get(*key).and_then(Value::as_str).map(str::to_owned);
        match text {
            // Unchanged since it was opened: the sealed value stays.
            Some(t) if values.contains_key(*key) && opened.get(*key).and_then(Value::as_str) == Some(t.as_str()) => {
                props.remove(*key);
            }
            Some(t) if opt_in || values.contains_key(*key) || opened.contains_key(*key) => {
                let to = match &target {
                    Some(t) => t.clone(),
                    None => target.insert(props_target(db, account, &mail, node).await?).clone(),
                };
                values.insert(key.to_string(), json!(za::b64(&za::seal_dav(&to, t.as_bytes())?)));
                props.remove(*key);
            }
            Some(_) => {}
            None if opened.contains_key(*key) => {
                values.remove(*key);
            }
            None => {}
        }
    }
    store_sealed(props, account, values);
    Ok(())
}

/// A collection's stored properties, as stored (not opened).
async fn raw_props(db: &Db, node: i64) -> Result<Option<(String, Map<String, Value>)>> {
    let r = sqlx::query("SELECT props FROM dav_nodes WHERE id = $1 AND collection = 1").bind(node).fetch_optional(&db.pool).await?;
    Ok(r.map(|r| {
        let text: String = r.get(0);
        let props = serde_json::from_str(&text).unwrap_or_default();
        (text, props)
    }))
}

/// Stores a collection's properties if no one changed them meanwhile.
async fn replace_props(db: &Db, node: i64, before: &str, props: &Map<String, Value>) -> Result<bool> {
    let _g = db.wl().await;
    let r = sqlx::query("UPDATE dav_nodes SET props = $1 WHERE id = $2 AND props = $3").bind(Value::Object(props.clone()).to_string()).bind(node).bind(before).execute(&db.pool).await?;
    Ok(r.rows_affected() > 0)
}

/// Seals the plaintext properties of all the account's calendars and
/// address books (when it turns `sealProps` on). Returns how many changed.
pub async fn seal_all_props(state: &State, account: i64) -> Result<usize> {
    let Some(p) = state.db.dav_principal_for_account(account).await? else { return Ok(0) };
    let ids: Vec<i64> = sqlx::query("SELECT id FROM dav_nodes WHERE principal_id = $1 AND collection = 1").bind(p.id).fetch_all(&state.db.pool).await?.iter().map(|r| r.get(0)).collect();
    let mut n = 0;
    for id in ids {
        let Some((before, mut props)) = raw_props(&state.db, id).await? else { continue };
        let was = props.clone();
        seal_props(&state.db, p.id, Some(id), &mut props).await?;
        if props != was && replace_props(&state.db, id, &before, &props).await? {
            n += 1;
            state.hub.notify_dav(p.id);
        }
    }
    Ok(n)
}

/// In Open mode: reseals a collection's sealed properties to `to` (its
/// folder key once one is proven, the new service key after a rotation),
/// with the account's keys held. Returns whether any changed.
pub async fn reseal_props(state: &State, account: i64, node: i64, to: &SealKey) -> Result<bool> {
    let Some((before, mut props)) = raw_props(&state.db, node).await? else { return Ok(false) };
    let Some(values) = sealed_values(&props).cloned() else { return Ok(false) };
    let mut changed = false;
    let mut out = values.clone();
    for (k, v) in &values {
        let Some(data) = v.as_str().and_then(|b| za::unb64(b).ok()) else { continue };
        if let Some(rekeyed) = za::rekey_dav(account, &data, to)? {
            out.insert(k.clone(), json!(za::b64(&rekeyed)));
            changed = true;
        }
    }
    if !changed {
        return Ok(false);
    }
    store_sealed(&mut props, account, out);
    replace_props(&state.db, node, &before, &props).await
}

/// Whether every sealed property of a collection is sealed to `to`.
pub fn props_sealed_to(props: &Map<String, Value>, to: &za::KeyRef) -> bool {
    sealed_values(props).is_none_or(|v| v.values().all(|s| s.as_str().and_then(|b| za::unb64(b).ok()).and_then(|d| za::dav_key_ref(&d).ok()).is_some_and(|k| k == *to)))
}

// ── Object kinds ─────────────────────────────────────────────────────────────

/// The component a zero-access account's calendar object is indexed as:
/// `VCALENDAR` for events, tasks and notes alike.
pub fn hidden_comp(comp: &str) -> &str {
    if ["VEVENT", "VTODO", "VJOURNAL"].iter().any(|c| comp.eq_ignore_ascii_case(c)) {
        "VCALENDAR"
    } else {
        comp
    }
}

/// Indexes a principal's calendar objects as `VCALENDAR` (when it turns
/// zero-access, and at start for those that already were).
pub async fn hide_comps(db: &Db, principal: Option<i64>) -> Result<()> {
    let _g = db.wl().await;
    match principal {
        Some(p) => sqlx::query("UPDATE dav_nodes SET comp = 'VCALENDAR' WHERE principal_id = $1 AND comp IN ('VEVENT', 'VTODO', 'VJOURNAL')").bind(p).execute(&db.pool).await?,
        None => {
            sqlx::query(
                "UPDATE dav_nodes SET comp = 'VCALENDAR' WHERE comp IN ('VEVENT', 'VTODO', 'VJOURNAL') AND principal_id IN
                 (SELECT p.id FROM dav_principals p JOIN za_accounts z ON z.account_id = p.account_id)",
            )
            .execute(&db.pool)
            .await?
        }
    };
    Ok(())
}

// ── Published free/busy ──────────────────────────────────────────────────────

/// Most busy periods one publication holds.
pub const MAX_PERIODS: usize = 10_000;
/// The longest stretch one publication covers.
pub const MAX_SPAN_DAYS: i64 = 400;
/// The busy types a period may have (RFC 5545 3.2.9).
pub const BUSY_TYPES: [&str; 3] = ["BUSY", "BUSY-TENTATIVE", "BUSY-UNAVAILABLE"];

/// Busy periods an app published for its account: the stretch it covers
/// and, within it, when the account is busy (Unix seconds).
#[derive(Debug, Clone, PartialEq)]
pub struct Published {
    pub start: i64,
    pub end: i64,
    pub busy: Vec<(i64, i64, String)>,
    pub updated: i64,
}

impl Published {
    /// Checks and tidies a publication: a stretch of at most
    /// [`MAX_SPAN_DAYS`], at most [`MAX_PERIODS`] periods of known types,
    /// each clipped to the stretch, sorted, overlapping ones of a type merged.
    pub fn new(start: i64, end: i64, periods: Vec<(i64, i64, String)>) -> Result<Self, &'static str> {
        if end <= start || end - start > MAX_SPAN_DAYS * 86_400 {
            return Err("end must be after start, and at most 400 days after it.");
        }
        if periods.len() > MAX_PERIODS {
            return Err("At most 10000 busy periods.");
        }
        let mut busy = Vec::with_capacity(periods.len());
        for (s, e, t) in periods {
            if e <= s {
                return Err("Each busy period ends after it starts.");
            }
            if !BUSY_TYPES.contains(&t.as_str()) {
                return Err("type is BUSY, BUSY-TENTATIVE or BUSY-UNAVAILABLE.");
            }
            let (s, e) = (s.max(start), e.min(end));
            if s < e {
                busy.push((s, e, t));
            }
        }
        busy.sort();
        let mut merged: Vec<(i64, i64, String)> = Vec::with_capacity(busy.len());
        for (s, e, t) in busy {
            match merged.iter_mut().rev().find(|m| m.2 == t) {
                Some(m) if s <= m.1 => m.1 = m.1.max(e),
                _ => merged.push((s, e, t)),
            }
        }
        merged.sort();
        Ok(Published { start, end, busy: merged, updated: crate::util::now() })
    }

    /// The periods within [rs, re), clipped to it.
    pub fn within(&self, rs: Utc, re: Utc) -> Vec<(Utc, Utc, String)> {
        let (rs, re) = (rs.timestamp(), re.timestamp());
        self.busy
            .iter()
            .filter(|(s, e, _)| *s < re && *e > rs)
            .map(|(s, e, t)| (Utc::from_timestamp((*s).max(rs)), Utc::from_timestamp((*e).min(re)), t.clone()))
            .collect()
    }
}

pub async fn published(db: &Db, account: i64) -> Result<Option<Published>> {
    let Some(r) = sqlx::query("SELECT range_start, range_end, periods, updated FROM za_freebusy WHERE account_id = $1").bind(account).fetch_optional(&db.pool).await? else {
        return Ok(None);
    };
    let busy: Vec<(i64, i64, String)> = serde_json::from_str(&r.get::<String, _>(2)).context("published free/busy")?;
    Ok(Some(Published { start: r.get(0), end: r.get(1), busy, updated: r.get(3) }))
}

pub async fn publish(db: &Db, account: i64, p: &Published) -> Result<()> {
    let _g = db.wl().await;
    sqlx::query(
        "INSERT INTO za_freebusy (account_id, range_start, range_end, periods, updated) VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (account_id) DO UPDATE SET range_start = excluded.range_start, range_end = excluded.range_end, periods = excluded.periods, updated = excluded.updated",
    )
    .bind(account)
    .bind(p.start)
    .bind(p.end)
    .bind(serde_json::to_string(&p.busy)?)
    .bind(p.updated)
    .execute(&db.pool)
    .await?;
    Ok(())
}

pub async fn withdraw(db: &Db, account: i64) -> Result<bool> {
    let _g = db.wl().await;
    Ok(sqlx::query("DELETE FROM za_freebusy WHERE account_id = $1").bind(account).execute(&db.pool).await?.rows_affected() > 0)
}

// ── Sharing ──────────────────────────────────────────────────────────────────

/// HPKE info of a collection's folder private key sealed to a sharee.
pub const SHARE_INFO: &str = "pinal-za/v1 folder-share";
/// Most people one collection is shared with.
pub const MAX_SHAREES: usize = 100;

/// The AAD a folder private key is sealed to a sharee with: who shares it,
/// which folder key, with whom, to which of the sharee's service keys.
pub fn share_label(owner: i64, folder: &str, version: u64, sharee: i64, sharee_version: u64) -> String {
    format!("folder-share:{owner}:{folder}:{version}:{sharee}:{sharee_version}")
}

/// Seals a folder private key to a sharee's service key (what the owner's
/// app does on the device).
pub fn seal_share(sharee_public: &[u8; 32], folder_private: &[u8; 32], label: &str) -> Result<Vec<u8>> {
    za::seal(sharee_public, folder_private, SHARE_INFO, label)
}

/// Opens a folder private key sealed to the sharee (on the sharee's device).
pub fn open_share(sharee_private: &[u8; 32], sealed: &[u8], label: &str) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    za::open(sharee_private, sealed, SHARE_INFO, label)
}

/// A collection shared with another zero-access account.
#[derive(Debug, Clone, PartialEq)]
pub struct Share {
    pub id: i64,
    pub owner: i64,
    pub collection: i64,
    pub sharee: i64,
    /// `read` or `write`.
    pub rights: String,
    pub keys: Vec<ShareKey>,
}

impl Share {
    pub fn may_write(&self) -> bool {
        self.rights == "write"
    }
}

/// One folder key version of a shared collection, sealed to the sharee.
#[derive(Debug, Clone, PartialEq)]
pub struct ShareKey {
    /// The folder key's version.
    pub version: u64,
    /// The sharee's service key version it's sealed to.
    pub sharee_version: u64,
    /// The sealed folder private key (base64url).
    pub sealed: String,
}

async fn shares_where(db: &Db, column: &str, value: i64) -> Result<Vec<Share>> {
    let sql = format!("SELECT id, owner_account, collection_id, sharee_account, rights FROM za_shares WHERE {column} = $1 ORDER BY id");
    let rows = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(value).fetch_all(&db.pool).await?;
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let id: i64 = r.get(0);
        let keys = sqlx::query("SELECT version, sharee_version, sealed FROM za_share_keys WHERE share_id = $1 ORDER BY version")
            .bind(id)
            .fetch_all(&db.pool)
            .await?
            .iter()
            .map(|k| ShareKey { version: k.get::<i64, _>(0) as u64, sharee_version: k.get::<i64, _>(1) as u64, sealed: k.get(2) })
            .collect();
        out.push(Share { id, owner: r.get(1), collection: r.get(2), sharee: r.get(3), rights: r.get(4), keys });
    }
    Ok(out)
}

/// The people a collection is shared with.
pub async fn shares_of(db: &Db, collection: i64) -> Result<Vec<Share>> {
    shares_where(db, "collection_id", collection).await
}

/// The collections shared with an account.
pub async fn shared_with(db: &Db, sharee: i64) -> Result<Vec<Share>> {
    shares_where(db, "sharee_account", sharee).await
}

/// The owner's DAV principal for a share the server should honour: sharing
/// is on, both accounts are still zero-access, the owner is active, and the
/// collection is still the owner's. `None` otherwise.
pub(crate) async fn usable_share(state: &State, share: &Share) -> Result<Option<i64>> {
    if !state.settings().dav.sharing || !za::is_zero_access(state, share.owner).await || !za::is_zero_access(state, share.sharee).await {
        return Ok(None);
    }
    if !state.db.get_account(share.owner).await?.is_some_and(|a| a.active) {
        return Ok(None);
    }
    let Some(p) = state.db.dav_principal_for_account(share.owner).await?.filter(|p| p.active) else { return Ok(None) };
    Ok(state.db.dav_node_by_id(p.id, share.collection).await?.filter(|n| n.collection).map(|_| p.id))
}

/// A collection's share with one account.
pub async fn share(db: &Db, collection: i64, sharee: i64) -> Result<Option<Share>> {
    Ok(shares_of(db, collection).await?.into_iter().find(|s| s.sharee == sharee))
}

/// Shares a collection (or changes its rights) and adds the given folder
/// key versions sealed to the sharee (replacing those versions). Returns
/// whether the share is new.
pub async fn put_share(db: &Db, owner: i64, collection: i64, sharee: i64, rights: &str, keys: &[ShareKey]) -> Result<bool> {
    let mut tx = db.begin().await?;
    let existing: Option<i64> = sqlx::query("SELECT id FROM za_shares WHERE collection_id = $1 AND sharee_account = $2").bind(collection).bind(sharee).fetch_optional(&mut *tx.tx).await?.map(|r| r.get(0));
    let (id, new) = match existing {
        Some(id) => {
            sqlx::query("UPDATE za_shares SET rights = $1 WHERE id = $2").bind(rights).bind(id).execute(&mut *tx.tx).await?;
            (id, false)
        }
        None => {
            let r = sqlx::query("INSERT INTO za_shares (owner_account, collection_id, sharee_account, rights, created_at) VALUES ($1, $2, $3, $4, $5) RETURNING id")
                .bind(owner)
                .bind(collection)
                .bind(sharee)
                .bind(rights)
                .bind(crate::util::now())
                .fetch_one(&mut *tx.tx)
                .await?;
            (r.get::<i64, _>(0), true)
        }
    };
    for k in keys {
        sqlx::query(
            "INSERT INTO za_share_keys (share_id, version, sharee_version, sealed) VALUES ($1, $2, $3, $4)
             ON CONFLICT (share_id, version) DO UPDATE SET sharee_version = excluded.sharee_version, sealed = excluded.sealed",
        )
        .bind(id)
        .bind(k.version as i64)
        .bind(k.sharee_version as i64)
        .bind(&k.sealed)
        .execute(&mut *tx.tx)
        .await?;
    }
    tx.commit().await?;
    Ok(new)
}

/// Stops sharing a collection with an account; whether it was shared.
pub async fn delete_share(db: &Db, collection: i64, sharee: i64) -> Result<bool> {
    let mut tx = db.begin().await?;
    let Some(id) = sqlx::query("SELECT id FROM za_shares WHERE collection_id = $1 AND sharee_account = $2").bind(collection).bind(sharee).fetch_optional(&mut *tx.tx).await?.map(|r| r.get::<i64, _>(0)) else {
        return Ok(false);
    };
    sqlx::query("DELETE FROM za_share_keys WHERE share_id = $1").bind(id).execute(&mut *tx.tx).await?;
    sqlx::query("DELETE FROM za_shares WHERE id = $1").bind(id).execute(&mut *tx.tx).await?;
    tx.commit().await?;
    Ok(true)
}

#[cfg(test)]
#[path = "za_collections_tests.rs"]
mod za_collections_tests;
