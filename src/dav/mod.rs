//! WebDAV (RFC 4918, class 1/2/3), CalDAV (RFC 4791) and CardDAV
//! (RFC 6352), with sync-collection (RFC 6578), current-user-principal
//! (RFC 5397), quotas (RFC 4331) and extended MKCOL (RFC 5689).
//!
//! Layout under `/dav/`:
//!   principals/<user>/                 principal
//!   calendars/<user>/<calendar>/<x>.ics
//!   addressbooks/<user>/<book>/<x>.vcf
//!   files/<user>/<any path>            plain WebDAV storage
//!
//! The same tree answers at `/remote.php/dav/` too, and files can be
//! shared by public, read-only, expiring links (`/s/<token>`) made through
//! Nextcloud's OCS share API (src/dav/links.rs, src/dav/ocs.rs).
//!
//! A DAV principal is either linked to a mail account (same sign-in; the
//! user name is the address) or standalone (its own user name and
//! password). Files, calendars and contacts each have their own store
//! (`[storage.dav]`), defaulting to the message store's backend.
//! Over HTTPS with `[tls] client_ca`, a verified client certificate signs
//! in as the account it names (src/external.rs).
//!
//! Each `dav_nodes` row is a binding (RFC 5842): a path bound to a
//! resource, `resource_id`. A resource may be bound in several collections
//! (src/dav/bind.rs); its rows then carry the same content, which every
//! write updates in all of them.
pub mod attach;
mod bind;
pub(crate) mod card_parts;
mod copy_across;
mod destination;
pub mod ical;
pub mod rrule;
pub mod rscale;
pub mod imip;
pub(crate) mod invites;
pub mod itip;
pub mod jcal;
pub mod jscal;
mod directory;
pub(crate) mod file_groups;
pub(crate) mod file_share;
mod link_folder;
pub(crate) mod link_kept;
mod link_password;
pub mod links;
pub(crate) mod locks;
pub(crate) mod manage;
mod ocs;
mod order;
mod outside_groups;
pub(crate) mod participant;
pub(crate) mod personal;
mod props;
mod proxy;
pub mod push;
pub(crate) mod recurrence;
pub(crate) mod replace;
mod report;
mod schedule;
pub mod share;
pub(crate) mod symlink;
pub mod tzdist;
pub mod tzrules;

pub use props::{calendar_timezone, default_alarm_text, default_alarms_changed, set_default_alarm};
pub(crate) use bind::MAX_BINDINGS;
pub(crate) use schedule::busy_of;

use crate::blob::Backend;
use crate::config::Config;
use crate::state::State;
use crate::util::now;
use anyhow::Result;
use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, State as AxState};
use axum::http::{header, HeaderMap, HeaderValue, Method, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Router;
use serde_json::{json, Map, Value};
use sqlx::Row;
use std::net::SocketAddr;

pub const DAV: &str = "DAV:";
pub const CS: &str = "http://calendarserver.org/ns/";
pub const APPLE: &str = "http://apple.com/ns/ical/";
pub use ical::{CALDAV, CARDDAV};

// ------------------------------------------------------------------ stores

pub struct Stores {
    pub files: Backend,
    pub calendars: Backend,
    pub contacts: Backend,
    /// The installation's namespace for DAV:resource-id URNs (src/dav/bind.rs).
    pub(crate) resource_ns: tokio::sync::OnceCell<String>,
    /// Who LDAP says is in the groups folders are shared with (src/dav/outside_groups.rs).
    pub(crate) directory: outside_groups::Directory,
}

impl Stores {
    pub fn new(cfg: &Config, db: &crate::db::Db) -> Result<Self> {
        let build = |part: &Option<crate::config::BlobConfig>, name: &str| -> Result<Backend> {
            let c = match part {
                Some(c) => c.clone(),
                None => {
                    // Same kind of store as messages, in its own place.
                    let m = &cfg.storage.messages;
                    let mut c = m.clone();
                    c.path = None;
                    if let Some(s3) = &mut c.s3 {
                        let p = s3.prefix.clone().unwrap_or_default();
                        s3.prefix = Some(format!("{}dav/{name}", if p.is_empty() { String::new() } else { format!("{}/", p.trim_matches('/')) }));
                    }
                    c
                }
            };
            Backend::build(&c.kind, &c.path, &c.s3, cfg.data_path(&format!("dav/{name}")), Some(db))
        };
        Ok(Self {
            files: build(&cfg.storage.dav.files, "files")?,
            calendars: build(&cfg.storage.dav.calendars, "calendars")?,
            contacts: build(&cfg.storage.dav.contacts, "contacts")?,
            resource_ns: Default::default(),
            directory: Default::default(),
        })
    }

    pub fn for_section(&self, section: &str) -> &Backend {
        match section {
            "calendars" => &self.calendars,
            "addressbooks" => &self.contacts,
            _ => &self.files,
        }
    }

    pub fn describe(&self) -> Value {
        json!({"files": self.files.describe(), "calendars": self.calendars.describe(), "contacts": self.contacts.describe()})
    }
}

pub fn backends(state: &State) -> Vec<(String, Backend)> {
    vec![
        ("dav-files".into(), state.dav.files.clone()),
        ("dav-calendars".into(), state.dav.calendars.clone()),
        ("dav-contacts".into(), state.dav.contacts.clone()),
    ]
}

fn is_db(b: &Backend) -> bool {
    matches!(b, Backend::Database(_))
}

// ------------------------------------------------------------------ principals

#[derive(Debug, Clone, serde::Serialize)]
pub struct Principal {
    pub id: i64,
    pub username: String,
    pub account_id: Option<i64>,
    #[serde(skip)]
    pub password_hash: String,
    pub display_name: String,
    pub email: String,
    pub quota_bytes: i64,
    pub used_bytes: i64,
    pub active: bool,
    pub created_at: i64,
}

const P_COLS: &str = "id, username, account_id, password_hash, display_name, email, quota_bytes, used_bytes, active, created_at";

fn principal_from(r: &sqlx::any::AnyRow) -> Result<Principal> {
    Ok(Principal {
        id: r.try_get("id")?,
        username: r.try_get("username")?,
        account_id: r.try_get("account_id")?,
        password_hash: r.try_get("password_hash")?,
        display_name: r.try_get("display_name")?,
        email: r.try_get("email")?,
        quota_bytes: r.try_get("quota_bytes")?,
        used_bytes: r.try_get("used_bytes")?,
        active: r.try_get::<i64, _>("active")? != 0,
        created_at: r.try_get("created_at")?,
    })
}

impl crate::db::Db {
    pub async fn dav_principals(&self) -> Result<Vec<Principal>> {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!("SELECT {P_COLS} FROM dav_principals ORDER BY username"))).fetch_all(&self.pool).await?;
        rows.iter().map(principal_from).collect()
    }
    pub async fn dav_principal(&self, username: &str) -> Result<Option<Principal>> {
        let r = sqlx::query(sqlx::AssertSqlSafe(format!("SELECT {P_COLS} FROM dav_principals WHERE username = $1"))).bind(username.to_ascii_lowercase()).fetch_optional(&self.pool).await?;
        r.as_ref().map(principal_from).transpose()
    }
    pub async fn dav_principal_by_id(&self, id: i64) -> Result<Option<Principal>> {
        let r = sqlx::query(sqlx::AssertSqlSafe(format!("SELECT {P_COLS} FROM dav_principals WHERE id = $1"))).bind(id).fetch_optional(&self.pool).await?;
        r.as_ref().map(principal_from).transpose()
    }
    pub async fn dav_principal_for_account(&self, account_id: i64) -> Result<Option<Principal>> {
        let r = sqlx::query(sqlx::AssertSqlSafe(format!("SELECT {P_COLS} FROM dav_principals WHERE account_id = $1"))).bind(account_id).fetch_optional(&self.pool).await?;
        r.as_ref().map(principal_from).transpose()
    }
    pub async fn create_dav_principal(&self, username: &str, account_id: Option<i64>, password_hash: &str, display: &str, email: &str, quota: i64) -> Result<i64> {
        let _g = self.wl().await;
        let r = sqlx::query(
            "INSERT INTO dav_principals (username, account_id, password_hash, display_name, email, quota_bytes, created_at) VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id",
        )
        .bind(username.to_ascii_lowercase())
        .bind(account_id)
        .bind(password_hash)
        .bind(display)
        .bind(email)
        .bind(quota)
        .bind(now())
        .fetch_one(&self.pool)
        .await?;
        Ok(r.get(0))
    }
    pub async fn update_dav_principal(&self, p: &Principal) -> Result<()> {
        let _g = self.wl().await;
        sqlx::query("UPDATE dav_principals SET account_id=$1, password_hash=$2, display_name=$3, email=$4, quota_bytes=$5, active=$6 WHERE id=$7")
            .bind(p.account_id)
            .bind(&p.password_hash)
            .bind(&p.display_name)
            .bind(&p.email)
            .bind(p.quota_bytes)
            .bind(p.active as i64)
            .bind(p.id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }
    pub async fn delete_dav_principal(&self, id: i64) -> Result<Vec<(String, String)>> {
        // One entry per object: the bindings of a resource share theirs.
        let blobs: Vec<(String, String)> = sqlx::query("SELECT MIN(path), blob FROM dav_nodes WHERE principal_id = $1 AND blob <> '' GROUP BY blob")
            .bind(id)
            .fetch_all(&self.pool)
            .await?
            .iter()
            .map(|r| (r.get::<String, _>(0), r.get::<String, _>(1)))
            .collect();
        let mut tx = self.begin().await?;
        invites::forget_principal(&mut tx, id).await?;
        sqlx::query("DELETE FROM dav_changes WHERE collection_id IN (SELECT id FROM dav_nodes WHERE principal_id = $1)").bind(id).execute(&mut *tx.tx).await?;
        sqlx::query("DELETE FROM dav_nodes WHERE principal_id = $1").bind(id).execute(&mut *tx.tx).await?;
        sqlx::query("DELETE FROM dav_locks WHERE principal_id = $1").bind(id).execute(&mut *tx.tx).await?;
        sqlx::query("DELETE FROM dav_links WHERE principal_id = $1").bind(id).execute(&mut *tx.tx).await?;
        sqlx::query("DELETE FROM dav_principals WHERE id = $1").bind(id).execute(&mut *tx.tx).await?;
        tx.commit().await?;
        Ok(blobs)
    }
    pub(crate) async fn dav_usage(&self, id: i64, delta: i64) -> Result<()> {
        let _g = self.wl().await;
        sqlx::query("UPDATE dav_principals SET used_bytes = CASE WHEN used_bytes + $1 < 0 THEN 0 ELSE used_bytes + $1 END WHERE id = $2")
            .bind(delta)
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }
}

/// The principal of a mail account, created on first use when enabled.
pub async fn principal_for_account(state: &State, acc: &crate::db::Account) -> Result<Option<Principal>> {
    // A standalone DAV account's JMAP account (`jmap_account_of`).
    if acc.id < 0 {
        return Ok(state.db.dav_principal_by_id(-acc.id).await?.filter(|p| p.account_id.is_none()));
    }
    if let Some(p) = state.db.dav_principal_for_account(acc.id).await? {
        return Ok(Some(p));
    }
    let s = state.settings().dav.clone();
    if !s.mail_accounts {
        return Ok(None);
    }
    let quota = (s.default_quota_mb as i64) * 1024 * 1024;
    if state.db.dav_principal(&acc.email).await?.is_some() {
        // A standalone principal already uses this name, unless another
        // request made this account's just now.
        return state.db.dav_principal_for_account(acc.id).await;
    }
    let made = state.db.create_dav_principal(&acc.email, Some(acc.id), "", &acc.display_name, &acc.email, quota).await;
    let p = state.db.dav_principal_for_account(acc.id).await?;
    if p.is_none() {
        made?;
    }
    if let Some(p) = &p {
        ensure_homes(state, p).await?;
    }
    Ok(p)
}

// ------------------------------------------------------------------ nodes

#[derive(Debug, Clone)]
pub struct Node {
    pub id: i64,
    pub principal_id: i64,
    pub path: String,
    pub parent: String,
    pub collection: bool,
    pub kind: String,
    pub blob: String,
    pub size: i64,
    pub etag: String,
    pub ctype: String,
    pub props: Map<String, Value>,
    pub uid: String,
    pub comp: String,
    pub dtstart: Option<i64>,
    pub dtend: Option<i64>,
    pub created_at: i64,
    pub updated_at: i64,
    /// The resource this binding is to (RFC 5842): the same in each of its
    /// bindings, and only in those.
    pub resource_id: i64,
}

impl Node {
    pub fn name(&self) -> &str {
        self.path.rsplit('/').next().unwrap_or("")
    }
    pub fn section(&self) -> &str {
        self.path.split('/').next().unwrap_or("")
    }
    pub fn is_calendar(&self) -> bool {
        self.kind == "calendar"
    }
    pub fn is_addressbook(&self) -> bool {
        self.kind == "addressbook"
    }
    pub fn is_home(&self) -> bool {
        self.kind.ends_with("-home")
    }
    pub fn prop_str(&self, k: &str) -> Option<String> {
        self.props.get(k).and_then(|v| v.as_str()).map(|s| s.to_string())
    }
    /// A calendar whose events count for free/busy only where the owner
    /// attends them (JMAP `includeInAvailability: "attending"`; over CalDAV
    /// it is opaque).
    pub fn attending_only(&self) -> bool {
        self.prop_str(ATTENDING_KEY).as_deref() == Some("attending")
    }
}

/// The default collection among `colls`: the one at the `chosen` path while
/// it's there, else the one made with the account (`builtin`), else the
/// first. Not simply the first: new collections get random names, which
/// may sort before the built-in one.
pub fn pick_default<'a>(colls: &'a [Node], chosen: Option<&str>, builtin: &str) -> Option<&'a Node> {
    chosen.and_then(|c| colls.iter().find(|n| n.path == c)).or_else(|| colls.iter().find(|n| n.path == builtin)).or_else(|| colls.first())
}

/// The calendar property that holds `includeInAvailability: "attending"`.
pub const ATTENDING_KEY: &str = "include_in_availability";

const N_COLS: &str = "id, principal_id, path, parent, collection, kind, blob, size, etag, ctype, props, uid, comp, dtstart, dtend, created_at, updated_at, resource_id";

fn node_from(r: &sqlx::any::AnyRow) -> Result<Node> {
    let props: String = r.try_get("props")?;
    let id: i64 = r.try_get("id")?;
    let resource: i64 = r.try_get("resource_id")?;
    let collection = r.try_get::<i64, _>("collection")? != 0;
    let mut props: Map<String, Value> = serde_json::from_str(&props).unwrap_or_default();
    if collection {
        // Zero-access: sealed names and colours open with the keys held (Open mode).
        crate::za_collections::open_props(&mut props);
    }
    Ok(Node {
        id,
        resource_id: if resource == 0 { id } else { resource },
        principal_id: r.try_get("principal_id")?,
        path: r.try_get("path")?,
        parent: r.try_get("parent")?,
        collection,
        kind: r.try_get("kind")?,
        blob: r.try_get("blob")?,
        size: r.try_get("size")?,
        etag: r.try_get("etag")?,
        ctype: r.try_get("ctype")?,
        props,
        uid: r.try_get("uid")?,
        comp: r.try_get("comp")?,
        dtstart: r.try_get("dtstart")?,
        dtend: r.try_get("dtend")?,
        created_at: r.try_get("created_at")?,
        updated_at: r.try_get("updated_at")?,
    })
}

pub(crate) fn parent_of(path: &str) -> String {
    path.rsplit_once('/').map(|(p, _)| p.to_string()).unwrap_or_default()
}

pub struct NewNode<'a> {
    pub path: &'a str,
    pub collection: bool,
    pub kind: &'a str,
    pub blob: &'a str,
    pub size: i64,
    pub etag: &'a str,
    pub ctype: &'a str,
    pub props: &'a Map<String, Value>,
    pub uid: &'a str,
    pub comp: &'a str,
    pub dtstart: Option<i64>,
    pub dtend: Option<i64>,
}

impl crate::db::Db {
    pub async fn dav_node(&self, principal: i64, path: &str) -> Result<Option<Node>> {
        let r = sqlx::query(sqlx::AssertSqlSafe(format!("SELECT {N_COLS} FROM dav_nodes WHERE principal_id = $1 AND path = $2"))).bind(principal).bind(path).fetch_optional(&self.pool).await?;
        r.as_ref().map(node_from).transpose()
    }
    pub async fn dav_node_by_id(&self, principal: i64, id: i64) -> Result<Option<Node>> {
        let r = sqlx::query(sqlx::AssertSqlSafe(format!("SELECT {N_COLS} FROM dav_nodes WHERE principal_id = $1 AND id = $2"))).bind(principal).bind(id).fetch_optional(&self.pool).await?;
        r.as_ref().map(node_from).transpose()
    }
    pub async fn dav_node_by_any_id(&self, id: i64) -> Result<Option<Node>> {
        let r = sqlx::query(sqlx::AssertSqlSafe(format!("SELECT {N_COLS} FROM dav_nodes WHERE id = $1"))).bind(id).fetch_optional(&self.pool).await?;
        r.as_ref().map(node_from).transpose()
    }
    pub async fn dav_children(&self, principal: i64, parent: &str) -> Result<Vec<Node>> {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!("SELECT {N_COLS} FROM dav_nodes WHERE principal_id = $1 AND parent = $2 ORDER BY path"))).bind(principal).bind(parent).fetch_all(&self.pool).await?;
        rows.iter().map(node_from).collect()
    }
    /// Up to `limit` children of `parent` whose paths sort after `after`,
    /// in path order (a page of a collection's members).
    pub async fn dav_children_page(&self, principal: i64, parent: &str, after: &str, limit: i64) -> Result<Vec<Node>> {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!("SELECT {N_COLS} FROM dav_nodes WHERE principal_id = $1 AND parent = $2 AND path > $3 ORDER BY path LIMIT $4")))
            .bind(principal)
            .bind(parent)
            .bind(after)
            .bind(limit)
            .fetch_all(&self.pool)
            .await?;
        rows.iter().map(node_from).collect()
    }
    /// The node and everything below it.
    pub async fn dav_subtree(&self, principal: i64, path: &str) -> Result<Vec<Node>> {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!("SELECT {N_COLS} FROM dav_nodes WHERE principal_id = $1 AND (path = $2 OR path LIKE $3 ESCAPE '\\') ORDER BY path")))
            .bind(principal)
            .bind(path)
            .bind(format!("{}/%", like_escape(path)))
            .fetch_all(&self.pool)
            .await?;
        rows.iter().map(node_from).filter(|n| n.as_ref().map(|n| n.path == path || n.path.starts_with(&format!("{path}/"))).unwrap_or(true)).collect()
    }
    pub async fn dav_by_uid(&self, principal: i64, parent: &str, uid: &str) -> Result<Option<Node>> {
        let uid = self.dav_uid_key(principal, uid).await?;
        let r = sqlx::query(sqlx::AssertSqlSafe(format!("SELECT {N_COLS} FROM dav_nodes WHERE principal_id = $1 AND parent = $2 AND uid = $3"))).bind(principal).bind(parent).bind(uid).fetch_optional(&self.pool).await?;
        r.as_ref().map(node_from).transpose()
    }
    /// The zero-access account a principal belongs to, if it is one.
    pub async fn dav_za_account(&self, principal: i64) -> Result<Option<i64>> {
        Ok(sqlx::query("SELECT p.account_id FROM dav_principals p JOIN za_accounts z ON z.account_id = p.account_id WHERE p.id = $1")
            .bind(principal)
            .fetch_optional(&self.pool)
            .await?
            .and_then(|r| r.try_get::<Option<i64>, _>(0).ok().flatten()))
    }
    /// A UID as the index keeps it: hashed for zero-access accounts.
    pub async fn dav_uid_key(&self, principal: i64, uid: &str) -> Result<String> {
        if uid.is_empty() || uid.starts_with("z:") {
            return Ok(uid.to_string());
        }
        Ok(match self.dav_za_account(principal).await? {
            Some(acc) => crate::za::hash_uid(acc, uid),
            None => uid.to_string(),
        })
    }
    /// Insert or replace a node; returns its id.
    pub async fn dav_put(&self, principal: i64, n: &NewNode<'_>) -> Result<i64> {
        self.dav_put_as(principal, n, None).await
    }
    /// Insert or replace a node; returns its id. A new node is a binding of
    /// `resource` (a MOVE keeps the resource) or a resource of its own; a
    /// replaced one stays a binding of its resource. The content written
    /// is the resource's, so every binding of it gets it (RFC 5842 2).
    pub async fn dav_put_as(&self, principal: i64, n: &NewNode<'_>, resource: Option<i64>) -> Result<i64> {
        // Zero-access accounts: no readable UIDs, times or kinds in the index,
        // and collections' names and colours sealed (src/za_collections.rs).
        let za = if n.collection { None } else { self.dav_za_account(principal).await? };
        let hashed;
        let n = match za {
            Some(acc) => {
                hashed = if n.uid.starts_with("z:") { n.uid.to_string() } else { crate::za::hash_uid(acc, n.uid) };
                &NewNode { uid: &hashed, dtstart: None, dtend: None, comp: crate::za_collections::hidden_comp(n.comp), ..*n }
            }
            None => n,
        };
        let t = now();
        let mut props = n.props.clone();
        if za.is_some() {
            props.remove(card_parts::KEPT);
        }
        if n.collection {
            let existing: Option<i64> = sqlx::query("SELECT id FROM dav_nodes WHERE principal_id = $1 AND path = $2").bind(principal).bind(n.path).fetch_optional(&self.pool).await?.map(|r| r.get(0));
            crate::za_collections::seal_props(self, principal, existing, &mut props).await?;
        }
        let props = Value::Object(props).to_string();
        let mut tx = self.begin().await?;
        if !n.collection {
            // Every binding gets the new content: none may be added meanwhile
            // with the old one (src/dav/bind.rs `dav_lock_resources`).
            let current: Option<i64> = sqlx::query("SELECT resource_id FROM dav_nodes WHERE principal_id = $1 AND path = $2")
                .bind(principal)
                .bind(n.path)
                .fetch_optional(&mut *tx.tx)
                .await?
                .map(|r| r.get(0));
            let mut lock: Vec<i64> = current.into_iter().chain(resource).filter(|r| *r > 0).collect();
            lock.sort_unstable();
            lock.dedup();
            self.dav_lock_resources(&mut tx.tx, &lock).await?;
        }
        sqlx::query(
            "INSERT INTO dav_nodes (principal_id, path, parent, collection, kind, blob, size, etag, ctype, props, uid, comp, dtstart, dtend, created_at, updated_at, resource_id)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$15,$16)
             ON CONFLICT (principal_id, path) DO UPDATE SET collection = excluded.collection, kind = excluded.kind, blob = excluded.blob,
             size = excluded.size, etag = excluded.etag, ctype = excluded.ctype, props = excluded.props, uid = excluded.uid, comp = excluded.comp,
             dtstart = excluded.dtstart, dtend = excluded.dtend, updated_at = excluded.updated_at",
        )
        .bind(principal)
        .bind(n.path)
        .bind(parent_of(n.path))
        .bind(n.collection as i64)
        .bind(n.kind)
        .bind(n.blob)
        .bind(n.size)
        .bind(n.etag)
        .bind(n.ctype)
        .bind(&props)
        .bind(n.uid)
        .bind(n.comp)
        .bind(n.dtstart)
        .bind(n.dtend)
        .bind(t)
        .bind(resource.unwrap_or(0))
        .execute(&mut *tx.tx)
        .await?;
        let r = sqlx::query("SELECT id, resource_id FROM dav_nodes WHERE principal_id = $1 AND path = $2").bind(principal).bind(n.path).fetch_one(&mut *tx.tx).await?;
        let id: i64 = r.get(0);
        let mut rid: i64 = r.get(1);
        if rid == 0 {
            sqlx::query("UPDATE dav_nodes SET resource_id = $1 WHERE id = $1").bind(id).execute(&mut *tx.tx).await?;
            rid = id;
        }
        if !n.collection {
            sqlx::query(
                "UPDATE dav_nodes SET blob = $1, size = $2, etag = $3, ctype = $4, props = $5, uid = $6, comp = $7, dtstart = $8, dtend = $9, updated_at = $10
                 WHERE resource_id = $11 AND id <> $12",
            )
            .bind(n.blob)
            .bind(n.size)
            .bind(n.etag)
            .bind(n.ctype)
            .bind(&props)
            .bind(n.uid)
            .bind(n.comp)
            .bind(n.dtstart)
            .bind(n.dtend)
            .bind(t)
            .bind(rid)
            .bind(id)
            .execute(&mut *tx.tx)
            .await?;
        }
        tx.commit().await?;
        Ok(id)
    }
    /// A principal's own choices for the collections they see (JMAP
    /// isSubscribed/isVisible, and personal.rs), by node id: one query on the primary key.
    pub async fn dav_user_props(&self, principal: i64) -> Result<std::collections::HashMap<i64, Map<String, Value>>> {
        let rows = sqlx::query("SELECT node_id, props FROM dav_user_props WHERE principal_id = $1").bind(principal).fetch_all(&self.pool).await?;
        Ok(rows
            .iter()
            .filter_map(|r| {
                let props: Map<String, Value> = serde_json::from_str(&r.get::<String, _>(1)).ok()?;
                Some((r.get::<i64, _>(0), props))
            })
            .collect())
    }
    /// Keep a principal's choices for a collection; none removes the row.
    pub async fn dav_set_user_props(&self, principal: i64, node: i64, props: &Map<String, Value>) -> Result<()> {
        let _g = self.wl().await;
        if props.is_empty() {
            sqlx::query("DELETE FROM dav_user_props WHERE principal_id = $1 AND node_id = $2").bind(principal).bind(node).execute(&self.pool).await?;
        } else {
            sqlx::query("INSERT INTO dav_user_props (principal_id, node_id, props) VALUES ($1, $2, $3) ON CONFLICT (principal_id, node_id) DO UPDATE SET props = excluded.props")
                .bind(principal)
                .bind(node)
                .bind(Value::Object(props.clone()).to_string())
                .execute(&self.pool)
                .await?;
        }
        Ok(())
    }
    /// Set a node's properties: its resource's, in every binding of it.
    pub async fn dav_set_props(&self, id: i64, props: &Map<String, Value>) -> Result<()> {
        let mut props = props.clone();
        if let Some(r) = sqlx::query("SELECT principal_id FROM dav_nodes WHERE id = $1 AND collection = 1").bind(id).fetch_optional(&self.pool).await? {
            crate::za_collections::seal_props(self, r.get(0), Some(id), &mut props).await?;
        }
        let props = &props;
        let mut tx = self.begin().await?;
        let rid: Option<i64> = sqlx::query("SELECT resource_id FROM dav_nodes WHERE id = $1 AND resource_id <> 0").bind(id).fetch_optional(&mut *tx.tx).await?.map(|r| r.get(0));
        if let Some(r) = rid {
            self.dav_lock_resources(&mut tx.tx, &[r]).await?;
        }
        sqlx::query("UPDATE dav_nodes SET props = $1, updated_at = $2 WHERE id = $3 OR resource_id = $4")
            .bind(Value::Object(props.clone()).to_string())
            .bind(now())
            .bind(id)
            .bind(rid.unwrap_or(id))
            .execute(&mut *tx.tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }
    /// Count `bytes` more as used, unless that's over the quota even once
    /// `freed` are given back. In one statement, so that several at once
    /// don't each find room for themselves alone.
    async fn dav_reserve(&self, id: i64, bytes: i64, freed: i64) -> Result<bool> {
        let _g = self.wl().await;
        let r = sqlx::query("UPDATE dav_principals SET used_bytes = used_bytes + $1 WHERE id = $2 AND (quota_bytes <= 0 OR used_bytes + $1 - $3 <= quota_bytes)")
            .bind(bytes)
            .bind(id)
            .bind(freed)
            .execute(&self.pool)
            .await?;
        Ok(r.rows_affected() > 0)
    }
    /// What removing `path` gives back: its files that aren't bound outside it.
    async fn dav_frees(&self, principal: i64, path: &str) -> Result<i64> {
        let nodes = self.dav_subtree(principal, path).await?;
        let sizes: std::collections::HashMap<i64, i64> = nodes.iter().filter(|n| !n.collection).map(|n| (n.resource_id, n.size)).collect();
        let resources: Vec<i64> = sizes.keys().copied().collect();
        let kept = self.dav_bound_outside(principal, path, &resources).await?;
        Ok(sizes.iter().filter(|(r, _)| !kept.contains(r)).map(|x| x.1).sum())
    }
    /// Remove the node at `path` and everything below it; returns what was
    /// removed. A resource still bound elsewhere (RFC 5842) keeps its
    /// content: its node comes back without `blob` and with `size` 0, so
    /// callers neither delete the object nor give the space back. So does
    /// all but one of several bindings that went together.
    pub async fn dav_delete(&self, principal: i64, path: &str) -> Result<Vec<Node>> {
        let mut nodes = self.dav_subtree(principal, path).await?;
        let mut tx = self.begin().await?;
        self.dav_delete_nodes(&mut tx, &mut nodes).await?;
        tx.commit().await?;
        Ok(nodes)
    }
    /// `dav_delete` of `nodes`, whole subtrees, as part of `tx`.
    async fn dav_delete_nodes(&self, tx: &mut crate::db::WriteTx<'_>, nodes: &mut [Node]) -> Result<()> {
        let gone: std::collections::HashSet<i64> = nodes.iter().map(|n| n.id).collect();
        let mut resources: Vec<i64> = nodes.iter().filter(|n| !n.collection).map(|n| n.resource_id).collect();
        resources.sort_unstable();
        resources.dedup();
        // No binding may be added meanwhile to a resource whose object is
        // freed here; one added before the lock is seen below.
        self.dav_lock_resources(&mut tx.tx, &resources).await?;
        let mut kept = std::collections::HashSet::new();
        for chunk in resources.chunks(500) {
            let marks: Vec<String> = (1..=chunk.len()).map(|i| format!("${i}")).collect();
            let sql = format!("SELECT id, resource_id FROM dav_nodes WHERE resource_id IN ({})", marks.join(","));
            let mut q = sqlx::query(sqlx::AssertSqlSafe(&*sql));
            for r in chunk {
                q = q.bind(*r);
            }
            for row in q.fetch_all(&mut *tx.tx).await? {
                if !gone.contains(&row.get::<i64, _>(0)) {
                    kept.insert(row.get::<i64, _>(1));
                }
            }
        }
        for n in nodes.iter() {
            if n.is_calendar() || n.is_addressbook() {
                invites::forget_node(tx, n.id).await?;
            }
            sqlx::query("DELETE FROM dav_nodes WHERE id = $1").bind(n.id).execute(&mut *tx.tx).await?;
            if n.collection {
                sqlx::query("DELETE FROM dav_changes WHERE collection_id = $1").bind(n.id).execute(&mut *tx.tx).await?;
            }
        }
        for n in nodes.iter_mut().filter(|n| !n.collection && !kept.insert(n.resource_id)) {
            n.blob.clear();
            n.size = 0;
        }
        Ok(())
    }
    /// Record a change in a collection; returns the new sync token number.
    pub async fn dav_change(&self, collection_id: i64, name: &str, deleted: bool) -> Result<i64> {
        let _g = self.wl().await;
        let r = sqlx::query("INSERT INTO dav_changes (collection_id, name, deleted, ts) VALUES ($1, $2, $3, $4) RETURNING id")
            .bind(collection_id)
            .bind(name)
            .bind(deleted as i64)
            .bind(now())
            .fetch_one(&self.pool)
            .await?;
        Ok(r.get(0))
    }
    pub async fn dav_sync_token(&self, collection_id: i64) -> Result<i64> {
        let r = sqlx::query("SELECT COALESCE(MAX(id), 0) FROM dav_changes WHERE collection_id = $1").bind(collection_id).fetch_one(&self.pool).await?;
        Ok(r.try_get::<i64, _>(0).unwrap_or(0))
    }
    /// Changes after `since`: (name, deleted) with the latest state per name.
    pub async fn dav_changes_since(&self, collection_id: i64, since: i64) -> Result<Vec<(String, bool)>> {
        let rows = sqlx::query("SELECT name, deleted FROM dav_changes WHERE collection_id = $1 AND id > $2 ORDER BY id").bind(collection_id).bind(since).fetch_all(&self.pool).await?;
        let mut latest: indexmap_lite::Map = Default::default();
        for r in rows {
            latest.insert(r.get::<String, _>(0), r.get::<i64, _>(1) != 0);
        }
        Ok(latest.into_vec())
    }
    pub async fn dav_oldest_change(&self, collection_id: i64) -> Result<i64> {
        let r = sqlx::query("SELECT COALESCE(MIN(id), 0) FROM dav_changes WHERE collection_id = $1").bind(collection_id).fetch_one(&self.pool).await?;
        Ok(r.try_get::<i64, _>(0).unwrap_or(0))
    }
}

/// Insertion-ordered map without an extra dependency.
mod indexmap_lite {
    #[derive(Default)]
    pub struct Map {
        keys: Vec<String>,
        vals: std::collections::HashMap<String, bool>,
    }
    impl Map {
        pub fn insert(&mut self, k: String, v: bool) {
            if self.vals.insert(k.clone(), v).is_none() {
                self.keys.push(k);
            }
        }
        pub fn into_vec(mut self) -> Vec<(String, bool)> {
            self.keys.into_iter().map(|k| {
                let v = self.vals.remove(&k).unwrap_or(false);
                (k, v)
            }).collect()
        }
    }
}

fn like_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_")
}

/// Home collections (and default calendar/address book) for a principal.
pub async fn ensure_homes(state: &State, p: &Principal) -> Result<()> {
    let empty = Map::new();
    for (path, kind) in [("calendars", "calendar-home"), ("addressbooks", "addressbook-home"), ("files", "files-home")] {
        if state.db.dav_node(p.id, path).await?.is_none() {
            state.db.dav_put(p.id, &NewNode { path, collection: true, kind, blob: "", size: 0, etag: "", ctype: "", props: &empty, uid: "", comp: "", dtstart: None, dtend: None }).await?;
        }
    }
    // The scheduling inbox also keeps the account's availability (RFC 7953
    // 7.2.4), so it's there whether or not the server schedules.
    itip::ensure_inbox(state, p.id).await?;
    if state.settings().dav.create_defaults {
        let mut cal = Map::new();
        cal.insert("displayname".into(), json!("Calendar"));
        cal.insert("components".into(), json!("VEVENT,VTODO"));
        // The inbox and attachments collections don't count as calendars.
        if !state.db.dav_children(p.id, "calendars").await?.iter().any(|c| c.is_calendar()) {
            state.db.dav_put(p.id, &NewNode { path: "calendars/default", collection: true, kind: "calendar", blob: "", size: 0, etag: "", ctype: "", props: &cal, uid: "", comp: "", dtstart: None, dtend: None }).await?;
        }
        let mut ab = Map::new();
        ab.insert("displayname".into(), json!("Contacts"));
        if state.db.dav_children(p.id, "addressbooks").await?.is_empty() {
            state.db.dav_put(p.id, &NewNode { path: "addressbooks/contacts", collection: true, kind: "addressbook", blob: "", size: 0, etag: "", ctype: "", props: &ab, uid: "", comp: "", dtstart: None, dtend: None }).await?;
        }
    }
    Ok(())
}

// ------------------------------------------------------------------ URLs

/// What a request path refers to.
#[derive(Debug, Clone, PartialEq)]
pub enum Target {
    Root,
    Principals,
    Principal(String),
    /// One of a principal's delegate groups (proxy.rs): the writing one or not.
    Proxy(String, bool),
    /// A group folders are shared with, by its id (file_groups.rs).
    Group(String),
    /// A principal's notifications (invites.rs), or one of them.
    Notifications(String, Option<invites::NoteId>),
    /// A user's section root listing (e.g. /dav/calendars/) without a user.
    SectionRoot(String),
    /// (user, node path like "calendars/default/x.ics")
    Node(String, String),
}

pub fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(v) = u8::from_str_radix(std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or("zz"), 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

pub fn pct_encode(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~@+!$&'()*,;=:".contains(&b) {
            o.push(b as char);
        } else {
            o.push_str(&format!("%{b:02X}"));
        }
    }
    o
}

/// Parse a request path (or Destination URL) into a target.
pub fn target(path: &str) -> Option<Target> {
    let path = match path.find("://") {
        Some(i) => {
            let rest = &path[i + 3..];
            rest.find('/').map(|j| &rest[j..]).unwrap_or("/")
        }
        None => path,
    };
    let path = path.split('?').next().unwrap_or(path);
    if path.contains('#') {
        return None;
    }
    let rest = path.strip_prefix("/dav")?;
    let rest = rest.trim_start_matches('/');
    let segs: Vec<String> = rest.split('/').filter(|s| !s.is_empty()).map(pct_decode).collect();
    if segs.iter().any(|s| s == "." || s == ".." || s.contains('\0')) {
        return None;
    }
    match segs.first().map(|s| s.as_str()) {
        None => Some(Target::Root),
        Some("principals") => match segs.get(1) {
            None => Some(Target::Principals),
            Some(u) if segs.len() == 2 => Some(Target::Principal(u.to_ascii_lowercase())),
            Some(u) if segs.len() == 3 && u == "groups" && segs[2].starts_with('G') => Some(Target::Group(segs[2].clone())),
            Some(u) if segs.len() == 3 && segs[2] == proxy::READ => Some(Target::Proxy(u.to_ascii_lowercase(), false)),
            Some(u) if segs.len() == 3 && segs[2] == proxy::WRITE => Some(Target::Proxy(u.to_ascii_lowercase(), true)),
            Some(u) if segs.len() == 3 && segs[2] == invites::NOTIFICATIONS => Some(Target::Notifications(u.to_ascii_lowercase(), None)),
            Some(u) if segs.len() == 4 && segs[2] == invites::NOTIFICATIONS => invites::notification_id(&segs[3]).map(|id| Target::Notifications(u.to_ascii_lowercase(), Some(id))),
            _ => None,
        },
        Some(sec @ ("calendars" | "addressbooks" | "files")) => match segs.get(1) {
            None => Some(Target::SectionRoot(sec.to_string())),
            Some(u) => {
                let mut p = sec.to_string();
                for s in &segs[2..] {
                    p.push('/');
                    p.push_str(s);
                }
                Some(Target::Node(u.to_ascii_lowercase(), p))
            }
        },
        _ => None,
    }
}

pub fn href_node(user: &str, path: &str, collection: bool) -> String {
    let mut parts = path.split('/');
    let section = parts.next().unwrap_or("files");
    let mut h = format!("/dav/{section}/{}/", pct_encode(user));
    let rest: Vec<String> = parts.map(pct_encode).collect();
    if !rest.is_empty() {
        h.push_str(&rest.join("/"));
        if collection {
            h.push('/');
        }
    }
    h
}

pub fn href_principal(user: &str) -> String {
    format!("/dav/principals/{}/", pct_encode(user))
}

// ------------------------------------------------------------------ responses

pub fn status_line(code: StatusCode) -> String {
    format!("HTTP/1.1 {} {}", code.as_u16(), code.canonical_reason().unwrap_or(""))
}

pub fn xml_response(code: StatusCode, body: String) -> Response {
    let mut r = (code, body).into_response();
    r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/xml; charset=utf-8"));
    r
}

pub fn empty(code: StatusCode) -> Response {
    let mut r = code.into_response();
    if code != StatusCode::NO_CONTENT && code != StatusCode::NOT_MODIFIED {
        r.headers_mut().insert(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
    }
    r
}

/// An error response with a precondition element (RFC 4918 16).
pub fn precondition(code: StatusCode, ns: &str, name: &str) -> Response {
    let mut w = crate::xml::Writer::new().prefix("D", DAV).prefix("C", CALDAV).prefix("CR", CARDDAV);
    w.open(DAV, "error");
    w.empty(ns, name);
    w.close(DAV, "error");
    xml_response(code, w.finish())
}

fn unauthorized(state: &State) -> Response {
    let realm = state.settings().branding.name.clone().unwrap_or_else(|| "Picacho Server".into()).replace('"', "");
    let mut r = empty(StatusCode::UNAUTHORIZED);
    r.headers_mut().insert(header::WWW_AUTHENTICATE, HeaderValue::from_str(&format!("Basic realm=\"{realm}\", charset=\"UTF-8\"")).unwrap_or(HeaderValue::from_static("Basic")));
    r
}

// ------------------------------------------------------------------ auth

pub struct Ctx {
    pub state: State,
    /// Whose data is reached: the signed-in principal, or the owner of
    /// something shared with them.
    pub principal: Principal,
    pub read_only: bool,
    /// The sign-in may share files (`auth::shares_files`).
    pub shares_files: bool,
    pub base: String,
    /// The signed-in principal when it isn't `principal` (a sharee).
    pub me: Option<Principal>,
    /// What a sharee may do (None: the owner).
    pub share: Option<share::Access>,
    /// `Prefer: return=minimal` (RFC 8144 3): leave out properties not found.
    pub minimal: bool,
    /// `CalDAV-Timezones: F` (RFC 7809): leave out standard VTIMEZONEs.
    pub no_tz: bool,
}

impl Ctx {
    /// The signed-in principal.
    pub fn me(&self) -> &Principal {
        self.me.as_ref().unwrap_or(&self.principal)
    }
}

fn secure(state: &State, headers: &HeaderMap, peer: SocketAddr) -> bool {
    let sec = state.settings().security.clone();
    state.config.web.tls
        || headers.get("x-forwarded-proto").and_then(|v| v.to_str().ok()) == Some("https") && crate::util::ip_in_list(peer.ip(), &state.config.web.trusted_proxies)
        || !sec.require_tls_for_auth
        || (sec.allow_plaintext_localhost && crate::util::is_loopback(peer.ip()))
}

/// What a credential may do: everything (`None`, a password) or what its
/// token scopes allow, per section.
type Grant = Option<String>;

// Errors are axum responses, as in `jmap/rest.rs`.
#[allow(clippy::result_large_err)]
async fn authenticate(state: &State, headers: &HeaderMap, peer: SocketAddr, cert: &crate::external::PeerCert) -> Result<(Principal, bool, Grant), Response> {
    use crate::auth::{access, Access, AuthError, Service};
    // A verified client certificate (src/external.rs) signs in as the
    // account it names, with full access as a password does.
    if let Some(r) = crate::external::http_login(state, cert, headers, Service::Dav).await {
        return match r {
            Ok(acc) => match principal_for_account(state, &acc).await {
                Ok(Some(p)) if p.active => Ok((p, false, None)),
                _ => Err(empty(StatusCode::FORBIDDEN)),
            },
            Err(AuthError::ZeroAccess) => Err((StatusCode::FORBIDDEN, "Pinal Mail is zero-access: use an app password from accounts.pinal.tech/account#privacy (Open mode), or the Picacho app.").into_response()),
            Err(AuthError::NotPermitted) => Err((StatusCode::FORBIDDEN, "This client certificate can't sign in here.").into_response()),
            Err(_) => Err(unauthorized(state)),
        };
    }
    let auth = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).unwrap_or("");
    if let Some(t) = auth.strip_prefix("Bearer ").map(str::trim) {
        let Some(p) = crate::auth::bearer_principal(state, t).await else { return Err(unauthorized(state)) };
        let lvl = access(&p.scopes, Service::Dav);
        if lvl == Access::None {
            return Err(empty(StatusCode::FORBIDDEN));
        }
        let Ok(Some(pr)) = principal_for_account(state, &p.account).await else { return Err(empty(StatusCode::FORBIDDEN)) };
        return Ok((pr, lvl == Access::Read, Some(p.scopes)));
    }
    let Some(b) = auth.strip_prefix("Basic ") else { return Err(unauthorized(state)) };
    if !secure(state, headers, peer) {
        return Err((StatusCode::FORBIDDEN, "Basic authentication requires HTTPS.").into_response());
    }
    use base64::Engine;
    let decoded = base64::engine::general_purpose::STANDARD.decode(b.trim()).map_err(|_| unauthorized(state))?;
    let s = String::from_utf8_lossy(&decoded).to_string();
    let (user, pass) = s.split_once(':').ok_or_else(|| unauthorized(state))?;
    let ip = peer.ip();
    let sec = state.settings().security.clone();
    let allow = crate::util::ip_in_list(ip, &sec.allowlist);
    if !allow && state.limiter.is_banned(ip) {
        return Err(empty(StatusCode::TOO_MANY_REQUESTS));
    }
    // A principal's own DAV password (standalone or linked).
    if let Ok(Some(p)) = state.db.dav_principal(user).await {
        // A zero-access account's calendars open only with a Pinal app password.
        let za = match p.account_id {
            Some(a) => crate::za::is_zero_access(state, a).await,
            None => false,
        };
        if !p.password_hash.is_empty() && p.active && !za {
            let (h, pw) = (p.password_hash.clone(), pass.to_string());
            let ok = tokio::task::spawn_blocking(move || crate::auth::verify_password(&pw, &h)).await.unwrap_or(false);
            if ok {
                state.limiter.success(ip);
                return Ok((p, false, None));
            }
            if p.account_id.is_none() {
                crate::metrics::AUTH_FAILURES.inc();
                if !allow {
                    state.limiter.fail(ip, sec.max_auth_failures, sec.auth_failure_window_secs, sec.ban_secs);
                }
                return Err(unauthorized(state));
            }
        }
    }
    let token = crate::auth::is_token(pass);
    match crate::auth::login_service(state, user, pass, ip, Service::Dav).await {
        Ok((acc, lvl)) => match principal_for_account(state, &acc).await {
            // A token used as the password keeps its per-section limits.
            Ok(Some(p)) if p.active && token => match crate::auth::bearer_principal(state, pass).await {
                Some(b) => Ok((p, lvl == Access::Read, Some(b.scopes))),
                None => Err(unauthorized(state)),
            },
            Ok(Some(p)) if p.active => Ok((p, lvl == Access::Read, None)),
            _ => Err(empty(StatusCode::FORBIDDEN)),
        },
        Err(crate::auth::AuthError::Banned) => Err(empty(StatusCode::TOO_MANY_REQUESTS)),
        Err(_) => Err(unauthorized(state)),
    }
}

// ------------------------------------------------------------------ routing

pub fn routes(state: State) -> Router {
    let max = state.settings().dav.max_resource_bytes.min(4 * 1024 * 1024 * 1024) as usize;
    Router::new()
        .route("/.well-known/caldav", axum::routing::any(well_known))
        .route("/.well-known/caldav/", axum::routing::any(well_known))
        .route("/.well-known/carddav", axum::routing::any(well_known))
        .route("/.well-known/carddav/", axum::routing::any(well_known))
        .route("/dav", axum::routing::any(handle))
        .route("/dav/", axum::routing::any(handle))
        .route("/dav/{*rest}", axum::routing::any(handle))
        .merge(ocs::remote_routes())
        .layer(axum::extract::DefaultBodyLimit::max(max))
        .merge(tzdist::routes())
        .merge(ocs::routes())
        .merge(links::routes())
        .with_state(state)
}

async fn well_known() -> Response {
    (StatusCode::MOVED_PERMANENTLY, [(header::LOCATION, "/dav/")]).into_response()
}

pub const ALLOW: &str = "OPTIONS, GET, HEAD, PUT, DELETE, PROPFIND, PROPPATCH, MKCOL, MKCALENDAR, COPY, MOVE, LOCK, UNLOCK, REPORT, POST, ACL, BIND, UNBIND, REBIND, ORDERPATCH";

fn options(state: &State) -> Response {
    let mut r = empty(StatusCode::OK);
    let h = r.headers_mut();
    // calendar-auto-schedule only when the server sends invitations itself:
    // clients then stop emailing them.
    let classes = if itip::on(state) {
        "1, 2, 3, access-control, calendar-access, calendar-auto-schedule, addressbook, extended-mkcol, calendar-managed-attachments, bind, calendar-no-timezone, calendar-availability, webdav-push"
    } else {
        "1, 2, 3, access-control, calendar-access, addressbook, extended-mkcol, calendar-managed-attachments, bind, calendar-no-timezone, calendar-availability, webdav-push"
    };
    // Web Push needs algorithms CNSA doesn't allow (`push::off`).
    let classes = if state.config.crypto.cnsa { classes.trim_end_matches(", webdav-push") } else { classes };
    let mut classes = format!("{classes}, ordered-collections");
    if proxy::on(state) {
        classes.push_str(", calendar-proxy");
    }
    if state.settings().dav.sharing {
        classes.push_str(", resource-sharing");
    }
    h.insert("DAV", HeaderValue::from_str(&classes).unwrap_or(HeaderValue::from_static("1, 2, 3")));
    h.insert(header::ALLOW, HeaderValue::from_static(ALLOW));
    h.insert("MS-Author-Via", HeaderValue::from_static("DAV"));
    r
}

/// Whether `path` is in the files section, which has scopes of its own.
fn in_files(path: &str) -> bool {
    match target(path) {
        Some(Target::SectionRoot(s)) => s == "files",
        Some(Target::Node(_, p)) => p.split('/').next() == Some("files"),
        _ => false,
    }
}

async fn handle(AxState(state): AxState<State>, ConnectInfo(peer): ConnectInfo<SocketAddr>, req: Request<Body>) -> Response {
    crate::za_dav_shares::scoped(answer(state, peer, req)).await
}

async fn answer(state: State, peer: SocketAddr, req: Request<Body>) -> Response {
    crate::metrics::DAV_REQUESTS.inc();
    if !state.settings().dav.enabled {
        return empty(StatusCode::NOT_FOUND);
    }
    let method = req.method().clone();
    if method == Method::OPTIONS {
        return options(&state);
    }
    let headers = req.headers().clone();
    let path = req.uri().path().to_string();
    let query = req.uri().query().unwrap_or("").to_string();
    let cert = crate::external::PeerCert(req.extensions().get::<crate::external::ClientCert>().cloned());
    let (principal, mut read_only, grant) = match authenticate(&state, &headers, peer, &cert).await {
        Ok(p) => p,
        Err(mut r) => {
            if r.status() == StatusCode::UNAUTHORIZED {
                let bearer = header_str(&headers, "authorization").is_some_and(|v| v.starts_with("Bearer "));
                crate::resource::offer(&state, &crate::jmap::base_url(&state, &headers), bearer.then_some("invalid_token"), in_files(&path), &mut r);
            }
            return r;
        }
    };
    if grant.is_none() {
        crate::za_dav_shares::signed_in_with_password();
    }
    let base = crate::jmap::base_url(&state, &headers);
    let max = state.settings().dav.max_resource_bytes as usize;
    let body = match axum::body::to_bytes(req.into_body(), max).await {
        Ok(b) => b,
        Err(_) => return empty(StatusCode::PAYLOAD_TOO_LARGE),
    };
    let failed = |e: anyhow::Error| {
        tracing::warn!("webdav push: {e:#}");
        empty(StatusCode::INTERNAL_SERVER_ERROR)
    };
    if let Some(token) = push::registration_at(&path) {
        return match method {
            Method::DELETE => push::unregister(&state, &principal, token).await.unwrap_or_else(failed),
            _ => empty(StatusCode::METHOD_NOT_ALLOWED),
        };
    }
    let Some(t) = target(&path) else { return empty(StatusCode::NOT_FOUND) };
    // Scoped tokens reach only the sections they were granted (an app with
    // calendar access can't read contacts or files).
    if let Some(scopes) = &grant {
        use crate::auth::{dav_access, Access};
        let sections = |t: &Target| -> Vec<String> {
            match t {
                Target::SectionRoot(s) => vec![s.clone()],
                Target::Node(_, p) => vec![p.split('/').next().unwrap_or("").to_string()],
                // Who reaches one's calendars, as their ACL is.
                Target::Proxy(..) => vec!["calendars".into()],
                Target::Group(_) => vec!["files".into()],
                _ => vec![],
            }
        };
        let mut secs = sections(&t);
        if matches!(method.as_str(), "COPY" | "MOVE") {
            if let Some(d) = headers.get("destination").and_then(|v| v.to_str().ok()).and_then(target) {
                secs.extend(sections(&d));
            }
        }
        let lvl = if let Target::Notifications(..) = &t {
            // Each invitation is held to its own section's.
            ["calendars", "addressbooks"].into_iter().map(|s| dav_access(scopes, s)).max().unwrap_or(Access::None)
        } else if secs.is_empty() {
            // Root and principals: readable with any DAV access, never writable.
            Access::Read
        } else {
            secs.iter().map(|s| dav_access(scopes, s)).min().unwrap_or(Access::None)
        };
        if lvl == Access::None {
            return precondition(StatusCode::FORBIDDEN, DAV, "need-privileges");
        }
        read_only = read_only || lvl == Access::Read;
    }
    // Following a collection takes no more than reading it.
    if let (&Method::POST, Target::Node(u, p)) = (&method, &t) {
        if let Some(doc) = push::registration(&headers, &body) {
            return push::register(&state, &principal, &base, u, p, &doc).await.unwrap_or_else(failed);
        }
    }
    let prefer = prefer_of(&headers);
    let no_tz = header_str(&headers, "caldav-timezones").is_some_and(|v| v.trim().eq_ignore_ascii_case("F"));
    let shares_files = grant.as_deref().map_or(!read_only, crate::auth::shares_files);
    let mut ctx = Ctx { state, principal, read_only, shares_files, base, me: None, share: None, minimal: prefer.iter().any(|p| p == "return=minimal"), no_tz };
    let writes = !matches!(method.as_str(), "GET" | "HEAD" | "PROPFIND" | "REPORT" | "OPTIONS");
    // Sharing folders isn't writing in them: it has a scope of its own.
    let shares = method.as_str() == "ACL" && matches!(&t, Target::Node(_, p) if file_share::in_files(p));
    let may = if shares { ctx.shares_files } else { !(writes && ctx.read_only) };
    if !may {
        return precondition(StatusCode::FORBIDDEN, DAV, "need-privileges");
    }
    if let Err(e) = ensure_homes(&ctx.state, &ctx.principal).await {
        tracing::warn!("dav homes: {e:#}");
    }
    // A managed attachment can be read by anyone signed in here (its name
    // is random): the event's other attendees follow its link.
    if let Target::Node(u, p) = &t {
        if u != &ctx.principal.username && matches!(method.as_str(), "GET" | "HEAD") && attach::touches(p) && p != attach::COLLECTION {
            let Ok(Some(owner)) = ctx.state.db.dav_principal(u).await else { return empty(StatusCode::NOT_FOUND) };
            let octx = Ctx { state: ctx.state.clone(), principal: owner, read_only: true, shares_files: false, base: ctx.base.clone(), me: Some(ctx.principal.clone()), share: Some(share::Access::Read), minimal: false, no_tz: false };
            return match get(&octx, &t, &headers, method == Method::HEAD).await {
                Ok(r) => r,
                Err(_) => empty(StatusCode::INTERNAL_SERVER_ERROR),
            };
        }
    }
    // Attachment files change only through their events (RFC 8607).
    if writes && !matches!(method.as_str(), "POST" | "LOCK" | "UNLOCK") {
        let dest = headers.get("destination").and_then(|v| v.to_str().ok()).and_then(target);
        if [Some(&t), dest.as_ref()].into_iter().flatten().any(|x| matches!(x, Target::Node(_, p) if attach::touches(p))) {
            return precondition(StatusCode::FORBIDDEN, DAV, "need-privileges");
        }
        // The scheduling inbox is filled by the server; clients only delete from it.
        let inbox = |x: &Target| {
            matches!(x, Target::Node(_, p) if (p == itip::INBOX && method.as_str() != "PROPPATCH") || (p.starts_with(&format!("{}/", itip::INBOX)) && method != Method::DELETE))
        };
        if [Some(&t), dest.as_ref()].into_iter().flatten().any(inbox) {
            return precondition(StatusCode::FORBIDDEN, DAV, "need-privileges");
        }
    }
    // Others' data is reachable only where they shared it (RFC 3744), and
    // their principals only to people they share with (or with lookups on).
    if let Target::Principal(u) = &t {
        if u != &ctx.principal.username {
            let Ok(Some(other)) = ctx.state.db.dav_principal(u).await else { return empty(StatusCode::NOT_FOUND) };
            if method.as_str() != "PROPFIND" || !share::may_see(&ctx.state, &ctx.principal, &other).await {
                return empty(StatusCode::FORBIDDEN);
            }
        }
    }
    // Delegates are the account's own business, not even theirs.
    if let Target::Proxy(u, _) = &t {
        if !proxy::on(&ctx.state) {
            return empty(StatusCode::NOT_FOUND);
        }
        if u != &ctx.principal.username {
            return precondition(StatusCode::FORBIDDEN, DAV, "need-privileges");
        }
    }
    if let Target::Notifications(u, id) = &t {
        if u != &ctx.principal.username {
            return empty(StatusCode::NOT_FOUND);
        }
        let whole = if ctx.read_only { crate::auth::Access::Read } else { crate::auth::Access::Write };
        let reach = |s: &str| grant.as_ref().map_or(whole, |scopes| crate::auth::dav_access(scopes, s));
        return invites::notifications(&ctx, *id, method.as_str(), &headers, &body, &reach).await.unwrap_or_else(|e| {
            tracing::warn!("dav notifications: {e:#}");
            empty(StatusCode::INTERNAL_SERVER_ERROR)
        });
    }
    let mut managing = false;
    if let Target::Node(u, p) = &t {
        if u != &ctx.principal.username {
            let Ok(Some(owner)) = ctx.state.db.dav_principal(u).await else { return empty(StatusCode::NOT_FOUND) };
            if let Err(e) = crate::za_dav_shares::enter(&ctx.state, &owner, &ctx.principal).await {
                tracing::warn!("dav sharing: {e:#}");
                return empty(StatusCode::INTERNAL_SERVER_ERROR);
            }
            managing = manage::request(&ctx.state, &owner, &ctx.principal, method.as_str(), p, invites::shares(&t, &headers)).await;
            // Folders have rules of their own (src/dav/file_share.rs).
            let files = file_share::in_files(p);
            let access = match share::access(&ctx.state, &owner, &ctx.principal, p).await {
                Ok(Some(a)) => a,
                // Nothing is there yet to have access to.
                Ok(None) if managing && matches!(method.as_str(), "MKCALENDAR" | "MKCOL") => share::Access::ReadWrite,
                Ok(None) => return empty(StatusCode::FORBIDDEN),
                Err(e) => {
                    tracing::warn!("dav sharing: {e:#}");
                    return empty(StatusCode::INTERNAL_SERVER_ERROR);
                }
            };
            if files {
                match file_share::enter(&ctx, &owner, u, p, access, method.as_str(), &headers).await {
                    Ok(None) => {}
                    Ok(Some(r)) => return r,
                    Err(e) => {
                        tracing::warn!("dav sharing: {e:#}");
                        return empty(StatusCode::INTERNAL_SERVER_ERROR);
                    }
                }
            } else if method == Method::DELETE && p.split('/').count() == 2 {
                match invites::leave(&ctx.state, &ctx.principal, &owner, p).await {
                    Ok(Some(r)) => return r,
                    Ok(None) => {}
                    Err(e) => {
                        tracing::warn!("dav sharing: {e:#}");
                        return empty(StatusCode::INTERNAL_SERVER_ERROR);
                    }
                }
            }
            if !managing && !files && !share::allowed(method.as_str(), p, access, &body) {
                return precondition(StatusCode::FORBIDDEN, DAV, "need-privileges");
            }
            if !files && matches!(method.as_str(), "COPY" | "MOVE") {
                return precondition(StatusCode::FORBIDDEN, DAV, "need-privileges");
            }
            match crate::za_dav_shares::refused(&ctx.state, &owner, p, method.as_str(), &query).await {
                Ok(false) => {}
                Ok(true) => return precondition(StatusCode::FORBIDDEN, DAV, "need-privileges"),
                Err(e) => {
                    tracing::warn!("dav sharing: {e:#}");
                    return empty(StatusCode::INTERNAL_SERVER_ERROR);
                }
            }
            let me = std::mem::replace(&mut ctx.principal, owner);
            ctx.me = Some(me);
            ctx.share = Some(access);
            ctx.read_only = ctx.read_only || access != share::Access::ReadWrite;
        }
    }
    // The contact directory is read-only, whatever the grant.
    if writes && directory::touches(&ctx, &t, &headers).await {
        return precondition(StatusCode::FORBIDDEN, DAV, "need-privileges");
    }
    let position = match order::wanted(&ctx, &t, method.as_str(), &headers).await {
        Ok(Ok(p)) => p,
        Ok(Err(r)) => return r,
        Err(e) => {
            tracing::warn!("dav order: {e:#}");
            return empty(StatusCode::INTERNAL_SERVER_ERROR);
        }
    };
    let quiet = if writes { push::quiet(&ctx.state, ctx.me(), &headers, &t).await } else { None };
    let r = match method.as_str() {
        "PROPFIND" => props::propfind(&ctx, &t, &headers, &body).await,
        "PROPPATCH" => match &t {
            Target::Proxy(_, writes) => proxy::proppatch(&ctx, *writes, &body).await,
            _ => props::proppatch(&ctx, &t, &headers, &body).await,
        },
        "REPORT" => report::report(&ctx, &t, &headers, &body).await,
        "LOCK" => locks::lock(&ctx, &t, &headers, &body).await,
        "UNLOCK" => locks::unlock(&ctx, &t, &headers).await,
        "GET" | "HEAD" => get(&ctx, &t, &headers, method == Method::HEAD).await,
        "PUT" => put(&ctx, &t, &headers, body).await,
        "DELETE" => delete(&ctx, &t, &headers).await,
        "MKCOL" => mkcol(&ctx, &t, &headers, &body, false).await,
        "MKCALENDAR" => mkcol(&ctx, &t, &headers, &body, true).await,
        "ACL" => share::acl_method(&ctx, &t, &body).await,
        "ORDERPATCH" => order::patch(&ctx, &t, &headers, &body).await,
        "POST" if invites::shares(&t, &headers) => invites::share(&ctx, &t, &body).await,
        "REBIND" | "UNBIND" | "BIND" => bind::binding(&ctx, &t, &headers, &body, method.as_str()).await,
        "POST" if matches!(&t, Target::Node(_, p) if p.ends_with("/;add-member")) => add_member(&ctx, &t, &headers, body.clone()).await,
        "COPY" | "MOVE" => copy_move(&ctx, &t, &headers, method.as_str() == "MOVE").await,
        "POST" if matches!(&t, Target::Node(_, p) if p == schedule::OUTBOX) => schedule::outbox_post(&ctx, &headers, &body).await,
        "POST" if query.contains("action=attachment-") => match &t {
            Target::Node(u, p) => attach::post(&ctx, u, p, &query, &headers, &body).await,
            _ => Ok(empty(StatusCode::NOT_FOUND)),
        },
        "POST" => Ok(empty(StatusCode::METHOD_NOT_ALLOWED)),
        _ => Ok(empty(StatusCode::METHOD_NOT_ALLOWED)),
    };
    if let Some(q) = quiet {
        q.done(&ctx.state).await;
    }
    let done = r.as_ref().is_ok_and(|r| r.status().is_success());
    // PROPPATCH notes it itself: its 207 may say nothing changed.
    if managing && done && method.as_str() != "PROPPATCH" {
        let did = match method.as_str() {
            "DELETE" => "deleted",
            "ACL" | "POST" => "changed who shares",
            _ => "made",
        };
        manage::note(&ctx.state, &ctx.principal.username, &ctx.me().username, did);
    }
    if let Some(p) = position.filter(|_| done) {
        if let Err(e) = p.place(&ctx).await {
            tracing::warn!("dav position: {e:#}");
        }
    }
    match r {
        Ok(mut r) => {
            // RFC 7240 3: which preferences were honoured.
            let add_member = method == Method::POST && matches!(&t, Target::Node(_, p) if p.ends_with("/;add-member"));
            let has_location = r.headers().contains_key(header::CONTENT_LOCATION);
            let mut applied: Vec<&str> = Vec::new();
            for p in prefer.iter().map(String::as_str) {
                if !applied.contains(&p) && preference_applied(p, &method, r.status(), has_location) {
                    applied.push(p);
                }
            }
            if !applied.is_empty() {
                if let Ok(v) = HeaderValue::from_str(&applied.join(", ")) {
                    r.headers_mut().insert("preference-applied", v);
                }
            }
            if varies_on_prefer(&method, add_member) {
                r.headers_mut().append(header::VARY, HeaderValue::from_static("Prefer"));
            }
            r
        }
        Err(e) => {
            tracing::warn!("dav {method} {path}: {e:#}");
            empty(StatusCode::INTERNAL_SERVER_ERROR)
        }
    }
}

/// Whether a preference from `prefer_of` was honoured in a response
/// (RFC 7240 3, RFC 8144). return=representation is honoured where the
/// write (PUT, or POST to add-member, RFC 5995) sent back the stored
/// resource, which it marks with Content-Location.
fn preference_applied(pref: &str, method: &Method, status: StatusCode, has_content_location: bool) -> bool {
    match pref {
        "return=minimal" => matches!(method.as_str(), "PROPFIND" | "PROPPATCH" | "REPORT") && status.is_success(),
        "return=representation" => matches!(*method, Method::PUT | Method::POST) && status.is_success() && has_content_location,
        "depth-noroot" => method.as_str() == "PROPFIND",
        _ => false,
    }
}

/// Whether the response depends on the Prefer header (and so needs
/// `Vary: Prefer`): the methods whose answer `preference_applied` can
/// change, with POST only where it goes to an add-member URL.
fn varies_on_prefer(method: &Method, add_member: bool) -> bool {
    matches!(method.as_str(), "PROPFIND" | "PROPPATCH" | "REPORT" | "PUT") || (*method == Method::POST && add_member)
}

/// The preferences a request states (RFC 7240), lowercase, as `name` or
/// `name=value`; Brief (RFC 8144 3.3's old form) is return=minimal.
fn prefer_of(h: &HeaderMap) -> Vec<String> {
    let mut out: Vec<String> = h
        .get_all("prefer")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(|p| p.split(';').next().unwrap_or("").trim().to_ascii_lowercase().replace(' ', ""))
        .filter(|p| !p.is_empty())
        .collect();
    if header_str(h, "brief").is_some_and(|b| b.trim().eq_ignore_ascii_case("t")) {
        out.push("return=minimal".into());
    }
    out
}

// ------------------------------------------------------------------ store API (JMAP)

/// Calendars and address books as JMAP for Calendars/Contacts sees them:
/// the same collections and resources CalDAV and CardDAV serve.
pub mod store {
    use super::*;

    /// The account's DAV principal, with its homes (None: DAV is off for it).
    pub async fn principal(state: &State, acc: &crate::db::Account) -> Result<Option<Principal>> {
        if !state.settings().dav.enabled {
            return Ok(None);
        }
        let Some(p) = principal_for_account(state, acc).await?.filter(|p| p.active) else { return Ok(None) };
        ensure_homes(state, &p).await?;
        Ok(Some(p))
    }

    /// `put`'s reason for a resource over `dav.max_resource_bytes`.
    pub const TOO_LARGE: &str = "tooLarge";

    /// Store (create or replace) a calendar or vCard resource. Err(reason)
    /// when it isn't valid there, is larger than a resource may be
    /// (`TOO_LARGE`), or doesn't fit the quota.
    pub async fn put(state: &State, p: &Principal, path: &str, body: &[u8]) -> Result<std::result::Result<Node, String>> {
        let ctx = Ctx { state: state.clone(), principal: p.clone(), read_only: false, shares_files: true, base: String::new(), me: None, share: None, minimal: false, no_tz: false };
        let parent_path = parent_of(path);
        let Some(parent) = state.db.dav_node(p.id, &parent_path).await? else { return Ok(Err("No such collection".into())) };
        if !(parent.is_calendar() || parent.is_addressbook()) {
            return Ok(Err("Not a calendar or address book".into()));
        }
        // The same max-resource-size a CalDAV/CardDAV PUT has (RFC 4791 5.2.5).
        if body.len() as u64 > state.settings().dav.max_resource_bytes {
            return Ok(Err(TOO_LARGE.into()));
        }
        let existing = state.db.dav_node(p.id, path).await?;
        let ctype = if parent.is_calendar() { "text/calendar" } else { "text/vcard" };
        let meta = match validate_content(&ctx, &p.username, &parent, path, ctype, body, existing.as_ref()).await? {
            Ok(m) => m,
            Err(r) => return Ok(Err(format!("Refused by the calendar rules ({})", r.status()))),
        };
        if let Some(e) = &existing {
            if let Some(r) = bind::validate_others(&ctx, &p.username, e, &meta.ctype, body).await? {
                return Ok(Err(format!("Refused by the rules of another calendar it is in ({})", r.status())));
            }
        }
        let old_size = existing.as_ref().map(|n| n.size).unwrap_or(0);
        let used = state.db.dav_principal_by_id(p.id).await?.map(|x| x.used_bytes).unwrap_or(0);
        if p.quota_bytes > 0 && used - old_size + body.len() as i64 > p.quota_bytes {
            return Ok(Err("overQuota".into()));
        }
        let section = path.split('/').next().unwrap_or("calendars").to_string();
        let key = write_blob(state, p.id, &section, path, body).await?;
        let etag = etag_of(body);
        let mut props = existing.as_ref().map(|n| n.props.clone()).unwrap_or_default();
        props.remove(card_parts::KEPT);
        let ContentMeta { uid, comp, dtstart, dtend, ctype } = meta;
        state.db.dav_put(p.id, &NewNode { path, collection: false, kind: "", blob: &key, size: body.len() as i64, etag: &etag, ctype: &ctype, props: &props, uid: &uid, comp: &comp, dtstart, dtend }).await?;
        if let Some(old) = &existing {
            delete_blob(state, &section, &old.blob).await;
        }
        state.db.dav_usage(p.id, body.len() as i64 - old_size).await?;
        if let Some(old) = &existing {
            jmap_retype(state, p.id, old, &comp).await;
        }
        record_change(state, p.id, path, false).await;
        Ok(Ok(state.db.dav_node(p.id, path).await?.ok_or_else(|| anyhow::anyhow!("stored node vanished"))?))
    }

    /// Store (create, or replace the content of) a file under `files/`,
    /// with exactly `props`. Err(reason) when it's larger than a resource
    /// may be (`TOO_LARGE`), or doesn't fit the quota.
    pub async fn put_file(state: &State, p: &Principal, path: &str, ctype: &str, body: &[u8], props: &Map<String, Value>) -> Result<std::result::Result<Node, String>> {
        put_kind(state, p, path, "", ctype, body, props).await
    }

    /// `put_file` for a node of `kind`: a file, or a symbolic link.
    pub(crate) async fn put_kind(state: &State, p: &Principal, path: &str, kind: &str, ctype: &str, body: &[u8], props: &Map<String, Value>) -> Result<std::result::Result<Node, String>> {
        if body.len() as u64 > state.settings().dav.max_resource_bytes {
            return Ok(Err(TOO_LARGE.into()));
        }
        let existing = state.db.dav_node(p.id, path).await?;
        let old_size = existing.as_ref().map(|n| n.size).unwrap_or(0);
        let used = state.db.dav_principal_by_id(p.id).await?.map(|x| x.used_bytes).unwrap_or(0);
        if p.quota_bytes > 0 && used - old_size + body.len() as i64 > p.quota_bytes {
            return Ok(Err("overQuota".into()));
        }
        let key = write_blob(state, p.id, "files", path, body).await?;
        state.db.dav_put(p.id, &NewNode { path, collection: false, kind, blob: &key, size: body.len() as i64, etag: &etag_of(body), ctype, props, uid: "", comp: "", dtstart: None, dtend: None }).await?;
        if let Some(old) = &existing {
            delete_blob(state, "files", &old.blob).await;
        }
        state.db.dav_usage(p.id, body.len() as i64 - old_size).await?;
        record_change(state, p.id, path, false).await;
        Ok(Ok(state.db.dav_node(p.id, path).await?.ok_or_else(|| anyhow::anyhow!("stored node vanished"))?))
    }

    /// Remove a resource or a whole collection.
    pub async fn delete(state: &State, p: &Principal, path: &str) -> Result<bool> {
        let Some(n) = state.db.dav_node(p.id, path).await? else { return Ok(false) };
        if n.is_home() {
            return Ok(false);
        }
        let ctx = Ctx { state: state.clone(), principal: p.clone(), read_only: false, shares_files: true, base: String::new(), me: None, share: None, minimal: false, no_tz: false };
        remove_tree(&ctx, path).await?;
        if n.section() == "calendars" {
            attach::sweep(&ctx).await?;
        }
        Ok(true)
    }

    /// Bind the resource of `src` into the calendar or address book at
    /// `coll` as well (RFC 5842 BIND, for JMAP objects in several
    /// collections), under its own name there or a new one when that's
    /// taken; by the rules of that collection. The binding there if it
    /// already has one.
    pub async fn bind(state: &State, p: &Principal, src: &Node, coll: &str) -> Result<std::result::Result<Node, String>> {
        let ctx = Ctx { state: state.clone(), principal: p.clone(), read_only: false, shares_files: true, base: String::new(), me: None, share: None, minimal: false, no_tz: false };
        let Some(parent) = state.db.dav_node(p.id, coll).await? else { return Ok(Err("No such collection".into())) };
        if !(parent.is_calendar() || parent.is_addressbook()) || src.collection || parent.section() != src.section() {
            return Ok(Err("Not a calendar or address book for it".into()));
        }
        let bindings = state.db.dav_bindings(p.id, src.resource_id).await?;
        if let Some(b) = bindings.iter().find(|b| b.parent == coll) {
            return Ok(Ok(b.clone()));
        }
        if bindings.len() >= bind::MAX_BINDINGS {
            return Ok(Err(format!("At most {} collections", bind::MAX_BINDINGS)));
        }
        let mut path = format!("{coll}/{}", src.name());
        if state.db.dav_node(p.id, &path).await?.is_some() {
            let ext = src.name().rsplit_once('.').map(|(_, e)| e).unwrap_or(if parent.is_calendar() { "ics" } else { "vcf" });
            path = format!("{coll}/{}.{ext}", uuid::Uuid::new_v4());
        }
        let Some(data) = bind::content_of(state, src).await? else { return Ok(Err("The object is gone".into())) };
        if let Err(r) = validate_content(&ctx, &p.username, &parent, &path, &src.ctype, &data, None).await? {
            return Ok(Err(format!("Refused by the rules of that collection ({})", r.status())));
        }
        let Some(id) = state.db.dav_bind(p.id, src.id, &path).await? else { return Ok(Err("The object is gone".into())) };
        let _ = state.db.dav_change(parent.id, path.rsplit('/').next().unwrap_or(""), false).await;
        // Zero-access: bound into another collection, it's resealed to what they share.
        za_reseal(state, p, Some(parent.id));
        let n = state.db.dav_node_by_id(p.id, id).await?.ok_or_else(|| anyhow::anyhow!("binding vanished"))?;
        jmap_change(state, p.id, &n, "c").await;
        Ok(Ok(n))
    }

    /// Make a calendar ("calendar") or address book ("addressbook").
    pub async fn make_collection(state: &State, p: &Principal, path: &str, kind: &str, props: &Map<String, Value>) -> Result<()> {
        state.db.dav_put(p.id, &NewNode { path, collection: true, kind, blob: "", size: 0, etag: "", ctype: "", props, uid: "", comp: "", dtstart: None, dtend: None }).await?;
        record_change(state, p.id, path, false).await;
        Ok(())
    }

    pub async fn read(state: &State, n: &Node) -> Result<String> {
        Ok(String::from_utf8_lossy(&read_blob(state, n).await?).into_owned())
    }

    /// After calendar `coll`'s default alarms changed: rewrite its events
    /// and tasks that use them (JMAP `useDefaultAlerts`), so they carry the
    /// new ones. Objects that don't use them are only read, not rewritten;
    /// the text is checked for the marker before it's parsed.
    pub async fn refresh_default_alarms(state: &State, p: &Principal, coll: &Node) -> Result<()> {
        for n in state.db.dav_children(p.id, &coll.path).await?.into_iter().filter(|n| !n.collection) {
            let Ok(text) = read(state, &n).await else { continue };
            if !text.to_ascii_uppercase().contains(jscal::USE_DEFAULT_ALERTS) {
                continue;
            }
            let Ok(mut cal) = ical::parse(&text) else { continue };
            if !jscal::apply_default_alarms(&mut cal, coll) {
                continue;
            }
            if let Err(e) = put(state, p, &n.path, ical::serialize(&cal).as_bytes()).await? {
                tracing::warn!("default alarms of {}: {e}", n.path);
            }
        }
        Ok(())
    }
}

// ------------------------------------------------------------------ helpers

pub(crate) fn etag_of(data: &[u8]) -> String {
    format!("\"{}\"", &crate::util::sha256_hex(data)[..32])
}

pub async fn read_blob(state: &State, n: &Node) -> Result<Vec<u8>> {
    if let Some(c) = directory::content(n) {
        return Ok(c);
    }
    if n.blob.is_empty() {
        return Ok(vec![]);
    }
    let raw = state.dav.for_section(n.section()).get_raw(&n.blob).await?;
    let data = state.blobs.open_bytes(raw)?;
    // Zero-access accounts' objects open only with their keys in memory.
    if crate::za::is_sealed_dav(&data) {
        let acc = state.db.dav_za_account(n.principal_id).await?.ok_or_else(|| anyhow::anyhow!("sealed object of an account that isn't zero-access"))?;
        let data = crate::za_dav_shares::object(state, n, data).await?;
        return crate::za::open_dav(acc, &data);
    }
    Ok(data)
}

/// Store the content of the object at `path` for principal `pid` (sealed
/// when the account is zero-access, src/za.rs: to its calendar's or address
/// book's folder key, else the service key; for an object bound in several
/// collections, to what they share).
async fn write_blob(state: &State, pid: i64, section: &str, path: &str, data: &[u8]) -> Result<String> {
    let key = format!("dav-{}", uuid::Uuid::new_v4().simple());
    let account = state.db.dav_principal_by_id(pid).await?.and_then(|p| p.account_id);
    let mut sealed_to = None;
    let mut extra = vec![];
    let sealed;
    let data = match crate::za::dav_key(state, account).await {
        Some((acc, k)) => {
            let paths = binding_paths(state, pid, path).await?;
            let to = crate::za::dav_target(state, acc, &k, pid, &paths).await?;
            let also = crate::za_bindings::extra_targets(state, acc, &k, pid, &to, &paths).await?;
            (sealed, extra) = crate::za::seal_dav_also(&to, &also, data)?;
            sealed_to = Some(to.key);
            &sealed[..]
        }
        None => data,
    };
    state.dav.for_section(section).put_raw(&key, state.blobs.seal_bytes(data)).await?;
    if let Some(k) = sealed_to {
        crate::za::note_dav_key(state, &key, &k).await?;
        crate::za_bindings::store(state, &key, &extra).await?;
    }
    Ok(key)
}

/// The paths a write to `path` lands at: the bindings of the resource
/// there (its content is theirs too), or `path` alone for a new one.
async fn binding_paths(state: &State, pid: i64, path: &str) -> Result<Vec<String>> {
    let mut paths = match state.db.dav_node(pid, path).await? {
        Some(n) if !n.collection => state.db.dav_bindings(pid, n.resource_id).await?.into_iter().map(|b| b.path).collect(),
        _ => Vec::new(),
    };
    if !paths.iter().any(|p| p == path) {
        paths.push(path.to_string());
    }
    Ok(paths)
}

/// Store an object a zero-access app sealed itself (`PZD1`, `PZD2`), as it
/// is: only the server's storage encryption goes around it.
pub(crate) async fn write_sealed_blob(state: &State, section: &str, sealed: &[u8]) -> Result<String> {
    let sealed_to = crate::za::dav_key_ref(sealed)?;
    let key = format!("dav-{}", uuid::Uuid::new_v4().simple());
    state.dav.for_section(section).put_raw(&key, state.blobs.seal_bytes(sealed)).await?;
    crate::za::note_dav_key(state, &key, &sealed_to).await?;
    Ok(key)
}

/// A blob's stored bytes (inside the server's storage encryption only).
pub(crate) async fn read_stored_raw(state: &State, section: &str, key: &str) -> Result<Vec<u8>> {
    let raw = state.dav.for_section(section).get_raw(key).await?;
    state.blobs.open_bytes(raw)
}

/// Zero-access, Open mode (src/za.rs): after a move, bind, rebind or
/// unbind, the objects of collection `coll` (`None`: every collection) are
/// resealed to the key they belong with, in the background. Nothing for
/// other accounts, or with the keys locked (the app reseals).
pub(crate) fn za_reseal(state: &State, p: &Principal, coll: Option<i64>) {
    let Some(acc) = p.account_id else { return };
    match coll {
        Some(c) => crate::za::reseal_soon(state, acc, crate::za::Scope::Collection(c)),
        None => {
            crate::za::dirty(acc);
            crate::za::reseal_soon(state, acc, crate::za::Scope::All);
        }
    }
}

/// An object's stored bytes without opening a zero-access seal: what a
/// zero-access app reads (`PZD1`), or the plaintext of one not sealed yet.
pub(crate) async fn read_stored_blob(state: &State, n: &Node) -> Result<Vec<u8>> {
    if n.blob.is_empty() {
        return Ok(vec![]);
    }
    let raw = state.dav.for_section(n.section()).get_raw(&n.blob).await?;
    state.blobs.open_bytes(raw)
}

/// Seal a principal's existing objects to a zero-access key (migration):
/// each to its collection's folder key, if one is registered already.
pub async fn seal_existing(state: &State, p: &Principal, key: &crate::za::MailKey) -> Result<usize> {
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!("SELECT {N_COLS} FROM dav_nodes WHERE principal_id = $1 AND collection = 0 AND blob <> ''"))).bind(p.id).fetch_all(&state.db.pool).await?;
    let mut n = 0;
    // Once per resource: its bindings share the object.
    let mut done = std::collections::HashSet::new();
    for r in rows {
        let node = node_from(&r)?;
        if !done.insert(node.resource_id) {
            continue;
        }
        card_parts::forget(state, &node).await?;
        let raw = state.dav.for_section(node.section()).get_raw(&node.blob).await?;
        let data = state.blobs.open_bytes(raw)?;
        if crate::za::is_sealed_dav(&data) {
            continue;
        }
        let paths: Vec<String> = state.db.dav_bindings(p.id, node.resource_id).await?.into_iter().map(|b| b.path).collect();
        let to = crate::za::dav_target(state, p.account_id.unwrap_or(0), key, p.id, if paths.is_empty() { std::slice::from_ref(&node.path) } else { &paths }).await?;
        let also = crate::za_bindings::extra_targets(state, p.account_id.unwrap_or(0), key, p.id, &to, &paths).await?;
        let (sealed, extra) = crate::za::seal_dav_also(&to, &also, &data)?;
        let new_key = write_sealed_blob(state, node.section(), &sealed).await?;
        crate::za_bindings::store(state, &new_key, &extra).await?;
        let uid = if node.uid.starts_with("z:") || node.uid.is_empty() { node.uid.clone() } else { crate::za::hash_uid(p.account_id.unwrap_or(0), &node.uid) };
        {
            let _g = state.db.wl().await;
            sqlx::query("UPDATE dav_nodes SET blob = $1, uid = $2, dtstart = NULL, dtend = NULL WHERE (id = $3 OR resource_id = $4) AND principal_id = $5")
                .bind(&new_key)
                .bind(&uid)
                .bind(node.id)
                .bind(node.resource_id)
                .bind(p.id)
                .execute(&state.db.pool)
                .await?;
        }
        delete_blob(state, node.section(), &node.blob).await;
        n += 1;
    }
    Ok(n)
}

pub(crate) async fn delete_blob(state: &State, section: &str, key: &str) {
    if key.is_empty() {
        return;
    }
    // Which zero-access key it was sealed to (src/za.rs) goes with it.
    {
        let _g = state.db.wl().await;
        if let Err(e) = sqlx::query("DELETE FROM za_dav_keys WHERE blob = $1").bind(key).execute(&state.db.pool).await {
            tracing::debug!("dav blob key {key}: {e}");
        }
        if let Err(e) = crate::za_bindings::forget(state, key).await {
            tracing::debug!("dav blob key {key}: {e:#}");
        }
    }
    let b = state.dav.for_section(section);
    let r = if is_db(b) {
        state.db.blob_delete(key).await
    } else {
        b.delete_raw(key).await
    };
    if let Err(e) = r {
        tracing::debug!("dav blob delete {key}: {e}");
    }
}

/// The nearest collection that tracks changes for a resource.
async fn change_collection(state: &State, principal: i64, parent: &str) -> Option<Node> {
    state.db.dav_node(principal, parent).await.ok().flatten().filter(|n| n.collection)
}

/// Note that the resource at `path` changed (or went): in its collection's
/// change log, the JMAP change log, and those of the collections holding
/// its other bindings, whose members changed with it.
pub async fn record_change(state: &State, principal: i64, path: &str, deleted: bool) {
    note_change(state, principal, path, deleted, true).await;
}

/// `record_change`; `bindings`: also for the resource's other bindings (its
/// content changed), not when only this binding came, went or moved.
pub(crate) async fn note_change(state: &State, principal: i64, path: &str, deleted: bool, bindings: bool) {
    state.hub.notify_dav(principal);
    let parent = parent_of(path);
    if let Some(c) = change_collection(state, principal, &parent).await {
        let name = path.rsplit('/').next().unwrap_or("");
        let _ = state.db.dav_change(c.id, name, deleted).await;
    }
    if deleted {
        return;
    }
    let Ok(Some(n)) = state.db.dav_node(principal, path).await else { return };
    jmap_change(state, principal, &n, "u").await;
    if bindings {
        for b in bind::others(state, principal, &n).await.unwrap_or_default() {
            if let Some(c) = change_collection(state, principal, &b.parent).await {
                let _ = state.db.dav_change(c.id, b.name(), false).await;
            }
            jmap_change(state, principal, &b, "u").await;
        }
    }
}

/// Whether a calendar collection takes `comp` objects (its
/// supported-calendar-component-set; none stored means every kind).
pub fn takes_component(n: &Node, comp: &str) -> bool {
    n.prop_str("components").is_none_or(|c| c.split(',').any(|x| x.trim().eq_ignore_ascii_case(comp)))
}

/// The JMAP types a DAV node appears as, judged from the node alone
/// (JMAP Calendars, Contacts, Tasks and FileNode). A calendar is a Calendar when it
/// takes VEVENTs and a TaskList when it takes VTODOs, so a VJOURNAL-only
/// one (notes) is neither; a VTODO is also a Task; VJOURNALs (notes),
/// VAVAILABILITYs and VFREEBUSYs aren't JMAP objects at all, and neither
/// are the scheduling messages in the inbox and outbox (not calendars).
pub fn jmap_kinds(n: &Node) -> &'static [&'static str] {
    match (n.collection, n.kind.as_str(), n.section()) {
        (false, _, "calendars") if n.parent == itip::INBOX || n.parent == schedule::OUTBOX => &[],
        (true, "calendar", _) => match (takes_component(n, "VEVENT"), takes_component(n, "VTODO")) {
            (true, true) => &["Calendar", "TaskList"],
            (true, false) => &["Calendar"],
            (false, true) => &["TaskList"],
            (false, false) => &[],
        },
        (true, "addressbook", _) => &["AddressBook"],
        (false, _, "calendars") if !n.comp.is_empty() && !n.comp.eq_ignore_ascii_case("VEVENT") && !n.comp.eq_ignore_ascii_case("VTODO") => &[],
        (false, _, "calendars") if n.comp.eq_ignore_ascii_case("VTODO") => &["CalendarEvent", "Task"],
        (false, _, "calendars") => &["CalendarEvent"],
        (false, _, "addressbooks") => &["ContactCard"],
        (_, "" | symlink::KIND, "files") => &["FileNode"],
        _ => &[],
    }
}

/// `jmap_kinds`, also asking the collection: a VTODO in a calendar that
/// takes no VEVENTs isn't a CalendarEvent, as that calendar isn't a JMAP
/// Calendar. The collection is only read for VTODOs; when it's gone (the
/// object goes with it) the node alone decides.
async fn jmap_types(state: &State, principal: i64, n: &Node) -> &'static [&'static str] {
    let kinds = jmap_kinds(n);
    if kinds != ["CalendarEvent", "Task"] {
        return kinds;
    }
    match state.db.dav_node(principal, &n.parent).await {
        Ok(Some(c)) if c.collection && !takes_component(&c, "VEVENT") => &["Task"],
        _ => kinds,
    }
}

/// Write `op` for object `id` as each of `kinds` in the JMAP change log of
/// the principal's account.
/// The JMAP account whose change log a principal's changes go in: its mail
/// account's, or for a standalone DAV account (no mail account) its own id
/// negated, which no mail account has. JMAP reaches the latter only where
/// it shares calendars or address books (src/jmap/shared.rs).
pub fn jmap_account_of(p: &Principal) -> i64 {
    p.account_id.unwrap_or(-p.id)
}

async fn log_jmap_kinds(state: &State, principal: i64, id: i64, kinds: &[&str], op: &str) {
    if kinds.is_empty() {
        return;
    }
    let Ok(Some(p)) = state.db.dav_principal_by_id(principal).await else { return };
    let acc = jmap_account_of(&p);
    for k in kinds {
        // Changed again within the second it was made (`jmap_change` tells
        // new ones by their times): read as made again, then destroyed, it
        // would seem never to have been there to who saw it in between.
        let op = if op == "c" && state.db.lately_logged(acc, k, id).await.unwrap_or(false) { "u" } else { op };
        let _ = state.db.log_jmap_change(acc, k, id, op).await;
    }
}

/// Note a DAV change in the linked account's JMAP change log. A JMAP
/// object is a resource, whatever bindings it has (its calendarIds name
/// their collections), so it's logged under the resource's id: a binding
/// coming or going while others stay is an update of the resource, for the
/// JMAP types the others still give it. Files are the exception: a FileNode
/// has one parent, so each binding of a file is a FileNode of its own.
pub async fn jmap_change(state: &State, principal: i64, n: &Node, op: &str) {
    state.hub.notify_dav(principal);
    let kinds = jmap_types(state, principal, n).await;
    let op = if op == "u" && n.created_at == n.updated_at { "c" } else { op };
    if n.collection || n.section() == "files" {
        log_jmap_kinds(state, principal, n.id, kinds, op).await;
        return;
    }
    let mut kept: Vec<&'static str> = vec![];
    for b in bind::others(state, principal, n).await.unwrap_or_default() {
        for k in jmap_types(state, principal, &b).await {
            if !kept.contains(k) {
                kept.push(k);
            }
        }
    }
    let (still, only): (Vec<&'static str>, Vec<&'static str>) = kinds.iter().copied().partition(|k| kept.contains(k));
    log_jmap_kinds(state, principal, n.resource_id, &still, "u").await;
    log_jmap_kinds(state, principal, n.resource_id, &only, op).await;
}

/// Note a change to a collection's properties in the JMAP change log: always
/// an update (the collection's creation was logged when it was made), even
/// within the second it was made.
pub async fn jmap_collection_updated(state: &State, principal: i64, n: &Node) {
    state.hub.notify_dav(principal);
    let kinds = jmap_types(state, principal, n).await;
    log_jmap_kinds(state, principal, n.id, kinds, "u").await;
    if n.is_calendar() || n.is_addressbook() {
        let _ = state.db.dav_invites_renamed(n.id).await;
    }
}

/// The JMAP types an object stops and starts being when a write changes
/// its component from `old` to `new` (an event rewritten as a note, say).
pub fn jmap_retyped(old: &[&'static str], new: &[&'static str]) -> (Vec<&'static str>, Vec<&'static str>) {
    (old.iter().filter(|k| !new.contains(k)).copied().collect(), new.iter().filter(|k| !old.contains(k)).copied().collect())
}

/// The JMAP types a resource has through any of its bindings.
async fn resource_types(state: &State, principal: i64, resource: i64) -> Vec<&'static str> {
    let mut out = vec![];
    for b in state.db.dav_bindings(principal, resource).await.unwrap_or_default() {
        for k in jmap_types(state, principal, &b).await {
            if !out.contains(k) {
                out.push(*k);
            }
        }
    }
    out
}

/// After a MOVE or REBIND took a resource that had JMAP types `before`
/// into another collection: the types that no longer see it (an event
/// moved into a notes or VTODO-only calendar, say) log it destroyed, and
/// with `came_too` the types that now do log it created. (A MOVE's new
/// binding already logged its creation; a REBIND keeps the binding, whose
/// update logged next then reads as a creation.)
pub(crate) async fn jmap_rebound(state: &State, principal: i64, resource: i64, before: &[&'static str], came_too: bool) {
    let after = resource_types(state, principal, resource).await;
    let (gone, came) = jmap_retyped(before, &after);
    log_jmap_kinds(state, principal, resource, &gone, "d").await;
    if came_too {
        log_jmap_kinds(state, principal, resource, &came, "c").await;
    }
}

/// Before `record_change` for a write that replaced `old` (and every other
/// binding of its resource) with a `comp` object: the JMAP types that no
/// longer see it log it destroyed, and those that now do log it created
/// (so the update logged next still reads as a creation to them).
pub(crate) async fn jmap_retype(state: &State, principal: i64, old: &Node, comp: &str) {
    if old.collection || old.comp.eq_ignore_ascii_case(comp) {
        return;
    }
    let mut nodes = vec![old.clone()];
    nodes.extend(bind::others(state, principal, old).await.unwrap_or_default());
    for n in nodes {
        // The other bindings already hold the new content; judge them as they were.
        let before = jmap_types(state, principal, &Node { comp: old.comp.clone(), ..n.clone() }).await;
        let after = jmap_types(state, principal, &Node { comp: comp.to_string(), ..n.clone() }).await;
        let (gone, came) = jmap_retyped(before, after);
        log_jmap_kinds(state, principal, n.resource_id, &gone, "d").await;
        log_jmap_kinds(state, principal, n.resource_id, &came, "c").await;
    }
}

fn header_str<'a>(h: &'a HeaderMap, k: &str) -> Option<&'a str> {
    h.get(k).and_then(|v| v.to_str().ok())
}

/// If-Match / If-None-Match against the current etag (None: no resource).
fn check_conditional(h: &HeaderMap, etag: Option<&str>) -> Option<StatusCode> {
    if let Some(m) = header_str(h, "if-match") {
        let ok = match etag {
            Some(e) => m.trim() == "*" || m.split(',').any(|x| x.trim().trim_start_matches("W/") == e),
            None => false,
        };
        if !ok {
            return Some(StatusCode::PRECONDITION_FAILED);
        }
    }
    if let Some(m) = header_str(h, "if-none-match") {
        let hit = match etag {
            Some(e) => m.trim() == "*" || m.split(',').any(|x| x.trim().trim_start_matches("W/") == e),
            None => false,
        };
        if hit {
            return Some(StatusCode::PRECONDITION_FAILED);
        }
    }
    None
}

// ------------------------------------------------------------------ methods

async fn get(ctx: &Ctx, t: &Target, h: &HeaderMap, head: bool) -> Result<Response> {
    let Target::Node(user, path) = t else {
        let body = format!("<!doctype html><title>DAV</title><p>Signed in as {}. Use a CalDAV, CardDAV or WebDAV client with <code>{}/dav/</code>.</p>", crate::xml::escape(&ctx.principal.username), crate::xml::escape(&ctx.base));
        return Ok(([(header::CONTENT_TYPE, "text/html; charset=utf-8")], if head { String::new() } else { body }).into_response());
    };
    if directory::is_dir_path(path) && directory::active(ctx).await? {
        return directory::get(ctx, path, h, head).await;
    }
    let Some(n) = ctx.state.db.dav_node(ctx.principal.id, path).await? else { return Ok(empty(StatusCode::NOT_FOUND)) };
    if n.collection {
        return get_collection(ctx, user, &n, h, head).await;
    }
    if header_str(h, "if-none-match").is_none() && not_modified_since(h, n.updated_at) {
        let mut r = empty(StatusCode::NOT_MODIFIED);
        r.headers_mut().insert(header::ETAG, HeaderValue::from_str(&n.etag)?);
        return Ok(r);
    }
    if let Some(m) = header_str(h, "if-none-match") {
        if m.split(',').any(|x| x.trim() == n.etag || x.trim() == "*") {
            let mut r = empty(StatusCode::NOT_MODIFIED);
            r.headers_mut().insert(header::ETAG, HeaderValue::from_str(&n.etag)?);
            return Ok(r);
        }
    }
    // jCal/xCal, jCard/xCard where the client's Accept prefers them.
    let offered: &[&str] = match n.comp.as_str() {
        "VCARD" => &["text/vcard", jcal::CARD_JSON, jcal::CARD_XML],
        "" => &[],
        _ => &["text/calendar", jcal::CAL_JSON, jcal::CAL_XML],
    };
    let wanted = jcal::negotiate(header_str(h, "accept"), offered).filter(|t| !t.starts_with("text/"));
    let (data, len, ctype) = match wanted {
        Some(t) => {
            let mut text = String::from_utf8_lossy(&read_blob(&ctx.state, &n).await?).into_owned();
            if ctx.no_tz && n.comp != "VCARD" {
                text = tzdist::strip_standard_zones(&text);
            }
            let out = jcal::from_native(t, &text).unwrap_or(text);
            let len = out.len();
            (if head { vec![] } else { out.into_bytes() }, len as u64, format!("{t}; charset=utf-8"))
        }
        None if ctx.no_tz && !offered.is_empty() && n.comp != "VCARD" => {
            let text = tzdist::strip_standard_zones(&String::from_utf8_lossy(&read_blob(&ctx.state, &n).await?));
            let len = text.len() as u64;
            (if head { vec![] } else { text.into_bytes() }, len, n.ctype.clone())
        }
        None => {
            let ctype = if n.ctype.is_empty() { "application/octet-stream".into() } else { n.ctype.clone() };
            // An object a zero-access app sealed is kept with its sealed size.
            if head && offered.is_empty() {
                (vec![], n.size as u64, ctype)
            } else {
                let data = read_blob(&ctx.state, &n).await?;
                let len = data.len() as u64;
                (if head { vec![] } else { data }, len, ctype)
            }
        }
    };
    let mut r = Response::new(Body::from(data));
    let hd = r.headers_mut();
    if !offered.is_empty() {
        hd.insert(header::VARY, HeaderValue::from_static("Accept"));
    }
    hd.insert(header::CONTENT_TYPE, HeaderValue::from_str(&ctype).unwrap_or(HeaderValue::from_static("application/octet-stream")));
    hd.insert(header::ETAG, HeaderValue::from_str(&n.etag)?);
    if let Some(t) = n.prop_str("schedule_tag").and_then(|t| HeaderValue::from_str(&t).ok()) {
        hd.insert("schedule-tag", t);
    }
    hd.insert(header::CONTENT_LENGTH, HeaderValue::from(len));
    hd.insert(header::LAST_MODIFIED, HeaderValue::from_str(&crate::time::http_date(n.updated_at))?);
    attach::decorate(&n, &mut r);
    Ok(r)
}

/// If-Modified-Since: true when the resource hasn't changed since.
fn not_modified_since(h: &HeaderMap, modified: i64) -> bool {
    header_str(h, "if-modified-since")
        .and_then(|v| crate::time::parse_rfc2822(v.trim()))
        .is_some_and(|d| modified <= d.timestamp().as_second())
}

fn base_type(ct: &str) -> &str {
    ct.split(';').next().unwrap_or(ct).trim()
}

/// GET on a collection: a calendar as one iCalendar object, an address
/// book as concatenated vCards, anything else as an HTML listing.
async fn get_collection(ctx: &Ctx, user: &str, n: &Node, h: &HeaderMap, head: bool) -> Result<Response> {
    let st = &ctx.state;
    let kids = st.db.dav_children(ctx.principal.id, &n.path).await?;
    let token = st.db.dav_sync_token(n.id).await.unwrap_or(0);
    let etag = format!("\"c{}-{token}\"", n.id);
    let modified = kids.iter().map(|k| k.updated_at).chain(std::iter::once(n.updated_at)).max().unwrap_or(n.updated_at);
    let inm = header_str(h, "if-none-match");
    if inm.is_none() && not_modified_since(h, modified) {
        let mut r = empty(StatusCode::NOT_MODIFIED);
        r.headers_mut().insert(header::ETAG, HeaderValue::from_str(&etag)?);
        return Ok(r);
    }
    if let Some(m) = inm {
        if m.split(',').any(|x| x.trim() == etag || x.trim() == "*") {
            let mut r = empty(StatusCode::NOT_MODIFIED);
            r.headers_mut().insert(header::ETAG, HeaderValue::from_str(&etag)?);
            return Ok(r);
        }
    }
    let (ctype, body) = if n.is_calendar() {
        let mut cal = ical::Comp { name: "VCALENDAR".into(), ..Default::default() };
        cal.props.push(ical::Prop { name: "VERSION".into(), params: vec![], value: "2.0".into() });
        cal.props.push(ical::Prop { name: "PRODID".into(), params: vec![], value: "-//Picacho Server//DAV//EN".into() });
        let name = n.prop_str("displayname").unwrap_or_else(|| n.name().to_string());
        cal.props.push(ical::Prop { name: "X-WR-CALNAME".into(), params: vec![], value: name });
        let mut tzids = std::collections::HashSet::new();
        for k in kids.iter().filter(|k| !k.collection) {
            let Ok(data) = read_blob(st, k).await else { continue };
            let Ok(c) = ical::parse(&String::from_utf8_lossy(&data)) else { continue };
            for comp in c.comps {
                if comp.name == "VTIMEZONE" {
                    let id = comp.prop("TZID").map(|p| p.value.clone()).unwrap_or_default();
                    if !tzids.insert(id) {
                        continue;
                    }
                }
                cal.comps.push(comp);
            }
        }
        // VTIMEZONEs first.
        cal.comps.sort_by_key(|c| c.name != "VTIMEZONE");
        ("text/calendar; charset=utf-8", ical::serialize(&cal))
    } else if n.is_addressbook() {
        let mut out = String::new();
        for k in kids.iter().filter(|k| !k.collection) {
            if let Ok(d) = read_blob(st, k).await {
                out.push_str(&String::from_utf8_lossy(&d));
                if !out.ends_with("\r\n") {
                    out.push_str("\r\n");
                }
            }
        }
        ("text/vcard; charset=utf-8", out)
    } else {
        let title = crate::xml::escape(&href_node(user, &n.path, true));
        let mut html = format!("<!doctype html><meta charset=utf-8><title>{title}</title><h1>{title}</h1><table><tr><th>Name</th><th>Type</th><th>Size</th><th>Last modified</th></tr>");
        for c in &kids {
            let href = href_node(user, &c.path, c.collection);
            let ty = if c.is_calendar() {
                "text/calendar"
            } else if c.is_addressbook() {
                "text/vcard"
            } else if c.collection {
                "httpd/unix-directory"
            } else {
                base_type(&c.ctype)
            };
            html.push_str(&format!(
                "<tr><td><a href=\"{}\">{}{}</a></td><td>{}</td><td>{}</td><td>{}</td></tr>",
                crate::xml::escape(&href),
                crate::xml::escape(c.name()),
                if c.collection { "/" } else { "" },
                ty,
                if c.collection { "-".to_string() } else { c.size.to_string() },
                crate::time::rfc2822(c.updated_at)
            ));
        }
        html.push_str("</table>");
        ("text/html; charset=utf-8", html)
    };
    let len = body.len();
    let mut r = Response::new(Body::from(if head { String::new() } else { body }));
    let hd = r.headers_mut();
    hd.insert(header::CONTENT_TYPE, HeaderValue::from_static(ctype));
    hd.insert(header::ETAG, HeaderValue::from_str(&etag)?);
    hd.insert(header::CONTENT_LENGTH, HeaderValue::from(len as u64));
    hd.insert(header::LAST_MODIFIED, HeaderValue::from_str(&crate::time::http_date(modified))?);
    Ok(r)
}

async fn put(ctx: &Ctx, t: &Target, h: &HeaderMap, body: Bytes) -> Result<Response> {
    let Target::Node(user, path) = t else { return Ok(empty(StatusCode::METHOD_NOT_ALLOWED)) };
    let st = &ctx.state;
    let pid = ctx.principal.id;
    if path.split('/').count() < 2 {
        return Ok(empty(StatusCode::FORBIDDEN));
    }
    let existing = st.db.dav_node(pid, path).await?;
    if existing.as_ref().is_some_and(|n| n.collection || n.is_symlink()) {
        return Ok(empty(StatusCode::FORBIDDEN));
    }
    if let Some(r) = locks::check_write(ctx, user, path, h, false).await? {
        return Ok(r);
    }
    if let Some(e) = &existing {
        if let Some(r) = locks::check_resource(ctx, user, e, h).await? {
            return Ok(r);
        }
    }
    if let Some(code) = check_conditional(h, existing.as_ref().map(|n| n.etag.as_str())) {
        return Ok(empty(code));
    }
    if let Some(code) = check_schedule_tag(h, existing.as_ref()) {
        return Ok(empty(code));
    }
    let parent_path = parent_of(path);
    let Some(parent) = st.db.dav_node(pid, &parent_path).await? else { return Ok(empty(StatusCode::CONFLICT)) };
    if !parent.collection {
        return Ok(empty(StatusCode::CONFLICT));
    }
    let max = st.settings().dav.max_resource_bytes;
    if body.len() as u64 > max {
        return Ok(precondition(StatusCode::FORBIDDEN, if parent.is_calendar() { CALDAV } else { CARDDAV }, "max-resource-size"));
    }
    let mut ctype_in = header_str(h, "content-type").unwrap_or("application/octet-stream").to_string();
    let sent_type = ctype_in.clone();
    // jCal/xCal and jCard/xCard are kept as iCalendar and vCard.
    let body = match jcal::to_native(&ctype_in, &body) {
        Some(Ok(text)) if parent.is_calendar() || parent.is_addressbook() => {
            ctype_in = if parent.is_calendar() { "text/calendar".into() } else { "text/vcard".into() };
            Bytes::from(text)
        }
        Some(_) if parent.is_calendar() => return Ok(precondition(StatusCode::FORBIDDEN, CALDAV, "valid-calendar-data")),
        Some(_) if parent.is_addressbook() => return Ok(precondition(StatusCode::FORBIDDEN, CARDDAV, "valid-address-data")),
        _ => body,
    };
    // Standard zones may be left out (calendar-no-timezone, RFC 7809).
    let body = match std::str::from_utf8(&body) {
        Ok(text) if parent.is_calendar() && ctype_in.starts_with("text/calendar") => Bytes::from(tzdist::add_standard_zones(text)),
        _ => body,
    };
    let meta = match validate_content(ctx, user, &parent, path, &ctype_in, &body, existing.as_ref()).await? {
        Ok(m) => m,
        Err(r) => return Ok(r),
    };
    let ContentMeta { uid, comp, dtstart, dtend, ctype } = meta;
    if let Some(e) = &existing {
        if let Some(r) = bind::validate_others(ctx, user, e, &ctype, &body).await? {
            return Ok(r);
        }
    }
    // Implicit scheduling (RFC 6638): may add SCHEDULE-STATUS and SEQUENCE.
    let body: Bytes = if parent.is_calendar() && itip::on(st) {
        let old = match &existing {
            Some(n) => ical::parse(&String::from_utf8_lossy(&read_blob(st, n).await?)).ok(),
            None => None,
        };
        let new = ical::parse(&String::from_utf8_lossy(&body)).ok();
        let no_reply = header_str(h, "schedule-reply").is_some_and(|v| v.trim().eq_ignore_ascii_case("F"));
        match itip::on_change(st, &ctx.principal, itip::Change { old: old.as_ref(), new: new.as_ref(), no_reply }).await {
            Ok(Some(c)) => Bytes::from(ical::serialize(&c)),
            Ok(None) => body,
            Err(e) => {
                tracing::warn!("scheduling {path}: {e:#}");
                body
            }
        }
    } else {
        body
    };
    let old_size = existing.as_ref().map(|n| n.size).unwrap_or(0);
    let quota = ctx.principal.quota_bytes;
    let used = st.db.dav_principal_by_id(pid).await?.map(|p| p.used_bytes).unwrap_or(0);
    if quota > 0 && used - old_size + body.len() as i64 > quota {
        return Ok(precondition(StatusCode::INSUFFICIENT_STORAGE, DAV, "quota-not-exceeded"));
    }
    let section = path.split('/').next().unwrap_or("files").to_string();
    let key = write_blob(st, pid, &section, path, &body).await?;
    let etag = etag_of(&body);
    let mut props = existing.as_ref().map(|n| n.props.clone()).unwrap_or_default();
    if let Some(old) = existing.as_ref().filter(|_| parent.is_addressbook()) {
        card_parts::note(st, old, &body, &etag, &mut props).await;
    }
    // RFC 6638 3.2.10: a client's write gives the object a new Schedule-Tag;
    // the server's own updates (answers merged in) keep it.
    let schedule_tag = if parent.is_calendar() {
        let t = format!("\"s-{}\"", &uuid::Uuid::new_v4().simple().to_string()[..16]);
        props.insert("schedule_tag".into(), json!(t));
        Some(t)
    } else {
        None
    };
    st.db.dav_put(pid, &NewNode { path, collection: false, kind: "", blob: &key, size: body.len() as i64, etag: &etag, ctype: &ctype, props: &props, uid: &uid, comp: &comp, dtstart, dtend }).await?;
    if let Some(old) = &existing {
        delete_blob(st, &section, &old.blob).await;
    }
    st.db.dav_usage(pid, body.len() as i64 - old_size).await?;
    if let Some(old) = &existing {
        jmap_retype(st, pid, old, &comp).await;
    }
    record_change(st, pid, path, false).await;
    if existing.is_some() && parent.is_calendar() {
        attach::sweep(ctx).await?;
    }
    if ctx.me.is_some() && parent.is_calendar() {
        share::announce_change(ctx, path, if existing.is_some() { "updated" } else { "created" }, &String::from_utf8_lossy(&body)).await;
    }
    // RFC 8144 3.2: the resource as stored, where the client asks for it.
    let mut r = if prefer_of(h).iter().any(|p| p == "return=representation") {
        // In the form it was sent in.
        let (out, out_type) = match jcal::from_native(&sent_type, &String::from_utf8_lossy(&body)) {
            Some(x) => (Bytes::from(x), sent_type.clone()),
            None => (body.clone(), ctype.clone()),
        };
        let mut r = Response::new(Body::from(out));
        *r.status_mut() = if existing.is_some() { StatusCode::OK } else { StatusCode::CREATED };
        r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_str(&out_type).unwrap_or(HeaderValue::from_static("application/octet-stream")));
        r.headers_mut().insert(header::CONTENT_LOCATION, HeaderValue::from_str(&href_node(user, path, false))?);
        r
    } else {
        empty(if existing.is_some() { StatusCode::NO_CONTENT } else { StatusCode::CREATED })
    };
    r.headers_mut().insert(header::ETAG, HeaderValue::from_str(&etag)?);
    if let Some(t) = &schedule_tag {
        r.headers_mut().insert("schedule-tag", HeaderValue::from_str(t)?);
    }
    Ok(r)
}

/// POST to a collection's add-member URL (RFC 5995): the server names the
/// new member and says where it is (Location).
async fn add_member(ctx: &Ctx, t: &Target, h: &HeaderMap, body: Bytes) -> Result<Response> {
    let Target::Node(user, path) = t else { return Ok(empty(StatusCode::NOT_FOUND)) };
    let coll = path.trim_end_matches("/;add-member").to_string();
    let Some(c) = ctx.state.db.dav_node(ctx.principal.id, &coll).await? else { return Ok(empty(StatusCode::NOT_FOUND)) };
    if !c.collection || c.is_home() || c.kind == "schedule-inbox" {
        return Ok(empty(StatusCode::METHOD_NOT_ALLOWED));
    }
    let ext = if c.is_calendar() {
        "ics".to_string()
    } else if c.is_addressbook() {
        "vcf".to_string()
    } else {
        header_str(h, "content-type").and_then(|ct| mime_guess::get_mime_extensions_str(base_type(ct))).and_then(|e| e.first()).map(|e| e.to_string()).unwrap_or_else(|| "bin".into())
    };
    let new_path = format!("{coll}/{}.{ext}", uuid::Uuid::new_v4());
    let new_t = Target::Node(user.clone(), new_path.clone());
    let mut h2 = h.clone();
    h2.insert("if-none-match", HeaderValue::from_static("*"));
    let mut r = put(ctx, &new_t, &h2, body).await?;
    if r.status() == StatusCode::CREATED || r.status() == StatusCode::OK {
        *r.status_mut() = StatusCode::CREATED;
        r.headers_mut().insert(header::LOCATION, HeaderValue::from_str(&href_node(user, &new_path, false))?);
    }
    Ok(r)
}

/// If-Schedule-Tag-Match (RFC 6638 8.3): the object's scheduling version.
fn check_schedule_tag(h: &HeaderMap, existing: Option<&Node>) -> Option<StatusCode> {
    let want = header_str(h, "if-schedule-tag-match")?.trim();
    let have = existing.and_then(|n| n.prop_str("schedule_tag"));
    match have {
        Some(t) if t == want => None,
        _ => Some(StatusCode::PRECONDITION_FAILED),
    }
}

pub struct ContentMeta {
    pub uid: String,
    pub comp: String,
    pub dtstart: Option<i64>,
    pub dtend: Option<i64>,
    pub ctype: String,
}

/// Check content stored at `path` under `parent` (calendar object and
/// address object rules, UID uniqueness). Err(response) when refused.
pub async fn validate_content(ctx: &Ctx, user: &str, parent: &Node, path: &str, ctype_in: &str, body: &[u8], existing: Option<&Node>) -> Result<Result<ContentMeta, Response>> {
    let st = &ctx.state;
    let pid = ctx.principal.id;
    let parent_path = parent.path.clone();
    let mut ctype = ctype_in.to_string();
    let (mut uid, mut comp, mut dtstart, mut dtend) = (String::new(), String::new(), None, None);
    if parent.is_calendar() || parent.is_addressbook() {
        let text = match std::str::from_utf8(body) {
            Ok(t) => t,
            Err(_) => return Ok(Err(precondition(StatusCode::FORBIDDEN, if parent.is_calendar() { CALDAV } else { CARDDAV }, if parent.is_calendar() { "valid-calendar-data" } else { "valid-address-data" }))),
        };
        if parent.is_calendar() {
            if !ctype.to_ascii_lowercase().starts_with("text/calendar") && !ctype.starts_with("application/octet-stream") {
                return Ok(Err(precondition(StatusCode::FORBIDDEN, CALDAV, "supported-calendar-data")));
            }
            if ical::has_controls(text) {
                return Ok(Err(precondition(StatusCode::FORBIDDEN, CALDAV, "valid-calendar-data")));
            }
            let cal = match ical::parse(text) {
                Ok(c) => c,
                Err(_) => return Ok(Err(precondition(StatusCode::FORBIDDEN, CALDAV, "valid-calendar-data"))),
            };
            let allowed: Vec<String> = parent.prop_str("components").unwrap_or_default().split(',').filter(|s| !s.is_empty()).map(|s| s.to_string()).collect();
            match ical::validate_calendar(&cal, &allowed) {
                Ok((u, c)) => {
                    uid = u;
                    comp = c;
                }
                Err((cond, _)) => return Ok(Err(precondition(StatusCode::FORBIDDEN, CALDAV, cond))),
            }
            let (s, e) = ical::bounds(&cal);
            dtstart = s;
            dtend = e;
            ctype = "text/calendar; charset=utf-8".into();
        } else {
            if !ctype.to_ascii_lowercase().starts_with("text/vcard") && !ctype.to_ascii_lowercase().starts_with("text/x-vcard") && !ctype.starts_with("application/octet-stream") {
                return Ok(Err(precondition(StatusCode::FORBIDDEN, CARDDAV, "supported-address-data")));
            }
            let card = match ical::parse(text) {
                Ok(c) => c,
                Err(_) => return Ok(Err(precondition(StatusCode::FORBIDDEN, CARDDAV, "valid-address-data"))),
            };
            match ical::validate_vcard(&card) {
                Ok(u) => uid = u,
                Err((cond, _)) => return Ok(Err(precondition(StatusCode::FORBIDDEN, CARDDAV, cond))),
            }
            comp = "VCARD".into();
            ctype = "text/vcard; charset=utf-8".into();
        }
        // Changing the UID of an existing resource isn't allowed.
        if let Some(e) = existing {
            if !e.uid.is_empty() && e.uid != st.db.dav_uid_key(pid, &uid).await? {
                let ns = if parent.is_calendar() { CALDAV } else { CARDDAV };
                return Ok(Err(precondition(StatusCode::FORBIDDEN, ns, "no-uid-conflict")));
            }
        }
        if !uid.is_empty() {
            if let Some(other) = st.db.dav_by_uid(pid, &parent_path, &uid).await? {
                if other.path != *path {
                    let ns = if parent.is_calendar() { CALDAV } else { CARDDAV };
                    let mut w = crate::xml::Writer::new().prefix("D", DAV).prefix("C", ns);
                    w.open(DAV, "error");
                    w.open(ns, "no-uid-conflict");
                    w.text_el(DAV, "href", &href_node(user, &other.path, false));
                    w.close(ns, "no-uid-conflict");
                    w.close(DAV, "error");
                    return Ok(Err(xml_response(StatusCode::FORBIDDEN, w.finish())));
                }
            }
        }
    } else if parent.path.starts_with("calendars") || parent.path.starts_with("addressbooks") {
        // Plain files only belong under files/.
        return Ok(Err(empty(StatusCode::FORBIDDEN)));
    }
    Ok(Ok(ContentMeta { uid, comp, dtstart, dtend, ctype }))
}

async fn delete(ctx: &Ctx, t: &Target, h: &HeaderMap) -> Result<Response> {
    let Target::Node(user, path) = t else { return Ok(empty(StatusCode::FORBIDDEN)) };
    let st = &ctx.state;
    let Some(n) = st.db.dav_node(ctx.principal.id, path).await? else { return Ok(empty(StatusCode::NOT_FOUND)) };
    if n.is_home() {
        return Ok(empty(StatusCode::FORBIDDEN));
    }
    if let Some(code) = check_conditional(h, Some(&n.etag)) {
        return Ok(empty(code));
    }
    if let Some(code) = check_schedule_tag(h, Some(&n)) {
        return Ok(empty(code));
    }
    remove_binding(ctx, user, path, &n, h).await
}

/// Remove the binding at `path` to `n` (DELETE, UNBIND: RFC 5842 2.6, 5).
/// The resource goes with its last binding, and only then are attendees
/// told of a cancelled event and sharers of a deleted one.
pub(crate) async fn remove_binding(ctx: &Ctx, user: &str, path: &str, n: &Node, h: &HeaderMap) -> Result<Response> {
    let st = &ctx.state;
    if let Some(r) = locks::check_write(ctx, user, path, h, n.collection).await? {
        return Ok(r);
    }
    let others = bind::others(st, ctx.principal.id, n).await?;
    let last = others.is_empty();
    let old = if last && !n.collection && n.section() == "calendars" && itip::on(st) && !path.starts_with(itip::INBOX) {
        ical::parse(&String::from_utf8_lossy(&read_blob(st, n).await?)).ok()
    } else {
        None
    };
    let before = if last && ctx.me.is_some() && !n.collection && n.section() == "calendars" { Some(String::from_utf8_lossy(&read_blob(st, n).await?).into_owned()) } else { None };
    // A calendar going takes the events it holds the last binding of with
    // it: their attendees are told, as for a DELETE of each (RFC 6638 3.2).
    let inside = if n.collection && n.section() == "calendars" && itip::on(st) && !path.starts_with(itip::INBOX) && !attach::touches(path) {
        scheduling_objects_in(st, ctx.principal.id, path).await?
    } else {
        vec![]
    };
    let gone = if ctx.me.is_some() && n.is_calendar() { manage::going(st, ctx.principal.id, path).await? } else { vec![] };
    remove_tree(ctx, path).await?;
    // Zero-access: the bindings left may now share a folder key.
    let mut parents: Vec<&str> = others.iter().filter(|o| !o.collection).map(|o| o.parent.as_str()).collect();
    parents.dedup();
    for parent in parents {
        if let Some(c) = st.db.dav_node(ctx.principal.id, parent).await? {
            za_reseal(st, &ctx.principal, Some(c.id));
        }
    }
    if let Some(text) = &before {
        share::announce_change(ctx, path, "destroyed", text).await;
    }
    if let Some(me) = &ctx.me {
        manage::announce_gone(st, &ctx.principal, me, &gone).await;
    }
    let no_reply = header_str(h, "schedule-reply").is_some_and(|v| v.trim().eq_ignore_ascii_case("F"));
    for (at, old) in old.iter().map(|o| (path, o)).chain(inside.iter().map(|(p, o)| (p.as_str(), o))) {
        if let Err(e) = itip::on_change(st, &ctx.principal, itip::Change { old: Some(old), new: None, no_reply }).await {
            tracing::warn!("scheduling {at}: {e:#}");
        }
    }
    if n.section() == "calendars" && !attach::touches(path) {
        attach::sweep(ctx).await?;
    }
    Ok(empty(StatusCode::NO_CONTENT))
}

/// The scheduling objects (events with an organizer) under collection
/// `path` whose resources have no binding outside it, once each: those its
/// removal deletes. Others aren't kept in memory.
async fn scheduling_objects_in(st: &State, pid: i64, path: &str) -> Result<Vec<(String, ical::Comp)>> {
    let nodes: Vec<Node> = st.db.dav_subtree(pid, path).await?.into_iter().filter(|x| !x.collection && !attach::touches(&x.path)).collect();
    if nodes.is_empty() {
        return Ok(vec![]);
    }
    let resources: Vec<i64> = nodes.iter().map(|x| x.resource_id).collect();
    let elsewhere = st.db.dav_bound_outside(pid, path, &resources).await?;
    let mut seen = std::collections::HashSet::new();
    let mut out = vec![];
    for x in nodes {
        if elsewhere.contains(&x.resource_id) || !seen.insert(x.resource_id) {
            continue;
        }
        let Ok(data) = read_blob(st, &x).await else { continue };
        if !data.windows(9).any(|w| w.eq_ignore_ascii_case(b"ORGANIZER")) {
            continue;
        }
        if let Ok(c) = ical::parse(&String::from_utf8_lossy(&data)) {
            out.push((x.path, c));
        }
    }
    Ok(out)
}

async fn remove_tree(ctx: &Ctx, path: &str) -> Result<()> {
    let st = &ctx.state;
    let sharees = file_share::affected(st, &ctx.principal, path, None).await?;
    let nodes = st.db.dav_delete(ctx.principal.id, path).await?;
    st.db.dav_usage(ctx.principal.id, -nodes.iter().map(|n| n.size).sum::<i64>()).await?;
    after_removal(st, &ctx.principal, path, &nodes, &sharees).await;
    Ok(())
}

/// What goes with `nodes`, which `dav_delete` took from `path`: their links,
/// objects and locks. `sharees` (`file_share::affected`) are told.
async fn after_removal(st: &State, owner: &Principal, path: &str, nodes: &[Node], sharees: &[i64]) {
    links::forget_deleted(st, owner.id, nodes).await;
    for n in nodes {
        delete_blob(st, n.section(), &n.blob).await;
        jmap_change(st, owner.id, n, "d").await;
    }
    record_change(st, owner.id, path, true).await;
    file_share::tell(st, owner, sharees).await;
    locks::drop_locks(st, owner.id, path).await;
}

async fn mkcol(ctx: &Ctx, t: &Target, h: &HeaderMap, body: &[u8], calendar: bool) -> Result<Response> {
    let Target::Node(user, path) = t else { return Ok(empty(StatusCode::METHOD_NOT_ALLOWED)) };
    let st = &ctx.state;
    let pid = ctx.principal.id;
    if path.split('/').count() < 2 {
        return Ok(empty(StatusCode::METHOD_NOT_ALLOWED));
    }
    if st.db.dav_node(pid, path).await?.is_some() {
        // MKCOL: 405 (RFC 4918); MKCALENDAR: 403 resource-must-be-null (RFC 4791 5.3.1).
        return Ok(if calendar { precondition(StatusCode::FORBIDDEN, DAV, "resource-must-be-null") } else { empty(StatusCode::METHOD_NOT_ALLOWED) });
    }
    let parent_path = parent_of(path);
    let Some(parent) = st.db.dav_node(pid, &parent_path).await? else { return Ok(empty(StatusCode::CONFLICT)) };
    if !parent.collection {
        return Ok(empty(StatusCode::CONFLICT));
    }
    if let Some(r) = locks::check_write(ctx, user, path, h, false).await? {
        return Ok(r);
    }
    let section = path.split('/').next().unwrap_or("");
    let mut kind = String::new();
    let mut props = Map::new();
    let mut set_props: Vec<crate::xml::Element> = vec![];
    if !body.is_empty() {
        let doc = match crate::xml::parse(body) {
            Ok(d) => d,
            Err(_) => return Ok(empty(StatusCode::UNSUPPORTED_MEDIA_TYPE)),
        };
        let ok_root = if calendar { doc.is(CALDAV, "mkcalendar") } else { doc.is(DAV, "mkcol") };
        if !ok_root {
            return Ok(empty(StatusCode::UNSUPPORTED_MEDIA_TYPE));
        }
        for set in doc.children_named(DAV, "set") {
            if let Some(p) = set.child(DAV, "prop") {
                for e in p.elements() {
                    if e.is(DAV, "resourcetype") {
                        if e.child(CALDAV, "calendar").is_some() {
                            kind = "calendar".into();
                        } else if e.child(CARDDAV, "addressbook").is_some() {
                            kind = "addressbook".into();
                        } else if e.elements().any(|x| !x.is(DAV, "collection")) {
                            return Ok(precondition(StatusCode::FORBIDDEN, DAV, "valid-resourcetype"));
                        }
                    } else {
                        set_props.push(e.in_lang(&[p, set, &doc]));
                    }
                }
            }
        }
    }
    if calendar {
        kind = "calendar".into();
    }
    // Calendars live under calendars/<user>/, address books under addressbooks/<user>/.
    match kind.as_str() {
        "calendar" if !(section == "calendars" && parent.kind == "calendar-home") => {
            return Ok(precondition(StatusCode::FORBIDDEN, CALDAV, "calendar-collection-location-ok"))
        }
        "addressbook" if !(section == "addressbooks" && parent.kind == "addressbook-home") => {
            return Ok(precondition(StatusCode::FORBIDDEN, CARDDAV, "addressbook-collection-location-ok"))
        }
        "" if section != "files" => return Ok(empty(StatusCode::FORBIDDEN)),
        _ => {}
    }
    if kind == "calendar" {
        // RFC 7953 7.1: VAVAILABILITY too, advertised where it's taken.
        props.insert("components".into(), json!("VEVENT,VTODO,VJOURNAL,VAVAILABILITY"));
    }
    // Apply the requested properties (atomically: reject all on any failure).
    let failures = props::apply_set(&kind, &mut props, &set_props);
    if !failures.is_empty() {
        let mut w = crate::xml::Writer::new().prefix("D", DAV);
        w.open(DAV, "mkcol-response");
        w.open(DAV, "propstat");
        w.open(DAV, "prop");
        for e in &set_props {
            w.empty(&e.ns, &e.name);
        }
        w.close(DAV, "prop");
        w.text_el(DAV, "status", &status_line(StatusCode::FORBIDDEN));
        w.close(DAV, "propstat");
        w.close(DAV, "mkcol-response");
        return Ok(xml_response(StatusCode::FORBIDDEN, w.finish()));
    }
    st.db.dav_put(pid, &NewNode { path, collection: true, kind: &kind, blob: "", size: 0, etag: "", ctype: "", props: &props, uid: "", comp: "", dtstart: None, dtend: None }).await?;
    record_change(st, pid, path, false).await;
    let mut r = empty(StatusCode::CREATED);
    r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    Ok(r)
}

async fn copy_move(ctx: &Ctx, t: &Target, h: &HeaderMap, mv: bool) -> Result<Response> {
    let Target::Node(user, src) = t else { return Ok(empty(StatusCode::FORBIDDEN)) };
    let st = &ctx.state;
    let pid = ctx.principal.id;
    let Some(dest_h) = header_str(h, "destination") else { return Ok(empty(StatusCode::BAD_REQUEST)) };
    let Some(Target::Node(du, dst)) = target(dest_h) else { return Ok(empty(StatusCode::BAD_GATEWAY)) };
    if destination::elsewhere(st.config.web.public_url.as_deref(), h) {
        return Ok(empty(StatusCode::BAD_GATEWAY));
    }
    if du != *user {
        return copy_across::copy_move(ctx, (user, src), (&du, &dst), h, mv).await;
    }
    if dst.split('/').next() != src.split('/').next() || dst.split('/').count() < 2 {
        return Ok(empty(StatusCode::FORBIDDEN));
    }
    let Some(node) = st.db.dav_node(pid, src).await? else { return Ok(empty(StatusCode::NOT_FOUND)) };
    if node.is_home() {
        return Ok(empty(StatusCode::FORBIDDEN));
    }
    // Overwriting a folder the source is in would delete the source first.
    if dst == *src || dst.starts_with(&format!("{src}/")) || src.starts_with(&format!("{dst}/")) {
        return Ok(empty(StatusCode::FORBIDDEN));
    }
    let depth_inf = !matches!(header_str(h, "depth"), Some("0"));
    if mv && !depth_inf && node.collection {
        return Ok(empty(StatusCode::BAD_REQUEST));
    }
    let overwrite = header_str(h, "overwrite").map(|o| !o.trim().eq_ignore_ascii_case("F")).unwrap_or(true);
    let dest_parent = parent_of(&dst);
    let Some(dp) = st.db.dav_node(pid, &dest_parent).await? else { return Ok(empty(StatusCode::CONFLICT)) };
    if !dp.collection {
        return Ok(empty(StatusCode::CONFLICT));
    }
    if (dp.is_calendar() || dp.is_addressbook()) && node.collection {
        return Ok(empty(StatusCode::FORBIDDEN));
    }
    let existing = st.db.dav_node(pid, &dst).await?;
    if existing.is_some() && !overwrite {
        return Ok(empty(StatusCode::PRECONDITION_FAILED));
    }
    if mv {
        if let Some(r) = locks::check_write(ctx, user, src, h, node.collection).await? {
            return Ok(r);
        }
    }
    if let Some(r) = locks::check_write(ctx, user, &dst, h, existing.as_ref().is_some_and(|e| e.collection)).await? {
        return Ok(r);
    }
    // Calendar/address object rules and UID uniqueness at the destination
    // (a rename within the same collection keeps its UID).
    if !node.collection && (dp.is_calendar() || dp.is_addressbook()) && !(mv && dest_parent == node.parent) {
        let data = read_blob(st, &node).await?;
        if let Err(r) = validate_content(ctx, user, &dp, &dst, &node.ctype, &data, existing.as_ref()).await? {
            return Ok(r);
        }
    }
    let nodes = if node.collection && depth_inf { st.db.dav_subtree(pid, src).await? } else { vec![node.clone()] };
    let added = if mv { 0 } else { nodes.iter().map(|n| n.size).sum::<i64>() };
    let freed = if added > 0 && existing.is_some() { st.db.dav_frees(pid, &dst).await? } else { 0 };
    if added > 0 && !st.db.dav_reserve(pid, added, freed).await? {
        return Ok(precondition(StatusCode::INSUFFICIENT_STORAGE, DAV, "quota-not-exceeded"));
    }
    let mut stored = 0i64;
    let types_before = if mv && !node.collection { resource_types(st, pid, node.resource_id).await } else { vec![] };
    let sharees = if mv { file_share::affected(st, &ctx.principal, src, None).await? } else { vec![] };
    let done: Result<()> = async {
        if existing.is_some() {
            remove_tree(ctx, &dst).await?;
        }
        for n in &nodes {
            let new_path = format!("{dst}{}", &n.path[src.len()..]);
            let blob = if mv || n.blob.is_empty() {
                n.blob.clone()
            } else {
                let data = read_blob(st, n).await?;
                write_blob(st, pid, n.section(), &new_path, &data).await?
            };
            let mut props = n.props.clone();
            if !mv {
                crate::jmap::filenode::drop_role(&mut props);
            }
            // A move keeps the resource (and so its other bindings' object);
            // a copy is a new one with an object of its own.
            let resource = if mv { Some(n.resource_id) } else { None };
            let new_id = st
                .db
                .dav_put_as(pid, &NewNode { path: &new_path, collection: n.collection, kind: &n.kind, blob: &blob, size: n.size, etag: &n.etag, ctype: &n.ctype, props: &props, uid: &n.uid, comp: &n.comp, dtstart: n.dtstart, dtend: n.dtend }, resource)
                .await?;
            if mv && n.collection && n.section() == "files" {
                st.db.dav_move_grants(n.id, new_id).await?;
            }
            if !mv {
                stored += n.size;
            }
            note_change(st, pid, &new_path, false, false).await;
        }
        Ok(())
    }
    .await;
    if let Err(e) = done {
        // What wasn't written takes no space.
        if stored < added {
            st.db.dav_usage(pid, stored - added).await?;
        }
        return Err(e);
    }
    if mv {
        // Remove the source rows without deleting blobs now owned by the destination.
        let gone = st.db.dav_delete(pid, src).await?;
        note_change(st, pid, src, true, false).await;
        file_share::tell(st, &ctx.principal, &sharees).await;
        // JMAP: moved collections and files are new ones (new ids), so the
        // old ones go; a moved calendar or contact object keeps its resource, and so its id, but may stop
        // being an event or task where it went.
        for c in gone.iter().filter(|c| c.collection || c.section() == "files") {
            log_jmap_kinds(st, pid, c.id, jmap_kinds(c), "d").await;
        }
        if !node.collection {
            jmap_rebound(st, pid, node.resource_id, &types_before, false).await;
        }
        locks::drop_locks(st, pid, src).await;
        // Zero-access: moved objects keep their seal; resealed to the
        // destination's key (a moved collection is a new one: everything).
        za_reseal(st, &ctx.principal, (!node.collection).then_some(dp.id));
    }
    Ok(empty(if existing.is_some() { StatusCode::NO_CONTENT } else { StatusCode::CREATED }))
}

// ------------------------------------------------------------------ export / import / sweep

/// Add the account's DAV data to an export zip: dav/<path>.
pub async fn export_into<W: std::io::Write + std::io::Seek>(state: &State, account_id: i64, z: &mut zip::ZipWriter<W>, opt: zip::write::SimpleFileOptions) -> Result<()> {
    use std::io::Write;
    let Some(p) = state.db.dav_principal_for_account(account_id).await? else { return Ok(()) };
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!("SELECT {N_COLS} FROM dav_nodes WHERE principal_id = $1 ORDER BY path"))).bind(p.id).fetch_all(&state.db.pool).await?;
    let mut collections = serde_json::Map::new();
    // Resources bound more than once (RFC 5842): every binding is a file of
    // its own (any importer gets them all), and `.bindings.json` says which
    // are the same resource, so an import here binds them again.
    let mut bound: std::collections::HashMap<i64, Vec<String>> = Default::default();
    let mut symlinks: Vec<String> = vec![];
    for r in rows {
        let n = node_from(&r)?;
        if n.collection {
            collections.insert(n.path.clone(), json!({"kind": n.kind, "props": n.props}));
            continue;
        }
        if n.is_symlink() {
            symlinks.push(n.path.clone());
        }
        bound.entry(n.resource_id).or_default().push(n.path.clone());
        let data = read_blob(state, &n).await?;
        z.start_file(format!("dav/{}", n.path), opt)?;
        z.write_all(&data)?;
    }
    z.start_file("dav/.collections.json", opt)?;
    z.write_all(serde_json::to_vec(&collections)?.as_slice())?;
    if !symlinks.is_empty() {
        z.start_file(format!("dav/{}", symlink::MANIFEST), opt)?;
        z.write_all(serde_json::to_vec(&json!({"version": 1, "paths": symlinks}))?.as_slice())?;
    }
    let mut groups: Vec<Vec<String>> = bound.into_values().filter(|g| g.len() > 1).collect();
    if !groups.is_empty() {
        groups.sort();
        z.start_file(format!("dav/{}", bind::MANIFEST), opt)?;
        z.write_all(serde_json::to_vec(&json!({"version": 1, "groups": groups}))?.as_slice())?;
    }
    Ok(())
}

/// A folder an import made under `files/`: a new FileNode to JMAP clients,
/// which are told of the files in it.
async fn note_imported_folder(state: &State, principal: i64, path: &str) -> Result<()> {
    if let Some(n) = state.db.dav_node(principal, path).await?.filter(|n| n.section() == "files") {
        jmap_change(state, principal, &n, "c").await;
    }
    Ok(())
}

/// Import one `dav/<path>` zip entry for an account's principal.
pub async fn import_entry(state: &State, account_id: i64, name: &str, data: &[u8]) -> Result<bool> {
    let Some(acc) = state.db.get_account(account_id).await? else { return Ok(false) };
    let Some(p) = principal_for_account(state, &acc).await? else { return Ok(false) };
    ensure_homes(state, &p).await?;
    let rel = name.trim_start_matches("dav/");
    if rel == bind::MANIFEST {
        bind::import_manifest(state, &p, data).await?;
        return Ok(false);
    }
    if rel == symlink::MANIFEST {
        symlink::import_manifest(state, &p, data).await?;
        return Ok(false);
    }
    if rel == ".collections.json" {
        let cols: Map<String, Value> = serde_json::from_slice(data).unwrap_or_default();
        for (path, v) in cols {
            if state.db.dav_node(p.id, &path).await?.is_none() && target(&format!("/dav/{}/x/", path.split('/').next().unwrap_or(""))).is_some() {
                let props = v["props"].as_object().cloned().unwrap_or_default();
                let kind = v["kind"].as_str().unwrap_or("").to_string();
                state.db.dav_put(p.id, &NewNode { path: &path, collection: true, kind: &kind, blob: "", size: 0, etag: "", ctype: "", props: &props, uid: "", comp: "", dtstart: None, dtend: None }).await?;
                note_imported_folder(state, p.id, &path).await?;
            }
        }
        return Ok(false);
    }
    if rel.split('/').any(|s| s.is_empty() || s == ".." || s == ".") || rel.split('/').count() < 2 {
        return Ok(false);
    }
    // Parents first (plain collections under files/).
    let mut cur = String::new();
    let segs: Vec<&str> = rel.split('/').collect();
    for s in &segs[..segs.len() - 1] {
        if !cur.is_empty() {
            cur.push('/');
        }
        cur.push_str(s);
        if state.db.dav_node(p.id, &cur).await?.is_none() {
            let kind = if cur.starts_with("calendars/") && cur.matches('/').count() == 1 {
                "calendar"
            } else if cur.starts_with("addressbooks/") && cur.matches('/').count() == 1 {
                "addressbook"
            } else {
                ""
            };
            let e = Map::new();
            state.db.dav_put(p.id, &NewNode { path: &cur, collection: true, kind, blob: "", size: 0, etag: "", ctype: "", props: &e, uid: "", comp: "", dtstart: None, dtend: None }).await?;
            note_imported_folder(state, p.id, &cur).await?;
        }
    }
    let section = segs[0];
    let (mut uid, mut comp, mut ds, mut de, mut ctype) = (String::new(), String::new(), None, None, "application/octet-stream".to_string());
    if section == "calendars" || section == "addressbooks" {
        let Ok(c) = ical::parse(&String::from_utf8_lossy(data)) else { return Ok(false) };
        uid = c.comps.iter().find(|x| x.name != "VTIMEZONE").and_then(|x| x.prop("UID")).or(c.prop("UID")).map(|u| u.value.clone()).unwrap_or_default();
        if section == "calendars" {
            comp = c.comps.iter().find(|x| x.name != "VTIMEZONE").map(|x| x.name.clone()).unwrap_or_default();
            let b = ical::bounds(&c);
            ds = b.0;
            de = b.1;
            ctype = "text/calendar; charset=utf-8".into();
        } else {
            comp = "VCARD".into();
            ctype = "text/vcard; charset=utf-8".into();
        }
    } else if let Some(g) = mime_guess::from_path(rel).first() {
        ctype = g.to_string();
    }
    let key = write_blob(state, p.id, section, rel, data).await?;
    let e = Map::new();
    let old = state.db.dav_node(p.id, rel).await?;
    state.db.dav_put(p.id, &NewNode { path: rel, collection: false, kind: "", blob: &key, size: data.len() as i64, etag: &etag_of(data), ctype: &ctype, props: &e, uid: &uid, comp: &comp, dtstart: ds, dtend: de }).await?;
    if let Some(o) = old {
        delete_blob(state, section, &o.blob).await;
    }
    state.db.dav_usage(p.id, data.len() as i64).await?;
    record_change(state, p.id, rel, false).await;
    Ok(true)
}

/// Delete DAV objects no node refers to (after `grace` seconds).
pub async fn sweep_orphans(state: &State, grace: i64) -> Result<usize> {
    let used: std::collections::HashSet<String> = sqlx::query("SELECT blob FROM dav_nodes WHERE blob <> ''").fetch_all(&state.db.pool).await?.iter().map(|r| r.get(0)).collect();
    let mut removed = 0;
    let t = now();
    for (section, b) in [("files", &state.dav.files), ("calendars", &state.dav.calendars), ("addressbooks", &state.dav.contacts)] {
        for k in b.list().await?.into_iter().filter(|k| k.starts_with("dav-") && !used.contains(k)) {
            let seen: Option<i64> = sqlx::query("SELECT first_seen FROM gc_seen WHERE key = $1").bind(&k).fetch_optional(&state.db.pool).await?.map(|r| r.get(0));
            match seen {
                Some(first) if t - first >= grace => {
                    delete_blob(state, section, &k).await;
                    let _g = state.db.wl().await;
                    let _ = sqlx::query("DELETE FROM gc_seen WHERE key = $1").bind(&k).execute(&state.db.pool).await;
                    removed += 1;
                }
                Some(_) => {}
                None => {
                    let _g = state.db.wl().await;
                    let _ = sqlx::query("INSERT INTO gc_seen (key, first_seen) VALUES ($1, $2) ON CONFLICT DO NOTHING").bind(&k).bind(t).execute(&state.db.pool).await;
                }
            }
        }
    }
    // Zero-access key notes (src/za.rs) of blobs no node refers to any more.
    // One noted while its node is being written may go too: a reseal pass
    // reads such a blob's header and notes it again.
    let noted: Vec<String> = sqlx::query("SELECT blob FROM za_dav_keys").fetch_all(&state.db.pool).await?.iter().map(|r| r.get(0)).collect();
    for k in noted.iter().filter(|k| !used.contains(*k)) {
        let _g = state.db.wl().await;
        let _ = sqlx::query("DELETE FROM za_dav_keys WHERE blob = $1").bind(k).execute(&state.db.pool).await;
        let _ = crate::za_bindings::forget(state, k).await;
    }
    Ok(removed)
}

#[cfg(test)]
#[path = "prefer_tests.rs"]
mod prefer_tests;

#[cfg(test)]
#[path = "jmap_kinds_tests.rs"]
mod jmap_kinds_tests;

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn targets() {
        assert_eq!(target("/dav/"), Some(Target::Root));
        assert_eq!(target("/dav/principals/bob%40x.com/"), Some(Target::Principal("bob@x.com".into())));
        assert_eq!(target("/dav/calendars/bob@x.com/work/ev%201.ics"), Some(Target::Node("bob@x.com".into(), "calendars/work/ev 1.ics".into())));
        assert_eq!(target("http://h:8080/dav/files/bob/a/b/"), Some(Target::Node("bob".into(), "files/a/b".into())));
        assert_eq!(target("/dav/files/bob/../x"), None);
        assert_eq!(href_node("bob@x.com", "calendars/work/ev 1.ics", false), "/dav/calendars/bob@x.com/work/ev%201.ics");
        assert_eq!(href_node("bob", "files", true), "/dav/files/bob/");
    }
}
