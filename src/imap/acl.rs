//! IMAP ACL (RFC 4314) and METADATA (RFC 5464) storage.
//!
//! Owners have every right on their own mailboxes. Other accounts get
//! rights through ACL entries for their address, `authenticated` (any
//! signed-in user) or `anyone`, and see shared folders as
//! `Shared/<owner>/<folder>` (the "other users" namespace).
//!
//! Negative entries (RFC 4314 §2) are stored like positive ones, under the
//! identifier with a leading `-` (`-anyone`, `-bob@example.test`). A
//! user's effective rights are the union of the positive entries that
//! apply to them minus the union of the negative ones. They never restrict
//! a mailbox's owner, who always has every right.
use crate::db::{Db, Mailbox, WriteTx};
use anyhow::Result;
use sqlx::Row;
use std::collections::HashMap;

pub const ALL_RIGHTS: &str = "lrswipkxtea";
pub const SHARED: &str = "Shared";

/// Normalize a rights string: known letters, unique, canonical order.
/// The obsolete `c` maps to `k`+`x` and `d` to `e`+`t` (RFC 4314 2.1.1).
pub fn normalize(r: &str) -> Option<String> {
    let mut set = std::collections::BTreeSet::new();
    for ch in r.chars() {
        match ch {
            'c' => {
                set.insert('k');
                set.insert('x');
            }
            'd' => {
                set.insert('e');
                set.insert('t');
            }
            c if ALL_RIGHTS.contains(c) => {
                set.insert(c);
            }
            '0'..='9' => {}
            _ => return None,
        }
    }
    Some(ALL_RIGHTS.chars().filter(|c| set.contains(c)).collect())
}

/// Whether `ident` names a negative entry (`-identifier`).
pub fn is_negative(ident: &str) -> bool {
    ident.starts_with('-')
}

/// The identifier an entry is about, without a negative entry's `-`.
pub fn subject(ident: &str) -> &str {
    ident.strip_prefix('-').unwrap_or(ident)
}

/// Effective rights from the `(identifier, rights)` entries that apply to
/// one user: the union of the positive ones minus the union of the
/// negative ones (RFC 4314 §2), in canonical order.
pub fn effective<'a>(entries: impl IntoIterator<Item = (&'a str, &'a str)>) -> String {
    let (mut grant, mut deny) = (String::new(), String::new());
    for (ident, rights) in entries {
        if is_negative(ident) { &mut deny } else { &mut grant }.push_str(rights);
    }
    let deny = normalize(&deny).unwrap_or_default();
    normalize(&grant).unwrap_or_default().chars().filter(|c| !deny.contains(*c)).collect()
}

/// The right that lets someone set or clear `flag` (RFC 4314 §4).
pub fn flag_right(flag: &str) -> char {
    if flag.eq_ignore_ascii_case("\\Seen") {
        's'
    } else if flag.eq_ignore_ascii_case("\\Deleted") {
        't'
    } else {
        'w'
    }
}

/// Whether `rights` allow every difference between two flag lists.
pub fn may_reflag(rights: &str, old: &str, new: &str) -> bool {
    let has = |l: &str, f: &str| l.split_whitespace().any(|x| x.eq_ignore_ascii_case(f));
    let changed = old.split_whitespace().filter(|f| !has(new, f)).chain(new.split_whitespace().filter(|f| !has(old, f)));
    changed.filter(|f| !f.eq_ignore_ascii_case("\\Recent")).all(|f| rights.contains(flag_right(f)))
}

/// Rows of the `acl` table that may apply to `$1` (an address); `$2` is the
/// same address with a leading `-`.
const APPLIES_TO: &str = "acl.identifier IN ($1, $2, 'anyone', 'authenticated', '-anyone', '-authenticated')";

impl Db {
    pub async fn acl(&self, mailbox_id: i64) -> Result<Vec<(String, String)>> {
        let rows = sqlx::query("SELECT identifier, rights FROM acl WHERE mailbox_id = $1 ORDER BY identifier").bind(mailbox_id).fetch_all(&self.pool).await?;
        Ok(rows.iter().map(|r| (r.get(0), r.get(1))).collect())
    }

    pub async fn set_acl(&self, mailbox_id: i64, ident: &str, rights: &str) -> Result<()> {
        let _g = self.wl().await;
        if rights.is_empty() {
            sqlx::query("DELETE FROM acl WHERE mailbox_id = $1 AND identifier = $2").bind(mailbox_id).bind(ident).execute(&self.pool).await?;
        } else {
            sqlx::query("INSERT INTO acl (mailbox_id, identifier, rights) VALUES ($1, $2, $3) ON CONFLICT (mailbox_id, identifier) DO UPDATE SET rights = excluded.rights")
                .bind(mailbox_id)
                .bind(ident)
                .bind(rights)
                .execute(&self.pool)
                .await?;
        }
        Ok(())
    }

    /// Make a mailbox with a copy of its parent's ACL, negative entries
    /// included (RFC 4314 §4), if it has a parent.
    pub async fn create_mailbox_shared_as_parent(&self, account_id: i64, name: &str, special: &str) -> Result<i64> {
        let mut tx = self.begin().await?;
        let id = Self::create_mailbox_tx(&mut tx, account_id, name, special).await?;
        if let Some((parent, _)) = name.rsplit_once('/') {
            sqlx::query("INSERT INTO acl (mailbox_id, identifier, rights) SELECT $1, a.identifier, a.rights FROM acl a JOIN mailboxes m ON m.id = a.mailbox_id WHERE m.account_id = $2 AND m.name = $3")
                .bind(id)
                .bind(account_id)
                .bind(parent)
                .execute(&mut *tx.tx)
                .await?;
        }
        tx.commit().await?;
        Ok(id)
    }

    /// Rights `email` has on a mailbox it doesn't own.
    pub async fn rights_for(&self, mailbox_id: i64, email: &str) -> Result<String> {
        let email = email.to_ascii_lowercase();
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!("SELECT acl.identifier, acl.rights FROM acl WHERE {APPLIES_TO} AND acl.mailbox_id = $3")))
            .bind(&email)
            .bind(format!("-{email}"))
            .bind(mailbox_id)
            .fetch_all(&self.pool)
            .await?;
        let rows: Vec<(String, String)> = rows.iter().map(|r| (r.get(0), r.get(1))).collect();
        Ok(effective(rows.iter().map(|(i, r)| (i.as_str(), r.as_str()))))
    }

    /// `rights_for` several mailboxes, as they are inside a transaction.
    pub(crate) async fn rights_tx(tx: &mut WriteTx<'_>, mailboxes: &[i64], email: &str) -> Result<HashMap<i64, String>> {
        let email = email.to_ascii_lowercase();
        let ids = mailboxes.iter().map(|id| id.to_string()).collect::<Vec<_>>().join(",");
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!("SELECT acl.mailbox_id, acl.identifier, acl.rights FROM acl WHERE {APPLIES_TO} AND acl.mailbox_id IN ({ids})")))
            .bind(&email)
            .bind(format!("-{email}"))
            .fetch_all(&mut *tx.tx)
            .await?;
        let mut entries: HashMap<i64, Vec<(String, String)>> = HashMap::new();
        for r in rows {
            entries.entry(r.get(0)).or_default().push((r.get(1), r.get(2)));
        }
        Ok(entries.into_iter().map(|(id, e)| (id, effective(e.iter().map(|(i, r)| (i.as_str(), r.as_str()))))).collect())
    }

    /// Give `to`, which has no ACL, a copy of `from`'s.
    pub(crate) async fn copy_acl_tx(tx: &mut WriteTx<'_>, from: i64, to: i64) -> Result<()> {
        sqlx::query("INSERT INTO acl (mailbox_id, identifier, rights) SELECT $1, identifier, rights FROM acl WHERE mailbox_id = $2").bind(to).bind(from).execute(&mut *tx.tx).await?;
        Ok(())
    }

    /// Mailboxes shared with `email`: (owner address, mailbox, rights).
    /// One query reads every entry that applies, negative ones included.
    pub async fn shared_with(&self, email: &str, own_id: i64) -> Result<Vec<(String, Mailbox, String)>> {
        let email = email.to_ascii_lowercase();
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT acl.mailbox_id, a.email, acl.identifier, acl.rights FROM acl JOIN mailboxes m ON m.id = acl.mailbox_id JOIN accounts a ON a.id = m.account_id
             WHERE {APPLIES_TO} AND m.account_id <> $3"
        )))
        .bind(&email)
        .bind(format!("-{email}"))
        .bind(own_id)
        .fetch_all(&self.pool)
        .await?;
        let mut by_mailbox: std::collections::BTreeMap<i64, (String, Vec<(String, String)>)> = Default::default();
        for r in rows {
            let e = by_mailbox.entry(r.get(0)).or_insert_with(|| (r.get(1), vec![]));
            e.1.push((r.get(2), r.get(3)));
        }
        let mut out = vec![];
        for (id, (owner, entries)) in by_mailbox {
            let rights = effective(entries.iter().map(|(i, r)| (i.as_str(), r.as_str())));
            if !rights.contains('l') {
                continue;
            }
            if let Some(mb) = self.mailbox_by_id(id).await? {
                out.push((owner, mb, rights));
            }
        }
        Ok(out)
    }

    // ---------------------------------------------------------------- METADATA

    /// Entries under a mailbox (0 = server) visible to `owner` (0 = shared).
    pub async fn metadata(&self, mailbox_id: i64, owners: &[i64]) -> Result<Vec<(i64, String, Vec<u8>)>> {
        let mut out = vec![];
        for o in owners {
            let rows = sqlx::query("SELECT name, value FROM metadata WHERE owner_id = $1 AND mailbox_id = $2 ORDER BY name")
                .bind(o)
                .bind(mailbox_id)
                .fetch_all(&self.pool)
                .await?;
            for r in rows {
                out.push((*o, r.get::<String, _>(0), r.get::<Vec<u8>, _>(1)));
            }
        }
        Ok(out)
    }

    pub async fn metadata_count(&self, mailbox_id: i64, owner: i64) -> Result<i64> {
        Ok(sqlx::query("SELECT COUNT(*) FROM metadata WHERE owner_id = $1 AND mailbox_id = $2").bind(owner).bind(mailbox_id).fetch_one(&self.pool).await?.get(0))
    }

    pub async fn set_metadata(&self, owner: i64, mailbox_id: i64, name: &str, value: Option<&[u8]>) -> Result<()> {
        let _g = self.wl().await;
        match value {
            Some(v) => {
                sqlx::query("INSERT INTO metadata (owner_id, mailbox_id, name, value) VALUES ($1, $2, $3, $4) ON CONFLICT (owner_id, mailbox_id, name) DO UPDATE SET value = excluded.value")
                    .bind(owner)
                    .bind(mailbox_id)
                    .bind(name)
                    .bind(v.to_vec())
                    .execute(&self.pool)
                    .await?;
            }
            None => {
                sqlx::query("DELETE FROM metadata WHERE owner_id = $1 AND mailbox_id = $2 AND name = $3").bind(owner).bind(mailbox_id).bind(name).execute(&self.pool).await?;
            }
        }
        Ok(())
    }
}

/// Entry names are /private/... or /shared/..., no wildcards or "//".
pub fn valid_entry(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    (lower.starts_with("/private/") || lower.starts_with("/shared/") || lower == "/private" || lower == "/shared")
        && !name.contains("//")
        && !name.ends_with('/')
        && !name.contains(['*', '%'])
        && name.chars().all(|c| !c.is_control())
        && name.len() <= 512
}

#[cfg(test)]
#[path = "acl_tests.rs"]
mod acl_tests;
