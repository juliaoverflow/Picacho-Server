//! Send As and Send on Behalf: an administrator lets one account send as
//! another mailbox on this server (an account or an alias), as Exchange's
//! permissions of the same names do.
//!
//! - **Send As**: the account may put the mailbox's address (or a +tag of
//!   it) in From and in the envelope (SMTP MAIL FROM, JMAP `mailFrom`), as
//!   if it were its own (`submit::owns_address`).
//! - **Send on Behalf**: the mailbox's address may only be in From, and
//!   the message's Sender field (RFC 5322 §3.6.2) and envelope name the
//!   account itself, so recipients see "account on behalf of mailbox" and
//!   bounces go to the account (`submit::check_authors`).
//!
//! With `copy_to_sent`, what the account sends as (or on behalf of) a
//! mailbox that is an account here is also filed, read, in that mailbox's
//! Sent folder when it goes out (`submit::file_delegated_copy`), as
//! Exchange keeps delegates' mail in the shared mailbox's Sent Items.
//!
//! A grant only counts while its mailbox is there and enabled; it goes
//! when the mailbox (account or alias) or the account holding it is
//! deleted, so an address given to someone new later doesn't inherit it.
//! JMAP shows each grant as a built-in identity `i<account>d<grant>`;
//! granting and revoking are recorded in the holder's Identity change log
//! under the grant's id negated.
use crate::db::{Db, WriteTx};
use crate::util::now;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use sqlx::any::AnyRow;
use sqlx::Row;

/// The most grants one account may hold (each is a JMAP identity, listed
/// in every Identity/get).
pub const MAX_PER_ACCOUNT: usize = 500;

/// What a grant allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    SendAs,
    SendOnBehalf,
}

impl Kind {
    /// As stored and in the admin API.
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::SendAs => "send_as",
            Kind::SendOnBehalf => "send_on_behalf",
        }
    }

    pub fn parse(s: &str) -> Option<Kind> {
        match s.trim().to_ascii_lowercase().replace('-', "_").as_str() {
            "send_as" => Some(Kind::SendAs),
            "send_on_behalf" | "on_behalf" => Some(Kind::SendOnBehalf),
            _ => None,
        }
    }

    /// The JMAP Identity `pinal.tech:delegation` value.
    pub fn jmap(self) -> &'static str {
        match self {
            Kind::SendAs => "sendAs",
            Kind::SendOnBehalf => "onBehalf",
        }
    }
}

/// One grant, with what's needed to show it.
#[derive(Debug, Clone, Serialize)]
pub struct Grant {
    pub id: i64,
    /// The account allowed to send.
    pub account_id: i64,
    /// Its address.
    pub delegate: String,
    /// The mailbox it may send as (lowercase).
    pub address: String,
    pub kind: Kind,
    pub created_at: i64,
    /// The mailbox's display name, when it is an account.
    pub name: String,
    /// Whether the mailbox is still there and enabled; a grant counts only
    /// while it is.
    pub live: bool,
    /// File a copy of what's sent in the mailbox's own Sent folder.
    pub copy_to_sent: bool,
    /// The mailbox's account, when it is one (an alias has no folders).
    pub mailbox_account: Option<i64>,
}

/// The JMAP identity id of a grant held by `account_id`.
pub fn identity_id(account_id: i64, grant_id: i64) -> String {
    format!("i{account_id}d{grant_id}")
}

const SELECT: &str = "SELECT g.id, g.account_id, g.address, g.kind, g.created_at, g.copy_to_sent,
        COALESCE(d.email, '') AS delegate, COALESCE(a.display_name, '') AS name, CAST(COALESCE(a.id, 0) AS BIGINT) AS mailbox_account,
        CAST(CASE WHEN a.active = 1 OR al.active = 1 THEN 1 ELSE 0 END AS BIGINT) AS live
    FROM send_delegations g
    LEFT JOIN accounts d ON d.id = g.account_id
    LEFT JOIN accounts a ON a.email = g.address
    LEFT JOIN aliases al ON al.source = g.address";

fn grant_from(r: &AnyRow) -> Result<Option<Grant>> {
    let kind: String = r.try_get("kind")?;
    // A kind this build doesn't know grants nothing.
    let Some(kind) = Kind::parse(&kind) else { return Ok(None) };
    Ok(Some(Grant {
        id: r.try_get("id")?,
        account_id: r.try_get("account_id")?,
        delegate: r.try_get("delegate")?,
        address: r.try_get("address")?,
        kind,
        created_at: r.try_get("created_at")?,
        name: r.try_get("name")?,
        live: r.try_get::<i64, _>("live")? != 0,
        copy_to_sent: r.try_get::<i64, _>("copy_to_sent")? != 0,
        mailbox_account: Some(r.try_get::<i64, _>("mailbox_account")?).filter(|id| *id > 0),
    }))
}

fn grants_from(rows: &[AnyRow]) -> Result<Vec<Grant>> {
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        out.extend(grant_from(r)?);
    }
    Ok(out)
}

impl Db {
    /// The grants an account holds, by mailbox address.
    pub async fn delegations_of(&self, account_id: i64) -> Result<Vec<Grant>> {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!("{SELECT} WHERE g.account_id = $1 ORDER BY g.address LIMIT {}", MAX_PER_ACCOUNT * 2)))
            .bind(account_id)
            .fetch_all(&self.pool)
            .await?;
        grants_from(&rows)
    }

    /// The grants others hold on the mailbox at `address`, by holder.
    pub async fn delegates_of(&self, address: &str) -> Result<Vec<Grant>> {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!("{SELECT} WHERE g.address = $1 ORDER BY d.email LIMIT 1000")))
            .bind(address.to_ascii_lowercase())
            .fetch_all(&self.pool)
            .await?;
        grants_from(&rows)
    }

    /// The account's grant on `address`, else on `base` (its untagged
    /// form), counting only grants whose mailbox is live.
    pub async fn delegation_for(&self, account_id: i64, address: &str, base: Option<&str>) -> Result<Option<Grant>> {
        let address = address.to_ascii_lowercase();
        let base = base.map(str::to_ascii_lowercase).unwrap_or_else(|| address.clone());
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!("{SELECT} WHERE g.account_id = $1 AND g.address IN ($2, $3)")))
            .bind(account_id)
            .bind(&address)
            .bind(&base)
            .fetch_all(&self.pool)
            .await?;
        let grants = grants_from(&rows)?;
        let pick = |a: &str| grants.iter().find(|g| g.address == a).cloned();
        Ok(pick(&address).or_else(|| pick(&base)).filter(|g| g.live))
    }

    /// Whether the account holds any grant that files copies in the
    /// mailbox's Sent (so a submission needn't keep its message otherwise).
    pub async fn files_delegated_copies(&self, account_id: i64) -> Result<bool> {
        let r = sqlx::query("SELECT 1 FROM send_delegations WHERE account_id = $1 AND copy_to_sent = 1 LIMIT 1")
            .bind(account_id)
            .fetch_optional(&self.pool)
            .await?;
        Ok(r.is_some())
    }

    /// Let an account send as `address`, or change how; returns the grant id.
    /// `copy_to_sent` `None` keeps what a grant already had (off for a new
    /// one).
    pub async fn grant_delegation(&self, account_id: i64, address: &str, kind: Kind, copy_to_sent: Option<bool>) -> Result<i64> {
        let address = address.to_ascii_lowercase();
        let mut tx = self.begin().await?;
        let existing = sqlx::query("SELECT id FROM send_delegations WHERE account_id = $1 AND address = $2")
            .bind(account_id)
            .bind(&address)
            .fetch_optional(&mut *tx.tx)
            .await?
            .map(|r| r.get::<i64, _>(0));
        let (id, op) = match existing {
            Some(id) => {
                sqlx::query("UPDATE send_delegations SET kind = $1 WHERE id = $2").bind(kind.as_str()).bind(id).execute(&mut *tx.tx).await?;
                if let Some(c) = copy_to_sent {
                    sqlx::query("UPDATE send_delegations SET copy_to_sent = $1 WHERE id = $2").bind(c as i64).bind(id).execute(&mut *tx.tx).await?;
                }
                (id, "u")
            }
            None => {
                let id: i64 = sqlx::query("INSERT INTO send_delegations (account_id, address, kind, created_at, copy_to_sent) VALUES ($1, $2, $3, $4, $5) RETURNING id")
                    .bind(account_id)
                    .bind(&address)
                    .bind(kind.as_str())
                    .bind(now())
                    .bind(copy_to_sent.unwrap_or(false) as i64)
                    .fetch_one(&mut *tx.tx)
                    .await?
                    .get(0);
                (id, "c")
            }
        };
        Db::log_change(&mut tx, account_id, "Identity", -id, op).await?;
        tx.commit().await?;
        Ok(id)
    }

    /// Take a grant back. False when the account holds no such grant.
    pub async fn revoke_delegation(&self, account_id: i64, id: i64) -> Result<bool> {
        let mut tx = self.begin().await?;
        let n = sqlx::query("DELETE FROM send_delegations WHERE id = $1 AND account_id = $2")
            .bind(id)
            .bind(account_id)
            .execute(&mut *tx.tx)
            .await?
            .rows_affected();
        if n > 0 {
            forget_identity(&mut tx, account_id, id).await?;
        }
        tx.commit().await?;
        Ok(n > 0)
    }
}

/// A grant's JMAP identity is gone: drop its stored settings and record it.
async fn forget_identity(tx: &mut WriteTx<'_>, account_id: i64, grant_id: i64) -> Result<()> {
    sqlx::query("DELETE FROM identities WHERE account_id = $1 AND builtin = $2")
        .bind(account_id)
        .bind(identity_id(account_id, grant_id))
        .execute(&mut *tx.tx)
        .await?;
    Db::log_change(tx, account_id, "Identity", -grant_id, "d").await
}

/// The mailbox at `address` is going (its account or alias is deleted):
/// every grant on it goes too, so whoever is given the address next
/// doesn't come with delegates.
pub(crate) async fn forget_mailbox(tx: &mut WriteTx<'_>, address: &str) -> Result<()> {
    let address = address.to_ascii_lowercase();
    let rows = sqlx::query("SELECT id, account_id FROM send_delegations WHERE address = $1").bind(&address).fetch_all(&mut *tx.tx).await?;
    if rows.is_empty() {
        return Ok(());
    }
    sqlx::query("DELETE FROM send_delegations WHERE address = $1").bind(&address).execute(&mut *tx.tx).await?;
    for r in rows {
        forget_identity(tx, r.get(1), r.get(0)).await?;
    }
    Ok(())
}

/// An account is going: the grants it holds go with it.
pub(crate) async fn forget_holder(tx: &mut WriteTx<'_>, account_id: i64) -> Result<()> {
    sqlx::query("DELETE FROM send_delegations WHERE account_id = $1").bind(account_id).execute(&mut *tx.tx).await?;
    Ok(())
}

#[cfg(test)]
#[path = "delegation_tests.rs"]
mod delegation_tests;
