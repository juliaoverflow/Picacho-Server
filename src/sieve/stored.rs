//! What scripts read that outlasts one message: IMAP annotations
//! (`mboxmetadata` and `servermetadata`, RFC 5490) and the ids already seen
//! (`duplicate`, RFC 7352).
use crate::db::{Db, Mailbox};
use anyhow::Result;

/// An id a `duplicate` test looked at, noted once its message is delivered.
#[derive(Debug, Clone, PartialEq)]
pub struct Seen {
    pub key: String,
    pub seconds: i64,
    /// `:last`: seen again, it's remembered from now.
    pub last: bool,
}

/// RFC 7352 §3.3 suggests a week, and a limit.
pub const DEFAULT_SECONDS: i64 = 7 * 86400;
pub const MAX_SECONDS: i64 = 90 * 86400;

/// Only a hash is kept: an id may quote the message.
pub fn key(handle: Option<&str>, id: &str) -> String {
    let scope = handle.map_or(String::new(), |h| format!("{}:{h}", h.len()));
    crate::util::sha256_hex(format!("{scope}\0{id}").as_bytes())
}

/// The annotation `entry` of the account's folder, by the name scripts use,
/// or of the server (`None`), as the account sees it.
pub async fn annotation(db: &Db, account: i64, boxes: &[Mailbox], folder: Option<&str>, entry: &str) -> Result<Option<String>> {
    let entry = entry.to_ascii_lowercase();
    let (private, name) = match (entry.strip_prefix("/private"), entry.strip_prefix("/shared")) {
        (Some(n), _) => (true, n),
        (_, Some(n)) => (false, n),
        _ => return Ok(None),
    };
    let mailbox = match folder {
        None => 0,
        Some(f) => {
            let stored = crate::imap::utf7::stored_name(boxes, f);
            match boxes.iter().find(|m| m.name == stored || (stored.eq_ignore_ascii_case("INBOX") && m.name.eq_ignore_ascii_case("INBOX"))) {
                Some(m) => m.id,
                None => return Ok(None),
            }
        }
    };
    let owner = match (private, mailbox) {
        (true, _) => account,
        (false, 0) => 0,
        (false, _) => -account,
    };
    let found = db.metadata(mailbox, &[owner]).await?;
    Ok(found.into_iter().find(|(_, n, _)| n.eq_ignore_ascii_case(name)).map(|(_, _, v)| String::from_utf8_lossy(&v).into_owned()))
}

impl Db {
    pub async fn sieve_seen(&self, account: i64, key: &str) -> Result<bool> {
        let r = sqlx::query("SELECT 1 FROM sieve_seen WHERE account_id = $1 AND id = $2 AND expires_at > $3").bind(account).bind(key).bind(crate::util::now()).fetch_optional(&self.pool).await?;
        Ok(r.is_some())
    }

    pub async fn sieve_note_seen(&self, account: i64, seen: &[Seen]) -> Result<()> {
        let now = crate::util::now();
        let _g = self.wl().await;
        for s in seen {
            // Without `:last`, a duplicate doesn't make it last longer.
            sqlx::query(
                "INSERT INTO sieve_seen (account_id, id, expires_at) VALUES ($1, $2, $3)
                 ON CONFLICT (account_id, id) DO UPDATE SET expires_at = excluded.expires_at WHERE sieve_seen.expires_at <= $4 OR $5 = 1",
            )
            .bind(account)
            .bind(&s.key)
            .bind(now + s.seconds)
            .bind(now)
            .bind(s.last as i64)
            .execute(&self.pool)
            .await?;
        }
        Ok(())
    }

    pub async fn sieve_prune_seen(&self) -> Result<()> {
        let _g = self.wl().await;
        sqlx::query("DELETE FROM sieve_seen WHERE expires_at <= $1").bind(crate::util::now()).execute(&self.pool).await?;
        Ok(())
    }
}
