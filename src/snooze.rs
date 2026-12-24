//! Mail snoozed by JMAP (`urn:ietf:params:jmap:mail:snooze`,
//! draft-ietf-extra-email-snooze-00 §4): put in the mailbox with the
//! `snoozed` role, with the time it comes back, where to, and the keywords
//! it changes then. The details go with the message while it stays there;
//! moved by anyone, it's awake.
//!
//! IMAP SNOOZE (§3) is offered with the live setting `imap.snooze`. It's off
//! by default: it has to refuse APPEND, COPY and MOVE into the snoozed
//! mailbox (§3.1), which is how apps that snooze by themselves use it.
//!
//! Sieve's `snooze` (§5) puts arriving mail there: src/sieve/.
use crate::db::{Db, Mailbox, WriteTx};
use crate::sieve::snooze::Target;
use crate::state::State;
use anyhow::Result;
use serde_json::{json, Map, Value};
use sqlx::Row;
use std::collections::{hash_map::Entry, HashMap};
use std::time::Duration;

pub const ROLE: &str = "\\Snoozed";
/// Messages woken per round.
const BATCH: i64 = 200;

#[derive(Debug, Clone, PartialEq)]
pub struct Snooze {
    pub until: i64,
    pub move_to: Option<i64>,
    /// What a script named instead, looked for on waking.
    pub target: Option<Target>,
    /// Keywords set (true) and cleared (false) on waking.
    pub keywords: Map<String, Value>,
}

impl Snooze {
    pub fn json(&self) -> Value {
        let mut o = json!({"until": crate::time::utc_date(self.until)});
        if let Some(m) = self.move_to {
            o["moveToMailboxId"] = json!(format!("m{m}"));
        }
        // `\Deleted`, which only IMAP and Sieve set, is no JMAP keyword.
        let keywords: Map<String, Value> = self.keywords.iter().filter(|(k, _)| !k.starts_with('\\')).map(|(k, v)| (k.clone(), v.clone())).collect();
        if !keywords.is_empty() {
            o["setKeywords"] = json!(keywords);
        }
        o
    }
}

/// What becomes of a message's snooze when it moves.
#[derive(Clone, Copy)]
pub enum OnMove<'a> {
    Wake,
    Snooze(&'a Snooze),
    Keep,
}

/// `Snooze::keywords` for flags to add and then remove: one in both lists
/// ends up removed (§3.4).
pub fn flag_changes(add: &[String], remove: &[String]) -> Map<String, Value> {
    let mut out = Map::new();
    for (flags, on) in [(add, true), (remove, false)] {
        for f in flags.iter().filter_map(|f| crate::imap::seq::canonical_flag(f)) {
            out.insert(crate::jmap::flag_to_keyword(&f).unwrap_or(f), Value::Bool(on));
        }
    }
    out
}

pub(crate) async fn set_tx(tx: &mut WriteTx<'_>, message: i64, s: &Snooze) -> Result<()> {
    sqlx::query(
        "INSERT INTO snoozes (message_id, until, move_to, keywords, target, woken) VALUES ($1, $2, $3, $4, $5, 0)
         ON CONFLICT (message_id) DO UPDATE SET until = excluded.until, move_to = excluded.move_to, keywords = excluded.keywords, target = excluded.target, woken = 0",
    )
    .bind(message)
    .bind(s.until)
    .bind(s.move_to.unwrap_or(0))
    .bind(Value::Object(s.keywords.clone()).to_string())
    .bind(s.target.as_ref().map(serde_json::to_string).transpose()?.unwrap_or_default())
    .execute(&mut *tx.tx)
    .await?;
    Ok(())
}

pub(crate) async fn clear_tx(tx: &mut WriteTx<'_>, message: i64) -> Result<()> {
    sqlx::query("DELETE FROM snoozes WHERE message_id = $1").bind(message).execute(&mut *tx.tx).await?;
    Ok(())
}

fn snooze_from(r: &sqlx::any::AnyRow) -> Snooze {
    let to: i64 = r.get("move_to");
    let target = serde_json::from_str(&r.get::<String, _>("target")).ok();
    Snooze { until: r.get("until"), move_to: (to > 0).then_some(to), target, keywords: serde_json::from_str(&r.get::<String, _>("keywords")).unwrap_or_default() }
}

impl Db {
    pub async fn set_snooze(&self, message: i64, s: &Snooze) -> Result<()> {
        let mut tx = self.begin().await?;
        set_tx(&mut tx, message, s).await?;
        tx.commit().await
    }

    pub async fn clear_snooze(&self, message: i64) -> Result<()> {
        let mut tx = self.begin().await?;
        clear_tx(&mut tx, message).await?;
        tx.commit().await
    }

    /// The account's snoozed mailbox, made if there's none. A folder that
    /// only has the name keeps it: the new one is numbered.
    pub async fn snoozed_mailbox(&self, account: i64) -> Result<Mailbox> {
        if let Some(m) = self.mailbox_by_special(account, ROLE).await? {
            return Ok(m);
        }
        let mut tx = self.begin().await?;
        // Holds the account's row, so two at once don't make one each.
        sqlx::query("UPDATE accounts SET active = active WHERE id = $1").bind(account).execute(&mut *tx.tx).await?;
        let rows = sqlx::query("SELECT name, special_use FROM mailboxes WHERE account_id = $1").bind(account).fetch_all(&mut *tx.tx).await?;
        if !rows.iter().any(|r| r.get::<String, _>("special_use") == ROLE) {
            let taken: Vec<String> = rows.iter().map(|r| r.get("name")).collect();
            let name = std::iter::once("Snoozed".to_string()).chain((2..).map(|n| format!("Snoozed {n}"))).find(|n| !taken.contains(n)).unwrap_or_default();
            Self::create_mailbox_tx(&mut tx, account, &name, ROLE).await?;
        }
        tx.commit().await?;
        self.mailbox_by_special(account, ROLE).await?.ok_or_else(|| anyhow::anyhow!("no snoozed mailbox for account {account}"))
    }

    /// Moves a snoozed message to `dst` and keeps the record of it, with
    /// where it went if a script had named that. False if
    /// it was moved or snoozed again since `until` was read.
    async fn wake(&self, message: i64, until: i64, dst: i64) -> Result<bool> {
        let mut tx = self.begin().await?;
        if Self::move_message_tx(&mut tx, message, dst).await?.is_none() {
            return Ok(false);
        }
        let r = sqlx::query("UPDATE snoozes SET woken = 1, move_to = CASE WHEN target = '' THEN move_to ELSE $3 END, target = '' WHERE message_id = $1 AND woken = 0 AND until = $2")
            .bind(message)
            .bind(until)
            .bind(dst)
            .execute(&mut *tx.tx)
            .await?;
        if r.rows_affected() == 0 {
            return Ok(false);
        }
        tx.commit().await?;
        Ok(true)
    }

    /// The details of those of `messages` that are snoozed, or were last
    /// woken by it.
    pub async fn snoozes(&self, messages: &[i64]) -> Result<HashMap<i64, Snooze>> {
        let mut out = HashMap::new();
        let mut boxes: HashMap<i64, Vec<Mailbox>> = HashMap::new();
        for chunk in messages.chunks(500) {
            let marks = (1..=chunk.len()).map(|i| format!("${i}")).collect::<Vec<_>>().join(",");
            // Moved out of the snoozed mailbox by hand, it isn't any more.
            let sql = format!(
                "SELECT s.message_id, s.until, s.move_to, s.keywords, s.target, b.account_id FROM snoozes s JOIN messages m ON m.id = s.message_id JOIN mailboxes b ON b.id = m.mailbox_id
                 WHERE s.message_id IN ({marks}) AND (s.woken = 1 OR b.special_use = '{ROLE}')"
            );
            let mut q = sqlx::query(sqlx::AssertSqlSafe(&*sql));
            for m in chunk {
                q = q.bind(*m);
            }
            for r in q.fetch_all(&self.pool).await? {
                let mut s = snooze_from(&r);
                if let Some(t) = &s.target {
                    let account: i64 = r.get("account_id");
                    let boxes = match boxes.entry(account) {
                        Entry::Occupied(e) => e.into_mut(),
                        Entry::Vacant(e) => e.insert(self.list_mailboxes(account).await?),
                    };
                    // Its own mailbox isn't a place to come back to.
                    s.move_to = t.find(boxes).filter(|m| m.special_use != ROLE).map(|m| m.id);
                }
                out.insert(r.get("message_id"), s);
            }
        }
        Ok(out)
    }
}

/// Wakes what is due: keywords first, then the move, so a restart in
/// between does it again rather than half.
pub async fn wake_due(state: &State) -> Result<usize> {
    let rows = sqlx::query(
        "SELECT s.message_id, s.until, s.move_to, s.keywords, s.target, m.mailbox_id, m.uid, b.account_id FROM snoozes s
         JOIN messages m ON m.id = s.message_id JOIN mailboxes b ON b.id = m.mailbox_id
         WHERE s.woken = 0 AND s.until <= $1 AND b.special_use = $2 ORDER BY s.until LIMIT $3",
    )
    .bind(crate::util::now())
    .bind(ROLE)
    .bind(BATCH)
    .fetch_all(&state.db.pool)
    .await?;
    let mut woken = 0;
    for r in &rows {
        let (id, from, uid, account): (i64, i64, i64, i64) = (r.get("message_id"), r.get("mailbox_id"), r.get("uid"), r.get("account_id"));
        let s = snooze_from(r);
        let target = match (&s.target, s.move_to) {
            (Some(t), _) => t.find_or_make(state, account).await?,
            (None, Some(m)) => state.db.mailbox_by_id(m).await?.filter(|m| m.account_id == account),
            (None, None) => None,
        };
        let target = match target.filter(|m| m.id != from) {
            Some(m) => m,
            None => match state.db.mailbox(account, "INBOX").await? {
                Some(m) => m,
                None => continue,
            },
        };
        for (mode, on) in [('+', true), ('-', false)] {
            let flag = |k: &String| if k.starts_with('\\') { Some(k.clone()) } else { crate::jmap::keyword_to_flag(k) };
            let flags: Vec<String> = s.keywords.iter().filter(|(_, v)| v.as_bool() == Some(on)).filter_map(|(k, _)| flag(k)).collect();
            if !flags.is_empty() {
                state.db.modify_flags(from, &[uid], mode, &flags, None).await?;
            }
        }
        if !state.db.wake(id, s.until, target.id).await? {
            continue;
        }
        crate::za::reseal_soon(state, account, crate::za::Scope::Mailbox(target.id));
        state.hub.notify(from);
        state.hub.notify(target.id);
        woken += 1;
    }
    Ok(woken)
}

pub fn spawn_worker(state: State) {
    crate::util::keep_running("snoozed mail", move || {
        let state = state.clone();
        async move {
            loop {
                match wake_due(&state).await {
                    Ok(n) if n as i64 == BATCH => continue,
                    Ok(_) => {}
                    Err(e) => tracing::error!("snoozed mail: {e:#}"),
                }
                tokio::select! {
                    _ = state.shutdown.cancelled() => break,
                    _ = tokio::time::sleep(Duration::from_secs(10)) => {}
                }
            }
        }
    });
}
