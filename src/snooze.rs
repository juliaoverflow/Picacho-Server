//! Mail snoozed by JMAP (`urn:ietf:params:jmap:mail:snooze`,
//! draft-ietf-extra-email-snooze-00 §4): put in the mailbox with the
//! `snoozed` role, with the time it comes back, where to, and the keywords
//! it changes then. The details go with the message while it stays there;
//! moved out by anyone, it's awake.
//!
//! The IMAP SNOOZE extension isn't offered: it would have to refuse
//! COPY and MOVE into the snoozed mailbox (§3.1), which is how apps that
//! snooze by themselves use it.
use crate::db::Db;
use crate::state::State;
use anyhow::Result;
use serde_json::{json, Map, Value};
use sqlx::Row;
use std::collections::HashMap;
use std::time::Duration;

pub const ROLE: &str = "\\Snoozed";
/// Messages woken per round.
const BATCH: i64 = 200;

#[derive(Debug, Clone, PartialEq)]
pub struct Snooze {
    pub until: i64,
    pub move_to: Option<i64>,
    /// Keywords set (true) and cleared (false) on waking.
    pub keywords: Map<String, Value>,
}

impl Snooze {
    pub fn json(&self) -> Value {
        let mut o = json!({"until": chrono::DateTime::from_timestamp(self.until, 0).unwrap_or_default().format("%Y-%m-%dT%H:%M:%SZ").to_string()});
        if let Some(m) = self.move_to {
            o["moveToMailboxId"] = json!(format!("m{m}"));
        }
        if !self.keywords.is_empty() {
            o["setKeywords"] = json!(self.keywords);
        }
        o
    }
}

fn snooze_from(r: &sqlx::any::AnyRow) -> Snooze {
    let to: i64 = r.get("move_to");
    Snooze { until: r.get("until"), move_to: (to > 0).then_some(to), keywords: serde_json::from_str(&r.get::<String, _>("keywords")).unwrap_or_default() }
}

impl Db {
    pub async fn set_snooze(&self, message: i64, s: &Snooze) -> Result<()> {
        let _g = self.wl().await;
        sqlx::query(
            "INSERT INTO snoozes (message_id, until, move_to, keywords, woken) VALUES ($1, $2, $3, $4, 0)
             ON CONFLICT (message_id) DO UPDATE SET until = excluded.until, move_to = excluded.move_to, keywords = excluded.keywords, woken = 0",
        )
        .bind(message)
        .bind(s.until)
        .bind(s.move_to.unwrap_or(0))
        .bind(Value::Object(s.keywords.clone()).to_string())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn clear_snooze(&self, message: i64) -> Result<()> {
        let _g = self.wl().await;
        sqlx::query("DELETE FROM snoozes WHERE message_id = $1").bind(message).execute(&self.pool).await?;
        Ok(())
    }

    /// The details of those of `messages` that are snoozed, or were last
    /// woken by it.
    pub async fn snoozes(&self, messages: &[i64]) -> Result<HashMap<i64, Snooze>> {
        let mut out = HashMap::new();
        for chunk in messages.chunks(500) {
            let marks = (1..=chunk.len()).map(|i| format!("${i}")).collect::<Vec<_>>().join(",");
            // Moved out of the snoozed mailbox by hand, it isn't any more.
            let sql = format!(
                "SELECT s.message_id, s.until, s.move_to, s.keywords FROM snoozes s JOIN messages m ON m.id = s.message_id JOIN mailboxes b ON b.id = m.mailbox_id
                 WHERE s.message_id IN ({marks}) AND (s.woken = 1 OR b.special_use = '{ROLE}')"
            );
            let mut q = sqlx::query(sqlx::AssertSqlSafe(&*sql));
            for m in chunk {
                q = q.bind(*m);
            }
            out.extend(q.fetch_all(&self.pool).await?.iter().map(|r| (r.get::<i64, _>("message_id"), snooze_from(r))));
        }
        Ok(out)
    }
}

/// Wakes what is due: keywords first, then the move, so a restart in
/// between does it again rather than half.
pub async fn wake_due(state: &State) -> Result<usize> {
    let rows = sqlx::query(
        "SELECT s.message_id, s.until, s.move_to, s.keywords, m.mailbox_id, m.uid, b.account_id FROM snoozes s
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
        let target = match s.move_to {
            Some(m) => state.db.mailbox_by_id(m).await?.filter(|m| m.account_id == account && m.id != from),
            None => None,
        };
        let target = match target {
            Some(m) => m,
            None => match state.db.mailbox(account, "INBOX").await? {
                Some(m) => m,
                None => continue,
            },
        };
        for (mode, on) in [('+', true), ('-', false)] {
            let flags: Vec<String> = s.keywords.iter().filter(|(_, v)| v.as_bool() == Some(on)).filter_map(|(k, _)| crate::jmap::keyword_to_flag(k)).collect();
            if !flags.is_empty() {
                state.db.modify_flags(from, &[uid], mode, &flags, None).await?;
            }
        }
        state.db.move_message(id, target.id).await?;
        {
            let _g = state.db.wl().await;
            sqlx::query("UPDATE snoozes SET woken = 1 WHERE message_id = $1").bind(id).execute(&state.db.pool).await?;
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
