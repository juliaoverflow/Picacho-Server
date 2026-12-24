//! Mail held for others to collect: relay link peers (src/relay.rs) and
//! on-demand domains (src/odmr.rs), queue entries with status 'held'. Their
//! DSN (RFC 3461) and DELIVERBY (RFC 2852) parameters wait with them, and the
//! deliver-by time runs on: `next_attempt` is when that's looked at, 0 never.
use crate::db::{Db, QueueItem};
use crate::outbound::{Dsn, RcptOutcome, BY_DIGITS};
use crate::queue::Notice;
use crate::state::State;
use crate::util::now;
use anyhow::Result;
use sqlx::Row;

/// How long a peer that was given a message has to say it took it, before
/// the message is returned as late.
const LEASE_SECS: i64 = 900;
/// The longest ORCPT kept (RFC 3461 §4.2 has 500 characters).
const MAX_ORCPT: usize = 500;

/// When a held message's deliver-by time has to be looked at.
pub fn deadline(dsn: &Dsn) -> i64 {
    dsn.by.filter(|_| !dsn.by_notified).map_or(0, |by| by.max(1))
}

/// Past its time in R mode: no more attempts (RFC 2852 §4.1.3).
fn returned(dsn: &Dsn) -> bool {
    dsn.by_mode != "N" && dsn.by.is_some_and(|by| now() >= by)
}

impl Db {
    async fn late_held(&self) -> Result<Vec<QueueItem>> {
        // Entries from before deadlines were kept here have no parameters.
        let ids = sqlx::query("SELECT id FROM queue WHERE status = 'held' AND next_attempt > 0 AND next_attempt <= $1 AND dsn <> '' ORDER BY next_attempt LIMIT 200")
            .bind(now())
            .fetch_all(&self.pool)
            .await?;
        let mut out = vec![];
        for id in ids {
            out.extend(self.get_queue(id.get(0)).await?);
        }
        Ok(out)
    }

    /// Moves a deadline nobody else moved meanwhile.
    async fn claim_held(&self, q: &QueueItem, until: i64) -> Result<bool> {
        let _g = self.wl().await;
        let r = sqlx::query("UPDATE queue SET next_attempt = $1 WHERE id = $2 AND next_attempt = $3 AND status = 'held'").bind(until).bind(q.id).bind(q.next_attempt).execute(&self.pool).await?;
        Ok(r.rows_affected() == 1)
    }
}

/// Up to `limit` messages for `peer` to be given now.
pub async fn take(state: &State, peer: &str, limit: i64) -> Result<Vec<QueueItem>> {
    expire(state).await?;
    let mut out = vec![];
    for q in state.db.held_for_peer(peer, limit).await? {
        let dsn = Dsn::from_json(&q.dsn);
        if returned(&dsn) {
            continue;
        }
        // Not returned while the peer is taking it.
        if let Some(by) = dsn.by.filter(|_| dsn.by_mode != "N") {
            if !state.db.claim_held(&q, by.max(now() + LEASE_SECS)).await? {
                continue;
            }
        }
        out.push(q);
    }
    Ok(out)
}

/// Returns, or reports late, the held mail whose deliver-by time passed.
pub async fn expire(state: &State) -> Result<()> {
    for q in state.db.late_held().await? {
        // Tried again after the lease if the report can't be made.
        if state.db.claim_held(&q, now() + LEASE_SECS).await? {
            if let Err(e) = late(state, &q).await {
                tracing::warn!("held message {}: late, but not reported: {e:#}", q.id);
            }
        }
    }
    Ok(())
}

async fn late(state: &State, q: &QueueItem) -> Result<()> {
    let mut dsn = Dsn::from_json(&q.dsn);
    let (action, status, want) = if returned(&dsn) { ("failed", "5.4.7", "FAILURE") } else { ("delayed", "4.4.7", "DELAY") };
    let diag = format!("{status} Delivery time expired (DELIVERBY)");
    let notes = q.recipients.iter().filter(|r| dsn.rcpt(r).wants(want)).map(|r| Notice { rcpt: r.clone(), action, status: status.into(), diag: diag.clone() });
    let notes: Vec<Notice> = notes.collect();
    if !notes.is_empty() && !q.sender.is_empty() && state.settings().delivery.send_bounces {
        let raw = state.blobs.get(&q.blob).await?;
        crate::queue::notify(state, q, &raw, &dsn, &notes).await?;
    }
    if action == "delayed" {
        dsn.by_notified = true;
        state.db.set_queue_dsn(q.id, &dsn).await?;
        return state.db.update_queue(q.id, &q.recipients, q.attempts, deadline(&dsn), &q.last_error, "held").await;
    }
    for r in &q.recipients {
        crate::metrics::BOUNCED.inc();
        crate::mtrk::update(state, &dsn, r, &RcptOutcome::Permanent(diag.clone())).await;
    }
    state.event("warn", "delivery", &format!("queue {}: returned, not collected in time by {}", q.id, q.peer));
    if let Some(blob) = state.db.delete_queue(q.id).await? {
        state.blobs.delete(&blob).await?;
    }
    Ok(())
}

/// Reports a held message's relay where that's due (before the message is
/// deleted): the next server doesn't do DSN and success was asked about (RFC
/// 3461 §5.2.2), or DELIVERBY says so (RFC 2852 §4.1.4).
pub async fn passed_on(state: &State, q: &QueueItem, dsn: &Dsn, outcomes: &[(String, RcptOutcome)]) {
    if q.sender.is_empty() {
        return;
    }
    let reported = |r: &str, o: &RcptOutcome| match o {
        RcptOutcome::Sent { relayed, by, .. } => dsn.reports_relay(r, *by) || (*relayed && dsn.rcpt(r).wants("SUCCESS")),
        _ => false,
    };
    let notes = outcomes.iter().filter(|(r, o)| reported(r, o)).map(|(r, _)| Notice { rcpt: r.clone(), action: "relayed", status: "2.0.0".into(), diag: String::new() });
    let notes: Vec<Notice> = notes.collect();
    if notes.is_empty() {
        return;
    }
    let sent = async {
        let raw = state.blobs.get(&q.blob).await?;
        crate::queue::notify(state, q, &raw, dsn, &notes).await
    };
    if let Err(e) = sent.await {
        tracing::warn!("held message {}: relay report failed: {e:#}", q.id);
    }
}

fn plain(s: &str) -> bool {
    !s.chars().any(char::is_control)
}

fn notify_ok(v: &str) -> bool {
    v == "NEVER" || v.split(',').all(|n| matches!(n, "SUCCESS" | "FAILURE" | "DELAY"))
}

/// `<type>;<address>`, decoded.
fn orcpt_ok(v: &str) -> bool {
    let kind = v.split_once(';').map_or("", |(t, _)| t);
    v.len() <= MAX_ORCPT && plain(v) && !kind.is_empty() && kind.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn rrvs_ok(v: &str) -> bool {
    let (time, mode) = v.split_once(';').unwrap_or((v, "R"));
    v.bytes().all(|b| b.is_ascii_graphic()) && matches!(mode, "C" | "R" | "c" | "r") && crate::time::parse_rfc3339(time).is_some()
}

impl Dsn {
    /// Parameters another server sent as JSON, without what MAIL and RCPT
    /// couldn't have said: they go into commands and reports as they are.
    /// Who signed in there isn't known here.
    pub fn from_peer(dsn: Option<Dsn>) -> Dsn {
        let mut d = Dsn { own_sender: false, ..dsn.unwrap_or_default() };
        if !matches!(d.ret.as_str(), "FULL" | "HDRS") {
            d.ret.clear();
        }
        if d.envid.len() > 100 || !plain(&d.envid) {
            d.envid.clear();
        }
        d.rcpts.retain(|r, _| crate::util::normalize_address(r).as_ref() == Some(r));
        for r in d.rcpts.values_mut() {
            for (value, ok) in [(&mut r.notify, notify_ok as fn(&str) -> bool), (&mut r.orcpt, orcpt_ok), (&mut r.rrvs, rrvs_ok)] {
                if !ok(value) {
                    value.clear();
                }
            }
        }
        let most = 10i64.pow(BY_DIGITS as u32);
        if !matches!(d.by_mode.as_str(), "N" | "R") || d.by.is_none_or(|by| (by.saturating_sub(now())).saturating_abs() >= most) {
            (d.by, d.by_trace, d.by_notified) = (None, false, false);
            d.by_mode.clear();
        }
        d.priority = d.priority.filter(|p| (-9..=9).contains(p));
        if crate::util::normalize_address(&d.submitter).is_none() {
            d.submitter.clear();
        }
        if d.mtrk.contains(':') || crate::mtrk::parse_param(&d.mtrk).is_none() {
            d.mtrk.clear();
            d.mtrk_until = None;
        }
        d
    }
}

#[cfg(test)]
#[path = "held_tests.rs"]
mod tests;
