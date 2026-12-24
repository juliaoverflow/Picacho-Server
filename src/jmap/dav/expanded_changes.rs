//! CalendarEvent/queryChanges with `expandRecurrences` (RFC 8620 5.6).
//!
//! The store has only the series as it is now, not which occurrences it had
//! before. So the ids an expanded query found are remembered under its query
//! state, and the change is the difference between two lists: an occurrence
//! that went is always told, whatever made it go. They're kept in memory
//! only, as for zero-access accounts the database isn't to know when events
//! happen. A state that's forgotten is `cannotCalculateChanges`.
use super::super::mail::{max_changes, QUERY_CHANGES_SCAN};
use super::*;
use crate::db::Db;
use sqlx::Row;
use std::collections::{HashSet, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Well under the 30 days the change log is kept, so every change since a
/// remembered query is still in it.
const MAX_AGE: Duration = Duration::from_secs(24 * 3600);
const MAX_PER_ACCOUNT: usize = 16;
/// More than the longest list a query can give (50,000 ids of 37 bytes).
const MAX_ACCOUNT_BYTES: usize = 4 << 20;
const MAX_BYTES: usize = 64 << 20;
/// Counted for each query besides its ids, so empty ones are bounded too.
const OVERHEAD: usize = 1024;

struct Remembered {
    account: i64,
    state: String,
    /// The last change to an event before the query ran.
    change: i64,
    /// Its ids in order, a space between them.
    ids: Arc<str>,
    at: Instant,
}

impl Remembered {
    fn bytes(&self) -> usize {
        self.ids.len() + OVERHEAD
    }
}

/// The expanded queries clients may follow, oldest first.
#[derive(Default)]
pub(crate) struct ExpandedQueries(parking_lot::Mutex<VecDeque<Remembered>>);

impl ExpandedQueries {
    /// Remember what a query found, for the query state returned.
    fn remember(&self, account: i64, change: i64, ids: &[String]) -> String {
        let ids: Arc<str> = ids.join(" ").into();
        let state = format!("e{change}-{}", &crate::util::sha256_hex(ids.as_bytes())[..32]);
        let mut all = self.0.lock();
        all.retain(|q| q.at.elapsed() < MAX_AGE && !(q.account == account && q.state == state));
        all.push_back(Remembered { account, state: state.clone(), change, ids, at: Instant::now() });
        let (mut count, mut bytes) = all.iter().filter(|q| q.account == account).fold((0, 0), |(n, b), q| (n + 1, b + q.bytes()));
        all.retain(|q| {
            let drop = q.account == account && (count > MAX_PER_ACCOUNT || bytes > MAX_ACCOUNT_BYTES);
            if drop {
                count -= 1;
                bytes -= q.bytes();
            }
            !drop
        });
        let mut total: usize = all.iter().map(Remembered::bytes).sum();
        while total > MAX_BYTES {
            total -= all.pop_front().map_or(total, |q| q.bytes());
        }
        state
    }

    fn find(&self, account: i64, state: &str) -> Option<(i64, Arc<str>)> {
        let all = self.0.lock();
        all.iter().find(|q| q.account == account && q.state == state && q.at.elapsed() < MAX_AGE).map(|q| (q.change, q.ids.clone()))
    }
}

impl Db {
    async fn last_event_change(&self, account: i64) -> anyhow::Result<i64> {
        let r = sqlx::query("SELECT CAST(COALESCE(MAX(id), 0) AS BIGINT) FROM changes WHERE account_id = $1 AND kind = 'CalendarEvent'").bind(account).fetch_one(&self.pool).await?;
        Ok(r.get(0))
    }

    async fn events_changed_after(&self, account: i64, change: i64, limit: i64) -> anyhow::Result<Vec<i64>> {
        let rows = sqlx::query("SELECT DISTINCT obj_id FROM changes WHERE account_id = $1 AND kind = 'CalendarEvent' AND id > $2 LIMIT $3")
            .bind(account)
            .bind(change)
            .bind(limit)
            .fetch_all(&self.pool)
            .await?;
        Ok(rows.iter().map(|r| r.get(0)).collect())
    }
}

/// What an expanded query finds, and its query state: None in an account
/// shared with the sign-in, where queries aren't followed.
pub(super) async fn query(ctx: &Ctx, args: &Value) -> Result<(Vec<String>, Option<String>), MethodError> {
    if ctx.view.is_some() {
        return Ok((occurrences::run_query(ctx, args).await?, None));
    }
    // Read first: a change made while the query runs is told again by the
    // next queryChanges rather than missed.
    let change = ctx.state.db.last_event_change(ctx.account.id).await?;
    let ids = occurrences::run_query(ctx, args).await?;
    let state = ctx.state.expanded_queries.remember(ctx.account.id, change, &ids);
    Ok((ids, Some(state)))
}

pub(super) async fn query_changes(ctx: &Ctx, args: &Value) -> Result<Value, MethodError> {
    let again = |why: &str| MethodError("cannotCalculateChanges", format!("{why}; run the query again."));
    let since = args.get("sinceQueryState").and_then(|v| v.as_str()).ok_or_else(|| MethodError::invalid("sinceQueryState is required"))?;
    let max = max_changes(args)?;
    let (change, old) = ctx.state.expanded_queries.find(ctx.account.id, since).ok_or_else(|| again("State too old or unknown"))?;
    let (ids, state) = match query(ctx, args).await {
        Err(MethodError("cannotCalculateOccurrences", why)) => return Err(MethodError("cannotCalculateChanges", why)),
        r => r?,
    };
    let changed = ctx.state.db.events_changed_after(ctx.account.id, change, QUERY_CHANGES_SCAN + 1).await?;
    if changed.len() as i64 > QUERY_CHANGES_SCAN {
        return Err(again("Too many changes"));
    }
    let old: Vec<&str> = old.split(' ').filter(|id| !id.is_empty()).collect();
    let (removed, added) = difference(&old, &ids, &changed.into_iter().collect()).ok_or_else(|| again("The order changed"))?;
    if max.is_some_and(|m| removed.len() + added.len() > m) {
        return Err(MethodError("tooManyChanges", "More changes than maxChanges.".into()));
    }
    let mut out = json!({"accountId": account_id(&ctx.account), "oldQueryState": since, "newQueryState": state, "removed": removed, "added": added});
    if args.get("calculateTotal").and_then(|v| v.as_bool()).unwrap_or(false) {
        out["total"] = json!(ids.len());
    }
    Ok(out)
}

/// The `removed` and `added` that make `old` into `new`. What a changed
/// event is sorted and filtered by may have changed, so its occurrences are
/// in both (RFC 8620 5.6). None if the others aren't in the order they were.
fn difference(old: &[&str], new: &[String], changed: &HashSet<i64>) -> Option<(Vec<String>, Vec<Value>)> {
    let was: HashSet<&str> = old.iter().copied().collect();
    let is: HashSet<&str> = new.iter().map(String::as_str).collect();
    let touched = |id: &str| id.strip_prefix('v').and_then(|x| x.split('-').next()?.parse().ok()).is_none_or(|event| changed.contains(&event));
    let kept = |id: &str| !touched(id) && was.contains(id) && is.contains(id);
    if !old.iter().copied().filter(|id| kept(id)).eq(new.iter().map(String::as_str).filter(|id| kept(id))) {
        return None;
    }
    let came = new.iter().map(String::as_str).filter(|id| touched(id) && !was.contains(id));
    let removed = old.iter().copied().filter(|id| !kept(id)).chain(came).map(String::from).collect();
    let added = new.iter().enumerate().filter(|(_, id)| !kept(id)).map(|(index, id)| json!({"id": id, "index": index})).collect();
    Some((removed, added))
}

#[cfg(test)]
#[path = "expanded_changes_tests.rs"]
mod tests;
