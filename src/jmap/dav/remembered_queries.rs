//! queryChanges (RFC 8620 5.6) where the change log can't answer:
//! CalendarEvent with `expandRecurrences`, as the store has only the series
//! as it is now, not which occurrences it had before; and events, tasks and
//! cards in an account shared with the sign-in, as the log doesn't say what
//! was shared when, and has ids the sign-in isn't to learn.
//!
//! So the ids such a query found are remembered under its query state for
//! that sign-in, and the change is the difference between two lists it was
//! given: what went is always told, whatever made it go. They're kept in
//! memory only, as for zero-access accounts the database isn't to know when
//! events happen. A state that's forgotten can still be answered while the
//! results have the hash it ends in; otherwise it's `cannotCalculateChanges`.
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
/// For one sign-in in one account.
const MAX_QUERIES: usize = 16;
/// For one sign-in, in all accounts it reaches. More than the longest list
/// an expanded query can give (50,000 ids of 37 bytes).
const MAX_VIEWER_BYTES: usize = 4 << 20;
const MAX_BYTES: usize = 64 << 20;
/// Counted for each query besides its ids, so empty ones are bounded too.
const OVERHEAD: usize = 1024;

struct Remembered {
    /// The sign-in's own account: what two people see of one account differs.
    viewer: i64,
    account: i64,
    state: String,
    /// Its ids in order, a space between them.
    ids: Arc<str>,
    at: Instant,
}

impl Remembered {
    fn bytes(&self) -> usize {
        self.ids.len() + OVERHEAD
    }
}

/// The queries clients may follow, oldest first.
#[derive(Default)]
pub(crate) struct RememberedQueries(parking_lot::Mutex<VecDeque<Remembered>>);

impl RememberedQueries {
    /// Remember what a query found, unless that's too long.
    fn remember(&self, viewer: i64, account: i64, state: &str, ids: String) -> bool {
        let new = Remembered { viewer, account, state: state.into(), ids: ids.into(), at: Instant::now() };
        if new.bytes() > MAX_VIEWER_BYTES {
            return false;
        }
        let mut all = self.0.lock();
        all.retain(|q| q.at.elapsed() < MAX_AGE && !(q.viewer == viewer && q.account == account && q.state == state));
        all.push_back(new);
        let mut count = all.iter().filter(|q| q.viewer == viewer && q.account == account).count();
        let mut bytes: usize = all.iter().filter(|q| q.viewer == viewer).map(Remembered::bytes).sum();
        all.retain(|q| {
            let here = q.viewer == viewer && q.account == account;
            let drop = here && count > MAX_QUERIES || q.viewer == viewer && bytes > MAX_VIEWER_BYTES;
            if drop {
                count -= usize::from(here);
                bytes -= q.bytes();
            }
            !drop
        });
        let mut total: usize = all.iter().map(Remembered::bytes).sum();
        while total > MAX_BYTES {
            total -= all.pop_front().map_or(total, |q| q.bytes());
        }
        true
    }

    fn find(&self, viewer: i64, account: i64, state: &str) -> Option<Arc<str>> {
        let all = self.0.lock();
        all.iter().find(|q| q.viewer == viewer && q.account == account && q.state == state && q.at.elapsed() < MAX_AGE).map(|q| q.ids.clone())
    }
}

/// `<query><last change>-<hash of the ids>`: the same results give the same
/// state, and one kind of query's isn't taken for another's.
fn state_of(query: char, change: i64, ids: &str) -> String {
    format!("{query}{change}-{}", &crate::util::sha256_hex(ids.as_bytes())[..32])
}

fn parse_state(query: char, state: &str) -> Option<(i64, &str)> {
    let (change, hash) = state.strip_prefix(query)?.split_once('-')?;
    Some((change.parse().ok()?, hash))
}

fn query_letter(kind: Kind, args: &Value) -> char {
    if occurrences::wanted(kind, args) {
        'e'
    } else {
        kind.prefix()
    }
}

impl Db {
    async fn last_change(&self, account: i64, kind: Kind) -> anyhow::Result<i64> {
        let r = sqlx::query("SELECT CAST(COALESCE(MAX(id), 0) AS BIGINT) FROM changes WHERE account_id = $1 AND kind = $2").bind(account).bind(kind.type_name()).fetch_one(&self.pool).await?;
        Ok(r.get(0))
    }

    async fn changed_after(&self, account: i64, kind: Kind, change: i64, limit: i64) -> anyhow::Result<Vec<i64>> {
        let rows = sqlx::query("SELECT DISTINCT obj_id FROM changes WHERE account_id = $1 AND kind = $2 AND id > $3 LIMIT $4")
            .bind(account)
            .bind(kind.type_name())
            .bind(change)
            .bind(limit)
            .fetch_all(&self.pool)
            .await?;
        Ok(rows.iter().map(|r| r.get(0)).collect())
    }

    async fn changes_pruned_below(&self) -> anyhow::Result<i64> {
        Ok(self.get_setting("changes_pruned_below").await?.and_then(|v| v.parse().ok()).unwrap_or(0))
    }
}

/// Whether this query is followed from here rather than from the change log.
pub(super) fn wanted(ctx: &Ctx, kind: Kind, args: &Value) -> bool {
    ctx.view.is_some() || occurrences::wanted(kind, args)
}

fn sign_in(ctx: &Ctx) -> i64 {
    ctx.view.as_ref().map_or(ctx.account.id, |v| v.me)
}

/// What a query finds, its query state, and whether it can be followed.
pub(super) async fn query(ctx: &mut Ctx, kind: Kind, args: &Value) -> Result<(Vec<String>, String, bool), MethodError> {
    // Read first: a change made while the query runs is told again by the
    // next queryChanges rather than missed.
    let change = ctx.state.db.last_change(ctx.account.id, kind).await?;
    let ids = if occurrences::wanted(kind, args) { occurrences::run_query(ctx, args).await? } else { run_query(ctx, kind, args).await? };
    let list = ids.join(" ");
    let state = state_of(query_letter(kind, args), change, &list);
    let kept = ctx.state.remembered_queries.remember(sign_in(ctx), ctx.account.id, &state, list);
    Ok((ids, state, kept))
}

pub(super) async fn query_changes(ctx: &mut Ctx, kind: Kind, args: &Value) -> Result<Value, MethodError> {
    let again = |why: &str| MethodError("cannotCalculateChanges", format!("{why}; run the query again."));
    let unknown = || again("State too old or unknown");
    let since = args.get("sinceQueryState").and_then(|v| v.as_str()).ok_or_else(|| MethodError::invalid("sinceQueryState is required"))?;
    let max = max_changes(args)?;
    let letter = query_letter(kind, args);
    let (change, hash) = parse_state(letter, since).ok_or_else(unknown)?;
    let remembered = ctx.state.remembered_queries.find(sign_in(ctx), ctx.account.id, since);
    let (ids, state, _) = match query(ctx, kind, args).await {
        Err(MethodError("cannotCalculateOccurrences", why)) => return Err(MethodError("cannotCalculateChanges", why)),
        r => r?,
    };
    let old: Vec<&str> = match &remembered {
        Some(old) => old.split(' ').filter(|id| !id.is_empty()).collect(),
        // Forgotten, but the same results. RFC 8620 5.6 still wants to hear
        // which of them changed, so the log has to reach back that far.
        None if state == since => ids.iter().map(String::as_str).collect(),
        None => {
            let (newest, now) = parse_state(letter, &state).ok_or_else(unknown)?;
            if hash != now || change > newest || change < ctx.state.db.changes_pruned_below().await? {
                return Err(unknown());
            }
            ids.iter().map(String::as_str).collect()
        }
    };
    let changed = ctx.state.db.changed_after(ctx.account.id, kind, change, QUERY_CHANGES_SCAN + 1).await?;
    if changed.len() as i64 > QUERY_CHANGES_SCAN {
        return Err(again("Too many changes"));
    }
    let (removed, added) = difference(kind.prefix(), &old, &ids, &changed.into_iter().collect()).ok_or_else(|| again("The order changed"))?;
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
/// object is sorted and filtered by may have changed, so it (or each of its
/// occurrences) is in both (RFC 8620 5.6). None if the others aren't in the
/// order they were.
fn difference(prefix: char, old: &[&str], new: &[String], changed: &HashSet<i64>) -> Option<(Vec<String>, Vec<Value>)> {
    let was: HashSet<&str> = old.iter().copied().collect();
    let is: HashSet<&str> = new.iter().map(String::as_str).collect();
    let touched = |id: &str| id.strip_prefix(prefix).and_then(|x| x.split('-').next()?.parse().ok()).is_none_or(|object| changed.contains(&object));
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
#[path = "remembered_queries_tests.rs"]
mod tests;
