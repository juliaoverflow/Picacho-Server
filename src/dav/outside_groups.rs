//! Who is in a group folders are shared with (file_groups.rs) by what LDAP
//! or single sign-on says. Both are off by default, and both fail closed.
//!
//! - LDAP (`dav.file_sharing_ldap_groups`) is asked when it matters: when
//!   someone reaches for what's shared with them, and something is shared
//!   with a group. The answer holds for `FRESH`; an entry that's gone, or a
//!   directory that doesn't answer, is in no group.
//! - Single sign-on (`dav.file_sharing_sso_hours`) can't be asked about
//!   someone who isn't there, so what the provider said last counts for
//!   that long: from the sign-in, or from when the token naming the group
//!   was issued (`account_groups.told_at`), never from when it was used.
//!
//! Neither tells this server when someone comes or goes. What each person
//! was last found in is kept (`dav_group_seen`), so that their apps are
//! told to read again once it's something else.
use super::file_groups::{self, Group};
use super::*;
use crate::db::Account;
use crate::settings::{LiveSettings, OidcSettings};
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// How long an answer of the directory's holds.
const FRESH: Duration = Duration::from_secs(300);
/// How long it isn't asked about someone again after it didn't answer.
const RETRY: Duration = Duration::from_secs(60);
/// How long a request waits for an answer.
const WAIT: Duration = Duration::from_secs(5);
/// Questions to the directory at once.
const AT_ONCE: usize = 4;

struct Answer {
    /// What was set when it was asked: other settings, other answers.
    settings: Arc<LiveSettings>,
    until: Instant,
    groups: Vec<String>,
}

impl Answer {
    fn holds(&self, s: &Arc<LiveSettings>) -> bool {
        self.until > Instant::now() && (Arc::ptr_eq(&self.settings, s) || self.settings.auth.ldap == s.auth.ldap)
    }
}

/// The directory's answers, by principal.
pub struct Directory {
    answers: dashmap::DashMap<i64, Arc<tokio::sync::Mutex<Option<Answer>>>>,
    slots: tokio::sync::Semaphore,
}

impl Default for Directory {
    fn default() -> Self {
        Self { answers: Default::default(), slots: tokio::sync::Semaphore::new(AT_ONCE) }
    }
}

impl Directory {
    /// The names or DNs of the groups `who`, with account `a`, is in.
    async fn groups(&self, s: &Arc<LiveSettings>, who: i64, a: &Account) -> Vec<String> {
        let kept = self.answers.entry(who).or_default().clone();
        // Held while asking: requests at the same time share the answer.
        let mut kept = kept.lock().await;
        if let Some(x) = kept.as_ref().filter(|x| x.holds(s)) {
            return x.groups.clone();
        }
        let asked = Instant::now();
        let ask = async {
            let _slot = self.slots.acquire().await.map_err(|e| e.to_string())?;
            crate::ldap::groups_of(&s.auth.ldap, &a.email).await
        };
        let (groups, holds) = match tokio::time::timeout(WAIT, ask).await.unwrap_or_else(|_| Err("The directory didn't answer in time.".into())) {
            Ok(g) => (g, FRESH),
            Err(e) => {
                tracing::warn!("groups of account {} for shared folders: {e}", a.id);
                (vec![], RETRY)
            }
        };
        *kept = Some(Answer { settings: s.clone(), until: asked + holds, groups: groups.clone() });
        groups
    }

    /// The answers that hold now, without asking.
    fn known(&self, s: &Arc<LiveSettings>) -> Vec<(i64, Vec<String>)> {
        let answer = |e: dashmap::mapref::multiple::RefMulti<'_, i64, Arc<tokio::sync::Mutex<Option<Answer>>>>| {
            let kept = e.value().try_lock().ok()?;
            kept.as_ref().filter(|x| x.holds(s)).map(|x| (*e.key(), x.groups.clone()))
        };
        self.answers.iter().filter_map(answer).collect()
    }
}

/// Whether the directory's `name` for a group, a DN or a plain name, is `key`'s.
fn directory_names(name: &str, key: &str) -> bool {
    file_groups::key(name) == key || name.contains('=') && file_groups::key(crate::ldap::rdn_value(name)) == key
}

fn asks_directory(s: &LiveSettings) -> bool {
    s.dav.file_sharing_ldap_groups && s.auth.ldap.enabled
}

/// Since when what single sign-on said counts; None when it doesn't.
fn sso_since(s: &LiveSettings) -> Option<i64> {
    let on = s.dav.file_sharing_sso_hours > 0 && (s.auth.oidc.enabled || s.auth.oidc.access_tokens);
    on.then(|| now() - i64::from(s.dav.file_sharing_sso_hours) * 3600)
}

/// Whether `oidc_sub` (`issuer|sub`) is an identity of the provider set now.
fn signs_in_there(o: &OidcSettings, oidc_sub: &str) -> bool {
    let issuer = o.issuer.trim().trim_end_matches('/');
    !issuer.is_empty() && oidc_sub.strip_prefix(issuer).is_some_and(|r| r.starts_with('|'))
}

impl crate::db::Db {
    async fn sso_groups_since(&self, account: i64, since: i64) -> Result<Vec<String>> {
        let rows = sqlx::query("SELECT name FROM account_groups WHERE account_id = $1 AND source = 'oidc' AND told_at > $2").bind(account).bind(since).fetch_all(&self.pool).await?;
        Ok(rows.iter().map(|r| r.get(0)).collect())
    }

    /// Everyone active in a group by single sign-on: (its name, principal, `oidc_sub`).
    async fn sso_members_since(&self, since: i64) -> Result<Vec<(String, i64, String)>> {
        let rows = sqlx::query(
            "SELECT g.name, p.id, a.oidc_sub FROM account_groups g JOIN accounts a ON a.id = g.account_id JOIN dav_principals p ON p.account_id = a.id
             WHERE g.source = 'oidc' AND g.told_at > $1 AND a.active = 1 AND p.active = 1",
        )
        .bind(since)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(|r| (r.get(0), r.get(1), r.get(2))).collect())
    }

    async fn dav_groups_seen(&self, principal: i64) -> Result<BTreeSet<String>> {
        let rows = sqlx::query("SELECT group_key FROM dav_group_seen WHERE principal_id = $1").bind(principal).fetch_all(&self.pool).await?;
        Ok(rows.iter().map(|r| r.get(0)).collect())
    }

    async fn dav_set_group_seen(&self, principal: i64, key: &str, seen: bool) -> Result<()> {
        let sql = match seen {
            true => "INSERT INTO dav_group_seen (principal_id, group_key) VALUES ($1, $2) ON CONFLICT (principal_id, group_key) DO NOTHING",
            false => "DELETE FROM dav_group_seen WHERE principal_id = $1 AND group_key = $2",
        };
        let _g = self.wl().await;
        sqlx::query(sql).bind(principal).bind(key).execute(&self.pool).await?;
        Ok(())
    }
}

/// Which of `groups` `who` is in now by LDAP or single sign-on: their keys.
pub(super) async fn of(state: &State, who: i64, groups: &[Group]) -> Result<BTreeSet<String>> {
    let s = state.settings();
    let mut found = BTreeSet::new();
    let (directory, since) = (asks_directory(&s), sso_since(&s));
    if directory || since.is_some() {
        let account = match state.db.dav_principal_by_id(who).await?.and_then(|p| p.account_id) {
            Some(a) => state.db.get_account(a).await?.filter(|a| a.active),
            None => None,
        };
        if let Some(a) = &account {
            if let Some(since) = since.filter(|_| signs_in_there(&s.auth.oidc, &a.oidc_sub)) {
                let told: BTreeSet<String> = state.db.sso_groups_since(a.id, since).await?.iter().map(|n| file_groups::key(n)).collect();
                found.extend(groups.iter().filter(|g| told.contains(&g.key)).map(|g| g.key.clone()));
            }
            if directory {
                let told = state.dav.directory.groups(&s, who, a).await;
                found.extend(groups.iter().filter(|g| told.iter().any(|n| directory_names(n, &g.key))).map(|g| g.key.clone()));
            }
        }
    }
    let seen = state.db.dav_groups_seen(who).await?;
    let changed: Vec<String> = seen.symmetric_difference(&found).cloned().collect();
    if !changed.is_empty() {
        file_groups::tell(state, &changed, &BTreeSet::from([who])).await?;
        for k in &changed {
            state.db.dav_set_group_seen(who, k, found.contains(k)).await?;
        }
    }
    Ok(found)
}

/// Who was last found in a group: (its key, principal). They may have left.
pub(super) async fn seen(state: &State) -> Result<Vec<(String, i64)>> {
    let rows = sqlx::query("SELECT group_key, principal_id FROM dav_group_seen").fetch_all(&state.db.pool).await?;
    Ok(rows.iter().map(|r| (r.get(0), r.get(1))).collect())
}

/// Who is known to be in `group` now, as far as nobody needs to be asked.
pub(super) async fn known(state: &State, group: &str) -> Result<BTreeSet<i64>> {
    let s = state.settings();
    let mut out = BTreeSet::new();
    if let Some(since) = sso_since(&s) {
        let all = state.db.sso_members_since(since).await?;
        out.extend(all.into_iter().filter(|(n, _, sub)| file_groups::key(n) == group && signs_in_there(&s.auth.oidc, sub)).map(|x| x.1));
    }
    if asks_directory(&s) {
        out.extend(state.dav.directory.known(&s).into_iter().filter(|(_, g)| g.iter().any(|n| directory_names(n, group))).map(|x| x.0));
    }
    Ok(out)
}

#[cfg(test)]
#[path = "outside_groups_tests.rs"]
mod tests;
