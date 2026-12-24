//! RENAME of a folder, and all inside it, into another account: from
//! `Shared/<owner>/…` to one's own folders, back, or between two owners.
//! Only with `imap.move_between_accounts`: the folder leaves its owner's
//! reach.
//!
//! The mailbox rows change accounts, so ids, UIDVALIDITY and UIDs stay, as
//! RFC 8474 §4 and §5.2 require of a rename. All of it is one transaction,
//! the checks included.
//!
//! Someone else's folder needs `x`, `r`, `t` and `e`, everywhere inside it
//! too; someone else's parent needs `k`, and to take mail `i` and the right
//! for each flag on it (RFC 4314 §4). The old owner's ACL isn't the new
//! one's to keep: a folder that becomes one's own is private, one that goes
//! to someone else gets its parent's ACL, as from CREATE.
use super::*;
use crate::db::Db;
use crate::jmap::shared_mailbox::{fits, folded};
use sqlx::Row;

/// The most folders one RENAME moves between accounts.
const MAX_FOLDERS: usize = 1000;

pub(crate) struct FolderMove<'a> {
    pub me: &'a Account,
    /// The account it's in, and its stored name there.
    pub from: i64,
    pub name: &'a str,
    pub to: i64,
    pub new_name: &'a str,
    /// Parents made in one's own account get their parent's ACL.
    pub inherits: bool,
    pub max_messages: i64,
    /// How many messages the new account may hold (`server::message_limit`).
    pub message_limit: Option<i64>,
}

pub(crate) struct Moved {
    pub folder: i64,
    /// It and all inside it.
    pub all: Vec<i64>,
    pub made: Vec<i64>,
}

#[derive(Debug, PartialEq)]
pub(crate) enum Refused {
    Gone,
    Denied,
    Taken,
    BadName,
    ZeroAccess,
    Special,
    Encrypted,
    TooLarge,
    TooMany,
    OverQuota,
}

impl Db {
    pub(crate) async fn move_folder(&self, m: &FolderMove<'_>) -> anyhow::Result<Result<Moved, Refused>> {
        let mut tx = self.begin().await?;
        // Holds both rows, in one order whichever way folders go: nothing
        // else changes what these accounts use until this is done.
        for account in [m.from.min(m.to), m.from.max(m.to)] {
            sqlx::query("UPDATE accounts SET active = active WHERE id = $1").bind(account).execute(&mut *tx.tx).await?;
        }
        if sqlx::query("SELECT 1 FROM za_accounts WHERE account_id IN ($1, $2)").bind(m.from).bind(m.to).fetch_optional(&mut *tx.tx).await?.is_some() {
            return Ok(Err(Refused::ZeroAccess));
        }
        let within = format!("{}{DELIM}", m.name);
        let rows = sqlx::query("SELECT id, name, special_use FROM mailboxes WHERE account_id = $1 ORDER BY name").bind(m.from).fetch_all(&mut *tx.tx).await?;
        let tree: Vec<(i64, String, String)> = rows.iter().map(|r| (r.get(0), r.get(1), r.get(2))).filter(|(_, n, _): &(i64, String, String)| n == m.name || n.starts_with(&within)).collect();
        let Some(folder) = tree.iter().find(|x| x.1 == m.name).map(|x| x.0) else { return Ok(Err(Refused::Gone)) };
        if tree.len() > MAX_FOLDERS {
            return Ok(Err(Refused::TooLarge));
        }
        let all: Vec<i64> = tree.iter().map(|x| x.0).collect();
        if m.from != m.me.id {
            let rights = Self::rights_tx(&mut tx, &all, &m.me.email).await?;
            if !all.iter().all(|id| rights.get(id).is_some_and(|r| "lxrte".chars().all(|c| r.contains(c)))) {
                return Ok(Err(Refused::Denied));
            }
        }
        if tree.iter().any(|(_, name, special)| name == "INBOX" || !special.is_empty()) {
            return Ok(Err(Refused::Special));
        }

        let there: Vec<(i64, String)> =
            sqlx::query("SELECT id, name FROM mailboxes WHERE account_id = $1").bind(m.to).fetch_all(&mut *tx.tx).await?.iter().map(|r| (r.get(0), r.get(1))).collect();
        let mut missing: Vec<&str> = std::iter::successors(folders::parent(m.new_name), |n| folders::parent(n)).collect();
        let nearest = missing.iter().position(|n| there.iter().any(|x| x.1 == *n));
        let parent = nearest.and_then(|i| there.iter().find(|x| x.1 == missing[i])).map(|x| x.0);
        missing.truncate(nearest.unwrap_or(missing.len()));
        missing.reverse();
        let theirs = m.to != m.me.id;
        let granted = match parent {
            Some(p) if theirs => Self::rights_tx(&mut tx, &[p], &m.me.email).await?.remove(&p).unwrap_or_default(),
            _ => String::new(),
        };
        // No parent there grants `k` for the top level.
        if theirs && !(granted.contains('l') && granted.contains('k')) {
            return Ok(Err(Refused::Denied));
        }
        let renamed: Vec<(i64, String)> = tree.iter().map(|(id, name, _)| (*id, format!("{}{}", m.new_name, &name[m.name.len()..]))).collect();
        let names: Vec<&str> = missing.iter().copied().chain(renamed.iter().map(|x| x.1.as_str())).collect();
        if !names.iter().all(|n| fits(n)) {
            return Ok(Err(Refused::BadName));
        }
        let wanted: HashSet<String> = names.iter().map(|n| folded(n)).collect();
        let taken: Vec<i64> = there.iter().filter(|x| wanted.contains(&folded(&x.1))).map(|x| x.0).collect();
        if !taken.is_empty() {
            // One the sign-in can't list is only a missing right.
            let seen = !theirs || Self::rights_tx(&mut tx, &taken, &m.me.email).await?.values().filter(|r| r.contains('l')).count() == taken.len();
            return Ok(Err(if seen { Refused::Taken } else { Refused::Denied }));
        }

        let mut made = vec![];
        for name in missing {
            let id = Self::create_mailbox_tx(&mut tx, m.to, name, "").await?;
            if let Some(p) = parent.filter(|_| theirs || m.inherits) {
                Self::copy_acl_tx(&mut tx, p, id).await?;
            }
            made.push(id);
        }
        let ids = all.iter().map(|id| id.to_string()).collect::<Vec<_>>().join(",");
        sqlx::query(sqlx::AssertSqlSafe(format!("DELETE FROM acl WHERE mailbox_id IN ({ids})"))).execute(&mut *tx.tx).await?;
        // From here on mail that arrives waits for this to end (every insert
        // updates its mailbox first), so what's counted is what moves.
        for (id, name) in &renamed {
            sqlx::query("UPDATE mailboxes SET account_id = $1, name = $2 WHERE id = $3").bind(m.to).bind(name).bind(id).execute(&mut *tx.tx).await?;
            if let Some(p) = parent.filter(|_| theirs) {
                Self::copy_acl_tx(&mut tx, p, *id).await?;
            }
        }

        let r = sqlx::query(sqlx::AssertSqlSafe(format!("SELECT COUNT(*), CAST(COALESCE(SUM(size), 0) AS BIGINT) FROM messages WHERE mailbox_id IN ({ids})"))).fetch_one(&mut *tx.tx).await?;
        let (messages, bytes): (i64, i64) = (r.get(0), r.get(1));
        if messages > m.max_messages {
            return Ok(Err(Refused::TooLarge));
        }
        if messages > 0 {
            if let Some(limit) = m.message_limit {
                let r = sqlx::query("SELECT COUNT(*) FROM messages m JOIN mailboxes b ON b.id = m.mailbox_id WHERE b.account_id = $1").bind(m.to).fetch_one(&mut *tx.tx).await?;
                if r.get::<i64, _>(0) > limit {
                    return Ok(Err(Refused::TooMany));
                }
            }
            let r = sqlx::query("SELECT quota_bytes, used_bytes FROM accounts WHERE id = $1").bind(m.to).fetch_one(&mut *tx.tx).await?;
            let (quota, used): (i64, i64) = (r.get(0), r.get(1));
            if quota > 0 && used + bytes > quota {
                return Ok(Err(Refused::OverQuota));
            }
            // Encryption at rest is to the owner's key (src/encryption.rs):
            // whoever got such mail couldn't open it, and whoever can would
            // have lost it.
            let sealed = sqlx::query(sqlx::AssertSqlSafe(format!("SELECT 1 FROM messages WHERE mailbox_id IN ({ids}) AND (blob LIKE 'z/%' OR UPPER(bodystructure) LIKE '%\"PGP-ENCRYPTED\"%') LIMIT 1")));
            if sealed.fetch_optional(&mut *tx.tx).await?.is_some() {
                return Ok(Err(Refused::Encrypted));
            }
            if theirs {
                let flags = sqlx::query(sqlx::AssertSqlSafe(format!("SELECT DISTINCT flags FROM messages WHERE mailbox_id IN ({ids})"))).fetch_all(&mut *tx.tx).await?;
                if !granted.contains('i') || !flags.iter().all(|r| acl::may_reflag(&granted, "", &r.get::<String, _>(0))) {
                    return Ok(Err(Refused::Denied));
                }
            }
        }
        for (account, delta) in [(m.from, -bytes), (m.to, bytes)] {
            sqlx::query("UPDATE accounts SET used_bytes = CASE WHEN used_bytes + $1 < 0 THEN 0 ELSE used_bytes + $1 END WHERE id = $2").bind(delta).bind(account).execute(&mut *tx.tx).await?;
        }

        // Annotations follow the mailbox (RFC 5464 §4.1), but nobody's
        // private ones into an account that isn't theirs. IMAPSIEVE's names
        // a script of the old owner's.
        sqlx::query(sqlx::AssertSqlSafe(format!("DELETE FROM metadata WHERE mailbox_id IN ({ids}) AND (owner_id NOT IN ($1, $2, $3) OR (owner_id = $3 AND LOWER(name) = '/imapsieve/script'))")))
            .bind(m.me.id)
            .bind(m.to)
            .bind(-m.from)
            .execute(&mut *tx.tx)
            .await?;
        sqlx::query(sqlx::AssertSqlSafe(format!("UPDATE metadata SET owner_id = $1 WHERE mailbox_id IN ({ids}) AND owner_id = $2"))).bind(-m.to).bind(-m.from).execute(&mut *tx.tx).await?;
        let inside = format!("message_id IN (SELECT id FROM messages WHERE mailbox_id IN ({ids}))");
        sqlx::query(sqlx::AssertSqlSafe(format!("DELETE FROM annotations WHERE {inside} AND owner_id NOT IN (0, $1, $2)"))).bind(m.me.id).bind(m.to).execute(&mut *tx.tx).await?;
        // What's left of a snooze names a mailbox of the old account.
        sqlx::query(sqlx::AssertSqlSafe(format!("DELETE FROM snoozes WHERE {inside}"))).execute(&mut *tx.tx).await?;

        let now = crate::util::now();
        for (account, op) in [(m.from, "d"), (m.to, "c")] {
            for id in &all {
                Self::log_change(&mut tx, account, "Mailbox", *id, op).await?;
            }
            sqlx::query(sqlx::AssertSqlSafe(format!("INSERT INTO changes (account_id, kind, obj_id, op, ts) SELECT $1, 'Email', id, '{op}', $2 FROM messages WHERE mailbox_id IN ({ids})")))
                .bind(account)
                .bind(now)
                .execute(&mut *tx.tx)
                .await?;
            // A thread with other messages in the account is still there.
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "INSERT INTO changes (account_id, kind, obj_id, op, ts)
                 SELECT $1, 'Thread', t.thread_id, CASE WHEN EXISTS (SELECT 1 FROM messages o JOIN mailboxes b ON b.id = o.mailbox_id
                     WHERE o.thread_id = t.thread_id AND b.account_id = $1 AND b.id NOT IN ({ids})) THEN 'u' ELSE '{op}' END, $2
                 FROM (SELECT DISTINCT thread_id FROM messages WHERE mailbox_id IN ({ids}) AND thread_id > 0) t"
            )))
            .bind(account)
            .bind(now)
            .execute(&mut *tx.tx)
            .await?;
        }
        tx.commit().await?;
        Ok(Ok(Moved { folder, all, made }))
    }
}

impl Session {
    /// RENAME of `name`, in the account `from`, to a place in another one.
    pub(super) async fn rename_across(&mut self, from: i64, name: &str, to: Place) -> anyhow::Result<Resp> {
        let settings = self.state.settings();
        let Some(me) = self.account.clone().filter(|_| settings.imap.move_between_accounts) else {
            return Ok(Resp::No("[CANNOT] Folders can't move to another account.".into()));
        };
        let (to, new_name) = match to {
            Place::Own(n) => (me.id, n),
            Place::Theirs(t) => (t.owner.id, t.name),
            Place::Nowhere => return Ok(folders::may_not_rename()),
        };
        let max = self.state.config.limits.imap_message_limit;
        let plan = FolderMove {
            me: &me,
            from,
            name,
            to,
            new_name: &new_name,
            inherits: settings.imap.create_inherits_acl,
            max_messages: if max > 0 { max as i64 } else { i64::MAX },
            message_limit: crate::server::message_limit(&self.state, to).await?,
        };
        let every = self.progress_every();
        let done = match progress::during(&mut self.conn, &self.tag, every, self.state.db.move_folder(&plan)).await? {
            Ok(d) => d,
            Err(why) => {
                return Ok(match why {
                    Refused::Gone => Resp::No("[NONEXISTENT] Mailbox doesn't exist.".into()),
                    Refused::Denied => folders::may_not_rename(),
                    Refused::Taken => folders::exists(),
                    Refused::BadName => Resp::No("Invalid mailbox name.".into()),
                    Refused::ZeroAccess => Resp::No("[CANNOT] Folders can't move to another account.".into()),
                    Refused::Special => Resp::No("[CANNOT] The inbox and special folders can't move to another account.".into()),
                    Refused::Encrypted => Resp::No("[CANNOT] Encrypted mail can't move to another account.".into()),
                    Refused::TooLarge => Resp::No("[LIMIT] That folder is too large to move.".into()),
                    Refused::TooMany => Resp::No("[OVERQUOTA] Too many messages.".into()),
                    Refused::OverQuota => Resp::No("[OVERQUOTA] Quota exceeded.".into()),
                })
            }
        };
        for id in done.made.iter().chain(&done.all) {
            self.state.hub.notify(*id);
        }
        self.state.event("info", "imap", &format!("account {} moved mailbox {} from account {from} to account {to}", me.id, done.folder));
        self.follow_moved(&done.all).await?;
        Ok(Resp::Ok(match self.objectid_plus {
            true => say!("[{}] Rename completed.", self.mailbox_code(done.folder, to)),
            false => "Rename completed.".into(),
        }))
    }

    /// The selected mailbox stays selected if it was among those moved and
    /// may still be read. Other sessions end (`Session::sync`).
    async fn follow_moved(&mut self, moved: &[i64]) -> anyhow::Result<()> {
        let Some(id) = self.sel.as_ref().map(|s| s.mb.id).filter(|id| moved.contains(id)) else { return Ok(()) };
        let now = self.state.db.mailbox_by_id(id).await?;
        let rights = match &now {
            Some(mb) => self.rights_on(mb).await?,
            None => String::new(),
        };
        match (now, self.sel.as_mut()) {
            (Some(mb), Some(sel)) if rights.contains('r') => {
                sel.mb.account_id = mb.account_id;
                sel.read_only |= !rights.chars().any(|c| "wsite".contains(c));
                sel.rights = rights;
            }
            _ => {
                self.sel = None;
                self.saved.clear();
            }
        }
        Ok(())
    }
}
