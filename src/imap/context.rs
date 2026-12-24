//! Searches and sorts kept current (CONTEXT=SEARCH, CONTEXT=SORT, RFC 5267).
//! `RETURN (UPDATE)` leaves a context on the selected mailbox. Each time the
//! session's view of the mailbox catches up, only the messages that changed
//! are looked at again, and what came or went is sent as ADDTO and
//! REMOVEFROM.
use super::lang::Text;
use super::proto::Arg;
use super::search::{self, Comparator, Key};
use super::sort::{Crit, SortKey};
use super::{compress_ordered, Entry, Resp, Session};
use crate::db::{Db, ViewRow};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

/// Contexts one connection may have.
const MAX_CONTEXTS: usize = 8;
/// Bytes of search criteria one context may hold on to.
const MAX_CRITERIA: usize = 256 * 1024;
/// Bytes of sort keys a connection's contexts may hold.
const MAX_SORT_KEYS: usize = 32 << 20;
/// Different OLDER and YOUNGER ages in one context: each is a query.
const MAX_AGES: usize = 8;

/// A result: its place in the order, then its UID. Searches have empty keys,
/// which leaves mailbox order.
#[derive(Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Member {
    pub key: SortKey,
    pub uid: i64,
}

/// SORT's criteria and the ANNOTATION entries among them.
pub(super) type Order = (Vec<(Crit, bool)>, Vec<(String, String)>);

/// What a search asked of contexts.
pub(super) struct Wanted {
    pub update: bool,
    /// UPDATE or CONTEXT was all RETURN held: no result is sent.
    pub nothing_else: bool,
    pub started: i64,
}

pub(super) struct Context {
    tag: String,
    /// What updates carry in place of `(TAG "x")`, for ESEARCH's contexts.
    pub correlator: Option<String>,
    /// Opened by the command still running.
    pub fresh: bool,
    uid: bool,
    key: Key,
    order: Option<Order>,
    cmp: Option<Comparator>,
    follows_changes: bool,
    follows_last: bool,
    ages: Vec<i64>,
    /// The results, in order.
    members: Vec<Member>,
    /// How far into the mailbox's history the results are right.
    modseq: i64,
    pub last_uid: i64,
    checked: i64,
}

/// Results at each 1-based position; 0 is no position.
type Runs = Vec<(usize, Vec<i64>)>;

impl Context {
    /// Takes `gone` out. The runs are last first, so that each position still
    /// holds when the ones before it have been removed.
    fn remove(&mut self, gone: &HashSet<i64>) -> Runs {
        let mut runs: Runs = vec![];
        for (i, m) in self.members.iter().enumerate().filter(|(_, m)| gone.contains(&m.uid)) {
            match runs.last_mut() {
                Some((at, run)) if *at + run.len() == i + 1 => run.push(m.uid),
                _ => runs.push((i + 1, vec![m.uid])),
            }
        }
        if !runs.is_empty() {
            self.members.retain(|m| !gone.contains(&m.uid));
            runs.reverse();
        }
        self.placed(runs)
    }

    /// Puts `new` where they belong. The runs are first to last, at the
    /// positions they end up in.
    fn insert(&mut self, mut new: Vec<Member>) -> Runs {
        if new.is_empty() {
            return vec![];
        }
        new.sort_unstable();
        let mut runs: Runs = vec![];
        let old = std::mem::take(&mut self.members);
        self.members.reserve(old.len() + new.len());
        let (mut old, mut new) = (old.into_iter().peekable(), new.into_iter().peekable());
        while let Some(n) = new.peek() {
            if let Some(m) = old.next_if(|o| o < n) {
                self.members.push(m);
                continue;
            }
            let at = self.members.len() + 1;
            let n = new.next().expect("peeked");
            match runs.last_mut() {
                Some((start, run)) if *start + run.len() == at => run.push(n.uid),
                _ => runs.push((at, vec![n.uid])),
            }
            self.members.push(n);
        }
        self.members.extend(old);
        self.placed(runs)
    }

    /// A search's results are in mailbox order, so they need no positions and
    /// go in one short set (RFC 5267 4.3.3).
    fn placed(&self, runs: Runs) -> Runs {
        if self.order.is_some() || runs.is_empty() {
            return runs;
        }
        let mut all: Vec<i64> = runs.into_iter().flat_map(|r| r.1).collect();
        all.sort_unstable();
        vec![(0, all)]
    }

    fn update_line(&self, view: &[Entry], removed: Runs, added: Runs) -> Option<String> {
        if removed.is_empty() && added.is_empty() {
            return None;
        }
        let mut s = String::from("* ESEARCH ");
        match &self.correlator {
            Some(c) => s.push_str(c),
            None => s.push_str(&format!("(TAG \"{}\")", self.tag)),
        }
        if self.uid {
            s.push_str(" UID");
        }
        for (name, runs) in [("REMOVEFROM", removed), ("ADDTO", added)] {
            let pairs: Vec<String> = runs
                .into_iter()
                .filter_map(|(at, uids)| {
                    let ids: Vec<i64> = if self.uid {
                        uids
                    } else {
                        uids.iter().filter_map(|u| view.binary_search_by_key(u, |e| e.uid).ok()).map(|i| i as i64 + 1).collect()
                    };
                    (!ids.is_empty()).then(|| format!("{at} {}", compress_ordered(&ids)))
                })
                .collect();
            if !pairs.is_empty() {
                s.push_str(&format!(" {name} ({})", pairs.join(" ")));
            }
        }
        s.push_str("\r\n");
        Some(s)
    }

    /// Drops results no longer in the mailbox. `view` still has them, so that
    /// they can be named by message number.
    pub fn drop_missing(&mut self, view: &[Entry], current: &HashMap<i64, &ViewRow>) -> Option<String> {
        let gone: HashSet<i64> = self.members.iter().map(|m| m.uid).filter(|u| !current.contains_key(u)).collect();
        if gone.is_empty() {
            return None;
        }
        let removed = self.remove(&gone);
        self.update_line(view, removed, vec![])
    }

    fn key_bytes(&self) -> usize {
        self.members.iter().map(|m| m.key.size()).sum()
    }
}

/// Bytes the arguments hold on to, roughly.
fn weight(args: &[Arg]) -> usize {
    args.iter()
        .map(|a| {
            std::mem::size_of::<Key>()
                + match a {
                    Arg::Atom(s) => s.len(),
                    Arg::Str(b) | Arg::Lit(b) | Arg::Lit8(b) => b.len(),
                    Arg::List(l) => weight(l),
                }
        })
        .sum()
}

/// Ranges to read `uids` (ascending) by: few, without reading much between
/// them.
fn spans(uids: &[i64]) -> Vec<(i64, i64)> {
    let mut gap = 64;
    loop {
        let mut out: Vec<(i64, i64)> = vec![];
        for &u in uids {
            match out.last_mut() {
                Some((_, hi)) if u - *hi <= gap => *hi = u,
                _ => out.push((u, u)),
            }
        }
        if out.len() <= 32 {
            return out;
        }
        gap *= 4;
    }
}

impl Session {
    /// Takes UPDATE and CONTEXT (a hint, 4.2) out of the RETURN options.
    pub(super) fn context_options(&self, ret: &mut Option<Vec<String>>) -> Result<Wanted, Resp> {
        let mut wanted = Wanted { update: false, nothing_else: false, started: crate::util::now() };
        let Some(opts) = ret else { return Ok(wanted) };
        let asked = opts.len();
        wanted.update = opts.iter().any(|o| o == "UPDATE");
        opts.retain(|o| o != "UPDATE" && o != "CONTEXT");
        wanted.nothing_else = opts.is_empty() && asked > 0;
        if wanted.update {
            let Some(sel) = &self.sel else { return Err(Resp::Bad("UPDATE needs a selected mailbox.".into())) };
            if sel.contexts.iter().any(|c| c.tag == self.tag) {
                return Err(Resp::Bad("Tag reuse.".into()));
            }
        }
        Ok(wanted)
    }

    /// Keeps the running command's search current from here on, or says that
    /// it won't be (4.3.1). `started` is when the search began.
    pub(super) fn open_context(&mut self, key: &Key, args: &[Arg], order: Option<Order>, uid: bool, mut members: Vec<Member>, started: i64) -> bool {
        let Some(sel) = self.sel.as_mut() else { return false };
        let ages = key.ages();
        let keys: usize = members.iter().map(|m| m.key.size()).sum::<usize>() + sel.contexts.iter().map(|c| c.key_bytes()).sum::<usize>();
        let refused = if sel.contexts.len() >= MAX_CONTEXTS {
            Some("Too many contexts.")
        } else if weight(args) > MAX_CRITERIA || ages.len() > MAX_AGES {
            Some("Search too complex to keep current.")
        } else if order.is_some() && keys > MAX_SORT_KEYS {
            Some("Too many messages to keep sorted.")
        } else {
            None
        };
        if let Some(why) = refused {
            let code = format!("[NOUPDATE \"{}\"]", self.tag);
            self.conn.say("* NO", Text::from(why).coded(&code));
            return false;
        }
        members.shrink_to_fit();
        let uids: Vec<i64> = sel.view.iter().map(|e| e.uid).collect();
        sel.contexts.push(Context {
            tag: self.tag.clone(),
            correlator: None,
            fresh: true,
            uid,
            follows_changes: key.follows_changes() || order.as_ref().is_some_and(|o| !o.1.is_empty()),
            follows_last: key.follows_last(),
            key: key.pinned(&uids, &Arc::new(self.saved.clone())),
            order,
            cmp: self.comparator,
            ages,
            members,
            modseq: sel.modseq,
            last_uid: uids.last().copied().unwrap_or(0),
            checked: started,
        });
        true
    }

    /// CANCELUPDATE "tag"... (4.3.5)
    pub(super) fn cancel_update(&mut self, args: &[Arg]) -> Resp {
        let tags: Option<Vec<String>> = args.iter().map(|a| a.string()).collect();
        let Some(tags) = tags.filter(|t| !t.is_empty()) else {
            return Resp::Bad("CANCELUPDATE expects the tags of searches.".into());
        };
        let Some(sel) = self.sel.as_mut() else { return Resp::Bad("No mailbox selected.".into()) };
        let known = tags.iter().all(|t| sel.contexts.iter().any(|c| c.tag == *t));
        sel.contexts.retain(|c| !tags.contains(&c.tag));
        if known {
            Resp::Ok("No further updates.".into())
        } else {
            Resp::No("No such context.".into())
        }
    }

    /// Reports what the messages that changed since last time did to the
    /// contexts' results.
    pub(super) async fn refresh_contexts(&mut self) -> anyhow::Result<()> {
        let Some(sel) = self.sel.as_mut().filter(|s| !s.contexts.is_empty()) else { return Ok(()) };
        let mut contexts = std::mem::take(&mut sel.contexts);
        let mut done = Ok(());
        for c in &mut contexts {
            match self.refresh(c).await {
                Ok(Some(line)) => self.conn.push(&line),
                Ok(None) => {}
                Err(e) => {
                    done = Err(e);
                    break;
                }
            }
        }
        if let Some(sel) = self.sel.as_mut() {
            sel.contexts = contexts;
        }
        done
    }

    async fn refresh(&self, c: &mut Context) -> anyhow::Result<Option<String>> {
        let Some(sel) = &self.sel else { return Ok(None) };
        let now = crate::util::now();
        let last = sel.view.last().map_or(0, |e| e.uid);
        let mut check: Vec<i64> = if c.modseq == sel.modseq {
            vec![]
        } else {
            sel.view.iter().filter(|e| e.uid > c.last_uid || (c.follows_changes && e.modseq > c.modseq)).map(|e| e.uid).collect()
        };
        if c.follows_last && last != c.last_uid {
            check.extend([c.last_uid, last]);
        }
        if now > c.checked {
            for n in &c.ages {
                check.extend(self.state.db.uids_dated(sel.mb.id, c.checked.saturating_sub(*n), now.saturating_sub(*n)).await?);
            }
        }
        check.sort_unstable();
        check.dedup();
        let (mut gone, mut new) = (HashSet::new(), vec![]);
        if !check.is_empty() {
            let was: HashMap<i64, &SortKey> = c.members.iter().filter(|m| check.binary_search(&m.uid).is_ok()).map(|m| (m.uid, &m.key)).collect();
            for (lo, hi) in spans(&check) {
                let mut rows = self.state.db.messages_by_uids(sel.mb.id, lo, hi).await?;
                rows.retain(|r| check.binary_search(&r.uid).is_ok());
                let anns: &[(String, String)] = c.order.as_ref().map_or(&[], |o| &o.1);
                let notes = if c.key.needs_annotations() || !anns.is_empty() {
                    self.state.db.annotations(&rows.iter().map(|r| r.id).collect::<Vec<_>>(), self.account_id()).await?
                } else {
                    HashMap::new()
                };
                for row in &rows {
                    let Ok(i) = sel.view.binary_search_by_key(&row.uid, |e| e.uid) else { continue };
                    let e = &sel.view[i];
                    if e.expunged {
                        continue;
                    }
                    let mut ctx = search::Ctx {
                        msn: i as i64 + 1,
                        max_msn: sel.view.len() as i64,
                        uid: e.uid,
                        max_uid: last,
                        flags: &e.flags,
                        recent: sel.recent.contains(&e.uid),
                        size: row.size,
                        internal_date: row.internal_date,
                        modseq: e.modseq,
                        saved: false,
                        email_id: row.id,
                        thread_id: row.thread_id,
                        saved_at: if row.saved_at > 0 { row.saved_at } else { row.internal_date },
                        content: None,
                        cmp: c.cmp,
                        annotations: notes.get(&row.id).map(|v| v.as_slice()).unwrap_or(&[]),
                    };
                    let hit = match search::eval_without_content(&c.key, &ctx) {
                        Some(hit) => hit,
                        None => {
                            let content = self.state.blobs.get(&row.blob).await.ok().map(search::Content::load);
                            ctx.content = content.as_ref();
                            search::eval(&c.key, &ctx)
                        }
                    };
                    let before = was.get(&row.uid);
                    if !hit {
                        if before.is_some() {
                            gone.insert(row.uid);
                        }
                        continue;
                    }
                    let key = match &c.order {
                        Some((crits, anns)) if before.is_none() || !anns.is_empty() => {
                            SortKey::new(&self.sort_item(i as i64 + 1, row, anns, notes.get(&row.id)).await, crits, c.cmp)
                        }
                        Some(_) => continue,
                        None => SortKey::default(),
                    };
                    match before {
                        Some(old) if **old == key => continue,
                        Some(_) => {
                            gone.insert(row.uid);
                        }
                        None => {}
                    }
                    new.push(Member { key, uid: row.uid });
                }
            }
        }
        c.modseq = sel.modseq;
        c.last_uid = last;
        c.checked = now.max(c.checked);
        let removed = c.remove(&gone);
        let added = c.insert(new);
        Ok(c.update_line(&sel.view, removed, added))
    }
}

impl Db {
    /// Messages received in `[from, to)`.
    async fn uids_dated(&self, mailbox_id: i64, from: i64, to: i64) -> anyhow::Result<Vec<i64>> {
        use sqlx::Row;
        let rows = sqlx::query("SELECT uid FROM messages WHERE mailbox_id = $1 AND internal_date >= $2 AND internal_date < $3")
            .bind(mailbox_id)
            .bind(from)
            .bind(to)
            .fetch_all(&self.pool)
            .await?;
        Ok(rows.iter().map(|r| r.get(0)).collect())
    }
}

#[cfg(test)]
#[path = "context_tests.rs"]
mod tests;
