//! CREATE, DELETE and RENAME in other accounts (`Shared/<owner>/…`), by the
//! rules Mailbox/set has there (src/jmap/shared_mailbox.rs, RFC 4314 §4):
//! `k` on the parent to make a mailbox in it, which gets its ACL; `x` on a
//! mailbox and all inside it to rename or delete it; `r`, `t` and `e` too to
//! delete one with mail in it. The top level is the owner's, as are the
//! mailboxes their mail depends on (Inbox, Sent, ...).
//!
//! A mailbox the sign-in can't list is one that isn't there (RFC 4314 §8).
//! Where one is in the way, the answer is what any missing right gets.
use super::*;
use crate::jmap::shared::SharedView;
use crate::jmap::shared_mailbox::{renamed, Blocked, Child};

/// Whose mailbox a name is, there or not.
pub(super) enum Place {
    /// One's own, by its stored name.
    Own(String),
    Theirs(Box<Theirs>),
    /// Under `Shared`, where nothing is shared with the sign-in.
    Nowhere,
}

pub(super) struct Theirs {
    owner: Account,
    /// The mailbox's stored name, in the owner's account.
    name: String,
    view: SharedView,
    all: Vec<Mailbox>,
}

fn exists() -> Resp {
    Resp::No("[ALREADYEXISTS] Mailbox already exists.".into())
}

fn may_not_create() -> Resp {
    Resp::No("[NOPERM] You may not create folders there.".into())
}

fn may_not_rename() -> Resp {
    Resp::No("[NOPERM] You may not rename that folder.".into())
}

fn may_not_delete() -> Resp {
    Resp::No("[NOPERM] You may not delete that folder.".into())
}

fn parent(name: &str) -> Option<&str> {
    name.rsplit_once(DELIM).map(|(p, _)| p)
}

impl Theirs {
    fn named(&self, name: &str) -> Option<&Mailbox> {
        self.all.iter().find(|m| m.name == name)
    }

    /// The mailbox itself, where the sign-in sees it.
    fn seen(&self) -> Option<&Mailbox> {
        self.named(&self.name).filter(|m| self.view.lists(m.id))
    }

    pub(super) fn sees(&self) -> bool {
        self.seen().is_some()
    }

    /// The nearest parent there is, where mailboxes may be made in it.
    fn room(&self) -> Option<&Mailbox> {
        std::iter::successors(parent(&self.name), |n| parent(n)).find_map(|n| self.named(n)).filter(|m| self.view.has(m.id, 'k'))
    }
}

impl Session {
    /// An error reading it is no "no": what's sealed isn't shared on a guess.
    async fn zero_access(&self, account: i64) -> anyhow::Result<bool> {
        Ok(crate::za::stored_key_db(&self.state.db, account).await?.is_some())
    }

    pub(super) async fn place(&self, name: &str) -> anyhow::Result<Place> {
        let Some(rest) = name.strip_prefix("Shared/") else {
            return Ok(if name == acl::SHARED { Place::Nowhere } else { Place::Own(name.to_string()) });
        };
        let Some((owner, folder)) = rest.split_once(DELIM) else { return Ok(Place::Nowhere) };
        let (Some(me), Some(owner)) = (&self.account, self.state.db.account_by_email(owner).await?) else { return Ok(Place::Nowhere) };
        let folder = normalize_mailbox(folder);
        if owner.id == me.id {
            let within = folder == acl::SHARED || folder.starts_with("Shared/");
            return Ok(if within { Place::Nowhere } else { Place::Own(folder) });
        }
        // As JMAP: a zero-access account's folders are its owner's alone.
        if !owner.active || self.zero_access(owner.id).await? {
            return Ok(Place::Nowhere);
        }
        let shared = self.state.db.shared_with(&me.email, me.id).await?;
        let rights = shared.into_iter().filter(|(_, m, _)| m.account_id == owner.id).map(|(_, m, r)| (m.id, r)).collect();
        let view = SharedView::new(me.id, &owner.email, rights);
        if !view.has_mail() {
            return Ok(Place::Nowhere);
        }
        let all = self.state.db.list_mailboxes(owner.id).await?;
        Ok(Place::Theirs(Box::new(Theirs { owner, name: folder, view, all })))
    }

    /// Make one of one's own mailboxes, shared as its parent is where
    /// `imap.create_inherits_acl` says so. A zero-access account's is never
    /// shared by itself: that is for its owner to do.
    pub(super) async fn create_own(&self, name: &str, special: &str) -> anyhow::Result<i64> {
        let acc = self.account_id();
        if self.state.settings().imap.create_inherits_acl && !self.zero_access(acc).await? {
            return self.state.db.create_mailbox_shared_as_parent(acc, name, special).await;
        }
        self.state.db.create_mailbox(acc, name, special).await
    }

    /// What was done in someone else's account.
    pub(super) fn folder_event(&self, what: &str, mailbox: i64, owner: i64) {
        self.state.event("info", "imap", &format!("account {} {what} mailbox {mailbox} in account {owner}", self.account_id()));
    }

    /// Make `name` in `parent`, and what's missing between them.
    async fn create_in(&self, theirs: &Theirs, parent: &Mailbox, name: &str) -> anyhow::Result<Result<i64, Resp>> {
        let mut last = parent.id;
        for leaf in name[parent.name.len() + 1..].split(DELIM) {
            last = match self.state.db.create_child_mailbox(last, leaf).await? {
                Child::Made(id, _) => id,
                Child::TooLong => return Ok(Err(Resp::No("Invalid mailbox name.".into()))),
                Child::Taken(by) if theirs.view.lists(by) => return Ok(Err(exists())),
                Child::Taken(_) | Child::NoParent => return Ok(Err(may_not_create())),
            };
            self.state.hub.notify(last);
            self.folder_event("made", last, theirs.owner.id);
        }
        Ok(Ok(last))
    }

    pub(super) async fn create_theirs(&self, to: &Theirs, special: &str) -> anyhow::Result<Resp> {
        if !special.is_empty() {
            return Ok(Resp::No("[USEATTR] Only the owner can give a folder a special use.".into()));
        }
        if to.seen().is_some() {
            return Ok(exists());
        }
        let Some(parent) = to.room().filter(|_| to.named(&to.name).is_none()) else { return Ok(may_not_create()) };
        Ok(match self.create_in(to, parent, &to.name).await? {
            Ok(id) => Resp::Ok(say!("[{}] Create completed.", self.mailbox_code(id, to.owner.id))),
            Err(r) => r,
        })
    }

    /// The mailbox to delete, if it's one shared with the sign-in, or why it
    /// may not be.
    pub(super) async fn deletable(&self, theirs: &Theirs) -> anyhow::Result<Option<Result<Mailbox, Resp>>> {
        let Some(m) = theirs.seen() else { return Ok(None) };
        if !theirs.view.can_change(m, &theirs.all) {
            return Ok(Some(Err(may_not_delete())));
        }
        let within = format!("{}{DELIM}", m.name);
        if theirs.all.iter().any(|x| x.name.starts_with(&within)) {
            return Ok(Some(Err(Resp::No("[INUSE] Mailbox has children, delete them first.".into()))));
        }
        if !theirs.view.can_remove(m.id) && self.state.db.mailbox_counts(m.id).await?.0 > 0 {
            return Ok(Some(Err(may_not_delete())));
        }
        Ok(Some(Ok(m.clone())))
    }

    /// RENAME of a mailbox in another account.
    pub(super) async fn rename_theirs(&self, from: &Theirs, to: Place) -> anyhow::Result<Resp> {
        let Some(m) = from.seen() else { return Ok(may_not_rename()) };
        let to = match to {
            Place::Theirs(t) if t.owner.id == from.owner.id => t,
            _ => return Ok(Resp::No("[CANNOT] Folders can't move to another account.".into())),
        };
        if to.seen().is_some() {
            return Ok(exists());
        }
        if to.name.starts_with(&format!("{}{DELIM}", m.name)) {
            return Ok(Resp::No("Can't move a mailbox under itself.".into()));
        }
        let moves = parent(&to.name) != parent(&m.name);
        let room = to.room();
        if !from.view.can_change(m, &from.all) || moves && room.is_none() {
            return Ok(may_not_rename());
        }
        let renamed = match renamed(&from.view, &from.all, m, &to.name) {
            Ok(r) => r,
            Err(Blocked::Taken) => return Ok(exists()),
            Err(Blocked::Hidden) => return Ok(may_not_rename()),
            Err(Blocked::TooLong) => return Ok(Resp::No("Invalid mailbox name.".into())),
        };
        if let (true, Some(room), Some(parent)) = (moves, room, parent(&to.name)) {
            if room.name != parent {
                if let Err(r) = self.create_in(&to, room, parent).await? {
                    return Ok(r);
                }
            }
        }
        let db = &self.state.db;
        db.rename_mailbox(from.owner.id, &m.name, &to.name, DELIM).await?;
        // The owner didn't do this, so their apps won't subscribe to the new
        // names. The old ones stay subscribed (RFC 3501 §6.3.9).
        let subs = db.subscriptions(from.owner.id).await?;
        for (x, new) in &renamed {
            if subs.contains(&x.name) {
                db.subscribe(from.owner.id, new).await?;
            }
            self.state.hub.notify(x.id);
        }
        self.folder_event("renamed", m.id, from.owner.id);
        Ok(Resp::Ok(match self.objectid_plus {
            true => say!("[{}] Rename completed.", self.mailbox_code(m.id, from.owner.id)),
            false => "Rename completed.".into(),
        }))
    }
}
