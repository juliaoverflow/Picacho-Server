//! A mailbox's `shareWith` (RFC 9670 §4): who it's shared with, each with
//! MailboxRights. The rights are kept as IMAP's ACL (`src/imap/acl.rs`),
//! by the letters RFC 8621 §2 gives for each, so both protocols show and
//! change the same sharing.
//!
//! Entries for no one person (`anyone`, `authenticated`) and negative ones
//! have no principal: they aren't shown, and setting `shareWith` leaves
//! them.
use super::mail::set_error;
use crate::dav::share::{parse_share_patch, EntryEdit, SetErr, ShareEdit};
use crate::db::Mailbox;
use crate::state::State;
use serde_json::{json, Map, Value};

const RIGHTS: [(&str, &str); 10] = [
    ("mayReadItems", "lr"),
    ("mayAddItems", "i"),
    ("mayRemoveItems", "te"),
    ("maySetSeen", "s"),
    ("maySetKeywords", "w"),
    ("mayCreateChild", "k"),
    ("mayRename", "x"),
    ("mayDelete", "x"),
    ("maySubmit", "p"),
    ("mayShare", "a"),
];

/// ACL entries to write: identifier and its rights (none: taken away).
pub(super) type Grants = Vec<(String, String)>;

fn has(letters: &str, needed: &str) -> bool {
    needed.chars().all(|c| letters.contains(c))
}

fn rights_json(letters: &str) -> Value {
    Value::Object(RIGHTS.iter().map(|(r, l)| (r.to_string(), json!(has(letters, l)))).collect())
}

/// `old` changed to give exactly `rights`; letters no right changed for
/// (an IMAP `l` alone, say) stay.
fn letters_for(old: &str, rights: &Map<String, Value>) -> Result<String, String> {
    if let Some((k, _)) = rights.iter().find(|(k, v)| !v.is_boolean() || !RIGHTS.iter().any(|(r, _)| r == k)) {
        return Err(format!("{} isn't a mailbox right", k.chars().take(64).collect::<String>()));
    }
    let want = |r: &str| rights.get(r) == Some(&json!(true));
    if want("mayRename") != want("mayDelete") {
        return Err("mayRename and mayDelete are given together".into());
    }
    if !RIGHTS.iter().any(|(r, _)| want(r)) {
        return Ok(String::new());
    }
    let mut new = old.to_string();
    for (r, l) in RIGHTS {
        if want(r) && !has(old, l) {
            new.push_str(l);
        } else if !want(r) && has(old, l) {
            new.retain(|c| !l.contains(c));
        }
    }
    crate::imap::acl::normalize(&new).ok_or_else(|| "invalid rights".into())
}

/// Each person's entry: principal id, address, rights.
async fn people(state: &State, m: &Mailbox) -> anyhow::Result<Vec<(String, String, String)>> {
    let mut out = vec![];
    for (ident, rights) in state.db.acl(m.id).await? {
        if crate::imap::acl::is_negative(&ident) || !ident.contains('@') {
            continue;
        }
        if let Some(a) = state.db.account_by_email(&ident).await?.filter(|a| a.id != m.account_id) {
            out.push((format!("P{}", a.id), ident, rights));
        }
    }
    Ok(out)
}

/// `shareWith` as its owner sees it: null when shared with no one.
pub(super) async fn share_with(state: &State, m: &Mailbox) -> anyhow::Result<Value> {
    let people = people(state, m).await?;
    if people.is_empty() {
        return Ok(Value::Null);
    }
    Ok(Value::Object(people.into_iter().map(|(p, _, r)| (p, rights_json(&r))).collect()))
}

async fn address_of(state: &State, owner: i64, pid: &str) -> anyhow::Result<Result<String, SetErr>> {
    let id = pid.strip_prefix('P').and_then(|x| x.parse::<i64>().ok()).filter(|id| *id != owner);
    let account = match id {
        Some(id) => state.db.get_account(id).await?.filter(|a| a.active),
        None => None,
    };
    Ok(account.map(|a| a.email.to_ascii_lowercase()).ok_or_else(|| ("invalidProperties", format!("Can't share with {}", pid.chars().take(64).collect::<String>()))))
}

/// The ACL entries the `shareWith` part of `patch` changes, all of it
/// checked before anything is written. `m`: the mailbox, unless it's new.
pub(super) async fn plan(state: &State, owner: i64, m: Option<&Mailbox>, patch: &Map<String, Value>) -> anyhow::Result<Result<Grants, Value>> {
    let refuse = |(kind, why): SetErr| {
        let mut e = set_error(kind, why);
        if kind == "invalidProperties" {
            e["properties"] = json!(["shareWith"]);
        }
        Ok(Err(e))
    };
    let edit = match parse_share_patch(patch) {
        Ok(None) => return Ok(Ok(vec![])),
        Ok(Some(e)) => e,
        Err(e) => return refuse(e),
    };
    // Sealed to its owner's keys: no one else could read it.
    if crate::za::is_zero_access(state, owner).await {
        return refuse(("forbidden", "Zero-access mail can't be shared".into()));
    }
    let now = match m {
        Some(m) => people(state, m).await?,
        None => vec![],
    };
    let mut out: Grants = vec![];
    let entries = match edit {
        ShareEdit::Replace(all) => {
            let mut entries = vec![];
            for (pid, rights) in all {
                let Value::Object(r) = rights else { return refuse(("invalidProperties", "Rights are an object".into())) };
                entries.push((pid, EntryEdit::Set(r)));
            }
            out.extend(now.iter().filter(|(p, _, _)| !entries.iter().any(|(e, _)| e == p)).map(|(_, a, _)| (a.clone(), String::new())));
            entries
        }
        // RFC 8620 §5.3: the parts before a pointer's last must exist.
        ShareEdit::Entries(_) if now.is_empty() => return refuse(("invalidPatch", "shareWith is null: set the whole of it".into())),
        ShareEdit::Entries(e) => e,
    };
    for (pid, edit) in entries {
        let held = now.iter().find(|(p, _, _)| *p == pid);
        let old = held.map(|(_, _, r)| r.as_str()).unwrap_or_default();
        let rights = match edit {
            EntryEdit::Remove => {
                out.extend(held.map(|(_, a, _)| (a.clone(), String::new())));
                continue;
            }
            EntryEdit::Set(r) => r,
            EntryEdit::Rights(list) => {
                if held.is_none() {
                    return refuse(("invalidPatch", "It isn't shared with them yet".into()));
                }
                let mut r = rights_json(old).as_object().cloned().unwrap_or_default();
                r.extend(list.into_iter().map(|(k, v)| (k, json!(v.unwrap_or(false)))));
                r
            }
        };
        let address = match address_of(state, owner, &pid).await? {
            Ok(a) => a,
            Err(e) => return refuse(e),
        };
        match letters_for(old, &rights) {
            Ok(l) => out.push((address, l)),
            Err(e) => return refuse(("invalidProperties", e)),
        }
    }
    Ok(Ok(out))
}

pub(super) async fn apply(state: &State, owner: i64, mailbox: i64, grants: &Grants) -> anyhow::Result<()> {
    for (ident, rights) in grants {
        state.db.set_acl(mailbox, ident, rights).await?;
        state.event("info", "jmap", &format!("account {owner} set ACL on mailbox {mailbox} for {ident}: {rights}"));
    }
    if !grants.is_empty() {
        state.db.log_jmap_change(owner, "Mailbox", mailbox, "u").await?;
        state.hub.notify(mailbox);
    }
    Ok(())
}
