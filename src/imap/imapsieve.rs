//! IMAPSIEVE (RFC 6785): Sieve scripts run on IMAP events. A mailbox's
//! `/shared/imapsieve/script` annotation (or the server's, for every
//! mailbox) names one of the mailbox owner's scripts (as kept over
//! ManageSieve); it runs after messages are appended or copied into the
//! mailbox (`APPEND`, `COPY`) or have their flags changed there (`FLAG`).
//!
//! The script sees `environment "location" "MS"`, `"phase" "post"` and
//! `imap.cause`, `imap.mailbox`, `imap.changedflags`, `imap.user`. Its
//! `editheader`, `replace`, `enclose` and `convert` change what `fileinto`,
//! `snooze` and `redirect` send on, not the message itself (RFC 6785 §3.1),
//! and `duplicate` isn't offered. Its imap4flags actions change the message's
//! flags in place, but for the server's (src/keywords.rs); `fileinto`
//! copies the message, `snooze` files a copy to come back later, `redirect`
//! sends a copy, and `discard` (or a `fileinto` or `snooze` without keep)
//! removes it from the mailbox. `reject` and `vacation` don't apply to
//! messages already stored, and are ignored.
use crate::db::{Account, FlagUpdate, Mailbox};
use crate::sieve::interp::{self, Action, Env};
use crate::state::State;
use std::collections::HashMap;

/// The most messages one event runs the script on (the rest are left).
const MOST: usize = 1000;

/// `sieve://host[:port]` of the ManageSieve server, for the capability.
pub fn server_url(state: &State) -> Option<String> {
    let addr = state.config.listen.managesieve.first()?;
    let host = state.hostname();
    Some(if addr.port() == 4190 { format!("sieve://{host}") } else { format!("sieve://{host}:{}", addr.port()) })
}

/// The script name for a mailbox: its own annotation, else the server's.
async fn script_name(state: &State, mb: &Mailbox) -> Option<String> {
    let rel = "/imapsieve/script";
    let own = state.db.metadata(mb.id, &[-mb.account_id.max(1)]).await.ok()?;
    if let Some((_, _, v)) = own.into_iter().find(|(_, n, _)| n.eq_ignore_ascii_case(rel)) {
        let name = String::from_utf8_lossy(&v).trim().to_string();
        return (!name.is_empty()).then_some(name);
    }
    let server = state.db.metadata(0, &[0]).await.ok()?;
    server.into_iter().find(|(_, n, _)| n.eq_ignore_ascii_case(rel)).map(|x| String::from_utf8_lossy(&x.2).trim().to_string()).filter(|n| !n.is_empty())
}

/// Run the mailbox's script, if it has one, for these messages (`uids`)
/// after `cause` (`APPEND`, `COPY` or `FLAG`). `user` is who caused it.
/// Errors are logged; the IMAP command they follow has already succeeded.
pub async fn run(state: &State, user: &Account, mb: &Mailbox, uids: &[i64], cause: &str, changed_flags: &[String]) {
    if uids.is_empty() || state.config.listen.managesieve.is_empty() {
        return;
    }
    let Some(name) = script_name(state, mb).await else { return };
    let owner = mb.account_id;
    let Ok(Some(script)) = state.db.sieve_script(owner, &name).await else {
        state.event("warn", "sieve", &format!("imapsieve: account {owner} has no script \"{name}\""));
        return;
    };
    let parsed = match crate::sieve::parse::parse(&script.content) {
        Ok(p) => p,
        Err(e) => {
            state.event("warn", "sieve", &format!("imapsieve: script \"{name}\" of account {owner}: {e}"));
            return;
        }
    };
    if let Err(e) = run_parsed(state, user, mb, uids, cause, changed_flags, &parsed).await {
        tracing::warn!("imapsieve on mailbox {}: {e:#}", mb.id);
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_parsed(state: &State, user: &Account, mb: &Mailbox, uids: &[i64], cause: &str, changed_flags: &[String], script: &crate::sieve::parse::Script) -> anyhow::Result<()> {
    let owner = mb.account_id;
    let boxes = state.db.list_mailboxes(owner).await?;
    let folders: Vec<String> = boxes.iter().flat_map(|m| super::utf7::script_names(&m.name)).collect();
    let special_uses: Vec<(String, String)> = boxes.iter().flat_map(|m| super::utf7::script_names(&m.name).into_iter().flat_map(|n| m.special_use.split_whitespace().map(move |u| (n.clone(), u.to_string())))).collect();
    let ids: Vec<(String, String)> = boxes.iter().map(|m| (format!("m{}", m.id), m.name.clone())).collect();
    let book = if script.uses("extlists") { crate::sieve::lists::address_book(state, owner).await? } else { None };
    let address = if script.uses("enclose") { state.db.get_account(owner).await?.map(|a| a.email).unwrap_or_default() } else { String::new() };
    let message_as_part = state.settings().sieve.foreverypart_message;
    let real = state.db.mailbox_by_id(mb.id).await?.unwrap_or_else(|| mb.clone());
    let lo = *uids.iter().min().unwrap_or(&0);
    let hi = *uids.iter().max().unwrap_or(&0);
    let rows = state.db.messages_by_uids(mb.id, lo, hi).await?;
    let mut set_flags: Vec<FlagUpdate> = vec![];
    let mut remove: Vec<i64> = vec![];
    for row in rows.into_iter().filter(|r| uids.contains(&r.uid)).take(MOST) {
        let raw = match state.blobs.get(&row.blob).await {
            Ok(r) => r,
            Err(_) => continue,
        };
        let mut environment: HashMap<String, String> = HashMap::new();
        environment.insert("location".into(), "MS".into());
        environment.insert("phase".into(), "post".into());
        environment.insert("domain".into(), crate::util::domain_of(&user.email).to_string());
        environment.insert("host".into(), state.hostname());
        environment.insert("imap.cause".into(), cause.into());
        environment.insert("imap.mailbox".into(), crate::imap::utf7::decode(&real.name).unwrap_or_else(|| real.name.clone()));
        environment.insert("imap.user".into(), user.email.clone());
        environment.insert("imap.email".into(), user.email.clone());
        if cause == "FLAG" {
            environment.insert("imap.changedflags".into(), changed_flags.join(" "));
        }
        let before: Vec<String> = crate::imap::flags_without_recent(&row.flags).split_whitespace().map(String::from).collect();
        let raw_owned = raw.to_vec();
        let (f2, s2, sc, ids, book) = (folders.clone(), special_uses.clone(), script.clone(), ids.clone(), book.clone());
        let (initial, address) = (before.clone(), address.clone());
        let (db, annotated, runtime) = (state.db.clone(), boxes.clone(), tokio::runtime::Handle::current());
        let outcome = tokio::task::spawn_blocking(move || {
            let text = crate::sieve::deliver::body_text(&raw_owned);
            let annotation = |folder: Option<&str>, entry: &str| {
                runtime.block_on(crate::sieve::stored::annotation(&db, owner, &annotated, folder, entry)).map_err(|e| format!("annotations can't be read: {e:#}"))
            };
            let convert = |raw: &[u8], part: &crate::mime::Part, want: &super::transcode::Target| crate::sieve::deliver::convert_part(&runtime, raw, part, want);
            let env = Env {
                headers: crate::sieve::deliver::headers(&raw_owned),
                body_text: &text,
                raw: &raw_owned,
                size: raw_owned.len() as u64,
                envelope_from: String::new(),
                envelope_to: String::new(),
                folders: f2,
                special_uses: s2,
                scripts: HashMap::new(),
                spamtest: 0,
                virustest: 0,
                now: jiff::Timestamp::now(),
                environment,
                initial_flags: initial,
                mailbox_ids: ids,
                address_book: book,
                calendar: None,
                annotation: Some(&annotation),
                seen: None,
                owner: address,
                convert: Some(&convert),
                message_as_part,
            };
            interp::run(&sc, &env)
        })
        .await?;
        for e in &outcome.errors {
            state.event("warn", "sieve", &format!("imapsieve: account {owner}: {e}"));
        }
        let mut keep = outcome.keep;
        let mut flags = outcome.flags.clone();
        for (a, edit) in outcome.actions.into_iter().zip(outcome.edited) {
            // A sealed message (`z/`) isn't stored or sent changed.
            let edit = edit.filter(|_| !row.blob.starts_with("z/"));
            let changed = edit.as_ref().map(|e| e.apply(&raw));
            match a {
                Action::Keep { flags: f } => {
                    keep = true;
                    if !f.is_empty() {
                        flags = f;
                    }
                }
                Action::FileInto { folder, flags: f, create, special_use } => {
                    let folder = super::utf7::stored_name(&boxes, &folder);
                    let target = match special_use.as_deref().and_then(|u| boxes.iter().find(|m| m.special_use.split_whitespace().any(|x| x.eq_ignore_ascii_case(u)))) {
                        Some(m) => Some(m.clone()),
                        None => match state.db.mailbox(owner, &folder).await? {
                            Some(m) => Some(m),
                            None if create => state.db.mailbox_by_id(state.db.create_mailbox(owner, &folder, "").await?).await?,
                            None => None,
                        },
                    };
                    let Some(dst) = target.filter(|d| d.id != mb.id) else { continue };
                    if !crate::server::message_room(state, owner, 1).await? {
                        state.event("warn", "sieve", &format!("imapsieve: account {owner}: fileinto {folder}: too many messages"));
                        continue;
                    }
                    let copied = crate::keywords::kept(&before, if f.is_empty() { &before } else { &f }, &raw, edit.as_ref()).join(" ");
                    if let Some(changed) = changed {
                        crate::smtp::store_to(state, owner, &dst, &changed, &crate::server::Filing { flags: &copied, ..Default::default() }).await?;
                        continue;
                    }
                    let (pairs, added) = state.db.copy_messages(mb.id, &[row.uid], dst.id).await?;
                    state.db.add_usage(owner, added).await?;
                    crate::za::reseal_soon(state, owner, crate::za::Scope::Mailbox(dst.id));
                    if !f.is_empty() {
                        let ups: Vec<FlagUpdate> = pairs.iter().map(|p| FlagUpdate { uid: p.1, flags: copied.clone() }).collect();
                        state.db.set_flags(dst.id, &ups).await?;
                    }
                    state.hub.notify(dst.id);
                }
                Action::Snooze(s) => {
                    let details = s.details();
                    let dst = state.db.snoozed_mailbox(owner).await?;
                    if dst.id == mb.id {
                        state.db.set_snooze(row.id, &details).await?;
                        keep = true;
                        continue;
                    }
                    if !crate::server::message_room(state, owner, 1).await? {
                        state.event("warn", "sieve", &format!("imapsieve: account {owner}: snooze: too many messages"));
                        keep = true;
                        continue;
                    }
                    let copied = crate::keywords::kept(&before, &s.flags, &raw, edit.as_ref()).join(" ");
                    // A delayed fileinto (draft-ietf-extra-email-snooze §5.1),
                    // so it takes the changes too.
                    if let Some(changed) = changed {
                        crate::smtp::store_to(state, owner, &dst, &changed, &crate::server::Filing { flags: &copied, snooze: Some(&details), ..Default::default() }).await?;
                        continue;
                    }
                    let (pairs, added) = state.db.copy_messages(mb.id, &[row.uid], dst.id).await?;
                    state.db.add_usage(owner, added).await?;
                    for (_, uid) in pairs {
                        state.db.set_flags(dst.id, &[FlagUpdate { uid, flags: copied.clone() }]).await?;
                        for copy in state.db.messages_by_uids(dst.id, uid, uid).await? {
                            state.db.set_snooze(copy.id, &details).await?;
                        }
                    }
                    crate::za::reseal_soon(state, owner, crate::za::Scope::Mailbox(dst.id));
                    state.hub.notify(dst.id);
                }
                Action::Redirect(r) => {
                    crate::queue::enqueue_ext(state, &user.email, std::slice::from_ref(&r.addr), changed.as_deref().unwrap_or(&raw), "", &r.dsn(), false).await?;
                }
                Action::Notify(n) => {
                    if let Err(e) = crate::sieve::notify::send(state, owner, &user.email, &crate::sieve::deliver::headers(changed.as_deref().unwrap_or(&raw)), &n).await {
                        state.event("warn", "sieve", &format!("imapsieve: account {owner}: notify: {e:#}"));
                    }
                }
                Action::Discard => keep = false,
                Action::Reject { .. } | Action::Vacation(_) => {
                    state.event("info", "sieve", &format!("imapsieve: reject and vacation don't apply to stored mail (account {owner})"));
                }
            }
        }
        if !keep {
            remove.push(row.uid);
            continue;
        }
        let flags = crate::keywords::kept(&before, &flags, &raw, None);
        let norm = |v: &[String]| crate::imap::seq::norm_flags(&v.join(" "));
        if norm(&flags) != norm(&before) {
            set_flags.push(FlagUpdate { uid: row.uid, flags: flags.join(" ") });
        }
    }
    if !set_flags.is_empty() {
        state.db.set_flags(mb.id, &set_flags).await?;
    }
    if !remove.is_empty() {
        let (_, blobs, freed) = state.db.expunge(mb.id, &remove).await?;
        state.db.add_usage(owner, -freed).await?;
        state.blobs.delete_all(&blobs).await;
    }
    if !set_flags.is_empty() || !remove.is_empty() {
        state.hub.notify(mb.id);
    }
    Ok(())
}
