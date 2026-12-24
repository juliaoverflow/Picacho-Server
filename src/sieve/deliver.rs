//! Local delivery through Sieve: decide where a message goes (plan), then
//! do it (execute): store, redirect, reject, discard and vacation replies.
use super::edit::Edit;
use super::interp::{self, Action, Env, Notice, Redirect, Vacation};
use crate::imap::utf7::{script_names, stored_name};
use crate::keywords::{self, Arrival};
use crate::server::Filing;
use crate::state::State;
use std::borrow::Cow;
use std::collections::HashMap;
use std::time::Duration;

/// How long `convert` waits for its turn.
const CONVERT_WAIT: Duration = Duration::from_secs(5);

#[derive(Debug, Default)]
pub struct Plan {
    /// Where to store the message.
    pub stores: Vec<Store>,
    pub snoozes: Vec<(super::snooze::Snooze, Option<Edit>)>,
    pub redirects: Vec<(Redirect, Option<Edit>)>,
    pub notices: Vec<(Notice, Option<Edit>)>,
    pub reject: Option<String>,
    pub vacation: Option<(Vacation, Option<Edit>)>,
    /// Noted once all of it is done, so a delivery tried again isn't taken
    /// for a duplicate.
    pub seen: Vec<super::stored::Seen>,
    /// Account address the message arrived for (vacation From).
    pub rcpt: String,
    pub junk: bool,
}

#[derive(Debug, Default)]
pub struct Store {
    pub folder: String,
    pub flags: Vec<String>,
    /// RFC 8579 `:specialuse`: the folder with this attribute, if any,
    /// instead of `folder`.
    pub special_use: Option<String>,
    /// RFC 5490 `:create`.
    pub create: bool,
    pub edit: Option<Edit>,
}

impl Store {
    fn kept(junk: bool, flags: Vec<String>) -> Self {
        Store { folder: default_folder(junk), flags, ..Default::default() }
    }
}

/// `raw` as a script changed it, if it did.
fn edited<'a>(raw: &'a [u8], edit: &'a Option<Edit>) -> Cow<'a, [u8]> {
    edit.as_ref().map_or(Cow::Borrowed(raw), |e| e.apply(raw))
}

/// One version of a message as it's stored.
struct Version {
    edit: Option<Edit>,
    bytes: Vec<u8>,
    encrypted: bool,
}

/// What's stored of one message, by how it was changed: encrypted once for
/// all the folders it goes to.
struct Stored<'a> {
    raw: &'a [u8],
    made: Vec<Version>,
}

impl Stored<'_> {
    async fn get(&mut self, state: &State, account_id: i64, edit: &Option<Edit>) -> anyhow::Result<&Version> {
        let at = match self.made.iter().position(|v| v.edit == *edit) {
            Some(i) => i,
            None => {
                let message = edited(self.raw, edit);
                let bytes = crate::encryption::for_storage(state, account_id, &message).await?.into_owned();
                let encrypted = bytes != *message;
                self.made.push(Version { edit: edit.clone(), bytes, encrypted });
                self.made.len() - 1
            }
        };
        Ok(&self.made[at])
    }
}

/// The special uses IMAP CREATE accepts (RFC 6154): the only ones a folder
/// made by `:specialuse ... :create` is given.
pub(super) const SPECIAL_USES: [&str; 8] = ["\\All", "\\Archive", "\\Drafts", "\\Flagged", "\\Junk", "\\Memos", "\\Sent", "\\Trash"];

/// RFC 8579 §4: the owner's folder with `special_use`, else `folder`, by
/// its stored name. With `create`, a missing `folder` is made with that
/// special use.
async fn special_use_folder(state: &State, account_id: i64, folder: &str, special_use: Option<&str>, create: bool) -> anyhow::Result<String> {
    let boxes = state.db.list_mailboxes(account_id).await?;
    let stored = stored_name(&boxes, folder);
    let folder = stored.as_str();
    let Some(special_use) = special_use else { return Ok(stored) };
    if let Some(m) = boxes.iter().find(|m| m.special_use.split_whitespace().any(|u| u.eq_ignore_ascii_case(special_use))) {
        return Ok(m.name.clone());
    }
    if create && !folder.eq_ignore_ascii_case("INBOX") && !boxes.iter().any(|m| m.name == folder) {
        if let Some(u) = SPECIAL_USES.iter().find(|u| u.eq_ignore_ascii_case(special_use)) {
            state.db.create_mailbox(account_id, folder, u).await?;
        }
    }
    Ok(folder.to_string())
}

/// `convert` on the thread a script runs on.
pub(crate) fn convert_part(runtime: &tokio::runtime::Handle, raw: &[u8], part: &crate::mime::Part, want: &crate::imap::transcode::Target) -> Option<crate::imap::transcode::Converted> {
    crate::imap::convert::run_here(runtime, CONVERT_WAIT, || crate::imap::transcode::convert_part(raw, part, want).ok()).flatten()
}

fn default_folder(junk: bool) -> String {
    if junk { "Junk" } else { "INBOX" }.to_string()
}

/// Header fields a script takes, of a message with its parts.
pub(crate) const MAX_FIELDS: usize = 100_000;

/// Header fields, unfolded and RFC 2047-decoded, lower-case names. Stops
/// past `MAX_FIELDS`.
pub(crate) fn headers(raw: &[u8]) -> Vec<(String, String)> {
    let head = &raw[..super::edit::end_of(raw)];
    let mut out: Vec<(String, String)> = vec![];
    // Whether the last line was one without a colon, which isn't a field's.
    let mut stray = false;
    for line in head.split(|b| *b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.first().is_some_and(|c| *c == b' ' || *c == b'\t') {
            if stray {
                continue;
            }
            if let Some(last) = out.last_mut() {
                last.1.push(' ');
                last.1.push_str(String::from_utf8_lossy(line).trim());
                continue;
            }
        }
        let colon = line.iter().position(|c| *c == b':');
        stray = colon.is_none();
        if out.len() > MAX_FIELDS {
            break;
        }
        if let Some(p) = colon {
            out.push((String::from_utf8_lossy(&line[..p]).trim().to_ascii_lowercase(), String::from_utf8_lossy(&line[p + 1..]).trim().to_string()));
        }
    }
    for (_, v) in out.iter_mut() {
        if v.contains("=?") {
            *v = crate::mime::decode_rfc2047(v.as_bytes());
        }
    }
    out
}

pub(crate) fn body_text(raw: &[u8]) -> String {
    let Some(msg) = mail_parser::MessageParser::default().parse(raw) else { return String::new() };
    let mut t: String = msg.text_bodies().collect::<Vec<_>>().join("\n");
    if t.is_empty() {
        t = msg.html_bodies().map(|h| crate::filter::bayes::strip_html(&h)).collect::<Vec<_>>().join("\n");
    }
    t.chars().take(1024 * 1024).collect()
}

/// RFC 5235 spamtest value from our own X-Spam-Status header.
fn spamtest(state: &State, hdrs: &[(String, String)]) -> u8 {
    let Some((_, v)) = hdrs.iter().find(|(n, _)| n == "x-spam-status") else { return 0 };
    let score: f64 = v.split("score=").nth(1).and_then(|s| s.split(|c: char| c == ',' || c.is_whitespace()).next()).and_then(|s| s.parse().ok()).unwrap_or(0.0);
    let reject = state.settings().filter.reject_score.max(1.0);
    (1.0 + (score.max(0.0) / reject * 9.0).round().min(9.0)) as u8
}

/// `author`: the From address, where it's vouched for (`dav::imip::Mail`).
pub async fn plan(state: &State, account_id: i64, sender: &str, rcpt: &str, raw: &[u8], junk: bool, author: Option<&str>) -> Plan {
    let mut plan = Plan { rcpt: rcpt.to_string(), junk, ..Default::default() };
    let active = state.db.sieve_active(account_id).await.ok().flatten();
    let vac = state.db.vacation(account_id).await.unwrap_or_default();
    let Some(active) = active else {
        plan.stores.push(Store::kept(junk, vec![]));
        if vac.active_at(crate::util::now()) {
            plan.vacation = Some((jmap_vacation(&vac), None));
        }
        return plan;
    };
    let script = match super::parse::parse(&active.content) {
        Ok(s) => s,
        Err(e) => {
            state.event("warn", "sieve", &format!("account {account_id}: script \"{}\" has an error ({e}); keeping message", active.name));
            plan.stores.push(Store::kept(junk, vec![]));
            return plan;
        }
    };
    // Other scripts are available to `include`.
    let mut scripts = HashMap::new();
    if script.uses("include") {
        for s in state.db.sieve_scripts(account_id).await.unwrap_or_default() {
            if let Ok(p) = super::parse::parse(&s.content) {
                scripts.insert(s.name, p);
            }
        }
    }
    let mailboxes = state.db.list_mailboxes(account_id).await.unwrap_or_default();
    let special_uses: Vec<(String, String)> =
        mailboxes.iter().flat_map(|m| script_names(&m.name).into_iter().flat_map(|n| m.special_use.split_whitespace().map(move |u| (n.clone(), u.to_string())))).collect();
    let folders: Vec<String> = mailboxes.iter().flat_map(|m| script_names(&m.name)).collect();
    let mailbox_ids: Vec<(String, String)> = mailboxes.iter().map(|m| (format!("m{}", m.id), m.name.clone())).collect();
    let address_book = if script.uses("extlists") {
        super::lists::address_book(state, account_id).await.unwrap_or_else(|e| {
            tracing::warn!("sieve: address book of account {account_id}: {e:#}");
            None
        })
    } else {
        None
    };
    let message_as_part = state.settings().sieve.foreverypart_message;
    let owner = if script.uses("enclose") { state.db.get_account(account_id).await.ok().flatten().map(|a| a.email).unwrap_or_default() } else { String::new() };
    let raw_owned = raw.to_vec();
    let hdrs = headers(raw);
    let spam = spamtest(state, &hdrs);
    let virus = if hdrs.iter().any(|(n, _)| n == "x-spam-status") { 1 } else { 0 };
    let envelope_from = sender.to_string();
    let envelope_to = rcpt.to_string();
    let (envelope_to_calendar, address_book_calendar) = (envelope_to.clone(), address_book.clone());
    let (st, author, runtime) = (state.clone(), author.map(String::from), tokio::runtime::Handle::current());
    let outcome = tokio::task::spawn_blocking(move || {
        let text = body_text(&raw_owned);
        // `:outcome` is for the rest of the script, so it's done here.
        let calendar = |how: &interp::ProcessCalendar| {
            let mail = crate::dav::imip::Mail { raw: &raw_owned, rcpt: &envelope_to_calendar, junk, author: author.as_deref() };
            let organizers = if how.known_organizers { address_book_calendar.as_deref() } else { None };
            match runtime.block_on(crate::dav::imip::process(&st, account_id, &mail, how, organizers)) {
                Ok((outcome, reason)) => {
                    if !reason.is_empty() {
                        tracing::debug!("processcalendar for account {account_id}: {outcome}: {reason}");
                    }
                    (outcome.to_string(), reason)
                }
                Err(e) => {
                    tracing::warn!("processcalendar for account {account_id}: {e:#}");
                    ("error".to_string(), "server error".to_string())
                }
            }
        };
        let annotation = |folder: Option<&str>, entry: &str| {
            runtime.block_on(super::stored::annotation(&st.db, account_id, &mailboxes, folder, entry)).map_err(|e| format!("annotations can't be read: {e:#}"))
        };
        let seen = |key: &str| runtime.block_on(st.db.sieve_seen(account_id, key)).map_err(|e| format!("duplicates can't be looked up: {e:#}"));
        let convert = |raw: &[u8], part: &crate::mime::Part, want: &crate::imap::transcode::Target| convert_part(&runtime, raw, part, want);
        let env = Env {
            headers: hdrs,
            body_text: &text,
            raw: &raw_owned,
            size: raw_owned.len() as u64,
            envelope_from,
            envelope_to,
            folders,
            special_uses,
            scripts,
            spamtest: spam,
            virustest: virus,
            now: jiff::Timestamp::now(),
            environment: [("location".to_string(), "MDA".to_string()), ("phase".to_string(), "during".to_string())].into_iter().collect(),
            initial_flags: vec![],
            mailbox_ids,
            address_book,
            calendar: Some(&calendar),
            annotation: Some(&annotation),
            seen: Some(&seen),
            owner,
            convert: Some(&convert),
            message_as_part,
        };
        interp::run(&script, &env)
    })
    .await;
    let Ok(outcome) = outcome else {
        plan.stores.push(Store::kept(junk, vec![]));
        return plan;
    };
    for e in &outcome.errors {
        state.event("warn", "sieve", &format!("account {account_id}: {e}; keeping message"));
    }
    plan.seen = outcome.seen;
    for (a, edit) in outcome.actions.into_iter().zip(outcome.edited) {
        crate::metrics::SIEVE_ACTIONS.inc();
        match a {
            Action::FileInto { folder, flags, create, special_use } => plan.stores.push(Store { folder, flags, special_use, create, edit }),
            Action::Keep { flags } => plan.stores.push(Store { edit, ..Store::kept(junk, flags) }),
            Action::Redirect(r) => plan.redirects.push((r, edit)),
            Action::Notify(n) => plan.notices.push((n, edit)),
            Action::Reject { reason } => plan.reject = Some(reason),
            Action::Discard => {}
            Action::Vacation(v) => plan.vacation = Some((v, edit)),
            // Junk with no folder named stays in Junk: it would come back
            // to INBOX.
            Action::Snooze(s) if junk && s.target.is_none() => plan.stores.push(Store { edit, ..Store::kept(junk, s.flags) }),
            Action::Snooze(s) => plan.snoozes.push((s, edit)),
        }
    }
    if outcome.keep {
        plan.stores.push(Store { edit: outcome.kept, ..Store::kept(junk, outcome.flags) });
    }
    // A JMAP/console vacation reply applies when the script has none.
    if plan.vacation.is_none() && vac.active_at(crate::util::now()) && plan.reject.is_none() {
        plan.vacation = Some((jmap_vacation(&vac), None));
    }
    plan
}

fn jmap_vacation(v: &super::VacationSettings) -> Vacation {
    Vacation {
        seconds: v.days.max(1) * 86400,
        subject: v.subject.clone(),
        from: None,
        addresses: vec![],
        mime: false,
        handle: "jmap".into(),
        fcc: None,
        reason: v.text_body.clone().unwrap_or_else(|| v.html_body.as_deref().map(crate::filter::bayes::strip_html).unwrap_or_default()),
    }
}

pub async fn execute(state: &State, account_id: i64, sender: &str, raw: &[u8], plan: Plan, arrival: &Arrival) -> anyhow::Result<()> {
    let mut seen = std::collections::BTreeSet::new();
    let junk = state.db.mailbox_by_special(account_id, "\\Junk").await?.map_or("Junk".into(), |m| m.name);
    // Filters have seen the message; what's kept is encrypted to the owner's
    // key when they have one (forwards and replies below use the original).
    let mut stored = Stored { raw, made: vec![] };
    for store in &plan.stores {
        let folder = special_use_folder(state, account_id, &store.folder, store.special_use.as_deref(), store.create).await?;
        // RFC 6558 §2.1: each version of its body is a message of its own.
        if !seen.insert((folder.to_ascii_lowercase(), store.edit.as_ref().map_or(0, |e| e.version))) {
            continue;
        }
        let v = stored.get(state, account_id, &store.edit).await?;
        let in_junk = plan.junk || folder.eq_ignore_ascii_case(&junk) || folder.eq_ignore_ascii_case("Junk");
        let marks = keywords::delivered(state, arrival, raw, store.edit.as_ref(), v.encrypted, in_junk).await;
        crate::smtp::store_in(state, account_id, &folder, &v.bytes, &store.flags.join(" "), &marks).await?;
    }
    for (s, edit) in &plan.snoozes {
        let details = s.details();
        let mb = state.db.snoozed_mailbox(account_id).await?;
        let v = stored.get(state, account_id, edit).await?;
        let marks = keywords::delivered(state, arrival, raw, edit.as_ref(), v.encrypted, plan.junk).await;
        crate::smtp::store_to(state, account_id, &mb, &v.bytes, &Filing { flags: &s.flags.join(" "), snooze: Some(&details), marks: Some(&marks), ..Default::default() }).await?;
    }
    // One filed as junk isn't believed.
    let believed = plan.stores.iter().find(|s| s.folder != default_folder(true)).map(|s| &s.edit).or(plan.snoozes.first().map(|(_, e)| e));
    if let Some(edit) = believed {
        crate::submission_reports::received(state, account_id, raw, &stored.get(state, account_id, edit).await?.bytes).await;
    }
    // RFC 9228: a message that already came through here for this address
    // is in a forwarding loop; it's kept but not sent on again.
    let looping = !plan.rcpt.is_empty() && crate::smtp::delivered_to_count(raw, &plan.rcpt) > 1;
    if looping && !plan.redirects.is_empty() {
        state.event("warn", "sieve", &format!("account {account_id}: not forwarding a message that already came through for {} (loop)", plan.rcpt));
    }
    for (r, edit) in plan.redirects.iter().filter(|_| !looping) {
        let env_from = if sender.is_empty() { String::new() } else { crate::smtp::delivery::srs_forward(state, sender).await };
        crate::queue::enqueue_ext(state, &env_from, std::slice::from_ref(&r.addr), &edited(raw, edit), "", &r.dsn(), false).await?;
    }
    if !looping && !plan.notices.is_empty() {
        for (n, edit) in &plan.notices {
            let hdrs = headers(&edited(raw, edit));
            if let Err(e) = super::notify::send(state, account_id, sender, &hdrs, n).await {
                state.event("warn", "sieve", &format!("account {account_id}: notify: {e:#}"));
            }
        }
    }
    if let Some(reason) = &plan.reject {
        if !sender.is_empty() {
            // One line, as a server's answer would be.
            let reason = reason.split_whitespace().collect::<Vec<_>>().join(" ");
            let notes = vec![crate::queue::Notice { rcpt: plan.rcpt.clone(), action: "failed", status: "5.7.1".into(), diag: format!("550 5.7.1 {reason}") }];
            let dsn = Default::default();
            let mail = crate::queue::build_dsn(state, sender, raw, &dsn, &notes);
            let _ = crate::queue::send_bounce(state, sender, &dsn, &mail).await;
        }
    }
    if let Some((v, edit)) = &plan.vacation {
        if let Err(e) = vacation_reply(state, account_id, sender, &plan.rcpt, &edited(raw, edit), v).await {
            tracing::debug!("vacation reply: {e:#}");
        }
    }
    if let Err(e) = state.db.sieve_note_seen(account_id, &plan.seen).await {
        tracing::warn!("sieve: duplicates of account {account_id}: {e:#}");
    }
    Ok(())
}

/// RFC 5230 4.5-4.6: when not to answer.
fn should_reply(hdrs: &[(String, String)], sender: &str, own: &[String]) -> bool {
    if sender.is_empty() {
        return false;
    }
    let local = sender.split('@').next().unwrap_or("").to_ascii_lowercase();
    if ["mailer-daemon", "listserv", "majordomo", "postmaster", "noreply", "no-reply"].contains(&local.as_str())
        || local.starts_with("owner-")
        || local.ends_with("-request")
        || local.ends_with("-bounces")
    {
        return false;
    }
    if own.iter().any(|o| o.eq_ignore_ascii_case(sender)) {
        return false;
    }
    for (n, v) in hdrs {
        let lv = v.to_ascii_lowercase();
        match n.as_str() {
            "auto-submitted" if lv.trim() != "no" => return false,
            "precedence" if ["bulk", "list", "junk"].contains(&lv.trim()) => return false,
            "list-id" | "list-unsubscribe" | "list-post" | "x-auto-response-suppress" => return false,
            "x-spam-flag" if lv.trim() == "yes" => return false,
            _ => {}
        }
    }
    // Only when we're a visible recipient.
    hdrs.iter()
        .filter(|(n, _)| matches!(n.as_str(), "to" | "cc" | "bcc" | "resent-to" | "resent-cc"))
        .flat_map(|(_, v)| interp::addresses(v))
        .any(|a| own.iter().any(|o| o.eq_ignore_ascii_case(&a)))
}

async fn vacation_reply(state: &State, account_id: i64, sender: &str, rcpt: &str, raw: &[u8], v: &Vacation) -> anyhow::Result<()> {
    let Some(acc) = state.db.get_account(account_id).await? else { return Ok(()) };
    let hdrs = headers(raw);
    let mut own = vec![acc.email.clone()];
    if !rcpt.is_empty() {
        own.push(rcpt.to_string());
    }
    own.extend(v.addresses.iter().cloned());
    for a in state.db.list_aliases().await.unwrap_or_default() {
        if a.destination.split([',', ' ']).any(|d| d.trim().eq_ignore_ascii_case(&acc.email)) {
            own.push(a.source.clone());
        }
    }
    if !should_reply(&hdrs, sender, &own) {
        return Ok(());
    }
    if !state.db.vacation_should_send(account_id, &v.handle, sender, v.seconds.max(1)).await? {
        return Ok(());
    }
    let orig_subject = hdrs.iter().find(|(n, _)| n == "subject").map(|(_, v)| v.clone()).unwrap_or_default();
    let subject = v.subject.clone().unwrap_or_else(|| format!("Auto: {orig_subject}"));
    let msgid = hdrs.iter().find(|(n, _)| n == "message-id").map(|(_, v)| v.clone());
    let refs = hdrs.iter().find(|(n, _)| n == "references").map(|(_, v)| v.clone());
    let from = v.from.clone().unwrap_or_else(|| {
        if acc.display_name.is_empty() {
            format!("<{}>", acc.email)
        } else {
            format!("\"{}\" <{}>", acc.display_name.replace('"', ""), acc.email)
        }
    });
    let host = state.hostname();
    let mut m = format!(
        "From: {from}\r\nTo: <{sender}>\r\nSubject: {}\r\nDate: {}\r\nMessage-ID: <{}@{host}>\r\nAuto-Submitted: auto-replied (vacation)\r\nPrecedence: bulk\r\nMIME-Version: 1.0\r\n",
        encode_header(&subject),
        crate::time::rfc2822_now(),
        uuid::Uuid::new_v4().simple()
    );
    if let Some(id) = &msgid {
        m.push_str(&format!("In-Reply-To: {id}\r\nReferences: {}{id}\r\n", refs.map(|r| format!("{r} ")).unwrap_or_default()));
    }
    if v.mime {
        // The reason is a MIME entity (headers + body).
        m.push_str(&v.reason.replace("\r\n", "\n").replace('\n', "\r\n"));
    } else {
        m.push_str("Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n");
        m.push_str(&v.reason.replace("\r\n", "\n").replace('\n', "\r\n"));
    }
    if !m.ends_with("\r\n") {
        m.push_str("\r\n");
    }
    let signed = crate::smtp::delivery::dkim_sign(state, crate::util::domain_of(&acc.email), m.into_bytes()).await;
    crate::queue::send_report(state, sender, &signed).await?;
    state.event("info", "sieve", &format!("vacation reply from {} to {sender}", acc.email));
    // RFC 8580: a copy of the reply sent; failing to file it doesn't undo
    // the reply.
    if let Some(fcc) = &v.fcc {
        let filed = async {
            let folder = special_use_folder(state, account_id, &fcc.folder, fcc.special_use.as_deref(), fcc.create).await?;
            crate::smtp::store_in(state, account_id, &folder, &signed, &fcc.flags.join(" "), &keywords::Marks::autosent()).await
        };
        if let Err(e) = filed.await {
            state.event("warn", "sieve", &format!("account {account_id}: vacation :fcc \"{}\": {e:#}", fcc.folder));
        }
    }
    Ok(())
}

pub(super) fn encode_header(s: &str) -> String {
    use base64::Engine;
    if s.is_ascii() {
        s.to_string()
    } else {
        format!("=?utf-8?B?{}?=", base64::engine::general_purpose::STANDARD.encode(s))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reply_rules() {
        let own = vec!["bob@example.org".to_string()];
        let h = |extra: (&str, &str)| vec![("to".to_string(), "Bob <bob@example.org>".to_string()), (extra.0.to_string(), extra.1.to_string())];
        assert!(should_reply(&h(("subject", "hi")), "alice@example.com", &own));
        assert!(!should_reply(&h(("precedence", "bulk")), "alice@example.com", &own));
        assert!(!should_reply(&h(("list-id", "<x>")), "alice@example.com", &own));
        assert!(!should_reply(&h(("subject", "hi")), "owner-list@example.com", &own));
        assert!(!should_reply(&h(("subject", "hi")), "", &own));
        assert!(!should_reply(&[("to".into(), "other@example.org".into())], "alice@example.com", &own));
    }
    #[test]
    fn header_parse() {
        let h = headers(b"Subject: =?utf-8?B?SMOpbGxv?=\r\nTo: a@b.c,\r\n d@e.f\r\n\r\nbody");
        assert_eq!(h[0], ("subject".into(), "Héllo".into()));
        assert_eq!(h[1].1, "a@b.c, d@e.f");
    }
    #[test]
    fn header_lines_that_arent_fields() {
        assert!(headers(b"\r\nTo: body\r\n\r\n").is_empty());
        let h = headers(b" A: 1\r\nstray\r\n more\r\nB: 2\r\n 3\r\n\r\n");
        assert_eq!(h, [("a".to_string(), "1".to_string()), ("b".into(), "2 3".into())]);
    }
}
