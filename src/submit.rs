//! Mail an account sends: now, or held at the server and sent later (SMTP
//! FUTURERELEASE, RFC 4865; JMAP HOLDUNTIL/HOLDFOR, RFC 8621 7.5).
//!
//! Every message sent through JMAP, and every message held by either
//! protocol, is recorded as a submission (JMAP `EmailSubmission`): held ones
//! are `pending` and can be canceled until they're released; sent ones are
//! `final`, with each recipient's delivery status, which the queue updates
//! as remote deliveries succeed or fail.
use crate::db::{Account, Submission};
use crate::outbound::Dsn;
use crate::smtp::delivery::{RcptError, Target};
use crate::state::State;
use crate::util::now;
use serde_json::{json, Map, Value};
use std::time::Duration;

/// What to send.
pub struct Outgoing {
    pub identity: String,
    pub email_id: i64,
    pub thread_id: i64,
    /// Envelope sender.
    pub sender: String,
    pub rcpts: Vec<String>,
    /// The message as sent (Bcc removed), not yet DKIM-signed.
    pub message: Vec<u8>,
    pub dsn: Dsn,
    pub requiretls: bool,
    /// Hold until then (unix seconds); `None` sends now.
    pub hold_until: Option<i64>,
}

/// How far ahead a message may be held, in seconds (0: never).
pub fn max_hold_secs(state: &State) -> i64 {
    state.settings().limits.max_hold_days as i64 * 86_400
}

/// When a FUTURERELEASE / HOLDUNTIL parameter asks to send.
/// `HOLDFOR=<seconds>` or `HOLDUNTIL=<RFC 3339 date-time>`.
pub fn hold_time(state: &State, key: &str, value: &str) -> Result<i64, String> {
    let at = match key.to_ascii_uppercase().as_str() {
        "HOLDFOR" => {
            let s: i64 = value.trim().parse().map_err(|_| "HOLDFOR needs a number of seconds".to_string())?;
            if s < 0 {
                return Err("HOLDFOR can't be negative".into());
            }
            now() + s
        }
        "HOLDUNTIL" => crate::time::parse_rfc3339(value.trim()).ok_or_else(|| "HOLDUNTIL needs an RFC 3339 date-time".to_string())?
            .timestamp(),
        _ => return Err(format!("unknown hold parameter {key}")),
    };
    if at - now() > max_hold_secs(state) {
        return Err("That's further ahead than this server holds messages".into());
    }
    Ok(at)
}

/// `addr` without its +tag (`user+tag@domain` → `user@domain`); `None` when
/// it has no tag. The tag starts at the first `+`, as at delivery.
pub fn untagged(addr: &str) -> Option<String> {
    let (local, domain) = addr.rsplit_once('@')?;
    let (base, _) = local.split_once('+')?;
    (!base.is_empty()).then(|| format!("{base}@{domain}"))
}

/// Whether `addr` is `identity` or a +tag of it.
pub fn matches_identity(addr: &str, identity: &str) -> bool {
    addr.eq_ignore_ascii_case(identity) || untagged(addr).is_some_and(|b| b.eq_ignore_ascii_case(identity))
}

/// How many alias hops a sender check follows (delivery stops at the same
/// depth).
const MAX_ALIAS_DEPTH: usize = 6;
/// At most this many alias lookups per check, however wide aliases fan out.
const MAX_ALIAS_LOOKUPS: usize = 64;

/// The addresses in an alias destination list, read as delivery reads it.
fn destinations(list: &str) -> impl Iterator<Item = String> + '_ {
    list.split([',', ' ', '\n']).filter_map(crate::util::normalize_address)
}

/// Whether an alias destination list delivers to the mailbox `email`,
/// following further aliases as delivery does: each address is looked up
/// as an alias as given, then untagged, and the first active one found is
/// followed; an address that isn't an alias reaches `email` when it is
/// `email` or a +tag of it. Loops, more than [`MAX_ALIAS_DEPTH`] hops, more
/// than [`MAX_ALIAS_LOOKUPS`] lookups or a failed lookup answer no.
/// `lookup` finds the alias with a source address (the database, or a
/// listing already loaded).
pub async fn delivers_to<F, Fut>(destination: &str, email: &str, mut lookup: F) -> bool
where
    F: FnMut(String) -> Fut,
    Fut: std::future::Future<Output = anyhow::Result<Option<crate::db::Alias>>>,
{
    let mut seen = std::collections::HashSet::new();
    let mut level: Vec<String> = destinations(destination).collect();
    let mut lookups = 0;
    for _ in 0..MAX_ALIAS_DEPTH {
        let mut next = vec![];
        for d in level {
            // The mailbox itself (an alias can't take an account's address).
            if d.eq_ignore_ascii_case(email) {
                return true;
            }
            if !seen.insert(d.clone()) {
                continue;
            }
            let mut alias = None;
            for cand in std::iter::once(d.clone()).chain(untagged(&d)) {
                if lookups == MAX_ALIAS_LOOKUPS {
                    return false;
                }
                lookups += 1;
                match lookup(cand).await {
                    Ok(Some(a)) if a.active => {
                        alias = Some(a);
                        break;
                    }
                    Ok(_) => {}
                    Err(_) => return false,
                }
            }
            match alias {
                Some(a) => next.extend(destinations(&a.destination)),
                None if matches_identity(&d, email) => return true,
                None => {}
            }
        }
        if next.is_empty() {
            break;
        }
        level = next;
    }
    false
}

/// How an account may name an address as a message's author.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Authority {
    /// Its own address, an active alias that delivers to it (directly or
    /// through other aliases), or a +tag of either.
    Own,
    /// A mailbox it was granted Send As for, or a +tag of it: as good as
    /// its own, in From and in the envelope.
    SendAs,
    /// A mailbox it was granted Send on Behalf for, or a +tag of it: in
    /// From only, with Sender and the envelope naming the account.
    OnBehalf,
}

/// What an account may do with `addr` as author (see [`Authority`]);
/// `None` when it may not name it at all, or the database can't say. As at
/// delivery, the address as given is looked up before its untagged form,
/// and the first active alias found decides whose it is: a grant on
/// `user@domain` covers `user+tag@domain` only while no alias of its own
/// has that address.
pub async fn authority(state: &State, acc: &Account, addr: &str) -> Option<Authority> {
    if addr.is_empty() || matches_identity(addr, &acc.email) {
        return Some(Authority::Own);
    }
    let base = untagged(addr);
    let mut exact_alias = false;
    for cand in std::iter::once(addr).chain(base.as_deref()) {
        match state.db.alias_by_source(cand).await {
            Ok(Some(a)) if a.active => {
                let db = &state.db;
                if delivers_to(&a.destination, &acc.email, |s| async move { db.alias_by_source(&s).await }).await {
                    return Some(Authority::Own);
                }
                exact_alias = cand.eq_ignore_ascii_case(addr);
                break;
            }
            Ok(_) => {}
            Err(_) => return None,
        }
    }
    let base = if exact_alias { None } else { base };
    match state.db.delegation_for(acc.id, addr, base.as_deref()).await {
        Ok(Some(g)) => Some(match g.kind {
            crate::delegation::Kind::SendAs => Authority::SendAs,
            crate::delegation::Kind::SendOnBehalf => Authority::OnBehalf,
        }),
        Ok(None) => None,
        Err(e) => {
            tracing::warn!("send delegation lookup for {}: {e:#}", acc.email);
            None
        }
    }
}

/// Whether an account may send as `addr`, in the envelope and in From: its
/// own address, an active alias that delivers to it, a mailbox it was
/// granted Send As for, or a +tag of any of these (see [`authority`]).
pub async fn owns_address(state: &State, acc: &Account, addr: &str) -> bool {
    matches!(authority(state, acc, addr).await, Some(Authority::Own | Authority::SendAs))
}

/// The most From and Sender addresses one message may name (each is
/// looked up).
const MAX_AUTHORS: usize = 50;

/// Who a message says wrote and sent it: the addresses of its From and
/// Sender fields (every such field, should there be more than one), or of
/// its newest Resent-From and Resent-Sender when it was resent
/// (RFC 5322 §3.6.6: whoever resent it is then the author to check, and
/// the original From and Sender are kept in `original`).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Authors {
    pub from: Vec<String>,
    pub sender: Vec<String>,
    /// A From (or Resent-From) field that names no address at all.
    pub empty_from: bool,
    /// Resent: the original From and Sender addresses.
    pub original: Vec<String>,
    /// Resent: the original message's Message-ID (brackets removed).
    pub message_id: Option<String>,
    pub resent: bool,
}

/// The longest Message-ID looked up (RFC 5322's line limit).
const MAX_MSGID: usize = 998;

/// Read [`Authors`] from a message's header (the body isn't looked at).
pub fn authors(message: &[u8]) -> Authors {
    let header = &message[..header_end(message)];
    let root = crate::mime::parse(header);
    // The field's addresses, and whether it has none.
    let addrs = |f: &crate::mime::HeaderField| -> (Vec<String>, bool) {
        let v = crate::mime::unfold(&header[f.value_start..f.end]);
        let list: Vec<String> = crate::mime::email_addrs(Some(v)).into_iter().map(|a| a.email).collect();
        let empty = list.is_empty();
        (list, empty)
    };
    let mut out = Authors::default();
    let mut resent_from: Option<(Vec<String>, bool)> = None;
    let mut resent_sender: Option<Vec<String>> = None;
    let mut message_id = None;
    for f in &root.fields {
        let name = f.name.to_ascii_lowercase();
        match name.as_str() {
            "message-id" if message_id.is_none() => {
                message_id = crate::mime::msg_ids(&crate::mime::unfold(&header[f.value_start..f.end])).into_iter().next().filter(|m| m.len() <= MAX_MSGID);
            }
            "from" => {
                let (list, empty) = addrs(f);
                out.from.extend(list);
                out.empty_from |= empty;
            }
            "sender" => out.sender.extend(addrs(f).0),
            // The newest resent block is the topmost.
            "resent-from" if resent_from.is_none() => resent_from = Some(addrs(f)),
            "resent-sender" if resent_sender.is_none() => resent_sender = Some(addrs(f).0),
            _ => {}
        }
    }
    if let Some((from, empty_from)) = resent_from {
        let original = out.from.into_iter().chain(out.sender).collect();
        return Authors { from, sender: resent_sender.unwrap_or_default(), empty_from, original, message_id, resent: true };
    }
    out
}

/// The largest header taken from outside. Every step of delivery parses the
/// header again, so tens of megabytes of it cost seconds and most of a
/// gigabyte of memory.
pub(crate) const MAX_HEADER: usize = 1024 * 1024;

/// Where a message's header ends: after its first empty line (CRLF or bare
/// LF), or the whole message when there is none.
pub(crate) fn header_end(m: &[u8]) -> usize {
    empty_line_end(m).unwrap_or(m.len())
}

/// Where the first empty line of `m` ends (0: `m` starts with one).
pub(crate) fn empty_line_end(m: &[u8]) -> Option<usize> {
    if m.starts_with(b"\r\n") || m.starts_with(b"\n") {
        return Some(0);
    }
    let mut i = 0;
    while let Some(p) = m[i..].iter().position(|&c| c == b'\n') {
        let next = i + p + 1;
        let rest = &m[next..];
        if rest.starts_with(b"\n") {
            return Some(next + 1);
        }
        if rest.starts_with(b"\r\n") {
            return Some(next + 2);
        }
        i = next;
    }
    None
}

/// Whether an account may send a message naming these authors: every From
/// address its own or a Send As mailbox, or a Send on Behalf mailbox when
/// Sender names the account's own address; and any Sender its own or a
/// Send As mailbox. The refusal says which, in words a mail app can match
/// (`SendAsDenied`, `SendOnBehalfDenied`, as Exchange answers).
pub async fn check_authors(state: &State, acc: &Account, a: &Authors) -> Result<(), String> {
    if a.empty_from {
        return Err("SendAsDenied: the From field names no address".into());
    }
    if a.from.len() + a.sender.len() + a.original.len() > MAX_AUTHORS {
        return Err("SendAsDenied: too many addresses in From and Sender".into());
    }
    // Resent: the original authors must be ones the account could have
    // named itself, or the message one it holds (a redirect of mail it
    // got), so a Resent-From can't front a forged From.
    if a.resent {
        let mut foreign = vec![];
        for o in &a.original {
            if authority(state, acc, o).await.is_none() && !foreign.contains(o) {
                foreign.push(o.clone());
            }
        }
        if !foreign.is_empty() {
            let held = match &a.message_id {
                Some(id) => state.db.holds_message(acc.id, id, &foreign).await.unwrap_or_else(|e| {
                    tracing::warn!("resent check for {}: {e:#}", acc.email);
                    false
                }),
                None => false,
            };
            if !held {
                return Err(format!("SendAsDenied: {} may only resend mail it holds, or mail from its own addresses", acc.email));
            }
        }
    }
    let mut on_behalf: Option<&str> = None;
    for f in &a.from {
        match authority(state, acc, f).await {
            Some(Authority::Own | Authority::SendAs) => {}
            Some(Authority::OnBehalf) => {
                on_behalf.get_or_insert(f);
            }
            None => return Err(format!("SendAsDenied: {} is not allowed to send as {f}", acc.email)),
        }
    }
    let mut own_sender = false;
    for s in &a.sender {
        match authority(state, acc, s).await {
            Some(Authority::Own) => own_sender = true,
            Some(Authority::SendAs) => {}
            Some(Authority::OnBehalf) | None => return Err(format!("SendAsDenied: {} is not allowed to send as {s}", acc.email)),
        }
    }
    match on_behalf {
        Some(f) if !own_sender => Err(format!("SendOnBehalfDenied: mail sent on behalf of {f} needs a Sender field naming {}", acc.email)),
        _ => Ok(()),
    }
}

impl crate::db::Db {
    /// Whether the account holds a message with this Message-ID whose From
    /// or Sender names every one of `authors`. A zero-access message keeps
    /// only its Message-ID's hash, and no readable From, so the Message-ID
    /// alone decides for it.
    pub async fn holds_message(&self, account_id: i64, message_id: &str, authors: &[String]) -> anyhow::Result<bool> {
        use sqlx::Row;
        let hashed = crate::za::hash_msgid(account_id, message_id);
        let rows = sqlx::query(
            "SELECT m.meta FROM messages m JOIN mailboxes b ON b.id = m.mailbox_id WHERE b.account_id = $1 AND m.msgid IN ($2, $3) LIMIT 20",
        )
        .bind(account_id)
        .bind(message_id)
        .bind(&hashed)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().any(|r| {
            let meta: String = r.get(0);
            if meta.is_empty() {
                return true;
            }
            let Ok(m) = serde_json::from_str::<crate::mime::Meta>(&meta) else { return false };
            authors.iter().all(|a| m.from.iter().chain(&m.sender).any(|x| x.email.eq_ignore_ascii_case(a)))
        }))
    }
}

/// File a copy of a message going out in the Sent folder of each mailbox
/// its From names that the account sends as (or on behalf of) under a
/// grant with `copy_to_sent`, read. Failures are logged; the message has
/// been sent either way.
pub async fn file_delegated_copy(state: &State, acc: &Account, message: &[u8]) {
    let a = authors(message);
    let mut done = std::collections::HashSet::new();
    for f in a.from.iter().take(MAX_AUTHORS) {
        if !matches!(authority(state, acc, f).await, Some(Authority::SendAs | Authority::OnBehalf)) {
            continue;
        }
        let base = untagged(f);
        let g = match state.db.delegation_for(acc.id, f, base.as_deref()).await {
            Ok(Some(g)) => g,
            Ok(None) => continue,
            Err(e) => {
                tracing::warn!("send delegation lookup for {}: {e:#}", acc.email);
                continue;
            }
        };
        let Some(owner) = g.mailbox_account.filter(|_| g.copy_to_sent) else { continue };
        if !done.insert(owner) {
            continue;
        }
        if let Err(e) = file_in_sent(state, owner, message).await {
            tracing::warn!("couldn't file {}'s message in the Sent folder of {}: {e:#}", acc.email, g.address);
        }
    }
}

/// Store a message, read, in an account's Sent folder (its `\Sent`
/// mailbox, else one named Sent, made when there's none).
async fn file_in_sent(state: &State, account_id: i64, message: &[u8]) -> anyhow::Result<()> {
    let boxes = state.db.list_mailboxes(account_id).await?;
    let mb = match boxes.iter().find(|m| m.special_use.split_whitespace().any(|u| u.eq_ignore_ascii_case("\\Sent"))).or_else(|| boxes.iter().find(|m| m.name == "Sent")) {
        Some(m) => m.clone(),
        None => {
            state.db.create_mailbox(account_id, "Sent", "\\Sent").await?;
            state.db.mailbox(account_id, "Sent").await?.ok_or_else(|| anyhow::anyhow!("Sent folder vanished"))?
        }
    };
    match crate::server::store_message(state, account_id, &mb, message, "\\Seen", None).await {
        Ok(_) => Ok(()),
        Err(crate::server::StoreError::OverQuota) => Err(anyhow::anyhow!("the mailbox is over its quota")),
        Err(crate::server::StoreError::Other(e)) => Err(e),
    }
}

/// Check every recipient before anything is sent, so a bad address sends
/// nothing rather than some of it.
pub async fn check_recipients(state: &State, account: &Account, rcpts: &[String]) -> Result<(), String> {
    match refused_recipient(state, account, rcpts).await {
        Some((r, e)) => Err(describe_refusal(&r, &e)),
        None => Ok(()),
    }
}

/// The first recipient [`check_recipients`] refuses, and why; for callers
/// that answer differently by reason (a temporary failure isn't the
/// sender's fault).
pub async fn refused_recipient(state: &State, account: &Account, rcpts: &[String]) -> Option<(String, RcptError)> {
    for r in rcpts {
        if let Err(e) = crate::smtp::delivery::resolve(state, r, account.can_send_external).await {
            return Some((r.clone(), e));
        }
    }
    None
}

/// The first recipient whose server (a relay link peer) doesn't take mail of
/// a class the message names (RFC 3865), and why.
pub async fn refused_solicitation(state: &State, account: &Account, rcpts: &[String], message: &[u8]) -> Option<(String, String)> {
    let classes = crate::solicit::of_message(message);
    if classes.is_empty() {
        return None;
    }
    for r in rcpts {
        let Ok(targets) = crate::smtp::delivery::resolve(state, r, account.can_send_external).await else { continue };
        let refused = crate::relay::refused_by_peers(state, &targets, &classes).await;
        if !refused.is_empty() {
            return Some((r.clone(), format!("{r}: {}", crate::solicit::refusal(&refused))));
        }
    }
    None
}

/// Why a recipient was refused, in words, starting with the address.
pub fn describe_refusal(r: &str, e: &RcptError) -> String {
    match e {
        RcptError::NoSuchUser => format!("{r}: no such mailbox"),
        RcptError::Disabled => format!("{r}: mailbox disabled"),
        RcptError::RelayDenied => format!("{r}: this account may not send to external recipients"),
        RcptError::Temporary => format!("{r}: temporary lookup failure, try again"),
    }
}

/// Record a submission and send it now, or hold it. The recipients must
/// have passed [`check_recipients`] (or [`refused_recipient`]).
pub async fn submit(state: &State, account: &Account, o: Outgoing) -> anyhow::Result<Submission> {
    let held = o.hold_until.is_some_and(|t| t > now());
    let mut s = Submission {
        id: 0,
        account_id: account.id,
        identity: o.identity,
        email_id: o.email_id,
        thread_id: o.thread_id,
        sender: o.sender,
        recipients: o.rcpts,
        blob: String::new(),
        size: o.message.len() as i64,
        send_at: o.hold_until.unwrap_or_else(now).max(now()),
        undo_status: if held { "pending" } else { "final" }.into(),
        delivery: initial_delivery(&[]),
        dsn: o.dsn.to_json(),
        requiretls: o.requiretls,
        created_at: now(),
    };
    if held {
        s.blob = state.blobs.put_message(&o.message).await?;
        s.delivery = initial_delivery(&s.recipients);
        s.id = state.db.create_submission(&s).await?;
        crate::submission_reports::sent(state, account.id, s.id, &o.message, &o.dsn.envid).await;
        state.event("info", "smtp", &format!("{} holds a message for {} recipient(s) until {}", account.email, s.recipients.len(), s.send_at));
        return Ok(s);
    }
    s.id = state.db.create_submission(&s).await?;
    crate::submission_reports::sent(state, account.id, s.id, &o.message, &o.dsn.envid).await;
    deliver(state, account, &s, o.message).await;
    Ok(state.db.submission(s.id).await?.unwrap_or(s))
}

fn initial_delivery(rcpts: &[String]) -> String {
    let mut m = Map::new();
    for r in rcpts {
        m.insert(r.clone(), json!({"smtpReply": "250 2.0.0 Held for later", "delivered": "unknown", "displayed": "unknown"}));
    }
    Value::Object(m).to_string()
}

/// Send to every recipient, recording what happened to each.
async fn deliver(state: &State, account: &Account, s: &Submission, message: Vec<u8>) {
    file_delegated_copy(state, account, &message).await;
    let arrival = crate::smtp::sent_by(state, account, &message).await;
    let signed = crate::smtp::delivery::dkim_sign(state, crate::util::domain_of(&s.sender), message).await;
    let mut dsn = Dsn::from_json(&s.dsn);
    dsn.own_sender = !s.sender.is_empty() && owns_address(state, account, &s.sender).await;
    let mut notes = vec![];
    for r in &s.recipients {
        // Handed to a relay peer, nothing here follows it further.
        let mut known = true;
        let (delivered, reply) = match crate::smtp::delivery::resolve(state, r, account.can_send_external).await {
            Err(e) => ("no", format!("550 5.1.1 Not sent: {e:?}")),
            Ok(targets) => {
                let mut outcome = ("yes", "250 2.0.0 Delivered".to_string());
                let to = (r.clone(), targets);
                let (dsn, told) = crate::smtp::expansion::expand(&dsn, std::slice::from_ref(&to));
                notes.extend(told);
                for t in to.1 {
                    let res = match t {
                        Target::Local(acc) => crate::smtp::deliver_vouched(state, acc, &s.sender, r, &signed, false, &arrival).await.map(|_| None),
                        Target::Remote(to) => {
                            crate::queue::enqueue_ext(state, &s.sender, &[to], &signed, "", &dsn, s.requiretls).await.map(Some)
                        }
                        Target::Transport(to, tr) => {
                            crate::queue::enqueue_ext(state, &s.sender, &[to], &signed, &format!("transport:{tr}"), &dsn, s.requiretls)
                                .await
                                .map(Some)
                        }
                        // Picked up by a relay peer: queued, without a queue entry to follow.
                        Target::Peer(to, p) => crate::relay::hold_for_peer(state, &p, &s.sender, &[to], &signed, &dsn, s.requiretls).await.map(|_| Some(0)),
                    };
                    match res {
                        Ok(None) => {}
                        Ok(Some(qid)) => {
                            if qid > 0 {
                                let _ = state.db.set_queue_submission(qid, s.id).await;
                            } else {
                                known = false;
                            }
                            outcome = ("queued", "250 2.0.0 Queued for delivery".into());
                        }
                        Err(e) => {
                            tracing::warn!("submission {}: {r}: {e:#}", s.id);
                            outcome = ("no", "451 4.3.0 Couldn't be delivered".into());
                        }
                    }
                }
                outcome
            }
        };
        let _ = state.db.set_submission_delivery(s.id, r, delivered, &reply, known).await;
    }
    let _ = crate::queue::report(state, &s.sender, &signed, &dsn, &notes).await;
    state.event("info", "smtp", &format!("{} sent a message to {} recipient(s)", account.email, s.recipients.len()));
}

/// Take back a held submission. False when it was already sent or canceled.
pub async fn cancel(state: &State, id: i64) -> anyhow::Result<bool> {
    match state.db.finish_submission(id, "canceled", None).await? {
        Some(dropped) => {
            state.blobs.delete_all(&dropped).await;
            Ok(true)
        }
        None => Ok(false),
    }
}

/// Send every held submission that's due. Returns how many were sent.
pub async fn release_due(state: &State) -> anyhow::Result<usize> {
    let mut sent = 0;
    for s in state.db.due_submissions(now()).await? {
        // Read the message, then claim the submission; a cancel that got
        // there first wins and nothing is sent.
        let message = match state.blobs.get(&s.blob).await {
            Ok(m) => m.to_vec(),
            Err(e) => {
                tracing::error!("held submission {}: message unreadable: {e:#}", s.id);
                continue;
            }
        };
        let Some(dropped) = state.db.finish_submission(s.id, "final", None).await? else { continue };
        let account = state.db.get_account(s.account_id).await?;
        match account.filter(|a| a.active) {
            Some(a) => {
                deliver(state, &a, &s, message).await;
                sent += 1;
            }
            None => {
                for r in &s.recipients {
                    let _ = state.db.set_submission_delivery(s.id, r, "no", "550 5.7.1 The sending account is disabled", true).await;
                }
            }
        }
        state.blobs.delete_all(&dropped).await;
    }
    Ok(sent)
}

/// Release held submissions as they come due.
pub fn spawn_worker(state: State) {
    crate::util::keep_running("held mail", move || {
        let state = state.clone();
        async move {
            loop {
                if let Err(e) = release_due(&state).await {
                    tracing::error!("held submissions: {e:#}");
                }
                tokio::select! {
                    _ = state.shutdown.cancelled() => break,
                    _ = tokio::time::sleep(Duration::from_secs(10)) => {}
                }
            }
        }
    });
}

/// The queue reports a remote recipient's outcome. That another server took
/// the message says nothing of what became of it there: a delivery report
/// may.
pub async fn queue_outcome(state: &State, submission_id: i64, rcpt: &str, delivered: bool, reply: &str) {
    if submission_id <= 0 {
        return;
    }
    let reply = if reply.is_empty() { if delivered { "250 2.0.0 Delivered" } else { "550 5.0.0 Failed" } } else { reply };
    let _ = state.db.set_submission_delivery(submission_id, rcpt, if delivered { "yes" } else { "no" }, reply, !delivered).await;
}

#[cfg(test)]
#[path = "submit_tests.rs"]
mod submit_tests;
