//! What came back about mail an account sent (JMAP EmailSubmission's
//! `dsnBlobIds`, `mdnBlobIds` and `deliveryStatus`, RFC 8621 §7): delivery
//! reports (RFC 3464) and read receipts (RFC 8098), linked to the
//! submission they're about as they arrive.
//!
//! Anyone can write one. So a report counts only when it names a message
//! the same account sent (its envelope id or Message-ID) and one of that
//! message's recipients; about any other, nothing is kept. What it says is
//! kept beside what this server saw itself and laid over it when read
//! ([`apply`]), and never replaces it: a report can't undo a refusal or a
//! delivery to a mailbox here, only say what became of mail another
//! server took.
//!
//! Zero-access accounts are left out: who read their mail, and the
//! Message-IDs to tell by, would be kept where this server can read them.
//! Even with both sealed, that a report was linked, and when, would tell
//! which of their sealed messages is one.
use crate::db::Db;
use crate::mime::Part;
use crate::state::State;
use anyhow::Result;
use serde_json::{json, Map, Value};
use sqlx::Row;
use std::collections::HashMap;

/// Of a report, only this much is read, and of its machine-readable part
/// and the returned header, this much each.
const MAX_REPORT: usize = 1024 * 1024;
const MAX_PART: usize = 64 * 1024;
/// Recipients read from one report.
const MAX_RCPTS: usize = 1000;
/// Rows kept for one submission.
const MAX_KEPT: i64 = 500;
/// Submissions of one message (or envelope id) looked at, newest first.
const MAX_SUBMISSIONS: i64 = 50;
const MAX_ID: usize = 998;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Dsn,
    Mdn,
}

/// What a report says of one recipient.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Said {
    /// Original-Recipient and Final-Recipient, lowercased.
    addresses: Vec<String>,
    /// A DSN's Action, or an MDN's disposition type, lowercased.
    action: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Report {
    kind: Kind,
    /// Original-Envelope-Id, as written and decoded.
    envids: Vec<String>,
    /// The original's Message-ID, from the fields or its returned header.
    msgids: Vec<String>,
    said: Vec<Said>,
}

/// The first `MAX_PART` bytes of a part's content, transfer encoding undone.
fn content(raw: &[u8], p: &Part) -> Vec<u8> {
    let body = p.body_bytes(raw);
    let body = &body[..body.len().min(MAX_PART)];
    let encoding = p.header(raw, "content-transfer-encoding").unwrap_or_default().to_ascii_lowercase();
    match encoding.trim_ascii() {
        b"base64" => crate::mime::decode_base64(body),
        b"quoted-printable" => crate::mime::decode_qp(body),
        _ => body.to_vec(),
    }
}

/// Groups of `Name: value` fields, separated by empty lines (RFC 3464 §2.1).
fn groups(text: &[u8]) -> Vec<Vec<(String, String)>> {
    let mut out = vec![vec![]];
    for line in String::from_utf8_lossy(text).lines() {
        let group: &mut Vec<(String, String)> = out.last_mut().expect("starts with one");
        if line.trim().is_empty() {
            if !group.is_empty() {
                if out.len() > MAX_RCPTS {
                    break;
                }
                out.push(vec![]);
            }
        } else if line.starts_with([' ', '\t']) {
            if let Some((_, v)) = group.last_mut() {
                v.push_str(line);
            }
        } else if let Some((k, v)) = line.split_once(':') {
            group.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
        }
    }
    out
}

fn field<'a>(group: &'a [(String, String)], name: &str) -> Option<&'a str> {
    group.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
}

fn said(group: &[(String, String)], action: &str) -> Option<Said> {
    // `rfc822; bob@example.test`
    let address = |name: &str| {
        let v = field(group, name)?;
        let v = v.split_once(';').map_or(v, |(_, a)| a).trim().trim_matches(['<', '>']);
        (!v.is_empty() && v.len() <= 320).then(|| v.to_ascii_lowercase())
    };
    let addresses: Vec<String> = ["original-recipient", "final-recipient"].into_iter().filter_map(address).collect();
    (!addresses.is_empty()).then(|| Said { addresses, action: action.trim().to_ascii_lowercase() })
}

/// The report a message is (RFC 6522 `multipart/report`), if it is one that
/// says which message and recipient it's about.
fn parse(raw: &[u8]) -> Option<Report> {
    let raw = &raw[..raw.len().min(MAX_REPORT)];
    // Most mail isn't one: its header alone tells.
    let head = crate::mime::parse(&raw[..crate::submit::header_end(raw)]);
    if !(head.ctype.eq_ignore_ascii_case("multipart") && head.csub.eq_ignore_ascii_case("report")) {
        return None;
    }
    let root = crate::mime::parse(raw);
    let is = |p: &Part, t: &str, s: &[&str]| p.ctype.eq_ignore_ascii_case(t) && s.iter().any(|s| p.csub.eq_ignore_ascii_case(s));
    let (kind, part) = root.children.iter().find_map(|p| {
        if is(p, "message", &["delivery-status", "global-delivery-status"]) {
            Some((Kind::Dsn, p))
        } else if is(p, "message", &["disposition-notification", "global-disposition-notification"]) {
            Some((Kind::Mdn, p))
        } else {
            None
        }
    })?;
    let groups = groups(&content(raw, part));
    let first = groups.first()?;
    let mut msgids = vec![];
    let mut envids = vec![];
    let said = match kind {
        Kind::Dsn => {
            if let Some(e) = field(first, "original-envelope-id").filter(|e| !e.is_empty() && e.len() <= MAX_ID) {
                envids.push(e.to_string());
                let plain = crate::outbound::xtext_decode(e);
                if plain != e {
                    envids.push(plain);
                }
            }
            groups[1..].iter().filter_map(|g| said(g, field(g, "action")?)).collect::<Vec<_>>()
        }
        Kind::Mdn => {
            msgids.extend(field(first, "original-message-id").and_then(|v| crate::mime::msg_ids(v.as_bytes()).into_iter().next()));
            // `manual-action/MDN-sent-manually; displayed/error`
            let kind = field(first, "disposition")?.split_once(';')?.1.split('/').next().unwrap_or_default().to_string();
            said(first, &kind).into_iter().collect()
        }
    };
    // The original's header, whole or alone, comes last.
    if let Some(p) = root.children.iter().find(|p| is(p, "message", &["rfc822", "global", "rfc822-headers", "global-headers"]) || is(p, "text", &["rfc822-headers"])) {
        let header = content(raw, p);
        let original = crate::mime::parse(&header[..crate::submit::header_end(&header)]);
        msgids.extend(original.header(&header, "message-id").and_then(|v| crate::mime::msg_ids(&v).into_iter().next()));
    }
    msgids.retain(|m| m.len() <= MAX_ID);
    msgids.dedup();
    (!said.is_empty() && !(msgids.is_empty() && envids.is_empty())).then_some(Report { kind, envids, msgids, said })
}

/// Remember what reports about a submission will name it by, before it's
/// sent. `message`: as it goes out.
pub async fn sent(state: &State, account_id: i64, submission: i64, message: &[u8], envid: &str) {
    if crate::za::is_zero_access(state, account_id).await {
        return;
    }
    let header = &message[..crate::submit::header_end(message)];
    let msgid = crate::mime::parse(header).header(header, "message-id").and_then(|v| crate::mime::msg_ids(&v).into_iter().next()).filter(|m| m.len() <= MAX_ID).unwrap_or_default();
    if msgid.is_empty() && envid.is_empty() {
        return;
    }
    let _g = state.db.wl().await;
    let r = sqlx::query("INSERT INTO submission_refs (submission_id, account_id, msgid, envid) VALUES ($1, $2, $3, $4) ON CONFLICT (submission_id) DO NOTHING")
        .bind(submission)
        .bind(account_id)
        .bind(msgid)
        .bind(envid)
        .execute(&state.db.pool)
        .await;
    if let Err(e) = r {
        tracing::warn!("submission {submission}: reports about it won't be linked: {e:#}");
    }
}

/// Mail has arrived for an account (`raw`) and been kept (`stored`, which
/// differs when it's encrypted to the owner): if it's a report about
/// something the account sent, link it. The mail itself is delivered
/// whatever happens here.
pub async fn received(state: &State, account_id: i64, raw: &[u8], stored: &[u8]) {
    let Some(report) = parse(raw) else { return };
    if crate::za::is_zero_access(state, account_id).await {
        return;
    }
    if let Err(e) = state.db.link_report(account_id, &report, &state.blobs.key_of(stored)).await {
        tracing::warn!("account {account_id}: a delivery report or read receipt wasn't linked: {e:#}");
    }
}

/// Setting that says [`catch_up`] has run.
const CAUGHT_UP: &str = "submission_reports_caught_up";
const PAGE: i64 = 200;

/// Links the reports about mail sent before they were linked: remembers
/// what names it (the ENVID it was sent with, the Message-ID of its message
/// if that's still here), and reads the reports already in the mailbox.
/// Runs once. Returns how many submissions reports can name now.
pub async fn catch_up(state: &State) -> Result<usize> {
    if state.db.get_setting(CAUGHT_UP).await?.is_some() {
        return Ok(0);
    }
    let (mut named, mut after) = (0, 0i64);
    loop {
        let rows = sqlx::query(
            "SELECT s.id, s.account_id, s.dsn, s.delivery, (SELECT m.msgid FROM messages m JOIN mailboxes b ON b.id = m.mailbox_id WHERE m.id = s.email_id AND b.account_id = s.account_id)
             FROM submissions s WHERE s.id > $1 AND NOT EXISTS (SELECT 1 FROM submission_refs r WHERE r.submission_id = s.id) ORDER BY s.id LIMIT $2",
        )
        .bind(after)
        .bind(PAGE)
        .fetch_all(&state.db.pool)
        .await?;
        let Some(last) = rows.last() else { break };
        after = last.get(0);
        for r in &rows {
            let (id, account): (i64, i64) = (r.get(0), r.get(1));
            let envid = crate::outbound::Dsn::from_json(&r.get::<String, _>(2)).envid;
            let msgid = r.try_get::<Option<String>, _>(4).ok().flatten().filter(|m| m.len() <= MAX_ID).unwrap_or_default();
            if (envid.is_empty() && msgid.is_empty()) || crate::za::is_zero_access(state, account).await {
                continue;
            }
            state.db.name_old_submission(id, account, &msgid, &envid, &r.get::<String, _>(3)).await?;
            named += 1;
        }
    }
    let accounts = sqlx::query("SELECT DISTINCT account_id FROM submission_refs").fetch_all(&state.db.pool).await?;
    for account in accounts.iter().map(|r| r.get::<i64, _>(0)) {
        read_old_reports(state, account).await?;
    }
    state.db.set_setting(CAUGHT_UP, "1").await?;
    Ok(named)
}

/// Reports in an account's mailboxes other than junk, which isn't believed.
async fn read_old_reports(state: &State, account: i64) -> Result<()> {
    let mut after = 0i64;
    loop {
        let rows = sqlx::query(
            "SELECT m.id, m.blob FROM messages m JOIN mailboxes b ON b.id = m.mailbox_id
             WHERE b.account_id = $1 AND m.id > $2 AND LOWER(m.bodystructure) LIKE '%\"report\"%' AND LOWER(b.special_use) NOT LIKE '%junk%' AND LOWER(b.name) <> 'junk' ORDER BY m.id LIMIT $3",
        )
        .bind(account)
        .bind(after)
        .bind(PAGE)
        .fetch_all(&state.db.pool)
        .await?;
        let Some(last) = rows.last() else { return Ok(()) };
        after = last.get(0);
        for blob in rows.iter().map(|r| r.get::<String, _>(1)) {
            // Turned zero-access meanwhile: nothing more is linked.
            if crate::za::is_zero_access(state, account).await {
                return Ok(());
            }
            let Ok(raw) = state.blobs.get(&blob).await else { continue };
            if let Some(report) = parse(&raw) {
                state.db.link_report(account, &report, &blob).await?;
            }
        }
    }
}

/// What one linked report says of one recipient, in order of arrival.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Linked {
    kind: Kind,
    rcpt: String,
    action: String,
    /// The report's blob, while the account has it.
    blob: Option<String>,
}

impl Db {
    /// Remember what names a submission from before that was kept. What the
    /// server saw itself wasn't marked either (`known`): refusals, and
    /// deliveries to mailboxes here, by the reply those have.
    async fn name_old_submission(&self, id: i64, account: i64, msgid: &str, envid: &str, delivery: &str) -> Result<()> {
        let mut status: Map<String, Value> = serde_json::from_str(delivery).unwrap_or_default();
        for s in status.values_mut().filter_map(Value::as_object_mut) {
            if s.get("delivered") == Some(&json!("no")) || s.get("smtpReply") == Some(&json!("250 2.0.0 Delivered")) {
                s.insert("known".into(), json!(true));
            }
        }
        let mut tx = self.begin().await?;
        sqlx::query("INSERT INTO submission_refs (submission_id, account_id, msgid, envid) VALUES ($1, $2, $3, $4) ON CONFLICT (submission_id) DO NOTHING")
            .bind(id)
            .bind(account)
            .bind(msgid)
            .bind(envid)
            .execute(&mut *tx.tx)
            .await?;
        sqlx::query("UPDATE submissions SET delivery = $1 WHERE id = $2 AND delivery = $3").bind(Value::Object(status).to_string()).bind(id).bind(delivery).execute(&mut *tx.tx).await?;
        tx.commit().await
    }

    async fn link_report(&self, account_id: i64, report: &Report, blob: &str) -> Result<()> {
        let mut tx = self.begin().await?;
        let ids: Vec<&String> = report.envids.iter().chain(&report.msgids).collect();
        let marks = |from: usize, n: usize| (from..from + n).map(|i| format!("${i}")).collect::<Vec<_>>().join(", ");
        let mut either = vec![];
        if !report.envids.is_empty() {
            either.push(format!("r.envid IN ({})", marks(2, report.envids.len())));
        }
        if !report.msgids.is_empty() {
            either.push(format!("r.msgid IN ({})", marks(2 + report.envids.len(), report.msgids.len())));
        }
        // One held or canceled was never sent.
        let sql = format!(
            "SELECT s.id, s.recipients FROM submission_refs r JOIN submissions s ON s.id = r.submission_id
             WHERE r.account_id = $1 AND s.undo_status = 'final' AND ({}) ORDER BY s.id DESC LIMIT {MAX_SUBMISSIONS}",
            either.join(" OR ")
        );
        let mut q = sqlx::query(sqlx::AssertSqlSafe(&*sql)).bind(account_id);
        for id in ids {
            q = q.bind(id);
        }
        let submissions: Vec<(i64, Vec<String>)> =
            q.fetch_all(&mut *tx.tx).await?.iter().map(|r| (r.get(0), serde_json::from_str(&r.get::<String, _>(1)).unwrap_or_default())).collect();
        let mut linked: Vec<i64> = vec![];
        for s in &report.said {
            let Some((id, rcpt)) = submissions.iter().find_map(|(id, rcpts)| rcpts.iter().find(|r| s.addresses.contains(&r.to_ascii_lowercase())).map(|r| (*id, r))) else { continue };
            let kept: i64 = sqlx::query("SELECT COUNT(*) FROM submission_reports WHERE submission_id = $1").bind(id).fetch_one(&mut *tx.tx).await?.get(0);
            if kept >= MAX_KEPT {
                continue;
            }
            let added = sqlx::query(
                "INSERT INTO submission_reports (submission_id, kind, rcpt, action, blob, created_at) VALUES ($1, $2, $3, $4, $5, $6)
                 ON CONFLICT (submission_id, kind, rcpt, blob) DO NOTHING",
            )
            .bind(id)
            .bind(if report.kind == Kind::Dsn { "dsn" } else { "mdn" })
            .bind(rcpt)
            .bind(s.action.chars().take(32).collect::<String>())
            .bind(blob)
            .bind(crate::util::now())
            .execute(&mut *tx.tx)
            .await?
            .rows_affected();
            if added > 0 && !linked.contains(&id) {
                linked.push(id);
            }
        }
        for id in linked {
            Self::log_change(&mut tx, account_id, "EmailSubmission", id, "u").await?;
        }
        tx.commit().await
    }

    /// The reports linked to an account's submissions, by submission.
    pub async fn submission_reports(&self, account_id: i64) -> Result<HashMap<i64, Vec<Linked>>> {
        let rows = sqlx::query(
            "SELECT p.submission_id, p.kind, p.rcpt, p.action, p.blob,
                CAST(CASE WHEN EXISTS (SELECT 1 FROM messages m JOIN mailboxes b ON b.id = m.mailbox_id WHERE m.blob = p.blob AND b.account_id = $1) THEN 1 ELSE 0 END AS BIGINT)
             FROM submission_reports p JOIN submissions s ON s.id = p.submission_id WHERE s.account_id = $1 ORDER BY p.id",
        )
        .bind(account_id)
        .fetch_all(&self.pool)
        .await?;
        let mut out: HashMap<i64, Vec<Linked>> = HashMap::new();
        for r in rows {
            out.entry(r.get(0)).or_default().push(Linked {
                kind: if r.get::<String, _>(1) == "dsn" { Kind::Dsn } else { Kind::Mdn },
                rcpt: r.get(2),
                action: r.get(3),
                blob: (r.get::<i64, _>(5) != 0).then(|| r.get(4)),
            });
        }
        Ok(out)
    }

    /// Drop everything kept to link reports by, and those linked, as an
    /// account turns zero-access.
    pub async fn forget_submission_reports(&self, account_id: i64) -> Result<()> {
        let mut tx = self.begin().await?;
        for sql in [
            "DELETE FROM submission_reports WHERE submission_id IN (SELECT id FROM submissions WHERE account_id = $1)",
            "DELETE FROM submission_refs WHERE account_id = $1",
        ] {
            sqlx::query(sql).bind(account_id).execute(&mut *tx.tx).await?;
        }
        tx.commit().await
    }
}

/// The blobs of the reports of a kind the account still has, oldest first.
pub fn blobs(reports: &[Linked], kind: Kind) -> Vec<String> {
    let mut out: Vec<String> = vec![];
    for b in reports.iter().filter(|r| r.kind == kind).filter_map(|r| r.blob.as_ref()) {
        if !out.contains(b) {
            out.push(b.clone());
        }
    }
    out
}

/// Lay what reports say over `delivery`, a submission's stored status by
/// recipient (RFC 8621 §7). Where the server saw the outcome itself
/// (`known`, [`Db::set_submission_delivery`]) it stands. A failure stays
/// one, whatever another report says.
pub fn apply(delivery: &mut Map<String, Value>, reports: &[Linked]) {
    for (rcpt, status) in delivery.iter_mut() {
        let Some(status) = status.as_object_mut() else { continue };
        let known = status.remove("known") == Some(json!(true));
        let says = |kind: Kind, action: &str| reports.iter().any(|r| r.kind == kind && r.rcpt == *rcpt && r.action == action);
        // Still here, or refused: no one has displayed it.
        let arrived = !known || status.get("delivered") == Some(&json!("yes"));
        if !known {
            if says(Kind::Dsn, "failed") {
                status.insert("delivered".into(), json!("no"));
            } else if says(Kind::Dsn, "delivered") {
                status.insert("delivered".into(), json!("yes"));
            }
        }
        if arrived && says(Kind::Mdn, "displayed") {
            status.insert("displayed".into(), json!("yes"));
        }
    }
}

#[cfg(test)]
#[path = "submission_reports_tests.rs"]
mod submission_reports_tests;
