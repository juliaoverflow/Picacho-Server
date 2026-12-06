//! Message tracking: SMTP MTRK (RFC 3885) and the tracking query server,
//! MTQP (RFC 3887, port 1038), with tracking statuses (RFC 3886).
//!
//! A sender that asks for delivery receipts can add `MTRK=<certifier>`
//! (base64 of SHA-1 of a secret only it knows) with an ENVID. This server
//! then keeps what became of each recipient's copy until the timeout, and
//! answers `TRACK <envid> <secret>` with message/tracking-status parts:
//! `delivered` for mailboxes here, `delayed` while queued, `relayed` to a
//! server that doesn't track, `transferred` to one that does (named in
//! Remote-MTA, where the client asks next), or `failed`.
use crate::db::Db;
use crate::imap::proto::{Conn, ReadError};
use crate::net::Stream;
use crate::state::State;
use anyhow::Result;
use base64::Engine;
use sqlx::Row;
use std::net::SocketAddr;
use std::time::Duration;

/// How long tracking data is kept when the sender gives no timeout, and
/// at most (RFC 3885 3.1 leaves it to the server).
pub const DEFAULT_SECS: i64 = 7 * 86400;
pub const MAX_SECS: i64 = 30 * 86400;

/// `MTRK=<certifier>[:<timeout>]` (RFC 3885 3.1): (certifier, until).
pub fn parse_param(v: &str) -> Option<(String, i64)> {
    let (cert, timeout) = match v.split_once(':') {
        Some((c, t)) => (c, Some(t.parse::<i64>().ok()?)),
        None => (v, None),
    };
    let raw = base64::engine::general_purpose::STANDARD.decode(cert).ok()?;
    if raw.len() != 20 {
        return None;
    }
    let secs = timeout.unwrap_or(DEFAULT_SECS).clamp(1, MAX_SECS);
    Some((cert.to_string(), crate::util::now() + secs))
}

/// Whether a secret (base64, as TRACK sends it) matches a certifier.
pub fn matches(certifier: &str, secret: &str) -> bool {
    let b64 = base64::engine::general_purpose::STANDARD;
    let Ok(raw) = b64.decode(secret.trim()) else { return false };
    let digest = ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, &raw);
    bool::from(subtle::ConstantTimeEq::ct_eq(b64.encode(digest.as_ref()).as_bytes(), certifier.as_bytes()))
}

#[derive(Debug, Clone)]
pub struct RcptStatus {
    pub rcpt: String,
    pub orcpt: String,
    pub action: String,
    pub status: String,
    pub remote_mta: String,
    pub diag: String,
    pub updated: i64,
}

impl Db {
    async fn track_start(&self, envid: &str, certifier: &str, until: i64, rcpts: &[(String, String, &str, &str)]) -> Result<()> {
        let _g = self.wl().await;
        sqlx::query("INSERT INTO mtrk (envid, certifier, expires_at, arrived_at) VALUES ($1, $2, $3, $4) ON CONFLICT (envid, certifier) DO NOTHING")
            .bind(envid)
            .bind(certifier)
            .bind(until)
            .bind(crate::util::now())
            .execute(&self.pool)
            .await?;
        for (rcpt, orcpt, action, status) in rcpts {
            sqlx::query(
                "INSERT INTO mtrk_rcpts (envid, certifier, rcpt, orcpt, action, status, remote_mta, diag, updated_at)
                 VALUES ($1, $2, $3, $4, $5, $6, '', '', $7)
                 ON CONFLICT (envid, certifier, rcpt) DO UPDATE SET action = excluded.action, status = excluded.status, updated_at = excluded.updated_at",
            )
            .bind(envid)
            .bind(certifier)
            .bind(rcpt)
            .bind(orcpt)
            .bind(*action)
            .bind(*status)
            .bind(crate::util::now())
            .execute(&self.pool)
            .await?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn track_update(&self, envid: &str, certifier: &str, rcpt: &str, action: &str, status: &str, remote: &str, diag: &str) -> Result<()> {
        let _g = self.wl().await;
        sqlx::query(
            "UPDATE mtrk_rcpts SET action = $1, status = $2, remote_mta = $3, diag = $4, updated_at = $5
             WHERE envid = $6 AND certifier = $7 AND lower(rcpt) = lower($8)",
        )
        .bind(action)
        .bind(status)
        .bind(remote)
        .bind(diag)
        .bind(crate::util::now())
        .bind(envid)
        .bind(certifier)
        .bind(rcpt)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// The tracked message with this ENVID whose certifier the secret
    /// matches: (arrival, recipients).
    pub async fn tracking(&self, envid: &str, secret: &str) -> Result<Option<(i64, Vec<RcptStatus>)>> {
        let rows = sqlx::query("SELECT certifier, arrived_at FROM mtrk WHERE envid = $1 AND expires_at > $2").bind(envid).bind(crate::util::now()).fetch_all(&self.pool).await?;
        for r in rows {
            let cert: String = r.get(0);
            if !matches(&cert, secret) {
                continue;
            }
            let arrived: i64 = r.get(1);
            let list = sqlx::query("SELECT rcpt, orcpt, action, status, remote_mta, diag, updated_at FROM mtrk_rcpts WHERE envid = $1 AND certifier = $2 ORDER BY rcpt")
                .bind(envid)
                .bind(&cert)
                .fetch_all(&self.pool)
                .await?;
            let rcpts = list
                .iter()
                .map(|x| RcptStatus {
                    rcpt: x.get(0),
                    orcpt: x.get(1),
                    action: x.get(2),
                    status: x.get(3),
                    remote_mta: x.get(4),
                    diag: x.get(5),
                    updated: x.get(6),
                })
                .collect();
            return Ok(Some((arrived, rcpts)));
        }
        Ok(None)
    }

    pub async fn prune_tracking(&self) -> Result<()> {
        let _g = self.wl().await;
        let now = crate::util::now();
        sqlx::query("DELETE FROM mtrk_rcpts WHERE EXISTS (SELECT 1 FROM mtrk m WHERE m.envid = mtrk_rcpts.envid AND m.certifier = mtrk_rcpts.certifier AND m.expires_at <= $1)").bind(now).execute(&self.pool).await?;
        sqlx::query("DELETE FROM mtrk WHERE expires_at <= $1").bind(now).execute(&self.pool).await?;
        Ok(())
    }
}

/// Start tracking a message just accepted: `rcpts` are (recipient, ORCPT,
/// delivered here).
pub async fn start(state: &State, dsn: &crate::outbound::Dsn, rcpts: &[(String, bool)]) {
    if dsn.mtrk.is_empty() || dsn.envid.is_empty() {
        return;
    }
    let until = dsn.mtrk_until.unwrap_or_else(|| crate::util::now() + DEFAULT_SECS);
    let list: Vec<(String, String, &str, &str)> = rcpts
        .iter()
        .map(|(r, local)| {
            let orcpt = dsn.rcpt(r).orcpt;
            let orcpt = if orcpt.is_empty() { format!("rfc822;{r}") } else { orcpt };
            (r.clone(), orcpt, if *local { "delivered" } else { "delayed" }, if *local { "2.0.0" } else { "4.0.0" })
        })
        .collect();
    if let Err(e) = state.db.track_start(&dsn.envid, &dsn.mtrk, until, &list).await {
        tracing::warn!("mtrk: {e:#}");
    }
}

/// Record a delivery attempt's outcome for a tracked message.
pub async fn update(state: &State, dsn: &crate::outbound::Dsn, rcpt: &str, outcome: &crate::outbound::RcptOutcome) {
    use crate::outbound::RcptOutcome;
    if dsn.mtrk.is_empty() || dsn.envid.is_empty() {
        return;
    }
    let (action, status, remote, diag) = match outcome {
        RcptOutcome::Sent { tracked: Some(h), .. } => ("transferred", "2.4.0".to_string(), h.clone(), String::new()),
        RcptOutcome::Sent { .. } => ("relayed", "2.0.0".to_string(), String::new(), String::new()),
        RcptOutcome::Temporary(e) => ("delayed", status_of(e, "4.0.0"), String::new(), e.clone()),
        RcptOutcome::Permanent(e) => ("failed", status_of(e, "5.0.0"), String::new(), e.clone()),
    };
    if let Err(e) = state.db.track_update(&dsn.envid, &dsn.mtrk, rcpt, action, &status, &remote, &diag).await {
        tracing::warn!("mtrk: {e:#}");
    }
}

fn status_of(text: &str, default: &str) -> String {
    text.split_whitespace()
        .find(|w| {
            let p: Vec<&str> = w.split('.').collect();
            p.len() == 3 && matches!(p[0], "2" | "4" | "5") && p[1..].iter().all(|x| !x.is_empty() && x.len() <= 3 && x.chars().all(|c| c.is_ascii_digit()))
        })
        .unwrap_or(default)
        .to_string()
}

/// The tracking statuses as a multipart/related entity (RFC 3887 4,
/// RFC 3886 3).
pub fn entity(host: &str, envid: &str, arrived: i64, rcpts: &[RcptStatus]) -> String {
    let date = |t: i64| chrono::DateTime::from_timestamp(t, 0).unwrap_or_default().to_rfc2822();
    let boundary = format!("=_mtqp_{}", &crate::util::random_token()[..16]);
    let mut out = format!("Content-Type: multipart/related; boundary=\"{boundary}\"; type=\"message/tracking-status\"\r\n\r\n--{boundary}\r\nContent-Type: message/tracking-status\r\n\r\n");
    out.push_str(&format!("Original-Envelope-Id: {envid}\r\nReporting-MTA: dns; {host}\r\nArrival-Date: {}\r\n", date(arrived)));
    for r in rcpts {
        out.push_str("\r\n");
        if let Some((t, a)) = r.orcpt.split_once(';') {
            out.push_str(&format!("Original-Recipient: {t}; {a}\r\n"));
        }
        out.push_str(&format!("Final-Recipient: rfc822; {}\r\nAction: {}\r\nStatus: {}\r\n", r.rcpt, r.action, r.status));
        if !r.remote_mta.is_empty() {
            out.push_str(&format!("Remote-MTA: dns; {}\r\n", r.remote_mta));
        }
        if !r.diag.is_empty() {
            let d: String = r.diag.chars().filter(|c| !c.is_control()).take(500).collect();
            out.push_str(&format!("Diagnostic-Code: smtp; {d}\r\n"));
        }
        out.push_str(&format!("Last-Attempt-Date: {}\r\n", date(r.updated)));
    }
    out.push_str(&format!("\r\n--{boundary}--\r\n"));
    out
}

/// Whether MTRK is offered: tracking data is only useful where MTQP answers.
pub fn offered(state: &State) -> bool {
    !state.config.listen.mtqp.is_empty()
}

/// One MTQP connection (RFC 3887): a greeting listing options, then
/// TRACK, STARTTLS and QUIT, POP-like replies.
pub async fn handle(state: State, stream: Stream, peer: SocketAddr) {
    let mut conn = Conn::new(stream);
    let host = state.hostname();
    let greet = |conn: &mut Conn, tls: bool| {
        let mut g = format!("+OK+/MTQP {host} MTQP server ready\r\n");
        if !tls {
            g.push_str("starttls\r\n");
        }
        g.push_str(".\r\n");
        conn.push(&g);
    };
    let tls = conn.stream().is_tls();
    greet(&mut conn, tls);
    let mut asked = 0u32;
    loop {
        if conn.flush().await.is_err() {
            return;
        }
        let line = match tokio::time::timeout(Duration::from_secs(120), conn.read_line(1000)).await {
            Ok(Ok(l)) => String::from_utf8_lossy(&l).trim().to_string(),
            Ok(Err(ReadError::LineTooLong)) => {
                conn.push("-BAD/syntax Line too long\r\n");
                continue;
            }
            _ => return,
        };
        let mut it = line.split_whitespace();
        let verb = it.next().unwrap_or("").to_ascii_uppercase();
        match verb.as_str() {
            "QUIT" => {
                conn.push("+OK/MTQP Bye\r\n");
                let _ = conn.flush().await;
                return;
            }
            "STARTTLS" if !conn.stream().is_tls() => {
                if conn.buffered() > 0 {
                    conn.push("-BAD/syntax Data after STARTTLS\r\n");
                    let _ = conn.flush().await;
                    return;
                }
                conn.push("+OK/MTQP Begin TLS negotiation\r\n");
                if conn.flush().await.is_err() {
                    return;
                }
                let stream = conn.reader.into_inner();
                let tls = match tokio::time::timeout(Duration::from_secs(30), stream.upgrade(&state.tls.acceptor)).await {
                    Ok(Ok(s)) => s,
                    _ => return,
                };
                conn = Conn::new(tls);
                greet(&mut conn, true);
            }
            "STARTTLS" => conn.push("-ERR/MTQP TLS is already active\r\n"),
            "TRACK" => {
                asked += 1;
                if asked > 100 {
                    conn.push("-TEMP/MTQP Too many queries on one connection\r\n");
                    continue;
                }
                let (Some(envid), Some(secret)) = (it.next(), it.next()) else {
                    conn.push("-BAD/syntax TRACK <envid> <secret>\r\n");
                    continue;
                };
                let envid = crate::outbound::xtext_decode(envid);
                match state.db.tracking(&envid, secret).await {
                    Ok(Some((arrived, rcpts))) => {
                        let body = entity(&host, &envid, arrived, &rcpts);
                        let mut out = String::from("+OK+/MTQP Tracking information follows\r\n");
                        for l in body.strip_suffix("\r\n").unwrap_or(&body).split("\r\n") {
                            if l.starts_with('.') {
                                out.push('.');
                            }
                            out.push_str(l);
                            out.push_str("\r\n");
                        }
                        out.push_str(".\r\n");
                        conn.push(&out);
                    }
                    // Unknown messages and wrong secrets look the same (RFC 3887 7).
                    Ok(None) => {
                        tokio::time::sleep(Duration::from_millis(200)).await;
                        conn.push("-ERR/noinfo No tracking information is available\r\n");
                    }
                    Err(e) => {
                        tracing::warn!("mtqp {peer}: {e:#}");
                        conn.push("-TEMP/MTQP Tracking is temporarily unavailable\r\n");
                    }
                }
            }
            _ => conn.push("-BAD/syntax Unknown command\r\n"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn certifiers() {
        // The client's secret is base64 of random bytes; the certifier is
        // base64 of their SHA-1.
        let b64 = base64::engine::general_purpose::STANDARD;
        let secret = b64.encode(b"0123456789abcdef0123456789abcdef");
        let cert = b64.encode(ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, b"0123456789abcdef0123456789abcdef").as_ref());
        assert!(matches(&cert, &secret));
        assert!(!matches(&cert, &b64.encode(b"other")));
        assert!(parse_param(&format!("{cert}:3600")).is_some());
        assert!(parse_param("notbase64!").is_none());
        let e = entity("mx.example", "e1@example", 0, &[RcptStatus { rcpt: "a@b".into(), orcpt: "rfc822;a@b".into(), action: "delivered".into(), status: "2.0.0".into(), remote_mta: String::new(), diag: String::new(), updated: 0 }]);
        assert!(e.contains("message/tracking-status") && e.contains("Action: delivered"));
    }
}
