//! On-Demand Mail Relay (ODMR, RFC 2645). A domain in `odmr` mode has its
//! mail accepted here (this server is its MX) and held for the domain's own
//! server, which connects when it's online (port 366, or submission), signs
//! in, and sends `ATRN`. The connection then turns around: this server
//! delivers the waiting messages over it as an SMTP client would.
//!
//! The domain's `transport` field lists the accounts (addresses, comma
//! separated) allowed to collect its mail; administrators always may.
//! Held messages are queue entries for the peer `odmr:<domain>`.
use crate::db::Account;
use crate::net::Stream;
use crate::state::State;
use dashmap::DashSet;
use std::sync::OnceLock;

fn busy() -> &'static DashSet<String> {
    static B: OnceLock<DashSet<String>> = OnceLock::new();
    B.get_or_init(DashSet::new)
}

pub fn peer_name(domain: &str) -> String {
    format!("odmr:{}", domain.to_ascii_lowercase())
}

/// Whether `peer` is an ODMR domain, not a relay link's peer.
pub fn is_peer(peer: &str) -> bool {
    peer.starts_with("odmr:")
}

/// One ATRN at a time per domain (RFC 2645 4.2's 451).
pub struct Turn(Vec<String>);

impl Turn {
    pub fn take(domains: &[String]) -> Option<Turn> {
        let mut got = vec![];
        for d in domains {
            if !busy().insert(d.clone()) {
                for g in &got {
                    busy().remove(g);
                }
                return None;
            }
            got.push(d.clone());
        }
        Some(Turn(got))
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        for d in &self.0 {
            busy().remove(d);
        }
    }
}

/// The ODMR domains `acc` may collect: those `asked` (all its domains when
/// none are named).
pub async fn authorized(state: &State, acc: &Account, asked: &[String]) -> Result<Vec<String>, String> {
    let all = state.db.list_domains().await.map_err(|_| "Domains are unavailable right now".to_string())?;
    let mine: Vec<String> = all
        .iter()
        .filter(|d| d.mode == "odmr" && d.active)
        .filter(|d| acc.is_admin() || d.transport.split([',', ' ']).any(|a| a.trim().eq_ignore_ascii_case(&acc.email)))
        .map(|d| d.name.to_ascii_lowercase())
        .collect();
    if asked.is_empty() {
        if mine.is_empty() {
            return Err("No on-demand domains for this account".into());
        }
        return Ok(mine);
    }
    for d in asked {
        if !mine.contains(d) {
            return Err(format!("Not allowed to collect mail for {d}"));
        }
    }
    Ok(asked.to_vec())
}

pub async fn waiting(state: &State, domains: &[String]) -> bool {
    for d in domains {
        if state.db.held_count(&peer_name(d)).await.unwrap_or(0) > 0 {
            return true;
        }
    }
    false
}

/// Deliver the held mail for `domains` over `stream`, whose other end now
/// acts as the SMTP server. Returns how many messages went.
pub async fn turn(state: &State, stream: Stream, hostname: &str, domains: &[String]) -> anyhow::Result<usize> {
    use crate::outbound::{Client, Dsn, Message, RcptOutcome};
    let mut c = Client::over(stream, "odmr-client");
    let greet = c.read_reply().await?;
    if greet.code != 220 {
        anyhow::bail!("the client didn't greet: {} {}", greet.code, greet.text);
    }
    c.ehlo(hostname).await?;
    let mut sent = 0;
    for d in domains {
        let peer = peer_name(d);
        loop {
            let items = crate::held::take(state, &peer, 50).await?;
            if items.is_empty() {
                break;
            }
            let mut progressed = false;
            for item in items {
                let raw = match state.blobs.get(&item.blob).await {
                    Ok(r) => r,
                    Err(e) => {
                        tracing::warn!("odmr: message {} unreadable: {e:#}", item.id);
                        continue;
                    }
                };
                let dsn = Dsn::from_json(&item.dsn);
                let m = Message { sender: &item.sender, rcpts: &item.recipients, raw: &raw, dsn: &dsn, requiretls: item.requiretls };
                let results = c.transaction(&m).await?;
                let mut left = vec![];
                let mut failed = vec![];
                for (r, o) in &results {
                    crate::mtrk::update(state, &dsn, r, o).await;
                    match o {
                        RcptOutcome::Sent { .. } => {}
                        RcptOutcome::Temporary(_) => left.push(r.clone()),
                        RcptOutcome::Permanent(e) => failed.push((r.clone(), e.clone())),
                    }
                }
                crate::held::passed_on(state, &item, &dsn, &results).await;
                if !failed.is_empty() && !item.sender.is_empty() {
                    let notes: Vec<crate::queue::Notice> = failed
                        .iter()
                        .filter(|(r, _)| dsn.rcpt(r).wants("FAILURE"))
                        .map(|(r, e)| crate::queue::Notice { rcpt: r.clone(), action: "failed", status: "5.0.0".into(), diag: e.clone() })
                        .collect();
                    if !notes.is_empty() {
                        let _ = crate::queue::notify(state, &item, &raw, &dsn, &notes).await;
                    }
                }
                if left.is_empty() {
                    if let Some(blob) = state.db.delete_queue(item.id).await? {
                        let _ = state.blobs.delete(&blob).await;
                    }
                    sent += 1;
                    progressed = true;
                } else if left.len() < item.recipients.len() {
                    state.db.update_queue(item.id, &left, item.attempts + 1, crate::held::deadline(&dsn), "", "held").await?;
                    progressed = true;
                }
            }
            if !progressed {
                break;
            }
        }
    }
    c.quit().await;
    Ok(sent)
}
