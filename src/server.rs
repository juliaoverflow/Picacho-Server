//! Listener setup and the shared "store a message in a mailbox" path.
use crate::db::{Mailbox, NewMessage};
use crate::net::Stream;
use crate::state::State;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::net::TcpListener;

#[derive(Debug)]
pub enum StoreError {
    OverQuota,
    Other(anyhow::Error),
}

impl From<anyhow::Error> for StoreError {
    fn from(e: anyhow::Error) -> Self {
        StoreError::Other(e)
    }
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StoreError::OverQuota => write!(f, "quota exceeded"),
            StoreError::Other(e) => write!(f, "{e:#}"),
        }
    }
}

/// An account's message-count limit (RFC 9208 MESSAGE): its own
/// (`quota_messages` pref; 0 for none), else the server's default.
pub async fn message_limit(state: &State, account_id: i64) -> anyhow::Result<Option<i64>> {
    let own = state.db.account_prefs(account_id).await?.get("quota_messages").and_then(|v| v.as_i64());
    let n = own.unwrap_or(state.settings().limits.max_messages_per_account as i64);
    Ok((n > 0).then_some(n))
}

/// Whether `adding` more messages fit the account's message limit.
pub async fn message_room(state: &State, account_id: i64, adding: i64) -> anyhow::Result<bool> {
    let Some(limit) = message_limit(state, account_id).await? else { return Ok(true) };
    let (count, _) = state.db.quota_usage(account_id).await?;
    Ok(count + adding <= limit)
}

/// Store a raw (CRLF-normalized) message in a mailbox. Returns its UID.
pub async fn store_message(
    state: &State,
    account_id: i64,
    mb: &Mailbox,
    raw: &[u8],
    flags: &str,
    internal_date: Option<i64>,
) -> Result<i64, StoreError> {
    store_message_as(state, account_id, mb, raw, &Filing { flags, internal_date, ..Default::default() }).await
}

/// How a message is stored.
#[derive(Default)]
pub struct Filing<'a> {
    pub flags: &'a str,
    pub internal_date: Option<i64>,
    pub snooze: Option<&'a crate::snooze::Snooze>,
    /// Keywords of the server's; without them, `flags` is stored as it is.
    pub marks: Option<&'a crate::keywords::Marks>,
}

pub async fn store_message_as(state: &State, account_id: i64, mb: &Mailbox, raw: &[u8], filing: &Filing<'_>) -> Result<i64, StoreError> {
    let size = raw.len() as i64;
    let account = state.db.get_account(account_id).await?;
    if let Some(a) = &account {
        if a.quota_bytes > 0 && a.used_bytes + size > a.quota_bytes {
            return Err(StoreError::OverQuota);
        }
        if !message_room(state, a.id, 1).await? {
            return Err(StoreError::OverQuota);
        }
    }
    // Zero-access accounts (src/za.rs): sealed to the account's own key.
    let za_key = match &account {
        Some(a) => crate::za::mail_key(state, a).await?,
        None => None,
    };
    let summary = if raw.len() > 1 << 20 {
        let owned = raw.to_vec();
        tokio::task::spawn_blocking(move || crate::mime::summarize(&owned)).await.map_err(|e| anyhow::anyhow!(e))?
    } else {
        crate::mime::summarize(raw)
    };
    // Sealed to the destination mailbox's folder key, else the service key.
    let sealed = match &za_key {
        Some(k) => {
            let to = crate::za::seal_target(state, account_id, k, mb.id).await?;
            match crate::za::seal_message(account_id, &to, raw, &summary) {
                Ok(s) => Some(s),
                Err(e) if to.key.folder().is_some() => {
                    tracing::warn!(account_id, mailbox = mb.id, error = %e, "zero-access folder key refused; sealing to the service key");
                    Some(crate::za::seal_message(account_id, &crate::za::SealKey::service(k), raw, &summary)?)
                }
                Err(e) => return Err(e.into()),
            }
        }
        None => None,
    };
    let key = match &sealed {
        Some(s) => {
            state.blobs.put_sealed(&s.blob_key, s.blob.clone()).await?;
            s.blob_key.clone()
        }
        None => state.blobs.put_message(raw).await?,
    };
    let marked = filing.marks.map(|m| {
        // What JMAP's hasAttachment is read from (RFC 9979 §4).
        let has = sealed.is_none().then(|| serde_json::from_str::<crate::mime::Meta>(&summary.meta).unwrap_or_default().has_attachment);
        m.on(filing.flags, has)
    });
    let flags = marked.as_deref().unwrap_or(filing.flags);
    let internal_date = filing.internal_date.unwrap_or_else(crate::util::now);
    let message = match &sealed {
        // Only the sealed index and hashed Message-IDs (for threading) are stored.
        Some(s) => NewMessage {
            blob: &key,
            size,
            internal_date,
            flags,
            envelope: &s.row,
            bodystructure: "",
            body: "",
            subject: "",
            from_addr: "",
            meta: "",
            msgid: &s.msgid,
            refs: &s.refs,
            thread_id: 0,
        },
        None => NewMessage {
            blob: &key,
            size,
            internal_date,
            flags,
            envelope: &summary.envelope,
            bodystructure: &summary.bodystructure,
            body: &summary.body,
            subject: &summary.subject,
            from_addr: &summary.from,
            meta: &summary.meta,
            msgid: &summary.msgid,
            refs: &summary.refs,
            thread_id: 0,
        },
    };
    let inserted = state.db.insert_message_snoozed(mb.id, &message, filing.snooze).await;
    let (uid, _, _) = match inserted {
        Ok(v) => v,
        Err(e) => {
            // Give back the reference put_message took.
            if state.db.release_blob(&key).await.unwrap_or(false) {
                let _ = state.blobs.delete(&key).await;
            }
            return Err(e.into());
        }
    };
    state.db.add_usage(account_id, size).await?;
    state.hub.notify(mb.id);
    // RFC 9219: an S/MIME signature's status as the message arrived.
    if crate::smime::looks_signed(raw) {
        let (st, k, r) = (state.clone(), key.clone(), raw.to_vec());
        tokio::spawn(async move { crate::smime::record_at_delivery(&st, &k, &r).await });
    }
    Ok(uid)
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Proto {
    Imap,
    Imaps,
    Smtp,
    Submission,
    Submissions,
    ManageSieve,
    Pop3,
    Pop3s,
    /// Message tracking queries (RFC 3887).
    Mtqp,
    /// On-Demand Mail Relay (RFC 2645).
    Odmr,
}

impl Proto {
    pub fn name(self) -> &'static str {
        match self {
            Proto::Imap => "IMAP",
            Proto::Imaps => "IMAPS",
            Proto::Smtp => "SMTP",
            Proto::Submission => "Submission",
            Proto::Submissions => "Submissions",
            Proto::ManageSieve => "ManageSieve",
            Proto::Pop3 => "POP3",
            Proto::Pop3s => "POP3S",
            Proto::Mtqp => "MTQP",
            Proto::Odmr => "ODMR",
        }
    }
    fn implicit_tls(self) -> bool {
        matches!(self, Proto::Imaps | Proto::Submissions | Proto::Pop3s)
    }
}

/// Bind a listener and serve it in the background. Returns an error string
/// when binding fails, so startup can report it without aborting.
pub async fn spawn_listener(state: State, addr: SocketAddr, proto: Proto) -> Result<SocketAddr, String> {
    let listener = TcpListener::bind(addr).await.map_err(|e| format!("{} on {addr}: {e}", proto.name()))?;
    let bound = listener.local_addr().unwrap_or(addr);
    state.listeners.lock().push(serde_json::json!({"protocol": proto.name(), "address": bound.to_string()}));
    tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                a = listener.accept() => a,
                _ = state.shutdown.cancelled() => break,
            };
            let (tcp, peer) = match accepted {
                Ok(x) => x,
                Err(e) => {
                    tracing::warn!("accept on {addr}: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            let _ = tcp.set_nodelay(true);
            let limits = &state.config.limits;
            let kind = if matches!(proto, Proto::Imap | Proto::Imaps | Proto::Pop3 | Proto::Pop3s) { "imap" } else { "smtp" };
            let Some(guard) = state.conns.acquire(peer.ip(), limits.max_connections, limits.max_connections_per_ip, kind) else {
                tracing::warn!("connection limit reached; refusing {peer} ({} open)", state.conns.total());
                drop(tcp);
                continue;
            };
            let state = state.clone();
            let tracker = state.tasks.clone();
            tracker.spawn(async move {
                let _guard = guard;
                let stream = if proto.implicit_tls() {
                    match tokio::time::timeout(Duration::from_secs(30), state.tls.mail_acceptor.accept(tcp)).await {
                        Ok(Ok(s)) => Stream::over_tls(s),
                        _ => return,
                    }
                } else {
                    Stream::Plain(tcp)
                };
                match proto {
                    Proto::Imap | Proto::Imaps => crate::imap::handle(state, stream, peer).await,
                    Proto::Smtp => crate::smtp::handle(state, stream, peer, crate::smtp::Mode::Mx).await,
                    Proto::Submission | Proto::Submissions => {
                        crate::smtp::handle(state, stream, peer, crate::smtp::Mode::Submission).await
                    }
                    Proto::ManageSieve => crate::sieve::managesieve::handle(state, stream, peer).await,
                    Proto::Pop3 | Proto::Pop3s => crate::pop3::handle(state, stream, peer).await,
                    Proto::Mtqp => crate::mtrk::handle(state, stream, peer).await,
                    Proto::Odmr => crate::smtp::handle(state, stream, peer, crate::smtp::Mode::Odmr).await,
                }
            });
        }
    });
    Ok(bound)
}
