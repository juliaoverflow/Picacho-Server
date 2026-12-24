//! Sieve notifications (`enotify`, RFC 5435) by mail (`mailto:`, RFC 5436).
use super::interp::Notice;
use crate::smtp::delivery::{resolve, Target};
use crate::state::State;
use std::collections::VecDeque;
use std::sync::LazyLock;
use std::time::{Duration, Instant};

const MAX_RCPTS: usize = 8;
/// Notifications one account sends in an hour.
const PER_HOUR: usize = 100;

static SENT: LazyLock<dashmap::DashMap<i64, VecDeque<Instant>>> = LazyLock::new(dashmap::DashMap::new);

fn allowed(account: i64) -> bool {
    let hour = Duration::from_secs(3600);
    let mut q = SENT.entry(account).or_default();
    while q.front().is_some_and(|t| t.elapsed() >= hour) {
        q.pop_front();
    }
    let ok = q.len() < PER_HOUR;
    if ok {
        q.push_back(Instant::now());
    }
    ok
}

/// What a `mailto:` URI says (RFC 6068). URI headers other than these are
/// left out: RFC 5436 §2.7 has most ignored.
#[derive(Debug, Default, PartialEq)]
pub struct MailTo {
    pub to: Vec<String>,
    pub cc: Vec<String>,
    pub subject: Option<String>,
    pub body: Option<String>,
}

/// The method URI read, where it's one this server can use.
pub fn mailto(uri: &str) -> Option<MailTo> {
    let rest = uri.get(..7).filter(|s| s.eq_ignore_ascii_case("mailto:")).map(|_| &uri[7..])?;
    let decode = |s: &str| crate::dav::pct_decode(s);
    let list = |s: &str| -> Option<Vec<String>> { s.split(',').filter(|a| !a.trim().is_empty()).map(|a| crate::util::normalize_address(decode(a).trim())).collect() };
    let (path, query) = rest.split_once('?').unwrap_or((rest, ""));
    let mut m = MailTo { to: list(path)?, ..Default::default() };
    for (k, v) in query.split('&').filter_map(|h| h.split_once('=')) {
        match decode(k).to_ascii_lowercase().as_str() {
            "to" => m.to.extend(list(v)?),
            "cc" => m.cc.extend(list(v)?),
            "subject" => m.subject = Some(decode(v)),
            "body" => m.body = Some(decode(v)),
            _ => {}
        }
    }
    let n = m.to.len() + m.cc.len();
    (n > 0 && n <= MAX_RCPTS).then_some(m)
}

fn line(s: &str) -> String {
    s.chars().map(|c| if c.is_control() { ' ' } else { c }).take(500).collect::<String>().trim().to_string()
}

/// Sends `n`, about a message from `sender` with the header `hdrs`.
pub async fn send(state: &State, account: i64, sender: &str, hdrs: &[(String, String)], n: &Notice) -> anyhow::Result<()> {
    let get = |name: &str| hdrs.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str()).unwrap_or_default();
    // RFC 5436 §2.7: automatic mail sets off no more of it.
    let auto = get("auto-submitted").split(';').next().unwrap_or_default().trim().to_ascii_lowercase();
    if !(auto.is_empty() || auto == "no") {
        return Ok(());
    }
    let Some(m) = mailto(&n.method) else { anyhow::bail!("not a mailto address") };
    let Some(acc) = state.db.get_account(account).await? else { return Ok(()) };
    if !allowed(account) {
        state.event("warn", "sieve", &format!("account {account}: more than {PER_HOUR} notifications in an hour; one was left out"));
        return Ok(());
    }
    let subject = n.message.clone().or(m.subject).map(|s| line(&s)).filter(|s| !s.is_empty()).unwrap_or_else(|| line(get("subject")));
    let mut raw = format!(
        "Auto-Submitted: auto-notified; owner-email=\"{}\"\r\nFrom: <{}>\r\nTo: {}\r\n",
        acc.email,
        acc.email,
        m.to.iter().map(|a| format!("<{a}>")).collect::<Vec<_>>().join(", ")
    );
    if !m.cc.is_empty() {
        raw.push_str(&format!("Cc: {}\r\n", m.cc.iter().map(|a| format!("<{a}>")).collect::<Vec<_>>().join(", ")));
    }
    raw.push_str(&format!(
        "Subject: {}\r\nDate: {}\r\nMessage-ID: <{}@{}>\r\n",
        super::deliver::encode_header(&subject),
        crate::time::rfc2822_now(),
        uuid::Uuid::new_v4().simple(),
        state.hostname()
    ));
    if let Some(id) = crate::mime::msg_ids(get("message-id").as_bytes()).first() {
        raw.push_str(&format!("References: <{id}>\r\n"));
    }
    if let Some(i) = n.importance {
        raw.push_str(&format!("Importance: {}\r\n", ["high", "normal", "low"][i.clamp(1, 3) as usize - 1]));
    }
    // Who and what, not the message: it may be sealed for its owner.
    let body = m.body.unwrap_or_else(|| format!("From: {}\nSubject: {}\n", line(get("from")), line(get("subject"))));
    raw.push_str("MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n");
    raw.push_str(&body.replace("\r\n", "\n").replace('\n', "\r\n"));
    raw.push_str("\r\n");
    let signed = crate::smtp::delivery::dkim_sign(state, crate::util::domain_of(&acc.email), raw.into_bytes()).await;
    // No bounce for a notification about mail that takes none.
    let from = if sender.is_empty() { "" } else { acc.email.as_str() };
    let mut to: Vec<String> = m.to.into_iter().chain(m.cc).collect();
    to.sort();
    to.dedup();
    for r in to {
        let Ok(targets) = resolve(state, &r, acc.can_send_external).await else {
            state.event("warn", "sieve", &format!("account {account}: can't notify {r}"));
            continue;
        };
        for t in targets {
            match t {
                // Server-made mail skips filters, as vacation replies do.
                Target::Local(a) => crate::smtp::store_in(state, a, "INBOX", &signed, "", &crate::keywords::Marks::system()).await?,
                Target::Remote(r) => drop(crate::queue::enqueue(state, from, &[r], &signed, "").await?),
                Target::Transport(r, tr) => drop(crate::queue::enqueue(state, from, &[r], &signed, &format!("transport:{tr}")).await?),
                Target::Peer(r, p) => crate::relay::hold_for_peer(state, &p, from, &[r], &signed, &Default::default(), false).await?,
            }
        }
    }
    Ok(())
}
