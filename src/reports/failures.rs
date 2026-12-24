//! DMARC failure reports (RFC 9991, in RFC 6591's format), if
//! `reports.send_dmarc_failures` is on: a message that failed DMARC here,
//! told to the addresses its domain's `ruf=` names. They go to third
//! parties, so they say little: never the body, and of the header the fields
//! that authentication is about, with addresses hidden (RFC 6590). Mail for
//! zero-access accounts, or for anyone not on this server, isn't reported.
use super::dmarc::{self, Row, Seen};
use super::org;
use crate::state::State;
use crate::util::now;
use hmac::{Hmac, Mac};
use mail_auth::dmarc::{Alignment, DmarcRecord, FailureOptions, Psd};
use mail_auth::{DkimResult, DmarcResult, MessageAuthenticator, SpfResult};
use parking_lot::Mutex;
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

/// Alike failures (domain, server, results) are reported once in this time,
/// with how many there were (§8.1).
const ALIKE_SECS: i64 = 86_400;
const MAX_ALIKE: usize = 5_000;
/// The most reports an hour, in all and to one address (§5.1).
const MAX_PER_HOUR: usize = 60;
const MAX_PER_ADDRESS: usize = 10;
const MAX_FIELDS: usize = 200;
const MAX_HEADER: usize = 32 * 1024;
/// The most of a line the header is folded to (RFC 5322 §2.1.1 has 998).
const LINE: usize = 900;
/// RFC 7208 §4.6.4.
const MAX_SPF_RECORDS: usize = 10;
const DNS_TIMEOUT: Duration = Duration::from_secs(60);
const HIDDEN: &str = "[REDACTED]";

// --- how many

#[derive(Default)]
struct Limits {
    /// When a kind of failure was last reported, and how many came since.
    alike: HashMap<String, (i64, u32)>,
    /// The last hour's reports.
    all: VecDeque<i64>,
    to: VecDeque<(i64, String)>,
}

impl Limits {
    /// How many failures a report about this one stands for, if one's due.
    fn admit(&mut self, now: i64, kind: &str) -> Option<u32> {
        while self.all.front().is_some_and(|t| *t <= now - 3600) {
            self.all.pop_front();
        }
        if self.alike.len() >= MAX_ALIKE {
            self.alike.retain(|_, (t, _)| *t > now - ALIKE_SECS);
        }
        let (busy, full) = (self.all.len() >= MAX_PER_HOUR, self.alike.len() >= MAX_ALIKE);
        let more = match self.alike.get_mut(kind) {
            Some((t, more)) if *t > now - ALIKE_SECS || busy => {
                *more = more.saturating_add(1);
                return None;
            }
            Some((_, more)) => *more,
            None if full || busy => return None,
            None => 0,
        };
        self.alike.insert(kind.into(), (now, 0));
        self.all.push_back(now);
        Some(more.saturating_add(1))
    }

    fn admit_to(&mut self, now: i64, address: &str) -> bool {
        self.to.retain(|(t, _)| *t > now - 3600);
        let ok = self.to.iter().filter(|(_, a)| a == address).count() < MAX_PER_ADDRESS;
        if ok {
            self.to.push_back((now, address.into()));
        }
        ok
    }
}

fn limits() -> &'static Mutex<Limits> {
    static L: OnceLock<Mutex<Limits>> = OnceLock::new();
    L.get_or_init(Default::default)
}

// --- which

/// Whether failures of a message may be told to others: all its recipients
/// are mailboxes here, and none is zero-access. Where it goes on to another
/// server, that isn't known, and the report would tell of the forwarding
/// (§7.1).
pub async fn may_report(state: &State, local: &BTreeSet<i64>, elsewhere: bool) -> bool {
    if !state.settings().reports.send_dmarc_failures || elsewhere {
        return false;
    }
    for id in local {
        if !matches!(crate::za::stored_key_db(&state.db, *id).await, Ok(None)) {
            return false;
        }
    }
    !local.is_empty()
}

/// Reports, receipts and automatic replies: a report about a report could go
/// around in circles (§5.1).
fn automatic(head: &[u8]) -> bool {
    crate::mime::parse(head).fields.iter().any(|f| {
        let value = String::from_utf8_lossy(&crate::mime::unfold(&head[f.value_start..f.end])).to_ascii_lowercase();
        match f.name.to_ascii_lowercase().as_str() {
            "auto-submitted" => value != "no",
            "content-type" => value.starts_with("multipart/report"),
            _ => false,
        }
    })
}

/// Whether the domain wants this failure reported. Mail that passed by one
/// mechanism isn't reported, though `fo=1` would take that: it's mostly
/// people's own mail, forwarded.
fn wanted(seen: &Seen<'_>, rec: &DmarcRecord) -> bool {
    let d = seen.dmarc;
    // §2: nor for a public suffix.
    if rec.ruf().is_empty() || rec.ruf().len() > dmarc::MAX_DESTINATIONS || rec.psd == Psd::Yes {
        return false;
    }
    let passed = [d.dkim_result(), d.spf_result()].contains(&&DmarcResult::Pass);
    if passed || matches!(d.result(), DmarcResult::TempError(_)) {
        return false;
    }
    // RFC 9989 §4.7: d and s ask about what was there and failed.
    let dkim = seen.dkim.iter().any(|o| o.signature().is_some() && o.result() != &DkimResult::Pass);
    let spf = !matches!(seen.spf.result(), SpfResult::Pass | SpfResult::None);
    match rec.fo {
        FailureOptions::All | FailureOptions::Any => true,
        FailureOptions::Dkim => dkim,
        FailureOptions::Spf => spf,
        FailureOptions::DkimSpf => dkim || spf,
    }
}

// --- what

/// A failed message, as far as it's told.
struct Failure {
    row: Row,
    /// The author's address and the envelope sender, hidden when written.
    author: Option<String>,
    sender: String,
    /// An aligned signature that failed: domain, identity, selector.
    signature: Option<(String, String, String)>,
    /// SPF failed for a domain aligned with the author's.
    spf_aligned: bool,
    head: Vec<u8>,
    arrived: i64,
    incidents: u32,
}

fn aligned(mode: Alignment, domain: &str, author: &str) -> bool {
    domain == author || (mode == Alignment::Relaxed && crate::bimi::same_org(domain, author))
}

fn failure(seen: &Seen<'_>, rec: &DmarcRecord, sender: &str, raw: &[u8]) -> Option<Failure> {
    let row = dmarc::row(seen, rec, seen.dmarc.domain())?;
    let failed = seen.dkim.iter().filter(|o| o.result() != &DkimResult::Pass).filter_map(|o| o.signature());
    let signature = failed.filter_map(|s| Some((dmarc::dns_name(&s.d)?, s.i.clone(), dmarc::dns_name(&s.s)?))).find(|s| aligned(rec.adkim, &s.0, &row.header_from));
    let spf_aligned = row.spf.as_ref().is_some_and(|(d, _)| aligned(rec.aspf, d, &row.header_from));
    let head = &raw[..crate::submit::header_end(raw)];
    Some(Failure { signature, spf_aligned, author: crate::dav::imip::author_of(head), sender: sender.into(), head: head.to_vec(), arrived: now(), incidents: 1, row })
}

/// RFC 6590: the same address always looks the same, so whoever it belongs
/// to can count, but doesn't show.
fn hide(key: &[u8], address: &str) -> Option<String> {
    let (_, domain) = address.rsplit_once('@')?;
    let mut m = <Hmac<sha2::Sha256> as hmac::KeyInit>::new_from_slice(key).unwrap();
    m.update(b"dmarc failure report\0");
    m.update(address.to_ascii_lowercase().as_bytes());
    Some(format!("{}@{}", hex::encode(&m.finalize().into_bytes()[..8]), dmarc::dns_name(domain)?))
}

fn printable(value: &[u8], most: usize) -> String {
    value.iter().map(|b| if (32..127).contains(b) { *b as char } else { '?' }).take(most).collect()
}

/// A DKIM-Signature's tags, without copied fields (`z=`) and unknown ones.
fn signature_field(value: &str, key: &[u8]) -> String {
    let mut out = String::new();
    for tag in value.split(';') {
        let Some((name, v)) = tag.split_once('=') else { continue };
        let (name, v) = (name.trim(), v.split_whitespace().collect::<String>());
        let v = match name {
            "v" | "a" | "b" | "bh" | "c" | "d" | "h" | "l" | "q" | "s" | "t" | "x" => v,
            "i" if v.starts_with('@') => v,
            "i" => hide(key, &v).unwrap_or_else(|| HIDDEN.into()),
            _ => continue,
        };
        out.push_str(if out.is_empty() { " " } else { ";\r\n\t" });
        out.push_str(name);
        out.push('=');
        let v = printable(v.as_bytes(), MAX_HEADER);
        for (i, part) in v.as_bytes().chunks(LINE).enumerate() {
            if i > 0 {
                out.push_str("\r\n\t ");
            }
            out.push_str(std::str::from_utf8(part).unwrap_or_default());
        }
    }
    out
}

/// The header block (RFC 6591 §3.1 wants all of it): every field's name, and
/// the values that help find the message and what broke it.
fn header_block(f: &Failure, key: &[u8]) -> String {
    let mut out = String::new();
    for field in crate::mime::parse(&f.head).fields.iter().take(MAX_FIELDS) {
        if field.name.len() > 100 || !field.name.bytes().all(|b| b.is_ascii_graphic()) {
            continue;
        }
        let value = crate::mime::unfold(&f.head[field.value_start..field.end]);
        let value = match field.name.to_ascii_lowercase().as_str() {
            "from" => match f.author.as_deref().and_then(|a| hide(key, a)) {
                Some(a) => format!(" <{a}>"),
                None => format!(" {HIDDEN}"),
            },
            "date" | "message-id" | "mime-version" => format!(" {}", printable(&value, 250)),
            "dkim-signature" => signature_field(&String::from_utf8_lossy(&value), key),
            _ => format!(" {HIDDEN}"),
        };
        if out.len() + value.len() > MAX_HEADER {
            break;
        }
        out.push_str(&format!("{}:{value}\r\n", field.name));
    }
    out
}

/// The machine-readable part (RFC 6591 §3, RFC 9991 §4).
fn feedback(f: &Failure, key: &[u8], host: &str, spf_dns: &[(String, String)]) -> String {
    let domain = &f.row.header_from;
    let mut out = format!(
        "Feedback-Type: auth-failure\r\nUser-Agent: PicachoServer/{}\r\nVersion: 1\r\nAuth-Failure: dmarc\r\nAuthentication-Results: {host};\r\n\tdmarc=fail header.from={domain}\r\nIdentity-Alignment: dkim, spf\r\n",
        env!("CARGO_PKG_VERSION")
    );
    if let Some((d, i, s)) = &f.signature {
        let identity = if i.starts_with('@') || i.is_empty() { format!("@{d}") } else { hide(key, i).unwrap_or_else(|| format!("@{d}")) };
        out.push_str(&format!("DKIM-Domain: {d}\r\nDKIM-Identity: {identity}\r\nDKIM-Selector: {s}\r\n"));
    }
    for (name, record) in spf_dns {
        let quoted = printable(record.as_bytes(), LINE / 2).replace('\\', "\\\\").replace('"', "\\\"");
        out.push_str(&format!("SPF-DNS: txt : {name} :\r\n\t\"{quoted}\"\r\n"));
    }
    if let Some(a) = hide(key, &f.sender) {
        out.push_str(&format!("Original-Mail-From: <{a}>\r\n"));
    }
    out.push_str(&format!("Arrival-Date: {}\r\nReporting-MTA: dns; {host}\r\nSource-IP: {}\r\nReported-Domain: {domain}\r\n", crate::time::rfc2822(f.arrived), f.row.source_ip));
    if f.incidents > 1 {
        out.push_str(&format!("Incidents: {}\r\n", f.incidents));
    }
    // What the content filter does with mail let through isn't known yet.
    match f.row.disposition.as_str() {
        "reject" => out.push_str("Delivery-Result: reject\r\n"),
        "quarantine" => out.push_str("Delivery-Result: spam\r\n"),
        _ => {}
    }
    out
}

fn message(f: &Failure, key: &[u8], host: &str, contact: &str, to: &str, spf_dns: &[(String, String)]) -> Vec<u8> {
    let boundary = format!("fail-{}", uuid::Uuid::new_v4().simple());
    let (domain, ip) = (&f.row.header_from, &f.row.source_ip);
    let spf = f.row.spf.as_ref().map_or(String::new(), |(d, r)| format!("SPF for {d}: {r}\r\n"));
    let dkim: String = f.row.signatures.iter().take(10).map(|s| format!("DKIM signature of {} ({}): {}\r\n", s.domain, s.selector, s.result)).collect();
    format!(
        "From: <{contact}>\r\nTo: <{to}>\r\nSubject: DMARC failure report for {domain}\r\nDate: {date}\r\nMessage-ID: <{id}@{host}>\r\nAuto-Submitted: auto-generated\r\nMIME-Version: 1.0\r\nContent-Type: multipart/report; report-type=feedback-report;\r\n\tboundary=\"{boundary}\"\r\n\r\n\
         --{boundary}\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nA message from {domain}, received from {ip} on {arrived}, failed DMARC.\r\n{spf}{dkim}Its content and addresses are left out.\r\n\r\n\
         --{boundary}\r\nContent-Type: message/feedback-report\r\n\r\n{feedback}\r\n\
         --{boundary}\r\nContent-Type: text/rfc822-headers\r\n\r\n{header}\r\n--{boundary}--\r\n",
        date = crate::time::rfc2822_now(),
        id = uuid::Uuid::new_v4().simple(),
        arrived = crate::time::rfc2822(f.arrived),
        feedback = feedback(f, key, host, spf_dns),
        header = header_block(f, key),
    )
    .into_bytes()
}

/// The SPF records that apply to `domain`: its own, and those it includes or
/// redirects to (RFC 6591 §3.2.6). Names made of macros are left out.
async fn spf_records(auth: &MessageAuthenticator, domain: &str) -> Vec<(String, String)> {
    let (mut names, mut out) = (VecDeque::from([domain.to_string()]), vec![]);
    let mut asked = BTreeSet::new();
    while let Some(name) = names.pop_front().filter(|_| asked.len() < MAX_SPF_RECORDS) {
        if !asked.insert(name.clone()) {
            continue;
        }
        let found = crate::bimi::txt(auth.resolver(), &name).await.unwrap_or_default();
        let Some(record) = found.into_iter().find(|r| r.split(' ').next().is_some_and(|v| v.eq_ignore_ascii_case("v=spf1"))) else { continue };
        for term in record.split_whitespace() {
            let term = term.trim_start_matches(['+', '-', '~', '?']).to_ascii_lowercase();
            names.extend(term.strip_prefix("include:").or(term.strip_prefix("redirect=")).and_then(dmarc::dns_name));
        }
        out.push((name, record));
    }
    out
}

// --- sending

/// Reports a message that failed DMARC, in the background: the sender's
/// server is waiting for its answer. The caller asked [`may_report`].
pub fn report(state: &State, seen: &Seen<'_>, sender: &str, raw: &[u8]) {
    let Some(rec) = seen.dmarc.record().filter(|r| wanted(seen, r)) else { return };
    if sender.is_empty() || automatic(&raw[..crate::submit::header_end(raw)]) {
        return;
    }
    let Some(mut f) = failure(seen, rec, sender, raw) else { return };
    let row = &f.row;
    let kind = format!("{} {} {:?} {:?} {}", row.header_from, row.source_ip, row.spf, f.signature.as_ref().map(|s| (&s.0, &s.2)), row.disposition);
    let Some(incidents) = limits().lock().admit(now(), &kind) else { return };
    f.incidents = incidents;
    let (state, rec, author) = (state.clone(), rec.clone(), seen.dmarc.domain().to_string());
    let tasks = state.tasks.clone();
    tasks.spawn(async move { send(&state, &f, &author, &rec).await });
}

async fn send(state: &State, f: &Failure, author: &str, rec: &Arc<DmarcRecord>) {
    let Some(auth) = &state.resolver else { return };
    let look_up = async {
        let domain = dmarc::dns_name(dmarc::find_policy_domain(auth, author, rec).await?)?;
        let to = dmarc::destinations(auth, &domain, rec, DmarcRecord::ruf).await;
        let spf = match &f.row.spf {
            Some((d, _)) if f.spf_aligned && !to.is_empty() => spf_records(auth, d).await,
            _ => vec![],
        };
        Some((domain, to, spf))
    };
    let Ok(Some((domain, to, spf))) = tokio::time::timeout(DNS_TIMEOUT, look_up).await else { return };
    let (_, contact) = org(state);
    let host = state.hostname();
    let key = crate::smtp::delivery::srs_secret(state).await;
    let mut sent = vec![];
    for to in to {
        if !limits().lock().admit_to(now(), &to) {
            continue;
        }
        let mail = message(f, &key, &host, &contact, &to, &spf);
        let length = mail.len();
        let signed = crate::smtp::delivery::dkim_sign(state, crate::util::domain_of(&contact), mail).await;
        // Without a signature it would fail DMARC itself (§5.1): bounces are
        // no use here, so the envelope sender is empty.
        if signed.len() == length {
            tracing::warn!("no DMARC failure report for {domain}: {contact} has no DKIM key to sign it");
            return;
        }
        match crate::queue::enqueue(state, "", std::slice::from_ref(&to), &signed, "").await {
            Ok(_) => sent.push(to),
            Err(e) => tracing::warn!("DMARC failure report to {to}: {e:#}"),
        }
    }
    if !sent.is_empty() {
        state.event("info", "reports", &format!("sent DMARC failure report for {domain} to {}", sent.join(", ")));
    }
}

#[cfg(test)]
#[path = "failures_tests.rs"]
mod tests;
