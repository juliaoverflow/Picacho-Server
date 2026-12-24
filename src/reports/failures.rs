//! DMARC failure reports (RFC 9991, in RFC 6591's format), if
//! `reports.send_dmarc_failures` is on: a message that failed DMARC here,
//! told to the addresses its domain's `ruf=` names. They go to third
//! parties, so they say little: never the body, and of the header the fields
//! that authentication is about, with addresses hidden (RFC 6590). Mail for
//! zero-access accounts isn't reported, nor mail that goes on to other
//! servers, except relay link peers that agree (src/reports/questions.rs).
//! Mail that passed by one check is, as `fo=` asks, only with
//! `reports.send_partial_dmarc_failures`.
use super::dmarc::{self, Row, Seen};
use super::org;
use crate::state::State;
use crate::util::now;
use hmac::{Hmac, Mac};
use mail_auth::dmarc::{Alignment, DmarcRecord, FailureOptions, Psd};
use mail_auth::dkim::DkimError;
use mail_auth::{DkimResult, DmarcResult, Error, MessageAuthenticator, SpfResult};
use parking_lot::Mutex;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

/// Alike failures (domain, server, results) are reported once in this time,
/// with how many there were (§8.1).
const ALIKE_SECS: i64 = 86_400;
const MAX_ALIKE: usize = 5_000;
/// The most reports an hour, in all and to one address (§5.1).
const MAX_PER_HOUR: usize = 60;
const MAX_PER_ADDRESS: usize = 10;
/// Of these, the most about mail that passed DMARC by one check. There's
/// much more of that, and it mustn't crowd out the rest.
const MAX_PARTIAL_PER_HOUR: usize = 20;
const MAX_PARTIAL_PER_ADDRESS: usize = 4;
const MAX_FIELDS: usize = 200;
const MAX_HEADER: usize = 32 * 1024;
/// The most of a message's header kept until its report is written.
const MAX_KEPT: usize = 2 * MAX_HEADER;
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
    fn admit(&mut self, now: i64, kind: &str, partial: bool) -> Option<u32> {
        while self.all.front().is_some_and(|t| *t <= now - 3600) {
            self.all.pop_front();
        }
        if self.alike.len() >= MAX_ALIKE {
            self.alike.retain(|_, (t, _)| *t > now - ALIKE_SECS);
        }
        let most = if partial { MAX_PARTIAL_PER_HOUR } else { MAX_PER_HOUR };
        let (busy, full) = (self.all.len() >= most, self.alike.len() >= MAX_ALIKE);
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

    fn told(&self, now: i64, kind: &str) -> bool {
        self.alike.get(kind).is_some_and(|(t, _)| *t > now - ALIKE_SECS)
    }

    fn admit_to(&mut self, now: i64, address: &str, partial: bool) -> bool {
        self.to.retain(|(t, _)| *t > now - 3600);
        let most = if partial { MAX_PARTIAL_PER_ADDRESS } else { MAX_PER_ADDRESS };
        let ok = self.to.iter().filter(|(_, a)| a == address).count() < most;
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
/// are mailboxes here, none zero-access, or relay peers' (`peers`, who are
/// asked). Where it goes on to another server (`elsewhere`), that isn't
/// known, and the report would tell of the forwarding (§7.1).
pub async fn may_report(state: &State, local: &BTreeSet<i64>, peers: &BTreeMap<String, Vec<String>>, elsewhere: bool) -> bool {
    // ODMR's customers can't be asked.
    if !state.settings().reports.send_dmarc_failures || elsewhere || peers.keys().any(|p| crate::odmr::is_peer(p)) {
        return false;
    }
    for id in local {
        if !matches!(crate::za::stored_key_db(&state.db, *id).await, Ok(None)) {
            return false;
        }
    }
    !(local.is_empty() && peers.is_empty())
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

/// What a report is about (§3).
#[derive(Debug, Clone, Copy, PartialEq)]
enum About {
    Dmarc,
    Dkim,
    Spf,
}

/// The reports the domain wants of this message. `partial`: also where it
/// passed DMARC by one mechanism.
fn wanted(seen: &Seen<'_>, rec: &DmarcRecord, partial: bool) -> Vec<About> {
    let d = seen.dmarc;
    // §2: nor for a public suffix.
    if rec.ruf().is_empty() || rec.ruf().len() > dmarc::MAX_DESTINATIONS || rec.psd == Psd::Yes {
        return vec![];
    }
    let temporary = |r: &DmarcResult| matches!(r, DmarcResult::TempError(_));
    if temporary(&d.result()) {
        return vec![];
    }
    // RFC 9989 §4.7: d and s ask about what was there and failed, whatever
    // its alignment.
    let spf = !matches!(seen.spf.result(), SpfResult::Pass | SpfResult::None);
    if ![d.dkim_result(), d.spf_result()].contains(&&DmarcResult::Pass) {
        let dkim = seen.dkim.iter().any(|o| o.signature().is_some() && o.result() != &DkimResult::Pass);
        let asked = match rec.fo {
            FailureOptions::All | FailureOptions::Any => true,
            FailureOptions::Dkim => dkim,
            FailureOptions::Spf => spf,
            FailureOptions::DkimSpf => dkim || spf,
        };
        // One report tells all of it.
        return if asked { vec![About::Dmarc] } else { vec![] };
    }
    if !partial {
        return vec![];
    }
    let dkim = seen.dkim.iter().any(|o| o.signature().is_some() && signature_failed(o.result()));
    // DNS that didn't answer is no failure of the sender's.
    let spf = spf && seen.spf.result() != SpfResult::TempError;
    let any = [d.dkim_result(), d.spf_result()].iter().any(|r| **r != DmarcResult::Pass && !temporary(r));
    let (dkim_asked, spf_asked) = match rec.fo {
        FailureOptions::All => (false, false),
        FailureOptions::Any => return if any { vec![About::Dmarc] } else { vec![] },
        FailureOptions::Dkim => (true, false),
        FailureOptions::Spf => (false, true),
        FailureOptions::DkimSpf => (true, true),
    };
    [(dkim && dkim_asked, About::Dkim), (spf && spf_asked, About::Spf)].into_iter().filter(|(yes, _)| *yes).map(|(_, a)| a).collect()
}

fn signature_failed(r: &DkimResult) -> bool {
    matches!(r, DkimResult::Neutral(_) | DkimResult::Fail(_) | DkimResult::PermError(_))
}

// --- what

/// A signature that failed, and how: the DKIM result, and RFC 6591 §3.3's
/// name for it.
struct Broken {
    domain: String,
    identity: String,
    selector: String,
    result: &'static str,
    failure: &'static str,
}

/// A failed message, as far as it's told.
struct Failure {
    about: About,
    row: Row,
    /// The author's address and the envelope sender, hidden when written.
    author: Option<String>,
    sender: String,
    /// The signature that failed; about DMARC, an aligned one.
    signature: Option<Broken>,
    /// The records SPF failed by are told.
    spf_records: bool,
    head: Vec<u8>,
    arrived: i64,
    incidents: u32,
}

impl Failure {
    /// Passed DMARC by one mechanism.
    fn partial(&self) -> bool {
        self.row.dkim_aligned || self.row.spf_aligned
    }
}

/// A failure that may be reported, if its relay peers agree and it's due.
pub struct Pending {
    failure: Failure,
    author: String,
    record: Arc<DmarcRecord>,
}

impl Pending {
    pub(super) fn partial(&self) -> bool {
        self.failure.partial()
    }

    /// Failures alike in this are told once a day.
    fn kind(&self) -> String {
        let f = &self.failure;
        let row = &f.row;
        let signature = f.signature.as_ref().map(|s| (&s.domain, &s.selector));
        format!("{} {} {:?} {:?} {} {:?} {} {}", row.header_from, row.source_ip, row.spf, signature, row.disposition, f.about, row.dkim_aligned, row.spf_aligned)
    }
}

fn aligned(mode: Alignment, domain: &str, author: &str) -> bool {
    domain == author || (mode == Alignment::Relaxed && crate::bimi::same_org(domain, author))
}

fn failure(about: About, seen: &Seen<'_>, rec: &DmarcRecord, sender: &str, raw: &[u8]) -> Option<Failure> {
    let row = dmarc::row(seen, rec, seen.dmarc.domain())?;
    let failed = seen.dkim.iter().filter(|o| match about {
        About::Dmarc => !row.dkim_aligned && o.result() != &DkimResult::Pass,
        About::Dkim => signature_failed(o.result()),
        About::Spf => false,
    });
    let broken = failed.filter_map(|o| {
        let s = o.signature()?;
        let failure = match o.result() {
            DkimResult::Neutral(e) | DkimResult::Fail(e) | DkimResult::PermError(e) => match e {
                Error::Dkim(DkimError::BodyHashMismatch) => "bodyhash",
                Error::Dkim(DkimError::PublicKeyRevoked) => "revoked",
                _ => "signature",
            },
            _ => "signature",
        };
        Some(Broken { domain: dmarc::dns_name(&s.d)?, identity: s.i.clone(), selector: dmarc::dns_name(&s.s)?, result: dmarc::dkim_result(o.result()), failure })
    });
    let signature = broken.into_iter().find(|s| about == About::Dkim || aligned(rec.adkim, &s.domain, &row.header_from));
    if about == About::Dkim && signature.is_none() {
        return None;
    }
    let spf_records = match about {
        About::Dmarc => !row.spf_aligned && row.spf.as_ref().is_some_and(|(d, _)| aligned(rec.aspf, d, &row.header_from)),
        About::Dkim => false,
        About::Spf => true,
    };
    let head = &raw[..crate::submit::header_end(raw)];
    let author = crate::dav::imip::author_of(head);
    let head = head[..head.len().min(MAX_KEPT)].to_vec();
    Some(Failure { about, signature, spf_records, author, sender: sender.into(), head, arrived: now(), incidents: 1, row })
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
    // Each report has one method's result only (RFC 6591 §3.1).
    let (kind, result) = match (f.about, &f.signature, &f.row.spf) {
        (About::Dkim, Some(s), _) => (s.failure, format!("dkim={} header.d={} header.s={}", s.result, s.domain, s.selector)),
        (About::Spf, _, Some((d, r))) => ("spf", format!("spf={r} smtp.mailfrom={d}")),
        _ => ("dmarc", format!("dmarc={} header.from={domain}", if f.partial() { "pass" } else { "fail" })),
    };
    let unaligned = match (f.row.dkim_aligned, f.row.spf_aligned) {
        (false, false) => "dkim, spf",
        (false, true) => "dkim",
        (true, false) => "spf",
        (true, true) => "none",
    };
    let mut out = format!(
        "Feedback-Type: auth-failure\r\nUser-Agent: PicachoServer/{}\r\nVersion: 1\r\nAuth-Failure: {kind}\r\nAuthentication-Results: {host};\r\n\t{result}\r\nIdentity-Alignment: {unaligned}\r\n",
        env!("CARGO_PKG_VERSION")
    );
    if let Some(Broken { domain: d, identity: i, selector: s, .. }) = &f.signature {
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
    let about = match f.about {
        About::Dmarc => "DMARC",
        About::Dkim => "DKIM",
        About::Spf => "SPF",
    };
    let what = if f.partial() { "passed DMARC, but not every check" } else { "failed DMARC" };
    let dkim: String = f.row.signatures.iter().take(10).map(|s| format!("DKIM signature of {} ({}): {}\r\n", s.domain, s.selector, s.result)).collect();
    format!(
        "From: <{contact}>\r\nTo: <{to}>\r\nSubject: {about} failure report for {domain}\r\nDate: {date}\r\nMessage-ID: <{id}@{host}>\r\nAuto-Submitted: auto-generated\r\nMIME-Version: 1.0\r\nContent-Type: multipart/report; report-type=feedback-report;\r\n\tboundary=\"{boundary}\"\r\n\r\n\
         --{boundary}\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nA message from {domain}, received from {ip} on {arrived}, {what}.\r\n{spf}{dkim}Its content and addresses are left out.\r\n\r\n\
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
/// server is waiting for its answer. The caller asked [`may_report`]. With
/// `peers`, those relay peers and their recipients, once they agree.
pub fn report(state: &State, seen: &Seen<'_>, sender: &str, raw: &[u8], peers: &BTreeMap<String, Vec<String>>) {
    let Some(rec) = seen.dmarc.record() else { return };
    let about = wanted(seen, rec, state.settings().reports.send_partial_dmarc_failures);
    if about.is_empty() || sender.is_empty() || automatic(&raw[..crate::submit::header_end(raw)]) {
        return;
    }
    for about in about {
        let Some(failure) = failure(about, seen, rec, sender, raw) else { continue };
        let pending = Pending { failure, author: seen.dmarc.domain().to_string(), record: rec.clone() };
        if peers.is_empty() {
            dispatch(state, pending);
        } else if !limits().lock().told(now(), &pending.kind()) {
            state.dmarc_questions.add(peers.clone(), pending);
            for p in peers.keys() {
                if let Some(w) = state.peer_wake.get(p) {
                    w.notify_waiters();
                }
            }
        }
    }
}

/// Sends the report, if one like it wasn't sent lately.
pub fn dispatch(state: &State, mut p: Pending) {
    // Turned off while a peer was asked.
    if !state.settings().reports.send_dmarc_failures {
        return;
    }
    let Some(incidents) = limits().lock().admit(now(), &p.kind(), p.partial()) else { return };
    p.failure.incidents = incidents;
    let state = state.clone();
    let tasks = state.tasks.clone();
    tasks.spawn(async move { send(&state, &p.failure, &p.author, &p.record).await });
}

async fn send(state: &State, f: &Failure, author: &str, rec: &Arc<DmarcRecord>) {
    let Some(auth) = &state.resolver else { return };
    let look_up = async {
        let domain = dmarc::dns_name(dmarc::find_policy_domain(auth, author, rec).await?)?;
        let to = dmarc::destinations(auth, &domain, rec, DmarcRecord::ruf).await;
        let spf = match &f.row.spf {
            Some((d, _)) if f.spf_records && !to.is_empty() => spf_records(auth, d).await,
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
        if !limits().lock().admit_to(now(), &to, f.partial()) {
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
pub(super) mod tests;
