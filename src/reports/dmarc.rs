//! DMARC aggregate reports to the domains that ask for them (RFC 9990): what
//! mail claiming to be theirs went through here, counted as it comes in and
//! sent once a day, one report for each DMARC Policy Domain.
use super::{already_sent, day_bounds, gzip, mark_sent, org, report_mail, send_mail_report, today};
use crate::state::State;
use crate::util::now;
use mail_auth::dmarc::{Alignment, DmarcRecord, FailureOptions, Policy, Psd, Uri};
use mail_auth::dns::NoCache;
use mail_auth::{DkimOutput, DkimResult, DmarcOutput, DmarcResult, DnsError, Error, MessageAuthenticator, SpfOutput, SpfResult};
use serde::{Deserialize, Serialize};
use sqlx::Row as _;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

const NAMESPACE: &str = "urn:ietf:params:xml:ns:dmarc-2.0";
/// §3.1.3.
const MAX_SIGNATURES: usize = 100;
/// Senders choose the domains, selectors and addresses rows are told apart
/// by. Past these, only mail like that already seen is counted.
const MAX_ROWS_PER_DOMAIN: i64 = 5_000;
const MAX_ROWS_PER_DAY: i64 = 50_000;
/// The most row data put in one report, the rows with the most mail first.
/// As XML it's up to three times that; the Picacho app reads 16 MiB.
const MAX_REPORT_DATA: usize = 4 * 1024 * 1024;
/// The most addresses of a record sent to (§3.5 leaves the limit to us).
pub(super) const MAX_DESTINATIONS: usize = 5;
const DNS_TIMEOUT: Duration = Duration::from_secs(10);
/// For all of a record's addresses: a slow domain holds up the others.
const DESTINATIONS_TIMEOUT: Duration = Duration::from_secs(30);

/// What a policy domain published (`policy_published`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Published {
    pub p: String,
    pub sp: String,
    pub np: String,
    pub adkim: String,
    pub aspf: String,
    pub fo: String,
    pub testing: bool,
}

impl Published {
    fn of(r: &DmarcRecord) -> Self {
        // Without a valid p, the record counts as p=none (RFC 9989 §4.10.1).
        let policy = |p: Policy| if r.p == Policy::Unspecified { Policy::None } else { p }.to_string();
        let mode = |a: Alignment| a.to_string();
        Published {
            p: policy(r.p),
            sp: policy(r.sp),
            np: policy(r.np),
            adkim: mode(r.adkim),
            aspf: mode(r.aspf),
            fo: match r.fo {
                FailureOptions::All => "0",
                FailureOptions::Any => "1",
                FailureOptions::Dkim => "d",
                FailureOptions::Spf => "s",
                FailureOptions::DkimSpf => "d:s",
            }
            .into(),
            testing: r.t,
        }
    }
}

/// One DKIM signature and what checking it said.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Signature {
    pub domain: String,
    pub selector: String,
    pub result: String,
}

/// Mail alike in all a report tells (one `record`, but for the count).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Row {
    pub source_ip: String,
    /// none | pass | quarantine | reject
    pub disposition: String,
    /// Passed and aligned with the From domain.
    pub dkim_aligned: bool,
    pub spf_aligned: bool,
    /// Why the policy wasn't applied as published: type and comment.
    pub reasons: Vec<(String, String)>,
    pub header_from: String,
    /// Empty for a null sender.
    pub envelope_from: String,
    pub signatures: Vec<Signature>,
    /// The domain SPF was checked for, and the result.
    pub spf: Option<(String, String)>,
}

/// A message as DMARC saw it.
#[derive(Clone, Copy)]
pub struct Seen<'a> {
    pub ip: IpAddr,
    pub dmarc: &'a DmarcOutput,
    pub dkim: &'a [DkimOutput<'a>],
    pub spf: &'a SpfOutput,
    /// The envelope sender's domain; empty for a null sender.
    pub envelope_from: &'a str,
    /// The domain SPF was checked for; the HELO name for a null sender.
    pub spf_domain: &'a str,
    /// What was done, where the message failed.
    pub applied: Policy,
}

/// A domain name or selector from a message as DNS has it: lowercase
/// A-labels. `None` for what can't be one.
pub(super) fn dns_name(s: &str) -> Option<String> {
    let s = s.trim_end_matches('.');
    let s = if s.is_ascii() { s.to_ascii_lowercase() } else { url::Host::parse(s).ok()?.to_string() };
    crate::bimi::domain_ok(&s).then_some(s)
}

/// The policy as published for this mail, before test mode lowered it a step
/// (RFC 9989 §4.7) to `effective`. `own`: the record is the From domain's.
fn requested(r: &DmarcRecord, own: bool, effective: Policy) -> Policy {
    if !r.t || r.p == Policy::Unspecified {
        return effective;
    }
    // Where sp and np differ, it isn't known here which one applied; a reason
    // too many does no harm.
    let quarantine = if own { r.p == Policy::Quarantine } else { r.sp == Policy::Quarantine || r.np == Policy::Quarantine };
    match effective {
        Policy::Quarantine => Policy::Reject,
        Policy::None if quarantine => Policy::Quarantine,
        other => other,
    }
}

pub(super) fn row(seen: &Seen<'_>, record: &DmarcRecord, policy_domain: &str) -> Option<Row> {
    let header_from = dns_name(seen.dmarc.domain())?;
    let dkim_aligned = seen.dmarc.dkim_result() == &DmarcResult::Pass;
    let spf_aligned = seen.dmarc.spf_result() == &DmarcResult::Pass;
    let effective = seen.dmarc.policy();
    let mut reasons = vec![];
    let disposition = if !dkim_aligned && !spf_aligned {
        if requested(record, header_from == policy_domain, effective) != effective {
            reasons.push(("policy_test_mode".to_string(), "t=y".to_string()));
        }
        if effective.to_string() != seen.applied.to_string() {
            reasons.push(("local_policy".to_string(), String::new()));
        }
        seen.applied.to_string()
    } else if matches!(effective, Policy::Quarantine | Policy::Reject) {
        "pass".into()
    } else {
        "none".into()
    };
    let mut signatures: Vec<Signature> = seen
        .dkim
        .iter()
        .filter_map(|o| {
            let s = o.signature()?;
            let result = match o.result() {
                DkimResult::Pass => "pass",
                DkimResult::Neutral(_) => "neutral",
                DkimResult::Fail(_) => "fail",
                DkimResult::PermError(_) => "permerror",
                DkimResult::TempError(_) => "temperror",
                DkimResult::None => "none",
            };
            Some(Signature { domain: dns_name(&s.d)?, selector: dns_name(&s.s)?, result: result.into() })
        })
        .collect();
    // §3.1.3's order. The Public Suffix List stands in for the tree walk
    // here: it decides only which come first.
    signatures.sort_by_key(|s| match s.result == "pass" {
        true if s.domain == header_from => 0,
        true if crate::bimi::same_org(&s.domain, &header_from) => 1,
        true => 2,
        false => 3,
    });
    signatures.truncate(MAX_SIGNATURES);
    let spf = match seen.spf.result() {
        SpfResult::Pass => "pass",
        SpfResult::Fail => "fail",
        SpfResult::SoftFail => "softfail",
        SpfResult::Neutral => "neutral",
        SpfResult::None => "none",
        SpfResult::TempError => "temperror",
        SpfResult::PermError => "permerror",
    };
    Some(Row {
        source_ip: seen.ip.to_canonical().to_string(),
        disposition,
        dkim_aligned,
        spf_aligned,
        reasons,
        header_from,
        envelope_from: dns_name(seen.envelope_from).unwrap_or_default(),
        signatures,
        spf: dns_name(seen.spf_domain).map(|d| (d, spf.into())),
    })
}

// --- finding the policy domain (RFC 9989 §4.10)

/// The names a tree walk from `domain` asks: itself, then its parents, from
/// seven labels down.
fn walk_names(domain: &str) -> Vec<&str> {
    let labels = domain.split('.').count();
    if labels < 2 {
        return vec![];
    }
    let parents = std::iter::successors(Some(domain), |d| d.split_once('.').map(|(_, rest)| rest));
    parents.enumerate().filter(|(i, _)| *i == 0 || labels - i <= 7).map(|(_, d)| d).collect()
}

async fn record_at(auth: &MessageAuthenticator, name: &str) -> mail_auth::Result<Option<Arc<DmarcRecord>>> {
    match tokio::time::timeout(DNS_TIMEOUT, auth.txt_lookup::<DmarcRecord>(format!("_dmarc.{name}."), None::<&NoCache>)).await {
        Ok(Ok(r)) => Ok(Some(r)),
        Ok(Err(Error::Dns(DnsError::RecordNotFound(_) | DnsError::InvalidRecordType))) => Ok(None),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(Error::Dns(DnsError::Resolver("timed out".into()))),
    }
}

type Found<'a> = Vec<(&'a str, Arc<DmarcRecord>)>;

/// The records a tree walk from `domain` finds, `domain`'s own first.
async fn walk<'a>(auth: &MessageAuthenticator, domain: &'a str) -> mail_auth::Result<Found<'a>> {
    let mut found = vec![];
    for name in walk_names(domain) {
        if let Some(r) = record_at(auth, name).await? {
            let stop = r.psd != Psd::Default;
            found.push((name, r));
            if stop {
                break;
            }
        }
    }
    Ok(found)
}

/// The DMARC Policy Domain among what a walk from `author` found: where
/// `applied`, the record the checks went by, is published.
fn policy_domain<'a>(found: &Found<'a>, author: &str, applied: &DmarcRecord) -> Option<&'a str> {
    if let Some((name, _)) = found.first().filter(|(name, _)| *name == author) {
        return Some(name);
    }
    let mut same = found.iter().filter(|(_, r)| **r == *applied).map(|(name, _)| *name);
    // psd=y or psd=n ends the walk; otherwise the shortest name counts.
    if applied.psd == Psd::Default { same.next_back() } else { same.next() }
}

/// RFC 9989 §4.10.2.
fn organizational_domain<'a>(found: &Found<'a>, start: &'a str) -> &'a str {
    for (name, r) in found {
        match r.psd {
            Psd::No => return name,
            Psd::Yes if *name != start => {
                let below = &start[..start.len() - name.len() - 1];
                return &start[below.rfind('.').map_or(0, |i| i + 1)..];
            }
            _ => {}
        }
    }
    found.last().map_or(start, |(name, _)| name)
}

/// The DMARC Policy Domain of mail from `author` that `applied` was used for.
pub(super) async fn find_policy_domain<'a>(auth: &MessageAuthenticator, author: &'a str, applied: &DmarcRecord) -> Option<&'a str> {
    if let Ok(Some(_)) = record_at(auth, author).await {
        return Some(author);
    }
    policy_domain(&walk(auth, author).await.ok()?, author, applied)
}

// --- counting

/// Count a message for the day's report to its policy domain.
pub async fn record(state: &State, auth: &MessageAuthenticator, seen: Seen<'_>) {
    let Some(rec) = seen.dmarc.record().filter(|r| !r.rua().is_empty()) else { return };
    if !state.settings().reports.send_dmarc {
        return;
    }
    let author = seen.dmarc.domain();
    // The checks just asked for these, so they're mostly in the resolver's
    // cache; the sender is waiting, though.
    let Ok(Some(domain)) = tokio::time::timeout(DNS_TIMEOUT, find_policy_domain(auth, author, rec)).await else { return };
    let Some(domain) = dns_name(domain) else { return };
    let Some(row) = row(&seen, rec, &domain) else { return };
    if let Err(e) = count(state, &today(), &domain, &row, &Published::of(rec)).await {
        tracing::warn!("counting mail for the DMARC report to {domain}: {e:#}");
    }
}

async fn count(state: &State, day: &str, domain: &str, row: &Row, policy: &Published) -> anyhow::Result<()> {
    let data = serde_json::to_string(row)?;
    let policy = serde_json::to_string(policy)?;
    let hash = crate::util::sha256_hex(data.as_bytes());
    let pool = &state.db.pool;
    let _g = state.db.wl().await;
    let known = sqlx::query("UPDATE dmarc_rows SET count = count + 1, policy = $1, last_seen = $2 WHERE day = $3 AND domain = $4 AND hash = $5")
        .bind(&policy)
        .bind(now())
        .bind(day)
        .bind(domain)
        .bind(&hash)
        .execute(pool)
        .await?;
    if known.rows_affected() > 0 {
        return Ok(());
    }
    let of_domain: i64 = sqlx::query("SELECT COUNT(*) FROM dmarc_rows WHERE day = $1 AND domain = $2").bind(day).bind(domain).fetch_one(pool).await?.get(0);
    let of_day: i64 = sqlx::query("SELECT COUNT(*) FROM dmarc_rows WHERE day = $1").bind(day).fetch_one(pool).await?.get(0);
    if of_domain >= MAX_ROWS_PER_DOMAIN || of_day >= MAX_ROWS_PER_DAY {
        tracing::debug!("the DMARC report to {domain} for {day} is full");
        return Ok(());
    }
    sqlx::query(
        "INSERT INTO dmarc_rows (day, domain, hash, data, policy, count, last_seen) VALUES ($1, $2, $3, $4, $5, 1, $6)
         ON CONFLICT (day, domain, hash) DO UPDATE SET count = dmarc_rows.count + 1, policy = excluded.policy, last_seen = excluded.last_seen",
    )
    .bind(day)
    .bind(domain)
    .bind(&hash)
    .bind(&data)
    .bind(&policy)
    .bind(now())
    .execute(pool)
    .await?;
    Ok(())
}

// --- writing

/// All a report says (§3.1.1).
pub struct Report<'a> {
    pub org_name: &'a str,
    pub email: &'a str,
    pub report_id: &'a str,
    pub begin: i64,
    pub end: i64,
    /// The DMARC Policy Domain.
    pub domain: &'a str,
    pub policy: &'a Published,
    /// Each row with how many messages it stands for; at least one.
    pub rows: &'a [(Row, i64)],
}

pub fn to_xml(r: &Report) -> String {
    let mut w = crate::xml::Writer::new();
    w.open_attrs("", "feedback", &[("xmlns", NAMESPACE)]);
    w.text_el("", "version", "1.0");
    w.open("", "report_metadata");
    w.text_el("", "org_name", r.org_name);
    w.text_el("", "email", r.email);
    w.text_el("", "report_id", r.report_id);
    w.open("", "date_range");
    w.text_el("", "begin", &r.begin.to_string());
    w.text_el("", "end", &r.end.to_string());
    w.close("", "date_range");
    w.text_el("", "generator", concat!("Picacho Server ", env!("CARGO_PKG_VERSION")));
    w.close("", "report_metadata");
    w.open("", "policy_published");
    w.text_el("", "domain", r.domain);
    w.text_el("", "discovery_method", "treewalk");
    for (name, value) in [("p", &r.policy.p), ("sp", &r.policy.sp), ("np", &r.policy.np), ("fo", &r.policy.fo), ("adkim", &r.policy.adkim), ("aspf", &r.policy.aspf)] {
        w.text_el("", name, value);
    }
    w.text_el("", "testing", if r.policy.testing { "y" } else { "n" });
    w.close("", "policy_published");
    let aligned = |a: bool| if a { "pass" } else { "fail" };
    for (row, count) in r.rows {
        w.open("", "record");
        w.open("", "row");
        w.text_el("", "source_ip", &row.source_ip);
        w.text_el("", "count", &count.to_string());
        w.open("", "policy_evaluated");
        w.text_el("", "disposition", &row.disposition);
        w.text_el("", "dkim", aligned(row.dkim_aligned));
        w.text_el("", "spf", aligned(row.spf_aligned));
        for (kind, comment) in &row.reasons {
            w.open("", "reason");
            w.text_el("", "type", kind);
            if !comment.is_empty() {
                w.text_el("", "comment", comment);
            }
            w.close("", "reason");
        }
        w.close("", "policy_evaluated");
        w.close("", "row");
        w.open("", "identifiers");
        w.text_el("", "header_from", &row.header_from);
        w.text_el("", "envelope_from", &row.envelope_from);
        w.close("", "identifiers");
        w.open("", "auth_results");
        for s in &row.signatures {
            w.open("", "dkim");
            w.text_el("", "domain", &s.domain);
            w.text_el("", "selector", &s.selector);
            w.text_el("", "result", &s.result);
            w.close("", "dkim");
        }
        if let Some((domain, result)) = &row.spf {
            w.open("", "spf");
            w.text_el("", "domain", domain);
            w.text_el("", "scope", "mfrom");
            w.text_el("", "result", result);
            w.close("", "spf");
        }
        w.close("", "auth_results");
        w.close("", "record");
    }
    w.close("", "feedback");
    w.finish()
}

// --- sending

/// Where a report on `domain` (of the organization `org`) asked for at `to`
/// goes: there, if that's the same organization or the other one agreed
/// (§4), which may name another address on the same host. `None`: nowhere.
/// `tag` reads `rua`, or `ruf` for failure reports (RFC 9991 §5).
async fn destination(auth: &MessageAuthenticator, domain: &str, org: Option<&str>, to: &str, tag: Tag) -> Option<String> {
    let to = crate::util::normalize_address(to)?;
    let host = crate::util::domain_of(&to).to_string();
    if org.is_some() && walk(auth, &host).await.ok().map(|found| organizational_domain(&found, &host)) == org {
        return Some(to);
    }
    let name = format!("{domain}._report._dmarc.{host}");
    if name.len() > 253 {
        return None;
    }
    let rec = tokio::time::timeout(DNS_TIMEOUT, auth.txt_lookup::<DmarcRecord>(format!("{name}."), None::<&NoCache>)).await.ok()?.ok()?;
    let instead: Vec<String> = tag(&rec).iter().filter_map(|u| crate::util::normalize_address(u.uri())).collect();
    if instead.iter().any(|a| crate::util::domain_of(a) != host) {
        return None;
    }
    Some(instead.into_iter().next().unwrap_or(to))
}

type Tag = fn(&DmarcRecord) -> &[Uri];

pub(super) async fn destinations(auth: &MessageAuthenticator, domain: &str, record: &DmarcRecord, tag: Tag) -> Vec<String> {
    let found = walk(auth, domain).await.ok();
    let org = found.as_ref().map(|f| organizational_domain(f, domain));
    let mut out: Vec<String> = vec![];
    for uri in tag(record).iter().take(MAX_DESTINATIONS) {
        if let Some(to) = destination(auth, domain, org, uri.uri(), tag).await.filter(|to| !out.contains(to)) {
            out.push(to);
        }
    }
    out
}

/// The day's rows for `domain`, the most mail first, and the policy last seen.
async fn rows(state: &State, day: &str, domain: &str) -> anyhow::Result<(Vec<(Row, i64)>, Published)> {
    let found = sqlx::query("SELECT data, policy, count, last_seen FROM dmarc_rows WHERE day = $1 AND domain = $2 ORDER BY count DESC, hash")
        .bind(day)
        .bind(domain)
        .fetch_all(&state.db.pool)
        .await?;
    let policy = found.iter().max_by_key(|r| r.get::<i64, _>(3)).map(|r| r.get::<String, _>(1)).unwrap_or_default();
    let mut size = 0;
    let mut out = vec![];
    for r in &found {
        let data: String = r.get(0);
        size += data.len();
        if size > MAX_REPORT_DATA {
            break;
        }
        out.push((serde_json::from_str(&data)?, r.get(2)));
    }
    Ok((out, serde_json::from_str(&policy)?))
}

/// Send the reports for the days before today.
pub async fn send(state: &State) {
    let Some(auth) = &state.resolver else { return };
    let days = match sqlx::query("SELECT DISTINCT day, domain FROM dmarc_rows WHERE day < $1").bind(today()).fetch_all(&state.db.pool).await {
        Ok(r) => r,
        Err(_) => return,
    };
    for r in days {
        let (day, domain): (String, String) = (r.get(0), r.get(1));
        if !already_sent(state, "dmarc", &domain, &day).await {
            // Kept for the next run while DNS doesn't answer.
            let Ok(record) = record_at(auth, &domain).await else { continue };
            let to = match &record {
                Some(r) => tokio::time::timeout(DESTINATIONS_TIMEOUT, destinations(auth, &domain, r, DmarcRecord::rua)).await.unwrap_or_default(),
                None => vec![],
            };
            if !to.is_empty() {
                match rows(state, &day, &domain).await {
                    Ok((rows, policy)) => send_report(state, &day, &domain, &policy, &rows, &to).await,
                    Err(e) => tracing::warn!("DMARC report to {domain} for {day}: {e:#}"),
                }
            }
            mark_sent(state, "dmarc", &domain, &day).await;
        }
        let _g = state.db.wl().await;
        let _ = sqlx::query("DELETE FROM dmarc_rows WHERE day = $1 AND domain = $2").bind(&day).bind(&domain).execute(&state.db.pool).await;
    }
}

async fn send_report(state: &State, day: &str, domain: &str, policy: &Published, rows: &[(Row, i64)], to: &[String]) {
    let (org_name, contact) = org(state);
    let host = state.hostname();
    let (begin, end) = day_bounds(day);
    let report_id = format!("{}.{domain}.{}", day.replace('-', ""), uuid::Uuid::new_v4().simple());
    let xml = to_xml(&Report { org_name: &org_name, email: &contact, report_id: &report_id, begin, end, domain, policy, rows });
    let gz = gzip(xml.as_bytes());
    let filename = format!("{host}!{domain}!{begin}!{end}.xml.gz");
    // §3.5.2: the submitter is a domain name, not the organization's.
    let subject = format!("Report Domain: {domain}\r\n Submitter: {host}\r\n Report-ID: <{report_id}>");
    for d in to {
        let text = format!("DMARC aggregate report for {domain} ({day}) from {org_name}.");
        let mail = report_mail(state, d, &subject, "", &text, "application/gzip", &filename, &gz);
        send_mail_report(state, domain, d, mail).await;
    }
    state.event("info", "reports", &format!("sent DMARC report for {domain} ({day}) to {}", to.join(", ")));
}

#[cfg(test)]
#[path = "dmarc_tests.rs"]
mod tests;
