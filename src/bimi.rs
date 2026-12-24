//! BIMI (Brand Indicators for Message Identification): the logo a sending
//! domain publishes for its mail at `<selector>._bimi.<domain>`.
//!
//! Two users:
//!
//! - inbound SMTP (`smtp::check_inbound`), and mail received through
//!   Cloudflare Email Routing (`cloudflare::ingest`, [`evaluate_relayed`]),
//!   record the result in the `Authentication-Results` added (`bimi=pass|none|fail|declined|
//!   skipped|temperror`, with `header.d`, `header.selector`,
//!   `policy.authority` and `policy.authority-uri`), following the BIMI
//!   draft (draft-brand-indicators-for-message-identification, §7);
//! - the Domain Health admin API (`GET /api/v1/domains/{id}/dns`) checks a
//!   domain's own record ([`health`]).
//!
//! A record is looked up only for mail that passed DMARC under an enforcing
//! policy (`quarantine` or `reject`, not in test mode), so mail that merely
//! claims a domain never gets a BIMI result. The `BIMI-Selector` header is
//! honored only when a passing DKIM signature aligned with the author domain
//! covers it. The record is looked up at the author domain, then at its
//! organizational domain. A record naming a mark certificate (`a=`) passes
//! only when the certificate (a VMC or CMC) chains to one of the Mark
//! Verifying Authorities' roots in `assets/bimi/roots.pem`, is current, is
//! for BIMI (extended key usage 1.3.6.1.5.5.7.3.31), names the domain,
//! carries an SVG logo, was logged publicly (src/ct.rs) and hasn't been
//! revoked (src/revocation.rs).
//! Self-asserted records (no `a=`) pass with `policy.authority=none`, as the
//! draft has it, so clients can tell them apart. The logo at `l=` is never
//! fetched.
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::ct::{self, Log};
use mail_auth::hickory_resolver::TokioResolver;
use mail_auth::{DkimOutput, DkimResult, DmarcOutput, DmarcResult};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::CertificateDer;
use serde_json::{json, Value};

/// The selector used unless a signed `BIMI-Selector` header names another.
pub const DEFAULT_SELECTOR: &str = "default";
/// id-kp-BrandIndicatorforMessageIdentification (1.3.6.1.5.5.7.3.31), DER.
const EKU_BIMI: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x1f];
const EKU_BIMI_ID: &str = "1.3.6.1.5.5.7.3.31";
/// RFC 3709: id-pe-logotype.
const LOGOTYPE: &str = "1.3.6.1.5.5.7.1.12";
/// The BIMI Group's mark type subject attribute.
const MARK_TYPE: &str = "1.3.6.1.4.1.53087.1.13";
/// The largest certificate chain fetched.
const MAX_CERTIFICATE: usize = 256 * 1024;
/// The most certificates read from a chain.
const MAX_CHAIN: usize = 8;
/// The longest `l=` or `a=` address accepted.
pub const MAX_URI: usize = 1024;
/// The most header bytes searched for `BIMI-Selector` or stripped of
/// receiver-only BIMI headers.
const MAX_HEAD: usize = 256 * 1024;
/// The most BIMI TXT records read at one name.
const MAX_TXT: usize = 16;
/// Certificate results kept, and for how long.
const CACHE_ENTRIES: usize = 1024;
const CACHE_PASS: Duration = Duration::from_secs(3600);
const CACHE_FAIL: Duration = Duration::from_secs(600);
const CACHE_TEMP: Duration = Duration::from_secs(120);
const DNS_TIMEOUT: Duration = Duration::from_secs(8);

/// The roots of the Mark Verifying Authorities.
const ROOTS: &str = include_str!("../assets/bimi/roots.pem");

/// A BIMI assertion record's tags (`v=BIMI1; l=…; a=…`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Record {
    /// `l=`: where the logo (SVG Tiny PS) is published.
    pub location: String,
    /// `a=`: where the mark certificate (PEM) is published.
    pub authority: String,
}

impl Record {
    /// `v=BIMI1; l=; a=;`: the domain declines to publish a logo.
    pub fn declined(&self) -> bool {
        self.location.is_empty() && self.authority.is_empty()
    }
}

/// Parses a BIMI record. `None` unless its first tag is `v=BIMI1`. Strings
/// a TXT record was split into may come joined with spaces, so whitespace is
/// dropped from the values.
pub fn parse_record(text: &str) -> Option<Record> {
    let mut tags = text.split(';').map(str::trim).filter(|t| !t.is_empty());
    let (k, v) = tags.next()?.split_once('=')?;
    if !k.trim().eq_ignore_ascii_case("v") || !v.trim().eq_ignore_ascii_case("BIMI1") {
        return None;
    }
    let mut record = Record::default();
    for tag in tags.take(32) {
        let Some((k, v)) = tag.split_once('=') else { continue };
        let value: String = v.chars().filter(|c| !c.is_whitespace()).collect();
        match k.trim().to_ascii_lowercase().as_str() {
            "l" => record.location = value,
            "a" => record.authority = value,
            _ => {}
        }
    }
    Some(record)
}

/// Whether text is (at first glance) a BIMI record, as TXT lookups are
/// filtered.
fn is_bimi(text: &str) -> bool {
    let t = text.trim_start();
    t.len() >= 7 && t.as_bytes()[..7].eq_ignore_ascii_case(b"v=BIMI1") && t[7..].trim_start().chars().next().is_none_or(|c| c == ';')
}

/// An `https://` address on a host name, of reasonable length, with nothing
/// that would need quoting in a TXT record or header.
fn https_uri(uri: &str) -> Option<url::Url> {
    if uri.is_empty() || uri.len() > MAX_URI || uri.chars().any(|c| c.is_whitespace() || c.is_control() || matches!(c, ';' | '"' | '\\' | ',')) {
        return None;
    }
    let u = url::Url::parse(uri).ok()?;
    if u.scheme() != "https" || !u.username().is_empty() || u.password().is_some() {
        return None;
    }
    match u.host()? {
        url::Host::Domain(d) if d.contains('.') => Some(u),
        _ => None,
    }
}

/// Whether a logo address (`l=`) is one receivers fetch: HTTPS, on a host
/// name, ending in `.svg` (SVG Tiny PS).
pub fn location_valid(uri: &str) -> bool {
    https_uri(uri).is_some_and(|u| u.path().to_ascii_lowercase().ends_with(".svg"))
}

/// Whether a mark certificate address (`a=`) is usable: HTTPS, on a host
/// name.
pub fn authority_valid(uri: &str) -> bool {
    https_uri(uri).is_some()
}

/// A domain name as it may appear in a lookup or a header: lowercase LDH
/// (and `_`) labels.
pub(crate) fn domain_ok(d: &str) -> bool {
    !d.is_empty()
        && d.len() <= 253
        && d.split('.').all(|l| !l.is_empty() && l.len() <= 63 && l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_'))
}

/// Whether a selector is a usable DNS name: one or more labels, 63 octets
/// at most in all.
pub fn selector_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= 63 && s.split('.').all(|l| !l.is_empty() && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'))
}

/// The organizational domain (the registrable domain under the Public
/// Suffix List), when it differs from `domain`.
pub fn org_domain(domain: &str) -> Option<String> {
    let org = psl::domain_str(domain)?;
    (org != domain).then(|| org.to_string())
}

pub(crate) fn same_org(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b) || {
        let a = a.to_ascii_lowercase();
        let b = b.to_ascii_lowercase();
        let oa = psl::domain_str(&a).map(str::to_string);
        oa.is_some() && oa == psl::domain_str(&b).map(str::to_string)
    }
}

// --- DNS

/// A DNS lookup that failed for now (timeout, SERVFAIL, no answer).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DnsTempError;

impl std::fmt::Display for DnsTempError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DNS lookup failed")
    }
}

impl std::error::Error for DnsTempError {}

/// TXT strings at `name` (joined per record). `Err` on a transient failure;
/// nothing for NXDOMAIN or no TXT records.
pub async fn txt(resolver: &TokioResolver, name: &str) -> Result<Vec<String>, DnsTempError> {
    match tokio::time::timeout(DNS_TIMEOUT, resolver.txt_lookup(format!("{}.", name.trim_end_matches('.')))).await {
        Err(_) => Err(DnsTempError),
        Ok(Err(e)) if e.is_no_records_found() || e.is_nx_domain() => Ok(vec![]),
        Ok(Err(_)) => Err(DnsTempError),
        Ok(Ok(l)) => Ok(l
            .answers()
            .iter()
            .filter_map(|rec| match &rec.data {
                mail_auth::hickory_resolver::proto::rr::RData::TXT(t) => Some(t.txt_data.iter().map(|d| String::from_utf8_lossy(d)).collect::<String>()),
                _ => None,
            })
            .take(64)
            .collect()),
    }
}

/// What a BIMI record lookup found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Lookup {
    /// One record, its text, and the domain it was found at.
    Found { record: Record, text: String, at: String },
    /// No record at the domain nor at its organizational domain.
    Missing,
    /// More than one record at `at`: none applies.
    Multiple { at: String },
    /// DNS failed.
    TempError,
}

/// The records among TXT strings: BIMI ones only, at most `MAX_TXT`.
fn bimi_records(texts: Vec<String>) -> Vec<String> {
    texts.into_iter().filter(|t| is_bimi(t)).take(MAX_TXT).collect()
}

/// What a set of TXT strings at one name says.
fn classify(texts: Vec<String>, at: &str) -> Option<Lookup> {
    let mut found = bimi_records(texts);
    match found.len() {
        0 => None,
        1 => {
            let text = found.remove(0);
            let record = parse_record(&text)?;
            Some(Lookup::Found { record, text, at: at.to_string() })
        }
        _ => Some(Lookup::Multiple { at: at.to_string() }),
    }
}

/// Looks up `<selector>._bimi.<domain>`, then at the organizational domain.
pub async fn lookup(resolver: &TokioResolver, selector: &str, domain: &str) -> Lookup {
    let mut candidates = vec![domain.to_string()];
    if let Some(org) = org_domain(domain) {
        candidates.push(org);
    }
    for at in candidates {
        let Ok(texts) = txt(resolver, &format!("{selector}._bimi.{at}")).await else { return Lookup::TempError };
        if let Some(l) = classify(texts, &at) {
            return l;
        }
    }
    Lookup::Missing
}

// --- mark certificates

/// What kind of mark certificate vouches for a logo.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MarkKind {
    /// A Verified Mark Certificate: a registered (or government) trademark.
    Verified,
    /// A Common Mark Certificate: a mark in use, not registered.
    Common,
}

impl MarkKind {
    pub fn as_str(self) -> &'static str {
        match self {
            MarkKind::Verified => "verified",
            MarkKind::Common => "common",
        }
    }
}

/// A mark certificate that checked out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mark {
    pub kind: MarkKind,
    /// The organization it was issued to.
    pub holder: String,
    /// When it expires, Unix seconds.
    pub not_after: i64,
}

/// The result of checking a record's mark certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CertCheck {
    Valid(Mark),
    /// It didn't check out (or the address is unusable).
    Invalid(String),
    /// It couldn't be fetched just now.
    Unavailable(String),
}

fn trust_anchors() -> &'static [rustls::pki_types::TrustAnchor<'static>] {
    static ANCHORS: OnceLock<Vec<rustls::pki_types::TrustAnchor<'static>>> = OnceLock::new();
    ANCHORS.get_or_init(|| {
        CertificateDer::pem_slice_iter(ROOTS.as_bytes())
            .filter_map(Result::ok)
            .filter_map(|der| webpki::anchor_from_trusted_cert(&der).ok().map(|a| a.to_owned()))
            .collect()
    })
}

/// Checks a mark certificate chain (PEM, the certificate first) for
/// `domains` (the author domain and where the record was found) at `now`
/// (Unix seconds), against the authorities' roots.
pub fn verify_chain(pem: &[u8], domains: &[&str], now: u64) -> Result<Mark, String> {
    verify_chain_with(pem, domains, now, trust_anchors(), ct::logs())
}

fn verify_chain_with(pem: &[u8], domains: &[&str], now: u64, anchors: &[rustls::pki_types::TrustAnchor<'_>], logs: &[Log]) -> Result<Mark, String> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(pem).take(MAX_CHAIN + 1).collect::<Result<_, _>>().map_err(|_| "the certificate can't be read")?;
    if certs.len() > MAX_CHAIN {
        return Err("the certificate chain is too long".into());
    }
    let leaf = certs.first().ok_or("the certificate can't be read")?;
    let ee = webpki::EndEntityCert::try_from(leaf).map_err(|e| format!("the certificate can't be read ({e})"))?;
    // The chain, at `now`. Intermediates may carry no extended key usage;
    // the certificate itself must name BIMI (checked below).
    let path = ee.verify_for_usage(
        webpki::ALL_VERIFICATION_ALGS,
        anchors,
        &certs[1..],
        rustls::pki_types::UnixTime::since_unix_epoch(Duration::from_secs(now)),
        webpki::KeyUsage::required_if_present(EKU_BIMI),
        None,
        None,
    )
    .map_err(|e| format!("the certificate isn't vouched for by a Mark Verifying Authority ({e})"))?;
    let (_, parsed) = x509_parser::parse_x509_certificate(leaf).map_err(|_| "the certificate can't be read")?;
    let for_bimi = parsed.extended_key_usage().ok().flatten().is_some_and(|eku| eku.value.other.iter().any(|o| o.to_id_string() == EKU_BIMI_ID));
    if !for_bimi {
        return Err("the certificate isn't for BIMI".into());
    }
    let names: Vec<String> = parsed
        .subject_alternative_name()
        .ok()
        .flatten()
        .map(|san| {
            san.value
                .general_names
                .iter()
                .filter_map(|n| match n {
                    x509_parser::extensions::GeneralName::DNSName(d) => Some(d.trim_end_matches('.').to_ascii_lowercase()),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();
    let names_domain = domains.iter().any(|d| {
        let d = d.to_ascii_lowercase();
        names.iter().any(|n| *n == d || n.strip_suffix(&d).is_some_and(|p| p.ends_with("._bimi.") && selector_ok(&p[..p.len() - 7])))
    });
    if !names_domain {
        return Err("the certificate is for another domain".into());
    }
    let logo = parsed.extensions().iter().find(|e| e.oid.to_id_string() == LOGOTYPE).is_some_and(|e| contains_ci(e.value, b"data:image/svg+xml"));
    if !logo {
        return Err("the certificate carries no logo".into());
    }
    if !ct::proven(leaf, &path.issuer_spki(), logs, now) {
        return Err("no transparency log this server knows vouches for the certificate".into());
    }
    let mut holder = String::new();
    let mut mark_type = String::new();
    for attribute in parsed.subject().iter_attributes() {
        let oid = attribute.attr_type().to_id_string();
        let value = attribute.as_str().unwrap_or_default().chars().filter(|c| !c.is_control()).take(200).collect::<String>();
        if oid == MARK_TYPE {
            mark_type = value;
        } else if oid == "2.5.4.10" && holder.is_empty() {
            holder = value;
        }
    }
    let kind = if matches!(mark_type.trim(), "Prior Use Mark" | "Modified Registered Mark") { MarkKind::Common } else { MarkKind::Verified };
    Ok(Mark { kind, holder, not_after: parsed.validity().not_after.timestamp() })
}

fn contains_ci(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w.eq_ignore_ascii_case(needle))
}

/// A resolver for certificate and CRL fetches that never hands out non-public
/// addresses (so the record can't point the server at its own network,
/// whatever the name resolves to, redirects included). Port 0 leaves the
/// port to the URL.
pub(crate) struct PublicOnly;

impl reqwest::dns::Resolve for PublicOnly {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            let addrs: Vec<SocketAddr> = tokio::time::timeout(DNS_TIMEOUT, tokio::net::lookup_host((host.as_str(), 0)))
                .await
                .map_err(|_| -> Box<dyn std::error::Error + Send + Sync> { "lookup timed out".into() })??
                .filter(|a| crate::util::is_public_ip(a.ip()))
                .collect();
            if addrs.is_empty() {
                return Err("no public address".into());
            }
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

/// Whether a URL names a host by a non-public IP literal (which bypasses
/// the resolver).
fn private_literal(u: &url::Url) -> bool {
    match u.host() {
        Some(url::Host::Ipv4(v)) => !crate::util::is_public_ip(IpAddr::V4(v)),
        Some(url::Host::Ipv6(v)) => !crate::util::is_public_ip(IpAddr::V6(v)),
        Some(url::Host::Domain(_)) => false,
        None => true,
    }
}

fn client() -> Option<&'static reqwest::Client> {
    static CLIENT: OnceLock<Option<reqwest::Client>> = OnceLock::new();
    CLIENT
        .get_or_init(|| {
            reqwest::Client::builder()
                .https_only(true)
                .timeout(Duration::from_secs(10))
                .connect_timeout(Duration::from_secs(5))
                .user_agent(concat!("Picacho-Server/", env!("CARGO_PKG_VERSION"), " (BIMI)"))
                .dns_resolver(Arc::new(PublicOnly))
                .redirect(reqwest::redirect::Policy::custom(|a| {
                    if a.previous().len() >= 3 {
                        a.error("too many redirects")
                    } else if a.url().scheme() != "https" || private_literal(a.url()) {
                        a.error("redirected off the public internet")
                    } else {
                        a.follow()
                    }
                }))
                .build()
                .ok()
        })
        .as_ref()
}

/// Fetches a mark certificate chain: HTTPS, public addresses only, at most
/// `MAX_CERTIFICATE` bytes. `Err(true)` for transient failures.
async fn fetch(uri: &str) -> Result<Vec<u8>, (bool, String)> {
    let u = https_uri(uri).ok_or((false, "the certificate address isn't valid".to_string()))?;
    if private_literal(&u) {
        return Err((false, "the certificate address isn't on the public internet".into()));
    }
    let client = client().ok_or((true, "no HTTP client".to_string()))?;
    let mut resp = client.get(u).send().await.map_err(|e| (true, format!("the certificate couldn't be fetched ({})", e.without_url())))?;
    let status = resp.status();
    if !status.is_success() {
        return Err((status.is_server_error() || status.as_u16() == 429, format!("the certificate couldn't be fetched (HTTP {})", status.as_u16())));
    }
    if resp.content_length().is_some_and(|n| n > MAX_CERTIFICATE as u64) {
        return Err((false, "the certificate is too large".into()));
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| (true, format!("the certificate couldn't be fetched ({})", e.without_url())))? {
        if body.len() + chunk.len() > MAX_CERTIFICATE {
            return Err((false, "the certificate is too large".into()));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

type Cache = parking_lot::Mutex<HashMap<String, (Instant, CertCheck)>>;

fn cache() -> &'static Cache {
    static CACHE: OnceLock<Cache> = OnceLock::new();
    CACHE.get_or_init(Default::default)
}

fn ttl(c: &CertCheck) -> Duration {
    match c {
        CertCheck::Valid(_) => CACHE_PASS,
        CertCheck::Invalid(_) => CACHE_FAIL,
        CertCheck::Unavailable(_) => CACHE_TEMP,
    }
}

fn cache_put(key: String, value: CertCheck) {
    let mut c = cache().lock();
    if c.len() >= CACHE_ENTRIES {
        let now = Instant::now();
        c.retain(|_, (at, v)| now.duration_since(*at) < ttl(v));
        if c.len() >= CACHE_ENTRIES {
            if let Some(oldest) = c.iter().min_by_key(|(_, (at, _))| *at).map(|(k, _)| k.clone()) {
                c.remove(&oldest);
            }
        }
    }
    c.insert(key, (Instant::now(), value));
}

/// Checks of a certificate in progress, so that messages arriving together
/// share one fetch.
type InFlight = parking_lot::Mutex<HashMap<String, Arc<tokio::sync::OnceCell<CertCheck>>>>;

fn in_flight() -> &'static InFlight {
    static IN_FLIGHT: OnceLock<InFlight> = OnceLock::new();
    IN_FLIGHT.get_or_init(Default::default)
}

fn cached(key: &str) -> Option<CertCheck> {
    let c = cache().lock().get(key).filter(|(at, v)| at.elapsed() < ttl(v)).map(|(_, v)| v.clone())?;
    // A cached pass still expires with the certificate.
    match &c {
        CertCheck::Valid(m) if m.not_after <= now() as i64 => None,
        _ => Some(c),
    }
}

/// Checks the mark certificate at `uri` for `domains`. Results are kept a
/// while (an hour when valid), so busy senders don't cost a fetch per
/// message, and concurrent checks of the same certificate share one fetch.
pub async fn certificate(uri: &str, domains: &[&str]) -> CertCheck {
    let key = format!("{uri}\n{}", domains.join(","));
    let uri = uri.to_string();
    let domains: Vec<String> = domains.iter().map(|d| d.to_string()).collect();
    check_once(key, move || async move {
        match fetch(&uri).await {
            Ok(pem) => {
                let d: Vec<&str> = domains.iter().map(String::as_str).collect();
                check_chain(&pem, &d, trust_anchors(), ct::logs()).await
            }
            Err((true, e)) => CertCheck::Unavailable(e),
            Err((false, e)) => CertCheck::Invalid(e),
        }
    })
    .await
}

/// `verify_chain`, and whether the chain has been revoked. The authorities'
/// rules have every certificate name its list, and receivers must check it
/// (draft-fetch-validation-vmc-wchuang §5.1), so a list out of reach is no
/// pass, but no failure of the sender's either.
async fn check_chain(pem: &[u8], domains: &[&str], anchors: &[rustls::pki_types::TrustAnchor<'static>], logs: &[Log]) -> CertCheck {
    use crate::revocation::{check, Chain, Status};
    let at = now();
    let mark = match verify_chain_with(pem, domains, at, anchors, logs) {
        Ok(m) => m,
        Err(e) => return CertCheck::Invalid(e),
    };
    let certs = CertificateDer::pem_slice_iter(pem).filter_map(Result::ok).collect();
    match check(Chain { certs, anchors: anchors.to_vec(), at }, false).await {
        Status::Good => CertCheck::Valid(mark),
        Status::Revoked => CertCheck::Invalid("the certificate has been revoked".into()),
        Status::Unlisted => CertCheck::Invalid("the certificate doesn't say where to check for revocation".into()),
        Status::Unknown => CertCheck::Unavailable("the authority's revocation list couldn't be used".into()),
    }
}

/// The cached result for `key`, else `check`'s, run once however many ask
/// at the same time. If the caller running it gives up (a timeout), another
/// waiting caller runs it.
async fn check_once<F, Fut>(key: String, check: F) -> CertCheck
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = CertCheck>,
{
    if let Some(c) = cached(&key) {
        return c;
    }
    let cell = in_flight().lock().entry(key.clone()).or_default().clone();
    // Leaves the map when the last caller is done (or gave up).
    let _done = Leave { key: &key, cell: &cell };
    cell.get_or_init(|| async {
            // Someone may have finished just before we joined.
            if let Some(c) = cached(&key) {
                return c;
            }
        let r = check().await;
        cache_put(key.clone(), r.clone());
        r
    })
    .await
    .clone()
}

struct Leave<'a> {
    key: &'a str,
    cell: &'a Arc<tokio::sync::OnceCell<CertCheck>>,
}

impl Drop for Leave<'_> {
    fn drop(&mut self) {
        let mut map = in_flight().lock();
        // The map's reference and ours: nobody else is waiting.
        if map.get(self.key).is_some_and(|c| Arc::ptr_eq(c, self.cell)) && Arc::strong_count(self.cell) <= 2 {
            map.remove(self.key);
        }
    }
}

// --- inbound messages

/// The header section of a message: up to (and including) the line end
/// before the first empty line, at most `MAX_HEAD` bytes.
fn head(raw: &[u8]) -> &[u8] {
    let raw = &raw[..raw.len().min(MAX_HEAD)];
    let mut i = 0;
    while i < raw.len() {
        let end = raw[i..].iter().position(|&b| b == b'\n').map(|p| i + p + 1).unwrap_or(raw.len());
        let line = &raw[i..end];
        if line == b"\r\n" || line == b"\n" {
            return &raw[..i];
        }
        i = end;
    }
    raw
}

/// The header fields of a header section, as byte ranges (folded lines
/// included).
fn fields(head: &[u8]) -> Vec<(usize, usize)> {
    let mut out: Vec<(usize, usize)> = Vec::new();
    let mut i = 0;
    while i < head.len() {
        let end = head[i..].iter().position(|&b| b == b'\n').map(|p| i + p + 1).unwrap_or(head.len());
        if matches!(head[i], b' ' | b'\t') {
            if let Some(last) = out.last_mut() {
                last.1 = end;
            }
        } else {
            out.push((i, end));
        }
        i = end;
    }
    out
}

fn field_name(field: &[u8]) -> &[u8] {
    let colon = field.iter().position(|&b| b == b':').unwrap_or(0);
    let name = &field[..colon];
    let trimmed = name.iter().rposition(|b| !b.is_ascii_whitespace()).map(|p| &name[..=p]).unwrap_or(&[]);
    trimmed
}

fn field_value(field: &[u8]) -> String {
    let colon = field.iter().position(|&b| b == b':').map(|p| p + 1).unwrap_or(field.len());
    String::from_utf8_lossy(&field[colon..]).replace(['\r', '\n'], "")
}

/// Removes `BIMI-Location` and `BIMI-Indicator` fields: only the receiving
/// MTA may set them (BIMI draft §7.8), so a sender's must not reach the
/// mailbox. `None` when there were none.
pub fn strip_receiver_headers(raw: &[u8]) -> Option<Vec<u8>> {
    let h = head(raw);
    let fs = fields(h);
    let bad = |f: &(usize, usize)| {
        let n = field_name(&h[f.0..f.1]);
        n.eq_ignore_ascii_case(b"BIMI-Location") || n.eq_ignore_ascii_case(b"BIMI-Indicator")
    };
    without(raw, &fs, bad)
}

/// Removes `Authentication-Results` fields that claim to be this server's
/// (`authserv_id`; RFC 8601 §5). `None` when there were none.
pub fn strip_own_results(raw: &[u8], authserv_id: &str) -> Option<Vec<u8>> {
    let h = head(raw);
    let own = |f: &(usize, usize)| {
        let field = &h[f.0..f.1];
        field_name(field).eq_ignore_ascii_case(b"Authentication-Results") && authserv(&field_value(field)).eq_ignore_ascii_case(authserv_id)
    };
    without(raw, &fields(h), own)
}

/// The authserv-id an `Authentication-Results` value starts with (RFC 8601
/// §2.2): a token or quoted string, comments before it allowed.
fn authserv(value: &str) -> String {
    let mut depth = 0usize;
    let mut quoted = false;
    let mut out = String::new();
    let mut it = value.chars();
    while let Some(c) = it.next() {
        match c {
            '\\' if quoted || depth > 0 => {
                let next = it.next();
                if quoted {
                    out.extend(next);
                }
            }
            '"' if depth == 0 => {
                if quoted {
                    break;
                }
                quoted = true;
            }
            _ if quoted => out.push(c),
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            _ if depth > 0 => {}
            ';' => break,
            c if c.is_whitespace() => {
                if !out.is_empty() {
                    break;
                }
            }
            c => out.push(c),
        }
    }
    out.trim().trim_end_matches('.').to_string()
}

/// `raw` without the header fields `bad` picks; `None` when it picks none.
fn without(raw: &[u8], fs: &[(usize, usize)], bad: impl Fn(&(usize, usize)) -> bool) -> Option<Vec<u8>> {
    if !fs.iter().any(&bad) {
        return None;
    }
    let mut out = Vec::with_capacity(raw.len());
    let mut at = 0;
    for f in fs.iter().filter(|f| bad(f)) {
        out.extend_from_slice(&raw[at..f.0]);
        at = f.1;
    }
    out.extend_from_slice(&raw[at..]);
    Some(out)
}

/// The selector to look up: the `BIMI-Selector` header's (`v=BIMI1;
/// s=…`), when exactly one is present and a passing DKIM signature from the
/// author's organizational domain covers it; otherwise `default`.
pub fn selector(raw: &[u8], dkim: &[DkimOutput<'_>], author: &str) -> String {
    let passing: Vec<(&str, &[String])> = dkim.iter().filter(|d| d.result() == &DkimResult::Pass).filter_map(|d| d.signature()).map(|s| (s.d.as_str(), s.h.as_slice())).collect();
    selector_from(raw, &passing, author)
}

/// `selector`, given the passing DKIM signatures as (`d=`, `h=`).
fn selector_from(raw: &[u8], passing: &[(&str, &[String])], author: &str) -> String {
    let h = head(raw);
    let values: Vec<String> = fields(h).into_iter().filter(|f| field_name(&h[f.0..f.1]).eq_ignore_ascii_case(b"BIMI-Selector")).take(2).map(|f| field_value(&h[f.0..f.1])).collect();
    let [value] = values.as_slice() else { return DEFAULT_SELECTOR.into() };
    let signed = passing.iter().any(|(d, signed)| same_org(d, author) && signed.iter().any(|n| n.eq_ignore_ascii_case("BIMI-Selector")));
    if !signed {
        return DEFAULT_SELECTOR.into();
    }
    let mut tags = value.split(';').map(str::trim).filter(|t| !t.is_empty());
    let version_ok = tags.next().and_then(|t| t.split_once('=')).is_some_and(|(k, v)| k.trim().eq_ignore_ascii_case("v") && v.trim().eq_ignore_ascii_case("BIMI1"));
    if !version_ok {
        return DEFAULT_SELECTOR.into();
    }
    tags.take(8)
        .filter_map(|t| t.split_once('='))
        .find(|(k, _)| k.trim().eq_ignore_ascii_case("s"))
        .map(|(_, v)| v.trim().to_ascii_lowercase())
        .filter(|s| selector_ok(s))
        .unwrap_or_else(|| DEFAULT_SELECTOR.into())
}

/// Whether a message may show its sender's logo: it passed DMARC, and the
/// policy applied (`p=`, or `sp=` for a subdomain) and the record's `p=`
/// both quarantine or reject, not in test mode (`t=y` lowers them).
pub fn dmarc_eligible(dmarc: &DmarcOutput) -> bool {
    eligible(dmarc.result() == DmarcResult::Pass, dmarc.policy(), dmarc.record().map(|r| (r.p, r.t)))
}

/// `dmarc_eligible`, from its parts: whether DMARC passed, the policy
/// applied, and the record's `p=` and `t=`.
fn eligible(passed: bool, applied: mail_auth::dmarc::Policy, record: Option<(mail_auth::dmarc::Policy, bool)>) -> bool {
    use mail_auth::dmarc::Policy;
    let enforcing = |p: Policy| matches!(p, Policy::Quarantine | Policy::Reject);
    passed && enforcing(applied) && record.is_some_and(|(p, test)| !test && enforcing(p))
}

/// A BIMI result (`bimi=` in Authentication-Results).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Pass,
    None,
    Fail,
    Declined,
    Skipped,
    TempError,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Pass => "pass",
            Verdict::None => "none",
            Verdict::Fail => "fail",
            Verdict::Declined => "declined",
            Verdict::Skipped => "skipped",
            Verdict::TempError => "temperror",
        }
    }
}

/// `policy.authority=`: what the mark certificate said.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Authority {
    Pass,
    None,
    Fail,
}

/// The BIMI outcome for one message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    pub verdict: Verdict,
    /// Why, as a comment (fixed text).
    pub reason: &'static str,
    /// `header.d`: where the record was found (else the author domain).
    pub domain: String,
    /// `header.selector`.
    pub selector: String,
    pub authority: Option<Authority>,
    /// `policy.authority-uri`: the record's `a=`.
    pub authority_uri: String,
}

impl Outcome {
    fn new(verdict: Verdict, reason: &'static str, domain: &str, selector: &str) -> Self {
        Outcome { verdict, reason, domain: domain.to_string(), selector: selector.to_string(), authority: None, authority_uri: String::new() }
    }

    /// What follows `bimi=` in Authentication-Results (for
    /// `AuthenticationResults::with_raw_result`). Values not from fixed text
    /// are validated (domain, selector) or quoted (the authority URI, an
    /// `https_uri`).
    pub fn entry(&self) -> String {
        let mut s = self.verdict.as_str().to_string();
        if !self.reason.is_empty() {
            s.push_str(&format!(" ({})", self.reason));
        }
        if domain_ok(&self.domain) {
            s.push_str(&format!(" header.d={}", self.domain));
        }
        if selector_ok(&self.selector) {
            s.push_str(&format!(" header.selector={}", self.selector));
        }
        if let Some(a) = self.authority {
            s.push_str(match a {
                Authority::Pass => " policy.authority=pass",
                Authority::None => " policy.authority=none",
                Authority::Fail => " policy.authority=fail",
            });
            if https_uri(&self.authority_uri).is_some() {
                s.push_str(&format!(" policy.authority-uri=\"{}\"", self.authority_uri));
            }
        }
        s
    }
}

/// An `Authentication-Results` header from `authserv_id` with only a BIMI
/// result, for mail whose other checks were made elsewhere (Cloudflare
/// Email Routing).
pub fn header(authserv_id: &str, outcome: &Outcome) -> String {
    let ar = mail_auth::AuthenticationResults::new(authserv_id).with_raw_result("bimi", &outcome.entry());
    mail_auth::headers::HeaderWriter::to_header(&ar)
}

/// Evaluates BIMI for an inbound message, after DMARC. `dmarc` is `None`
/// when DMARC couldn't be evaluated in time.
pub async fn evaluate(resolver: &TokioResolver, raw: &[u8], dmarc: Option<&DmarcOutput>, dkim: &[DkimOutput<'_>]) -> Outcome {
    let Some(dmarc) = dmarc else {
        return Outcome::new(Verdict::TempError, "DMARC not evaluated", "", "");
    };
    let author = dmarc.domain().trim_end_matches('.').to_ascii_lowercase();
    if !domain_ok(&author) {
        return Outcome::new(Verdict::None, "no author domain", "", "");
    }
    if !dmarc_eligible(dmarc) {
        return Outcome::new(Verdict::Skipped, "DMARC not passed with an enforcing policy", &author, "");
    }
    let sel = selector(raw, dkim, &author);
    let (record, at) = match lookup(resolver, &sel, &author).await {
        Lookup::Found { record, at, .. } => (record, at),
        Lookup::Missing => return Outcome::new(Verdict::None, "no BIMI record", &author, &sel),
        Lookup::Multiple { at } => return Outcome::new(Verdict::Fail, "more than one BIMI record", &at, &sel),
        Lookup::TempError => return Outcome::new(Verdict::TempError, "DNS lookup failed", &author, &sel),
    };
    judge(&record, &at, &author, &sel, |uri, domains| async move { certificate(&uri, &domains.iter().map(String::as_str).collect::<Vec<_>>()).await }).await
}

/// The outcome for a record found at `at`, given a way to check its mark
/// certificate.
async fn judge<F, Fut>(record: &Record, at: &str, author: &str, sel: &str, check: F) -> Outcome
where
    F: FnOnce(String, Vec<String>) -> Fut,
    Fut: std::future::Future<Output = CertCheck>,
{
    if record.declined() {
        return Outcome::new(Verdict::Declined, "the domain declines to publish a logo", at, sel);
    }
    if !location_valid(&record.location) {
        return Outcome::new(Verdict::Fail, "invalid logo location", at, sel);
    }
    let mut out = Outcome::new(Verdict::Pass, "", at, sel);
    if record.authority.is_empty() {
        out.authority = Some(Authority::None);
        return out;
    }
    if !authority_valid(&record.authority) {
        out.verdict = Verdict::Fail;
        out.reason = "invalid certificate location";
        out.authority = Some(Authority::Fail);
        return out;
    }
    out.authority_uri = record.authority.clone();
    let mut domains = vec![author.to_string()];
    if at != author {
        domains.push(at.to_string());
    }
    match check(record.authority.clone(), domains).await {
        CertCheck::Valid(_) => out.authority = Some(Authority::Pass),
        CertCheck::Invalid(_) => {
            out.verdict = Verdict::Fail;
            out.reason = "mark certificate not valid";
            out.authority = Some(Authority::Fail);
        }
        CertCheck::Unavailable(_) => {
            out.verdict = Verdict::TempError;
            out.reason = "mark certificate not checked";
        }
    }
    out
}

/// Evaluates BIMI for mail received through Cloudflare Email Routing, whose
/// SPF and DMARC results (`spf`, `dmarc`: as its Authentication-Results
/// gives them) are for the connection Cloudflare took, not ours. A record
/// is looked up only when Cloudflare found DMARC passed; DKIM and DMARC are
/// then evaluated here too (DKIM, with Cloudflare's SPF result, doesn't
/// depend on the connection), for the policy and the signature that may
/// cover `BIMI-Selector`, and both must pass.
pub async fn evaluate_relayed(auth: &mail_auth::MessageAuthenticator, raw: &[u8], sender: &str, spf: &str, dmarc: &str) -> Outcome {
    use mail_auth::{spf::SpfOutput, SpfResult};
    let Some(msg) = mail_auth::AuthenticatedMessage::parse(raw) else {
        return Outcome::new(Verdict::None, "no author domain", "", "");
    };
    let author = msg.from_addresses().first().and_then(|a| a.rsplit_once('@')).map(|(_, d)| d.trim_end_matches('.').to_ascii_lowercase()).unwrap_or_default();
    if dmarc != "pass" {
        return Outcome::new(Verdict::Skipped, "DMARC not passed with an enforcing policy", &author, "");
    }
    let timeout = Duration::from_secs(10);
    let Ok(dkim) = tokio::time::timeout(timeout, auth.verify_dkim(&msg)).await else {
        return Outcome::new(Verdict::TempError, "DMARC not evaluated", &author, "");
    };
    let mail_from = crate::util::domain_of(sender).to_string();
    let result = match spf {
        "pass" => SpfResult::Pass,
        "fail" => SpfResult::Fail,
        "softfail" => SpfResult::SoftFail,
        "neutral" => SpfResult::Neutral,
        "temperror" => SpfResult::TempError,
        "permerror" => SpfResult::PermError,
        _ => SpfResult::None,
    };
    // No envelope sender (a bounce): nothing for SPF to align.
    let spf = SpfOutput::new(mail_from.clone()).with_result(if mail_from.is_empty() { SpfResult::None } else { result });
    let ours = tokio::time::timeout(timeout, auth.verify_dmarc(mail_auth::dmarc::verify::DmarcParameters::new(&msg, &dkim, &mail_from, &spf))).await.ok();
    evaluate(auth.resolver(), raw, ours.as_ref(), &dkim).await
}

// --- Domain Health

/// Whether a published DMARC record (`v=DMARC1; p=…`) makes the domain
/// eligible for BIMI: `p=` (or, for `subdomain` lookups, `sp=` falling back
/// to `p=`) is quarantine or reject, and it isn't in test mode.
pub fn dmarc_record_enforced(text: &str, subdomain: bool) -> bool {
    let mut p = None;
    let mut sp = None;
    let mut test = false;
    let mut pct100 = true;
    for tag in text.split(';').take(32) {
        let Some((k, v)) = tag.split_once('=') else { continue };
        let v = v.trim().to_ascii_lowercase();
        match k.trim().to_ascii_lowercase().as_str() {
            "p" => p = Some(v),
            "sp" => sp = Some(v),
            "t" => test = v == "y",
            // RFC 7489 records may still carry pct=; BIMI wants 100.
            "pct" => pct100 = v == "100",
            _ => {}
        }
    }
    let enforcing = |x: &Option<String>| matches!(x.as_deref(), Some("quarantine" | "reject"));
    let applied = if subdomain && sp.is_some() { &sp } else { &p };
    !test && pct100 && enforcing(&p) && enforcing(applied)
}

/// The BIMI part of the Domain Health check for `domain`: what's published
/// at `default._bimi.<domain>` (or its organizational domain), whether it's
/// usable, and whether it matches the logo and certificate configured for
/// the domain. `dmarc` is the domain's own published DMARC record.
pub async fn health(resolver: &TokioResolver, domain: &str, dmarc: Option<&str>, logo: &str, cert: &str) -> Value {
    let name = format!("{DEFAULT_SELECTOR}._bimi.{domain}");
    let configured = !logo.is_empty();
    let enforced = match dmarc {
        Some(t) => dmarc_record_enforced(t, false),
        None => match org_domain(domain) {
            Some(org) => txt(resolver, &format!("_dmarc.{org}"))
                .await
                .unwrap_or_default()
                .iter()
                .find(|t| t.starts_with("v=DMARC1"))
                .is_some_and(|t| dmarc_record_enforced(t, true)),
            None => false,
        },
    };
    let mut issues: Vec<String> = Vec::new();
    let mut v = json!({
        "optional": true,
        "name": name,
        "configured": configured,
        "dmarc_enforced": enforced,
        "found": Value::Null,
        "ok": false,
    });
    let (record, text, at) = match lookup(resolver, DEFAULT_SELECTOR, domain).await {
        Lookup::Found { record, text, at } => (record, text, at),
        Lookup::Missing => {
            if configured {
                issues.push(format!("Publish the BIMI record at {name}."));
            }
            v["issues"] = json!(issues);
            return v;
        }
        Lookup::Multiple { at } => {
            issues.push(format!("default._bimi.{at} has more than one BIMI record; receivers ignore them all."));
            v["found_at"] = json!(at);
            v["issues"] = json!(issues);
            return v;
        }
        Lookup::TempError => {
            v["error"] = json!("The DNS lookup failed; try again.");
            v["issues"] = json!(issues);
            return v;
        }
    };
    v["found"] = json!(text);
    v["found_at"] = json!(at);
    v["location"] = json!(record.location);
    v["authority"] = json!(record.authority);
    if record.declined() {
        v["declined"] = json!(true);
        v["ok"] = json!(!configured);
        if configured {
            issues.push("The published record declines BIMI (empty l= and a=).".into());
        }
        v["issues"] = json!(issues);
        return v;
    }
    let loc_ok = location_valid(&record.location);
    let auth_ok = record.authority.is_empty() || authority_valid(&record.authority);
    v["location_valid"] = json!(loc_ok);
    v["authority_valid"] = json!(auth_ok);
    if !loc_ok {
        issues.push("The logo address (l=) must be an https:// URL of an SVG file.".into());
    }
    if !auth_ok {
        issues.push("The certificate address (a=) must be an https:// URL.".into());
    }
    if !enforced {
        issues.push("BIMI needs a DMARC policy of p=quarantine or p=reject (not in test mode).".into());
    }
    let mut cert_ok = true;
    if record.authority.is_empty() {
        v["certificate"] = Value::Null;
        issues.push("No mark certificate (a=): most mailbox providers show logos only with a Verified or Common Mark Certificate.".into());
    } else if auth_ok {
        let mut domains = vec![domain];
        if at != domain {
            domains.push(at.as_str());
        }
        v["certificate"] = match certificate(&record.authority, &domains).await {
            CertCheck::Valid(m) => json!({"ok": true, "kind": m.kind.as_str(), "holder": m.holder, "not_after": m.not_after}),
            CertCheck::Invalid(e) => {
                cert_ok = false;
                issues.push(format!("The mark certificate didn't check out: {e}."));
                json!({"ok": false, "error": e})
            }
            CertCheck::Unavailable(e) => {
                cert_ok = false;
                issues.push(format!("The mark certificate couldn't be checked: {e}."));
                json!({"ok": false, "error": e, "temporary": true})
            }
        };
    }
    if configured {
        let matches = record.location == logo && record.authority == cert;
        v["matches"] = json!(matches);
        if !matches {
            issues.push("The published record differs from the logo and certificate set for this domain.".into());
        }
    }
    let matches = v["matches"].as_bool().unwrap_or(true);
    v["ok"] = json!(loc_ok && auth_ok && enforced && cert_ok && matches);
    v["issues"] = json!(issues);
    v
}

#[cfg(test)]
#[path = "bimi_tests.rs"]
pub(crate) mod tests;
