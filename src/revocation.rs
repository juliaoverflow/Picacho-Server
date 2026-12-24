//! Certificate revocation by CRL (RFC 5280 §6.3), for S/MIME signers
//! (src/smime.rs) and BIMI mark certificates (src/bimi.rs).
//!
//! Only a chain that reaches a trusted anchor is looked at, and only the
//! lists its own certificates name (cRLDistributionPoints) are fetched, from
//! public addresses. webpki checks each list: issued and signed by the
//! certificate's issuer, whose key may sign CRLs, and covering the
//! certificate. That's why plain HTTP, which CAs publish them over, will do.
//! Lists past their nextUpdate aren't used. Indirect and delta CRLs, and
//! ones split by reason, aren't read.
//!
//! For S/MIME, certificates that name no list to fetch, or none that could be
//! had, can be asked about by OCSP instead (src/ocsp.rs).
use crate::ocsp::Question;
use crate::smime::{asn1_time, ber, children, Tlv};
use parking_lot::Mutex;
use rustls::pki_types::{CertificateDer, TrustAnchor, UnixTime};
use std::collections::HashMap;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use webpki::{BorrowedCertRevocationList, CertRevocationList, EndEntityCert, RevocationCheckDepth, RevocationOptionsBuilder, UnknownStatusPolicy};
use x509_parser::extensions::{DistributionPointName, GeneralName, ParsedExtension};

/// The largest list fetched, and the most kept of all of them.
const MAX_LIST: usize = 10 * 1024 * 1024;
const MAX_KEPT: usize = 64 * 1024 * 1024;
const MAX_LISTS: usize = 256;
const MAX_VERDICTS: usize = 4096;
/// The most addresses tried for one certificate, and their length.
pub(crate) const MAX_ADDRESSES: usize = 4;
pub(crate) const MAX_ADDRESS: usize = 1024;
const MAX_FETCHES: usize = 4;
/// How long a list, and what it said, is used before it's fetched again.
pub(crate) const REFRESH: Duration = Duration::from_secs(3600);
/// How long an address that failed is left alone.
pub(crate) const RETRY: Duration = Duration::from_secs(120);
const FETCH: Duration = Duration::from_secs(8);
/// How long one certificate's list is waited for, and then an answer by OCSP.
const WAIT: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Good,
    Revoked,
    /// A certificate in the chain doesn't say where to check.
    Unlisted,
    /// A list couldn't be had or read, or a certificate has expired: a CA
    /// may drop those from its lists (RFC 5280 §3.3).
    Unknown,
}

/// A certificate chain, the leaf first. Empty where the leaf is itself
/// trusted, which no list speaks of.
#[derive(Clone, Debug, Default)]
pub struct Chain {
    pub certs: Vec<CertificateDer<'static>>,
    pub anchors: Vec<TrustAnchor<'static>>,
    /// When the chain is valid, Unix seconds (a signature's own time). The
    /// lists are always today's.
    pub at: u64,
}

struct List {
    der: Vec<u8>,
    issuer: Vec<u8>,
    next_update: i64,
}

impl List {
    fn read(der: Vec<u8>) -> Option<List> {
        let list = BorrowedCertRevocationList::from_der(&der).ok().map(CertRevocationList::from)?;
        let issuer = list.issuer().to_vec();
        // TBSCertList (RFC 5280 §5.1): version, signature, issuer,
        // thisUpdate, nextUpdate. webpki keeps nextUpdate to itself.
        let tbs = children(&ber(&der)?.0).into_iter().next()?;
        let next_update = children(&tbs).get(4).and_then(asn1_time)?.timestamp();
        Some(List { der, issuer, next_update })
    }

    fn current(&self) -> bool {
        self.next_update > crate::util::now()
    }
}

// ------------------------------------------------------------------ fetching

#[derive(Default)]
struct Slot {
    list: Option<(Arc<List>, Instant)>,
    failed: Option<Instant>,
}

/// The lists by address. A slot is locked while its list is fetched, so
/// those who need it at the same time share one fetch.
type Slots = HashMap<String, Arc<tokio::sync::Mutex<Slot>>>;

fn slots() -> &'static Mutex<Slots> {
    static SLOTS: OnceLock<Mutex<Slots>> = OnceLock::new();
    SLOTS.get_or_init(Default::default)
}

/// Lets go of the lists fetched longest ago while there are too many, or
/// more than `most` bytes of them.
fn shrink(map: &mut Slots, most: usize) {
    let mut idle: Vec<(Option<Instant>, String, usize)> = map
        .iter()
        .filter_map(|(k, s)| {
            let s = s.try_lock().ok()?;
            let list = s.list.as_ref();
            Some((list.map(|(_, at)| *at).max(s.failed), k.clone(), list.map_or(0, |(l, _)| l.der.len())))
        })
        .collect();
    idle.sort();
    let mut kept: usize = idle.iter().map(|(_, _, n)| n).sum();
    for (_, k, n) in idle {
        if map.len() <= MAX_LISTS && kept <= most {
            break;
        }
        map.remove(&k);
        kept -= n;
    }
}

/// Whether a list may be fetched from here: a host name, at the scheme's own
/// port. What the name resolves to is checked by `PublicOnly`.
fn address_ok(u: &url::Url) -> bool {
    matches!(u.scheme(), "http" | "https") && u.port().is_none() && u.username().is_empty() && u.password().is_none() && matches!(u.host(), Some(url::Host::Domain(d)) if d.contains('.'))
}

fn client() -> Option<&'static reqwest::Client> {
    static CLIENT: OnceLock<Option<reqwest::Client>> = OnceLock::new();
    CLIENT
        .get_or_init(|| {
            reqwest::Client::builder()
                .timeout(FETCH)
                .connect_timeout(Duration::from_secs(4))
                .user_agent(concat!("Picacho-Server/", env!("CARGO_PKG_VERSION")))
                .dns_resolver(Arc::new(crate::bimi::PublicOnly))
                .redirect(reqwest::redirect::Policy::custom(|a| {
                    if a.previous().len() > 3 {
                        a.error("too many redirects")
                    } else if !address_ok(a.url()) {
                        a.error("redirected to an address that isn't allowed")
                    } else {
                        a.follow()
                    }
                }))
                .build()
                .ok()
        })
        .as_ref()
}

/// What's at `address`, or its answer to an OCSP request, up to `most` bytes.
pub(crate) async fn download(address: &str, ocsp: Option<Vec<u8>>, most: usize) -> Result<Vec<u8>, String> {
    static FETCHES: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(MAX_FETCHES);
    let u = url::Url::parse(address).ok().filter(address_ok).ok_or("the address isn't allowed")?;
    let client = client().ok_or("no HTTP client")?;
    let _turn = FETCHES.acquire().await.map_err(|e| e.to_string())?;
    let request = match ocsp {
        // RFC 6960 A.1
        Some(body) => client.post(u).header("content-type", "application/ocsp-request").body(body),
        None => client.get(u),
    };
    let mut r = request.send().await.and_then(|r| r.error_for_status()).map_err(|e| e.without_url().to_string())?;
    let mut body = Vec::new();
    while let Some(chunk) = r.chunk().await.map_err(|e| e.without_url().to_string())? {
        if body.len() + chunk.len() > most {
            return Err("it's too large".into());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

async fn fetch(address: &str) -> Result<List, String> {
    List::read(download(address, None, MAX_LIST).await?).ok_or_else(|| "it isn't a CRL this server reads".into())
}

/// The list at `address`, from memory if it's recent. One that can't be
/// fetched again is used until its nextUpdate.
async fn list(address: &str) -> Option<Arc<List>> {
    let slot = slots().lock().entry(address.to_string()).or_default().clone();
    let mut slot = slot.lock().await;
    let recent = slot.list.as_ref().is_some_and(|(l, at)| at.elapsed() < REFRESH && l.current());
    if !recent && slot.failed.is_none_or(|t| t.elapsed() >= RETRY) {
        // Set first: whoever waits for this may give up on it.
        slot.failed = Some(Instant::now());
        match fetch(address).await {
            Ok(l) => *slot = Slot { list: Some((Arc::new(l), Instant::now())), failed: None },
            Err(e) => tracing::debug!("no CRL from {address}: {e}"),
        }
    }
    let found = slot.list.as_ref().map(|(l, _)| l.clone()).filter(|l| l.current());
    drop(slot);
    shrink(&mut slots().lock(), MAX_KEPT);
    found
}

// ------------------------------------------------------------------ checking

/// The chain was built for its purpose by whoever asks.
struct AnyUsage;

impl webpki::ExtendedKeyUsageValidator for AnyUsage {
    fn validate(&self, _: webpki::KeyPurposeIdIter<'_, '_>) -> Result<(), webpki::Error> {
        Ok(())
    }
}

/// What's asked of a certificate in the chain.
struct Link {
    issuer: Vec<u8>,
    /// Every URI its lists go by, and those of them to fetch.
    names: Vec<String>,
    addresses: Vec<String>,
    /// Asked where no list can be had, if OCSP may be used.
    question: Option<Question>,
    not_after: i64,
}

/// What was learned of a certificate in the chain.
enum Found {
    List(Arc<List>),
    /// By OCSP, good or revoked, and until when (Unix seconds) it holds.
    Answer(Status, i64),
    Nothing,
}

impl Link {
    fn of(cert: &webpki::Cert<'_>) -> Option<Link> {
        let der = cert.der();
        let (_, c) = x509_parser::parse_x509_certificate(&der).ok()?;
        let mut names = vec![];
        for e in c.extensions() {
            let ParsedExtension::CRLDistributionPoints(points) = e.parsed_extension() else { continue };
            for p in points.iter().filter(|p| p.reasons.is_none() && p.crl_issuer.is_none()) {
                let Some(DistributionPointName::FullName(full)) = &p.distribution_point else { continue };
                names.extend(full.iter().filter_map(|n| if let GeneralName::URI(u) = n { Some(u.to_string()) } else { None }));
            }
        }
        let fetched = |u: &&String| u.len() <= MAX_ADDRESS && url::Url::parse(u).is_ok_and(|u| matches!(u.scheme(), "http" | "https"));
        let addresses = names.iter().filter(fetched).take(MAX_ADDRESSES).cloned().collect();
        Some(Link { issuer: cert.issuer().to_vec(), names, addresses, question: None, not_after: c.validity().not_after.timestamp() })
    }

    async fn find(&self) -> Found {
        let listed = async {
            for a in &self.addresses {
                if let Some(l) = list(a).await.filter(|l| l.issuer == self.issuer) {
                    return Some(l);
                }
            }
            None
        };
        if let Ok(Some(l)) = tokio::time::timeout(WAIT, listed).await {
            return Found::List(l);
        }
        let Some(q) = &self.question else { return Found::Nothing };
        // With time of its own: a list out of reach can use up all of the first.
        match tokio::time::timeout(WAIT, q.ask()).await {
            Ok((status, until)) if status != Status::Unknown => Found::Answer(status, until),
            _ => Found::Nothing,
        }
    }

    /// Whether `list`, of the issuer of this authority's certificate, is for
    /// the certificate (RFC 5280 §6.3.3 (b)(2)). webpki uses the same rule,
    /// and has refused lists split by reason, indirect ones and ones for
    /// attribute certificates by now.
    fn covered_by(&self, list: &CertRevocationList<'_>) -> bool {
        let Some(point) = list.issuing_distribution_point() else { return true };
        let Some((point, _)) = ber(point) else { return false };
        let fields = children(&point);
        // onlyContainsUserCerts
        if fields.iter().any(|f| f.tag == 0x81 && f.content != [0]) {
            return false;
        }
        let full = fields.iter().filter(|f| f.tag == 0xa0).flat_map(children).filter(|n| n.tag == 0xa0);
        let uris: Vec<Tlv<'_>> = full.flat_map(|n| children(&n)).filter(|n| n.tag == 0x86).collect();
        self.names.iter().any(|n| uris.iter().any(|u| u.content == n.as_bytes()))
    }
}

impl Chain {
    fn key(&self, ocsp: bool) -> [u8; 32] {
        let mut c = ring::digest::Context::new(&ring::digest::SHA256);
        c.update(&[ocsp as u8]);
        for part in self.certs.iter().map(|c| c.as_ref()).chain(self.anchors.iter().map(|a| a.subject_public_key_info.as_ref())) {
            c.update(&(part.len() as u64).to_be_bytes());
            c.update(part);
        }
        let mut key = [0; 32];
        key.copy_from_slice(c.finish().as_ref());
        key
    }

    fn time(&self) -> UnixTime {
        UnixTime::since_unix_epoch(Duration::from_secs(self.at))
    }

    /// The path from the leaf to one anchor, without the certificates that
    /// aren't on it, and what to ask of each.
    fn path(&self, ocsp: bool) -> Option<(Chain, Vec<Link>)> {
        let leaf = EndEntityCert::try_from(self.certs.first()?).ok()?;
        let path = leaf.verify_for_usage(webpki::ALL_VERIFICATION_ALGS, &self.anchors, &self.certs[1..], self.time(), AnyUsage, None, None).ok()?;
        let certs: Vec<&webpki::Cert<'_>> = std::iter::once(&**path.end_entity()).chain(path.intermediate_certificates()).collect();
        let mut links = certs.iter().map(|c| Link::of(c)).collect::<Option<Vec<_>>>()?;
        let certs: Vec<CertificateDer<'static>> = certs.iter().map(|c| c.der().into_owned()).collect();
        let anchor = path.anchor().to_owned();
        for (i, link) in links.iter_mut().enumerate().filter(|_| ocsp) {
            let issuer = match certs.get(i + 1) {
                Some(c) => webpki::anchor_from_trusted_cert(c).ok()?.to_owned(),
                None => anchor.clone(),
            };
            link.question = Question::of(&certs[i], issuer);
        }
        Some((Chain { certs, anchors: vec![anchor], at: self.at }, links))
    }

    /// What `found`, one for each of `links`, says of a chain `path` gave.
    fn judge(&self, links: &[Link], found: &[Found]) -> Status {
        let Some(leaf) = self.certs.first().and_then(|c| EndEntityCert::try_from(c).ok()) else { return Status::Unknown };
        let read = found.iter().map(|f| if let Found::List(l) = f { BorrowedCertRevocationList::from_der(&l.der).ok().map(CertRevocationList::from) } else { None });
        let read: Vec<Option<CertRevocationList<'_>>> = read.collect();
        let lists: Vec<&CertRevocationList<'_>> = read.iter().flatten().collect();
        let ask = |lists: &[&CertRevocationList<'_>], depth, unknown| {
            let options = RevocationOptionsBuilder::new(lists).ok()?.with_depth(depth).with_status_policy(unknown).build();
            Some(leaf.verify_for_usage(webpki::ALL_VERIFICATION_ALGS, &self.anchors, &self.certs[1..], self.time(), AnyUsage, Some(options), None).map(|_| ()))
        };
        // Each list alone first: trouble with one mustn't hide what another says.
        if found.iter().any(|f| matches!(f, Found::Answer(Status::Revoked, _))) || lists.iter().any(|l| ask(&[*l], RevocationCheckDepth::Chain, UnknownStatusPolicy::Allow) == Some(Err(webpki::Error::CertRevoked))) {
            return Status::Revoked;
        }
        if links.iter().any(|l| l.addresses.is_empty() && l.question.is_none()) {
            return Status::Unlisted;
        }
        if links.iter().any(|l| l.not_after < crate::util::now()) {
            return Status::Unknown;
        }
        let good = if !found.iter().any(|f| matches!(f, Found::Answer(..))) {
            ask(&lists, RevocationCheckDepth::Chain, UnknownStatusPolicy::Deny) == Some(Ok(()))
        } else {
            // webpki knows only of lists, and can want one for the leaf alone
            // or for the whole chain, not for just the authorities. So theirs
            // are judged with unknown ones allowed, which also passes a list
            // for other certificates: `covered_by` tells.
            found.iter().zip(&read).zip(links).enumerate().all(|(i, ((f, list), link))| match (f, list) {
                (Found::Answer(status, _), _) => *status == Status::Good,
                (_, Some(l)) if i == 0 => ask(&[l], RevocationCheckDepth::EndEntity, UnknownStatusPolicy::Deny) == Some(Ok(())),
                (_, Some(l)) => link.covered_by(l) && ask(&[l], RevocationCheckDepth::Chain, UnknownStatusPolicy::Allow) == Some(Ok(())),
                _ => false,
            })
        };
        if good {
            Status::Good
        } else {
            Status::Unknown
        }
    }
}

/// What was found, and until when (Unix seconds) it's believed.
type Verdicts = Mutex<HashMap<[u8; 32], (Status, i64)>>;

fn verdicts() -> &'static Verdicts {
    static VERDICTS: OnceLock<Verdicts> = OnceLock::new();
    VERDICTS.get_or_init(Default::default)
}

/// Whether a certificate in `chain` has been revoked. With `ocsp`, those
/// without a list to be had are asked about.
pub async fn check(chain: Chain, ocsp: bool) -> Status {
    if chain.certs.is_empty() {
        return Status::Good;
    }
    let key = chain.key(ocsp);
    let now = crate::util::now();
    if let Some((status, _)) = verdicts().lock().get(&key).filter(|(_, until)| *until > now) {
        return *status;
    }
    let Ok(Some((path, links))) = tokio::task::spawn_blocking(move || chain.path(ocsp)).await else { return Status::Unknown };
    let found: Vec<Found> = futures::future::join_all(links.iter().map(Link::find)).await;
    let until = found.iter().filter_map(|f| match f {
        Found::List(l) => Some(l.next_update),
        Found::Answer(_, until) => Some(*until),
        Found::Nothing => None,
    });
    let stale = until.min().unwrap_or(i64::MAX);
    let status = tokio::task::spawn_blocking(move || path.judge(&links, &found)).await.unwrap_or(Status::Unknown);
    let keep = if status == Status::Unknown { RETRY } else { REFRESH };
    let mut kept = verdicts().lock();
    if kept.len() >= MAX_VERDICTS {
        kept.retain(|_, (_, until)| *until > now);
        if kept.len() >= MAX_VERDICTS {
            kept.clear();
        }
    }
    kept.insert(key, (status, stale.min(now + keep.as_secs() as i64)));
    status
}

/// Puts a list in memory, as if fetched from `address`.
#[cfg(test)]
pub(crate) fn preload(address: &str, der: Vec<u8>) {
    let slot = Slot { list: List::read(der).map(|l| (Arc::new(l), Instant::now())), failed: Some(Instant::now()) };
    slots().lock().insert(address.to_string(), Arc::new(tokio::sync::Mutex::new(slot)));
}

/// Keeps `address` busy, as a fetch that doesn't end would.
#[cfg(test)]
pub(crate) async fn hold(address: &str) -> impl Sized {
    let slot = slots().lock().entry(address.to_string()).or_default().clone();
    slot.lock_owned().await
}

#[cfg(test)]
#[path = "revocation_tests.rs"]
pub(crate) mod tests;
