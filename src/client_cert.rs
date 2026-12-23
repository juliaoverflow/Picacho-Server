//! Verifying TLS client certificates against `[tls] client_ca`, with
//! revocation lists (`[tls] client_crl`) that are replaced while running,
//! and client certificates a reverse proxy forwards (`[web]
//! client_cert_header`).
//!
//! Every listener that asks for a client certificate shares one
//! `ClientVerifier`; its rustls verifier is rebuilt and swapped atomically
//! when a CRL file changes or a CRL URL is downloaded again. CRLs carry the
//! issuing CA's signature, which rustls checks, so they're fetched over
//! plain HTTP too, as CAs publish them.
//!
//! A forwarded certificate has already been shown to be held by the client
//! (the proxy did the handshake), so only the proxy is trusted for that:
//! the chain and its revocation are verified here, as in a handshake.
use crate::config::TlsConfig;
use anyhow::{Context, Result};
use parking_lot::{Mutex, RwLock};
use rustls::client::danger::HandshakeSignatureValid;
use rustls::pki_types::{CertificateDer, CertificateRevocationListDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::WebPkiClientVerifier;
use rustls::{DigitallySignedStruct, DistinguishedName, RootCertStore, SignatureScheme};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

/// Largest CRL taken (file or download).
const MAX_CRL: usize = 32 * 1024 * 1024;
/// Largest forwarded certificate header taken.
const MAX_HEADER: usize = 32 * 1024;
/// Most certificates taken from a forwarded chain.
const MAX_CHAIN: usize = 8;
/// How often CRL URLs are downloaded again.
const REFRESH: Duration = Duration::from_secs(3600);

#[derive(Debug, Clone, PartialEq, Eq)]
enum Source {
    File(PathBuf),
    Url(String),
}

impl Source {
    fn parse(s: &str) -> Self {
        let t = s.trim();
        if t.starts_with("https://") || t.starts_with("http://") {
            Self::Url(t.to_string())
        } else {
            Self::File(PathBuf::from(t))
        }
    }

    fn name(&self) -> String {
        match self {
            Self::File(p) => p.display().to_string(),
            Self::Url(u) => u.clone(),
        }
    }
}

/// The CRLs one source last gave.
#[derive(Debug, Default, Clone)]
struct Loaded {
    crls: Vec<CertificateRevocationListDer<'static>>,
    /// Files: modification time when read.
    mtime: Option<SystemTime>,
    /// The earliest nextUpdate of `crls` (Unix time), read once.
    next_update: Option<i64>,
}

impl Loaded {
    fn new(crls: Vec<CertificateRevocationListDer<'static>>, mtime: Option<SystemTime>) -> Self {
        let next_update = crls.iter().filter_map(next_update).min();
        Self { crls, mtime, next_update }
    }
}

#[derive(Debug)]
pub struct ClientVerifier {
    roots: Arc<RootCertStore>,
    hints: Vec<DistinguishedName>,
    required: bool,
    sources: Vec<Source>,
    loaded: Mutex<Vec<Loaded>>,
    /// The verifier, and whether it holds any CRL (webpki checks no
    /// revocation without one, which `required` must refuse).
    current: RwLock<(Arc<dyn ClientCertVerifier>, bool)>,
    /// Where downloaded CRLs are kept between runs.
    cache_dir: PathBuf,
}

/// PEM CRLs, or one DER CRL; each must parse.
pub fn parse_crls(data: &[u8]) -> Result<Vec<CertificateRevocationListDer<'static>>> {
    anyhow::ensure!(data.len() <= MAX_CRL, "CRL larger than {} MiB", MAX_CRL >> 20);
    let crls: Vec<CertificateRevocationListDer<'static>> = if data.windows(10).any(|w| w == b"-----BEGIN") {
        rustls_pemfile::crls(&mut &data[..]).collect::<Result<_, _>>().context("PEM")?
    } else {
        vec![CertificateRevocationListDer::from(data.to_vec())]
    };
    anyhow::ensure!(!crls.is_empty(), "no CRL found");
    for c in &crls {
        x509_parser::parse_x509_crl(c.as_ref()).map_err(|e| anyhow::anyhow!("not a CRL: {e}"))?;
    }
    Ok(crls)
}

/// A CRL's nextUpdate (Unix time).
fn next_update(crl: &CertificateRevocationListDer<'_>) -> Option<i64> {
    x509_parser::parse_x509_crl(crl.as_ref()).ok().and_then(|(_, c)| c.next_update()).map(|t| t.timestamp())
}

fn mtime(p: &Path) -> Option<SystemTime> {
    std::fs::metadata(p).and_then(|m| m.modified()).ok()
}

impl ClientVerifier {
    /// Reads the CAs and CRL files (and the downloaded CRLs kept from an
    /// earlier run); a CRL file that can't be read is an error.
    pub fn load(cfg: &TlsConfig, ca: &Path, cache_dir: PathBuf) -> Result<Arc<Self>> {
        let mut roots = RootCertStore::empty();
        let pem = std::fs::File::open(ca).with_context(|| format!("open {}", ca.display()))?;
        for c in rustls_pemfile::certs(&mut std::io::BufReader::new(pem)) {
            roots.add(c?).with_context(|| format!("CA certificate in {}", ca.display()))?;
        }
        anyhow::ensure!(!roots.is_empty(), "no CA certificates in {}", ca.display());
        let sources: Vec<Source> = cfg.client_crl.iter().filter(|s| !s.trim().is_empty()).map(|s| Source::parse(s)).collect();
        let mut loaded = Vec::with_capacity(sources.len());
        for s in &sources {
            loaded.push(match s {
                Source::File(p) => {
                    let m = mtime(p);
                    let data = std::fs::read(p).with_context(|| format!("client_crl: open {}", p.display()))?;
                    Loaded::new(parse_crls(&data).with_context(|| format!("client_crl: {}", p.display()))?, m)
                }
                Source::Url(u) => {
                    let crls = std::fs::read(cache_file(&cache_dir, u)).ok().and_then(|d| parse_crls(&d).ok()).unwrap_or_default();
                    Loaded::new(crls, None)
                }
            });
        }
        let roots = Arc::new(roots);
        let hints = roots.subjects();
        let v = Self {
            roots,
            hints,
            required: cfg.client_crl_required,
            sources,
            loaded: Mutex::new(loaded),
            current: RwLock::new((WebPkiClientVerifier::no_client_auth(), false)),
            cache_dir,
        };
        let built = v.build(&v.loaded.lock())?;
        *v.current.write() = built;
        Ok(Arc::new(v))
    }

    fn build(&self, loaded: &[Loaded]) -> Result<(Arc<dyn ClientCertVerifier>, bool)> {
        let crls: Vec<_> = loaded.iter().flat_map(|l| l.crls.iter().cloned()).collect();
        let any = !crls.is_empty();
        let mut b = WebPkiClientVerifier::builder_with_provider(self.roots.clone(), Arc::new(crate::tls::provider(crate::tls::Policy::Standard))).allow_unauthenticated().with_crls(crls);
        if self.required {
            b = b.enforce_revocation_expiration();
        } else {
            b = b.allow_unknown_revocation_status();
        }
        Ok((b.build().map_err(|e| anyhow::anyhow!("client_crl: {e}"))?, any))
    }

    /// Swaps in a verifier with `loaded`, keeping the old one if it fails.
    fn install(&self, loaded: Vec<Loaded>) -> Result<()> {
        let v = self.build(&loaded)?;
        *self.loaded.lock() = loaded;
        *self.current.write() = v;
        Ok(())
    }

    pub fn has_crls(&self) -> bool {
        !self.sources.is_empty()
    }

    pub fn has_urls(&self) -> bool {
        self.sources.iter().any(|s| matches!(s, Source::Url(_)))
    }

    /// Re-reads CRL files that changed: (names reloaded, failures). A file
    /// that can't be read or parsed keeps its old CRLs.
    pub fn reload_files(&self) -> (Vec<String>, Vec<String>) {
        let mut next = self.loaded.lock().clone();
        let (mut done, mut failed) = (vec![], vec![]);
        for (i, s) in self.sources.iter().enumerate() {
            let Source::File(p) = s else { continue };
            let m = mtime(p);
            if m.is_none() || m == next[i].mtime {
                continue;
            }
            match std::fs::read(p).map_err(anyhow::Error::from).and_then(|d| parse_crls(&d)) {
                Ok(crls) => {
                    next[i] = Loaded::new(crls, m);
                    done.push(s.name());
                }
                Err(e) => {
                    // Not again until it changes once more.
                    next[i].mtime = m;
                    failed.push(format!("{}: {e:#}", s.name()));
                }
            }
        }
        if !done.is_empty() {
            if let Err(e) = self.install(next) {
                failed.push(format!("{e:#}"));
                done.clear();
            }
        } else if !failed.is_empty() {
            self.loaded.lock().clone_from(&next);
        }
        (done, failed)
    }

    /// Downloads the CRL URLs (bounded size, with a timeout) and keeps them
    /// in the cache directory. Returns (names fetched, failures). Parsing
    /// and rebuilding the verifier run on blocking threads.
    pub async fn fetch_urls(self: &Arc<Self>, client: &reqwest::Client) -> (Vec<String>, Vec<String>) {
        let mut got = vec![];
        let (mut done, mut failed) = (vec![], vec![]);
        for (i, s) in self.sources.iter().enumerate() {
            let Source::Url(u) = s else { continue };
            let parsed = match download(client, u).await {
                Ok(d) => tokio::task::spawn_blocking(move || parse_crls(&d).map(|c| (c, d))).await.unwrap_or_else(|e| Err(anyhow::anyhow!("{e}"))),
                Err(e) => Err(e),
            };
            match parsed {
                Ok((crls, data)) => {
                    let _ = tokio::fs::create_dir_all(&self.cache_dir).await;
                    if let Err(e) = tokio::fs::write(cache_file(&self.cache_dir, u), &data).await {
                        tracing::warn!("keeping the CRL from {u}: {e}");
                    }
                    got.push((i, crls));
                    done.push(u.clone());
                }
                Err(e) => failed.push(format!("{u}: {e:#}")),
            }
        }
        if !got.is_empty() {
            let mut next = self.loaded.lock().clone();
            for (i, crls) in got {
                next[i] = Loaded::new(crls, None);
            }
            let me = self.clone();
            let installed = tokio::task::spawn_blocking(move || me.install(next)).await.unwrap_or_else(|e| Err(anyhow::anyhow!("{e}")));
            if let Err(e) = installed {
                failed.push(format!("{e:#}"));
                done.clear();
            }
        }
        (done, failed)
    }

    /// The sources whose CRLs are past their nextUpdate.
    pub fn stale_sources(&self) -> Vec<String> {
        let now = crate::util::now();
        let loaded = self.loaded.lock();
        self.sources.iter().zip(loaded.iter()).filter(|(_, l)| l.next_update.is_some_and(|t| t < now)).map(|(s, _)| s.name()).collect()
    }

    /// Verifies a certificate chain (leaf first) as a handshake would:
    /// issued by `client_ca`, valid now, for client authentication, and
    /// not revoked.
    pub fn verify_chain(&self, chain: &[CertificateDer<'_>]) -> bool {
        let Some((leaf, rest)) = chain.split_first() else { return false };
        self.check(leaf, rest, UnixTime::now()).is_ok()
    }

    fn check(&self, leaf: &CertificateDer<'_>, rest: &[CertificateDer<'_>], now: UnixTime) -> Result<ClientCertVerified, rustls::Error> {
        let (v, any) = self.current.read().clone();
        if self.required && !any {
            return Err(rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownRevocationStatus));
        }
        v.verify_client_cert(leaf, rest, now)
    }

    fn inner(&self) -> Arc<dyn ClientCertVerifier> {
        self.current.read().0.clone()
    }
}

fn cache_file(dir: &Path, url: &str) -> PathBuf {
    dir.join(format!("crl-{}.der", &crate::util::sha256_hex(url.as_bytes())[..16]))
}

async fn download(client: &reqwest::Client, url: &str) -> Result<Vec<u8>> {
    let mut r = client.get(url).send().await?.error_for_status()?;
    if r.content_length().is_some_and(|n| n > MAX_CRL as u64) {
        anyhow::bail!("CRL larger than {} MiB", MAX_CRL >> 20);
    }
    let mut out = Vec::new();
    while let Some(chunk) = r.chunk().await? {
        anyhow::ensure!(out.len() + chunk.len() <= MAX_CRL, "CRL larger than {} MiB", MAX_CRL >> 20);
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

impl ClientCertVerifier for ClientVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        false
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &self.hints
    }

    fn verify_client_cert(&self, end_entity: &CertificateDer<'_>, intermediates: &[CertificateDer<'_>], now: UnixTime) -> Result<ClientCertVerified, rustls::Error> {
        self.check(end_entity, intermediates, now)
    }

    fn verify_tls12_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner().verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner().verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner().supported_verify_schemes()
    }
}

/// Keeps the CRLs current: files checked every minute, URLs downloaded
/// every hour (at once on start).
pub fn spawn(state: crate::state::State) {
    let Some(v) = state.tls.client_verifier.clone() else { return };
    if !v.has_crls() {
        return;
    }
    crate::util::keep_running("CRL refresh", move || {
        let state = state.clone();
        let v = v.clone();
        async move {
            let client = reqwest::Client::builder()
                .timeout(Duration::from_secs(60))
                .redirect(reqwest::redirect::Policy::limited(3))
                .user_agent("Picacho-Server")
                .build()
                .ok();
            let mut last_fetch: Option<std::time::Instant> = None;
            let mut warned_stale: Vec<String> = vec![];
            loop {
                let files = v.clone();
                let (done, failed) = tokio::task::spawn_blocking(move || files.reload_files()).await.unwrap_or_default();
                for n in done {
                    state.event("info", "tls", &format!("reloaded the client certificate CRL {n}"));
                }
                for e in failed {
                    state.event("warn", "tls", &format!("client certificate CRL not reloaded: {e}"));
                }
                if v.has_urls() && last_fetch.is_none_or(|t| t.elapsed() >= REFRESH) {
                    if let Some(c) = &client {
                        let (_, failed) = v.fetch_urls(c).await;
                        for e in failed {
                            state.event("warn", "tls", &format!("client certificate CRL not downloaded: {e}"));
                        }
                    }
                    last_fetch = Some(std::time::Instant::now());
                }
                let stale = v.stale_sources();
                for s in stale.iter().filter(|s| !warned_stale.contains(s)) {
                    state.event("warn", "tls", &format!("client certificate CRL {s} is past its next update"));
                }
                warned_stale = stale;
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(60)) => {}
                    _ = state.shutdown.cancelled() => return,
                }
            }
        }
    });
}

// ------------------------------------------------------------------ proxies

fn percent_decode(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let h = std::str::from_utf8(b.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(h, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    Some(out)
}

/// The certificates in PEM text, whatever whitespace stands for its line
/// breaks (spaces, tabs: proxies put PEM on one header line).
fn pem_certs(text: &str) -> Option<Vec<Vec<u8>>> {
    use base64::Engine;
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut out = vec![];
    let mut rest = text;
    while let Some(start) = rest.find(BEGIN) {
        let after = &rest[start + BEGIN.len()..];
        let end = after.find(END)?;
        let body: String = after[..end].chars().filter(|c| !c.is_whitespace()).collect();
        out.push(base64::engine::general_purpose::STANDARD.decode(body).ok()?);
        if out.len() > MAX_CHAIN {
            return None;
        }
        rest = &after[end + END.len()..];
    }
    (!out.is_empty()).then_some(out)
}

/// One Envoy `X-Forwarded-Client-Cert` element's `Chain` (or `Cert`).
fn xfcc(value: &str) -> Option<Vec<Vec<u8>>> {
    // Several elements: proxies in between added theirs, and which one is
    // the client's can't be told safely.
    let mut fields: Vec<(String, String)> = vec![];
    let (mut key, mut val, mut in_key, mut quoted, mut elements) = (String::new(), String::new(), true, false, 1);
    let mut chars = value.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' if !in_key => quoted = !quoted,
            '\\' if quoted => val.push(chars.next()?),
            '=' if in_key => in_key = false,
            ';' | ',' if !quoted => {
                fields.push((std::mem::take(&mut key).trim().to_ascii_lowercase(), std::mem::take(&mut val)));
                in_key = true;
                if c == ',' {
                    elements += 1;
                }
            }
            _ if in_key => key.push(c),
            _ => val.push(c),
        }
    }
    if quoted || elements > 1 {
        return None;
    }
    fields.push((key.trim().to_ascii_lowercase(), val));
    let pick = |k: &str| fields.iter().find(|(f, v)| f == k && !v.is_empty()).map(|(_, v)| v.clone());
    let v = pick("chain").or_else(|| pick("cert"))?;
    pem_certs(&String::from_utf8(percent_decode(&v)?).ok()?)
}

/// The chain (leaf first, DER) in a forwarded client certificate header:
/// URL-encoded or plain PEM (nginx, Apache, HAProxy), base64 DER
/// separated by commas (Traefik, HAProxy `ssl_c_der,base64`), or an Envoy
/// XFCC element. `None` when empty or not understood.
pub fn forwarded_chain(value: &[u8]) -> Option<Vec<Vec<u8>>> {
    use base64::Engine;
    if value.len() > MAX_HEADER {
        return None;
    }
    let v = std::str::from_utf8(value).ok()?.trim();
    if v.is_empty() || v == "(null)" || v == "-" {
        return None;
    }
    let lower = v.to_ascii_lowercase();
    if lower.contains("cert=\"") || lower.contains("chain=\"") || lower.starts_with("hash=") || lower.starts_with("by=") {
        return xfcc(v);
    }
    let text = String::from_utf8(percent_decode(v)?).ok()?;
    if text.contains("-----BEGIN") {
        return pem_certs(&text);
    }
    let mut out = vec![];
    for part in text.split(',') {
        let p: String = part.chars().filter(|c| !c.is_whitespace()).collect();
        if p.is_empty() {
            continue;
        }
        out.push(base64::engine::general_purpose::STANDARD.decode(p).ok()?);
        if out.len() > MAX_CHAIN {
            return None;
        }
    }
    (!out.is_empty()).then_some(out)
}

#[cfg(test)]
#[path = "client_cert_tests.rs"]
mod tests;
