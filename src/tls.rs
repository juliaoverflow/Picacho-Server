//! TLS for IMAP, SMTP, ManageSieve, the console, JMAP and DAV. The certificate can be
//! replaced while running (ACME renewals, `watch_files`): every listener
//! shares one resolver whose key is swapped atomically.
//!
//! Precedence: an ACME certificate in `<data_dir>/tls/acme-*.pem`, then the
//! configured `[tls] cert/key`, then a generated self-signed certificate.
//!
//! Every TLS connection, in and out, runs on AWS-LC ([`provider`]) and
//! offers post-quantum key exchange first: the hybrid X25519MLKEM768 (ML-KEM
//! of FIPS 203 with X25519, as browsers, Apple's systems and OpenSSL 3.5 do),
//! so what's recorded today can't be decrypted later with a quantum
//! computer. `[crypto] cnsa` narrows the listeners to CNSA's choices.
use crate::config::Config;
use anyhow::{Context, Result};
use parking_lot::RwLock;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio_rustls::TlsAcceptor;

#[derive(Debug)]
pub struct Resolver {
    current: RwLock<Arc<CertifiedKey>>,
}

impl ResolvesServerCert for Resolver {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.current.read().clone())
    }
}

pub struct Tls {
    /// Never asks for a client certificate (MTQP STARTTLS).
    pub acceptor: TlsAcceptor,
    /// For mail listeners: asks for a client certificate when `[tls]
    /// client_ca` is set (SASL EXTERNAL, src/external.rs).
    pub mail_acceptor: TlsAcceptor,
    /// Client certificates are asked for and verified.
    pub client_auth: bool,
    /// For the HTTPS listener: `mail_acceptor` when client certificates are
    /// on and `[web] client_certificates` allows them (JMAP and DAV sign-in,
    /// src/external.rs), otherwise `acceptor`.
    pub web_acceptor: TlsAcceptor,
    /// The HTTPS listener asks for and verifies client certificates.
    pub web_client_auth: bool,
    /// Verifies client certificates (`[tls] client_ca`, with its CRLs),
    /// also those a reverse proxy forwards.
    pub client_verifier: Option<Arc<crate::client_cert::ClientVerifier>>,
    pub self_signed: bool,
    pub cert_path: PathBuf,
    resolver: Arc<Resolver>,
    /// (cert, key) files being served, for change detection.
    files: RwLock<(PathBuf, PathBuf, Option<std::time::SystemTime>)>,
    pub source: RwLock<String>,
    /// `[crypto] cnsa`: certificates swapped in are checked too.
    cnsa: bool,
}

fn load_pair(cert: &Path, key: &Path) -> Result<CertifiedKey> {
    let certs: Vec<CertificateDer<'static>> =
        rustls_pemfile::certs(&mut std::io::BufReader::new(std::fs::File::open(cert).with_context(|| format!("open {}", cert.display()))?))
            .collect::<Result<_, _>>()?;
    let key: PrivateKeyDer<'static> =
        rustls_pemfile::private_key(&mut std::io::BufReader::new(std::fs::File::open(key).with_context(|| format!("open {}", key.display()))?))?
            .context("no private key found")?;
    certified(certs, key)
}

fn certified(certs: Vec<CertificateDer<'static>>, key: PrivateKeyDer<'static>) -> Result<CertifiedKey> {
    if certs.is_empty() {
        anyhow::bail!("no certificates found");
    }
    let signing = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key).map_err(|e| anyhow::anyhow!("unsupported private key: {e}"))?;
    Ok(CertifiedKey::new(certs, signing))
}

/// Which algorithms TLS offers ([`provider`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Policy {
    /// Post-quantum first, classical for peers without ML-KEM.
    Standard,
    /// CNSA 2.0 / 1.0 only (`[crypto] cnsa`).
    Cnsa,
}

/// The policy of this server's listeners.
pub fn policy(cfg: &Config) -> Policy {
    if cfg.crypto.cnsa {
        Policy::Cnsa
    } else {
        Policy::Standard
    }
}

/// The TLS crypto provider (AWS-LC):
/// - `Standard`: key exchange X25519MLKEM768 (hybrid post-quantum),
///   ML-KEM-1024, and the classical X25519, P-384 and P-256 for peers
///   without ML-KEM; rustls' default cipher suites (AES-256-GCM first).
///   Outgoing connections offer them in this order. On listeners rustls
///   ranks them itself (since 0.23.49): post-quantum, then P-384, then the
///   others, and the client's order decides only between equals. A TLS 1.3
///   client that sent no key share for the chosen group is asked for one
///   (HelloRetryRequest), one more round trip.
/// - `Cnsa`: ML-KEM-1024 (CNSA 2.0) or P-384 (CNSA 1.0) key exchange and
///   TLS_AES_256_GCM_SHA384 only, so TLS 1.3 only.
///
/// Signature algorithms aren't narrowed: they check certificates other
/// parties chose (client certificates, the servers this one connects to).
pub fn provider(policy: Policy) -> rustls::crypto::CryptoProvider {
    use rustls::crypto::aws_lc_rs::{self as aws, kx_group as kx};
    let mut p = aws::default_provider();
    match policy {
        Policy::Standard => p.kx_groups = vec![kx::X25519MLKEM768, kx::MLKEM1024, kx::X25519, kx::SECP384R1, kx::SECP256R1],
        Policy::Cnsa => {
            p.kx_groups = vec![kx::MLKEM1024, kx::SECP384R1];
            p.cipher_suites = vec![aws::cipher_suite::TLS13_AES_256_GCM_SHA384];
        }
    }
    p
}

/// Make the standard provider the process default, which the libraries
/// that build their own TLS clients use (HTTP clients, mail relays, ACME).
/// Both AWS-LC and ring are built in (a dependency asks for ring), so
/// rustls wouldn't pick one by itself. Idempotent.
pub fn install_default_provider() {
    let _ = provider(Policy::Standard).install_default();
}

/// What a certificate's public key is, for CNSA (`[crypto] cnsa`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyKind {
    Ec(&'static str),
    Rsa(usize),
    Other(String),
}

impl KeyKind {
    /// CNSA 1.0/2.0 allow ECDSA on P-384 and P-521 (CNSA 1.0) and RSA from
    /// 3072 bits (CNSA 1.0, for certificates).
    pub fn cnsa_ok(&self) -> bool {
        matches!(self, KeyKind::Ec("P-384") | KeyKind::Ec("P-521")) || matches!(self, KeyKind::Rsa(b) if *b >= 3072)
    }
}

impl std::fmt::Display for KeyKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KeyKind::Ec(c) => write!(f, "ECDSA {c}"),
            KeyKind::Rsa(b) => write!(f, "RSA-{b}"),
            KeyKind::Other(o) => write!(f, "{o}"),
        }
    }
}

/// The kind of key a certificate (DER) carries.
pub fn key_kind(cert: &[u8]) -> Option<KeyKind> {
    let (_, c) = x509_parser::parse_x509_certificate(cert).ok()?;
    spki_kind(c.public_key())
}

fn spki_kind(spki: &x509_parser::x509::SubjectPublicKeyInfo<'_>) -> Option<KeyKind> {
    use x509_parser::public_key::PublicKey;
    Some(match spki.parsed().ok()? {
        PublicKey::RSA(r) => KeyKind::Rsa(r.key_size()),
        PublicKey::EC(_) => {
            let curve = spki.algorithm.parameters.as_ref().and_then(|p| p.as_oid().ok()).map(|o| o.to_id_string()).unwrap_or_default();
            KeyKind::Ec(match curve.as_str() {
                "1.2.840.10045.3.1.7" => "P-256",
                "1.3.132.0.34" => "P-384",
                "1.3.132.0.35" => "P-521",
                _ => "unknown curve",
            })
        }
        other => KeyKind::Other(format!("{other:?}").split('(').next().unwrap_or("unknown").to_string()),
    })
}

/// Warn (in the log and the console's events) when CNSA is on and the
/// served certificate's key isn't one it approves.
fn cnsa_check(cnsa: bool, leaf: Option<&CertificateDer<'_>>) {
    if !cnsa {
        return;
    }
    match leaf.and_then(|c| key_kind(c)) {
        Some(k) if k.cnsa_ok() => {}
        Some(k) => tracing::warn!("[crypto] cnsa: the certificate's key is {k}; CNSA wants ECDSA P-384/P-521 or RSA-3072+ (ACME certificates move to P-384 by themselves)"),
        None => tracing::warn!("[crypto] cnsa: the certificate's key type couldn't be read"),
    }
}

fn mtime(p: &Path) -> Option<std::time::SystemTime> {
    std::fs::metadata(p).and_then(|m| m.modified()).ok()
}

pub fn acme_paths(cfg: &Config) -> (PathBuf, PathBuf) {
    (cfg.data_path("tls/acme-cert.pem"), cfg.data_path("tls/acme-key.pem"))
}

pub fn load(cfg: &Config, hostname: &str) -> Result<Tls> {
    install_default_provider();
    let (acme_cert, acme_key) = acme_paths(cfg);
    let (cert_path, key_path, self_signed, source) = if cfg.tls.acme.is_some() && acme_cert.exists() && acme_key.exists() {
        (acme_cert, acme_key, false, "acme".to_string())
    } else {
        match (&cfg.tls.cert, &cfg.tls.key) {
            (Some(c), Some(k)) => (c.clone(), k.clone(), false, "files".to_string()),
            _ => {
                let dir = cfg.data_path("tls");
                std::fs::create_dir_all(&dir)?;
                let c = dir.join("cert.pem");
                let k = dir.join("key.pem");
                if !c.exists() || !k.exists() {
                    let mut names = vec![hostname.to_string(), "localhost".to_string()];
                    names.dedup();
                    // ECDSA P-384 (CNSA 1.0), as ACME certificates are.
                    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384)?;
                    let cert = rcgen::CertificateParams::new(names)?.self_signed(&key)?;
                    std::fs::write(&c, cert.pem())?;
                    std::fs::write(&k, key.serialize_pem())?;
                    crate::util::restrict_permissions(&k);
                    tracing::warn!("generated a self-signed certificate at {}; configure [tls] cert/key or [tls.acme] for production", c.display());
                }
                (c, k, true, "self-signed".to_string())
            }
        }
    };
    let ck = load_pair(&cert_path, &key_path)?;
    cnsa_check(cfg.crypto.cnsa, ck.cert.first());
    let resolver = Arc::new(Resolver { current: RwLock::new(Arc::new(ck)) });
    let policy = policy(cfg);
    // CNSA's one cipher suite is a TLS 1.3 suite.
    let versions: &[&rustls::SupportedProtocolVersion] = match cfg.tls.min_version.as_deref() {
        _ if policy == Policy::Cnsa => &[&rustls::version::TLS13],
        Some("1.3") => &[&rustls::version::TLS13],
        _ => &[&rustls::version::TLS13, &rustls::version::TLS12],
    };
    let provider = Arc::new(provider(policy));
    let builder = || rustls::ServerConfig::builder_with_provider(provider.clone()).with_protocol_versions(versions).context("TLS versions and algorithms");
    let mut sc = builder()?.with_no_client_auth().with_cert_resolver(resolver.clone());
    sc.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec(), b"imap".to_vec(), b"smtp".to_vec(), b"managesieve".to_vec()];
    let sc = Arc::new(sc);
    let client_verifier = match &cfg.tls.client_ca {
        Some(ca) => Some(crate::client_cert::ClientVerifier::load(&cfg.tls, ca, cfg.data_path("tls"))?),
        None => {
            anyhow::ensure!(cfg.tls.client_crl.is_empty(), "[tls] client_crl needs client_ca");
            None
        }
    };
    let (mail_acceptor, client_auth) = match &client_verifier {
        Some(v) => {
            let mut mc = builder()?.with_client_cert_verifier(v.clone()).with_cert_resolver(resolver.clone());
            mc.alpn_protocols = sc.alpn_protocols.clone();
            (TlsAcceptor::from(Arc::new(mc)), true)
        }
        None => (TlsAcceptor::from(sc.clone()), false),
    };
    let web_client_auth = client_auth && cfg.web.client_certificates;
    let web_acceptor = if web_client_auth { mail_acceptor.clone() } else { TlsAcceptor::from(sc.clone()) };
    let m = mtime(&cert_path);
    Ok(Tls {
        acceptor: TlsAcceptor::from(sc),
        mail_acceptor,
        client_auth,
        web_acceptor,
        web_client_auth,
        client_verifier,
        self_signed,
        cert_path: cert_path.clone(),
        resolver,
        files: RwLock::new((cert_path, key_path, m)),
        source: RwLock::new(source),
        cnsa: cfg.crypto.cnsa,
    })
}

impl Tls {
    /// Serve a new certificate from PEM text (ACME).
    pub fn install_pem(&self, chain_pem: &str, key_pem: &str) -> Result<()> {
        let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut chain_pem.as_bytes()).collect::<Result<_, _>>()?;
        let key = rustls_pemfile::private_key(&mut key_pem.as_bytes())?.context("no private key")?;
        let ck = certified(certs, key)?;
        cnsa_check(self.cnsa, ck.cert.first());
        *self.resolver.current.write() = Arc::new(ck);
        *self.source.write() = "acme".into();
        Ok(())
    }

    /// Re-read the certificate files if they changed. Returns true on reload.
    pub fn reload_if_changed(&self) -> Result<bool> {
        let (c, k, old) = self.files.read().clone();
        let now = mtime(&c);
        if now.is_none() || now == old {
            return Ok(false);
        }
        let ck = load_pair(&c, &k)?;
        cnsa_check(self.cnsa, ck.cert.first());
        *self.resolver.current.write() = Arc::new(ck);
        self.files.write().2 = now;
        Ok(true)
    }

    /// Leaf certificate of what's being served.
    pub fn leaf(&self) -> Option<Vec<u8>> {
        self.resolver.current.read().cert.first().map(|c| c.to_vec())
    }

    /// Seconds until the served certificate expires (negative when expired).
    pub fn expires_in(&self) -> Option<i64> {
        let der = self.leaf()?;
        let (_, c) = x509_parser::parse_x509_certificate(&der).ok()?;
        Some(c.validity().not_after.timestamp() - crate::util::now())
    }

    pub fn names(&self) -> Vec<String> {
        let Some(der) = self.leaf() else { return vec![] };
        let Ok((_, c)) = x509_parser::parse_x509_certificate(&der) else { return vec![] };
        let mut out = vec![];
        if let Ok(Some(san)) = c.subject_alternative_name() {
            for n in &san.value.general_names {
                if let x509_parser::extensions::GeneralName::DNSName(d) = n {
                    out.push(d.to_string());
                }
            }
        }
        out
    }
}
