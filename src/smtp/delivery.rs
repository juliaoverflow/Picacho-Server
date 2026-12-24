//! Recipient resolution and delivery of accepted messages: local mailboxes,
//! forwarding (with SRS), per-domain transports and the outbound queue.
use crate::db::Domain;
use crate::state::State;
use crate::util::{domain_of, normalize_address};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Target {
    /// Store in this account (folder decided at delivery).
    Local(i64),
    /// Send out via the queue (direct MX or a routed transport).
    Remote(String),
    /// A domain handled by a transport (relay/webhook domain).
    Transport(String, String),
    /// Held for a downstream Picacho server (relay link).
    Peer(String, String),
}

#[derive(Debug, PartialEq)]
pub enum RcptError {
    NoSuchUser,
    RelayDenied,
    Disabled,
    Temporary,
}

/// Resolve one recipient. `relay_ok` permits remote recipients (the sender
/// authenticated). Forwarding targets from aliases are always allowed.
pub async fn resolve(state: &State, addr: &str, relay_ok: bool) -> Result<Vec<Target>, RcptError> {
    let addr = normalize_address(addr).ok_or(RcptError::NoSuchUser)?;
    // Postmaster must always be accepted (RFC 5321 4.5.1).
    let mut out = BTreeSet::new();
    let domain = state.db.domain_by_name(domain_of(&addr)).await.map_err(|_| RcptError::Temporary)?;
    match domain {
        None => {
            if let Some(orig) = srs_reverse(state, &addr).await {
                // Bounces to forwarded mail go back to the original sender.
                out.insert(Target::Remote(orig));
                return Ok(out.into_iter().collect());
            }
            if relay_ok {
                out.insert(Target::Remote(addr));
                return Ok(out.into_iter().collect());
            }
            return Err(RcptError::RelayDenied);
        }
        Some(d) if !d.active => return Err(RcptError::Disabled),
        Some(d) => expand(state, &addr, &d, &mut out, 0).await?,
    }
    if out.is_empty() {
        return Err(RcptError::NoSuchUser);
    }
    Ok(out.into_iter().collect())
}

fn expand<'a>(
    state: &'a State,
    addr: &'a str,
    domain: &'a Domain,
    out: &'a mut BTreeSet<Target>,
    depth: usize,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), RcptError>> + Send + 'a>> {
    Box::pin(async move {
        if depth > 6 {
            return Ok(());
        }
        if domain.mode == "relay" || domain.mode == "webhook" {
            out.insert(Target::Transport(addr.to_string(), domain.transport.clone()));
            return Ok(());
        }
        if domain.mode == "peer" {
            out.insert(Target::Peer(addr.to_string(), domain.transport.clone()));
            return Ok(());
        }
        // ODMR (RFC 2645): held until the domain's server collects it (ATRN).
        if domain.mode == "odmr" {
            out.insert(Target::Peer(addr.to_string(), crate::odmr::peer_name(&domain.name)));
            return Ok(());
        }
        if let Some(orig) = srs_reverse(state, addr).await {
            out.insert(Target::Remote(orig));
            return Ok(());
        }
        let db = &state.db;
        let tmp = |_| RcptError::Temporary;
        let (local, dom) = addr.rsplit_once('@').unwrap_or((addr, ""));
        let base = local.split_once('+').map(|(b, _)| format!("{b}@{dom}"));
        let candidates: Vec<String> = std::iter::once(addr.to_string()).chain(base).collect();
        for cand in &candidates {
            if let Some(a) = db.alias_by_source(cand).await.map_err(tmp)? {
                if a.active {
                    return add_destinations(state, &a.destination, out, depth).await;
                }
            }
            if let Some(acc) = db.account_by_email(cand).await.map_err(tmp)? {
                if !acc.active {
                    return Err(RcptError::Disabled);
                }
                let fwd: Vec<String> = acc.forward_to.split(',').filter_map(normalize_address).collect();
                if fwd.is_empty() || acc.keep_copy {
                    out.insert(Target::Local(acc.id));
                }
                for f in fwd {
                    out.insert(Target::Remote(f));
                }
                return Ok(());
            }
        }
        if (local.eq_ignore_ascii_case("postmaster") || local.eq_ignore_ascii_case("abuse")) && depth == 0 {
            // Route postmaster/abuse to the first admin when no alias exists.
            if let Ok(accs) = db.list_accounts().await {
                if let Some(admin) = accs.iter().find(|a| a.is_admin() && a.active) {
                    out.insert(Target::Local(admin.id));
                    return Ok(());
                }
            }
        }
        // Catch-all: alias for @domain, then the domain's catch-all field.
        if let Some(a) = db.alias_by_source(&format!("@{dom}")).await.map_err(tmp)? {
            if a.active {
                return add_destinations(state, &a.destination, out, depth).await;
            }
        }
        if !domain.catch_all.trim().is_empty() {
            return add_destinations(state, &domain.catch_all, out, depth).await;
        }
        Err(RcptError::NoSuchUser)
    })
}

async fn add_destinations(state: &State, dests: &str, out: &mut BTreeSet<Target>, depth: usize) -> Result<(), RcptError> {
    for d in dests.split([',', ' ', '\n']).filter_map(normalize_address) {
        match state.db.domain_by_name(domain_of(&d)).await.map_err(|_| RcptError::Temporary)? {
            Some(dom) if dom.active => {
                // Unknown local targets in an alias are skipped, not fatal.
                let _ = expand(state, &d, &dom, out, depth + 1).await;
            }
            _ => {
                out.insert(Target::Remote(d));
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- SRS

pub(crate) async fn srs_secret(state: &State) -> Vec<u8> {
    if let Ok(Some(s)) = state.db.get_setting("srs_secret").await {
        if let Ok(b) = hex::decode(s) {
            return b;
        }
    }
    let s = crate::util::random_bytes::<32>();
    let _ = state.db.set_setting("srs_secret", &hex::encode(s)).await;
    s.to_vec()
}

fn srs_hash(secret: &[u8], ts: &str, domain: &str, local: &str) -> String {
    let mut m = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(secret).unwrap();
    m.update(ts.as_bytes());
    m.update(domain.to_ascii_lowercase().as_bytes());
    m.update(local.as_bytes());
    hex::encode(&m.finalize().into_bytes()[..4])
}

/// Rewrite an envelope sender for forwarding (SRS0) so SPF passes downstream.
pub async fn srs_forward(state: &State, sender: &str) -> String {
    let Some(primary) = state.settings().server.primary_domain.clone() else {
        return sender.to_string();
    };
    let Some((local, domain)) = sender.rsplit_once('@') else { return sender.to_string() };
    if domain.eq_ignore_ascii_case(&primary) || sender.is_empty() {
        return sender.to_string();
    }
    let secret = srs_secret(state).await;
    let ts = format!("{:x}", (crate::util::now() / 86400) % 1024);
    let h = srs_hash(&secret, &ts, domain, local);
    format!("SRS0={h}={ts}={domain}={local}@{primary}")
}

async fn srs_reverse(state: &State, addr: &str) -> Option<String> {
    let (local, _) = addr.rsplit_once('@')?;
    let rest = local.strip_prefix("srs0=").or_else(|| local.strip_prefix("SRS0="))?;
    let mut it = rest.splitn(4, '=');
    let (h, ts, domain, orig_local) = (it.next()?, it.next()?, it.next()?, it.next()?);
    let secret = srs_secret(state).await;
    if srs_hash(&secret, ts, domain, orig_local) != h.to_ascii_lowercase() {
        return None;
    }
    let day = (crate::util::now() / 86400) % 1024;
    let then = i64::from_str_radix(ts, 16).ok()?;
    if (day - then).rem_euclid(1024) > 21 {
        return None;
    }
    Some(format!("{orig_local}@{domain}"))
}

// ---------------------------------------------------------------- DKIM

/// The size of new DKIM keys: RSA-2048, what receivers expect, or RSA-3072
/// under `[crypto] cnsa` (CNSA 1.0's smallest RSA; RFC 8301 has verifiers
/// take up to 4096).
pub fn dkim_bits(cnsa: bool) -> usize {
    if cnsa {
        3072
    } else {
        2048
    }
}

/// Generate an RSA DKIM key of `bits`: (private PKCS#1 DER base64, public base64).
pub fn generate_dkim(bits: usize) -> anyhow::Result<(String, String)> {
    use base64::Engine;
    let pair = mail_auth::dkim::generate::DkimKeyPair::generate_rsa(bits).map_err(|e| anyhow::anyhow!("{e}"))?;
    let b = base64::engine::general_purpose::STANDARD;
    Ok((b.encode(pair.private_key()), b.encode(pair.public_key())))
}

/// An RSA key of `generate_dkim`'s (an RSAPublicKey) as published in `p=`: a
/// SubjectPublicKeyInfo. RFC 6376 §3.6.1 names the former, but its examples
/// hold the latter, and it's all OpenSSL's `d2i_PUBKEY` reads, which
/// verifiers such as OpenDKIM use.
pub fn published_rsa_key(public: &str) -> String {
    use base64::Engine;
    use x509_parser::prelude::FromDer;
    const RSA_ENCRYPTION: [u8; 15] = [0x30, 13, 6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 13, 1, 1, 1, 5, 0];
    fn der(tag: u8, body: &[u8]) -> Vec<u8> {
        let length = body.len().to_be_bytes();
        let length = &length[length.iter().take_while(|b| **b == 0).count()..];
        let long = (body.len() > 127).then_some(0x80 | length.len() as u8);
        [&[tag][..], long.as_slice(), length, body].concat()
    }
    let b = base64::engine::general_purpose::STANDARD;
    match b.decode(public) {
        // One already in this form starts with the algorithm, not a number.
        Ok(key) if x509_parser::x509::SubjectPublicKeyInfo::from_der(&key).is_err() => b.encode(der(0x30, &[&RSA_ENCRYPTION[..], &der(3, &[&[0], &key[..]].concat())].concat())),
        _ => public.to_string(),
    }
}

/// Generate an Ed25519 DKIM key (RFC 8463): (private PKCS#8 DER base64, public
/// base64, the raw key).
pub fn generate_dkim_ed25519() -> anyhow::Result<(String, String)> {
    use base64::Engine;
    let pair = mail_auth::dkim::generate::DkimKeyPair::generate_ed25519().map_err(|e| anyhow::anyhow!("{e}"))?;
    let b = base64::engine::general_purpose::STANDARD;
    Ok((b.encode(pair.private_key()), b.encode(pair.public_key())))
}

type RsaKey = mail_auth::crypto::RsaKey<mail_auth::crypto::Sha256>;

fn rsa_key(d: &Domain) -> anyhow::Result<RsaKey> {
    use base64::Engine;
    let der = base64::engine::general_purpose::STANDARD.decode(&d.dkim_private)?;
    RsaKey::from_key_der(rustls::pki_types::PrivateKeyDer::Pkcs1(der.into())).map_err(|e| anyhow::anyhow!("{e}"))
}

fn ed25519_key(d: &Domain) -> anyhow::Result<mail_auth::crypto::Ed25519Key> {
    use base64::Engine;
    let der = base64::engine::general_purpose::STANDARD.decode(&d.dkim_ed25519_private)?;
    mail_auth::crypto::Ed25519Key::from_pkcs8_der(&der).map_err(|e| anyhow::anyhow!("{e}"))
}

/// The RSA key ARC seals are made with, for a domain (or the primary
/// domain): (key, domain, selector).
pub async fn signing_key(state: &State, domain: Option<&str>) -> Option<(RsaKey, String, String)> {
    let name = match domain {
        Some(d) => d.to_string(),
        None => state.settings().server.primary_domain.clone()?,
    };
    let d = state.db.domain_by_name(&name).await.ok()??;
    if d.dkim_private.is_empty() || d.dkim_selector.is_empty() {
        return None;
    }
    Some((rsa_key(&d).ok()?, d.name, d.dkim_selector))
}

/// The keys `d` signs with and their selectors, RSA first: verifiers that
/// look at one signature only mostly know just RSA. A key that can't be read
/// doesn't keep the other from signing. Ed25519 isn't one of CNSA's.
fn dkim_keys(d: &Domain, cnsa: bool) -> Vec<(mail_auth::crypto::DkimKey, &str)> {
    let mut out: Vec<(mail_auth::crypto::DkimKey, &str)> = vec![];
    if !d.dkim_private.is_empty() && !d.dkim_selector.is_empty() {
        match rsa_key(d) {
            Ok(k) => out.push((k.into(), &d.dkim_selector)),
            Err(e) => tracing::warn!("RSA DKIM key for {}: {e}", d.name),
        }
    }
    if !cnsa && !d.dkim_ed25519_private.is_empty() && !d.dkim_ed25519_selector.is_empty() {
        match ed25519_key(d) {
            Ok(k) => out.push((k.into(), &d.dkim_ed25519_selector)),
            Err(e) => tracing::warn!("Ed25519 DKIM key for {}: {e}", d.name),
        }
    }
    out
}

/// Signed whether present or not, so none can be added later.
const SIGNED: &[&str] = &["From", "To", "Cc", "Subject", "Date", "Message-ID", "Reply-To", "In-Reply-To", "References", "MIME-Version", "Content-Type"];
/// Signed when present only (RFC 8058 §4, RFC 9477 §3.1.4): mailing lists add
/// the first two to mail that passes through them.
const SIGNED_IF_PRESENT: &[&str] = &["List-Unsubscribe", "List-Unsubscribe-Post", "CFBL-Address", "CFBL-Feedback-ID"];

/// Where complaints about a message from `d` go (RFC 9477): an address here
/// that takes mail, and only for the domain's own From (§3.1.1). `None` when
/// the message names one, or has nothing a report could name it by (§3.5).
async fn complaint_address(state: &State, d: &Domain, head: &[u8], has: impl Fn(&str) -> bool) -> Option<String> {
    let local = state.settings().delivery.cfbl_local_part.trim().to_ascii_lowercase();
    // Mail for relayed domains is accepted unseen, and may bounce later.
    if local.is_empty() || d.mode != "local" || !d.name.is_ascii() || has("CFBL-Address") || !(has("Message-ID") || has("CFBL-Feedback-ID")) {
        return None;
    }
    if domain_of(&crate::dav::imip::author_of(head)?) != d.name {
        return None;
    }
    let addr = format!("{local}@{}", d.name);
    resolve(state, &addr, false).await.ok()?;
    Some(addr)
}

/// Prepend a DKIM-Signature for each of the sender's domain's keys, and
/// before that the address for complaints.
pub async fn dkim_sign(state: &State, sender_domain: &str, raw: Vec<u8>) -> Vec<u8> {
    if !state.settings().delivery.dkim_sign {
        return raw;
    }
    let Ok(Some(d)) = state.db.domain_by_name(sender_domain).await else { return raw };
    let keys = dkim_keys(&d, state.config.crypto.cnsa);
    if keys.is_empty() {
        return raw;
    }
    let head = &raw[..crate::submit::header_end(&raw)];
    let fields = crate::mime::parse(head).fields;
    let has = |name: &str| fields.iter().any(|f| f.name.eq_ignore_ascii_case(name));
    let cfbl = complaint_address(state, &d, head, has).await;
    let names: Vec<&str> = SIGNED.iter().chain(SIGNED_IF_PRESENT.iter().filter(|n| has(n) || (cfbl.is_some() && **n == "CFBL-Address"))).copied().collect();
    let mut message = cfbl.map(|a| format!("CFBL-Address: {a}; report=arf\r\n")).unwrap_or_default().into_bytes();
    message.extend_from_slice(&raw);
    let mut signatures = Vec::new();
    for (key, selector) in keys {
        match mail_auth::dkim::DkimSigner::from_key(key).domain(&d.name).selector(selector).headers(names.iter().copied()).sign(&message) {
            Ok(s) => signatures.extend_from_slice(mail_auth::headers::HeaderWriter::to_header(&s).as_bytes()),
            Err(e) => tracing::warn!("dkim signing for {sender_domain} with {selector} failed: {e}"),
        }
    }
    if signatures.is_empty() {
        return raw;
    }
    signatures.append(&mut message);
    signatures
}

#[cfg(test)]
#[path = "delivery_tests.rs"]
mod tests;
