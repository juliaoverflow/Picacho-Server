//! Automatic certificates (ACME, RFC 8555) with HTTP-01 challenges.
//!
//! Challenges are answered at `/.well-known/acme-challenge/<token>` on the
//! console listeners and on `[tls.acme] http_listen` (port 80). The
//! certificate and key go to `<data_dir>/tls/acme-*.pem` and are swapped
//! into every TLS listener without a restart.
//!
//! Keys are ECDSA P-384 (CNSA 1.0). A server whose key is still an older
//! kind (P-256, RSA) moves to P-384 without breaking DANE ([`next_key`],
//! [`rollover_ready`]): the next key is made ahead and its TLSA record
//! suggested next to the current one (console → DNS records); the key
//! changes at a renewal once DNS no longer pins only the current key, or
//! once the next key's record has been there [`PUBLISHED_FOR`].
use crate::outbound::dane::{self, DnsSecure};
use crate::state::State;
use anyhow::{anyhow, Context, Result};
use instant_acme::{Account, AccountCredentials, AuthorizationStatus, ChallengeType, Identifier, NewAccount, NewOrder, OrderStatus, RetryPolicy};
use rcgen::PublicKeyData;
use std::path::PathBuf;
use std::time::Duration;

/// What certificate keys are made of.
pub static KEY_ALG: &rcgen::SignatureAlgorithm = &rcgen::PKCS_ECDSA_P384_SHA384;
/// How long the next key's TLSA record must have been seen in DNS before
/// the key changes: longer than resolvers keep the old record set (its TTL).
pub const PUBLISHED_FOR: i64 = 2 * 86400;
/// Settings entry: when the next key's TLSA record was first seen.
const SEEN_SETTING: &str = "acme_next_tlsa_seen";

fn next_key_path(cfg: &crate::config::Config) -> PathBuf {
    cfg.data_path("tls/acme-next-key.pem")
}

fn read_key(p: &std::path::Path) -> Option<rcgen::KeyPair> {
    std::fs::read_to_string(p).ok().and_then(|pem| rcgen::KeyPair::from_pem(&pem).ok())
}

/// Whether a key is what new keys are made of.
pub fn is_current_kind(k: &rcgen::KeyPair) -> bool {
    k.algorithm() == KEY_ALG
}

/// The key the next certificate moves to (P-384): made once, kept until it
/// is the current key.
fn next_key(state: &State) -> Result<rcgen::KeyPair> {
    let p = next_key_path(&state.config);
    if let Some(k) = read_key(&p).filter(is_current_kind) {
        return Ok(k);
    }
    let k = rcgen::KeyPair::generate_for(KEY_ALG)?;
    if let Some(d) = p.parent() {
        std::fs::create_dir_all(d)?;
    }
    std::fs::write(&p, k.serialize_pem())?;
    crate::util::restrict_permissions(&p);
    state.event("info", "tls", "made an ECDSA P-384 key for the next certificate; if this MX has DANE, publish the new TLSA record shown under DNS records next to the current one (the key changes once it's been in DNS for two days)");
    Ok(k)
}

/// The SubjectPublicKeyInfo of the key a rollover moves to, while one is
/// under way (the console suggests its TLSA record).
pub fn pending_next_spki(cfg: &crate::config::Config) -> Option<Vec<u8>> {
    read_key(&next_key_path(cfg)).filter(is_current_kind).map(|k| k.subject_public_key_info())
}

/// Whether to change from key `current` to `next` now: DNS (DNSSEC-
/// validated TLSA for `_25._tcp.<host>`) doesn't pin `current` with a
/// DANE-EE key record (3 1 x), or a record for `next` has been seen for
/// `PUBLISHED_FOR`. Records on whole certificates (3 0 x) change at every
/// renewal anyway; trust-anchor records (2 x x) don't depend on this key.
async fn rollover_ready(state: &State, current: &[u8], next: &[u8]) -> Result<bool> {
    let records = match dane::tlsa(&state.hostname()).await {
        DnsSecure::Secure(r) => r,
        DnsSecure::Insecure => return Ok(true),
        DnsSecure::Error(e) => {
            tracing::debug!("acme key rollover: {e}");
            return Ok(false);
        }
    };
    Ok(match rollover_decision(&records, current, next) {
        Rollover::Now => true,
        Rollover::Wait => {
            let _ = state.db.set_setting(SEEN_SETTING, "").await;
            false
        }
        Rollover::Published => {
            let now = crate::util::now();
            match state.db.get_setting(SEEN_SETTING).await?.and_then(|v| v.parse::<i64>().ok()) {
                Some(seen) => now - seen >= PUBLISHED_FOR,
                None => {
                    state.db.set_setting(SEEN_SETTING, &now.to_string()).await?;
                    false
                }
            }
        }
    })
}

/// What DNS says about changing keys.
#[derive(Debug, PartialEq, Eq)]
pub enum Rollover {
    /// Nothing pins the current key.
    Now,
    /// The current key is pinned and the next one isn't published.
    Wait,
    /// Both are published: change once the next one has been for a while.
    Published,
}

pub fn rollover_decision(records: &[dane::Tlsa], current: &[u8], next: &[u8]) -> Rollover {
    let ee = |spki: &[u8]| records.iter().any(|t| t.usage == 3 && dane::matches_spki(t, spki));
    match (ee(current), ee(next)) {
        (false, _) => Rollover::Now,
        (true, false) => Rollover::Wait,
        (true, true) => Rollover::Published,
    }
}

/// The key for the next certificate: the current one while it is P-384
/// (DANE records stay valid), a new P-384 one when there is none, and
/// during a rollover the current one until [`rollover_ready`], then the
/// next one. `true` with a key that replaces the current one.
async fn certificate_key(state: &State) -> Result<(rcgen::KeyPair, bool)> {
    let (_, kp) = crate::tls::acme_paths(&state.config);
    match read_key(&kp) {
        Some(k) if is_current_kind(&k) => Ok((k, false)),
        None => Ok((rcgen::KeyPair::generate_for(KEY_ALG)?, true)),
        Some(k) => {
            let next = next_key(state)?;
            if rollover_ready(state, &k.subject_public_key_info(), &next.subject_public_key_info()).await? {
                Ok((next, true))
            } else {
                Ok((k, false))
            }
        }
    }
}

/// A renewal is due to change to the P-384 key (a rollover under way that
/// DNS now allows).
async fn rollover_due(state: &State) -> bool {
    let (_, kp) = crate::tls::acme_paths(&state.config);
    let Some(current) = read_key(&kp).filter(|k| !is_current_kind(k)) else { return false };
    let Ok(next) = next_key(state) else { return false };
    rollover_ready(state, &current.subject_public_key_info(), &next.subject_public_key_info()).await.unwrap_or(false)
}

/// Names the certificate should cover.
pub async fn wanted_names(state: &State) -> Vec<String> {
    let cfg = state.config.tls.acme.clone().unwrap_or_default();
    let mut names: Vec<String> = if cfg.domains.is_empty() { vec![state.hostname()] } else { cfg.domains.clone() };
    names.iter_mut().for_each(|n| *n = n.trim().trim_end_matches('.').to_ascii_lowercase());
    names.retain(|n| crate::util::valid_domain(n) && n.contains('.') && n != "localhost");
    names.sort();
    names.dedup();
    names
}

async fn account(state: &State) -> Result<Account> {
    let cfg = state.config.tls.acme.clone().unwrap_or_default();
    if let Some(saved) = state.db.get_setting("acme_account").await? {
        if let Ok(creds) = serde_json::from_str::<AccountCredentials>(&saved) {
            if let Ok(a) = Account::builder()?.from_credentials(creds).await {
                return Ok(a);
            }
        }
    }
    let contacts: Vec<String> = cfg.contact.iter().map(|c| if c.starts_with("mailto:") { c.clone() } else { format!("mailto:{c}") }).collect();
    let refs: Vec<&str> = contacts.iter().map(|s| s.as_str()).collect();
    let (acc, creds) = Account::builder()?
        .create(&NewAccount { contact: &refs, terms_of_service_agreed: cfg.accept_terms, only_return_existing: false }, cfg.directory.clone(), None)
        .await
        .context("ACME account registration")?;
    state.db.set_setting("acme_account", &serde_json::to_string(&creds)?).await?;
    Ok(acc)
}

/// Obtain a certificate now.
pub async fn issue(state: &State) -> Result<String> {
    let cfg = state.config.tls.acme.clone().ok_or_else(|| anyhow!("ACME is not configured"))?;
    if !cfg.accept_terms {
        anyhow::bail!("set [tls.acme] accept_terms = true to agree to the CA's terms of service");
    }
    let names = wanted_names(state).await;
    if names.is_empty() {
        anyhow::bail!("no public host names to request a certificate for (set the server host name)");
    }
    let acc = account(state).await?;
    let ids: Vec<Identifier> = names.iter().map(|n| Identifier::Dns(n.clone())).collect();
    let mut order = acc.new_order(&NewOrder::new(&ids)).await.context("ACME new order")?;
    let mut tokens = vec![];
    {
        let mut auths = order.authorizations();
        while let Some(a) = auths.next().await {
            let mut a = a?;
            match a.status {
                AuthorizationStatus::Valid => continue,
                AuthorizationStatus::Pending => {}
                s => anyhow::bail!("authorization is {s:?}"),
            }
            let mut ch = a.challenge(ChallengeType::Http01).ok_or_else(|| anyhow!("the CA offered no HTTP-01 challenge"))?;
            state.acme_tokens.insert(ch.token.clone(), ch.key_authorization().as_str().to_string());
            tokens.push(ch.token.clone());
            ch.set_ready().await?;
        }
    }
    let status = order.poll_ready(&RetryPolicy::default()).await;
    let cleanup = |state: &State| {
        for t in &tokens {
            state.acme_tokens.remove(t);
        }
    };
    let status = match status {
        Ok(s) => s,
        Err(e) => {
            cleanup(state);
            return Err(e.into());
        }
    };
    if status != OrderStatus::Ready {
        cleanup(state);
        anyhow::bail!("order is {status:?}; check that {} resolve here and port 80 reaches this server", names.join(", "));
    }
    // Keep the same key across renewals so DANE TLSA (3 1 1) records stay
    // valid; older kinds move to P-384 when DNS allows (`certificate_key`).
    let (key, replaced) = match certificate_key(state).await {
        Ok(k) => k,
        Err(e) => {
            cleanup(state);
            return Err(e);
        }
    };
    let mut params = rcgen::CertificateParams::new(names.clone())?;
    // rcgen's default subject ("rcgen self signed cert") isn't a host name,
    // and CAs refuse a CSR whose common name isn't one of its names.
    params.distinguished_name = rcgen::DistinguishedName::new();
    params.distinguished_name.push(rcgen::DnType::CommonName, names[0].clone());
    let csr = params.serialize_request(&key)?;
    order.finalize_csr(csr.der()).await?;
    let chain = order.poll_certificate(&RetryPolicy::default()).await?;
    cleanup(state);
    let key_pem = key.serialize_pem();
    let (cp, kp) = crate::tls::acme_paths(&state.config);
    if let Some(d) = cp.parent() {
        std::fs::create_dir_all(d)?;
    }
    std::fs::write(&kp, &key_pem)?;
    crate::util::restrict_permissions(&kp);
    std::fs::write(&cp, &chain)?;
    state.tls.install_pem(&chain, &key_pem)?;
    if replaced {
        // The next key is the current one now.
        let _ = std::fs::remove_file(next_key_path(&state.config));
        let _ = state.db.set_setting(SEEN_SETTING, "").await;
    }
    let msg = format!("installed a new certificate for {}", names.join(", "));
    state.event("info", "tls", &msg);
    Ok(msg)
}

/// Renew when due (or when names changed); checks twice a day. Also
/// reloads `[tls] cert/key` from disk when `watch_files` is set.
pub fn spawn(state: State) {
    crate::util::keep_running("certificate renewal", move || {
        let state = state.clone();
        async move {
            let mut failures = 0u32;
            loop {
                if let Some(cfg) = state.config.tls.acme.clone() {
                    let left = state.tls.expires_in().unwrap_or(-1);
                    let wanted = wanted_names(&state).await;
                    let have = state.tls.names();
                    let names_changed = !wanted.iter().all(|n| have.iter().any(|h| h.eq_ignore_ascii_case(n)));
                    let due = *state.tls.source.read() != "acme" || left < cfg.renew_days * 86400 || names_changed || rollover_due(&state).await;
                    if due {
                        match issue(&state).await {
                            Ok(_) => failures = 0,
                            Err(e) => {
                                failures += 1;
                                state.event("warn", "tls", &format!("certificate renewal failed: {e:#}"));
                            }
                        }
                    }
                } else if state.config.tls.watch_files {
                    match state.tls.reload_if_changed() {
                        Ok(true) => state.event("info", "tls", "reloaded the certificate from disk"),
                        Ok(false) => {}
                        Err(e) => state.event("warn", "tls", &format!("certificate reload failed: {e:#}")),
                    }
                }
                let wait = if state.config.tls.acme.is_some() {
                    // Back off after failures (CA rate limits), else twice a day.
                    if failures > 0 { Duration::from_secs((300u64 << failures.min(6)).min(43_200)) } else { Duration::from_secs(43_200) }
                } else {
                    Duration::from_secs(60)
                };
                tokio::select! {
                    _ = tokio::time::sleep(wait) => {}
                    _ = state.shutdown.cancelled() => return,
                }
            }
        }
    });
}

#[cfg(test)]
#[path = "acme_tests.rs"]
mod tests;
