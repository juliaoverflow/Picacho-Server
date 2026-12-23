//! SASL SCRAM (RFC 5802): SCRAM-SHA-256 (RFC 7677), SCRAM-SHA-512
//! (draft-melnikov-scram-sha-512) and SCRAM-SHA-1, each also as -PLUS with
//! the TLS channel bindings `tls-exporter` (RFC 9266, TLS 1.3) and
//! `tls-server-end-point` (RFC 5929), for IMAP, SMTP submission, POP3 and
//! ManageSieve: the password never crosses the wire, the server proves it
//! knows it too, and with -PLUS the exchange can't be relayed onto another
//! TLS connection.
//!
//! SCRAM needs keys derived from the password itself, which the argon2
//! hash can't give. They're derived whenever the password is known: when
//! it's set or changed, and on each successful plaintext sign-in (so
//! accounts from before this existed get them by signing in once). App
//! passwords get theirs when they're created. Each account has one salt,
//! shared by its password and app passwords, so one exchange can try all
//! of them. Keys of each hash are kept apart: SHA-256's under the
//! credential's name (`password`, `token:<id>`), the others with a suffix
//! (`password@sha512`, `token:<id>@sha1`).
//!
//! Clients prove a prepared password: RFC 8265's OpaqueString, or SASLprep
//! as RFC 5802 has it (src/precis.rs). The keys under a credential's name
//! are of the form its argon2 hash was made from; where the prepared forms
//! differ from that, their keys are kept too (`password@opaque`,
//! `password@saslprep@sha512`), and any of them signs in.
//!
//! Mail apps that see a SCRAM mechanism use it instead of PLAIN, so each
//! is offered only where it will work (`security.scram`): `auto` (the
//! default) offers a hash once every account with a password, and every
//! app password, has its keys, no directory (LDAP) checks mail passwords
//! and no account is zero-access; `on` always offers SHA-256 (and the
//! others once complete); `off` never. -PLUS variants are offered on TLS
//! connections this server terminates itself.
use crate::db::{Account, Db};
use crate::state::State;
use anyhow::Result;
use base64::Engine;
use sqlx::Row;
use std::net::IpAddr;

pub const ITERATIONS: u32 = 4096;

fn b64() -> base64::engine::GeneralPurpose {
    base64::engine::general_purpose::STANDARD
}

/// The hash a SCRAM mechanism is built on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hash {
    Sha1,
    Sha256,
    Sha512,
}

impl Hash {
    pub const ALL: [Hash; 3] = [Hash::Sha512, Hash::Sha256, Hash::Sha1];
    fn len(self) -> usize {
        match self {
            Hash::Sha1 => 20,
            Hash::Sha256 => 32,
            Hash::Sha512 => 64,
        }
    }
    fn name(self) -> &'static str {
        match self {
            Hash::Sha1 => "SCRAM-SHA-1",
            Hash::Sha256 => "SCRAM-SHA-256",
            Hash::Sha512 => "SCRAM-SHA-512",
        }
    }
    /// The suffix of this hash's credential names.
    fn suffix(self) -> &'static str {
        match self {
            Hash::Sha1 => "@sha1",
            Hash::Sha256 => "",
            Hash::Sha512 => "@sha512",
        }
    }
    fn bit(self) -> u8 {
        match self {
            Hash::Sha1 => 1,
            Hash::Sha256 => 2,
            Hash::Sha512 => 4,
        }
    }
    fn hmac(self, key: &[u8], data: &[u8]) -> Vec<u8> {
        let alg = match self {
            Hash::Sha1 => ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
            Hash::Sha256 => ring::hmac::HMAC_SHA256,
            Hash::Sha512 => ring::hmac::HMAC_SHA512,
        };
        ring::hmac::sign(&ring::hmac::Key::new(alg, key), data).as_ref().to_vec()
    }
    fn digest(self, data: &[u8]) -> Vec<u8> {
        let alg = match self {
            Hash::Sha1 => &ring::digest::SHA1_FOR_LEGACY_USE_ONLY,
            Hash::Sha256 => &ring::digest::SHA256,
            Hash::Sha512 => &ring::digest::SHA512,
        };
        ring::digest::digest(alg, data).as_ref().to_vec()
    }
    fn hi(self, password: &[u8], salt: &[u8], iterations: u32) -> Vec<u8> {
        let alg = match self {
            Hash::Sha1 => ring::pbkdf2::PBKDF2_HMAC_SHA1,
            Hash::Sha256 => ring::pbkdf2::PBKDF2_HMAC_SHA256,
            Hash::Sha512 => ring::pbkdf2::PBKDF2_HMAC_SHA512,
        };
        let mut out = vec![0u8; self.len()];
        ring::pbkdf2::derive(alg, std::num::NonZeroU32::new(iterations.max(1)).unwrap(), salt, password, &mut out);
        out
    }
}

/// The suffixes of a prepared password's credential names, before the hash's.
const OPAQUE: &str = "@opaque";
const SASLPREP: &str = "@saslprep";

/// A credential's own name and the hash its keys are of.
fn parse_cred(name: &str) -> (&str, Hash) {
    let (name, hash) = match (name.strip_suffix(Hash::Sha1.suffix()), name.strip_suffix(Hash::Sha512.suffix())) {
        (Some(n), _) => (n, Hash::Sha1),
        (_, Some(n)) => (n, Hash::Sha512),
        _ => (name, Hash::Sha256),
    };
    (name.strip_suffix(OPAQUE).or_else(|| name.strip_suffix(SASLPREP)).unwrap_or(name), hash)
}

/// A SCRAM mechanism: its hash, and whether it binds the TLS channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mech {
    pub hash: Hash,
    pub plus: bool,
}

impl Mech {
    pub fn parse(name: &str) -> Option<Mech> {
        let n = name.to_ascii_uppercase();
        let (base, plus) = match n.strip_suffix("-PLUS") {
            Some(b) => (b.to_string(), true),
            None => (n, false),
        };
        Hash::ALL.into_iter().find(|h| h.name() == base).map(|hash| Mech { hash, plus })
    }
}

/// Which SCRAM hashes a session offers (see the module's note).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Offer(u8);

impl Offer {
    pub fn any(self) -> bool {
        self.0 != 0
    }
    pub fn has(self, h: Hash) -> bool {
        self.0 & h.bit() != 0
    }
    /// The mechanism names to advertise, best first; -PLUS only on TLS
    /// this server terminates (with a certificate to bind to).
    pub fn names(self, state: &State, tls: bool) -> Vec<String> {
        let plus = tls && channel_binding(state).is_some();
        let mut out = vec![];
        if plus {
            out.extend(Hash::ALL.into_iter().filter(|h| self.has(*h)).map(|h| format!("{}-PLUS", h.name())));
        }
        out.extend(Hash::ALL.into_iter().filter(|h| self.has(*h)).map(|h| h.name().to_string()));
        out
    }
    /// The offered mechanism a client named, if any.
    pub fn mech(self, state: &State, name: &str, tls: bool) -> Option<Mech> {
        let m = Mech::parse(name)?;
        (self.has(m.hash) && (!m.plus || tls && channel_binding(state).is_some())).then_some(m)
    }
}

/// The `tls-server-end-point` channel binding (RFC 5929 4.1): the hash of
/// the server's certificate, with the hash of its signature algorithm
/// (SHA-256 for MD5 and SHA-1, and where the algorithm names none).
pub fn channel_binding(state: &State) -> Option<Vec<u8>> {
    let der = state.tls.leaf()?;
    Some(end_point(&der))
}

fn end_point(der: &[u8]) -> Vec<u8> {
    use x509_parser::prelude::FromDer;
    let oid = x509_parser::certificate::X509Certificate::from_der(der).ok().map(|(_, c)| c.signature_algorithm.algorithm.to_id_string()).unwrap_or_default();
    let alg = match oid.as_str() {
        // sha384WithRSAEncryption, ecdsa-with-SHA384
        "1.2.840.113549.1.1.12" | "1.2.840.10045.4.3.3" => &ring::digest::SHA384,
        // sha512WithRSAEncryption, ecdsa-with-SHA512
        "1.2.840.113549.1.1.13" | "1.2.840.10045.4.3.4" => &ring::digest::SHA512,
        _ => &ring::digest::SHA256,
    };
    ring::digest::digest(alg, der).as_ref().to_vec()
}

/// (StoredKey, ServerKey) for a password (RFC 5802 3).
pub fn keys(hash: Hash, password: &str, salt: &[u8], iterations: u32) -> (Vec<u8>, Vec<u8>) {
    let salted = hash.hi(password.as_bytes(), salt, iterations);
    let client_key = hash.hmac(&salted, b"Client Key");
    let stored = hash.digest(&client_key);
    let server = hash.hmac(&salted, b"Server Key");
    (stored, server)
}

impl Db {
    /// The account's SCRAM salt and iteration count, made on first use.
    pub async fn scram_salt(&self, account_id: i64) -> Result<(Vec<u8>, u32)> {
        if let Some(r) = sqlx::query("SELECT salt, iterations FROM scram_salts WHERE account_id = $1").bind(account_id).fetch_optional(&self.pool).await? {
            let salt: String = r.get(0);
            let it: i64 = r.get(1);
            return Ok((hex::decode(salt).unwrap_or_default(), it as u32));
        }
        let salt = crate::util::random_bytes::<16>().to_vec();
        let _g = self.wl().await;
        sqlx::query("INSERT INTO scram_salts (account_id, salt, iterations) VALUES ($1, $2, $3) ON CONFLICT (account_id) DO NOTHING")
            .bind(account_id)
            .bind(hex::encode(&salt))
            .bind(ITERATIONS as i64)
            .execute(&self.pool)
            .await?;
        drop(_g);
        let r = sqlx::query("SELECT salt, iterations FROM scram_salts WHERE account_id = $1").bind(account_id).fetch_one(&self.pool).await?;
        let s: String = r.get(0);
        let it: i64 = r.get(1);
        Ok((hex::decode(s).unwrap_or_default(), it as u32))
    }

    /// Credentials: (name, StoredKey, ServerKey); name is `password` or
    /// `token:<id>`, with a hash suffix but for SHA-256 (see the module).
    pub async fn scram_credentials(&self, account_id: i64) -> Result<Vec<(String, Vec<u8>, Vec<u8>)>> {
        let rows = sqlx::query("SELECT cred, stored_key, server_key FROM scram_credentials WHERE account_id = $1").bind(account_id).fetch_all(&self.pool).await?;
        Ok(rows
            .iter()
            .filter_map(|r| {
                let st = hex::decode(r.get::<String, _>(1)).ok()?;
                let sv = hex::decode(r.get::<String, _>(2)).ok()?;
                Some((r.get::<String, _>(0), st, sv))
            })
            .collect())
    }

    pub async fn set_scram_credential(&self, account_id: i64, cred: &str, stored: &[u8], server: &[u8]) -> Result<()> {
        let _g = self.wl().await;
        sqlx::query(
            "INSERT INTO scram_credentials (account_id, cred, stored_key, server_key) VALUES ($1, $2, $3, $4)
             ON CONFLICT (account_id, cred) DO UPDATE SET stored_key = excluded.stored_key, server_key = excluded.server_key",
        )
        .bind(account_id)
        .bind(cred)
        .bind(hex::encode(stored))
        .bind(hex::encode(server))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn delete_scram_key(&self, account_id: i64, name: &str) -> Result<()> {
        let _g = self.wl().await;
        sqlx::query("DELETE FROM scram_credentials WHERE account_id = $1 AND cred = $2").bind(account_id).bind(name).execute(&self.pool).await?;
        Ok(())
    }

    pub async fn delete_scram_credential(&self, account_id: i64, cred: &str) -> Result<()> {
        let _g = self.wl().await;
        // The credential under every form and hash.
        sqlx::query("DELETE FROM scram_credentials WHERE account_id = $1 AND (cred = $2 OR cred LIKE $3)")
            .bind(account_id)
            .bind(cred)
            .bind(format!("{cred}@%"))
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Whether every account with a password and every app password has
    /// keys for `hash`.
    async fn scram_complete(&self, hash: Hash) -> Result<bool> {
        let missing_pw: i64 = sqlx::query(
            "SELECT COUNT(*) FROM accounts a WHERE a.active = 1 AND a.password_hash LIKE '$argon2%'
             AND NOT EXISTS (SELECT 1 FROM scram_credentials c WHERE c.account_id = a.id AND c.cred = $1)",
        )
        .bind(format!("password{}", hash.suffix()))
        .fetch_one(&self.pool)
        .await?
        .get(0);
        if missing_pw > 0 {
            return Ok(false);
        }
        let tokens = sqlx::query("SELECT id, account_id, scopes, expires_at FROM api_tokens").fetch_all(&self.pool).await?;
        let now = crate::util::now();
        for t in tokens {
            let id: i64 = t.get(0);
            let acc: i64 = t.get(1);
            let scopes: String = t.get(2);
            let exp: Option<i64> = t.get(3);
            if exp.is_some_and(|e| e < now) {
                continue;
            }
            let mail = ["imap", "imap:read", "smtp", "mail", "sieve"].iter().any(|s| scopes.split([',', ' ']).any(|x| x == *s));
            if !mail {
                continue;
            }
            let n: i64 = sqlx::query("SELECT COUNT(*) FROM scram_credentials WHERE account_id = $1 AND cred = $2")
                .bind(acc)
                .bind(format!("token:{id}{}", hash.suffix()))
                .fetch_one(&self.pool)
                .await?
                .get(0);
            if n == 0 {
                return Ok(false);
            }
        }
        let za: i64 = sqlx::query("SELECT COUNT(*) FROM za_accounts").fetch_one(&self.pool).await?.get(0);
        Ok(za == 0)
    }
}

/// Keep the keys for a new password, as `auth::hash_password` keeps it.
pub async fn remember_password(state: &State, account_id: i64, password: &str) {
    remember(state, account_id, "password", &crate::precis::prepared(password)).await;
}

/// Keep the keys for a password that signed in, matching `hash`; not where
/// it was changed meanwhile, or the old one would still sign in.
pub async fn remember_typed(state: &State, account_id: i64, password: &str, hash: &str) {
    keep(state, account_id, "password", password, Some(hash)).await;
}

/// Derive and keep the keys for a password or app password (`cred`), for
/// each hash. `secret` is the form its argon2 hash was made from.
pub async fn remember(state: &State, account_id: i64, cred: &str, secret: &str) {
    keep(state, account_id, cred, secret, None).await;
}

async fn keep(state: &State, account_id: i64, cred: &str, secret: &str, hash: Option<&str>) {
    let r: Result<()> = async {
        let (salt, it) = state.db.scram_salt(account_id).await?;
        let mut forms = vec![("", zeroize::Zeroizing::new(secret.to_string()))];
        for (suffix, form) in [(OPAQUE, crate::precis::opaque_string(secret)), (SASLPREP, crate::precis::saslprep(secret))] {
            if let Some(form) = form.filter(|f| !forms.iter().any(|(_, known)| known == f)) {
                forms.push((suffix, form));
            }
        }
        let derive = move || forms.iter().flat_map(|(form, s)| Hash::ALL.map(|h| (format!("{form}{}", h.suffix()), keys(h, s, &salt, it)))).collect::<Vec<_>>();
        let derived = tokio::task::spawn_blocking(derive).await?;
        if let Some(hash) = hash {
            if state.db.get_account(account_id).await?.is_none_or(|a| a.password_hash != hash) {
                return Ok(());
            }
        }
        let known = state.db.scram_credentials(account_id).await?;
        // A form this secret doesn't have is another password's.
        for (name, _, _) in &known {
            if name.strip_prefix(cred).is_some_and(|n| n.starts_with('@') && !derived.iter().any(|(d, _)| d == n)) {
                state.db.delete_scram_key(account_id, name).await?;
            }
        }
        for (name, (stored, server)) in derived {
            let name = format!("{cred}{name}");
            if !known.iter().any(|(c, st, _)| *c == name && *st == stored) {
                state.db.set_scram_credential(account_id, &name, &stored, &server).await?;
                invalidate(state);
            }
        }
        Ok(())
    }
    .await;
    if let Err(e) = r {
        tracing::warn!("scram keys for account {account_id}: {e:#}");
    }
}

/// Forget a password's or app password's keys (it changed or was deleted).
pub async fn forget(state: &State, account_id: i64, cred: &str) {
    let _ = state.db.delete_scram_credential(account_id, cred).await;
    invalidate(state);
}

fn invalidate(state: &State) {
    state.scram_offer.lock().0 = 0;
}

/// The SCRAM hashes to offer now (see the module's note).
pub async fn offered(state: &State) -> Offer {
    let s = state.settings();
    let mode = s.security.scram.clone();
    if mode == "off" || (mode != "on" && (s.auth.ldap_mail() || !s.auth.mail_password_login)) {
        return Offer(0);
    }
    let now = crate::util::now();
    let (checked, cached) = *state.scram_offer.lock();
    let bits = if now - checked < 60 {
        cached
    } else {
        let mut bits = 0;
        for h in Hash::ALL {
            if state.db.scram_complete(h).await.unwrap_or(false) {
                bits |= h.bit();
            }
        }
        *state.scram_offer.lock() = (now, bits);
        bits
    };
    Offer(if mode == "on" { bits | Hash::Sha256.bit() } else { bits })
}

/// The key unknown users' made-up salts come from, kept so they stay the
/// same across restarts (as a real account's salt does).
async fn fake_salt_key(state: &State) -> Vec<u8> {
    if let Ok(Some(k)) = state.db.get_setting("scram_fake_salt_key").await {
        if let Ok(k) = hex::decode(k) {
            return k;
        }
    }
    let k = crate::util::random_bytes::<32>().to_vec();
    let _ = state.db.set_setting("scram_fake_salt_key", &hex::encode(&k)).await;
    k
}

/// A SCRAM exchange in progress, server side.
pub struct Exchange {
    hash: Hash,
    client_first_bare: String,
    server_first: String,
    nonce: String,
    /// What the client's `c=` must be: the GS2 header, and the channel
    /// binding data for -PLUS.
    cbind_input: Vec<u8>,
    account: Option<Account>,
    creds: Vec<(String, Vec<u8>, Vec<u8>)>,
    svc: crate::auth::Service,
    ip: IpAddr,
}

/// What a finished exchange signed in as.
pub struct Done {
    pub account: Account,
    pub access: crate::auth::Access,
    /// The server-final message (`v=...`), to send to the client.
    pub server_final: String,
}

fn saslname(s: &str) -> Option<String> {
    let out = s.replace("=2C", ",").replace("=3D", "=");
    (!out.contains('=') || s.contains("=3D")).then_some(out)
}

impl Exchange {
    /// The client's first message; returns the exchange and the server's
    /// first message. Unknown users get a made-up salt and fail later.
    ///
    /// `stream` gives the channel bindings, where it is TLS this server
    /// terminates (and so -PLUS was offered).
    pub async fn start(state: &State, mech: Mech, stream: &mut crate::net::Stream, client_first: &[u8], svc: crate::auth::Service, ip: IpAddr) -> Result<(Exchange, String), String> {
        let text = std::str::from_utf8(client_first).map_err(|_| "invalid SCRAM message")?;
        // gs2-header: "p=<binding type>," (-PLUS), "n," or "y," (RFC 5802
        // 6), then an optional "a=authzid".
        let mut parts = text.splitn(3, ',');
        let (cb, authz, bare) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""), parts.next().ok_or("invalid SCRAM message")?);
        let gs2 = format!("{cb},{authz},");
        let mut cbind_input = gs2.clone().into_bytes();
        let end_point = if stream.is_tls() { channel_binding(state) } else { None };
        match (cb, mech.plus) {
            ("p=tls-exporter", true) => match stream.take_tls_exporter() {
                Some(b) => cbind_input.extend_from_slice(&b),
                None => return Err("tls-exporter needs TLS 1.3 and a connection that hasn't used it".into()),
            },
            ("p=tls-server-end-point", true) => match &end_point {
                Some(b) => cbind_input.extend_from_slice(b),
                None => return Err("channel binding isn't available on this connection".into()),
            },
            (c, true) if c.starts_with("p=") => return Err("unsupported channel binding type".into()),
            (_, true) => return Err("-PLUS needs channel binding".into()),
            (c, false) if c.starts_with("p=") => return Err("channel binding needs a -PLUS mechanism".into()),
            // "y": the client could bind but thinks the server can't; here it
            // can, so -PLUS was stripped from the list on the way (5802 6).
            ("y", false) if end_point.is_some() => return Err("channel binding downgrade detected".into()),
            ("n" | "y", false) => {}
            _ => return Err("invalid SCRAM message".into()),
        }
        let mut user = None;
        let mut cnonce = None;
        for f in bare.split(',') {
            if let Some(u) = f.strip_prefix("n=") {
                user = saslname(u);
            } else if let Some(r) = f.strip_prefix("r=") {
                cnonce = Some(r.to_string());
            } else if f.starts_with("m=") {
                return Err("unsupported SCRAM extension".into());
            }
        }
        let (Some(user), Some(cnonce)) = (user, cnonce) else { return Err("invalid SCRAM message".into()) };
        if cnonce.is_empty() || cnonce.contains(',') {
            return Err("invalid SCRAM nonce".into());
        }
        if let Some(a) = authz.strip_prefix("a=") {
            if !saslname(a).is_some_and(|a| a.eq_ignore_ascii_case(&user)) {
                return Err("authorization identity not permitted".into());
            }
        }
        let account = state.db.account_by_email(user.trim()).await.map_err(|_| "temporarily unavailable")?.filter(|a| a.active);
        let (salt, it, creds) = match &account {
            Some(a) => {
                let (salt, it) = state.db.scram_salt(a.id).await.map_err(|_| "temporarily unavailable")?;
                // This hash's keys, by the credential's own name.
                let mut creds: Vec<(String, Vec<u8>, Vec<u8>)> = state
                    .db
                    .scram_credentials(a.id)
                    .await
                    .map_err(|_| "temporarily unavailable")?
                    .into_iter()
                    .filter_map(|(c, st, sv)| {
                        let (base, hash) = parse_cred(&c);
                        (hash == mech.hash && st.len() == hash.len() && sv.len() == hash.len()).then(|| (base.to_string(), st, sv))
                    })
                    .collect();
                // App passwords that expired or were deleted, or whose scopes don't
                // reach this service, don't count; nor passwords where they're off.
                let tokens = state.db.list_tokens(Some(a.id)).await.unwrap_or_default();
                let now = crate::util::now();
                let pw_ok = state.settings().auth.mail_password_login && !state.settings().auth.ldap_mail();
                creds.retain(|(c, _, _)| match c.strip_prefix("token:") {
                    Some(id) => tokens.iter().any(|t| t.id.to_string() == id && t.expires_at.is_none_or(|e| e > now) && crate::auth::access(&t.scopes, svc) > crate::auth::Access::None),
                    None => c == "password" && pw_ok,
                });
                (salt, it, creds)
            }
            None => (Hash::Sha256.hmac(&fake_salt_key(state).await, user.to_ascii_lowercase().as_bytes())[..16].to_vec(), ITERATIONS, vec![]),
        };
        let snonce = b64().encode(crate::util::random_bytes::<18>());
        let nonce = format!("{cnonce}{snonce}");
        let server_first = format!("r={nonce},s={},i={it}", b64().encode(&salt));
        Ok((Exchange { hash: mech.hash, client_first_bare: bare.to_string(), server_first: server_first.clone(), nonce, cbind_input, account, creds, svc, ip }, server_first))
    }

    /// The client's final message: checks the proof against each of the
    /// account's credentials.
    pub async fn finish(self, state: &State, client_final: &[u8]) -> Result<Done, crate::auth::AuthError> {
        use crate::auth::{Access, AuthError};
        let sec = state.settings().security.clone();
        let allowlisted = crate::util::ip_in_list(self.ip, &sec.allowlist);
        if !allowlisted && state.limiter.is_banned(self.ip) {
            return Err(AuthError::Banned);
        }
        let fail = || {
            crate::metrics::AUTH_FAILURES.inc();
            if !allowlisted && state.limiter.fail(self.ip, sec.max_auth_failures, sec.auth_failure_window_secs, sec.ban_secs) {
                state.event("warn", "security", &format!("banned {} for {}s after repeated failed logins", self.ip, sec.ban_secs));
            }
            AuthError::Invalid
        };
        let Ok(text) = std::str::from_utf8(client_final) else { return Err(fail()) };
        let Some((without_proof, proof)) = text.rsplit_once(",p=") else { return Err(fail()) };
        let mut cbind = None;
        let mut nonce = None;
        for f in without_proof.split(',') {
            if let Some(c) = f.strip_prefix("c=") {
                cbind = Some(c);
            } else if let Some(r) = f.strip_prefix("r=") {
                nonce = Some(r);
            }
        }
        let want = b64().encode(&self.cbind_input);
        if !cbind.is_some_and(|c| bool::from(subtle::ConstantTimeEq::ct_eq(c.as_bytes(), want.as_bytes()))) || nonce != Some(self.nonce.as_str()) {
            return Err(fail());
        }
        let Ok(proof) = b64().decode(proof.trim()) else { return Err(fail()) };
        if proof.len() != self.hash.len() {
            return Err(fail());
        }
        let auth_message = format!("{},{},{}", self.client_first_bare, self.server_first, without_proof);
        let Some(account) = self.account.clone() else { return Err(fail()) };
        for (cred, stored, server) in &self.creds {
            let signature = self.hash.hmac(stored, auth_message.as_bytes());
            let client_key: Vec<u8> = proof.iter().zip(signature.iter()).map(|(a, b)| a ^ b).collect();
            let check = self.hash.digest(&client_key);
            if bool::from(subtle::ConstantTimeEq::ct_eq(&check[..], &stored[..])) {
                // Zero-access accounts read mail only with a Pinal app password.
                if matches!(self.svc, crate::auth::Service::Imap | crate::auth::Service::Smtp | crate::auth::Service::Jmap) && crate::za::is_zero_access(state, account.id).await {
                    return Err(AuthError::ZeroAccess);
                }
                if !crate::oidc::account_allowed(state, &account).await {
                    return Err(AuthError::NotPermitted);
                }
                let access = match cred.strip_prefix("token:") {
                    Some(id) => {
                        let t = state.db.list_tokens(Some(account.id)).await.unwrap_or_default().into_iter().find(|t| t.id.to_string() == id);
                        t.map(|t| crate::auth::access(&t.scopes, self.svc)).unwrap_or(Access::None)
                    }
                    None => Access::Write,
                };
                if access == Access::None {
                    return Err(fail());
                }
                state.limiter.success(self.ip);
                let v = self.hash.hmac(server, auth_message.as_bytes());
                return Ok(Done { account, access, server_final: format!("v={}", b64().encode(v)) });
            }
        }
        Err(fail())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[allow(clippy::too_many_arguments)]
    fn check(hash: Hash, password: &str, salt_b64: &str, it: u32, client_first_bare: &str, server_first: &str, without_proof: &str, proof: &str, verifier: &str) {
        let salt = b64().decode(salt_b64).unwrap();
        let (stored, server) = keys(hash, password, &salt, it);
        let am = format!("{client_first_bare},{server_first},{without_proof}");
        let proof = b64().decode(proof).unwrap();
        let sig = hash.hmac(&stored, am.as_bytes());
        let ck: Vec<u8> = proof.iter().zip(sig.iter()).map(|(a, b)| a ^ b).collect();
        assert_eq!(hash.digest(&ck), stored);
        assert_eq!(b64().encode(hash.hmac(&server, am.as_bytes())), verifier);
    }

    /// RFC 7677 3's example exchange.
    #[test]
    fn rfc7677_vector() {
        check(
            Hash::Sha256,
            "pencil",
            "W22ZaJ0SNY7soEsUEjb6gQ==",
            4096,
            "n=user,r=rOprNGfwEbeRWgbNEkqO",
            "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096",
            "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0",
            "dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=",
            "6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=",
        );
    }

    /// RFC 5802 5's example exchange (SHA-1).
    #[test]
    fn rfc5802_vector() {
        check(
            Hash::Sha1,
            "pencil",
            "QSXCR+Q6sek8bf92",
            4096,
            "n=user,r=fyko+d2lbbFgONRv9qkxdawL",
            "r=fyko+d2lbbFgONRv9qkxdawL3rfcNHYJY1ZVvWVs7j,s=QSXCR+Q6sek8bf92,i=4096",
            "c=biws,r=fyko+d2lbbFgONRv9qkxdawL3rfcNHYJY1ZVvWVs7j",
            "v0X8v3Bz2T0CJGbJQyF0X+HI4Ts=",
            "rmF9pqV8S7suAoZWja4dJRkFsKQ=",
        );
    }

    #[test]
    fn end_point_hash_follows_the_signature() {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let cert = rcgen::CertificateParams::new(vec!["x.test".into()]).unwrap().self_signed(&key).unwrap();
        assert_eq!(end_point(cert.der()), ring::digest::digest(&ring::digest::SHA384, cert.der()).as_ref());
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = rcgen::CertificateParams::new(vec!["x.test".into()]).unwrap().self_signed(&key).unwrap();
        assert_eq!(end_point(cert.der()).len(), 32);
    }

    #[test]
    fn credential_names() {
        for (name, base, hash) in [
            ("password", "password", Hash::Sha256),
            ("password@sha1", "password", Hash::Sha1),
            ("password@opaque", "password", Hash::Sha256),
            ("password@saslprep@sha512", "password", Hash::Sha512),
            ("token:12@sha512", "token:12", Hash::Sha512),
        ] {
            assert_eq!(parse_cred(name), (base, hash), "{name}");
        }
    }

    #[test]
    fn mechanism_names() {
        assert_eq!(Mech::parse("scram-sha-512-plus"), Some(Mech { hash: Hash::Sha512, plus: true }));
        assert_eq!(Mech::parse("SCRAM-SHA-1"), Some(Mech { hash: Hash::Sha1, plus: false }));
        assert_eq!(Mech::parse("SCRAM-SHA-384"), None);
        assert_eq!(keys(Hash::Sha512, "x", b"salt", 1).0.len(), 64);
    }
}
