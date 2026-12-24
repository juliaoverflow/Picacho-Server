//! Zero-access mail: Pinal's zero-access storage for Pinal Mail accounts.
//!
//! An account is *zero-access* once its person has turned on Private or Open
//! mode for Mail at Pinal Accounts (accounts.pinal.tech → Privacy). Pinal
//! Accounts then holds a mail service keypair for it; this server only ever
//! gets the **public** half, so from then on:
//!
//! - **Arrival.** Every message is filtered as usual (spam, Sieve) and then
//!   sealed: a fresh content key encrypts the raw message (stored as a `z/`
//!   blob, `PZA1` chunked AES-256-GCM, without the server's own storage key)
//!   and its search index (envelope, body structure, body text, subject,
//!   sender, metadata), and the content key is sealed to the account's public
//!   key with HPKE (RFC 9180). Message-IDs are kept only as keyed hashes, for
//!   threading. The plaintext is dropped.
//! - **Private mode.** Nothing here can open it. IMAP, POP and JMAP mail
//!   refuse to read the account (see `auth::login_service`); Pinal's own apps
//!   read ciphertext over the REST API and decrypt on the device.
//! - **Open mode.** Standard mail apps sign in with an *app password* made in
//!   the Privacy tab. Pinal Accounts checks its auth half and hands back the
//!   service keys wrapped by its other half, which only the app sends. The
//!   keys are opened in memory, used to open rows and blobs while the app is
//!   connected ([`open_row`], [`open_blob`]), re-checked every minute, and
//!   dropped (zeroized) soon after the last session ends.
//!
//! - **Folder keys** (ZERO-ACCESS.md 3). Pinal's apps may register a folder
//!   key per mailbox (`m<mailbox id>`) and per calendar or address book
//!   (`c<collection id>`): an X25519 keypair whose private half is sealed to
//!   the service key, proven with a challenge only the service key opens
//!   ([`folder_challenge`]). Arriving mail is sealed to the destination
//!   mailbox's newest proven folder key made under the current service key
//!   version, else to the service key ([`seal_target`]); DAV objects the
//!   server writes likewise to their collection's ([`dav_target`]). The row
//!   and the blob header name the key (`KeyRef`; `PZM2`, `PZD2`), so readers
//!   know which one opens it. In Open mode each record is checked with the
//!   service key (its `pub` and MAC, [`check_record`]) before it's used, and
//!   one that fails is never sealed to again. After a move or a rotation the
//!   content key is resealed: by the app in Private mode (`POST
//!   …/messages/{id}/key`, or storing the object again), by this server in
//!   Open mode while the keys are open ([`reseal_soon`]).
//!
//! - **Calendars and contacts beyond their objects** (`src/za_collections.rs`):
//!   sealed collection names and colours, hidden object kinds, free/busy the
//!   app publishes, and collections shared with other zero-access accounts.
//!
//! Formats are Pinal's `za.js` (Pinal Technologies/zero-access): the same
//! HPKE suite, `wrap`, chunked files and labels.
use crate::db::MessageRow;
use crate::state::State;
use aes_gcm::{Aes256Gcm, KeyInit, aead::{Aead, Payload}};
use anyhow::{Context, Result, anyhow, bail, ensure};
use hkdf::Hkdf;
use hpke::{Deserializable, OpModeR, OpModeS, Serializable, aead::AesGcm256, kdf::HkdfSha256, kem::X25519HkdfSha256};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};

type Kem = X25519HkdfSha256;
type PrivateKey = <Kem as hpke::Kem>::PrivateKey;
type PublicKey = <Kem as hpke::Kem>::PublicKey;
type EncappedKey = <Kem as hpke::Kem>::EncappedKey;

const CHUNK: usize = 64 * 1024;
const TAG: usize = 16;
const HEADER: usize = 16;
/// Row marker in `messages.envelope` for a sealed message.
const ROW: &str = "za1:";
/// Blob key prefix (`z/<account>/<random>`) and header magic of a sealed message.
pub const BLOB_PREFIX: &str = "z/";
const BLOB_MAGIC: &[u8; 4] = b"PZM1";
/// Header magic of a message whose content key is sealed to a folder key:
/// "PZM2" | version u32 | folder length u8 | folder | ek length u16 | ek | PZA1 file.
const BLOB_MAGIC_FOLDER: &[u8; 4] = b"PZM2";
/// HPKE info of a sealed content key.
const CONTENT_KEY_INFO: &str = "pinal-za/v1 content-key";
/// HPKE info of a folder record's sealed private key.
const FOLDER_INFO: &str = "pinal-za/v1 folder";
/// HPKE info of a folder key registration challenge.
const CHALLENGE_INFO: &str = "pinal-za/v1 folder-challenge";
/// How long a folder key registration challenge stays good (seconds).
pub const CHALLENGE_TTL: i64 = 600;
/// Bounds of a sealed content key (HPKE: 32-byte encapsulated key, a 32-byte
/// content key and a 16-byte tag make 80).
pub const MIN_EK: usize = 32 + TAG;
pub const MAX_EK: usize = 1024;
/// Key versions are stored as u32 in blob headers.
pub const MAX_VERSION: u64 = u32::MAX as u64;
/// Most folder key records one account may hold.
pub const MAX_FOLDER_RECORDS: i64 = 4096;

// ── Encoding and primitives (as za.js) ───────────────────────────────────────

pub fn b64(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}
pub fn unb64(s: &str) -> Result<Vec<u8>> {
    use base64::Engine;
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(s.trim_end_matches('='))?)
}
pub(crate) fn array32(b: &[u8]) -> Result<[u8; 32]> {
    b.try_into().ok().context("expected 32 bytes")
}
pub fn hkdf(ikm: &[u8], info: &str) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(None, ikm).expand(info.as_bytes(), out.as_mut()).expect("32 bytes");
    out
}
fn random<const N: usize>() -> [u8; N] {
    crate::util::random_bytes::<N>()
}
fn gcm_seal(key: &[u8; 32], nonce: &[u8], plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
    let nonce = <&aes_gcm::Nonce<_>>::try_from(nonce).expect("12-byte nonce");
    Aes256Gcm::new(key.into()).encrypt(nonce, Payload { msg: plaintext, aad }).expect("AES-GCM seal")
}
fn gcm_open(key: &[u8; 32], nonce: &[u8], ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let nonce = <&aes_gcm::Nonce<_>>::try_from(nonce).map_err(|_| anyhow!("bad nonce"))?;
    Aes256Gcm::new(key.into())
        .decrypt(nonce, Payload { msg: ciphertext, aad })
        .map_err(|_| anyhow!("can't be opened with these keys"))
}

/// `wrap` from za.js: 01 | nonce(12) | AES-256-GCM(key, secret, aad).
pub fn wrap(key: &[u8; 32], secret: &[u8], aad: &str) -> Vec<u8> {
    let nonce = random::<12>();
    let mut out = vec![1u8];
    out.extend_from_slice(&nonce);
    out.extend(gcm_seal(key, &nonce, secret, aad.as_bytes()));
    out
}
pub fn unwrap(key: &[u8; 32], wrapped: &[u8], aad: &str) -> Result<Zeroizing<Vec<u8>>> {
    ensure!(wrapped.len() > 13 + TAG && wrapped[0] == 1, "unknown wrapping");
    Ok(Zeroizing::new(gcm_open(key, &wrapped[1..13], &wrapped[13..], aad.as_bytes())?))
}

/// HPKE single-shot seal to a public key (base mode).
pub fn seal(public: &[u8; 32], plaintext: &[u8], info: &str, aad: &str) -> Result<Vec<u8>> {
    let pk = PublicKey::from_bytes(public).map_err(|_| anyhow!("bad public key"))?;
    let (enc, ct) = hpke::single_shot_seal::<AesGcm256, HkdfSha256, Kem>(&OpModeS::Base, &pk, info.as_bytes(), plaintext, aad.as_bytes())
        .map_err(|_| anyhow!("HPKE seal failed"))?;
    let mut out = enc.to_bytes().to_vec();
    out.extend(ct);
    Ok(out)
}
pub fn open(private: &[u8; 32], sealed: &[u8], info: &str, aad: &str) -> Result<Zeroizing<Vec<u8>>> {
    ensure!(sealed.len() >= 32 + TAG, "sealed data too short");
    let sk = PrivateKey::from_bytes(private).map_err(|_| anyhow!("bad private key"))?;
    let enc = EncappedKey::from_bytes(&sealed[..32]).map_err(|_| anyhow!("bad sealed key"))?;
    hpke::single_shot_open::<AesGcm256, HkdfSha256, Kem>(&OpModeR::Base, &sk, &enc, info.as_bytes(), &sealed[32..], aad.as_bytes())
        .map(Zeroizing::new)
        .map_err(|_| anyhow!("can't be opened with these keys"))
}

fn nonce(prefix: &[u8], index: usize, last: bool) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[..7].copy_from_slice(prefix);
    n[7..11].copy_from_slice(&(index as u32).to_be_bytes());
    n[11] = last as u8;
    n
}

/// za.js `encryptFile`: "PZA1" | 01 | prefix(7) | chunk u32, then chunks.
pub fn encrypt_file(content_key: &[u8; 32], part: &str, plaintext: &[u8]) -> Vec<u8> {
    let key = hkdf(content_key, &format!("pinal-za/v1 file:{part}"));
    let prefix = random::<7>();
    let mut header = Vec::with_capacity(HEADER);
    header.extend_from_slice(b"PZA1");
    header.push(1);
    header.extend_from_slice(&prefix);
    header.extend_from_slice(&(CHUNK as u32).to_be_bytes());
    let count = plaintext.len().div_ceil(CHUNK).max(1);
    let mut out = Vec::with_capacity(HEADER + plaintext.len() + count * TAG);
    out.extend_from_slice(&header);
    for i in 0..count {
        let piece = &plaintext[(i * CHUNK).min(plaintext.len())..((i + 1) * CHUNK).min(plaintext.len())];
        out.extend(gcm_seal(&key, &nonce(&prefix, i, i + 1 == count), piece, &header));
    }
    out
}

pub fn decrypt_file(content_key: &[u8; 32], part: &str, data: &[u8]) -> Result<Vec<u8>> {
    ensure!(data.len() >= HEADER + TAG && &data[..4] == b"PZA1" && data[4] == 1, "not an encrypted Pinal file");
    let header = &data[..HEADER];
    let chunk = u32::from_be_bytes(data[12..16].try_into()?) as usize;
    ensure!((1024..=16 << 20).contains(&chunk), "bad chunk size");
    let key = hkdf(content_key, &format!("pinal-za/v1 file:{part}"));
    let body = &data[HEADER..];
    let count = body.len().div_ceil(chunk + TAG).max(1);
    let mut out = Vec::with_capacity(body.len());
    for (i, sealed) in body.chunks(chunk + TAG).enumerate() {
        out.extend(gcm_open(&key, &nonce(&data[5..12], i, i + 1 == count), sealed, header)?);
    }
    Ok(out)
}

// ── Sealing a message (arrival) ──────────────────────────────────────────────

/// An account's mail public key, as Pinal Accounts publishes it.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct MailKey {
    pub version: u64,
    pub public: [u8; 32],
    pub mode: String,
}

/// Which key a content key is sealed to: the account's mail service key (by
/// version) or a mailbox's folder key (by folder and version).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum KeyRef {
    Service(u64),
    Folder(String, u64),
}

impl KeyRef {
    pub fn version(&self) -> u64 {
        match self {
            KeyRef::Service(v) | KeyRef::Folder(_, v) => *v,
        }
    }
    pub fn folder(&self) -> Option<&str> {
        match self {
            KeyRef::Service(_) => None,
            KeyRef::Folder(f, _) => Some(f),
        }
    }
    /// As a sealed row keeps it: `<version>`, or `<folder>.<version>`.
    pub fn encode(&self) -> String {
        match self {
            KeyRef::Service(v) => v.to_string(),
            KeyRef::Folder(f, v) => format!("{f}.{v}"),
        }
    }
    pub fn parse(s: &str) -> Option<KeyRef> {
        match s.split_once('.') {
            None => s.bytes().all(|b| b.is_ascii_digit()).then(|| s.parse().ok()).flatten().map(KeyRef::Service),
            Some((f, v)) => (valid_folder(f) && !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit())).then(|| v.parse().ok()).flatten().map(|v| KeyRef::Folder(f.to_owned(), v)),
        }
    }
}

/// A folder name: 1 to 64 letters, digits, `-` and `_`.
pub fn valid_folder(name: &str) -> bool {
    !name.is_empty() && name.len() <= 64 && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// The folder name of a mailbox's folder key (its REST id).
pub fn mailbox_folder(mailbox_id: i64) -> String {
    format!("m{mailbox_id}")
}

/// The key a message is sealed to, and its public half.
#[derive(Clone, Debug, PartialEq)]
pub struct SealKey {
    pub key: KeyRef,
    pub public: [u8; 32],
}

impl SealKey {
    /// The account's service key.
    pub fn service(k: &MailKey) -> Self {
        SealKey { key: KeyRef::Service(k.version), public: k.public }
    }
}

/// The search index sealed with each message (what `mime::summarize` makes).
#[derive(Serialize, Deserialize)]
struct Index {
    envelope: String,
    bodystructure: String,
    body: String,
    subject: String,
    from: String,
    meta: String,
    msgid: String,
}

/// What `store_message` writes for a sealed message.
pub struct Sealed {
    pub blob_key: String,
    pub blob: Vec<u8>,
    /// The `envelope` column: `za1:<account>:<version>:<ek>:<index>`.
    pub row: String,
    pub msgid: String,
    pub refs: Vec<String>,
}

/// Message-IDs are kept only as hashes keyed by the account (threading).
pub fn hash_msgid(account_id: i64, msgid: &str) -> String {
    if msgid.is_empty() {
        return String::new();
    }
    let mut h = Sha256::new();
    h.update(format!("pinal-za/v1 msgid:{account_id}:{msgid}"));
    format!("z:{}", &hex::encode(h.finalize())[..40])
}

/// Seals an arriving message to `to`: the destination mailbox's folder key,
/// or the service key ([`seal_target`]).
pub fn seal_message(account_id: i64, to: &SealKey, raw: &[u8], s: &crate::mime::Summary) -> Result<Sealed> {
    let blob_key = format!("{BLOB_PREFIX}{account_id}/{}", hex::encode(random::<16>()));
    let content_key = Zeroizing::new(random::<32>());
    let ek = seal(&to.public, content_key.as_ref(), CONTENT_KEY_INFO, &format!("item:{blob_key}"))?;
    let index = Zeroizing::new(serde_json::to_vec(&Index {
        envelope: s.envelope.clone(),
        bodystructure: s.bodystructure.clone(),
        body: s.body.clone(),
        subject: s.subject.clone(),
        from: s.from.clone(),
        meta: s.meta.clone(),
        msgid: s.msgid.clone(),
    })?);
    let sealed_index = wrap(&hkdf(content_key.as_ref(), "pinal-za/v1 meta"), &index, &format!("meta:{blob_key}"));
    let mut blob = blob_header(&to.key, &ek, raw.len() + raw.len().div_ceil(CHUNK).max(1) * TAG + HEADER)?;
    blob.extend(encrypt_file(&content_key, "original", raw));
    Ok(Sealed {
        row: row_for(account_id, &to.key, &b64(&ek), &b64(&sealed_index)),
        msgid: hash_msgid(account_id, &s.msgid),
        refs: s.refs.iter().map(|r| hash_msgid(account_id, r)).collect(),
        blob_key,
        blob,
    })
}

pub fn is_sealed_row(envelope: &str) -> bool {
    envelope.starts_with(ROW)
}

// ── Keys in memory (Open mode) ───────────────────────────────────────────────

/// An app password behind open keys: (address, auth half).
type Cred = (String, Zeroizing<String>);

struct Unlocked {
    /// version → private key
    keys: HashMap<u64, Zeroizing<[u8; 32]>>,
    /// (folder, version) → folder private key, opened from its record with
    /// the service keys (dropped with them).
    folders: HashMap<(String, u64), Zeroizing<[u8; 32]>>,
    /// App passwords that opened them, re-checked every minute.
    creds: Vec<Cred>,
    sessions: usize,
    last_used: Instant,
}

static UNLOCKED: LazyLock<Mutex<HashMap<i64, Unlocked>>> = LazyLock::new(|| Mutex::new(HashMap::new()));
/// Opened rows, so a FETCH of many messages doesn't redo HPKE (dropped with the keys).
static OPENED: LazyLock<Mutex<HashMap<String, Arc<Index>>>> = LazyLock::new(|| Mutex::new(HashMap::new()));
const IDLE: Duration = Duration::from_secs(10 * 60);

impl Unlocked {
    fn new() -> Self {
        Unlocked { keys: HashMap::new(), folders: HashMap::new(), creds: Vec::new(), sessions: 0, last_used: Instant::now() }
    }
}

fn keys_for(account_id: i64, key: &KeyRef) -> Option<Zeroizing<[u8; 32]>> {
    if let Some(shared) = crate::za_dav_shares::key(account_id, key) {
        return shared;
    }
    let mut map = UNLOCKED.lock();
    let u = map.get_mut(&account_id)?;
    u.last_used = Instant::now();
    match key {
        KeyRef::Service(v) => u.keys.get(v).cloned(),
        KeyRef::Folder(f, v) => u.folders.get(&(f.clone(), *v)).cloned(),
    }
}

/// A key of the account's held in memory, without counting as use (so
/// background readers, such as collection properties opened as nodes load,
/// don't keep idle keys open).
pub(crate) fn peek_keys(account_id: i64, key: &KeyRef) -> Option<Zeroizing<[u8; 32]>> {
    if let Some(shared) = crate::za_dav_shares::key(account_id, key) {
        return shared;
    }
    let map = UNLOCKED.lock();
    let u = map.get(&account_id)?;
    match key {
        KeyRef::Service(v) => u.keys.get(v).cloned(),
        KeyRef::Folder(f, v) => u.folders.get(&(f.clone(), *v)).cloned(),
    }
}

/// Opens a sealed DAV object with keys held in memory, without counting as
/// use ([`peek_keys`]); `None` when its key isn't open here.
pub(crate) fn peek_open_dav(account_id: i64, data: &[u8]) -> Option<Vec<u8>> {
    let (key, id, ek, file) = split_dav(data).ok()?;
    let k = peek_keys(account_id, &key)?;
    let content_key = Zeroizing::new(array32(&open(&k, ek, CONTENT_KEY_INFO, &dav_item(id)).ok()?).ok()?);
    decrypt_file(&content_key, "dav", file).ok()
}

/// Whether this account's keys are open right now (an Open-mode session).
pub fn is_unlocked(account_id: i64) -> bool {
    UNLOCKED.lock().contains_key(&account_id)
}

/// Held by an IMAP session while it's connected: keeps the keys open.
pub struct SessionGuard(i64);
impl Drop for SessionGuard {
    fn drop(&mut self) {
        if let Some(u) = UNLOCKED.lock().get_mut(&self.0) {
            u.sessions = u.sessions.saturating_sub(1);
            u.last_used = Instant::now();
        }
    }
}
pub fn session(account_id: i64) -> Option<SessionGuard> {
    let mut map = UNLOCKED.lock();
    let u = map.get_mut(&account_id)?;
    u.sessions += 1;
    Some(SessionGuard(account_id))
}

/// Drops an account's keys now (app password deleted, mode changed, idle).
pub fn lock(state: &State, account_id: i64) {
    if UNLOCKED.lock().remove(&account_id).is_some() {
        let prefix = format!("{BLOB_PREFIX}{account_id}/");
        OPENED.lock().retain(|k, _| !k.starts_with(&prefix));
        state.blobs.forget_prefix(&prefix);
        tracing::info!(account_id, "zero-access keys dropped");
    }
}

// ── Opening rows and blobs (only with keys in memory) ────────────────────────

fn parse_row(envelope: &str) -> Option<(i64, KeyRef, &str, &str)> {
    let mut it = envelope.strip_prefix(ROW)?.splitn(4, ':');
    Some((it.next()?.parse().ok()?, KeyRef::parse(it.next()?)?, it.next()?, it.next()?))
}

fn open_index(envelope: &str, blob: &str) -> Result<Arc<Index>> {
    if let Some(i) = OPENED.lock().get(blob) {
        return Ok(i.clone());
    }
    let (account, key_ref, ek, idx) = parse_row(envelope).context("bad sealed row")?;
    let key = keys_for(account, &key_ref).context("locked")?;
    let content_key = open(&key, &unb64(ek)?, CONTENT_KEY_INFO, &format!("item:{blob}"))?;
    let json = unwrap(&hkdf(&content_key, "pinal-za/v1 meta"), &unb64(idx)?, &format!("meta:{blob}"))?;
    let index: Arc<Index> = Arc::new(serde_json::from_slice(&json)?);
    let mut cache = OPENED.lock();
    if cache.len() > 50_000 {
        cache.clear();
    }
    cache.insert(blob.to_owned(), index.clone());
    Ok(index)
}

/// Fills a sealed row's index from its sealed copy, if its account's keys
/// are open (an Open-mode session). Otherwise it stays sealed: an empty
/// envelope and body, which nothing serves (mail protocols refuse locked
/// zero-access accounts).
pub fn open_row(row: &mut MessageRow) {
    if !is_sealed_row(&row.envelope) {
        return;
    }
    match open_index(&row.envelope, &row.blob) {
        Ok(i) => {
            row.envelope = i.envelope.clone();
            row.bodystructure = i.bodystructure.clone();
            row.body = i.body.clone();
            row.meta = i.meta.clone();
            row.msgid = i.msgid.clone();
        }
        Err(_) => {
            row.envelope = "(NIL NIL NIL NIL NIL NIL NIL NIL NIL NIL)".into();
            row.bodystructure.clear();
            row.body.clear();
        }
    }
}

/// The plaintext of a sealed blob, with its account's keys open.
pub fn open_blob(key: &str, data: &[u8]) -> Result<Vec<u8>> {
    let account: i64 = key.strip_prefix(BLOB_PREFIX).and_then(|k| k.split('/').next()).and_then(|a| a.parse().ok()).context("bad sealed blob key")?;
    let (key_ref, ek, file) = split_blob(data)?;
    let k = keys_for(account, &key_ref).ok_or_else(|| anyhow!("this mailbox is zero-access and locked"))?;
    let content_key = Zeroizing::new(array32(&open(&k, ek, CONTENT_KEY_INFO, &format!("item:{key}"))?)?);
    decrypt_file(&content_key, "original", file)
}

/// The header of a stored message: "PZM1" | version u32 | ek length u16 |
/// ek for the service key, "PZM2" | version u32 | folder length u8 | folder
/// | ek length u16 | ek for a folder key. The PZA1 file follows.
fn blob_header(key: &KeyRef, ek: &[u8], room: usize) -> Result<Vec<u8>> {
    ensure!((MIN_EK..=MAX_EK).contains(&ek.len()), "bad sealed key length");
    let version = u32::try_from(key.version()).ok().context("key version out of range")?;
    let mut out = Vec::with_capacity(ek.len() + 80 + room);
    match key {
        KeyRef::Service(_) => {
            out.extend_from_slice(BLOB_MAGIC);
            out.extend_from_slice(&version.to_be_bytes());
        }
        KeyRef::Folder(f, _) => {
            ensure!(valid_folder(f), "bad folder name");
            out.extend_from_slice(BLOB_MAGIC_FOLDER);
            out.extend_from_slice(&version.to_be_bytes());
            out.push(f.len() as u8);
            out.extend_from_slice(f.as_bytes());
        }
    }
    out.extend_from_slice(&(ek.len() as u16).to_be_bytes());
    out.extend_from_slice(ek);
    Ok(out)
}

/// A stored message's key, sealed content key and PZA1 file.
fn split_blob(data: &[u8]) -> Result<(KeyRef, &[u8], &[u8])> {
    ensure!(data.len() > 10, "not a sealed message");
    let version = u32::from_be_bytes(data[4..8].try_into()?) as u64;
    let (key, at) = match &data[..4] {
        m if m == BLOB_MAGIC => (KeyRef::Service(version), 8),
        m if m == BLOB_MAGIC_FOLDER => {
            let len = data[8] as usize;
            ensure!(data.len() > 9 + len + 2, "truncated sealed message");
            let folder = std::str::from_utf8(&data[9..9 + len]).ok().filter(|f| valid_folder(f)).context("bad folder name")?;
            (KeyRef::Folder(folder.to_owned(), version), 9 + len)
        }
        _ => bail!("not a sealed message"),
    };
    let ek_len = u16::from_be_bytes(data[at..at + 2].try_into()?) as usize;
    ensure!(ek_len <= MAX_EK && data.len() > at + 2 + ek_len, "truncated sealed message");
    Ok((key, &data[at + 2..at + 2 + ek_len], &data[at + 2 + ek_len..]))
}

// ── Pinal Accounts ───────────────────────────────────────────────────────────

fn settings(state: &State) -> Option<(String, String)> {
    let cfg = &state.config.zero_access;
    let url = cfg.accounts_url.clone()?;
    let secret = match (&cfg.secret, &cfg.secret_file) {
        (Some(s), _) => s.clone(),
        (None, Some(f)) => std::fs::read_to_string(f).ok()?.trim().to_owned(),
        _ => return None,
    };
    Some((url.trim_end_matches('/').to_owned(), secret))
}

/// The Pinal user ID from an account's `issuer|sub` link.
fn pinal_user(account: &crate::db::Account) -> Option<&str> {
    let sub = account.oidc_sub.rsplit('|').next()?;
    (!sub.is_empty()).then_some(sub)
}

async fn internal(state: &State, path: &str, body: serde_json::Value) -> Result<Option<serde_json::Value>> {
    let (url, secret) = settings(state).context("zero-access is not configured")?;
    let res = reqwest::Client::new()
        .post(format!("{url}/api/internal/za/{path}"))
        .header("X-ZA-Internal", secret)
        .timeout(Duration::from_secs(10))
        .json(&body)
        .send()
        .await?;
    match res.status().as_u16() {
        200 => Ok(Some(res.json().await?)),
        401 | 404 => Ok(None),
        s => bail!("Pinal Accounts answered {s}"),
    }
}

/// account → (when fetched, its mail key if zero-access).
type KeyCache = HashMap<i64, (Instant, Option<MailKey>)>;
static KEYS: LazyLock<Mutex<KeyCache>> = LazyLock::new(|| Mutex::new(HashMap::new()));

/// The account's mail public key if it is zero-access (cached a minute; the
/// last known key is kept in the database, so an outage at Pinal Accounts
/// never makes a zero-access account store plaintext).
pub async fn mail_key(state: &State, account: &crate::db::Account) -> Result<Option<MailKey>> {
    if let Some((at, k)) = KEYS.lock().get(&account.id).cloned() {
        if at.elapsed() < Duration::from_secs(60) {
            return Ok(k);
        }
    }
    let stored = stored_key(state, account.id).await?;
    let Some(user) = pinal_user(account).filter(|_| settings(state).is_some()) else {
        return Ok(stored);
    };
    let fetched = match internal(state, "service", serde_json::json!({ "userId": user, "service": "mail" })).await {
        Ok(Some(v)) => {
            let public = array32(&unb64(v["publicKey"].as_str().unwrap_or(""))?)?;
            Some(MailKey { version: v["version"].as_u64().unwrap_or(1), public, mode: v["mode"].as_str().unwrap_or("private").into() })
        }
        Ok(None) => {
            if stored.is_some() {
                // Was zero-access, now has no mail key (a fresh start): refuse
                // to store rather than fall back to plaintext.
                bail!("zero-access mail key missing for account {}; set Mail's mode again in the Privacy tab", account.id);
            }
            None
        }
        Err(e) => {
            tracing::warn!(error = %e, "Pinal Accounts unreachable; using the last known mail key");
            stored.clone()
        }
    };
    if let Some(k) = fetched.as_ref().filter(|k| stored.as_ref() != Some(*k)) {
        save_key(state, account.id, k).await?;
        if stored.as_ref().is_some_and(|s| s.version != k.version) {
            // A new service key version: folder keys made under the old one
            // stop being sealed to (until the app registers new ones), and
            // an Open-mode session reseals what it can.
            dirty(account.id);
            reseal_soon(state, account.id, Scope::All);
        }
        if stored.is_none() {
            // Newly zero-access: seal what's already here.
            let st = state.clone();
            let acc = account.clone();
            tokio::spawn(async move {
                if let Err(e) = migrate(&st, &acc).await {
                    tracing::error!(account = acc.id, error = %e, "zero-access migration stopped");
                }
                if let Err(e) = migrate_dav(&st, &acc).await {
                    tracing::error!(account = acc.id, error = %e, "zero-access calendar and contacts migration stopped");
                }
            });
        }
    }
    KEYS.lock().insert(account.id, (Instant::now(), fetched.clone()));
    Ok(fetched)
}

async fn stored_key(state: &State, account_id: i64) -> Result<Option<MailKey>> {
    stored_key_db(&state.db, account_id).await
}

/// The account's last known mail key (this server's record), if zero-access.
pub(crate) async fn stored_key_db(db: &crate::db::Db, account_id: i64) -> Result<Option<MailKey>> {
    use sqlx::Row;
    let row = sqlx::query("SELECT version, public_key, mode FROM za_accounts WHERE account_id = $1")
        .bind(account_id)
        .fetch_optional(&db.pool)
        .await?;
    Ok(match row {
        Some(r) => Some(MailKey {
            version: r.get::<i64, _>(0) as u64,
            public: array32(&unb64(&r.get::<String, _>(1))?)?,
            mode: r.get(2),
        }),
        None => None,
    })
}

async fn save_key(state: &State, account_id: i64, k: &MailKey) -> Result<()> {
    sqlx::query(
        "INSERT INTO za_accounts (account_id, version, public_key, mode, updated) VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (account_id) DO UPDATE SET version = excluded.version, public_key = excluded.public_key, mode = excluded.mode, updated = excluded.updated",
    )
    .bind(account_id)
    .bind(k.version as i64)
    .bind(b64(&k.public))
    .bind(&k.mode)
    .bind(crate::util::now())
    .execute(&state.db.pool)
    .await?;
    Ok(())
}

/// Whether an account is zero-access (from this server's own record).
pub async fn is_zero_access(state: &State, account_id: i64) -> bool {
    stored_key(state, account_id).await.ok().flatten().is_some()
}

/// Looks like a Pinal app password (`xxxxxxxx-xxxxxxxx-xxxxxxxx-xxxxxxxx`).
pub fn looks_like_app_password(p: &str) -> bool {
    let parts: Vec<&str> = p.split('-').collect();
    parts.len() == 4 && parts.iter().all(|s| s.len() == 8 && s.bytes().all(|b| b.is_ascii_lowercase() || (b'2'..=b'9').contains(&b)))
}

/// Checks an app password with Pinal Accounts (Open mode only) and opens the
/// account's mail keys in memory. False when it isn't valid (or the account
/// is in Private mode).
pub async fn unlock_with_app_password(state: &State, account: &crate::db::Account, password: &str) -> Result<bool> {
    let secret = Zeroizing::new(password.as_bytes().to_vec());
    let auth = hkdf(&secret, "pinal-za/v1 app-pw-auth");
    let wrap_key = hkdf(&secret, "pinal-za/v1 app-pw-wrap");
    let user = pinal_user(account).context("account isn't linked to Pinal")?;
    let Some(v) = internal(state, "app-password", serde_json::json!({ "service": "mail", "userId": user, "auth": b64(auth.as_ref()) })).await? else {
        return Ok(false);
    };
    ensure!(pinal_user(account) == v["userId"].as_str(), "app password for another account");
    let mut keys = HashMap::new();
    for (version, wrapped) in v["wrapped"].as_object().into_iter().flatten() {
        let version: u64 = version.parse()?;
        let private = unwrap(&wrap_key, &unb64(wrapped.as_str().unwrap_or(""))?, &format!("pinal-za/v1 app-pw:mail:{version}"))?;
        keys.insert(version, Zeroizing::new(array32(&private)?));
    }
    unlock_with_keys(state, account.id, keys, Some((user.to_owned(), Zeroizing::new(b64(auth.as_ref()))))).await?;
    Ok(true)
}

/// Opens an account's mail service keys in memory, with the folder keys
/// they open, and the app password (address, auth half) behind them, which
/// the keeper re-checks every minute (keys with none behind them are
/// dropped at its next round). The first time, an Open-mode reseal pass
/// starts ([`reseal_soon`]).
pub async fn unlock_with_keys(state: &State, account_id: i64, keys: HashMap<u64, Zeroizing<[u8; 32]>>, cred: Option<Cred>) -> Result<()> {
    ensure!(!keys.is_empty(), "no mail keys");
    // The folder keys are opened before the keys go in, so no session sees
    // the service keys without the folder keys they open.
    let (mut service, known) = match UNLOCKED.lock().get(&account_id) {
        Some(u) => (u.keys.clone(), u.folders.keys().cloned().collect::<HashSet<_>>()),
        None => (HashMap::new(), HashSet::new()),
    };
    service.extend(keys.iter().map(|(v, k)| (*v, k.clone())));
    let folders = open_folder_records(state, account_id, service, known).await?;
    let newly = {
        let mut map = UNLOCKED.lock();
        let newly = !map.contains_key(&account_id);
        let u = map.entry(account_id).or_insert_with(Unlocked::new);
        u.keys.extend(keys);
        u.folders.extend(folders);
        if let Some((user, auth)) = cred {
            if !u.creds.iter().any(|(_, a)| *a == auth) {
                u.creds.push((user, auth));
            }
        }
        u.last_used = Instant::now();
        newly
    };
    if newly {
        reseal_soon(state, account_id, Scope::All);
    }
    Ok(())
}

/// What opening a folder record with the service keys found.
pub(crate) enum RecordCheck {
    /// Its private key: sealed to a service key held here, its public half
    /// the record's `pub`, its MAC right.
    Opened(Zeroizing<[u8; 32]>),
    /// Opened with a service key held here, but its `pub` or MAC is wrong:
    /// not made by the key's owner (or changed since).
    Forged(&'static str),
    /// Not sealed to any service key held here (an older or newer version).
    Unopened,
}

/// A folder key opened from its record: ((folder, version), private key).
type OpenedFolder = ((String, u64), Zeroizing<[u8; 32]>);

/// The folder records of an account not in `known` that `service` opens
/// (each checked: [`check_record`]). Those the service keys open but that
/// fail their checks stop being sealed to, at once.
async fn open_folder_records(
    state: &State,
    account_id: i64,
    service: HashMap<u64, Zeroizing<[u8; 32]>>,
    known: HashSet<(String, u64)>,
) -> Result<Vec<OpenedFolder>> {
    use sqlx::Row;
    let rows = sqlx::query("SELECT folder, version, record FROM za_folders WHERE account_id = $1 LIMIT $2")
        .bind(account_id)
        .bind(MAX_FOLDER_RECORDS)
        .fetch_all(&state.db.pool)
        .await?;
    let todo: Vec<(String, u64, String)> = rows
        .iter()
        .map(|r| (r.get::<String, _>(0), r.get::<i64, _>(1) as u64, r.get::<String, _>(2)))
        .filter(|(f, v, _)| !known.contains(&(f.clone(), *v)))
        .collect();
    if todo.is_empty() {
        return Ok(Vec::new());
    }
    // HPKE for each record: off the async threads.
    let (opened, forged): (Vec<OpenedFolder>, Vec<(String, u64, &'static str)>) = tokio::task::spawn_blocking(move || {
        let (mut opened, mut forged) = (Vec::new(), Vec::new());
        for (f, v, rec) in todo {
            let record: serde_json::Value = serde_json::from_str(&rec).unwrap_or_default();
            match check_record(&service, &f, v, &record) {
                RecordCheck::Opened(k) => opened.push(((f, v), k)),
                RecordCheck::Forged(why) => forged.push((f, v, why)),
                RecordCheck::Unopened => {}
            }
        }
        (opened, forged)
    })
    .await?;
    for (folder, version, why) in forged {
        refuse_record(state, account_id, &folder, version, why).await?;
    }
    Ok(opened)
}

/// Value of `za_folders.verified` for a record refused in Open mode: never
/// sealed to or proven again (an app registers a new version instead).
pub const REFUSED: i64 = -1;

/// A folder record that the service key opens but that isn't right: never
/// sealed to or proven again.
async fn refuse_record(state: &State, account_id: i64, folder: &str, version: u64, why: &str) -> Result<()> {
    let r = {
        let _g = state.db.wl().await;
        sqlx::query("UPDATE za_folders SET verified = $1 WHERE account_id = $2 AND folder = $3 AND version = $4 AND verified <> $1")
            .bind(REFUSED)
            .bind(account_id)
            .bind(folder)
            .bind(version as i64)
            .execute(&state.db.pool)
            .await?
    };
    tracing::warn!(account_id, folder, version, why, "zero-access folder key record refused");
    if r.rows_affected() > 0 {
        dirty(account_id);
        state.event("warn", "zero-access", &format!("folder key {folder}.{version} of account {account_id} refused: {why}"));
    }
    Ok(())
}

/// Checks a folder record with the service keys held here: `sealed` opened
/// with one of them (info "pinal-za/v1 folder", AAD
/// "folder:mail:<folder>:<version>"), its private key's public half the
/// record's `pub`, and its `mac` (HMAC-SHA256 keyed by HKDF(that service
/// key, "pinal-za/v1 folder-mac") over the canonical JSON of the record
/// without `mac`) right.
pub(crate) fn check_record(service: &HashMap<u64, Zeroizing<[u8; 32]>>, folder: &str, version: u64, record: &serde_json::Value) -> RecordCheck {
    let field = |k: &str| record.get(k).and_then(|v| v.as_str()).and_then(|s| unb64(s).ok());
    let (Some(public), Some(sealed)) = (field("pub").and_then(|p| array32(&p).ok()), field("sealed")) else { return RecordCheck::Unopened };
    let aad = format!("folder:mail:{folder}:{version}");
    // The newest service key first: that's the one records are made under.
    let mut versions: Vec<&u64> = service.keys().collect();
    versions.sort_unstable_by(|a, b| b.cmp(a));
    for v in versions {
        let Ok(opened) = open(&service[v], &sealed, FOLDER_INFO, &aad) else { continue };
        let Ok(private) = array32(&opened) else { return RecordCheck::Forged("its sealed key isn't a key") };
        let private = Zeroizing::new(private);
        if public_of(&private).is_none_or(|p| p != public) {
            return RecordCheck::Forged("its pub isn't its sealed key's");
        }
        let Some(want) = folder_mac(&service[v], record) else { return RecordCheck::Forged("it has no canonical form") };
        let given = field("mac").unwrap_or_default();
        if !bool::from(subtle::ConstantTimeEq::ct_eq(given.as_slice(), want.as_slice())) {
            return RecordCheck::Forged("its MAC is wrong");
        }
        return RecordCheck::Opened(private);
    }
    RecordCheck::Unopened
}

/// A folder record's MAC with service private key `service`: HMAC-SHA256,
/// keyed by HKDF(service, "pinal-za/v1 folder-mac"), over the canonical
/// JSON of the record without `mac`. `None` when it has no canonical form.
pub fn folder_mac(service: &[u8; 32], record: &serde_json::Value) -> Option<[u8; 32]> {
    use hmac::Mac;
    let mut body = record.as_object()?.clone();
    body.remove("mac");
    let text = canonical(&serde_json::Value::Object(body))?;
    let key = hkdf(service, "pinal-za/v1 folder-mac");
    let mut mac = <hmac::Hmac<Sha256> as hmac::KeyInit>::new_from_slice(key.as_ref()).ok()?;
    mac.update(text.as_bytes());
    Some(mac.finalize().into_bytes().into())
}

/// za.js's canonical JSON (RFC 8785 for whole numbers): keys sorted by
/// UTF-16 code units, no whitespace. `None` for fractions or nesting past 32.
pub fn canonical(v: &serde_json::Value) -> Option<String> {
    fn write(v: &serde_json::Value, out: &mut String, depth: usize) -> Option<()> {
        use serde_json::Value;
        if depth >= 32 {
            return None;
        }
        match v {
            Value::Null | Value::Bool(_) | Value::String(_) => out.push_str(&v.to_string()),
            Value::Number(n) => {
                if !(n.is_i64() || n.is_u64()) {
                    return None;
                }
                out.push_str(&n.to_string());
            }
            Value::Array(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write(item, out, depth + 1)?;
                }
                out.push(']');
            }
            Value::Object(map) => {
                let mut keys: Vec<&String> = map.keys().collect();
                keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
                out.push('{');
                for (i, k) in keys.into_iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push_str(&Value::String(k.clone()).to_string());
                    out.push(':');
                    write(&map[k], out, depth + 1)?;
                }
                out.push('}');
            }
        }
        Some(())
    }
    let mut out = String::new();
    write(v, &mut out, 0)?;
    Some(out)
}

/// The X25519 public half of a private key.
pub(crate) fn public_of(private: &[u8; 32]) -> Option<[u8; 32]> {
    let sk = PrivateKey::from_bytes(private).ok()?;
    <Kem as hpke::Kem>::sk_to_pk(&sk).to_bytes().as_slice().try_into().ok()
}

/// Every minute: re-check the app passwords behind open keys (so deleting
/// one, or switching Mail to Private, cuts connected apps off), and drop keys
/// nobody has used for a while.
pub async fn keeper(state: State) {
    let mut tick = tokio::time::interval(Duration::from_secs(60));
    loop {
        tick.tick().await;
        let entries: Vec<(i64, Vec<Cred>, bool)> = UNLOCKED
            .lock()
            .iter()
            .map(|(id, u)| (*id, u.creds.clone(), u.sessions == 0 && u.last_used.elapsed() > IDLE))
            .collect();
        for (account_id, creds, idle) in entries {
            if idle {
                lock(&state, account_id);
                continue;
            }
            let mut valid = Vec::new();
            let mut unreachable = false;
            for (user, auth) in creds {
                match internal(&state, "app-password", serde_json::json!({ "service": "mail", "userId": user, "auth": auth.as_str() })).await {
                    Ok(Some(_)) => valid.push((user, auth)),
                    Ok(None) => {}
                    Err(_) => unreachable = true,
                }
            }
            if valid.is_empty() && !unreachable {
                // Sessions still connected now see sealed rows and can't
                // fetch bodies: the app is effectively cut off.
                lock(&state, account_id);
            } else if let Some(u) = UNLOCKED.lock().get_mut(&account_id) {
                if !unreachable {
                    u.creds = valid;
                }
            }
        }
        KEYS.lock().retain(|_, (at, _)| at.elapsed() < Duration::from_secs(600));
    }
}

// ── Moving an existing mailbox over ──────────────────────────────────────────

/// Seals every message stored before the account became zero-access. The
/// one time the server reads old mail on purpose: it was readable here
/// before, and isn't afterwards.
pub async fn migrate(state: &State, account: &crate::db::Account) -> Result<()> {
    use sqlx::Row;
    let Some(key) = stored_key(state, account.id).await? else { return Ok(()) };
    state.db.forget_submission_reports(account.id).await?;
    let mut done = 0usize;
    // Each mailbox's key, looked up once.
    let mut targets: HashMap<i64, SealKey> = HashMap::new();
    loop {
        let rows = sqlx::query(
            "SELECT m.id, m.blob, m.mailbox_id FROM messages m JOIN mailboxes b ON b.id = m.mailbox_id
             WHERE b.account_id = $1 AND m.envelope NOT LIKE 'za1:%' ORDER BY m.id LIMIT 100",
        )
        .bind(account.id)
        .fetch_all(&state.db.pool)
        .await?;
        if rows.is_empty() {
            break;
        }
        for r in rows {
            let (id, old, mailbox): (i64, String, i64) = (r.get(0), r.get(1), r.get(2));
            let to = match targets.get(&mailbox) {
                Some(t) => t.clone(),
                None => {
                    let t = seal_target(state, account.id, &key, mailbox).await?;
                    targets.insert(mailbox, t.clone());
                    t
                }
            };
            let raw = state.blobs.get(&old).await?;
            let summary = crate::mime::summarize(&raw);
            let sealed = seal_message(account.id, &to, &raw, &summary)?;
            state.blobs.put_sealed(&sealed.blob_key, sealed.blob).await?;
            sqlx::query(
                "UPDATE messages SET blob = $1, envelope = $2, bodystructure = '', body = '', subject = '', from_addr = '', meta = '', msgid = $3 WHERE id = $4",
            )
            .bind(&sealed.blob_key)
            .bind(&sealed.row)
            .bind(&sealed.msgid)
            .bind(id)
            .execute(&state.db.pool)
            .await?;
            // Its plaintext search index goes too (sealed rows are never indexed).
            if state.db.fts.load(std::sync::atomic::Ordering::Relaxed) {
                let col = crate::dbx::fts_id_col(&state.db);
                let _ = sqlx::query(sqlx::AssertSqlSafe(format!("DELETE FROM message_fts WHERE {col} = $1"))).bind(id).execute(&state.db.pool).await;
            }
            if state.db.release_blob(&old).await.unwrap_or(false) {
                let _ = state.blobs.delete(&old).await;
            }
            done += 1;
        }
    }
    if done > 0 {
        state.event("info", "zero-access", &format!("sealed {done} existing messages of {}", account.email));
    }
    Ok(())
}

// ── Calendars and contacts (DAV) ─────────────────────────────────────────────

/// Header magic of a sealed DAV object (calendar event, card, file).
const DAV_MAGIC: &[u8; 4] = b"PZD1";
/// Header magic of a sealed DAV object whose content key is sealed to a
/// collection's folder key.
const DAV_MAGIC_FOLDER: &[u8; 4] = b"PZD2";

/// The folder name of a calendar's or address book's folder key (its REST id).
pub fn collection_folder(node_id: i64) -> String {
    format!("c{node_id}")
}

/// Whether a folder name is a DAV collection's (`c<digits>`): those are
/// registered over `/v1/dav/za`, with calendar and contacts scopes.
pub fn is_collection_folder(folder: &str) -> bool {
    folder.strip_prefix('c').is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// Seal a calendar object, vCard or file of a zero-access account to `to`:
/// "PZD1" | version u32 | id(16) | ek len u16 | ek | PZA1 file for the
/// service key, "PZD2" | version u32 | folder len u8 | folder | id(16) | ek
/// len u16 | ek | PZA1 file for a collection's folder key. The content key
/// is bound to the object's random id (so it survives moves and renames).
pub fn seal_dav(to: &SealKey, plaintext: &[u8]) -> Result<Vec<u8>> {
    Ok(seal_dav_also(to, &[], plaintext)?.0)
}

/// A content key sealed to one more key: (that key, the sealed content key).
pub type ExtraKey = (KeyRef, Vec<u8>);

/// [`seal_dav`], with the content key sealed to each of `also` as well
/// (kept beside the object: src/za_bindings.rs).
pub(crate) fn seal_dav_also(to: &SealKey, also: &[SealKey], plaintext: &[u8]) -> Result<(Vec<u8>, Vec<ExtraKey>)> {
    let id = random::<16>();
    let content_key = Zeroizing::new(random::<32>());
    let ek = seal(&to.public, content_key.as_ref(), CONTENT_KEY_INFO, &dav_item(&id))?;
    let mut out = dav_header(&to.key, &id, &ek)?;
    out.extend(encrypt_file(&content_key, "dav", plaintext));
    Ok((out, seal_content_key(content_key.as_ref(), &id, also)?))
}

fn seal_content_key(content_key: &[u8], id: &[u8], to: &[SealKey]) -> Result<Vec<ExtraKey>> {
    to.iter().map(|k| Ok((k.key.clone(), seal(&k.public, content_key, CONTENT_KEY_INFO, &dav_item(id))?))).collect()
}

/// A sealed DAV object's content key sealed to each of `also`, with the
/// account's keys open; `None` when the object's key isn't open here.
pub(crate) fn dav_extra_keys(account_id: i64, data: &[u8], also: &[SealKey]) -> Result<Option<Vec<ExtraKey>>> {
    let (from, id, ek, _) = split_dav(data)?;
    let Some(k) = keys_for(account_id, &from) else { return Ok(None) };
    let content_key = open(&k, ek, CONTENT_KEY_INFO, &dav_item(id))?;
    seal_content_key(&content_key, id, also).map(Some)
}

/// A sealed DAV object as it reads for the holder of `key`: the same file
/// under a header with `ek`, its content key sealed to that key.
pub(crate) fn dav_under(data: &[u8], key: &KeyRef, ek: &[u8]) -> Result<Vec<u8>> {
    let (_, id, _, file) = split_dav(data)?;
    let mut out = dav_header(key, id, ek)?;
    out.extend_from_slice(file);
    Ok(out)
}

fn dav_item(id: &[u8]) -> String {
    format!("item:dav:{}", hex::encode(id))
}

fn dav_header(key: &KeyRef, id: &[u8], ek: &[u8]) -> Result<Vec<u8>> {
    ensure!(id.len() == 16, "bad object id");
    ensure!((MIN_EK..=MAX_EK).contains(&ek.len()), "bad sealed key length");
    let version = u32::try_from(key.version()).ok().context("key version out of range")?;
    let mut out = Vec::with_capacity(ek.len() + 96);
    match key {
        KeyRef::Service(_) => {
            out.extend_from_slice(DAV_MAGIC);
            out.extend_from_slice(&version.to_be_bytes());
        }
        KeyRef::Folder(f, _) => {
            ensure!(valid_folder(f), "bad folder name");
            out.extend_from_slice(DAV_MAGIC_FOLDER);
            out.extend_from_slice(&version.to_be_bytes());
            out.push(f.len() as u8);
            out.extend_from_slice(f.as_bytes());
        }
    }
    out.extend_from_slice(id);
    out.extend_from_slice(&(ek.len() as u16).to_be_bytes());
    out.extend_from_slice(ek);
    Ok(out)
}

/// A sealed DAV object's parts: (key, id, ek, PZA1 file).
pub(crate) type DavParts<'a> = (KeyRef, &'a [u8], &'a [u8], &'a [u8]);

/// A sealed DAV object's key, object id, sealed content key and PZA1 file.
pub(crate) fn split_dav(data: &[u8]) -> Result<DavParts<'_>> {
    ensure!(data.len() > 8, "not a sealed object");
    let version = u32::from_be_bytes(data[4..8].try_into()?) as u64;
    let (key, at) = match &data[..4] {
        m if m == DAV_MAGIC => (KeyRef::Service(version), 8),
        m if m == DAV_MAGIC_FOLDER => {
            let len = data[8] as usize;
            ensure!(data.len() > 9 + len, "truncated sealed object");
            let folder = std::str::from_utf8(&data[9..9 + len]).ok().filter(|f| valid_folder(f)).context("bad folder name")?;
            (KeyRef::Folder(folder.to_owned(), version), 9 + len)
        }
        _ => bail!("not a sealed object"),
    };
    ensure!(data.len() > at + 18, "truncated sealed object");
    let id = &data[at..at + 16];
    let ek_len = u16::from_be_bytes(data[at + 16..at + 18].try_into()?) as usize;
    ensure!(ek_len <= MAX_EK && data.len() > at + 18 + ek_len, "truncated sealed object");
    Ok((key, id, &data[at + 18..at + 18 + ek_len], &data[at + 18 + ek_len..]))
}

/// Whether data is a sealed DAV object (`PZD1` or `PZD2`, a whole header).
pub fn is_sealed_dav(data: &[u8]) -> bool {
    split_dav(data).is_ok()
}

/// The key a sealed DAV object's content key is sealed to.
pub fn dav_key_ref(data: &[u8]) -> Result<KeyRef> {
    Ok(split_dav(data)?.0)
}

/// Open a sealed DAV object with the account's keys in memory.
pub fn open_dav(account_id: i64, data: &[u8]) -> Result<Vec<u8>> {
    let (key, id, ek, file) = split_dav(data)?;
    let k = keys_for(account_id, &key).ok_or_else(|| anyhow!("these calendars and contacts are zero-access and locked"))?;
    let content_key = Zeroizing::new(array32(&open(&k, ek, CONTENT_KEY_INFO, &dav_item(id))?)?);
    decrypt_file(&content_key, "dav", file)
}

/// Open a sealed DAV object with a given private key (the service key or
/// the folder key its header names): what an app does on the device.
pub fn open_dav_with(private: &[u8; 32], data: &[u8]) -> Result<Vec<u8>> {
    let (_, id, ek, file) = split_dav(data)?;
    let content_key = Zeroizing::new(array32(&open(private, ek, CONTENT_KEY_INFO, &dav_item(id))?)?);
    decrypt_file(&content_key, "dav", file)
}

/// A sealed DAV object with its content key sealed again to `to`, with the
/// account's keys open: `None` when it's already sealed to `to` or its key
/// isn't open here. The file is untouched.
pub fn rekey_dav(account_id: i64, data: &[u8], to: &SealKey) -> Result<Option<Vec<u8>>> {
    let (from, id, ek, file) = split_dav(data)?;
    if from == to.key {
        return Ok(None);
    }
    let Some(k) = keys_for(account_id, &from) else { return Ok(None) };
    let item = dav_item(id);
    let content_key = open(&k, ek, CONTENT_KEY_INFO, &item)?;
    let new_ek = seal(&to.public, &content_key, CONTENT_KEY_INFO, &item)?;
    let mut out = dav_header(&to.key, id, &new_ek)?;
    out.extend_from_slice(file);
    Ok(Some(out))
}

/// What a DAV object of `principal` bound at `paths` (its bindings) is
/// sealed to: its collection's folder key when every binding is in
/// collections that share one; else the service key (files, the scheduling
/// inbox, and resources bound into collections with different keys, which
/// the service key opens in all of them).
pub async fn dav_target(state: &State, account_id: i64, mail: &MailKey, principal: i64, paths: &[String]) -> Result<SealKey> {
    let mut target: Option<SealKey> = None;
    let mut parents: Vec<&str> = paths.iter().map(|p| p.rsplit_once('/').map(|(a, _)| a).unwrap_or("")).collect();
    parents.sort_unstable();
    parents.dedup();
    for parent in parents {
        let t = match state.db.dav_node(principal, parent).await? {
            Some(c) if c.collection && matches!((c.kind.as_str(), c.section()), ("calendar", "calendars") | ("addressbook", "addressbooks")) => {
                seal_target_folder(state, account_id, mail, &collection_folder(c.id)).await?
            }
            _ => SealKey::service(mail),
        };
        match &target {
            Some(prev) if prev.key != t.key => return Ok(SealKey::service(mail)),
            Some(_) => {}
            None => target = Some(t),
        }
    }
    Ok(target.unwrap_or_else(|| SealKey::service(mail)))
}

/// Notes which key the DAV blob `blob` is sealed to (`za_dav_keys`), so the
/// reseal passes find what isn't sealed to its collection's key in SQL.
pub async fn note_dav_key(state: &State, blob: &str, key: &KeyRef) -> Result<()> {
    let _g = state.db.wl().await;
    sqlx::query("INSERT INTO za_dav_keys (blob, key_ref) VALUES ($1, $2) ON CONFLICT (blob) DO UPDATE SET key_ref = excluded.key_ref")
        .bind(blob)
        .bind(key.encode())
        .execute(&state.db.pool)
        .await?;
    Ok(())
}

/// A calendar object's or card's UID as kept in the index of a zero-access
/// account: a keyed hash (UIDs stay unique per collection without being readable).
pub fn hash_uid(account_id: i64, uid: &str) -> String {
    if uid.is_empty() {
        return String::new();
    }
    let mut h = Sha256::new();
    h.update(format!("pinal-za/v1 dav-uid:{account_id}:{uid}"));
    format!("z:{}", &hex::encode(h.finalize())[..40])
}

/// The mail key of the account a DAV principal belongs to, if zero-access.
pub async fn dav_key(state: &State, principal_account: Option<i64>) -> Option<(i64, MailKey)> {
    let id = principal_account?;
    let acc = state.db.get_account(id).await.ok()??;
    mail_key(state, &acc).await.ok().flatten().map(|k| (id, k))
}

/// Seals the calendars, contacts and files stored before the account became
/// zero-access (as `migrate` does for mail).
pub async fn migrate_dav(state: &State, account: &crate::db::Account) -> Result<()> {
    let Some(key) = stored_key(state, account.id).await? else { return Ok(()) };
    let Some(p) = state.db.dav_principal_for_account(account.id).await? else { return Ok(()) };
    crate::za_collections::hide_comps(&state.db, Some(p.id)).await?;
    let n = crate::dav::seal_existing(state, &p, &key).await?;
    if n > 0 {
        state.event("info", "zero-access", &format!("sealed {n} calendar, contact and file objects of {}", account.email));
    }
    Ok(())
}

// ── Ending sessions (Open → Private) ─────────────────────────────────────────

/// End an account's live sessions and drop its keys now: Pinal Accounts
/// calls this when Mail leaves Open mode, or an app password is deleted.
pub fn revoke(state: &State, account_id: i64) {
    state.za_kicked.insert(account_id, Instant::now());
    lock(state, account_id);
    KEYS.lock().remove(&account_id);
    state.event("info", "zero-access", &format!("ended the sessions of account {account_id}"));
}

/// Resolves once the account's sessions are ended after `since` (never
/// for `None`): for a connection waiting on its client to notice at once.
pub async fn kicked(state: State, who: Option<(i64, Instant)>) {
    let Some((id, since)) = who else { return std::future::pending().await };
    loop {
        tokio::time::sleep(Duration::from_secs(2)).await;
        if kicked_since(&state, id, since) {
            return;
        }
    }
}

/// Whether the account's sessions were ended after `since` (a session's start).
pub fn kicked_since(state: &State, account_id: i64, since: Instant) -> bool {
    state.za_kicked.get(&account_id).is_some_and(|t| *t > since)
}

// ── Ciphertext for Pinal's apps (Private mode, the REST API) ────────────────

/// (key, ek, sealed index) of a sealed row.
pub fn row_parts(envelope: &str) -> Option<(KeyRef, String, String)> {
    let (_, k, ek, idx) = parse_row(envelope)?;
    Some((k, ek.to_string(), idx.to_string()))
}

/// The `envelope` column of a sealed message: `za1:<account>:<key>:<ek>:<idx>`,
/// `<key>` as [`KeyRef::encode`] writes it.
pub fn row_for(account_id: i64, key: &KeyRef, ek: &str, idx: &str) -> String {
    format!("{ROW}{account_id}:{}:{ek}:{idx}", key.encode())
}

/// The stored blob (PZM1, or PZM2 for a folder key) for an app-sealed
/// message: header with the sealed content key, then the app's PZA1 file.
pub fn blob_for(key: &KeyRef, ek: &[u8], file: &[u8]) -> Result<Vec<u8>> {
    ensure!(file.len() >= HEADER + TAG && &file[..4] == b"PZA1", "the message must be a Pinal encrypted file (PZA1)");
    let mut blob = blob_header(key, ek, file.len())?;
    blob.extend_from_slice(file);
    Ok(blob)
}

/// The key named in a stored message's header.
pub fn blob_key_ref(data: &[u8]) -> Result<KeyRef> {
    Ok(split_blob(data)?.0)
}

/// A sealed blob with a new sealed content key (reseal: rotation, moves).
pub fn rekey_blob(data: &[u8], key: &KeyRef, ek: &[u8]) -> Result<Vec<u8>> {
    let (_, _, file) = split_blob(data)?;
    blob_for(key, ek, file)
}

// ── Folder keys (ZERO-ACCESS.md 3) ─────────────────────────────────────────────────────

/// What new mail for a mailbox is sealed to ([`seal_target_folder`] for
/// its folder, `m<mailbox id>`).
pub async fn seal_target(state: &State, account_id: i64, mail: &MailKey, mailbox_id: i64) -> Result<SealKey> {
    seal_target_folder(state, account_id, mail, &mailbox_folder(mailbox_id)).await
}

/// What new content of a folder (a mailbox, a calendar or address book) is
/// sealed to: its newest folder key that was proven under the current
/// service key version (`mail.version`), else the service key. A folder key
/// from before a rotation isn't used: its private half is sealed to a
/// service key that may be retired, so content goes to the new service key
/// until the app registers a folder key under it.
pub async fn seal_target_folder(state: &State, account_id: i64, mail: &MailKey, folder: &str) -> Result<SealKey> {
    seal_target_folder_db(&state.db, account_id, mail, folder).await
}

/// [`seal_target_folder`] for code that has the database only.
pub(crate) async fn seal_target_folder_db(db: &crate::db::Db, account_id: i64, mail: &MailKey, folder: &str) -> Result<SealKey> {
    use sqlx::Row;
    let row = sqlx::query(
        "SELECT version, public_key FROM za_folders WHERE account_id = $1 AND folder = $2 AND verified = 1 AND service_version = $3
         ORDER BY version DESC LIMIT 1",
    )
    .bind(account_id)
    .bind(folder)
    .bind(mail.version as i64)
    .fetch_optional(&db.pool)
    .await?;
    if let Some(r) = row {
        match unb64(&r.get::<String, _>(1)).ok().and_then(|p| array32(&p).ok()) {
            Some(public) => return Ok(SealKey { key: KeyRef::Folder(folder.to_owned(), r.get::<i64, _>(0) as u64), public }),
            None => tracing::warn!(account_id, folder, "unreadable folder key; sealing to the service key"),
        }
    }
    Ok(SealKey::service(mail))
}

/// The folder keys new mail is sealed to, by folder: (version, public key).
pub async fn active_folders(state: &State, account_id: i64, service_version: u64) -> Result<HashMap<String, (u64, [u8; 32])>> {
    use sqlx::Row;
    let rows = sqlx::query("SELECT folder, version, public_key FROM za_folders WHERE account_id = $1 AND verified = 1 AND service_version = $2")
        .bind(account_id)
        .bind(service_version as i64)
        .fetch_all(&state.db.pool)
        .await?;
    let mut out: HashMap<String, (u64, [u8; 32])> = HashMap::new();
    for r in rows {
        let (folder, version) = (r.get::<String, _>(0), r.get::<i64, _>(1) as u64);
        let Some(public) = unb64(&r.get::<String, _>(2)).ok().and_then(|p| array32(&p).ok()) else { continue };
        if out.get(&folder).is_none_or(|(v, _)| *v < version) {
            out.insert(folder, (version, public));
        }
    }
    Ok(out)
}

/// A key for the challenges below, new at each start (a challenge lives
/// ten minutes).
static CHALLENGE_SECRET: LazyLock<Zeroizing<[u8; 32]>> = LazyLock::new(|| Zeroizing::new(random::<32>()));

fn challenge_label(account_id: i64, folder: &str, version: u64, service_version: u64, expires: i64) -> String {
    format!("folder-challenge:{account_id}:{folder}:{version}:{service_version}:{expires}")
}

fn challenge_nonce(label: &str) -> Zeroizing<[u8; 32]> {
    let mut ikm = Zeroizing::new(CHALLENGE_SECRET.to_vec());
    ikm.extend_from_slice(label.as_bytes());
    hkdf(&ikm, "pinal-za/v1 folder-challenge-nonce")
}

/// A folder key registration challenge: a nonce sealed to the current
/// service key (info "pinal-za/v1 folder-challenge", AAD
/// "folder-challenge:<account>:<folder>:<version>:<serviceVersion>:<expires>").
/// Only the holder of the service private key opens it, and its proof
/// (`<expires>.<b64url nonce>`) is what lets a folder key be sealed to: a
/// token alone (an app without the keys, a stolen token) can't make the
/// server seal mail to a key of its choosing. Stateless: the nonce is
/// derived from the label with a key of this process.
pub fn folder_challenge(account_id: i64, folder: &str, version: u64, mail: &MailKey, now: i64) -> Result<(Vec<u8>, i64)> {
    let expires = now + CHALLENGE_TTL;
    let label = challenge_label(account_id, folder, version, mail.version, expires);
    let nonce = challenge_nonce(&label);
    Ok((seal(&mail.public, nonce.as_ref(), CHALLENGE_INFO, &label)?, expires))
}

/// Whether `proof` answers a challenge for this folder key under service
/// key version `service_version`, and hasn't expired.
pub fn check_folder_proof(account_id: i64, folder: &str, version: u64, service_version: u64, proof: &str, now: i64) -> bool {
    let Some((expires, nonce)) = proof.trim().split_once('.') else { return false };
    let Ok(expires) = expires.parse::<i64>() else { return false };
    if expires < now || expires > now + CHALLENGE_TTL || nonce.len() > 64 {
        return false;
    }
    let Ok(given) = unb64(nonce) else { return false };
    let want = challenge_nonce(&challenge_label(account_id, folder, version, service_version, expires));
    bool::from(subtle::ConstantTimeEq::ct_eq(given.as_slice(), want.as_slice()))
}

/// Checks a folder record's fields as an app sends it: service "mail", its
/// folder and version, a 32-byte `pub` that can be sealed to, `sealed` and
/// `mac` in base64url. Returns the public key.
pub fn check_folder_record(folder: &str, version: u64, record: &serde_json::Value) -> Result<[u8; 32], &'static str> {
    const SHAPE: &str = "A folder record has service \"mail\", its folder, version, pub, sealed and mac.";
    if !valid_folder(folder) || !(1..=MAX_VERSION).contains(&version) {
        return Err("Folder names are 1 to 64 letters, digits, - and _; versions run from 1 to 4294967295.");
    }
    let s = |k: &str| record.get(k).and_then(|v| v.as_str());
    if s("folder") != Some(folder) || record.get("version").and_then(|v| v.as_u64()) != Some(version) || s("service") != Some("mail") {
        return Err(SHAPE);
    }
    let public = s("pub").and_then(|p| unb64(p).ok()).and_then(|p| array32(&p).ok()).ok_or(SHAPE)?;
    let sealed = s("sealed").and_then(|p| unb64(p).ok()).ok_or(SHAPE)?;
    let mac = s("mac").and_then(|p| unb64(p).ok()).ok_or(SHAPE)?;
    if !(32 + 32 + TAG..=512).contains(&sealed.len()) || mac.is_empty() || mac.len() > 128 {
        return Err(SHAPE);
    }
    // A key that can't be sealed to (a low-order point) would make arrival
    // fall back on every message: refused here instead.
    if seal(&public, b"", "pinal-za/v1 folder-check", "").is_err() {
        return Err("That folder key's pub can't be sealed to.");
    }
    Ok(public)
}

/// A folder key was registered (and proven): an Open-mode session opens it
/// at once (if its record checks out) and reseals that mailbox's mail, or
/// that calendar's or address book's objects, to it.
pub async fn folder_registered(state: &State, account_id: i64, folder: &str, version: u64, record: &serde_json::Value) {
    dirty(account_id);
    let service = match UNLOCKED.lock().get(&account_id) {
        Some(u) => u.keys.clone(),
        None => return,
    };
    let (f, rec) = (folder.to_owned(), record.clone());
    let checked = tokio::task::spawn_blocking(move || check_record(&service, &f, version, &rec)).await.unwrap_or(RecordCheck::Unopened);
    match checked {
        RecordCheck::Opened(private) => {
            if let Some(u) = UNLOCKED.lock().get_mut(&account_id) {
                u.folders.insert((folder.to_owned(), version), private);
            }
        }
        RecordCheck::Forged(why) => {
            if let Err(e) = refuse_record(state, account_id, folder, version, why).await {
                tracing::warn!(account_id, error = %e, "zero-access: refusing a folder key record failed");
            }
            return;
        }
        RecordCheck::Unopened => {}
    }
    if let Some(scope) = folder_scope(folder) {
        reseal_soon(state, account_id, scope);
    }
}

/// The mailbox (`m<id>`) or collection (`c<id>`) a folder name is for.
pub fn folder_scope(folder: &str) -> Option<Scope> {
    let id = |p: char| folder.strip_prefix(p).filter(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())).and_then(|n| n.parse().ok());
    id('m').map(Scope::Mailbox).or_else(|| id('c').map(Scope::Collection))
}

// ── Resealing in Open mode (moves, copies, new folder keys, rotation) ───────

/// What a reseal pass looks at: everything, one mailbox's mail, or one
/// calendar's or address book's objects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    All,
    Mailbox(i64),
    Collection(i64),
}

/// Reseal work waiting per account: everything, or some mailboxes and
/// collections.
#[derive(Default)]
struct Pending {
    running: bool,
    all: bool,
    boxes: HashSet<i64>,
    colls: HashSet<i64>,
}

impl Pending {
    /// One more thing to look at. Past `PENDING_BOXES` mailboxes and
    /// collections, the next pass covers everything instead.
    fn add(&mut self, scope: Scope) {
        if self.all {
            return;
        }
        let full = self.boxes.len() + self.colls.len() >= PENDING_BOXES;
        match scope {
            Scope::Mailbox(m) if !full || self.boxes.contains(&m) => {
                self.boxes.insert(m);
            }
            Scope::Collection(c) if !full || self.colls.contains(&c) => {
                self.colls.insert(c);
            }
            _ => {
                self.all = true;
                self.boxes.clear();
                self.colls.clear();
            }
        }
    }
    fn is_empty(&self) -> bool {
        !self.all && self.boxes.is_empty() && self.colls.is_empty()
    }
}

static RESEAL: LazyLock<Mutex<HashMap<i64, Pending>>> = LazyLock::new(|| Mutex::new(HashMap::new()));
/// Accounts whose every message (false) or DAV object (true) was found
/// sealed to its folder's key, with the keys that were (so a pass at each
/// unlock is skipped until they change).
static CLEAN: LazyLock<Mutex<HashMap<(i64, bool), String>>> = LazyLock::new(|| Mutex::new(HashMap::new()));
/// Most mailboxes and collections remembered per account before a pass
/// covers them all.
const PENDING_BOXES: usize = 256;
/// Messages or objects read per query in a pass.
const RESEAL_PAGE: i64 = 100;

/// Forget that an account's messages and objects are all sealed to their
/// folder's key (an app moved one without resealing it, a key changed).
pub fn dirty(account_id: i64) {
    let mut c = CLEAN.lock();
    c.remove(&(account_id, false));
    c.remove(&(account_id, true));
}

/// After a move or copy into a mailbox or collection (or for everything):
/// while the account's keys are open (Open mode), reseal the content keys
/// of its messages and objects that aren't sealed to their folder's key, in
/// the background. Does nothing for a locked account (Private mode: the app
/// reseals). Never blocks.
pub fn reseal_soon(state: &State, account_id: i64, scope: Scope) {
    if !is_unlocked(account_id) {
        return;
    }
    let mut q = RESEAL.lock();
    let p = q.entry(account_id).or_default();
    p.add(scope);
    if p.running {
        return;
    }
    p.running = true;
    drop(q);
    let st = state.clone();
    tokio::spawn(async move {
        // Gives the account's slot back if the task ends early (a panic);
        // a normal end gives it back under the same lock that saw no work.
        struct Slot(i64, bool);
        impl Drop for Slot {
            fn drop(&mut self) {
                if self.1 {
                    RESEAL.lock().remove(&self.0);
                }
            }
        }
        let mut slot = Slot(account_id, true);
        loop {
            let (all, boxes, colls) = {
                let mut q = RESEAL.lock();
                let Some(p) = q.get_mut(&account_id) else {
                    slot.1 = false;
                    return;
                };
                if p.is_empty() {
                    q.remove(&account_id);
                    slot.1 = false;
                    return;
                }
                let job = (p.all, p.boxes.drain().collect::<Vec<_>>(), p.colls.drain().collect::<Vec<_>>());
                p.all = false;
                job
            };
            if all || !boxes.is_empty() {
                match reseal_account(&st, account_id, (!all).then_some(&boxes[..])).await {
                    Ok(n) if n > 0 => tracing::info!(account_id, resealed = n, "zero-access content keys resealed"),
                    Ok(_) => {}
                    Err(e) => tracing::warn!(account_id, error = %e, "zero-access reseal stopped"),
                }
            }
            if all || !colls.is_empty() {
                match reseal_dav_account(&st, account_id, (!all).then_some(&colls[..])).await {
                    Ok(n) if n > 0 => tracing::info!(account_id, resealed = n, "zero-access calendar and contacts keys resealed"),
                    Ok(_) => {}
                    Err(e) => tracing::warn!(account_id, error = %e, "zero-access calendar and contacts reseal stopped"),
                }
            }
        }
    });
}

/// Which folder keys content is sealed to now: a pass found everything
/// sealed under these keys can be skipped until they change.
async fn fingerprint(state: &State, account_id: i64, mail: &MailKey) -> Result<String> {
    let mut active: Vec<(String, u64)> = active_folders(state, account_id, mail.version).await?.into_iter().map(|(f, (v, _))| (f, v)).collect();
    active.sort_unstable();
    Ok(format!("{}|{active:?}", mail.version))
}

/// Reseals, with the account's keys open, the content keys of its messages
/// (in `mailboxes`, or all) that aren't sealed to their mailbox's key
/// ([`seal_target`]): moved or copied from another mailbox, sealed before a
/// folder key was registered, or to an older key version. Messages whose
/// key isn't open here are left as they are. Returns how many were resealed.
pub async fn reseal_account(state: &State, account_id: i64, mailboxes: Option<&[i64]>) -> Result<usize> {
    use sqlx::Row;
    if !is_unlocked(account_id) {
        return Ok(0);
    }
    let Some(mail) = stored_key(state, account_id).await? else { return Ok(0) };
    let fingerprint = fingerprint(state, account_id, &mail).await?;
    if mailboxes.is_none() && CLEAN.lock().get(&(account_id, false)) == Some(&fingerprint) {
        return Ok(0);
    }
    let boxes: Vec<i64> = state.db.list_mailboxes(account_id).await?.into_iter().map(|m| m.id).filter(|id| mailboxes.is_none_or(|l| l.contains(id))).collect();
    let mut done = 0usize;
    let mut left = false;
    for mailbox in boxes {
        let to = seal_target(state, account_id, &mail, mailbox).await?;
        // Rows not already sealed to `to` (compared exactly: folder names may
        // hold LIKE wildcards). The length is a number this code made.
        let prefix = format!("{ROW}{account_id}:{}:", to.key.encode());
        let sql = format!(
            "SELECT id, uid, blob, envelope FROM messages WHERE mailbox_id = $1 AND uid > $2 AND envelope LIKE 'za1:%'
             AND substr(envelope, 1, {}) <> $3 ORDER BY uid LIMIT $4",
            prefix.len()
        );
        let mut after = 0i64;
        loop {
            if !is_unlocked(account_id) {
                return Ok(done);
            }
            let rows = sqlx::query(sqlx::AssertSqlSafe(&*sql)).bind(mailbox).bind(after).bind(&prefix).bind(RESEAL_PAGE).fetch_all(&state.db.pool).await?;
            for r in &rows {
                let (id, blob, envelope): (i64, String, String) = (r.get(0), r.get(2), r.get(3));
                match reseal_message(state, account_id, id, &blob, &envelope, &to).await {
                    Ok(true) => done += 1,
                    Ok(false) => left = true,
                    Err(e) => {
                        left = true;
                        tracing::debug!(account_id, id, error = %e, "zero-access reseal skipped a message");
                    }
                }
                tokio::task::yield_now().await;
            }
            match rows.last() {
                Some(r) if rows.len() as i64 == RESEAL_PAGE => after = r.get(1),
                _ => break,
            }
        }
    }
    if mailboxes.is_none() && !left {
        CLEAN.lock().insert((account_id, false), fingerprint);
    }
    Ok(done)
}

/// Reseals one message's content key to `to`, with the account's keys open.
/// False when it's already sealed to `to`, belongs to another account (a
/// copy into a shared mailbox) or its key isn't open here. The blob header
/// follows when it held this row's old key; the row is changed only if no
/// one changed it meanwhile.
pub async fn reseal_message(state: &State, account_id: i64, id: i64, blob: &str, envelope: &str, to: &SealKey) -> Result<bool> {
    let Some((account, from, ek, idx)) = parse_row(envelope) else { return Ok(false) };
    if account != account_id || from == to.key {
        return Ok(false);
    }
    let Some(private) = keys_for(account_id, &from) else { return Ok(false) };
    let item = format!("item:{blob}");
    let content_key = open(&private, &unb64(ek)?, CONTENT_KEY_INFO, &item)?;
    let new_ek = seal(&to.public, &content_key, CONTENT_KEY_INFO, &item)?;
    drop(content_key);
    let data = state.blobs.get_sealed(blob).await?;
    if blob_key_ref(&data).is_ok_and(|k| k == from) {
        let rekeyed = rekey_blob(&data, &to.key, &new_ek)?;
        state.blobs.replace_sealed(blob, rekeyed).await?;
    }
    drop(data);
    let row = row_for(account_id, &to.key, &b64(&new_ek), idx);
    let _g = state.db.wl().await;
    let r = sqlx::query("UPDATE messages SET envelope = $1 WHERE id = $2 AND envelope = $3").bind(&row).bind(id).bind(envelope).execute(&state.db.pool).await?;
    Ok(r.rows_affected() > 0)
}

/// What resealing one DAV object did.
#[derive(Debug, PartialEq, Eq)]
pub enum DavReseal {
    Resealed,
    /// Already sealed to the key it should be.
    Already,
    /// Left as it is: not sealed yet (the move-over runs), its key isn't
    /// open here, or it changed meanwhile.
    Left,
}

/// Reseals, with the account's keys open, the content keys of its DAV
/// objects (in `collections`, or all) that aren't sealed to their
/// collection's key ([`dav_target`]): moved or bound from another
/// collection, sealed before a folder key was registered, or to an older
/// key version. Returns how many were resealed.
pub async fn reseal_dav_account(state: &State, account_id: i64, collections: Option<&[i64]>) -> Result<usize> {
    use sqlx::Row;
    if !is_unlocked(account_id) {
        return Ok(0);
    }
    let Some(mail) = stored_key(state, account_id).await? else { return Ok(0) };
    let Some(p) = state.db.dav_principal_for_account(account_id).await? else { return Ok(0) };
    let fingerprint = fingerprint(state, account_id, &mail).await?;
    if collections.is_none() && CLEAN.lock().get(&(account_id, true)) == Some(&fingerprint) {
        return Ok(0);
    }
    // Every collection that holds objects: calendars and address books (each
    // with its folder key, if any), files and the scheduling inbox (the
    // service key).
    let colls: Vec<(i64, String)> = sqlx::query("SELECT id, path FROM dav_nodes WHERE principal_id = $1 AND collection = 1")
        .bind(p.id)
        .fetch_all(&state.db.pool)
        .await?
        .iter()
        .map(|r| (r.get(0), r.get(1)))
        .filter(|(id, _)| collections.is_none_or(|l| l.contains(id)))
        .collect();
    let mut done = 0usize;
    let mut left = false;
    for (coll, path) in colls {
        let to = dav_target(state, account_id, &mail, p.id, &[format!("{path}/-")]).await?;
        // Its sealed name and colour follow its key too (src/za_collections.rs).
        match crate::za_collections::reseal_props(state, account_id, coll, &to).await {
            Ok(true) => done += 1,
            Ok(false) => {}
            Err(e) => {
                left = true;
                tracing::debug!(account_id, coll, error = %e, "zero-access reseal skipped a collection's properties");
            }
        }
        let mut after = 0i64;
        loop {
            if !is_unlocked(account_id) {
                return Ok(done);
            }
            // Objects whose blob isn't known to be sealed to `to` (by the
            // `dav_nodes_parent` index, then the key table's primary key).
            let rows = sqlx::query(
                "SELECT n.id, n.resource_id, n.blob, n.path FROM dav_nodes n LEFT JOIN za_dav_keys k ON k.blob = n.blob
                 WHERE n.principal_id = $1 AND n.parent = $2 AND n.collection = 0 AND n.blob <> '' AND n.id > $3
                 AND (k.key_ref IS NULL OR k.key_ref <> $4) ORDER BY n.id LIMIT $5",
            )
            .bind(p.id)
            .bind(&path)
            .bind(after)
            .bind(to.key.encode())
            .bind(RESEAL_PAGE)
            .fetch_all(&state.db.pool)
            .await?;
            for r in &rows {
                let (resource, blob, node_path): (i64, String, String) = (r.get(1), r.get(2), r.get(3));
                // Bound into other collections too: sealed to what they share.
                let bindings = state.db.dav_bindings(p.id, resource).await?;
                let (target, also) = if bindings.len() > 1 {
                    let paths: Vec<String> = bindings.into_iter().map(|b| b.path).collect();
                    let target = dav_target(state, account_id, &mail, p.id, &paths).await?;
                    let also = crate::za_bindings::extra_targets(state, account_id, &mail, p.id, &target, &paths).await?;
                    (target, also)
                } else {
                    (to.clone(), Vec::new())
                };
                match reseal_dav_object(state, account_id, p.id, &blob, &node_path, &target, &also).await {
                    Ok(DavReseal::Resealed) => done += 1,
                    Ok(DavReseal::Already) => {}
                    Ok(DavReseal::Left) => left = true,
                    Err(e) => {
                        left = true;
                        tracing::debug!(account_id, blob, error = %e, "zero-access reseal skipped an object");
                    }
                }
                tokio::task::yield_now().await;
            }
            match rows.last() {
                Some(r) if rows.len() as i64 == RESEAL_PAGE => after = r.get(0),
                _ => break,
            }
        }
    }
    if collections.is_none() && !left {
        CLEAN.lock().insert((account_id, true), fingerprint);
    }
    Ok(done)
}

/// Reseals one DAV object (blob `blob`, bound at `path` among others) to
/// `to`, with the account's keys open: its sealed content key changes, its
/// file doesn't. The new blob replaces the old in every binding that still
/// has it; its ETag stays (its content is the same). Its content key is
/// kept sealed to each of `also` too (src/za_bindings.rs).
pub async fn reseal_dav_object(state: &State, account_id: i64, principal: i64, blob: &str, path: &str, to: &SealKey, also: &[SealKey]) -> Result<DavReseal> {
    let section = path.split('/').next().unwrap_or("");
    let data = crate::dav::read_stored_raw(state, section, blob).await?;
    let Ok(from) = dav_key_ref(&data) else { return Ok(DavReseal::Left) };
    if from == to.key {
        note_dav_key(state, blob, &from).await?;
        return crate::za_bindings::keep(state, account_id, blob, &data, also).await;
    }
    let Some(rekeyed) = rekey_dav(account_id, &data, to)? else {
        note_dav_key(state, blob, &from).await?;
        return Ok(DavReseal::Left);
    };
    let extra = dav_extra_keys(account_id, &data, also)?.unwrap_or_default();
    drop(data);
    let new_blob = crate::dav::write_sealed_blob(state, section, &rekeyed).await?;
    crate::za_bindings::store(state, &new_blob, &extra).await?;
    let updated = {
        let _g = state.db.wl().await;
        sqlx::query("UPDATE dav_nodes SET blob = $1 WHERE principal_id = $2 AND blob = $3")
            .bind(&new_blob)
            .bind(principal)
            .bind(blob)
            .execute(&state.db.pool)
            .await?
            .rows_affected()
    };
    if updated == 0 {
        // Written over meanwhile: the new write was sealed as it should be.
        crate::dav::delete_blob(state, section, &new_blob).await;
        return Ok(DavReseal::Left);
    }
    note_dav_key(state, &new_blob, &to.key).await?;
    crate::dav::delete_blob(state, section, blob).await;
    Ok(DavReseal::Resealed)
}

/// Clears a zeroized key ring on shutdown.
pub fn forget_all() {
    for (_, mut u) in UNLOCKED.lock().drain() {
        for k in u.keys.values_mut() {
            k.zeroize();
        }
    }
    OPENED.lock().clear();
}

/// Tests that open keys for account 42 (what the fixtures are bound to) in
/// the process-wide key map run one at a time.
#[cfg(test)]
static ACCOUNT_42: Mutex<()> = Mutex::new(());

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_messages_open_only_with_the_private_key() {
        let _one = ACCOUNT_42.lock();
        let ikm = random::<32>();
        let (sk, pk) = <Kem as hpke::Kem>::derive_keypair(&ikm);
        let private: [u8; 32] = sk.to_bytes().as_slice().try_into().unwrap();
        let key = MailKey { version: 3, public: pk.to_bytes().as_slice().try_into().unwrap(), mode: "open".into() };
        let raw = b"From: a@example.com\r\nSubject: Quarterly secret plans\r\nMessage-ID: <x@y>\r\n\r\nThe launch code is 1234.\r\n".repeat(2000);
        let summary = crate::mime::summarize(&raw);
        let s = seal_message(42, &SealKey::service(&key), &raw, &summary).unwrap();
        // No plaintext in what's stored.
        for needle in [&b"Quarterly"[..], b"launch code", b"a@example.com"] {
            assert!(!s.blob.windows(needle.len()).any(|w| w == needle));
            assert!(!s.row.as_bytes().windows(needle.len()).any(|w| w == needle));
        }
        assert!(s.msgid.starts_with("z:") && !s.msgid.contains("x@y"));
        // Locked: rows stay sealed, blobs don't open.
        let mut row = MessageRow { id: 1, uid: 1, blob: s.blob_key.clone(), size: 0, internal_date: 0, flags: String::new(), envelope: s.row.clone(), bodystructure: String::new(), body: String::new(), modseq: 1, meta: String::new(), msgid: String::new(), thread_id: 0, mailbox_id: 1, saved_at: 0 };
        open_row(&mut row);
        assert!(!row.envelope.contains("Quarterly"));
        assert!(open_blob(&s.blob_key, &s.blob).is_err());
        // Unlocked: both open.
        UNLOCKED.lock().insert(42, Unlocked { keys: HashMap::from([(3, Zeroizing::new(private))]), sessions: 1, ..Unlocked::new() });
        let mut row2 = MessageRow { envelope: s.row.clone(), ..row };
        open_row(&mut row2);
        assert!(row2.envelope.contains("Quarterly secret plans"));
        assert_eq!(open_blob(&s.blob_key, &s.blob).unwrap(), raw);
        // Bound to its blob key.
        assert!(open_blob(&format!("{BLOB_PREFIX}42/other"), &s.blob).is_err());
        UNLOCKED.lock().remove(&42);
    }

    /// What Picacho (the app) seals itself (a Sent copy, a calendar event),
    /// made by its own code (`tests/fixtures/za-app-vectors.json`), opens
    /// here in Open mode as mail the server sealed: the same formats.
    #[test]
    fn opens_what_the_app_sealed() {
        let _one = ACCOUNT_42.lock();
        let v: serde_json::Value = serde_json::from_str(include_str!("../tests/fixtures/za-app-vectors.json")).unwrap();
        let private = array32(&unb64(v["private"].as_str().unwrap()).unwrap()).unwrap();
        // Sealed by the app for blob z/42/<blobId>: its key and index.
        let blob_id = v["blobId"].as_str().unwrap();
        let key = format!("{BLOB_PREFIX}42/{blob_id}");
        let ck = Zeroizing::new(array32(&open(&private, &unb64(v["ek"].as_str().unwrap()).unwrap(), "pinal-za/v1 content-key", &format!("item:{key}")).unwrap()).unwrap());
        let index: Index = serde_json::from_slice(&unwrap(&hkdf(ck.as_ref(), "pinal-za/v1 meta"), &unb64(v["idx"].as_str().unwrap()).unwrap(), &format!("meta:{key}")).unwrap()).unwrap();
        assert!(index.envelope.contains("Sealed by the app"));
        assert_eq!(index.subject, "Sealed by the app");
        // The stored message and a calendar event, with the keys open.
        let blob = unb64(v["blob"].as_str().unwrap()).unwrap();
        UNLOCKED.lock().insert(42, Unlocked { keys: HashMap::from([(3, Zeroizing::new(private))]), sessions: 1, ..Unlocked::new() });
        let raw = open_blob(&key, &blob).unwrap();
        assert!(String::from_utf8_lossy(&raw).contains("Written in Picacho."));
        let event = open_dav(42, &unb64(v["dav"].as_str().unwrap()).unwrap()).unwrap();
        assert!(String::from_utf8_lossy(&event).contains("SUMMARY:From the app"));
        UNLOCKED.lock().remove(&42);
    }

    #[test]
    fn app_password_shape() {
        assert!(looks_like_app_password("9d2udtfz-kmvcmrvx-wgdfx779-m9k65kui"));
        assert!(!looks_like_app_password("hunter2"));
        assert!(!looks_like_app_password("pmk_abcdef"));
    }
}

#[cfg(test)]
#[path = "za_tests.rs"]
mod za_tests;
