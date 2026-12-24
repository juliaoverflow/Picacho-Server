//! Certificate status by OCSP (RFC 6960), for the certificates of S/MIME
//! signers where src/revocation.rs has no CRL: they name none it can fetch,
//! or none could be had.
//!
//! A request names the very certificate it asks about, so this runs only
//! with `security.smime_ocsp`. An answer counts when it's about that
//! certificate, current, and signed by its issuer or by a responder the
//! issuer certified for this (§3.2, §4.2.2.2). webpki checks the signatures
//! and the responder's certificate; the rest is read here.
//!
//! No nonce is sent. Responders may leave it out (RFC 9654 §3.1), so asking
//! for one stops no replay, and many prepare their answers. As with a CRL,
//! an answer holds from thisUpdate to nextUpdate.
use crate::revocation::{check, download, Chain, Status, MAX_ADDRESS, MAX_ADDRESSES, REFRESH, RETRY};
use crate::smime::{asn1_time, ber, children, is_oid, Tlv};
use parking_lot::Mutex;
use ring::digest::{digest, SHA1_FOR_LEGACY_USE_ONLY, SHA256};
use rustls::pki_types::{CertificateDer, SubjectPublicKeyInfoDer, TrustAnchor, UnixTime};
use std::collections::HashMap;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use webpki::{EndEntityCert, KeyUsage, RawPublicKeyEntity, ALL_VERIFICATION_ALGS};
use x509_parser::extensions::{GeneralName, ParsedExtension};

const MAX_RESPONSE: usize = 64 * 1024;
/// The most certificates looked at in a response.
const MAX_CERTS: usize = 8;
const MAX_RESPONDERS: usize = 64;
const MAX_ANSWERS: usize = 1024;
/// How far ahead a responder's clock may be, in seconds.
const SKEW: i64 = 300;

const SHA1: &str = "1.3.14.3.2.26";
const OCSP: &str = "1.3.6.1.5.5.7.48.1";
const BASIC: &str = "1.3.6.1.5.5.7.48.1.1";
const NONCE: &str = "1.3.6.1.5.5.7.48.1.2";
const NOCHECK: &str = "1.3.6.1.5.5.7.48.1.5";
/// id-kp-OCSPSigning, 1.3.6.1.5.5.7.3.9.
const OCSP_SIGNING: KeyUsage = KeyUsage::required(&[0x2b, 6, 1, 5, 5, 7, 3, 9]);

pub(crate) fn der(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let body = parts.concat();
    let mut out = vec![tag];
    if body.len() < 0x80 {
        out.push(body.len() as u8);
    } else {
        let len: Vec<u8> = body.len().to_be_bytes().into_iter().skip_while(|b| *b == 0).collect();
        out.push(0x80 | len.len() as u8);
        out.extend(len);
    }
    out.extend(body);
    out
}

/// SHA-1 is what every responder knows. It only names the issuer here:
/// whether an answer counts depends on its signature.
fn sha1(data: &[u8]) -> Vec<u8> {
    digest(&SHA1_FOR_LEGACY_USE_ONLY, data).as_ref().to_vec()
}

/// The hash of a subjectPublicKey's bits, as CertID and ResponderID have it.
fn key_hash(spki: &SubjectPublicKeyInfoDer<'_>) -> Option<Vec<u8>> {
    let key = children(&ber(spki)?.0).get(1).copied().filter(|k| k.tag == 0x03)?;
    Some(sha1(key.content.get(1..)?))
}

/// A certificate to ask about.
pub(crate) struct Question {
    addresses: Vec<String>,
    issuer: TrustAnchor<'static>,
    issuer_key: SubjectPublicKeyInfoDer<'static>,
    // CertID (§4.1.1).
    name_hash: Vec<u8>,
    key_hash: Vec<u8>,
    serial: Vec<u8>,
}

struct Answer {
    status: Status,
    until: i64,
    /// The responder's certificate, where it's still to be checked for
    /// revocation itself (§4.2.2.2.1).
    responder: Option<CertificateDer<'static>>,
}

#[derive(Default)]
struct Responder {
    failed: Option<Instant>,
    /// By CertID, with when to ask again (Unix seconds).
    answers: HashMap<[u8; 32], (Status, i64)>,
}

/// By address. One is locked while it's asked, so that it's asked one thing
/// at a time, and once by those who need the same.
fn responder(address: &str) -> Arc<tokio::sync::Mutex<Responder>> {
    static RESPONDERS: OnceLock<Mutex<HashMap<String, Arc<tokio::sync::Mutex<Responder>>>>> = OnceLock::new();
    let mut map = RESPONDERS.get_or_init(Default::default).lock();
    if map.len() >= MAX_RESPONDERS && !map.contains_key(address) {
        map.retain(|_, r| Arc::strong_count(r) > 1);
    }
    map.entry(address.to_string()).or_default().clone()
}

async fn post(address: &str, request: Vec<u8>) -> Result<Vec<u8>, String> {
    #[cfg(test)]
    if let Some(r) = tests::prepared(address) {
        return Ok(r);
    }
    download(address, Some(request), MAX_RESPONSE).await
}

impl Question {
    /// None where the certificate names no responder.
    pub(crate) fn of(cert: &CertificateDer<'_>, issuer: TrustAnchor<'static>) -> Option<Question> {
        let (_, c) = x509_parser::parse_x509_certificate(cert).ok()?;
        let mut addresses = vec![];
        for e in c.extensions() {
            let ParsedExtension::AuthorityInfoAccess(access) = e.parsed_extension() else { continue };
            addresses.extend(access.iter().filter(|a| a.access_method.to_id_string() == OCSP).filter_map(|a| match &a.access_location {
                GeneralName::URI(u) if u.len() <= MAX_ADDRESS && url::Url::parse(u).is_ok_and(|u| matches!(u.scheme(), "http" | "https")) => Some(u.to_string()),
                _ => None,
            }));
        }
        addresses.truncate(MAX_ADDRESSES);
        if addresses.is_empty() {
            return None;
        }
        let issuer_key = webpki::spki_for_anchor(&issuer);
        Some(Question { addresses, name_hash: sha1(c.issuer().as_raw()), key_hash: key_hash(&issuer_key)?, serial: c.raw_serial().to_vec(), issuer, issuer_key })
    }

    fn cert_id(&self) -> Vec<u8> {
        const SHA1_ALGORITHM: [u8; 11] = [0x30, 9, 6, 5, 0x2b, 0x0e, 3, 2, 0x1a, 5, 0];
        der(0x30, &[&SHA1_ALGORITHM, &der(4, &[&self.name_hash]), &der(4, &[&self.key_hash]), &der(2, &[&self.serial])])
    }

    /// OCSPRequest { TBSRequest { requestList { Request { CertID } } } }
    fn request(&self) -> Vec<u8> {
        der(0x30, &[&der(0x30, &[&der(0x30, &[&der(0x30, &[&self.cert_id()])])])])
    }

    /// The certificate's status, and until when (Unix seconds) it holds.
    pub(crate) async fn ask(&self) -> (Status, i64) {
        for a in &self.addresses {
            let (status, until) = self.ask_at(a).await;
            if status != Status::Unknown {
                return (status, until);
            }
        }
        (Status::Unknown, crate::util::now() + RETRY.as_secs() as i64)
    }

    async fn ask_at(&self, address: &str) -> (Status, i64) {
        let mut id = [0; 32];
        id.copy_from_slice(digest(&SHA256, &self.cert_id()).as_ref());
        let r = responder(address);
        let mut r = r.lock().await;
        let now = crate::util::now();
        let again = now + RETRY.as_secs() as i64;
        if let Some(a) = r.answers.get(&id).filter(|(_, until)| *until > now) {
            return *a;
        }
        if r.failed.is_some_and(|t| t.elapsed() < RETRY) {
            return (Status::Unknown, again);
        }
        // Set first: whoever waits for this may give up on it.
        r.failed = Some(Instant::now());
        let response = match post(address, self.request()).await {
            Ok(b) => b,
            Err(e) => {
                tracing::debug!("no OCSP response from {address}: {e}");
                return (Status::Unknown, again);
            }
        };
        r.failed = None;
        let mut answer = (Status::Unknown, again);
        if let Some(a) = self.read(&response, now).filter(|a| a.status != Status::Unknown) {
            let trusted = match a.responder {
                None => true,
                // By CRL only: asking a responder about itself proves nothing.
                Some(cert) => Box::pin(check(Chain { certs: vec![cert], anchors: vec![self.issuer.clone()], at: now as u64 }, false)).await == Status::Good,
            };
            if trusted {
                answer = (a.status, a.until);
            }
        }
        if r.answers.len() >= MAX_ANSWERS {
            r.answers.retain(|_, (_, until)| *until > now);
            if r.answers.len() >= MAX_ANSWERS {
                r.answers.clear();
            }
        }
        r.answers.insert(id, answer);
        answer
    }

    /// What a response says of the certificate, if it's to be believed.
    fn read(&self, response: &[u8], now: i64) -> Option<Answer> {
        // OCSPResponse { successful (0), [0] { id-pkix-ocsp-basic, OCTET STRING } }
        let outer = children(&ber(response)?.0);
        let [status, bytes] = outer.as_slice() else { return None };
        if status.tag != 0x0a || status.content != [0] || bytes.tag != 0xa0 {
            return None;
        }
        let bytes = children(&ber(bytes.content)?.0);
        let [kind, basic] = bytes.as_slice() else { return None };
        if !is_oid(kind, BASIC) || basic.tag != 0x04 {
            return None;
        }
        // BasicOCSPResponse (§4.2.1)
        let basic = children(&ber(basic.content)?.0);
        let [data, algorithm, signature, certs @ ..] = basic.as_slice() else { return None };
        let mut f = children(data).into_iter().peekable();
        if f.next_if(|t| t.tag == 0xa0).is_some_and(|v| children(&v).first().map(|v| v.content) != Some(&[0])) {
            return None;
        }
        let signer = f.next()?;
        f.next().filter(|t| t.tag == 0x18)?; // producedAt
        let responses = f.next().filter(|t| t.tag == 0x30)?;
        if !understood(f.next()) {
            return None;
        }
        let responder = self.signer(&signer, data.raw, algorithm, signature, certs.first(), now)?;

        let about: Vec<Vec<Tlv<'_>>> = children(&responses).iter().map(children).filter(|r| r.first().is_some_and(|id| self.is_about(id))).collect();
        let [single] = about.as_slice() else { return None };
        let [_, status, this_update, rest @ ..] = single.as_slice() else { return None };
        let (next_update, extensions) = match rest.split_first() {
            Some((t, rest)) if t.tag == 0xa0 => (Some(asn1_time(children(t).first()?)?.timestamp()), rest.first()),
            _ => (None, rest.first()),
        };
        let this_update = asn1_time(this_update)?.timestamp();
        if !understood(extensions.copied()) || this_update > now + SKEW {
            return None;
        }
        // Without nextUpdate there's always newer to be had (§2.4), so an
        // old one is a replay or a responder that has stopped.
        let refresh = REFRESH.as_secs() as i64;
        let until = next_update.unwrap_or(this_update + refresh);
        if until <= now {
            return None;
        }
        let status = match status.tag {
            0x80 => Status::Good,
            0xa1 => Status::Revoked,
            _ => Status::Unknown,
        };
        Some(Answer { status, until: until.min(now + refresh), responder })
    }

    fn is_about(&self, id: &Tlv<'_>) -> bool {
        let id = children(id);
        let [algorithm, name, key, serial] = id.as_slice() else { return false };
        children(algorithm).first().is_some_and(|a| is_oid(a, SHA1)) && name.content == self.name_hash && key.content == self.key_hash && serial.content == self.serial
    }

    /// Whether `signer` (ResponderID) signed `data` and may (§4.2.2.2): the
    /// issuer itself, or whoever the issuer certified for it directly. Gives
    /// the latter's certificate unless it says not to check it.
    fn signer(&self, signer: &Tlv<'_>, data: &[u8], algorithm: &Tlv<'_>, signature: &Tlv<'_>, certs: Option<&Tlv<'_>>, now: i64) -> Option<Option<CertificateDer<'static>>> {
        let signature = signature.content.strip_prefix(&[0]).filter(|_| signature.tag == 0x03)?;
        let named = |subject: &[u8], key: &SubjectPublicKeyInfoDer<'_>| {
            let id = children(signer);
            match (signer.tag, id.first()) {
                (0xa1, Some(name)) => name.content == subject,
                (0xa2, Some(hash)) => key_hash(key).is_some_and(|k| k == hash.content),
                _ => false,
            }
        };
        let signed = |key: &SubjectPublicKeyInfoDer<'_>| {
            let Ok(key) = RawPublicKeyEntity::try_from(key) else { return false };
            ALL_VERIFICATION_ALGS.iter().filter(|a| a.signature_alg_id().as_ref() == algorithm.content).any(|a| key.verify_signature(*a, data, signature).is_ok())
        };
        if named(&self.issuer.subject, &self.issuer_key) && signed(&self.issuer_key) {
            return Some(None);
        }
        let time = UnixTime::since_unix_epoch(Duration::from_secs(now.max(0) as u64));
        let certs = children(certs.filter(|c| c.tag == 0xa0)?).first().map(children)?;
        for cert in certs.iter().take(MAX_CERTS).map(|c| CertificateDer::from(c.raw)) {
            let Ok(c) = EndEntityCert::try_from(&cert) else { continue };
            let key = c.subject_public_key_info();
            if !named(c.subject(), &key) || !signed(&key) {
                continue;
            }
            if c.verify_for_usage(ALL_VERIFICATION_ALGS, std::slice::from_ref(&self.issuer), &[], time, OCSP_SIGNING, None, None).is_err() {
                continue;
            }
            // webpki leaves keyUsage to its callers (RFC 5280 §4.2.1.3).
            let Ok((_, x)) = x509_parser::parse_x509_certificate(&cert) else { continue };
            if !matches!(x.key_usage(), Ok(ku) if ku.as_ref().is_none_or(|ku| ku.value.digital_signature())) {
                continue;
            }
            let unchecked = x.extensions().iter().any(|e| e.oid.to_id_string() == NOCHECK);
            return Some((!unchecked).then(|| cert.clone().into_owned()));
        }
        None
    }
}

/// Whether [1] Extensions hold nothing critical (RFC 5280 §4.2). A nonce
/// that wasn't asked for is ignored (RFC 5019 §4).
fn understood(extensions: Option<Tlv<'_>>) -> bool {
    let Some(t) = extensions else { return true };
    t.tag == 0xa1
        && children(&t).iter().flat_map(children).all(|e| {
            let e = children(&e);
            let critical = e.get(1).is_some_and(|c| c.tag == 0x01 && c.content != [0]);
            !critical || e.first().is_some_and(|id| is_oid(id, NONCE))
        })
}

#[cfg(test)]
#[path = "ocsp_tests.rs"]
pub(crate) mod tests;
