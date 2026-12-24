//! Certificate Transparency proofs of BIMI mark certificates (RFC 6962),
//! for src/bimi.rs.
//!
//! The authority logs a certificate before issuing it, and puts the log's
//! signed promises to publish it (SCTs) into it. Receivers must find one from
//! a log they know (draft-fetch-validation-vmc-wchuang §5.1), so no
//! authority can issue a mark certificate its owner has no way to see. The
//! logs are those of `assets/bimi/ct-logs.pem`; none is asked anything.
use crate::ocsp::der;
use crate::smime::{ber, children, is_oid};
use ring::digest::{digest, SHA256};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, SubjectPublicKeyInfoDer};
use std::sync::OnceLock;
use webpki::ring::ECDSA_P256_SHA256;
use webpki::RawPublicKeyEntity;
use x509_parser::extensions::ParsedExtension;

const LOGS: &str = include_str!("../assets/bimi/ct-logs.pem");
/// The most SCTs whose signature is checked in a certificate.
const MAX_SCTS: usize = 16;
/// SignedCertificateTimestampList (RFC 6962 §3.3).
const SCT_LIST: &str = "1.3.6.1.4.1.11129.2.4.2";

pub(crate) struct Log {
    /// The hash of its key (RFC 6962 §3.2).
    id: Vec<u8>,
    key: SubjectPublicKeyInfoDer<'static>,
}

impl Log {
    pub(crate) fn new(key: SubjectPublicKeyInfoDer<'static>) -> Log {
        Log { id: digest(&SHA256, &key).as_ref().to_vec(), key }
    }
}

/// The logs the BIMI Group accepts.
pub(crate) fn logs() -> &'static [Log] {
    static KNOWN: OnceLock<Vec<Log>> = OnceLock::new();
    KNOWN.get_or_init(|| SubjectPublicKeyInfoDer::pem_slice_iter(LOGS.as_bytes()).filter_map(Result::ok).map(Log::new).collect())
}

/// What the authority logged: the certificate without its SCTs (RFC 6962
/// §3.2). DER leaves one way to write it.
fn logged_part(cert: &[u8]) -> Option<Vec<u8>> {
    let tbs = children(&ber(cert)?.0).into_iter().next()?;
    let fields = children(&tbs);
    let (extensions, fields) = fields.split_last().filter(|(e, _)| e.tag == 0xa3)?;
    let extensions = children(children(extensions).first()?);
    let kept: Vec<&[u8]> = extensions.iter().filter(|e| !children(e).first().is_some_and(|id| is_oid(id, SCT_LIST))).map(|e| e.raw).collect();
    let extensions = der(0xa3, &[&der(0x30, &kept)]);
    let fields: Vec<&[u8]> = fields.iter().map(|f| f.raw).chain([extensions.as_slice()]).collect();
    Some(der(0x30, &fields))
}

/// Whether one of `logs` signed that it has `cert`, by `now` (Unix seconds).
/// The certificate's own chain is the caller's to check; `issuer` is the key
/// that signed it.
pub(crate) fn proven(cert: &CertificateDer<'_>, issuer: &SubjectPublicKeyInfoDer<'_>, logs: &[Log], now: u64) -> bool {
    let Ok((_, parsed)) = x509_parser::parse_x509_certificate(cert) else { return false };
    let Some(logged) = logged_part(cert) else { return false };
    let Some(length) = u32::try_from(logged.len()).ok().filter(|n| *n < 1 << 24) else { return false };
    let scts = parsed.extensions().iter().filter_map(|e| if let ParsedExtension::SCT(s) = e.parsed_extension() { Some(s) } else { None }).flatten();
    let known = scts.filter_map(|s| logs.iter().find(|l| l.id == s.id.key_id).map(|l| (s, l)));
    known.take(MAX_SCTS).any(|(s, log)| {
        // v1, ecdsa over sha256; not from the future (§5.2).
        if s.version.0 != 0 || (s.signature.hash_alg_id, s.signature.sign_alg_id) != (4, 3) || s.timestamp > now.saturating_mul(1000) {
            return false;
        }
        // §3.2: v1, certificate_timestamp, the time, precert_entry, the
        // issuer's key hash, the certificate, the SCT's extensions.
        let mut signed = vec![0, 0];
        signed.extend(s.timestamp.to_be_bytes());
        signed.extend([0, 1]);
        signed.extend(digest(&SHA256, issuer).as_ref());
        signed.extend(&length.to_be_bytes()[1..]);
        signed.extend(&logged);
        signed.extend((s.extensions.0.len() as u16).to_be_bytes());
        signed.extend(s.extensions.0);
        RawPublicKeyEntity::try_from(&log.key).is_ok_and(|k| k.verify_signature(ECDSA_P256_SHA256, &signed, s.signature.data).is_ok())
    })
}

#[cfg(test)]
#[path = "ct_tests.rs"]
pub(crate) mod tests;
