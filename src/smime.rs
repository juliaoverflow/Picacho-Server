//! S/MIME signature checks (RFC 8551 messages, RFC 5652 CMS SignedData)
//! for JMAP's `smimeverify` (RFC 9219): `multipart/signed` with a detached
//! `application/pkcs7-signature`, or opaque `application/pkcs7-mime;
//! smime-type=signed-data`. A signature is verified when its signed
//! attributes match the content, the signature checks out with the signer's
//! certificate, the certificate is valid, allowed for email and names the
//! From address, and it chains to a trusted authority: the system's
//! certificate bundle and any files in `[smime] trust_anchors`. With
//! `security.smime_revocation` that chain is also checked for revocation
//! (src/revocation.rs).
//!
//! The status of each message is kept as it was first found (at delivery,
//! `smimeStatusAtDelivery`) and worked out again when asked (`smimeStatus`).
use crate::db::Db;
use crate::revocation::{self, Chain};
use crate::state::State;
use anyhow::Result;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::CertificateDer;
use sqlx::Row;
use std::sync::OnceLock;
use x509_parser::prelude::*;

/// RFC 9219 3.1 values.
#[derive(Debug, Clone, PartialEq)]
pub struct Status {
    pub status: String,
    pub errors: Vec<String>,
}

impl Status {
    fn failed(why: &str) -> Status {
        Status { status: "signed/failed".into(), errors: vec![why.into()] }
    }
}

// ------------------------------------------------------------------ BER

#[derive(Debug, Clone, Copy)]
pub(crate) struct Tlv<'a> {
    pub(crate) tag: u8,
    pub(crate) content: &'a [u8],
    /// The whole element, tag and length included.
    pub(crate) raw: &'a [u8],
    #[cfg_attr(not(test), allow(dead_code))]
    indefinite: bool,
}

impl Tlv<'_> {
    fn constructed(&self) -> bool {
        self.tag & 0x20 != 0
    }
}

/// One BER element (definite or indefinite length) and what follows it.
pub(crate) fn ber(data: &[u8]) -> Option<(Tlv<'_>, &[u8])> {
    ber_depth(data, 0)
}

fn ber_depth(data: &[u8], depth: usize) -> Option<(Tlv<'_>, &[u8])> {
    if depth > 40 || data.len() < 2 {
        return None;
    }
    let tag = data[0];
    if tag & 0x1f == 0x1f {
        return None; // high tag numbers aren't used in CMS
    }
    let l0 = data[1] as usize;
    if l0 == 0x80 {
        // Indefinite: elements until end-of-contents (00 00).
        if tag & 0x20 == 0 {
            return None;
        }
        let mut rest = &data[2..];
        let start = 2;
        let mut consumed = 0;
        loop {
            if rest.len() >= 2 && rest[0] == 0 && rest[1] == 0 {
                let content = &data[start..start + consumed];
                let total = start + consumed + 2;
                return Some((Tlv { tag, content, raw: &data[..total], indefinite: true }, &data[total..]));
            }
            let (child, after) = ber_depth(rest, depth + 1)?;
            consumed += child.raw.len();
            rest = after;
        }
    }
    let (len, hdr) = if l0 < 0x80 {
        (l0, 2)
    } else {
        let n = l0 & 0x7f;
        if n == 0 || n > 4 || data.len() < 2 + n {
            return None;
        }
        let mut len = 0usize;
        for b in &data[2..2 + n] {
            len = (len << 8) | *b as usize;
        }
        (len, 2 + n)
    };
    let end = hdr.checked_add(len)?;
    if end > data.len() {
        return None;
    }
    Some((Tlv { tag, content: &data[hdr..end], raw: &data[..end], indefinite: false }, &data[end..]))
}

pub(crate) fn children<'a>(t: &Tlv<'a>) -> Vec<Tlv<'a>> {
    let mut out = vec![];
    let mut rest: &'a [u8] = t.content;
    while !rest.is_empty() {
        match ber(rest) {
            Some((c, r)) => {
                out.push(c);
                rest = r;
            }
            None => break,
        }
    }
    out
}

/// UTCTime or GeneralizedTime (signingTime) as an ASN1Time.
pub(crate) fn asn1_time(t: &Tlv<'_>) -> Option<ASN1Time> {
    let s = std::str::from_utf8(t.content).ok()?.trim_end_matches('Z');
    let full = match t.tag {
        _ if !s.is_ascii() => return None,
        0x17 if s.len() >= 12 => {
            let yy: i32 = s[..2].parse().ok()?;
            format!("{}{}", if yy >= 50 { 1900 + yy } else { 2000 + yy }, &s[2..12])
        }
        0x18 if s.len() >= 14 => s[..14].to_string(),
        _ => return None,
    };
    let dt = jiff::civil::DateTime::strptime("%Y%m%d%H%M%S", &full).ok()?;
    ASN1Time::from_timestamp(crate::time::Utc::from(dt).timestamp()).ok()
}

/// An OCTET STRING's bytes, joining the chunks of a constructed one.
fn octets(t: &Tlv<'_>) -> Vec<u8> {
    if !t.constructed() {
        return t.content.to_vec();
    }
    children(t).iter().flat_map(octets).collect()
}

/// DER encoding of a dotted OID's content bytes.
fn oid(dotted: &str) -> Vec<u8> {
    let n: Vec<u64> = dotted.split('.').filter_map(|x| x.parse().ok()).collect();
    let mut out = vec![(n[0] * 40 + n[1]) as u8];
    for &v in &n[2..] {
        let mut stack = vec![(v & 0x7f) as u8];
        let mut x = v >> 7;
        while x > 0 {
            stack.push(((x & 0x7f) as u8) | 0x80);
            x >>= 7;
        }
        stack.reverse();
        out.extend(stack);
    }
    out
}

pub(crate) fn is_oid(t: &Tlv<'_>, dotted: &str) -> bool {
    t.tag == 0x06 && t.content == oid(dotted).as_slice()
}

// ------------------------------------------------------------------ trust

fn anchors() -> &'static Vec<Vec<u8>> {
    static A: OnceLock<Vec<Vec<u8>>> = OnceLock::new();
    A.get_or_init(Vec::new)
}

static EXTRA: OnceLock<Vec<Vec<u8>>> = OnceLock::new();

/// Load the trusted authorities: the system bundle and configured files.
pub fn load_anchors(files: &[std::path::PathBuf]) -> usize {
    let mut paths: Vec<std::path::PathBuf> = vec![
        "/etc/ssl/certs/ca-certificates.crt".into(),
        "/etc/pki/tls/certs/ca-bundle.crt".into(),
        "/etc/ssl/cert.pem".into(),
        "/etc/ca-certificates/extracted/tls-ca-bundle.pem".into(),
    ];
    paths.retain(|p| p.exists());
    paths.truncate(1);
    paths.extend(files.iter().cloned());
    let mut out = vec![];
    for p in paths {
        let Ok(data) = std::fs::read(&p) else { continue };
        for c in CertificateDer::pem_slice_iter(&data).flatten() {
            out.push(c.as_ref().to_vec());
        }
        if data.first() == Some(&0x30) {
            out.push(data.clone());
        }
    }
    let n = out.len();
    let _ = EXTRA.set(out);
    n
}

fn trusted() -> &'static [Vec<u8>] {
    EXTRA.get().map(|v| v.as_slice()).unwrap_or(anchors())
}

// ------------------------------------------------------------------ CMS

enum Digest {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl Digest {
    fn of(t: &Tlv<'_>) -> Option<Digest> {
        let alg = children(t).into_iter().next()?;
        Some(if is_oid(&alg, "1.3.14.3.2.26") {
            Digest::Sha1
        } else if is_oid(&alg, "2.16.840.1.101.3.4.2.1") {
            Digest::Sha256
        } else if is_oid(&alg, "2.16.840.1.101.3.4.2.2") {
            Digest::Sha384
        } else if is_oid(&alg, "2.16.840.1.101.3.4.2.3") {
            Digest::Sha512
        } else {
            return None;
        })
    }
    fn hash(&self, data: &[u8]) -> Vec<u8> {
        use ring::digest as d;
        let alg = match self {
            Digest::Sha1 => &d::SHA1_FOR_LEGACY_USE_ONLY,
            Digest::Sha256 => &d::SHA256,
            Digest::Sha384 => &d::SHA384,
            Digest::Sha512 => &d::SHA512,
        };
        d::digest(alg, data).as_ref().to_vec()
    }
}

/// Check one signature with ring, by the signature algorithm (and the
/// digest algorithm for plain rsaEncryption / ecPublicKey).
fn verify_sig(cert: &X509Certificate<'_>, sig_alg: &Tlv<'_>, digest: &Digest, signed: &[u8], sig: &[u8]) -> Result<(), String> {
    use ring::signature as s;
    let alg_oid = children(sig_alg).into_iter().next().ok_or("malformed signature algorithm")?;
    let key = cert.public_key();
    let pk = key.subject_public_key.data.as_ref();
    let curve_384 = key.algorithm.parameters.as_ref().and_then(|p| p.as_oid().ok()).is_some_and(|o| o.to_id_string() == "1.3.132.0.34");
    let rsa = |d: &Digest| -> &'static dyn s::VerificationAlgorithm {
        match d {
            Digest::Sha1 => &s::RSA_PKCS1_2048_8192_SHA1_FOR_LEGACY_USE_ONLY,
            Digest::Sha256 => &s::RSA_PKCS1_2048_8192_SHA256,
            Digest::Sha384 => &s::RSA_PKCS1_2048_8192_SHA384,
            Digest::Sha512 => &s::RSA_PKCS1_2048_8192_SHA512,
        }
    };
    let alg: &dyn s::VerificationAlgorithm = if is_oid(&alg_oid, "1.2.840.113549.1.1.1") {
        rsa(digest)
    } else if is_oid(&alg_oid, "1.2.840.113549.1.1.5") {
        rsa(&Digest::Sha1)
    } else if is_oid(&alg_oid, "1.2.840.113549.1.1.11") {
        rsa(&Digest::Sha256)
    } else if is_oid(&alg_oid, "1.2.840.113549.1.1.12") {
        rsa(&Digest::Sha384)
    } else if is_oid(&alg_oid, "1.2.840.113549.1.1.13") {
        rsa(&Digest::Sha512)
    } else if is_oid(&alg_oid, "1.2.840.113549.1.1.10") {
        &s::RSA_PSS_2048_8192_SHA256
    } else if is_oid(&alg_oid, "1.2.840.10045.4.3.2") || (is_oid(&alg_oid, "1.2.840.10045.2.1") && matches!(digest, Digest::Sha256)) {
        if curve_384 {
            &s::ECDSA_P384_SHA256_ASN1
        } else {
            &s::ECDSA_P256_SHA256_ASN1
        }
    } else if is_oid(&alg_oid, "1.2.840.10045.4.3.3") || (is_oid(&alg_oid, "1.2.840.10045.2.1") && matches!(digest, Digest::Sha384)) {
        if curve_384 {
            &s::ECDSA_P384_SHA384_ASN1
        } else {
            &s::ECDSA_P256_SHA384_ASN1
        }
    } else if is_oid(&alg_oid, "1.3.101.112") {
        &s::ED25519
    } else {
        return Err("the signature algorithm isn't supported".into());
    };
    s::UnparsedPublicKey::new(alg, pk).verify(signed, sig).map_err(|_| "the signature doesn't match the message (or the key is too weak)".to_string())
}

/// The certificate's email addresses (subjectAltName rfc822Name, and the
/// subject's emailAddress).
fn emails(cert: &X509Certificate<'_>) -> Vec<String> {
    let mut out = vec![];
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for n in &san.value.general_names {
            if let GeneralName::RFC822Name(e) = n {
                out.push(e.to_ascii_lowercase());
            }
        }
    }
    for e in cert.subject().iter_email() {
        if let Ok(s) = e.as_str() {
            out.push(s.to_ascii_lowercase());
        }
    }
    out
}

/// Build a chain from `leaf` to a trusted authority, using the message's
/// certificates as intermediates. Errors say why not.
fn chain(leaf: &X509Certificate<'_>, extra: &[X509Certificate<'_>], at: ASN1Time) -> Result<Chain, String> {
    let found = |certs: Vec<CertificateDer<'static>>, anchor: &X509Certificate<'_>| {
        let anchor = CertificateDer::from(anchor.as_raw());
        Chain { certs, anchors: webpki::anchor_from_trusted_cert(&anchor).map(|a| a.to_owned()).into_iter().collect(), at: at.timestamp().max(0) as u64 }
    };
    let mut certs = vec![];
    let anchors: Vec<X509Certificate<'_>> = trusted().iter().filter_map(|d| parse_x509_certificate(d).ok().map(|x| x.1)).collect();
    let mut cur = leaf.clone();
    for _ in 0..8 {
        if let Some(a) = anchors.iter().find(|a| a.subject() == cur.issuer() && cur.verify_signature(Some(a.public_key())).is_ok()) {
            if !a.validity().is_valid_at(at) {
                return Err("the issuing authority's certificate has expired".into());
            }
            certs.push(CertificateDer::from(cur.as_raw().to_vec()));
            return Ok(found(certs, a));
        }
        // A trusted certificate itself.
        if let Some(a) = anchors.iter().find(|a| a.tbs_certificate.as_ref() == cur.tbs_certificate.as_ref()) {
            return Ok(found(certs, a));
        }
        certs.push(CertificateDer::from(cur.as_raw().to_vec()));
        let Some(next) = extra.iter().find(|c| c.subject() == cur.issuer() && c.tbs_certificate.as_ref() != cur.tbs_certificate.as_ref() && cur.verify_signature(Some(c.public_key())).is_ok()) else {
            return Err("the certificate isn't from a trusted authority".into());
        };
        if !next.validity().is_valid_at(at) {
            return Err("an intermediate certificate has expired".into());
        }
        if !next.is_ca() {
            return Err("an intermediate certificate isn't a certificate authority".into());
        }
        cur = next.clone();
    }
    Err("the certificate chain is too long".into())
}

/// Verify a CMS SignedData over `content` (None: the content is inside,
/// opaque signed-data). `from`: the From addresses. Gives the signer's
/// chain where it's verified.
fn verify_cms(der: &[u8], content: Option<&[u8]>, from: &[String]) -> (Status, Option<Chain>) {
    let fail = |e: &str| (Status::failed(e), None);
    let Some((ci, _)) = ber(der) else { return fail("the signature is malformed") };
    let parts = children(&ci);
    if parts.len() < 2 || !is_oid(&parts[0], "1.2.840.113549.1.7.2") {
        return fail("the signature isn't CMS signed-data");
    }
    let Some(sd) = children(&parts[1]).into_iter().next() else { return fail("the signature is malformed") };
    let f = children(&sd);
    // version, digestAlgorithms, encapContentInfo, [0] certificates, [1] crls, signerInfos
    if f.len() < 4 {
        return fail("the signature is malformed");
    }
    let encap = &f[2];
    let mut certs_raw: Vec<&[u8]> = vec![];
    let mut signer_infos = None;
    for t in &f[3..] {
        match t.tag {
            0xa0 => certs_raw.extend(children(t).iter().filter(|c| c.tag == 0x30).map(|c| c.raw)),
            0xa1 => {}
            0x31 => signer_infos = Some(*t),
            _ => {}
        }
    }
    let econtent: Option<Vec<u8>> = children(encap).get(1).and_then(|e| children(e).into_iter().next()).map(|o| octets(&o));
    let data: Vec<u8> = match (content, econtent) {
        (Some(c), _) => c.to_vec(),
        (None, Some(e)) => e,
        (None, None) => return fail("the signed content is missing"),
    };
    let Some(signer_infos) = signer_infos else { return fail("the signature has no signers") };
    let certs: Vec<X509Certificate<'_>> = certs_raw.iter().filter_map(|d| parse_x509_certificate(d).ok().map(|x| x.1)).collect();
    let infos = children(&signer_infos);
    if infos.is_empty() {
        return fail("the signature has no signers");
    }
    let mut errors = vec![];
    for si in &infos {
        match verify_signer(si, &certs, &data, from) {
            Ok(chain) => return (Status { status: "signed/verified".into(), errors: vec![] }, Some(chain)),
            Err(e) => errors.push(e),
        }
    }
    (Status { status: "signed/failed".into(), errors }, None)
}

fn verify_signer(si: &Tlv<'_>, certs: &[X509Certificate<'_>], data: &[u8], from: &[String]) -> Result<Chain, String> {
    let f = children(si);
    if f.len() < 5 {
        return Err("a signer's information is malformed".into());
    }
    let sid = &f[1];
    let digest = Digest::of(&f[2]).ok_or("the digest algorithm isn't supported")?;
    let mut i = 3;
    let signed_attrs = if f[i].tag == 0xa0 {
        i += 1;
        Some(f[i - 1])
    } else {
        None
    };
    let sig_alg = f.get(i).ok_or("a signer's information is malformed")?;
    let sig = f.get(i + 1).filter(|t| t.tag == 0x04).map(octets).ok_or("a signer's information is malformed")?;
    // The signer: issuer and serial number, or [0] subject key identifier.
    let cert = certs
        .iter()
        .find(|c| {
            if sid.tag == 0x30 {
                let parts = children(sid);
                parts.len() == 2 && parts[0].raw == c.issuer().as_raw() && parts[1].content == c.raw_serial()
            } else if sid.tag == 0x80 {
                c.extensions().iter().any(|e| matches!(e.parsed_extension(), ParsedExtension::SubjectKeyIdentifier(k) if k.0 == sid.content))
            } else {
                false
            }
        })
        .ok_or("the signer's certificate isn't in the message")?;
    let mut at = ASN1Time::now();
    let signed: Vec<u8> = match &signed_attrs {
        Some(attrs) => {
            let mut digest_ok = false;
            for a in children(attrs) {
                let kv = children(&a);
                if kv.len() != 2 {
                    continue;
                }
                let vals = children(&kv[1]);
                if is_oid(&kv[0], "1.2.840.113549.1.9.4") {
                    let want = vals.first().map(octets).unwrap_or_default();
                    digest_ok = want == digest.hash(data);
                } else if is_oid(&kv[0], "1.2.840.113549.1.9.5") {
                    // signingTime: UTCTime or GeneralizedTime.
                    if let Some(x) = vals.first().and_then(asn1_time) {
                        at = x;
                    }
                }
            }
            if !digest_ok {
                return Err("the message was changed after it was signed".into());
            }
            // RFC 5652 5.4: signed over the attributes' DER as a SET.
            let mut der = attrs.raw.to_vec();
            der[0] = 0x31;
            der
        }
        None => data.to_vec(),
    };
    verify_sig(cert, sig_alg, &digest, &signed, &sig)?;
    if !cert.validity().is_valid_at(at) {
        return Err("the signer's certificate wasn't valid when the message was signed".into());
    }
    if let Ok(Some(ku)) = cert.key_usage() {
        if !ku.value.digital_signature() && !ku.value.non_repudiation() {
            return Err("the signer's certificate isn't for signing".into());
        }
    }
    if let Ok(Some(eku)) = cert.extended_key_usage() {
        if !eku.value.email_protection && !eku.value.any {
            return Err("the signer's certificate isn't for email".into());
        }
    }
    let names = emails(cert);
    if !from.is_empty() && !from.iter().any(|f| names.iter().any(|n| n.eq_ignore_ascii_case(f))) {
        return Err("the certificate doesn't name the sender's address".into());
    }
    chain(cert, certs, at)
}

/// The S/MIME status of a message (None: not S/MIME) before revocation, and
/// a verified signer's chain.
fn check(raw: &[u8]) -> Option<(Status, Option<Chain>)> {
    let root = crate::mime::parse(raw);
    let from: Vec<String> = root
        .header(raw, "from")
        .map(|v| crate::mime::parse_addresses(&v).into_iter().filter_map(|a| Some(format!("{}@{}", String::from_utf8_lossy(a.mailbox.as_ref()?), String::from_utf8_lossy(a.host.as_ref()?)).to_ascii_lowercase())).collect())
        .unwrap_or_default();
    let ct = format!("{}/{}", root.ctype, root.csub).to_ascii_lowercase();
    if ct == "multipart/signed" {
        let proto = root.param("protocol").unwrap_or("").to_ascii_lowercase();
        if proto != "application/pkcs7-signature" && proto != "application/x-pkcs7-signature" {
            return None;
        }
        if root.children.len() != 2 {
            return Some((Status::failed("the signed message is malformed"), None));
        }
        let content = &raw[root.children[0].start..root.children[0].end];
        let sig = crate::imap::fetch::binary_bytes(raw, &root, &[2]).and_then(|r| r.ok()).unwrap_or_default();
        return Some(verify_cms(&sig, Some(content), &from));
    }
    if ct == "application/pkcs7-mime" || ct == "application/x-pkcs7-mime" {
        let kind = root.param("smime-type").unwrap_or("").to_ascii_lowercase();
        let body = crate::imap::fetch::binary_bytes(raw, &root, &[]).and_then(|r| r.ok()).unwrap_or_default();
        let body = match root.header(raw, "content-transfer-encoding").map(|v| String::from_utf8_lossy(&v).trim().to_ascii_lowercase()) {
            Some(e) if e == "base64" => crate::mime::decode_base64(root.body_bytes(raw)),
            _ => body,
        };
        return match kind.as_str() {
            "enveloped-data" | "authenveloped-data" => Some((Status { status: "encrypted".into(), errors: vec![] }, None)),
            "signed-data" | "" => {
                // An opaque signature may hold an encrypted message too; it's
                // reported as signed (what's inside isn't opened here).
                Some(verify_cms(&body, None, &from))
            }
            _ => None,
        };
    }
    None
}

/// The S/MIME status of a message (None: not S/MIME), and whether it's
/// settled: not where a certificate had to be checked for revocation and
/// couldn't be just now.
pub async fn status(state: &State, raw: Vec<u8>) -> Option<(Status, bool)> {
    let (status, chain) = tokio::task::spawn_blocking(move || check(&raw)).await.ok()??;
    let (on, ocsp, required) = {
        let s = state.settings();
        (s.security.smime_revocation, s.security.smime_ocsp, s.security.smime_revocation_required)
    };
    let Some(chain) = chain.filter(|_| on) else { return Some((status, true)) };
    let found = revocation::check(chain, ocsp).await;
    Some(match found {
        revocation::Status::Revoked => (Status::failed("the signer's certificate, or one it was issued with, was revoked"), true),
        revocation::Status::Unlisted if required => (Status::failed("the signer's certificate doesn't say where to check for revocation"), true),
        revocation::Status::Unknown if required => (Status::failed("the signer's certificate couldn't be checked for revocation"), false),
        _ => (status, true),
    })
}

impl Db {
    pub async fn smime_at_delivery(&self, blob: &str) -> Result<Option<(Status, i64)>> {
        let r = sqlx::query("SELECT status, errors, checked_at FROM smime_status WHERE blob = $1").bind(blob).fetch_optional(&self.pool).await?;
        Ok(r.map(|r| (Status { status: r.get(0), errors: serde_json::from_str(&r.get::<String, _>(1)).unwrap_or_default() }, r.get(2))))
    }

    pub async fn set_smime_at_delivery(&self, blob: &str, s: &Status) -> Result<()> {
        let _g = self.wl().await;
        sqlx::query("INSERT INTO smime_status (blob, status, errors, checked_at) VALUES ($1, $2, $3, $4) ON CONFLICT (blob) DO NOTHING")
            .bind(blob)
            .bind(&s.status)
            .bind(serde_json::to_string(&s.errors)?)
            .bind(crate::util::now())
            .execute(&self.pool)
            .await?;
        Ok(())
    }
}

/// Whether a message looks like S/MIME at all (cheap, from its headers).
pub fn looks_signed(raw: &[u8]) -> bool {
    let end = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap_or(raw.len().min(16384));
    let head = String::from_utf8_lossy(&raw[..end]).to_ascii_lowercase();
    head.contains("pkcs7-signature") || head.contains("pkcs7-mime")
}

/// Check a message as it's delivered and keep the result.
pub async fn record_at_delivery(state: &State, blob: &str, raw: &[u8]) {
    if !looks_signed(raw) {
        return;
    }
    if let Some((s, true)) = status(state, raw.to_vec()).await {
        let _ = state.db.set_smime_at_delivery(blob, &s).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ber_and_oids() {
        assert_eq!(oid("1.2.840.113549.1.7.2"), vec![0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02]);
        // Indefinite length SEQUENCE { INTEGER 5 } then a definite NULL.
        let data = [0x30, 0x80, 0x02, 0x01, 0x05, 0x00, 0x00, 0x05, 0x00];
        let (t, rest) = ber(&data).unwrap();
        assert!(t.indefinite);
        assert_eq!(children(&t)[0].content, &[5]);
        assert_eq!(rest, &[0x05, 0x00]);
        assert!(check(b"From: a@b\r\nContent-Type: text/plain\r\n\r\nhi\r\n").is_none());
        let (s, _) = check(b"From: a@b\r\nContent-Type: multipart/signed; protocol=\"application/pkcs7-signature\"; boundary=x\r\n\r\n--x\r\nContent-Type: text/plain\r\n\r\nhi\r\n--x\r\nContent-Type: application/pkcs7-signature\r\nContent-Transfer-Encoding: base64\r\n\r\nMIIB\r\n--x--\r\n").unwrap();
        assert_eq!(s.status, "signed/failed");
    }
}

#[cfg(test)]
mod time_tests {
    use super::*;

    #[test]
    fn signing_times_that_arent_ascii_are_none() {
        for (tag, v) in [(0x17u8, "261224090000Z"), (0x18, "20261224090000Z")] {
            let read = |v: &str| {
                let der = [&[tag, v.len() as u8], v.as_bytes()].concat();
                asn1_time(&ber(&der).unwrap().0).is_some()
            };
            assert!(read(v));
            assert!(!crate::util::accented(v).iter().any(|v| read(v)));
        }
    }
}

#[cfg(test)]
#[path = "smime_tests.rs"]
mod signed_tests;
