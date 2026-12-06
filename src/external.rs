//! SASL EXTERNAL (RFC 4422 Appendix A) with TLS client certificates, for
//! IMAP, POP3, SMTP submission and ManageSieve.
//!
//! Off unless `[tls] client_ca` names the CAs to trust: mail listeners then
//! ask for a client certificate (without requiring one) and rustls verifies
//! it against those CAs. A verified certificate signs in as the account
//! whose address it names: a subjectAltName rfc822Name, or the subject's
//! emailAddress (or a common name that is an address). With several, the
//! client's authorization identity picks one; without one, it must be the
//! only address that is an account here.
//!
//! The HTTPS listener (`[web] tls`) asks for one too, unless `[web]
//! client_certificates = false`: JMAP, CalDAV, CardDAV and WebDAV requests
//! then sign in with it (see `http_login`).
use crate::auth::{AuthError, Service};
use crate::db::Account;
use crate::state::State;
use axum::http::{header, request::Parts, HeaderMap};
use std::sync::Arc;

/// Accounts looked up for one certificate at most: the addresses it names
/// beyond these are ignored.
const MAX_NAMES: usize = 16;

/// Whether EXTERNAL can be offered on this connection: client certificates
/// are on, and the client sent one that verified.
pub fn offered(state: &State, stream: &crate::net::Stream) -> bool {
    state.tls.client_auth && stream.peer_cert().is_some()
}

/// The addresses a certificate names.
pub fn addresses(der: &[u8]) -> Vec<String> {
    use x509_parser::prelude::*;
    let Ok((_, cert)) = X509Certificate::from_der(der) else { return vec![] };
    let mut out: Vec<String> = vec![];
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for n in &san.value.general_names {
            if let GeneralName::RFC822Name(e) = n {
                out.push(e.to_string());
            }
        }
    }
    for a in cert.subject().iter_email() {
        if let Ok(e) = a.as_str() {
            out.push(e.to_string());
        }
    }
    for a in cert.subject().iter_common_name() {
        if let Ok(cn) = a.as_str() {
            if cn.rsplit_once('@').is_some_and(|(l, d)| !l.is_empty() && crate::util::valid_domain(d)) {
                out.push(cn.to_string());
            }
        }
    }
    let mut seen = std::collections::HashSet::new();
    out.into_iter().map(|e| e.trim().to_ascii_lowercase()).filter(|e| !e.is_empty() && seen.insert(e.clone())).collect()
}

/// The account a verified client certificate signs in as, for `authzid`
/// ("" for the certificate's own).
pub async fn login(state: &State, der: &[u8], authzid: &str, svc: Service) -> Result<Account, AuthError> {
    login_named(state, &addresses(der), authzid, svc).await
}

/// `login` with the certificate's addresses already read (`addresses`).
async fn login_named(state: &State, names: &[String], authzid: &str, svc: Service) -> Result<Account, AuthError> {
    let authzid = authzid.trim().to_ascii_lowercase();
    let mut accounts = vec![];
    for n in names.iter().filter(|n| authzid.is_empty() || **n == authzid).take(MAX_NAMES) {
        if let Ok(Some(a)) = state.db.account_by_email(n).await {
            if a.active {
                accounts.push(a);
            }
        }
    }
    let account = match accounts.len() {
        1 => accounts.remove(0),
        0 => return Err(AuthError::Invalid),
        // Several accounts, and no authorization identity to choose.
        _ => return Err(AuthError::Invalid),
    };
    if !crate::oidc::account_allowed(state, &account).await {
        return Err(AuthError::NotPermitted);
    }
    // Zero-access accounts read mail only with a Pinal app password.
    if matches!(svc, Service::Imap | Service::Jmap | Service::Smtp | Service::Dav) && crate::za::is_zero_access(state, account.id).await {
        return Err(AuthError::ZeroAccess);
    }
    Ok(account)
}

/// The EXTERNAL initial response: the authorization identity (may be empty).
pub fn authzid(response: &[u8]) -> Option<String> {
    String::from_utf8(response.to_vec()).ok().filter(|s| !s.contains('\0'))
}

// ------------------------------------------------------------------ HTTP

/// The verified client certificate of an HTTPS connection: a request
/// extension `web::serve` sets (clients can't), with the addresses it names
/// read once per connection rather than on every request.
#[derive(Clone, Debug)]
pub struct ClientCert {
    pub addresses: Arc<[String]>,
}

impl ClientCert {
    pub fn from_der(der: &[u8]) -> Self {
        Self { addresses: addresses(der).into() }
    }
}

/// The client certificate a trusted reverse proxy forwarded in `name`
/// (`[web] client_cert_header`), verified against `[tls] client_ca` and its
/// CRLs. The header is always removed, so handlers never see one a client
/// made up. `None`: the request isn't from a trusted proxy, so the
/// connection's own certificate applies; `Some(None)`: from a trusted
/// proxy, without a certificate that verified (the proxy's own connection
/// certificate never stands for its clients).
pub fn take_forwarded(state: &State, peer: std::net::SocketAddr, name: &axum::http::HeaderName, headers: &mut HeaderMap) -> Option<Option<ClientCert>> {
    let values: Vec<_> = match headers.entry(name) {
        axum::http::header::Entry::Occupied(e) => e.remove_entry_mult().1.collect(),
        axum::http::header::Entry::Vacant(_) => vec![],
    };
    if !crate::util::ip_in_list(peer.ip(), &state.config.web.trusted_proxies) {
        return None;
    }
    let verifier = state.tls.client_verifier.as_ref().filter(|_| state.config.web.client_certificates);
    // Sent twice: not something a proxy does.
    let (Some(v), [_]) = (verifier, values.as_slice()) else { return Some(None) };
    let Some(chain) = crate::client_cert::forwarded_chain(values[0].as_bytes()) else { return Some(None) };
    let ders: Vec<rustls::pki_types::CertificateDer<'_>> = chain.iter().map(|c| rustls::pki_types::CertificateDer::from(c.as_slice())).collect();
    if !v.verify_chain(&ders) {
        tracing::debug!("refused a forwarded client certificate from {peer}");
        return Some(None);
    }
    Some(Some(ClientCert::from_der(&chain[0])))
}

/// Extractor: the connection's verified client certificate, if any.
#[derive(Clone, Debug, Default)]
pub struct PeerCert(pub Option<ClientCert>);

impl<S: Send + Sync> axum::extract::FromRequestParts<S> for PeerCert {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        Ok(Self(parts.extensions.get::<ClientCert>().cloned()))
    }
}

/// Whom an HTTP request asks to sign in as with its client certificate.
#[derive(Debug, PartialEq, Eq)]
pub enum CertRequest {
    /// No `Authorization` header: the certificate's own account.
    Own,
    /// HTTP Basic with an empty password: the account `user` (the
    /// authorization identity of SASL EXTERNAL), which the certificate
    /// must name. An empty password never signs in otherwise.
    As(String),
}

/// What `headers` ask of the client certificate; `None` when they carry
/// another credential (a password, a token), which is used instead.
pub fn http_request(headers: &HeaderMap) -> Option<CertRequest> {
    use base64::Engine;
    let Some(v) = headers.get(header::AUTHORIZATION) else { return Some(CertRequest::Own) };
    let b = v.to_str().ok()?.strip_prefix("Basic ")?;
    let decoded = base64::engine::general_purpose::STANDARD.decode(b.trim()).ok()?;
    let s = String::from_utf8(decoded).ok()?;
    let (user, pass) = s.split_once(':')?;
    if !pass.is_empty() || user.contains('\0') {
        return None;
    }
    let user = user.trim().to_ascii_lowercase();
    Some(if user.is_empty() { CertRequest::Own } else { CertRequest::As(user) })
}

/// Whether a request may sign in with the client certificate. Browsers
/// present one on any request, including those another site's page makes
/// (cross-site forms, `fetch`, WebSockets), so those can't: a
/// `Sec-Fetch-Site` other than `same-origin` or `none`, or an `Origin` that
/// isn't this host, refuses it. Apps send neither header.
pub fn same_origin(headers: &HeaderMap) -> bool {
    if let Some(site) = headers.get("sec-fetch-site") {
        return matches!(site.to_str(), Ok("same-origin" | "none"));
    }
    let Some(origin) = headers.get(header::ORIGIN) else { return true };
    let Ok(origin) = origin.to_str() else { return false };
    // "null" (sandboxed frames, file pages) and other schemes have no host.
    let Some(host) = origin.strip_prefix("https://").or_else(|| origin.strip_prefix("http://")) else { return false };
    headers.get(header::HOST).and_then(|h| h.to_str().ok()).is_some_and(|h| !h.is_empty() && h.eq_ignore_ascii_case(host))
}

/// Signs an HTTP request (JMAP, CalDAV, CardDAV, WebDAV) in with its
/// connection's verified client certificate. `None`: it doesn't use one
/// (no certificate, another credential, or, without an `Authorization`
/// header, a certificate naming no account here or a cross-site request),
/// so the caller tries what it otherwise would. A Basic user with an empty
/// password that the certificate doesn't name, or from another site, fails.
pub async fn http_login(state: &State, cert: &PeerCert, headers: &HeaderMap, svc: Service) -> Option<Result<Account, AuthError>> {
    let cert = cert.0.as_ref().filter(|_| state.tls.client_auth && state.config.web.client_certificates)?;
    match http_request(headers)? {
        CertRequest::Own => {
            if !same_origin(headers) {
                return None;
            }
            match login_named(state, &cert.addresses, "", svc).await {
                Err(AuthError::Invalid) => None,
                r => Some(r),
            }
        }
        CertRequest::As(user) => {
            if !same_origin(headers) {
                return Some(Err(AuthError::NotPermitted));
            }
            let r = login_named(state, &cert.addresses, &user, svc).await;
            if r.is_err() {
                crate::metrics::AUTH_FAILURES.inc();
            }
            Some(r)
        }
    }
}

#[cfg(test)]
#[path = "external_tests.rs"]
mod http_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn certificate_addresses() {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut p = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        p.subject_alt_names = vec![rcgen::SanType::Rfc822Name("Bob@Example.test".try_into().unwrap())];
        p.distinguished_name.push(rcgen::DnType::CommonName, "amy@example.test");
        let cert = p.self_signed(&key).unwrap();
        assert_eq!(addresses(cert.der()), vec!["bob@example.test", "amy@example.test"]);
        assert_eq!(authzid(b"bob@example.test").as_deref(), Some("bob@example.test"));
        assert_eq!(authzid(b"").as_deref(), Some(""));
    }
}
