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
use crate::auth::{AuthError, Service};
use crate::db::Account;
use crate::state::State;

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
    let names = addresses(der);
    let authzid = authzid.trim().to_ascii_lowercase();
    let mut accounts = vec![];
    for n in names.iter().filter(|n| authzid.is_empty() || **n == authzid) {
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
