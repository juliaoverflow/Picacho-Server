//! Optional DNS records suggested for a domain: CAA (RFC 8659, and RFC 9495
//! for S/MIME) and accounts' OpenPGP keys (OPENPGPKEY, RFC 7929).
use crate::db::Domain;
use crate::state::State;
use base64::Engine;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashSet};

/// The most addresses keys are listed for, and looked up for.
const MAX_KEYS: usize = 20;
const MAX_LOOKUPS: usize = 200;
/// The longest record data (RFC 1035 §3.2.1).
const MAX_RDATA: usize = 65535;

/// ACME directory hosts (with those under them) and the name each authority
/// takes in CAA records.
const ACME: &[(&str, &str)] = &[
    ("letsencrypt.org", "letsencrypt.org"),
    ("pki.goog", "pki.goog"),
    ("zerossl.com", "sectigo.com"),
    ("sectigo.com", "sectigo.com"),
    ("digicert.com", "digicert.com"),
    ("ssl.com", "ssl.com"),
    ("globalsign.com", "globalsign.com"),
    ("actalis.com", "actalis.it"),
    ("buypass.com", "buypass.com"),
    ("buypass.no", "buypass.com"),
];

/// The same by the organization in a certificate's issuer, lowercase.
const ISSUERS: &[(&str, &str)] = &[
    ("let's encrypt", "letsencrypt.org"),
    ("google trust services", "pki.goog"),
    ("digicert", "digicert.com"),
    ("zerossl", "sectigo.com"),
    ("sectigo", "sectigo.com"),
    ("comodo", "sectigo.com"),
    ("globalsign", "globalsign.com"),
    ("ssl corp", "ssl.com"),
    ("godaddy", "godaddy.com"),
    ("starfield", "starfieldtech.com"),
    ("amazon", "amazon.com"),
    ("entrust", "entrust.net"),
    ("identrust", "identrust.com"),
    ("actalis", "actalis.it"),
    ("buypass", "buypass.com"),
    ("hellenic academic", "harica.gr"),
    ("swisssign", "swisssign.com"),
];

fn acme_issuer(directory: &str) -> Option<&'static str> {
    let url = url::Url::parse(directory).ok()?;
    let host = url.host_str()?;
    ACME.iter().find(|(h, _)| host == *h || host.strip_suffix(h).is_some_and(|sub| sub.ends_with('.'))).map(|(_, ca)| *ca)
}

fn certificate_issuer(der: &[u8]) -> Option<&'static str> {
    let (_, c) = x509_parser::parse_x509_certificate(der).ok()?;
    if c.issuer() == c.subject() {
        return None;
    }
    let org = c.issuer().iter_organization().next()?.as_str().ok()?.to_lowercase();
    ISSUERS.iter().find(|(o, _)| org.starts_with(o)).map(|(_, ca)| *ca)
}

/// CAA for the host name, by the authority in use, and for S/MIME at the
/// domain. The domain's other names (mta-sts, autoconfig, openpgpkey) are
/// CNAMEs to the host, and authorities follow them there (RFC 8659 §3).
pub fn caa(state: &State, d: &Domain) -> Vec<Value> {
    let host = state.hostname();
    let ca = state
        .config
        .tls
        .acme
        .as_ref()
        .and_then(|a| acme_issuer(&a.directory))
        .or_else(|| (!state.tls.self_signed).then(|| state.tls.leaf()).flatten().and_then(|der| certificate_issuer(&der)));
    let mut out = vec![];
    if let Some(ca) = ca {
        out.push(json!({
            "type": "CAA", "name": host, "value": format!("0 issue \"{ca}\""), "optional": true,
            "purpose": "CAA (optional): only this authority may issue certificates for the server and the names pointing to it. Add a record for each other authority you use there",
        }));
    }
    // The first name with any CAA records is the one that counts (RFC 8659 §3).
    let parent = if crate::bimi::org_domain(&d.name).is_some() { ". CAA records here replace the parent domain's" } else { "" };
    out.push(json!({
        "type": "CAA", "name": d.name, "value": "0 issuemail \";\"", "optional": true,
        "purpose": format!("CAA for S/MIME (optional): nobody may issue S/MIME certificates for this domain's addresses. If anyone here uses S/MIME, put their authority's domain in place of the semicolon{parent}"),
    }));
    out
}

/// Where an address's key is looked up (RFC 7929 §3): the first 28 octets of
/// the local part's SHA-256. The Picacho app hashes the address as typed.
fn openpgpkey_name(local: &str, domain: &str) -> String {
    format!("{}._openpgpkey.{domain}", hex::encode(&Sha256::digest(local.as_bytes())[..28]))
}

/// The keys the Web Key Directory publishes for the domain, as DNS records.
pub async fn openpgpkeys(state: &State, d: &Domain) -> Vec<Value> {
    if !super::wellknown::wkd_domain(state, &d.name).await {
        return vec![];
    }
    let with_key: HashSet<String> = state.db.emails_with_encryption_key().await.unwrap_or_default().into_iter().collect();
    if with_key.is_empty() {
        return vec![];
    }
    let mut addresses: BTreeSet<String> = with_key.iter().cloned().collect();
    for a in state.db.list_aliases().await.unwrap_or_default().into_iter().filter(|a| a.active) {
        if a.destination.split([',', ' ', '\n']).filter_map(crate::util::normalize_address).any(|to| with_key.contains(&to)) {
            addresses.insert(a.source);
        }
    }
    let here = addresses.iter().filter_map(|a| a.rsplit_once('@').filter(|(l, dom)| !l.is_empty() && *dom == d.name).map(|(l, _)| (a, l)));
    let mut out: Vec<Value> = vec![];
    let (mut listed, mut looked_up) = (0, 0);
    for (address, local) in here {
        if listed == MAX_KEYS || looked_up == MAX_LOOKUPS {
            if let Some(last) = out.last_mut() {
                last["purpose"] = json!(format!("{}. Only the first {listed} addresses are listed", last["purpose"].as_str().unwrap_or("")));
            }
            break;
        }
        looked_up += 1;
        let keys: Vec<Vec<u8>> = super::wellknown::wkd_keys(state, address).await.into_iter().filter(|k| k.len() <= MAX_RDATA).collect();
        listed += usize::from(!keys.is_empty());
        for key in keys {
            out.push(json!({
                "type": "OPENPGPKEY", "name": openpgpkey_name(local, &d.name), "value": base64::engine::general_purpose::STANDARD.encode(&key), "optional": true,
                "purpose": format!("OpenPGP key of {address} (optional, needs DNSSEC)"),
            }));
        }
    }
    out
}

#[cfg(test)]
#[path = "dns_suggestions_tests.rs"]
mod tests;
