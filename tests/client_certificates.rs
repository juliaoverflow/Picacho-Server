//! TLS client certificates on the HTTPS listener (`[tls] client_ca` with
//! `[web] tls`): a verified certificate signs in to JMAP, CalDAV, CardDAV
//! and WebDAV as the account it names, as SASL EXTERNAL does on the mail
//! listeners, but not on requests other sites make. Also: revocation lists
//! (`[tls] client_crl`), certificates a reverse proxy forwards (`[web]
//! client_cert_header`) and the Pinal REST API.
use base64::Engine;
use picacho_server::config::Config;
use picacho_server::state::{AppState, State};
use rcgen::{
    BasicConstraints, CertificateParams, CertificateRevocationListParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose, IsCa, KeyIdMethod, KeyPair, KeyUsagePurpose, RevokedCertParams, SanType,
    SerialNumber,
};
use serde_json::{json, Value};
use std::net::SocketAddr;

const PW: &str = "Correct-Horse-9";

struct Srv {
    state: State,
    web: SocketAddr,
    dir: tempfile::TempDir,
}

/// A CA and the PEM (certificate + key) of a client certificate it issued
/// naming `addresses`.
struct Pki {
    ca_pem: String,
    issuer: CertifiedIssuer<'static, KeyPair>,
}

impl Pki {
    fn new(name: &str) -> Self {
        let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
        p.distinguished_name.push(DnType::CommonName, name);
        p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign, KeyUsagePurpose::DigitalSignature];
        let issuer = CertifiedIssuer::self_signed(p, KeyPair::generate().unwrap()).unwrap();
        Self { ca_pem: issuer.pem(), issuer }
    }

    fn client(&self, addresses: &[&str]) -> reqwest::Identity {
        self.client_serial(addresses, rand_serial()).0
    }

    /// A client certificate with this serial number: its identity, and the
    /// certificate's PEM (what a proxy forwards).
    fn client_serial(&self, addresses: &[&str], serial: u64) -> (reqwest::Identity, String) {
        let key = KeyPair::generate().unwrap();
        let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
        p.distinguished_name.push(DnType::CommonName, "client");
        p.serial_number = Some(SerialNumber::from(serial));
        p.subject_alt_names = addresses.iter().map(|a| SanType::Rfc822Name((*a).try_into().unwrap())).collect();
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        let cert = p.signed_by(&key, &self.issuer).unwrap();
        (reqwest::Identity::from_pem(format!("{}{}", cert.pem(), key.serialize_pem()).as_bytes()).unwrap(), cert.pem())
    }

    /// A CRL (DER) revoking these serial numbers.
    fn crl(&self, revoked: &[u64]) -> Vec<u8> {
        CertificateRevocationListParams {
            this_update: rcgen::date_time_ymd(2025, 1, 1),
            next_update: rcgen::date_time_ymd(2099, 1, 1),
            crl_number: SerialNumber::from(1u64),
            issuing_distribution_point: None,
            revoked_certs: revoked
                .iter()
                .map(|s| RevokedCertParams { serial_number: SerialNumber::from(*s), revocation_time: rcgen::date_time_ymd(2025, 1, 1), reason_code: None, invalidity_date: None })
                .collect(),
            key_identifier_method: KeyIdMethod::Sha256,
        }
        .signed_by(&self.issuer)
        .unwrap()
        .der()
        .to_vec()
    }
}

fn rand_serial() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(1000);
    N.fetch_add(1, Ordering::Relaxed)
}

async fn server(pki: &Pki, tweak: impl FnOnce(&mut Config)) -> Srv {
    let dir = tempfile::tempdir().unwrap();
    let ca = dir.path().join("client-ca.pem");
    std::fs::write(&ca, &pki.ca_pem).unwrap();
    let mut cfg = Config { hostname: Some("mx.example.test".into()), ..Default::default() };
    cfg.storage.data_dir = dir.path().to_path_buf();
    cfg.web.tls = true;
    cfg.tls.client_ca = Some(ca);
    tweak(&mut cfg);
    let state = AppState::new(cfg).await.unwrap();
    let mut s = (*state.settings()).clone();
    s.server.setup_complete = true;
    s.server.primary_domain = Some("example.test".into());
    s.filter.bayes = false;
    s.filter.enabled = false;
    state.save_settings(s).await.unwrap();
    let d = state.db.create_domain("example.test", "local", "").await.unwrap();
    let hash = picacho_server::auth::hash_password(PW).unwrap();
    state.db.create_account("bob@example.test", d, &hash, "Bob", "user", 0).await.unwrap();
    state.db.create_account("amy@example.test", d, &hash, "Amy", "user", 0).await.unwrap();
    let web = picacho_server::web::serve(state.clone(), "127.0.0.1:0".parse().unwrap()).await.unwrap();
    Srv { state, web, dir }
}

fn client(identity: Option<reqwest::Identity>) -> reqwest::Client {
    let mut b = reqwest::Client::builder().danger_accept_invalid_certs(true).use_rustls_tls().redirect(reqwest::redirect::Policy::none());
    if let Some(i) = identity {
        b = b.identity(i);
    }
    b.build().unwrap()
}

fn basic(user_pass: &str) -> String {
    format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(user_pass))
}

async fn session(s: &Srv, c: &reqwest::Client, headers: &[(&str, &str)]) -> (u16, Value) {
    let mut r = c.get(format!("https://{}/.well-known/jmap", s.web));
    for (k, v) in headers {
        r = r.header(*k, *v);
    }
    let r = r.send().await.unwrap();
    let st = r.status().as_u16();
    (st, r.json().await.unwrap_or(Value::Null))
}

#[tokio::test]
async fn jmap_signs_in_with_the_certificate() {
    let pki = Pki::new("Test CA");
    let s = server(&pki, |_| {}).await;
    assert!(s.state.tls.web_client_auth);
    let bob = client(Some(pki.client(&["bob@example.test"])));

    // No Authorization header: the certificate's own account.
    let (st, v) = session(&s, &bob, &[]).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["username"], "bob@example.test");

    // Basic with an empty password names the account.
    let (st, v) = session(&s, &bob, &[("authorization", &basic("Bob@Example.test:"))]).await;
    assert_eq!(st, 200);
    assert_eq!(v["username"], "bob@example.test");
    // An account the certificate doesn't name.
    let (st, _) = session(&s, &bob, &[("authorization", &basic("amy@example.test:"))]).await;
    assert_eq!(st, 401);

    // A password still signs in as whom it belongs to.
    let (st, v) = session(&s, &bob, &[("authorization", &basic(&format!("amy@example.test:{PW}")))]).await;
    assert_eq!(st, 200);
    assert_eq!(v["username"], "amy@example.test");
    // A wrong one isn't rescued by the certificate.
    let (st, _) = session(&s, &bob, &[("authorization", &basic("bob@example.test:wrong"))]).await;
    assert_eq!(st, 401);

    // POSTs to the API, with full access.
    let acc = v["primaryAccounts"]["urn:ietf:params:jmap:mail"].as_str().unwrap().to_string();
    let (_, own) = session(&s, &bob, &[]).await;
    let mine = own["primaryAccounts"]["urn:ietf:params:jmap:mail"].as_str().unwrap().to_string();
    assert_ne!(acc, mine);
    let r = bob
        .post(format!("https://{}/jmap/api", s.web))
        .header("content-type", "application/json")
        .body(json!({"using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"], "methodCalls": [["Mailbox/get", {"accountId": mine, "properties": ["name"]}, "0"]]}).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["methodResponses"][0][0], "Mailbox/get", "{v}");
    // Amy's account isn't reached with Bob's certificate.
    let r = bob
        .post(format!("https://{}/jmap/api", s.web))
        .header("content-type", "application/json")
        .body(json!({"using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"], "methodCalls": [["Mailbox/get", {"accountId": acc}, "0"]]}).to_string())
        .send()
        .await
        .unwrap();
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["methodResponses"][0][0], "error", "{v}");
}

#[tokio::test]
async fn requests_from_other_sites_cant_use_the_certificate() {
    let pki = Pki::new("Test CA");
    let s = server(&pki, |_| {}).await;
    let bob = client(Some(pki.client(&["bob@example.test"])));
    let host = s.web.to_string();
    let own = format!("https://{host}");

    assert_eq!(session(&s, &bob, &[("sec-fetch-site", "cross-site")]).await.0, 401);
    assert_eq!(session(&s, &bob, &[("sec-fetch-site", "same-site")]).await.0, 401);
    assert_eq!(session(&s, &bob, &[("origin", "https://evil.test")]).await.0, 401);
    assert_eq!(session(&s, &bob, &[("origin", "null")]).await.0, 401);
    // Naming the account explicitly from another site is refused outright.
    assert_eq!(session(&s, &bob, &[("origin", "https://evil.test"), ("authorization", &basic("bob@example.test:"))]).await.0, 403);
    // The server's own pages may.
    assert_eq!(session(&s, &bob, &[("sec-fetch-site", "same-origin")]).await.0, 200);
    assert_eq!(session(&s, &bob, &[("origin", own.as_str())]).await.0, 200);

    // A cross-site form POST to the API.
    let r = bob
        .post(format!("https://{host}/jmap/api"))
        .header("content-type", "text/plain")
        .header("origin", "https://evil.test")
        .header("sec-fetch-site", "cross-site")
        .body(json!({"using": ["urn:ietf:params:jmap:core"], "methodCalls": []}).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 401);
    // A cross-site DAV write.
    let r = bob
        .put(format!("https://{host}/dav/files/bob@example.test/x.txt"))
        .header("origin", "https://evil.test")
        .body("x")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 401);
}

#[tokio::test]
async fn dav_signs_in_with_the_certificate() {
    let pki = Pki::new("Test CA");
    let s = server(&pki, |_| {}).await;
    let bob = client(Some(pki.client(&["bob@example.test"])));
    let propfind = |c: &reqwest::Client, auth: Option<String>| {
        let mut r = c
            .request(reqwest::Method::from_bytes(b"PROPFIND").unwrap(), format!("https://{}/dav/", s.web))
            .header("depth", "0")
            .header("content-type", "application/xml")
            .body(r#"<?xml version="1.0"?><d:propfind xmlns:d="DAV:"><d:prop><d:current-user-principal/></d:prop></d:propfind>"#);
        if let Some(a) = auth {
            r = r.header("authorization", a);
        }
        r.send()
    };
    let r = propfind(&bob, None).await.unwrap();
    assert_eq!(r.status().as_u16(), 207);
    let body = r.text().await.unwrap();
    assert!(body.contains("principals/bob@example.test"), "{body}");
    let r = propfind(&bob, Some(basic("bob@example.test:"))).await.unwrap();
    assert_eq!(r.status().as_u16(), 207);
    let r = propfind(&bob, Some(basic("amy@example.test:"))).await.unwrap();
    assert_eq!(r.status().as_u16(), 401);

    // Writes and reads back a file.
    let url = format!("https://{}/dav/files/bob@example.test/note.txt", s.web);
    let r = bob.put(&url).body("hello").send().await.unwrap();
    assert!(r.status().is_success(), "{}", r.status());
    let r = bob.get(&url).send().await.unwrap();
    assert_eq!(r.text().await.unwrap(), "hello");

    // Without a certificate: a password, as before.
    let none = client(None);
    assert_eq!(propfind(&none, None).await.unwrap().status().as_u16(), 401);
    assert_eq!(propfind(&none, Some(basic("bob@example.test:"))).await.unwrap().status().as_u16(), 401);
    assert_eq!(propfind(&none, Some(basic(&format!("bob@example.test:{PW}")))).await.unwrap().status().as_u16(), 207);
}

#[tokio::test]
async fn certificates_naming_several_or_no_accounts() {
    let pki = Pki::new("Test CA");
    let s = server(&pki, |_| {}).await;
    // Two accounts: the client says which.
    let both = client(Some(pki.client(&["bob@example.test", "amy@example.test"])));
    assert_eq!(session(&s, &both, &[]).await.0, 401);
    let (st, v) = session(&s, &both, &[("authorization", &basic("amy@example.test:"))]).await;
    assert_eq!(st, 200);
    assert_eq!(v["username"], "amy@example.test");
    // No account here.
    let stranger = client(Some(pki.client(&["eve@elsewhere.test"])));
    assert_eq!(session(&s, &stranger, &[]).await.0, 401);
    assert_eq!(session(&s, &stranger, &[("authorization", &basic("eve@elsewhere.test:"))]).await.0, 401);
    // A disabled account.
    let mut bob = s.state.db.account_by_email("bob@example.test").await.unwrap().unwrap();
    bob.active = false;
    s.state.db.update_account(&bob).await.unwrap();
    let only_bob = client(Some(pki.client(&["bob@example.test"])));
    assert_eq!(session(&s, &only_bob, &[]).await.0, 401);
}

#[tokio::test]
async fn certificates_from_other_cas_are_refused() {
    let pki = Pki::new("Test CA");
    let s = server(&pki, |_| {}).await;
    let other = Pki::new("Other CA");
    // rustls refuses the handshake: a certificate is verified when sent.
    let c = client(Some(other.client(&["bob@example.test"])));
    assert!(c.get(format!("https://{}/.well-known/jmap", s.web)).send().await.is_err());
    // Not sending one is fine.
    assert_eq!(session(&s, &client(None), &[]).await.0, 401);
    assert_eq!(session(&s, &client(None), &[("authorization", &basic(&format!("bob@example.test:{PW}")))]).await.0, 200);
    drop(s.dir);
}

#[tokio::test]
async fn web_client_certificates_can_be_turned_off() {
    let pki = Pki::new("Test CA");
    let s = server(&pki, |c| c.web.client_certificates = false).await;
    assert!(s.state.tls.client_auth);
    assert!(!s.state.tls.web_client_auth);
    // The listener doesn't ask, so the certificate isn't sent or used.
    let bob = client(Some(pki.client(&["bob@example.test"])));
    assert_eq!(session(&s, &bob, &[]).await.0, 401);
    assert_eq!(session(&s, &bob, &[("authorization", &basic("bob@example.test:"))]).await.0, 401);
}

#[tokio::test]
async fn zero_access_accounts_dont_open_with_a_certificate() {
    let pki = Pki::new("Test CA");
    let s = server(&pki, |_| {}).await;
    let bob = s.state.db.account_by_email("bob@example.test").await.unwrap().unwrap();
    sqlx::query("INSERT INTO za_accounts (account_id, version, public_key, mode, updated) VALUES ($1, 1, $2, 'private', 0)")
        .bind(bob.id)
        .bind(picacho_server::za::b64(&[7u8; 32]))
        .execute(&s.state.db.pool)
        .await
        .unwrap();
    let c = client(Some(pki.client(&["bob@example.test"])));
    let (st, v) = session(&s, &c, &[]).await;
    assert_eq!(st, 403);
    assert!(v["detail"].as_str().unwrap().contains("zero-access"), "{v}");
    let r = c.request(reqwest::Method::from_bytes(b"PROPFIND").unwrap(), format!("https://{}/dav/", s.web)).header("depth", "0").send().await.unwrap();
    assert_eq!(r.status().as_u16(), 403);
}

#[tokio::test]
async fn revoked_certificates_are_refused_once_the_crl_says_so() {
    let pki = Pki::new("Test CA");
    let dir = tempfile::tempdir().unwrap();
    let crl = dir.path().join("ca.crl");
    std::fs::write(&crl, pki.crl(&[1])).unwrap();
    let crl_name = crl.display().to_string();
    let s = server(&pki, |c| c.tls.client_crl = vec![crl_name]).await;
    // Revoked at startup: the handshake fails.
    let (revoked, _) = pki.client_serial(&["bob@example.test"], 1);
    assert!(client(Some(revoked)).get(format!("https://{}/.well-known/jmap", s.web)).send().await.is_err());
    // Not revoked yet.
    let (id, _) = pki.client_serial(&["bob@example.test"], 2);
    let bob = client(Some(id.clone()));
    assert_eq!(session(&s, &bob, &[]).await.0, 200);
    // The CRL file changes and is reloaded: new connections are refused.
    std::fs::write(&crl, pki.crl(&[1, 2])).unwrap();
    let later = std::time::SystemTime::now() + std::time::Duration::from_secs(5);
    std::fs::File::options().write(true).open(&crl).unwrap().set_modified(later).unwrap();
    let v = s.state.tls.client_verifier.clone().unwrap();
    let (done, failed) = v.reload_files();
    assert_eq!(done.len(), 1, "{failed:?}");
    assert!(client(Some(id)).get(format!("https://{}/.well-known/jmap", s.web)).send().await.is_err());
}

#[tokio::test]
async fn crl_urls_are_downloaded_and_kept() {
    let pki = Pki::new("Test CA");
    // The CA's CRL distribution point.
    let crl = std::sync::Arc::new(parking_lot::Mutex::new(pki.crl(&[])));
    let served = crl.clone();
    let app = axum::Router::new().route("/ca.crl", axum::routing::get(move || {
        let body = served.lock().clone();
        async move { body }
    }));
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/ca.crl", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    let u = url.clone();
    let s = server(&pki, |c| {
        c.tls.client_crl = vec![u];
        c.tls.client_crl_required = true;
    })
    .await;
    let (id, _) = pki.client_serial(&["bob@example.test"], 5);
    // Required, and not downloaded yet: refused.
    assert!(client(Some(id.clone())).get(format!("https://{}/.well-known/jmap", s.web)).send().await.is_err());
    let v = s.state.tls.client_verifier.clone().unwrap();
    let http = reqwest::Client::new();
    let (done, failed) = v.fetch_urls(&http).await;
    assert_eq!(done, vec![url.clone()], "{failed:?}");
    assert_eq!(session(&s, &client(Some(id.clone())), &[]).await.0, 200);
    // Revoked at the next download.
    *crl.lock() = pki.crl(&[5]);
    v.fetch_urls(&http).await;
    assert!(client(Some(id)).get(format!("https://{}/.well-known/jmap", s.web)).send().await.is_err());
    // Kept in the data directory for the next start.
    assert!(std::fs::read_dir(s.dir.path().join("tls")).unwrap().flatten().any(|e| e.file_name().to_string_lossy().starts_with("crl-")));
    // A broken download keeps what was there.
    *crl.lock() = b"not a crl".to_vec();
    let (done, failed) = v.fetch_urls(&http).await;
    assert!(done.is_empty() && failed.len() == 1);
    let (other, _) = pki.client_serial(&["bob@example.test"], 6);
    assert_eq!(session(&s, &client(Some(other)), &[]).await.0, 200);
}

/// A server behind a TLS-ending proxy: plain HTTP from 127.0.0.1.
async fn proxied(pki: &Pki, trusted: bool, crl: Option<Vec<u8>>) -> Srv {
    let crl_path = crl.map(|c| {
        let p = std::env::temp_dir().join(format!("picacho-crl-{}.der", rand_serial()));
        std::fs::write(&p, c).unwrap();
        p.display().to_string()
    });
    let s = server(pki, |c| {
        c.web.tls = false;
        c.web.client_cert_header = Some("X-SSL-Client-Cert".into());
        if trusted {
            c.web.trusted_proxies = vec!["127.0.0.1".into()];
        }
        c.tls.client_crl = crl_path.iter().cloned().collect();
    })
    .await;
    // Read at startup; not needed after.
    if let Some(p) = crl_path {
        let _ = std::fs::remove_file(p);
    }
    s
}

fn escape(s: &str) -> String {
    s.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect()
}

async fn proxied_session(s: &Srv, headers: &[(&str, &str)]) -> u16 {
    let mut r = reqwest::Client::new().get(format!("http://{}/.well-known/jmap", s.web));
    for (k, v) in headers {
        r = r.header(*k, *v);
    }
    r.send().await.unwrap().status().as_u16()
}

#[tokio::test]
async fn certificates_forwarded_by_a_trusted_proxy() {
    let pki = Pki::new("Test CA");
    let s = proxied(&pki, true, Some(pki.crl(&[66]))).await;
    let (_, pem) = pki.client_serial(&["bob@example.test"], 65);
    let escaped = escape(&pem);
    assert_eq!(proxied_session(&s, &[("x-ssl-client-cert", &escaped)]).await, 200);
    // nginx's older $ssl_client_cert, tabs for line breaks.
    assert_eq!(proxied_session(&s, &[("x-ssl-client-cert", pem.trim_end().replace('\n', "\t").as_str())]).await, 200);
    // DAV too.
    let r = reqwest::Client::new()
        .request(reqwest::Method::from_bytes(b"PROPFIND").unwrap(), format!("http://{}/dav/", s.web))
        .header("depth", "0")
        .header("x-ssl-client-cert", &escaped)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 207);
    // Nothing forwarded, or what nginx sends without a certificate.
    assert_eq!(proxied_session(&s, &[]).await, 401);
    assert_eq!(proxied_session(&s, &[("x-ssl-client-cert", "")]).await, 401);
    // Re-verified here: another CA's, a revoked one, a garbled one.
    let other = Pki::new("Other CA");
    let (_, foreign) = other.client_serial(&["bob@example.test"], 65);
    assert_eq!(proxied_session(&s, &[("x-ssl-client-cert", &escape(&foreign))]).await, 401);
    let (_, revoked) = pki.client_serial(&["bob@example.test"], 66);
    assert_eq!(proxied_session(&s, &[("x-ssl-client-cert", &escape(&revoked))]).await, 401);
    assert_eq!(proxied_session(&s, &[("x-ssl-client-cert", "garbage")]).await, 401);
    // Sent twice: refused.
    let r = reqwest::Client::new()
        .get(format!("http://{}/.well-known/jmap", s.web))
        .header("x-ssl-client-cert", &escaped)
        .header("x-ssl-client-cert", &escaped)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 401);
}

#[tokio::test]
async fn forwarded_certificates_from_untrusted_addresses_are_ignored() {
    let pki = Pki::new("Test CA");
    let s = proxied(&pki, false, None).await;
    let (_, pem) = pki.client_serial(&["bob@example.test"], 70);
    assert_eq!(proxied_session(&s, &[("x-ssl-client-cert", &escape(&pem))]).await, 401);
    assert_eq!(proxied_session(&s, &[("x-ssl-client-cert", &escape(&pem)), ("authorization", &basic("bob@example.test:"))]).await, 401);
}

#[tokio::test]
async fn pinal_rest_api_signs_in_with_the_certificate() {
    let pki = Pki::new("Test CA");
    let s = server(&pki, |_| {}).await;
    let bob = client(Some(pki.client(&["bob@example.test"])));
    let r = bob.get(format!("https://{}/v1/mail/labels", s.web)).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let v: Value = r.json().await.unwrap();
    assert!(v["labels"].as_array().unwrap().iter().any(|l| l["id"] == "inbox"), "{v}");
    // Not for another site's page.
    let r = bob.get(format!("https://{}/v1/mail/labels", s.web)).header("origin", "https://evil.test").send().await.unwrap();
    assert_eq!(r.status().as_u16(), 401);
    // A certificate naming no account here.
    let eve = client(Some(pki.client(&["eve@elsewhere.test"])));
    assert_eq!(eve.get(format!("https://{}/v1/mail/labels", s.web)).send().await.unwrap().status().as_u16(), 401);
    // Without one: tokens, as before.
    assert_eq!(client(None).get(format!("https://{}/v1/mail/labels", s.web)).send().await.unwrap().status().as_u16(), 401);
}
