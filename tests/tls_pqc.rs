//! Post-quantum TLS and the CNSA policy (src/tls.rs, docs/CRYPTO.md): what
//! the listeners negotiate with clients offering different key exchanges,
//! P-384 certificates, and what `[crypto] cnsa` turns off.
use picacho_server::config::Config;
use picacho_server::server::{spawn_listener, Proto};
use picacho_server::state::{AppState, State};
use rustls::crypto::aws_lc_rs::{self as aws, kx_group as kx};
use rustls::crypto::SupportedKxGroup;
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::sync::Arc;

const PW: &str = "Correct-Horse-9";
const BOB: &str = "bob@example.test";

struct Srv {
    state: State,
    imaps: SocketAddr,
    web: SocketAddr,
    _dir: tempfile::TempDir,
}

async fn server(cnsa: bool) -> Srv {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config { hostname: Some("mx.example.test".into()), ..Default::default() };
    cfg.storage.data_dir = dir.path().to_path_buf();
    cfg.crypto.cnsa = cnsa;
    let state = AppState::new(cfg).await.unwrap();
    let mut s = (*state.settings()).clone();
    s.server.setup_complete = true;
    s.server.primary_domain = Some("example.test".into());
    s.security.require_tls_for_auth = false;
    state.save_settings(s).await.unwrap();
    let d = state.db.create_domain("example.test", "local", "").await.unwrap();
    let hash = picacho_server::auth::hash_password(PW).unwrap();
    state.db.create_account(BOB, d, &hash, "Bob", "user", 0).await.unwrap();
    let any: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let imaps = spawn_listener(state.clone(), any, Proto::Imaps).await.unwrap();
    let web = picacho_server::web::serve(state.clone(), any).await.unwrap();
    Srv { state, imaps, web, _dir: dir }
}

/// What a TLS 1.3 (or 1.2) handshake came to.
#[derive(Debug)]
struct Negotiated {
    group: rustls::NamedGroup,
    suite: rustls::CipherSuite,
    version: rustls::ProtocolVersion,
    leaf: Vec<u8>,
}

/// Connect to `addr` offering only `groups` (and `versions`), trusting any
/// certificate (it's self-signed); Err when the handshake fails.
async fn handshake(addr: SocketAddr, groups: Vec<&'static dyn SupportedKxGroup>, versions: &[&'static rustls::SupportedProtocolVersion]) -> Result<Negotiated, String> {
    let mut p = aws::default_provider();
    p.kx_groups = groups;
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(p))
        .with_protocol_versions(versions)
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(picacho_server::outbound::dane::AnyCert::default()))
        .with_no_client_auth();
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let name = rustls::pki_types::ServerName::try_from("mx.example.test").unwrap();
    let s = tokio_rustls::TlsConnector::from(Arc::new(cfg)).connect(name, tcp).await.map_err(|e| e.to_string())?;
    let (_, c) = s.get_ref();
    Ok(Negotiated {
        group: c.negotiated_key_exchange_group().unwrap().name(),
        suite: c.negotiated_cipher_suite().unwrap().suite(),
        version: c.protocol_version().unwrap(),
        leaf: c.peer_certificates().unwrap()[0].to_vec(),
    })
}

const TLS13: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];
const BOTH: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13, &rustls::version::TLS12];

#[tokio::test]
async fn listeners_negotiate_post_quantum_key_exchange_first() {
    let s = server(false).await;
    // A client as browsers and OpenSSL 3.5 are: the hybrid comes first and wins.
    let n = handshake(s.imaps, aws::default_provider().kx_groups, BOTH).await.unwrap();
    assert_eq!(n.group, rustls::NamedGroup::X25519MLKEM768, "{n:?}");
    assert_eq!(n.version, rustls::ProtocolVersion::TLSv1_3);
    assert_eq!(n.suite, rustls::CipherSuite::TLS13_AES_256_GCM_SHA384);
    // Pure ML-KEM-1024 (CNSA 2.0) is accepted too.
    assert_eq!(handshake(s.imaps, vec![kx::MLKEM1024], TLS13).await.unwrap().group, rustls::NamedGroup::MLKEM1024);
    // Clients without ML-KEM still connect, P-384 before P-256.
    for (g, want) in [(kx::X25519, rustls::NamedGroup::X25519), (kx::SECP384R1, rustls::NamedGroup::secp384r1), (kx::SECP256R1, rustls::NamedGroup::secp256r1)] {
        assert_eq!(handshake(s.imaps, vec![g], BOTH).await.unwrap().group, want);
    }
    assert_eq!(handshake(s.imaps, vec![kx::SECP256R1, kx::SECP384R1], TLS13).await.unwrap().group, rustls::NamedGroup::secp384r1, "P-384 wins over the group the client lists first, even at the cost of a round trip");
    // TLS 1.2 stays available by default.
    assert_eq!(handshake(s.imaps, vec![kx::X25519], &[&rustls::version::TLS12]).await.unwrap().version, rustls::ProtocolVersion::TLSv1_2);
    // The generated certificate's key is ECDSA P-384.
    assert_eq!(picacho_server::tls::key_kind(&n.leaf), Some(picacho_server::tls::KeyKind::Ec("P-384")));
    // The HTTPS side shares the provider: a process default is installed, so
    // libraries' own clients (HTTP, ACME, relays) offer ML-KEM too.
    let installed = rustls::crypto::CryptoProvider::get_default().expect("a default provider");
    assert_eq!(installed.kx_groups[0].name(), rustls::NamedGroup::X25519MLKEM768);
}

#[tokio::test]
async fn cnsa_listeners_allow_only_ml_kem_1024_or_p384_with_aes256() {
    let s = server(true).await;
    // A post-quantum-first client without ML-KEM-1024 ends on P-384 (after
    // a HelloRetryRequest), with the one CNSA cipher suite.
    let n = handshake(s.imaps, aws::default_provider().kx_groups, BOTH).await.unwrap();
    assert_eq!(n.group, rustls::NamedGroup::secp384r1, "{n:?}");
    assert_eq!(n.suite, rustls::CipherSuite::TLS13_AES_256_GCM_SHA384);
    assert_eq!(n.version, rustls::ProtocolVersion::TLSv1_3);
    assert_eq!(handshake(s.imaps, vec![kx::MLKEM1024, kx::SECP384R1], TLS13).await.unwrap().group, rustls::NamedGroup::MLKEM1024);
    assert!(picacho_server::tls::key_kind(&n.leaf).unwrap().cnsa_ok());
    // Refused: X25519, P-256, the X25519 hybrid alone, and TLS 1.2.
    for g in [kx::X25519, kx::SECP256R1, kx::X25519MLKEM768] {
        assert!(handshake(s.imaps, vec![g], BOTH).await.is_err(), "{:?} refused", g.name());
    }
    assert!(handshake(s.imaps, vec![kx::SECP384R1], &[&rustls::version::TLS12]).await.is_err(), "TLS 1.2 refused");
}

#[tokio::test]
async fn cnsa_turns_web_push_off_and_makes_rsa_3072_dkim_keys() {
    let s = server(true).await;
    let base = format!("http://{}", s.web);
    let c = reqwest::Client::new();
    let r: Value = c
        .post(format!("{base}/jmap/api"))
        .basic_auth(BOB, Some(PW))
        .json(&json!({"using": ["urn:ietf:params:jmap:core"], "methodCalls": [["PushSubscription/set", {"create": {"p": {"deviceClientId": "d1", "url": "https://push.example.com/x"}}}, "0"]]}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let e = &r["methodResponses"][0][1]["notCreated"]["p"];
    assert_eq!(e["type"], "forbidden", "{r}");
    assert!(e["description"].as_str().unwrap().contains("P-256"), "{e}");
    // New DKIM keys are RSA-3072 under CNSA, RSA-2048 otherwise.
    use base64::Engine;
    let bits = |cnsa: bool| {
        let (_, public) = picacho_server::smtp::delivery::generate_dkim(picacho_server::smtp::delivery::dkim_bits(cnsa)).unwrap();
        // PKCS#1 RSAPublicKey: SEQUENCE { modulus INTEGER, exponent INTEGER }.
        let der = base64::engine::general_purpose::STANDARD.decode(public).unwrap();
        let (_, obj) = x509_parser::der_parser::parse_der(&der).unwrap();
        let n = obj.as_sequence().unwrap()[0].as_slice().unwrap();
        n.iter().skip_while(|b| **b == 0).count() * 8
    };
    assert_eq!(bits(true), 3072);
    assert_eq!(bits(false), 2048);
    assert!(s.state.config.crypto.cnsa);
}
