//! Sign-in features the Picacho app uses: SCRAM bound to the
//! TLS connection by `tls-exporter` (RFC 9266) and `tls-server-end-point`,
//! passwords prepared as RFC 8265 and RFC 4013 say, and POP3 `UTF8 USER`
//! (RFC 6856).
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use picacho_server::config::Config;
use picacho_server::scram::{self, Hash};
use picacho_server::server::{spawn_listener, Proto};
use picacho_server::state::{AppState, State};
use serde_json::json;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

const PW: &str = "Correct-Horse-9";
const BOB: &str = "bob@example.test";

struct Srv {
    state: State,
    bob: i64,
    _dir: tempfile::TempDir,
}

async fn server() -> Srv {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config { hostname: Some("mx.example.test".into()), ..Default::default() };
    cfg.storage.data_dir = dir.path().to_path_buf();
    if let Ok(admin) = std::env::var("PICACHO_TEST_POSTGRES") {
        use sqlx::Connection;
        let admin = admin.trim_end_matches('/');
        let name = format!("picacho_test_{}", uuid::Uuid::new_v4().simple());
        let mut conn = sqlx::PgConnection::connect(&format!("{admin}/postgres")).await.unwrap();
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}"))).execute(&mut conn).await.unwrap();
        cfg.storage.database.kind = picacho_server::config::DatabaseKind::Postgres;
        cfg.storage.database.url = Some(format!("{admin}/{name}"));
        cfg.storage.database.max_connections = 4;
    }
    let state = AppState::new(cfg).await.unwrap();
    let mut s = (*state.settings()).clone();
    s.server.setup_complete = true;
    s.server.primary_domain = Some("example.test".into());
    s.security.verify_inbound = false;
    s.security.require_tls_for_auth = false;
    s.security.scram = "on".into();
    s.security.allowlist = vec!["127.0.0.1".into()];
    s.filter.enabled = false;
    state.save_settings(s).await.unwrap();
    let d = state.db.create_domain("example.test", "local", "").await.unwrap();
    let hash = picacho_server::auth::hash_password(PW).unwrap();
    let bob = state.db.create_account(BOB, d, &hash, "Bob", "user", 0).await.unwrap();
    scram::remember(&state, bob, "password", PW).await;
    Srv { state, bob, _dir: dir }
}

impl Srv {
    async fn listen(&self, proto: Proto) -> SocketAddr {
        spawn_listener(self.state.clone(), "127.0.0.1:0".parse().unwrap(), proto).await.unwrap()
    }
    /// Sets a password as the console does, through the API.
    async fn set_password(&self, email: &str, password: &str) {
        let (secret, h, p) = picacho_server::auth::generate_token();
        let d = self.state.db.domain_by_name("example.test").await.unwrap().unwrap().id;
        let admin = match self.state.db.account_by_email("root@example.test").await.unwrap() {
            Some(a) => a.id,
            None => self.state.db.create_account("root@example.test", d, "!", "Root", "admin", 0).await.unwrap(),
        };
        self.state.db.create_token(admin, "t", &h, &p, "admin", None).await.unwrap();
        let web = picacho_server::web::serve(self.state.clone(), "127.0.0.1:0".parse().unwrap()).await.unwrap();
        let r = reqwest::Client::new()
            .post(format!("http://{web}/api/v1/accounts/{email}/password"))
            .bearer_auth(&secret)
            .json(&json!({"password": password}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200, "{}", r.text().await.unwrap());
    }
}

/// Waits until `done`, running the queue, for thirty seconds at most.
async fn until<F: std::future::Future<Output = bool>>(s: &Srv, what: &str, done: impl Fn() -> F) {
    for _ in 0..300 {
        if done().await {
            return;
        }
        s.state.queue_wake.notify_one();
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("{what} didn't happen");
}

// ------------------------------------------------------------ SASL client

type Tls = tokio_rustls::client::TlsStream<TcpStream>;
const TLS13: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];
const TLS12: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS12];

async fn handshake(tcp: TcpStream, versions: &[&'static rustls::SupportedProtocolVersion]) -> Tls {
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_protocol_versions(versions)
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(picacho_server::outbound::dane::AnyCert::default()))
        .with_no_client_auth();
    let name = rustls::pki_types::ServerName::try_from("mx.example.test").unwrap();
    tokio_rustls::TlsConnector::from(Arc::new(cfg)).connect(name, tcp).await.unwrap()
}

fn exporter(t: &Tls) -> Vec<u8> {
    t.get_ref().1.export_keying_material(vec![0u8; 32], b"EXPORTER-Channel-Binding", None).unwrap()
}

/// The test certificate is ECDSA with SHA-384 (src/tls.rs).
fn end_point(t: &Tls) -> Vec<u8> {
    let leaf = &t.get_ref().1.peer_certificates().unwrap()[0];
    ring::digest::digest(&ring::digest::SHA384, leaf).as_ref().to_vec()
}

enum Reply {
    Challenge(Vec<u8>),
    /// Signed in, with the server's SCRAM signature where it comes here.
    Ok(Option<Vec<u8>>),
    No(String),
}

/// A connection to one of the mail protocols, ready to sign in.
struct Client<S> {
    proto: Proto,
    io: BufReader<S>,
}

impl<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin> Client<S> {
    async fn ready(proto: Proto, io: S) -> Self {
        let mut c = Client { proto, io: BufReader::new(io) };
        match proto {
            Proto::Imap | Proto::Imaps | Proto::Pop3 | Proto::Pop3s => drop(c.line().await),
            Proto::Submission | Proto::Submissions => {
                c.line().await;
                c.send(b"EHLO client.test\r\n").await;
                while !c.line().await.starts_with("250 ") {}
            }
            _ => {}
        }
        c
    }
    async fn line(&mut self) -> String {
        let mut l = String::new();
        assert!(self.io.read_line(&mut l).await.unwrap() > 0, "connection closed");
        l.trim_end().to_string()
    }
    async fn send(&mut self, b: &[u8]) {
        self.io.get_mut().write_all(b).await.unwrap();
        self.io.get_mut().flush().await.unwrap();
    }
    async fn cmd(&mut self, c: &str) -> String {
        self.send(format!("{c}\r\n").as_bytes()).await;
        self.line().await
    }
    async fn authenticate(&mut self, mech: &str, initial: &[u8]) -> Reply {
        let i = B64.encode(initial);
        let c = match self.proto {
            Proto::Imap | Proto::Imaps => format!("a AUTHENTICATE {mech} {i}\r\n"),
            Proto::ManageSieve => format!("AUTHENTICATE \"{mech}\" \"{i}\"\r\n"),
            _ => format!("AUTH {mech} {i}\r\n"),
        };
        self.send(c.as_bytes()).await;
        self.reply().await
    }
    async fn answer(&mut self, data: &[u8]) -> Reply {
        let d = B64.encode(data);
        let c = if self.proto == Proto::ManageSieve { format!("\"{d}\"\r\n") } else { format!("{d}\r\n") };
        self.send(c.as_bytes()).await;
        self.reply().await
    }
    async fn reply(&mut self) -> Reply {
        let l = self.line().await;
        let decode = |s: &str| B64.decode(s.trim().trim_matches('"')).unwrap();
        match self.proto {
            Proto::Imap | Proto::Imaps => match l.split_once(' ').unwrap() {
                ("+", d) => Reply::Challenge(decode(d)),
                ("a", r) if r.starts_with("OK") => Reply::Ok(None),
                ("*", _) => Box::pin(self.reply()).await,
                _ => Reply::No(l),
            },
            Proto::Pop3 | Proto::Pop3s => match l.split_once(' ').unwrap() {
                ("+", d) => Reply::Challenge(decode(d)),
                ("+OK", _) => Reply::Ok(None),
                _ => Reply::No(l),
            },
            Proto::ManageSieve => match l.strip_prefix("OK (SASL ") {
                Some(r) => Reply::Ok(Some(decode(r.split(')').next().unwrap()))),
                None if l.starts_with("OK") => Reply::Ok(None),
                None if l.starts_with('"') => Reply::Challenge(decode(&l)),
                None => Reply::No(l),
            },
            _ => match l.split_at(4) {
                ("334 ", d) => Reply::Challenge(decode(d)),
                ("235 ", _) => Reply::Ok(None),
                _ => Reply::No(l),
            },
        }
    }
    /// A SCRAM-SHA-256 exchange as the app makes it, checking the server's
    /// signature. `flag` is the GS2 flag, `bound` its channel's data.
    async fn scram(&mut self, user: &str, password: &str, flag: &str, bound: &[u8]) -> Result<(), String> {
        let mech = if flag.starts_with("p=") { "SCRAM-SHA-256-PLUS" } else { "SCRAM-SHA-256" };
        self.scram_as(mech, user, password, flag, bound).await
    }
    async fn scram_as(&mut self, mech: &str, user: &str, password: &str, flag: &str, bound: &[u8]) -> Result<(), String> {
        let header = format!("{flag},,");
        let bare = format!("n={user},r=fyko+d2lbbFgONRv9qkxdawL");
        let server_first = match self.authenticate(mech, format!("{header}{bare}").as_bytes()).await {
            Reply::Challenge(c) => String::from_utf8(c).unwrap(),
            Reply::No(l) => return Err(l),
            Reply::Ok(_) => panic!("signed in without a proof"),
        };
        let field = |k: &str| server_first.split(',').find_map(|f| f.strip_prefix(k)).unwrap().to_string();
        let without = format!("c={},r={}", B64.encode([header.as_bytes(), bound].concat()), field("r="));
        let message = format!("{bare},{server_first},{without}");
        let (proof, signature) = proof(password, &B64.decode(field("s=")).unwrap(), field("i=").parse().unwrap(), &message);
        let last = match self.answer(format!("{without},p={}", B64.encode(proof)).as_bytes()).await {
            Reply::Challenge(c) => {
                assert!(matches!(self.answer(b"").await, Reply::Ok(_)));
                c
            }
            Reply::Ok(v) => v.expect("the server's signature"),
            Reply::No(l) => return Err(l),
        };
        assert_eq!(String::from_utf8(last).unwrap(), format!("v={}", B64.encode(signature)));
        Ok(())
    }
    async fn plain(&mut self, user: &str, password: &str) -> bool {
        matches!(self.authenticate("PLAIN", format!("\0{user}\0{password}").as_bytes()).await, Reply::Ok(_))
    }
}

fn proof(password: &str, salt: &[u8], iterations: u32, message: &str) -> (Vec<u8>, Vec<u8>) {
    use ring::{digest, hmac, pbkdf2};
    let mac = |k: &[u8], d: &[u8]| hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, k), d).as_ref().to_vec();
    let mut salted = [0u8; 32];
    pbkdf2::derive(pbkdf2::PBKDF2_HMAC_SHA256, std::num::NonZeroU32::new(iterations).unwrap(), salt, password.as_bytes(), &mut salted);
    let key = mac(&salted, b"Client Key");
    let signature = mac(digest::digest(&digest::SHA256, &key).as_ref(), message.as_bytes());
    let proof = key.iter().zip(&signature).map(|(a, b)| a ^ b).collect();
    (proof, mac(&mac(&salted, b"Server Key"), message.as_bytes()))
}

async fn tls_client(proto: Proto, addr: SocketAddr, versions: &[&'static rustls::SupportedProtocolVersion]) -> Client<Tls> {
    let tcp = TcpStream::connect(addr).await.unwrap();
    if proto != Proto::ManageSieve {
        return Client::ready(proto, handshake(tcp, versions).await).await;
    }
    let mut c = Client::ready(proto, tcp).await;
    while !c.line().await.starts_with("OK") {}
    assert!(c.cmd("STARTTLS").await.starts_with("OK"));
    assert!(c.io.buffer().is_empty());
    let mut c = Client::ready(proto, handshake(c.io.into_inner(), versions).await).await;
    while !c.line().await.starts_with("OK") {}
    c
}

// ------------------------------------------------------------ channel binding

#[tokio::test]
async fn scram_plus_binds_to_the_tls_exporter() {
    let s = server().await;
    for proto in [Proto::Imaps, Proto::Submissions, Proto::Pop3s, Proto::ManageSieve] {
        let addr = s.listen(proto).await;
        let mut c = tls_client(proto, addr, TLS13).await;
        let bound = exporter(c.io.get_ref());
        c.scram(BOB, PW, "p=tls-exporter", &bound).await.unwrap_or_else(|e| panic!("{}: {e}", proto.name()));
        // Another connection's binding, as a relayed sign-in would have.
        let mut c = tls_client(proto, addr, TLS13).await;
        assert!(c.scram(BOB, PW, "p=tls-exporter", &bound).await.is_err(), "{}", proto.name());
        // The server's certificate stays a binding on either version.
        for versions in [TLS13, TLS12] {
            let mut c = tls_client(proto, addr, versions).await;
            let bound = end_point(c.io.get_ref());
            c.scram(BOB, PW, "p=tls-server-end-point", &bound).await.unwrap_or_else(|e| panic!("{}: {e}", proto.name()));
        }
    }
}

#[tokio::test]
async fn the_tls_exporter_is_for_tls_1_3_and_one_sign_in() {
    let s = server().await;
    let addr = s.listen(Proto::Imaps).await;
    let mut c = tls_client(Proto::Imaps, addr, TLS12).await;
    let bound = exporter(c.io.get_ref());
    assert!(c.scram(BOB, PW, "p=tls-exporter", &bound).await.is_err(), "RFC 9266 4.2");
    // RFC 9266 4.1: one sign-in per connection; the certificate still binds.
    let mut c = tls_client(Proto::Imaps, addr, TLS13).await;
    let bound = exporter(c.io.get_ref());
    assert!(c.scram(BOB, "wrong", "p=tls-exporter", &bound).await.is_err());
    assert!(c.scram(BOB, PW, "p=tls-exporter", &bound).await.unwrap_err().contains("tls-exporter"));
    let bound = end_point(c.io.get_ref());
    c.scram(BOB, PW, "p=tls-server-end-point", &bound).await.unwrap();
}

#[tokio::test]
async fn channel_binding_cant_be_stripped() {
    let s = server().await;
    let addr = s.listen(Proto::Imaps).await;
    for versions in [TLS13, TLS12] {
        // "y": the client has a binding and saw no -PLUS (RFC 5802 6).
        let mut c = tls_client(Proto::Imaps, addr, versions).await;
        assert!(c.scram(BOB, PW, "y", b"").await.unwrap_err().contains("downgrade"));
        c.scram(BOB, PW, "n", b"").await.unwrap();
    }
    let mut c = tls_client(Proto::Imaps, addr, TLS13).await;
    let bound = exporter(c.io.get_ref());
    assert!(c.scram_as("SCRAM-SHA-256", BOB, PW, "p=tls-exporter", &bound).await.is_err());
    assert!(c.scram_as("SCRAM-SHA-256-PLUS", BOB, PW, "n", b"").await.is_err());
    assert!(c.scram(BOB, PW, "p=tls-unique", &bound).await.is_err());
    // Without TLS there is nothing to bind to, and "y" is the truth.
    let addr = s.listen(Proto::Imap).await;
    let mut c = Client::ready(Proto::Imap, TcpStream::connect(addr).await.unwrap()).await;
    assert!(c.scram(BOB, PW, "p=tls-exporter", &bound).await.is_err());
    c.scram(BOB, PW, "y", b"").await.unwrap();
}

// ------------------------------------------------------------ passwords

async fn imap(addr: SocketAddr) -> Client<TcpStream> {
    Client::ready(Proto::Imap, TcpStream::connect(addr).await.unwrap()).await
}

/// The app proves OpaqueString's form of a password, then SASLprep's where
/// they differ, and sends what was typed over PLAIN.
#[tokio::test]
async fn passwords_are_prepared_as_the_app_prepares_them() {
    let s = server().await;
    let addr = s.listen(Proto::Imap).await;
    for (set, proven, typed) in [
        // Set decomposed; typed composed elsewhere, or with a no-break space.
        ("Cafe\u{301} de la sierra", vec!["Café de la sierra"], vec!["Cafe\u{301} de la sierra", "Café de la sierra", "Café\u{A0}de la sierra"]),
        ("ﬁn de semana ½", vec!["ﬁn de semana ½", "fin de semana 1\u{2044}2"], vec!["ﬁn de semana ½"]),
        ("contra\u{AD}seña-larga", vec!["contraseña-larga"], vec!["contra\u{AD}seña-larga", "contraseña-larga"]),
    ] {
        s.set_password(BOB, set).await;
        for p in proven {
            imap(addr).await.scram(BOB, p, "n", b"").await.unwrap_or_else(|e| panic!("{p:?}: {e}"));
        }
        for p in typed {
            assert!(imap(addr).await.plain(BOB, p).await, "{p:?}");
        }
        assert!(!imap(addr).await.plain(BOB, "Cafe de la sierra").await);
        assert!(imap(addr).await.scram(BOB, "Cafe de la sierra", "n", b"").await.is_err());
        // The previous password's other forms go with it.
        s.set_password(BOB, PW).await;
        assert!(imap(addr).await.scram(BOB, "fin de semana 1\u{2044}2", "n", b"").await.is_err());
    }
}

/// A password hash and SCRAM keys made before passwords were prepared.
#[tokio::test]
async fn credentials_from_unprepared_passwords_keep_working() {
    use argon2::password_hash::PasswordHasher;
    let s = server().await;
    let addr = s.listen(Proto::Imap).await;
    for (old, prepared) in [("Cafe\u{301}\u{A0}de la sierra", "Café de la sierra"), ("contra\u{AD}seña-larga", "contraseña-larga"), ("tab\there-9", "")] {
        let hash = argon2::Argon2::default().hash_password(old.as_bytes()).unwrap().to_string();
        s.state.db.set_password(s.bob, &hash).await.unwrap();
        let (salt, it) = s.state.db.scram_salt(s.bob).await.unwrap();
        let (stored, server) = scram::keys(Hash::Sha256, old, &salt, it);
        s.state.db.set_scram_credential(s.bob, "password", &stored, &server).await.unwrap();
        imap(addr).await.scram(BOB, old, "n", b"").await.unwrap();
        assert!(imap(addr).await.plain(BOB, old).await, "{old:?}");
        if !prepared.is_empty() {
            // That sign-in made the prepared form's keys.
            let made = || async { imap(addr).await.scram(BOB, prepared, "n", b"").await.is_ok() };
            until(&s, "making the keys", made).await;
        }
        imap(addr).await.scram(BOB, old, "n", b"").await.unwrap();
        assert!(imap(addr).await.plain(BOB, old).await);
    }
}

// ------------------------------------------------------------ POP3

async fn pop(addr: SocketAddr) -> Client<TcpStream> {
    Client::ready(Proto::Pop3, TcpStream::connect(addr).await.unwrap()).await
}

#[tokio::test]
async fn pop3_takes_utf8_names_and_passwords() {
    let s = server().await;
    let d = s.state.db.domain_by_name("example.test").await.unwrap().unwrap().id;
    s.state.db.create_account("jörg@example.test", d, "!", "Jörg", "user", 0).await.unwrap();
    s.set_password("jörg@example.test", "Grüße-aus-9").await;
    let addr = s.listen(Proto::Pop3).await;
    // As the app signs in: CAPA, UTF8, then USER and PASS.
    let mut c = pop(addr).await;
    let mut caps = vec![c.cmd("CAPA").await];
    while caps.last().unwrap() != "." {
        caps.push(c.line().await);
    }
    assert!(caps.iter().any(|l| l == "UTF8 USER"), "{caps:?}");
    assert!(c.cmd("UTF8").await.starts_with("+OK"));
    assert!(c.cmd("USER jörg@example.test").await.starts_with("+OK"));
    assert!(c.cmd("PASS Grüße-aus-9").await.starts_with("+OK"));
    // RFC 6856 2.2: also before UTF8, and prepared: decomposed, capitals.
    let mut c = pop(addr).await;
    assert!(c.cmd("USER JO\u{308}RG@example.test").await.starts_with("+OK"));
    assert!(c.cmd("PASS Gru\u{308}ße-aus-9").await.starts_with("+OK"));
    // A no-break space at the end is part of the password.
    s.set_password("jörg@example.test", "Grüße-aus-9\u{A0}").await;
    let mut c = pop(addr).await;
    c.cmd("USER jörg@example.test").await;
    assert!(c.cmd("PASS Grüße-aus-9\u{A0}").await.starts_with("+OK"));
}

#[tokio::test]
async fn pop3_refuses_what_isnt_utf8() {
    let s = server().await;
    s.set_password(BOB, "odd-password-\u{FFFD}").await;
    let addr = s.listen(Proto::Pop3).await;
    let mut c = pop(addr).await;
    c.send(b"USER j\xf6rg@example.test\r\n").await;
    assert!(c.line().await.starts_with("-ERR"));
    assert!(c.cmd(&format!("USER {BOB}")).await.starts_with("+OK"));
    c.send(b"PASS odd-password-\xff\r\n").await;
    assert!(c.line().await.starts_with("-ERR"));
}

/// Keys made in the background by a sign-in with the old password don't
/// outlive a change of password.
#[tokio::test]
async fn an_old_passwords_keys_arent_kept() {
    let s = server().await;
    let old = s.state.db.get_account(s.bob).await.unwrap().unwrap().password_hash;
    s.set_password(BOB, "Another-Horse-9").await;
    scram::remember_typed(&s.state, s.bob, PW, &old).await;
    let addr = s.listen(Proto::Imap).await;
    assert!(imap(addr).await.scram(BOB, PW, "n", b"").await.is_err());
    imap(addr).await.scram(BOB, "Another-Horse-9", "n", b"").await.unwrap();
}
