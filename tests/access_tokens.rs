//! Access tokens from the identity provider (Pinal Accounts): provisioning
//! a linked mailbox, JWT verification against the provider's JWKS, scope
//! mapping for IMAP, SMTP, JMAP, DAV and the account API, and the Pinal
//! Mail REST API.
use axum::routing::get;
use axum::{Json, Router};
use base64::Engine;
use picacho_server::config::Config;
use picacho_server::server::{spawn_listener, Proto};
use picacho_server::state::{AppState, State};
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

const RESOURCE: &str = "https://mail.sonoran.exchange";

fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

struct Idp {
    issuer: String,
    key: Arc<EcdsaKeyPair>,
}

impl Idp {
    async fn start() -> Idp {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let key = Arc::new(
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
                .unwrap(),
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let issuer = format!("http://{}", l.local_addr().unwrap());
        let pt = key.public_key().as_ref().to_vec();
        let jwks = json!({"keys": [{"kty": "EC", "crv": "P-256", "kid": "k1", "alg": "ES256", "use": "sig", "x": b64(&pt[1..33]), "y": b64(&pt[33..])}]});
        let disc = json!({"issuer": issuer, "authorization_endpoint": format!("{issuer}/authorize"),
            "token_endpoint": format!("{issuer}/token"), "jwks_uri": format!("{issuer}/jwks")});
        let app = Router::new()
            .route(
                "/.well-known/openid-configuration",
                get(move || async move { Json(disc) }),
            )
            .route("/jwks", get(move || async move { Json(jwks) }));
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        Idp { issuer, key }
    }

    fn sign(&self, header: Value, claims: Value) -> String {
        let msg = format!(
            "{}.{}",
            b64(header.to_string().as_bytes()),
            b64(claims.to_string().as_bytes())
        );
        let sig = self.key.sign(&SystemRandom::new(), msg.as_bytes()).unwrap();
        format!("{msg}.{}", b64(sig.as_ref()))
    }

    /// An RFC 9068 access token for `sub` with `scope`.
    fn token(&self, sub: &str, scope: &str) -> String {
        let now = picacho_server::time::Utc::now().timestamp();
        self.sign(
            json!({"alg": "ES256", "typ": "at+jwt", "kid": "k1"}),
            json!({"iss": self.issuer, "aud": [RESOURCE, format!("{}/api/auth/oauth2/userinfo", self.issuer)], "sub": sub,
                "scope": scope, "client_id": "app", "iat": now, "exp": now + 600}),
        )
    }
}

struct Srv {
    state: State,
    base: String,
    imap: SocketAddr,
    smtp: SocketAddr,
    admin: String,
    _dir: tempfile::TempDir,
}

async fn start(idp: &Idp) -> Srv {
    start_with(idp, |_| {}).await
}

async fn start_with(idp: &Idp, tweak: impl FnOnce(&mut Config)) -> Srv {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config { hostname: Some("mx.sonoran.exchange".into()), ..Default::default() };
    tweak(&mut cfg);
    cfg.storage.data_dir = dir.path().to_path_buf();
    let state = AppState::new(cfg).await.unwrap();
    let mut s = (*state.settings()).clone();
    s.server.setup_complete = true;
    s.server.primary_domain = Some("sonoran.exchange".into());
    s.security.verify_inbound = false;
    s.security.require_tls_for_auth = false;
    s.filter.bayes = false;
    s.auth.oidc.issuer = idp.issuer.clone();
    s.auth.oidc.client_id = "picacho".into();
    s.auth.oidc.access_tokens = true;
    s.auth.oidc.resource = RESOURCE.into();
    s.validate().unwrap();
    state.save_settings(s).await.unwrap();
    let d = state
        .db
        .create_domain("sonoran.exchange", "local", "")
        .await
        .unwrap();
    let hash = picacho_server::auth::hash_password("Correct-Horse-9").unwrap();
    let root = state
        .db
        .create_account(
            "postmaster@sonoran.exchange",
            d,
            &hash,
            "Postmaster",
            "admin",
            0,
        )
        .await
        .unwrap();
    let (admin, h, p) = picacho_server::auth::generate_token();
    state
        .db
        .create_token(root, "pinal-accounts", &h, &p, "admin", None)
        .await
        .unwrap();
    let any: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let web = picacho_server::web::serve(state.clone(), any)
        .await
        .unwrap();
    let imap = spawn_listener(state.clone(), any, Proto::Imap)
        .await
        .unwrap();
    let smtp = spawn_listener(state.clone(), any, Proto::Submission)
        .await
        .unwrap();
    Srv {
        state,
        base: format!("http://{web}"),
        imap,
        smtp,
        admin,
        _dir: dir,
    }
}

async fn imap_cmd(
    r: &mut BufReader<tokio::net::tcp::OwnedReadHalf>,
    w: &mut tokio::net::tcp::OwnedWriteHalf,
    tag: &str,
    cmd: &str,
) -> String {
    w.write_all(format!("{tag} {cmd}\r\n").as_bytes())
        .await
        .unwrap();
    let mut out = String::new();
    loop {
        let mut l = String::new();
        r.read_line(&mut l).await.unwrap();
        assert!(!l.is_empty(), "connection closed after: {out}");
        out.push_str(&l);
        if l.starts_with(&format!("{tag} ")) {
            return out;
        }
    }
}

async fn imap_xoauth(
    s: &Srv,
    user: &str,
    token: &str,
) -> (
    String,
    BufReader<tokio::net::tcp::OwnedReadHalf>,
    tokio::net::tcp::OwnedWriteHalf,
) {
    let (rd, mut w) = tokio::net::TcpStream::connect(s.imap)
        .await
        .unwrap()
        .into_split();
    let mut rd = BufReader::new(rd);
    let mut greet = String::new();
    rd.read_line(&mut greet).await.unwrap();
    let sasl = base64::engine::general_purpose::STANDARD
        .encode(format!("user={user}\x01auth=Bearer {token}\x01\x01"));
    let r = imap_cmd(
        &mut rd,
        &mut w,
        "a",
        &format!("AUTHENTICATE XOAUTH2 {sasl}"),
    )
    .await;
    (r, rd, w)
}

#[tokio::test]
async fn provisioning_and_protocol_access() {
    let idp = Idp::start().await;
    let s = start(&idp).await;
    let http = reqwest::Client::new();

    // Pinal Accounts checks the address, then creates a linked mailbox with no password.
    let chk: Value = http
        .get(format!("{}/api/v1/addresses/sam@sonoran.exchange", s.base))
        .bearer_auth(&s.admin)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(chk["available"], true, "{chk}");
    let chk: Value = http
        .get(format!("{}/api/v1/addresses/sam@elsewhere.test", s.base))
        .bearer_auth(&s.admin)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(chk["reason"], "domain");
    let r = http
        .post(format!("{}/api/v1/accounts", s.base))
        .bearer_auth(&s.admin)
        .json(&json!({"email": "sam@sonoran.exchange", "display_name": "Sam", "oidc_subject": "user-sam"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap());
    let acc: Value = r.json().await.unwrap();
    assert_eq!(acc["sso_linked"], true);
    assert_eq!(acc["has_password"], false);
    let chk: Value = http
        .get(format!("{}/api/v1/addresses/Sam@sonoran.exchange", s.base))
        .bearer_auth(&s.admin)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(chk["reason"], "taken");
    // The same identity can't get a second mailbox.
    let r = http
        .post(format!("{}/api/v1/accounts", s.base))
        .bearer_auth(&s.admin)
        .json(&json!({"email": "sam2@sonoran.exchange", "oidc_subject": "user-sam"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 409);

    // Protected-resource metadata points apps at the provider.
    let m: Value = http
        .get(format!("{}/.well-known/oauth-protected-resource", s.base))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(m["resource"], RESOURCE);
    assert_eq!(m["authorization_servers"][0], idp.issuer.as_str());
    // RFC 8414 and OpenID Connect Discovery on this host serve the
    // provider's own metadata (not a redirect, and never rewritten): this
    // server issues no tokens of its own.
    for path in [
        "/.well-known/oauth-authorization-server",
        "/.well-known/openid-configuration",
    ] {
        let r = http
            .get(format!("{}{path}", s.base))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200, "{path}");
        assert_eq!(r.headers()["content-type"], "application/json");
        assert_eq!(r.headers()["access-control-allow-origin"], "*");
        let m: Value = r.json().await.unwrap();
        assert_eq!(m["issuer"], idp.issuer.as_str(), "{path}");
        assert_eq!(m["authorization_endpoint"], format!("{}/authorize", idp.issuer));
        assert_eq!(m["token_endpoint"], format!("{}/token", idp.issuer));
        assert_eq!(m["jwks_uri"], format!("{}/jwks", idp.issuer));
    }
    let r = http
        .post(format!("{}/oauth/token", s.base))
        .form(&[("grant_type", "client_credentials")])
        .send()
        .await
        .unwrap();
    assert!(!r.text().await.unwrap().contains("access_token"));

    // Read-only mail access: IMAP reads, can't write; SMTP refused.
    let read = idp.token("user-sam", "openid mail.read");
    let (r, mut rd, mut w) = imap_xoauth(&s, "sam@sonoran.exchange", &read).await;
    assert!(r.contains("a OK"), "{r}");
    assert!(imap_cmd(&mut rd, &mut w, "b", "SELECT INBOX")
        .await
        .contains("[READ-ONLY]"));
    assert!(imap_cmd(&mut rd, &mut w, "c", "CREATE Nope")
        .await
        .contains("c NO"));
    let ip = "127.0.0.1".parse().unwrap();
    use picacho_server::auth::{login_service, Service};
    assert!(
        login_service(&s.state, "sam@sonoran.exchange", &read, ip, Service::Smtp)
            .await
            .is_err()
    );
    // A token only works for its own mailbox.
    assert!(login_service(
        &s.state,
        "postmaster@sonoran.exchange",
        &read,
        ip,
        Service::Imap
    )
    .await
    .is_err());

    // A mail app (read + labels + compose + send) gets full IMAP and SMTP, but not Sieve.
    let app = idp.token(
        "user-sam",
        "openid mail.read mail.labels mail.compose mail.send",
    );
    let (r, mut rd, mut w) = imap_xoauth(&s, "sam@sonoran.exchange", &app).await;
    assert!(r.contains("a OK"), "{r}");
    assert!(imap_cmd(&mut rd, &mut w, "b", "CREATE Projects")
        .await
        .contains("b OK"));
    assert!(
        login_service(&s.state, "sam@sonoran.exchange", &app, ip, Service::Smtp)
            .await
            .is_ok()
    );
    assert!(
        login_service(&s.state, "sam@sonoran.exchange", &app, ip, Service::Sieve)
            .await
            .is_err()
    );
    // SMTP AUTH XOAUTH2 with a real JWT (long lines) on the submission port.
    let (srd, mut sw) = tokio::net::TcpStream::connect(s.smtp)
        .await
        .unwrap()
        .into_split();
    let mut srd = BufReader::new(srd);
    let mut line = String::new();
    srd.read_line(&mut line).await.unwrap();
    sw.write_all(b"EHLO t\r\n").await.unwrap();
    loop {
        line.clear();
        srd.read_line(&mut line).await.unwrap();
        if line.as_bytes().get(3) == Some(&b' ') {
            break;
        }
    }
    let sasl = base64::engine::general_purpose::STANDARD.encode(format!(
        "user=sam@sonoran.exchange\x01auth=Bearer {app}\x01\x01"
    ));
    sw.write_all(format!("AUTH XOAUTH2 {sasl}\r\n").as_bytes())
        .await
        .unwrap();
    line.clear();
    srd.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("235"), "SMTP XOAUTH2: {line}");

    // Tokens that must be refused.
    let now = picacho_server::time::Utc::now().timestamp();
    let refused = [
        // Another resource.
        idp.sign(json!({"alg": "ES256", "typ": "at+jwt", "kid": "k1"}), json!({"iss": idp.issuer, "aud": "https://other.example", "sub": "user-sam", "scope": "mail.read", "exp": now + 600})),
        // Another issuer.
        idp.sign(json!({"alg": "ES256", "typ": "at+jwt", "kid": "k1"}), json!({"iss": "https://evil.example", "aud": RESOURCE, "sub": "user-sam", "scope": "mail.read", "exp": now + 600})),
        // Expired.
        idp.sign(json!({"alg": "ES256", "typ": "at+jwt", "kid": "k1"}), json!({"iss": idp.issuer, "aud": RESOURCE, "sub": "user-sam", "scope": "mail.read", "exp": now - 600})),
        // Unknown person.
        idp.token("nobody", "mail.read"),
        // alg=none.
        format!("{}.{}.", b64(br#"{"alg":"none"}"#), b64(json!({"iss": idp.issuer, "aud": RESOURCE, "sub": "user-sam", "scope": "mail.read", "exp": now + 600}).to_string().as_bytes())),
        // Tampered payload.
        {
            let t = idp.token("user-sam", "mail.read");
            let p: Vec<&str> = t.split('.').collect();
            let forged = b64(json!({"iss": idp.issuer, "aud": RESOURCE, "sub": "user-sam", "scope": "mail.read mail.send", "exp": now + 600}).to_string().as_bytes());
            format!("{}.{forged}.{}", p[0], p[2])
        },
    ];
    for (i, t) in refused.iter().enumerate() {
        assert!(
            login_service(&s.state, "sam@sonoran.exchange", t, ip, Service::Imap)
                .await
                .is_err(),
            "token {i} was accepted"
        );
    }

    // JMAP Bearer: read-only token can read, not write; 401s point at the resource metadata.
    let using = json!(["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"]);
    let aid = format!("a{}", acc["id"]);
    let r: Value = http
        .post(format!("{}/jmap/api", s.base))
        .bearer_auth(&read)
        .json(&json!({"using": using, "methodCalls": [["Mailbox/get", {"accountId": aid, "ids": null}, "0"],
            ["Mailbox/set", {"accountId": aid, "create": {"x": {"name": "New"}}}, "1"]]}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r["methodResponses"][0][0], "Mailbox/get", "{r}");
    assert_eq!(r["methodResponses"][1][1]["type"], "forbidden", "{r}");
    let r = http
        .post(format!("{}/jmap/api", s.base))
        .bearer_auth(&refused[0])
        .json(&json!({"using": using, "methodCalls": []}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);
    assert!(r.headers()["www-authenticate"]
        .to_str()
        .unwrap()
        .contains("oauth-protected-resource"));

    // Files: their own scopes, as a bearer token or as a password.
    let files = json!({"using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:filenode"], "methodCalls": [["FileNode/query", {"accountId": aid}, "0"]]});
    let whole = idp.token("user-sam", "mail.read mail.labels mail.compose mail.send mail.settings calendar.write contacts.write");
    let url = format!("{}/jmap/api", s.base);
    for r in [http.post(&url).bearer_auth(&whole), http.post(&url).basic_auth("sam@sonoran.exchange", Some(&whole))] {
        let r: Value = r.json(&files).send().await.unwrap().json().await.unwrap();
        assert_eq!(r["methodResponses"][0][1]["type"], "accountNotSupportedByMethod", "{r}");
    }
    let session: Value = http.get(format!("{}/.well-known/jmap", s.base)).bearer_auth(&whole).send().await.unwrap().json().await.unwrap();
    assert!(session["capabilities"]["urn:ietf:params:jmap:mail"].is_object(), "{session}");
    assert!(session["capabilities"].get("urn:ietf:params:jmap:filenode").is_none(), "{session}");

    let sam = "/dav/files/sam@sonoran.exchange/";
    for (scopes, dav, read, write) in [("mail.read files.read", 207, true, false), ("mail.read mail.labels mail.compose files.read", 207, true, false), ("mail.read mail.labels mail.compose files.write", 207, true, true), ("mail.read files", 403, false, false)] {
        let t = idp.token("user-sam", scopes);
        let calls = json!({"using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:filenode"], "methodCalls": [["FileNode/query", {"accountId": aid}, "0"], ["FileNode/set", {"accountId": aid}, "1"]]});
        let r: Value = http.post(&url).bearer_auth(&t).json(&calls).send().await.unwrap().json().await.unwrap();
        for (i, may) in [(0, read), (1, write)] {
            assert_eq!(r["methodResponses"][i][0] != "error", may, "{scopes}: {r}");
        }
        let r = http.request(reqwest::Method::from_bytes(b"PROPFIND").unwrap(), format!("{}{sam}", s.base)).bearer_auth(&t).header("Depth", "1").send().await.unwrap();
        assert_eq!(r.status().as_u16(), dav, "{scopes}");
        let r = http.put(format!("{}{sam}a.txt", s.base)).bearer_auth(&t).body("hi").send().await.unwrap();
        assert_eq!(r.status().is_success(), write, "{scopes}: {}", r.status());
        // They're for files alone.
        let r = http.request(reqwest::Method::from_bytes(b"PROPFIND").unwrap(), format!("{}/dav/calendars/sam@sonoran.exchange/", s.base)).bearer_auth(&t).header("Depth", "0").send().await.unwrap();
        assert_eq!(r.status(), 403, "{scopes}");
    }
    // Apps ask for all the metadata lists, which the provider may not know.
    let m: Value = http.get(format!("{}/.well-known/oauth-protected-resource", s.base)).send().await.unwrap().json().await.unwrap();
    assert!(!m["scopes_supported"].to_string().contains("files"), "{m}");

    // Calendars and contacts over JMAP: each by its own scope, as over DAV.
    let person = s.state.db.account_by_email("sam@sonoran.exchange").await.unwrap().unwrap();
    let put = |path: &'static str, ctype: &'static str, body: &'static str| {
        let (http, url, t) = (http.clone(), format!("{}/dav/{path}", s.base), idp.token("user-sam", "calendar.write contacts.write"));
        async move { http.put(url).bearer_auth(t).header("Content-Type", ctype).body(body).send().await.unwrap().status().as_u16() }
    };
    assert_eq!(put("calendars/sam@sonoran.exchange/default/own.ics", "text/calendar", "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VEVENT\r\nUID:own\r\nDTSTAMP:20270101T000000Z\r\nDTSTART:20270106T100000Z\r\nSUMMARY:Dentist\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n").await, 201);
    assert_eq!(put("addressbooks/sam@sonoran.exchange/contacts/own.vcf", "text/vcard", "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:own\r\nFN:Bea\r\nEND:VCARD\r\n").await, 201);
    let mine = picacho_server::dav::store::principal(&s.state, &person).await.unwrap().unwrap();
    let mut blobs = vec![];
    for path in ["calendars/default/own.ics", "addressbooks/contacts/own.vcf"] {
        blobs.push(format!("D{}", s.state.db.dav_node(mine.id, path).await.unwrap().unwrap().id));
    }
    let caps = ["core", "mail", "blob", "calendars", "contacts", "tasks", "principals", "principals:availability"].map(|c| format!("urn:ietf:params:jmap:{c}"));
    let mail = "mail.read mail.labels mail.compose";
    // (scopes, calendars: read and written, contacts: read and written)
    for (scopes, cal, con) in [
        (mail.to_string(), (false, false), (false, false)),
        (format!("{mail} calendar.write"), (true, true), (false, false)),
        (format!("{mail} calendar.read contacts.write"), (true, false), (true, true)),
        ("mail.read calendar.write contacts.write".to_string(), (true, false), (true, false)),
    ] {
        let t = idp.token("user-sam", &scopes);
        let pid = format!("P{}", person.id);
        let calls = json!([
            ["Calendar/get", {"accountId": aid}, "0"],
            ["CalendarEvent/query", {"accountId": aid}, "1"],
            ["TaskList/get", {"accountId": aid}, "2"],
            ["ParticipantIdentity/get", {"accountId": aid}, "3"],
            ["Principal/getAvailability", {"accountId": aid, "id": pid, "utcStart": "2027-01-01T00:00:00Z", "utcEnd": "2027-01-31T00:00:00Z"}, "4"],
            ["AddressBook/get", {"accountId": aid}, "5"],
            ["ContactCard/query", {"accountId": aid}, "6"],
            ["Calendar/set", {"accountId": aid, "create": {"c": {"name": "Made"}}}, "7"],
            ["AddressBook/set", {"accountId": aid, "create": {"b": {"name": "Made"}}}, "8"],
            ["ShareNotification/get", {"accountId": aid}, "9"],
            ["Blob/get", {"accountId": aid, "ids": blobs}, "10"],
            ["Principal/get", {"accountId": aid}, "11"],
            ["Mailbox/get", {"accountId": aid}, "12"],
            ["CalendarPreferences/get", {"accountId": aid}, "13"],
            ["CalendarPreferences/set", {"accountId": aid, "update": {"singleton": {}}}, "14"],
        ]);
        let body = json!({"using": caps, "methodCalls": calls});
        for basic in [false, true] {
            let r = http.post(&url);
            let r = if basic { r.basic_auth("sam@sonoran.exchange", Some(&t)) } else { r.bearer_auth(&t) };
            let r: Value = r.json(&body).send().await.unwrap().json().await.unwrap();
            let ok = |i: usize| r["methodResponses"][i][0] != "error";
            for (i, may) in [(0, cal.0), (1, cal.0), (2, cal.0), (3, cal.0), (4, cal.0), (5, con.0), (6, con.0), (7, cal.1), (8, con.1), (9, cal.0 && con.0), (11, true), (12, true), (13, cal.0), (14, cal.1)] {
                assert_eq!(ok(i), may, "{scopes}: {}", r["methodResponses"][i]);
            }
            let found: Vec<bool> = blobs.iter().map(|b| r["methodResponses"][10][1]["list"].as_array().unwrap().iter().any(|x| x["id"] == **b)).collect();
            assert_eq!(found, [cal.0, con.0], "{scopes}: {}", r["methodResponses"][10]);
        }
        for (b, may) in blobs.iter().zip([cal.0, con.0]) {
            let r = http.get(format!("{}/jmap/download/{aid}/{b}/x", s.base)).bearer_auth(&t).send().await.unwrap();
            assert_eq!(r.status().as_u16(), if may { 200 } else { 404 }, "{scopes}: {b}");
        }
        let session: Value = http.get(format!("{}/.well-known/jmap", s.base)).bearer_auth(&t).send().await.unwrap().json().await.unwrap();
        for (cap, may) in [("calendars", cal.0), ("calendars:preferences", cal.0), ("tasks", cal.0), ("principals:availability", cal.0), ("contacts", con.0), ("mail", true), ("principals", true)] {
            let cap = format!("urn:ietf:params:jmap:{cap}");
            for listed in [&session["capabilities"], &session["accounts"][&aid]["accountCapabilities"], &session["primaryAccounts"]] {
                assert_eq!(listed.get(&cap).is_some(), may, "{scopes}: {cap}");
            }
        }
    }

    // Sending and mail settings: each by its own scope, as over SMTP and ManageSieve.
    let uses = ["core", "mail", "submission", "vacationresponse", "sieve", "mdn"].map(|c| format!("urn:ietf:params:jmap:{c}")).into_iter().chain(["https://www.fastmail.com/dev/maskedemail".to_string()]).collect::<Vec<_>>();
    let script = s.state.db.sieve_put(person.id, "mine", "keep;").await.unwrap();
    for (scopes, send, settings) in [(mail.to_string(), false, false), (format!("{mail} mail.send"), true, false), (format!("{mail} mail.settings"), false, true), (format!("{mail} mail.send mail.settings"), true, true)] {
        let t = idp.token("user-sam", &scopes);
        let post = |calls: Value| http.post(&url).bearer_auth(&t).json(&json!({"using": uses, "methodCalls": calls})).send();
        let r: Value = post(json!([["Mailbox/get", {"accountId": aid}, "0"]])).await.unwrap().json().await.unwrap();
        let mb = r["methodResponses"][0][1]["list"][0]["id"].as_str().unwrap().to_string();
        let r: Value = post(json!([
            ["Email/set", {"accountId": aid, "create": {"d": {"mailboxIds": {mb: true}, "from": [{"email": "sam@sonoran.exchange"}], "to": [{"email": "sam@sonoran.exchange"}], "subject": "x", "bodyValues": {"1": {"value": "x"}}, "textBody": [{"partId": "1", "type": "text/plain"}]}}}, "0"],
            ["EmailSubmission/set", {"accountId": aid, "create": {"s": {"emailId": "#d", "identityId": format!("i{}", person.id)}}}, "1"],
            ["MDN/send", {"accountId": aid, "identityId": format!("i{}", person.id), "send": {}}, "2"],
            ["VacationResponse/set", {"accountId": aid, "update": {"singleton": {"isEnabled": true, "textBody": "x"}}}, "3"],
            ["SieveScript/get", {"accountId": aid}, "4"],
            ["MaskedEmail/get", {"accountId": aid}, "5"],
            ["Identity/set", {"accountId": aid, "update": {}}, "6"],
            ["Identity/get", {"accountId": aid}, "7"],
        ])).await.unwrap().json().await.unwrap();
        for (i, may) in [(0, true), (1, send), (2, send), (3, settings), (4, settings), (5, settings), (6, settings), (7, true)] {
            let a = &r["methodResponses"][i];
            assert_eq!(a[0] != "error", may, "{scopes}: {a}");
            assert!(may || a[1]["type"] == "forbidden", "{scopes}: {a}");
        }
        assert_eq!(r["methodResponses"][1][1]["created"]["s"].is_object(), send, "{scopes}: {r}");
        let got = http.get(format!("{}/jmap/download/{aid}/S{script}/x", s.base)).bearer_auth(&t).send().await.unwrap();
        assert_eq!(got.status().as_u16(), if settings { 200 } else { 404 }, "{scopes}");
        let session: Value = http.get(format!("{}/.well-known/jmap", s.base)).bearer_auth(&t).send().await.unwrap().json().await.unwrap();
        for (cap, may) in [(&uses[2], send), (&uses[3], settings), (&uses[4], settings), (&uses[6], settings)] {
            assert_eq!(session["accounts"][&aid]["accountCapabilities"].get(cap).is_some(), may, "{scopes}: {cap}");
        }
    }

    // A calendar someone shares: the same scope, and without it, no account.
    let boss = "postmaster@sonoran.exchange";
    let theirs = |m: &str, path: &str| http.request(reqwest::Method::from_bytes(m.as_bytes()).unwrap(), format!("{}/dav/{path}", s.base)).basic_auth(boss, Some("Correct-Horse-9"));
    let ics = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VEVENT\r\nUID:b\r\nDTSTAMP:20270101T000000Z\r\nDTSTART:20270107T100000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
    assert_eq!(theirs("PUT", &format!("calendars/{boss}/default/b.ics")).header("Content-Type", "text/calendar").body(ics).send().await.unwrap().status().as_u16(), 201);
    let acl = "<?xml version=\"1.0\"?><d:acl xmlns:d=\"DAV:\"><d:ace><d:principal><d:href>/dav/principals/sam@sonoran.exchange/</d:href></d:principal><d:grant><d:privilege><d:read/></d:privilege></d:grant></d:ace></d:acl>";
    assert_eq!(theirs("ACL", &format!("calendars/{boss}/default/")).header("Content-Type", "application/xml").body(acl).send().await.unwrap().status().as_u16(), 200);
    let owner = s.state.db.account_by_email(boss).await.unwrap().unwrap();
    let node = s.state.db.dav_principal_for_account(owner.id).await.unwrap().unwrap().id;
    let blob = format!("D{}", s.state.db.dav_node(node, "calendars/default/b.ics").await.unwrap().unwrap().id);
    let shared = format!("a{}", owner.id);
    for (scopes, may) in [(mail.to_string(), false), (format!("{mail} contacts.write"), false), (format!("{mail} calendar.read"), true)] {
        let t = idp.token("user-sam", &scopes);
        let session: Value = http.get(format!("{}/.well-known/jmap", s.base)).bearer_auth(&t).send().await.unwrap().json().await.unwrap();
        assert_eq!(session["accounts"].get(&shared).is_some(), may, "{scopes}: {}", session["accounts"]);
        let r: Value = http.post(&url).bearer_auth(&t).json(&json!({"using": caps, "methodCalls": [["CalendarEvent/query", {"accountId": shared}, "0"]]})).send().await.unwrap().json().await.unwrap();
        assert_eq!(r["methodResponses"][0][0] != "error", may, "{scopes}: {r}");
        let r = http.get(format!("{}/jmap/download/{shared}/{blob}/x", s.base)).bearer_auth(&t).send().await.unwrap();
        assert_eq!(r.status().as_u16(), if may { 200 } else { 404 }, "{scopes}");
    }

    // DAV: calendar scope reaches calendars only.
    let cal = idp.token("user-sam", "calendar.write contacts.read");
    let ics = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//t//EN\r\nBEGIN:VEVENT\r\nUID:ev1\r\nDTSTAMP:20270101T000000Z\r\nDTSTART:20270105T100000Z\r\nDURATION:PT1H\r\nSUMMARY:Planning\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
    let put = http
        .put(format!(
            "{}/dav/calendars/sam@sonoran.exchange/default/ev1.ics",
            s.base
        ))
        .bearer_auth(&cal)
        .header("Content-Type", "text/calendar")
        .body(ics)
        .send()
        .await
        .unwrap();
    assert_eq!(put.status().as_u16(), 201);
    let vcf = "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:c1\r\nFN:Ana\r\nEND:VCARD\r\n";
    let put = http
        .put(format!(
            "{}/dav/addressbooks/sam@sonoran.exchange/default/c1.vcf",
            s.base
        ))
        .bearer_auth(&cal)
        .header("Content-Type", "text/vcard")
        .body(vcf)
        .send()
        .await
        .unwrap();
    assert_eq!(
        put.status().as_u16(),
        403,
        "contacts.read must not write contacts"
    );
    let files = http
        .request(
            reqwest::Method::from_bytes(b"PROPFIND").unwrap(),
            format!("{}/dav/files/sam@sonoran.exchange/", s.base),
        )
        .bearer_auth(&cal)
        .header("Depth", "1")
        .send()
        .await
        .unwrap();
    assert_eq!(files.status().as_u16(), 403, "no files access");
    let mail_only = http
        .get(format!(
            "{}/dav/calendars/sam@sonoran.exchange/default/ev1.ics",
            s.base
        ))
        .bearer_auth(&read)
        .send()
        .await
        .unwrap();
    assert_eq!(mail_only.status().as_u16(), 403);

    // Account API: mail.settings can set a vacation reply, but never mint app passwords.
    let settings = idp.token("user-sam", "mail.settings");
    let v = http
        .put(format!("{}/api/v1/me/vacation", s.base))
        .bearer_auth(&settings)
        .json(&json!({"enabled": true, "subject": "Out", "text_body": "Back Monday"}))
        .send()
        .await
        .unwrap();
    assert!(v.status().is_success(), "{}", v.text().await.unwrap());
    let r = http
        .post(format!("{}/api/v1/me/app-passwords", s.base))
        .bearer_auth(&settings)
        .json(&json!({"name": "x"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);
    let r = http
        .get(format!("{}/api/v1/me", s.base))
        .bearer_auth(&read)
        .send()
        .await
        .unwrap();
    assert_eq!(
        r.status(),
        403,
        "mail.read alone doesn't reach account settings"
    );

    // Disabling the mailbox stops its tokens at once.
    let r = http
        .patch(format!("{}/api/v1/accounts/sam@sonoran.exchange", s.base))
        .bearer_auth(&s.admin)
        .json(&json!({"active": false}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert!(
        login_service(&s.state, "sam@sonoran.exchange", &app, ip, Service::Imap)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn rest_api() {
    let idp = Idp::start().await;
    let s = start(&idp).await;
    let http = reqwest::Client::new();
    let r = http
        .post(format!("{}/api/v1/accounts", s.base))
        .bearer_auth(&s.admin)
        .json(&json!({"email": "sam@sonoran.exchange", "display_name": "Sam", "oidc_subject": "user-sam"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let sam = s
        .state
        .db
        .account_by_email("sam@sonoran.exchange")
        .await
        .unwrap()
        .unwrap();
    // Two messages arrive.
    for (i, subj) in ["Trail map", "Invoice"].iter().enumerate() {
        if i > 0 {
            // Received times have one-second resolution; keep the order certain.
            tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        }
        let raw = format!("From: Ana <ana@elsewhere.test>\r\nTo: sam@sonoran.exchange\r\nSubject: {subj}\r\nMessage-ID: <m{i}@x>\r\nDate: Mon, 2 Nov 2026 10:0{i}:00 +0000\r\n\r\nSecret body {i}\r\n");
        picacho_server::smtp::deliver_local(&s.state, sam.id, raw.as_bytes(), false)
            .await
            .unwrap();
    }
    let api = |path: &str| format!("{}/v1/mail{path}", s.base);

    // No token, then a token without the scope.
    let r = http.get(api("/messages")).send().await.unwrap();
    assert_eq!(r.status(), 401);
    let cal = idp.token("user-sam", "calendar.read");
    let r = http
        .get(api("/messages"))
        .bearer_auth(&cal)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);
    assert_eq!(
        r.json::<Value>().await.unwrap()["error"],
        "insufficient_scope"
    );

    // Metadata only: no snippets, and free text doesn't search bodies.
    let meta = idp.token("user-sam", "mail.metadata");
    let page: Value = http
        .get(api("/messages?label=inbox&limit=1"))
        .bearer_auth(&meta)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(page["messages"].as_array().unwrap().len(), 1, "{page}");
    assert_eq!(page["messages"][0]["subject"], "Invoice");
    assert!(page["messages"][0].get("snippet").is_none());
    let cursor = page["next_cursor"].as_str().unwrap().to_string();
    let page2: Value = http
        .get(api(&format!(
            "/messages?label=inbox&limit=1&cursor={cursor}"
        )))
        .bearer_auth(&meta)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(page2["messages"][0]["subject"], "Trail map");
    assert!(page2["next_cursor"].is_null());
    let none: Value = http
        .get(api("/messages?q=Secret"))
        .bearer_auth(&meta)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        none["messages"].as_array().unwrap().len(),
        0,
        "metadata search must not match bodies"
    );
    let id = page2["messages"][0]["id"].as_str().unwrap().to_string();
    assert_eq!(
        http.get(api(&format!("/messages/{id}")))
            .bearer_auth(&meta)
            .send()
            .await
            .unwrap()
            .status(),
        403
    );

    // mail.read: bodies, search.
    let read = idp.token("user-sam", "mail.read");
    let m: Value = http
        .get(api(&format!("/messages/{id}")))
        .bearer_auth(&read)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(m["text"].as_str().unwrap().contains("Secret body 0"), "{m}");
    assert_eq!(m["from"]["email"], "ana@elsewhere.test");
    assert_eq!(m["labels"], json!(["inbox"]));
    let hits: Value = http
        .get(api("/messages?q=from:ana%20Secret"))
        .bearer_auth(&read)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(hits["messages"].as_array().unwrap().len(), 2);

    // Labels: read, star and archive.
    let labels = idp.token("user-sam", "mail.labels");
    let l: Value = http
        .get(api("/labels"))
        .bearer_auth(&labels)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let inbox = l["labels"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["id"] == "inbox")
        .unwrap()
        .clone();
    assert_eq!(inbox["unread"], 2, "{l}");
    let r: Value = http
        .patch(api(&format!("/messages/{id}")))
        .bearer_auth(&labels)
        .json(&json!({"read": true, "add_labels": ["starred"], "remove_labels": ["inbox"]}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r["read"], true, "{r}");
    assert_eq!(r["labels"], json!(["archive", "starred"]), "{r}");
    let r = http
        .patch(api(&format!("/messages/{id}")))
        .bearer_auth(&read)
        .json(&json!({"read": false}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403, "mail.read can't change labels");

    // Drafts need mail.compose; sending needs mail.send.
    let msg = json!({"to": [{"email": "postmaster@sonoran.exchange", "name": "PM"}], "subject": "Hello", "text": "Hi there"});
    assert_eq!(
        http.post(api("/drafts"))
            .bearer_auth(&read)
            .json(&msg)
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    let compose = idp.token("user-sam", "mail.compose");
    let r = http
        .post(api("/drafts"))
        .bearer_auth(&compose)
        .json(&msg)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 201);
    let d: Value = r.json().await.unwrap();
    assert_eq!(d["labels"], json!(["drafts"]));
    assert_eq!(d["text"].as_str().unwrap().trim(), "Hi there");
    assert_eq!(
        http.post(api("/messages"))
            .bearer_auth(&compose)
            .json(&msg)
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    let send = idp.token("user-sam", "mail.send");
    let r = http.post(api("/messages")).bearer_auth(&send).json(&json!({"to": [{"email": "ana@elsewhere.test"}], "subject": "Re: Trail map", "text": "Thanks!", "in_reply_to": id})).send().await.unwrap();
    assert_eq!(r.status(), 202, "{}", r.text().await.unwrap());
    let q = s.state.db.list_queue().await.unwrap();
    let item = q
        .iter()
        .find(|i| i.sender == "sam@sonoran.exchange")
        .expect("queued");
    assert_eq!(item.recipients, vec!["ana@elsewhere.test".to_string()]);
    let raw = String::from_utf8_lossy(&s.state.blobs.get(&item.blob).await.unwrap()).to_string();
    assert!(raw.contains("In-Reply-To: <m0@x>"), "{raw}");
    let sent: Value = http
        .get(api("/messages?label=sent"))
        .bearer_auth(&meta)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(sent["messages"][0]["subject"], "Re: Trail map");

    // CORS preflight for browser apps.
    let r = http
        .request(reqwest::Method::OPTIONS, api("/messages"))
        .header("Origin", "https://app.example")
        .send()
        .await
        .unwrap();
    assert_eq!(r.headers()["access-control-allow-origin"], "*");
}

/// Groups and contact details from access tokens feed the contact directory:
/// most apps' tokens only add; trusted clients' tokens replace, like sign-in.
#[tokio::test]
async fn token_claims_sync_the_directory() {
    let idp = Idp::start().await;
    let s = start(&idp).await;
    let http = reqwest::Client::new();
    let r = http
        .post(format!("{}/api/v1/accounts", s.base))
        .bearer_auth(&s.admin)
        .json(&json!({"email": "sam@sonoran.exchange", "display_name": "Sam", "oidc_subject": "user-sam"}))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());
    let sam = s.state.db.account_by_email("sam@sonoran.exchange").await.unwrap().unwrap();
    s.state.db.set_account_groups(sam.id, "oidc", &["family".into(), "hiking".into()]).await.unwrap();
    let token = |client: &str, extra: Value| {
        let now = picacho_server::time::Utc::now().timestamp();
        let mut c = json!({"iss": idp.issuer, "aud": RESOURCE, "sub": "user-sam", "scope": "contacts.read",
            "client_id": client, "iat": now, "exp": now + 600, "jti": uuid::Uuid::new_v4().to_string()});
        for (k, v) in extra.as_object().unwrap() {
            c[k] = v.clone();
        }
        idp.sign(json!({"alg": "ES256", "typ": "at+jwt", "kid": "k1"}), c)
    };
    let use_token = |t: String| {
        let base = s.base.clone();
        async move {
            let r = reqwest::Client::new()
                .request("PROPFIND".parse().unwrap(), format!("{base}/dav/"))
                .bearer_auth(t)
                .header("depth", "0")
                .send()
                .await
                .unwrap();
            assert_eq!(r.status().as_u16(), 207);
        }
    };
    let groups = || async { let mut g = s.state.db.account_groups(sam.id).await.unwrap(); g.sort(); g };

    // An ordinary app's token with a filtered groups claim only adds.
    use_token(token("app", json!({"groups": ["work"], "phone_number": "+1 520 555 0177"}))).await;
    assert_eq!(groups().await, vec!["family", "hiking", "work"]);
    assert_eq!(s.state.db.account_profile(sam.id).await.unwrap()["phone"], vec!["+1 520 555 0177".to_string()]);
    use_token(token("app", json!({"groups": [], "phone_number": ""}))).await;
    assert_eq!(groups().await, vec!["family", "hiking", "work"]);
    // A group is as old as the token that named it, not as its use here, and
    // an older token doesn't make it older (src/dav/outside_groups.rs).
    let told = || async { sqlx::query_scalar::<_, i64>("SELECT told_at FROM account_groups WHERE name = 'work'").fetch_one(&s.state.db.pool).await.unwrap() };
    let now = picacho_server::time::Utc::now().timestamp();
    sqlx::query("UPDATE account_groups SET told_at = 0").execute(&s.state.db.pool).await.unwrap();
    for (iat, then) in [(json!(now - 3000), now - 3000), (json!(now - 4000), now - 3000), (json!(null), now - 3000), (json!(now - 2000), now - 2000)] {
        use_token(token("app", json!({"groups": ["work"], "iat": iat}))).await;
        assert_eq!(told().await, then, "{iat}");
    }
    use_token(token("app", json!({"groups": ["work"], "iat": now + 5000}))).await;
    assert!((told().await - now).abs() < 60, "never ahead of now");
    assert!(s.state.db.account_profile(sam.id).await.unwrap().contains_key("phone"));

    // A trusted client's token is authoritative.
    let mut set = (*s.state.settings()).clone();
    set.auth.oidc.token_groups_clients = vec!["pinal-mail".into()];
    s.state.save_settings(set).await.unwrap();
    use_token(token("pinal-mail", json!({"groups": ["work"], "iat": now - 3000}))).await;
    assert_eq!((groups().await, told().await), (vec!["work".to_string()], now - 3000));
    use_token(token("pinal-mail", json!({"groups": ["family"]}))).await;
    assert_eq!(groups().await, vec!["family"]);
    use_token(token("pinal-mail", json!({"groups": [], "phone_number": null}))).await;
    assert!(groups().await.is_empty());
    assert!(!s.state.db.account_profile(sam.id).await.unwrap().contains_key("phone"));
    // Absent claims still change nothing.
    s.state.db.set_account_groups(sam.id, "oidc", &["family".into()]).await.unwrap();
    use_token(token("pinal-mail", json!({}))).await;
    assert_eq!(groups().await, vec!["family"]);
}

/// Thunderbird autoconfig lists OAuth2 on every mail server (TLS and
/// STARTTLS) when the provider's tokens are accepted, and drops
/// password-cleartext once mail apps can't sign in with a password, so the
/// Picacho app sets single sign-on up from it.
#[tokio::test]
async fn autoconfig_for_oidc_only_deployments() {
    let idp = Idp::start().await;
    let s = start(&idp).await;
    let fetch = || {
        let url = format!("{}/.well-known/autoconfig/mail/config-v1.1.xml?emailaddress=sam@sonoran.exchange", s.base);
        async move {
            let r = reqwest::get(url).await.unwrap();
            assert!(r.status().is_success());
            r.text().await.unwrap()
        }
    };
    let methods = |xml: &str| -> Vec<Vec<String>> {
        let doc = picacho_server::xml::parse(xml.as_bytes()).unwrap();
        doc.find("emailProvider")
            .unwrap()
            .elements()
            .filter(|e| e.name == "incomingServer" || e.name == "outgoingServer")
            .map(|e| e.children_named("", "authentication").map(|a| a.text().trim().to_string()).collect())
            .collect()
    };

    let xml = fetch().await;
    let m = methods(&xml);
    assert_eq!(m.len(), 4, "{xml}");
    assert!(m.iter().all(|a| a == &["password-cleartext", "OAuth2"]), "{xml}");
    let doc = picacho_server::xml::parse(xml.as_bytes()).unwrap();
    assert_eq!(doc.find_text("oAuth2/authURL"), format!("{}/authorize", idp.issuer));
    assert_eq!(doc.find_text("oAuth2/tokenURL"), format!("{}/token", idp.issuer));

    let mut set = (*s.state.settings()).clone();
    set.auth.mail_password_login = false;
    s.state.save_settings(set).await.unwrap();
    let xml = fetch().await;
    let m = methods(&xml);
    assert_eq!(m.len(), 4, "{xml}");
    assert!(m.iter().all(|a| a == &["OAuth2"]), "{xml}");
    assert!(!xml.contains("password-cleartext"), "{xml}");
    let doc = picacho_server::xml::parse(xml.as_bytes()).unwrap();
    for dav in ["addressBook", "calendar"] {
        let m: Vec<String> = doc.find(dav).unwrap().children_named("", "authentication").map(|a| a.text().trim().to_string()).collect();
        assert_eq!(m, ["OAuth2"], "{xml}");
    }

    // Without the provider's tokens there is no OAuth2 to offer, and app
    // passwords still go in the password field.
    let mut set = (*s.state.settings()).clone();
    set.auth.oidc.access_tokens = false;
    s.state.save_settings(set).await.unwrap();
    let xml = fetch().await;
    assert!(methods(&xml).iter().all(|a| a == &["password-cleartext"]), "{xml}");
    assert!(!xml.contains("<oAuth2>"), "{xml}");
}

/// RFC 8414 / OpenID Connect Discovery on this host: only while the
/// provider's access tokens are accepted, and an unreachable or untrusted
/// provider is a 503 to retry later, never a document of our own making.
#[tokio::test]
async fn authorization_server_metadata_follows_the_settings() {
    let idp = Idp::start().await;
    let s = start(&idp).await;
    let fetch = |path: &'static str| {
        let url = format!("{}{path}", s.base);
        async move { reqwest::get(url).await.unwrap() }
    };
    let r = fetch("/.well-known/oauth-authorization-server").await;
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["cache-control"], "public, max-age=3600");

    // A provider that can't be reached: 503, retry in a minute.
    let dead = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_issuer = format!("http://{}", dead.local_addr().unwrap());
    drop(dead);
    let mut set = (*s.state.settings()).clone();
    set.auth.oidc.issuer = dead_issuer;
    s.state.save_settings(set).await.unwrap();
    for path in ["/.well-known/oauth-authorization-server", "/.well-known/openid-configuration"] {
        let r = fetch(path).await;
        assert_eq!(r.status(), 503, "{path}");
        assert_eq!(r.headers()["retry-after"], "60");
        assert!(!r.text().await.unwrap().contains("token_endpoint"));
    }

    // A provider whose document names another issuer isn't passed on.
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let liar = format!("http://{}", l.local_addr().unwrap());
    let other = idp.issuer.clone();
    let app = Router::new().route(
        "/.well-known/openid-configuration",
        get(move || async move {
            Json(json!({"issuer": other, "authorization_endpoint": format!("{other}/authorize"), "token_endpoint": format!("{other}/token")}))
        }),
    );
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    let mut set = (*s.state.settings()).clone();
    set.auth.oidc.issuer = liar;
    s.state.save_settings(set).await.unwrap();
    assert_eq!(fetch("/.well-known/oauth-authorization-server").await.status(), 503);

    // Without the provider's tokens these paths aren't served.
    let mut set = (*s.state.settings()).clone();
    set.auth.oidc.issuer = idp.issuer.clone();
    set.auth.oidc.access_tokens = false;
    s.state.save_settings(set).await.unwrap();
    for path in ["/.well-known/oauth-authorization-server", "/.well-known/openid-configuration"] {
        assert_eq!(fetch(path).await.status(), 404, "{path}");
    }
}

/// Apple profiles can't sign in with OAuth, so a signed-in user's profile
/// carries a new app password, which works in mail apps with account
/// passwords off and shows up (revocable) among the app passwords.
#[tokio::test]
async fn apple_profile_carries_an_app_password() {
    let idp = Idp::start().await;
    let s = start(&idp).await;
    let mut set = (*s.state.settings()).clone();
    set.auth.mail_password_login = false;
    s.state.save_settings(set).await.unwrap();
    let http = reqwest::Client::new();

    // The unauthenticated profile has no password and says to use an app password.
    let open = http.get(format!("{}/.well-known/picacho/mobileconfig?email=postmaster@sonoran.exchange", s.base)).send().await.unwrap().text().await.unwrap();
    assert!(!open.contains("<key>IncomingPassword</key>"), "{open}");
    assert!(open.contains("enter an app password"), "{open}");

    // A GET doesn't make one (it holds a secret).
    let r = http.get(format!("{}/api/v1/me/apple-profile", s.base)).bearer_auth(&s.admin).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 405);

    let r = http.post(format!("{}/api/v1/me/apple-profile", s.base)).bearer_auth(&s.admin).header("x-picacho", "1").send().await.unwrap();
    assert!(r.status().is_success(), "{}", r.status());
    assert_eq!(r.headers().get("cache-control").unwrap(), "no-store");
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["filename"], "postmaster_at_sonoran.exchange.mobileconfig");
    let profile = v["profile"].as_str().unwrap();
    let doc = picacho_server::xml::parse(profile.as_bytes()).unwrap();
    // The value after each password key, all the same app password.
    let mut passwords = Vec::new();
    fn walk(e: &picacho_server::xml::Element, out: &mut Vec<String>) {
        let kids: Vec<_> = e.elements().collect();
        for (i, k) in kids.iter().enumerate() {
            if k.name == "key" && k.text().ends_with("Password") && !k.text().contains("SameAs") {
                out.push(kids[i + 1].text());
            }
            walk(k, out);
        }
    }
    walk(&doc, &mut passwords);
    assert_eq!(passwords.len(), 4, "{profile}");
    assert!(passwords.iter().all(|p| p == &passwords[0] && p.starts_with("pmk_")), "{passwords:?}");

    // It signs in to IMAP although account passwords are off.
    let (rd, mut w) = tokio::net::TcpStream::connect(s.imap).await.unwrap().into_split();
    let mut rd = BufReader::new(rd);
    let mut greet = String::new();
    rd.read_line(&mut greet).await.unwrap();
    let r = imap_cmd(&mut rd, &mut w, "a", &format!("LOGIN postmaster@sonoran.exchange {}", passwords[0])).await;
    assert!(r.contains("a OK"), "{r}");
    let r = imap_cmd(&mut rd, &mut w, "b", "LOGIN postmaster@sonoran.exchange Correct-Horse-9").await;
    assert!(!r.contains("b OK"), "{r}");

    // It is listed with the other app passwords, so it can be revoked.
    let list: Value = http.get(format!("{}/api/v1/me/app-passwords", s.base)).bearer_auth(&s.admin).send().await.unwrap().json().await.unwrap();
    assert!(list.as_array().unwrap().iter().any(|t| t["id"] == v["id"] && t["name"].as_str().unwrap().starts_with("Apple profile")), "{list}");

    // The provider's tokens (apps) can't mint one.
    let app = idp.token("user-nobody", "mail.read");
    let r = http.post(format!("{}/api/v1/me/apple-profile", s.base)).bearer_auth(app).header("x-picacho", "1").send().await.unwrap();
    assert!(r.status().is_client_error(), "{}", r.status());
}

/// A DPoP key and its proofs, as the Picacho app makes them (sync/oauth/dpop.rs).
struct DpopKey {
    key: EcdsaKeyPair,
    jwk: Value,
    jkt: String,
}

impl DpopKey {
    fn new() -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng).unwrap();
        let pt = key.public_key().as_ref().to_vec();
        let (x, y) = (b64(&pt[1..33]), b64(&pt[33..]));
        let canonical = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#);
        let jkt = b64(ring::digest::digest(&ring::digest::SHA256, canonical.as_bytes()).as_ref());
        DpopKey { key, jwk: json!({"crv": "P-256", "kty": "EC", "x": x, "y": y}), jkt }
    }
    fn proof(&self, claims: Value) -> String {
        let head = json!({"typ": "dpop+jwt", "alg": "ES256", "jwk": self.jwk});
        let msg = format!("{}.{}", b64(head.to_string().as_bytes()), b64(claims.to_string().as_bytes()));
        format!("{msg}.{}", b64(self.key.sign(&SystemRandom::new(), msg.as_bytes()).unwrap().as_ref()))
    }
    fn claims(&self, method: &str, url: &str, token: &str) -> Value {
        json!({"jti": uuid::Uuid::new_v4().to_string(), "htm": method, "htu": url, "iat": picacho_server::time::Utc::now().timestamp(),
            "ath": b64(ring::digest::digest(&ring::digest::SHA256, token.as_bytes()).as_ref())})
    }
}

#[tokio::test]
async fn dpop_bound_tokens_need_their_keys_proof() {
    let idp = Idp::start().await;
    let s = start(&idp).await;
    let http = reqwest::Client::new();
    let r = http.post(format!("{}/api/v1/accounts", s.base)).bearer_auth(&s.admin).json(&json!({"email": "sam@sonoran.exchange", "display_name": "Sam", "oidc_subject": "user-sam"})).send().await.unwrap();
    assert_eq!(r.status(), 200);
    let (key, other) = (DpopKey::new(), DpopKey::new());
    let now = picacho_server::time::Utc::now().timestamp();
    let bound = idp.sign(
        json!({"alg": "ES256", "typ": "at+jwt", "kid": "k1"}),
        json!({"iss": idp.issuer, "aud": RESOURCE, "sub": "user-sam", "scope": "mail.read calendar.write mail.settings", "iat": now, "exp": now + 600, "cnf": {"jkt": key.jkt}}),
    );
    let url = format!("{}/.well-known/jmap", s.base);
    let get = |scheme: &str, token: &str, proof: Option<String>| {
        let r = http.get(&url).header("Authorization", format!("{scheme} {token}"));
        match proof {
            Some(p) => r.header("DPoP", p),
            None => r,
        }
        .send()
    };
    let claims = || key.claims("GET", &url, &bound);
    let good = key.proof(claims());
    let r = get("DPoP", &bound, Some(good.clone())).await.unwrap();
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap());
    // Every other use is refused, and says what to do.
    let with = |k: &str, v: Value| {
        let mut c = claims();
        c[k] = v;
        key.proof(c)
    };
    let plain = idp.token("user-sam", "mail.read");
    for (what, scheme, token, proof) in [
        ("replayed", "DPoP", &bound, Some(good)),
        ("no proof", "DPoP", &bound, None),
        ("as Bearer", "Bearer", &bound, None),
        ("as Bearer with a proof", "Bearer", &bound, Some(key.proof(claims()))),
        ("another key", "DPoP", &bound, Some(other.proof(claims()))),
        ("another method", "DPoP", &bound, Some(with("htm", json!("POST")))),
        ("another address", "DPoP", &bound, Some(with("htu", json!("https://evil.test/.well-known/jmap")))),
        ("old", "DPoP", &bound, Some(with("iat", json!(now - 3600)))),
        ("another token's", "DPoP", &bound, Some(with("ath", json!("x")))),
        ("no jti", "DPoP", &bound, Some(with("jti", json!("")))),
        ("an unbound token", "DPoP", &plain, Some(key.proof(key.claims("GET", &url, &plain)))),
        ("an API token", "DPoP", &s.admin, Some(key.proof(key.claims("GET", &url, &s.admin)))),
    ] {
        let r = get(scheme, token, proof).await.unwrap();
        assert_eq!(r.status(), 401, "{what}");
        let offered: Vec<&str> = r.headers().get_all("www-authenticate").iter().map(|v| v.to_str().unwrap()).collect();
        assert!(offered.iter().any(|v| v.starts_with("DPoP ") && v.contains("ES256")), "{what}: {offered:?}");
    }
    // An unbound token stays a Bearer token.
    assert_eq!(get("Bearer", &plain, None).await.unwrap().status(), 200);

    // CalDAV, with an escaped address and a method of its own.
    let dav = format!("{}/dav/calendars/sam@sonoran.exchange/default/", s.base);
    let proof = key.proof(key.claims("PROPFIND", &dav, &bound));
    let r = http.request(reqwest::Method::from_bytes(b"PROPFIND").unwrap(), &dav).header("Authorization", format!("DPoP {bound}")).header("DPoP", proof).header("Depth", "0").send().await.unwrap();
    assert_eq!(r.status().as_u16(), 207);
    // A changing request, whose audit entry reads the token once more.
    let vac = format!("{}/api/v1/me/vacation", s.base);
    let proof = key.proof(key.claims("GET", &vac, &bound));
    let r = http.get(&vac).header("Authorization", format!("DPoP {bound}")).header("DPoP", proof).send().await.unwrap();
    assert_eq!(r.status(), 200);
    // SASL has nowhere for a proof.
    use picacho_server::auth::{login_service, Service};
    assert!(login_service(&s.state, "sam@sonoran.exchange", &bound, "127.0.0.1".parse().unwrap(), Service::Imap).await.is_err());
    let m: Value = http.get(format!("{}/.well-known/oauth-protected-resource", s.base)).send().await.unwrap().json().await.unwrap();
    assert!(m["dpop_signing_alg_values_supported"].as_array().unwrap().contains(&json!("ES256")), "{m}");
}

/// The `WWW-Authenticate` field lines of an answer.
fn challenges(r: &reqwest::Response) -> Vec<String> {
    r.headers().get_all("www-authenticate").iter().map(|v| v.to_str().unwrap().to_string()).collect()
}

#[tokio::test]
async fn sign_in_hints() {
    let idp = Idp::start().await;
    let s = start(&idp).await;
    let http = reqwest::Client::new();
    let ask = |m: &str, path: &str| {
        let r = http.request(reqwest::Method::from_bytes(m.as_bytes()).unwrap(), format!("{}{path}", s.base));
        if path == "/jmap/ws" {
            r.header("connection", "upgrade").header("upgrade", "websocket").header("sec-websocket-version", "13").header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
        } else {
            r.header("ocs-apirequest", "true")
        }
    };
    let basic = "Basic realm=\"Picacho Server\", charset=\"UTF-8\"";
    let metadata = format!("resource_metadata=\"{}/.well-known/oauth-protected-resource\"", s.base);
    let taken = [
        ("PROPFIND", "/dav/"),
        ("PROPFIND", "/dav/principals/sam@sonoran.exchange/"),
        ("REPORT", "/dav/calendars/sam@sonoran.exchange/default/"),
        ("GET", "/dav/addressbooks/sam@sonoran.exchange/contacts/a.vcf"),
        ("PROPFIND", "/remote.php/dav/"),
        ("GET", "/.well-known/jmap"),
        ("GET", "/jmap/session"),
        ("POST", "/jmap/api"),
        ("POST", "/jmap/upload/a1"),
        ("GET", "/jmap/download/a1/b/x"),
        ("GET", "/jmap/eventsource"),
        ("GET", "/jmap/ws"),
    ];
    // Files have scopes of their own, which are named.
    let files = [
        ("PROPFIND", "/dav/files/"),
        ("GET", "/dav/files/sam@sonoran.exchange/a.txt"),
        ("PROPFIND", "/remote.php/dav/files/sam@sonoran.exchange/"),
        ("GET", "/ocs/v2.php/apps/files_sharing/api/v1/shares"),
        ("GET", "/ocs/v2.php/cloud/capabilities"),
    ];
    for (m, path) in taken {
        let jmap = path.contains("jmap");
        // Without credentials, and with wrong ones that aren't a token: no error.
        for r in [ask(m, path), ask(m, path).basic_auth("sam@sonoran.exchange", Some("wrong"))] {
            let r = r.send().await.unwrap();
            assert_eq!(r.status(), 401, "{path}");
            let c = challenges(&r);
            assert_eq!(c.len(), 3, "{path}: {c:?}");
            assert_eq!(c[0], basic, "{path}");
            assert_eq!(c[1], format!("Bearer {metadata}"), "{path}");
            assert!(c[2].starts_with("DPoP algs="), "{path}: {c:?}");
        }
        s.state.limiter.success("127.0.0.1".parse().unwrap());
        let r = ask(m, path).bearer_auth(idp.token("nobody", "mail.read calendar.read")).send().await.unwrap();
        assert_eq!(r.status(), 401, "{path}");
        let c = challenges(&r);
        let bearer = format!("Bearer {metadata}, error=\"invalid_token\"");
        let want: &[&str] = if jmap { &[&bearer] } else { &[basic, &bearer] };
        assert_eq!(&c[..c.len() - 1], want, "{path}");
        assert!(c[c.len() - 1].starts_with("DPoP algs="), "{path}: {c:?}");
    }
    for (m, path) in files {
        for (r, error) in [(ask(m, path), ""), (ask(m, path).bearer_auth(idp.token("nobody", "calendar.read")), ", error=\"invalid_token\"")] {
            let r = r.send().await.unwrap();
            assert_eq!(r.status(), 401, "{path}");
            let c = challenges(&r);
            assert_eq!(c[..2], [basic.to_string(), format!("Bearer {metadata}{error}, scope=\"files.read files.write files.share\"")], "{path}");
            assert!(c.len() == 3 && c[2].starts_with("DPoP algs="), "{path}: {c:?}");
        }
    }
    // Where a browser wasn't asked for a password, it still isn't.
    for path in ["/api/me", "/ocs/v2.php/cloud/capabilities"] {
        let r = http.get(format!("{}{path}", s.base)).send().await.unwrap();
        assert_eq!(r.status(), 401, "{path}");
        assert!(challenges(&r).is_empty(), "{path}");
    }

    // The metadata is only at the address its resource identifier gives (RFC 9728 §3.1).
    let get = |path: &str| http.get(format!("{}/.well-known/oauth-protected-resource{path}", s.base)).send();
    for path in ["/dav", "/dav/", "/jmap", "/jmap/api"] {
        assert_eq!(get(path).await.unwrap().status(), 404, "{path}");
    }
    let mut set = (*s.state.settings()).clone();
    set.auth.oidc.resource = format!("{RESOURCE}/dav/");
    s.state.save_settings(set.clone()).await.unwrap();
    for path in ["", "/dav", "/dav/"] {
        let r = get(path).await.unwrap();
        assert_eq!(r.headers()["access-control-allow-origin"], "*");
        assert_eq!(r.json::<Value>().await.unwrap()["resource"], format!("{RESOURCE}/dav/"), "{path}");
    }
    assert_eq!(get("/jmap").await.unwrap().status(), 404);
    let r = ask("PROPFIND", "/dav/").send().await.unwrap();
    assert_eq!(challenges(&r)[1], format!("Bearer resource_metadata=\"{}/.well-known/oauth-protected-resource/dav\"", s.base));

    // Passwords off: refused as before, with nothing to ask again for.
    set.auth.mail_password_login = false;
    s.state.save_settings(set.clone()).await.unwrap();
    let r = ask("GET", "/.well-known/jmap").basic_auth("postmaster@sonoran.exchange", Some("Correct-Horse-9")).send().await.unwrap();
    assert_eq!(r.status(), 403);
    assert!(challenges(&r).is_empty());

    // The provider's tokens aren't accepted: Basic alone.
    set.auth.oidc.access_tokens = false;
    s.state.save_settings(set).await.unwrap();
    for (m, path) in taken.into_iter().chain(files) {
        assert_eq!(challenges(&ask(m, path).send().await.unwrap()), [basic], "{path}");
    }
    assert_eq!(get("").await.unwrap().status(), 404);
    assert_eq!(get("/dav").await.unwrap().status(), 404);
}

/// The 401 to a request without credentials, and the metadata it points to.
async fn metadata_for(http: &reqwest::Client, method: &str, url: &str) -> (String, Value) {
    let r = http.request(reqwest::Method::from_bytes(method.as_bytes()).unwrap(), url).send().await.unwrap();
    assert_eq!(r.status(), 401, "{url}");
    let bearer = challenges(&r).into_iter().find(|c| c.starts_with("Bearer ")).unwrap();
    let at = bearer.split("resource_metadata=\"").nth(1).unwrap().split('"').next().unwrap().to_string();
    let m = http.get(&at).send().await.unwrap().json().await.unwrap();
    (at, m)
}

/// RFC 9728 §3.3 read strictly: the metadata names the address asked, and a
/// token for that address works there and nowhere else.
#[tokio::test]
async fn endpoints_as_resources_of_their_own() {
    use picacho_server::auth::{login_service, Service};
    let idp = Idp::start().await;
    let s = start(&idp).await;
    let http = reqwest::Client::new();
    let r = http.post(format!("{}/api/v1/accounts", s.base)).bearer_auth(&s.admin).json(&json!({"email": "sam@sonoran.exchange", "display_name": "Sam", "oidc_subject": "user-sam"})).send().await.unwrap();
    assert_eq!(r.status(), 200);
    let now = picacho_server::time::Utc::now().timestamp();
    let everything = "mail.read mail.labels mail.compose mail.send mail.settings calendar.write contacts.write files.write";
    let token = |aud: Value| idp.sign(json!({"alg": "ES256", "typ": "at+jwt", "kid": "k1"}), json!({"iss": idp.issuer, "aud": aud, "sub": "user-sam", "scope": everything, "iat": now, "exp": now + 600}));
    let ask = |method: &str, path: &str, token: &str| http.request(reqwest::Method::from_bytes(method.as_bytes()).unwrap(), format!("{}{path}", s.base)).header("depth", "0").bearer_auth(token).send();
    let endpoints = [("PROPFIND", "/dav/"), ("PROPFIND", "/dav"), ("PROPFIND", "/dav/files/"), ("GET", "/.well-known/jmap"), ("GET", "/jmap/session")];

    let mut set = (*s.state.settings()).clone();
    set.auth.oidc.resource = s.base.clone();
    s.state.save_settings(set.clone()).await.unwrap();
    // Off, as before: one resource, and no other audience.
    for (method, path) in endpoints {
        let url = format!("{}{path}", s.base);
        assert_eq!(metadata_for(&http, method, &url).await.1["resource"], s.base.as_str(), "{path}");
        assert_eq!(ask(method, path, &token(json!(url))).await.unwrap().status(), 401, "{path}");
    }
    s.state.limiter.success("127.0.0.1".parse().unwrap());

    set.auth.oidc.endpoint_resources = true;
    set.validate().unwrap();
    s.state.save_settings(set.clone()).await.unwrap();
    for (method, path) in endpoints {
        let url = format!("{}{path}", s.base);
        let (at, m) = metadata_for(&http, method, &url).await;
        assert_eq!(at, format!("{}/.well-known/oauth-protected-resource{path}", s.base));
        assert_eq!(m["resource"], url.as_str());
        assert_eq!(m["authorization_servers"], json!([idp.issuer]));
        assert!(ask(method, path, &token(json!(url))).await.unwrap().status().is_success(), "{path}");
    }
    let scopes = async |path: &str| http.get(format!("{}/.well-known/oauth-protected-resource{path}", s.base)).send().await.unwrap().json::<Value>().await.unwrap()["scopes_supported"].clone();
    assert_eq!(scopes("/dav/").await, json!(["contacts.read", "contacts.write", "calendar.read", "calendar.write"]));
    assert_eq!(scopes("/dav/files/").await, json!(["files.read", "files.write", "files.share"]));

    // Each opens its own endpoint, whatever its scopes.
    let (dav, files, jmap) = (token(json!(format!("{}/dav/", s.base))), token(json!([format!("{}/dav/files/", s.base)])), token(json!(format!("{}/jmap/session", s.base))));
    let calendars = "/dav/calendars/sam@sonoran.exchange/";
    let status = async |method: &str, path: &str, token: &str| ask(method, path, token).await.unwrap().status().as_u16();
    assert_eq!(status("PROPFIND", calendars, &dav).await, 207);
    assert_ne!(status("PROPFIND", calendars, &files).await, 207);
    assert_eq!(status("PROPFIND", "/dav/files/sam@sonoran.exchange/", &files).await, 207);
    let echo = json!({"using": ["urn:ietf:params:jmap:core"], "methodCalls": [["Core/echo", {}, "0"]]});
    assert_eq!(http.post(format!("{}/jmap/api", s.base)).bearer_auth(&jmap).json(&echo).send().await.unwrap().status(), 200);
    assert_eq!(status("PROPFIND", "/dav/", &jmap).await, 403);
    for t in [&dav, &files] {
        assert_eq!(status("GET", "/jmap/session", t).await, 403);
    }
    for t in [&dav, &files, &jmap] {
        assert_eq!(status("GET", "/v1/mail/labels", t).await, 403);
        assert_eq!(status("GET", "/api/v1/me/vacation", t).await, 403);
        for svc in [Service::Imap, Service::Smtp, Service::Sieve] {
            assert!(login_service(&s.state, "sam@sonoran.exchange", t, "127.0.0.1".parse().unwrap(), svc).await.is_err(), "{svc:?}");
        }
    }
    s.state.limiter.success("127.0.0.1".parse().unwrap());
    // One for the whole server too is held to nothing.
    let both = token(json!([s.base, format!("{}/dav/", s.base)]));
    assert_eq!((status("GET", "/v1/mail/labels", &both).await, status("GET", "/jmap/session", &both).await), (200, 200));

    // Below an endpoint, the whole server's as before.
    assert_eq!(metadata_for(&http, "PROPFIND", &format!("{}{calendars}", s.base)).await.1["resource"], s.base.as_str());
    let get = |path: &str| http.get(format!("{}/.well-known/oauth-protected-resource{path}", s.base));
    for path in ["/dav/calendars", "/jmap", "/jmap/api", "/dav//"] {
        assert_eq!(get(path).send().await.unwrap().status(), 404, "{path}");
    }
    // A Host header makes nothing a resource here.
    assert_eq!(get("/dav/").header("host", "evil.example").send().await.unwrap().status(), 404);
    let theirs = token(json!("http://evil.example/dav/"));
    let r = http.request(reqwest::Method::from_bytes(b"PROPFIND").unwrap(), format!("{}/dav/", s.base)).header("host", "evil.example").bearer_auth(&theirs).send().await.unwrap();
    assert_eq!(r.status(), 401);
    assert!(challenges(&r).iter().any(|c| c.contains("resource_metadata=\"http://evil.example/.well-known/oauth-protected-resource\"")), "{:?}", challenges(&r));

    // Off again: a token that was just taken isn't any more.
    set.auth.oidc.endpoint_resources = false;
    s.state.save_settings(set.clone()).await.unwrap();
    assert_eq!(status("PROPFIND", "/dav/", &dav).await, 401);
    assert_eq!(get("/dav/").send().await.unwrap().status(), 404);

    set.auth.oidc.endpoint_resources = true;
    set.auth.oidc.resource = "urn:example:mail".into();
    assert!(set.validate().is_err());

    // Nor where apps reach this server somewhere else than the resource says.
    let s = start_with(&idp, |c| c.web.public_url = Some("https://other.example".into())).await;
    let mut set = (*s.state.settings()).clone();
    set.auth.oidc.endpoint_resources = true;
    s.state.save_settings(set).await.unwrap();
    assert_eq!(http.get(format!("{}/.well-known/oauth-protected-resource/dav/", s.base)).send().await.unwrap().status(), 404);
    s.state.db.create_account("sam@sonoran.exchange", s.state.db.domain_by_name("sonoran.exchange").await.unwrap().unwrap().id, "!", "Sam", "user", 0).await.unwrap();
    let id = s.state.db.account_by_email("sam@sonoran.exchange").await.unwrap().unwrap().id;
    s.state.db.set_oidc_sub(id, &format!("{}|user-sam", idp.issuer)).await.unwrap();
    let to = |aud: String| http.request(reqwest::Method::from_bytes(b"PROPFIND").unwrap(), format!("{}/dav/", s.base)).header("depth", "0").bearer_auth(token(json!(aud))).send();
    assert_eq!(to(format!("{RESOURCE}/dav/")).await.unwrap().status(), 401);
    assert_eq!(to(RESOURCE.into()).await.unwrap().status(), 207);
}

/// The `ocs.meta.statuscode` of an answer, and its HTTP status.
async fn ocs_status(r: reqwest::Response) -> (u16, i64, Value) {
    let http = r.status().as_u16();
    let v: Value = r.json().await.unwrap();
    (http, v["ocs"]["meta"]["statuscode"].as_i64().unwrap(), v["ocs"]["data"].clone())
}

/// `files.share`: without it an outside token shares no files by any route;
/// with it, only what the token reaches anyway.
#[tokio::test]
async fn sharing_files_takes_a_scope_of_its_own() {
    const SHARES: &str = "apps/files_sharing/api/v1/shares";
    const SAM: &str = "sam@sonoran.exchange";
    const BOSS: &str = "postmaster@sonoran.exchange";
    let idp = Idp::start().await;
    let s = start(&idp).await;
    let mut set = (*s.state.settings()).clone();
    set.dav.public_links = true;
    set.dav.file_sharing = true;
    s.state.save_settings(set).await.unwrap();
    let http = reqwest::Client::new();
    let r = http.post(format!("{}/api/v1/accounts", s.base)).bearer_auth(&s.admin).json(&json!({"email": SAM, "display_name": "Sam", "oidc_subject": "user-sam"})).send().await.unwrap();
    let aid = format!("a{}", r.json::<Value>().await.unwrap()["id"]);
    let boss = s.state.db.account_by_email(BOSS).await.unwrap().unwrap().id;
    let sign = |r: reqwest::RequestBuilder, t: &str, basic: bool| if basic { r.basic_auth(SAM, Some(t)) } else { r.bearer_auth(t) };
    let dav = async |t: &str, basic: bool, method: &str, path: &str, body: String| {
        let r = http.request(method.parse().unwrap(), format!("{}{path}", s.base)).header("depth", "0").body(body);
        let r = sign(r, t, basic).send().await.unwrap();
        (r.status().as_u16(), r.text().await.unwrap())
    };
    let ocs = async |t: &str, basic: bool, method: &str, path: &str, form: &[(&str, &str)]| {
        let r = http.request(method.parse().unwrap(), format!("{}/ocs/{path}", s.base)).header("ocs-apirequest", "true").header("accept", "application/json").form(form);
        ocs_status(sign(r, t, basic).send().await.unwrap()).await
    };
    let jmap = async |t: &str, basic: bool, name: &str, mut args: Value| {
        args["accountId"] = json!(aid);
        let r = http.post(format!("{}/jmap/api", s.base)).json(&json!({"using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:filenode"], "methodCalls": [[name, args, "0"]]}));
        sign(r, t, basic).send().await.unwrap().json::<Value>().await.unwrap()["methodResponses"][0].clone()
    };
    let as_boss = async |method: &str, path: &str, body: String| {
        http.request(method.parse().unwrap(), format!("{}{path}", s.base)).header("depth", "0").basic_auth(BOSS, Some("Correct-Horse-9")).body(body).send().await.unwrap().status().as_u16()
    };
    let acl = |to: Option<&str>, privileges: &[&str]| {
        let grant: String = privileges.iter().map(|p| format!("<D:privilege><D:{p}/></D:privilege>")).collect();
        let ace = to.map(|to| format!("<D:ace><D:principal><D:href>/dav/principals/{to}/</D:href></D:principal><D:grant>{grant}</D:grant></D:ace>"));
        format!("<D:acl xmlns:D=\"DAV:\">{}</D:acl>", ace.unwrap_or_default())
    };
    let docs = format!("/dav/files/{SAM}/docs/");

    let mail = "mail.read mail.labels mail.compose";
    let whole = idp.token("user-sam", &format!("{mail} files.write files.share calendar.write"));
    for home in [SAM, BOSS] {
        let status = if home == SAM { dav(&whole, false, "PROPFIND", &format!("/dav/files/{SAM}/"), String::new()).await.0 } else { as_boss("PROPFIND", &format!("/dav/files/{BOSS}/"), String::new()).await };
        assert_eq!(status, 207);
    }
    assert_eq!(dav(&whole, false, "MKCOL", &docs, String::new()).await.0, 201);
    assert_eq!(dav(&whole, false, "PUT", &format!("{docs}a.txt"), "hi".into()).await.0, 201);
    let v = jmap(&whole, false, "FileNode/get", json!({"ids": null})).await;
    let id = v[1]["list"].as_array().unwrap().iter().find(|n| n["name"] == "docs").unwrap()["id"].as_str().unwrap().to_string();
    let form = [("path", "/docs/a.txt"), ("shareType", "3")];
    let (_, _, link) = ocs(&whole, false, "POST", &format!("v2.php/{SHARES}"), &form).await;
    let link = link["id"].as_str().unwrap().to_string();
    let to_boss = json!({format!("P{boss}"): {"mayRead": true}});
    let writes = json!({"mayRead": true, "mayAddChildren": true, "mayRename": true, "mayDelete": true, "mayModifyContent": true});

    for (i, (scopes, read, write, share)) in [
        ("files.read", true, false, false),
        ("files.write", true, true, false),
        ("files.read files.write", true, true, false),
        ("files.share", false, false, false),
        ("calendar.write files.share", false, false, false),
        ("files.read files.share", true, false, true),
        ("files.write files.share", true, true, true),
    ]
    .into_iter()
    .enumerate()
    {
        let t = idp.token("user-sam", &format!("{mail} {scopes}"));
        for basic in [false, true] {
            let why = format!("{scopes}, basic: {basic}");
            // Public links: v1 says it in the document only.
            for (v, ok) in [("v1.php", 100), ("v2.php", 200)] {
                let want = |may: bool| match (may, v) {
                    (true, _) => (200, ok),
                    (false, "v1.php") => (200, 403),
                    (false, _) => (403, 403),
                };
                // Without DAV access at all there's no OCS either.
                if !read && !scopes.contains("calendar") {
                    let r = http.get(format!("{}/ocs/{v}/{SHARES}", s.base)).header("ocs-apirequest", "true");
                    let status = sign(r, &t, basic).send().await.unwrap().status().as_u16();
                    assert_eq!(status, if basic { 401 } else { 403 }, "{why}");
                    s.state.limiter.success("127.0.0.1".parse().unwrap());
                    continue;
                }
                let all = format!("{v}/{SHARES}");
                let (a, b, list) = ocs(&t, basic, "GET", &all, &[]).await;
                assert_eq!((a, b), want(read), "{why}");
                assert_eq!(list.as_array().unwrap().len(), read as usize, "{why}: {list}");
                let (a, b, made) = ocs(&t, basic, "POST", &all, &form).await;
                assert_eq!((a, b), want(share), "{why}: {made}");
                let one = format!("{all}/{}", if share { made["id"].as_str().unwrap() } else { &link });
                let (a, b, _) = ocs(&t, basic, "PUT", &one, &[("label", "theirs")]).await;
                assert_eq!((a, b), want(share), "{why}");
                let (a, b, _) = ocs(&t, basic, "DELETE", &one, &[]).await;
                assert_eq!((a, b), want(share), "{why}");
                let (_, _, left) = ocs(&whole, false, "GET", &format!("v2.php/{SHARES}"), &[]).await;
                assert_eq!((left.as_array().unwrap().len(), &left[0]["id"], &left[0]["label"]), (1, &json!(link), &json!("")), "{why}: {left}");
            }

            // Folders, over WebDAV at both its addresses.
            for path in [docs.clone(), format!("/remote.php{docs}")] {
                let (status, body) = dav(&t, basic, "ACL", &path, acl(Some(BOSS), &["read"])).await;
                if !read && !scopes.contains("calendar") && basic {
                    assert_eq!(status, 401, "{why}");
                    s.state.limiter.success("127.0.0.1".parse().unwrap());
                } else {
                    assert_eq!(status, if share { 200 } else { 403 }, "{why}: {body}");
                }
                assert_eq!(as_boss("PROPFIND", &docs, String::new()).await, if share { 207 } else { 403 }, "{why}");
                // It lets no one do more than it may itself.
                let (status, _) = dav(&t, basic, "ACL", &path, acl(Some(BOSS), &["read", "write"])).await;
                assert_eq!(status == 200, share && write, "{why}");
                assert_eq!(as_boss("PUT", &format!("{docs}b{i}.txt"), "x".into()).await < 300, share && write, "{why}");
                // Ending a share is sharing, too.
                assert_eq!(dav(&whole, false, "ACL", &docs, acl(Some(BOSS), &["read"])).await.0, 200);
                let (status, _) = dav(&t, basic, "ACL", &path, acl(None, &[])).await;
                assert_eq!(status == 200, share, "{why}");
                assert_eq!(as_boss("PROPFIND", &docs, String::new()).await, if share { 403 } else { 207 }, "{why}");
                s.state.limiter.success("127.0.0.1".parse().unwrap());
                assert_eq!(dav(&whole, false, "ACL", &docs, acl(None, &[])).await.0, 200);
            }
            if read {
                let ask = "<D:propfind xmlns:D=\"DAV:\"><D:prop><D:current-user-privilege-set/></D:prop></D:propfind>";
                let (_, body) = dav(&t, basic, "PROPFIND", &docs, ask.into()).await;
                assert_eq!(body.contains("<D:all/>") || body.contains("<D:write-acl/>"), share, "{why}: {body}");
                assert_eq!(body.contains("<D:write/>"), write, "{why}: {body}");
            }

            // And over JMAP.
            let patch = |v: Value| json!({"update": {id.as_str(): v}});
            let refused = |r: &Value| r[0] == "error" || r[1]["notUpdated"][id.as_str()]["type"] == "forbidden";
            let r = jmap(&t, basic, "FileNode/set", patch(json!({"shareWith": to_boss}))).await;
            assert_eq!(!refused(&r), share, "{why}: {r}");
            assert_eq!(as_boss("PROPFIND", &docs, String::new()).await, if share { 207 } else { 403 }, "{why}");
            let r = jmap(&t, basic, "FileNode/set", patch(json!({"shareWith": {format!("P{boss}"): writes}}))).await;
            assert_eq!(!refused(&r), share && write, "{why}: {r}");
            let r = jmap(&t, basic, "FileNode/set", patch(json!({"shareWith": to_boss, "name": "docs2"}))).await;
            assert_eq!(!refused(&r), share && write, "{why}: {r}");
            if share && write {
                jmap(&t, basic, "FileNode/set", patch(json!({"name": "docs"}))).await;
            }
            assert_eq!(dav(&whole, false, "ACL", &docs, acl(Some(BOSS), &["read"])).await.0, 200);
            let r = jmap(&t, basic, "FileNode/set", patch(json!({format!("shareWith/P{boss}"): null}))).await;
            assert_eq!(!refused(&r), share, "{why}: {r}");
            assert_eq!(as_boss("PROPFIND", &docs, String::new()).await, if share { 403 } else { 207 }, "{why}");
            if !share {
                jmap(&t, basic, "FileNode/set", patch(json!({"shareWith": null}))).await;
                assert_eq!(as_boss("PROPFIND", &docs, String::new()).await, 207, "{why}");
            }
            assert_eq!(dav(&whole, false, "ACL", &docs, acl(None, &[])).await.0, 200);
            let r = jmap(&t, basic, "FileNode/set", json!({"create": {"n": {"@type": "Directory", "name": format!("n{i}{basic}"), "shareWith": to_boss}}})).await;
            assert_eq!(r[1]["created"]["n"].is_object(), share && write, "{why}: {r}");
            let r = jmap(&t, basic, "FileNode/copy", json!({"fromAccountId": aid, "create": {"c": {"id": id, "name": format!("c{i}{basic}"), "shareWith": to_boss}}})).await;
            assert_eq!(r[1]["created"]["c"].is_object(), share && write, "{why}: {r}");
            let r = jmap(&t, basic, "FileNode/get", json!({"ids": [id]})).await;
            if read {
                assert_eq!(r[1]["list"][0]["myRights"], json!({"mayRead": true, "mayAddChildren": write, "mayRename": write, "mayDelete": write, "mayModifyContent": write, "mayShare": share}), "{why}: {r}");
            } else {
                assert_eq!(r[0], "error", "{why}: {r}");
            }
        }
    }

    // Leaving a folder someone shares ends that share.
    let theirs = format!("/dav/files/{BOSS}/theirs/");
    assert_eq!(as_boss("MKCOL", &theirs, String::new()).await, 201);
    assert_eq!(as_boss("ACL", &theirs, acl(Some(SAM), &["read", "write"])).await, 200);
    let write = idp.token("user-sam", "files.write");
    assert_eq!(dav(&write, false, "PUT", &format!("{theirs}s.txt"), "x".into()).await.0, 201);
    // Copying and moving between the two takes writing.
    let across = async |t: &str, method: &str, from: String, to: String| {
        let r = http.request(method.parse().unwrap(), format!("{}{from}", s.base)).header("destination", to);
        r.bearer_auth(t).send().await.unwrap().status().as_u16()
    };
    for scopes in ["files.read", "files.read files.share", "calendar.write"] {
        let t = idp.token("user-sam", scopes);
        assert_eq!(across(&t, "COPY", format!("{theirs}s.txt"), format!("{docs}s.txt")).await, 403, "{scopes}");
        assert_eq!(across(&t, "MOVE", format!("{docs}a.txt"), format!("{theirs}a.txt")).await, 403, "{scopes}");
    }
    assert_eq!(across(&write, "COPY", format!("{theirs}s.txt"), format!("{docs}s.txt")).await, 201);
    assert_eq!(across(&write, "MOVE", format!("{docs}s.txt"), format!("{theirs}s2.txt")).await, 201);
    assert_eq!(dav(&write, false, "DELETE", &theirs, String::new()).await.0, 403);
    assert_eq!(dav(&write, false, "PROPFIND", &theirs, String::new()).await.0, 207);
    assert_eq!(dav(&whole, false, "DELETE", &theirs, String::new()).await.0, 204);
    assert_eq!(dav(&whole, false, "PROPFIND", &theirs, String::new()).await.0, 403);

    // Calendars are shared with `calendar.write`, as before.
    let calendar = idp.token("user-sam", "calendar.write");
    assert_eq!(dav(&calendar, false, "ACL", &format!("/dav/calendars/{SAM}/default/"), acl(Some(BOSS), &["read"])).await.0, 200);

    // This server's own tokens keep what they had.
    let sam = s.state.db.account_by_email(SAM).await.unwrap().unwrap().id;
    for (scope, may) in [("dav", true), ("dav:read", false)] {
        let (t, h, p) = picacho_server::auth::generate_token();
        s.state.db.create_token(sam, scope, &h, &p, scope, None).await.unwrap();
        for basic in [false, true] {
            assert_eq!(ocs(&t, basic, "POST", &format!("v2.php/{SHARES}"), &form).await.0, if may { 200 } else { 403 }, "{scope}");
            assert_eq!(dav(&t, basic, "ACL", &docs, acl(Some(BOSS), &["read", "write"])).await.0, if may { 200 } else { 403 }, "{scope}");
        }
    }
    let (t, h, p) = picacho_server::auth::generate_token();
    s.state.db.create_token(sam, "jmap", &h, &p, "jmap", None).await.unwrap();
    let r = jmap(&t, false, "FileNode/set", json!({"update": {id.as_str(): {"shareWith": to_boss}}})).await;
    assert!(r[1]["updated"].is_object(), "{r}");
}

#[tokio::test]
async fn webfinger() {
    const ISSUER: &str = "http://openid.net/specs/connect/1.0/issuer";
    let idp = Idp::start().await;
    let s = start(&idp).await;
    for (name, mode) in [("relayed.example", "relay"), ("off.example", "local")] {
        s.state.db.create_domain(name, mode, "").await.unwrap();
    }
    let mut off = s.state.db.domain_by_name("off.example").await.unwrap().unwrap();
    off.active = false;
    s.state.db.update_domain(&off).await.unwrap();
    let http = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).build().unwrap();
    let ask = |q: &str| http.get(format!("{}/.well-known/webfinger{q}", s.base)).header("host", "sonoran.exchange").send();
    let doc = |subject: &str| json!({"subject": subject, "links": [{"rel": ISSUER, "href": idp.issuer}]});

    let r = ask("?resource=acct%3Apostmaster%40sonoran.exchange&rel=http%3A%2F%2Fopenid.net%2Fspecs%2Fconnect%2F1.0%2Fissuer").await.unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["content-type"], "application/jrd+json");
    assert_eq!(r.headers()["access-control-allow-origin"], "*");
    assert_eq!(r.json::<Value>().await.unwrap(), doc("acct:postmaster@sonoran.exchange"));
    // An address nobody has gets the same.
    let r = ask("?resource=acct:nobody@sonoran.exchange").await.unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.json::<Value>().await.unwrap(), doc("acct:nobody@sonoran.exchange"));
    assert_eq!(ask("?resource=https://sonoran.exchange/sam").await.unwrap().json::<Value>().await.unwrap(), doc("https://sonoran.exchange/sam"));
    // `rel` leaves links out, not the subject.
    let r = ask("?resource=acct:sam@sonoran.exchange&rel=avatar&rel=blog").await.unwrap();
    assert_eq!(r.json::<Value>().await.unwrap(), json!({"subject": "acct:sam@sonoran.exchange", "links": []}));

    let status = |q: String| async move { (q.clone(), ask(&q).await.unwrap()) };
    let long = format!("?resource=acct:{}@sonoran.exchange", "a".repeat(9000));
    for q in ["", "?rel=x", "?resource=", "?resource=sam@sonoran.exchange", "?resource=acct:sam", "?resource=acct:%zz@sonoran.exchange", &long] {
        let (q, r) = status(q.to_string()).await;
        assert_eq!(r.status(), 400, "{q}");
        assert_eq!(r.headers()["access-control-allow-origin"], "*");
    }
    for q in ["acct:sam@elsewhere.test", "acct:sam@relayed.example", "acct:sam@off.example", "acct:sam@sub.sonoran.exchange", "mailto:sam@sonoran.exchange"] {
        let (q, r) = status(format!("?resource={q}")).await;
        assert_eq!(r.status(), 404, "{q}");
        assert_eq!(r.headers()["access-control-allow-origin"], "*");
    }

    // Never over plain HTTP: port 80 sends it on, query and all.
    let plain = picacho_server::web::wellknown::serve_http(s.state.clone(), "127.0.0.1:0".parse().unwrap()).await.unwrap();
    let r = http.get(format!("http://{plain}/.well-known/webfinger?resource=acct:sam@sonoran.exchange")).header("host", "sonoran.exchange").send().await.unwrap();
    assert_eq!(r.status(), 301);
    assert_eq!(r.headers()["location"], "https://sonoran.exchange/.well-known/webfinger?resource=acct:sam@sonoran.exchange");

    // By the settings: tokens or single sign-on, and the domains it's for.
    let q = "?resource=acct:sam@sonoran.exchange";
    for (tokens, enabled, allowed, want) in [
        (false, false, vec![], 404),
        (false, true, vec![], 200),
        (true, false, vec!["Sonoran.exchange"], 200),
        (true, true, vec!["other.example"], 404),
    ] {
        let mut set = (*s.state.settings()).clone();
        set.auth.oidc.access_tokens = tokens;
        set.auth.oidc.enabled = enabled;
        set.auth.oidc.allowed_domains = allowed.iter().map(|d| d.to_string()).collect();
        s.state.save_settings(set).await.unwrap();
        assert_eq!(ask(q).await.unwrap().status(), want, "{tokens} {enabled} {allowed:?}");
    }
}

/// RFC 9449 §8, §9: with `dpop_nonce` a proof carries this server's nonce,
/// as the Picacho app does it (sync/oauth/dpop.rs `send`).
#[tokio::test]
async fn dpop_proofs_carry_the_servers_nonce_where_asked() {
    let idp = Idp::start().await;
    let s = start(&idp).await;
    let http = reqwest::Client::new();
    let r = http.post(format!("{}/api/v1/accounts", s.base)).bearer_auth(&s.admin).json(&json!({"email": "sam@sonoran.exchange", "display_name": "Sam", "oidc_subject": "user-sam"})).send().await.unwrap();
    assert_eq!(r.status(), 200);
    let key = DpopKey::new();
    let now = picacho_server::time::Utc::now().timestamp();
    let bound = idp.sign(
        json!({"alg": "ES256", "typ": "at+jwt", "kid": "k1"}),
        json!({"iss": idp.issuer, "aud": RESOURCE, "sub": "user-sam", "scope": "mail.read calendar.write mail.settings", "iat": now, "exp": now + 600, "cnf": {"jkt": key.jkt}}),
    );
    let send = |method: &str, url: String, nonce: Option<Value>, spoil: Option<(&str, Value)>| {
        let mut c = key.claims(method, &url, &bound);
        if let Some(n) = nonce {
            c["nonce"] = n;
        }
        if let Some((k, v)) = spoil {
            c[k] = v;
        }
        http.request(method.parse().unwrap(), &url).header("Authorization", format!("DPoP {bound}")).header("DPoP", key.proof(c)).header("Depth", "0").send()
    };
    let nonce_of = |r: &reqwest::Response| r.headers().get("dpop-nonce").map(|v| v.to_str().unwrap().to_string());
    let session = format!("{}/.well-known/jmap", s.base);

    // Off, as it is at first: no nonces, asked for or given.
    assert!(!s.state.settings().auth.oidc.dpop_nonce);
    let r = send("GET", session.clone(), None, None).await.unwrap();
    assert_eq!((r.status().as_u16(), nonce_of(&r)), (200, None));
    assert_eq!(s.state.db.get_setting("dpop_nonce_secret").await.unwrap(), None);

    let mut live = (*s.state.settings()).clone();
    live.auth.oidc.dpop_nonce = true;
    s.state.save_settings(live).await.unwrap();
    // Without one, or with one made up: 401 and the nonce to use.
    let mut nonce = String::new();
    for given in [None, Some(json!("")), Some(json!("made-up")), Some(json!(b64(&[0; 48]))), Some(json!(7))] {
        for url in [&session, &format!("{}/v1/mail/labels", s.base), &format!("{}/dav/", s.base)] {
            let r = send("GET", url.clone(), given.clone(), None).await.unwrap();
            assert_eq!(r.status(), 401, "{given:?}");
            let asked = r.headers()["www-authenticate"].to_str().unwrap().to_string();
            assert!(asked.starts_with("DPoP error=\"use_dpop_nonce\""), "{asked}");
            // Readable by an app on another site.
            assert!(r.headers()["access-control-allow-origin"] == "*" && r.headers()["cache-control"] == "no-store");
            assert!(r.headers()["access-control-expose-headers"].to_str().unwrap().contains("DPoP-Nonce"));
            assert_eq!(r.headers().get_all("dpop-nonce").iter().count(), 1);
            nonce = nonce_of(&r).unwrap();
        }
    }
    // With it, the request goes through; while it's current no other is given.
    let r = send("GET", session.clone(), Some(json!(nonce)), None).await.unwrap();
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap());
    let r = send("PROPFIND", format!("{}/dav/calendars/sam@sonoran.exchange/default/", s.base), Some(json!(nonce)), None).await.unwrap();
    assert_eq!(r.status(), 207);
    // All else a proof must be, it still must.
    for (k, v) in [("htm", json!("POST")), ("iat", json!(now - 3600)), ("ath", json!("x"))] {
        let r = send("GET", session.clone(), Some(json!(nonce)), Some((k, v))).await.unwrap();
        assert!(r.status() == 401 && r.headers()["www-authenticate"].to_str().unwrap().contains("invalid_dpop_proof"), "{k}");
    }

    // The last period's is taken, and the next offered along; older ones not.
    use base64::Engine;
    let secret = hex::decode(s.state.db.get_setting("dpop_nonce_secret").await.unwrap().unwrap()).unwrap();
    let mac = ring::hmac::Key::new(ring::hmac::HMAC_SHA384, &secret);
    let at = |ago: i64| {
        let period = picacho_server::time::Utc::now().timestamp() / 300 - ago;
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(ring::hmac::sign(&mac, &[&b"dpop-nonce"[..], &period.to_be_bytes()].concat()))
    };
    let r = send("GET", session.clone(), Some(json!(at(1))), None).await.unwrap();
    assert_eq!((r.status().as_u16(), &r.headers()["cache-control"]), (200, &reqwest::header::HeaderValue::from_static("no-store")));
    let next = nonce_of(&r).expect("a new nonce");
    assert_eq!(send("GET", session.clone(), Some(json!(next)), None).await.unwrap().status(), 200);
    let r = send("GET", session.clone(), Some(json!(at(3))), None).await.unwrap();
    assert!(r.status() == 401 && nonce_of(&r).is_some());

    // Bearer tokens go on as they are; a 401 that offers DPoP brings a nonce.
    let r = http.get(&session).bearer_auth(idp.token("user-sam", "mail.read")).send().await.unwrap();
    assert_eq!((r.status().as_u16(), nonce_of(&r)), (200, None));
    let r = http.get(&session).bearer_auth("eyJ.x.y").send().await.unwrap();
    assert!(r.status() == 401 && nonce_of(&r).is_some());

    // A WebSocket over HTTP/2 is a CONNECT, and its proof says so.
    let addr = s.base.trim_start_matches("http://").to_string();
    let io = hyper_util::rt::TokioIo::new(tokio::net::TcpStream::connect(&addr).await.unwrap());
    let (mut h2, conn) = hyper::client::conn::http2::handshake(hyper_util::rt::TokioExecutor::new(), io).await.unwrap();
    tokio::spawn(conn);
    h2.send_request(axum::http::Request::get(format!("{}/healthz", s.base)).body(axum::body::Body::empty()).unwrap()).await.unwrap();
    let ws = format!("{}/jmap/ws", s.base);
    for (method, nonce, status) in [("CONNECT", Some(at(0)), 200), ("GET", Some(at(0)), 401), ("CONNECT", None, 401)] {
        let mut c = key.claims(method, &ws, &bound);
        if let Some(n) = &nonce {
            c["nonce"] = json!(n);
        }
        let mut r = axum::http::Request::connect(&ws)
            .header("authorization", format!("DPoP {bound}"))
            .header("dpop", key.proof(c))
            .header("sec-websocket-version", "13")
            .header("sec-websocket-protocol", "jmap")
            .body(axum::body::Body::empty())
            .unwrap();
        r.extensions_mut().insert(hyper::ext::Protocol::from_static("websocket"));
        assert_eq!(h2.send_request(r).await.unwrap().status(), status, "{method} {nonce:?}");
    }
}
