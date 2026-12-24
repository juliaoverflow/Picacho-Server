//! The server extensions the Picacho app uses since 0.2.0 (see its
//! docs/SYNCHRONIZATION.md, "More recent additions"): IMAP MESSAGELIMIT,
//! UNAUTHENTICATE, LANGUAGE/COMPARATOR, LIST-METADATA and LIST-MYRIGHTS,
//! FILTERS, ANNOTATE, URLAUTH=BINARY, referrals, IMAPSIEVE and SCRAM; SMTP
//! Delivered-To, SUBMITTER/CONPERM/RRVS, MTRK with MTQP, ETRN and ODMR;
//! JMAP push subscriptions, tasks, masked addresses, S/MIME status and
//! notifications; DAV sharing, Schedule-Tag, Prefer, add-member, REBIND,
//! jCal/jCard, TZDIST, RSCALE and availability; and zero-access ciphertext.
//! Also regression tests for the gaps closed for the app: BIND, UNBIND and
//! REBIND with DAV:resource-id, Preference-Applied on add-member, JMAP
//! shareWith pointers, VJOURNALs out of JMAP, task waiting, due and
//! recurrence, mTLS on HTTPS and zero-access send validation.
use base64::Engine;
use picacho_server::config::Config;
use picacho_server::server::{spawn_listener, Proto};
use picacho_server::state::{AppState, State};
use serde_json::{json, Value};
use std::net::SocketAddr;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

const PW: &str = "Correct-Horse-9";

struct Srv {
    state: State,
    imap: SocketAddr,
    smtp: SocketAddr,
    submission: SocketAddr,
    web: SocketAddr,
    mtqp: SocketAddr,
    odmr: SocketAddr,
    managesieve: SocketAddr,
    _dir: tempfile::TempDir,
}

async fn server() -> Srv {
    server_with(|_| {}).await
}

async fn server_with(tweak: impl FnOnce(&mut Config)) -> Srv {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config { hostname: Some("mx.example.test".into()), ..Default::default() };
    cfg.storage.data_dir = dir.path().to_path_buf();
    // `PICACHO_TEST_POSTGRES=postgres://user@host:port` runs these tests on
    // PostgreSQL instead of SQLite, each in a database of its own.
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
    tweak(&mut cfg);
    let state = AppState::new(cfg).await.unwrap();
    let mut s = (*state.settings()).clone();
    s.server.setup_complete = true;
    s.server.primary_domain = Some("example.test".into());
    s.security.verify_inbound = false;
    s.security.require_tls_for_auth = false;
    s.filter.bayes = false;
    s.filter.enabled = false;
    state.save_settings(s).await.unwrap();
    let d = state.db.create_domain("example.test", "local", "").await.unwrap();
    let hash = picacho_server::auth::hash_password(PW).unwrap();
    state.db.create_account("bob@example.test", d, &hash, "Bob", "user", 0).await.unwrap();
    state.db.create_account("amy@example.test", d, &hash, "Amy", "user", 0).await.unwrap();
    let any: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let imap = spawn_listener(state.clone(), any, Proto::Imap).await.unwrap();
    let smtp = spawn_listener(state.clone(), any, Proto::Smtp).await.unwrap();
    let submission = spawn_listener(state.clone(), any, Proto::Submission).await.unwrap();
    let mtqp = spawn_listener(state.clone(), any, Proto::Mtqp).await.unwrap();
    let odmr = spawn_listener(state.clone(), any, Proto::Odmr).await.unwrap();
    let managesieve = spawn_listener(state.clone(), any, Proto::ManageSieve).await.unwrap();
    picacho_server::jmap::push::spawn(state.clone());
    let web = picacho_server::web::serve(state.clone(), any).await.unwrap();
    Srv { state, imap, smtp, submission, web, mtqp, odmr, managesieve, _dir: dir }
}

// ------------------------------------------------------------ IMAP client

struct Imap {
    r: BufReader<tokio::net::tcp::OwnedReadHalf>,
    w: tokio::net::tcp::OwnedWriteHalf,
    n: u32,
    greeting: String,
}

impl Imap {
    async fn connect(addr: SocketAddr) -> Self {
        let (r, w) = TcpStream::connect(addr).await.unwrap().into_split();
        let mut s = Imap { r: BufReader::new(r), w, n: 0, greeting: String::new() };
        s.r.read_line(&mut s.greeting).await.unwrap();
        s
    }
    async fn login(addr: SocketAddr, user: &str) -> Self {
        let mut s = Self::connect(addr).await;
        let r = s.cmd(&format!("LOGIN {user} {PW}")).await;
        assert!(r.contains(" OK "), "{r}");
        s
    }
    async fn line(&mut self) -> String {
        let mut l = String::new();
        if self.r.read_line(&mut l).await.unwrap() == 0 {
            panic!("connection closed");
        }
        l
    }
    async fn cmd(&mut self, c: &str) -> String {
        self.n += 1;
        let tag = format!("a{}", self.n);
        self.w.write_all(format!("{tag} {c}\r\n").as_bytes()).await.unwrap();
        self.until(&tag).await
    }
    async fn until(&mut self, tag: &str) -> String {
        let mut all = String::new();
        loop {
            let l = self.line().await;
            if let Some(n) = l.trim_end().strip_suffix('}').and_then(|x| x.rsplit_once('{')).and_then(|(_, n)| n.trim_end_matches('+').parse::<usize>().ok()) {
                all.push_str(&l);
                let mut buf = vec![0u8; n];
                self.r.read_exact(&mut buf).await.unwrap();
                all.push_str(&String::from_utf8_lossy(&buf));
                continue;
            }
            all.push_str(&l);
            if l.starts_with(&format!("{tag} ")) {
                return all;
            }
        }
    }
    async fn append(&mut self, mailbox: &str, msg: &str) -> String {
        self.cmd(&format!("APPEND {mailbox} {{{}+}}\r\n{msg}", msg.len())).await
    }
}

fn msg(subject: &str, body: &str) -> String {
    format!("From: Amy <amy@example.test>\r\nTo: bob@example.test\r\nSubject: {subject}\r\nMessage-ID: <{subject}@example.test>\r\n\r\n{body}\r\n")
}

fn tagged_ok(r: &str) -> bool {
    r.lines().last().is_some_and(|l| l.split(' ').nth(1) == Some("OK"))
}

// ------------------------------------------------------------ IMAP tests

#[tokio::test]
async fn imap_limits_language_unauthenticate_and_listing_extras() {
    let s = server_with(|c| {
        c.limits.imap_message_limit = 3;
        c.limits.imap_save_limit = 2;
    })
    .await;
    let mut c = Imap::connect(s.imap).await;
    // LANGUAGE before signing in (RFC 5255): replies in German.
    let r = c.cmd("LANGUAGE").await;
    assert!(r.contains("* LANGUAGE (en de fr es)"), "{r}");
    let r = c.cmd("LANGUAGE de-AT").await;
    assert!(r.contains("* LANGUAGE (de)") && r.contains("Sprache geändert"), "{r}");
    assert!(c.cmd("LANGUAGE ja").await.contains(" NO "));
    let r = c.cmd(&format!("LOGIN bob@example.test {PW}")).await;
    assert!(r.contains(" OK ") && r.contains("Angemeldet"), "{r}");
    let caps = c.cmd("CAPABILITY").await;
    for cap in ["MESSAGELIMIT=3", "SAVELIMIT=2", "UNAUTHENTICATE", "LANGUAGE", "I18NLEVEL=2", "LIST-METADATA", "FILTERS", "ANNOTATE-EXPERIMENT-1", "URLAUTH=BINARY", "LOGIN-REFERRALS", "MAILBOX-REFERRALS", "IMAPSIEVE=sieve://mx.example.test"] {
        assert!(caps.contains(cap), "{cap}: {caps}");
    }
    c.cmd("LANGUAGE en").await;
    for i in 1..=5 {
        assert!(tagged_ok(&c.append("INBOX", &msg(&format!("m{i}"), "x")).await));
    }
    c.cmd("SELECT INBOX").await;
    // MESSAGELIMIT (RFC 9738): the highest UIDs, and where it stopped.
    let r = c.cmd("UID FETCH 1:* (UID FLAGS)").await;
    assert!(r.contains("UID 5") && r.contains("UID 3") && !r.contains("UID 2 ") && r.contains("[MESSAGELIMIT 3 3]"), "{r}");
    let r = c.cmd("UID FETCH 1:2 (UID)").await;
    assert!(r.contains("UID 1") && r.contains("UID 2") && !r.contains("MESSAGELIMIT"), "{r}");
    let r = c.cmd("FETCH 1:5 (UID)").await;
    assert!(r.contains("NO [MESSAGELIMIT 3]"), "{r}");
    c.cmd("CREATE Archive").await;
    let r = c.cmd("UID COPY 1:* Archive").await;
    assert!(r.contains("[MESSAGELIMIT 2 4]") && tagged_ok(&r), "{r}");
    // COMPARATOR (RFC 5255 4.7).
    let r = c.cmd("COMPARATOR").await;
    assert!(r.contains("* COMPARATOR \"i;unicode-casemap\""), "{r}");
    let r = c.cmd("COMPARATOR \"i;octet\"").await;
    assert!(r.contains("* COMPARATOR \"i;octet\"") && tagged_ok(&r), "{r}");
    let r = c.cmd("UID SEARCH SUBJECT M1").await;
    assert!(r.contains("* SEARCH\r\n"), "octet is case-sensitive: {r}");
    c.cmd("COMPARATOR \"i;unicode-casemap\"").await;
    let r = c.cmd("UID SEARCH SUBJECT M1").await;
    assert!(r.contains("* SEARCH 1"), "{r}");
    assert!(c.cmd("COMPARATOR \"i;nope\"").await.contains("BADCOMPARATOR"));
    // LIST-MYRIGHTS and LIST-METADATA (RFC 8440, RFC 9590).
    c.cmd("SETMETADATA INBOX (/shared/comment \"Main\")").await;
    let r = c.cmd("LIST \"\" \"*\" RETURN (MYRIGHTS METADATA (/shared/comment /private/comment) MAXSIZE 4096)").await;
    assert!(r.contains("* MYRIGHTS \"INBOX\" lrswipkxtea") && r.contains("* METADATA \"INBOX\" (\"/shared/comment\" \"Main\" \"/private/comment\" NIL)"), "{r}");
    // UNAUTHENTICATE (RFC 8437): signed out, still connected.
    let r = c.cmd("UNAUTHENTICATE").await;
    assert!(tagged_ok(&r), "{r}");
    assert!(c.cmd("SELECT INBOX").await.contains("BAD"));
    let plain = base64::engine::general_purpose::STANDARD.encode(format!("\0amy@example.test\0{PW}"));
    assert!(tagged_ok(&c.cmd(&format!("AUTHENTICATE PLAIN {plain}")).await));
    let r = c.cmd("SELECT INBOX").await;
    assert!(r.contains("* 0 EXISTS"), "now Amy's inbox: {r}");
}

#[tokio::test]
async fn imap_acl_negative_identifiers_revoke_rights() {
    let s = server().await;
    let mut bob = Imap::login(s.imap, "bob@example.test").await;
    assert!(tagged_ok(&bob.cmd("CREATE Team").await));
    assert!(tagged_ok(&bob.cmd("SETACL Team anyone lrsw").await));
    // RFC 4314 §2: a negative entry takes rights away from its identifier.
    let r = bob.cmd("SETACL Team \"-amy@example.test\" sw").await;
    assert!(tagged_ok(&r), "{r}");
    let r = bob.cmd("GETACL Team").await;
    assert!(r.contains("\"-amy@example.test\" sw") && r.contains("\"anyone\" lrsw"), "{r}");
    let r = bob.cmd("LISTRIGHTS Team \"-amy@example.test\"").await;
    assert!(r.contains("* LISTRIGHTS \"Team\" \"-amy@example.test\" \"\" l r s"), "{r}");
    // +/- modify the negative entry like any other.
    assert!(tagged_ok(&bob.cmd("SETACL Team \"-amy@example.test\" +i").await));
    assert!(bob.cmd("GETACL Team").await.contains("\"-amy@example.test\" swi"));
    // The owner keeps every right, and can't be given a negative entry.
    let r = bob.cmd("SETACL Team \"-bob@example.test\" l").await;
    assert!(r.contains(" NO "), "{r}");
    let r = bob.cmd("LISTRIGHTS Team \"-bob@example.test\"").await;
    assert!(r.contains("* LISTRIGHTS \"Team\" \"-bob@example.test\" \"\"\r\n"), "{r}");
    assert!(tagged_ok(&bob.cmd("SETACL Team \"-anyone\" i").await));
    assert!(bob.cmd("MYRIGHTS Team").await.contains("* MYRIGHTS \"Team\" lrswipkxtea"));
    // Malformed and unknown identifiers.
    assert!(bob.cmd("SETACL Team \"-\" l").await.contains(" BAD "));
    assert!(bob.cmd("SETACL Team \"--anyone\" l").await.contains(" BAD "));
    assert!(bob.cmd("SETACL Team \"-nobody@example.test\" l").await.contains(" NO "));

    // Amy gets anyone's rights minus her negative entry.
    let mut amy = Imap::login(s.imap, "amy@example.test").await;
    let r = amy.cmd("MYRIGHTS \"Shared/bob@example.test/Team\"").await;
    assert!(r.contains("* MYRIGHTS \"Shared/bob@example.test/Team\" lr\r\n"), "{r}");
    let r = amy.cmd("LIST \"\" \"Shared/*\" RETURN (MYRIGHTS)").await;
    assert!(r.contains("Shared/bob@example.test/Team") && r.contains(" lr\r\n"), "{r}");
    let r = amy.cmd("SELECT \"Shared/bob@example.test/Team\"").await;
    assert!(tagged_ok(&r), "{r}");
    // Taking away "l" and "r" hides the folder.
    assert!(tagged_ok(&bob.cmd("SETACL Team \"-amy@example.test\" +lr").await));
    let r = amy.cmd("LIST \"\" \"Shared/*\"").await;
    assert!(!r.contains("Team"), "{r}");
    assert!(amy.cmd("MYRIGHTS \"Shared/bob@example.test/Team\"").await.contains("NONEXISTENT"));
    // DELETEACL removes the negative entry and restores the rights.
    assert!(tagged_ok(&bob.cmd("DELETEACL Team \"-amy@example.test\"").await));
    assert!(!bob.cmd("GETACL Team").await.contains("-amy@example.test"));
    let r = amy.cmd("MYRIGHTS \"Shared/bob@example.test/Team\"").await;
    assert!(r.contains("* MYRIGHTS \"Shared/bob@example.test/Team\" lrsw\r\n"), "{r}");
    // "-anyone" applies to everyone but the owner.
    assert!(tagged_ok(&bob.cmd("SETACL Team \"-anyone\" w").await));
    let r = amy.cmd("MYRIGHTS \"Shared/bob@example.test/Team\"").await;
    assert!(r.contains("* MYRIGHTS \"Shared/bob@example.test/Team\" lrs\r\n"), "{r}");
}

const BOBS: &str = "Shared/bob@example.test";

/// Bob's folders as he sees them, and one's id and people.
async fn folders(s: &Srv) -> Vec<String> {
    let bob = s.state.db.account_by_email("bob@example.test").await.unwrap().unwrap();
    s.state.db.list_mailboxes(bob.id).await.unwrap().into_iter().map(|m| m.name).collect()
}

async fn folder(s: &Srv, name: &str) -> (i64, Vec<(String, String)>) {
    let bob = s.state.db.account_by_email("bob@example.test").await.unwrap().unwrap();
    let id = s.state.db.mailbox(bob.id, name).await.unwrap().unwrap_or_else(|| panic!("no {name}")).id;
    (id, s.state.db.acl(id).await.unwrap())
}

async fn refused(c: &mut Imap, cmd: &str, code: &str) {
    let r = c.cmd(cmd).await;
    assert!(r.contains(&format!(" NO {code}")), "{cmd}: {r}");
}

#[tokio::test]
async fn imap_shared_folders_are_made_renamed_and_deleted() {
    let s = server().await;
    let mut bob = Imap::login(s.imap, "bob@example.test").await;
    let mut amy = Imap::login(s.imap, "amy@example.test").await;
    let bob_id = s.state.db.account_by_email("bob@example.test").await.unwrap().unwrap().id;
    for c in ["CREATE Team", "SETACL Team amy@example.test lrswitekx", "SETACL Team anyone l", "SETACL Team -anyone p", "CREATE Plans", "SETACL Plans amy@example.test lrk", "SUBSCRIBE Team/New/Deep"] {
        assert!(tagged_ok(&bob.cmd(c).await), "{c}");
    }
    let state = s.state.db.jmap_state(bob_id).await.unwrap();
    // Every missing level is made, each with its parent's ACL, negative
    // entries included (RFC 4314 §4).
    let r = amy.cmd(&format!("CREATE {BOBS}/Team/New/Deep")).await;
    let (deep, acl) = folder(&s, "Team/New/Deep").await;
    assert!(r.contains(&format!("OK [MAILBOXID (m{deep})] Create completed.")), "{r}");
    let (team, team_acl) = folder(&s, "Team").await;
    assert!(team_acl.len() == 3 && acl == team_acl && folder(&s, "Team/New").await.1 == team_acl, "{acl:?}");
    assert!(s.state.db.jmap_state(bob_id).await.unwrap() > state, "the owner's change log has it");
    assert!(amy.cmd(&format!("MYRIGHTS {BOBS}/Team/New/Deep")).await.contains(" lrswikxte\r\n"));
    refused(&mut amy, &format!("CREATE {BOBS}/Team/New"), "[ALREADYEXISTS]").await;
    refused(&mut amy, &format!("CREATE {BOBS}/Team/new"), "[ALREADYEXISTS]").await;
    refused(&mut amy, &format!("CREATE {BOBS}/Team/Drafts2 (USE (\\Drafts))"), "[USEATTR]").await;

    // Renamed in place with `x`; moved with `k` on the new parent. Ids and
    // ACLs stay, and the owner is subscribed to the new name too.
    assert!(tagged_ok(&amy.cmd(&format!("RENAME {BOBS}/Team/New {BOBS}/Team/Old")).await));
    assert_eq!(folder(&s, "Team/Old/Deep").await, (deep, team_acl.clone()));
    let subs = s.state.db.subscriptions(bob_id).await.unwrap();
    assert!(subs.contains(&"Team/New/Deep".to_string()) && subs.contains(&"Team/Old/Deep".to_string()), "{subs:?}");
    refused(&mut amy, &format!("RENAME {BOBS}/Team/Old {BOBS}/Team/Old/Deep/In"), "Can't move").await;
    assert!(tagged_ok(&amy.cmd(&format!("RENAME {BOBS}/Team/Old/Deep {BOBS}/Plans/2027/Deep")).await));
    assert_eq!(folder(&s, "Plans/2027/Deep").await, (deep, team_acl));
    assert_eq!(folder(&s, "Plans/2027").await.1, folder(&s, "Plans").await.1);

    // Deleting gives the owner their space back.
    assert!(tagged_ok(&amy.append(&format!("{BOBS}/Plans/2027/Deep"), &msg("gone", "x")).await));
    assert!(s.state.db.get_account(bob_id).await.unwrap().unwrap().used_bytes > 0);
    amy.cmd(&format!("SELECT {BOBS}/Plans/2027/Deep")).await;
    assert!(tagged_ok(&amy.cmd(&format!("DELETE {BOBS}/Plans/2027/Deep")).await));
    assert_eq!(s.state.db.get_account(bob_id).await.unwrap().unwrap().used_bytes, 0);
    assert!(amy.cmd("FETCH 1 FLAGS").await.contains("BAD No mailbox selected."));
    assert!(tagged_ok(&amy.cmd(&format!("DELETE {BOBS}/Team/Old")).await));
    assert!(tagged_ok(&amy.cmd(&format!("RENAME {BOBS}/Team {BOBS}/Crew")).await), "a top-level folder, in place");
    assert_eq!(folder(&s, "Crew").await.0, team);

    // One's own account, by its shared name.
    assert!(tagged_ok(&amy.cmd("CREATE Shared/amy@example.test/Mine/A").await));
    assert!(tagged_ok(&amy.cmd("RENAME Shared/amy@example.test/Mine/A B").await));
    assert!(tagged_ok(&amy.cmd("SELECT B").await) && tagged_ok(&amy.cmd("DELETE Shared/amy@example.test/B").await));
    refused(&mut amy, "DELETE Shared/amy@example.test/INBOX", "INBOX can't").await;
}

#[tokio::test]
async fn imap_shared_folders_refuse_what_rights_dont_allow() {
    let _za = ZA_SERIAL.lock().await;
    let s = server().await;
    let mut bob = Imap::login(s.imap, "bob@example.test").await;
    let mut amy = Imap::login(s.imap, "amy@example.test").await;
    for c in [
        "CREATE Team/Secret", "CREATE Team/Open", "CREATE Read", "CREATE Gone (USE (\\Trash))", "CREATE Full", "SETACL Team amy@example.test lrkx", "SETACL Team/Open amy@example.test lrkx", "SETACL Read amy@example.test lr",
        "SETACL Gone amy@example.test lrswitekx", "SETACL INBOX amy@example.test lrswitekx", "SETACL Full amy@example.test lx",
    ] {
        assert!(tagged_ok(&bob.cmd(c).await), "{c}");
    }
    bob.append("Full", &msg("kept", "x")).await;
    let before = folders(&s).await;

    // The top level is the owner's, and a parent has to grant `k`.
    let nowhere = ["Shared", "Shared/bob@example.test", "Shared/nobody@example.test/X", "Shared/bob@example.test/New", "Shared/bob@example.test/Read/New", "Shared/amy@example.test/Shared/X"];
    for name in nowhere {
        refused(&mut amy, &format!("CREATE {name}"), "[NOPERM] You may not create folders there.").await;
    }
    // A hidden folder isn't told of: in the way it's a missing right, to
    // change it isn't there.
    refused(&mut amy, &format!("CREATE {BOBS}/Team/Secret"), "[NOPERM] You may not create folders there.").await;
    refused(&mut amy, &format!("CREATE {BOBS}/Team/Secret/In"), "[NOPERM] You may not create folders there.").await;
    refused(&mut amy, &format!("RENAME {BOBS}/Team/Open {BOBS}/Team/secret"), "[NOPERM]").await;
    for name in ["Team/Secret", "Nothing"] {
        refused(&mut amy, &format!("DELETE {BOBS}/{name}"), "[NONEXISTENT] Mailbox doesn't exist.").await;
        refused(&mut amy, &format!("RENAME {BOBS}/{name} {BOBS}/Team/X"), "[NONEXISTENT] Mailbox doesn't exist.").await;
    }
    // All inside goes along, so all of it has to grant `x`.
    refused(&mut amy, &format!("RENAME {BOBS}/Team {BOBS}/Crew"), "[NOPERM]").await;
    refused(&mut amy, &format!("DELETE {BOBS}/Team"), "[NOPERM]").await;
    // No `x`; no `k` on the new parent, nor at the top; the owner's own folders.
    for (from, to) in [("Read", "Team/Read"), ("Team/Open", "Read/Open"), ("Team/Open", "Open"), ("Gone", "Team/Gone"), ("INBOX", "Team/In")] {
        refused(&mut amy, &format!("RENAME {BOBS}/{from} {BOBS}/{to}"), "[NOPERM] You may not rename that folder.").await;
    }
    for name in ["Read", "Gone", "INBOX", "Full"] {
        refused(&mut amy, &format!("DELETE {BOBS}/{name}"), "[NOPERM] You may not delete that folder.").await;
    }
    // Between accounts, either way.
    assert!(tagged_ok(&amy.cmd("CREATE Mine").await));
    refused(&mut amy, &format!("RENAME Mine {BOBS}/Team/Mine"), "[CANNOT]").await;
    refused(&mut amy, "RENAME Mine Shared/nobody@example.test/Mine", "[CANNOT]").await;
    refused(&mut amy, &format!("RENAME {BOBS}/Team/Open Open"), "[CANNOT]").await;
    assert!(tagged_ok(&amy.cmd("SELECT Mine").await));

    // A zero-access owner's folders are theirs alone, as over JMAP.
    zero_access_account(&s, "bob@example.test", 3).await;
    refused(&mut amy, &format!("CREATE {BOBS}/Team/X"), "[NOPERM]").await;
    refused(&mut amy, &format!("DELETE {BOBS}/Team/Open"), "[NONEXISTENT]").await;
    assert_eq!(folders(&s).await, before);
}

#[tokio::test]
async fn imap_create_copies_the_parents_acl_where_its_asked_to() {
    let _za = ZA_SERIAL.lock().await;
    let s = server().await;
    let mut bob = Imap::login(s.imap, "bob@example.test").await;
    for c in ["CREATE Team", "SETACL Team amy@example.test lrk", "SETACL Team -anyone w", "CREATE Team/Before"] {
        assert!(tagged_ok(&bob.cmd(c).await), "{c}");
    }
    assert_eq!(folder(&s, "Team/Before").await.1, []);
    settings(&s, |x| x.imap.create_inherits_acl = true).await;
    let shared = folder(&s, "Team").await.1;
    bob.append("INBOX", &msg("private", "x")).await;
    for c in ["CREATE Team/A/B (USE (\\Archive))", "CREATE Alone/In", "RENAME Alone/In Team/C/In", "RENAME INBOX Team/Mail"] {
        assert!(tagged_ok(&bob.cmd(c).await), "{c}");
    }
    for name in ["Team/A", "Team/A/B", "Team/C"] {
        assert_eq!(folder(&s, name).await.1, shared, "{name}");
    }
    // RENAME leaves the ACL of what it moves alone, and the inbox's mail unshared.
    for name in ["Alone", "Team/C/In", "Team/Mail", "Team/Before"] {
        assert_eq!(folder(&s, name).await.1, [], "{name}");
    }
    zero_access_account(&s, "bob@example.test", 3).await;
    assert!(tagged_ok(&bob.cmd("CREATE Team/Sealed").await));
    assert_eq!(folder(&s, "Team/Sealed").await.1, []);
}

#[tokio::test]
async fn imap_replies_are_all_in_the_language_asked_for() {
    let s = server().await;
    let mut c = Imap::login(s.imap, "bob@example.test").await;
    c.append("INBOX", &msg("m1", "x")).await;
    c.cmd("LANGUAGE de").await;
    let r = c.cmd("SELECT INBOX").await;
    for l in ["] Erlaubte Markierungen.\r\n", "* OK [UNSEEN 1] Erste ungelesene.\r\n", "] UIDs gültig\r\n", "OK [READ-WRITE] Auswahl abgeschlossen.\r\n"] {
        assert!(r.contains(l), "{l}: {r}");
    }
    // Values and names stay as they are, inside a translated text of their own.
    assert!(c.cmd("BOGUS").await.ends_with(" BAD Unbekannter Befehl BOGUS.\r\n"));
    assert!(c.cmd("FETCH 1 (NOPE)").await.ends_with(" BAD Fehler im IMAP-Befehl FETCH: Unbekanntes Abrufattribut NOPE.\r\n"));
    assert!(c.cmd("SEARCH SINCE").await.ends_with(" BAD Fehler in den Suchkriterien: Suchargument fehlt.\r\n"));
    c.cmd("LANGUAGE fr").await;
    assert!(c.cmd("NOTIFY SET (PERSONAL (Bogus))").await.contains(" NO [BADEVENT (MESSAGENEW "));
    assert!(c.cmd("COPY 1 Nope").await.ends_with(" NO [TRYCREATE] La boîte aux lettres n'existe pas.\r\n"));
    c.w.write_all(b"i1 IDLE\r\n").await.unwrap();
    assert_eq!(c.line().await, "+ en attente de changements\r\n");
    c.w.write_all(b"DONE\r\n").await.unwrap();
    assert!(c.until("i1").await.ends_with("i1 OK Attente terminée.\r\n"));
    // CONVERT's errors are in UTF-8 too (RFC 5259 §10, convert-err-descript).
    c.cmd("LANGUAGE es").await;
    let r = c.cmd("CONVERT 1 (\"image/png\") BINARY[1]").await;
    assert!(r.contains("(ERROR \"Esta parte no se puede convertir a ese formato.\" BADPARAMETERS"), "{r}");
    assert!(c.cmd("LOGOUT").await.contains("* BYE Cerrando la sesión\r\n"));
}

#[tokio::test]
async fn imap_filters_annotations_urlauth_binary_and_referrals() {
    let s = server().await;
    let mut c = Imap::login(s.imap, "bob@example.test").await;
    c.append("INBOX", &msg("hello", "first")).await;
    c.append("INBOX", "From: x@y\r\nSubject: att\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nhi\r\n--b\r\nContent-Type: application/octet-stream\r\nContent-Transfer-Encoding: base64\r\n\r\naGVsbG8=\r\n--b--\r\n").await;
    c.cmd("SELECT INBOX").await;
    // FILTERS (RFC 5466): a named search kept on the server.
    let r = c.cmd("SETMETADATA \"\" (/private/filters/values/greet \"SUBJECT hello\")").await;
    assert!(tagged_ok(&r), "{r}");
    let r = c.cmd("UID SEARCH FILTER greet").await;
    assert!(r.contains("* SEARCH 1\r\n"), "{r}");
    assert!(c.cmd("UID SEARCH FILTER nope").await.contains("UNDEFINED-FILTER"));
    // ANNOTATE (RFC 5257): a private note on a message.
    let r = c.cmd("UID STORE 1 ANNOTATION (/comment (\"value.priv\" \"Call back\"))").await;
    assert!(tagged_ok(&r), "{r}");
    let r = c.cmd("UID FETCH 1 (ANNOTATION ((/comment) (\"value.priv\" \"value.shared\")))").await;
    assert!(r.contains("ANNOTATION (\"/comment\" (\"value.priv\" \"Call back\" \"value.shared\" NIL))"), "{r}");
    let r = c.cmd("UID SEARCH ANNOTATION /comment value.priv \"call\"").await;
    assert!(r.contains("* SEARCH 1\r\n"), "{r}");
    // Amy doesn't see Bob's private note on her own copy... annotations
    // follow a copy, and private ones stay the owner's.
    c.cmd("CREATE Keep").await;
    c.cmd("UID COPY 1 Keep").await;
    c.cmd("SELECT Keep").await;
    let r = c.cmd("UID FETCH 1 (ANNOTATION (/comment value.priv))").await;
    assert!(r.contains("Call back"), "copied: {r}");
    c.cmd("SELECT INBOX").await;
    // URLAUTH=BINARY (RFC 5524): a part decoded.
    let r = c.cmd("GENURLAUTH \"imap://bob%40example.test@mx.example.test/INBOX/;UID=2/;SECTION=2;urlauth=user+bob%40example.test\" INTERNAL").await;
    let url = r.split('"').nth(1).unwrap().to_string();
    let r = c.cmd(&format!("URLFETCH (\"{url}\" BINARY BODYPARTSTRUCTURE)")).await;
    // The structure is of what's returned, each item in its own parentheses.
    assert!(r.contains("\" (BODYPARTSTRUCTURE (\"application\" \"octet-stream\" NIL NIL NIL \"binary\" 5 NIL NIL NIL NIL)) (BINARY {5}\r\nhello)\r\n"), "{r}");
    let r = c.cmd(&format!("URLFETCH (\"{url}\" BODY BODYPARTSTRUCTURE)")).await;
    assert!(r.contains("\"base64\" 8 NIL NIL NIL NIL)) (BODY {8}\r\naGVsbG8=)\r\n"), "{r}");
    assert!(c.cmd(&format!("URLFETCH (\"{url}\")")).await.contains("\" {8}\r\naGVsbG8=\r\n"));
    // One it can't decode is described as it is.
    c.append("INBOX", "From: x@y\r\nSubject: odd\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Transfer-Encoding: x-odd\r\n\r\nhi\r\n--b--\r\n").await;
    let odd = c.cmd("GENURLAUTH \"imap://bob%40example.test@mx.example.test/INBOX/;UID=3/;SECTION=1;urlauth=user+bob%40example.test\" INTERNAL").await.split('"').nth(1).unwrap().to_string();
    let r = c.cmd(&format!("URLFETCH (\"{odd}\" BINARY BODYPARTSTRUCTURE)")).await;
    assert!(r.contains("\"x-odd\" 2 0 ") && r.contains(" (BINARY NIL)\r\n"), "{r}");
    let missing = c.cmd(&format!("GENURLAUTH \"{}\" INTERNAL", odd.split(":internal:").next().unwrap().replace("SECTION=1", "SECTION=9"))).await.split('"').nth(1).unwrap().to_string();
    assert!(c.cmd(&format!("URLFETCH (\"{missing}\" BINARY BODYPARTSTRUCTURE)")).await.contains("\" NIL\r\n"));
    // MAILBOX-REFERRALS (RFC 2193) and LOGIN-REFERRALS (RFC 2221).
    let bob = s.state.db.account_by_email("bob@example.test").await.unwrap().unwrap();
    s.state.db.set_account_pref(bob.id, "mailbox_referrals", json!({"Old": "imap://old.example.test/Old"})).await.unwrap();
    let r = c.cmd("RLIST \"\" \"*\"").await;
    assert!(r.contains("\"/\" Old") || r.contains("\"/\" \"Old\""), "{r}");
    assert!(!c.cmd("LIST \"\" \"*\"").await.contains(" Old"));
    let r = c.cmd("SELECT Old").await;
    assert!(r.contains("NO [REFERRAL imap://old.example.test/Old]"), "{r}");
    s.state.db.set_account_pref(bob.id, "imap_referral", json!("imap://bob@elsewhere.example.test/")).await.unwrap();
    let mut d = Imap::connect(s.imap).await;
    let r = d.cmd(&format!("LOGIN bob@example.test {PW}")).await;
    assert!(r.contains("NO [REFERRAL imap://bob@elsewhere.example.test/]"), "{r}");
}

#[tokio::test]
async fn imapsieve_runs_the_junk_folders_script() {
    let s = server().await;
    let bob = s.state.db.account_by_email("bob@example.test").await.unwrap().unwrap();
    s.state.db.sieve_put(bob.id, "learn", "require [\"imapsieve\", \"environment\", \"imap4flags\"];\nif environment :is \"imap.cause\" \"COPY\" { addflag \"$Junk\"; removeflag \"$NotJunk\"; }\n").await.unwrap();
    let mut c = Imap::login(s.imap, "bob@example.test").await;
    c.cmd("CREATE Junk (USE (\\Junk))").await;
    c.append("INBOX", &msg("spammy", "buy now")).await;
    // The client sets the script on Junk (RFC 6785 3.1).
    let r = c.cmd("SETMETADATA Junk (/shared/imapsieve/script \"learn\")").await;
    assert!(tagged_ok(&r), "{r}");
    c.cmd("SELECT INBOX").await;
    c.cmd("UID STORE 1 +FLAGS ($NotJunk)").await;
    c.cmd("UID MOVE 1 Junk").await;
    c.cmd("SELECT Junk").await;
    let r = c.cmd("UID FETCH 1:* FLAGS").await;
    assert!(r.contains("$Junk") && !r.contains("$NotJunk"), "{r}");
}

#[tokio::test]
async fn imapsieve_snoozes_what_is_copied_in() {
    let s = server().await;
    let db = &s.state.db;
    let bob = db.account_by_email("bob@example.test").await.unwrap().unwrap();
    db.sieve_put(bob.id, "later", "require \"snooze\"; snooze \"08:00:00\";").await.unwrap();
    let mut c = Imap::login(s.imap, "bob@example.test").await;
    c.cmd("CREATE Later").await;
    c.append("INBOX", &msg("plan", "x")).await;
    assert!(tagged_ok(&c.cmd("SETMETADATA Later (/shared/imapsieve/script \"later\")").await));
    c.cmd("SELECT INBOX").await;
    assert!(tagged_ok(&c.cmd("UID MOVE 1 Later").await));
    let r = c.cmd("STATUS Later (MESSAGES)").await;
    assert!(r.contains("MESSAGES 0"), "{r}");
    let r = c.cmd("STATUS Snoozed (MESSAGES)").await;
    assert!(r.contains("MESSAGES 1"), "{r}");
    sqlx::query("UPDATE snoozes SET until = 0").execute(&db.pool).await.unwrap();
    assert_eq!(picacho_server::snooze::wake_due(&s.state).await.unwrap(), 1);
}

#[tokio::test]
async fn message_limit_is_reported_and_enforced() {
    let s = server().await;
    let bob = s.state.db.account_by_email("bob@example.test").await.unwrap().unwrap();
    let mut set = (*s.state.settings()).clone();
    set.limits.max_messages_per_account = 5;
    s.state.save_settings(set).await.unwrap();
    // Bob's own limit wins over the default.
    s.state.db.set_account_pref(bob.id, "quota_messages", json!(2)).await.unwrap();
    let mut c = Imap::login(s.imap, "bob@example.test").await;
    assert!(c.cmd("CAPABILITY").await.contains("QUOTA=RES-MESSAGE"));
    assert!(tagged_ok(&c.append("INBOX", &msg("one", "1")).await));
    assert!(tagged_ok(&c.append("INBOX", &msg("two", "2")).await));
    let r = c.append("INBOX", &msg("three", "3")).await;
    assert!(r.contains("NO [OVERQUOTA]"), "{r}");
    let r = c.cmd("GETQUOTA \"\"").await;
    assert!(r.contains("MESSAGE 2 2"), "{r}");
    c.cmd("CREATE Keep").await;
    c.cmd("SELECT INBOX").await;
    let r = c.cmd("UID COPY 1 Keep").await;
    assert!(r.contains("NO [OVERQUOTA]"), "{r}");
    // Moves within the account don't add messages.
    assert!(tagged_ok(&c.cmd("UID MOVE 1 Keep").await));
    // Mail from outside waits (452) rather than being lost.
    let mut m = Smtp::connect(s.smtp).await;
    m.cmd("EHLO c.example").await;
    m.cmd("MAIL FROM:<x@other.example>").await;
    let r = m.cmd("RCPT TO:<bob@example.test>").await;
    assert!(r.starts_with("452"), "{r}");
    // Back to the default (5), then no limit.
    s.state.db.set_account_pref(bob.id, "quota_messages", serde_json::Value::Null).await.unwrap();
    assert!(c.cmd("GETQUOTA \"\"").await.contains("MESSAGE 2 5"));
    assert!(tagged_ok(&c.append("INBOX", &msg("three", "3")).await));
    s.state.db.set_account_pref(bob.id, "quota_messages", json!(0)).await.unwrap();
    assert!(!c.cmd("GETQUOTA \"\"").await.contains("MESSAGE"));
}

#[tokio::test]
async fn scram_sha256_for_imap_smtp_and_managesieve() {
    let s = server().await;
    // Keys for the password come with it (here: set again).
    let bob = s.state.db.account_by_email("bob@example.test").await.unwrap().unwrap();
    picacho_server::scram::remember(&s.state, bob.id, "password", PW).await;
    let mut set = (*s.state.settings()).clone();
    set.security.scram = "on".into();
    s.state.save_settings(set).await.unwrap();
    let b64 = base64::engine::general_purpose::STANDARD;
    let mut c = Imap::connect(s.imap).await;
    assert!(c.greeting.contains("AUTH=SCRAM-SHA-256"), "{}", c.greeting);
    let cnonce = "fyko+d2lbbFgONRv9qkxdawL";
    let first = format!("n,,n=bob@example.test,r={cnonce}");
    c.w.write_all(format!("s1 AUTHENTICATE SCRAM-SHA-256 {}\r\n", b64.encode(&first)).as_bytes()).await.unwrap();
    let l = c.line().await;
    let server_first = String::from_utf8(b64.decode(l.trim_start_matches("+ ").trim()).unwrap()).unwrap();
    let (fin, expected) = scram_final(&first[3..], &server_first, PW);
    c.w.write_all(format!("{}\r\n", b64.encode(&fin)).as_bytes()).await.unwrap();
    let l = c.line().await;
    let server_final = String::from_utf8(b64.decode(l.trim_start_matches("+ ").trim()).unwrap()).unwrap();
    assert_eq!(server_final, format!("v={expected}"));
    c.w.write_all(b"\r\n").await.unwrap();
    let r = c.until("s1").await;
    assert!(tagged_ok(&r), "{r}");
    // A wrong password fails.
    let mut d = Imap::connect(s.imap).await;
    let first = format!("n,,n=bob@example.test,r={cnonce}");
    d.w.write_all(format!("s1 AUTHENTICATE SCRAM-SHA-256 {}\r\n", b64.encode(&first)).as_bytes()).await.unwrap();
    let l = d.line().await;
    let sf = String::from_utf8(b64.decode(l.trim_start_matches("+ ").trim()).unwrap()).unwrap();
    let (fin, _) = scram_final(&first[3..], &sf, "wrong-password");
    d.w.write_all(format!("{}\r\n", b64.encode(&fin)).as_bytes()).await.unwrap();
    assert!(d.until("s1").await.contains("NO [AUTHENTICATIONFAILED]"));
    // SMTP submission.
    let mut m = Smtp::connect(s.submission).await;
    assert!(m.cmd("EHLO c").await.contains("SCRAM-SHA-256"));
    let first = format!("n,,n=bob@example.test,r={cnonce}");
    let r = m.cmd(&format!("AUTH SCRAM-SHA-256 {}", b64.encode(&first))).await;
    let sf = String::from_utf8(b64.decode(r[4..].trim()).unwrap()).unwrap();
    let (fin, expected) = scram_final(&first[3..], &sf, PW);
    let r = m.cmd(&b64.encode(&fin)).await;
    assert_eq!(String::from_utf8(b64.decode(r[4..].trim()).unwrap()).unwrap(), format!("v={expected}"));
    assert!(m.cmd("").await.starts_with("235"));
    // ManageSieve: the proof comes in the OK (RFC 5804).
    let (r, mut w) = TcpStream::connect(s.managesieve).await.unwrap().into_split();
    let mut r = BufReader::new(r);
    let mut hello = String::new();
    while !hello.contains("OK ") {
        r.read_line(&mut hello).await.unwrap();
    }
    assert!(hello.contains("SCRAM-SHA-256"), "{hello}");
    let first = format!("n,,n=bob@example.test,r={cnonce}");
    w.write_all(format!("AUTHENTICATE \"SCRAM-SHA-256\" \"{}\"\r\n", b64.encode(&first)).as_bytes()).await.unwrap();
    let mut l = String::new();
    r.read_line(&mut l).await.unwrap();
    let sf = String::from_utf8(b64.decode(l.trim().trim_matches('"')).unwrap()).unwrap();
    let (fin, expected) = scram_final(&first[3..], &sf, PW);
    w.write_all(format!("\"{}\"\r\n", b64.encode(&fin)).as_bytes()).await.unwrap();
    let mut ok = String::new();
    r.read_line(&mut ok).await.unwrap();
    assert!(ok.starts_with("OK (SASL \"") && ok.contains(&b64.encode(format!("v={expected}"))), "{ok}");
}

#[tokio::test]
async fn scram_sha512_once_every_account_has_keys() {
    let s = server().await;
    let bob = s.state.db.account_by_email("bob@example.test").await.unwrap().unwrap();
    picacho_server::scram::remember(&s.state, bob.id, "password", PW).await;
    let b64 = base64::engine::general_purpose::STANDARD;
    // Amy has no keys yet: no SHA-512 (nor SHA-256) in "auto".
    let c = Imap::connect(s.imap).await;
    assert!(!c.greeting.contains("SCRAM-SHA-512"), "{}", c.greeting);
    let amy = s.state.db.account_by_email("amy@example.test").await.unwrap().unwrap();
    picacho_server::scram::remember(&s.state, amy.id, "password", PW).await;
    let mut c = Imap::connect(s.imap).await;
    assert!(c.greeting.contains("AUTH=SCRAM-SHA-512") && c.greeting.contains("AUTH=SCRAM-SHA-256") && c.greeting.contains("AUTH=SCRAM-SHA-1"), "{}", c.greeting);
    // Not TLS: no -PLUS, and a client asking to bind is refused.
    assert!(!c.greeting.contains("-PLUS"), "{}", c.greeting);
    let cnonce = "rOprNGfwEbeRWgbNEkqO";
    let first = format!("n,,n=bob@example.test,r={cnonce}");
    c.w.write_all(format!("s1 AUTHENTICATE SCRAM-SHA-512 {}\r\n", b64.encode(&first)).as_bytes()).await.unwrap();
    let l = c.line().await;
    let server_first = String::from_utf8(b64.decode(l.trim_start_matches("+ ").trim()).unwrap()).unwrap();
    let (fin, expected) = scram512_final(&first[3..], &server_first, PW);
    c.w.write_all(format!("{}\r\n", b64.encode(&fin)).as_bytes()).await.unwrap();
    let l = c.line().await;
    let server_final = String::from_utf8(b64.decode(l.trim_start_matches("+ ").trim()).unwrap()).unwrap();
    assert_eq!(server_final, format!("v={expected}"));
    c.w.write_all(b"\r\n").await.unwrap();
    assert!(tagged_ok(&c.until("s1").await));
    let mut d = Imap::connect(s.imap).await;
    let first = format!("p=tls-server-end-point,,n=bob@example.test,r={cnonce}");
    d.w.write_all(format!("s1 AUTHENTICATE SCRAM-SHA-512 {}\r\n", b64.encode(&first)).as_bytes()).await.unwrap();
    assert!(d.until("s1").await.contains("NO [AUTHENTICATIONFAILED]"));
}

fn scram512_final(client_first_bare: &str, server_first: &str, password: &str) -> (String, String) {
    use ring::{digest, hmac, pbkdf2};
    let b64 = base64::engine::general_purpose::STANDARD;
    let field = |k: &str| server_first.split(',').find_map(|f| f.strip_prefix(k)).unwrap().to_string();
    let (nonce, salt, it) = (field("r="), b64.decode(field("s=")).unwrap(), field("i=").parse::<u32>().unwrap());
    let mac = |k: &[u8], d: &[u8]| hmac::sign(&hmac::Key::new(hmac::HMAC_SHA512, k), d).as_ref().to_vec();
    let mut salted = [0u8; 64];
    pbkdf2::derive(pbkdf2::PBKDF2_HMAC_SHA512, std::num::NonZeroU32::new(it).unwrap(), &salt, password.as_bytes(), &mut salted);
    let client_key = mac(&salted, b"Client Key");
    let stored = digest::digest(&digest::SHA512, &client_key);
    let without = format!("c=biws,r={nonce}");
    let am = format!("{client_first_bare},{server_first},{without}");
    let sig = mac(stored.as_ref(), am.as_bytes());
    let proof: Vec<u8> = client_key.iter().zip(sig.iter()).map(|(a, b)| a ^ b).collect();
    let server_sig = mac(&mac(&salted, b"Server Key"), am.as_bytes());
    (format!("{without},p={}", b64.encode(proof)), b64.encode(server_sig))
}

/// The client's final message and the server signature to expect.
fn scram_final(client_first_bare: &str, server_first: &str, password: &str) -> (String, String) {
    use hmac::{Hmac, Mac};
    use sha2::{Digest, Sha256};
    let b64 = base64::engine::general_purpose::STANDARD;
    let mut nonce = "";
    let mut salt = vec![];
    let mut it = 4096u32;
    for f in server_first.split(',') {
        if let Some(r) = f.strip_prefix("r=") {
            nonce = r;
        } else if let Some(x) = f.strip_prefix("s=") {
            salt = b64.decode(x).unwrap();
        } else if let Some(x) = f.strip_prefix("i=") {
            it = x.parse().unwrap();
        }
    }
    let hmac = |k: &[u8], d: &[u8]| -> Vec<u8> {
        let mut m = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(k).unwrap();
        m.update(d);
        m.finalize().into_bytes().to_vec()
    };
    let mut salted = [0u8; 32];
    ring::pbkdf2::derive(ring::pbkdf2::PBKDF2_HMAC_SHA256, std::num::NonZeroU32::new(it).unwrap(), &salt, password.as_bytes(), &mut salted);
    let client_key = hmac(&salted, b"Client Key");
    let stored = Sha256::digest(&client_key);
    let without = format!("c=biws,r={nonce}");
    let am = format!("{client_first_bare},{server_first},{without}");
    let sig = hmac(&stored, am.as_bytes());
    let proof: Vec<u8> = client_key.iter().zip(sig.iter()).map(|(a, b)| a ^ b).collect();
    let server_key = hmac(&salted, b"Server Key");
    (format!("{without},p={}", b64.encode(proof)), b64.encode(hmac(&server_key, am.as_bytes())))
}

// ------------------------------------------------------------ SMTP

struct Smtp {
    r: BufReader<tokio::net::tcp::OwnedReadHalf>,
    w: tokio::net::tcp::OwnedWriteHalf,
}

impl Smtp {
    async fn connect(addr: SocketAddr) -> Self {
        let (r, w) = TcpStream::connect(addr).await.unwrap().into_split();
        let mut s = Smtp { r: BufReader::new(r), w };
        assert!(s.reply().await.starts_with("220"));
        s
    }
    async fn reply(&mut self) -> String {
        let mut all = String::new();
        loop {
            let mut l = String::new();
            self.r.read_line(&mut l).await.unwrap();
            all.push_str(&l);
            if l.len() < 4 || l.as_bytes()[3] == b' ' {
                return all;
            }
        }
    }
    async fn cmd(&mut self, c: &str) -> String {
        self.w.write_all(format!("{c}\r\n").as_bytes()).await.unwrap();
        self.reply().await
    }
    async fn login(&mut self, user: &str) {
        let t = base64::engine::general_purpose::STANDARD.encode(format!("\0{user}\0{PW}"));
        let r = self.cmd(&format!("AUTH PLAIN {t}")).await;
        assert!(r.starts_with("235"), "{r}");
    }
    async fn data(&mut self, msg: &str) -> String {
        assert!(self.cmd("DATA").await.starts_with("354"));
        self.w.write_all(format!("{msg}\r\n.\r\n").as_bytes()).await.unwrap();
        self.reply().await
    }
}

#[tokio::test]
async fn smtp_drops_senders_bimi_headers() {
    let s = server().await;
    let mut m = Smtp::connect(s.smtp).await;
    m.cmd("EHLO client.example").await;
    assert!(m.cmd("MAIL FROM:<x@elsewhere.test>").await.starts_with("250"));
    assert!(m.cmd("RCPT TO:<bob@example.test>").await.starts_with("250"));
    // Only the receiving server may set these (BIMI draft 7.8).
    let msg = "From: x@elsewhere.test\r\nTo: bob@example.test\r\nBIMI-Location: v=BIMI1;\r\n l=https://elsewhere.test/fake.svg\r\nBIMI-Indicator: PHN2Zy8+\r\nSubject: logo\r\n\r\nBIMI-Location: body text stays";
    assert!(m.data(msg).await.starts_with("250"));
    let mut c = Imap::login(s.imap, "bob@example.test").await;
    c.cmd("SELECT INBOX").await;
    let r = c.cmd("UID FETCH 1 BODY.PEEK[]").await;
    assert!(!r.to_ascii_lowercase().contains("bimi-location: v=bimi1"), "{r}");
    assert!(!r.contains("BIMI-Indicator"), "{r}");
    assert!(!r.contains("fake.svg"), "{r}");
    assert!(r.contains("Subject: logo") && r.contains("BIMI-Location: body text stays"), "{r}");
    // Submitted mail is left alone.
    let mut sub = Smtp::connect(s.submission).await;
    sub.cmd("EHLO client").await;
    sub.login("bob@example.test").await;
    assert!(sub.cmd("MAIL FROM:<bob@example.test>").await.starts_with("250"));
    assert!(sub.cmd("RCPT TO:<amy@example.test>").await.starts_with("250"));
    assert!(sub.data("From: bob@example.test\r\nTo: amy@example.test\r\nBIMI-Selector: v=BIMI1; s=brand\r\nSubject: own\r\n\r\nhi").await.starts_with("250"));
    let mut a = Imap::login(s.imap, "amy@example.test").await;
    a.cmd("SELECT INBOX").await;
    let r = a.cmd("UID FETCH 1 BODY.PEEK[HEADER.FIELDS (BIMI-SELECTOR)]").await;
    assert!(r.contains("BIMI-Selector: v=BIMI1; s=brand"), "{r}");
}

#[tokio::test]
async fn smtp_delivered_to_rrvs_submitter_conperm_and_tracking() {
    let s = server().await;
    let mut m = Smtp::connect(s.smtp).await;
    let ehlo = m.cmd("EHLO client.example").await;
    for ext in ["SUBMITTER", "CONPERM", "RRVS", "ETRN", "MTRK"] {
        assert!(ehlo.contains(ext), "{ext}: {ehlo}");
    }
    // RRVS (RFC 7293): Bob's mailbox was made just now, after 2001.
    assert!(m.cmd("MAIL FROM:<x@elsewhere.test> SUBMITTER=x@elsewhere.test CONPERM").await.starts_with("250"));
    let r = m.cmd("RCPT TO:<bob@example.test> RRVS=2001-01-01T00:00:00Z").await;
    assert!(r.starts_with("550 5.7.17"), "{r}");
    let r = m.cmd("RCPT TO:<bob@example.test> RRVS=2099-01-01T00:00:00Z;C").await;
    assert!(r.starts_with("250"), "{r}");
    assert!(m.data(&msg("dt", "x")).await.starts_with("250"));
    // Delivered-To (RFC 9228) on the stored copy.
    let mut c = Imap::login(s.imap, "bob@example.test").await;
    c.cmd("SELECT INBOX").await;
    let r = c.cmd("UID FETCH 1 BODY.PEEK[HEADER.FIELDS (DELIVERED-TO)]").await;
    assert!(r.contains("Delivered-To: bob@example.test"), "{r}");

    // MTRK (RFC 3885) with MTQP (RFC 3887): track what became of a message.
    let b64 = base64::engine::general_purpose::STANDARD;
    let secret = b64.encode(b"0123456789abcdef0123456789abcdef");
    let cert = b64.encode(ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, b"0123456789abcdef0123456789abcdef").as_ref());
    let mut sub = Smtp::connect(s.submission).await;
    sub.cmd("EHLO client").await;
    sub.login("bob@example.test").await;
    assert!(sub.cmd(&format!("MAIL FROM:<bob@example.test> MTRK={cert}")).await.starts_with("501"), "MTRK needs ENVID");
    assert!(sub.cmd("RSET").await.starts_with("250"));
    assert!(sub.cmd(&format!("MAIL FROM:<bob@example.test> ENVID=t1@example.test MTRK={cert}:3600")).await.starts_with("250"));
    assert!(sub.cmd("RCPT TO:<amy@example.test> NOTIFY=SUCCESS").await.starts_with("250"));
    assert!(sub.data("From: bob@example.test\r\nTo: amy@example.test\r\nSubject: tracked\r\n\r\nhi").await.starts_with("250"));
    let (r, mut w) = TcpStream::connect(s.mtqp).await.unwrap().into_split();
    let mut r = BufReader::new(r);
    let mut l = String::new();
    r.read_line(&mut l).await.unwrap();
    assert!(l.starts_with("+OK+/MTQP"), "{l}");
    loop {
        let mut x = String::new();
        r.read_line(&mut x).await.unwrap();
        if x.trim() == "." {
            break;
        }
    }
    w.write_all(format!("TRACK t1@example.test {secret}\r\n").as_bytes()).await.unwrap();
    let mut out = String::new();
    loop {
        let mut x = String::new();
        r.read_line(&mut x).await.unwrap();
        if x.trim() == "." {
            break;
        }
        out.push_str(&x);
    }
    assert!(out.starts_with("+OK+") && out.contains("message/tracking-status") && out.contains("Final-Recipient: rfc822; amy@example.test") && out.contains("Action: delivered"), "{out}");
    w.write_all(b"TRACK t1@example.test d3Jvbmc=\r\n").await.unwrap();
    let mut x = String::new();
    r.read_line(&mut x).await.unwrap();
    assert!(x.starts_with("-ERR/noinfo"), "{x}");
}

#[tokio::test]
async fn etrn_and_odmr_hand_over_waiting_mail() {
    let s = server().await;
    // A relay domain with mail stuck in the queue, and an on-demand domain.
    let d = s.state.db.create_domain("ondemand.test", "odmr", "bob@example.test").await.unwrap();
    let _ = d;
    let mut m = Smtp::connect(s.smtp).await;
    m.cmd("EHLO relay.example").await;
    assert!(m.cmd("MAIL FROM:<x@elsewhere.test>").await.starts_with("250"));
    assert!(m.cmd("RCPT TO:<ana@ondemand.test>").await.starts_with("250"));
    assert!(m.data("From: x@elsewhere.test\r\nTo: ana@ondemand.test\r\nSubject: waiting\r\n\r\n..dotted line\r\nbody").await.starts_with("250"));
    // ETRN (RFC 1985): not for on-demand domains, and nothing for others.
    assert!(m.cmd("ETRN ondemand.test").await.starts_with("459"));
    assert!(m.cmd("ETRN nowhere.test").await.starts_with("251"));
    // ODMR (RFC 2645): sign in, ATRN, and the connection turns around.
    let (r, mut w) = TcpStream::connect(s.odmr).await.unwrap().into_split();
    let mut r = BufReader::new(r);
    assert!(read(&mut r).await.starts_with("220"));
    w.write_all(b"EHLO ana.ondemand.test\r\n").await.unwrap();
    assert!(read(&mut r).await.contains("ATRN"));
    w.write_all(b"MAIL FROM:<a@b>\r\n").await.unwrap();
    assert!(read(&mut r).await.starts_with("502"));
    w.write_all(b"ATRN ondemand.test\r\n").await.unwrap();
    assert!(read(&mut r).await.starts_with("530"), "sign in first");
    let t = base64::engine::general_purpose::STANDARD.encode(format!("\0amy@example.test\0{PW}"));
    w.write_all(format!("AUTH PLAIN {t}\r\n").as_bytes()).await.unwrap();
    assert!(read(&mut r).await.starts_with("235"));
    w.write_all(b"ATRN ondemand.test\r\n").await.unwrap();
    assert!(read(&mut r).await.starts_with("530"), "Amy may not collect it");
    w.write_all(b"QUIT\r\n").await.unwrap();
    let (r, mut w) = TcpStream::connect(s.odmr).await.unwrap().into_split();
    let mut r = BufReader::new(r);
    assert!(read(&mut r).await.starts_with("220"));
    w.write_all(b"EHLO ana.ondemand.test\r\n").await.unwrap();
    read(&mut r).await;
    let t = base64::engine::general_purpose::STANDARD.encode(format!("\0bob@example.test\0{PW}"));
    w.write_all(format!("AUTH PLAIN {t}\r\n").as_bytes()).await.unwrap();
    assert!(read(&mut r).await.starts_with("235"));
    w.write_all(b"ATRN ondemand.test\r\n").await.unwrap();
    assert!(read(&mut r).await.starts_with("250"));
    // Now we're the server.
    w.write_all(b"220 ana.ondemand.test ready\r\n").await.unwrap();
    let mut got = String::new();
    loop {
        let mut l = String::new();
        if r.read_line(&mut l).await.unwrap() == 0 {
            break;
        }
        let up = l.to_ascii_uppercase();
        if up.starts_with("EHLO") {
            w.write_all(b"250-ana.ondemand.test\r\n250 8BITMIME\r\n").await.unwrap();
        } else if up.starts_with("MAIL") || up.starts_with("RCPT") {
            got.push_str(&l);
            w.write_all(b"250 OK\r\n").await.unwrap();
        } else if up.starts_with("DATA") {
            w.write_all(b"354 go\r\n").await.unwrap();
            loop {
                let mut d = String::new();
                r.read_line(&mut d).await.unwrap();
                if d == ".\r\n" {
                    break;
                }
                got.push_str(&d);
            }
            w.write_all(b"250 OK\r\n").await.unwrap();
        } else if up.starts_with("QUIT") {
            w.write_all(b"221 bye\r\n").await.unwrap();
            break;
        } else {
            w.write_all(b"250 OK\r\n").await.unwrap();
        }
    }
    assert!(got.contains("RCPT TO:<ana@ondemand.test>") && got.contains("Subject: waiting") && got.contains("..dotted line"), "{got}");
    assert_eq!(s.state.db.held_count("odmr:ondemand.test").await.unwrap(), 0);
}

/// Collects a domain's on-demand mail as Bob: everything sent with the
/// extensions given. One ATRN at a time per domain, across a process's tests.
async fn collect(s: &Srv, domain: &str, extensions: &str) -> String {
    let (r, mut w) = TcpStream::connect(s.odmr).await.unwrap().into_split();
    let mut r = BufReader::new(r);
    read(&mut r).await;
    let t = base64::engine::general_purpose::STANDARD.encode(format!("\0bob@example.test\0{PW}"));
    for c in ["EHLO c.test", &format!("AUTH PLAIN {t}"), &format!("ATRN {domain}")] {
        w.write_all(format!("{c}\r\n").as_bytes()).await.unwrap();
        let a = read(&mut r).await;
        if a.starts_with("450") {
            return a;
        }
        assert!(a.starts_with('2'), "{c}: {a}");
    }
    w.write_all(b"220 c.test ready\r\n").await.unwrap();
    let (mut got, mut l, mut data) = (String::new(), String::new(), false);
    while r.read_line(&mut l).await.unwrap_or(0) > 0 {
        let line = std::mem::take(&mut l);
        got.push_str(&line);
        let answer = match line.split([' ', '\r']).next().unwrap() {
            "." if data => {
                data = false;
                "250 OK".to_string()
            }
            _ if data => continue,
            "EHLO" => format!("250-c.test\r\n{extensions}250 8BITMIME"),
            "DATA" => {
                data = true;
                "354 go".into()
            }
            _ => "250 OK".into(),
        };
        w.write_all(format!("{answer}\r\n").as_bytes()).await.unwrap();
        if line.starts_with("QUIT") {
            break;
        }
    }
    got
}

/// Mail from Bob to Ana's on-demand domain.
async fn to_ana(s: &Srv, domain: &str, mail: &str, rcpt: &str) {
    let mut m = Smtp::connect(s.submission).await;
    m.cmd("EHLO c").await;
    m.login("bob@example.test").await;
    for c in [format!("MAIL FROM:<bob@example.test> {mail}"), format!("RCPT TO:<ana@{domain}> {rcpt}")] {
        let r = m.cmd(&c).await;
        assert!(r.starts_with("250"), "{c}: {r}");
    }
    assert!(m.data("From: bob@example.test\r\nSubject: waiting\r\n\r\nhi").await.starts_with("250"));
}

#[tokio::test]
async fn on_demand_mail_keeps_its_dsn_and_deliverby() {
    let s = server().await;
    s.state.db.create_domain("asked.test", "odmr", "bob@example.test").await.unwrap();
    let reports = || async { filed(&s, "bob@example.test", "INBOX").await.into_iter().map(|m| m.1).collect::<Vec<_>>() };
    let (mail, rcpt) = ("RET=HDRS ENVID=q1 BY=7200;N", "NOTIFY=SUCCESS,FAILURE ORCPT=rfc822;ann@old.test");
    // A server that takes them does what they ask.
    to_ana(&s, "asked.test", mail, rcpt).await;
    let got = collect(&s, "asked.test", "250-DSN\r\n250-DELIVERBY\r\n").await;
    let line = got.lines().find(|l| l.starts_with("MAIL")).unwrap();
    let left: i64 = line.split(" BY=").nth(1).unwrap().split(';').next().unwrap().parse().unwrap();
    assert!((7100..=7200).contains(&left) && line.contains(";N ") && line.contains(" RET=HDRS") && line.contains(" ENVID=q1"), "{line}");
    assert!(got.contains("RCPT TO:<ana@asked.test> NOTIFY=SUCCESS,FAILURE ORCPT=rfc822;ann@old.test\r\n"), "{got}");
    assert!(reports().await.is_empty());
    // For one that doesn't, relaying is what's reported.
    to_ana(&s, "asked.test", mail, rcpt).await;
    let got = collect(&s, "asked.test", "").await;
    assert!(got.contains("MAIL FROM:<bob@example.test>\r\n") && got.contains("RCPT TO:<ana@asked.test>\r\n"), "{got}");
    let r = reports().await;
    assert_eq!(r.len(), 1);
    for part in ["Action: relayed\r\n", "Original-Envelope-Id: q1\r\n", "Original-Recipient: rfc822;ann@old.test\r\n", "Deliver-By-Date: "] {
        assert!(r[0].contains(part), "{part}: {}", r[0]);
    }
    // Nobody asked: no report, as before.
    to_ana(&s, "asked.test", "", "").await;
    collect(&s, "asked.test", "").await;
    assert_eq!(reports().await.len(), 1);
    // REQUIRETLS (RFC 8689) waits with it too.
    let raw = b"From: bob@example.test\r\n\r\nhi\r\n";
    picacho_server::relay::hold_for_peer(&s.state, "odmr:asked.test", "bob@example.test", &["ana@asked.test".to_string()], raw, &Default::default(), true).await.unwrap();
    assert!(!collect(&s, "asked.test", "").await.contains("DATA"));
    assert!(reports().await[1].contains("5.7.30 REQUIRETLS"));
    assert_eq!(s.state.db.held_count("odmr:asked.test").await.unwrap(), 0);
}

#[tokio::test]
async fn held_mails_time_runs_on() {
    let s = server().await;
    s.state.db.create_domain("timed.test", "odmr", "bob@example.test").await.unwrap();
    let reports = || async { filed(&s, "bob@example.test", "INBOX").await.into_iter().map(|m| m.1).collect::<Vec<_>>() };
    let peer = "odmr:timed.test";
    let held = || async { s.state.db.held_count(peer).await.unwrap() };
    let expire = || async { picacho_server::held::expire(&s.state).await.unwrap() };
    // N: reported late once, and still waiting.
    to_ana(&s, "timed.test", "BY=-5;N ENVID=late", "").await;
    to_ana(&s, "timed.test", "BY=-5;N", "NOTIFY=NEVER").await;
    to_ana(&s, "timed.test", "BY=7200;R", "").await;
    expire().await;
    expire().await;
    let r = reports().await;
    assert_eq!(r.len(), 1, "{r:?}");
    assert!(r[0].contains("Action: delayed\r\n") && r[0].contains("Status: 4.4.7\r\n") && r[0].contains("Original-Envelope-Id: late\r\n"), "{}", r[0]);
    assert_eq!(held().await, 3);
    let got = collect(&s, "timed.test", "250-DELIVERBY\r\n").await;
    assert_eq!((got.matches(" BY=-").count(), got.matches(";R").count()), (2, 1), "{got}");
    assert_eq!(held().await, 0);

    // R: returned, and not handed over any more.
    to_ana(&s, "timed.test", "BY=1;R", "").await;
    to_ana(&s, "timed.test", "BY=1;R", "NOTIFY=NEVER").await;
    tokio::time::sleep(std::time::Duration::from_millis(2100)).await;
    assert!(collect(&s, "timed.test", "").await.contains("QUIT"), "nothing to give");
    assert_eq!(held().await, 0);
    let r = reports().await;
    assert_eq!(r.len(), 2, "{r:?}");
    assert!(r[1].contains("Action: failed\r\n") && r[1].contains("Status: 5.4.7\r\n"), "{}", r[1]);

    // In a peer's hands when the time passes: not returned meanwhile.
    to_ana(&s, "timed.test", "BY=5;R", "").await;
    let q = picacho_server::held::take(&s.state, peer, 10).await.unwrap();
    assert_eq!(q.len(), 1);
    tokio::time::sleep(std::time::Duration::from_millis(6100)).await;
    assert!(picacho_server::held::take(&s.state, peer, 10).await.unwrap().is_empty());
    assert_eq!((held().await, reports().await.len()), (1, 2));
    // It never said it took it.
    sqlx::query("UPDATE queue SET next_attempt = 5 WHERE id = $1").bind(q[0].id).execute(&s.state.db.pool).await.unwrap();
    expire().await;
    assert_eq!((held().await, reports().await.len()), (0, 3));
}

#[tokio::test]
async fn relay_peers_are_given_dsn_and_name_refused_classes() {
    let s = server().await;
    let (_, token) = s.state.db.create_peer("home", &["home.test".to_string()]).await.unwrap();
    // As a database from before has it.
    sqlx::query("ALTER TABLE relay_peers DROP COLUMN no_soliciting").execute(&s.state.db.pool).await.unwrap();
    picacho_server::dbx::migrate(&s.state.db, false).await.unwrap();
    s.state.db.create_domain("home.test", "peer", "home").await.unwrap();
    settings(&s, |st| st.relay.accept_downstream = true).await;
    let c = reqwest::Client::new();
    let base = format!("http://{}/api/relay/v1", s.web);
    let pull = async |query: &str| c.get(format!("{base}/pull{query}")).bearer_auth(&token).send().await.unwrap().json::<Value>().await.unwrap()["messages"].take();
    let ack = async |body: Value| assert_eq!(c.post(format!("{base}/ack")).bearer_auth(&token).json(&body).send().await.unwrap().json::<Value>().await.unwrap()["acknowledged"], 1);
    let reports = || async { filed(&s, "bob@example.test", "INBOX").await.into_iter().map(|m| m.1).collect::<Vec<_>>() };
    let submit = async |mail: &str, rcpt: &str| {
        let mut m = Smtp::connect(s.submission).await;
        m.cmd("EHLO c").await;
        m.login("bob@example.test").await;
        for c in [format!("MAIL FROM:<bob@example.test> {mail}"), format!("RCPT TO:<ana@home.test> {rcpt}"), "RCPT TO:<amy@example.test> NOTIFY=FAILURE".into()] {
            assert!(m.cmd(&c).await.starts_with("250"), "{c}");
        }
        assert!(m.data("From: bob@example.test\r\nSubject: hi\r\n\r\nhi").await.starts_with("250"));
    };
    submit("ENVID=q1 BY=7200;R", "NOTIFY=SUCCESS").await;
    let m = pull("").await;
    assert_eq!((&m[0]["dsn"]["envid"], &m[0]["dsn"]["rcpts"]), (&json!("q1"), &json!({"ana@home.test": {"notify": "SUCCESS"}})), "and nobody else's address: {m}");
    assert!((m[0]["dsn"]["by"].as_i64().unwrap() - picacho_server::util::now() - 7200).abs() < 30);
    // A peer that doesn't say it does what's asked is one without DSN.
    ack(json!({"ids": [m[0]["id"]]})).await;
    let r = reports().await;
    assert!(r.len() == 1 && r[0].contains("Action: relayed\r\n") && r[0].contains("Final-Recipient: rfc822; ana@home.test\r\n") && !r[0].contains("amy@"), "{r:?}");
    submit("", "NOTIFY=SUCCESS").await;
    ack(json!({"ids": [pull("").await[0]["id"]], "dsn": true})).await;
    assert_eq!(reports().await.len(), 1, "the peer reports it");
    submit("BY=7200;RT", "").await;
    ack(json!({"ids": [pull("").await[0]["id"]], "dsn": true})).await;
    assert_eq!(reports().await.len(), 2, "traced");

    // The classes it refuses (RFC 3865) are refused here for it.
    let mut m = Smtp::connect(s.smtp).await;
    m.cmd("EHLO far.test").await;
    let ad = "From: x@far.test\r\nSolicitation: net.example:ADV\r\n\r\nbuy";
    assert!(send(&mut m, "x@far.test", "ana@home.test", ad).await.starts_with("250"), "none yet");
    assert_eq!(pull("?no_soliciting=org.example:X,net.example:ADV").await.as_array().unwrap().len(), 1);
    let r = send(&mut m, "x@far.test", "ana@home.test", ad).await;
    assert!(r.starts_with("550 5.7.1 ") && r.ends_with(" SOLICIT=net.example:ADV\r\n"), "{r}");
    assert!(m.cmd("MAIL FROM:<x@far.test> SOLICIT=NET.example:adv").await.starts_with("250"));
    let r = m.cmd("RCPT TO:<ana@home.test>").await;
    assert!(r.starts_with("550 5.7.1 ") && r.ends_with(" SOLICIT=NET.example:adv\r\n"), "{r}");
    assert!(m.cmd("RCPT TO:<bob@example.test>").await.starts_with("250"), "others here take it");
    m.cmd("RSET").await;
    // One answer for both: accepted, and the peer reports it.
    assert!(m.cmd("MAIL FROM:<x@far.test>").await.starts_with("250"));
    for to in ["ana@home.test", "bob@example.test"] {
        assert!(m.cmd(&format!("RCPT TO:<{to}>")).await.starts_with("250"));
    }
    assert!(m.data(ad).await.starts_with("250"));
    let r = picacho_server::cloudflare::ingest(&s.state, "x@far.test", "ana@home.test", ad.as_bytes()).await.unwrap();
    assert!(matches!(r, picacho_server::cloudflare::Ingested::Rejected(why) if why.contains("SOLICIT=net.example:ADV")));
    // Malformed lists and peers that name none refuse nothing.
    for query in ["?no_soliciting=a,,b", ""] {
        pull("?no_soliciting=net.example:ADV").await;
        pull(query).await;
        assert!(send(&mut m, "x@far.test", "ana@home.test", ad).await.starts_with("250"), "{query}");
    }
}

/// A relay peer for home.test that refuses `net.example:ADV`; its token.
async fn refusing_peer(s: &Srv) -> String {
    settings(s, |st| st.relay.accept_downstream = true).await;
    let (_, token) = s.state.db.create_peer("home", &["home.test".to_string()]).await.unwrap();
    s.state.db.create_domain("home.test", "peer", "home").await.unwrap();
    let r = reqwest::Client::new().get(format!("http://{}/api/relay/v1/pull?no_soliciting=net.example:ADV", s.web)).bearer_auth(&token).send().await.unwrap();
    assert!(r.status().is_success());
    token
}

#[tokio::test]
async fn solicitations_a_peer_refuses_arent_sent_to_it() {
    let s = server().await;
    refusing_peer(&s).await;
    let (_, shop) = s.state.db.create_peer("shop", &["shop.test".to_string()]).await.unwrap();
    // From another peer. One that reads refusals is told of each.
    let c = reqwest::Client::new();
    let post = async |to: &[&str], class: &str, refusals: Option<bool>| {
        let mut m = json!({"from": "cy@shop.test", "to": to, "raw": base64::engine::general_purpose::STANDARD.encode(format!("From: cy@shop.test\r\nSolicitation: {class}\r\n\r\nbuy"))});
        if let Some(r) = refusals {
            m["refusals"] = json!(r);
        }
        let r = c.post(format!("http://{}/api/relay/v1/send", s.web)).bearer_auth(&shop).json(&m).send().await.unwrap();
        (r.status().as_u16(), r.json::<Value>().await.unwrap())
    };
    let held = || async { s.state.db.held_count("home").await.unwrap() };
    let bobs = || async { filed(&s, "bob@example.test", "INBOX").await.len() };
    let (st, r) = post(&["Ana@home.test", "bob@example.test"], "net.example:ADV", Some(true)).await;
    assert_eq!((st, &r["refused"]), (200, &json!([{"to": "Ana@home.test", "reply": "550 5.7.1 Solicitations of this class aren't accepted here SOLICIT=net.example:ADV"}])));
    assert_eq!((held().await, bobs().await), (0, 1));
    // One from before: a plain refusal if it's all of them, or none.
    let (st, r) = post(&["ana@home.test"], "net.example:ADV", None).await;
    assert!(st == 403 && r["error"].as_str().unwrap().contains("5.7.1"), "{st} {r}");
    let (st, r) = post(&["ana@home.test", "bob@example.test"], "net.example:ADV", None).await;
    assert_eq!((st, &r["refused"], held().await, bobs().await), (200, &json!([]), 1, 2));
    let (st, r) = post(&["ana@home.test"], "org.example:X", Some(true)).await;
    assert_eq!((st, &r["refused"], held().await), (200, &json!([]), 2), "another class");

    // Over JMAP the whole submission is refused, as for any bad recipient.
    let (j, _) = Jmap::new(&s, "bob@example.test").await;
    let mut i = Imap::login(s.imap, "bob@example.test").await;
    let sent = async |i: &mut Imap, subject: &str, class: &str, to: Value| {
        i.append("INBOX", &format!("From: bob@example.test\r\nSubject: {subject}\r\n{class}\r\nhi\r\n")).await;
        let e = j.one("Email/query", json!({"filter": {"subject": subject}})).await["ids"][0].clone();
        let id = j.one("Identity/get", json!({})).await["list"][0]["id"].clone();
        let r = j.call(json!([["EmailSubmission/set", {"accountId": j.account, "create": {"s": {"identityId": id, "emailId": e, "envelope": {"mailFrom": {"email": "bob@example.test"}, "rcptTo": to}}}}, "0"]])).await;
        r[0][1].clone()
    };
    let to = json!([{"email": "amy@example.test"}, {"email": "ana@home.test"}]);
    let r = sent(&mut i, "sale1", "Solicitation: net.example:ADV\r\n", to.clone()).await;
    assert_eq!((&r["notCreated"]["s"]["type"], &r["notCreated"]["s"]["invalidRecipients"]), (&json!("invalidRecipients"), &json!(["ana@home.test"])), "{r}");
    assert!(filed(&s, "amy@example.test", "INBOX").await.is_empty() && held().await == 2);
    let r = sent(&mut i, "news1", "", to).await;
    assert!(r["created"]["s"].is_object() && held().await == 3, "{r}");
    // Report parameters are checked, as SMTP's are: they go into commands.
    for p in [json!({"NOTIFY": "SUCCESS\r\nDATA"}), json!({"NOTIFY": "NEVER,DELAY"}), json!({"ORCPT": "rfc822;a@b\r\nX: y"}), json!({"ORCPT": "a@b"})] {
        let r = sent(&mut i, "news2", "", json!([{"email": "amy@example.test", "parameters": p}])).await;
        assert_eq!(r["notCreated"]["s"]["type"], "invalidProperties", "{p}: {r}");
    }
}

/// RFC 3461 §5.2.7.
#[tokio::test]
async fn aliases_pass_report_parameters_on() {
    let s = server().await;
    for (alias, to) in [("solo@example.test", "x@far.test"), ("team@example.test", "x@far.test,y@far.test"), ("mixed@example.test", "bob@example.test,z@far.test")] {
        s.state.db.create_alias(alias, to).await.unwrap();
    }
    // What's queued for others, and the reports to the sender.
    let queue = async || {
        let (mut copies, mut reports) = (vec![], vec![]);
        for q in s.state.db.list_queue().await.unwrap() {
            if q.sender.is_empty() {
                reports.push(String::from_utf8(s.state.blobs.get(&q.blob).await.unwrap().to_vec()).unwrap());
            } else {
                copies.extend(q.recipients.iter().map(|r| (r.clone(), picacho_server::outbound::Dsn::from_json(&q.dsn))));
            }
            s.state.db.delete_queue(q.id).await.unwrap();
        }
        (copies, reports)
    };
    let mut m = Smtp::connect(s.smtp).await;
    m.cmd("EHLO near.test").await;
    for (alias, notify, passed, copies, action) in [
        ("solo", "SUCCESS,FAILURE", "FAILURE", 1, "relayed"),
        ("team", "SUCCESS", "NEVER", 2, "expanded"),
        ("team", "NEVER", "NEVER", 2, ""),
        ("mixed", "SUCCESS,DELAY", "DELAY", 1, "delivered"),
    ] {
        for c in ["MAIL FROM:<ed@near.test> RET=HDRS ENVID=e1", &format!("RCPT TO:<{alias}@example.test> NOTIFY={notify} ORCPT=rfc822;{alias}+2Ba@old.test")] {
            let r = m.cmd(c).await;
            assert!(r.starts_with("250"), "{c}: {r}");
        }
        assert!(m.data("From: ed@near.test\r\nSubject: hi\r\n\r\nhi").await.starts_with("250"));
        let (got, reports) = queue().await;
        assert_eq!(got.len(), copies, "{alias}");
        for (r, d) in &got {
            let one = d.rcpt(r);
            assert_eq!((one.notify.as_str(), one.orcpt.as_str(), d.ret.as_str(), d.envid.as_str()), (passed, format!("rfc822;{alias}+a@old.test").as_str(), "HDRS", "e1"), "{alias} {r}");
        }
        assert_eq!(reports.len(), usize::from(!action.is_empty()), "{alias} {notify}");
        for r in reports {
            assert!(r.contains(&format!("Final-Recipient: rfc822; {alias}@example.test\r\nAction: {action}\r\n")) && !r.contains("far.test"), "the sender doesn't learn where it went: {r}");
        }
    }
    let r = m.cmd("MAIL FROM:<ed@near.test>").await;
    assert!(r.starts_with("250"));
    assert!(m.cmd("RCPT TO:<solo@example.test> ORCPT=rfc822;a+0D+0AAction:+20failed").await.starts_with("501"));

    // From people here too.
    let mut m = Smtp::connect(s.submission).await;
    m.cmd("EHLO c").await;
    m.login("amy@example.test").await;
    for c in ["MAIL FROM:<amy@example.test> HOLDFOR=1", "RCPT TO:<team@example.test> NOTIFY=SUCCESS,FAILURE"] {
        assert!(m.cmd(c).await.starts_with("250"), "{c}");
    }
    assert!(m.data("From: amy@example.test\r\nSubject: later\r\n\r\nhi").await.starts_with("250"));
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    assert_eq!(picacho_server::submit::release_due(&s.state).await.unwrap(), 1);
    let (got, _) = queue().await;
    assert!(got.len() == 2 && got.iter().all(|(r, d)| d.rcpt(r).notify == "FAILURE"), "{got:?}");
    let told = filed(&s, "amy@example.test", "INBOX").await;
    assert!(told.len() == 1 && told[0].1.contains("Final-Recipient: rfc822; team@example.test\r\nAction: expanded\r\n"), "{told:?}");
}

// ------------------------------------------------------------ JMAP

struct Jmap {
    base: String,
    user: String,
    c: reqwest::Client,
    account: String,
}

impl Jmap {
    async fn new(s: &Srv, user: &str) -> (Self, Value) {
        let base = format!("http://{}", s.web);
        let c = reqwest::Client::new();
        let session: Value = c.get(format!("{base}/.well-known/jmap")).basic_auth(user, Some(PW)).send().await.unwrap().json().await.unwrap();
        let account = session["primaryAccounts"]["urn:ietf:params:jmap:mail"].as_str().unwrap().to_string();
        (Jmap { base, user: user.into(), c, account }, session)
    }
    async fn call(&self, calls: Value) -> Vec<Value> {
        let using = [
            "urn:ietf:params:jmap:core",
            "urn:ietf:params:jmap:mail",
            "urn:ietf:params:jmap:submission",
            "urn:ietf:params:jmap:calendars",
            "urn:ietf:params:jmap:contacts",
            "urn:ietf:params:jmap:principals",
            "urn:ietf:params:jmap:tasks",
            "urn:ietf:params:jmap:smimeverify",
            "https://www.fastmail.com/dev/maskedemail",
        ];
        let r: Value = self.c.post(format!("{}/jmap/api", self.base)).basic_auth(&self.user, Some(PW)).json(&json!({"using": using, "methodCalls": calls})).send().await.unwrap().json().await.unwrap();
        r["methodResponses"].as_array().cloned().unwrap_or_else(|| panic!("{r}"))
    }
    async fn one(&self, method: &str, mut args: Value) -> Value {
        if !method.starts_with("PushSubscription/") {
            args["accountId"] = json!(self.account);
        }
        let r = self.call(json!([[method, args, "0"]])).await;
        assert_eq!(r[0][0], method, "{}", r[0]);
        r[0][1].clone()
    }
}

#[tokio::test]
async fn jmap_push_subscriptions_with_web_push_encryption() {
    std::env::set_var("PICACHO_PUSH_ALLOW_PRIVATE", "1");
    let s = server().await;
    // A push service that keeps what it's sent.
    type Pushes = std::sync::Arc<parking_lot::Mutex<Vec<(axum::http::HeaderMap, Vec<u8>)>>>;
    let got: Pushes = Default::default();
    let g2 = got.clone();
    let app = axum::Router::new().route(
        "/push",
        axum::routing::post(move |h: axum::http::HeaderMap, b: axum::body::Bytes| {
            let g = g2.clone();
            async move {
                g.lock().push((h, b.to_vec()));
                axum::http::StatusCode::CREATED
            }
        }),
    );
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    let (bob, session) = Jmap::new(&s, "bob@example.test").await;
    let vapid = session["capabilities"]["urn:ietf:params:jmap:webpush-vapid"]["applicationServerKey"].as_str().unwrap().to_string();
    assert_eq!(base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&vapid).unwrap().len(), 65);
    // The app's Web Push keys.
    let rng = ring::rand::SystemRandom::new();
    let ua = ring::agreement::EphemeralPrivateKey::generate(&ring::agreement::ECDH_P256, &rng).unwrap();
    let ua_pub = ua.compute_public_key().unwrap().as_ref().to_vec();
    let auth = [9u8; 16];
    let u = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let r = bob
        .one("PushSubscription/set", json!({"create": {"p": {"deviceClientId": "dev1", "url": format!("http://127.0.0.1:{port}/push"),
            "keys": {"p256dh": u.encode(&ua_pub), "auth": u.encode(auth)}, "types": ["Email", "Mailbox"]}}}))
        .await;
    let id = r["created"]["p"]["id"].as_str().unwrap_or_else(|| panic!("{r}")).to_string();
    // The verification push arrives encrypted (RFC 8291) with VAPID.
    for _ in 0..50 {
        if !got.lock().is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let (h, body) = got.lock()[0].clone();
    assert_eq!(h.get("content-encoding").unwrap(), "aes128gcm");
    assert!(h.get("authorization").unwrap().to_str().unwrap().starts_with("vapid t="));
    let plain = decrypt_push(ua, &ua_pub, &auth, &body);
    let v: Value = serde_json::from_slice(&plain).unwrap();
    assert_eq!(v["@type"], "PushVerification");
    assert_eq!(v["pushSubscriptionId"], id);
    let r = bob.one("PushSubscription/set", json!({"update": {&id: {"verificationCode": "wrong"}}})).await;
    assert!(r["notUpdated"][&id].is_object(), "{r}");
    let r = bob.one("PushSubscription/set", json!({"update": {&id: {"verificationCode": v["verificationCode"]}}})).await;
    assert!(r["updated"].get(&id).is_some(), "{r}");
    let g = bob.one("PushSubscription/get", json!({})).await;
    assert_eq!(g["list"][0]["deviceClientId"], "dev1");
    assert!(g["list"][0].get("keys").is_none(), "keys aren't returned unless asked");
    // A change is pushed as a StateChange (the key was used once: a new one per message).
    got.lock().clear();
    let mut c = Imap::login(s.imap, "bob@example.test").await;
    c.append("INBOX", &msg("pushed", "x")).await;
    for _ in 0..80 {
        if !got.lock().is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(!got.lock().is_empty(), "no StateChange pushed");
    // Calendars shared with Bob: their changes are pushed too, under the
    // owner's account (Amy's share and new event change nothing of Bob's
    // own that this subscription asks for).
    let r = bob.one("PushSubscription/set", json!({"update": {&id: {"types": ["Email", "Mailbox", "CalendarEvent"]}}})).await;
    assert!(r["updated"].get(&id).is_some(), "{r}");
    let (amy, _) = Jmap::new(&s, "amy@example.test").await;
    let pb = format!("P{}", s.state.db.account_by_email("bob@example.test").await.unwrap().unwrap().id);
    let made = amy.one("Calendar/set", json!({"create": {"t": {"name": "Team", "shareWith": {&pb: {"mayReadFreeBusy": true, "mayReadItems": true}}}}})).await;
    let team = made["created"]["t"]["id"].as_str().unwrap_or_else(|| panic!("{made}")).to_string();
    // Let push take in that the account is shared (its first look sets the start).
    tokio::time::sleep(std::time::Duration::from_secs(7)).await;
    got.lock().clear();
    amy.one("CalendarEvent/set", json!({"create": {"e": {"@type": "Event", "title": "Standup", "start": "2026-12-03T09:00:00", "duration": "PT15M", "calendarIds": {&team: true}}}})).await;
    for _ in 0..150 {
        if !got.lock().is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(!got.lock().is_empty(), "no StateChange pushed for the shared calendar");
    let r = bob.one("PushSubscription/set", json!({"destroy": [&id]})).await;
    assert_eq!(r["destroyed"][0], id);
}

/// WebDAV Push as the Picacho app uses it (sync/dav/push.rs).
#[tokio::test]
async fn calendar_changes_are_pushed_over_webdav() {
    std::env::set_var("PICACHO_PUSH_ALLOW_PRIVATE", "1");
    let s = server().await;
    type Told = std::sync::Arc<parking_lot::Mutex<Vec<(String, Vec<u8>)>>>;
    let got: Told = Default::default();
    let g2 = got.clone();
    let app = axum::Router::new().route(
        "/{who}",
        axum::routing::post(move |axum::extract::Path(who): axum::extract::Path<String>, b: axum::body::Bytes| {
            let g = g2.clone();
            async move {
                let gone = who == "gone";
                g.lock().push((who, b.to_vec()));
                if gone { axum::http::StatusCode::GONE } else { axum::http::StatusCode::CREATED }
            }
        }),
    );
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    let http = reqwest::Client::new();
    let web = format!("http://{}", s.web);
    let dav = |method: &str, user: &str, url: String, headers: &[(&str, &str)], body: String| {
        let mut r = http.request(reqwest::Method::from_bytes(method.as_bytes()).unwrap(), url).basic_auth(user, Some("Correct-Horse-9")).body(body);
        for (k, v) in headers {
            r = r.header(*k, *v);
        }
        async move { r.send().await.unwrap() }
    };
    let (bob, amy) = ("bob@example.test", "amy@example.test");
    let cal = format!("{web}/dav/calendars/{bob}/default/");
    let ns = "https://bitfire.at/webdav-push";
    let r = dav("PROPFIND", bob, cal.clone(), &[("Depth", "0")], format!("<D:propfind xmlns:D=\"DAV:\" xmlns:P=\"{ns}\"><D:prop><P:transports/><P:topic/><P:supported-triggers/></D:prop></D:propfind>")).await;
    let props = r.text().await.unwrap();
    assert!(props.contains("web-push") && props.contains("p256ecdsa") && props.contains("content-update") && !props.contains(" 404 "), "{props}");
    let topic = props.split("topic>").nth(1).unwrap().split('<').next().unwrap().to_string();
    let r = dav("OPTIONS", bob, cal.clone(), &[], String::new()).await;
    assert!(r.headers()["dav"].to_str().unwrap().contains("webdav-push"));

    // Keys decrypt one message each here, so each subscription has its own.
    let rng = ring::rand::SystemRandom::new();
    let u = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let key = || {
        let ua = ring::agreement::EphemeralPrivateKey::generate(&ring::agreement::ECDH_P256, &rng).unwrap();
        let public = ua.compute_public_key().unwrap().as_ref().to_vec();
        (ua, public)
    };
    let body = |who: &str, public: &[u8], triggers: &str| {
        format!("<?xml version=\"1.0\" encoding=\"utf-8\"?><P:push-register xmlns:D=\"DAV:\" xmlns:P=\"{ns}\"><P:subscription><P:web-push-subscription><P:push-resource>http://127.0.0.1:{port}/{who}</P:push-resource><P:content-encoding>aes128gcm</P:content-encoding><P:subscription-public-key type=\"p256dh\">{}</P:subscription-public-key><P:auth-secret>{}</P:auth-secret></P:web-push-subscription></P:subscription><P:trigger>{triggers}</P:trigger><P:expires>Fri, 01 Jan 2100 00:00:00 GMT</P:expires></P:push-register>", u.encode(public), u.encode([9u8; 16]))
    };
    const BOTH: &str = "<P:content-update><D:depth>1</D:depth></P:content-update><P:property-update><D:depth>0</D:depth></P:property-update>";
    let xml = [("Content-Type", "application/xml; charset=utf-8")];
    let ((k1, p1), (k2, p2), (_k3, p3)) = (key(), key(), key());
    let r = dav("POST", bob, cal.clone(), &xml, body("one", &p1, BOTH)).await;
    assert_eq!(r.status().as_u16(), 204);
    let at = r.headers()["location"].to_str().unwrap().to_string();
    let until = picacho_server::time::parse_rfc2822(r.headers()["expires"].to_str().unwrap()).unwrap().timestamp().as_second() - picacho_server::time::Utc::now().timestamp();
    assert!((29 * 86400..=30 * 86400).contains(&until), "kept to the server's limit: {until}");
    let r = dav("POST", bob, cal.clone(), &xml, body("one", &p1, BOTH)).await;
    assert_eq!(r.headers()["location"], at.as_str(), "renewed, not registered twice");
    for (who, triggers, why) in [("one", "", "no-supported-trigger"), ("ftp", BOTH, "invalid-subscription")] {
        let b = if who == "ftp" { body(who, &p1, triggers).replace("aes128gcm", "aesgcm") } else { body(who, &p1, triggers) };
        let r = dav("POST", bob, cal.clone(), &xml, b).await;
        assert_eq!(r.status().as_u16(), 403);
        assert!(r.text().await.unwrap().contains(why), "{why}");
    }
    // Amy may follow it once it's shared with her to read.
    let r = dav("POST", amy, cal.clone(), &xml, body("amy", &p2, BOTH)).await;
    assert_eq!(r.status().as_u16(), 403);
    dav("PROPFIND", amy, format!("{web}/dav/calendars/{amy}/"), &[("Depth", "0")], String::new()).await;
    let pid = |e: &'static str| {
        let db = s.state.db.clone();
        async move { db.dav_principal(e).await.unwrap().unwrap() }
    };
    let node = s.state.db.dav_node(pid(bob).await.id, "calendars/default").await.unwrap().unwrap();
    s.state.db.dav_set_grant(node.id, pid(amy).await.id, Some(picacho_server::dav::share::Access::Read)).await.unwrap();
    let r = dav("POST", amy, cal.clone(), &xml, body("amy", &p2, BOTH)).await;
    assert_eq!(r.status().as_u16(), 204, "{}", r.text().await.unwrap());
    let r = dav("POST", bob, cal.clone(), &xml, body("gone", &p3, BOTH)).await;
    assert_eq!(r.status().as_u16(), 204);

    let told = |n: usize| {
        let (st, got) = (s.state.clone(), got.clone());
        async move {
            picacho_server::dav::push::tell(&st).await.unwrap();
            for _ in 0..30 {
                if got.lock().len() >= n && n > 0 {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                if n == 0 && got.lock().is_empty() {
                    continue;
                }
            }
            let mut l = std::mem::take(&mut *got.lock());
            l.sort();
            l
        }
    };
    let ics = |uid: &str| format!("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VEVENT\r\nUID:{uid}\r\nDTSTAMP:20270101T000000Z\r\nDTSTART:20270105T100000Z\r\nSUMMARY:x\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n");
    let put = |uid: &'static str, quiet: Option<String>| {
        let mut h = vec![("Content-Type", "text/calendar".to_string())];
        h.extend(quiet.map(|q| ("Push-Dont-Notify", q)));
        let url = format!("{cal}{uid}.ics");
        let text = ics(uid);
        let dav = &dav;
        async move {
            let h: Vec<(&str, &str)> = h.iter().map(|(k, v)| (*k, v.as_str())).collect();
            assert_eq!(dav("PUT", "bob@example.test", url, &h, text).await.status().as_u16(), 201);
        }
    };
    put("a", None).await;
    let l = told(3).await;
    assert_eq!(l.iter().map(|x| x.0.as_str()).collect::<Vec<_>>(), ["amy", "gone", "one"]);
    let text = String::from_utf8(decrypt_push(k1, &p1, &[9u8; 16], &l[2].1)).unwrap();
    let token = s.state.db.dav_sync_token(node.id).await.unwrap();
    assert!(text.contains("push-message") && text.contains(&topic) && text.contains(&format!("{}-{token}<", node.id)) && !text.contains("property-update"), "{text}");
    // Its own change isn't told to the subscription named; the one that's gone is forgotten.
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    put("b", Some(format!("\"{at}\""))).await;
    let l = told(1).await;
    assert_eq!(l.iter().map(|x| x.0.as_str()).collect::<Vec<_>>(), ["amy"]);
    // A property, and no longer shared with Amy.
    s.state.db.dav_set_grant(node.id, pid(amy).await.id, None).await.unwrap();
    let r = dav("PROPPATCH", bob, cal.clone(), &[], "<D:propertyupdate xmlns:D=\"DAV:\"><D:set><D:prop><D:displayname>Work</D:displayname></D:prop></D:set></D:propertyupdate>".into()).await;
    assert_eq!(r.status().as_u16(), 207);
    let (k4, p4) = key();
    dav("POST", bob, cal.clone(), &xml, body("one", &p4, BOTH)).await;
    let l = told(1).await;
    assert_eq!(l.iter().map(|x| x.0.as_str()).collect::<Vec<_>>(), ["one"]);
    let text = String::from_utf8(decrypt_push(k4, &p4, &[9u8; 16], &l[0].1)).unwrap();
    assert!(text.contains("property-update") && !text.contains("content-update"), "{text}");
    let _ = k2;
    // Removed by whoever made it, once.
    let path = at.replace("http://mx.example.test", &web);
    assert_eq!(dav("DELETE", amy, path.clone(), &[], String::new()).await.status().as_u16(), 404);
    assert_eq!(dav("DELETE", bob, path.clone(), &[], String::new()).await.status().as_u16(), 204);
    assert_eq!(dav("DELETE", bob, path, &[], String::new()).await.status().as_u16(), 404);
    put("c", None).await;
    assert!(told(0).await.is_empty());
}

fn decrypt_push(ua: ring::agreement::EphemeralPrivateKey, ua_pub: &[u8], auth: &[u8], msg: &[u8]) -> Vec<u8> {
    use aes_gcm::aead::{Aead, KeyInit};
    use hmac::{Hmac, Mac};
    let hmac = |k: &[u8], parts: &[&[u8]]| -> Vec<u8> {
        let mut m = <Hmac<sha2::Sha256> as hmac::KeyInit>::new_from_slice(k).unwrap();
        for p in parts {
            m.update(p);
        }
        m.finalize().into_bytes().to_vec()
    };
    let salt = &msg[..16];
    let idlen = msg[20] as usize;
    let as_pub = &msg[21..21 + idlen];
    let ct = &msg[21 + idlen..];
    let ecdh = ring::agreement::agree_ephemeral(ua, &ring::agreement::UnparsedPublicKey::new(&ring::agreement::ECDH_P256, as_pub), |s| s.to_vec()).unwrap();
    let prk_key = hmac(auth, &[&ecdh]);
    let ikm = hmac(&prk_key, &[b"WebPush: info\0", ua_pub, as_pub, &[1]]);
    let prk = hmac(salt, &[&ikm]);
    let cek = hmac(&prk, &[b"Content-Encoding: aes128gcm\0", &[1]]);
    let nonce = hmac(&prk, &[b"Content-Encoding: nonce\0", &[1]]);
    let mut plain = aes_gcm::Aes128Gcm::new_from_slice(&cek[..16]).unwrap().decrypt(<&aes_gcm::Nonce<_>>::try_from(&nonce[..12]).unwrap(), ct).unwrap();
    assert_eq!(plain.pop(), Some(2));
    plain
}

#[tokio::test]
async fn jmap_tasks_masked_addresses_smime_and_sharing() {
    let s = server().await;
    let (bob, session) = Jmap::new(&s, "bob@example.test").await;
    for cap in ["urn:ietf:params:jmap:tasks", "urn:ietf:params:jmap:smimeverify", "https://www.fastmail.com/dev/maskedemail"] {
        assert!(session["capabilities"].get(cap).is_some(), "{cap}");
    }
    // Tasks (JMAP for Tasks) on the CalDAV store.
    let lists = bob.one("TaskList/get", json!({"ids": null})).await;
    let list = lists["list"][0]["id"].as_str().unwrap_or_else(|| panic!("{lists}")).to_string();
    let st = bob.one("Task/get", json!({"ids": []})).await["state"].as_str().unwrap().to_string();
    let r = bob.one("Task/set", json!({"create": {"t": {"taskListIds": {&list: true}, "title": "Buy milk", "due": "2026-12-01T09:00:00", "timeZone": "Europe/Berlin", "progress": "needs-action", "priority": 1, "keywords": {"home": true}}}})).await;
    let task = r["created"]["t"]["id"].as_str().unwrap_or_else(|| panic!("{r}")).to_string();
    let q = bob.one("Task/query", json!({"filter": {"progress": ["needs-action", "in-process"]}})).await;
    assert_eq!(q["ids"], json!([task]));
    let ch = bob.one("Task/changes", json!({"sinceState": st})).await;
    assert_eq!(ch["created"], json!([task]), "{ch}");
    bob.one("Task/set", json!({"update": {&task: {"progress": "completed"}}})).await;
    let g = bob.one("Task/get", json!({"ids": [&task]})).await;
    assert_eq!(g["list"][0]["progress"], "completed");
    assert_eq!(g["list"][0]["keywords"]["home"], true);
    assert!(bob.one("Task/query", json!({"filter": {"progress": ["needs-action"]}})).await["ids"].as_array().unwrap().is_empty());
    // The same task over CalDAV is a VTODO.
    let (_, body) = http(&s, "bob@example.test", "REPORT", "/dav/calendars/bob@example.test/default/", "1", "application/xml", "<C:calendar-query xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:prop><C:calendar-data/></D:prop><C:filter><C:comp-filter name=\"VCALENDAR\"><C:comp-filter name=\"VTODO\"/></C:comp-filter></C:filter></C:calendar-query>").await;
    assert!(body.contains("SUMMARY:Buy milk") && body.contains("STATUS:COMPLETED") && body.contains("PRIORITY:1"), "{body}");

    // Masked addresses: an alias made on demand, delivering to Bob.
    let r = bob.one("MaskedEmail/set", json!({"create": {"m": {"forDomain": "shop.example", "description": "Shop", "emailPrefix": "shop"}}})).await;
    let email = r["created"]["m"]["email"].as_str().unwrap_or_else(|| panic!("{r}")).to_string();
    let mid = r["created"]["m"]["id"].as_str().unwrap().to_string();
    assert!(email.starts_with("shop.") && email.ends_with("@example.test"), "{email}");
    let mut m = Smtp::connect(s.smtp).await;
    m.cmd("EHLO shop.example").await;
    m.cmd("MAIL FROM:<news@shop.example>").await;
    assert!(m.cmd(&format!("RCPT TO:<{email}>")).await.starts_with("250"));
    assert!(m.data(&format!("From: news@shop.example\r\nTo: {email}\r\nSubject: deals\r\n\r\nx")).await.starts_with("250"));
    let g = bob.one("MaskedEmail/get", json!({})).await;
    assert_eq!(g["list"][0]["state"], "enabled", "{g}");
    bob.one("MaskedEmail/set", json!({"update": {&mid: {"state": "deleted"}}})).await;
    m.cmd("MAIL FROM:<news@shop.example>").await;
    assert!(m.cmd(&format!("RCPT TO:<{email}>")).await.starts_with("550"));

    // S/MIME status (RFC 9219): a signature that doesn't check out.
    let mut c = Imap::login(s.imap, "bob@example.test").await;
    c.append("INBOX", "From: amy@example.test\r\nSubject: signed\r\nContent-Type: multipart/signed; protocol=\"application/pkcs7-signature\"; micalg=sha-256; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nhi\r\n--b\r\nContent-Type: application/pkcs7-signature\r\nContent-Transfer-Encoding: base64\r\n\r\nMIIB\r\n--b--\r\n").await;
    let q = bob.one("Email/query", json!({"filter": {"hasSmime": true}})).await;
    let eid = q["ids"][0].as_str().unwrap_or_else(|| panic!("{q}")).to_string();
    let g = bob.one("Email/get", json!({"ids": [&eid], "properties": ["smimeStatus", "smimeErrors", "smimeStatusAtDelivery"]})).await;
    assert_eq!(g["list"][0]["smimeStatus"], "signed/failed", "{g}");
    assert!(g["list"][0]["smimeErrors"].is_array());
    assert!(bob.one("Email/query", json!({"filter": {"hasVerifiedSmime": true}})).await["ids"].as_array().unwrap().is_empty());

    // Sharing (JMAP shareWith / RFC 9670 ShareNotification).
    let amy = s.state.db.account_by_email("amy@example.test").await.unwrap().unwrap();
    let cals = bob.one("Calendar/get", json!({})).await;
    let cal = cals["list"][0]["id"].as_str().unwrap().to_string();
    let r = bob.one("Calendar/set", json!({"update": {&cal: {"shareWith": {format!("P{}", amy.id): {"mayReadItems": true, "mayWriteAll": true}}}}})).await;
    assert!(r["updated"].get(&cal).is_some(), "{r}");
    let g = bob.one("Calendar/get", json!({"ids": [&cal]})).await;
    assert_eq!(g["list"][0]["shareWith"][format!("P{}", amy.id)]["mayWriteAll"], true, "{g}");
    let (amy_j, _) = Jmap::new(&s, "amy@example.test").await;
    let n = amy_j.one("ShareNotification/get", json!({})).await;
    assert_eq!(n["list"][0]["objectType"], "Calendar", "{n}");
    assert_eq!(n["list"][0]["newRights"]["mayWriteAll"], true);
    let nid = n["list"][0]["id"].as_str().unwrap().to_string();
    let r = amy_j.one("ShareNotification/set", json!({"destroy": [&nid]})).await;
    assert_eq!(r["destroyed"][0], nid);
}

/// RFC 8620 5.3: `shareWith/<principal>` (and `.../<right>`) patches change
/// one person's grant and keep the others; `shareWith` itself replaces all.
#[tokio::test]
async fn jmap_share_with_pointer_patches() {
    let s = server().await;
    let d = s.state.db.domain_by_name("example.test").await.unwrap().unwrap();
    let hash = picacho_server::auth::hash_password(PW).unwrap();
    s.state.db.create_account("cy@example.test", d.id, &hash, "Cy", "user", 0).await.unwrap();
    let amy = s.state.db.account_by_email("amy@example.test").await.unwrap().unwrap();
    let cy = s.state.db.account_by_email("cy@example.test").await.unwrap().unwrap();
    let (pa, pc) = (format!("P{}", amy.id), format!("P{}", cy.id));
    let (bob, _) = Jmap::new(&s, "bob@example.test").await;
    let me = s.state.db.account_by_email("bob@example.test").await.unwrap().unwrap();
    for (kind, read, write) in [("Calendar", "mayReadItems", "mayWriteAll"), ("AddressBook", "mayRead", "mayWrite"), ("TaskList", "mayReadItems", "mayWriteAll")] {
        let set = format!("{kind}/set");
        let get = format!("{kind}/get");
        let made = bob.one(&set, json!({"create": {"n": {"name": format!("Shared {kind}")}}})).await;
        let id = made["created"]["n"]["id"].as_str().unwrap_or_else(|| panic!("{made}")).to_string();
        // Shared with no one, shareWith is null: a pointer inside it is refused.
        let r = bob.one(&set, json!({"update": {&id: {format!("shareWith/{pa}"): {read: true}}}})).await;
        assert_eq!(r["notUpdated"][&id]["type"], "invalidPatch", "{kind}: {r}");
        assert!(share_of(&bob, &get, &id).await.is_null());
        // The whole of it, then one more person by pointer.
        let r = bob.one(&set, json!({"update": {&id: {"shareWith": {&pa: {read: true}}}}})).await;
        assert!(r["updated"].get(&id).is_some(), "{kind}: {r}");
        let r = bob.one(&set, json!({"update": {&id: {format!("shareWith/{pc}"): {read: true, write: true}}}})).await;
        assert!(r["updated"].get(&id).is_some(), "{kind}: {r}");
        let sw = share_of(&bob, &get, &id).await;
        assert_eq!(sw[&pa][read], true, "{kind}: {sw}");
        assert_eq!(sw[&pa][write], false, "{kind}: {sw}");
        assert_eq!(sw[&pc][write], true, "{kind}: {sw}");
        // One right by pointer: Amy may write now; Cy's grant stays.
        let r = bob.one(&set, json!({"update": {&id: {format!("shareWith/{pa}/{write}"): true}}})).await;
        assert!(r["updated"].get(&id).is_some(), "{kind}: {r}");
        let sw = share_of(&bob, &get, &id).await;
        assert_eq!(sw[&pa][write], true, "{kind}: {sw}");
        assert_eq!(sw[&pc][write], true, "{kind}: {sw}");
        // A pointer to someone not in it, inside their entry: refused.
        let r = bob.one(&set, json!({"update": {&id: {format!("shareWith/P999999/{read}"): true}}})).await;
        assert_eq!(r["notUpdated"][&id]["type"], "invalidPatch", "{kind}: {r}");
        // Unknown people, wrong types and overlapping pointers change nothing.
        let r = bob.one(&set, json!({"update": {&id: {"shareWith/P999999": {read: true}, format!("shareWith/{pa}"): null}}})).await;
        assert_eq!(r["notUpdated"][&id]["type"], "invalidProperties", "{kind}: {r}");
        let r = bob.one(&set, json!({"update": {&id: {format!("shareWith/{pa}"): true}}})).await;
        assert_eq!(r["notUpdated"][&id]["type"], "invalidProperties", "{kind}: {r}");
        let r = bob.one(&set, json!({"update": {&id: {"shareWith": {}, format!("shareWith/{pa}"): null}}})).await;
        assert_eq!(r["notUpdated"][&id]["type"], "invalidPatch", "{kind}: {r}");
        let r = bob.one(&set, json!({"update": {&id: {"shareWith/P~2": null}}})).await;
        assert_eq!(r["notUpdated"][&id]["type"], "invalidPatch", "{kind}: {r}");
        assert!(share_of(&bob, &get, &id).await[&pa].is_object());
        // One's own entry and absent entries' removal change nothing.
        let r = bob.one(&set, json!({"update": {&id: {format!("shareWith/P{}", me.id): {read: true}, "shareWith/P999999": null}}})).await;
        assert!(r["updated"].get(&id).is_some(), "{kind}: {r}");
        // Taking one away by null leaves the other; other properties apply too.
        let r = bob.one(&set, json!({"update": {&id: {format!("shareWith/{pa}"): null, "name": "Renamed"}}})).await;
        assert!(r["updated"].get(&id).is_some(), "{kind}: {r}");
        let sw = share_of(&bob, &get, &id).await;
        assert!(sw.get(&pa).is_none(), "{kind}: {sw}");
        assert_eq!(sw[&pc][write], true, "{kind}: {sw}");
        let g = bob.one(&get, json!({"ids": [&id], "properties": ["name"]})).await;
        assert_eq!(g["list"][0]["name"], "Renamed", "{kind}: {g}");
        // Rights that give nothing take the grant away.
        let r = bob.one(&set, json!({"update": {&id: {format!("shareWith/{pc}"): {read: false}}}})).await;
        assert!(r["updated"].get(&id).is_some(), "{kind}: {r}");
        assert!(share_of(&bob, &get, &id).await.is_null(), "{kind}");
        // Whole replacement still works, and null clears it.
        bob.one(&set, json!({"update": {&id: {"shareWith": {&pa: {read: true}, &pc: {read: true}}}}})).await;
        let sw = share_of(&bob, &get, &id).await;
        assert!(sw[&pa].is_object() && sw[&pc].is_object(), "{kind}: {sw}");
        bob.one(&set, json!({"update": {&id: {"shareWith": null}}})).await;
        assert!(share_of(&bob, &get, &id).await.is_null(), "{kind}");
    }
    // Amy heard about her grants (ShareNotification), Cy too.
    let (amy_j, _) = Jmap::new(&s, "amy@example.test").await;
    let n = amy_j.one("ShareNotification/get", json!({})).await;
    assert!(n["list"].as_array().unwrap().iter().any(|x| x["objectType"] == "AddressBook"), "{n}");
    // Turned off, sharing can't be changed either way.
    let mut st = (*s.state.settings()).clone();
    st.dav.sharing = false;
    s.state.save_settings(st).await.unwrap();
    let cals = bob.one("Calendar/get", json!({})).await;
    let cal = cals["list"][0]["id"].as_str().unwrap().to_string();
    let r = bob.one("Calendar/set", json!({"update": {&cal: {"shareWith": {&pa: {"mayReadItems": true}}}}})).await;
    assert_eq!(r["notUpdated"][&cal]["type"], "forbidden", "{r}");
}

/// shareWith around the pointer patches: given whole on create it's
/// granted (and the answer says what was), pointers on create and bad
/// entries make nothing, escaped pointers name the same principal, the
/// grants show over CalDAV/CardDAV ACLs, and a sharee can't patch what's
/// shared with them.
#[tokio::test]
async fn jmap_share_with_on_create_escapes_and_sharees() {
    let s = server().await;
    let amy = s.state.db.account_by_email("amy@example.test").await.unwrap().unwrap();
    let pa = format!("P{}", amy.id);
    let (bob, _) = Jmap::new(&s, "bob@example.test").await;
    let (amy_j, _) = Jmap::new(&s, "amy@example.test").await;
    for (kind, read, write, home) in [("Calendar", "mayReadItems", "mayWriteAll", "calendars"), ("AddressBook", "mayRead", "mayWrite", "addressbooks"), ("TaskList", "mayReadItems", "mayWriteAll", "calendars")] {
        let (set, get) = (format!("{kind}/set"), format!("{kind}/get"));
        let before = bob.one(&get, json!({})).await["list"].as_array().unwrap().len();
        // Refused creates make nothing.
        let r = bob.one(&set, json!({"create": {
            "ptr": {"name": "x", format!("shareWith/{pa}"): {read: true}},
            "who": {"name": "x", "shareWith": {"P999999": {read: true}}},
            "type": {"name": "x", "shareWith": {&pa: true}},
            "list": {"name": "x", "shareWith": [&pa]},
        }})).await;
        for k in ["ptr", "who", "type", "list"] {
            assert_eq!(r["notCreated"][k]["type"], "invalidProperties", "{kind} {k}: {r}");
        }
        assert_eq!(bob.one(&get, json!({})).await["list"].as_array().unwrap().len(), before, "{kind}");
        // Shared on create.
        let r = bob.one(&set, json!({"create": {"n": {"name": format!("Team {kind}"), "shareWith": {&pa: {read: true, write: true}}}}})).await;
        let created = &r["created"]["n"];
        let id = created["id"].as_str().unwrap_or_else(|| panic!("{kind}: {r}")).to_string();
        assert_eq!(created["shareWith"][&pa][write], true, "{kind}: the answer says what was granted: {r}");
        let sw = share_of(&bob, &get, &id).await;
        assert_eq!((sw[&pa][read].clone(), sw[&pa][write].clone()), (json!(true), json!(true)), "{kind}: {sw}");
        // ...as a CalDAV/CardDAV ACL, which Amy can use.
        let n = s.state.db.dav_node_by_id(s.state.db.dav_principal("bob@example.test").await.unwrap().unwrap().id, id[1..].parse().unwrap()).await.unwrap().unwrap();
        let coll = format!("/dav/{home}/bob@example.test/{}/", n.path.split('/').nth(1).unwrap());
        let (st, b) = http(&s, "bob@example.test", "PROPFIND", &coll, "0", "application/xml", "<D:propfind xmlns:D=\"DAV:\"><D:prop><D:acl/></D:prop></D:propfind>").await;
        assert!(st == 207 && b.contains("/dav/principals/amy@example.test/") && b.contains("<D:write/>"), "{kind}: {b}");
        assert_eq!(http(&s, "amy@example.test", "PROPFIND", &coll, "0", "application/xml", "").await.0, 207, "{kind}");
        // An escaped pointer (RFC 6901: ~0 and ~1) that unescapes to no one.
        let r = bob.one(&set, json!({"update": {&id: {"shareWith/P~11": {read: true}}}})).await;
        assert_eq!(r["notUpdated"][&id]["type"], "invalidProperties", "{kind}: P/1 isn't a principal: {r}");
        let r = bob.one(&set, json!({"update": {&id: {format!("shareWith/{pa}/{write}"): false}}})).await;
        assert!(r["updated"].get(&id).is_some(), "{kind}: {r}");
        assert_eq!(share_of(&bob, &get, &id).await[&pa][write], false, "{kind}");
        // Amy can't change sharing on Bob's collection, whole or by pointer.
        for patch in [json!({format!("shareWith/{pa}/{write}"): true}), json!({"shareWith": {&pa: {read: true, write: true}}})] {
            let r = amy_j.one(&set, json!({"update": {&id: patch}})).await;
            assert!(r["updated"].get(&id).is_none() && r["notUpdated"][&id].is_object(), "{kind}: {r}");
        }
        assert_eq!(share_of(&bob, &get, &id).await[&pa][write], false, "{kind}");
        // Rights grants here can't give as asked are refused, not widened
        // (mayWriteOwn alone used to give write access) or dropped.
        let own = if kind == "AddressBook" { vec![] } else { vec![json!({read: true, "mayWriteOwn": true}), json!({read: true, "mayRSVP": true})] };
        for rights in own.into_iter().chain([json!({read: true, "mayShare": true}), json!({read: true, "mayDelete": true})]) {
            let r = bob.one(&set, json!({"update": {&id: {format!("shareWith/{pa}"): rights.clone()}}})).await;
            assert_eq!(r["notUpdated"][&id]["type"], "invalidProperties", "{kind} {rights}: {r}");
            let r = bob.one(&set, json!({"create": {"x": {"name": "x", "shareWith": {&pa: rights.clone()}}}})).await;
            assert_eq!(r["notCreated"]["x"]["type"], "invalidProperties", "{kind} {rights}: {r}");
        }
        if kind != "AddressBook" {
            let r = bob.one(&set, json!({"update": {&id: {format!("shareWith/{pa}/mayWriteOwn"): true}}})).await;
            assert_eq!(r["notUpdated"][&id]["type"], "invalidProperties", "{kind}: {r}");
        }
        assert_eq!(share_of(&bob, &get, &id).await[&pa][write], false, "{kind}: still read-only");
        // Reading taken away by pointer: free/busy is what's left of a calendar's grant.
        let r = bob.one(&set, json!({"update": {&id: {format!("shareWith/{pa}/{read}"): false}}})).await;
        assert!(r["updated"].get(&id).is_some(), "{kind}: {r}");
        let sw = share_of(&bob, &get, &id).await;
        if kind == "AddressBook" {
            assert!(sw.is_null(), "{kind}: {sw}");
        } else {
            assert_eq!((sw[&pa][read].clone(), sw[&pa]["mayReadFreeBusy"].clone()), (json!(false), json!(true)), "{kind}: {sw}");
        }
        // Created with an empty shareWith (or rights that give nothing): not shared.
        let r = bob.one(&set, json!({"create": {"e": {"name": "Mine", "shareWith": {}}, "z": {"name": "Mine too", "shareWith": {&pa: {read: false}}}}})).await;
        for k in ["e", "z"] {
            let id = r["created"][k]["id"].as_str().unwrap_or_else(|| panic!("{kind}: {r}")).to_string();
            assert!(r["created"][k]["shareWith"].is_null(), "{kind}: {r}");
            assert!(share_of(&bob, &get, &id).await.is_null(), "{kind}");
        }
    }
    // Sharing turned off: a create that shares is refused, one that doesn't goes ahead.
    let mut st = (*s.state.settings()).clone();
    st.dav.sharing = false;
    s.state.save_settings(st).await.unwrap();
    let r = bob.one("Calendar/set", json!({"create": {"s": {"name": "Shared", "shareWith": {&pa: {"mayReadItems": true}}}, "p": {"name": "Private", "shareWith": null}}})).await;
    assert_eq!(r["notCreated"]["s"]["type"], "forbidden", "{r}");
    assert!(r["created"]["p"]["id"].is_string(), "{r}");
}

/// RFC 8620 5.3: collection creates and updates refuse properties they
/// can't set (unknown ones, or server-set ones changed) instead of
/// ignoring them, and a whole object sent back from /get still goes.
#[tokio::test]
async fn jmap_collection_set_refuses_unknown_properties() {
    let s = server().await;
    let amy = s.state.db.account_by_email("amy@example.test").await.unwrap().unwrap();
    let pa = format!("P{}", amy.id);
    let (bob, _) = Jmap::new(&s, "bob@example.test").await;
    let (amy_j, _) = Jmap::new(&s, "amy@example.test").await;
    for (kind, read) in [("Calendar", "mayReadItems"), ("AddressBook", "mayRead"), ("TaskList", "mayReadItems")] {
        let (set, get) = (format!("{kind}/set"), format!("{kind}/get"));
        let before = bob.one(&get, json!({})).await["list"].as_array().unwrap().len();
        let r = bob.one(&set, json!({"create": {
            "unknown": {"name": "x", "bogus": true},
            "id": {"name": "x", "id": "c1"},
            "rights": {"name": "x", "myRights": {"mayRead": false}},
        }})).await;
        for k in ["unknown", "id", "rights"] {
            assert_eq!(r["notCreated"][k]["type"], "invalidProperties", "{kind} {k}: {r}");
        }
        assert_eq!(r["notCreated"]["unknown"]["properties"], json!(["bogus"]), "{kind}: {r}");
        assert_eq!(bob.one(&get, json!({})).await["list"].as_array().unwrap().len(), before, "{kind}: nothing made");
        // A server-set property saying what it will be is fine.
        let r = bob.one(&set, json!({"create": {"n": {"name": format!("Refusals {kind}"), "isDefault": false}}})).await;
        let id = r["created"]["n"]["id"].as_str().unwrap_or_else(|| panic!("{kind}: {r}")).to_string();
        // Updates: unknown properties and changed server-set ones refuse the
        // whole patch, so the name doesn't change either.
        for patch in [json!({"name": "Changed", "bogus": 1}), json!({"name": "Changed", "isDefault": true}), json!({"name": "Changed", "myRights/mayDelete": false}), json!({"name": "Changed", "id": "x1"})] {
            let r = bob.one(&set, json!({"update": {&id: patch.clone()}})).await;
            assert_eq!(r["notUpdated"][&id]["type"], "invalidProperties", "{kind} {patch}: {r}");
            assert!(r["notUpdated"][&id]["properties"].is_array(), "{kind}: {r}");
        }
        let g = bob.one(&get, json!({"ids": [&id]})).await;
        let mut whole = g["list"][0].as_object().unwrap().clone();
        assert_eq!(whole["name"], format!("Refusals {kind}"), "{kind}");
        // The whole object as /get gave it, renamed: accepted.
        whole.insert("name".into(), json!("Renamed"));
        let r = bob.one(&set, json!({"update": {&id: whole}})).await;
        assert!(r["updated"].get(&id).is_some(), "{kind}: {r}");
        assert_eq!(bob.one(&get, json!({"ids": [&id]})).await["list"][0]["name"], "Renamed", "{kind}");
        // Shared with Amy: in Bob's account she may set her own choices,
        // but unknown properties are refused there too.
        bob.one(&set, json!({"update": {&id: {"shareWith": {&pa: {read: true}}}}})).await;
        let call = |patch: Value| {
            let (set, id, acc) = (set.clone(), id.clone(), bob.account.clone());
            let amy_j = &amy_j;
            async move { amy_j.call(json!([[set, {"accountId": acc, "update": {id: patch}}, "0"]])).await[0][1].clone() }
        };
        let r = call(json!({"isSubscribed": false, "bogus": 1})).await;
        assert_eq!(r["notUpdated"][&id]["type"], "invalidProperties", "{kind}: {r}");
        let r = call(json!({"isSubscribed": false})).await;
        assert!(r["updated"].get(&id).is_some(), "{kind}: {r}");
    }
}

async fn share_of(j: &Jmap, get: &str, id: &str) -> Value {
    j.one(get, json!({"ids": [id], "properties": ["shareWith"]})).await["list"][0]["shareWith"].clone()
}

/// The Picacho app keeps notes as VJOURNALs in VJOURNAL-only calendars
/// made with MKCALENDAR: JMAP Calendars and Tasks leave them out, and
/// writing them logs no CalendarEvent (or Calendar) changes.
#[tokio::test]
async fn jmap_leaves_out_journals_and_notes_calendars() {
    let s = server().await;
    let bob = "bob@example.test";
    let (j, _) = Jmap::new(&s, bob).await;
    let cals = j.one("Calendar/get", json!({})).await;
    let before: Vec<Value> = cals["list"].as_array().unwrap().iter().map(|c| c["id"].clone()).collect();
    let st = cals["state"].as_str().unwrap().to_string();
    let home = format!("/dav/calendars/{bob}");
    let mk = |comps: &str| {
        format!("<C:mkcalendar xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:set><D:prop><D:displayname>x</D:displayname><C:supported-calendar-component-set>{comps}</C:supported-calendar-component-set></D:prop></D:set></C:mkcalendar>")
    };
    let (code, b) = http(&s, bob, "MKCALENDAR", &format!("{home}/notes/"), "", "application/xml", &mk("<C:comp name=\"VJOURNAL\"/>")).await;
    assert_eq!(code, 201, "{b}");
    let (code, b) = http(&s, bob, "MKCALENDAR", &format!("{home}/mixed/"), "", "application/xml", &mk("<C:comp name=\"VEVENT\"/><C:comp name=\"VJOURNAL\"/>")).await;
    assert_eq!(code, 201, "{b}");
    let journal = |uid: &str| format!("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//t//EN\r\nBEGIN:VJOURNAL\r\nUID:{uid}\r\nDTSTAMP:20261101T120000Z\r\nSUMMARY:A note\r\nEND:VJOURNAL\r\nEND:VCALENDAR\r\n");
    assert_eq!(http(&s, bob, "PUT", &format!("{home}/notes/n1.ics"), "", "text/calendar", &journal("n1")).await.0, 201);
    assert_eq!(http(&s, bob, "PUT", &format!("{home}/mixed/n2.ics"), "", "text/calendar", &journal("n2")).await.0, 201);
    assert_eq!(http(&s, bob, "PUT", &format!("{home}/mixed/e1.ics"), "", "text/calendar", EVENT).await.0, 201);

    // Calendar/get: the mixed calendar takes VEVENTs, the notes one doesn't.
    let cals = j.one("Calendar/get", json!({})).await;
    let ids: Vec<Value> = cals["list"].as_array().unwrap().iter().map(|c| c["id"].clone()).collect();
    assert_eq!(ids.len(), before.len() + 1, "{cals}");
    let mixed = ids.iter().find(|i| !before.contains(i)).unwrap().as_str().unwrap().to_string();
    // ...and neither is a task list.
    let lists = j.one("TaskList/get", json!({})).await;
    assert_eq!(lists["list"].as_array().unwrap().len(), 1, "{lists}");
    // Calendar/changes: only the mixed calendar came.
    let ch = j.one("Calendar/changes", json!({"sinceState": st})).await;
    assert_eq!(ch["created"], json!([&mixed]), "{ch}");
    let ch = j.one("TaskList/changes", json!({"sinceState": st})).await;
    assert_eq!(ch["created"], json!([]), "{ch}");

    // CalendarEvent/get and /query: the event only, no journals.
    let evs = j.one("CalendarEvent/get", json!({})).await;
    let list = evs["list"].as_array().unwrap();
    assert_eq!(list.len(), 1, "{evs}");
    assert_eq!(list[0]["title"], "Lunch");
    let event = list[0]["id"].as_str().unwrap().to_string();
    let q = j.one("CalendarEvent/query", json!({})).await;
    assert_eq!(q["ids"], json!([&event]), "{q}");
    assert!(j.one("Task/get", json!({})).await["list"].as_array().unwrap().is_empty());
    // CalendarEvent/changes: the journals were never logged.
    let ch = j.one("CalendarEvent/changes", json!({"sinceState": st})).await;
    assert_eq!(ch["created"], json!([&event]), "{ch}");
    assert_eq!(ch["updated"], json!([]), "{ch}");
    let st = ch["newState"].as_str().unwrap().to_string();

    // Writing (and removing) notes leaves the event log alone.
    assert_eq!(http(&s, bob, "PUT", &format!("{home}/notes/n1.ics"), "", "text/calendar", &journal("n1").replace("A note", "Edited")).await.0, 204);
    assert_eq!(http(&s, bob, "DELETE", &format!("{home}/mixed/n2.ics"), "", "", "").await.0, 204);
    assert_eq!(http(&s, bob, "DELETE", &format!("{home}/notes/"), "", "", "").await.0, 204);
    for m in ["CalendarEvent/changes", "Calendar/changes", "Task/changes", "TaskList/changes"] {
        let ch = j.one(m, json!({"sinceState": st})).await;
        for k in ["created", "updated", "destroyed"] {
            assert_eq!(ch[k], json!([]), "{m} {ch}");
        }
    }

    // An event rewritten as a note is gone from JMAP; written back, it's new again.
    assert_eq!(http(&s, bob, "PUT", &format!("{home}/mixed/e1.ics"), "", "text/calendar", &journal("e1")).await.0, 204);
    let ch = j.one("CalendarEvent/changes", json!({"sinceState": st})).await;
    assert_eq!(ch["destroyed"], json!([&event]), "{ch}");
    assert!(j.one("CalendarEvent/get", json!({"ids": [&event]})).await["notFound"] == json!([&event]));
    let st = ch["newState"].as_str().unwrap().to_string();
    assert_eq!(http(&s, bob, "PUT", &format!("{home}/mixed/e1.ics"), "", "text/calendar", EVENT).await.0, 204);
    let ch = j.one("CalendarEvent/changes", json!({"sinceState": st})).await;
    assert_eq!(ch["created"], json!([&event]), "{ch}");
    assert_eq!(ch["updated"], json!([]), "{ch}");
}

/// The JMAP change log follows DAV moves: a moved calendar is a new one
/// (its old id is destroyed), and an object moved or rebound to where it
/// isn't an event any more is destroyed as one (and created when it comes
/// back). Scheduling messages in the inbox are no CalendarEvents.
#[tokio::test]
async fn jmap_changes_follow_moves_and_skip_the_inbox() {
    let s = server().await;
    let bob = "bob@example.test";
    let (j, _) = Jmap::new(&s, bob).await;
    let home = format!("/dav/calendars/{bob}");
    let state = |m: &'static str| {
        let j = &j;
        async move { j.one(m, json!({"ids": []})).await["state"].as_str().unwrap().to_string() }
    };
    let mv = |from: String, to: String| {
        let s = &s;
        async move { http_h(s, bob, "MOVE", &from, &[("destination", &format!("http://{}{to}", s.web))], "").await.0 }
    };

    // A calendar moved: the old id goes, a new one comes.
    let st = state("Calendar/get").await;
    assert_eq!(http(&s, bob, "MKCALENDAR", &format!("{home}/work/"), "", "", "").await.0, 201);
    let ch = j.one("Calendar/changes", json!({"sinceState": st})).await;
    let old = ch["created"][0].as_str().unwrap_or_else(|| panic!("{ch}")).to_string();
    let st = ch["newState"].as_str().unwrap().to_string();
    assert_eq!(mv(format!("{home}/work/"), format!("{home}/work2/")).await, 201);
    let ch = j.one("Calendar/changes", json!({"sinceState": st})).await;
    assert_eq!(ch["destroyed"], json!([&old]), "{ch}");
    assert_eq!(ch["created"].as_array().unwrap().len(), 1, "{ch}");
    assert_ne!(ch["created"][0], json!(&old));
    let ch = j.one("TaskList/changes", json!({"sinceState": st})).await;
    assert_eq!(ch["destroyed"], json!([format!("l{}", &old[1..])]), "{ch}");

    // A task moved into a VTODO-only list stops being a CalendarEvent...
    let mk = "<C:mkcalendar xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:set><D:prop><C:supported-calendar-component-set><C:comp name=\"VTODO\"/></C:supported-calendar-component-set></D:prop></D:set></C:mkcalendar>";
    assert_eq!(http(&s, bob, "MKCALENDAR", &format!("{home}/todos/"), "", "application/xml", mk).await.0, 201);
    let st = state("CalendarEvent/get").await;
    let todo = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//t//EN\r\nBEGIN:VTODO\r\nUID:t1\r\nDTSTAMP:20261101T120000Z\r\nSUMMARY:Call\r\nEND:VTODO\r\nEND:VCALENDAR\r\n";
    assert_eq!(http(&s, bob, "PUT", &format!("{home}/default/t1.ics"), "", "text/calendar", todo).await.0, 201);
    let ch = j.one("CalendarEvent/changes", json!({"sinceState": st})).await;
    let ev = ch["created"][0].as_str().unwrap_or_else(|| panic!("{ch}")).to_string();
    let task = format!("x{}", &ev[1..]);
    let st = ch["newState"].as_str().unwrap().to_string();
    assert_eq!(mv(format!("{home}/default/t1.ics"), format!("{home}/todos/t1.ics")).await, 201);
    let ch = j.one("CalendarEvent/changes", json!({"sinceState": st})).await;
    assert_eq!(ch["destroyed"], json!([&ev]), "{ch}");
    // ...but stays the same Task.
    let ch = j.one("Task/changes", json!({"sinceState": st})).await;
    assert_eq!(ch["updated"], json!([&task]), "{ch}");
    assert_eq!(ch["destroyed"], json!([]), "{ch}");
    // Rebound into a calendar that takes events, it's one again.
    let st = ch["newState"].as_str().unwrap().to_string();
    let rebind = format!("<D:rebind xmlns:D=\"DAV:\"><D:segment>t1.ics</D:segment><D:href>{home}/todos/t1.ics</D:href></D:rebind>");
    assert_eq!(http(&s, bob, "REBIND", &format!("{home}/default/"), "", "application/xml", &rebind).await.0, 201);
    let ch = j.one("CalendarEvent/changes", json!({"sinceState": st})).await;
    assert_eq!(ch["created"], json!([&ev]), "{ch}");
    assert_eq!(ch["destroyed"], json!([]), "{ch}");
    let ch = j.one("Task/changes", json!({"sinceState": st})).await;
    assert_eq!(ch["destroyed"], json!([]), "{ch}");

    // An invitation: the event in Bob's calendar, the request in his inbox,
    // and only the event in his CalendarEvent changes.
    let mut set = (*s.state.settings()).clone();
    set.dav.server_scheduling = true;
    s.state.save_settings(set).await.unwrap();
    let st = state("CalendarEvent/get").await;
    let invite = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//t//EN\r\nBEGIN:VEVENT\r\nUID:meet-2\r\nDTSTAMP:20261101T000000Z\r\nDTSTART:20261201T100000Z\r\nDURATION:PT1H\r\nSUMMARY:Planning\r\nORGANIZER:mailto:amy@example.test\r\nATTENDEE;PARTSTAT=ACCEPTED:mailto:amy@example.test\r\nATTENDEE;PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:bob@example.test\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
    assert_eq!(http(&s, "amy@example.test", "PUT", "/dav/calendars/amy@example.test/default/meet-2.ics", "", "text/calendar", invite).await.0, 201);
    let (code, body) = http(&s, bob, "PROPFIND", &format!("{home}/inbox/"), "1", "application/xml", "<D:propfind xmlns:D=\"DAV:\"><D:prop><D:getetag/></D:prop></D:propfind>").await;
    assert_eq!(code, 207);
    assert!(body.contains(".ics</D:href>"), "the request is in the inbox: {body}");
    assert_eq!(http(&s, bob, "GET", &format!("{home}/default/meet-2.ics"), "", "", "").await.0, 200);
    let ch = j.one("CalendarEvent/changes", json!({"sinceState": st})).await;
    assert_eq!(ch["created"].as_array().unwrap().len(), 1, "only the calendar's copy: {ch}");
    let g = j.one("CalendarEvent/get", json!({"ids": ch["created"]})).await;
    assert_eq!(g["list"][0]["title"], "Planning", "{g}");
}

/// Journals and notes calendars stay out of reach through JMAP by id too:
/// a notes calendar's id is no Calendar, TaskList or target for new
/// events; a journal's id is no CalendarEvent or Task, and queries and
/// text searches never find one. A calendar for tasks and notes is a task
/// list whose notes stay out of Task/get, /query and /changes.
#[tokio::test]
async fn jmap_journals_by_id_queries_and_task_and_note_lists() {
    let s = server().await;
    let bob = "bob@example.test";
    let (j, _) = Jmap::new(&s, bob).await;
    let home = format!("/dav/calendars/{bob}");
    let st = j.one("Calendar/get", json!({})).await["state"].as_str().unwrap().to_string();
    let mk = |comps: &str| {
        format!("<C:mkcalendar xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:set><D:prop><D:displayname>x</D:displayname><C:supported-calendar-component-set>{comps}</C:supported-calendar-component-set></D:prop></D:set></C:mkcalendar>")
    };
    assert_eq!(http(&s, bob, "MKCALENDAR", &format!("{home}/notes/"), "", "application/xml", &mk("<C:comp name=\"VJOURNAL\"/>")).await.0, 201);
    assert_eq!(http(&s, bob, "MKCALENDAR", &format!("{home}/todo/"), "", "application/xml", &mk("<C:comp name=\"VTODO\"/><C:comp name=\"VJOURNAL\"/>")).await.0, 201);
    let journal = |uid: &str| format!("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//t//EN\r\nBEGIN:VJOURNAL\r\nUID:{uid}\r\nDTSTAMP:20261101T120000Z\r\nDTSTART:20261124T090000Z\r\nSUMMARY:Lunch notes\r\nEND:VJOURNAL\r\nEND:VCALENDAR\r\n");
    let todo = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//t//EN\r\nBEGIN:VTODO\r\nUID:t1\r\nDTSTAMP:20261101T120000Z\r\nSUMMARY:Lunch shopping\r\nEND:VTODO\r\nEND:VCALENDAR\r\n";
    assert_eq!(http(&s, bob, "PUT", &format!("{home}/notes/n1.ics"), "", "text/calendar", &journal("n1")).await.0, 201);
    assert_eq!(http(&s, bob, "PUT", &format!("{home}/todo/n2.ics"), "", "text/calendar", &journal("n2")).await.0, 201);
    assert_eq!(http(&s, bob, "PUT", &format!("{home}/todo/t1.ics"), "", "text/calendar", todo).await.0, 201);
    assert_eq!(http(&s, bob, "PUT", &format!("{home}/default/e1.ics"), "", "text/calendar", EVENT).await.0, 201);
    let pid = s.state.db.dav_principal(bob).await.unwrap().unwrap().id;
    let node = |path: &str| {
        let state = s.state.clone();
        let path = path.to_string();
        async move { state.db.dav_node(pid, &path).await.unwrap().unwrap().id }
    };
    let (notes, todo_list, n1, n2) = (node("calendars/notes").await, node("calendars/todo").await, node("calendars/notes/n1.ics").await, node("calendars/todo/n2.ics").await);

    // The notes calendar by id: no Calendar, no TaskList, not to be changed.
    let (cal_id, list_id) = (format!("c{notes}"), format!("l{notes}"));
    assert_eq!(j.one("Calendar/get", json!({"ids": [&cal_id]})).await["notFound"], json!([&cal_id]));
    assert_eq!(j.one("TaskList/get", json!({"ids": [&list_id]})).await["notFound"], json!([&list_id]));
    let r = j.one("Calendar/set", json!({"update": {&cal_id: {"name": "Mine now"}}, "destroy": [&cal_id]})).await;
    assert_eq!(r["notUpdated"][&cal_id]["type"], "notFound", "{r}");
    assert_eq!(r["notDestroyed"][&cal_id]["type"], "notFound", "{r}");
    assert_eq!(http(&s, bob, "GET", &format!("{home}/notes/n1.ics"), "", "", "").await.0, 200, "the notes are still there");
    let r = j.one("CalendarEvent/set", json!({"create": {"e": {"calendarIds": {&cal_id: true}, "title": "Sneaked in", "start": "2026-11-24T09:00:00", "duration": "PT1H"}}})).await;
    assert!(r["created"].get("e").is_none() && r["notCreated"]["e"].is_object(), "{r}");
    let r = j.one("Task/set", json!({"create": {"t": {"taskListIds": {&list_id: true}, "title": "Sneaked in"}}})).await;
    assert!(r["created"].get("t").is_none() && r["notCreated"]["t"].is_object(), "{r}");

    // Journals by id: neither events nor tasks, and not to be changed.
    for n in [n1, n2] {
        let (ev, task) = (format!("v{n}"), format!("x{n}"));
        assert_eq!(j.one("CalendarEvent/get", json!({"ids": [&ev]})).await["notFound"], json!([&ev]));
        assert_eq!(j.one("Task/get", json!({"ids": [&task]})).await["notFound"], json!([&task]));
        let r = j.one("CalendarEvent/set", json!({"update": {&ev: {"title": "x"}}, "destroy": [&ev]})).await;
        assert_eq!(r["notUpdated"][&ev]["type"], "notFound", "{r}");
        assert_eq!(r["notDestroyed"][&ev]["type"], "notFound", "{r}");
        let r = j.one("Task/set", json!({"destroy": [&task]})).await;
        assert_eq!(r["notDestroyed"][&task]["type"], "notFound", "{r}");
    }
    assert_eq!(http(&s, bob, "GET", &format!("{home}/todo/n2.ics"), "", "", "").await.0, 200);

    // Searches: "lunch" is in the event, the task and both notes.
    let q = j.one("CalendarEvent/query", json!({"filter": {"text": "lunch"}})).await;
    assert_eq!(q["ids"].as_array().unwrap().len(), 1, "the event only: {q}");
    let q = j.one("Task/query", json!({"filter": {"text": "lunch"}})).await;
    assert_eq!(q["ids"], json!([format!("x{}", node("calendars/todo/t1.ics").await)]), "the task only: {q}");
    let q = j.one("Task/query", json!({"filter": {"inTaskList": format!("l{todo_list}")}})).await;
    assert_eq!(q["ids"].as_array().unwrap().len(), 1, "{q}");

    // The task-and-notes calendar is a task list (not a calendar), with one task.
    let lists = j.one("TaskList/get", json!({})).await;
    assert!(lists["list"].as_array().unwrap().iter().any(|l| l["id"] == format!("l{todo_list}")), "{lists}");
    assert_eq!(j.one("Calendar/get", json!({"ids": [format!("c{todo_list}")]})).await["notFound"], json!([format!("c{todo_list}")]));
    let tasks = j.one("Task/get", json!({})).await;
    assert_eq!(tasks["list"].as_array().unwrap().len(), 1, "{tasks}");
    assert_eq!(tasks["list"][0]["title"], "Lunch shopping");
    let ch = j.one("Task/changes", json!({"sinceState": st})).await;
    assert_eq!(ch["created"].as_array().unwrap().len(), 1, "the task, not the note: {ch}");
    let st = ch["newState"].as_str().unwrap().to_string();
    assert_eq!(http(&s, bob, "PUT", &format!("{home}/todo/n2.ics"), "", "text/calendar", &journal("n2").replace("Lunch notes", "More notes")).await.0, 204);
    let ch = j.one("Task/changes", json!({"sinceState": st})).await;
    assert_eq!((ch["created"].clone(), ch["updated"].clone()), (json!([]), json!([])), "{ch}");
}

// ------------------------------------------------------------ DAV

async fn http(s: &Srv, user: &str, method: &str, path: &str, depth: &str, ctype: &str, body: &str) -> (u16, String) {
    let (st, _, b) = http_h(s, user, method, path, &[("depth", depth), ("content-type", ctype)], body).await;
    (st, b)
}

async fn http_h(s: &Srv, user: &str, method: &str, path: &str, headers: &[(&str, &str)], body: &str) -> (u16, reqwest::header::HeaderMap, String) {
    let mut r = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
        .request(method.parse().unwrap(), format!("http://{}{path}", s.web))
        .basic_auth(user, Some(PW))
        .body(body.to_string());
    for (k, v) in headers {
        if !v.is_empty() {
            r = r.header(*k, *v);
        }
    }
    let r = r.send().await.unwrap();
    let st = r.status().as_u16();
    let h = r.headers().clone();
    (st, h, r.text().await.unwrap())
}

const EVENT: &str = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//t//EN\r\nBEGIN:VEVENT\r\nUID:e1\r\nDTSTAMP:20261101T120000Z\r\nDTSTART:20261124T090000Z\r\nDTEND:20261124T100000Z\r\nSUMMARY:Lunch\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";

#[tokio::test]
async fn dav_sharing_acl_and_discovery() {
    let s = server().await;
    let bob = "bob@example.test";
    let amy = "amy@example.test";
    // Both have DAV homes.
    http(&s, amy, "PROPFIND", &format!("/dav/calendars/{amy}/"), "0", "application/xml", "").await;
    let (st, _) = http(&s, bob, "PUT", &format!("/dav/calendars/{bob}/default/e1.ics"), "", "text/calendar", EVENT).await;
    assert_eq!(st, 201);
    // Amy can't see Bob's calendar yet.
    let (st, _) = http(&s, amy, "PROPFIND", &format!("/dav/calendars/{bob}/default/"), "1", "application/xml", "").await;
    assert_eq!(st, 403);
    // Bob shares it (RFC 3744 ACL): read and write.
    let acl = format!("<D:acl xmlns:D=\"DAV:\"><D:ace><D:principal><D:href>/dav/principals/{amy}/</D:href></D:principal><D:grant><D:privilege><D:read/></D:privilege><D:privilege><D:write/></D:privilege></D:grant></D:ace></D:acl>");
    let (st, b) = http(&s, bob, "ACL", &format!("/dav/calendars/{bob}/default/"), "", "application/xml", &acl).await;
    assert_eq!(st, 200, "{b}");
    let deny = format!("<D:acl xmlns:D=\"DAV:\"><D:ace><D:principal><D:href>/dav/principals/{amy}/</D:href></D:principal><D:deny><D:privilege><D:read/></D:privilege></D:deny></D:ace></D:acl>");
    let (st, b) = http(&s, bob, "ACL", &format!("/dav/calendars/{bob}/default/"), "", "application/xml", &deny).await;
    assert!(st == 403 && b.contains("grant-only"), "{b}");
    let (_, b) = http(&s, bob, "PROPFIND", &format!("/dav/calendars/{bob}/default/"), "0", "application/xml", "<D:propfind xmlns:D=\"DAV:\"><D:prop><D:acl/></D:prop></D:propfind>").await;
    assert!(b.contains(&format!("/dav/principals/{amy}/")) && b.contains("<D:write/>"), "{b}");
    let (_, b) = http(&s, bob, "REPORT", &format!("/dav/calendars/{bob}/default/"), "0", "application/xml", "<D:acl-principal-prop-set xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:prop><D:displayname/><C:calendar-user-address-set/></D:prop></D:acl-principal-prop-set>").await;
    assert!(b.contains("Amy") && b.contains(&format!("mailto:{amy}")), "{b}");
    // Amy finds it through her calendar-home-set, and reads and writes it.
    let (_, b) = http(&s, amy, "PROPFIND", &format!("/dav/principals/{amy}/"), "0", "application/xml", "<D:propfind xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:prop><C:calendar-home-set/></D:prop></D:propfind>").await;
    assert!(b.contains(&format!("/dav/calendars/{bob}/")), "{b}");
    let (st, b) = http(&s, amy, "PROPFIND", &format!("/dav/calendars/{bob}/"), "1", "application/xml", "<D:propfind xmlns:D=\"DAV:\"><D:prop><D:current-user-privilege-set/><D:current-user-principal/></D:prop></D:propfind>").await;
    assert_eq!(st, 207);
    assert!(b.contains("/default/") && b.contains("<D:write/>") && b.contains(&format!("/dav/principals/{amy}/")), "{b}");
    let (st, b) = http(&s, amy, "GET", &format!("/dav/calendars/{bob}/default/e1.ics"), "", "", "").await;
    assert!(st == 200 && b.contains("SUMMARY:Lunch"));
    let (st, _) = http(&s, amy, "PUT", &format!("/dav/calendars/{bob}/default/e2.ics"), "", "text/calendar", &EVENT.replace("UID:e1", "UID:e2")).await;
    assert_eq!(st, 201);
    let (st, _) = http(&s, amy, "DELETE", &format!("/dav/calendars/{bob}/default/"), "", "", "").await;
    assert_eq!(st, 204);
    let (st, b) = http(&s, bob, "GET", &format!("/dav/calendars/{bob}/default/e2.ics"), "", "", "").await;
    assert!(st == 200 && b.contains("UID:e2"), "deleting what's shared with her is leaving it: {st}");
    assert_eq!(http(&s, amy, "GET", &format!("/dav/calendars/{bob}/default/e1.ics"), "", "", "").await.0, 403);
    http(&s, bob, "ACL", &format!("/dav/calendars/{bob}/default/"), "", "application/xml", &acl).await;
    // Bob is told (CalendarEventNotification).
    let (bobj, _) = Jmap::new(&s, bob).await;
    let n = bobj.one("CalendarEventNotification/get", json!({})).await;
    assert_eq!(n["list"][0]["type"], "created", "{n}");
    assert_eq!(n["list"][0]["changedBy"]["email"], amy);
    // Read-only: no writes.
    let ro = format!("<D:acl xmlns:D=\"DAV:\"><D:ace><D:principal><D:href>/dav/principals/{amy}/</D:href></D:principal><D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace></D:acl>");
    http(&s, bob, "ACL", &format!("/dav/calendars/{bob}/default/"), "", "application/xml", &ro).await;
    let (st, _) = http(&s, amy, "PUT", &format!("/dav/calendars/{bob}/default/e3.ics"), "", "text/calendar", &EVENT.replace("UID:e1", "UID:e3")).await;
    assert_eq!(st, 403);
    // Free/busy only: the calendar isn't listed, but free-busy answers.
    let fb = format!("<D:acl xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:ace><D:principal><D:href>/dav/principals/{amy}/</D:href></D:principal><D:grant><D:privilege><C:read-free-busy/></D:privilege></D:grant></D:ace></D:acl>");
    http(&s, bob, "ACL", &format!("/dav/calendars/{bob}/default/"), "", "application/xml", &fb).await;
    let (st, _) = http(&s, amy, "GET", &format!("/dav/calendars/{bob}/default/e1.ics"), "", "", "").await;
    assert_eq!(st, 403);
    let (st, b) = http(&s, amy, "REPORT", &format!("/dav/calendars/{bob}/default/"), "1", "application/xml", "<C:free-busy-query xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><C:time-range start=\"20261124T000000Z\" end=\"20261125T000000Z\"/></C:free-busy-query>").await;
    assert!(st == 200 && b.contains("FREEBUSY:20261124T090000Z/20261124T100000Z"), "{b}");
    // Nothing else passes by naming that report.
    for name in ["calendar-query", "calendar-multiget"] {
        let sly = format!("<C:{name} xmlns:C=\"urn:ietf:params:xml:ns:caldav\" xmlns:D=\"DAV:\"><!-- free-busy-query --><D:prop><C:calendar-data/></D:prop><D:href>/dav/calendars/{bob}/default/e1.ics</D:href><C:filter><C:comp-filter name=\"VCALENDAR\"/></C:filter></C:{name}>");
        let (st, b) = http(&s, amy, "REPORT", &format!("/dav/calendars/{bob}/default/"), "1", "application/xml", &sly).await;
        assert!(st == 403 && !b.contains("VEVENT"), "{name}: {b}");
    }
    let (_, b) = http(&s, amy, "PROPFIND", &format!("/dav/calendars/{bob}/default/"), "1", "application/xml", "<D:propfind xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:prop><C:calendar-data/></D:prop></D:propfind>").await;
    assert!(!b.contains("VEVENT"), "{b}");
    // Unshared.
    http(&s, bob, "ACL", &format!("/dav/calendars/{bob}/default/"), "", "application/xml", "<D:acl xmlns:D=\"DAV:\"/>").await;
    let (st, _) = http(&s, amy, "REPORT", &format!("/dav/calendars/{bob}/default/"), "1", "application/xml", "<C:free-busy-query xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><C:time-range start=\"20261124T000000Z\" end=\"20261125T000000Z\"/></C:free-busy-query>").await;
    assert_eq!(st, 403);
}

#[tokio::test]
async fn dav_writes_schedule_tag_prefer_add_member_and_rebind() {
    let s = server().await;
    let bob = "bob@example.test";
    let path = format!("/dav/calendars/{bob}/default/e1.ics");
    let (st, h, _) = http_h(&s, bob, "PUT", &path, &[("content-type", "text/calendar"), ("prefer", "return=representation")], EVENT).await;
    assert_eq!(st, 201);
    let tag = h.get("schedule-tag").unwrap().to_str().unwrap().to_string();
    assert!(h.get("content-location").is_some() && h.get("preference-applied").unwrap() == "return=representation");
    // If-Schedule-Tag-Match (RFC 6638 8.3).
    let (st, _, _) = http_h(&s, bob, "PUT", &path, &[("content-type", "text/calendar"), ("if-schedule-tag-match", "\"nope\"")], EVENT).await;
    assert_eq!(st, 412);
    let (st, h, _) = http_h(&s, bob, "PUT", &path, &[("content-type", "text/calendar"), ("if-schedule-tag-match", &tag)], &EVENT.replace("Lunch", "Brunch")).await;
    assert_eq!(st, 204);
    assert_ne!(h.get("schedule-tag").unwrap().to_str().unwrap(), tag);
    // Prefer: return=minimal leaves out properties not found (RFC 8144).
    let body = "<D:propfind xmlns:D=\"DAV:\"><D:prop><D:getetag/><D:nonexistent/></D:prop></D:propfind>";
    let (_, h, b) = http_h(&s, bob, "PROPFIND", &path, &[("depth", "0"), ("prefer", "return=minimal")], body).await;
    assert!(b.contains("getetag") && !b.contains("nonexistent") && h.get("preference-applied").is_some(), "{b}");
    let (_, _, b) = http_h(&s, bob, "PROPFIND", &format!("/dav/calendars/{bob}/default/"), &[("depth", "1"), ("prefer", "depth-noroot")], body).await;
    assert!(!b.contains(&format!("<D:href>/dav/calendars/{bob}/default/</D:href>")), "{b}");
    // add-member (RFC 5995).
    let (_, b) = http(&s, bob, "PROPFIND", &format!("/dav/calendars/{bob}/default/"), "0", "application/xml", "<D:propfind xmlns:D=\"DAV:\"><D:prop><D:add-member/></D:prop></D:propfind>").await;
    let am = b.split("<D:add-member><D:href>").nth(1).unwrap().split('<').next().unwrap().to_string();
    let (st, h, _) = http_h(&s, bob, "POST", &am, &[("content-type", "text/calendar")], &EVENT.replace("UID:e1", "UID:e9")).await;
    assert_eq!(st, 201);
    let loc = h.get("location").unwrap().to_str().unwrap().to_string();
    assert!(loc.ends_with(".ics"));
    let (st, _) = http(&s, bob, "GET", &loc, "", "", "").await;
    assert_eq!(st, 200);
    assert!(h.get("preference-applied").is_none() && h.get("content-location").is_none());
    assert!(h.get_all("vary").iter().any(|v| v == "Prefer"));
    // add-member with Prefer: return=representation sends back the stored
    // resource and says so (RFC 8144 3.2, RFC 7240 3).
    let (st, h, b) = http_h(&s, bob, "POST", &am, &[("content-type", "text/calendar"), ("prefer", "return=representation")], &EVENT.replace("UID:e1", "UID:e10")).await;
    assert_eq!(st, 201);
    assert!(b.contains("UID:e10"), "{b}");
    assert_eq!(h.get("preference-applied").unwrap(), "return=representation");
    assert_eq!(h.get("content-location").unwrap(), h.get("location").unwrap());
    assert!(h.get_all("vary").iter().any(|v| v == "Prefer"));
    // REBIND (RFC 5842): moved to another calendar under a new name.
    http(&s, bob, "MKCALENDAR", &format!("/dav/calendars/{bob}/work/"), "", "", "").await;
    let (st, _) = http(&s, bob, "OPTIONS", &format!("/dav/calendars/{bob}/"), "", "", "").await;
    assert_eq!(st, 200);
    let rebind = format!("<D:rebind xmlns:D=\"DAV:\"><D:segment>moved.ics</D:segment><D:href>{path}</D:href></D:rebind>");
    let (st, _) = http(&s, bob, "REBIND", &format!("/dav/calendars/{bob}/work/"), "", "application/xml", &rebind).await;
    assert_eq!(st, 201);
    assert_eq!(http(&s, bob, "GET", &path, "", "", "").await.0, 404);
    assert_eq!(http(&s, bob, "GET", &format!("/dav/calendars/{bob}/work/moved.ics"), "", "", "").await.0, 200);
    let unbind = "<D:unbind xmlns:D=\"DAV:\"><D:segment>moved.ics</D:segment></D:unbind>";
    assert_eq!(http(&s, bob, "UNBIND", &format!("/dav/calendars/{bob}/work/"), "", "application/xml", unbind).await.0, 200);
    let bind = format!("<D:bind xmlns:D=\"DAV:\"><D:segment>x.ics</D:segment><D:href>{loc}</D:href></D:bind>");
    // BIND: the same event in a second calendar (more in tests/dav_bind.rs).
    assert_eq!(http(&s, bob, "BIND", &format!("/dav/calendars/{bob}/work/"), "", "application/xml", &bind).await.0, 201);
    assert_eq!(http(&s, bob, "GET", &format!("/dav/calendars/{bob}/work/x.ics"), "", "", "").await.0, 200);
}

/// An event's calendarIds, sorted.
async fn calendar_ids(j: &Jmap, id: &str) -> Vec<String> {
    let g = j.one("CalendarEvent/get", json!({"ids": [id], "properties": ["calendarIds"]})).await;
    let mut v: Vec<String> = g["list"][0]["calendarIds"].as_object().map(|m| m.keys().cloned().collect()).unwrap_or_default();
    v.sort();
    v
}

/// A resource bound into several collections (RFC 5842) is one JMAP
/// object whose calendarIds (taskListIds, addressBookIds) name them all,
/// under one id however it's bound, moved or unbound. Changing that map
/// over JMAP binds and unbinds: the DAV:resource-id stays, and the change
/// log says updated, not created or destroyed, until the last binding goes.
#[tokio::test]
async fn jmap_objects_in_several_collections_are_bindings() {
    let s = server().await;
    let bob = "bob@example.test";
    let (j, _) = Jmap::new(&s, bob).await;
    let cal = |n: &str| format!("/dav/calendars/{bob}/{n}/");
    let home_e1 = format!("{}e1.ics", cal("default"));
    assert_eq!(http(&s, bob, "PUT", &home_e1, "", "text/calendar", EVENT).await.0, 201);
    let mk = "<C:mkcalendar xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:set><D:prop><C:supported-calendar-component-set><C:comp name=\"VEVENT\"/></C:supported-calendar-component-set></D:prop></D:set></C:mkcalendar>";
    for c in ["work", "side"] {
        assert_eq!(http(&s, bob, "MKCALENDAR", &cal(c), "", "application/xml", mk).await.0, 201);
    }
    let pid = s.state.db.dav_principal(bob).await.unwrap().unwrap().id;
    let cid = |n: &'static str| {
        let st = s.state.clone();
        async move { format!("c{}", st.db.dav_node(pid, &format!("calendars/{n}")).await.unwrap().unwrap().id) }
    };
    let (default, work, side) = (cid("default").await, cid("work").await, cid("side").await);
    let evs = j.one("CalendarEvent/get", json!({})).await;
    let id = evs["list"][0]["id"].as_str().unwrap().to_string();
    let st = evs["state"].as_str().unwrap().to_string();
    let sr = &s;
    let rid = |path: String| async move {
        let (_, b) = http(sr, bob, "PROPFIND", &path, "0", "application/xml", "<D:propfind xmlns:D=\"DAV:\"><D:prop><D:resource-id/></D:prop></D:propfind>").await;
        b.split("<D:resource-id><D:href>").nth(1).map(|r| r.split('<').next().unwrap().to_string())
    };
    let resource = rid(home_e1.clone()).await.unwrap();
    let sorted = |mut v: Vec<&String>| {
        v.sort();
        v.into_iter().cloned().collect::<Vec<_>>()
    };

    // BIND over DAV: still one event, now in two calendars, updated.
    let bind = format!("<D:bind xmlns:D=\"DAV:\"><D:segment>also.ics</D:segment><D:href>{home_e1}</D:href></D:bind>");
    assert_eq!(http(&s, bob, "BIND", &cal("work"), "", "application/xml", &bind).await.0, 201);
    let evs = j.one("CalendarEvent/get", json!({})).await;
    assert_eq!(evs["list"].as_array().unwrap().len(), 1, "{evs}");
    assert_eq!(evs["list"][0]["id"], id.as_str());
    assert_eq!(calendar_ids(&j, &id).await, sorted(vec![&default, &work]));
    let ch = j.one("CalendarEvent/changes", json!({"sinceState": st})).await;
    assert_eq!((ch["created"].clone(), ch["updated"].clone()), (json!([]), json!([&id])), "{ch}");
    let q = j.one("CalendarEvent/query", json!({"filter": {"inCalendar": &work}})).await;
    assert_eq!(q["ids"], json!([&id]), "{q}");
    let st = ch["newState"].as_str().unwrap().to_string();

    // calendarIds over JMAP: a third calendar is a binding there.
    let r = j.one("CalendarEvent/set", json!({"update": {&id: {format!("calendarIds/{side}"): true}}})).await;
    assert!(r["updated"].get(&id).is_some_and(|v| v.is_null()), "{r}");
    assert_eq!(calendar_ids(&j, &id).await, sorted(vec![&default, &work, &side]));
    let (st_code, b) = http(&s, bob, "GET", &format!("{}e1.ics", cal("side")), "", "", "").await;
    assert!(st_code == 200 && b.contains("SUMMARY:Lunch"), "{b}");
    assert_eq!(rid(format!("{}e1.ics", cal("side"))).await.as_deref(), Some(resource.as_str()));
    // Out of the first calendar: unbound there, kept in the others; a
    // change of the title through JMAP shows in every binding.
    let r = j.one("CalendarEvent/set", json!({"update": {&id: {format!("calendarIds/{default}"): null, "title": "Brunch"}}})).await;
    assert!(r["updated"].get(&id).is_some(), "{r}");
    assert_eq!(http(&s, bob, "GET", &home_e1, "", "", "").await.0, 404);
    for p in [format!("{}also.ics", cal("work")), format!("{}e1.ics", cal("side"))] {
        let (code, b) = http(&s, bob, "GET", &p, "", "", "").await;
        assert!(code == 200 && b.contains("SUMMARY:Brunch"), "{p}: {b}");
    }
    // A move (the whole map replaced): same id, same resource.
    let r = j.one("CalendarEvent/set", json!({"update": {&id: {"calendarIds": {&default: true}}}})).await;
    assert!(r["updated"].get(&id).is_some_and(|v| v.is_null()), "the id doesn't change: {r}");
    assert_eq!(calendar_ids(&j, &id).await, vec![default.clone()]);
    let back = http(&s, bob, "PROPFIND", &cal("default"), "1", "application/xml", "<D:propfind xmlns:D=\"DAV:\"><D:prop><D:resource-id/></D:prop></D:propfind>").await.1;
    assert!(back.contains(&resource), "{back}");
    let ch = j.one("CalendarEvent/changes", json!({"sinceState": st})).await;
    assert_eq!((ch["created"].clone(), ch["updated"].clone(), ch["destroyed"].clone()), (json!([]), json!([&id]), json!([])), "{ch}");

    // Refused: nothing changes. Empty, false, unknown, a calendar holding the UID already.
    let other = EVENT.replace("UID:e1", "UID:clash");
    assert_eq!(http(&s, bob, "PUT", &format!("{}clash.ics", cal("work")), "", "text/calendar", &other).await.0, 201);
    let r = j.one("CalendarEvent/set", json!({"create": {"c": {"calendarIds": {&default: true}, "uid": "clash", "title": "x", "start": "2026-11-24T09:00:00", "duration": "PT1H"}}})).await;
    let clash = r["created"]["c"]["id"].as_str().unwrap_or_else(|| panic!("{r}")).to_string();
    for patch in [json!({"calendarIds": {}}), json!({"calendarIds": {&work: false}}), json!({"calendarIds": {"c999999": true}}), json!({format!("calendarIds/{work}"): true})] {
        let r = j.one("CalendarEvent/set", json!({"update": {&clash: patch.clone()}})).await;
        assert_eq!(r["notUpdated"][&clash]["type"], "invalidProperties", "{patch}: {r}");
    }
    assert_eq!(calendar_ids(&j, &clash).await, vec![default.clone()]);
    // A task list that doesn't take events.
    let lists = j.one("TaskList/set", json!({"create": {"t": {"name": "Todo"}}})).await;
    let todo_coll = format!("c{}", &lists["created"]["t"]["id"].as_str().unwrap()[1..]);
    let r = j.one("CalendarEvent/set", json!({"update": {&id: {format!("calendarIds/{todo_coll}"): true}}})).await;
    assert!(r["notUpdated"][&id].is_object(), "{r}");

    // Made in two calendars at once: two bindings of one resource.
    let r = j.one("CalendarEvent/set", json!({"create": {"two": {"calendarIds": {&work: true, &side: true}, "uid": "two", "title": "Both", "start": "2026-11-25T09:00:00", "duration": "PT1H"}}})).await;
    let two = r["created"]["two"]["id"].as_str().unwrap_or_else(|| panic!("{r}")).to_string();
    assert_eq!(calendar_ids(&j, &two).await, sorted(vec![&work, &side]));
    let (_, wb) = http(&s, bob, "PROPFIND", &cal("work"), "1", "application/xml", "<D:propfind xmlns:D=\"DAV:\"><D:prop><D:resource-id/></D:prop></D:propfind>").await;
    let (_, sb) = http(&s, bob, "PROPFIND", &cal("side"), "1", "application/xml", "<D:propfind xmlns:D=\"DAV:\"><D:prop><D:resource-id/></D:prop></D:propfind>").await;
    let ids_in = |b: &str| b.split("<D:resource-id><D:href>").skip(1).map(|r| r.split('<').next().unwrap().to_string()).collect::<Vec<_>>();
    assert_eq!(ids_in(&wb).iter().filter(|x| ids_in(&sb).contains(x)).count(), 1, "{wb} {sb}");
    // Refused at creation where one of them holds the UID: nothing made.
    let r = j.one("CalendarEvent/set", json!({"create": {"no": {"calendarIds": {&default: true, &work: true}, "uid": "clash", "title": "x", "start": "2026-11-24T09:00:00", "duration": "PT1H"}}})).await;
    assert_eq!(r["notCreated"]["no"]["type"], "invalidProperties", "{r}");

    // UNBIND over DAV: updated; the last binding's DELETE: destroyed.
    let st = j.one("CalendarEvent/get", json!({"ids": []})).await["state"].as_str().unwrap().to_string();
    let name_in_work = ids_in(&wb).len();
    assert!(name_in_work >= 2);
    let g = s.state.db.dav_children(pid, "calendars/work").await.unwrap();
    let two_name = g.iter().find(|n| n.uid == "two").unwrap().name().to_string();
    let unbind = format!("<D:unbind xmlns:D=\"DAV:\"><D:segment>{two_name}</D:segment></D:unbind>");
    assert_eq!(http(&s, bob, "UNBIND", &cal("work"), "", "application/xml", &unbind).await.0, 200);
    let ch = j.one("CalendarEvent/changes", json!({"sinceState": st})).await;
    assert_eq!((ch["updated"].clone(), ch["destroyed"].clone()), (json!([&two]), json!([])), "{ch}");
    assert_eq!(calendar_ids(&j, &two).await, vec![side.clone()]);
    // Destroyed over JMAP: gone from every calendar.
    let r = j.one("CalendarEvent/set", json!({"update": {&two: {format!("calendarIds/{default}"): true}}})).await;
    assert!(r["updated"].get(&two).is_some(), "{r}");
    let st = j.one("CalendarEvent/get", json!({"ids": []})).await["state"].as_str().unwrap().to_string();
    let r = j.one("CalendarEvent/set", json!({"destroy": [&two]})).await;
    assert_eq!(r["destroyed"], json!([&two]), "{r}");
    assert!(s.state.db.dav_children(pid, "calendars/side").await.unwrap().iter().all(|n| n.uid != "two"));
    assert!(s.state.db.dav_children(pid, "calendars/default").await.unwrap().iter().all(|n| n.uid != "two"));
    let ch = j.one("CalendarEvent/changes", json!({"sinceState": st})).await;
    assert_eq!(ch["destroyed"], json!([&two]), "{ch}");

    // Contacts in two address books, the same way.
    let books = j.one("AddressBook/set", json!({"create": {"b": {"name": "Work"}}})).await;
    let work_book = books["created"]["b"]["id"].as_str().unwrap().to_string();
    let first_book = j.one("AddressBook/get", json!({})).await["list"].as_array().unwrap().iter().map(|b| b["id"].as_str().unwrap().to_string()).find(|b| *b != work_book && b != "bdir").unwrap();
    let r = j.one("ContactCard/set", json!({"create": {"k": {"addressBookIds": {&first_book: true, &work_book: true}, "name": {"full": "Ana Ek"}}}})).await;
    let card = r["created"]["k"]["id"].as_str().unwrap_or_else(|| panic!("{r}")).to_string();
    let g = j.one("ContactCard/get", json!({"ids": [&card]})).await;
    assert_eq!(g["list"][0]["addressBookIds"].as_object().unwrap().len(), 2, "{g}");
    let all = j.one("ContactCard/get", json!({})).await;
    assert_eq!(all["list"].as_array().unwrap().iter().filter(|c| c["id"] == card.as_str()).count(), 1, "{all}");
}

/// The add-member URL (RFC 5995) of a collection.
async fn add_member_url(s: &Srv, user: &str, coll: &str) -> String {
    let (_, b) = http(s, user, "PROPFIND", coll, "0", "application/xml", "<D:propfind xmlns:D=\"DAV:\"><D:prop><D:add-member/></D:prop></D:propfind>").await;
    b.split("<D:add-member><D:href>").nth(1).and_then(|r| r.split('<').next()).unwrap_or_else(|| panic!("no add-member: {b}")).to_string()
}

/// Preference-Applied on POST to add-member (RFC 5995, RFC 8144 3.2, RFC
/// 7240 3), as the Picacho app relies on it: said only when the stored
/// representation came back (CardDAV and jCal included), for that
/// preference alone among others, never on a refused POST or for
/// return=minimal; `Vary: Prefer` on every add-member answer but not on
/// other POSTs.
#[tokio::test]
async fn dav_add_member_preference_applied_conformance() {
    let s = server().await;
    let bob = "bob@example.test";
    let header = |h: &reqwest::header::HeaderMap, n: &str| h.get(n).map(|v| v.to_str().unwrap().to_string());
    let varies = |h: &reqwest::header::HeaderMap| h.get_all("vary").iter().any(|v| v.to_str().unwrap().split(',').any(|x| x.trim().eq_ignore_ascii_case("prefer")));

    // CardDAV.
    http(&s, bob, "PROPFIND", &format!("/dav/addressbooks/{bob}/"), "0", "application/xml", "").await;
    let book_am = add_member_url(&s, bob, &format!("/dav/addressbooks/{bob}/contacts/")).await;
    let card = "BEGIN:VCARD\r\nVERSION:4.0\r\nUID:card-1\r\nFN:Ana Ek\r\nEMAIL:ana@example.se\r\nEND:VCARD\r\n";
    let (st, h, b) = http_h(&s, bob, "POST", &book_am, &[("content-type", "text/vcard"), ("prefer", "return=representation")], card).await;
    assert_eq!(st, 201, "{b}");
    assert!(b.contains("FN:Ana Ek") && b.contains("UID:card-1"), "{b}");
    assert_eq!(header(&h, "preference-applied").as_deref(), Some("return=representation"));
    let loc = header(&h, "location").unwrap();
    assert!(loc.starts_with(&format!("/dav/addressbooks/{bob}/contacts/")) && loc.ends_with(".vcf"), "{loc}");
    assert_eq!(header(&h, "content-location"), Some(loc.clone()));
    assert!(header(&h, "etag").is_some() && varies(&h));
    let (_, gh, _) = http_h(&s, bob, "GET", &loc, &[], "").await;
    assert_eq!(header(&gh, "etag"), header(&h, "etag"), "the representation sent back is the one stored");

    // jCal in: jCal back, marked as such, among other preferences.
    let cal_am = add_member_url(&s, bob, &format!("/dav/calendars/{bob}/default/")).await;
    let jcal = json!(["vcalendar", [["version", {}, "text", "2.0"], ["prodid", {}, "text", "-//t//t//EN"]], [["vevent", [
        ["uid", {}, "text", "pj1"], ["dtstamp", {}, "date-time", "2026-11-01T12:00:00Z"], ["dtstart", {}, "date-time", "2026-11-24T09:00:00Z"],
        ["summary", {}, "text", "Posted as JSON"]], []]]]);
    let (st, h, b) = http_h(&s, bob, "POST", &cal_am, &[("content-type", "application/calendar+json"), ("prefer", "respond-async, return=representation; x=1"), ("prefer", "handling=lenient")], &jcal.to_string()).await;
    assert_eq!(st, 201, "{b}");
    assert!(header(&h, "content-type").unwrap().starts_with("application/calendar+json"), "{h:?}");
    let v: Value = serde_json::from_str(&b).unwrap_or_else(|_| panic!("{b}"));
    assert_eq!(v[0], "vcalendar");
    assert!(b.contains("Posted as JSON"), "{b}");
    assert_eq!(header(&h, "preference-applied").as_deref(), Some("return=representation"), "only what was honoured");
    assert_eq!(header(&h, "content-location"), header(&h, "location"));

    // return=minimal: nothing to apply on a POST.
    let (st, h, b) = http_h(&s, bob, "POST", &cal_am, &[("content-type", "text/calendar"), ("prefer", "return=minimal")], &EVENT.replace("UID:e1", "UID:pm1")).await;
    assert_eq!(st, 201);
    assert!(b.is_empty() && header(&h, "preference-applied").is_none() && header(&h, "content-location").is_none() && varies(&h), "{h:?}");
    let (st, h, _) = http_h(&s, bob, "POST", &cal_am, &[("content-type", "text/calendar"), ("brief", "t")], &EVENT.replace("UID:e1", "UID:pm2")).await;
    assert_eq!(st, 201);
    assert!(header(&h, "preference-applied").is_none(), "{h:?}");

    // Refused (the calendar already holds that UID; data that isn't a
    // calendar): no representation, so no Preference-Applied.
    let (st, h, b) = http_h(&s, bob, "POST", &cal_am, &[("content-type", "text/calendar"), ("prefer", "return=representation")], &EVENT.replace("UID:e1", "UID:pm1")).await;
    assert!(st == 403 || st == 409, "{st} {b}");
    assert!(b.contains("no-uid-conflict"), "{b}");
    assert!(header(&h, "preference-applied").is_none() && header(&h, "content-location").is_none() && header(&h, "location").is_none(), "{h:?}");
    assert!(varies(&h));
    let (st, h, _) = http_h(&s, bob, "POST", &cal_am, &[("content-type", "text/calendar"), ("prefer", "return=representation")], "not a calendar").await;
    assert!(st >= 400, "{st}");
    assert!(header(&h, "preference-applied").is_none());
    // An add-member URL for a collection that doesn't exist.
    let (st, h, _) = http_h(&s, bob, "POST", &format!("/dav/calendars/{bob}/nowhere/;add-member"), &[("content-type", "text/calendar"), ("prefer", "return=representation")], EVENT).await;
    assert_eq!(st, 404);
    assert!(header(&h, "preference-applied").is_none());

    // Other POSTs don't vary on Prefer: the scheduling outbox.
    let fb = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//EN\r\nMETHOD:REQUEST\r\nBEGIN:VFREEBUSY\r\nUID:fb\r\nDTSTAMP:20261122T000000Z\r\nDTSTART:20261201T000000Z\r\nDTEND:20261202T000000Z\r\nORGANIZER:mailto:bob@example.test\r\nATTENDEE:mailto:bob@example.test\r\nEND:VFREEBUSY\r\nEND:VCALENDAR\r\n";
    let (st, h, b) = http_h(&s, bob, "POST", &format!("/dav/calendars/{bob}/outbox/"), &[("content-type", "text/calendar"), ("prefer", "return=representation")], fb).await;
    assert_eq!(st, 200, "{b}");
    assert!(header(&h, "preference-applied").is_none() && !varies(&h), "{h:?}");
}

/// The `<D:response>` for `href` in a multistatus body, if there is one.
fn response_for<'a>(body: &'a str, href: &str) -> Option<&'a str> {
    body.split("<D:response>").skip(1).find(|r| r.contains(&format!("<D:href>{href}</D:href>")))
}

/// The DAV:resource-id href in one `<D:response>`.
fn resource_id_in(response: &str) -> String {
    response.split("<D:resource-id><D:href>").nth(1).and_then(|r| r.split('<').next()).unwrap_or_else(|| panic!("no resource-id: {response}")).to_string()
}

fn etag_in(response: &str) -> String {
    response.split("<D:getetag>").nth(1).and_then(|r| r.split('<').next()).unwrap_or_else(|| panic!("no getetag: {response}")).to_string()
}

/// A sync-collection REPORT (RFC 6578) asking for ETags and resource-ids:
/// the multistatus and its new sync-token.
async fn sync_collection(s: &Srv, user: &str, coll: String, token: String) -> (String, String) {
    let body = format!("<D:sync-collection xmlns:D=\"DAV:\"><D:sync-token>{token}</D:sync-token><D:sync-level>1</D:sync-level><D:prop><D:getetag/><D:resource-id/></D:prop></D:sync-collection>");
    let (st, b) = http(s, user, "REPORT", &coll, "", "application/xml", &body).await;
    assert_eq!(st, 207, "{b}");
    let next = b.split("<D:sync-token>").nth(1).unwrap_or_else(|| panic!("{b}")).split('<').next().unwrap().to_string();
    (b, next)
}

/// RFC 5842 as a client sees it through PROPFIND and REPORTs: DAV:resource-id
/// is the same in every binding (Depth 1 listings, calendar-query,
/// calendar-multiget), sync-collection reports each binding's coming and
/// going in its own calendar, and REBIND keeps the resource-id, ETag and
/// lock while the source calendar reports the member gone.
#[tokio::test]
async fn dav_bindings_keep_one_resource_id_across_listings_reports_and_sync() {
    let s = server().await;
    let bob = "bob@example.test";
    let cal = |n: &str| format!("/dav/calendars/{bob}/{n}/");
    let home_e1 = format!("{}e1.ics", cal("default"));
    let also = format!("{}also.ics", cal("work"));
    let moved = format!("{}moved.ics", cal("side"));
    assert_eq!(http(&s, bob, "PUT", &home_e1, "", "text/calendar", EVENT).await.0, 201);
    for c in ["work", "side"] {
        assert_eq!(http(&s, bob, "MKCALENDAR", &cal(c), "", "", "").await.0, 201);
    }
    let sync = |coll: String, token: String| sync_collection(&s, bob, coll, token);
    let (_, mut default_tok) = sync(cal("default"), String::new()).await;
    let (_, mut work_tok) = sync(cal("work"), String::new()).await;
    let (_, side_tok) = sync(cal("side"), String::new()).await;

    // BIND: one resource, listed in both calendars with one id and ETag.
    let bind = format!("<D:bind xmlns:D=\"DAV:\"><D:segment>also.ics</D:segment><D:href>{home_e1}</D:href></D:bind>");
    let (st, b) = http(&s, bob, "BIND", &cal("work"), "", "application/xml", &bind).await;
    assert_eq!(st, 201, "{b}");
    let listing = "<D:propfind xmlns:D=\"DAV:\"><D:prop><D:getetag/><D:resource-id/></D:prop></D:propfind>";
    let (_, home_list) = http(&s, bob, "PROPFIND", &cal("default"), "1", "application/xml", listing).await;
    let (_, work_list) = http(&s, bob, "PROPFIND", &cal("work"), "1", "application/xml", listing).await;
    let home_r = response_for(&home_list, &home_e1).unwrap_or_else(|| panic!("{home_list}"));
    let work_r = response_for(&work_list, &also).unwrap_or_else(|| panic!("{work_list}"));
    let rid = resource_id_in(home_r);
    assert!(rid.starts_with("urn:uuid:"), "{rid}");
    assert_eq!(resource_id_in(work_r), rid);
    assert_eq!(etag_in(work_r), etag_in(home_r));
    let etag = etag_in(home_r);
    // The collections themselves are other resources.
    assert_ne!(resource_id_in(response_for(&work_list, &cal("work")).unwrap()), rid);
    // REPORTs name the same id.
    let query = "<C:calendar-query xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:prop><D:resource-id/></D:prop><C:filter><C:comp-filter name=\"VCALENDAR\"><C:comp-filter name=\"VEVENT\"/></C:comp-filter></C:filter></C:calendar-query>";
    let (_, b) = http(&s, bob, "REPORT", &cal("work"), "1", "application/xml", query).await;
    assert_eq!(resource_id_in(response_for(&b, &also).unwrap_or_else(|| panic!("{b}"))), rid);
    let multiget = format!("<C:calendar-multiget xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:prop><D:resource-id/><D:getetag/></D:prop><D:href>{also}</D:href></C:calendar-multiget>");
    let (_, b) = http(&s, bob, "REPORT", &cal("work"), "1", "application/xml", &multiget).await;
    assert_eq!(resource_id_in(response_for(&b, &also).unwrap_or_else(|| panic!("{b}"))), rid);
    // sync-collection: the new member, in the calendar it was bound into only.
    let (b, t) = sync(cal("work"), work_tok).await;
    let r = response_for(&b, &also).unwrap_or_else(|| panic!("{b}"));
    assert!(!r.contains(" 404 ") && resource_id_in(r) == rid, "{b}");
    work_tok = t;
    let (b, t) = sync(cal("default"), default_tok).await;
    assert!(response_for(&b, &home_e1).is_none(), "nothing changed there: {b}");
    default_tok = t;

    // UNBIND: gone from one calendar (a 404 in its sync), kept in the other.
    let unbind = "<D:unbind xmlns:D=\"DAV:\"><D:segment>e1.ics</D:segment></D:unbind>";
    assert_eq!(http(&s, bob, "UNBIND", &cal("default"), "", "application/xml", unbind).await.0, 200);
    let (b, _) = sync(cal("default"), default_tok).await;
    assert!(response_for(&b, &home_e1).unwrap_or_else(|| panic!("{b}")).contains("404"), "{b}");
    let (_, b) = http(&s, bob, "PROPFIND", &also, "0", "application/xml", listing).await;
    let r = response_for(&b, &also).unwrap_or_else(|| panic!("{b}"));
    assert_eq!((resource_id_in(r), etag_in(r)), (rid.clone(), etag.clone()));

    // REBIND to a third calendar, holding the lock: the same resource.
    let lockinfo = "<D:lockinfo xmlns:D=\"DAV:\"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype><D:owner>app</D:owner></D:lockinfo>";
    let (st, h, b) = http_h(&s, bob, "LOCK", &also, &[("depth", "0"), ("timeout", "Second-300")], lockinfo).await;
    assert_eq!(st, 200, "{b}");
    let token = h["lock-token"].to_str().unwrap().trim_matches(|c| c == '<' || c == '>').to_string();
    let rebind = format!("<D:rebind xmlns:D=\"DAV:\"><D:segment>moved.ics</D:segment><D:href>{also}</D:href></D:rebind>");
    let (st, _, _) = http_h(&s, bob, "REBIND", &cal("side"), &[("content-type", "application/xml")], &rebind).await;
    assert_eq!(st, 423, "the source's lock must be submitted");
    let if_h = format!("<http://{}{also}> (<{token}>)", s.web);
    let (st, _, b) = http_h(&s, bob, "REBIND", &cal("side"), &[("content-type", "application/xml"), ("if", &if_h)], &rebind).await;
    assert_eq!(st, 201, "{b}");
    let (_, b) = http(&s, bob, "PROPFIND", &moved, "0", "application/xml", "<D:propfind xmlns:D=\"DAV:\"><D:prop><D:getetag/><D:resource-id/><D:lockdiscovery/><D:parent-set/></D:prop></D:propfind>").await;
    let r = response_for(&b, &moved).unwrap_or_else(|| panic!("{b}"));
    assert_eq!((resource_id_in(r), etag_in(r)), (rid.clone(), etag.clone()), "{b}");
    assert!(r.contains(&token) && r.contains(&format!("<D:lockroot><D:href>{moved}</D:href>")), "the lock moved with it: {r}");
    assert!(r.contains(&format!("<D:href>{}</D:href><D:segment>moved.ics</D:segment>", cal("side"))) && !r.contains(&cal("work")), "{r}");
    let (b, _) = sync(cal("work"), work_tok).await;
    assert!(response_for(&b, &also).unwrap_or_else(|| panic!("{b}")).contains("404"), "{b}");
    let (b, _) = sync(cal("side"), side_tok).await;
    assert_eq!(resource_id_in(response_for(&b, &moved).unwrap_or_else(|| panic!("{b}"))), rid);
    assert_eq!(http(&s, bob, "GET", &also, "", "", "").await.0, 404);

    // Gone with its last binding; the same UID written again is a new resource.
    let (st, _, _) = http_h(&s, bob, "DELETE", &moved, &[("if", &format!("(<{token}>)"))], "").await;
    assert_eq!(st, 204);
    assert_eq!(http(&s, bob, "PUT", &home_e1, "", "text/calendar", EVENT).await.0, 201);
    let (_, b) = http(&s, bob, "PROPFIND", &home_e1, "0", "application/xml", listing).await;
    assert_ne!(resource_id_in(response_for(&b, &home_e1).unwrap_or_else(|| panic!("{b}"))), rid, "resource ids aren't reused");
}

#[tokio::test]
async fn dav_jcal_jcard_timezones_rscale_and_availability() {
    let s = server().await;
    let bob = "bob@example.test";
    // jCal in, iCalendar stored, jCal or xCal out.
    let jcal = json!(["vcalendar", [["version", {}, "text", "2.0"], ["prodid", {}, "text", "-//t//t//EN"]], [["vevent", [
        ["uid", {}, "text", "j1"], ["dtstamp", {}, "date-time", "2026-11-01T12:00:00Z"],
        ["dtstart", {"tzid": "Europe/Berlin"}, "date-time", "2026-11-24T09:00:00"], ["duration", {}, "duration", "PT1H"],
        ["summary", {}, "text", "From JSON"]], []]]]);
    let (st, b) = http(&s, bob, "PUT", &format!("/dav/calendars/{bob}/default/j1.ics"), "", "application/calendar+json", &jcal.to_string()).await;
    assert_eq!(st, 201, "{b}");
    let (_, b) = http(&s, bob, "GET", &format!("/dav/calendars/{bob}/default/j1.ics"), "", "", "").await;
    assert!(b.contains("SUMMARY:From JSON") && b.contains("DTSTART;TZID=Europe/Berlin:20261124T090000"), "{b}");
    let (_, h, b) = http_h(&s, bob, "GET", &format!("/dav/calendars/{bob}/default/j1.ics"), &[("accept", "application/calendar+json")], "").await;
    assert!(h.get("content-type").unwrap().to_str().unwrap().starts_with("application/calendar+json"));
    let v: Value = serde_json::from_str(&b).unwrap();
    assert_eq!(v[0], "vcalendar");
    let (_, b) = http(&s, bob, "REPORT", &format!("/dav/calendars/{bob}/default/"), "1", "application/xml", "<C:calendar-multiget xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:prop><C:calendar-data content-type=\"application/calendar+xml\" version=\"2.0\"/></D:prop><D:href>/dav/calendars/bob@example.test/default/j1.ics</D:href></C:calendar-multiget>").await;
    assert!(b.contains("icalendar") && b.contains("From JSON"), "{b}");
    let (_, b) = http(&s, bob, "PROPFIND", &format!("/dav/calendars/{bob}/default/"), "0", "application/xml", "<D:propfind xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:prop><C:supported-calendar-data/><C:supported-rscale-set/><C:timezone-service-set/></D:prop></D:propfind>").await;
    assert!(b.contains("application/calendar+json") && b.contains("HEBREW") && b.contains("/.well-known/timezone"), "{b}");
    // jCard.
    let jcard = json!(["vcard", [["version", {}, "text", "4.0"], ["uid", {}, "text", "c1"], ["fn", {}, "text", "Ana Ek"], ["email", {"type": "work"}, "text", "ana@example.se"]]]);
    let (st, b) = http(&s, bob, "PUT", &format!("/dav/addressbooks/{bob}/contacts/c1.vcf"), "", "application/vcard+json", &jcard.to_string()).await;
    assert_eq!(st, 201, "{b}");
    let (_, b) = http(&s, bob, "GET", &format!("/dav/addressbooks/{bob}/contacts/c1.vcf"), "", "", "").await;
    assert!(b.contains("FN:Ana Ek") && b.contains("EMAIL;TYPE=work:ana@example.se"), "{b}");
    // CalDAV-Timezones: F leaves standard VTIMEZONEs out (RFC 7809).
    let with_tz = EVENT.replace("BEGIN:VEVENT", "BEGIN:VTIMEZONE\r\nTZID:Europe/Berlin\r\nBEGIN:STANDARD\r\nDTSTART:19701025T030000\r\nTZOFFSETFROM:+0200\r\nTZOFFSETTO:+0100\r\nEND:STANDARD\r\nEND:VTIMEZONE\r\nBEGIN:VEVENT").replace("DTSTART:20261124T090000Z", "DTSTART;TZID=Europe/Berlin:20261124T090000").replace("UID:e1", "UID:tz1");
    http(&s, bob, "PUT", &format!("/dav/calendars/{bob}/default/tz1.ics"), "", "text/calendar", &with_tz).await;
    let (_, _, b) = http_h(&s, bob, "GET", &format!("/dav/calendars/{bob}/default/tz1.ics"), &[("caldav-timezones", "F")], "").await;
    assert!(!b.contains("VTIMEZONE") && b.contains("TZID=Europe/Berlin"), "{b}");
    let (_, _, b) = http_h(&s, bob, "GET", &format!("/dav/calendars/{bob}/default/tz1.ics"), &[], "").await;
    assert!(b.contains("VTIMEZONE"), "{b}");
    // calendar-timezone-id (RFC 7809 5.2).
    let pp = "<D:propertyupdate xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:set><D:prop><C:calendar-timezone-id>America/New_York</C:calendar-timezone-id></D:prop></D:set></D:propertyupdate>";
    let (st, b) = http(&s, bob, "PROPPATCH", &format!("/dav/calendars/{bob}/default/"), "", "application/xml", pp).await;
    assert!(st == 207 && b.contains("200 OK"), "{b}");
    let (_, b) = http(&s, bob, "PROPFIND", &format!("/dav/calendars/{bob}/default/"), "0", "application/xml", "<D:propfind xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:prop><C:calendar-timezone-id/><C:calendar-timezone/></D:prop></D:propfind>").await;
    assert!(b.contains("America/New_York") && b.contains("BEGIN:VTIMEZONE"), "{b}");
    // TZDIST (RFC 7808).
    let (st, h, _) = http_h(&s, bob, "GET", "/.well-known/timezone", &[], "").await;
    assert_eq!(st, 301);
    assert_eq!(h.get("location").unwrap(), "/tzdist/");
    let (_, b) = http(&s, bob, "GET", "/tzdist/capabilities", "", "", "").await;
    let caps: Value = serde_json::from_str(&b).unwrap();
    assert!(caps["actions"].as_array().unwrap().iter().any(|a| a["name"] == "get"));
    let (_, b) = http(&s, bob, "GET", "/tzdist/zones?pattern=Europe/Ber*", "", "", "").await;
    assert!(b.contains("\"tzid\":\"Europe/Berlin\""), "{b}");
    let (st, b) = http(&s, bob, "GET", "/tzdist/zones/Europe%2FBerlin", "", "", "").await;
    assert!(st == 200 && b.contains("TZID:Europe/Berlin") && b.contains("BEGIN:DAYLIGHT"), "{b}");
    assert_eq!(http(&s, bob, "GET", "/tzdist/zones/Nowhere%2FLand", "", "", "").await.0, 404);
    // RSCALE (RFC 7529): Chinese New Year, found by a time-range query.
    let cny = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//t//EN\r\nBEGIN:VEVENT\r\nUID:cny\r\nDTSTAMP:20250101T000000Z\r\nDTSTART;VALUE=DATE:20250129\r\nRRULE:RSCALE=CHINESE;FREQ=YEARLY\r\nSUMMARY:Chinese New Year\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
    let (st, b) = http(&s, bob, "PUT", &format!("/dav/calendars/{bob}/default/cny.ics"), "", "text/calendar", cny).await;
    assert_eq!(st, 201, "{b}");
    let q = |start: &str, end: &str| format!("<C:calendar-query xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:prop><D:getetag/></D:prop><C:filter><C:comp-filter name=\"VCALENDAR\"><C:comp-filter name=\"VEVENT\"><C:time-range start=\"{start}\" end=\"{end}\"/></C:comp-filter></C:comp-filter></C:filter></C:calendar-query>");
    let (_, b) = http(&s, bob, "REPORT", &format!("/dav/calendars/{bob}/default/"), "1", "application/xml", &q("20270206T000000Z", "20270207T000000Z")).await;
    assert!(b.contains("cny.ics"), "2027's Chinese New Year is 6 February: {b}");
    let (_, b) = http(&s, bob, "REPORT", &format!("/dav/calendars/{bob}/default/"), "1", "application/xml", &q("20270129T000000Z", "20270130T000000Z")).await;
    assert!(!b.contains("cny.ics"), "{b}");
    // A daily rule in a month of its own calendar: Ramadan 1447.
    let fast = cny.replace("UID:cny", "UID:fast").replace("DATE:20250129", "DATE:20260218").replace("RSCALE=CHINESE;FREQ=YEARLY", "RSCALE=ISLAMIC-UMALQURA;FREQ=DAILY;BYMONTH=9");
    let (st, b) = http(&s, bob, "PUT", &format!("/dav/calendars/{bob}/default/fast.ics"), "", "text/calendar", &fast).await;
    assert_eq!(st, 201, "{b}");
    for (from, to, there) in [("20260301T000000Z", "20260302T000000Z", true), ("20260325T000000Z", "20260326T000000Z", false), ("20260901T000000Z", "20260930T000000Z", false), ("20270215T000000Z", "20270216T000000Z", true)] {
        let (_, b) = http(&s, bob, "REPORT", &format!("/dav/calendars/{bob}/default/"), "1", "application/xml", &q(from, to)).await;
        assert_eq!(b.contains("fast.ics"), there, "{from} {b}");
    }
    let bad = cny.replace("CHINESE", "KLINGON").replace("UID:cny", "UID:k");
    let (st, b) = http(&s, bob, "PUT", &format!("/dav/calendars/{bob}/default/k.ics"), "", "text/calendar", &bad).await;
    assert!(st == 403 && b.contains("supported-rscale"), "{b}");
    // Availability (RFC 7953) on the scheduling inbox, counted in free/busy.
    let avail = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//t//EN\r\nBEGIN:VAVAILABILITY\r\nUID:a1\r\nDTSTAMP:20261101T000000Z\r\nBEGIN:AVAILABLE\r\nUID:a2\r\nDTSTAMP:20261101T000000Z\r\nDTSTART:20261123T080000Z\r\nDTEND:20261123T160000Z\r\nRRULE:FREQ=WEEKLY;BYDAY=MO,TU,WE,TH,FR\r\nEND:AVAILABLE\r\nEND:VAVAILABILITY\r\nEND:VCALENDAR\r\n";
    let pp = format!("<D:propertyupdate xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:set><D:prop><C:calendar-availability>{}</C:calendar-availability></D:prop></D:set></D:propertyupdate>", avail.replace('\r', "&#13;"));
    let (st, b) = http(&s, bob, "PROPPATCH", &format!("/dav/calendars/{bob}/inbox/"), "", "application/xml", &pp).await;
    assert!(st == 207 && b.contains("200 OK"), "{b}");
    let (_, b) = http(&s, bob, "PROPFIND", &format!("/dav/calendars/{bob}/inbox/"), "0", "application/xml", "<D:propfind xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:prop><C:calendar-availability/></D:prop></D:propfind>").await;
    assert!(b.contains("VAVAILABILITY"), "{b}");
    let (bobj, _) = Jmap::new(&s, bob).await;
    let bob_acc = s.state.db.account_by_email(bob).await.unwrap().unwrap();
    let a = bobj.one("Principal/getAvailability", json!({"id": format!("P{}", bob_acc.id), "utcStart": "2026-11-24T00:00:00Z", "utcEnd": "2026-11-25T00:00:00Z"})).await;
    let list = a["list"].as_array().unwrap();
    assert!(list.iter().any(|x| x["busyStatus"] == "unavailable" && x["utcStart"] == "2026-11-24T00:00:00Z" && x["utcEnd"] == "2026-11-24T08:00:00Z"), "{a}");
    assert!(list.iter().any(|x| x["busyStatus"] == "unavailable" && x["utcStart"] == "2026-11-24T16:00:00Z"), "{a}");
}

#[tokio::test]
async fn caldav_query_participant_component() {
    let s = server().await;
    let bob = "bob@example.test";
    let ev = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//t//EN\r\nBEGIN:VEVENT\r\nUID:panel\r\nDTSTAMP:20260101T000000Z\r\nDTSTART:20261201T090000Z\r\nDURATION:PT1H\r\nSUMMARY:Panel\r\nBEGIN:PARTICIPANT\r\nUID:part-1\r\nPARTICIPANT-TYPE:SPEAKER\r\nCALENDAR-ADDRESS:mailto:speaker@example.com\r\nBEGIN:VLOCATION\r\nUID:loc-1\r\nNAME:Remote studio\r\nEND:VLOCATION\r\nEND:PARTICIPANT\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
    let (st, b) = http(&s, bob, "PUT", &format!("/dav/calendars/{bob}/default/panel.ics"), "", "text/calendar", ev).await;
    assert_eq!(st, 201, "{b}");
    let q = |inner: &str| format!("<C:calendar-query xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:prop><D:getetag/></D:prop><C:filter><C:comp-filter name=\"VCALENDAR\"><C:comp-filter name=\"VEVENT\">{inner}</C:comp-filter></C:comp-filter></C:filter></C:calendar-query>");
    let path = format!("/dav/calendars/{bob}/default/");
    // RFC 9073 PARTICIPANT is a valid VEVENT subcomponent in a filter.
    let (st, b) = http(&s, bob, "REPORT", &path, "1", "application/xml", &q("<C:comp-filter name=\"PARTICIPANT\"><C:prop-filter name=\"PARTICIPANT-TYPE\"><C:text-match>speaker</C:text-match></C:prop-filter></C:comp-filter>")).await;
    assert!(st == 207 && b.contains("panel.ics"), "{st} {b}");
    // VLOCATION nested in PARTICIPANT.
    let (st, b) = http(&s, bob, "REPORT", &path, "1", "application/xml", &q("<C:comp-filter name=\"PARTICIPANT\"><C:comp-filter name=\"VLOCATION\"><C:prop-filter name=\"NAME\"><C:text-match>studio</C:text-match></C:prop-filter></C:comp-filter></C:comp-filter>")).await;
    assert!(st == 207 && b.contains("panel.ics"), "{st} {b}");
    let (st, b) = http(&s, bob, "REPORT", &path, "1", "application/xml", &q("<C:comp-filter name=\"PARTICIPANT\"><C:is-not-defined/></C:comp-filter>")).await;
    assert!(st == 207 && !b.contains("panel.ics"), "{st} {b}");
    // PARTICIPANT takes no time-range and holds no VALARM.
    for bad in ["<C:comp-filter name=\"PARTICIPANT\"><C:time-range start=\"20261201T000000Z\" end=\"20261202T000000Z\"/></C:comp-filter>", "<C:comp-filter name=\"PARTICIPANT\"><C:comp-filter name=\"VALARM\"/></C:comp-filter>"] {
        let (st, b) = http(&s, bob, "REPORT", &path, "1", "application/xml", &q(bad)).await;
        assert!(st == 403 && b.contains("valid-filter"), "{st} {b}");
    }
}

// ------------------------------------------------------------ zero-access

#[tokio::test]
async fn zero_access_ciphertext_routes_and_revocation() {
    let _za = ZA_SERIAL.lock().await;
    let s = server().await;
    let bob = s.state.db.account_by_email("bob@example.test").await.unwrap().unwrap();
    // Bob is zero-access: his mail key's public half, as Pinal Accounts publishes it.
    let (sk, pk) = {
        use hpke::{Kem, Serializable};
        let (sk, pk) = hpke::kem::X25519HkdfSha256::derive_keypair(&[7u8; 32]);
        (sk.to_bytes().to_vec(), pk.to_bytes().to_vec())
    };
    let _ = sk;
    sqlx::query("INSERT INTO za_accounts (account_id, version, public_key, mode, updated) VALUES ($1, 1, $2, 'private', 0)")
        .bind(bob.id)
        .bind(picacho_server::za::b64(&pk))
        .execute(&s.state.db.pool)
        .await
        .unwrap();
    // Mail arriving is sealed.
    let mut m = Smtp::connect(s.smtp).await;
    m.cmd("EHLO c").await;
    m.cmd("MAIL FROM:<amy@example.test>").await;
    m.cmd("RCPT TO:<bob@example.test>").await;
    assert!(m.data("From: amy@example.test\r\nSubject: secret plans\r\n\r\nthe code is 1234").await.starts_with("250"));
    // An API token stands in for Pinal's access token.
    let (tok, hash, prefix) = picacho_server::auth::generate_token();
    s.state.db.create_token(bob.id, "app", &hash, &prefix, "jmap,smtp", None).await.unwrap();
    let c = reqwest::Client::new();
    let base = format!("http://{}", s.web);
    let boxes: Value = c.get(format!("{base}/v1/mail/za/mailboxes")).bearer_auth(&tok).send().await.unwrap().json().await.unwrap();
    let inbox = boxes["mailboxes"].as_array().unwrap().iter().find(|m| m["name"] == "INBOX").unwrap()["id"].as_str().unwrap().to_string();
    let page: Value = c.get(format!("{base}/v1/mail/za/mailboxes/{inbox}/messages?since=0")).bearer_auth(&tok).send().await.unwrap().json().await.unwrap();
    let first = &page["messages"][0];
    assert_eq!(first["sealed"], true, "{page}");
    assert!(first["ek"].as_str().is_some() && first["idx"].as_str().is_some() && first["fv"] == 1);
    assert!(!page.to_string().contains("secret plans"));
    let id = first["id"].as_str().unwrap().to_string();
    let r = c.get(format!("{base}/v1/mail/za/messages/{id}/blob")).bearer_auth(&tok).header("range", "bytes=0-3").send().await.unwrap();
    assert_eq!(r.status().as_u16(), 206);
    assert_eq!(r.bytes().await.unwrap().as_ref(), b"PZM1");
    let whole = c.get(format!("{base}/v1/mail/za/messages/{id}/blob")).bearer_auth(&tok).send().await.unwrap().bytes().await.unwrap();
    assert!(!whole.windows(12).any(|w| w == b"secret plans"));
    // An app-encrypted message (a Sent copy).
    let ck = [5u8; 32];
    let blob_id = "00112233445566778899aabbccddeeff";
    let item = format!("item:z/{}/{blob_id}", bob.id);
    let mut pkb = [0u8; 32];
    pkb.copy_from_slice(&pk);
    let ek = picacho_server::za::seal(&pkb, &ck, "pinal-za/v1 content-key", &item).unwrap();
    let idx = picacho_server::za::wrap(&picacho_server::za::hkdf(&ck, "pinal-za/v1 meta"), br#"{"envelope":"","bodystructure":"","body":"","subject":"s","from":"","meta":"","msgid":""}"#, &format!("meta:z/{}/{blob_id}", bob.id));
    let file = picacho_server::za::encrypt_file(&ck, "original", b"From: bob@example.test\r\nSubject: s\r\n\r\nsent\r\n");
    let sent = boxes["mailboxes"].as_array().unwrap()[0]["id"].as_str().unwrap().to_string();
    let r: Value = c
        .post(format!("{base}/v1/mail/za/messages"))
        .bearer_auth(&tok)
        .json(&json!({"mailboxId": sent, "blobId": blob_id, "fv": 1, "ek": picacho_server::za::b64(&ek), "idx": picacho_server::za::b64(&idx), "message": base64::engine::general_purpose::STANDARD.encode(&file), "flags": ["\\Seen"]}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let new_id = r["id"].as_str().unwrap_or_else(|| panic!("{r}")).to_string();
    // Reseal its key (rotation).
    let ek2 = picacho_server::za::seal(&pkb, &ck, "pinal-za/v1 content-key", &item).unwrap();
    let r = c.post(format!("{base}/v1/mail/za/messages/{new_id}/key")).bearer_auth(&tok).json(&json!({"fv": 2, "ek": picacho_server::za::b64(&ek2)})).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let stored = c.get(format!("{base}/v1/mail/za/messages/{new_id}/blob")).bearer_auth(&tok).send().await.unwrap().bytes().await.unwrap();
    assert_eq!(&stored[4..8], &2u32.to_be_bytes());
    // Folder records are create-only.
    let rec = json!({"v": 1, "service": "mail", "folder": "inbox", "version": 1, "pub": "x", "sealed": "y", "mac": "z"});
    // Its pub must be a key (32 bytes, base64url).
    assert_eq!(c.put(format!("{base}/v1/mail/za/folders/inbox/1")).bearer_auth(&tok).json(&rec).send().await.unwrap().status().as_u16(), 400);
    let rec = json!({"v": 1, "service": "mail", "folder": "inbox", "version": 1, "pub": picacho_server::za::b64(&pkb), "sealed": picacho_server::za::b64(&[1u8; 80]), "mac": picacho_server::za::b64(&[2u8; 32])});
    assert_eq!(c.put(format!("{base}/v1/mail/za/folders/inbox/1")).bearer_auth(&tok).json(&rec).send().await.unwrap().status().as_u16(), 201);
    assert_eq!(c.put(format!("{base}/v1/mail/za/folders/inbox/1")).bearer_auth(&tok).json(&rec).send().await.unwrap().status().as_u16(), 409);
    let f: Value = c.get(format!("{base}/v1/mail/za/folders")).bearer_auth(&tok).send().await.unwrap().json().await.unwrap();
    assert_eq!(f["folders"][0]["folder"], "inbox");
    // Sending in Private mode.
    let r = c
        .post(format!("{base}/v1/mail/za/send"))
        .bearer_auth(&tok)
        .json(&json!({"rcptTo": ["amy@example.test"], "message": base64::engine::general_purpose::STANDARD.encode("From: bob@example.test\r\nTo: amy@example.test\r\nSubject: via za\r\n\r\nhi\r\n")}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 202);
    // IMAP refuses the account in Private mode.
    let mut i = Imap::connect(s.imap).await;
    assert!(i.cmd(&format!("LOGIN bob@example.test {PW}")).await.contains("zero-access"));
    // Revocation needs an administrator.
    let (atok, ahash, apre) = picacho_server::auth::generate_token();
    let admin_id = {
        let d = s.state.db.domain_by_name("example.test").await.unwrap().unwrap().id;
        let h = picacho_server::auth::hash_password(PW).unwrap();
        s.state.db.create_account("root@example.test", d, &h, "Root", "admin", 0).await.unwrap()
    };
    s.state.db.create_token(admin_id, "pinal", &ahash, &apre, "admin", None).await.unwrap();
    let r = c.post(format!("{base}/api/v1/za/sessions/bob@example.test/revoke")).bearer_auth(&tok).header("x-picacho", "1").send().await.unwrap();
    assert_eq!(r.status().as_u16(), 403);
    let r = c.post(format!("{base}/api/v1/za/sessions/bob@example.test/revoke")).bearer_auth(&atok).header("x-picacho", "1").send().await.unwrap();
    assert_eq!(r.status().as_u16(), 200, "{}", r.text().await.unwrap());
}

/// Zero-access keys opened in memory (Open mode) live in one map per
/// process, keyed by account id, and every test server here gives bob the
/// same id: the zero-access tests run one at a time.
static ZA_SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Bob made zero-access, with his mail key's public half; returns his
/// account and an API token standing in for Pinal's access token.
async fn zero_access_bob(s: &Srv) -> (picacho_server::db::Account, String, [u8; 32]) {
    let bob = s.state.db.account_by_email("bob@example.test").await.unwrap().unwrap();
    let pk: [u8; 32] = {
        use hpke::{Kem, Serializable};
        let (_, pk) = hpke::kem::X25519HkdfSha256::derive_keypair(&[9u8; 32]);
        pk.to_bytes().as_slice().try_into().unwrap()
    };
    sqlx::query("INSERT INTO za_accounts (account_id, version, public_key, mode, updated) VALUES ($1, 1, $2, 'private', 0)")
        .bind(bob.id)
        .bind(picacho_server::za::b64(&pk))
        .execute(&s.state.db.pool)
        .await
        .unwrap();
    let (tok, hash, prefix) = picacho_server::auth::generate_token();
    s.state.db.create_token(bob.id, "app", &hash, &prefix, "jmap,smtp", None).await.unwrap();
    (bob, tok, pk)
}

/// An X25519 keypair from a seed: (private, public).
fn za_keypair(seed: u8) -> ([u8; 32], [u8; 32]) {
    use hpke::{Kem, Serializable};
    let (sk, pk) = hpke::kem::X25519HkdfSha256::derive_keypair(&[seed; 32]);
    (sk.to_bytes().as_slice().try_into().unwrap(), pk.to_bytes().as_slice().try_into().unwrap())
}

async fn mail_bob(s: &Srv, subject: &str) {
    let mut m = Smtp::connect(s.smtp).await;
    m.cmd("EHLO c").await;
    m.cmd("MAIL FROM:<amy@example.test>").await;
    m.cmd("RCPT TO:<bob@example.test>").await;
    assert!(m.data(&format!("From: amy@example.test\r\nSubject: {subject}\r\n\r\nbody")).await.starts_with("250"));
}

/// ZERO-ACCESS.md 3: folder keys are registered with a proof of the
/// service key, arriving mail is sealed to the destination mailbox's folder
/// key (else the service key), moves ask the app to reseal (or reseal on
/// the server in Open mode), and a rotation falls back to the new service key.
#[tokio::test]
async fn zero_access_folder_keys_seal_arrivals_and_follow_moves() {
    let _za = ZA_SERIAL.lock().await;
    use picacho_server::za;
    let s = server().await;
    let (bob, tok, pk) = zero_access_bob(&s).await;
    let (sk, _) = za_keypair(9);
    let (fsk, fpk) = za_keypair(11);
    let c = reqwest::Client::new();
    let base = format!("http://{}", s.web);
    let get = |path: String| {
        let (c, tok) = (c.clone(), tok.clone());
        async move { c.get(format!("http://{}{path}", s.web)).bearer_auth(&tok).send().await.unwrap().json::<Value>().await.unwrap() }
    };
    let boxes = get("/v1/mail/za/mailboxes".into()).await;
    let inbox_box = boxes["mailboxes"].as_array().unwrap().iter().find(|m| m["name"] == "INBOX").unwrap().clone();
    let inbox = inbox_box["id"].as_str().unwrap().to_string();
    assert_eq!(inbox_box["sealTo"], json!({"fv": 1}), "{boxes}");
    let archive = c.post(format!("{base}/v1/mail/za/mailboxes")).bearer_auth(&tok).json(&json!({"name": "Projects"})).send().await.unwrap().json::<Value>().await.unwrap()["id"].as_str().unwrap().to_string();
    let num = |id: &str| id[1..].parse::<i64>().unwrap();
    let listing = |mb: String| get(format!("/v1/mail/za/mailboxes/{mb}/messages?since=0"));
    let find = |page: &Value, blob: &str| page["messages"].as_array().unwrap().iter().find(|m| m["blobId"] == blob).cloned();
    // A record for the inbox's folder key, its private half sealed to the service key.
    let folder = inbox.clone();
    let record = |folder: &str| {
        let sealed = za::seal(&pk, &fsk, "pinal-za/v1 folder", &format!("folder:mail:{folder}:1")).unwrap();
        let mut r = json!({"v": 1, "service": "mail", "folder": folder, "version": 1, "pub": za::b64(&fpk), "sealed": za::b64(&sealed), "created": 1});
        r["mac"] = json!(za::b64(&za::folder_mac(&sk, &r).unwrap()));
        r
    };
    let inbox_record = record(&folder);
    // Without a proof: kept, but never sealed to.
    let put = |folder: String, rec: Value, proof: Option<String>| {
        let (c, tok) = (c.clone(), tok.clone());
        async move {
            let mut r = c.put(format!("http://{}/v1/mail/za/folders/{folder}/1", s.web)).bearer_auth(&tok).json(&rec);
            if let Some(p) = proof {
                r = r.header("za-proof", p);
            }
            r.send().await.unwrap().status().as_u16()
        }
    };
    assert_eq!(put(folder.clone(), inbox_record.clone(), None).await, 201);
    let f = get("/v1/mail/za/folders".into()).await;
    assert_eq!(f["keys"][0]["verified"], false, "{f}");
    assert_eq!(f["keys"][0]["sealing"], false, "{f}");
    mail_bob(&s, "before the proof").await;
    let page = listing(inbox.clone()).await;
    let early = page["messages"][0].clone();
    assert!(early["folder"].is_null() && early["fv"] == 1, "{page}");
    // A made-up proof is refused.
    assert_eq!(put(folder.clone(), inbox_record.clone(), Some(format!("{}.AAAA", 4_000_000_000i64))).await, 403);
    // The challenge opens with the service key only.
    let ch: Value = c.post(format!("{base}/v1/mail/za/folders/{folder}/1/challenge")).bearer_auth(&tok).send().await.unwrap().json().await.unwrap();
    assert_eq!(ch["serviceVersion"], 1, "{ch}");
    let sealed_nonce = za::unb64(ch["challenge"].as_str().unwrap()).unwrap();
    let aad = ch["aad"].as_str().unwrap();
    assert!(za::open(&fsk, &sealed_nonce, "pinal-za/v1 folder-challenge", aad).is_err());
    let nonce = za::open(&sk, &sealed_nonce, "pinal-za/v1 folder-challenge", aad).unwrap();
    let proof = format!("{}.{}", ch["expires"], za::b64(&nonce));
    // It proves this folder key only.
    assert_eq!(put("m999999".into(), record("m999999"), Some(proof.clone())).await, 403);
    // A different record under the same name and version is still refused.
    let mut other = inbox_record.clone();
    other["mac"] = json!(za::b64(&[4u8; 32]));
    assert_eq!(put(folder.clone(), other, Some(proof.clone())).await, 409);
    // The same record again, with the proof: proven (200), and sealed to.
    assert_eq!(put(folder.clone(), inbox_record.clone(), Some(proof.clone())).await, 200);
    let f = get("/v1/mail/za/folders".into()).await;
    let k = f["keys"].as_array().unwrap().iter().find(|k| k["folder"] == folder.as_str()).unwrap();
    assert!(k["verified"] == true && k["sealing"] == true && k["serviceVersion"] == 1, "{f}");
    let boxes = get("/v1/mail/za/mailboxes".into()).await;
    let ib = boxes["mailboxes"].as_array().unwrap().iter().find(|m| m["id"] == inbox.as_str()).unwrap().clone();
    assert_eq!(ib["sealTo"], json!({"fv": 1, "folder": folder}), "{boxes}");
    let ab = boxes["mailboxes"].as_array().unwrap().iter().find(|m| m["id"] == archive.as_str()).unwrap().clone();
    assert_eq!(ab["sealTo"], json!({"fv": 1}), "{boxes}");
    // Mail arriving now is sealed to the folder key: it opens with the folder
    // key, not the service key, and the blob header names the folder.
    mail_bob(&s, "sealed to the folder").await;
    let page = listing(inbox.clone()).await;
    let m = page["messages"].as_array().unwrap().iter().find(|m| m["folder"] == folder.as_str()).unwrap_or_else(|| panic!("{page}")).clone();
    assert_eq!(m["fv"], 1);
    let blob_id = m["blobId"].as_str().unwrap().to_string();
    let item = format!("item:z/{}/{blob_id}", bob.id);
    let ek = za::unb64(m["ek"].as_str().unwrap()).unwrap();
    let ck = za::open(&fsk, &ek, "pinal-za/v1 content-key", &item).unwrap();
    assert!(za::open(&sk, &ek, "pinal-za/v1 content-key", &item).is_err());
    let id = m["id"].as_str().unwrap().to_string();
    let blob = c.get(format!("{base}/v1/mail/za/messages/{id}/blob")).bearer_auth(&tok).send().await.unwrap().bytes().await.unwrap();
    assert_eq!(&blob[..4], b"PZM2");
    // Moved to Archive while locked (Private mode): the app is asked to
    // reseal to Archive's key, the service key.
    let r: Value = c.patch(format!("{base}/v1/mail/za/messages/{id}")).bearer_auth(&tok).json(&json!({"mailboxId": archive})).send().await.unwrap().json().await.unwrap();
    assert_eq!(r["rekey"], true, "{r}");
    assert_eq!(r["sealTo"], json!({"fv": 1}), "{r}");
    // A reseal naming a folder key nobody registered is refused.
    let ek2 = za::seal(&pk, &ck, "pinal-za/v1 content-key", &item).unwrap();
    let r = c.post(format!("{base}/v1/mail/za/messages/{id}/key")).bearer_auth(&tok).json(&json!({"fv": 1, "folder": "m424242", "ek": za::b64(&ek2)})).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 400);
    let r = c.post(format!("{base}/v1/mail/za/messages/{id}/key")).bearer_auth(&tok).json(&json!({"fv": 1, "ek": "AAAA"})).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 400);
    let r: Value = c.post(format!("{base}/v1/mail/za/messages/{id}/key")).bearer_auth(&tok).json(&json!({"fv": 1, "ek": za::b64(&ek2)})).send().await.unwrap().json().await.unwrap();
    assert_eq!(r, json!({"id": id, "fv": 1}));
    let moved = find(&listing(archive.clone()).await, &blob_id).unwrap();
    assert!(moved["folder"].is_null() && moved["fv"] == 1, "{moved}");
    let blob = c.get(format!("{base}/v1/mail/za/messages/{id}/blob")).bearer_auth(&tok).send().await.unwrap().bytes().await.unwrap();
    assert_eq!(&blob[..4], b"PZM1");
    // Open mode: with the keys in memory the server opens folder-sealed
    // mail, reseals on moves itself, and reseals what a new folder key covers.
    za::unlock_with_keys(&s.state, bob.id, std::collections::HashMap::from([(1u64, zeroize::Zeroizing::new(sk))]), None).await.unwrap();
    let r: Value = c.patch(format!("{base}/v1/mail/za/messages/{id}")).bearer_auth(&tok).json(&json!({"mailboxId": inbox})).send().await.unwrap().json().await.unwrap();
    assert_eq!(r["rekey"], false, "{r}");
    let back = find(&listing(inbox.clone()).await, &blob_id).unwrap();
    assert_eq!(back["folder"], folder.as_str(), "{back}");
    let raw = s.state.blobs.get(&format!("z/{}/{blob_id}", bob.id)).await.unwrap();
    assert!(String::from_utf8_lossy(&raw).contains("sealed to the folder"));
    // The message from before the proof follows (the pass at unlock).
    let early_blob = early["blobId"].as_str().unwrap().to_string();
    let mut resealed = false;
    for _ in 0..50 {
        if find(&listing(inbox.clone()).await, &early_blob).is_some_and(|m| m["folder"] == folder.as_str()) {
            resealed = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(resealed, "the pass at unlock resealed the older inbox message");
    // A move that doesn't go through these routes (IMAP, JMAP): resealed
    // to the destination's key by the pass that follows it.
    s.state.db.move_message(num(&id), num(&archive)).await.unwrap();
    za::reseal_account(&s.state, bob.id, Some(&[num(&archive)])).await.unwrap();
    let moved = find(&listing(archive.clone()).await, &blob_id).unwrap();
    assert!(moved["folder"].is_null() && moved["fv"] == 1, "{moved}");
    za::lock(&s.state, bob.id);
    // A rotation: the folder key was proven under service key 1, so mail
    // goes to the new service key until a folder key is registered under it.
    let (_, pk2) = za_keypair(12);
    sqlx::query("UPDATE za_accounts SET version = 2, public_key = $1 WHERE account_id = $2").bind(za::b64(&pk2)).bind(bob.id).execute(&s.state.db.pool).await.unwrap();
    let boxes = get("/v1/mail/za/mailboxes".into()).await;
    let ib = boxes["mailboxes"].as_array().unwrap().iter().find(|m| m["id"] == inbox.as_str()).unwrap().clone();
    assert_eq!(ib["sealTo"], json!({"fv": 2}), "{boxes}");
    let f = get("/v1/mail/za/folders".into()).await;
    assert_eq!(f["serviceVersion"], 2, "{f}");
    assert!(f["keys"].as_array().unwrap().iter().all(|k| k["sealing"] == false), "{f}");
    mail_bob(&s, "after the rotation").await;
    let page = listing(inbox.clone()).await;
    assert!(page["messages"].as_array().unwrap().iter().any(|m| m["fv"] == 2 && m["folder"].is_null()), "{page}");
    // A challenge now is for service key 2; the old proof no longer counts.
    assert_eq!(put(folder.clone(), inbox_record.clone(), Some(proof)).await, 403);
}

/// A folder record for `folder`, its private half sealed to the service key
/// `sk` and its MAC made with it (or a wrong one, `forged`).
fn za_folder_record(sk: &[u8; 32], folder: &str, version: u64, fsk: &[u8; 32], fpk: &[u8; 32], forged: bool) -> Value {
    use picacho_server::za;
    let pk = {
        use hpke::{Deserializable, Kem, Serializable};
        let sk = <hpke::kem::X25519HkdfSha256 as Kem>::PrivateKey::from_bytes(sk).unwrap();
        <hpke::kem::X25519HkdfSha256 as Kem>::sk_to_pk(&sk).to_bytes().as_slice().try_into().unwrap()
    };
    let sealed = za::seal(&pk, fsk, "pinal-za/v1 folder", &format!("folder:mail:{folder}:{version}")).unwrap();
    let mut r = json!({"v": 1, "service": "mail", "folder": folder, "version": version, "pub": za::b64(fpk), "sealed": za::b64(&sealed), "created": 1});
    r["mac"] = json!(za::b64(&if forged { [6u8; 32] } else { za::folder_mac(sk, &r).unwrap() }));
    r
}

/// Registers a folder key record with a proof of the service key `sk`,
/// over `prefix` (`/v1/mail/za` or `/v1/dav/za`); the status.
async fn za_register(s: &Srv, tok: &str, prefix: &str, folder: &str, sk: &[u8; 32], record: &Value) -> u16 {
    use picacho_server::za;
    let c = reqwest::Client::new();
    let base = format!("http://{}{prefix}/folders/{folder}/1", s.web);
    let ch: Value = c.post(format!("{base}/challenge")).bearer_auth(tok).send().await.unwrap().json().await.unwrap();
    let Some(sealed) = ch["challenge"].as_str() else { return 0 };
    let nonce = za::open(sk, &za::unb64(sealed).unwrap(), "pinal-za/v1 folder-challenge", ch["aad"].as_str().unwrap()).unwrap();
    c.put(base).bearer_auth(tok).header("za-proof", format!("{}.{}", ch["expires"], za::b64(&nonce))).json(record).send().await.unwrap().status().as_u16()
}

/// In Open mode the server checks each folder record with the service key:
/// one whose MAC is wrong (proven, but not made by the key's owner, or
/// changed in the database since) is never sealed to again.
#[tokio::test]
async fn zero_access_forged_folder_records_are_refused_in_open_mode() {
    let _za = ZA_SERIAL.lock().await;
    use picacho_server::za;
    let s = server().await;
    let (bob, tok, _) = zero_access_bob(&s).await;
    let (sk, _) = za_keypair(9);
    let (fsk, fpk) = za_keypair(21);
    let c = reqwest::Client::new();
    let base = format!("http://{}", s.web);
    let boxes: Value = c.get(format!("{base}/v1/mail/za/mailboxes")).bearer_auth(&tok).send().await.unwrap().json().await.unwrap();
    let inbox = boxes["mailboxes"].as_array().unwrap().iter().find(|m| m["name"] == "INBOX").unwrap()["id"].as_str().unwrap().to_string();
    // Proven (the proof needs only the service key), so sealed to while locked.
    assert_eq!(za_register(&s, &tok, "/v1/mail/za", &inbox, &sk, &za_folder_record(&sk, &inbox, 1, &fsk, &fpk, true)).await, 201);
    let f: Value = c.get(format!("{base}/v1/mail/za/folders")).bearer_auth(&tok).send().await.unwrap().json().await.unwrap();
    assert_eq!(f["keys"][0]["sealing"], true, "{f}");
    // Opened in Open mode: its MAC is wrong, so it's refused.
    za::unlock_with_keys(&s.state, bob.id, std::collections::HashMap::from([(1u64, zeroize::Zeroizing::new(sk))]), None).await.unwrap();
    let f: Value = c.get(format!("{base}/v1/mail/za/folders")).bearer_auth(&tok).send().await.unwrap().json().await.unwrap();
    assert!(f["keys"][0]["verified"] == false && f["keys"][0]["sealing"] == false && f["keys"][0]["refused"] == true, "{f}");
    // Refused for good: proving the same record again doesn't bring it back.
    za::lock(&s.state, bob.id);
    assert_eq!(za_register(&s, &tok, "/v1/mail/za", &inbox, &sk, &za_folder_record(&sk, &inbox, 1, &fsk, &fpk, true)).await, 409);
    let f: Value = c.get(format!("{base}/v1/mail/za/folders")).bearer_auth(&tok).send().await.unwrap().json().await.unwrap();
    assert_eq!(f["keys"][0]["sealing"], false, "{f}");
    let boxes: Value = c.get(format!("{base}/v1/mail/za/mailboxes")).bearer_auth(&tok).send().await.unwrap().json().await.unwrap();
    let ib = boxes["mailboxes"].as_array().unwrap().iter().find(|m| m["id"] == inbox.as_str()).unwrap().clone();
    assert_eq!(ib["sealTo"], json!({"fv": 1}), "{boxes}");
    mail_bob(&s, "after the refusal").await;
    let page: Value = c.get(format!("{base}/v1/mail/za/mailboxes/{inbox}/messages?since=0")).bearer_auth(&tok).send().await.unwrap().json().await.unwrap();
    assert!(page["messages"].as_array().unwrap().iter().all(|m| m["folder"].is_null()), "{page}");
    // A new version made right is sealed to.
    let (fsk2, fpk2) = za_keypair(25);
    let good = za_folder_record(&sk, &inbox, 2, &fsk2, &fpk2, false);
    let c2 = reqwest::Client::new();
    let ch: Value = c2.post(format!("{base}/v1/mail/za/folders/{inbox}/2/challenge")).bearer_auth(&tok).send().await.unwrap().json().await.unwrap();
    let nonce = za::open(&sk, &za::unb64(ch["challenge"].as_str().unwrap()).unwrap(), "pinal-za/v1 folder-challenge", ch["aad"].as_str().unwrap()).unwrap();
    let r = c2.put(format!("{base}/v1/mail/za/folders/{inbox}/2")).bearer_auth(&tok).header("za-proof", format!("{}.{}", ch["expires"], za::b64(&nonce))).json(&good).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 201);
    let boxes: Value = c.get(format!("{base}/v1/mail/za/mailboxes")).bearer_auth(&tok).send().await.unwrap().json().await.unwrap();
    let ib = boxes["mailboxes"].as_array().unwrap().iter().find(|m| m["id"] == inbox.as_str()).unwrap().clone();
    assert_eq!(ib["sealTo"], json!({"fv": 2, "folder": inbox}), "{boxes}");
}

/// Calendars and address books get folder keys too (phase 6 of
/// ZERO-ACCESS.md): registered over `/v1/dav/za/folders`, sealed to by the
/// server's own writes (`PZD2`), named in listings, and resealed in Open
/// mode when an object is sealed to another key or bound elsewhere.
#[tokio::test]
async fn zero_access_calendar_folder_keys() {
    let _za = ZA_SERIAL.lock().await;
    use picacho_server::za;
    let s = server().await;
    let (bob, tok, pk) = zero_access_bob(&s).await;
    let (sk, _) = za_keypair(9);
    let (fsk, fpk) = za_keypair(22);
    let c = reqwest::Client::new();
    let base = format!("http://{}", s.web);
    let b64 = |d: &[u8]| base64::engine::general_purpose::STANDARD.encode(d);
    let unb64 = |d: &Value| base64::engine::general_purpose::STANDARD.decode(d.as_str().unwrap()).unwrap();
    let list: Value = c.get(format!("{base}/v1/dav/za/collections")).bearer_auth(&tok).send().await.unwrap().json().await.unwrap();
    let cal_json = list["collections"].as_array().unwrap().iter().find(|x| x["kind"] == "calendar").unwrap().clone();
    let cal = cal_json["id"].as_str().unwrap().to_string();
    assert_eq!(cal_json["sealTo"], json!({"fv": 1}), "{list}");
    let record = za_folder_record(&sk, &cal, 1, &fsk, &fpk, false);
    // Mail's routes don't take a calendar's key; a collection that isn't the
    // caller's, or a name that isn't a collection's, is refused here.
    assert_eq!(c.put(format!("{base}/v1/mail/za/folders/{cal}/1")).bearer_auth(&tok).json(&record).send().await.unwrap().status().as_u16(), 400);
    assert_eq!(c.post(format!("{base}/v1/dav/za/folders/c999999/1/challenge")).bearer_auth(&tok).send().await.unwrap().status().as_u16(), 404);
    assert_eq!(c.post(format!("{base}/v1/dav/za/folders/m1/1/challenge")).bearer_auth(&tok).send().await.unwrap().status().as_u16(), 400);
    assert_eq!(za_register(&s, &tok, "/v1/dav/za", &cal, &sk, &record).await, 201);
    let f: Value = c.get(format!("{base}/v1/dav/za/folders")).bearer_auth(&tok).send().await.unwrap().json().await.unwrap();
    assert!(f["keys"][0]["folder"] == cal.as_str() && f["keys"][0]["sealing"] == true, "{f}");
    let mf: Value = c.get(format!("{base}/v1/mail/za/folders")).bearer_auth(&tok).send().await.unwrap().json().await.unwrap();
    assert!(mf["folders"].as_array().unwrap().is_empty(), "{mf}");
    let list: Value = c.get(format!("{base}/v1/dav/za/collections")).bearer_auth(&tok).send().await.unwrap().json().await.unwrap();
    let cj = list["collections"].as_array().unwrap().iter().find(|x| x["id"] == cal.as_str()).unwrap().clone();
    assert_eq!(cj["sealTo"], json!({"fv": 1, "folder": cal}), "{list}");
    // What the server writes there itself (scheduling, JMAP, CalDAV in Open
    // mode) is sealed to the folder key.
    let p = picacho_server::dav::store::principal(&s.state, &bob).await.unwrap().unwrap();
    let cal_path = s.state.db.dav_node_by_id(p.id, cal[1..].parse().unwrap()).await.unwrap().unwrap().path;
    let ics = b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//t//EN\r\nBEGIN:VEVENT\r\nUID:fk1\r\nDTSTAMP:20261201T000000Z\r\nDTSTART:20261210T100000Z\r\nSUMMARY:Folder keyed\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
    let node = picacho_server::dav::store::put(&s.state, &p, &format!("{cal_path}/fk1.ics"), ics).await.unwrap().unwrap();
    let objects = |coll: String| {
        let (c, tok) = (c.clone(), tok.clone());
        async move { c.get(format!("http://{}/v1/dav/za/collections/{coll}/objects", s.web)).bearer_auth(&tok).send().await.unwrap().json::<Value>().await.unwrap() }
    };
    let find = |page: &Value, name: &str| page["objects"].as_array().unwrap().iter().find(|o| o["name"] == name).cloned().unwrap_or_else(|| panic!("{name}: {page}"));
    let o = find(&objects(cal.clone()).await, "fk1.ics");
    assert!(o["folder"] == cal.as_str() && o["fv"] == 1, "{o}");
    let data = unb64(&o["data"]);
    assert_eq!(&data[..4], b"PZD2");
    assert!(!data.windows(12).any(|w| w == b"Folder keyed"));
    // It opens with the folder key only: not locked, not with the service
    // key alone (the folder key is opened from its record in Open mode).
    assert!(za::open_dav(bob.id, &data).is_err());
    za::unlock_with_keys(&s.state, bob.id, std::collections::HashMap::from([(1u64, zeroize::Zeroizing::new(sk))]), None).await.unwrap();
    assert_eq!(za::open_dav(bob.id, &data).unwrap(), ics);
    // An app's object sealed to another key: kept as it came, and resealed
    // to the calendar's key by the Open-mode session.
    let service = za::SealKey { key: za::KeyRef::Service(1), public: pk };
    let other = za::seal_dav(&service, b"BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:app1\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n").unwrap();
    let r: Value = c
        .put(format!("{base}/v1/dav/za/collections/{cal}/objects/app1.ics"))
        .bearer_auth(&tok)
        .json(&json!({"data": b64(&other), "uidHash": za::hash_uid(bob.id, "app1"), "comp": "VEVENT"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r["sealTo"], json!({"fv": 1, "folder": cal}), "{r}");
    let mut resealed = false;
    for _ in 0..50 {
        if find(&objects(cal.clone()).await, "app1.ics")["folder"] == cal.as_str() {
            resealed = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(resealed, "the app's object was resealed to the calendar's key");
    // A folder key the account has no record of is refused.
    let unknown = za::seal_dav(&za::SealKey { key: za::KeyRef::Folder("c424242".into(), 1), public: fpk }, b"BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n").unwrap();
    let r = c.put(format!("{base}/v1/dav/za/collections/{cal}/objects/x.ics")).bearer_auth(&tok).json(&json!({"data": b64(&unknown), "uidHash": za::hash_uid(bob.id, "x"), "comp": "VEVENT"})).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 400);
    // Bound into a second calendar (without a folder key): its bindings share
    // one object, so it's resealed to the service key, which opens in both.
    let cal2 = c.post(format!("{base}/v1/dav/za/collections")).bearer_auth(&tok).json(&json!({"kind": "calendar", "name": "Second"})).send().await.unwrap().json::<Value>().await.unwrap()["id"].as_str().unwrap().to_string();
    let cal2_path = s.state.db.dav_node_by_id(p.id, cal2[1..].parse().unwrap()).await.unwrap().unwrap().path;
    picacho_server::dav::store::bind(&s.state, &p, &node, &cal2_path).await.unwrap().unwrap();
    let mut shared = false;
    for _ in 0..50 {
        let o = find(&objects(cal.clone()).await, "fk1.ics");
        if o["folder"].is_null() && o["fv"] == 1 {
            shared = true;
            assert_eq!(find(&objects(cal2.clone()).await, "fk1.ics")["data"], o["data"]);
            assert_eq!(za::open_dav(bob.id, &unb64(&o["data"])).unwrap(), ics);
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(shared, "an object bound into collections with different keys is sealed to the service key");
    // Unbound from the second calendar: back to the first calendar's key.
    assert!(picacho_server::dav::store::delete(&s.state, &p, &format!("{cal2_path}/fk1.ics")).await.unwrap());
    za::reseal_dav_account(&s.state, bob.id, Some(&[cal[1..].parse().unwrap()])).await.unwrap();
    assert_eq!(find(&objects(cal.clone()).await, "fk1.ics")["folder"], cal.as_str());
    za::lock(&s.state, bob.id);
    // After a rotation, the calendar's objects go to the new service key.
    let (_, pk2) = za_keypair(23);
    sqlx::query("UPDATE za_accounts SET version = 2, public_key = $1 WHERE account_id = $2").bind(za::b64(&pk2)).bind(bob.id).execute(&s.state.db.pool).await.unwrap();
    let list: Value = c.get(format!("{base}/v1/dav/za/collections")).bearer_auth(&tok).send().await.unwrap().json().await.unwrap();
    let cj = list["collections"].as_array().unwrap().iter().find(|x| x["id"] == cal.as_str()).unwrap().clone();
    assert_eq!(cj["sealTo"], json!({"fv": 2}), "{list}");
}

/// Mail and calendars from before the account turned zero-access are
/// sealed by the move-over to the folder keys registered by then.
#[tokio::test]
async fn zero_access_migration_seals_to_folder_keys() {
    let _za = ZA_SERIAL.lock().await;
    use picacho_server::za;
    let s = server().await;
    let bob = s.state.db.account_by_email("bob@example.test").await.unwrap().unwrap();
    // Before: a message and an event, readable.
    mail_bob(&s, "from before").await;
    let p = picacho_server::dav::store::principal(&s.state, &bob).await.unwrap().unwrap();
    let cal_node = s.state.db.dav_children(p.id, "calendars").await.unwrap().into_iter().find(|n| n.collection && n.kind == "calendar").unwrap();
    let ics = b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//t//EN\r\nBEGIN:VEVENT\r\nUID:old1\r\nDTSTAMP:20261201T000000Z\r\nDTSTART:20261210T100000Z\r\nSUMMARY:Old event\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
    picacho_server::dav::store::put(&s.state, &p, &format!("{}/old1.ics", cal_node.path), ics).await.unwrap().unwrap();
    // Zero-access now, with folder keys for the inbox and the calendar
    // registered before the move-over runs.
    let (_, tok, _) = zero_access_bob(&s).await;
    let (sk, _) = za_keypair(9);
    let (fsk, fpk) = za_keypair(24);
    let c = reqwest::Client::new();
    let base = format!("http://{}", s.web);
    let boxes: Value = c.get(format!("{base}/v1/mail/za/mailboxes")).bearer_auth(&tok).send().await.unwrap().json().await.unwrap();
    let inbox = boxes["mailboxes"].as_array().unwrap().iter().find(|m| m["name"] == "INBOX").unwrap()["id"].as_str().unwrap().to_string();
    let cal = format!("c{}", cal_node.id);
    assert_eq!(za_register(&s, &tok, "/v1/mail/za", &inbox, &sk, &za_folder_record(&sk, &inbox, 1, &fsk, &fpk, false)).await, 201);
    assert_eq!(za_register(&s, &tok, "/v1/dav/za", &cal, &sk, &za_folder_record(&sk, &cal, 1, &fsk, &fpk, false)).await, 201);
    za::migrate(&s.state, &bob).await.unwrap();
    za::migrate_dav(&s.state, &bob).await.unwrap();
    let page: Value = c.get(format!("{base}/v1/mail/za/mailboxes/{inbox}/messages?since=0")).bearer_auth(&tok).send().await.unwrap().json().await.unwrap();
    let m = &page["messages"][0];
    assert!(m["sealed"] == true && m["folder"] == inbox.as_str(), "{page}");
    let objs: Value = c.get(format!("{base}/v1/dav/za/collections/{cal}/objects")).bearer_auth(&tok).send().await.unwrap().json().await.unwrap();
    let o = &objs["objects"][0];
    assert!(o["sealed"] == true && o["folder"] == cal.as_str(), "{objs}");
    assert!(!objs.to_string().contains("Old event") && !page.to_string().contains("from before"));
}

#[tokio::test]
async fn zero_access_send_checks_recipients_and_hold_time() {
    let _za = ZA_SERIAL.lock().await;
    let s = server().await;
    let (bob, tok, _) = zero_access_bob(&s).await;
    let mut st = (*s.state.settings()).clone();
    st.limits.max_hold_days = 2;
    s.state.save_settings(st).await.unwrap();
    let c = reqwest::Client::new();
    let base = format!("http://{}", s.web);
    let msg = base64::engine::general_purpose::STANDARD.encode("From: bob@example.test\r\nTo: x@example.test\r\nSubject: s\r\n\r\nhi\r\n");
    let send = |body: Value| c.post(format!("{base}/v1/mail/za/send")).bearer_auth(&tok).json(&body).send();
    let at = |secs: i64| picacho_server::time::utc_date(picacho_server::util::now() + secs);
    let submissions = || async { s.state.db.submissions(bob.id).await.unwrap().len() };
    // Nor what a relay peer's server refuses (RFC 3865).
    refusing_peer(&s).await;
    let ad = base64::engine::general_purpose::STANDARD.encode("From: bob@example.test\r\nSolicitation: net.example:ADV\r\n\r\nbuy\r\n");
    let r = send(json!({"rcptTo": ["amy@example.test", "ana@home.test"], "message": ad})).await.unwrap();
    assert_eq!(r.status().as_u16(), 400);
    let v: Value = r.json().await.unwrap();
    assert_eq!((&v["error"], &v["invalidRecipients"]), (&json!("invalid_recipients"), &json!(["ana@home.test"])), "{v}");
    assert_eq!(submissions().await, 0);
    // A local mailbox that doesn't exist: refused, nothing submitted.
    let r = send(json!({"rcptTo": ["amy@example.test", "nobody@example.test"], "message": msg})).await.unwrap();
    assert_eq!(r.status().as_u16(), 400);
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["error"], "invalid_recipients", "{v}");
    assert_eq!(v["invalidRecipients"], json!(["nobody@example.test"]));
    // An entry that isn't an address isn't dropped silently.
    let r = send(json!({"rcptTo": ["amy@example.test", "not an address"], "message": msg})).await.unwrap();
    assert_eq!(r.status().as_u16(), 400);
    // Outside recipients when the account may not send outside.
    sqlx::query("UPDATE accounts SET can_send_external = 0 WHERE id = $1").bind(bob.id).execute(&s.state.db.pool).await.unwrap();
    let r = send(json!({"rcptTo": ["someone@elsewhere.test"], "message": msg})).await.unwrap();
    assert_eq!(r.status().as_u16(), 403);
    assert_eq!(r.json::<Value>().await.unwrap()["error"], "forbidden_recipient");
    // sendAt beyond limits.max_hold_days, or not a date-time.
    let r = send(json!({"rcptTo": ["amy@example.test"], "message": msg, "sendAt": at(3 * 86_400)})).await.unwrap();
    assert_eq!(r.status().as_u16(), 400);
    assert_eq!(r.json::<Value>().await.unwrap()["error"], "invalid_send_at");
    let r = send(json!({"rcptTo": ["amy@example.test"], "message": msg, "sendAt": "next tuesday"})).await.unwrap();
    assert_eq!(r.status().as_u16(), 400);
    assert_eq!(submissions().await, 0);
    // Within the limit: held.
    let r = send(json!({"rcptTo": ["amy@example.test"], "message": msg, "sendAt": at(86_400)})).await.unwrap();
    assert_eq!(r.status().as_u16(), 202);
    let list = s.state.db.submissions(bob.id).await.unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].undo_status, "pending");
    // No holding at all when the server doesn't hold messages.
    let mut st = (*s.state.settings()).clone();
    st.limits.max_hold_days = 0;
    s.state.save_settings(st).await.unwrap();
    let r = send(json!({"rcptTo": ["amy@example.test"], "message": msg, "sendAt": at(3600)})).await.unwrap();
    assert_eq!(r.status().as_u16(), 400);
}

/// The rest of `/v1/mail/za/send`'s checks, each refusing before anything
/// is submitted or counted against the hourly limit: no recipients, more
/// than limits.max_recipients, a disabled local mailbox, a From the
/// account doesn't own, a sendAt that isn't a string. Repeated recipients
/// are sent to once, and a sendAt already past sends now.
#[tokio::test]
async fn zero_access_send_refusals_submit_nothing() {
    let _za = ZA_SERIAL.lock().await;
    let s = server().await;
    let (bob, tok, _) = zero_access_bob(&s).await;
    let mut st = (*s.state.settings()).clone();
    st.limits.max_hold_days = 2;
    st.limits.max_recipients = 3;
    st.limits.send_rate_per_hour = 2;
    st.security.enforce_sender_ownership = true;
    s.state.save_settings(st).await.unwrap();
    let d = s.state.db.domain_by_name("example.test").await.unwrap().unwrap();
    let hash = picacho_server::auth::hash_password(PW).unwrap();
    let gone = s.state.db.create_account("gone@example.test", d.id, &hash, "Gone", "user", 0).await.unwrap();
    let mut g = s.state.db.get_account(gone).await.unwrap().unwrap();
    g.active = false;
    s.state.db.update_account(&g).await.unwrap();
    let c = reqwest::Client::new();
    let base = format!("http://{}", s.web);
    let msg = |from: &str| base64::engine::general_purpose::STANDARD.encode(format!("From: {from}\r\nTo: amy@example.test\r\nSubject: s\r\n\r\nhi\r\n"));
    let send = |body: Value| c.post(format!("{base}/v1/mail/za/send")).bearer_auth(&tok).json(&body).send();
    let refused = |status: u16, error: &'static str, body: Value| {
        let send = &send;
        async move {
            let r = send(body.clone()).await.unwrap();
            let got = r.status().as_u16();
            let v: Value = r.json().await.unwrap();
            assert_eq!((got, v["error"].as_str()), (status, Some(error)), "{body}: {v}");
            v
        }
    };
    let ok = msg("bob@example.test");
    refused(400, "invalid_request", json!({"rcptTo": [], "message": ok})).await;
    refused(400, "invalid_request", json!({"message": ok})).await;
    refused(400, "too_many_recipients", json!({"rcptTo": ["a@example.test", "b@example.test", "c@example.test", "d@example.test"], "message": ok})).await;
    let v = refused(400, "invalid_recipients", json!({"rcptTo": ["amy@example.test", "gone@example.test"], "message": ok})).await;
    assert_eq!(v["invalidRecipients"], json!(["gone@example.test"]));
    refused(400, "invalid_recipients", json!({"rcptTo": ["amy@example.test", 42], "message": ok})).await;
    refused(403, "forbidden_from", json!({"rcptTo": ["amy@example.test"], "message": ok, "mailFrom": "amy@example.test"})).await;
    refused(403, "forbidden_from", json!({"rcptTo": ["amy@example.test"], "message": msg("amy@example.test")})).await;
    refused(400, "invalid_send_at", json!({"rcptTo": ["amy@example.test"], "message": ok, "sendAt": 1767225600})).await;
    assert_eq!(s.state.db.submissions(bob.id).await.unwrap().len(), 0, "nothing was submitted");

    // Within the hourly limit of 2 even after all of those: repeats are sent
    // to once, and a time already past sends now.
    let past = picacho_server::time::utc_date(picacho_server::util::now() - 3600);
    let r = send(json!({"rcptTo": ["amy@example.test", "AMY@example.test"], "message": ok, "sendAt": past})).await.unwrap();
    assert_eq!(r.status().as_u16(), 202, "{}", r.text().await.unwrap());
    let list = s.state.db.submissions(bob.id).await.unwrap();
    assert_eq!(list.len(), 1);
    assert!(list[0].send_at <= picacho_server::time::Utc::now().timestamp(), "not held");
    let mut delivered = false;
    for _ in 0..50 {
        let amy = s.state.db.account_by_email("amy@example.test").await.unwrap().unwrap();
        let inbox = s.state.db.mailbox(amy.id, "INBOX").await.unwrap().unwrap();
        let (n, _, _) = s.state.db.mailbox_counts(inbox.id).await.unwrap();
        if n > 0 {
            assert_eq!(n, 1, "one copy for the repeated recipient");
            delivered = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(delivered, "sent now");
    let r = send(json!({"rcptTo": ["amy@example.test"], "message": ok})).await.unwrap();
    assert_eq!(r.status().as_u16(), 202);
    let r = send(json!({"rcptTo": ["amy@example.test"], "message": ok})).await.unwrap();
    assert_eq!(r.status().as_u16(), 429, "the third send in the hour");
}

#[tokio::test]
async fn zero_access_patch_registers_keywords_and_cors_allows_za_methods() {
    let _za = ZA_SERIAL.lock().await;
    let s = server().await;
    let (_, tok, _) = zero_access_bob(&s).await;
    let mut m = Smtp::connect(s.smtp).await;
    m.cmd("EHLO c").await;
    m.cmd("MAIL FROM:<amy@example.test>").await;
    m.cmd("RCPT TO:<bob@example.test>").await;
    assert!(m.data("From: amy@example.test\r\nSubject: pin me\r\n\r\nbody").await.starts_with("250"));
    let c = reqwest::Client::new();
    let base = format!("http://{}", s.web);
    let boxes: Value = c.get(format!("{base}/v1/mail/za/mailboxes")).bearer_auth(&tok).send().await.unwrap().json().await.unwrap();
    let inbox = boxes["mailboxes"].as_array().unwrap().iter().find(|m| m["name"] == "INBOX").unwrap()["id"].as_str().unwrap().to_string();
    let page: Value = c.get(format!("{base}/v1/mail/za/mailboxes/{inbox}/messages?since=0")).bearer_auth(&tok).send().await.unwrap().json().await.unwrap();
    let id = page["messages"][0]["id"].as_str().unwrap().to_string();
    let mb = |id: &str| id[1..].parse::<i64>().unwrap();
    let r = c.patch(format!("{base}/v1/mail/za/messages/{id}")).bearer_auth(&tok).json(&json!({"flags": ["\\Seen", "$Pinned"]})).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let kws = s.state.db.mailbox_by_id(mb(&inbox)).await.unwrap().unwrap().keywords;
    assert!(kws.split_whitespace().any(|k| k == "$Pinned"), "{kws}");
    // Moved without new flags: the keywords are known in the destination too.
    let r: Value = c.post(format!("{base}/v1/mail/za/mailboxes")).bearer_auth(&tok).json(&json!({"name": "Pinned"})).send().await.unwrap().json().await.unwrap();
    let dst = r["id"].as_str().unwrap().to_string();
    let r = c.patch(format!("{base}/v1/mail/za/messages/{id}")).bearer_auth(&tok).json(&json!({"mailboxId": dst})).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let kws = s.state.db.mailbox_by_id(mb(&dst)).await.unwrap().unwrap().keywords;
    assert!(kws.split_whitespace().any(|k| k == "$Pinned"), "{kws}");
    // CORS preflights for the ciphertext routes' PUT, DELETE, If-Match and Range.
    for (path, method, hdrs) in [
        (format!("/v1/mail/za/messages/{id}"), "DELETE", "if-match"),
        (format!("/v1/mail/za/messages/{id}/blob"), "GET", "range"),
        ("/v1/mail/za/folders/inbox/1".to_string(), "PUT", "content-type"),
        ("/v1/dav/za/collections/c1/objects/e1.ics".to_string(), "PUT", "if-match"),
    ] {
        let r = c
            .request(reqwest::Method::OPTIONS, format!("{base}{path}"))
            .header("origin", "https://app.example")
            .header("access-control-request-method", method)
            .header("access-control-request-headers", hdrs)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status().as_u16(), 204, "{path}");
        let h = |n: &str| r.headers().get(n).and_then(|v| v.to_str().ok()).unwrap_or("").to_ascii_lowercase();
        let methods = h("access-control-allow-methods");
        assert!(methods.contains("put") && methods.contains("delete"), "{path}: {methods}");
        let allowed = h("access-control-allow-headers");
        assert!(allowed.contains("if-match") && allowed.contains("range"), "{path}: {allowed}");
        assert!(h("access-control-expose-headers").contains("etag"));
    }
}

#[tokio::test]
async fn zero_access_paging_and_mailboxes() {
    let _za = ZA_SERIAL.lock().await;
    let s = server().await;
    let (bob, tok, _) = zero_access_bob(&s).await;
    for i in 0..5 {
        let mut m = Smtp::connect(s.smtp).await;
        m.cmd("EHLO c").await;
        m.cmd("MAIL FROM:<amy@example.test>").await;
        m.cmd("RCPT TO:<bob@example.test>").await;
        assert!(m.data(&format!("From: amy@example.test\r\nSubject: number {i}\r\n\r\nbody {i}")).await.starts_with("250"));
    }
    let c = reqwest::Client::new();
    let base = format!("http://{}", s.web);
    let boxes: Value = c.get(format!("{base}/v1/mail/za/mailboxes")).bearer_auth(&tok).send().await.unwrap().json().await.unwrap();
    // The number the apps bind sealed keys to.
    assert_eq!(boxes["accountId"], format!("a{}", bob.id));
    // Mail's mode and key version, for the app's settings and key rotation.
    assert_eq!((boxes["mode"].as_str(), boxes["version"].as_u64()), (Some("private"), Some(1)));
    let inbox_json = boxes["mailboxes"].as_array().unwrap().iter().find(|m| m["name"] == "INBOX").unwrap().clone();
    assert_eq!((inbox_json["total"].as_i64(), inbox_json["unread"].as_i64()), (Some(5), Some(5)));
    let inbox = inbox_json["id"].as_str().unwrap().to_string();
    // Newest first, two at a time.
    let page: Value = c.get(format!("{base}/v1/mail/za/mailboxes/{inbox}/messages?before=1000000&limit=2")).bearer_auth(&tok).send().await.unwrap().json().await.unwrap();
    let uids: Vec<i64> = page["messages"].as_array().unwrap().iter().map(|m| m["uid"].as_i64().unwrap()).collect();
    assert_eq!(uids, vec![5, 4], "{page}");
    assert_eq!(page["before"], 4);
    let page: Value = c.get(format!("{base}/v1/mail/za/mailboxes/{inbox}/messages?before=4&limit=10")).bearer_auth(&tok).send().await.unwrap().json().await.unwrap();
    assert_eq!(page["messages"].as_array().unwrap().len(), 3);
    assert!(page.get("before").is_none());
    // By mod-sequence, paged with the cursor.
    let mut seen = Vec::new();
    let mut cursor = String::new();
    loop {
        let url = if cursor.is_empty() { format!("{base}/v1/mail/za/mailboxes/{inbox}/messages?since=0&limit=2") } else { format!("{base}/v1/mail/za/mailboxes/{inbox}/messages?since=0&limit=2&cursor={cursor}") };
        let page: Value = c.get(url).bearer_auth(&tok).send().await.unwrap().json().await.unwrap();
        seen.extend(page["messages"].as_array().unwrap().iter().map(|m| m["uid"].as_i64().unwrap()));
        match page["cursor"].as_str() {
            Some(next) => cursor = next.to_string(),
            None => break,
        }
    }
    assert_eq!(seen, vec![1, 2, 3, 4, 5]);
    // Mailboxes: made (with parents), renamed, removed.
    let r = c.post(format!("{base}/v1/mail/za/mailboxes")).bearer_auth(&tok).json(&json!({"name": "Projects/Été"})).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 201);
    let made: Value = r.json().await.unwrap();
    assert_eq!(made["name"], "Projects/Été");
    let id = made["id"].as_str().unwrap().to_string();
    assert_eq!(c.post(format!("{base}/v1/mail/za/mailboxes")).bearer_auth(&tok).json(&json!({"name": "Projects/Été"})).send().await.unwrap().status().as_u16(), 409);
    assert_eq!(c.post(format!("{base}/v1/mail/za/mailboxes")).bearer_auth(&tok).json(&json!({"name": "a//b"})).send().await.unwrap().status().as_u16(), 400);
    let r: Value = c.patch(format!("{base}/v1/mail/za/mailboxes/{id}")).bearer_auth(&tok).json(&json!({"name": "Projects/Hiver"})).send().await.unwrap().json().await.unwrap();
    assert_eq!(r["name"], "Projects/Hiver");
    // The renamed mailbox keeps its subscription; an unsubscribed one stays unsubscribed.
    let subs = s.state.db.subscriptions(bob.id).await.unwrap();
    assert!(subs.contains(&"Projects/Hiver".to_string()) && !subs.iter().any(|n| n.starts_with("Projects/&")), "{subs:?}");
    s.state.db.unsubscribe(bob.id, "Projects/Hiver").await.unwrap();
    let r: Value = c.patch(format!("{base}/v1/mail/za/mailboxes/{id}")).bearer_auth(&tok).json(&json!({"name": "Projects/Winter"})).send().await.unwrap().json().await.unwrap();
    assert_eq!(r["name"], "Projects/Winter");
    let subs = s.state.db.subscriptions(bob.id).await.unwrap();
    assert!(!subs.iter().any(|n| n.starts_with("Projects/")), "{subs:?}");
    assert_eq!(c.patch(format!("{base}/v1/mail/za/mailboxes/{inbox}")).bearer_auth(&tok).json(&json!({"name": "Other"})).send().await.unwrap().status().as_u16(), 403);
    let boxes: Value = c.get(format!("{base}/v1/mail/za/mailboxes")).bearer_auth(&tok).send().await.unwrap().json().await.unwrap();
    let parent = boxes["mailboxes"].as_array().unwrap().iter().find(|m| m["name"] == "Projects").unwrap()["id"].as_str().unwrap().to_string();
    assert_eq!(c.delete(format!("{base}/v1/mail/za/mailboxes/{parent}")).bearer_auth(&tok).send().await.unwrap().status().as_u16(), 409);
    assert!(boxes["mailboxes"].as_array().unwrap().iter().any(|m| m["name"] == "Projects/Winter"));
    assert_eq!(c.delete(format!("{base}/v1/mail/za/mailboxes/{id}")).bearer_auth(&tok).send().await.unwrap().status().as_u16(), 204);
    assert_eq!(c.delete(format!("{base}/v1/mail/za/mailboxes/{inbox}")).bearer_auth(&tok).send().await.unwrap().status().as_u16(), 403);
}

#[tokio::test]
async fn zero_access_calendars_and_contacts() {
    let _za = ZA_SERIAL.lock().await;
    let s = server().await;
    let (bob, tok, pk) = zero_access_bob(&s).await;
    let c = reqwest::Client::new();
    let base = format!("http://{}", s.web);
    let b64 = |d: &[u8]| base64::engine::general_purpose::STANDARD.encode(d);
    // Made on first use, with the default calendar and address book.
    let list: Value = c.get(format!("{base}/v1/dav/za/collections")).bearer_auth(&tok).send().await.unwrap().json().await.unwrap();
    assert_eq!(list["accountId"], format!("a{}", bob.id));
    let cal = list["collections"].as_array().unwrap().iter().find(|x| x["kind"] == "calendar").unwrap_or_else(|| panic!("{list}"))["id"].as_str().unwrap().to_string();
    let book = list["collections"].as_array().unwrap().iter().find(|x| x["kind"] == "addressbook").unwrap()["id"].as_str().unwrap().to_string();
    // A sealed event, as the app seals it.
    let key = picacho_server::za::MailKey { version: 1, public: pk, mode: "private".into() };
    let event = b"BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:e1\r\nSUMMARY:Secret meeting\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
    let sealed = picacho_server::za::seal_dav(&picacho_server::za::SealKey::service(&key), event).unwrap();
    let uid = picacho_server::za::hash_uid(bob.id, "e1");
    let r = c.put(format!("{base}/v1/dav/za/collections/{cal}/objects/e1.ics")).bearer_auth(&tok).json(&json!({"data": b64(&sealed), "uidHash": uid, "comp": "VEVENT", "ifNoneMatch": "*"})).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 201);
    let etag = r.json::<Value>().await.unwrap()["etag"].as_str().unwrap().to_string();
    // Plaintext is refused; so is a second object with the same UID.
    assert_eq!(c.put(format!("{base}/v1/dav/za/collections/{cal}/objects/e2.ics")).bearer_auth(&tok).json(&json!({"data": b64(event), "uidHash": uid, "comp": "VEVENT"})).send().await.unwrap().status().as_u16(), 400);
    assert_eq!(c.put(format!("{base}/v1/dav/za/collections/{cal}/objects/e2.ics")).bearer_auth(&tok).json(&json!({"data": b64(&sealed), "uidHash": uid, "comp": "VEVENT"})).send().await.unwrap().status().as_u16(), 409);
    assert_eq!(c.put(format!("{base}/v1/dav/za/collections/{cal}/objects/..%2Fx.ics")).bearer_auth(&tok).json(&json!({"data": b64(&sealed), "uidHash": uid, "comp": "VEVENT"})).send().await.unwrap().status().as_u16(), 400);
    // Listed whole, then by changes.
    let page: Value = c.get(format!("{base}/v1/dav/za/collections/{cal}/objects")).bearer_auth(&tok).send().await.unwrap().json().await.unwrap();
    let obj = &page["objects"][0];
    assert_eq!(obj["name"], "e1.ics");
    assert_eq!(base64::engine::general_purpose::STANDARD.decode(obj["data"].as_str().unwrap()).unwrap(), sealed);
    let token = page["syncToken"].as_i64().unwrap();
    assert!(!page.to_string().contains("Secret meeting"));
    // Stale write refused; a fresh one goes through.
    let again = picacho_server::za::seal_dav(&picacho_server::za::SealKey::service(&key), event).unwrap();
    assert_eq!(c.put(format!("{base}/v1/dav/za/collections/{cal}/objects/e1.ics")).bearer_auth(&tok).json(&json!({"data": b64(&again), "uidHash": uid, "comp": "VEVENT", "ifMatch": "\"stale\""})).send().await.unwrap().status().as_u16(), 412);
    assert_eq!(c.put(format!("{base}/v1/dav/za/collections/{cal}/objects/e1.ics")).bearer_auth(&tok).json(&json!({"data": b64(&again), "uidHash": uid, "comp": "VEVENT", "ifMatch": etag})).send().await.unwrap().status().as_u16(), 200);
    let raw = c.get(format!("{base}/v1/dav/za/collections/{cal}/objects/e1.ics")).bearer_auth(&tok).send().await.unwrap().bytes().await.unwrap();
    assert_eq!(raw.as_ref(), again.as_slice());
    let changes: Value = c.get(format!("{base}/v1/dav/za/collections/{cal}/objects?since={token}")).bearer_auth(&tok).send().await.unwrap().json().await.unwrap();
    assert_eq!(changes["objects"].as_array().unwrap().len(), 1, "{changes}");
    let token = changes["syncToken"].as_i64().unwrap();
    assert_eq!(c.delete(format!("{base}/v1/dav/za/collections/{cal}/objects/e1.ics")).bearer_auth(&tok).send().await.unwrap().status().as_u16(), 204);
    let changes: Value = c.get(format!("{base}/v1/dav/za/collections/{cal}/objects?since={token}")).bearer_auth(&tok).send().await.unwrap().json().await.unwrap();
    assert_eq!(changes["deleted"], json!(["e1.ics"]));
    assert_eq!(c.get(format!("{base}/v1/dav/za/collections/{cal}/objects?since=999999")).bearer_auth(&tok).send().await.unwrap().status().as_u16(), 410);
    // A card, and a collection made, renamed and removed.
    let card = picacho_server::za::seal_dav(&picacho_server::za::SealKey::service(&key), b"BEGIN:VCARD\r\nVERSION:4.0\r\nUID:c1\r\nFN:Amy\r\nEND:VCARD\r\n").unwrap();
    assert_eq!(c.put(format!("{base}/v1/dav/za/collections/{book}/objects/c1.vcf")).bearer_auth(&tok).json(&json!({"data": b64(&card), "uidHash": picacho_server::za::hash_uid(bob.id, "c1"), "comp": ""})).send().await.unwrap().status().as_u16(), 201);
    assert_eq!(c.put(format!("{base}/v1/dav/za/collections/{book}/objects/c2.ics")).bearer_auth(&tok).json(&json!({"data": b64(&card), "uidHash": picacho_server::za::hash_uid(bob.id, "c2"), "comp": ""})).send().await.unwrap().status().as_u16(), 400);
    let made: Value = c.post(format!("{base}/v1/dav/za/collections")).bearer_auth(&tok).json(&json!({"kind": "calendar", "name": "Work", "color": "#336699"})).send().await.unwrap().json().await.unwrap();
    let work = made["id"].as_str().unwrap().to_string();
    let r: Value = c.patch(format!("{base}/v1/dav/za/collections/{work}")).bearer_auth(&tok).json(&json!({"name": "Office"})).send().await.unwrap().json().await.unwrap();
    assert_eq!(r["name"], "Office");
    assert_eq!(r["color"], "#336699");
    assert_eq!(c.patch(format!("{base}/v1/dav/za/collections/{work}")).bearer_auth(&tok).json(&json!({"color": "blue"})).send().await.unwrap().status().as_u16(), 400);
    assert_eq!(c.delete(format!("{base}/v1/dav/za/collections/{work}")).bearer_auth(&tok).send().await.unwrap().status().as_u16(), 204);
    // In Open mode, CalDAV's own reading opens what the app sealed: same format.
    let p = s.state.db.dav_principal_for_account(bob.id).await.unwrap().unwrap();
    let path = format!("{}/c1.vcf", s.state.db.dav_node_by_id(p.id, book[1..].parse().unwrap()).await.unwrap().unwrap().path);
    let node = s.state.db.dav_node(p.id, &path).await.unwrap().unwrap();
    assert!(picacho_server::dav::read_blob(&s.state, &node).await.is_err(), "locked without the keys");
}

async fn read(r: &mut BufReader<tokio::net::tcp::OwnedReadHalf>) -> String {
    let mut all = String::new();
    loop {
        let mut l = String::new();
        r.read_line(&mut l).await.unwrap();
        all.push_str(&l);
        if l.len() < 4 || l.as_bytes()[3] == b' ' {
            return all;
        }
    }
}

/// What the Picacho app does with tasks over JMAP, read back over CalDAV:
/// waiting (`pinal.tech:waiting`), clearing a due date, one repeat rule
/// (`recurrenceRule`) with an occurrence done through a pointer patch, and
/// a dismissed reminder (`acknowledged`).
#[tokio::test]
async fn jmap_tasks_waiting_due_recurrence_and_acknowledged() {
    let s = server().await;
    let (bob, _) = Jmap::new(&s, "bob@example.test").await;
    let lists = bob.one("TaskList/get", json!({"ids": null})).await;
    let list = lists["list"][0]["id"].as_str().unwrap_or_else(|| panic!("{lists}")).to_string();
    let r = bob.one("Task/set", json!({"create": {"t": {"taskListIds": {&list: true}, "title": "Hear back", "start": "2026-12-01T09:00:00", "due": "2026-12-01T17:00:00", "timeZone": "Etc/UTC",
        "progress": "needs-action", "pinal.tech:waiting": true,
        "recurrenceRule": {"@type": "RecurrenceRule", "frequency": "weekly", "count": 4},
        "alerts": {"a1": {"@type": "Alert", "trigger": {"@type": "OffsetTrigger", "offset": "-PT1H", "relativeTo": "end"}}}}}})).await;
    let task = r["created"]["t"]["id"].as_str().unwrap_or_else(|| panic!("{r}")).to_string();
    let caldav = || async {
        let (_, body) = http(&s, "bob@example.test", "REPORT", "/dav/calendars/bob@example.test/default/", "1", "application/xml", "<C:calendar-query xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:prop><C:calendar-data/></D:prop><C:filter><C:comp-filter name=\"VCALENDAR\"><C:comp-filter name=\"VTODO\"/></C:comp-filter></C:filter></C:calendar-query>").await;
        body
    };
    let body = caldav().await;
    assert!(body.contains("X-PICACHO-TASK-STATUS:WAITING") && body.contains("STATUS:NEEDS-ACTION") && body.contains("RRULE:FREQ=WEEKLY;COUNT=4") && body.contains("DUE:20261201T170000Z"), "{body}");
    let g = bob.one("Task/get", json!({"ids": [&task]})).await;
    let t = &g["list"][0];
    assert_eq!(t["pinal.tech:waiting"], true, "{g}");
    assert_eq!(t["recurrenceRule"]["frequency"], "weekly", "{g}");
    assert_eq!(t["due"], "2026-12-01T17:00:00", "{g}");

    // The first occurrence done and its reminder dismissed, the second
    // due later; no longer waiting; the due date cleared on the series.
    let r = bob.one("Task/set", json!({"update": {&task: {
        "recurrenceOverrides": {"2026-12-01T09:00:00": {"progress": "completed", "progressUpdated": "2026-12-01T12:00:00Z", "alerts/a1/acknowledged": "2026-12-01T16:00:00Z"}},
        "pinal.tech:waiting": null,
    }}})).await;
    assert!(r["updated"].get(&task).is_some(), "{r}");
    let r = bob.one("Task/set", json!({"update": {&task: {"recurrenceOverrides/2026-12-08T09:00:00": {"due": "2026-12-09T17:00:00"}}}})).await;
    assert!(r["updated"].get(&task).is_some(), "{r}");
    let body = caldav().await;
    assert!(!body.contains("X-PICACHO-TASK-STATUS"), "{body}");
    assert!(body.contains("RECURRENCE-ID:20261201T090000Z") && body.contains("COMPLETED:20261201T120000Z") && body.contains("ACKNOWLEDGED:20261201T160000Z"), "{body}");
    assert!(body.contains("RECURRENCE-ID:20261208T090000Z") && body.contains("DUE:20261209T170000Z"), "{body}");
    let g = bob.one("Task/get", json!({"ids": [&task]})).await;
    let t = &g["list"][0];
    assert!(t.get("pinal.tech:waiting").is_none(), "{g}");
    let ov = &t["recurrenceOverrides"];
    assert_eq!(ov["2026-12-01T09:00:00"]["progress"], "completed", "{g}");
    assert_eq!(ov["2026-12-01T09:00:00"]["alerts"]["a1"]["acknowledged"], "2026-12-01T16:00:00Z", "{g}");
    assert_eq!(ov["2026-12-08T09:00:00"]["due"], "2026-12-09T17:00:00", "{g}");

    let r = bob.one("Task/set", json!({"update": {&task: {"due": null, "recurrenceRule": null, "recurrenceOverrides": null}}})).await;
    assert!(r["updated"].get(&task).is_some(), "{r}");
    let body = caldav().await;
    assert!(!body.contains("DUE") && !body.contains("RRULE") && !body.contains("RECURRENCE-ID") && body.contains("DTSTART:20261201T090000Z"), "{body}");
    let g = bob.one("Task/get", json!({"ids": [&task]})).await;
    assert!(g["list"][0].get("due").is_none() && g["list"][0].get("recurrenceRule").is_none(), "{g}");

    // JMAP writes have CalDAV's max-resource-size too (RFC 8620 tooLarge).
    let mut live = (*s.state.settings()).clone();
    live.dav.max_resource_bytes = 2048;
    s.state.save_settings(live).await.unwrap();
    let r = bob.one("Task/set", json!({"update": {&task: {"description": "x".repeat(4096)}}})).await;
    assert_eq!(r["notUpdated"][&task]["type"], "tooLarge", "{r}");
    let r = bob.one("Task/set", json!({"update": {&task: {"title": "Small"}}})).await;
    assert!(r["updated"].get(&task).is_some(), "{r}");
}

/// The other side of the task bridges: a task due on a day with no start
/// (overrides keyed by its due date, waiting in one occurrence), waiting
/// written over CalDAV read over JMAP and given up when the task gets
/// under way, a due date cleared on a task without a start, the plural
/// `recurrenceRules` still taken, and a reminder acknowledged and
/// un-acknowledged on the series itself.
#[tokio::test]
async fn jmap_tasks_due_only_waiting_from_caldav_and_acknowledged_series_alerts() {
    let s = server().await;
    let bob_addr = "bob@example.test";
    let (bob, _) = Jmap::new(&s, bob_addr).await;
    let lists = bob.one("TaskList/get", json!({"ids": null})).await;
    let list = lists["list"][0]["id"].as_str().unwrap_or_else(|| panic!("{lists}")).to_string();
    let (sr, bobr) = (&s, &bob);
    let caldav = |uid: &'static str| async move {
        let (st, b) = http(sr, bob_addr, "GET", &format!("/dav/calendars/{bob_addr}/default/{uid}.ics"), "", "", "").await;
        assert_eq!(st, 200, "{b}");
        b
    };
    let get = |id: String| async move { bobr.one("Task/get", json!({"ids": [id]})).await["list"][0].clone() };

    // Due on a day, daily, no start: occurrences are keyed by their due date.
    let r = bob.one("Task/set", json!({"create": {"d": {"taskListIds": {&list: true}, "uid": "daily", "title": "Water plants", "due": "2026-12-01T00:00:00", "showWithoutTime": true,
        "recurrenceRule": {"@type": "RecurrenceRule", "frequency": "daily", "count": 3}}}})).await;
    let daily = r["created"]["d"]["id"].as_str().unwrap_or_else(|| panic!("{r}")).to_string();
    let b = caldav("daily").await;
    assert!(b.contains("DUE;VALUE=DATE:20261201") && b.contains("RRULE:FREQ=DAILY;COUNT=3") && !b.contains("DTSTART"), "{b}");
    let r = bob.one("Task/set", json!({"update": {&daily: {
        "recurrenceOverrides/2026-12-02T00:00:00": {"progress": "completed", "progressUpdated": "2026-12-02T08:00:00Z"},
        "recurrenceOverrides/2026-12-03T00:00:00": {"pinal.tech:waiting": true},
    }}})).await;
    assert!(r["updated"].get(&daily).is_some(), "{r}");
    let b = caldav("daily").await;
    assert!(b.contains("RECURRENCE-ID;VALUE=DATE:20261202") && b.contains("COMPLETED:20261202T080000Z"), "{b}");
    assert!(b.contains("RECURRENCE-ID;VALUE=DATE:20261203"), "{b}");
    let third = b.split("BEGIN:VTODO").find(|c| c.contains("RECURRENCE-ID;VALUE=DATE:20261203")).unwrap();
    assert!(third.contains("X-PICACHO-TASK-STATUS:WAITING") && third.contains("STATUS:NEEDS-ACTION") && third.contains("DUE;VALUE=DATE:20261203"), "{third}");
    let master = b.split("BEGIN:VTODO").find(|c| c.contains("RRULE")).unwrap();
    assert!(!master.contains("X-PICACHO-TASK-STATUS"), "only that occurrence waits: {master}");
    let t = get(daily.clone()).await;
    assert_eq!(t["showWithoutTime"], true, "{t}");
    assert_eq!(t["recurrenceOverrides"]["2026-12-02T00:00:00"]["progress"], "completed", "{t}");
    assert_eq!(t["recurrenceOverrides"]["2026-12-03T00:00:00"]["pinal.tech:waiting"], true, "{t}");
    assert!(t.get("pinal.tech:waiting").is_none(), "{t}");

    // Waiting written over CalDAV, as the app writes it there.
    let todo = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//t//EN\r\nBEGIN:VTODO\r\nUID:w1\r\nDTSTAMP:20261101T120000Z\r\nSUMMARY:Waiting on Amy\r\nDUE:20261205T170000Z\r\nSTATUS:NEEDS-ACTION\r\nX-PICACHO-TASK-STATUS:WAITING\r\nEND:VTODO\r\nEND:VCALENDAR\r\n";
    assert_eq!(http(&s, bob_addr, "PUT", &format!("/dav/calendars/{bob_addr}/default/w1.ics"), "", "text/calendar", todo).await.0, 201);
    let q = bob.one("Task/query", json!({"filter": {"title": "Waiting on Amy"}})).await;
    let w1 = q["ids"][0].as_str().unwrap_or_else(|| panic!("{q}")).to_string();
    let t = get(w1.clone()).await;
    assert_eq!((t["pinal.tech:waiting"].clone(), t["progress"].clone()), (json!(true), json!("needs-action")), "{t}");
    // Under way: no longer waiting, on either side.
    let r = bob.one("Task/set", json!({"update": {&w1: {"progress": "in-process"}}})).await;
    assert!(r["updated"].get(&w1).is_some(), "{r}");
    let b = caldav("w1").await;
    assert!(b.contains("STATUS:IN-PROCESS") && !b.contains("X-PICACHO-TASK-STATUS"), "{b}");
    assert!(get(w1.clone()).await.get("pinal.tech:waiting").is_none());
    // Asking a task under way to wait changes nothing.
    bob.one("Task/set", json!({"update": {&w1: {"pinal.tech:waiting": true}}})).await;
    assert!(!caldav("w1").await.contains("X-PICACHO-TASK-STATUS"));
    // Its due date cleared: no DUE at all, and none in JMAP.
    let r = bob.one("Task/set", json!({"update": {&w1: {"due": null}}})).await;
    assert!(r["updated"].get(&w1).is_some(), "{r}");
    let b = caldav("w1").await;
    assert!(!b.contains("DUE") && b.contains("SUMMARY:Waiting on Amy"), "{b}");
    assert!(get(w1.clone()).await.get("due").is_none());

    // RFC 8984's plural recurrenceRules on a task still work.
    let r = bob.one("Task/set", json!({"create": {"p": {"taskListIds": {&list: true}, "uid": "plural", "title": "Report", "start": "2026-12-07T09:00:00", "timeZone": "Etc/UTC",
        "recurrenceRules": [{"@type": "RecurrenceRule", "frequency": "monthly", "count": 2}],
        "alerts": {"a1": {"@type": "Alert", "trigger": {"@type": "OffsetTrigger", "offset": "-PT15M"}}}}}})).await;
    let plural = r["created"]["p"]["id"].as_str().unwrap_or_else(|| panic!("{r}")).to_string();
    assert!(caldav("plural").await.contains("RRULE:FREQ=MONTHLY;COUNT=2"));
    assert_eq!(get(plural.clone()).await["recurrenceRule"]["frequency"], "monthly");
    // The series' reminder dismissed by pointer, then brought back.
    let r = bob.one("Task/set", json!({"update": {&plural: {"alerts/a1/acknowledged": "2026-12-07T08:45:00Z"}}})).await;
    assert!(r["updated"].get(&plural).is_some(), "{r}");
    let b = caldav("plural").await;
    assert!(b.contains("BEGIN:VALARM") && b.contains("ACKNOWLEDGED:20261207T084500Z") && b.contains("TRIGGER:-PT15M"), "{b}");
    assert_eq!(get(plural.clone()).await["alerts"]["a1"]["acknowledged"], "2026-12-07T08:45:00Z");
    let r = bob.one("Task/set", json!({"update": {&plural: {"alerts/a1/acknowledged": null}}})).await;
    assert!(r["updated"].get(&plural).is_some(), "{r}");
    let b = caldav("plural").await;
    assert!(b.contains("BEGIN:VALARM") && !b.contains("ACKNOWLEDGED"), "{b}");
    assert!(get(plural.clone()).await["alerts"]["a1"].get("acknowledged").is_none());
    // A malformed acknowledged time is refused, not dropped.
    let r = bob.one("Task/set", json!({"update": {&plural: {"alerts/a1/acknowledged": "yesterday"}}})).await;
    assert!(r["notUpdated"][&plural].is_object(), "{r}");
}

/// A test CA's PEM and an `issue` that makes client certificates naming
/// addresses, as a PEM identity reqwest presents.
struct TestCa {
    pem: String,
    issuer: rcgen::CertifiedIssuer<'static, rcgen::KeyPair>,
}

impl TestCa {
    fn new() -> Self {
        use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair, KeyUsagePurpose};
        let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
        p.distinguished_name.push(DnType::CommonName, "Extras CA");
        p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::DigitalSignature];
        let issuer = CertifiedIssuer::self_signed(p, KeyPair::generate().unwrap()).unwrap();
        Self { pem: issuer.pem(), issuer }
    }
    fn issue(&self, address: &str) -> reqwest::Identity {
        use rcgen::{CertificateParams, DnType, ExtendedKeyUsagePurpose, KeyPair, KeyUsagePurpose, SanType};
        let key = KeyPair::generate().unwrap();
        let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
        p.distinguished_name.push(DnType::CommonName, "app");
        p.subject_alt_names = vec![SanType::Rfc822Name(address.try_into().unwrap())];
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        let cert = p.signed_by(&key, &self.issuer).unwrap();
        reqwest::Identity::from_pem(format!("{}{}", cert.pem(), key.serialize_pem()).as_bytes()).unwrap()
    }
}

fn tls_client(identity: Option<reqwest::Identity>) -> reqwest::Client {
    let mut b = reqwest::Client::builder().danger_accept_invalid_certs(true).use_rustls_tls().redirect(reqwest::redirect::Policy::none());
    if let Some(i) = identity {
        b = b.identity(i);
    }
    b.build().unwrap()
}

/// mTLS on the HTTPS listener as the Picacho app uses it for calendars,
/// contacts and JMAP: with only its client certificate, CalDAV and CardDAV
/// read and write, JMAP uploads, downloads and its event stream work, and
/// the certificate's account is the only one it opens. The plain HTTP
/// listener, with no certificate, never takes an empty password.
#[tokio::test]
async fn mtls_on_https_for_caldav_carddav_and_jmap_blobs_and_events() {
    let ca = TestCa::new();
    let ca_dir = tempfile::tempdir().unwrap();
    let ca_path = ca_dir.path().join("client-ca.pem");
    std::fs::write(&ca_path, &ca.pem).unwrap();
    let s = server_with(|c| {
        c.web.tls = true;
        c.tls.client_ca = Some(ca_path.clone());
    })
    .await;
    assert!(s.state.tls.web_client_auth);
    let base = format!("https://{}", s.web);
    let bob = tls_client(Some(ca.issue("bob@example.test")));
    let dav = |method: &str, path: String, ctype: &str, body: String| {
        bob.request(reqwest::Method::from_bytes(method.as_bytes()).unwrap(), format!("{base}{path}")).header("content-type", ctype).header("depth", "1").body(body).send()
    };

    // CalDAV: write an event, find it with a REPORT.
    let r = dav("PUT", "/dav/calendars/bob@example.test/default/m1.ics".into(), "text/calendar", EVENT.into()).await.unwrap();
    assert_eq!(r.status().as_u16(), 201);
    let q = "<C:calendar-query xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:prop><C:calendar-data/></D:prop><C:filter><C:comp-filter name=\"VCALENDAR\"><C:comp-filter name=\"VEVENT\"/></C:comp-filter></C:filter></C:calendar-query>";
    let r = dav("REPORT", "/dav/calendars/bob@example.test/default/".into(), "application/xml", q.into()).await.unwrap();
    assert_eq!(r.status().as_u16(), 207);
    assert!(r.text().await.unwrap().contains("SUMMARY:Lunch"));
    // CardDAV: write a card, read it back.
    let card = "BEGIN:VCARD\r\nVERSION:4.0\r\nUID:c1\r\nFN:Ana Ek\r\nEND:VCARD\r\n";
    let r = dav("PUT", "/dav/addressbooks/bob@example.test/contacts/c1.vcf".into(), "text/vcard", card.into()).await.unwrap();
    assert_eq!(r.status().as_u16(), 201);
    let r = bob.get(format!("{base}/dav/addressbooks/bob@example.test/contacts/c1.vcf")).send().await.unwrap();
    assert!(r.text().await.unwrap().contains("FN:Ana Ek"));
    // Another account's home stays closed.
    let r = dav("PROPFIND", "/dav/calendars/amy@example.test/".into(), "application/xml", String::new()).await.unwrap();
    assert!(matches!(r.status().as_u16(), 403 | 404), "{}", r.status());

    // JMAP: a blob up and down, and the event stream.
    let session: Value = bob.get(format!("{base}/.well-known/jmap")).send().await.unwrap().json().await.unwrap();
    assert_eq!(session["username"], "bob@example.test", "{session}");
    let account = session["primaryAccounts"]["urn:ietf:params:jmap:mail"].as_str().unwrap().to_string();
    let up: Value = bob.post(format!("{base}/jmap/upload/{account}/")).header("content-type", "text/plain").body("certified bytes").send().await.unwrap().json().await.unwrap();
    let blob = up["blobId"].as_str().unwrap_or_else(|| panic!("{up}")).to_string();
    let r = bob.get(format!("{base}/jmap/download/{account}/{blob}/x.txt?type=text/plain")).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert_eq!(r.text().await.unwrap(), "certified bytes");
    let mut r = bob.get(format!("{base}/jmap/eventsource?types=*&closeafter=no&ping=0")).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert!(r.headers()["content-type"].to_str().unwrap().starts_with("text/event-stream"));
    let first = tokio::time::timeout(std::time::Duration::from_secs(5), r.chunk()).await.unwrap().unwrap().unwrap();
    assert!(String::from_utf8_lossy(&first).starts_with(':'), "{first:?}");
    drop(r);
    // Amy's account isn't one Bob's certificate opens, not even its uploads.
    let amy = s.state.db.account_by_email("amy@example.test").await.unwrap().unwrap();
    let r = bob.post(format!("{base}/jmap/upload/a{}/", amy.id)).body("x").send().await.unwrap();
    assert!(r.status().is_client_error(), "{}", r.status());

    // Without the certificate: an empty password is no password.
    let none = tls_client(None);
    let r = none.get(format!("{base}/.well-known/jmap")).basic_auth("bob@example.test", Some("")).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 401);
    let r = none.get(format!("{base}/.well-known/jmap")).basic_auth("bob@example.test", Some(PW)).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 200);

    // Plain HTTP (the usual test server) never has a certificate to go by.
    let plain = server().await;
    assert!(!plain.state.tls.web_client_auth);
    let c = reqwest::Client::new();
    let r = c.get(format!("http://{}/.well-known/jmap", plain.web)).basic_auth("bob@example.test", Some("")).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 401);
    let r = c.request(reqwest::Method::from_bytes(b"PROPFIND").unwrap(), format!("http://{}/dav/", plain.web)).header("depth", "0").send().await.unwrap();
    assert_eq!(r.status().as_u16(), 401);
}

/// The href of the collection in a PROPFIND answer whose displayname is `name`.
fn href_named(body: &str, name: &str) -> String {
    body.split("<D:response>").find(|r| r.contains(&format!("<D:displayname>{name}</D:displayname>"))).and_then(|r| r.split("<D:href>").nth(1)).and_then(|h| h.split("</D:href>").next()).unwrap_or_else(|| panic!("no {name} in {body}")).to_string()
}

#[tokio::test]
async fn jmap_collection_properties_are_kept_on_the_dav_collection() {
    let s = server().await;
    let (bob, _) = Jmap::new(&s, "bob@example.test").await;
    let alert = |offset: &str| json!({"@type": "Alert", "trigger": {"@type": "OffsetTrigger", "offset": offset}, "action": "display"});

    // Create with every writable property: the answer holds what the
    // server defaulted, not what was sent.
    let r = bob
        .one("Calendar/set", json!({"create": {"c": {"name": "Work", "color": "#3a7", "sortOrder": 3, "isSubscribed": false, "isVisible": false,
            "timeZone": "Europe/Berlin", "includeInAvailability": "attending", "defaultAlertsWithTime": {"d1": alert("-PT15M")}, "defaultAlertsWithoutTime": {}}}}))
        .await;
    let created = &r["created"]["c"];
    let work = created["id"].as_str().unwrap_or_else(|| panic!("{r}")).to_string();
    assert!(created["isDefault"].is_boolean(), "{r}");
    assert!(created.get("myRights").is_some() && created.get("timeZone").is_none() && created.get("name").is_none(), "{r}");
    let get = |id: String, kind: &'static str| {
        let bob = &bob;
        async move { bob.one(&format!("{kind}/get"), json!({"ids": [id]})).await["list"][0].clone() }
    };
    let c = get(work.clone(), "Calendar").await;
    assert_eq!(c["isDefault"], created["isDefault"], "{c}");
    assert_eq!((c["name"].clone(), c["color"].clone(), c["sortOrder"].clone()), (json!("Work"), json!("#3a7"), json!(3)), "{c}");
    assert_eq!((c["isSubscribed"].clone(), c["isVisible"].clone()), (json!(false), json!(false)), "{c}");
    assert_eq!((c["timeZone"].clone(), c["includeInAvailability"].clone()), (json!("Europe/Berlin"), json!("attending")), "{c}");
    assert_eq!(c["defaultAlertsWithTime"], json!({"d1": alert("-PT15M")}), "{c}");
    assert_eq!(c["defaultAlertsWithoutTime"], json!({}), "{c}");

    // CalDAV sees the same calendar: zone, transparency, default alarms.
    let home = "/dav/calendars/bob@example.test/";
    let (_, body) = http(&s, "bob@example.test", "PROPFIND", home, "1", "application/xml", "<D:propfind xmlns:D=\"DAV:\"><D:prop><D:displayname/></D:prop></D:propfind>").await;
    let href = href_named(&body, "Work");
    let props = "<D:propfind xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\" xmlns:A=\"http://apple.com/ns/ical/\"><D:prop><C:calendar-timezone-id/><C:schedule-calendar-transp/><C:default-alarm-vevent-datetime/><C:default-alarm-vevent-date/><A:calendar-order/></D:prop></D:propfind>";
    let (st, body) = http(&s, "bob@example.test", "PROPFIND", &href, "0", "application/xml", props).await;
    assert_eq!(st, 207);
    assert!(body.contains(">Europe/Berlin</C:calendar-timezone-id>") && body.contains("<C:opaque/>") && body.contains(">3</A:calendar-order>"), "{body}");
    assert!(body.contains("BEGIN:VALARM") && body.contains("TRIGGER:-PT15M") && body.contains("X-JMAP-ID:d1"), "{body}");

    // A patch by path, and back to defaults with null.
    let st = bob.one("Calendar/get", json!({"ids": []})).await["state"].as_str().unwrap().to_string();
    let r = bob
        .one("Calendar/set", json!({"update": {&work: {"defaultAlertsWithTime/d2": alert("-PT1H"), "includeInAvailability": "none", "isVisible": true, "timeZone": null, "sortOrder": null}}}))
        .await;
    assert!(r["updated"].get(&work).is_some(), "{r}");
    let c = get(work.clone(), "Calendar").await;
    assert_eq!(c["defaultAlertsWithTime"], json!({"d1": alert("-PT15M"), "d2": alert("-PT1H")}), "{c}");
    assert_eq!((c["includeInAvailability"].clone(), c["isVisible"].clone(), c["timeZone"].clone(), c["sortOrder"].clone()), (json!("none"), json!(true), Value::Null, json!(0)), "{c}");
    let ch = bob.one("Calendar/changes", json!({"sinceState": st})).await;
    assert_eq!(ch["updated"], json!([work]), "{ch}");
    let (_, body) = http(&s, "bob@example.test", "PROPFIND", &href, "0", "application/xml", props).await;
    assert!(body.contains("<C:transparent/>") && !body.contains("Europe/Berlin"), "{body}");

    // Values that don't fit are refused whole; nothing is half-applied.
    let r = bob.one("Calendar/set", json!({"update": {&work: {"isSubscribed": "yes", "timeZone": "Mars/Olympus_Mons", "includeInAvailability": "sometimes", "name": "Renamed"}}})).await;
    let e = &r["notUpdated"][&work];
    assert_eq!(e["type"], "invalidProperties", "{r}");
    assert_eq!(e["properties"], json!(["includeInAvailability", "isSubscribed", "timeZone"]), "{r}");
    for bad in [json!({"defaultAlertsWithTime": {"bad id!": alert("-PT5M")}}), json!({"defaultAlertsWithTime": {"x": {"@type": "Alert", "trigger": {"@type": "OffsetTrigger", "offset": "soon"}}}}), json!({"sortOrder": -1}), json!({"name": ""}), json!({"defaultAlertsWithoutTime": [1]})] {
        let r = bob.one("Calendar/set", json!({"update": {&work: bad}})).await;
        assert_eq!(r["notUpdated"][&work]["type"], "invalidProperties", "{r}");
    }
    let r = bob.one("Calendar/set", json!({"create": {"x": {"name": "Bad", "includeInAvailability": "maybe"}, "y": {"color": "#fff"}}})).await;
    assert_eq!(r["notCreated"]["x"]["properties"], json!(["includeInAvailability"]), "{r}");
    assert_eq!(r["notCreated"]["y"]["properties"], json!(["name"]), "{r}");
    assert_eq!(get(work.clone(), "Calendar").await["name"], "Work");

    // CalDAV writes show up in JMAP: an all-day default alarm, opaque again.
    let st = bob.one("Calendar/get", json!({"ids": []})).await["state"].as_str().unwrap().to_string();
    let pp = "<D:propertyupdate xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:set><D:prop><C:default-alarm-vevent-date>BEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER;RELATED=START:-PT15H\r\nDESCRIPTION:Event reminder\r\nEND:VALARM\r\n</C:default-alarm-vevent-date><C:schedule-calendar-transp><C:opaque/></C:schedule-calendar-transp><C:calendar-timezone-id>America/New_York</C:calendar-timezone-id></D:prop></D:set></D:propertyupdate>";
    let (st2, body) = http(&s, "bob@example.test", "PROPPATCH", &href, "0", "application/xml", pp).await;
    assert_eq!(st2, 207);
    assert!(!body.contains(" 403 ") && !body.contains(" 424 "), "{body}");
    let ch = bob.one("Calendar/changes", json!({"sinceState": st})).await;
    assert_eq!(ch["updated"], json!([work]), "{ch}");
    let c = get(work.clone(), "Calendar").await;
    assert_eq!(c["defaultAlertsWithoutTime"], json!({"a1": alert("-PT15H")}), "{c}");
    assert_eq!((c["includeInAvailability"].clone(), c["timeZone"].clone()), (json!("all"), json!("America/New_York")), "{c}");
    // A default alarm that isn't VALARMs is refused over CalDAV too.
    let bad = "<D:propertyupdate xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:set><D:prop><C:default-alarm-vevent-date>BEGIN:VEVENT\r\nEND:VEVENT\r\n</C:default-alarm-vevent-date></D:prop></D:set></D:propertyupdate>";
    let (_, body) = http(&s, "bob@example.test", "PROPPATCH", &href, "0", "application/xml", bad).await;
    assert!(body.contains("403"), "{body}");
    // Removed over CalDAV: back to none.
    let rm = "<D:propertyupdate xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:remove><D:prop><C:default-alarm-vevent-date/><C:calendar-timezone/></D:prop></D:remove></D:propertyupdate>";
    http(&s, "bob@example.test", "PROPPATCH", &href, "0", "application/xml", rm).await;
    let c = get(work.clone(), "Calendar").await;
    assert_eq!((c["defaultAlertsWithoutTime"].clone(), c["timeZone"].clone()), (Value::Null, Value::Null), "{c}");

    // The same collection as a task list has its own (VTODO) default alerts
    // and shares the flags and zone.
    let list = work.replacen('c', "l", 1);
    let r = bob.one("TaskList/set", json!({"update": {&list: {"defaultAlertsWithoutTime": {"t1": alert("PT9H")}, "isSubscribed": true, "timeZone": "Asia/Tokyo"}}})).await;
    assert!(r["updated"].get(&list).is_some(), "{r}");
    let l = get(list.clone(), "TaskList").await;
    assert_eq!((l["defaultAlertsWithoutTime"].clone(), l["defaultAlertsWithTime"].clone()), (json!({"t1": alert("PT9H")}), Value::Null), "{l}");
    assert_eq!((l["isSubscribed"].clone(), l["timeZone"].clone()), (json!(true), json!("Asia/Tokyo")), "{l}");
    let c = get(work.clone(), "Calendar").await;
    assert_eq!((c["defaultAlertsWithoutTime"].clone(), c["isSubscribed"].clone(), c["timeZone"].clone()), (Value::Null, json!(true), json!("Asia/Tokyo")), "{c}");
    let (_, body) = http(&s, "bob@example.test", "PROPFIND", &href, "0", "application/xml", "<D:propfind xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:prop><C:default-alarm-vtodo-date/></D:prop></D:propfind>").await;
    assert!(body.contains("TRIGGER:PT9H"), "{body}");
    let r = bob.one("TaskList/set", json!({"create": {"t": {"name": "Chores", "defaultAlertsWithTime": {"x": alert("-PT5M")}, "isVisible": false}}})).await;
    let chores = r["created"]["t"]["id"].as_str().unwrap_or_else(|| panic!("{r}")).to_string();
    let l = get(chores, "TaskList").await;
    assert_eq!((l["defaultAlertsWithTime"].clone(), l["isVisible"].clone()), (json!({"x": alert("-PT5M")}), json!(false)), "{l}");

    // Address books: isSubscribed.
    let book = bob.one("AddressBook/get", json!({"ids": null})).await["list"][0]["id"].as_str().unwrap().to_string();
    let r = bob.one("AddressBook/set", json!({"update": {&book: {"isSubscribed": false, "sortOrder": 7}}})).await;
    assert!(r["updated"].get(&book).is_some(), "{r}");
    let b = get(book.clone(), "AddressBook").await;
    assert_eq!((b["isSubscribed"].clone(), b["sortOrder"].clone()), (json!(false), json!(7)), "{b}");
    let r = bob.one("AddressBook/set", json!({"update": {&book: {"isSubscribed": null}}})).await;
    assert_eq!(r["notUpdated"][&book]["properties"], json!(["isSubscribed"]), "{r}");
}

/// Principal/getAvailability follows the scheduling outbox's rules
/// (src/dav/schedule.rs): floating times in the calendar's time zone, and
/// with lookups between people off, still those who shared a calendar.
#[tokio::test]
async fn availability_reads_floating_times_in_the_calendar_zone_and_follows_shares() {
    let s = server().await;
    let (bob, _) = Jmap::new(&s, "bob@example.test").await;
    let (amy, _) = Jmap::new(&s, "amy@example.test").await;
    let cal = bob.one("Calendar/get", json!({"ids": null})).await["list"][0]["id"].as_str().unwrap().to_string();
    let r = bob.one("Calendar/set", json!({"update": {&cal: {"timeZone": "America/New_York"}}})).await;
    assert!(r["updated"].get(&cal).is_some(), "{r}");
    // A floating 09:00 in New York is 14:00 UTC.
    let floating = EVENT.replace("DTSTART:20261124T090000Z", "DTSTART:20261124T090000").replace("DTEND:20261124T100000Z", "DTEND:20261124T100000");
    let (st, _) = http(&s, "bob@example.test", "PUT", "/dav/calendars/bob@example.test/default/f.ics", "0", "text/calendar", &floating).await;
    assert!(st == 201 || st == 204, "{st}");
    let bob_id = format!("P{}", s.state.db.account_by_email("bob@example.test").await.unwrap().unwrap().id);
    let args = json!({"id": &bob_id, "utcStart": "2026-11-24T00:00:00Z", "utcEnd": "2026-11-25T00:00:00Z"});
    let av = bob.one("Principal/getAvailability", args.clone()).await;
    assert_eq!((av["list"][0]["utcStart"].clone(), av["list"][0]["utcEnd"].clone()), (json!("2026-11-24T14:00:00Z"), json!("2026-11-24T15:00:00Z")), "{av}");
    // The same time free-busy-query gives.
    let fb = "<C:free-busy-query xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><C:time-range start=\"20261124T000000Z\" end=\"20261125T000000Z\"/></C:free-busy-query>";
    let (_, body) = http(&s, "bob@example.test", "REPORT", "/dav/calendars/bob@example.test/default/", "1", "application/xml", fb).await;
    assert!(body.contains("FREEBUSY:20261124T140000Z/20261124T150000Z"), "{body}");

    // Lookups between people off: Amy can't see Bob, nor tell a missing
    // account from one that doesn't share with her.
    let mut set = (*s.state.settings()).clone();
    set.dav.free_busy_lookup = false;
    s.state.save_settings(set).await.unwrap();
    async fn ask(who: &Jmap, mut args: Value) -> Vec<Value> {
        args["accountId"] = json!(who.account);
        who.call(json!([["Principal/getAvailability", args, "0"]])).await
    }
    let r = ask(&amy, args.clone()).await;
    assert_eq!((r[0][0].clone(), r[0][1]["type"].clone()), (json!("error"), json!("forbidden")), "{r:?}");
    let r = ask(&amy, json!({"id": "P999999", "utcStart": "2026-11-24T00:00:00Z", "utcEnd": "2026-11-25T00:00:00Z"})).await;
    assert_eq!(r[0][1]["type"], "forbidden", "{r:?}");
    let q = amy.one("Principal/query", json!({"filter": {"email": "bob@example.test"}})).await;
    assert_eq!(q["ids"], json!([]), "{q}");
    let g = amy.one("Principal/get", json!({"ids": [&bob_id]})).await;
    assert_eq!(g["notFound"], json!([&bob_id]), "{g}");
    // One's own availability is always there.
    assert_eq!(bob.one("Principal/getAvailability", args.clone()).await["list"][0]["utcStart"], "2026-11-24T14:00:00Z");

    // Bob shares free/busy of his calendar with Amy: she finds and reads him.
    let amy_id = format!("P{}", s.state.db.account_by_email("amy@example.test").await.unwrap().unwrap().id);
    let r = bob.one("Calendar/set", json!({"update": {&cal: {"shareWith": {&amy_id: {"mayReadFreeBusy": true}}}}})).await;
    assert!(r["updated"].get(&cal).is_some(), "{r}");
    let q = amy.one("Principal/query", json!({"filter": {"email": "bob@example.test"}})).await;
    assert_eq!(q["ids"], json!([&bob_id]), "{q}");
    let g = amy.one("Principal/get", json!({"ids": [&bob_id]})).await;
    assert_eq!(g["list"][0]["id"], json!(&bob_id), "{g}");
    let av = amy.one("Principal/getAvailability", args.clone()).await;
    assert_eq!(av["list"][0]["utcStart"], "2026-11-24T14:00:00Z", "{av}");
    // Sharing goes one way: Bob still can't read Amy.
    let r = ask(&bob, json!({"id": &amy_id, "utcStart": "2026-11-24T00:00:00Z", "utcEnd": "2026-11-25T00:00:00Z"})).await;
    assert_eq!(r[0][1]["type"], "forbidden", "{r:?}");
    // The CalDAV outbox agrees.
    let request = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\nMETHOD:REQUEST\r\nBEGIN:VFREEBUSY\r\nUID:fb-1\r\nDTSTAMP:20261122T000000Z\r\nDTSTART:20261124T000000Z\r\nDTEND:20261125T000000Z\r\nORGANIZER:mailto:amy@example.test\r\nATTENDEE:mailto:bob@example.test\r\nEND:VFREEBUSY\r\nEND:VCALENDAR\r\n";
    let (st, body) = http(&s, "amy@example.test", "POST", "/dav/calendars/amy@example.test/outbox/", "0", "text/calendar", request).await;
    assert!(st == 200 && body.contains("2.0;Success") && body.contains("FREEBUSY:20261124T140000Z/20261124T150000Z"), "{st} {body}");

    // Sharing turned off: the grant no longer reaches Bob's busy time.
    let mut set = (*s.state.settings()).clone();
    set.dav.sharing = false;
    s.state.save_settings(set).await.unwrap();
    let r = ask(&amy, args.clone()).await;
    assert_eq!(r[0][1]["type"], "forbidden", "{r:?}");
    let (_, body) = http(&s, "amy@example.test", "POST", "/dav/calendars/amy@example.test/outbox/", "0", "text/calendar", request).await;
    assert!(!body.contains("2.0;Success"), "{body}");
}

#[tokio::test]
async fn availability_counts_only_attended_events_in_attending_calendars() {
    let s = server().await;
    let (bob, _) = Jmap::new(&s, "bob@example.test").await;
    let cal = bob.one("Calendar/get", json!({"ids": null})).await["list"][0]["id"].as_str().unwrap().to_string();
    // An invitation Bob declined, and his own event.
    let declined = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//t//EN\r\nBEGIN:VEVENT\r\nUID:inv\r\nDTSTAMP:20261101T120000Z\r\nDTSTART:20261124T090000Z\r\nDTEND:20261124T100000Z\r\nSUMMARY:Pitch\r\nORGANIZER:mailto:carl@other.test\r\nATTENDEE;PARTSTAT=DECLINED:mailto:bob@example.test\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
    let (st, _) = http(&s, "bob@example.test", "PUT", "/dav/calendars/bob@example.test/default/inv.ics", "0", "text/calendar", declined).await;
    assert!(st == 201 || st == 204, "{st}");
    let (st, _) = http(&s, "bob@example.test", "PUT", "/dav/calendars/bob@example.test/default/e1.ics", "0", "text/calendar", EVENT).await;
    assert!(st == 201 || st == 204, "{st}");
    let me = format!("P{}", s.state.db.account_by_email("bob@example.test").await.unwrap().unwrap().id);
    async fn busy_of(bob: &Jmap, me: &str) -> Vec<String> {
        let av = bob.one("Principal/getAvailability", json!({"id": me, "utcStart": "2026-11-24T00:00:00Z", "utcEnd": "2026-11-25T00:00:00Z"})).await;
        // Overlapping busy time is merged: two events at 9 are one period.
        av["list"].as_array().unwrap_or_else(|| panic!("{av}")).iter().map(|b| b["utcStart"].as_str().unwrap().to_string()).collect()
    }
    let busy = |bob| busy_of(bob, &me);
    assert_eq!(busy(&bob).await, vec!["2026-11-24T09:00:00Z"], "all events count");
    bob.one("Calendar/set", json!({"update": {&cal: {"includeInAvailability": "attending"}}})).await;
    // Both events are at 9; the declined one no longer counts, Bob's own does.
    assert_eq!(busy(&bob).await, vec!["2026-11-24T09:00:00Z"]);
    let (st, _) = http(&s, "bob@example.test", "DELETE", "/dav/calendars/bob@example.test/default/e1.ics", "0", "", "").await;
    assert_eq!(st, 204);
    assert!(busy(&bob).await.is_empty(), "the declined invitation is free time");
    // Free/busy over CalDAV agrees.
    let fb = "<C:free-busy-query xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><C:time-range start=\"20261124T000000Z\" end=\"20261125T000000Z\"/></C:free-busy-query>";
    let (_, body) = http(&s, "bob@example.test", "REPORT", "/dav/calendars/bob@example.test/", "1", "application/xml", fb).await;
    assert!(body.contains("BEGIN:VFREEBUSY") && !body.contains("FREEBUSY:20261124T090000Z"), "{body}");
    bob.one("Calendar/set", json!({"update": {&cal: {"includeInAvailability": "all"}}})).await;
    assert_eq!(busy(&bob).await, vec!["2026-11-24T09:00:00Z"]);
    let (_, body) = http(&s, "bob@example.test", "REPORT", "/dav/calendars/bob@example.test/", "1", "application/xml", fb).await;
    assert!(body.contains("FREEBUSY:20261124T090000Z"), "{body}");
}

// ------------------------------------------------------------ zero-access push

/// Reads a Server-Sent Events response one event at a time.
struct Sse {
    r: reqwest::Response,
    buf: String,
}

/// One event: its name, id and data (comments and `retry:` left out).
#[derive(Debug, Default)]
struct SseEvent {
    event: String,
    id: String,
    data: String,
}

impl Sse {
    /// The next event, `None` when the stream ended, or a panic after `secs`.
    async fn next(&mut self, secs: u64) -> Option<SseEvent> {
        let until = tokio::time::Instant::now() + std::time::Duration::from_secs(secs);
        loop {
            while let Some(end) = self.buf.find("\n\n") {
                let block: String = self.buf.drain(..end + 2).collect();
                let mut e = SseEvent::default();
                for line in block.lines() {
                    if let Some(v) = line.strip_prefix("event: ") {
                        e.event = v.into();
                    } else if let Some(v) = line.strip_prefix("id: ") {
                        e.id = v.into();
                    } else if let Some(v) = line.strip_prefix("data: ") {
                        e.data = v.into();
                    }
                }
                if !e.event.is_empty() {
                    return Some(e);
                }
            }
            let chunk = tokio::time::timeout_at(until, self.r.chunk()).await.expect("no event in time").unwrap()?;
            self.buf.push_str(std::str::from_utf8(&chunk).unwrap());
        }
    }

    /// The next `state` event's data, skipping pings.
    async fn state(&mut self, secs: u64) -> Value {
        loop {
            let e = self.next(secs).await.expect("the stream ended");
            if e.event == "state" {
                let v: Value = serde_json::from_str(&e.data).unwrap();
                assert_eq!(v["state"], e.id.as_str(), "the event id is its state");
                return v;
            }
        }
    }
}

async fn deliver_to_bob(s: &Srv, subject: &str) {
    let mut m = Smtp::connect(s.smtp).await;
    m.cmd("EHLO c").await;
    m.cmd("MAIL FROM:<amy@example.test>").await;
    m.cmd("RCPT TO:<bob@example.test>").await;
    assert!(m.data(&format!("From: amy@example.test\r\nSubject: {subject}\r\n\r\nthe code is 1234")).await.starts_with("250"));
}

#[tokio::test]
async fn zero_access_event_stream_announces_opaque_changes() {
    let _za = ZA_SERIAL.lock().await;
    let s = server().await;
    let (_, tok, _) = zero_access_bob(&s).await;
    let c = reqwest::Client::new();
    let base = format!("http://{}", s.web);
    let events = format!("{base}/v1/mail/za/events");
    // A token, and a zero-access account, are required.
    assert_eq!(c.get(&events).send().await.unwrap().status().as_u16(), 401);
    let amy = s.state.db.account_by_email("amy@example.test").await.unwrap().unwrap();
    let (amy_tok, hash, prefix) = picacho_server::auth::generate_token();
    s.state.db.create_token(amy.id, "app", &hash, &prefix, "jmap", None).await.unwrap();
    let r = c.get(&events).bearer_auth(&amy_tok).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 409);
    assert_eq!(r.json::<Value>().await.unwrap()["error"], "not_zero_access");
    assert_eq!(c.get(format!("{events}?ping=soon")).bearer_auth(&tok).send().await.unwrap().status().as_u16(), 400);
    // JMAP (its push included) refuses the account's tokens, as IMAP does.
    let r = c.get(format!("{base}/jmap/eventsource?types=*&closeafter=state&ping=0")).bearer_auth(&tok).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 403);
    assert!(r.text().await.unwrap().contains("zero-access"));
    assert_eq!(c.get(format!("{base}/jmap/session")).bearer_auth(&tok).send().await.unwrap().status().as_u16(), 403);
    let r = c.post(format!("{base}/jmap/api")).bearer_auth(&tok).json(&json!({"using": ["urn:ietf:params:jmap:core"], "methodCalls": []})).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 403);
    assert_eq!(c.get(format!("{base}/jmap/session")).bearer_auth(&amy_tok).send().await.unwrap().status().as_u16(), 200, "other accounts' tokens still work");

    let boxes: Value = c.get(format!("{base}/v1/mail/za/mailboxes")).bearer_auth(&tok).send().await.unwrap().json().await.unwrap();
    let inbox = boxes["mailboxes"].as_array().unwrap().iter().find(|m| m["name"] == "INBOX").unwrap()["id"].as_str().unwrap().to_string();
    let r = c.get(format!("{events}?ping=0")).bearer_auth(&tok).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert_eq!(r.headers()["content-type"], "text/event-stream");
    assert_eq!(r.headers()["access-control-allow-origin"], "*");
    let mut sse = Sse { r, buf: String::new() };
    // First, where things stand: every mailbox.
    let first = sse.state(5).await;
    assert_eq!(first["@type"], "ZaStateChange");
    assert_eq!(first["mailboxesChanged"], true);
    assert_eq!(first["changed"].as_object().unwrap().len(), boxes["mailboxes"].as_array().unwrap().len(), "{first}");
    assert!(first["changed"][&inbox].is_i64());
    // New mail: its mailbox and mod-sequence, nothing about the message.
    deliver_to_bob(&s, "secret plans").await;
    let ev = sse.state(10).await;
    assert_eq!(ev["changed"].as_object().unwrap().keys().collect::<Vec<_>>(), vec![&inbox], "{ev}");
    assert_eq!(ev["mailboxesChanged"], false);
    assert_ne!(ev["state"], first["state"]);
    let page: Value = c.get(format!("{base}/v1/mail/za/mailboxes/{inbox}/messages?since=0")).bearer_auth(&tok).send().await.unwrap().json().await.unwrap();
    assert_eq!(ev["changed"][&inbox], page["modseq"], "the modseq to page from");
    let text = ev.to_string();
    for word in ["secret", "amy", "1234", "INBOX", "Subject"] {
        assert!(!text.contains(word), "{word} in {text}");
    }
    // A new mailbox: the list changed; its name isn't told.
    let r: Value = c.post(format!("{base}/v1/mail/za/mailboxes")).bearer_auth(&tok).json(&json!({"name": "Hidden Name"})).send().await.unwrap().json().await.unwrap();
    let hidden = r["id"].as_str().unwrap().to_string();
    let ev = sse.state(10).await;
    assert_eq!(ev["mailboxesChanged"], true, "{ev}");
    assert!(ev["changed"][&hidden].is_i64(), "{ev}");
    assert!(!ev.to_string().contains("Hidden"));
    // Removed.
    assert_eq!(c.delete(format!("{base}/v1/mail/za/mailboxes/{hidden}")).bearer_auth(&tok).send().await.unwrap().status().as_u16(), 204);
    let ev = sse.state(10).await;
    assert_eq!(ev["destroyed"], json!([hidden]), "{ev}");
    let last = ev["state"].as_str().unwrap().to_string();
    drop(sse);

    // Resuming from the last state: nothing until something changes; with
    // closeafter=state, the stream ends after it.
    let r = c.get(format!("{events}?ping=0&closeafter=state")).bearer_auth(&tok).header("last-event-id", &last).send().await.unwrap();
    let mut sse = Sse { r, buf: String::new() };
    deliver_to_bob(&s, "again").await;
    let ev = sse.state(10).await;
    assert_eq!(ev["mailboxesChanged"], false, "only what's new since Last-Event-ID: {ev}");
    assert_eq!(ev["changed"].as_object().unwrap().len(), 1, "{ev}");
    assert!(sse.next(5).await.is_none(), "closeafter=state ends the stream");
    // From a state that's gone by: everything again, at once.
    let r = c.get(format!("{events}?ping=0&closeafter=state&since={last}")).bearer_auth(&tok).send().await.unwrap();
    let mut sse = Sse { r, buf: String::new() };
    let ev = sse.state(5).await;
    assert_eq!(ev["mailboxesChanged"], true);
    assert!(sse.next(5).await.is_none());
    // Pings, when asked for.
    let r = c.get(format!("{events}?ping=5")).bearer_auth(&tok).send().await.unwrap();
    let mut sse = Sse { r, buf: String::new() };
    sse.state(5).await;
    let e = sse.next(10).await.unwrap();
    assert_eq!((e.event.as_str(), e.data.as_str()), ("ping", "{\"interval\":5}"));
    // Revoking the account's sessions ends the stream.
    picacho_server::za::revoke(&s.state, s.state.db.account_by_email("bob@example.test").await.unwrap().unwrap().id);
    loop {
        match sse.next(10).await {
            None => break,
            Some(e) => assert_eq!(e.event, "ping"),
        }
    }
    // Browsers (EventSource sends no Authorization) open it with a ticket.
    let r = c.post(format!("{events}/ticket")).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 401);
    assert_eq!(c.post(format!("{events}/ticket")).bearer_auth(&amy_tok).send().await.unwrap().status().as_u16(), 409);
    // (Revocation ended the streams open then; new ones may start.)
    let t: Value = c.post(format!("{events}/ticket")).bearer_auth(&tok).send().await.unwrap().json().await.unwrap();
    let ticket = t["ticket"].as_str().unwrap().to_string();
    assert_eq!(t["expiresIn"], 60);
    assert!(t["url"].as_str().unwrap().ends_with(&format!("/v1/mail/za/events?ticket={ticket}")));
    assert!(!t.to_string().contains(&tok), "the token isn't in the URL");
    let r = c.get(format!("{events}?ping=0&closeafter=state&ticket={ticket}")).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let mut sse = Sse { r, buf: String::new() };
    assert_eq!(sse.state(5).await["@type"], "ZaStateChange");
    // Once only, and nothing but our tickets.
    let r = c.get(format!("{events}?ticket={ticket}")).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 401);
    assert_eq!(r.json::<Value>().await.unwrap()["error"], "invalid_ticket");
    assert_eq!(c.get(format!("{events}?ticket=forged")).send().await.unwrap().status().as_u16(), 401);
    // Browsers resume with Last-Event-ID across origins.
    let r = c.request(reqwest::Method::OPTIONS, &events).header("origin", "https://app.example").header("access-control-request-headers", "authorization, last-event-id").send().await.unwrap();
    assert!(r.headers()["access-control-allow-headers"].to_str().unwrap().contains("Last-Event-ID"));
}

/// Decrypts an RFC 8291 push for a receiver key that can be used again,
/// and strips its padding (RFC 8188 2).
fn open_za_push(sk: &p256::SecretKey, ua_pub: &[u8], auth: &[u8], msg: &[u8]) -> Vec<u8> {
    use aes_gcm::aead::{Aead, KeyInit};
    use hmac::{Hmac, Mac};
    let hmac = |k: &[u8], parts: &[&[u8]]| -> Vec<u8> {
        let mut m = <Hmac<sha2::Sha256> as hmac::KeyInit>::new_from_slice(k).unwrap();
        for p in parts {
            m.update(p);
        }
        m.finalize().into_bytes().to_vec()
    };
    let salt = &msg[..16];
    let idlen = msg[20] as usize;
    let as_pub = &msg[21..21 + idlen];
    let ct = &msg[21 + idlen..];
    let peer = p256::PublicKey::from_sec1_bytes(as_pub).unwrap();
    let shared = p256::ecdh::diffie_hellman(sk.to_nonzero_scalar(), peer.as_affine());
    let prk_key = hmac(auth, &[shared.raw_secret_bytes().as_slice()]);
    let ikm = hmac(&prk_key, &[b"WebPush: info\0", ua_pub, as_pub, &[1]]);
    let prk = hmac(salt, &[&ikm]);
    let cek = hmac(&prk, &[b"Content-Encoding: aes128gcm\0", &[1]]);
    let nonce = hmac(&prk, &[b"Content-Encoding: nonce\0", &[1]]);
    let mut plain = aes_gcm::Aes128Gcm::new_from_slice(&cek[..16]).unwrap().decrypt(<&aes_gcm::Nonce<_>>::try_from(&nonce[..12]).unwrap(), ct).unwrap();
    while plain.last() == Some(&0) {
        plain.pop();
    }
    assert_eq!(plain.pop(), Some(2));
    plain
}

#[tokio::test]
async fn zero_access_web_push_is_encrypted_padded_and_verified() {
    let _za = ZA_SERIAL.lock().await;
    use p256::elliptic_curve::sec1::ToSec1Point;
    std::env::set_var("PICACHO_PUSH_ALLOW_PRIVATE", "1");
    let s = server().await;
    let (_, tok, _) = zero_access_bob(&s).await;
    // A push service: keeps what it's sent to /push, says /gone is gone.
    type Pushes = std::sync::Arc<parking_lot::Mutex<Vec<(axum::http::HeaderMap, Vec<u8>)>>>;
    let got: Pushes = Default::default();
    let g2 = got.clone();
    let gone_hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let g3 = gone_hits.clone();
    let app = axum::Router::new()
        .route(
            "/push",
            axum::routing::post(move |h: axum::http::HeaderMap, b: axum::body::Bytes| {
                let g = g2.clone();
                async move {
                    g.lock().push((h, b.to_vec()));
                    axum::http::StatusCode::CREATED
                }
            }),
        )
        .route(
            "/gone",
            axum::routing::post(move || {
                let g = g3.clone();
                async move {
                    g.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    axum::http::StatusCode::GONE
                }
            }),
        );
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    let sk = p256::SecretKey::from_slice(&[0x42u8; 32]).unwrap();
    let ua_pub = sk.public_key().to_sec1_point(false).as_bytes().to_vec();
    let auth = [6u8; 16];
    let u = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let keys = json!({"p256dh": u.encode(&ua_pub), "auth": u.encode(auth)});
    let c = reqwest::Client::new();
    let base = format!("http://{}", s.web);
    let push_url = format!("{base}/v1/mail/za/push");
    // Keys are required: nothing goes out in the clear.
    let r = c.post(&push_url).bearer_auth(&tok).json(&json!({"deviceClientId": "phone", "url": format!("http://127.0.0.1:{port}/push")})).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 400);
    let r = c.post(&push_url).bearer_auth(&tok).json(&json!({"deviceClientId": "phone", "url": format!("http://127.0.0.1:{port}/push"), "keys": {"p256dh": "AAAA", "auth": "AAAA"}})).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 400);
    let r = c.post(&push_url).bearer_auth(&tok).json(&json!({"deviceClientId": "phone", "url": format!("http://127.0.0.1:{port}/push"), "keys": keys})).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 201);
    let created: Value = r.json().await.unwrap();
    let id = created["id"].as_str().unwrap().to_string();
    assert_eq!(created["verified"], false);
    let wait = |n: usize| {
        let got = got.clone();
        async move {
            for _ in 0..100 {
                if got.lock().len() >= n {
                    return;
                }
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
            panic!("no push");
        }
    };
    wait(1).await;
    let (h, body) = got.lock()[0].clone();
    assert_eq!(h.get("content-encoding").unwrap(), "aes128gcm");
    assert!(h.get("authorization").unwrap().to_str().unwrap().starts_with("vapid t="));
    let padded_len = body.len();
    let v: Value = serde_json::from_slice(&open_za_push(&sk, &ua_pub, &auth, &body)).unwrap();
    assert_eq!(v["@type"], "PushVerification");
    assert_eq!(v["pushSubscriptionId"], id);
    // Not verified yet: changes aren't pushed.
    deliver_to_bob(&s, "before verification").await;
    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    assert_eq!(got.lock().len(), 1);
    let r = c.patch(format!("{push_url}/{id}")).bearer_auth(&tok).json(&json!({"verificationCode": "wrong"})).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 400);
    let r = c.patch(format!("{push_url}/{id}")).bearer_auth(&tok).json(&json!({"verificationCode": v["verificationCode"]})).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert_eq!(r.json::<Value>().await.unwrap()["verified"], true);
    let list: Value = c.get(&push_url).bearer_auth(&tok).send().await.unwrap().json().await.unwrap();
    assert_eq!(list["subscriptions"].as_array().unwrap().len(), 1);
    assert_eq!(list["subscriptions"][0]["deviceClientId"], "phone");
    assert!(list["subscriptions"][0].get("keys").is_none() && !list.to_string().contains("verificationCode"), "{list}");
    // A change is pushed: opaque, and the same size as any other push.
    deliver_to_bob(&s, "secret plans").await;
    wait(2).await;
    let (_, body) = got.lock()[1].clone();
    assert_eq!(body.len(), padded_len, "every push is padded to one size");
    let plain = open_za_push(&sk, &ua_pub, &auth, &body);
    let v: Value = serde_json::from_slice(&plain).unwrap();
    assert_eq!(v["@type"], "ZaStateChange");
    assert_eq!(v["changed"].as_object().unwrap().len(), 1, "only the inbox, since verification: {v}");
    assert_eq!(v["mailboxesChanged"], false);
    let text = String::from_utf8(plain).unwrap();
    for word in ["secret", "amy", "INBOX"] {
        assert!(!text.contains(word), "{text}");
    }
    // Unknown fields and other people's subscriptions are refused.
    let r = c.patch(format!("{push_url}/{id}")).bearer_auth(&tok).json(&json!({"url": "https://elsewhere.example/"})).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 400);
    assert_eq!(c.delete(format!("{push_url}/zp999999")).bearer_auth(&tok).send().await.unwrap().status().as_u16(), 404);
    assert_eq!(c.delete(format!("{push_url}/{id}")).bearer_auth(&tok).send().await.unwrap().status().as_u16(), 204);
    let list: Value = c.get(&push_url).bearer_auth(&tok).send().await.unwrap().json().await.unwrap();
    assert!(list["subscriptions"].as_array().unwrap().is_empty());
    // An endpoint that answers 410 Gone loses its subscription.
    let r = c.post(&push_url).bearer_auth(&tok).json(&json!({"deviceClientId": "old", "url": format!("http://127.0.0.1:{port}/gone"), "keys": keys})).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 201);
    for _ in 0..100 {
        let list: Value = c.get(&push_url).bearer_auth(&tok).send().await.unwrap().json().await.unwrap();
        if list["subscriptions"].as_array().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert_eq!(gone_hits.load(std::sync::atomic::Ordering::SeqCst), 1);
    let list: Value = c.get(&push_url).bearer_auth(&tok).send().await.unwrap().json().await.unwrap();
    assert!(list["subscriptions"].as_array().unwrap().is_empty(), "{list}");
}


/// The ctag of a collection, from a PROPFIND.
async fn ctag(s: &Srv, href: &str) -> String {
    let (_, body) = http(s, "bob@example.test", "PROPFIND", href, "0", "application/xml", "<D:propfind xmlns:D=\"DAV:\" xmlns:CS=\"http://calendarserver.org/ns/\"><D:prop><CS:getctag/></D:prop></D:propfind>").await;
    body.split("getctag>").nth(1).unwrap_or_else(|| panic!("{body}")).trim_end_matches("</CS:").to_string()
}

#[tokio::test]
async fn subscriptions_are_per_person_and_the_default_is_chosen() {
    let s = server().await;
    let (bob, _) = Jmap::new(&s, "bob@example.test").await;
    let cals = bob.one("Calendar/get", json!({"ids": null})).await;
    let builtin = cals["list"][0]["id"].as_str().unwrap().to_string();
    assert_eq!(cals["list"][0]["isDefault"], true);
    // A new calendar doesn't take over as the default, whatever its name.
    let mut made = vec![];
    for i in 0..4 {
        let r = bob.one("Calendar/set", json!({"create": {"c": {"name": format!("C{i}")}}})).await;
        assert_eq!(r["created"]["c"]["isDefault"], false, "{r}");
        made.push(r["created"]["c"]["id"].as_str().unwrap().to_string());
    }
    let defaults = |g: &Value| g["list"].as_array().unwrap().iter().filter(|c| c["isDefault"] == true).map(|c| c["id"].as_str().unwrap().to_string()).collect::<Vec<_>>();
    assert_eq!(defaults(&bob.one("Calendar/get", json!({"ids": null})).await), vec![builtin.clone()]);
    // An event without calendarIds goes to the default.
    let r = bob.one("CalendarEvent/set", json!({"create": {"e": {"@type": "Event", "title": "Where", "start": "2026-12-01T09:00:00", "duration": "PT1H"}}})).await;
    let ev = r["created"]["e"]["id"].as_str().unwrap_or_else(|| panic!("{r}")).to_string();
    let g = bob.one("CalendarEvent/get", json!({"ids": [&ev], "properties": ["calendarIds"]})).await;
    assert_eq!(g["list"][0]["calendarIds"], json!({&builtin: true}));

    // onSuccessSetIsDefault: only when everything succeeded.
    let st = bob.one("Calendar/get", json!({"ids": []})).await["state"].as_str().unwrap().to_string();
    let r = bob.one("Calendar/set", json!({"update": {&made[1]: {"name": ""}}, "onSuccessSetIsDefault": &made[1]})).await;
    assert!(r["notUpdated"].get(&made[1]).is_some(), "{r}");
    assert_eq!(defaults(&bob.one("Calendar/get", json!({"ids": null})).await), vec![builtin.clone()]);
    let r = bob.one("Calendar/set", json!({"create": {"n": {"name": "New default"}}, "onSuccessSetIsDefault": "#n"})).await;
    let newdef = r["created"]["n"]["id"].as_str().unwrap_or_else(|| panic!("{r}")).to_string();
    assert_eq!(defaults(&bob.one("Calendar/get", json!({"ids": null})).await), vec![newdef.clone()]);
    let ch = bob.one("Calendar/changes", json!({"sinceState": st})).await;
    let mut changed: Vec<String> = ch["created"].as_array().unwrap().iter().chain(ch["updated"].as_array().unwrap()).map(|v| v.as_str().unwrap().to_string()).collect();
    changed.sort();
    let mut want = vec![builtin.clone(), newdef.clone()];
    want.sort();
    assert_eq!(changed, want, "{ch}");
    // It's where CalDAV invitations go too (schedule-default-calendar-URL).
    let (_, body) = http(&s, "bob@example.test", "PROPFIND", "/dav/calendars/bob@example.test/inbox/", "0", "application/xml", "<D:propfind xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:prop><C:schedule-default-calendar-URL/></D:prop></D:propfind>").await;
    let (_, list) = http(&s, "bob@example.test", "PROPFIND", "/dav/calendars/bob@example.test/", "1", "application/xml", "<D:propfind xmlns:D=\"DAV:\"><D:prop><D:displayname/></D:prop></D:propfind>").await;
    assert!(body.contains(&href_named(&list, "New default")), "{body}");
    // Destroyed: the built-in one is the default again, and says so.
    let st = bob.one("Calendar/get", json!({"ids": []})).await["state"].as_str().unwrap().to_string();
    bob.one("Calendar/set", json!({"destroy": [&newdef]})).await;
    assert_eq!(defaults(&bob.one("Calendar/get", json!({"ids": null})).await), vec![builtin.clone()]);
    assert!(bob.one("Calendar/changes", json!({"sinceState": st})).await["updated"].as_array().unwrap().contains(&json!(builtin)));
    // Task lists and address books have their own default.
    let r = bob.one("AddressBook/set", json!({"create": {"b": {"name": "Work"}}, "onSuccessSetIsDefault": "#b"})).await;
    let book = r["created"]["b"]["id"].as_str().unwrap_or_else(|| panic!("{r}")).to_string();
    let books = bob.one("AddressBook/get", json!({"ids": null})).await;
    assert_eq!(defaults(&books), vec![book.clone()]);
    let lists = bob.one("TaskList/get", json!({"ids": null})).await;
    assert_eq!(defaults(&lists), vec![builtin.replacen('c', "l", 1)], "{lists}");

    // isSubscribed/isVisible are Bob's own: the calendar itself (what
    // CalDAV and other people see) doesn't change.
    let href = "/dav/calendars/bob@example.test/default/";
    let before = ctag(&s, href).await;
    let st = bob.one("Calendar/get", json!({"ids": []})).await["state"].as_str().unwrap().to_string();
    let r = bob.one("Calendar/set", json!({"update": {&builtin: {"isSubscribed": false, "isVisible": false}}})).await;
    assert!(r["updated"].get(&builtin).is_some(), "{r}");
    assert_eq!(ctag(&s, href).await, before);
    let c = bob.one("Calendar/get", json!({"ids": [&builtin]})).await["list"][0].clone();
    assert_eq!((c["isSubscribed"].clone(), c["isVisible"].clone()), (json!(false), json!(false)), "{c}");
    assert_eq!(bob.one("Calendar/changes", json!({"sinceState": st})).await["updated"], json!([builtin]));
    let p = s.state.db.dav_principal("bob@example.test").await.unwrap().unwrap();
    let node = s.state.db.dav_node(p.id, "calendars/default").await.unwrap().unwrap();
    assert!(!node.props.contains_key("subscribed") && !node.props.contains_key("visible"), "{:?}", node.props);
    assert_eq!(s.state.db.dav_user_props(p.id).await.unwrap()[&node.id], serde_json::from_value::<serde_json::Map<String, Value>>(json!({"subscribed": false, "visible": false})).unwrap());
    // The same calendar as a task list shares Bob's choice.
    let l = bob.one("TaskList/get", json!({"ids": [builtin.replacen('c', "l", 1)]})).await["list"][0].clone();
    assert_eq!(l["isSubscribed"], false);
    bob.one("Calendar/set", json!({"update": {&builtin: {"isSubscribed": true, "isVisible": true}}})).await;
    assert!(!s.state.db.dav_user_props(p.id).await.unwrap().contains_key(&node.id), "back to the defaults keeps nothing");
}

#[tokio::test]
async fn events_using_default_alerts_follow_the_calendar() {
    let s = server().await;
    let (bob, _) = Jmap::new(&s, "bob@example.test").await;
    let cal = bob.one("Calendar/get", json!({"ids": null})).await["list"][0]["id"].as_str().unwrap().to_string();
    let alert = |o: &str| json!({"@type": "Alert", "trigger": {"@type": "OffsetTrigger", "offset": o}, "action": "display"});
    bob.one("Calendar/set", json!({"update": {&cal: {"defaultAlertsWithTime": {"d": alert("-PT15M")}}}})).await;
    let r = bob
        .one("CalendarEvent/set", json!({"create": {"e": {"@type": "Event", "uid": "uda", "title": "Std", "start": "2026-12-01T09:00:00", "duration": "PT1H", "calendarIds": {&cal: true}, "useDefaultAlerts": true}, "o": {"@type": "Event", "uid": "own", "title": "Own", "start": "2026-12-02T09:00:00", "duration": "PT1H", "calendarIds": {&cal: true}, "alerts": {"a1": alert("-PT1M")}}}}))
        .await;
    let ev = r["created"]["e"]["id"].as_str().unwrap_or_else(|| panic!("{r}")).to_string();
    let get_ics = |uid: &'static str| {
        let s = &s;
        async move { http(s, "bob@example.test", "GET", &format!("/dav/calendars/bob@example.test/default/{uid}.ics"), "0", "", "").await.1 }
    };
    let ics = get_ics("uda").await;
    assert!(ics.contains("TRIGGER:-PT15M") && ics.contains("X-JMAP-DEFAULT-ALARM:TRUE"), "{ics}");
    let g = bob.one("CalendarEvent/get", json!({"ids": [&ev]})).await["list"][0].clone();
    assert_eq!(g["useDefaultAlerts"], true, "{g}");
    assert!(g.get("alerts").is_none(), "{g}");
    // New defaults over JMAP: the event follows, the other keeps its own.
    let own_before = get_ics("own").await;
    bob.one("Calendar/set", json!({"update": {&cal: {"defaultAlertsWithTime": {"d": alert("-PT30M")}}}})).await;
    let ics = get_ics("uda").await;
    assert!(ics.contains("TRIGGER:-PT30M") && !ics.contains("TRIGGER:-PT15M"), "{ics}");
    assert_eq!(get_ics("own").await, own_before);
    // ... and over CalDAV.
    let pp = "<D:propertyupdate xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:set><D:prop><C:default-alarm-vevent-datetime>BEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT5M\r\nEND:VALARM\r\n</C:default-alarm-vevent-datetime></D:prop></D:set></D:propertyupdate>";
    let (st, _) = http(&s, "bob@example.test", "PROPPATCH", "/dav/calendars/bob@example.test/default/", "0", "application/xml", pp).await;
    assert_eq!(st, 207);
    let ics = get_ics("uda").await;
    assert!(ics.contains("TRIGGER:-PT5M") && !ics.contains("TRIGGER:-PT30M"), "{ics}");
    // Turned off: own alerts again.
    bob.one("CalendarEvent/set", json!({"update": {&ev: {"useDefaultAlerts": false, "alerts": {"a1": alert("-PT2M")}}}})).await;
    let ics = get_ics("uda").await;
    assert!(ics.contains("TRIGGER:-PT2M") && !ics.contains("X-JMAP-DEFAULT-ALARM") && !ics.contains("USEDEFAULTALERTS"), "{ics}");
}

/// One method in account `acc` (another's, shared with the sign-in).
async fn in_account(j: &Jmap, method: &str, acc: &str, mut args: Value) -> Value {
    args["accountId"] = json!(acc);
    let r = j.call(json!([[method, args, "0"]])).await;
    r[0].clone()
}

/// Occurrences as events of their own (draft-ietf-jmap-calendars 5.11):
/// listed, read, changed, left out and copied by ids that say which.
#[tokio::test]
async fn calendar_event_query_expands_recurrences() {
    let s = server().await;
    let bob = "bob@example.test";
    let (j, session) = Jmap::new(&s, bob).await;
    let caps = &session["accounts"][&j.account]["accountCapabilities"]["urn:ietf:params:jmap:calendars"];
    assert_eq!(caps["maxExpandedQueryDuration"], "P400D");
    let r = j
        .one("CalendarEvent/set", json!({"create": {
            "team": {"@type": "Event", "uid": "team", "title": "Team", "start": "2026-10-12T09:00:00", "timeZone": "Europe/Berlin", "duration": "PT1H",
                "recurrenceRules": [{"@type": "RecurrenceRule", "frequency": "weekly", "count": 5}],
                "recurrenceOverrides": {"2026-10-19T09:00:00": {"start": "2026-10-20T10:00:00", "title": "Team, moved"}, "2026-10-26T09:00:00": {"excluded": true}}},
            "lunch": {"@type": "Event", "uid": "lunch", "title": "Lunch", "start": "2026-10-13T12:00:00", "timeZone": "Etc/UTC", "duration": "PT1H"},
            "day": {"@type": "Event", "uid": "day", "title": "Holiday", "start": "2026-11-01T00:00:00", "duration": "P1D", "showWithoutTime": true, "recurrenceRules": [{"@type": "RecurrenceRule", "frequency": "yearly"}]}}}))
        .await;
    let id = |k: &str| r["created"][k]["id"].as_str().unwrap_or_else(|| panic!("{r}")).to_string();
    let (team, lunch, day) = (id("team"), id("lunch"), id("day"));
    let one = |at: &str| format!("{team}-{at}");
    let range = json!({"after": "2026-10-01T00:00:00", "before": "2026-12-01T00:00:00"});
    let query = |more: Value| {
        let mut args = json!({"expandRecurrences": true, "filter": range});
        args.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        args
    };
    let all = [one("20261012T090000"), lunch.clone(), one("20261019T090000"), format!("{day}-20261101T000000"), one("20261102T090000"), one("20261109T090000")];
    let q = j.one("CalendarEvent/query", query(json!({"calculateTotal": true}))).await;
    assert_eq!((q["ids"].clone(), q["total"].clone(), q["canCalculateChanges"].clone()), (json!(all), json!(6), json!(true)), "{q}");
    // As before without it.
    let q = j.one("CalendarEvent/query", json!({"filter": range})).await;
    assert_eq!((q["ids"].as_array().unwrap().len(), q["canCalculateChanges"].clone()), (3, json!(true)), "{q}");

    // Paging, anchors and sorting go by the occurrences.
    let q = j.one("CalendarEvent/query", query(json!({"position": 1, "limit": 2}))).await;
    assert_eq!(q["ids"], json!(all[1..3]), "{q}");
    let q = j.one("CalendarEvent/query", query(json!({"anchor": all[4], "anchorOffset": -1, "limit": 2}))).await;
    assert_eq!((q["ids"].clone(), q["position"].clone()), (json!(all[3..5]), json!(3)), "{q}");
    let q = j.one("CalendarEvent/query", query(json!({"sort": [{"property": "uid"}, {"property": "recurrenceId", "isAscending": false}]}))).await;
    assert_eq!(q["ids"], json!([all[3], all[1], all[5], all[4], all[2], all[0]]), "{q}");
    // A filter is about each occurrence.
    let q = j.one("CalendarEvent/query", query(json!({"filter": {"after": "2026-10-01T00:00:00", "before": "2026-12-01T00:00:00", "title": "moved"}}))).await;
    assert_eq!(q["ids"], json!([all[2]]), "{q}");
    let q = j.one("CalendarEvent/query", query(json!({"filter": {"after": "2026-10-19T00:00:00", "before": "2026-10-20T00:00:00"}}))).await;
    assert_eq!(q["ids"], json!([]), "it moved to the next day: {q}");
    // Times in the zone asked for: 09:00 in Berlin is 20:00 in Auckland.
    for (before, n) in [("2026-10-12T20:00:00", 0), ("2026-10-12T20:00:01", 1)] {
        let q = j.one("CalendarEvent/query", query(json!({"timeZone": "Pacific/Auckland", "filter": {"after": "2026-10-12T00:00:00", "before": before}}))).await;
        assert_eq!(q["ids"].as_array().unwrap().len(), n, "{before} {q}");
    }
    // An all-day event is that day wherever one is.
    let q = j.one("CalendarEvent/query", query(json!({"timeZone": "Pacific/Auckland", "filter": {"after": "2026-11-01T00:00:00", "before": "2026-11-01T01:00:00"}}))).await;
    assert_eq!(q["ids"], json!([all[3]]), "{q}");

    // What can't be asked.
    let refused = async |args: Value| j.call(json!([["CalendarEvent/query", {"accountId": j.account, "expandRecurrences": true, "filter": args["filter"], "timeZone": args["timeZone"], "sort": args["sort"]}, "0"]])).await[0][1]["type"].clone();
    for filter in [json!(null), json!({"after": "2026-10-01T00:00:00"}), json!({"after": "2026-10-01T00:00:00", "before": "soon"}), json!({"operator": "AND", "conditions": [range]})] {
        assert_eq!(refused(json!({"filter": filter})).await, "invalidArguments", "{filter}");
    }
    assert_eq!(refused(json!({"filter": range, "timeZone": "Mars/Olympus"})).await, "invalidArguments");
    assert_eq!(refused(json!({"filter": range, "sort": [{"property": "mood"}]})).await, "unsupportedSort");
    assert_eq!(refused(json!({"filter": {"after": "2026-01-01T00:00:00", "before": "2027-02-05T00:00:00"}})).await, Value::Null, "400 days");
    assert_eq!(refused(json!({"filter": {"after": "2026-01-01T00:00:00", "before": "2027-02-05T00:00:01"}})).await, "expandDurationTooLarge");

    // Read: the override in place, and nothing that repeats.
    let g = j.one("CalendarEvent/get", json!({"ids": [all[2], all[4], one("20261026T090000"), one("20261103T090000"), "v999999-20261103T090000", all[2]]})).await;
    let moved = &g["list"][0];
    assert_eq!((moved["title"].clone(), moved["start"].clone(), moved["recurrenceId"].clone(), moved["recurrenceIdTimeZone"].clone(), moved["baseEventId"].clone(), moved["id"].clone()),
        (json!("Team, moved"), json!("2026-10-20T10:00:00"), json!("2026-10-19T09:00:00"), json!("Europe/Berlin"), json!(team), json!(all[2])), "{g}");
    assert_eq!((g["list"][1]["title"].clone(), g["list"][1]["start"].clone(), g["list"].as_array().unwrap().len()), (json!("Team"), json!("2026-11-02T09:00:00"), 3), "{g}");
    assert!(g["list"].as_array().unwrap().iter().all(|e| e.get("recurrenceRules").is_none() && e.get("recurrenceOverrides").is_none()), "{g}");
    assert_eq!(g["notFound"], json!([one("20261026T090000"), one("20261103T090000"), "v999999-20261103T090000"]), "{g}");
    let g = j.one("CalendarEvent/get", json!({"ids": [all[4]], "properties": ["title", "recurrenceRule", "recurrenceOverrides"]})).await;
    assert_eq!(g["list"], json!([{"id": all[4], "title": "Team", "recurrenceRule": null, "recurrenceOverrides": null}]), "{g}");

    // Changed: an override on the series, which CalDAV sees too.
    let state = g["state"].clone();
    let r = j.one("CalendarEvent/set", json!({"update": {&all[4]: {"title": "Offsite", "duration": "PT3H", "recurrenceId": "2026-11-02T09:00:00"}}})).await;
    assert!(r["updated"].get(&all[4]).is_some(), "{r}");
    let g = j.one("CalendarEvent/get", json!({"ids": [&team, all[4], all[5]]})).await;
    assert_eq!(g["list"][0]["recurrenceOverrides"]["2026-11-02T09:00:00"], json!({"title": "Offsite", "duration": "PT3H"}), "{g}");
    assert_eq!((g["list"][0]["title"].clone(), g["list"][1]["title"].clone(), g["list"][2]["title"].clone()), (json!("Team"), json!("Offsite"), json!("Team")), "{g}");
    let (_, ics) = http(&s, bob, "GET", &format!("/dav/calendars/{bob}/default/team.ics"), "", "", "").await;
    assert!(ics.contains("RECURRENCE-ID;TZID=Europe/Berlin:20261102T090000") && ics.contains("SUMMARY:Offsite"), "{ics}");
    // Only the series is in /changes.
    let c = j.one("CalendarEvent/changes", json!({"sinceState": state})).await;
    // (An event changed within the second it was made counts as created.)
    let told: Vec<&Value> = c["created"].as_array().into_iter().chain(c["updated"].as_array()).flatten().collect();
    assert_eq!(told, [&json!(team)], "{c}");
    // What one occurrence can't have for itself, and one there isn't.
    let r = j.one("CalendarEvent/set", json!({"update": {
        &all[5]: {"uid": "other", "calendarIds": {}, "recurrenceRules": [{"frequency": "daily"}]}, &all[0]: {"title/x": 1}, one("20261026T090000"): {"title": "Back"}}})).await;
    let mut bad: Vec<&str> = r["notUpdated"][&all[5]]["properties"].as_array().unwrap_or_else(|| panic!("{r}")).iter().filter_map(|p| p.as_str()).collect();
    bad.sort_unstable();
    assert_eq!(bad, ["calendarIds", "recurrenceRules", "uid"], "{r}");
    assert_eq!(r["notUpdated"][one("20261026T090000")]["type"], "notFound", "{r}");

    // Copied: an event of its own.
    let r = j.one("CalendarEvent/copy", json!({"fromAccountId": j.account, "create": {"c": {"id": all[4]}}})).await;
    let copy = r["created"]["c"]["id"].as_str().unwrap_or_else(|| panic!("{r}")).to_string();
    let g = j.one("CalendarEvent/get", json!({"ids": [copy]})).await;
    assert_eq!((g["list"][0]["title"].clone(), g["list"][0]["start"].clone(), g["list"][0].get("recurrenceRules")), (json!("Offsite"), json!("2026-11-02T09:00:00"), None), "{g}");

    // Taken out: the others stay.
    let r = j.one("CalendarEvent/set", json!({"destroy": [all[0], all[4], all[0]]})).await;
    assert_eq!((r["destroyed"].clone(), r["notDestroyed"][&all[0]]["type"].clone()), (json!([all[0], all[4]]), json!("notFound")), "{r}");
    let q = j.one("CalendarEvent/query", query(json!({"filter": {"after": "2026-10-01T00:00:00", "before": "2026-12-01T00:00:00", "uid": "team"}}))).await;
    assert_eq!(q["ids"], json!([all[2], all[5]]), "{q}");
    let (_, ics) = http(&s, bob, "GET", &format!("/dav/calendars/{bob}/default/team.ics"), "", "", "").await;
    assert!(ics.contains("EXDATE;TZID=Europe/Berlin:20261102T090000") && !ics.contains("SUMMARY:Offsite"), "{ics}");

    // More than can be listed isn't a short list.
    let busy = EVENT.replace("UID:e1", "UID:secs").replace("DTSTART:20261124T090000Z", "DTSTART:20261124T090000Z\r\nRRULE:FREQ=SECONDLY");
    assert_eq!(http(&s, bob, "PUT", &format!("/dav/calendars/{bob}/default/secs.ics"), "", "text/calendar", &busy).await.0, 201);
    assert_eq!(refused(json!({"filter": range})).await, "cannotCalculateOccurrences");
    assert_eq!(refused(json!({"filter": {"after": "2026-10-01T00:00:00", "before": "2026-12-01T00:00:00", "uid": "team"}})).await, Value::Null, "nothing to do with the question");
}

/// A query a client follows with /queryChanges.
struct Followed {
    kind: &'static str,
    args: Value,
    state: Value,
    ids: Vec<Value>,
}

impl Followed {
    /// An expanded query in one's own account.
    async fn new(j: &Jmap, mut args: Value) -> Followed {
        args["expandRecurrences"] = json!(true);
        Followed::of(j, "CalendarEvent", &j.account, args).await
    }

    async fn of(j: &Jmap, kind: &'static str, acc: &str, mut args: Value) -> Followed {
        args["accountId"] = json!(acc);
        let q = in_account(j, &format!("{kind}/query"), acc, args.clone()).await[1].clone();
        assert_eq!(q["canCalculateChanges"], true, "{q}");
        Followed { kind, args, state: q["queryState"].clone(), ids: q["ids"].as_array().unwrap().clone() }
    }

    /// Take the changes as RFC 8620 5.6 says to, which has to give what the
    /// query gives when it's run again.
    async fn follow(&mut self, j: &Jmap) -> Value {
        let mut args = self.args.clone();
        args["sinceQueryState"] = self.state.clone();
        args["calculateTotal"] = json!(true);
        let acc = args["accountId"].as_str().unwrap().to_string();
        let c = in_account(j, &format!("{}/queryChanges", self.kind), &acc, args).await[1].clone();
        assert_eq!(c["oldQueryState"], self.state, "{c}");
        self.ids.retain(|id| !c["removed"].as_array().unwrap().contains(id));
        for a in c["added"].as_array().unwrap() {
            self.ids.insert(a["index"].as_u64().unwrap() as usize, a["id"].clone());
        }
        let q = in_account(j, &format!("{}/query", self.kind), &acc, self.args.clone()).await[1].clone();
        assert_eq!((json!(self.ids), c["total"].clone(), c["newQueryState"].clone()), (q["ids"].clone(), json!(self.ids.len()), q["queryState"].clone()), "{c}");
        self.state = c["newQueryState"].clone();
        c
    }
}

/// No occurrence stays behind when its series changes, moves or goes
/// (RFC 8620 5.6), whichever protocol did it.
#[tokio::test]
async fn expanded_queries_are_followed() {
    let s = server().await;
    let bob = "bob@example.test";
    let (j, _) = Jmap::new(&s, bob).await;
    let (amy, _) = Jmap::new(&s, "amy@example.test").await;
    let cal = j.one("Calendar/set", json!({"create": {"w": {"name": "Work"}}})).await["created"]["w"]["id"].as_str().unwrap().to_string();
    let series = |uid: &str, start: &str, zone: Value| json!({"@type": "Event", "uid": uid, "title": uid, "start": start, "timeZone": zone, "duration": "PT1H", "recurrenceRules": [{"@type": "RecurrenceRule", "frequency": "daily", "count": 4}]});
    let mut work = series("work", "2026-10-12T08:00:00", json!("Etc/UTC"));
    work["calendarIds"] = json!({&cal: true});
    let r = j.one("CalendarEvent/set", json!({"create": {"team": series("team", "2026-10-12T09:00:00", json!("Europe/Berlin")), "float": series("float", "2026-10-12T10:00:00", Value::Null), "work": work}})).await;
    let id = |k: &str| r["created"][k]["id"].as_str().unwrap_or_else(|| panic!("{r}")).to_string();
    let (team, float) = (id("team"), id("float"));
    let one = |at: &str| format!("{team}-{at}");
    let range = json!({"after": "2026-10-01T00:00:00", "before": "2026-11-01T00:00:00"});
    let mut titled = range.clone();
    titled["title"] = json!("team");
    let mut all = Followed::new(&j, json!({"filter": range})).await;
    let mut late = Followed::new(&j, json!({"filter": range, "timeZone": "Pacific/Auckland", "sort": [{"property": "start", "isAscending": false}]})).await;
    let mut only = Followed::new(&j, json!({"filter": titled})).await;
    let first = all.state.clone();
    assert_eq!((all.ids.len(), late.ids.len(), only.ids.len()), (12, 12, 4));

    // Nothing happened, or nothing to do with events.
    let c = all.follow(&j).await;
    assert_eq!((c["removed"].clone(), c["added"].clone(), c["newQueryState"].clone()), (json!([]), json!([]), first.clone()), "{c}");
    j.one("Mailbox/set", json!({"create": {"m": {"name": "Else"}}})).await;
    assert_eq!(all.follow(&j).await["newQueryState"], first);

    // One occurrence moves, another is taken out.
    j.one("CalendarEvent/set", json!({"update": {one("20261013T090000"): {"start": "2026-10-20T09:00:00", "title": "Else"}}, "destroy": [one("20261014T090000")]})).await;
    let c = all.follow(&j).await;
    let gone = c["removed"].as_array().unwrap();
    assert!(gone.contains(&json!(one("20261014T090000"))) && gone.iter().all(|id| id.as_str().unwrap().starts_with(&team)), "{c}");
    late.follow(&j).await;
    only.follow(&j).await;
    assert_eq!((all.ids.len(), only.ids.len()), (11, 2));

    // The series starts at another time over CalDAV: every id is new.
    let path = format!("/dav/calendars/{bob}/default/team.ics");
    let ics = EVENT.replace("UID:e1", "UID:team").replace("DTSTART:20261124T090000Z", "DTSTART:20261012T070000Z\r\nRRULE:FREQ=DAILY;COUNT=3").replace("DTEND:20261124T100000Z", "DTEND:20261012T080000Z");
    assert_eq!(http(&s, bob, "PUT", &path, "", "text/calendar", &ics).await.0, 204);
    for f in [&mut all, &mut late, &mut only] {
        f.follow(&j).await;
        assert!(!f.ids.contains(&json!(one("20261012T090000"))), "{:?}", f.ids);
    }
    assert!(all.ids.contains(&json!(one("20261012T070000"))), "{:?}", all.ids);
    // It no longer repeats, then the floating one leaves the window.
    let once = ics.replace("RRULE:FREQ=DAILY;COUNT=3\r\n", "");
    assert_eq!(http(&s, bob, "PUT", &path, "", "text/calendar", &once).await.0, 204);
    all.follow(&j).await;
    assert!(all.ids.contains(&json!(team)) && all.ids.len() == 9, "{:?}", all.ids);
    j.one("CalendarEvent/set", json!({"update": {&float: {"start": "2027-01-01T10:00:00"}}})).await;
    all.follow(&j).await;
    assert_eq!(all.ids.len(), 5);
    // Its calendar goes, and the event is deleted over CalDAV.
    assert!(http(&s, bob, "DELETE", &path, "", "", "").await.0 == 204);
    let r = j.one("Calendar/set", json!({"destroy": [cal], "onDestroyRemoveEvents": true})).await;
    assert_eq!(r["destroyed"], json!([cal]), "{r}");
    // `late` missed all of that, and catches up at once.
    for f in [&mut all, &mut late, &mut only] {
        f.follow(&j).await;
        assert!(f.ids.is_empty(), "{:?}", f.ids);
    }
    j.one("CalendarEvent/set", json!({"create": {"n": series("new", "2026-10-12T09:00:00", json!("Etc/UTC"))}})).await;
    let before = all.state.clone();
    let c = all.follow(&j).await;
    assert_eq!((all.ids.len(), c["added"].as_array().unwrap().len()), (4, 4), "{c}");

    // What can't be answered.
    let refused = async |j: &Jmap, more: Value| {
        let mut args = json!({"accountId": j.account, "filter": range, "expandRecurrences": true, "sinceQueryState": before});
        args.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        let r = j.call(json!([["CalendarEvent/queryChanges", args, "0"]])).await;
        r[0][1]["type"].clone()
    };
    assert_eq!(refused(&j, json!({})).await, Value::Null, "an older state can be used again");
    assert_eq!(refused(&j, json!({"maxChanges": 3})).await, "tooManyChanges");
    assert_eq!(refused(&j, json!({"maxChanges": 0})).await, "invalidArguments");
    assert_eq!(refused(&j, json!({"sinceQueryState": null})).await, "invalidArguments");
    assert_eq!(refused(&j, json!({"filter": null})).await, "invalidArguments");
    assert_eq!(refused(&j, json!({"expandRecurrences": false})).await, "cannotCalculateChanges", "not that query's state");
    let plain = j.one("CalendarEvent/query", json!({"filter": range})).await["queryState"].clone();
    for state in [plain, json!("e0-00000000000000000000000000000000"), json!("")] {
        assert_eq!(refused(&j, json!({"sinceQueryState": state})).await, "cannotCalculateChanges", "{state}");
    }
    assert_eq!(refused(&amy, json!({})).await, "cannotCalculateChanges", "another account's state");
    let busy = EVENT.replace("UID:e1", "UID:secs").replace("DTSTART:20261124T090000Z", "DTSTART:20261012T090000Z\r\nRRULE:FREQ=SECONDLY").replace("DTEND:20261124T100000Z", "DTEND:20261012T090001Z");
    assert_eq!(http(&s, bob, "PUT", &format!("/dav/calendars/{bob}/default/secs.ics"), "", "text/calendar", &busy).await.0, 201);
    assert_eq!(refused(&j, json!({})).await, "cannotCalculateChanges", "more than can be listed");
}

/// Results the server no longer remembers are still followed while they're
/// the same, and refused once they aren't.
#[tokio::test]
async fn query_states_after_a_restart() {
    let s = server().await;
    let (j, _) = Jmap::new(&s, "bob@example.test").await;
    let event = |uid: &str, start: &str| json!({"@type": "Event", "uid": uid, "title": uid, "start": start, "timeZone": "Etc/UTC", "duration": "PT1H", "recurrenceRules": [{"@type": "RecurrenceRule", "frequency": "daily", "count": 2}]});
    let r = j.one("CalendarEvent/set", json!({"create": {"a": event("a", "2026-10-12T08:00:00"), "b": event("b", "2026-10-12T09:00:00"), "far": event("far", "2027-10-12T09:00:00")}})).await;
    let id = |k: &str| r["created"][k]["id"].as_str().unwrap_or_else(|| panic!("{r}")).to_string();
    let range = json!({"after": "2026-10-01T00:00:00", "before": "2026-11-01T00:00:00"});
    let mut f = Followed::new(&j, json!({"filter": range})).await;
    assert_eq!(f.ids.len(), 4);
    let first = f.state.clone();
    let restart = async || {
        let state = AppState::new(s.state.config.clone()).await.unwrap();
        let web = picacho_server::web::serve(state, "127.0.0.1:0".parse().unwrap()).await.unwrap();
        Jmap { base: format!("http://{web}"), user: j.user.clone(), c: reqwest::Client::new(), account: j.account.clone() }
    };
    let ask = async |j: &Jmap, since: &Value| j.call(json!([["CalendarEvent/queryChanges", {"accountId": j.account, "expandRecurrences": true, "filter": range, "sinceQueryState": since}, "0"]])).await[0][1].clone();

    // Nothing changed, then only what these results don't have.
    let again = restart().await;
    let c = f.follow(&again).await;
    assert_eq!((c["removed"].clone(), c["added"].clone(), f.state.clone()), (json!([]), json!([]), first.clone()), "{c}");
    j.one("CalendarEvent/set", json!({"update": {id("far"): {"title": "Later"}}})).await;
    let c = f.follow(&restart().await).await;
    assert_eq!((c["removed"].clone(), c["added"].clone()), (json!([]), json!([])), "{c}");
    // An event in them changed and stayed where it was (RFC 8620 5.6).
    j.one("CalendarEvent/set", json!({"update": {id("b"): {"title": "Bee"}}})).await;
    let c = f.follow(&restart().await).await;
    let b = [json!(format!("{}-20261012T090000", id("b"))), json!(format!("{}-20261013T090000", id("b")))];
    assert_eq!(c["removed"], json!(b), "{c}");
    // A state with those results, but of a change there wasn't, or one the
    // change log no longer has.
    let again = restart().await;
    let hash = f.state.as_str().unwrap().split_once('-').unwrap().1.to_string();
    assert_eq!(ask(&again, &json!(format!("e999999-{hash}"))).await["type"], "cannotCalculateChanges");
    let newest = f.state.as_str().unwrap()[1..].split_once('-').unwrap().0.to_string();
    s.state.db.set_setting("changes_pruned_below", &newest).await.unwrap();
    assert_eq!(ask(&again, &first).await["type"], "cannotCalculateChanges");
    f.follow(&restart().await).await;
    // The results changed: only the server that gave the state can tell how.
    let mut f = Followed::new(&j, json!({"filter": range})).await;
    j.one("CalendarEvent/set", json!({"destroy": [&b[0]]})).await;
    assert_eq!(ask(&restart().await, &f.state).await["type"], "cannotCalculateChanges");
    f.follow(&j).await;
    assert_eq!(f.ids.len(), 3);
}

/// Queries in another's account are followed through changes and grants
/// alike, and nobody hears of what wasn't shared with them.
#[tokio::test]
async fn shared_queries_are_followed() {
    let s = server().await;
    let d = s.state.db.domain_by_name("example.test").await.unwrap().unwrap();
    s.state.db.create_account("cy@example.test", d.id, &picacho_server::auth::hash_password(PW).unwrap(), "Cy", "user", 0).await.unwrap();
    let (amy, _) = Jmap::new(&s, "amy@example.test").await;
    let (bob, _) = Jmap::new(&s, "bob@example.test").await;
    let (cy, _) = Jmap::new(&s, "cy@example.test").await;
    let (pb, pc) = (bob.account.replacen('a', "P", 1), cy.account.replacen('a', "P", 1));
    let read = json!({"mayReadFreeBusy": true, "mayReadItems": true});
    let made = |r: &Value, k: &str| r["created"][k]["id"].as_str().unwrap_or_else(|| panic!("{r}")).to_string();
    let r = amy.one("Calendar/set", json!({"create": {"team": {"name": "Team", "shareWith": {&pb: read, &pc: read}}, "rota": {"name": "Rota", "shareWith": {&pb: read}}, "own": {"name": "Private"}}})).await;
    let (team, rota, own) = (made(&r, "team"), made(&r, "rota"), made(&r, "own"));
    let r = amy.one("AddressBook/set", json!({"create": {"b": {"name": "Office", "shareWith": {&pb: {"mayRead": true}}}, "o": {"name": "Private"}}})).await;
    let (office, private) = (made(&r, "b"), made(&r, "o"));
    let event = |uid: &str, cal: &str, hour: u8| json!({"@type": "Event", "uid": uid, "title": uid, "start": format!("2026-12-01T{hour:02}:00:00"), "timeZone": "Etc/UTC", "duration": "PT1H", "calendarIds": {cal: true}, "recurrenceRules": [{"@type": "RecurrenceRule", "frequency": "daily", "count": 3}]});
    let r = amy.one("CalendarEvent/set", json!({"create": {"t": event("t", &team, 9), "r": event("r", &rota, 10), "p": event("p", &own, 11), "q": event("q", &own, 12)}})).await;
    let (t, rr, p, q) = (made(&r, "t"), made(&r, "r"), made(&r, "p"), made(&r, "q"));
    let list = |c: &str| c.replacen('c', "l", 1);
    let task = |title: &str, cal: &str| json!({"@type": "Task", "title": title, "taskListIds": {list(cal): true}});
    let r = amy.one("Task/set", json!({"create": {"t": task("t", &team), "p": task("p", &own)}})).await;
    let (tt, tp) = (made(&r, "t"), made(&r, "p"));
    let card = |name: &str, book: &str| json!({"@type": "Card", "name": {"full": name}, "addressBookIds": {book: true}});
    let r = amy.one("ContactCard/set", json!({"create": {"k": card("Kim", &office), "p": card("Pat", &private)}})).await;
    let (kim, pat) = (made(&r, "k"), made(&r, "p"));
    let acc = amy.account.clone();
    let days = json!({"expandRecurrences": true, "filter": {"after": "2026-12-01T00:00:00", "before": "2026-12-05T00:00:00"}});

    let mut plain = Followed::of(&bob, "CalendarEvent", &acc, json!({})).await;
    let mut expanded = Followed::of(&bob, "CalendarEvent", &acc, days.clone()).await;
    let mut tasks = Followed::of(&bob, "Task", &acc, json!({"sort": [{"property": "title"}]})).await;
    let mut cards = Followed::of(&bob, "ContactCard", &acc, json!({})).await;
    let mut cys = Followed::of(&cy, "CalendarEvent", &acc, json!({})).await;
    assert_eq!((plain.ids.clone(), expanded.ids.len(), tasks.ids.clone(), cards.ids.clone(), cys.ids.clone()), (vec![json!(t), json!(rr)], 6, vec![json!(tt)], vec![json!(kim)], vec![json!(t)]));

    // A state is its sign-in's, and of one kind of query.
    let refused = async |j: &Jmap, method: &str, more: Value, since: &Value| {
        let mut args = more;
        args["sinceQueryState"] = since.clone();
        in_account(j, method, &acc, args).await[1]["type"].clone()
    };
    for (j, method, more, since) in [
        (&cy, "CalendarEvent/queryChanges", json!({}), &plain.state),
        (&cy, "CalendarEvent/queryChanges", days.clone(), &expanded.state),
        (&amy, "CalendarEvent/queryChanges", days.clone(), &expanded.state),
        (&bob, "CalendarEvent/queryChanges", json!({}), &expanded.state),
        (&bob, "CalendarEvent/queryChanges", days.clone(), &plain.state),
        (&bob, "Task/queryChanges", json!({}), &plain.state),
        (&bob, "CalendarEvent/queryChanges", json!({}), &json!("0")),
        (&bob, "CalendarEvent/queryChanges", json!({}), &json!("0.0")),
    ] {
        assert_eq!(refused(j, method, more, since).await, "cannotCalculateChanges", "{} {method} {since}", j.user);
    }
    assert_eq!(refused(&bob, "Task/queryChanges", json!({"maxChanges": 0}), &tasks.state).await, "invalidArguments");

    // What happens to things that aren't shared isn't told, not even by id.
    amy.one("CalendarEvent/set", json!({"update": {&p: {"title": "Secret"}}, "destroy": [&q], "create": {"n": event("n", &own, 13)}})).await;
    amy.one("Task/set", json!({"destroy": [&tp]})).await;
    amy.one("ContactCard/set", json!({"destroy": [&pat]})).await;
    for f in [&mut plain, &mut expanded, &mut tasks, &mut cards] {
        let c = f.follow(&bob).await;
        assert_eq!((c["removed"].clone(), c["added"].clone()), (json!([]), json!([])), "{c}");
    }
    // What happens to those that are is.
    let r = amy.one("CalendarEvent/set", json!({"update": {&t: {"start": "2026-12-01T15:00:00"}}, "create": {"n": event("early", &team, 7)}})).await;
    let early = made(&r, "n");
    let r = amy.one("Task/set", json!({"update": {&tt: {"title": "z"}}, "create": {"n": task("a", &team)}})).await;
    let first = made(&r, "n");
    amy.one("ContactCard/set", json!({"destroy": [&kim]})).await;
    for f in [&mut plain, &mut expanded, &mut tasks, &mut cards] {
        f.follow(&bob).await;
    }
    assert_eq!((plain.ids.clone(), expanded.ids.len(), tasks.ids.clone(), cards.ids.len()), (vec![json!(early), json!(rr), json!(t)], 9, vec![json!(first), json!(tt)], 0));

    // An event moves out of sight, a calendar stops being shared and
    // another starts to be: gone, gone and there.
    amy.one("CalendarEvent/set", json!({"update": {&early: {"calendarIds": {&own: true}}}})).await;
    let c = plain.follow(&bob).await;
    assert_eq!((c["removed"].clone(), c["added"].clone()), (json!([early]), json!([])), "{c}");
    amy.one("Calendar/set", json!({"update": {&rota: {"shareWith": null}}})).await;
    let c = plain.follow(&bob).await;
    assert_eq!((c["removed"].clone(), c["added"].clone()), (json!([rr]), json!([])), "{c}");
    // `expanded` missed the first of them. What changed out of sight since
    // is told as gone and no more.
    amy.one("CalendarEvent/set", json!({"update": {&rr: {"start": "2026-12-02T10:00:00"}}})).await;
    let c = expanded.follow(&bob).await;
    assert!(c["added"] == json!([]) && !c.to_string().contains("20261204T100000"), "{c}");
    assert_eq!(expanded.ids.len(), 3);
    amy.one("Calendar/set", json!({"update": {&own: {"shareWith": {&pb: read}}}})).await;
    let c = plain.follow(&bob).await;
    assert!(c["removed"].as_array().unwrap().iter().all(|id| *id != json!(q)) && plain.ids.contains(&json!(p)) && plain.ids.contains(&json!(early)), "{c}");
    expanded.follow(&bob).await;
    // Cy, who sees only Team, hears only of that.
    let c = cys.follow(&cy).await.to_string();
    assert!([&rr, &p, &q, &early].iter().all(|id| !c.contains(&format!("\"{id}\""))), "{c}");

    // Nothing shared any more: no account, whatever the state.
    amy.one("Calendar/set", json!({"update": {&team: {"shareWith": null}}})).await;
    assert_eq!(refused(&cy, "CalendarEvent/queryChanges", json!({}), &cys.state).await, "accountNotFound");
}

/// Occurrences in another's calendar: what the grant allows.
#[tokio::test]
async fn occurrences_in_a_shared_calendar() {
    let s = server().await;
    let (amy, _) = Jmap::new(&s, "amy@example.test").await;
    let (bob, _) = Jmap::new(&s, "bob@example.test").await;
    let pb = format!("P{}", s.state.db.account_by_email("bob@example.test").await.unwrap().unwrap().id);
    let read = json!({"mayReadFreeBusy": true, "mayReadItems": true});
    let write = json!({"mayReadFreeBusy": true, "mayReadItems": true, "mayWriteAll": true, "mayWriteOwn": true, "mayUpdatePrivate": true, "mayRSVP": true});
    let r = amy.one("Calendar/set", json!({"create": {"r": {"name": "Team", "shareWith": {&pb: read}}, "w": {"name": "Rota", "shareWith": {&pb: write}}, "p": {"name": "Private"}}})).await;
    let cal = |k: &str| r["created"][k]["id"].as_str().unwrap_or_else(|| panic!("{r}")).to_string();
    let daily = |k: &str| json!({"@type": "Event", "uid": k, "title": k, "start": "2026-12-01T09:00:00", "timeZone": "Etc/UTC", "duration": "PT1H", "calendarIds": {cal(k): true}, "recurrenceRules": [{"@type": "RecurrenceRule", "frequency": "daily", "count": 3}]});
    let made = amy.one("CalendarEvent/set", json!({"create": {"r": daily("r"), "w": daily("w"), "p": daily("p")}})).await;
    let second = |k: &str| format!("{}-20261202T090000", made["created"][k]["id"].as_str().unwrap_or_else(|| panic!("{made}")));
    let acc = amy.account.clone();
    let q = in_account(&bob, "CalendarEvent/query", &acc, json!({"expandRecurrences": true, "filter": {"after": "2026-12-02T00:00:00", "before": "2026-12-03T00:00:00"}, "sort": [{"property": "uid"}]})).await;
    assert_eq!((q[1]["ids"].clone(), q[1]["canCalculateChanges"].clone()), (json!([second("r"), second("w")]), json!(true)), "{q}");
    let c = in_account(&bob, "CalendarEvent/queryChanges", &acc, json!({"expandRecurrences": true, "filter": {"after": "2026-12-02T00:00:00", "before": "2026-12-03T00:00:00"}, "sinceQueryState": q[1]["queryState"]})).await;
    assert_eq!((c[1]["removed"].clone(), c[1]["added"].clone()), (json!([]), json!([])), "{c}");
    let g = in_account(&bob, "CalendarEvent/get", &acc, json!({"ids": [second("r"), second("p")]})).await;
    assert_eq!((g[1]["list"][0]["title"].clone(), g[1]["notFound"].clone()), (json!("r"), json!([second("p")])), "{g}");
    let r = in_account(&bob, "CalendarEvent/set", &acc, json!({"update": {second("r"): {"title": "x"}, second("w"): {"title": "Bob's"}, second("p"): {"title": "x"}}})).await;
    assert_eq!((r[1]["notUpdated"][second("r")]["type"].clone(), r[1]["notUpdated"][second("p")]["type"].clone()), (json!("forbidden"), json!("notFound")), "{r}");
    assert!(r[1]["updated"].get(second("w")).is_some(), "{r}");
    let r = in_account(&bob, "CalendarEvent/set", &acc, json!({"destroy": [second("r"), second("w"), second("p")]})).await;
    assert_eq!((r[1]["destroyed"].clone(), r[1]["notDestroyed"][second("r")]["type"].clone(), r[1]["notDestroyed"][second("p")]["type"].clone()), (json!([second("w")]), json!("forbidden"), json!("notFound")), "{r}");
    let g = amy.one("CalendarEvent/get", json!({"ids": [second("r"), second("w"), second("p")]})).await;
    assert_eq!((g["list"].as_array().unwrap().len(), g["list"][0]["title"].clone(), g["notFound"].clone()), (2, json!("r"), json!([second("w")])), "{g}");
}

/// JSContact's component order goes to CardDAV as JSCOMPS (RFC 9555 3.3.1)
/// and back, and not past another app's edit it no longer fits.
#[tokio::test]
async fn contact_component_order_over_carddav() {
    let s = server().await;
    let bob = "bob@example.test";
    let (j, _) = Jmap::new(&s, bob).await;
    let name = json!({"components": [{"kind": "surname", "value": "Nagy"}, {"kind": "separator", "value": " "}, {"kind": "given", "value": "Anna"}, {"kind": "generation", "value": "II"}], "defaultSeparator": ", ", "isOrdered": true});
    let r = j.one("ContactCard/set", json!({"create": {"c": {"@type": "Card", "version": "1.0", "uid": "nagy", "name": name}}})).await;
    let id = r["created"]["c"]["id"].as_str().unwrap_or_else(|| panic!("{r}")).to_string();
    let path = format!("/dav/addressbooks/{bob}/contacts/nagy.vcf");
    let (st, vcf) = http(&s, bob, "GET", &path, "", "", "").await;
    let line = "N;JSCOMPS=\"s,\\, ;0;s, ;1;6\":Nagy;Anna;;;II;;II";
    assert!(st == 200 && vcf.replace("\r\n ", "").contains(line) && vcf.contains("FN;DERIVED=TRUE:Nagy Anna\\, II"), "{vcf}");
    let read = async || j.one("ContactCard/get", json!({"ids": [&id]})).await["list"][0]["name"].clone();
    let same = |got: &Value| ["components", "defaultSeparator", "isOrdered"].iter().all(|k| got[k] == name[k]);
    assert!(same(&read().await), "{}", read().await);
    // Put back as it was, then with a middle name the order knows nothing of.
    assert_eq!(http(&s, bob, "PUT", &path, "", "text/vcard", &vcf).await.0, 204);
    assert!(same(&read().await), "{}", read().await);
    let edited = vcf.replace("\r\n ", "").replace(":Nagy;Anna;;", ":Nagy;Anna;Mária;");
    assert_eq!(http(&s, bob, "PUT", &path, "", "text/vcard", &edited).await.0, 204);
    let got = read().await;
    assert!(got.get("isOrdered").is_none() && got.get("defaultSeparator").is_none() && got["components"].as_array().unwrap().len() == 4, "{got}");
}

/// An address in parts on a vCard 3.0 card another app made, which stays
/// one and may change it again.
#[tokio::test]
async fn contact_address_parts_on_a_vcard3_card() {
    let s = server().await;
    let bob = "bob@example.test";
    let (j, _) = Jmap::new(&s, bob).await;
    let path = format!("/dav/addressbooks/{bob}/contacts/ana.vcf");
    let theirs = "BEGIN:VCARD\r\nVERSION:3.0\r\nPRODID:-//Other//App//EN\r\nUID:ana\r\nFN:Ana Ek\r\nN:Ek;Ana;;;\r\nX-THEIRS:1\r\nEND:VCARD\r\n";
    assert_eq!(http(&s, bob, "PUT", &path, "", "text/vcard", theirs).await.0, 201);
    let id = j.one("ContactCard/query", json!({"filter": {"uid": "ana"}})).await["ids"][0].as_str().unwrap().to_string();
    let read = async || j.one("ContactCard/get", json!({"ids": [&id]})).await["list"][0]["addresses"]["a1"].clone();
    let state = async || j.one("ContactCard/get", json!({"ids": []})).await["state"].as_str().unwrap().to_string();
    let a = json!({"components": [{"kind": "name", "value": "Storgatan"}, {"kind": "separator", "value": " "}, {"kind": "number", "value": "5"}, {"kind": "floor", "value": "2"}, {"kind": "locality", "value": "Lund"}], "defaultSeparator": ", ", "isOrdered": true});
    let same = |got: &Value| ["components", "defaultSeparator", "isOrdered"].iter().all(|k| got[k] == a[k]) && got["full"] == "Storgatan 5, 2, Lund";
    let r = j.one("ContactCard/set", json!({"update": {&id: {"addresses": {"a1": a}}}})).await;
    assert!(r["updated"].get(&id).is_some(), "{r}");
    assert!(same(&read().await), "{}", read().await);
    let (st, vcf) = http(&s, bob, "GET", &path, "", "", "").await;
    let flat = vcf.replace("\r\n ", "");
    assert!(st == 200 && flat.contains("VERSION:3.0") && flat.contains("X-THEIRS:1") && flat.contains("ADR;X-ALTID=1:;;5 Storgatan 2;Lund;;;\r\n"), "{vcf}");
    // Saved again as it was, or with another phone number: still in parts.
    let more = flat.replace("X-THEIRS:1", "TEL:+46 1");
    assert_eq!(http(&s, bob, "PUT", &path, "", "text/vcard", &more).await.0, 204);
    assert!(same(&read().await), "{}", read().await);
    // Moved house in the other app, which keeps lines it doesn't know: what
    // it wrote is given back as it is, and read as the address.
    let before = state().await;
    let moved = more.replace(":;;5 Storgatan 2;Lund;", ":;;Kungsgatan 1;Malmö;");
    assert_eq!(http(&s, bob, "PUT", &path, "", "text/vcard", &moved).await.0, 204);
    assert_eq!(http(&s, bob, "GET", &path, "", "", "").await.1, moved);
    let r = j.one("ContactCard/changes", json!({"sinceState": before})).await;
    // Within the second a card was made, a change is told as `created`.
    assert!(["created", "updated"].iter().any(|k| r[k] == json!([&id])), "{r}");
    let got = read().await;
    assert!(got.get("isOrdered").is_none() && got["full"] == "Kungsgatan 1, Malmö", "{got}");
    // The old parts go with the next change here.
    j.one("ContactCard/set", json!({"update": {&id: {"keywords": {"friends": true}}}})).await;
    let vcf = http(&s, bob, "GET", &path, "", "", "").await.1;
    assert!(!vcf.contains("X-JSCONTACT") && vcf.contains("Kungsgatan 1;Malmö"), "{vcf}");
}

/// The card Ana has in the other app, `more` lines added.
fn other_apps_card(more: &str) -> String {
    format!("BEGIN:VCARD\r\nVERSION:3.0\r\nPRODID:-//Other//App//EN\r\nUID:ana\r\nFN:Ana Ek\r\n{more}END:VCARD\r\n")
}

/// A card made in parts over JMAP: its id, and its address and name there.
async fn card_in_parts(s: &Srv, j: &Jmap, path: &str) -> (String, Value, Value) {
    let a = json!({"components": [{"kind": "name", "value": "Storgatan"}, {"kind": "separator", "value": " "}, {"kind": "number", "value": "5"}, {"kind": "floor", "value": "2"}, {"kind": "locality", "value": "Lund"}, {"kind": "postcode", "value": "22101"}], "defaultSeparator": ", ", "isOrdered": true});
    let name = json!([{"kind": "given", "value": "Ana"}, {"kind": "surname", "value": "Ek"}, {"kind": "surname2", "value": "Ruiz"}]);
    assert_eq!(http(s, "bob@example.test", "PUT", path, "", "text/vcard", &other_apps_card("N:Ek;Ana;;;\r\n")).await.0, 201);
    let id = j.one("ContactCard/query", json!({"filter": {"uid": "ana"}})).await["ids"][0].as_str().unwrap().to_string();
    let r = j.one("ContactCard/set", json!({"update": {&id: {"addresses": {"a1": a}, "name": {"components": name}}}})).await;
    assert!(r["updated"].get(&id).is_some(), "{r}");
    (id, a["components"].clone(), name)
}

/// What the database has beside every card and file.
async fn node_props(s: &Srv) -> String {
    use sqlx::Row;
    let rows = sqlx::query("SELECT props FROM dav_nodes WHERE collection = 0").fetch_all(&s.state.db.pool).await.unwrap();
    rows.iter().map(|r| r.get::<String, _>(0)).collect()
}

/// An app that saves a vCard 3.0 card without the lines it doesn't know:
/// what it stored is given back as it is, and the parts are still there
/// over JMAP where it left the text alone.
#[tokio::test]
async fn contact_parts_stay_when_an_app_leaves_our_lines_out() {
    let s = server_with(|c| c.storage.encrypt = true).await;
    let bob = "bob@example.test";
    let (j, _) = Jmap::new(&s, bob).await;
    let path = format!("/dav/addressbooks/{bob}/contacts/ana.vcf");
    let (id, a, name) = card_in_parts(&s, &j, &path).await;
    let read = async |id: &str| {
        let c = j.one("ContactCard/get", json!({"ids": [id]})).await["list"][0].clone();
        (c["addresses"]["a1"]["components"].clone(), c["name"]["components"].clone())
    };
    let save = async |lines: &str| {
        let card = other_apps_card(lines);
        let (st, h, _) = http_h(&s, bob, "PUT", &path, &[("content-type", "text/vcard")], &card).await;
        assert_eq!(st, 204);
        // The strong ETag is the stored bytes' (RFC 6352 6.3.2.3).
        let (_, got, body) = http_h(&s, bob, "GET", &path, &[], "").await;
        assert_eq!((&body, &got["etag"]), (&card, &h["etag"]));
    };
    assert_eq!(read(&id).await, (a.clone(), name.clone()));
    let left = "N:Ek,Ruiz;Ana;;;\r\nADR;TYPE=HOME:;;5 Storgatan 2;Lund;;22101;\r\n";
    save(left).await;
    assert_eq!(read(&id).await, (a.clone(), name.clone()));
    // Nothing of it readable in the database, nor in WebDAV properties.
    let props = node_props(&s).await;
    assert!(props.contains("card_parts") && !props.contains("Storgatan"), "{props}");
    use base64::Engine;
    let kept = props.split("\"lines\":\"").nth(1).and_then(|p| p.split('"').next()).unwrap();
    assert!(!String::from_utf8_lossy(&base64::engine::general_purpose::STANDARD.decode(kept).unwrap()).contains("JSCONTACT"));
    for want in ["<D:allprop/>", "<D:propname/>", "<D:prop><card_parts xmlns=\"\"/></D:prop>"] {
        let (st, _, x) = http_h(&s, bob, "PROPFIND", &path, &[("depth", "0")], &format!("<D:propfind xmlns:D=\"DAV:\">{want}</D:propfind>")).await;
        assert!(st == 207 && !x.contains("JSCONTACT") && !x.contains(kept), "{x}");
    }
    // A copy and a move have them, and a dead property changes nothing.
    let to = |name: &str| format!("http://{}/dav/addressbooks/{bob}/{name}", s.web);
    assert_eq!(http(&s, bob, "MKCOL", &format!("/dav/addressbooks/{bob}/other/"), "", "application/xml", "<D:mkcol xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:carddav\"><D:set><D:prop><D:resourcetype><D:collection/><C:addressbook/></D:resourcetype></D:prop></D:set></D:mkcol>").await.0, 201);
    assert_eq!(http_h(&s, bob, "COPY", &path, &[("destination", &to("other/copy.vcf"))], "").await.0, 201);
    let copy = j.one("ContactCard/query", json!({"filter": {"uid": "ana"}})).await["ids"].as_array().unwrap().iter().find(|i| **i != json!(id)).unwrap().as_str().unwrap().to_string();
    assert_eq!(read(&copy).await, (a.clone(), name.clone()));
    let moved = format!("/dav/addressbooks/{bob}/contacts/moved.vcf");
    assert_eq!(http_h(&s, bob, "MOVE", &path, &[("destination", &to("contacts/moved.vcf"))], "").await.0, 201);
    assert_eq!(http(&s, bob, "PROPPATCH", &moved, "", "application/xml", "<D:propertyupdate xmlns:D=\"DAV:\"><D:set><D:prop><x xmlns=\"urn:x\">1</x></D:prop></D:set></D:propertyupdate>").await.0, 207);
    assert_eq!(read(&id).await, (a.clone(), name.clone()));
    assert_eq!(http_h(&s, bob, "MOVE", &moved, &[("destination", &to("contacts/ana.vcf"))], "").await.0, 201);
    // Saved once more, now with a new postcode: its field only.
    save(&left.replace("22101", "22102")).await;
    let (got, _) = read(&id).await;
    assert_eq!((got[5]["value"].clone(), got.as_array().unwrap().len(), got[3].clone()), (json!("22102"), 6, a[3].clone()), "{got}");
    // A change over JMAP puts the lines on the card again.
    let r = j.one("ContactCard/set", json!({"update": {&id: {"keywords": {"friends": true}}}})).await;
    assert!(r["updated"].get(&id).is_some(), "{r}");
    let vcf = http(&s, bob, "GET", &path, "", "", "").await.1;
    assert!(vcf.contains("X-JSCONTACT-ADR") && vcf.contains("X-JSCONTACT-N"), "{vcf}");
    // Left out again, and then another street and name: the app's are what
    // counts, also once the old ones are back.
    save(left).await;
    assert_eq!(read(&id).await.0, a);
    save("N:Ruiz;Ana;;;\r\nADR:;;Nygatan 1;Lund;;22101;\r\n").await;
    let plain = |street: &str| json!([{"kind": "name", "value": street}, {"kind": "locality", "value": "Lund"}, {"kind": "postcode", "value": "22101"}]);
    assert_eq!(read(&id).await, (plain("Nygatan 1"), json!([{"kind": "given", "value": "Ana"}, {"kind": "surname", "value": "Ruiz"}])));
    save(left).await;
    assert_eq!(read(&id).await.0, plain("5 Storgatan 2"));
}

/// Someone who says over JMAP that an address has no parts is believed.
#[tokio::test]
async fn contact_parts_taken_off_over_jmap_stay_off() {
    let s = server().await;
    let bob = "bob@example.test";
    let (j, _) = Jmap::new(&s, bob).await;
    let path = format!("/dav/addressbooks/{bob}/contacts/ana.vcf");
    let (id, ..) = card_in_parts(&s, &j, &path).await;
    let left = other_apps_card("N:Ek,Ruiz;Ana;;;\r\nADR:;;5 Storgatan 2;Lund;;22101;\r\n");
    assert_eq!(http(&s, bob, "PUT", &path, "", "text/vcard", &left).await.0, 204);
    assert!(node_props(&s).await.contains("card_parts"));
    let plain = json!([{"kind": "name", "value": "5 Storgatan 2"}, {"kind": "locality", "value": "Lund"}, {"kind": "postcode", "value": "22101"}]);
    let r = j.one("ContactCard/set", json!({"update": {&id: {"addresses": {"a1": {"components": plain}}}}})).await;
    assert!(r["updated"].get(&id).is_some(), "{r}");
    assert!(!node_props(&s).await.contains("card_parts"));
    let read = async || j.one("ContactCard/get", json!({"ids": [&id]})).await["list"][0]["addresses"]["a1"]["components"].clone();
    assert_eq!(read().await, plain);
    assert_eq!(http(&s, bob, "PUT", &path, "", "text/vcard", &left).await.0, 204);
    assert_eq!(read().await, plain);
    // More than is kept beside a card: the write counts, the parts go.
    let long = "x".repeat(9000);
    let r = j.one("ContactCard/set", json!({"update": {&id: {"addresses": {"a1": {"components": [{"kind": "number", "value": "5"}, {"kind": "name", "value": long}]}}}}})).await;
    assert!(r["updated"].get(&id).is_some(), "{r}");
    assert_eq!(http(&s, bob, "PUT", &path, "", "text/vcard", &other_apps_card(&format!("N:Ek,Ruiz;Ana;;;\r\nADR:;;5 {long};;;;\r\n"))).await.0, 204);
    assert!(!node_props(&s).await.contains("card_parts"));
    assert_eq!(read().await, json!([{"kind": "name", "value": format!("5 {long}")}]));
    // A card put in the place of a deleted one is another card.
    let r = j.one("ContactCard/set", json!({"update": {&id: {"addresses": {"a1": {"components": [{"kind": "number", "value": "5"}, {"kind": "name", "value": "Storgatan 2"}]}}}}})).await;
    assert!(r["updated"].get(&id).is_some(), "{r}");
    assert_eq!(http(&s, bob, "DELETE", &path, "", "", "").await.0, 204);
    assert_eq!(http(&s, bob, "PUT", &path, "", "text/vcard", &left).await.0, 201);
    assert!(!node_props(&s).await.contains("card_parts"));
}

/// What is kept beside a card is taken off when its account becomes
/// zero-access (what one of those writes: tests/za_sharing.rs).
#[tokio::test]
async fn zero_access_migration_takes_off_kept_contact_parts() {
    let _za = ZA_SERIAL.lock().await;
    let s = server().await;
    let bob = "bob@example.test";
    let (j, _) = Jmap::new(&s, bob).await;
    let path = format!("/dav/addressbooks/{bob}/contacts/ana.vcf");
    card_in_parts(&s, &j, &path).await;
    let left = other_apps_card("N:Ek,Ruiz;Ana;;;\r\nADR:;;5 Storgatan 2;Lund;;22101;\r\n");
    assert_eq!(http(&s, bob, "PUT", &path, "", "text/vcard", &left).await.0, 204);
    assert!(node_props(&s).await.contains("card_parts"));
    let (acc, _, _) = zero_access_bob(&s).await;
    picacho_server::za::migrate_dav(&s.state, &acc).await.unwrap();
    assert!(!node_props(&s).await.contains("card_parts"));
}

#[tokio::test]
async fn shared_calendars_and_address_books_are_other_accounts() {
    let s = server().await;
    let (amy, _) = Jmap::new(&s, "amy@example.test").await;
    let (bob, session) = Jmap::new(&s, "bob@example.test").await;
    let bob_acc = s.state.db.account_by_email("bob@example.test").await.unwrap().unwrap();
    let pb = format!("P{}", bob_acc.id);
    // Nothing shared yet: Amy's account isn't Bob's to use.
    let acc = amy.account.clone();
    assert!(session["accounts"].get(&acc).is_none(), "{session}");
    assert_eq!(in_account(&bob, "Calendar/get", &acc, json!({})).await[1]["type"], "accountNotFound");

    // Amy shares one calendar to read, one to change, one for free/busy
    // only, and an address book to read; her own calendar stays hers.
    let r = amy
        .one("Calendar/set", json!({"create": {
            "t": {"name": "Team", "color": "#111", "shareWith": {&pb: {"mayReadFreeBusy": true, "mayReadItems": true}}},
            "w": {"name": "Rota", "shareWith": {&pb: {"mayReadFreeBusy": true, "mayReadItems": true, "mayWriteAll": true, "mayWriteOwn": true, "mayUpdatePrivate": true, "mayRSVP": true}}},
            "f": {"name": "Busy only", "shareWith": {&pb: {"mayReadFreeBusy": true}}}}}))
        .await;
    let (team, rota) = (r["created"]["t"]["id"].as_str().unwrap_or_else(|| panic!("{r}")).to_string(), r["created"]["w"]["id"].as_str().unwrap().to_string());
    let r = amy.one("AddressBook/set", json!({"create": {"b": {"name": "Office", "shareWith": {&pb: {"mayRead": true}}}}})).await;
    let office = r["created"]["b"]["id"].as_str().unwrap_or_else(|| panic!("{r}")).to_string();
    let r = amy.one("CalendarEvent/set", json!({"create": {"e": {"@type": "Event", "uid": "team-1", "title": "Planning", "start": "2026-12-01T09:00:00", "duration": "PT1H", "calendarIds": {&team: true}}}})).await;
    let planning = r["created"]["e"]["id"].as_str().unwrap_or_else(|| panic!("{r}")).to_string();

    // Bob's session lists Amy's account: not his, calendars, tasks and
    // contacts (no mail: she shared no mailbox), nothing to be made there.
    let (_, session) = Jmap::new(&s, "bob@example.test").await;
    let entry = &session["accounts"][&acc];
    assert_eq!((entry["isPersonal"].clone(), entry["isReadOnly"].clone()), (json!(false), json!(false)), "{session}");
    let caps = entry["accountCapabilities"].as_object().unwrap();
    for cap in ["urn:ietf:params:jmap:calendars", "urn:ietf:params:jmap:contacts", "urn:ietf:params:jmap:tasks"] {
        assert!(caps.contains_key(cap), "{cap}: {entry}");
    }
    assert!(!caps.contains_key("urn:ietf:params:jmap:mail"), "{entry}");
    assert_eq!(caps["urn:ietf:params:jmap:calendars"]["mayCreateCalendar"], false);

    // Only what's shared, with the rights given.
    let g = in_account(&bob, "Calendar/get", &acc, json!({"ids": null})).await;
    let list = g[1]["list"].as_array().unwrap_or_else(|| panic!("{g}"));
    let mut names: Vec<&str> = list.iter().map(|c| c["name"].as_str().unwrap()).collect();
    names.sort();
    assert_eq!(names, ["Rota", "Team"], "{g}");
    let t = list.iter().find(|c| c["id"] == json!(team)).unwrap();
    assert_eq!((t["myRights"]["mayReadItems"].clone(), t["myRights"]["mayWriteAll"].clone(), t["myRights"]["mayShare"].clone()), (json!(true), json!(false), json!(false)), "{t}");
    assert_eq!((t["isDefault"].clone(), t["shareWith"].clone(), t["includeInAvailability"].clone(), t["color"].clone()), (json!(false), Value::Null, json!("none"), json!("#111")), "{t}");
    assert_eq!(list.iter().find(|c| c["id"] == json!(rota)).unwrap()["myRights"]["mayWriteAll"], true);
    let g = in_account(&bob, "AddressBook/get", &acc, json!({})).await;
    assert_eq!(g[1]["list"].as_array().unwrap().iter().map(|b| b["id"].clone()).collect::<Vec<_>>(), vec![json!(office)], "{g}");
    // The same calendars as task lists (they take tasks too).
    let g = in_account(&bob, "TaskList/get", &acc, json!({})).await;
    let lists = g[1]["list"].as_array().unwrap_or_else(|| panic!("{g}"));
    assert_eq!(lists.len(), 2, "{g}");
    let rota_list = rota.replacen('c', "l", 1);
    assert_eq!(lists.iter().find(|l| l["id"] == json!(rota_list)).unwrap()["myRights"]["mayWrite"], true, "{g}");
    let r = in_account(&bob, "Task/set", &acc, json!({"create": {"t": {"@type": "Task", "title": "Cover", "taskListIds": {&rota_list: true}}, "u": {"@type": "Task", "title": "No", "taskListIds": {team.replacen('c', "l", 1): true}}}})).await;
    assert!(r[1]["created"].get("t").is_some(), "{r}");
    assert_eq!(r[1]["notCreated"]["u"]["type"], "forbidden", "{r}");
    // And what's in them.
    let q = in_account(&bob, "CalendarEvent/query", &acc, json!({})).await;
    assert_eq!(q[1]["ids"], json!([planning]), "{q}");
    let e = in_account(&bob, "CalendarEvent/get", &acc, json!({"ids": [&planning]})).await;
    assert_eq!(e[1]["list"][0]["title"], "Planning", "{e}");
    let blob = e[1]["list"][0]["blobId"].as_str().unwrap().to_string();
    let r = reqwest::Client::new().get(format!("http://{}/jmap/download/{acc}/{blob}/e.ics?type=text/calendar", s.web)).basic_auth("bob@example.test", Some(PW)).send().await.unwrap();
    assert_eq!(r.status(), 200);
    assert!(r.text().await.unwrap().contains("SUMMARY:Planning"));
    assert_eq!(in_account(&bob, "CalendarEvent/queryChanges", &acc, json!({"sinceQueryState": "0"})).await[1]["type"], "cannotCalculateChanges");

    // Reading isn't writing: nothing is made in Team or Office, and Amy's
    // calendars stay hers to change or remove.
    let ev = |title: &str, cal: &str| json!({"@type": "Event", "title": title, "start": "2026-12-02T09:00:00", "duration": "PT1H", "calendarIds": {cal: true}});
    let r = in_account(&bob, "CalendarEvent/set", &acc, json!({"create": {"x": ev("Nope", &team)}})).await;
    assert_eq!(r[1]["notCreated"]["x"]["type"], "forbidden", "{r}");
    let r = in_account(&bob, "CalendarEvent/set", &acc, json!({"update": {&planning: {"title": "Mine now"}}, "destroy": [&planning]})).await;
    assert_eq!((r[1]["notUpdated"][&planning]["type"].clone(), r[1]["notDestroyed"][&planning]["type"].clone()), (json!("forbidden"), json!("forbidden")), "{r}");
    let r = in_account(&bob, "ContactCard/set", &acc, json!({"create": {"k": {"@type": "Card", "name": {"full": "X"}, "addressBookIds": {&office: true}}}})).await;
    assert_eq!(r[1]["notCreated"]["k"]["type"], "forbidden", "{r}");
    let r = in_account(&bob, "Calendar/set", &acc, json!({"create": {"n": {"name": "Mine"}}, "update": {&team: {"name": "Mine", "description": "Changed", "shareWith": null}}, "destroy": [&rota]})).await;
    assert_eq!(r[1]["notCreated"]["n"]["type"], "forbidden", "{r}");
    assert_eq!(r[1]["notUpdated"][&team]["properties"], json!(["description", "shareWith"]), "{r}");
    assert_eq!(r[1]["notDestroyed"][&rota]["type"], "forbidden", "{r}");

    // Read-write: Bob adds to Rota, and Amy hears of it.
    let r = in_account(&bob, "CalendarEvent/set", &acc, json!({"create": {"x": ev("Bob's shift", &rota)}, "sendSchedulingMessages": true})).await;
    let shift = r[1]["created"]["x"]["id"].as_str().unwrap_or_else(|| panic!("{r}")).to_string();
    let g = amy.one("CalendarEvent/get", json!({"ids": [&shift]})).await;
    assert_eq!(g["list"][0]["title"], "Bob's shift", "{g}");
    let n = amy.one("CalendarEventNotification/get", json!({})).await;
    assert!(n["list"].as_array().unwrap().iter().any(|x| x["type"] == "created" && x["calendarEventId"] == json!(shift)), "{n}");
    let r = in_account(&bob, "CalendarEvent/set", &acc, json!({"destroy": [&shift]})).await;
    assert_eq!(r[1]["destroyed"], json!([shift]), "{r}");

    // Bob's own color, order and subscription: nobody else's.
    let st = in_account(&bob, "Calendar/get", &acc, json!({"ids": []})).await[1]["state"].as_str().unwrap().to_string();
    let r = in_account(&bob, "Calendar/set", &acc, json!({"update": {&team: {"color": "#0f0", "sortOrder": 5, "isSubscribed": false, "isVisible": false}}})).await;
    assert!(r[1]["updated"].get(&team).is_some(), "{r}");
    let t = in_account(&bob, "Calendar/get", &acc, json!({"ids": [&team]})).await[1]["list"][0].clone();
    assert_eq!((t["color"].clone(), t["sortOrder"].clone(), t["isSubscribed"].clone(), t["isVisible"].clone()), (json!("#0f0"), json!(5), json!(false), json!(false)), "{t}");
    let a = amy.one("Calendar/get", json!({"ids": [&team]})).await["list"][0].clone();
    assert_eq!((a["color"].clone(), a["sortOrder"].clone(), a["isSubscribed"].clone(), a["isVisible"].clone()), (json!("#111"), json!(0), json!(true), json!(true)), "{a}");
    let ch = in_account(&bob, "Calendar/changes", &acc, json!({"sinceState": st})).await;
    assert_eq!(ch[1]["updated"], json!([team]), "{ch}");
    // Back to Amy's color.
    in_account(&bob, "Calendar/set", &acc, json!({"update": {&team: {"color": null}}})).await;
    assert_eq!(in_account(&bob, "Calendar/get", &acc, json!({"ids": [&team]})).await[1]["list"][0]["color"], "#111");

    // Copied into Bob's own calendar ("add to my calendar").
    let r = bob.one("CalendarEvent/copy", json!({"fromAccountId": &acc, "create": {"c": {"id": &planning}}})).await;
    let mine = r["created"]["c"]["id"].as_str().unwrap_or_else(|| panic!("{r}")).to_string();
    assert_eq!(bob.one("CalendarEvent/get", json!({"ids": [&mine]})).await["list"][0]["title"], "Planning");
    let r = bob.one("CalendarEvent/copy", json!({"fromAccountId": &acc, "create": {"c": {"id": &shift}}})).await;
    assert_eq!(r["notCreated"]["c"]["type"], "notFound", "{r}");

    // What Amy keeps to herself, and what she stops sharing, isn't Bob's.
    let st = in_account(&bob, "Calendar/get", &acc, json!({"ids": []})).await[1]["state"].as_str().unwrap().to_string();
    amy.one("Calendar/set", json!({"create": {"p": {"name": "Private"}}})).await;
    amy.one("Calendar/set", json!({"update": {&team: {"shareWith": null}}})).await;
    let ch = in_account(&bob, "Calendar/changes", &acc, json!({"sinceState": st})).await;
    assert_eq!((ch[1]["created"].clone(), ch[1]["destroyed"].clone()), (json!([]), json!([team])), "{ch}");
    let g = in_account(&bob, "Calendar/get", &acc, json!({"ids": [&team]})).await;
    assert_eq!(g[1]["notFound"], json!([team]), "{g}");
}

#[tokio::test]
async fn shared_accounts_push_and_keep_personal_changes_apart() {
    let s = server().await;
    let (amy, _) = Jmap::new(&s, "amy@example.test").await;
    let (bob, _) = Jmap::new(&s, "bob@example.test").await;
    let pb = format!("P{}", s.state.db.account_by_email("bob@example.test").await.unwrap().unwrap().id);
    let acc = amy.account.clone();
    let r = amy.one("Calendar/set", json!({"create": {"t": {"name": "Team", "shareWith": {&pb: {"mayReadFreeBusy": true, "mayReadItems": true}}}}})).await;
    let team = r["created"]["t"]["id"].as_str().unwrap_or_else(|| panic!("{r}")).to_string();

    // Bob's own color: Amy's log doesn't hear of it, Bob's view of her account does.
    let amy_st = amy.one("Calendar/get", json!({"ids": []})).await["state"].as_str().unwrap().to_string();
    let bob_st = in_account(&bob, "Calendar/get", &acc, json!({"ids": []})).await[1]["state"].as_str().unwrap().to_string();
    assert!(bob_st.contains('.'), "{bob_st}");
    in_account(&bob, "Calendar/set", &acc, json!({"update": {&team: {"color": "#abc", "isSubscribed": false}}})).await;
    let ch = amy.one("Calendar/changes", json!({"sinceState": amy_st})).await;
    assert_eq!((ch["updated"].clone(), ch["newState"].clone()), (json!([]), json!(amy_st)), "{ch}");
    let ch = in_account(&bob, "Calendar/changes", &acc, json!({"sinceState": bob_st})).await;
    assert_eq!(ch[1]["updated"], json!([team]), "{ch}");
    let next = ch[1]["newState"].as_str().unwrap().to_string();
    assert_ne!(next, bob_st);
    assert_eq!(in_account(&bob, "Calendar/changes", &acc, json!({"sinceState": next})).await[1]["updated"], json!([]));
    // A state from somewhere else doesn't pass for one of these.
    assert_eq!(in_account(&bob, "Calendar/changes", &acc, json!({"sinceState": amy_st})).await[1]["type"], "cannotCalculateChanges");

    // Push: Amy's change to what she shares reaches Bob, under her account.
    let mut es = reqwest::Client::new().get(format!("http://{}/jmap/eventsource?types=CalendarEvent&closeafter=state&ping=0", s.web)).basic_auth("bob@example.test", Some(PW)).send().await.unwrap();
    let first = tokio::time::timeout(std::time::Duration::from_secs(5), es.chunk()).await.unwrap().unwrap().unwrap();
    assert!(String::from_utf8_lossy(&first).starts_with(':'));
    amy.one("CalendarEvent/set", json!({"create": {"e": {"@type": "Event", "title": "Standup", "start": "2026-12-03T09:00:00", "duration": "PT15M", "calendarIds": {&team: true}}}})).await;
    let mut got = String::new();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(15);
    while !got.contains("event: state") {
        let chunk = tokio::time::timeout_at(deadline, es.chunk()).await.expect("no StateChange for the shared account").unwrap();
        match chunk {
            Some(c) => got.push_str(&String::from_utf8_lossy(&c)),
            None => break,
        }
    }
    let data: Value = serde_json::from_str(got.split("data: ").nth(1).unwrap_or_else(|| panic!("{got}")).trim()).unwrap();
    assert!(data["changed"][&acc]["CalendarEvent"].as_str().is_some_and(|st| st.contains('.')), "{data}");
    assert!(data["changed"].get(&bob.account).is_none(), "Bob's own account didn't move: {data}");
    // The event's id resumes from there (Last-Event-ID): what moved in
    // Amy's account meanwhile comes at once on the next stream.
    let id = got.lines().find_map(|l| l.strip_prefix("id: ")).unwrap_or_else(|| panic!("no id: {got}")).to_string();
    assert!(id.contains('~') && id.len() < 1024, "{id}");
    drop(es);
    amy.one("CalendarEvent/set", json!({"create": {"e": {"@type": "Event", "title": "Retro", "start": "2026-12-04T09:00:00", "duration": "PT30M", "calendarIds": {&team: true}}}})).await;
    let mut es = reqwest::Client::new()
        .get(format!("http://{}/jmap/eventsource?types=CalendarEvent&closeafter=state&ping=0", s.web))
        .basic_auth("bob@example.test", Some(PW))
        .header("last-event-id", &id)
        .send()
        .await
        .unwrap();
    let mut got = String::new();
    // Sooner than the few seconds between looks at shared accounts.
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(2500);
    while !got.contains("event: state") {
        match tokio::time::timeout_at(deadline, es.chunk()).await.expect("not told at once").unwrap() {
            Some(c) => got.push_str(&String::from_utf8_lossy(&c)),
            None => break,
        }
    }
    assert!(got.contains(&acc), "{got}");
}

#[tokio::test]
async fn standalone_dav_accounts_share_over_jmap() {
    let s = server().await;
    let hash = picacho_server::auth::hash_password(PW).unwrap();
    let pid = s.state.db.create_dav_principal("room1", None, &hash, "Room 1", "", 0).await.unwrap();
    let (bob, _) = Jmap::new(&s, "bob@example.test").await;
    // Both have DAV homes (Bob's principal is made on first use).
    http(&s, "room1", "PROPFIND", "/dav/calendars/room1/", "0", "application/xml", "").await;
    http(&s, "bob@example.test", "PROPFIND", "/dav/calendars/bob@example.test/", "0", "application/xml", "").await;
    let (st, _) = http(&s, "room1", "PUT", "/dav/calendars/room1/default/e1.ics", "", "text/calendar", EVENT).await;
    assert_eq!(st, 201);
    let acc = format!("a-{pid}");
    let (_, session) = Jmap::new(&s, "bob@example.test").await;
    assert!(session["accounts"].get(&acc).is_none(), "nothing shared yet: {session}");
    // The room shares its calendar with Bob (RFC 3744 ACL).
    let acl = "<D:acl xmlns:D=\"DAV:\"><D:ace><D:principal><D:href>/dav/principals/bob@example.test/</D:href></D:principal><D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace></D:acl>";
    let (st, b) = http(&s, "room1", "ACL", "/dav/calendars/room1/default/", "", "application/xml", acl).await;
    assert_eq!(st, 200, "{b}");
    let (_, session) = Jmap::new(&s, "bob@example.test").await;
    let entry = &session["accounts"][&acc];
    assert_eq!((entry["name"].clone(), entry["isPersonal"].clone(), entry["isReadOnly"].clone()), (json!("room1"), json!(false), json!(true)), "{session}");
    assert!(entry["accountCapabilities"].get("urn:ietf:params:jmap:calendars").is_some() && entry["accountCapabilities"].get("urn:ietf:params:jmap:mail").is_none(), "{entry}");
    let g = in_account(&bob, "Calendar/get", &acc, json!({})).await;
    assert_eq!(g[1]["list"].as_array().map(|l| l.len()), Some(1), "{g}");
    let st = g[1]["state"].as_str().unwrap().to_string();
    let q = in_account(&bob, "CalendarEvent/query", &acc, json!({})).await;
    assert_eq!(q[1]["ids"].as_array().map(|l| l.len()), Some(1), "{q}");
    // The room's CalDAV changes reach Bob's /changes there.
    let more = EVENT.replace("UID:e1", "UID:e2").replace("SUMMARY:Lunch", "SUMMARY:Cleaning");
    let (st2, _) = http(&s, "room1", "PUT", "/dav/calendars/room1/default/e2.ics", "", "text/calendar", &more).await;
    assert_eq!(st2, 201);
    let ch = in_account(&bob, "CalendarEvent/changes", &acc, json!({"sinceState": st})).await;
    assert_eq!(ch[1]["created"].as_array().map(|l| l.len()), Some(1), "{ch}");
    let id = ch[1]["created"][0].as_str().unwrap().to_string();
    assert_eq!(in_account(&bob, "CalendarEvent/get", &acc, json!({"ids": [&id]})).await[1]["list"][0]["title"], "Cleaning");
    // No mail there.
    assert_eq!(in_account(&bob, "Mailbox/get", &acc, json!({})).await[1]["type"], "accountNotSupportedByMethod");
}

// ------------------------------------------------------------------ zero-access calendars and contacts, further

/// An account made zero-access with a key from `seed`; returns it, an API
/// token standing in for Pinal's access token, and its service keypair.
async fn zero_access_account(s: &Srv, email: &str, seed: u8) -> (picacho_server::db::Account, String, [u8; 32], [u8; 32]) {
    let a = s.state.db.account_by_email(email).await.unwrap().unwrap();
    let (sk, pk) = za_keypair(seed);
    sqlx::query("INSERT INTO za_accounts (account_id, version, public_key, mode, updated) VALUES ($1, 1, $2, 'private', 0)")
        .bind(a.id)
        .bind(picacho_server::za::b64(&pk))
        .execute(&s.state.db.pool)
        .await
        .unwrap();
    let (tok, hash, prefix) = picacho_server::auth::generate_token();
    s.state.db.create_token(a.id, "app", &hash, &prefix, "jmap,smtp", None).await.unwrap();
    (a, tok, sk, pk)
}

fn std_b64(d: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(d)
}

/// The event stream and Web Push follow calendars and address books when
/// asked (`types`): by collection id and sync token, nothing else; mail
/// followers hear what they always did.
#[tokio::test]
async fn zero_access_collection_changes_are_announced_and_pushed() {
    let _za = ZA_SERIAL.lock().await;
    use picacho_server::za;
    std::env::set_var("PICACHO_PUSH_ALLOW_PRIVATE", "1");
    let s = server().await;
    let (bob, tok, pk) = zero_access_bob(&s).await;
    let c = reqwest::Client::new();
    let base = format!("http://{}", s.web);
    let events = format!("{base}/v1/mail/za/events");
    let list: Value = c.get(format!("{base}/v1/dav/za/collections")).bearer_auth(&tok).send().await.unwrap().json().await.unwrap();
    let id_of = |kind: &str| list["collections"].as_array().unwrap().iter().find(|x| x["kind"] == kind).unwrap()["id"].as_str().unwrap().to_string();
    let (cal, book) = (id_of("calendar"), id_of("addressbook"));
    // Each type needs its scope; unknown types are refused.
    let (mail_tok, hash, prefix) = picacho_server::auth::generate_token();
    s.state.db.create_token(bob.id, "app", &hash, &prefix, "jmap:read", None).await.unwrap();
    assert_eq!(c.get(format!("{events}?types=calendars")).bearer_auth(&mail_tok).send().await.unwrap().status().as_u16(), 403);
    assert_eq!(c.get(format!("{events}?types=files")).bearer_auth(&tok).send().await.unwrap().status().as_u16(), 400);
    // Mail alone, as before: no collections, no collectionsChanged.
    let r = c.get(format!("{events}?ping=0&closeafter=state")).bearer_auth(&mail_tok).send().await.unwrap();
    let ev = Sse { r, buf: String::new() }.state(5).await;
    assert!(ev.get("collectionsChanged").is_none() && !ev["changed"].as_object().unwrap().keys().any(|k| k.starts_with('c')), "{ev}");

    let r = c.get(format!("{events}?ping=0&types=calendars,contacts")).bearer_auth(&tok).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let mut sse = Sse { r, buf: String::new() };
    let first = sse.state(5).await;
    assert_eq!(first["collectionsChanged"], true, "{first}");
    assert!(first["changed"][&cal].is_i64() && first["changed"][&book].is_i64(), "{first}");
    assert!(!first["changed"].as_object().unwrap().keys().any(|k| k.starts_with('m')), "mail isn't followed: {first}");
    // An object stored: its collection and sync token, nothing about it.
    let key = za::MailKey { version: 1, public: pk, mode: "private".into() };
    let sealed = za::seal_dav(&za::SealKey::service(&key), b"BEGIN:VCALENDAR\r\nBEGIN:VTODO\r\nUID:t1\r\nSUMMARY:Secret task\r\nEND:VTODO\r\nEND:VCALENDAR\r\n").unwrap();
    let r = c.put(format!("{base}/v1/dav/za/collections/{cal}/objects/t1.ics")).bearer_auth(&tok).json(&json!({"data": std_b64(&sealed), "uidHash": za::hash_uid(bob.id, "t1")})).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 201);
    let ev = sse.state(10).await;
    assert_eq!(ev["changed"].as_object().unwrap().keys().collect::<Vec<_>>(), vec![&cal], "{ev}");
    assert_eq!(ev["collectionsChanged"], false);
    let page: Value = c.get(format!("{base}/v1/dav/za/collections/{cal}/objects")).bearer_auth(&tok).send().await.unwrap().json().await.unwrap();
    assert_eq!(ev["changed"][&cal], page["syncToken"], "the sync token to list from");
    assert!(!ev.to_string().contains("t1.ics"));
    // Renamed (or recoloured): the list changed.
    assert_eq!(c.patch(format!("{base}/v1/dav/za/collections/{cal}")).bearer_auth(&tok).json(&json!({"color": "#123456"})).send().await.unwrap().status().as_u16(), 200);
    let ev = sse.state(10).await;
    assert_eq!(ev["collectionsChanged"], true, "{ev}");
    // A collection made and removed.
    let made: Value = c.post(format!("{base}/v1/dav/za/collections")).bearer_auth(&tok).json(&json!({"kind": "addressbook", "name": "Hidden book"})).send().await.unwrap().json().await.unwrap();
    let made = made["id"].as_str().unwrap().to_string();
    let ev = sse.state(10).await;
    assert!(ev["changed"][&made].is_i64() && ev["collectionsChanged"] == true, "{ev}");
    assert!(!ev.to_string().contains("Hidden"));
    assert_eq!(c.delete(format!("{base}/v1/dav/za/collections/{made}")).bearer_auth(&tok).send().await.unwrap().status().as_u16(), 204);
    let ev = sse.state(10).await;
    assert_eq!(ev["destroyed"], json!([made]), "{ev}");
    // New mail isn't told to a calendars-and-contacts stream.
    let last = ev["state"].as_str().unwrap().to_string();
    drop(sse);
    deliver_to_bob(&s, "not for this stream").await;
    let r = c.get(format!("{events}?ping=5&types=calendars,contacts&since={last}")).bearer_auth(&tok).send().await.unwrap();
    let mut sse = Sse { r, buf: String::new() };
    assert_eq!(sse.next(10).await.unwrap().event, "ping", "nothing changed for it");
    drop(sse);

    // Web Push following calendars.
    type Pushes = std::sync::Arc<parking_lot::Mutex<Vec<Vec<u8>>>>;
    let got: Pushes = Default::default();
    let g2 = got.clone();
    let app = axum::Router::new().route(
        "/push",
        axum::routing::post(move |b: axum::body::Bytes| {
            let g = g2.clone();
            async move {
                g.lock().push(b.to_vec());
                axum::http::StatusCode::CREATED
            }
        }),
    );
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    use p256::elliptic_curve::sec1::ToSec1Point;
    let psk = p256::SecretKey::from_slice(&[0x43u8; 32]).unwrap();
    let ua_pub = psk.public_key().to_sec1_point(false).as_bytes().to_vec();
    let auth = [7u8; 16];
    let u = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let keys = json!({"p256dh": u.encode(&ua_pub), "auth": u.encode(auth)});
    let push_url = format!("{base}/v1/mail/za/push");
    let sub = |types: Value, t: &str| c.post(&push_url).bearer_auth(t.to_string()).json(&json!({"deviceClientId": "tablet", "url": format!("http://127.0.0.1:{port}/push"), "keys": keys, "types": types})).send();
    assert_eq!(sub(json!(["calendars"]), &mail_tok).await.unwrap().status().as_u16(), 403);
    assert_eq!(sub(json!(["files"]), &tok).await.unwrap().status().as_u16(), 400);
    let r = sub(json!(["calendars"]), &tok).await.unwrap();
    assert_eq!(r.status().as_u16(), 201);
    let created: Value = r.json().await.unwrap();
    assert_eq!(created["types"], json!(["calendars"]));
    let wait = |n: usize| {
        let got = got.clone();
        async move {
            for _ in 0..100 {
                if got.lock().len() >= n {
                    return;
                }
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
            panic!("no push");
        }
    };
    wait(1).await;
    let v: Value = serde_json::from_slice(&open_za_push(&psk, &ua_pub, &auth, &got.lock()[0])).unwrap();
    let r = c.patch(format!("{push_url}/{}", created["id"].as_str().unwrap())).bearer_auth(&tok).json(&json!({"verificationCode": v["verificationCode"]})).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 200);
    // Mail doesn't push to it; a calendar change does.
    deliver_to_bob(&s, "mail").await;
    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    assert_eq!(got.lock().len(), 1);
    assert_eq!(c.delete(format!("{base}/v1/dav/za/collections/{cal}/objects/t1.ics")).bearer_auth(&tok).send().await.unwrap().status().as_u16(), 204);
    wait(2).await;
    let v: Value = serde_json::from_slice(&open_za_push(&psk, &ua_pub, &auth, &got.lock()[1])).unwrap();
    assert_eq!(v["changed"].as_object().unwrap().keys().collect::<Vec<_>>(), vec![&cal], "{v}");
    assert_eq!(v["collectionsChanged"], false);
    let list: Value = c.get(&push_url).bearer_auth(&tok).send().await.unwrap().json().await.unwrap();
    assert_eq!(list["subscriptions"][0]["types"], json!(["calendars"]));
}

/// Collection names and colours sealed: by the app (`sealedProps`), or by
/// the server as they arrive with `sealProps` on; opened in Open mode for
/// CalDAV and CardDAV and sealed again on every write; and calendar
/// objects indexed without saying whether they're events, tasks or notes.
#[tokio::test]
async fn zero_access_collection_properties_and_kinds_are_sealed() {
    let _za = ZA_SERIAL.lock().await;
    use picacho_server::za;
    let s = server().await;
    let (bob, tok, pk) = zero_access_bob(&s).await;
    let (sk, _) = za_keypair(9);
    let c = reqwest::Client::new();
    let base = format!("http://{}", s.web);
    let p = picacho_server::dav::store::principal(&s.state, &bob).await.unwrap().unwrap();
    let raw_props = |id: i64| {
        let pool = s.state.db.pool.clone();
        async move { sqlx::query_scalar::<_, String>("SELECT props FROM dav_nodes WHERE id = $1").bind(id).fetch_one(&pool).await.unwrap() }
    };
    let num = |id: &str| id[1..].parse::<i64>().unwrap();
    // Plaintext stays plaintext until the account seals properties.
    let made: Value = c.post(format!("{base}/v1/dav/za/collections")).bearer_auth(&tok).json(&json!({"kind": "calendar", "name": "Work", "color": "#336699"})).send().await.unwrap().json().await.unwrap();
    let work = made["id"].as_str().unwrap().to_string();
    assert_eq!(made["name"], "Work");
    assert!(made.get("sealedProps").is_none());
    let st: Value = c.get(format!("{base}/v1/dav/za/settings")).bearer_auth(&tok).send().await.unwrap().json().await.unwrap();
    assert_eq!(st, json!({"sealProps": false}));
    assert_eq!(c.patch(format!("{base}/v1/dav/za/settings")).bearer_auth(&tok).json(&json!({"sealProps": "yes"})).send().await.unwrap().status().as_u16(), 400);
    let st: Value = c.patch(format!("{base}/v1/dav/za/settings")).bearer_auth(&tok).json(&json!({"sealProps": true})).send().await.unwrap().json().await.unwrap();
    assert_eq!(st["sealProps"], true);
    assert!(st["sealed"].as_u64().unwrap() >= 3, "Work, the default calendar and address book: {st}");
    let raw = raw_props(num(&work)).await;
    assert!(!raw.contains("Work") && !raw.contains("336699"), "{raw}");
    let list: Value = c.get(format!("{base}/v1/dav/za/collections")).bearer_auth(&tok).send().await.unwrap().json().await.unwrap();
    let w = list["collections"].as_array().unwrap().iter().find(|x| x["id"] == work.as_str()).unwrap().clone();
    assert!(w["name"] == "" && w["color"] == "", "{w}");
    let sealed_name = za::unb64(w["sealedProps"]["name"].as_str().unwrap()).unwrap();
    assert_eq!(&sealed_name[..4], b"PZD1");
    assert_eq!(za::open_dav_with(&sk, &sealed_name).unwrap(), b"Work");
    assert_eq!(za::open_dav_with(&sk, &za::unb64(w["sealedProps"]["color"].as_str().unwrap()).unwrap()).unwrap(), b"#336699");
    // A name sent in plaintext now is sealed as it arrives.
    let r: Value = c.patch(format!("{base}/v1/dav/za/collections/{work}")).bearer_auth(&tok).json(&json!({"name": "Office"})).send().await.unwrap().json().await.unwrap();
    assert_eq!(r["name"], "");
    assert_eq!(za::open_dav_with(&sk, &za::unb64(r["sealedProps"]["name"].as_str().unwrap()).unwrap()).unwrap(), b"Office");
    assert_eq!(r["sealedProps"]["color"], w["sealedProps"]["color"], "what didn't change keeps its sealed value");
    // Sealed by the app: kept as sent; refused when it isn't sealed, is sent
    // both ways, or names another collection's folder key.
    let mine = za::seal_dav(&za::SealKey::service(&za::MailKey { version: 1, public: pk, mode: "private".into() }), b"Board meetings").unwrap();
    let r: Value = c.patch(format!("{base}/v1/dav/za/collections/{work}")).bearer_auth(&tok).json(&json!({"sealedProps": {"name": za::b64(&mine)}})).send().await.unwrap().json().await.unwrap();
    assert_eq!(r["sealedProps"]["name"], za::b64(&mine));
    let bad = |body: Value| {
        let (c, tok, url) = (c.clone(), tok.clone(), format!("{base}/v1/dav/za/collections/{work}"));
        async move { c.patch(url).bearer_auth(tok).json(&body).send().await.unwrap().status().as_u16() }
    };
    assert_eq!(bad(json!({"sealedProps": {"name": za::b64(b"plain")}})).await, 400);
    assert_eq!(bad(json!({"name": "x", "sealedProps": {"name": za::b64(&mine)}})).await, 400);
    assert_eq!(bad(json!({"sealedProps": {"order": za::b64(&mine)}})).await, 400);
    let other = za::seal_dav(&za::SealKey { key: za::KeyRef::Folder("c1".into(), 1), public: pk }, b"x").unwrap();
    assert_eq!(bad(json!({"sealedProps": {"name": za::b64(&other)}})).await, 400);
    // Made with a sealed name only.
    let r = c.post(format!("{base}/v1/dav/za/collections")).bearer_auth(&tok).json(&json!({"kind": "calendar", "sealedProps": {"name": za::b64(&mine)}})).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 201);
    assert_eq!(c.post(format!("{base}/v1/dav/za/collections")).bearer_auth(&tok).json(&json!({"kind": "calendar"})).send().await.unwrap().status().as_u16(), 400);
    // Open mode: CalDAV's reading sees the names; the ciphertext routes still
    // list them sealed; a write seals them again.
    za::unlock_with_keys(&s.state, bob.id, std::collections::HashMap::from([(1u64, zeroize::Zeroizing::new(sk))]), None).await.unwrap();
    let n = s.state.db.dav_node_by_id(p.id, num(&work)).await.unwrap().unwrap();
    assert_eq!(n.prop_str("displayname").as_deref(), Some("Board meetings"));
    assert_eq!(n.prop_str("color").as_deref(), Some("#336699"));
    let list: Value = c.get(format!("{base}/v1/dav/za/collections")).bearer_auth(&tok).send().await.unwrap().json().await.unwrap();
    assert!(!list.to_string().contains("Board meetings"), "{list}");
    let mut props = n.props.clone();
    props.insert("displayname".into(), json!("Renamed in CalDAV"));
    props.remove("color");
    s.state.db.dav_set_props(n.id, &props).await.unwrap();
    let raw = raw_props(n.id).await;
    assert!(!raw.contains("Renamed") && !raw.contains("za_opened"), "{raw}");
    let n = s.state.db.dav_node_by_id(p.id, num(&work)).await.unwrap().unwrap();
    assert_eq!(n.prop_str("displayname").as_deref(), Some("Renamed in CalDAV"));
    assert_eq!(n.prop_str("color"), None, "removed over CalDAV, removed sealed");
    // A folder key proven for it: its sealed properties follow it (resealed
    // in Open mode), so the people it's shared with can open them.
    let (fsk, fpk) = za_keypair(41);
    assert_eq!(za_register(&s, &tok, "/v1/dav/za", &work, &sk, &za_folder_record(&sk, &work, 1, &fsk, &fpk, false)).await, 201);
    let mut followed = false;
    for _ in 0..50 {
        let v: Value = serde_json::from_str(&raw_props(num(&work)).await).unwrap();
        let name = za::unb64(v["za_sealed"]["props"]["displayname"].as_str().unwrap()).unwrap();
        if &name[..4] == b"PZD2" {
            assert_eq!(za::open_dav_with(&fsk, &name).unwrap(), b"Renamed in CalDAV");
            followed = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(followed, "the name was resealed to the folder key");
    za::lock(&s.state, bob.id);
    let n = s.state.db.dav_node_by_id(p.id, num(&work)).await.unwrap().unwrap();
    assert_eq!(n.prop_str("displayname"), None, "locked: sealed only");
    // Kinds: an app's task and a task the server writes are both VCALENDAR.
    let key = za::MailKey { version: 1, public: pk, mode: "private".into() };
    let task = za::seal_dav(&za::SealKey::service(&key), b"BEGIN:VCALENDAR\r\nBEGIN:VTODO\r\nUID:t1\r\nEND:VTODO\r\nEND:VCALENDAR\r\n").unwrap();
    let r = c.put(format!("{base}/v1/dav/za/collections/{work}/objects/t1.ics")).bearer_auth(&tok).json(&json!({"data": std_b64(&task), "uidHash": za::hash_uid(bob.id, "t1"), "comp": "VTODO"})).send().await.unwrap();
    assert_eq!(r.status().as_u16(), 201);
    let ics = b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//t//EN\r\nBEGIN:VTODO\r\nUID:t2\r\nDTSTAMP:20261201T000000Z\r\nSUMMARY:Server task\r\nEND:VTODO\r\nEND:VCALENDAR\r\n";
    picacho_server::dav::store::put(&s.state, &p, &format!("{}/t2.ics", n.path), ics).await.unwrap().unwrap();
    let comps: Vec<String> = sqlx::query_scalar("SELECT comp FROM dav_nodes WHERE parent = $1 AND collection = 0").bind(&n.path).fetch_all(&s.state.db.pool).await.unwrap();
    assert_eq!(comps, vec!["VCALENDAR", "VCALENDAR"]);
    // Turned off: plaintext stays plaintext again; what's sealed stays sealed.
    c.patch(format!("{base}/v1/dav/za/settings")).bearer_auth(&tok).json(&json!({"sealProps": false})).send().await.unwrap();
    let r: Value = c.patch(format!("{base}/v1/dav/za/collections/{work}")).bearer_auth(&tok).json(&json!({"description": "plain"})).send().await.unwrap().json().await.unwrap();
    assert_eq!(r["description"], "plain");
    assert!(r["sealedProps"]["name"].is_string(), "{r}");
}

/// In Private mode the server can't read when someone is busy: the app
/// publishes busy periods, and free/busy lookups answer from them.
#[tokio::test]
async fn zero_access_published_free_busy_answers_lookups() {
    let _za = ZA_SERIAL.lock().await;
    let s = server().await;
    let (_, tok, _) = zero_access_bob(&s).await;
    let c = reqwest::Client::new();
    let base = format!("http://{}", s.web);
    let fb = format!("{base}/v1/dav/za/freebusy");
    // Amy asks when Bob is busy.
    let (st, _) = http(&s, "amy@example.test", "PROPFIND", "/dav/", "0", "application/xml", "<propfind xmlns=\"DAV:\"><prop><resourcetype/></prop></propfind>").await;
    assert_eq!(st, 207);
    let request = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\nMETHOD:REQUEST\r\nBEGIN:VFREEBUSY\r\nUID:fb-1\r\nDTSTAMP:20261122T000000Z\r\nDTSTART:20261201T000000Z\r\nDTEND:20261202T000000Z\r\nORGANIZER:mailto:amy@example.test\r\nATTENDEE:mailto:bob@example.test\r\nEND:VFREEBUSY\r\nEND:VCALENDAR\r\n";
    let ask = || http(&s, "amy@example.test", "POST", "/dav/calendars/amy@example.test/outbox/", "", "text/calendar", request);
    let (st, body) = ask().await;
    assert_eq!(st, 200, "{body}");
    assert!(body.contains("2.0;Success") && !body.contains("FREEBUSY:"), "nothing published, nothing readable: {body}");
    assert_eq!(c.get(&fb).bearer_auth(&tok).send().await.unwrap().json::<Value>().await.unwrap(), json!({"published": false}));
    // Refused: backwards, too long, an unknown type, not a date-time.
    let put = |body: Value| {
        let (c, tok, fb) = (c.clone(), tok.clone(), fb.clone());
        async move { c.put(fb).bearer_auth(tok).json(&body).send().await.unwrap() }
    };
    assert_eq!(put(json!({"start": "2026-12-02T00:00:00Z", "end": "2026-12-01T00:00:00Z", "busy": []})).await.status().as_u16(), 400);
    assert_eq!(put(json!({"start": "2026-01-01T00:00:00Z", "end": "2027-06-01T00:00:00Z", "busy": []})).await.status().as_u16(), 400);
    assert_eq!(put(json!({"start": "2026-12-01T00:00:00Z", "end": "2027-01-01T00:00:00Z", "busy": [{"start": "2026-12-01T10:00:00Z", "end": "2026-12-01T11:00:00Z", "type": "FREE"}]})).await.status().as_u16(), 400);
    assert_eq!(put(json!({"start": "tomorrow", "end": "2027-01-01T00:00:00Z", "busy": []})).await.status().as_u16(), 400);
    let r = put(json!({"start": "2026-12-01T00:00:00Z", "end": "2027-01-01T00:00:00Z", "busy": [
        {"start": "2026-12-01T10:00:00Z", "end": "2026-12-01T11:00:00Z"},
        {"start": "2026-12-01T10:30:00Z", "end": "2026-12-01T11:30:00Z"},
        {"start": "2026-12-01T13:00:00+01:00", "end": "2026-12-01T14:00:00+01:00", "type": "busy-tentative"},
        {"start": "2026-12-05T09:00:00Z", "end": "2026-12-05T10:00:00Z"}
    ]}))
    .await;
    assert_eq!(r.status().as_u16(), 200);
    let v: Value = r.json().await.unwrap();
    assert_eq!(v["busy"].as_array().unwrap().len(), 3, "overlaps merged: {v}");
    assert_eq!(v["busy"][0], json!({"start": "2026-12-01T10:00:00Z", "end": "2026-12-01T11:30:00Z", "type": "BUSY"}));
    assert_eq!(c.get(&fb).bearer_auth(&tok).send().await.unwrap().json::<Value>().await.unwrap()["published"], true);
    let (st, body) = ask().await;
    assert_eq!(st, 200, "{body}");
    assert!(body.contains("FREEBUSY:20261201T100000Z/20261201T113000Z"), "{body}");
    assert!(body.contains("FREEBUSY;FBTYPE=BUSY-TENTATIVE:20261201T120000Z/20261201T130000Z"), "{body}");
    assert!(!body.contains("20261205"), "outside what was asked: {body}");
    // Withdrawn.
    assert_eq!(c.delete(&fb).bearer_auth(&tok).send().await.unwrap().status().as_u16(), 204);
    let (_, body) = ask().await;
    assert!(!body.contains("FREEBUSY:"), "{body}");
}

/// A zero-access calendar shared with another zero-access account: the
/// owner seals the collection's folder key to the sharee's key, the sharee
/// reads (and with write rights stores) sealed objects, and sharing stops
/// at once when either side ends it.
#[tokio::test]
async fn zero_access_calendars_are_shared_with_zero_access_accounts() {
    let _za = ZA_SERIAL.lock().await;
    use picacho_server::za;
    use picacho_server::za_collections::{open_share, seal_share, share_label};
    let s = server().await;
    let (bob, tok, _) = zero_access_bob(&s).await;
    let (sk, _) = za_keypair(9);
    let (amy, amy_tok, amy_sk, amy_pk) = zero_access_account(&s, "amy@example.test", 31).await;
    let (fsk, fpk) = za_keypair(32);
    let c = reqwest::Client::new();
    let base = format!("http://{}", s.web);
    let d = s.state.db.domain_by_name("example.test").await.unwrap().unwrap();
    let hash = picacho_server::auth::hash_password(PW).unwrap();
    let cy = s.state.db.create_account("cy@example.test", d.id, &hash, "Cy", "user", 0).await.unwrap();
    let list: Value = c.get(format!("{base}/v1/dav/za/collections")).bearer_auth(&tok).send().await.unwrap().json().await.unwrap();
    let cal = list["collections"].as_array().unwrap().iter().find(|x| x["kind"] == "calendar").unwrap()["id"].as_str().unwrap().to_string();
    assert_eq!(list["shared"], json!([]));
    // The sharee's key, for zero-access accounts only.
    let k: Value = c.get(format!("{base}/v1/dav/za/keys/AMY@example.test")).bearer_auth(&tok).send().await.unwrap().json().await.unwrap();
    assert_eq!(k, json!({"accountId": format!("a{}", amy.id), "address": "amy@example.test", "fv": 1, "publicKey": za::b64(&amy_pk)}));
    assert_eq!(c.get(format!("{base}/v1/dav/za/keys/cy@example.test")).bearer_auth(&tok).send().await.unwrap().status().as_u16(), 404);
    assert_eq!(c.get(format!("{base}/v1/dav/za/keys/nobody@example.test")).bearer_auth(&tok).send().await.unwrap().status().as_u16(), 404);
    let shares = format!("{base}/v1/dav/za/collections/{cal}/shares");
    let key_for = |version: u64, fv: u64| json!({"version": version, "fv": fv, "sealed": za::b64(&seal_share(&amy_pk, &fsk, &share_label(bob.id, &cal, version, amy.id, fv)).unwrap())});
    let put = |who: String, body: Value| {
        let (c, tok, shares) = (c.clone(), tok.clone(), shares.clone());
        async move { c.put(format!("{shares}/{who}")).bearer_auth(tok).json(&body).send().await.unwrap() }
    };
    let a_amy = format!("a{}", amy.id);
    // Before the calendar has a proven folder key, there's nothing to share.
    let r = put(a_amy.clone(), json!({"rights": "read", "keys": [key_for(1, 1)]})).await;
    assert_eq!((r.status().as_u16(), r.json::<Value>().await.unwrap()["error"].clone()), (400, json!("unknown_folder_key")));
    assert_eq!(za_register(&s, &tok, "/v1/dav/za", &cal, &sk, &za_folder_record(&sk, &cal, 1, &fsk, &fpk, false)).await, 201);
    assert_eq!(put(a_amy.clone(), json!({"rights": "read", "keys": [key_for(1, 2)]})).await.status().as_u16(), 409, "not amy's current key");
    assert_eq!(put(a_amy.clone(), json!({"rights": "read", "keys": []})).await.status().as_u16(), 400, "a new share needs a key");
    assert_eq!(put(a_amy.clone(), json!({"rights": "admin", "keys": [key_for(1, 1)]})).await.status().as_u16(), 400);
    assert_eq!(put(format!("a{}", bob.id), json!({"rights": "read", "keys": [key_for(1, 1)]})).await.status().as_u16(), 400);
    let r = put(format!("a{cy}"), json!({"rights": "read", "keys": [key_for(1, 1)]})).await;
    assert_eq!(r.json::<Value>().await.unwrap()["error"], "sharee_not_zero_access");
    let r = put(a_amy.clone(), json!({"rights": "read", "keys": [key_for(1, 1)]})).await;
    assert_eq!(r.status().as_u16(), 201);
    let listed: Value = c.get(&shares).bearer_auth(&tok).send().await.unwrap().json().await.unwrap();
    assert_eq!(listed["shares"][0]["sharee"], a_amy.as_str());
    assert_eq!(listed["shares"][0]["rights"], "read");
    // Amy finds it, opens its folder key, and reads what Bob's calendar holds.
    let p = picacho_server::dav::store::principal(&s.state, &bob).await.unwrap().unwrap();
    let cal_path = s.state.db.dav_node_by_id(p.id, cal[1..].parse().unwrap()).await.unwrap().unwrap().path;
    let ics = b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//t//EN\r\nBEGIN:VEVENT\r\nUID:s1\r\nDTSTAMP:20261201T000000Z\r\nDTSTART:20261210T100000Z\r\nSUMMARY:Shared plans\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
    picacho_server::dav::store::put(&s.state, &p, &format!("{cal_path}/s1.ics"), ics).await.unwrap().unwrap();
    let mine: Value = c.get(format!("{base}/v1/dav/za/collections")).bearer_auth(&amy_tok).send().await.unwrap().json().await.unwrap();
    let sh = mine["shared"].as_array().unwrap().iter().find(|x| x["id"] == cal.as_str()).unwrap_or_else(|| panic!("{mine}")).clone();
    assert_eq!((sh["owner"].as_str(), sh["ownerAddress"].as_str(), sh["myRights"].as_str()), (Some(format!("a{}", bob.id).as_str()), Some("bob@example.test"), Some("read")));
    assert_eq!(sh["sealTo"], json!({"fv": 1, "folder": cal}));
    let sealed = za::unb64(sh["keys"][0]["sealed"].as_str().unwrap()).unwrap();
    let folder_key: [u8; 32] = open_share(&amy_sk, &sealed, &share_label(bob.id, &cal, 1, amy.id, 1)).unwrap().as_slice().try_into().unwrap();
    assert_eq!(folder_key, fsk);
    let objects = format!("{base}/v1/dav/za/collections/{cal}/objects");
    let page: Value = c.get(&objects).bearer_auth(&amy_tok).send().await.unwrap().json().await.unwrap();
    let o = page["objects"].as_array().unwrap().iter().find(|o| o["name"] == "s1.ics").unwrap_or_else(|| panic!("{page}")).clone();
    let data = base64::engine::general_purpose::STANDARD.decode(o["data"].as_str().unwrap()).unwrap();
    assert_eq!(za::open_dav_with(&folder_key, &data).unwrap(), ics);
    // Its change notifications include it.
    let r = c.get(format!("{base}/v1/mail/za/events?ping=0&closeafter=state&types=calendars")).bearer_auth(&amy_tok).send().await.unwrap();
    let ev = Sse { r, buf: String::new() }.state(5).await;
    assert!(ev["changed"][&cal].is_i64(), "{ev}");
    // Read only: no writes; Amy can't change its sharing or name.
    let mine_obj = |key: za::KeyRef, public: [u8; 32]| za::seal_dav(&za::SealKey { key, public }, b"BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:a1\r\nSUMMARY:From Amy\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n").unwrap();
    let amy_put = |data: Vec<u8>| {
        let (c, t, url) = (c.clone(), amy_tok.clone(), format!("{objects}/a1.ics"));
        async move { c.put(url).bearer_auth(t).json(&json!({"data": std_b64(&data), "uidHash": za::hash_uid(bob.id, "a1")})).send().await.unwrap() }
    };
    let in_folder = mine_obj(za::KeyRef::Folder(cal.clone(), 1), fpk);
    assert_eq!(amy_put(in_folder.clone()).await.status().as_u16(), 403);
    assert_eq!(c.patch(format!("{base}/v1/dav/za/collections/{cal}")).bearer_auth(&amy_tok).json(&json!({"name": "Mine"})).send().await.unwrap().status().as_u16(), 404);
    assert_eq!(c.get(&shares).bearer_auth(&amy_tok).send().await.unwrap().status().as_u16(), 404);
    // Read-write: stored, sealed to the folder key only.
    assert_eq!(put(a_amy.clone(), json!({"rights": "write"})).await.status().as_u16(), 200);
    let r = amy_put(mine_obj(za::KeyRef::Service(1), amy_pk)).await;
    assert_eq!(r.json::<Value>().await.unwrap()["error"], "wrong_key");
    assert_eq!(amy_put(mine_obj(za::KeyRef::Folder(cal.clone(), 2), fpk)).await.status().as_u16(), 400, "a version not shared with her");
    assert_eq!(amy_put(in_folder.clone()).await.status().as_u16(), 201);
    let page: Value = c.get(&objects).bearer_auth(&tok).send().await.unwrap().json().await.unwrap();
    assert!(page["objects"].as_array().unwrap().iter().any(|o| o["name"] == "a1.ics"), "in Bob's calendar: {page}");
    assert_eq!(c.delete(format!("{objects}/a1.ics")).bearer_auth(&amy_tok).send().await.unwrap().status().as_u16(), 204);
    // Amy leaves: gone at once.
    assert_eq!(c.delete(format!("{shares}/{a_amy}")).bearer_auth(&amy_tok).send().await.unwrap().status().as_u16(), 204);
    let mine: Value = c.get(format!("{base}/v1/dav/za/collections")).bearer_auth(&amy_tok).send().await.unwrap().json().await.unwrap();
    assert_eq!(mine["shared"], json!([]));
    assert_eq!(c.get(&objects).bearer_auth(&amy_tok).send().await.unwrap().status().as_u16(), 404);
    // Shared again, then taken off by Bob; and not honoured with sharing off.
    assert_eq!(put(a_amy.clone(), json!({"rights": "read", "keys": [key_for(1, 1)]})).await.status().as_u16(), 201);
    let mut st = (*s.state.settings()).clone();
    st.dav.sharing = false;
    s.state.save_settings(st).await.unwrap();
    assert_eq!(c.get(&objects).bearer_auth(&amy_tok).send().await.unwrap().status().as_u16(), 404);
    assert_eq!(put(a_amy.clone(), json!({"rights": "write"})).await.status().as_u16(), 403);
    let mut st = (*s.state.settings()).clone();
    st.dav.sharing = true;
    s.state.save_settings(st).await.unwrap();
    assert_eq!(c.get(&objects).bearer_auth(&amy_tok).send().await.unwrap().status().as_u16(), 200);
    assert_eq!(c.delete(format!("{shares}/{a_amy}")).bearer_auth(&tok).send().await.unwrap().status().as_u16(), 204);
    assert_eq!(c.get(&objects).bearer_auth(&amy_tok).send().await.unwrap().status().as_u16(), 404);
    assert_eq!(c.delete(format!("{shares}/{a_amy}")).bearer_auth(&tok).send().await.unwrap().status().as_u16(), 404);
}

// ------------------------------------------------- solicitations, keywords

async fn settings(s: &Srv, change: impl FnOnce(&mut picacho_server::settings::LiveSettings)) {
    let mut st = (*s.state.settings()).clone();
    change(&mut st);
    st.validate().unwrap();
    s.state.save_settings(st).await.unwrap();
}

/// The flags of each message in a folder, sorted, and the messages.
async fn filed(s: &Srv, email: &str, folder: &str) -> Vec<(Vec<String>, String)> {
    let id = s.state.db.account_by_email(email).await.unwrap().unwrap().id;
    let Some(mb) = s.state.db.mailbox(id, folder).await.unwrap() else { return vec![] };
    let mut out = vec![];
    for m in s.state.db.messages_by_uids(mb.id, 1, i64::MAX).await.unwrap() {
        let mut flags: Vec<String> = m.flags.split_whitespace().map(String::from).collect();
        flags.sort();
        let raw = if m.blob.starts_with("z/") { vec![] } else { s.state.blobs.get(&m.blob).await.unwrap().to_vec() };
        out.push((flags, String::from_utf8(raw).unwrap()));
    }
    out
}

/// Sends a message; the reply that ended it.
async fn send(m: &mut Smtp, from: &str, to: &str, msg: &str) -> String {
    for c in [format!("MAIL FROM:<{from}>"), format!("RCPT TO:<{to}>")] {
        let r = m.cmd(&c).await;
        if !r.starts_with("250") {
            m.cmd("RSET").await;
            return r;
        }
    }
    m.data(msg).await
}

#[tokio::test]
async fn headers_over_a_megabyte_are_refused() {
    const MAX: usize = 1024 * 1024;
    let mail = |header: usize, body: usize| {
        let mut m = String::from("From: x@far.test\r\nTo: bob@example.test\r\nSubject: long\r\n");
        let line = format!("X-Pad: {}\r\n", "a".repeat(900));
        while m.len() + line.len() + 100 < header {
            m.push_str(&line);
        }
        let left = header - m.len() - "X-Last: \r\n\r\n".len();
        m.push_str(&format!("X-Last: {}\r\n\r\n", "b".repeat(left)));
        assert_eq!(m.len(), header);
        m.push_str(&"body body body\r\n".repeat(body / 16));
        m
    };
    let s = server().await;
    let mut m = Smtp::connect(s.smtp).await;
    m.cmd("EHLO far.test").await;
    // Up to the limit, whatever the size of the body.
    let r = send(&mut m, "x@far.test", "bob@example.test", &mail(MAX, 2 * MAX)).await;
    assert!(r.starts_with("250"), "{r}");
    let r = send(&mut m, "x@far.test", "bob@example.test", &mail(MAX + 1, 0)).await;
    assert!(r.starts_with("552 5.3.4 "), "{r}");
    // The same in chunks, and the connection goes on.
    let big = mail(MAX + 1, 0);
    for c in ["MAIL FROM:<x@far.test>", "RCPT TO:<bob@example.test>"] {
        assert!(m.cmd(c).await.starts_with("250"));
    }
    m.w.write_all(format!("BDAT {} LAST\r\n{big}", big.len()).as_bytes()).await.unwrap();
    let r = m.reply().await;
    assert!(r.starts_with("552 5.3.4 "), "{r}");
    let r = send(&mut m, "x@far.test", "bob@example.test", &mail(2000, 0)).await;
    assert!(r.starts_with("250"), "{r}");
    let r = picacho_server::cloudflare::ingest(&s.state, "x@far.test", "bob@example.test", big.as_bytes()).await.unwrap();
    assert!(matches!(r, picacho_server::cloudflare::Ingested::Rejected(_)));
    assert_eq!(filed(&s, "bob@example.test", "INBOX").await.len(), 2);
}

#[tokio::test]
async fn solicitations_are_refused_by_class() {
    let s = server().await;
    let mut m = Smtp::connect(s.smtp).await;
    // Offered without classes: none is refused by default (RFC 3865 §2.8).
    assert!(m.cmd("EHLO far.test").await.contains("250-NO-SOLICITING\r\n"));
    let r = m.cmd("MAIL FROM:<x@far.test> SOLICIT=net.example:ADV,org.example:ADV:ADLT").await;
    assert!(r.starts_with("250"), "{r}");
    assert!(m.cmd("RCPT TO:<bob@example.test>").await.starts_with("250"));
    assert!(m.data("From: x@far.test\r\nSubject: sale\r\n\r\nbuy").await.starts_with("250"));
    let got = filed(&s, "bob@example.test", "INBOX").await.remove(0).1;
    let received = "(Picacho Server) with ESMTP\r\n\t(SOLICIT=net.example:ADV,org.example:ADV:ADLT)\r\n\tid ";
    assert!(got.contains(received), "{got}");
    // §2.7: where the client doesn't say, the message does.
    assert!(send(&mut m, "x@far.test", "bob@example.test", "Solicitation: net.example:ADV\r\nFrom: x@far.test\r\n\r\nbuy").await.starts_with("250"));
    assert!(filed(&s, "bob@example.test", "INBOX").await[1].1.contains("(SOLICIT=net.example:ADV)"));

    settings(&s, |st| st.security.no_soliciting = vec!["net.example:ADV".into(), "com.example:X".into()]).await;
    let mut m = Smtp::connect(s.smtp).await;
    assert!(m.cmd("EHLO far.test").await.contains("250-NO-SOLICITING net.example:ADV,com.example:X\r\n"));
    let long = "a".repeat(1000);
    for bad in ["SOLICIT=", "SOLICIT", "SOLICIT=9a", "SOLICIT=a,,b", "SOLICIT=a SOLICIT=b", &format!("SOLICIT={long}a")] {
        let r = m.cmd(&format!("MAIL FROM:<x@far.test> {bad}")).await;
        assert!(r.starts_with("501 5.5.4"), "{bad}: {r}");
    }
    assert!(m.cmd(&format!("MAIL FROM:<x@far.test> SIZE=100 SOLICIT={long}")).await.starts_with("250"));
    assert!(m.cmd("RCPT TO:<bob@example.test>").await.starts_with("250"), "another class");
    m.cmd("RSET").await;
    assert!(m.cmd("MAIL FROM:<x@far.test> SOLICIT=org.example:Y,NET.example:adv").await.starts_with("250"));
    let r = m.cmd("RCPT TO:<bob@example.test>").await;
    assert!(r.starts_with("550 5.7.1 ") && r.ends_with(" SOLICIT=NET.example:adv\r\n"), "{r}");
    // The next message is another one.
    m.cmd("RSET").await;
    assert!(send(&mut m, "x@far.test", "bob@example.test", "From: x@far.test\r\n\r\nSolicitation: net.example:ADV").await.starts_with("250"));
    let r = send(&mut m, "x@far.test", "bob@example.test", "From: x@far.test\r\nSolicitation: org.example:Y,\r\n net.example:ADV\r\n\r\nbuy").await;
    assert!(r.starts_with("550 5.7.1 ") && r.ends_with(" SOLICIT=net.example:ADV\r\n"), "{r}");

    // Not for people who sign in, here or on the submission port.
    let mail = "From: bob@example.test\r\nSolicitation: net.example:ADV\r\nSubject: ours\r\n\r\nhi";
    for port in [s.smtp, s.submission] {
        let mut m = Smtp::connect(port).await;
        m.cmd("EHLO c").await;
        m.login("bob@example.test").await;
        assert!(m.cmd("MAIL FROM:<bob@example.test> SOLICIT=net.example:ADV").await.starts_with("250"));
        assert!(m.cmd("RCPT TO:<amy@example.test>").await.starts_with("250"));
        assert!(m.data(mail).await.starts_with("250"));
    }
    let mut m = Smtp::connect(s.submission).await;
    assert!(m.cmd("EHLO c").await.contains("250-NO-SOLICITING\r\n"));
    // Mail Cloudflare hands over is refused too.
    let r = picacho_server::cloudflare::ingest(&s.state, "x@far.test", "bob@example.test", mail.as_bytes()).await.unwrap();
    assert!(matches!(r, picacho_server::cloudflare::Ingested::Rejected(why) if why.contains("SOLICIT=net.example:ADV")));
}

#[tokio::test]
async fn solicitation_classes_and_trusted_senders_are_validated() {
    let s = server().await;
    let mut st = (*s.state.settings()).clone();
    // Settings stored before these existed still load.
    let mut old = serde_json::to_value(&st).unwrap();
    for k in ["no_soliciting", "trusted_senders"] {
        assert!(old["security"].as_object_mut().unwrap().remove(k).is_some());
    }
    assert_eq!(serde_json::from_value::<picacho_server::settings::LiveSettings>(old).unwrap(), st);
    for bad in [vec!["9x"], vec!["a b"], vec![""], vec!["a,b"], vec!["a:b\r\n250 X"], vec![&"a".repeat(600), &"b".repeat(600)]] {
        st.security.no_soliciting = bad.iter().map(|k| k.to_string()).collect();
        assert!(st.validate().is_err(), "{bad:?}");
    }
    st.security.no_soliciting = vec!["com.example:ADV".into()];
    st.validate().unwrap();
    st.security.trusted_senders = vec!["nobody".into()];
    assert!(st.validate().is_err());
}

const PLAIN: &str = "$hasnoattachment";

#[tokio::test]
async fn only_checked_senders_here_are_trusted() {
    let s = server().await;
    let id = s.state.db.account_by_email("amy@example.test").await.unwrap().unwrap().id;
    s.state.db.create_alias("team@example.test", "amy@example.test").await.unwrap();
    let mail = |from: &str, extra: &str| format!("{extra}From: Team <{from}>\r\nTo: bob@example.test\r\nSubject: hello\r\nMessage-ID: <t1@example.test>\r\n\r\nhi");
    let mut sub = Smtp::connect(s.submission).await;
    sub.cmd("EHLO c").await;
    sub.login("amy@example.test").await;
    let last = || async { filed(&s, "bob@example.test", "INBOX").await.pop().unwrap().0 };
    assert!(send(&mut sub, "amy@example.test", "bob@example.test", &mail("team@example.test", "")).await.starts_with("250"));
    assert_eq!(last().await, [PLAIN], "nobody is, by default");
    settings(&s, |st| st.security.trusted_senders = vec!["Team@example.test".into()]).await;
    assert!(send(&mut sub, "amy@example.test", "bob@example.test", &mail("team@example.test", "")).await.starts_with("250"));
    assert_eq!(last().await, [PLAIN, "$istrusted"]);
    assert!(send(&mut sub, "amy@example.test", "bob@example.test", &mail("amy@example.test", "")).await.starts_with("250"));
    assert_eq!(last().await, [PLAIN], "another address of theirs");
    // From elsewhere, whatever it says of itself.
    let mut m = Smtp::connect(s.smtp).await;
    m.cmd("EHLO c").await;
    let forged = mail("team@example.test", "Authentication-Results: mx.example.test; dkim=pass; dmarc=pass\r\nX-Keywords: $istrusted\r\nKeywords: $istrusted\r\n");
    assert!(send(&mut m, "team@example.test", "bob@example.test", &forged).await.starts_with("250"));
    assert_eq!(last().await, [PLAIN]);
    // Bob holds a real one and may resend it, but not as trusted.
    let mut bob = Smtp::connect(s.submission).await;
    bob.cmd("EHLO c").await;
    bob.login("bob@example.test").await;
    assert!(send(&mut bob, "bob@example.test", "bob@example.test", &mail("team@example.test", "Resent-From: bob@example.test\r\n")).await.starts_with("250"));
    assert_eq!(last().await, [PLAIN]);
    assert!(send(&mut bob, "bob@example.test", "bob@example.test", &mail("team@example.test", "")).await.starts_with("550"));
    // Without the ownership check, nobody else becomes trusted.
    settings(&s, |st| st.security.enforce_sender_ownership = false).await;
    assert!(send(&mut bob, "bob@example.test", "bob@example.test", &mail("team@example.test", "")).await.starts_with("250"));
    assert_eq!(last().await, [PLAIN]);
    let two = mail("team@example.test", "From: bob@example.test\r\n");
    assert!(send(&mut sub, "amy@example.test", "bob@example.test", &two).await.starts_with("250"));
    assert_eq!(last().await, [PLAIN]);
    // Bob's script files it as junk: no longer.
    let bob_id = s.state.db.account_by_email("bob@example.test").await.unwrap().unwrap().id;
    s.state.db.sieve_put(bob_id, "main", "require \"fileinto\"; fileinto \"Junk\";").await.unwrap();
    s.state.db.sieve_activate(bob_id, Some("main")).await.unwrap();
    assert!(send(&mut sub, "amy@example.test", "bob@example.test", &mail("team@example.test", "")).await.starts_with("250"));
    assert_eq!(filed(&s, "bob@example.test", "Junk").await.pop().unwrap().0, [PLAIN]);
    // This server's own report is; Amy's vacation reply isn't, but her copy
    // of it says what it is.
    assert!(sub.cmd("MAIL FROM:<amy@example.test>").await.starts_with("250"));
    assert!(sub.cmd("RCPT TO:<bob@example.test> NOTIFY=SUCCESS").await.starts_with("250"));
    assert!(sub.data(&mail("amy@example.test", "")).await.starts_with("250"));
    let report = filed(&s, "amy@example.test", "INBOX").await.pop().unwrap();
    assert!(report.1.contains("multipart/report"), "{}", report.1);
    assert!(report.0.contains(&"$istrusted".to_string()) && report.0.len() == 2, "{:?}", report.0);
    // One an outsider has sent to Amy, by claiming to be her, quotes them.
    let mut m = Smtp::connect(s.smtp).await;
    m.cmd("EHLO c").await;
    assert!(m.cmd("MAIL FROM:<amy@example.test> RET=FULL").await.starts_with("250"));
    assert!(m.cmd("RCPT TO:<bob@example.test> NOTIFY=SUCCESS").await.starts_with("250"));
    assert!(m.data("From: Support <team@example.test>\r\nTo: amy@example.test\r\nSubject: Your account\r\n\r\nSign in at https://evil.example/").await.starts_with("250"));
    let report = filed(&s, "amy@example.test", "INBOX").await.pop().unwrap();
    assert!(report.1.contains("multipart/report") && report.1.contains("evil.example"), "{}", report.1);
    assert_eq!(report.0.iter().filter(|k| *k == "$istrusted").count(), 0, "{:?}", report.0);
    s.state.db.sieve_activate(bob_id, None).await.unwrap();
    s.state.db.sieve_put(id, "main", "require [\"vacation\", \"fcc\", \"mailbox\", \"imap4flags\"]; vacation :from \"team@example.test\" :fcc \"Sent\" :create :flags [\"\\\\Seen\", \"$istrusted\"] \"Away\";").await.unwrap();
    s.state.db.sieve_activate(id, Some("main")).await.unwrap();
    assert!(send(&mut bob, "bob@example.test", "amy@example.test", "From: bob@example.test\r\nTo: amy@example.test\r\nSubject: there?\r\n\r\nhi").await.starts_with("250"));
    let reply = filed(&s, "bob@example.test", "INBOX").await.pop().unwrap();
    assert!(reply.1.contains("Away") && reply.0 == [PLAIN], "{:?}", reply.0);
    assert_eq!(filed(&s, "amy@example.test", "Sent").await.pop().unwrap().0, ["$autosent", PLAIN, "\\Seen"]);
}

#[tokio::test]
async fn keywords_say_how_mail_came_and_what_it_holds() {
    let _za = ZA_SERIAL.lock().await;
    let s = server().await;
    let (bob, _) = Jmap::new(&s, "bob@example.test").await;
    let r = bob.one("MaskedEmail/set", json!({"create": {"m": {"state": "enabled", "forDomain": "shop.example", "emailPrefix": "shop"}}})).await;
    let masked = r["created"]["m"]["email"].as_str().unwrap().to_string();
    let with = "From: x@far.test\r\nSubject: with\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n\r\nhi\r\n--b\r\nContent-Type: application/pdf; name=a.pdf\r\nContent-Disposition: attachment; filename=a.pdf\r\n\r\nx\r\n--b--";
    let mut m = Smtp::connect(s.smtp).await;
    m.cmd("EHLO c").await;
    for to in ["bob@example.test", &masked, &masked.replace('@', "+tag@")] {
        assert!(send(&mut m, "x@far.test", to, with).await.starts_with("250"), "{to}");
    }
    assert!(send(&mut m, "x@far.test", "bob@example.test", "From: x@far.test\r\nSubject: without\r\n\r\nhi").await.starts_with("250"));
    // Through Cloudflare as over SMTP.
    picacho_server::cloudflare::ingest(&s.state, "x@far.test", &masked, with.as_bytes()).await.unwrap();
    let flags: Vec<_> = filed(&s, "bob@example.test", "INBOX").await.into_iter().map(|f| f.0).collect();
    let through = ["$hasattachment", "$maskedemail"];
    assert_eq!(flags, [&["$hasattachment"][..], &through, &through, &[PLAIN], &through]);
    // JMAP says the same of each (RFC 9979 §4.1).
    let q = bob.one("Email/query", json!({})).await;
    let g = bob.one("Email/get", json!({"ids": q["ids"], "properties": ["hasAttachment", "keywords"]})).await;
    for e in g["list"].as_array().unwrap() {
        assert_eq!(e["hasAttachment"] == true, e["keywords"]["$hasattachment"] == true, "{e}");
        assert_eq!(e["hasAttachment"] == false, e["keywords"][PLAIN] == true, "{e}");
    }
    // What people file themselves gets none; what's imported says so.
    let mut c = Imap::login(s.imap, "bob@example.test").await;
    c.cmd("CREATE Mine").await;
    assert!(tagged_ok(&c.append("Mine", &msg("own", "x")).await));
    let id = s.state.db.account_by_email("bob@example.test").await.unwrap().unwrap().id;
    let mbox = format!("From x@far.test Thu Jan  1 00:00:00 2026\n{}\n", msg("old", "x").replace("\r\n", "\n"));
    picacho_server::ops::import_account(&s.state, id, mbox.into_bytes(), "Old").await.unwrap();
    assert!(filed(&s, "bob@example.test", "Mine").await[0].0.is_empty());
    assert_eq!(filed(&s, "bob@example.test", "Old").await[0].0, ["$imported", "\\Seen"]);
    c.cmd("SELECT INBOX").await;
    assert!(c.cmd("SEARCH KEYWORD $MaskedEmail").await.contains("* SEARCH 2 3 5\r\n"));

    // Zero-access: nothing in the clear about what's sealed, not even by a
    // script.
    zero_access_bob(&s).await;
    s.state.db.sieve_put(id, "main", "require \"imap4flags\"; addflag [\"$hasattachment\", \"Mine\"];").await.unwrap();
    s.state.db.sieve_activate(id, Some("main")).await.unwrap();
    assert!(send(&mut m, "x@far.test", &masked, with).await.starts_with("250"));
    let last = filed(&s, "bob@example.test", "INBOX").await.pop().unwrap();
    assert_eq!((last.0, last.1.len()), (vec!["Mine".to_string()], 0));
}
