//! IMAP CONTEXT=SEARCH and CONTEXT=SORT (RFC 5267), UIDBATCHES (RFC 10022),
//! THREAD=REFS (draft-ietf-morg-inthread) and CONVERT (RFC 5259), asked for
//! the way the Picacho app asks (its src/sync/imap_context.rs,
//! src/sync/imap_extra.rs, src/sync/imap_ext.rs).
use picacho_server::config::Config;
use picacho_server::server::{spawn_listener, Proto};
use picacho_server::state::AppState;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

const PW: &str = "Correct-Horse-9";

struct Srv {
    imap: SocketAddr,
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
    s.security.require_tls_for_auth = false;
    s.filter.bayes = false;
    s.filter.enabled = false;
    state.save_settings(s).await.unwrap();
    let d = state.db.create_domain("example.test", "local", "").await.unwrap();
    let hash = picacho_server::auth::hash_password(PW).unwrap();
    state.db.create_account("bob@example.test", d, &hash, "Bob", "user", 0).await.unwrap();
    let imap = spawn_listener(state, "127.0.0.1:0".parse().unwrap(), Proto::Imap).await.unwrap();
    Srv { imap, _dir: dir }
}

struct Imap {
    r: BufReader<tokio::net::tcp::OwnedReadHalf>,
    w: tokio::net::tcp::OwnedWriteHalf,
    n: u32,
}

impl Imap {
    async fn connect(addr: SocketAddr) -> Self {
        let (r, w) = TcpStream::connect(addr).await.unwrap().into_split();
        let mut s = Imap { r: BufReader::new(r), w, n: 0 };
        s.line().await;
        s
    }
    async fn login(addr: SocketAddr) -> Self {
        let mut s = Self::connect(addr).await;
        let r = s.cmd(&format!("LOGIN bob@example.test {PW}")).await;
        assert!(r.contains(" OK "), "{r}");
        s
    }
    async fn line(&mut self) -> String {
        let mut l = String::new();
        let n = tokio::time::timeout(Duration::from_secs(60), self.r.read_line(&mut l)).await.expect("a line in time").unwrap();
        assert!(n > 0, "connection closed");
        l
    }
    fn tag(&self) -> String {
        format!("a{}", self.n)
    }
    async fn send(&mut self, c: &str) -> String {
        self.n += 1;
        let tag = self.tag();
        self.w.write_all(format!("{tag} {c}\r\n").as_bytes()).await.unwrap();
        tag
    }
    async fn cmd(&mut self, c: &str) -> String {
        String::from_utf8_lossy(&self.cmd_raw(c).await).into_owned()
    }
    async fn cmd_raw(&mut self, c: &str) -> Vec<u8> {
        let tag = self.send(c).await;
        let mut all = vec![];
        loop {
            let l = self.line().await;
            all.extend_from_slice(l.as_bytes());
            if let Some(n) = l.trim_end().strip_suffix('}').and_then(|x| x.rsplit_once('{')).and_then(|(_, n)| n.parse::<usize>().ok()) {
                let mut buf = vec![0u8; n];
                self.r.read_exact(&mut buf).await.unwrap();
                all.extend_from_slice(&buf);
                continue;
            }
            if l.starts_with(&format!("{tag} ")) {
                return all;
            }
        }
    }
    async fn append(&mut self, flags: &str, msg: &str) -> String {
        let r = self.cmd(&format!("APPEND INBOX ({flags}) {{{}+}}\r\n{msg}", msg.len())).await;
        assert!(r.contains("APPENDUID"), "{r}");
        r
    }
    /// IDLE, and the lines up to (and with) the first one holding `what`.
    async fn idle_until(&mut self, what: &str) -> String {
        let tag = self.send("IDLE").await;
        let mut all = String::new();
        loop {
            let l = self.line().await;
            all.push_str(&l);
            if l.contains(what) {
                break;
            }
        }
        self.w.write_all(b"DONE\r\n").await.unwrap();
        loop {
            let l = self.line().await;
            if l.starts_with(&format!("{tag} ")) {
                return all;
            }
            all.push_str(&l);
        }
    }
}

fn mail(from: &str, subject: &str, id: &str, extra: &str) -> String {
    format!("From: {from}\r\nTo: bob@example.test\r\nSubject: {subject}\r\nMessage-ID: <{id}@example.test>\r\n{extra}\r\nHello.\r\n")
}

// ------------------------------------------------- CONTEXT (RFC 5267)

/// The UIDs of a set in the order written.
fn set(s: &str) -> Vec<i64> {
    s.split(',')
        .flat_map(|p| {
            let (a, b) = p.split_once(':').unwrap_or((p, p));
            let (a, b): (i64, i64) = (a.parse().unwrap(), b.parse().unwrap());
            assert!(a <= b, "ranges go up (RFC 5267 3.2): {p}");
            a..=b
        })
        .collect()
}

/// The result of the command with `tag` in its reply.
fn all_of(reply: &str, tag: &str) -> Vec<i64> {
    let lines: Vec<&str> = reply.lines().filter(|l| l.starts_with(&format!("* ESEARCH (TAG \"{tag}\") UID"))).collect();
    assert_eq!(lines.len(), 1, "no updates before the tagged OK: {reply}");
    lines[0].split_once(" ALL ").map(|(_, s)| set(s.split(' ').next().unwrap())).unwrap_or_default()
}

/// Applies the updates for `tag` among `heard` the way RFC 5267 4.3 says.
fn follow(list: &mut Vec<i64>, heard: &str, tag: &str) {
    for l in heard.lines() {
        let Some(mut rest) = l.strip_prefix(&format!("* ESEARCH (TAG \"{tag}\") UID ")) else { continue };
        while let Some((name, r)) = rest.split_once(" (") {
            let (pairs, r) = r.split_once(')').unwrap();
            let words: Vec<&str> = pairs.split(' ').collect();
            for pair in words.chunks(2) {
                let (at, uids) = (pair[0].parse::<usize>().unwrap(), set(pair[1]));
                match (name, at) {
                    ("ADDTO", 0) => {
                        list.extend(uids);
                        list.sort_unstable();
                    }
                    ("REMOVEFROM", 0) => list.retain(|u| !uids.contains(u)),
                    ("ADDTO", _) => {
                        list.splice(at - 1..at - 1, uids);
                    }
                    ("REMOVEFROM", _) => {
                        let gone: Vec<i64> = list.drain(at - 1..at - 1 + uids.len()).collect();
                        assert_eq!(gone, uids, "{l}");
                    }
                    _ => panic!("{l}"),
                }
            }
            rest = r.trim_start();
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_search_is_kept_current_in_idle() {
    let s = server().await;
    let mut other = Imap::login(s.imap).await;
    for i in 1..=4 {
        other.append("", &mail("Ann <a@x.test>", &format!("report {i}"), &format!("m{i}"), "")).await;
    }
    other.append("", &mail("Ann <a@x.test>", "lunch", "m5", "")).await;
    other.cmd("SELECT INBOX").await;
    let mut c = Imap::login(s.imap).await;
    let caps = c.cmd("CAPABILITY").await;
    assert!(caps.contains(" CONTEXT=SEARCH") && caps.contains(" CONTEXT=SORT"), "{caps}");
    c.cmd("EXAMINE INBOX").await;
    let r = c.cmd("UID SEARCH RETURN (ALL UPDATE) UNSEEN SUBJECT \"report\"").await;
    let tag = c.tag();
    let mut list = all_of(&r, &tag);
    assert_eq!(list, [1, 2, 3, 4]);
    // Changed between the search and IDLE: told once IDLE starts.
    other.cmd("UID STORE 2 +FLAGS (\\Seen)").await;
    let heard = c.idle_until("REMOVEFROM").await;
    assert!(heard.contains(&format!("* ESEARCH (TAG \"{tag}\") UID REMOVEFROM (0 2)\r\n")), "{heard}");
    follow(&mut list, &heard, &tag);
    // New mail, after its EXISTS; mail that doesn't match says nothing.
    other.append("", &mail("Bo <b@x.test>", "dinner", "m6", "")).await;
    other.append("", &mail("Bo <b@x.test>", "Re: report 1", "m7", "")).await;
    let heard = c.idle_until("ADDTO").await;
    assert!(heard.rfind(" EXISTS").unwrap() < heard.find("ADDTO").unwrap(), "{heard}");
    follow(&mut list, &heard, &tag);
    assert_eq!(list, [1, 3, 4, 7]);
    // Unread again, and one deleted.
    other.cmd("UID STORE 2 -FLAGS (\\Seen)").await;
    other.cmd("UID STORE 1 +FLAGS (\\Deleted)").await;
    other.cmd("UID EXPUNGE 1").await;
    let heard = c.idle_until("REMOVEFROM").await;
    follow(&mut list, &heard, &tag);
    assert_eq!(list, [2, 3, 4, 7], "{heard}");
    // Ended by CANCELUPDATE, and unknown afterwards.
    assert!(c.cmd(&format!("CANCELUPDATE \"{tag}\"")).await.contains(" OK "));
    other.cmd("UID STORE 3 +FLAGS (\\Seen)").await;
    assert!(!c.cmd("NOOP").await.contains("ESEARCH"));
    assert!(c.cmd(&format!("CANCELUPDATE \"{tag}\"")).await.contains(" NO "));
    assert!(c.cmd("CANCELUPDATE").await.contains(" BAD "));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sorted_list_is_kept_in_order() {
    let s = server().await;
    let names = ["Mia", "Zoe", "ann", "Bob", "Cat", "Eve", "Dan", "ann"];
    let mut other = Imap::login(s.imap).await;
    let date = |i: usize| format!("Date: {} Jan 2026 10:00:00 +0000\r\n", i + 1);
    for (i, n) in names.iter().enumerate() {
        other.append("", &mail(&format!("{n} <{i}@x.test>"), "hi", &format!("s{i}"), &date(i))).await;
    }
    other.cmd("SELECT INBOX").await;
    let mut c = Imap::login(s.imap).await;
    c.cmd("EXAMINE INBOX").await;
    let by = "(DISPLAYFROM REVERSE DATE) US-ASCII ALL";
    let r = c.cmd(&format!("UID SORT RETURN (ALL UPDATE) {by}")).await;
    let tag = c.tag();
    let mut list = all_of(&r, &tag);
    assert_eq!(list, [8, 3, 4, 5, 7, 6, 1, 2]);
    for (i, n) in ["Aaa", "ann", "Ann", "Moe", "zzz"].iter().enumerate() {
        other.append("", &mail(&format!("{n} <{i}@y.test>"), "hi", &format!("t{i}"), &date(10 + i))).await;
    }
    other.cmd("UID STORE 1,3,5,7 +FLAGS (\\Deleted)").await;
    other.cmd("EXPUNGE").await;
    let heard = c.cmd("NOOP").await;
    follow(&mut list, &heard, &tag);
    let r = c.cmd(&format!("UID SORT RETURN (ALL) {by}")).await;
    assert_eq!(list, all_of(&r, &c.tag()), "{heard}");
    // One at a time, as mail arrives.
    for (i, n) in ["Bea", "Zed", "aaa"].iter().enumerate() {
        other.append("", &mail(&format!("{n} <{i}@z.test>"), "hi", &format!("u{i}"), &date(20 + i))).await;
        let heard = c.idle_until("ADDTO").await;
        follow(&mut list, &heard, &tag);
    }
    let r = c.cmd(&format!("UID SORT RETURN (ALL) {by}")).await;
    assert_eq!(list, all_of(&r, &c.tag()));
    // Only what matches is kept in order too.
    let r = c.cmd("UID SORT RETURN (ALL UPDATE COUNT) (REVERSE SIZE) UTF-8 FLAGGED").await;
    let flagged = c.tag();
    assert!(r.contains(" COUNT 0"), "{r}");
    let mut list = vec![];
    other.cmd("UID STORE 2,9:12 +FLAGS (\\Flagged)").await;
    follow(&mut list, &c.cmd("NOOP").await, &flagged);
    other.cmd("UID STORE 10 -FLAGS (\\Flagged)").await;
    follow(&mut list, &c.cmd("NOOP").await, &flagged);
    let r = c.cmd("UID SORT RETURN (ALL) (REVERSE SIZE) UTF-8 FLAGGED").await;
    assert_eq!(list, all_of(&r, &c.tag()));
    assert_eq!(list.len(), 4);
}

#[tokio::test(flavor = "multi_thread")]
async fn contexts_by_message_number_and_their_limits() {
    let s = server().await;
    let mut other = Imap::login(s.imap).await;
    for i in 1..=6 {
        other.append("", &mail("a@x.test", &format!("n{i}"), &format!("n{i}"), "")).await;
    }
    other.cmd("SELECT INBOX").await;
    let mut c = Imap::login(s.imap).await;
    c.cmd("SELECT INBOX").await;
    // Only UPDATE: nothing asked for about the result itself.
    let r = c.cmd("SEARCH RETURN (UPDATE) UNDELETED").await;
    let tag = c.tag();
    assert!(r.starts_with(&format!("* ESEARCH (TAG \"{tag}\")\r\n{tag} OK ")), "{r}");
    // Message numbers mean the messages they named (4.3).
    c.cmd("UID SEARCH RETURN (UPDATE ALL) 5:6 UNSEEN").await;
    let pinned = c.tag();
    other.cmd("UID STORE 2 +FLAGS.SILENT (\\Deleted)").await;
    other.cmd("EXPUNGE").await;
    // Not FETCH: message numbers still hold there, and so does the result.
    let r = c.cmd("NOOP").await;
    let removed = r.find(&format!("* ESEARCH (TAG \"{tag}\") REMOVEFROM (0 2)\r\n")).unwrap_or_else(|| panic!("{r}"));
    assert!(removed < r.find("* 2 EXPUNGE").unwrap(), "{r}");
    let r = c.cmd("UID STORE 5:6 +FLAGS.SILENT (\\Seen)").await;
    assert!(r.contains(&format!("* ESEARCH (TAG \"{pinned}\") UID REMOVEFROM (0 5:6)\r\n")), "{r}");
    other.append("", &mail("a@x.test", "n7", "n7", "")).await;
    let r = c.cmd("NOOP").await;
    assert!(r.contains(&format!("* ESEARCH (TAG \"{tag}\") ADDTO (0 6)\r\n")), "{r}");
    assert!(!r.contains(&pinned), "{r}");
    // A tag in use is refused.
    c.w.write_all(format!("{tag} UID SORT RETURN (UPDATE) (DATE) UTF-8 ALL\r\n").as_bytes()).await.unwrap();
    let l = c.line().await;
    assert!(l.starts_with(&format!("{tag} BAD ")), "{l}");
    // Past the limit the result comes, without updates.
    for _ in 0..6 {
        assert!(!c.cmd("UID SEARCH RETURN (ALL UPDATE) ALL").await.contains("NOUPDATE"));
    }
    let r = c.cmd("UID SORT RETURN (COUNT UPDATE CONTEXT) (DATE) UTF-8 ALL").await;
    assert!(r.contains(" COUNT 6\r\n") && r.contains(&format!("* NO [NOUPDATE \"{}\"] ", c.tag())) && r.contains(" OK "), "{r}");
    // Contexts end with the selection.
    c.cmd("SELECT INBOX").await;
    other.cmd("UID STORE 3 +FLAGS (\\Seen)").await;
    assert!(!c.cmd("NOOP").await.contains("ESEARCH"));
    // Criteria too long to hold on to.
    let long = "x".repeat(60_000);
    let r = c.cmd(&format!("UID SEARCH RETURN (COUNT UPDATE) {}ALL", format!("NOT SUBJECT {{60000+}}\r\n{long} ").repeat(5))).await;
    assert!(r.contains(" COUNT 6\r\n") && r.contains("[NOUPDATE "), "{r}");
}

#[tokio::test(flavor = "multi_thread")]
async fn contexts_follow_time_saved_results_and_the_last_message() {
    let s = server().await;
    let mut c = Imap::login(s.imap).await;
    c.append("", &mail("a@x.test", "one", "1", "")).await;
    c.append("", &mail("a@x.test", "two", "2", "")).await;
    c.cmd("SELECT INBOX").await;
    assert!(c.cmd("UID SEARCH RETURN (ALL UPDATE) YOUNGER 3").await.contains(" UID ALL 1:2"));
    let young = c.tag();
    assert!(c.cmd("UID SEARCH RETURN (ALL UPDATE) UID 100:*").await.contains(" UID ALL 2"));
    let last = c.tag();
    c.cmd("UID SEARCH RETURN (SAVE) SUBJECT one").await;
    assert!(c.cmd("UID SEARCH RETURN (ALL UPDATE) $ UNFLAGGED").await.contains(" UID ALL 1"));
    let saved = c.tag();
    // `$` means something else from here on; the context keeps what it was.
    c.cmd("UID SEARCH RETURN (SAVE) SUBJECT two").await;
    let r = c.cmd("UID STORE 1:2 +FLAGS (\\Flagged)").await;
    assert!(r.contains(&format!("(TAG \"{saved}\") UID REMOVEFROM (0 1)\r\n")), "{r}");
    tokio::time::sleep(Duration::from_secs(5)).await;
    let r = c.cmd("NOOP").await;
    assert!(r.contains(&format!("(TAG \"{young}\") UID REMOVEFROM (0 1:2)\r\n")), "{r}");
    let r = c.append("", &mail("a@x.test", "three", "3", "")).await;
    assert!(r.contains(&format!("(TAG \"{last}\") UID REMOVEFROM (0 2) ADDTO (0 3)\r\n")), "{r}");
    // ESEARCH keeps the selected mailbox current, with its name (RFC 7377).
    let r = c.cmd("ESEARCH IN (personal) RETURN (ALL UPDATE) UNANSWERED").await;
    assert!(r.contains(" UID ALL 1:3\r\n") && !r.contains("NOUPDATE"), "{r}");
    let multi = c.tag();
    let r = c.cmd("UID STORE 3 +FLAGS (\\Answered)").await;
    assert!(r.contains(&format!("* ESEARCH (TAG \"{multi}\" MAILBOX")) && r.contains(" UID REMOVEFROM (0 3)\r\n"), "{r}");
    c.cmd("UNSELECT").await;
    assert!(c.cmd("ESEARCH IN (personal) RETURN (ALL UPDATE) ALL").await.contains(" BAD "));
}

// --------------------------------------------- UIDBATCHES (RFC 10022)

#[tokio::test(flavor = "multi_thread")]
async fn uidbatches_split_a_large_mailbox() {
    let s = server().await;
    let mut c = Imap::login(s.imap).await;
    assert!(c.cmd("CAPABILITY").await.contains(" UIDBATCHES"));
    assert!(c.cmd("UIDBATCHES 500").await.contains(" BAD "));
    c.cmd("ENABLE UIDONLY").await;
    c.cmd("SELECT INBOX").await;
    let r = c.cmd("UIDBATCHES 500 1:1").await;
    assert!(r.starts_with(&format!("* UIDBATCHES (TAG \"{}\")\r\n", c.tag())) && r.contains(" OK "), "{r}");
    let one = mail("a@x.test", "x", "same", "");
    let many = format!(" {{{}+}}\r\n{one}", one.len()).repeat(650);
    assert!(c.cmd(&format!("APPEND INBOX{many}")).await.contains("APPENDUID"));
    c.cmd("UID STORE 10:19 +FLAGS.SILENT (\\Deleted)").await;
    c.cmd("UID EXPUNGE 10:19").await;
    // More than half a batch has come: asking again is fine, once.
    let r = c.cmd("UIDBATCHES 500 1:1").await;
    assert!(r.starts_with(&format!("* UIDBATCHES (TAG \"{}\") 650:151\r\n", c.tag())), "{r}");
    let r = c.cmd("UIDBATCHES 500 1:1").await;
    assert!(r.contains(" NO [LIMIT] ") && !r.contains("* UIDBATCHES"), "{r}");
    assert!(c.cmd("UIDBATCHES 500").await.contains(" 650:151,150:1\r\n"));
    assert!(c.cmd("UIDBATCHES 500 2:3").await.contains(" 150:1\r\n"));
    assert!(c.cmd("UIDBATCHES 500 3:4").await.contains("\")\r\n"));
    // What the app does with it: search only that range.
    assert!(c.cmd("UID SEARCH RETURN (COUNT) UID 151:650 ALL").await.contains(" COUNT 500"));
    c.cmd("SELECT INBOX").await;
    assert!(c.cmd("UIDBATCHES 500 1:1").await.contains(" 650:151\r\n"));
}

// ------------------------------------------------------- THREAD=REFS

#[tokio::test(flavor = "multi_thread")]
async fn threads_by_references_alone() {
    let s = server().await;
    let mut c = Imap::login(s.imap).await;
    c.append("", &mail("a@x.test", "Agenda", "p1", "Date: 1 Jan 2026 10:00:00 +0000\r\n")).await;
    c.append("", &mail("b@x.test", "Agenda", "q1", "Date: 2 Jan 2026 10:00:00 +0000\r\n")).await;
    c.append("", &mail("b@x.test", "Moved", "p2", "Date: 4 Jan 2026 10:00:00 +0000\r\nReferences: <p1@example.test>\r\n")).await;
    c.append("", &mail("c@x.test", "Re: Agenda", "p3", "Date: 3 Jan 2026 10:00:00 +0000\r\nIn-Reply-To: <p1@example.test>\r\n")).await;
    c.append("", &mail("d@x.test", "Re: Agenda", "p4", "Date: 5 Jan 2026 10:00:00 +0000\r\nReferences: <p1@example.test> <p3@example.test>\r\n")).await;
    assert!(c.cmd("CAPABILITY").await.contains(" THREAD=REFS"));
    c.cmd("SELECT INBOX").await;
    let r = c.cmd("UID THREAD REFS UTF-8 SINCE 1-Jan-2020").await;
    assert!(r.contains("* THREAD (2)(1 (4 5)(3))\r\n"), "{r}");
    // By subject too, the two agendas are one.
    let r = c.cmd("UID THREAD REFERENCES UTF-8 ALL").await;
    assert!(r.contains("* THREAD ((1 (4 5)(3))(2))\r\n"), "{r}");
}

// ------------------------------------------------- CONVERT (RFC 5259)

/// A message with `data` attached as part 2.
fn with_attachment(ctype: &str, name: &str, data: &[u8]) -> String {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD.encode(data);
    format!("From: a@x.test\r\nSubject: =?koi8-r?Q?=D7?=\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain; charset=iso-8859-2\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nz=B1b\r\n--b\r\nContent-Type: {ctype}\r\nContent-Disposition: attachment; filename=\"{name}\"\r\nContent-Transfer-Encoding: base64\r\n\r\n{b64}\r\n--b--\r\n")
}

#[tokio::test(flavor = "multi_thread")]
async fn attachments_are_converted_for_the_app() {
    use std::io::Write;
    let s = server().await;
    let mut z = zip::ZipWriter::new(std::io::Cursor::new(vec![]));
    z.start_file("QuickLook/Preview.pdf", zip::write::SimpleFileOptions::default()).unwrap();
    let pdf = b"%PDF-1.7\n\0\xffplan";
    z.write_all(pdf).unwrap();
    let pages = z.finish().unwrap().into_inner();
    let mut c = Imap::login(s.imap).await;
    let caps = c.cmd("CAPABILITY").await;
    assert!(caps.contains(" CONVERT ") && caps.contains(" BINARY "), "{caps}");
    let r = c.cmd("CONVERSIONS \"text/plain\" \"text/plain\"").await;
    assert!(r.starts_with("* CONVERSION \"text/plain\" \"text/plain\" (\"charset\" \"unknown-character-replacement\")\r\n"), "{r}");
    let r = c.cmd("CONVERSIONS \"*\" \"application/*\"").await;
    assert!(r.contains("* CONVERSION \"application/vnd.apple.pages\" \"application/pdf\"\r\n") && !r.contains("text/plain"), "{r}");
    let r = c.cmd("CONVERSIONS \"image/tiff\" \"*\"").await;
    assert!(r.starts_with("* CONVERSION \"image/tiff\" \"image/jpeg\" (\"pix-x\" \"pix-y\")\r\n* CONVERSION \"image/tiff\" \"image/png\""), "{r}");
    assert!(!c.cmd("CONVERSIONS \"image/heic\" \"*\"").await.contains("* CONVERSION"));
    assert!(c.cmd("CONVERSIONS \"text\" \"*\"").await.contains(" BAD "));
    c.append("", &mail("a@x.test", "first", "1", "")).await;
    c.append("", &with_attachment("application/vnd.apple.pages", "plan.pages", &pages)).await;
    c.append("", &with_attachment("application/x-other", "x.bin", b"\0")).await;
    c.cmd("SELECT INBOX").await;
    // As the app's available_conversions and convert_part send it.
    let r = c.cmd("UID CONVERT 2 (NIL) (AVAILABLECONVERSIONS[2])").await;
    let tag = c.tag();
    assert_eq!(r, format!("* 2 CONVERTED (TAG \"{tag}\") (UID 2 AVAILABLECONVERSIONS[2] ((\"application/pdf\")))\r\n{tag} OK Convert completed.\r\n"));
    let r = c.cmd_raw("UID CONVERT 2 (\"application/pdf\") BINARY[2]").await;
    let head = format!("* 2 CONVERTED (TAG \"{}\") (UID 2 BINARY[2] ~{{{}}}\r\n", c.tag(), pdf.len());
    assert!(r.starts_with(&[head.as_bytes(), pdf, b")\r\n"].concat()), "{}", String::from_utf8_lossy(&r));
    let r = c.cmd("UID CONVERT 2 (\"text/plain\" (\"charset\" \"utf-8\" \"unknown-character-replacement\" \"?\")) BINARY[1]").await;
    assert!(r.contains("(UID 2 BINARY[1] {4}\r\nząb)\r\n"), "{r}");
    // Nothing for this one: an empty list, then an ERROR and NO.
    let r = c.cmd("UID CONVERT 3 (NIL) (AVAILABLECONVERSIONS[2])").await;
    assert!(r.contains("AVAILABLECONVERSIONS[2] (()))\r\n") && r.contains(" OK "), "{r}");
    let r = c.cmd("UID CONVERT 3 (\"application/pdf\") BINARY[2]").await;
    assert!(r.contains("(UID 3 BINARY[2] (ERROR \"This part can't be converted to that.\" BADPARAMETERS \"application/x-other\" \"application/pdf\"))\r\n") && r.contains(" NO "), "{r}");
    // Pieces, sizes and structure agree; by message number there's no UID.
    let r = c.cmd("CONVERT 2 (\"text/plain\" (\"charset\" \"iso-8859-2\")) (BINARY.SIZE[1] BODYPARTSTRUCTURE[1])").await;
    assert!(r.contains(") (BINARY.SIZE[1] 3 BODYPARTSTRUCTURE[1] (\"TEXT\" \"PLAIN\" (\"charset\" \"iso-8859-2\") NIL NIL \"8BIT\" 3 0 NIL NIL NIL NIL))\r\n"), "{r}");
    let r = c.cmd_raw("CONVERT 2 (NIL) BINARY[2]<1.3>").await;
    assert!(String::from_utf8_lossy(&r).contains("(BINARY[2]<1> {3}\r\nPDF)"));
    let r = c.cmd("CONVERT 2 (\"text/plain\" (\"charset\" \"us-ascii\")) (BINARY[1] UID BINARY[2])").await;
    assert!(r.contains("(UID 2 BINARY[1] (ERROR \"Some characters aren't in that charset.\" BADPARAMETERS \"text/plain\" \"text/plain\" (\"charset\" \"us-ascii\")) BINARY[2] (ERROR ") && r.contains(" NO All conversions failed."), "{r}");
    let r = c.cmd("CONVERT 2 (NIL (\"CHARSET\" \"utf-8\")) BODY[HEADER]").await;
    assert!(r.contains("Subject: =?utf-8?B?0LI=?=\r\n"), "{r}");
    // Limits, and what isn't CONVERT.
    for i in 0..9 {
        c.append("", &mail("a@x.test", "more", &format!("more{i}"), "")).await;
    }
    assert!(c.cmd("CONVERT 1:* (NIL) BINARY[1]").await.contains(" NO [MAXCONVERTMESSAGES 10] "));
    assert!(c.cmd("CONVERT 1 (NIL) (BINARY[1] BINARY[2] BINARY[3] BINARY[4] BINARY[5])").await.contains(" NO [MAXCONVERTPARTS 4] "));
    for bad in ["CONVERT 1 (NIL) FLAGS", "CONVERT 1 (NIL) ()", "CONVERT 1 (\"text\") BINARY[1]", "CONVERT 1 (NIL)", "CONVERT 1 (\"text/plain\") BODY[HEADER]"] {
        assert!(c.cmd(bad).await.contains(" BAD "), "{bad}");
    }
    // Reading this way leaves mail unread (6), and gone mail isn't an error.
    assert!(c.cmd("UID SEARCH SEEN").await.contains("* SEARCH\r\n"));
    assert!(c.cmd("UID CONVERT 999 (NIL) BINARY[1]").await.contains(" OK "));
}

/// SVG and AVIF are read in a process of their own, which hostile ones only
/// take down with them.
#[tokio::test(flavor = "multi_thread")]
async fn drawings_and_avif_are_converted_apart() {
    picacho_server::imap::apart::set_program(env!("CARGO_BIN_EXE_picacho-server").into());
    let photo = include_bytes!("fixtures/avif/photo.avif");
    let svg = |inside: &str| format!("<svg xmlns='http://www.w3.org/2000/svg' width='40' height='20'>{inside}</svg>").into_bytes();
    // Ten to the eighth rectangles, each drawn, and a filter over memory's end.
    let nested: String = (0..8).map(|i| format!("<g id='g{}'>{}</g>", i + 1, format!("<use href='#g{i}'/>").repeat(10))).collect();
    let bomb = svg(&format!("<rect id='g0' width='40' height='20' stroke='red' stroke-dasharray='.0001'/>{nested}"));
    // One byte, and rav1d 1.1.0 aborts.
    let mut damaged = photo.to_vec();
    let at = damaged.len() - 10;
    damaged[at] ^= 0x55;
    // A grid that says it's a pixel wider than its tiles.
    let mut misfit = include_bytes!("fixtures/avif/tiles.avif").to_vec();
    let at = misfit.windows(8).position(|w| w == [0, 0, 1, 2, 0, 192, 0, 128]).unwrap();
    misfit[at + 5] += 1;
    let s = server().await;
    let mut c = Imap::login(s.imap).await;
    for (ctype, name, data) in [
        ("image/svg+xml", "a.svg", &svg("<rect width='20' height='20' fill='#c80a0a'/>")[..]),
        ("application/octet-stream", "Photo.AVIF", photo),
        ("image/svg+xml", "chart.svg", &svg("<text y='9'>合計</text>")),
        ("image/svg+xml", "bomb.svg", &bomb),
        ("image/avif", "damaged.avif", &damaged),
        ("image/avif", "not.avif", b"not one"),
        ("image/svg+xml", "label.svg", &svg("<text y='15' font-family='Arial'>Total</text>")),
        ("image/avif", "tiles.avif", include_bytes!("fixtures/avif/tiles.avif")),
        ("image/avif", "hdr.avif", include_bytes!("fixtures/avif/pq.avif")),
        ("image/avif", "misfit.avif", &misfit),
        ("image/gif", "dot.gif", b"GIF89a\x01\0\x01\0\x80\0\0\xc8\x0a\x0a\0\0\0,\0\0\0\0\x01\0\x01\0\0\x02\x02D\x01\0;"),
    ] {
        c.append("", &with_attachment(ctype, name, data)).await;
    }
    c.cmd("SELECT INBOX").await;
    let r = c.cmd("CONVERSIONS \"image/avif\" \"*\"").await;
    assert!(r.starts_with("* CONVERSION \"image/avif\" \"image/jpeg\" (\"pix-x\" \"pix-y\")\r\n* CONVERSION \"image/avif\" \"image/png\""), "{r}");
    let r = c.cmd("CONVERT 1:3 (NIL) AVAILABLECONVERSIONS[2]").await;
    for (n, types) in [(1, "\"image/png\" \"image/jpeg\""), (2, "\"image/jpeg\" \"image/png\""), (3, "")] {
        assert!(r.contains(&format!("* {n} CONVERTED (TAG \"{}\") (AVAILABLECONVERSIONS[2] (({types})))\r\n", c.tag())), "{r}");
    }
    for (n, sides, size) in [(1, "", (40u32, 20u32)), (1, " (\"pix-x\" \"80\")", (80, 40)), (2, "", (64, 48)), (2, " (\"pix-x\" \"32\" \"pix-y\" \"32\")", (32, 24)), (7, "", (40, 20)), (8, "", (192, 128)), (9, "", (64, 48))] {
        let r = c.cmd_raw(&format!("CONVERT {n} (\"image/png\"{sides}) BINARY[2]")).await;
        let at = r.windows(4).position(|w| w == b"IHDR").expect("a PNG") + 4;
        let side = |i: usize| u32::from_be_bytes(r[i..i + 4].try_into().unwrap());
        assert_eq!((side(at), side(at + 4)), size);
    }
    let r = c.cmd("CONVERT 3 (NIL) BINARY[2]").await;
    assert!(r.contains("(ERROR \"This drawing has text the server can't draw.\" BADPARAMETERS \"image/svg+xml\" \"image/png\")"), "{r}");
    // Animations by the name of their type.
    let r = c.cmd("CONVERSIONS \"image/webp\" \"image/apng\"").await;
    assert!(r.starts_with("* CONVERSION \"image/webp\" \"image/apng\" (\"pix-x\" \"pix-y\")\r\n"), "{r}");
    let r = c.cmd_raw("CONVERT 11 (\"image/apng\") BINARY[2]").await;
    assert!(r.windows(4).any(|w| w == b"acTL") && r.windows(4).any(|w| w == b"IEND"), "{}", String::from_utf8_lossy(&r));
    let r = c.cmd("CONVERT 10 (NIL) BINARY[2]").await;
    assert!(r.contains("(ERROR \"This picture's tiles don't fit together.\" BADPARAMETERS \"image/avif\" \"image/jpeg\")"), "{r}");
    let start = std::time::Instant::now();
    for n in 4..=6 {
        let r = c.cmd(&format!("CONVERT {n} (NIL) BINARY[2]")).await;
        assert!(r.contains("(BINARY[2] (ERROR \"This picture ") && r.contains(" NO All conversions failed."), "{r}");
    }
    assert!(start.elapsed() < std::time::Duration::from_secs(20));
    assert!(c.cmd("NOOP").await.contains(" OK "));
}

/// The process on its own: what it can't do, and what damaged pictures do.
#[cfg(target_os = "linux")]
#[test]
fn the_picture_process_is_confined() {
    use std::io::{Read, Write};
    use std::process::{Command, Stdio};
    let start = |from: &str| {
        let mut c = Command::new(env!("CARGO_BIN_EXE_picacho-server"));
        c.args(["convert-picture", from, "image/png", "0", "0"]).env_clear();
        c.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().unwrap()
    };
    let mut child = start("image/avif");
    let limits = || std::fs::read_to_string(format!("/proc/{}/limits", child.id())).unwrap();
    let has = |l: &str, name: &str, most: &str| l.lines().any(|r| r.starts_with(name) && r[name.len()..].split_whitespace().take(2).eq([most, most]));
    let give_up = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !has(&limits(), "Max processes", "0") && std::time::Instant::now() < give_up {
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let l = limits();
    for (name, most) in [("Max data size", "1073741824"), ("Max cpu time", "13"), ("Max open files", "0"), ("Max file size", "0"), ("Max core file size", "0"), ("Max processes", "0")] {
        assert!(has(&l, name, most), "{name}: {l}");
    }
    drop(child.stdin.take());
    let mut out = vec![];
    child.stdout.take().unwrap().read_to_end(&mut out).unwrap();
    child.wait().unwrap();
    assert_eq!(out, [1, 0, 0, 0, 0, 0, 0, 0, 0]);
    // Any byte of a picture changed: an answer, or an abort that would have
    // been the server's.
    let photo = include_bytes!("fixtures/avif/clear10.avif");
    let mut aborted = 0;
    for i in (0..photo.len()).step_by(7) {
        let mut body = photo.to_vec();
        body[i] ^= 0x55;
        let mut child = start("image/avif");
        let _ = child.stdin.take().unwrap().write_all(&body);
        let mut out = vec![];
        child.stdout.take().unwrap().read_to_end(&mut out).unwrap();
        let status = child.wait().unwrap();
        match std::os::unix::process::ExitStatusExt::signal(&status) {
            None => assert!(status.success() && out.len() >= 9, "{i}"),
            Some(libc::SIGABRT) => aborted += 1,
            other => panic!("{i}: {other:?}"),
        }
    }
    assert!(aborted > 0, "rav1d no longer aborts: read AVIF in the server?");
}
