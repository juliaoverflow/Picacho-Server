//! IMAP4rev1 server (RFC 3501) with LITERAL+, SASL-IR, IDLE, NAMESPACE,
//! UIDPLUS, MOVE, UNSELECT, CHILDREN, SPECIAL-USE, CREATE-SPECIAL-USE, ID,
//! ENABLE, CONDSTORE, QRESYNC, ESEARCH, ESORT, CONTEXT=SEARCH, CONTEXT=SORT,
//! SORT, SORT=DISPLAY, THREAD=ORDEREDSUBJECT, THREAD=REFERENCES, THREAD=REFS,
//! BINARY, CONVERT, MULTIAPPEND, CATENATE, LIST-EXTENDED, LIST-STATUS, QUOTA,
//! QUOTASET (for administrators), WITHIN, STATUS=SIZE, OBJECTID, OBJECTID+, SAVEDATE, PREVIEW, APPENDLIMIT, REPLACE,
//! SEARCHRES, UTF8=ACCEPT, UIDONLY, UIDBATCHES, PARTIAL, NOTIFY, URLAUTH, and
//! IMAP4rev2 (RFC 9051) once ENABLEd; also
//! MESSAGELIMIT/SAVELIMIT, UNAUTHENTICATE, LANGUAGE and I18NLEVEL=2,
//! LIST-METADATA, FILTERS, ANNOTATE-EXPERIMENT-1, URLAUTH=BINARY,
//! LOGIN-REFERRALS, MAILBOX-REFERRALS, IMAPSIEVE and SCRAM (SHA-1/256/512, -PLUS).
//! SNOOZE is offered with the live setting `imap.snooze`.
pub mod acl;
pub mod annotate;
pub mod batches;
pub mod context;
pub mod convert;
pub mod imapsieve;
pub mod lang;
mod lang_catalog;
mod objectid;
mod quota;
pub mod fetch;
mod folder_move;
mod folders;
pub mod proto;
pub mod search;
pub mod seq;
pub mod sort;
pub mod apart;
mod apng;
mod avif;
mod heif;
mod picture;
mod svg;
mod tone;
pub mod transcode;
pub mod utf7;
pub mod notify;
pub mod urlauth;
pub mod progress;

use crate::db::{Account, FlagUpdate, Mailbox};
use crate::net::Stream;
use crate::snooze::{OnMove, Snooze};
use crate::state::State;
use base64::Engine;
use fetch::Att;
use folders::Place;
use lang::{say, Text};
use proto::{Arg, Conn, Parser, ReadError};
use seq::{canonical_flag, has_flag, norm_flags, SeqSet, SYSTEM_FLAGS};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::sync::broadcast;

pub const DELIM: char = '/';
const MAX_LITERAL: usize = 64 * 1024;

pub fn flags_without_recent(f: &str) -> String {
    f.split_whitespace().filter(|x| !x.eq_ignore_ascii_case("\\Recent")).collect::<Vec<_>>().join(" ")
}

pub fn normalize_mailbox(name: &str) -> String {
    if name.eq_ignore_ascii_case("INBOX") {
        return "INBOX".into();
    }
    if name.len() > 6 && name.get(..6).is_some_and(|p| p.eq_ignore_ascii_case("INBOX/")) {
        return format!("INBOX/{}", &name[6..]);
    }
    name.to_string()
}

pub(crate) fn valid_mailbox_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && !name.starts_with(DELIM)
        && !name.contains("//")
        && name.split(DELIM).count() <= 32
        && name.chars().all(|c| !c.is_control() && c != '*' && c != '%' && c.is_ascii())
}

/// A PARTIAL range (RFC 9394): `1:100` or `-1:-50`, both ends the same sign, never 0.
fn parse_partial(r: &str) -> Option<(i64, i64)> {
    let (a, b) = r.split_once(':')?;
    let (a, b): (i64, i64) = (a.parse().ok()?, b.parse().ok()?);
    (a != 0 && b != 0 && (a > 0) == (b > 0) && a.abs() <= u32::MAX as i64 && b.abs() <= u32::MAX as i64).then_some((a, b))
}

/// LIST wildcard matching: `*` matches anything, `%` anything but the delimiter.
pub fn list_match(pattern: &[u8], name: &[u8]) -> bool {
    fn go(p: &[u8], n: &[u8], budget: &mut u32) -> bool {
        *budget = budget.saturating_sub(1);
        if *budget == 0 {
            return false;
        }
        match p.first() {
            None => n.is_empty(),
            Some(b'*') => (0..=n.len()).any(|i| go(&p[1..], &n[i..], budget)),
            Some(b'%') => {
                let mut i = 0;
                loop {
                    if go(&p[1..], &n[i..], budget) {
                        return true;
                    }
                    if i >= n.len() || n[i] == DELIM as u8 {
                        return false;
                    }
                    i += 1;
                }
            }
            Some(&c) => n.first() == Some(&c) && go(&p[1..], &n[1..], budget),
        }
    }
    let mut budget = 100_000;
    go(pattern, name, &mut budget)
}

/// Compress numbers into ranges, keeping their order (ESORT ALL).
fn compress_ordered(nums: &[i64]) -> String {
    let mut out: Vec<String> = vec![];
    let mut i = 0;
    while i < nums.len() {
        let start = nums[i];
        let mut end = start;
        while i + 1 < nums.len() && nums[i + 1] == end + 1 {
            i += 1;
            end = nums[i];
        }
        out.push(if start == end { start.to_string() } else { format!("{start}:{end}") });
        i += 1;
    }
    out.join(",")
}

/// Percent-decoding for IMAP URLs.
fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Some(v) = std::str::from_utf8(&b[i + 1..i + 3]).ok().and_then(|h| u8::from_str_radix(h, 16).ok()) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

struct Entry {
    uid: i64,
    flags: String,
    expunged: bool,
    modseq: i64,
}

struct Selected {
    mb: Mailbox,
    read_only: bool,
    view: Vec<Entry>,
    modseq: i64,
    rx: broadcast::Receiver<()>,
    recent: HashSet<i64>,
    keywords: Vec<String>,
    /// ACL rights on this mailbox (all of them for one's own).
    rights: String,
    /// Searches the client asked to be kept current; they end with the
    /// selection (RFC 5267 4.3).
    contexts: Vec<context::Context>,
    /// UIDBATCHES already answered here.
    batches: batches::Batches,
    /// The last results of CONVERT.
    converted: convert::Results,
}

enum Resp {
    Ok(Text),
    No(Text),
    Bad(Text),
}

#[derive(Clone, Copy)]
enum Filing<'a> {
    Copy,
    Move,
    Snooze(&'a Snooze),
}

struct Session {
    state: State,
    conn: Conn,
    peer: IpAddr,
    account: Option<Account>,
    sel: Option<Selected>,
    logout: bool,
    counted: Option<i64>,
    pending_tls: bool,
    pending_compress: bool,
    compressed: bool,
    condstore: bool,
    qresync: bool,
    /// Read-only for `imap:read` tokens.
    access: crate::auth::Access,
    /// Tag of the command being executed (for ESEARCH).
    tag: String,
    /// SEARCHRES (RFC 5182): UIDs saved by `RETURN (SAVE)`, named `$`.
    saved: HashSet<i64>,
    /// ENABLE IMAP4rev2 (RFC 9051): no \Recent, ESEARCH replies, UTF-8 names.
    rev2: bool,
    /// UTF8=ACCEPT (RFC 6855): mailbox names travel as UTF-8.
    utf8: bool,
    /// UIDONLY (RFC 9586): messages are named by UID alone.
    uidonly: bool,
    /// OBJECTID+ (objectid.rs): ids come bundled, with their account's.
    objectid_plus: bool,
    /// NOTIFY (RFC 5465): what to report about mailboxes other than the selected one.
    notify: Option<notify::Watch>,
    /// Changes to any mailbox, while NOTIFY is set.
    notify_rx: Option<broadcast::Receiver<i64>>,
    /// Keeps a zero-access account's keys open while connected (src/za.rs).
    za: Option<crate::za::SessionGuard>,
    /// COMPARATOR (RFC 5255 4.7); None until one is chosen.
    comparator: Option<search::Comparator>,
    /// RLIST/RLSUB or LIST (REMOTE): list mailboxes on other servers too.
    remote_list: bool,
    /// The SCRAM hashes offered (src/scram.rs).
    scram: crate::scram::Offer,
    /// When the sign-in happened (zero-access revocation ends older sessions).
    login_at: std::time::Instant,
}

pub async fn handle(state: State, stream: Stream, peer: SocketAddr) {
    let mut s = Session {
        state,
        conn: Conn::new(stream),
        peer: peer.ip(),
        account: None,
        sel: None,
        logout: false,
        counted: None,
        pending_tls: false,
        pending_compress: false,
        compressed: false,
        condstore: false,
        qresync: false,
        access: crate::auth::Access::Write,
        tag: String::new(),
        saved: HashSet::new(),
        rev2: false,
        utf8: false,
        uidonly: false,
        objectid_plus: false,
        notify: None,
        notify_rx: None,
        za: None,
        comparator: None,
        remote_list: false,
        scram: Default::default(),
        login_at: std::time::Instant::now(),
    };
    s.scram = crate::scram::offered(&s.state).await;
    if s.state.limiter.is_banned(s.peer) && !crate::util::ip_in_list(s.peer, &s.state.settings().security.allowlist) {
        s.conn.say("* BYE", "Too many failed logins. Try again later.");
        let _ = s.conn.flush().await;
        return;
    }
    let caps = s.capabilities();
    s.conn.say("* OK", say!("[CAPABILITY {}] Picacho Server ready.", caps));
    if let Err(e) = s.run().await {
        tracing::debug!("imap session {}: {e}", s.peer);
    }
    let _ = s.conn.flush().await;
    if let Some(id) = s.counted {
        if let Some(mut c) = s.state.imap_sessions.get_mut(&id) {
            *c = c.saturating_sub(1);
        }
    }
}

impl Session {
    fn tls(&mut self) -> bool {
        self.conn.stream().is_tls()
    }

    /// SASL EXTERNAL: a verified client certificate (src/external.rs).
    fn external_ok(&mut self) -> bool {
        crate::external::offered(&self.state, self.conn.stream())
    }

    fn plaintext_ok(&mut self) -> bool {
        let sec = self.state.settings().security.clone();
        self.tls()
            || !sec.require_tls_for_auth
            || (sec.allow_plaintext_localhost && crate::util::is_loopback(self.peer))
    }

    fn capabilities(&mut self) -> String {
        let mut c = String::from(
            "IMAP4rev1 IMAP4rev2 SASL-IR LITERAL+ ID ENABLE IDLE NAMESPACE UNSELECT CHILDREN UIDPLUS MOVE SPECIAL-USE CREATE-SPECIAL-USE \
             CONDSTORE QRESYNC ESEARCH ESORT CONTEXT=SEARCH CONTEXT=SORT SORT SORT=DISPLAY THREAD=ORDEREDSUBJECT THREAD=REFERENCES THREAD=REFS BINARY CONVERT MULTIAPPEND \
             CATENATE LIST-EXTENDED LIST-STATUS QUOTA QUOTA=RES-STORAGE QUOTA=RES-DELETED-STORAGE QUOTA=RES-MESSAGE WITHIN STATUS=SIZE ACL RIGHTS=texk METADATA \
             OBJECTID OBJECTID+ SAVEDATE PREVIEW REPLACE SEARCHRES UTF8=ACCEPT UIDONLY UIDBATCHES PARTIAL NOTIFY URLAUTH LIST-MYRIGHTS \
             METADATA-SERVER MULTISEARCH SEARCH=FUZZY JMAPACCESS INPROGRESS UNAUTHENTICATE LANGUAGE I18NLEVEL=2 \
             LIST-METADATA FILTERS ANNOTATE-EXPERIMENT-1 URLAUTH=BINARY LOGIN-REFERRALS MAILBOX-REFERRALS",
        );
        c.push_str(&format!(" APPENDLIMIT={}", self.state.settings().limits.max_message_bytes));
        let limits = &self.state.config.limits;
        if limits.imap_message_limit > 0 {
            c.push_str(&format!(" MESSAGELIMIT={}", limits.imap_message_limit));
        }
        if limits.imap_save_limit > 0 {
            c.push_str(&format!(" SAVELIMIT={}", limits.imap_save_limit));
        }
        if let Some(url) = imapsieve::server_url(&self.state) {
            c.push_str(&format!(" IMAPSIEVE={url}"));
        }
        if self.state.settings().imap.snooze {
            c.push_str(" SNOOZE");
        }
        if self.may_set_quota() {
            c.push_str(" QUOTASET");
        }
        if !self.compressed {
            c.push_str(" COMPRESS=DEFLATE");
        }
        if self.account.is_none() {
            if !self.tls() {
                c.push_str(" STARTTLS");
            }
            if self.plaintext_ok() {
                c.push_str(" AUTH=PLAIN AUTH=LOGIN AUTH=XOAUTH2 AUTH=OAUTHBEARER");
                let tls = self.tls();
                for m in self.scram.names(&self.state, tls) {
                    c.push_str(&format!(" AUTH={m}"));
                }
                for m in crate::gssapi::offered(&self.state, tls) {
                    c.push_str(&format!(" AUTH={m}"));
                }
                if self.external_ok() {
                    c.push_str(" AUTH=EXTERNAL");
                }
            } else {
                c.push_str(" LOGINDISABLED");
            }
        }
        c
    }

    async fn run(&mut self) -> anyhow::Result<()> {
        let limits = self.state.config.limits.clone();
        loop {
            self.conn.flush().await?;
            if self.logout {
                return Ok(());
            }
            if self.revoked() {
                self.conn.say("* BYE", "[UNAVAILABLE] This mailbox left Open mode; sign in again.");
                return Ok(());
            }
            let timeout = if self.account.is_some() { limits.idle_timeout_secs } else { limits.auth_timeout_secs };
            let big = self.state.settings().limits.max_message_bytes as usize;
            let shutdown = self.state.shutdown.clone();
            // Zero-access revocation (POST /api/v1/za/sessions/:account/revoke)
            // ends a session waiting for its next command too.
            let kicked = crate::za::kicked(self.state.clone(), self.account.as_ref().map(|a| (a.id, self.login_at)));
            let read = tokio::select! {
                r = tokio::time::timeout(
                    Duration::from_secs(timeout),
                    self.conn.read_command(limits.imap_max_line, MAX_LITERAL, big),
                ) => r,
                _ = shutdown.cancelled() => {
                    self.conn.say("* BYE", "[UNAVAILABLE] Server shutting down, please reconnect shortly.");
                    return Ok(());
                }
                _ = kicked => {
                    self.conn.say("* BYE", "[UNAVAILABLE] This mailbox left Open mode; sign in again.");
                    return Ok(());
                }
            };
            let cmd = match read {
                Err(_) => {
                    self.conn.say("* BYE", "Disconnected for inactivity.");
                    return Ok(());
                }
                Ok(Err(ReadError::Eof)) => return Ok(()),
                Ok(Err(ReadError::Io(e))) => return Err(e.into()),
                Ok(Err(ReadError::LineTooLong)) => {
                    self.conn.say("* BAD", "Command line too long.");
                    continue;
                }
                Ok(Err(ReadError::LiteralTooBig(tag))) => {
                    if tag.is_empty() {
                        self.conn.say("* BYE", "Literal too large.");
                        return Ok(());
                    }
                    self.conn.say(&format!("{tag} NO"), "[TOOBIG] Message too large.");
                    continue;
                }
                Ok(Err(ReadError::Timeout)) => return Ok(()),
                Ok(Ok(c)) => c,
            };
            let Some((tag, name, off)) = proto::split_command(&cmd) else {
                // RFC 9051 7.1.3: untagged only when the command can't be told.
                let tag = proto::command_tag(&cmd).unwrap_or_else(|| "*".into());
                self.conn.say(&format!("{tag} BAD"), "Error in IMAP command received by server.");
                continue;
            };
            let mut parser = Parser::new(&cmd[off..]);
            let started = std::time::Instant::now();
            let peer = self.peer;
            let resp = {
                let fut = self.dispatch(&tag, &name, &mut parser);
                tokio::pin!(fut);
                match tokio::time::timeout(Duration::from_secs(10), &mut fut).await {
                    Ok(r) => r,
                    Err(_) => {
                        tracing::warn!("imap {name} from {peer} still running after 10s");
                        fut.await
                    }
                }
            };
            if started.elapsed() > Duration::from_secs(2) {
                tracing::warn!("imap {name} took {:?}", started.elapsed());
            }
            let resp = match resp {
                Ok(r) => r,
                Err(e) => {
                    tracing::warn!("imap {name} failed: {e:#}");
                    Resp::No("[SERVERBUG] Internal error occurred. Refer to server log for more information.".into())
                }
            };
            match resp {
                Resp::Ok(t) => self.conn.say(&format!("{tag} OK"), t),
                Resp::No(t) => self.conn.say(&format!("{tag} NO"), t),
                Resp::Bad(t) => self.conn.say(&format!("{tag} BAD"), t),
            }
            if self.pending_tls {
                self.pending_tls = false;
                self.upgrade_tls().await?;
            }
            if self.pending_compress {
                self.pending_compress = false;
                self.conn.flush().await?;
                let old = std::mem::replace(&mut self.conn, Conn::new(Stream::Duplex(tokio::io::duplex(1).0)));
                let language = old.language;
                self.conn = Conn::new(old.reader.into_inner().compress());
                self.conn.language = language;
                self.compressed = true;
            }
        }
    }

    async fn dispatch(&mut self, tag: &str, name: &str, p: &mut Parser<'_>) -> anyhow::Result<Resp> {
        // Commands parsed specially (they read further lines).
        match name {
            "AUTHENTICATE" => return self.authenticate(p).await,
            "IDLE" => {
                if self.account.is_none() {
                    return Ok(Resp::Bad("Not authenticated.".into()));
                }
                return self.idle().await;
            }
            "STARTTLS" => return self.starttls().await,
            _ => {}
        }
        let args = match p.args() {
            Ok(a) => a,
            Err(e) => return Ok(Resp::Bad(say!("Error in IMAP command {}: {}", name, e.0))),
        };
        self.tag = tag.to_string();
        if name == "SNOOZE" && !self.state.settings().imap.snooze {
            return Ok(Resp::Bad(say!("Unknown command {}.", name)));
        }
        if self.access == crate::auth::Access::Read {
            let sub = args.first().and_then(|a| a.as_atom()).map(|a| a.to_ascii_uppercase()).unwrap_or_default();
            let writes = matches!(name, "APPEND" | "CREATE" | "DELETE" | "RENAME" | "SUBSCRIBE" | "UNSUBSCRIBE" | "STORE" | "EXPUNGE" | "COPY" | "MOVE" | "REPLACE" | "SNOOZE" | "SETQUOTA")
                || (name == "UID" && matches!(sub.as_str(), "STORE" | "EXPUNGE" | "COPY" | "MOVE" | "REPLACE" | "SNOOZE"));
            if writes {
                return Ok(Resp::No("[NOPERM] This sign-in has read-only access.".into()));
            }
        }
        // A folder moved to another account keeps its id, but this session's
        // rights on it are gone: found out before the command, not after.
        if let Some(sel) = self.sel.as_ref().filter(|_| name != "LOGOUT" && self.state.settings().imap.move_between_accounts) {
            if self.state.db.mailbox_modseq_in(sel.mb.id, sel.mb.account_id).await?.is_none() {
                self.sync(false).await?;
                return Ok(Resp::No("[NONEXISTENT] Mailbox doesn't exist.".into()));
            }
        }
        let authed = self.account.is_some();
        let selected = self.sel.is_some();
        // RFC 9586 3: with UIDONLY, message sequence numbers are refused.
        if self.uidonly && selected && matches!(name, "FETCH" | "STORE" | "COPY" | "MOVE" | "SNOOZE" | "SEARCH" | "SORT" | "THREAD" | "CONVERT") {
            return Ok(Resp::Bad("[UIDREQUIRED] Use the UID form of this command.".into()));
        }
        let r = match name {
            "CAPABILITY" => {
                let c = self.capabilities();
                self.conn.push(&format!("* CAPABILITY {c}\r\n"));
                Resp::Ok("Capability completed.".into())
            }
            "NOOP" => Resp::Ok("NOOP completed.".into()),
            "LOGOUT" => {
                self.conn.say("* BYE", "Logging out");
                self.logout = true;
                return Ok(Resp::Ok("Logout completed.".into()));
            }
            "ID" => {
                self.conn.push("* ID (\"name\" \"Picacho Server\")\r\n");
                Resp::Ok("ID completed.".into())
            }
            "LOGIN" if !authed => self.login(&args).await?,
            "LOGIN" => Resp::Bad("Already logged in.".into()),
            "LANGUAGE" => self.language_cmd(&args),
            _ if !authed => Resp::Bad("Please log in first.".into()),
            "UNAUTHENTICATE" => {
                self.unauthenticate();
                return Ok(Resp::Ok("Unauthenticate completed.".into()));
            }
            "COMPARATOR" => self.comparator_cmd(&args),
            "RLIST" | "RLSUB" => {
                self.remote_list = true;
                let r = self.list(&args, name == "RLSUB").await;
                self.remote_list = false;
                r?
            }
            "ENABLE" => {
                let mut en = vec![];
                for a in &args {
                    match a.as_atom().map(|x| x.to_ascii_uppercase()).as_deref() {
                        Some("CONDSTORE") => {
                            self.enable_condstore();
                            en.push("CONDSTORE");
                        }
                        Some("QRESYNC") => {
                            self.enable_condstore();
                            self.qresync = true;
                            en.push("QRESYNC");
                        }
                        // RFC 6855 3: only before a mailbox is selected.
                        Some("UTF8=ACCEPT") if self.sel.is_none() => {
                            self.utf8 = true;
                            en.push("UTF8=ACCEPT");
                        }
                        Some("IMAP4REV2") if self.sel.is_none() => {
                            self.rev2 = true;
                            self.utf8 = true;
                            en.push("IMAP4rev2");
                        }
                        Some("UIDONLY") if self.sel.is_none() => {
                            self.uidonly = true;
                            en.push("UIDONLY");
                        }
                        Some("OBJECTID+") => {
                            self.objectid_plus = true;
                            en.push("OBJECTID+");
                        }
                        _ => {}
                    }
                }
                self.conn.push(&format!("* ENABLED {}\r\n", en.join(" ")).replace(" \r", "\r"));
                Resp::Ok("Enabled.".into())
            }
            "GETQUOTAROOT" | "GETQUOTA" | "SETQUOTA" => self.quota(name, &args).await?,
            "NAMESPACE" => {
                self.conn.push("* NAMESPACE ((\"\" \"/\")) ((\"Shared/\" \"/\")) NIL\r\n");
                Resp::Ok("Namespace completed.".into())
            }
            "SETACL" | "DELETEACL" | "GETACL" | "LISTRIGHTS" | "MYRIGHTS" => self.acl_cmd(name, &args).await?,
            "NOTIFY" => self.notify_cmd(&args).await?,
            "ESEARCH" => self.multisearch(&args).await?,
            "GETJMAPACCESS" => {
                // RFC 9698: where the same mail is over JMAP.
                let base = self.state.config.web.public_url.clone().filter(|u| u.starts_with("https://")).unwrap_or_else(|| format!("https://{}", self.state.hostname()));
                self.conn.push(&format!("* JMAPACCESS \"{}/.well-known/jmap\"\r\n", base.trim_end_matches('/')));
                Resp::Ok("GETJMAPACCESS completed.".into())
            }
            "GENURLAUTH" | "RESETKEY" | "URLFETCH" => self.urlauth_cmd(name, &args).await?,
            "CONVERSIONS" => self.conversions(&args),
            "GETMETADATA" => self.getmetadata(&args).await?,
            "SETMETADATA" => self.setmetadata(&args).await?,
            "COMPRESS" => {
                if self.compressed {
                    Resp::No("[COMPRESSIONACTIVE] Already compressing.".into())
                } else if !args.first().and_then(|a| a.as_atom()).is_some_and(|a| a.eq_ignore_ascii_case("DEFLATE")) {
                    Resp::Bad("Unknown compression algorithm.".into())
                } else if self.conn.buffered() > 0 {
                    Resp::Bad("Unexpected data after COMPRESS.".into())
                } else {
                    self.pending_compress = true;
                    Resp::Ok("DEFLATE active.".into())
                }
            }
            "SELECT" | "EXAMINE" => {
                let ro = name == "EXAMINE" || self.access == crate::auth::Access::Read;
                self.select(&args, ro).await?
            }
            "CREATE" => self.create(&args).await?,
            "DELETE" => self.delete(&args).await?,
            "RENAME" => self.rename(&args).await?,
            "SUBSCRIBE" | "UNSUBSCRIBE" => self.subscribe(&args, name == "SUBSCRIBE").await?,
            "LIST" => {
                let r = self.list(&args, false).await;
                self.remote_list = false;
                r?
            }
            "LSUB" => self.list(&args, true).await?,
            "STATUS" => self.status(&args).await?,
            "APPEND" => self.append(&args).await?,
            "CHECK" | "CLOSE" | "UNSELECT" | "EXPUNGE" | "SEARCH" | "FETCH" | "STORE" | "COPY" | "MOVE" | "UID" | "SORT"
            | "THREAD" | "REPLACE" | "SNOOZE" | "CANCELUPDATE" | "UIDBATCHES" | "CONVERT"
                if !selected =>
            {
                Resp::Bad("No mailbox selected.".into())
            }
            "CHECK" => Resp::Ok("Check completed.".into()),
            "CLOSE" => {
                let s = self.sel.take().unwrap();
                self.saved.clear();
                if !s.read_only {
                    let del: Vec<i64> =
                        s.view.iter().filter(|e| !e.expunged && has_flag(&e.flags, "\\Deleted")).map(|e| e.uid).collect();
                    self.expunge_uids(s.mb.id, s.mb.account_id, &del).await?;
                }
                return Ok(Resp::Ok("Close completed.".into()));
            }
            "UNSELECT" => {
                self.sel = None;
                self.saved.clear();
                return Ok(Resp::Ok("Unselect completed.".into()));
            }
            "EXPUNGE" => self.expunge(None).await?,
            "CANCELUPDATE" => self.cancel_update(&args),
            "UIDBATCHES" => self.uid_batches(&args),
            "CONVERT" => self.convert(&args, false).await?,
            "SEARCH" => self.search(&args, false).await?,
            "SORT" => self.sort(&args, false).await?,
            "THREAD" => self.thread(&args, false).await?,
            "FETCH" => self.fetch(&args, false).await?,
            "STORE" => self.store(&args, false).await?,
            "COPY" => self.copy(&args, false, false).await?,
            "MOVE" => self.copy(&args, false, true).await?,
            "SNOOZE" => self.snooze(&args, false).await?,
            "REPLACE" => self.replace(&args, false).await?,
            "UID" => {
                let sub = args.first().and_then(|a| a.as_atom()).map(|a| a.to_ascii_uppercase()).unwrap_or_default();
                let rest = args.get(1..).unwrap_or(&[]);
                match sub.as_str() {
                    "FETCH" => self.fetch(rest, true).await?,
                    "CONVERT" => self.convert(rest, true).await?,
                    "SEARCH" => self.search(rest, true).await?,
                    "SORT" => self.sort(rest, true).await?,
                    "THREAD" => self.thread(rest, true).await?,
                    "STORE" => self.store(rest, true).await?,
                    "COPY" => self.copy(rest, true, false).await?,
                    "MOVE" => self.copy(rest, true, true).await?,
                    "SNOOZE" if self.state.settings().imap.snooze => self.snooze(rest, true).await?,
                    "EXPUNGE" if rest.first().and_then(|a| a.as_atom()) == Some("$") => {
                        let mut uids: Vec<i64> = self.saved.iter().copied().collect();
                        uids.sort_unstable();
                        match SeqSet::parse(&seq::compress(&uids)) {
                            Some(set) => self.expunge(Some(set)).await?,
                            None => Resp::Ok("Expunge completed.".into()),
                        }
                    }
                    "EXPUNGE" => match rest.first().and_then(|a| a.as_atom()).and_then(SeqSet::parse) {
                        Some(set) => self.expunge(Some(set)).await?,
                        None => Resp::Bad("Invalid UID set.".into()),
                    },
                    "REPLACE" => self.replace(rest, true).await?,
                    _ => Resp::Bad("Unknown UID command.".into()),
                }
            }
            _ => Resp::Bad(say!("Unknown command {}.", name)),
        };
        if self.notify.is_some() {
            self.notify_others().await?;
        }
        // Report changes. Expunges may not be sent during FETCH, STORE or
        // SEARCH (sequence numbers would shift under the client).
        if let Some(sel) = self.sel.as_mut() {
            // A context's first update waits for the next command: before
            // this one's tagged OK it would read as part of its result.
            if sel.contexts.last_mut().is_some_and(|c| std::mem::take(&mut c.fresh)) {
                return Ok(r);
            }
            let allow_expunge = !matches!(name, "FETCH" | "STORE" | "SEARCH" | "SORT" | "THREAD" | "CONVERT");
            self.sync(allow_expunge).await?;
        }
        Ok(r)
    }

    // ---------------------------------------------------------------- auth

    async fn finish_login(&mut self, account: Account) -> anyhow::Result<Resp> {
        // LOGIN-REFERRALS (RFC 2221): an account served elsewhere.
        if let Some(url) = self.state.db.account_prefs(account.id).await?.get("imap_referral").and_then(|v| v.as_str()).filter(|u| !u.is_empty()) {
            return Ok(Resp::No(say!("[REFERRAL {}] This account is on another server.", url)));
        }
        let max = self.state.settings().limits.max_imap_sessions_per_user;
        {
            let mut c = self.state.imap_sessions.entry(account.id).or_insert(0);
            if *c >= max {
                return Ok(Resp::No("[LIMIT] Too many open sessions for this account.".into()));
            }
            *c += 1;
        }
        self.counted = Some(account.id);
        self.za = crate::za::session(account.id);
        self.login_at = std::time::Instant::now();
        let _ = self.state.db.touch_login(account.id).await;
        self.account = Some(account);
        let caps = self.capabilities();
        Ok(Resp::Ok(say!("[CAPABILITY {}] Logged in", caps)))
    }

    async fn check_login(&mut self, user: &str, pass: &str) -> anyhow::Result<Resp> {
        if !self.plaintext_ok() {
            return Ok(Resp::No("[PRIVACYREQUIRED] Plaintext authentication disallowed on non-secure connections.".into()));
        }
        match crate::auth::login_service(&self.state, user, pass, self.peer, crate::auth::Service::Imap).await {
            Ok((a, access)) => {
                self.access = access;
                self.finish_login(a).await
            }
            Err(crate::auth::AuthError::PasswordDisabled) => {
                Ok(Resp::No("[AUTHENTICATIONFAILED] Account passwords are turned off; use an app password or OAuth.".into()))
            }
            Err(crate::auth::AuthError::Banned) => {
                self.conn.say("* BYE", "Too many failed logins.");
                self.logout = true;
                Ok(Resp::No("[UNAVAILABLE] Try again later.".into()))
            }
            Err(crate::auth::AuthError::Disabled) => Ok(Resp::No("[AUTHORIZATIONFAILED] Account disabled.".into())),
            Err(crate::auth::AuthError::NotPermitted) => Ok(Resp::No("[AUTHORIZATIONFAILED] Not allowed to use this server.".into())),
            Err(crate::auth::AuthError::Internal) => Ok(Resp::No("[UNAVAILABLE] Sign-in is temporarily unavailable.".into())),
            Err(crate::auth::AuthError::ZeroAccess) => Ok(Resp::No("[AUTHORIZATIONFAILED] Pinal Mail is zero-access: use an app password from accounts.pinal.tech/account#privacy (Open mode), or the Picacho app.".into())),
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(300)).await;
                Ok(Resp::No("[AUTHENTICATIONFAILED] Authentication failed.".into()))
            }
        }
    }

    async fn login(&mut self, args: &[Arg]) -> anyhow::Result<Resp> {
        if args.len() != 2 {
            return Ok(Resp::Bad("LOGIN expects user and password.".into()));
        }
        let (Some(u), Some(p)) = (args[0].string(), args[1].string()) else {
            return Ok(Resp::Bad("Invalid credentials syntax.".into()));
        };
        self.check_login(&u, &p).await
    }

    async fn authenticate(&mut self, p: &mut Parser<'_>) -> anyhow::Result<Resp> {
        if self.account.is_some() {
            return Ok(Resp::Bad("Already logged in.".into()));
        }
        let args = match p.args() {
            Ok(a) => a,
            Err(_) => return Ok(Resp::Bad("Invalid AUTHENTICATE arguments.".into())),
        };
        let mech = args.first().and_then(|a| a.as_atom()).map(|m| m.to_ascii_uppercase()).unwrap_or_default();
        let initial = args.get(1).and_then(|a| a.string());
        if !self.plaintext_ok() {
            return Ok(Resp::No("[PRIVACYREQUIRED] Plaintext authentication disallowed on non-secure connections.".into()));
        }
        let b64 = base64::engine::general_purpose::STANDARD;
        match mech.as_str() {
            m if matches!(m, "GSSAPI" | "GS2-KRB5" | "GS2-KRB5-PLUS") && { let tls = self.tls(); crate::gssapi::exchange_for(&self.state, m, tls).is_some() } => {
                let tls = self.tls();
                let mut ex = match crate::gssapi::exchange_for(&self.state, m, tls) {
                    Some(Ok(x)) => x,
                    _ => return Ok(Resp::No("[UNAVAILABLE] Kerberos isn't available.".into())),
                };
                let mut input = match initial {
                    Some(i) if i == "=" => String::new(),
                    Some(i) => i,
                    None => match self.continuation("").await? {
                        Some(l) => l,
                        None => return Ok(Resp::Bad("Authentication aborted.".into())),
                    },
                };
                loop {
                    let Ok(raw) = b64.decode(input.trim()) else { return Ok(Resp::Bad("Invalid base64.".into())) };
                    match ex.step(&raw) {
                        Ok(crate::gssapi::Step::Continue(out)) => {
                            input = match self.continuation(&b64.encode(out)).await? {
                                Some(l) => l,
                                None => return Ok(Resp::Bad("Authentication aborted.".into())),
                            };
                        }
                        Ok(crate::gssapi::Step::Done { principal, authzid }) => {
                            return match crate::auth::kerberos_login(&self.state, &principal, &authzid, crate::auth::Service::Imap).await {
                                Ok(a) => {
                                    self.state.event("info", "auth", &format!("imap kerberos login {principal} as {} from {}", a.email, self.peer));
                                    self.access = crate::auth::Access::Write;
                                    self.finish_login(a).await
                                }
                                Err(crate::auth::AuthError::ZeroAccess) => Ok(Resp::No("[AUTHORIZATIONFAILED] Pinal Mail is zero-access: use an app password from accounts.pinal.tech/account#privacy (Open mode), or the Picacho app.".into())),
                                Err(_) => Ok(Resp::No("[AUTHORIZATIONFAILED] This Kerberos principal has no mailbox here.".into())),
                            };
                        }
                        Err(e) => {
                            tracing::debug!("gssapi: {e:#}");
                            crate::metrics::AUTH_FAILURES.inc();
                            return Ok(Resp::No("[AUTHENTICATIONFAILED] Kerberos authentication failed.".into()));
                        }
                    }
                }
            }
            m if m.starts_with("SCRAM-") && { let tls = self.tls(); self.scram.mech(&self.state, m, tls).is_some() } => {
                let tls = self.tls();
                let mech = self.scram.mech(&self.state, m, tls).expect("checked");
                let data = match initial {
                    Some(i) if i == "=" => String::new(),
                    Some(i) => i,
                    None => match self.continuation("").await? {
                        Some(l) => l,
                        None => return Ok(Resp::Bad("Authentication aborted.".into())),
                    },
                };
                let Ok(raw) = b64.decode(data.trim()) else { return Ok(Resp::Bad("Invalid base64.".into())) };
                let (ex, first) = match crate::scram::Exchange::start(&self.state, mech, self.conn.stream(), &raw, crate::auth::Service::Imap, self.peer).await {
                    Ok(x) => x,
                    Err(e) => return Ok(Resp::No(say!("[AUTHENTICATIONFAILED] {}.", Text::from(e)))),
                };
                let Some(fin) = self.continuation(&b64.encode(first)).await? else { return Ok(Resp::Bad("Authentication aborted.".into())) };
                let Ok(fin) = b64.decode(fin.trim()) else { return Ok(Resp::Bad("Invalid base64.".into())) };
                match ex.finish(&self.state, &fin).await {
                    Ok(done) => {
                        // RFC 9051 6.2.2: the server's proof as a last challenge.
                        let Some(empty) = self.continuation(&b64.encode(done.server_final.as_bytes())).await? else {
                            return Ok(Resp::Bad("Authentication aborted.".into()));
                        };
                        if !empty.trim().is_empty() {
                            return Ok(Resp::Bad("Expected an empty response.".into()));
                        }
                        self.access = done.access;
                        self.finish_login(done.account).await
                    }
                    Err(crate::auth::AuthError::ZeroAccess) => Ok(Resp::No("[AUTHORIZATIONFAILED] Pinal Mail is zero-access: use an app password from accounts.pinal.tech/account#privacy (Open mode), or the Picacho app.".into())),
                    Err(crate::auth::AuthError::Banned) => {
                        self.conn.say("* BYE", "Too many failed logins.");
                        self.logout = true;
                        Ok(Resp::No("[UNAVAILABLE] Try again later.".into()))
                    }
                    Err(_) => {
                        tokio::time::sleep(Duration::from_millis(300)).await;
                        Ok(Resp::No("[AUTHENTICATIONFAILED] Authentication failed.".into()))
                    }
                }
            }
            "EXTERNAL" if self.external_ok() => {
                let data = match initial {
                    Some(i) if i == "=" => String::new(),
                    Some(i) => i,
                    None => match self.continuation("").await? {
                        Some(l) => l,
                        None => return Ok(Resp::Bad("Authentication aborted.".into())),
                    },
                };
                let Some(authz) = b64.decode(data.trim()).ok().and_then(|r| crate::external::authzid(&r)) else {
                    return Ok(Resp::Bad("Invalid authorization identity.".into()));
                };
                let der = self.conn.stream().peer_cert().unwrap_or_default();
                match crate::external::login(&self.state, &der, &authz, crate::auth::Service::Imap).await {
                    Ok(a) => {
                        self.state.event("info", "auth", &format!("imap certificate login {} from {}", a.email, self.peer));
                        self.access = crate::auth::Access::Write;
                        self.finish_login(a).await
                    }
                    Err(crate::auth::AuthError::ZeroAccess) => Ok(Resp::No("[AUTHORIZATIONFAILED] Pinal Mail is zero-access: use an app password from accounts.pinal.tech/account#privacy (Open mode), or the Picacho app.".into())),
                    Err(_) => {
                        crate::metrics::AUTH_FAILURES.inc();
                        Ok(Resp::No("[AUTHENTICATIONFAILED] This certificate doesn't name a mailbox here.".into()))
                    }
                }
            }
            "PLAIN" => {
                let data = match initial {
                    Some(i) if i == "=" => String::new(),
                    Some(i) => i,
                    None => match self.continuation("").await? {
                        Some(l) => l,
                        None => return Ok(Resp::Bad("Authentication aborted.".into())),
                    },
                };
                let Ok(raw) = b64.decode(data.trim()) else {
                    return Ok(Resp::Bad("Invalid base64.".into()));
                };
                let parts: Vec<&[u8]> = raw.split(|c| *c == 0).collect();
                if parts.len() != 3 {
                    return Ok(Resp::Bad("Invalid PLAIN response.".into()));
                }
                let (authz, user, pass) = (
                    String::from_utf8_lossy(parts[0]).to_string(),
                    String::from_utf8_lossy(parts[1]).to_string(),
                    String::from_utf8_lossy(parts[2]).to_string(),
                );
                if !authz.is_empty() && !authz.eq_ignore_ascii_case(&user) {
                    return Ok(Resp::No("[AUTHORIZATIONFAILED] Authorization identity not permitted.".into()));
                }
                self.check_login(&user, &pass).await
            }
            "LOGIN" => {
                let user = match initial {
                    Some(i) => i,
                    None => match self.continuation("VXNlcm5hbWU6").await? {
                        Some(l) => l,
                        None => return Ok(Resp::Bad("Authentication aborted.".into())),
                    },
                };
                let Some(pass) = self.continuation("UGFzc3dvcmQ6").await? else {
                    return Ok(Resp::Bad("Authentication aborted.".into()));
                };
                let (Ok(u), Ok(p)) = (b64.decode(user.trim()), b64.decode(pass.trim())) else {
                    return Ok(Resp::Bad("Invalid base64.".into()));
                };
                self.check_login(&String::from_utf8_lossy(&u), &String::from_utf8_lossy(&p)).await
            }
            "XOAUTH2" | "OAUTHBEARER" => {
                let data = match initial {
                    Some(i) => i,
                    None => match self.continuation("").await? {
                        Some(l) => l,
                        None => return Ok(Resp::Bad("Authentication aborted.".into())),
                    },
                };
                let Ok(raw) = b64.decode(data.trim()) else {
                    return Ok(Resp::Bad("Invalid base64.".into()));
                };
                let Some((user, token)) = crate::resource::open_clients::credentials(&self.state, &mech, &raw).await else {
                    return Ok(Resp::Bad("Invalid OAuth response.".into()));
                };
                let r = self.check_login(&user, &token).await?;
                if matches!(r, Resp::No(_)) {
                    // RFC 7628: send the error as a challenge; the client answers with an empty line.
                    let err = crate::resource::open_clients::failure(&self.state, &mech)
                        .unwrap_or_else(|| base64::engine::general_purpose::STANDARD.encode(br#"{"status":"invalid_token","scope":"imap"}"#));
                    let _ = self.continuation(&err).await?;
                }
                Ok(r)
            }
            _ => Ok(Resp::No("Unsupported authentication mechanism.".into())),
        }
    }

    async fn continuation(&mut self, prompt: &str) -> anyhow::Result<Option<String>> {
        self.conn.push(&format!("+ {prompt}\r\n"));
        self.conn.flush().await?;
        let line = match self.conn.read_line(16 * 1024).await {
            Ok(l) => l,
            Err(ReadError::Io(e)) => return Err(e.into()),
            Err(_) => return Ok(None),
        };
        let s = String::from_utf8_lossy(&line).to_string();
        if s.trim() == "*" {
            return Ok(None);
        }
        Ok(Some(s))
    }

    async fn starttls(&mut self) -> anyhow::Result<Resp> {
        if self.tls() {
            return Ok(Resp::Bad("TLS is already active.".into()));
        }
        if self.account.is_some() {
            return Ok(Resp::Bad("STARTTLS not allowed after login.".into()));
        }
        if self.conn.buffered() > 0 {
            // Pipelined plaintext after STARTTLS would be an injection vector.
            self.logout = true;
            return Ok(Resp::Bad("Unexpected data after STARTTLS.".into()));
        }
        // The handshake starts after the tagged OK is written (see `run`).
        self.pending_tls = true;
        Ok(Resp::Ok("Begin TLS negotiation now.".into()))
    }

    async fn upgrade_tls(&mut self) -> anyhow::Result<()> {
        self.conn.flush().await?;
        let old = std::mem::replace(&mut self.conn, Conn::new(Stream::Duplex(tokio::io::duplex(1).0)));
        let language = old.language;
        let stream = old.reader.into_inner();
        let tls = tokio::time::timeout(Duration::from_secs(30), stream.upgrade(&self.state.tls.mail_acceptor)).await??;
        self.conn = Conn::new(tls);
        self.conn.language = language;
        Ok(())
    }

    // ------------------------------------------------------------- session

    /// Zero-access: the account's sessions were ended after this one began.
    fn revoked(&self) -> bool {
        self.account.as_ref().is_some_and(|a| crate::za::kicked_since(&self.state, a.id, self.login_at))
    }

    /// LANGUAGE (RFC 5255 3.2): list the languages, or pick one.
    fn language_cmd(&mut self, args: &[Arg]) -> Resp {
        if args.is_empty() {
            self.conn.push(&format!("* LANGUAGE ({})\r\n", lang::LANGUAGES.join(" ")));
            return Resp::Ok("Supported languages.".into());
        }
        for a in args {
            let Some(tag) = a.string() else { return Resp::Bad("Invalid language tag.".into()) };
            if let Some(l) = lang::pick(&tag) {
                self.conn.language = l;
                self.conn.push(&format!("* LANGUAGE ({l})\r\n"));
                return Resp::Ok("Language changed.".into());
            }
        }
        Resp::No("Unsupported language.".into())
    }

    /// COMPARATOR (RFC 5255 4.7): show the active comparator, or pick the
    /// first supported one of those named.
    fn comparator_cmd(&mut self, args: &[Arg]) -> Resp {
        if args.is_empty() {
            let c = self.comparator.unwrap_or(search::Comparator::UnicodeCasemap);
            self.conn.push(&format!("* COMPARATOR \"{}\"\r\n", c.name()));
            return Resp::Ok("Comparator completed.".into());
        }
        for a in args {
            let Some(name) = a.string() else { return Resp::Bad("Invalid comparator name.".into()) };
            if name.eq_ignore_ascii_case("default") {
                self.comparator = None;
                self.conn.push("* COMPARATOR \"i;unicode-casemap\"\r\n");
                return Resp::Ok("Comparator changed.".into());
            }
            if let Some(c) = search::Comparator::find(&name) {
                self.comparator = Some(c);
                // Patterns matching several comparators list them all.
                let all: Vec<String> = search::Comparator::ALL.iter().filter(|x| list_match(name.to_ascii_lowercase().as_bytes(), x.name().as_bytes())).map(|x| format!("\"{}\"", x.name())).collect();
                let extra = if all.len() > 1 { format!(" ({})", all.join(" ")) } else { String::new() };
                self.conn.push(&format!("* COMPARATOR \"{}\"{extra}\r\n", c.name()));
                return Resp::Ok("Comparator changed.".into());
            }
        }
        Resp::No("[BADCOMPARATOR] None of these comparators is supported.".into())
    }

    /// UNAUTHENTICATE (RFC 8437): back to the not-authenticated state on
    /// the same connection, forgetting everything the sign-in set up.
    fn unauthenticate(&mut self) {
        self.sel = None;
        self.saved.clear();
        if let Some(id) = self.counted.take() {
            if let Some(mut c) = self.state.imap_sessions.get_mut(&id) {
                *c = c.saturating_sub(1);
            }
        }
        self.account = None;
        self.za = None;
        self.access = crate::auth::Access::Write;
        self.condstore = false;
        self.qresync = false;
        self.rev2 = false;
        self.utf8 = false;
        self.uidonly = false;
        self.objectid_plus = false;
        self.notify = None;
        self.notify_rx = None;
        self.comparator = None;
    }

    /// MAILBOX-REFERRALS (RFC 2193): (stored name, IMAP URL) of the
    /// account's mailboxes kept on other servers.
    async fn mailbox_referrals(&self) -> anyhow::Result<Vec<(String, String)>> {
        let prefs = self.state.db.account_prefs(self.account_id()).await?;
        let mut out: Vec<(String, String)> = prefs
            .get("mailbox_referrals")
            .and_then(|v| v.as_object())
            .map(|o| o.iter().filter_map(|(k, v)| Some((normalize_mailbox(k), v.as_str()?.to_string()))).collect())
            .unwrap_or_default();
        out.sort();
        Ok(out)
    }

    /// The referral for a mailbox (or one of its parents) on another server.
    async fn referral_for(&self, name: &str) -> anyhow::Result<Option<String>> {
        for (n, url) in self.mailbox_referrals().await? {
            if n == name {
                return Ok(Some(url));
            }
            if let Some(rest) = name.strip_prefix(&format!("{n}{DELIM}")) {
                return Ok(Some(format!("{}/{}", url.trim_end_matches('/'), rest)));
            }
        }
        Ok(None)
    }

    /// MESSAGELIMIT/SAVELIMIT (RFC 9738): at most so many messages per
    /// command. UID commands do the highest UIDs and say the lowest they
    /// reached (the client asks again below it); others are refused.
    fn apply_limit(&self, idx: &mut Vec<usize>, uid: bool, saving: bool) -> Result<String, Resp> {
        let l = &self.state.config.limits;
        let lim = match (l.imap_message_limit, if saving { l.imap_save_limit } else { 0 }) {
            (0, 0) => return Ok(String::new()),
            (0, s) => s,
            (m, 0) => m,
            (m, s) => m.min(s),
        };
        if idx.len() <= lim {
            return Ok(String::new());
        }
        if !uid {
            return Err(Resp::No(say!("[MESSAGELIMIT {}] Too many messages in one command; ask for fewer.", lim)));
        }
        let cut = idx.len() - lim;
        idx.drain(..cut);
        let sel = self.sel.as_ref().unwrap();
        Ok(format!("[MESSAGELIMIT {lim} {}] ", sel.view[idx[0]].uid))
    }

    /// FILTERS (RFC 5466): replace `FILTER <name>` in search criteria by
    /// the criteria kept in `/private/filters/values/<name>` (or the shared
    /// one), parsed as search keys.
    async fn expand_filters(&self, args: &[Arg], depth: usize) -> Result<Vec<Arg>, Resp> {
        let mut out = Vec::with_capacity(args.len());
        let mut i = 0;
        while i < args.len() {
            match &args[i] {
                Arg::Atom(a) if a.eq_ignore_ascii_case("FILTER") => {
                    let Some(name) = args.get(i + 1).and_then(|a| a.string()) else { return Err(Resp::Bad("FILTER needs a name.".into())) };
                    if depth > 4 {
                        return Err(Resp::No("[UNDEFINED-FILTER] Filters nest too deep.".into()));
                    }
                    let me = self.account_id();
                    let rel = format!("/filters/values/{name}");
                    let found = self
                        .state
                        .db
                        .metadata(0, &[me, 0])
                        .await
                        .map_err(|_| Resp::No("[SERVERBUG] Filters unavailable.".into()))?
                        .into_iter()
                        .filter(|(_, n, _)| n.eq_ignore_ascii_case(&rel))
                        .min_by_key(|(o, _, _)| if *o == me { 0 } else { 1 })
                        .map(|x| x.2);
                    let Some(value) = found else {
                        let mut q = String::new();
                        crate::mime::imap_string(&mut q, name.as_bytes());
                        return Err(Resp::No(say!("[UNDEFINED-FILTER {}] No such filter.", q)));
                    };
                    let mut p = Parser::new(&value);
                    let mut inner = vec![];
                    while !p.at_end() {
                        p.opt_sp();
                        if p.at_end() {
                            break;
                        }
                        inner.push(p.arg().map_err(|e| Resp::Bad(say!("Filter {} is invalid: {}", &name, e.0)))?);
                    }
                    let inner = Box::pin(self.expand_filters(&inner, depth + 1)).await?;
                    out.push(Arg::List(inner));
                    i += 2;
                }
                Arg::List(l) => {
                    out.push(Arg::List(Box::pin(self.expand_filters(l, depth)).await?));
                    i += 1;
                }
                a => {
                    out.push(a.clone());
                    i += 1;
                }
            }
        }
        Ok(out)
    }

    // ------------------------------------------------------------- mailbox
    // ------------------------------------------------------------- mailbox

    /// How often long commands report progress (INPROGRESS).
    fn progress_every(&self) -> Duration {
        Duration::from_millis(self.state.config.limits.imap_progress_ms)
    }

    fn account_id(&self) -> i64 {
        self.account.as_ref().map(|a| a.id).unwrap_or(0)
    }

    fn mailbox_arg(&self, arg: Option<&Arg>) -> Option<String> {
        let raw = arg?.string()?;
        Some(normalize_mailbox(self.stored_name(&raw).trim_end_matches(DELIM)))
    }

    /// A mailbox name as the client sent it, in the stored form (modified
    /// UTF-7). UTF-8 sessions send UTF-8; others already send modified UTF-7.
    fn stored_name(&self, name: &str) -> String {
        if self.utf8 {
            utf7::encode(name)
        } else {
            name.to_string()
        }
    }

    /// A stored mailbox name as this session shows it, quoted or literal.
    fn name_out(&self, out: &mut String, name: &str) {
        if !self.utf8 {
            crate::mime::imap_string(out, name.as_bytes());
            return;
        }
        // UTF-8 sessions get UTF-8 names quoted (RFC 6855 3, RFC 9051 4.3).
        let shown = utf7::decode(name).unwrap_or_else(|| name.to_string());
        if shown.len() <= 1024 && !shown.chars().any(|c| c.is_control()) {
            out.push('"');
            for c in shown.chars() {
                if c == '"' || c == '\\' {
                    out.push('\\');
                }
                out.push(c);
            }
            out.push('"');
        } else {
            crate::mime::imap_string(out, shown.as_bytes());
        }
    }

    fn enable_condstore(&mut self) {
        if !self.condstore {
            self.condstore = true;
            if let Some(sel) = &self.sel {
                self.conn.say("* OK", say!("[HIGHESTMODSEQ {}] Highest", sel.modseq));
            }
        }
    }

    async fn select(&mut self, args: &[Arg], read_only: bool) -> anyhow::Result<Resp> {
        let had = self.sel.take().is_some();
        self.saved.clear();
        if had && self.qresync {
            self.conn.say("* OK", "[CLOSED] Previous mailbox closed.");
        }
        let Some(name) = self.mailbox_arg(args.first()) else {
            return Ok(Resp::Bad("Invalid mailbox name.".into()));
        };
        let mut qr: Option<(i64, i64, Option<SeqSet>)> = None;
        let mut by_id = None;
        match args.get(1) {
            None => {}
            Some(Arg::List(params)) => {
                let mut i = 0;
                while i < params.len() {
                    match params[i].as_atom().map(|a| a.to_ascii_uppercase()).as_deref() {
                        Some("CONDSTORE") => self.condstore = true,
                        Some("QRESYNC") => {
                            if !self.qresync {
                                return Ok(Resp::Bad("QRESYNC isn't enabled.".into()));
                            }
                            let Some(Arg::List(q)) = params.get(i + 1) else {
                                return Ok(Resp::Bad("Invalid QRESYNC parameters.".into()));
                            };
                            i += 1;
                            let num = |a: Option<&Arg>| a.and_then(|x| x.as_atom()).and_then(|x| x.parse::<i64>().ok());
                            let (Some(v), Some(m)) = (num(q.first()), num(q.get(1))) else {
                                return Ok(Resp::Bad("Invalid QRESYNC parameters.".into()));
                            };
                            let known = q.get(2).and_then(|a| a.as_atom()).and_then(SeqSet::parse);
                            qr = Some((v, m, known));
                        }
                        Some("OBJECTID") => {
                            self.activate_objectid();
                            if let Some(Arg::List(pairs)) = params.get(i + 1) {
                                i += 1;
                                let Some(wanted) = objectid::Wanted::parse(pairs) else {
                                    return Ok(Resp::Bad("Invalid OBJECTID parameters.".into()));
                                };
                                by_id = self.mailbox_by_objectid(&wanted).await?;
                            }
                        }
                        _ => return Ok(Resp::Bad("Unknown SELECT parameter.".into())),
                    }
                    i += 1;
                }
            }
            Some(_) => return Ok(Resp::Bad("Invalid SELECT parameters.".into())),
        }
        let found = match by_id {
            Some(found) => Some(found),
            None => self.resolve_mb(&name).await?,
        };
        let Some((mb, rights)) = found else {
            if let Some(url) = self.referral_for(&name).await? {
                return Ok(Resp::No(say!("[REFERRAL {}] This mailbox is on another server.", url)));
            }
            return Ok(Resp::No("[NONEXISTENT] Mailbox doesn't exist.".into()));
        };
        if !rights.contains('r') {
            return Ok(Resp::No("[NOPERM] You may not read this mailbox.".into()));
        }
        let read_only = read_only || !rights.chars().any(|c| "wsite".contains(c));
        let shown_name = mb.name.clone();
        let rx = self.state.hub.subscribe(mb.id);
        let modseq = self.state.db.mailbox_modseq(mb.id).await?.unwrap_or(0);
        let rows = self.state.db.view(mb.id).await?;
        let mark = if read_only { mb.recent_uid } else { self.state.db.claim_recent(mb.id).await? };
        // IMAP4rev2 has no \Recent (RFC 9051 appendix E).
        let recent: HashSet<i64> = if self.rev2 { HashSet::new() } else { rows.iter().filter(|r| r.uid > mark).map(|r| r.uid).collect() };
        let mut mb = self.state.db.mailbox_by_id(mb.id).await?.unwrap_or(mb);
        mb.name = shown_name;
        let keywords = Self::merge_keywords(mb.keywords.split_whitespace().map(String::from).collect(), &rows);
        let view: Vec<Entry> =
            rows.into_iter().map(|r| Entry { uid: r.uid, flags: r.flags, expunged: false, modseq: r.modseq }).collect();
        let first_unseen = view.iter().position(|e| !has_flag(&e.flags, "\\Seen"));
        let flags = Self::flag_list(&keywords);
        self.conn.push(&format!("* FLAGS ({flags})\r\n"));
        if read_only {
            self.conn.say("* OK", "[PERMANENTFLAGS ()] Read-only mailbox.");
        } else {
            self.conn.say("* OK", say!("[PERMANENTFLAGS ({} \\*)] Flags permitted.", flags));
        }
        if self.rev2 {
            // RFC 9051 6.3.2: the selected mailbox's LIST line, no RECENT or UNSEEN.
            let mut l = String::from("* LIST () \"/\" ");
            self.name_out(&mut l, &mb.name);
            if self.objectid_plus {
                l.push_str(&format!(" ({})", objectid::list_item(Some((mb.id, mb.account_id)))));
            }
            self.conn.push(&format!("* {} EXISTS\r\n{l}\r\n", view.len()));
        } else {
            self.conn.push(&format!("* {} EXISTS\r\n* {} RECENT\r\n", view.len(), recent.len()));
            if let Some(i) = first_unseen.filter(|_| !self.uidonly) {
                self.conn.say("* OK", say!("[UNSEEN {}] First unseen.", i + 1));
            }
        }
        self.conn.say("* OK", say!("[UIDVALIDITY {}] UIDs valid", mb.uidvalidity));
        self.conn.say("* OK", say!("[UIDNEXT {}] Predicted next UID", mb.uidnext));
        self.conn.say("* OK", say!("[HIGHESTMODSEQ {}] Highest", modseq));
        let code = self.mailbox_code(mb.id, mb.account_id);
        self.conn.say("* OK", say!("[{}] Ok", code));
        let (validity, uidnext) = (mb.uidvalidity, mb.uidnext);
        let mb_id = mb.id;
        self.sel = Some(Selected { mb, read_only, view, modseq, rx, recent, keywords, rights, contexts: vec![], batches: Default::default(), converted: Default::default() });
        if let Some((v, m, known)) = qr {
            if v == validity {
                let mut vanished = self.state.db.vanished_since(mb_id, m).await?;
                if let Some(k) = &known {
                    vanished.retain(|u| k.contains(*u, uidnext - 1));
                }
                if !vanished.is_empty() {
                    self.conn.push(&format!("* VANISHED (EARLIER) {}\r\n", seq::compress(&vanished)));
                }
                let sel = self.sel.as_ref().unwrap();
                let mut lines = vec![];
                for (i, e) in sel.view.iter().enumerate() {
                    if e.modseq > m {
                        let f = Self::fmt_flags(&e.flags, sel.recent.contains(&e.uid));
                        lines.push(if self.uidonly {
                            format!("* {} UIDFETCH (FLAGS ({f}) MODSEQ ({}))\r\n", e.uid, e.modseq)
                        } else {
                            format!("* {} FETCH (UID {} FLAGS ({f}) MODSEQ ({}))\r\n", i + 1, e.uid, e.modseq)
                        });
                    }
                }
                for l in lines {
                    self.conn.push(&l);
                }
            }
        }
        Ok(Resp::Ok(if read_only {
            "[READ-ONLY] Examine completed.".into()
        } else {
            "[READ-WRITE] Select completed.".into()
        }))
    }

    /// Mailbox keywords plus any keyword present on a message, so FLAGS is
    /// always announced before a FETCH that uses a new keyword.
    fn merge_keywords(mut kws: Vec<String>, rows: &[crate::db::ViewRow]) -> Vec<String> {
        for r in rows {
            for f in r.flags.split_whitespace() {
                if !f.starts_with('\\') && !kws.iter().any(|k| k.eq_ignore_ascii_case(f)) {
                    kws.push(f.to_string());
                }
            }
        }
        kws
    }

    fn flag_list(keywords: &[String]) -> String {
        let mut v: Vec<String> = SYSTEM_FLAGS.iter().map(|s| s.to_string()).collect();
        v.extend(keywords.iter().cloned());
        v.join(" ")
    }

    async fn create(&mut self, args: &[Arg]) -> anyhow::Result<Resp> {
        let Some(name) = self.mailbox_arg(args.first()) else {
            return Ok(Resp::Bad("Invalid mailbox name.".into()));
        };
        if !valid_mailbox_name(&name) {
            return Ok(Resp::No("Invalid mailbox name.".into()));
        }
        let mut special = String::new();
        if let Some(Arg::List(opts)) = args.get(1) {
            if opts.first().and_then(|a| a.as_atom()).is_some_and(|a| a.eq_ignore_ascii_case("USE")) {
                if let Some(Arg::List(uses)) = opts.get(1) {
                    const ALLOWED: [&str; 9] = ["\\All", "\\Archive", "\\Drafts", "\\Flagged", "\\Junk", "\\Memos", "\\Sent", "\\Snoozed", "\\Trash"];
                    for u in uses {
                        let u = u.as_atom().unwrap_or("");
                        match ALLOWED.iter().find(|a| a.eq_ignore_ascii_case(u)) {
                            Some(a) if special.is_empty() => special = a.to_string(),
                            Some(_) => return Ok(Resp::No("[USEATTR] Only one special use per mailbox.".into())),
                            None => return Ok(Resp::No("[USEATTR] Unsupported special use.".into())),
                        }
                    }
                }
            } else {
                return Ok(Resp::Bad("Unknown CREATE parameter.".into()));
            }
        }
        let name = match self.place(&name).await? {
            Place::Own(n) => n,
            Place::Theirs(t) => return self.create_theirs(&t, &special).await,
            Place::Nowhere => return Ok(Resp::No("[NOPERM] You may not create folders there.".into())),
        };
        let acc = self.account_id();
        if self.state.db.mailbox(acc, &name).await?.is_some() {
            return Ok(Resp::No("[ALREADYEXISTS] Mailbox already exists.".into()));
        }
        let parts: Vec<&str> = name.split(DELIM).collect();
        for i in 1..parts.len() {
            let parent = parts[..i].join(&DELIM.to_string());
            if self.state.db.mailbox(acc, &parent).await?.is_none() {
                self.create_own(&parent, "").await?;
            }
        }
        let id = self.create_own(&name, &special).await?;
        Ok(Resp::Ok(say!("[{}] Create completed.", self.mailbox_code(id, acc))))
    }

    async fn delete(&mut self, args: &[Arg]) -> anyhow::Result<Resp> {
        let Some(name) = self.mailbox_arg(args.first()) else {
            return Ok(Resp::Bad("Invalid mailbox name.".into()));
        };
        let (name, shared) = match self.place(&name).await? {
            Place::Own(n) => (n, None),
            Place::Theirs(t) => (name, self.deletable(&t).await?),
            Place::Nowhere => (name, None),
        };
        let mb = match shared {
            Some(Ok(mb)) => mb,
            Some(Err(r)) => return Ok(r),
            None => {
                if name == "INBOX" {
                    return Ok(Resp::No("INBOX can't be deleted.".into()));
                }
                let acc = self.account_id();
                let Some(mb) = self.state.db.mailbox(acc, &name).await? else {
                    return Ok(Resp::No("[NONEXISTENT] Mailbox doesn't exist.".into()));
                };
                let prefix = format!("{name}{DELIM}");
                if self.state.db.list_mailboxes(acc).await?.iter().any(|m| m.name.starts_with(&prefix)) {
                    return Ok(Resp::No("[INUSE] Mailbox has children, delete them first.".into()));
                }
                mb
            }
        };
        if self.sel.as_ref().is_some_and(|s| s.mb.id == mb.id) {
            self.sel = None;
        }
        let (blobs, freed) = self.state.db.delete_mailbox(mb.id).await?;
        self.state.db.add_usage(mb.account_id, -freed).await?;
        self.state.hub.notify(mb.id);
        self.state.blobs.delete_all(&blobs).await;
        if mb.account_id != self.account_id() {
            self.folder_event("deleted", mb.id, mb.account_id);
        }
        Ok(Resp::Ok("Delete completed.".into()))
    }

    async fn rename(&mut self, args: &[Arg]) -> anyhow::Result<Resp> {
        let (Some(from), Some(to)) = (self.mailbox_arg(args.first()), self.mailbox_arg(args.get(1))) else {
            return Ok(Resp::Bad("Invalid mailbox name.".into()));
        };
        if !valid_mailbox_name(&to) {
            return Ok(Resp::No("Invalid mailbox name.".into()));
        }
        let target = self.place(&to).await?;
        let from = match self.place(&from).await? {
            Place::Own(n) => n,
            Place::Theirs(t) if t.sees() => {
                return match target {
                    Place::Theirs(to) if to.owner.id == t.owner.id => self.rename_theirs(&t, &to).await,
                    elsewhere => self.rename_across(t.owner.id, &t.name, elsewhere).await,
                }
            }
            Place::Theirs(_) | Place::Nowhere => from,
        };
        let acc = self.account_id();
        let Some(src) = self.state.db.mailbox(acc, &from).await? else {
            return Ok(Resp::No("[NONEXISTENT] Mailbox doesn't exist.".into()));
        };
        let to = match target {
            Place::Own(n) => n,
            elsewhere => return self.rename_across(acc, &from, elsewhere).await,
        };
        if self.state.db.mailbox(acc, &to).await?.is_some() {
            return Ok(Resp::No("[ALREADYEXISTS] Target mailbox already exists.".into()));
        }
        if to.starts_with(&format!("{from}{DELIM}")) {
            return Ok(Resp::No("Can't move a mailbox under itself.".into()));
        }
        let parts: Vec<&str> = to.split(DELIM).collect();
        for i in 1..parts.len() {
            let parent = parts[..i].join(&DELIM.to_string());
            if self.state.db.mailbox(acc, &parent).await?.is_none() {
                self.create_own(&parent, "").await?;
            }
        }
        let mut renamed = src.id;
        if from == "INBOX" {
            // Moving INBOX moves its messages and leaves INBOX empty. They
            // aren't shared with whoever the new parent is (RFC 4314 §4:
            // RENAME doesn't change who sees them).
            let dst = self.state.db.create_mailbox(acc, &to, "").await?;
            renamed = dst;
            let uids: Vec<i64> = self.state.db.view(src.id).await?.iter().map(|r| r.uid).collect();
            self.state.db.copy_messages(src.id, &uids, dst).await?;
            // Zero-access, Open mode: resealed to the new mailbox's key.
            crate::za::reseal_soon(&self.state, acc, crate::za::Scope::Mailbox(dst));
            let (_, blobs, _) = self.state.db.expunge(src.id, &uids).await?;
            self.state.blobs.delete_all(&blobs).await;
            self.state.hub.notify(src.id);
        } else {
            self.state.db.rename_mailbox(acc, &from, &to, DELIM).await?;
            self.state.hub.notify(src.id);
        }
        if self.objectid_plus {
            return Ok(Resp::Ok(say!("[{}] Rename completed.", self.mailbox_code(renamed, acc))));
        }
        Ok(Resp::Ok("Rename completed.".into()))
    }

    async fn subscribe(&mut self, args: &[Arg], sub: bool) -> anyhow::Result<Resp> {
        let Some(name) = self.mailbox_arg(args.first()) else {
            return Ok(Resp::Bad("Invalid mailbox name.".into()));
        };
        let acc = self.account_id();
        if sub {
            if !valid_mailbox_name(&name) {
                return Ok(Resp::No("Invalid mailbox name.".into()));
            }
            self.state.db.subscribe(acc, &name).await?;
            Ok(Resp::Ok("Subscribe completed.".into()))
        } else {
            self.state.db.unsubscribe(acc, &name).await?;
            Ok(Resp::Ok("Unsubscribe completed.".into()))
        }
    }

    async fn list(&mut self, args: &[Arg], lsub: bool) -> anyhow::Result<Resp> {
        let mut i = 0;
        let (mut sel_subscribed, mut recursive, mut sel_special, mut any_sel) = (lsub, false, false, false);
        if !lsub {
            if let Some(Arg::List(opts)) = args.first() {
                i = 1;
                for o in opts {
                    match o.as_atom().map(|a| a.to_ascii_uppercase()).as_deref() {
                        Some("SUBSCRIBED") => {
                            sel_subscribed = true;
                            any_sel = true;
                        }
                        Some("SPECIAL-USE") => {
                            sel_special = true;
                            any_sel = true;
                        }
                        Some("REMOTE") => self.remote_list = true,
                        Some("RECURSIVEMATCH") => recursive = true,
                        _ => return Ok(Resp::Bad("Unknown LIST selection option.".into())),
                    }
                }
                if recursive && !any_sel {
                    return Ok(Resp::Bad("RECURSIVEMATCH needs another selection option.".into()));
                }
            }
        }
        let (Some(reference), Some(pat_arg)) = (args.get(i).and_then(|a| a.string()).map(|r| self.stored_name(&r)), args.get(i + 1)) else {
            return Ok(Resp::Bad("LIST expects reference and pattern.".into()));
        };
        let patterns: Vec<String> = match pat_arg {
            Arg::List(l) => l.iter().filter_map(|a| a.string()).map(|p| self.stored_name(&p)).collect(),
            a => a.string().into_iter().map(|p| self.stored_name(&p)).collect(),
        };
        i += 2;
        let (mut ret_subscribed, mut ret_children, mut ret_status) = (false, false, None::<Vec<String>>);
        // RFC 8440 MYRIGHTS and RFC 9590 METADATA (entries, MAXSIZE).
        let mut ret_myrights = false;
        let mut ret_objectid = false;
        let mut ret_metadata: Option<(Vec<String>, Option<usize>)> = None;
        if let Some(a) = args.get(i) {
            if lsub || !a.as_atom().is_some_and(|x| x.eq_ignore_ascii_case("RETURN")) {
                return Ok(Resp::Bad("Unexpected LIST arguments.".into()));
            }
            let Some(Arg::List(opts)) = args.get(i + 1) else {
                return Ok(Resp::Bad("RETURN needs a list.".into()));
            };
            let mut j = 0;
            while j < opts.len() {
                match opts[j].as_atom().map(|x| x.to_ascii_uppercase()).as_deref() {
                    Some("SUBSCRIBED") => ret_subscribed = true,
                    Some("CHILDREN") => ret_children = true,
                    Some("SPECIAL-USE") => {}
                    Some("STATUS") => {
                        let Some(Arg::List(items)) = opts.get(j + 1) else {
                            return Ok(Resp::Bad("STATUS needs items.".into()));
                        };
                        let items: Vec<String> = items.iter().filter_map(|x| x.as_atom().map(|s| s.to_ascii_uppercase())).collect();
                        if items.iter().any(|i| i == "OBJECTID") {
                            self.activate_objectid();
                        }
                        ret_status = Some(items);
                        j += 1;
                    }
                    Some("MYRIGHTS") => ret_myrights = true,
                    Some("OBJECTID") => {
                        self.activate_objectid();
                        ret_objectid = true;
                    }
                    Some("METADATA") => {
                        let entries: Vec<String> = match opts.get(j + 1) {
                            Some(Arg::List(l)) => l.iter().filter_map(|a| a.string()).collect(),
                            Some(a) if a.string().is_some() => a.string().into_iter().collect(),
                            _ => return Ok(Resp::Bad("METADATA needs entries.".into())),
                        };
                        if entries.is_empty() || !entries.iter().all(|e| acl::valid_entry(e)) {
                            return Ok(Resp::Bad("Invalid METADATA entry.".into()));
                        }
                        j += 1;
                        let mut maxsize = None;
                        // `MAXSIZE n` after the entries, or as an option list.
                        match opts.get(j + 1) {
                            Some(Arg::Atom(a)) if a.eq_ignore_ascii_case("MAXSIZE") => {
                                maxsize = opts.get(j + 2).and_then(|x| x.as_atom()).and_then(|x| x.parse().ok());
                                if maxsize.is_none() {
                                    return Ok(Resp::Bad("MAXSIZE needs a number.".into()));
                                }
                                j += 2;
                            }
                            Some(Arg::List(o)) if o.first().and_then(|x| x.as_atom()).is_some_and(|x| x.eq_ignore_ascii_case("MAXSIZE")) => {
                                maxsize = o.get(1).and_then(|x| x.as_atom()).and_then(|x| x.parse().ok());
                                j += 1;
                            }
                            _ => {}
                        }
                        ret_metadata = Some((entries, maxsize));
                    }
                    _ => return Ok(Resp::Bad("Unknown LIST return option.".into())),
                }
                j += 1;
            }
            if args.len() > i + 2 {
                return Ok(Resp::Bad("Unexpected LIST arguments.".into()));
            }
        }
        let cmd = if lsub { "LSUB" } else { "LIST" };
        if !lsub && !any_sel && patterns.len() == 1 && patterns[0].is_empty() {
            self.conn.push("* LIST (\\Noselect) \"/\" \"\"\r\n");
            return Ok(Resp::Ok("List completed.".into()));
        }
        let full: Vec<String> = patterns
            .iter()
            .filter(|p| !p.is_empty())
            .map(|pattern| {
                let f = if pattern.starts_with(DELIM) || reference.is_empty() {
                    pattern.clone()
                } else if reference.ends_with(DELIM) {
                    format!("{reference}{pattern}")
                } else {
                    format!("{reference}{DELIM}{pattern}")
                };
                normalize_mailbox(&f)
            })
            .collect();
        let matches = |n: &str| -> bool {
            full.iter().any(|f| {
                if n == "INBOX" || n.starts_with("INBOX/") {
                    let up = f.to_ascii_uppercase();
                    let np = if up.starts_with("INBOX") { format!("INBOX{}", &f[5..]) } else { f.clone() };
                    list_match(np.as_bytes(), n.as_bytes())
                } else {
                    list_match(f.as_bytes(), n.as_bytes())
                }
            })
        };
        let acc = self.account_id();
        let mut mailboxes = self.state.db.list_mailboxes(acc).await?;
        let me = self.account.as_ref().map(|a| a.email.clone()).unwrap_or_default();
        let mut shared_rights: HashMap<i64, String> = HashMap::new();
        for (owner, mut mb, rights) in self.state.db.shared_with(&me, acc).await? {
            mb.name = format!("{}/{owner}/{}", acl::SHARED, mb.name);
            shared_rights.insert(mb.id, rights);
            mailboxes.push(mb);
        }
        // RFC 2193: mailboxes kept on other servers, listed by RLIST/RLSUB.
        let remote: Vec<(String, String)> = if self.remote_list { self.mailbox_referrals().await? } else { vec![] };
        if !remote.is_empty() {
            let mut idx = -1;
            for (name, _) in &remote {
                if !mailboxes.iter().any(|m| &m.name == name) {
                    mailboxes.push(Mailbox { id: idx, account_id: acc, name: name.clone(), uidvalidity: 0, uidnext: 0, modseq: 0, recent_uid: 0, special_use: String::new(), keywords: String::new() });
                    idx -= 1;
                }
            }
        }
        let names: HashSet<&str> = mailboxes.iter().map(|m| m.name.as_str()).collect();
        let subs: HashSet<String> = self.state.db.subscriptions(acc).await?.into_iter().collect();
        let parents_of = |n: &str| -> Vec<String> {
            let parts: Vec<&str> = n.split(DELIM).collect();
            (1..parts.len()).map(|k| parts[..k].join("/")).collect()
        };
        let mut candidates: Vec<String> = vec![];
        if sel_subscribed {
            for s in &subs {
                candidates.push(s.clone());
                if recursive || lsub {
                    candidates.extend(parents_of(s));
                }
            }
        } else {
            for n in &names {
                candidates.push(n.to_string());
                candidates.extend(parents_of(n));
            }
        }
        candidates.sort();
        candidates.dedup();
        candidates.sort_by(|a, b| (a != "INBOX").cmp(&(b != "INBOX")).then(a.cmp(b)));
        let has_children = |n: &str| {
            let p = format!("{n}{DELIM}");
            names.iter().any(|x| x.starts_with(&p))
        };
        let mut lines = vec![];
        for n in candidates {
            if !matches(&n) {
                continue;
            }
            let exists = names.contains(n.as_str());
            let subscribed = subs.contains(&n);
            let prefix = format!("{n}{DELIM}");
            let childinfo = recursive && sel_subscribed && subs.iter().any(|s| s.starts_with(&prefix) && !matches(s));
            if lsub {
                if !subscribed {
                    // LSUB lists unsubscribed parents of subscribed names only for '%'.
                    if !(full.iter().any(|f| f.ends_with('%')) && subs.iter().any(|s| s.starts_with(&prefix))) {
                        continue;
                    }
                }
            } else if sel_subscribed && !subscribed && !childinfo {
                continue;
            }
            let mb = mailboxes.iter().find(|m| m.name == n);
            if sel_special && mb.is_none_or(|m| m.special_use.is_empty()) {
                continue;
            }
            if !exists && !lsub && !sel_subscribed && !full.iter().any(|f| f.ends_with('%')) {
                continue;
            }
            let mut attrs: Vec<String> = vec![];
            if lsub && !subscribed {
                attrs.push("\\Noselect".into());
            } else if !exists {
                if subscribed && sel_subscribed && !lsub {
                    attrs.push("\\NonExistent".into());
                } else {
                    attrs.push("\\Noselect".into());
                }
            }
            if !lsub && (!sel_subscribed || ret_children) && (exists || !subscribed) {
                attrs.push(if has_children(&n) { "\\HasChildren" } else { "\\HasNoChildren" }.into());
            }
            if let Some(m) = mb {
                if !m.special_use.is_empty() && !lsub {
                    attrs.push(m.special_use.clone());
                }
            }
            if !lsub && subscribed && (sel_subscribed || ret_subscribed) {
                attrs.push("\\Subscribed".into());
            }
            let mut line = format!("* {cmd} ({}) \"/\" ", attrs.join(" "));
            self.name_out(&mut line, &n);
            let mut extended: Vec<String> = vec![];
            if childinfo {
                extended.push("\"CHILDINFO\" (\"SUBSCRIBED\")".into());
            }
            if ret_objectid {
                extended.push(objectid::list_item(mb.filter(|m| m.id > 0).map(|m| (m.id, m.account_id))));
            }
            if !extended.is_empty() {
                line.push_str(&format!(" ({})", extended.join(" ")));
            }
            line.push_str("\r\n");
            lines.push((line, mb.filter(|m| m.id > 0).map(|m| (m.id, m.name.clone())), mb.filter(|m| m.id > 0).map(|m| m.account_id)));
        }
        let mut longest = 0usize;
        for (line, id, owner) in lines {
            self.conn.push(&line);
            if let (Some((mbid, shown)), Some(owner)) = (&id, owner) {
                if ret_myrights {
                    let rights = shared_rights.get(mbid).cloned().unwrap_or_else(|| acl::ALL_RIGHTS.to_string());
                    let mut l = String::from("* MYRIGHTS ");
                    self.name_out(&mut l, shown);
                    l.push_str(&format!(" {rights}\r\n"));
                    self.conn.push(&l);
                }
                if let Some((entries, maxsize)) = &ret_metadata {
                    let all = self.state.db.metadata(*mbid, &[acc, -owner.max(1)]).await?;
                    let mut l = String::from("* METADATA ");
                    self.name_out(&mut l, shown);
                    l.push_str(" (");
                    let mut parts: Vec<(String, Option<Vec<u8>>)> = vec![];
                    for e in entries {
                        let lower = e.to_ascii_lowercase();
                        let (scope, rel) = match lower.strip_prefix("/private") {
                            Some(r) => (acc, r.to_string()),
                            None => (-owner.max(1), lower.strip_prefix("/shared").unwrap_or(&lower).to_string()),
                        };
                        let v = all.iter().find(|(o, n, _)| *o == scope && n.to_ascii_lowercase() == rel).map(|x| x.2.clone());
                        match v {
                            Some(v) if maxsize.is_some_and(|m| v.len() > m) => longest = longest.max(v.len()),
                            v => parts.push((e.clone(), v)),
                        }
                    }
                    for (k, (e, v)) in parts.iter().enumerate() {
                        if k > 0 {
                            l.push(' ');
                        }
                        crate::mime::imap_string(&mut l, e.as_bytes());
                        l.push(' ');
                        match v {
                            None => l.push_str("NIL"),
                            Some(v) => crate::mime::imap_string(&mut l, v),
                        }
                    }
                    l.push_str(")\r\n");
                    self.conn.push(&l);
                }
            }
            if let (Some(items), Some((id, shown))) = (&ret_status, id) {
                if let Some(mut mb) = self.state.db.mailbox_by_id(id).await? {
                    mb.name = shown;
                    let st = self.status_line(&mb, items).await?;
                    match st {
                        Ok(l) => self.conn.push(&l),
                        Err(e) => return Ok(Resp::Bad(e)),
                    }
                }
            }
        }
        if longest > 0 {
            return Ok(Resp::Ok(say!("[METADATA LONGENTRIES {}] List completed.", longest)));
        }
        Ok(Resp::Ok(if lsub { "Lsub completed." } else { "List completed." }.into()))
    }

    async fn status(&mut self, args: &[Arg]) -> anyhow::Result<Resp> {
        let Some(name) = self.mailbox_arg(args.first()) else {
            return Ok(Resp::Bad("Invalid mailbox name.".into()));
        };
        let Some(Arg::List(items)) = args.get(1) else {
            return Ok(Resp::Bad("STATUS expects a list of items.".into()));
        };
        let items: Vec<String> = items.iter().map(|i| i.as_atom().unwrap_or("").to_ascii_uppercase()).collect();
        if items.iter().any(|i| i == "OBJECTID") {
            self.activate_objectid();
        }
        let Some((mb, _)) = self.resolve_mb(&name).await? else {
            if let Some(url) = self.referral_for(&name).await? {
                return Ok(Resp::No(say!("[REFERRAL {}] This mailbox is on another server.", url)));
            }
            return Ok(Resp::No("[NONEXISTENT] Mailbox doesn't exist.".into()));
        };
        match self.status_line(&mb, &items).await? {
            Ok(l) => {
                self.conn.push(&l);
                Ok(Resp::Ok("Status completed.".into()))
            }
            Err(e) => Ok(Resp::Bad(e)),
        }
    }

    async fn status_line(&mut self, mb: &Mailbox, items: &[String]) -> anyhow::Result<Result<String, Text>> {
        let (count, unseen, size) = self.state.db.mailbox_counts(mb.id).await?;
        let mut out = vec![];
        for it in items {
            let v = match it.as_str() {
                "MESSAGES" => count,
                "UNSEEN" => unseen,
                "UIDNEXT" => mb.uidnext,
                "UIDVALIDITY" => mb.uidvalidity,
                "SIZE" => size,
                "HIGHESTMODSEQ" => {
                    self.condstore = true;
                    self.state.db.mailbox_modseq(mb.id).await?.unwrap_or(mb.modseq)
                }
                "RECENT" => {
                    if self.sel.as_ref().is_some_and(|s| s.mb.id == mb.id) {
                        self.sel.as_ref().unwrap().recent.len() as i64
                    } else {
                        self.state.db.view(mb.id).await?.iter().filter(|r| r.uid > mb.recent_uid).count() as i64
                    }
                }
                "MAILBOXID" => {
                    out.push(format!("MAILBOXID (m{})", mb.id));
                    continue;
                }
                "OBJECTID" => {
                    out.push(objectid::mailbox(mb.id, mb.account_id));
                    continue;
                }
                "APPENDLIMIT" => self.state.settings().limits.max_message_bytes as i64,
                "DELETED" => self.state.db.mailbox_deleted(mb.id).await?.0,
                "DELETED-STORAGE" => (self.state.db.mailbox_deleted(mb.id).await?.1 + 1023) / 1024,
                _ => return Ok(Err(say!("Unknown STATUS item {}.", it))),
            };
            out.push(format!("{it} {v}"));
        }
        let mut s = String::from("* STATUS ");
        self.name_out(&mut s, &mb.name);
        s.push_str(&format!(" ({})\r\n", out.join(" ")));
        Ok(Ok(s))
    }

    async fn quota(&mut self, cmd: &str, args: &[Arg]) -> anyhow::Result<Resp> {
        let Some(acc) = self.state.db.get_account(self.account_id()).await? else {
            return Ok(Resp::No("Account not found.".into()));
        };
        let (count, deleted) = self.state.db.quota_usage(acc.id).await?;
        let mut res = vec![];
        if acc.quota_bytes > 0 {
            // RFC 9208 5.4: DELETED-STORAGE counts against the STORAGE limit.
            res.push(format!("STORAGE {} {}", acc.used_bytes / 1024, acc.quota_bytes / 1024));
            res.push(format!("DELETED-STORAGE {} {}", (deleted + 1023) / 1024, acc.quota_bytes / 1024));
        }
        if let Some(limit) = crate::server::message_limit(&self.state, acc.id).await? {
            res.push(format!("MESSAGE {count} {limit}"));
        }
        let line = format!("* QUOTA \"\" ({})\r\n", res.join(" "));
        match cmd {
            "GETQUOTAROOT" => {
                let Some(name) = self.mailbox_arg(args.first()) else {
                    return Ok(Resp::Bad("Invalid mailbox name.".into()));
                };
                if self.state.db.mailbox(acc.id, &name).await?.is_none() {
                    return Ok(Resp::No("[NONEXISTENT] Mailbox doesn't exist.".into()));
                }
                let mut s = String::from("* QUOTAROOT ");
                crate::mime::imap_string(&mut s, name.as_bytes());
                s.push_str(" \"\"\r\n");
                self.conn.push(&s);
                self.conn.push(&line);
                Ok(Resp::Ok("Getquotaroot completed.".into()))
            }
            "GETQUOTA" => {
                if args.first().and_then(|a| a.string()).as_deref() != Some("") {
                    return Ok(Resp::No("[NONEXISTENT] No such quota root.".into()));
                }
                self.conn.push(&line);
                Ok(Resp::Ok("Getquota completed.".into()))
            }
            _ => self.set_quota(acc, args).await,
        }
    }

    async fn append(&mut self, args: &[Arg]) -> anyhow::Result<Resp> {
        if args.len() < 2 {
            return Ok(Resp::Bad("APPEND expects a mailbox and a message.".into()));
        }
        let Some(name) = self.mailbox_arg(args.first()) else {
            return Ok(Resp::Bad("Invalid mailbox name.".into()));
        };
        let Some((mb, rights)) = self.resolve_mb(&name).await? else {
            if let Some(url) = self.referral_for(&name).await? {
                return Ok(Resp::No(say!("[REFERRAL {}] This mailbox is on another server.", url)));
            }
            return Ok(Resp::No("[TRYCREATE] Mailbox doesn't exist.".into()));
        };
        if !rights.contains('i') {
            return Ok(Resp::No("[NOPERM] You may not add messages to this mailbox.".into()));
        }
        if self.only_snooze(&mb) {
            return Ok(Resp::No("[CANNOT] Only SNOOZE puts messages there.".into()));
        }
        let acc = mb.account_id;
        let max = self.state.settings().limits.max_message_bytes as usize;
        // Parse every message first: MULTIAPPEND is all or nothing.
        let mut msgs: Vec<(Vec<String>, Option<i64>, Vec<u8>)> = vec![];
        let mut notes: Vec<Vec<annotate::StoreEntry>> = vec![];
        let mut i = 1;
        while i < args.len() {
            let mut flags: Vec<String> = vec![];
            let mut date = None;
            if let Some(Arg::List(l)) = args.get(i) {
                for f in l {
                    let Some(s) = f.as_atom() else { return Ok(Resp::Bad("Invalid flag.".into())) };
                    if s.eq_ignore_ascii_case("\\Recent") {
                        continue;
                    }
                    match canonical_flag(s) {
                        Some(c) if !flags.iter().any(|x| x.eq_ignore_ascii_case(&c)) => flags.push(c),
                        Some(_) => {}
                        None => return Ok(Resp::Bad(say!("Invalid flag {}.", s))),
                    }
                }
                i += 1;
            }
            if let Some(Arg::Str(d)) = args.get(i) {
                match fetch::parse_internal_date(&String::from_utf8_lossy(d)) {
                    Some(t) => date = Some(t),
                    None => return Ok(Resp::Bad("Invalid date-time.".into())),
                }
                i += 1;
            }
            // RFC 5257 4.5: `ANNOTATION (entry (attr value))` before the message.
            let mut ann = vec![];
            if args.get(i).and_then(|a| a.as_atom()).is_some_and(|a| a.eq_ignore_ascii_case("ANNOTATION")) {
                let Some(list) = args.get(i + 1) else { return Ok(Resp::Bad("ANNOTATION needs a list.".into())) };
                ann = match annotate::parse_store(list) {
                    Ok(a) => a,
                    Err(e) if e.has_code() => return Ok(Resp::No(e)),
                    Err(e) => return Ok(Resp::Bad(e)),
                };
                i += 2;
            }
            let data = match args.get(i) {
                Some(Arg::Lit(m)) => crate::util::normalize_crlf(m),
                Some(Arg::Lit8(m)) => crate::mime::encode_binary_parts(m),
                // RFC 6855 4: `UTF8 (~{n}...)`, a message with UTF-8 headers.
                Some(Arg::Atom(a)) if a.eq_ignore_ascii_case("UTF8") => {
                    if !self.utf8 {
                        return Ok(Resp::Bad("UTF8 APPEND needs ENABLE UTF8=ACCEPT.".into()));
                    }
                    let Some(Arg::List(inner)) = args.get(i + 1) else {
                        return Ok(Resp::Bad("UTF8 needs a parenthesized literal8.".into()));
                    };
                    i += 1;
                    match inner.as_slice() {
                        [Arg::Lit8(m)] | [Arg::Lit(m)] => crate::util::normalize_crlf(m),
                        _ => return Ok(Resp::Bad("UTF8 needs one literal8.".into())),
                    }
                }
                Some(Arg::Atom(a)) if a.eq_ignore_ascii_case("CATENATE") => {
                    let Some(Arg::List(parts)) = args.get(i + 1) else {
                        return Ok(Resp::Bad("CATENATE needs a list.".into()));
                    };
                    i += 1;
                    let mut out = vec![];
                    let mut j = 0;
                    while j < parts.len() {
                        let kind = parts[j].as_atom().unwrap_or("").to_ascii_uppercase();
                        let Some(val) = parts.get(j + 1).and_then(|v| v.bytes()) else {
                            return Ok(Resp::Bad("Invalid CATENATE part.".into()));
                        };
                        match kind.as_str() {
                            "TEXT" => out.extend_from_slice(&crate::util::normalize_crlf(&val)),
                            "URL" => {
                                let url = String::from_utf8_lossy(&val).to_string();
                                match self.resolve_url(&url).await? {
                                    Some(d) => out.extend_from_slice(&d),
                                    None => {
                                        let mut q = String::new();
                                        crate::mime::imap_string(&mut q, url.as_bytes());
                                        return Ok(Resp::No(say!("[BADURL {}] Unable to resolve URL.", q)));
                                    }
                                }
                            }
                            _ => return Ok(Resp::Bad("Invalid CATENATE part.".into())),
                        }
                        if out.len() > max {
                            return Ok(Resp::No("[TOOBIG] Message too large.".into()));
                        }
                        j += 2;
                    }
                    out
                }
                _ => return Ok(Resp::Bad("Missing message literal.".into())),
            };
            i += 1;
            if data.len() > max {
                return Ok(Resp::No("[TOOBIG] Message too large.".into()));
            }
            msgs.push((flags, date, data));
            notes.push(ann);
        }
        // SAVELIMIT (RFC 9738): how many messages one MULTIAPPEND may add.
        let save = self.state.config.limits.imap_save_limit;
        if save > 0 && msgs.len() > save {
            return Ok(Resp::No(say!("[MESSAGELIMIT {}] Too many messages in one APPEND.", save)));
        }
        let me = self.account_id();
        let mut uids = vec![];
        for ((flags, date, raw), ann) in msgs.into_iter().zip(notes) {
            match crate::server::store_message(&self.state, acc, &mb, &raw, &flags.join(" "), date).await {
                Ok(uid) => {
                    self.add_keywords(mb.id, &flags).await?;
                    if !ann.is_empty() {
                        if let Some(row) = self.state.db.messages_by_uids(mb.id, uid, uid).await?.first() {
                            for (entry, attr, value) in &ann {
                                let o = if attr == "value.shared" { 0 } else { me };
                                self.state.db.set_annotation(row.id, o, entry, value.as_deref()).await?;
                            }
                        }
                    }
                    uids.push(uid);
                }
                Err(crate::server::StoreError::OverQuota) => return Ok(Resp::No("[OVERQUOTA] Quota exceeded.".into())),
                Err(crate::server::StoreError::Other(e)) => return Err(e),
            }
        }
        if let Some(me) = self.account.clone() {
            imapsieve::run(&self.state, &me, &mb, &uids, "APPEND", &[]).await;
        }
        Ok(Resp::Ok(say!("[APPENDUID {} {}] Append completed.", mb.uidvalidity, seq::compress(&uids))))
    }

    /// MULTISEARCH (RFC 7377): `ESEARCH [IN (<sources>)] [RETURN (...)] <criteria>`
    /// over several mailboxes at once, each answered with its own ESEARCH
    /// (by UID, with MAILBOX and UIDVALIDITY in the correlator).
    async fn multisearch(&mut self, args: &[Arg]) -> anyhow::Result<Resp> {
        let mut i = 0;
        let acc = self.account_id();
        let mut all = self.state.db.list_mailboxes(acc).await?;
        let me = self.account.as_ref().map(|a| a.email.clone()).unwrap_or_default();
        for (owner, mut mb, rights) in self.state.db.shared_with(&me, acc).await? {
            if rights.contains('r') {
                mb.name = format!("{}/{owner}/{}", acl::SHARED, mb.name);
                all.push(mb);
            }
        }
        let subs: HashSet<String> = self.state.db.subscriptions(acc).await?.into_iter().collect();
        let mut targets: Vec<Mailbox> = vec![];
        if args.first().and_then(|a| a.as_atom()).is_some_and(|a| a.eq_ignore_ascii_case("IN")) {
            let Some(Arg::List(src)) = args.get(1) else { return Ok(Resp::Bad("IN needs a list.".into())) };
            i = 2;
            let mut j = 0;
            while j < src.len() {
                let kind = src[j].as_atom().unwrap_or("").to_ascii_uppercase();
                let names: Vec<String> = match src.get(j + 1) {
                    Some(Arg::List(l)) if matches!(kind.as_str(), "MAILBOXES" | "SUBTREE" | "SUBTREE-ONE") => {
                        j += 1;
                        l.iter().filter_map(|a| a.string()).map(|n| normalize_mailbox(&self.stored_name(&n))).collect()
                    }
                    Some(a) if matches!(kind.as_str(), "MAILBOXES" | "SUBTREE" | "SUBTREE-ONE") && a.string().is_some() => {
                        j += 1;
                        a.string().into_iter().map(|n| normalize_mailbox(&self.stored_name(&n))).collect()
                    }
                    _ => vec![],
                };
                for mb in &all {
                    let hit = match kind.as_str() {
                        "SELECTED" => self.sel.as_ref().is_some_and(|s| s.mb.id == mb.id),
                        "INBOXES" => mb.name == "INBOX",
                        "PERSONAL" => mb.account_id == acc,
                        "SUBSCRIBED" => subs.contains(&mb.name),
                        "MAILBOXES" => names.contains(&mb.name),
                        "SUBTREE" => names.iter().any(|n| mb.name == *n || mb.name.starts_with(&format!("{n}/"))),
                        "SUBTREE-ONE" => names.iter().any(|n| mb.name == *n || mb.name.strip_prefix(&format!("{n}/")).is_some_and(|r| !r.contains('/'))),
                        _ => return Ok(Resp::Bad(say!("Unknown source {}.", kind))),
                    };
                    if hit && !targets.iter().any(|t| t.id == mb.id) {
                        targets.push(mb.clone());
                    }
                }
                j += 1;
            }
        } else if let Some(s) = &self.sel {
            targets.push(s.mb.clone());
        } else {
            return Ok(Resp::Bad("ESEARCH without IN needs a selected mailbox.".into()));
        }
        let (mut ret, rest) = match Self::parse_return(&args[i..]) {
            Ok(x) => x,
            Err(r) => return Ok(r),
        };
        let wanted = match self.context_options(&mut ret) {
            Ok(w) => w,
            Err(r) => return Ok(r),
        };
        let opts = ret.filter(|o| wanted.nothing_else || !o.is_empty()).unwrap_or_else(|| vec!["ALL".into()]);
        if opts.iter().any(|o| o == "SAVE") {
            return Ok(Resp::Bad("[CANNOT] SAVE isn't allowed with multiple mailboxes.".into()));
        }
        let rest = match self.expand_filters(rest, 0).await {
            Ok(a) => a,
            Err(r) => return Ok(r),
        };
        let key = match Self::parse_criteria(&rest, false) {
            Ok(k) => k,
            Err(r) => return Ok(r),
        };
        if matches!(key, search::Key::Seq(_)) {
            return Ok(Resp::Bad("[CANNOT] Message numbers aren't allowed here.".into()));
        }
        let needs = key.needs_content();
        // Across mailboxes the total isn't known up front: NIL counts.
        let mut ticker = progress::Ticker::new(self.progress_every());
        let mut kept = false;
        for mb in targets {
            let rows = self.state.db.messages_by_uids(mb.id, 1, i64::MAX).await?;
            let max_uid = rows.last().map(|r| r.uid).unwrap_or(0);
            let max_msn = rows.len() as i64;
            let candidates = crate::dbx::fts_candidates(&self.state.db, mb.id, &key).await;
            let notes = if key.needs_annotations() { self.state.db.annotations(&rows.iter().map(|r| r.id).collect::<Vec<_>>(), acc).await? } else { HashMap::new() };
            let mut ids: Vec<(i64, i64)> = vec![];
            for (n, row) in rows.iter().enumerate() {
                if ticker.due() {
                    self.conn.push(&progress::line(self.conn.language, &self.tag, None, None));
                    let _ = tokio::time::timeout(self.progress_every(), self.conn.flush()).await;
                }
                if candidates.as_ref().is_some_and(|c| !c.contains(&row.uid)) {
                    continue;
                }
                let content = if needs { self.state.blobs.get(&row.blob).await.ok().map(search::Content::load) } else { None };
                let ctx = search::Ctx {
                    msn: n as i64 + 1,
                    max_msn,
                    uid: row.uid,
                    max_uid,
                    flags: &row.flags,
                    recent: self.sel.as_ref().is_some_and(|s| s.mb.id == mb.id && s.recent.contains(&row.uid)),
                    size: row.size,
                    internal_date: row.internal_date,
                    modseq: row.modseq,
                    saved: false,
                    email_id: row.id,
                    thread_id: row.thread_id,
                    saved_at: if row.saved_at > 0 { row.saved_at } else { row.internal_date },
                    content: content.as_ref(),
                    cmp: self.comparator,
                    annotations: notes.get(&row.id).map(|v| v.as_slice()).unwrap_or(&[]),
                };
                if search::eval(&key, &ctx) {
                    ids.push((row.uid, row.modseq));
                }
            }
            let mut line = String::new();
            self.name_out(&mut line, &mb.name);
            let tag = self.tag.clone();
            let correlator = format!("(TAG \"{tag}\" MAILBOX {line} UIDVALIDITY {})", mb.uidvalidity);
            // One ESEARCH per mailbox with results, or COUNT 0 when asked.
            if !ids.is_empty() || opts.iter().any(|o| o == "COUNT") {
                let before = self.conn.out.len();
                self.esearch(&opts, true, &ids, false, key.uses_modseq());
                // Put MAILBOX and UIDVALIDITY into the correlator.
                let pushed = String::from_utf8_lossy(&self.conn.out[before..]).into_owned();
                self.conn.out.truncate(before);
                self.conn.push(&pushed.replacen(&format!("(TAG \"{tag}\")"), &correlator, 1));
            }
            // RFC 7377 2.2: only the selected mailbox is kept current.
            if wanted.update && self.sel.as_ref().is_some_and(|s| s.mb.id == mb.id) {
                kept = true;
                let members = ids.iter().map(|&(uid, _)| context::Member { key: Default::default(), uid }).collect();
                if self.open_context(&key, &rest, None, true, members, wanted.started) {
                    if let Some(c) = self.sel.as_mut().and_then(|s| s.contexts.last_mut()) {
                        c.correlator = Some(correlator);
                        c.last_uid = c.last_uid.max(max_uid);
                    }
                }
            }
        }
        if wanted.update && !kept {
            self.conn.say("* NO", say!("[NOUPDATE \"{}\"] Only the selected mailbox is kept current.", &self.tag));
        }
        Ok(Resp::Ok("ESEARCH completed.".into()))
    }

    /// URLAUTH (RFC 4467): GENURLAUTH, RESETKEY, URLFETCH.
    async fn urlauth_cmd(&mut self, name: &str, args: &[Arg]) -> anyhow::Result<Resp> {
        let Some(me) = self.account.clone() else { return Ok(Resp::Bad("Not authenticated.".into())) };
        match name {
            "RESETKEY" => {
                // Mailbox-scoped keys aren't kept: any RESETKEY resets the account's key.
                urlauth::reset(&self.state, me.id).await?;
                Ok(Resp::Ok("Keys reset.".into()))
            }
            "GENURLAUTH" => {
                if args.is_empty() || !args.len().is_multiple_of(2) {
                    return Ok(Resp::Bad("GENURLAUTH expects URL and mechanism pairs.".into()));
                }
                let mut out = String::from("* GENURLAUTH");
                for pair in args.chunks(2) {
                    let (Some(url), Some(mech)) = (pair[0].string(), pair[1].as_atom()) else {
                        return Ok(Resp::Bad("Invalid GENURLAUTH arguments.".into()));
                    };
                    if !mech.eq_ignore_ascii_case(urlauth::MECH) {
                        return Ok(Resp::No(say!("Unsupported mechanism {}; use INTERNAL.", mech)));
                    }
                    match urlauth::generate(&self.state, &me, &url).await? {
                        Ok(u) => {
                            out.push(' ');
                            crate::mime::imap_string(&mut out, u.as_bytes());
                        }
                        Err(e) => return Ok(Resp::No(say!("[BADURL] {}.", Text::from(e)))),
                    }
                }
                out.push_str("\r\n");
                self.conn.push(&out);
                Ok(Resp::Ok("GENURLAUTH completed.".into()))
            }
            _ => {
                let mut out: Vec<u8> = b"* URLFETCH".to_vec();
                for a in args {
                    // RFC 5524: `(url [BODY | BINARY] [BODYPARTSTRUCTURE])`,
                    // answered as a plain URL when there's nothing else.
                    let (a, params) = match a {
                        Arg::List(items) => items.split_first().unwrap_or((a, &[])),
                        a => (a, &[][..]),
                    };
                    if !params.is_empty() {
                        let Some(url) = a.string() else { return Ok(Resp::Bad("Invalid URL.".into())) };
                        let (mut body, mut binary, mut structure) = (false, false, false);
                        for p in params {
                            match p.as_atom().map(|s| s.to_ascii_uppercase()).as_deref() {
                                Some("BODY") => body = true,
                                Some("BINARY") => binary = true,
                                Some("BODYPARTSTRUCTURE") => structure = true,
                                _ => return Ok(Resp::Bad("Unknown URLFETCH parameter.".into())),
                            }
                        }
                        if body && binary {
                            return Ok(Resp::Bad("BODY and BINARY can't both be asked for.".into()));
                        }
                        let mut q = String::from(" ");
                        crate::mime::imap_string(&mut q, url.as_bytes());
                        out.extend_from_slice(q.as_bytes());
                        let Some(f) = urlauth::fetch_ext(&self.state, &url, Some(&me), false, binary, structure).await? else {
                            out.extend_from_slice(b" NIL");
                            continue;
                        };
                        if structure {
                            let s = f.structure.as_deref().unwrap_or("NIL");
                            out.extend_from_slice(format!(" (BODYPARTSTRUCTURE {s})").as_bytes());
                        }
                        if body || binary {
                            out.extend_from_slice(if binary { b" (BINARY " } else { b" (BODY " });
                            match &f.data {
                                Some(d) => {
                                    let tilde = if binary && d.contains(&0) { "~" } else { "" };
                                    out.extend_from_slice(format!("{tilde}{{{}}}\r\n", d.len()).as_bytes());
                                    out.extend_from_slice(d);
                                }
                                None => out.extend_from_slice(b"NIL"),
                            }
                            out.push(b')');
                        }
                        continue;
                    }
                    let Some(url) = a.string() else { return Ok(Resp::Bad("Invalid URL.".into())) };
                    let mut q = String::from(" ");
                    crate::mime::imap_string(&mut q, url.as_bytes());
                    out.extend_from_slice(q.as_bytes());
                    match urlauth::fetch(&self.state, &url, Some(&me), false).await? {
                        Some(d) => {
                            out.extend_from_slice(format!(" {{{}}}\r\n", d.len()).as_bytes());
                            out.extend_from_slice(&d);
                        }
                        None => out.extend_from_slice(b" NIL"),
                    }
                }
                out.extend_from_slice(b"\r\n");
                self.conn.push_bytes(&out);
                Ok(Resp::Ok("URLFETCH completed.".into()))
            }
        }
    }

    /// NOTIFY SET / NOTIFY NONE (RFC 5465).
    async fn notify_cmd(&mut self, args: &[Arg]) -> anyhow::Result<Resp> {
        let utf8 = self.utf8;
        let to_stored = move |n: &str| -> String {
            let n = if utf8 { utf7::encode(n) } else { n.to_string() };
            normalize_mailbox(n.trim_end_matches(DELIM))
        };
        let w = match notify::parse(args, &to_stored) {
            Ok(w) => w,
            Err(e) if e.has_code() => return Ok(Resp::No(e)),
            Err(e) => return Ok(Resp::Bad(e)),
        };
        let Some(w) = w else {
            self.notify = None;
            self.notify_rx = None;
            return Ok(Resp::Ok("NOTIFY completed.".into()));
        };
        self.notify_rx = Some(self.state.hub.subscribe_all());
        if w.status_now {
            let acc = self.account_id();
            let subs: HashSet<String> = self.state.db.subscriptions(acc).await?.into_iter().collect();
            let selected = self.sel.as_ref().map(|s| s.mb.id);
            for mb in self.state.db.list_mailboxes(acc).await? {
                if Some(mb.id) != selected && w.matches(&mb.name, subs.contains(&mb.name)) {
                    self.push_notify_status(&mb, w.modseq).await?;
                }
            }
        }
        self.notify = Some(w);
        Ok(Resp::Ok("NOTIFY completed.".into()))
    }

    /// Untagged STATUS for each other watched mailbox that changed.
    async fn notify_others(&mut self) -> anyhow::Result<()> {
        self.notify_others_from(None).await
    }

    /// As `notify_others`, with a change already taken off the channel
    /// (`Some(None)`: the channel lagged, so anything may have changed).
    async fn notify_others_from(&mut self, first: Option<Option<i64>>) -> anyhow::Result<()> {
        let Some(rx) = self.notify_rx.as_mut() else { return Ok(()) };
        let mut changed: Vec<i64> = first.flatten().into_iter().collect();
        let mut lagged = matches!(first, Some(None));
        loop {
            match rx.try_recv() {
                Ok(id) => {
                    if !changed.contains(&id) {
                        changed.push(id);
                    }
                }
                Err(broadcast::error::TryRecvError::Lagged(_)) => lagged = true,
                Err(_) => break,
            }
        }
        if changed.is_empty() && !lagged {
            return Ok(());
        }
        let acc = self.account_id();
        let selected = self.sel.as_ref().map(|s| s.mb.id);
        let Some(w) = self.notify.clone() else { return Ok(()) };
        let subs: HashSet<String> = self.state.db.subscriptions(acc).await?.into_iter().collect();
        for mb in self.state.db.list_mailboxes(acc).await? {
            if Some(mb.id) == selected || !(lagged || changed.contains(&mb.id)) {
                continue;
            }
            if w.matches(&mb.name, subs.contains(&mb.name)) {
                self.push_notify_status(&mb, false).await?;
            }
        }
        Ok(())
    }

    /// `modseq`: HIGHESTMODSEQ even if the client hasn't enabled CONDSTORE,
    /// which it stays without.
    async fn push_notify_status(&mut self, mb: &Mailbox, modseq: bool) -> anyhow::Result<()> {
        let condstore = self.condstore;
        let mut items: Vec<String> = ["MESSAGES", "UIDNEXT", "UIDVALIDITY", "UNSEEN"].iter().map(|s| s.to_string()).collect();
        if condstore || modseq {
            items.push("HIGHESTMODSEQ".into());
        }
        let line = self.status_line(mb, &items).await?;
        self.condstore = condstore;
        if let Ok(line) = line {
            self.conn.push(&line);
        }
        Ok(())
    }

    /// REPLACE (RFC 8508): append a new message, then expunge the one it
    /// replaces from the selected mailbox. Nothing is removed if the append fails.
    async fn replace(&mut self, args: &[Arg], uid: bool) -> anyhow::Result<Resp> {
        if args.len() < 3 {
            return Ok(Resp::Bad("REPLACE expects a message, a mailbox and the new message.".into()));
        }
        let idx = match self.targets(args.first(), uid) {
            Ok(v) => v,
            Err(r) => return Ok(r),
        };
        if idx.len() != 1 || args[0].as_atom().is_some_and(|a| a.contains([',', ':', '*']) || a == "$") {
            return Ok(Resp::Bad("REPLACE takes exactly one message.".into()));
        }
        let (old_uid, mb_id, acc, can_remove) = {
            let sel = self.sel.as_ref().unwrap();
            let e = &sel.view[idx[0]];
            if e.expunged {
                return Ok(Resp::No("[EXPUNGEISSUED] That message was removed.".into()));
            }
            (e.uid, sel.mb.id, sel.mb.account_id, !sel.read_only && sel.rights.contains('t') && sel.rights.contains('e'))
        };
        if !can_remove {
            return Ok(Resp::No("[READ-ONLY] Mailbox is read-only.".into()));
        }
        // CATENATE and MULTIAPPEND don't apply: exactly one message follows.
        let rest = &args[1..];
        if rest.iter().filter(|a| matches!(a, Arg::Lit(_) | Arg::Lit8(_))).count() != 1
            || rest.iter().any(|a| a.as_atom().is_some_and(|x| x.eq_ignore_ascii_case("CATENATE")))
        {
            return Ok(Resp::Bad("REPLACE takes one message literal.".into()));
        }
        let r = self.append(rest).await?;
        let Resp::Ok(text) = r else { return Ok(r) };
        self.expunge_uids(mb_id, acc, &[old_uid]).await?;
        Ok(Resp::Ok(text.reworded("Replace completed.")))
    }

    /// Resolve a relative IMAP URL (`/mailbox;uidvalidity=n/;uid=n/;section=x/;partial=o.l`)
    /// against the current account (CATENATE).
    async fn resolve_url(&mut self, url: &str) -> anyhow::Result<Option<Vec<u8>>> {
        let Some(path) = url.strip_prefix('/') else { return Ok(None) };
        let mut parts = path.split("/;");
        let mbpart = parts.next().unwrap_or("");
        const VALIDITY: &str = ";uidvalidity=";
        let (mbname, validity) = match mbpart.to_ascii_lowercase().find(VALIDITY) {
            Some(i) => (&mbpart[..i], mbpart[i + VALIDITY.len()..].parse::<i64>().ok()),
            None => (mbpart, None),
        };
        // UTF-8 (RFC 5092 §3), or the stored form some clients write.
        let name = pct_decode(mbname);
        let found = match self.resolve_mb(&normalize_mailbox(&utf7::encode(&name))).await? {
            Some(m) => Some(m),
            None => self.resolve_mb(&normalize_mailbox(&name)).await?,
        };
        let (mut uid, mut section, mut partial) = (None, String::new(), None);
        for p in parts {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            match k.to_ascii_lowercase().as_str() {
                "uid" => uid = v.parse::<i64>().ok(),
                "section" => section = pct_decode(v),
                "partial" => {
                    let (o, l) = v.split_once('.').unwrap_or((v, ""));
                    partial = Some((o.parse::<usize>().unwrap_or(0), l.parse::<usize>().ok()));
                }
                _ => return Ok(None),
            }
        }
        let Some(uid) = uid else { return Ok(None) };
        let Some((mb, rights)) = found else { return Ok(None) };
        if !rights.contains('r') {
            return Ok(None);
        }
        if validity.is_some_and(|v| v != mb.uidvalidity) {
            return Ok(None);
        }
        let rows = self.state.db.messages_by_uids(mb.id, uid, uid).await?;
        let Some(row) = rows.first() else { return Ok(None) };
        let raw = self.state.blobs.get(&row.blob).await?;
        let data = if section.is_empty() {
            raw.to_vec()
        } else {
            let Ok((p, spec)) = fetch::parse_section_spec(&section.to_ascii_uppercase()) else { return Ok(None) };
            let root = crate::mime::parse(&raw);
            match fetch::section_bytes(&raw, &root, &p, &spec) {
                Some(d) => d,
                None => return Ok(None),
            }
        };
        Ok(Some(match partial {
            Some((o, l)) => {
                let s = o.min(data.len());
                let e = match l {
                    Some(l) => o.saturating_add(l).min(data.len()),
                    None => data.len(),
                };
                data[s..e].to_vec()
            }
            None => data,
        }))
    }

    /// Record new keywords on the mailbox (and announce them when selected).
    async fn add_keywords(&mut self, mailbox_id: i64, flags: &[String]) -> anyhow::Result<()> {
        let new: Vec<String> = flags.iter().filter(|f| !f.starts_with('\\')).cloned().collect();
        if new.is_empty() {
            return Ok(());
        }
        let mb = self.state.db.mailbox_by_id(mailbox_id).await?;
        let Some(mb) = mb else { return Ok(()) };
        let mut kws: Vec<String> = mb.keywords.split_whitespace().map(String::from).collect();
        let mut changed = false;
        for k in new {
            if !kws.iter().any(|x| x.eq_ignore_ascii_case(&k)) {
                kws.push(k);
                changed = true;
            }
        }
        if changed {
            self.state.db.add_keywords(mailbox_id, &kws.join(" ")).await?;
        }
        Ok(())
    }

    // ------------------------------------------------------------ selected

    /// Bring the session view up to date and report changes.
    async fn sync(&mut self, allow_expunge: bool) -> anyhow::Result<()> {
        let (condstore, qresync, uidonly) = (self.condstore, self.qresync, self.uidonly);
        let Some(sel) = self.sel.as_mut() else { return Ok(()) };
        while sel.rx.try_recv().is_ok() {}
        let modseq = match self.state.db.mailbox_modseq_in(sel.mb.id, sel.mb.account_id).await? {
            Some(m) => m,
            None => {
                self.conn.say("* BYE", "Selected mailbox was deleted.");
                self.sel = None;
                self.logout = true;
                return Ok(());
            }
        };
        let pending_ghosts = sel.view.iter().any(|e| e.expunged);
        if modseq == sel.modseq && !(allow_expunge && pending_ghosts) {
            return self.refresh_contexts().await;
        }
        let rows = self.state.db.view(sel.mb.id).await?;
        let current: HashMap<i64, &crate::db::ViewRow> = rows.iter().map(|r| (r.uid, r)).collect();
        for e in sel.view.iter_mut() {
            if !current.contains_key(&e.uid) {
                e.expunged = true;
            }
        }
        // Before the EXPUNGEs, while the message numbers still hold.
        for c in &mut sel.contexts {
            if let Some(line) = c.drop_missing(&sel.view, &current) {
                self.conn.push(&line);
            }
        }
        if allow_expunge {
            if qresync || uidonly {
                let gone: Vec<i64> = sel.view.iter().filter(|e| e.expunged).map(|e| e.uid).collect();
                if !gone.is_empty() {
                    self.conn.push(&format!("* VANISHED {}\r\n", seq::compress(&gone)));
                    for u in &gone {
                        sel.recent.remove(u);
                    }
                    sel.view.retain(|e| !e.expunged);
                }
            } else {
                let mut i = sel.view.len();
                while i > 0 {
                    i -= 1;
                    if sel.view[i].expunged {
                        self.conn.push(&format!("* {} EXPUNGE\r\n", i + 1));
                        let uid = sel.view[i].uid;
                        sel.recent.remove(&uid);
                        sel.view.remove(i);
                    }
                }
            }
        }
        if let Some(mb) = self.state.db.mailbox_by_id(sel.mb.id).await? {
            let mut kws = sel.keywords.clone();
            for k in Self::merge_keywords(mb.keywords.split_whitespace().map(String::from).collect(), &rows) {
                if !kws.iter().any(|x| x.eq_ignore_ascii_case(&k)) {
                    kws.push(k);
                }
            }
            if kws != sel.keywords {
                sel.keywords = kws;
                let fl = Self::flag_list(&sel.keywords);
                self.conn.push(&format!("* FLAGS ({fl})\r\n"));
                if !sel.read_only {
                    self.conn.say("* OK", say!("[PERMANENTFLAGS ({} \\*)] Flags permitted.", fl));
                }
            }
            sel.mb.uidnext = mb.uidnext;
        }
        for (i, e) in sel.view.iter_mut().enumerate() {
            if e.expunged {
                continue;
            }
            if let Some(r) = current.get(&e.uid) {
                let flags_changed = norm_flags(&r.flags) != norm_flags(&e.flags);
                if flags_changed || r.modseq != e.modseq {
                    e.flags = r.flags.clone();
                    e.modseq = r.modseq;
                    if flags_changed || condstore {
                        let f = Self::fmt_flags(&e.flags, sel.recent.contains(&e.uid));
                        let ms = if condstore { format!(" MODSEQ ({})", e.modseq) } else { String::new() };
                        self.conn.push(&if uidonly {
                            format!("* {} UIDFETCH (FLAGS ({f}){ms})\r\n", e.uid)
                        } else {
                            format!("* {} FETCH (UID {} FLAGS ({f}){ms})\r\n", i + 1, e.uid)
                        });
                    }
                }
            }
        }
        let last = sel.view.last().map(|e| e.uid).unwrap_or(0);
        let new: Vec<&crate::db::ViewRow> = rows.iter().filter(|r| r.uid > last).collect();
        if !new.is_empty() {
            let mark = if sel.read_only { i64::MAX } else { self.state.db.claim_recent(sel.mb.id).await? };
            for r in new {
                if r.uid > mark && !self.rev2 {
                    sel.recent.insert(r.uid);
                }
                sel.view.push(Entry { uid: r.uid, flags: r.flags.clone(), expunged: false, modseq: r.modseq });
            }
            if self.rev2 {
                self.conn.push(&format!("* {} EXISTS\r\n", sel.view.len()));
            } else {
                self.conn.push(&format!("* {} EXISTS\r\n* {} RECENT\r\n", sel.view.len(), sel.recent.len()));
            }
        }
        sel.modseq = modseq;
        self.refresh_contexts().await
    }

    fn fmt_flags(flags: &str, recent: bool) -> String {
        let mut f = flags.to_string();
        if recent {
            if !f.is_empty() {
                f.push(' ');
            }
            f.push_str("\\Recent");
        }
        f
    }

    /// View indices for a sequence set argument.
    fn targets(&self, arg: Option<&Arg>, uid: bool) -> Result<Vec<usize>, Resp> {
        let sel = self.sel.as_ref().unwrap();
        if arg.and_then(|a| a.as_atom()) == Some("$") {
            // The saved search result, whether the command is UID or not.
            return Ok(sel.view.iter().enumerate().filter(|(_, e)| self.saved.contains(&e.uid)).map(|(i, _)| i).collect());
        }
        let set = arg
            .and_then(|a| a.as_atom())
            .and_then(SeqSet::parse)
            .ok_or_else(|| Resp::Bad("Invalid message set.".into()))?;
        if uid {
            let uids: Vec<i64> = sel.view.iter().map(|e| e.uid).collect();
            Ok(set.uid_indices(&uids))
        } else {
            set.msns(sel.view.len())
                .map(|v| v.into_iter().map(|n| n - 1).collect())
                .ok_or_else(|| Resp::Bad("Invalid message set.".into()))
        }
    }

    async fn expunge(&mut self, uidset: Option<SeqSet>) -> anyhow::Result<Resp> {
        let sel = self.sel.as_ref().unwrap();
        if sel.read_only || !sel.rights.contains('e') {
            return Ok(Resp::No("[READ-ONLY] Mailbox is read-only.".into()));
        }
        let uids: Vec<i64> = sel.view.iter().map(|e| e.uid).collect();
        let max = uids.last().copied().unwrap_or(0);
        let del: Vec<i64> = sel
            .view
            .iter()
            .filter(|e| !e.expunged && has_flag(&e.flags, "\\Deleted"))
            .filter(|e| uidset.as_ref().map(|s| s.contains(e.uid, max)).unwrap_or(true))
            .map(|e| e.uid)
            .collect();
        let (id, acc) = (sel.mb.id, sel.mb.account_id);
        self.expunge_uids(id, acc, &del).await?;
        Ok(Resp::Ok("Expunge completed.".into()))
    }

    async fn expunge_uids(&mut self, mailbox_id: i64, account_id: i64, uids: &[i64]) -> anyhow::Result<()> {
        if uids.is_empty() {
            return Ok(());
        }
        let every = self.progress_every();
        let (_, blobs, freed) = progress::during(&mut self.conn, &self.tag, every, self.state.db.expunge(mailbox_id, uids)).await?;
        self.state.db.add_usage(account_id, -freed).await?;
        self.state.hub.notify(mailbox_id);
        self.state.blobs.delete_all(&blobs).await;
        Ok(())
    }

    /// `RETURN (opts)` at the start of SEARCH/SORT arguments.
    fn parse_return(args: &[Arg]) -> Result<(Option<Vec<String>>, &[Arg]), Resp> {
        if args.first().and_then(|a| a.as_atom()).is_some_and(|a| a.eq_ignore_ascii_case("RETURN")) {
            let Some(Arg::List(opts)) = args.get(1) else {
                return Err(Resp::Bad("RETURN needs a list.".into()));
            };
            let mut out = vec![];
            let mut k = 0;
            while k < opts.len() {
                let o = opts[k].as_atom().unwrap_or("").to_ascii_uppercase();
                if o == "PARTIAL" {
                    // RFC 9394: PARTIAL <first>:<last>, negative counts from the end.
                    let range = opts.get(k + 1).and_then(|a| a.as_atom()).unwrap_or("");
                    if parse_partial(range).is_none() {
                        return Err(Resp::Bad("Invalid PARTIAL range.".into()));
                    }
                    out.push(format!("PARTIAL {range}"));
                    k += 2;
                    continue;
                }
                if !matches!(o.as_str(), "MIN" | "MAX" | "ALL" | "COUNT" | "SAVE" | "UPDATE" | "CONTEXT") {
                    return Err(Resp::Bad(say!("Unsupported RETURN option {}.", o)));
                }
                out.push(o);
                k += 1;
            }
            if out.iter().any(|o| o.starts_with("PARTIAL")) && out.iter().any(|o| o == "ALL") {
                return Err(Resp::Bad("PARTIAL and ALL can't be used together.".into()));
            }
            return Ok((Some(out), &args[2..]));
        }
        Ok((None, args))
    }

    /// SEARCHRES: with `SAVE` among the options, keep the hits as `$`;
    /// returns the options without it.
    fn save_result(&mut self, ret: Option<Vec<String>>, hits: &[usize]) -> Option<Vec<String>> {
        let mut opts = ret?;
        if let Some(p) = opts.iter().position(|o| o == "SAVE") {
            opts.remove(p);
            let sel = self.sel.as_ref().unwrap();
            self.saved = hits.iter().map(|&i| sel.view[i].uid).collect();
            if opts.is_empty() {
                return Some(opts);
            }
        } else if opts.is_empty() {
            // RETURN () means ALL.
            opts.push("ALL".into());
        }
        Some(opts)
    }

    /// Parse `[CHARSET x] keys`.
    fn parse_criteria(args: &[Arg], charset_required: bool) -> Result<search::Key, Resp> {
        let mut args = args;
        let has_charset = args.first().and_then(|a| a.as_atom()).is_some_and(|a| a.eq_ignore_ascii_case("CHARSET"));
        if has_charset || charset_required {
            let idx = usize::from(has_charset);
            let cs = args.get(idx).and_then(|a| a.string()).unwrap_or_default().to_ascii_uppercase();
            if cs != "UTF-8" && cs != "US-ASCII" {
                return Err(Resp::No("[BADCHARSET (US-ASCII UTF-8)] Unsupported charset.".into()));
            }
            args = &args[idx + 1..];
        }
        search::KeyParser::new(args).parse_all().map_err(|e| Resp::Bad(say!("Error in search criteria: {}.", e)))
    }

    /// View indices matching `key`, with the message rows used.
    async fn matching(&mut self, key: &search::Key) -> anyhow::Result<(Vec<usize>, HashMap<i64, crate::db::MessageRow>)> {
        let sel = self.sel.as_ref().unwrap();
        let needs = key.needs_content();
        let lo = sel.view.first().map(|e| e.uid).unwrap_or(0);
        let hi = sel.view.last().map(|e| e.uid).unwrap_or(0);
        let rows: HashMap<i64, crate::db::MessageRow> =
            self.state.db.messages_by_uids(sel.mb.id, lo, hi).await?.into_iter().map(|r| (r.uid, r)).collect();
        let max_uid = sel.view.last().map(|e| e.uid).unwrap_or(0);
        let max_msn = sel.view.len() as i64;
        let candidates = crate::dbx::fts_candidates(&self.state.db, sel.mb.id, key).await;
        let notes = if key.needs_annotations() {
            let me = self.account.as_ref().map(|a| a.id).unwrap_or(0);
            self.state.db.annotations(&rows.values().map(|r| r.id).collect::<Vec<_>>(), me).await?
        } else {
            HashMap::new()
        };
        let cmp = self.comparator;
        let mut hits = vec![];
        let mut ticker = progress::Ticker::new(self.progress_every());
        let total = sel.view.len();
        for (i, e) in sel.view.iter().enumerate() {
            if ticker.due() {
                // `sel` borrows the session, so the connection is reached directly.
                self.conn.push(&progress::line(self.conn.language, &self.tag, Some(i), Some(total)));
                let _ = tokio::time::timeout(self.progress_every(), self.conn.flush()).await;
            }
            if candidates.as_ref().is_some_and(|c| !c.contains(&e.uid)) {
                continue;
            }
            let Some(row) = rows.get(&e.uid) else { continue };
            let content = if needs {
                match self.state.blobs.get(&row.blob).await {
                    Ok(raw) => Some(search::Content::load(raw)),
                    Err(_) => None,
                }
            } else {
                None
            };
            let ctx = search::Ctx {
                msn: i as i64 + 1,
                max_msn,
                uid: e.uid,
                max_uid,
                flags: &e.flags,
                recent: sel.recent.contains(&e.uid),
                size: row.size,
                internal_date: row.internal_date,
                modseq: e.modseq,
                saved: self.saved.contains(&e.uid),
                email_id: row.id,
                thread_id: row.thread_id,
                saved_at: if row.saved_at > 0 { row.saved_at } else { row.internal_date },
                content: content.as_ref(),
                cmp,
                annotations: notes.get(&row.id).map(|v| v.as_slice()).unwrap_or(&[]),
            };
            if search::eval(key, &ctx) {
                hits.push(i);
            }
        }
        Ok((hits, rows))
    }

    /// `* ESEARCH (TAG "t") [UID] MIN.. MAX.. ALL.. COUNT.. [MODSEQ ..]`.
    /// `ids` are in result order; `ordered` keeps that order for ALL (ESORT).
    fn esearch(&mut self, opts: &[String], uid: bool, ids: &[(i64, i64)], ordered: bool, with_modseq: bool) {
        let mut s = format!("* ESEARCH (TAG \"{}\")", self.tag);
        if uid {
            s.push_str(" UID");
        }
        let mut returned: Vec<i64> = vec![];
        if !ids.is_empty() {
            let (min, max) = if ordered {
                (ids[0], ids[ids.len() - 1])
            } else {
                (*ids.iter().min_by_key(|x| x.0).unwrap(), *ids.iter().max_by_key(|x| x.0).unwrap())
            };
            if opts.iter().any(|o| o == "MIN") {
                s.push_str(&format!(" MIN {}", min.0));
                returned.push(min.1);
            }
            if opts.iter().any(|o| o == "MAX") {
                s.push_str(&format!(" MAX {}", max.0));
                returned.push(max.1);
            }
            if opts.iter().any(|o| o == "ALL") {
                let list: Vec<i64> = ids.iter().map(|x| x.0).collect();
                let set = if ordered { compress_ordered(&list) } else {
                    let mut l = list.clone();
                    l.sort_unstable();
                    seq::compress(&l)
                };
                s.push_str(&format!(" ALL {set}"));
                returned.extend(ids.iter().map(|x| x.1));
            }
        }
        if let Some(range) = opts.iter().find_map(|o| o.strip_prefix("PARTIAL ")) {
            let (a, b) = parse_partial(range).unwrap_or((1, 1));
            let n = ids.len() as i64;
            // 1-based positions; negative ones count back from the last result.
            let pos = |p: i64| if p < 0 { n + p + 1 } else { p };
            let (lo, hi) = (pos(a).min(pos(b)).max(1), pos(a).max(pos(b)).min(n));
            let window: &[(i64, i64)] = if lo <= hi && n > 0 { &ids[(lo - 1) as usize..hi as usize] } else { &[] };
            let list: Vec<i64> = window.iter().map(|x| x.0).collect();
            returned.extend(window.iter().map(|x| x.1));
            let set = if list.is_empty() {
                "NIL".to_string()
            } else if ordered {
                compress_ordered(&list)
            } else {
                let mut l = list.clone();
                l.sort_unstable();
                seq::compress(&l)
            };
            s.push_str(&format!(" PARTIAL ({range} {set})"));
        }
        if opts.iter().any(|o| o == "COUNT") {
            s.push_str(&format!(" COUNT {}", ids.len()));
            returned.extend(ids.iter().map(|x| x.1));
        }
        if with_modseq {
            if let Some(m) = returned.iter().max() {
                s.push_str(&format!(" MODSEQ {m}"));
            }
        }
        s.push_str("\r\n");
        self.conn.push(&s);
    }

    async fn search(&mut self, args: &[Arg], uid: bool) -> anyhow::Result<Resp> {
        let (mut ret, args) = match Self::parse_return(args) {
            Ok(x) => x,
            Err(r) => return Ok(r),
        };
        let wanted = match self.context_options(&mut ret) {
            Ok(w) => w,
            Err(r) => return Ok(r),
        };
        let args = match self.expand_filters(args, 0).await {
            Ok(a) => a,
            Err(r) => return Ok(r),
        };
        let key = match Self::parse_criteria(&args, false) {
            Ok(k) => k,
            Err(r) => return Ok(r),
        };
        let with_modseq = key.uses_modseq();
        if with_modseq {
            self.enable_condstore();
        }
        let (hits, _) = self.matching(&key).await?;
        let sel = self.sel.as_ref().unwrap();
        let ids: Vec<(i64, i64)> =
            hits.iter().map(|&i| (if uid { sel.view[i].uid } else { i as i64 + 1 }, sel.view[i].modseq)).collect();
        let ret = if wanted.nothing_else { ret } else { self.save_result(ret, &hits) };
        // IMAP4rev2 answers every SEARCH with ESEARCH (RFC 9051 7.3.4).
        let ret = if self.rev2 && ret.is_none() { Some(vec!["ALL".to_string()]) } else { ret };
        match ret {
            // SAVE alone: the result is kept, nothing is returned (RFC 5182 2.1).
            Some(opts) if opts.is_empty() && !wanted.nothing_else => {}
            Some(opts) => self.esearch(&opts, uid, &ids, false, with_modseq),
            None => {
                let mut line = String::from("* SEARCH");
                for (id, _) in &ids {
                    line.push_str(&format!(" {id}"));
                }
                if with_modseq {
                    if let Some(m) = ids.iter().map(|x| x.1).max() {
                        line.push_str(&format!(" (MODSEQ {m})"));
                    }
                }
                line.push_str("\r\n");
                self.conn.push(&line);
            }
        }
        if wanted.update {
            let sel = self.sel.as_ref().unwrap();
            let members = hits.iter().map(|&i| context::Member { key: Default::default(), uid: sel.view[i].uid }).collect();
            self.open_context(&key, &args, None, uid, members, wanted.started);
        }
        Ok(Resp::Ok("Search completed.".into()))
    }

    /// Sort/thread items for view indices (decoded headers, computed if missing).
    async fn items_for(&mut self, idx: &[usize], rows: &HashMap<i64, crate::db::MessageRow>, anns: &[(String, String)]) -> anyhow::Result<Vec<sort::Item>> {
        let me = self.account_id();
        let notes = if anns.is_empty() { HashMap::new() } else { self.state.db.annotations(&rows.values().map(|r| r.id).collect::<Vec<_>>(), me).await? };
        let sel = self.sel.as_ref().unwrap();
        let mut out = Vec::with_capacity(idx.len());
        let mut ticker = progress::Ticker::new(self.progress_every());
        for (n, &i) in idx.iter().enumerate() {
            if ticker.due() {
                self.conn.push(&progress::line(self.conn.language, &self.tag, Some(n), Some(idx.len())));
                let _ = tokio::time::timeout(self.progress_every(), self.conn.flush()).await;
            }
            let e = &sel.view[i];
            let Some(row) = rows.get(&e.uid) else { continue };
            out.push(self.sort_item(i as i64 + 1, row, anns, notes.get(&row.id)).await);
        }
        Ok(out)
    }

    /// What SORT and THREAD need of one message. `anns` are the ANNOTATION
    /// criteria, `notes` the message's annotations.
    async fn sort_item(&self, msn: i64, row: &crate::db::MessageRow, anns: &[(String, String)], notes: Option<&Vec<search::MessageAnnotation>>) -> sort::Item {
        let meta = match serde_json::from_str::<crate::mime::Meta>(&row.meta) {
            Ok(m) if !row.meta.is_empty() => m,
            _ => match self.state.blobs.get(&row.blob).await {
                Ok(raw) => crate::mime::meta_of(&raw, &crate::mime::parse(&raw)),
                Err(_) => Default::default(),
            },
        };
        let ann = anns
            .iter()
            .map(|(entry, attr)| {
                let found = notes.and_then(|l| l.iter().find(|(e, _, _)| e.eq_ignore_ascii_case(entry)));
                let v = found.and_then(|(_, p, sh)| if attr == "value.priv" { p.clone() } else { sh.clone() });
                v.map(|v| String::from_utf8_lossy(&v).into_owned()).unwrap_or_default()
            })
            .collect();
        sort::Item { msn, uid: row.uid, size: row.size, internal: row.internal_date, meta, ann }
    }

    async fn sort(&mut self, args: &[Arg], uid: bool) -> anyhow::Result<Resp> {
        let (mut ret, args) = match Self::parse_return(args) {
            Ok(x) => x,
            Err(r) => return Ok(r),
        };
        let wanted = match self.context_options(&mut ret) {
            Ok(w) => w,
            Err(r) => return Ok(r),
        };
        let Some(Arg::List(crit)) = args.first() else {
            return Ok(Resp::Bad("SORT expects sort criteria.".into()));
        };
        let atoms: Vec<String> = crit.iter().filter_map(|a| a.string()).collect();
        let (crits, anns) = match sort::parse_criteria_ann(&atoms) {
            Ok(c) => c,
            Err(e) => return Ok(Resp::Bad(say!("{}.", e))),
        };
        let rest = match self.expand_filters(&args[1..], 0).await {
            Ok(a) => a,
            Err(r) => return Ok(r),
        };
        let key = match Self::parse_criteria(&rest, true) {
            Ok(k) => k,
            Err(r) => return Ok(r),
        };
        let with_modseq = key.uses_modseq();
        if with_modseq {
            self.enable_condstore();
        }
        let (hits, rows) = self.matching(&key).await?;
        let mut items = self.items_for(&hits, &rows, &anns).await?;
        sort::sort_with(&mut items, &crits, self.comparator);
        let sel = self.sel.as_ref().unwrap();
        let ids: Vec<(i64, i64)> = items
            .iter()
            .map(|it| (it.id(uid), sel.view[(it.msn - 1) as usize].modseq))
            .collect();
        let ret = if wanted.nothing_else { ret } else { self.save_result(ret, &hits) };
        match ret {
            Some(opts) if opts.is_empty() && !wanted.nothing_else => {}
            Some(opts) => self.esearch(&opts, uid, &ids, true, with_modseq),
            None => {
                let mut line = String::from("* SORT");
                for (id, _) in &ids {
                    line.push_str(&format!(" {id}"));
                }
                line.push_str("\r\n");
                self.conn.push(&line);
            }
        }
        if wanted.update {
            let members = items.iter().map(|it| context::Member { key: sort::SortKey::new(it, &crits, self.comparator), uid: it.uid }).collect();
            self.open_context(&key, &rest, Some((crits, anns)), uid, members, wanted.started);
        }
        Ok(Resp::Ok("Sort completed.".into()))
    }

    async fn thread(&mut self, args: &[Arg], uid: bool) -> anyhow::Result<Resp> {
        let alg = args.first().and_then(|a| a.as_atom()).unwrap_or("").to_ascii_uppercase();
        let algorithm = match alg.as_str() {
            "REFS" => sort::thread_refs,
            "REFERENCES" => sort::thread_references,
            "ORDEREDSUBJECT" => sort::thread_orderedsubject,
            _ => return Ok(Resp::Bad("Unsupported threading algorithm.".into())),
        };
        let rest = match self.expand_filters(args.get(1..).unwrap_or(&[]), 0).await {
            Ok(a) => a,
            Err(r) => return Ok(r),
        };
        let key = match Self::parse_criteria(&rest, true) {
            Ok(k) => k,
            Err(r) => return Ok(r),
        };
        let (hits, rows) = self.matching(&key).await?;
        let items = self.items_for(&hits, &rows, &[]).await?;
        let t = algorithm(&items, uid);
        if t.is_empty() {
            self.conn.push("* THREAD\r\n");
        } else {
            self.conn.push(&format!("* THREAD {t}\r\n"));
        }
        Ok(Resp::Ok("Thread completed.".into()))
    }

    async fn fetch(&mut self, args: &[Arg], uid: bool) -> anyhow::Result<Resp> {
        if args.len() < 2 {
            return Ok(Resp::Bad("FETCH expects a message set and items.".into()));
        }
        let mut idx = match self.targets(args.first(), uid) {
            Ok(v) => v,
            Err(r) => return Ok(r),
        };
        let mut atts = match fetch::parse_atts(&args[1]) {
            Ok(a) => a,
            Err(e) => return Ok(Resp::Bad(say!("Error in IMAP command FETCH: {}.", e))),
        };
        let (mut changed_since, mut vanished) = (None::<i64>, false);
        if let Some(m) = args.get(2) {
            let Arg::List(mods) = m else { return Ok(Resp::Bad("Invalid FETCH modifiers.".into())) };
            let mut i = 0;
            while i < mods.len() {
                match mods[i].as_atom().map(|a| a.to_ascii_uppercase()).as_deref() {
                    Some("CHANGEDSINCE") => {
                        let Some(n) = mods.get(i + 1).and_then(|a| a.as_atom()).and_then(|a| a.parse::<i64>().ok()) else {
                            return Ok(Resp::Bad("CHANGEDSINCE needs a number.".into()));
                        };
                        changed_since = Some(n);
                        i += 1;
                    }
                    Some("VANISHED") => vanished = true,
                    _ => return Ok(Resp::Bad("Unknown FETCH modifier.".into())),
                }
                i += 1;
            }
            if args.len() > 3 || (vanished && (!uid || !self.qresync || changed_since.is_none())) {
                return Ok(Resp::Bad("Invalid FETCH modifiers.".into()));
            }
        }
        if changed_since.is_some() || atts.contains(&Att::ModSeq) {
            self.enable_condstore();
        }
        if atts.contains(&Att::ObjectId) {
            self.activate_objectid();
        }
        if self.uidonly {
            // UIDFETCH names the message by UID already (RFC 9586 3.3).
            atts.retain(|a| *a != Att::Uid);
        } else if uid && !atts.contains(&Att::Uid) {
            atts.insert(0, Att::Uid);
        }
        if (changed_since.is_some() || (self.condstore && atts.contains(&Att::Flags))) && !atts.contains(&Att::ModSeq) {
            atts.push(Att::ModSeq);
        }
        if let Some(cs) = changed_since {
            let sel = self.sel.as_ref().unwrap();
            idx.retain(|&i| sel.view[i].modseq > cs);
            if vanished {
                let set = args[0].as_atom().and_then(SeqSet::parse);
                let max = sel.mb.uidnext - 1;
                let mut v = self.state.db.vanished_since(sel.mb.id, cs).await?;
                if let Some(set) = set {
                    v.retain(|u| set.contains(*u, max));
                }
                if !v.is_empty() {
                    self.conn.push(&format!("* VANISHED (EARLIER) {}\r\n", seq::compress(&v)));
                }
            }
        }
        if idx.is_empty() {
            return Ok(Resp::Ok("Fetch completed.".into()));
        }
        let limit_code = match self.apply_limit(&mut idx, uid, false) {
            Ok(c) => c,
            Err(r) => return Ok(r),
        };
        let needs_content = atts.iter().any(|a| a.needs_content());
        let needs_parse = atts.iter().any(|a| a.needs_parse());
        let sets_seen = atts.iter().any(|a| a.sets_seen());
        let may_see = self.sel.as_ref().is_some_and(|s| s.rights.contains('s'));
        let (mb_id, read_only) = {
            let sel = self.sel.as_ref().unwrap();
            (sel.mb.id, sel.read_only)
        };
        let (lo, hi) = {
            let sel = self.sel.as_ref().unwrap();
            (sel.view[idx[0]].uid, sel.view[*idx.last().unwrap()].uid)
        };
        let rows: HashMap<i64, crate::db::MessageRow> =
            self.state.db.messages_by_uids(mb_id, lo, hi).await?.into_iter().map(|r| (r.uid, r)).collect();
        let notes = if atts.iter().any(|a| matches!(a, Att::Annotation(_))) {
            let me = self.account_id();
            self.state.db.annotations(&rows.values().map(|r| r.id).collect::<Vec<_>>(), me).await?
        } else {
            HashMap::new()
        };
        let mut missing = false;
        let mut seen_updates = vec![];
        for i in idx {
            let (euid, eflags, recent, emodseq) = {
                let sel = self.sel.as_ref().unwrap();
                let e = &sel.view[i];
                (e.uid, e.flags.clone(), sel.recent.contains(&e.uid), e.modseq)
            };
            let Some(row) = rows.get(&euid) else {
                missing = true;
                continue;
            };
            let mut flags = eflags;
            let mut add_flags = false;
            if sets_seen && !read_only && may_see && !has_flag(&flags, "\\Seen") {
                flags = if flags.is_empty() { "\\Seen".into() } else { format!("{flags} \\Seen") };
                seen_updates.push(FlagUpdate { uid: euid, flags: flags.clone() });
                if let Some(e) = self.sel.as_mut().unwrap().view.get_mut(i) {
                    e.flags = flags.clone();
                }
                add_flags = !atts.contains(&Att::Flags);
            }
            let raw = if needs_content {
                match self.state.blobs.get(&row.blob).await {
                    Ok(r) => Some(r),
                    Err(e) => {
                        tracing::error!("message {} unreadable: {e:#}", row.blob);
                        missing = true;
                        continue;
                    }
                }
            } else {
                None
            };
            let parsed = raw.as_ref().filter(|_| needs_parse).map(|r| crate::mime::parse(r));
            let mut buf: Vec<u8> = if self.uidonly { format!("* {euid} UIDFETCH (") } else { format!("* {} FETCH (", i + 1) }.into_bytes();
            let mut items: Vec<&Att> = atts.iter().collect();
            let flags_att = Att::Flags;
            if add_flags {
                items.push(&flags_att);
            }
            let literal = |buf: &mut Vec<u8>, key: &str, data: &[u8], binary: bool| {
                let tilde = if binary && data.contains(&0) { "~" } else { "" };
                buf.extend_from_slice(format!("{key} {tilde}{{{}}}\r\n", data.len()).as_bytes());
                buf.extend_from_slice(data);
            };
            let slice = |d: &[u8], partial: &Option<(usize, usize)>| -> Vec<u8> {
                match partial {
                    Some((o, c)) => {
                        let s = (*o).min(d.len());
                        let e = o.saturating_add(*c).min(d.len());
                        d[s..e].to_vec()
                    }
                    None => d.to_vec(),
                }
            };
            for (n, a) in items.into_iter().enumerate() {
                if n > 0 {
                    buf.push(b' ');
                }
                let push = |buf: &mut Vec<u8>, s: String| buf.extend_from_slice(s.as_bytes());
                match a {
                    Att::Uid => push(&mut buf, format!("UID {euid}")),
                    Att::Flags => push(&mut buf, format!("FLAGS ({})", Self::fmt_flags(&flags, recent))),
                    Att::InternalDate => push(&mut buf, format!("INTERNALDATE \"{}\"", fetch::format_internal_date(row.internal_date))),
                    Att::Size => push(&mut buf, format!("RFC822.SIZE {}", row.size)),
                    Att::Envelope => push(&mut buf, format!("ENVELOPE {}", row.envelope)),
                    Att::Body => push(&mut buf, format!("BODY {}", row.body)),
                    Att::BodyStructure => push(&mut buf, format!("BODYSTRUCTURE {}", row.bodystructure)),
                    Att::ModSeq => push(&mut buf, format!("MODSEQ ({emodseq})")),
                    Att::EmailId => push(&mut buf, format!("EMAILID (e{})", row.id)),
                    Att::ObjectId => push(&mut buf, format!("OBJECTID (EMAILID e{} THREADID t{})", row.id, row.thread_id)),
                    Att::ThreadId => push(&mut buf, format!("THREADID (t{})", row.thread_id)),
                    Att::SaveDate => {
                        let t = if row.saved_at > 0 { row.saved_at } else { row.internal_date };
                        push(&mut buf, format!("SAVEDATE \"{}\"", fetch::format_internal_date(t)))
                    }
                    Att::Preview => {
                        let preview = match serde_json::from_str::<crate::mime::Meta>(&row.meta) {
                            Ok(m) if !row.meta.is_empty() => m.preview,
                            _ => match self.state.blobs.get(&row.blob).await {
                                Ok(r) => crate::mime::meta_of(&r, &crate::mime::parse(&r)).preview,
                                Err(_) => String::new(),
                            },
                        };
                        // RFC 8970: at most 256 characters, no line breaks.
                        let preview: String = preview.chars().filter(|c| !c.is_control()).take(256).collect();
                        let mut s = String::from("PREVIEW ");
                        crate::mime::imap_string(&mut s, preview.as_bytes());
                        push(&mut buf, s)
                    }
                    Att::Annotation(req) => push(&mut buf, annotate::format(req, notes.get(&row.id).unwrap_or(&vec![]))),
                    Att::Rfc822 => literal(&mut buf, "RFC822", raw.as_ref().unwrap(), false),
                    Att::Rfc822Header | Att::Rfc822Text => {
                        let r = raw.as_ref().unwrap();
                        let root = crate::mime::parse(r);
                        if matches!(a, Att::Rfc822Header) {
                            literal(&mut buf, "RFC822.HEADER", root.header_bytes(r), false);
                        } else {
                            literal(&mut buf, "RFC822.TEXT", root.body_bytes(r), false);
                        }
                    }
                    Att::Section { path, spec, partial, label, .. } => {
                        let r = raw.as_ref().unwrap();
                        let mut key = format!("BODY[{label}]");
                        match fetch::section_bytes(r, parsed.as_ref().unwrap(), path, spec) {
                            None => push(&mut buf, format!("{key} NIL")),
                            Some(d) => {
                                if let Some((o, _)) = partial {
                                    key.push_str(&format!("<{o}>"));
                                }
                                literal(&mut buf, &key, &slice(&d, partial), false);
                            }
                        }
                    }
                    Att::Binary { path, partial, label, .. } => {
                        let r = raw.as_ref().unwrap();
                        let mut key = format!("BINARY[{label}]");
                        match fetch::binary_bytes(r, parsed.as_ref().unwrap(), path) {
                            None => push(&mut buf, format!("{key} NIL")),
                            Some(Err(())) => return Ok(Resp::No("[UNKNOWN-CTE] Unknown Content-Transfer-Encoding.".into())),
                            Some(Ok(d)) => {
                                if let Some((o, _)) = partial {
                                    key.push_str(&format!("<{o}>"));
                                }
                                literal(&mut buf, &key, &slice(&d, partial), true);
                            }
                        }
                    }
                    Att::BinarySize { path, label } => {
                        let r = raw.as_ref().unwrap();
                        match fetch::binary_bytes(r, parsed.as_ref().unwrap(), path) {
                            None => push(&mut buf, format!("BINARY.SIZE[{label}] NIL")),
                            Some(Err(())) => return Ok(Resp::No("[UNKNOWN-CTE] Unknown Content-Transfer-Encoding.".into())),
                            Some(Ok(d)) => push(&mut buf, format!("BINARY.SIZE[{label}] {}", d.len())),
                        }
                    }
                }
            }
            buf.extend_from_slice(b")\r\n");
            self.conn.push_bytes(&buf);
            if self.conn.out.len() > 512 * 1024 {
                self.conn.flush().await?;
            }
        }
        if !seen_updates.is_empty() {
            self.state.db.set_flags(mb_id, &seen_updates).await?;
            self.state.hub.notify(mb_id);
        }
        if missing {
            return Ok(Resp::No("[EXPUNGEISSUED] Some of the requested messages no longer exist.".into()));
        }
        Ok(Resp::Ok(Text::from("Fetch completed.").coded(&limit_code)))
    }



    async fn store(&mut self, args: &[Arg], uid: bool) -> anyhow::Result<Resp> {
        let mut a = 1;
        let mut unchanged_since = None;
        if let Some(Arg::List(m)) = args.get(1) {
            if m.len() != 2 || !m[0].as_atom().is_some_and(|x| x.eq_ignore_ascii_case("UNCHANGEDSINCE")) {
                return Ok(Resp::Bad("Unknown STORE modifier.".into()));
            }
            let Some(n) = m[1].as_atom().and_then(|x| x.parse::<i64>().ok()) else {
                return Ok(Resp::Bad("UNCHANGEDSINCE needs a number.".into()));
            };
            unchanged_since = Some(n);
            a = 2;
            self.enable_condstore();
        }
        if args.len() < a + 2 {
            return Ok(Resp::Bad("STORE expects a message set, an item and flags.".into()));
        }
        let mut idx = match self.targets(args.first(), uid) {
            Ok(v) => v,
            Err(r) => return Ok(r),
        };
        let limit_code = match self.apply_limit(&mut idx, uid, false) {
            Ok(c) => c,
            Err(r) => return Ok(r),
        };
        let item = args[a].as_atom().unwrap_or("").to_ascii_uppercase();
        if item == "ANNOTATION" || item == "ANNOTATION.SILENT" {
            return self.store_annotation(&idx, &args[a + 1], uid, item.ends_with(".SILENT"), &limit_code).await;
        }
        let (mode, silent) = match item.as_str() {
            "FLAGS" => ('=', false),
            "FLAGS.SILENT" => ('=', true),
            "+FLAGS" => ('+', false),
            "+FLAGS.SILENT" => ('+', true),
            "-FLAGS" => ('-', false),
            "-FLAGS.SILENT" => ('-', true),
            _ => return Ok(Resp::Bad(say!("Invalid STORE item {}.", item))),
        };
        let raw_flags: Vec<&Arg> = match &args[a + 1] {
            Arg::List(l) => l.iter().collect(),
            _ => args[a + 1..].iter().collect(),
        };
        let mut flags: Vec<String> = vec![];
        for f in raw_flags {
            let Some(s) = f.as_atom() else { return Ok(Resp::Bad("Invalid flag.".into())) };
            if s.eq_ignore_ascii_case("\\Recent") {
                return Ok(Resp::Bad("Error in IMAP command STORE: Invalid system flag \\Recent.".into()));
            }
            match canonical_flag(s) {
                Some(c) => {
                    if !flags.iter().any(|x| x.eq_ignore_ascii_case(&c)) {
                        flags.push(c)
                    }
                }
                None => return Ok(Resp::Bad(say!("Error in IMAP command STORE: Invalid flag {}.", s))),
            }
        }
        let sel = self.sel.as_ref().unwrap();
        if sel.read_only {
            return Ok(Resp::No("[READ-ONLY] Mailbox is read-only.".into()));
        }
        // RFC 4314 §4: flags there's no right to are left alone; it fails
        // only where that leaves nothing, or `FLAGS` would add them.
        let denied = Resp::No("[NOPERM] You may not change those flags here.".into());
        // For `FLAGS`, the messages by the flags each keeps that way.
        let mut keeping: std::collections::BTreeMap<Vec<String>, Vec<i64>> = Default::default();
        if mode == '=' {
            if !['s', 'w', 't'].iter().any(|r| sel.rights.contains(*r)) {
                return Ok(denied);
            }
            for e in idx.iter().map(|&i| &sel.view[i]).filter(|e| !e.expunged) {
                let fixed: Vec<String> = e.flags.split_whitespace().filter(|f| !f.eq_ignore_ascii_case("\\Recent") && !sel.rights.contains(acl::flag_right(f))).map(String::from).collect();
                if flags.iter().any(|f| !sel.rights.contains(acl::flag_right(f)) && !fixed.iter().any(|x| x.eq_ignore_ascii_case(f))) {
                    return Ok(denied);
                }
                keeping.entry(fixed).or_default().push(e.uid);
            }
        } else if !flags.is_empty() {
            flags.retain(|f| sel.rights.contains(acl::flag_right(f)));
            if flags.is_empty() {
                return Ok(denied);
            }
        }
        let mb_id = sel.mb.id;
        let targets: Vec<(usize, i64)> = idx.iter().filter(|&&i| !sel.view[i].expunged).map(|&i| (i, sel.view[i].uid)).collect();
        let uids: Vec<i64> = targets.iter().map(|t| t.1).collect();
        if !flags.is_empty() && mode != '-' {
            self.add_keywords(mb_id, &flags).await?;
        }
        let res = if mode == '=' {
            let mut all = crate::db::FlagResult::default();
            for (fixed, uids) in &keeping {
                let mut set = flags.clone();
                set.extend(fixed.iter().filter(|f| !flags.iter().any(|x| x.eq_ignore_ascii_case(f))).cloned());
                let r = self.state.db.modify_flags(mb_id, uids, mode, &set, unchanged_since).await?;
                all.rows.extend(r.rows);
                all.modified.extend(r.modified);
            }
            all.modified.sort_unstable();
            all
        } else {
            self.state.db.modify_flags(mb_id, &uids, mode, &flags, unchanged_since).await?
        };
        let result: HashMap<i64, (String, i64)> = res.rows.into_iter().map(|(u, f, m)| (u, (f, m))).collect();
        self.state.hub.notify(mb_id);
        self.sync_keywords().await?;
        let (condstore, uidonly) = (self.condstore, self.uidonly);
        let sel = self.sel.as_mut().unwrap();
        let mut flagged: Vec<i64> = vec![];
        for &(i, uid_) in &targets {
            let Some((f, m)) = result.get(&uid_) else { continue };
            let changed = sel.view[i].modseq != *m;
            if changed {
                flagged.push(uid_);
            }
            sel.view[i].flags = f.clone();
            sel.view[i].modseq = *m;
            let uid_part = if uid { format!("UID {uid_} ") } else { String::new() };
            if !silent {
                let fl = Self::fmt_flags(f, sel.recent.contains(&uid_));
                let ms = if condstore { format!(" MODSEQ ({m})") } else { String::new() };
                self.conn.push(&if uidonly { format!("* {uid_} UIDFETCH (FLAGS ({fl}){ms})\r\n") } else { format!("* {} FETCH ({uid_part}FLAGS ({fl}){ms})\r\n", i + 1) });
            } else if condstore && changed {
                self.conn.push(&if uidonly { format!("* {uid_} UIDFETCH (MODSEQ ({m}))\r\n") } else { format!("* {} FETCH ({uid_part}MODSEQ ({m}))\r\n", i + 1) });
            }
        }
        if !flagged.is_empty() {
            if let (Some(me), Some(mb)) = (self.account.clone(), self.sel.as_ref().map(|s| s.mb.clone())) {
                imapsieve::run(&self.state, &me, &mb, &flagged, "FLAG", &flags).await;
            }
        }
        let sel = self.sel.as_mut().unwrap();
        if !res.modified.is_empty() {
            let ids: Vec<i64> = if uid {
                res.modified.clone()
            } else {
                let mut v: Vec<i64> = res
                    .modified
                    .iter()
                    .filter_map(|u| sel.view.iter().position(|e| e.uid == *u).map(|p| p as i64 + 1))
                    .collect();
                v.sort_unstable();
                v
            };
            return Ok(Resp::Ok(say!("[MODIFIED {}] Conditional STORE failed.", seq::compress(&ids))));
        }
        Ok(Resp::Ok(Text::from("Store completed.").coded(&limit_code)))
    }

    /// STORE ... ANNOTATION (RFC 5257 4.4): set or remove annotation values.
    async fn store_annotation(&mut self, idx: &[usize], arg: &Arg, uid: bool, silent: bool, limit_code: &str) -> anyhow::Result<Resp> {
        let changes = match annotate::parse_store(arg) {
            Ok(c) => c,
            Err(e) if e.has_code() => return Ok(Resp::No(e)),
            Err(e) => return Ok(Resp::Bad(e)),
        };
        let me = self.account_id();
        let (mb_id, owner, rights, read_only) = {
            let sel = self.sel.as_ref().unwrap();
            (sel.mb.id, sel.mb.account_id, sel.rights.clone(), sel.read_only)
        };
        // value.priv needs read access; value.shared needs write access.
        if read_only && changes.iter().any(|c| c.1 == "value.shared") {
            return Ok(Resp::No("[READ-ONLY] Mailbox is read-only.".into()));
        }
        if changes.iter().any(|c| c.1 == "value.shared") && owner != me && !rights.contains('w') {
            return Ok(Resp::No("[NOPERM] You may not set shared annotations here.".into()));
        }
        let targets: Vec<(usize, i64)> = {
            let sel = self.sel.as_ref().unwrap();
            idx.iter().filter(|&&i| !sel.view[i].expunged).map(|&i| (i, sel.view[i].uid)).collect()
        };
        if targets.is_empty() {
            return Ok(Resp::Ok("Store completed.".into()));
        }
        let lo = targets.iter().map(|t| t.1).min().unwrap_or(0);
        let hi = targets.iter().map(|t| t.1).max().unwrap_or(0);
        let rows: HashMap<i64, i64> = self.state.db.messages_by_uids(mb_id, lo, hi).await?.into_iter().map(|r| (r.uid, r.id)).collect();
        for (_, u) in &targets {
            let Some(id) = rows.get(u) else { continue };
            if changes.iter().any(|c| c.2.is_some()) && self.state.db.annotation_count(*id).await? >= annotate::MAX_ENTRIES {
                return Ok(Resp::No("[ANNOTATE TOOMANY] Too many annotations on this message.".into()));
            }
            for (entry, attr, value) in &changes {
                let o = if attr == "value.shared" { 0 } else { me };
                self.state.db.set_annotation(*id, o, entry, value.as_deref()).await?;
            }
        }
        let uids: Vec<i64> = targets.iter().map(|t| t.1).collect();
        let modseq = self.state.db.touch_messages(mb_id, &uids).await?;
        self.state.hub.notify(mb_id);
        let (condstore, uidonly) = (self.condstore, self.uidonly);
        let notes = self.state.db.annotations(&rows.values().copied().collect::<Vec<_>>(), me).await?;
        let req = annotate::Request { entries: changes.iter().map(|c| c.0.clone()).collect(), attrs: changes.iter().map(|c| c.1.clone()).collect() };
        let sel = self.sel.as_mut().unwrap();
        for (i, u) in &targets {
            sel.view[*i].modseq = modseq;
            let mut items = vec![];
            if uid && !uidonly {
                items.push(format!("UID {u}"));
            }
            if !silent {
                let empty = vec![];
                items.push(annotate::format(&req, rows.get(u).and_then(|id| notes.get(id)).unwrap_or(&empty)));
            }
            if condstore {
                items.push(format!("MODSEQ ({modseq})"));
            }
            if silent && !condstore {
                continue;
            }
            self.conn.push(&if uidonly { format!("* {u} UIDFETCH ({})\r\n", items.join(" ")) } else { format!("* {} FETCH ({})\r\n", i + 1, items.join(" ")) });
        }
        Ok(Resp::Ok(Text::from("Store completed.").coded(limit_code)))
    }

    async fn sync_keywords(&mut self) -> anyhow::Result<()> {
        let Some(sel) = self.sel.as_mut() else { return Ok(()) };
        if let Some(mb) = self.state.db.mailbox_by_id(sel.mb.id).await? {
            let mut kws = sel.keywords.clone();
            for k in mb.keywords.split_whitespace() {
                if !kws.iter().any(|x| x.eq_ignore_ascii_case(k)) {
                    kws.push(k.to_string());
                }
            }
            if kws != sel.keywords {
                sel.keywords = kws;
                let fl = Self::flag_list(&sel.keywords);
                self.conn.push(&format!("* FLAGS ({fl})\r\n"));
                self.conn.say("* OK", say!("[PERMANENTFLAGS ({} \\*)] Flags permitted.", fl));
            }
        }
        Ok(())
    }

    async fn copy(&mut self, args: &[Arg], uid: bool, mv: bool) -> anyhow::Result<Resp> {
        if args.len() != 2 {
            return Ok(Resp::Bad("Expected a message set and a mailbox.".into()));
        }
        let mut idx = match self.targets(args.first(), uid) {
            Ok(v) => v,
            Err(r) => return Ok(r),
        };
        let limit_code = match self.apply_limit(&mut idx, uid, true) {
            Ok(c) => c,
            Err(r) => return Ok(r),
        };
        let Some(name) = self.mailbox_arg(args.get(1)) else {
            return Ok(Resp::Bad("Invalid mailbox name.".into()));
        };
        if let Some(url) = self.referral_for(&name).await? {
            return Ok(Resp::No(say!("[REFERRAL {}] This mailbox is on another server.", url)));
        }
        let Some((dst, dst_rights)) = self.resolve_mb(&name).await? else {
            return Ok(Resp::No("[TRYCREATE] Mailbox doesn't exist.".into()));
        };
        if !dst_rights.contains('i') {
            return Ok(Resp::No("[NOPERM] You may not add messages to that mailbox.".into()));
        }
        if self.only_snooze(&dst) {
            return Ok(Resp::No("[CANNOT] Only SNOOZE puts messages there.".into()));
        }
        self.file_into(&idx, &limit_code, dst, if mv { Filing::Move } else { Filing::Copy }).await
    }

    /// Whether mail gets into this mailbox by SNOOZE alone
    /// (draft-ietf-extra-email-snooze §3.1).
    fn only_snooze(&self, mb: &Mailbox) -> bool {
        mb.special_use == crate::snooze::ROLE && self.state.settings().imap.snooze
    }

    /// `SNOOZE set date-time [+FLAGS (..)] [-FLAGS (..)] [mailbox]`
    /// (draft-ietf-extra-email-snooze §3.2).
    async fn snooze(&mut self, args: &[Arg], uid: bool) -> anyhow::Result<Resp> {
        if args.len() < 2 {
            return Ok(Resp::Bad("Expected a message set and a time.".into()));
        }
        let mut idx = match self.targets(args.first(), uid) {
            Ok(v) => v,
            Err(r) => return Ok(r),
        };
        let limit_code = match self.apply_limit(&mut idx, uid, true) {
            Ok(c) => c,
            Err(r) => return Ok(r),
        };
        let until = match &args[1] {
            Arg::Str(d) => fetch::parse_internal_date(&String::from_utf8_lossy(d)),
            _ => None,
        };
        let Some(until) = until else {
            return Ok(Resp::Bad("Invalid date-time.".into()));
        };
        let mut rest = &args[2..];
        let mut changes: [Vec<String>; 2] = Default::default();
        for (item, flags) in ["+FLAGS", "-FLAGS"].into_iter().zip(&mut changes) {
            if !rest.first().and_then(|a| a.as_atom()).is_some_and(|a| a.eq_ignore_ascii_case(item)) {
                continue;
            }
            let Some(Arg::List(list)) = rest.get(1) else {
                return Ok(Resp::Bad(say!("{} needs a list of flags.", item)));
            };
            for f in list {
                match f.as_atom().filter(|s| !s.eq_ignore_ascii_case("\\Recent")).and_then(canonical_flag) {
                    Some(c) => flags.push(c),
                    None => return Ok(Resp::Bad("Invalid flag.".into())),
                }
            }
            rest = &rest[2..];
        }
        let back = match rest {
            [] => None,
            [m] => match self.mailbox_arg(Some(m)) {
                Some(n) => Some(n),
                None => return Ok(Resp::Bad("Invalid mailbox name.".into())),
            },
            _ => return Ok(Resp::Bad("Unexpected SNOOZE argument.".into())),
        };
        let me = self.account_id();
        let sel = self.sel.as_ref().unwrap();
        let owner = sel.mb.account_id;
        // Before a snoozed mailbox is made for nothing.
        if sel.read_only || !sel.rights.contains('t') || !sel.rights.contains('e') {
            return Ok(Resp::No("[READ-ONLY] Mailbox is read-only.".into()));
        }
        if idx.iter().all(|&i| sel.view[i].expunged) {
            return Ok(Resp::Ok("No messages snoozed.".into()));
        }
        let (move_to, back_rights) = match back {
            Some(name) => {
                if let Some(url) = self.referral_for(&name).await? {
                    return Ok(Resp::No(say!("[REFERRAL {}] This mailbox is on another server.", url)));
                }
                let Some((mb, rights)) = self.resolve_mb(&name).await? else {
                    return Ok(Resp::No("[TRYCREATE] Mailbox doesn't exist.".into()));
                };
                if mb.account_id != owner || mb.special_use == crate::snooze::ROLE {
                    return Ok(Resp::No("[CANNOT] Messages can't come back to that mailbox.".into()));
                }
                (Some(mb.id), rights)
            }
            None => match self.state.db.mailbox(owner, "INBOX").await? {
                Some(mb) => (None, self.rights_on(&mb).await?),
                None => (None, String::new()),
            },
        };
        // The server moves and flags them later, so the rights are checked now.
        if !back_rights.contains('i') {
            return Ok(Resp::No("[NOPERM] You may not add messages to that mailbox.".into()));
        }
        if changes.iter().flatten().any(|f| !back_rights.contains(acl::flag_right(f))) {
            return Ok(Resp::No("[NOPERM] You may not change these flags there.".into()));
        }
        let snoozed = self.state.db.mailbox_by_special(owner, crate::snooze::ROLE).await?;
        let dst = match snoozed {
            Some(mb) if !self.rights_on(&mb).await?.contains('i') => None,
            Some(mb) => Some(mb),
            None if owner != me => None,
            None => Some(self.state.db.snoozed_mailbox(owner).await?),
        };
        let Some(dst) = dst else {
            return Ok(Resp::No("[NOPERM] You may not snooze messages in that account.".into()));
        };
        let [add, remove] = changes;
        let s = Snooze { until, move_to, target: None, keywords: crate::snooze::flag_changes(&add, &remove) };
        self.file_into(&idx, &limit_code, dst, Filing::Snooze(&s)).await
    }

    /// COPY, MOVE and SNOOZE once `dst` is known to take the messages.
    async fn file_into(&mut self, idx: &[usize], limit_code: &str, dst: Mailbox, how: Filing<'_>) -> anyhow::Result<Resp> {
        let mv = !matches!(how, Filing::Copy);
        let acc = dst.account_id;
        let sel = self.sel.as_ref().unwrap();
        if mv && (sel.read_only || !sel.rights.contains('t') || !sel.rights.contains('e')) {
            return Ok(Resp::No("[READ-ONLY] Mailbox is read-only.".into()));
        }
        let src_owner = sel.mb.account_id;
        let src_junk = sel.mb.special_use.contains("\\Junk");
        let src_id = sel.mb.id;
        let uids: Vec<i64> = idx.iter().filter(|&&i| !sel.view[i].expunged).map(|&i| sel.view[i].uid).collect();
        if uids.is_empty() {
            let done = match how {
                Filing::Copy => "No messages copied.",
                Filing::Move => "No messages moved.",
                Filing::Snooze(_) => "No messages snoozed.",
            };
            return Ok(Resp::Ok(done.into()));
        }
        // Message limit: copies, and moves into another person's mailbox.
        if (!mv || src_owner != acc) && !crate::server::message_room(&self.state, acc, uids.len() as i64).await? {
            return Ok(Resp::No("[OVERQUOTA] Too many messages.".into()));
        }
        // Quota: copies count against the account.
        if let Some(a) = self.state.db.get_account(acc).await? {
            if a.quota_bytes > 0 && !mv {
                let rows = self.state.db.messages_by_uids(src_id, uids[0], *uids.last().unwrap()).await?;
                let add: i64 = rows.iter().filter(|r| uids.contains(&r.uid)).map(|r| r.size).sum();
                if a.used_bytes + add > a.quota_bytes {
                    return Ok(Resp::No("[OVERQUOTA] Quota exceeded.".into()));
                }
            }
        }
        // Train the spam filter from the user's own corrections.
        let dst_junk = dst.special_use.contains("\\Junk");
        let dst_trash = dst.special_use.contains("\\Trash");
        if dst_junk != src_junk && !(src_junk && dst_trash) {
            if let Ok(rows) = self.state.db.messages_by_uids(src_id, uids[0], *uids.last().unwrap()).await {
                for r in rows.into_iter().filter(|r| uids.contains(&r.uid)) {
                    crate::filter::bayes::learn_blob(&self.state, self.account_id(), r.blob, dst_junk);
                }
            }
        }
        // Within one account a move keeps each message (and its EMAILID, RFC
        // 8474); into another account's shared mailbox it's a copy and expunge.
        let in_place = mv && src_owner == acc;
        let on_move = match how {
            Filing::Snooze(s) => OnMove::Snooze(s),
            _ => OnMove::Wake,
        };
        let every = self.progress_every();
        let pairs = if in_place {
            progress::during(&mut self.conn, &self.tag, every, self.state.db.move_messages_with(src_id, &uids, dst.id, on_move)).await?
        } else {
            let (pairs, added) = progress::during(&mut self.conn, &self.tag, every, self.state.db.copy_messages(src_id, &uids, dst.id)).await?;
            self.state.db.add_usage(acc, added).await?;
            pairs
        };
        if !in_place {
            self.state.db.copy_annotations(src_id, dst.id, &pairs).await?;
        }
        // Zero-access, Open mode: resealed to the destination mailbox's key.
        crate::za::reseal_soon(&self.state, acc, crate::za::Scope::Mailbox(dst.id));
        self.state.hub.notify(dst.id);
        let dst = self.state.db.mailbox_by_id(dst.id).await?.unwrap_or(dst);
        let src_uids: Vec<i64> = pairs.iter().map(|p| p.0).collect();
        let dst_uids: Vec<i64> = pairs.iter().map(|p| p.1).collect();
        // IMAPSIEVE (RFC 6785): the destination's script runs on what came in.
        let me = self.account.clone();
        if let Some(me) = &me {
            imapsieve::run(&self.state, me, &dst, &dst_uids, "COPY", &[]).await;
        }
        let code = if pairs.is_empty() {
            String::new()
        } else {
            format!("[COPYUID {} {} {}] ", dst.uidvalidity, seq::compress(&src_uids), seq::compress(&dst_uids))
        };
        if mv {
            self.conn.say("* OK", Text::from("Moved UIDs.").coded(&code));
            if !in_place {
                let (_, blobs, freed) = self.state.db.expunge(src_id, &src_uids).await?;
                self.state.db.add_usage(src_owner, -freed).await?;
                self.state.blobs.delete_all(&blobs).await;
            }
            self.state.hub.notify(src_id);
            let done = if matches!(how, Filing::Snooze(_)) { "Snooze completed." } else { "Move completed." };
            return Ok(Resp::Ok(Text::from(done).coded(limit_code)));
        }
        if !limit_code.is_empty() {
            self.conn.say("* OK", Text::from("Copied.").coded(&code));
            return Ok(Resp::Ok(Text::from("Copy completed.").coded(limit_code)));
        }
        Ok(Resp::Ok(Text::from("Copy completed.").coded(&code)))
    }

    /// Resolve a mailbox name, including `Shared/<owner>/<folder>`.
    /// Returns the mailbox (named as the client sees it) and our rights.
    async fn resolve_mb(&self, name: &str) -> anyhow::Result<Option<(Mailbox, String)>> {
        let acc = self.account_id();
        if let Some(rest) = name.strip_prefix("Shared/") {
            let Some((owner, folder)) = rest.split_once('/') else { return Ok(None) };
            let Some(o) = self.state.db.account_by_email(owner).await? else { return Ok(None) };
            let folder = normalize_mailbox(folder);
            if o.id == acc {
                return Ok(self.state.db.mailbox(acc, &folder).await?.map(|m| (m, acl::ALL_RIGHTS.to_string())));
            }
            let Some(mut mb) = self.state.db.mailbox(o.id, &folder).await? else { return Ok(None) };
            let me = self.account.as_ref().map(|a| a.email.clone()).unwrap_or_default();
            let rights = self.state.db.rights_for(mb.id, &me).await?;
            if !rights.contains('l') && !rights.contains('r') {
                return Ok(None);
            }
            mb.name = name.to_string();
            return Ok(Some((mb, rights)));
        }
        Ok(self.state.db.mailbox(acc, name).await?.map(|m| (m, acl::ALL_RIGHTS.to_string())))
    }

    /// Our rights on a mailbox of any account.
    async fn rights_on(&self, mb: &Mailbox) -> anyhow::Result<String> {
        if mb.account_id == self.account_id() {
            return Ok(acl::ALL_RIGHTS.to_string());
        }
        let me = self.account.as_ref().map(|a| a.email.clone()).unwrap_or_default();
        self.state.db.rights_for(mb.id, &me).await
    }

    /// SETACL, DELETEACL, GETACL, LISTRIGHTS, MYRIGHTS (RFC 4314).
    async fn acl_cmd(&mut self, cmd: &str, args: &[Arg]) -> anyhow::Result<Resp> {
        let Some(name) = self.mailbox_arg(args.first()) else {
            return Ok(Resp::Bad("Invalid mailbox name.".into()));
        };
        let Some((mb, rights)) = self.resolve_mb(&name).await? else {
            return Ok(Resp::No("[NONEXISTENT] Mailbox doesn't exist.".into()));
        };
        let owner = mb.account_id == self.account_id();
        let mut quoted = String::new();
        crate::mime::imap_string(&mut quoted, name.as_bytes());
        match cmd {
            "MYRIGHTS" => {
                self.conn.push(&format!("* MYRIGHTS {quoted} {rights}\r\n"));
                return Ok(Resp::Ok("Myrights completed.".into()));
            }
            _ if !owner && !rights.contains('a') => return Ok(Resp::No("[NOPERM] You may not administer this mailbox.".into())),
            "GETACL" => {
                let mut line = format!("* ACL {quoted}");
                if let Some(o) = self.state.db.get_account(mb.account_id).await? {
                    line.push_str(&format!(" \"{}\" {}", o.email, acl::ALL_RIGHTS));
                }
                for (id, r) in self.state.db.acl(mb.id).await? {
                    line.push(' ');
                    crate::mime::imap_string(&mut line, id.as_bytes());
                    line.push_str(&format!(" {r}"));
                }
                self.conn.push(&format!("{line}\r\n"));
                return Ok(Resp::Ok("Getacl completed.".into()));
            }
            _ => {}
        }
        let Some(ident) = args.get(1).and_then(|a| a.string()).map(|s| s.to_ascii_lowercase()) else {
            return Ok(Resp::Bad("Missing identifier.".into()));
        };
        // RFC 4314 §2: "-identifier" entries take rights away from it.
        let negative = acl::is_negative(&ident);
        let subject = acl::subject(&ident);
        if subject.is_empty() || acl::is_negative(subject) || ident.len() > 320 || ident.chars().any(|c| c.is_control()) {
            return Ok(Resp::Bad("Invalid identifier.".into()));
        }
        let is_owner = self.state.db.get_account(mb.account_id).await?.is_some_and(|o| o.email == subject);
        let valid_ident = subject == "anyone" || subject == "authenticated" || is_owner || self.state.db.account_by_email(subject).await?.is_some();
        match cmd {
            "LISTRIGHTS" => {
                let mut line = format!("* LISTRIGHTS {quoted} ");
                crate::mime::imap_string(&mut line, ident.as_bytes());
                if is_owner && negative {
                    // The owner's rights can't be taken away.
                    line.push_str(" \"\"");
                } else if is_owner {
                    line.push_str(&format!(" {}", acl::ALL_RIGHTS));
                } else {
                    line.push_str(" \"\" l r s w i p k x t e a");
                }
                self.conn.push(&format!("{line}\r\n"));
                Ok(Resp::Ok("Listrights completed.".into()))
            }
            "DELETEACL" => {
                self.state.db.set_acl(mb.id, &ident, "").await?;
                Ok(Resp::Ok("Deleteacl completed.".into()))
            }
            _ => {
                // SETACL mailbox identifier [+|-]rights
                if !valid_ident {
                    return Ok(Resp::No("No such user.".into()));
                }
                if is_owner && negative {
                    return Ok(Resp::No("[CANNOT] The mailbox owner's rights can't be revoked.".into()));
                }
                let Some(spec) = args.get(2).and_then(|a| a.string()) else {
                    return Ok(Resp::Bad("Missing rights.".into()));
                };
                let current = self.state.db.acl(mb.id).await?.into_iter().find(|(i, _)| *i == ident).map(|(_, r)| r).unwrap_or_default();
                let new = if let Some(add) = spec.strip_prefix('+') {
                    acl::normalize(&format!("{current}{add}"))
                } else if let Some(del) = spec.strip_prefix('-') {
                    acl::normalize(del).map(|d| current.chars().filter(|c| !d.contains(*c)).collect())
                } else {
                    acl::normalize(&spec)
                };
                let Some(new) = new else { return Ok(Resp::Bad("Invalid rights.".into())) };
                self.state.db.set_acl(mb.id, &ident, &new).await?;
                self.state.event("info", "imap", &format!("{} set ACL on {} for {ident}: {new}", self.account.as_ref().map(|a| a.email.as_str()).unwrap_or(""), name));
                Ok(Resp::Ok("Setacl completed.".into()))
            }
        }
    }

    /// Mailbox id for METADATA ("" = server = 0) and whether we may write shared entries.
    async fn metadata_target(&self, name: &str) -> anyhow::Result<Option<(i64, i64, String)>> {
        if name.is_empty() {
            let admin = self.account.as_ref().is_some_and(|a| a.is_admin());
            return Ok(Some((0, 0, if admin { acl::ALL_RIGHTS.to_string() } else { "lr".to_string() })));
        }
        Ok(self.resolve_mb(name).await?.map(|(m, r)| (m.id, m.account_id, r)))
    }

    async fn getmetadata(&mut self, args: &[Arg]) -> anyhow::Result<Resp> {
        let mut i = 0;
        let mut maxsize: Option<usize> = None;
        let mut depth = "0".to_string();
        if let Some(Arg::List(opts)) = args.first() {
            let mut j = 0;
            while j < opts.len() {
                match opts[j].as_atom().map(|a| a.to_ascii_uppercase()).as_deref() {
                    Some("MAXSIZE") => {
                        maxsize = opts.get(j + 1).and_then(|a| a.as_atom()).and_then(|a| a.parse().ok());
                        j += 1;
                    }
                    Some("DEPTH") => {
                        depth = opts.get(j + 1).and_then(|a| a.as_atom()).unwrap_or("0").to_ascii_lowercase();
                        j += 1;
                    }
                    _ => return Ok(Resp::Bad("Unknown GETMETADATA option.".into())),
                }
                j += 1;
            }
            i = 1;
        }
        let Some(name) = self.mailbox_arg(args.get(i)) else { return Ok(Resp::Bad("Missing mailbox.".into())) };
        let entries: Vec<String> = match args.get(i + 1) {
            Some(Arg::List(l)) => l.iter().filter_map(|a| a.string()).collect(),
            Some(a) => a.string().into_iter().collect(),
            None => return Ok(Resp::Bad("Missing entries.".into())),
        };
        let Some((mbid, owner, rights)) = self.metadata_target(&name).await? else {
            return Ok(Resp::No("[NONEXISTENT] Mailbox doesn't exist.".into()));
        };
        if !rights.contains('r') && !rights.contains('l') {
            return Ok(Resp::No("[NOPERM] Permission denied.".into()));
        }
        let me = self.account_id();
        let shared_owner = if mbid == 0 { 0 } else { -owner.max(1) };
        let all = self.state.db.metadata(mbid, &[me, shared_owner]).await?;
        let mut out: Vec<(String, Vec<u8>)> = vec![];
        let mut longest = 0usize;
        for e in &entries {
            let lower = e.to_ascii_lowercase();
            let (scope_owner, rel) = if let Some(r) = lower.strip_prefix("/private") { (me, r.to_string()) } else if let Some(r) = lower.strip_prefix("/shared") { (shared_owner, r.to_string()) } else { continue };
            for (o, n, v) in &all {
                if *o != scope_owner {
                    continue;
                }
                let nl = n.to_ascii_lowercase();
                let prefix = if lower.starts_with("/private") { "/private" } else { "/shared" };
                let matched = nl == rel
                    || (depth == "1" && nl.strip_prefix(&format!("{rel}/")).is_some_and(|x| !x.contains('/')))
                    || (depth == "infinity" && nl.starts_with(&format!("{rel}/")));
                if matched {
                    if maxsize.is_some_and(|m| v.len() > m) {
                        longest = longest.max(v.len());
                        continue;
                    }
                    out.push((format!("{prefix}{n}"), v.clone()));
                }
            }
        }
        if !out.is_empty() {
            let mut line = String::from("* METADATA ");
            crate::mime::imap_string(&mut line, name.as_bytes());
            line.push_str(" (");
            for (k, (n, v)) in out.iter().enumerate() {
                if k > 0 {
                    line.push(' ');
                }
                crate::mime::imap_string(&mut line, n.as_bytes());
                line.push(' ');
                if v.iter().any(|b| *b == b'\r' || *b == b'\n' || *b == b'"' || *b == b'\\' || *b >= 0x80 || *b == 0) {
                    line.push_str(&format!("{{{}}}\r\n", v.len()));
                    self.conn.push(&line);
                    self.conn.push_bytes(v);
                    line = String::new();
                } else {
                    line.push('"');
                    line.push_str(&String::from_utf8_lossy(v));
                    line.push('"');
                }
            }
            line.push_str(")\r\n");
            self.conn.push(&line);
        }
        if longest > 0 {
            return Ok(Resp::Ok(say!("[METADATA LONGENTRIES {}] Getmetadata completed.", longest)));
        }
        Ok(Resp::Ok("Getmetadata completed.".into()))
    }

    async fn setmetadata(&mut self, args: &[Arg]) -> anyhow::Result<Resp> {
        let Some(name) = self.mailbox_arg(args.first()) else { return Ok(Resp::Bad("Missing mailbox.".into())) };
        let Some(Arg::List(pairs)) = args.get(1) else { return Ok(Resp::Bad("Expected a list of entries and values.".into())) };
        let Some((mbid, owner, rights)) = self.metadata_target(&name).await? else {
            return Ok(Resp::No("[NONEXISTENT] Mailbox doesn't exist.".into()));
        };
        let me = self.account_id();
        let shared_owner = if mbid == 0 { 0 } else { -owner.max(1) };
        if pairs.len() % 2 != 0 {
            return Ok(Resp::Bad("Entries and values must come in pairs.".into()));
        }
        for pair in pairs.chunks(2) {
            let Some(entry) = pair[0].string() else { return Ok(Resp::Bad("Invalid entry.".into())) };
            if !acl::valid_entry(&entry) {
                return Ok(Resp::Bad("Invalid entry name.".into()));
            }
            let lower = entry.to_ascii_lowercase();
            let private = lower.starts_with("/private");
            if !private && !rights.contains('w') && !(mbid != 0 && owner == me) {
                return Ok(Resp::No("[NOPERM] You may not set shared entries here.".into()));
            }
            let value = if pair[1].is_nil() { None } else { pair[1].bytes() };
            if let Some(v) = &value {
                if v.len() > 64 * 1024 {
                    return Ok(Resp::No(say!("[METADATA MAXSIZE {}] Value too large.", 64 * 1024i64)));
                }
            }
            let o = if private { me } else { shared_owner };
            let rel = if private { &entry[8..] } else { &entry[7..] };
            if value.is_some() && self.state.db.metadata_count(mbid, o).await? >= 200 && !self.state.db.metadata(mbid, &[o]).await?.iter().any(|(_, n, _)| n == rel) {
                return Ok(Resp::No("[METADATA TOOMANY] Too many entries.".into()));
            }
            self.state.db.set_metadata(o, mbid, rel, value.as_deref()).await?;
        }
        Ok(Resp::Ok("Setmetadata completed.".into()))
    }

    async fn idle(&mut self) -> anyhow::Result<Resp> {
        self.conn.say("+", "idling");
        self.sync(true).await?;
        self.conn.flush().await?;
        let timeout = Duration::from_secs(self.state.config.limits.idle_timeout_secs);
        let deadline = tokio::time::Instant::now() + timeout;
        let mut poll = tokio::time::interval(Duration::from_secs(30));
        poll.tick().await;
        loop {
            enum Ev {
                Data(std::io::Result<usize>),
                Change,
                // The mailbox that changed (None: the channel lagged).
                Others(Option<i64>),
                Poll,
                Timeout,
                Shutdown,
            }
            let shutdown = self.state.shutdown.clone();
            let ev = {
                let reader = &mut self.conn.reader;
                let rx = self.sel.as_mut().map(|s| &mut s.rx);
                let nrx = self.notify_rx.as_mut();
                tokio::select! {
                    r = tokio::io::AsyncBufReadExt::fill_buf(reader) => Ev::Data(r.map(|b| b.len())),
                    id = async {
                        match nrx {
                            Some(rx) => rx.recv().await.ok(),
                            None => std::future::pending::<Option<i64>>().await,
                        }
                    } => Ev::Others(id),
                    _ = async {
                        match rx {
                            Some(rx) => { let _ = rx.recv().await; }
                            None => std::future::pending::<()>().await,
                        }
                    } => Ev::Change,
                    _ = poll.tick() => Ev::Poll,
                    _ = tokio::time::sleep_until(deadline) => Ev::Timeout,
                    _ = shutdown.cancelled() => Ev::Shutdown,
                }
            };
            match ev {
                Ev::Data(Ok(0)) | Ev::Data(Err(_)) => {
                    self.logout = true;
                    return Ok(Resp::Ok("Idle ended.".into()));
                }
                Ev::Data(Ok(_)) => {
                    let line = match self.conn.read_line(1024).await {
                        Ok(l) => l,
                        Err(_) => {
                            self.logout = true;
                            return Ok(Resp::Bad("Idle aborted.".into()));
                        }
                    };
                    if line.eq_ignore_ascii_case(b"DONE") {
                        return Ok(Resp::Ok("Idle completed.".into()));
                    }
                    return Ok(Resp::Bad("Expected DONE.".into()));
                }
                Ev::Others(first) => {
                    self.notify_others_from(Some(first)).await?;
                    self.conn.flush().await?;
                }
                Ev::Change | Ev::Poll if self.revoked() => {
                    self.conn.say("* BYE", "[UNAVAILABLE] This mailbox left Open mode; sign in again.");
                    self.logout = true;
                    return Ok(Resp::Ok("Idle ended.".into()));
                }
                Ev::Change | Ev::Poll => {
                    self.sync(true).await?;
                    self.conn.flush().await?;
                    if self.logout {
                        return Ok(Resp::Ok("Idle ended.".into()));
                    }
                }
                Ev::Shutdown => {
                    self.conn.say("* BYE", "[UNAVAILABLE] Server shutting down, please reconnect shortly.");
                    self.logout = true;
                    return Ok(Resp::Ok("Idle ended.".into()));
                }
                Ev::Timeout => {
                    self.conn.say("* BYE", "Idle timeout.");
                    self.logout = true;
                    return Ok(Resp::Ok("Idle ended.".into()));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn matching() {
        assert!(list_match(b"*", b"a/b/c"));
        assert!(list_match(b"%", b"a"));
        assert!(!list_match(b"%", b"a/b"));
        assert!(list_match(b"a/%", b"a/b"));
        assert!(list_match(b"a*c", b"a/b/c"));
        assert!(!list_match(b"a%c", b"a/b/c"));
    }
}

#[cfg(test)]
mod name_tests {
    use super::*;

    #[test]
    fn names_and_urls_take_any_text() {
        for name in crate::util::accented("inbox/work") {
            normalize_mailbox(&name);
        }
        assert_eq!(normalize_mailbox("inbox/wörk"), "INBOX/wörk");
        for url in crate::util::accented("a%20b%2") {
            pct_decode(&url);
            urlauth::parse(&format!("imap://{url}@host/{url};uidvalidity=1/;uid=2;urlauth=anonymous"));
        }
        assert_eq!(pct_decode("%é%20"), "%é ");
    }
}
