//! Sieve interpreter: runs a parsed script against one message and returns
//! the actions to take. Pure (no I/O): everything the script may look at is
//! in `Env`.
mod body;

use super::edit::{Edit, Header};
use super::parse::{Arg, Command, Known, Script, Test};
use super::stored::{Seen, DEFAULT_SECONDS, MAX_SECONDS};
use jiff::tz::{Offset, TimeZone};
use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap};
use std::ops::Range;
use std::sync::Arc;
use std::time::{Duration, Instant};
use body::{mime_parts, too_many_fields, Clock, Loop, MimePart};

#[derive(Debug, Clone, PartialEq)]
pub enum Action {
    /// `special_use` (RFC 8579): the owner's folder with that attribute
    /// wins over `folder`, which is the fallback.
    FileInto { folder: String, flags: Vec<String>, create: bool, special_use: Option<String> },
    Keep { flags: Vec<String> },
    Redirect(Redirect),
    Reject { reason: String },
    Discard,
    Vacation(Vacation),
    Notify(Notice),
    Snooze(super::snooze::Snooze),
}

/// `redirect`, with what RFC 6009 has it ask of the next server.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Redirect {
    pub addr: String,
    pub notify: Option<String>,
    pub ret: Option<String>,
}

impl Redirect {
    /// Its envelope parameters (RFC 3461).
    pub fn dsn(&self) -> crate::outbound::Dsn {
        let mut d = crate::outbound::Dsn { ret: self.ret.clone().unwrap_or_default(), ..Default::default() };
        if let Some(n) = &self.notify {
            d.rcpts.insert(self.addr.clone(), crate::outbound::RcptDsn { notify: n.clone(), ..Default::default() });
        }
        d
    }
}

/// `notify` (RFC 5435).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Notice {
    pub method: String,
    pub message: Option<String>,
    pub importance: Option<u8>,
}

/// `processcalendar` (RFC 9671).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct ProcessCalendar {
    pub allow_public: bool,
    pub addresses: Vec<String>,
    pub updates_only: bool,
    pub calendar: Option<String>,
    pub delete_cancelled: bool,
    /// Only what organizers in the address book send.
    pub known_organizers: bool,
}

/// Runs a [`ProcessCalendar`]: its outcome and the reason.
pub type CalendarRunner<'a> = &'a dyn Fn(&ProcessCalendar) -> (String, String);

#[derive(Debug, Clone, PartialEq, Default)]
pub struct Vacation {
    pub seconds: i64,
    pub subject: Option<String>,
    pub from: Option<String>,
    pub addresses: Vec<String>,
    pub mime: bool,
    pub handle: String,
    pub reason: String,
    /// RFC 8580 `:fcc`: where a copy of the reply is filed.
    pub fcc: Option<Fcc>,
}

/// A folder for a copy of a vacation reply (RFC 8580), with fileinto's
/// `:create`, `:flags` and `:specialuse`.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Fcc {
    pub folder: String,
    pub flags: Vec<String>,
    pub create: bool,
    pub special_use: Option<String>,
}

/// What the script can see.
pub struct Env<'a> {
    /// Header fields in message order: (lower-case name, decoded unfolded value).
    pub headers: Vec<(String, String)>,
    pub body_text: &'a str,
    pub raw: &'a [u8],
    pub size: u64,
    pub envelope_from: String,
    pub envelope_to: String,
    /// The account's folders (for mailboxexists).
    pub folders: Vec<String>,
    /// (folder, special-use attribute) pairs (for specialuse_exists).
    pub special_uses: Vec<(String, String)>,
    /// Other scripts of the account (for include).
    pub scripts: HashMap<String, Script>,
    /// 0 = not scanned; 1..=10 per RFC 5235.
    pub spamtest: u8,
    /// 0 = not scanned, 1 = clean, 5 = infected.
    pub virustest: u8,
    pub now: jiff::Timestamp,
    /// RFC 5183 `environment` items (`location`, `phase`, and IMAPSIEVE's
    /// `imap.cause`, `imap.mailbox`, … from RFC 6785).
    pub environment: HashMap<String, String>,
    /// The message's flags before the script (IMAPSIEVE): imap4flags
    /// starts from them.
    pub initial_flags: Vec<String>,
    /// (MAILBOXID, stored name) of the account's folders (RFC 9042).
    pub mailbox_ids: Vec<(String, String)>,
    /// The addresses in the account's address books, for scripts that use
    /// `extlists`; `None` where they can't be read.
    pub address_book: Option<std::sync::Arc<std::collections::HashSet<String>>>,
    /// Puts calendar data in the account's calendar, where mail arrives.
    pub calendar: Option<CalendarRunner<'a>>,
    pub annotation: Option<AnnotationReader<'a>>,
    /// Whether an id was seen before; `None` where no mail is delivered
    /// (RFC 7352 §3.4).
    pub seen: Option<SeenReader<'a>>,
    /// The address of the account whose script it is.
    pub owner: String,
    /// Converts a body part; where there's none, `convert` fails.
    pub convert: Option<Converter<'a>>,
    /// Whether `foreverypart` starts with the message itself when it has
    /// parts (`sieve.foreverypart_message`).
    pub message_as_part: bool,
}

/// Makes one part of a message into what's asked for; `None` if it can't.
pub type Converter<'a> = &'a dyn Fn(&[u8], &crate::mime::Part, &crate::imap::transcode::Target) -> Option<crate::imap::transcode::Converted>;

/// Reads an annotation of a folder, or of the server.
pub type AnnotationReader<'a> = &'a dyn Fn(Option<&str>, &str) -> Result<Option<String>, String>;

/// Whether an id was seen before, by its key (`stored::key`).
pub type SeenReader<'a> = &'a dyn Fn(&str) -> Result<bool, String>;

pub struct Outcome {
    pub actions: Vec<Action>,
    /// For each action, the message as the script had changed it by then.
    pub edited: Vec<Option<Edit>>,
    /// The same for the implicit keep.
    pub kept: Option<Edit>,
    /// Ids `duplicate` tests looked at, to note once the mail is delivered.
    pub seen: Vec<Seen>,
    /// Implicit keep still applies.
    pub keep: bool,
    /// Flags for the implicit keep (imap4flags).
    pub flags: Vec<String>,
    pub errors: Vec<String>,
}

struct Run<'a, 'e> {
    env: &'e Env<'a>,
    requires: BTreeSet<String>,
    vars: HashMap<String, String>,
    /// The bytes in `vars`.
    stored: usize,
    matches: Vec<String>,
    flags: BTreeSet<String>,
    actions: Vec<Action>,
    edited: Vec<Option<Edit>>,
    /// The header fields as the script has changed them.
    headers: Cow<'e, [(String, String)]>,
    /// The message, once the script changed its body.
    message: Option<Arc<Vec<u8>>>,
    /// Its header as changed since then.
    header: Option<Header>,
    header_changes: usize,
    /// `header` as last given to an action, until it changes again.
    snapshot: Option<Arc<Vec<u8>>>,
    /// The body's text, read again after a change.
    text: Option<String>,
    /// The message before the first `enclose`.
    unenclosed: Option<Option<Edit>>,
    /// Body changes, and what they cost (`body::MAX_WORK`, `MAX_HELD`).
    changes: usize,
    work: usize,
    held: usize,
    conversions: usize,
    converting: Duration,
    clock: Clock,
    extracted: usize,
    seen: Vec<Seen>,
    cancel_keep: bool,
    stopped: bool,
    steps: usize,
    included: BTreeSet<String>,
    depth: usize,
    returned: bool,
    calendar_done: bool,
    /// The message's MIME parts in depth-first order, the message itself
    /// first (RFC 5703; filled for the extensions in `NEED_PARTS`).
    parts: Vec<MimePart>,
    /// The part the innermost foreverypart is on.
    cur: Option<usize>,
    /// The enclosing foreverypart loops, innermost last.
    loops: Vec<Loop>,
    /// A `break` on its way out: the loop name it names, if any.
    breaking: Option<Option<String>>,
}

/// Parameters of a structured header value (`type/sub; a=b; c="d"`).
fn header_params(v: &str) -> Vec<(String, String)> {
    crate::mime::parse_disposition(v.as_bytes()).map(|(_, p)| p).unwrap_or_default()
}

/// `duplicate`'s tags that take a value.
pub(super) const DUPLICATE_TAGS: &[&str] = &["handle", "header", "uniqueid", "seconds"];

/// RFC 5322 §2.2: printable ASCII but the colon.
pub(super) fn is_field_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 256 && s.bytes().all(|b| b.is_ascii_graphic() && b != b':')
}

const MAX_STEPS: usize = 100_000;
const MAX_ACTIONS: usize = 64;
/// Characters one `:matches` compares.
const MAX_COMPARED: usize = 10_000_000;
/// Addresses `redirect :list` sends to.
const MAX_LIST_REDIRECTS: usize = 8;
/// The longest variable, all of them, and the longest string with variables
/// in it, in bytes.
const MAX_VARIABLE: usize = 64 * 1024;
const MAX_STORED: usize = 8 << 20;
const MAX_EXPANDED: usize = 1 << 20;
/// Extensions that look at the message's MIME parts.
const NEED_PARTS: [&str; 6] = ["mime", "foreverypart", "extracttext", "replace", "enclose", "convert"];

pub fn run(script: &Script, env: &Env<'_>) -> Outcome {
    run_on(script, env, Clock::since(Instant::now()))
}

fn run_on(script: &Script, env: &Env<'_>, clock: Clock) -> Outcome {
    let needs_parts = NEED_PARTS.iter().any(|e| script.uses(e)) || env.scripts.values().any(|s| NEED_PARTS.iter().any(|e| s.uses(e)));
    let (parts, read) = match if env.headers.len() > super::deliver::MAX_FIELDS { Err(too_many_fields()) } else if needs_parts { mime_parts(env.raw) } else { Ok(vec![]) } {
        Ok(parts) => (parts, Ok(())),
        Err(e) => (vec![], Err(e)),
    };
    let mut r = Run {
        env,
        requires: script.requires.iter().cloned().collect(),
        vars: HashMap::new(),
        stored: 0,
        matches: vec![],
        flags: env.initial_flags.iter().cloned().collect(),
        actions: vec![],
        edited: vec![],
        headers: Cow::Borrowed(&env.headers),
        message: None,
        header: None,
        header_changes: 0,
        snapshot: None,
        text: None,
        unenclosed: None,
        changes: 0,
        work: 0,
        held: 0,
        conversions: 0,
        converting: Default::default(),
        clock,
        extracted: 0,
        seen: vec![],
        cancel_keep: false,
        stopped: false,
        steps: 0,
        included: BTreeSet::new(),
        depth: 0,
        returned: false,
        calendar_done: false,
        parts,
        cur: None,
        loops: vec![],
        breaking: None,
    };
    let mut errors = vec![];
    if let Err(e) = read.and_then(|()| r.block(&script.commands)) {
        errors.push(e);
        // RFC 5228 2.10.6: on a runtime error, fall back to implicit keep.
        (r.actions, r.edited) = r.actions.into_iter().zip(r.edited).filter(|(a, _)| !matches!(a, Action::Discard)).unzip();
        r.cancel_keep = false;
        // RFC 5293 §7: that keep has the original message; RFC 7352 §3: and
        // it isn't noted as seen.
        r.message = None;
        r.header = None;
        r.snapshot = None;
        r.seen.clear();
    }
    let flags: Vec<String> = r.flags.iter().cloned().collect();
    let kept = r.edit_now();
    Outcome { actions: r.actions, edited: r.edited, kept, seen: r.seen, keep: !r.cancel_keep, flags, errors }
}

// ------------------------------------------------------------------ helpers

#[derive(Clone, Copy, PartialEq)]
enum Comparator {
    Octet,
    CaseMap,
    Numeric,
}

#[derive(Clone, PartialEq)]
enum MatchType {
    Is,
    Contains,
    Matches,
    Regex,
    Value(String),
    Count(String),
    /// RFC 6134: in an external list.
    List,
}

pub(super) struct Opts {
    comparator: Comparator,
    mtype: MatchType,
    part: String,
    pub(super) positional: Vec<Arg>,
    tags: Vec<String>,
    pub(super) tag_values: HashMap<String, Arg>,
}

/// Split tagged arguments from positional ones. `with_value` lists tags
/// followed by an argument.
pub(super) fn opts(args: &[Arg], with_value: &[&str]) -> Opts {
    let mut o = Opts { comparator: Comparator::CaseMap, mtype: MatchType::Is, part: "all".into(), positional: vec![], tags: vec![], tag_values: HashMap::new() };
    let mut i = 0;
    while i < args.len() {
        match &args[i] {
            Arg::Tag(t) => {
                let t = t.as_str();
                match t {
                    "is" => o.mtype = MatchType::Is,
                    "contains" => o.mtype = MatchType::Contains,
                    "matches" => o.mtype = MatchType::Matches,
                    "regex" => o.mtype = MatchType::Regex,
                    "list" => o.mtype = MatchType::List,
                    "value" | "count" => {
                        let op = match args.get(i + 1) {
                            Some(Arg::Str(s)) => s.to_ascii_lowercase(),
                            _ => "eq".into(),
                        };
                        i += 1;
                        o.mtype = if t == "value" { MatchType::Value(op) } else { MatchType::Count(op) };
                    }
                    "comparator" => {
                        if let Some(Arg::Str(c)) = args.get(i + 1) {
                            o.comparator = match c.as_str() {
                                "i;octet" => Comparator::Octet,
                                "i;ascii-numeric" => Comparator::Numeric,
                                _ => Comparator::CaseMap,
                            };
                        }
                        i += 1;
                    }
                    "all" | "localpart" | "domain" | "user" | "detail" => o.part = t.to_string(),
                    _ if with_value.contains(&t) => {
                        if let Some(v) = args.get(i + 1) {
                            o.tag_values.insert(t.to_string(), v.clone());
                        }
                        i += 1;
                    }
                    _ => o.tags.push(t.to_string()),
                }
            }
            a => o.positional.push(a.clone()),
        }
        i += 1;
    }
    o
}

/// `v` with the modifiers of `set` and `extracttext`, in their order of
/// precedence (RFC 5229 §4.1).
/// RFC 5229 §4.1's modifiers, which change the case of US-ASCII only.
fn modified(o: &Opts, mut v: String) -> String {
    let has = |m: &str| o.tags.iter().any(|t| t == m);
    if has("lower") {
        v.make_ascii_lowercase();
    }
    if has("upper") {
        v.make_ascii_uppercase();
    }
    if has("lowerfirst") {
        let mut ch = v.chars();
        v = ch.next().map(|f| f.to_ascii_lowercase().to_string() + ch.as_str()).unwrap_or_default();
    }
    if has("upperfirst") {
        let mut ch = v.chars();
        v = ch.next().map(|f| f.to_ascii_uppercase().to_string() + ch.as_str()).unwrap_or_default();
    }
    if has("quotewildcard") {
        v = v.replace('\\', "\\\\").replace('*', "\\*").replace('?', "\\?");
    }
    if has("encodeurl") {
        // RFC 5435 §6: all but unreserved characters.
        v = v.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-._~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect();
    }
    if has("length") {
        v = v.chars().count().to_string();
    }
    v
}

fn numeric(s: &str) -> Option<u64> {
    let d: String = s.chars().take_while(|c| c.is_ascii_digit()).collect();
    if d.is_empty() {
        None
    } else {
        d.parse().ok().or(Some(u64::MAX))
    }
}

fn compare(cmp: Comparator, a: &str, b: &str) -> std::cmp::Ordering {
    match cmp {
        Comparator::Octet => a.as_bytes().cmp(b.as_bytes()),
        Comparator::CaseMap => a.to_ascii_lowercase().cmp(&b.to_ascii_lowercase()),
        Comparator::Numeric => match (numeric(a), numeric(b)) {
            (Some(x), Some(y)) => x.cmp(&y),
            (None, None) => std::cmp::Ordering::Equal,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (Some(_), None) => std::cmp::Ordering::Less,
        },
    }
}

fn relational(op: &str, ord: std::cmp::Ordering) -> bool {
    use std::cmp::Ordering::*;
    match op {
        "gt" => ord == Greater,
        "ge" => ord != Less,
        "lt" => ord == Less,
        "le" => ord != Greater,
        "ne" => ord != Equal,
        _ => ord == Equal,
    }
}

/// `:matches` glob with `*` and `?`: where in `s` each wildcard's match is,
/// each as short as it can be. Not recursive, as patterns may come from mail.
fn glob(pat: &[char], s: &[char], fold: bool) -> Option<Vec<Range<usize>>> {
    let eq = |a: char, b: char| if fold { a.eq_ignore_ascii_case(&b) } else { a == b };
    let mut found: Vec<Range<usize>> = vec![];
    let (mut p, mut at) = (0, 0);
    // After the last `*`: the pattern, and how many wildcards there were.
    let mut star = None;
    for _ in 0..MAX_COMPARED {
        match pat.get(p) {
            Some('*') => {
                found.push(at..at);
                p += 1;
                star = Some((p, found.len()));
                continue;
            }
            Some('?') if at < s.len() => {
                found.push(at..at + 1);
                (p, at) = (p + 1, at + 1);
                continue;
            }
            Some('\\') if p + 1 < pat.len() && at < s.len() && eq(pat[p + 1], s[at]) => {
                (p, at) = (p + 2, at + 1);
                continue;
            }
            Some(c) if (*c != '\\' || p + 1 == pat.len()) && at < s.len() && eq(*c, s[at]) => {
                (p, at) = (p + 1, at + 1);
                continue;
            }
            None if at == s.len() => return Some(found),
            _ => {}
        }
        // It doesn't fit here: the last `*` takes one more.
        let (after, wildcards) = star?;
        found.truncate(wildcards);
        let taken = &mut found[wildcards - 1];
        if taken.end >= s.len() {
            return None;
        }
        taken.end += 1;
        (p, at) = (after, taken.end);
    }
    None
}

fn match_one(o: &Opts, value: &str, key: &str, caps: &mut Vec<String>) -> bool {
    let fold = o.comparator == Comparator::CaseMap;
    match &o.mtype {
        MatchType::Is => compare(o.comparator, value, key) == std::cmp::Ordering::Equal,
        MatchType::Contains => {
            if fold {
                value.to_ascii_lowercase().contains(&key.to_ascii_lowercase())
            } else {
                value.contains(key)
            }
        }
        MatchType::Matches => {
            let p: Vec<char> = key.chars().collect();
            let s: Vec<char> = value.chars().collect();
            let Some(found) = glob(&p, &s, fold) else { return false };
            *caps = std::iter::once(value.to_string()).chain(found.into_iter().map(|w| s[w].iter().collect())).collect();
            true
        }
        MatchType::Regex => {
            let Ok(re) = regex::RegexBuilder::new(key).case_insensitive(fold).size_limit(1 << 20).build() else { return false };
            match re.captures(value) {
                Some(c) => {
                    *caps = c.iter().map(|m| m.map(|m| m.as_str().to_string()).unwrap_or_default()).collect();
                    true
                }
                None => false,
            }
        }
        MatchType::Value(op) => relational(op, compare(o.comparator, value, key)),
        MatchType::Count(_) | MatchType::List => false,
    }
}

/// Apply a match over values × keys (with :count handled on the number of
/// values). Both may be many, and the values the sender's.
fn match_any(o: &Opts, values: &[String], keys: &[String], caps: &mut Vec<String>, clock: &Clock) -> Result<bool, String> {
    if let MatchType::Count(op) = &o.mtype {
        let n = values.len().to_string();
        return Ok(keys.iter().any(|k| relational(op, compare(Comparator::Numeric, &n, k))));
    }
    for v in values {
        for k in keys {
            clock.check()?;
            if match_one(o, v, k, caps) {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// Addresses in a header value: `"Name" <a@b>, c@d` -> [a@b, c@d].
pub fn addresses(v: &str) -> Vec<String> {
    let mut out = vec![];
    let mut cur = String::new();
    let mut quoted = false;
    let mut angle = false;
    let mut depth = 0;
    let push = |cur: &mut String, out: &mut Vec<String>| {
        let s = cur.trim();
        if let (Some(a), Some(b)) = (s.rfind('<'), s.rfind('>')) {
            if a < b {
                out.push(s[a + 1..b].trim().to_string());
                cur.clear();
                return;
            }
        }
        let bare: String = s.split_whitespace().find(|w| w.contains('@')).unwrap_or(s).trim_matches(|c| c == '<' || c == '>' || c == '"').to_string();
        if !bare.is_empty() {
            out.push(bare);
        }
        cur.clear();
    };
    for c in v.chars() {
        match c {
            '"' if depth == 0 => {
                quoted = !quoted;
                cur.push(c);
            }
            '(' if !quoted => depth += 1,
            ')' if !quoted && depth > 0 => depth -= 1,
            _ if depth > 0 => {}
            '<' if !quoted => {
                angle = true;
                cur.push(c);
            }
            '>' if !quoted => {
                angle = false;
                cur.push(c);
            }
            ',' if !quoted && !angle => push(&mut cur, &mut out),
            ';' if !quoted && !angle => push(&mut cur, &mut out), // end of a group
            ':' if !quoted && !angle && !cur.contains('@') => cur.clear(), // group name
            _ => cur.push(c),
        }
    }
    push(&mut cur, &mut out);
    out
}

fn address_part(addr: &str, part: &str) -> Option<String> {
    let (local, domain) = addr.rsplit_once('@').unwrap_or((addr, ""));
    Some(match part {
        "localpart" => local.to_string(),
        "domain" => domain.to_string(),
        "user" => local.split_once('+').map(|(u, _)| u).unwrap_or(local).to_string(),
        "detail" => local.split_once('+')?.1.to_string(),
        _ => addr.to_string(),
    })
}

fn parse_date(v: &str) -> Option<jiff::ZonedDateTime> {
    let v = v.trim();
    crate::time::parse_rfc2822(v).or_else(|| {
        // Strip trailing comments like "(PST)".
        let cut = v.find('(').map(|i| &v[..i]).unwrap_or(v).trim();
        crate::time::parse_rfc2822(cut)
    })
}

fn date_part(d: &jiff::ZonedDateTime, part: &str) -> Option<String> {
    Some(match part {
        "year" => d.strftime("%Y").to_string(),
        "month" => d.strftime("%m").to_string(),
        "day" => d.strftime("%d").to_string(),
        "date" => d.strftime("%Y-%m-%d").to_string(),
        "julian" => (d.date().duration_since(jiff::civil::date(1858, 11, 17)).as_hours() / 24).to_string(),
        "hour" => d.strftime("%H").to_string(),
        "minute" => d.strftime("%M").to_string(),
        "second" => d.strftime("%S").to_string(),
        "time" => d.strftime("%H:%M:%S").to_string(),
        "iso8601" => d.strftime("%Y-%m-%dT%H:%M:%S%:z").to_string(),
        "std11" => d.strftime("%a, %-d %b %Y %H:%M:%S %z").to_string(),
        "zone" => d.strftime("%z").to_string(),
        "weekday" => d.weekday().to_sunday_zero_offset().to_string(),
        _ => return None,
    })
}

fn zone(z: &str) -> Option<Offset> {
    let z = z.trim();
    if z.len() != 5 || !z.is_ascii() {
        return None;
    }
    let sign = if z.starts_with('-') { -1 } else { 1 };
    let h: i32 = z[1..3].parse().ok()?;
    let m: i32 = z[3..5].parse().ok()?;
    Offset::from_seconds(sign * (h * 3600 + m * 60)).ok().filter(|_| h < 24)
}

impl Run<'_, '_> {
    fn has(&self, ext: &str) -> bool {
        self.requires.contains(ext)
    }

    /// Expand variables and encoded characters in a string argument.
    fn expand(&self, s: &str) -> String {
        if !s.contains("${") {
            return s.to_string();
        }
        let vars = self.has("variables");
        let enc = self.has("encoded-character");
        let mut out = String::with_capacity(s.len());
        let b: Vec<char> = s.chars().collect();
        let mut i = 0;
        while i < b.len() && out.len() < MAX_EXPANDED {
            if b[i] == '$' && b.get(i + 1) == Some(&'{') {
                if let Some(end) = b[i + 2..].iter().position(|c| *c == '}') {
                    let inner: String = b[i + 2..i + 2 + end].iter().collect();
                    let lower = inner.to_ascii_lowercase();
                    let mut replaced = None;
                    if enc {
                        if let Some(h) = lower.strip_prefix("hex:") {
                            let bytes: Option<Vec<u8>> = h.split_whitespace().map(|x| u8::from_str_radix(x, 16).ok()).collect();
                            replaced = bytes.and_then(|b| String::from_utf8(b).ok());
                        } else if let Some(u) = lower.strip_prefix("unicode:") {
                            let chars: Option<String> = u.split_whitespace().map(|x| u32::from_str_radix(x, 16).ok().and_then(char::from_u32)).collect();
                            replaced = chars;
                        }
                    }
                    if replaced.is_none() && vars {
                        if let Ok(n) = inner.parse::<usize>() {
                            replaced = Some(self.matches.get(n).cloned().unwrap_or_default());
                        } else if inner.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.') && !inner.is_empty() {
                            replaced = Some(self.vars.get(&lower).cloned().unwrap_or_default());
                        }
                    }
                    if let Some(r) = replaced {
                        out.push_str(&r);
                        i += 3 + end;
                        continue;
                    }
                }
            }
            out.push(b[i]);
            i += 1;
        }
        out
    }

    fn strs(&self, a: Option<&Arg>) -> Vec<String> {
        a.and_then(|a| a.strings()).unwrap_or_default().iter().map(|s| self.expand(s)).collect()
    }

    fn str1(&self, a: Option<&Arg>) -> String {
        self.strs(a).into_iter().next().unwrap_or_default()
    }

    fn header_values(&self, names: &[String]) -> Vec<String> {
        let names: Vec<String> = names.iter().map(|n| n.to_ascii_lowercase()).collect();
        self.headers.iter().filter(|(n, _)| names.contains(n)).map(|(_, v)| v.clone()).collect()
    }

    /// Header values for header/address/exists, honouring RFC 5703's
    /// `:mime` (the current part inside foreverypart) and `:anychild`
    /// (that part and every part in it), and `:type`, `:subtype`,
    /// `:contenttype` and `:param` on Content-Type-like fields.
    fn mime_values(&self, o: &Opts, names: &[String]) -> Vec<String> {
        let has = |t: &str| o.tags.iter().any(|x| x == t);
        if !has("mime") || self.parts.is_empty() {
            return self.header_values(names);
        }
        let at = self.cur.unwrap_or(0);
        let Some(part) = self.parts.get(at) else { return vec![] };
        let range = if has("anychild") { at..part.end } else { at..at + 1 };
        let names: Vec<String> = names.iter().map(|n| n.to_ascii_lowercase()).collect();
        let params: Option<Vec<String>> = o.tag_values.get("param").map(|a| self.strs(Some(a)).iter().map(|s| s.to_ascii_lowercase()).collect());
        let mut out = vec![];
        for p in &self.parts[range] {
            for n in &names {
                let mut vals: Vec<&String> = p.headers(self.base()).iter().filter(|(h, _)| h == n).map(|(_, v)| v).collect();
                // RFC 5703 4.1: a missing Content-Type is text/plain.
                let dflt;
                if vals.is_empty() && n == "content-type" && (has("type") || has("subtype") || has("contenttype")) {
                    dflt = format!("{}/{}", p.ctype, p.csub);
                    vals.push(&dflt);
                }
                for v in vals {
                    let bare = v.split(';').next().unwrap_or("").trim();
                    if let Some(want) = &params {
                        out.extend(header_params(v).into_iter().filter(|(k, _)| want.contains(&k.to_ascii_lowercase())).map(|(_, v)| v));
                    } else if has("type") {
                        out.push(bare.split('/').next().unwrap_or("").trim().to_string());
                    } else if has("subtype") {
                        out.push(bare.split_once('/').map(|(_, s)| s.trim()).unwrap_or("").to_string());
                    } else if has("contenttype") {
                        out.push(bare.to_string());
                    } else {
                        out.push(v.clone());
                    }
                }
            }
        }
        out
    }

    fn set_matches(&mut self, caps: Vec<String>) {
        if self.has("variables") && !caps.is_empty() {
            self.matches = caps;
        }
    }

    fn test(&mut self, t: &Test) -> Result<bool, String> {
        self.steps += 1;
        if self.steps > MAX_STEPS {
            return Err("script ran too long".into());
        }
        self.clock.check()?;
        if self.has("ihave") {
            self.check(|known| super::parse::check_test(known, t))?;
        }
        let mut caps = vec![];
        let r = match t.name.as_str() {
            "true" => true,
            "false" => false,
            "not" => !self.test(t.tests.first().ok_or("not needs a test")?)?,
            "allof" => {
                for x in &t.tests {
                    if !self.test(x)? {
                        return Ok(false);
                    }
                }
                true
            }
            "anyof" => {
                for x in &t.tests {
                    if self.test(x)? {
                        return Ok(true);
                    }
                }
                false
            }
            "exists" => {
                let o = opts(&t.args, &[]);
                let names = self.strs(o.positional.first());
                names.iter().all(|n| !self.mime_values(&o, std::slice::from_ref(n)).is_empty())
            }
            "size" => {
                let o = opts(&t.args, &[]);
                let n = match o.positional.first() {
                    Some(Arg::Num(n)) => *n,
                    _ => return Err("size needs a number".into()),
                };
                if o.tags.iter().any(|x| x == "over") {
                    self.size() > n
                } else {
                    self.size() < n
                }
            }
            "header" => {
                let o = opts(&t.args, &["index", "param"]);
                let names = self.strs(o.positional.first());
                let keys = self.strs(o.positional.get(1));
                let mut vals = self.mime_values(&o, &names);
                self.apply_index(&o, &mut vals);
                self.matching(&o, &vals, &keys, &mut caps)?
            }
            "address" | "envelope" => {
                let o = opts(&t.args, &["index", "param"]);
                let names = self.strs(o.positional.first());
                let keys = self.strs(o.positional.get(1));
                let addrs: Vec<String> = if t.name == "envelope" {
                    names
                        .iter()
                        .filter_map(|n| match n.to_ascii_lowercase().as_str() {
                            "from" => Some(self.env.envelope_from.clone()),
                            "to" => Some(self.env.envelope_to.clone()),
                            _ => None,
                        })
                        .collect()
                } else {
                    let mut vals = self.mime_values(&o, &names);
                    self.apply_index(&o, &mut vals);
                    vals.iter().flat_map(|v| addresses(v)).collect()
                };
                let parts: Vec<String> = addrs
                    .iter()
                    .filter_map(|a| if a.is_empty() && o.part != "all" { None } else { address_part(a, &o.part) })
                    .collect();
                self.matching(&o, &parts, &keys, &mut caps)?
            }
            "body" => {
                let o = opts(&t.args, &["content"]);
                let keys = self.strs(o.positional.first());
                let text = if o.tags.iter().any(|x| x == "raw") {
                    self.raw_body()
                } else {
                    self.body_text().into_owned()
                };
                let mut o2 = o;
                if o2.mtype == MatchType::Is {
                    // :is on a body compares the whole text.
                }
                if matches!(o2.mtype, MatchType::Value(_) | MatchType::Count(_)) {
                    o2.mtype = MatchType::Contains;
                }
                match_any(&o2, &[text], &keys, &mut caps, &self.clock)?
            }
            "string" => {
                let o = opts(&t.args, &[]);
                let src = self.strs(o.positional.first());
                let keys = self.strs(o.positional.get(1));
                let src: Vec<String> = if matches!(o.mtype, MatchType::Count(_)) { src.into_iter().filter(|s| !s.is_empty()).collect() } else { src };
                self.matching(&o, &src, &keys, &mut caps)?
            }
            "hasflag" => {
                let o = opts(&t.args, &[]);
                let (vars, keys) = if o.positional.len() >= 2 {
                    (Some(self.strs(o.positional.first())), self.strs(o.positional.get(1)))
                } else {
                    (None, self.strs(o.positional.first()))
                };
                let flags: Vec<String> = match vars {
                    Some(v) => v.iter().flat_map(|n| self.vars.get(&n.to_ascii_lowercase()).cloned().unwrap_or_default().split_whitespace().map(|s| s.to_string()).collect::<Vec<_>>()).collect(),
                    None => self.flags.iter().cloned().collect(),
                };
                match_any(&o, &flags, &keys, &mut caps, &self.clock)?
            }
            "mailboxexists" => {
                let names = self.strs(t.args.first());
                names.iter().all(|n| self.env.folders.iter().any(|f| f.eq_ignore_ascii_case(n) || (n.eq_ignore_ascii_case("inbox") && f.eq_ignore_ascii_case("inbox"))))
            }
            "mailboxidexists" => self.strs(t.args.first()).iter().all(|n| self.env.mailbox_ids.iter().any(|(id, _)| id == n)),
            "valid_ext_list" => self.strs(t.args.first()).iter().all(|n| super::lists::known(n)),
            "valid_notify_method" => self.strs(t.args.first()).iter().all(|m| super::notify::mailto(m).is_some()),
            // RFC 5436 §2.2: whether someone is online isn't known.
            "notify_method_capability" => {
                let o = opts(&t.args, &[]);
                let known = super::notify::mailto(&self.str1(o.positional.first())).is_some() && self.str1(o.positional.get(1)).eq_ignore_ascii_case("online");
                known && match_any(&o, &["maybe".into()], &self.strs(o.positional.get(2)), &mut caps, &self.clock)?
            }
            "specialuse_exists" => {
                // RFC 8579 §5: `specialuse_exists [<mailbox>] <attributes>`.
                let o = opts(&t.args, &[]);
                let (folder, uses) = if o.positional.len() >= 2 {
                    (Some(self.str1(o.positional.first())), self.strs(o.positional.get(1)))
                } else {
                    (None, self.strs(o.positional.first()))
                };
                let has_use = |u: &String| {
                    self.env.special_uses.iter().any(|(f, a)| a.eq_ignore_ascii_case(u) && folder.as_ref().is_none_or(|n| n == f || (n.eq_ignore_ascii_case("inbox") && f.eq_ignore_ascii_case("inbox"))))
                };
                uses.iter().all(has_use)
            }
            "environment" => {
                // RFC 5183: `environment [COMPARATOR] [MATCH-TYPE] <name> <key-list>`.
                let o = opts(&t.args, &[]);
                let name = self.str1(o.positional.first()).to_ascii_lowercase();
                let keys = self.strs(o.positional.get(1));
                let value = match name.as_str() {
                    "domain" | "host" => self.env.environment.get(&name).cloned().or_else(|| Some("localhost".into())),
                    "name" => Some("Picacho Server".into()),
                    "version" => Some(env!("CARGO_PKG_VERSION").into()),
                    "location" => self.env.environment.get("location").cloned().or_else(|| Some("MDA".into())),
                    "phase" => self.env.environment.get("phase").cloned().or_else(|| Some("during".into())),
                    n => self.env.environment.get(n).cloned(),
                };
                match value {
                    Some(v) => match_any(&o, &[v], &keys, &mut caps, &self.clock)?,
                    None => false,
                }
            }
            "spamtest" | "virustest" => {
                let o = opts(&t.args, &[]);
                let keys = self.strs(o.positional.first());
                let v = if t.name == "spamtest" { self.env.spamtest } else { self.env.virustest };
                let mut o2 = o;
                o2.comparator = Comparator::Numeric;
                match_any(&o2, &[v.to_string()], &keys, &mut caps, &self.clock)?
            }
            "date" | "currentdate" => {
                let o = opts(&t.args, &["zone", "index"]);
                let (date, part, keys) = if t.name == "date" {
                    let names = self.strs(o.positional.first());
                    let mut vals = self.header_values(&names);
                    self.apply_index(&o, &mut vals);
                    let d = vals.first().and_then(|v| parse_date(v));
                    (d, self.str1(o.positional.get(1)), self.strs(o.positional.get(2)))
                } else {
                    (Some(self.env.now.to_zoned_datetime(TimeZone::UTC)), self.str1(o.positional.first()), self.strs(o.positional.get(1)))
                };
                let Some(mut d) = date else { return Ok(false) };
                if !o.tags.iter().any(|x| x == "originalzone") {
                    let z = o.tag_values.get("zone").and_then(|a| a.strings()).and_then(|v| v.first().cloned());
                    let off = z.as_deref().and_then(zone).unwrap_or(Offset::UTC);
                    d = d.with_time_zone(off.to_time_zone());
                }
                match date_part(&d, &part.to_ascii_lowercase()) {
                    Some(v) => match_any(&o, &[v], &keys, &mut caps, &self.clock)?,
                    None => false,
                }
            }
            "ihave" => {
                let named = t.args.first().and_then(|a| a.strings()).unwrap_or_default();
                let all = named.iter().all(|e| self.available(e));
                if all {
                    self.requires.extend(named);
                }
                all
            }
            "convert" => self.convert(&t.args),
            "duplicate" => self.duplicate(&opts(&t.args, DUPLICATE_TAGS))?,
            "metadata" | "servermetadata" => {
                let o = opts(&t.args, &[]);
                let (folder, rest) = match t.name.as_str() {
                    "metadata" => (Some(self.str1(o.positional.first())), o.positional.get(1..).unwrap_or_default()),
                    _ => (None, &o.positional[..]),
                };
                match self.annotation(folder.as_deref(), &self.str1(rest.first()))? {
                    Some(v) => match_any(&o, &[v], &self.strs(rest.get(1)), &mut caps, &self.clock)?,
                    None => false,
                }
            }
            "metadataexists" | "servermetadataexists" => {
                let (folder, names) = match t.name.as_str() {
                    "metadataexists" => (Some(self.str1(t.args.first())), self.strs(t.args.get(1))),
                    _ => (None, self.strs(t.args.first())),
                };
                let mut all = true;
                for n in names {
                    all = all && self.annotation(folder.as_deref(), &n)?.is_some();
                }
                all
            }
            other => return Err(format!("unknown test {other}")),
        };
        if r {
            self.set_matches(caps);
        }
        Ok(r)
    }

    /// Once `ihave` may turn extensions on, what's used is checked as it runs
    /// (RFC 5463 §4).
    fn check(&self, f: impl Fn(&Known) -> Result<(), super::parse::Error>) -> Result<(), String> {
        f(&Known { has: &|ext| self.has(ext), foreign: false }).map_err(|e| e.to_string())
    }

    fn available(&self, ext: &str) -> bool {
        self.has(ext)
            || (super::parse::EXTENSIONS.contains(&ext) && !super::parse::NOT_BY_IHAVE.contains(&ext) && (ext != "duplicate" || self.env.seen.is_some()))
    }

    fn annotation(&self, folder: Option<&str>, entry: &str) -> Result<Option<String>, String> {
        self.env.annotation.map_or(Ok(None), |read| self.clock.apart(|| read(folder, entry)))
    }

    /// RFC 7352.
    fn duplicate(&mut self, o: &Opts) -> Result<bool, String> {
        let Some(seen) = self.env.seen else { return Err("duplicate is for mail being delivered".into()) };
        let text = |k: &str| o.tag_values.get(k).map(|a| self.str1(Some(a)));
        let id = match text("uniqueid") {
            Some(id) => Some(id),
            None => {
                let name = text("header").unwrap_or_else(|| "message-id".into());
                self.header_values(&[name]).first().map(|v| v.trim().to_string())
            }
        };
        let seconds = match o.tag_values.get("seconds") {
            Some(Arg::Num(n)) => (*n).min(MAX_SECONDS as u64) as i64,
            _ => DEFAULT_SECONDS,
        };
        let Some(id) = id.filter(|_| seconds > 0) else { return Ok(false) };
        let key = super::stored::key(text("handle").as_deref(), &id);
        let found = self.clock.apart(|| seen(&key))?;
        self.seen.retain(|s| s.key != key);
        self.seen.push(Seen { key, seconds, last: o.tags.iter().any(|t| t == "last") });
        Ok(found)
    }

    /// Changes the header, and what tests read of it from here on (RFC 5293
    /// §7).
    fn edit(&mut self, change: impl FnOnce(&mut Header) -> Result<(), String>) -> Result<(), String> {
        if self.header.is_none() {
            let raw = self.message.as_ref().map_or(self.env.raw, |m| m.as_slice());
            let mut header = Header::of(raw);
            header.changes = self.header_changes;
            self.header = Some(header);
        }
        if let Some(h) = &mut self.header {
            change(h)?;
        }
        self.snapshot = None;
        let mut bytes = self.header.as_ref().map(Header::bytes).unwrap_or_default();
        bytes.extend_from_slice(b"\r\n");
        let headers = super::deliver::headers(&bytes);
        if let Some(top) = self.parts.first_mut() {
            top.decoded = headers.clone().into();
        }
        self.headers = Cow::Owned(headers);
        Ok(())
    }

    /// The message as it stands, if the script changed it.
    fn edit_now(&mut self) -> Option<Edit> {
        let header = match &self.header {
            Some(h) => Some(self.snapshot.get_or_insert_with(|| Arc::new(h.bytes())).clone()),
            None => None,
        };
        (header.is_some() || self.message.is_some()).then(|| Edit { message: self.message.clone(), header, version: self.changes })
    }

    /// Sets a variable, cut to what there's room for (RFC 5229 §6).
    fn store(&mut self, name: &str, value: String) {
        let name = name.to_ascii_lowercase();
        self.stored -= self.vars.get(&name).map_or(0, String::len);
        let value = super::compose::cut(&value, MAX_VARIABLE.min(MAX_STORED - self.stored));
        self.stored += value.len();
        self.vars.insert(name, value.to_string());
    }

    /// `match_any`, or for `:list` whether a value is in one of the lists.
    fn matching(&self, o: &Opts, values: &[String], keys: &[String], caps: &mut Vec<String>) -> Result<bool, String> {
        if o.mtype != MatchType::List {
            return match_any(o, values, keys, caps, &self.clock);
        }
        let book = self.list(keys)?;
        let hit = values.iter().map(|v| v.trim().to_lowercase()).find(|v| book.contains(v));
        if let Some(v) = &hit {
            *caps = vec![v.clone()];
        }
        Ok(hit.is_some())
    }

    /// The external list `names` stand for: all are the address book.
    fn list(&self, names: &[String]) -> Result<&std::collections::HashSet<String>, String> {
        if let Some(n) = names.iter().find(|n| !super::lists::known(n)) {
            return Err(format!("no list {n}"));
        }
        self.env.address_book.as_deref().ok_or_else(|| "the address book can't be read".into())
    }

    /// RFC 9042: the folder with `:mailboxid`'s id, by its stored name.
    fn by_mailbox_id(&self, o: &Opts) -> Option<String> {
        let id = self.str1(Some(o.tag_values.get("mailboxid")?));
        self.env.mailbox_ids.iter().find(|(i, _)| *i == id).map(|(_, name)| name.clone())
    }

    fn apply_index(&self, o: &Opts, vals: &mut Vec<String>) {
        if let Some(Arg::Num(n)) = o.tag_values.get("index") {
            let n = *n as usize;
            if n == 0 || n > vals.len() {
                vals.clear();
                return;
            }
            let idx = if o.tags.iter().any(|t| t == "last") { vals.len() - n } else { n - 1 };
            *vals = vec![vals[idx].clone()];
        }
    }

    fn add_action(&mut self, a: Action) -> Result<(), String> {
        if self.actions.len() >= MAX_ACTIONS {
            return Err("too many actions".into());
        }
        // RFC 5703 §6 says so of redirect; what notify and vacation answer is
        // the message that came, too.
        let edited = match (&a, &self.unenclosed) {
            (Action::Redirect(_) | Action::Notify(_) | Action::Vacation(_), Some(before)) => before.clone(),
            _ => self.edit_now(),
        };
        let version = |e: &Option<Edit>| e.as_ref().map_or(0, |e| e.version);
        if !self.actions.iter().zip(&self.edited).any(|(b, e)| *b == a && version(e) == version(&edited)) {
            self.actions.push(a);
            self.edited.push(edited);
        }
        Ok(())
    }

    fn flag_args(&self, o: &Opts) -> Vec<String> {
        let list = if o.positional.len() >= 2 { self.strs(o.positional.get(1)) } else { self.strs(o.positional.first()) };
        list.iter().flat_map(|s| s.split_whitespace().map(|x| x.to_string()).collect::<Vec<_>>()).collect()
    }

    fn block(&mut self, cmds: &[Command]) -> Result<(), String> {
        let mut last_if: Option<bool> = None;
        for c in cmds {
            if self.stopped || self.returned || self.breaking.is_some() {
                return Ok(());
            }
            self.steps += 1;
            if self.steps > MAX_STEPS {
                return Err("script ran too long".into());
            }
            self.clock.check()?;
            if self.has("ihave") {
                self.check(|known| super::parse::check_command(known, c))?;
            }
            match c.name.as_str() {
                "require" => {}
                "error" => return Err(self.str1(c.args.first())),
                "addheader" => {
                    let o = opts(&c.args, &[]);
                    let (name, value) = (self.str1(o.positional.first()), self.str1(o.positional.get(1)));
                    self.edit(|h| h.add(&name, &value, o.tags.iter().any(|t| t == "last")))?;
                }
                "deleteheader" => {
                    let o = opts(&c.args, &["index"]);
                    let name = self.str1(o.positional.first());
                    let values = o.positional.get(1).map(|v| self.strs(Some(v)));
                    let index = match o.tag_values.get("index") {
                        Some(Arg::Num(n)) => Some(*n as usize),
                        _ => None,
                    };
                    // Out of time, it matches none, and the next step fails.
                    let clock = std::mem::replace(&mut self.clock, Clock::since(Instant::now()));
                    let matches = |v: &str| values.as_ref().is_none_or(|keys| match_any(&o, &[v.to_string()], keys, &mut vec![], &clock).unwrap_or(false));
                    let done = self.edit(|h| h.delete(&name, index, o.tags.iter().any(|t| t == "last"), matches));
                    self.clock = clock;
                    done?;
                    self.clock.check()?;
                }
                "if" => {
                    let ok = self.test(&c.tests[0])?;
                    if ok {
                        self.block(c.block.as_deref().unwrap_or(&[]))?;
                    }
                    last_if = Some(ok);
                    continue;
                }
                "elsif" => {
                    if last_if == Some(false) {
                        let ok = self.test(&c.tests[0])?;
                        if ok {
                            self.block(c.block.as_deref().unwrap_or(&[]))?;
                        }
                        last_if = Some(ok);
                    }
                    continue;
                }
                "else" => {
                    if last_if == Some(false) {
                        self.block(c.block.as_deref().unwrap_or(&[]))?;
                    }
                    last_if = None;
                    continue;
                }
                "stop" => {
                    self.stopped = true;
                }
                // RFC 5703 3: each part inside the current one, depth first.
                "foreverypart" => {
                    if self.loops.len() >= 8 {
                        return Err("foreverypart nested too deeply".into());
                    }
                    let name = opts(&c.args, &["name"]).tag_values.get("name").map(|a| self.str1(Some(a)));
                    let (next, end) = match self.cur {
                        // A message without parts is its own only one. RFC
                        // 5703 §3 doesn't say if one with parts counts.
                        None if self.parts.len() == 1 || self.env.message_as_part => (0, self.parts.len()),
                        at => {
                            let at = at.unwrap_or(0);
                            (at + 1, self.parts.get(at).map_or(0, |p| p.end))
                        }
                    };
                    self.loops.push(Loop { name: name.clone(), next, end, began: self.changes, outer: self.cur });
                    let mut r = Ok(());
                    while let Some(l) = self.loops.last_mut().filter(|l| l.next < l.end) {
                        let (at, began) = (l.next, l.began);
                        l.next += 1;
                        let Some(part) = self.parts.get(at) else { break };
                        if part.since > began {
                            continue;
                        }
                        self.cur = Some(at);
                        r = self.block(c.block.as_deref().unwrap_or(&[]));
                        if r.is_err() || self.stopped || self.returned {
                            break;
                        }
                        if let Some(target) = &self.breaking {
                            if target.is_none() || *target == name {
                                self.breaking = None;
                            }
                            break;
                        }
                    }
                    self.cur = self.loops.pop().and_then(|l| l.outer);
                    r?;
                }
                "extracttext" => self.extract_text(c),
                "replace" => self.replace(c)?,
                "enclose" => self.enclose(c)?,
                "convert" => drop(self.convert(&c.args)),
                "break" => {
                    let name = opts(&c.args, &["name"]).tag_values.get("name").map(|a| self.str1(Some(a)));
                    if self.loops.is_empty() {
                        return Err("break outside foreverypart".into());
                    }
                    if name.is_some() && !self.loops.iter().any(|l| l.name == name) {
                        return Err(format!("break names no enclosing loop {:?}", name.unwrap_or_default()));
                    }
                    self.breaking = Some(name);
                }
                "return" => {
                    self.returned = true;
                }
                "keep" => {
                    let o = opts(&c.args, &["flags"]);
                    let flags = self.explicit_flags(&o);
                    self.add_action(Action::Keep { flags })?;
                    self.cancel_keep = true;
                }
                "discard" => {
                    self.cancel_keep = true;
                    self.add_action(Action::Discard)?;
                }
                "fileinto" => {
                    let o = opts(&c.args, &["flags", "specialuse", "mailboxid"]);
                    let folder = self.by_mailbox_id(&o).unwrap_or_else(|| self.str1(o.positional.first()));
                    let flags = self.explicit_flags(&o);
                    let create = o.tags.iter().any(|t| t == "create");
                    let special_use = self.special_use_arg(&o)?;
                    self.add_action(Action::FileInto { folder, flags, create, special_use })?;
                    if !o.tags.iter().any(|t| t == "copy") {
                        self.cancel_keep = true;
                    }
                }
                "snooze" => {
                    if self.actions.iter().any(|a| matches!(a, Action::Reject { .. })) {
                        return Err("snooze doesn't go with reject".into());
                    }
                    let o = opts(&c.args, super::snooze::TAGS_WITH_VALUE);
                    let list = |k: &str| o.tag_values.get(k).map(|a| self.strs(Some(a)));
                    let flags = |k: &str| -> Vec<String> { list(k).unwrap_or_default().iter().flat_map(|s| crate::imap::seq::split_flags(s)).collect() };
                    let tzid = o.tag_values.get("tzid").map(|a| self.str1(Some(a)));
                    let s = super::snooze::Snooze {
                        until: super::snooze::next(self.env.now.as_second(), tzid.as_deref(), list("weekdays").as_deref(), &self.strs(o.positional.first()))?,
                        target: super::snooze::Target {
                            // An id that isn't there now never will be.
                            id: self.by_mailbox_id(&o).and_then(|_| o.tag_values.get("mailboxid")).map(|a| self.str1(Some(a))),
                            special_use: self.special_use_arg(&o)?,
                            folder: o.tag_values.get("mailbox").map(|a| self.str1(Some(a))),
                            create: o.tags.iter().any(|t| t == "create"),
                        },
                        flags: self.flags.iter().cloned().collect(),
                        add: crate::keywords::by_script(flags("addflags")),
                        remove: crate::keywords::by_script(flags("removeflags")),
                    };
                    self.add_action(Action::Snooze(s))?;
                    self.cancel_keep = true;
                }
                "redirect" => {
                    let o = opts(&c.args, &["notify", "ret"]);
                    let sv = |k: &str| o.tag_values.get(k).map(|a| self.str1(Some(a)).to_ascii_uppercase());
                    let (notify, ret) = (sv("notify"), sv("ret"));
                    if notify.as_ref().is_some_and(|n| !super::parse::valid_notify(n)) || ret.as_ref().is_some_and(|r| r != "FULL" && r != "HDRS") {
                        return Err("redirect: :notify or :ret has a value it can't".into());
                    }
                    let addrs = if o.mtype == MatchType::List {
                        let mut all: Vec<String> = self.list(&self.strs(o.positional.first()))?.iter().cloned().collect();
                        all.sort();
                        if all.len() > MAX_LIST_REDIRECTS {
                            return Err(format!("redirect :list: more than {MAX_LIST_REDIRECTS} addresses"));
                        }
                        all
                    } else {
                        vec![self.str1(o.positional.first())]
                    };
                    for addr in addrs {
                        if crate::util::normalize_address(&addr).is_none() {
                            return Err(format!("redirect: invalid address {addr}"));
                        }
                        self.add_action(Action::Redirect(Redirect { addr, notify: notify.clone(), ret: ret.clone() }))?;
                    }
                    if !o.tags.iter().any(|t| t == "copy") {
                        self.cancel_keep = true;
                    }
                }
                "reject" | "ereject" => {
                    if self.calendar_done {
                        return Err(format!("{} doesn't go with processcalendar", c.name));
                    }
                    if self.actions.iter().any(|a| matches!(a, Action::Snooze(_))) {
                        return Err(format!("{} doesn't go with snooze", c.name));
                    }
                    let reason = self.str1(c.args.iter().find(|a| matches!(a, Arg::Str(_) | Arg::List(_))));
                    self.add_action(Action::Reject { reason })?;
                    self.cancel_keep = true;
                }
                "setflag" | "addflag" | "removeflag" => {
                    let o = opts(&c.args, &[]);
                    let var = if o.positional.len() >= 2 { Some(self.str1(o.positional.first()).to_ascii_lowercase()) } else { None };
                    let flags = self.flag_args(&o);
                    let mut set: BTreeSet<String> = match &var {
                        Some(v) => self.vars.get(v).cloned().unwrap_or_default().split_whitespace().map(|s| s.to_string()).collect(),
                        None => self.flags.clone(),
                    };
                    match c.name.as_str() {
                        "setflag" => set = flags.into_iter().collect(),
                        "addflag" => set.extend(flags),
                        _ => {
                            for f in flags {
                                set.retain(|x| !x.eq_ignore_ascii_case(&f));
                            }
                        }
                    }
                    match var {
                        Some(v) => {
                            self.store(&v, set.into_iter().collect::<Vec<_>>().join(" "));
                        }
                        None => self.flags = set,
                    }
                }
                "set" => {
                    let o = opts(&c.args, &[]);
                    let name = self.str1(o.positional.first()).to_ascii_lowercase();
                    self.store(&name, modified(&o, self.str1(o.positional.get(1))));
                }
                "notify" => {
                    let o = opts(&c.args, &["from", "importance", "options", "message", "fcc"]);
                    let sv = |k: &str| o.tag_values.get(k).map(|a| self.str1(Some(a)));
                    let method = self.str1(o.positional.first());
                    if super::notify::mailto(&method).is_none() {
                        return Err(format!("notify: {method} isn't a mailto: address"));
                    }
                    self.add_action(Action::Notify(Notice { method, message: sv("message"), importance: sv("importance").and_then(|i| i.parse().ok()) }))?;
                }
                "processcalendar" => {
                    // RFC 9671 §4.9.
                    if self.calendar_done {
                        return Err("processcalendar can run once".into());
                    }
                    if self.actions.iter().any(|a| matches!(a, Action::Reject { .. })) {
                        return Err("processcalendar doesn't go with reject".into());
                    }
                    self.calendar_done = true;
                    let o = opts(&c.args, &["addresses", "calendarid", "organizers", "outcome", "reason"]);
                    let has = |t: &str| o.tags.iter().any(|x| x == t);
                    let sv = |k: &str| o.tag_values.get(k).map(|a| self.str1(Some(a)));
                    if let Some(l) = sv("organizers") {
                        self.list(&[l])?;
                    }
                    let how = ProcessCalendar {
                        allow_public: has("allowpublic"),
                        addresses: o.tag_values.get("addresses").map(|a| self.strs(Some(a))).unwrap_or_default(),
                        updates_only: has("updatesonly"),
                        calendar: sv("calendarid"),
                        delete_cancelled: has("deletecancelled"),
                        known_organizers: o.tag_values.contains_key("organizers"),
                    };
                    let (outcome, reason) = match self.env.calendar {
                        Some(run) => self.clock.apart(|| run(&how)),
                        None => ("no_action".into(), "only mail being delivered is processed".into()),
                    };
                    for (name, value) in [(sv("outcome"), outcome), (sv("reason"), reason)] {
                        if let Some(n) = name {
                            self.store(&n, value);
                        }
                    }
                }
                "vacation" => {
                    let o = opts(&c.args, &["days", "seconds", "subject", "from", "addresses", "handle", "fcc", "flags", "specialuse", "mailboxid"]);
                    let num = |k: &str| match o.tag_values.get(k) {
                        Some(Arg::Num(n)) => Some(i64::try_from(*n).unwrap_or(i64::MAX)),
                        _ => None,
                    };
                    let seconds = num("seconds").or(num("days").map(|d| d.saturating_mul(86400))).unwrap_or(7 * 86400);
                    let sv = |k: &str| o.tag_values.get(k).map(|a| self.str1(Some(a)));
                    let reason = self.str1(o.positional.first());
                    let handle = sv("handle").unwrap_or_else(|| crate::util::sha256_hex(format!("{reason}{:?}", sv("subject")).as_bytes())[..16].to_string());
                    // The copy is of the reply, not the incoming message:
                    // only explicit :flags, not the internal flags variable.
                    let fcc = match sv("fcc") {
                        Some(folder) => Some(Fcc {
                            folder: self.by_mailbox_id(&o).unwrap_or(folder),
                            flags: o.tag_values.get("flags").map(|a| self.strs(Some(a)).iter().flat_map(|s| s.split_whitespace().map(|x| x.to_string()).collect::<Vec<_>>()).collect()).unwrap_or_default(),
                            create: o.tags.iter().any(|t| t == "create"),
                            special_use: self.special_use_arg(&o)?,
                        }),
                        None => None,
                    };
                    self.add_action(Action::Vacation(Vacation {
                        seconds: seconds.clamp(0, 365 * 86400),
                        subject: sv("subject"),
                        from: sv("from"),
                        addresses: o.tag_values.get("addresses").map(|a| self.strs(Some(a))).unwrap_or_default(),
                        mime: o.tags.iter().any(|t| t == "mime"),
                        handle,
                        reason,
                        fcc,
                    }))?;
                }
                "include" => {
                    let o = opts(&c.args, &[]);
                    let name = self.str1(o.positional.first());
                    let once = o.tags.iter().any(|t| t == "once");
                    let optional = o.tags.iter().any(|t| t == "optional");
                    if once && self.included.contains(&name) {
                        continue;
                    }
                    if self.depth >= 8 {
                        return Err("include nested too deeply".into());
                    }
                    match self.env.scripts.get(&name) {
                        Some(s) => {
                            self.included.insert(name);
                            let saved = std::mem::replace(&mut self.requires, s.requires.iter().cloned().collect());
                            self.depth += 1;
                            let r = self.block(&s.commands);
                            self.depth -= 1;
                            self.requires = saved;
                            self.returned = false;
                            r?;
                        }
                        None if optional => {}
                        None => return Err(format!("include: no script named {name}")),
                    }
                }
                "global" => {}
                other => return Err(format!("unknown command {other}")),
            }
            last_if = None;
        }
        Ok(())
    }

    /// RFC 8579 `:specialuse`, checked once variables are expanded.
    fn special_use_arg(&self, o: &Opts) -> Result<Option<String>, String> {
        let Some(a) = o.tag_values.get("specialuse") else { return Ok(None) };
        let u = self.str1(Some(a));
        if !super::parse::valid_special_use(&u) {
            return Err(format!(":specialuse \"{u}\" isn't a special-use attribute"));
        }
        Ok(Some(u))
    }

    fn explicit_flags(&self, o: &Opts) -> Vec<String> {
        match o.tag_values.get("flags") {
            Some(a) => self.strs(Some(a)).iter().flat_map(|s| s.split_whitespace().map(|x| x.to_string()).collect::<Vec<_>>()).collect(),
            None => self.flags.iter().cloned().collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::parse::parse;
    use super::*;

    fn env<'a>(raw: &'a [u8], body: &'a str) -> Env<'a> {
        Env {
            headers: vec![
                ("from".into(), "\"Alice\" <alice+lists@example.com>".into()),
                ("to".into(), "bob@example.org".into()),
                ("subject".into(), "[dev] Weekly report".into()),
                ("date".into(), "Tue, 1 Jul 2025 10:00:00 +0200".into()),
                ("x-spam-flag".into(), "NO".into()),
            ],
            body_text: body,
            raw,
            size: raw.len() as u64,
            envelope_from: "alice@example.com".into(),
            envelope_to: "bob+tag@example.org".into(),
            folders: vec!["INBOX".into(), "Lists".into(), "Spam".into()],
            special_uses: vec![("Spam".into(), "\\Junk".into())],
            scripts: HashMap::new(),
            spamtest: 2,
            virustest: 1,
            now: jiff::Timestamp::now(),
            environment: HashMap::new(),
            initial_flags: vec![],
            mailbox_ids: vec![("m7".into(), "Entw&APw-rfe".into())],
            address_book: Some(std::sync::Arc::new(["alice@example.com".to_string()].into_iter().collect())),
            calendar: None,
            annotation: None,
            seen: Some(&|_| Ok(false)),
            owner: "bob@example.org".into(),
            convert: None,
            message_as_part: false,
        }
    }

    /// Scripts as the Picacho app writes them (sync/sieve.rs).
    #[test]
    fn the_apps_newer_actions() {
        let go = |src: &str| run(&parse(src).unwrap_or_else(|e| panic!("{src}: {e}")), &env(b"", ""));
        let o = go("require [\"fileinto\", \"mailboxid\", \"mailbox\"];\r\nfileinto :mailboxid \"m7\" :create \"Drafts\";");
        assert!(matches!(&o.actions[..], [Action::FileInto { folder, .. }] if folder == "Entw&APw-rfe"));
        let o = go("require [\"fileinto\", \"mailboxid\"];\r\nif not mailboxidexists \"m8\" { fileinto :mailboxid \"m8\" \"Drafts\"; }");
        assert!(matches!(&o.actions[..], [Action::FileInto { folder, .. }] if folder == "Drafts"));
        let o = go("require [\"redirect-dsn\", \"copy\"];\r\nredirect :copy :notify \"NEVER\" \"a@b.example\";");
        assert_eq!(o.actions, [Action::Redirect(Redirect { addr: "a@b.example".into(), notify: Some("NEVER".into()), ret: None })]);
        let o = go("require \"enotify\";\r\nnotify :message \"From the \\\"boss\\\"\" \"mailto:me+mail@example.org\";");
        assert!(o.keep, "the message is kept as it would be");
        assert_eq!(o.actions, [Action::Notify(Notice { method: "mailto:me+mail@example.org".into(), message: Some("From the \"boss\"".into()), importance: None })]);
        // The sender is alice+lists@; the envelope's is in the address book.
        for (test, hit) in [("address :list \"from\" \":addrbook:default\"", false), ("envelope :list \"from\" [\":AddrBook:%44efault\"]", true), ("valid_ext_list [\":addrbook:default\", \"tag:x,2020:y\"]", false)] {
            let o = go(&format!("require [\"extlists\", \"envelope\", \"imap4flags\"];\r\nif {test} {{ addflag \"\\\\Flagged\"; }}"));
            assert!(o.errors.is_empty(), "{:?}", o.errors);
            assert_eq!(o.flags.contains(&"\\Flagged".to_string()), hit, "{test}");
        }
        for bad in [
            "require [\"fileinto\", \"mailboxid\", \"special-use\"]; fileinto :mailboxid \"m7\" :specialuse \"\\\\Junk\" \"x\";",
            "require \"redirect-dsn\"; redirect :notify \"SOMETIMES\" \"a@b.example\";",
            "redirect :notify \"NEVER\" \"a@b.example\";",
            "require \"enotify\"; notify \"xmpp:a@b.example\";",
            "require \"extlists\"; if address :list :comparator \"i;octet\" \"from\" \":addrbook:default\" { stop; }",
            "require \"extlists\"; if address :list \"from\" \"tag:example.com,2010:x\" { stop; }",
            "require [\"extlists\", \"body\"]; if body :list \":addrbook:default\" { stop; }",
            "require \"processcalendar\"; processcalendar :updatesonly :calendarid \"c1\";",
            "require \"processcalendar\"; processcalendar :outcome \"x\";",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn processcalendar_runs_once_and_says_what_came_of_it() {
        let seen = std::cell::RefCell::new(vec![]);
        let run_it = |p: &ProcessCalendar| {
            seen.borrow_mut().push(p.clone());
            ("added".to_string(), String::new())
        };
        let mut e = env(b"", "");
        e.calendar = Some(&run_it);
        let s = parse("require [\"processcalendar\", \"variables\", \"imap4flags\"];\r\nprocesscalendar :allowpublic :addresses [\"me@x.example\"] :updatesonly :deletecancelled :outcome \"o\";\r\nif string :is \"${o}\" \"added\" { addflag \"$Added\"; }").unwrap();
        let o = run(&s, &e);
        assert!(o.keep && o.flags == ["$Added"], "{:?}", o.errors);
        assert_eq!(seen.borrow()[0], ProcessCalendar { allow_public: true, addresses: vec!["me@x.example".into()], updates_only: true, delete_cancelled: true, ..Default::default() });
        let s = parse("require \"processcalendar\"; processcalendar; processcalendar;").unwrap();
        assert!(!run(&s, &e).errors.is_empty());
        let s = parse("require [\"processcalendar\", \"reject\"]; processcalendar; reject \"no\";").unwrap();
        let o = run(&s, &e);
        assert!(o.keep && !o.errors.is_empty());
    }

    #[test]
    fn mime_and_foreverypart() {
        let raw = b"From: a@x.example\r\nContent-Type: multipart/mixed; boundary=\"b\"\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nhi\r\n--b\r\nContent-Type: application/pdf; name=\"r.pdf\"\r\nContent-Disposition: attachment; filename=\"r.pdf\"\r\n\r\nxx\r\n--b--\r\n";
        let e = env(raw, "hi");
        // Picacho's "Has attachments" rule.
        let s = parse("require [\"mime\", \"fileinto\"];\r\nif header :mime :anychild :contains \"content-disposition\" \"attachment\" { fileinto \"A\"; }\r\n").unwrap();
        assert!(matches!(&run(&s, &e).actions[..], [Action::FileInto { folder, .. }] if folder == "A"));
        // Without :anychild only the message's own header counts.
        let s = parse("require [\"mime\", \"fileinto\"];\r\nif header :mime :contains \"content-disposition\" \"attachment\" { fileinto \"A\"; }\r\n").unwrap();
        assert!(run(&s, &e).actions.is_empty());
        let s = parse("require [\"mime\", \"fileinto\"];\r\nif allof (header :mime :type \"Content-Type\" \"multipart\", header :mime :anychild :param \"filename\" :matches \"Content-Disposition\" \"*.pdf\", exists :mime :anychild \"content-disposition\") { fileinto \"B\"; }\r\n").unwrap();
        assert!(matches!(&run(&s, &e).actions[..], [Action::FileInto { folder, .. }] if folder == "B"));
        let s = parse("require [\"mime\", \"foreverypart\", \"fileinto\"];\r\nforeverypart :name \"o\" { if header :mime :subtype \"content-type\" \"pdf\" { fileinto \"C\"; break :name \"o\"; } }\r\n").unwrap();
        let out = run(&s, &e);
        assert!(out.errors.is_empty(), "{:?}", out.errors);
        assert!(matches!(&out.actions[..], [Action::FileInto { folder, .. }] if folder == "C"));
        assert!(parse("if header :mime \"x\" \"y\" { stop; }").is_err());
        assert!(parse("foreverypart { stop; }").is_err());
    }

    #[test]
    fn fileinto_and_keep() {
        let s = parse(r#"require ["fileinto", "variables", "subaddress", "envelope", "imap4flags", "relational", "comparator-i;ascii-numeric", "spamtest", "date"];
if header :matches "subject" "[*] *" { fileinto "Lists/${1}"; }
if address :detail "from" "lists" { addflag "\\Flagged"; }
if envelope :user "to" "bob" { set "who" "${0}"; }
if spamtest :value "ge" :comparator "i;ascii-numeric" "5" { discard; }
if date :value "ge" "date" "year" "2020" { addflag "$Recent2020"; }
"#)
        .unwrap();
        let raw = b"Subject: x\r\n\r\nhello";
        let o = run(&s, &env(raw, "hello"));
        assert!(o.errors.is_empty(), "{:?}", o.errors);
        assert_eq!(o.actions, vec![Action::FileInto { folder: "Lists/dev".into(), flags: vec![], create: false, special_use: None }]);
        assert!(!o.keep);
        assert!(o.flags.contains(&"\\Flagged".to_string()));
        assert!(o.flags.contains(&"$Recent2020".to_string()));
    }

    #[test]
    fn copy_redirect_vacation() {
        let s = parse(r#"require ["copy", "vacation", "body"];
redirect :copy "archive@example.net";
if body :contains "urgent" { stop; }
vacation :days 3 :subject "Away" "I'm away";
"#)
        .unwrap();
        let o = run(&s, &env(b"", "not urgent at all"));
        assert!(o.keep);
        assert_eq!(o.actions.len(), 1);
        let o = run(&s, &env(b"", "nothing special"));
        assert!(matches!(&o.actions[1], Action::Vacation(v) if v.seconds == 3 * 86400 && v.subject.as_deref() == Some("Away")));
    }

    #[test]
    fn special_use_and_fcc() {
        let s = parse(r#"require ["fileinto", "special-use", "vacation", "fcc", "mailbox", "imap4flags"];
if specialuse_exists "\\Junk" { fileinto :specialuse "\\Junk" "Junk"; }
if specialuse_exists "Spam" ["\\Junk", "\\Trash"] { discard; }
if specialuse_exists "Lists" "\\Junk" { discard; }
vacation :days 1 :fcc "Sent" :create :flags "\\Seen" :specialuse "\\Sent" "Away";
"#)
        .unwrap();
        let o = run(&s, &env(b"", ""));
        assert!(o.errors.is_empty(), "{:?}", o.errors);
        assert!(!o.keep);
        assert_eq!(o.actions[0], Action::FileInto { folder: "Junk".into(), flags: vec![], create: false, special_use: Some("\\Junk".into()) });
        let Action::Vacation(v) = &o.actions[1] else { panic!("{:?}", o.actions) };
        assert_eq!(v.fcc, Some(Fcc { folder: "Sent".into(), flags: vec!["\\Seen".into()], create: true, special_use: Some("\\Sent".into()) }));
        // A :specialuse that isn't an attribute once expanded is a runtime
        // error: implicit keep.
        let s = parse("require [\"fileinto\", \"special-use\", \"variables\"]; set \"u\" \"Junk\"; fileinto :specialuse \"${u}\" \"Junk\";").unwrap();
        let o = run(&s, &env(b"", ""));
        assert!(o.keep && !o.errors.is_empty());
    }

    #[test]
    fn address_parsing() {
        assert_eq!(addresses("\"Doe, J\" <j@x.com>, k@y.org (Kay), Group: a@b.c, d@e.f;"), vec!["j@x.com", "k@y.org", "a@b.c", "d@e.f"]);
    }

    #[test]
    fn regex_and_count() {
        let s = parse(r#"require ["regex", "relational", "variables", "comparator-i;ascii-numeric"];
if header :regex "subject" "^\\[([a-z]+)\\]" { set "tag" "${1}"; }
if header :count "ge" :comparator "i;ascii-numeric" "to" "1" { set "n" "many"; }
if string :is "${tag}" "dev" { discard; }
"#)
        .unwrap();
        let o = run(&s, &env(b"", ""));
        assert_eq!(o.actions, vec![Action::Discard]);
    }
}

#[cfg(test)]
mod date_tests {
    use super::*;

    #[test]
    fn zones_and_far_years() {
        assert!(!crate::util::accented("+0100").iter().any(|z| zone(z).is_some()));
        for z in ["é100", "+é00", "+0é0"] {
            assert!(zone(z).is_none(), "{z}");
        }
        let far = jiff::Timestamp::MAX.to_zoned_datetime(TimeZone::UTC);
        assert_eq!(date_part(&far, "std11").as_deref(), Some("Thu, 30 Dec 9999 22:00:00 +0000"));
    }
}

#[cfg(test)]
#[path = "interp_ext_tests.rs"]
mod ext_tests;

#[cfg(test)]
#[path = "interp_body_tests.rs"]
mod body_tests;
