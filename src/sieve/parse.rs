//! Sieve (RFC 5228) lexer and parser.
use std::fmt;

#[derive(Debug, Clone, PartialEq)]
pub enum Arg {
    Tag(String),
    Num(u64),
    Str(String),
    List(Vec<String>),
}

impl Arg {
    pub fn strings(&self) -> Option<Vec<String>> {
        match self {
            Arg::Str(s) => Some(vec![s.clone()]),
            Arg::List(l) => Some(l.clone()),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Test {
    pub name: String,
    pub args: Vec<Arg>,
    pub tests: Vec<Test>,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Command {
    pub name: String,
    pub args: Vec<Arg>,
    pub tests: Vec<Test>,
    pub block: Option<Vec<Command>>,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Script {
    pub requires: Vec<String>,
    pub commands: Vec<Command>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Error {
    pub line: usize,
    pub msg: String,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}: {}", self.line, self.msg)
    }
}

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Ident(String),
    Tag(String),
    Num(u64),
    Str(String),
    LBracket,
    RBracket,
    LParen,
    RParen,
    LBrace,
    RBrace,
    Comma,
    Semi,
}

fn lex(src: &str) -> Result<Vec<(Tok, usize)>, Error> {
    let b = src.as_bytes();
    let mut i = 0;
    let mut line = 1;
    let mut out = vec![];
    let err = |line: usize, msg: &str| Error { line, msg: msg.into() };
    while i < b.len() {
        let c = b[i];
        match c {
            b'\n' => {
                line += 1;
                i += 1;
            }
            b' ' | b'\t' | b'\r' => i += 1,
            b'#' => {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                i += 2;
                loop {
                    if i + 1 >= b.len() {
                        return Err(err(line, "unterminated comment"));
                    }
                    if b[i] == b'\n' {
                        line += 1;
                    }
                    if b[i] == b'*' && b[i + 1] == b'/' {
                        i += 2;
                        break;
                    }
                    i += 1;
                }
            }
            b'[' => {
                out.push((Tok::LBracket, line));
                i += 1;
            }
            b']' => {
                out.push((Tok::RBracket, line));
                i += 1;
            }
            b'(' => {
                out.push((Tok::LParen, line));
                i += 1;
            }
            b')' => {
                out.push((Tok::RParen, line));
                i += 1;
            }
            b'{' => {
                out.push((Tok::LBrace, line));
                i += 1;
            }
            b'}' => {
                out.push((Tok::RBrace, line));
                i += 1;
            }
            b',' => {
                out.push((Tok::Comma, line));
                i += 1;
            }
            b';' => {
                out.push((Tok::Semi, line));
                i += 1;
            }
            b'"' => {
                let start_line = line;
                i += 1;
                let mut s = Vec::new();
                loop {
                    if i >= b.len() {
                        return Err(err(start_line, "unterminated string"));
                    }
                    match b[i] {
                        b'"' => {
                            i += 1;
                            break;
                        }
                        b'\\' if i + 1 < b.len() => {
                            s.push(b[i + 1]);
                            i += 2;
                        }
                        b'\n' => {
                            line += 1;
                            s.push(b'\n');
                            i += 1;
                        }
                        x => {
                            s.push(x);
                            i += 1;
                        }
                    }
                }
                let s = String::from_utf8(s).map_err(|_| err(start_line, "string is not UTF-8"))?;
                out.push((Tok::Str(s.replace("\r\n", "\n").replace('\n', "\r\n")), start_line));
            }
            b':' => {
                let start = i + 1;
                i += 1;
                while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                    i += 1;
                }
                if i == start {
                    return Err(err(line, "empty tag"));
                }
                out.push((Tok::Tag(src[start..i].to_ascii_lowercase()), line));
            }
            b'0'..=b'9' => {
                let start = i;
                while i < b.len() && b[i].is_ascii_digit() {
                    i += 1;
                }
                let mut n: u64 = src[start..i].parse().map_err(|_| err(line, "number too large"))?;
                if let Some(q) = b.get(i) {
                    let mul = match q.to_ascii_uppercase() {
                        b'K' => Some(1u64 << 10),
                        b'M' => Some(1 << 20),
                        b'G' => Some(1 << 30),
                        _ => None,
                    };
                    if let Some(m) = mul {
                        n = n.saturating_mul(m);
                        i += 1;
                    }
                }
                out.push((Tok::Num(n), line));
            }
            c if c.is_ascii_alphabetic() || c == b'_' => {
                let start = i;
                while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                    i += 1;
                }
                let word = src[start..i].to_ascii_lowercase();
                if word == "text" && b.get(i) == Some(&b':') {
                    // Multi-line string: rest of line, then lines until "." alone.
                    i += 1;
                    while i < b.len() && (b[i] == b' ' || b[i] == b'\t') {
                        i += 1;
                    }
                    if b.get(i) == Some(&b'#') {
                        while i < b.len() && b[i] != b'\n' {
                            i += 1;
                        }
                    }
                    if b.get(i) == Some(&b'\r') {
                        i += 1;
                    }
                    if b.get(i) != Some(&b'\n') {
                        return Err(err(line, "text: must be followed by a line break"));
                    }
                    i += 1;
                    line += 1;
                    let start_line = line;
                    let mut text = String::new();
                    loop {
                        if i >= b.len() {
                            return Err(err(start_line, "unterminated text: block"));
                        }
                        let end = src[i..].find('\n').map(|p| i + p).unwrap_or(b.len());
                        let l = src[i..end].trim_end_matches('\r');
                        i = (end + 1).min(b.len());
                        line += 1;
                        if l == "." {
                            break;
                        }
                        let l = l.strip_prefix('.').filter(|_| l.starts_with("..")).unwrap_or(l);
                        text.push_str(l);
                        text.push_str("\r\n");
                    }
                    out.push((Tok::Str(text), start_line));
                } else {
                    out.push((Tok::Ident(word), line));
                }
            }
            _ => return Err(err(line, &format!("unexpected character '{}'", c as char))),
        }
    }
    Ok(out)
}

struct P {
    toks: Vec<(Tok, usize)>,
    pos: usize,
}

impl P {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos).map(|t| &t.0)
    }
    fn line(&self) -> usize {
        self.toks.get(self.pos).or(self.toks.last()).map(|t| t.1).unwrap_or(1)
    }
    fn next(&mut self) -> Option<Tok> {
        let t = self.toks.get(self.pos).map(|t| t.0.clone());
        self.pos += 1;
        t
    }
    fn err(&self, msg: impl Into<String>) -> Error {
        Error { line: self.line(), msg: msg.into() }
    }
    fn expect(&mut self, t: Tok, what: &str) -> Result<(), Error> {
        if self.peek() == Some(&t) {
            self.pos += 1;
            Ok(())
        } else {
            Err(self.err(format!("expected {what}")))
        }
    }

    fn args(&mut self) -> Result<Vec<Arg>, Error> {
        let mut out = vec![];
        loop {
            match self.peek() {
                Some(Tok::Tag(t)) => {
                    out.push(Arg::Tag(t.clone()));
                    self.pos += 1;
                }
                Some(Tok::Num(n)) => {
                    out.push(Arg::Num(*n));
                    self.pos += 1;
                }
                Some(Tok::Str(s)) => {
                    out.push(Arg::Str(s.clone()));
                    self.pos += 1;
                }
                Some(Tok::LBracket) => {
                    self.pos += 1;
                    let mut list = vec![];
                    loop {
                        match self.next() {
                            Some(Tok::Str(s)) => list.push(s),
                            _ => return Err(self.err("expected a string in the list")),
                        }
                        match self.next() {
                            Some(Tok::Comma) => continue,
                            Some(Tok::RBracket) => break,
                            _ => return Err(self.err("expected ',' or ']'")),
                        }
                    }
                    out.push(Arg::List(list));
                }
                _ => return Ok(out),
            }
        }
    }

    fn test(&mut self, depth: usize) -> Result<Test, Error> {
        if depth > 32 {
            return Err(self.err("tests nested too deeply"));
        }
        let line = self.line();
        let name = match self.next() {
            Some(Tok::Ident(n)) => n,
            _ => return Err(self.err("expected a test")),
        };
        let args = self.args()?;
        let mut tests = vec![];
        if self.peek() == Some(&Tok::LParen) {
            self.pos += 1;
            loop {
                tests.push(self.test(depth + 1)?);
                match self.next() {
                    Some(Tok::Comma) => continue,
                    Some(Tok::RParen) => break,
                    _ => return Err(self.err("expected ',' or ')'")),
                }
            }
        } else if matches!(self.peek(), Some(Tok::Ident(_))) {
            // `not <test>`
            tests.push(self.test(depth + 1)?);
        }
        Ok(Test { name, args, tests, line })
    }

    fn commands(&mut self, depth: usize) -> Result<Vec<Command>, Error> {
        if depth > 32 {
            return Err(self.err("blocks nested too deeply"));
        }
        let mut out = vec![];
        loop {
            match self.peek() {
                None | Some(Tok::RBrace) => return Ok(out),
                Some(Tok::Ident(_)) => {}
                _ => return Err(self.err("expected a command")),
            }
            let line = self.line();
            let Some(Tok::Ident(name)) = self.next() else { unreachable!() };
            let args = self.args()?;
            let mut tests = vec![];
            if matches!(name.as_str(), "if" | "elsif") {
                tests.push(self.test(0)?);
            }
            let block = if self.peek() == Some(&Tok::LBrace) {
                self.pos += 1;
                let b = self.commands(depth + 1)?;
                self.expect(Tok::RBrace, "'}'")?;
                Some(b)
            } else {
                self.expect(Tok::Semi, "';'")?;
                None
            };
            if matches!(name.as_str(), "if" | "elsif" | "else") && block.is_none() {
                return Err(Error { line, msg: format!("{name} needs a block") });
            }
            if matches!(name.as_str(), "elsif" | "else") && !matches!(out.last(), Some(Command { name: n, .. }) if n == "if" || n == "elsif") {
                return Err(Error { line, msg: format!("{name} without if") });
            }
            out.push(Command { name, args, tests, block, line });
        }
    }
}

/// Extensions this implementation understands.
pub const EXTENSIONS: &[&str] = &[
    "fileinto",
    "reject",
    "ereject",
    "envelope",
    "encoded-character",
    "comparator-i;ascii-numeric",
    "comparator-i;octet",
    "comparator-i;ascii-casemap",
    "imap4flags",
    "body",
    "variables",
    "vacation",
    "vacation-seconds",
    "relational",
    "subaddress",
    "copy",
    "regex",
    "date",
    "index",
    "mailbox",
    "special-use",
    "fcc",
    "spamtest",
    "virustest",
    "include",
    "environment",
    "imapsieve",
    "mime",
    "foreverypart",
    "mailboxid",
    "enotify",
    "extlists",
    "redirect-dsn",
    "processcalendar",
    "snooze",
    "ihave",
    "editheader",
    "duplicate",
    "mboxmetadata",
    "servermetadata",
    "extracttext",
    "replace",
    "enclose",
    "convert",
];

/// Extensions that change how a script is read, which `ihave` can't turn on
/// (RFC 5463 §4).
pub const NOT_BY_IHAVE: [&str; 2] = ["variables", "encoded-character"];

impl Script {
    /// Whether the script requires `ext`, or may turn it on with `ihave`.
    pub fn uses(&self, ext: &str) -> bool {
        self.requires.iter().any(|r| r == ext) || self.maybe().iter().any(|m| m == ext)
    }

    /// What its `ihave` tests name.
    fn maybe(&self) -> Vec<String> {
        fn tests(ts: &[Test], out: &mut Vec<String>) {
            for t in ts {
                if t.name == "ihave" {
                    out.extend(t.args.iter().filter_map(Arg::strings).flatten());
                }
                tests(&t.tests, out);
            }
        }
        fn commands(cs: &[Command], out: &mut Vec<String>) {
            for c in cs {
                tests(&c.tests, out);
                commands(c.block.as_deref().unwrap_or_default(), out);
            }
        }
        let mut out = vec![];
        if self.requires.iter().any(|r| r == "ihave") {
            commands(&self.commands, &mut out);
        }
        out
    }
}

/// The string after tag `tag` among `args`.
fn tag_string<'a>(args: &'a [Arg], tag: &str) -> Option<&'a str> {
    let at = args.iter().position(|a| a == &Arg::Tag(tag.into()))?;
    match args.get(at + 1) {
        Some(Arg::Str(s)) => Some(s),
        _ => None,
    }
}

/// `redirect :notify` (RFC 6009 §6): NEVER, or a list of the others.
pub fn valid_notify(v: &str) -> bool {
    v.eq_ignore_ascii_case("NEVER") || v.split(',').all(|w| ["SUCCESS", "FAILURE", "DELAY"].iter().any(|x| x.eq_ignore_ascii_case(w)))
}

/// A special-use attribute (RFC 6154): `\` followed by an IMAP atom.
pub fn valid_special_use(s: &str) -> bool {
    s.strip_prefix('\\').is_some_and(|atom| !atom.is_empty() && atom.bytes().all(|b| b.is_ascii_graphic() && !b"(){%*\"\\]".contains(&b)))
}

pub fn parse(src: &str) -> Result<Script, Error> {
    if src.len() > 1024 * 1024 {
        return Err(Error { line: 1, msg: "script too large".into() });
    }
    let mut p = P { toks: lex(src)?, pos: 0 };
    let commands = p.commands(0)?;
    if p.pos < p.toks.len() {
        return Err(p.err("unexpected '}'"));
    }
    let mut requires = vec![];
    let mut seen_other = false;
    for c in &commands {
        if c.name == "require" {
            if seen_other {
                return Err(Error { line: c.line, msg: "require must come before other commands".into() });
            }
            let Some(list) = c.args.first().and_then(|a| a.strings()) else {
                return Err(Error { line: c.line, msg: "require needs a string list".into() });
            };
            for r in list {
                let r = r.to_ascii_lowercase();
                if !EXTENSIONS.contains(&r.as_str()) {
                    return Err(Error { line: c.line, msg: format!("unsupported extension \"{r}\"") });
                }
                requires.push(r);
            }
        } else {
            seen_other = true;
        }
    }
    let script = Script { requires, commands };
    let maybe = script.maybe();
    let known = Known {
        has: &|ext| script.requires.iter().any(|r| r == ext) || maybe.iter().any(|m| m == ext && !NOT_BY_IHAVE.contains(&ext)),
        // What an extension we don't have adds can stand where `ihave`
        // guards it: it never runs.
        foreign: maybe.iter().any(|m| !EXTENSIONS.contains(&m.as_str())),
    };
    validate(&known, &script.commands, false)?;
    Ok(script)
}

const MATCHES: &[&str] = &["is", "contains", "matches", "regex", "value", "count", "list", "comparator"];
const PARTS: &[&str] = &["all", "localpart", "domain", "user", "detail"];
const MIME: &[&str] = &["mime", "anychild", "type", "subtype", "contenttype", "param"];
const INDEX: &[&str] = &["index", "last"];

/// Tags a command or test doesn't have, most likely mistyped. For scripts
/// as they're saved: one kept from before these were looked for still runs.
pub fn check_tags(script: &Script) -> Result<(), Error> {
    fn known(name: &str, args: &[Arg], line: usize, tags: &[&[&str]]) -> Result<(), Error> {
        for a in args {
            if let Arg::Tag(t) = a {
                if !tags.iter().any(|l| l.contains(&t.as_str())) {
                    return Err(Error { line, msg: format!("{name} has no :{t}") });
                }
            }
        }
        Ok(())
    }
    fn tests(ts: &[Test]) -> Result<(), Error> {
        for t in ts {
            let tags: &[&[&str]] = match t.name.as_str() {
                "address" => &[MATCHES, PARTS, MIME, INDEX],
                "envelope" => &[MATCHES, PARTS],
                "header" => &[MATCHES, MIME, INDEX],
                "exists" => &[MIME],
                "body" => &[MATCHES, &["raw", "content", "text"]],
                "size" => &[&["over", "under"]],
                "date" => &[MATCHES, INDEX, &["zone", "originalzone"]],
                "currentdate" => &[MATCHES, &["zone"]],
                "string" | "hasflag" | "spamtest" | "virustest" | "environment" | "notify_method_capability" | "metadata" | "servermetadata" => &[MATCHES],
                "duplicate" => &[super::interp::DUPLICATE_TAGS, &["last"]],
                _ => &[],
            };
            known(&t.name, &t.args, t.line, tags)?;
            tests(&t.tests)?;
        }
        Ok(())
    }
    fn commands(cs: &[Command]) -> Result<(), Error> {
        for c in cs {
            let tags: &[&[&str]] = match c.name.as_str() {
                "keep" => &[&["flags"]],
                "fileinto" => &[&["copy", "create", "flags", "specialuse", "mailboxid"]],
                "redirect" => &[&["copy", "notify", "ret", "list"]],
                "set" => &[&["lower", "upper", "lowerfirst", "upperfirst", "quotewildcard", "encodeurl", "length"]],
                "vacation" => &[&["days", "seconds", "subject", "from", "addresses", "mime", "handle", "fcc", "create", "flags", "specialuse", "mailboxid"]],
                "include" => &[&["personal", "global", "once", "optional"]],
                "foreverypart" | "break" => &[&["name"]],
                "notify" => &[&["from", "importance", "options", "message"]],
                "processcalendar" => &[&["allowpublic", "addresses", "updatesonly", "calendarid", "deletecancelled", "organizers", "outcome", "reason"]],
                "addheader" => &[&["last"]],
                "deleteheader" => &[MATCHES, INDEX],
                // Checked with their other arguments (`check_command`).
                "snooze" | "extracttext" | "replace" | "enclose" => {
                    continue;
                }
                _ => &[],
            };
            known(&c.name, &c.args, c.line, tags)?;
            tests(&c.tests)?;
            commands(c.block.as_deref().unwrap_or_default())?;
        }
        Ok(())
    }
    // An extension not here may add its own, where `ihave` guards them.
    if script.maybe().iter().any(|m| !EXTENSIONS.contains(&m.as_str())) {
        return Ok(());
    }
    commands(&script.commands)
}

/// What a script may use, where it's checked: `has` says which extensions
/// are on, `foreign` lets commands and tests nobody here knows pass.
pub struct Known<'a> {
    pub has: &'a dyn Fn(&str) -> bool,
    pub foreign: bool,
}

/// `looped`: inside a `foreverypart`.
fn validate(known: &Known, cmds: &[Command], looped: bool) -> Result<(), Error> {
    for c in cmds {
        check_command(known, c)?;
        // RFC 5703 §7.
        if c.name == "extracttext" && !looped {
            return Err(Error { line: c.line, msg: "extracttext is for the parts of a foreverypart".into() });
        }
        validate_tests(known, &c.tests)?;
        validate(known, c.block.as_deref().unwrap_or_default(), looped || c.name == "foreverypart")?;
    }
    Ok(())
}

fn validate_tests(known: &Known, tests: &[Test]) -> Result<(), Error> {
    for t in tests {
        check_test(known, t)?;
        validate_tests(known, &t.tests)?;
    }
    Ok(())
}

/// Checks `c` alone, not the tests and commands inside it.
pub fn check_command(known: &Known, c: &Command) -> Result<(), Error> {
    let need = |c: &Command, ext: &str| -> Result<(), Error> {
        if (known.has)(ext) {
            Ok(())
        } else {
            Err(Error { line: c.line, msg: format!("{} requires \"{ext}\"", c.name) })
        }
    };
    match c.name.as_str() {
        "require" | "if" | "elsif" | "else" | "keep" | "discard" | "stop" | "redirect" => {}
        // RFC 5463 §5.
        "error" => {
            need(c, "ihave")?;
            if !matches!(c.args[..], [Arg::Str(_)]) {
                return Err(Error { line: c.line, msg: "error needs a message".into() });
            }
        }
        "addheader" | "deleteheader" => {
            need(c, "editheader")?;
            check_edit(c)?;
        }
        "fileinto" => need(c, "fileinto")?,
        "reject" => need(c, "reject")?,
        "ereject" => need(c, "ereject")?,
        "setflag" | "addflag" | "removeflag" => need(c, "imap4flags")?,
        "set" => need(c, "variables")?,
        "vacation" => need(c, "vacation")?,
        "include" | "return" | "global" => need(c, "include")?,
        // RFC 5703 3: `foreverypart [:name n] { ... }` and `break [:name n];`.
        "foreverypart" => {
            need(c, "foreverypart")?;
            if c.block.is_none() {
                return Err(Error { line: c.line, msg: "foreverypart needs a block".into() });
            }
        }
        "break" => need(c, "foreverypart")?,
        "extracttext" => {
            ["extracttext", "variables", "foreverypart"].into_iter().try_for_each(|e| need(c, e))?;
            check_body_action(c)?;
        }
        "replace" | "enclose" => {
            need(c, &c.name)?;
            check_body_action(c)?;
        }
        "convert" => {
            need(c, "convert")?;
            check_convert(&c.args, c.line)?;
        }
        // RFC 5435 §3.
        "notify" => {
            need(c, "enotify")?;
            match c.args.last() {
                Some(Arg::Str(m)) if m.contains("${") || super::notify::mailto(m).is_some() => {}
                _ => return Err(Error { line: c.line, msg: "notify needs a mailto: address".into() }),
            }
            if tag_string(&c.args, "importance").is_some_and(|i| !i.contains("${") && !["1", "2", "3"].contains(&i)) {
                return Err(Error { line: c.line, msg: ":importance is \"1\", \"2\" or \"3\"".into() });
            }
        }
        // RFC 9671 §4.
        "processcalendar" => {
            need(c, "processcalendar")?;
            let has = |t: &str| c.args.iter().any(|a| a == &Arg::Tag(t.into()));
            if has("updatesonly") && has("calendarid") {
                return Err(Error { line: c.line, msg: ":updatesonly and :calendarid don't go together".into() });
            }
            if has("organizers") {
                need(c, "extlists")?;
            }
            if has("outcome") || has("reason") {
                need(c, "variables")?;
            }
        }
        "snooze" => {
            need(c, "snooze")?;
            super::snooze::check(c, |ext| need(c, ext))?;
        }
        _ if known.foreign => return Ok(()),
        other => return Err(Error { line: c.line, msg: format!("unknown command \"{other}\"") }),
    }
    let has_tag = |t: &str| c.args.iter().any(|a| a == &Arg::Tag(t.into()));
    if has_tag("copy") {
        need(c, "copy")?;
    }
    if c.name == "redirect" {
        if has_tag("notify") || has_tag("ret") {
            need(c, "redirect-dsn")?;
        }
        let bad = |tag: &str, ok: &dyn Fn(&str) -> bool| has_tag(tag) && !tag_string(&c.args, tag).is_some_and(|v| v.contains("${") || ok(v));
        if bad("notify", &valid_notify) || bad("ret", &|v| ["FULL", "HDRS"].iter().any(|r| r.eq_ignore_ascii_case(v))) {
            return Err(Error { line: c.line, msg: "redirect :notify or :ret has a value it can't".into() });
        }
        if has_tag("list") {
            need(c, "extlists")?;
        }
    }
    if has_tag("encodeurl") {
        need(c, "enotify")?;
    }
    // RFC 9042 §4 and §5.
    if has_tag("mailboxid") {
        if !matches!(c.name.as_str(), "fileinto" | "vacation" | "snooze") {
            return Err(Error { line: c.line, msg: format!("{} has no :mailboxid", c.name) });
        }
        need(c, "mailboxid")?;
        if has_tag("specialuse") {
            return Err(Error { line: c.line, msg: ":mailboxid and :specialuse don't go together".into() });
        }
    }
    if has_tag("flags") && matches!(c.name.as_str(), "fileinto" | "vacation") {
        need(c, "imap4flags")?;
    }
    if has_tag("create") {
        need(c, "mailbox")?;
    }
    // RFC 8580: :fcc keeps a copy of what vacation sends; :create,
    // :flags and :specialuse then apply to that copy.
    if has_tag("fcc") {
        if c.name != "vacation" {
            return Err(Error { line: c.line, msg: format!("{} has no :fcc", c.name) });
        }
        need(c, "fcc")?;
    } else if c.name == "vacation" && ["create", "flags", "specialuse", "mailboxid"].iter().any(|t| has_tag(t)) {
        return Err(Error { line: c.line, msg: "vacation :create, :flags, :specialuse and :mailboxid need :fcc".into() });
    }
    // RFC 8579: `fileinto :specialuse "\\Junk" "Junk"`.
    if has_tag("specialuse") {
        if !matches!(c.name.as_str(), "fileinto" | "vacation" | "snooze") {
            return Err(Error { line: c.line, msg: format!("{} has no :specialuse", c.name) });
        }
        need(c, "special-use")?;
        let pos = c.args.iter().position(|a| a == &Arg::Tag("specialuse".into()));
        match pos.and_then(|p| c.args.get(p + 1)) {
            Some(Arg::Str(u)) if u.contains("${") || valid_special_use(u) => {}
            Some(Arg::Str(u)) => return Err(Error { line: c.line, msg: format!("\"{u}\" isn't a special-use attribute") }),
            _ => return Err(Error { line: c.line, msg: ":specialuse needs a string".into() }),
        }
    }
    if c.name == "deleteheader" {
        if has_tag("regex") {
            need(c, "regex")?;
        }
        if has_tag("value") || has_tag("count") {
            need(c, "relational")?;
        }
    }
    Ok(())
}

/// The arguments of `addheader` and `deleteheader` (RFC 5293 §4, §5).
fn check_edit(c: &Command) -> Result<(), Error> {
    let bad = |msg: String| Err(Error { line: c.line, msg });
    let tag = |t: &str| c.args.iter().position(|a| a == &Arg::Tag(t.into()));
    let o = super::interp::opts(&c.args, &["index"]);
    let name = match (c.name.as_str(), &o.positional[..]) {
        ("addheader", [Arg::Str(name), Arg::Str(_)]) | ("deleteheader", [Arg::Str(name)] | [Arg::Str(name), Arg::Str(_) | Arg::List(_)]) => name,
        ("addheader", _) => return bad("addheader needs a field name and a value".into()),
        _ => return bad("deleteheader needs a field name, and maybe values".into()),
    };
    if !name.contains("${") && !super::interp::is_field_name(name) {
        return bad(format!("\"{name}\" isn't a header field name"));
    }
    if c.name == "deleteheader" {
        match tag("index").map(|i| c.args.get(i + 1)) {
            Some(Some(Arg::Num(1..))) => {}
            Some(_) => return bad(":index needs a number from 1".into()),
            None if tag("last").is_some() => return bad(":last needs :index".into()),
            None => {}
        }
        if tag("list").is_some() {
            return bad("deleteheader has no :list".into());
        }
    }
    Ok(())
}

/// The arguments of `extracttext`, `replace` and `enclose` (RFC 5703 §5 to
/// §7).
fn check_body_action(c: &Command) -> Result<(), Error> {
    let bad = |msg: String| Err(Error { line: c.line, msg });
    let (with_value, flags): (&[&str], &[&str]) = match c.name.as_str() {
        "extracttext" => (&["first"], &["lower", "upper", "lowerfirst", "upperfirst", "quotewildcard", "encodeurl", "length"]),
        "replace" => (&["subject", "from"], &["mime"]),
        _ => (&["subject", "headers"], &[]),
    };
    let (mut given, mut strings) = (vec![], vec![]);
    let mut args = c.args.iter();
    while let Some(a) = args.next() {
        let t = match a {
            Arg::Tag(t) => t.as_str(),
            Arg::Str(s) => {
                strings.push(s.as_str());
                continue;
            }
            _ => return bad(format!("{} has an argument it can't", c.name)),
        };
        if given.contains(&t) || !(with_value.contains(&t) || flags.contains(&t)) {
            return bad(format!("{} can't have this :{t}", c.name));
        }
        given.push(t);
        if with_value.contains(&t) {
            match (t, args.next()) {
                ("first", Some(Arg::Num(_))) | ("headers", Some(Arg::List(_))) | ("subject" | "from" | "headers", Some(Arg::Str(_))) => {}
                _ => return bad(format!(":{t} needs a value")),
            }
        }
    }
    let [text] = strings[..] else { return bad(format!("{} needs one string", c.name)) };
    if c.name == "extracttext" && !is_variable(text) {
        return bad(format!("\"{text}\" isn't a variable's name"));
    }
    if given.contains(&"mime") && given.len() > 1 {
        return bad("replace :mime takes no :subject or :from".into());
    }
    if tag_string(&c.args, "from").is_some_and(|f| !f.contains("${") && super::compose::mailboxes(f).is_none()) {
        return bad(":from isn't a list of addresses".into());
    }
    Ok(())
}

/// RFC 5229 §3, without namespaces.
fn is_variable(name: &str) -> bool {
    name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// `convert`'s two types and its parameters (RFC 6558 §2).
fn check_convert(args: &[Arg], line: usize) -> Result<(), Error> {
    match args {
        [Arg::Str(_), Arg::Str(_), Arg::Str(_) | Arg::List(_)] => Ok(()),
        _ => Err(Error { line, msg: "convert needs two media types and a list of parameters".into() }),
    }
}

/// Checks `t` alone, not the tests inside it.
pub fn check_test(known: &Known, t: &Test) -> Result<(), Error> {
    let bad = |msg: &str| Err(Error { line: t.line, msg: msg.into() });
    let need = |ext: &str| -> Result<(), Error> {
        if (known.has)(ext) {
            Ok(())
        } else {
            Err(Error { line: t.line, msg: format!("{} requires \"{ext}\"", t.name) })
        }
    };
    match t.name.as_str() {
        "address" | "header" | "exists" | "size" | "true" | "false" | "not" | "allof" | "anyof" => {}
        "envelope" => need("envelope")?,
        "body" => need("body")?,
        "string" => need("variables")?,
        "hasflag" => need("imap4flags")?,
        "date" | "currentdate" => need("date")?,
        "mailboxexists" => need("mailbox")?,
        "specialuse_exists" => need("special-use")?,
        "spamtest" => need("spamtest")?,
        "virustest" => need("virustest")?,
        "environment" => need("environment")?,
        "mailboxidexists" => need("mailboxid")?,
        "valid_notify_method" | "notify_method_capability" => need("enotify")?,
        "valid_ext_list" => need("extlists")?,
        "ihave" => {
            need("ihave")?;
            match t.args[..].first().and_then(Arg::strings).filter(|_| t.args.len() == 1) {
                None => return bad("ihave needs a list of extensions"),
                Some(l) if (known.has)("variables") && l.iter().any(|e| e.contains("${")) => return bad("ihave takes no variables"),
                Some(_) => {}
            }
        }
        // RFC 7352 §3.
        "duplicate" => {
            need("duplicate")?;
            let o = super::interp::opts(&t.args, super::interp::DUPLICATE_TAGS);
            if o.tag_values.contains_key("header") && o.tag_values.contains_key("uniqueid") {
                return bad(":header and :uniqueid don't go together");
            }
            let text = |k: &str| matches!(o.tag_values.get(k), None | Some(Arg::Str(_)));
            if !o.positional.is_empty() || !["header", "uniqueid", "handle"].into_iter().all(text) || !matches!(o.tag_values.get("seconds"), None | Some(Arg::Num(_))) {
                return bad("duplicate has an argument it can't");
            }
        }
        "convert" => {
            need("convert")?;
            check_convert(&t.args, t.line)?;
        }
        "metadata" | "metadataexists" => need("mboxmetadata")?,
        "servermetadata" | "servermetadataexists" => need("servermetadata")?,
        _ if known.foreign => return Ok(()),
        other => return Err(Error { line: t.line, msg: format!("unknown test \"{other}\"") }),
    }
    for a in &t.args {
        if let Arg::Tag(tag) = a {
            match tag.as_str() {
                "regex" => need("regex")?,
                "value" | "count" => need("relational")?,
                "user" | "detail" => need("subaddress")?,
                "index" | "last" if t.name != "duplicate" => need("index")?,
                // RFC 6134 §2.2: in these tests, without a comparator, and
                // for lists there are.
                "list" => {
                    need("extlists")?;
                    if !matches!(t.name.as_str(), "address" | "envelope" | "header" | "string") {
                        return bad(&format!("{} has no :list", t.name));
                    }
                    if t.args.contains(&Arg::Tag("comparator".into())) {
                        return bad(":list and :comparator don't go together");
                    }
                    if t.args.last().and_then(|a| a.strings()).is_some_and(|l| l.iter().any(|n| !n.contains("${") && !super::lists::known(n))) {
                        return bad("no such list; there's \":addrbook:default\"");
                    }
                }
                "mime" | "anychild" | "type" | "subtype" | "contenttype" | "param" if matches!(t.name.as_str(), "header" | "address" | "exists") => need("mime")?,
                _ => {}
            }
        }
        if let Arg::Str(c) = a {
            if c == "i;ascii-numeric" && t.args.iter().any(|x| x == &Arg::Tag("comparator".into())) {
                need("comparator-i;ascii-numeric")?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parses() {
        let s = parse(
            r#"require ["fileinto", "imap4flags", "variables"];
# comment
if header :contains "subject" "[list]" {
    fileinto :flags "\\Seen" "Lists";
    stop;
} elsif address :is :domain "from" ["example.com", "example.org"] {
    set "x" "y";
    keep;
} else { discard; }
/* block
comment */
"#,
        )
        .unwrap();
        assert_eq!(s.requires.len(), 3);
        assert_eq!(s.commands.len(), 4);
        assert_eq!(s.commands[1].name, "if");
        assert!(parse("fileinto \"x\";").is_err());
        assert!(parse("require \"nonsense\";").is_err());
        assert!(parse("if true keep;").is_err());
        assert!(parse("else { keep; }").is_err());
    }
    #[test]
    fn mistyped_tags_are_told_of() {
        let check = |s: &str| check_tags(&parse(s).unwrap()).map_err(|e| e.to_string());
        for (script, tag) in [
            ("require [\"fileinto\", \"mailbox\"];\nfileinto :creat \"x\";", "fileinto has no :creat"),
            ("if header :contain \"subject\" \"x\" { keep; }", "header has no :contain"),
            ("if not anyof (true, size :ovr 1M) { discard; }", "size has no :ovr"),
            ("require \"vacation\";\nif true { vacation :day 3 \"Away\"; }", "vacation has no :day"),
            ("discard :now;", "discard has no :now"),
        ] {
            let e = check(script).unwrap_err();
            assert!(e.contains(tag), "{e}");
        }
        for script in [
            "if address :all :comparator \"i;octet\" :is \"from\" \"a@b.c\" { keep; }",
            "require [\"date\", \"relational\"];\nif currentdate :zone \"+0100\" :value \"ge\" \"date\" \"2026-01-01\" { keep; }",
            "require [\"include\", \"foreverypart\", \"mime\"];\ninclude :personal :optional \"other\";\nforeverypart :name \"p\" { if header :mime :anychild :param \"filename\" :contains \"content-type\" \"x\" { break :name \"p\"; } }",
            // What this server doesn't know stands behind `ihave`.
            "require \"ihave\";\nif ihave \"vnd.example\" { keep :vnd; }",
        ] {
            check(script).unwrap();
        }
    }
    #[test]
    fn multiline() {
        let s = parse("require \"vacation\";\nvacation text:\nI'm away.\n..dot\n.\n;").unwrap();
        assert_eq!(s.commands[1].args[0], Arg::Str("I'm away.\r\n.dot\r\n".into()));
        let s = parse("redirect \"a@b.c\"; if size :over 1M { discard; }").unwrap();
        assert_eq!(s.commands[1].tests[0].args[1], Arg::Num(1 << 20));
    }
    #[test]
    fn special_use_and_fcc() {
        // What the Picacho app writes (sync/sieve.rs).
        parse("require [\"fileinto\", \"special-use\"];\r\nif header :contains \"subject\" \"x\" { fileinto :specialuse \"\\\\Junk\" \"Junk\"; }\r\n").unwrap();
        parse("require [\"vacation\", \"fcc\"];\r\nvacation :days 7 :handle \"picacho-vacation\" :from \"a@x.example\" :fcc \"Sent\" :mime \"Away\";\r\n").unwrap();
        parse("require [\"vacation\", \"fcc\", \"mailbox\", \"imap4flags\", \"special-use\"];\nvacation :fcc \"Sent\" :create :flags \"\\\\Seen\" :specialuse \"\\\\Sent\" \"Away\";").unwrap();
        parse("require [\"special-use\"];\nif specialuse_exists \"\\\\Junk\" { keep; }\nif specialuse_exists \"Spam\" [\"\\\\Junk\"] { keep; }").unwrap();
        assert!(parse("require \"fileinto\"; fileinto :specialuse \"\\\\Junk\" \"Junk\";").is_err());
        assert!(parse("require [\"fileinto\", \"special-use\"]; fileinto :specialuse \"Junk\" \"Junk\";").is_err());
        assert!(parse("if specialuse_exists \"\\\\Junk\" { keep; }").is_err());
        assert!(parse("require \"vacation\"; vacation :fcc \"Sent\" \"Away\";").is_err());
        assert!(parse("require [\"vacation\", \"mailbox\"]; vacation :create \"Away\";").is_err());
        assert!(parse("require [\"fileinto\", \"fcc\"]; fileinto :fcc \"Sent\" \"x\";").is_err());
        assert!(parse("require [\"vacation\", \"fcc\"]; vacation :fcc \"Sent\" :flags \"\\\\Seen\" \"Away\";").is_err());
        assert!(EXTENSIONS.contains(&"fcc") && EXTENSIONS.contains(&"special-use"));
    }
}
