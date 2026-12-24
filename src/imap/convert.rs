//! CONVERT (RFC 5259): CONVERSIONS, CONVERT and UID CONVERT. What can be
//! converted is in `transcode.rs`.
use super::fetch::{self, Att, Spec};
use super::lang::{say, Text};
use super::proto::Arg;
use super::transcode::{self, Charset, Converted, Failure, Target, CONVERSIONS};
use super::{Resp, Session};
use crate::mime::imap_string;
use std::collections::{HashSet, VecDeque};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;

/// Messages, and parts of each, one command may convert (8.5).
const MAX_MESSAGES: usize = 10;
const MAX_PARTS: usize = 4;
const MAX_ITEMS: usize = 32;
/// Results kept for clients that ask for a size and then for pieces (8.5),
/// and the largest one kept.
const KEPT: usize = 2;
const MAX_KEPT: usize = 8 << 20;
/// Conversions the server runs at once, and how long one may take in all.
static RUNNING: Semaphore = Semaphore::const_new(4);
const WAIT: Duration = Duration::from_secs(20);

struct Kept {
    uid: i64,
    path: Vec<usize>,
    want: Target,
    result: Arc<Converted>,
}

#[derive(Default)]
pub(super) struct Results(VecDeque<Kept>);

enum Item {
    Uid,
    Structure(Vec<usize>, String),
    Available(Vec<usize>, String),
    Size(Vec<usize>, String),
    Binary(Vec<usize>, Option<(usize, usize)>, String),
    Header(Vec<usize>, Spec, String),
}

impl Item {
    fn path(&self) -> Option<&Vec<usize>> {
        match self {
            Item::Uid => None,
            Item::Structure(p, _) | Item::Available(p, _) | Item::Size(p, _) | Item::Binary(p, ..) | Item::Header(p, ..) => Some(p),
        }
    }

    fn parse(a: &str) -> Result<Item, Text> {
        let up = a.to_ascii_uppercase();
        for (name, make) in [("BODYPARTSTRUCTURE", Item::Structure as fn(_, _) -> _), ("AVAILABLECONVERSIONS", Item::Available)] {
            if let Some(section) = up.strip_prefix(name) {
                return match fetch::parse_att(&format!("BINARY{section}"))? {
                    Att::Binary { peek: false, path, partial: None, label } => Ok(make(path, label)),
                    _ => Err(say!("Invalid item {}", a)),
                };
            }
        }
        Ok(match fetch::parse_att(a)? {
            Att::Uid => Item::Uid,
            Att::Binary { peek: false, path, partial, label } => Item::Binary(path, partial, label),
            Att::BinarySize { path, label } => Item::Size(path, label),
            Att::Section { peek: false, path, spec: spec @ (Spec::Header | Spec::Mime), partial: None, label } => Item::Header(path, spec, label),
            _ => return Err(say!("{} can't be converted", a)),
        })
    }
}

/// `type/subtype`, either of which may be `*` where `wild`.
fn valid_type(s: &str, wild: bool) -> bool {
    let token = |t: &str| !t.is_empty() && t.len() <= 127 && t.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$&-^_.+".contains(&b));
    if wild && s == "*" {
        return true;
    }
    s.split_once('/').is_some_and(|(t, sub)| token(t) && (token(sub) || (wild && sub == "*")))
}

fn type_matches(pattern: &str, t: &str) -> bool {
    pattern == "*" || pattern == t || pattern.strip_suffix('*').is_some_and(|p| p.ends_with('/') && t.starts_with(p))
}

/// `("type/subtype" | NIL [("name" "value" ...)])`
fn parse_target(arg: &Arg) -> Option<Target> {
    let Arg::List(l) = arg else { return None };
    let (to, params) = match &l[..] {
        [to] => (to, &[][..]),
        [to, Arg::List(p)] if !p.is_empty() && p.len().is_multiple_of(2) => (to, &p[..]),
        _ => return None,
    };
    let to = match to {
        a if a.is_nil() => None,
        Arg::Str(_) => Some(to.string().map(|t| t.to_ascii_lowercase()).filter(|t| valid_type(t, false))?),
        _ => return None,
    };
    let mut out: Vec<(String, String)> = vec![];
    for p in params.chunks(2) {
        let name = p[0].string()?.to_ascii_lowercase();
        if out.iter().any(|(n, _)| *n == name) {
            return None;
        }
        out.push((name, p[1].string()?));
    }
    Some(Target { to, params: out })
}

fn quote(out: &mut String, s: &str) {
    imap_string(out, s.as_bytes());
}

fn param_list(params: &[(String, String)]) -> String {
    let mut s = String::from("(");
    for (n, v) in params {
        if s.len() > 1 {
            s.push(' ');
        }
        quote(&mut s, n);
        s.push(' ');
        quote(&mut s, v);
    }
    s.push(')');
    s
}

fn error_phrase(f: &Failure, language: &str) -> String {
    match f {
        Failure::Temporary => {
            let mut s = String::from("(ERROR ");
            quote(&mut s, &Text::from("The server is busy.").render(language));
            s.push_str(" TEMPFAIL 1)");
            s
        }
        Failure::Bad { why, from, to, params } => {
            let mut s = String::from("(ERROR ");
            quote(&mut s, &Text::from(*why).render(language));
            s.push_str(" BADPARAMETERS ");
            match from {
                Some(f) => quote(&mut s, f),
                None => s.push_str("NIL"),
            }
            s.push(' ');
            quote(&mut s, to);
            if !params.is_empty() {
                s.push(' ');
                s.push_str(&param_list(params));
            }
            s.push(')');
            s
        }
    }
}

fn structure(c: &Converted) -> String {
    let (t, sub) = c.to.split_once('/').unwrap_or((c.to, ""));
    let params = if c.params.is_empty() { "NIL".into() } else { param_list(&c.params) };
    let encoding = match (t, c.data.is_ascii()) {
        ("text", true) => "7BIT",
        ("text", false) => "8BIT",
        _ => "BINARY",
    };
    let lines = if t == "text" { format!(" {}", c.data.iter().filter(|b| **b == b'\n').count()) } else { String::new() };
    format!("(\"{}\" \"{}\" {params} NIL NIL \"{encoding}\" {}{lines} NIL NIL NIL NIL)", t.to_ascii_uppercase(), sub.to_ascii_uppercase(), c.data.len())
}

/// Runs a conversion off the async threads. One that outlasts its time still
/// holds its place until it stops, so they can't pile up.
async fn run<T: Send + 'static>(work: impl FnOnce() -> Result<T, Failure> + Send + 'static) -> Result<T, Failure> {
    let Ok(Ok(permit)) = tokio::time::timeout(WAIT, RUNNING.acquire()).await else { return Err(Failure::Temporary) };
    let task = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        work()
    });
    match tokio::time::timeout(WAIT, task).await {
        Ok(Ok(r)) => r,
        _ => Err(Failure::Temporary),
    }
}

/// Runs `work` on this thread, which may block, as one of the conversions the
/// server runs at once; `None` if there's no room within `wait`.
pub fn run_here<T>(runtime: &tokio::runtime::Handle, wait: Duration, work: impl FnOnce() -> T) -> Option<T> {
    let _permit = runtime.block_on(async { tokio::time::timeout(wait, RUNNING.acquire()).await }).ok()?.ok()?;
    Some(work())
}

impl Session {
    /// CONVERSIONS from to (5.1).
    pub(super) fn conversions(&mut self, args: &[Arg]) -> Resp {
        let types: Option<Vec<String>> = args.iter().map(|a| a.string().map(|s| s.to_ascii_lowercase()).filter(|s| valid_type(s, true))).collect();
        let Some([from, to]) = types.as_deref() else {
            return Resp::Bad("CONVERSIONS expects two media types.".into());
        };
        for c in CONVERSIONS.iter().filter(|c| type_matches(from, c.from) && type_matches(to, c.to)) {
            let mut line = format!("* CONVERSION \"{}\" \"{}\"", c.from, c.to);
            if !c.params.is_empty() {
                line.push_str(&format!(" (\"{}\")", c.params.join("\" \"")));
            }
            line.push_str("\r\n");
            self.conn.push(&line);
        }
        Resp::Ok("CONVERSIONS completed.".into())
    }

    /// CONVERT and UID CONVERT (6).
    pub(super) async fn convert(&mut self, args: &[Arg], uid: bool) -> anyhow::Result<Resp> {
        let [set, target, items] = args else {
            return Ok(Resp::Bad("CONVERT expects a message set, a target and items.".into()));
        };
        let Some(want) = parse_target(target) else { return Ok(Resp::Bad("Invalid conversion.".into())) };
        let atoms: Option<Vec<&str>> = match items {
            Arg::List(l) if !l.is_empty() && l.len() <= MAX_ITEMS => l.iter().map(|a| a.as_atom()).collect(),
            a => a.as_atom().map(|a| vec![a]),
        };
        let Some(atoms) = atoms else { return Ok(Resp::Bad("Invalid CONVERT items.".into())) };
        let mut items = vec![];
        for a in atoms {
            match Item::parse(a) {
                Ok(i) => items.push(i),
                Err(e) => return Ok(Resp::Bad(say!("{}.", e))),
            }
        }
        // 8.1: the UID comes first, and always with UID CONVERT.
        let with_uid = uid || items.iter().any(|i| matches!(i, Item::Uid));
        items.retain(|i| !matches!(i, Item::Uid));
        let get = |n: &str| want.params.iter().find(|(k, _)| k == n).map(|(_, v)| v.clone());
        // Headers have no way to say what went wrong, so it's checked here.
        let mut header_charset = None;
        if items.iter().any(|i| matches!(i, Item::Header(..))) {
            if want.to.is_some() {
                return Ok(Resp::Bad("Headers take the default conversion (NIL).".into()));
            }
            let label = get("charset").unwrap_or_else(|| "utf-8".into()).to_ascii_lowercase();
            let Some(charset) = Charset::find(&label) else { return Ok(Resp::No("Unsupported charset.".into())) };
            header_charset = Some((label, charset, get("unknown-character-replacement")));
        }
        let idx = match self.targets(Some(set), uid) {
            Ok(v) => v,
            Err(r) => return Ok(r),
        };
        if idx.len() > MAX_MESSAGES {
            return Ok(Resp::No(say!("[MAXCONVERTMESSAGES {}] Too many messages at once.", MAX_MESSAGES)));
        }
        if items.iter().filter_map(|i| i.path()).collect::<HashSet<_>>().len() > MAX_PARTS {
            return Ok(Resp::No(say!("[MAXCONVERTPARTS {}] Too many parts at once.", MAX_PARTS)));
        }
        let (mut worked, mut failed, mut temporary, mut missing) = (false, false, false, false);
        for i in idx {
            let (mb, msg) = {
                let sel = self.sel.as_ref().unwrap();
                (sel.mb.id, sel.view[i].uid)
            };
            let row = self.state.db.messages_by_uids(mb, msg, msg).await?.pop();
            let raw = match row {
                Some(r) => self.state.blobs.get(&r.blob).await.ok(),
                None => None,
            };
            let Some(raw) = raw else {
                missing = true;
                continue;
            };
            let number = if self.uidonly { msg } else { i as i64 + 1 };
            self.conn.push(&format!("* {number} CONVERTED (TAG \"{}\") (", self.tag));
            if with_uid {
                self.conn.push(&format!("UID {msg}"));
            }
            for (n, item) in items.iter().enumerate() {
                if n > 0 || with_uid {
                    self.conn.push(" ");
                }
                let result = match item {
                    Item::Available(path, label) => {
                        let (raw, path, want) = (raw.clone(), path.clone(), want.clone());
                        run(move || transcode::available(&raw, &path, &want)).await.map(|types| {
                            let list: Vec<String> = types.iter().map(|t| format!("\"{t}\"")).collect();
                            format!("AVAILABLECONVERSIONS[{label}] (({}))", list.join(" ")).into_bytes()
                        })
                    }
                    Item::Structure(path, label) => {
                        self.converted(msg, &raw, path, &want).await.map(|c| format!("BODYPARTSTRUCTURE[{label}] {}", structure(&c)).into_bytes())
                    }
                    Item::Size(path, label) => self.converted(msg, &raw, path, &want).await.map(|c| format!("BINARY.SIZE[{label}] {}", c.data.len()).into_bytes()),
                    Item::Binary(path, partial, label) => self.converted(msg, &raw, path, &want).await.map(|c| {
                        let (from, len) = partial.unwrap_or((0, c.data.len()));
                        let start = from.min(c.data.len());
                        let data = &c.data[start..start.saturating_add(len).min(c.data.len())];
                        let origin = if partial.is_some() { format!("<{from}>") } else { String::new() };
                        literal(&format!("BINARY[{label}]{origin}"), data)
                    }),
                    Item::Header(path, spec, label) => {
                        let (name, charset, replacement) = header_charset.clone().expect("checked above");
                        let (raw, path, spec, label) = (raw.clone(), path.clone(), spec.clone(), label.clone());
                        run(move || {
                            let root = crate::mime::parse(&raw);
                            Ok(match fetch::section_bytes(&raw, &root, &path, &spec) {
                                Some(h) => literal(&format!("BODY[{label}]"), &transcode::convert_header(&h, &name, charset, replacement.as_deref())),
                                None => format!("BODY[{label}] NIL").into_bytes(),
                            })
                        })
                        .await
                    }
                    Item::Uid => continue,
                };
                match result {
                    Ok(b) => {
                        worked = true;
                        self.conn.push_bytes(&b);
                    }
                    Err(e) => {
                        failed = true;
                        temporary |= e == Failure::Temporary;
                        let name = match item {
                            Item::Structure(_, l) => format!("BODYPARTSTRUCTURE[{l}]"),
                            Item::Available(_, l) => format!("AVAILABLECONVERSIONS[{l}]"),
                            Item::Size(_, l) => format!("BINARY.SIZE[{l}]"),
                            Item::Binary(_, partial, l) => format!("BINARY[{l}]{}", partial.map(|p| format!("<{}>", p.0)).unwrap_or_default()),
                            Item::Header(_, _, l) => format!("BODY[{l}]"),
                            Item::Uid => continue,
                        };
                        self.conn.push(&format!("{name} {}", error_phrase(&e, self.conn.language)));
                    }
                }
                if self.conn.out.len() > 512 * 1024 {
                    self.conn.flush().await?;
                }
            }
            self.conn.push(")\r\n");
        }
        if missing {
            return Ok(Resp::No("[EXPUNGEISSUED] Some of the requested messages no longer exist.".into()));
        }
        if failed && !worked {
            return Ok(Resp::No(if temporary { "[TEMPFAIL] All conversions failed." } else { "All conversions failed." }.into()));
        }
        Ok(Resp::Ok("Convert completed.".into()))
    }

    async fn converted(&mut self, uid: i64, raw: &Arc<Vec<u8>>, path: &[usize], want: &Target) -> Result<Arc<Converted>, Failure> {
        let kept = self.sel.as_ref().and_then(|s| s.converted.0.iter().find(|k| k.uid == uid && k.path == path && k.want == *want));
        if let Some(k) = kept {
            return Ok(k.result.clone());
        }
        let (raw, part, target) = (raw.clone(), path.to_vec(), want.clone());
        let result = Arc::new(run(move || transcode::convert(&raw, &part, &target)).await?);
        if let Some(sel) = self.sel.as_mut().filter(|_| result.data.len() <= MAX_KEPT) {
            sel.converted.0.truncate(KEPT - 1);
            sel.converted.0.push_front(Kept { uid, path: path.to_vec(), want: want.clone(), result: result.clone() });
        }
        Ok(result)
    }
}

/// `name` and a literal, a literal8 where there are NULs.
fn literal(name: &str, data: &[u8]) -> Vec<u8> {
    let tilde = if data.contains(&0) { "~" } else { "" };
    let mut b = format!("{name} {tilde}{{{}}}\r\n", data.len()).into_bytes();
    b.extend_from_slice(data);
    b
}

#[cfg(test)]
#[path = "convert_tests.rs"]
mod tests;
