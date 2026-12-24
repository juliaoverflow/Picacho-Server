//! `extracttext`, `replace` and `enclose` (RFC 5703), `convert` (RFC 6558),
//! and the message as they leave it for the rest of the script.
use super::*;
use crate::imap::transcode::{source_type, Converted, Target};
use crate::mime::Part;
use crate::sieve::compose::{self, Cover, Entity, Renamed};
use crate::sieve::deliver::MAX_FIELDS;
use crate::sieve::edit::end_of;
use std::borrow::Cow;
use std::cell::{Cell, OnceCell};

/// How long one script may run, but for what it waits for and converts: the
/// delivery waits for it. Unoptimised builds are several times slower.
const RUNNING: Duration = Duration::from_secs(if cfg!(debug_assertions) { 20 } else { 5 });
/// How often one script may change the message's body. A script that goes
/// over a limit leaves the message as it came, so a sender mustn't get a
/// usual one there by adding parts.
const MAX_CHANGES: usize = 512;
/// The bytes of all the messages it makes, with what reading a part costs,
/// and of those that actions hold on to. One change is always possible.
const MAX_WORK: usize = 1 << 30;
const PART_WORK: usize = 512;
const MAX_HELD: usize = 64 << 20;
/// What the parts one `convert` made may come to.
const MAX_CONVERTED: usize = 64 << 20;
/// Parts one script may have converted, and for how long.
const MAX_CONVERSIONS: usize = 16;
const CONVERTING: Duration = Duration::from_secs(10);
/// What `extracttext` reads of a part, and of all of them.
const MAX_EXTRACT: usize = 1 << 20;
const MAX_EXTRACTED: usize = 64 << 20;

/// How long a script has run.
pub(super) struct Clock {
    started: Instant,
    /// What doesn't count.
    apart: Cell<Duration>,
}

impl Clock {
    pub fn since(started: Instant) -> Self {
        Clock { started, apart: Cell::default() }
    }

    pub fn check(&self) -> Result<(), String> {
        if self.started.elapsed().saturating_sub(self.apart.get()) > RUNNING { Err("script ran too long".into()) } else { Ok(()) }
    }

    /// Runs `f`, which waits for others or has a limit of its own.
    pub fn apart<T>(&self, f: impl FnOnce() -> T) -> T {
        let started = Instant::now();
        let out = f();
        self.apart.set(self.apart.get() + started.elapsed());
        out
    }
}

/// One MIME part of the message.
pub(super) struct MimePart {
    pub decoded: OnceCell<Vec<(String, String)>>,
    pub ctype: String,
    pub csub: String,
    /// One past the last part nested in this one.
    pub end: usize,
    /// Where it is, without the parts in it.
    pub part: Part,
    /// A message, not a part of one.
    pub message: bool,
    /// The body change that made it (`Run::changes`): loops that were
    /// running then don't go into it.
    pub since: usize,
}

impl MimePart {
    /// (lower-case name, decoded unfolded value) in order; `raw` is the
    /// message it's a part of. Read when first asked for: a change makes all
    /// parts anew.
    pub fn headers(&self, raw: &[u8]) -> &[(String, String)] {
        let value = |f: &crate::mime::HeaderField| crate::mime::decode_rfc2047(&crate::mime::unfold(&raw[f.value_start..f.end])).trim().to_string();
        self.decoded.get_or_init(|| self.part.fields.iter().map(|f| (f.name.to_ascii_lowercase(), value(f))).collect())
    }
}

pub(super) fn too_many_fields() -> String {
    format!("more than {MAX_FIELDS} header fields")
}

pub(super) fn mime_parts(raw: &[u8]) -> Result<Vec<MimePart>, String> {
    fn walk(p: Part, message: bool, out: &mut Vec<MimePart>) {
        let i = out.len();
        let (ctype, csub) = (p.ctype.to_ascii_lowercase(), p.csub.to_ascii_lowercase());
        let Part { children, message: nested, .. } = p;
        let part = Part { children: vec![], message: None, ..p };
        out.push(MimePart { decoded: OnceCell::new(), ctype, csub, end: 0, part, message, since: 0 });
        for c in children {
            walk(c, false, out);
        }
        if let Some(m) = nested {
            walk(*m, true, out);
        }
        out[i].end = out.len();
    }
    let mut out = vec![];
    walk(crate::mime::parse_within(raw, MAX_FIELDS).ok_or_else(too_many_fields)?, true, &mut out);
    Ok(out)
}

/// A running `foreverypart`.
pub(super) struct Loop {
    pub name: Option<String>,
    /// The part it goes to next, and one past its last.
    pub next: usize,
    pub end: usize,
    /// `Run::changes` when it started.
    pub began: usize,
    /// The part the loop around it is on.
    pub outer: Option<usize>,
}

/// What a body change does to the parts there were.
enum Change {
    /// This one was replaced, with all in it.
    Replaced(usize),
    /// They're the same ones, in the same places.
    InPlace,
    Enclosed,
}

/// Parts `enclose` puts before the old message: the new one, its text, and
/// the attachment.
const COVER_PARTS: usize = 3;

/// The text of a text part; none where its encoding or charset isn't known
/// or doesn't fit it (RFC 5703 §7).
fn text_of(raw: &[u8], part: &MimePart) -> String {
    if part.ctype != "text" {
        return String::new();
    }
    let p = &part.part;
    let end = p.end.min(p.body_start + MAX_EXTRACT);
    let Ok(body) = crate::imap::fetch::part_bytes(raw, &Part { end, ..p.clone() }) else { return String::new() };
    let read = |encoding: &'static encoding_rs::Encoding| {
        let mut decoder = encoding.new_decoder();
        let mut out = String::with_capacity(decoder.max_utf8_buffer_length(body.len()).unwrap_or(0));
        let (_, _, bad) = decoder.decode_to_string(&body, &mut out, end == p.end);
        (!bad).then_some(out)
    };
    let label = p.param("charset").unwrap_or_default().trim().to_ascii_lowercase();
    if matches!(label.as_str(), "" | "us-ascii" | "ascii") {
        return read(encoding_rs::UTF_8).or_else(|| read(encoding_rs::WINDOWS_1252)).unwrap_or_default();
    }
    encoding_rs::Encoding::for_label_no_replacement(label.as_bytes()).and_then(read).unwrap_or_default()
}

impl Run<'_, '_> {
    /// The message without header changes since its body last changed.
    pub(super) fn base(&self) -> &[u8] {
        self.message.as_ref().map_or(self.env.raw, |m| m.as_slice())
    }

    pub(super) fn size(&self) -> u64 {
        match (&self.message, &self.header) {
            (None, None) => self.env.size,
            (_, None) => self.base().len() as u64,
            (_, Some(h)) => (h.bytes().len() + self.base().len() - end_of(self.base())) as u64,
        }
    }

    pub(super) fn body_text(&mut self) -> Cow<'_, str> {
        if self.message.is_none() {
            return Cow::Borrowed(self.env.body_text);
        }
        if self.text.is_none() {
            self.text = Some(crate::sieve::deliver::body_text(self.base()));
        }
        Cow::Borrowed(self.text.as_deref().unwrap_or_default())
    }

    pub(super) fn raw_body(&self) -> String {
        let raw = self.base();
        let start = (end_of(raw) + 2).min(raw.len());
        String::from_utf8_lossy(&raw[start..]).into_owned()
    }

    /// Whether a message of so many bytes can take this one's place.
    fn make_room(&mut self, bytes: usize) -> Result<(), String> {
        let held = self.held + self.message.as_ref().filter(|m| Arc::strong_count(m) > 1).map_or(0, |m| m.len());
        let work = self.work + bytes + self.parts.len() * PART_WORK;
        if (held > 0 && held + bytes > MAX_HELD) || (self.work > 0 && work > MAX_WORK) {
            return Err("the changed messages are too large".into());
        }
        (self.held, self.work) = (held, work);
        Ok(())
    }

    /// Makes header changes part of the message, so that parts are where
    /// `self.parts` says.
    fn settle(&mut self) -> Result<(), String> {
        let Some(header) = &self.header else { return Ok(()) };
        let (whole, changes) = (crate::sieve::edit::with_header(self.base(), &header.bytes()), header.changes);
        self.make_room(whole.len())?;
        self.clock.check()?;
        self.header_changes = changes;
        self.header = None;
        self.snapshot = None;
        let mut parts = mime_parts(&whole)?;
        for (new, old) in parts.iter_mut().zip(&self.parts) {
            new.since = old.since;
        }
        self.parts = parts;
        self.message = Some(Arc::new(whole));
        Ok(())
    }

    /// Takes `new` for the message. Running loops keep their place.
    fn become_message(&mut self, new: Vec<u8>, change: Change) -> Result<(), String> {
        if self.changes >= MAX_CHANGES {
            return Err(format!("more than {MAX_CHANGES} changes of the body"));
        }
        self.make_room(new.len())?;
        self.clock.check()?;
        self.changes += 1;
        let same_header = new[..end_of(&new)] == self.base()[..end_of(self.base())];
        let mut parts = mime_parts(&new)?;
        let old = std::mem::take(&mut self.parts);
        let had = |i: usize| old.get(i).map_or(0, |p| p.since);
        let grown = parts.len().saturating_sub(old.len());
        let shrunk = old.len().saturating_sub(parts.len());
        for i in 0..parts.len() {
            parts[i].since = match change {
                Change::InPlace => had(i),
                Change::Enclosed if i < COVER_PARTS => self.changes,
                Change::Enclosed => had(i - COVER_PARTS),
                Change::Replaced(at) if i <= at => had(i),
                Change::Replaced(at) if i < parts[at].end => self.changes,
                Change::Replaced(_) => had((i + shrunk).saturating_sub(grown)),
            };
        }
        let last = parts.len().saturating_sub(1);
        let shift = |i: usize| if matches!(change, Change::Enclosed) { i + COVER_PARTS } else { i };
        for l in &mut self.loops {
            l.next = shift(l.next);
            l.end = match change {
                Change::Replaced(_) => (l.end + grown).saturating_sub(shrunk),
                _ => shift(l.end),
            };
            l.outer = l.outer.map(|i| shift(i).min(last));
        }
        self.cur = self.cur.map(|i| shift(i).min(last));
        if !same_header {
            self.headers = Cow::Owned(crate::sieve::deliver::headers(&new));
        }
        self.parts = parts;
        self.message = Some(Arc::new(new));
        self.text = None;
        self.snapshot = None;
        Ok(())
    }

    /// The boundaries of the multiparts around a part.
    fn boundaries(&self, at: usize) -> Vec<String> {
        self.parts[..at].iter().filter(|p| p.end > at).filter_map(|p| p.part.param("boundary")).map(String::from).collect()
    }

    pub(super) fn replace(&mut self, c: &Command) -> Result<(), String> {
        let o = opts(&c.args, &["subject", "from"]);
        let text = self.str1(o.positional.first());
        self.settle()?;
        let at = self.cur.unwrap_or(0);
        let Some(part) = self.parts.get(at) else { return Err("replace: no such part".into()) };
        let around = self.boundaries(at);
        let mut renamed = Renamed::default();
        let new = if o.tags.iter().any(|t| t == "mime") {
            Entity::mime(&text, &around)?
        } else {
            if at == 0 {
                renamed.subject = o.tag_values.get("subject").map(|a| self.str1(Some(a)));
                if let Some(a) = o.tag_values.get("from") {
                    renamed.from = Some(compose::mailboxes(&self.str1(Some(a))).ok_or("replace: :from isn't a list of addresses")?);
                }
            }
            Entity::text(&text, &around)
        };
        let made = compose::replaced(self.base(), &part.part, part.message, &new, &renamed);
        self.become_message(made, Change::Replaced(at))
    }

    pub(super) fn enclose(&mut self, c: &Command) -> Result<(), String> {
        let o = opts(&c.args, &["subject", "headers"]);
        let text = self.str1(o.positional.first());
        let subject = o.tag_values.get("subject").map(|a| self.str1(Some(a)));
        let headers = self.strs(o.tag_values.get("headers"));
        // RFC 5703 §6: redirects aren't affected.
        if self.unenclosed.is_none() {
            self.unenclosed = Some(self.edit_now());
        }
        self.settle()?;
        let cover = Cover { text: &text, subject: subject.as_deref(), headers: &headers, owner: &self.env.owner, now: self.env.now.as_second() };
        let made = compose::enclosed(self.base(), &cover);
        self.become_message(made, Change::Enclosed)
    }

    pub(super) fn extract_text(&mut self, c: &Command) {
        let o = opts(&c.args, &["first"]);
        let name = self.str1(o.positional.first());
        let mut text = String::new();
        if let Some(part) = self.cur.and_then(|at| self.parts.get(at)) {
            // Past the limit it's cut to nothing.
            self.extracted += part.part.body_bytes(self.base()).len().min(MAX_EXTRACT);
            if self.extracted <= MAX_EXTRACTED {
                text = text_of(self.base(), part);
            }
        }
        if let Some(Arg::Num(n)) = o.tag_values.get("first") {
            text = text.chars().take((*n).min(MAX_EXTRACT as u64) as usize).collect();
        }
        self.store(&name, modified(&o, text));
    }

    /// `convert`, as an action and as a test: false where a part couldn't be
    /// converted, and then none was (RFC 6558 §2).
    pub(super) fn convert(&mut self, args: &[Arg]) -> bool {
        let (from, to) = (self.str1(args.first()).to_ascii_lowercase(), self.str1(args.get(1)).to_ascii_lowercase());
        let params: Option<Vec<(String, String)>> = self.strs(args.get(2)).iter().filter(|p| !p.is_empty()).map(|p| p.split_once('=').map(|(n, v)| (n.trim().to_ascii_lowercase(), v.to_string()))).collect();
        let within = match self.cur {
            Some(at) => at..at + 1,
            None => 0..self.parts.len(),
        };
        let is_from = |p: &MimePart, raw: &[u8]| format!("{}/{}", p.ctype, p.csub) == from || source_type(raw, &p.part) == from;
        if self.settle().is_err() {
            return false;
        }
        let matching: Vec<usize> = within.filter(|i| self.parts.get(*i).is_some_and(|p| is_from(p, self.base()))).collect();
        if matching.is_empty() {
            return true;
        }
        let (Some(convert), Some(params)) = (self.env.convert, params) else { return false };
        let want = Target { to: Some(to), params };
        let mut done: Vec<(usize, Converted)> = vec![];
        for i in matching {
            if self.conversions >= MAX_CONVERSIONS || self.converting >= CONVERTING {
                return false;
            }
            self.conversions += 1;
            let started = Instant::now();
            let result = self.clock.apart(|| convert(self.base(), &self.parts[i].part, &want));
            self.converting += started.elapsed();
            let Some(result) = result else { return false };
            if done.iter().map(|(_, c)| c.data.len()).sum::<usize>() + result.data.len() > MAX_CONVERTED {
                return false;
            }
            done.push((i, result));
        }
        let parts: Vec<(&Part, bool, Converted)> = done.into_iter().map(|(i, c)| (&self.parts[i].part, self.parts[i].message, c)).collect();
        let made = compose::converted(self.base(), &parts);
        self.become_message(made, Change::InPlace).is_ok()
    }
}
