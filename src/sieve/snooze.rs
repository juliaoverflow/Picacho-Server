//! Sieve `snooze` (draft-ietf-extra-email-snooze-00 §5): mail waits in the
//! snoozed mailbox until the next of the script's times. src/snooze.rs
//! brings it back.
use super::parse::{Arg, Command};
use crate::db::Mailbox;
use crate::state::State;
use crate::time::{Tz, Utc};
use jiff::civil::Time;
use jiff::ToSpan;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Default)]
pub struct Snooze {
    pub until: i64,
    pub target: Target,
    /// Flags while it waits.
    pub flags: Vec<String>,
    /// Flags added and removed when it comes back.
    pub add: Vec<String>,
    pub remove: Vec<String>,
}

/// Where a message comes back to, as the script has it: looked for when it
/// does, not when the mail arrives (§5.1.1). INBOX without any.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Target {
    /// `:mailboxid`, which wins over the others.
    pub id: Option<String>,
    pub special_use: Option<String>,
    pub folder: Option<String>,
    pub create: bool,
}

impl Target {
    pub fn is_none(&self) -> bool {
        *self == Target::default()
    }

    /// The one of `boxes`, the account's, that it is now.
    pub fn find<'a>(&self, boxes: &'a [Mailbox]) -> Option<&'a Mailbox> {
        let with_use = |u: &String| boxes.iter().find(|m| m.special_use.split_whitespace().any(|x| x.eq_ignore_ascii_case(u)));
        let named = |f: &String| {
            let stored = crate::imap::utf7::stored_name(boxes, f);
            boxes.iter().find(|m| m.name == stored || (m.name == "INBOX" && f.eq_ignore_ascii_case("INBOX")))
        };
        self.id
            .as_ref()
            .and_then(|id| boxes.iter().find(|m| format!("m{}", m.id) == *id))
            .or_else(|| self.special_use.as_ref().and_then(with_use))
            .or_else(|| self.folder.as_ref().and_then(named))
    }

    /// The same, with `:create` making the folder that isn't there: with the
    /// special use, if one is named (RFC 8579 §4.1). A folder that can't be
    /// made is no reason to keep the mail waiting.
    pub(crate) async fn find_or_make(&self, state: &State, account_id: i64) -> anyhow::Result<Option<Mailbox>> {
        let boxes = state.db.list_mailboxes(account_id).await?;
        if let Some(m) = self.find(&boxes) {
            return Ok(Some(m.clone()));
        }
        let Some(name) = self.folder.as_ref().filter(|_| self.create).map(|f| crate::imap::utf7::encode(f)) else { return Ok(None) };
        let special_use = self.special_use.as_ref().and_then(|u| super::deliver::SPECIAL_USES.iter().find(|s| s.eq_ignore_ascii_case(u)));
        if crate::imap::valid_mailbox_name(&name) {
            match state.db.create_mailbox(account_id, &name, special_use.unwrap_or(&"")).await {
                Ok(id) => return state.db.mailbox_by_id(id).await,
                Err(e) => tracing::warn!("sieve: account {account_id}: a folder for snoozed mail: {e:#}"),
            }
        }
        state.event("warn", "sieve", &format!("account {account_id}: snooze: can't make the folder; mail comes back to INBOX"));
        Ok(None)
    }
}

pub const TAGS_WITH_VALUE: &[&str] = &["mailbox", "weekdays", "tzid", "addflags", "removeflags", "specialuse", "mailboxid"];

/// `hh:mm:ss`, or `hh:mm` as in the draft's own §5.1.3.1.1.
fn time(s: &str) -> Option<Time> {
    let mut parts = s.split(':').map(|p| (p.len() == 2 && p.bytes().all(|b| b.is_ascii_digit())).then(|| p.parse::<i8>().ok()).flatten());
    let (h, m) = (parts.next()??, parts.next()??);
    let sec = match parts.next() {
        Some(s) => s?,
        None => 0,
    };
    if parts.next().is_some() {
        return None;
    }
    Time::new(h, m, sec, 0).ok()
}

fn weekday(s: &str) -> Option<i8> {
    s.parse().ok().filter(|d| s.len() == 1 && (0..=6).contains(d))
}

/// The first of `times` after `now`, on `weekdays` (0 is Sunday; none given
/// means every day) in `tzid` (UTC, this interpreter's zone, without one).
pub fn next(now: i64, tzid: Option<&str>, weekdays: Option<&[String]>, times: &[String]) -> Result<i64, String> {
    let tz = tzid.unwrap_or("UTC");
    let tz = Tz::named(tz).ok_or_else(|| format!("snooze: \"{tz}\" isn't a time zone"))?;
    let times: Vec<Time> = times.iter().map(|t| time(t).ok_or_else(|| format!("snooze: \"{t}\" isn't a time"))).collect::<Result<_, _>>()?;
    let days: Option<Vec<i8>> = weekdays.map(|l| l.iter().map(|d| weekday(d).ok_or_else(|| format!("snooze: \"{d}\" isn't a weekday"))).collect::<Result<_, _>>()).transpose()?;
    let today = tz.local(Utc::from_timestamp(now)).date();
    // From yesterday: where clocks skip midnight, or a whole day, its times
    // fall today. To a week on: today's may have passed.
    (-1..=8)
        .filter_map(|n: i64| today.checked_add(n.days()).ok())
        .filter(|d| days.as_ref().is_none_or(|l| l.contains(&d.weekday().to_sunday_zero_offset())))
        .flat_map(|d| times.iter().map(move |t| tz.utc(d.to_datetime(*t)).timestamp()))
        .filter(|t| *t > now)
        .min()
        .ok_or_else(|| "snooze has no time to wait for".into())
}

/// Checks a `snooze` command as far as it can be without its variables;
/// `need` says whether an extension is required.
pub fn check(c: &Command, need: impl Fn(&str) -> Result<(), super::parse::Error>) -> Result<(), super::parse::Error> {
    let bad = |msg: String| super::parse::Error { line: c.line, msg };
    let (mut tags, mut times) = (vec![], None);
    let mut args = c.args.iter();
    while let Some(a) = args.next() {
        let Arg::Tag(t) = a else {
            if times.replace(a.strings().ok_or_else(|| bad("snooze needs a list of times".into()))?).is_some() {
                return Err(bad("snooze takes one list of times".into()));
            }
            continue;
        };
        let value = if t == "create" {
            None
        } else if TAGS_WITH_VALUE.contains(&t.as_str()) {
            Some(args.next().and_then(|v| v.strings()).ok_or_else(|| bad(format!(":{t} needs a value")))?)
        } else {
            return Err(bad(format!("snooze has no :{t}")));
        };
        if tags.iter().any(|(n, _)| *n == t.as_str()) {
            return Err(bad(format!("snooze has :{t} twice")));
        }
        tags.push((t.as_str(), value));
    }
    let given = |t: &str| tags.iter().any(|(n, _)| *n == t);
    let value = |t: &str| tags.iter().find(|(n, _)| *n == t).and_then(|(_, v)| v.clone());
    if given("addflags") || given("removeflags") {
        need("imap4flags")?;
    }
    if given("create") && !given("mailbox") {
        return Err(bad("snooze :create needs :mailbox".into()));
    }
    let Some(times) = times.filter(|t| !t.is_empty()) else { return Err(bad("snooze needs a list of times".into())) };
    let (tzid, weekdays) = (value("tzid").and_then(|v| v.into_iter().next()), value("weekdays"));
    // What has a variable in it is checked once it's expanded.
    let fixed = |l: &[String]| !l.iter().any(|s| s.contains("${"));
    let tzid = tzid.filter(|z| fixed(std::slice::from_ref(z)));
    let weekdays = weekdays.filter(|d| fixed(d));
    let plain = ["00:00:00".to_string()];
    next(0, tzid.as_deref(), weekdays.as_deref(), if fixed(&times) { &times } else { &plain }).map(|_| ()).map_err(bad)
}

/// Longer than any folder's name: not worth keeping until then.
const MAX_NAME: usize = 1024;

impl Snooze {
    pub fn details(&self) -> crate::snooze::Snooze {
        let mut target = self.target.clone();
        target.folder = target.folder.filter(|f| f.len() <= MAX_NAME);
        crate::snooze::Snooze { until: self.until, move_to: None, target: Some(target).filter(|t| !t.is_none()), keywords: crate::snooze::flag_changes(&self.add, &self.remove) }
    }
}

#[cfg(test)]
#[path = "snooze_tests.rs"]
mod tests;
