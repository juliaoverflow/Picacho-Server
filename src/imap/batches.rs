//! UIDBATCHES (RFC 10022): the UID ranges that split the selected mailbox
//! into batches of so many messages, newest first.
use super::lang::say;
use super::proto::Arg;
use super::{Resp, Session};
use std::collections::VecDeque;

/// The smallest batch (3.1.3.2). Smaller ones would tell message numbers.
const MIN_SIZE: usize = 500;
/// The most messages a range of batches may span (3.1.5).
const MAX_SPAN: usize = 100_000;
/// Answers remembered, to refuse asking again for the same (3.1.1).
const REMEMBERED: usize = 16;

type Range = Option<(usize, usize)>;

/// An answered request, and what the mailbox was then.
pub(super) struct Answered {
    size: usize,
    range: Range,
    messages: usize,
    last_uid: i64,
}

fn parse(args: &[Arg]) -> Result<(usize, Range), Resp> {
    let number = |s: &str| s.parse::<u32>().ok().filter(|n| *n > 0 && s.bytes().all(|b| b.is_ascii_digit())).map(|n| n as usize);
    let bad = || Resp::Bad("UIDBATCHES expects a batch size and an optional range.".into());
    let (size, range) = match args {
        [Arg::Atom(size)] => (size, None),
        [Arg::Atom(size), Arg::Atom(range)] => {
            let (a, b) = range.split_once(':').ok_or_else(bad)?;
            (size, Some((number(a).ok_or_else(bad)?, number(b).ok_or_else(bad)?)))
        }
        _ => return Err(bad()),
    };
    let size = number(size).ok_or_else(bad)?;
    if range.is_some_and(|(a, b)| a > b) {
        return Err(Resp::Bad("[CLIENTBUG] Invalid batch range.".into()));
    }
    if size < MIN_SIZE {
        return Err(Resp::No(say!("[TOOFEW] Minimum batch size is {}.", MIN_SIZE)));
    }
    // A single batch may be of any size: it's the number of batches asked
    // for that multiplies.
    if range.is_some_and(|(a, b)| b > a && (b - a + 1).saturating_mul(size) > MAX_SPAN) {
        return Err(Resp::No("[TOOMANY] Too many messages.".into()));
    }
    Ok((size, range))
}

/// The batches as (highest, lowest) UIDs, of `uids` (ascending). They touch,
/// and the last goes down to 1, so that it's known to be the last (3.1.4).
fn batches(uids: &[i64], size: usize, range: Range) -> Vec<(i64, i64)> {
    let (first, last) = range.unwrap_or((1, usize::MAX));
    let mut out = vec![];
    let mut end = uids.len().saturating_sub((first - 1).saturating_mul(size));
    for _ in first..=last {
        if end == 0 {
            break;
        }
        let start = end.saturating_sub(size);
        let high = if end == uids.len() { uids[end - 1] } else { uids[end] - 1 };
        let low = if start == 0 { 1 } else { uids[start] };
        out.push((high, low));
        end = start;
    }
    out
}

impl Session {
    pub(super) fn uid_batches(&mut self, args: &[Arg]) -> Resp {
        let (size, range) = match parse(args) {
            Ok(x) => x,
            Err(r) => return r,
        };
        let Some(sel) = self.sel.as_mut() else { return Resp::Bad("No mailbox selected.".into()) };
        let uids: Vec<i64> = sel.view.iter().map(|e| e.uid).collect();
        let messages = uids.len();
        // 3.1.1: not again until half a batch has come or gone.
        if let Some(i) = sel.batches.iter().position(|a| a.size == size && a.range == range) {
            let a = &sel.batches[i];
            let arrived = messages - uids.partition_point(|u| *u <= a.last_uid);
            let expunged = (a.messages + arrived).saturating_sub(messages);
            if arrived.max(expunged) <= size / 2 {
                return Resp::No("[LIMIT] The batches haven't changed enough to ask again.".into());
            }
            sel.batches.remove(i);
        }
        if sel.batches.len() >= REMEMBERED {
            sel.batches.pop_front();
        }
        sel.batches.push_back(Answered { size, range, messages, last_uid: uids.last().copied().unwrap_or(0) });
        let ranges: Vec<String> = batches(&uids, size, range).into_iter().map(|(high, low)| format!("{high}:{low}")).collect();
        let sp = if ranges.is_empty() { "" } else { " " };
        self.conn.push(&format!("* UIDBATCHES (TAG \"{}\"){sp}{}\r\n", self.tag, ranges.join(",")));
        Resp::Ok("UIDBATCHES completed.".into())
    }
}

pub(super) type Batches = VecDeque<Answered>;

#[cfg(test)]
#[path = "batches_tests.rs"]
mod tests;
