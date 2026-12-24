//! Delivery report parameters (RFC 3461) of recipients that lead on to
//! other addresses: aliases, catch-alls and forwarding (§5.2.7).
//!
//! NOTIFY and ORCPT go along to those addresses, except for NOTIFY's
//! SUCCESS: it's answered here, under the address the sender used (§5.2.7.3
//! (c)). For an alias with one address §5.2.7.2 would pass that on too, but
//! then a receipt would tell any stranger where a person's mail goes
//! (§5.2.7.4).
use super::delivery::Target;
use crate::outbound::{Dsn, RcptDsn};
use crate::queue::Notice;
use std::collections::{BTreeMap, BTreeSet};

/// The address a copy goes on to, unless it's for a mailbox here.
fn address(t: &Target) -> Option<&String> {
    match t {
        Target::Local(_) => None,
        Target::Remote(a) | Target::Transport(a, _) | Target::Peer(a, _) => Some(a),
    }
}

fn without_success(notify: &str) -> String {
    let left: Vec<&str> = notify.split(',').map(str::trim).filter(|n| !n.eq_ignore_ascii_case("SUCCESS")).collect();
    // An empty NOTIFY would ask for failures again.
    if left.is_empty() { "NEVER".into() } else { left.join(",") }
}

/// `dsn` with the parameters for every address `rcpts` lead to, and what the
/// sender is told from here.
pub fn expand(dsn: &Dsn, rcpts: &[(String, Vec<Target>)]) -> (Dsn, Vec<Notice>) {
    let (mut out, mut notes) = (dsn.clone(), vec![]);
    let named: BTreeSet<&String> = rcpts.iter().map(|(r, _)| r).collect();
    let mut passed: BTreeMap<&String, RcptDsn> = BTreeMap::new();
    for (rcpt, targets) in rcpts {
        let Some(asked) = dsn.rcpts.get(rcpt) else {
            // Its addresses are due the default, whatever another alias asks.
            for a in targets.iter().filter_map(address) {
                passed.entry(a).or_default().notify.clear();
            }
            continue;
        };
        let onward: Vec<&String> = targets.iter().filter_map(address).filter(|a| *a != rcpt).collect();
        // With a mailbox here among them, that one's "delivered" is the answer.
        if asked.wants("SUCCESS") && !onward.is_empty() && onward.len() == targets.len() {
            let action = if onward.len() > 1 { "expanded" } else { "relayed" };
            notes.push(Notice { rcpt: rcpt.clone(), action, status: "2.0.0".into(), diag: String::new() });
        }
        let notify = if asked.notify.is_empty() { String::new() } else { without_success(&asked.notify) };
        for a in onward {
            let new = RcptDsn { notify: notify.clone(), orcpt: asked.orcpt.clone(), rrvs: String::new() };
            let had = passed.entry(a).or_insert(new);
            if had.notify != notify {
                had.notify.clear();
            }
        }
    }
    // An address the sender also named itself keeps what was asked for it.
    passed.retain(|a, d| !named.contains(a) && *d != RcptDsn::default());
    out.rcpts.extend(passed.into_iter().map(|(a, d)| (a.clone(), d)));
    (out, notes)
}

#[cfg(test)]
#[path = "expansion_tests.rs"]
mod tests;
