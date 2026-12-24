//! DMARC failures of mail for relay link peers. This server saw the
//! connection, so it alone can report them, but only the peer knows whether
//! its recipients are mailboxes there and none is zero-access. It's asked,
//! told no more than its own recipients' addresses, and without its yes
//! nothing is reported.
use super::failures::{may_report, Pending};
use crate::smtp::delivery::{resolve, Target};
use crate::state::State;
use crate::util::now;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// The most failures that wait for an answer; the oldest go first.
pub const MAX: usize = 100;
/// How long one waits for a peer that isn't online.
const WAIT_SECS: i64 = 86_400;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Question {
    pub id: String,
    pub to: Vec<String>,
    /// The mail passed DMARC by one check (`send_partial_dmarc_failures`).
    #[serde(default)]
    pub partial: bool,
}

struct Waiting {
    id: String,
    since: i64,
    /// The peers yet to say yes, their recipients, and whether they were
    /// given the question.
    peers: BTreeMap<String, (Vec<String>, bool)>,
    failure: Pending,
}

/// Kept in memory: a restart forgets them.
#[derive(Default)]
pub struct Questions(Mutex<VecDeque<Waiting>>);

impl Questions {
    pub(super) fn add(&self, peers: BTreeMap<String, Vec<String>>, failure: Pending) {
        let mut all = self.0.lock();
        all.retain(|w| w.since > now() - WAIT_SECS);
        if all.len() >= MAX {
            all.pop_front();
        }
        let peers = peers.into_iter().map(|(p, to)| (p, (to, false))).collect();
        all.push_back(Waiting { id: uuid::Uuid::new_v4().simple().to_string(), since: now(), peers, failure });
    }

    /// What `peer` wasn't asked yet.
    pub fn ask(&self, peer: &str) -> Vec<Question> {
        let mut out = vec![];
        for w in self.0.lock().iter_mut().filter(|w| w.since > now() - WAIT_SECS) {
            if let Some((to, asked @ false)) = w.peers.get_mut(peer) {
                *asked = true;
                out.push(Question { id: w.id.clone(), to: to.clone(), partial: w.failure.partial() });
            }
        }
        out
    }

    /// `peer` said yes. The failure, once every peer has that was asked.
    pub fn allowed(&self, peer: &str, id: &str) -> Option<Pending> {
        let mut all = self.0.lock();
        let at = all.iter().position(|w| w.id == id && w.since > now() - WAIT_SECS)?;
        // Only what it was asked is its to answer.
        if !all[at].peers.get(peer).is_some_and(|(_, asked)| *asked) {
            return None;
        }
        all[at].peers.remove(peer);
        if !all[at].peers.is_empty() {
            return None;
        }
        all.remove(at).map(|w| w.failure)
    }
}

/// Those of the upstream's questions that this server says yes to.
pub async fn allow(state: &State, questions: &[Question]) -> Vec<String> {
    let mut out = vec![];
    for q in questions.iter().take(MAX) {
        if (!q.partial || state.settings().reports.send_partial_dmarc_failures) && all_here(state, &q.to).await {
            out.push(q.id.clone());
        }
    }
    out
}

async fn all_here(state: &State, to: &[String]) -> bool {
    let mut local = BTreeSet::new();
    for r in to {
        let Ok(targets) = resolve(state, r, false).await else { return false };
        for t in targets {
            let Target::Local(id) = t else { return false };
            local.insert(id);
        }
    }
    may_report(state, &local, &BTreeMap::new(), false).await
}

#[cfg(test)]
#[path = "questions_tests.rs"]
mod tests;
