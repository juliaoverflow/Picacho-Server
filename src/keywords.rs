//! The keywords the server sets on mail as it files it (RFC 9979):
//! attachments, checked one-click unsubscribe, trusted senders, copies of
//! automatic replies, masked addresses and imports. Neither mail nor scripts
//! can set or remove them; people can, in their mail app. Sealed
//! (zero-access) mail gets none: flags are kept in the clear, and these tell
//! of its content or sender.
use crate::db::Account;
use crate::mime;
use crate::sieve::edit::Edit;
use crate::state::State;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::OnceCell;

const HAS_ATTACHMENT: &str = "$hasattachment";
const NO_ATTACHMENT: &str = "$hasnoattachment";
const CAN_UNSUBSCRIBE: &str = "$canunsubscribe";
const IS_TRUSTED: &str = "$istrusted";
const AUTOSENT: &str = "$autosent";
const MASKED: &str = "$maskedemail";
const IMPORTED: &str = "$imported";
const SERVERS: [&str; 7] = [HAS_ATTACHMENT, NO_ATTACHMENT, CAN_UNSUBSCRIBE, IS_TRUSTED, AUTOSENT, MASKED, IMPORTED];

const DKIM_TIMEOUT: Duration = Duration::from_secs(10);

fn is_servers(flag: &str) -> bool {
    SERVERS.iter().any(|k| k.eq_ignore_ascii_case(flag))
}

/// `flags` without those only the server sets.
pub fn by_script(flags: Vec<String>) -> Vec<String> {
    flags.into_iter().filter(|f| !is_servers(f)).collect()
}

/// What's known of a message as it arrives, for all its recipients.
#[derive(Clone, Default)]
pub struct Arrival {
    /// The From address, where it's vouched for: the message passed DMARC,
    /// or its owner sent it from here.
    pub author: Option<String>,
    /// Sent from here, signed in, by one of `security.trusted_senders`.
    pub trusted: bool,
    /// It came through a masked address.
    pub masked: bool,
    /// Whether its one-click unsubscribe was checked, once it was.
    pub(crate) unsubscribe: Arc<OnceCell<bool>>,
}

impl Arrival {
    async fn can_unsubscribe(&self, state: &State, raw: &[u8]) -> bool {
        *self.unsubscribe.get_or_init(|| one_click(state, raw)).await
    }
}

/// Keywords for one copy of a message as it's stored.
#[derive(Clone, Default)]
pub struct Marks {
    /// Say whether it has attachments.
    attachments: bool,
    keywords: Vec<&'static str>,
}

impl Marks {
    /// For mail this server wrote.
    pub fn system() -> Self {
        Marks { attachments: true, keywords: vec![] }
    }
    /// For a bounce this server wrote: nobody else's words but those of the
    /// server that refused the mail.
    pub fn bounce() -> Self {
        Marks { attachments: true, keywords: vec![IS_TRUSTED] }
    }
    /// For its owner's copy of mail the server sent for them.
    pub fn autosent() -> Self {
        Marks { attachments: true, keywords: vec![AUTOSENT] }
    }
    pub fn imported() -> Self {
        Marks { attachments: false, keywords: vec![IMPORTED] }
    }

    /// `flags`, which others chose, with these; `has_attachment` as JMAP
    /// tells it, `None` for sealed mail.
    pub fn on(&self, flags: &str, has_attachment: Option<bool>) -> String {
        let mut all: Vec<&str> = flags.split_whitespace().filter(|f| !is_servers(f)).collect();
        if let Some(has) = has_attachment {
            if self.attachments {
                all.push(if has { HAS_ATTACHMENT } else { NO_ATTACHMENT });
            }
            all.extend(&self.keywords);
        }
        all.join(" ")
    }
}

/// The marks of a message being delivered: `raw` as it came, `edit` as the
/// script changed it, `encrypted` if it's stored so its text can't be read.
pub async fn delivered(state: &State, arrival: &Arrival, raw: &[u8], edit: Option<&Edit>, encrypted: bool, junk: bool) -> Marks {
    let mut keywords = vec![];
    if arrival.masked {
        keywords.push(MASKED);
    }
    if !junk {
        if arrival.trusted && edit.is_none_or(|e| e.version == 0 && same_fields(raw, &e.apply(raw), &["from", "sender", "reply-to", "subject"])) {
            keywords.push(IS_TRUSTED);
        }
        if edit.is_none_or(|e| same_fields(raw, &e.apply(raw), &LIST_FIELDS)) && arrival.can_unsubscribe(state, raw).await {
            keywords.push(CAN_UNSUBSCRIBE);
        }
    }
    Marks { attachments: !encrypted, keywords }
}

/// The flags of a message already stored after a script asked for `flags`:
/// the server's stay as they were in `before`. `changed` is the message as
/// the script changed it from `raw`.
pub fn kept(before: &[String], flags: &[String], raw: &[u8], changed: Option<&Edit>) -> Vec<String> {
    let mut out = by_script(flags.to_vec());
    let new = changed.map(|e| (e, e.apply(raw)));
    for f in before.iter().filter(|f| is_servers(f)) {
        let has = |k: &str| f.eq_ignore_ascii_case(k);
        match &new {
            Some((_, m)) if has(HAS_ATTACHMENT) || has(NO_ATTACHMENT) => {
                let k = if mime::meta_of(m, &mime::parse(m)).has_attachment { HAS_ATTACHMENT } else { NO_ATTACHMENT };
                out.push(k.into());
            }
            Some((e, m)) if has(IS_TRUSTED) && (e.version > 0 || !same_fields(raw, m, &["from", "sender", "reply-to", "subject"])) => {}
            Some((_, m)) if has(CAN_UNSUBSCRIBE) && !same_fields(raw, m, &LIST_FIELDS) => {}
            _ => out.push(f.clone()),
        }
    }
    out
}

/// Whether mail to `rcpt` comes through a masked address, found as delivery
/// finds it.
pub async fn masked(state: &State, rcpt: &str) -> bool {
    for source in std::iter::once(rcpt.to_string()).chain(crate::submit::untagged(rcpt)) {
        match state.db.alias_by_source(&source).await {
            Ok(Some(a)) if a.active => return state.db.masked_state(a.id).await.ok().flatten().is_some(),
            Ok(_) => {}
            Err(_) => return false,
        }
    }
    false
}

/// Whether `message`, which `account` sends signed in, is from one of
/// `security.trusted_senders`, and `account` may send as that address. A
/// resent message is somebody else's.
pub async fn trusted_sender(state: &State, account: &Account, message: &[u8]) -> bool {
    let trusted = state.settings().security.trusted_senders.clone();
    if trusted.is_empty() {
        return false;
    }
    let a = crate::submit::authors(message);
    let [from] = &a.from[..] else { return false };
    if a.resent || a.empty_from || a.sender.len() > 1 || !trusted.iter().any(|t| crate::util::normalize_address(t).is_some_and(|t| t.eq_ignore_ascii_case(from))) {
        return false;
    }
    for addr in a.from.iter().chain(&a.sender) {
        if !crate::submit::owns_address(state, account, addr).await {
            return false;
        }
    }
    true
}

const LIST_FIELDS: [&str; 2] = ["list-unsubscribe", "list-unsubscribe-post"];

/// The values of the fields called `name`, unfolded.
fn values(raw: &[u8], name: &str) -> Vec<Vec<u8>> {
    let head = &raw[..crate::submit::header_end(raw)];
    mime::parse(head).fields.iter().filter(|f| f.name.eq_ignore_ascii_case(name)).map(|f| mime::unfold(&head[f.value_start..f.end])).collect()
}

fn same_fields(a: &[u8], b: &[u8], names: &[&str]) -> bool {
    names.iter().all(|n| values(a, n) == values(b, n))
}

/// Whether every List-Unsubscribe has an https address and every
/// List-Unsubscribe-Post asks for one click (RFC 8058 §3.1): how many of
/// each there are.
fn offered(raw: &[u8]) -> Option<[usize; 2]> {
    let (list, post) = (values(raw, LIST_FIELDS[0]), values(raw, LIST_FIELDS[1]));
    let https = |v: &Vec<u8>| {
        let v = String::from_utf8_lossy(v);
        let mut uris = v.split('<').skip(1).filter_map(|u| u.split_once('>')).map(|(u, _)| u.trim());
        uris.any(|u| u.get(..8).is_some_and(|s| s.eq_ignore_ascii_case("https://")) && url::Url::parse(u).is_ok_and(|u| u.has_host()))
    };
    let click = |v: &Vec<u8>| v.eq_ignore_ascii_case(b"List-Unsubscribe=One-Click");
    (!list.is_empty() && !post.is_empty() && list.iter().all(https) && post.iter().all(click)).then_some([list.len(), post.len()])
}

/// Whether a receiver found that the message fails DMARC. Saying so of
/// one's own mail only loses it the keyword.
fn fails_dmarc(raw: &[u8]) -> bool {
    values(raw, "authentication-results").iter().any(|v| {
        let v: String = String::from_utf8_lossy(v).to_ascii_lowercase().chars().filter(|c| !c.is_whitespace()).collect();
        v.contains(";dmarc=fail")
    })
}

/// RFC 8058 §4: a one-click unsubscribe counts where a DKIM signature that
/// passes covers its fields, and all of the message.
async fn one_click(state: &State, raw: &[u8]) -> bool {
    let Some(count) = offered(raw).filter(|_| !fails_dmarc(raw)) else { return false };
    let Some(resolver) = &state.resolver else { return false };
    let Some(message) = mail_auth::AuthenticatedMessage::parse(raw) else { return false };
    let Ok(results) = tokio::time::timeout(DKIM_TIMEOUT, resolver.verify_dkim(&message)).await else { return false };
    results.iter().filter(|r| r.result() == &mail_auth::DkimResult::Pass).filter_map(|r| r.signature()).any(|s| {
        let signed = |name: &str| s.h.iter().filter(|h| h.eq_ignore_ascii_case(name)).count();
        s.l == 0 && LIST_FIELDS.iter().zip(count).all(|(name, n)| signed(name) >= n)
    })
}

#[cfg(test)]
#[path = "keywords_tests.rs"]
mod tests;
