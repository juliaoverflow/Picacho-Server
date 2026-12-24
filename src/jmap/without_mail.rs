//! JMAP for tokens that weren't given mail: with a calendar, contacts or
//! files scope alone, that data opens and nothing else.
//!
//! - Every method has a line in `needs`, and one without is refused.
//! - The session names only what they reach, and accounts that share
//!   nothing but mail with them aren't there.
//! - An account has one change counter, which moves with every message. Their
//!   states come from the changes of their own types, and are encrypted,
//!   because the number also jumps by what happened in between (`States`).
//! - Message blobs aren't found, nor are uploads and push subscriptions made
//!   by a sign-in that reaches more (`Reach::covers`).
use super::{Ctx, MethodError};
use crate::auth::{Access, Reach};
use crate::dav::invites::{ANSWER, INVITATION};
use crate::db::Db;
use crate::state::State;
use base64::Engine;
use hmac::Mac;
use serde_json::{json, Map, Value};
use std::sync::Arc;

/// What a method takes, besides a sign-in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Needs {
    Nothing,
    Calendars,
    Contacts,
    Files,
    CalendarsOrContacts,
    /// Something of calendars, contacts or files.
    Any,
    /// May add to one of them.
    Adding,
    Mail,
}

/// None: no method here has that name.
pub(super) fn needs(name: &str) -> Option<Needs> {
    let (kind, method) = name.split_once('/')?;
    Some(match (kind, method) {
        ("Core", "echo") => Needs::Nothing,
        ("PushSubscription", "get" | "set") => Needs::Any,
        ("Quota", "get" | "changes" | "query") => Needs::Any,
        ("Blob", "get") => Needs::Any,
        ("Blob", "upload" | "copy") => Needs::Adding,
        // It finds Emails, Threads and Mailboxes.
        ("Blob", "lookup") => Needs::Mail,
        // To share with someone. DAV shows them to every token too.
        ("Principal", "get" | "query" | "changes") => Needs::Any,
        ("Principal", "getAvailability") => Needs::Calendars,
        // The name set is the one mail goes out under.
        ("Principal", "set") => Needs::Mail,
        ("ShareNotification", "get" | "changes" | "query" | "set") => Needs::Any,
        (INVITATION, "get" | "changes" | "query" | "set" | "respond") => Needs::CalendarsOrContacts,
        (ANSWER, "get" | "changes" | "query" | "set") => Needs::CalendarsOrContacts,
        ("Calendar" | "TaskList", "get" | "changes" | "set") => Needs::Calendars,
        ("CalendarEvent" | "Task", "get" | "changes" | "query" | "queryChanges" | "set" | "copy") => Needs::Calendars,
        ("CalendarEvent", "parse") => Needs::Calendars,
        ("CalendarEventNotification" | "TaskNotification", "get" | "changes" | "query" | "set") => Needs::Calendars,
        ("ParticipantIdentity" | "CalendarPreferences", "get" | "changes" | "set") => Needs::Calendars,
        ("AddressBook", "get" | "changes" | "set") => Needs::Contacts,
        ("ContactCard", "get" | "changes" | "query" | "queryChanges" | "set" | "copy") => Needs::Contacts,
        ("FileNode", "get" | "changes" | "query" | "queryChanges" | "set" | "copy") => Needs::Files,
        ("Mailbox", "get" | "changes" | "query" | "queryChanges" | "set") => Needs::Mail,
        ("Email", "get" | "changes" | "query" | "queryChanges" | "set" | "import" | "copy" | "parse") => Needs::Mail,
        ("Thread", "get" | "changes") => Needs::Mail,
        ("SearchSnippet", "get") => Needs::Mail,
        ("Identity", "get" | "changes" | "set") => Needs::Mail,
        ("EmailSubmission", "get" | "changes" | "query" | "queryChanges" | "set") => Needs::Mail,
        ("MDN", "send" | "parse") => Needs::Mail,
        ("VacationResponse", "get" | "changes" | "set") => Needs::Mail,
        ("SieveScript", "get" | "changes" | "query" | "set" | "validate") => Needs::Mail,
        ("MaskedEmail", "get" | "set") => Needs::Mail,
        _ => return None,
    })
}

fn met(needs: Needs, reach: Reach) -> bool {
    let none = Access::None;
    match needs {
        Needs::Nothing => true,
        Needs::Calendars => reach.calendars > none,
        Needs::Contacts => reach.contacts > none,
        Needs::Files => reach.files > none,
        Needs::CalendarsOrContacts => reach.calendars.max(reach.contacts) > none,
        Needs::Any => reach.without_mail() > none,
        Needs::Adding => reach.adds(),
        Needs::Mail => reach.mail,
    }
}

/// Whether a sign-in without mail may call `name` at all. The method's own
/// checks come after.
pub(super) fn check(reach: Reach, name: &str) -> Result<(), MethodError> {
    if reach.mail {
        return Ok(());
    }
    match needs(name) {
        Some(n) if met(n, reach) => Ok(()),
        // With nothing to add to, it has read-only access.
        Some(Needs::Adding) => Err(MethodError("forbidden", "This token has read-only access.".into())),
        Some(_) => Err(MethodError("accountNotSupportedByMethod", "This app wasn't given access to this.".into())),
        None => Err(MethodError("unknownMethod", format!("Unknown method {name}"))),
    }
}

// ------------------------------------------------------------------ session

/// Leaves only what `reach` opens in a session's `capabilities`,
/// `primaryAccounts` and own `accountCapabilities`.
pub(super) fn trim_session(session: &mut Value, own: &str, reach: Reach) {
    if reach.mail {
        return;
    }
    let offered = |cap: &str| {
        met(
            match cap {
                super::CORE | super::WEBSOCKET | super::REST | super::BACKEND_INFO | super::DEBUG | super::push::VAPID_CAP => Needs::Nothing,
                super::BLOB | super::QUOTA | super::PRINCIPALS | super::PRINCIPALS_OWNER => Needs::Any,
                super::CALENDARS | super::CALENDAR_PREFERENCES | super::TASKS | super::PRINCIPALS_AVAILABILITY => Needs::Calendars,
                super::CONTACTS => Needs::Contacts,
                super::FILENODE => Needs::Files,
                super::SHARE_INVITATIONS => Needs::CalendarsOrContacts,
                _ => Needs::Mail,
            },
            reach,
        )
    };
    let in_account = format!("/accounts/{own}/accountCapabilities");
    for listed in ["/capabilities", "/primaryAccounts", &in_account] {
        if let Some(o) = session.pointer_mut(listed).and_then(Value::as_object_mut) {
            o.retain(|cap, _| offered(cap));
        }
    }
    // What Blob/lookup finds blobs in, all of it mail.
    if let Some(b) = session.pointer_mut(&format!("{in_account}/{}", super::BLOB)) {
        b["supportedTypeNames"] = json!([]);
    }
}

// ------------------------------------------------------------------- states

/// The types whose changes `reach` may hear of (without mail).
pub(super) fn types(reach: Reach) -> Vec<&'static str> {
    let groups: [(Needs, &[&'static str]); 5] = [
        (Needs::Calendars, &["Calendar", "CalendarEvent", "TaskList", "Task", "CalendarEventNotification", "TaskNotification", "ParticipantIdentity", "CalendarPreferences"]),
        (Needs::Contacts, &["AddressBook", "ContactCard"]),
        (Needs::Files, &["FileNode"]),
        (Needs::CalendarsOrContacts, &[INVITATION, ANSWER]),
        (Needs::Any, &["ShareNotification"]),
    ];
    groups.iter().filter(|(n, _)| met(*n, reach)).flat_map(|(_, t)| t.iter().copied()).collect()
}

type Changes = (Vec<(i64, String)>, i64, bool);

impl Db {
    /// The newest change of these types in the account.
    async fn newest_change(&self, account: i64, types: &[&str]) -> anyhow::Result<i64> {
        use sqlx::Row;
        let list = (0..types.len()).map(|i| format!("${}", i + 2)).collect::<Vec<_>>().join(", ");
        let sql = format!("SELECT CAST(COALESCE(MAX(id), 0) AS BIGINT) FROM changes WHERE account_id = $1 AND kind IN ({list})");
        let mut q = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(account);
        for t in types {
            q = q.bind(t.to_string());
        }
        Ok(q.fetch_one(&self.pool).await?.get(0))
    }

    /// The account's state as `reach` is told it (before `States::show`).
    pub(super) async fn state_for(&self, account: i64, reach: Reach) -> anyhow::Result<i64> {
        if reach.mail {
            return self.jmap_state(account).await;
        }
        self.newest_change(account, &types(reach)).await
    }

    /// `changes_since`, between states of `state_for`.
    pub(super) async fn changes_for(&self, account: i64, reach: Reach, kind: &str, since: i64, limit: i64) -> anyhow::Result<Option<Changes>> {
        if reach.mail {
            return self.changes_since(account, kind, since, limit).await;
        }
        // The state first: a change that lands meanwhile is told again.
        let state = self.state_for(account, reach).await?;
        // The newest change of each type is never pruned, so with none after
        // `since` nothing was missed, however old it is.
        if self.newest_change(account, &[kind]).await? <= since {
            return Ok(Some((vec![], state, false)));
        }
        let found = self.changes_since(account, kind, since, limit).await?;
        Ok(found.map(|(rows, reached, more)| (rows, if more { reached } else { state }, more)))
    }
}

/// Encrypts states: the same one the same way each time, because apps
/// compare them. The nonce is a MAC of the text, as in RFC 5297's SIV.
pub struct StateCipher {
    cipher: aes_gcm::Aes256Gcm,
    mac_key: [u8; 32],
}

/// Text is filled up to a multiple of this, so its length doesn't say how
/// far the counter is.
const STATE_BLOCK: usize = 32;
/// The longest encrypted state read back: a pushState of accounts shared
/// with the sign-in (`shared::push_state_of`).
const MAX_SHOWN: usize = 24 * 1024;

fn b64u() -> base64::engine::GeneralPurpose {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
}

impl StateCipher {
    fn new(key: &[u8]) -> anyhow::Result<StateCipher> {
        use aes_gcm::KeyInit;
        anyhow::ensure!(key.len() == 64, "the key of JMAP states has the wrong length");
        let mut mac_key = [0; 32];
        mac_key.copy_from_slice(&key[32..]);
        Ok(StateCipher { cipher: aes_gcm::Aes256Gcm::new_from_slice(&key[..32]).map_err(|_| anyhow::anyhow!("key"))?, mac_key })
    }

    fn nonce(&self, text: &[u8]) -> [u8; 12] {
        let mut m = <hmac::Hmac<sha2::Sha384> as hmac::KeyInit>::new_from_slice(&self.mac_key).expect("hmac");
        m.update(text);
        let mut out = [0; 12];
        out.copy_from_slice(&m.finalize().into_bytes()[..12]);
        out
    }

    fn seal(&self, state: &str) -> String {
        use aes_gcm::aead::Aead;
        let mut text = state.as_bytes().to_vec();
        text.resize(text.len().next_multiple_of(STATE_BLOCK), 0);
        let nonce = self.nonce(&text);
        let mut out = nonce.to_vec();
        out.extend(self.cipher.encrypt((&nonce).into(), text.as_slice()).expect("encrypt"));
        b64u().encode(out)
    }

    fn open(&self, shown: &str) -> Option<String> {
        use aes_gcm::aead::Aead;
        if shown.len() > MAX_SHOWN {
            return None;
        }
        let data = b64u().decode(shown).ok()?;
        let (nonce, sealed) = data.split_at_checked(12)?;
        let nonce: [u8; 12] = nonce.try_into().ok()?;
        let mut text = self.cipher.decrypt((&nonce).into(), sealed).ok()?;
        text.truncate(text.iter().rposition(|b| *b != 0).map_or(0, |i| i + 1));
        String::from_utf8(text).ok()
    }
}

/// How a sign-in's states are written: with mail as they are, else encrypted.
#[derive(Clone)]
pub(super) struct States(Option<Arc<StateCipher>>);

/// Response arguments that hold a state (RFC 8620 §5).
const SHOWN: [&str; 6] = ["state", "oldState", "newState", "queryState", "oldQueryState", "newQueryState"];

impl States {
    pub(super) async fn of(state: &State, reach: Reach) -> anyhow::Result<States> {
        if reach.mail {
            return Ok(States(None));
        }
        let cipher = state
            .jmap_state_cipher
            .get_or_try_init(|| async {
                let kept = state.db.setting_or("jmap_state_key", &hex::encode(crate::util::random_bytes::<64>())).await?;
                Ok::<_, anyhow::Error>(Arc::new(StateCipher::new(&hex::decode(kept)?)?))
            })
            .await?;
        Ok(States(Some(cipher.clone())))
    }

    pub(super) fn show(&self, state: String) -> String {
        match &self.0 {
            Some(c) => c.seal(&state),
            None => state,
        }
    }

    /// None: not one this server gave a sign-in like this.
    pub(super) fn read(&self, shown: &str) -> Option<String> {
        match &self.0 {
            Some(c) => c.open(shown),
            None => Some(shown.to_string()),
        }
    }

    /// The states in a call's arguments, read.
    pub(super) fn read_args(&self, args: &mut Map<String, Value>) -> Result<(), MethodError> {
        if self.0.is_none() {
            return Ok(());
        }
        let known = |key: &str, args: &mut Map<String, Value>| match args.get_mut(key) {
            Some(Value::String(s)) => self.read(s).map(|state| *s = state).is_some(),
            _ => true,
        };
        for key in ["sinceState", "sinceQueryState"] {
            if !known(key, args) {
                return Err(MethodError("cannotCalculateChanges", "Unknown state; fetch everything again.".into()));
            }
        }
        for key in ["ifInState", "ifFromInState", "destroyFromIfInState"] {
            if !known(key, args) {
                return Err(MethodError("stateMismatch", "The state has changed.".into()));
            }
        }
        Ok(())
    }

    /// The states in a response's arguments, as the app is told them.
    pub(super) fn show_in(&self, response: &mut Value) {
        if self.0.is_none() {
            return;
        }
        for key in SHOWN {
            if let Some(Value::String(s)) = response.get_mut(key) {
                *s = self.show(std::mem::take(s));
            }
        }
    }

    /// The states in a StateChange's `changed`, by account and type.
    pub(super) fn show_changed(&self, changed: &mut Map<String, Value>) {
        if self.0.is_none() {
            return;
        }
        for s in changed.values_mut().filter_map(Value::as_object_mut).flat_map(|types| types.values_mut()) {
            if let Value::String(s) = s {
                *s = self.show(std::mem::take(s));
            }
        }
    }
}

// ------------------------------------------------------------------ methods

/// Whether a ShareNotification is about something the app reaches.
pub(super) fn tells_of(reach: Reach, notification: &Value) -> bool {
    reach.mail
        || match notification["objectType"].as_str() {
            Some("Calendar") => met(Needs::Calendars, reach),
            Some("AddressBook") => met(Needs::Contacts, reach),
            Some("FileNode") => met(Needs::Files, reach),
            _ => false,
        }
}

/// Quota/query: the quotas that count one of `filter`'s types.
pub(super) async fn quota_query(ctx: &Ctx, args: &Value) -> Result<Value, MethodError> {
    let types: Vec<&str> = args["filter"]["types"].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
    let quota = super::filenode::quota(&ctx.state, &ctx.account).await?;
    let counts = |q: &Value| types.is_empty() || q["types"].as_array().into_iter().flatten().filter_map(Value::as_str).any(|t| types.contains(&t));
    let ids: Vec<&Value> = quota.iter().filter(|q| counts(q)).map(|q| &q["id"]).collect();
    Ok(json!({"accountId": super::account_id(&ctx.account), "queryState": super::mail::state_str(ctx).await?, "canCalculateChanges": false, "position": 0, "ids": ids, "total": ids.len()}))
}

#[cfg(test)]
#[path = "without_mail_tests.rs"]
mod tests;
