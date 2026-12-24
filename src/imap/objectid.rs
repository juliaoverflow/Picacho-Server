//! OBJECTID+ (draft-ietf-mailmaint-imap-objectid-bis-09): object ids
//! bundled with the account they belong to, and mailboxes selected by them.
//! Nothing here is sent until the client uses one of its features (§2.2);
//! OBJECTID (RFC 8474) works beside it as before. Account and mailbox ids
//! are JMAP's (§9).
use super::*;
use crate::db::Mailbox;

fn mailbox_ids(id: i64, account: i64) -> String {
    format!("(MAILBOXID m{id} ACCOUNTID a{account})")
}

/// The STATUS attribute and response code of a mailbox.
pub fn mailbox(id: i64, account: i64) -> String {
    format!("OBJECTID {}", mailbox_ids(id, account))
}

/// LIST's extended item (§7.5); `None` for a name that is no mailbox.
pub fn list_item(mailbox: Option<(i64, i64)>) -> String {
    format!("\"OBJECTID\" {}", mailbox.map_or("()".to_string(), |(id, account)| mailbox_ids(id, account)))
}

/// What SELECT's OBJECTID parameter names (§7.1).
#[derive(Debug, PartialEq, Default)]
pub struct Wanted {
    mailbox: Option<String>,
    account: Option<String>,
}

impl Wanted {
    /// `None` where a key is repeated or a value is no object id.
    pub fn parse(pairs: &[Arg]) -> Option<Self> {
        let mut out = Wanted::default();
        let mut keys: Vec<String> = vec![];
        for pair in pairs.chunks(2) {
            let [key, value] = pair else { return None };
            let (key, value) = (key.as_atom()?.to_ascii_uppercase(), value.as_atom()?);
            let valid = (1..=255).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
            if !valid || keys.contains(&key) {
                return None;
            }
            match key.as_str() {
                "MAILBOXID" => out.mailbox = Some(value.to_string()),
                "ACCOUNTID" => out.account = Some(value.to_string()),
                _ => {}
            }
            keys.push(key);
        }
        Some(out)
    }
}

impl Session {
    pub(super) fn activate_objectid(&mut self) {
        if !self.objectid_plus {
            self.objectid_plus = true;
            self.conn.push("* ENABLED OBJECTID+\r\n");
        }
    }

    pub(super) fn mailbox_code(&self, id: i64, account: i64) -> String {
        if self.objectid_plus { mailbox(id, account) } else { format!("MAILBOXID (m{id})") }
    }

    /// The mailbox `wanted` names, if this sign-in may read it: one it may
    /// not isn't told from one there isn't.
    pub(super) async fn mailbox_by_objectid(&self, wanted: &Wanted) -> anyhow::Result<Option<(Mailbox, String)>> {
        let Some(id) = wanted.mailbox.as_deref().and_then(|m| m.strip_prefix('m')).and_then(|n| n.parse().ok()) else { return Ok(None) };
        let Some(mut mb) = self.state.db.mailbox_by_id(id).await? else { return Ok(None) };
        // Without an ACCOUNTID, it's one of one's own.
        if wanted.account.clone().unwrap_or_else(|| format!("a{}", self.account_id())) != format!("a{}", mb.account_id) {
            return Ok(None);
        }
        let rights = self.rights_on(&mb).await?;
        if !rights.contains('r') {
            return Ok(None);
        }
        if mb.account_id != self.account_id() {
            let Some(owner) = self.state.db.get_account(mb.account_id).await? else { return Ok(None) };
            mb.name = format!("{}/{}/{}", acl::SHARED, owner.email, mb.name);
        }
        Ok(Some((mb, rights)))
    }
}

#[cfg(test)]
#[path = "objectid_tests.rs"]
mod tests;
