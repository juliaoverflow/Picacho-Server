//! SETQUOTA (RFC 9208 §4.1.3): an administrator's own limits. Other
//! accounts' are set in the console, whose tokens say what they may change;
//! a mail app's password doesn't.
use super::*;

/// The limits in `SETQUOTA "" (STORAGE n MESSAGE m)`, in KiB and messages;
/// one left out is taken off.
fn limits(list: &[Arg]) -> Result<(i64, i64), Resp> {
    let (mut storage, mut messages) = (0, 0);
    for pair in list.chunks(2) {
        let value = pair.get(1).and_then(|a| a.as_atom()).and_then(|a| a.parse::<i64>().ok()).filter(|n| *n >= 0);
        let (Some(name), Some(value)) = (pair[0].as_atom(), value) else {
            return Err(Resp::Bad("Expected resources and limits.".into()));
        };
        // 0 is no limit in the store: a mailbox that takes nothing can't be had.
        let slot = match name.to_ascii_uppercase().as_str() {
            "STORAGE" if value <= i64::MAX / 1024 => &mut storage,
            "MESSAGE" => &mut messages,
            _ => return Err(Resp::No(format!("[CANNOT] {name} can't be limited here."))),
        };
        if value == 0 {
            return Err(Resp::No("[CANNOT] A limit can't be 0.".into()));
        }
        *slot = value;
    }
    Ok((storage, messages))
}

impl Session {
    pub(super) fn may_set_quota(&self) -> bool {
        self.access == crate::auth::Access::Write && self.account.as_ref().is_some_and(|a| a.is_admin())
    }

    pub(super) async fn set_quota(&mut self, mut acc: Account, args: &[Arg]) -> anyhow::Result<Resp> {
        if !(self.may_set_quota() && acc.is_admin()) {
            return Ok(Resp::No("[NOPERM] Quotas are set by the administrator.".into()));
        }
        let (Some(root), Some(Arg::List(list))) = (args.first().and_then(|a| a.string()), args.get(1)) else {
            return Ok(Resp::Bad("SETQUOTA expects a quota root and limits.".into()));
        };
        if !root.is_empty() {
            return Ok(Resp::No("[NONEXISTENT] No such quota root.".into()));
        }
        let (storage, messages) = match limits(list) {
            Ok(l) => l,
            Err(r) => return Ok(r),
        };
        acc.quota_bytes = storage * 1024;
        self.state.db.update_account(&acc).await?;
        self.state.db.set_account_pref(acc.id, "quota_messages", serde_json::json!(messages)).await?;
        crate::ops::audit(&self.state, &acc.email, &self.peer.to_string(), "SETQUOTA", &acc.email, &serde_json::json!({"storageKiB": storage, "messages": messages}));
        self.account = Some(acc);
        Box::pin(self.quota("GETQUOTA", &[Arg::Str(vec![])])).await?;
        Ok(Resp::Ok("Setquota completed.".into()))
    }
}

#[cfg(test)]
#[path = "quota_tests.rs"]
mod tests;
