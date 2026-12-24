//! Who a person is in events (JMAP Calendars' ParticipantIdentity): the
//! account's address, the aliases that deliver to it, and +tags of these it
//! added. One is the default: new events are organized as it, it's the
//! address answered as where several are invited, and CalDAV lists it first
//! (RFC 6638 2.4.1).
//!
//! What a person chose (a name, one left out, the default) is kept by
//! address in `participant_identities`; whether an address is theirs is
//! asked anew each time, as aliases come and go.
use super::*;
use crate::db::Account;
use crate::submit::{delivers_to, Authority};
use sqlx::Row as _;
use std::collections::HashMap;

/// Most addresses a person may add besides their aliases.
pub const MAX_ADDED: usize = 100;
pub const MAX_NAME: usize = 256;
/// How far an alias leading to other aliases is followed.
const MAX_ALIAS_HOPS: usize = 6;
const MAX_ALIAS_LOOKUPS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    Account,
    /// An alias, by its id.
    Alias(i64),
    /// Added by the person, by its row's id.
    Added(i64),
}

#[derive(Debug, Clone)]
pub struct Identity {
    pub address: String,
    pub name: String,
    pub origin: Origin,
    pub is_default: bool,
    /// An alias the person took off the list: still theirs, not offered.
    pub removed: bool,
}

impl Identity {
    pub fn id(&self) -> String {
        match self.origin {
            Origin::Account => "pi1".into(),
            Origin::Alias(id) => format!("pi{}", id + 1),
            Origin::Added(id) => format!("pa{id}"),
        }
    }
}

struct Row {
    id: i64,
    address: String,
    name: Option<String>,
    removed: bool,
    is_default: bool,
}

impl crate::db::Db {
    async fn participant_rows(&self, principal: i64) -> Result<Vec<Row>> {
        let rows = sqlx::query("SELECT id, address, name, removed, is_default FROM participant_identities WHERE principal_id = $1 ORDER BY id").bind(principal).fetch_all(&self.pool).await?;
        rows.iter()
            .map(|r| Ok(Row { id: r.try_get("id")?, address: r.try_get("address")?, name: r.try_get("name")?, removed: r.try_get::<i64, _>("removed")? != 0, is_default: r.try_get::<i64, _>("is_default")? != 0 }))
            .collect()
    }
    /// Keep an identity's name (None: the account's own), on the list.
    pub async fn save_participant(&self, principal: i64, address: &str, name: Option<&str>) -> Result<()> {
        let _g = self.wl().await;
        sqlx::query(
            "INSERT INTO participant_identities (principal_id, address, name) VALUES ($1, $2, $3) \
             ON CONFLICT (principal_id, address) DO UPDATE SET name = excluded.name, removed = 0",
        )
        .bind(principal)
        .bind(address)
        .bind(name)
        .execute(&self.pool)
        .await?;
        Ok(())
    }
    /// Take an alias off the list.
    pub async fn hide_participant(&self, principal: i64, address: &str) -> Result<()> {
        let _g = self.wl().await;
        sqlx::query(
            "INSERT INTO participant_identities (principal_id, address, removed) VALUES ($1, $2, 1) \
             ON CONFLICT (principal_id, address) DO UPDATE SET name = NULL, removed = 1, is_default = 0",
        )
        .bind(principal)
        .bind(address)
        .execute(&self.pool)
        .await?;
        Ok(())
    }
    pub async fn delete_participant(&self, principal: i64, id: i64) -> Result<()> {
        let _g = self.wl().await;
        sqlx::query("DELETE FROM participant_identities WHERE principal_id = $1 AND id = $2").bind(principal).bind(id).execute(&self.pool).await?;
        Ok(())
    }
    /// No address is chosen as the default.
    pub async fn clear_default_participant(&self, principal: i64) -> Result<()> {
        let _g = self.wl().await;
        sqlx::query("UPDATE participant_identities SET is_default = 0 WHERE principal_id = $1 AND is_default <> 0").bind(principal).execute(&self.pool).await?;
        Ok(())
    }
    /// Make one address the default, and no other.
    pub async fn set_default_participant(&self, principal: i64, address: &str) -> Result<()> {
        let mut tx = self.begin().await?;
        sqlx::query("UPDATE participant_identities SET is_default = 0 WHERE principal_id = $1 AND is_default <> 0").bind(principal).execute(&mut *tx.tx).await?;
        sqlx::query(
            "INSERT INTO participant_identities (principal_id, address, is_default) VALUES ($1, $2, 1) \
             ON CONFLICT (principal_id, address) DO UPDATE SET is_default = 1",
        )
        .bind(principal)
        .bind(address)
        .execute(&mut *tx.tx)
        .await?;
        tx.commit().await
    }
}

/// Every address of a principal's, the default first, then the account's
/// and its aliases; those taken off the list too, marked `removed`.
pub async fn all(state: &State, p: &Principal) -> Result<Vec<Identity>> {
    let account = match p.account_id {
        Some(id) => state.db.get_account(id).await?,
        None => None,
    };
    let Some(acc) = account else {
        let address = itip::address(if p.email.is_empty() { &p.username } else { &p.email });
        return Ok(vec![Identity { address, name: p.display_name.clone(), origin: Origin::Account, is_default: true, removed: false }]);
    };
    let one = |address: String, origin| Identity { address, name: acc.display_name.clone(), origin, is_default: false, removed: false };
    let mut out = vec![one(acc.email.to_ascii_lowercase(), Origin::Account)];
    // As Identity/get finds them (src/jmap/submission.rs): one listing of
    // the aliases, followed in memory.
    let aliases = state.db.list_aliases().await?;
    let by_source: HashMap<&str, &crate::db::Alias> = aliases.iter().map(|a| (a.source.as_str(), a)).collect();
    for a in aliases.iter().filter(|a| a.active && !a.source.starts_with('@')) {
        let lookup = |s: String| std::future::ready(Ok(by_source.get(s.as_str()).map(|x| (*x).clone())));
        if delivers_to(&a.destination, &acc.email, lookup).await {
            out.push(one(a.source.to_ascii_lowercase(), Origin::Alias(a.id)));
        }
    }
    let mut default = 0;
    for r in state.db.participant_rows(p.id).await? {
        let at = match out.iter().position(|i| i.address == r.address) {
            Some(i) => i,
            // Theirs when it was added; an alias may since have given it to
            // someone else.
            None if !r.removed && matches!(crate::submit::authority(state, &acc, &r.address).await, Some(Authority::Own)) => {
                out.push(one(r.address.clone(), Origin::Added(r.id)));
                out.len() - 1
            }
            None => continue,
        };
        let i = &mut out[at];
        i.removed = r.removed && i.origin != Origin::Account;
        if let Some(n) = r.name {
            i.name = n;
        }
        if r.is_default && !i.removed {
            default = at;
        }
    }
    out[default].is_default = true;
    let d = out.remove(default);
    out.insert(0, d);
    Ok(out)
}

/// The identities a principal has listed, the default first.
pub async fn listed(state: &State, p: &Principal) -> Result<Vec<Identity>> {
    Ok(all(state, p).await?.into_iter().filter(|i| !i.removed).collect())
}

/// The account an address delivers to here, through aliases: exactly that
/// address, not a +tag of one.
pub async fn account_at(state: &State, address: &str) -> Result<Option<Account>> {
    let mut seen = std::collections::HashSet::new();
    let mut level = vec![address.to_ascii_lowercase()];
    let mut lookups = 0;
    for _ in 0..=MAX_ALIAS_HOPS {
        let mut next: Vec<String> = vec![];
        for a in level {
            if !seen.insert(a.clone()) {
                continue;
            }
            if lookups == MAX_ALIAS_LOOKUPS {
                return Ok(None);
            }
            lookups += 1;
            if let Some(acc) = state.db.account_by_email(&a).await? {
                if acc.active {
                    return Ok(Some(acc));
                }
            } else if let Some(alias) = state.db.alias_by_source(&a).await?.filter(|x| x.active) {
                next.extend(alias.destination.split([',', ' ', '\n']).filter_map(crate::util::normalize_address));
            }
        }
        level = next;
    }
    Ok(None)
}

/// Name whoever makes an event its organizer (JMAP CalendarEvent/set): one
/// with attendees and no organizer couldn't be answered. Returns whether it
/// did.
pub fn add_organizer(cal: &mut ical::Comp, me: &Identity) -> bool {
    let invites = |c: &ical::Comp| matches!(c.name.as_str(), "VEVENT" | "VTODO") && c.prop("ATTENDEE").is_some();
    if itip::organizer_of(cal).is_some() || !cal.comps.iter().any(invites) || !me.address.contains('@') {
        return false;
    }
    let mut organizer = itip::mk("ORGANIZER", format!("mailto:{}", me.address));
    let name: String = me.name.chars().filter(|c| !c.is_control() && *c != '"').collect();
    if !name.is_empty() {
        itip::set_param(&mut organizer, "CN", &name);
    }
    for c in cal.comps.iter_mut().filter(|c| invites(c)) {
        c.props.push(organizer.clone());
    }
    true
}
