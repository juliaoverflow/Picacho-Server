//! External lists for `:list` (`extlists`, RFC 6134): the account's
//! address books, as `:addrbook:default` (or `:addrbook:personal`).
use crate::state::State;
use anyhow::Result;
use std::collections::HashSet;
use std::sync::{Arc, LazyLock};

const URN: &str = "urn:ietf:params:sieve:";
/// Cards read for one account.
const MAX_CARDS: usize = 20_000;

/// Whether `name` is a list this server has (§2.5, §2.6).
pub fn known(name: &str) -> bool {
    let parameter = match name.strip_prefix(':') {
        Some(rest) => rest,
        None => match name.get(..URN.len()) {
            Some(u) if u.eq_ignore_ascii_case(URN) => &name[URN.len()..],
            _ => return false,
        },
    };
    parameter.split_once(':').is_some_and(|(kind, book)| kind.eq_ignore_ascii_case("addrbook") && ["default", "personal"].contains(&crate::dav::pct_decode(book).to_ascii_lowercase().as_str()))
}

type Books = (Vec<(i64, i64)>, Arc<HashSet<String>>);
/// By principal: the address books' sync tokens, and the addresses read then.
static READ: LazyLock<dashmap::DashMap<i64, Books>> = LazyLock::new(dashmap::DashMap::new);

/// The addresses in the account's address books, lowercase; `None` where
/// they can't be read (zero-access, or no address books).
pub async fn address_book(state: &State, account: i64) -> Result<Option<Arc<HashSet<String>>>> {
    if !state.settings().dav.enabled || crate::za::is_zero_access(state, account).await {
        return Ok(None);
    }
    let Some(p) = state.db.dav_principal_for_account(account).await? else {
        // Address books are made on first use: until then nobody is in
        // them, which is no reason to fail the script.
        return Ok(state.settings().dav.mail_accounts.then(Default::default));
    };
    let books: Vec<_> = state.db.dav_children(p.id, "addressbooks").await?.into_iter().filter(|b| b.is_addressbook()).collect();
    let mut at = vec![];
    for b in &books {
        at.push((b.id, state.db.dav_sync_token(b.id).await?));
    }
    if let Some(r) = READ.get(&p.id) {
        if r.0 == at {
            return Ok(Some(r.1.clone()));
        }
    }
    let mut out = HashSet::new();
    let mut left = MAX_CARDS;
    for b in &books {
        for n in state.db.dav_children(p.id, &b.path).await?.into_iter().filter(|n| !n.collection) {
            if left == 0 {
                break;
            }
            left -= 1;
            let Ok(text) = crate::dav::store::read(state, &n).await else { continue };
            let Ok(card) = crate::dav::ical::parse(&text) else { continue };
            out.extend(card.props_named("EMAIL").map(|e| e.value.trim().to_lowercase()).filter(|e| e.contains('@')));
        }
    }
    let out = Arc::new(out);
    if READ.len() > 1000 {
        READ.clear();
    }
    READ.insert(p.id, (at, out.clone()));
    Ok(Some(out))
}
