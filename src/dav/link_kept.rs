//! Showing public links' addresses again (`dav.public_links_kept`, off by
//! default). Otherwise only a token's hash is kept (links.rs), and with it
//! nobody can tell the link.
//!
//! The token is kept sealed (AES-256-GCM) under a key derived from the
//! storage encryption key, which is in a file and never in the database: a
//! copy of the database alone opens no link. Without storage encryption
//! there is no such key, and nothing is kept.
use super::links::{valid_token, Link};
use super::*;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};

const NONCE: usize = 12;

/// What a sealed token belongs to: moved to another's row, it doesn't open.
fn place(principal: i64, resource: i64) -> String {
    format!("dav-link\0{principal}\0{resource}")
}

fn seal(key: &[u8; 32], token: &str, place: &str) -> Option<String> {
    let nonce = crate::util::random_bytes::<NONCE>();
    let sealed = Aes256Gcm::new_from_slice(key).ok()?.encrypt((&nonce).into(), Payload { msg: token.as_bytes(), aad: place.as_bytes() }).ok()?;
    Some(hex::encode([&nonce[..], &sealed].concat()))
}

fn open(key: &[u8; 32], sealed: &str, place: &str) -> Option<String> {
    let data = hex::decode(sealed).ok().filter(|d| d.len() > NONCE)?;
    let (nonce, sealed) = data.split_at(NONCE);
    let token = Aes256Gcm::new_from_slice(key).ok()?.decrypt(<&Nonce<_>>::try_from(nonce).ok()?, Payload { msg: sealed, aad: place.as_bytes() }).ok()?;
    String::from_utf8(token).ok().filter(|t| valid_token(t))
}

fn key(state: &State) -> Option<&[u8; 32]> {
    state.blobs.link_key().filter(|_| state.settings().dav.public_links_kept)
}

/// What to keep of a new link's `token`; empty where it isn't kept.
pub fn sealed(state: &State, principal: i64, resource: i64, token: &str) -> String {
    key(state).and_then(|k| seal(k, token, &place(principal, resource))).unwrap_or_default()
}

/// The token of `link`, where it was kept and still may be shown.
pub fn token(state: &State, link: &Link) -> Option<String> {
    open(key(state)?, &link.token_sealed, &place(link.principal_id, link.resource_id))
}

/// Forget the tokens kept, once they aren't to be any more.
pub async fn forget(state: &State) -> Result<()> {
    if state.settings().dav.public_links_kept {
        return Ok(());
    }
    let _g = state.db.wl().await;
    sqlx::query("UPDATE dav_links SET token_sealed = '' WHERE token_sealed <> ''").execute(&state.db.pool).await?;
    Ok(())
}

#[cfg(test)]
#[path = "link_kept_tests.rs"]
mod tests;
