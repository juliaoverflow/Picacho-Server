//! The parts of a vCard 3.0 card's name and addresses (the lines of
//! src/dav/jscal/parts.rs), kept beside the card when an app saves it
//! without lines it doesn't know. A PUT is stored as it was sent and its
//! ETag is strong (RFC 6352 6.3.2.3), so they aren't put back on the card:
//! only JMAP reads them, and its next change writes them on it again.
//!
//! They're in the properties of the card's node, so its other bindings, a
//! MOVE and a COPY have them too, and an export doesn't. Zero-access
//! accounts have none (`dav_put_as`): the server would have to be able to
//! read them.
use super::ical::{self, Comp};
use super::*;
use base64::{engine::general_purpose::STANDARD, Engine};

/// The node property they're in. Without a namespace, so that no dead
/// property has its name and PROPFIND doesn't know it.
pub(super) const KEPT: &str = "card_parts";
/// What is kept for one card at most: no quota counts it, and listings
/// read it.
const MAX: usize = 8 * 1024;

/// Notes in `props` what `new`, with the ETag `etag`, leaves out of `old`,
/// the card it replaces.
pub(super) async fn note(state: &State, old: &Node, new: &[u8], etag: &str, props: &mut Map<String, Value>) {
    props.remove(KEPT);
    let Ok(new) = ical::parse(&String::from_utf8_lossy(new)) else { return };
    if jscal::has_parts(&new) {
        return;
    }
    // Gone meanwhile, or sealed: its parts are lost, the write isn't.
    let Ok(text) = store::read(state, old).await else { return };
    let Ok(card) = ical::parse(&text) else { return };
    let lines = jscal::parts_left_out(&with(state, old, card), &new);
    if lines.is_empty() {
        return;
    }
    let text = ical::serialize(&Comp { name: "VCARD".into(), props: lines, comps: vec![] });
    if text.len() <= MAX {
        // Card content is sealed at rest where the server's storage is.
        props.insert(KEPT.into(), json!({"etag": etag, "lines": STANDARD.encode(state.blobs.seal_bytes(text.as_bytes()))}));
    }
}

/// `card`, the content of `n`, with the lines kept for it.
pub(crate) fn with(state: &State, n: &Node, mut card: Comp) -> Comp {
    // Another version's (a PROPPATCH that crossed a PUT) mean nothing.
    let kept = n.props.get(KEPT).filter(|k| k["etag"] == n.etag.as_str()).and_then(|k| k["lines"].as_str());
    let lines = kept.and_then(|k| STANDARD.decode(k).ok()).and_then(|k| state.blobs.open_bytes(k).ok()).and_then(|k| ical::parse(&String::from_utf8_lossy(&k)).ok());
    card.props.extend(lines.into_iter().flat_map(|l| l.props));
    card
}

/// Takes off what is kept for a card, for an account that becomes
/// zero-access.
pub(super) async fn forget(state: &State, n: &Node) -> Result<()> {
    if !n.props.contains_key(KEPT) {
        return Ok(());
    }
    let mut props = n.props.clone();
    props.remove(KEPT);
    let _g = state.db.wl().await;
    sqlx::query("UPDATE dav_nodes SET props = $1 WHERE resource_id = $2 AND principal_id = $3")
        .bind(Value::Object(props).to_string())
        .bind(n.resource_id)
        .bind(n.principal_id)
        .execute(&state.db.pool)
        .await?;
    Ok(())
}
