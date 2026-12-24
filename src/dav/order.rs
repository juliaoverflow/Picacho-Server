//! Calendars and address books in an order (RFC 3648). A home is always
//! ordered, by the number Apple's `calendar-order` and JMAP's `sortOrder`
//! are: ORDERPATCH and `Position` renumber, so the three can't disagree.
//! Other collections aren't ordered.
use super::*;
use crate::xml::Element;

/// The most members one ORDERPATCH moves.
const MAX_MOVES: usize = 1000;

pub fn is_ordered(n: &Node) -> bool {
    matches!(n.kind.as_str(), "calendar-home" | "addressbook-home")
}

fn number(n: &Node) -> Option<f64> {
    n.prop_str("order").and_then(|o| o.trim().parse().ok()).filter(|o: &f64| o.is_finite())
}

/// A home's members as listed: numbered ones by number, then the rest as
/// they come.
pub fn sort(members: &mut [Node]) {
    members.sort_by(|a, b| number(a).unwrap_or(f64::INFINITY).total_cmp(&number(b).unwrap_or(f64::INFINITY)));
}

#[derive(Debug, Clone, PartialEq)]
enum Place {
    First,
    Last,
    Before(String),
    After(String),
}

/// Why an order can't be made: a precondition of §6.1 and §7.1.
type Refused = &'static str;
const NO_MEMBER: Refused = "segment-must-identify-member";

fn put(names: &mut Vec<String>, member: &str, place: &Place) -> Result<(), Refused> {
    let from = names.iter().position(|n| n == member).ok_or(NO_MEMBER)?;
    let moved = names.remove(from);
    let to = match place {
        Place::First => Some(0),
        Place::Last => Some(names.len()),
        Place::Before(x) => names.iter().position(|n| n == x),
        Place::After(x) => names.iter().position(|n| n == x).map(|i| i + 1),
    };
    names.insert(to.ok_or(NO_MEMBER)?, moved);
    Ok(())
}

/// The moves an ORDERPATCH body asks for; `None` if it's malformed.
fn moves(doc: &Element) -> Option<Vec<(String, Place)>> {
    let segment = |e: &Element| e.child(DAV, "segment").map(|s| pct_decode(s.text().trim().trim_end_matches('/')));
    let mut out = vec![];
    for m in doc.children_named(DAV, "order-member") {
        let position = m.child(DAV, "position")?;
        let place = match position.elements().next().map(|e| (e.name.as_str(), segment(e))) {
            Some(("first", _)) => Place::First,
            Some(("last", _)) => Place::Last,
            Some(("before", Some(s))) => Place::Before(s),
            Some(("after", Some(s))) => Place::After(s),
            _ => return None,
        };
        out.push((segment(m)?, place));
    }
    Some(out)
}

/// The `Position` header (§6).
fn position(h: &HeaderMap) -> Option<Result<Place, ()>> {
    let v = header_str(h, "position")?.trim();
    let (word, rest) = v.split_once(' ').unwrap_or((v, ""));
    let beside = pct_decode(rest.trim().trim_end_matches('/'));
    Some(match (word.to_ascii_lowercase().as_str(), beside.is_empty()) {
        ("first", true) => Ok(Place::First),
        ("last", true) => Ok(Place::Last),
        ("before", false) => Ok(Place::Before(beside)),
        ("after", false) => Ok(Place::After(beside)),
        _ => Err(()),
    })
}

/// Makes `moves` in turn in `home`, all or none.
async fn apply(ctx: &Ctx, home: &Node, moves: &[(String, Place)]) -> Result<Result<(), Refused>> {
    let mut members: Vec<Node> = ctx.state.db.dav_children(ctx.principal.id, &home.path).await?.into_iter().filter(|n| n.is_calendar() || n.is_addressbook()).collect();
    sort(&mut members);
    let mut names: Vec<String> = members.iter().map(|n| n.name().to_string()).collect();
    for (member, place) in moves {
        if let Err(e) = put(&mut names, member, place) {
            return Ok(Err(e));
        }
    }
    for n in members {
        let at = names.iter().position(|x| x == n.name()).unwrap_or(0).to_string();
        if n.prop_str("order").as_deref() == Some(&at) {
            continue;
        }
        let mut props = n.props.clone();
        props.insert("order".into(), json!(at));
        ctx.state.db.dav_set_props(n.id, &props).await?;
        let _ = ctx.state.db.dav_change(n.id, "", false).await;
        jmap_collection_updated(&ctx.state, ctx.principal.id, &n).await;
    }
    Ok(Ok(()))
}

/// ORDERPATCH (§7).
pub async fn patch(ctx: &Ctx, t: &Target, h: &HeaderMap, body: &[u8]) -> Result<Response> {
    let Target::Node(user, path) = t else { return Ok(precondition(StatusCode::FORBIDDEN, DAV, "collection-must-be-ordered")) };
    let Some(n) = ctx.state.db.dav_node(ctx.principal.id, path).await? else { return Ok(empty(StatusCode::NOT_FOUND)) };
    if !is_ordered(&n) {
        return Ok(precondition(StatusCode::FORBIDDEN, DAV, "collection-must-be-ordered"));
    }
    if let Some(r) = locks::check_write(ctx, user, path, h, false).await? {
        return Ok(r);
    }
    let doc = match crate::xml::parse(body) {
        Ok(d) if d.is(DAV, "orderpatch") => d,
        _ => return Ok(empty(StatusCode::BAD_REQUEST)),
    };
    // §7.1: a home stays ordered, and by people.
    if doc.child(DAV, "ordering-type").and_then(|o| o.child(DAV, "href")).is_some_and(|o| !o.text().trim().eq_ignore_ascii_case("DAV:custom")) {
        return Ok(precondition(StatusCode::FORBIDDEN, DAV, "ordering-modified"));
    }
    let Some(moves) = moves(&doc).filter(|m| m.len() <= MAX_MOVES) else { return Ok(empty(StatusCode::BAD_REQUEST)) };
    Ok(match apply(ctx, &n, &moves).await? {
        Ok(()) => empty(StatusCode::OK),
        Err(cond) => precondition(StatusCode::FORBIDDEN, DAV, cond),
    })
}

/// Where a request's new member goes, by its `Position` header: `Err` is
/// the answer to one it can't have. Nothing for a request without one.
pub async fn wanted(ctx: &Ctx, t: &Target, method: &str, h: &HeaderMap) -> Result<Result<Option<Wanted>, Response>> {
    // §5: no other collection can be made ordered.
    if header_str(h, "ordering-type").is_some_and(|o| !o.trim().eq_ignore_ascii_case("DAV:unordered")) && matches!(method, "MKCOL" | "MKCALENDAR") {
        return Ok(Err(precondition(StatusCode::FORBIDDEN, DAV, "ordered-collections-supported")));
    }
    if !matches!(method, "PUT" | "MKCOL" | "MKCALENDAR" | "COPY" | "MOVE") {
        return Ok(Ok(None));
    }
    let Some(place) = position(h) else { return Ok(Ok(None)) };
    let Ok(place) = place else { return Ok(Err(empty(StatusCode::BAD_REQUEST))) };
    let made = match method {
        "COPY" | "MOVE" => header_str(h, "destination").and_then(target),
        _ => Some(t.clone()),
    };
    let Some(Target::Node(_, path)) = made else { return Ok(Err(empty(StatusCode::BAD_REQUEST))) };
    let home = ctx.state.db.dav_node(ctx.principal.id, &parent_of(&path)).await?.filter(is_ordered);
    let Some(home) = home else { return Ok(Err(precondition(StatusCode::CONFLICT, DAV, "collection-must-be-ordered"))) };
    if let Place::Before(x) | Place::After(x) = &place {
        if ctx.state.db.dav_node(ctx.principal.id, &format!("{}/{x}", home.path)).await?.is_none() {
            return Ok(Err(precondition(StatusCode::FORBIDDEN, DAV, NO_MEMBER)));
        }
    }
    let name = path.rsplit('/').next().unwrap_or_default().to_string();
    Ok(Ok(Some(Wanted { home, moves: vec![(name, place)] })))
}

pub struct Wanted {
    home: Node,
    moves: Vec<(String, Place)>,
}

impl Wanted {
    pub async fn place(&self, ctx: &Ctx) -> Result<()> {
        if let Err(e) = apply(ctx, &self.home, &self.moves).await? {
            tracing::debug!("dav position: {e}");
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "order_tests.rs"]
mod tests;
