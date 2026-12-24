//! WebDAV Push (draft-bitfire-webdav-push, `content.mkd` of
//! github.com/bitfireAT/webdav-push): a client registers a Web Push
//! subscription for a collection with POST and is sent a `push-message`
//! naming its `topic` when members or properties change.
//!
//! Changes are found by comparing the collection's change log with the
//! place each subscription was last told of, so what changed while the
//! server was down, or a push service couldn't be told, isn't lost.
use super::*;
use crate::jmap::push as webpush;
use crate::xml::{Element, Writer};

pub const PUSH: &str = "https://bitfire.at/webdav-push";
/// Where registrations are, below the server's address.
const REGISTRATIONS: &str = "/dav/push/";
const DEFAULT_LIFETIME: i64 = 7 * 86400;
const MAX_LIFETIME: i64 = 30 * 86400;
const MIN_LIFETIME: i64 = 3600;
const MAX_PER_PRINCIPAL: i64 = 1000;
/// Changes close together are told of once.
const SETTLE: std::time::Duration = std::time::Duration::from_secs(2);

struct Sub {
    id: i64,
    principal_id: i64,
    node_id: i64,
    url: String,
    p256dh: String,
    auth: String,
    content: bool,
    props: bool,
    expires: i64,
    told: i64,
}

fn sub_from(r: &sqlx::any::AnyRow) -> Sub {
    Sub {
        id: r.get("id"),
        principal_id: r.get("principal_id"),
        node_id: r.get("node_id"),
        url: r.get("url"),
        p256dh: r.get("p256dh"),
        auth: r.get("auth"),
        content: r.get::<i64, _>("content") != 0,
        props: r.get::<i64, _>("props") != 0,
        expires: r.get("expires_at"),
        told: r.get("told"),
    }
}

const COLS: &str = "id, principal_id, node_id, url, p256dh, auth, content, props, expires_at, told";

fn off(state: &State) -> bool {
    state.config.crypto.cnsa
}

/// Whether changes of `n` can be followed.
fn followed(n: &Node) -> bool {
    n.collection && !directory::is_virtual(n) && !attach::touches(&n.path)
}

fn topic(node: i64) -> String {
    use base64::Engine;
    let h = ring::digest::digest(&ring::digest::SHA256, format!("webdav-push:{node}").as_bytes());
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&h.as_ref()[..16])
}

/// The push properties (`transports`, `topic`, `supported-triggers`);
/// false where there are none.
pub async fn write_prop(state: &State, n: Option<&Node>, name: &str, w: &mut Writer) -> bool {
    let Some(n) = n.filter(|n| followed(n) && !off(state)) else { return false };
    match name {
        "transports" => {
            let Some(key) = webpush::application_server_key(state).await else { return false };
            w.open(PUSH, "transports");
            w.open(PUSH, "web-push");
            w.open_attrs(PUSH, "vapid-public-key", &[("type", "p256ecdsa")]);
            w.text(&key);
            w.close(PUSH, "vapid-public-key");
            w.close(PUSH, "web-push");
            w.close(PUSH, "transports");
        }
        "topic" => w.text_el(PUSH, "topic", &topic(n.id)),
        "supported-triggers" => {
            w.open(PUSH, "supported-triggers");
            for (trigger, depth) in [("content-update", "1"), ("property-update", "0")] {
                w.open(PUSH, trigger);
                w.text_el(DAV, "depth", depth);
                w.close(PUSH, trigger);
            }
            w.close(PUSH, "supported-triggers");
        }
        _ => return false,
    }
    true
}

/// A POST's `push-register` body, if it has one.
pub fn registration(headers: &HeaderMap, body: &[u8]) -> Option<Element> {
    let xml = header_str(headers, "content-type").is_some_and(|t| t.to_ascii_lowercase().contains("xml"));
    (xml && body.len() <= 64 * 1024).then(|| crate::xml::parse(body).ok()).flatten().filter(|d| d.is(PUSH, "push-register"))
}

fn refused(name: &str) -> Response {
    precondition(StatusCode::FORBIDDEN, PUSH, name)
}

/// The collection at `path` of `user`'s, if `me` may follow it.
async fn visible(state: &State, me: &Principal, user: &str, path: &str) -> Result<Option<Node>> {
    let owner = if user == me.username { me.clone() } else {
        match state.db.dav_principal(user).await? {
            Some(o) => o,
            None => return Ok(None),
        }
    };
    let Some(n) = state.db.dav_node(owner.id, path).await?.filter(followed) else { return Ok(None) };
    Ok(may_follow(state, me.id, &n).await?.then_some(n))
}

/// Whether `n` is `me`'s, or shared with them to read.
async fn may_follow(state: &State, me: i64, n: &Node) -> Result<bool> {
    if n.principal_id == me {
        return Ok(true);
    }
    if file_share::in_files(&n.path) {
        return Ok(file_share::grants(state, n.principal_id, me).await?.at(&n.path) >= Some(share::Access::Read));
    }
    if !state.settings().dav.sharing || !(n.is_calendar() || n.is_addressbook()) {
        return Ok(false);
    }
    if share::granted(state, n, me).await? >= Some(share::Access::Read) {
        return Ok(true);
    }
    let account = state.db.dav_principal_by_id(me).await?.and_then(|p| p.account_id);
    crate::za_dav_shares::follows(state, account, n.id).await
}

/// Registers or renews a subscription.
pub async fn register(state: &State, me: &Principal, base: &str, user: &str, path: &str, doc: &Element) -> Result<Response> {
    let node = if off(state) { None } else { visible(state, me, user, path).await? };
    let Some(node) = node else { return Ok(refused("push-not-available")) };
    let sub = doc.child(PUSH, "subscription").and_then(|s| s.child(PUSH, "web-push-subscription"));
    let Some(sub) = sub else { return Ok(refused("invalid-subscription")) };
    let text = |n: &str| sub.child(PUSH, n).map(|e| e.text().trim().to_string()).unwrap_or_default();
    let (url, p256dh, auth) = (text("push-resource"), text("subscription-public-key"), text("auth-secret"));
    // Encryption isn't optional (RFC 8291).
    if url.len() > 2048 || text("content-encoding") != "aes128gcm" || !webpush::valid_keys(&p256dh, &auth) || webpush::check_url(&url).await.is_err() {
        return Ok(refused("invalid-subscription"));
    }
    let trigger = |n: &str| doc.child(PUSH, "trigger").is_some_and(|t| t.child(PUSH, n).is_some());
    let (content, props) = (trigger("content-update"), trigger("property-update"));
    if !content && !props {
        return Ok(refused("no-supported-trigger"));
    }
    let now = crate::util::now();
    let asked = doc.child(PUSH, "expires").and_then(|e| crate::time::parse_rfc2822(e.text().trim())).map(|t| t.timestamp().as_second() - now);
    let expires = now + asked.unwrap_or(DEFAULT_LIFETIME).clamp(MIN_LIFETIME, MAX_LIFETIME);
    let told = state.db.dav_sync_token(node.id).await?;
    let token = {
        let _g = state.db.wl().await;
        sqlx::query("DELETE FROM dav_push WHERE expires_at <= $1").bind(now).execute(&state.db.pool).await?;
        let known = sqlx::query("SELECT token FROM dav_push WHERE node_id = $1 AND principal_id = $2 AND url = $3").bind(node.id).bind(me.id).bind(&url).fetch_optional(&state.db.pool).await?;
        match known {
            Some(r) => {
                let token: String = r.get(0);
                sqlx::query("UPDATE dav_push SET p256dh = $1, auth = $2, content = $3, props = $4, expires_at = $5 WHERE token = $6")
                    .bind(&p256dh)
                    .bind(&auth)
                    .bind(content as i64)
                    .bind(props as i64)
                    .bind(expires)
                    .bind(&token)
                    .execute(&state.db.pool)
                    .await?;
                token
            }
            None => {
                let held: i64 = sqlx::query("SELECT COUNT(*) FROM dav_push WHERE principal_id = $1").bind(me.id).fetch_one(&state.db.pool).await?.get(0);
                if held >= MAX_PER_PRINCIPAL {
                    return Ok(refused("push-not-available"));
                }
                let token = crate::util::random_token();
                sqlx::query(
                    "INSERT INTO dav_push (principal_id, node_id, token, url, p256dh, auth, content, props, expires_at, told) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
                )
                .bind(me.id)
                .bind(node.id)
                .bind(&token)
                .bind(&url)
                .bind(&p256dh)
                .bind(&auth)
                .bind(content as i64)
                .bind(props as i64)
                .bind(expires)
                .bind(told)
                .execute(&state.db.pool)
                .await?;
                token
            }
        }
    };
    let until = crate::time::http_date(expires);
    Ok((StatusCode::NO_CONTENT, [(header::LOCATION, format!("{base}{REGISTRATIONS}{token}")), (header::EXPIRES, until)]).into_response())
}

/// The registration a path names, if it's one's address.
pub fn registration_at(path: &str) -> Option<&str> {
    path.strip_prefix(REGISTRATIONS).filter(|t| !t.is_empty() && !t.contains('/'))
}

/// DELETE of a registration, by whoever made it.
pub async fn unregister(state: &State, me: &Principal, token: &str) -> Result<Response> {
    let _g = state.db.wl().await;
    let n = sqlx::query("DELETE FROM dav_push WHERE token = $1 AND principal_id = $2").bind(token).bind(me.id).execute(&state.db.pool).await?.rows_affected();
    Ok(empty(if n > 0 { StatusCode::NO_CONTENT } else { StatusCode::NOT_FOUND }))
}

/// `Push-Dont-Notify`: the subscriptions not to tell of what this request
/// changes. `*` stands for all of the sign-in's own; other people
/// following the collection are still told.
pub struct Quiet {
    subs: Vec<(i64, i64, i64)>,
    name: String,
}

pub async fn quiet(state: &State, me: &Principal, headers: &HeaderMap, t: &Target) -> Option<Quiet> {
    let Target::Node(_, path) = t else { return None };
    let given: Vec<String> = headers.get_all("push-dont-notify").iter().filter_map(|v| v.to_str().ok()).flat_map(|v| v.split(',')).map(|v| v.trim().trim_matches('"').to_string()).take(100).collect();
    if given.is_empty() {
        return None;
    }
    let rows = sqlx::query("SELECT id, node_id, told, token FROM dav_push WHERE principal_id = $1").bind(me.id).fetch_all(&state.db.pool).await.ok()?;
    let mut subs = vec![];
    for r in rows {
        let token: String = r.get(3);
        if given.iter().any(|g| g == "*" || g.rsplit('/').next() == Some(token.as_str())) {
            let (id, node, told): (i64, i64, i64) = (r.get(0), r.get(1), r.get(2));
            // Something it still has to be told of: this change goes along.
            if state.db.dav_sync_token(node).await.ok()? == told {
                subs.push((id, node, told));
            }
        }
    }
    Some(Quiet { subs, name: path.rsplit('/').next().unwrap_or_default().to_string() })
}

impl Quiet {
    /// The request is done: those subscriptions count as told, unless
    /// something else changed in the meantime.
    pub async fn done(self, state: &State) {
        for (id, node, told) in self.subs {
            let Ok(now) = state.db.dav_sync_token(node).await else { continue };
            let Ok(changes) = state.db.dav_changes_since(node, told).await else { continue };
            if now != told && changes.iter().all(|(n, _)| *n == self.name || n.is_empty()) {
                let _g = state.db.wl().await;
                let _ = sqlx::query("UPDATE dav_push SET told = $1 WHERE id = $2 AND told = $3").bind(now).bind(id).bind(told).execute(&state.db.pool).await;
            }
        }
    }
}

fn message(node: i64, content: Option<i64>, props: bool) -> String {
    let mut w = Writer::new().prefix("P", PUSH).prefix("D", DAV);
    w.open(PUSH, "push-message");
    w.text_el(PUSH, "topic", &topic(node));
    if let Some(token) = content {
        w.open(PUSH, "content-update");
        if token > 0 {
            w.text_el(DAV, "sync-token", &format!("http://picacho.mail/ns/sync/{node}-{token}"));
        }
        w.close(PUSH, "content-update");
    }
    if props {
        w.empty(PUSH, "property-update");
    }
    w.close(PUSH, "push-message");
    w.finish()
}

async fn forget(state: &State, id: i64) -> Result<()> {
    let _g = state.db.wl().await;
    sqlx::query("DELETE FROM dav_push WHERE id = $1").bind(id).execute(&state.db.pool).await?;
    Ok(())
}

/// Tells every subscription of what it hasn't been told.
pub async fn tell(state: &State) -> Result<()> {
    if off(state) || !state.settings().dav.enabled {
        return Ok(());
    }
    // Only those whose collection moved on, or is gone.
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {COLS} FROM dav_push p WHERE p.told <> COALESCE((SELECT MAX(c.id) FROM dav_changes c WHERE c.collection_id = p.node_id), 0)
         OR NOT EXISTS (SELECT 1 FROM dav_nodes n WHERE n.id = p.node_id)"
    )))
    .fetch_all(&state.db.pool)
    .await?;
    let now = crate::util::now();
    for s in rows.iter().map(sub_from) {
        let node = state.db.dav_node_by_any_id(s.node_id).await?;
        let following = match &node {
            Some(n) => may_follow(state, s.principal_id, n).await?,
            None => true,
        };
        if s.expires <= now || !following {
            forget(state, s.id).await?;
            continue;
        }
        let text = match &node {
            // Removed: a content update, the last.
            None => {
                forget(state, s.id).await?;
                s.content.then(|| message(s.node_id, Some(0), false))
            }
            Some(n) => {
                let token = state.db.dav_sync_token(n.id).await?;
                let changes = state.db.dav_changes_since(n.id, s.told).await?;
                // The collection itself is logged without a name. A log
                // pruned since tells nothing: then it's both.
                let content = s.content && (changes.is_empty() || changes.iter().any(|(n, _)| !n.is_empty()));
                let props = s.props && (changes.is_empty() || changes.iter().any(|(n, _)| n.is_empty()));
                let _g = state.db.wl().await;
                sqlx::query("UPDATE dav_push SET told = $1 WHERE id = $2").bind(token).bind(s.id).execute(&state.db.pool).await?;
                (content || props).then(|| message(n.id, content.then_some(token), props))
            }
        };
        let Some(text) = text else { continue };
        let st = state.clone();
        tokio::spawn(async move {
            match webpush::post_bytes(&st, &s.url, &s.p256dh, &s.auth, text.as_bytes(), "normal", 0).await {
                Ok(webpush::Delivered::Gone) => {
                    let _ = forget(&st, s.id).await;
                }
                Ok(_) => {}
                Err(e) => tracing::debug!("webdav push {}: {e:#}", s.id),
            }
        });
    }
    Ok(())
}

pub fn spawn(state: State) {
    crate::util::keep_running("WebDAV Push", move || {
        let state = state.clone();
        async move {
            let mut changes = state.hub.subscribe_dav();
            loop {
                if let Err(e) = tell(&state).await {
                    tracing::warn!("webdav push: {e:#}");
                }
                // Lagging only means many changes: `tell` looks at the log.
                tokio::select! {
                    _ = state.shutdown.cancelled() => break,
                    r = changes.recv() => if matches!(r, Err(tokio::sync::broadcast::error::RecvError::Closed)) { break },
                    // Changes made by another process on the same database.
                    _ = tokio::time::sleep(std::time::Duration::from_secs(60)) => {}
                }
                tokio::time::sleep(SETTLE).await;
                while changes.try_recv().is_ok() {}
            }
        }
    });
}
