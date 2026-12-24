//! Direct HTTP writes to files (draft-ietf-jmap-filenode-22 §5):
//! `PUT /jmap/file/<account>/<node>` replaces a File's content, with
//! If-Match checked together with the write, so an app never undoes a
//! change it hasn't seen, whichever protocol made it.
//!
//! PATCH changes it by a unified diff (unified_diff.rs). §5.3 has clients
//! look for the formats in the `blob2` capability (JMAP blob extensions),
//! which would promise methods this server doesn't have (Blob/set and
//! Blob/convert), so they're named in Accept-Patch (RFC 5789 3.1) instead.
//! 415 for any other.
use super::filenode;
use super::filenode_share::Sight;
use super::unified_diff;
use super::*;
use crate::auth::Access;
use crate::dav::{locks, replace, store};
use sha2::Digest;

const DIFF: &str = "text/x-diff";
const ACCEPT_PATCH: header::HeaderName = header::HeaderName::from_static("accept-patch");
/// The largest file, diff and result PATCH works on: all three are in
/// memory at once.
const MAX_PATCHED: u64 = 64 * 1024 * 1024;
/// How often a PATCH without If-Match starts again when another write gets
/// in between.
const TRIES: usize = 3;

pub fn routes(state: State) -> Router {
    let max = state.settings().dav.max_resource_bytes.min(4 * 1024 * 1024 * 1024) as usize;
    Router::new().route("/jmap/file/{account}/{node}", axum::routing::put(write).patch(write).options(options)).layer(DefaultBodyLimit::max(max)).with_state(state)
}

/// `webWriteUrlTemplate` for an account's files.
pub fn url(base: &str, account: &Account) -> String {
    format!("{base}/jmap/file/{}/{{id}}", account_id(account))
}

fn refuse(status: StatusCode, detail: &str) -> Response {
    problem(status, "about:blank", detail)
}

async fn options() -> Response {
    (StatusCode::NO_CONTENT, [(header::ALLOW, "OPTIONS, PATCH, PUT"), (ACCEPT_PATCH, DIFF)]).into_response()
}

/// Whether `s` follows RFC 9110 8.3.1: a type, and any parameters.
fn valid_content_type(s: &str) -> bool {
    let token = |t: &str| !t.is_empty() && t.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b));
    let mut parts = vec![];
    let (mut from, mut quoted, mut escaped) = (0, false, false);
    for (i, c) in s.char_indices() {
        match c {
            _ if escaped => escaped = false,
            '\\' if quoted => escaped = true,
            '"' => quoted = !quoted,
            ';' if !quoted => {
                parts.push(&s[from..i]);
                from = i + 1;
            }
            _ => {}
        }
    }
    parts.push(&s[from..]);
    let params = parts[1..].iter().map(|p| p.trim_matches([' ', '\t'])).filter(|p| !p.is_empty());
    !quoted
        && filenode::valid_media_type(parts[0].trim_matches([' ', '\t']))
        && params.into_iter().all(|p| p.split_once('=').is_some_and(|(k, v)| token(k) && (token(v) || (v.len() > 1 && v.starts_with('"') && v.ends_with('"')))))
}

/// The members of a digest field (RFC 9530 2, 3): algorithm and what it's
/// given. None when it isn't one.
fn members(value: &str) -> Option<Vec<(String, &str)>> {
    value.split(',').map(|m| m.trim().split_once('=').map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim()))).collect()
}

fn digest(algorithm: &str, data: &[u8]) -> Option<Vec<u8>> {
    match algorithm {
        "sha-256" => Some(sha2::Sha256::digest(data).to_vec()),
        "sha-512" => Some(sha2::Sha512::digest(data).to_vec()),
        _ => None,
    }
}

fn fields<'a>(h: &'a HeaderMap, names: &'a [&'a str]) -> impl Iterator<Item = &'a HeaderValue> + 'a {
    names.iter().flat_map(|n| h.get_all(*n))
}

/// Why the content isn't what its digests say, if it isn't (§5.4).
fn digest_mismatch(h: &HeaderMap, data: &[u8]) -> Option<&'static str> {
    let (mut given, mut checked) = (0, 0);
    for v in fields(h, &["content-digest", "repr-digest"]) {
        let Some(list) = v.to_str().ok().and_then(members) else { return Some("The digest can't be read") };
        for (algorithm, value) in list {
            given += 1;
            let Some(want) = digest(&algorithm, data) else { continue };
            let sent = value.strip_prefix(':').and_then(|v| v.strip_suffix(':')).and_then(|v| base64::engine::general_purpose::STANDARD.decode(v).ok());
            if sent.as_ref() != Some(&want) {
                return Some("The content doesn't match its digest");
            }
            checked += 1;
        }
    }
    (given > 0 && checked == 0).then_some("Give a sha-256 or sha-512 digest")
}

/// If-Match against a File's entity tag, its blob id (§5.1): strong
/// comparison (RFC 9110 13.1.1).
fn matches(h: &HeaderMap, blob: &str) -> bool {
    let mut given = h.get_all(header::IF_MATCH).iter().peekable();
    given.peek().is_none() || given.any(|v| v.to_str().is_ok_and(|v| v.split(',').any(|t| t.trim() == "*" || t.trim().strip_prefix('"').and_then(|t| t.strip_suffix('"')) == Some(blob))))
}

async fn write(AxState(state): AxState<State>, ConnectInfo(peer): ConnectInfo<SocketAddr>, cert: PeerCert, Path((account, node)): Path<(String, String)>, req: axum::extract::Request) -> Response {
    // No cookies: another site could send them along (`authenticate_access`).
    let signed_in = authenticate_access(&state, req.headers(), peer, &cert, false).await;
    let (me, level, reach) = match signed_in {
        Ok(a) => a,
        Err(r) => return r,
    };
    put(&state, me, level, reach, &account, &node, req).await.unwrap_or_else(|e| {
        tracing::error!("file write: {}: {}", e.0, e.1);
        refuse(StatusCode::INTERNAL_SERVER_ERROR, "Storage error.")
    })
}

async fn put(state: &State, me: Account, level: Access, reach: Reach, account: &str, node: &str, req: axum::extract::Request) -> Result<Response, MethodError> {
    let not_found = || Ok(refuse(StatusCode::NOT_FOUND, "There's no such file."));
    let forbidden = |why: &str| Ok(refuse(StatusCode::FORBIDDEN, why));
    if reach.files == Access::None {
        return forbidden("This app wasn't given access to files.");
    }
    let (owner, view) = if account == account_id(&me) {
        (me, None)
    } else {
        match shared::shared_account(state, &me, reach, account).await? {
            Some((owner, view)) if view.has_files() => (owner, Some(std::sync::Arc::new(view))),
            _ => return not_found(),
        }
    };
    let ctx = Ctx { state: state.clone(), account: owner, created: HashMap::new(), using: vec![], read_only: level == Access::Read, reach, view };
    let Some(p) = store::principal(state, &ctx.account).await? else { return not_found() };
    let sight = Sight::of(&ctx, &p).await?;
    let Some(n) = filenode::find(&ctx, &p, &sight, node).await? else { return not_found() };
    if n.collection || n.is_symlink() {
        return Ok(refuse(StatusCode::BAD_REQUEST, "Only a File has content."));
    }
    if ctx.read_only || reach.files < Access::Write || !sight.writes(&n.path) {
        return forbidden("You may only read this file.");
    }
    let patching = req.method() == axum::http::Method::PATCH;
    let h = req.headers().clone();
    // RFC 9110 14.5: a server that doesn't know partial PUT refuses it.
    if h.contains_key(header::CONTENT_RANGE) {
        return Ok(refuse(StatusCode::BAD_REQUEST, "Send the whole content."));
    }
    if h.get(header::CONTENT_ENCODING).is_some_and(|v| !v.as_bytes().eq_ignore_ascii_case(b"identity")) {
        return Ok(refuse(StatusCode::UNSUPPORTED_MEDIA_TYPE, "Send the content without a Content-Encoding."));
    }
    let media = match h.get(header::CONTENT_TYPE).map(|v| v.to_str()) {
        None => filenode::DEFAULT_TYPE.to_string(),
        Some(Ok(t)) if valid_content_type(t) => t.split(';').next().unwrap_or_default().trim().to_string(),
        Some(_) => return Ok(refuse(StatusCode::BAD_REQUEST, "That Content-Type isn't one.")),
    };
    if patching && !media.eq_ignore_ascii_case(DIFF) {
        let mut r = refuse(StatusCode::UNSUPPORTED_MEDIA_TYPE, "PATCH takes text/x-diff only.");
        r.headers_mut().insert(ACCEPT_PATCH, HeaderValue::from_static(DIFF));
        return Ok(r);
    }
    let changed = || Ok(refuse(StatusCode::PRECONDITION_FAILED, "The file has changed."));
    // It exists, so If-None-Match: * never holds.
    if h.contains_key(header::IF_NONE_MATCH) && h.get_all(header::IF_NONE_MATCH).iter().any(|v| v.to_str().is_ok_and(|v| v.split(',').any(|t| t.trim() == "*" || t.trim().trim_start_matches("W/").trim_matches('"') == filenode::blob_id(&n)))) {
        return changed();
    }
    if !matches(&h, &filenode::blob_id(&n)) {
        return changed();
    }
    let too_large = || Ok(refuse(StatusCode::PAYLOAD_TOO_LARGE, if patching { "That's too large to patch. Use PUT." } else { "The file is larger than the server takes." }));
    let max = state.settings().dav.max_resource_bytes.min(if patching { MAX_PATCHED } else { u64::MAX }) as usize;
    let Ok(body) = axum::body::to_bytes(req.into_body(), max).await else { return too_large() };
    if let Some(why) = digest_mismatch(&h, &body) {
        return Ok(refuse(StatusCode::BAD_REQUEST, why));
    }
    // One FileNode change at a time per person, as FileNode/set.
    let _turn = filenode::turn(&p).await;
    let mut paths = state.db.dav_aliases(p.id, &n.path).await?;
    paths.push(n.path.clone());
    if locks::all_locks(state, p.id).await.iter().any(|l| paths.iter().any(|x| locks::covers(l, x))) {
        return Ok(refuse(StatusCode::LOCKED, "It's locked by another app."));
    }
    let mut n = n;
    let mut tries = 0;
    let (resource, media, content, etag) = loop {
        let (media, content) = if patching {
            if n.size as u64 > max as u64 {
                return too_large();
            }
            let old = match crate::dav::read_blob(state, &n).await {
                Ok(old) => old,
                // Unless another write took it away just now, it's an error.
                Err(e) => match filenode::find(&ctx, &p, &sight, node).await? {
                    Some(x) if x.blob != n.blob && tries < TRIES => {
                        n = x;
                        tries += 1;
                        continue;
                    }
                    _ => return Err(e.into()),
                },
            };
            match unified_diff::apply(&old, &body, max) {
                Ok(new) => (n.ctype.clone(), Bytes::from(new)),
                Err(unified_diff::Failed::Malformed(why)) => return Ok(refuse(StatusCode::BAD_REQUEST, why)),
                Err(unified_diff::Failed::Conflict) => return Ok(refuse(StatusCode::CONFLICT, "The patch doesn't fit the file.")),
                Err(unified_diff::Failed::TooLarge) => return too_large(),
            }
        } else {
            (media.clone(), body.clone())
        };
        let now = crate::util::now() * 1000;
        let etag = crate::dav::etag_of(&content);
        // A patched file is still what the patch was applied to.
        let may = |x: &crate::dav::Node| matches(&h, &filenode::blob_id(x)) && (!patching || (x.blob == n.blob && x.ctype == n.ctype));
        match replace::file(state, &p, n.id, &media, &content, &may, &|n| filenode::props_written(n, now, &etag)).await? {
            replace::Outcome::Done(r) => break (r, media, content, etag),
            replace::Outcome::Changed if patching => {
                match filenode::find(&ctx, &p, &sight, node).await? {
                    Some(x) if !matches(&h, &filenode::blob_id(&x)) => return changed(),
                    Some(x) if tries < TRIES => n = x,
                    Some(_) => return Ok(refuse(StatusCode::CONFLICT, "The file keeps changing.")),
                    None => return not_found(),
                }
                tries += 1;
            }
            replace::Outcome::Changed => return changed(),
            replace::Outcome::Gone => return not_found(),
            replace::Outcome::OverQuota => return Ok(refuse(StatusCode::INSUFFICIENT_STORAGE, "Not enough storage.")),
        }
    };
    let blob = filenode::blob_id_of(resource, &etag);
    let mut out = json!({"blobId": blob, "size": content.len(), "mediaType": filenode::media_type_of(&media)});
    for v in fields(&h, &["want-repr-digest"]) {
        for (algorithm, weight) in v.to_str().ok().and_then(members).unwrap_or_default() {
            // RFC 9530 4: 0 is not wanted.
            if let Some(d) = digest(&algorithm, &content).filter(|_| weight != "0") {
                out[format!("digest:{algorithm}")] = json!(base64::engine::general_purpose::STANDARD.encode(d));
            }
        }
    }
    let mut r = Json(out).into_response();
    if let Ok(v) = HeaderValue::from_str(&format!("\"{blob}\"")) {
        r.headers_mut().insert(header::ETAG, v);
    }
    Ok(r)
}

#[cfg(test)]
#[path = "filenode_write_tests.rs"]
mod tests;
