//! Public links to folders (src/dav/links.rs, `dav.public_folder_links`):
//! `/s/<token>` lists the folder (`?path=/sub` one inside it), and
//! `/s/<token>/download` takes one file (`?path=/sub&files=a.pdf`) or a
//! folder as a zip, the addresses Nextcloud's folder links have.
//!
//! What a request names is looked up beneath the folder, segment by
//! segment, so there's no way out of it, and symbolic links are left out.
//! A zip holds the files as they are (not compressed), is made while it's
//! sent, one file in memory at a time from the budget downloads share, and
//! is refused past `MAX_ENTRIES` or `MAX_BYTES`.
use super::link_password::page;
use super::links::{busy, content_disposition, files_path, room, serve_file, text, too_many, Slot, BUDGET_WAIT, CHUNK, NOT_FOUND};
use super::*;
use crate::xml::escape;
use axum::http::Uri;
use std::net::IpAddr;
use std::time::Duration;

/// Names on one page of a listing.
const PAGE: i64 = 500;
/// The most files and folders one zip may hold.
const MAX_ENTRIES: i64 = 10_000;
/// The most bytes of files one zip may hold: below 4 GiB no part of it
/// needs ZIP64, which not every program reads.
const MAX_BYTES: i64 = 4_000_000_000;
/// How long a zip being sent waits for room for its next file.
const NEXT_WAIT: Duration = Duration::from_secs(600);

impl crate::db::Db {
    /// How much is beneath a folder: files and folders, and bytes.
    async fn dav_beneath(&self, principal: i64, path: &str) -> Result<(i64, i64)> {
        let r = sqlx::query("SELECT COUNT(*), CAST(COALESCE(SUM(size), 0) AS BIGINT) FROM dav_nodes WHERE principal_id = $1 AND path LIKE $2 ESCAPE '\\'")
            .bind(principal)
            .bind(format!("{}/%", like_escape(path)))
            .fetch_one(&self.pool)
            .await?;
        Ok((r.get(0), r.get(1)))
    }
}

/// The node path of `rel` beneath `folder`, or None when it can't be one.
fn beneath(folder: &str, rel: &str) -> Option<String> {
    Some(format!("{folder}{}", files_path(rel)?.strip_prefix("files")?))
}

fn query_of(parts: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new()).extend_pairs(parts).finish()
}

/// Answer a request to a link to `folder`.
pub async fn serve(state: &State, folder: &Node, token: &str, uri: &Uri, h: &HeaderMap, head: bool, ip: IpAddr) -> Result<Response> {
    let not_found = || Ok(text(StatusCode::NOT_FOUND, NOT_FOUND));
    if !state.settings().dav.public_folder_links {
        return not_found();
    }
    let given: std::collections::HashMap<String, String> = url::form_urlencoded::parse(uri.query().unwrap_or("").as_bytes()).take(16).map(|(k, v)| (k.into_owned(), v.into_owned())).collect();
    let of = |k: &str| given.get(k).map(String::as_str).unwrap_or("");
    let download = uri.path().trim_start_matches("/s/").contains('/');
    let Some(mut path) = beneath(&folder.path, of("path")) else { return not_found() };
    if download && !of("files").is_empty() {
        // One name: its own part of the path, not more of one.
        if of("files").contains('/') {
            return not_found();
        }
        let Some(p) = beneath(&path, of("files")) else { return not_found() };
        path = p;
    }
    let Some(n) = state.db.dav_node(folder.principal_id, &path).await?.filter(|n| !n.is_symlink()) else { return not_found() };
    match (n.collection, download) {
        (true, true) => zip(state, n, head, ip).await,
        (false, true) => serve_file(state, &n, h, head, ip).await,
        (true, false) => listing(state, folder, &n, token, of("after")).await,
        (false, false) => not_found(),
    }
}

async fn listing(state: &State, folder: &Node, n: &Node, token: &str, after: &str) -> Result<Response> {
    let after = if after.is_empty() || after.contains('/') { String::new() } else { format!("{}/{after}", n.path) };
    let mut kids = state.db.dav_children_page(n.principal_id, &n.path, &after, PAGE + 1).await?;
    let more = kids.len() as i64 > PAGE;
    kids.truncate(PAGE as usize);
    let last = kids.last().map(|k| k.name().to_string());
    kids.retain(|k| !k.is_symlink());
    kids.sort_by_key(|k| !k.collection);
    let rel = |path: &str| format!("/{}", path[folder.path.len()..].trim_start_matches('/'));
    let here = rel(&n.path);
    let base = format!("/s/{token}");
    let link = |href: String, name: &str| format!("<a href=\"{}\">{}</a>", escape(&href), escape(name));
    let mut body = format!("<h1>{}</h1>", escape(n.name()));
    if n.path != folder.path {
        body.push_str(&format!("<p>{}</p>", link(format!("{base}?{}", query_of(&[("path", &rel(&parent_of(&n.path)))])), "Up")));
    }
    if kids.is_empty() {
        body.push_str("<p>Nothing here.</p>");
    } else {
        body.push_str(&format!("<p>{}</p><table><tr><th>Name</th><th>Size</th></tr>", link(format!("{base}/download?{}", query_of(&[("path", &here)])), "Download all as zip")));
        for k in &kids {
            let row = if k.collection {
                (link(format!("{base}?{}", query_of(&[("path", &rel(&k.path))])), &format!("{}/", k.name())), String::new())
            } else {
                (link(format!("{base}/download?{}", query_of(&[("path", &here), ("files", k.name())])), k.name()), size_text(k.size))
            };
            body.push_str(&format!("<tr><td>{}</td><td>{}</td></tr>", row.0, row.1));
        }
        body.push_str("</table>");
    }
    if let Some(last) = last.filter(|_| more) {
        body.push_str(&format!("<p>{}</p>", link(format!("{base}?{}", query_of(&[("path", &here), ("after", &last)])), "More")));
    }
    Ok(page(StatusCode::OK, n.name(), &body))
}

fn size_text(n: i64) -> String {
    match n {
        ..1024 => format!("{n} B"),
        1024..1_048_576 => format!("{:.1} KB", n as f64 / 1024.0),
        1_048_576..1_073_741_824 => format!("{:.1} MB", n as f64 / 1_048_576.0),
        _ => format!("{:.1} GB", n as f64 / 1_073_741_824.0),
    }
}

/// The parts of a zip with stored entries (APPNOTE 4.3), whose sizes are
/// all known before each is written.
#[derive(Default)]
struct Zip {
    offset: u32,
    count: u16,
    central: Vec<u8>,
}

impl Zip {
    /// The header `data` goes after, or None when the zip would grow past
    /// what it can say.
    fn entry(&mut self, name: &str, data: &[u8], modified: i64) -> Option<Vec<u8>> {
        // Windows programs take a backslash for a folder's end.
        let name = name.replace('\\', "_");
        let mut crc = flate2::Crc::new();
        crc.update(data);
        let size = u32::try_from(data.len()).ok()?;
        let len = u16::try_from(name.len()).ok()?;
        let count = self.count.checked_add(1).filter(|c| *c < u16::MAX)?;
        let (time, date) = dos_time(modified);
        // Version 2.0, names in UTF-8 (bit 11), stored.
        let mut same = vec![];
        for v in [20u16, 1 << 11, 0, time, date] {
            same.extend(v.to_le_bytes());
        }
        for v in [crc.sum(), size, size] {
            same.extend(v.to_le_bytes());
        }
        same.extend(len.to_le_bytes());
        let header = [b"PK\x03\x04".as_slice(), &same, &[0, 0], name.as_bytes()].concat();
        let offset = self.offset.checked_add(u32::try_from(header.len()).ok()?)?.checked_add(size)?;
        // What's still to come must fit as well.
        offset.checked_add(u32::try_from(self.central.len() + 46 + name.len() + 22).ok()?)?;
        self.central.extend(b"PK\x01\x02");
        self.central.extend(20u16.to_le_bytes());
        self.central.extend(&same);
        // No extra field, comment, disk or internal attributes.
        self.central.extend([0; 8]);
        self.central.extend((if name.ends_with('/') { 0x10u32 } else { 0 }).to_le_bytes());
        self.central.extend(self.offset.to_le_bytes());
        self.central.extend(name.as_bytes());
        (self.offset, self.count) = (offset, count);
        Some(header)
    }

    fn finish(self) -> Vec<u8> {
        let mut out = self.central;
        let size = out.len() as u32;
        out.extend(b"PK\x05\x06\0\0\0\0");
        out.extend(self.count.to_le_bytes());
        out.extend(self.count.to_le_bytes());
        out.extend(size.to_le_bytes());
        out.extend(self.offset.to_le_bytes());
        out.extend([0, 0]);
        out
    }
}

/// MS-DOS time and date, which start in 1980.
fn dos_time(t: i64) -> (u16, u16) {
    let d = crate::time::Utc::from_timestamp(t).civil();
    if !(1980..=2107).contains(&d.year()) {
        return (0, 0x21);
    }
    (d.hour() as u16 * 2048 + d.minute() as u16 * 32 + d.second() as u16 / 2, (d.year() - 1980) as u16 * 512 + d.month() as u16 * 32 + d.day() as u16)
}

async fn zip(state: &State, folder: Node, head: bool, ip: IpAddr) -> Result<Response> {
    let (count, bytes) = state.db.dav_beneath(folder.principal_id, &folder.path).await?;
    if count > MAX_ENTRIES || bytes > MAX_BYTES {
        return Ok(text(StatusCode::PAYLOAD_TOO_LARGE, "This folder is too large to download at once. Take its files one by one.\n"));
    }
    let mut r = if head {
        Response::new(Body::empty())
    } else {
        let Some(slot) = Slot::take(ip) else { return Ok(too_many()) };
        // Room for the largest file: a busy server says so before it starts.
        let nodes: Vec<Node> = state.db.dav_subtree(folder.principal_id, &folder.path).await?.into_iter().filter(|n| n.path != folder.path && !n.is_symlink()).collect();
        let largest = nodes.iter().map(|n| n.size).max().unwrap_or(0).max(0) as u64;
        let Some(first) = room(largest, BUDGET_WAIT).await else { return Ok(busy()) };
        drop(first);
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        let state = state.clone();
        let top = folder.path.len() + 1;
        tokio::spawn(async move {
            let _slot = slot;
            let sent = async {
                let mut z = Zip::default();
                for n in nodes {
                    send_entry(&state, &mut z, &n, &n.path[top..], &tx).await?;
                }
                tx.send(Ok(Bytes::from(z.finish()))).await.map_err(|_| None)
            };
            // Gone clients (None) aren't told anything; others see the
            // download break off instead of a short zip that looks whole.
            let ended: Result<(), Option<anyhow::Error>> = sent.await;
            if let Err(Some(e)) = ended {
                tracing::warn!("dav folder link: {e:#}");
                let _ = tx.send(Err(std::io::Error::other("the zip couldn't be finished"))).await;
            }
        });
        Response::new(Body::from_stream(futures::stream::unfold(rx, |mut rx| async move { rx.recv().await.map(|x| (x, rx)) })))
    };
    let hd = r.headers_mut();
    hd.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/zip"));
    hd.insert(header::CONTENT_DISPOSITION, HeaderValue::from_str(&content_disposition(&format!("{}.zip", folder.name()))).unwrap_or(HeaderValue::from_static("attachment")));
    hd.insert(header::CACHE_CONTROL, HeaderValue::from_static("private, no-store"));
    hd.insert("content-security-policy", HeaderValue::from_static("sandbox; default-src 'none'"));
    hd.insert("x-robots-tag", HeaderValue::from_static("noindex, nofollow"));
    Ok(r)
}

type Pieces = tokio::sync::mpsc::Sender<std::io::Result<Bytes>>;

/// Send file or folder `n` as entry `name`. Err(None): the client went.
async fn send_entry(state: &State, z: &mut Zip, n: &Node, name: &str, tx: &Pieces) -> Result<(), Option<anyhow::Error>> {
    let full = || Some(anyhow::anyhow!("it grew past what a zip holds"));
    if n.collection {
        let header = z.entry(&format!("{name}/"), &[], n.updated_at).ok_or_else(full)?;
        return tx.send(Ok(Bytes::from(header))).await.map_err(|_| None);
    }
    let permit = tokio::select! {
        p = room(n.size.max(0) as u64, NEXT_WAIT) => p.ok_or_else(|| Some(anyhow::anyhow!("no room for the next file")))?,
        _ = tx.closed() => return Err(None),
    };
    // Deleted meanwhile: left out.
    let Some(data) = bind::content_of(state, n).await.map_err(Some)? else { return Ok(()) };
    let data = Bytes::from(data);
    let header = z.entry(name, &data, n.updated_at).ok_or_else(full)?;
    tx.send(Ok(Bytes::from(header))).await.map_err(|_| None)?;
    for at in (0..data.len()).step_by(CHUNK) {
        tx.send(Ok(data.slice(at..(at + CHUNK).min(data.len())))).await.map_err(|_| None)?;
    }
    drop(permit);
    Ok(())
}

#[cfg(test)]
#[path = "link_folder_tests.rs"]
mod tests;
