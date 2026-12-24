//! Symbolic links among files (JMAP FileNode's SymLink,
//! draft-ietf-jmap-filenode-22 §3.1.5). The server keeps where one points
//! and never follows it, so it can't lead out of someone's files or in a
//! circle; apps that follow it only reach what they may reach anyway.
//!
//! WebDAV has no type for them: one shows as a small file whose content is
//! its target path and whose type is `inode/symlink`. It can be read,
//! moved, copied, locked and deleted like a file. PUT is refused: it would
//! make a file of it, and a FileNode's `@type` never changes.
use super::*;

/// `dav_nodes.kind` of a symbolic link.
pub const KIND: &str = "symlink";
pub const CONTENT_TYPE: &str = "inode/symlink";
/// The export entry (under `dav/`) listing the files that are links.
pub const MANIFEST: &str = ".symlinks.json";
const MAX_ELEMENTS: usize = 256;
const MAX_TARGET: usize = 4096;
/// The most links one manifest may name.
const MAX_IMPORTED: usize = 100_000;

impl Node {
    pub fn is_symlink(&self) -> bool {
        self.kind == KIND
    }
}

/// Why `target` can't be a link's target, if it can't.
pub fn refused(target: &[String]) -> Option<&'static str> {
    if target.is_empty() {
        return Some("A target has at least one element");
    }
    if target.len() > MAX_ELEMENTS || target.iter().map(|e| e.len() + 1).sum::<usize>() > MAX_TARGET {
        return Some("The target is too long");
    }
    // Only a first element may be empty: the path is from the root.
    if target.iter().enumerate().any(|(i, e)| (e.is_empty() && i > 0) || e == "." || e.contains('/') || e.chars().any(char::is_control)) {
        return Some("A target's elements are names, or \"..\"");
    }
    None
}

/// The link's content over WebDAV: its target joined with `/`, as in an
/// archive (§9.1).
pub fn content(target: &[String]) -> String {
    if target.len() == 1 && target[0].is_empty() {
        return "/".into();
    }
    target.join("/")
}

/// The target of content written by `content`.
pub fn target_of(content: &str) -> Vec<String> {
    if content == "/" {
        return vec![String::new()];
    }
    content.split('/').map(String::from).collect()
}

/// Put link `path`, in a folder that's there, with exactly `props` (which
/// hold its target too). Err(reason) as `store::put_file`.
pub async fn put(state: &State, p: &Principal, path: &str, target: &[String], props: &Map<String, Value>) -> Result<std::result::Result<Node, String>> {
    store::put_kind(state, p, path, KIND, CONTENT_TYPE, content(target).as_bytes(), props).await
}

/// Make links again of the files an export's manifest names (they came in
/// as files holding their target paths).
pub async fn import_manifest(state: &State, p: &Principal, data: &[u8]) -> Result<()> {
    let Ok(doc) = serde_json::from_slice::<Value>(data) else { return Ok(()) };
    if doc["version"].as_i64() != Some(1) {
        return Ok(());
    }
    for path in doc["paths"].as_array().into_iter().flatten().filter_map(Value::as_str).filter(|x| x.starts_with("files/")).take(MAX_IMPORTED) {
        let Some(n) = state.db.dav_node(p.id, path).await?.filter(|n| !n.collection && n.size <= MAX_TARGET as i64) else { continue };
        let Ok(text) = String::from_utf8(read_blob(state, &n).await?) else { continue };
        let target = target_of(&text);
        if refused(&target).is_none() {
            let mut props = n.props.clone();
            crate::jmap::filenode::set_target(&mut props, &target);
            // It fits: the file it was is as large.
            let _ = put(state, p, path, &target, &props).await?;
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "symlink_tests.rs"]
mod tests;
