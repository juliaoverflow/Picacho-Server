//! Per-message annotations (ANNOTATE-EXPERIMENT-1, RFC 5257): entries such
//! as `/comment` or `/altsubject`, each with a private value (the signed-in
//! account's own) and a shared one. Private values are stored under the
//! account's id, shared ones under owner 0. COPY copies them; MOVE within
//! an account keeps the message, and so its annotations.
use super::lang::{say, Text};
use crate::db::Db;
use anyhow::Result;
use sqlx::Row;
use std::collections::HashMap;

/// (entry, private value, shared value) for one message.
pub type Entries = Vec<(String, Option<Vec<u8>>, Option<Vec<u8>>)>;

/// The longest value accepted (RFC 5257 leaves it to the server).
pub const MAX_VALUE: usize = 64 * 1024;
/// The most entries one message may have.
pub const MAX_ENTRIES: i64 = 64;

/// Entry names: `/` separated, no wildcards, empty components or `//`
/// (RFC 5257 3.2). `/flags` is reserved for flags and isn't stored.
pub fn valid_entry(e: &str) -> bool {
    e.starts_with('/')
        && e.len() > 1
        && e.len() <= 256
        && !e.ends_with('/')
        && !e.contains("//")
        && !e.contains(['*', '%'])
        && e.chars().all(|c| c.is_ascii() && !c.is_ascii_control())
        && !e.to_ascii_lowercase().starts_with("/flags")
}

impl Db {
    /// Annotations of these messages visible to `me` (private and shared).
    pub async fn annotations(&self, message_ids: &[i64], me: i64) -> Result<HashMap<i64, Entries>> {
        let mut out: HashMap<i64, Entries> = HashMap::new();
        for chunk in message_ids.chunks(500) {
            if chunk.is_empty() {
                continue;
            }
            let list = chunk.iter().map(|i| i.to_string()).collect::<Vec<_>>().join(",");
            let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
                "SELECT message_id, owner_id, entry, value FROM annotations WHERE message_id IN ({list}) AND owner_id IN (0, $1) ORDER BY entry"
            )))
            .bind(me)
            .fetch_all(&self.pool)
            .await?;
            for r in rows {
                let id: i64 = r.get(0);
                let owner: i64 = r.get(1);
                let entry: String = r.get(2);
                let value: Vec<u8> = r.get(3);
                let list = out.entry(id).or_default();
                let slot = match list.iter().position(|(e, _, _)| *e == entry) {
                    Some(p) => p,
                    None => {
                        list.push((entry, None, None));
                        list.len() - 1
                    }
                };
                if owner == 0 {
                    list[slot].2 = Some(value);
                } else {
                    list[slot].1 = Some(value);
                }
            }
        }
        Ok(out)
    }

    /// Set (or with `None` remove) one value: `owner` 0 for the shared one.
    pub async fn set_annotation(&self, message_id: i64, owner: i64, entry: &str, value: Option<&[u8]>) -> Result<()> {
        let _g = self.wl().await;
        match value {
            Some(v) => {
                sqlx::query(
                    "INSERT INTO annotations (message_id, owner_id, entry, value) VALUES ($1, $2, $3, $4)
                     ON CONFLICT (message_id, owner_id, entry) DO UPDATE SET value = excluded.value",
                )
                .bind(message_id)
                .bind(owner)
                .bind(entry)
                .bind(v.to_vec())
                .execute(&self.pool)
                .await?;
            }
            None => {
                sqlx::query("DELETE FROM annotations WHERE message_id = $1 AND owner_id = $2 AND entry = $3")
                    .bind(message_id)
                    .bind(owner)
                    .bind(entry)
                    .execute(&self.pool)
                    .await?;
            }
        }
        Ok(())
    }

    pub async fn annotation_count(&self, message_id: i64) -> Result<i64> {
        Ok(sqlx::query("SELECT COUNT(*) FROM annotations WHERE message_id = $1").bind(message_id).fetch_one(&self.pool).await?.get(0))
    }

    /// Copy annotations along with copied messages ((src uid, dst uid) pairs).
    pub async fn copy_annotations(&self, src: i64, dst: i64, pairs: &[(i64, i64)]) -> Result<()> {
        let _g = self.wl().await;
        for (s, d) in pairs {
            sqlx::query(
                "INSERT INTO annotations (message_id, owner_id, entry, value)
                 SELECT dm.id, a.owner_id, a.entry, a.value FROM annotations a
                 JOIN messages sm ON sm.id = a.message_id AND sm.mailbox_id = $1 AND sm.uid = $2
                 JOIN messages dm ON dm.mailbox_id = $3 AND dm.uid = $4
                 ON CONFLICT (message_id, owner_id, entry) DO NOTHING",
            )
            .bind(src)
            .bind(s)
            .bind(dst)
            .bind(d)
            .execute(&self.pool)
            .await?;
        }
        Ok(())
    }

    /// As `copy_annotations`, for copies into another person's account:
    /// only the shared values and `viewer`'s own private ones, not the
    /// private values of anyone else (the original's owner, say).
    pub async fn copy_annotations_for(&self, src: i64, dst: i64, pairs: &[(i64, i64)], viewer: i64) -> Result<()> {
        let _g = self.wl().await;
        for (s, d) in pairs {
            sqlx::query(
                "INSERT INTO annotations (message_id, owner_id, entry, value)
                 SELECT dm.id, a.owner_id, a.entry, a.value FROM annotations a
                 JOIN messages sm ON sm.id = a.message_id AND sm.mailbox_id = $1 AND sm.uid = $2
                 JOIN messages dm ON dm.mailbox_id = $3 AND dm.uid = $4
                 WHERE a.owner_id IN (0, $5)
                 ON CONFLICT (message_id, owner_id, entry) DO NOTHING",
            )
            .bind(src)
            .bind(s)
            .bind(dst)
            .bind(d)
            .bind(viewer)
            .execute(&self.pool)
            .await?;
        }
        Ok(())
    }

    /// Give messages a new mod-sequence (an annotation changed, RFC 5257
    /// with CONDSTORE). Returns it.
    pub async fn touch_messages(&self, mailbox_id: i64, uids: &[i64]) -> Result<i64> {
        let mut tx = self.begin().await?;
        let r = sqlx::query("UPDATE mailboxes SET modseq = modseq + 1 WHERE id = $1 RETURNING modseq").bind(mailbox_id).fetch_one(&mut *tx.tx).await?;
        let modseq: i64 = r.get(0);
        for chunk in uids.chunks(500) {
            let list = chunk.iter().map(|u| u.to_string()).collect::<Vec<_>>().join(",");
            sqlx::query(sqlx::AssertSqlSafe(format!("UPDATE messages SET modseq = $1 WHERE mailbox_id = $2 AND uid IN ({list})")))
                .bind(modseq)
                .bind(mailbox_id)
                .execute(&mut *tx.tx)
                .await?;
        }
        tx.commit().await?;
        Ok(modseq)
    }
}

/// The `ANNOTATION (entries) (attributes)` of a FETCH: entry patterns and
/// the attributes asked for.
#[derive(Debug, Clone, PartialEq)]
pub struct Request {
    pub entries: Vec<String>,
    pub attrs: Vec<String>,
}

pub fn parse_request(arg: &super::proto::Arg) -> Result<Request, Text> {
    use super::proto::Arg;
    let Arg::List(parts) = arg else { return Err("ANNOTATION needs (entries attributes)".into()) };
    let list = |a: Option<&Arg>| -> Vec<String> {
        match a {
            Some(Arg::List(l)) => l.iter().filter_map(|x| x.string()).collect(),
            Some(x) => x.string().into_iter().collect(),
            None => vec![],
        }
    };
    let entries = list(parts.first());
    let attrs: Vec<String> = list(parts.get(1)).into_iter().map(|a| a.to_ascii_lowercase()).collect();
    if entries.is_empty() || attrs.is_empty() || parts.len() != 2 {
        return Err("ANNOTATION needs (entries attributes)".into());
    }
    for a in &attrs {
        let base = a.trim_end_matches(".priv").trim_end_matches(".shared");
        if !matches!(base, "value" | "size" | "*" | "value.*" | "size.*") && !a.ends_with('*') {
            return Err(say!("Unknown annotation attribute {}", a));
        }
    }
    Ok(Request { entries, attrs })
}

/// `ANNOTATION (...)` for one message, as FETCH returns it.
pub fn format(req: &Request, entries: &Entries) -> String {
    let mut out = String::from("ANNOTATION (");
    let mut first = true;
    let wants = |attr: &str| req.attrs.iter().any(|a| super::list_match(a.as_bytes(), attr.as_bytes()) || (a == "value" && attr.starts_with("value.")) || (a == "size" && attr.starts_with("size.")));
    for (entry, p, sh) in entries {
        let lower = entry.to_ascii_lowercase();
        if !req.entries.iter().any(|pat| super::list_match(pat.to_ascii_lowercase().as_bytes(), lower.as_bytes())) {
            continue;
        }
        let mut attrs = String::new();
        let mut add = |name: &str, v: &Option<Vec<u8>>, size: bool| {
            if !attrs.is_empty() {
                attrs.push(' ');
            }
            attrs.push_str(&format!("\"{name}\" "));
            match (v, size) {
                (Some(v), true) => attrs.push_str(&format!("\"{}\"", v.len())),
                (Some(v), false) => crate::mime::imap_string(&mut attrs, v),
                (None, _) => attrs.push_str("NIL"),
            }
        };
        if wants("value.priv") {
            add("value.priv", p, false);
        }
        if wants("value.shared") {
            add("value.shared", sh, false);
        }
        if wants("size.priv") {
            add("size.priv", p, true);
        }
        if wants("size.shared") {
            add("size.shared", sh, true);
        }
        if attrs.is_empty() {
            continue;
        }
        if !first {
            out.push(' ');
        }
        first = false;
        crate::mime::imap_string(&mut out, entry.as_bytes());
        out.push_str(&format!(" ({attrs})"));
    }
    // Entries asked for by name that don't exist come back as NIL (RFC 5257 4.2).
    for pat in &req.entries {
        if pat.contains(['*', '%']) || entries.iter().any(|(e, _, _)| e.eq_ignore_ascii_case(pat)) {
            continue;
        }
        let mut attrs = vec![];
        for a in ["value.priv", "value.shared"] {
            if wants(a) {
                attrs.push(format!("\"{a}\" NIL"));
            }
        }
        if attrs.is_empty() {
            continue;
        }
        if !first {
            out.push(' ');
        }
        first = false;
        crate::mime::imap_string(&mut out, pat.as_bytes());
        out.push_str(&format!(" ({})", attrs.join(" ")));
    }
    out.push(')');
    out
}

/// One annotation change: (entry, attribute, value; `None` removes it).
pub type StoreEntry = (String, String, Option<Vec<u8>>);

/// `(entry (attr value ...) ...)` of STORE/APPEND: (entry, attribute, value).
pub fn parse_store(arg: &super::proto::Arg) -> Result<Vec<StoreEntry>, Text> {
    use super::proto::Arg;
    let Arg::List(items) = arg else { return Err("ANNOTATION needs a list".into()) };
    let mut out = vec![];
    if items.len() % 2 != 0 {
        return Err("ANNOTATION needs entry and attribute list pairs".into());
    }
    for pair in items.chunks(2) {
        let Some(entry) = pair[0].string() else { return Err("Invalid annotation entry".into()) };
        if !valid_entry(&entry) {
            return Err(say!("Invalid annotation entry {}", entry));
        }
        let Arg::List(attrs) = &pair[1] else { return Err("Invalid annotation attributes".into()) };
        if attrs.len() % 2 != 0 || attrs.is_empty() {
            return Err("Annotation attributes come in name and value pairs".into());
        }
        for kv in attrs.chunks(2) {
            let Some(name) = kv[0].string().map(|s| s.to_ascii_lowercase()) else { return Err("Invalid annotation attribute".into()) };
            if !matches!(name.as_str(), "value.priv" | "value.shared") {
                return Err(say!("Annotation attribute {} can't be set", name));
            }
            let value = if kv[1].is_nil() { None } else { kv[1].bytes() };
            if value.as_ref().is_some_and(|v| v.len() > MAX_VALUE) {
                return Err("[ANNOTATE TOOBIG] Annotation value too large".into());
            }
            out.push((entry.clone(), name, value));
        }
    }
    Ok(out)
}
