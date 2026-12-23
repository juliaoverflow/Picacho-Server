//! Masked email addresses (Fastmail's JMAP extension,
//! `https://www.fastmail.com/dev/maskedemail`): addresses made on demand,
//! one per site, that deliver to the account. Each is an alias here; its
//! state says what happens to mail: `pending` (made, not used yet) and
//! `enabled` deliver, `disabled` files it in Junk, `deleted` refuses it.
//! A pending address nobody wrote to goes after a day.
use super::mail::{ids_arg, num_id, set_error, state_str, utc};
use super::{account_id, Ctx, MethodError};
use crate::db::Db;
use anyhow::Result;
use serde_json::{json, Map, Value};
use sqlx::Row;

#[derive(Debug, Clone)]
pub struct Masked {
    pub id: i64,
    pub alias_id: i64,
    pub email: String,
    pub state: String,
    pub for_domain: String,
    pub description: String,
    pub created_by: String,
    pub url: String,
    pub created_at: i64,
    pub last_message_at: Option<i64>,
}

impl Db {
    pub async fn masked_emails(&self, account_id: i64) -> Result<Vec<Masked>> {
        let rows = sqlx::query(
            "SELECT m.id, m.alias_id, a.source, m.state, m.for_domain, m.description, m.created_by, m.url, m.created_at, m.last_message_at
             FROM masked_emails m JOIN aliases a ON a.id = m.alias_id WHERE m.account_id = $1 ORDER BY m.id",
        )
        .bind(account_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .iter()
            .map(|r| Masked {
                id: r.get(0),
                alias_id: r.get(1),
                email: r.get(2),
                state: r.get(3),
                for_domain: r.get(4),
                description: r.get(5),
                created_by: r.get(6),
                url: r.get(7),
                created_at: r.get(8),
                last_message_at: r.get(9),
            })
            .collect())
    }

    /// The masked address's state for an alias (None: not masked).
    pub async fn masked_state(&self, alias_id: i64) -> Result<Option<String>> {
        Ok(sqlx::query("SELECT state FROM masked_emails WHERE alias_id = $1").bind(alias_id).fetch_optional(&self.pool).await?.map(|r| r.get(0)))
    }

    /// Whether an address is a masked one, or a +tag of one: only its owner
    /// is told whose it is.
    pub async fn is_masked(&self, address: &str) -> Result<bool> {
        let address = address.to_ascii_lowercase();
        let base = crate::submit::untagged(&address).unwrap_or_else(|| address.clone());
        let r = sqlx::query("SELECT 1 FROM masked_emails m JOIN aliases a ON a.id = m.alias_id WHERE a.source IN ($1, $2) LIMIT 1").bind(address).bind(base).fetch_optional(&self.pool).await?;
        Ok(r.is_some())
    }

    /// The aliases that are masked addresses, by id.
    pub async fn masked_aliases(&self) -> Result<std::collections::HashSet<i64>> {
        Ok(sqlx::query("SELECT alias_id FROM masked_emails").fetch_all(&self.pool).await?.iter().map(|r| r.get(0)).collect())
    }

    /// A message came to a masked address: it's in use now.
    pub async fn masked_used(&self, alias_id: i64) -> Result<()> {
        let _g = self.wl().await;
        sqlx::query("UPDATE masked_emails SET last_message_at = $1, state = CASE WHEN state = 'pending' THEN 'enabled' ELSE state END WHERE alias_id = $2")
            .bind(crate::util::now())
            .bind(alias_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn masked_insert(&self, account_id: i64, alias_id: i64, state: &str, for_domain: &str, description: &str, created_by: &str, url: &str) -> Result<i64> {
        let _g = self.wl().await;
        let r = sqlx::query(
            "INSERT INTO masked_emails (account_id, alias_id, state, for_domain, description, created_by, url, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING id",
        )
        .bind(account_id)
        .bind(alias_id)
        .bind(state)
        .bind(for_domain)
        .bind(description)
        .bind(created_by)
        .bind(url)
        .bind(crate::util::now())
        .fetch_one(&self.pool)
        .await?;
        Ok(r.get(0))
    }

    async fn masked_update(&self, m: &Masked) -> Result<()> {
        let _g = self.wl().await;
        sqlx::query("UPDATE masked_emails SET state = $1, for_domain = $2, description = $3, url = $4 WHERE id = $5")
            .bind(&m.state)
            .bind(&m.for_domain)
            .bind(&m.description)
            .bind(&m.url)
            .bind(m.id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Pending addresses made more than a day ago and never written to.
    pub async fn masked_expire(&self) -> Result<Vec<i64>> {
        let rows = sqlx::query("SELECT alias_id FROM masked_emails WHERE state = 'pending' AND last_message_at IS NULL AND created_at < $1")
            .bind(crate::util::now() - 86400)
            .fetch_all(&self.pool)
            .await?;
        let ids: Vec<i64> = rows.iter().map(|r| r.get(0)).collect();
        let _g = self.wl().await;
        for a in &ids {
            sqlx::query("UPDATE masked_emails SET state = 'deleted' WHERE alias_id = $1").bind(a).execute(&self.pool).await?;
            sqlx::query("UPDATE aliases SET active = 0 WHERE id = $1").bind(a).execute(&self.pool).await?;
        }
        Ok(ids)
    }
}

fn to_json(m: &Masked) -> Value {
    json!({
        "id": format!("me{}", m.id),
        "email": m.email,
        "state": m.state,
        "forDomain": m.for_domain,
        "description": m.description,
        "createdBy": m.created_by,
        "url": if m.url.is_empty() { Value::Null } else { json!(m.url) },
        "createdAt": utc(m.created_at),
        "lastMessageAt": m.last_message_at.map(|t| json!(utc(t))).unwrap_or(Value::Null),
    })
}

const STATES: [&str; 4] = ["pending", "enabled", "disabled", "deleted"];

fn clean(s: Option<&Value>, max: usize) -> String {
    s.and_then(|v| v.as_str()).unwrap_or("").chars().filter(|c| !c.is_control()).take(max).collect()
}

pub async fn call(ctx: &mut Ctx, name: &str, args: &Value) -> Result<Vec<(String, Value)>, MethodError> {
    let all = ctx.state.db.masked_emails(ctx.account.id).await?;
    match name {
        "MaskedEmail/get" => {
            let ids = ids_arg(ctx, args)?;
            let (mut list, mut nf) = (vec![], vec![]);
            match ids {
                None => list = all.iter().map(to_json).collect(),
                Some(ids) => {
                    for id in ids {
                        match num_id(id.trim_start_matches('m'), 'e').and_then(|n| all.iter().find(|m| m.id == n)) {
                            Some(m) => list.push(to_json(m)),
                            None => nf.push(json!(id)),
                        }
                    }
                }
            }
            Ok(vec![(name.into(), json!({"accountId": account_id(&ctx.account), "state": state_str(ctx).await?, "list": list, "notFound": nf}))])
        }
        "MaskedEmail/set" => {
            if ctx.read_only {
                return Err(MethodError("forbidden", "This token has read-only access.".into()));
            }
            let old = state_str(ctx).await?;
            let (mut created, mut not_created) = (Map::new(), Map::new());
            let (mut updated, mut not_updated) = (Map::new(), Map::new());
            let (mut destroyed, mut not_destroyed) = (vec![], Map::new());
            let domain = crate::util::domain_of(&ctx.account.email).to_string();
            for (cid, o) in args.get("create").and_then(|v| v.as_object()).into_iter().flatten() {
                let state = o.get("state").and_then(|v| v.as_str()).unwrap_or("pending");
                if !STATES.contains(&state) || state == "deleted" {
                    not_created.insert(cid.clone(), set_error("invalidProperties", "state must be pending, enabled or disabled"));
                    continue;
                }
                let prefix: String = o.get("emailPrefix").and_then(|v| v.as_str()).unwrap_or("").to_ascii_lowercase();
                if prefix.len() > 64 || !prefix.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_') {
                    not_created.insert(cid.clone(), set_error("invalidProperties", "emailPrefix is up to 64 of a-z, 0-9 and _"));
                    continue;
                }
                // A random part keeps addresses unguessable.
                let mut email = String::new();
                for _ in 0..8 {
                    let r: String = crate::util::random_token().chars().filter(|c| c.is_ascii_alphanumeric()).take(8).collect::<String>().to_ascii_lowercase();
                    let local = if prefix.is_empty() { format!("m.{r}") } else { format!("{prefix}.{r}") };
                    let cand = format!("{local}@{domain}");
                    if ctx.state.db.alias_by_source(&cand).await?.is_none() && ctx.state.db.account_by_email(&cand).await?.is_none() {
                        email = cand;
                        break;
                    }
                }
                if email.is_empty() {
                    not_created.insert(cid.clone(), set_error("serverFail", "No free address was found"));
                    continue;
                }
                let alias = ctx.state.db.create_alias(&email, &ctx.account.email).await?;
                let id = ctx.state.db.masked_insert(ctx.account.id, alias, state, &clean(o.get("forDomain"), 255), &clean(o.get("description"), 255), &clean(o.get("createdBy"), 255), &clean(o.get("url"), 2048)).await?;
                let _ = ctx.state.db.log_jmap_change(ctx.account.id, "MaskedEmail", id, "c").await;
                let sid = format!("me{id}");
                ctx.created.insert(cid.clone(), sid.clone());
                created.insert(cid.clone(), json!({"id": sid, "email": email, "state": state, "createdAt": utc(crate::util::now())}));
            }
            for (id, patch) in args.get("update").and_then(|v| v.as_object()).into_iter().flatten() {
                let id = ctx.id(id);
                let Some(mut m) = num_id(id.trim_start_matches('m'), 'e').and_then(|n| all.iter().find(|m| m.id == n)).cloned() else {
                    not_updated.insert(id, set_error("notFound", "No such masked address"));
                    continue;
                };
                let mut bad = None;
                for (k, v) in patch.as_object().into_iter().flatten() {
                    match k.as_str() {
                        "state" => match v.as_str() {
                            Some(s) if STATES.contains(&s) && !(s == "pending" && m.state != "pending") => m.state = s.to_string(),
                            _ => bad = Some("Invalid state"),
                        },
                        "forDomain" => m.for_domain = clean(Some(v), 255),
                        "description" => m.description = clean(Some(v), 255),
                        "url" => m.url = clean(Some(v), 2048),
                        _ => bad = Some("That property can't be changed"),
                    }
                }
                if let Some(e) = bad {
                    not_updated.insert(id, set_error("invalidProperties", e));
                    continue;
                }
                ctx.state.db.masked_update(&m).await?;
                ctx.state.db.update_alias(m.alias_id, &ctx.account.email, m.state != "deleted").await?;
                let _ = ctx.state.db.log_jmap_change(ctx.account.id, "MaskedEmail", m.id, "u").await;
                updated.insert(id, Value::Null);
            }
            for id in args.get("destroy").and_then(|v| v.as_array()).into_iter().flatten().filter_map(|v| v.as_str()) {
                let id = ctx.id(id);
                // Destroying is deleting: the address is never given out again.
                match num_id(id.trim_start_matches('m'), 'e').and_then(|n| all.iter().find(|m| m.id == n)).cloned() {
                    Some(mut m) => {
                        m.state = "deleted".into();
                        ctx.state.db.masked_update(&m).await?;
                        ctx.state.db.update_alias(m.alias_id, &ctx.account.email, false).await?;
                        let _ = ctx.state.db.log_jmap_change(ctx.account.id, "MaskedEmail", m.id, "u").await;
                        destroyed.push(json!(id));
                    }
                    None => {
                        not_destroyed.insert(id, set_error("notFound", "No such masked address"));
                    }
                }
            }
            Ok(vec![(
                name.into(),
                json!({"accountId": account_id(&ctx.account), "oldState": old, "newState": state_str(ctx).await?, "created": created, "notCreated": not_created,
                    "updated": updated, "notUpdated": not_updated, "destroyed": destroyed, "notDestroyed": not_destroyed}),
            )])
        }
        _ => Err(MethodError("unknownMethod", format!("Unknown method {name}"))),
    }
}
