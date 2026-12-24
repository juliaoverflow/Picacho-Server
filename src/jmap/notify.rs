//! JMAP notifications: CalendarEventNotification and TaskNotification
//! (changes someone else made in a calendar or task list shared with
//! them), and ShareNotification (RFC 9670 5: someone shared a calendar or
//! address book with you, or changed what you may do with it). Clients read
//! and destroy them; they're also dropped after 30 days.
use super::mail::{ids_arg, num_id, set_error, state_str, utc};
use super::{account_id, Ctx, MethodError};
use crate::db::Db;
use crate::state::State;
use anyhow::Result;
use serde_json::{json, Map, Value};
use sqlx::Row;

const KEEP_DAYS: i64 = 30;

impl Db {
    async fn notifications(&self, account_id: i64, kind: &str) -> Result<Vec<(i64, i64, Value)>> {
        let rows = sqlx::query("SELECT id, created_at, data FROM jmap_notifications WHERE account_id = $1 AND kind = $2 ORDER BY id")
            .bind(account_id)
            .bind(kind)
            .fetch_all(&self.pool)
            .await?;
        Ok(rows.iter().map(|r| (r.get(0), r.get(1), serde_json::from_str(&r.get::<String, _>(2)).unwrap_or(Value::Null))).collect())
    }

    async fn add_notification(&self, account_id: i64, kind: &str, data: &Value) -> Result<i64> {
        let _g = self.wl().await;
        let now = crate::util::now();
        sqlx::query("DELETE FROM jmap_notifications WHERE created_at < $1").bind(now - KEEP_DAYS * 86400).execute(&self.pool).await?;
        let r = sqlx::query("INSERT INTO jmap_notifications (account_id, kind, data, created_at) VALUES ($1, $2, $3, $4) RETURNING id")
            .bind(account_id)
            .bind(kind)
            .bind(data.to_string())
            .bind(now)
            .fetch_one(&self.pool)
            .await?;
        Ok(r.get(0))
    }

    async fn delete_notification(&self, account_id: i64, id: i64) -> Result<bool> {
        let _g = self.wl().await;
        let r = sqlx::query("DELETE FROM jmap_notifications WHERE account_id = $1 AND id = $2").bind(account_id).bind(id).execute(&self.pool).await?;
        Ok(r.rows_affected() > 0)
    }
}

/// Who made a change, as notifications name them.
pub fn changed_by(name: &str, email: &str, account: Option<i64>) -> Value {
    json!({"name": name, "email": email, "principalId": account.map(|a| format!("P{a}"))})
}

/// Record a notification for an account; it's announced as a change of
/// its type.
pub async fn add(state: &State, account_id: i64, kind: &str, data: Value) {
    match state.db.add_notification(account_id, kind, &data).await {
        Ok(id) => {
            let _ = state.db.log_jmap_change(account_id, kind, id, "c").await;
        }
        Err(e) => tracing::warn!("notification: {e:#}"),
    }
}

fn to_json(id: i64, created: i64, data: &Value) -> Value {
    let mut o: Map<String, Value> = data.as_object().cloned().unwrap_or_default();
    o.insert("id".into(), json!(format!("N{id}")));
    o.insert("created".into(), json!(utc(created)));
    Value::Object(o)
}

fn kind_of(name: &str) -> &str {
    name.split('/').next().unwrap_or("")
}

/// The notifications of `kind` the app may read. ShareNotification alone
/// tells of more than one kind of data.
async fn told(ctx: &Ctx, kind: &str) -> Result<Vec<(i64, i64, Value)>, MethodError> {
    let mut all = ctx.state.db.notifications(ctx.account.id, kind).await?;
    all.retain(|(_, _, data)| kind != "ShareNotification" || super::without_mail::tells_of(ctx.reach, data));
    Ok(all)
}

pub async fn get(ctx: &mut Ctx, name: &str, args: &Value) -> Result<Value, MethodError> {
    let all = told(ctx, kind_of(name)).await?;
    let ids = ids_arg(ctx, args)?;
    let (mut list, mut not_found) = (vec![], vec![]);
    match ids {
        None => list = all.iter().map(|(i, c, d)| to_json(*i, *c, d)).collect(),
        Some(ids) => {
            for id in ids {
                match num_id(&id, 'N').and_then(|n| all.iter().find(|x| x.0 == n)) {
                    Some((i, c, d)) => list.push(to_json(*i, *c, d)),
                    None => not_found.push(json!(id)),
                }
            }
        }
    }
    Ok(json!({"accountId": account_id(&ctx.account), "state": state_str(ctx).await?, "list": list, "notFound": not_found}))
}

/// Only destroy: notifications are made by the server.
pub async fn set(ctx: &mut Ctx, name: &str, args: &Value) -> Result<Value, MethodError> {
    let old = state_str(ctx).await?;
    let kind = kind_of(name).to_string();
    let all: Vec<i64> = told(ctx, &kind).await?.into_iter().map(|n| n.0).collect();
    let mut destroyed = vec![];
    let mut not_destroyed = Map::new();
    for id in args.get("destroy").and_then(|v| v.as_array()).into_iter().flatten().filter_map(|v| v.as_str()) {
        match num_id(id, 'N') {
            Some(n) if all.contains(&n) && ctx.state.db.delete_notification(ctx.account.id, n).await? => {
                let _ = ctx.state.db.log_jmap_change(ctx.account.id, &kind, n, "d").await;
                destroyed.push(json!(id));
            }
            _ => {
                not_destroyed.insert(id.into(), set_error("notFound", "No such notification"));
            }
        }
    }
    let mut not_created = Map::new();
    for (cid, _) in args.get("create").and_then(|v| v.as_object()).into_iter().flatten() {
        not_created.insert(cid.clone(), set_error("forbidden", "Notifications are made by the server"));
    }
    let mut not_updated = Map::new();
    for (id, _) in args.get("update").and_then(|v| v.as_object()).into_iter().flatten() {
        not_updated.insert(id.clone(), set_error("forbidden", "Notifications can't be changed"));
    }
    Ok(json!({"accountId": account_id(&ctx.account), "oldState": old, "newState": state_str(ctx).await?, "created": {}, "notCreated": not_created,
        "updated": {}, "notUpdated": not_updated, "destroyed": destroyed, "notDestroyed": not_destroyed}))
}

pub async fn changes(ctx: &mut Ctx, name: &str, args: &Value) -> Result<Value, MethodError> {
    let since_s = args.get("sinceState").and_then(|v| v.as_str()).ok_or_else(|| MethodError::invalid("sinceState is required"))?;
    let since: i64 = since_s.parse().map_err(|_| MethodError("cannotCalculateChanges", "Unknown state.".into()))?;
    let max = args.get("maxChanges").and_then(|v| v.as_i64()).unwrap_or(5000).clamp(1, 50_000);
    let Some((rows, new_state, more)) = ctx.state.db.changes_for(ctx.account.id, ctx.reach, kind_of(name), since, max).await? else {
        return Err(MethodError("cannotCalculateChanges", "State too old; fetch everything again.".into()));
    };
    let (mut created, mut destroyed) = (vec![], vec![]);
    for (id, op) in rows {
        let sid = format!("N{id}");
        if op == "d" {
            created.retain(|x| *x != sid);
            destroyed.push(sid);
        } else if !created.contains(&sid) {
            created.push(sid);
        }
    }
    if !ctx.reach.mail {
        let all: Vec<String> = told(ctx, kind_of(name)).await?.into_iter().map(|n| format!("N{}", n.0)).collect();
        created.retain(|id| all.contains(id));
    }
    Ok(json!({"accountId": account_id(&ctx.account), "oldState": since_s, "newState": new_state.to_string(), "hasMoreChanges": more,
        "created": created, "updated": [], "destroyed": destroyed}))
}

pub async fn query(ctx: &mut Ctx, name: &str, args: &Value) -> Result<Value, MethodError> {
    let all = told(ctx, kind_of(name)).await?;
    let f = args.get("filter").cloned().unwrap_or(Value::Null);
    let after = f.get("after").and_then(|v| v.as_str()).and_then(crate::time::parse_rfc3339).map(|d| d.timestamp());
    let before = f.get("before").and_then(|v| v.as_str()).and_then(crate::time::parse_rfc3339).map(|d| d.timestamp());
    let mut ids: Vec<String> = all.iter().filter(|(_, c, _)| after.is_none_or(|a| *c >= a) && before.is_none_or(|b| *c < b)).map(|(i, _, _)| format!("N{i}")).collect();
    ids.reverse();
    let total = ids.len();
    let position = args.get("position").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
    let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(1000) as usize;
    let page: Vec<String> = ids.into_iter().skip(position).take(limit).collect();
    Ok(json!({"accountId": account_id(&ctx.account), "queryState": state_str(ctx).await?, "canCalculateChanges": false, "position": position, "ids": page, "total": total}))
}
