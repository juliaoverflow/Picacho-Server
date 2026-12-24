//! JMAP REST (draft-ietf-jmap-rest-00): one method call a request, named in
//! the URL. And what a request logged, for clients that ask with the debug
//! capability (draft-ietf-jmap-portability-extensions-01 §2).
use super::*;
use crate::auth::Access;

const NOT_REQUEST: &str = "urn:ietf:params:jmap:error:notRequest";

/// `apiUrlRest`. The variables are arguments every call here takes.
pub fn url(base: &str) -> String {
    format!("{base}/jmap/rest/<methodCall>?using=<using>&accountId=<accountId>")
}

pub async fn post(
    AxState(state): AxState<State>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    cert: PeerCert,
    Path(method): Path<String>,
    Query(query): Query<HashMap<String, String>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (account, level, reach) = match authenticate_access(&state, &headers, peer, &cert, false).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    let body: Value = if body.is_empty() {
        json!({})
    } else {
        match serde_json::from_slice(&body) {
            Ok(v) => v,
            Err(e) => return problem(StatusCode::BAD_REQUEST, "urn:ietf:params:jmap:error:notJSON", &e.to_string()),
        }
    };
    let answer = match request(method.trim_end_matches('/'), &query, body) {
        Ok(req) => run(&state, account, level, reach, &req).await,
        Err(e) => Err(e),
    };
    match answer {
        Ok(out) => Json(out).into_response(),
        Err((kind, detail)) => problem(StatusCode::BAD_REQUEST, kind, &detail),
    }
}

/// The Request the URL and body make together: the body may leave out what
/// the URL says (§2).
fn request(method: &str, query: &HashMap<String, String>, mut body: Value) -> Result<Value, (&'static str, String)> {
    let Some(req) = body.as_object_mut() else { return Err((NOT_REQUEST, "The body isn't a Request object".into())) };
    let given = |k: &str| query.get(k).filter(|v| !v.is_empty());
    if !req.contains_key("using") {
        let using: Vec<&str> = given("using").map(|u| u.split(',').collect()).unwrap_or_default();
        req.insert("using".into(), json!(using));
    }
    let calls = req.entry("methodCalls").or_insert_with(|| json!([[method, {}, ""]]));
    let Some([call]) = calls.as_array_mut().map(Vec::as_mut_slice) else {
        return Err(("urn:ietf:params:jmap:error:limit", "One method call a request".into()));
    };
    if call[0].as_str() != Some(method) {
        return Err((NOT_REQUEST, format!("The URL names {method}, the body another method")));
    }
    if let (Some(args), Some(account)) = (call.get_mut(1).and_then(Value::as_object_mut), given("accountId")) {
        args.entry("accountId").or_insert_with(|| json!(account));
    }
    Ok(body)
}

/// `process`, with `logs` where the request names the debug capability.
/// They say nothing the answer to this sign-in doesn't: an error inside the
/// server is named by its reference in the server's own log.
pub async fn run(state: &State, account: Account, level: Access, reach: Reach, req: &Value) -> Result<Value, (&'static str, String)> {
    let debug = req["using"].as_array().is_some_and(|u| u.iter().any(|x| x.as_str() == Some(DEBUG)));
    let started = std::time::Instant::now();
    let mut out = process(state, account, level, reach, req).await?;
    if debug {
        let logs = logs(req, &out["methodResponses"], started.elapsed(), &crate::time::utc_date(crate::util::now()));
        out["logs"] = json!(logs);
    }
    Ok(out)
}

fn logs(req: &Value, responses: &Value, took: std::time::Duration, now: &str) -> Vec<Value> {
    let line = |level: &str, message: String| json!({"level": level, "message": message, "timestamp": now, "class": null, "file": null, "line": null});
    let none = vec![];
    let calls = req["methodCalls"].as_array().unwrap_or(&none);
    let mut out: Vec<Value> = responses
        .as_array()
        .unwrap_or(&none)
        .iter()
        .filter(|r| r[0] == "error")
        .map(|r| {
            let call = calls.iter().find(|c| c[2] == r[2]).and_then(|c| c[0].as_str()).unwrap_or("?");
            let kind = r[1]["type"].as_str().unwrap_or("?");
            let detail = r[1]["description"].as_str().map(|d| format!(": {d}")).unwrap_or_default();
            line(if kind == "serverFail" { "error" } else { "warning" }, format!("{call}: {kind}{detail}"))
        })
        .collect();
    out.push(line("debug", format!("{} method calls in {} ms", calls.len(), took.as_millis())));
    out
}

#[cfg(test)]
#[path = "call_tests.rs"]
mod tests;
