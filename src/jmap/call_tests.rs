use super::*;

fn query(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
}

#[test]
fn the_url_fills_in_what_the_body_leaves_out() {
    let q = query(&[("using", "urn:a,urn:b"), ("accountId", "a1")]);
    let whole = json!({"using": ["urn:a", "urn:b"], "methodCalls": [["Mailbox/get", {"accountId": "a1"}, ""]]});
    assert_eq!(request("Mailbox/get", &q, json!({})).unwrap(), whole);
    let body = json!({"using": ["urn:c"], "methodCalls": [["Mailbox/get", {"accountId": "a2", "ids": []}, "0"]]});
    assert_eq!(request("Mailbox/get", &q, body.clone()).unwrap(), body);
    let r = request("Mailbox/get", &q, json!({"methodCalls": [["Mailbox/get", {"ids": []}, "0"]]})).unwrap();
    assert_eq!(r["methodCalls"][0], json!(["Mailbox/get", {"ids": [], "accountId": "a1"}, "0"]));
}

#[test]
fn a_request_is_one_call_of_the_urls_method() {
    let q = query(&[("accountId", "")]);
    for bad in [json!([]), json!({"methodCalls": []}), json!({"methodCalls": [["Core/echo", {}, "0"], ["Core/echo", {}, "1"]]}), json!({"methodCalls": [["Email/get", {}, "0"]]}), json!({"methodCalls": [1]})] {
        assert!(request("Core/echo", &q, bad.clone()).is_err(), "{bad}");
    }
    assert_eq!(request("Core/echo", &q, json!({})).unwrap()["methodCalls"], json!([["Core/echo", {}, ""]]));
}

#[test]
fn logs_name_the_calls_that_failed() {
    let req = json!({"methodCalls": [["Email/get", {}, "0"], ["Email/set", {}, "1"], ["Core/echo", {}, "2"]]});
    let responses = json!([["error", {"type": "invalidArguments", "description": "accountId is required"}, "0"], ["error", {"type": "serverFail"}, "1"], ["Core/echo", {}, "2"]]);
    let l = logs(&req, &responses, std::time::Duration::from_millis(4), "2026-01-01T00:00:00Z");
    let said: Vec<(&str, &str)> = l.iter().map(|x| (x["level"].as_str().unwrap(), x["message"].as_str().unwrap())).collect();
    assert_eq!(said, [("warning", "Email/get: invalidArguments: accountId is required"), ("error", "Email/set: serverFail"), ("debug", "3 method calls in 4 ms")]);
}
