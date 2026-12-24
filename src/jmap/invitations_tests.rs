use super::*;

#[test]
fn changes_say_what_they_come_to() {
    let log = |ops: &[(i64, &str)]| ops.iter().map(|(i, o)| (*i, o.to_string())).collect::<Vec<_>>();
    // 1: new. 2: answered. 3: answered, then asked again (the same id).
    // 4: came and went. 5: from before there was a log, asked anew.
    let rows = log(&[(1, "c"), (2, "d"), (3, "d"), (3, "c"), (4, "c"), (4, "d"), (5, "u"), (1, "u")]);
    assert_eq!(sort_changes(rows, |id| [1, 3, 5].contains(&id)), (vec![1], vec![3, 5], vec![2]));
}

#[test]
fn answers_are_checked() {
    assert_eq!(read_answer(&json!({"accept": true})), Ok((true, String::new())));
    assert_eq!(read_answer(&json!({"accept": false, "comment": " No,\nthanks "})), Ok((false, "No,\nthanks".into())));
    assert!(read_answer(&json!({"accept": true, "comment": "é".repeat(MAX_COMMENT)})).is_ok());
    let long = "x".repeat(MAX_COMMENT + 1);
    for bad in [json!(true), json!({}), json!({"accept": "yes"}), json!({"accept": true, "comment": 1}), json!({"accept": true, "comment": "a\u{0}"}), json!({"accept": true, "comment": long}), json!({"accept": true, "rights": {}})] {
        assert_eq!(read_answer(&bad).unwrap_err()["type"], "invalidProperties", "{bad}");
    }
}
