use super::*;

fn obj(v: Value) -> Map<String, Value> {
    v.as_object().unwrap().clone()
}

#[test]
fn an_address_is_read_in_either_form() {
    for o in [json!({"calendarAddress": "mailto:Bob@Example.test"}), json!({"sendTo": {"imip": "MAILTO:bob@example.test"}}), json!({"name": "B", "calendarAddress": "mailto:bob@example.test", "sendTo": {"imip": "mailto:bob@example.test"}})] {
        assert_eq!(check_create(&obj(o)).unwrap().0, "bob@example.test");
    }
    for o in [
        json!({}),
        json!({"calendarAddress": null}),
        json!({"calendarAddress": "bob@example.test"}),
        json!({"calendarAddress": "https://example.test/bob"}),
        json!({"calendarAddress": "éééé"}),
        json!({"calendarAddress": "mailto:bob@example.test\r\nX: y"}),
        json!({"calendarAddress": "mailto:bob@example.test", "sendTo": {"imip": "mailto:eve@example.test"}}),
        json!({"sendTo": {"other": "https://x"}}),
        json!({"calendarAddress": "mailto:bob@example.test", "isDefault": true}),
        json!({"calendarAddress": "mailto:bob@example.test", "name": 3}),
        json!({"calendarAddress": "mailto:bob@example.test", "name": "a\nb"}),
        json!({"calendarAddress": "mailto:bob@example.test", "name": "x".repeat(MAX_NAME + 1)}),
    ] {
        assert!(check_create(&obj(o.clone())).is_err(), "{o}");
    }
}

#[test]
fn only_the_name_changes() {
    let i = Identity { address: "bob@example.test".into(), name: "Bob".into(), origin: Origin::Alias(4), is_default: false, removed: false };
    assert_eq!(check_update(&i, &obj(json!({"name": "Robert"}))), Ok(Some("Robert".into())));
    assert_eq!(check_update(&i, &obj(json!({"name": null}))), Ok(None));
    assert_eq!(check_update(&i, &obj(json!({"id": "pi5", "isDefault": false, "calendarAddress": "mailto:bob@example.test"}))), Ok(Some("Bob".into())));
    for p in [json!({"calendarAddress": "mailto:eve@example.test"}), json!({"isDefault": true}), json!({"sendTo/imip": "mailto:eve@example.test"}), json!({"color": "red"})] {
        assert!(check_update(&i, &obj(p.clone())).is_err(), "{p}");
    }
}
