use super::*;

#[test]
fn representation_applied_on_put_and_add_member_post() {
    let rep = "return=representation";
    assert!(preference_applied(rep, &Method::PUT, StatusCode::CREATED, true));
    assert!(preference_applied(rep, &Method::PUT, StatusCode::OK, true));
    // POST to add-member (RFC 5995) returns the stored resource too.
    assert!(preference_applied(rep, &Method::POST, StatusCode::CREATED, true));
    // No representation sent back: not applied.
    assert!(!preference_applied(rep, &Method::POST, StatusCode::CREATED, false));
    assert!(!preference_applied(rep, &Method::PUT, StatusCode::NO_CONTENT, false));
    // Failures aren't the resource, whatever headers they carry.
    assert!(!preference_applied(rep, &Method::POST, StatusCode::PRECONDITION_FAILED, true));
    assert!(!preference_applied(rep, &Method::DELETE, StatusCode::OK, true));
}

#[test]
fn other_preferences_unchanged() {
    let propfind = Method::from_bytes(b"PROPFIND").unwrap();
    assert!(preference_applied("return=minimal", &propfind, StatusCode::MULTI_STATUS, false));
    assert!(!preference_applied("return=minimal", &Method::POST, StatusCode::CREATED, true));
    assert!(preference_applied("depth-noroot", &propfind, StatusCode::MULTI_STATUS, false));
    assert!(!preference_applied("depth-noroot", &Method::POST, StatusCode::CREATED, true));
    assert!(!preference_applied("respond-async", &Method::PUT, StatusCode::CREATED, true));
}

#[test]
fn vary_prefer_on_add_member_post_only() {
    assert!(varies_on_prefer(&Method::PUT, false));
    assert!(varies_on_prefer(&Method::from_bytes(b"REPORT").unwrap(), false));
    assert!(varies_on_prefer(&Method::POST, true));
    assert!(!varies_on_prefer(&Method::POST, false));
    assert!(!varies_on_prefer(&Method::GET, false));
}
