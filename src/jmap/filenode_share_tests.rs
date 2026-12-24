//! Unit tests for src/jmap/filenode_share.rs: FileNodeRights as grants. End
//! to end: tests/file_sharing.rs.
use super::*;

fn of(v: Value) -> Result<Option<Access>, &'static str> {
    access_of(v.as_object().unwrap()).map_err(|e| e.0)
}

#[test]
fn rights_are_grants_or_refused() {
    let all = json!({"mayRead": true, "mayAddChildren": true, "mayRename": true, "mayDelete": true, "mayModifyContent": true, "mayShare": false});
    assert_eq!(of(all.clone()), Ok(Some(Access::ReadWrite)));
    assert_eq!(of(json!({"mayRead": true})), Ok(Some(Access::Read)));
    assert_eq!(of(json!({"mayRead": false, "mayDelete": false})), Ok(None));
    assert_eq!(of(json!({})), Ok(None));
    // More or fewer than asked for is never given (§3.1.2).
    assert_eq!(of(json!({"mayRead": true, "mayAddChildren": true})), Err("invalidProperties"));
    let mut no_read = all.clone();
    no_read["mayRead"] = json!(false);
    assert_eq!(of(no_read), Err("invalidProperties"));
    let mut share = all.clone();
    share["mayShare"] = json!(true);
    assert_eq!(of(share), Err("forbidden"));
    assert_eq!(of(json!({"mayRead": 1})), Err("invalidProperties"));
    assert_eq!(of(json!({"mayFly": true})), Err("invalidProperties"));
    for a in [Access::Read, Access::ReadWrite] {
        assert_eq!(of(file_share::jmap_rights(Some(a), false)), Ok(Some(a)));
    }
}
