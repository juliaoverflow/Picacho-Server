use super::*;

fn wanted(s: &str) -> Option<Wanted> {
    match Parser::new(format!(" ({s})").as_bytes()).args().unwrap().remove(0) {
        Arg::List(l) => Wanted::parse(&l),
        _ => unreachable!(),
    }
}

#[test]
fn ids_to_select_by() {
    assert_eq!(wanted("mailboxid m1 FUTURE x_-9 ACCOUNTID a2"), Some(Wanted { mailbox: Some("m1".into()), account: Some("a2".into()) }));
    assert_eq!(wanted(""), Some(Wanted::default()));
    for bad in ["MAILBOXID", "MAILBOXID m1 mailboxid m1", "MAILBOXID m.1", "FUTURE x.y", "MAILBOXID (m1)"] {
        assert_eq!(wanted(bad), None, "{bad}");
    }
}

#[test]
fn a_name_that_is_no_mailbox_has_no_ids() {
    assert_eq!(list_item(None), "\"OBJECTID\" ()");
    assert_eq!(list_item(Some((3, 4))), "\"OBJECTID\" (MAILBOXID m3 ACCOUNTID a4)");
}
