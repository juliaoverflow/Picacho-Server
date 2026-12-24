use super::*;

#[test]
fn notifications_have_addresses_of_their_own() {
    for id in [NoteId::Invite(7), NoteId::Reply(7)] {
        assert_eq!(target(&href_notification("bob@example.test", id)), Some(Target::Notifications("bob@example.test".into(), Some(id))));
    }
    for bad in ["7", "r7", "r.xml", ".xml", "rr7.xml", "x7.xml", "r7.xml.xml"] {
        assert_eq!(notification_id(bad), None, "{bad}");
    }
}
