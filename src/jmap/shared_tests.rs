//! Unit tests for src/jmap/shared.rs (the protocol is exercised in
//! tests/api_jmap.rs).
use super::*;

fn view(rights: &[(i64, &str)]) -> SharedView {
    SharedView::new(9, "ann@example.test", rights.iter().map(|(m, r)| (*m, r.to_string())).collect())
}

#[test]
fn rights_decide_what_is_listed_read_and_removed() {
    let v = view(&[(1, "lr"), (2, "l"), (3, "lrte"), (4, "r"), (5, "lte")]);
    // Without `l` a mailbox isn't shared at all.
    assert!(v.lists(1) && v.lists(2) && v.lists(3) && v.lists(5));
    assert!(!v.lists(4) && !v.can_read(4) && !v.lists(99));
    assert!(v.can_read(1) && !v.can_read(2) && v.can_read(3));
    assert!(!v.can_remove(1) && v.can_remove(3));
    // Removing what can't be read isn't offered.
    assert!(!v.can_remove(5));
    assert_eq!(v.readable(), [1, 3]);
    assert!(!v.read_only());
    assert!(view(&[(1, "lr")]).read_only());
    assert_eq!(v.prefix, "Shared/ann@example.test/");
}

fn mailbox(id: i64, name: &str, special: &str) -> Mailbox {
    Mailbox { id, account_id: 4, name: name.into(), uidvalidity: 1, uidnext: 1, modseq: 1, recent_uid: 0, special_use: special.into(), keywords: String::new() }
}

#[test]
fn rights_to_change_mailboxes_follow_what_is_inside() {
    let v = view(&[(1, "lrkx"), (2, "lrx"), (3, "lr"), (4, "lrkx"), (5, "lrkx"), (6, "lrx"), (8, "lrx")]);
    let boxes = [mailbox(1, "Work", ""), mailbox(2, "Work/A", ""), mailbox(3, "Workshop", ""), mailbox(4, "INBOX", ""), mailbox(5, "Sent", "\\Sent"), mailbox(6, "Old", ""), mailbox(7, "Old/Private", ""), mailbox(8, "Old/B", "")];
    let listed: Vec<Mailbox> = boxes.iter().filter(|m| v.lists(m.id)).cloned().collect();
    let on = |i: usize| {
        let r = v.my_rights(&boxes[i], &listed);
        assert_eq!(r["mayRename"], r["mayDelete"]);
        (r["mayCreateChild"] == true, r["mayRename"] == true)
    };
    assert_eq!(on(0), (true, true), "a name that only starts the same isn't inside");
    assert_eq!(on(1), (false, true));
    assert_eq!(on(2), (false, false));
    assert_eq!((on(3), on(4)), ((true, false), (true, false)), "Inbox and Sent stay the owner's");
    // Old has a mailbox inside that isn't shared: refused, and not told.
    assert!(!v.can_change(&boxes[5], &boxes));
    assert_eq!(on(5), (false, true));
    assert!(!view(&[(1, "lrx")]).read_only() && !view(&[(1, "lk")]).read_only());
}

#[test]
fn my_rights_say_what_jmap_allows() {
    let v = view(&[(1, "lrswipkxtea"), (2, "l"), (3, "lrs"), (4, "li"), (5, "lsw")]);
    let rights = |m: i64| v.my_rights(&mailbox(m, "Work", ""), &[mailbox(m, "Work", "")]);
    let r = rights(1);
    assert_eq!(r["mayReadItems"], true);
    assert_eq!(r["mayRemoveItems"], true);
    let on = |m: i64| rights(m).as_object().unwrap().iter().filter(|(_, b)| **b == json!(true)).map(|(k, _)| k.clone()).collect::<std::collections::BTreeSet<_>>();
    assert!(["mayAddItems", "maySetSeen", "maySetKeywords"].iter().all(|k| on(1).contains(*k)));
    assert_eq!(on(3).into_iter().collect::<Vec<_>>(), ["mayReadItems", "maySetSeen"]);
    assert_eq!(on(4).into_iter().collect::<Vec<_>>(), ["mayAddItems"]);
    assert!(on(5).is_empty(), "what can't be read can't be marked");
    assert!(!view(&[(1, "lrs")]).read_only() && !view(&[(1, "li")]).read_only() && view(&[(1, "lsw")]).read_only());
    for k in ["mayCreateChild", "mayRename", "mayDelete"] {
        assert_eq!(r[k], true, "{k}");
    }
    assert_eq!((&r["maySubmit"], &r["mayShare"]), (&json!(false), &json!(false)));
    assert_eq!(rights(2)["mayReadItems"], false);
}

#[test]
fn changes_out_of_sight_are_gone_or_unmentioned() {
    let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    let visible = |id: &str| matches!(id, "e1" | "e3");
    let (c, u, d) = filter_changes(s(&["e1", "e2"]), s(&["e3", "e4"]), s(&["e5"]), &visible);
    // Made out of sight: never mentioned. Changed out of sight: gone.
    assert_eq!(c, ["e1"]);
    assert_eq!(u, ["e3"]);
    assert_eq!(d, ["e5", "e4"]);
}

#[test]
fn shared_session_entries_are_not_personal() {
    let owner = ann();
    let me = Account { id: 9, ..ann() };
    let e = session_account(&me, &owner, &view(&[(1, "lr")]), &DavKinds::default(), 1000);
    assert_eq!(e["name"], "ann@example.test");
    assert_eq!(e["isPersonal"], false);
    assert_eq!(e["isReadOnly"], true);
    assert_eq!(e["accountCapabilities"][super::super::MAIL]["mayCreateTopLevelMailbox"], false);
    assert_eq!(e["accountCapabilities"][super::super::PRINCIPALS_OWNER], json!({"accountIdForPrincipal": "a9", "principalId": "P4"}));
    assert_eq!(e["accountCapabilities"].as_object().unwrap().len(), 2);
    // A standalone DAV account has no principal to name.
    let e = session_account(&me, &Account { id: -3, ..ann() }, &view(&[(1, "lr")]), &DavKinds::default(), 1000);
    assert!(e["accountCapabilities"].get(super::super::PRINCIPALS_OWNER).is_none());
}

fn ann() -> Account {
    Account {
        id: 4,
        email: "ann@example.test".into(),
        domain_id: 1,
        password_hash: String::new(),
        display_name: String::new(),
        role: "user".into(),
        quota_bytes: 0,
        used_bytes: 0,
        active: true,
        can_send_external: true,
        forward_to: String::new(),
        keep_copy: false,
        created_at: 0,
        last_login: None,
        oidc_sub: String::new(),
    }
}

#[test]
fn shared_calendars_and_address_books() {
    use crate::dav::share::Access;
    let grants: HashMap<i64, Access> = [(10, Access::Read), (11, Access::ReadWrite), (12, Access::FreeBusy)].into_iter().collect();
    let v = view(&[]).with_dav(7, grants);
    assert_eq!(v.me_principal, Some(7));
    assert!(v.has_dav() && !v.has_mail());
    assert_eq!(v.dav_access(10), Some(Access::Read));
    assert_eq!(v.dav_access(11), Some(Access::ReadWrite));
    // Free/busy-only grants aren't listed (as over CalDAV).
    assert_eq!(v.dav_access(12), None);
    assert_eq!(v.dav_access(99), None);
    // A read-write calendar lets something change; a read-only one doesn't.
    assert!(!v.read_only());
    let ro = view(&[]).with_dav(7, [(10, Access::Read)].into_iter().collect());
    assert!(ro.read_only());
    assert!(!view(&[]).has_dav());
    // A delegate who runs them has the account even with none in it.
    let mut runs = view(&[]).with_dav(7, HashMap::new()).managing(true);
    assert!(runs.has_dav() && !runs.read_only() && runs.dav_access(13).is_none());
    runs.add_calendar(13);
    assert_eq!(runs.dav_access(13), Some(Access::ReadWrite));
}

#[test]
fn which_methods_reach_shared_collections() {
    for m in ["Calendar/get", "CalendarEvent/set", "TaskList/changes", "Task/query", "AddressBook/set", "ContactCard/copy"] {
        assert!(is_dav_method(m), "{m}");
    }
    for m in ["CalendarEvent/parse", "Principal/get", "ParticipantIdentity/get", "ShareNotification/get", "CalendarEventNotification/get", "Mailbox/get"] {
        assert!(!is_dav_method(m), "{m}");
    }
}

#[test]
fn session_entries_offer_only_what_is_shared() {
    use crate::dav::share::Access;
    let owner = ann();
    let dav = view(&[]).with_dav(7, [(10, Access::Read)].into_iter().collect());
    let e = session_account(&owner, &owner, &dav, &DavKinds { calendars: true, tasks: false, books: false, files: false }, 1000);
    let caps = e["accountCapabilities"].as_object().unwrap();
    assert!(caps.contains_key(super::super::CALENDARS) && !caps.contains_key(super::super::MAIL) && !caps.contains_key(super::super::CONTACTS));
    assert_eq!(e["accountCapabilities"][super::super::CALENDARS]["mayCreateCalendar"], false);
    assert_eq!((e["isPersonal"].clone(), e["isReadOnly"].clone()), (json!(false), json!(true)));
    let both = view(&[(1, "lrte")]).with_dav(7, [(10, Access::Read)].into_iter().collect());
    let e = session_account(&owner, &owner, &both, &DavKinds { calendars: false, tasks: true, books: true, files: false }, 1000);
    let caps = e["accountCapabilities"].as_object().unwrap();
    assert!(caps.contains_key(super::super::MAIL) && caps.contains_key(super::super::TASKS) && caps.contains_key(super::super::CONTACTS));
    assert_eq!(e["isReadOnly"], false);
}

#[test]
fn push_names_only_what_moved_in_shared_accounts() {
    let m = |v: serde_json::Value| v.as_object().unwrap().clone();
    let old = m(json!({"a3": {"Calendar": "5.0", "CalendarEvent": "5.0"}, "a4": {"Email": "9"}}));
    let new = m(json!({"a3": {"Calendar": "5.1", "CalendarEvent": "5.0"}, "a4": {"Email": "9"}, "a-7": {"AddressBook": "2.0"}}));
    // One type moved in a3; a-7 is newly shared; a4 is as it was.
    assert_eq!(moved(&old, &new), m(json!({"a3": {"Calendar": "5.1"}, "a-7": {"AddressBook": "2.0"}})));
    assert!(moved(&new, &new).is_empty());
    // No longer shared: nothing to fetch, so nothing said.
    assert!(moved(&new, &m(json!({}))).is_empty());
}

#[test]
fn push_states_carry_shared_accounts() {
    // Nothing shared: a plain state, as before.
    assert_eq!(push_state_text(42, &Map::new()), "42");
    assert_eq!(push_state_of("42"), Some((42, None)));
    // Shared accounts ride along and come back as they were.
    let shared = json!({"a3": {"Calendar": "5.1", "CalendarEvent": "5.1"}, "a-7": {"AddressBook": "2.0"}}).as_object().unwrap().clone();
    let text = push_state_text(42, &shared);
    // Short: a client keeps an EventSource id of limited length.
    assert_eq!(text, "42~a-7:B=2.0;a3:CV=5.1");
    assert_eq!(push_state_of(&text), Some((42, Some(shared))));
    let mixed = json!({"a3": {"Mailbox": "9", "Email": "9", "Calendar": "5.1"}}).as_object().unwrap().clone();
    assert_eq!(push_state_text(1, &mixed), "1~a3:ME=9|C=5.1");
    assert_eq!(push_state_of("1~a3:ME=9|C=5.1"), Some((1, Some(mixed))));
    // What this server didn't give isn't taken.
    for bad in ["", "x", "42~", "42~a3", "42~a3:", "42~a3:Q=1", "42~a3:C=x", "42~b3:C=1", "42~a3:C=1;a3:V=1", "x~a3:C=1", "42~a3:C=1|"] {
        assert_eq!(push_state_of(bad), None, "{bad}");
    }
    assert_eq!(push_state_of(&format!("1~a3:C={}", "1".repeat(20_000))), None);
}
