//! Unit tests for src/za_dav_shares.rs; requests are in tests/za_sharing.rs.
use super::*;

fn held(owner: i64) -> Arc<Shared> {
    let key = SharedKey { version: 1, sharee_version: 1, sealed: za::b64(&[1u8; 80]), public: za::b64(&[2u8; 32]), current: true };
    let c = Collection { section: "calendars".into(), writes: true, keys: vec![key] };
    Arc::new(Shared { owner, sharee: -8, collections: HashMap::from([(5, c)]), opened: Mutex::new(HashMap::new()) })
}

#[tokio::test]
async fn keys_are_held_in_one_request_only() {
    let folder = KeyRef::Folder("c5".into(), 1);
    assert!(key(-7, &folder).is_none() && !holds(-7));
    scoped(async {
        assert!(key(-7, &folder).is_none());
        SCOPE.with(|s| s.shared.set(held(-7)).is_ok().then_some(()).unwrap());
        assert!(holds(-7) && !holds(-8));
        // Someone else's keys are looked up as ever.
        assert!(key(-8, &folder).is_none());
        // Not in the background, nor in another request.
        assert!(!tokio::spawn(async { holds(-7) }).await.unwrap());
        assert!(!scoped(async { holds(-7) }).await);
    })
    .await;
    assert!(!holds(-7));
}

#[tokio::test]
async fn nothing_else_of_the_owners_opens() {
    scoped(async {
        SCOPE.with(|s| s.shared.set(held(-7)).is_ok().then_some(()).unwrap());
        for k in [KeyRef::Service(1), KeyRef::Folder("m5".into(), 1), KeyRef::Folder("c6".into(), 1), KeyRef::Folder("c5".into(), 2), KeyRef::Folder("c5".into(), 1)] {
            assert!(matches!(key(-7, &k), Some(None)), "{k:?}");
        }
        assert!(collections_in("calendars").is_empty(), "its key doesn't open");
    })
    .await;
}
