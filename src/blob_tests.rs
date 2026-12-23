//! Unit tests for src/blob.rs.
use super::*;

async fn store(change: impl FnOnce(&mut Config)) -> (BlobStore, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = Config::default();
    cfg.storage.data_dir = dir.path().to_path_buf();
    change(&mut cfg);
    let db = Db::connect(&cfg).await.unwrap();
    (BlobStore::new(&cfg, &db).unwrap(), dir)
}

fn messages() -> Vec<(&'static str, Vec<u8>)> {
    let long = format!("X-Long: {}\r\n", "y".repeat(70)).repeat(1000);
    let pdf = format!("{}\r\n", "QUJD".repeat(19)).repeat(2000);
    vec![
        ("plain", b"Subject: a\r\nTo: b\r\n\r\nbody\r\n\r\nmore".to_vec()),
        ("bare line feeds", b"Subject: a\nTo: b\n\nbody".to_vec()),
        ("no body", b"Subject: a\r\n".to_vec()),
        ("no header", b"\r\nbody".to_vec()),
        ("only text", b"no header here".to_vec()),
        ("looks like a manifest", b"\0PMSEG1\n\0Subject: a\r\n\r\nbody".to_vec()),
        ("long", format!("{long}\r\nbody").into_bytes()),
        ("long, no body", long.clone().into_bytes()),
        // The first read ends inside the empty line.
        ("cut", format!("X: {}\r\n\r\nbody", "z".repeat(HEADER_READ - 6)).into_bytes()),
        ("attachment", format!("{long}Content-Type: multipart/mixed; boundary=\"b\"\r\n\r\n--b\r\n\r\nhi\r\n--b\r\nContent-Type: application/pdf\r\nContent-Disposition: attachment\r\nContent-Transfer-Encoding: base64\r\n\r\n{pdf}\r\n--b--\r\n").into_bytes()),
    ]
}

#[tokio::test]
async fn a_header_is_the_messages_own_however_its_stored() {
    let split = |c: &mut Config| c.storage.attachments = Some(toml::from_str("kind = \"local\"\nthreshold_bytes = 4096").unwrap());
    for mode in ["local", "split", "encrypted", "encrypted and split", "database", "object"] {
        let (mut b, _dir) = store(|c| {
            if mode.contains("split") {
                split(c);
            }
            c.storage.encrypt = mode.contains("encrypted");
            if mode == "database" {
                c.storage.messages.kind = BlobKind::Database;
            }
        })
        .await;
        if mode == "object" {
            b.messages = Backend::Object { store: Arc::new(object_store::memory::InMemory::new()), prefix: "p".into(), desc: String::new() };
        }
        for (what, raw) in messages() {
            let key = b.put_message(&raw).await.unwrap();
            let want = &raw[..crate::submit::header_end(&raw)];
            assert_eq!(b.header(&key).await.unwrap(), want, "{mode}: {what}");
            b.get(&key).await.unwrap();
            assert_eq!(b.header(&key).await.unwrap(), want, "{mode}: {what}, cached");
        }
        assert!(b.header(&"0".repeat(64)).await.is_err(), "{mode}: missing");
    }
}

#[tokio::test]
async fn an_attachment_isnt_read_for_a_header() {
    for encrypt in [false, true] {
        let (b, dir) = store(|c| {
            c.storage.attachments = Some(toml::from_str("kind = \"local\"\nthreshold_bytes = 4096").unwrap());
            c.storage.encrypt = encrypt;
        })
        .await;
        let (_, raw) = messages().pop().unwrap();
        let key = b.put_message(&raw).await.unwrap();
        std::fs::remove_dir_all(dir.path().join("attachments")).unwrap();
        assert!(b.get(&key).await.is_err());
        assert_eq!(b.header(&key).await.unwrap(), &raw[..crate::submit::header_end(&raw)]);
    }
}

#[tokio::test]
async fn an_encrypted_message_that_was_changed_has_no_header() {
    let (b, dir) = store(|c| c.storage.encrypt = true).await;
    let key = b.put_message(b"Subject: a\r\n\r\nbody").await.unwrap();
    let path = Backend::local_path(&dir.path().join("messages"), &key);
    let mut data = std::fs::read(&path).unwrap();
    *data.last_mut().unwrap() ^= 1;
    std::fs::write(&path, data).unwrap();
    assert!(b.header(&key).await.is_err());
}
