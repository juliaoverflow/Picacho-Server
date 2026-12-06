//! Unit tests for folder keys in src/za.rs (ZERO-ACCESS.md 3); the routes
//! are exercised in tests/server_extras.rs.
use super::*;

fn keypair(seed: u8) -> ([u8; 32], [u8; 32]) {
    let (sk, pk) = <Kem as hpke::Kem>::derive_keypair(&[seed; 32]);
    (sk.to_bytes().as_slice().try_into().unwrap(), pk.to_bytes().as_slice().try_into().unwrap())
}

/// A folder record as an app makes it: its private half sealed to the
/// service key, its MAC made with the service private key.
fn folder_record(service_private: &[u8; 32], folder: &str, version: u64, private: &[u8; 32], public: &[u8; 32]) -> serde_json::Value {
    let service_public = public_of(service_private).unwrap();
    let sealed = seal(&service_public, private, FOLDER_INFO, &format!("folder:mail:{folder}:{version}")).unwrap();
    let mut r = serde_json::json!({"v": 1, "service": "mail", "folder": folder, "version": version, "pub": b64(public), "sealed": b64(&sealed), "created": 1});
    r["mac"] = b64(&folder_mac(service_private, &r).unwrap()).into();
    r
}

fn opened(c: RecordCheck) -> Option<Zeroizing<[u8; 32]>> {
    match c {
        RecordCheck::Opened(k) => Some(k),
        _ => None,
    }
}

fn forged(c: RecordCheck) -> bool {
    matches!(c, RecordCheck::Forged(_))
}

fn unopened(c: RecordCheck) -> bool {
    matches!(c, RecordCheck::Unopened)
}

#[test]
fn key_refs_round_trip_and_refuse_junk() {
    for k in [KeyRef::Service(0), KeyRef::Service(7), KeyRef::Folder("m12".into(), 3), KeyRef::Folder("inbox_2-x".into(), 1)] {
        assert_eq!(KeyRef::parse(&k.encode()), Some(k.clone()), "{k:?}");
    }
    for bad in ["", "x", "-1", "1.2.3", "m1.", ".3", "m1.x", "m:1.2", "m 1.2", "m1.+2", &format!("{}.1", "a".repeat(65))] {
        assert_eq!(KeyRef::parse(bad), None, "{bad}");
    }
}

#[test]
fn rows_name_their_key() {
    let row = row_for(5, &KeyRef::Folder("m9".into(), 2), "EK", "IDX");
    assert_eq!(row, "za1:5:m9.2:EK:IDX");
    assert_eq!(row_parts(&row), Some((KeyRef::Folder("m9".into(), 2), "EK".into(), "IDX".into())));
    // Rows from before folder keys read as service-key rows.
    assert_eq!(row_parts("za1:5:3:EK:IDX"), Some((KeyRef::Service(3), "EK".into(), "IDX".into())));
    assert_eq!(row_parts("za1:5:m9.x:EK:IDX"), None);
}

#[test]
fn blob_headers_carry_the_key_and_refuse_truncation() {
    let ek = [7u8; 80];
    let file = encrypt_file(&[1u8; 32], "original", b"hello");
    for key in [KeyRef::Service(4), KeyRef::Folder("m31".into(), 2)] {
        let blob = blob_for(&key, &ek, &file).unwrap();
        let magic: &[u8] = if key.folder().is_some() { b"PZM2" } else { b"PZM1" };
        assert_eq!(&blob[..4], magic);
        let (k, e, f) = split_blob(&blob).unwrap();
        assert_eq!((k, e, f), (key.clone(), &ek[..], &file[..]));
        // Every cut-short header is refused, never read past its end.
        for n in 0..(blob.len() - file.len()) {
            assert!(split_blob(&blob[..n]).is_err(), "{key:?} cut at {n}");
        }
        // Rekeyed to another key: the same file under a new header.
        let other = KeyRef::Folder("m1".into(), 9);
        let rekeyed = rekey_blob(&blob, &other, &[8u8; 80]).unwrap();
        assert_eq!(split_blob(&rekeyed).unwrap(), (other, &[8u8; 80][..], &file[..]));
    }
    // Versions past u32, sealed keys out of bounds and bad folder names are refused.
    assert!(blob_for(&KeyRef::Service(MAX_VERSION + 1), &ek, &file).is_err());
    assert!(blob_for(&KeyRef::Service(1), &[0u8; 10], &file).is_err());
    assert!(blob_for(&KeyRef::Service(1), &vec![0u8; MAX_EK + 1], &file).is_err());
    assert!(blob_for(&KeyRef::Folder("a:b".into(), 1), &ek, &file).is_err());
    let mut bad = blob_for(&KeyRef::Folder("m1".into(), 1), &ek, &file).unwrap();
    bad[9] = b':';
    assert!(split_blob(&bad).is_err());
}

#[test]
fn folder_sealed_messages_open_with_the_folder_key_from_its_record() {
    const ACC: i64 = 7_101;
    let (sk, _) = keypair(1);
    let (fsk, fpk) = keypair(2);
    let to = SealKey { key: KeyRef::Folder("m4".into(), 1), public: fpk };
    let raw = b"From: a@example.com\r\nSubject: Folder sealed\r\n\r\nbody\r\n";
    let s = seal_message(ACC, &to, raw, &crate::mime::summarize(raw)).unwrap();
    assert!(s.row.starts_with(&format!("za1:{ACC}:m4.1:")));
    assert_eq!(&s.blob[..4], b"PZM2");
    // The service key alone doesn't open it.
    UNLOCKED.lock().insert(ACC, Unlocked { keys: HashMap::from([(1, Zeroizing::new(sk))]), sessions: 1, ..Unlocked::new() });
    assert!(open_blob(&s.blob_key, &s.blob).is_err());
    // The folder key, opened from its record with the service key, does.
    let record = folder_record(&sk, "m4", 1, &fsk, &fpk);
    let service = HashMap::from([(1u64, Zeroizing::new(sk))]);
    let key = opened(check_record(&service, "m4", 1, &record)).unwrap();
    assert_eq!(*key, fsk);
    UNLOCKED.lock().get_mut(&ACC).unwrap().folders.insert(("m4".into(), 1), key);
    assert_eq!(open_blob(&s.blob_key, &s.blob).unwrap(), raw);
    let mut row = MessageRow { id: 1, uid: 1, blob: s.blob_key.clone(), size: 0, internal_date: 0, flags: String::new(), envelope: s.row.clone(), bodystructure: String::new(), body: String::new(), modseq: 1, meta: String::new(), msgid: String::new(), thread_id: 0, mailbox_id: 1, saved_at: 0 };
    open_row(&mut row);
    assert!(row.envelope.contains("Folder sealed"));
    UNLOCKED.lock().remove(&ACC);
}

#[test]
fn folder_records_open_only_when_their_pub_and_mac_check_out() {
    let (sk, _) = keypair(3);
    let (fsk, fpk) = keypair(4);
    let (_, other) = keypair(5);
    let service = HashMap::from([(2u64, Zeroizing::new(sk))]);
    let good = folder_record(&sk, "m1", 1, &fsk, &fpk);
    assert!(opened(check_record(&service, "m1", 1, &good)).is_some());
    // A record claiming another public key than its sealed private half.
    assert!(forged(check_record(&service, "m1", 1, &folder_record(&sk, "m1", 1, &fsk, &other))));
    // Any field changed after its MAC was made, a field added, or a wrong MAC.
    for (k, v) in [("created", serde_json::json!(2)), ("v", serde_json::json!(2)), ("extra", serde_json::json!("x")), ("mac", serde_json::json!(b64(&[0u8; 32])))] {
        let mut r = good.clone();
        r[k] = v;
        assert!(forged(check_record(&service, "m1", 1, &r)), "{k}");
    }
    let mut r = good.clone();
    r.as_object_mut().unwrap().remove("mac");
    assert!(forged(check_record(&service, "m1", 1, &r)));
    // A MAC made with another service key.
    let (sk_other, _) = keypair(6);
    let mut r = good.clone();
    r["mac"] = b64(&folder_mac(&sk_other, &good).unwrap()).into();
    assert!(forged(check_record(&service, "m1", 1, &r)));
    // Sealed for another folder or version (the AAD binds them): not opened.
    assert!(unopened(check_record(&service, "m2", 1, &good)));
    assert!(unopened(check_record(&service, "m1", 2, &good)));
    // Sealed to a service key this session doesn't hold: not opened, not refused.
    assert!(unopened(check_record(&service, "m1", 1, &folder_record(&sk_other, "m1", 1, &fsk, &fpk))));
    // Made under an older service key that is still held: opened.
    let both = HashMap::from([(2u64, Zeroizing::new(sk)), (1u64, Zeroizing::new(sk_other))]);
    assert!(opened(check_record(&both, "m1", 1, &folder_record(&sk_other, "m1", 1, &fsk, &fpk))).is_some());
}

#[test]
fn canonical_json_is_za_js_s() {
    let v = serde_json::json!({"b": [1, {"d": true, "c": null}], "a": "x\"y", "é": 1, "z": 2});
    assert_eq!(canonical(&v).unwrap(), r#"{"a":"x\"y","b":[1,{"c":null,"d":true}],"z":2,"é":1}"#);
    assert!(canonical(&serde_json::json!({"f": 1.5})).is_none());
    let mut deep = serde_json::json!(1);
    for _ in 0..40 {
        deep = serde_json::json!([deep]);
    }
    assert!(canonical(&deep).is_none());
    // The MAC covers everything but itself, in any key order.
    let (sk, _) = keypair(13);
    let a: serde_json::Value = serde_json::from_str(r#"{"v":1,"folder":"m1","mac":"x"}"#).unwrap();
    let b: serde_json::Value = serde_json::from_str(r#"{"folder":"m1","v":1}"#).unwrap();
    assert_eq!(folder_mac(&sk, &a), folder_mac(&sk, &b));
    assert!(folder_mac(&sk, &serde_json::json!([1])).is_none());
}

#[test]
fn dav_objects_seal_to_folder_keys_and_reseal() {
    const ACC: i64 = 7_104;
    let (sk, pk) = keypair(14);
    let (fsk, fpk) = keypair(15);
    let service = SealKey { key: KeyRef::Service(2), public: pk };
    let folder = SealKey { key: KeyRef::Folder("c9".into(), 1), public: fpk };
    let ics = b"BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:u1\r\nSUMMARY:Folder sealed event\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
    let sealed = seal_dav(&folder, ics).unwrap();
    assert_eq!(&sealed[..4], b"PZD2");
    assert!(is_sealed_dav(&sealed));
    assert_eq!(dav_key_ref(&sealed).unwrap(), folder.key);
    assert!(!sealed.windows(6).any(|w| w == b"Folder"));
    // Every cut-short header is refused.
    let (_, id, _, file) = split_dav(&sealed).unwrap();
    for n in 0..(sealed.len() - file.len()) {
        assert!(split_dav(&sealed[..n]).is_err(), "cut at {n}");
    }
    // Locked, or with the service key only: closed.
    assert!(open_dav(ACC, &sealed).is_err());
    UNLOCKED.lock().insert(ACC, Unlocked { keys: HashMap::from([(2, Zeroizing::new(sk))]), sessions: 1, ..Unlocked::new() });
    assert!(open_dav(ACC, &sealed).is_err());
    // A reseal needs the key it's sealed to.
    assert_eq!(rekey_dav(ACC, &sealed, &service).unwrap(), None);
    UNLOCKED.lock().get_mut(&ACC).unwrap().folders.insert(("c9".into(), 1), Zeroizing::new(fsk));
    assert_eq!(open_dav(ACC, &sealed).unwrap(), ics);
    // Resealed to the service key: PZD1, the same id and file, opens with the service key.
    let moved = rekey_dav(ACC, &sealed, &service).unwrap().unwrap();
    assert_eq!(&moved[..4], b"PZD1");
    let (k, id2, _, file2) = split_dav(&moved).unwrap();
    assert_eq!((k, id2, file2), (service.key.clone(), id, file));
    UNLOCKED.lock().get_mut(&ACC).unwrap().folders.clear();
    assert_eq!(open_dav(ACC, &moved).unwrap(), ics);
    // Already sealed to the target: nothing to do.
    assert_eq!(rekey_dav(ACC, &moved, &service).unwrap(), None);
    // Objects sealed before folder keys (PZD1) read as before.
    let old = seal_dav(&service, ics).unwrap();
    assert_eq!(&old[..4], b"PZD1");
    assert_eq!(open_dav(ACC, &old).unwrap(), ics);
    // A bad folder name in a PZD2 header is refused.
    let mut bad = sealed.clone();
    bad[9] = b'/';
    assert!(!is_sealed_dav(&bad));
    UNLOCKED.lock().remove(&ACC);
}

#[test]
fn folder_names_say_what_they_key() {
    assert_eq!(folder_scope("m12"), Some(Scope::Mailbox(12)));
    assert_eq!(folder_scope("c7"), Some(Scope::Collection(7)));
    for f in ["inbox", "m", "c", "mx", "c1x", "m-1"] {
        assert_eq!(folder_scope(f), None, "{f}");
    }
    assert!(is_collection_folder("c3") && !is_collection_folder("m3") && !is_collection_folder("c") && !is_collection_folder("cal"));
}

#[test]
fn challenges_open_with_the_service_key_and_prove_one_folder_key() {
    const ACC: i64 = 7_102;
    let (sk, pk) = keypair(7);
    let mail = MailKey { version: 3, public: pk, mode: "private".into() };
    let now = 1_800_000_000;
    let (sealed, expires) = folder_challenge(ACC, "m8", 1, &mail, now).unwrap();
    assert_eq!(expires, now + CHALLENGE_TTL);
    let label = challenge_label(ACC, "m8", 1, 3, expires);
    let nonce = open(&sk, &sealed, CHALLENGE_INFO, &label).unwrap();
    let proof = format!("{expires}.{}", b64(&nonce));
    assert!(check_folder_proof(ACC, "m8", 1, 3, &proof, now));
    assert!(check_folder_proof(ACC, "m8", 1, 3, &proof, expires));
    // Another account, folder, version, service version; expired; tampered.
    assert!(!check_folder_proof(ACC + 1, "m8", 1, 3, &proof, now));
    assert!(!check_folder_proof(ACC, "m9", 1, 3, &proof, now));
    assert!(!check_folder_proof(ACC, "m8", 2, 3, &proof, now));
    assert!(!check_folder_proof(ACC, "m8", 1, 4, &proof, now));
    assert!(!check_folder_proof(ACC, "m8", 1, 3, &proof, expires + 1));
    assert!(!check_folder_proof(ACC, "m8", 1, 3, &format!("{}.{}", expires + 1, b64(&nonce)), now));
    let mut flipped = nonce.to_vec();
    flipped[0] ^= 1;
    for p in [format!("{expires}.{}", b64(&flipped)), format!("{expires}."), "junk".into(), format!("x.{}", b64(&nonce)), String::new()] {
        assert!(!check_folder_proof(ACC, "m8", 1, 3, &p, now), "{p}");
    }
    // A proof dated far ahead (longer than a challenge lives) is refused.
    assert!(!check_folder_proof(ACC, "m8", 1, 3, &format!("{}.{}", now + CHALLENGE_TTL + 1, b64(&nonce)), now));
}

#[test]
fn folder_records_are_checked_before_they_are_kept() {
    let (sk, _) = keypair(8);
    let (fsk, fpk) = keypair(9);
    let good = folder_record(&sk, "m3", 2, &fsk, &fpk);
    assert_eq!(check_folder_record("m3", 2, &good), Ok(fpk));
    // Path and record must agree; versions within u32; names as folder names.
    assert!(check_folder_record("m4", 2, &good).is_err());
    assert!(check_folder_record("m3", 3, &good).is_err());
    assert!(check_folder_record("m3", 0, &good).is_err());
    assert!(check_folder_record("m3", MAX_VERSION + 1, &good).is_err());
    assert!(check_folder_record("m/3", 2, &good).is_err());
    let with = |k: &str, v: serde_json::Value| {
        let mut r = good.clone();
        r[k] = v;
        r
    };
    for r in [
        with("service", "photos".into()),
        with("pub", "short".into()),
        with("pub", b64(&[1u8; 31]).into()),
        with("sealed", b64(&[1u8; 20]).into()),
        with("sealed", b64(&[1u8; 600]).into()),
        with("mac", "".into()),
        with("mac", "!!".into()),
        with("pub", serde_json::Value::Null),
    ] {
        assert!(check_folder_record("m3", 2, &r).is_err(), "{r}");
    }
    // The all-zero point can't be sealed to.
    assert!(check_folder_record("m3", 2, &with("pub", b64(&[0u8; 32]).into())).is_err());
}

#[test]
fn reseal_requests_are_bounded() {
    let mut p = Pending::default();
    assert!(p.is_empty());
    p.add(Scope::Mailbox(1));
    p.add(Scope::Mailbox(1));
    p.add(Scope::Mailbox(2));
    p.add(Scope::Collection(2));
    assert!(!p.all && p.boxes.len() == 2 && p.colls.len() == 1 && !p.is_empty());
    // Past PENDING_BOXES mailboxes and collections, the next pass covers everything.
    for m in 0..PENDING_BOXES as i64 + 5 {
        p.add(if m % 2 == 0 { Scope::Mailbox(m) } else { Scope::Collection(m) });
    }
    assert!(p.all && p.boxes.is_empty() && p.colls.is_empty());
    let mut p = Pending::default();
    p.add(Scope::Collection(3));
    p.add(Scope::All);
    assert!(p.all && p.colls.is_empty());
    p.add(Scope::Mailbox(4));
    assert!(p.all && p.boxes.is_empty());
}

/// Prints `tests/fixtures/za-folder-vectors.json` of the Picacho app: what
/// this server seals to folder keys (a message and a calendar object),
/// folder records made as the app makes them with this server's MAC, and a
/// registration challenge, all with its own functions. The app opens them.
/// `cargo test --lib za::za_tests::write_folder_vectors -- --ignored --nocapture`
#[test]
#[ignore = "prints a fixture for the Picacho app"]
fn write_folder_vectors() {
    let (sk, pk) = keypair(41);
    let (msk, mpk) = keypair(42);
    let (csk, cpk) = keypair(43);
    let mut records = serde_json::Map::new();
    for (name, version, private, public) in [("m7", 2u64, &msk, &mpk), ("c9", 1, &csk, &cpk)] {
        records.insert(name.into(), folder_record(&sk, name, version, private, public));
    }
    let raw = b"From: Amy <amy@example.test>\r\nSubject: Folder sealed\r\nMessage-ID: <f@example.test>\r\n\r\nFor the m7 folder key.\r\n";
    let to = SealKey { key: KeyRef::Folder("m7".into(), 2), public: mpk };
    let s = seal_message(42, &to, raw, &crate::mime::summarize(raw)).unwrap();
    let dav = seal_dav(&SealKey { key: KeyRef::Folder("c9".into(), 1), public: cpk }, b"BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:f1\r\nSUMMARY:Folder event\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n").unwrap();
    let mail = MailKey { version: 3, public: pk, mode: "private".into() };
    let (sealed, expires) = folder_challenge(42, "m7", 3, &mail, 1_800_000_000).unwrap();
    let v = serde_json::json!({
        "private": b64(&sk), "version": 3, "account": 42, "records": records,
        "row": s.row, "blobKey": s.blob_key, "blob": b64(&s.blob), "dav": b64(&dav),
        "challenge": {"sealed": b64(&sealed), "expires": expires, "aad": challenge_label(42, "m7", 3, 3, expires)},
    });
    println!("{}", serde_json::to_string_pretty(&v).unwrap());
}

/// What the Picacho app makes for a folder key, made by its own code
/// (`tests/fixtures/za-app-folder-vectors.json`, printed by its
/// `sync::za::crypto::tests::write_app_folder_vectors`): its record checks
/// out here (pub and MAC), and a message and a calendar object it sealed to
/// that key open here in Open mode.
#[test]
fn opens_what_the_app_sealed_to_folder_keys() {
    const ACC: i64 = 42;
    let _one = ACCOUNT_42.lock();
    let v: serde_json::Value = serde_json::from_str(include_str!("../tests/fixtures/za-app-folder-vectors.json")).unwrap();
    let service = array32(&unb64(v["private"].as_str().unwrap()).unwrap()).unwrap();
    let ring = HashMap::from([(3u64, Zeroizing::new(service))]);
    let record = &v["record"];
    assert_eq!(check_folder_record("m7", 2, record).map(|_| ()), Ok(()));
    let folder = opened(check_record(&ring, "m7", 2, record)).expect("the app's record checks out");
    let key = KeyRef::Folder("m7".into(), 2);
    let blob_id = v["blobId"].as_str().unwrap();
    let blob_key = format!("{BLOB_PREFIX}{ACC}/{blob_id}");
    let ek = unb64(v["ek"].as_str().unwrap()).unwrap();
    let blob = blob_for(&key, &ek, &unb64(v["file"].as_str().unwrap()).unwrap()).unwrap();
    UNLOCKED.lock().insert(ACC, Unlocked { keys: ring.clone(), folders: HashMap::from([(("m7".to_owned(), 2), folder)]), sessions: 1, ..Unlocked::new() });
    assert!(String::from_utf8_lossy(&open_blob(&blob_key, &blob).unwrap()).contains("Written in Picacho, for m7."));
    let mut row = MessageRow { id: 1, uid: 1, blob: blob_key, size: 0, internal_date: 0, flags: String::new(), envelope: row_for(ACC, &key, v["ek"].as_str().unwrap(), v["idx"].as_str().unwrap()), bodystructure: String::new(), body: String::new(), modseq: 1, meta: String::new(), msgid: String::new(), thread_id: 0, mailbox_id: 1, saved_at: 0 };
    open_row(&mut row);
    assert!(row.envelope.contains("Sealed to a folder by the app"), "{}", row.envelope);
    let dav = unb64(v["dav"].as_str().unwrap()).unwrap();
    assert_eq!(dav_key_ref(&dav).unwrap(), key);
    assert!(String::from_utf8_lossy(&open_dav(ACC, &dav).unwrap()).contains("SUMMARY:From the app, folder keyed"));
    UNLOCKED.lock().remove(&ACC);
}
