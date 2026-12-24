//! Unit tests for src/dav/link_folder.rs: paths and the zip it writes. End
//! to end: tests/dav_links.rs.
use super::*;
use std::io::Read;

#[test]
fn paths_stay_beneath_the_folder() {
    assert_eq!(beneath("files/a", "").as_deref(), Some("files/a"));
    assert_eq!(beneath("files/a", "/").as_deref(), Some("files/a"));
    assert_eq!(beneath("files/a", "/b//c/").as_deref(), Some("files/a/b/c"));
    for out in ["..", "/../b", "/b/../../c", "/./b", "/b\0"] {
        assert_eq!(beneath("files/a", out), None, "{out}");
    }
}

#[test]
fn zips_are_read_by_others() {
    let mut z = Zip::default();
    let mut out = vec![];
    // 2024-02-03 04:05:06 UTC
    let at = 1_706_933_106;
    for (name, data) in [("d/", b"".as_slice()), ("d/ä.txt", b"hello"), ("back\\slash", b"x"), ("empty", b"")] {
        out.extend(z.entry(name, data, at).unwrap());
        out.extend(data);
    }
    out.extend(z.finish());
    let mut a = zip::ZipArchive::new(std::io::Cursor::new(out)).unwrap();
    let names: Vec<String> = (0..a.len()).map(|i| a.by_index(i).unwrap().name().unwrap().to_string()).collect();
    assert_eq!(names, ["d/", "d/ä.txt", "back_slash", "empty"]);
    assert!(a.by_index(0).unwrap().is_dir());
    let mut f = a.by_name("d/ä.txt").unwrap();
    let t = f.last_modified().unwrap();
    assert_eq!((t.year(), t.month(), t.day(), t.hour(), t.minute(), t.second()), (2024, 2, 3, 4, 5, 6));
    let mut s = String::new();
    // Reading to the end checks the CRC.
    f.read_to_string(&mut s).unwrap();
    assert_eq!(s, "hello");
}

#[test]
fn a_zip_says_when_it_is_full() {
    let mut z = Zip { offset: u32::MAX - 100, ..Default::default() };
    assert!(z.entry("a", &[0; 200], 0).is_none());
    let mut z = Zip { count: u16::MAX - 1, ..Default::default() };
    assert!(z.entry("a", b"", 0).is_none());
    assert_eq!(dos_time(0), (0, 0x21));
}

#[test]
fn sizes_read_well() {
    assert_eq!((size_text(12), size_text(1536), size_text(5 << 20), size_text(3 << 30)), ("12 B".into(), "1.5 KB".into(), "5.0 MB".into(), "3.0 GB".into()));
}
