use super::*;

fn of(s: &str) -> Option<(i64, i64)> {
    match Parser::new(format!(" ({s})").as_bytes()).args().unwrap().remove(0) {
        Arg::List(l) => limits(&l).ok(),
        _ => unreachable!(),
    }
}

#[test]
fn limits_replace_each_other() {
    assert_eq!(of("storage 512 MESSAGE 20"), Some((512, 20)));
    assert_eq!(of("MESSAGE 20"), Some((0, 20)));
    assert_eq!(of(""), Some((0, 0)));
    for bad in ["STORAGE", "STORAGE x", "STORAGE -1", "STORAGE 0", "MAILBOX 3", "STORAGE 9223372036854775807"] {
        assert_eq!(of(bad), None, "{bad}");
    }
}
