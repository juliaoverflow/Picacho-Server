use super::*;
use crate::outbound::RcptDsn;

#[test]
fn peers_parameters_are_what_smtp_could_say() {
    let rcpt = |notify: &str, orcpt: &str, rrvs: &str| RcptDsn { notify: notify.into(), orcpt: orcpt.into(), rrvs: rrvs.into() };
    let good = Dsn {
        ret: "FULL".into(),
        envid: "q 1".into(),
        rcpts: [("a@b.test".to_string(), rcpt("SUCCESS,DELAY", "rfc822;a@b.test", "2026-01-01T00:00:00Z;C"))].into(),
        by: Some(now() - 50),
        by_mode: "N".into(),
        by_trace: true,
        by_notified: true,
        priority: Some(-9),
        submitter: "x@y.test".into(),
        conperm: true,
        mtrk: "AAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
        mtrk_until: Some(5),
        own_sender: false,
    };
    assert_eq!(Dsn::from_peer(Some(good.clone())), good);
    assert_eq!(Dsn::from_peer(Some(Dsn { own_sender: true, ..good.clone() })), good, "who signed in there isn't known");
    assert_eq!(Dsn::from_peer(None), Dsn::default());

    let bad = Dsn {
        ret: "FULL\r\nRSET".into(),
        envid: "a\r\nb".into(),
        rcpts: [("a@b.test".to_string(), rcpt("SUCCESS X=1", "rfc822 X=1;a", "2026-01-01T00:00:00Z X=1")), ("a@b.test> X".to_string(), rcpt("NEVER", "", ""))].into(),
        by: Some(i64::MIN),
        by_mode: "N".into(),
        by_trace: true,
        by_notified: true,
        priority: Some(100),
        submitter: "nobody".into(),
        mtrk: "x\r\ny".into(),
        mtrk_until: Some(5),
        ..Default::default()
    };
    assert_eq!(Dsn::from_peer(Some(bad)), Dsn { rcpts: [("a@b.test".to_string(), RcptDsn::default())].into(), ..Default::default() });
    let mode = Dsn { by: Some(now()), by_mode: "N X=1".into(), ..Default::default() };
    assert_eq!(Dsn::from_peer(Some(mode)), Dsn::default());
}

#[test]
fn only_deadlines_still_ahead_or_unreported_are_looked_at() {
    let by = |by, by_notified| Dsn { by, by_mode: "N".into(), by_notified, ..Default::default() };
    assert_eq!([deadline(&by(None, false)), deadline(&by(Some(70), false)), deadline(&by(Some(70), true)), deadline(&by(Some(-3), false))], [0, 70, 0, 1]);
}
