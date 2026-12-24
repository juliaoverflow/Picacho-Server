use super::*;

fn asked(rcpts: &[(&str, &str)]) -> Dsn {
    let rcpts = rcpts.iter().map(|(r, n)| (r.to_string(), RcptDsn { notify: n.to_string(), orcpt: format!("rfc822;{r}"), rrvs: "2020-01-01T00:00:00Z".into() }));
    Dsn { ret: "HDRS".into(), envid: "e1".into(), rcpts: rcpts.collect(), ..Default::default() }
}

fn to(rcpt: &str, targets: &[Target]) -> (String, Vec<Target>) {
    (rcpt.into(), targets.to_vec())
}

fn far(a: &str) -> Target {
    Target::Remote(a.into())
}

fn told(notes: &[Notice]) -> Vec<(&str, &str)> {
    notes.iter().map(|n| (n.rcpt.as_str(), n.action)).collect()
}

#[test]
fn an_alias_passes_its_parameters_on_without_success() {
    for (notify, passed, report) in [
        ("", "", false),
        ("NEVER", "NEVER", false),
        ("FAILURE", "FAILURE", false),
        ("SUCCESS", "NEVER", true),
        ("SUCCESS,FAILURE,DELAY", "FAILURE,DELAY", true),
    ] {
        let (d, notes) = expand(&asked(&[("team@here.test", notify)]), &[to("team@here.test", &[far("x@far.test")])]);
        assert_eq!(d.rcpts["x@far.test"], RcptDsn { notify: passed.into(), orcpt: "rfc822;team@here.test".into(), rrvs: String::new() }, "{notify}");
        assert_eq!((d.ret.as_str(), d.envid.as_str()), ("HDRS", "e1"));
        assert_eq!(told(&notes), if report { vec![("team@here.test", "relayed")] } else { vec![] }, "{notify}");
    }
}

#[test]
fn several_addresses_are_an_expansion() {
    let d = asked(&[("team@here.test", "SUCCESS,FAILURE")]);
    let all = [far("x@far.test"), Target::Transport("y@far.test".into(), "t".into()), Target::Peer("z@far.test".into(), "p".into())];
    let (out, notes) = expand(&d, &[to("team@here.test", &all)]);
    assert_eq!(told(&notes), [("team@here.test", "expanded")]);
    assert!(["x@far.test", "y@far.test", "z@far.test"].iter().all(|a| out.rcpts[*a].notify == "FAILURE"));
    // A mailbox here gets its own "delivered".
    let (out, notes) = expand(&d, &[to("team@here.test", &[Target::Local(1), far("x@far.test")])]);
    assert!(notes.is_empty() && out.rcpts["x@far.test"].notify == "FAILURE");
}

#[test]
fn recipients_that_lead_nowhere_else_are_left_alone() {
    let d = asked(&[("ana@far.test", "SUCCESS"), ("bob@here.test", "SUCCESS")]);
    let (out, notes) = expand(&d, &[to("ana@far.test", &[far("ana@far.test")]), to("bob@here.test", &[Target::Local(1)])]);
    assert!(out == d && notes.is_empty());
}

#[test]
fn an_address_reached_twice_is_reported_as_the_more_talkative_asks() {
    let x = [far("x@far.test")];
    // Named by the sender too.
    let d = asked(&[("x@far.test", "FAILURE"), ("a@here.test", "NEVER")]);
    assert_eq!(expand(&d, &[to("a@here.test", &x), to("x@far.test", &x)]).0.rcpts["x@far.test"].notify, "FAILURE");
    let d = asked(&[("a@here.test", "NEVER")]);
    for both in [[to("a@here.test", &x), to("x@far.test", &x)], [to("x@far.test", &x), to("a@here.test", &x)]] {
        assert_eq!(expand(&d, &both).0.rcpt("x@far.test"), RcptDsn::default());
    }
    // Two aliases, one of which asked for nothing special.
    for both in [[to("a@here.test", &x), to("b@here.test", &x)], [to("b@here.test", &x), to("a@here.test", &x)]] {
        assert!(expand(&d, &both).0.rcpt("x@far.test").wants("FAILURE"));
    }
    let d = asked(&[("a@here.test", "NEVER"), ("b@here.test", "SUCCESS")]);
    assert_eq!(expand(&d, &[to("a@here.test", &x), to("b@here.test", &x)]).0.rcpts["x@far.test"].notify, "NEVER");
}
