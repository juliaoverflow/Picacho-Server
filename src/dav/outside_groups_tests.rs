//! Unit tests for src/dav/outside_groups.rs. End to end: tests/ldap.rs and
//! tests/file_sharing.rs.
use super::*;

#[test]
fn the_directorys_names_are_dns_or_plain() {
    for name in ["team", " TEAM", "cn=Team,ou=groups,dc=x", "CN=team"] {
        assert!(directory_names(name, "team"), "{name}");
    }
    for name in ["", "team,other", "teams", "cn=other,cn=team,dc=x", "ou=x,cn=team", "cn=team\\,x,dc=x"] {
        assert!(!directory_names(name, "team"), "{name}");
    }
}

#[test]
fn only_the_providers_own_people_count() {
    let mut o = OidcSettings { issuer: "https://id.example.test/".into(), ..Default::default() };
    assert!(signs_in_there(&o, "https://id.example.test|7"));
    for sub in ["", "https://id.example.test", "https://id.example.test.evil|7", "https://old.example.test|7"] {
        assert!(!signs_in_there(&o, sub), "{sub}");
    }
    o.issuer = String::new();
    assert!(!signs_in_there(&o, "|7"));
}

#[test]
fn single_sign_on_counts_only_while_on() {
    let mut s = LiveSettings::default();
    assert_eq!(sso_since(&s), None);
    s.dav.file_sharing_sso_hours = 2;
    assert_eq!(sso_since(&s), None, "the provider is off");
    s.auth.oidc.enabled = true;
    assert!(sso_since(&s).is_some_and(|t| (now() - 7200 - t).abs() <= 1));
}

/// What bounds how long someone taken out of a group keeps access.
#[tokio::test]
async fn the_directorys_answers_get_old() {
    let mut s = LiveSettings::default();
    s.auth.ldap.display_name = "A".into();
    let s = Arc::new(s);
    let answer = |until: Instant| Answer { settings: s.clone(), until, groups: vec!["cn=team,dc=x".into()] };
    let now = Instant::now();
    assert!(answer(now + FRESH).holds(&s) && !answer(now).holds(&s));
    // Other settings only matter where they're the directory's.
    let mut other = (*s).clone();
    other.dav.sharing = !other.dav.sharing;
    assert!(answer(now + FRESH).holds(&Arc::new(other.clone())));
    other.auth.ldap.display_name = "B".into();
    assert!(!answer(now + FRESH).holds(&Arc::new(other)));

    let d = Directory::default();
    for (who, until) in [(1, now + FRESH), (2, now)] {
        *d.answers.entry(who).or_default().lock().await = Some(answer(until));
    }
    assert_eq!(d.known(&s), [(1, vec!["cn=team,dc=x".to_string()])]);
}
