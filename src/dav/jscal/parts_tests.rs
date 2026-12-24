use super::*;

fn card(lines: &str) -> Comp {
    ical::parse(&format!("BEGIN:VCARD\r\nVERSION:3.0\r\nUID:u\r\nFN:Ana Ek\r\nN:Ek;Ana;;;\r\n{lines}END:VCARD\r\n")).unwrap()
}

fn c(kind: &str, value: &str) -> Value {
    json!({"kind": kind, "value": value})
}

fn said(kind: &str, value: &str, phonetic: &str) -> Value {
    json!({"kind": kind, "value": value, "phonetic": phonetic})
}

/// `old` with `change` made over JMAP, as stored.
fn changed(old: &Comp, change: Value) -> Comp {
    let mut o = to_jscontact(old);
    for (k, v) in change.as_object().unwrap() {
        o.insert(k.clone(), v.clone());
    }
    ical::parse(&ical::serialize(&update_jscontact(old, &o).unwrap())).unwrap()
}

fn text(c: &Comp) -> String {
    ical::serialize(c).replace("\r\n ", "")
}

/// The stored card with `from` changed to `to`, as another app saves it.
fn edited(card: &Comp, from: &str, to: &str) -> Comp {
    let t = text(card);
    assert!(t.contains(from), "{from}: {t}");
    ical::parse(&t.replace(from, to)).unwrap()
}

fn oak_st() -> Value {
    json!({"components": [c("number", "54321"), c("separator", " "), c("name", "Oak St"), c("floor", "2"), c("locality", "Reston"), c("region", "VA"), c("separator", " "), c("postcode", "20190")],
        "defaultSeparator": ", ", "isOrdered": true, "full": "54321 Oak St, 2, Reston, VA 20190"})
}

fn same(got: &Value, want: &Value) -> bool {
    ["components", "defaultSeparator", "isOrdered", "phoneticSystem", "phoneticScript"].iter().all(|k| got.get(k) == want.get(k)) && want.get("full").is_none_or(|f| got["full"] == *f)
}

#[test]
fn an_address_in_parts_stays_so_beside_adr() {
    let new = changed(&card("X-KEEP:1\r\n"), json!({"addresses": {"a1": oak_st()}}));
    let t = text(&new);
    assert!(t.contains("VERSION:3.0\r\n") && t.contains("X-KEEP:1\r\n"), "{t}");
    assert!(t.contains("\r\nADR;X-ALTID=1:;;54321 Oak St 2;Reston;VA;20190;\r\n"), "{t}");
    assert!(t.contains("\r\nX-JSCONTACT-ADR;X-ALTID=1;X-JSCOMPS=\"s,\\, ;10;s, ;11;9;3;4;s, ;5\";X-LABEL=\"54321 Oak St, 2, Reston, VA 20190\":;;;Reston;VA;20190;;;;2;54321;Oak St;;;;;;\r\n"), "{t}");
    let o = to_jscontact(&new);
    assert!(same(&o["addresses"]["a1"], &oak_st()), "{o:?}");
    assert!(o.get("vCardProps").is_none_or(|v| !v.to_string().contains("jscontact")), "{o:?}");
    // Another change leaves the lines as they are.
    let more = changed(&new, json!({"emails": {"e1": {"address": "ana@x.test"}}}));
    for line in t.lines().filter(|l| l.contains("ADR")) {
        assert!(text(&more).contains(line), "{line}");
    }
    // Taken off, nothing is left.
    assert!(!text(&changed(&new, json!({"addresses": null}))).contains("ADR"));
}

#[test]
fn parts_without_an_order_and_awkward_text() {
    let a = json!({"components": [said("number", "5; \"b\"", "fʏnf"), c("name", "Weg, \\2\nHof"), said("name", "^Süd", "zyːt"), c("district", "Mitte"), c("locality", "Berlin")], "phoneticSystem": "ipa", "full": "Weg \"5\";\n^Berlin, DE"});
    let new = changed(&card(""), json!({"addresses": {"a1": a}}));
    let got = to_jscontact(&new)["addresses"]["a1"].clone();
    let sorted = |v: &Value| {
        let mut l: Vec<String> = v["components"].as_array().unwrap().iter().map(Value::to_string).collect();
        l.sort();
        l
    };
    assert_eq!(sorted(&got), sorted(&a), "{}", text(&new));
    assert_eq!((&got["full"], &got["phoneticSystem"], got.get("isOrdered")), (&a["full"], &a["phoneticSystem"], None));
    // Apps that read only ADR see everything, the district too.
    assert_eq!(value_fields(&new.prop("ADR").unwrap().value), ["", "", "5; \"b\" Weg, \\2\nHof ^Süd Mitte", "Berlin", "", "", ""]);
    // Without a full text, the one ADR makes.
    let a = json!({"components": [c("number", "1"), c("name", "Main St"), c("locality", "Town")]});
    assert_eq!(to_jscontact(&changed(&card(""), json!({"addresses": {"a1": a}})))["addresses"]["a1"]["full"], "1 Main St, Town");
    // A district where there's no city.
    let new = changed(&card(""), json!({"addresses": {"a1": {"components": [c("district", "Mitte"), c("name", "Hof")]}}}));
    assert!(text(&new).contains(":;;Hof;Mitte;;;\r\n"), "{}", text(&new));
    assert_eq!(to_jscontact(&new)["addresses"]["a1"]["components"].as_array().unwrap().len(), 2);
    // What 3.0 has fields for gets no line.
    let plain = json!({"components": [c("name", "1 Main St"), c("locality", "Town")]});
    assert!(!text(&changed(&card(""), json!({"addresses": {"a1": plain}}))).contains("X-"));
}

/// Whatever another app does to ADR is what the address is.
#[test]
fn another_apps_edit_wins() {
    let new = changed(&card(""), json!({"addresses": {"a1": oak_st()}}));
    for (from, to, street) in [
        (":;;54321 Oak St 2;Reston;", ":;;1 Elm St;Reston;", "1 Elm St"),
        (":;;54321 Oak St 2;", ":;;54321 Oak St\\, 2;", "54321 Oak St, 2"),
        ("54321;Oak St;;;", "9;Oak St;;;", "54321 Oak St 2"),
    ] {
        let theirs = edited(&new, from, to);
        let o = to_jscontact(&theirs);
        let a = &o["addresses"]["a1"];
        assert!(a.get("isOrdered").is_none() && a["components"].as_array().unwrap().contains(&c("name", street)), "{to}: {a}");
        assert_ne!(a["full"], oak_st()["full"], "{to}");
        // The next change over JMAP takes the line off, whatever it's to.
        let after = text(&changed(&theirs, json!({"notes": {"n1": {"note": "hi"}}})));
        assert!(!after.contains("X-JSCONTACT") && after.contains(street.replace(',', "\\,").as_str()), "{after}");
    }
    // The address is gone, or another one's there.
    let gone = edited(&new, "\r\nADR;X-ALTID=1:;;54321 Oak St 2;Reston;VA;20190;", "");
    assert!(to_jscontact(&gone).get("addresses").is_none());
    // Edits of the rest, and other ways to write the same, keep them.
    for (from, to) in [
        ("ADR;X-ALTID=1:;;", "ADR;TYPE=WORK:;;"),
        ("\r\nADR;X-ALTID=1:;;", "\r\nitem1.ADR;TYPE=home;X-ALTID=1:;;"),
        (";20190;\r\n", ";20190\r\n"),
        ("ADR;X-ALTID=1:;;54321 Oak St 2;", "ADR;X-ALTID=7:;; 54321 Oak St 2 ;"),
    ] {
        let a = to_jscontact(&edited(&new, from, to))["addresses"]["a1"].clone();
        assert!(same(&a, &oak_st()), "{to}: {a}");
    }
    // An app that drops lines it doesn't know leaves the text.
    let mut bare = new.clone();
    bare.props.retain(|x| !is_parts(x));
    assert_eq!(to_jscontact(&bare)["addresses"]["a1"]["full"], "54321 Oak St 2, Reston, VA, 20190");
}

#[test]
fn several_addresses_keep_their_own() {
    // The first two make the same text.
    let list = json!({
        "a1": {"components": [c("floor", "2"), c("name", "Oak St")], "isOrdered": true},
        "a2": {"components": [c("room", "2"), c("name", "Oak St")], "isOrdered": true},
        "a3": {"components": [said("name", "Hof", "hoːf"), c("number", "3")], "isOrdered": true, "phoneticSystem": "ipa"},
        "a4": {"components": [c("name", "Plain")], "contexts": {"work": true}},
    });
    let new = changed(&card(""), json!({"addresses": list}));
    let check = |c: &Comp, ids: &[(&str, &str)]| {
        let o = to_jscontact(c);
        for (at, was) in ids {
            assert!(same(&o["addresses"][at], &list[was]), "{at} {was}: {}\n{}", o["addresses"][at], text(c));
        }
    };
    check(&new, &[("a1", "a1"), ("a2", "a2"), ("a3", "a3"), ("a4", "a4")]);
    // In another order, as some apps write them back.
    let mut turned = new.clone();
    turned.props.reverse();
    let version = turned.props.iter().position(|x| x.is("VERSION")).unwrap();
    turned.props.swap(0, version);
    check(&turned, &[("a4", "a1"), ("a3", "a2"), ("a2", "a3"), ("a1", "a4")]);
    // One changed over JMAP, one added, one another app edits.
    let mut addresses = to_jscontact(&new)["addresses"].clone();
    addresses["a2"]["components"][0]["value"] = json!("9");
    addresses["a2"].as_object_mut().unwrap().remove("full");
    addresses["a5"] = json!({"components": [c("building", "B"), c("name", "Quai")], "isOrdered": true});
    let more = changed(&new, json!({"addresses": addresses}));
    check(&more, &[("a1", "a1"), ("a3", "a3"), ("a4", "a4")]);
    let o = to_jscontact(&more);
    assert_eq!((&o["addresses"]["a2"]["components"][0], &o["addresses"]["a5"]["components"]), (&c("room", "9"), &addresses["a5"]["components"]), "{}", text(&more));
    let ids: Vec<&str> = more.props_named("ADR").filter_map(|x| x.param("X-ALTID")).collect();
    assert_eq!(ids.iter().collect::<HashSet<_>>().len(), ids.len(), "{ids:?}");
    check(&edited(&more, ":;;3 Hof;", ":;;4 Hof;"), &[("a1", "a1"), ("a4", "a4")]);
    // ADR's parameters gone, the first two can't be told apart: neither is
    // guessed.
    let mut bare = new.clone();
    for x in bare.props.iter_mut().filter(|x| x.is("ADR")) {
        x.params.clear();
    }
    let o = to_jscontact(&bare);
    for id in ["a1", "a2"] {
        assert_eq!(o["addresses"][id]["components"], json!([c("name", "Oak St 2")]), "{id}");
    }
    assert_eq!(o["addresses"]["a3"]["isOrdered"], json!(true));
}

/// A full text the client didn't give isn't kept as if it had.
#[test]
fn a_full_text_follows_the_parts() {
    let new = changed(&card(""), json!({"addresses": {"a1": {"components": [c("number", "1"), c("separator", " "), c("name", "Oak St")], "isOrdered": true}}}));
    let mut addresses = to_jscontact(&new)["addresses"].clone();
    assert_eq!(addresses["a1"]["full"], "1 Oak St");
    addresses["a1"]["components"][0]["value"] = json!("2");
    let new = changed(&new, json!({"addresses": addresses}));
    assert!(!text(&new).contains("X-LABEL"));
    assert_eq!(to_jscontact(&new)["addresses"]["a1"]["full"], "2 Oak St");
    // One it did give stays till it's changed, as LABEL does in 4.0.
    let mut addresses = to_jscontact(&new)["addresses"].clone();
    addresses["a1"]["full"] = json!("Oak St, no. 2");
    let new = changed(&new, json!({"addresses": addresses}));
    assert_eq!(to_jscontact(&new)["addresses"]["a1"]["full"], "Oak St, no. 2");
}

#[test]
fn names_keep_second_surnames_and_generations() {
    let name = json!({"@type": "Name", "full": "Dr. Ana García García Jr.", "components": [said("given", "Ana", "ˈana"), said("surname", "García", "ɡaɾˈθi.a"), said("surname2", "García", "ɡaɾˈsi.a"), c("generation", "Jr."), c("credential", "MD")], "isOrdered": true, "phoneticSystem": "ipa"});
    let new = changed(&card(""), json!({ "name": name }));
    let t = text(&new);
    assert!(t.contains("VERSION:3.0") && t.contains(":García,García;Ana;;;Jr.,MD\r\n") && t.contains(":García,García;Ana;;;Jr.,MD;García;Jr.\r\n"), "{t}");
    assert_eq!(to_jscontact(&new)["name"], name, "{t}");
    // Without an order.
    let plain = json!({"components": [c("given", "Ana"), c("surname", "García"), c("surname2", "López")]});
    let other = changed(&card(""), json!({ "name": plain }));
    assert_eq!(to_jscontact(&other)["name"]["components"], plain["components"]);
    // Another app's surnames win; the suffixes it left are as they were.
    let theirs = edited(&new, ":García,García;Ana;;;Jr.,MD\r\n", ":García,López;Ana;;;Jr.,MD\r\n");
    let o = to_jscontact(&theirs);
    let names = o["name"]["components"].as_array().unwrap();
    assert!(names.iter().all(|c| c["kind"] != "surname2") && names.contains(&c("surname", "López")) && names.contains(&c("generation", "Jr.")), "{o:?}");
    assert_eq!((names.len(), o["name"].get("isOrdered")), (5, None), "{o:?}");
    // Another given name: all the rest stays, and how the old one was said
    // doesn't.
    let theirs = edited(&new, ":García,García;Ana;;;Jr.,MD\r\n", ":García,García;Eva;;;Jr.,MD\r\n");
    let mut bare = theirs.clone();
    bare.props.retain(|x| !x.is("X-PHONETIC-FIRST-NAME"));
    let names = to_jscontact(&bare)["name"]["components"].clone();
    assert_eq!(names, json!([c("given", "Eva"), said("surname", "García", "ɡaɾˈθi.a"), said("surname2", "García", "ɡaɾˈsi.a"), c("generation", "Jr."), c("credential", "MD")]));
    // Both changed: the line goes.
    let theirs = edited(&new, ":García,García;Ana;;;Jr.,MD\r\n", ":García,López;Ana;;;MD\r\n");
    assert!(!text(&changed(&theirs, json!({"keywords": {"a": true}}))).contains("X-JSCONTACT"));
    // A name 3.0 can say has no line, and takes the one there off.
    let new = changed(&new, json!({"name": {"components": [c("given", "Ana"), c("surname", "Ek")]}}));
    assert!(!text(&new).contains("X-JSCONTACT"), "{}", text(&new));
}

/// Our lines are read only for what N and ADR say too.
#[test]
fn lines_saying_something_else_mean_nothing() {
    let adr = |line: &str| to_jscontact(&card(&format!("ADR:;;;Town;;;\r\nX-JSCONTACT-ADR{line}\r\n")))["addresses"]["a1"].clone();
    for line in [":;;Evil;Town;;;", ";X-JSCOMPS=\";2;3\":;;Evil;Town;;;", ":;Evil;;Town", ":;;;Town;;;;;;;66;Evil St", ":", ":\\;\\;\\;Town", ":;;;Towns", ";X-ALTID=\";;;Town\":x"] {
        let a = adr(line);
        assert_eq!((&a["components"], &a["full"]), (&json!([c("locality", "Town")]), &json!("Town")), "{line}");
    }
    let name = |v: &str| to_jscontact(&ical::parse(&format!("BEGIN:VCARD\r\nVERSION:3.0\r\nFN:x\r\nN:Ek;Ana;;;\r\nX-JSCONTACT-N:{v}\r\nEND:VCARD\r\n")).unwrap())["name"]["components"].clone();
    for v in ["Ek;Ana;;;;Evil;", "Ek;Ana;;;;;Evil", "Ek;Eva;;;", ""] {
        assert_eq!(name(v), json!([c("given", "Ana"), c("surname", "Ek")]), "{v}");
    }
    // One that doesn't order what it has still has the parts.
    let a = to_jscontact(&card("ADR:;;1 Oak St;;;;\r\nX-JSCONTACT-ADR;X-JSCOMPS=\";10;99\":;;;;;;;;;;1;Oak St\r\n"))["addresses"]["a1"].clone();
    assert_eq!((&a["components"], a.get("isOrdered")), (&json!([c("number", "1"), c("name", "Oak St")]), None));
}

/// The same through jCard (RFC 7095), which CardDAV clients may ask for.
#[test]
fn parts_survive_jcard() {
    let new = changed(&card(""), json!({"addresses": {"a1": {"components": [said("number", "1", "wʌn"), c("name", "Oak, St; b"), c("name", "Hof")], "isOrdered": true}}, "name": {"components": [c("given", "Ana"), c("surname", "García"), c("surname2", "López")]}}));
    let back = crate::dav::jcal::from_jcard(&crate::dav::jcal::to_jcard(&new).to_string()).unwrap();
    let back = ical::parse(&ical::serialize(&back)).unwrap();
    let (a, b) = (to_jscontact(&new), to_jscontact(&back));
    assert_eq!((&a["addresses"], &a["name"]), (&b["addresses"], &b["name"]), "{}", text(&back));
    assert_eq!(b["addresses"]["a1"]["components"][0], said("number", "1", "wʌn"));
}

#[test]
fn many_lines_are_quick() {
    let at = std::time::Instant::now();
    let mut lines = String::new();
    for i in 0..20_000 {
        lines.push_str(&format!("ADR:;;{i} St;;;;\r\nX-JSCONTACT-ADR:;;;;;;;;;;{i};St\r\n"));
    }
    lines.push_str(&format!("X-JSCONTACT-ADR;X-JSCOMPS=\"{}\":;;;;;;;;;;{};x\r\n", ";10".repeat(200_000), "a,".repeat(200_000)));
    let mut c = card(&lines);
    drop_stale(&mut c);
    assert_eq!(c.props_named(ADR).count(), 20_000);
    assert!(at.elapsed() < std::time::Duration::from_secs(20), "{:?}", at.elapsed());
}

/// Each field's parts are true while its text is the same.
#[test]
fn an_edit_of_one_field_keeps_the_parts_of_the_others() {
    let new = changed(&card(""), json!({"addresses": {"a1": oak_st()}}));
    let with = |i: usize, value: &str| {
        let mut a = oak_st();
        a["components"][i]["value"] = json!(value);
        a.as_object_mut().unwrap().remove("full");
        a
    };
    let was = ":;;54321 Oak St 2;Reston;VA;20190;";
    for (now, want, full) in [
        (":;;54321 Oak St 2;Reston;VA;20191;", with(7, "20191"), "54321 Oak St, 2, Reston, VA 20191"),
        (":;;54321 Oak St 2;Vienna;VA;20190;", with(4, "Vienna"), "54321 Oak St, 2, Vienna, VA 20190"),
    ] {
        let theirs = edited(&new, was, now);
        let a = to_jscontact(&theirs)["addresses"]["a1"].clone();
        assert!(same(&a, &want) && a["full"] == full, "{a}");
        // Without ADR's parameter too, as the only one with that street.
        let bare = edited(&theirs, "ADR;X-ALTID=1:", "ADR:");
        assert!(same(&to_jscontact(&bare)["addresses"]["a1"], &want), "{}", text(&bare));
        // Another change over JMAP leaves both lines, one of the address
        // writes them anew, without the full text of before.
        let more = changed(&theirs, json!({"notes": {"n1": {"note": "hi"}}}));
        assert!(same(&to_jscontact(&more)["addresses"]["a1"], &want), "{}", text(&more));
        let mut addresses = to_jscontact(&theirs)["addresses"].clone();
        addresses["a1"]["contexts"] = json!({"work": true});
        let more = changed(&theirs, json!({"addresses": addresses}));
        assert!(same(&to_jscontact(&more)["addresses"]["a1"], &want) && !text(&more).contains("X-LABEL"), "{}", text(&more));
        // Edited back, it's what it was.
        assert!(same(&to_jscontact(&edited(&theirs, now, was))["addresses"]["a1"], &oak_st()));
    }
    // A field that comes or goes leaves the parts without an order.
    for (from, to) in [(";VA;20190;", ";VA;;"), ("2;Reston;VA;20190;", "2;Reston;VA;20190;USA"), (":;;54321", ":;Suite 1;54321")] {
        let theirs = text(&new).replacen(from, to, 1);
        let a = to_jscontact(&ical::parse(&theirs).unwrap())["addresses"]["a1"].clone();
        let parts = a["components"].as_array().unwrap();
        assert!(a.get("isOrdered").is_none() && parts.contains(&c("floor", "2")) && parts.contains(&c("number", "54321")), "{to}: {a}");
    }
}

/// How the changed field was said goes, the rest stays.
#[test]
fn pronunciations_stay_with_the_fields_that_do() {
    let a = json!({"components": [said("name", "Hof", "hoːf"), c("number", "3"), said("locality", "Lund", "lɵnd")], "isOrdered": true, "phoneticSystem": "ipa"});
    let new = changed(&card(""), json!({"addresses": {"a1": a}}));
    let got = to_jscontact(&edited(&new, ":;;3 Hof;Lund;", ":;;3 Hof;Malmö;"))["addresses"]["a1"].clone();
    assert_eq!(got["components"], json!([said("name", "Hof", "hoːf"), c("number", "3"), c("locality", "Malmö")]), "{got}");
}

/// A district is in ADR's city where there's none, else in its street.
#[test]
fn districts_follow_the_field_they_are_in() {
    let parts = |c: &Comp| to_jscontact(c)["addresses"]["a1"]["components"].clone();
    let new = changed(&card(""), json!({"addresses": {"a1": {"components": [c("number", "1"), c("name", "Hof"), c("district", "Mitte")]}}}));
    assert_eq!(parts(&edited(&new, ":;;1 Hof;Mitte;", ":;;1 Hof;Berlin;")), json!([c("number", "1"), c("name", "Hof"), c("locality", "Berlin")]));
    assert_eq!(parts(&edited(&new, ":;;1 Hof;Mitte;", ":;;2 Weg;Mitte;")), json!([c("name", "2 Weg"), c("district", "Mitte")]));
    let new = changed(&card(""), json!({"addresses": {"a1": {"components": [c("number", "1"), c("name", "Hof"), c("district", "Mitte"), c("locality", "Berlin")]}}}));
    assert_eq!(parts(&edited(&new, ":;;1 Hof Mitte;Berlin;", ":;;1 Hof Mitte;Hamburg;")), json!([c("number", "1"), c("name", "Hof"), c("district", "Mitte"), c("locality", "Hamburg")]));
    // The city taken out: which the district is can't be told.
    assert_eq!(parts(&edited(&new, ":;;1 Hof Mitte;Berlin;", ":;;1 Hof Mitte;;")), json!([c("name", "1 Hof Mitte")]));
}

/// Two addresses that could be meant: neither is guessed.
#[test]
fn changed_addresses_are_not_mixed_up() {
    let list = json!({
        "a1": {"components": [c("floor", "2"), c("name", "Oak St"), c("locality", "Reston")]},
        "a2": {"components": [c("name", "2 Oak St"), c("locality", "Vienna")]},
        "a3": {"components": [c("name", "Oak St 2"), c("locality", "Paris")]},
    });
    let new = changed(&card(""), json!({ "addresses": list }));
    let floors = |c: &Comp| to_jscontact(c)["addresses"].as_object().unwrap().values().filter(|a| a.to_string().contains("\"floor\"")).count();
    let moved = edited(&new, ":;;Oak St 2;Reston;", ":;;Oak St 2;Rome;");
    assert_eq!((floors(&new), floors(&moved)), (1, 1));
    let bare = |c: &Comp| {
        let mut c = c.clone();
        c.props.iter_mut().filter(|x| x.is("ADR")).for_each(|x| x.params.clear());
        c
    };
    // Reston is still told by the whole text, Rome isn't from Paris.
    assert_eq!((floors(&bare(&new)), floors(&bare(&moved))), (1, 0), "{}", text(&moved));
    // Two with the same whole text, one of them never in parts.
    let twins = edited(&bare(&new), ";Paris;", ";Reston;");
    assert_eq!(floors(&twins), 0);
}

/// What another app leaves out of a card is still so where N and ADR are.
#[test]
fn lines_an_app_leaves_out() {
    let name = json!({"components": [c("given", "Ana"), c("surname", "García"), c("surname2", "López")]});
    let old = changed(&card(""), json!({ "addresses": {"a1": oak_st()}, "name": name }));
    // As an app writes the card anew: neither our lines nor parameters.
    let bare = |c: &Comp| {
        let mut c = c.clone();
        c.props.retain(|x| !x.name.starts_with("X-"));
        c.props.iter_mut().for_each(|x| x.params.clear());
        c
    };
    let read = |new: &Comp| {
        let mut c = new.clone();
        c.props.extend(left_out(&old, new));
        let o = to_jscontact(&c);
        (o["addresses"]["a1"].clone(), o["name"]["components"].clone())
    };
    let kept = left_out(&old, &bare(&old));
    assert!(kept.len() == 2 && kept.iter().all(is_parts), "{kept:?}");
    let (a, n) = read(&bare(&old));
    assert!(same(&a, &oak_st()) && n == name["components"], "{a} {n}");
    // Another postcode and given name.
    let (a, n) = read(&edited(&edited(&bare(&old), ";20190;", ";20191;"), ";Ana;", ";Eva;"));
    assert!(a["components"][7]["value"] == "20191" && a["components"][2] == c("name", "Oak St"), "{a}");
    assert_eq!(n, json!([c("given", "Eva"), c("surname", "García"), c("surname2", "López")]));
    // Another street and surname: nothing.
    assert!(left_out(&old, &edited(&edited(&bare(&old), "Oak St", "Elm St"), "López", "Ruiz")).is_empty());
    // An app that keeps any of the lines took the others off itself.
    let mut one = old.clone();
    one.props.retain(|x| !x.is(ADR));
    assert!(left_out(&old, &one).is_empty());
    // On a 4.0 card the app could say the parts itself.
    assert!(left_out(&old, &edited(&bare(&old), "VERSION:3.0", "VERSION:4.0")).is_empty());
    // The address was already another one.
    let gone = edited(&old, ":;;54321 Oak St 2;", ":;;1 Elm St;");
    assert_eq!(left_out(&gone, &bare(&old)).iter().filter(|x| x.is(ADR)).count(), 0);
}

/// Many addresses of one id, and one long line for it.
#[test]
fn many_changed_addresses_are_quick() {
    let at = std::time::Instant::now();
    let mut lines = "ADR;X-ALTID=1:;;St;;;;\r\n".repeat(50_000);
    lines.push_str(&format!("X-JSCONTACT-ADR;X-ALTID=1:;;;;;x;;;;;{};St\r\n", "a,".repeat(500_000)));
    for i in 0..20_000 {
        lines.push_str(&format!("ADR:;;{i} Weg;;;{i};\r\nX-JSCONTACT-ADR:;;;;;;;;;;{i};Weg\r\n"));
    }
    let mut c = card(&lines);
    drop_stale(&mut c);
    assert_eq!(c.props_named(ADR).count(), 20_000);
    assert!(at.elapsed() < std::time::Duration::from_secs(20), "{:?}", at.elapsed());
}
