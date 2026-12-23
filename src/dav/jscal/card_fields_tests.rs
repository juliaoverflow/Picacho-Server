//! A card's further properties both ways, as the Picacho app writes them
//! (src/sync/jscal/card_fields.rs there), and what only one format has.
use super::*;

/// The app's own vCard 4.0 example (its carddav/fields_tests.rs).
const ANA: &str = "BEGIN:VCARD\r\nVERSION:4.0\r\nFN;ALTID=1;LANGUAGE=en:Ana Ek\r\nFN;ALTID=1;LANGUAGE=sv:Ana Ek på svenska\r\nN:Ek;Ana;;;\r\nCLIENTPIDMAP:1;urn:uuid:3df403f4-5924-4bb7-b077-3c711d9eb34b\r\nEMAIL;TYPE=work;PREF=1;PID=1.1:ana@work.example\r\nEMAIL;TYPE=home;PID=2.1:ana@home.example\r\nTEL;VALUE=uri;TYPE=\"cell,voice\";PID=3.1:tel:+46701234567\r\nADR;TYPE=home:;;Storgatan 1;Lund;;222 22;Sweden\r\nKEY:data:application/pgp-keys;base64,AAAA\r\nKEY;MEDIATYPE=application/pkix-cert:https://example.com/ana.cer\r\nLOGO:https://example.com/logo.png\r\nSOUND:data:audio/ogg;base64,BBBB\r\nGENDER:F;woman\r\nCATEGORIES:friends,board\r\nROLE:Chair\r\nGEO:geo:55.7,13.19\r\nTZ:Europe/Stockholm\r\nLANG;PREF=2:en\r\nLANG;PREF=1:sv\r\nFBURL:https://example.com/fb/ana.ifb\r\nCALURI:https://example.com/cal/ana\r\nCALADRURI:mailto:ana@work.example\r\nEXPERTISE;LEVEL=expert;INDEX=1:chemistry\r\nHOBBY;LEVEL=high:sailing\r\nINTEREST;LEVEL=medium:jazz\r\nORG-DIRECTORY:https://example.com/directory\r\nJSPROP;JSPTR=\"example.com:foo\":\"bar\"\r\nTITLE;ALTID=2;LANGUAGE=en:Chair of the board\r\nTITLE;ALTID=2;LANGUAGE=sv:Styrelseordförande\r\nX-CUSTOM;X-P=1:kept\r\nUID:urn:uuid:ana\r\nEND:VCARD\r\n";

fn card(text: &str) -> Comp {
    ical::parse(text).unwrap()
}

fn lines(c: &Comp) -> Vec<String> {
    ical::serialize(c).replace("\r\n ", "").split("\r\n").filter(|l| !l.is_empty()).map(String::from).collect()
}

/// `c` after a ContactCard/set patch of whole properties.
fn patched(c: &Comp, patch: Value) -> Comp {
    let mut o = to_jscontact(c);
    for (k, v) in patch.as_object().unwrap() {
        o.insert(k.clone(), v.clone());
    }
    // As it's stored and read again.
    card(&ical::serialize(&update_jscontact(c, &o).unwrap()))
}

fn made(o: Value) -> Comp {
    card(&ical::serialize(&apply_jscontact(None, o.as_object().unwrap()).unwrap()))
}

#[test]
fn everything_the_app_reads_is_there() {
    let o = to_jscontact(&card(ANA));
    assert_eq!(o["cryptoKeys"]["k1"], json!({"@type": "CryptoKey", "uri": "data:application/pgp-keys;base64,AAAA", "mediaType": "application/pgp-keys"}));
    assert_eq!(o["cryptoKeys"]["k2"]["mediaType"], "application/pkix-cert");
    assert_eq!((&o["media"]["logo"]["uri"], &o["media"]["sound"]["kind"]), (&json!("https://example.com/logo.png"), &json!("sound")));
    assert_eq!(o["keywords"], json!({"friends": true, "board": true}));
    assert_eq!((&o["calendars"]["c1"]["kind"], &o["calendars"]["f1"]["kind"]), (&json!("calendar"), &json!("freeBusy")));
    assert_eq!(o["schedulingAddresses"]["a1"]["uri"], "mailto:ana@work.example");
    assert_eq!(o["personalInfo"]["e1"], json!({"@type": "PersonalInfo", "kind": "expertise", "value": "chemistry", "level": "high", "listAs": 1}));
    assert_eq!((&o["personalInfo"]["h1"]["level"], &o["personalInfo"]["i1"]["level"]), (&json!("high"), &json!("medium")));
    assert_eq!(o["directories"]["d1"]["kind"], "directory");
    assert_eq!(o["addresses"]["g1"], json!({"@type": "Address", "coordinates": "geo:55.7,13.19", "timeZone": "Europe/Stockholm"}));
    assert_eq!(o["example.com:foo"], "bar");
    // What JSContact has no property for (RFC 9555 2.15.1).
    assert_eq!(o["vCardProps"], json!([["clientpidmap", {}, "text", ["1", "urn:uuid:3df403f4-5924-4bb7-b077-3c711d9eb34b"]], ["gender", {}, "text", ["F", "woman"]], ["x-custom", {"x-p": "1"}, "text", "kept"]]));
}

#[test]
fn an_edit_leaves_the_other_lines_alone() {
    let c = card(ANA);
    let before = lines(&c);
    let after = lines(&patched(&c, json!({"nicknames": {"n": {"@type": "Nickname", "name": "Annie"}}})));
    let gone: Vec<&String> = before.iter().filter(|l| !after.contains(l)).collect();
    assert!(gone.is_empty(), "{gone:?}");
    let new: Vec<&String> = after.iter().filter(|l| !before.contains(l) && !l.starts_with("REV:")).collect();
    assert_eq!(new, ["NICKNAME:Annie"]);
    // Of the lines of one property, those not changed (PID says which is
    // which to CardDAV apps).
    let mut emails = to_jscontact(&c)["emails"].clone();
    emails["e2"]["address"] = json!("ana@new.example");
    let after = lines(&patched(&c, json!({ "emails": emails })));
    assert!(after.contains(&"EMAIL;TYPE=work;PREF=1;PID=1.1:ana@work.example".into()) && after.contains(&"EMAIL;TYPE=HOME:ana@new.example".into()), "{after:#?}");
}

/// The entries the app writes, on a new card and on ones there.
#[test]
fn everything_the_app_writes_is_kept() {
    let wrote = json!({
        "cryptoKeys": {"k1": {"@type": "CryptoKey", "uri": "data:application/pgp-keys;base64,AAAA", "mediaType": "application/pgp-keys"}, "k2": {"@type": "CryptoKey", "uri": "https://example.com/a.asc"}},
        "media": {"logo": {"@type": "Media", "kind": "logo", "uri": "data:image/png;base64,iVBO"}, "sound": {"@type": "Media", "kind": "sound", "uri": "https://example.com/a.ogg"}, "p": {"@type": "Media", "kind": "photo", "uri": "data:image/webp;base64,UklG"}},
        "keywords": {"friends": true, "a, b; c": true},
        "titles": {"role": {"@type": "Title", "kind": "role", "name": "Chair"}},
        "addresses": {"where": {"@type": "Address", "coordinates": "geo:55.7,13.19", "timeZone": "Europe/Stockholm"}},
        "preferredLanguages": {"l1": {"@type": "LanguagePref", "language": "sv", "pref": 1}},
        "calendars": {"c1": {"@type": "Calendar", "kind": "calendar", "uri": "https://example.com/c"}, "c2": {"@type": "Calendar", "kind": "freeBusy", "uri": "https://example.com/f"}},
        "schedulingAddresses": {"s1": {"@type": "SchedulingAddress", "uri": "mailto:a@example.com"}},
        "personalInfo": {"i1": {"@type": "PersonalInfo", "kind": "expertise", "value": "chemistry; organic", "level": "medium"}, "i2": {"@type": "PersonalInfo", "kind": "hobby", "value": "sailing", "level": "high"}, "i3": {"@type": "PersonalInfo", "kind": "interest", "value": "jazz"}},
        "directories": {"d1": {"@type": "Directory", "kind": "directory", "uri": "https://example.com/dir"}},
        "vCardProps": [["gender", {}, "text", ["F", "woman"]]],
        "localizations": {"sv": {"name": {"@type": "Name", "full": "Ana på svenska"}}},
        "language": "de-AT",
        "example.com:foo": {"bar": [1, "two, \"three\"\nfour"], "deep": {"er": null}},
    });
    let values = |v: &Value| {
        // In whatever order and under whatever ids.
        let mut l: Vec<String> = v.as_object().into_iter().flatten().map(|(_, x)| x.to_string()).collect();
        l.sort();
        l
    };
    let mut new = wrote.clone();
    new["name"] = json!({"@type": "Name", "full": "Ana Ek"});
    let v3 = card("BEGIN:VCARD\r\nVERSION:3.0\r\nUID:a\r\nFN:Ana Ek\r\nN:Ek;Ana;;;\r\nX-KEEP:1\r\nEND:VCARD\r\n");
    let v4 = card("BEGIN:VCARD\r\nVERSION:4.0\r\nUID:a\r\nFN:Ana Ek\r\nN:Ek;Ana;;;\r\nX-KEEP:1\r\nEND:VCARD\r\n");
    let mut wrote = wrote;
    wrote["vCardProps"] = json!([["gender", {}, "text", ["F", "woman"]], ["x-keep", {}, "text", "1"]]);
    for c in [made(new), patched(&v3, wrote.clone()), patched(&v4, wrote.clone())] {
        let o = to_jscontact(&c);
        let text = lines(&c);
        for k in ["media", "titles", "addresses", "preferredLanguages", "calendars", "schedulingAddresses", "personalInfo", "directories"] {
            let mut got = o[k].clone();
            for x in got.as_object_mut().unwrap().values_mut() {
                if k == "media" {
                    x.as_object_mut().unwrap().remove("mediaType");
                }
            }
            assert_eq!(values(&got), values(&wrote[k]), "{k}: {text:#?}");
        }
        for k in ["cryptoKeys", "keywords", "language", "example.com:foo"] {
            assert_eq!(o[k], wrote[k], "{k}: {text:#?}");
        }
        assert!(o["vCardProps"].as_array().unwrap().contains(&wrote["vCardProps"][0]), "{text:#?}");
        let sv = &o["localizations"]["sv"];
        assert_eq!(sv["name/full"].as_str().or(sv["name"]["full"].as_str()), Some("Ana på svenska"), "{text:#?}");
        // Taken off again, nothing is left of any.
        let none: Map<String, Value> = wrote.as_object().unwrap().keys().filter(|k| *k != "vCardProps").map(|k| (k.clone(), Value::Null)).collect();
        let bare = to_jscontact(&patched(&c, Value::Object(none)));
        let left: Vec<&String> = bare.keys().filter(|k| wrote.get(*k).is_some() && *k != "vCardProps").collect();
        assert!(left.is_empty(), "{left:?}");
    }
    let v3_lines = lines(&patched(&v3, wrote));
    for want in ["KEY;ENCODING=b;TYPE=PGP:AAAA", "LOGO;ENCODING=b;TYPE=PNG:iVBO", "GEO:55.7;13.19", "TZ;VALUE=text:Europe/Stockholm", "EXPERTISE;LEVEL=average:chemistry\\; organic", "X-KEEP:1"] {
        assert!(v3_lines.contains(&want.to_string()), "{want}: {v3_lines:#?}");
    }
}

#[test]
fn unknown_properties_stay_with_their_entry() {
    let c = card("BEGIN:VCARD\r\nVERSION:4.0\r\nUID:u\r\nFN:Bo\r\nN:Bo;;;;\r\nEMAIL:one@x.test\r\nEMAIL:two@x.test\r\nEND:VCARD\r\n");
    let c = patched(&c, json!({
        "emails": {"e1": {"address": "one@x.test"}, "e2": {"address": "two@x.test", "example.com:seen": 3, "contexts": {"work": true, "club": true}}},
        "anniversaries": {"x": {"@type": "Anniversary", "kind": "graduation", "date": {"@type": "PartialDate", "year": 2001}}, "w": {"@type": "Anniversary", "kind": "wedding", "date": {"@type": "PartialDate", "year": 2010, "month": 5}, "place": {"full": "Town Hall"}}},
        "notes": {"n1": {"note": "hi", "author": {"name": "Amy"}}},
        "speakToAs": {"@type": "SpeakToAs", "example.com:tone": "formal"},
    }));
    let text = lines(&c);
    assert!(text.iter().any(|l| l == "JSPROP;JSPTR=\"emails/e2/example.com:seen\":3"), "{text:#?}");
    assert!(text.iter().any(|l| l.starts_with("ANNIVERSARY") && l.ends_with(":2010-05")), "{text:#?}");
    let check = |c: &Comp| {
        let o = to_jscontact(c);
        let two = o["emails"].as_object().unwrap().values().find(|e| e["address"] == "two@x.test").unwrap();
        assert_eq!((&two["example.com:seen"], &two["contexts"]), (&json!(3), &json!({"work": true, "club": true})), "{o:#?}");
        let one = o["emails"].as_object().unwrap().values().find(|e| e["address"] == "one@x.test").unwrap();
        assert!(one.get("contexts").is_none());
        assert_eq!(o["anniversaries"]["x"]["kind"], "graduation");
        assert_eq!(o["anniversaries"]["w"]["place"]["full"], "Town Hall");
        assert_eq!(o["anniversaries"]["w"]["date"], json!({"@type": "PartialDate", "year": 2010, "month": 5}));
        assert_eq!(o["notes"]["n1"]["author"]["name"], "Amy");
        assert_eq!(o["speakToAs"]["example.com:tone"], "formal");
    };
    check(&c);
    // Another app puts the emails the other way round, and adds one.
    let mut other = c.clone();
    let first = other.props.iter().position(|x| x.is("EMAIL")).unwrap();
    other.props.swap(first, first + 1);
    other.props.insert(0, p("EMAIL", "three@x.test"));
    check(&other);
    // Then an edit here.
    check(&patched(&other, json!({"phones": {"t1": {"number": "+1 555"}}})));
    let mut emails = to_jscontact(&other)["emails"].clone();
    emails["new"] = json!({"address": "four@x.test"});
    check(&patched(&other, json!({ "emails": emails })));
    // The email gone, so is what was said of it.
    let gone = patched(&other, json!({"emails": {"a": {"address": "one@x.test"}}}));
    assert!(!lines(&gone).iter().any(|l| l.contains("seen")), "{:#?}", lines(&gone));
}

#[test]
fn an_entry_without_a_line_never_joins_another() {
    let c = made(json!({"name": {"full": "Bo"}, "personalInfo": {"e1": {"kind": "example.com:skill", "value": "knots"}, "z": {"kind": "expertise", "value": "ropes"}}}));
    let o = to_jscontact(&c);
    let all: Vec<&Value> = o["personalInfo"].as_object().unwrap().values().collect();
    assert_eq!(all.len(), 2, "{o:#?}");
    assert!(all.iter().any(|x| x["kind"] == "example.com:skill" && x["value"] == "knots") && all.iter().any(|x| x["kind"] == "expertise" && x["value"] == "ropes"), "{all:?}");
}

#[test]
fn every_organization_note_and_photo_is_kept() {
    let c = card("BEGIN:VCARD\r\nVERSION:4.0\r\nUID:m\r\nFN:Bo\r\nN:Bo;;;;\r\ng1.ORG;SORT-AS=acme:Acme;Labs\r\nORG;TYPE=work:Other\r\ng1.TITLE:Head\r\nNOTE;X-A=1:one\r\nNOTE:two\r\nPHOTO:https://x.test/1.png\r\nPHOTO:https://x.test/2.png\r\nEND:VCARD\r\n");
    let o = to_jscontact(&c);
    assert_eq!((&o["organizations"]["o1"]["name"], &o["organizations"]["o2"]["name"]), (&json!("Acme"), &json!("Other")));
    assert_eq!(o["titles"]["t1"]["organizationId"], "o1");
    assert_eq!((o["notes"].as_object().unwrap().len(), o["media"].as_object().unwrap().len()), (2, 2));
    // The app changes the first organization, as it does.
    let mut orgs = o["organizations"].clone();
    orgs["o1"] = json!({"@type": "Organization", "name": "New"});
    let mut notes = o["notes"].clone();
    notes["n2"]["note"] = json!("changed");
    let mut media = o["media"].clone();
    media["logo"] = json!({"@type": "Media", "kind": "logo", "uri": "https://x.test/l.png"});
    let c = patched(&c, json!({"organizations": orgs, "notes": notes, "media": media}));
    let text = lines(&c);
    for want in ["g1.ORG:New", "ORG;TYPE=work:Other", "g1.TITLE:Head", "NOTE;X-A=1:one", "NOTE:changed", "PHOTO:https://x.test/1.png", "PHOTO:https://x.test/2.png", "LOGO;VALUE=uri:https://x.test/l.png"] {
        assert!(text.contains(&want.to_string()), "{want}: {text:#?}");
    }
    assert_eq!(to_jscontact(&c)["titles"]["t1"]["organizationId"], "o1");
}

#[test]
fn groups_and_kinds_in_both_versions() {
    let v4 = card("BEGIN:VCARD\r\nVERSION:4.0\r\nUID:g\r\nKIND:group\r\nFN:Team\r\nMEMBER:urn:uuid:a\r\nMEMBER:urn:uuid:b\r\nEND:VCARD\r\n");
    let c = patched(&v4, json!({"members": {"urn:uuid:b": true, "mailto:c@x.test": true}}));
    let o = to_jscontact(&c);
    assert_eq!((&o["kind"], &o["members"]), (&json!("group"), &json!({"urn:uuid:b": true, "mailto:c@x.test": true})));
    let c = made(json!({"kind": "group", "name": {"full": "Team"}, "members": {"urn:uuid:a": true}}));
    assert!(lines(&c).contains(&"X-ADDRESSBOOKSERVER-MEMBER:urn:uuid:a".into()));
    assert_eq!(to_jscontact(&made(json!({"kind": "org", "name": {"full": "Acme"}})))["kind"], "org");
}

#[test]
fn second_surnames_generations_and_partial_dates() {
    let name = json!({"@type": "Name", "full": "Ana Ek Ruiz Jr.", "components": [{"kind": "given", "value": "Ana"}, {"kind": "surname", "value": "Ek"}, {"kind": "surname2", "value": "Ruiz"}, {"kind": "generation", "value": "Jr."}, {"kind": "credential", "value": "M.D."}]});
    let c = made(json!({ "name": name }));
    assert!(lines(&c).contains(&"N:Ek,Ruiz;Ana;;;Jr.,M.D.;Ruiz;Jr.".into()), "{:#?}", lines(&c));
    assert_eq!(to_jscontact(&c)["name"], name);
    for (date, line) in [(json!({"year": 1990}), "1990"), (json!({"month": 4}), "--04"), (json!({"day": 5}), "---05"), (json!({"month": 4, "day": 5}), "--0405"), (json!({"year": 1990, "month": 4}), "1990-04")] {
        assert_eq!(vcard_date(&date).as_deref(), Some(line));
        let mut back = partial_date(line);
        back.as_object_mut().unwrap().remove("@type");
        assert_eq!(back, date);
    }
    // A place without a date.
    let c = made(json!({"name": {"full": "Bo"}, "anniversaries": {"b": {"kind": "birth", "place": {"full": "Lund"}}}}));
    assert_eq!(to_jscontact(&c)["anniversaries"]["b"]["place"]["full"], "Lund");
}

#[test]
fn hostile_values_stay_one_line() {
    let evil = "x\r\nEND:VCARD\r\nBEGIN:VCARD\nTEL:1";
    let o = json!({"name": {"full": "Bo"}, "cryptoKeys": {"k": {"uri": evil}}, "keywords": {evil: true}, "prodId": evil, "language": evil,
        "relatedTo": {evil: {"relation": {evil: true, "friend": true}}}, "personalInfo": {"i": {"kind": "hobby", "value": evil}}, evil: evil, "links": {evil: {"uri": "https://x.test", "example.com:x": evil}}});
    let made = apply_jscontact(None, o.as_object().unwrap()).unwrap();
    let text = ical::serialize(&made);
    let back = card(&text);
    assert_eq!(back.props.len(), made.props.len(), "{text}");
    assert!(back.prop("TEL").is_none());
    for bad in [json!([["x-a", {}, "uri", evil]]), json!([["x a:b", {}, "text", "v"]]), json!([["x-a", {"p\r\nq": "1"}, "text", "v"]]), json!([["x-a", {"p": evil}, "text", "v"]]), json!(["nonsense"])] {
        assert!(apply_jscontact(None, json!({ "vCardProps": bad }).as_object().unwrap()).is_err(), "{bad}");
    }
    // What a card can't be made to claim.
    let c = made_with_jsprops(&["\"id\"", "\"addressBookIds\"", "\"uid\"", "\"\"", "\"a//b\"", "\"emails/e1/address\""]);
    let o = to_jscontact(&c);
    assert!(o.get("id").is_none() && o.get("addressBookIds").is_none());
    assert_eq!((&o["uid"], &o["emails"]["e1"]["address"]), (&json!("h"), &json!("a@x.test")));
}

fn made_with_jsprops(pointers: &[&str]) -> Comp {
    let props: String = pointers.iter().map(|p| format!("JSPROP;JSPTR={p}:\"evil\"\r\n")).collect();
    card(&format!("BEGIN:VCARD\r\nVERSION:4.0\r\nUID:h\r\nFN:Bo\r\nEMAIL:a@x.test\r\n{props}JSPROP;JSPTR=\"x\":not json\r\nEND:VCARD\r\n"))
}

#[test]
fn positions_and_zones() {
    let zone = |v: &str| zone_of(&p("TZ", v));
    assert_eq!((zone("-0500").as_deref(), zone("+01:00").as_deref(), zone("+00").as_deref()), (Some("Etc/GMT+5"), Some("Etc/GMT-1"), Some("Etc/UTC")));
    assert_eq!((zone("+0530"), zone("https://x.test/tz")), (None, None));
    let c = card("BEGIN:VCARD\r\nVERSION:3.0\r\nUID:z\r\nFN:Bo\r\nN:Bo;;;;\r\nGEO:37.5;-122.25\r\nTZ:+0530\r\nADR:;;Main St 1;Town;;;\r\nEND:VCARD\r\n");
    let o = to_jscontact(&c);
    assert_eq!(o["addresses"]["g1"], json!({"@type": "Address", "coordinates": "geo:37.5,-122.25"}));
    assert_eq!(o["vCardProps"][0][0], "tz");
    // Taking the address off leaves the position, and the other way round.
    let mut a = o["addresses"].clone();
    a.as_object_mut().unwrap().remove("a1");
    let text = lines(&patched(&c, json!({ "addresses": a })));
    assert!(text.contains(&"GEO:37.5;-122.25".into()) && text.contains(&"TZ:+0530".into()) && !text.iter().any(|l| l.starts_with("ADR")), "{text:#?}");
}
