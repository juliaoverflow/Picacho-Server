use super::*;

fn card(lines: &str) -> Comp {
    ical::parse(&format!("BEGIN:VCARD\r\n{lines}END:VCARD\r\n")).unwrap()
}

fn c(kind: &str, value: &str) -> Value {
    json!({"kind": kind, "value": value})
}

fn obj(v: Value) -> Map<String, Value> {
    v.as_object().unwrap().clone()
}

/// A stored card as CardDAV gives it, and read again.
fn stored(c: &Comp) -> (String, Map<String, Value>) {
    let text = ical::serialize(c);
    let back = to_jscontact(&ical::parse(&text).unwrap());
    (text.replace("\r\n ", ""), back)
}

fn oak_st() -> Value {
    json!({"components": [c("number", "54321"), c("separator", " "), c("name", "Oak St"), c("locality", "Reston"), c("region", "VA"), c("separator", " "), c("postcode", "20190")],
        "defaultSeparator": ", ", "isOrdered": true, "full": "54321 Oak St, Reston, VA 20190"})
}

/// RFC 9555 3.3.1's examples (its last has the street's name and number in
/// each other's place, against RFC 9554 2.2).
#[test]
fn rfc_examples() {
    let o = to_jscontact(&card("VERSION:4.0\r\nN;JSCOMPS=\";1;0\":Doe;Jane;;;;;;\r\nFN;DERIVED=TRUE:Jane Doe\r\n"));
    assert_eq!(o["name"], json!({"@type": "Name", "components": [c("given", "Jane"), c("surname", "Doe")], "isOrdered": true}));
    let o = to_jscontact(&card("VERSION:4.0\r\nFN:x\r\nN;JSCOMPS=\";1;2;2,1;0;6;4,1\":Stevenson;John;Philip,Paul;;Jr.,M.D.;;Jr.\r\n"));
    assert_eq!(o["name"]["components"], json!([c("given", "John"), c("given2", "Philip"), c("given2", "Paul"), c("surname", "Stevenson"), c("generation", "Jr."), c("credential", "M.D.")]));
    let o = to_jscontact(&card("VERSION:4.0\r\nFN:x\r\nADR;JSCOMPS=\"s,\\, ;10;s, ;11;3\":;;54321 Oak St;Reston;;;;;;;54321;Oak St;;;;;;\r\n"));
    let a = &o["addresses"]["a1"];
    assert_eq!(a["components"], json!([c("number", "54321"), c("separator", " "), c("name", "Oak St"), c("locality", "Reston")]));
    assert_eq!((&a["defaultSeparator"], &a["isOrdered"], &a["full"]), (&json!(", "), &json!(true), &json!("54321 Oak St, Reston")));
}

#[test]
fn names_keep_their_order() {
    let comps = json!([c("title", "Dr."), c("surname", "Nagy"), c("separator", "-"), c("surname", "Kiss"), c("given", "Anna; \"A\\,^"), c("generation", "Jr."), c("credential", "MD"), c("credential", "Jr.")]);
    for (extra, want) in [(None, None), (Some(", "), Some(", ")), (Some(""), Some(""))] {
        let mut name = json!({"components": comps, "isOrdered": true});
        if let Some(e) = extra {
            name["defaultSeparator"] = json!(e);
        }
        let new = apply_jscontact(None, &obj(json!({"name": name}))).unwrap();
        let (text, back) = stored(&new);
        assert!(text.contains("VERSION:4.0") && text.contains(";JSCOMPS="), "{text}");
        assert_eq!(back["name"]["components"], comps, "{text}");
        assert_eq!((&back["name"]["isOrdered"], back["name"].get("defaultSeparator").and_then(Value::as_str)), (&json!(true), want), "{text}");
    }
    // On vCard 3.0, which most apps write, as X-JSCOMPS.
    let name = json!({"components": [c("surname", "Nagy"), c("given", "Anna")], "isOrdered": true});
    let (text, back) = stored(&apply_jscontact(None, &obj(json!({"name": name}))).unwrap());
    assert!(text.contains("VERSION:3.0") && text.contains("N;X-JSCOMPS=\";0;1\":Nagy;Anna;;;") && text.contains("FN:Nagy Anna"), "{text}");
    assert_eq!(back["name"]["components"], name["components"]);
    // The full name follows the order (RFC 9555 3.1).
    let old = card("VERSION:4.0\r\nUID:u\r\nFN;DERIVED=TRUE:Anna Nagy\r\nN:Nagy;Anna;;;\r\n");
    let mut o = to_jscontact(&old);
    o["name"] = name;
    assert!(stored(&update_jscontact(&old, &o).unwrap()).0.contains("FN;DERIVED=TRUE:Nagy Anna"));
}

#[test]
fn addresses_keep_their_order() {
    let new = apply_jscontact(None, &obj(json!({"addresses": {"a1": oak_st()}}))).unwrap();
    let (text, back) = stored(&new);
    assert!(text.contains("VERSION:4.0") && text.contains(":;;54321 Oak St;Reston;VA;20190;;;;;54321;Oak St;;;;;;"), "{text}");
    for k in ["components", "defaultSeparator", "isOrdered", "full"] {
        assert_eq!(back["addresses"]["a1"][k], oak_st()[k], "{k} {text}");
    }
    // Two of a kind each in their place, a district without a city, and how
    // they're said.
    let a = json!({"components": [{"kind": "district", "value": "Mitte", "phonetic": "ˈmɪtə"}, c("name", "Hof"), {"kind": "name", "value": "Weg, 2", "phonetic": "veːk"}, c("postcode", "10115")], "phoneticSystem": "ipa", "isOrdered": true});
    let (text, back) = stored(&apply_jscontact(None, &obj(json!({"addresses": {"a1": a}}))).unwrap());
    assert_eq!(back["addresses"]["a1"]["components"], a["components"], "{text}");
    // An address vCard 3.0 can say stays there.
    let a = json!({"components": [c("postcode", "1011"), c("locality", "Budapest"), c("name", "Fő utca 1")], "defaultSeparator": ", ", "isOrdered": true});
    let (text, back) = stored(&apply_jscontact(None, &obj(json!({"addresses": {"a1": a}}))).unwrap());
    assert!(text.contains("VERSION:3.0") && text.contains("X-JSCOMPS="), "{text}");
    assert_eq!((&back["addresses"]["a1"]["components"], &back["addresses"]["a1"]["full"]), (&a["components"], &json!("1011, Budapest, Fő utca 1")));
    // On a 3.0 card already there, the parts have a line of their own.
    let old = card("VERSION:3.0\r\nUID:u\r\nFN:A\r\nN:A;;;;\r\n");
    let mut o = to_jscontact(&old);
    o.insert("addresses".into(), json!({"a1": oak_st()}));
    let (text, back) = stored(&update_jscontact(&old, &o).unwrap());
    assert!(text.contains("VERSION:3.0") && text.contains(":;;54321 Oak St;Reston;VA;20190;\r\n"), "{text}");
    for k in ["components", "defaultSeparator", "isOrdered", "full"] {
        assert_eq!(back["addresses"]["a1"][k], oak_st()[k], "{k} {text}");
    }
}

#[test]
fn another_apps_change_drops_an_order_that_no_longer_fits() {
    let line = |v: &str| to_jscontact(&card(&format!("VERSION:4.0\r\nFN:x\r\nN;JSCOMPS=\"s,-;1;0\":{v}\r\n")))["name"].clone();
    // Another name of the same shape is in the same order.
    assert_eq!(line("Roe;Jane;;;")["components"], json!([c("given", "Jane"), c("surname", "Roe")]));
    for v in ["Doe;Jane;Ann;;", "Doe;;;;", "Doe,Roe;Jane;;;", "Doe;Jane;;;;;III"] {
        let n = line(v);
        assert!(n.get("isOrdered").is_none() && n.get("defaultSeparator").is_none(), "{v} {n}");
        assert!(n["components"].as_array().unwrap().iter().all(|c| c["kind"] != "separator"));
    }
    let line = |j: &str| to_jscontact(&card(&format!("VERSION:4.0\r\nFN:x\r\nN;JSCOMPS=\"{j}\":Doe;Jane;;;\r\n")))["name"].clone();
    for bad in ["", ";", ";1", ";1;1", ";1;0;0", ";1;0,1", ";1;9", ";1;x", ";1;-0", "1;1;0", ";1;+0", ";1;99999999999999999999999", ";s,-;s,-", "é"] {
        assert!(line(bad).get("isOrdered").is_none(), "{bad}");
    }
    assert_eq!(line(";1;s,a;s,b;0")["components"], json!([c("given", "Jane"), c("separator", "ab"), c("surname", "Doe")]), "one separator");
}

#[test]
fn a_change_of_order_alone_is_written() {
    let old = card("VERSION:4.0\r\nUID:u\r\nFN:x\r\nN;JSCOMPS=\"s,-;1;0\":Doe;Jane;;;\r\nADR;JSCOMPS=\";5;3\":;;;Reston;;20190;\r\n");
    let mut o = to_jscontact(&old);
    // Nothing changed: the lines stay.
    assert_eq!(stored(&update_jscontact(&old, &o).unwrap()).0.matches("JSCOMPS").count(), 2);
    o["name"]["components"].as_array_mut().unwrap().reverse();
    o["addresses"]["a1"]["components"].as_array_mut().unwrap().reverse();
    let (text, back) = stored(&update_jscontact(&old, &o).unwrap());
    assert!(text.contains("JSCOMPS=\"s,-;0;1\"") && text.contains("JSCOMPS=\";3;5\""), "{text}");
    assert_eq!(back["name"], o["name"]);
    // Not in order any more.
    o["name"] = json!({"components": [c("given", "Jane"), c("surname", "Doe"), c("separator", "-")], "isOrdered": false, "defaultSeparator": "-"});
    let (text, back) = stored(&update_jscontact(&old, &o).unwrap());
    assert!(!text.contains("N;JSCOMPS") && back["name"].get("isOrdered").is_none() && back["name"].get("defaultSeparator").is_none(), "{text}");
}

#[test]
fn another_languages_order() {
    let tokyo = json!({"components": [c("block", "2-7"), c("separator", "-"), c("number", "2"), c("separator", " "), c("district", "Marunouchi"), c("locality", "Chiyoda-ku"), c("region", "Tokyo"), c("postcode", "100-8994")],
        "defaultSeparator": ", ", "full": "2-7-2 Marunouchi, Chiyoda-ku, Tokyo 100-8994", "isOrdered": true});
    let there = json!({"components": [c("region", "東京都"), c("locality", "千代田区"), c("district", "丸ノ内"), c("block", "2-7"), c("separator", "-"), c("number", "2"), c("postcode", "〒100-8994")],
        "defaultSeparator": "", "full": "〒100-8994東京都千代田区丸ノ内2-7-2", "isOrdered": true});
    let (text, back) = stored(&apply_jscontact(None, &obj(json!({"addresses": {"a1": tokyo}, "localizations": {"jp": {"addresses/a1": there}}}))).unwrap());
    assert_eq!(back["addresses"]["a1"]["components"], tokyo["components"], "{text}");
    let patch = &back["localizations"]["jp"];
    assert_eq!((&patch["addresses/a1/components"], &patch["addresses/a1/defaultSeparator"]), (&there["components"], &json!("")), "{text}");
    // The same name in another order.
    let (text, back) = stored(&apply_jscontact(None, &obj(json!({"name": {"components": [c("given", "Anna"), c("surname", "Nagy")], "isOrdered": true}, "localizations": {"hu": {"name/components": [c("surname", "Nagy"), c("given", "Anna")]}}}))).unwrap());
    assert_eq!(back["localizations"]["hu"]["name/components"], json!([c("surname", "Nagy"), c("given", "Anna")]), "{text}");
}

/// A second surname like the first (García García) isn't the first's copy.
#[test]
fn the_same_surname_twice() {
    let name = json!({"components": [c("given", "Ana"), c("surname", "García"), c("surname2", "García")], "isOrdered": true});
    let (text, back) = stored(&apply_jscontact(None, &obj(json!({"name": name}))).unwrap());
    assert!(text.contains(":García,García;Ana;;;;García;"), "{text}");
    assert_eq!(back["name"]["components"], name["components"]);
    let o = to_jscontact(&card("VERSION:4.0\r\nFN:x\r\nN:García,García;Ana;;;;García;\r\n"));
    assert_eq!(o["name"]["components"], name["components"]);
}

#[test]
fn hostile_orders_are_quick() {
    let at = std::time::Instant::now();
    let values = vec!["a"; 200_000].join(",");
    to_jscontact(&card(&format!("VERSION:4.0\r\nFN:x\r\nN;JSCOMPS=\"{}\":{values};;;;{values};{values};{values}\r\n", ";0".repeat(200_000))));
    let all: String = (0..200_000).map(|i| format!(";0,{i}")).collect();
    assert_eq!(to_jscontact(&card(&format!("VERSION:4.0\r\nFN:x\r\nN;JSCOMPS=\"{all}\":{values}\r\n")))["name"]["isOrdered"], json!(true));
    assert!(at.elapsed() < std::time::Duration::from_secs(20), "{:?}", at.elapsed());
}
