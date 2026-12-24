//! Unit tests for src/dav/jscal.rs: alert acknowledgment, override
//! PatchObjects with JSON Pointer keys, duration hardening, and vCard
//! PHONETIC and DERIVED=TRUE in JSContact. Tasks are
//! covered in src/jmap/tasks_tests.rs.
use super::*;

const WEEKLY: &str = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VEVENT\r\nUID:w1\r\nDTSTAMP:20260101T000000Z\r\nDTSTART;TZID=Europe/Berlin:20261201T090000\r\nDURATION:PT1H\r\nSUMMARY:Stand-up\r\nRRULE:FREQ=WEEKLY\r\nBEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT15M\r\nDESCRIPTION:Soon\r\nACKNOWLEDGED:20261201T084600Z\r\nEND:VALARM\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";

#[test]
fn event_alert_acknowledged_roundtrip() {
    let cal = ical::parse(WEEKLY).unwrap();
    let o = to_jscalendar(&cal).unwrap();
    assert_eq!(o["alerts"]["a1"]["acknowledged"], "2026-12-01T08:46:00Z");
    let out = ical::serialize(&apply_jscalendar(Some(&cal), &o).unwrap());
    assert!(out.contains("ACKNOWLEDGED:20261201T084600Z") && out.contains("DESCRIPTION:Soon"), "{out}");
    // A new alert gets the default description and no acknowledgment.
    let mut more = o.clone();
    more["alerts"]["new"] = json!({"@type": "Alert", "trigger": {"@type": "OffsetTrigger", "offset": "-PT1H"}});
    let out = ical::serialize(&apply_jscalendar(Some(&cal), &more).unwrap());
    assert_eq!(out.matches("BEGIN:VALARM").count(), 2, "{out}");
    assert_eq!(out.matches("ACKNOWLEDGED").count(), 1, "{out}");
    assert!(out.contains("DESCRIPTION:Reminder"), "{out}");
}

#[test]
fn event_override_pointer_keys() {
    let cal = ical::parse(WEEKLY).unwrap();
    let mut o = to_jscalendar(&cal).unwrap();
    o.insert("recurrenceOverrides".into(), json!({"2026-12-08T09:00:00": {
        "alerts/a1/acknowledged": null,
        "alerts/a1/trigger/offset": "-PT5M",
        "locations/l1": {"@type": "Location", "name": "Room 2"},
    }}));
    let new = apply_jscalendar(Some(&cal), &o).unwrap();
    let out = ical::serialize(&new);
    assert!(out.contains("RECURRENCE-ID;TZID=Europe/Berlin:20261208T090000") && out.contains("DTSTART;TZID=Europe/Berlin:20261208T090000"), "{out}");
    let occ = new.comps.iter().find(|c| c.prop("RECURRENCE-ID").is_some()).unwrap();
    let alarm = occ.sub("VALARM").next().unwrap();
    assert_eq!(alarm.prop("TRIGGER").unwrap().value, "-PT5M");
    assert!(alarm.prop("ACKNOWLEDGED").is_none());
    assert_eq!(occ.prop("LOCATION").unwrap().value, "Room 2");
    assert!(ical::validate_calendar(&new, &[]).is_ok(), "{out}");
    let back = to_jscalendar(&new).unwrap();
    let ov = &back["recurrenceOverrides"]["2026-12-08T09:00:00"];
    assert_eq!(ov["alerts"]["a1"]["trigger"]["offset"], "-PT5M", "{ov}");
    assert_eq!(ov["locations"]["l1"]["name"], "Room 2", "{ov}");
    // The singular rule works for events too.
    let mut daily = to_jscalendar(&cal).unwrap();
    daily.insert("recurrenceRule".into(), json!({"frequency": "daily", "count": 2}));
    let out = ical::serialize(&apply_jscalendar(Some(&cal), &daily).unwrap());
    assert!(out.contains("RRULE:FREQ=DAILY;COUNT=2") && !out.contains("WEEKLY"), "{out}");
}

#[test]
fn override_nulls_for_what_the_occurrence_lacks() {
    let text = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VEVENT\r\nUID:n1\r\nDTSTAMP:20260101T000000Z\r\nDTSTART:20261201T090000Z\r\nDURATION:PT1H\r\nSUMMARY:Sync\r\nLOCATION:Room 1\r\nRRULE:FREQ=DAILY\r\nEND:VEVENT\r\nBEGIN:VEVENT\r\nUID:n1\r\nDTSTAMP:20260101T000000Z\r\nRECURRENCE-ID:20261202T090000Z\r\nDTSTART:20261202T090000Z\r\nDURATION:PT1H\r\nSUMMARY:Sync\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
    let o = to_jscalendar(&ical::parse(text).unwrap()).unwrap();
    let ov = &o["recurrenceOverrides"]["2026-12-02T09:00:00"];
    assert_eq!(ov["locations"], Value::Null, "{ov}");
    assert!(ov.as_object().unwrap().contains_key("locations"), "{ov}");
    // Written back, the occurrence still has no location.
    let new = apply_jscalendar(Some(&ical::parse(text).unwrap()), &o).unwrap();
    let occ = new.comps.iter().find(|c| c.prop("RECURRENCE-ID").is_some()).unwrap();
    assert!(occ.prop("LOCATION").is_none(), "{}", ical::serialize(&new));
}

#[test]
fn huge_durations_are_invalid_not_a_panic() {
    assert!(ical::parse_duration("P99999999999999999D").is_none());
    assert!(ical::parse_duration("P9999999999999W").is_none());
    assert!(ical::parse_duration("PT9223372036854775807S").is_none());
    assert_eq!(ical::parse_duration("P1DT2H").map(|d| d.as_secs()), Some(93_600));
    let o = json!({"@type": "Event", "title": "x", "start": "2026-12-01T09:00:00", "duration": "P99999999999999999D"});
    assert!(apply_jscalendar(None, o.as_object().unwrap()).is_err());
}

#[test]
fn override_must_be_an_object() {
    let cal = ical::parse(WEEKLY).unwrap();
    let mut o = to_jscalendar(&cal).unwrap();
    o.insert("recurrenceOverrides".into(), json!({"2026-12-08T09:00:00": "excluded"}));
    assert!(apply_jscalendar(Some(&cal), &o).is_err());
    o.insert("recurrenceOverrides".into(), json!(["2026-12-08T09:00:00"]));
    assert!(apply_jscalendar(Some(&cal), &o).is_err());
    // null removes every override.
    o.insert("recurrenceOverrides".into(), json!({"2026-12-08T09:00:00": {"excluded": true}}));
    let with = apply_jscalendar(Some(&cal), &o).unwrap();
    assert!(ical::serialize(&with).contains("EXDATE"));
    o.insert("recurrenceOverrides".into(), Value::Null);
    assert!(!ical::serialize(&apply_jscalendar(Some(&with), &o).unwrap()).contains("EXDATE"));
}

#[test]
fn override_bounds() {
    let cal = ical::parse(WEEKLY).unwrap();
    let mut o = to_jscalendar(&cal).unwrap();
    let start = jiff::civil::date(2026, 12, 1).at(9, 0, 0, 0);
    let many: Map<String, Value> = (0..=MAX_CHANGED_OCCURRENCES as i64).map(|i| ((start + days(7 * i)).strftime("%Y-%m-%dT%H:%M:%S").to_string(), json!({"title": "x"}))).collect();
    o.insert("recurrenceOverrides".into(), Value::Object(many.clone()));
    assert!(apply_jscalendar(Some(&cal), &o).unwrap_err().contains("changed occurrences"));
    // Exclusions don't copy the master, so they aren't counted.
    let excluded: Map<String, Value> = many.keys().map(|k| (k.clone(), json!({"excluded": true}))).collect();
    o.insert("recurrenceOverrides".into(), Value::Object(excluded));
    assert!(apply_jscalendar(Some(&cal), &o).is_ok());
    let deep = vec!["alerts"; MAX_POINTER_DEPTH + 1].join("/");
    o.insert("recurrenceOverrides".into(), json!({"2026-12-08T09:00:00": {deep: true}}));
    assert!(apply_jscalendar(Some(&cal), &o).is_err());
}

#[test]
fn default_alerts_roundtrip_through_valarms() {
    let a = |o: &str| json!({"@type": "Alert", "trigger": {"@type": "OffsetTrigger", "offset": o}, "action": "display"});
    let mut m = Map::new();
    m.insert("before".into(), a("-PT15M"));
    m.insert("at9".into(), json!({"@type": "Alert", "trigger": {"@type": "OffsetTrigger", "offset": "PT9H", "relativeTo": "end"}, "action": "email"}));
    let text = default_alarms_text(&m).unwrap();
    assert_eq!(text.matches("BEGIN:VALARM").count(), 2, "{text}");
    assert!(text.contains("X-JMAP-ID:before") && text.contains("TRIGGER;RELATED=END:PT9H") && text.contains("ACTION:EMAIL"), "{text}");
    assert_eq!(default_alerts_of(&text).unwrap(), m);
    // No alerts is the empty text, and reads back as no alerts.
    assert_eq!(default_alarms_text(&Map::new()).unwrap(), "");
    assert_eq!(default_alerts_of("  \r\n").unwrap(), Map::new());
}

#[test]
fn default_alarms_from_caldav_clients_get_ids() {
    // As Apple Calendar writes them: no ids; ids clashing with ours are renamed.
    let text = "BEGIN:VALARM\r\nX-WR-ALARMUID:1\r\nACTION:DISPLAY\r\nTRIGGER:-PT5M\r\nEND:VALARM\r\nBEGIN:VALARM\r\nX-JMAP-ID:a1\r\nACTION:AUDIO\r\nTRIGGER:-PT1H\r\nEND:VALARM\r\nBEGIN:VALARM\r\nX-JMAP-ID:a1\r\nTRIGGER:-P1D\r\nEND:VALARM\r\n";
    let m = default_alerts_of(text).unwrap();
    assert_eq!(m.keys().cloned().collect::<Vec<_>>(), vec!["a1", "a2", "a3"]);
    assert_eq!(m["a1"]["trigger"]["offset"], "-PT5M");
    assert_eq!(m["a2"]["trigger"]["offset"], "-PT1H");
    assert_eq!(m["a3"]["trigger"]["offset"], "-P1D");
}

#[test]
fn default_alarms_are_validated() {
    let ok = json!({"@type": "Alert", "trigger": {"@type": "OffsetTrigger", "offset": "-PT5M"}});
    let one = |id: &str, a: Value| {
        let mut m = Map::new();
        m.insert(id.into(), a);
        default_alarms_text(&m)
    };
    assert!(one("x", ok.clone()).is_ok());
    assert!(one("", ok.clone()).is_err());
    assert!(one("no spaces", ok.clone()).is_err());
    assert!(one(&"x".repeat(256), ok.clone()).is_err());
    assert!(one("x", json!({"@type": "Event"})).is_err());
    assert!(one("x", json!("-PT5M")).is_err());
    assert!(one("x", json!({"trigger": {"offset": "later"}})).is_err());
    let many: Map<String, Value> = (0..=MAX_DEFAULT_ALERTS).map(|i| (format!("a{i}"), ok.clone())).collect();
    assert!(default_alarms_text(&many).is_err());
    // Longer than what's read back.
    assert!(one("x", json!({"trigger": {"offset": format!("-PT{}5M", "0".repeat(70_000))}})).is_err());
    // What a CalDAV client stores must be VALARMs and nothing else.
    for bad in ["BEGIN:VEVENT\r\nEND:VEVENT\r\n", "TRIGGER:-PT5M\r\n", "BEGIN:VALARM\r\nTRIGGER:-PT5M\r\n", "BEGIN:VALARM\r\nACTION:DISPLAY\r\nEND:VALARM\r\n", "END:X-ALARMS\r\nBEGIN:X-ALARMS\r\n", "garbage"] {
        assert!(default_alerts_of(bad).is_none(), "{bad}");
    }
    assert!(default_alerts_of(&format!("BEGIN:VALARM\r\nTRIGGER:-PT5M\r\nX-PAD:{}\r\nEND:VALARM\r\n", "x".repeat(70_000))).is_none());
}

// ------------------------------------------------------------------ cards

/// RFC 9554 4.6's example: a name and how it's said, paired by ALTID.
const SUN: &str = "BEGIN:VCARD\r\nVERSION:4.0\r\nUID:sun\r\nFN:孫中山\r\nN;ALTID=1;PHONETIC=jyut;SCRIPT=Latn;LANGUAGE=yue:syun1;zung1saan1;man4,jat6sin1;;\r\nN;ALTID=1;LANGUAGE=zh-Hant:孫;中山;文,逸仙;;\r\nADR;ALTID=2;PHONETIC=piny;SCRIPT=Latn:;;Zhōngshān Lù 1;Guǎngzhōu;;;\r\nADR;ALTID=2;TYPE=home:;;中山路1號;廣州;;510000;中國\r\nORG;PHONETIC=ipa:x\r\nORG:Acme\r\nEND:VCARD\r\n";

fn card(text: &str) -> Comp {
    ical::parse(text).unwrap()
}

#[test]
fn phonetic_name_and_address_to_jscontact() {
    let o = to_jscontact(&card(SUN));
    let name = &o["name"];
    assert_eq!(name["phoneticSystem"], "jyut");
    assert_eq!(name["phoneticScript"], "Latn");
    let comps = name["components"].as_array().unwrap();
    let got: Vec<(&str, &str, &str)> = comps.iter().map(|c| (c["kind"].as_str().unwrap(), c["value"].as_str().unwrap(), c["phonetic"].as_str().unwrap_or(""))).collect();
    assert_eq!(got, vec![("given", "中山", "zung1saan1"), ("given2", "文", "man4"), ("given2", "逸仙", "jat6sin1"), ("surname", "孫", "syun1")]);
    assert_eq!(name["full"], "孫中山");
    // The phonetic lines aren't values of their own.
    assert_eq!(o["addresses"].as_object().unwrap().len(), 1);
    assert_eq!(o["organizations"]["o1"]["name"], "Acme");
    let a = &o["addresses"]["a1"];
    assert_eq!(a["phoneticSystem"], "piny");
    assert_eq!(a["phoneticScript"], "Latn");
    assert_eq!(a["contexts"]["private"], true);
    let street = a["components"].as_array().unwrap().iter().find(|c| c["kind"] == "name").unwrap();
    assert_eq!(street["value"], "中山路1號");
    assert_eq!(street["phonetic"], "Zhōngshān Lù 1");
    let city = a["components"].as_array().unwrap().iter().find(|c| c["kind"] == "locality").unwrap();
    assert_eq!(city["phonetic"], "Guǎngzhōu");
    assert!(a["components"].as_array().unwrap().iter().filter(|c| c["kind"] == "postcode").all(|c| c.get("phonetic").is_none()));
}

#[test]
fn phonetic_name_and_address_roundtrip() {
    let c = card(SUN);
    let o = to_jscontact(&c);
    let out = ical::serialize(&apply_jscontact(Some(&c), &o).unwrap());
    assert!(out.contains("N;ALTID=1:孫;中山;文,逸仙;;\r\n"), "{out}");
    assert!(out.contains("N;ALTID=1;PHONETIC=jyut;SCRIPT=Latn:syun1;zung1saan1;man4,jat6sin1;;\r\n"), "{out}");
    let made = ical::parse(&out).unwrap();
    let adrs: Vec<&Prop> = made.props_named("ADR").collect();
    assert_eq!(adrs.len(), 2, "{out}");
    assert_eq!(adrs[0].param("ALTID"), Some("1"));
    assert!(adrs[0].param("PHONETIC").is_none());
    assert_eq!(&value_fields(&adrs[0].value)[..7], ["", "", "中山路1號", "廣州", "", "510000", "中國"]);
    assert_eq!(adrs[1].params[..3], [("ALTID".into(), "1".into()), ("PHONETIC".into(), "piny".into()), ("SCRIPT".into(), "Latn".into())]);
    assert_eq!(&value_fields(&adrs[1].value)[..7], ["", "", "Zhōngshān Lù 1", "Guǎngzhōu", "", "", ""]);
    let back = to_jscontact(&ical::parse(&out).unwrap());
    assert_eq!(back["name"], o["name"]);
    assert_eq!(back["addresses"], o["addresses"]);
}

#[test]
fn phonetic_line_first_is_not_the_name() {
    // Regression: the first N was read as the name even when it was the
    // pronunciation; a PHONETIC line without ALTID goes with the only name.
    let c = card("BEGIN:VCARD\r\nVERSION:4.0\r\nUID:k\r\nFN:山田太郎\r\nN;PHONETIC=script;SCRIPT=kana:やまだ;たろう;;;\r\nN:山田;太郎;;;\r\nEND:VCARD\r\n");
    let o = to_jscontact(&c);
    let name = &o["name"];
    assert_eq!(name["phoneticScript"], "Kana");
    assert!(name.get("phoneticSystem").is_none(), "{name}");
    assert_eq!(name["components"][0], json!({"kind": "given", "value": "太郎", "phonetic": "たろう"}));
    assert_eq!(name["components"][1], json!({"kind": "surname", "value": "山田", "phonetic": "やまだ"}));
    let out = ical::serialize(&apply_jscontact(Some(&c), &o).unwrap());
    assert!(out.contains("N;ALTID=1;PHONETIC=script;SCRIPT=Kana:やまだ;たろう;;;\r\n") && out.contains("N;ALTID=1:山田;太郎;;;\r\n"), "{out}");
    // Taking the pronunciation away takes its line too.
    let mut plain = o.clone();
    plain["name"] = json!({"full": "山田太郎", "components": [{"kind": "given", "value": "太郎"}, {"kind": "surname", "value": "山田"}]});
    let out = ical::serialize(&apply_jscontact(Some(&c), &plain).unwrap());
    assert!(!out.contains("PHONETIC") && !out.contains("ALTID") && out.contains("N:山田;太郎;;;\r\n"), "{out}");
}

#[test]
fn phonetic_in_vcard3_uses_apple_lines() {
    let c = card("BEGIN:VCARD\r\nVERSION:3.0\r\nUID:a\r\nFN:Ana Ek\r\nN:Ek;Ana;;;\r\nX-PHONETIC-FIRST-NAME:AH-nah\r\nX-PHONETIC-LAST-NAME:Ehk\r\nEND:VCARD\r\n");
    let o = to_jscontact(&c);
    assert_eq!(o["name"]["components"][0]["phonetic"], "AH-nah");
    assert_eq!(o["name"]["components"][1]["phonetic"], "Ehk");
    let mut changed = o.clone();
    changed["name"]["components"][1]["phonetic"] = json!("Ek");
    let out = ical::serialize(&apply_jscontact(Some(&c), &changed).unwrap());
    assert!(out.contains("X-PHONETIC-FIRST-NAME:AH-nah\r\n") && out.contains("X-PHONETIC-LAST-NAME:Ek\r\n"), "{out}");
    // vCard 3.0 has one N and no RFC 9554 parameters.
    assert_eq!(out.matches("\r\nN").count(), 1, "{out}");
    assert!(!out.contains("PHONETIC=") && !out.contains("DERIVED"), "{out}");
}

#[test]
fn new_card_with_phonetics_is_vcard4() {
    let o = json!({"@type": "Card", "uid": "n1",
        "name": {"components": [{"kind": "given", "value": "Ana", "phonetic": "ˈana"}, {"kind": "surname", "value": "Ek", "phonetic": "eːk"}], "phoneticSystem": "ipa"},
        "media": {"p": {"@type": "Media", "kind": "photo", "uri": "data:image/png;base64,AAAA"}}});
    let made = apply_jscontact(None, o.as_object().unwrap()).unwrap();
    let out = ical::serialize(&made);
    assert!(out.contains("VERSION:4.0"), "{out}");
    // No full name given: derived from the components (RFC 9554 4.4).
    assert!(out.contains("FN;DERIVED=TRUE:Ana Ek\r\n"), "{out}");
    assert!(out.contains("N;ALTID=1;PHONETIC=ipa:eːk;ˈana;;;\r\n"), "{out}");
    assert!(out.contains("PHOTO:data:image/png;base64,AAAA\r\n"), "{out}");
    let back = to_jscontact(&made);
    assert_eq!(back["name"]["phoneticSystem"], "ipa");
    assert!(back["name"].get("full").is_none());
    // Without phonetics or derived values a new card stays 3.0.
    let plain = apply_jscontact(None, json!({"name": {"full": "Bo"}}).as_object().unwrap()).unwrap();
    assert_eq!(plain.prop("VERSION").unwrap().value, "3.0");
    assert!(plain.prop("FN").unwrap().params.is_empty());
}

#[test]
fn derived_full_name() {
    let c = card("BEGIN:VCARD\r\nVERSION:4.0\r\nUID:d\r\nFN;DERIVED=TRUE:Dr. Ana Ek\r\nN:Ek;Ana;;Dr.;\r\nEMAIL:ana@x.test\r\nEND:VCARD\r\n");
    let o = to_jscontact(&c);
    assert!(o["name"].get("full").is_none(), "{}", o["name"]);
    // Written back unchanged, the card's own derivation stays.
    let out = ical::serialize(&apply_jscontact(Some(&c), &o).unwrap());
    assert!(out.contains("FN;DERIVED=TRUE:Dr. Ana Ek\r\n"), "{out}");
    // A full name equal to it keeps it derived.
    let mut same = o.clone();
    same["name"]["full"] = json!("Dr. Ana Ek");
    let out = ical::serialize(&apply_jscontact(Some(&c), &same).unwrap());
    assert!(out.contains("FN;DERIVED=TRUE:Dr. Ana Ek\r\n"), "{out}");
    // The name changed: derived again, from the new name.
    let mut renamed = o.clone();
    renamed["name"]["components"][1]["value"] = json!("Anna");
    let out = ical::serialize(&apply_jscontact(Some(&c), &renamed).unwrap());
    assert!(out.contains("FN;DERIVED=TRUE:Anna Ek\r\n") && out.contains("N:Ek;Anna;;Dr.;\r\n"), "{out}");
    // A full name of one's own isn't derived.
    let mut own = o.clone();
    own["name"]["full"] = json!("Ana");
    let out = ical::serialize(&apply_jscontact(Some(&c), &own).unwrap());
    assert!(out.contains("FN:Ana\r\n"), "{out}");
    // Without components, a derived FN is still the only name there is.
    let bare = to_jscontact(&card("BEGIN:VCARD\r\nVERSION:4.0\r\nUID:e\r\nFN;DERIVED=TRUE:ana@x.test\r\nEND:VCARD\r\n"));
    assert_eq!(bare["name"]["full"], "ana@x.test");
}

#[test]
fn derived_lines_roundtrip() {
    let c = card("BEGIN:VCARD\r\nVERSION:4.0\r\nUID:d2\r\nFN:Ana\r\nEMAIL;DERIVED=TRUE:ana@x.test\r\nEMAIL:other@x.test\r\nTEL;DERIVED=TRUE:+1 555\r\nADR;DERIVED=TRUE:;;1 Main St;Springfield;;;\r\nORG;DERIVED=TRUE:Acme\r\nNOTE;DERIVED=true:n\r\nURL;DERIVED=TRUE:https://x.test\r\nLANG;DERIVED=TRUE:en\r\nPRONOUNS;DERIVED=TRUE:she/her\r\nEND:VCARD\r\n");
    let o = to_jscontact(&c);
    let d = json!({"derived": "true"});
    assert_eq!(o["emails"]["e1"]["vCardParams"], d);
    assert!(o["emails"]["e2"].get("vCardParams").is_none());
    for (k, id) in [("phones", "t1"), ("addresses", "a1"), ("organizations", "o1"), ("notes", "n1"), ("links", "k1"), ("preferredLanguages", "l1")] {
        assert_eq!(o[k][id]["vCardParams"], d, "{k}");
    }
    assert_eq!(o["speakToAs"]["pronouns"]["k1"]["vCardParams"], d);
    let out = ical::serialize(&apply_jscontact(Some(&c), &o).unwrap());
    for want in ["EMAIL;DERIVED=TRUE:ana@x.test\r\n", "EMAIL:other@x.test\r\n", "TEL;DERIVED=TRUE:+1 555\r\n", "ORG;DERIVED=TRUE:Acme\r\n", "NOTE;DERIVED=TRUE:n\r\n", "URL;DERIVED=TRUE:https://x.test\r\n", "LANG;DERIVED=TRUE:en\r\n", "PRONOUNS;DERIVED=TRUE:she/her\r\n"] {
        assert!(out.contains(want), "{want} missing: {out}");
    }
    let adr = ical::parse(&out).unwrap().prop("ADR").cloned().unwrap();
    assert!(is_derived(&adr), "{out}");
    // A derived value edited is no longer what was derived.
    let mut edited = o.clone();
    edited["emails"]["e1"]["address"] = json!("ana@y.test");
    let out = ical::serialize(&apply_jscontact(Some(&c), &edited).unwrap());
    assert!(out.contains("EMAIL:ana@y.test\r\n"), "{out}");
    assert_eq!(out.matches("DERIVED").count(), 7, "{out}");
}

#[test]
fn escaped_separators_in_structured_values() {
    assert_eq!(split_escaped("a\\;b;c\\\\;d", ';'), vec!["a\\;b", "c\\\\", "d"]);
    assert!(same_value(";;1 Main St;Town", ";;1 Main St;Town;;;"));
    assert!(!same_value("a;b", "a;c"));
    let o = to_jscontact(&card("BEGIN:VCARD\r\nVERSION:4.0\r\nUID:s\r\nFN:x\r\nN:Smith\\; Jr;Jo\\,Ann;;;\r\nEND:VCARD\r\n"));
    let comps = o["name"]["components"].as_array().unwrap();
    assert_eq!(comps[0]["value"], "Jo,Ann");
    assert_eq!(comps[1]["value"], "Smith; Jr");
}

#[test]
fn vcard3_keeps_every_pronunciation() {
    // vCard 3.0 has no PHONETIC: X-PHONETIC-N (with X-PHONETIC/X-SCRIPT)
    // keeps the system, script and every field, X-PHONETIC-ADR (paired by
    // X-ALTID) the addresses', next to Apple's lines.
    let c = card("BEGIN:VCARD\r\nVERSION:3.0\r\nUID:v3\r\nFN:Dr. Ana Ek\r\nN:Ek;Ana;;Dr.;\r\nADR;TYPE=home:;;Storgatan 1;Lund;;;\r\nEND:VCARD\r\n");
    let mut o = to_jscontact(&c);
    o["name"] = json!({"@type": "Name", "full": "Dr. Ana Ek", "phoneticSystem": "ipa", "phoneticScript": "Latn", "components": [
        {"kind": "title", "value": "Dr.", "phonetic": "ˈdɔktor"}, {"kind": "given", "value": "Ana", "phonetic": "ˈana"}, {"kind": "surname", "value": "Ek", "phonetic": "eːk"}]});
    o["addresses"]["a1"]["phoneticSystem"] = json!("ipa");
    o["addresses"]["a1"]["components"][0]["phonetic"] = json!("ˈstuːrˌɡɑːtan ˈɛt");
    let made = apply_jscontact(Some(&c), &o).unwrap();
    let out = ical::serialize(&made);
    assert_eq!(made.prop("VERSION").unwrap().value, "3.0");
    assert!(out.contains("X-PHONETIC-N;X-PHONETIC=ipa;X-SCRIPT=Latn:eːk;ˈana;;ˈdɔktor;\r\n"), "{out}");
    assert!(out.contains("X-PHONETIC-FIRST-NAME:ˈana\r\n") && out.contains("X-PHONETIC-LAST-NAME:eːk\r\n"), "{out}");
    let adr = made.prop("ADR").unwrap();
    assert_eq!(adr.param("X-ALTID"), Some("1"), "{out}");
    let x_adr = made.prop("X-PHONETIC-ADR").unwrap();
    assert_eq!(x_adr.param("X-ALTID"), Some("1"));
    assert_eq!(x_adr.param("X-PHONETIC"), Some("ipa"));
    // No RFC 9554 parameter or second N in a 3.0 card.
    assert_eq!(made.props_named("N").count(), 1);
    assert!(!made.props.iter().any(|x| x.param("PHONETIC").is_some() || x.param("ALTID").is_some()), "{out}");
    let back = to_jscontact(&made);
    assert_eq!(back["name"], o["name"]);
    assert_eq!(back["addresses"]["a1"]["phoneticSystem"], "ipa");
    assert_eq!(back["addresses"]["a1"]["components"][0]["phonetic"], "ˈstuːrˌɡɑːtan ˈɛt");
    // Another app changing Apple's line wins over X-PHONETIC-N; removing
    // one removes that pronunciation.
    let edited = out.replace("X-PHONETIC-FIRST-NAME:ˈana", "X-PHONETIC-FIRST-NAME:AH-nah").replace("X-PHONETIC-LAST-NAME:eːk\r\n", "");
    let back = to_jscontact(&ical::parse(&edited).unwrap());
    let comps = back["name"]["components"].as_array().unwrap();
    assert_eq!(comps[0]["phonetic"], "ˈdɔktor");
    assert_eq!(comps[1]["phonetic"], "AH-nah");
    assert!(comps[2].get("phonetic").is_none(), "{comps:?}");
}

#[test]
fn organization_pronunciation() {
    let c = card("BEGIN:VCARD\r\nVERSION:4.0\r\nUID:o\r\nFN:x\r\nORG;ALTID=1:株式会社ABC;営業部\r\nORG;ALTID=1;PHONETIC=script;SCRIPT=Kana:かぶしきがいしゃエービーシー;えいぎょうぶ\r\nEND:VCARD\r\n");
    let o = to_jscontact(&c);
    let org = &o["organizations"]["o1"];
    assert_eq!(org["pinal.tech:phonetic"], "かぶしきがいしゃエービーシー", "{org}");
    assert_eq!(org["pinal.tech:phoneticScript"], "Kana");
    assert!(org.get("pinal.tech:phoneticSystem").is_none());
    assert_eq!(org["units"][0]["pinal.tech:phonetic"], "えいぎょうぶ");
    let made = apply_jscontact(Some(&c), &o).unwrap();
    let orgs: Vec<&Prop> = made.props_named("ORG").collect();
    assert_eq!(orgs.len(), 2);
    assert_eq!((orgs[0].params.clone(), orgs[0].value.as_str()), (vec![("ALTID".into(), "1".into())], "株式会社ABC;営業部"));
    assert_eq!(orgs[1].params, [("ALTID".into(), "1".into()), ("PHONETIC".into(), "script".into()), ("SCRIPT".into(), "Kana".into())]);
    assert_eq!(orgs[1].value, "かぶしきがいしゃエービーシー;えいぎょうぶ");
    // An app that doesn't know the vendor properties keeps the line while
    // the organization is the same…
    let plain = json!({"organizations": {"o1": {"@type": "Organization", "name": "株式会社ABC", "units": [{"@type": "OrgUnit", "name": "営業部"}]}}});
    let made = apply_jscontact(Some(&c), plain.as_object().unwrap()).unwrap();
    let orgs: Vec<&Prop> = made.props_named("ORG").collect();
    assert_eq!(orgs.len(), 2);
    assert_eq!(orgs[0].param("ALTID"), Some("1"));
    assert_eq!(orgs[1].value, "かぶしきがいしゃエービーシー;えいぎょうぶ");
    // …and drops it once it's another organization, or the pronunciation
    // is taken off.
    let other = json!({"organizations": {"o1": {"name": "XYZ"}}});
    let out = ical::serialize(&apply_jscontact(Some(&c), other.as_object().unwrap()).unwrap());
    assert!(out.contains("ORG:XYZ\r\n") && !out.contains("PHONETIC"), "{out}");
    let off = json!({"organizations": {"o1": {"name": "株式会社ABC", "units": [{"name": "営業部"}], "pinal.tech:phonetic": null}}});
    let out = ical::serialize(&apply_jscontact(Some(&c), off.as_object().unwrap()).unwrap());
    assert!(!out.contains("PHONETIC") && !out.contains("ALTID"), "{out}");
    // vCard 3.0: Apple's X-PHONETIC-ORG, read and written.
    let c3 = card("BEGIN:VCARD\r\nVERSION:3.0\r\nUID:o3\r\nFN:x\r\nORG:Ikea\r\nX-PHONETIC-ORG:ee-KAY-uh\r\nEND:VCARD\r\n");
    let o3 = to_jscontact(&c3);
    assert_eq!(o3["organizations"]["o1"]["pinal.tech:phonetic"], "ee-KAY-uh");
    let mut ch = o3.clone();
    ch["organizations"]["o1"]["pinal.tech:phonetic"] = json!("ih-KEE-uh");
    let out = ical::serialize(&apply_jscontact(Some(&c3), &ch).unwrap());
    assert!(out.contains("ORG:Ikea\r\n") && out.contains("X-PHONETIC-ORG:ih-KEE-uh\r\n") && out.matches("ORG").count() == 2, "{out}");
}

#[test]
fn other_languages_names_are_localizations() {
    let c = card(SUN);
    let mut text = SUN.replace("FN:孫中山\r\n", "FN;ALTID=1;LANGUAGE=zh-Hant:孫中山\r\nFN;ALTID=1;LANGUAGE=en:Sun Yat-sen\r\n");
    text = text.replace("ORG;PHONETIC=ipa:x\r\n", "N;ALTID=1;LANGUAGE=en:Sun;Yat-sen;;;\r\n");
    let c2 = card(&text);
    let o = to_jscontact(&c2);
    // The name is still the first; English is a patch by field, without
    // the Chinese pronunciation.
    assert_eq!(o["name"]["full"], "孫中山");
    assert_eq!(o["name"]["phoneticSystem"], "jyut");
    let en = &o["localizations"]["en"];
    assert_eq!(en["name/full"], "Sun Yat-sen", "{en}");
    assert_eq!(en["name/components"], json!([{"kind": "given", "value": "Yat-sen"}, {"kind": "surname", "value": "Sun"}]));
    assert_eq!(en["name/phoneticSystem"], Value::Null, "{en}");
    assert!(en.as_object().unwrap().contains_key("name/phoneticSystem"));
    assert!(to_jscontact(&c).get("localizations").is_none());
    // Writing only the name keeps the other languages' lines and ALTID.
    let name_only = json!({"name": o["name"].clone()});
    let made = apply_jscontact(Some(&c2), name_only.as_object().unwrap()).unwrap();
    let out = ical::serialize(&made);
    assert!(out.contains("FN;ALTID=1;LANGUAGE=en:Sun Yat-sen\r\n") && out.contains("N;ALTID=1;LANGUAGE=en:Sun;Yat-sen;;;\r\n"), "{out}");
    assert_eq!(to_jscontact(&made)["localizations"], o["localizations"]);
    // The whole card back, unchanged.
    let made = apply_jscontact(Some(&c2), &o).unwrap();
    assert_eq!(to_jscontact(&made)["localizations"], o["localizations"], "{}", ical::serialize(&made));
    // Localizations rewrite them: by path or whole; null removes one.
    let loc = json!({"localizations": {"fr": {"name/full": "Sun Yat-sen (fr)"}, "en": null}});
    let made = apply_jscontact(Some(&c2), loc.as_object().unwrap()).unwrap();
    let out = ical::serialize(&made);
    assert!(out.contains("FN;ALTID=1;LANGUAGE=fr:Sun Yat-sen (fr)\r\n") && !out.contains("LANGUAGE=en"), "{out}");
    // Only the full name is French: no French N.
    assert!(!out.contains("\nN;ALTID=1;LANGUAGE=fr"), "{out}");
    assert_eq!(to_jscontact(&made)["localizations"]["fr"]["name/full"], "Sun Yat-sen (fr)");
    let whole = json!({"localizations": {"de": {"name": {"full": "Sun Yat-sen (de)", "components": [{"kind": "surname", "value": "Sun"}]}}}});
    let out = ical::serialize(&apply_jscontact(Some(&c2), whole.as_object().unwrap()).unwrap());
    assert!(out.contains("FN;ALTID=1;LANGUAGE=de:Sun Yat-sen (de)\r\n") && out.contains("N;ALTID=1;LANGUAGE=de:Sun;;;;\r\n"), "{out}");
    // A new card with localized names is vCard 4.0, its name given an ALTID.
    let new = json!({"name": {"full": "Ana"}, "localizations": {"sv": {"name/full": "Anna"}}});
    let made = apply_jscontact(None, new.as_object().unwrap()).unwrap();
    let out = ical::serialize(&made);
    assert!(out.contains("VERSION:4.0") && out.contains("FN;ALTID=1:Ana\r\n") && out.contains("FN;ALTID=1;LANGUAGE=sv:Anna\r\n"), "{out}");
    // Bad language tags and paths of other properties are ignored.
    let bad = json!({"localizations": {"x;y": {"name/full": "z"}, "fr": {"emails/e1/address": "a@b"}}});
    let out = ical::serialize(&apply_jscontact(Some(&c2), bad.as_object().unwrap()).unwrap());
    assert!(!out.contains("LANGUAGE=x") && !out.contains("LANGUAGE=fr"), "{out}");
}

#[test]
fn titles_nicknames_and_their_localizations() {
    let c = card("BEGIN:VCARD\r\nVERSION:4.0\r\nUID:t\r\nFN:Sophie Chen\r\nitem1.ORG:Acme\r\nitem1.TITLE;ALTID=1:Researcher\r\nitem1.TITLE;ALTID=1;LANGUAGE=fr:Chercheuse\r\nROLE:Lead\r\nNICKNAME;TYPE=home:Soph,Fifi\r\nNOTE;ALTID=n:Met in Lyon\r\nNOTE;ALTID=n;LANGUAGE=fr:Rencontrée à Lyon\r\nADR;ALTID=2:;;1 Main St;Springfield;;;\r\nADR;ALTID=2;LANGUAGE=fr:;;1 rue Principale;Springfield;;;\r\nEND:VCARD\r\n");
    let o = to_jscontact(&c);
    assert_eq!(o["titles"]["t1"], json!({"@type": "Title", "name": "Researcher", "organizationId": "o1"}));
    assert_eq!(o["titles"]["t2"], json!({"@type": "Title", "name": "Lead", "kind": "role"}));
    assert_eq!(o["nicknames"]["n1"]["name"], "Soph");
    assert_eq!(o["nicknames"]["n1-2"]["name"], "Fifi");
    assert_eq!(o["nicknames"]["n1"]["contexts"]["private"], true);
    assert_eq!(o["organizations"]["o1"]["name"], "Acme");
    // The French versions, by field (as RFC 9553 2.7.1's example).
    let fr = o["localizations"]["fr"].as_object().unwrap();
    assert_eq!(fr["titles/t1/name"], "Chercheuse", "{fr:?}");
    assert_eq!(fr["notes/n1/note"], "Rencontrée à Lyon");
    assert!(fr["addresses/a1/full"].as_str().unwrap().contains("rue Principale"));
    assert!(!fr.keys().any(|k| k.starts_with("name")), "{fr:?}");
    // Back unchanged; then the title's French changes, the rest stays.
    let made = apply_jscontact(Some(&c), &o).unwrap();
    let back = to_jscontact(&made);
    for k in ["titles", "nicknames", "localizations", "notes"] {
        assert_eq!(back[k], o[k], "{k}: {}", ical::serialize(&made));
    }
    let out = ical::serialize(&made);
    assert!(out.contains("item1.ORG:Acme\r\nitem1.TITLE;ALTID=1:Researcher\r\n"), "{out}");
    assert!(out.contains("NOTE;ALTID=n:Met in Lyon\r\n") && out.contains("ADR;ALTID=2;"), "{out}");
    assert!(out.contains("NICKNAME;TYPE=HOME:Soph,Fifi\r\n"), "{out}");
    let mut ch = o.clone();
    ch["localizations"]["fr"]["titles/t1/name"] = json!("Chercheuse principale");
    let out = ical::serialize(&apply_jscontact(Some(&c), &ch).unwrap());
    assert!(out.contains("TITLE;ALTID=1;LANGUAGE=fr:Chercheuse principale\r\n") && !out.contains(":Chercheuse\r\n"), "{out}");
    assert!(out.contains("NOTE;ALTID=n;LANGUAGE=fr:Rencontrée à Lyon\r\n"), "{out}");
    // A new title, linked to the organization, shares a group with it.
    let new = json!({"organizations": {"o": {"name": "Acme"}}, "titles": {"t": {"name": "CTO", "organizationId": "o"}, "u": {"name": "Mentor", "kind": "role"}}});
    let made = apply_jscontact(None, new.as_object().unwrap()).unwrap();
    let org = made.prop("ORG").unwrap();
    let title = made.prop("TITLE").unwrap();
    assert!(org.group().is_some() && org.group() == title.group(), "{}", ical::serialize(&made));
    assert!(made.prop("ROLE").unwrap().group().is_none());
    assert_eq!(to_jscontact(&made)["titles"]["t1"]["organizationId"], "o1");
}

#[test]
fn groups_and_labels() {
    // Apple's grouped lines are read, and labels kept as `label`.
    let c = card("BEGIN:VCARD\r\nVERSION:3.0\r\nUID:g\r\nFN:María\r\nN:García;María;;;\r\nitem1.EMAIL;TYPE=INTERNET:maria@example.es\r\nitem1.X-ABLabel:_$!<Work>!$_\r\nitem2.TEL:+34 600\r\nitem2.X-ABLabel:School\r\nitem3.URL:https://m.example\r\nitem3.X-ABLabel:Blog\r\nitem4.ADR:;;Calle 1;Madrid;;;\r\nitem4.X-ABADR:es\r\nEND:VCARD\r\n");
    let o = to_jscontact(&c);
    assert_eq!(o["emails"]["e1"], json!({"@type": "EmailAddress", "address": "maria@example.es", "label": "_$!<Work>!$_"}));
    assert_eq!(o["phones"]["t1"]["label"], "School");
    assert_eq!(o["links"]["k1"]["label"], "Blog");
    assert_eq!(o["addresses"]["a1"]["components"][0]["value"], "Calle 1");
    // Written back, each label is with its line again; a line gone takes
    // its label (and Apple's other group lines) with it.
    let mut ch = o.clone();
    ch["phones"] = json!({"t1": {"@type": "Phone", "number": "+34 700", "label": "Mobile"}});
    ch["addresses"] = json!({});
    let made = apply_jscontact(Some(&c), &ch).unwrap();
    let out = ical::serialize(&made);
    let tel = made.prop("TEL").unwrap();
    let g = tel.group().unwrap();
    assert!(made.props.iter().any(|x| x.is("X-ABLABEL") && x.group() == Some(g) && x.value == "Mobile"), "{out}");
    assert!(!out.contains("School") && !out.contains("X-ABADR") && !out.contains("ADR:"), "{out}");
    assert_eq!(made.props.iter().filter(|x| x.is("X-ABLABEL")).count(), 3, "{out}");
    let back = to_jscontact(&made);
    assert_eq!(back["emails"]["e1"]["label"], "_$!<Work>!$_");
    assert_eq!(back["phones"]["t1"]["label"], "Mobile");
    assert_eq!(back["links"]["k1"]["label"], "Blog");
    // Groups are told apart from each other.
    let groups: Vec<&str> = made.props.iter().filter(|x| x.is("X-ABLABEL")).filter_map(|x| x.group()).collect();
    let mut uniq = groups.clone();
    uniq.sort_unstable();
    uniq.dedup();
    assert_eq!(uniq.len(), groups.len(), "{out}");
}

#[test]
fn json_text_cannot_start_a_line() {
    let o = json!({"name": {"components": [{"kind": "given", "value": "A\rX-EVIL:1", "phonetic": "b\rX-EVIL:2"}], "phoneticSystem": "ipa"},
        "organizations": {"o1": {"name": "O", "pinal.tech:phonetic": "o\rX-EVIL:3"}},
        "localizations": {"en": {"name/full": "E\rX-EVIL:4"}}});
    let out = ical::serialize(&apply_jscontact(None, o.as_object().unwrap()).unwrap());
    assert!(!out.contains('\r') || out.split("\r\n").all(|l| !l.contains('\r')), "{out:?}");
    assert!(!out.contains("\r\nX-EVIL") && !out.contains("\rX-EVIL"), "{out:?}");
    let back = ical::parse(&out).unwrap();
    assert!(back.props.iter().all(|x| x.name != "X-EVIL"));
}

#[test]
fn localizations_are_bounded() {
    let c = card("BEGIN:VCARD\r\nVERSION:4.0\r\nUID:b\r\nFN:A\r\nNICKNAME:a\r\nEND:VCARD\r\n");
    let many: Map<String, Value> = (0..=MAX_LOCALIZED).map(|i| (format!("nicknames/x{i}/name"), json!("z"))).collect();
    let o = json!({"localizations": {"fr": many}});
    assert!(apply_jscontact(Some(&c), o.as_object().unwrap()).is_err());
    let bad_path = json!({"localizations": {"fr": {"": "z"}}});
    assert!(apply_jscontact(Some(&c), bad_path.as_object().unwrap()).is_err());
}

fn calendar_with(props: Value) -> crate::dav::Node {
    crate::dav::Node {
        id: 1,
        principal_id: 1,
        path: "calendars/default".into(),
        parent: "calendars".into(),
        collection: true,
        kind: "calendar".into(),
        blob: String::new(),
        size: 0,
        etag: String::new(),
        ctype: String::new(),
        props: props.as_object().cloned().unwrap_or_default(),
        uid: String::new(),
        comp: String::new(),
        dtstart: None,
        dtend: None,
        created_at: 0,
        updated_at: 0,
        resource_id: 1,
    }
}

fn defaults(timed: &str, all_day: &str) -> crate::dav::Node {
    let one = |o: &str| {
        let mut m = Map::new();
        m.insert("d".into(), json!({"@type": "Alert", "trigger": {"@type": "OffsetTrigger", "offset": o}}));
        default_alarms_text(&m).unwrap()
    };
    calendar_with(json!({"alarm_vevent_datetime": one(timed), "alarm_vevent_date": one(all_day), "alarm_vtodo_datetime": one("-PT2M")}))
}

#[test]
fn use_default_alerts_puts_the_calendars_alarms_in_place() {
    let coll = defaults("-PT15M", "-PT15H");
    let ev = json!({"@type": "Event", "uid": "u1", "title": "T", "start": "2026-12-01T09:00:00", "timeZone": "Europe/Berlin", "duration": "PT1H",
        "useDefaultAlerts": true, "alerts": {"own": {"@type": "Alert", "trigger": {"@type": "OffsetTrigger", "offset": "-PT1M"}}}});
    let mut cal = apply_jscalendar(None, ev.as_object().unwrap()).unwrap();
    assert!(apply_default_alarms(&mut cal, &coll));
    let text = ical::serialize(&cal);
    // CalDAV sees only the default (the event's own alert is ignored).
    assert_eq!(text.matches("BEGIN:VALARM").count(), 1, "{text}");
    assert!(text.contains("TRIGGER:-PT15M") && text.contains("X-JMAP-DEFAULT-ALARM:TRUE") && text.contains("X-JMAP-USEDEFAULTALERTS:TRUE"), "{text}");
    assert!(!text.contains("X-JMAP-ID"), "{text}");
    // JMAP reads the flag, not the defaults as the event's alerts.
    let o = to_jscalendar(&cal).unwrap();
    assert_eq!(o["useDefaultAlerts"], true);
    assert!(o.get("alerts").is_none(), "{o:?}");
    // Applying again changes nothing; new defaults replace the old ones.
    assert!(!apply_default_alarms(&mut cal, &coll));
    assert!(apply_default_alarms(&mut cal, &defaults("-PT30M", "-PT15H")));
    let text = ical::serialize(&cal);
    assert!(text.contains("TRIGGER:-PT30M") && !text.contains("TRIGGER:-PT15M"), "{text}");
    // All-day events take the other set.
    let day = json!({"@type": "Event", "uid": "u2", "title": "D", "start": "2026-12-01T00:00:00", "showWithoutTime": true, "duration": "P1D", "useDefaultAlerts": true});
    let mut cal2 = apply_jscalendar(None, day.as_object().unwrap()).unwrap();
    apply_default_alarms(&mut cal2, &coll);
    assert!(ical::serialize(&cal2).contains("TRIGGER:-PT15H"));
    // Turned off: the defaults go, own alerts can be set again.
    let off = json!({"useDefaultAlerts": false, "alerts": {"a1": {"@type": "Alert", "trigger": {"@type": "OffsetTrigger", "offset": "-PT5M"}}}});
    let mut cal = apply_jscalendar(Some(&cal), off.as_object().unwrap()).unwrap();
    apply_default_alarms(&mut cal, &coll);
    let text = ical::serialize(&cal);
    assert!(text.contains("TRIGGER:-PT5M") && !text.contains("X-JMAP-DEFAULT-ALARM") && !text.contains("USEDEFAULTALERTS"), "{text}");
    assert!(to_jscalendar(&cal).unwrap().get("useDefaultAlerts").is_none());
}

#[test]
fn use_default_alerts_on_tasks_and_bad_values() {
    let coll = defaults("-PT15M", "-PT15H");
    // A task with a due time takes the VTODO defaults; one with no dates none.
    let t = json!({"@type": "Task", "uid": "t1", "title": "T", "due": "2026-12-01T09:00:00", "timeZone": "Europe/Berlin", "useDefaultAlerts": true});
    let mut cal = apply_jscalendar(None, t.as_object().unwrap()).unwrap();
    apply_default_alarms(&mut cal, &coll);
    assert!(ical::serialize(&cal).contains("TRIGGER:-PT2M"));
    let t = json!({"@type": "Task", "uid": "t2", "title": "T", "useDefaultAlerts": true});
    let mut cal = apply_jscalendar(None, t.as_object().unwrap()).unwrap();
    apply_default_alarms(&mut cal, &coll);
    assert!(!ical::serialize(&cal).contains("BEGIN:VALARM"));
    // A calendar without defaults: no alarms.
    let ev = json!({"@type": "Event", "uid": "u3", "title": "T", "start": "2026-12-01T09:00:00", "duration": "PT1H", "useDefaultAlerts": true});
    let mut cal = apply_jscalendar(None, ev.as_object().unwrap()).unwrap();
    assert!(!apply_default_alarms(&mut cal, &calendar_with(json!({}))));
    assert!(apply_jscalendar(None, json!({"@type": "Event", "uid": "u4", "useDefaultAlerts": "yes"}).as_object().unwrap()).is_err());
}

#[test]
fn occurrences_keep_what_json_does_not_describe() {
    let text = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VEVENT\r\nUID:k1\r\nDTSTAMP:20260101T000000Z\r\nDTSTART:20261201T090000Z\r\nDURATION:PT1H\r\nSUMMARY:Sync\r\nX-MASTER:m\r\nRRULE:FREQ=DAILY\r\nEND:VEVENT\r\nBEGIN:VEVENT\r\nUID:k1\r\nDTSTAMP:20260101T000000Z\r\nRECURRENCE-ID:20261202T090000Z\r\nDTSTART:20261202T100000Z\r\nDURATION:PT1H\r\nSUMMARY:Sync\r\nX-OCC:own\r\nCREATED:20260101T000000Z\r\nBEGIN:VRESOURCE\r\nUID:r1\r\nNAME:Projector\r\nEND:VRESOURCE\r\nBEGIN:VALARM\r\nUID:occ-alarm\r\nACTION:DISPLAY\r\nTRIGGER:-PT10M\r\nX-ALARM:kept\r\nEND:VALARM\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
    let cal = ical::parse(text).unwrap();
    let mut o = to_jscalendar(&cal).unwrap();
    let ov = &o["recurrenceOverrides"]["2026-12-02T09:00:00"];
    assert_eq!(ov["start"], "2026-12-02T10:00:00", "{ov}");
    assert_eq!(ov["alerts"]["occ-alarm"]["trigger"]["offset"], "-PT10M", "{ov}");
    // A change to the series and to the occurrence's alert.
    o.insert("title".into(), json!("Daily sync"));
    o["recurrenceOverrides"]["2026-12-02T09:00:00"]["alerts"]["occ-alarm"]["acknowledged"] = json!("2026-12-02T09:51:00Z");
    let new = apply_jscalendar(Some(&cal), &o).unwrap();
    let occ = new.comps.iter().find(|c| c.prop("RECURRENCE-ID").is_some()).unwrap();
    let out = ical::serialize(occ);
    for want in ["X-OCC:own", "CREATED:20260101T000000Z", "BEGIN:VRESOURCE", "NAME:Projector", "X-ALARM:kept", "ACKNOWLEDGED:20261202T095100Z", "SUMMARY:Daily sync", "DTSTART:20261202T100000Z"] {
        assert!(out.contains(want), "{want} missing: {out}");
    }
    // The master's own extras aren't copied onto an occurrence that had its own.
    assert!(!out.contains("X-MASTER"), "{out}");
    // A new occurrence still starts from the master.
    o["recurrenceOverrides"]["2026-12-03T09:00:00"] = json!({"title": "Moved"});
    let new = apply_jscalendar(Some(&cal), &o).unwrap();
    let fresh = new.comps.iter().find(|c| c.prop("RECURRENCE-ID").is_some_and(|r| r.value == "20261203T090000Z")).unwrap();
    assert!(fresh.prop("X-MASTER").is_some());
}

#[test]
fn alerts_are_keyed_by_valarm_uid() {
    let text = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VEVENT\r\nUID:u1\r\nDTSTAMP:20260101T000000Z\r\nDTSTART:20261201T090000Z\r\nDURATION:PT1H\r\nBEGIN:VALARM\r\nUID:first\r\nACTION:DISPLAY\r\nTRIGGER:-PT1H\r\nX-WHICH:1\r\nEND:VALARM\r\nBEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT5M\r\nX-WHICH:2\r\nEND:VALARM\r\nBEGIN:VALARM\r\nUID:not a jmap id\r\nACTION:DISPLAY\r\nTRIGGER:-PT1M\r\nEND:VALARM\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
    let cal = ical::parse(text).unwrap();
    let mut o = to_jscalendar(&cal).unwrap();
    let keys: Vec<&String> = o["alerts"].as_object().unwrap().keys().collect();
    assert_eq!(keys, ["a2", "a3", "first"], "{}", o["alerts"]);
    // Removing the first alert no longer shifts the second onto its VALARM.
    o["alerts"].as_object_mut().unwrap().remove("first");
    let out = ical::serialize(&apply_jscalendar(Some(&cal), &o).unwrap());
    assert!(!out.contains("X-WHICH:1") && out.contains("X-WHICH:2"), "{out}");
    // A VALARM without a UID gets its alert id, so the id is stable.
    assert!(out.contains("UID:a2"), "{out}");
    let back = to_jscalendar(&ical::parse(&out).unwrap()).unwrap();
    assert_eq!(back["alerts"]["a2"]["trigger"]["offset"], "-PT5M", "{}", back["alerts"]);
    // A new alert keeps the id the client gave it.
    let mut more = back.clone();
    more["alerts"]["k9"] = json!({"@type": "Alert", "trigger": {"@type": "OffsetTrigger", "offset": "-PT2H"}});
    let out = apply_jscalendar(Some(&ical::parse(&ical::serialize(&apply_jscalendar(Some(&cal), &o).unwrap())).unwrap()), &more).unwrap();
    assert_eq!(to_jscalendar(&out).unwrap()["alerts"]["k9"]["trigger"]["offset"], "-PT2H");
}

#[test]
fn unused_timezones_are_dropped() {
    let o = json!({"@type": "Event", "title": "x", "start": "2026-12-01T09:00:00", "timeZone": "Europe/Berlin", "duration": "PT1H"});
    let cal = apply_jscalendar(None, o.as_object().unwrap()).unwrap();
    assert!(ical::serialize(&cal).contains("TZID:Europe/Berlin"));
    let mut moved = to_jscalendar(&cal).unwrap();
    moved.insert("timeZone".into(), json!("America/New_York"));
    let out = ical::serialize(&apply_jscalendar(Some(&cal), &moved).unwrap());
    assert!(out.contains("TZID:America/New_York") && !out.contains("Europe/Berlin"), "{out}");
    // A zone still used (here by an occurrence) stays.
    let text = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VTIMEZONE\r\nTZID:Europe/Paris\r\nBEGIN:STANDARD\r\nDTSTART:19700101T000000\r\nTZOFFSETFROM:+0100\r\nTZOFFSETTO:+0100\r\nEND:STANDARD\r\nEND:VTIMEZONE\r\nBEGIN:VEVENT\r\nUID:z\r\nDTSTAMP:20260101T000000Z\r\nDTSTART:20261201T090000Z\r\nRRULE:FREQ=DAILY\r\nEND:VEVENT\r\nBEGIN:VEVENT\r\nUID:z\r\nDTSTAMP:20260101T000000Z\r\nRECURRENCE-ID:20261202T090000Z\r\nDTSTART;TZID=Europe/Paris:20261202T110000\r\nX-OCC:1\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
    let cal = ical::parse(text).unwrap();
    let mut o = to_jscalendar(&cal).unwrap();
    o.insert("title".into(), json!("y"));
    o.remove("recurrenceOverrides");
    let out = ical::serialize(&apply_jscalendar(Some(&cal), &o).unwrap());
    assert!(out.contains("TZID:Europe/Paris") && out.contains("X-OCC:1"), "{out}");
}

#[test]
fn email_and_phone_types_survive_an_edit() {
    let card = ical::parse("BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Ana\r\nEMAIL;TYPE=INTERNET,WORK,PREF:ana@x.test\r\nEMAIL;TYPE=home;X-SEEN=1:ana@home.test\r\nTEL;TYPE=CELL;TYPE=VOICE:+34 600\r\nEND:VCARD\r\n").unwrap();
    let mut o = to_jscontact(&card);
    assert_eq!(o["emails"]["e1"], json!({"@type": "EmailAddress", "address": "ana@x.test", "contexts": {"work": true}, "pref": 1}));
    assert_eq!(o["phones"]["t1"]["features"], json!({"mobile": true, "voice": true}));
    o["emails"]["e1"]["address"] = json!("ana@y.test");
    o["phones"]["t1"]["features"] = json!({"fax": true});
    let out = ical::serialize(&apply_jscontact(Some(&card), &o).unwrap());
    let line = |v: &str| out.lines().find(|l| l.ends_with(v)).unwrap_or_else(|| panic!("no {v}: {out}")).to_ascii_uppercase();
    assert!(["INTERNET", "WORK", "PREF"].iter().all(|t| line(":ana@y.test").contains(t)), "{out}");
    assert!(line(":ana@home.test").contains("HOME") && line(":ana@home.test").contains("X-SEEN=1"), "{out}");
    assert!(line("+34 600").contains("FAX") && !line("+34 600").contains("CELL") && !line("+34 600").contains("VOICE"), "{out}");
}

fn event(body: &str) -> Comp {
    ical::parse(&format!("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VEVENT\r\nUID:r1\r\nDTSTAMP:20260101T000000Z\r\n{body}SUMMARY:Shift\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n")).unwrap()
}

/// What a JMAP client that only changes the title leaves behind.
fn retitled(cal: &Comp) -> Comp {
    let mut o = to_jscalendar(cal).unwrap();
    o.insert("title".into(), json!("Renamed"));
    let out = apply_jscalendar(Some(cal), &o).unwrap();
    ical::validate_calendar(&with_zone_defs(&out), &[]).unwrap();
    out
}

fn with_zone_defs(c: &Comp) -> Comp {
    let mut c = c.clone();
    add_timezones(&mut c);
    c
}

fn lines(c: &Comp, name: &str) -> Vec<String> {
    let text = ical::serialize(&Comp { name: "X".into(), props: c.comps.iter().filter(|x| x.name == "VEVENT" || x.name == "VTODO").flat_map(|x| x.props.iter().filter(|p| p.name == name).cloned()).collect(), comps: vec![] });
    text.replace("\r\n ", "").lines().filter(|l| l.starts_with(name)).map(String::from).collect()
}

#[test]
fn rdates_are_added_occurrences() {
    let cal = event("DTSTART;TZID=Europe/Berlin:20260105T090000\r\nDURATION:PT1H\r\nRRULE:FREQ=WEEKLY;COUNT=2\r\nRDATE;TZID=Europe/Berlin:20260107T090000,20260701T090000\r\nRDATE:20260109T120000Z\r\nRDATE;VALUE=PERIOD;TZID=Europe/Berlin:20260110T090000/20260110T113000,20260111T090000/PT30M\r\n");
    let o = to_jscalendar(&cal).unwrap();
    assert_eq!(
        o["recurrenceOverrides"],
        json!({
            "2026-01-07T09:00:00": {}, "2026-07-01T09:00:00": {}, "2026-01-09T13:00:00": {},
            "2026-01-10T09:00:00": {"duration": "PT2H30M"}, "2026-01-11T09:00:00": {"duration": "PT30M"},
        })
    );
    let out = retitled(&cal);
    assert_eq!(lines(&out, "RDATE"), lines(&cal, "RDATE"), "kept as written");
    assert_eq!(out.sub("VEVENT").count(), 1, "{}", ical::serialize(&out));
    assert_eq!(to_jscalendar(&out).unwrap()["recurrenceOverrides"], o["recurrenceOverrides"]);
}

#[test]
fn rdates_of_all_day_events_are_dates() {
    let cal = event("DTSTART;VALUE=DATE:20260105\r\nDTEND;VALUE=DATE:20260106\r\nRDATE;VALUE=DATE:20260107,20260109\r\n");
    let mut o = to_jscalendar(&cal).unwrap();
    assert_eq!(o["recurrenceOverrides"], json!({"2026-01-07T00:00:00": {}, "2026-01-09T00:00:00": {}}));
    assert_eq!(lines(&retitled(&cal), "RDATE"), ["RDATE;VALUE=DATE:20260107,20260109"]);
    o["recurrenceOverrides"].as_object_mut().unwrap().remove("2026-01-07T00:00:00");
    o["recurrenceOverrides"]["2026-01-11T00:00:00"] = json!({});
    let out = apply_jscalendar(Some(&cal), &o).unwrap();
    assert_eq!(lines(&out, "RDATE"), ["RDATE;VALUE=DATE:20260109", "RDATE;VALUE=DATE:20260111"]);
}

#[test]
fn exrules_are_excluded_recurrence_rules() {
    let cal = event("DTSTART;TZID=Europe/Berlin:20260105T090000\r\nDURATION:PT1H\r\nRRULE:FREQ=DAILY;COUNT=14\r\nEXRULE:FREQ=WEEKLY;BYDAY=SA,SU;UNTIL=20260201T000000Z\r\nEXDATE;TZID=Europe/Berlin:20260107T090000,20260108T090000\r\n");
    let mut o = to_jscalendar(&cal).unwrap();
    assert_eq!(
        o["excludedRecurrenceRules"],
        json!([{"@type": "RecurrenceRule", "frequency": "weekly", "byDay": [{"@type": "NDay", "day": "sa"}, {"@type": "NDay", "day": "su"}], "until": "2026-02-01T01:00:00"}])
    );
    let out = retitled(&cal);
    for name in ["EXRULE", "EXDATE", "RRULE"] {
        assert_eq!(lines(&out, name), lines(&cal, name));
    }
    // Changed, and taken away.
    o["excludedRecurrenceRules"][0]["byDay"] = json!([{"@type": "NDay", "day": "fr"}]);
    let out = apply_jscalendar(Some(&cal), &o).unwrap();
    assert_eq!(lines(&out, "EXRULE"), ["EXRULE:FREQ=WEEKLY;UNTIL=20260201T000000Z;BYDAY=FR"]);
    o.insert("excludedRecurrenceRules".into(), Value::Null);
    assert!(lines(&apply_jscalendar(Some(&cal), &o).unwrap(), "EXRULE").is_empty());
    o.insert("excludedRecurrenceRules".into(), json!("daily"));
    assert!(apply_jscalendar(Some(&cal), &o).is_err());
}

/// Busy times in 2026, as free/busy and CalDAV expansion see them.
fn busy_starts(c: &Comp) -> Vec<String> {
    let range = (jiff::civil::date(2026, 1, 1).into(), jiff::civil::date(2027, 1, 1).into());
    ical::busy(c, range.0, range.1).iter().map(|(a, b, _)| format!("{}/{}", a.strftime("%m%dT%H%M"), b.strftime("%H%M"))).collect()
}

#[test]
fn occurrences_added_over_jmap_are_rdates() {
    let cal = event("DTSTART;TZID=Europe/Berlin:20260105T090000\r\nDURATION:PT1H\r\nRRULE:FREQ=WEEKLY;COUNT=2\r\n");
    let mut o = to_jscalendar(&cal).unwrap();
    o.insert(
        "recurrenceOverrides".into(),
        json!({
            "2026-01-06T09:00:00": {}, "2026-01-07T09:00:00": {"duration": "PT2H"}, "2026-01-08T09:00:00": {"title": "Extra", "start": "2026-01-08T11:00:00"},
            // Given by the rule: nothing to say, a longer one, and one left out.
            "2026-01-05T09:00:00": {}, "2026-01-12T09:00:00": {"duration": "PT3H"}, "2026-03-01T09:00:00": {"excluded": true},
        }),
    );
    let out = apply_jscalendar(Some(&cal), &o).unwrap();
    ical::validate_calendar(&out, &[]).unwrap();
    assert_eq!(lines(&out, "RDATE"), ["RDATE;TZID=Europe/Berlin:20260106T090000", "RDATE;VALUE=PERIOD;TZID=Europe/Berlin:20260107T090000/PT2H", "RDATE;TZID=Europe/Berlin:20260108T090000"]);
    assert_eq!(lines(&out, "RECURRENCE-ID"), ["RECURRENCE-ID;TZID=Europe/Berlin:20260108T090000", "RECURRENCE-ID;TZID=Europe/Berlin:20260112T090000"]);
    assert_eq!(busy_starts(&out), ["0105T0800/0900", "0106T0800/0900", "0107T0800/1000", "0108T1000/1100", "0112T0800/1100"]);
    // Read back and written again, nothing moves.
    let mut want = o["recurrenceOverrides"].clone();
    want.as_object_mut().unwrap().remove("2026-01-05T09:00:00");
    let back = to_jscalendar(&out).unwrap();
    assert_eq!(back["recurrenceOverrides"], want);
    let again = apply_jscalendar(Some(&out), &back).unwrap();
    for name in ["RDATE", "EXDATE", "RECURRENCE-ID", "RRULE"] {
        assert_eq!(lines(&again, name), lines(&out, name));
    }
    // An added one left out again keeps its RDATE under an EXDATE, one
    // changed becomes a changed occurrence, one taken away is gone.
    let mut o = back;
    let ov = &mut o["recurrenceOverrides"];
    ov["2026-01-06T09:00:00"] = json!({"excluded": true});
    ov["2026-01-07T09:00:00"] = json!({"title": "Long"});
    ov.as_object_mut().unwrap().remove("2026-01-08T09:00:00");
    let out = apply_jscalendar(Some(&out), &o).unwrap();
    ical::validate_calendar(&out, &[]).unwrap();
    assert_eq!(busy_starts(&out), ["0105T0800/0900", "0107T0800/0900", "0112T0800/1100"]);
    assert!(!ical::serialize(&out).contains("20260108"));
}

#[test]
fn an_event_that_does_not_repeat_takes_added_occurrences() {
    let o = json!({"@type": "Event", "uid": "a1", "title": "Twice", "start": "2026-01-05T09:00:00", "timeZone": "Etc/UTC", "duration": "PT1H", "recurrenceOverrides": {"2026-02-05T09:00:00": {}}});
    let out = apply_jscalendar(None, o.as_object().unwrap()).unwrap();
    assert_eq!(busy_starts(&out), ["0105T0900/1000", "0205T0900/1000"]);
    let day = json!({"@type": "Event", "uid": "a2", "title": "Days", "start": "2026-01-05T00:00:00", "showWithoutTime": true, "duration": "P1D", "recurrenceOverrides": {"2026-02-05T00:00:00": {"duration": "P2D"}}});
    let out = apply_jscalendar(None, day.as_object().unwrap()).unwrap();
    ical::validate_calendar(&out, &[]).unwrap();
    assert_eq!(lines(&out, "RDATE"), ["RDATE;VALUE=DATE:20260205"]);
    assert_eq!(to_jscalendar(&out).unwrap()["recurrenceOverrides"], day["recurrenceOverrides"]);
}

#[test]
fn an_rdate_an_exrule_leaves_out_is_kept_unseen() {
    let cal = event("DTSTART:20260105T090000Z\r\nDURATION:PT1H\r\nRRULE:FREQ=WEEKLY;COUNT=2\r\nRDATE:20260107T090000Z,20260110T090000Z,bogus\r\nEXRULE:FREQ=WEEKLY;BYDAY=SA\r\nEXRULE:FREQ=SOMETIMES\r\nEXDATE:nonsense,20260112T090000Z\r\n");
    let o = to_jscalendar(&cal).unwrap();
    assert_eq!(o["recurrenceOverrides"], json!({"2026-01-07T09:00:00": {}, "2026-01-12T09:00:00": {"excluded": true}}));
    assert_eq!(o["excludedRecurrenceRules"].as_array().unwrap().len(), 1);
    let out = retitled(&cal);
    for name in ["RDATE", "EXDATE"] {
        assert_eq!(lines(&out, name), lines(&cal, name));
    }
    assert_eq!(lines(&out, "EXRULE").len(), 2);
    // Put back over JMAP, it's a changed occurrence: no RDATE would show.
    let mut o = o;
    o["recurrenceOverrides"]["2026-01-17T09:00:00"] = json!({});
    let out = apply_jscalendar(Some(&cal), &o).unwrap();
    assert_eq!(busy_starts(&out), ["0105T0900/1000", "0107T0900/1000", "0117T0900/1000"]);
    assert_eq!(to_jscalendar(&out).unwrap()["recurrenceOverrides"], o["recurrenceOverrides"]);
}

#[test]
fn dates_follow_a_new_time_zone() {
    let cal = event("DTSTART;TZID=Europe/Berlin:20260105T090000\r\nDURATION:PT1H\r\nRDATE;TZID=Europe/Berlin:20260107T090000,20260108T090000\r\nEXDATE;TZID=Europe/Berlin:20260108T090000\r\n");
    let mut o = to_jscalendar(&cal).unwrap();
    o.insert("timeZone".into(), json!("America/New_York"));
    let out = apply_jscalendar(Some(&cal), &o).unwrap();
    assert_eq!(busy_starts(&out), ["0105T1400/1500", "0107T1400/1500"]);
    assert_eq!(to_jscalendar(&out).unwrap()["recurrenceOverrides"], o["recurrenceOverrides"]);
    assert!(!ical::serialize(&out).contains("Berlin"));
}

#[test]
fn a_task_keeps_its_added_dates() {
    let text = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VTODO\r\nUID:t\r\nDTSTAMP:20260101T000000Z\r\nDTSTART:20260105T090000Z\r\nDUE:20260105T170000Z\r\nRRULE:FREQ=WEEKLY\r\nEXRULE:FREQ=MONTHLY;BYDAY=1MO\r\nRDATE:20260107T090000Z\r\nEXDATE:20260112T090000Z\r\nEND:VTODO\r\nEND:VCALENDAR\r\n";
    let cal = ical::parse(text).unwrap();
    let out = retitled(&cal);
    for name in ["RDATE", "EXDATE", "EXRULE", "RRULE"] {
        assert_eq!(lines(&out, name), lines(&cal, name));
    }
}

#[test]
fn rules_in_json_never_panic() {
    let cal = event("DTSTART:20260105T090000Z\r\nRRULE:FREQ=WEEKLY;BYDAY=a€\r\nEXRULE:FREQ=WEEKLY;BYDAY=€;UNTIL=99999999T999999Z\r\nRDATE:,/,P,20260101T000000Z/,20260107T090000Z/+\r\nEXDATE:€\r\n");
    let o = to_jscalendar(&cal).unwrap();
    assert!(o["recurrenceOverrides"].get("2026-01-07T09:00:00").is_some());
    let _ = apply_jscalendar(Some(&cal), &o);
}

#[test]
fn vtimezones_change_on_the_hour() {
    let z = vtimezone("America/New_York", 2026).unwrap();
    let onsets: Vec<&str> = z.comps.iter().filter_map(|c| c.prop("DTSTART")).map(|p| p.value.as_str()).collect();
    assert_eq!(onsets, ["20260308T020000", "20261101T020000"]);
    // The last year there is ends too.
    assert!(vtimezone("America/New_York", 9999).is_some() && vtimezone("America/New_York", 10_000).is_none());
}

/// SKIP needs an RSCALE in iCalendar (RFC 7529 4.1), and JSCalendar's
/// defaults to the Gregorian one.
#[test]
fn skipped_dates_in_the_gregorian_calendar() {
    let rule = json!({"@type": "RecurrenceRule", "frequency": "monthly", "skip": "backward"});
    let text = rrule_of(&rule, None).unwrap();
    assert_eq!(text, "RSCALE=GREGORIAN;FREQ=MONTHLY;SKIP=BACKWARD");
    let back = rule_of(&text, None).unwrap();
    assert_eq!((&back["rscale"], &back["skip"]), (&json!("gregorian"), &json!("backward")));
    assert_eq!(rrule_of(&back, None).unwrap(), text);
    assert_eq!(rrule_of(&json!({"frequency": "monthly", "rscale": "gregorian", "skip": "omit"}), None).unwrap(), "FREQ=MONTHLY");
    assert_eq!(rrule_of(&json!({"frequency": "yearly", "rscale": "hebrew", "skip": "forward"}), None).unwrap(), "RSCALE=HEBREW;FREQ=YEARLY;SKIP=FORWARD");
}
