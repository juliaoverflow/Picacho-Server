use super::*;

fn cal(body: &str) -> Comp {
    ical::parse(&format!("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\n{body}END:VCALENDAR\r\n")).unwrap()
}

/// Mondays at 09:00 in Berlin over the clock change of 25 October 2026:
/// one moved to a Tuesday, one left out, one added.
fn weekly() -> Comp {
    cal("BEGIN:VEVENT\r\nUID:w\r\nDTSTART;TZID=Europe/Berlin:20261012T090000\r\nDURATION:PT1H\r\nSUMMARY:Team\r\nLOCATION:Room 1\r\nRRULE:FREQ=WEEKLY;COUNT=6\r\nEXDATE;TZID=Europe/Berlin:20261102T090000\r\nRDATE;TZID=Europe/Berlin:20261106T140000\r\nEND:VEVENT\r\n\
         BEGIN:VEVENT\r\nUID:w\r\nRECURRENCE-ID;TZID=Europe/Berlin:20261019T090000\r\nDTSTART;TZID=Europe/Berlin:20261020T100000\r\nDURATION:PT2H\r\nSUMMARY:Team (moved)\r\nEND:VEVENT\r\n")
}

fn t(s: &str) -> Utc {
    ical::parse_utc(s).unwrap()
}

fn utc_window(from: &str, to: &str) -> Window {
    Window { instants: (t(from), t(to)), local: (t(from), t(to)) }
}

fn found(c: &Comp, w: &Window, max: usize) -> Vec<(String, String, bool)> {
    let mut v: Vec<_> = occurrences(c, w, max).unwrap().unwrap().into_iter().map(|o| (o.id, o.start.utc().strftime("%m%dT%H%M").to_string(), o.changed)).collect();
    v.sort();
    v
}

#[test]
fn those_in_a_window() {
    let c = weekly();
    let all = found(&c, &utc_window("20261001T000000Z", "20261201T000000Z"), 50);
    let row = |id: &str, at: &str, changed| (id.to_string(), at.to_string(), changed);
    assert_eq!(all, [
        row("2026-10-12T09:00:00", "1012T0700", false), row("2026-10-19T09:00:00", "1020T0800", true), row("2026-10-26T09:00:00", "1026T0800", false),
        row("2026-11-06T14:00:00", "1106T1300", false), row("2026-11-09T09:00:00", "1109T0800", false), row("2026-11-16T09:00:00", "1116T0800", false),
    ]);
    // The moved one is where it went, not where it was.
    assert!(found(&c, &utc_window("20261019T000000Z", "20261020T000000Z"), 50).is_empty());
    assert_eq!(found(&c, &utc_window("20261020T093000Z", "20261021T000000Z"), 50).len(), 1);
    assert!(occurrences(&c, &utc_window("20261001T000000Z", "20261201T000000Z"), 5).is_err(), "more than asked for");
    let once = cal("BEGIN:VEVENT\r\nUID:o\r\nDTSTART:20261012T090000Z\r\nEND:VEVENT\r\n");
    assert!(occurrences(&once, &utc_window("20261001T000000Z", "20261201T000000Z"), 5).unwrap().is_none());
    let unusable = cal("BEGIN:VEVENT\r\nUID:o\r\nDTSTART:20261012T090000Z\r\nRRULE:FREQ=SOMETIMES\r\nEND:VEVENT\r\n");
    assert!(occurrences(&unusable, &utc_window("20261001T000000Z", "20261201T000000Z"), 5).is_err());
}

/// All-day and floating events are on the asker's clock.
#[test]
fn floating_ones_use_the_local_window() {
    let c = cal("BEGIN:VEVENT\r\nUID:d\r\nDTSTART;VALUE=DATE:20261012\r\nRRULE:FREQ=DAILY;COUNT=3\r\nEND:VEVENT\r\n");
    // 13 October in Auckland.
    let w = Window { instants: (t("20261012T110000Z"), t("20261013T110000Z")), local: (t("20261013T000000Z"), t("20261014T000000Z")) };
    assert_eq!(found(&c, &w, 9).iter().map(|o| o.0.as_str()).collect::<Vec<_>>(), ["2026-10-13T00:00:00"]);
}

#[test]
fn ids_that_are_its_own() {
    let c = weekly();
    let ids = ["2026-10-12T09:00:00", "2026-10-19T09:00:00", "2026-10-20T10:00:00", "2026-11-02T09:00:00", "2026-11-06T14:00:00", "2026-11-23T09:00:00", "2026-10-26T08:00:00", "nonsense"];
    let mut got: Vec<&str> = known(&c, &ids).into_iter().collect();
    got.sort_unstable();
    assert_eq!(got, ["2026-10-12T09:00:00", "2026-10-19T09:00:00", "2026-11-06T14:00:00"]);
    // An all-day one is only at midnight, and an EXRULE's isn't there.
    let c = cal("BEGIN:VEVENT\r\nUID:d\r\nDTSTART;VALUE=DATE:20261012\r\nRRULE:FREQ=DAILY\r\nEXRULE:FREQ=WEEKLY;BYDAY=WE\r\nRDATE;VALUE=DATE:20261014\r\nEND:VEVENT\r\n");
    assert_eq!(known(&c, &["2026-10-13T00:00:00", "2026-10-13T09:00:00", "2026-10-14T00:00:00"]).into_iter().collect::<Vec<_>>(), ["2026-10-13T00:00:00"]);
}

#[test]
fn one_with_its_override() {
    let o = to_jscalendar(&weekly()).unwrap();
    let plain = occurrence(&o, "2026-10-26T09:00:00").unwrap();
    assert_eq!((&plain["start"], &plain["title"], &plain["recurrenceId"], &plain["recurrenceIdTimeZone"]), (&json!("2026-10-26T09:00:00"), &json!("Team"), &json!("2026-10-26T09:00:00"), &json!("Europe/Berlin")));
    assert!(OF_SERIES.iter().all(|k| !plain.contains_key(*k)));
    let moved = occurrence(&o, "2026-10-19T09:00:00").unwrap();
    assert_eq!((&moved["start"], &moved["duration"], &moved["title"], &moved["uid"]), (&json!("2026-10-20T10:00:00"), &json!("PT2H"), &json!("Team (moved)"), &json!("w")));
    assert!(!moved.contains_key("locations"), "the moved one has no place");
}

/// Changing one occurrence and reading it back gives what was asked, and
/// leaves the others alone.
#[test]
fn a_change_becomes_an_override() {
    let c = weekly();
    let mut o = to_jscalendar(&c).unwrap();
    for (at, change) in [("2026-10-26T09:00:00", json!({"title": "Offsite", "start": "2026-10-26T11:00:00", "locations": null})), ("2026-10-19T09:00:00", json!({"title": "Team", "duration": "PT1H"})), ("2026-11-06T14:00:00", json!({"status": "cancelled"}))] {
        let mut want = occurrence(&o, at).unwrap();
        for (k, v) in change.as_object().unwrap() {
            if v.is_null() {
                want.remove(k);
            } else {
                want.insert(k.clone(), v.clone());
            }
        }
        let own = override_of(&o, at, &want).unwrap();
        o["recurrenceOverrides"][at] = Value::Object(own);
        assert_eq!(occurrence(&o, at).unwrap(), want);
        let stored = apply_jscalendar(Some(&c), &o).unwrap();
        assert_eq!(occurrence(&to_jscalendar(&stored).unwrap(), at).unwrap(), want, "{}", ical::serialize(&stored));
    }
    let back = to_jscalendar(&apply_jscalendar(Some(&c), &o).unwrap()).unwrap();
    assert_eq!(occurrence(&back, "2026-11-09T09:00:00").unwrap()["title"], "Team");
    // Nothing of its own: nothing said.
    assert!(override_of(&o, "2026-11-09T09:00:00", &plain_occurrence(&o, "2026-11-09T09:00:00").unwrap()).unwrap().is_empty());
}

/// A task that repeats by its due time.
#[test]
fn tasks() {
    let c = cal("BEGIN:VTODO\r\nUID:t\r\nDUE:20261012T090000Z\r\nSUMMARY:Water\r\nRRULE:FREQ=DAILY;COUNT=2\r\nEND:VTODO\r\n");
    assert_eq!(found(&c, &utc_window("20261013T000000Z", "20261014T000000Z"), 9).len(), 1);
    let one = occurrence(&to_jscalendar(&c).unwrap(), "2026-10-13T09:00:00").unwrap();
    assert_eq!((&one["due"], one.get("start")), (&json!("2026-10-13T09:00:00"), None));
}
