use super::*;
use crate::dav::ical::{self, parse, parse_utc, When};

fn vtz(tzid: &str, body: &str) -> Comp {
    parse(&format!("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//t//EN\r\nBEGIN:VTIMEZONE\r\nTZID:{tzid}\r\n{body}END:VTIMEZONE\r\nEND:VCALENDAR\r\n")).unwrap().comps.remove(0)
}

/// Sydney's rules as Exchange writes them.
const SYDNEY: &str = "BEGIN:STANDARD\r\nDTSTART:16010101T030000\r\nTZOFFSETFROM:+1100\r\nTZOFFSETTO:+1000\r\nRRULE:FREQ=YEARLY;INTERVAL=1;BYDAY=1SU;BYMONTH=4\r\nEND:STANDARD\r\nBEGIN:DAYLIGHT\r\nDTSTART:16010101T020000\r\nTZOFFSETFROM:+1000\r\nTZOFFSETTO:+1100\r\nRRULE:FREQ=YEARLY;INTERVAL=1;BYDAY=1SU;BYMONTH=10\r\nEND:DAYLIGHT\r\n";
/// A fixed offset, no daylight time.
fn fixed(off: &str) -> String {
    format!("BEGIN:STANDARD\r\nDTSTART:16010101T000000\r\nTZOFFSETFROM:{off}\r\nTZOFFSETTO:{off}\r\nEND:STANDARD\r\n")
}

fn event(tzid: &str, tz_body: &str) -> String {
    format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:Microsoft Exchange Server 2010\r\nBEGIN:VTIMEZONE\r\nTZID:{tzid}\r\n{tz_body}END:VTIMEZONE\r\nBEGIN:VEVENT\r\nUID:c1\r\nDTSTAMP:20260101T000000Z\r\nDTSTART;TZID=\"{tzid}\":20260330T090000\r\nDTEND;TZID=\"{tzid}\":20260330T100000\r\nRRULE:FREQ=WEEKLY;COUNT=3\r\nSUMMARY:Standup\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    )
}

#[test]
fn utc_offsets() {
    assert_eq!(parse_offset("+1000"), Some(36_000));
    assert_eq!(parse_offset("-0530"), Some(-19_800));
    assert_eq!(parse_offset("+013045"), Some(5_445));
    assert_eq!(parse_offset("-0000"), Some(0));
    for bad in ["", "1000", "+10", "+1060", "+2400", "+10000", "+ab00", "+１０００"] {
        assert_eq!(parse_offset(bad), None, "{bad}");
    }
}

#[test]
fn custom_name_resolves_by_its_rules() {
    let z = vtz("Customized Time Zone", SYDNEY);
    assert_eq!(vtimezone_zone(&z, &[2026]), Some(chrono_tz::Australia::Sydney));
    let z = vtz("Customized Time Zone 1", &fixed("+0530"));
    assert_eq!(vtimezone_zone(&z, &[2026]), Some(chrono_tz::Asia::Kolkata));
    // Any zone at UTC-3 all year will do.
    let z = vtimezone_zone(&vtz("Some Vendor Zone", &fixed("-0300")), &[2026]).unwrap();
    for m in 1..=12 {
        let t = parse_utc(&format!("2026{m:02}10T120000Z")).unwrap().timestamp();
        assert_eq!(offset_of(z, t), Some(-3 * 3600), "{} in month {m}", z.name());
    }
}

#[test]
fn iana_names_are_trusted() {
    // A truncated VTIMEZONE (RFC 7809) doesn't overrule the IANA name.
    let z = vtz("America/New_York", "BEGIN:STANDARD\r\nDTSTART:19701101T020000\r\nTZOFFSETFROM:-0400\r\nTZOFFSETTO:-0500\r\nEND:STANDARD\r\n");
    assert_eq!(vtimezone_zone(&z, &[2026]), Some(chrono_tz::America::New_York));
    let z = vtz("Customized Time Zone", &format!("X-LIC-LOCATION:Europe/Paris\r\n{}", fixed("+0900")));
    assert_eq!(vtimezone_zone(&z, &[2026]), Some(chrono_tz::Europe::Paris));
}

#[test]
fn windows_name_with_other_rules_follows_them() {
    // Rules that agree with the name keep its CLDR zone.
    let z = vtz("AUS Eastern Standard Time", SYDNEY);
    assert_eq!(vtimezone_zone(&z, &[2026]), Some(chrono_tz::Australia::Sydney));
    // "Pacific Standard Time" defined as UTC-7 all year is Arizona's time.
    let z = vtz("Pacific Standard Time", &fixed("-0700"));
    assert_eq!(vtimezone_zone(&z, &[2026]), Some(chrono_tz::America::Phoenix));
    // Rules no zone has: the name keeps its mapping.
    let odd = "BEGIN:STANDARD\r\nDTSTART:16010101T030000\r\nTZOFFSETFROM:-0423\r\nTZOFFSETTO:-0517\r\nRRULE:FREQ=YEARLY;BYDAY=2SU;BYMONTH=2\r\nEND:STANDARD\r\nBEGIN:DAYLIGHT\r\nDTSTART:16010101T020000\r\nTZOFFSETFROM:-0517\r\nTZOFFSETTO:-0423\r\nRRULE:FREQ=YEARLY;BYDAY=2SU;BYMONTH=7\r\nEND:DAYLIGHT\r\n";
    assert_eq!(vtimezone_zone(&vtz("Eastern Standard Time", odd), &[2026]), Some(chrono_tz::America::New_York));
    // ...and a name without one gets the closest zone rather than none.
    // UTC-5 is the nearest whole offset to -05:17 and -04:23 alike.
    let near = vtimezone_zone(&vtz("Nowhere", odd), &[2026]).unwrap();
    let t = parse_utc("20260101T120000Z").unwrap().timestamp();
    assert!(matches!(offset_of(near, t), Some(o) if (-5 * 3600..=-4 * 3600).contains(&o)), "{}", near.name());
}

#[test]
fn unreadable_vtimezone_falls_back_to_the_name() {
    let z = vtz("W. Europe Standard Time", "BEGIN:STANDARD\r\nDTSTART:garbage\r\nTZOFFSETTO:+0100\r\nEND:STANDARD\r\n");
    assert_eq!(vtimezone_zone(&z, &[2026]), Some(chrono_tz::Europe::Berlin));
    assert_eq!(vtimezone_zone(&vtz("Nowhere", ""), &[2026]), None);
}

#[test]
fn rules_that_ended_still_count() {
    // US rules before 2007, then today's: 2006 is read by the old ones.
    let us = "BEGIN:DAYLIGHT\r\nDTSTART:19670430T020000\r\nTZOFFSETFROM:-0500\r\nTZOFFSETTO:-0400\r\nRRULE:FREQ=YEARLY;BYMONTH=4;BYDAY=1SU;UNTIL=20060402T070000Z\r\nEND:DAYLIGHT\r\nBEGIN:STANDARD\r\nDTSTART:19671029T020000\r\nTZOFFSETFROM:-0400\r\nTZOFFSETTO:-0500\r\nRRULE:FREQ=YEARLY;BYMONTH=10;BYDAY=-1SU;UNTIL=20061029T060000Z\r\nEND:STANDARD\r\nBEGIN:DAYLIGHT\r\nDTSTART:20070311T020000\r\nTZOFFSETFROM:-0500\r\nTZOFFSETTO:-0400\r\nRRULE:FREQ=YEARLY;BYMONTH=3;BYDAY=2SU\r\nEND:DAYLIGHT\r\nBEGIN:STANDARD\r\nDTSTART:20071104T020000\r\nTZOFFSETFROM:-0400\r\nTZOFFSETTO:-0500\r\nRRULE:FREQ=YEARLY;BYMONTH=11;BYDAY=1SU\r\nEND:STANDARD\r\n";
    let z = vtz("Customized Time Zone", us);
    let rules = Rules::new(&z, 2006, 2026).unwrap();
    let at = |s: &str| parse_utc(s).unwrap().timestamp();
    assert_eq!(rules.offset_at(at("20060320T120000Z")), -5 * 3600, "old rules: not yet");
    assert_eq!(rules.offset_at(at("20260320T120000Z")), -4 * 3600, "new rules: already");
    assert_eq!(vtimezone_zone(&z, &[2006, 2007, 2026]), Some(chrono_tz::America::New_York));
}

#[test]
fn sampled_years_are_bounded() {
    assert_eq!(sample_years(&[1601, 2026, 2026, 9999]), vec![FIRST_YEAR, 2026, LAST_YEAR]);
    assert_eq!((FIRST_YEAR, LAST_YEAR), (1900, 2099));
    let many: Vec<i32> = (2000..2030).collect();
    assert_eq!(sample_years(&many), vec![2000, 2001, 2002, 2003, 2026, 2027, 2028, 2029]);
    assert_eq!(sample_years(&[]).len(), 2);
}

#[test]
fn custom_zone_recurrence_and_free_busy() {
    let cal = parse(&event("Customized Time Zone", SYDNEY)).unwrap();
    let rs = parse_utc("20260301T000000Z").unwrap();
    let re = parse_utc("20260501T000000Z").unwrap();
    let ev = cal.sub("VEVENT").next().unwrap();
    let got: Vec<String> = ical::with_zones(&cal, || ical::instances(ev, rs, re, 100)).iter().map(|w| ical::fmt_utc(w.utc())).collect();
    // Sydney leaves daylight time on 5 April 2026.
    assert_eq!(got, ["20260329T220000Z", "20260405T230000Z", "20260412T230000Z"]);
    let busy: Vec<String> = ical::busy(&cal, rs, re).into_iter().map(|(a, _, _)| ical::fmt_utc(a)).collect();
    assert_eq!(busy, got);
    // Stored bounds and time-range matching agree.
    assert_eq!(ical::bounds(&cal).0, Some(parse_utc("20260329T220000Z").unwrap().timestamp()));
    assert!(ical::in_range(&cal, ev, parse_utc("20260405T223000Z").unwrap(), parse_utc("20260405T233000Z").unwrap()));
    assert!(!ical::in_range(&cal, ev, parse_utc("20260405T220000Z").unwrap(), parse_utc("20260405T230000Z").unwrap()));
    // The context ends with the call.
    assert_eq!(context_zone("Customized Time Zone"), None);
    assert!(matches!(ical::prop_when(ev.prop("DTSTART").unwrap()), Some(When::Local(_, None))));
}

#[test]
fn expand_reads_custom_rules() {
    let cal = parse(&event("Customized Time Zone", SYDNEY)).unwrap();
    let out = ical::expand(&cal, parse_utc("20260401T000000Z").unwrap(), parse_utc("20260410T000000Z").unwrap());
    let ev = out.sub("VEVENT").next().unwrap();
    assert_eq!(ev.prop("DTSTART").unwrap().value, "20260405T230000Z");
    assert_eq!(ev.prop("RECURRENCE-ID").unwrap().value, "20260405T230000Z");
    // The stored calendar keeps its TZIDs.
    assert!(ical::serialize(&cal).contains("DTSTART;TZID=Customized Time Zone:20260330T090000"));
}

#[test]
fn custom_zone_in_jmap_and_calendar_timezone() {
    let text = event("Customized Time Zone", SYDNEY);
    let cal = parse(&text).unwrap();
    let o = crate::dav::jscal::to_jscalendar(&cal).unwrap();
    assert_eq!(o["timeZone"], "Australia/Sydney");
    assert_eq!(o["start"], "2026-03-30T09:00:00");
    let tz = format!("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//t//EN\r\nBEGIN:VTIMEZONE\r\nTZID:Customized Time Zone\r\n{SYDNEY}END:VTIMEZONE\r\nEND:VCALENDAR\r\n");
    assert_eq!(ical::timezone_of(&tz).as_deref(), Some("Australia/Sydney"));
}

#[test]
fn custom_vtimezones_are_not_stripped() {
    // RFC 7809: a standard zone may go, a definition of one's own may not.
    let std_zone = event("AUS Eastern Standard Time", SYDNEY);
    assert!(!crate::dav::tzdist::strip_standard_zones(&std_zone).contains("BEGIN:VTIMEZONE"));
    let custom = event("Pacific Standard Time", &fixed("-0700"));
    assert!(crate::dav::tzdist::strip_standard_zones(&custom).contains("BEGIN:VTIMEZONE"));
    let unknown = event("Customized Time Zone", SYDNEY);
    assert!(crate::dav::tzdist::strip_standard_zones(&unknown).contains("BEGIN:VTIMEZONE"));
}

#[test]
fn context_is_restored_after_a_panic() {
    let cal = parse(&event("Customized Time Zone", SYDNEY)).unwrap();
    let r = std::panic::catch_unwind(|| ical::with_zones(&cal, || panic!("boom")));
    assert!(r.is_err());
    assert_eq!(context_zone("Customized Time Zone"), None);
    // Nested calendars each see their own zones.
    let other = parse(&event("Customized Time Zone", &fixed("+0530"))).unwrap();
    ical::with_zones(&cal, || {
        assert_eq!(context_zone("Customized Time Zone"), Some(chrono_tz::Australia::Sydney));
        ical::with_zones(&other, || assert_eq!(context_zone("Customized Time Zone"), Some(chrono_tz::Asia::Kolkata)));
        assert_eq!(context_zone("Customized Time Zone"), Some(chrono_tz::Australia::Sydney));
    });
}

#[test]
fn hostile_vtimezones_are_bounded() {
    // Many observances, each with many RDATEs and a rule that isn't yearly.
    let mut body = String::new();
    for i in 0..100 {
        let rdates: Vec<String> = (0..400).map(|d| format!("2026{:02}{:02}T{:02}0000", d % 12 + 1, d % 28 + 1, i % 24)).collect();
        body.push_str(&format!("BEGIN:DAYLIGHT\r\nDTSTART:16010101T000000\r\nTZOFFSETFROM:+0{}00\r\nTZOFFSETTO:+0{}00\r\nRRULE:FREQ=SECONDLY\r\nRDATE:{}\r\nEND:DAYLIGHT\r\n", i % 10, (i + 1) % 10, rdates.join(",")));
    }
    let z = vtz("Hostile", &body);
    assert!(observances(&z).len() <= MAX_OBSERVANCES);
    assert!(observances(&z).iter().all(|o| o.rrule.is_none() && o.rdates.len() <= MAX_RDATES));
    let rules = Rules::new(&z, 2026, 2027).unwrap();
    assert!(rules.samples(&[2026, 2027]).len() <= MAX_SAMPLES);
    let started = std::time::Instant::now();
    let _ = vtimezone_zone(&z, &[2026, 2027]);
    assert!(started.elapsed() < std::time::Duration::from_secs(5), "{:?}", started.elapsed());
}

#[test]
fn unused_vtimezones_are_skipped() {
    let text = event("Customized Time Zone", SYDNEY).replace("BEGIN:VEVENT", &format!("BEGIN:VTIMEZONE\r\nTZID:Unused\r\n{}END:VTIMEZONE\r\nBEGIN:VEVENT", fixed("+0530")));
    let found = overrides(&parse(&text).unwrap());
    assert_eq!(found, vec![("Customized Time Zone".to_string(), chrono_tz::Australia::Sydney)]);
}

/// Rules no zone has: UTC-4:23, and UTC-5:17 from the second Sunday of
/// February (03:00) to the second Sunday of July (02:00).
const ODD: &str = "BEGIN:STANDARD\r\nDTSTART:16010101T030000\r\nTZOFFSETFROM:-0423\r\nTZOFFSETTO:-0517\r\nRRULE:FREQ=YEARLY;BYDAY=2SU;BYMONTH=2\r\nEND:STANDARD\r\nBEGIN:DAYLIGHT\r\nDTSTART:16010101T020000\r\nTZOFFSETFROM:-0517\r\nTZOFFSETTO:-0423\r\nRRULE:FREQ=YEARLY;BYDAY=2SU;BYMONTH=7\r\nEND:DAYLIGHT\r\n";

fn odd_event(extra: &str) -> Comp {
    parse(&format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//t//EN\r\nBEGIN:VTIMEZONE\r\nTZID:Customized Time Zone\r\n{ODD}END:VTIMEZONE\r\nBEGIN:VEVENT\r\nUID:o1\r\nDTSTAMP:20260101T000000Z\r\nDTSTART;TZID=Customized Time Zone:20260201T090000\r\nDURATION:PT1H\r\n{extra}END:VEVENT\r\nEND:VCALENDAR\r\n"
    ))
    .unwrap()
}

fn utc_list(v: &[When]) -> Vec<String> {
    v.iter().map(|w| ical::fmt_utc(w.utc())).collect()
}

#[test]
fn rules_no_zone_has_are_evaluated_exactly() {
    let cal = odd_event("RRULE:FREQ=WEEKLY;COUNT=3\r\n");
    let (rs, re) = (parse_utc("20260101T000000Z").unwrap(), parse_utc("20260301T000000Z").unwrap());
    let ev = cal.sub("VEVENT").next().unwrap();
    // 1 February at -4:23; from 8 February at -5:17.
    let want = ["20260201T132300Z", "20260208T141700Z", "20260215T141700Z"];
    let got = ical::with_zones(&cal, || utc_list(&ical::instances(ev, rs, re, 100)));
    assert_eq!(got, want);
    let busy: Vec<String> = ical::busy(&cal, rs, re).into_iter().map(|(a, _, _)| ical::fmt_utc(a)).collect();
    assert_eq!(busy, want);
    assert_eq!(ical::bounds(&cal), (Some(parse_utc(want[0]).unwrap().timestamp()), Some(parse_utc("20260215T151700Z").unwrap().timestamp())));
    let out = ical::expand(&cal, rs, re);
    let starts: Vec<&str> = out.sub("VEVENT").map(|e| e.prop("DTSTART").unwrap().value.as_str()).collect();
    assert_eq!(starts, want);
    // Its TZID still names the closest zone.
    ical::with_zones(&cal, || assert!(context_zone("Customized Time Zone").is_some()));
}

#[test]
fn exact_rules_window_moves_with_the_range() {
    // A range years on still finds the instances (wall-clock expansion).
    let cal = odd_event("RRULE:FREQ=YEARLY\r\n");
    let (rs, re) = (parse_utc("20400101T000000Z").unwrap(), parse_utc("20410101T000000Z").unwrap());
    let ev = cal.sub("VEVENT").next().unwrap();
    // 1 February 2040 is before that year's change (12 February).
    assert_eq!(ical::with_zones(&cal, || utc_list(&ical::instances(ev, rs, re, 10))), ["20400201T132300Z"]);
}

#[test]
fn exact_rules_until_and_exdate() {
    let rs = parse_utc("20260101T000000Z").unwrap();
    let re = parse_utc("20260401T000000Z").unwrap();
    let starts = |extra: &str| {
        let cal = odd_event(extra);
        ical::busy(&cal, rs, re).into_iter().map(|(a, _, _)| ical::fmt_utc(a)).collect::<Vec<_>>()
    };
    // UNTIL is a UTC instant, inclusive.
    assert_eq!(starts("RRULE:FREQ=WEEKLY;UNTIL=20260215T141700Z\r\n").len(), 3);
    assert_eq!(starts("RRULE:FREQ=WEEKLY;UNTIL=20260215T141659Z\r\n").len(), 2);
    // EXDATE in the same zone takes out that instance.
    assert_eq!(starts("RRULE:FREQ=WEEKLY;COUNT=3\r\nEXDATE;TZID=Customized Time Zone:20260208T090000\r\n"), ["20260201T132300Z", "20260215T141700Z"]);
    // So does a UTC one at the same instant.
    assert_eq!(starts("RRULE:FREQ=WEEKLY;COUNT=3\r\nEXDATE:20260208T141700Z\r\n"), ["20260201T132300Z", "20260215T141700Z"]);
    // RDATE adds one, read by the rules.
    assert_eq!(starts("RDATE;TZID=Customized Time Zone:20260310T090000\r\n"), ["20260201T132300Z", "20260310T141700Z"]);
}

#[test]
fn exact_rules_gap_and_overlap() {
    let e = Exact::new(&vtz("Customized Time Zone", ODD)).unwrap();
    let local = |s: &str| NaiveDateTime::parse_from_str(s, "%Y%m%dT%H%M%S").unwrap();
    // 8 February 2026, 03:00 back to 02:06: 02:30 happens twice, the first counts.
    assert_eq!(ical::fmt_utc(e.to_utc(local("20260208T023000")).unwrap()), "20260208T065300Z");
    // 12 July 2026, 02:00 on to 02:54: 02:20 doesn't happen, read at -5:17.
    assert_eq!(ical::fmt_utc(e.to_utc(local("20260712T022000")).unwrap()), "20260712T073700Z");
    // Round trip away from changes.
    let t = parse_utc("20260501T120000Z").unwrap();
    assert_eq!(e.local_of(t), Some(local("20260501T064300")));
    assert_eq!(e.to_utc(local("20260501T064300")), Some(t));
    // Years far apart are each worked out, and remembered within bounds.
    for y in (1700..2400).step_by(7) {
        assert_eq!(e.offset_at(parse_utc(&format!("{y}0401T000000Z")).unwrap().timestamp()), Some(-(5 * 3600 + 17 * 60)), "{y}");
    }
    assert!(e.years.borrow().len() <= MAX_CACHED_YEARS);
}

#[test]
fn shifted_rules_keep_their_interval() {
    // Daylight time every other year, from 2000.
    let body = "BEGIN:DAYLIGHT\r\nDTSTART:20000601T000000\r\nTZOFFSETFROM:+0000\r\nTZOFFSETTO:+0100\r\nRRULE:FREQ=YEARLY;INTERVAL=2\r\nEND:DAYLIGHT\r\nBEGIN:STANDARD\r\nDTSTART:20000901T000000\r\nTZOFFSETFROM:+0100\r\nTZOFFSETTO:+0000\r\nRRULE:FREQ=YEARLY;INTERVAL=2\r\nEND:STANDARD\r\n";
    let e = Exact::new(&vtz("Biennial", body)).unwrap();
    let at = |s: &str| parse_utc(s).unwrap().timestamp();
    assert_eq!(e.offset_at(at("20260701T000000Z")), Some(3600));
    assert_eq!(e.offset_at(at("20270701T000000Z")), Some(0));
    assert_eq!(e.offset_at(at("20280701T000000Z")), Some(3600));
}

#[test]
fn jmap_edit_keeps_the_custom_tzid() {
    let cal = odd_event("RRULE:FREQ=WEEKLY;COUNT=3\r\n");
    let o = crate::dav::jscal::to_jscalendar(&cal).unwrap();
    let zone = o["timeZone"].as_str().unwrap().to_string();
    // The start is the exact instant, as a local time in the naming zone.
    assert_eq!(crate::dav::jscal::to_utc(o["start"].as_str().unwrap(), Some(&zone)).map(ical::fmt_utc).as_deref(), Some("20260201T132300Z"));
    // A client sends back what it got, with a new title.
    let mut patch = serde_json::Map::new();
    patch.insert("title".into(), "Renamed".into());
    patch.insert("start".into(), o["start"].clone());
    patch.insert("timeZone".into(), zone.clone().into());
    let new = crate::dav::jscal::apply_jscalendar(Some(&cal), &patch).unwrap();
    let ev = new.sub("VEVENT").next().unwrap();
    assert_eq!(ev.prop("DTSTART").unwrap().param("TZID"), Some("Customized Time Zone"));
    // ...at the wall-clock time those rules give it.
    assert_eq!(ev.prop("DTSTART").unwrap().value, "20260201T090000");
    let rs = parse_utc("20260101T000000Z").unwrap();
    let re = parse_utc("20260301T000000Z").unwrap();
    assert_eq!(ical::busy(&new, rs, re).first().map(|b| ical::fmt_utc(b.0)).as_deref(), Some("20260201T132300Z"));
    // Choosing another zone does write that zone.
    patch.insert("timeZone".into(), "Europe/Paris".into());
    let moved = crate::dav::jscal::apply_jscalendar(Some(&cal), &patch).unwrap();
    assert_eq!(moved.sub("VEVENT").next().unwrap().prop("DTSTART").unwrap().param("TZID"), Some("Europe/Paris"));
}

#[test]
fn jmap_edit_keeps_a_windows_tzid() {
    let cal = parse(&event("AUS Eastern Standard Time", SYDNEY)).unwrap();
    let o = crate::dav::jscal::to_jscalendar(&cal).unwrap();
    assert_eq!(o["timeZone"], "Australia/Sydney");
    let mut patch = serde_json::Map::new();
    patch.insert("start".into(), "2026-03-31T09:00:00".into());
    patch.insert("timeZone".into(), "Australia/Sydney".into());
    let new = crate::dav::jscal::apply_jscalendar(Some(&cal), &patch).unwrap();
    let st = new.sub("VEVENT").next().unwrap().prop("DTSTART").unwrap().clone();
    assert_eq!((st.param("TZID"), st.value.as_str()), (Some("AUS Eastern Standard Time"), "20260331T090000"));
}

#[test]
fn custom_calendar_timezone_reads_floating_times_exactly() {
    let tz = format!("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//t//EN\r\nBEGIN:VTIMEZONE\r\nTZID:Customized Time Zone\r\n{ODD}END:VTIMEZONE\r\nEND:VCALENDAR\r\n");
    let f = ical::floating_zone_of(&tz).unwrap();
    assert!(f.starts_with("BEGIN:VCALENDAR"), "{f}");
    let mut obj = parse("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//t//EN\r\nBEGIN:VEVENT\r\nUID:f1\r\nDTSTAMP:20260101T000000Z\r\nDTSTART:20260208T090000\r\nDURATION:PT1H\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n").unwrap();
    ical::apply_floating(&mut obj, &f);
    assert_eq!(obj.sub("VTIMEZONE").count(), 1);
    let busy = ical::busy(&obj, parse_utc("20260201T000000Z").unwrap(), parse_utc("20260301T000000Z").unwrap());
    assert_eq!(ical::fmt_utc(busy[0].0), "20260208T141700Z");
    // Observance DTSTARTs inside the VTIMEZONE stay floating.
    assert!(obj.sub("VTIMEZONE").next().unwrap().comps.iter().all(|o| o.prop("DTSTART").unwrap().param("TZID").is_none()));
    // A zone with known rules is its IANA name.
    let std = format!("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//t//EN\r\nBEGIN:VTIMEZONE\r\nTZID:Customized Time Zone\r\n{SYDNEY}END:VTIMEZONE\r\nEND:VCALENDAR\r\n");
    assert_eq!(ical::floating_zone_of(&std).as_deref(), Some("Australia/Sydney"));
}

#[test]
fn calendar_timezone_clash_is_renamed() {
    let tz = format!("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//t//EN\r\nBEGIN:VTIMEZONE\r\nTZID:Customized Time Zone\r\n{ODD}END:VTIMEZONE\r\nEND:VCALENDAR\r\n");
    let f = ical::floating_zone_of(&tz).unwrap();
    // The object has its own, different, zone of the same name.
    let mut obj = parse(&event("Customized Time Zone", SYDNEY).replace("BEGIN:VEVENT", "BEGIN:VEVENT\r\nUID:x\r\nEND:VEVENT\r\nBEGIN:VEVENT")).unwrap();
    obj.comps.retain(|c| c.name != "VEVENT" || c.prop("UID").is_some_and(|u| u.value == "c1"));
    obj.comps.push(parse("BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:fl\r\nDTSTART:20260208T090000\r\nDURATION:PT1H\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n").unwrap().comps.remove(0));
    ical::apply_floating(&mut obj, &f);
    let ids: Vec<&str> = obj.sub("VTIMEZONE").map(|t| t.prop("TZID").unwrap().value.as_str()).collect();
    assert!(ids.contains(&"Customized Time Zone") && ids.contains(&"Customized Time Zone (calendar time zone)"), "{ids:?}");
    let fl = obj.comps.iter().find(|c| c.prop("UID").is_some_and(|u| u.value == "fl")).unwrap();
    assert_eq!(fl.prop("DTSTART").unwrap().param("TZID"), Some("Customized Time Zone (calendar time zone)"));
    // The object's own event keeps Sydney's rules.
    let c1 = obj.comps.iter().find(|c| c.prop("UID").is_some_and(|u| u.value == "c1")).unwrap();
    assert_eq!(c1.prop("DTSTART").unwrap().param("TZID"), Some("Customized Time Zone"));
}

#[test]
fn zone_refs_outlive_and_cross_contexts() {
    let cal = odd_event("");
    let other = parse(&event("Customized Time Zone", &fixed("+0530"))).unwrap();
    let w = ical::with_zones(&cal, || {
        let w = ical::prop_when(cal.sub("VEVENT").next().unwrap().prop("DTSTART").unwrap()).unwrap();
        assert!(matches!(w, When::Custom(..)));
        // Read inside another calendar's context, it keeps its own rules.
        ical::with_zones(&other, || assert_eq!(ical::fmt_utc(w.utc()), "20260201T132300Z"));
        assert_eq!(ical::fmt_utc(w.utc()), "20260201T132300Z");
        w
    });
    // Once the context ends, the closest zone stands in: no panic.
    let _ = w.utc();
}

#[test]
fn rdates_alone_recur() {
    // An IANA zone: DTSTART and the RDATE, each in its own offset.
    let cal = parse("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//t//EN\r\nBEGIN:VEVENT\r\nUID:o1\r\nDTSTAMP:20260101T000000Z\r\nDTSTART;TZID=Europe/Paris:20260201T090000\r\nDURATION:PT1H\r\nRDATE;TZID=Europe/Paris:20260310T090000,20260410T090000\r\nEXDATE;TZID=Europe/Paris:20260410T090000\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n").unwrap();
    let b: Vec<String> = ical::busy(&cal, parse_utc("20260101T000000Z").unwrap(), parse_utc("20260501T000000Z").unwrap()).into_iter().map(|(a, _, _)| ical::fmt_utc(a)).collect();
    assert_eq!(b, ["20260201T080000Z", "20260310T080000Z"]);
    let late = ical::busy(&cal, parse_utc("20260301T000000Z").unwrap(), parse_utc("20260501T000000Z").unwrap());
    assert_eq!(late.len(), 1);
}

#[test]
fn jmap_override_keys_round_trip_in_custom_rules() {
    let cal = parse(&format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//t//EN\r\nBEGIN:VTIMEZONE\r\nTZID:Customized Time Zone\r\n{ODD}END:VTIMEZONE\r\nBEGIN:VEVENT\r\nUID:o1\r\nDTSTAMP:20260101T000000Z\r\nDTSTART;TZID=Customized Time Zone:20260201T090000\r\nDURATION:PT1H\r\nRRULE:FREQ=WEEKLY;COUNT=4\r\nEXDATE;TZID=Customized Time Zone:20260215T090000\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    ))
    .unwrap();
    let o = crate::dav::jscal::to_jscalendar(&cal).unwrap();
    let ov = o["recurrenceOverrides"].as_object().unwrap().clone();
    assert_eq!(ov.len(), 1);
    // Sent back unchanged, the exclusion lands on the same occurrence.
    let mut patch = serde_json::Map::new();
    for k in ["start", "timeZone", "recurrenceOverrides", "duration"] {
        patch.insert(k.into(), o[k].clone());
    }
    let new = crate::dav::jscal::apply_jscalendar(Some(&cal), &patch).unwrap();
    let ex = new.sub("VEVENT").next().unwrap().prop("EXDATE").unwrap().clone();
    assert_eq!((ex.param("TZID"), ex.value.as_str()), (Some("Customized Time Zone"), "20260215T090000"));
}
