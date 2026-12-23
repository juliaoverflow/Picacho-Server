//! Non-Gregorian recurrence rules (RSCALE, RFC 7529): `RRULE:RSCALE=HEBREW;
//! FREQ=YEARLY;BYMONTH=5L;BYMONTHDAY=8` repeats by the Hebrew calendar
//! (leap months as `5L`), with `SKIP=OMIT|BACKWARD|FORWARD` for dates a
//! year or month doesn't have. Yearly and monthly rules are counted in the
//! rule's calendar (ICU4X's); daily and weekly ones are the same in every
//! calendar.
#![allow(deprecated)] // ICU4X 2.x renames; the old names still work.
use chrono::{Datelike, NaiveDate, NaiveDateTime};
use icu_calendar::types::Month;
use icu_calendar::{AnyCalendar, AnyCalendarKind, Date, Ref};

/// The calendar systems RSCALE may name (RFC 7529 10.1, CLDR names).
pub const SUPPORTED: &[&str] = &[
    "GREGORIAN", "CHINESE", "DANGI", "HEBREW", "ISLAMIC-CIVIL", "ISLAMIC-TBLA", "ISLAMIC-UMALQURA", "ETHIOPIC", "ETHIOAA", "COPTIC", "PERSIAN", "INDIAN",
    "BUDDHIST", "JAPANESE", "ROC",
];

fn kind(scale: &str) -> Option<AnyCalendarKind> {
    Some(match scale {
        "CHINESE" => AnyCalendarKind::Chinese,
        "DANGI" => AnyCalendarKind::Dangi,
        "HEBREW" => AnyCalendarKind::Hebrew,
        "ISLAMIC-CIVIL" | "ISLAMICC" => AnyCalendarKind::HijriTabularTypeIIFriday,
        "ISLAMIC-TBLA" => AnyCalendarKind::HijriTabularTypeIIThursday,
        "ISLAMIC-UMALQURA" | "ISLAMIC" => AnyCalendarKind::HijriUmmAlQura,
        "ETHIOPIC" => AnyCalendarKind::Ethiopian,
        "ETHIOAA" => AnyCalendarKind::EthiopianAmeteAlem,
        "COPTIC" => AnyCalendarKind::Coptic,
        "PERSIAN" => AnyCalendarKind::Persian,
        "INDIAN" => AnyCalendarKind::Indian,
        "BUDDHIST" => AnyCalendarKind::Buddhist,
        "JAPANESE" => AnyCalendarKind::Japanese,
        "ROC" => AnyCalendarKind::Roc,
        _ => return None,
    })
}

fn parts(rule: &str) -> Vec<(String, String)> {
    rule.split(';').filter_map(|p| p.split_once('=')).map(|(k, v)| (k.trim().to_ascii_uppercase(), v.trim().to_string())).collect()
}

/// The RSCALE a rule names, uppercase (None: plain Gregorian).
pub fn scale_of(rule: &str) -> Option<String> {
    parts(rule).into_iter().find(|(k, _)| k == "RSCALE").map(|(_, v)| v.to_ascii_uppercase()).filter(|s| s != "GREGORIAN")
}

/// The rule without RSCALE and SKIP (for a Gregorian one, or one whose
/// frequency doesn't depend on the calendar).
pub fn strip(rule: &str) -> String {
    rule.split(';').filter(|p| !p.to_ascii_uppercase().starts_with("RSCALE=") && !p.to_ascii_uppercase().starts_with("SKIP=")).collect::<Vec<_>>().join(";")
}

/// Whether a rule must be expanded here (a yearly or monthly rule in a
/// calendar other than the Gregorian).
pub fn needs_expansion(rule: &str) -> bool {
    scale_of(rule).is_some() && parts(rule).iter().any(|(k, v)| k == "FREQ" && matches!(v.to_ascii_uppercase().as_str(), "YEARLY" | "MONTHLY"))
}

/// Whether a rule's RSCALE is one this server knows.
pub fn supported(rule: &str) -> bool {
    match scale_of(rule) {
        None => true,
        Some(s) => kind(&s).is_some(),
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Skip {
    Omit,
    Backward,
    Forward,
}

fn month_of(code: &str) -> Option<(u8, bool)> {
    let c = code.strip_prefix('M')?;
    let leap = c.ends_with('L');
    Some((c.trim_end_matches('L').parse().ok()?, leap))
}

fn month(n: u8, leap: bool) -> Month {
    if leap {
        Month::leap(n)
    } else {
        Month::new(n)
    }
}

/// A date in `cal` (extended year, month number, leap, day), as an ISO
/// date; None where it doesn't exist.
fn resolve(cal: &AnyCalendar, year: i32, m: u8, leap: bool, day: i32, skip: Skip) -> Option<NaiveDate> {
    let first = Date::try_new(year.into(), month(m, leap), 1, Ref(cal));
    let first = match first {
        Ok(d) => d,
        // A leap month this year doesn't have (RFC 7529 4.2).
        Err(_) if leap => match skip {
            Skip::Omit => return None,
            Skip::Backward => return resolve(cal, year, m, false, day, Skip::Backward),
            Skip::Forward => {
                let next = Date::try_new(year.into(), Month::new(m + 1), 1, Ref(cal)).ok().or_else(|| Date::try_new((year + 1).into(), Month::new(1), 1, Ref(cal)).ok())?;
                let iso = next.to_iso();
                return NaiveDate::from_ymd_opt(iso.extended_year(), iso.month().ordinal as u32, iso.day_of_month().0 as u32);
            }
        },
        Err(_) => return None,
    };
    let len = first.days_in_month() as i32;
    let d = if day < 0 { len + day + 1 } else { day };
    let d = if d < 1 || d > len {
        match skip {
            Skip::Omit => return None,
            Skip::Backward => {
                if d < 1 {
                    1
                } else {
                    len
                }
            }
            Skip::Forward => {
                // The first day of the next month.
                let iso = first.to_iso();
                let start = NaiveDate::from_ymd_opt(iso.extended_year(), iso.month().ordinal as u32, iso.day_of_month().0 as u32)?;
                return Some(start + chrono::Duration::days(len as i64));
            }
        }
    } else {
        d
    };
    let iso = first.to_iso();
    let start = NaiveDate::from_ymd_opt(iso.extended_year(), iso.month().ordinal as u32, iso.day_of_month().0 as u32)?;
    Some(start + chrono::Duration::days((d - 1) as i64))
}

/// Occurrences (local start times) of an RSCALE rule from `start` up to
/// `end`, at most `max`. Err when the rule can't be used.
pub fn expand(rule: &str, start: NaiveDateTime, end: NaiveDateTime, max: usize) -> Result<Vec<NaiveDateTime>, String> {
    let scale = scale_of(rule).ok_or("not an RSCALE rule")?;
    let k = kind(&scale).ok_or_else(|| format!("unsupported RSCALE {scale}"))?;
    let cal = AnyCalendar::new(k);
    let p = parts(rule);
    let get = |k: &str| p.iter().find(|(x, _)| x == k).map(|(_, v)| v.clone());
    let freq = get("FREQ").unwrap_or_default().to_ascii_uppercase();
    let interval: i32 = get("INTERVAL").and_then(|v| v.parse().ok()).filter(|n: &i32| *n > 0).unwrap_or(1).min(10_000);
    let count: Option<usize> = get("COUNT").and_then(|v| v.parse().ok());
    let until: Option<NaiveDateTime> = get("UNTIL").and_then(|u| {
        let u = u.trim_end_matches('Z');
        NaiveDateTime::parse_from_str(u, "%Y%m%dT%H%M%S").ok().or_else(|| NaiveDate::parse_from_str(u, "%Y%m%d").ok().and_then(|d| d.and_hms_opt(23, 59, 59)))
    });
    let skip = match get("SKIP").map(|s| s.to_ascii_uppercase()).as_deref() {
        Some("BACKWARD") => Skip::Backward,
        Some("FORWARD") => Skip::Forward,
        _ => Skip::Omit,
    };
    let s = start.date();
    let iso = Date::try_new_iso(s.year(), s.month() as u8, s.day() as u8).map_err(|_| "DTSTART out of range")?;
    let here = iso.to_calendar(Ref(&cal));
    let (m0, leap0) = month_of(here.month().standard_code.0.as_str()).ok_or("month")?;
    let y0 = here.extended_year();
    let d0 = here.day_of_month().0 as i32;
    let bymonth: Vec<(u8, bool)> = get("BYMONTH")
        .map(|v| v.split(',').filter_map(|x| {
            let x = x.trim().to_ascii_uppercase();
            let leap = x.ends_with('L');
            x.trim_end_matches('L').parse::<u8>().ok().map(|n| (n, leap))
        }).collect())
        .unwrap_or_default();
    let bymonthday: Vec<i32> = get("BYMONTHDAY").map(|v| v.split(',').filter_map(|x| x.trim().parse().ok()).collect()).unwrap_or_default();
    let days = if bymonthday.is_empty() { vec![d0] } else { bymonthday };
    let time = start.time();
    let limit = until.map_or(end, |u| u.min(end));
    let mut out: Vec<NaiveDateTime> = vec![];
    let mut seen = 0usize;
    let mut push = |d: NaiveDate, out: &mut Vec<NaiveDateTime>| -> bool {
        let t = d.and_time(time);
        if t < start {
            return true;
        }
        if t > limit {
            return false;
        }
        if count.is_some_and(|c| seen >= c) {
            return false;
        }
        seen += 1;
        out.push(t);
        out.len() < max
    };
    match freq.as_str() {
        "YEARLY" => {
            let months = if bymonth.is_empty() { vec![(m0, leap0)] } else { bymonth };
            for i in 0..2000 {
                let y = y0 + i * interval;
                let mut dates: Vec<NaiveDate> = vec![];
                for (m, leap) in &months {
                    for d in &days {
                        if let Some(x) = resolve(&cal, y, *m, *leap, *d, skip) {
                            dates.push(x);
                        }
                    }
                }
                dates.sort();
                dates.dedup();
                for d in dates {
                    if !push(d, &mut out) {
                        return Ok(out);
                    }
                }
                // Past the end: a year later starts after it for sure.
                if let Some(first) = resolve(&cal, y, 1, false, 1, Skip::Forward) {
                    if first.and_time(time) > limit + chrono::Duration::days(400) {
                        break;
                    }
                }
            }
        }
        "MONTHLY" => {
            // Walk the rule's calendar month by month (ordinal months, so
            // leap months count), from the start's month.
            let (mut y, mut ord) = (y0, here.month().ordinal);
            for step in 0..24_000 {
                if step % interval as usize == 0 {
                    let first = Date::try_new(y.into(), month(1, false), 1, Ref(&cal)).ok();
                    let months_in_year = first.as_ref().map(|f| f.months_in_year()).unwrap_or(12);
                    // The month code of this ordinal month.
                    let mut code = None;
                    for (n, lp) in (1..=13u8).flat_map(|n| [(n, false), (n, true)]) {
                        if let Ok(d) = Date::try_new(y.into(), month(n, lp), 1, Ref(&cal)) {
                            if d.month().ordinal == ord {
                                code = Some((n, lp));
                                break;
                            }
                        }
                    }
                    if let Some((n, lp)) = code {
                        if bymonth.is_empty() || bymonth.contains(&(n, lp)) {
                            let mut dates: Vec<NaiveDate> = days.iter().filter_map(|d| resolve(&cal, y, n, lp, *d, skip)).collect();
                            dates.sort();
                            dates.dedup();
                            for d in dates {
                                if !push(d, &mut out) {
                                    return Ok(out);
                                }
                            }
                            if resolve(&cal, y, n, lp, 1, Skip::Forward).is_some_and(|d| d.and_time(time) > limit + chrono::Duration::days(40)) {
                                break;
                            }
                        }
                    }
                    let _ = months_in_year;
                }
                let miy = Date::try_new(y.into(), month(1, false), 1, Ref(&cal)).map(|f| f.months_in_year()).unwrap_or(12);
                if ord >= miy {
                    ord = 1;
                    y += 1;
                } else {
                    ord += 1;
                }
            }
        }
        _ => return Err("only yearly and monthly rules are expanded by RSCALE".into()),
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn dt(s: &str) -> NaiveDateTime {
        NaiveDateTime::parse_from_str(s, "%Y%m%dT%H%M%S").unwrap()
    }
    #[test]
    fn chinese_new_year_and_hebrew_leap_months() {
        // Chinese New Year: the 1st of the 1st month, 2025-01-29, 2026-02-17, 2027-02-06.
        let v = expand("RSCALE=CHINESE;FREQ=YEARLY;COUNT=3", dt("20250129T000000"), dt("20300101T000000"), 10).unwrap();
        let d: Vec<String> = v.iter().map(|x| x.format("%Y-%m-%d").to_string()).collect();
        assert_eq!(d, ["2025-01-29", "2026-02-17", "2027-02-06"]);
        // Adar I (5L) only in leap years; SKIP=BACKWARD falls back to Adar (M06 is Adar in ICU? use the plain month).
        let v = expand("RSCALE=HEBREW;FREQ=YEARLY;BYMONTH=5L;BYMONTHDAY=8;COUNT=3", dt("20240216T090000"), dt("20400101T000000"), 10).unwrap();
        assert_eq!(v.len(), 3);
        assert!(v.iter().all(|x| x.format("%H%M").to_string() == "0900"));
        assert!(needs_expansion("RSCALE=HEBREW;FREQ=YEARLY") && !needs_expansion("RSCALE=GREGORIAN;FREQ=YEARLY") && !needs_expansion("RSCALE=HEBREW;FREQ=WEEKLY"));
        assert_eq!(strip("RSCALE=GREGORIAN;FREQ=YEARLY;SKIP=BACKWARD"), "FREQ=YEARLY");
        // Monthly by the Islamic calendar: one a month.
        let v = expand("RSCALE=ISLAMIC-CIVIL;FREQ=MONTHLY;COUNT=12", dt("20250301T080000"), dt("20300101T000000"), 20).unwrap();
        assert_eq!(v.len(), 12);
        assert!(v.windows(2).all(|w| (w[1] - w[0]).num_days() >= 29 && (w[1] - w[0]).num_days() <= 30));
    }
}
