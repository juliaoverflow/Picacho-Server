//! iCalendar (RFC 5545) and vCard (RFC 6350) content: parsing, time ranges
//! with recurrence expansion, and the CalDAV/CardDAV filter languages.
use crate::xml::Element;
use chrono::{DateTime, Datelike, Duration, NaiveDate, NaiveDateTime, TimeZone, Utc};

pub const CALDAV: &str = "urn:ietf:params:xml:ns:caldav";
pub const CARDDAV: &str = "urn:ietf:params:xml:ns:carddav";

#[derive(Debug, Clone, PartialEq, Default)]
pub struct Prop {
    pub name: String,
    pub params: Vec<(String, String)>,
    pub value: String,
}

impl Prop {
    pub fn param(&self, n: &str) -> Option<&str> {
        self.params.iter().find(|(k, _)| k.eq_ignore_ascii_case(n)).map(|(_, v)| v.as_str())
    }
    /// The name without a vCard group (RFC 6350 3.3 `item1.EMAIL`).
    pub fn base_name(&self) -> &str {
        self.name.rsplit_once('.').map_or(&self.name, |(_, n)| n)
    }
    /// The vCard group the line is in, if any.
    pub fn group(&self) -> Option<&str> {
        self.name.rsplit_once('.').map(|(g, _)| g).filter(|g| !g.is_empty())
    }
    /// Whether the line is an `n`, in a group or not. (iCalendar names have
    /// no dots, so for them this is the name alone.)
    pub fn is(&self, n: &str) -> bool {
        self.base_name().eq_ignore_ascii_case(n)
    }
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct Comp {
    pub name: String,
    pub props: Vec<Prop>,
    pub comps: Vec<Comp>,
}

impl Comp {
    /// The first `n` (a vCard's in any group too).
    pub fn prop(&self, n: &str) -> Option<&Prop> {
        self.props.iter().find(|p| p.is(n))
    }
    /// Every `n` (a vCard's in any group too).
    pub fn props_named<'a>(&'a self, n: &'a str) -> impl Iterator<Item = &'a Prop> + 'a {
        self.props.iter().filter(move |p| p.is(n))
    }
    pub fn sub<'a>(&'a self, n: &'a str) -> impl Iterator<Item = &'a Comp> + 'a {
        self.comps.iter().filter(move |c| c.name.eq_ignore_ascii_case(n))
    }
}

fn unfold(text: &str) -> Vec<String> {
    let mut out: Vec<String> = vec![];
    for raw in text.split('\n') {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        if (line.starts_with(' ') || line.starts_with('\t')) && !out.is_empty() {
            out.last_mut().unwrap().push_str(&line[1..]);
        } else if !line.is_empty() {
            out.push(line.to_string());
        }
    }
    out
}

fn parse_line(line: &str) -> Option<Prop> {
    // name *(";" param) ":" value, with quoted param values.
    let mut name_end = None;
    let mut in_q = false;
    let mut colon = None;
    for (i, c) in line.char_indices() {
        match c {
            '"' => in_q = !in_q,
            ';' if !in_q && name_end.is_none() => name_end = Some(i),
            ':' if !in_q => {
                colon = Some(i);
                break;
            }
            _ => {}
        }
    }
    let colon = colon?;
    let name_end = name_end.unwrap_or(colon).min(colon);
    // The name in capitals; a vCard group (RFC 6350 3.3) as written.
    let raw = line[..name_end].trim();
    let name = match raw.rsplit_once('.') {
        Some((g, n)) => format!("{g}.{}", n.to_ascii_uppercase()),
        None => raw.to_ascii_uppercase(),
    };
    if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.') {
        return None;
    }
    let mut params = vec![];
    if name_end < colon {
        let mut cur = String::new();
        let mut q = false;
        for c in line[name_end + 1..colon].chars() {
            match c {
                '"' => q = !q,
                ';' if !q => {
                    params.push(std::mem::take(&mut cur));
                }
                _ => cur.push(c),
            }
        }
        params.push(cur);
    }
    let params = params
        .into_iter()
        .filter_map(|p| {
            let (k, v) = p.split_once('=')?;
            Some((k.trim().to_ascii_uppercase(), v.to_string()))
        })
        .collect();
    Some(Prop { name, params, value: line[colon + 1..].to_string() })
}

/// Parse a calendar or vCard object into its component tree.
pub fn parse(text: &str) -> Result<Comp, String> {
    let lines = unfold(text);
    let mut stack: Vec<Comp> = vec![];
    let mut root = None;
    for l in lines {
        let Some(p) = parse_line(&l) else { return Err(format!("invalid line: {}", l.chars().take(60).collect::<String>())) };
        match p.name.as_str() {
            "BEGIN" => {
                if stack.len() > 16 {
                    return Err("components nested too deeply".into());
                }
                stack.push(Comp { name: p.value.trim().to_ascii_uppercase(), ..Default::default() });
            }
            "END" => {
                let c = stack.pop().ok_or("END without BEGIN")?;
                if !c.name.eq_ignore_ascii_case(p.value.trim()) {
                    return Err(format!("END:{} does not match BEGIN:{}", p.value.trim(), c.name));
                }
                match stack.last_mut() {
                    Some(parent) => parent.comps.push(c),
                    None => {
                        if root.is_some() {
                            return Err("more than one object".into());
                        }
                        root = Some(c);
                    }
                }
            }
            _ => match stack.last_mut() {
                Some(c) => c.props.push(p),
                None => return Err("property outside a component".into()),
            },
        }
    }
    if !stack.is_empty() {
        return Err("unterminated component".into());
    }
    root.ok_or_else(|| "no object found".into())
}

fn escape_param(v: &str) -> String {
    if v.contains([':', ';', ',']) && !v.starts_with('"') {
        format!("\"{v}\"")
    } else {
        v.to_string()
    }
}

/// Serialize with 75-octet line folding.
pub fn serialize(c: &Comp) -> String {
    let mut out = String::new();
    fn fold(out: &mut String, line: &str) {
        let mut cur = 0;
        let bytes = line.as_bytes();
        let mut first = true;
        while cur < bytes.len() {
            let max = if first { 75 } else { 74 };
            let mut end = (cur + max).min(bytes.len());
            while end < bytes.len() && !line.is_char_boundary(end) {
                end -= 1;
            }
            if !first {
                out.push(' ');
            }
            out.push_str(&line[cur..end]);
            out.push_str("\r\n");
            cur = end;
            first = false;
        }
    }
    fn go(c: &Comp, out: &mut String) {
        fold(out, &format!("BEGIN:{}", c.name));
        for p in &c.props {
            let mut l = p.name.clone();
            for (k, v) in &p.params {
                l.push_str(&format!(";{k}={}", escape_param(v)));
            }
            l.push(':');
            l.push_str(&p.value);
            fold(out, &l);
        }
        for s in &c.comps {
            go(s, out);
        }
        fold(out, &format!("END:{}", c.name));
    }
    go(c, &mut out);
    out
}

// ------------------------------------------------------------------ dates

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum When {
    Date(NaiveDate),
    /// UTC instant.
    Utc(DateTime<Utc>),
    /// Floating local time, or a time in a zone we resolved to `tz`.
    Local(NaiveDateTime, Option<chrono_tz::Tz>),
    /// A local time in a VTIMEZONE of the object that no IANA zone matches,
    /// evaluated by its own rules ([`super::tzrules::ZoneRef`]).
    Custom(NaiveDateTime, super::tzrules::ZoneRef),
}

impl When {
    /// UTC instant; floating times and dates are taken as UTC.
    pub fn utc(&self) -> DateTime<Utc> {
        match self {
            When::Date(d) => Utc.from_utc_datetime(&d.and_hms_opt(0, 0, 0).unwrap()),
            When::Utc(t) => *t,
            When::Local(n, Some(tz)) => tz.from_local_datetime(n).earliest().map(|t| t.with_timezone(&Utc)).unwrap_or_else(|| Utc.from_utc_datetime(n)),
            When::Local(n, None) => Utc.from_utc_datetime(n),
            When::Custom(n, z) => z.to_utc(*n),
        }
    }
    pub fn is_date(&self) -> bool {
        matches!(self, When::Date(_))
    }
}

/// Map a TZID to an IANA zone: an IANA name ("/mozilla.org/.../America/New_York"
/// works too), a Windows zone name ([`windows_zone`]) or a Windows display
/// name ([`windows_display_zone`]). Within [`with_zones`], a calendar's own
/// VTIMEZONE rules may resolve the TZIDs this can't, see [`super::tzrules`].
pub fn zone(tzid: &str) -> Option<chrono_tz::Tz> {
    let t = tzid.trim().trim_matches('"');
    iana_zone(t).or_else(|| windows_zone(t)).or_else(|| windows_display_zone(t))
}

/// An IANA zone name, or a path ending in one.
pub fn iana_zone(tzid: &str) -> Option<chrono_tz::Tz> {
    let t = tzid.trim().trim_matches('"');
    if t.is_empty() || t.len() > 256 {
        return None;
    }
    if let Ok(z) = t.parse::<chrono_tz::Tz>() {
        return Some(z);
    }
    let parts: Vec<&str> = t.split('/').filter(|p| !p.is_empty()).collect();
    for n in [2, 3, 1] {
        if parts.len() >= n {
            if let Ok(z) = parts[parts.len() - n..].join("/").parse::<chrono_tz::Tz>() {
                return Some(z);
            }
        }
    }
    None
}

/// Windows time zone names (the TZIDs Outlook and Exchange write) as IANA
/// zones: CLDR's `windowsZones.xml` table, each name's zone for the world
/// (territory 001), plus the older names Windows used before, the same
/// table Picacho clients use. "Central Asia Standard Time" (UTC+6) is
/// Asia/Bishkek, CLDR's current choice: Asia/Almaty moved to UTC+5 in 2024.
/// The zones are chrono-tz constants, so every one is checked at build time.
pub const WINDOWS_ZONES: &[(&str, chrono_tz::Tz)] = {
    use chrono_tz::*;
    &[
        ("Dateline Standard Time", Etc::GMTPlus12),
        ("UTC-11", Etc::GMTPlus11),
        ("Aleutian Standard Time", America::Adak),
        ("Hawaiian Standard Time", Pacific::Honolulu),
        ("Marquesas Standard Time", Pacific::Marquesas),
        ("Alaskan Standard Time", America::Anchorage),
        ("UTC-09", Etc::GMTPlus9),
        ("Pacific Standard Time (Mexico)", America::Tijuana),
        ("UTC-08", Etc::GMTPlus8),
        ("Pacific Standard Time", America::Los_Angeles),
        ("US Mountain Standard Time", America::Phoenix),
        ("Mountain Standard Time (Mexico)", America::Mazatlan),
        ("Mountain Standard Time", America::Denver),
        ("Yukon Standard Time", America::Whitehorse),
        ("Central America Standard Time", America::Guatemala),
        ("Central Standard Time", America::Chicago),
        ("Easter Island Standard Time", Pacific::Easter),
        ("Central Standard Time (Mexico)", America::Mexico_City),
        ("Mexico Standard Time", America::Mexico_City),
        ("Mexico Standard Time 2", America::Chihuahua),
        ("Canada Central Standard Time", America::Regina),
        ("SA Pacific Standard Time", America::Bogota),
        ("Eastern Standard Time (Mexico)", America::Cancun),
        ("Eastern Standard Time", America::New_York),
        ("Haiti Standard Time", America::PortauPrince),
        ("Cuba Standard Time", America::Havana),
        ("US Eastern Standard Time", America::Indiana::Indianapolis),
        ("Turks And Caicos Standard Time", America::Grand_Turk),
        ("Paraguay Standard Time", America::Asuncion),
        ("Atlantic Standard Time", America::Halifax),
        ("Venezuela Standard Time", America::Caracas),
        ("Central Brazilian Standard Time", America::Cuiaba),
        ("SA Western Standard Time", America::La_Paz),
        ("Pacific SA Standard Time", America::Santiago),
        ("Newfoundland Standard Time", America::St_Johns),
        ("Tocantins Standard Time", America::Araguaina),
        ("E. South America Standard Time", America::Sao_Paulo),
        ("SA Eastern Standard Time", America::Cayenne),
        ("Argentina Standard Time", America::Argentina::Buenos_Aires),
        ("Greenland Standard Time", America::Nuuk),
        ("Montevideo Standard Time", America::Montevideo),
        ("Magallanes Standard Time", America::Punta_Arenas),
        ("Saint Pierre Standard Time", America::Miquelon),
        ("Bahia Standard Time", America::Bahia),
        ("UTC-02", Etc::GMTPlus2),
        ("Mid-Atlantic Standard Time", Etc::GMTPlus2),
        ("Azores Standard Time", Atlantic::Azores),
        ("Cape Verde Standard Time", Atlantic::Cape_Verde),
        ("UTC", UTC),
        ("Coordinated Universal Time", UTC),
        ("GMT Standard Time", Europe::London),
        ("Greenwich Standard Time", Atlantic::Reykjavik),
        ("Sao Tome Standard Time", Africa::Sao_Tome),
        ("Morocco Standard Time", Africa::Casablanca),
        ("W. Europe Standard Time", Europe::Berlin),
        ("Central Europe Standard Time", Europe::Budapest),
        ("Romance Standard Time", Europe::Paris),
        ("Central European Standard Time", Europe::Warsaw),
        ("W. Central Africa Standard Time", Africa::Lagos),
        ("Jordan Standard Time", Asia::Amman),
        ("GTB Standard Time", Europe::Bucharest),
        ("Middle East Standard Time", Asia::Beirut),
        ("Egypt Standard Time", Africa::Cairo),
        ("E. Europe Standard Time", Europe::Chisinau),
        ("Syria Standard Time", Asia::Damascus),
        ("West Bank Standard Time", Asia::Hebron),
        ("South Africa Standard Time", Africa::Johannesburg),
        ("FLE Standard Time", Europe::Kiev),
        ("Israel Standard Time", Asia::Jerusalem),
        ("South Sudan Standard Time", Africa::Juba),
        ("Kaliningrad Standard Time", Europe::Kaliningrad),
        ("Sudan Standard Time", Africa::Khartoum),
        ("Libya Standard Time", Africa::Tripoli),
        ("Namibia Standard Time", Africa::Windhoek),
        ("Arabic Standard Time", Asia::Baghdad),
        ("Turkey Standard Time", Europe::Istanbul),
        ("Arab Standard Time", Asia::Riyadh),
        ("Belarus Standard Time", Europe::Minsk),
        ("Russian Standard Time", Europe::Moscow),
        ("E. Africa Standard Time", Africa::Nairobi),
        ("Volgograd Standard Time", Europe::Volgograd),
        ("Iran Standard Time", Asia::Tehran),
        ("Arabian Standard Time", Asia::Dubai),
        ("Astrakhan Standard Time", Europe::Astrakhan),
        ("Azerbaijan Standard Time", Asia::Baku),
        ("Russia Time Zone 3", Europe::Samara),
        ("Mauritius Standard Time", Indian::Mauritius),
        ("Saratov Standard Time", Europe::Saratov),
        ("Georgian Standard Time", Asia::Tbilisi),
        ("Caucasus Standard Time", Asia::Yerevan),
        ("Armenian Standard Time", Asia::Yerevan),
        ("Afghanistan Standard Time", Asia::Kabul),
        ("West Asia Standard Time", Asia::Tashkent),
        ("Ekaterinburg Standard Time", Asia::Yekaterinburg),
        ("Pakistan Standard Time", Asia::Karachi),
        ("Qyzylorda Standard Time", Asia::Qyzylorda),
        ("India Standard Time", Asia::Kolkata),
        ("Sri Lanka Standard Time", Asia::Colombo),
        ("Nepal Standard Time", Asia::Kathmandu),
        ("Central Asia Standard Time", Asia::Bishkek),
        ("Bangladesh Standard Time", Asia::Dhaka),
        ("Omsk Standard Time", Asia::Omsk),
        ("Myanmar Standard Time", Asia::Yangon),
        ("SE Asia Standard Time", Asia::Bangkok),
        ("Altai Standard Time", Asia::Barnaul),
        ("W. Mongolia Standard Time", Asia::Hovd),
        ("North Asia Standard Time", Asia::Krasnoyarsk),
        ("N. Central Asia Standard Time", Asia::Novosibirsk),
        ("Tomsk Standard Time", Asia::Tomsk),
        ("China Standard Time", Asia::Shanghai),
        ("North Asia East Standard Time", Asia::Irkutsk),
        ("Singapore Standard Time", Asia::Singapore),
        ("W. Australia Standard Time", Australia::Perth),
        ("Taipei Standard Time", Asia::Taipei),
        ("Ulaanbaatar Standard Time", Asia::Ulaanbaatar),
        ("Aus Central W. Standard Time", Australia::Eucla),
        ("Transbaikal Standard Time", Asia::Chita),
        ("Tokyo Standard Time", Asia::Tokyo),
        ("North Korea Standard Time", Asia::Pyongyang),
        ("Korea Standard Time", Asia::Seoul),
        ("Yakutsk Standard Time", Asia::Yakutsk),
        ("Cen. Australia Standard Time", Australia::Adelaide),
        ("AUS Central Standard Time", Australia::Darwin),
        ("E. Australia Standard Time", Australia::Brisbane),
        ("AUS Eastern Standard Time", Australia::Sydney),
        ("West Pacific Standard Time", Pacific::Port_Moresby),
        ("Tasmania Standard Time", Australia::Hobart),
        ("Vladivostok Standard Time", Asia::Vladivostok),
        ("Lord Howe Standard Time", Australia::Lord_Howe),
        ("Bougainville Standard Time", Pacific::Bougainville),
        ("Russia Time Zone 10", Asia::Srednekolymsk),
        ("Magadan Standard Time", Asia::Magadan),
        ("Norfolk Standard Time", Pacific::Norfolk),
        ("Sakhalin Standard Time", Asia::Sakhalin),
        ("Central Pacific Standard Time", Pacific::Guadalcanal),
        ("Russia Time Zone 11", Asia::Kamchatka),
        ("Kamchatka Standard Time", Asia::Kamchatka),
        ("New Zealand Standard Time", Pacific::Auckland),
        ("UTC+12", Etc::GMTMinus12),
        ("Fiji Standard Time", Pacific::Fiji),
        ("Chatham Islands Standard Time", Pacific::Chatham),
        ("UTC+13", Etc::GMTMinus13),
        ("Tonga Standard Time", Pacific::Tongatapu),
        ("Samoa Standard Time", Pacific::Apia),
        ("Line Islands Standard Time", Pacific::Kiritimati),
    ]
};

/// The longest name in `WINDOWS_ZONES` is well under this; longer TZIDs are
/// refused before anything is allocated.
const WINDOWS_ZONE_MAX_LEN: usize = 64;

/// A Windows time zone name as its IANA zone (`WINDOWS_ZONES`), its case and
/// surrounding space aside.
pub fn windows_zone(name: &str) -> Option<chrono_tz::Tz> {
    static BY_NAME: std::sync::LazyLock<std::collections::HashMap<String, chrono_tz::Tz>> =
        std::sync::LazyLock::new(|| WINDOWS_ZONES.iter().map(|(w, z)| (w.to_ascii_lowercase(), *z)).collect());
    let name = name.trim();
    if name.is_empty() || name.len() > WINDOWS_ZONE_MAX_LEN {
        return None;
    }
    BY_NAME.get(&name.to_ascii_lowercase()).copied()
}

/// Windows display names (what Outlook writes as a TZID when it has no key
/// name, as in "(UTC-05:00) Eastern Time (US & Canada)"), less their
/// "(UTC±hh:mm)" or "(GMT±hh.mm)" prefix, with the Windows zone each stands
/// for: today's names, and the ones older Windows and Outlook versions used.
pub const WINDOWS_DISPLAY_NAMES: &[(&str, &str)] = &[
    ("International Date Line West", "Dateline Standard Time"),
    ("Eniwetok, Kwajalein", "Dateline Standard Time"),
    ("Coordinated Universal Time-11", "UTC-11"),
    ("Midway Island, Samoa", "UTC-11"),
    ("Aleutian Islands", "Aleutian Standard Time"),
    ("Hawaii", "Hawaiian Standard Time"),
    ("Marquesas Islands", "Marquesas Standard Time"),
    ("Alaska", "Alaskan Standard Time"),
    ("Coordinated Universal Time-09", "UTC-09"),
    ("Baja California", "Pacific Standard Time (Mexico)"),
    ("Tijuana, Baja California", "Pacific Standard Time (Mexico)"),
    ("Coordinated Universal Time-08", "UTC-08"),
    ("Pacific Time (US & Canada)", "Pacific Standard Time"),
    ("Pacific Time (US & Canada); Tijuana", "Pacific Standard Time"),
    ("Arizona", "US Mountain Standard Time"),
    ("La Paz, Mazatlan", "Mountain Standard Time (Mexico)"),
    ("Chihuahua, La Paz, Mazatlan", "Mountain Standard Time (Mexico)"),
    ("Chihuahua, La Paz, Mazatlan - Old", "Mexico Standard Time 2"),
    ("Mountain Time (US & Canada)", "Mountain Standard Time"),
    ("Yukon", "Yukon Standard Time"),
    ("Central America", "Central America Standard Time"),
    ("Central Time (US & Canada)", "Central Standard Time"),
    ("Easter Island", "Easter Island Standard Time"),
    ("Guadalajara, Mexico City, Monterrey", "Central Standard Time (Mexico)"),
    ("Guadalajara, Mexico City, Monterrey - Old", "Mexico Standard Time"),
    ("Saskatchewan", "Canada Central Standard Time"),
    ("Bogota, Lima, Quito, Rio Branco", "SA Pacific Standard Time"),
    ("Bogota, Lima, Quito", "SA Pacific Standard Time"),
    ("Chetumal", "Eastern Standard Time (Mexico)"),
    ("Eastern Time (US & Canada)", "Eastern Standard Time"),
    ("Haiti", "Haiti Standard Time"),
    ("Havana", "Cuba Standard Time"),
    ("Indiana (East)", "US Eastern Standard Time"),
    ("Turks and Caicos", "Turks And Caicos Standard Time"),
    ("Asuncion", "Paraguay Standard Time"),
    ("Atlantic Time (Canada)", "Atlantic Standard Time"),
    ("Caracas", "Venezuela Standard Time"),
    ("Cuiaba", "Central Brazilian Standard Time"),
    ("Manaus", "Central Brazilian Standard Time"),
    ("Georgetown, La Paz, Manaus, San Juan", "SA Western Standard Time"),
    ("Georgetown, La Paz, San Juan", "SA Western Standard Time"),
    ("Caracas, La Paz", "SA Western Standard Time"),
    ("Santiago", "Pacific SA Standard Time"),
    ("Newfoundland", "Newfoundland Standard Time"),
    ("Araguaina", "Tocantins Standard Time"),
    ("Brasilia", "E. South America Standard Time"),
    ("Cayenne, Fortaleza", "SA Eastern Standard Time"),
    ("Buenos Aires, Georgetown", "SA Eastern Standard Time"),
    ("City of Buenos Aires", "Argentina Standard Time"),
    ("Buenos Aires", "Argentina Standard Time"),
    ("Greenland", "Greenland Standard Time"),
    ("Montevideo", "Montevideo Standard Time"),
    ("Punta Arenas", "Magallanes Standard Time"),
    ("Saint Pierre and Miquelon", "Saint Pierre Standard Time"),
    ("Salvador", "Bahia Standard Time"),
    ("Coordinated Universal Time-02", "UTC-02"),
    ("Mid-Atlantic - Old", "Mid-Atlantic Standard Time"),
    ("Mid-Atlantic", "Mid-Atlantic Standard Time"),
    ("Azores", "Azores Standard Time"),
    ("Cabo Verde Is.", "Cape Verde Standard Time"),
    ("Cape Verde Is.", "Cape Verde Standard Time"),
    ("Coordinated Universal Time", "UTC"),
    ("Universal Coordinated Time", "UTC"),
    ("Dublin, Edinburgh, Lisbon, London", "GMT Standard Time"),
    ("Greenwich Mean Time : Dublin, Edinburgh, Lisbon, London", "GMT Standard Time"),
    ("Monrovia, Reykjavik", "Greenwich Standard Time"),
    ("Casablanca, Monrovia", "Greenwich Standard Time"),
    ("Casablanca, Monrovia, Reykjavik", "Greenwich Standard Time"),
    ("Sao Tome", "Sao Tome Standard Time"),
    ("Casablanca", "Morocco Standard Time"),
    ("Amsterdam, Berlin, Bern, Rome, Stockholm, Vienna", "W. Europe Standard Time"),
    ("Belgrade, Bratislava, Budapest, Ljubljana, Prague", "Central Europe Standard Time"),
    ("Brussels, Copenhagen, Madrid, Paris", "Romance Standard Time"),
    ("Sarajevo, Skopje, Warsaw, Zagreb", "Central European Standard Time"),
    ("West Central Africa", "W. Central Africa Standard Time"),
    ("Amman", "Jordan Standard Time"),
    ("Athens, Bucharest", "GTB Standard Time"),
    ("Athens, Bucharest, Istanbul", "GTB Standard Time"),
    ("Athens, Beirut, Istanbul, Minsk", "GTB Standard Time"),
    ("Beirut", "Middle East Standard Time"),
    ("Cairo", "Egypt Standard Time"),
    ("Chisinau", "E. Europe Standard Time"),
    ("Bucharest", "E. Europe Standard Time"),
    ("Minsk", "Belarus Standard Time"),
    ("Damascus", "Syria Standard Time"),
    ("Gaza, Hebron", "West Bank Standard Time"),
    ("Harare, Pretoria", "South Africa Standard Time"),
    ("Helsinki, Kyiv, Riga, Sofia, Tallinn, Vilnius", "FLE Standard Time"),
    ("Helsinki, Kiev, Riga, Sofia, Tallinn, Vilnius", "FLE Standard Time"),
    ("Jerusalem", "Israel Standard Time"),
    ("Juba", "South Sudan Standard Time"),
    ("Kaliningrad", "Kaliningrad Standard Time"),
    ("Khartoum", "Sudan Standard Time"),
    ("Tripoli", "Libya Standard Time"),
    ("Windhoek", "Namibia Standard Time"),
    ("Baghdad", "Arabic Standard Time"),
    ("Istanbul", "Turkey Standard Time"),
    ("Kuwait, Riyadh", "Arab Standard Time"),
    ("Moscow, St. Petersburg", "Russian Standard Time"),
    ("Moscow, St. Petersburg, Volgograd", "Russian Standard Time"),
    ("Nairobi", "E. Africa Standard Time"),
    ("Volgograd", "Volgograd Standard Time"),
    ("Tehran", "Iran Standard Time"),
    ("Abu Dhabi, Muscat", "Arabian Standard Time"),
    ("Astrakhan, Ulyanovsk", "Astrakhan Standard Time"),
    ("Baku", "Azerbaijan Standard Time"),
    ("Izhevsk, Samara", "Russia Time Zone 3"),
    ("Port Louis", "Mauritius Standard Time"),
    ("Saratov", "Saratov Standard Time"),
    ("Tbilisi", "Georgian Standard Time"),
    ("Yerevan", "Caucasus Standard Time"),
    ("Baku, Tbilisi, Yerevan", "Caucasus Standard Time"),
    ("Kabul", "Afghanistan Standard Time"),
    ("Ashgabat, Tashkent", "West Asia Standard Time"),
    ("Tashkent", "West Asia Standard Time"),
    ("Ekaterinburg", "Ekaterinburg Standard Time"),
    ("Islamabad, Karachi", "Pakistan Standard Time"),
    ("Islamabad, Karachi, Tashkent", "Pakistan Standard Time"),
    ("Qyzylorda", "Qyzylorda Standard Time"),
    ("Chennai, Kolkata, Mumbai, New Delhi", "India Standard Time"),
    ("Sri Jayawardenepura", "Sri Lanka Standard Time"),
    ("Kathmandu", "Nepal Standard Time"),
    ("Bishkek", "Central Asia Standard Time"),
    ("Astana", "Central Asia Standard Time"),
    ("Nur-Sultan", "Central Asia Standard Time"),
    ("Astana, Dhaka", "Central Asia Standard Time"),
    ("Dhaka", "Bangladesh Standard Time"),
    ("Omsk", "Omsk Standard Time"),
    ("Yangon (Rangoon)", "Myanmar Standard Time"),
    ("Rangoon", "Myanmar Standard Time"),
    ("Bangkok, Hanoi, Jakarta", "SE Asia Standard Time"),
    ("Barnaul, Gorno-Altaysk", "Altai Standard Time"),
    ("Hovd", "W. Mongolia Standard Time"),
    ("Krasnoyarsk", "North Asia Standard Time"),
    ("Novosibirsk", "N. Central Asia Standard Time"),
    ("Almaty, Novosibirsk", "N. Central Asia Standard Time"),
    ("Tomsk", "Tomsk Standard Time"),
    ("Beijing, Chongqing, Hong Kong, Urumqi", "China Standard Time"),
    ("Irkutsk", "North Asia East Standard Time"),
    ("Irkutsk, Ulaan Bataar", "North Asia East Standard Time"),
    ("Kuala Lumpur, Singapore", "Singapore Standard Time"),
    ("Perth", "W. Australia Standard Time"),
    ("Taipei", "Taipei Standard Time"),
    ("Ulaanbaatar", "Ulaanbaatar Standard Time"),
    ("Eucla", "Aus Central W. Standard Time"),
    ("Chita", "Transbaikal Standard Time"),
    ("Osaka, Sapporo, Tokyo", "Tokyo Standard Time"),
    ("Pyongyang", "North Korea Standard Time"),
    ("Seoul", "Korea Standard Time"),
    ("Yakutsk", "Yakutsk Standard Time"),
    ("Adelaide", "Cen. Australia Standard Time"),
    ("Darwin", "AUS Central Standard Time"),
    ("Brisbane", "E. Australia Standard Time"),
    ("Canberra, Melbourne, Sydney", "AUS Eastern Standard Time"),
    ("Guam, Port Moresby", "West Pacific Standard Time"),
    ("Hobart", "Tasmania Standard Time"),
    ("Vladivostok", "Vladivostok Standard Time"),
    ("Lord Howe Island", "Lord Howe Standard Time"),
    ("Bougainville Island", "Bougainville Standard Time"),
    ("Chokurdakh", "Russia Time Zone 10"),
    ("Magadan", "Magadan Standard Time"),
    ("Norfolk Island", "Norfolk Standard Time"),
    ("Sakhalin", "Sakhalin Standard Time"),
    ("Solomon Is., New Caledonia", "Central Pacific Standard Time"),
    ("Magadan, Solomon Is., New Caledonia", "Central Pacific Standard Time"),
    ("Anadyr, Petropavlovsk-Kamchatsky", "Russia Time Zone 11"),
    ("Auckland, Wellington", "New Zealand Standard Time"),
    ("Coordinated Universal Time+12", "UTC+12"),
    ("Fiji", "Fiji Standard Time"),
    ("Fiji, Kamchatka, Marshall Is.", "Fiji Standard Time"),
    ("Petropavlovsk-Kamchatsky - Old", "Kamchatka Standard Time"),
    ("Chatham Islands", "Chatham Islands Standard Time"),
    ("Coordinated Universal Time+13", "UTC+13"),
    ("Nuku'alofa", "Tonga Standard Time"),
    ("Samoa", "Samoa Standard Time"),
    ("Kiritimati Island", "Line Islands Standard Time"),
];

/// Display names longer than this aren't looked up.
const WINDOWS_DISPLAY_MAX_LEN: usize = 128;

/// A display name's lookup key: the "(UTC±hh:mm)" / "(GMT±hh.mm)" prefix
/// gone, lower case, every run of characters other than letters, digits,
/// `+`, `-` and `'` one space.
fn display_key(name: &str) -> String {
    let mut t = name.trim();
    if t.len() >= 4 && t.is_char_boundary(4) && (t[..4].eq_ignore_ascii_case("(UTC") || t[..4].eq_ignore_ascii_case("(GMT")) {
        if let Some(close) = t.find(')') {
            t = &t[close + 1..];
        }
    }
    let mut out = String::with_capacity(t.len());
    for c in t.chars() {
        if c.is_alphanumeric() || matches!(c, '+' | '-' | '\'') {
            out.extend(c.to_lowercase());
        } else if !out.is_empty() && !out.ends_with(' ') {
            out.push(' ');
        }
    }
    while out.ends_with(' ') {
        out.pop();
    }
    out
}

/// A Windows display name ("(UTC+01:00) Amsterdam, Berlin, Bern, Rome,
/// Stockholm, Vienna", with or without the offset, any case and spacing) as
/// its IANA zone, through [`WINDOWS_DISPLAY_NAMES`] and [`WINDOWS_ZONES`].
pub fn windows_display_zone(name: &str) -> Option<chrono_tz::Tz> {
    static BY_NAME: std::sync::LazyLock<std::collections::HashMap<String, chrono_tz::Tz>> =
        std::sync::LazyLock::new(|| WINDOWS_DISPLAY_NAMES.iter().filter_map(|(d, w)| Some((display_key(d), windows_zone(w)?))).collect());
    let name = name.trim();
    if name.is_empty() || name.len() > WINDOWS_DISPLAY_MAX_LEN {
        return None;
    }
    let key = display_key(name);
    if key.is_empty() {
        // "(UTC)" alone.
        return name.eq_ignore_ascii_case("(UTC)").then_some(chrono_tz::UTC);
    }
    BY_NAME.get(&key).copied().or_else(|| display_city_zone(name, &key))
}

/// The base offset in a display name's "(UTC+05:30)" or "(GMT-03.00)"
/// prefix ("(UTC)" and "(GMT)" are 0), in seconds east of UTC.
fn display_offset(name: &str) -> Option<i32> {
    let t = name.trim().trim_matches('"').trim_start();
    let inner = t.strip_prefix('(')?.split(')').next()?;
    if inner.len() < 3 || !inner.is_char_boundary(3) {
        return None;
    }
    let (word, rest) = inner.split_at(3);
    if !word.eq_ignore_ascii_case("UTC") && !word.eq_ignore_ascii_case("GMT") {
        return None;
    }
    let rest = rest.trim();
    if rest.is_empty() {
        return Some(0);
    }
    let (sign, hm) = match rest.as_bytes()[0] {
        b'+' => (1, &rest[1..]),
        b'-' => (-1, &rest[1..]),
        _ => return None,
    };
    let (h, m) = hm.split_once([':', '.']).unwrap_or((hm, "0"));
    let (h, m): (i32, i32) = (h.trim().parse().ok()?, m.trim().parse().ok()?);
    (h <= 14 && m < 60).then_some(sign * (h * 3600 + m * 60))
}

/// Most display names whose city lookups are remembered.
const DISPLAY_CITY_CACHE_CAP: usize = 1024;

/// A display name not in [`WINDOWS_DISPLAY_NAMES`], such as a translated
/// one ("(UTC+01:00) Amsterdam, Berlin, Bern, Rom, Stockholm, Wien"): the
/// first zone (the Windows table's first) whose city the name lists and
/// whose offset, in January or July, is the one in its prefix. Without a
/// prefix there's nothing to check a city against, so nothing is found.
fn display_city_zone(name: &str, key: &str) -> Option<chrono_tz::Tz> {
    use chrono::Offset;
    static CITIES: std::sync::LazyLock<Vec<(String, chrono_tz::Tz)>> = std::sync::LazyLock::new(|| {
        super::tzrules::candidates()
            .iter()
            .filter_map(|z| {
                let (region, city) = z.name().rsplit_once('/')?;
                (region != "Etc").then(|| (format!(" {} ", city.replace('_', " ").to_lowercase()), *z))
            })
            .collect()
    });
    static CACHE: std::sync::LazyLock<std::sync::Mutex<std::collections::HashMap<String, Option<chrono_tz::Tz>>>> = std::sync::LazyLock::new(Default::default);
    let offset = display_offset(name)?;
    if let Some(hit) = CACHE.lock().ok().and_then(|c| c.get(name).copied()) {
        return hit;
    }
    let year = Utc::now().year();
    let at = |m: u32| NaiveDate::from_ymd_opt(year, m, 15).and_then(|d| d.and_hms_opt(12, 0, 0));
    let (jan, jul) = (at(1)?, at(7)?);
    let padded = format!(" {key} ");
    let found = CITIES.iter().find(|(city, z)| padded.contains(city.as_str()) && [jan, jul].iter().any(|t| z.offset_from_utc_datetime(t).fix().local_minus_utc() == offset)).map(|(_, z)| *z);
    if let Ok(mut c) = CACHE.lock() {
        if c.len() >= DISPLAY_CITY_CACHE_CAP {
            c.clear();
        }
        c.insert(name.to_string(), found);
    }
    found
}

pub fn parse_when(value: &str, tzid: Option<&str>) -> Option<When> {
    let v = value.trim();
    if v.len() == 8 {
        return NaiveDate::parse_from_str(v, "%Y%m%d").ok().map(When::Date);
    }
    if let Some(u) = v.strip_suffix('Z') {
        return NaiveDateTime::parse_from_str(u, "%Y%m%dT%H%M%S").ok().map(|n| When::Utc(Utc.from_utc_datetime(&n)));
    }
    let n = NaiveDateTime::parse_from_str(v, "%Y%m%dT%H%M%S").ok()?;
    use super::tzrules::ContextZone;
    Some(match tzid.and_then(super::tzrules::context_resolve) {
        Some(ContextZone::Rules(z)) => When::Custom(n, z),
        Some(ContextZone::Zone(tz)) => When::Local(n, Some(tz)),
        None => When::Local(n, tzid.and_then(zone)),
    })
}

/// Run `f` with the TZIDs of `cal` resolved through its own VTIMEZONEs where
/// the name alone doesn't say, or says otherwise ([`super::tzrules`]).
pub fn with_zones<R>(cal: &Comp, f: impl FnOnce() -> R) -> R {
    super::tzrules::with_zones(cal, f)
}

pub fn prop_when(p: &Prop) -> Option<When> {
    parse_when(&p.value, p.param("TZID"))
}

pub fn parse_duration(s: &str) -> Option<Duration> {
    let s = s.trim();
    let (neg, s) = match s.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, s.strip_prefix('+').unwrap_or(s)),
    };
    let s = s.strip_prefix('P')?;
    let mut total = Duration::zero();
    let mut num = String::new();
    let mut in_time = false;
    for c in s.chars() {
        match c {
            'T' => in_time = true,
            '0'..='9' => num.push(c),
            u => {
                let n: i64 = num.parse().ok()?;
                num.clear();
                // Out-of-range values are invalid, not a panic.
                let part = match (u, in_time) {
                    ('W', _) => Duration::try_weeks(n),
                    ('D', _) => Duration::try_days(n),
                    ('H', true) => Duration::try_hours(n),
                    ('M', true) => Duration::try_minutes(n),
                    ('S', true) => Duration::try_seconds(n),
                    _ => return None,
                }?;
                total = total.checked_add(&part)?;
            }
        }
    }
    if !num.is_empty() {
        return None;
    }
    Some(if neg { -total } else { total })
}

/// Parse a CalDAV time-range attribute (UTC, "20060104T000000Z").
pub fn parse_utc(s: &str) -> Option<DateTime<Utc>> {
    match parse_when(s, None)? {
        When::Utc(t) => Some(t),
        w => Some(w.utc()),
    }
}

pub fn fmt_utc(t: DateTime<Utc>) -> String {
    t.format("%Y%m%dT%H%M%SZ").to_string()
}

/// [start, end) of one component instance per RFC 4791 9.9 (an RFC 7953
/// AVAILABLE period, with DTEND or DURATION, as an event).
pub fn span(c: &Comp, start: When) -> (DateTime<Utc>, DateTime<Utc>) {
    let s = start.utc();
    match c.name.as_str() {
        "VEVENT" | "AVAILABLE" => {
            if let Some(e) = c.prop("DTEND").and_then(prop_when) {
                return (s, e.utc());
            }
            if let Some(d) = c.prop("DURATION").and_then(|p| parse_duration(&p.value)) {
                return (s, s + d);
            }
            if start.is_date() {
                (s, s + Duration::days(1))
            } else {
                (s, s)
            }
        }
        "VTODO" => {
            if let Some(d) = c.prop("DURATION").and_then(|p| parse_duration(&p.value)) {
                return (s, s + d);
            }
            if let Some(due) = c.prop("DUE").and_then(prop_when) {
                return (s, due.utc());
            }
            (s, s)
        }
        "VJOURNAL" => {
            if start.is_date() {
                (s, s + Duration::days(1))
            } else {
                (s, s)
            }
        }
        _ => (s, s),
    }
}

fn overlaps(s: DateTime<Utc>, e: DateTime<Utc>, rs: DateTime<Utc>, re: DateTime<Utc>) -> bool {
    if s == e {
        // Zero-length: inside [rs, re) or exactly at rs.
        (rs <= s && s < re) || s == rs
    } else {
        s < re && e > rs
    }
}

fn rrule_set(c: &Comp, start: When) -> Option<rrule::RRuleSet> {
    // RSCALE rules counted in another calendar are expanded apart (rscale.rs).
    let rrules: Vec<&Prop> = c.props_named("RRULE").filter(|r| !super::rscale::needs_expansion(&r.value)).collect();
    let rdates: Vec<&Prop> = c.props_named("RDATE").collect();
    if rrules.is_empty() && rdates.is_empty() {
        return None;
    }
    let dtstart = match start {
        // The rrule crate wants a DATE-TIME; all-day events recur at midnight UTC.
        When::Date(d) => format!("DTSTART:{}T000000Z", d.format("%Y%m%d")),
        When::Utc(t) => format!("DTSTART:{}", fmt_utc(t)),
        When::Local(n, Some(tz)) => format!("DTSTART;TZID={}:{}", tz.name(), n.format("%Y%m%dT%H%M%S")),
        When::Local(n, None) => format!("DTSTART:{}Z", n.format("%Y%m%dT%H%M%S")),
        // Expanded in wall-clock time (as if UTC), then read by the rules.
        When::Custom(n, _) => format!("DTSTART:{}Z", n.format("%Y%m%dT%H%M%S")),
    };
    let mut text = dtstart;
    for r in &rrules {
        // UNTIL must agree with DTSTART's form; normalize floating UNTIL to UTC.
        // A Gregorian RSCALE (or one that doesn't change a daily or weekly
        // rule) is a plain rule.
        let mut v = super::rscale::strip(&r.value);
        if let When::Date(_) = start {
            // rrule wants a DATE-TIME UNTIL; extend to the end of that day.
            if let Some(pos) = v.find("UNTIL=") {
                let rest = &v[pos + 6..];
                let end = rest.find(';').unwrap_or(rest.len());
                if end == 8 {
                    let d = rest[..end].to_string();
                    v = v.replace(&format!("UNTIL={d}"), &format!("UNTIL={d}T235959Z"));
                }
            }
        }
        if let When::Custom(_, z) = start {
            v = wall_until(&v, z);
        }
        text.push_str(&format!("\nRRULE:{v}"));
    }
    let mut set: rrule::RRuleSet = text.parse().ok()?;
    let utc = rrule::Tz::Tz(chrono_tz::UTC);
    let tz = |w: When| -> Option<DateTime<rrule::Tz>> {
        Some(match start {
            When::Custom(_, z) => utc.from_utc_datetime(&wall(w, z)),
            _ => w.utc().with_timezone(&utc),
        })
    };
    for p in rdates {
        for v in p.value.split(',') {
            if let Some(w) = parse_when(v, p.param("TZID")) {
                if let Some(t) = tz(w) {
                    set = set.rdate(t);
                }
            }
        }
    }
    for p in c.props_named("EXDATE") {
        for v in p.value.split(',') {
            if let Some(w) = parse_when(v, p.param("TZID")) {
                if let Some(t) = tz(w) {
                    set = set.exdate(t);
                }
            }
        }
    }
    Some(set)
}

/// The wall-clock time of `w` in the rules `z` (its own if it's in them).
fn wall(w: When, z: super::tzrules::ZoneRef) -> NaiveDateTime {
    match w {
        When::Custom(n, own) if own == z => n,
        When::Local(n, None) => n,
        When::Date(d) => d.and_hms_opt(0, 0, 0).unwrap_or_default(),
        w => z.local_of(w.utc()),
    }
}

/// A rule's UNTIL in the wall-clock frame a [`When::Custom`] start is
/// expanded in: a UTC one as the local time then, a floating one as it is,
/// a date as the end of that day.
fn wall_until(rule: &str, z: super::tzrules::ZoneRef) -> String {
    rule.split(';')
        .map(|part| {
            let Some(v) = part.strip_prefix("UNTIL=") else { return part.to_string() };
            let v = v.trim();
            let local = if let Some(u) = v.strip_suffix('Z') {
                NaiveDateTime::parse_from_str(u, "%Y%m%dT%H%M%S").ok().map(|n| z.local_of(Utc.from_utc_datetime(&n)))
            } else if v.len() == 8 {
                NaiveDate::parse_from_str(v, "%Y%m%d").ok().and_then(|d| d.and_hms_opt(23, 59, 59))
            } else {
                NaiveDateTime::parse_from_str(v, "%Y%m%dT%H%M%S").ok()
            };
            match local {
                Some(n) => format!("UNTIL={}Z", n.format("%Y%m%dT%H%M%S")),
                None => part.to_string(),
            }
        })
        .collect::<Vec<_>>()
        .join(";")
}

/// Instance start times of a component that may overlap [rs, re).
pub fn instances(c: &Comp, rs: DateTime<Utc>, re: DateTime<Utc>, max: u16) -> Vec<When> {
    let Some(start) = c.prop("DTSTART").and_then(prop_when).or_else(|| {
        // VTODO without DTSTART: DUE (or nothing).
        c.prop("DUE").and_then(prop_when)
    }) else {
        return vec![];
    };
    let rscaled: Vec<&Prop> = c.props_named("RRULE").filter(|r| super::rscale::needs_expansion(&r.value)).collect();
    if !rscaled.is_empty() {
        return rscale_instances(c, start, &rscaled, rs, re, max);
    }
    // RDATEs alone: the rrule crate wants a rule, so DTSTART and the
    // RDATEs, less EXDATEs, are listed directly.
    if c.prop("RRULE").is_none() && c.prop("RDATE").is_some() {
        return rscale_instances(c, start, &[], rs, re, max);
    }
    let Some(set) = rrule_set(c, start) else { return vec![start] };
    let (s0, e0) = span(c, start);
    let len = e0 - s0;
    if let When::Custom(_, z) = start {
        // Wall-clock instances, a day either side (offsets are under a
        // day), then each read by the rules and kept if in range.
        let utc = rrule::Tz::Tz(chrono_tz::UTC);
        let lo = rs - len - Duration::seconds(1);
        let after = utc.from_utc_datetime(&(z.local_of(lo) - Duration::days(1)));
        let before = utc.from_utc_datetime(&(z.local_of(re) + Duration::days(1)));
        let mut out: Vec<When> = set.after(after).before(before).all(max).dates.into_iter().map(|d| When::Custom(d.naive_utc(), z)).collect();
        out.retain(|w| w.utc() >= lo && w.utc() <= re);
        out.truncate(max as usize);
        return out;
    }
    let after = (rs - len - Duration::seconds(1)).with_timezone(&rrule::Tz::Tz(chrono_tz::UTC));
    let before = re.with_timezone(&rrule::Tz::Tz(chrono_tz::UTC));
    let r = set.after(after).before(before).all(max);
    r.dates
        .into_iter()
        .map(|d| match start {
            When::Date(_) => When::Date(d.date_naive()),
            When::Utc(_) => When::Utc(d.with_timezone(&Utc)),
            When::Local(_, tz) => match tz {
                Some(z) => When::Local(d.with_timezone(&z).naive_local(), Some(z)),
                None => When::Utc(d.with_timezone(&Utc)),
            },
            When::Custom(_, z) => When::Custom(d.naive_utc(), z),
        })
        .collect()
}

/// Instances of RSCALE rules (RFC 7529), with RDATEs, less EXDATEs.
fn rscale_instances(c: &Comp, start: When, rules: &[&Prop], rs: DateTime<Utc>, re: DateTime<Utc>, max: u16) -> Vec<When> {
    let (s0, e0) = span(c, start);
    let len = e0 - s0;
    let local = match start {
        When::Date(d) => d.and_hms_opt(0, 0, 0).unwrap_or_default(),
        When::Utc(t) => t.naive_utc(),
        When::Local(n, _) | When::Custom(n, _) => n,
    };
    let to_when = |n: NaiveDateTime| -> When {
        match start {
            When::Date(_) => When::Date(n.date()),
            When::Utc(_) => When::Utc(Utc.from_utc_datetime(&n)),
            When::Local(_, z) => When::Local(n, z),
            When::Custom(_, z) => When::Custom(n, z),
        }
    };
    let end_local = match start {
        When::Local(_, Some(z)) => re.with_timezone(&z).naive_local(),
        When::Custom(_, z) => z.local_of(re),
        _ => re.naive_utc(),
    } + Duration::days(1);
    let mut out: Vec<When> = vec![];
    for r in rules {
        if let Ok(list) = super::rscale::expand(&r.value, local, end_local, max as usize * 4) {
            out.extend(list.into_iter().map(to_when));
        }
    }
    // The first instance is DTSTART itself (RFC 5545 3.8.5.3).
    out.push(start);
    for p in c.props_named("RDATE") {
        out.extend(p.value.split(',').filter_map(|v| parse_when(v, p.param("TZID"))));
    }
    let ex: Vec<DateTime<Utc>> = c.props_named("EXDATE").flat_map(|p| p.value.split(',').filter_map(|v| parse_when(v, p.param("TZID"))).map(|w| w.utc()).collect::<Vec<_>>()).collect();
    out.retain(|w| !ex.contains(&w.utc()));
    out.sort_by_key(|w| w.utc());
    out.dedup_by_key(|w| w.utc());
    out.retain(|w| w.utc() + len >= rs - Duration::seconds(1) && w.utc() < re);
    out.truncate(max as usize);
    out
}

/// Most VAVAILABILITY components counted in one free/busy answer (RFC
/// 7953 8: servers limit how complex availability may get); the weakest
/// are left out first.
pub const MAX_AVAILABILITIES: usize = 256;
/// Most AVAILABLE subcomponents in one VAVAILABILITY, when stored and when read.
pub const MAX_AVAILABLE: usize = 100;
/// Most AVAILABLE instances expanded for one free/busy answer, all
/// components together; the strongest components are expanded first.
const MAX_AVAILABLE_INSTANCES: usize = 50_000;

/// Availability's busy types, weakest first: where VAVAILABILITYs of the
/// same PRIORITY overlap, BUSY > BUSY-UNAVAILABLE > BUSY-TENTATIVE (RFC
/// 7953 4).
const BUSY_TYPES: [&str; 3] = ["BUSY-TENTATIVE", "BUSY-UNAVAILABLE", "BUSY"];

/// What availability says of a stretch of time: free (None), or busy of
/// `BUSY_TYPES[i]`.
type Said = Option<usize>;
type Instant = DateTime<Utc>;

/// A VAVAILABILITY's BUSYTYPE as an index into `BUSY_TYPES`:
/// BUSY-UNAVAILABLE when there's none (RFC 7953 3.2), and BUSY for values
/// this server doesn't know (RFC 5545 3.2.9 FBTYPE's rule), so free/busy
/// answers only ever name the three.
fn busy_type_index(va: &Comp) -> usize {
    match va.prop("BUSYTYPE").map(|b| b.value.trim().to_ascii_uppercase()) {
        None => 1,
        Some(t) => match t.as_str() {
            "BUSY-TENTATIVE" => 0,
            "BUSY-UNAVAILABLE" => 1,
            _ => 2,
        },
    }
}

/// A VAVAILABILITY's rank (RFC 7953 4): PRIORITY 1 the strongest to 9 the
/// weakest; none, 0 or a value outside 0-9 (RFC 5545 3.8.1.9) the weakest
/// of all.
pub fn availability_rank(va: &Comp) -> u8 {
    va.prop("PRIORITY").and_then(|p| p.value.trim().parse::<u8>().ok()).filter(|n| (1..=9).contains(n)).unwrap_or(10)
}

/// The time a VAVAILABILITY covers (RFC 7953 3.1): from DTSTART, until
/// DTEND or DTSTART + DURATION; `None` where unbounded.
pub fn availability_bounds(va: &Comp) -> (Option<Instant>, Option<Instant>) {
    let start = va.prop("DTSTART").and_then(prop_when).map(|w| w.utc());
    let end = va.prop("DTEND").and_then(prop_when).map(|w| w.utc()).or_else(|| Some(start? + parse_duration(&va.prop("DURATION")?.value)?));
    (start, end)
}

/// The free time of one VAVAILABILITY within [vs, ve): its AVAILABLE
/// instances, an instance moved by a RECURRENCE-ID override replaced by
/// the override (which keeps the master's length when it gives none).
/// Each instance counts against `budget`.
fn available_periods(va: &Comp, vs: Instant, ve: Instant, budget: &mut usize) -> Vec<(Instant, Instant)> {
    let subs: Vec<&Comp> = va.sub("AVAILABLE").take(MAX_AVAILABLE).collect();
    let uid = |c: &Comp| c.prop("UID").map(|u| u.value.clone()).unwrap_or_default();
    let length = |c: &Comp, start: When| {
        let (a, b) = span(c, start);
        b - a
    };
    let mut out = vec![];
    for av in &subs {
        if *budget == 0 {
            break;
        }
        let Some(start) = av.prop("DTSTART").and_then(prop_when) else { continue };
        if av.prop("RECURRENCE-ID").is_some() {
            let len = if av.prop("DTEND").is_some() || av.prop("DURATION").is_some() {
                length(av, start)
            } else {
                subs.iter()
                    .find(|m| m.prop("RECURRENCE-ID").is_none() && uid(m) == uid(av))
                    .and_then(|m| m.prop("DTSTART").and_then(prop_when).map(|ms| length(m, ms)))
                    .unwrap_or_else(Duration::zero)
            };
            out.push((start.utc(), start.utc() + len));
            *budget -= 1;
            continue;
        }
        let moved: Vec<Instant> = subs.iter().filter(|o| uid(o) == uid(av)).filter_map(|o| o.prop("RECURRENCE-ID").and_then(prop_when)).map(|w| w.utc()).collect();
        let len = length(av, start);
        let found = instances(av, vs, ve, (*budget).min(u16::MAX as usize) as u16);
        *budget = budget.saturating_sub(found.len());
        out.extend(found.into_iter().map(|w| w.utc()).filter(|t| !moved.contains(t)).map(|t| (t, t + len)));
    }
    out.retain_mut(|(a, b)| {
        *a = (*a).max(vs);
        *b = (*b).min(ve);
        a < b
    });
    out
}

/// One VAVAILABILITY as `group_layer` reads it: the time it covers, its
/// busy type and its free time.
type Covered = (Instant, Instant, usize, Vec<(Instant, Instant)>);

/// What VAVAILABILITYs of one PRIORITY say together (RFC 7953 4 and 5):
/// where any covers the time and none of those has it available it's busy,
/// of the strongest busy type among them; time one of them has available
/// is free. Only the stretches they cover, in order.
fn group_layer(group: &[Covered]) -> Vec<(Instant, Instant, Said)> {
    // (time, change, what): `what` 0-2 a busy type's cover, 3 free time.
    let mut ev: Vec<(Instant, i32, usize)> = vec![];
    for (vs, ve, t, free) in group {
        ev.push((*vs, 1, *t));
        ev.push((*ve, -1, *t));
        for (a, b) in free {
            ev.push((*a, 1, 3));
            ev.push((*b, -1, 3));
        }
    }
    ev.sort_by_key(|e| e.0);
    let mut count = [0i32; 4];
    let mut out: Vec<(Instant, Instant, Said)> = vec![];
    let mut k = 0;
    while k < ev.len() {
        let at = ev[k].0;
        while k < ev.len() && ev[k].0 == at {
            count[ev[k].2] += ev[k].1;
            k += 1;
        }
        let Some(&(next, _, _)) = ev.get(k) else { break };
        if count[..3].iter().all(|n| *n <= 0) {
            continue;
        }
        let said = if count[3] > 0 { None } else { (0..3).rev().find(|t| count[*t] > 0) };
        match out.last_mut() {
            Some(l) if l.1 == at && l.2 == said => l.1 = next,
            _ => out.push((at, next, said)),
        }
    }
    out
}

/// `tiles` (in order, tiling the range; None where nothing stronger has
/// spoken) with `top` filled into what's still open.
fn fill_undecided(tiles: Vec<(Instant, Instant, Option<Said>)>, top: &[(Instant, Instant, Said)]) -> Vec<(Instant, Instant, Option<Said>)> {
    let mut out: Vec<(Instant, Instant, Option<Said>)> = Vec::with_capacity(tiles.len() + 2 * top.len());
    let mut push = |t: (Instant, Instant, Option<Said>)| match out.last_mut() {
        Some(l) if l.1 == t.0 && l.2 == t.2 => l.1 = t.1,
        _ => out.push(t),
    };
    let mut j = 0;
    for (s, e, said) in tiles {
        if said.is_some() {
            push((s, e, said));
            continue;
        }
        let mut cur = s;
        while cur < e {
            while j < top.len() && top[j].1 <= cur {
                j += 1;
            }
            match top.get(j) {
                Some(t) if t.0 <= cur => {
                    let end = t.1.min(e);
                    push((cur, end, Some(t.2)));
                    cur = end;
                }
                Some(t) => {
                    let end = t.0.min(e);
                    push((cur, end, None));
                    cur = end;
                }
                None => {
                    push((cur, e, None));
                    cur = e;
                }
            }
        }
    }
    out
}

/// Busy time from availability (RFC 7953 4 and 5), over [rs, re), from
/// VAVAILABILITY components wherever they're kept (the scheduling inbox's
/// `calendar-availability`, calendar objects). Each covers its time (or all
/// time) as busy, of its BUSYTYPE, except its AVAILABLE instances; a
/// stronger PRIORITY overrides weaker ones where it covers the time, so
/// those it covers wholly aren't read at all (5 step 2.B); those of one
/// PRIORITY combine as `group_layer` says. Periods in order, each with its
/// busy type.
pub fn availability_busy_of(list: &[&Comp], rs: Instant, re: Instant) -> Vec<(Instant, Instant, String)> {
    if re <= rs {
        return vec![];
    }
    let mut order: Vec<&Comp> = list.iter().copied().filter(|c| c.name.eq_ignore_ascii_case("VAVAILABILITY")).collect();
    order.sort_by_key(|va| availability_rank(va));
    order.truncate(MAX_AVAILABILITIES);
    let mut tiles: Vec<(Instant, Instant, Option<Said>)> = vec![(rs, re, None)];
    let mut budget = MAX_AVAILABLE_INSTANCES;
    let mut i = 0;
    while i < order.len() {
        let rank = availability_rank(order[i]);
        let mut group = vec![];
        while i < order.len() && availability_rank(order[i]) == rank {
            let va = order[i];
            i += 1;
            let (start, end) = availability_bounds(va);
            let (vs, ve) = (start.unwrap_or(rs).max(rs), end.unwrap_or(re).min(re));
            // Outside the range, or wholly overridden by stronger ones.
            if vs >= ve || !tiles.iter().any(|t| t.2.is_none() && t.0 < ve && t.1 > vs) {
                continue;
            }
            let free = available_periods(va, vs, ve, &mut budget);
            group.push((vs, ve, busy_type_index(va), free));
        }
        if !group.is_empty() {
            tiles = fill_undecided(tiles, &group_layer(&group));
        }
        if tiles.iter().all(|t| t.2.is_some()) {
            break;
        }
    }
    let mut out: Vec<(Instant, Instant, String)> = vec![];
    for (s, e, said) in tiles {
        let Some(Some(k)) = said else { continue };
        match out.last_mut() {
            Some(l) if l.1 == s && l.2 == BUSY_TYPES[k] => l.1 = e,
            _ => out.push((s, e, BUSY_TYPES[k].to_string())),
        }
    }
    out
}

/// Add the VAVAILABILITYs of a calendar object that overlap [rs, re)
/// (RFC 7953 7.2.2) to `into`, keeping it to the strongest
/// [`MAX_AVAILABILITIES`] as it grows.
pub fn collect_availabilities(obj: &Comp, rs: Instant, re: Instant, into: &mut Vec<Comp>) {
    into.extend(obj.sub("VAVAILABILITY").filter(|va| in_range(obj, va, rs, re)).cloned());
    if into.len() > 2 * MAX_AVAILABILITIES {
        into.sort_by_key(availability_rank);
        into.truncate(MAX_AVAILABILITIES);
    }
}

/// [`availability_busy_of`] the VAVAILABILITYs of one VCALENDAR.
pub fn availability_busy(cal: &Comp, rs: Instant, re: Instant) -> Vec<(Instant, Instant, String)> {
    with_zones(cal, || availability_busy_in(cal, rs, re))
}

fn availability_busy_in(cal: &Comp, rs: Instant, re: Instant) -> Vec<(Instant, Instant, String)> {
    let list: Vec<&Comp> = cal.sub("VAVAILABILITY").collect();
    availability_busy_of(&list, rs, re)
}

/// Check one VAVAILABILITY and its AVAILABLEs (RFC 7953 3.1): DTSTART
/// and DTEND are DATE-TIMEs (in UTC, a zone or, read leniently, floating),
/// DTEND not before DTSTART, DURATION only with DTSTART and never with
/// DTEND, BUSYTYPE never FREE, PRIORITY 0-9; each AVAILABLE has a UID and
/// a DTSTART, valid recurrence rules within CALDAV:max-instances, and
/// overrides of its own instances; at most [`MAX_AVAILABLE`] of them.
/// `tzids`: the VTIMEZONEs a stored object defines (a TZID must be one of
/// them); `None` where zones are by reference (RFC 7809).
pub fn validate_availability(va: &Comp, tzids: Option<&std::collections::HashSet<String>>) -> Result<(), (&'static str, String)> {
    let bad = |m: &str| Err(("valid-calendar-data", m.to_string()));
    fn period(c: &Comp, tzids: Option<&std::collections::HashSet<String>>) -> Result<(), (&'static str, String)> {
        let name = c.name.clone();
        for p in &c.props {
            if let (Some(t), Some(ids)) = (p.param("TZID"), tzids) {
                if !ids.contains(t) {
                    return Err(("valid-calendar-object-resource", format!("TZID {t} has no VTIMEZONE")));
                }
            }
        }
        let when = |n: &str| -> Result<Option<When>, (&'static str, String)> {
            match c.prop(n) {
                None => Ok(None),
                Some(p) => match prop_when(p) {
                    Some(w) if !w.is_date() => Ok(Some(w)),
                    _ => Err(("valid-calendar-data", format!("{name} {n} must be a DATE-TIME"))),
                },
            }
        };
        let (start, end) = (when("DTSTART")?, when("DTEND")?);
        if c.prop("DTEND").is_some() && c.prop("DURATION").is_some() {
            return Err(("valid-calendar-data", format!("{name} has both DTEND and DURATION")));
        }
        if let Some(d) = c.prop("DURATION") {
            if start.is_none() {
                return Err(("valid-calendar-data", format!("{name} has DURATION without DTSTART")));
            }
            if parse_duration(&d.value).is_none_or(|d| d < Duration::zero()) {
                return Err(("valid-calendar-data", format!("invalid {name} DURATION")));
            }
        }
        if let (Some(s), Some(e)) = (start, end) {
            if e.utc() < s.utc() {
                return Err(("valid-calendar-data", format!("{name} ends before it starts")));
            }
        }
        Ok(())
    }
    period(va, tzids)?;
    if va.prop("BUSYTYPE").is_some_and(|b| b.value.trim().eq_ignore_ascii_case("FREE")) {
        return bad("BUSYTYPE can't be FREE");
    }
    if va.prop("PRIORITY").is_some_and(|p| p.value.trim().parse::<u8>().map_or(true, |n| n > 9)) {
        return bad("PRIORITY is 0 to 9");
    }
    let subs: Vec<&Comp> = va.sub("AVAILABLE").collect();
    if subs.len() > MAX_AVAILABLE {
        return Err(("valid-calendar-data", format!("more than {MAX_AVAILABLE} AVAILABLE components")));
    }
    if va.comps.iter().any(|c| !c.name.eq_ignore_ascii_case("AVAILABLE")) {
        return bad("a VAVAILABILITY holds only AVAILABLE components");
    }
    for av in &subs {
        period(av, tzids)?;
        let Some(start) = av.prop("DTSTART").and_then(prop_when) else { return bad("AVAILABLE without DTSTART") };
        let Some(uid) = av.prop("UID").map(|u| u.value.clone()) else { return bad("AVAILABLE without UID") };
        if av.props_named("RRULE").any(|r| !super::rscale::supported(&r.value)) {
            return Err(("supported-rscale", "unsupported RSCALE".into()));
        }
        if av.props_named("RRULE").any(|r| !super::rscale::needs_expansion(&r.value)) && rrule_set(av, start).is_none() {
            return bad("invalid RRULE in AVAILABLE");
        }
        let bounded = av.props_named("RRULE").all(|r| r.value.to_ascii_uppercase().split(';').any(|kv| kv.starts_with("COUNT=") || kv.starts_with("UNTIL=")));
        if bounded && (av.prop("RRULE").is_some() || av.prop("RDATE").is_some()) && instances(av, min_date_time(), max_date_time(), (MAX_INSTANCES + 1) as u16).len() > MAX_INSTANCES {
            return Err(("max-instances", format!("more than {MAX_INSTANCES} instances")));
        }
        if let Some(rid) = av.prop("RECURRENCE-ID") {
            let Some(rid) = prop_when(rid).map(|w| w.utc()) else { return bad("invalid RECURRENCE-ID") };
            let master = subs.iter().find(|m| m.prop("RECURRENCE-ID").is_none() && m.prop("UID").is_some_and(|u| u.value == uid));
            if let Some(m) = master {
                let hit = m.prop("DTSTART").and_then(prop_when).is_some_and(|_| instances(m, rid - Duration::seconds(1), rid + Duration::seconds(1), 10).iter().any(|w| w.utc() == rid));
                if !hit {
                    return bad("RECURRENCE-ID is not an instance of the AVAILABLE");
                }
            }
        }
    }
    Ok(())
}

/// Most VAVAILABILITY components `calendar-availability` may hold. RFC
/// 7953 7.2.4 says one, but the Picacho app keeps working hours and their
/// overrides (by PRIORITY) together there, so several are taken.
pub const MAX_INBOX_AVAILABILITIES: usize = 64;

/// Whether a `calendar-availability` value is acceptable (RFC 7953 7.2.4):
/// a VCALENDAR of VAVAILABILITY components (at least one, at most
/// [`MAX_INBOX_AVAILABILITIES`], each with a UID and valid by
/// [`validate_availability`]) and VTIMEZONEs, nothing else.
pub fn valid_availability_property(cal: &Comp) -> bool {
    let avs: Vec<&Comp> = cal.sub("VAVAILABILITY").collect();
    cal.name == "VCALENDAR"
        && !avs.is_empty()
        && avs.len() <= MAX_INBOX_AVAILABILITIES
        && cal.comps.iter().all(|x| matches!(x.name.as_str(), "VAVAILABILITY" | "VTIMEZONE"))
        && avs.iter().all(|va| va.prop("UID").is_some() && validate_availability(va, None).is_ok())
}

/// Does any instance of the component overlap [rs, re)?
pub fn in_range(cal: &Comp, c: &Comp, rs: DateTime<Utc>, re: DateTime<Utc>) -> bool {
    with_zones(cal, || in_range_in(cal, c, rs, re))
}

fn in_range_in(cal: &Comp, c: &Comp, rs: DateTime<Utc>, re: DateTime<Utc>) -> bool {
    // RFC 7953 7.2.2: by the time it covers, unbounded where it says nothing.
    if c.name == "VAVAILABILITY" {
        let (start, end) = availability_bounds(c);
        return rs < end.unwrap_or(DateTime::<Utc>::MAX_UTC) && re > start.unwrap_or(DateTime::<Utc>::MIN_UTC);
    }
    // VTODO special cases (RFC 4791 9.9 table).
    if c.name == "VTODO" && c.prop("DTSTART").is_none() {
        let due = c.prop("DUE").and_then(prop_when).map(|w| w.utc());
        let completed = c.prop("COMPLETED").and_then(prop_when).map(|w| w.utc());
        let created = c.prop("CREATED").and_then(prop_when).map(|w| w.utc());
        return match (due, completed, created) {
            (Some(d), _, _) => rs < d && d <= re || rs <= d && d < re,
            (None, Some(cp), Some(cr)) => (rs <= cr || rs <= cp) && (re > cr || re > cp),
            (None, Some(cp), None) => rs <= cp && re >= cp,
            (None, None, Some(cr)) => re > cr,
            (None, None, None) => true,
        };
    }
    let Some(start) = c.prop("DTSTART").and_then(prop_when) else { return false };
    let overridden: Vec<DateTime<Utc>> = cal
        .sub(&c.name)
        .filter(|o| o.prop("RECURRENCE-ID").is_some() && o.prop("UID").map(|u| &u.value) == c.prop("UID").map(|u| &u.value))
        .filter_map(|o| o.prop("RECURRENCE-ID").and_then(prop_when).map(|w| w.utc()))
        .collect();
    let starts = if c.prop("RECURRENCE-ID").is_some() { vec![start] } else { instances(c, rs, re, 2000) };
    let (s0, e0) = span(c, start);
    let len = e0 - s0;
    for st in starts {
        if c.prop("RECURRENCE-ID").is_none() && overridden.contains(&st.utc()) && st.utc() != start.utc() {
            continue;
        }
        let s = st.utc();
        let e = if c.prop("DTEND").is_some() || c.prop("DURATION").is_some() || st.is_date() { s + len } else { s };
        if overlaps(s, e, rs, re) {
            return true;
        }
    }
    false
}

/// Bounds stored with a resource for quick prefiltering: (start, end) in
/// UTC seconds over all instances; end is i64::MAX for endless rules.
pub fn bounds(cal: &Comp) -> (Option<i64>, Option<i64>) {
    with_zones(cal, || bounds_in(cal))
}

fn bounds_in(cal: &Comp) -> (Option<i64>, Option<i64>) {
    let mut lo: Option<i64> = None;
    let mut hi: Option<i64> = None;
    for c in cal.comps.iter().filter(|c| matches!(c.name.as_str(), "VEVENT" | "VTODO" | "VJOURNAL")) {
        let Some(start) = c.prop("DTSTART").and_then(prop_when).or_else(|| c.prop("DUE").and_then(prop_when)) else {
            return (None, None);
        };
        let (s, e) = span(c, start);
        lo = Some(lo.map_or(s.timestamp(), |x| x.min(s.timestamp())));
        let endless = c.props_named("RRULE").any(|r| !r.value.contains("UNTIL") && !r.value.contains("COUNT"));
        let end = if endless {
            i64::MAX
        } else if c.prop("RRULE").is_some() || c.prop("RDATE").is_some() {
            instances(c, s, Utc::now() + Duration::days(366 * 200), 5000).last().map(|w| span(c, *w).1.timestamp()).unwrap_or(e.timestamp())
        } else {
            e.timestamp()
        };
        hi = Some(hi.map_or(end, |x| x.max(end)));
    }
    (lo, hi)
}

// ------------------------------------------------------------------ validation

/// What's in a calendar object resource: (UID, main component name).
pub fn validate_calendar(c: &Comp, allowed: &[String]) -> Result<(String, String), (&'static str, String)> {
    with_zones(c, || validate_calendar_in(c, allowed))
}

fn validate_calendar_in(c: &Comp, allowed: &[String]) -> Result<(String, String), (&'static str, String)> {
    if c.name != "VCALENDAR" {
        return Err(("valid-calendar-data", "not a VCALENDAR".into()));
    }
    let objs: Vec<&Comp> = c.comps.iter().filter(|x| x.name != "VTIMEZONE").collect();
    if objs.is_empty() {
        return Err(("valid-calendar-object-resource", "no calendar component".into()));
    }
    let kind = objs[0].name.clone();
    if objs.iter().any(|o| o.name != kind) {
        return Err(("valid-calendar-object-resource", "mixed component types".into()));
    }
    if !allowed.is_empty() && !allowed.iter().any(|a| a.eq_ignore_ascii_case(&kind)) {
        return Err(("supported-calendar-component", format!("{kind} is not supported by this calendar")));
    }
    let uid = objs[0].prop("UID").map(|u| u.value.clone()).ok_or(("valid-calendar-object-resource", "missing UID".to_string()))?;
    if objs.iter().any(|o| o.prop("UID").map(|u| &u.value) != Some(&uid)) {
        return Err(("valid-calendar-object-resource", "components have different UIDs".into()));
    }
    if c.prop("METHOD").is_some() {
        return Err(("valid-calendar-object-resource", "calendar object resources must not have METHOD".into()));
    }
    let tzids: std::collections::HashSet<String> = c.sub("VTIMEZONE").filter_map(|t| t.prop("TZID").map(|p| p.value.clone())).collect();
    let master = objs.iter().find(|o| o.prop("RECURRENCE-ID").is_none());
    for o in &objs {
        if matches!(o.name.as_str(), "VEVENT") && o.prop("DTSTART").is_none() {
            return Err(("valid-calendar-data", "VEVENT without DTSTART".into()));
        }
        if o.prop("DTEND").is_some() && o.prop("DURATION").is_some() {
            return Err(("valid-calendar-data", "both DTEND and DURATION".into()));
        }
        if o.name == "VAVAILABILITY" {
            validate_availability(o, Some(&tzids))?;
        }
        if o.props_named("ATTENDEE").count() > MAX_ATTENDEES {
            return Err(("max-attendees-per-instance", format!("more than {MAX_ATTENDEES} attendees")));
        }
        for p in &o.props {
            if let Some(t) = p.param("TZID") {
                if !tzids.contains(t) {
                    return Err(("valid-calendar-object-resource", format!("TZID {t} has no VTIMEZONE")));
                }
            }
            if matches!(p.name.as_str(), "DTSTART" | "DTEND" | "DUE" | "RECURRENCE-ID") {
                let Some(w) = prop_when(p) else {
                    return Err(("valid-calendar-data", format!("invalid {} value", p.name)));
                };
                // RFC 4791 5.3.2.1: within CALDAV:min-date-time and max-date-time.
                let t = w.utc();
                if t < min_date_time() {
                    return Err(("min-date-time", format!("{} is before {MIN_DATE_TIME}", p.name)));
                }
                if t > max_date_time() {
                    return Err(("max-date-time", format!("{} is after {MAX_DATE_TIME}", p.name)));
                }
            }
            if matches!(p.name.as_str(), "SUMMARY" | "DESCRIPTION" | "LOCATION" | "COMMENT" | "CONTACT" | "RESOURCES" | "CATEGORIES") && !valid_text(&p.value) {
                return Err(("valid-calendar-data", format!("bad escaping in {}", p.name)));
            }
            if p.name == "DURATION" && parse_duration(&p.value).is_none() {
                return Err(("valid-calendar-data", "invalid DURATION".into()));
            }
        }
        // RFC 7529 3.2: calendar systems the server doesn't know are refused.
        if o.props_named("RRULE").any(|r| !super::rscale::supported(&r.value)) {
            return Err(("supported-rscale", "unsupported RSCALE".into()));
        }
        if o.props_named("RRULE").any(|r| !super::rscale::needs_expansion(&r.value)) {
            if let Some(start) = o.prop("DTSTART").and_then(prop_when) {
                if rrule_set(o, start).is_none() {
                    return Err(("valid-calendar-data", "invalid RRULE".into()));
                }
            }
        }
        // RFC 4791 5.3.2.1 CALDAV:max-instances. Rules without COUNT or
        // UNTIL never end; those are expanded only as far as asked, so only
        // bounded sets are counted.
        let bounded = o.props_named("RRULE").all(|r| r.value.to_ascii_uppercase().split(';').any(|kv| kv.starts_with("COUNT=") || kv.starts_with("UNTIL=")));
        if bounded && (o.prop("RRULE").is_some() || o.props_named("RDATE").count() > 0) {
            let n = instances(o, min_date_time(), max_date_time(), (MAX_INSTANCES + 1) as u16).len();
            if n > MAX_INSTANCES {
                return Err(("max-instances", format!("more than {MAX_INSTANCES} instances")));
            }
        }
    }
    // Overridden instances must be instances of the recurrence set.
    if let Some(m) = master.filter(|m| m.prop("RRULE").is_some() || m.prop("RDATE").is_some()) {
        for o in objs.iter().filter(|o| o.prop("RECURRENCE-ID").is_some()) {
            let Some(rid) = o.prop("RECURRENCE-ID").and_then(prop_when).map(|w| w.utc()) else { continue };
            let hit = instances(m, rid - Duration::seconds(1), rid + Duration::seconds(1), 10).iter().any(|w| w.utc() == rid);
            let rdate = m.props_named("RDATE").any(|p| p.value.split(',').filter_map(|v| parse_when(v, p.param("TZID"))).any(|w| w.utc() == rid));
            if !hit && !rdate {
                return Err(("valid-calendar-data", "RECURRENCE-ID is not an instance of the event".into()));
            }
        }
    }
    Ok((uid, kind))
}

pub const MAX_ATTENDEES: usize = 100;
/// CALDAV:max-instances (RFC 4791 5.2.8) for recurrence sets that end.
pub const MAX_INSTANCES: usize = 20_000;
/// CALDAV:min-date-time and max-date-time (RFC 4791 5.2.6, 5.2.7).
pub const MIN_DATE_TIME: &str = "16010101T000000Z";
pub const MAX_DATE_TIME: &str = "99991231T235959Z";

pub fn min_date_time() -> DateTime<Utc> {
    parse_utc(MIN_DATE_TIME).expect("valid constant")
}

pub fn max_date_time() -> DateTime<Utc> {
    parse_utc(MAX_DATE_TIME).expect("valid constant")
}

/// RFC 5545 3.3.11: only \\ \; \, \n \N escapes.
fn valid_text(v: &str) -> bool {
    let mut it = v.chars();
    while let Some(c) = it.next() {
        if c == '\\' && !matches!(it.next(), Some('\\' | ';' | ',' | 'n' | 'N')) {
            return false;
        }
    }
    true
}

/// Control characters other than TAB are not allowed in content lines.
pub fn has_controls(text: &str) -> bool {
    text.chars().any(|c| (c as u32) < 0x20 && !matches!(c, '\t' | '\r' | '\n') || c == '\u{7f}')
}

pub fn validate_vcard(c: &Comp) -> Result<String, (&'static str, String)> {
    if c.name != "VCARD" {
        return Err(("valid-address-data", "not a VCARD".into()));
    }
    if c.prop("VERSION").is_none() {
        return Err(("valid-address-data", "missing VERSION".into()));
    }
    if c.prop("FN").is_none() && c.prop("N").is_none() {
        return Err(("valid-address-data", "missing FN".into()));
    }
    Ok(c.prop("UID").map(|u| u.value.clone()).unwrap_or_default())
}

// ------------------------------------------------------------------ filters

fn collation_eq(collation: &str, a: &str, b: &str) -> bool {
    match collation {
        "i;octet" => a == b,
        _ => a.to_lowercase() == b.to_lowercase(),
    }
}

/// CalDAV/CardDAV text-match.
pub fn text_match(e: &Element, value: &str) -> bool {
    let needle = e.text();
    let collation = e.attr("collation").unwrap_or("i;ascii-casemap");
    let mt = e.attr("match-type").unwrap_or("contains");
    let negate = e.attr("negate-condition") == Some("yes");
    let (v, n) = if collation == "i;octet" { (value.to_string(), needle.clone()) } else { (value.to_lowercase(), needle.to_lowercase()) };
    let hit = match mt {
        "equals" => collation_eq(collation, value, &needle),
        "starts-with" => v.starts_with(&n),
        "ends-with" => v.ends_with(&n),
        _ => v.contains(&n),
    };
    hit != negate
}

fn time_range(e: &Element) -> (DateTime<Utc>, DateTime<Utc>) {
    let s = e.attr("start").and_then(parse_utc).unwrap_or(DateTime::<Utc>::MIN_UTC);
    let en = e.attr("end").and_then(parse_utc).unwrap_or(DateTime::<Utc>::MAX_UTC);
    (s, en)
}

/// Valid time-range attributes? (UTC with a Z, start < end.)
pub fn valid_time_range(e: &Element) -> bool {
    let ok = |a: Option<&str>| a.is_none_or(|v| v.ends_with('Z') && v.contains('T') && parse_utc(v).is_some());
    if !ok(e.attr("start")) || !ok(e.attr("end")) || (e.attr("start").is_none() && e.attr("end").is_none()) {
        return false;
    }
    let (s, en) = time_range(e);
    s < en
}

fn prop_filter(f: &Element, props: &[&Prop]) -> bool {
    let name_props = props;
    if f.child(CALDAV, "is-not-defined").is_some() || f.child(CARDDAV, "is-not-defined").is_some() {
        return name_props.is_empty();
    }
    if name_props.is_empty() {
        return false;
    }
    let test_any = f.attr("test") == Some("anyof");
    let checks: Vec<&Element> = f.elements().collect();
    if checks.is_empty() {
        return true;
    }
    name_props.iter().any(|p| {
        let mut results = checks.iter().map(|c| match c.name.as_str() {
            "text-match" => text_match(c, &p.value),
            "time-range" => {
                let (rs, re) = time_range(c);
                prop_when(p).is_some_and(|w| {
                    let t = w.utc();
                    rs <= t && t < re
                })
            }
            "param-filter" => {
                let pname = c.attr("name").unwrap_or("");
                let vals: Vec<&str> = p.params.iter().filter(|(k, _)| k.eq_ignore_ascii_case(pname)).map(|(_, v)| v.as_str()).collect();
                if c.child(CALDAV, "is-not-defined").is_some() || c.child(CARDDAV, "is-not-defined").is_some() {
                    vals.is_empty()
                } else if let Some(tm) = c.elements().find(|x| x.name == "text-match") {
                    vals.iter().any(|v| v.split(',').any(|x| text_match(tm, x.trim_matches('"'))))
                } else {
                    !vals.is_empty()
                }
            }
            _ => true,
        });
        if test_any {
            results.any(|x| x)
        } else {
            results.all(|x| x)
        }
    })
}

/// CalDAV comp-filter against a component (`cal` is the VCALENDAR root).
pub fn comp_filter(f: &Element, cal: &Comp, c: &Comp) -> bool {
    if f.child(CALDAV, "is-not-defined").is_some() {
        return false;
    }
    for child in f.elements() {
        let ok = match child.name.as_str() {
            "time-range" => {
                let (rs, re) = time_range(child);
                if c.name == "VCALENDAR" {
                    c.comps.iter().any(|x| in_range(c, x, rs, re))
                } else if c.name == "VALARM" {
                    true
                } else {
                    in_range(cal, c, rs, re)
                }
            }
            "comp-filter" => {
                let name = child.attr("name").unwrap_or("");
                let subs: Vec<&Comp> = c.sub(name).collect();
                if child.child(CALDAV, "is-not-defined").is_some() {
                    subs.is_empty()
                } else {
                    // AVAILABLE overrides live in their VAVAILABILITY, not the VCALENDAR.
                    let root = if c.name == "VAVAILABILITY" { c } else { cal };
                    subs.iter().any(|s| comp_filter(child, root, s))
                }
            }
            "prop-filter" => {
                let name = child.attr("name").unwrap_or("");
                let ps: Vec<&Prop> = c.props_named(name).collect();
                prop_filter(child, &ps)
            }
            _ => true,
        };
        if !ok {
            return false;
        }
    }
    true
}

/// CalDAV <filter> against a calendar object.
pub fn calendar_filter(filter: &Element, cal: &Comp) -> bool {
    with_zones(cal, || calendar_filter_in(filter, cal))
}

fn calendar_filter_in(filter: &Element, cal: &Comp) -> bool {
    match filter.child(CALDAV, "comp-filter") {
        Some(cf) => {
            if cf.attr("name").is_some_and(|n| !n.eq_ignore_ascii_case(&cal.name)) {
                return false;
            }
            comp_filter(cf, cal, cal)
        }
        None => true,
    }
}

/// CardDAV <filter> against a vCard.
pub fn card_filter(filter: &Element, card: &Comp) -> bool {
    let any = filter.attr("test") == Some("anyof") || filter.attr("test").is_none();
    let mut tests = filter.children_named(CARDDAV, "prop-filter").map(|pf| {
        let name = pf.attr("name").unwrap_or("");
        let ps: Vec<&Prop> = card.props.iter().filter(|p| p.name.eq_ignore_ascii_case(name) || p.name.rsplit('.').next().is_some_and(|n| n.eq_ignore_ascii_case(name))).collect();
        prop_filter(pf, &ps)
    });
    let mut tests = tests.by_ref().peekable();
    if tests.peek().is_none() {
        return true;
    }
    if any {
        tests.any(|x| x)
    } else {
        tests.all(|x| x)
    }
}

// ------------------------------------------------------------------ partial data

/// Apply a CALDAV:calendar-data / CARDDAV:address-data request element:
/// comp/prop selection, and `expand` (recurrences as UTC instances).
pub fn select(e: &Element, root: &Comp) -> Comp {
    with_zones(root, || select_in(e, root))
}

fn select_in(e: &Element, root: &Comp) -> Comp {
    let mut c = root.clone();
    if let Some(exp) = e.child(CALDAV, "expand") {
        let (rs, re) = time_range(exp);
        c = expand(&c, rs, re);
    }
    if let Some(lim) = e.child(CALDAV, "limit-recurrence-set") {
        let (rs, re) = time_range(lim);
        c.comps.retain(|x| x.prop("RECURRENCE-ID").is_none() || x.prop("RECURRENCE-ID").and_then(prop_when).is_some_and(|w| { let t = w.utc(); t >= rs && t < re }));
    }
    let sel = e.child(CALDAV, "comp").or_else(|| e.child(CARDDAV, "comp"));
    match sel {
        Some(s) => prune(s, &c),
        None => {
            let props: Vec<&Element> = e.elements().filter(|x| x.name == "prop").collect();
            if props.is_empty() || e.elements().any(|x| x.name == "allprop") {
                return c;
            }
            // CardDAV: <C:prop name="EMAIL"/> list.
            let keep: Vec<String> = props.iter().filter_map(|p| p.attr("name").map(|n| n.to_ascii_uppercase())).collect();
            let mut out = c.clone();
            out.props.retain(|p| keep.contains(&p.name) || matches!(p.name.as_str(), "VERSION" | "UID"));
            out
        }
    }
}

fn prune(sel: &Element, c: &Comp) -> Comp {
    let mut out = Comp { name: c.name.clone(), ..Default::default() };
    if sel.child(CALDAV, "allprop").is_some() {
        out.props = c.props.clone();
    } else {
        let names: Vec<String> = sel.children_named(CALDAV, "prop").filter_map(|p| p.attr("name").map(|n| n.to_ascii_uppercase())).collect();
        out.props = c.props.iter().filter(|p| names.contains(&p.name)).cloned().collect();
    }
    if sel.child(CALDAV, "allcomp").is_some() {
        out.comps = c.comps.clone();
    } else {
        for sub in sel.children_named(CALDAV, "comp") {
            let name = sub.attr("name").unwrap_or("");
            for x in c.sub(name) {
                out.comps.push(prune(sub, x));
            }
        }
    }
    out
}

/// Replace recurring components by their instances in [rs, re), in UTC.
pub fn expand(cal: &Comp, rs: DateTime<Utc>, re: DateTime<Utc>) -> Comp {
    with_zones(cal, || expand_in(cal, rs, re))
}

fn expand_in(cal: &Comp, rs: DateTime<Utc>, re: DateTime<Utc>) -> Comp {
    let mut out = Comp { name: cal.name.clone(), props: cal.props.clone(), comps: vec![] };
    for c in &cal.comps {
        if c.name == "VTIMEZONE" {
            continue;
        }
        if c.prop("RECURRENCE-ID").is_some() {
            continue;
        }
        let Some(start) = c.prop("DTSTART").and_then(prop_when) else {
            out.comps.push(c.clone());
            continue;
        };
        let recurring = c.prop("RRULE").is_some() || c.prop("RDATE").is_some();
        let overrides: Vec<&Comp> = cal.sub(&c.name).filter(|o| o.prop("RECURRENCE-ID").is_some()).collect();
        let (s0, e0) = span(c, start);
        let len = e0 - s0;
        let starts = if recurring { instances(c, rs, re, 2000) } else { vec![start] };
        for st in starts {
            let su = st.utc();
            if let Some(ov) = overrides.iter().find(|o| o.prop("RECURRENCE-ID").and_then(prop_when).map(|w| w.utc()) == Some(su)) {
                let os = ov.prop("DTSTART").and_then(prop_when).unwrap_or(st);
                let (a, b) = span(ov, os);
                if overlaps(a, b, rs, re) {
                    out.comps.push(to_utc(ov, None));
                }
                continue;
            }
            let (a, b) = (su, if len.is_zero() && !st.is_date() { su } else { su + len });
            if !overlaps(a, b, rs, re) {
                continue;
            }
            let mut inst = to_utc(c, Some(st));
            inst.props.retain(|p| !matches!(p.name.as_str(), "RRULE" | "RDATE" | "EXDATE" | "EXRULE"));
            if recurring {
                let rid = if st.is_date() {
                    Prop { name: "RECURRENCE-ID".into(), params: vec![("VALUE".into(), "DATE".into())], value: st.utc().format("%Y%m%d").to_string() }
                } else {
                    Prop { name: "RECURRENCE-ID".into(), params: vec![], value: fmt_utc(su) }
                };
                inst.props.push(rid);
            }
            out.comps.push(inst);
        }
        // Overrides whose instance wasn't produced (moved into range).
        for ov in overrides {
            let os = ov.prop("DTSTART").and_then(prop_when);
            if let Some(os) = os {
                let (a, b) = span(ov, os);
                let rid = ov.prop("RECURRENCE-ID").and_then(prop_when).map(|w| w.utc());
                let already = out.comps.iter().any(|x| x.prop("RECURRENCE-ID").map(|p| p.value.clone()) == rid.map(fmt_utc));
                if overlaps(a, b, rs, re) && !already {
                    out.comps.push(to_utc(ov, None));
                }
            }
        }
    }
    out
}

/// Copy with date-times converted to UTC (DTSTART replaced by `start`).
fn to_utc(c: &Comp, start: Option<When>) -> Comp {
    let mut out = c.clone();
    let orig_start = c.prop("DTSTART").and_then(prop_when);
    for p in out.props.iter_mut() {
        if matches!(p.name.as_str(), "DTSTART" | "DTEND" | "DUE" | "RECURRENCE-ID" | "EXDATE" | "RDATE") {
            let w = if p.name == "DTSTART" { start.or_else(|| prop_when(p)) } else { prop_when(p) };
            let w = match (p.name.as_str(), start, orig_start, w) {
                ("DTEND" | "DUE", Some(ns), Some(os), Some(w)) => {
                    let shift = ns.utc() - os.utc();
                    Some(When::Utc(w.utc() + shift))
                }
                (_, _, _, w) => w,
            };
            if let Some(w) = w {
                if !w.is_date() {
                    p.value = fmt_utc(w.utc());
                    p.params.retain(|(k, _)| k != "TZID");
                } else if let (When::Date(d), "DTSTART") = (w, p.name.as_str()) {
                    p.value = d.format("%Y%m%d").to_string();
                }
            }
        }
    }
    out.comps.retain(|x| x.name != "VTIMEZONE");
    out
}

/// JMAP Calendars `includeInAvailability: "attending"`: the events in `cal`
/// that the owner (any of `addrs`, lowercase, without `mailto:`) doesn't
/// attend are made transparent, so `busy` skips them. The owner attends an
/// event that has no attendees (their own), one they organize, and one where
/// an ATTENDEE of theirs accepted or tentatively accepted. Overrides are
/// judged on their own and marked rather than dropped, so a declined
/// occurrence doesn't fall back to the series.
pub fn keep_attending(cal: &mut Comp, addrs: &[String]) {
    let mine = |p: &Prop| {
        let v = p.value.trim();
        let v = if v.len() >= 7 && v.is_char_boundary(7) && v[..7].eq_ignore_ascii_case("mailto:") { &v[7..] } else { v };
        let v = v.trim().to_ascii_lowercase();
        addrs.contains(&v)
    };
    for c in cal.comps.iter_mut().filter(|c| c.name == "VEVENT") {
        if c.prop("ATTENDEE").is_none() || c.prop("ORGANIZER").is_some_and(mine) {
            continue;
        }
        let attends = c.props_named("ATTENDEE").filter(|a| mine(a)).any(|a| matches!(a.param("PARTSTAT").map(|s| s.to_ascii_uppercase()).as_deref(), Some("ACCEPTED" | "TENTATIVE")));
        if !attends {
            c.props.retain(|p| p.name != "TRANSP");
            c.props.push(Prop { name: "TRANSP".into(), params: vec![], value: "TRANSPARENT".into() });
        }
    }
}

/// Busy periods (start, end, FBTYPE) in [rs, re) for free-busy-query.
pub fn busy(cal: &Comp, rs: DateTime<Utc>, re: DateTime<Utc>) -> Vec<(DateTime<Utc>, DateTime<Utc>, String)> {
    let mut out = vec![];
    let exp = expand(cal, rs, re);
    for c in exp.sub("VEVENT") {
        if c.prop("TRANSP").is_some_and(|t| t.value.eq_ignore_ascii_case("TRANSPARENT")) {
            continue;
        }
        let status = c.prop("STATUS").map(|s| s.value.to_ascii_uppercase()).unwrap_or_default();
        if status == "CANCELLED" {
            continue;
        }
        let Some(st) = c.prop("DTSTART").and_then(prop_when) else { continue };
        let (a, b) = span(c, st);
        if a == b {
            continue;
        }
        let kind = if status == "TENTATIVE" { "BUSY-TENTATIVE" } else { "BUSY" };
        out.push((a.max(rs), b.min(re), kind.to_string()));
    }
    for fb in cal.sub("VFREEBUSY") {
        for p in fb.props_named("FREEBUSY") {
            let kind = p.param("FBTYPE").unwrap_or("BUSY").to_ascii_uppercase();
            if kind == "FREE" {
                continue;
            }
            for period in p.value.split(',') {
                let Some((a, b)) = period.split_once('/') else { continue };
                let Some(s) = parse_utc(a) else { continue };
                let e = parse_utc(b).or_else(|| parse_duration(b).map(|d| s + d));
                if let Some(e) = e {
                    if s < re && e > rs {
                        out.push((s.max(rs), e.min(re), kind.clone()));
                    }
                }
            }
        }
    }
    merge_busy(out)
}

/// Merge overlapping periods of the same FBTYPE (RFC 5545 FREEBUSY is a
/// set), ordered by start time.
pub fn merge_busy(mut out: Vec<(DateTime<Utc>, DateTime<Utc>, String)>) -> Vec<(DateTime<Utc>, DateTime<Utc>, String)> {
    out.sort_by(|a, b| a.2.cmp(&b.2).then(a.0.cmp(&b.0)));
    let mut merged: Vec<(DateTime<Utc>, DateTime<Utc>, String)> = vec![];
    for p in out {
        if let Some(last) = merged.last_mut() {
            if last.2 == p.2 && p.0 <= last.1 {
                if p.1 > last.1 {
                    last.1 = p.1;
                }
                continue;
            }
        }
        merged.push(p);
    }
    merged.sort_by(|a, b| a.0.cmp(&b.0).then(a.2.cmp(&b.2)));
    merged
}

/// Interpret floating date-times in `tz` (the calendar's time zone,
/// RFC 4791 7.3): adds TZID to DTSTART/DTEND/DUE/RECURRENCE-ID/EXDATE/RDATE
/// values that have no zone and aren't dates. `tz` is a zone name, or (from
/// [`floating_zone_of`]) a VCALENDAR whose VTIMEZONE no IANA zone matches:
/// that VTIMEZONE is added to the object and its TZID used.
pub fn apply_floating(c: &mut Comp, tz: &str) {
    if !tz.starts_with("BEGIN:VCALENDAR") {
        return tag_floating(c, tz);
    }
    let Some(mut vtz) = parse(tz).ok().and_then(|cal| cal.comps.into_iter().find(|x| x.name == "VTIMEZONE")) else { return };
    let Some(mut id) = vtz.prop("TZID").map(|p| p.value.trim().trim_matches('"').to_string()) else { return };
    // The object's own VTIMEZONE of that name, if it differs, keeps it.
    let clash = c.sub("VTIMEZONE").find(|x| x.prop("TZID").is_some_and(|p| p.value.trim().trim_matches('"') == id));
    match clash {
        Some(own) if *own == vtz => {}
        Some(_) => {
            id = format!("{id} (calendar time zone)");
            for p in vtz.props.iter_mut().filter(|p| p.name == "TZID") {
                p.value = id.clone();
            }
            c.comps.insert(0, vtz);
        }
        None => c.comps.insert(0, vtz),
    }
    tag_floating(c, &id);
}

fn tag_floating(c: &mut Comp, tz: &str) {
    for p in c.props.iter_mut() {
        if matches!(p.name.as_str(), "DTSTART" | "DTEND" | "DUE" | "RECURRENCE-ID" | "EXDATE" | "RDATE")
            && p.param("TZID").is_none()
            && p.value.contains('T')
            && !p.value.ends_with('Z')
            && !p.value.contains(['/', 'Z'])
        {
            p.params.push(("TZID".into(), tz.into()));
        }
    }
    for x in c.comps.iter_mut().filter(|x| x.name != "VTIMEZONE") {
        tag_floating(x, tz);
    }
}

/// What floating times in a collection with this CALDAV:calendar-timezone
/// are read in, for [`apply_floating`]: the IANA zone it is or matches,
/// else (rules no zone has) the VCALENDAR itself, its VTIMEZONE alone.
pub fn floating_zone_of(cal_tz: &str) -> Option<String> {
    let c = parse(cal_tz).ok()?;
    let t = c.sub("VTIMEZONE").next()?;
    let now = Utc::now().year();
    match t.prop("X-LIC-LOCATION").and_then(|p| iana_zone(&p.value)).map(super::tzrules::Match::Zone).or_else(|| super::tzrules::vtimezone_match(t, &[now - 1, now, now + 1, now + 5, now + 15])) {
        Some(super::tzrules::Match::Zone(z)) => Some(z.name().to_string()),
        Some(super::tzrules::Match::Rules(_)) => {
            let only = Comp { name: "VCALENDAR".into(), props: vec![Prop { name: "VERSION".into(), params: vec![], value: "2.0".into() }], comps: vec![t.clone()] };
            Some(serialize(&only))
        }
        None => zone(&t.prop("TZID")?.value).map(|z| z.name().to_string()),
    }
}

/// IANA zone of a CALDAV:calendar-timezone value (a VCALENDAR with one VTIMEZONE).
pub fn timezone_of(cal_tz: &str) -> Option<String> {
    let c = parse(cal_tz).ok()?;
    let t = c.sub("VTIMEZONE").next()?;
    let id = t.prop("TZID")?.value.clone();
    let named = t.prop("X-LIC-LOCATION").map(|p| p.value.clone());
    // An IANA name or a Windows one whose rules the VTIMEZONE confirms;
    // otherwise the zone its rules describe ("Customized Time Zone").
    named.as_deref().and_then(iana_zone).or_else(|| super::tzrules::vtimezone_zone(t, &[])).or_else(|| zone(&id)).map(|z| z.name().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    const EV: &str = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//t//EN\r\nBEGIN:VTIMEZONE\r\nTZID:America/New_York\r\nBEGIN:STANDARD\r\nDTSTART:19701101T020000\r\nTZOFFSETFROM:-0400\r\nTZOFFSETTO:-0500\r\nEND:STANDARD\r\nEND:VTIMEZONE\r\nBEGIN:VEVENT\r\nUID:abc\r\nDTSTART;TZID=America/New_York:20250106T090000\r\nDURATION:PT1H\r\nRRULE:FREQ=WEEKLY;COUNT=10\r\nEXDATE;TZID=America/New_York:20250113T090000\r\nSUMMARY:Standup with a very long summary line that will need to be folded because it is longer than seventy five octets\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";

    #[test]
    fn calendar_limits() {
        let ev = |rule: &str, start: &str| parse(&format!("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//t//t//EN\r\nBEGIN:VEVENT\r\nUID:l\r\nDTSTART:{start}\r\n{rule}END:VEVENT\r\nEND:VCALENDAR\r\n")).unwrap();
        assert!(validate_calendar(&ev("RRULE:FREQ=DAILY\r\n", "20250101T090000Z"), &[]).is_ok());
        assert!(validate_calendar(&ev("RRULE:FREQ=DAILY;COUNT=500\r\n", "20250101T090000Z"), &[]).is_ok());
        assert_eq!(validate_calendar(&ev("RRULE:FREQ=HOURLY;COUNT=30000\r\n", "20250101T090000Z"), &[]).unwrap_err().0, "max-instances");
        assert_eq!(validate_calendar(&ev("", "15000101T090000Z"), &[]).unwrap_err().0, "min-date-time");
    }

    #[test]
    fn parse_roundtrip() {
        let c = parse(EV).unwrap();
        assert_eq!(c.name, "VCALENDAR");
        let ev = c.sub("VEVENT").next().unwrap();
        assert_eq!(ev.prop("UID").unwrap().value, "abc");
        let s = serialize(&c);
        assert!(s.lines().all(|l| l.len() <= 75));
        assert_eq!(parse(&s).unwrap(), c);
        assert!(validate_calendar(&c, &[]).is_ok());
    }

    #[test]
    fn recurrence() {
        let c = parse(EV).unwrap();
        let ev = c.sub("VEVENT").next().unwrap();
        let rs = parse_utc("20250113T000000Z").unwrap();
        let re = parse_utc("20250114T000000Z").unwrap();
        assert!(!in_range(&c, ev, rs, re), "excluded date");
        let rs = parse_utc("20250120T140000Z").unwrap();
        let re = parse_utc("20250120T143000Z").unwrap();
        assert!(in_range(&c, ev, rs, re), "9am EST = 14Z");
        let x = expand(&c, parse_utc("20250101T000000Z").unwrap(), parse_utc("20250201T000000Z").unwrap());
        assert_eq!(x.sub("VEVENT").count(), 3); // Jan 6, 20, 27 (13 excluded)
        let (lo, hi) = bounds(&c);
        assert!(lo.is_some() && hi.unwrap() < i64::MAX);
    }

    #[test]
    fn durations() {
        assert_eq!(parse_duration("P1W"), Some(Duration::weeks(1)));
        assert_eq!(parse_duration("-PT15M"), Some(Duration::minutes(-15)));
        assert_eq!(parse_duration("P1DT2H"), Some(Duration::hours(26)));
        assert_eq!(parse_duration("PT"), Some(Duration::zero()));
    }

    #[test]
    fn filters() {
        let c = parse(EV).unwrap();
        let f = crate::xml::parse(format!(r#"<C:filter xmlns:C="{CALDAV}"><C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT"><C:prop-filter name="SUMMARY"><C:text-match>standup</C:text-match></C:prop-filter><C:time-range start="20250120T000000Z" end="20250121T000000Z"/></C:comp-filter></C:comp-filter></C:filter>"#).as_bytes()).unwrap();
        assert!(calendar_filter(&f, &c));
        let card = parse("BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Jane Doe\r\nEMAIL;TYPE=work:jane@example.com\r\nUID:j1\r\nEND:VCARD\r\n").unwrap();
        let f = crate::xml::parse(format!(r#"<C:filter xmlns:C="{CARDDAV}"><C:prop-filter name="EMAIL"><C:text-match match-type="ends-with">@example.com</C:text-match></C:prop-filter></C:filter>"#).as_bytes()).unwrap();
        assert!(card_filter(&f, &card));
        assert_eq!(validate_vcard(&card).unwrap(), "j1");
    }
}

/// RFC 4791 9.7: structural rules for calendar-query filters. Nesting follows
/// RFC 5545 plus the RFC 9073 components: PARTICIPANT, VLOCATION and VRESOURCE
/// inside VEVENT and VTODO, and VLOCATION and VRESOURCE inside PARTICIPANT.
pub fn valid_calendar_filter(filter: &Element) -> bool {
    fn comps_allowed(parent: &str) -> &'static [&'static str] {
        match parent {
            "" => &["VCALENDAR"],
            "VCALENDAR" => &["VEVENT", "VTODO", "VJOURNAL", "VFREEBUSY", "VTIMEZONE", "VAVAILABILITY"],
            "VEVENT" | "VTODO" => &["VALARM", "PARTICIPANT", "VLOCATION", "VRESOURCE"],
            "PARTICIPANT" => &["VLOCATION", "VRESOURCE"],
            "VTIMEZONE" => &["STANDARD", "DAYLIGHT"],
            "VAVAILABILITY" => &["AVAILABLE"],
            _ => &[],
        }
    }
    fn comp(e: &Element, parent: &str) -> bool {
        let name = e.attr("name").unwrap_or("").to_ascii_uppercase();
        if !comps_allowed(parent).contains(&name.as_str()) {
            return false;
        }
        for c in e.elements() {
            let ok = match c.name.as_str() {
                "comp-filter" => comp(c, &name),
                "time-range" => matches!(name.as_str(), "VEVENT" | "VTODO" | "VJOURNAL" | "VFREEBUSY" | "VALARM" | "VAVAILABILITY" | "AVAILABLE") && valid_time_range(c),
                "prop-filter" => prop(c),
                "is-not-defined" => true,
                _ => false,
            };
            if !ok {
                return false;
            }
        }
        true
    }
    fn prop(e: &Element) -> bool {
        let name = e.attr("name").unwrap_or("").to_ascii_uppercase();
        for c in e.elements() {
            let ok = match c.name.as_str() {
                "time-range" => matches!(name.as_str(), "DTSTART" | "DTEND" | "DUE" | "COMPLETED" | "CREATED" | "LAST-MODIFIED" | "DTSTAMP" | "RECURRENCE-ID" | "EXDATE" | "RDATE") && valid_time_range(c),
                "text-match" => c.attr("collation").is_none_or(|col| matches!(col, "i;ascii-casemap" | "i;octet" | "i;unicode-casemap")),
                "param-filter" | "is-not-defined" => true,
                _ => false,
            };
            if !ok {
                return false;
            }
        }
        true
    }
    let comps: Vec<&Element> = filter.elements().collect();
    comps.len() == 1 && comps[0].name == "comp-filter" && comp(comps[0], "")
}

#[cfg(test)]
#[path = "ical_tests.rs"]
mod ical_tests;
