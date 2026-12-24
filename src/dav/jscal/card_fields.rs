//! A card's further properties, by RFC 9555: KEY as `cryptoKeys`, PHOTO,
//! LOGO and SOUND as `media`, CALURI and FBURL as `calendars`, CALADRURI as
//! `schedulingAddresses`, ORG-DIRECTORY and SOURCE as `directories`, RFC
//! 6715's EXPERTISE, HOBBY and INTEREST as `personalInfo`, CATEGORIES as
//! `keywords`, RELATED as `relatedTo`, LANGUAGE and PRODID.
//!
//! What one format has and the other doesn't is carried along:
//!
//! - vCard lines JSContact has no property for (GENDER, X- ones) are
//!   `vCardProps` (2.15.1);
//! - JSContact properties without a vCard line, and vendors' own, are
//!   JSPROP lines (3.2.1) whose JSPTR points at where they were. An entry
//!   one points into has its id on its line (PROP-ID, RFC 9554 4.7), so
//!   it's found again when another app reorders the card.
use super::*;
use std::collections::{HashMap, HashSet};

/// A map of entries that are each a line of their own.
struct Section {
    key: &'static str,
    ty: &'static str,
    /// The vCard properties, the `kind` each is, and what its ids start with.
    lines: &'static [(&'static str, &'static str, &'static str)],
}

const SECTIONS: [Section; 6] = [
    Section { key: "cryptoKeys", ty: "CryptoKey", lines: &[("KEY", "", "k")] },
    Section { key: "media", ty: "Media", lines: &[("PHOTO", "photo", "p"), ("LOGO", "logo", "logo"), ("SOUND", "sound", "sound")] },
    Section { key: "calendars", ty: "Calendar", lines: &[("CALURI", "calendar", "c"), ("FBURL", "freeBusy", "f")] },
    Section { key: "schedulingAddresses", ty: "SchedulingAddress", lines: &[("CALADRURI", "", "a")] },
    Section { key: "directories", ty: "Directory", lines: &[("ORG-DIRECTORY", "directory", "d"), ("SOURCE", "entry", "s")] },
    Section { key: "personalInfo", ty: "PersonalInfo", lines: &[("EXPERTISE", "expertise", "e"), ("HOBBY", "hobby", "h"), ("INTEREST", "interest", "i")] },
];

/// The vCard properties read as something else than `vCardProps`, besides
/// those of `SECTIONS`.
const MODELLED: [&str; 45] = [
    "VERSION", "UID", "KIND", "X-ADDRESSBOOKSERVER-KIND", "FN", "N", "X-PHONETIC-N", "X-PHONETIC-FIRST-NAME", "X-PHONETIC-MIDDLE-NAME", "X-PHONETIC-LAST-NAME",
    "EMAIL", "TEL", "ADR", "X-PHONETIC-ADR", parts::N, parts::ADR, "ORG", "X-PHONETIC-ORG", "TITLE", "ROLE", "NICKNAME", "NOTE", "BDAY", "BIRTHPLACE", "DEATHDATE", "DEATHPLACE", "ANNIVERSARY",
    "GRAMGENDER", "PRONOUNS", "SOCIALPROFILE", "IMPP", "LANG", "URL", "CONTACT-URI", "CREATED", "MEMBER", "X-ADDRESSBOOKSERVER-MEMBER", "REV", "X-ABLABEL",
    "CATEGORIES", "RELATED", "LANGUAGE", "PRODID", "BEGIN", "END",
];

/// The Card properties written as lines; others are JSPROP. The last ones
/// are ContactCard's own (RFC 9610), or written from the card itself.
const KNOWN: [&str; 32] = [
    "@type", "version", "uid", "kind", "name", "emails", "phones", "addresses", "organizations", "titles", "nicknames", "notes", "anniversaries", "speakToAs", "onlineServices",
    "preferredLanguages", "links", "created", "members", "localizations", "keywords", "relatedTo", "language", "prodId", "vCardProps", "updated",
    "id", "addressBookIds", "blobId", "media", "cryptoKeys", "calendars",
];

fn known_key(k: &str) -> bool {
    KNOWN.contains(&k) || SECTIONS.iter().any(|s| s.key == k)
}

/// The most JSPROP lines read from a card.
const MAX_JSPROPS: usize = 1000;

/// An Id (RFC 9553 1.4.1).
fn is_id(s: &str) -> bool {
    (1..=255).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// `id` as a line's PROP-ID can have it, where a client gave something
/// that isn't an Id.
pub(super) fn safe_id(id: &str) -> String {
    if is_id(id) {
        return id.to_string();
    }
    let id: String = id.chars().take(255).map(|c| if c.is_ascii_alphanumeric() || c == '-' { c } else { '_' }).collect();
    if id.is_empty() { "_".into() } else { id }
}

/// The ids of entries read from `lines`: their PROP-ID, else `default`'s.
pub(super) fn entry_ids(lines: &[&Prop], default: impl Fn(usize) -> String) -> Vec<String> {
    let mut used: HashSet<String> = HashSet::new();
    let own: Vec<Option<String>> = lines.iter().map(|l| l.param("PROP-ID").map(str::trim).filter(|i| is_id(i) && used.insert(i.to_string())).map(String::from)).collect();
    own.into_iter()
        .enumerate()
        .map(|(i, id)| {
            id.unwrap_or_else(|| {
                let mut id = default(i);
                while !used.insert(id.clone()) {
                    id.push('_');
                }
                id
            })
        })
        .collect()
}

/// Where the lines of each entry (`emails/e1`) are in a card.
#[derive(Default)]
pub(super) struct Places(HashMap<String, Vec<usize>>);

impl Places {
    /// Note that entry `id` of `key` is `line` of `c`.
    pub(super) fn note(&mut self, c: &Comp, key: &str, id: &str, line: &Prop) {
        let at = (std::ptr::from_ref(line) as usize).wrapping_sub(c.props.as_ptr() as usize) / std::mem::size_of::<Prop>();
        if c.props.get(at).is_some_and(|x| std::ptr::eq(x, line)) {
            self.0.entry(format!("{key}/{id}")).or_default().push(at);
        }
    }
}

/// The card an update is made to, as it was.
pub(super) struct Was {
    base: Comp,
    json: Map<String, Value>,
    places: Places,
}

impl Was {
    pub(super) fn new(card: &Comp) -> Was {
        let base = without_variants(card);
        let mut places = Places::default();
        card_json_at(&base, &mut places);
        Was { json: to_jscontact(card), base, places }
    }

    /// What of `o`, the whole card as it's to be, isn't already so.
    pub(super) fn changed(&self, o: &Map<String, Value>) -> Map<String, Value> {
        let mut out: Map<String, Value> = o.iter().filter(|(k, v)| self.json.get(*k).unwrap_or(&Value::Null) != *v).map(|(k, v)| (k.clone(), v.clone())).collect();
        // Titles are linked to organizations by their lines, and other
        // languages' versions are written after the main ones.
        let along = [("titles", out.contains_key("organizations")), ("localizations", LOCALIZABLE.iter().any(|(k, _)| out.contains_key(*k)))];
        for (k, _) in along.iter().filter(|(_, go)| *go) {
            if let Some(v) = o.get(*k) {
                out.insert((*k).to_string(), v.clone());
            }
        }
        out
    }

    /// The first line entry `id` of `key` was.
    pub(super) fn line(&self, key: &str, id: &str) -> Option<&Prop> {
        self.places.0.get(&format!("{key}/{id}"))?.first().and_then(|i| self.base.props.get(*i))
    }

    /// Whether address `id`'s full text in `x` is the one its lines were
    /// given when read, which none of them says.
    pub(super) fn derived_full(&self, id: &str, x: &Value) -> bool {
        let lines = self.places.0.get(&format!("addresses/{id}")).into_iter().flatten().filter_map(|i| self.base.props.get(*i));
        let given = |l: &Prop| l.param("LABEL").or(l.param("X-LABEL")).is_some_and(|t| x["full"] == param_untext(t));
        self.json.get("addresses").and_then(|a| a.get(id)).is_some_and(|was| was.get("full") == x.get("full")) && !lines.into_iter().any(given)
    }

    /// The lines entry `id` of `key` was, where it's still `x`.
    pub(super) fn kept(&self, key: &str, id: &str, x: &Value) -> Option<Vec<Prop>> {
        if self.json.get(key)?.get(id)? != x {
            return None;
        }
        Some(self.places.0.get(&format!("{key}/{id}"))?.iter().filter_map(|i| self.base.props.get(*i)).cloned().collect())
    }
}

// ---- what no line says

/// JSContact that has no vCard line, by where it is in the card.
#[derive(Default)]
pub(super) struct Unsaid(Vec<(Vec<String>, Value)>);

impl Unsaid {
    fn push(&mut self, at: &[&str], v: &Value) {
        self.0.push((at.iter().map(|s| s.to_string()).collect(), v.clone()));
    }

    /// Entry `id` of `key` (`emails`, `speakToAs/pronouns`) has no line.
    pub(super) fn entry(&mut self, key: &str, id: &str, x: &Value) {
        let id = safe_id(id);
        let at: Vec<&str> = key.split('/').chain([id.as_str()]).collect();
        self.push(&at, x);
    }

    /// The fields of `x`, at `at`, that its line doesn't say: those not in
    /// `known`, and contexts and phone features vCard has no TYPE for.
    /// Whether there are any.
    pub(super) fn fields(&mut self, at: &[&str], x: &Value, known: &[&str]) -> bool {
        let before = self.0.len();
        for (k, v) in x.as_object().into_iter().flatten().filter(|(_, v)| !v.is_null()) {
            let here: Vec<&str> = at.iter().copied().chain([k.as_str()]).collect();
            match k.as_str() {
                // A blob is kept as the entry's `uri`.
                "@type" | "blobId" => {}
                "vCardParams" if v.as_object().is_some_and(|m| m.keys().all(|k| k.eq_ignore_ascii_case("derived"))) => {}
                "contexts" | "features" if known.contains(&k.as_str()) => {
                    let said = |c: &str| if k == "contexts" { matches!(c, "work" | "private") } else { PHONE_FEATURES.iter().any(|(_, f)| *f == c) };
                    for (c, on) in v.as_object().into_iter().flatten().filter(|(c, on)| on.as_bool() == Some(true) && !said(c)) {
                        let deeper: Vec<&str> = here.iter().copied().chain([c.as_str()]).collect();
                        self.push(&deeper, on);
                    }
                }
                k if known.contains(&k) => {}
                _ => self.push(&here, v),
            }
        }
        self.0.len() > before
    }

    /// `line` of entry `id` of `key`, with its id on it where JSPROP lines
    /// point at the entry.
    pub(super) fn tagged(&mut self, line: Prop, key: &str, id: &str, x: &Value, known: &[&str]) -> Prop {
        let id = safe_id(id);
        let at: Vec<&str> = key.split('/').chain([id.as_str()]).collect();
        if self.fields(&at, x, known) {
            with_param(&line, "PROP-ID", Some(&id))
        } else {
            line
        }
    }

    /// Write it all as JSPROP lines, in place of those about the
    /// properties of `o`.
    fn write(self, c: &mut Comp, o: &Map<String, Value>) -> Result<(), String> {
        c.props.retain(|x| jsprop_of(x).is_none_or(|(at, _)| !o.contains_key(&at[0])));
        if self.0.is_empty() {
            return Ok(());
        }
        let now = Value::Object(to_jscontact(c));
        let mut lines: Vec<(Vec<String>, Value)> = vec![];
        let mut index: HashMap<Vec<String>, usize> = HashMap::new();
        for (mut at, mut v) in self.0 {
            if at.iter().skip(1).any(|p| p.len() > 255) || at.len() > MAX_POINTER_DEPTH {
                return Err("A property's name is too long".into());
            }
            // An entry without a line, whose id a line has by default.
            while at.len() == 2 && known_key(&at[0]) && now.get(&at[0]).and_then(|m| m.get(&at[1])).is_some() {
                at[1].push('_');
            }
            // A patch goes into what's there (RFC 9553 1.4.3): what isn't
            // comes with it.
            let mut there = Some(&now);
            let mut depth = 0;
            while let Some(x) = there.and_then(|t| t.get(at.get(depth)?)).filter(|x| x.is_object()) {
                there = Some(x);
                depth += 1;
            }
            while at.len() > depth + 1 {
                let last = at.pop().unwrap_or_default();
                v = json!({ last: v });
            }
            match index.get(&at) {
                Some(i) => add_missing(&mut lines[*i].1, v),
                None => {
                    index.insert(at.clone(), lines.len());
                    lines.push((at, v));
                }
            }
        }
        for (at, v) in lines {
            let pointer = at.iter().map(|p| pointer_segment(p)).collect::<Vec<_>>().join("/");
            c.props.push(Prop { name: "JSPROP".into(), params: vec![("JSPTR".into(), param_text(&pointer))], value: escape(&v.to_string()) });
        }
        if c.props_named("JSPROP").count() > MAX_JSPROPS {
            return Err(format!("At most {MAX_JSPROPS} properties a vCard has no line for"));
        }
        Ok(())
    }
}

/// What a JSPROP line says: where, and the value there.
fn jsprop_of(x: &Prop) -> Option<(Vec<String>, Value)> {
    if !x.is("JSPROP") {
        return None;
    }
    let pointer = param_untext(x.param("JSPTR")?.trim_matches('"'));
    let at = pointer_parts(pointer.strip_prefix('/').unwrap_or(&pointer)).ok()?;
    // Not what the server says of a card.
    if matches!(at[0].as_str(), "id" | "addressBookIds" | "blobId" | "uid" | "@type" | "version" | "updated") {
        return None;
    }
    let v: Value = serde_json::from_str(&unescape(&x.value)).ok()?;
    (!v.is_null()).then_some((at, v))
}

/// Put `v` in `to` where nothing is: what lines say goes first.
fn add_missing(to: &mut Value, v: Value) {
    match (to, v) {
        (to @ Value::Null, v) => *to = v,
        (Value::Object(to), Value::Object(v)) => {
            for (k, v) in v {
                add_missing(to.entry(k).or_insert(Value::Null), v);
            }
        }
        _ => {}
    }
}

/// Put what a card's JSPROP lines say in `o`, read from its other lines.
fn read_jsprops(c: &Comp, o: &mut Map<String, Value>) {
    for (at, v) in c.props.iter().filter_map(jsprop_of).take(MAX_JSPROPS) {
        let v = at[1..].iter().rev().fold(v, |v, p| json!({ p.as_str(): v }));
        add_missing(o.entry(at[0].clone()).or_insert(Value::Null), v);
    }
}

// ---- reading

/// Whether `value` starts as a URI does.
fn is_uri(value: &str) -> bool {
    value.split_once(':').is_some_and(|(s, _)| s.as_bytes().first().is_some_and(u8::is_ascii_alphabetic) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b)))
}

fn is_media_type(t: &str) -> bool {
    t.len() <= 255 && t.split_once('/').is_some_and(|(a, b)| [a, b].iter().all(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$&-^_.+".contains(&b))))
}

/// The media type a `data:` URI names.
fn data_type(uri: &str) -> Option<&str> {
    uri.strip_prefix("data:")?.split_once(',').map(|(head, _)| head.split(';').next().unwrap_or("")).filter(|t| is_media_type(t))
}

/// The media type vCard 3.0's TYPE names on a line of data (`PGP`, `PNG`).
fn type_named(name: &str, line: &Prop) -> Option<String> {
    let of = |t: &str| -> Option<String> {
        if t.contains('/') {
            return is_media_type(t).then(|| t.to_string());
        }
        match (name, t) {
            (_, "work" | "home" | "pref" | "uri" | "b") => None,
            ("KEY", "pgp") => Some("application/pgp-keys".into()),
            ("KEY", "x509") => Some("application/pkix-cert".into()),
            ("KEY", _) => None,
            ("SOUND", t) => Some(format!("audio/{t}")),
            (_, t) => Some(format!("image/{t}")),
        }
        .filter(|t| is_media_type(t))
    };
    line.param("MEDIATYPE").map(str::to_ascii_lowercase).filter(|t| is_media_type(t)).or_else(|| types_of(line).iter().find_map(|t| of(t)))
}

/// A KEY, PHOTO, LOGO or SOUND line's value as a URI: data as a `data:`
/// one, and so a key written out as text (vCard 3.0 has those).
fn resource_uri(name: &str, line: &Prop) -> Option<String> {
    use base64::Engine;
    let value = line.value.trim();
    if value.is_empty() {
        return None;
    }
    let encoded = line.param("ENCODING").is_some_and(|e| e.eq_ignore_ascii_case("b") || e.eq_ignore_ascii_case("base64"));
    if !encoded && is_uri(value) {
        return clean(&unescape(value));
    }
    if name == "KEY" && !encoded {
        let text = unescape(value);
        let ty = type_named(name, line).unwrap_or_else(|| if text.contains("BEGIN PGP") { "application/pgp-keys" } else { "text/plain" }.into());
        return Some(format!("data:{ty};base64,{}", base64::engine::general_purpose::STANDARD.encode(text)));
    }
    let ty = type_named(name, line).unwrap_or_else(|| if name == "PHOTO" { "image/jpeg" } else { DEFAULT_TYPE }.into());
    Some(format!("data:{ty};base64,{}", value.split_ascii_whitespace().collect::<String>()))
}

const DEFAULT_TYPE: &str = "application/octet-stream";

/// The line of `name` for `uri`: data in vCard 3.0 is its base64, its kind
/// in TYPE.
fn resource_line(name: &str, uri: &str, media: Option<&str>, v4: bool) -> Prop {
    let media = media.filter(|m| is_media_type(m));
    let data = uri.strip_prefix("data:").and_then(|d| d.split_once(";base64,")).filter(|(_, d)| !v4 && d.bytes().all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b)));
    let mut line = match data {
        Some((ty, data)) => {
            let token = match (name, ty) {
                ("KEY", "application/pgp-keys") => "PGP".into(),
                ("KEY", "application/pkix-cert") => "X509".into(),
                _ => ty.rsplit('/').next().unwrap_or("").chars().filter(|c| c.is_ascii_alphanumeric() || "+-.".contains(*c)).take(64).collect::<String>().to_ascii_uppercase(),
            };
            let mut params = vec![("ENCODING".to_string(), "b".to_string())];
            if !token.is_empty() {
                params.push(("TYPE".into(), token));
            }
            Prop { name: name.into(), params, value: data.into() }
        }
        None if data_type(uri).is_some() => p(name, uri),
        None => Prop { name: name.into(), params: vec![("VALUE".into(), "uri".into())], value: uri.into() },
    };
    // Where TYPE can't say it.
    let ty = media.filter(|m| data_type(uri).is_none_or(|t| !t.eq_ignore_ascii_case(m))).or_else(|| data.and(data_type(uri)).filter(|_| resource_uri(name, &line).as_deref() != Some(uri)));
    if let Some(t) = ty {
        line.params.push(("MEDIATYPE".into(), t.to_string()));
    }
    line
}

/// EXPERTISE's levels are JSContact's under other names (2.3.13).
const LEVELS: [(&str, &str); 3] = [("beginner", "low"), ("average", "medium"), ("expert", "high")];

fn section_entry(c: &Comp, s: &Section, name: &str, kind: &str, line: &Prop) -> Option<Value> {
    let mut x = json!({"@type": s.ty});
    if !kind.is_empty() {
        x["kind"] = json!(kind);
    }
    if s.key == "personalInfo" {
        x["value"] = json!(Some(unescape(&line.value).trim()).filter(|v| !v.is_empty())?);
        if let Some(l) = line.param("LEVEL").map(|l| l.trim().to_ascii_lowercase()) {
            let l = LEVELS.iter().find(|(v, _)| name == "EXPERTISE" && *v == l).map_or(l.as_str(), |(_, j)| *j).to_string();
            if matches!(l.as_str(), "low" | "medium" | "high") {
                x["level"] = json!(l);
            }
        }
    } else {
        let uri = if matches!(s.key, "media" | "cryptoKeys") { resource_uri(name, line)? } else { clean(&unescape(&line.value))? };
        if let Some(m) = line.param("MEDIATYPE").filter(|m| is_media_type(m)).or(data_type(&uri)) {
            x["mediaType"] = json!(m.to_ascii_lowercase());
        }
        x["uri"] = json!(uri);
        if let Some(ctx) = contexts_of(line) {
            x["contexts"] = ctx;
        }
        if let Some(n) = line.param("PREF").and_then(|p| p.parse::<u64>().ok()).filter(|n| (1..=100).contains(n)).or_else(|| types_of(line).iter().any(|t| t == "pref").then_some(1)) {
            x["pref"] = json!(n);
        }
    }
    if let Some(n) = line.param("INDEX").and_then(|n| n.parse::<u64>().ok()).filter(|n| *n > 0 && listed(s.key)) {
        x["listAs"] = json!(n);
    }
    if let Some(l) = label_of(c, line) {
        x["label"] = json!(l);
    }
    Some(x)
}

/// Sections whose entries have an order of their own (INDEX).
fn listed(key: &str) -> bool {
    matches!(key, "directories" | "personalInfo")
}

/// Read the further properties from a card's lines (its main language's).
pub(super) fn read(c: &Comp, o: &mut Map<String, Value>, places: &mut Places) {
    for s in &SECTIONS {
        let lines: Vec<(usize, &str, &str, &Prop, Value)> = s
            .lines
            .iter()
            .flat_map(|(name, kind, _)| c.props_named(name).filter_map(move |l| Some((*name, *kind, l, section_entry(c, s, name, kind, l)?))).enumerate().map(|(i, (n, k, l, x))| (i, n, k, l, x)))
            .collect();
        let ids = entry_ids(&lines.iter().map(|l| l.3).collect::<Vec<_>>(), |at| {
            let (i, name, ..) = lines[at];
            let prefix = s.lines.iter().find(|(n, ..)| *n == name).map_or("x", |(_, _, p)| *p);
            // The one photo, logo or sound most cards have has a bare id.
            if s.key == "media" && i == 0 { prefix.to_string() } else { format!("{prefix}{}", i + 1) }
        });
        let mut m = Map::new();
        for ((.., line, x), id) in lines.into_iter().zip(ids) {
            places.note(c, s.key, &id, line);
            m.insert(id, x);
        }
        if !m.is_empty() {
            o.insert(s.key.into(), Value::Object(m));
        }
    }
    let keywords: Map<String, Value> = c.props_named("CATEGORIES").flat_map(|x| list_values(&x.value)).map(|k| (k, json!(true))).collect();
    if !keywords.is_empty() {
        o.insert("keywords".into(), Value::Object(keywords));
    }
    let mut related = Map::new();
    for x in c.props_named("RELATED") {
        let to = unescape(&x.value).trim().to_string();
        if to.is_empty() {
            continue;
        }
        places.note(c, "relatedTo", &to, x);
        let r = related.entry(to).or_insert_with(|| json!({"@type": "Relation", "relation": {}}));
        for t in types_of(x) {
            r["relation"][t] = json!(true);
        }
    }
    if !related.is_empty() {
        o.insert("relatedTo".into(), Value::Object(related));
    }
    if let Some(l) = c.prop("LANGUAGE").and_then(|x| language_tag(&x.value)) {
        o.insert("language".into(), json!(l));
    }
    if let Some(id) = c.prop("PRODID").map(|x| unescape(&x.value).trim().to_string()).filter(|v| !v.is_empty()) {
        o.insert("prodId".into(), json!(id));
    }
}

/// Whether a line is read as something JSContact has.
fn is_modelled(x: &Prop) -> bool {
    let name = x.base_name().to_ascii_uppercase();
    if name == "TZ" || name == "GEO" {
        return is_position(x);
    }
    MODELLED.contains(&name.as_str()) || SECTIONS.iter().any(|s| s.lines.iter().any(|(n, ..)| *n == name)) || jsprop_of(x).is_some()
}

/// A line as jCard has it (RFC 7095 3.3).
fn jcard_of(x: &Prop) -> Value {
    let one = Comp { name: "VCARD".into(), props: vec![x.clone()], comps: vec![] };
    super::super::jcal::to_jcard(&one)[1][0].take()
}

/// Read what only one of the formats has.
pub(super) fn read_rest(c: &Comp, o: &mut Map<String, Value>) {
    read_jsprops(c, o);
    let rest: Vec<Value> = c.props.iter().filter(|x| !is_modelled(x)).map(jcard_of).collect();
    if !rest.is_empty() {
        o.insert("vCardProps".into(), Value::Array(rest));
    }
}

// ---- writing

/// Replace a card's `names` lines, leaving other languages' versions
/// (JSContact has none of these properties in several).
fn replace(c: &mut Comp, names: &[&str], lines: Vec<Prop>) {
    let mut variant = variant_flags(c).into_iter();
    c.props.retain(|x| variant.next() == Some(true) || !names.iter().any(|n| x.is(n)));
    c.props.extend(lines);
}

/// Write the further properties `o` has onto a card.
pub(super) fn write(c: &mut Comp, was: Option<&Was>, v4: bool, o: &Map<String, Value>, labels: &Labeller, mut unsaid: Unsaid) -> Result<(), String> {
    for s in &SECTIONS {
        let Some(m) = o.get(s.key) else { continue };
        let mut lines = vec![];
        for (id, x) in m.as_object().into_iter().flatten() {
            let Some((line, known)) = section_line(s, x, v4) else {
                if !x.is_null() {
                    unsaid.entry(s.key, id, x);
                }
                continue;
            };
            let same = was.and_then(|w| w.kept(s.key, id, x)).and_then(|l| l.into_iter().next());
            let kept = same.is_some();
            let line = unsaid.tagged(same.unwrap_or(line), s.key, id, x, &known);
            if kept {
                labels.keep(&line);
                lines.push(line);
            } else {
                lines.extend(labels.label(line, x));
            }
        }
        let (own, rest): (Vec<Prop>, Vec<Prop>) = lines.into_iter().partition(|l| !l.is("X-ABLABEL"));
        replace(c, &s.lines.iter().map(|(n, ..)| *n).collect::<Vec<_>>(), own);
        c.props.extend(rest);
    }
    if let Some(k) = o.get("keywords") {
        let words: Vec<String> = true_keys(k).iter().map(|k| escape(k.trim())).filter(|k| !k.is_empty()).collect();
        replace(c, &["CATEGORIES"], if words.is_empty() { vec![] } else { vec![p("CATEGORIES", words.join(","))] });
    }
    if let Some(r) = o.get("relatedTo") {
        let mut lines = vec![];
        for (to, x) in r.as_object().into_iter().flatten().filter(|(to, x)| !to.trim().is_empty() && !x.is_null()) {
            if let Some(same) = was.and_then(|w| w.kept("relatedTo", to, x)) {
                lines.extend(same);
                continue;
            }
            let types: Vec<String> = true_keys(&x["relation"]).into_iter().filter(|t| valid_token(t)).collect();
            let mut params = vec![];
            if !types.is_empty() {
                params.push(("TYPE".to_string(), types.join(",")));
            }
            let uri = is_uri(to) && clean(to).is_some();
            if !uri {
                params.push(("VALUE".into(), "text".into()));
            }
            lines.push(Prop { name: "RELATED".into(), params, value: if uri { to.trim().into() } else { escape(to) } });
            unsaid.fields(&["relatedTo", to], x, &["relation"]);
        }
        replace(c, &["RELATED"], lines);
    }
    if let Some(l) = o.get("language") {
        replace(c, &["LANGUAGE"], l.as_str().and_then(language_tag).map(|l| p("LANGUAGE", l)).into_iter().collect());
    }
    if let Some(id) = o.get("prodId") {
        replace(c, &["PRODID"], id.as_str().filter(|v| !v.trim().is_empty()).map(|v| p("PRODID", escape(v))).into_iter().collect());
    }
    if let Some(v) = o.get("vCardProps") {
        write_vcard_props(c, v)?;
    }
    for (k, v) in o.iter().filter(|(k, v)| !known_key(k) && !v.is_null()) {
        unsaid.push(&[k], v);
    }
    unsaid.write(c, o)
}

/// The line of a section's entry, and the fields it says. None: it has no
/// line (a kind vCard doesn't have, or no value).
fn section_line(s: &Section, x: &Value, v4: bool) -> Option<(Prop, Vec<&'static str>)> {
    let kind = x["kind"].as_str().unwrap_or("");
    let (name, ..) = s.lines.iter().find(|(_, k, _)| *k == kind || k.is_empty())?;
    let mut known = vec!["kind", "label"];
    if s.lines[0].1.is_empty() {
        known.retain(|k| *k != "kind");
    }
    let mut line = if s.key == "personalInfo" {
        known.extend(["value", "level"]);
        let value = x["value"].as_str().map(str::trim).filter(|v| !v.is_empty())?;
        let mut line = p(name, escape(value));
        if let Some(l) = x["level"].as_str().filter(|l| matches!(*l, "low" | "medium" | "high")) {
            let l = LEVELS.iter().find(|(_, j)| *name == "EXPERTISE" && *j == l).map_or(l, |(v, _)| *v);
            line.params.push(("LEVEL".into(), l.into()));
        }
        line
    } else {
        known.extend(["uri", "mediaType", "contexts", "pref"]);
        let uri = x["uri"].as_str().and_then(clean)?;
        let mut line = resource_line(name, &uri, x["mediaType"].as_str(), v4);
        line.params.extend(type_param(x));
        line.params.extend(pref_param(x));
        line
    };
    if listed(s.key) {
        known.push("listAs");
        if let Some(n) = x["listAs"].as_u64().filter(|n| *n > 0) {
            line.params.push(("INDEX".into(), n.to_string()));
        }
    }
    Some((line, known))
}

/// Make the lines JSContact has no property for those `v` lists; one
/// that's the same stays as it is.
fn write_vcard_props(c: &mut Comp, v: &Value) -> Result<(), String> {
    let listed: Vec<&Value> = v.as_array().into_iter().flatten().collect();
    // How many of each there are to be.
    let mut want: HashMap<String, usize> = HashMap::new();
    for w in &listed {
        *want.entry(w.to_string()).or_default() += 1;
    }
    let mut have = want.clone();
    have.values_mut().for_each(|n| *n = 0);
    c.props.retain(|x| {
        if is_modelled(x) {
            return true;
        }
        let j = jcard_of(x).to_string();
        let stays = have.get(&j).is_some_and(|n| *n < want[&j]);
        if stays {
            *have.entry(j).or_default() += 1;
        }
        stays
    });
    for w in listed {
        if let Some(n) = have.get_mut(&w.to_string()).filter(|n| **n > 0) {
            *n -= 1;
            continue;
        }
        let bad = || "vCardProps has an entry that isn't a jCard property".to_string();
        let parsed = super::super::jcal::from_jcard(&json!(["vcard", [w], []]).to_string()).map_err(|_| bad())?;
        let line = parsed.props.into_iter().next().ok_or_else(bad)?;
        // One line, whatever the type of the value.
        let token = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
        if !token(line.base_name()) || line.value.contains(['\r', '\n']) || line.params.iter().any(|(k, v)| !token(k) || v.contains(['\r', '\n'])) {
            return Err(bad());
        }
        // Said by the card itself.
        if ["BEGIN", "END", "VERSION", "UID", "REV", "FN", "N", "JSPROP"].iter().any(|n| line.is(n)) {
            continue;
        }
        c.props.push(line);
    }
    Ok(())
}

// ---- positions and zones of their own

/// A position (GEO) as a `geo:` URI: 3.0 has `lat;lon`.
fn position_of(x: &Prop) -> Option<String> {
    let v = unescape(x.value.trim());
    if v.get(..4).is_some_and(|s| s.eq_ignore_ascii_case("geo:")) {
        return clean(&v);
    }
    geo_uri(&x.value)
}

/// A time zone (TZ) by name; an offset of whole hours is one of tzdata's
/// (2.8.2: `Etc/GMT` names have the other sign).
fn zone_of(x: &Prop) -> Option<String> {
    let v = clean(&unescape(&x.value))?;
    let Some(rest) = v.strip_prefix(['+', '-']) else { return (!is_uri(&v)).then_some(v) };
    let digits: String = rest.chars().filter(|c| *c != ':').collect();
    let hours: u32 = digits.get(..2)?.parse().ok()?;
    if !digits.bytes().all(|b| b.is_ascii_digit()) || !matches!(&digits[2..], "" | "00") || hours > if v.starts_with('+') { 14 } else { 12 } {
        return None;
    }
    Some(match hours {
        0 => "Etc/UTC".into(),
        h => format!("Etc/GMT{}{h}", if v.starts_with('+') { '-' } else { '+' }),
    })
}

/// Whether a line is a position or time zone `positions` reads.
pub(super) fn is_position(x: &Prop) -> bool {
    (x.is("GEO") && position_of(x).is_some()) || (x.is("TZ") && zone_of(x).is_some())
}

/// The addresses GEO and TZ lines are on their own: the first of each
/// together, and so on.
pub(super) fn positions(c: &Comp) -> Vec<(Value, Vec<&Prop>)> {
    let mut geo = c.props_named("GEO").filter_map(|x| Some((position_of(x)?, x)));
    let mut zones = c.props_named("TZ").filter_map(|x| Some((zone_of(x)?, x)));
    let mut out = vec![];
    loop {
        let (g, z) = (geo.next(), zones.next());
        if g.is_none() && z.is_none() {
            return out;
        }
        let mut x = json!({"@type": "Address"});
        let mut lines = vec![];
        if let Some((uri, line)) = g {
            x["coordinates"] = json!(uri);
            lines.push(line);
        }
        if let Some((zone, line)) = z {
            x["timeZone"] = json!(zone);
            lines.push(line);
        }
        out.push((x, lines));
    }
}

/// The GEO and TZ lines of an address that says only those.
pub(super) fn position_lines(x: &Value, v4: bool) -> Vec<Prop> {
    let geo = x["coordinates"].as_str().and_then(clean).filter(|g| g.starts_with("geo:")).and_then(|g| if v4 { Some(p("GEO", g)) } else { geo_value(&g).map(|v| p("GEO", v)) });
    let zone = x["timeZone"].as_str().and_then(clean).map(|z| {
        let line = p("TZ", escape(&z));
        if v4 { line } else { with_param(&line, "VALUE", Some("text")) }
    });
    geo.into_iter().chain(zone).collect()
}

#[cfg(test)]
#[path = "card_fields_tests.rs"]
mod card_fields_tests;
