//! What a name or an address says that vCard 3.0's N and ADR have no fields
//! for (a second surname, a generation, a street number, a floor, a
//! district) on a 3.0 card, which isn't made a 4.0 one: the app it's from
//! may not read those. N and ADR have all of it as text, and a line of our
//! own beside each has the parts, in the fields RFC 9554 2.1 and 2.2 give
//! N and ADR in 4.0:
//!
//! ```text
//! ADR;X-ALTID=1:;;54321 Oak St;Reston;;;
//! X-JSCONTACT-ADR;X-ALTID=1;X-JSCOMPS=";10;11;3":;;;Reston;;;;;;;54321;Oak St;;;;;;
//! ```
//!
//! N and ADR are what counts: another app may change them and leave our
//! line as it was, or put it on another card. So the parts of a field are
//! read only while putting them together gives the very text it has in N or
//! ADR. Where an app leaves our lines out, those still true are kept beside
//! the card (src/dav/card_parts.rs).
use super::comps::{in_fields, is_separator, list_text, ordered, repeated, with_order, Of, ADR_3_KINDS, STREET};
use super::*;
use std::borrow::Cow;

pub(super) const N: &str = "X-JSCONTACT-N";
pub(super) const ADR: &str = "X-JSCONTACT-ADR";

pub(super) fn is_parts(line: &Prop) -> bool {
    line.is(N) || line.is(ADR)
}

fn trimmed(mut fields: Vec<String>) -> Vec<String> {
    while fields.last().is_some_and(String::is_empty) {
        fields.pop();
    }
    fields
}

fn joined(field: Option<&Vec<String>>, with: &str) -> String {
    field.into_iter().flatten().filter(|v| !v.is_empty()).map(String::as_str).collect::<Vec<_>>().join(with)
}

/// The parts of a street in `fields`, as one text.
fn street(fields: &[Vec<String>], with_district: bool) -> String {
    let parts = STREET.into_iter().filter(|i| with_district || !matches!(i, 14 | 15));
    parts.map(|i| joined(fields.get(i), " ")).filter(|v| !v.is_empty()).collect::<Vec<_>>().join(" ")
}

/// The fields vCard 3.0 has for what a line's parts say; None where the
/// line isn't one the server writes.
fn put_together(line: &Prop) -> Option<Vec<String>> {
    let fields = field_lists(&line.value);
    if line.is(N) {
        // RFC 9554 2.1: what the last two have is in the first five too.
        let field = |i: usize| fields.get(i).map(Vec::as_slice).unwrap_or_default();
        let again = |old: usize, new: usize, last: bool| repeated(field(old), field(new), last).iter().filter(|r| **r).count() == field(new).iter().filter(|v| !v.is_empty()).count();
        return (again(0, 5, true) && again(4, 6, false)).then(|| trimmed(value_fields(&line.value).into_iter().take(5).collect()));
    }
    let mut out: Vec<String> = (0..7).map(|i| joined(fields.get(i), " ")).collect();
    // A district is where a city would be, or in the street.
    let no_city = out[3].is_empty();
    if no_city {
        out[3] = [14, 15].iter().map(|&i| joined(fields.get(i), " ")).filter(|v| !v.is_empty()).collect::<Vec<_>>().join(", ");
    }
    out[2] = [&out[2], &street(&fields, !no_city)].into_iter().filter(|v| !v.is_empty()).cloned().collect::<Vec<_>>().join(" ");
    Some(trimmed(out))
}

/// The parts a line has of an N or ADR.
pub(super) struct Found<'a> {
    /// The line on the card.
    pub(super) own: &'a Prop,
    /// What of it N or ADR still says, with what they say instead of the rest.
    pub(super) line: Cow<'a, Prop>,
    /// The fields another app changed.
    changed: Vec<usize>,
}

impl<'a> Found<'a> {
    fn whole(line: &'a Prop) -> Found<'a> {
        Found { own: line, line: Cow::Borrowed(line), changed: vec![] }
    }

    /// How it's said, given a line that may be about what it was before.
    pub(super) fn said<'b>(&self, phonetic: &'b str) -> Cow<'b, str> {
        if self.changed.is_empty() {
            return Cow::Borrowed(phonetic);
        }
        let mut said = field_lists(phonetic);
        for &i in &self.changed {
            if let Some(f) = said.get_mut(i) {
                f.clear();
            }
        }
        Cow::Owned(list_text(&said))
    }
}

/// What `line`, which makes `made`, still says of `main` after another app
/// changed some of its fields: each says something of its own (RFC 2426
/// 3.1.2, 3.2.1), so the parts of one with the same text are as true as
/// before, and the others are what the app wrote. None where no parts 3.0
/// has no fields for are left, or where it can't be told.
fn still_said<'a>(line: &'a Prop, made: &[String], main: &Prop, now: &[String]) -> Option<Found<'a>> {
    let name = line.is(N);
    let (old, all) = if name { (5, 7) } else { (7, 18) };
    if now.len() > old {
        return None;
    }
    let mut fields = field_lists(&line.value);
    fields.resize(all, vec![]);
    let there = |f: &Vec<String>| f.iter().any(|v| !v.is_empty());
    let city = there(&fields[3]);
    let district = !name && (there(&fields[14]) || there(&fields[15]));
    let same = |i: usize| made.get(i).map_or("", String::as_str) == now.get(i).map_or("", String::as_str);
    if city && district && now.get(3).is_none_or(String::is_empty) {
        // The district is in the street as there was a city.
        return None;
    }
    let mut changed: Vec<usize> = vec![];
    for i in (0..old).filter(|&i| !same(i)) {
        let parts: Vec<usize> = match i {
            0 if name => vec![0, 5],
            4 if name => vec![4, 6],
            2 if !name => STREET.into_iter().filter(|n| city || !matches!(n, 14 | 15)).chain([2]).collect(),
            3 if !name && !city => vec![3, 14, 15],
            _ => vec![i],
        };
        parts.iter().for_each(|&n| fields[n].clear());
        changed.extend(parts);
        // Beside parts, field 2 is only the street once more for older apps.
        let at = if !name && i == 2 { 11 } else { i };
        fields[at] = if name { field_lists(&main.value).into_iter().nth(i).unwrap_or_default() } else { now.get(i).cloned().into_iter().collect() };
    }
    // A street name alone is what ADR says too.
    let left = (old..all).any(|i| !changed.contains(&i) && there(&fields[i]) && (name || i != 11 || fields[i].len() > 1));
    left.then(|| {
        let mut merged = p(&line.name, list_text(&fields));
        // The full text was that of the whole address.
        merged.params = line.params.iter().filter(|(k, _)| !k.eq_ignore_ascii_case("X-LABEL")).cloned().collect();
        Found { own: line, line: Cow::Owned(merged), changed }
    })
}

/// A line and what it makes.
type Made<'a> = (&'a Prop, Vec<String>);

/// The one line for a key, and how many are left with it: None where two
/// say different things.
type Only<'a> = (Option<&'a Prop>, usize);

fn count_in<'a, K: std::hash::Hash + Eq>(map: &mut HashMap<K, Only<'a>>, key: K, line: &'a Prop) {
    let same = |l: &&Prop| l.value == line.value && l.params == line.params;
    map.entry(key).and_modify(|(l, n)| (*l, *n) = (l.filter(same), *n + 1)).or_insert((Some(line), 1));
}

/// The parts of a card's N or ADR lines, by the line they're of.
pub(super) struct Parts<'a>(HashMap<*const Prop, Found<'a>>);

impl<'a> Parts<'a> {
    /// The parts of the lines `main` of `c`, which are in lines called
    /// `name`. By X-ALTID and what the lines make; an app may drop ADR's
    /// parameter, so then by what they make alone, where nothing else on
    /// the card could be meant.
    pub(super) fn of(c: &'a Comp, name: &str, main: &[&'a Prop]) -> Parts<'a> {
        let mut out = HashMap::new();
        let lines: Vec<Made> = c.props.iter().filter(|x| x.is(name)).filter_map(|l| Some((l, put_together(l)?))).collect();
        if lines.is_empty() {
            return Parts(out);
        }
        let main: Vec<Made> = main.iter().map(|&m| (m, trimmed(value_fields(&m.value)))).collect();
        let ids: HashSet<&str> = main.iter().filter_map(|(m, _)| m.param("X-ALTID")).collect();
        let id_of = |l: &'a Prop| l.param("X-ALTID").filter(|id| ids.contains(id));

        let mut paired: HashMap<(&str, &[String]), &Prop> = HashMap::new();
        let mut loose: HashMap<&[String], Only> = HashMap::new();
        for (line, made) in &lines {
            match id_of(line) {
                Some(id) => {
                    paired.entry((id, made)).or_insert(line);
                }
                None => count_in(&mut loose, made, line),
            }
        }
        let mut used: HashSet<*const Prop> = HashSet::new();
        for (m, text) in &main {
            if let Some(&line) = m.param("X-ALTID").and_then(|id| paired.get(&(id, text))) {
                used.insert(line);
                out.insert(std::ptr::from_ref(*m), Found::whole(line));
            }
        }
        let mut left: HashMap<&[String], usize> = HashMap::new();
        for (_, text) in main.iter().filter(|(m, _)| !out.contains_key(&std::ptr::from_ref(*m))) {
            *left.entry(text).or_default() += 1;
        }
        let mut taken: HashSet<&[String]> = HashSet::new();
        for (m, text) in &main {
            if out.contains_key(&std::ptr::from_ref(*m)) {
                continue;
            }
            // Fewer lines than addresses with that text: whose they are
            // can't be told.
            if let Some((Some(line), _)) = loose.get(&text[..]).filter(|(_, n)| left.get(&text[..]).is_some_and(|m| m <= n)) {
                taken.insert(text);
                out.insert(std::ptr::from_ref(*m), Found::whole(line));
            }
        }

        // Those another app changed in part, one line for one address: by
        // X-ALTID, else by the street.
        let key = |id: Option<&'a str>, text: &[String]| match id {
            Some(id) => (id, String::new()),
            None => ("", if name == ADR { text.get(2).cloned().unwrap_or_default() } else { String::new() }),
        };
        let mut lines_left: HashMap<(&str, String), Only> = HashMap::new();
        let mut made_by: HashMap<*const Prop, &[String]> = HashMap::new();
        for (line, made) in &lines {
            let id = id_of(line);
            if !used.contains(&std::ptr::from_ref(*line)) && !(id.is_none() && taken.contains(&made[..])) {
                count_in(&mut lines_left, key(id, made), line);
                made_by.insert(*line, made);
            }
        }
        let with_line: HashSet<&str> = lines.iter().filter_map(|(l, _)| id_of(l)).collect();
        let mut main_left: HashMap<(&str, String), Vec<&Made>> = HashMap::new();
        for m in main.iter().filter(|(m, _)| !out.contains_key(&std::ptr::from_ref(*m))) {
            main_left.entry(key(m.0.param("X-ALTID").filter(|id| with_line.contains(id)), &m.1)).or_default().push(m);
        }
        for (key, m) in main_left {
            let (&[(m, now)], Some((Some(line), _))) = (&m[..], lines_left.get(&key)) else { continue };
            // An address without a street is told from others by nothing.
            if name == ADR && key.0.is_empty() && key.1.is_empty() {
                continue;
            }
            let made = made_by.get(&std::ptr::from_ref(*line)).copied().unwrap_or_default();
            if let Some(found) = still_said(line, made, m, now) {
                out.insert(std::ptr::from_ref(*m), found);
            }
        }
        Parts(out)
    }

    /// The parts of `main`, one of those given to `of`.
    pub(super) fn get(&self, main: &Prop) -> Option<&Found<'a>> {
        self.0.get(&std::ptr::from_ref(main))
    }
}

/// Takes off the lines whose N or ADR another app changed or removed, so
/// that none of their parts is true.
pub(super) fn drop_stale(c: &mut Comp) {
    if !c.props.iter().any(is_parts) {
        return;
    }
    let mut live: HashSet<*const Prop> = HashSet::new();
    for (of, name, count) in [("N", N, 1), ("ADR", ADR, usize::MAX)] {
        let main: Vec<&Prop> = c.props_named(of).filter(|x| !is_phonetic(x)).take(count).collect();
        let parts = Parts::of(c, name, &main);
        // Lines saying the same are one another's stand-ins.
        let own: HashSet<(&str, &Vec<(String, String)>)> = parts.0.values().map(|f| (f.own.value.as_str(), &f.own.params)).collect();
        live.extend(c.props_named(name).filter(|l| own.contains(&(l.value.as_str(), &l.params))).map(std::ptr::from_ref));
    }
    let mut keep = c.props.iter().map(|x| !is_parts(x) || live.contains(&std::ptr::from_ref(x))).collect::<Vec<_>>().into_iter();
    c.props.retain(|_| keep.next().unwrap_or(true));
}

/// The lines of `old` that `new`, the same card saved by an app that left
/// them out, doesn't contradict. None where it has any: an app that keeps
/// lines it doesn't know left out what it meant to.
pub(super) fn left_out(old: &Comp, new: &Comp) -> Vec<Prop> {
    let v3 = |c: &Comp| c.prop("VERSION").is_some_and(|v| v.value.trim() == "3.0");
    if !v3(old) || !v3(new) || new.props.iter().any(is_parts) {
        return vec![];
    }
    let only = |c: &Comp| Comp { props: c.props.iter().filter(|x| is_parts(x) || x.is("N") || x.is("ADR")).cloned().collect(), ..Comp::default() };
    let (mut old, mut new) = (only(old), only(new));
    drop_stale(&mut old);
    new.props.extend(old.props.into_iter().filter(is_parts));
    drop_stale(&mut new);
    new.props.retain(is_parts);
    new.props
}

/// An address written in vCard 3.0 with its parts.
pub(super) struct Address {
    /// ADR's value.
    pub(super) value: String,
    /// How it's said: at the same places as in `line`, with the street as
    /// one text too, for when the parts no longer count.
    pub(super) said: String,
    pub(super) line: Prop,
}

/// JSContact address `x` where vCard 3.0 has no fields for some of it.
pub(super) fn address(x: &Value) -> Option<Address> {
    let usable = |c: &&Value| !is_separator(c) && c["value"].as_str().is_some_and(|v| !v.trim().is_empty()) && c["kind"].as_str().is_some_and(|k| ADR_KINDS.contains(&k));
    let known: Vec<Value> = x["components"].as_array()?.iter().filter(usable).cloned().collect();
    if known.iter().all(|c| c["kind"].as_str().is_some_and(|k| ADR_3_KINDS.contains(&k))) {
        return None;
    }
    let line = |values: &[Vec<String>]| p(ADR, list_text(values));
    let in_order = ordered(x).and_then(|c| in_fields(x, &c, 18)).and_then(|(values, said, order)| Some((with_order(&line(&values), &order, Of::Address, false)?, said)));
    let (line, mut said) = match in_order {
        Some(l) => l,
        None => in_fields(x, &known, 18).map(|(values, said, _)| (line(&values), said))?,
    };
    said[2] = vec![street(&said, known.iter().any(|c| c["kind"] == "locality"))];
    let value = put_together(&line)?.iter().map(|f| escape(f)).chain(std::iter::repeat(String::new())).take(7).collect::<Vec<_>>().join(";");
    Some(Address { value, said: list_text(&said), line })
}

/// The components of an address's parts that have no order.
pub(super) fn components(line: &Prop, phonetic: Option<&str>) -> Vec<Value> {
    let (fields, said) = (field_lists(&line.value), phonetic.map(field_lists).unwrap_or_default());
    let mut out = vec![];
    for i in ADR_ORDER {
        for (j, v) in fields.get(i).into_iter().flatten().enumerate().filter(|(_, v)| !v.is_empty()) {
            let mut c = json!({"kind": ADR_KINDS[i], "value": v});
            if let Some(ph) = said.get(i).and_then(|f| f.get(j)).filter(|ph| !ph.is_empty()) {
                c["phonetic"] = json!(ph);
            }
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
#[path = "parts_tests.rs"]
mod parts_tests;
