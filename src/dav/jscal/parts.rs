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
//! line as it was, or put it on another card. So the parts are read only
//! while putting them together gives the very text N or ADR has.
use super::comps::{in_fields, is_separator, list_text, ordered, repeated, with_order, Of, ADR_3_KINDS, STREET};
use super::*;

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

/// The lines with the parts of a card's N or ADR lines, by what they make.
pub(super) struct Parts<'a> {
    /// Those paired with a line by X-ALTID.
    paired: HashMap<(&'a str, Vec<String>), &'a Prop>,
    /// The others (an app may keep our line and drop ADR's parameter); None
    /// where two say different things.
    loose: HashMap<Vec<String>, Option<&'a Prop>>,
}

impl<'a> Parts<'a> {
    /// The parts of the lines `main` of `c`, which are in lines called `name`.
    pub(super) fn of(c: &'a Comp, name: &str, main: &[&'a Prop]) -> Parts<'a> {
        let mut out = Parts { paired: HashMap::new(), loose: HashMap::new() };
        let mut lines = c.props.iter().filter(|x| x.is(name)).peekable();
        if lines.peek().is_none() {
            return out;
        }
        let ids: HashSet<&str> = main.iter().filter_map(|m| m.param("X-ALTID")).collect();
        for line in lines {
            let Some(made) = put_together(line) else { continue };
            match line.param("X-ALTID").filter(|id| ids.contains(id)) {
                Some(id) => {
                    out.paired.entry((id, made)).or_insert(line);
                }
                None => {
                    let same = |l: &Prop| l.value == line.value && l.params == line.params;
                    out.loose.entry(made).and_modify(|l| *l = l.filter(|l| same(l))).or_insert(Some(line));
                }
            }
        }
        out
    }

    /// The parts of `main`, where they're still what it says.
    pub(super) fn get(&self, main: &Prop) -> Option<&'a Prop> {
        if self.paired.is_empty() && self.loose.is_empty() {
            return None;
        }
        let key = (main.param("X-ALTID").unwrap_or(""), trimmed(value_fields(&main.value)));
        self.paired.get(&key).copied().or_else(|| self.loose.get(&key.1).copied().flatten())
    }
}

/// Takes off the lines whose N or ADR another app changed or removed.
pub(super) fn drop_stale(c: &mut Comp) {
    if !c.props.iter().any(is_parts) {
        return;
    }
    let mut live: HashSet<*const Prop> = HashSet::new();
    for (of, name) in [("N", N), ("ADR", ADR)] {
        let main: Vec<&Prop> = c.props_named(of).filter(|x| !is_phonetic(x)).collect();
        let parts = Parts::of(c, name, &main);
        live.extend(main.iter().filter_map(|m| parts.get(m)).map(std::ptr::from_ref));
    }
    let mut keep = c.props.iter().map(|x| !is_parts(x) || live.contains(&std::ptr::from_ref(x))).collect::<Vec<_>>().into_iter();
    c.props.retain(|_| keep.next().unwrap_or(true));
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
