//! The order of a name's or an address's components and the separators
//! between them (RFC 9553 `isOrdered`, `defaultSeparator` and `separator`
//! components), as the JSCOMPS parameter of N and ADR (RFC 9555 3.3.1):
//! `N;JSCOMPS=";1;0":Doe;Jane;;;` is "Jane Doe".
//!
//! vCard 3.0 has no such parameter, so there it's X-JSCOMPS, as with the
//! other parameters 3.0 lacks, on N and ADR or on the lines with what
//! those have no fields for (src/dav/jscal/parts.rs). Where another app changed the value so that
//! the order no longer fits it, the parameter means nothing.
use super::*;

/// N's components by position (RFC 6350 6.2.2, then RFC 9554 2.1) and
/// their JSContact kinds.
const N_KINDS: [&str; 7] = ["surname", "given", "given2", "title", "credential", "surname2", "generation"];
/// The address components vCard 3.0's ADR has fields for.
pub(super) const ADR_3_KINDS: [&str; 6] = ["postOfficeBox", "name", "locality", "region", "postcode", "country"];
/// The new street fields, in the order the old street field has them.
pub(super) const STREET: [usize; 11] = [10, 11, 12, 13, 7, 8, 9, 14, 15, 16, 17];

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Of {
    Name,
    Address,
}

enum Entry {
    /// A field of the value, and one of the field's values.
    At(usize, usize),
    Separator(String),
}

pub(super) struct Order {
    separator: Option<String>,
    entries: Vec<Entry>,
}

/// A structured value's fields, each a list of values.
type Fields = Vec<Vec<String>>;

pub(super) fn field_lists(v: &str) -> Fields {
    split_escaped(v, ';').into_iter().map(|f| split_escaped(f, ',').into_iter().map(|x| unescape(x).trim().to_string()).collect()).collect()
}

/// Which values of `field` are there again only for older apps: those that
/// `newer` has, once for each time it does (RFC 9555 2.5.5). Second surnames
/// come after the first ones (`last`), generations before the credentials.
pub(super) fn repeated(field: &[String], newer: &[String], last: bool) -> Vec<bool> {
    let mut left: HashMap<&str, usize> = HashMap::new();
    for v in newer.iter().filter(|v| !v.is_empty()) {
        *left.entry(v).or_default() += 1;
    }
    let mut out = vec![false; field.len()];
    let mut mark = |i: usize| {
        if let Some(n) = left.get_mut(field[i].as_str()).filter(|n| **n > 0) {
            *n -= 1;
            out[i] = true;
        }
    };
    if last { (0..field.len()).rev().for_each(&mut mark) } else { (0..field.len()).for_each(&mut mark) }
    out
}

/// How many components a value has (RFC 9555 3.3.1).
fn count(fields: &[Vec<String>], of: Of) -> usize {
    let own = |f: &[String]| f.iter().filter(|v| !v.is_empty()).count();
    let all: usize = fields.iter().map(|f| own(f)).sum();
    let field = |i: usize| fields.get(i).map(Vec::as_slice).unwrap_or_default();
    match of {
        Of::Name => all - [(0, 5, true), (4, 6, false)].iter().map(|&(old, new, last)| repeated(field(old), field(new), last).iter().filter(|r| **r).count()).sum::<usize>(),
        Of::Address if in_parts(fields) => all - own(field(2)),
        Of::Address => all,
    }
}

/// Whether an address has any of RFC 9554's fields: its street is then
/// there for older apps only.
fn in_parts(fields: &[Vec<String>]) -> bool {
    fields.iter().skip(7).flatten().any(|v| !v.is_empty())
}

impl Order {
    /// The order a line gives its components; None when it gives none, or
    /// one that doesn't fit its value.
    pub(super) fn of(line: &Prop, of: Of) -> Option<Order> {
        let order = Order::parse(line.param("JSCOMPS").or(line.param("X-JSCOMPS"))?)?;
        let fields = field_lists(&line.value);
        let skipped = of == Of::Address && in_parts(&fields);
        let mut seen: HashSet<(usize, usize)> = HashSet::new();
        for e in &order.entries {
            if let Entry::At(i, j) = *e {
                let there = fields.get(i).and_then(|f| f.get(j)).is_some_and(|v| !v.is_empty());
                if !there || kind_at(of, i).is_none() || (skipped && i == 2) || !seen.insert((i, j)) {
                    return None;
                }
            }
        }
        (!seen.is_empty() && seen.len() == count(&fields, of)).then_some(order)
    }

    fn parse(param: &str) -> Option<Order> {
        let text = param_untext(param);
        let mut entries = split_escaped(&text, ';').into_iter();
        let separator = match entries.next()? {
            "" => None,
            e => Some(unescape(e.strip_prefix("s,")?)),
        };
        let index = |v: &str| v.bytes().all(|b| b.is_ascii_digit()).then(|| v.parse::<usize>().ok()).flatten();
        let entries = entries
            .map(|e| match e.strip_prefix("s,") {
                Some(s) => Some(Entry::Separator(unescape(s))),
                None => {
                    let (i, j) = e.split_once(',').unwrap_or((e, "0"));
                    Some(Entry::At(index(i)?, index(j)?))
                }
            })
            .collect::<Option<_>>()?;
        Some(Order { separator, entries })
    }

    fn param(&self, v4: bool) -> (String, String) {
        let separator = |s: &str| format!("s,{}", escape(s));
        let entries = self.entries.iter().map(|e| match e {
            Entry::At(i, 0) => i.to_string(),
            Entry::At(i, j) => format!("{i},{j}"),
            Entry::Separator(s) => separator(s),
        });
        let text = std::iter::once(self.separator.as_deref().map(separator).unwrap_or_default()).chain(entries).collect::<Vec<_>>().join(";");
        (if v4 { "JSCOMPS" } else { "X-JSCOMPS" }.into(), param_text(&text))
    }

    /// Put the components of a line in `x` as it orders them, with the
    /// pronunciations at the same places in `phonetic`'s value.
    pub(super) fn read(self, line: &Prop, phonetic: Option<&str>, of: Of, x: &mut Value) {
        let (fields, said) = (field_lists(&line.value), phonetic.map(field_lists).unwrap_or_default());
        let components = self.entries.into_iter().filter_map(|e| match e {
            Entry::Separator(s) => Some(json!({"kind": "separator", "value": s})),
            Entry::At(i, j) => {
                let mut c = json!({"kind": kind_at(of, i)?, "value": fields.get(i)?.get(j)?});
                if let Some(p) = said.get(i).and_then(|f| f.get(j)).filter(|p| !p.is_empty()) {
                    c["phonetic"] = json!(p);
                }
                Some(c)
            }
        });
        x["components"] = Value::Array(one_separator(components));
        x["isOrdered"] = json!(true);
        if let Some(s) = self.separator {
            x["defaultSeparator"] = json!(s);
        }
    }
}

fn kind_at(of: Of, i: usize) -> Option<&'static str> {
    match of {
        Of::Name => N_KINDS.get(i),
        Of::Address => ADR_KINDS.get(i),
    }
    .copied()
}

pub(super) fn is_separator(c: &Value) -> bool {
    c["kind"] == "separator"
}

/// RFC 9553 2.2.1.2: separators that follow each other are one.
fn one_separator(components: impl Iterator<Item = Value>) -> Vec<Value> {
    let mut out: Vec<Value> = vec![];
    for c in components {
        match out.last_mut() {
            Some(last) if is_separator(last) && is_separator(&c) => {
                last["value"] = json!(format!("{}{}", last["value"].as_str().unwrap_or(""), c["value"].as_str().unwrap_or("")));
            }
            _ => out.push(c),
        }
    }
    out
}

/// The components of a Name or an Address in order, where it has one and
/// each can be written.
pub(super) fn ordered(x: &Value) -> Option<Vec<Value>> {
    let c = x["components"].as_array().filter(|_| x["isOrdered"] == true)?;
    c.iter().all(|c| c["value"].as_str().is_some_and(|v| is_separator(c) || !v.trim().is_empty())).then(|| one_separator(c.iter().cloned()))
}

/// The order of `components`, each at the place `at` gives it.
fn order_of(x: &Value, components: &[Value], mut at: impl FnMut(&Value) -> Option<(usize, usize)>) -> Option<Order> {
    let entries = components
        .iter()
        .map(|c| if is_separator(c) { Some(Entry::Separator(c["value"].as_str()?.into())) } else { at(c).map(|(i, j)| Entry::At(i, j)) })
        .collect::<Option<_>>()?;
    Some(Order { separator: x["defaultSeparator"].as_str().map(String::from), entries })
}

/// `line` with its order, if that reads back.
pub(super) fn with_order(line: &Prop, order: &Order, of: Of, v4: bool) -> Option<Prop> {
    let mut line = line.clone();
    line.params.push(order.param(v4));
    Order::of(&line, of).is_some().then_some(line)
}

/// N's line for Name `x` with the order it says; `line` as it is where it
/// says none.
pub(super) fn order_name(line: Prop, x: &Value, v4: bool) -> Prop {
    let Some(components) = ordered(x) else { return line };
    let of_kind = |k: &str| components.iter().filter(|c| c["kind"] == k).count();
    // Older cards have second surnames after the first, and generations
    // before credentials.
    let new_fields = field_lists(&line.value).len() > 5;
    let (surnames, generations) = (of_kind("surname"), of_kind("generation"));
    let mut next: HashMap<&'static str, usize> = HashMap::new();
    let order = order_of(x, &components, |c| {
        let i = N_KINDS.iter().position(|k| c["kind"] == *k)?;
        let n = next.entry(N_KINDS[i]).or_default();
        let j = *n;
        *n += 1;
        Some(match N_KINDS[i] {
            "surname2" if !new_fields => (0, surnames + j),
            "generation" if !new_fields => (4, j),
            "credential" => (4, generations + j),
            _ => (i, j),
        })
    });
    order.and_then(|o| with_order(&line, &o, Of::Name, v4)).unwrap_or(line)
}

/// Whether only vCard 4.0 can say an address's order: its components are
/// ones vCard 3.0 has no fields for.
pub(super) fn needs_vcard4(x: &Value) -> bool {
    ordered(x).is_some_and(|c| c.iter().any(|c| !is_separator(c) && !c["kind"].as_str().is_some_and(|k| ADR_3_KINDS.contains(&k))))
}

/// The first `n` of an address's fields with `components` in them, how
/// they're said at the same places, and their order.
pub(super) fn in_fields(x: &Value, components: &[Value], n: usize) -> Option<(Fields, Fields, Order)> {
    let mut values: Fields = vec![vec![]; n];
    let mut said = values.clone();
    let order = order_of(x, components, |c| {
        let kind = c["kind"].as_str()?;
        // The new fields go before the old ones of the same kind.
        let i = ADR_ORDER.iter().copied().find(|&i| ADR_KINDS[i] == kind && i < values.len())?;
        values[i].push(c["value"].as_str()?.trim().to_string());
        said[i].push(phonetic_text(c).unwrap_or("").to_string());
        Some((i, values[i].len() - 1))
    })?;
    Some((values, said, order))
}

/// A structured value of `fields`, each a list.
pub(super) fn list_text(fields: &[Vec<String>]) -> String {
    let list = |l: &Vec<String>| if l.iter().all(String::is_empty) { String::new() } else { l.iter().map(|v| escape(v)).collect::<Vec<_>>().join(",") };
    fields.iter().map(list).collect::<Vec<_>>().join(";")
}

/// The ADR line's value, the pronunciation's and the order's parameter for
/// an Address with an order. Values of a kind are a list, not one text, so
/// each can be put in its place.
pub(super) fn ordered_address(x: &Value, v4: bool) -> Option<(String, String, (String, String))> {
    let components = ordered(x).filter(|_| v4 || !needs_vcard4(x))?;
    let (mut values, mut said, order) = in_fields(x, &components, if v4 { 18 } else { 7 })?;
    if v4 {
        for f in [&mut values, &mut said] {
            f[2] = vec![STREET.iter().flat_map(|&i| &f[i]).filter(|v| !v.is_empty()).cloned().collect::<Vec<_>>().join(" ")];
        }
    }
    let n = if in_parts(&values) { 18 } else { 7 };
    let text = |f: &[Vec<String>]| list_text(&f[..n]);
    let line = with_order(&p("ADR", text(&values)), &order, Of::Address, v4)?;
    let param = line.params.into_iter().next()?;
    Some((line.value, text(&said), param))
}

/// The text an ordered Name's or Address's components make (RFC 9553
/// 2.2.1.1), with a space where nothing says what goes between.
pub(super) fn ordered_text(x: &Value) -> Option<String> {
    let components = ordered(x)?;
    let default = x["defaultSeparator"].as_str().unwrap_or(" ");
    let mut out = String::new();
    let mut after_value = false;
    for c in &components {
        let v = c["value"].as_str().unwrap_or("");
        if is_separator(c) {
            out.push_str(v);
        } else {
            out.push_str(if after_value { default } else { "" });
            out.push_str(v.trim());
        }
        after_value = !is_separator(c);
    }
    Some(out.trim().to_string()).filter(|t| !t.is_empty())
}

/// Whether two lines give their components in the same order.
pub(super) fn same_order(a: &Prop, b: &Prop) -> bool {
    let order = |x: &Prop| x.param("JSCOMPS").or(x.param("X-JSCOMPS")).map(String::from);
    order(a) == order(b)
}

#[cfg(test)]
#[path = "comps_tests.rs"]
mod comps_tests;
