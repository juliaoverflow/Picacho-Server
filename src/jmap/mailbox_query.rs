//! Mailbox/query and Mailbox/queryChanges results (RFC 8621 §2.3, §2.4):
//! filter conditions and operators, the `sortOrder` and `name`
//! comparators, `filterAsTree` and `sortAsTree`.
//!
//! RFC 8621 gives Mailbox/queryChanges no `filterAsTree` or `sortAsTree`
//! arguments, so the query state remembers them: `<state>` for a flat
//! query, `<state>t`, `<state>f` or `<state>tf` for a tree-shaped one.
use super::MethodError;
use crate::db::Mailbox;
use serde_json::Value;
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};

/// Nesting allowed in a filter's operators.
const MAX_FILTER_DEPTH: usize = 16;
/// Conditions allowed in one filter, operators included.
const MAX_FILTER_NODES: usize = 256;
/// Comparators allowed in one sort.
const MAX_COMPARATORS: usize = 8;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct TreeFlags {
    pub sort: bool,
    pub filter: bool,
}

impl TreeFlags {
    /// The flags a Mailbox/query asks for.
    pub fn from_args(args: &Value) -> Result<Self, MethodError> {
        Self::default().overridden_by(args)
    }

    /// These flags, with any the arguments name replacing them.
    pub fn overridden_by(self, args: &Value) -> Result<Self, MethodError> {
        let flag = |k: &str, dflt: bool| match args.get(k) {
            None | Some(Value::Null) => Ok(dflt),
            Some(Value::Bool(b)) => Ok(*b),
            Some(_) => Err(MethodError::invalid(format!("{k} must be a boolean"))),
        };
        Ok(TreeFlags { sort: flag("sortAsTree", self.sort)?, filter: flag("filterAsTree", self.filter)? })
    }
}

/// The query state for the account's JMAP state and the query's flags.
pub(super) fn query_state(state: i64, flags: TreeFlags) -> String {
    format!("{state}{}{}", if flags.sort { "t" } else { "" }, if flags.filter { "f" } else { "" })
}

/// A query state back into the JMAP state and the flags; `None` for one
/// this server didn't give.
pub(super) fn parse_query_state(s: &str) -> Option<(i64, TreeFlags)> {
    let digits = s.bytes().take_while(u8::is_ascii_digit).count();
    if digits == 0 || digits > 19 {
        return None;
    }
    let (n, rest) = s.split_at(digits);
    let flags = match rest {
        "" => TreeFlags::default(),
        "t" => TreeFlags { sort: true, filter: false },
        "f" => TreeFlags { sort: false, filter: true },
        "tf" => TreeFlags { sort: true, filter: true },
        _ => return None,
    };
    Some((n.parse().ok()?, flags))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Property {
    SortOrder,
    Name,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Comparator {
    property: Property,
    ascending: bool,
}

/// A parsed Mailbox/query: its filter (checked), sort and tree flags.
pub(super) struct Query<'a> {
    filter: Option<&'a Value>,
    sort: Vec<Comparator>,
    pub flags: TreeFlags,
}

impl<'a> Query<'a> {
    /// Reads `filter` and `sort` from the arguments; `flags` come from the
    /// caller (Mailbox/queryChanges also reads them from the query state).
    pub fn parse(args: &'a Value, flags: TreeFlags) -> Result<Self, MethodError> {
        let filter = match args.get("filter") {
            None | Some(Value::Null) => None,
            Some(f) => {
                let mut nodes = 0;
                check_filter(f, 0, &mut nodes)?;
                Some(f)
            }
        };
        let sort = match args.get("sort") {
            None | Some(Value::Null) => vec![],
            Some(Value::Array(a)) => {
                if a.len() > MAX_COMPARATORS {
                    return Err(MethodError("unsupportedSort", "Too many sort comparators.".into()));
                }
                a.iter().map(comparator).collect::<Result<_, _>>()?
            }
            Some(_) => return Err(MethodError::invalid("sort must be an array or null")),
        };
        Ok(Query { filter, sort, flags })
    }
}

fn comparator(c: &Value) -> Result<Comparator, MethodError> {
    let o = c.as_object().ok_or_else(|| MethodError::invalid("Each sort comparator must be an object"))?;
    let property = match o.get("property").and_then(|v| v.as_str()) {
        Some("sortOrder") => Property::SortOrder,
        Some("name") => Property::Name,
        Some(p) => return Err(MethodError("unsupportedSort", format!("Mailboxes can't be sorted by {p}."))),
        None => return Err(MethodError::invalid("A sort comparator needs a property")),
    };
    let ascending = match o.get("isAscending") {
        None | Some(Value::Null) => true,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err(MethodError::invalid("isAscending must be a boolean")),
    };
    Ok(Comparator { property, ascending })
}

fn check_filter(f: &Value, depth: usize, nodes: &mut usize) -> Result<(), MethodError> {
    *nodes += 1;
    if depth > MAX_FILTER_DEPTH || *nodes > MAX_FILTER_NODES {
        return Err(MethodError("unsupportedFilter", "The filter is nested too deeply or has too many conditions.".into()));
    }
    let o = f.as_object().ok_or_else(|| MethodError::invalid("filter must be an object"))?;
    if let Some(op) = o.get("operator") {
        if !matches!(op.as_str(), Some("AND" | "OR" | "NOT")) {
            return Err(MethodError("unsupportedFilter", "operator must be AND, OR or NOT.".into()));
        }
        if o.keys().any(|k| k != "operator" && k != "conditions") {
            return Err(MethodError::invalid("A filter operator has only operator and conditions"));
        }
        let conds = o.get("conditions").and_then(|v| v.as_array()).ok_or_else(|| MethodError::invalid("conditions must be an array"))?;
        for c in conds {
            check_filter(c, depth + 1, nodes)?;
        }
        return Ok(());
    }
    for (k, v) in o {
        let ok = match k.as_str() {
            "parentId" | "role" => v.is_string() || v.is_null(),
            "hasAnyRole" | "isSubscribed" => v.is_boolean(),
            "name" => v.is_string(),
            _ => return Err(MethodError("unsupportedFilter", format!("Mailboxes can't be filtered by {k}."))),
        };
        if !ok {
            return Err(MethodError::invalid(format!("Filter property {k} has the wrong type")));
        }
    }
    Ok(())
}

/// The mailboxes of an account with their tree: each one's parent (the
/// mailbox named by its name up to the last `/`, as `parentId` reports).
pub(super) struct Tree<'a> {
    all: &'a [Mailbox],
    parent: Vec<Option<usize>>,
}

impl<'a> Tree<'a> {
    pub fn new(all: &'a [Mailbox]) -> Self {
        let by_name: HashMap<&str, usize> = all.iter().enumerate().map(|(i, m)| (m.name.as_str(), i)).collect();
        let parent = all.iter().map(|m| super::mail::parent_name(&m.name).and_then(|p| by_name.get(p).copied())).collect();
        Tree { all, parent }
    }

    /// Indexes of `i`'s ancestors, nearest first.
    fn ancestors(&self, i: usize) -> impl Iterator<Item = usize> + '_ {
        // A parent's name is a strict prefix of its child's: no cycles.
        std::iter::successors(self.parent[i], move |&p| self.parent[p])
    }

    /// Ids of every mailbox inside one of `ids`, at any depth.
    pub fn descendants(&self, ids: &HashSet<i64>) -> Vec<i64> {
        (0..self.all.len()).filter(|&i| self.ancestors(i).any(|a| ids.contains(&self.all[a].id))).map(|i| self.all[i].id).collect()
    }
}

/// The ids a query returns, in order.
pub(super) fn run(tree: &Tree, subs: &HashSet<String>, q: &Query, resolve: &dyn Fn(&str) -> String) -> Vec<i64> {
    let all = tree.all;
    let matched: Vec<bool> = (0..all.len()).map(|i| q.filter.is_none_or(|f| matches(tree, i, subs, f, resolve))).collect();
    let mut list: Vec<usize> = (0..all.len()).filter(|&i| matched[i] && (!q.flags.filter || tree.ancestors(i).all(|a| matched[a]))).collect();
    // What the comparators read, worked out once per mailbox.
    let keys: Vec<(i64, String)> = all.iter().map(|m| (super::mail::sort_order(m), super::mail::display_name(m).to_lowercase())).collect();
    let cmp = |a: usize, b: usize| -> Ordering {
        let sort = if q.sort.is_empty() {
            // Unsorted queries: role order, then name.
            keys[a].cmp(&keys[b])
        } else {
            q.sort.iter().fold(Ordering::Equal, |o, c| {
                o.then_with(|| {
                    let o = match c.property {
                        Property::SortOrder => keys[a].0.cmp(&keys[b].0),
                        Property::Name => keys[a].1.cmp(&keys[b].1),
                    };
                    if c.ascending {
                        o
                    } else {
                        o.reverse()
                    }
                })
            })
        };
        sort.then_with(|| all[a].id.cmp(&all[b].id))
    };
    if q.flags.sort {
        // Each mailbox's path from the top of the tree: an ancestor's path
        // starts the path of what's inside it, so comes first, and other
        // pairs are compared by their ancestors that share a parent.
        let paths: HashMap<usize, Vec<usize>> = list
            .iter()
            .map(|&i| {
                let mut p: Vec<usize> = tree.ancestors(i).collect();
                p.reverse();
                p.push(i);
                (i, p)
            })
            .collect();
        list.sort_by(|a, b| {
            let (pa, pb) = (&paths[a], &paths[b]);
            pa.iter().zip(pb.iter()).map(|(&x, &y)| if x == y { Ordering::Equal } else { cmp(x, y) }).find(|o| o.is_ne()).unwrap_or_else(|| pa.len().cmp(&pb.len()))
        });
    } else {
        list.sort_by(|&a, &b| cmp(a, b));
    }
    list.into_iter().map(|i| all[i].id).collect()
}

fn matches(tree: &Tree, i: usize, subs: &HashSet<String>, f: &Value, resolve: &dyn Fn(&str) -> String) -> bool {
    let m = &tree.all[i];
    if let Some(op) = f.get("operator").and_then(|v| v.as_str()) {
        let mut conds = f.get("conditions").and_then(|v| v.as_array()).into_iter().flatten();
        return match op {
            "AND" => conds.all(|c| matches(tree, i, subs, c, resolve)),
            "OR" => conds.any(|c| matches(tree, i, subs, c, resolve)),
            _ => !conds.any(|c| matches(tree, i, subs, c, resolve)),
        };
    }
    if let Some(p) = f.get("parentId") {
        let want = p.as_str().map(resolve);
        let have = tree.parent[i].map(|p| format!("m{}", tree.all[p].id));
        if have != want {
            return false;
        }
    }
    if let Some(r) = f.get("role") {
        if super::mail::role_of(m) != r.as_str() {
            return false;
        }
    }
    if let Some(h) = f.get("hasAnyRole").and_then(|v| v.as_bool()) {
        if super::mail::role_of(m).is_some() != h {
            return false;
        }
    }
    if let Some(s) = f.get("isSubscribed").and_then(|v| v.as_bool()) {
        if subs.contains(&m.name) != s {
            return false;
        }
    }
    if let Some(n) = f.get("name").and_then(|v| v.as_str()) {
        let full = crate::imap::utf7::decode(&m.name).unwrap_or_else(|| m.name.clone());
        if !full.to_lowercase().contains(&n.to_lowercase()) {
            return false;
        }
    }
    true
}

#[cfg(test)]
#[path = "mailbox_query_tests.rs"]
mod mailbox_query_tests;
