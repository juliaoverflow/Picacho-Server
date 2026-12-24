//! SORT (RFC 5256, RFC 5957 DISPLAY) and THREAD (ORDEREDSUBJECT, REFERENCES,
//! REFS).
use super::lang::{say, Text};
use super::search::Comparator;
use crate::mime::{EmailAddr, Meta};
use std::collections::HashMap;

pub struct Item {
    pub msn: i64,
    pub uid: i64,
    pub size: i64,
    pub internal: i64,
    pub meta: Meta,
    /// ANNOTATION sort keys (RFC 5257 4.6), one per annotation criterion.
    pub ann: Vec<String>,
}

impl Item {
    /// Sent date, falling back to the internal date.
    fn date(&self) -> i64 {
        self.meta.sent.unwrap_or(self.internal)
    }
    pub fn id(&self, uid: bool) -> i64 {
        if uid {
            self.uid
        } else {
            self.msn
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Crit {
    Arrival,
    Cc,
    Date,
    From,
    Size,
    Subject,
    To,
    DisplayFrom,
    DisplayTo,
    /// The n-th `ANNOTATION entry attribute` of the criteria.
    Annotation(usize),
}

/// Sort criteria (each with whether it's reversed), and the (entry,
/// attribute) of each ANNOTATION criterion.
pub type Criteria = (Vec<(Crit, bool)>, Vec<(String, String)>);

/// Sort criteria, and the (entry, attribute) of each ANNOTATION criterion.
pub fn parse_criteria_ann(atoms: &[String]) -> Result<Criteria, Text> {
    let mut out = vec![];
    let mut anns = vec![];
    let mut reverse = false;
    let mut i = 0;
    while i < atoms.len() {
        let a = &atoms[i];
        i += 1;
        let c = match a.to_ascii_uppercase().as_str() {
            "REVERSE" => {
                if reverse {
                    return Err("REVERSE can't be repeated".into());
                }
                reverse = true;
                continue;
            }
            "ANNOTATION" => {
                let (Some(e), Some(at)) = (atoms.get(i), atoms.get(i + 1)) else { return Err("ANNOTATION needs an entry and an attribute".into()) };
                let at = at.to_ascii_lowercase();
                if !matches!(at.as_str(), "value.priv" | "value.shared") || !e.starts_with('/') {
                    return Err("Invalid ANNOTATION sort key".into());
                }
                i += 2;
                anns.push((e.clone(), at));
                Crit::Annotation(anns.len() - 1)
            }
            _ => parse_criteria_ann_one(a)?.0,
        };
        out.push((c, reverse));
        reverse = false;
    }
    if reverse || out.is_empty() {
        return Err("Invalid sort criteria".into());
    }
    Ok((out, anns))
}

fn parse_criteria_ann_one(a: &str) -> Result<(Crit, ()), Text> {
    parse_criteria(std::slice::from_ref(&a.to_string())).map(|v| (v[0].0, ()))
}

pub fn parse_criteria(atoms: &[String]) -> Result<Vec<(Crit, bool)>, Text> {
    let mut out = vec![];
    let mut reverse = false;
    for a in atoms {
        let c = match a.to_ascii_uppercase().as_str() {
            "REVERSE" => {
                if reverse {
                    return Err("REVERSE can't be repeated".into());
                }
                reverse = true;
                continue;
            }
            "ARRIVAL" => Crit::Arrival,
            "CC" => Crit::Cc,
            "DATE" => Crit::Date,
            "FROM" => Crit::From,
            "SIZE" => Crit::Size,
            "SUBJECT" => Crit::Subject,
            "TO" => Crit::To,
            "DISPLAYFROM" => Crit::DisplayFrom,
            "DISPLAYTO" => Crit::DisplayTo,
            other => return Err(say!("Unknown sort criterion {}", other)),
        };
        out.push((c, reverse));
        reverse = false;
    }
    if reverse || out.is_empty() {
        return Err("Invalid sort criteria".into());
    }
    Ok(out)
}

fn mailbox_part(key: &str, a: &[EmailAddr]) -> String {
    if !key.is_empty() {
        return key.to_ascii_uppercase();
    }
    a.first().map(|x| x.email.rsplit_once('@').map(|(l, _)| l).unwrap_or(&x.email).to_ascii_uppercase()).unwrap_or_default()
}

fn display(key: &str, a: &[EmailAddr]) -> String {
    if !key.is_empty() {
        return key.to_lowercase();
    }
    a.first()
        .map(|x| x.name.clone().filter(|n| !n.trim().is_empty()).unwrap_or_else(|| x.email.clone()))
        .unwrap_or_default()
        .to_lowercase()
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Value {
    Number(i64),
    Text(Box<str>),
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Ranked {
    Up(Value),
    Down(std::cmp::Reverse<Value>),
}

/// Where a message goes under one set of criteria. Compares only with keys
/// made from the same criteria and comparator; equal ones go in mailbox order.
#[derive(Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct SortKey(Box<[Ranked]>);

impl SortKey {
    pub fn new(item: &Item, crits: &[(Crit, bool)], cmp: Option<Comparator>) -> SortKey {
        SortKey(
            crits
                .iter()
                .map(|&(c, reverse)| {
                    let v = value(item, c, cmp);
                    if reverse { Ranked::Down(std::cmp::Reverse(v)) } else { Ranked::Up(v) }
                })
                .collect(),
        )
    }

    /// Bytes of memory held.
    pub fn size(&self) -> usize {
        let text = |r: &Ranked| match r {
            Ranked::Up(Value::Text(t)) | Ranked::Down(std::cmp::Reverse(Value::Text(t))) => t.len(),
            _ => 0,
        };
        self.0.iter().map(|r| std::mem::size_of::<Ranked>() + text(r)).sum()
    }
}

fn value(x: &Item, c: Crit, cmp: Option<Comparator>) -> Value {
    let text = match c {
        Crit::Arrival => return Value::Number(x.internal),
        Crit::Date => return Value::Number(x.date()),
        Crit::Size => return Value::Number(x.size),
        Crit::Subject => x.meta.base_subject.clone(),
        Crit::From => mailbox_part(&x.meta.sort_from, &x.meta.from),
        Crit::To => mailbox_part(&x.meta.sort_to, &x.meta.to),
        Crit::Cc => mailbox_part(&x.meta.sort_cc, &x.meta.cc),
        Crit::DisplayFrom => display(&x.meta.display_from, &x.meta.from),
        Crit::DisplayTo => display(&x.meta.display_to, &x.meta.to),
        Crit::Annotation(n) => x.ann.get(n).cloned().unwrap_or_default(),
    };
    Value::Text(match (cmp, c) {
        (Some(k), _) => k.key(&text),
        (None, Crit::Subject) => text.to_ascii_uppercase(),
        (None, Crit::Annotation(_)) => text.to_uppercase(),
        (None, _) => text,
    }.into())
}

/// SORT with the session's comparator (RFC 5255 4).
pub fn sort_with(items: &mut [Item], crits: &[(Crit, bool)], cmp: Option<Comparator>) {
    items.sort_by_cached_key(|it| (SortKey::new(it, crits, cmp), it.msn));
}

// ------------------------------------------------------------------ THREAD

#[derive(Default)]
struct Node {
    msg: Option<usize>,
    parent: Option<usize>,
    children: Vec<usize>,
}

struct Tree {
    nodes: Vec<Node>,
}

impl Tree {
    fn is_ancestor(&self, anc: usize, mut n: usize) -> bool {
        if anc != n && self.nodes[anc].children.is_empty() {
            return false;
        }
        let mut guard = 0;
        loop {
            if n == anc {
                return true;
            }
            match self.nodes[n].parent {
                Some(p) => n = p,
                None => return false,
            }
            guard += 1;
            if guard > 100_000 {
                return true;
            }
        }
    }
    fn unlink(&mut self, n: usize) {
        if let Some(p) = self.nodes[n].parent.take() {
            self.nodes[p].children.retain(|c| *c != n);
        }
    }
    fn link(&mut self, parent: usize, child: usize) {
        self.unlink(child);
        self.nodes[child].parent = Some(parent);
        self.nodes[parent].children.push(child);
    }
}

fn render(tree: &Tree, root: usize, items: &[Item], uid: bool, out: &mut String) {
    enum Step {
        Node(usize),
        Text(char),
    }
    let mut todo = vec![Step::Node(root)];
    while let Some(step) = todo.pop() {
        let n = match step {
            Step::Text(c) => {
                out.push(c);
                continue;
            }
            Step::Node(n) => n,
        };
        let node = &tree.nodes[n];
        if let Some(m) = node.msg {
            out.push_str(&items[m].id(uid).to_string());
            if !node.children.is_empty() {
                out.push(' ');
            }
            if let [only] = node.children[..] {
                todo.push(Step::Node(only));
                continue;
            }
        }
        for &c in node.children.iter().rev() {
            todo.extend([Step::Text(')'), Step::Node(c), Step::Text('(')]);
        }
    }
}

fn subject_modified(m: &Meta) -> bool {
    let norm: String = m.subject.split_whitespace().collect::<Vec<_>>().join(" ");
    !norm.eq_ignore_ascii_case(&m.base_subject)
}

pub fn thread_orderedsubject(items: &[Item], uid: bool) -> String {
    let mut idx: Vec<usize> = (0..items.len()).collect();
    idx.sort_by(|&a, &b| {
        items[a]
            .meta
            .base_subject
            .to_ascii_uppercase()
            .cmp(&items[b].meta.base_subject.to_ascii_uppercase())
            .then(items[a].date().cmp(&items[b].date()))
            .then(items[a].msn.cmp(&items[b].msn))
    });
    let mut groups: Vec<Vec<usize>> = vec![];
    for i in idx {
        match groups.last_mut() {
            Some(g) if items[g[0]].meta.base_subject.eq_ignore_ascii_case(&items[i].meta.base_subject) => g.push(i),
            _ => groups.push(vec![i]),
        }
    }
    groups.sort_by(|a, b| items[a[0]].date().cmp(&items[b[0]].date()).then(items[a[0]].msn.cmp(&items[b[0]].msn)));
    let mut out = String::new();
    for g in groups {
        out.push('(');
        out.push_str(&items[g[0]].id(uid).to_string());
        match g.len() {
            1 => {}
            2 => out.push_str(&format!(" {}", items[g[1]].id(uid))),
            _ => {
                out.push(' ');
                for &c in &g[1..] {
                    out.push_str(&format!("({})", items[c].id(uid)));
                }
            }
        }
        out.push(')');
    }
    out
}

/// The tree under `root`, each node before its children. Threads can be as
/// deep as a mailbox is long, so they're walked without recursing.
fn preorder(tree: &Tree, root: usize) -> Vec<usize> {
    let mut out = vec![];
    let mut todo = vec![root];
    while let Some(n) = todo.pop() {
        out.push(n);
        todo.extend(tree.nodes[n].children.iter().rev());
    }
    out
}

/// RFC 5256 step (3) for the thread at `root`: containers without a message
/// go, their children taking their place, except a root with several.
/// Returns what the root became.
fn prune(tree: &mut Tree, root: usize) -> Vec<usize> {
    let mut stands_for: HashMap<usize, Vec<usize>> = HashMap::new();
    for n in preorder(tree, root).into_iter().rev() {
        let mut kids = vec![];
        for k in std::mem::take(&mut tree.nodes[n].children) {
            for r in stands_for.remove(&k).unwrap_or_default() {
                tree.nodes[r].parent = Some(n);
                kids.push(r);
            }
        }
        let keep = tree.nodes[n].msg.is_some() || (n == root && kids.len() > 1);
        if keep {
            tree.nodes[n].children = kids;
            stands_for.insert(n, vec![n]);
        } else {
            stands_for.insert(n, kids);
        }
    }
    stands_for.remove(&root).unwrap_or_default()
}

fn sort_children(tree: &mut Tree, root: usize, key: &dyn Fn(&Tree, usize) -> (i64, i64)) {
    for n in preorder(tree, root).into_iter().rev() {
        let mut kids = std::mem::take(&mut tree.nodes[n].children);
        kids.sort_by_key(|&k| key(tree, k));
        tree.nodes[n].children = kids;
    }
}

/// RFC 5256 steps (1) to (3): messages linked by References, In-Reply-To
/// and Message-ID. Returns the tree and its roots.
fn link_references(items: &[Item]) -> (Tree, Vec<usize>) {
    let mut tree = Tree { nodes: vec![] };
    let mut by_id: HashMap<String, usize> = HashMap::new();
    let mut order: Vec<usize> = (0..items.len()).collect();
    order.sort_by_key(|&i| items[i].msn);

    let mut container = |tree: &mut Tree, id: &str| -> usize {
        *by_id.entry(id.to_string()).or_insert_with(|| {
            tree.nodes.push(Node::default());
            tree.nodes.len() - 1
        })
    };

    // (1) Link messages and their references.
    for &i in &order {
        let m = &items[i].meta;
        let own = match &m.msgid {
            Some(id) => {
                let c = container(&mut tree, id);
                if tree.nodes[c].msg.is_some() {
                    // Duplicate Message-ID: treat as unique.
                    tree.nodes.push(Node::default());
                    tree.nodes.len() - 1
                } else {
                    c
                }
            }
            None => {
                tree.nodes.push(Node::default());
                tree.nodes.len() - 1
            }
        };
        tree.nodes[own].msg = Some(i);
        let refs: Vec<String> = if !m.references.is_empty() {
            m.references.clone()
        } else {
            m.in_reply_to.iter().take(1).cloned().collect()
        };
        let mut prev: Option<usize> = None;
        for r in &refs {
            let c = container(&mut tree, r);
            if let Some(p) = prev {
                if p != c && tree.nodes[c].parent.is_none() && !tree.is_ancestor(c, p) {
                    tree.link(p, c);
                }
            }
            prev = Some(c);
        }
        // The message's own References win over any parent presumed from
        // other messages: drop that first, then link unless it loops.
        tree.unlink(own);
        if let Some(p) = prev {
            if p != own && !tree.is_ancestor(own, p) {
                tree.link(p, own);
            }
        }
    }

    // (2) Root set.
    let mut roots: Vec<usize> = (0..tree.nodes.len()).filter(|&n| tree.nodes[n].parent.is_none()).collect();

    // (3) Prune dummies.
    let mut pruned = vec![];
    for r in roots.drain(..) {
        for x in prune(&mut tree, r) {
            tree.nodes[x].parent = None;
            pruned.push(x);
        }
    }
    (tree, pruned)
}

/// The order of siblings: by sent date, a dummy's being its first child's.
fn sent_order(items: &[Item]) -> impl Fn(&Tree, usize) -> (i64, i64) + '_ {
    |tree, n| {
        let m = tree.nodes[n].msg.or_else(|| tree.nodes[n].children.first().and_then(|c| tree.nodes[*c].msg));
        m.map(|m| (items[m].date(), items[m].msn)).unwrap_or((0, 0))
    }
}

fn render_all(tree: &Tree, roots: &[usize], items: &[Item], uid: bool) -> String {
    let mut out = String::new();
    for &r in roots {
        out.push('(');
        render(tree, r, items, uid, &mut out);
        out.push(')');
    }
    out
}

/// THREAD=REFS (draft-ietf-morg-inthread 4): as REFERENCES without looking
/// at subjects, and the thread mail last arrived in goes last.
pub fn thread_refs(items: &[Item], uid: bool) -> String {
    let (mut tree, mut roots) = link_references(items);
    let by_sent = sent_order(items);
    for &r in &roots {
        sort_children(&mut tree, r, &by_sent);
    }
    roots.sort_by_cached_key(|&r| preorder(&tree, r).into_iter().filter_map(|n| tree.nodes[n].msg).map(|m| (items[m].internal, items[m].msn)).max());
    render_all(&tree, &roots, items, uid)
}

pub fn thread_references(items: &[Item], uid: bool) -> String {
    let (mut tree, mut roots) = link_references(items);
    let date_of = sent_order(items);
    // (4) Sort the root set (dummies by their first child after sorting).
    for &r in &roots {
        sort_children(&mut tree, r, &date_of);
    }
    roots.sort_by_key(|&r| date_of(&tree, r));

    // (5) Merge roots with the same base subject.
    let subj_of = |tree: &Tree, n: usize| -> Option<(String, bool)> {
        let m = tree.nodes[n].msg.or_else(|| tree.nodes[n].children.first().and_then(|c| tree.nodes[*c].msg))?;
        let s = items[m].meta.base_subject.to_ascii_uppercase();
        if s.is_empty() {
            return None;
        }
        Some((s, subject_modified(&items[m].meta)))
    };
    let mut table: HashMap<String, usize> = HashMap::new();
    for &r in &roots {
        let Some((s, modified)) = subj_of(&tree, r) else { continue };
        match table.get(&s) {
            None => {
                table.insert(s, r);
            }
            Some(&t) => {
                let t_dummy = tree.nodes[t].msg.is_none();
                let r_dummy = tree.nodes[r].msg.is_none();
                let t_modified = tree.nodes[t].msg.map(|m| subject_modified(&items[m].meta)).unwrap_or(false);
                if (r_dummy && !t_dummy) || (!r_dummy && !t_dummy && t_modified && !modified) {
                    table.insert(s, r);
                }
            }
        }
    }
    let mut slots: Vec<Option<usize>> = roots.iter().map(|&r| Some(r)).collect();
    let position: HashMap<usize, usize> = roots.iter().enumerate().map(|(i, &r)| (r, i)).collect();
    for &r in &roots {
        let Some(t) = subj_of(&tree, r).and_then(|(s, _)| table.get(&s).copied()).filter(|&t| t != r) else { continue };
        let tpos = position[&t];
        let Some(tcur) = slots[tpos] else { continue };
        if tcur == r {
            continue;
        }
        let t_dummy = tree.nodes[tcur].msg.is_none();
        let r_dummy = tree.nodes[r].msg.is_none();
        let r_modified = tree.nodes[r].msg.map(|m| subject_modified(&items[m].meta)).unwrap_or(false);
        let t_modified = tree.nodes[tcur].msg.map(|m| subject_modified(&items[m].meta)).unwrap_or(false);
        if t_dummy && r_dummy {
            let kids = std::mem::take(&mut tree.nodes[r].children);
            for k in kids {
                tree.nodes[k].parent = None;
                tree.link(tcur, k);
            }
        } else if t_dummy {
            tree.link(tcur, r);
        } else if r_dummy {
            tree.link(r, tcur);
            slots[tpos] = Some(r);
        } else if !t_modified && r_modified {
            tree.link(tcur, r);
        } else {
            tree.nodes.push(Node::default());
            let d = tree.nodes.len() - 1;
            tree.link(d, tcur);
            tree.link(d, r);
            slots[tpos] = Some(d);
        }
        slots[position[&r]] = None;
    }
    let result: Vec<usize> = slots.into_iter().flatten().collect();

    // (6) Sort siblings everywhere.
    for &r in &result {
        sort_children(&mut tree, r, &date_of);
    }
    render_all(&tree, &result, items, uid)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn item(msn: i64, id: &str, refs: &[&str], subject: &str, date: i64) -> Item {
        let meta = Meta {
            msgid: Some(id.into()),
            references: refs.iter().map(|s| s.to_string()).collect(),
            subject: subject.into(),
            base_subject: crate::mime::base_subject(subject),
            sent: Some(date),
            ..Default::default()
        };
        Item { msn, uid: msn, size: 0, internal: date, meta, ann: vec![] }
    }
    #[test]
    fn keys_order_as_sort_does() {
        let mut items = vec![item(1, "a", &[], "Zebra", 5), item(2, "b", &[], "apple", 9), item(3, "c", &[], "Re: APPLE", 9), item(4, "d", &[], "mango", 1)];
        let crits = [(Crit::Subject, false), (Crit::Date, true)];
        sort_with(&mut items, &crits, None);
        assert_eq!(items.iter().map(|i| i.uid).collect::<Vec<_>>(), [2, 3, 4, 1], "equal keys stay in mailbox order");
        let keys: Vec<SortKey> = items.iter().map(|i| SortKey::new(i, &crits, None)).collect();
        assert!(keys.is_sorted());
        sort_with(&mut items, &[(Crit::Date, true)], None);
        assert_eq!(items.iter().map(|i| i.uid).collect::<Vec<_>>(), [2, 3, 1, 4], "reversing doesn't reverse ties");
    }
    #[test]
    fn references_chain() {
        let items = vec![item(1, "a", &[], "x", 1), item(2, "b", &["a"], "Re: x", 2), item(3, "c", &[], "y", 3)];
        assert_eq!(thread_references(&items, false), "(1 2)(3)");
    }
    #[test]
    fn missing_messages_leave_their_replies_together() {
        // 1 and 2 answer a message that isn't here; 3 answers 2 through one.
        let items = vec![item(1, "b", &["a"], "p", 1), item(2, "c", &["a"], "q", 2), item(3, "e", &["a", "c", "d"], "r", 3)];
        assert_eq!(thread_references(&items, false), "((1)(2 3))");
    }
    #[test]
    fn refs_ignores_subjects_and_puts_the_latest_arrival_last() {
        let mut items = vec![item(1, "a", &[], "hello", 1), item(2, "b", &[], "Re: hello", 2), item(3, "c", &[], "other", 3), item(4, "d", &["a"], "new subject", 9), item(5, "e", &["a"], "hello", 8)];
        assert_eq!(thread_refs(&items, false), "(2)(3)(1 (5)(4))");
        // Threads go by arrival, messages in one by when they were sent.
        items[1].internal = 100;
        assert_eq!(thread_refs(&items, false), "(3)(1 (5)(4))(2)");
        assert_eq!(thread_refs(&[], false), "");
    }
    #[test]
    fn subject_merge() {
        let items = vec![item(1, "a", &[], "hello", 1), item(2, "b", &[], "Re: hello", 2)];
        assert_eq!(thread_references(&items, false), "(1 2)");
        assert_eq!(thread_orderedsubject(&items, false), "(1 2)");
    }
}
