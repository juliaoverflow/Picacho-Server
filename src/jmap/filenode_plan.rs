//! What a FileNode/set (or /copy) does and in which order, worked out on
//! the tree's names alone before anything is written.
//!
//! draft-ietf-jmap-filenode-22 §3.4 judges sibling names, roles and
//! children against the result of the whole method, so a client can swap
//! two names, or destroy a node and create its replacement. Files are kept
//! by path, where each step needs its name free and its parent there, so a
//! change waits while what's in its way still has a change of its own
//! coming. When only a circle is left, one node of it is moved aside.
use std::collections::{BTreeSet, HashMap, HashSet};

/// The parent of top-level nodes.
pub const TOP: i64 = 0;
/// The most levels a node made or moved over JMAP may be at.
pub const MAX_DEPTH: usize = 32;
/// The longest a node's path may get, in bytes: PostgreSQL's index on a
/// path and its parent takes rows of at most 2704.
pub const MAX_PATH: usize = 1300;
/// The longest name, in bytes.
pub const MAX_NAME: usize = 255;
/// The most nodes one method moves or destroys.
const MAX_TOUCHED: usize = 100_000;
/// How often a plan starts over because a node it moved aside turned out
/// not to have a place, before it stops moving nodes aside.
const MAX_RETRIES: usize = 4;

/// Names compared case-insensitively (§12: default case folding, which
/// upper- then lowercasing each character comes to, but for the dotless i).
pub fn fold(name: &str) -> String {
    name.chars()
        .flat_map(|c| -> Vec<char> {
            if c == 'ı' {
                return vec![c];
            }
            c.to_lowercase().flat_map(char::to_uppercase).flat_map(char::to_lowercase).collect()
        })
        .collect()
}

/// A node as stored: its path starts with `files/`.
pub struct Row {
    pub id: i64,
    pub path: String,
    pub dir: bool,
    pub size: i64,
    pub resource: i64,
    pub role: Option<String>,
}

#[derive(Clone, Debug)]
struct Entry {
    parent: i64,
    name: String,
    dir: bool,
    role: Option<String>,
    size: i64,
    /// The file it is a binding of (RFC 5842); 0 for one being made.
    resource: i64,
    /// Its path before the method, which is what locks are on.
    was: Option<String>,
}

/// The files of one person, by id. Nodes about to be made have the
/// negative ids of `made_id`.
#[derive(Clone)]
pub struct Tree {
    entries: HashMap<i64, Entry>,
    children: HashMap<i64, BTreeSet<i64>>,
    names: HashMap<(i64, String), Vec<i64>>,
    roles: HashMap<String, i64>,
    bindings: HashMap<i64, Vec<i64>>,
    any_case: bool,
    used: i64,
}

impl Tree {
    pub fn new(mut rows: Vec<Row>, any_case: bool, used: i64) -> Tree {
        let mut t = Tree { entries: HashMap::new(), children: HashMap::new(), names: HashMap::new(), roles: HashMap::new(), bindings: HashMap::new(), any_case, used };
        rows.sort_by_key(|r| r.id);
        let at: HashMap<String, i64> = rows.iter().map(|r| (r.path.clone(), r.id)).collect();
        for r in rows {
            let Some((up, name)) = r.path.rsplit_once('/') else { continue };
            let Some(parent) = (if up == "files" { Some(TOP) } else { at.get(up).copied() }) else { continue };
            let e = Entry { parent, name: name.to_string(), dir: r.dir, role: r.role, size: r.size, resource: r.resource, was: Some(r.path.clone()) };
            t.insert(r.id, e);
        }
        t
    }

    fn key(&self, parent: i64, name: &str) -> (i64, String) {
        (parent, if self.any_case { fold(name) } else { name.to_string() })
    }

    fn insert(&mut self, id: i64, e: Entry) {
        if let Some(r) = &e.role {
            self.roles.entry(r.clone()).or_insert(id);
        }
        if !e.dir && e.resource != 0 {
            self.bindings.entry(e.resource).or_default().push(id);
        }
        self.names.entry(self.key(e.parent, &e.name)).or_default().push(id);
        self.children.entry(e.parent).or_default().insert(id);
        self.entries.insert(id, e);
    }

    fn unlink(&mut self, id: i64) {
        let Some(e) = self.entries.get(&id) else { return };
        let (parent, key) = (e.parent, self.key(e.parent, &e.name));
        if let Some(v) = self.names.get_mut(&key) {
            v.retain(|x| *x != id);
            if v.is_empty() {
                self.names.remove(&key);
            }
        }
        if let Some(c) = self.children.get_mut(&parent) {
            c.remove(&id);
        }
    }

    fn place(&mut self, id: i64, parent: i64, name: &str) {
        self.unlink(id);
        let key = self.key(parent, name);
        self.names.entry(key).or_default().push(id);
        self.children.entry(parent).or_default().insert(id);
        if let Some(e) = self.entries.get_mut(&id) {
            e.parent = parent;
            e.name = name.to_string();
        }
    }

    fn set_role(&mut self, id: i64, role: Option<String>) {
        let Some(e) = self.entries.get_mut(&id) else { return };
        if let Some(old) = std::mem::replace(&mut e.role, role.clone()) {
            if self.roles.get(&old) == Some(&id) {
                self.roles.remove(&old);
            }
        }
        if let Some(r) = role {
            self.roles.insert(r, id);
        }
    }

    /// A file's new size, in every binding of it.
    fn resize(&mut self, id: i64, size: i64) {
        let Some(e) = self.entries.get(&id) else { return };
        self.used += size - e.size;
        for b in self.bindings.get(&e.resource).cloned().unwrap_or_else(|| vec![id]) {
            if let Some(e) = self.entries.get_mut(&b) {
                e.size = size;
            }
        }
    }

    /// Take `gone` (a node and all beneath it) out.
    fn remove(&mut self, gone: &[i64]) {
        self.used -= self.frees(gone);
        for id in gone {
            self.unlink(*id);
            self.children.remove(id);
            let Some(e) = self.entries.remove(id) else { continue };
            if let Some(r) = e.role.filter(|r| self.roles.get(r) == Some(id)) {
                self.roles.remove(&r);
            }
            if let Some(b) = self.bindings.get_mut(&e.resource) {
                b.retain(|x| x != id);
            }
        }
    }

    /// The space `gone` gives back: a file still bound elsewhere stays.
    fn frees(&self, gone: &[i64]) -> i64 {
        let mut left: HashMap<i64, usize> = HashMap::new();
        let mut free = 0;
        for id in gone {
            let Some(e) = self.entries.get(id).filter(|e| !e.dir) else { continue };
            if e.resource == 0 {
                free += e.size;
                continue;
            }
            let n = left.entry(e.resource).or_insert_with(|| self.bindings.get(&e.resource).map_or(0, Vec::len));
            *n = n.saturating_sub(1);
            if *n == 0 {
                free += e.size;
            }
        }
        free
    }

    pub fn is_dir(&self, id: i64) -> Option<bool> {
        self.entries.get(&id).map(|e| e.dir)
    }

    pub fn parent(&self, id: i64) -> Option<i64> {
        self.entries.get(&id).map(|e| e.parent)
    }

    fn has_children(&self, id: i64) -> bool {
        self.children.get(&id).is_some_and(|c| !c.is_empty())
    }

    /// The node's ancestors, its parent first.
    fn above(&self, id: i64) -> impl Iterator<Item = i64> + '_ {
        std::iter::successors(self.entries.get(&id).map(|e| e.parent), |p| self.entries.get(p).map(|e| e.parent)).take_while(|p| *p != TOP)
    }

    /// `id` is `top` or beneath it.
    pub fn within(&self, id: i64, top: i64) -> bool {
        id == top || self.above(id).any(|a| a == top)
    }

    /// The node and all beneath it, parents before their children.
    pub fn subtree(&self, id: i64) -> Vec<i64> {
        let mut out = vec![id];
        let mut i = 0;
        while i < out.len() {
            out.extend(self.children.get(&out[i]).into_iter().flatten());
            i += 1;
        }
        out
    }

    /// The node's path (`files/...`), or None when it isn't there.
    pub fn path(&self, id: i64) -> Option<String> {
        let mut names = vec![];
        let mut at = id;
        while at != TOP {
            let e = self.entries.get(&at)?;
            names.push(e.name.as_str());
            at = e.parent;
        }
        names.push("files");
        names.reverse();
        Some(names.join("/"))
    }

    /// Its path before the method; for a new one, where it would have been.
    fn was(&self, id: i64) -> String {
        let mut names = vec![];
        let mut at = id;
        while at != TOP {
            let Some(e) = self.entries.get(&at) else { break };
            if let Some(w) = &e.was {
                names.push(w.as_str());
                names.reverse();
                return names.join("/");
            }
            names.push(e.name.as_str());
            at = e.parent;
        }
        names.push("files");
        names.reverse();
        names.join("/")
    }

    /// 1 for a top-level node (0 for the top itself), and the bytes in its path.
    fn level(&self, id: i64) -> (usize, usize) {
        let (mut depth, mut bytes, mut at) = (0, "files".len(), id);
        while let Some(e) = self.entries.get(&at) {
            depth += 1;
            bytes += 1 + e.name.len();
            at = e.parent;
        }
        (depth, bytes)
    }

    /// How far what's beneath the node goes below it: levels, and bytes of path.
    pub fn reach(&self, id: i64) -> (usize, usize) {
        let (mut depth, mut bytes) = (0, 0);
        let mut todo = vec![(id, 0, 0)];
        while let Some((at, d, b)) = todo.pop() {
            depth = depth.max(d);
            bytes = bytes.max(b);
            for c in self.children.get(&at).into_iter().flatten() {
                todo.push((*c, d + 1, b + 1 + self.entries.get(c).map_or(0, |e| e.name.len())));
            }
        }
        (depth, bytes)
    }

    pub fn size_of(&self, ids: &[i64]) -> i64 {
        ids.iter().filter_map(|i| self.entries.get(i)).filter(|e| !e.dir).map(|e| e.size).sum()
    }
}

/// The id a node made by operation `op` has in the plan.
pub fn made_id(op: usize) -> i64 {
    -(op as i64) - 1
}

/// Where a node goes: the top, a node, or one made by an operation here.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Parent {
    Top,
    Node(i64),
    Made(usize),
}

#[derive(Clone, Debug)]
pub enum Op {
    /// `copy_of`: a copy of that node and all beneath it, which takes
    /// `size` and goes `reach` below.
    Create { parent: Parent, name: String, dir: bool, role: Option<String>, size: i64, copy_of: Option<i64>, reach: (usize, usize) },
    /// `writes`: changes something everyone sees (not only `isSubscribed`).
    Update { id: i64, parent: Option<Parent>, name: Option<String>, role: Option<Option<String>>, size: Option<i64>, writes: bool },
    Destroy { id: i64 },
    /// A creation refused already: what refers to it is too.
    Refused,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum OnExists {
    Refuse,
    Replace,
    Rename,
}

pub struct Rules {
    pub on_exists: OnExists,
    pub remove_children: bool,
    /// In bytes; 0 for none.
    pub quota: i64,
    pub locks: Vec<crate::dav::locks::Lock>,
}

/// Why an operation is refused, as a SetError.
#[derive(Clone, Debug, PartialEq)]
pub struct Refusal {
    pub kind: &'static str,
    pub why: &'static str,
    pub property: Option<&'static str>,
    /// `existingId`, by plan id.
    pub existing: Option<i64>,
}

fn no(kind: &'static str, why: &'static str) -> Refusal {
    Refusal { kind, why, property: None, existing: None }
}

fn bad(property: &'static str, why: &'static str) -> Refusal {
    Refusal { kind: "invalidProperties", why, property: Some(property), existing: None }
}

fn exists(why: &'static str, id: i64) -> Refusal {
    Refusal { kind: "alreadyExists", why, property: None, existing: Some(id) }
}

const LOCKED: &str = "It's locked by another app";

#[derive(Clone, Debug, PartialEq)]
pub enum Step {
    Create { op: usize, parent: i64, name: String },
    /// Everything an update changes; `parent` and `name` as they'll be.
    Update { op: usize, id: i64, parent: i64, name: String },
    /// Moved to the top under a passing name, to go on from there.
    Aside { op: usize, id: i64, name: String },
    /// The node and all beneath it (`gone`, itself first).
    Remove { op: usize, gone: Vec<i64> },
}

#[derive(Debug, Default)]
pub struct Plan {
    pub steps: Vec<Step>,
    pub refused: HashMap<usize, Refusal>,
}

/// Do a step to the tree.
pub fn apply(tree: &mut Tree, ops: &[Op], step: &Step) {
    match step {
        Step::Create { op, parent, name } => {
            let Op::Create { dir, role, size, .. } = &ops[*op] else { return };
            tree.used += size;
            tree.insert(made_id(*op), Entry { parent: *parent, name: name.clone(), dir: *dir, role: role.clone(), size: if *dir { 0 } else { *size }, resource: 0, was: None });
        }
        Step::Update { op, id, parent, name } => {
            let Op::Update { role, size, .. } = &ops[*op] else { return };
            tree.place(*id, *parent, name);
            if let Some(r) = role {
                tree.set_role(*id, r.clone());
            }
            if let Some(s) = size {
                tree.resize(*id, *s);
            }
        }
        Step::Aside { id, name, .. } => tree.place(*id, TOP, name),
        Step::Remove { gone, .. } => tree.remove(gone),
    }
}

pub fn plan(tree: &Tree, ops: &[Op], rules: &Rules) -> Plan {
    let mut refused = HashMap::new();
    for attempt in 0..MAX_RETRIES {
        match Planner::new(tree, ops, rules, refused.clone(), attempt + 1 < MAX_RETRIES).run() {
            Ok(p) => return p,
            Err((op, why)) => {
                refused.insert(op, why);
            }
        }
    }
    // Not reached: the last attempt moves nothing aside, so can't fail.
    Plan { steps: vec![], refused: (0..ops.len()).map(|i| (i, no("forbidden", "These changes can't be made together"))).collect() }
}

enum Look {
    Do(Vec<Step>),
    Wait,
}

type Looked = Result<Look, Refusal>;

/// The name a node gets, and the nodes it replaces.
type Settled = (String, Option<Vec<i64>>);

struct Planner<'a> {
    tree: Tree,
    ops: &'a [Op],
    rules: &'a Rules,
    pending: BTreeSet<usize>,
    /// The operations updating and destroying each node.
    updating: HashMap<i64, usize>,
    destroying: HashMap<i64, usize>,
    destroys: usize,
    refused: HashMap<usize, Refusal>,
    steps: Vec<Step>,
    gone: HashSet<i64>,
    /// Nodes moved aside, with the parent and name they had.
    aside: HashMap<usize, (i64, String)>,
    may_set_aside: bool,
    touched: usize,
    /// How many pending operations are beneath each node (None: to be counted).
    busy: Option<HashMap<i64, usize>>,
}

impl<'a> Planner<'a> {
    fn new(tree: &Tree, ops: &'a [Op], rules: &'a Rules, refused: HashMap<usize, Refusal>, may_set_aside: bool) -> Self {
        let pending: BTreeSet<usize> = (0..ops.len()).filter(|i| !refused.contains_key(i)).collect();
        let (mut updating, mut destroying) = (HashMap::new(), HashMap::new());
        for i in &pending {
            match &ops[*i] {
                Op::Update { id, .. } => {
                    updating.insert(*id, *i);
                }
                Op::Destroy { id } => {
                    destroying.insert(*id, *i);
                }
                Op::Create { .. } | Op::Refused => {}
            }
        }
        Planner {
            tree: tree.clone(),
            ops,
            rules,
            destroys: destroying.len(),
            pending,
            updating,
            destroying,
            refused,
            steps: vec![],
            gone: HashSet::new(),
            aside: HashMap::new(),
            may_set_aside,
            touched: 0,
            busy: None,
        }
    }

    /// Err: a node moved aside has no place, so it must not be moved at all.
    fn run(mut self) -> Result<Plan, (usize, Refusal)> {
        while !self.pending.is_empty() {
            let mut moved_on = false;
            for i in self.pending.clone() {
                moved_on |= self.attempt(i, false)?;
            }
            if moved_on {
                continue;
            }
            if self.may_set_aside && self.set_one_aside() {
                continue;
            }
            // What the others wait for won't happen: judge them as it is.
            if let Some(i) = self.pending.first().copied() {
                self.attempt(i, true)?;
            }
        }
        Ok(Plan { steps: self.steps, refused: self.refused })
    }

    /// Whether operation `i` was done or refused. `last`: nothing it could
    /// wait for is coming.
    fn attempt(&mut self, i: usize, last: bool) -> Result<bool, (usize, Refusal)> {
        let looked = match &self.ops[i] {
            Op::Create { .. } => self.create(i, last),
            Op::Update { .. } => self.update(i, last),
            Op::Destroy { id } => self.destroy(i, *id, last),
            Op::Refused => Err(bad("@type", "It can't be made")),
        };
        match looked {
            Ok(Look::Wait) if !last => return Ok(false),
            Ok(Look::Wait) => self.refuse(i, no("forbidden", "These changes can't be made together"))?,
            Ok(Look::Do(steps)) => {
                for s in steps {
                    if let Step::Remove { gone, .. } = &s {
                        self.gone.extend(gone);
                    }
                    apply(&mut self.tree, self.ops, &s);
                    self.steps.push(s);
                }
            }
            Err(why) => self.refuse(i, why)?,
        }
        self.pending.remove(&i);
        self.destroys -= usize::from(matches!(self.ops[i], Op::Destroy { .. }));
        self.busy = None;
        Ok(true)
    }

    fn refuse(&mut self, i: usize, why: Refusal) -> Result<(), (usize, Refusal)> {
        if self.aside.contains_key(&i) {
            return Err((i, why));
        }
        self.refused.insert(i, why);
        Ok(())
    }

    fn set_one_aside(&mut self) -> bool {
        let next = self.pending.iter().copied().find_map(|i| match &self.ops[i] {
            Op::Update { id, parent, name, .. } if (parent.is_some() || name.is_some()) && !self.aside.contains_key(&i) => Some((i, *id)),
            _ => None,
        });
        let Some((op, id)) = next else { return false };
        let Some(e) = self.tree.entries.get(&id) else { return false };
        self.aside.insert(op, (e.parent, e.name.clone()));
        let step = Step::Aside { op, id, name: format!(".moving-{}", uuid::Uuid::new_v4().simple()) };
        apply(&mut self.tree, self.ops, &step);
        self.steps.push(step);
        self.busy = None;
        true
    }

    fn pending_on(&self, id: i64) -> bool {
        [self.updating.get(&id), self.destroying.get(&id)].into_iter().flatten().any(|i| self.pending.contains(i))
    }

    /// Whether an operation is still to be done beneath node `id`.
    fn is_busy(&mut self, id: i64) -> bool {
        if self.busy.is_none() {
            let mut busy: HashMap<i64, usize> = HashMap::new();
            for i in &self.pending {
                let (node, into) = match &self.ops[*i] {
                    Op::Create { parent, .. } => (None, Some(*parent)),
                    Op::Update { id, parent, .. } => (Some(*id), *parent),
                    Op::Destroy { id } => (Some(*id), None),
                    Op::Refused => (None, None),
                };
                for a in node.into_iter().flat_map(|n| self.tree.above(n)) {
                    *busy.entry(a).or_default() += 1;
                }
                let into = match into {
                    Some(Parent::Node(n)) => n,
                    Some(Parent::Made(op)) => made_id(op),
                    _ => continue,
                };
                if self.tree.entries.contains_key(&into) {
                    for a in std::iter::once(into).chain(self.tree.above(into)) {
                        *busy.entry(a).or_default() += 1;
                    }
                }
            }
            self.busy = Some(busy);
        }
        self.busy.as_ref().is_some_and(|b| b.contains_key(&id))
    }

    fn locked(&self, path: &str, subtree: bool) -> bool {
        self.rules.locks.iter().any(|l| crate::dav::locks::blocks(l, path, subtree))
    }

    /// The directory an operation puts its node in (None: not made yet).
    fn directory(&self, p: Parent, last: bool) -> Result<Option<i64>, Refusal> {
        let id = match p {
            Parent::Top => return Ok(Some(TOP)),
            Parent::Node(id) => id,
            Parent::Made(op) if self.pending.contains(&op) && !last => return Ok(None),
            Parent::Made(op) => made_id(op),
        };
        match self.tree.is_dir(id) {
            Some(true) => Ok(Some(id)),
            Some(false) => Err(bad("parentId", "The parent isn't a directory")),
            None => Err(bad("parentId", "There's no such directory")),
        }
    }

    /// The node may be `depth` levels below `parent`, with `bytes` more path.
    fn fits(&self, parent: i64, depth: usize, bytes: usize, before: (usize, usize)) -> Result<(), Refusal> {
        let (d, b) = self.tree.level(parent);
        // Deeper trees made over WebDAV can still be renamed and moved up.
        if d + depth > MAX_DEPTH.max(before.0) {
            return Err(bad("parentId", "That's too many directories deep"));
        }
        if b + bytes > MAX_PATH.max(before.1) {
            return Err(bad("name", "Its path would be too long"));
        }
        Ok(())
    }

    /// The role is free, or will be (false: wait).
    fn role_free(&self, role: &str, me: Option<i64>, last: bool) -> Result<bool, Refusal> {
        match self.tree.roles.get(role).copied().filter(|h| Some(*h) != me) {
            None => Ok(true),
            Some(h) if self.pending_on(h) && !last => Ok(false),
            Some(h) => Err(exists("Another directory has this role", h)),
        }
    }

    /// There's room for `more` bytes, or may be (false: wait).
    fn room(&self, more: i64, last: bool) -> Result<bool, Refusal> {
        if self.rules.quota <= 0 || more <= 0 || self.tree.used + more <= self.rules.quota {
            return Ok(true);
        }
        if self.destroys > 0 && !last {
            return Ok(false);
        }
        Err(no("overQuota", "Not enough storage"))
    }

    /// Everything beneath and including `id`, if it may all be removed.
    fn removal(&mut self, id: i64) -> Result<Vec<i64>, Refusal> {
        let gone = self.tree.subtree(id);
        if gone.iter().any(|g| self.tree.entries.get(g).is_some_and(|e| e.role.is_some())) {
            return Err(no("forbidden", "A directory with a role can't be removed: clear its role first"));
        }
        if self.locked(&self.tree.was(id), true) {
            return Err(no("forbidden", LOCKED));
        }
        self.touch(gone.len())?;
        Ok(gone)
    }

    fn touch(&mut self, nodes: usize) -> Result<(), Refusal> {
        if self.touched + nodes > MAX_TOUCHED {
            return Err(no("forbidden", "Too many files at once"));
        }
        self.touched += nodes;
        Ok(())
    }

    /// The name a node (`me`, if it's there already) gets in `parent`, and
    /// what it replaces there. None: wait.
    fn settle(&mut self, parent: i64, name: &str, me: Option<i64>, copy_of: Option<i64>, last: bool) -> Result<Option<Settled>, Refusal> {
        let there: Vec<i64> = self.tree.names.get(&self.tree.key(parent, name)).into_iter().flatten().copied().filter(|x| Some(*x) != me).collect();
        let Some(first) = there.first().copied() else { return Ok(Some((name.to_string(), None))) };
        if !last && there.iter().any(|x| self.pending_on(*x)) {
            return Ok(None);
        }
        let taken = exists("There's already something with this name", first);
        match self.rules.on_exists {
            OnExists::Refuse => Err(taken),
            OnExists::Rename => Ok(Some((self.free_name(parent, name, me), None))),
            OnExists::Replace => {
                let moving = |id: &i64| self.updating.get(id).is_some_and(|i| matches!(&self.ops[*i], Op::Update { parent, name, .. } if parent.is_some() || name.is_some()));
                if there.len() > 1 || moving(&first) || first < 0 {
                    return Err(taken);
                }
                if me.into_iter().chain(copy_of).any(|m| self.tree.within(m, first)) {
                    return Err(bad("parentId", "It would replace a directory it's in"));
                }
                if !last && self.is_busy(first) {
                    return Ok(None);
                }
                let touched = self.touched;
                let gone = self.removal(first)?;
                if self.tree.has_children(first) && !self.rules.remove_children {
                    self.touched = touched;
                    return Err(no("nodeHasChildren", "The directory it would replace isn't empty"));
                }
                Ok(Some((name.to_string(), Some(gone))))
            }
        }
    }

    /// `name (2).ext`, or the first number that's free.
    fn free_name(&self, parent: i64, name: &str, me: Option<i64>) -> String {
        let (stem, ext) = match name.rsplit_once('.') {
            Some((s, e)) if !s.is_empty() && e.len() <= 16 => (s, format!(".{e}")),
            _ => (name, String::new()),
        };
        let numbered = |n: &str| {
            let tail = format!(" ({n}){ext}");
            let mut end = stem.len().min(MAX_NAME.saturating_sub(tail.len()));
            while !stem.is_char_boundary(end) {
                end -= 1;
            }
            format!("{}{tail}", &stem[..end])
        };
        // One more than there are siblings is always enough.
        let most = self.tree.children.get(&parent).map_or(0, BTreeSet::len) + 2;
        (2..=most + 1)
            .map(|n| numbered(&n.to_string()))
            .find(|c| self.tree.names.get(&self.tree.key(parent, c)).is_none_or(|v| v.iter().all(|x| Some(*x) == me)))
            .unwrap_or_else(|| numbered(&uuid::Uuid::new_v4().simple().to_string()))
    }

    fn create(&mut self, i: usize, last: bool) -> Looked {
        let Op::Create { parent, name, role, size, copy_of, reach, .. } = &self.ops[i] else { return Ok(Look::Wait) };
        let (size, copy_of, reach) = (*size, *copy_of, *reach);
        let Some(parent) = self.directory(*parent, last)? else { return Ok(Look::Wait) };
        if copy_of.is_some_and(|c| self.tree.within(parent, c)) {
            return Err(bad("parentId", "A directory can't be copied into itself"));
        }
        if let Some(r) = role {
            if !self.role_free(r, None, last)? {
                return Ok(Look::Wait);
            }
        }
        if self.locked(&format!("{}/{name}", self.tree.was(parent)), false) {
            return Err(no("forbidden", LOCKED));
        }
        let Some((name, replaces)) = self.settle(parent, name, None, copy_of, last)? else { return Ok(Look::Wait) };
        self.fits(parent, 1 + reach.0, 1 + name.len() + reach.1, (0, 0))?;
        let freed = replaces.as_ref().map_or(0, |g| self.tree.frees(g));
        if !self.room(size - freed, last)? {
            return Ok(Look::Wait);
        }
        let mut steps: Vec<Step> = replaces.into_iter().map(|gone| Step::Remove { op: i, gone }).collect();
        steps.push(Step::Create { op: i, parent, name });
        Ok(Look::Do(steps))
    }

    fn update(&mut self, i: usize, last: bool) -> Looked {
        let Op::Update { id, parent, name, role, size, writes } = &self.ops[i] else { return Ok(Look::Wait) };
        let (id, size, writes) = (*id, *size, *writes);
        let Some(e) = self.tree.entries.get(&id).cloned() else { return Err(no("notFound", "No such node")) };
        let (home, called) = self.aside.get(&i).cloned().unwrap_or((e.parent, e.name.clone()));
        let into = match parent {
            Some(p) => match self.directory(*p, last)? {
                Some(d) => d,
                None => return Ok(Look::Wait),
            },
            None => home,
        };
        let name = name.clone().unwrap_or(called);
        let moves = into != e.parent || name != e.name;
        let role_after = role.clone().unwrap_or_else(|| e.role.clone());
        let was = self.tree.was(id);
        if writes && (self.locked(&was, false) || self.tree.bindings.get(&e.resource).into_iter().flatten().any(|b| self.locked(&self.tree.was(*b), false))) {
            return Err(no("forbidden", LOCKED));
        }
        if let Some(r) = role_after.as_deref().filter(|_| role.is_some()) {
            if !self.role_free(r, Some(id), last)? {
                return Ok(Look::Wait);
            }
        }
        let (mut called, mut replaces) = (name, None);
        if moves {
            if e.role.is_some() && role_after.is_some() {
                return Err(no("forbidden", "A directory with a role can't be renamed or moved: clear its role first"));
            }
            if self.tree.within(into, id) {
                let may_leave = into != id && std::iter::once(into).chain(self.tree.above(into)).take_while(|a| *a != id).any(|a| self.pending_on(a));
                return if may_leave && !last { Ok(Look::Wait) } else { Err(bad("parentId", "A directory can't be moved into itself")) };
            }
            if self.locked(&was, e.dir) || self.locked(&format!("{}/{called}", self.tree.was(into)), false) {
                return Err(no("forbidden", LOCKED));
            }
            let Some(settled) = self.settle(into, &called, Some(id), None, last)? else { return Ok(Look::Wait) };
            (called, replaces) = settled;
            let reach = self.tree.reach(id);
            let (depth, bytes) = self.tree.level(id);
            let before = if self.aside.contains_key(&i) { (0, 0) } else { (depth + reach.0, bytes + reach.1) };
            self.fits(into, 1 + reach.0, 1 + called.len() + reach.1, before)?;
            let beneath = if e.dir { self.tree.subtree(id).len() } else { 1 };
            self.touch(beneath)?;
        }
        let freed = replaces.as_ref().map_or(0, |g: &Vec<i64>| self.tree.frees(g));
        if let Some(s) = size {
            if !self.room(s - e.size - freed, last)? {
                return Ok(Look::Wait);
            }
        }
        let mut steps: Vec<Step> = replaces.into_iter().map(|gone| Step::Remove { op: i, gone }).collect();
        steps.push(Step::Update { op: i, id, parent: into, name: called });
        Ok(Look::Do(steps))
    }

    fn destroy(&mut self, i: usize, id: i64, last: bool) -> Looked {
        if !self.tree.entries.contains_key(&id) {
            // Gone with a directory destroyed here is destroyed as well.
            return if self.gone.contains(&id) { Ok(Look::Do(vec![])) } else { Err(no("notFound", "No such node")) };
        }
        if !last && self.is_busy(id) {
            return Ok(Look::Wait);
        }
        if self.tree.has_children(id) && !self.rules.remove_children {
            return Err(no("nodeHasChildren", "The directory isn't empty"));
        }
        let gone = self.removal(id)?;
        Ok(Look::Do(vec![Step::Remove { op: i, gone }]))
    }
}

#[cfg(test)]
#[path = "filenode_plan_tests.rs"]
mod filenode_plan_tests;
