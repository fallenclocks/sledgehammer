//! Classes without a table and without a destructor that the program names.
//!
//! Functions that hand each other the same object and read it alike belong together. Each such
//! group gets a number. A general function that takes objects of several kinds, which its
//! callers show by reading them differently, does not tie its callers together.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use super::spread::{Argument, Class, Finding, Ground, Returned, Shape, Spread, Typed};
use crate::values::{Kind, Node, Target, Value};

/// Something that holds an object of a class still unknown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) enum Holder {
    Argument(Argument),
    /// A pointer at a fixed address.
    Cell(i64),
    /// A member that points to it.
    Field(Typed),
    /// A value inside one function.
    Local(u32, Node),
    /// An object at a fixed address.
    Object(i64),
    Result(u32),
}

#[derive(Default)]
struct Graph {
    index: HashMap<Holder, usize>,
    holders: Vec<Holder>,
    parent: Vec<usize>,
    shapes: Vec<Shape>,
}

/// Callers of a function that are compared with each other.
const COMPARED: usize = 12;

impl Graph {
    fn add(&mut self, holder: Holder) -> usize {
        *self.index.entry(holder).or_insert_with(|| {
            self.holders.push(holder);
            self.parent.push(self.parent.len());
            self.shapes.push(Shape::new());
            self.holders.len() - 1
        })
    }

    fn root(&mut self, mut at: usize) -> usize {
        while self.parent[at] != at {
            self.parent[at] = self.parent[self.parent[at]];
            at = self.parent[at];
        }
        at
    }
}

/// Offsets that two functions read alike, and those where they clash.
pub(super) fn compare(a: &Shape, b: &Shape) -> (usize, usize) {
    let (a, b) = if a.len() > b.len() { (b, a) } else { (a, b) };
    let block = |ways: &BTreeSet<(u8, Kind)>| ways.iter().any(|w| w.1 == Kind::Block);
    let (mut same, mut clash) = (0, 0);
    for (&at, ways) in a {
        if let Some(there) = b.get(&at) {
            if block(ways) || block(there) || !ways.is_disjoint(there) {
                same += 1;
            } else {
                clash += 1;
            }
        } else if ways.iter().any(|w| {
            w.0 <= 8
                && b.range(at + 1..at + i64::from(w.0).max(1))
                    .any(|(_, there)| there.iter().all(|w| w.0 <= 8))
        }) {
            clash += 1;
        }
    }
    (same, clash)
}

impl Spread {
    /// Forms groups from everything that has no class yet.
    pub fn group(&mut self) {
        let (mut graph, edges) = self.holders();
        let own = graph.shapes.clone();
        let last = |s: &Shape| s.keys().next_back().copied().unwrap_or(-1);

        let mut callers: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
        let mut incoming: HashMap<usize, BTreeSet<usize>> = HashMap::new();
        for &(from, to) in &edges {
            if let Holder::Argument(_) = graph.holders[to] {
                incoming.entry(to).or_default().insert(from);
                callers.entry(to).or_default().insert(from);
            }
        }
        // Functions whose callers hand them objects of several kinds.
        let mut general = vec![false; graph.holders.len()];
        for (&to, from) in &callers {
            let larger = from.iter().filter(|&&a| last(&own[a]) > last(&own[to]));
            let larger: Vec<usize> = larger.copied().take(COMPARED).collect();
            let (mut clashes, mut pairs) = (0, 0);
            for (n, &a) in larger.iter().enumerate() {
                for &b in &larger[..n] {
                    pairs += 1;
                    clashes += usize::from(compare(&own[a], &own[b]).1 > 0);
                }
            }
            general[to] = 4 * clashes > pairs;
        }

        let mut order: Vec<(usize, usize)> = edges.iter().copied().collect();
        order.sort_unstable_by_key(|&(a, b)| (graph.holders[a], graph.holders[b]));
        for need in [3, 2, 1, 0] {
            for &(from, to) in &order {
                if general[to] && last(&own[from]) > last(&own[to]) {
                    continue;
                }
                let (mut a, mut b) = (graph.root(from), graph.root(to));
                if a == b {
                    continue;
                }
                let (same, clash) = compare(&graph.shapes[a], &graph.shapes[b]);
                if clash > 0 || same < need {
                    continue;
                }
                let callers = incoming.get(&to).map_or(0, BTreeSet::len);
                if need <= 1 && callers > 3 && graph.shapes[to].len() <= 2 {
                    continue;
                }
                if graph.shapes[a].len() < graph.shapes[b].len() {
                    std::mem::swap(&mut a, &mut b);
                }
                graph.parent[b] = a;
                let shape = graph.shapes[b].clone();
                for (at, ways) in shape {
                    graph.shapes[a].entry(at).or_default().extend(ways);
                }
            }
        }

        let mut groups: BTreeMap<usize, Vec<Holder>> = BTreeMap::new();
        for at in 0..graph.holders.len() {
            let root = graph.root(at);
            groups.entry(root).or_default().push(graph.holders[at]);
        }
        for (root, holders) in groups {
            let kept =
                |h: &Holder| matches!(h, Holder::Field(_) | Holder::Cell(_) | Holder::Result(_));
            let functions = holders.iter().any(|h| matches!(h, Holder::Argument(_)));
            let shape = &graph.shapes[root];
            if shape.is_empty() || !(functions && holders.len() > 1 || holders.iter().any(kept)) {
                continue;
            }
            let class = Class::Group(self.groups);
            self.groups += 1;
            self.name(class, &holders);
            let known = self.known.entry(class).or_default();
            for (&at, ways) in shape {
                let counts = known.entry(at).or_default();
                for &way in ways {
                    *counts.entry(way).or_default() += 1;
                }
            }
        }
    }

    fn name(&mut self, class: Class, holders: &[Holder]) {
        let place = (class, 0);
        for &holder in holders {
            match holder {
                Holder::Argument(key) => {
                    let finding = Finding::of(place, Ground::Group);
                    self.arguments.insert(key, finding);
                }
                Holder::Cell(at) => {
                    self.cells.entry(at).or_insert(place);
                }
                Holder::Field(field) => {
                    self.fields.entry(field).or_insert(place);
                }
                Holder::Result(f) => {
                    self.results.entry(f).or_insert(Returned::Typed(place));
                }
                Holder::Object(at) => {
                    self.objects.entry(at).or_insert(place);
                }
                Holder::Local(_, _) => {}
            }
        }
    }

    /// Everything that holds an object of unknown class, how it is read, and what is handed
    /// from one to the other.
    fn holders(&self) -> (Graph, BTreeSet<(usize, usize)>) {
        let mut graph = Graph::default();
        let mut edges = BTreeSet::new();
        for (&(f, n), shape) in &self.shapes {
            let key = self.key(f, n);
            if !self.arguments.contains_key(&key) {
                let at = graph.add(Holder::Argument(key));
                for (&offset, ways) in shape {
                    graph.shapes[at].entry(offset).or_default().extend(ways);
                }
            }
        }
        for (n, f) in self.code.facts.iter().enumerate() {
            let types = self.types(n);
            let holder = |node: Node| self.holder(f, node, &types);
            let holders: Vec<Option<Holder>> = (0..f.values.len() as Node).map(holder).collect();
            for a in &f.accesses {
                if let Some(holder) = holders[a.value as usize] {
                    if !matches!(f.values[a.value as usize], Value::Stack(_)) {
                        let at = graph.add(holder);
                        let ways = graph.shapes[at].entry(a.offset).or_default();
                        ways.insert((a.width, a.kind));
                    }
                }
            }
            for call in &f.calls {
                let Target::Direct(to) = call.target else {
                    continue;
                };
                for (place, n) in f.arguments(call).iter().zip(0u8..) {
                    let Some((value, 0)) = *place else { continue };
                    let key = self.key(to, n);
                    if !self.shapes.contains_key(&(to, n)) || self.arguments.contains_key(&key) {
                        continue;
                    }
                    let to = Holder::Argument(key);
                    if let Some(from) = holders[value as usize].filter(|&h| h != to) {
                        edges.insert((graph.add(from), graph.add(to)));
                    }
                }
            }
            for s in &f.stores {
                let (Some(what), 0) = (holders[s.what.0 as usize], s.what.1) else {
                    continue;
                };
                let to = match f.values[s.to.0 as usize] {
                    Value::Stack(_) => continue,
                    Value::Constant(c) if self.cells.contains_key(&(c + s.to.1)) => continue,
                    Value::Constant(c) => Holder::Cell(c + s.to.1),
                    _ => match types[s.to.0 as usize] {
                        Some(t) => Holder::Field(self.owner((t.0, t.1 + s.to.1))),
                        None => continue,
                    },
                };
                edges.insert((graph.add(what), graph.add(to)));
            }
            if let [Some((value, 0))] = f.returns[..] {
                let argument = matches!(f.values[value as usize], Value::Argument(_));
                let known =
                    self.results.contains_key(&f.start) || self.allocators.contains(&f.start);
                if let (Some(from), false, false) = (holders[value as usize], argument, known) {
                    let to = graph.add(Holder::Result(f.start));
                    edges.insert((graph.add(from), to));
                }
            }
        }
        (graph, edges)
    }

    fn holder(
        &self,
        f: &crate::values::Facts,
        node: Node,
        types: &[Option<Typed>],
    ) -> Option<Holder> {
        let local = Some(Holder::Local(f.start, node));
        let value = f.values[node as usize];
        if let Value::Argument(n) = value {
            let key = self.key(f.start, n);
            return (!self.arguments.contains_key(&key)).then_some(Holder::Argument(key));
        }
        if types[node as usize].is_some() {
            return None;
        }
        match value {
            Value::Load {
                base,
                offset,
                width: 8,
            } => match (f.values[base as usize], types[base as usize]) {
                (Value::Constant(c), _) => Some(Holder::Cell(c + offset)),
                (Value::Stack(_), _) | (_, None) => local,
                (_, Some(t)) => Some(Holder::Field(self.owner((t.0, t.1 + offset)))),
            },
            Value::Result(call) => match f.calls.get(call as usize).map(|c| c.target) {
                Some(Target::Direct(to))
                    if !self.allocators.contains(&to)
                        && !matches!(self.results.get(&to), Some(Returned::Argument(_, _))) =>
                {
                    Some(Holder::Result(to))
                }
                _ => local,
            },
            Value::Stack(_) => local,
            Value::Constant(c) if self.is_address(c) => Some(Holder::Object(c)),
            _ => None,
        }
    }
}
