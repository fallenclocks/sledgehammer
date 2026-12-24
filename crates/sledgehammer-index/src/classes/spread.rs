//! Spreads classes over the program: from the functions whose class is known to the values
//! they hand on, and from there to the next function.
//!
//! A class is accepted for an argument only when the callers agree and the function reads the
//! object the way other functions read objects of that class. Accepted once, it stays.
//! Conflicts stay open.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use super::cleanup::{Cleanups, Object};
use super::tables::{Code, Counter, Table, Tables};
use crate::values::Layout;
use crate::values::{Facts, Kind, Node, Place, Target, Value};

/// A class without a name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) enum Class {
    /// By its table of virtual functions.
    Table(Table),
    /// By the function that destroys its objects.
    Destructor(u32),
    /// Objects that functions hand to each other and read alike.
    Group(u32),
}

/// A place in an object: a class and an offset in it.
pub(super) type Typed = (Class, i64);

/// Why a class was accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) enum Ground {
    /// A virtual function, constructor or destructor of the class.
    Own,
    /// What flows in and how it is used say the same.
    Both,
    /// Only how the value is used.
    Used,
    /// One caller hands it on.
    One,
    /// Several do.
    Many,
    /// All callers agree, and the use fits an object at the start of theirs.
    First,
    /// The class is a group.
    Group,
}

/// An argument that a class is found for. Virtual functions that stand for each other in the
/// tables of related classes share the ones after the first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) enum Argument {
    Of(u32, u8),
    Virtual { root: Table, slot: u32, n: u8 },
}

/// How a class was found for an argument.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Finding {
    pub place: Typed,
    pub ground: Ground,
    /// Reads and writes that fit what is known of the class.
    pub fits: u32,
    /// Those that nothing is known about yet.
    pub news: u32,
    /// Those that speak against it.
    pub clashes: u32,
    /// Calls that hand on this class.
    pub calls: u32,
    /// Calls that hand on something unknown.
    pub unknown: u32,
}

impl Finding {
    pub fn of(place: Typed, ground: Ground) -> Self {
        Finding {
            place,
            ground,
            fits: 0,
            news: 0,
            clashes: 0,
            calls: 0,
            unknown: 0,
        }
    }
}

/// What a function returns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Returned {
    /// One of its arguments and an offset.
    Argument(u8, i64),
    Typed(Typed),
}

/// Widths and kinds seen at each offset.
pub(super) type Shape = BTreeMap<i64, BTreeSet<(u8, Kind)>>;

/// Everything found out so far.
pub(super) struct Spread {
    pub code: Code,
    pub tables: Tables,
    pub layout: Layout,
    /// How each function reads what its arguments point to.
    pub shapes: BTreeMap<(u32, u8), Shape>,
    /// Arguments that are really used.
    used: HashSet<(u32, u8)>,
    /// Virtual functions that stand at one place in the tables of one family.
    families: HashMap<u32, (Table, u32)>,
    members: BTreeMap<Argument, Vec<(u32, u8)>>,
    /// Constructors that call the destructors of these places.
    pub cleanups: HashMap<u32, Vec<(Object, u32)>>,
    /// Functions that give fresh memory, or hand it on.
    pub allocators: BTreeSet<u32>,
    /// What is known about reads and writes of each class.
    pub known: HashMap<Class, BTreeMap<i64, Counter<(u8, Kind)>>>,
    pub sizes: BTreeMap<Class, i64>,
    pub arguments: BTreeMap<Argument, Finding>,
    /// Classes of what members point to.
    pub fields: BTreeMap<Typed, Typed>,
    /// The same for pointers at fixed addresses.
    pub cells: BTreeMap<i64, Typed>,
    /// Objects at fixed addresses.
    pub objects: BTreeMap<i64, Typed>,
    pub results: BTreeMap<u32, Returned>,
    /// Classes of other values, by function.
    locals: Vec<Vec<(Node, Typed)>>,
    /// Objects of another class that stand at a place in a class.
    pub embedded: BTreeMap<Typed, Class>,
    pub groups: u32,
}

/// Constants below this are numbers, not addresses.
const SMALL: i64 = 4096;
/// Rounds after which spreading ends.
const ROUNDS: usize = 40;
/// Virtual functions that one call may go to before only the closest counts.
const MAX_TARGETS: usize = 40;

/// The outcome of looking at all votes for one value.
enum Verdict {
    Nothing,
    Conflict,
    Class(Typed, Ground),
}

/// Votes collected in one round.
struct Votes<K> {
    /// Classes that flow into the value.
    flows: BTreeMap<K, Counter<Typed>>,
    /// Classes that the value is used as.
    uses: BTreeMap<K, Counter<Typed>>,
    /// Values of no known class that flow in.
    unknown: BTreeMap<K, u32>,
}

impl<K> Default for Votes<K> {
    fn default() -> Self {
        Votes {
            flows: BTreeMap::new(),
            uses: BTreeMap::new(),
            unknown: BTreeMap::new(),
        }
    }
}

impl<K: Ord + Copy> Votes<K> {
    fn flow(&mut self, key: K, place: Typed) {
        *self.flows.entry(key).or_default().entry(place).or_default() += 1;
    }

    fn uses(&mut self, key: K, place: Typed) {
        *self.uses.entry(key).or_default().entry(place).or_default() += 1;
    }

    fn unknown(&mut self, key: K, n: u32) {
        *self.unknown.entry(key).or_default() += n;
    }

    fn keys(&self) -> BTreeSet<K> {
        self.flows.keys().chain(self.uses.keys()).copied().collect()
    }

    fn unknown_of(&self, key: &K) -> u32 {
        self.unknown.get(key).copied().unwrap_or(0)
    }
}

fn total(votes: Option<&Counter<Typed>>) -> u32 {
    votes.map_or(0, |v| v.values().sum())
}

#[derive(Default)]
struct Round {
    arguments: Votes<Argument>,
    fields: Votes<Typed>,
    cells: Votes<i64>,
    objects: Votes<i64>,
    results: Votes<u32>,
    /// Results that are one of the function's arguments.
    handed_back: BTreeMap<u32, Returned>,
    /// Functions that use a result as some class.
    askers: BTreeMap<u32, BTreeSet<u32>>,
    embedded: BTreeMap<Typed, Counter<Class>>,
}

impl Spread {
    pub fn new(layout: Layout, code: Code, tables: Tables, cleanups: &Cleanups) -> Self {
        let sizes = tables.sizes.iter();
        let sizes = sizes.map(|(&t, &size)| (Class::Table(t), size)).collect();
        let locals = vec![Vec::new(); code.facts.len()];
        let mut s = Spread {
            code,
            tables,
            layout,
            shapes: BTreeMap::new(),
            used: HashSet::new(),
            families: HashMap::new(),
            members: BTreeMap::new(),
            cleanups: HashMap::new(),
            allocators: BTreeSet::new(),
            known: HashMap::new(),
            sizes,
            arguments: BTreeMap::new(),
            fields: BTreeMap::new(),
            cells: BTreeMap::new(),
            objects: BTreeMap::new(),
            results: BTreeMap::new(),
            locals,
            embedded: BTreeMap::new(),
            groups: 0,
        };
        for c in &cleanups.list {
            let destructor = s.code.resolve(c.destructor);
            let list = s.cleanups.entry(c.function).or_default();
            list.push((c.object, destructor));
        }
        s.find_families();
        s.find_used();
        s.find_allocators();
        s.seed(cleanups);
        s
    }

    /// The address of something that the program can write, and not a number.
    pub fn is_address(&self, c: i64) -> bool {
        c >= SMALL && self.layout.is_variable(c)
    }

    /// The name under which findings for argument `n` of `function` are kept.
    pub fn key(&self, function: u32, n: u8) -> Argument {
        match self.families.get(&function) {
            Some(&(root, slot)) if n > 0 => Argument::Virtual { root, slot, n },
            _ => Argument::Of(function, n),
        }
    }

    fn find_families(&mut self) {
        for (&f, slots) in &self.tables.slots {
            let one_slot = slots.iter().all(|s| s.1 == slots[0].1);
            if !one_slot || self.code.get(f).is_none_or(|f| f.values.is_empty()) {
                continue;
            }
            let root = |t: Table| *self.tables.chain(t).last().expect("the table itself");
            let first = root(slots[0].0);
            if slots.iter().all(|s| root(s.0) == first) {
                self.families.insert(f, (first, slots[0].1));
            }
        }
        for f in &self.code.facts {
            for n in 0..4 {
                let key = self.key(f.start, n);
                self.members.entry(key).or_default().push((f.start, n));
            }
        }
    }

    /// Which arguments each function uses, and how it reads what they point to.
    fn find_used(&mut self) {
        let mut handed: BTreeMap<(u32, u8), Vec<(u32, u8)>> = BTreeMap::new();
        for f in &self.code.facts {
            let argument = |v: Node| match f.values[v as usize] {
                Value::Argument(n) => Some((f.start, n)),
                _ => None,
            };
            for a in &f.accesses {
                if let Some(key) = argument(a.value) {
                    let shape = self.shapes.entry(key).or_default();
                    shape.entry(a.offset).or_default().insert((a.width, a.kind));
                }
            }
            for value in &f.values {
                if let Value::Element { base, .. } = *value {
                    if let Some(key) = argument(base) {
                        self.shapes.entry(key).or_default();
                    }
                }
            }
            for call in &f.calls {
                for (place, n) in f.arguments(call).iter().zip(0u8..) {
                    let Some(key) = place.and_then(|p| argument(p.0)) else {
                        continue;
                    };
                    match call.target {
                        Target::Direct(to) if self.code.position(to).is_some() => {
                            handed.entry((to, n)).or_default().push(key);
                        }
                        Target::Direct(to) => {
                            if n < 1 || self.tables.free.contains(&to) {
                                self.used.insert(key);
                            }
                        }
                        Target::Unknown if n > 0 => {}
                        Target::Virtual { .. } | Target::Pointer | Target::Unknown => {
                            self.used.insert(key);
                        }
                    }
                }
            }
            for s in f.stores.iter().filter(|s| s.what.1 == 0) {
                self.used.extend(argument(s.what.0));
            }
        }
        self.used.extend(self.shapes.keys());
        let mut work: Vec<(u32, u8)> = self.used.iter().copied().collect();
        while let Some(key) = work.pop() {
            for &from in handed.get(&key).into_iter().flatten() {
                if self.used.insert(from) {
                    work.push(from);
                }
            }
        }
    }

    fn find_allocators(&mut self) {
        self.allocators
            .extend(self.tables.allocators.keys().copied());
        loop {
            let hands_on = |f: &Facts| {
                let mut fresh = false;
                for place in &f.returns {
                    match place.map(|p| f.values[p.0 as usize]) {
                        Some(Value::Result(call)) => {
                            if let Some(Target::Direct(to)) =
                                f.calls.get(call as usize).map(|c| c.target)
                            {
                                fresh |= self.allocators.contains(&to);
                            }
                        }
                        Some(Value::Constant(_)) | None => {}
                        _ => return false,
                    }
                }
                fresh && f.size < 40
            };
            let new: Vec<u32> = self
                .code
                .facts
                .iter()
                .filter(|f| {
                    !self.allocators.contains(&f.start)
                        && !self.tables.builders.contains_key(&f.start)
                        && hands_on(f)
                })
                .map(|f| f.start)
                .collect();
            if new.is_empty() {
                return;
            }
            self.allocators.extend(new);
        }
    }

    /// The functions whose class is known from the start.
    fn seed(&mut self, cleanups: &Cleanups) {
        let whole = |t: Table| {
            let (owner, at) = self.tables.whole(t);
            (Class::Table(owner), at)
        };
        let mut seeds: BTreeMap<u32, Typed> = BTreeMap::new();
        for &f in self.tables.slots.keys() {
            if let Some(table) = self.tables.introduces(f) {
                seeds.insert(f, whole(table));
            }
        }
        for (&f, &table) in &self.tables.builders {
            seeds.entry(f).or_insert_with(|| whole(table));
        }
        // Sizes from memory freed after a destructor ran, and from arrays of objects.
        let mut sizes: BTreeMap<u32, Counter<i64>> = BTreeMap::new();
        for f in &self.code.facts {
            let mut ran: HashMap<Place, BTreeSet<u32>> = HashMap::new();
            for call in &f.calls {
                let (Target::Direct(to), Some(object)) = (call.target, f.argument(call, 0)) else {
                    continue;
                };
                if self.tables.free.contains(&to) && object.1 == 0 {
                    if let Some(size) = f.constant(f.argument(call, 1)) {
                        for &d in ran.get(&object).into_iter().flatten() {
                            *sizes.entry(d).or_default().entry(size).or_default() += 1;
                        }
                        continue;
                    }
                }
                ran.entry(object).or_default().insert(to);
                if let (
                    Value::Element {
                        stride, offset: 0, ..
                    },
                    0,
                ) = (f.values[object.0 as usize], object.1)
                {
                    if stride >= 8 {
                        let votes = sizes.entry(to).or_default();
                        *votes.entry(i64::from(stride)).or_default() += 1;
                    }
                }
            }
        }
        for &d in &cleanups.destructors {
            let d = self.code.resolve(d);
            if !self.tables.slots.contains_key(&d) && !self.tables.builders.contains_key(&d) {
                if let Some(votes) = sizes.get(&d) {
                    let all: u32 = votes.values().sum();
                    match super::tables::most_common(votes) {
                        Some((size, n)) if 10 * n >= 7 * all => {
                            self.sizes.insert(Class::Destructor(d), size);
                        }
                        _ => {}
                    }
                }
            }
            let plain = !seeds.contains_key(&d)
                && !self.tables.slots.contains_key(&d)
                && !self.tables.free.contains(&d);
            if plain && self.code.get(d).is_some_and(touches_object) {
                seeds.insert(d, (Class::Destructor(d), 0));
            }
        }
        for (f, place) in seeds {
            let finding = Finding::of(place, Ground::Own);
            self.arguments.insert(Argument::Of(f, 0), finding);
            self.learn(place, (f, 0));
        }
    }

    /// Adds what one function reads of its argument to what is known of the class.
    fn learn(&mut self, (class, offset): Typed, from: (u32, u8)) {
        let Some(shape) = self.shapes.get(&from) else {
            return;
        };
        let known = self.known.entry(class).or_default();
        for (at, ways) in shape {
            let counts = known.entry(at + offset).or_default();
            for &way in ways {
                *counts.entry(way).or_default() += 1;
            }
        }
    }

    /// The class and its parents, the closest first.
    pub fn chain(&self, class: Class) -> Vec<Class> {
        match class {
            Class::Table(t) => self.tables.chain(t).into_iter().map(Class::Table).collect(),
            _ => vec![class],
        }
    }

    pub fn derives(&self, class: Class, above: Class) -> bool {
        match (class, above) {
            (Class::Table(c), Class::Table(a)) => self.tables.derives(c, a),
            _ => class == above,
        }
    }

    fn depth(&self, class: Class) -> usize {
        match class {
            Class::Table(t) => self.tables.chain(t).len(),
            _ => 1,
        }
    }

    fn common_parent(&self, classes: impl Iterator<Item = Class> + Clone) -> Option<Class> {
        let tables = classes.clone().map(|c| match c {
            Class::Table(t) => Some(t),
            _ => None,
        });
        match tables.collect::<Option<Vec<Table>>>() {
            Some(tables) => self.tables.common_parent(tables).map(Class::Table),
            None => {
                let mut classes = classes;
                let first = classes.next()?;
                classes.all(|c| c == first).then_some(first)
            }
        }
    }

    fn decide(&self, flows: Option<&Counter<Typed>>, uses: Option<&Counter<Typed>>) -> Verdict {
        let mut flow = None;
        if let Some(votes) = flows.filter(|v| !v.is_empty()) {
            let common = if votes.len() == 1 {
                votes.keys().next().copied()
            } else if votes.keys().all(|p| p.1 == 0) {
                self.common_parent(votes.keys().map(|p| p.0))
                    .map(|c| (c, 0))
            } else {
                None
            };
            flow = common.or_else(|| {
                let (best, n) = super::tables::most_common(votes)?;
                (n >= 8 && 10 * n >= 9 * total(Some(votes))).then_some(best)
            });
            if flow.is_none() {
                return Verdict::Conflict;
            }
        }
        let mut used = None;
        if let Some(votes) = uses.filter(|v| !v.is_empty()) {
            let depth = |p: &Typed| if p.1 == 0 { self.depth(p.0) } else { 0 };
            let best = *votes.keys().rev().max_by_key(|p| depth(p)).expect("some");
            let agree =
                |p: &Typed| *p == best || p.1 == 0 && best.1 == 0 && self.derives(best.0, p.0);
            if !votes.keys().all(agree) {
                return Verdict::Conflict;
            }
            used = Some(best);
        }
        match (flow, used) {
            (Some(f), Some(u)) if f == u => Verdict::Class(u, Ground::Both),
            (Some(f), Some(u)) if f.1 == 0 && u.1 == 0 => {
                if self.derives(f.0, u.0) || self.derives(u.0, f.0) {
                    Verdict::Class(u, Ground::Both)
                } else if flows.is_some_and(|v| v.len() == 1) {
                    Verdict::Class(f, Ground::First)
                } else {
                    Verdict::Conflict
                }
            }
            (Some(_), Some(_)) => Verdict::Conflict,
            (None, Some(u)) => Verdict::Class(u, Ground::Used),
            (Some(f), None) if total(flows) < 2 => Verdict::Class(f, Ground::One),
            (Some(f), None) => Verdict::Class(f, Ground::Many),
            (None, None) => Verdict::Nothing,
        }
    }

    /// Takes over parents and sizes of classes from elsewhere, as [`Tables::learn`] does.
    pub fn take_over(&mut self, above: &[(Table, Table)], sizes: &[(Table, i64)]) -> usize {
        let sizes_here = sizes.iter().map(|&(t, size)| (Class::Table(t), size));
        self.sizes.extend(sizes_here);
        self.tables.learn(above, sizes)
    }

    /// The class that a member belongs to: the highest parent that is large enough for it.
    pub fn owner(&self, (class, offset): Typed) -> Typed {
        let chain = self.chain(class);
        let above = chain
            .iter()
            .rev()
            .find(|c| self.sizes.get(c).is_some_and(|&size| offset < size));
        (*above.unwrap_or(&class), offset)
    }

    /// Reads and writes of an argument that fit a class, clash with it, and are new.
    fn compare(&self, argument: (u32, u8), (class, offset): Typed) -> (u32, u32, u32) {
        let (mut fits, mut clashes, mut news) = (0, 0, 0);
        let Some(shape) = self.shapes.get(&argument) else {
            return (0, 0, 0);
        };
        let chain = self.chain(class);
        let size = self.sizes.get(&class).copied();
        let block = |w: &(u8, Kind)| w.1 == Kind::Block;
        for (at, ways) in shape {
            let at = at + offset;
            for way in ways {
                let width = i64::from(way.0);
                let slack = if width > 8 { 8 } else { 0 };
                if at < 0 || size.is_some_and(|size| at + width > size + slack) {
                    clashes += 3;
                    continue;
                }
                let mut same = false;
                let mut clash = false;
                for known in chain.iter().filter_map(|c| self.known.get(c)) {
                    if let Some(there) = known.get(&at) {
                        if block(way) || there.keys().any(|w| w == way || block(w)) {
                            same = true;
                            break;
                        }
                        clash = true;
                    } else if width <= 8 {
                        // Something else overlaps, and does not stand inside this.
                        clash |= known.range(at - 7..at + width).any(|(&other, there)| {
                            there.keys().any(|w| {
                                let end = other + i64::from(w.0);
                                w.0 <= 8 && end > at && !(at <= other && end <= at + width)
                            })
                        });
                    }
                }
                match (same, clash) {
                    (true, _) => fits += 1,
                    (false, true) => clashes += 1,
                    (false, false) => news += 1,
                }
            }
        }
        (fits, clashes, news)
    }

    fn field(&self, (class, offset): Typed) -> Option<Typed> {
        self.chain(class)
            .into_iter()
            .find_map(|c| self.fields.get(&(c, offset)).copied())
    }

    /// The table that an object has at a place.
    fn table_at(&self, (class, offset): Typed) -> Option<Table> {
        match class {
            Class::Table(t) => self.tables.table_at(t, offset),
            _ => None,
        }
    }

    /// The closest virtual function that a call may go to, and all of them.
    fn virtual_targets(&self, object: Typed, slot: i64) -> Option<(u32, Vec<u32>)> {
        let table = self.table_at(object)?;
        let slot = usize::try_from(slot).ok()? / 8;
        let closest = *self.tables.entries[&table].get(slot)?;
        let below = &self.tables.below[&table];
        let all: BTreeSet<u32> = below
            .iter()
            .filter_map(|t| self.tables.entries[t].get(slot).copied())
            .collect();
        if all.len() > MAX_TARGETS {
            return Some((closest, vec![closest]));
        }
        Some((closest, all.into_iter().collect()))
    }

    /// The class of every value of a function.
    pub fn types(&self, n: usize) -> Vec<Option<Typed>> {
        let f = &self.code.facts[n];
        let mut types: Vec<Option<Typed>> = Vec::with_capacity(f.values.len());
        let locals = &self.locals[n];
        for (value, node) in f.values.iter().zip(0..) {
            let known = match *value {
                Value::Argument(n) => self.arguments.get(&self.key(f.start, n)).map(|x| x.place),
                Value::Load {
                    base,
                    offset,
                    width: 8,
                } => match f.values[base as usize] {
                    Value::Constant(c) => self.cells.get(&(c + offset)).copied(),
                    Value::Stack(_) => None,
                    _ => types[base as usize].and_then(|t| self.field((t.0, t.1 + offset))),
                },
                Value::Load { .. } | Value::Stack(_) => None,
                Value::Element {
                    base,
                    stride,
                    offset,
                } => types[base as usize]
                    .filter(|t| {
                        offset != 0
                            || stride == 0
                            || self
                                .sizes
                                .get(&t.0)
                                .is_none_or(|&size| size == i64::from(stride))
                            || matches!(f.values[base as usize], Value::Element { .. })
                    })
                    .map(|t| (t.0, t.1 + offset)),
                Value::Constant(c) => self.objects.get(&c).copied(),
                Value::Result(call) => self.result(f, call, &types),
            };
            let local = || {
                let at = locals.binary_search_by_key(&node, |l| l.0).ok()?;
                Some(locals[at].1)
            };
            types.push(known.or_else(local));
        }
        types
    }

    fn result(&self, f: &Facts, call: u32, types: &[Option<Typed>]) -> Option<Typed> {
        let type_of = |v: Node| types.get(v as usize).copied().flatten();
        let call = f.calls.get(call as usize)?;
        let function = match call.target {
            Target::Direct(to) => to,
            Target::Virtual { object, slot } => {
                let t = type_of(object.0)?;
                let table = self.table_at((t.0, t.1 + object.1))?;
                let slot = usize::try_from(slot).ok()? / 8;
                *self.tables.entries[&table].get(slot)?
            }
            Target::Pointer | Target::Unknown => return None,
        };
        match *self.results.get(&function)? {
            Returned::Typed(t) => Some(t),
            Returned::Argument(n, offset) => {
                let (v, o) = f.argument(call, usize::from(n))?;
                type_of(v).map(|t| (t.0, t.1 + o + offset))
            }
        }
    }

    /// An object that starts where another class has it as a member is that object.
    fn inner(&self, place: Typed) -> Typed {
        match self.embedded.get(&place) {
            Some(&class) => (class, 0),
            None => place,
        }
    }

    /// Looks at one function and collects what it says. Returns the classes that its own
    /// values are used as.
    fn look(&self, n: usize, round: &mut Round) -> Vec<(Node, Typed)> {
        let f = &self.code.facts[n];
        let types = self.types(n);
        let mut own: BTreeMap<Node, Counter<Typed>> = BTreeMap::new();
        let mut look = Look {
            spread: self,
            f,
            types: &types,
            round,
            own: &mut own,
        };
        look.stored_tables();
        look.cleanups();
        look.calls();
        look.stores();
        look.returns();
        let mut locals = self.locals[n].clone();
        for (node, votes) in own {
            if let Verdict::Class(place, _) = self.decide(None, Some(&votes)) {
                match locals.binary_search_by_key(&node, |l| l.0) {
                    Ok(at) => locals[at].1 = place,
                    Err(at) => locals.insert(at, (node, place)),
                }
            }
        }
        locals
    }

    /// Goes on until nothing new comes.
    pub fn run(&mut self) {
        for _ in 0..ROUNDS {
            let mut round = Round::default();
            let locals = (0..self.code.facts.len())
                .map(|n| self.look(n, &mut round))
                .collect();
            let new = self.accept_arguments(&round.arguments)
                + self.accept_others(&round)
                + self.accept_results(&round);
            self.embedded = self.accept_embedded(&round.embedded);
            self.locals = locals;
            if new < 3 {
                return;
            }
        }
    }

    fn accept_arguments(&mut self, votes: &Votes<Argument>) -> usize {
        let mut new = 0;
        for key in votes.keys() {
            if self.arguments.contains_key(&key) {
                continue;
            }
            let (flows, uses) = (votes.flows.get(&key), votes.uses.get(&key));
            let Verdict::Class(place, ground) = self.decide(flows, uses) else {
                continue;
            };
            let calls = total(flows);
            let unknown = votes.unknown_of(&key);
            let sharing = self.members.get(&key).cloned().unwrap_or_default();
            let (mut fits, mut clashes, mut news) = (0, 0, 0);
            for &argument in &sharing {
                let (f, c, n) = self.compare(argument, place);
                (fits, clashes, news) = (fits + f, clashes + c, news + n);
            }
            let class = place.0;
            let one_table = matches!(class, Class::Table(_));
            let known_share = |percent: u32| 100 * calls >= percent * (calls + unknown);
            let sound = calls >= 2 && unknown == 0;
            if clashes > 0 && 10 * clashes >= fits + clashes
                || calls > 0 && !known_share(if fits >= 2 && news <= fits { 50 } else { 75 })
                // Read, but nowhere like the class.
                || fits + news > 0 && fits == 0
                || news > fits + 1 && !sound
                || place.1 != 0 && matches!(class, Class::Destructor(_))
                // Only handed on: may be a larger object that starts with this one.
                || calls == 0 && fits == 0
                || matches!(class, Class::Group(_)) && !(fits >= 2 && news == 0)
            {
                continue;
            }
            if !self.sizes.contains_key(&class) && !one_table && !(sound && uses.is_none()) {
                // Reads past everything known of a class of unknown size.
                let end = self.known.get(&class).into_iter().flatten();
                let end = end
                    .flat_map(|(o, ways)| ways.keys().map(move |w| o + i64::from(w.0)))
                    .max();
                let beyond = |argument: &(u32, u8)| {
                    let last = self.shapes.get(argument).and_then(|s| s.keys().next_back());
                    last.is_some_and(|o| o + place.1 >= end.unwrap_or(0))
                };
                if sharing.iter().any(beyond) {
                    continue;
                }
            }
            let finding = Finding {
                place,
                ground,
                fits,
                news,
                clashes,
                calls,
                unknown,
            };
            self.arguments.insert(key, finding);
            new += 1;
            if fits >= news {
                for argument in sharing {
                    self.learn(place, argument);
                }
            }
        }
        new
    }

    fn accept_others(&mut self, round: &Round) -> usize {
        fn accept<K: Ord + Copy>(
            spread: &Spread,
            known: &BTreeMap<K, Typed>,
            votes: &Votes<K>,
        ) -> Vec<(K, Typed)> {
            let mut new = Vec::new();
            for key in votes.keys() {
                if known.contains_key(&key) {
                    continue;
                }
                let (flows, uses) = (votes.flows.get(&key), votes.uses.get(&key));
                let Verdict::Class(place, _) = spread.decide(flows, uses) else {
                    continue;
                };
                let (n, unknown) = (total(flows), votes.unknown_of(&key));
                if n > 0 && n < unknown || n == 0 && unknown > total(uses) {
                    continue;
                }
                new.push((key, place));
            }
            new
        }
        let fields = accept(self, &self.fields, &round.fields);
        let cells = accept(self, &self.cells, &round.cells);
        let objects = accept(self, &self.objects, &round.objects);
        let new = fields.len() + cells.len() + objects.len();
        self.fields.extend(fields);
        self.cells.extend(cells);
        self.objects.extend(objects);
        new
    }

    fn accept_results(&mut self, round: &Round) -> usize {
        let mut new = Vec::new();
        let votes = &round.results;
        let asked = votes.keys();
        let all: BTreeSet<u32> = asked
            .into_iter()
            .chain(round.handed_back.keys().copied())
            .collect();
        for f in all {
            if self.results.contains_key(&f) || self.allocators.contains(&f) {
                continue;
            }
            if let Some(&back) = round.handed_back.get(&f) {
                new.push((f, back));
                continue;
            }
            let flows = votes.flows.get(&f);
            let mut uses = votes.uses.get(&f);
            let unknown = votes.unknown_of(&f);
            if flows.is_none() && round.askers.get(&f).is_none_or(|a| a.len() < 2)
                || flows.is_none() && unknown >= 2 && self.code.get(f).is_some()
            {
                uses = None;
            }
            if let Verdict::Class(place, _) = self.decide(flows, uses) {
                if flows.is_none() || unknown == 0 || uses.is_some() {
                    new.push((f, Returned::Typed(place)));
                }
            }
        }
        let n = new.len();
        self.results.extend(new);
        n
    }

    fn accept_embedded(&self, votes: &BTreeMap<Typed, Counter<Class>>) -> BTreeMap<Typed, Class> {
        let mut embedded = BTreeMap::new();
        for (&(class, offset), candidates) in votes {
            let candidates: Vec<Class> = candidates
                .keys()
                .copied()
                .filter(|&c| {
                    c != class
                        && (offset != 0 || !self.derives(class, c) && !self.derives(c, class))
                })
                .collect();
            let deepest = candidates.iter().rev().max_by_key(|&&c| self.depth(c));
            if let Some(&deepest) = deepest {
                if candidates.iter().all(|&c| self.derives(deepest, c)) {
                    embedded.insert((class, offset), deepest);
                }
            }
        }
        embedded
    }

    /// `(function, access, place)`, by position, of every read and write behind a value of known class.
    pub fn accesses(&self, mut each: impl FnMut(usize, usize, Typed)) {
        for (n, f) in self.code.facts.iter().enumerate() {
            let types = self.types(n);
            for (k, a) in f.accesses.iter().enumerate() {
                let Some((class, offset)) = types[a.value as usize] else {
                    continue;
                };
                match f.values[a.value as usize] {
                    Value::Constant(c) if !self.objects.contains_key(&c) => continue,
                    Value::Element { stride: 1 | 2, .. } if a.offset == 0 && a.value > 0 => {
                        continue
                    }
                    _ => {}
                }
                let place = (class, offset + a.offset);
                let slack = if a.width > 8 { 8 } else { 0 };
                let end = place.1 + i64::from(a.width);
                if self
                    .sizes
                    .get(&class)
                    .is_some_and(|size| end > size + slack)
                {
                    continue;
                }
                if place.1 < 0 || place.1 == 0 && matches!(class, Class::Table(_)) {
                    continue;
                }
                each(n, k, self.owner(place));
            }
        }
    }
}

/// A destructor that does something with the object itself, or with members of it.
fn touches_object(f: &Facts) -> bool {
    let first = |v: Node| f.values[v as usize] == Value::Argument(0);
    f.accesses.iter().any(|a| first(a.value))
        || f.calls
            .iter()
            .any(|c| f.argument(c, 0).is_some_and(|(v, o)| o > 0 && first(v)))
}

/// One function during one round.
struct Look<'a> {
    spread: &'a Spread,
    f: &'a Facts,
    types: &'a [Option<Typed>],
    round: &'a mut Round,
    own: &'a mut BTreeMap<Node, Counter<Typed>>,
}

impl Look<'_> {
    fn value(&self, v: Node) -> Value {
        self.f.values[v as usize]
    }

    fn embed(&mut self, place: Typed, class: Class) {
        *self
            .round
            .embedded
            .entry(place)
            .or_default()
            .entry(class)
            .or_default() += 1;
    }

    /// The value at `place` is used as `class`.
    fn used_as(&mut self, (value, offset): Place, class: Typed) {
        if let Some((own, at)) = self.types[value as usize] {
            if (at + offset > 0 || own != class.0) && class.1 == 0 {
                self.embed((own, at + offset), class.0);
            }
        }
        if offset != 0 {
            return;
        }
        match self.value(value) {
            Value::Argument(n) => {
                let key = self.spread.key(self.f.start, n);
                self.round.arguments.uses(key, class);
            }
            Value::Load {
                base,
                offset,
                width: 8,
            } => match (self.value(base), self.types[base as usize]) {
                (Value::Constant(c), known) => {
                    self.round.cells.uses(c + offset, class);
                    if let Some((own, at)) = known {
                        let owner = self.spread.owner((own, at + offset));
                        self.round.fields.uses(owner, class);
                    }
                }
                (Value::Stack(_), _) | (_, None) => {}
                (_, Some((own, at))) => {
                    let owner = self.spread.owner((own, at + offset));
                    self.round.fields.uses(owner, class);
                }
            },
            Value::Result(call) => {
                self.note_own(value, class);
                if let Some(Target::Direct(to)) = self.f.calls.get(call as usize).map(|c| c.target)
                {
                    self.round.results.uses(to, class);
                    let askers = self.round.askers.entry(to).or_default();
                    askers.insert(self.f.start);
                }
            }
            Value::Stack(_) => self.note_own(value, class),
            Value::Constant(c) => {
                if !self.spread.layout.is_code(c) && !self.spread.layout.is_constant(c) {
                    self.round.objects.uses(c, class);
                }
            }
            Value::Load { .. } | Value::Element { .. } => {}
        }
    }

    fn note_own(&mut self, value: Node, class: Typed) {
        let votes = self.own.entry(value).or_default();
        *votes.entry(class).or_default() += 1;
    }

    fn stored_tables(&mut self) {
        let tables = &self.spread.tables;
        let Some(stored) = tables.stored.get(&self.f.start) else {
            return;
        };
        let destructor = tables.destructors.contains(&self.f.start);
        for (to, list) in stored {
            let (first, last) = (list[0], list[list.len() - 1]);
            let class = |t: Table| {
                let (owner, at) = tables.whole(t);
                (Class::Table(owner), at)
            };
            match self.value(to.0) {
                Value::Result(_) | Value::Stack(_) | Value::Constant(_) | Value::Load { .. }
                    if to.1 == 0 =>
                {
                    self.used_as((to.0, 0), class(last));
                }
                _ => {
                    if let Some((own, at)) = self.types[to.0 as usize] {
                        let table = if destructor { first } else { last };
                        self.embed((own, at + to.1), class(table).0);
                    }
                }
            }
        }
    }

    fn cleanups(&mut self) {
        let Some(list) = self.spread.cleanups.get(&self.f.start) else {
            return;
        };
        let find = |value: Value| self.f.values.iter().position(|v| *v == value);
        for &(object, destructor) in list {
            let Some(known) = self.spread.arguments.get(&Argument::Of(destructor, 0)) else {
                continue;
            };
            let class = known.place;
            match object {
                Object::Member(offset) => {
                    if let Some(node) = find(Value::Argument(0)) {
                        if offset > 0 || self.types[node].is_some() {
                            self.used_as((node as Node, offset), class);
                        }
                    }
                }
                Object::Local(at) => {
                    if let Some(node) = find(Value::Stack(at)) {
                        self.used_as((node as Node, 0), class);
                    }
                }
            }
        }
    }

    fn calls(&mut self) {
        let spread = self.spread;
        for call in &self.f.calls {
            let targets = match call.target {
                Target::Direct(to) => vec![to],
                Target::Virtual { object, slot } => {
                    let known = self.types[object.0 as usize];
                    known
                        .and_then(|t| spread.virtual_targets((t.0, t.1 + object.1), slot))
                        .map_or(Vec::new(), |t| t.1)
                }
                Target::Pointer | Target::Unknown => continue,
            };
            let direct = matches!(call.target, Target::Direct(_));
            let mut done: Vec<Argument> = Vec::new();
            for to in targets {
                if spread.code.position(to).is_none() || spread.tables.free.contains(&to) {
                    continue;
                }
                for (&place, n) in self.f.arguments(call).iter().zip(0u8..) {
                    if !spread.used.contains(&(to, n)) {
                        continue;
                    }
                    let key = spread.key(to, n);
                    let Some((value, offset)) = place else {
                        self.round.arguments.unknown(key, 1);
                        continue;
                    };
                    if done.contains(&key) {
                        continue;
                    }
                    done.push(key);
                    if matches!(self.value(value), Value::Constant(c) if c < SMALL) {
                        continue;
                    }
                    match self.types[value as usize] {
                        Some(t) => {
                            let place = spread.inner((t.0, t.1 + offset));
                            self.round.arguments.flow(key, place);
                        }
                        None => self.round.arguments.unknown(key, 1),
                    }
                    if n == 0 && !direct {
                        continue;
                    }
                    if let Some(known) = spread.arguments.get(&key) {
                        self.used_as((value, offset), known.place);
                    }
                }
            }
        }
    }

    fn stores(&mut self) {
        let spread = self.spread;
        for s in &self.f.stores {
            let what = self.value(s.what.0);
            if let Value::Constant(c) = what {
                if c < SMALL || spread.layout.is_constant(c) || spread.layout.is_code(c) {
                    continue;
                }
            }
            let cell = match self.value(s.to.0) {
                Value::Constant(c) => Some(c + s.to.1),
                _ => None,
            };
            let field = match (self.value(s.to.0), self.types[s.to.0 as usize]) {
                (Value::Constant(_) | Value::Stack(_), _) | (_, None) => None,
                (_, Some(t)) => Some(spread.owner((t.0, t.1 + s.to.1))),
            };
            match self.types[s.what.0 as usize] {
                Some(t) => {
                    let place = spread.inner((t.0, t.1 + s.what.1));
                    if let Some(cell) = cell {
                        self.round.cells.flow(cell, place);
                    } else if let Some(field) = field {
                        self.round.fields.flow(field, place);
                    }
                }
                None => {
                    if let Some(cell) = cell {
                        self.round.cells.unknown(cell, 1);
                    } else if let Some(field) = field {
                        self.round.fields.unknown(field, 1);
                    }
                }
            }
            if s.what.1 == 0 && !matches!(what, Value::Constant(_)) {
                let known = match (cell, field) {
                    (Some(cell), _) => spread.cells.get(&cell).copied(),
                    (_, Some(_)) => {
                        self.types[s.to.0 as usize].and_then(|t| spread.field((t.0, s.to.1 + t.1)))
                    }
                    _ => None,
                };
                if let Some(class) = known {
                    self.used_as((s.what.0, 0), class);
                }
            }
        }
    }

    fn returns(&mut self) {
        let small = |p: &Place| matches!(self.value(p.0), Value::Constant(c) if c < SMALL);
        let returns: Vec<Option<Place>> = self
            .f
            .returns
            .iter()
            .copied()
            .filter(|r| r.as_ref().is_none_or(|p| !small(p)))
            .collect();
        let f = self.f.start;
        if let [Some((v, offset))] = returns[..] {
            if let Value::Argument(n) = self.value(v) {
                let back = Returned::Argument(n, offset);
                self.round.handed_back.insert(f, back);
                return;
            }
        }
        for place in &returns {
            match place.and_then(|(v, o)| Some((self.types[v as usize]?, o))) {
                Some((t, o)) => {
                    let place = self.spread.inner((t.0, t.1 + o));
                    self.round.results.flow(f, place);
                }
                None => {
                    let read = place.is_some_and(|p| matches!(self.value(p.0), Value::Load { .. }));
                    let n = if place.is_some() && !read { 2 } else { 1 };
                    self.round.results.unknown(f, n);
                }
            }
        }
        if let Some(&Returned::Typed(class)) = self.spread.results.get(&f) {
            for (value, _) in returns.into_iter().flatten().filter(|p| p.1 == 0) {
                self.used_as((value, 0), class);
            }
        }
    }
}
