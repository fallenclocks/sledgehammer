//! Class tables, and what the functions that store them tell: constructors, destructors,
//! parents and sizes.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use super::cleanup::Cleanups;
use crate::values::Program;
use crate::values::{self, Facts, Node, Place, Target, Value};

/// Tables of the virtual functions are known by the address of their first entry.
pub(super) type Table = u32;

/// The facts of every function, by address, with calls through plain jumps resolved.
pub(super) struct Code {
    pub facts: Vec<Facts>,
    index: HashMap<u32, u32>,
    jumps: HashMap<u32, u32>,
}

impl Code {
    pub fn new(program: &Program<'_>) -> Self {
        let mut facts = values::collect(program, true);
        let mut jumps = HashMap::new();
        for f in &facts {
            if let (1, [call]) = (f.size, f.calls.as_slice()) {
                if let (Target::Direct(to), true) = (call.target, call.last) {
                    jumps.insert(f.start, to);
                }
            }
        }
        let index = facts.iter().zip(0..).map(|(f, n)| (f.start, n)).collect();
        let mut code = Code {
            facts: Vec::new(),
            index,
            jumps,
        };
        for call in facts.iter_mut().flat_map(|f| &mut f.calls) {
            if let Target::Direct(to) = &mut call.target {
                *to = code.resolve(*to);
            }
        }
        code.facts = facts;
        code
    }

    /// The function that a function which only jumps leads to.
    pub fn resolve(&self, mut function: u32) -> u32 {
        for _ in 0..6 {
            match self.jumps.get(&function) {
                Some(&to) => function = to,
                None => break,
            }
        }
        function
    }

    pub fn position(&self, function: u32) -> Option<usize> {
        self.index.get(&function).map(|&n| n as usize)
    }

    pub fn get(&self, function: u32) -> Option<&Facts> {
        self.position(function).map(|n| &self.facts[n])
    }
}

/// How often something was seen. Ties go to the smaller key, so that every run gives the
/// same answer.
pub(super) type Counter<K> = BTreeMap<K, u32>;

pub(super) fn most_common<K: Ord + Copy>(counter: &Counter<K>) -> Option<(K, u32)> {
    let best = counter.iter().rev().max_by_key(|&(_, n)| n)?;
    Some((*best.0, *best.1))
}

/// Tables stored at one place of a function, in order.
type Stored = Vec<(Place, Vec<Table>)>;

/// Everything known about classes with a table.
#[derive(Default)]
pub(super) struct Tables {
    /// The functions in each table.
    pub entries: BTreeMap<Table, Vec<u32>>,
    /// `(table, position)` of each virtual function.
    pub slots: BTreeMap<u32, Vec<(Table, u32)>>,
    /// Tables that each function stores, by function.
    pub stored: BTreeMap<u32, Stored>,
    pub destructors: HashSet<u32>,
    /// The class that a constructor or destructor belongs to.
    pub builders: BTreeMap<u32, Table>,
    pub parent: BTreeMap<Table, Table>,
    /// A table that stands inside the objects of another class: that class and the offset.
    pub inside: BTreeMap<Table, (Table, i64)>,
    /// The same by offset.
    inside_at: HashMap<i64, Vec<(Table, Table)>>,
    /// Functions that give fresh memory, and the argument with its size.
    pub allocators: BTreeMap<u32, usize>,
    /// Functions that free memory.
    pub free: BTreeSet<u32>,
    pub sizes: BTreeMap<Table, i64>,
    /// Tables of classes that a table's class stands above, itself included.
    pub below: BTreeMap<Table, Vec<Table>>,
}

/// Plausible sizes of an object.
const SIZES: std::ops::Range<i64> = 8..1 << 22;

impl Tables {
    pub fn find(program: &Program<'_>, code: &Code, cleanups: &Cleanups) -> Self {
        let mut t = Tables::default();
        t.read_tables(program, code);
        t.read_stores(code);
        t.find_destructors(code, cleanups);
        t.find_parents(code);
        t.find_memory_functions(code);
        t.find_sizes(code);
        t.drop_smaller_parents();
        t.find_below();
        t
    }

    fn find_below(&mut self) {
        self.below.clear();
        for &table in self.entries.keys() {
            for above in self.chain(table) {
                self.below.entry(above).or_default().push(table);
            }
        }
    }

    /// Takes over what is known from elsewhere: `(class, one above it)`, and sizes. Gives the
    /// number of classes for which that was new.
    pub fn learn(&mut self, above: &[(Table, Table)], sizes: &[(Table, i64)]) -> usize {
        self.sizes.extend(sizes.iter().copied());
        let mut learned = 0;
        for &(table, parent) in above {
            if !self.derives(table, parent) && !self.derives(parent, table) {
                self.parent.insert(table, parent);
                learned += 1;
            }
        }
        self.find_below();
        learned
    }

    fn read_tables(&mut self, program: &Program<'_>, code: &Code) {
        let mut starts = BTreeSet::new();
        for f in &code.facts {
            for s in &f.stores {
                if let Value::Constant(c) = f.values[s.what.0 as usize] {
                    if program.is_constant(c) && program.code_pointer(c as u32).is_some() {
                        starts.insert(c as u32);
                    }
                }
            }
        }
        for &start in &starts {
            let entries: Vec<u32> = (start..)
                .step_by(8)
                .take_while(|at| *at == start || !starts.contains(at))
                .map_while(|at| program.code_pointer(at))
                .map(|f| code.resolve(f))
                .collect();
            for (&f, n) in entries.iter().zip(0..) {
                self.slots.entry(f).or_default().push((start, n));
            }
            self.entries.insert(start, entries);
        }
    }

    fn read_stores(&mut self, code: &Code) {
        for f in &code.facts {
            let mut stored: Stored = Vec::new();
            for s in &f.stores {
                let table = match f.values[s.what.0 as usize] {
                    Value::Constant(c) if self.entries.contains_key(&(c as u32)) => c as u32,
                    _ => continue,
                };
                match stored.iter_mut().find(|x| x.0 == s.to) {
                    Some((_, tables)) => {
                        if tables.last() != Some(&table) {
                            tables.push(table);
                        }
                    }
                    None => stored.push((s.to, vec![table])),
                }
            }
            if !stored.is_empty() {
                self.stored.insert(f.start, stored);
            }
        }
    }

    /// The function stores a table at the start of the object it gets.
    fn stores_own_table(&self, code: &Code, function: u32) -> bool {
        match (code.get(function), self.stored.get(&function)) {
            (Some(f), Some(stored)) => stored.iter().any(|(to, _)| f.is_argument(Some(*to), 0)),
            _ => false,
        }
    }

    fn find_destructors(&mut self, code: &Code, cleanups: &Cleanups) {
        let named: HashSet<u32> = cleanups
            .destructors
            .iter()
            .map(|&d| code.resolve(d))
            .collect();
        for &f in self.stored.keys() {
            if (self.slots.contains_key(&f) || named.contains(&f)) && self.stores_own_table(code, f)
            {
                self.destructors.insert(f);
            }
        }
        // The virtual one that also frees the memory calls the real one with the same object.
        for &f in self.slots.keys() {
            let Some(facts) = code.get(f).filter(|f| f.calls.len() <= 3) else {
                continue;
            };
            let flags = facts.values.contains(&Value::Argument(1)) || facts.calls.len() == 2;
            for call in &facts.calls {
                if let Target::Direct(to) = call.target {
                    if flags
                        && facts.is_argument(facts.argument(call, 0), 0)
                        && self.stores_own_table(code, to)
                    {
                        self.destructors.insert(to);
                    }
                }
            }
        }
    }

    fn find_parents(&mut self, code: &Code) {
        let mut votes: BTreeMap<Table, Counter<Table>> = BTreeMap::new();
        let mut secondary: BTreeMap<Table, Counter<(Table, i64)>> = BTreeMap::new();
        let mut alone = HashSet::new();
        for (&function, stored) in &self.stored {
            let Some(f) = code.get(function) else {
                continue;
            };
            let destructor = self.destructors.contains(&function);
            // Without this the direction is open: it can be a destructor that nothing names.
            let constructor =
                !f.returns.is_empty() && f.returns.iter().all(|&r| f.is_argument(r, 0));
            let mut last: Vec<(Place, Table)> = Vec::new();
            for (to, tables) in stored {
                let value = f.values[to.0 as usize];
                let pairs = tables.iter().zip(&tables[1..]);
                if let Value::Stack(_) = value {
                    if let [table] = tables[..] {
                        last.push((*to, table));
                    }
                } else if destructor && value == Value::Argument(0) {
                    // A destructor goes from the class up to its parents.
                    last.push((*to, tables[0]));
                    for (&child, &parent) in pairs {
                        *votes.entry(child).or_default().entry(parent).or_default() += 1;
                    }
                } else {
                    // A constructor comes down from the parents.
                    last.push((*to, tables[tables.len() - 1]));
                    let distinct = tables.iter().collect::<HashSet<_>>().len() == tables.len();
                    let made = match value {
                        Value::Result(_) => true,
                        Value::Argument(_) => constructor,
                        _ => continue,
                    };
                    for (&first, &second) in pairs.filter(|_| distinct) {
                        // Where the direction is open, the class with more virtual functions
                        // is the derived one.
                        let more = self.entries[&second].len().cmp(&self.entries[&first].len());
                        let (child, parent) = match (made, more) {
                            (true, _) | (_, Ordering::Greater) => (second, first),
                            (_, Ordering::Less) => (first, second),
                            (_, Ordering::Equal) => continue,
                        };
                        *votes.entry(child).or_default().entry(parent).or_default() += 1;
                    }
                }
            }
            for &(to, table) in &last {
                if f.is_argument(Some(to), 0) {
                    self.builders.insert(function, table);
                }
                match last.iter().find(|x| x.0 == (to.0, 0)) {
                    Some(&(_, primary)) if to.1 > 0 => {
                        let places = secondary.entry(table).or_default();
                        *places.entry((primary, to.1)).or_default() += 1;
                    }
                    _ => {
                        alone.insert(table);
                    }
                }
            }
        }
        // A parent's constructor or destructor called with the object itself.
        for (&function, &table) in &self.builders {
            let Some(f) = code.get(function) else {
                continue;
            };
            for call in &f.calls {
                let Target::Direct(to) = call.target else {
                    continue;
                };
                let Some(&other) = self.builders.get(&to) else {
                    continue;
                };
                if other != table
                    && f.is_argument(f.argument(call, 0), 0)
                    && self.destructors.contains(&to) == self.destructors.contains(&function)
                {
                    *votes.entry(table).or_default().entry(other).or_default() += 1;
                }
            }
        }
        for (&table, candidates) in &votes {
            let mut ranked: Vec<(Table, u32)> = candidates.iter().map(|(&p, &n)| (p, n)).collect();
            ranked.sort_by_key(|&(_, n)| std::cmp::Reverse(n));
            let parent = ranked.into_iter().find(|&(parent, n)| {
                let back = votes.get(&parent).and_then(|v| v.get(&table));
                self.entries[&parent].len() <= self.entries[&table].len()
                    && back.copied().unwrap_or(0) < n
            });
            if let Some((parent, _)) = parent {
                self.parent.insert(table, parent);
            }
        }
        let tables: Vec<Table> = self.parent.keys().copied().collect();
        for table in tables {
            let mut seen = HashSet::from([table]);
            let mut at = table;
            while let Some(&parent) = self.parent.get(&at) {
                if !seen.insert(parent) {
                    self.parent.remove(&at);
                    break;
                }
                at = parent;
            }
        }
        for (&table, places) in &secondary {
            let mut offsets = places.keys().map(|p| p.1);
            let first = offsets.next().unwrap_or(0);
            if alone.contains(&table) || offsets.any(|o| o != first) {
                continue;
            }
            let owners = places.keys().map(|p| p.0);
            let owner = match self.common_parent(owners) {
                Some(owner) => owner,
                None if places.len() == 1 => places.keys().next().expect("one place").0,
                None => continue,
            };
            self.inside.insert(table, (owner, first));
            self.inside_at
                .entry(first)
                .or_default()
                .push((table, owner));
        }
    }

    /// A class is at least as large as what it is derived from.
    pub fn drop_smaller_parents(&mut self) {
        let sizes = &self.sizes;
        self.parent.retain(|table, parent| {
            let known = sizes.get(table).zip(sizes.get(parent));
            known.is_none_or(|(size, above)| size >= above)
        });
    }

    fn find_memory_functions(&mut self, code: &Code) {
        // Functions whose result gets a table, and how often each argument was a size.
        let mut fresh: BTreeMap<u32, ([u32; 4], u32)> = BTreeMap::new();
        for (&function, stored) in &self.stored {
            let Some(f) = code.get(function) else {
                continue;
            };
            for (to, _) in stored {
                let Some((source, arguments)) = made_by(f, to.0) else {
                    continue;
                };
                let (sizes, total) = fresh.entry(source).or_default();
                *total += 1;
                for (n, &argument) in arguments.iter().enumerate() {
                    if f.constant(argument)
                        .is_some_and(|c| (8..1 << 20).contains(&c))
                    {
                        sizes[n] += 1;
                    }
                }
            }
        }
        for (function, (sizes, total)) in fresh {
            // The first of the best ones.
            let (n, &best) = sizes
                .iter()
                .enumerate()
                .rev()
                .max_by_key(|x| x.1)
                .expect("four");
            if total >= 3 && 5 * best >= 4 * total {
                self.allocators.insert(function, n);
            }
        }
        let mut frees: BTreeMap<u32, usize> = BTreeMap::new();
        for f in self.slots.keys().filter_map(|&f| code.get(f)) {
            for call in &f.calls {
                let size = f.constant(f.argument(call, 1));
                if let (Target::Direct(to), Some(size)) = (call.target, size) {
                    if f.is_argument(f.argument(call, 0), 0) && SIZES.contains(&size) {
                        *frees.entry(to).or_default() += 1;
                    }
                }
            }
        }
        let least = 5.max(self.slots.len().div_ceil(400));
        self.free = frees
            .into_iter()
            .filter(|&(_, n)| n >= least)
            .map(|(f, _)| f)
            .collect();
    }

    fn find_sizes(&mut self, code: &Code) {
        let mut sizes: BTreeMap<Table, Counter<i64>> = BTreeMap::new();
        for &function in self.slots.keys() {
            let Some(f) = code.get(function).filter(|f| f.calls.len() <= 60) else {
                continue;
            };
            for call in &f.calls {
                let Target::Direct(to) = call.target else {
                    continue;
                };
                if self.free.contains(&to) && f.is_argument(f.argument(call, 0), 0) {
                    let size = f.constant(f.argument(call, 1));
                    if let (Some(size), Some(table)) = (size, self.introduces(function)) {
                        *sizes.entry(table).or_default().entry(size).or_default() += 3;
                    }
                }
            }
        }
        for (&function, stored) in &self.stored {
            let Some(f) = code.get(function) else {
                continue;
            };
            for (to, tables) in stored.iter().filter(|(to, _)| to.1 == 0) {
                let Some((source, arguments)) = made_by(f, to.0) else {
                    continue;
                };
                let Some(&n) = self.allocators.get(&source) else {
                    continue;
                };
                if let (Some(size), Some(&table)) = (f.constant(arguments[n]), tables.last()) {
                    *sizes.entry(table).or_default().entry(size).or_default() += 1;
                }
            }
        }
        // Linkers keep one copy of tables that are alike, so a small table can stand for several
        // classes. Its sizes then disagree, or it is larger than a class derived from it.
        for (table, votes) in sizes {
            if let (Some((&size, _)), 1) = (votes.first_key_value(), votes.len()) {
                self.sizes.insert(table, size);
            }
        }
        let mut wrong = HashSet::new();
        for (&table, size) in &self.sizes {
            let above = self.chain(table).into_iter().skip(1);
            wrong.extend(above.filter(|t| self.sizes.get(t).is_some_and(|s| s > size)));
        }
        self.sizes.retain(|table, _| !wrong.contains(table));
    }

    /// The table and those of its parents, the closest first.
    pub fn chain(&self, table: Table) -> Vec<Table> {
        let mut chain = vec![table];
        let mut at = table;
        while let Some(&parent) = self.parent.get(&at) {
            chain.push(parent);
            at = parent;
        }
        chain
    }

    /// `table` is `above` or a class derived from it.
    pub fn derives(&self, table: Table, above: Table) -> bool {
        let mut at = table;
        loop {
            if at == above {
                return true;
            }
            match self.parent.get(&at) {
                Some(&parent) => at = parent,
                None => return false,
            }
        }
    }

    /// The closest class that all of `tables` derive from.
    pub fn common_parent(&self, tables: impl IntoIterator<Item = Table>) -> Option<Table> {
        let mut tables = tables.into_iter();
        let mut chain = self.chain(tables.next()?);
        for table in tables {
            chain.retain(|&above| self.derives(table, above));
        }
        chain.first().copied()
    }

    /// The class that brings in a virtual function, when there is one.
    pub fn introduces(&self, function: u32) -> Option<Table> {
        let slots = self.slots.get(&function)?;
        let tables: BTreeSet<Table> = slots.iter().map(|s| s.0).collect();
        if let Some(&top) = tables
            .iter()
            .find(|&&top| tables.iter().all(|&t| self.derives(t, top)))
        {
            return Some(top);
        }
        if slots.iter().any(|s| s.1 != slots[0].1) {
            return None;
        }
        self.common_parent(tables)
    }

    /// The function stands in tables of classes that have no table with it above them: identical
    /// functions of several classes were made one.
    pub fn is_shared(&self, function: u32) -> bool {
        let Some(slots) = self.slots.get(&function) else {
            return false;
        };
        !slots
            .iter()
            .any(|top| slots.iter().all(|s| self.derives(s.0, top.0)))
    }

    /// The class and place that a table inside another class's objects stands for.
    pub fn whole(&self, table: Table) -> (Table, i64) {
        self.inside.get(&table).copied().unwrap_or((table, 0))
    }

    /// The table that objects of a class have at `offset`.
    pub fn table_at(&self, table: Table, offset: i64) -> Option<Table> {
        if offset == 0 {
            return Some(table);
        }
        self.inside_at
            .get(&offset)?
            .iter()
            .find(|(_, owner)| self.derives(table, *owner))
            .map(|x| x.0)
    }
}

/// The function that gave a value, and what it was called with.
fn made_by(f: &Facts, value: Node) -> Option<(u32, [Option<Place>; 4])> {
    let Value::Result(call) = f.values[value as usize] else {
        return None;
    };
    let call = f.calls.get(call as usize)?;
    match call.target {
        Target::Direct(to) => Some((to, f.arguments(call))),
        _ => None,
    }
}
