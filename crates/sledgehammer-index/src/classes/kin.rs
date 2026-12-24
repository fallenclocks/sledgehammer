//! Values that hold the same object, or an object that stood in the same place.
//!
//! A class found by spreading can be wrong. That one function hands its object to another is a
//! fact, and so is that two functions fetch their object from the same global. This module
//! follows such facts from one value to the others: up to where the object comes from, and
//! from there down to everyone who gets it. It never goes from a function up to all its
//! callers and from those down again through the same argument, since a general function gets
//! objects of many kinds.

use std::collections::HashMap;

use super::facts::{Facts, Node, Target, Value};
use super::spread::{Class, Typed};

/// A value of the whole program: the values of all functions in one row.
pub(super) type Id = u32;

/// Steps up to where an object comes from, and down to who gets it.
const UP: usize = 3;
const DOWN: usize = 3;
/// Values looked at in each direction.
const MOST: usize = 4000;

/// A place that a pointer is kept in, or an object at a fixed address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Spot {
    /// The pointer at this address.
    Cell(i64),
    /// The object at this address.
    Object(i64),
    /// A pointer in objects of a class that is known for sure.
    Field(Typed),
}

/// What two values have in common.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum By {
    /// One object, handed from function to function.
    Call,
    /// One object at a fixed address, or whatever a global points to.
    Global,
    /// What the same member of a class points to.
    Field,
}

/// How a value was reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Reached {
    /// What is at `offset` behind the first value is at `offset + shift` behind this one.
    pub shift: i64,
    pub steps: u8,
    pub by: By,
}

const START: Reached = Reached {
    shift: 0,
    steps: 0,
    by: By::Call,
};

/// Rows of links, one for each value.
#[derive(Default)]
struct Links {
    /// `(from, to, offset)`, sorted.
    rows: Vec<(Id, Id, i64)>,
}

impl Links {
    fn new(mut rows: Vec<(Id, Id, i64)>) -> Self {
        rows.sort_unstable();
        rows.dedup();
        Links { rows }
    }

    fn of(&self, id: Id) -> &[(Id, Id, i64)] {
        let from = self.rows.partition_point(|r| r.0 < id);
        let to = from + self.rows[from..].partition_point(|r| r.0 == id);
        &self.rows[from..to]
    }
}

/// The links between all values of a program.
#[derive(Default)]
pub(super) struct Kin {
    /// The first value of each function.
    first: Vec<Id>,
    /// From an argument to what callers put there.
    up: Links,
    /// From a value to the arguments it is handed to.
    down: Links,
    /// The spot that a value comes from or goes to.
    spots: HashMap<Id, Spot>,
    at_spot: HashMap<Spot, Vec<Id>>,
}

impl Kin {
    /// `position` finds a function, and `object` tells whether something can stand at an
    /// address of the program.
    pub fn new(
        facts: &[Facts],
        position: impl Fn(u32) -> Option<usize>,
        object: impl Fn(i64) -> bool,
    ) -> Self {
        let mut first = Vec::with_capacity(facts.len() + 1);
        let mut total = 0;
        for f in facts {
            first.push(total);
            total += f.values.len() as Id;
        }
        first.push(total);
        let argument = |function: usize, n: u8| {
            let values = &facts[function].values;
            let at = values.iter().position(|v| *v == Value::Argument(n))?;
            Some(first[function] + at as Id)
        };
        let (mut up, mut down) = (Vec::new(), Vec::new());
        for (f, start) in facts.iter().zip(&first) {
            for call in &f.calls {
                let Target::Direct(to) = call.target else {
                    continue;
                };
                let Some(to) = position(to) else { continue };
                for (place, n) in call.arguments.iter().zip(0u8..) {
                    let Some((value, offset)) = *place else {
                        continue;
                    };
                    match f.values[value as usize] {
                        // A place in the frame serves one object after the other.
                        Value::Stack(_) => continue,
                        Value::Constant(c) if !object(c + offset) => continue,
                        _ => {}
                    }
                    if let Some(argument) = argument(to, n) {
                        down.push((start + value, argument, offset));
                        up.push((argument, start + value, offset));
                    }
                }
            }
        }
        let mut kin = Kin {
            first,
            up: Links::new(up),
            down: Links::new(down),
            spots: HashMap::new(),
            at_spot: HashMap::new(),
        };
        kin.find_fixed(facts, object);
        kin
    }

    /// Objects at fixed addresses, and pointers kept there.
    fn find_fixed(&mut self, facts: &[Facts], object: impl Fn(i64) -> bool) {
        for (n, f) in facts.iter().enumerate() {
            let fixed = |v: Node| match f.values[v as usize] {
                Value::Constant(c) if object(c) => Some(c),
                _ => None,
            };
            for (value, node) in f.values.iter().zip(0..) {
                let id = self.id(n, node);
                match *value {
                    Value::Constant(c) if object(c) => self.put(id, Spot::Object(c)),
                    Value::Load {
                        base,
                        offset,
                        width: 8,
                    } => {
                        if let Some(c) = fixed(base) {
                            self.put(id, Spot::Cell(c + offset));
                        }
                    }
                    _ => {}
                }
            }
            for s in f.stores.iter().filter(|s| s.width == 8 && s.what.1 == 0) {
                let kept = matches!(
                    f.values[s.what.0 as usize],
                    Value::Argument(_) | Value::Result(_) | Value::Load { width: 8, .. }
                );
                if let (Some(c), true) = (fixed(s.to.0), kept) {
                    self.put(self.id(n, s.what.0), Spot::Cell(c + s.to.1));
                }
            }
        }
    }

    pub fn id(&self, function: usize, value: Node) -> Id {
        self.first[function] + value
    }

    /// The function and value behind an id.
    pub fn value(&self, id: Id) -> (usize, Node) {
        // A function without values has the same first id as the next one.
        let function = self.first.partition_point(|&f| f <= id) - 1;
        (function, id - self.first[function])
    }

    pub fn len(&self) -> usize {
        self.first.last().map_or(0, |&n| n as usize)
    }

    pub fn put(&mut self, id: Id, spot: Spot) {
        self.spots.entry(id).or_insert(spot);
        self.at_spot.entry(spot).or_default().push(id);
    }

    /// Every value that holds the same object as `id`, with the steps to it.
    pub fn reach(&self, id: Id, up: usize, down: usize) -> HashMap<Id, Reached> {
        let mut origins = HashMap::from([(id, START)]);
        let mut now = vec![id];
        for steps in 1..=up as u8 {
            let mut next = Vec::new();
            for from in now {
                let shift = origins[&from].shift;
                for &(_, to, offset) in self.up.of(from) {
                    if origins.len() < MOST && !origins.contains_key(&to) {
                        let shift = shift + offset;
                        let by = By::Call;
                        origins.insert(to, Reached { shift, steps, by });
                        next.push(to);
                    }
                }
            }
            now = next;
        }
        // Others that come from the same spot.
        let mut same: Vec<(Id, Reached)> = Vec::new();
        for (id, reached) in &origins {
            let Some(spot) = self.spots.get(id) else {
                continue;
            };
            let others = self.at_spot.get(spot).into_iter().flatten();
            let reached = Reached {
                shift: reached.shift,
                steps: reached.steps + 1,
                by: match spot {
                    Spot::Cell(_) | Spot::Object(_) => By::Global,
                    Spot::Field(_) => By::Field,
                },
            };
            same.extend(others.map(|&o| (o, reached)));
        }
        same.sort_unstable();
        for (id, reached) in same {
            if origins.len() < 2 * MOST {
                origins.entry(id).or_insert(reached);
            }
        }
        let mut starts: Vec<(Id, Reached)> = origins.into_iter().collect();
        starts.sort_unstable_by_key(|(id, r)| (r.steps, *id));
        let mut found: HashMap<Id, Reached> = HashMap::new();
        for (start, reached) in starts {
            let mut now = vec![(start, reached)];
            for _ in 0..=down {
                let mut next = Vec::new();
                for (id, reached) in now {
                    let better = found.get(&id).is_none_or(|r| reached.steps < r.steps);
                    if !better || found.len() >= 4 * MOST {
                        continue;
                    }
                    found.insert(id, reached);
                    for &(_, to, offset) in self.down.of(id) {
                        let reached = Reached {
                            shift: reached.shift - offset,
                            steps: reached.steps + 1,
                            by: reached.by,
                        };
                        next.push((to, reached));
                    }
                }
                now = next;
            }
        }
        found
    }

    pub fn all(&self, id: Id) -> HashMap<Id, Reached> {
        self.reach(id, UP, DOWN)
    }
}

/// The class that a value holds for sure, by value: the object of a class's own function, or
/// one that such a function got or hands on.
pub(super) fn anchors(
    kin: &Kin,
    own: &[(Id, Class)],
    derives: impl Fn(Class, Class) -> bool,
) -> Vec<Option<Class>> {
    let mut anchors: Vec<Option<Class>> = vec![None; kin.len()];
    let mut torn = vec![false; kin.len()];
    let mut set = |id: Id, class: Class| {
        let known = &mut anchors[id as usize];
        match *known {
            None => *known = Some(class),
            Some(k) if derives(k, class) => {}
            Some(k) if derives(class, k) => *known = Some(class),
            Some(_) => torn[id as usize] = true,
        }
    };
    for &(id, class) in own {
        for (other, reached) in kin.reach(id, 2, 2) {
            if reached.shift == 0 {
                set(other, class);
            }
        }
    }
    for &(id, class) in own {
        torn[id as usize] = false;
        anchors[id as usize] = Some(class);
    }
    for (anchor, torn) in anchors.iter_mut().zip(torn) {
        if torn {
            *anchor = None;
        }
    }
    anchors
}
