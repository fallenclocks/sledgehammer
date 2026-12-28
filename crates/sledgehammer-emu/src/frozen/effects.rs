//! Calls every function of the game on things of known kinds, in the frozen moment, and
//! tells which of their values each one changes, and how.
//!
//! [`hunt`](super::hunt) starts from a few numbers on the screen. This starts from the
//! things themselves: the people of a game, its houses, its groups. Each function gets the
//! things it is made for, as far as that is known:
//!
//! - what the game's own code hands to it, seen by following the calls of virtual functions;
//! - what the program file says about its arguments ([`Hint`]);
//! - and if nothing is known, numbers only, as many functions find the player by themselves,
//!   and then one thing of each kind. What comes of the last is unsure.
//!
//! Then the arguments are changed one at a time. A value that follows a number is one that
//! the function adds, subtracts or sets; a value that follows a thing is a tie to it.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Instant;

use super::handed::{handed, Given, Handed};
use super::hunt::{
    arguments, wander, Limits, Passed, Value, HIGH, LONG, LOW, MAX_BLANKS, MAX_LONG,
};
use super::run::{base_register, Args, End, Runner};
use super::space::Space;
use super::survey::Class;
use super::world::World;
use super::{in_parallel, FastMap};

/// Things of one kind.
#[derive(Debug, Clone, Default)]
pub struct Group {
    /// Address of each, in order.
    pub members: Vec<u64>,
    /// Bytes of one.
    pub size: u64,
    /// Where one keeps the number that tells it apart, and how wide that is.
    pub id: Option<(u32, u8)>,
    /// Its values, by offset.
    pub fields: Vec<Slot>,
}

/// A value that every thing of a kind has.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Slot {
    /// Bytes from the start of the thing.
    pub offset: u32,
    /// Bytes of the value. For a list, of all it keeps in the thing.
    pub width: u8,
    /// It is a list: where it starts, and behind that where it ends or how long it is.
    pub list: bool,
}

/// What the program file says about an argument.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hint {
    /// Address of the function.
    pub function: u64,
    /// The argument, counted from 0.
    pub argument: usize,
    /// The group whose things it points at; none for something that is of no group here.
    pub group: Option<usize>,
}

/// What a function does to a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Does {
    /// Adds this argument, counted from 0.
    Adds(usize),
    /// Subtracts it.
    Subtracts(usize),
    /// Replaces the value with it.
    Sets(usize),
    /// Ties the thing to the one that this argument points at.
    Ties(usize),
    /// Makes a list longer.
    Grows,
    /// Makes a list shorter.
    Shrinks,
    /// Raises a number by an amount of its own.
    Raises,
    /// Lowers a number by an amount of its own.
    Lowers,
    /// Leaves 0 there.
    Clears,
    /// Leaves another value.
    Changes,
}

impl Does {
    /// The argument it depends on.
    #[must_use]
    pub const fn argument(self) -> Option<usize> {
        match self {
            Self::Adds(k) | Self::Subtracts(k) | Self::Sets(k) | Self::Ties(k) => Some(k),
            _ => None,
        }
    }
}

/// One function and one value that it changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Effect {
    /// Address of the function.
    pub function: u64,
    /// The group of the thing that it changed.
    pub group: usize,
    /// Where in the thing the value is.
    pub offset: u32,
    /// What it does to it.
    pub does: Does,
    /// How the number in the argument is passed.
    pub passed: Option<Passed>,
    /// In which of its arguments the thing stood, counted from 0. None when the function
    /// found the thing itself.
    pub thing: Option<usize>,
    /// The groups of the things in its arguments.
    pub things: [Option<usize>; 4],
    /// The game's own code or the program file says that the function is made for these.
    pub fitting: bool,
    /// How many guesses lie behind that: 0 when the game was seen to hand such things to it,
    /// more when it only follows from how functions hand things to each other.
    pub guesses: u8,
    /// It writes the class of the thing: it makes or destroys one.
    pub makes: bool,
    /// Things of the kind that it was seen on.
    pub seen_on: usize,
    /// Values of such a thing that it changed at once. A function that changes nearly all
    /// makes, copies or loads one.
    pub at_once: usize,
    /// 4-byte cells of the game's memory that the same call changed, this one left out.
    pub other_changes: usize,
}

/// What was done.
#[derive(Debug, Default)]
pub struct Effects {
    /// What the functions change: by group and value, the best first.
    pub effects: Vec<Effect>,
    /// Functions tried.
    pub tried: usize,
    /// Of these, the ones known to be made for things of the groups.
    pub fitting: usize,
    /// Calls made.
    pub calls: u64,
}

/// Members of a kind that a function made for them is tried on.
const FITTING_MEMBERS: usize = 4;
/// The same when nothing says what it is made for.
const OTHER_MEMBERS: usize = 2;
/// Real calls of one function that are repeated.
const REPEATED: usize = 6;
/// Groups that a second thing is taken from when nothing says what it is.
const PARTNERS: usize = 4;
/// More changed values than this in one call say nothing about any of them.
const TOO_MANY: usize = 400;

/// What to call a function with.
#[derive(Clone, Copy)]
struct Try {
    values: [Value; 4],
    /// Guesses behind it; none when nothing says that the function is made for these.
    fitting: Option<u8>,
}

/// One value that one call changed.
#[derive(Clone, Copy)]
struct Moved {
    group: usize,
    member: u64,
    slot: Slot,
    before: [u8; 8],
    now: [u8; 8],
}

/// Calls every function on things of `groups`. `classes` are objects of every class of the
/// game by their virtual table, to learn what goes with what. `progress` hears a line of text
/// now and then.
#[must_use]
pub fn effects(
    world: &World<'_>,
    groups: &[Group],
    classes: &BTreeMap<u64, Class>,
    hints: &[Hint],
    limits: &Limits,
    progress: &(dyn Fn(&str) + Sync),
) -> Effects {
    let started = Instant::now();
    if groups.iter().all(|g| g.members.is_empty()) {
        return Effects::default();
    }
    let known = wander(world, classes, limits, progress);
    let mut by_function: FastMap<u64, Vec<Hint>> = FastMap::default();
    for hint in hints.iter().filter(|h| h.argument < 4) {
        by_function.entry(hint.function).or_default().push(*hint);
    }
    let starts = Starts::new(groups);
    let mut seeds: Vec<(u64, Args)> = Vec::new();
    for (&table, class) in classes {
        for (function, &object) in (world.virtual_table(table))
            .flat_map(|f| class.objects.iter().map(move |object| (f, object)))
        {
            let mut args = Args::default();
            args.whole[0] = object;
            seeds.push((function, args));
        }
    }
    for (&function, all) in &known {
        seeds.extend(all.iter().map(|&args| (function, args)));
    }
    for hint in hints.iter().filter(|h| h.argument < 4) {
        if let Some(thing) = hint.group.and_then(|g| groups[g].members.first()) {
            let mut args = Args::default();
            args.whole[hint.argument] = *thing;
            seeds.push((hint.function, args));
        }
    }
    let is_ours = |at: u64| {
        starts.at(at).is_some() || world.u64(at).is_some_and(|t| classes.contains_key(&t))
    };
    let sort = |at: u64| match (world.u64(at), starts.at(at)) {
        (Some(table), _) if world.is_class_table(table) => table,
        (_, Some(group)) => group as u64 + 1,
        _ => 0,
    };
    let handed = handed(world, &seeds, &is_ours, &sort);
    progress(&format!(
        "{} functions are given things that are known",
        handed.len()
    ));
    let tester = Tester {
        world,
        groups,
        starts,
        known: &known,
        handed: &handed,
        hints: &by_function,
        budget: limits.budget,
        calls: AtomicU64::new(0),
    };
    let (done, said) = (AtomicUsize::new(0), AtomicU64::new(1));
    let functions = &world.functions;
    let found = in_parallel(
        functions.len(),
        4,
        || Runner::new(world),
        |runner, i| {
            if started.elapsed() > limits.time {
                return None;
            }
            let found = tester.try_function(runner, functions[i].start);
            let done = done.fetch_add(1, Ordering::Relaxed) + 1;
            let due = said.load(Ordering::Relaxed);
            if started.elapsed().as_secs() >= due * 10
                && said
                    .compare_exchange(due, due + 1, Ordering::Relaxed, Ordering::Relaxed)
                    .is_ok()
            {
                progress(&format!("{done} of {} functions", functions.len()));
            }
            Some(found)
        },
    );
    let mut out = Effects {
        calls: tester.calls.load(Ordering::Relaxed),
        ..Effects::default()
    };
    for (fitting, effects) in found.into_iter().flatten() {
        out.tried += 1;
        out.fitting += usize::from(fitting);
        out.effects.extend(effects);
    }
    out.effects.sort_by_key(|e| {
        (
            e.group,
            e.offset,
            !e.fitting,
            e.guesses,
            e.does.argument().is_none(),
            e.at_once,
            e.other_changes,
            e.function,
        )
    });
    out
}

/// Every member of every group, to tell what an address belongs to.
struct Starts {
    /// Where each thing starts, its size and its group.
    all: Vec<(u64, u64, u32)>,
}

impl Starts {
    fn new(groups: &[Group]) -> Self {
        let mut all: Vec<(u64, u64, u32)> = (groups.iter().enumerate())
            .flat_map(|(g, group)| {
                group
                    .members
                    .iter()
                    .map(move |&m| (m, group.size, g as u32))
            })
            .collect();
        all.sort_unstable();
        all.dedup_by_key(|m| m.0);
        Self { all }
    }

    /// The group of the thing that starts at `address`, and its size.
    fn at(&self, address: u64) -> Option<usize> {
        self.sized(address).map(|(group, _)| group)
    }

    fn sized(&self, address: u64) -> Option<(usize, u64)> {
        let i = self.all.binary_search_by_key(&address, |m| m.0).ok()?;
        Some((self.all[i].2 as usize, self.all[i].1))
    }

    /// The thing that `address` is in: one of those handed to the function if it is in one,
    /// else the nearest start before it. Things have parts that are things as well, and a
    /// size can be too large, so what the function works on says it best.
    fn around(&self, address: u64, handed: &[u64]) -> Option<(usize, u64)> {
        let inside = |&thing: &u64| {
            let (group, size) = self.sized(thing)?;
            (address.wrapping_sub(thing) < size).then_some((group, thing))
        };
        if let Some(found) = handed.iter().filter_map(inside).max_by_key(|f| f.1) {
            return Some(found);
        }
        let i = self
            .all
            .partition_point(|m| m.0 <= address)
            .checked_sub(1)?;
        let (start, size, group) = self.all[i];
        (address - start < size).then_some((group as usize, start))
    }
}

struct Tester<'a> {
    world: &'a World<'a>,
    groups: &'a [Group],
    starts: Starts,
    known: &'a FastMap<u64, Vec<Args>>,
    handed: &'a Handed,
    hints: &'a FastMap<u64, Vec<Hint>>,
    budget: u64,
    calls: AtomicU64,
}

/// What is known about one effect while a function is tried.
struct Seen {
    effect: Effect,
    on: BTreeSet<u64>,
}

impl Tester<'_> {
    /// An even sample of a group.
    fn some(&self, group: usize, count: usize) -> impl Iterator<Item = u64> + '_ {
        let members = &self.groups[group].members;
        let step = members.len().div_ceil(count.max(1)).max(1);
        members.iter().step_by(step).copied()
    }

    /// Another thing of the same group.
    fn other(&self, thing: u64) -> Option<u64> {
        let group = self.starts.at(thing)?;
        self.some(group, 3).find(|&m| m != thing)
    }

    /// The things that `function` is tried with, and whether it is made for them.
    fn tries(&self, function: u64) -> Vec<Try> {
        let mut out: Vec<Try> = Vec::new();
        let mut add = |values: [Value; 4], fitting: Option<u8>| {
            if !out.iter().any(|t| t.values == values) {
                out.push(Try { values, fitting });
            }
        };
        let known = self.known.get(&function).map_or(&[][..], Vec::as_slice);
        for args in known.iter().take(REPEATED) {
            let mut values = LOW.map(Value::Number);
            for (value, &at) in values.iter_mut().zip(&args.whole) {
                if self.world.is_own_data(at) || self.world.is_program(at) {
                    *value = Value::Object(at);
                }
            }
            add(values, Some(0));
            // The same on another thing of the kind.
            let first = args
                .whole
                .iter()
                .position(|&at| self.starts.at(at).is_some());
            if let Some(k) = first {
                if let Some(other) = self.other(args.whole[k]) {
                    values[k] = Value::Object(other);
                    add(values, Some(0));
                }
            }
        }
        // The same for what the code says, which knows of more ways than one run takes.
        if let Some(Given { things, guesses }) = self.handed.get(&function) {
            let guessed = things.iter().zip(guesses).filter(|(t, _)| !t.is_empty());
            let guesses = guessed.map(|(_, &g)| g).max().unwrap_or(0);
            let most = things.iter().map(Vec::len).max().unwrap_or(0);
            for i in 0..most {
                let mut values = LOW.map(Value::Number);
                for (value, things) in values.iter_mut().zip(things) {
                    if !things.is_empty() {
                        *value = Value::Object(things[i % things.len()]);
                    }
                }
                add(values, Some(guesses));
                let first = things.iter().position(|t| {
                    let at = t.get(i % t.len().max(1));
                    at.is_some_and(|&at| self.starts.at(at).is_some())
                });
                if let Some(k) = first {
                    let Value::Object(at) = values[k] else {
                        continue;
                    };
                    if let Some(other) = self.other(at) {
                        values[k] = Value::Object(other);
                        add(values, Some(guesses));
                    }
                }
            }
        }
        let hints = self.hints.get(&function).map_or(&[][..], Vec::as_slice);
        if hints.iter().any(|h| h.group.is_some()) {
            for i in 0..FITTING_MEMBERS {
                let mut values = LOW.map(Value::Number);
                for hint in hints {
                    let Some(group) = hint.group else { continue };
                    let some: Vec<u64> = self.some(group, FITTING_MEMBERS + 1).collect();
                    if let Some(&at) = some.get((i + hint.argument) % some.len().max(1)) {
                        values[hint.argument] = Value::Object(at);
                    }
                }
                add(values, Some(0));
            }
        }
        if known.is_empty() && hints.is_empty() && !self.handed.contains_key(&function) {
            // Numbers only: what it changes then, it found by itself.
            add(LOW.map(Value::Number), Some(0));
            for group in 0..self.groups.len() {
                for at in self.some(group, OTHER_MEMBERS) {
                    let mut values = LOW.map(Value::Number);
                    values[0] = Value::Object(at);
                    add(values, None);
                }
            }
        }
        out
    }

    fn call(&self, runner: &mut Runner<'_>, function: u64, args: &Args, budget: u64) -> End {
        self.calls.fetch_add(1, Ordering::Relaxed);
        runner.call(function, args, budget, |_, _| {}).end
    }

    /// Whether `function` is made for things of the groups, and what it changes in them.
    fn try_function(&self, runner: &mut Runner<'_>, function: u64) -> (bool, Vec<Effect>) {
        let mut open = self.tries(function);
        open.reverse();
        let is_ours = |t: &Try| {
            let ours = |v: &Value| matches!(v, Value::Object(at) if self.starts.at(*at).is_some());
            t.fitting.is_some() && t.values.iter().any(ours)
        };
        let fitting = open.iter().any(is_ours);
        let mut seen: Vec<Seen> = Vec::new();
        let (mut long, mut budget) = (0, self.budget);
        while let Some(Try {
            mut values,
            fitting,
        }) = open.pop()
        {
            let mut blanks = Vec::new();
            let end = loop {
                let args = arguments(runner, &values);
                self.calls.fetch_add(1, Ordering::Relaxed);
                let outcome = runner.call(function, &args, budget, |_, _| {});
                // A number that was followed as a pointer was meant to be one.
                let pointer = (outcome.end == End::Fault && blanks.len() < MAX_BLANKS)
                    .then(|| base_register(&outcome))
                    .flatten()
                    .and_then(|base| {
                        values
                            .iter()
                            .position(|v| matches!(v, Value::Number(n) if u64::from(*n) == base))
                    });
                let Some(k) = pointer else { break outcome.end };
                values[k] = Value::Blank;
                blanks.push(k);
            };
            let finds = !values.iter().any(|v| matches!(v, Value::Object(_)));
            let fitting = fitting.filter(|_| !finds || blanks.is_empty() && end == End::Returned);
            long += usize::from(end == End::Budget);
            if long == LONG {
                budget = self.budget / 8;
            }
            if fitting.is_some() || end == End::Returned {
                self.look(runner, function, &values, fitting, budget, &mut seen);
            }
            if long >= MAX_LONG {
                break;
            }
            // A second thing that nothing is known about: one like the first, or of another
            // of the main kinds.
            if let (true, Some(&k)) = (fitting.is_some(), blanks.iter().find(|&&k| k > 0)) {
                let own = values.iter().find_map(|v| match v {
                    Value::Object(at) => self.starts.at(*at),
                    _ => None,
                });
                let Some(own) = own else { continue };
                let others = (0..self.groups.len().min(PARTNERS)).filter(|&g| g != own);
                for group in [own].into_iter().chain(others) {
                    let used = |at: &u64| values.contains(&Value::Object(*at));
                    if let Some(at) = self.some(group, 5).find(|at| !used(at)) {
                        let mut values = values;
                        values[k] = Value::Object(at);
                        let has_blank = values.contains(&Value::Blank);
                        // Only one unknown thing at a time, or there is no end to it.
                        if !has_blank && !open.iter().any(|t| t.values == values) {
                            open.push(Try { values, fitting });
                        }
                    }
                }
            }
        }
        let effects = seen
            .into_iter()
            .map(|s| Effect {
                seen_on: s.on.len(),
                ..s.effect
            })
            .filter(|e| {
                let few = self.groups[e.group].members.len().min(OTHER_MEMBERS);
                let follows = matches!(e.does, Does::Adds(_) | Does::Subtracts(_) | Does::Ties(_));
                e.fitting || (follows && e.seen_on >= few)
            })
            .collect();
        (fitting, effects)
    }

    /// The 8 bytes from `at` on, in the last run or in the frozen moment.
    fn bytes(&self, runner: &mut Runner<'_>, at: u64) -> [u8; 8] {
        let mut out = [0; 8];
        for (i, half) in out.as_chunks_mut::<4>().0.iter_mut().enumerate() {
            runner.space.read(at + i as u64 * 4, half);
        }
        out
    }

    fn frozen(&self, at: u64) -> [u8; 8] {
        let mut out = [0; 8];
        for (i, half) in out.as_chunks_mut::<4>().0.iter_mut().enumerate() {
            let _ = self.world.read(at + i as u64 * 4, half);
        }
        out
    }

    /// The values of things that the last run changed, and how many cells it changed at all.
    fn moved(&self, runner: &mut Runner<'_>, handed: &[u64]) -> (Vec<Moved>, usize) {
        let mut cells = 0;
        let mut at: BTreeSet<(u64, usize, Slot)> = BTreeSet::new();
        for (cell, before, now) in runner.space.changes() {
            cells += 1;
            let Some((group, member)) = self.starts.around(cell, handed) else {
                continue;
            };
            if at.len() > TOO_MANY {
                break;
            }
            let first = (before ^ now).trailing_zeros() / 8;
            let offset = (cell - member) as u32 + first;
            let fields = &self.groups[group].fields;
            let slot = fields[..fields.partition_point(|f| f.offset <= offset)]
                .iter()
                .rev()
                .take(4)
                .find(|f| offset - f.offset < u32::from(f.width))
                .copied();
            // Values that the map says nothing about are 4 bytes wide, as most are.
            let slot = slot.unwrap_or(Slot {
                offset: offset & !3,
                width: 4,
                list: false,
            });
            at.insert((member, group, slot));
        }
        if at.len() > TOO_MANY {
            return (Vec::new(), cells);
        }
        let moved = at
            .into_iter()
            .map(|(member, group, slot)| {
                // A list is judged by what says how long it is.
                let at = member + u64::from(slot.offset);
                Moved {
                    group,
                    member,
                    slot,
                    before: self.frozen(at),
                    now: self.bytes(runner, at),
                }
            })
            .collect();
        (moved, cells)
    }

    /// How long the list at `at` is, in bytes or elements, by the memory that `word` reads.
    fn length(at: u64, mut word: impl FnMut(u64) -> [u8; 8]) -> u64 {
        let first = u64::from_le_bytes(word(at));
        let next = word(at + 8);
        let end = u64::from_le_bytes(next);
        if end >= first && end - first < 1 << 28 {
            return end - first;
        }
        // The number and the room, in either order: the number is the smaller one.
        let (one, other) = next.split_at(4);
        let half = |b: &[u8]| b.iter().rev().fold(0, |n, &b| n << 8 | u64::from(b));
        half(one).min(half(other))
    }

    /// Notes which values of things the last call changed, and calls again with other
    /// arguments to see what each one follows.
    fn look(
        &self,
        runner: &mut Runner<'_>,
        function: u64,
        values: &[Value; 4],
        fitting: Option<u8>,
        budget: u64,
        seen: &mut Vec<Seen>,
    ) {
        let handed: Vec<u64> = values
            .iter()
            .filter_map(|v| match v {
                Value::Object(at) => Some(*at),
                _ => None,
            })
            .collect();
        let (moved, cells) = self.moved(runner, &handed);
        if moved.is_empty() {
            return;
        }
        let lengths: Vec<Option<(u64, u64)>> = moved
            .iter()
            .map(|m| {
                let at = m.member + u64::from(m.slot.offset);
                m.slot.list.then(|| {
                    let before = Self::length(at, |at| self.frozen(at));
                    (before, Self::length(at, |at| self.bytes(runner, at)))
                })
            })
            .collect();
        // Each argument changed alone, and what every value became.
        let mut again: Vec<(usize, Vec<[u8; 8]>)> = Vec::new();
        for k in 0..4 {
            let mut other = *values;
            other[k] = match values[k] {
                Value::Number(_) => Value::Number(HIGH[k]),
                Value::Object(at) => match self.other(at) {
                    Some(other) if !values.contains(&Value::Object(other)) => Value::Object(other),
                    _ => continue,
                },
                Value::Blank => continue,
            };
            let args = arguments(runner, &other);
            self.call(runner, function, &args, budget);
            let now = moved
                .iter()
                .map(|m| self.bytes(runner, m.member + u64::from(m.slot.offset)))
                .collect();
            again.push((k, now));
        }
        let groups = values.map(|v| match v {
            Value::Object(at) => self.starts.at(at),
            _ => None,
        });
        let mut makes: BTreeMap<u64, bool> = BTreeMap::new();
        for (n, m) in moved.iter().enumerate() {
            let thing = values.iter().position(|v| *v == Value::Object(m.member));
            let width = usize::from(m.slot.width).clamp(1, 8);
            let cut = |bytes: [u8; 8]| {
                let mut out = [0; 8];
                out[..width].copy_from_slice(&bytes[..width]);
                out
            };
            let (before, now) = (cut(m.before), cut(m.now));
            let does = if let Some((before, now)) = lengths[n] {
                match before.cmp(&now) {
                    std::cmp::Ordering::Less => Does::Grows,
                    std::cmp::Ordering::Greater => Does::Shrinks,
                    std::cmp::Ordering::Equal => Does::Changes,
                }
            } else {
                self.follows(values, &again, n, before, now, width, &cut)
                    .unwrap_or_else(|| alone(before, now, width))
            };
            // Adding to 0 looks like setting, so that is tried with something else there.
            let does = match does {
                Does::Adds(k) if before == [0; 8] => {
                    let at = m.member + u64::from(m.slot.offset);
                    let args = arguments(runner, values);
                    self.calls.fetch_add(1, Ordering::Relaxed);
                    let other = match width {
                        4 if f32::from_le_bytes([now[0], now[1], now[2], now[3]])
                            == LOW[k] as f32 =>
                        {
                            3f32.to_bits()
                        }
                        _ => 3,
                    };
                    let bytes = &other.to_le_bytes()[..width.min(4)];
                    let prepare = |space: &mut Space<'_>| {
                        space.write(at, bytes);
                    };
                    runner.call_with(function, &args, budget, prepare, |_, _| {});
                    if cut(self.bytes(runner, at)) == now {
                        Does::Sets(k)
                    } else {
                        does
                    }
                }
                _ => does,
            };
            // A function that was only given numbers found the thing by itself. That it does so
            // for whoever calls it only shows in a number that arrives there.
            if handed.is_empty() && does.argument().is_none() {
                continue;
            }
            let passed = does
                .argument()
                .filter(|_| !matches!(does, Does::Ties(_)))
                .and_then(|k| {
                    let mut args = arguments(runner, values);
                    args.decimal[k] = (HIGH[k] as f32).to_bits();
                    self.call(runner, function, &args, budget);
                    let at = m.member + u64::from(m.slot.offset);
                    let mixed = cut(self.bytes(runner, at));
                    let after = cut(again.iter().find(|a| a.0 == k)?.1[n]);
                    if mixed == now {
                        Some(Passed::Whole)
                    } else {
                        (mixed == after).then_some(Passed::Decimal)
                    }
                });
            let makes = thing.is_some()
                && *makes
                    .entry(m.member)
                    .or_insert_with(|| self.makes(runner, function, values, m.member, budget));
            let effect = Effect {
                function,
                group: m.group,
                offset: m.slot.offset,
                does,
                passed,
                thing,
                things: groups,
                fitting: fitting.is_some(),
                guesses: fitting.unwrap_or(0),
                makes,
                seen_on: 0,
                at_once: moved.iter().filter(|o| o.member == m.member).count(),
                other_changes: cells.saturating_sub(1),
            };
            note(seen, effect, m.member);
        }
    }

    /// Whether the function writes the address of a class's virtual table to the start of
    /// `thing`, as those do that make or destroy one.
    fn makes(
        &self,
        runner: &mut Runner<'_>,
        function: u64,
        values: &[Value; 4],
        thing: u64,
        budget: u64,
    ) -> bool {
        let is_table = |at: u64| self.world.is_class_table(at);
        if !is_table(u64::from_le_bytes(self.frozen(thing))) {
            return false;
        }
        let args = arguments(runner, values);
        self.calls.fetch_add(1, Ordering::Relaxed);
        let prepare = |space: &mut Space<'_>| {
            space.write(thing, &[0; 8]);
        };
        runner.call_with(function, &args, budget, prepare, |_, _| {});
        is_table(u64::from_le_bytes(self.bytes(runner, thing)))
    }

    /// The argument that a value follows, and how.
    #[allow(clippy::too_many_arguments)]
    fn follows(
        &self,
        values: &[Value; 4],
        again: &[(usize, Vec<[u8; 8]>)],
        n: usize,
        before: [u8; 8],
        now: [u8; 8],
        width: usize,
        cut: &dyn Fn([u8; 8]) -> [u8; 8],
    ) -> Option<Does> {
        for (k, after) in again {
            let after = cut(after[n]);
            if after == now {
                continue;
            }
            match values[*k] {
                Value::Number(low) => {
                    let (low, high) = (f64::from(low), f64::from(HIGH[*k]));
                    for read in readings(width) {
                        let (b, x, y) = (read(before), read(now), read(after));
                        let near = |a: f64, b: f64| (a - b).abs() < 1e-3;
                        if near(x - b, low) && near(y - b, high) {
                            return Some(Does::Adds(*k));
                        }
                        if near(b - x, low) && near(b - y, high) {
                            return Some(Does::Subtracts(*k));
                        }
                        if near(x, low) && near(y, high) {
                            return Some(Does::Sets(*k));
                        }
                    }
                }
                Value::Object(at) => {
                    let Some(other) = self.other(at) else {
                        continue;
                    };
                    let (x, y) = (u64::from_le_bytes(now), u64::from_le_bytes(after));
                    if (x, y) == (at, other) {
                        return Some(Does::Ties(*k));
                    }
                    let id = self.starts.at(at).and_then(|g| self.groups[g].id);
                    if let Some((offset, width)) = id {
                        let id = |thing: u64| {
                            let mut out = [0; 8];
                            let bytes = self.frozen(thing + u64::from(offset));
                            let width = usize::from(width).min(8);
                            out[..width].copy_from_slice(&bytes[..width]);
                            u64::from_le_bytes(out)
                        };
                        if (x, y) == (id(at), id(other)) {
                            return Some(Does::Ties(*k));
                        }
                    }
                }
                Value::Blank => {}
            }
        }
        None
    }
}

type Reading = fn([u8; 8]) -> f64;

/// The ways to read a value of this many bytes as a number.
fn readings(width: usize) -> &'static [Reading] {
    const fn half(b: [u8; 8]) -> [u8; 4] {
        [b[0], b[1], b[2], b[3]]
    }
    match width {
        1 => &[|b| f64::from(b[0] as i8)],
        2 | 3 => &[|b| f64::from(i16::from_le_bytes([b[0], b[1]]))],
        4..=7 => &[
            |b| f64::from(i32::from_le_bytes(half(b))),
            |b| f64::from(f32::from_le_bytes(half(b))),
        ],
        _ => &[
            |b| i64::from_le_bytes(b) as f64,
            f64::from_le_bytes,
            |b| f64::from(f32::from_le_bytes(half(b))),
        ],
    }
}

/// What a change is that follows no argument.
fn alone(before: [u8; 8], now: [u8; 8], width: usize) -> Does {
    if now == [0; 8] {
        return Does::Clears;
    }
    // A plain number, by both of its values; bits and pointers go up and down for no reason.
    let plain = |x: f64| x == 0.0 || (1e-3..1e7).contains(&x.abs());
    let numbers = readings(width).iter().map(|read| (read(before), read(now)));
    match numbers.into_iter().find(|(b, n)| plain(*b) && plain(*n)) {
        Some((b, n)) if n > b => Does::Raises,
        Some((b, n)) if n < b => Does::Lowers,
        _ => Does::Changes,
    }
}

/// Adds an effect to those of the function, or to the same one seen on another thing.
fn note(seen: &mut Vec<Seen>, effect: Effect, member: u64) {
    let same = seen.iter_mut().find(|s| {
        let e = &s.effect;
        (e.group, e.offset, e.does, e.thing)
            == (effect.group, effect.offset, effect.does, effect.thing)
    });
    match same {
        Some(s) => {
            s.on.insert(member);
            let fitting = s.effect.fitting || effect.fitting;
            let guesses = s.effect.guesses.min(effect.guesses);
            if (effect.at_once, effect.other_changes) < (s.effect.at_once, s.effect.other_changes) {
                s.effect = effect;
            }
            s.effect.fitting = fitting;
            s.effect.guesses = guesses;
        }
        None => seen.push(Seen {
            effect,
            on: BTreeSet::from([member]),
        }),
    }
}
