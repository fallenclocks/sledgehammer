//! Calls every function of the game in the frozen moment and tells which ones change the
//! numbers on the screen, and how.
//!
//! Each function is tried with many of the game's own objects as its first argument and
//! small test numbers as the others. When a watched cell moves by exactly one of the test
//! numbers, the call is repeated with that number changed. A function that follows it adds,
//! subtracts or sets that argument.
//!
//! Everything runs twice, the second time with other values in the watched cells. That
//! removes most chance finds, and finds functions that the first moment hid, such as
//! healing at nearly full health.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use super::run::{base_register, Args, End, Runner};
use super::space::page_of;
use super::survey::{Cell, Class, Survey, OBJECT_REACH};
use super::world::World;
use super::{in_parallel, FastMap, FastSet};

/// How far to go.
#[derive(Debug, Clone)]
pub struct Limits {
    /// Instructions one call may take.
    pub budget: u64,
    /// Functions not started when this much time has passed are left out.
    pub time: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            budget: 20_000,
            time: Duration::from_secs(30 * 60),
        }
    }
}

/// What a function does to a number with one of its arguments.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Change {
    /// Adds it.
    Adds,
    /// Subtracts it.
    Subtracts,
    /// Replaces the number with it. Many functions copy an argument to wherever a pointer
    /// leads, so this is weak evidence.
    Sets,
}

/// How the argument is passed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Passed {
    /// In a general register.
    Whole,
    /// In a vector register, as a 32-bit decimal number.
    Decimal,
}

/// A function that changes a number on the screen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lead {
    /// Address of the function.
    pub function: u64,
    /// The cell it changes.
    pub cell: Cell,
    /// What it does to it.
    pub change: Change,
    /// Which argument, counted from 1.
    pub argument: usize,
    /// How that argument is passed.
    pub passed: Option<Passed>,
    /// The first argument it worked with: an object, or 0 when a plain number did.
    pub object: u64,
    /// No object was needed, or the game's own code hands this one, or another of its
    /// class, to this function. Otherwise the function may be made for something else.
    pub fitting: bool,
    /// Other cells the same call changed. A function that changes little else does just
    /// this one thing.
    pub other_changes: usize,
}

/// What a hunt did.
#[derive(Debug, Default)]
pub struct Hunt {
    /// The leads: by number, adding and subtracting first, least side effects first.
    pub leads: Vec<Lead>,
    /// Functions tried in both passes.
    pub tried: usize,
    /// Functions that returned at least once.
    pub returned: usize,
    /// Calls made.
    pub calls: u64,
    /// Instructions run.
    pub instructions: u64,
    /// Finds of one pass that the other one spoke against.
    pub contradicted: usize,
}

/// Test numbers for the arguments, all different and small enough that no game caps them.
pub(super) const LOW: [u32; 4] = [5, 7, 11, 13];
/// What they change to, to see which one the function follows. Not much more, or a function
/// that stops at a maximum would stop at it here.
pub(super) const HIGH: [u32; 4] = [6, 9, 14, 17];

/// Objects tried with every function, of each origin.
const CAST: usize = 100;
/// Objects kept for one function.
const KNOWN: usize = 8;
/// Rounds of following calls from one function to the next.
const ROUNDS: usize = 12;
/// Calls of one run that are followed.
const FOLLOWED: usize = 20_000;
/// Runs of one function that may use up the whole budget. Wrong objects send many functions
/// into long loops, so after this many the runs get an eighth of it. That is still enough
/// for most functions on the right object.
pub(super) const LONG: usize = 8;
/// Runs that may use up their budget before the function is left alone.
pub(super) const MAX_LONG: usize = 48;
/// Different moves kept for one function in one pass.
const MAX_MOVES: usize = 1_000;
/// Pointers that a plain number may be replaced with in one call.
pub(super) const MAX_BLANKS: usize = 3;

/// An argument to try.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) enum Value {
    Object(u64),
    Number(u32),
    /// Writable memory with nothing in it.
    Blank,
}

/// Runs the whole hunt. `progress` hears a line of text now and then.
#[must_use]
pub fn hunt(
    world: &World<'_>,
    survey: &Survey,
    limits: &Limits,
    progress: &(dyn Fn(&str) + Sync),
) -> Hunt {
    let started = Instant::now();
    let mut out = Hunt::default();
    if survey.cells.is_empty() {
        return out;
    }
    let known = objects(world, &wander(world, &survey.classes, limits, progress));
    let cast = cast(world, survey, &known);
    progress(&format!(
        "trying {} functions with {} objects",
        world.functions.len(),
        cast.len()
    ));

    let mut pages: FastMap<u64, Vec<usize>> = FastMap::default();
    for (i, cell) in survey.cells.iter().enumerate() {
        pages.entry(page_of(cell.at)).or_default().push(i);
    }

    // The second pass may start late, so the first one gets at most half of the time.
    let mut passes = Vec::new();
    for (number, start) in [Vec::new(), other_values(world, &survey.cells)]
        .into_iter()
        .enumerate()
    {
        let share = limits.time * (number as u32 + 1) / 2;
        let pass = Pass {
            world,
            cells: &survey.cells,
            pages: &pages,
            before: survey
                .cells
                .iter()
                .map(|c| {
                    let bits = start.iter().find(|s| s.0 == c.at).map(|s| s.1);
                    c.kind
                        .read(bits.or_else(|| world.u32(c.at)).unwrap_or_default())
                })
                .collect(),
            start,
            cast: &cast,
            known: &known,
            budget: limits.budget,
            deadline: started + share,
            label: format!("pass {} of 2", number + 1),
            calls: AtomicU64::new(0),
            instructions: AtomicU64::new(0),
        };
        let tried = pass.run(progress);
        out.calls += pass.calls.into_inner();
        out.instructions += pass.instructions.into_inner();
        passes.push(tried);
    }
    let (first, second) = (&passes[0], &passes[1]);
    for (i, function) in world.functions.iter().enumerate() {
        let (Some(first), Some(second)) = (&first[i], &second[i]) else {
            continue;
        };
        out.tried += 1;
        out.returned += usize::from(first.returned || second.returned);
        combine(function.start, &survey.cells, first, second, &mut out);
    }
    check_objects(world, &known, limits.budget, &mut out);
    out.leads.sort_by_key(|l| {
        (
            l.cell.number,
            l.change,
            !l.fitting,
            l.other_changes,
            l.function,
            l.argument,
        )
    });
    out
}

/// Marks the leads whose object is one that the function is made for. Any function that
/// writes to a field of its first argument changes the player when it is handed the player,
/// whatever it is really for. So the game's own code is asked: the object's virtual table
/// holds the function, a run handed it that object, or the code before a call to it loads
/// that object's address.
fn check_objects(world: &World<'_>, known: &Known, budget: u64, out: &mut Hunt) {
    let wanted: FastSet<u64> = out.leads.iter().map(|l| l.function).collect();
    let handed = world.first_arguments(&wanted, known);
    let table_of = |object: u64| {
        let table = world.u64(object)?;
        world.virtual_table(table).next().map(|_| table)
    };
    for lead in out.leads.iter_mut().filter(|l| !l.fitting) {
        let table = table_of(lead.object);
        // The same object, or another one of its class.
        let alike = |o: &u64| *o == lead.object || table.is_some() && world.u64(*o) == table;
        let given = |all: &FastMap<u64, Vec<u64>>| {
            all.get(&lead.function)
                .is_some_and(|objects| objects.iter().any(alike))
        };
        lead.fitting = given(known)
            || given(&handed)
            || table.is_some_and(|t| world.virtual_table(t).any(|f| f == lead.function));
    }

    // What a fitting function hands on fits as well.
    let mut runner = Runner::new(world);
    let mut open: Vec<(u64, u64)> = out
        .leads
        .iter()
        .filter(|l| l.fitting)
        .map(|l| (l.function, l.object))
        .collect();
    let mut done: FastSet<(u64, u64)> = FastSet::default();
    while let Some((function, object)) = open.pop() {
        if !done.insert((function, object)) {
            continue;
        }
        let mut values = LOW.map(Value::Number);
        if object != 0 {
            values[0] = Value::Object(object);
        }
        let args = arguments(&runner, &values);
        runner.call(function, &args, budget, |to, cpu| {
            let first = cpu.gpr[crate::cpu::RCX];
            for lead in out.leads.iter_mut().filter(|l| !l.fitting) {
                if (lead.function, lead.object) == (to, first) {
                    lead.fitting = true;
                    open.push((to, first));
                }
            }
        });
    }
}

/// What one pass saw of one function.
#[derive(Default)]
struct Tried {
    returned: bool,
    moves: Vec<Move>,
}

/// One cell that one call moved.
struct Move {
    cell: usize,
    /// How far, and to what value.
    by: f64,
    to: f64,
    /// The argument it follows.
    follows: Option<(Change, usize)>,
    passed: Option<Passed>,
    object: u64,
    other_changes: usize,
}

/// A find counts when both passes saw the cell change that way: one of them with both test
/// numbers, the other at least in the same direction and by no more than the lower one. A
/// maximum or zero may be in the way there, such as when healing at nearly full health.
fn combine(function: u64, cells: &[Cell], first: &Tried, second: &Tried, out: &mut Hunt) {
    let mut best: BTreeMap<(usize, Change, usize), &Move> = BTreeMap::new();
    for seen in first.moves.iter().chain(&second.moves) {
        let Some((change, argument)) = seen.follows else {
            continue;
        };
        let kept = best.entry((seen.cell, change, argument)).or_insert(seen);
        if seen.other_changes < kept.other_changes {
            *kept = seen;
        }
    }
    for ((cell, change, argument), seen) in best {
        let low = f64::from(LOW[argument]);
        let agrees = |pass: &Tried| {
            pass.moves.iter().filter(|m| m.cell == cell).any(|m| {
                m.follows == Some((change, argument))
                    || match change {
                        Change::Adds => m.by > 0.0 && m.by < low + 1e-3,
                        Change::Subtracts => m.by < 0.0 && m.by > -low - 1e-3,
                        Change::Sets => near(m.to, low),
                    }
            })
        };
        if !(agrees(first) && agrees(second)) {
            out.contradicted += 1;
            continue;
        }
        out.leads.push(Lead {
            function,
            cell: cells[cell],
            change,
            argument: argument + 1,
            passed: seen.passed,
            object: seen.object,
            fitting: seen.object == 0,
            other_changes: seen.other_changes,
        });
    }
}

fn near(a: f64, b: f64) -> bool {
    (a - b).abs() < 1e-3
}

/// Other values for the watched cells: well below what they hold, or a little above where
/// there is no room below.
fn other_values(world: &World<'_>, cells: &[Cell]) -> Vec<(u64, u32)> {
    cells
        .iter()
        .filter_map(|c| {
            let now = c.kind.read(world.u32(c.at)?).round();
            let other = if now >= 20.0 {
                (now * 0.6).round()
            } else {
                now + 9.0
            };
            Some((c.at, c.kind.write(other)))
        })
        .collect()
}

/// An even sample of at most `count` of `all`.
fn sample<T: Copy>(all: &[T], count: usize) -> impl Iterator<Item = T> + '_ {
    all.iter()
        .step_by(all.len().div_ceil(count).max(1))
        .copied()
}

/// The objects every function is tried with: some that the game's global pointers lead to,
/// some of each class, and all that lie around the watched cells.
fn cast(world: &World<'_>, survey: &Survey, known: &Known) -> Vec<u64> {
    let mut global = BTreeSet::new();
    for &(start, end) in world.globals() {
        for at in (start.next_multiple_of(8)..end.saturating_sub(7)).step_by(8) {
            if let Some(to) = world.u64(at) {
                if to % 8 == 0 && world.is_heap(to) {
                    global.insert(to);
                }
            }
        }
    }
    let global: Vec<u64> = global.into_iter().collect();
    let classes: Vec<u64> = survey
        .classes
        .values()
        .filter_map(|c| c.objects.first().copied())
        .collect();
    let mut cast: BTreeSet<u64> = sample(&global, CAST)
        .chain(sample(&classes, CAST))
        .collect();

    cast.extend(&survey.objects);
    let below = |at: u64, cell: &Cell| cell.at.wrapping_sub(at) < OBJECT_REACH;
    for objects in known.values() {
        for &object in objects {
            if survey.cells.iter().any(|c| below(object, c)) {
                cast.insert(object);
            }
        }
    }
    // The object a cell belongs to starts with a virtual table, if it has one.
    for cell in &survey.cells {
        let nearest = (0..OBJECT_REACH / 8)
            .map(|i| (cell.at & !7).wrapping_sub(i * 8))
            .find(|&at| {
                world
                    .u64(at)
                    .is_some_and(|table| world.virtual_table(table).next().is_some())
            });
        cast.extend(nearest);
    }
    // The ones around the watched cells first.
    let near = survey.objects.iter().copied();
    let mut all: Vec<u64> = near.filter(|o| cast.remove(o)).collect();
    all.extend(cast);
    all
}

/// First arguments that the game itself was seen to hand to a function.
type Known = FastMap<u64, Vec<u64>>;

/// Calls every virtual function on objects of its class and follows the calls they make, to
/// learn which arguments go with which functions.
pub(super) fn wander(
    world: &World<'_>,
    classes: &BTreeMap<u64, Class>,
    limits: &Limits,
    progress: &(dyn Fn(&str) + Sync),
) -> FastMap<u64, Vec<Args>> {
    let deadline = Instant::now() + limits.time / 6;
    let mut todo: Vec<(u64, Args)> = Vec::new();
    for (&table, class) in classes {
        for &object in &class.objects {
            let mut args = Args::default();
            args.whole[0] = object;
            todo.extend(world.virtual_table(table).map(|f| (f, args)));
        }
    }
    let mut done: FastSet<(u64, Args)> = FastSet::default();
    let mut seen: FastMap<u64, Vec<Args>> = FastMap::default();
    for round in 1..=ROUNDS {
        todo.retain(|t| done.insert(*t));
        if todo.is_empty() || Instant::now() > deadline {
            break;
        }
        progress(&format!(
            "learning which objects go with which functions, round {round}: {} calls",
            todo.len()
        ));
        let calls = in_parallel(
            todo.len(),
            16,
            || Runner::new(world),
            |runner, i| {
                let mut calls: Vec<(u64, Args)> = Vec::new();
                if Instant::now() > deadline {
                    return calls;
                }
                let (function, args) = &todo[i];
                runner.call(*function, args, limits.budget, |to, cpu| {
                    use crate::cpu::{R8, R9, RCX, RDX};
                    if calls.len() < FOLLOWED {
                        let whole = [cpu.gpr[RCX], cpu.gpr[RDX], cpu.gpr[R8], cpu.gpr[R9]];
                        let decimal = std::array::from_fn(|i| cpu.xmm[i] as u32);
                        calls.push((to, Args { whole, decimal }));
                    }
                });
                // What a run made up means nothing in the next one.
                calls.retain(|(_, args)| !runner.space.is_scratch(args.whole[0]));
                for (_, args) in &mut calls {
                    for value in &mut args.whole {
                        if runner.space.is_scratch(*value) {
                            *value = 0;
                        }
                    }
                }
                calls
            },
        );
        let mut next = Vec::new();
        for (to, args) in calls.into_iter().flatten() {
            let all = seen.entry(to).or_default();
            let new = !all.iter().any(|k| k.whole[..2] == args.whole[..2]);
            if all.len() < KNOWN && new {
                all.push(args);
                next.push((to, args));
            }
        }
        todo = next;
    }
    seen
}

/// The first arguments among them that are objects of the game.
fn objects(world: &World<'_>, seen: &FastMap<u64, Vec<Args>>) -> Known {
    seen.iter()
        .map(|(&function, args)| {
            let mut objects: Vec<u64> = args
                .iter()
                .map(|a| a.whole[0])
                .filter(|&o| world.is_heap(o) || world.is_global(o))
                .collect();
            objects.sort_unstable();
            objects.dedup();
            (function, objects)
        })
        .collect()
}

struct Pass<'a> {
    world: &'a World<'a>,
    cells: &'a [Cell],
    /// The cells by the page they are in.
    pages: &'a FastMap<u64, Vec<usize>>,
    /// What the cells hold before each call.
    before: Vec<f64>,
    start: Vec<(u64, u32)>,
    cast: &'a [u64],
    known: &'a Known,
    budget: u64,
    deadline: Instant,
    label: String,
    calls: AtomicU64,
    instructions: AtomicU64,
}

impl Pass<'_> {
    /// What each function did; `None` for those the time did not reach.
    fn run(&self, progress: &(dyn Fn(&str) + Sync)) -> Vec<Option<Tried>> {
        const SAY_EVERY: usize = 5;
        let functions = &self.world.functions;
        let started = Instant::now();
        let (done, said) = (AtomicUsize::new(0), AtomicUsize::new(1));
        in_parallel(
            functions.len(),
            4,
            || {
                let mut runner = Runner::new(self.world);
                runner.space.start_from(&self.start);
                runner
            },
            |runner, i| {
                if Instant::now() > self.deadline {
                    return None;
                }
                let tried = self.try_function(runner, functions[i].start);
                let done = done.fetch_add(1, Ordering::Relaxed) + 1;
                let due = said.load(Ordering::Relaxed);
                if started.elapsed().as_secs() as usize >= due * SAY_EVERY
                    && said
                        .compare_exchange(due, due + 1, Ordering::Relaxed, Ordering::Relaxed)
                        .is_ok()
                {
                    progress(&format!(
                        "{}: {done} of {} functions",
                        self.label,
                        functions.len()
                    ));
                }
                Some(tried)
            },
        )
    }

    fn call(
        &self,
        runner: &mut Runner<'_>,
        function: u64,
        args: &Args,
        budget: u64,
    ) -> super::Outcome {
        let outcome = runner.call(function, args, budget, |_, _| {});
        self.calls.fetch_add(1, Ordering::Relaxed);
        self.instructions
            .fetch_add(outcome.steps, Ordering::Relaxed);
        outcome
    }

    fn try_function(&self, runner: &mut Runner<'_>, function: u64) -> Tried {
        let mut tried = Tried::default();
        let mut long = 0;
        let mut budget = self.budget;
        // A plain number first, then the objects the game itself was seen to hand over.
        let own = self.known.get(&function).map_or(&[][..], Vec::as_slice);
        let others = self.cast.iter().filter(|o| !own.contains(o));
        for &object in [0].iter().chain(own).chain(others) {
            let mut values = LOW.map(Value::Number);
            if object != 0 {
                values[0] = Value::Object(object);
            }
            let mut blanks = 0;
            let outcome = loop {
                let outcome = self.call(runner, function, &arguments(runner, &values), budget);
                // A number that was followed as a pointer was meant to be one.
                let pointer = (outcome.end == End::Fault && blanks < MAX_BLANKS)
                    .then(|| base_register(&outcome))
                    .flatten()
                    .and_then(|base| {
                        values
                            .iter()
                            .position(|v| matches!(v, Value::Number(n) if u64::from(*n) == base))
                    });
                let Some(k) = pointer else {
                    break outcome;
                };
                values[k] = Value::Blank;
                blanks += 1;
            };
            tried.returned |= outcome.end == End::Returned;
            long += usize::from(outcome.end == End::Budget);
            if long == LONG {
                budget = self.budget / 8;
            }
            self.look(runner, function, object, &values, budget, &mut tried.moves);

            // It finished with a plain number first, so its first argument is no object.
            let plain = object == 0
                && outcome.end == End::Returned
                && matches!(values[0], Value::Number(_));
            if plain || long >= MAX_LONG {
                break;
            }
        }
        tried
    }

    fn value(&self, runner: &mut Runner<'_>, cell: usize) -> f64 {
        let Cell { at, kind, .. } = self.cells[cell];
        if !runner.space.touched(at) {
            return self.before[cell];
        }
        runner
            .space
            .u32(at)
            .map_or(self.before[cell], |bits| kind.read(bits))
    }

    /// Notes which cells the last call moved, and calls again to see which argument each
    /// one follows.
    fn look(
        &self,
        runner: &mut Runner<'_>,
        function: u64,
        object: u64,
        values: &[Value; 4],
        budget: u64,
        moves: &mut Vec<Move>,
    ) {
        let mut moved: Vec<(usize, f64)> = runner
            .space
            .own_pages()
            .filter_map(|page| self.pages.get(&page))
            .flatten()
            .copied()
            .collect::<Vec<usize>>()
            .into_iter()
            .map(|c| (c, self.value(runner, c)))
            .filter(|(c, now)| *now != self.before[*c] && !now.is_nan())
            .collect();
        moved.sort_unstable_by_key(|m| m.0);
        if moved.is_empty() {
            return;
        }
        let other_changes = runner.space.changed_cells().saturating_sub(1);
        let again: Vec<(usize, Vec<f64>)> = (0..4)
            .filter(|&k| matches!(values[k], Value::Number(_)))
            .map(|k| {
                let mut values = *values;
                values[k] = Value::Number(HIGH[k]);
                self.call(runner, function, &arguments(runner, &values), budget);
                let now = moved.iter().map(|m| self.value(runner, m.0)).collect();
                (k, now)
            })
            .collect();
        for (n, &(cell, now)) in moved.iter().enumerate() {
            let before = self.before[cell];
            let mut follows = None;
            for (k, after) in &again {
                let others_matter = again.iter().any(|(j, a)| j != k && a[n] != now);
                if others_matter {
                    continue;
                }
                let (low, high) = (f64::from(LOW[*k]), f64::from(HIGH[*k]));
                let change = if near(now - before, low) && near(after[n] - before, high) {
                    Change::Adds
                } else if near(before - now, low) && near(before - after[n], high) {
                    Change::Subtracts
                } else if near(now, low) && near(after[n], high) {
                    Change::Sets
                } else {
                    continue;
                };
                follows = Some((change, *k));
            }
            let passed = follows.and_then(|(_, k)| {
                let mut args = arguments(runner, values);
                args.decimal[k] = (HIGH[k] as f32).to_bits();
                self.call(runner, function, &args, budget);
                let mixed = self.value(runner, cell);
                let after = again.iter().find(|a| a.0 == k)?.1[n];
                if near(mixed, now) {
                    Some(Passed::Whole)
                } else {
                    near(mixed, after).then_some(Passed::Decimal)
                }
            });
            let seen = Move {
                cell,
                by: now - before,
                to: now,
                follows,
                passed,
                object,
                other_changes,
            };
            // Many objects show the same thing; the call that did little else says it best.
            let same = moves.iter().position(|m| {
                (m.cell, m.follows) == (cell, follows)
                    && m.by.total_cmp(&seen.by).is_eq()
                    && m.to.total_cmp(&seen.to).is_eq()
            });
            match same {
                Some(i) if moves[i].other_changes <= other_changes => {}
                Some(i) => moves[i] = seen,
                None if moves.len() < MAX_MOVES => moves.push(seen),
                None => {}
            }
        }
    }
}

/// The registers for `values`: a number goes in both, as a whole and as a decimal one.
pub(super) fn arguments(runner: &Runner<'_>, values: &[Value; 4]) -> Args {
    let mut args = Args::default();
    for (k, value) in values.iter().enumerate() {
        match *value {
            Value::Object(at) => args.whole[k] = at,
            Value::Number(n) => {
                args.whole[k] = u64::from(n);
                args.decimal[k] = (n as f32).to_bits();
            }
            Value::Blank => args.whole[k] = runner.space.blank(k),
        }
    }
    args
}
