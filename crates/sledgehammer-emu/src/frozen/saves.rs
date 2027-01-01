//! Finds the functions that save the game and load it, by letting them do it in the copy.
//!
//! Every function from which the code leads to opening a file is called. The files are
//! stand-ins ([`super::disk`]): reads get the real ones, and what is written stays in the run.
//! So the function that saves shows itself by the file that it writes, and the one that loads
//! by reading that file.
//!
//! A game writes other files too, such as settings and logs. The numbers on the screen tell
//! them apart: when a number in the copy is changed, a save changes and settings do not.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use iced_x86::{Decoder, DecoderOptions, FlowControl, OpKind, Register};

use crate::cpu::{R8, R9, RCX, RDX};

use super::disk::{ends, Disk, Held, Met, Sought};
use super::run::{base_register, Args, End, Runner};
use super::survey::Class;
use super::world::World;
use super::{in_parallel, FastMap, FastSet};

/// How far to go.
#[derive(Debug, Clone)]
pub struct Limits {
    /// Instructions a call may take before it has opened a file.
    pub budget: u64,
    /// Instructions a call may take once it is known to be about the save.
    pub long: u64,
    /// Functions not started when this much time has passed are left out.
    pub time: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            budget: 300_000,
            long: 150_000_000,
            time: Duration::from_secs(10 * 60),
        }
    }
}

/// A function that writes or reads a file.
#[derive(Debug, Clone, PartialEq)]
pub struct Lead {
    /// Address of the innermost function that does all of it.
    pub function: u64,
    /// The file.
    pub path: String,
    /// Bytes that it wrote or read.
    pub bytes: u64,
    /// How many bytes the file has.
    pub size: u64,
    /// For a function that writes: the numbers from the screen that the file holds, by their
    /// place in the list that was asked for. A change of the number changed the file. For one
    /// that reads: the numbers that it took from the file into the game's memory.
    pub numbers: Vec<usize>,
    /// Where the numbers are kept. For a function that writes: a change there changed the file.
    /// For one that reads: it put a number back where the one that saves had taken it from. A
    /// page that only shows what is in a save puts it elsewhere.
    pub cells: Vec<Cell>,
    /// The file is also on the disk.
    pub on_disk: bool,
    /// How much of what it wrote is also in the file on the disk, from 0 to 1.
    pub alike: f64,
    /// Different functions that led there.
    pub roots: usize,
    /// Cells of the game's own memory that the run changed.
    pub changed: usize,
    /// It returned.
    pub returned: bool,
    /// The function and the arguments that the run began with.
    pub began: (u64, Args),
}

/// A place in the game's memory that has one of the numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cell {
    /// The number, by its place in the list that was asked for.
    pub number: usize,
    /// Its address.
    pub at: u64,
    /// How it is kept there.
    pub held: Held,
}

/// A function that is called beside the one that loads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ready {
    /// Address of the function.
    pub function: u64,
    /// It is the one that loads. A game that does all of it at once is ready when this returns.
    pub itself: bool,
    /// Functions whose code calls it.
    pub callers: usize,
}

/// Numbers to look for, and addresses that changed with the screen, each with its number.
pub type Numbers<'a> = (&'a [Sought], &'a [(usize, u64)]);

/// What a hunt did.
#[derive(Debug, Default)]
pub struct Saves {
    /// Functions that write a file, the likeliest save first.
    pub writers: Vec<Lead>,
    /// Functions that read the file that the first of `writers` writes, best first.
    pub readers: Vec<Lead>,
    /// When nothing reads the save: functions that are handed the same path by the code.
    pub handed: Vec<u64>,
    /// What may tell that the world is ready, best first.
    pub ready: Vec<Ready>,
    /// Functions from which the code leads to opening a file.
    pub candidates: usize,
    /// Those that were tried before the time ran out.
    pub tried: usize,
    /// Calls made.
    pub calls: u64,
    /// Instructions run.
    pub instructions: u64,
}

/// The parts of the code that the search needs.
struct Code {
    /// Functions that each one leads to.
    callees: FastMap<u64, Vec<u64>>,
    /// Functions by those that lead to them.
    callers: FastMap<u64, Vec<u64>>,
    /// Functions that call the system or a library to open a file.
    openers: Vec<u64>,
}

/// Whether an import may open a file.
fn opens(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name.contains("open") || name.contains("file")
}

impl Code {
    fn read(world: &World<'_>) -> Self {
        let mut slots: FastSet<u64> = FastSet::default();
        if let Some(table) = world.image().imports() {
            let some = table.slots.iter().filter(|i| opens(&i.symbol));
            slots.extend(some.map(|i| world.base + u64::from(i.iat_rva)));
        }
        let functions = &world.functions;
        let parts = in_parallel(functions.len(), 64, Vec::new, |bytes, i| {
            let f = functions[i];
            bytes.clear();
            bytes.resize((f.end - f.start) as usize, 0);
            let mut to: Vec<u64> = Vec::new();
            let mut opens = false;
            if !world.read(f.start, bytes) {
                return (to, opens);
            }
            for ins in Decoder::with_ip(64, bytes, f.start, DecoderOptions::NONE) {
                let near = matches!(
                    ins.flow_control(),
                    FlowControl::Call | FlowControl::UnconditionalBranch
                ) && ins.op0_kind() == OpKind::NearBranch64;
                if near {
                    to.push(ins.near_branch_target());
                } else if ins.is_ip_rel_memory_operand() {
                    let at = ins.ip_rel_memory_address();
                    opens |= slots.contains(&at);
                    if ins.mnemonic() == iced_x86::Mnemonic::Lea {
                        to.push(at);
                    }
                }
            }
            to.retain(|&t| t != f.start && world.in_code(t));
            // A jump to an import, which is often no function of its own.
            opens |= to
                .iter()
                .any(|&t| stub(world, t).is_some_and(|s| slots.contains(&s)));
            to.retain(|&t| world.is_function(t));
            to.sort_unstable();
            to.dedup();
            (to, opens)
        });
        let mut out = Self {
            callees: FastMap::default(),
            callers: FastMap::default(),
            openers: Vec::new(),
        };
        for (f, (to, opens)) in functions.iter().zip(parts) {
            for &t in &to {
                out.callers.entry(t).or_default().push(f.start);
            }
            out.callees.insert(f.start, to);
            if opens {
                out.openers.push(f.start);
            }
        }
        out
    }

    /// Every function that leads to one of `to`, the nearest first.
    fn leading_to(&self, to: &[u64]) -> Vec<u64> {
        let mut seen: FastSet<u64> = to.iter().copied().collect();
        let mut open: VecDeque<u64> = to.iter().copied().collect();
        let mut out = Vec::new();
        while let Some(f) = open.pop_front() {
            out.push(f);
            for &caller in self.callers.get(&f).into_iter().flatten() {
                if seen.insert(caller) {
                    open.push_back(caller);
                }
            }
        }
        out
    }
}

/// The slot that a jump at `at` goes through.
fn stub(world: &World<'_>, at: u64) -> Option<u64> {
    let mut bytes = [0; 6];
    let jump = world.read(at, &mut bytes) && bytes[..2] == [0xFF, 0x25];
    let distance = i32::from_le_bytes([bytes[2], bytes[3], bytes[4], bytes[5]]);
    jump.then(|| (at + 6).wrapping_add_signed(i64::from(distance)))
}

/// One file of one run.
#[derive(Debug, Clone)]
struct Seen {
    path: String,
    written: bool,
    /// Bytes written, or read.
    bytes: u64,
}

/// What one function did, in the best of its runs.
#[derive(Debug, Clone, Default)]
struct Tried {
    args: Args,
    seen: Vec<Seen>,
    /// It asked for the made-up file, so it takes a path.
    asks: bool,
    /// Files that it asked for and that are not there.
    missed: Vec<String>,
    returned: bool,
}

/// The name of a file that is not there. A function that asks for it was given its path.
const MADE_UP: &str = "sledgehammer-made-up.sav";
/// Runs of one function in the first pass.
const MOST_RUNS: usize = 24;
/// What an argument can be when a number did not do.
const FILLINGS: usize = 5;
/// Files that are looked at more closely.
const CLOSER: usize = 24;
/// Functions that read the save and are tried in full.
const MOST_READERS: usize = 64;
/// Files with a number in them whose readers are tried.
const MOST_SAVES: usize = 4;
/// Cells of one number that are changed one after the other.
const MOST_CELLS: usize = 24;
/// A number that more cells than this lead into the file says little.
const FEW: usize = 4;
/// A number below this stands in too many places by chance.
const TELLING: f64 = 50.0;

struct Hunt<'a> {
    world: &'a World<'a>,
    disk: &'a dyn Disk,
    limits: &'a Limits,
    until: Instant,
    /// What the callers hand over, as far as the code says.
    given: FastMap<u64, Vec<[Option<u64>; 4]>>,
    /// Objects whose class has the function.
    objects: FastMap<u64, Vec<u64>>,
    calls: AtomicU64,
    instructions: AtomicU64,
}

/// Looks for the functions that save and load. `numbers` are what the game holds for numbers
/// on the screen right now, and `classes` its objects from [`super::survey::survey`].
#[must_use]
pub fn hunt(
    world: &World<'_>,
    disk: &dyn Disk,
    (numbers, places): Numbers<'_>,
    classes: &BTreeMap<u64, Class>,
    limits: &Limits,
    progress: &(dyn Fn(&str) + Sync),
) -> Saves {
    let code = Code::read(world);
    let candidates = code.leading_to(&code.openers);
    progress(&format!(
        "{} functions open files, and {} lead there",
        code.openers.len(),
        candidates.len()
    ));
    let wanted: FastSet<u64> = candidates.iter().copied().collect();
    let mut objects: FastMap<u64, Vec<u64>> = FastMap::default();
    for (&table, class) in classes {
        for function in world.virtual_table(table).filter(|f| wanted.contains(f)) {
            let all = objects.entry(function).or_default();
            if all.len() < 4 {
                all.extend(class.objects.iter().take(1));
            }
        }
    }
    let hunt = Hunt {
        world,
        disk,
        limits,
        until: Instant::now() + limits.time,
        given: world.arguments_given(&wanted),
        objects,
        calls: AtomicU64::new(0),
        instructions: AtomicU64::new(0),
    };
    let tried = in_parallel(
        candidates.len(),
        1,
        || hunt.runner(),
        |runner, i| (Instant::now() < hunt.until).then(|| hunt.try_function(runner, candidates[i])),
    );
    let mut out = Saves {
        candidates: candidates.len(),
        tried: tried.iter().flatten().count(),
        ..Saves::default()
    };
    let tried: Vec<(u64, Tried)> = (candidates.iter().copied().zip(tried))
        .filter_map(|(f, t)| Some((f, t?)))
        .collect();
    progress(&format!(
        "{} functions tried, {} of them opened a file",
        tried.len(),
        tried.iter().filter(|t| !t.1.seen.is_empty()).count()
    ));
    out.writers = hunt.writers(&tried, (numbers, places));
    progress(&format!("{} files are written", out.writers.len()));
    // A page about the character holds the money too. But only the save is read again, and gives
    // the number back.
    for i in 0..out.writers.len().min(MOST_SAVES) {
        if i > 0 && out.writers[i].numbers.is_empty() {
            break;
        }
        let readers = hunt.readers(&tried, &out.writers[i], numbers);
        let whole = readers.first().is_some_and(Lead::home);
        if i == 0 || whole {
            out.readers = readers;
            let save = out.writers.remove(i);
            out.writers.insert(0, save);
        }
        if whole {
            break;
        }
    }
    if let Some(best) = out.writers.first() {
        if out.readers.is_empty() {
            out.handed = hunt.handed(best);
        }
        progress(&format!("{} functions read the save", out.readers.len()));
        let loader = out.readers.first().map(|r| r.function);
        if let Some(loader) = loader.or_else(|| out.handed.first().copied()) {
            out.ready = Hunt::ready(&code, loader);
        }
    }
    out.calls = hunt.calls.into_inner();
    out.instructions = hunt.instructions.into_inner();
    out
}

/// How a number in the copy is changed to see whether the file follows.
fn other(value: f64) -> f64 {
    value + 1.0
}

impl<'a> Hunt<'a> {
    fn runner(&self) -> Runner<'a> {
        let mut runner = Runner::new(self.world);
        runner.space.use_files(self.disk);
        runner
    }

    fn call(
        &self,
        runner: &mut Runner<'a>,
        function: u64,
        args: &Args,
        budget: u64,
        change: Option<(u64, u8, u64)>,
    ) -> super::Outcome {
        let outcome = runner.call_with(
            function,
            args,
            budget,
            |space| {
                prepare(space);
                if let Some((at, size, bits)) = change {
                    space.write(at, &bits.to_le_bytes()[..usize::from(size)]);
                }
            },
            |_, _| {},
        );
        self.calls.fetch_add(1, Ordering::Relaxed);
        self.instructions
            .fetch_add(outcome.steps, Ordering::Relaxed);
        outcome
    }

    /// Calls a function in several ways, and keeps the one that did most with files.
    fn try_function(&self, runner: &mut Runner<'a>, function: u64) -> Tried {
        let mut starts: Vec<[Option<u64>; 4]> = Vec::new();
        let given = self.given.get(&function).map_or(&[][..], Vec::as_slice);
        let objects = self.objects.get(&function).map_or(&[][..], Vec::as_slice);
        // What the callers hand over, with an object where that is not known.
        for given in given.iter().take(6) {
            if given[0].is_none() && !objects.is_empty() {
                starts.extend(
                    objects
                        .iter()
                        .map(|&o| [Some(o), given[1], given[2], given[3]]),
                );
            } else {
                starts.push(*given);
            }
        }
        starts.extend(objects.iter().map(|&o| [Some(o), None, None, None]));
        starts.push([None; 4]);
        let mut kept: Vec<[Option<u64>; 4]> = Vec::new();
        for start in starts {
            if !kept.contains(&start) {
                kept.push(start);
            }
        }

        let mut best = Tried::default();
        let mut runs = 0;
        let mut long = 0;
        for start in kept {
            // Each open place is a small number first, and memory when it is used as an address.
            let mut fill = [0; 4];
            loop {
                if runs >= MOST_RUNS || long >= 3 {
                    return best;
                }
                runs += 1;
                let args = arguments(self.world, &start, &fill);
                let outcome = self.call(runner, function, &args, self.limits.budget, None);
                long += usize::from(outcome.end == End::Budget);
                let tried = self.note(runner, args, outcome.end);
                if tried.worth() > best.worth() {
                    best = tried;
                }
                let blamed = (outcome.end == End::Fault)
                    .then(|| base_register(&outcome))
                    .flatten()
                    .and_then(|base| {
                        (0..4).find(|&k| start[k].is_none() && blames(self.world, k, fill[k], base))
                    });
                // Without a fault that an argument explains, only another filling of the last
                // one that was tried can tell more.
                let next = blamed.or_else(|| {
                    let nothing = best.seen.is_empty() && !best.asks;
                    (0..4).rev().find(|&k| nothing && fill[k] > 0)
                });
                match next {
                    Some(k) if fill[k] < FILLINGS => fill[k] += 1,
                    _ => break,
                }
            }
            if best.returned && best.seen.iter().any(|s| s.written && s.bytes > 0) {
                break;
            }
        }
        best
    }

    fn note(&self, runner: &Runner<'a>, args: Args, end: End) -> Tried {
        let files = runner.space.files.as_ref().expect("set for every runner");
        let whole = files.uses.iter().enumerate();
        // A file with no function of the game behind it is of no use.
        let whole = whole.filter(|(i, _)| files.whole(*i, &[]).is_some());
        let seen = whole.map(|(_, f)| Seen {
            path: f.path.clone(),
            written: f.written,
            bytes: if f.written { f.wrote } else { f.read },
        });
        let asked = |path: &str| ends(path, MADE_UP);
        let seen: Vec<Seen> = seen.collect();
        Tried {
            args,
            asks: files.missed.iter().any(|m| asked(&m.0)),
            missed: files.missed.iter().map(|m| m.0.clone()).collect(),
            seen,
            returned: end == End::Returned,
        }
    }

    /// Looks closer at the files that were written. Also gives what the first one holds.
    fn writers(&self, tried: &[(u64, Tried)], numbers: Numbers<'_>) -> Vec<Lead> {
        // By file: the runs that wrote it, the one that wrote most first.
        let mut files: BTreeMap<String, Vec<(u64, usize)>> = BTreeMap::new();
        for (i, (_, t)) in tried.iter().enumerate() {
            for s in t.seen.iter().filter(|s| s.written && s.bytes > 0) {
                let all = files.entry(s.path.to_ascii_lowercase()).or_default();
                all.push((s.bytes, i));
            }
        }
        let mut jobs: Vec<(String, usize, usize)> = Vec::new();
        for (path, mut runs) in files {
            runs.sort_by_key(|&(bytes, i)| (std::cmp::Reverse(bytes), !tried[i].1.returned, i));
            jobs.push((path, runs[0].1, runs.len()));
        }
        jobs.sort_by_key(|(path, i, _)| {
            let bytes = tried[*i]
                .1
                .seen
                .iter()
                .filter(|s| s.path.eq_ignore_ascii_case(path));
            let bytes = bytes.map(|s| s.bytes).max();
            (
                ends(path, MADE_UP),
                !speaks_of_saves(path),
                std::cmp::Reverse(bytes),
            )
        });
        jobs.truncate(CLOSER);
        let looked = in_parallel(
            jobs.len(),
            1,
            || self.runner(),
            |runner, n| {
                let (path, i, roots) = &jobs[n];
                self.look_closer(
                    runner,
                    path,
                    tried[*i].0,
                    &tried[*i].1.args,
                    *roots,
                    numbers,
                )
            },
        );
        let mut all: Vec<Lead> = looked.into_iter().flatten().collect();
        all.sort_by(|a, b| b.worth().total_cmp(&a.worth()));
        all
    }

    /// Lets a function write its file to the end, and again with other numbers.
    fn look_closer(
        &self,
        runner: &mut Runner<'a>,
        path: &str,
        root: u64,
        args: &Args,
        roots: usize,
        (numbers, places): Numbers<'_>,
    ) -> Option<Lead> {
        let written = |runner: &Runner<'a>| {
            let all = runner.space.files().iter();
            let mut all = all.enumerate().filter(|(_, f)| f.written);
            all.find(|(_, f)| f.path.eq_ignore_ascii_case(path))
                .map(|(i, _)| i)
        };
        let files = |runner: &mut Runner<'a>, sought: &[Sought]| {
            if let Some(files) = &mut runner.space.files {
                files.seek(sought, false);
            }
        };
        files(runner, numbers);
        let outcome = self.call(runner, root, args, self.limits.long, None);
        files(runner, &[]);
        let own = runner.space.files.as_ref()?;
        let n = written(runner)?;
        let bytes = own.uses[n].bytes.clone();
        let mut lead = Lead {
            function: own.whole(n, &[])?,
            path: own.uses[n].path.clone(),
            bytes: own.uses[n].wrote,
            size: bytes.len() as u64,
            numbers: Vec::new(),
            cells: Vec::new(),
            on_disk: false,
            alike: 0.0,
            roots,
            changed: runner.space.changed_cells(),
            returned: outcome.end == End::Returned,
            began: (root, *args),
        };
        if let Some(there) = self.disk.read(&lead.path) {
            lead.on_disk = true;
            lead.alike = alike(&bytes, &there);
        }
        let met = own.met.clone();
        let mut leading: Vec<u64> = Vec::new();
        for sought in numbers {
            let ours = |m: &&Met| m.number == sought.number && m.value == sought.value;
            let cells: Vec<&Met> = met.iter().filter(ours).collect();
            // A place that changed with the screen needs no rare number.
            let (asked, rest): (Vec<&Met>, Vec<&Met>) =
                (cells.into_iter()).partition(|m| places.contains(&(m.number, m.at)));
            let some = (1..=MOST_CELLS).contains(&rest.len());
            let some = some && sought.value.abs() >= TELLING && outcome.end != End::Budget;
            let mut follow: Vec<Cell> = Vec::new();
            for cell in asked.into_iter().chain(rest.into_iter().filter(|_| some)) {
                let change = (
                    cell.at,
                    cell.held.size(),
                    cell.held.bits(other(sought.value)),
                );
                self.call(runner, root, args, self.limits.long, Some(change));
                let now = written(runner).map(|n| &runner.space.files()[n].bytes);
                if now.is_some_and(|now| *now != bytes) {
                    follow.push(cell.cell());
                }
            }
            if !follow.is_empty() && follow.len() <= FEW {
                lead.numbers.push(sought.number);
                leading.extend(follow.iter().map(|c| c.at));
                lead.cells.extend(follow);
            }
        }
        if !leading.is_empty() {
            files(runner, numbers);
            self.call(runner, root, args, self.limits.long, None);
            files(runner, &[]);
            let own = runner.space.files.as_ref()?;
            lead.function = own.whole(written(runner)?, &leading)?;
        }
        Some(lead)
    }

    /// Lets every function that reads the save do so to the end.
    fn readers(&self, tried: &[(u64, Tried)], save: &Lead, numbers: &[Sought]) -> Vec<Lead> {
        // The save as it is with other numbers, so that they show where they came from.
        let mut runner = self.runner();
        let mut marked: Vec<Sought> = Vec::new();
        let mut changes = Vec::new();
        if let Some(files) = &mut runner.space.files {
            files.seek(numbers, false);
        }
        let (root, args) = &save.began;
        self.call(&mut runner, *root, args, self.limits.long, None);
        let Some(files) = &mut runner.space.files else {
            return Vec::new();
        };
        for met in &files.met {
            if save.cells.contains(&met.cell()) {
                let value = met.value + 3.0;
                let mark = Sought {
                    number: met.number,
                    value,
                };
                if !marked.contains(&mark) {
                    marked.push(mark);
                }
                changes.push((met.at, met.held.size(), met.held.bits(value)));
            }
        }
        files.seek(&[], false);
        let outcome = runner.call_with(
            *root,
            args,
            self.limits.long,
            |space| {
                prepare(space);
                for (at, size, bits) in &changes {
                    space.write(*at, &bits.to_le_bytes()[..usize::from(*size)]);
                }
            },
            |_, _| {},
        );
        self.instructions
            .fetch_add(outcome.steps, Ordering::Relaxed);
        let is = |path: &str| path.eq_ignore_ascii_case(&save.path);
        let Some(bytes) = (runner.space.files().iter())
            .find(|f| f.written && is(&f.path))
            .map(|f| f.bytes.clone())
        else {
            return Vec::new();
        };

        let mut jobs: Vec<(u64, Args)> = Vec::new();
        for (f, t) in tried {
            // The first save of a game is on no disk yet.
            let read = t.seen.iter().any(|s| !s.written && is(&s.path));
            let read = read || t.missed.iter().any(|m| is(m));
            if read || t.asks {
                jobs.push((*f, t.args));
            }
        }
        jobs.truncate(MOST_READERS);
        let (marked, bytes, changes) = (&marked, &bytes, &changes);
        let found = in_parallel(
            jobs.len(),
            1,
            || {
                let mut runner = self.runner();
                if let Some(files) = &mut runner.space.files {
                    files.instead.push((save.path.clone(), bytes.clone()));
                    files.instead.push((MADE_UP.into(), bytes.clone()));
                    files.seek(marked, true);
                }
                runner
            },
            |runner, n| {
                let (root, args) = &jobs[n];
                let outcome = self.call(runner, *root, args, self.limits.long, None);
                let own = runner.space.files.as_ref()?;
                let read = own.uses.iter().enumerate().filter(|(_, f)| {
                    !f.written && f.read > 0 && (is(&f.path) || ends(&f.path, MADE_UP))
                });
                let (n, file) = read.max_by_key(|(_, f)| f.read)?;
                let mut taken: Vec<usize> = own.met.iter().map(|m| m.number).collect();
                taken.sort_unstable();
                taken.dedup();
                // The first place each number went to.
                let first = |n: &usize| own.met.iter().find(|m| m.number == *n).map(|m| m.at);
                let places: Vec<u64> = taken.iter().filter_map(first).collect();
                Some(Lead {
                    function: own.whole(n, &places)?,
                    path: save.path.clone(),
                    bytes: file.read,
                    size: file.bytes.len() as u64,
                    numbers: taken,
                    cells: (own.met.iter())
                        .filter(|m| changes.iter().any(|c| c.0 == m.at))
                        .map(Met::cell)
                        .collect(),
                    on_disk: save.on_disk,
                    alike: 0.0,
                    roots: 1,
                    changed: runner.space.changed_cells(),
                    returned: outcome.end == End::Returned,
                    began: (*root, *args),
                })
            },
        );
        let mut out: Vec<Lead> = Vec::new();
        for lead in found.into_iter().flatten() {
            match out.iter_mut().find(|l| l.function == lead.function) {
                Some(old) => {
                    let roots = old.roots + 1;
                    if lead.worth() > old.worth() {
                        *old = lead;
                    }
                    old.roots = roots;
                }
                None => out.push(lead),
            }
        }
        out.sort_by(|a, b| b.worth().total_cmp(&a.worth()));
        out
    }
}

impl Hunt<'_> {
    /// Functions that the code hands the path of the save, besides the one that saves.
    fn handed(&self, save: &Lead) -> Vec<u64> {
        let all: FastSet<u64> = self.world.functions.iter().map(|f| f.start).collect();
        let mut paths: FastMap<u64, bool> = FastMap::default();
        let mut out = Vec::new();
        for (function, given) in self.world.arguments_given(&all) {
            let mut given = given.iter().flatten().flatten();
            let is = given.any(|&at| {
                *paths.entry(at).or_insert_with(|| {
                    let text = self.world.path_at(at);
                    text.is_some_and(|t| t.len() > 4 && ends(&save.path, &t.replace('/', "\\")))
                })
            });
            if is && function != save.function && function != save.began.0 {
                out.push(function);
            }
        }
        out.sort_unstable();
        out
    }

    /// What the callers of `loader` call besides, when a few other places call it too: a world
    /// gets ready after a new game and on the way to another level as well.
    fn ready(code: &Code, loader: u64) -> Vec<Ready> {
        /// Helpers have many callers, and what belongs to one place only has one.
        const CALLERS: std::ops::RangeInclusive<usize> = 2..=8;
        const MOST: usize = 12;
        let count = |f: u64| code.callers.get(&f).map_or(0, Vec::len);
        let mut found: BTreeSet<u64> = BTreeSet::new();
        let parents = code.callers.get(&loader).map_or(&[][..], Vec::as_slice);
        for &parent in parents.iter().take(MOST) {
            for &f in code.callees.get(&parent).into_iter().flatten() {
                found.insert(f);
            }
        }
        found.remove(&loader);
        let mut out: Vec<Ready> = (found.into_iter())
            .map(|function| Ready {
                function,
                itself: false,
                callers: count(function),
            })
            .filter(|r| CALLERS.contains(&r.callers))
            // One that calls nothing is too small to make a world ready.
            .filter(|r| code.callees.get(&r.function).is_some_and(|c| c.len() > 1))
            .collect();
        let calls = |f: u64| code.callees.get(&f).map_or(0, Vec::len);
        out.sort_by_key(|r| (r.callers, std::cmp::Reverse(calls(r.function)), r.function));
        out.truncate(4);
        out.push(Ready {
            function: loader,
            itself: true,
            callers: count(loader),
        });
        out
    }
}

impl Tried {
    /// How much a run tells.
    fn worth(&self) -> (u64, usize, bool, bool) {
        let wrote = self
            .seen
            .iter()
            .filter(|s| s.written)
            .map(|s| s.bytes)
            .sum();
        (wrote, self.seen.len(), self.asks, self.returned)
    }
}

impl Lead {
    /// Whether it put a number back where the function that saves had taken it from.
    #[must_use]
    pub fn home(&self) -> bool {
        !self.cells.is_empty()
    }

    /// It was given a path that this search made up, so nothing tells what the game uses it for.
    #[must_use]
    pub fn made_up(&self) -> bool {
        ends(&self.path, MADE_UP)
    }

    /// How likely this is the save, or its loader.
    #[must_use]
    pub fn worth(&self) -> f64 {
        let part = self.bytes.min(self.size) as f64 / self.size.max(1) as f64;
        let made_up = self.made_up();
        self.numbers.len() as f64 * 10.0
            + f64::from(u8::from(self.home())) * 20.0
            + f64::from(u8::from(self.on_disk && !made_up)) * 2.0
            + self.alike * 2.0
            + f64::from(u8::from(speaks_of_saves(&self.path) && !made_up)) * 3.0
            + f64::from(u8::from(self.returned))
            + part
            + (1.0 + self.changed as f64).log2() * 0.1
    }
}

/// Whether a path has a word for saved games in it.
fn speaks_of_saves(path: &str) -> bool {
    let path = path.to_ascii_lowercase();
    path.rsplit('\\')
        .take(4)
        .any(|p| p.contains("sav") || p.contains("slot"))
        && !ends(&path, MADE_UP)
}

/// How much of `new` is also in `old`: pieces of 8 bytes that are there anywhere.
fn alike(new: &[u8], old: &[u8]) -> f64 {
    let pieces: BTreeSet<&[u8]> = old.windows(8).take(1 << 22).collect();
    let all = new.as_chunks::<8>().0.iter().take(1 << 16);
    let count = all.len().max(1) as f64;
    all.filter(|p| pieces.contains(&p.as_slice())).count() as f64 / count
}

const TEXT: usize = 8;
const WIDE_TEXT: usize = 9;
const OBJECT: usize = 10;
const WIDE_OBJECT: usize = 11;

/// Puts the made-up path into the memory for arguments, as each kind of text.
fn prepare(space: &mut super::Space<'_>) {
    let len = MADE_UP.len() as u64;
    let wide: Vec<u8> = MADE_UP.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let (text, wide_text) = (space.blank(TEXT), space.blank(WIDE_TEXT));
    space.write(text, MADE_UP.as_bytes());
    space.write(wide_text, &wide);
    // A text object of both common libraries: where the text is, then its length and room.
    for (object, text) in [(OBJECT, text), (WIDE_OBJECT, wide_text)] {
        let at = space.blank(object);
        for (i, word) in [text, len, len, len].into_iter().enumerate() {
            space.write(at + i as u64 * 8, &word.to_le_bytes());
        }
    }
}

/// Numbers for the arguments that nobody knows.
const NUMBERS: [u64; 4] = [1, 0, 0, 0];

fn filling(world: &World<'_>, k: usize, fill: usize) -> u64 {
    match fill {
        0 => NUMBERS[k],
        1 => super::space::blank_of(world, TEXT),
        2 => super::space::blank_of(world, OBJECT),
        3 => super::space::blank_of(world, WIDE_TEXT),
        4 => super::space::blank_of(world, WIDE_OBJECT),
        _ => super::space::blank_of(world, k),
    }
}

fn arguments(world: &World<'_>, start: &[Option<u64>; 4], fill: &[usize; 4]) -> Args {
    let mut args = Args::default();
    for k in 0..4 {
        args.whole[k] = start[k].unwrap_or_else(|| filling(world, k, fill[k]));
    }
    args
}

/// Whether a fault at an address made from `base` can come from this argument.
fn blames(world: &World<'_>, k: usize, fill: usize, base: u64) -> bool {
    let value = filling(world, k, fill);
    match fill {
        0 => base == value,
        // The text itself was used as an address.
        _ => base == value || !(0x1_0000..1 << 47).contains(&base),
    }
}

impl World<'_> {
    /// The text at `at`, in either kind of letters.
    fn path_at(&self, at: u64) -> Option<String> {
        let mut bytes = [0; 520];
        let len = (super::PAGE - at as usize % super::PAGE).min(bytes.len());
        if !self.read(at, &mut bytes[..len]) {
            return None;
        }
        let bytes = &bytes[..len];
        let plain = bytes
            .iter()
            .take_while(|b| (0x20..0x7F).contains(*b))
            .count();
        let wide = bytes.as_chunks::<2>().0.iter();
        let wide = wide.take_while(|b| b[1] == 0 && (0x20..0x7F).contains(&b[0]));
        let wide: String = wide.map(|b| char::from(b[0])).collect();
        let plain: String = bytes[..plain].iter().map(|&b| char::from(b)).collect();
        Some(if wide.len() > plain.len() {
            wide
        } else {
            plain
        })
    }

    /// What the program's code hands to each of `wanted`, for each direct call, as far as the
    /// code before it says.
    fn arguments_given(&self, wanted: &FastSet<u64>) -> FastMap<u64, Vec<[Option<u64>; 4]>> {
        const MOST: usize = 12;
        let parts = in_parallel(self.functions.len(), 64, Vec::new, |bytes, i| {
            let f = self.functions[i];
            let mut out: Vec<(u64, [Option<u64>; 4])> = Vec::new();
            bytes.clear();
            bytes.resize((f.end - f.start) as usize, 0);
            if !self.read(f.start, bytes) {
                return out;
            }
            let mut registers: [Option<u64>; 16] = [None; 16];
            for ins in Decoder::with_ip(64, bytes, f.start, DecoderOptions::NONE) {
                let near = ins.op_count() > 0 && ins.op0_kind() == OpKind::NearBranch64;
                match ins.flow_control() {
                    FlowControl::Call | FlowControl::UnconditionalBranch
                        if near && wanted.contains(&ins.near_branch_target()) =>
                    {
                        let given = [RCX, RDX, R8, R9].map(|r| registers[r]);
                        if given.iter().any(Option::is_some) {
                            out.push((ins.near_branch_target(), given));
                        }
                    }
                    _ => {}
                }
                self.follow(&ins, &mut registers);
            }
            out
        });
        let mut out: FastMap<u64, Vec<[Option<u64>; 4]>> = FastMap::default();
        for (to, given) in parts.into_iter().flatten() {
            let all = out.entry(to).or_default();
            if all.len() < MOST && !all.contains(&given) {
                all.push(given);
            }
        }
        for all in out.values_mut() {
            all.sort_by_key(|g| std::cmp::Reverse(g.iter().flatten().count()));
        }
        out
    }

    /// What an instruction leaves in the registers, as far as the frozen memory says.
    fn follow(&self, ins: &iced_x86::Instruction, registers: &mut [Option<u64>; 16]) {
        use iced_x86::Mnemonic;
        const VOLATILE: [usize; 7] = [0, 1, 2, 8, 9, 10, 11];
        if matches!(
            ins.flow_control(),
            FlowControl::Call | FlowControl::IndirectCall
        ) {
            for register in VOLATILE {
                registers[register] = None;
            }
            return;
        }
        if ins.op_count() == 0 || ins.op0_kind() != OpKind::Register {
            return;
        }
        let to = ins.op0_register();
        if !to.is_gpr() || matches!(ins.mnemonic(), Mnemonic::Cmp | Mnemonic::Test) {
            return;
        }
        let address = || {
            if ins.is_ip_rel_memory_operand() {
                return Some(ins.ip_rel_memory_address());
            }
            let base = ins.memory_base();
            (base.is_gpr64() && ins.memory_index() == Register::None)
                .then(|| registers[base.number()])
                .flatten()
                .map(|b| b.wrapping_add(ins.memory_displacement64()))
        };
        let full = to.size() >= 4;
        let value = match (ins.mnemonic(), ins.op1_kind()) {
            (Mnemonic::Lea, _) => address(),
            (Mnemonic::Mov, OpKind::Memory) if to.is_gpr64() => {
                address().and_then(|at| self.u64(at))
            }
            (Mnemonic::Mov, OpKind::Memory) if to.is_gpr32() => {
                address().and_then(|at| self.u32(at)).map(u64::from)
            }
            (Mnemonic::Mov, OpKind::Register) if ins.op1_register().is_gpr() => {
                registers[ins.op1_register().full_register().number()]
            }
            (Mnemonic::Mov, _) => ins.try_immediate(1).ok(),
            (Mnemonic::Xor, OpKind::Register) if ins.op1_register() == to => Some(0),
            _ => None,
        };
        registers[to.full_register().number()] = value.filter(|_| full);
    }
}
