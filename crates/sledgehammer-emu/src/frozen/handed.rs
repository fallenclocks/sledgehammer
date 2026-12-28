//! Which things the game's code hands from one function to the next, read from the code
//! without running it.
//!
//! A run only takes one way through a function, so most of what a function calls is never
//! seen in the frozen moment: nobody is insulted in it, and nobody dies. Here every call in
//! a function counts, whichever condition stands before it. What the function was given
//! itself, or loads from there, goes on to what it calls. And a function that hands what it
//! is given to one that is made for people is made for people as well.

use iced_x86::{
    Decoder, DecoderOptions, FlowControl, InstructionInfoFactory, InstructionInfoOptions, Mnemonic,
    OpAccess, OpKind, Register,
};

use super::run::Args;
use super::world::{Function, World};
use super::{in_parallel, FastMap};

/// Where a value comes from.
#[derive(Clone, Copy, PartialEq, Eq)]
enum From {
    /// An argument of the function, counted from 0.
    Own(u8),
    /// What stands at this offset of the thing in an argument.
    Field(u8, u32),
    /// This place in the program's data.
    Place(u64),
    /// What stands there.
    At(u64),
}

/// A call from one function to another.
struct Call {
    to: u32,
    arguments: [Option<From>; 4],
}

/// What the code of one function says.
struct Read {
    /// The arguments it uses.
    uses: [bool; 4],
    calls: Vec<Call>,
}

/// Things kept for one argument.
const KEPT: usize = 4;
/// Guesses that may lie between what is known and what is said, at most.
const FARTHEST: usize = 2;
/// Bytes of one function that are read.
const LONGEST: u64 = 1 << 16;
/// The registers of the four arguments, by number.
const PASSED: [usize; 4] = [1, 2, 8, 9];

/// What one function is given.
#[derive(Debug, Clone, Default)]
pub(super) struct Given {
    /// Things for each argument.
    pub(super) things: [Vec<u64>; 4],
    /// Guesses that lie behind each of them.
    pub(super) guesses: [u8; 4],
}

/// The things that each function is given, by its address.
pub(super) type Handed = FastMap<u64, Given>;

/// What sort of thing something is: the table of its class, or a number for the group it is
/// in, or 0 when nothing is known.
pub(super) type Sort<'a> = &'a (dyn Fn(u64) -> u64 + Sync);

/// Rounds of leaving out arguments that anything goes into, at most.
const CLEANINGS: usize = 8;

/// Things on their way through the code, by the number of guesses behind them.
struct Way<'r> {
    read: &'r [Read],
    given: Vec<Given>,
    open: Vec<Vec<usize>>,
    sorts: Vec<[u64; 4]>,
    sort: Sort<'r>,
    world: &'r World<'r>,
    /// Arguments that were given things of classes that have nothing to do with each other,
    /// as functions for texts and lists are. What goes in there says nothing.
    mixed: Vec<[bool; 4]>,
}

impl Way<'_> {
    /// Gives a thing to a function. What was found with fewer guesses is never mixed with
    /// what took more.
    fn give(&mut self, f: usize, k: usize, thing: u64, guesses: usize) {
        if guesses > FARTHEST || !self.read[f].uses[k] || self.mixed[f][k] {
            return;
        }
        let sort = (self.sort)(thing);
        if self.given[f].things[k].is_empty() {
            self.sorts[f][k] = sort;
        } else if usize::from(self.given[f].guesses[k]) == guesses
            && !are_related(self.world, sort, self.sorts[f][k])
        {
            self.mixed[f][k] = true;
            return;
        }
        let Given { things, guesses: g } = &mut self.given[f];
        let (things, before) = (&mut things[k], &mut g[k]);
        let fits = things.is_empty() || usize::from(*before) == guesses && things.len() < KEPT;
        if fits && !things.contains(&thing) {
            things.push(thing);
            *before = guesses as u8;
            self.open[guesses].push(f);
        }
    }
}

/// Whether two classes have a parent in common: their tables have some functions in common.
fn are_related(world: &World<'_>, one: u64, other: u64) -> bool {
    if one == other {
        return true;
    }
    let pairs = || world.virtual_table(one).zip(world.virtual_table(other));
    let same = pairs().filter(|(a, b)| a == b).count();
    same > 0 && same * 5 >= pairs().count()
}

/// Follows things through the code of the game. `known` are arguments that functions were
/// seen with or are known to be made for. `is_ours` says whether something is a thing of
/// interest: only those are followed from a function back to the ones that call it.
///
/// Handing on what a function was given is certain. A thing that is loaded from another one,
/// or a step back to the caller, is a guess: the thing could be of another class there.
pub(super) fn handed(
    world: &World<'_>,
    known: &[(u64, Args)],
    is_ours: &(dyn Fn(u64) -> bool + Sync),
    sort: Sort<'_>,
) -> Handed {
    let functions = &world.functions;
    let read = in_parallel(
        functions.len(),
        32,
        InstructionInfoFactory::new,
        |factory, i| read(world, functions[i], factory),
    );
    let mut mixed = vec![[false; 4]; functions.len()];
    for _ in 0..CLEANINGS {
        let before = mixed.clone();
        let way = follow(world, &read, known, is_ours, sort, mixed);
        mixed = way.mixed;
        if mixed == before {
            return (functions.iter().zip(way.given))
                .filter(|(_, given)| given.things.iter().any(|t| !t.is_empty()))
                .map(|(f, given)| (f.start, given))
                .collect();
        }
    }
    let way = follow(world, &read, known, is_ours, sort, mixed);
    let mixed = way.mixed;
    (functions.iter().zip(way.given).zip(mixed))
        .map(|((f, mut given), mixed)| {
            for (things, _) in given
                .things
                .iter_mut()
                .zip(mixed)
                .filter(|(_, mixed)| *mixed)
            {
                things.clear();
            }
            (f.start, given)
        })
        .filter(|(_, given)| given.things.iter().any(|t| !t.is_empty()))
        .collect()
}

/// Follows things once, past the arguments that are `mixed`.
fn follow<'r>(
    world: &'r World<'r>,
    read: &'r [Read],
    known: &[(u64, Args)],
    is_ours: &(dyn Fn(u64) -> bool + Sync),
    sort: Sort<'r>,
    mixed: Vec<[bool; 4]>,
) -> Way<'r> {
    let functions = &world.functions;
    let place = |address: u64| functions.binary_search_by_key(&address, |f| f.start).ok();
    let mut way = Way {
        read,
        given: vec![Given::default(); functions.len()],
        open: vec![Vec::new(); FARTHEST + 1],
        sorts: vec![[0; 4]; functions.len()],
        sort,
        world,
        mixed,
    };
    let is_thing = |at: u64| at.is_multiple_of(8) && world.is_own_data(at);
    for (function, args) in known {
        let Some(f) = place(*function) else { continue };
        for (k, &at) in args.whole.iter().enumerate() {
            if is_thing(at) {
                way.give(f, k, at, 0);
            }
        }
    }
    for guesses in 0..=FARTHEST {
        // Down to what is called.
        while let Some(f) = way.open[guesses].pop() {
            for call in &read[f].calls {
                for (k, from) in call.arguments.iter().enumerate() {
                    let (own, offset) = match *from {
                        Some(From::Own(own)) => (usize::from(own), None),
                        Some(From::Field(own, offset)) => (usize::from(own), Some(offset)),
                        _ => continue,
                    };
                    if usize::from(way.given[f].guesses[own]) != guesses {
                        continue;
                    }
                    for thing in way.given[f].things[own].clone() {
                        let to = call.to as usize;
                        match offset {
                            None => way.give(to, k, thing, guesses),
                            Some(offset) => {
                                let inner = world.u64(thing + u64::from(offset));
                                if let Some(inner) = inner.filter(|&at| is_thing(at)) {
                                    way.give(to, k, inner, guesses + 1);
                                }
                            }
                        }
                    }
                }
            }
        }
        // What stands in the program's data needs nothing else to be known.
        if guesses == 0 {
            for call in read.iter().flat_map(|r| &r.calls) {
                for (k, from) in call.arguments.iter().enumerate() {
                    let thing = match *from {
                        // A text or a table of the program.
                        Some(From::Place(at)) if !world.is_global(at) => {
                            way.mixed[call.to as usize][k] = true;
                            None
                        }
                        Some(From::Place(at)) => Some(at),
                        Some(From::At(at)) => world.u64(at),
                        _ => None,
                    };
                    if let Some(thing) = thing.filter(|&at| is_thing(at)) {
                        way.give(call.to as usize, k, thing, 1);
                    }
                }
            }
        }
        // Up to those that call and were given nothing yet.
        let mut up: Vec<(usize, usize, u64)> = Vec::new();
        for (f, read) in read.iter().enumerate() {
            for call in &read.calls {
                for (k, from) in call.arguments.iter().enumerate() {
                    let Some(From::Own(own)) = *from else {
                        continue;
                    };
                    let own = usize::from(own);
                    if way.given[f].things[own].is_empty() {
                        let to = call.to as usize;
                        if way.mixed[to][k] {
                            continue;
                        }
                        let given = &way.given[to].things[k];
                        up.extend(
                            given
                                .iter()
                                .filter(|&&at| is_ours(at))
                                .map(|&at| (f, own, at)),
                        );
                    }
                }
            }
        }
        for (f, k, thing) in up {
            way.give(f, k, thing, guesses + 1);
        }
    }
    way
}

/// Reads one function from start to end, as if no jump were taken.
fn read(world: &World<'_>, function: Function, factory: &mut InstructionInfoFactory) -> Read {
    let mut out = Read {
        uses: [false; 4],
        calls: Vec::new(),
    };
    let mut bytes = vec![0; (function.end - function.start).min(LONGEST) as usize];
    if !world.read(function.start, &mut bytes) {
        return out;
    }
    let mut registers: [Option<From>; 16] = [None; 16];
    let mut fresh = [false; 16];
    for (k, &register) in PASSED.iter().enumerate() {
        registers[register] = Some(From::Own(k as u8));
        fresh[register] = true;
    }
    for ins in Decoder::with_ip(64, &bytes, function.start, DecoderOptions::NONE) {
        let info = factory.info_options(&ins, InstructionInfoOptions::NO_MEMORY_USAGE);
        for used in info.used_registers() {
            let register = used.register().full_register();
            if !register.is_gpr64() {
                continue;
            }
            let n = register.number();
            let reads = !matches!(used.access(), OpAccess::Write | OpAccess::CondWrite);
            // Pushing a register only keeps it.
            if fresh[n] && reads && ins.mnemonic() != Mnemonic::Push {
                if let Some(k) = PASSED.iter().position(|&r| r == n) {
                    out.uses[k] = true;
                }
            }
            if !matches!(used.access(), OpAccess::Read | OpAccess::CondRead) {
                fresh[n] = false;
            }
        }
        let flow = ins.flow_control();
        let is_call = matches!(flow, FlowControl::Call | FlowControl::IndirectCall);
        let target = ins.near_branch_target();
        let calls = flow == FlowControl::Call
            || flow == FlowControl::UnconditionalBranch && target != function.start;
        if calls && world.is_function(target) {
            let to = world.functions.partition_point(|f| f.start < target);
            let arguments = PASSED.map(|r| registers[r]);
            // What nobody has touched yet goes on to a function that may use it.
            for k in 0..4 {
                out.uses[k] |= fresh[PASSED[k]] && arguments[k] == Some(From::Own(k as u8));
            }
            out.calls.push(Call {
                to: to as u32,
                arguments,
            });
        }
        if is_call {
            for register in [0, 1, 2, 8, 9, 10, 11] {
                registers[register] = None;
                fresh[register] = false;
            }
            continue;
        }
        if ins.op_count() == 0
            || ins.op0_kind() != OpKind::Register
            || matches!(
                ins.mnemonic(),
                Mnemonic::Cmp | Mnemonic::Test | Mnemonic::Push
            )
        {
            continue;
        }
        let to = ins.op0_register();
        if !to.is_gpr() {
            continue;
        }
        let memory = || {
            if ins.is_ip_rel_memory_operand() {
                return Some(From::Place(ins.ip_rel_memory_address()));
            }
            let base = ins.memory_base();
            if !base.is_gpr64() || ins.memory_index() != Register::None {
                return None;
            }
            match registers[base.number()]? {
                From::Own(k) => {
                    let offset = u32::try_from(ins.memory_displacement64()).ok()?;
                    Some(From::Field(k, offset))
                }
                From::Place(at) => Some(From::Place(at.wrapping_add(ins.memory_displacement64()))),
                _ => None,
            }
        };
        let value = match (ins.mnemonic(), ins.op1_kind()) {
            (Mnemonic::Lea, _) => match memory() {
                Some(From::Field(k, 0)) => Some(From::Own(k)),
                Some(From::Place(at)) => Some(From::Place(at)),
                _ => None,
            },
            (Mnemonic::Mov, OpKind::Memory) => match memory() {
                Some(From::Place(at)) => Some(From::At(at)),
                field => field,
            },
            (Mnemonic::Mov, OpKind::Register) if ins.op1_register().is_gpr64() => {
                registers[ins.op1_register().number()]
            }
            _ => None,
        };
        registers[to.full_register().number()] = value.filter(|_| to.is_gpr64());
    }
    out
}
