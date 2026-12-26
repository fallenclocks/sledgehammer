//! What every function does with the values it gets: which memory it reads and writes behind
//! which pointer, what it hands to which call, what it stores where, and what it returns.
//!
//! Each function is walked along its control flow with symbolic values, "the first argument",
//! "eight bytes at offset 0x18 behind the first argument", until nothing changes. Where two
//! paths bring different values to one place the value becomes unknown, unless one is null or
//! both walk the same array.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::hash::Hash;
use std::sync::atomic::{AtomicUsize, Ordering};

use iced_x86::{
    ConditionCode, Decoder, DecoderOptions, FlowControl, Instruction, InstructionInfoFactory,
    MemorySize, Mnemonic, OpAccess, OpKind, Register,
};

use super::program::{Function, Program};

/// Position of a value in [`Facts::values`].
pub(crate) type Node = u32;

/// A value and what is added to it.
pub(crate) type Place = (Node, i64);

/// Instructions of one function that are read.
const MAX_INSTRUCTIONS: usize = 60_000;
/// Longest jump table.
const MAX_CASES: i64 = 2048;
/// Loads behind each other before a value counts as unknown.
const MAX_DEPTH: u32 = 6;
/// Smaller numbers than this are no hash of a text.
const SMALLEST_HASH: u64 = 1 << 24;
/// Functions that a worker takes at once.
const BATCH: usize = 64;

/// Where a value comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Value {
    /// One of the first four arguments.
    Argument(u8),
    /// The result of a call, by its position in [`Facts::calls`].
    Result(u32),
    /// A number or an address inside the program.
    Constant(i64),
    /// An address in the function's own frame.
    Stack(i64),
    /// `width` bytes read at `offset` behind another value.
    Load { base: Node, offset: i64, width: u8 },
    /// An element of an array of elements `stride` bytes long (0: unknown) that starts at
    /// `offset` behind another value.
    Element {
        base: Node,
        stride: u32,
        offset: i64,
    },
}

/// What kind of value an access moves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Kind {
    Whole,
    Decimal,
    /// Several values at once.
    Block,
}

/// Whether an access reads, writes, or does both.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Use {
    Read,
    Write,
    Both,
}

/// One instruction that reads or writes memory behind a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Access {
    pub value: Node,
    pub offset: i64,
    pub width: u8,
    pub kind: Kind,
    pub direction: Use,
    pub at: u32,
    /// Length of the instruction.
    pub length: u8,
}

/// A pointer or number stored behind a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Store {
    pub at: u32,
    pub to: Place,
    pub width: u8,
    pub what: Place,
}

/// What a call goes to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Target {
    /// A known address.
    Direct(u32),
    /// Entry `slot` (in bytes) of the class table that the object at `object` points to.
    Virtual {
        object: Place,
        slot: i64,
    },
    /// Whatever a pointer in memory leads to.
    Pointer,
    Unknown,
}

/// Arguments of a call that are followed: four in registers and the next ones on the stack.
pub(crate) const FOLLOWED: usize = 10;
/// An argument that is not known.
const NOT_KNOWN: u16 = u16::MAX;

/// One call, or a jump that ends the function.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Call {
    pub at: u32,
    pub target: Target,
    /// Offset of the pointer that the call goes through, in a class table or any other place.
    pub slot: Option<i64>,
    /// Positions in [`Facts::places`].
    arguments: [u16; FOLLOWED],
    /// The call takes the place of the return.
    pub last: bool,
}

/// All of this for one function.
#[derive(Debug, Clone, Default)]
pub(crate) struct Facts {
    pub start: u32,
    /// Instructions read.
    pub size: u32,
    /// A value stands behind the ones it is made from.
    pub values: Vec<Value>,
    /// Sorted. Empty unless [`collect`] was asked for them.
    pub accesses: Vec<Access>,
    /// Sorted by address.
    pub stores: Vec<Store>,
    /// Numbers of four bytes stored behind the result of a call: where, and the number. Sorted.
    pub numbers: Vec<(Place, u32)>,
    /// By address.
    pub calls: Vec<Call>,
    /// What calls hand over, each once.
    places: Vec<Place>,
    /// The values returned, `None` for one that is unknown.
    pub returns: Vec<Option<Place>>,
    /// Addresses in the program and large numbers that an instruction takes up, with the
    /// address of the instruction, sorted.
    pub taken: Vec<(u32, i64)>,
}

impl Facts {
    /// The value is argument `n`, unchanged.
    pub fn is_argument(&self, place: Option<Place>, n: u8) -> bool {
        place.is_some_and(|(v, o)| o == 0 && self.values[v as usize] == Value::Argument(n))
    }

    /// The arguments of a call that stand in registers.
    pub fn arguments(&self, call: &Call) -> [Option<Place>; 4] {
        std::array::from_fn(|n| self.argument(call, n))
    }

    /// Argument `n` of a call.
    pub fn argument(&self, call: &Call, n: usize) -> Option<Place> {
        self.places.get(usize::from(call.arguments[n])).copied()
    }

    /// The number that a place stands for.
    pub fn constant(&self, place: Option<Place>) -> Option<i64> {
        let (node, offset) = place?;
        match self.values[node as usize] {
            Value::Constant(n) => Some(n.wrapping_add(offset)),
            _ => None,
        }
    }
}

/// The facts of every function, in the order of [`Program::functions`]. `accesses` asks for
/// every instruction that reads or writes memory behind a value, too.
pub(crate) fn collect(program: &Program<'_>, accesses: bool) -> Vec<Facts> {
    let next = AtomicUsize::new(0);
    let total = program.functions.len();
    let work = || {
        let mut walker = Walker::new(program, accesses);
        let mut done = Vec::new();
        loop {
            let from = next.fetch_add(BATCH, Ordering::Relaxed);
            if from >= total {
                return done;
            }
            let batch = &program.functions[from..(from + BATCH).min(total)];
            done.push((from, batch.iter().map(|f| walker.function(f)).collect()));
        }
    };
    let workers = std::thread::available_parallelism().map_or(1, usize::from);
    let mut parts: Vec<(usize, Vec<Facts>)> = std::thread::scope(|scope| {
        let workers: Vec<_> = (0..workers).map(|_| scope.spawn(work)).collect();
        workers
            .into_iter()
            .flat_map(|w| {
                w.join()
                    .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
            })
            .collect()
    });
    parts.sort_unstable_by_key(|p| p.0);
    parts.into_iter().flat_map(|p| p.1).collect()
}

/// Position of a term in [`Terms`].
type Term = u32;

/// A value while a function is walked. Offsets are kept apart from what they are added to, so
/// that two ways to the same place give the same term.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Expr {
    Unknown(u32),
    /// What a call leaves in the register for decimal results.
    Decimal(u32),
    Constant(i64),
    Argument(u8),
    Stack(i64),
    Load(Term, i64, u8),
    Offset(Term, i64),
    Element(Term, u32),
    Result(u32),
}

#[derive(Default)]
struct Terms {
    list: Vec<Expr>,
    index: HashMap<Expr, Term>,
    unknown: u32,
}

impl Terms {
    fn clear(&mut self) {
        self.list.clear();
        self.index.clear();
        self.unknown = 0;
    }

    fn get(&self, t: Term) -> Expr {
        self.list[t as usize]
    }

    fn make(&mut self, e: Expr) -> Term {
        *self.index.entry(e).or_insert_with(|| {
            self.list.push(e);
            self.list.len() as Term - 1
        })
    }

    fn unknown(&mut self) -> Term {
        self.unknown += 1;
        self.make(Expr::Unknown(self.unknown))
    }

    /// `base + offset`.
    fn offset(&mut self, base: Term, offset: i64) -> Term {
        if offset == 0 {
            return base;
        }
        match self.get(base) {
            Expr::Constant(c) => self.make(Expr::Constant(c.wrapping_add(offset))),
            Expr::Stack(s) => self.make(Expr::Stack(s.wrapping_add(offset))),
            Expr::Offset(inner, o) => match o.wrapping_add(offset) {
                0 => inner,
                sum => self.make(Expr::Offset(inner, sum)),
            },
            Expr::Unknown(_) => base,
            _ => self.make(Expr::Offset(base, offset)),
        }
    }

    fn split(&self, t: Term) -> (Term, i64) {
        match self.get(t) {
            Expr::Offset(base, o) => (base, o),
            _ => (t, 0),
        }
    }

    fn depth(&self, t: Term) -> u32 {
        let (mut t, mut depth) = (t, 0);
        while let Expr::Load(b, _, _) | Expr::Offset(b, _) | Expr::Element(b, _) = self.get(t) {
            depth += 1;
            if depth > 2 * MAX_DEPTH {
                break;
            }
            t = b;
        }
        depth
    }

    /// The value can be a pointer to an object.
    fn is_pointer(&self, t: Term) -> bool {
        let (base, _) = self.split(t);
        matches!(
            self.get(base),
            Expr::Load(_, _, 8) | Expr::Argument(_) | Expr::Result(_) | Expr::Element(_, _)
        )
    }

    /// The one value that stands for both, where two paths meet.
    fn join(&mut self, x: Term, y: Term) -> Option<Term> {
        if x == y {
            return Some(x);
        }
        let (ex, ey) = (self.get(x), self.get(y));
        if matches!(ex, Expr::Unknown(_)) || matches!(ey, Expr::Unknown(_)) {
            return None;
        }
        if ex == Expr::Constant(0) && self.is_pointer(y) {
            return Some(y);
        }
        if ey == Expr::Constant(0) && self.is_pointer(x) {
            return Some(x);
        }
        if !self.is_pointer(x) || !self.is_pointer(y) {
            return None;
        }
        let ((bx, ox), (by, oy)) = (self.split(x), self.split(y));
        if bx == by {
            if matches!(self.get(bx), Expr::Element(_, _)) {
                return Some(if ox.abs() < oy.abs() { x } else { y });
            }
            // A loop that steps from one element to the next.
            let first = self.offset(bx, ox.min(oy));
            let stride = ox.wrapping_sub(oy).unsigned_abs() as u32;
            return Some(self.make(Expr::Element(first, stride)));
        }
        match (self.get(bx), self.get(by)) {
            (Expr::Element(b, _), _) if b == y || b == by => Some(x),
            (_, Expr::Element(b, _)) if b == x || b == bx => Some(y),
            _ => None,
        }
    }
}

/// Number of a general register, 0 to 15.
fn general(r: Register) -> Option<usize> {
    let full = r.full_register();
    full.is_gpr().then(|| full.number())
}

/// Number of a vector register, 0 to 15.
fn vector(r: Register) -> Option<usize> {
    let full = r.full_register();
    (full.is_vector_register() && full.number() < 16).then(|| full.number())
}

const RAX: usize = 0;
const RSP: usize = 4;
/// `rcx`, `rdx`, `r8` and `r9`.
const ARGUMENTS: [usize; 4] = [1, 2, 8, 9];
/// Registers that a call may change, besides `rax`.
const LOST: [usize; 6] = [1, 2, 8, 9, 10, 11];

/// Registers and stack at one point of a function.
#[derive(Clone)]
struct State {
    general: [Term; 16],
    vector: [Term; 16],
    /// By offset from the stack pointer at entry: the value and its width.
    stack: BTreeMap<i64, (Term, u8)>,
}

/// The function takes as much of the stack as a register says, which the call before this
/// instruction has left in place.
fn takes_stack(i: &Instruction) -> bool {
    i.mnemonic() == Mnemonic::Sub
        && i.op0_register() == Register::RSP
        && i.op_kind(1) == OpKind::Register
        && i.op1_register() == Register::RAX
}

#[derive(Default)]
struct Block {
    code: Vec<Instruction>,
    next: Vec<i64>,
}

/// Places that have already met a second value, so that a loop comes to an end.
#[derive(Default)]
struct Meetings {
    registers: HashMap<(i64, u8), (Option<Term>, u8)>,
    stack: HashMap<(i64, i64), u8>,
}

/// What a walk writes down in its last pass.
#[derive(Default)]
struct Notes {
    values: Vec<Value>,
    index: HashMap<Term, Node>,
    accesses: Vec<Access>,
    stores: Vec<Store>,
    numbers: Vec<(Place, u32)>,
    calls: BTreeMap<u32, Call>,
    places: Vec<Place>,
    known_places: HashMap<Place, u16>,
    taken: Vec<(u32, i64)>,
    returns: BTreeSet<Option<Place>>,
}

impl Notes {
    fn node(&mut self, terms: &Terms, t: Term) -> Option<Node> {
        if let Some(&node) = self.index.get(&t) {
            return Some(node);
        }
        let value = match terms.get(t) {
            Expr::Argument(n) => Value::Argument(n),
            Expr::Result(at) => Value::Result(at),
            Expr::Constant(c) => Value::Constant(c),
            Expr::Stack(s) => Value::Stack(s),
            Expr::Load(b, offset, width) => Value::Load {
                base: self.node(terms, b)?,
                offset,
                width,
            },
            Expr::Element(b, stride) => {
                let (b, offset) = terms.split(b);
                Value::Element {
                    base: self.node(terms, b)?,
                    stride,
                    offset,
                }
            }
            Expr::Unknown(_) | Expr::Decimal(_) | Expr::Offset(_, _) => return None,
        };
        self.values.push(value);
        let node = self.values.len() as Node - 1;
        self.index.insert(t, node);
        Some(node)
    }

    fn place(&mut self, terms: &Terms, t: Term) -> Option<Place> {
        let (base, offset) = terms.split(t);
        Some((self.node(terms, base)?, offset))
    }

    /// The number of a value that a call hands over.
    fn handed(&mut self, terms: &Terms, t: Term) -> u16 {
        let Some(place) = self.place(terms, t) else {
            return NOT_KNOWN;
        };
        if let Some(&known) = self.known_places.get(&place) {
            return known;
        }
        let new = u16::try_from(self.places.len()).unwrap_or(NOT_KNOWN);
        if new != NOT_KNOWN {
            self.places.push(place);
            self.known_places.insert(place, new);
        }
        new
    }

    fn returns(&mut self, terms: &Terms, t: Term) {
        if let Some(place) = self.place(terms, t) {
            self.returns.insert(Some(place));
        } else if matches!(terms.get(t), Expr::Unknown(_) | Expr::Decimal(_)) {
            self.returns.insert(None);
        }
    }
}

struct Walker<'p, 'a> {
    program: &'p Program<'a>,
    terms: Terms,
    info: InstructionInfoFactory,
    ranges: Vec<(u32, u32)>,
    accesses: bool,
}

impl<'p, 'a> Walker<'p, 'a> {
    fn new(program: &'p Program<'a>, accesses: bool) -> Self {
        Walker {
            accesses,
            program,
            terms: Terms::default(),
            info: InstructionInfoFactory::new(),
            ranges: Vec::new(),
        }
    }

    fn holds(&self, rva: i64) -> bool {
        self.ranges
            .iter()
            .any(|r| rva >= i64::from(r.0) && rva < i64::from(r.1))
    }

    fn decode(&self, rva: i64) -> Option<Instruction> {
        let rva = u32::try_from(rva).ok()?;
        let bytes = self.program.bytes(rva, rva.saturating_add(16));
        let insn = Decoder::with_ip(64, bytes, u64::from(rva), DecoderOptions::NONE).decode();
        (!insn.is_invalid()).then_some(insn)
    }

    /// Targets of the jump table that the indirect jump at `at` reads.
    fn cases(&self, seen: &BTreeMap<i64, Instruction>, at: i64) -> Vec<i64> {
        let table = seen.range(at - 90..at).rev().map(|x| x.1).find(|i| {
            i.op_count() == 2
                && i.op_kind(1) == OpKind::Memory
                && i.memory_index_scale() == 4
                && i.memory_index() != Register::None
                && i.memory_displacement64() > 0x1000
        });
        let Some(table) = table.map(|i| i.memory_displacement64() as i64) else {
            return Vec::new();
        };
        let mut targets: Vec<i64> = (0..MAX_CASES)
            .map(|n| self.program.read_u32(table + 4 * n).map_or(-1, i64::from))
            .take_while(|&t| self.holds(t))
            .collect();
        targets.sort_unstable();
        targets.dedup();
        targets
    }

    /// The function cut into blocks, by their first instruction, and its number of
    /// instructions.
    fn blocks(&self, start: i64) -> (HashMap<i64, Block>, usize) {
        let mut heads = BTreeSet::from([start]);
        let mut work = vec![start];
        let mut seen: BTreeMap<i64, Instruction> = BTreeMap::new();
        let mut switches: HashMap<i64, Vec<i64>> = HashMap::new();
        while let Some(mut at) = work.pop() {
            while !seen.contains_key(&at) && self.holds(at) && seen.len() <= MAX_INSTRUCTIONS {
                let Some(insn) = self.decode(at) else { break };
                seen.insert(at, insn);
                let next = insn.next_ip() as i64;
                let target = insn.near_branch64() as i64;
                match insn.flow_control() {
                    FlowControl::ConditionalBranch => {
                        if self.holds(target) {
                            heads.insert(target);
                            work.push(target);
                        }
                        heads.insert(next);
                    }
                    FlowControl::UnconditionalBranch => {
                        if self.holds(target) {
                            heads.insert(target);
                            work.push(target);
                        }
                        break;
                    }
                    FlowControl::IndirectBranch => {
                        if insn.op_kind(0) == OpKind::Register {
                            let cases = self.cases(&seen, at);
                            for &case in &cases {
                                if heads.insert(case) || !seen.contains_key(&case) {
                                    work.push(case);
                                }
                            }
                            if !cases.is_empty() {
                                switches.insert(at, cases);
                            }
                        }
                        break;
                    }
                    FlowControl::Return | FlowControl::Exception | FlowControl::Interrupt => break,
                    _ => {}
                }
                at = next;
            }
        }
        let mut blocks = HashMap::new();
        for &head in &heads {
            if !seen.contains_key(&head) {
                continue;
            }
            let mut block = Block::default();
            let mut at = head;
            while let Some(&insn) = seen.get(&at) {
                block.code.push(insn);
                let here = at;
                at = insn.next_ip() as i64;
                match insn.flow_control() {
                    FlowControl::ConditionalBranch => {
                        block.next.extend([insn.near_branch64() as i64, at]);
                        break;
                    }
                    FlowControl::UnconditionalBranch => {
                        block.next.push(insn.near_branch64() as i64);
                        break;
                    }
                    FlowControl::IndirectBranch => {
                        block
                            .next
                            .extend(switches.get(&here).into_iter().flatten().copied());
                        break;
                    }
                    FlowControl::Return | FlowControl::Exception | FlowControl::Interrupt => break,
                    _ => {}
                }
                if heads.contains(&at) {
                    block.next.push(at);
                    break;
                }
            }
            blocks.insert(head, block);
        }
        (blocks, seen.len())
    }

    fn function(&mut self, function: &Function) -> Facts {
        // Random bytes say nothing. The function still stands in its class tables.
        self.ranges = self.program.readable(function);
        let within = |r: &(u32, u32)| (r.0..r.1).contains(&function.start);
        if !self.ranges.iter().any(within) {
            return Facts {
                start: function.start,
                ..Facts::default()
            };
        }
        self.terms.clear();
        let start = i64::from(function.start);
        let (blocks, size) = self.blocks(start);
        let mut facts = Facts {
            start: function.start,
            size: size as u32,
            ..Facts::default()
        };
        if blocks.is_empty() {
            return facts;
        }
        let order = order(&blocks, start);
        let place: HashMap<i64, usize> = order.iter().enumerate().map(|(n, &b)| (b, n)).collect();
        let mut first = State {
            general: std::array::from_fn(|_| self.terms.unknown()),
            vector: std::array::from_fn(|_| self.terms.unknown()),
            stack: BTreeMap::new(),
        };
        for (n, register) in ARGUMENTS.into_iter().enumerate() {
            first.general[register] = self.terms.make(Expr::Argument(n as u8));
        }
        first.general[RSP] = self.terms.make(Expr::Stack(0));

        let mut entry: HashMap<i64, State> = HashMap::from([(start, first)]);
        let mut meetings = Meetings::default();
        let mut work = BTreeSet::from([0]);
        let mut steps = 8 * order.len() + 20;
        while let Some(at) = work.pop_first() {
            if steps == 0 {
                break;
            }
            steps -= 1;
            let Some(mut state) = entry.get(&order[at]).cloned() else {
                continue;
            };
            let block = &blocks[&order[at]];
            self.run(&mut state, block, None);
            for next in block.next.iter().filter(|n| blocks.contains_key(n)) {
                let changed = match entry.get_mut(next) {
                    Some(known) => self.merge(known, &state, *next, &mut meetings),
                    None => {
                        entry.insert(*next, state.clone());
                        true
                    }
                };
                if let (true, Some(&n)) = (changed, place.get(next)) {
                    work.insert(n);
                }
            }
        }

        let mut notes = Notes::default();
        for head in &order {
            if let Some(mut state) = entry.remove(head) {
                self.run(&mut state, &blocks[head], Some(&mut notes));
            }
        }
        facts.calls = notes.calls.into_values().collect();
        facts.values = notes.values;
        for value in &mut facts.values {
            if let Value::Result(at) = value {
                let call = facts.calls.binary_search_by_key(at, |c| c.at);
                *at = call.map_or(u32::MAX, |n| n as u32);
            }
        }
        facts.places = notes.places;
        facts.taken = notes.taken;
        facts.taken.sort_unstable();
        facts.taken.dedup();
        facts.accesses = notes.accesses;
        facts.accesses.sort_unstable();
        facts.accesses.dedup();
        facts.stores = notes.stores;
        facts.stores.sort_unstable();
        facts.stores.dedup();
        facts.numbers = notes.numbers;
        facts.numbers.sort_unstable();
        facts.numbers.dedup();
        facts.returns = notes.returns.into_iter().collect();
        facts
    }

    /// The address that the memory operand of an instruction stands for.
    fn address(&mut self, state: &State, i: &Instruction) -> Term {
        let terms = &mut self.terms;
        if i.is_ip_rel_memory_operand() {
            return terms.make(Expr::Constant(i.ip_rel_memory_address() as i64));
        }
        // Gather and scatter instructions take a whole vector of indexes.
        let many = i.memory_index().is_vector_register();
        if many || matches!(i.memory_segment(), Register::GS | Register::FS) {
            return terms.unknown();
        }
        let displacement = i.memory_displacement64() as i64;
        let mut base = match general(i.memory_base()) {
            Some(r) => state.general[r],
            None => {
                let image = self.program.image.image_base() as i64;
                terms.make(Expr::Constant(image.wrapping_neg()))
            }
        };
        let Some(index) = general(i.memory_index()).map(|r| state.general[r]) else {
            return terms.offset(base, displacement);
        };
        let scale = i.memory_index_scale();
        if let Expr::Constant(c) = terms.get(index) {
            base = terms.offset(base, c.wrapping_mul(i64::from(scale)));
            return terms.offset(base, displacement);
        }
        if let (1, Expr::Constant(c)) = (scale, terms.get(base)) {
            let table = c.wrapping_add(displacement);
            if c >= 0 && self.program.inside(table) {
                let table = terms.make(Expr::Constant(table));
                return terms.make(Expr::Element(table, 1));
            }
            base = terms.offset(index, c);
            return terms.offset(base, displacement);
        }
        if scale == 1 && !terms.is_pointer(base) && terms.is_pointer(index) {
            base = index;
        }
        let (array, start) = terms.split(base);
        let element = match terms.get(array) {
            Expr::Constant(c) => {
                let table = terms.make(Expr::Constant(c.wrapping_add(displacement)));
                return terms.make(Expr::Element(table, scale));
            }
            Expr::Unknown(_) => return terms.unknown(),
            Expr::Element(_, _) => array,
            _ => {
                let first = terms.offset(array, start);
                terms.make(Expr::Element(first, scale))
            }
        };
        terms.offset(element, displacement)
    }

    /// What stands at an address.
    fn load(&mut self, state: &State, address: Term, width: u8) -> Term {
        let terms = &mut self.terms;
        match terms.get(address) {
            Expr::Stack(o) => {
                return match state.stack.get(&o) {
                    Some(&(value, stored)) if stored >= width => value,
                    _ => terms.make(Expr::Load(address, 0, width)),
                };
            }
            Expr::Constant(c) if width == 8 && self.program.is_constant(c) => {
                let target = self.program.read_u64(c).map(|v| self.program.pointed(v));
                if let Some(target) = target.filter(|&t| t > 0 && self.program.inside(t)) {
                    return terms.make(Expr::Constant(target));
                }
            }
            Expr::Unknown(_) => return terms.unknown(),
            _ => {}
        }
        let (base, offset) = terms.split(address);
        if terms.depth(base) > MAX_DEPTH {
            return terms.unknown();
        }
        terms.make(Expr::Load(base, offset, width))
    }

    fn operand(
        &mut self,
        state: &State,
        i: &Instruction,
        n: u32,
        memory: Option<Term>,
        width: u8,
    ) -> Term {
        match i.op_kind(n) {
            OpKind::Register => {
                let r = i.op_register(n);
                if let Some(g) = general(r) {
                    if r.size() >= 4 {
                        return state.general[g];
                    }
                } else if let Some(x) = vector(r) {
                    return state.vector[x];
                }
                self.terms.unknown()
            }
            OpKind::Memory => match memory {
                Some(address) => self.load(state, address, width),
                None => self.terms.unknown(),
            },
            OpKind::NearBranch64 => self.terms.make(Expr::Constant(i.near_branch64() as i64)),
            _ => match i.try_immediate(n) {
                Ok(number) => self.terms.make(Expr::Constant(number as i64)),
                Err(_) => self.terms.unknown(),
            },
        }
    }

    /// Puts `value` where operand 0 says.
    fn set(
        &mut self,
        state: &mut State,
        i: &Instruction,
        value: Term,
        memory: Option<Term>,
        width: u8,
        notes: Option<&mut Notes>,
    ) {
        if i.op_kind(0) == OpKind::Register {
            let r = i.op_register(0);
            if let Some(g) = general(r) {
                state.general[g] = if r.size() >= 4 {
                    value
                } else {
                    self.terms.unknown()
                };
            } else if let Some(x) = vector(r) {
                state.vector[x] = value;
            }
            return;
        }
        let Some(address) = memory else { return };
        if let Expr::Stack(o) = self.terms.get(address) {
            let overlaps = |(s, (_, w)): (&i64, &(Term, u8))| (s + i64::from(*w) > o).then_some(*s);
            let old: Vec<i64> = state
                .stack
                .range(o - 7..o + i64::from(width))
                .filter_map(overlaps)
                .collect();
            for slot in old {
                state.stack.remove(&slot);
            }
            state.stack.insert(o, (value, width));
        }
        let Some(notes) = notes else { return };
        let (base, offset) = self.terms.split(address);
        if let (4, Expr::Result(_), Expr::Constant(c)) =
            (width, self.terms.get(base), self.terms.get(value))
        {
            if let Some(to) = notes.node(&self.terms, base) {
                notes.numbers.push(((to, offset), c as u32));
            }
        }
        let known = |t: Term| !matches!(self.terms.get(t), Expr::Unknown(_));
        let keep = width == 8
            && match self.terms.get(value) {
                Expr::Constant(c) => c > 0 && self.program.inside(c),
                _ => true,
            };
        if known(base) && known(value) && keep {
            let to = notes.node(&self.terms, base);
            let what = notes.place(&self.terms, value);
            if let (Some(to), Some(what)) = (to, what) {
                notes.stores.push(Store {
                    at: i.ip() as u32,
                    to: (to, offset),
                    width,
                    what,
                });
            }
        }
    }

    fn access(&mut self, i: &Instruction, address: Term, width: u8, notes: &mut Notes) {
        let (base, offset) = self.terms.split(address);
        let offset = match self.terms.get(base) {
            Expr::Stack(_) | Expr::Unknown(_) => return,
            Expr::Constant(_) => 0,
            _ => offset,
        };
        let Some(value) = notes.node(&self.terms, base) else {
            return;
        };
        let used = self.info.info(i).used_memory().first().map(|m| m.access());
        let direction = match used {
            Some(OpAccess::Write | OpAccess::CondWrite) => Use::Write,
            Some(OpAccess::ReadWrite | OpAccess::ReadCondWrite) => Use::Both,
            _ => Use::Read,
        };
        notes.accesses.push(Access {
            value,
            offset,
            width,
            kind: kind(i),
            direction,
            at: i.ip() as u32,
            length: i.len() as u8,
        });
    }

    fn call(
        &mut self,
        state: &mut State,
        i: &Instruction,
        memory: Option<Term>,
        notes: Option<&mut Notes>,
        last: bool,
    ) {
        let at = i.ip() as u32;
        if let Some(notes) = notes {
            let (target, slot) = if i.op0_kind() == OpKind::NearBranch64 {
                (Target::Direct(i.near_branch64() as u32), None)
            } else {
                let function = match (memory, general(i.op_register(0))) {
                    (Some(address), _) => self.load(state, address, 8),
                    (None, Some(g)) => state.general[g],
                    _ => self.terms.unknown(),
                };
                let slot = match self.terms.get(function) {
                    Expr::Load(_, slot, 8) => Some(slot),
                    _ => None,
                };
                (self.target(function, notes), slot)
            };
            let arguments = std::array::from_fn(|n| {
                let value = match (ARGUMENTS.get(n), self.terms.get(state.general[RSP])) {
                    (Some(&r), _) => state.general[r],
                    // Behind the room that every call leaves for the first four.
                    (None, Expr::Stack(top)) => match state.stack.get(&(top + 8 * n as i64)) {
                        Some(&(value, _)) => value,
                        None => return NOT_KNOWN,
                    },
                    _ => return NOT_KNOWN,
                };
                notes.handed(&self.terms, value)
            });
            notes.calls.insert(
                at,
                Call {
                    at,
                    target,
                    slot,
                    arguments,
                    last,
                },
            );
        }
        for r in LOST {
            state.general[r] = self.terms.unknown();
        }
        for register in &mut state.vector[..6] {
            *register = self.terms.unknown();
        }
        state.general[RAX] = self.terms.make(Expr::Result(at));
        state.vector[0] = self.terms.make(Expr::Decimal(at));
    }

    fn target(&mut self, function: Term, notes: &mut Notes) -> Target {
        match self.terms.get(function) {
            Expr::Constant(c) => match u32::try_from(c) {
                Ok(c) if c != 0 => Target::Direct(c),
                _ => Target::Unknown,
            },
            Expr::Load(table, slot, 8) => match self.terms.get(table) {
                Expr::Load(object, offset, 8) => match notes.node(&self.terms, object) {
                    Some(node) => Target::Virtual {
                        object: (node, offset),
                        slot,
                    },
                    None => Target::Unknown,
                },
                Expr::Constant(_) => Target::Pointer,
                _ => match notes.node(&self.terms, table) {
                    Some(_) => Target::Pointer,
                    None => Target::Unknown,
                },
            },
            _ => Target::Unknown,
        }
    }

    fn run(&mut self, state: &mut State, block: &Block, mut notes: Option<&mut Notes>) {
        for (n, i) in block.code.iter().enumerate() {
            let m = i.mnemonic();
            let width = i.memory_size().size().min(64) as u8;
            let touches = !matches!(
                m,
                Mnemonic::Lea
                    | Mnemonic::Nop
                    | Mnemonic::Prefetchnta
                    | Mnemonic::Prefetcht0
                    | Mnemonic::Prefetchw
            ) && (0..i.op_count()).any(|n| i.op_kind(n) == OpKind::Memory);
            let memory = touches.then(|| self.address(state, i));
            if let (true, Some(address), Some(notes), FlowControl::Next) = (
                self.accesses,
                memory,
                notes.as_deref_mut(),
                i.flow_control(),
            ) {
                self.access(i, address, width, notes);
            }
            match i.flow_control() {
                FlowControl::Next => {
                    self.step(state, i, memory, width, notes.as_deref_mut());
                }
                // It only touches the stack that the function is about to take, and changes
                // no register. The arguments of the function still wait in theirs.
                FlowControl::Call if block.code.get(n + 1).is_some_and(takes_stack) => {}
                FlowControl::Call | FlowControl::IndirectCall => {
                    self.call(state, i, memory, notes.as_deref_mut(), false);
                }
                FlowControl::UnconditionalBranch if !self.holds(i.near_branch64() as i64) => {
                    self.call(state, i, None, notes.as_deref_mut(), true);
                    if let Some(notes) = notes.as_deref_mut() {
                        notes.returns(&self.terms, state.general[RAX]);
                    }
                }
                FlowControl::IndirectBranch if block.next.is_empty() => {
                    self.call(state, i, memory, notes.as_deref_mut(), true);
                    if let (Some(_), Some(notes)) = (memory, notes.as_deref_mut()) {
                        notes.returns(&self.terms, state.general[RAX]);
                    }
                }
                FlowControl::Return => {
                    if let Some(notes) = notes.as_deref_mut() {
                        notes.returns(&self.terms, state.general[RAX]);
                    }
                }
                _ => {}
            }
        }
    }

    /// One instruction that is no jump and no call.
    fn step(
        &mut self,
        state: &mut State,
        i: &Instruction,
        memory: Option<Term>,
        width: u8,
        mut notes: Option<&mut Notes>,
    ) {
        let m = i.mnemonic();
        // A string instruction shares its name with a move, and names its operands otherwise.
        let two = i.op_count() == 2 && !i.is_string_instruction();
        let same = two && i.op_kind(1) == OpKind::Register && i.op0_register() == i.op1_register();
        match m {
            Mnemonic::Mov
            | Mnemonic::Movss
            | Mnemonic::Movsd
            | Mnemonic::Movups
            | Mnemonic::Movaps
            | Mnemonic::Movdqu
            | Mnemonic::Movdqa
            | Mnemonic::Movupd
            | Mnemonic::Movapd
            | Mnemonic::Movq
            | Mnemonic::Movd
                if two =>
            {
                let value = self.operand(state, i, 1, memory, width);
                if let (Some(notes), false) =
                    (notes.as_deref_mut(), i.op_kind(1) == OpKind::Register)
                {
                    self.take(i, value, i.op_kind(1) == OpKind::Memory, notes);
                }
                self.set(state, i, value, memory, width, notes);
            }
            Mnemonic::Movsxd | Mnemonic::Movzx | Mnemonic::Movsx => {
                let mut value = self.operand(state, i, 1, memory, width);
                if !matches!(self.terms.get(value), Expr::Load(_, _, _)) {
                    value = self.terms.unknown();
                }
                self.set(state, i, value, memory, width, notes);
            }
            Mnemonic::Lea => {
                let wide = i.op_register(0).size() == 8;
                let value = self.address(state, i);
                let value = match self.terms.get(value) {
                    _ if wide => value,
                    // A small number that is made from another one, such as a size.
                    Expr::Constant(c) if i.op_register(0).size() == 4 => {
                        self.terms.make(Expr::Constant(i64::from(c as u32)))
                    }
                    _ => self.terms.unknown(),
                };
                if let (Some(notes), true) = (notes.as_deref_mut(), wide) {
                    self.take(i, value, true, notes);
                }
                self.set(state, i, value, memory, width, notes);
            }
            Mnemonic::Push => {
                let value = self.operand(state, i, 0, memory, width);
                state.general[RSP] = self.terms.offset(state.general[RSP], -8);
                if let Expr::Stack(o) = self.terms.get(state.general[RSP]) {
                    state.stack.insert(o, (value, 8));
                }
            }
            Mnemonic::Pop => {
                let value = self.load(state, state.general[RSP], 8);
                state.general[RSP] = self.terms.offset(state.general[RSP], 8);
                if let Some(g) = general(i.op_register(0)) {
                    state.general[g] = value;
                }
            }
            Mnemonic::Add | Mnemonic::Sub
                if i.op_kind(0) == OpKind::Register && i.op_register(0).size() == 8 =>
            {
                let value = if same && m == Mnemonic::Sub {
                    self.terms.make(Expr::Constant(0))
                } else {
                    let x = self.operand(state, i, 0, memory, width);
                    let y = self.operand(state, i, 1, memory, width);
                    self.sum(x, y, m == Mnemonic::Sub)
                };
                self.set(state, i, value, memory, width, notes);
            }
            Mnemonic::Xor | Mnemonic::Sub | Mnemonic::Xorps | Mnemonic::Pxor | Mnemonic::Xorpd
                if same =>
            {
                let zero = self.terms.make(Expr::Constant(0));
                self.set(state, i, zero, memory, width, notes);
            }
            Mnemonic::Cmp
            | Mnemonic::Test
            | Mnemonic::Comiss
            | Mnemonic::Ucomiss
            | Mnemonic::Comisd
            | Mnemonic::Ucomisd
            | Mnemonic::Nop
            | Mnemonic::Bt => {}
            // A conditional move.
            _ if two && i.condition_code() != ConditionCode::None => {
                let x = self.operand(state, i, 0, memory, width);
                let y = self.operand(state, i, 1, memory, width);
                let value = match self.terms.join(x, y) {
                    Some(value) => value,
                    None => self.terms.unknown(),
                };
                self.set(state, i, value, memory, width, notes);
            }
            _ => self.forget(state, i, memory),
        }
    }

    /// Notes that an instruction takes up an address, or a number that is large
    /// enough to be the hash of a text.
    fn take(&self, i: &Instruction, value: Term, address: bool, notes: &mut Notes) {
        let Expr::Constant(c) = self.terms.get(value) else {
            return;
        };
        let wanted = if address {
            self.program.inside(c)
        } else {
            c.unsigned_abs() >= SMALLEST_HASH
        };
        if wanted {
            notes.taken.push((i.ip() as u32, c));
        }
    }

    /// `x + y` or `x - y`.
    fn sum(&mut self, x: Term, y: Term, minus: bool) -> Term {
        let terms = &mut self.terms;
        match (terms.get(x), terms.get(y)) {
            (_, Expr::Constant(c)) => terms.offset(x, if minus { c.wrapping_neg() } else { c }),
            (Expr::Constant(c), _) if !minus && (c == 0 || !self.program.inside(c)) => {
                terms.offset(y, c)
            }
            _ if !minus => {
                let element = match (terms.is_pointer(x), terms.is_pointer(y)) {
                    (true, false) => x,
                    (false, true) => y,
                    _ => return terms.unknown(),
                };
                match terms.get(terms.split(element).0) {
                    Expr::Element(_, _) => element,
                    _ => terms.make(Expr::Element(element, 0)),
                }
            }
            _ => terms.unknown(),
        }
    }

    /// Forgets everything that an instruction changes in a way that is not followed.
    fn forget(&mut self, state: &mut State, i: &Instruction, memory: Option<Term>) {
        for used in self.info.info(i).used_registers() {
            if !matches!(
                used.access(),
                OpAccess::Write
                    | OpAccess::ReadWrite
                    | OpAccess::CondWrite
                    | OpAccess::ReadCondWrite
            ) {
                continue;
            }
            if let Some(g) = general(used.register()) {
                if g != RSP {
                    state.general[g] = self.terms.unknown();
                }
            } else if let Some(x) = vector(used.register()) {
                state.vector[x] = self.terms.unknown();
            }
        }
        if i.op_count() > 0 && i.op_kind(0) == OpKind::Memory {
            if let Some(Expr::Stack(o)) = memory.map(|m| self.terms.get(m)) {
                state.stack.remove(&o);
            }
        }
    }

    /// Brings what a second path knows into the state at the start of a block. Says whether
    /// that state changed.
    fn merge(
        &mut self,
        known: &mut State,
        other: &State,
        block: i64,
        meetings: &mut Meetings,
    ) -> bool {
        let mut changed = false;
        let terms = &mut self.terms;
        let registers = known.general.iter_mut().chain(&mut known.vector);
        let others = other.general.iter().chain(&other.vector);
        for (n, (value, &second)) in registers.zip(others).enumerate() {
            if *value == second {
                continue;
            }
            let (settled, changes) = meetings.registers.entry((block, n as u8)).or_default();
            let new = match (*settled, *changes < 3) {
                (Some(unknown), _) => unknown,
                (None, true) => match terms.join(*value, second) {
                    Some(joined) => {
                        *changes += u8::from(joined != *value);
                        joined
                    }
                    None => *settled.insert(terms.unknown()),
                },
                (None, false) => *settled.insert(terms.unknown()),
            };
            if *value != new {
                *value = new;
                changed = true;
            }
        }
        known.stack.retain(|&slot, (value, width)| {
            let Some(&(second, second_width)) = other.stack.get(&slot) else {
                changed = true;
                return false;
            };
            if (second, second_width) == (*value, *width) {
                return true;
            }
            match terms.join(*value, second) {
                Some(joined) if joined == *value => return true,
                Some(joined) if *width == second_width => {
                    let changes = meetings.stack.entry((block, slot)).or_default();
                    *changes += 1;
                    if *changes < 4 {
                        *value = joined;
                        changed = true;
                        return true;
                    }
                }
                _ => {}
            }
            changed = true;
            false
        });
        changed
    }
}

/// The blocks in an order in which each stands before the ones it leads to, loops aside.
fn order(blocks: &HashMap<i64, Block>, start: i64) -> Vec<i64> {
    let mut order = Vec::new();
    let mut seen = HashSet::from([start]);
    let mut stack = vec![(start, 0)];
    while let Some((at, n)) = stack.pop() {
        match blocks.get(&at).map(|b| b.next.get(n)) {
            Some(Some(&next)) => {
                stack.push((at, n + 1));
                if blocks.contains_key(&next) && seen.insert(next) {
                    stack.push((next, 0));
                }
            }
            Some(None) => order.push(at),
            None => {}
        }
    }
    order.reverse();
    order
}

fn kind(i: &Instruction) -> Kind {
    match i.memory_size() {
        MemorySize::Float32 | MemorySize::Float64 => Kind::Decimal,
        MemorySize::Packed64_Float32 => Kind::Block,
        size if size.size() > 8 => Kind::Block,
        _ => Kind::Whole,
    }
}
