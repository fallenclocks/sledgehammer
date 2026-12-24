//! Follows texts and numbers through one function: which of them does each call receive?
//!
//! Only what the function itself puts in place is known. Where two paths bring different
//! values together, the value is unknown from there on, and an unknown is never a text.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use iced_x86::{
    Decoder, DecoderOptions, FlowControl, Instruction, InstructionInfoFactory, Mnemonic, OpAccess,
    OpKind, Register,
};
use sledgehammer_scan::{PeImage, Rva};

use crate::cfg::{self, FunctionIndex, Graph};

/// `IMAGE_SCN_MEM_WRITE`.
const WRITABLE: u32 = 0x8000_0000;
/// Bytes a caller reserves for the four register arguments.
const SHADOW: i64 = 0x20;
/// Arguments on the stack that are looked at.
const STACK_ARGUMENTS: i64 = 10;
/// Longest text read.
const MAX_TEXT: usize = 2000;
/// A string object keeps up to this many characters in itself.
const SMALL_STRING: u64 = 15;
/// Largest string object, in bytes.
const STRING_OBJECT: i64 = 32;

/// A value as far as it is known.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Value {
    Unknown,
    /// A plain number.
    Number(u64),
    /// An address in the image, as an RVA.
    Address(u32),
    /// The stack pointer at the entry plus this.
    Stack(i64),
    /// What stands in this global.
    Global(u32),
    /// What stands at this offset of something unknown, such as a class's table.
    Member(i64),
}

/// What a call goes to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(super) enum Callee {
    /// A function of the image.
    Function(u32),
    /// A function of another module, by its slot in the import table.
    Import(u32),
    /// A virtual function, by its offset in the class's table.
    Method(i64),
    /// A function whose address stands in this global.
    Global(u32),
    Unknown,
}

/// One call that is given a text.
#[derive(Debug)]
pub(super) struct Call {
    pub callee: Callee,
    /// Arguments that are texts: the position and the text.
    pub texts: Vec<(u8, String)>,
    /// Arguments that are plain numbers, in the same way.
    pub numbers: Vec<(u8, u64)>,
}

/// The image with what following needs to look up often.
pub(super) struct Program<'a, 'b> {
    image: &'a PeImage<'b>,
    index: &'a FunctionIndex,
    imports: HashSet<u32>,
}

impl<'a, 'b> Program<'a, 'b> {
    pub(super) fn new(image: &'a PeImage<'b>, index: &'a FunctionIndex) -> Self {
        let slots = image.imports().map(|t| t.slots).unwrap_or_default();
        Self {
            image,
            index,
            imports: slots.iter().map(|s| s.iat_rva).collect(),
        }
    }

    fn bytes(&self, rva: u32) -> Option<&'b [u8]> {
        let section = self.image.section_for(u64::from(rva))?;
        let bytes = self.image.section_bytes(section)?;
        bytes.get((rva - section.virtual_address) as usize..)
    }

    fn is_data(&self, rva: u32) -> bool {
        self.image
            .section_for(u64::from(rva))
            .is_some_and(|s| !s.is_executable())
    }

    fn is_constant(&self, rva: u32) -> bool {
        self.image
            .section_for(u64::from(rva))
            .is_some_and(|s| !s.is_executable() && s.characteristics & WRITABLE == 0)
    }

    fn text(&self, rva: u32) -> Option<String> {
        self.is_data(rva).then(|| read_text(self.bytes(rva)?))?
    }

    /// Eight bytes of the image: an address in it, or a number.
    fn constant(&self, rva: u32) -> Value {
        match self.image.read_u64(Rva(rva)) {
            Some(n) if self.is_constant(rva) => {
                self.pointer(n).map_or(Value::Number(n), Value::Address)
            }
            _ => Value::Unknown,
        }
    }

    fn pointer(&self, value: u64) -> Option<u32> {
        let rva = value.checked_sub(self.image.image_base())?;
        u32::try_from(rva)
            .ok()
            .filter(|&r| r >= 0x1000 && r < self.image.size_of_image())
    }

    fn jumps_to_rax(&self, function: u32) -> bool {
        self.bytes(function)
            .is_some_and(|b| b.starts_with(&[0xFF, 0xE0]) || b.starts_with(&[0x48, 0xFF, 0xE0]))
    }

    /// The function a direct call ends in, through jumps that only pass it on.
    fn passed_on(&self, mut target: u32) -> Callee {
        for _ in 0..4 {
            let Some(bytes) = self.bytes(target) else {
                break;
            };
            let bytes = &bytes[..bytes.len().min(16)];
            let i = Decoder::with_ip(64, bytes, u64::from(target), DecoderOptions::NONE).decode();
            if i.mnemonic() != Mnemonic::Jmp {
                break;
            }
            if i.is_ip_rel_memory_operand() {
                match u32::try_from(i.ip_rel_memory_address()) {
                    Ok(slot) if self.imports.contains(&slot) => return Callee::Import(slot),
                    _ => break,
                }
            }
            match u32::try_from(i.near_branch_target()) {
                Ok(next) if i.op0_kind() == OpKind::NearBranch64 && next != target => target = next,
                _ => break,
            }
        }
        Callee::Function(target)
    }
}

/// The text at the start of `bytes`: up to its zero, printable, narrow or UTF-16.
pub(super) fn read_text(bytes: &[u8]) -> Option<String> {
    let printable = |b: u8| (0x20..0x7F).contains(&b);
    let plain = |b: u8| printable(b) || matches!(b, b'\n' | b'\r' | b'\t');
    let window = &bytes[..bytes.len().min(MAX_TEXT)];
    let end = window.iter().position(|&b| b == 0)?;
    // `L"eval"` begins with one letter and a zero: wide text, not the text "e".
    let wide = end == 1 && bytes.len() >= 6 && printable(bytes[2]) && bytes[3] == 0;
    if !wide {
        let text = &bytes[..end];
        let good = text.iter().filter(|&&b| plain(b)).count();
        let ok = end > 0 && text.iter().all(|&b| plain(b) || b >= 0x80) && good * 10 >= end * 8;
        return ok.then(|| String::from_utf8_lossy(text).into_owned());
    }
    let mut out = String::new();
    for pair in bytes.chunks_exact(2).take(MAX_TEXT / 2) {
        match (pair[0], pair[1]) {
            (0, 0) => return (out.len() >= 3).then_some(out),
            (b, 0) if plain(b) => out.push(char::from(b)),
            _ => return None,
        }
    }
    None
}

#[derive(Debug, Clone)]
struct State {
    general: [Value; 16],
    /// The low and the high half of each vector register.
    vector: [(Value, Value); 16],
    /// What the function wrote to its stack: offset, value, width.
    slots: BTreeMap<i64, (Value, u8)>,
    /// String objects on the stack that were made from a known text.
    strings: BTreeMap<i64, String>,
}

const RSP: usize = 4;
/// Registers of the first four arguments.
const ARGUMENTS: [usize; 4] = [1, 2, 8, 9];
/// General registers that a call may change.
const CHANGED: [usize; 7] = [0, 1, 2, 8, 9, 10, 11];

fn general(r: Register) -> Option<usize> {
    let r = r.full_register();
    (Register::RAX..=Register::R15)
        .contains(&r)
        .then(|| r as usize - Register::RAX as usize)
}

fn vector(r: Register) -> Option<usize> {
    let r = r.full_register();
    (Register::ZMM0..=Register::ZMM15)
        .contains(&r)
        .then(|| r as usize - Register::ZMM0 as usize)
}

/// Does any instruction point at a text? Most functions have none and need not be followed.
fn mentions_text(program: &Program<'_, '_>, graph: &Graph) -> bool {
    graph
        .blocks
        .values()
        .flat_map(|b| &b.instructions)
        .any(|i| {
            i.is_ip_rel_memory_operand()
                && u32::try_from(i.ip_rel_memory_address())
                    .is_ok_and(|rva| program.text(rva).is_some())
        })
}

/// The calls of the function at `entry` that are given a text, in the order of its code.
pub(super) fn calls(program: &Program<'_, '_>, entry: Rva) -> Vec<Call> {
    let Some(graph) = cfg::from_image_indexed(program.image, program.index, entry) else {
        return Vec::new();
    };
    if !mentions_text(program, &graph) {
        return Vec::new();
    }
    let mut walk = Walk {
        program,
        info: InstructionInfoFactory::new(),
        calls: BTreeMap::new(),
    };
    // Blocks in the order of their addresses, again until nothing changes. A value can only
    // become unknown, so that ends; the budget is for functions made to be hard to read.
    let mut incoming = BTreeMap::from([(entry.0, State::at_entry())]);
    let mut pending = BTreeSet::from([entry.0]);
    let mut budget = graph.blocks.len() * 6 + 20;
    while let Some(start) = pending.pop_first() {
        if budget == 0 {
            return Vec::new();
        }
        budget -= 1;
        let (Some(block), Some(state)) = (graph.blocks.get(&start), incoming.get(&start)) else {
            continue;
        };
        let mut state = state.clone();
        for i in &block.instructions {
            walk.step(&mut state, i);
        }
        for &next in &block.successors {
            let changed = match incoming.get_mut(&next) {
                Some(old) => old.join(&state),
                None => {
                    incoming.insert(next, state.clone());
                    true
                }
            };
            if changed {
                pending.insert(next);
            }
        }
    }
    // The last visit of a block saw what is true on every path.
    walk.calls
        .into_values()
        .filter(|c| !c.texts.is_empty())
        .collect()
}

fn keep_equal<T: PartialEq>(old: &mut BTreeMap<i64, T>, new: &BTreeMap<i64, T>) -> bool {
    let before = old.len();
    old.retain(|k, v| new.get(k) == Some(v));
    old.len() != before
}

impl State {
    fn at_entry() -> Self {
        let mut general = [Value::Unknown; 16];
        general[RSP] = Value::Stack(0);
        Self {
            general,
            vector: [(Value::Unknown, Value::Unknown); 16],
            slots: BTreeMap::new(),
            strings: BTreeMap::new(),
        }
    }

    /// Keeps what is the same on another path. `true` when something was not.
    fn join(&mut self, new: &Self) -> bool {
        let mut changed = false;
        let halves = self.vector.iter_mut().flat_map(|(low, high)| [low, high]);
        let others = new.vector.iter().flat_map(|(low, high)| [low, high]);
        let registers = self.general.iter_mut().zip(&new.general);
        for (old, new) in registers.chain(halves.zip(others)) {
            if old != new && *old != Value::Unknown {
                *old = Value::Unknown;
                changed = true;
            }
        }
        changed |= keep_equal(&mut self.slots, &new.slots);
        changed | keep_equal(&mut self.strings, &new.strings)
    }

    fn slot(&self, at: i64) -> Value {
        self.slots.get(&at).map_or(Value::Unknown, |&(v, _)| v)
    }

    /// Forgets what stood in these bytes of the stack.
    fn forget(&mut self, from: i64, to: i64) {
        // A slot is at most 8 bytes wide, a string object at most 32.
        let slots: Vec<i64> = self
            .slots
            .range(from.saturating_sub(7)..to)
            .filter(|(&at, &(_, width))| at + i64::from(width) > from)
            .map(|(&at, _)| at)
            .collect();
        for at in slots {
            self.slots.remove(&at);
        }
        let strings: Vec<i64> = self
            .strings
            .range(from.saturating_sub(STRING_OBJECT - 1)..to)
            .map(|(&at, _)| at)
            .collect();
        for at in strings {
            self.strings.remove(&at);
        }
    }

    fn put(&mut self, at: i64, value: Value, width: u8) {
        self.forget(at, at + i64::from(width));
        self.slots.insert(at, (value, width));
    }

    /// Characters that the code wrote to the stack as numbers.
    fn spelled(&self, from: i64, length: i64) -> Option<String> {
        let mut out = Vec::new();
        while (out.len() as i64) < length {
            let &(Value::Number(n), width) = self.slots.get(&(from + out.len() as i64))? else {
                return None;
            };
            out.extend_from_slice(&n.to_le_bytes()[..usize::from(width.min(8))]);
        }
        out.truncate(length as usize);
        let good = out.iter().all(|b| (0x20..0x7F).contains(b));
        good.then(|| String::from_utf8(out).ok())?
    }
}

fn add(value: Value, by: i64) -> Value {
    match value {
        Value::Number(n) => Value::Number(n.wrapping_add(by as u64)),
        Value::Stack(at) => Value::Stack(at.wrapping_add(by)),
        Value::Address(rva) => {
            u32::try_from(i64::from(rva) + by).map_or(Value::Unknown, Value::Address)
        }
        _ if by == 0 => value,
        _ => Value::Unknown,
    }
}

struct Walk<'a, 'b, 'c> {
    program: &'c Program<'a, 'b>,
    info: InstructionInfoFactory,
    calls: BTreeMap<u32, Call>,
}

impl Walk<'_, '_, '_> {
    /// The address of the memory operand.
    fn address(state: &State, i: &Instruction) -> Value {
        if i.is_ip_rel_memory_operand() {
            let rva = u32::try_from(i.ip_rel_memory_address());
            return rva.map_or(Value::Unknown, Value::Address);
        }
        if i.memory_index() != Register::None {
            return Value::Unknown;
        }
        general(i.memory_base()).map_or(Value::Unknown, |r| {
            add(state.general[r], i.memory_displacement64() as i64)
        })
    }

    fn load(&self, state: &State, i: &Instruction) -> Value {
        match Self::address(state, i) {
            Value::Stack(at) => state.slot(at),
            Value::Address(rva) if self.program.imports.contains(&rva) => Value::Global(rva),
            Value::Address(rva) if i.memory_size().size() == 8 => {
                match self.program.constant(rva) {
                    Value::Unknown => Value::Global(rva),
                    known => known,
                }
            }
            Value::Unknown if i.memory_index() == Register::None => {
                Value::Member(i.memory_displacement64() as i64)
            }
            _ => Value::Unknown,
        }
    }

    fn operand(&self, state: &State, i: &Instruction, k: u32) -> Value {
        match i.op_kind(k) {
            OpKind::Register => {
                let r = i.op_register(k);
                match (general(r), vector(r)) {
                    (Some(g), _) => state.general[g],
                    (_, Some(v)) => state.vector[v].0,
                    _ => Value::Unknown,
                }
            }
            OpKind::Memory => self.load(state, i),
            _ => i.try_immediate(k).map_or(Value::Unknown, Value::Number),
        }
    }

    /// Both halves of a 16-byte operand.
    fn halves(&self, state: &State, i: &Instruction, k: u32) -> (Value, Value) {
        if i.op_kind(k) == OpKind::Register {
            return vector(i.op_register(k))
                .map_or((Value::Unknown, Value::Unknown), |v| state.vector[v]);
        }
        match Self::address(state, i) {
            Value::Stack(at) => (state.slot(at), state.slot(at + 8)),
            Value::Address(rva) => (
                self.program.constant(rva),
                rva.checked_add(8)
                    .map_or(Value::Unknown, |rva| self.program.constant(rva)),
            ),
            _ => (Value::Unknown, Value::Unknown),
        }
    }

    fn step(&mut self, state: &mut State, i: &Instruction) {
        use Mnemonic as M;
        let n = i.op_count();
        let same = n >= 2
            && i.op_kind(n - 1) == OpKind::Register
            && i.op_kind(n - 2) == OpKind::Register
            && i.op_register(n - 1) == i.op_register(n - 2);
        let zero = (Value::Number(0), Value::Number(0));
        match i.mnemonic() {
            M::Mov => {
                let value = self.operand(state, i, 1);
                Self::set(state, i, value);
            }
            M::Movzx if i.op1_kind() == OpKind::Memory => {
                // Characters of a text that are copied to the stack one word at a time.
                let value = self.characters(state, i);
                Self::set(state, i, value);
            }
            M::Movups
            | M::Movaps
            | M::Movupd
            | M::Movapd
            | M::Movdqu
            | M::Movdqa
            | M::Vmovups
            | M::Vmovaps
            | M::Vmovupd
            | M::Vmovapd
            | M::Vmovdqu
            | M::Vmovdqa
                if i.memory_size().size() <= 16 =>
            {
                let value = self.halves(state, i, 1);
                Self::set_vector(state, i, value);
            }
            M::Movq | M::Vmovq | M::Movd | M::Vmovd | M::Movsd | M::Vmovsd
                if n == 2 && i.op0_kind() != OpKind::Memory =>
            {
                let value = (self.wide_enough(state, i), Value::Number(0));
                if vector(i.op0_register()).is_some() {
                    Self::set_vector(state, i, value);
                } else {
                    Self::set(state, i, value.0);
                }
            }
            M::Movq | M::Vmovq | M::Movsd | M::Vmovsd | M::Movd | M::Vmovd if n == 2 => {
                let value = self.operand(state, i, 1);
                Self::set(state, i, value);
            }
            M::Punpcklqdq | M::Movlhps if n == 2 => {
                let value = (self.operand(state, i, 0), self.halves(state, i, 1).0);
                Self::set_vector(state, i, value);
            }
            M::Movhps | M::Movhpd if n == 2 && i.op0_kind() == OpKind::Register => {
                let value = (self.operand(state, i, 0), self.load(state, i));
                Self::set_vector(state, i, value);
            }
            M::Xorps | M::Pxor | M::Xorpd | M::Vxorps | M::Vpxor | M::Vxorpd if same => {
                Self::set_vector(state, i, zero);
            }
            M::Xor | M::Sub if same => Self::set(state, i, zero.0),
            M::Lea => {
                let value = Self::address(state, i);
                Self::set(state, i, value);
            }
            M::Push => {
                let value = self.operand(state, i, 0);
                state.general[RSP] = add(state.general[RSP], -8);
                if let Value::Stack(at) = state.general[RSP] {
                    state.put(at, value, 8);
                }
            }
            M::Pop => {
                let value = match state.general[RSP] {
                    Value::Stack(at) => state.slot(at),
                    _ => Value::Unknown,
                };
                state.general[RSP] = add(state.general[RSP], 8);
                Self::set(state, i, value);
            }
            M::Add | M::Sub if n == 2 => {
                let value = match (self.operand(state, i, 0), self.operand(state, i, 1)) {
                    (a, Value::Number(n)) if i.mnemonic() == M::Add => add(a, n as i64),
                    (a, Value::Number(n)) => add(a, (n as i64).wrapping_neg()),
                    _ => Value::Unknown,
                };
                Self::set(state, i, value);
            }
            // Aligning the stack pointer keeps it a stack pointer.
            M::And if matches!(self.operand(state, i, 0), Value::Stack(_)) => {}
            M::Call => self.call(state, i),
            _ => self.other(state, i),
        }
    }

    fn characters(&self, state: &State, i: &Instruction) -> Value {
        let size = i.memory_size().size();
        match Self::address(state, i) {
            Value::Address(rva) if self.program.is_constant(rva) => {
                let mut number = [0; 8];
                match self.program.image.read(Rva(rva), size) {
                    Some(bytes) if size <= 8 => {
                        number[..size].copy_from_slice(bytes);
                        Value::Number(u64::from_le_bytes(number))
                    }
                    _ => Value::Unknown,
                }
            }
            _ => Value::Unknown,
        }
    }

    /// Eight bytes for the low half of a vector register, or the characters in four.
    fn wide_enough(&self, state: &State, i: &Instruction) -> Value {
        match i.op1_kind() {
            OpKind::Memory => match self.load(state, i) {
                Value::Unknown | Value::Global(_) => self.characters(state, i),
                known => known,
            },
            _ => self.operand(state, i, 1),
        }
    }

    fn set(state: &mut State, i: &Instruction, value: Value) {
        match i.op0_kind() {
            OpKind::Register => {
                let r = i.op0_register();
                if let Some(g) = general(r) {
                    // The rest of the register stays when only 1 or 2 bytes are written.
                    state.general[g] = if r.size() >= 4 { value } else { Value::Unknown };
                } else if let Some(v) = vector(r) {
                    state.vector[v] = (value, Value::Unknown);
                }
            }
            OpKind::Memory => {
                let width = i.memory_size().size().min(64) as u8;
                if let Value::Stack(at) = Self::address(state, i) {
                    if width <= 8 {
                        state.put(at, value, width);
                    } else {
                        state.forget(at, at + i64::from(width));
                    }
                }
            }
            _ => {}
        }
    }

    fn set_vector(state: &mut State, i: &Instruction, (low, high): (Value, Value)) {
        if let (OpKind::Register, Some(v)) = (i.op0_kind(), vector(i.op0_register())) {
            state.vector[v] = (low, high);
        } else if let Value::Stack(at) = Self::address(state, i) {
            state.put(at, low, 8);
            state.put(at + 8, high, 8);
        }
    }

    /// Any other instruction: what it writes is unknown.
    fn other(&mut self, state: &mut State, i: &Instruction) {
        let writes = |access| {
            use OpAccess as A;
            matches!(
                access,
                A::Write | A::ReadWrite | A::CondWrite | A::ReadCondWrite
            )
        };
        let used = self.info.info(i);
        let into_memory = i.op_count() > 0 && writes(used.op0_access());
        for r in used.used_registers().iter().filter(|u| writes(u.access())) {
            match (general(r.register()), vector(r.register())) {
                (Some(RSP), _) => {
                    if !matches!(i.flow_control(), FlowControl::Next) {
                        continue;
                    }
                    state.general[RSP] = Value::Unknown;
                }
                (Some(g), _) => state.general[g] = Value::Unknown,
                (_, Some(v)) => state.vector[v] = (Value::Unknown, Value::Unknown),
                _ => {}
            }
        }
        if into_memory && i.op0_kind() == OpKind::Memory {
            Self::set(state, i, Value::Unknown);
        }
    }

    fn callee(&self, state: &State, i: &Instruction) -> Callee {
        let named = match i.op0_kind() {
            OpKind::NearBranch64 => u32::try_from(i.near_branch_target())
                .map_or(Callee::Unknown, |t| self.program.passed_on(t)),
            OpKind::Memory => self.held(self.load(state, i)),
            _ => self.held(self.operand(state, i, 0)),
        };
        match named {
            // Control Flow Guard: the call goes to a function that jumps to `rax`.
            Callee::Function(f) if self.program.jumps_to_rax(f) => self.held(state.general[0]),
            other => other,
        }
    }

    /// Where a call through this value goes.
    fn held(&self, value: Value) -> Callee {
        match value {
            Value::Address(rva) => self.program.passed_on(rva),
            Value::Global(slot) if self.program.imports.contains(&slot) => Callee::Import(slot),
            Value::Global(slot) => Callee::Global(slot),
            Value::Member(at) => Callee::Method(at),
            _ => Callee::Unknown,
        }
    }

    /// The text that `value` stands for: its address, a string object on the stack, or a
    /// pointer and a length there.
    fn text_of(&self, state: &State, value: Value) -> Option<String> {
        let at = match value {
            Value::Address(rva) => return self.program.text(rva),
            Value::Stack(at) => at,
            _ => return None,
        };
        if let Some(text) = state.strings.get(&at) {
            return Some(text.clone());
        }
        // A string object with its few characters in itself, and their count.
        if let Value::Number(n @ 1..=SMALL_STRING) = state.slot(at + 16) {
            return state.spelled(at, n as i64);
        }
        let Value::Number(length @ 1..=0x400) = state.slot(at + 8) else {
            return None;
        };
        match state.slot(at) {
            Value::Address(rva) if self.program.is_data(rva) => {
                let bytes = self.program.bytes(rva)?.get(..length as usize)?;
                let good = bytes.iter().all(|b| (0x20..0x7F).contains(b));
                good.then(|| String::from_utf8_lossy(bytes).into_owned())
            }
            _ => None,
        }
    }

    fn call(&mut self, state: &mut State, i: &Instruction) {
        let mut args: Vec<Value> = ARGUMENTS.iter().map(|&r| state.general[r]).collect();
        if let Value::Stack(top) = state.general[RSP] {
            let on_stack = (0..STACK_ARGUMENTS).map(|k| top + SHADOW + 8 * k);
            args.extend(on_stack.map_while(|at| state.slots.get(&at).map(|&(v, _)| v)));
        }
        let texts: Vec<(u8, String)> = (0u8..)
            .zip(&args)
            .filter_map(|(k, &value)| Some((k, self.text_of(state, value)?)))
            .collect();
        // A string object made from a text: the object is the text from here on.
        let made = match (args[0], texts.first()) {
            (Value::Stack(at), Some((1, text))) => Some((at, text.clone())),
            _ => None,
        };
        let call = Call {
            callee: self.callee(state, i),
            texts,
            numbers: (0u8..)
                .zip(&args)
                .filter_map(|(k, value)| match value {
                    Value::Number(n) => Some((k, *n)),
                    _ => None,
                })
                .collect(),
        };
        self.calls.insert(i.ip() as u32, call);
        // The call may write to whatever it was given the address of.
        for value in args {
            if let Value::Stack(at) = value {
                state.forget(at, at + 48);
            }
        }
        for r in CHANGED {
            state.general[r] = Value::Unknown;
        }
        for v in &mut state.vector[..6] {
            *v = (Value::Unknown, Value::Unknown);
        }
        if let Some((at, text)) = made {
            state.strings.insert(at, text);
            // A constructor returns the object that it was given.
            state.general[0] = Value::Stack(at);
        }
    }
}
