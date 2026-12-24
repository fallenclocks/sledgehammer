//! What the exception tables of Microsoft's compiler say about objects and their destructors.
//!
//! When an exception leaves a function, the tables name the destructor of every object that
//! exists so far. In a constructor these are the members that are already built, so the table
//! says "at offset 0x40 of this object stands something that function D destroys". Both table
//! formats are read, the one from before 2019 and the packed one after it.
//!
//! The tables speak of places in the stack frame. The object under construction is known only
//! by the slot where the function saved its first argument, and compilers reuse that slot. A
//! statement about members therefore counts only when the function saves its first argument
//! there and never writes the slot again.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use iced_x86::{Decoder, DecoderOptions, Instruction, Mnemonic, OpKind, Register};
use sledgehammer_scan::pe::RuntimeFunction;

use super::program::Program;

/// Which object a clean-up is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) enum Object {
    /// `offset` bytes into the object that the function gets as its first argument.
    Member(i64),
    /// In the function's own frame, counted from the stack pointer at entry.
    Local(i64),
}

/// One line of a table: `destructor` cleans up `object` when `function` is left early.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) struct Cleanup {
    pub function: u32,
    pub object: Object,
    pub destructor: u32,
}

/// Every statement of the tables, and every function they call as a destructor.
#[derive(Debug, Default)]
pub(super) struct Cleanups {
    /// Sorted.
    pub list: Vec<Cleanup>,
    pub destructors: BTreeSet<u32>,
    /// Statements about members that were left out, because the slot of the first argument
    /// does not surely hold the object.
    pub unsure: usize,
}

/// How a table names the object of a clean-up.
enum Action {
    /// The object stands in the frame.
    Object(i64),
    /// A pointer to the object stands in the frame.
    Pointer(i64),
    /// A small function finds the object.
    Code,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Format {
    Old,
    Packed,
}

/// Most entries of one function's table.
const MAX_ENTRIES: u32 = 20_000;
/// Tables of one handler that are tried.
const TRIED: usize = 300;

/// Reads all tables.
pub(super) fn read(program: &Program<'_>) -> Cleanups {
    let image = program.image;
    let mut by_handler: BTreeMap<u32, Vec<(RuntimeFunction, u32)>> = BTreeMap::new();
    for rf in (0..image.runtime_function_count()).filter_map(|i| image.runtime_function(i)) {
        if let Some((handler, table)) = handler(program, rf) {
            by_handler.entry(handler).or_default().push((rf, table));
        }
    }
    let mut cleanups = Cleanups::default();
    for tables in by_handler.values() {
        let Some(format) = format(program, tables) else {
            continue;
        };
        for &(rf, table) in tables {
            let actions = match format {
                Format::Old => old_table(program, table),
                Format::Packed => packed_table(program, table),
            };
            for (code, action) in actions.unwrap_or_default() {
                note(program, rf, code, &action, &mut cleanups);
            }
        }
    }
    cleanups.list.sort_unstable();
    cleanups.list.dedup();
    cleanups
}

/// The language handler of a function and its data.
fn handler(program: &Program<'_>, rf: RuntimeFunction) -> Option<(u32, u32)> {
    const EXCEPTION_OR_TERMINATION: u8 = 3;
    const CHAINED: u8 = 4;
    let header = program.bytes(rf.unwind, rf.unwind.checked_add(4)?);
    let (flags, codes) = (header.first()? >> 3, u32::from(*header.get(2)?));
    if flags & EXCEPTION_OR_TERMINATION == 0 || flags & CHAINED != 0 {
        return None;
    }
    let at = i64::from(rf.unwind) + 4 + 2 * i64::from((codes + 1) & !1);
    Some((program.read_u32(at)?, program.read_u32(at + 4)?))
}

/// Judges a handler by what its data looks like.
fn format(program: &Program<'_>, tables: &[(RuntimeFunction, u32)]) -> Option<Format> {
    let old = |table: u32| {
        let magic = program.read_u32(i64::from(table)).unwrap_or(0) & 0x1FFF_FFFF;
        (0x1993_0520..=0x1993_0522).contains(&magic)
    };
    if 5 * tables.iter().filter(|t| old(t.1)).count() > 4 * tables.len() {
        return Some(Format::Old);
    }
    let tried = &tables[..tables.len().min(TRIED)];
    let fits = tried
        .iter()
        .filter(|t| packed_table(program, t.1).is_some());
    (tables.len() > 5 && 10 * fits.count() > 9 * tried.len()).then_some(Format::Packed)
}

/// `(code, object)` of every clean-up in a table of the older format.
fn old_table(program: &Program<'_>, table: u32) -> Option<Vec<(u32, Action)>> {
    let entries = program.read_u32(i64::from(table) + 4)?.min(MAX_ENTRIES);
    let map = i64::from(program.read_u32(i64::from(table) + 8)?);
    Some(
        (0..i64::from(entries))
            .filter_map(|n| program.read_u32(map + 8 * n + 4))
            .filter(|&code| code != 0)
            .map(|code| (code, Action::Code))
            .collect(),
    )
}

/// Reads bytes and packed numbers one after the other.
struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn byte(&mut self) -> Option<u8> {
        let (&first, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(first)
    }

    fn u32(&mut self) -> Option<u32> {
        let (bytes, rest) = self.0.split_first_chunk::<4>()?;
        self.0 = rest;
        Some(u32::from_le_bytes(*bytes))
    }

    /// A number whose lowest bits say how many bytes it takes.
    fn packed(&mut self) -> Option<u32> {
        let first = u32::from(self.byte()?);
        let extra = first.trailing_ones().min(4);
        if extra == 4 {
            return self.u32();
        }
        let mut value = first;
        for n in 1..=extra {
            value |= u32::from(self.byte()?) << (8 * n);
        }
        Some(value >> (extra + 1))
    }
}

/// The same for a table of the packed format. `None` when it is no such table.
fn packed_table(program: &Program<'_>, table: u32) -> Option<Vec<(u32, Action)>> {
    const RESERVED: u8 = 0x80;
    const BLOCK_FLAGS: u8 = 0x04;
    const UNWIND_MAP: u8 = 0x08;
    const TRY_MAP: u8 = 0x10;
    let mut reader = Reader(program.bytes(table, table.checked_add(32)?));
    let header = reader.byte()?;
    if header & RESERVED != 0 {
        return None;
    }
    if header & BLOCK_FLAGS != 0 {
        reader.packed()?;
    }
    let map = match header & UNWIND_MAP {
        0 => None,
        _ => Some(reader.u32()?),
    };
    if header & TRY_MAP != 0 {
        reader.u32()?;
    }
    let states = i64::from(reader.u32()?);
    if states == 0 || !program.inside(states) {
        return None;
    }
    let Some(map) = map else {
        return Some(Vec::new());
    };
    if map == 0 || !program.inside(i64::from(map)) {
        return None;
    }
    let mut reader = Reader(program.bytes(map, map.saturating_add(16 * MAX_ENTRIES)));
    let entries = reader.packed()?;
    if entries > MAX_ENTRIES {
        return None;
    }
    let mut actions = Vec::new();
    for _ in 0..entries {
        let kind = reader.packed()? & 3;
        if kind == 0 {
            continue;
        }
        let code = reader.u32()?;
        if !program.is_code(i64::from(code)) {
            return None;
        }
        let action = match kind {
            1 => Action::Object(i64::from(reader.packed()?)),
            2 => Action::Pointer(i64::from(reader.packed()?)),
            _ => Action::Code,
        };
        actions.push((code, action));
    }
    Some(actions)
}

fn note(
    program: &Program<'_>,
    rf: RuntimeFunction,
    code: u32,
    action: &Action,
    cleanups: &mut Cleanups,
) {
    let frame = frame_size(program, rf.unwind);
    // The slot that the caller leaves for the first argument.
    let home = frame + 8;
    let (destructor, object) = match *action {
        Action::Object(at) => (code, Some(Object::Local(at - frame))),
        Action::Pointer(at) => (code, (at == home).then_some(Object::Member(0))),
        Action::Code => {
            let end = match program.image.runtime_function_for(code) {
                Some(piece) if piece.begin == code => piece.end.min(code + 160),
                _ => code + 64,
            };
            let Some((target, object)) = first_call(program, code, end) else {
                return;
            };
            let object = match object {
                Found::InFrame(at) => Some(Object::Local(at - frame)),
                Found::Behind { slot, offset } => {
                    (slot == home && offset >= 0).then_some(Object::Member(offset))
                }
            };
            (target, object)
        }
    };
    let destructor = past_jumps(program, destructor);
    cleanups.destructors.insert(destructor);
    let Some(object) = object else { return };
    if matches!(object, Object::Member(_)) && !keeps_first_argument(program, rf) {
        cleanups.unsure += 1;
        return;
    }
    cleanups.list.push(Cleanup {
        function: rf.begin,
        object,
        destructor,
    });
}

/// Follows a function that is only a jump to another.
fn past_jumps(program: &Program<'_>, mut at: u32) -> u32 {
    for _ in 0..5 {
        match program.bytes(at, at.saturating_add(5)) {
            [0xE9, rest @ ..] if rest.len() == 4 => {
                let by = i32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]);
                at = at.wrapping_add(5).wrapping_add_signed(by);
            }
            _ => break,
        }
    }
    at
}

/// Bytes between the return address and the frame, from the unwind codes.
fn frame_size(program: &Program<'_>, unwind: u32) -> i64 {
    let mut total = 0;
    let mut unwind = Some(unwind);
    for _ in 0..8 {
        let Some(at) = unwind else { break };
        let bytes = program.bytes(at, at.saturating_add(4 + 512 + 16));
        let Some((header, codes)) = bytes.split_first_chunk::<4>() else {
            break;
        };
        let count = usize::from(header[2]);
        let slot = |n: usize| {
            codes
                .get(2 * n..2 * n + 2)
                .map_or(0, |b| i64::from(u16::from_le_bytes([b[0], b[1]])))
        };
        let mut n = 0;
        while n < count {
            let (operation, value) = ((slot(n) >> 8) & 15, slot(n) >> 12);
            n += match (operation, value) {
                (0, _) => {
                    total += 8;
                    1
                }
                (1, 0) => {
                    total += 8 * slot(n + 1);
                    2
                }
                (1, _) => {
                    total += slot(n + 1) | slot(n + 2) << 16;
                    3
                }
                (2, size) => {
                    total += 8 * size + 8;
                    1
                }
                (4 | 8, _) => 2,
                (5 | 9, _) => 3,
                _ => 1,
            };
        }
        // A piece of a function goes on where the entry it is chained to ends.
        let chained = (header[0] >> 3) & 4 != 0;
        let next = i64::from(at) + 4 + 2 * ((count as i64 + 1) & !1) + 8;
        unwind = chained.then(|| program.read_u32(next)).flatten();
    }
    total
}

/// Where the small clean-up function finds its object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Found {
    InFrame(i64),
    /// `offset` bytes behind the pointer in `slot`.
    Behind {
        slot: i64,
        offset: i64,
    },
}

fn code<'a>(program: &Program<'a>, from: u32, to: u32) -> impl Iterator<Item = Instruction> + 'a {
    let bytes = program.bytes(from, to);
    let mut decoder = Decoder::with_ip(64, bytes, u64::from(from), DecoderOptions::NONE);
    std::iter::from_fn(move || {
        let insn = decoder.can_decode().then(|| decoder.decode())?;
        (!insn.is_invalid()).then_some(insn)
    })
}

/// Registers that keep nothing over a call.
fn is_volatile(r: Register) -> bool {
    use Register::{R10, R11, R8, R9, RAX, RCX, RDX};
    matches!(r, RAX | RCX | RDX | R8 | R9 | R10 | R11)
}

/// The first call of a clean-up function that hands on an object of the parent's frame, and
/// that object. The parent's frame comes in the second argument.
fn first_call(program: &Program<'_>, from: u32, to: u32) -> Option<(u32, Found)> {
    let mut known: HashMap<Register, Found> = HashMap::from([(Register::RDX, Found::InFrame(0))]);
    let shift = |found: Found, by: i64| match found {
        Found::InFrame(at) => Found::InFrame(at + by),
        Found::Behind { slot, offset } => Found::Behind {
            slot,
            offset: offset + by,
        },
    };
    for i in code(program, from, to).take(60) {
        let m = i.mnemonic();
        if matches!(m, Mnemonic::Call | Mnemonic::Jmp) {
            if i.op0_kind() == OpKind::NearBranch64 {
                let target = i.near_branch64() as u32;
                let leaves = m == Mnemonic::Call || !(from..to).contains(&target);
                if let (true, Some(&object)) = (leaves, known.get(&Register::RCX)) {
                    return Some((target, object));
                }
            }
            if m == Mnemonic::Jmp {
                return None;
            }
            known.retain(|&r, _| !is_volatile(r));
            continue;
        }
        if m == Mnemonic::Ret {
            return None;
        }
        if i.op_count() == 0 || i.op0_kind() != OpKind::Register {
            continue;
        }
        let to = i.op0_register().full_register();
        let wide = i.op0_register().size() == 8;
        let behind = known.get(&i.memory_base()).copied();
        let by = i.memory_displacement64() as i64;
        let plain = i.memory_index() == Register::None;
        let new = match (m, i.op1_kind()) {
            (Mnemonic::Cmp | Mnemonic::Test | Mnemonic::Push, _) => continue,
            (Mnemonic::Mov, OpKind::Register) if wide => known.get(&i.op1_register()).copied(),
            (Mnemonic::Mov, OpKind::Memory) if wide && plain => match behind {
                Some(Found::InFrame(at)) => Some(Found::Behind {
                    slot: at + by,
                    offset: 0,
                }),
                _ => None,
            },
            (Mnemonic::Lea, _) if plain => behind.map(|f| shift(f, by)),
            (Mnemonic::Add, OpKind::Immediate8to64 | OpKind::Immediate32to64) => {
                known.get(&to).map(|&f| shift(f, i.immediate(1) as i64))
            }
            (Mnemonic::Sub, OpKind::Immediate8to64 | OpKind::Immediate32to64) => known
                .get(&to)
                .map(|&f| shift(f, (i.immediate(1) as i64).wrapping_neg())),
            _ => None,
        };
        match new {
            Some(found) => known.insert(to, found),
            None => known.remove(&to),
        };
    }
    None
}

/// The function saves its first argument in the slot that the caller left for it, and writes
/// nothing else there.
fn keeps_first_argument(program: &Program<'_>, rf: RuntimeFunction) -> bool {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Held {
        Stack(i64),
        First,
    }
    const HOME: i64 = 8;
    let mut known: HashMap<Register, Held> = HashMap::from([
        (Register::RSP, Held::Stack(0)),
        (Register::RCX, Held::First),
    ]);
    let mut frame: Option<Held> = None;
    let mut saved = false;
    for (n, i) in code(program, rf.begin, rf.end).enumerate() {
        let m = i.mnemonic();
        let first = |kind| i.op_count() > 0 && i.op0_kind() == kind;
        // A clean-up function itself: its frame is the parent's.
        if n < 11 && first(OpKind::Register) && i.op0_register() == Register::RBP {
            let copies = m == Mnemonic::Mov && i.op1_register() == Register::RDX;
            if copies || m == Mnemonic::Lea && i.memory_base() == Register::RDX {
                return false;
            }
        }
        let place = match known.get(&i.memory_base()) {
            Some(Held::Stack(at)) if i.memory_index() == Register::None => {
                Some(at + i.memory_displacement64() as i64)
            }
            _ => None,
        };
        let writes = !matches!(
            m,
            Mnemonic::Call | Mnemonic::Jmp | Mnemonic::Cmp | Mnemonic::Test | Mnemonic::Push
        );
        if first(OpKind::Memory) && writes && place == Some(HOME) {
            let source = i.op1_register().full_register();
            let first_argument = m == Mnemonic::Mov
                && i.op1_kind() == OpKind::Register
                && known.get(&source) == Some(&Held::First);
            if !first_argument {
                return false;
            }
            saved = true;
        }
        let moved = |known: &HashMap<Register, Held>, by: i64| match known.get(&Register::RSP) {
            Some(Held::Stack(at)) => Some(Held::Stack(at + by)),
            _ => None,
        };
        let (to, new) = match m {
            Mnemonic::Push => (Register::RSP, moved(&known, -8)),
            Mnemonic::Pop => {
                known.remove(&i.op0_register().full_register());
                (Register::RSP, moved(&known, 8))
            }
            // What follows is reached by a jump, with the frame as the start of the function
            // set it up.
            Mnemonic::Ret => match frame {
                Some(frame) => (Register::RSP, Some(frame)),
                None => continue,
            },
            Mnemonic::Call => {
                known.retain(|&r, _| !is_volatile(r));
                continue;
            }
            Mnemonic::Cmp | Mnemonic::Test => continue,
            _ if !first(OpKind::Register) => continue,
            _ => {
                let to = i.op0_register().full_register();
                let wide = i.op0_register().size() == 8;
                let immediate = matches!(
                    i.op1_kind(),
                    OpKind::Immediate8to64 | OpKind::Immediate32to64
                );
                let new = match m {
                    Mnemonic::Mov if wide && i.op1_kind() == OpKind::Register => {
                        known.get(&i.op1_register()).copied()
                    }
                    Mnemonic::Mov if saved && place == Some(HOME) => Some(Held::First),
                    Mnemonic::Lea => place.map(Held::Stack),
                    Mnemonic::Add if to == Register::RSP && immediate => {
                        moved(&known, i.immediate(1) as i64)
                    }
                    Mnemonic::Sub if to == Register::RSP && immediate => {
                        let new = moved(&known, (i.immediate(1) as i64).wrapping_neg());
                        frame = frame.or(new);
                        new
                    }
                    _ => None,
                };
                (to, new)
            }
        };
        match new {
            Some(held) => known.insert(to, held),
            None => known.remove(&to),
        };
    }
    saved
}
