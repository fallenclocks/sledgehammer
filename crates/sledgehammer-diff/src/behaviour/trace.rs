//! Runs a function on made-up inputs and records what it does.
//!
//! The same four inputs go to every function of both builds. Each input fills the
//! objects a function is handed with its own pattern: pointers, zeros, small numbers, or
//! a mix. What is recorded does not depend on where the linker put things: which bytes
//! of an object were read, what was left written, the return value, constants read from
//! the image, class names of vtables, and the system and virtual calls made on the way.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::hash::{BuildHasherDefault, Hasher};

use iced_x86::{Decoder, DecoderOptions, Instruction};
use sledgehammer_scan::pe::PeImage;

use sledgehammer_emu::cpu::{is_valid, Cpu, Memory, R8, R9, RAX, RCX, RDX, RSP};

const INPUTS: usize = 4;
/// Jumps, calls and returns one input may take. Loops over made-up data rarely end by
/// themselves, and two compilers' versions of one loop take the same number of turns, not
/// of instructions.
const MAX_JUMPS: usize = 500;
/// Instructions one input may take, for code that hardly jumps.
const MAX_STEPS: usize = 20_000;
/// Calls out of the image one input may make.
const MAX_OUTSIDE_CALLS: usize = 40;
/// Observations kept per function, of what it read from objects and as many of everything
/// else: the lowest hashes, so that two functions that do the same keep the same ones. One
/// share for both would let a loop's reads crowd out the one field it writes.
const SKETCH: usize = 128;
/// Observations of either share one function may make before the rest are ignored.
const MAX_OBSERVED: usize = 3_000;

// The made-up address space. None of it can meet an image, whose base and size are far
// below `OBJECTS`.
const NULL_PAGE: u64 = 0x1_0000;
const OBJECTS: u64 = 0x20_0000_0000;
const OBJECTS_SIZE: u64 = 4 << 20;
const FRESH: u64 = 0x30_0000_0000;
const FRESH_SIZE: u64 = 1 << 20;
const THREAD: u64 = 0x40_0000_0000;
const THREAD_SIZE: u64 = 0x4000;
const IMPORTS: u64 = 0x50_0000_0000;
const RETURNED: u64 = 0x60_0000_0000;
const STACK: u64 = 0x7FF0_0000_0000;
const STACK_SIZE: u64 = 1 << 20;
/// Largest block a made-up allocation or copy handles.
const MAX_BLOCK: u64 = 0x1_0000;

/// What one function does, as hashes of its observations, ascending.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Sketch(pub(super) Box<[u32]>);

fn mix(mut x: u64) -> u64 {
    x ^= x >> 33;
    x = x.wrapping_mul(0xFF51_AFD7_ED55_8CCD);
    x ^= x >> 33;
    x = x.wrapping_mul(0xC4CE_B9FE_1A85_EC53);
    x ^ x >> 33
}

fn hash(parts: &[u64]) -> u64 {
    parts
        .iter()
        .enumerate()
        .fold(parts.len() as u64, |h, (i, &p)| {
            mix(h.wrapping_add(p.wrapping_mul(2 * i as u64 + 1)))
        })
}

fn hash_bytes(bytes: &[u8]) -> u64 {
    bytes
        .iter()
        .fold(5, |h, &b| mix(u64::wrapping_add(h, u64::from(b))))
}

/// Hashes the word addresses of [`Space::written`]; they need no protection from
/// crafted keys, only speed.
#[derive(Default)]
struct WordHasher(u64);

impl Hasher for WordHasher {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, bytes: &[u8]) {
        self.0 = mix(self.0 ^ hash_bytes(bytes));
    }
    fn write_u32(&mut self, x: u32) {
        self.write_u64(u64::from(x));
    }
    fn write_u64(&mut self, x: u64) {
        self.0 = mix(self.0 ^ x);
    }
}

type Observed = HashSet<u32, BuildHasherDefault<WordHasher>>;
type Words<V> = HashMap<u64, V, BuildHasherDefault<WordHasher>>;

struct Span<'a> {
    start: u64,
    end: u64,
    bytes: &'a [u8],
    executable: bool,
}

/// The image as the interpreter reads it, shared by every thread.
pub(super) struct Program<'a> {
    base: u64,
    size: u64,
    spans: Vec<Span<'a>>,
    /// Import address table slots and what they hold.
    imports: BTreeMap<u64, usize>,
    import_names: Vec<String>,
}

impl<'a> Program<'a> {
    pub(super) fn new(image: &'a PeImage<'a>) -> Self {
        let spans = image
            .sections()
            .iter()
            .filter_map(|s| {
                let start = u64::from(s.virtual_address);
                Some(Span {
                    start,
                    end: start + u64::from(s.virtual_size.max(s.raw_size)),
                    bytes: image.section_bytes(s)?,
                    executable: s.is_executable(),
                })
            })
            .collect();
        let mut imports = BTreeMap::new();
        let mut import_names = Vec::new();
        for slot in image.imports().into_iter().flat_map(|t| t.slots) {
            imports.insert(u64::from(slot.iat_rva), import_names.len());
            import_names.push(slot.symbol);
        }
        Self {
            base: image.image_base(),
            size: u64::from(image.size_of_image()),
            spans,
            imports,
            import_names,
        }
    }

    /// Offset of an address inside the image.
    fn rva(&self, address: u64) -> Option<u64> {
        address.checked_sub(self.base).filter(|r| *r < self.size)
    }

    fn span(&self, rva: u64) -> Option<&Span<'a>> {
        self.spans.iter().find(|s| (s.start..s.end).contains(&rva))
    }

    /// Eight bytes of the file at `rva`. What the file does not hold reads as zero.
    fn word(&self, rva: u64) -> u64 {
        let mut out = [0; 8];
        if let Some(s) = self.span(rva) {
            let at = (rva - s.start) as usize;
            if let Some(from) = s.bytes.get(at..) {
                let n = from.len().min(8);
                out[..n].copy_from_slice(&from[..n]);
            }
        }
        u64::from_le_bytes(out)
    }

    /// Eight bytes at an aligned `rva`, with import slots filled in.
    fn loaded_word(&self, rva: u64) -> u64 {
        self.imports
            .get(&rva)
            .map_or_else(|| self.word(rva), |&i| IMPORTS + 16 * i as u64)
    }

    /// A name for an address in the image that does not change when things move: the
    /// class of a vtable, the bytes of a constant, or just "somewhere in the image".
    fn name_of(&self, address: u64) -> u64 {
        const SOMEWHERE: u64 = 79;
        let Some(rva) = self.rva(address) else {
            return SOMEWHERE;
        };
        if self.span(rva).is_none_or(|s| s.executable) {
            return SOMEWHERE;
        }
        // The slot before a vtable points at its locator, which names the class.
        let locator = rva
            .checked_sub(8)
            .and_then(|r| self.rva(self.word(r)))
            .filter(|&l| self.word(l) & 0xFFFF_FFFF == 1);
        if let Some(l) = locator {
            let class = self.word(l + 12) & 0xFFFF_FFFF;
            let name: Vec<u8> = (0..40)
                .flat_map(|i| self.word(class + 16 + i * 8).to_le_bytes())
                .take_while(|&b| b != 0)
                .collect();
            if class != 0 && !name.is_empty() {
                return hash(&[77, hash_bytes(&name)]);
            }
        }
        let bytes = self.word(rva);
        if self.rva(bytes).is_some() {
            SOMEWHERE
        } else {
            hash(&[78, bytes])
        }
    }

    fn decode(&self, address: u64) -> Option<Instruction> {
        let rva = self.rva(address)?;
        let span = self.span(rva).filter(|s| s.executable)?;
        let code = span.bytes.get((rva - span.start) as usize..)?;
        let code = &code[..code.len().min(15)];
        let ins = Decoder::with_ip(64, code, address, DecoderOptions::NONE).decode();
        Some(ins)
    }

    fn is_code(&self, address: u64) -> bool {
        self.rva(address)
            .and_then(|r| self.span(r))
            .is_some_and(|s| s.executable)
    }
}

/// Kinds of observation. The values are part of the hash and otherwise mean nothing.
#[derive(Clone, Copy)]
enum Seen {
    ObjectRead = 1,
    NullWrite,
    NullRead,
    ImageWritePointer,
    ImageWrite,
    ImageReadPointer,
    ImageRead,
    Import,
    VirtualCall,
    VirtualCallObject,
    ReturnPointer,
    ReturnByte,
    ReturnHalf,
    ReturnWhole,
    Returned,
    Stopped,
    Wrote,
    WrotePointer,
}

/// Memory of one run, and the observations made through it.
struct Space<'p, 'a> {
    program: &'p Program<'a>,
    input: usize,
    /// Written words outside the stack, with one bit per half that was touched.
    written: Words<(u64, u8)>,
    stack: Vec<u8>,
    /// Lowest stack offset written, so that a new run clears only what was used.
    stack_low: usize,
    fresh: u64,
    reads: Observed,
    others: Observed,
}

/// A pointer to somewhere among the made-up objects.
fn object_at(h: u64) -> u64 {
    OBJECTS + ((h % (OBJECTS_SIZE - 0x2_0000)) & !15) + 0x1_0000
}

fn inside(address: u64, size: u64, start: u64, len: u64) -> bool {
    address >= start && address - start <= len && len - (address - start) >= size
}

impl Space<'_, '_> {
    fn note(&mut self, kind: Seen, a: u64, b: u64) {
        let seen = if matches!(kind, Seen::ObjectRead) {
            &mut self.reads
        } else {
            &mut self.others
        };
        if seen.len() < MAX_OBSERVED {
            let h = hash(&[self.input as u64, kind as u64, a, b]);
            seen.insert(h as u32);
        }
    }

    /// What a word of a made-up object holds before anyone writes it.
    fn pattern(&self, word: u64) -> u64 {
        let h = hash(&[100 + self.input as u64, word - OBJECTS]);
        let small = |bits: u64| (h & bits) | (h >> 8 & bits) << 32;
        match self.input {
            0 => object_at(h),
            1 => 0,
            2 => small(3),
            _ if h >> 40 & 1 == 1 => object_at(h),
            _ => small(7),
        }
    }

    fn thread_word(at: u64) -> u64 {
        match at {
            0x08 => STACK + STACK_SIZE,
            0x10 => STACK,
            0x30 => THREAD,
            0x58 => THREAD + 0x1000,
            0x1000..0x1200 => THREAD + 0x2000,
            _ => 0,
        }
    }

    /// The aligned word at `at`, or `None` outside every region.
    fn word(&self, at: u64) -> Option<u64> {
        if let Some(&(v, _)) = self.written.get(&at) {
            return Some(v);
        }
        if let Some(rva) = self.program.rva(at) {
            self.program.span(rva)?;
            return Some(self.program.loaded_word(rva));
        }
        if inside(at, 8, OBJECTS, OBJECTS_SIZE) {
            Some(self.pattern(at))
        } else if at < NULL_PAGE || inside(at, 8, FRESH, FRESH_SIZE) {
            Some(0)
        } else if inside(at, 8, THREAD, THREAD_SIZE) {
            Some(Self::thread_word(at - THREAD))
        } else {
            None
        }
    }

    fn stack_offset(address: u64, size: usize) -> Option<usize> {
        inside(address, size as u64, STACK, STACK_SIZE).then(|| (address - STACK) as usize)
    }

    /// Reads without recording anything.
    fn peek(&self, address: u64, size: usize) -> Option<u128> {
        let mut out = [0u8; 16];
        if let Some(at) = Self::stack_offset(address, size) {
            out[..size].copy_from_slice(&self.stack[at..at + size]);
            return Some(u128::from_le_bytes(out));
        }
        address.checked_add(size as u64)?;
        let mut done = 0;
        while done < size {
            let at = address + done as u64;
            let skip = (at & 7) as usize;
            let n = (8 - skip).min(size - done);
            let word = self.word(at & !7)?.to_le_bytes();
            out[done..done + n].copy_from_slice(&word[skip..skip + n]);
            done += n;
        }
        Some(u128::from_le_bytes(out))
    }

    /// Writes without recording anything but the touched halves.
    fn poke(&mut self, address: u64, size: usize, value: u128) -> Option<()> {
        let bytes = value.to_le_bytes();
        if let Some(at) = Self::stack_offset(address, size) {
            self.stack[at..at + size].copy_from_slice(&bytes[..size]);
            self.stack_low = self.stack_low.min(at);
            return Some(());
        }
        address.checked_add(size as u64)?;
        if self
            .program
            .rva(address)
            .and_then(|r| self.program.span(r))
            .is_some_and(|s| s.executable)
        {
            return None;
        }
        let mut done = 0;
        while done < size {
            let at = address + done as u64;
            let skip = (at & 7) as usize;
            let n = (8 - skip).min(size - done);
            let mut word = self.word(at & !7)?.to_le_bytes();
            word[skip..skip + n].copy_from_slice(&bytes[done..done + n]);
            let halves = u8::from(skip < 4) | u8::from(skip + n > 4) << 1;
            let entry = self.written.entry(at & !7).or_default();
            *entry = (u64::from_le_bytes(word), entry.1 | halves);
            done += n;
        }
        Some(())
    }

    fn note_read(&mut self, address: u64, size: usize, value: u128) {
        if let Some(rva) = self.program.rva(address) {
            for i in 0..size.div_ceil(8) {
                let n = (size - i * 8).min(8);
                let v = (value >> (i * 64)) as u64;
                let slot = rva + i as u64 * 8;
                if n == 8 && self.program.rva(v).is_some() {
                    let name = self.program.name_of(v);
                    self.note(Seen::ImageReadPointer, name, 0);
                } else if n < 8 || !self.program.imports.contains_key(&slot) {
                    self.note(Seen::ImageRead, v, n as u64);
                }
            }
            return;
        }
        let kind = if inside(address, 1, OBJECTS, OBJECTS_SIZE) {
            Seen::ObjectRead
        } else if address < NULL_PAGE {
            Seen::NullRead
        } else {
            return;
        };
        let end = address + size as u64;
        for at in (address & !3..end).step_by(4) {
            self.note(kind, at, 0);
        }
    }

    fn note_write(&mut self, address: u64, size: usize, value: u128) {
        let v = value as u64;
        if self.program.rva(address).is_some() {
            if size == 8 && self.program.rva(v).is_some() {
                let name = self.program.name_of(v);
                self.note(Seen::ImageWritePointer, name, 0);
            } else {
                self.note(Seen::ImageWrite, v, 0);
            }
        } else if address < NULL_PAGE {
            self.note(Seen::NullWrite, address & !3, v & 0xFFFF_FFFF);
        }
        // What is left in the objects is recorded at the end, by `note_objects`.
    }

    /// Records what the run left in the objects it was handed.
    fn note_objects(&mut self) {
        let mut left: Vec<(u64, u64, u8)> = self
            .written
            .iter()
            .filter(|(at, _)| inside(**at, 8, OBJECTS, OBJECTS_SIZE))
            .map(|(&at, &(v, halves))| (at, v, halves))
            .collect();
        // In address order: past `MAX_OBSERVED` the order decides what is kept.
        left.sort_unstable();
        for (at, v, halves) in left {
            if let Some(name) = self.pointer_name(v) {
                self.note(Seen::WrotePointer, at, name);
                continue;
            }
            for half in 0..2 {
                if halves >> half & 1 == 1 {
                    let x = v >> (32 * half) & 0xFFFF_FFFF;
                    self.note(Seen::Wrote, at + 4 * half, x);
                }
            }
        }
    }

    /// A stable name for a value that is an address of the image or the stack.
    fn pointer_name(&self, v: u64) -> Option<u64> {
        if self.program.rva(v).is_some() {
            Some(self.program.name_of(v))
        } else if inside(v, 0, STACK, STACK_SIZE) {
            Some(1)
        } else {
            None
        }
    }

    fn allocate(&mut self, size: u64) -> u64 {
        let size = size.min(MAX_BLOCK);
        if self.fresh + size + 32 > FRESH_SIZE {
            self.fresh = 0;
        }
        let at = FRESH + self.fresh;
        self.fresh += (size + 31) & !15;
        at
    }

    /// Stands in for a system or runtime library function.
    fn import(&mut self, name: &str, cpu: &Cpu) -> u64 {
        self.note(Seen::Import, hash_bytes(name.as_bytes()), 0);
        let (a, b, c) = (cpu.gpr[RCX], cpu.gpr[RDX], cpu.gpr[R8]);
        match name {
            "HeapAlloc" => self.allocate(c),
            "malloc" | "CoTaskMemAlloc" => self.allocate(a),
            "memcpy" | "memmove" | "memset" => {
                if c <= MAX_BLOCK {
                    let bytes: Option<Vec<u8>> = (0..c)
                        .map(|i| {
                            if name == "memset" {
                                Some(b as u8)
                            } else {
                                self.peek(b.checked_add(i)?, 1).map(|v| v as u8)
                            }
                        })
                        .collect();
                    for (i, byte) in bytes.into_iter().flatten().enumerate() {
                        if self
                            .poke(a.wrapping_add(i as u64), 1, u128::from(byte))
                            .is_none()
                        {
                            break;
                        }
                    }
                }
                a
            }
            _ => 0,
        }
    }
}

impl Memory for Space<'_, '_> {
    fn read(&mut self, address: u64, size: usize) -> Option<u128> {
        let value = self.peek(address, size)?;
        if Self::stack_offset(address, size).is_none() {
            self.note_read(address, size, value);
        }
        Some(value)
    }

    fn write(&mut self, address: u64, size: usize, value: u128) -> Option<()> {
        self.poke(address, size, value)?;
        if Self::stack_offset(address, size).is_none() {
            self.note_write(address, size, value);
        }
        Some(())
    }

    fn gs_base(&self) -> u64 {
        THREAD
    }
}

const CACHED: usize = 1 << 14;

/// Runs functions of one program, one after another, on one thread.
pub(super) struct Runner<'p, 'a> {
    space: Space<'p, 'a>,
    /// Decoded instructions by address, the newest per slot.
    decoded: Vec<Instruction>,
}

impl<'p, 'a> Runner<'p, 'a> {
    pub(super) fn new(program: &'p Program<'a>) -> Self {
        Self {
            space: Space {
                program,
                input: 0,
                written: Words::default(),
                stack: vec![0; STACK_SIZE as usize],
                stack_low: STACK_SIZE as usize,
                fresh: 0,
                reads: Observed::default(),
                others: Observed::default(),
            },
            decoded: vec![Instruction::default(); CACHED],
        }
    }

    /// Runs the function at `rva` on every input.
    pub(super) fn sketch(&mut self, rva: u32) -> Sketch {
        self.space.reads.clear();
        self.space.others.clear();
        for input in 0..INPUTS {
            self.run(rva, input);
        }
        let lowest = |seen: &Observed| {
            let mut seen: Vec<u32> = seen.iter().copied().collect();
            seen.sort_unstable();
            seen.truncate(SKETCH);
            seen
        };
        let mut kept = lowest(&self.space.reads);
        kept.extend(lowest(&self.space.others));
        kept.sort_unstable();
        kept.dedup();
        Sketch(kept.into())
    }

    fn reset(&mut self, input: usize) {
        let space = &mut self.space;
        space.input = input;
        space.written.clear();
        space.stack[space.stack_low..].fill(0);
        space.stack_low = STACK_SIZE as usize;
        space.fresh = 0;
    }

    fn start(&mut self, rva: u32, input: usize) -> Cpu {
        let object = |i: u64| OBJECTS + 0x2_0000 * (i + 1);
        let mut cpu = Cpu::default();
        cpu.rip = self.space.program.base.wrapping_add(u64::from(rva));
        let sp = STACK + STACK_SIZE - 0x1000 - 8;
        cpu.gpr[RSP] = sp;
        let arguments = match input {
            2 => [object(0), 1, 2, 3],
            3 => [object(0), object(1), 5, object(3)],
            _ => [object(0), object(1), object(2), object(3)],
        };
        for (register, value) in [RCX, RDX, R8, R9].into_iter().zip(arguments) {
            cpu.gpr[register] = value;
        }
        for (register, value) in cpu.xmm.iter_mut().zip([1.5f64, 2.5, 3.5, 4.5]) {
            *register = u128::from(value.to_bits());
        }
        // Everything below is on the stack, which always takes a write.
        let _ = self.space.poke(sp, 8, u128::from(RETURNED));
        for i in 0..12u64 {
            let value = match input {
                2 => i & 3,
                3 if i & 1 == 1 => object_at(hash(&[9, i])),
                3 => i,
                _ => OBJECTS + 0x10_0000 + i * 0x8000,
            };
            let _ = self.space.poke(sp + 0x28 + i * 8, 8, u128::from(value));
        }
        cpu
    }

    fn fetch(&mut self, address: u64) -> Option<Instruction> {
        let slot = address as usize % CACHED;
        if self.decoded[slot].ip() != address || !is_valid(&self.decoded[slot]) {
            self.decoded[slot] = self.space.program.decode(address)?;
        }
        Some(self.decoded[slot]).filter(is_valid)
    }

    fn run(&mut self, rva: u32, input: usize) {
        self.reset(input);
        let mut cpu = self.start(rva, input);
        let mut outside = 0;
        let mut jumps = 0;
        for _ in 0..MAX_STEPS {
            if cpu.rip == RETURNED {
                break;
            }
            if self.space.program.is_code(cpu.rip) {
                let Some(ins) = self.fetch(cpu.rip) else {
                    break;
                };
                if cpu.step(&ins, &mut self.space).is_err() {
                    break;
                }
                jumps += usize::from(cpu.rip != ins.next_ip());
                if jumps > MAX_JUMPS {
                    break;
                }
                continue;
            }
            outside += 1;
            if outside > MAX_OUTSIDE_CALLS {
                break;
            }
            cpu.gpr[RAX] = self.call_outside(&cpu);
            match cpu.pop(&mut self.space) {
                Ok(back) if back == RETURNED || self.space.program.is_code(back) => cpu.rip = back,
                _ => break,
            }
        }
        if cpu.rip == RETURNED {
            self.space.note(Seen::Returned, 0, 0);
            let v = cpu.gpr[RAX];
            if let Some(name) = self.space.pointer_name(v) {
                self.space.note(Seen::ReturnPointer, name, 0);
            } else {
                // A function that returns a byte or 32 bits leaves the rest undefined.
                self.space.note(Seen::ReturnByte, v & 0xFF, 0);
                self.space.note(Seen::ReturnHalf, v & 0xFFFF_FFFF, 0);
                self.space.note(Seen::ReturnWhole, v, 0);
            }
        } else {
            self.space.note(Seen::Stopped, 0, 0);
        }
        self.space.note_objects();
    }

    /// Answers a call that left the image: an import, or a method of a made-up object.
    fn call_outside(&mut self, cpu: &Cpu) -> u64 {
        let program = self.space.program;
        let import = cpu
            .rip
            .checked_sub(IMPORTS)
            .filter(|at| at % 16 == 0)
            .and_then(|at| program.import_names.get(at as usize / 16));
        if let Some(name) = import {
            return self.space.import(name, cpu);
        }
        self.space.note(Seen::VirtualCall, cpu.rip, 0);
        let this = cpu.gpr[RCX];
        if inside(this, 1, OBJECTS, OBJECTS_SIZE) {
            self.space.note(Seen::VirtualCallObject, cpu.rip, this);
        }
        match self.space.input {
            1 => 0,
            2 => 1,
            _ => object_at(hash(&[11, cpu.rip])),
        }
    }
}
