//! The functions of a program and the pointers to code in its data.
//!
//! The exception directory lists most functions. Added to them are the pieces that a compiler
//! moved elsewhere without a link back (another function jumps into their middle), and the
//! functions without unwind data that something calls or points at.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind};
use sledgehammer_scan::pe::{is_scrambled, PeImage};
use sledgehammer_scan::rva::Rva;

/// `IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE`.
const WRITE_OR_EXECUTE: u32 = 0xA000_0000;
/// Longest function without unwind data.
const MAX_LEAF: u32 = 4096;
/// Bytes read of a function that is only known from a class table.
const SHORT: u32 = 256;
/// Links from a moved piece to its function that are followed.
const MAX_LINKS: usize = 8;

/// One function: where it starts and the ranges it consists of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Function {
    pub start: u32,
    pub ranges: Vec<(u32, u32)>,
}

/// `(start, end, characteristics)` of the sections.
#[derive(Debug, Clone)]
pub(crate) struct Layout(Vec<(u32, u32, u32)>);

impl Layout {
    fn flags(&self, rva: i64) -> Option<u32> {
        let rva = u32::try_from(rva).ok()?;
        let section = self.0.iter().find(|s| rva >= s.0 && rva < s.1)?;
        Some(section.2)
    }

    /// Inside any section.
    pub fn inside(&self, rva: i64) -> bool {
        self.flags(rva).is_some()
    }

    pub fn is_code(&self, rva: i64) -> bool {
        self.flags(rva).is_some_and(|f| f & 0x2000_0000 != 0)
    }

    /// In data that the program never writes.
    pub fn is_constant(&self, rva: i64) -> bool {
        self.flags(rva).is_some_and(|f| f & WRITE_OR_EXECUTE == 0)
    }

    /// In data that the program may write.
    pub fn is_variable(&self, rva: i64) -> bool {
        self.inside(rva) && !self.is_constant(rva) && !self.is_code(rva)
    }
}

/// What a pass over the whole program needs to know about the file.
#[derive(Debug)]
pub(crate) struct Program<'a> {
    pub image: &'a PeImage<'a>,
    /// Sorted by start.
    pub functions: Vec<Function>,
    /// `(place, target)` of every aligned pointer to code outside code sections, sorted.
    pub code_pointers: Vec<(u32, u32)>,
    pub layout: Layout,
    /// The file holds a real share of the code in another form. In an ordinary program the few
    /// functions that look so have data behind their code.
    scrambled: bool,
}

impl<'a> Program<'a> {
    pub fn new(image: &'a PeImage<'a>) -> Self {
        let sections = image
            .sections()
            .iter()
            .map(|s| {
                let size = s.virtual_size.max(s.raw_size);
                (
                    s.virtual_address,
                    s.virtual_address + size,
                    s.characteristics,
                )
            })
            .collect();
        let code = image.scrambled_code(0..u32::MAX);
        let mut program = Program {
            image,
            functions: Vec::new(),
            code_pointers: Vec::new(),
            layout: Layout(sections),
            scrambled: code.scrambled * 100 >= code.functions.max(1),
        };
        program.code_pointers = program.find_code_pointers();
        program.functions = Listing::new(&program).functions();
        program
    }

    /// Adds short functions that a class table names. One can stand inside the range that the
    /// exception directory gives for something else.
    pub fn add(&mut self, starts: impl IntoIterator<Item = u32>) {
        let known: BTreeSet<u32> = self.functions.iter().map(|f| f.start).collect();
        let new: BTreeSet<u32> = starts.into_iter().filter(|s| !known.contains(s)).collect();
        self.functions.extend(new.into_iter().map(|start| Function {
            start,
            ranges: vec![(start, start.saturating_add(SHORT))],
        }));
        self.functions.sort_unstable_by_key(|f| f.start);
    }

    /// The file holds these bytes of code in another form.
    fn is_scrambled(&self, bytes: &[u8]) -> bool {
        self.scrambled && is_scrambled(bytes)
    }

    /// The ranges of a function whose code can be read. Many ranges are too short to be judged
    /// alone, so all of them are judged together, too.
    pub fn readable(&self, function: &Function) -> Vec<(u32, u32)> {
        let mut ranges = function.ranges.clone();
        if self.scrambled {
            let all = ranges.iter().map(|r| self.bytes(r.0, r.1));
            if is_scrambled(&all.collect::<Vec<_>>().concat()) {
                return Vec::new();
            }
            ranges.retain(|r| !is_scrambled(self.bytes(r.0, r.1)));
        }
        ranges
    }

    pub fn inside(&self, rva: i64) -> bool {
        self.layout.inside(rva)
    }

    pub fn is_code(&self, rva: i64) -> bool {
        self.layout.is_code(rva)
    }

    pub fn is_constant(&self, rva: i64) -> bool {
        self.layout.is_constant(rva)
    }

    pub fn read_u64(&self, rva: i64) -> Option<u64> {
        self.image.read_u64(Rva(u32::try_from(rva).ok()?))
    }

    pub fn read_u32(&self, rva: i64) -> Option<u32> {
        let bytes = self.image.read(Rva(u32::try_from(rva).ok()?), 4)?;
        Some(u32::from_le_bytes(bytes.try_into().ok()?))
    }

    /// The bytes of `from..to`, as many of them as the file holds.
    pub fn bytes(&self, from: u32, to: u32) -> &'a [u8] {
        let Some(section) = self.image.section_for(u64::from(from)) else {
            return &[];
        };
        let bytes = self.image.section_bytes(section).unwrap_or_default();
        let at = |rva: u32| (rva.saturating_sub(section.virtual_address) as usize).min(bytes.len());
        &bytes[at(from)..at(to).max(at(from))]
    }

    /// The RVA that a pointer stored in the program leads to.
    pub fn pointed(&self, value: u64) -> i64 {
        value.wrapping_sub(self.image.image_base()) as i64
    }

    /// The code that the pointer at `place` leads to.
    pub fn code_pointer(&self, place: u32) -> Option<u32> {
        let at = self
            .code_pointers
            .binary_search_by_key(&place, |p| p.0)
            .ok()?;
        Some(self.code_pointers[at].1)
    }

    fn find_code_pointers(&self) -> Vec<(u32, u32)> {
        let mut found = Vec::new();
        for (section, bytes) in self.image.data_sections() {
            for (n, word) in bytes.as_chunks::<8>().0.iter().enumerate() {
                let value = u64::from_le_bytes(*word);
                let target = self.pointed(value);
                if target > 0 && self.is_code(target) {
                    found.push((section.virtual_address + 8 * n as u32, target as u32));
                }
            }
        }
        found.sort_unstable();
        found
    }
}

/// Where a jump that leaves its range goes: the range it comes from, and whether it can only
/// be a jump into the middle of a function.
type JumpIn = (usize, bool);

struct Listing<'p, 'a> {
    program: &'p Program<'a>,
    /// Ranges of the exception directory, sorted.
    ranges: Vec<(u32, u32)>,
    /// `piece -> function` as the exception directory links them.
    chained: Vec<(u32, u32)>,
    /// Code that something calls or points at.
    called: BTreeSet<u32>,
    /// Jumps into another range, by that range.
    jumps: BTreeMap<usize, Vec<JumpIn>>,
}

impl<'p, 'a> Listing<'p, 'a> {
    fn new(program: &'p Program<'a>) -> Self {
        let image = program.image;
        let (mut ranges, mut chained) = (Vec::new(), Vec::new());
        for rf in (0..image.runtime_function_count()).filter_map(|i| image.runtime_function(i)) {
            if !program.is_code(i64::from(rf.begin)) {
                continue;
            }
            ranges.push((rf.begin, rf.end));
            if let Some(Rva(start)) = image.primary_function_start(rf) {
                if start != rf.begin {
                    chained.push((rf.begin, start));
                }
            }
        }
        ranges.sort_unstable();
        ranges.dedup();
        Listing {
            program,
            ranges,
            chained,
            called: BTreeSet::new(),
            jumps: BTreeMap::new(),
        }
    }

    /// The range that holds `rva`.
    fn owner(&self, rva: u32) -> Option<usize> {
        let at = self.ranges.partition_point(|r| r.0 <= rva).checked_sub(1)?;
        (rva < self.ranges[at].1).then_some(at)
    }

    /// Notes what the code in `from..to` calls, points at and jumps to. Reading ends at the
    /// end of the function when `range` is not given.
    fn scan(&mut self, from: u32, to: u32, range: Option<usize>) {
        let program = self.program;
        let bytes = program.bytes(from, to);
        let mut decoder = Decoder::with_ip(64, bytes, u64::from(from), DecoderOptions::NONE);
        let mut insn = Instruction::default();
        while decoder.can_decode() {
            decoder.decode_out(&mut insn);
            if insn.is_invalid() {
                if range.is_none() {
                    return;
                }
                continue;
            }
            match insn.flow_control() {
                FlowControl::Call if insn.op0_kind() == OpKind::NearBranch64 => {
                    self.call(insn.near_branch64());
                }
                FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch => {
                    let always = insn.flow_control() == FlowControl::UnconditionalBranch;
                    let target = insn.near_branch64() as u32;
                    if target < from || target >= to {
                        if let Some(owner) = self.owner(target) {
                            if let Some(range) = range {
                                let middle = !always || target != self.ranges[owner].0;
                                self.jumps.entry(owner).or_default().push((range, middle));
                            }
                        } else if always && program.is_code(i64::from(target)) {
                            self.called.insert(target);
                        }
                    }
                    if range.is_none() && always {
                        return;
                    }
                }
                FlowControl::Return | FlowControl::IndirectBranch if range.is_none() => return,
                _ if insn.mnemonic() == Mnemonic::Lea && insn.is_ip_rel_memory_operand() => {
                    self.call(insn.ip_rel_memory_address());
                }
                _ => {}
            }
        }
    }

    fn call(&mut self, target: u64) {
        if self.program.is_code(target as i64) {
            self.called.insert(target as u32);
        }
    }

    fn functions(mut self) -> Vec<Function> {
        self.called
            .extend(self.program.code_pointers.iter().map(|p| p.1));
        self.called.extend(exports(self.program));
        for range in 0..self.ranges.len() {
            let (from, to) = self.ranges[range];
            // Random bytes would give targets that are none, and cut real functions in two.
            if !self.program.is_scrambled(self.program.bytes(from, to)) {
                self.scan(from, to, Some(range));
            }
        }
        let leaves = self.leaves();
        let parents = self.parents();
        let root = |mut at: usize| {
            for _ in 0..MAX_LINKS {
                match parents.get(&at) {
                    Some(&next) if next != at => at = next,
                    _ => break,
                }
            }
            at
        };
        let mut functions: BTreeMap<u32, Vec<(u32, u32)>> = BTreeMap::new();
        for (at, &range) in self.ranges.iter().enumerate() {
            let start = self.ranges[root(at)].0;
            functions.entry(start).or_default().push(range);
        }
        for (n, &start) in leaves.iter().enumerate() {
            let section = self.program.layout.0.iter();
            let mut end = section
                .filter(|s| start >= s.0 && start < s.1)
                .map(|s| s.1)
                .next()
                .unwrap_or(start);
            let next = self.ranges.partition_point(|r| r.0 <= start);
            if let Some(range) = self.ranges.get(next) {
                end = end.min(range.0);
            }
            if let Some(&leaf) = leaves.get(n + 1) {
                end = end.min(leaf);
            }
            let end = end.min(start.saturating_add(MAX_LEAF));
            functions.entry(start).or_insert(vec![(start, end)]);
        }
        functions
            .into_iter()
            .map(|(start, ranges)| Function { start, ranges })
            .collect()
    }

    /// Functions outside the exception directory that something calls, sorted.
    fn leaves(&mut self) -> Vec<u32> {
        let mut leaves = BTreeSet::new();
        let mut work: Vec<u32> = self.called.iter().copied().collect();
        while let Some(start) = work.pop() {
            if self.owner(start).is_some() || !leaves.insert(start) {
                continue;
            }
            let known = std::mem::take(&mut self.called);
            let end = self.program.layout.0.iter().find(|s| start < s.1);
            let end = end.map_or(start, |s| s.1.min(start.saturating_add(MAX_LEAF)));
            self.scan(start, end, None);
            let new = std::mem::replace(&mut self.called, known);
            work.extend(new.iter().filter(|t| !leaves.contains(t)));
            self.called.extend(new);
        }
        leaves.into_iter().collect()
    }

    /// The range of the function that each moved piece belongs to.
    fn parents(&self) -> HashMap<usize, usize> {
        let mut parents = HashMap::new();
        for (&piece, jumps) in &self.jumps {
            if self.called.contains(&self.ranges[piece].0) {
                continue;
            }
            if let Some(&(from, _)) = jumps.iter().find(|j| j.1) {
                if from != piece {
                    parents.insert(piece, from);
                }
            }
        }
        for &(piece, start) in &self.chained {
            if let (Some(piece), Some(owner)) = (self.owner(piece), self.owner(start)) {
                if piece != owner {
                    parents.insert(piece, owner);
                }
            }
        }
        parents
    }
}

/// The functions that a library offers to others.
fn exports(program: &Program<'_>) -> Vec<u32> {
    let list = || {
        let headers = program.image.headers();
        let word = |at: usize| {
            let bytes = headers.get(at..at + 4)?;
            Some(u32::from_le_bytes(bytes.try_into().ok()?))
        };
        // The first data directory of a 64-bit file.
        let start = word(0x3C)? as usize;
        let table = i64::from(word(start + 24 + 112)?);
        if table == 0 {
            return None;
        }
        let count = program.read_u32(table + 20)?.min(1 << 16);
        let functions = i64::from(program.read_u32(table + 28)?);
        let all = (0..i64::from(count)).filter_map(|n| program.read_u32(functions + 4 * n));
        Some(all.filter(|&f| program.is_code(i64::from(f))).collect())
    };
    list().unwrap_or_default()
}
