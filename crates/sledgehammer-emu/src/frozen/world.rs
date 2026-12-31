//! One frozen moment of a running game: its program image, its functions, and every other
//! page of its memory, read when something first needs it.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;

use iced_x86::{Decoder, DecoderOptions, FlowControl, Mnemonic, OpKind, Register};
use sledgehammer_index::leaf;
use sledgehammer_scan::pe::{CodeState, PeImage};
use sledgehammer_scan::rva::Rva;

use super::disk;
use super::library::{self, Library};
use super::{FastMap, FastSet};

/// Bytes in a page.
pub const PAGE: usize = 4096;
/// One page of memory.
pub type Page = [u8; PAGE];

/// Largest program image accepted.
const MAX_IMAGE: u64 = 2 << 30;
/// `IMAGE_SCN_MEM_WRITE`.
const SCN_MEM_WRITE: u32 = 0x8000_0000;
/// Names read from one library's export table.
const MAX_EXPORTS: u32 = 100_000;

/// A run of pages with one protection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Region {
    /// First address, page aligned.
    pub start: u64,
    /// Bytes, a multiple of [`PAGE`].
    pub len: u64,
    /// The game may write here.
    pub writable: bool,
    /// The game may run code from here.
    pub executable: bool,
    /// Memory the game asked for, as opposed to a mapped program file or shared memory.
    pub private: bool,
}

/// Where the frozen memory comes from. Nothing here can change the game.
pub trait Source: Sync {
    /// Every readable region, sorted by address and not overlapping.
    fn regions(&self) -> &[Region];
    /// Fills `into` from `address`. `false` when any byte of it cannot be read.
    fn read(&self, address: u64, into: &mut [u8]) -> bool;
    /// Load addresses of the program and its libraries, the program first.
    fn modules(&self) -> &[u64];
    /// Address of the environment block (TEB) of the thread that functions are run as.
    fn thread(&self) -> u64;
}

/// One function of the game.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Function {
    /// Address of the first byte.
    pub start: u64,
    /// One past the last byte.
    pub end: u64,
}

/// A page that is read when something first needs it; none when that fails.
type LazyPage = OnceLock<Option<Box<Page>>>;

/// The frozen moment. Shared by every thread that runs functions in it.
pub struct World<'s> {
    source: &'s dyn Source,
    /// Pages of each region, filled when first read.
    pages: Vec<Vec<LazyPage>>,
    held: AtomicU64,
    image: Vec<u8>,
    /// Load address of the program.
    pub base: u64,
    /// The addresses that hold the program's code.
    pub code: (u64, u64),
    /// Every known function, sorted by address.
    pub functions: Vec<Function>,
    starts: FastSet<u64>,
    /// Read-only and writable data sections of the image.
    read_only: Vec<(u64, u64)>,
    writable: Vec<(u64, u64)>,
    libraries: FastMap<u64, Library>,
    file_calls: FastMap<u64, disk::Call>,
    /// Start of an address range the game does not use, for the stack and new memory.
    pub(super) scratch: u64,
}

impl<'s> World<'s> {
    /// Reads the program image from `source` and lists its functions.
    ///
    /// # Errors
    /// When the image cannot be read, is not an x64 program, or its code is still packed or
    /// encrypted.
    pub fn new(source: &'s dyn Source) -> Result<Self, String> {
        let base = *source.modules().first().ok_or("the game has no program")?;
        let image = read_image(source, base)?;
        let pe = PeImage::from_mapped(&image, base).map_err(|e| format!("program image: {e}"))?;
        if let CodeState::Unreadable { .. } = pe.code_state() {
            return Err(
                "the game's code is packed or encrypted; this tool leaves it closed".into(),
            );
        }
        let functions = functions(&pe, base);
        if functions.is_empty() {
            return Err("the program lists no functions".into());
        }
        let spans = |keep: fn(bool, bool) -> bool| -> Vec<(u64, u64)> {
            pe.sections()
                .iter()
                .filter(|s| keep(s.is_executable(), s.characteristics & SCN_MEM_WRITE != 0))
                .map(|s| {
                    let start = base + u64::from(s.virtual_address);
                    (start, start + u64::from(s.virtual_size))
                })
                .collect()
        };
        let code = spans(|executable, _| executable);
        let code = (
            code.iter().map(|s| s.0).min().unwrap_or(base),
            code.iter().map(|s| s.1).max().unwrap_or(base),
        );
        let read_only = spans(|executable, writable| !executable && !writable);
        let writable = spans(|executable, writable| !executable && writable);

        let regions = source.regions();
        let mut world = Self {
            source,
            pages: regions
                .iter()
                .map(|r| (0..r.len / PAGE as u64).map(|_| OnceLock::new()).collect())
                .collect(),
            held: AtomicU64::new(0),
            base,
            code,
            starts: functions.iter().map(|f| f.start).collect(),
            functions,
            read_only,
            writable,
            libraries: FastMap::default(),
            file_calls: FastMap::default(),
            scratch: free_range(regions),
            image,
        };
        for &module in &source.modules()[1..] {
            world.name_exports(module);
        }
        world.name_imports();
        Ok(world)
    }

    /// The source of the memory.
    #[must_use]
    pub fn source(&self) -> &'s dyn Source {
        self.source
    }

    /// The program image as loaded.
    ///
    /// # Panics
    /// Never: [`World::new`] has parsed the same bytes.
    #[must_use]
    pub fn image(&self) -> PeImage<'_> {
        PeImage::from_mapped(&self.image, self.base).expect("parsed before")
    }

    /// Bytes of the game's memory that were read and are kept, the program image aside.
    #[must_use]
    pub fn bytes_held(&self) -> u64 {
        self.held.load(Ordering::Relaxed)
    }

    /// The region that holds `address`.
    #[must_use]
    pub fn region(&self, address: u64) -> Option<&Region> {
        self.region_index(address)
            .map(|i| &self.source.regions()[i])
    }

    fn region_index(&self, address: u64) -> Option<usize> {
        let regions = self.source.regions();
        let i = regions
            .partition_point(|r| r.start <= address)
            .checked_sub(1)?;
        (address - regions[i].start < regions[i].len).then_some(i)
    }

    /// The page that starts at `address`, which is page aligned.
    pub(super) fn page(&self, address: u64) -> Option<&Page> {
        if let Some(at) = self.in_image(address) {
            return self.image[at..].first_chunk();
        }
        let i = self.region_index(address)?;
        let n = (address - self.source.regions()[i].start) as usize / PAGE;
        self.pages[i][n]
            .get_or_init(|| {
                let mut page = Box::new([0; PAGE]);
                self.held.fetch_add(PAGE as u64, Ordering::Relaxed);
                self.source.read(address, &mut page[..]).then_some(page)
            })
            .as_deref()
    }

    /// Whether the page that starts at `address` needs no more reading.
    pub(super) fn holds(&self, address: u64) -> bool {
        self.in_image(address).is_some()
            || self.region_index(address).is_some_and(|i| {
                let n = (address - self.source.regions()[i].start) as usize / PAGE;
                self.pages[i][n].get().is_some()
            })
    }

    fn in_image(&self, address: u64) -> Option<usize> {
        let at = usize::try_from(address.checked_sub(self.base)?).ok()?;
        (at < self.image.len()).then_some(at)
    }

    /// Copies memory at `address` into `into`. `false` when some of it is not there.
    #[must_use]
    pub fn read(&self, address: u64, into: &mut [u8]) -> bool {
        let mut done = 0;
        while done < into.len() {
            let at = address.wrapping_add(done as u64);
            let offset = at as usize % PAGE;
            let n = (PAGE - offset).min(into.len() - done);
            let Some(page) = self.page(at - offset as u64) else {
                return false;
            };
            into[done..done + n].copy_from_slice(&page[offset..offset + n]);
            done += n;
        }
        true
    }

    /// The 4 bytes at `address`.
    #[must_use]
    pub fn u32(&self, address: u64) -> Option<u32> {
        let mut b = [0; 4];
        self.read(address, &mut b).then(|| u32::from_le_bytes(b))
    }

    /// The 8 bytes at `address`.
    #[must_use]
    pub fn u64(&self, address: u64) -> Option<u64> {
        let mut b = [0; 8];
        self.read(address, &mut b).then(|| u64::from_le_bytes(b))
    }

    /// Whether `address` is in the program's own code.
    #[must_use]
    pub fn in_code(&self, address: u64) -> bool {
        (self.code.0..self.code.1).contains(&address)
    }

    /// Whether a known function starts at `address`.
    #[must_use]
    pub fn is_function(&self, address: u64) -> bool {
        self.starts.contains(&address)
    }

    /// Whether `address` is in memory the game keeps objects in: its own allocations, not
    /// the image.
    #[must_use]
    pub fn is_heap(&self, address: u64) -> bool {
        self.region(address)
            .is_some_and(|r| r.private && r.writable && !r.executable)
    }

    /// Whether `address` is anywhere in the program's image.
    #[must_use]
    pub fn is_program(&self, address: u64) -> bool {
        self.in_image(address).is_some()
    }

    /// Whether `address` is in the image's writable data.
    #[must_use]
    pub fn is_global(&self, address: u64) -> bool {
        self.writable.iter().any(|s| (s.0..s.1).contains(&address))
    }

    /// The writable data sections of the image.
    #[must_use]
    pub fn globals(&self) -> &[(u64, u64)] {
        &self.writable
    }

    /// Whether `address` is in memory the game writes its own data to: what it allocated, or
    /// the writable part of its image, and not the data of a library.
    #[must_use]
    pub fn is_own_data(&self, address: u64) -> bool {
        self.region(address)
            .is_some_and(|r| r.writable && !r.executable && (r.private || self.is_program(address)))
    }

    /// Whether `address` may be the virtual table of a class: read-only data of the program
    /// that starts with the address of code. Unlike [`World::virtual_table`], the code need
    /// not be a known function, since the shortest ones are listed nowhere.
    #[must_use]
    pub fn is_class_table(&self, address: u64) -> bool {
        address.is_multiple_of(8)
            && self.read_only.iter().any(|s| (s.0..s.1).contains(&address))
            && self.u64(address).is_some_and(|first| self.in_code(first))
    }

    /// The function pointers of a virtual table at `address`: none when it is not one.
    pub fn virtual_table(&self, address: u64) -> impl Iterator<Item = u64> + '_ {
        const MAX_SLOTS: u64 = 200;
        let inside = address.is_multiple_of(8)
            && self.read_only.iter().any(|s| (s.0..s.1).contains(&address));
        (0..if inside { MAX_SLOTS } else { 0 })
            .map_while(move |i| {
                let at = self.in_image(address + i * 8)?;
                Some(u64::from_le_bytes(*self.image[at..].first_chunk()?))
            })
            .take_while(|slot| self.is_function(*slot))
    }

    /// The first arguments that the game's code hands to each of `wanted`, as far as the
    /// code before a direct call says: an address, or what a pointer in memory holds.
    /// `known` are first arguments that the callers themselves were seen with.
    pub(super) fn first_arguments(
        &self,
        wanted: &FastSet<u64>,
        known: &FastMap<u64, Vec<u64>>,
    ) -> FastMap<u64, Vec<u64>> {
        let mut out: FastMap<u64, Vec<u64>> = FastMap::default();
        for (section, bytes) in self.image().code_sections() {
            let start = self.base + u64::from(section.virtual_address);
            for (i, call) in bytes.windows(5).enumerate() {
                if !matches!(call[0], 0xE8 | 0xE9) {
                    continue;
                }
                let distance = i32::from_le_bytes([call[1], call[2], call[3], call[4]]);
                let at = start + i as u64;
                let to = (at + 5).wrapping_add_signed(i64::from(distance));
                if !wanted.contains(&to) {
                    continue;
                }
                let after = self.functions.partition_point(|f| f.start <= at);
                let caller = after.checked_sub(1).map(|n| self.functions[n]);
                let Some(caller) = caller.filter(|f| at < f.end) else {
                    continue;
                };
                let own = known.get(&caller.start).into_iter().flatten().copied();
                for own in own.map(Some).chain([None]) {
                    let first = self.argument_at(&bytes[..i], caller.start, at, own);
                    // What the caller was given itself says nothing.
                    let Some(first) = first.filter(|f| Some(*f) != own) else {
                        continue;
                    };
                    let all = out.entry(to).or_default();
                    if !all.contains(&first) {
                        all.push(first);
                    }
                }
            }
        }
        out
    }

    /// What RCX holds at `call`, from the instructions between `from` and it, read in order
    /// as if no jump were taken. RCX starts as `first`. `code` ends at the call.
    fn argument_at(&self, code: &[u8], from: u64, call: u64, first: Option<u64>) -> Option<u64> {
        const VOLATILE: [usize; 7] = [0, 1, 2, 8, 9, 10, 11];
        let code = &code[code.len().checked_sub((call - from) as usize)?..];
        let mut registers: [Option<u64>; 16] = [None; 16];
        registers[1] = first;
        for ins in Decoder::with_ip(64, code, from, DecoderOptions::NONE) {
            if ins.flow_control() == FlowControl::Call
                || ins.flow_control() == FlowControl::IndirectCall
            {
                for register in VOLATILE {
                    registers[register] = None;
                }
                continue;
            }
            if ins.op_count() == 0 || ins.op0_kind() != OpKind::Register {
                continue;
            }
            let to = ins.op0_register();
            if !to.is_gpr() || matches!(ins.mnemonic(), Mnemonic::Cmp | Mnemonic::Test) {
                continue;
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
            let value = match (ins.mnemonic(), ins.op1_kind()) {
                (Mnemonic::Lea, _) => address(),
                (Mnemonic::Mov, OpKind::Memory) => address().and_then(|at| self.u64(at)),
                (Mnemonic::Mov, OpKind::Register) if ins.op1_register().is_gpr64() => {
                    registers[ins.op1_register().number()]
                }
                _ => None,
            };
            registers[to.full_register().number()] = value.filter(|_| to.is_gpr64());
        }
        registers[1]
    }

    /// The library function that a stand-in answers for, if one starts at `address`.
    pub(super) fn library(&self, address: u64) -> Option<Library> {
        self.libraries.get(&address).copied()
    }

    /// The system function about files that starts at `address`.
    pub(super) fn file_call(&self, address: u64) -> Option<disk::Call> {
        self.file_calls.get(&address).copied()
    }

    fn know(&mut self, found: Vec<(u64, Known)>) {
        for (at, known) in found {
            match known {
                Known::Library(library) => drop(self.libraries.insert(at, library)),
                Known::File(call) => drop(self.file_calls.insert(at, call)),
            }
        }
    }

    fn text(&self, address: u64) -> Option<String> {
        const MAX_NAME: usize = 64;
        let mut out = String::new();
        for i in 0..MAX_NAME as u64 {
            let mut b = [0];
            if !self.read(address + i, &mut b) {
                return None;
            }
            if b[0] == 0 {
                break;
            }
            out.push(char::from(b[0]));
        }
        Some(out)
    }

    /// Finds the library functions that have a stand-in in one module's export table.
    fn name_exports(&mut self, module: u64) {
        let found = (|| {
            let header = module + u64::from(self.u32(module + 0x3C)?);
            let table = u64::from(self.u32(header + 24 + 112)?);
            let size = u64::from(self.u32(header + 24 + 116)?);
            if table == 0 {
                return None;
            }
            let field = |at: u64| self.u32(module + table + at);
            let count = field(24)?.min(MAX_EXPORTS);
            let (functions, names, ordinals) = (field(28)?, field(32)?, field(36)?);
            let mut found = Vec::new();
            for i in 0..u64::from(count) {
                let name = self.u32(module + u64::from(names) + i * 4)?;
                let Some(library) = known(&self.text(module + u64::from(name))?) else {
                    continue;
                };
                let mut ordinal = [0; 2];
                if !self.read(module + u64::from(ordinals) + i * 2, &mut ordinal) {
                    return None;
                }
                let index = u64::from(u16::from_le_bytes(ordinal));
                let at = u64::from(self.u32(module + u64::from(functions) + index * 4)?);
                // An address inside the table is the name of another library's function.
                if !(table..table + size).contains(&at) {
                    found.push((module + at, library));
                }
            }
            Some(found)
        })();
        self.know(found.unwrap_or_default());
    }

    /// The same for what the program imports, whose addresses the loader has filled in: a
    /// library may export a function under one name and the program know it by another.
    fn name_imports(&mut self) {
        let mut found = Vec::new();
        if let Some(table) = self.image().imports() {
            for import in &table.slots {
                let Some(library) = known(&import.symbol) else {
                    continue;
                };
                if let Some(at) = self.u64(self.base + u64::from(import.iat_rva)) {
                    found.push((at, library));
                }
            }
        }
        self.know(found);
    }
}

/// A function outside the program that the runs do not enter.
enum Known {
    Library(Library),
    File(disk::Call),
}

fn known(name: &str) -> Option<Known> {
    let library = library::by_name(name).map(Known::Library);
    library.or_else(|| disk::by_name(name).map(Known::File))
}

fn read_image(source: &dyn Source, base: u64) -> Result<Vec<u8>, String> {
    let failed = || "the program image could not be read".to_owned();
    let mut head = [0; PAGE];
    if !source.read(base, &mut head) {
        return Err(failed());
    }
    let word = |at: usize| head[at..].first_chunk().map(|b| u32::from_le_bytes(*b));
    let header = word(0x3C).ok_or_else(failed)? as usize;
    let size = (header < PAGE - 84)
        .then(|| word(header + 24 + 56))
        .flatten()
        .ok_or_else(failed)?;
    if u64::from(size) > MAX_IMAGE {
        return Err(failed());
    }
    let mut image = vec![0; (size as usize).next_multiple_of(PAGE)];
    for (i, page) in image.chunks_mut(PAGE).enumerate() {
        // A page nobody may read stays zero: some protections leave such holes.
        if !source.read(base + (i * PAGE) as u64, page) {
            page.fill(0);
        }
    }
    Ok(image)
}

/// Functions with unwind data, and the small ones without that a call or a stored pointer
/// leads to.
fn functions(pe: &PeImage<'_>, base: u64) -> Vec<Function> {
    let mut out: Vec<Function> = (0..pe.runtime_function_count())
        .filter_map(|i| pe.runtime_function(i))
        .filter(|f| pe.is_code(u64::from(f.begin)) && !pe.is_chained_fragment(*f))
        .map(|f| Function {
            start: base + u64::from(f.begin),
            end: base + u64::from(f.end),
        })
        .collect();
    let mut leads = Vec::new();
    for (section, bytes) in pe.code_sections() {
        for (i, call) in bytes.windows(5).enumerate() {
            if !matches!(call[0], 0xE8 | 0xE9) {
                continue;
            }
            let to = i64::from(section.virtual_address)
                + i as i64
                + 5
                + i64::from(i32::from_le_bytes([call[1], call[2], call[3], call[4]]));
            // Compilers align functions, which leaves few chance finds.
            if to % 16 == 0 {
                leads.extend(u32::try_from(to).ok().filter(|to| is_code(pe, *to)));
            }
        }
    }
    for (_, bytes) in pe.data_sections() {
        for word in bytes.as_chunks::<8>().0 {
            let to = u64::from_le_bytes(*word).wrapping_sub(base);
            leads.extend(u32::try_from(to).ok().filter(|to| is_code(pe, *to)));
        }
    }
    let leaves = leaf::find(pe, leads);
    out.extend(leaves.functions.iter().map(|f| Function {
        start: base + u64::from(f.start),
        end: base + u64::from(f.end),
    }));
    out.sort_unstable_by_key(|f| f.start);
    out.dedup_by_key(|f| f.start);
    out
}

fn is_code(pe: &PeImage<'_>, rva: u32) -> bool {
    rva != 0 && pe.is_code(u64::from(rva)) && pe.read(Rva(rva), 1).is_some()
}

/// Bytes of address space that stack and new memory take.
pub(super) const SCRATCH_LEN: u64 = 1 << 32;

fn free_range(regions: &[Region]) -> u64 {
    (0..0x40)
        .map(|i| 0x5000_0000_0000 - i * 0x100_0000_0000)
        .find(|&at| {
            regions
                .iter()
                .all(|r| r.start + r.len <= at || r.start >= at + SCRATCH_LEN)
        })
        .unwrap_or(0x5000_0000_0000)
}
