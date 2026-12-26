// Ported from fable-ext: crates/fablex-addrlib/src/pe.rs @ f52db8f
//! Minimal, bounds-checked PE32+ (x64) image view over file bytes or a mapped image.

use crate::error::Error;
use crate::rva::Rva;

const IMAGE_DOS_SIGNATURE: u16 = 0x5A4D;
const IMAGE_NT_SIGNATURE: u32 = 0x0000_4550;
const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;
const IMAGE_NT_OPTIONAL_HDR64_MAGIC: u16 = 0x020B;
const IMAGE_SCN_CNT_CODE: u32 = 0x0000_0020;
const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const MAX_SECTIONS: usize = 96;

/// How the bytes behind a [`PeImage`] are laid out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeLayout {
    /// Raw EXE file contents as read from disk (sections at `PointerToRawData`).
    File,
    /// The image as mapped by the Windows loader (sections at their RVA).
    Mapped,
}

/// One section header of a PE image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeSection {
    /// Section name, NUL padding stripped (e.g. `.text`).
    pub name: String,
    /// RVA where the section starts once mapped.
    pub virtual_address: u32,
    /// Mapped size of the section.
    pub virtual_size: u32,
    /// File offset of the section's raw data.
    pub raw_offset: u32,
    /// Size of the section's raw data in the file.
    pub raw_size: u32,
    /// Section characteristic flags.
    pub characteristics: u32,
}

impl PeSection {
    /// Returns `true` if the section holds executable code.
    #[must_use]
    pub const fn is_executable(&self) -> bool {
        self.characteristics & (IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_CNT_CODE) != 0
    }

    /// Returns `true` if `rva` falls inside this section's mapped range.
    #[must_use]
    pub fn contains(&self, rva: u64) -> bool {
        let start = u64::from(self.virtual_address);
        let size = u64::from(self.virtual_size.max(self.raw_size));
        rva >= start && rva < start + size
    }
}

/// Read-only view of a PE32+ image.
#[derive(Debug, Clone)]
pub struct PeImage<'a> {
    data: &'a [u8],
    layout: PeLayout,
    image_base: u64,
    preferred_image_base: u64,
    size_of_image: u32,
    sections: Vec<PeSection>,
    /// Exception directory (`.pdata`): RVA and size, when present.
    exception_dir: Option<(u32, u32)>,
    /// Entries the header claims for it, readable or not.
    claimed_functions: usize,
}

/// One x64 `RUNTIME_FUNCTION` entry from the exception directory: the bounds of a
/// function (or of a chained fragment of one).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeFunction {
    /// RVA of the first byte.
    pub begin: u32,
    /// RVA one past the last byte.
    pub end: u32,
    /// RVA of the `UNWIND_INFO`.
    pub unwind: u32,
}

/// What [`PeImage::code_state`] concludes from a sample of function starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodeState {
    /// Function starts look like x64 code.
    Readable,
    /// Too few function starts look like x64 code: the code is encrypted, compressed or
    /// not loaded yet.
    Unreadable {
        /// Sampled starts whose first byte is usual for a function.
        plausible: usize,
        /// Function starts sampled.
        sampled: usize,
    },
    /// The image lists too few functions to tell.
    Unknown,
}

/// Function starts sampled by [`PeImage::code_state`].
const CODE_STATE_SAMPLES: usize = 256;
/// Fewer usable starts than this give no verdict.
const CODE_STATE_MIN_SAMPLES: usize = 32;

/// First bytes that open most x64 functions: a REX prefix, a register push, `jmp rel32`,
/// a two-byte opcode, `xor` or `mov`. In released DLLs 85% or more of the listed functions
/// start with one of these. In random bytes it is 24 of 256 values, about 9%.
const fn is_usual_function_start(byte: u8) -> bool {
    matches!(
        byte,
        0x40..=0x4F | 0x53 | 0x55 | 0x56 | 0x57 | 0xE9 | 0x0F | 0x33 | 0x8B
    )
}

/// How much of an image's code is as random as encrypted data, from
/// [`PeImage::scrambled_code`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ScrambledCode {
    /// Functions that are long enough to judge.
    pub functions: usize,
    /// Of these, the scrambled ones.
    pub scrambled: usize,
    /// Bytes in the functions judged.
    pub bytes: u64,
    /// Bytes in the scrambled ones.
    pub scrambled_bytes: u64,
}

impl ScrambledCode {
    /// Share of the judged bytes that are scrambled, 0 to 1.
    #[must_use]
    #[allow(clippy::cast_precision_loss)]
    pub fn share(&self) -> f64 {
        if self.bytes == 0 {
            0.0
        } else {
            self.scrambled_bytes as f64 / self.bytes as f64
        }
    }
}

/// Shorter functions give no verdict in [`PeImage::scrambled_code`].
const SCRAMBLED_MIN_BYTES: usize = 64;

/// Bytes that make up about a third of ordinary x64 code and 4% of random data: REX.W, `mov`,
/// zero, `0xFF`, the stack register, `movups` and `call`, and the padding between functions.
const fn is_common_code_byte(byte: u8) -> bool {
    matches!(
        byte,
        0x00 | 0x0F | 0x24 | 0x48 | 0x4C | 0x89 | 0x8B | 0xCC | 0xE8 | 0xFF
    )
}

/// Whether the bytes of a function look random, as in [`PeImage::scrambled_code`]. Short ones
/// never do.
#[must_use]
pub fn is_scrambled(bytes: &[u8]) -> bool {
    let common = bytes.iter().filter(|b| is_common_code_byte(**b)).count();
    bytes.len() >= SCRAMBLED_MIN_BYTES && common * 10 < bytes.len()
}

/// `UNW_FLAG_CHAININFO`: the unwind info continues another function's entry.
const UNW_FLAG_CHAININFO: u8 = 0x4;
/// Chained fragments followed before giving up (real chains are 1 or 2 deep).
const MAX_CHAIN_DEPTH: usize = 32;

fn read_u16(data: &[u8], at: usize) -> Option<u16> {
    let b = data.get(at..at.checked_add(2)?)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}

fn read_u32(data: &[u8], at: usize) -> Option<u32> {
    let b = data.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_u64(data: &[u8], at: usize) -> Option<u64> {
    let b = data.get(at..at.checked_add(8)?)?;
    let mut arr = [0u8; 8];
    arr.copy_from_slice(b);
    Some(u64::from_le_bytes(arr))
}

impl<'a> PeImage<'a> {
    /// Parses EXE file bytes read from disk.
    pub fn from_file_bytes(data: &'a [u8]) -> Result<Self, Error> {
        Self::parse(data, PeLayout::File, None)
    }

    /// Parses an image mapped by the loader. `load_base` is the address the module was
    /// actually loaded at, so absolute pointers (vtables) are interpreted against it.
    pub fn from_mapped(data: &'a [u8], load_base: u64) -> Result<Self, Error> {
        Self::parse(data, PeLayout::Mapped, Some(load_base))
    }

    fn parse(data: &'a [u8], layout: PeLayout, load_base: Option<u64>) -> Result<Self, Error> {
        let bad = |why: &str| Error::InvalidPe(why.to_owned());
        if read_u16(data, 0) != Some(IMAGE_DOS_SIGNATURE) {
            return Err(bad("missing MZ signature"));
        }
        let lfanew = read_u32(data, 0x3C).ok_or_else(|| bad("truncated DOS header"))? as usize;
        if read_u32(data, lfanew) != Some(IMAGE_NT_SIGNATURE) {
            return Err(bad("missing PE signature"));
        }
        let file_header = lfanew + 4;
        if read_u16(data, file_header) != Some(IMAGE_FILE_MACHINE_AMD64) {
            return Err(bad("not an x64 (AMD64) image"));
        }
        let section_count =
            read_u16(data, file_header + 2).ok_or_else(|| bad("truncated file header"))? as usize;
        if section_count == 0 || section_count > MAX_SECTIONS {
            return Err(bad("unreasonable section count"));
        }
        let optional_size =
            read_u16(data, file_header + 16).ok_or_else(|| bad("truncated file header"))? as usize;
        let optional = file_header + 20;
        if read_u16(data, optional) != Some(IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
            return Err(bad("not a PE32+ optional header"));
        }
        let preferred_base =
            read_u64(data, optional + 24).ok_or_else(|| bad("truncated optional header"))?;
        let size_of_image =
            read_u32(data, optional + 56).ok_or_else(|| bad("truncated optional header"))?;

        // DataDirectory[3] (exception table) of a PE32+ optional header is at +112 + 3*8.
        let dir_count = read_u32(data, optional + 108).unwrap_or(0);
        let exception_dir = if dir_count > 3 && optional_size >= 112 + 4 * 8 {
            match (
                read_u32(data, optional + 136),
                read_u32(data, optional + 140),
            ) {
                (Some(rva), Some(size)) if rva != 0 && size >= 12 => Some((rva, size)),
                _ => None,
            }
        } else {
            None
        };

        let table = optional + optional_size;
        let mut sections = Vec::with_capacity(section_count);
        for idx in 0..section_count {
            let at = table + idx * 40;
            let raw_name = data
                .get(at..at + 8)
                .ok_or_else(|| bad("truncated section table"))?;
            let name_len = raw_name.iter().position(|&b| b == 0).unwrap_or(8);
            let field =
                |off: usize| read_u32(data, at + off).ok_or_else(|| bad("truncated section"));
            sections.push(PeSection {
                name: String::from_utf8_lossy(&raw_name[..name_len]).into_owned(),
                virtual_size: field(8)?,
                virtual_address: field(12)?,
                raw_size: field(16)?,
                raw_offset: field(20)?,
                characteristics: field(36)?,
            });
        }

        let mut image = Self {
            data,
            layout,
            image_base: load_base.unwrap_or(preferred_base),
            preferred_image_base: preferred_base,
            size_of_image,
            sections,
            exception_dir,
            claimed_functions: exception_dir.map_or(0, |(_, size)| size as usize / 12),
        };
        for section in &image.sections {
            // Every address in the image is an RVA, so none may lie past 32 bits.
            if section
                .virtual_address
                .checked_add(section.virtual_size.max(section.raw_size))
                .is_none()
            {
                return Err(bad(&format!(
                    "section {} runs past the 32-bit address space",
                    section.name
                )));
            }
            if image.section_bytes(section).is_none() {
                return Err(bad(&format!(
                    "section {} lies outside the supplied bytes",
                    section.name
                )));
            }
        }
        // The header states the size of the exception table; only the bytes there count.
        image.exception_dir = image.exception_dir.and_then(|(rva, size)| {
            let section = image.section_for(u64::from(rva))?;
            let bytes = image.section_bytes(section)?.len();
            let there = u32::try_from(bytes)
                .unwrap_or(u32::MAX)
                .saturating_sub(rva - section.virtual_address);
            let size = size.min(there);
            (size >= 12).then_some((rva, size))
        });
        Ok(image)
    }

    /// Original file bytes for whole-file identity checks. A mapped image cannot
    /// provide the on-disk digest.
    #[must_use]
    pub fn file_bytes(&self) -> Option<&'a [u8]> {
        (self.layout == PeLayout::File).then_some(self.data)
    }

    /// The headers, up to the first section. They are the same in a file and in memory.
    #[must_use]
    pub fn headers(&self) -> &'a [u8] {
        let first = self.sections.iter().map(|s| match self.layout {
            PeLayout::File if s.raw_size == 0 => u32::MAX,
            PeLayout::File => s.raw_offset,
            PeLayout::Mapped => s.virtual_address,
        });
        let end = first.min().unwrap_or(0) as usize;
        &self.data[..end.min(self.data.len())]
    }

    /// Returns how the underlying bytes are laid out.
    #[must_use]
    pub const fn layout(&self) -> PeLayout {
        self.layout
    }

    /// Parses the static PE import table (DLLs, symbols, and IAT slot RVAs) from this
    /// image, working identically for on-disk file bytes and loader-mapped copies.
    #[must_use]
    pub fn imports(&self) -> Option<crate::pe_imports::PeImportTable> {
        match self.layout {
            PeLayout::File => crate::pe_imports::parse_pe64_imports_from_file_bytes(self.data),
            PeLayout::Mapped => crate::pe_imports::parse_pe64_imports_from_mapped_image(self.data),
        }
    }

    /// Returns the base that absolute pointers inside the image are relative to.
    #[must_use]
    pub const fn image_base(&self) -> u64 {
        self.image_base
    }

    /// Returns the canonical preferred `ImageBase` from the PE optional header,
    /// unaffected by runtime ASLR load relocation.
    #[must_use]
    pub const fn preferred_image_base(&self) -> u64 {
        self.preferred_image_base
    }

    /// Returns `SizeOfImage` from the optional header.
    #[must_use]
    pub const fn size_of_image(&self) -> u32 {
        self.size_of_image
    }

    /// Returns all section headers.
    #[must_use]
    pub fn sections(&self) -> &[PeSection] {
        &self.sections
    }

    /// Returns the bytes backing `section`, or `None` if they are out of range.
    #[must_use]
    pub fn section_bytes(&self, section: &PeSection) -> Option<&'a [u8]> {
        let (start, len) = match self.layout {
            PeLayout::File => {
                let len = if section.virtual_size == 0 {
                    section.raw_size
                } else {
                    section.raw_size.min(section.virtual_size)
                };
                (section.raw_offset as usize, len as usize)
            }
            PeLayout::Mapped => (
                section.virtual_address as usize,
                section.virtual_size.max(section.raw_size) as usize,
            ),
        };
        if len == 0 {
            return Some(&[]);
        }
        self.data.get(start..start.checked_add(len)?)
    }

    /// Iterates over executable sections with their bytes.
    pub fn code_sections(&self) -> impl Iterator<Item = (&PeSection, &'a [u8])> + '_ {
        self.sections
            .iter()
            .filter(|s| s.is_executable())
            .filter_map(|s| Some((s, self.section_bytes(s)?)))
    }

    /// Iterates over non-executable (data) sections with their bytes.
    pub fn data_sections(&self) -> impl Iterator<Item = (&PeSection, &'a [u8])> + '_ {
        self.sections
            .iter()
            .filter(|s| !s.is_executable())
            .filter_map(|s| Some((s, self.section_bytes(s)?)))
    }

    /// Returns the section containing `rva`, if any.
    #[must_use]
    pub fn section_for(&self, rva: u64) -> Option<&PeSection> {
        self.sections.iter().find(|s| s.contains(rva))
    }

    /// Returns `true` if `rva` lies inside an executable section.
    #[must_use]
    pub fn is_code(&self, rva: u64) -> bool {
        self.section_for(rva).is_some_and(PeSection::is_executable)
    }

    /// Reads `len` bytes at `rva`. Returns `None` if any byte is outside a section's
    /// backed bytes (e.g. uninitialized `.bss` in a file layout).
    #[must_use]
    pub fn read(&self, rva: Rva, len: usize) -> Option<&'a [u8]> {
        let rva64 = u64::from(rva.0);
        let section = self.section_for(rva64)?;
        let bytes = self.section_bytes(section)?;
        let rel = (rva.0 - section.virtual_address) as usize;
        bytes.get(rel..rel.checked_add(len)?)
    }

    /// Reads a little-endian `i32` at `rva`.
    #[must_use]
    pub fn read_i32(&self, rva: Rva) -> Option<i32> {
        let b = self.read(rva, 4)?;
        Some(i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// Reads a little-endian `u64` at `rva`.
    #[must_use]
    pub fn read_u64(&self, rva: Rva) -> Option<u64> {
        read_u64(self.read(rva, 8)?, 0)
    }

    /// The place in the image that an absolute pointer stored in it leads to. In a copy
    /// from memory, pointers are relative to where the program was loaded.
    #[must_use]
    pub fn pointed(&self, value: u64) -> Option<u32> {
        [self.image_base, self.preferred_image_base]
            .into_iter()
            .filter_map(|base| value.checked_sub(base))
            .find(|&rva| rva < u64::from(self.size_of_image))
            .and_then(|rva| u32::try_from(rva).ok())
    }

    fn read_u32_rva(&self, rva: u32) -> Option<u32> {
        read_u32(self.read(Rva(rva), 4)?, 0)
    }

    /// Entries the header claims for the exception directory. More than
    /// [`Self::runtime_function_count`] when part of the table is missing: a damaged file.
    #[must_use]
    pub const fn claimed_function_count(&self) -> usize {
        self.claimed_functions
    }

    /// Number of `RUNTIME_FUNCTION` entries in the exception directory (0 if none), as far
    /// as the image holds them.
    #[must_use]
    pub fn runtime_function_count(&self) -> usize {
        self.exception_dir.map_or(0, |(_, size)| size as usize / 12)
    }

    /// Returns `RUNTIME_FUNCTION` entry `index`, if it is readable and sane.
    #[must_use]
    pub fn runtime_function(&self, index: usize) -> Option<RuntimeFunction> {
        let (dir, _) = self.exception_dir?;
        if index >= self.runtime_function_count() {
            return None;
        }
        let at = dir.checked_add(u32::try_from(index.checked_mul(12)?).ok()?)?;
        let begin = self.read_u32_rva(at)?;
        let end = self.read_u32_rva(at.checked_add(4)?)?;
        let unwind = self.read_u32_rva(at.checked_add(8)?)?;
        (begin < end).then_some(RuntimeFunction { begin, end, unwind })
    }

    /// Judges from a sample of function starts whether the code can be read yet.
    ///
    /// A protected game decrypts its code while it starts. A scan before that finds nothing,
    /// and a hook written before that is destroyed. The sample is spread evenly over the
    /// exception directory, so the check costs the same for any image size.
    #[must_use]
    pub fn code_state(&self) -> CodeState {
        let count = self.runtime_function_count();
        let take = count.min(CODE_STATE_SAMPLES);
        let (mut sampled, mut plausible) = (0usize, 0usize);
        for i in 0..take {
            let Some(f) = self.runtime_function(i * count / take) else {
                continue;
            };
            if !self.is_code(u64::from(f.begin)) {
                continue;
            }
            let Some(first) = self.read(Rva(f.begin), 1) else {
                continue;
            };
            sampled += 1;
            plausible += usize::from(is_usual_function_start(first[0]));
        }
        if sampled < CODE_STATE_MIN_SAMPLES {
            CodeState::Unknown
        } else if plausible * 2 >= sampled {
            CodeState::Readable
        } else {
            CodeState::Unreadable { plausible, sampled }
        }
    }

    /// Counts the functions that start in `within` and whose bytes look random.
    ///
    /// A protection can scramble a part of the functions and leave the rest plain.
    /// [`Self::code_state`] looks at a sample of starts and calls such an image readable when
    /// half of them are. In six ordinary programs with 370,000 functions, at most 0.03% of a
    /// program's functions were taken for scrambled.
    #[must_use]
    pub fn scrambled_code(&self, within: std::ops::Range<u32>) -> ScrambledCode {
        let mut out = ScrambledCode::default();
        for f in (0..self.runtime_function_count()).filter_map(|i| self.runtime_function(i)) {
            let size = (f.end - f.begin) as usize;
            if size < SCRAMBLED_MIN_BYTES
                || !within.contains(&f.begin)
                || !self.is_code(u64::from(f.begin))
            {
                continue;
            }
            let Some(bytes) = self.read(Rva(f.begin), size) else {
                continue;
            };
            out.functions += 1;
            out.bytes += size as u64;
            if is_scrambled(bytes) {
                out.scrambled += 1;
                out.scrambled_bytes += size as u64;
            }
        }
        out
    }

    /// Finds the `RUNTIME_FUNCTION` whose range contains `rva` (binary search: the
    /// table is sorted by `begin`, as the x64 ABI requires).
    #[must_use]
    pub fn runtime_function_for(&self, rva: u32) -> Option<RuntimeFunction> {
        let count = self.runtime_function_count();
        let (mut lo, mut hi) = (0usize, count);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let f = self.runtime_function(mid)?;
            if rva < f.begin {
                hi = mid;
            } else if rva >= f.end {
                lo = mid + 1;
            } else {
                return Some(f);
            }
        }
        None
    }

    /// Returns `true` if `rf` carries `UNW_FLAG_CHAININFO` in a valid (`1` or `2`)
    /// `UNWIND_INFO` header.
    #[must_use]
    pub fn is_chained_fragment(&self, rf: RuntimeFunction) -> bool {
        let Some(header) = self.read(Rva(rf.unwind), 4) else {
            return false;
        };
        let ver_flags = header[0];
        let version = ver_flags & 0x07;
        matches!(version, 1 | 2) && (ver_flags >> 3) & UNW_FLAG_CHAININFO != 0
    }

    fn resolve_primary_start(&self, mut f: RuntimeFunction) -> Option<Rva> {
        let mut visited = [(0u32, 0u32); MAX_CHAIN_DEPTH];
        for depth in 0..MAX_CHAIN_DEPTH {
            let key = (f.begin, f.unwind);
            // Stop immediately if a malformed chain loops back onto itself.
            if visited[..depth].contains(&key) {
                return None;
            }
            visited[depth] = key;

            let header = self.read(Rva(f.unwind), 4)?;
            let ver_flags = header[0];
            let version = ver_flags & 0x07;
            if !matches!(version, 1 | 2) {
                return None;
            }
            let flags = ver_flags >> 3;
            if flags & UNW_FLAG_CHAININFO == 0 {
                return Some(Rva(f.begin));
            }
            // UNWIND_INFO: 4-byte header, CountOfCodes u16 slots (padded to 4-byte boundary),
            // then the 12-byte parent RUNTIME_FUNCTION.
            let codes = u32::from(header[2]);
            let parent_off = f.unwind.checked_add(4 + (codes + (codes & 1)) * 2)?;
            let parent_bytes = self.read(Rva(parent_off), 12)?;
            let begin = read_u32(parent_bytes, 0)?;
            let end = read_u32(parent_bytes, 4)?;
            let unwind = read_u32(parent_bytes, 8)?;
            if begin >= end || !self.is_code(u64::from(begin)) {
                return None;
            }
            f = RuntimeFunction { begin, end, unwind };
        }
        None
    }

    /// Resolves a `.pdata` `RuntimeFunction` entry to its primary function start RVA,
    /// walking any `UNW_FLAG_CHAININFO` chain directly without re-searching `.pdata`.
    #[must_use]
    pub fn primary_function_start(&self, rf: RuntimeFunction) -> Option<Rva> {
        self.resolve_primary_start(rf)
    }

    /// Start RVA of the function containing `rva`, from the exception directory.
    ///
    /// Chained fragments (`UNW_FLAG_CHAININFO`, used for shrink-wrapped and split
    /// functions) are followed back to the primary entry, so the result is the real
    /// function start. `None` for leaf functions without unwind data, on cycles, or
    /// when the image has no exception directory.
    #[must_use]
    pub fn function_start(&self, rva: u32) -> Option<Rva> {
        let f = self.runtime_function_for(rva)?;
        self.resolve_primary_start(f)
    }

    /// Returns all valid executable `.pdata` ranges belonging to `primary` (the
    /// primary `RUNTIME_FUNCTION` plus all `UNW_FLAG_CHAININFO` cold fragments whose
    /// unwind chain resolves back to `primary`), sorted by `begin` and deduplicated.
    #[must_use]
    pub fn function_ranges(&self, primary: Rva) -> Vec<RuntimeFunction> {
        let mut ranges = Vec::new();
        for index in 0..self.runtime_function_count() {
            let Some(rf) = self.runtime_function(index) else {
                continue;
            };
            if rf.begin >= rf.end {
                continue;
            }
            let in_exec_section = self
                .section_for(u64::from(rf.begin))
                .is_some_and(|sec| sec.is_executable() && sec.contains(u64::from(rf.end - 1)));
            if !in_exec_section {
                continue;
            }
            if self.resolve_primary_start(rf) == Some(primary) {
                ranges.push(rf);
            }
        }
        ranges.sort_by_key(|rf| (rf.begin, rf.end, rf.unwind));
        ranges.dedup();
        ranges
    }
}
