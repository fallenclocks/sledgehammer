//! Binary runtime table (`.shrt`, format 1): the compact form of
//! `sledgehammer.runtime-table/1`.
//!
//! This is a file format, not an ABI. The only supported way in is [`ShrtTable::parse`],
//! which checks every offset once; lookups afterwards cannot leave the buffer and never
//! panic. All integers are little-endian. Nothing here uses `unsafe`.
//!
//! ```text
//! header (88 bytes)      magic, version, lengths, checksum, build, id range
//! section directory      section_count x { tag[4], flags u32, offset u64, len u64 }
//! "RVA "  critical       id_count x u32      value (RVA or field offset), by id - id_base
//! "META"  critical       id_count x u32      kind, flags, hook preference, domain index
//! "PROL"  optional       id_count x 8 bytes  hashed entry invariant (no code bytes)
//! "MASK"  optional       n x u32             wildcard masks referenced from PROL
//! "DOMN"  optional       n x { off u32, len u32 }           domain names in STRS
//! "NAME"  optional       n x { hash u64, slot u32, off u32, len u32, 0 u32 }, by hash
//! "STRS"  optional       UTF-8 pool
//! ```
//!
//! A reader rejects a different major version and any unknown section marked critical. It
//! accepts a higher minor version and skips unknown sections that are not critical, so new
//! optional data can be added without breaking installed readers.

use std::fmt;
use std::sync::Arc;

use crate::anchor::{HookPreference, TargetKind};
use crate::pattern::BytePattern;

/// First eight bytes of every `.shrt` file. The high bit and the line endings catch
/// transfers that mangle binary data.
pub const SHRT_MAGIC: [u8; 8] = [0x89, b'S', b'H', b'R', b'T', b'\r', b'\n', 0x1A];
/// Major format version this reader understands.
pub const SHRT_MAJOR: u16 = 1;
/// Minor format version this writer produces.
pub const SHRT_MINOR: u16 = 0;

const HEADER_LEN: usize = 88;
const DIR_ENTRY_LEN: usize = 24;
const MAX_SECTIONS: usize = 64;
const SECTION_CRITICAL: u32 = 1;
/// Sections and the header end on multiples of eight bytes; this is that mask.
const ALIGN_MASK: usize = 7;

const TAG_RVA: [u8; 4] = *b"RVA ";
const TAG_META: [u8; 4] = *b"META";
const TAG_PROL: [u8; 4] = *b"PROL";
const TAG_MASK: [u8; 4] = *b"MASK";
const TAG_DOMN: [u8; 4] = *b"DOMN";
const TAG_NAME: [u8; 4] = *b"NAME";
const TAG_STRS: [u8; 4] = *b"STRS";

const META_KIND_MASK: u32 = 0b11;
const META_QUARANTINED: u32 = 1 << 2;
const META_ICF: u32 = 1 << 3;
const META_HOOK_SHIFT: u32 = 4;
const META_HOOK_MASK: u32 = 0b111;
const META_PRESENT: u32 = 1 << 7;
const META_PROLOGUE_SHIFT: u32 = 8;
const META_DOMAIN_SHIFT: u32 = 16;
const NO_DOMAIN: u16 = u16::MAX;
const NO_MASK: u16 = u16::MAX;
const MAX_PROLOGUE_LEN: usize = 32;
const NAME_ENTRY_LEN: usize = 24;

const FNV64_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV64_PRIME: u64 = 0x0000_0100_0000_01B3;
const FNV32_BASIS: u32 = 0x811c_9dc5;
const FNV32_PRIME: u32 = 0x0100_0193;

/// Why a `.shrt` buffer was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShrtError {
    /// Shorter than a header, or shorter than the header says.
    Truncated,
    /// The magic bytes are wrong: not a `.shrt` file, or mangled in transfer.
    BadMagic,
    /// Written for another major version.
    UnsupportedVersion(u16),
    /// The checksum does not match the content.
    Checksum,
    /// A header or directory field is out of range.
    Malformed(&'static str),
    /// A section this reader does not know is marked critical.
    UnknownCriticalSection([u8; 4]),
}

impl fmt::Display for ShrtError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("runtime table is truncated"),
            Self::BadMagic => f.write_str("not a .shrt runtime table"),
            Self::UnsupportedVersion(major) => {
                write!(
                    f,
                    "runtime table format {major} is not supported (reader is {SHRT_MAJOR})"
                )
            }
            Self::Checksum => f.write_str("runtime table checksum mismatch"),
            Self::Malformed(what) => write!(f, "malformed runtime table: {what}"),
            Self::UnknownCriticalSection(tag) => write!(
                f,
                "runtime table needs a newer reader (section {:?})",
                String::from_utf8_lossy(tag)
            ),
        }
    }
}

impl std::error::Error for ShrtError {}

fn fnv64(bytes: &[u8], skip: std::ops::Range<usize>) -> u64 {
    let mut hash = FNV64_BASIS;
    for (i, byte) in bytes.iter().enumerate() {
        let byte = if skip.contains(&i) { 0 } else { *byte };
        hash = (hash ^ u64::from(byte)).wrapping_mul(FNV64_PRIME);
    }
    hash
}

fn fnv64_str(text: &str) -> u64 {
    fnv64(text.as_bytes(), 0..0)
}

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        bytes.get(at..at.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn u64_at(bytes: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        bytes.get(at..at.checked_add(8)?)?.try_into().ok()?,
    ))
}

/// A hashed entry invariant: enough to tell "these are the bytes the table was built for"
/// without the table carrying any of the game's code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrologueCheck {
    len: u8,
    mask: u32,
    hash: u32,
    tail_hash: u16,
}

/// Bytes a five-byte `jmp rel32` replaces; the tail hash covers what follows.
const DETOUR_HEAD: usize = 5;

impl PrologueCheck {
    fn hash_of(bytes: &[u8], mask: u32, from: usize) -> u32 {
        let mut hash = FNV32_BASIS;
        for (i, byte) in bytes.iter().enumerate().skip(from) {
            if mask & (1 << i) != 0 {
                hash = (hash ^ u32::from(*byte)).wrapping_mul(FNV32_PRIME);
            }
        }
        hash
    }

    /// Builds the check for a pattern of 4 to 32 bytes.
    #[must_use]
    pub fn from_pattern(pattern: &BytePattern) -> Option<Self> {
        let len = pattern.len();
        if !(4..=MAX_PROLOGUE_LEN).contains(&len) {
            return None;
        }
        let mut mask = 0u32;
        for (i, concrete) in pattern.mask().iter().enumerate() {
            if *concrete {
                mask |= 1 << i;
            }
        }
        Some(Self {
            len: u8::try_from(len).ok()?,
            mask,
            hash: Self::hash_of(pattern.bytes(), mask, 0),
            tail_hash: Self::hash_of(pattern.bytes(), mask, DETOUR_HEAD) as u16,
        })
    }

    /// How many bytes to read at the entry.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len as usize
    }

    /// Never empty; present for API symmetry with [`Self::len`].
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// `true` when `actual` (at least [`Self::len`] bytes) is what the table was built for.
    #[must_use]
    pub fn matches(&self, actual: &[u8]) -> bool {
        actual
            .get(..self.len())
            .is_some_and(|bytes| Self::hash_of(bytes, self.mask, 0) == self.hash)
    }

    /// `true` when the bytes behind a five-byte jump are still the expected ones.
    ///
    /// Always `false` when the check has no concrete byte behind the jump: with nothing
    /// to recognise, a jump at the entry says nothing about which function this is.
    #[must_use]
    pub fn tail_matches(&self, actual: &[u8]) -> bool {
        self.mask >> DETOUR_HEAD != 0
            && actual.get(..self.len()).is_some_and(|bytes| {
                Self::hash_of(bytes, self.mask, DETOUR_HEAD) as u16 == self.tail_hash
            })
    }
}

/// One entry of a binary runtime table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShrtEntry {
    /// What the value locates.
    pub kind: TargetKind,
    /// RVA, or the offset for [`TargetKind::FieldOffset`]. Zero when quarantined.
    pub value: u32,
    /// The entry is known but has no usable value in this build.
    pub quarantined: bool,
    /// The function shares its code with others (`/OPT:ICF`).
    pub icf_shared: bool,
    /// Preferred hook mechanism.
    pub hook: Option<HookPreference>,
    /// Index for [`ShrtTable::domain`].
    pub domain: Option<u16>,
    /// Hashed entry invariant, when the table carries one.
    pub prologue: Option<PrologueCheck>,
}

/// One record handed to [`encode`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShrtRecord {
    /// Numeric id; ids of one table should be dense.
    pub id: u64,
    /// Optional name for lookups by string.
    pub name: Option<String>,
    /// What the value locates.
    pub kind: TargetKind,
    /// RVA or field offset (ignored when quarantined).
    pub value: u32,
    /// No usable value in this build.
    pub quarantined: bool,
    /// Shares its code with other functions.
    pub icf_shared: bool,
    /// Preferred hook mechanism.
    pub hook: Option<HookPreference>,
    /// Capability domain.
    pub domain: Option<String>,
    /// Entry invariant; only its hash is written.
    pub prologue: Option<BytePattern>,
}

const fn kind_bits(kind: TargetKind) -> u32 {
    match kind {
        TargetKind::Function => 0,
        TargetKind::Data => 1,
        TargetKind::Vtable => 2,
        TargetKind::FieldOffset => 3,
    }
}

const fn kind_from_bits(bits: u32) -> TargetKind {
    match bits & META_KIND_MASK {
        0 => TargetKind::Function,
        1 => TargetKind::Data,
        2 => TargetKind::Vtable,
        _ => TargetKind::FieldOffset,
    }
}

const fn hook_bits(hook: Option<HookPreference>) -> u32 {
    match hook {
        None => 0,
        Some(HookPreference::InlinePrologue) => 1,
        Some(HookPreference::IntraFuncCallSite) => 2,
        Some(HookPreference::RdataVtableSlot) => 3,
        Some(HookPreference::InstanceShadowVtable) => 4,
    }
}

const fn hook_from_bits(bits: u32) -> Result<Option<HookPreference>, ()> {
    match bits {
        0 => Ok(None),
        1 => Ok(Some(HookPreference::InlinePrologue)),
        2 => Ok(Some(HookPreference::IntraFuncCallSite)),
        3 => Ok(Some(HookPreference::RdataVtableSlot)),
        4 => Ok(Some(HookPreference::InstanceShadowVtable)),
        _ => Err(()),
    }
}

/// Serialises `records` into a `.shrt` buffer.
///
/// # Errors
/// Returns a description when ids repeat, the id range is not dense enough to index
/// directly, or a name, domain or prologue cannot be represented.
pub fn encode(
    build_sha256: &[u8; 32],
    table_version: u32,
    records: &[ShrtRecord],
) -> Result<Vec<u8>, String> {
    let id_base = records.iter().map(|r| r.id).min().unwrap_or(0);
    let id_max = records.iter().map(|r| r.id).max().unwrap_or(0);
    let id_count = if records.is_empty() {
        0
    } else {
        usize::try_from(id_max - id_base)
            .ok()
            .and_then(|n| n.checked_add(1))
            .ok_or("id range too large")?
    };
    if id_count > records.len().saturating_mul(4).saturating_add(1024) {
        return Err("ids are too sparse for a direct index".to_owned());
    }
    if u32::try_from(id_count).is_err() {
        return Err("too many ids".to_owned());
    }

    let mut rva = vec![0u8; id_count * 4];
    let mut meta = vec![0u8; id_count * 4];
    let mut prol = vec![0u8; id_count * 8];
    let mut any_prologue = false;
    let mut masks: Vec<u32> = Vec::new();
    let mut domains: Vec<&str> = Vec::new();
    let mut strs: Vec<u8> = Vec::new();
    let mut names: Vec<(u64, u32, u32, u32)> = Vec::new();

    for record in records {
        let slot = usize::try_from(record.id - id_base).map_err(|_| "id out of range")?;
        if u32_at(&meta, slot * 4).unwrap_or(0) & META_PRESENT != 0 {
            return Err(format!("id {} appears twice", record.id));
        }
        let mut bits = kind_bits(record.kind) | META_PRESENT;
        bits |= hook_bits(record.hook) << META_HOOK_SHIFT;
        if record.icf_shared {
            bits |= META_ICF;
        }
        let value = if record.quarantined {
            bits |= META_QUARANTINED;
            0
        } else {
            record.value
        };
        let domain_idx = match record.domain.as_deref() {
            None => NO_DOMAIN,
            Some(domain) => {
                let idx = domains
                    .iter()
                    .position(|d| *d == domain)
                    .unwrap_or_else(|| {
                        domains.push(domain);
                        domains.len() - 1
                    });
                u16::try_from(idx)
                    .ok()
                    .filter(|i| *i != NO_DOMAIN)
                    .ok_or("too many domains")?
            }
        };
        bits |= u32::from(domain_idx) << META_DOMAIN_SHIFT;

        if let Some(pattern) = record.prologue.as_ref().filter(|_| !record.quarantined) {
            let check = PrologueCheck::from_pattern(pattern)
                .ok_or_else(|| format!("id {}: prologue must be 4 to 32 bytes", record.id))?;
            let full = if check.len() == 32 {
                u32::MAX
            } else {
                (1u32 << check.len()) - 1
            };
            let mask_idx = if check.mask == full {
                NO_MASK
            } else {
                let idx = masks
                    .iter()
                    .position(|m| *m == check.mask)
                    .unwrap_or_else(|| {
                        masks.push(check.mask);
                        masks.len() - 1
                    });
                u16::try_from(idx)
                    .ok()
                    .filter(|i| *i != NO_MASK)
                    .ok_or("too many prologue masks")?
            };
            bits |= u32::from(check.len) << META_PROLOGUE_SHIFT;
            prol[slot * 8..slot * 8 + 4].copy_from_slice(&check.hash.to_le_bytes());
            prol[slot * 8 + 4..slot * 8 + 6].copy_from_slice(&check.tail_hash.to_le_bytes());
            prol[slot * 8 + 6..slot * 8 + 8].copy_from_slice(&mask_idx.to_le_bytes());
            any_prologue = true;
        }

        rva[slot * 4..slot * 4 + 4].copy_from_slice(&value.to_le_bytes());
        meta[slot * 4..slot * 4 + 4].copy_from_slice(&bits.to_le_bytes());

        if let Some(name) = &record.name {
            let off = u32::try_from(strs.len()).map_err(|_| "string pool too large")?;
            let len = u32::try_from(name.len()).map_err(|_| "name too long")?;
            strs.extend_from_slice(name.as_bytes());
            names.push((fnv64_str(name), slot as u32, off, len));
        }
    }
    names.sort_unstable();

    let mut domn = Vec::with_capacity(domains.len() * 8);
    for domain in &domains {
        let off = u32::try_from(strs.len()).map_err(|_| "string pool too large")?;
        let len = u32::try_from(domain.len()).map_err(|_| "domain too long")?;
        strs.extend_from_slice(domain.as_bytes());
        domn.extend_from_slice(&off.to_le_bytes());
        domn.extend_from_slice(&len.to_le_bytes());
    }
    let mut name_bytes = Vec::with_capacity(names.len() * NAME_ENTRY_LEN);
    for (hash, slot, off, len) in &names {
        name_bytes.extend_from_slice(&hash.to_le_bytes());
        name_bytes.extend_from_slice(&slot.to_le_bytes());
        name_bytes.extend_from_slice(&off.to_le_bytes());
        name_bytes.extend_from_slice(&len.to_le_bytes());
        name_bytes.extend_from_slice(&0u32.to_le_bytes());
    }
    let mask_bytes: Vec<u8> = masks.iter().flat_map(|m| m.to_le_bytes()).collect();

    let mut sections: Vec<([u8; 4], u32, Vec<u8>)> = vec![
        (TAG_RVA, SECTION_CRITICAL, rva),
        (TAG_META, SECTION_CRITICAL, meta),
    ];
    if any_prologue {
        sections.push((TAG_PROL, 0, prol));
        sections.push((TAG_MASK, 0, mask_bytes));
    }
    if !domn.is_empty() {
        sections.push((TAG_DOMN, SECTION_CRITICAL, domn));
    }
    if !name_bytes.is_empty() {
        sections.push((TAG_NAME, 0, name_bytes));
    }
    if !strs.is_empty() {
        sections.push((TAG_STRS, SECTION_CRITICAL, strs));
    }

    let mut out = vec![0u8; HEADER_LEN + sections.len() * DIR_ENTRY_LEN];
    for (i, (tag, flags, body)) in sections.iter().enumerate() {
        while out.len() & ALIGN_MASK != 0 {
            out.push(0);
        }
        let dir = HEADER_LEN + i * DIR_ENTRY_LEN;
        let offset = out.len() as u64;
        out[dir..dir + 4].copy_from_slice(tag);
        out[dir + 4..dir + 8].copy_from_slice(&flags.to_le_bytes());
        out[dir + 8..dir + 16].copy_from_slice(&offset.to_le_bytes());
        out[dir + 16..dir + 24].copy_from_slice(&(body.len() as u64).to_le_bytes());
        out.extend_from_slice(body);
    }

    out[0..8].copy_from_slice(&SHRT_MAGIC);
    out[8..10].copy_from_slice(&SHRT_MAJOR.to_le_bytes());
    out[10..12].copy_from_slice(&SHRT_MINOR.to_le_bytes());
    out[12..16].copy_from_slice(&(HEADER_LEN as u32).to_le_bytes());
    let file_len = out.len() as u64;
    out[16..24].copy_from_slice(&file_len.to_le_bytes());
    out[32..36].copy_from_slice(&table_version.to_le_bytes());
    out[36..40].copy_from_slice(&(sections.len() as u32).to_le_bytes());
    out[40..72].copy_from_slice(build_sha256);
    out[72..80].copy_from_slice(&id_base.to_le_bytes());
    out[80..84].copy_from_slice(&(id_count as u32).to_le_bytes());
    let checksum = fnv64(&out, 24..32);
    out[24..32].copy_from_slice(&checksum.to_le_bytes());
    Ok(out)
}

/// A validated binary runtime table.
#[derive(Debug, Clone)]
pub struct ShrtTable {
    bytes: Arc<[u8]>,
    table_version: u32,
    build: [u8; 32],
    id_base: u64,
    id_count: usize,
    rva: usize,
    meta: usize,
    prol: Option<usize>,
    mask: (usize, usize),
    domains: Vec<(usize, usize)>,
    names: (usize, usize),
    strs: (usize, usize),
}

impl ShrtTable {
    /// Validates `bytes` and returns the table.
    ///
    /// # Errors
    /// Returns why the buffer was refused. Nothing is partially accepted.
    #[allow(clippy::too_many_lines)]
    pub fn parse(bytes: Arc<[u8]>) -> Result<Self, ShrtError> {
        let b: &[u8] = &bytes;
        if b.len() < HEADER_LEN {
            return Err(ShrtError::Truncated);
        }
        if b[..8] != SHRT_MAGIC {
            return Err(ShrtError::BadMagic);
        }
        let major = u16_at(b, 8).ok_or(ShrtError::Truncated)?;
        if major != SHRT_MAJOR {
            return Err(ShrtError::UnsupportedVersion(major));
        }
        let header_len = u32_at(b, 12).ok_or(ShrtError::Truncated)? as usize;
        let file_len = u64_at(b, 16).ok_or(ShrtError::Truncated)?;
        if header_len < HEADER_LEN || header_len & ALIGN_MASK != 0 {
            return Err(ShrtError::Malformed("header length"));
        }
        if file_len != b.len() as u64 {
            return Err(ShrtError::Truncated);
        }
        if u64_at(b, 24) != Some(fnv64(b, 24..32)) {
            return Err(ShrtError::Checksum);
        }
        let table_version = u32_at(b, 32).ok_or(ShrtError::Truncated)?;
        let section_count = u32_at(b, 36).ok_or(ShrtError::Truncated)? as usize;
        let mut build = [0u8; 32];
        build.copy_from_slice(b.get(40..72).ok_or(ShrtError::Truncated)?);
        let id_base = u64_at(b, 72).ok_or(ShrtError::Truncated)?;
        let id_count = u32_at(b, 80).ok_or(ShrtError::Truncated)? as usize;
        if id_base.checked_add(id_count as u64).is_none() {
            return Err(ShrtError::Malformed("id range"));
        }
        if section_count > MAX_SECTIONS {
            return Err(ShrtError::Malformed("section count"));
        }
        let dir_end = header_len
            .checked_add(section_count * DIR_ENTRY_LEN)
            .filter(|end| *end <= b.len())
            .ok_or(ShrtError::Truncated)?;

        let (mut rva, mut meta, mut prol) = (None, None, None);
        let (mut mask, mut domn, mut names, mut strs) = ((0, 0), (0, 0), (0, 0), (0, 0));
        let mut floor = dir_end;
        let mut seen: Vec<[u8; 4]> = Vec::with_capacity(section_count);
        for i in 0..section_count {
            let dir = header_len + i * DIR_ENTRY_LEN;
            let mut tag = [0u8; 4];
            tag.copy_from_slice(b.get(dir..dir + 4).ok_or(ShrtError::Truncated)?);
            if seen.contains(&tag) {
                return Err(ShrtError::Malformed("duplicate section"));
            }
            seen.push(tag);
            let flags = u32_at(b, dir + 4).ok_or(ShrtError::Truncated)?;
            let offset = u64_at(b, dir + 8).ok_or(ShrtError::Truncated)?;
            let len = u64_at(b, dir + 16).ok_or(ShrtError::Truncated)?;
            let offset = usize::try_from(offset).map_err(|_| ShrtError::Malformed("offset"))?;
            let len = usize::try_from(len).map_err(|_| ShrtError::Malformed("length"))?;
            let end = offset
                .checked_add(len)
                .filter(|end| *end <= b.len())
                .ok_or(ShrtError::Malformed("section outside the file"))?;
            if offset & ALIGN_MASK != 0 || offset < floor {
                return Err(ShrtError::Malformed("section order or alignment"));
            }
            floor = end;
            let sized = |entry: usize, count: usize| {
                (count.checked_mul(entry) == Some(len))
                    .then_some(offset)
                    .ok_or(ShrtError::Malformed("section size"))
            };
            match tag {
                TAG_RVA => rva = Some(sized(4, id_count)?),
                TAG_META => meta = Some(sized(4, id_count)?),
                TAG_PROL => prol = Some(sized(8, id_count)?),
                TAG_MASK => mask = (sized(4, len / 4)?, len / 4),
                TAG_DOMN => domn = (sized(8, len / 8)?, len / 8),
                TAG_NAME => {
                    names = (
                        sized(NAME_ENTRY_LEN, len / NAME_ENTRY_LEN)?,
                        len / NAME_ENTRY_LEN,
                    );
                }
                TAG_STRS => strs = (offset, len),
                _ if flags & SECTION_CRITICAL != 0 => {
                    return Err(ShrtError::UnknownCriticalSection(tag));
                }
                _ => {}
            }
        }
        let rva = rva.ok_or(ShrtError::Malformed("no RVA section"))?;
        let meta = meta.ok_or(ShrtError::Malformed("no META section"))?;

        let pool = b
            .get(strs.0..strs.0 + strs.1)
            .and_then(|p| std::str::from_utf8(p).ok())
            .ok_or(ShrtError::Malformed("string pool"))?;
        let text = |off: u32, len: u32| -> Option<(usize, usize)> {
            let (off, len) = (off as usize, len as usize);
            pool.get(off..off.checked_add(len)?)?;
            Some((strs.0 + off, len))
        };

        let mut domains = Vec::with_capacity(domn.1);
        for i in 0..domn.1 {
            let at = domn.0 + i * 8;
            let range = u32_at(b, at)
                .zip(u32_at(b, at + 4))
                .and_then(|(off, len)| text(off, len))
                .ok_or(ShrtError::Malformed("domain name"))?;
            domains.push(range);
        }

        let mut previous = 0u64;
        for i in 0..names.1 {
            let at = names.0 + i * NAME_ENTRY_LEN;
            let hash = u64_at(b, at).ok_or(ShrtError::Truncated)?;
            let slot = u32_at(b, at + 8).ok_or(ShrtError::Truncated)? as usize;
            let ok = u32_at(b, at + 12)
                .zip(u32_at(b, at + 16))
                .and_then(|(off, len)| text(off, len))
                .is_some();
            if hash < previous || slot >= id_count || !ok {
                return Err(ShrtError::Malformed("name index"));
            }
            previous = hash;
        }

        for slot in 0..id_count {
            let bits = u32_at(b, meta + slot * 4).ok_or(ShrtError::Truncated)?;
            if bits & META_PRESENT == 0 {
                continue;
            }
            if hook_from_bits((bits >> META_HOOK_SHIFT) & META_HOOK_MASK).is_err() {
                return Err(ShrtError::Malformed("hook preference"));
            }
            let domain = (bits >> META_DOMAIN_SHIFT) as u16;
            if domain != NO_DOMAIN && usize::from(domain) >= domains.len() {
                return Err(ShrtError::Malformed("domain index"));
            }
            let prologue_len = ((bits >> META_PROLOGUE_SHIFT) & 0xFF) as usize;
            if prologue_len != 0 {
                let Some(prol) = prol else {
                    return Err(ShrtError::Malformed("prologue without PROL section"));
                };
                let mask_idx = u16_at(b, prol + slot * 8 + 6).ok_or(ShrtError::Truncated)?;
                if !(4..=MAX_PROLOGUE_LEN).contains(&prologue_len)
                    || (mask_idx != NO_MASK && usize::from(mask_idx) >= mask.1)
                {
                    return Err(ShrtError::Malformed("prologue entry"));
                }
            }
        }

        Ok(Self {
            bytes,
            table_version,
            build,
            id_base,
            id_count,
            rva,
            meta,
            prol,
            mask,
            domains,
            names,
            strs,
        })
    }

    /// SHA-256 of the executable this table was compiled for.
    #[must_use]
    pub const fn build(&self) -> &[u8; 32] {
        &self.build
    }

    /// Version of the source table.
    #[must_use]
    pub const fn table_version(&self) -> u32 {
        self.table_version
    }

    /// Number of id slots (including holes).
    #[must_use]
    pub const fn id_count(&self) -> usize {
        self.id_count
    }

    /// Size of the table in memory: the file, plus a few words.
    #[must_use]
    pub fn byte_len(&self) -> usize {
        self.bytes.len()
    }

    /// Name of a capability domain.
    #[must_use]
    pub fn domain(&self, index: u16) -> Option<&str> {
        let (at, len) = *self.domains.get(usize::from(index))?;
        std::str::from_utf8(self.bytes.get(at..at + len)?).ok()
    }

    fn entry_at(&self, slot: usize) -> Option<ShrtEntry> {
        if slot >= self.id_count {
            return None;
        }
        let bits = u32_at(&self.bytes, self.meta + slot * 4)?;
        if bits & META_PRESENT == 0 {
            return None;
        }
        let domain = (bits >> META_DOMAIN_SHIFT) as u16;
        let prologue_len = ((bits >> META_PROLOGUE_SHIFT) & 0xFF) as u8;
        let prologue = match (prologue_len, self.prol) {
            (0, _) | (_, None) => None,
            (len, Some(prol)) => {
                let at = prol + slot * 8;
                let mask_idx = u16_at(&self.bytes, at + 6)?;
                let mask = if mask_idx == NO_MASK {
                    if len >= 32 {
                        u32::MAX
                    } else {
                        (1u32 << len) - 1
                    }
                } else {
                    u32_at(&self.bytes, self.mask.0 + usize::from(mask_idx) * 4)?
                };
                Some(PrologueCheck {
                    len,
                    mask,
                    hash: u32_at(&self.bytes, at)?,
                    tail_hash: u16_at(&self.bytes, at + 4)?,
                })
            }
        };
        Some(ShrtEntry {
            kind: kind_from_bits(bits),
            value: u32_at(&self.bytes, self.rva + slot * 4)?,
            quarantined: bits & META_QUARANTINED != 0,
            icf_shared: bits & META_ICF != 0,
            hook: hook_from_bits((bits >> META_HOOK_SHIFT) & META_HOOK_MASK).ok()?,
            domain: (domain != NO_DOMAIN).then_some(domain),
            prologue,
        })
    }

    /// Looks an entry up by numeric id: two reads, no hashing, no allocation.
    #[must_use]
    pub fn get(&self, id: u64) -> Option<ShrtEntry> {
        let slot = usize::try_from(id.checked_sub(self.id_base)?).ok()?;
        self.entry_at(slot)
    }

    /// Looks an entry up by name: a binary search over name hashes, then a string compare.
    #[must_use]
    pub fn find(&self, name: &str) -> Option<(u64, ShrtEntry)> {
        let wanted = fnv64_str(name);
        let hash_at = |i: usize| u64_at(&self.bytes, self.names.0 + i * NAME_ENTRY_LEN);
        let (mut lo, mut hi) = (0usize, self.names.1);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if hash_at(mid)? < wanted {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        while lo < self.names.1 && hash_at(lo)? == wanted {
            let at = self.names.0 + lo * NAME_ENTRY_LEN;
            let slot = u32_at(&self.bytes, at + 8)? as usize;
            let off = self.strs.0 + u32_at(&self.bytes, at + 12)? as usize;
            let len = u32_at(&self.bytes, at + 16)? as usize;
            if self.bytes.get(off..off + len)? == name.as_bytes() {
                return Some((self.id_base + slot as u64, self.entry_at(slot)?));
            }
            lo += 1;
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(id: u64, name: Option<&str>, value: u32) -> ShrtRecord {
        ShrtRecord {
            id,
            name: name.map(str::to_owned),
            kind: TargetKind::Function,
            value,
            quarantined: false,
            icf_shared: id & 1 == 0,
            hook: Some(HookPreference::InlinePrologue),
            domain: Some(["cap.a", "cap.b", "cap.b"][(id % 3) as usize].to_owned()),
            prologue: Some(BytePattern::parse("48 89 5C 24 ?? 57 48 83 EC 20 8B DA").unwrap()),
        }
    }

    fn sample() -> Vec<u8> {
        let mut records = vec![
            record(10, Some("player.apply_damage"), 0x1000),
            record(11, None, 0x2000),
            record(13, Some("world.spawn_item"), 0x3000),
        ];
        records[1].quarantined = true;
        records[1].kind = TargetKind::Vtable;
        encode(&[7u8; 32], 42, &records).unwrap()
    }

    fn reseal(bytes: &mut [u8]) {
        let sum = fnv64(bytes, 24..32);
        bytes[24..32].copy_from_slice(&sum.to_le_bytes());
    }

    #[test]
    fn round_trips_every_field() {
        let table = ShrtTable::parse(sample().into()).unwrap();
        assert_eq!(table.build(), &[7u8; 32]);
        assert_eq!(table.table_version(), 42);
        assert_eq!(table.id_count(), 4);

        let first = table.get(10).unwrap();
        assert_eq!(first.kind, TargetKind::Function);
        assert_eq!(first.value, 0x1000);
        assert!(first.icf_shared && !first.quarantined);
        assert_eq!(first.hook, Some(HookPreference::InlinePrologue));
        assert_eq!(table.domain(first.domain.unwrap()), Some("cap.b"));

        let check = first.prologue.unwrap();
        let live = [
            0x48, 0x89, 0x5C, 0x24, 0x08, 0x57, 0x48, 0x83, 0xEC, 0x20, 0x8B, 0xDA,
        ];
        assert!(check.matches(&live));
        let mut other_slot = live;
        other_slot[4] = 0x10; // under the wildcard
        assert!(check.matches(&other_slot));
        let mut detoured = live;
        detoured[..5].copy_from_slice(&[0xE9, 1, 2, 3, 4]);
        assert!(!check.matches(&detoured) && check.tail_matches(&detoured));
        let mut wrong = live;
        wrong[9] = 0x28;
        assert!(!check.matches(&wrong) && !check.tail_matches(&wrong));

        // With nothing concrete behind the jump there is nothing to recognise.
        for pattern in ["48 89 5C 24 08", "48 89 5C 24 08 ?? ?? ??"] {
            let short = PrologueCheck::from_pattern(&BytePattern::parse(pattern).unwrap()).unwrap();
            assert!(short.matches(&live));
            assert!(!short.tail_matches(&live) && !short.tail_matches(&detoured));
        }

        let second = table.get(11).unwrap();
        assert!(second.quarantined && second.value == 0 && second.prologue.is_none());
        assert_eq!(second.kind, TargetKind::Vtable);

        assert!(table.get(12).is_none(), "a hole in the id range");
        assert!(table.get(9).is_none() && table.get(14).is_none());
        assert_eq!(
            table.find("world.spawn_item").map(|(id, e)| (id, e.value)),
            Some((13, 0x3000))
        );
        assert!(table.find("world.spawn_items").is_none());
    }

    #[test]
    fn refuses_damaged_or_foreign_input() {
        let good = sample();
        assert_eq!(
            ShrtTable::parse(good[..40].into()).unwrap_err(),
            ShrtError::Truncated
        );
        assert_eq!(
            ShrtTable::parse(good[..good.len() - 1].into()).unwrap_err(),
            ShrtError::Truncated
        );

        let mut bad = good.clone();
        bad[1] = b'X';
        assert_eq!(
            ShrtTable::parse(bad.into()).unwrap_err(),
            ShrtError::BadMagic
        );

        let mut bad = good.clone();
        bad[8] = 2;
        reseal(&mut bad);
        assert_eq!(
            ShrtTable::parse(bad.into()).unwrap_err(),
            ShrtError::UnsupportedVersion(2)
        );

        let mut bad = good.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert_eq!(
            ShrtTable::parse(bad.into()).unwrap_err(),
            ShrtError::Checksum
        );

        // A section that points outside the file is refused even with a valid checksum.
        let mut bad = good.clone();
        bad[HEADER_LEN + 16..HEADER_LEN + 24].copy_from_slice(&u64::MAX.to_le_bytes());
        reseal(&mut bad);
        assert!(matches!(
            ShrtTable::parse(bad.into()),
            Err(ShrtError::Malformed(_))
        ));

        // Two sections with one tag: which one counts would be the reader's guess.
        let mut bad = good.clone();
        assert_eq!(bad[HEADER_LEN..HEADER_LEN + 4], TAG_RVA);
        bad[HEADER_LEN..HEADER_LEN + 4].copy_from_slice(&TAG_META);
        reseal(&mut bad);
        assert_eq!(
            ShrtTable::parse(bad.into()).unwrap_err(),
            ShrtError::Malformed("duplicate section")
        );
    }

    /// Every lookup a reader can make, so a damaged table that parses is exercised too.
    fn exercise(table: &ShrtTable) {
        for id in 0..32 {
            if let Some(entry) = table.get(id) {
                if let Some(domain) = entry.domain {
                    let _ = table.domain(domain);
                }
                if let Some(check) = entry.prologue {
                    let _ = check.matches(&[0x48; 16]) || check.tail_matches(&[0xE9; 16]);
                }
            }
        }
        for name in ["player.apply_damage", "world.spawn_item", "", "x"] {
            let _ = table.find(name);
        }
    }

    #[test]
    fn every_truncation_of_a_valid_file_is_refused_without_panicking() {
        let good = sample();
        for len in 0..good.len() {
            assert!(
                ShrtTable::parse(good[..len].into()).is_err(),
                "a file cut to {len} of {} bytes was accepted",
                good.len()
            );
        }
        assert!(ShrtTable::parse(good.into()).is_ok());
    }

    #[test]
    fn every_single_byte_change_is_refused_or_harmless() {
        let good = sample();
        for at in 0..good.len() {
            for flip in [0x01u8, 0x80, 0xFF] {
                // As damaged: the checksum catches every change.
                let mut bad = good.clone();
                bad[at] ^= flip;
                assert!(
                    ShrtTable::parse(bad.clone().into()).is_err(),
                    "byte {at} ^ {flip:#x} was accepted"
                );
                // As edited, with a valid checksum: refused, or parsed and safe to use.
                reseal(&mut bad);
                if let Ok(table) = ShrtTable::parse(bad.into()) {
                    exercise(&table);
                }
            }
        }
    }

    #[test]
    fn newer_minor_versions_and_optional_sections_are_accepted() {
        let mut newer = sample();
        newer[10] = 9; // minor
                       // Rename the optional name index to a tag this reader does not know.
        let dir = (0..8)
            .map(|i| HEADER_LEN + i * DIR_ENTRY_LEN)
            .find(|d| newer[*d..*d + 4] == TAG_NAME)
            .unwrap();
        newer[dir..dir + 4].copy_from_slice(b"XTRA");
        reseal(&mut newer);
        let table = ShrtTable::parse(newer.clone().into()).unwrap();
        assert_eq!(table.get(13).unwrap().value, 0x3000);
        assert!(table.find("world.spawn_item").is_none());

        // The same unknown section marked critical is refused.
        newer[dir + 4] = 1;
        reseal(&mut newer);
        assert_eq!(
            ShrtTable::parse(newer.into()).unwrap_err(),
            ShrtError::UnknownCriticalSection(*b"XTRA")
        );
    }
}
