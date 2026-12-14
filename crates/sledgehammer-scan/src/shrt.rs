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
//! The writer (`encode`) lives in the developer crate `sledgehammer-discover`, with the
//! `shrt-pack` and `shrt-dump` commands; [`layout`] is the byte layout it shares with this
//! reader.
//!
//! A reader rejects a different major version and any unknown section marked critical. It
//! accepts a higher minor version and skips unknown sections that are not critical, so new
//! optional data can be added without breaking installed readers.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use crate::anchor::{EntryState, HookPreference, TargetKind};
use crate::detour::{decode_jump, JumpKind};
use crate::pattern::BytePattern;
use crate::pe::PeImage;
use crate::resolver::{
    collect_domain_quarantine, DomainQuarantine, Resolution, ResolveFailure, Resolved,
    ResolvedSource,
};
use crate::rva::Rva;

/// First eight bytes of every `.shrt` file. The high bit and the line endings catch
/// transfers that mangle binary data.
pub const SHRT_MAGIC: [u8; 8] = [0x89, b'S', b'H', b'R', b'T', b'\r', b'\n', 0x1A];
/// Major format version this reader understands.
pub const SHRT_MAJOR: u16 = 1;
/// Minor format version this writer produces.
pub const SHRT_MINOR: u16 = 0;

/// The byte layout, for writers of the format (the writer lives in a developer crate).
///
/// Readers never need these: [`ShrtTable::parse`] is the only way in.
pub mod layout {
    use crate::anchor::{HookPreference, TargetKind};

    /// Bytes in the fixed header.
    pub const HEADER_LEN: usize = 88;
    /// Bytes per section directory entry.
    pub const DIR_ENTRY_LEN: usize = 24;
    /// Most sections a reader accepts.
    pub const MAX_SECTIONS: usize = 64;
    /// Directory flag: a reader that does not know the section must refuse the file.
    pub const SECTION_CRITICAL: u32 = 1;
    /// Sections and the header end on multiples of eight bytes; this is that mask.
    pub const ALIGN_MASK: usize = 7;

    /// Values (RVA or field offset), one `u32` per id slot.
    pub const TAG_RVA: [u8; 4] = *b"RVA ";
    /// Entry bits, one `u32` per id slot.
    pub const TAG_META: [u8; 4] = *b"META";
    /// Hashed entry invariants, eight bytes per id slot.
    pub const TAG_PROL: [u8; 4] = *b"PROL";
    /// Wildcard masks referenced from `PROL`.
    pub const TAG_MASK: [u8; 4] = *b"MASK";
    /// Domain names.
    pub const TAG_DOMN: [u8; 4] = *b"DOMN";
    /// Name index, sorted by hash.
    pub const TAG_NAME: [u8; 4] = *b"NAME";
    /// UTF-8 string pool.
    pub const TAG_STRS: [u8; 4] = *b"STRS";

    /// `META` bits 0-1: the target kind.
    pub const META_KIND_MASK: u32 = 0b11;
    /// `META` bit 2: quarantined.
    pub const META_QUARANTINED: u32 = 1 << 2;
    /// `META` bit 3: shared body (`/OPT:ICF`).
    pub const META_ICF: u32 = 1 << 3;
    /// `META` bits 4-6: the hook preference.
    pub const META_HOOK_SHIFT: u32 = 4;
    /// Mask of the hook preference after shifting.
    pub const META_HOOK_MASK: u32 = 0b111;
    /// `META` bit 7: the slot holds an entry.
    pub const META_PRESENT: u32 = 1 << 7;
    /// `META` bits 8-15: invariant length, 0 for none.
    pub const META_PROLOGUE_SHIFT: u32 = 8;
    /// `META` bits 16-31: domain index.
    pub const META_DOMAIN_SHIFT: u32 = 16;
    /// Domain index meaning "no domain".
    pub const NO_DOMAIN: u16 = u16::MAX;
    /// Mask index meaning "every byte is concrete".
    pub const NO_MASK: u16 = u16::MAX;
    /// Longest entry invariant.
    pub const MAX_PROLOGUE_LEN: usize = 32;
    /// Bytes per `NAME` entry.
    pub const NAME_ENTRY_LEN: usize = 24;

    const FNV64_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
    const FNV64_PRIME: u64 = 0x0000_0100_0000_01B3;

    /// FNV-1a-64 of `bytes`, with the bytes in `skip` read as zero (the checksum field).
    #[must_use]
    pub fn fnv64(bytes: &[u8], skip: std::ops::Range<usize>) -> u64 {
        let mut hash = FNV64_BASIS;
        for (i, byte) in bytes.iter().enumerate() {
            let byte = if skip.contains(&i) { 0 } else { *byte };
            hash = (hash ^ u64::from(byte)).wrapping_mul(FNV64_PRIME);
        }
        hash
    }

    /// Hash used by the `NAME` index.
    #[must_use]
    pub fn fnv64_str(text: &str) -> u64 {
        fnv64(text.as_bytes(), 0..0)
    }

    /// `META` kind bits of `kind`.
    #[must_use]
    pub const fn kind_bits(kind: TargetKind) -> u32 {
        match kind {
            TargetKind::Function => 0,
            TargetKind::Data => 1,
            TargetKind::Vtable => 2,
            TargetKind::FieldOffset => 3,
        }
    }

    /// `META` hook bits of `hook`, before shifting.
    #[must_use]
    pub const fn hook_bits(hook: Option<HookPreference>) -> u32 {
        match hook {
            None => 0,
            Some(HookPreference::InlinePrologue) => 1,
            Some(HookPreference::IntraFuncCallSite) => 2,
            Some(HookPreference::RdataVtableSlot) => 3,
            Some(HookPreference::InstanceShadowVtable) => 4,
        }
    }
}

use layout::{
    fnv64, fnv64_str, ALIGN_MASK, DIR_ENTRY_LEN, HEADER_LEN, MAX_PROLOGUE_LEN, MAX_SECTIONS,
    META_DOMAIN_SHIFT, META_HOOK_MASK, META_HOOK_SHIFT, META_ICF, META_KIND_MASK, META_PRESENT,
    META_PROLOGUE_SHIFT, META_QUARANTINED, NAME_ENTRY_LEN, NO_DOMAIN, NO_MASK, SECTION_CRITICAL,
    TAG_DOMN, TAG_MASK, TAG_META, TAG_NAME, TAG_PROL, TAG_RVA, TAG_STRS,
};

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

    /// Which of the [`Self::len`] bytes are concrete: bit `i` for byte `i`.
    #[must_use]
    pub const fn mask(&self) -> u32 {
        self.mask
    }

    /// FNV-1a-32 of the concrete bytes.
    #[must_use]
    pub const fn hash(&self) -> u32 {
        self.hash
    }

    /// Low 16 bits of FNV-1a-32 of the concrete bytes after the first five.
    #[must_use]
    pub const fn tail_hash(&self) -> u16 {
        self.tail_hash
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

impl PrologueCheck {
    /// The hashed counterpart of [`crate::classify_entry`]: compares the bytes at `rva`
    /// with this check and tells a detour another tool placed from a real mismatch.
    ///
    /// Only the common five-byte `jmp rel32` is recognised, because the tail hash
    /// covers the bytes right behind it: the jump must lead out of the image and
    /// [`Self::tail_matches`] must hold. Every other form (a 14-byte absolute jump,
    /// padding behind the jump, a short hop) fails closed: with hashes there is no way
    /// to line the original bytes up behind it.
    ///
    /// # Errors
    /// Returns the mismatch description when the bytes are unreadable or differ for any
    /// other reason.
    pub fn classify(&self, image: &PeImage<'_>, rva: Rva) -> Result<EntryState, String> {
        let Some(actual) = image.read(rva, self.len()) else {
            return Err(format!(
                "cannot read {} prologue bytes at RVA {rva}",
                self.len()
            ));
        };
        if self.matches(actual) {
            return Ok(EntryState::Clean);
        }
        let why = format!(
            "prologue mismatch at RVA {rva}: the bytes do not hash to the table's invariant"
        );
        let base = image.image_base();
        let Some(jump) = decode_jump(actual, base.wrapping_add(u64::from(rva.0))) else {
            return Err(why);
        };
        let leaves_image = jump.destination.is_some_and(|destination| {
            destination
                .checked_sub(base)
                .is_none_or(|offset| offset >= u64::from(image.size_of_image()))
        });
        if jump.kind == JumpKind::Rel32 && leaves_image && self.tail_matches(actual) {
            Ok(EntryState::ForeignDetour(JumpKind::Rel32))
        } else {
            Err(why)
        }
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

const fn kind_from_bits(bits: u32) -> TargetKind {
    match bits & META_KIND_MASK {
        0 => TargetKind::Function,
        1 => TargetKind::Data,
        2 => TargetKind::Vtable,
        _ => TargetKind::FieldOffset,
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

    /// Lowest id in the table; slot 0 holds it.
    #[must_use]
    pub const fn id_base(&self) -> u64 {
        self.id_base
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

    /// Number of domain names.
    #[must_use]
    pub fn domain_count(&self) -> usize {
        self.domains.len()
    }

    /// Every entry in id order, holes skipped.
    pub fn entries(&self) -> impl Iterator<Item = (u64, ShrtEntry)> + '_ {
        (0..self.id_count)
            .filter_map(|slot| Some((self.id_base + slot as u64, self.entry_at(slot)?)))
    }

    /// Every `(id, name)` of the name index, in index (hash) order. Empty when the table
    /// carries no names or a newer writer moved them to a section this reader skips.
    pub fn names(&self) -> impl Iterator<Item = (u64, &str)> + '_ {
        (0..self.names.1).filter_map(|i| {
            let at = self.names.0 + i * NAME_ENTRY_LEN;
            let slot = u32_at(&self.bytes, at + 8)? as usize;
            let off = self.strs.0 + u32_at(&self.bytes, at + 12)? as usize;
            let len = u32_at(&self.bytes, at + 16)? as usize;
            let name = std::str::from_utf8(self.bytes.get(off..off + len)?).ok()?;
            Some((self.id_base + slot as u64, name))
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

/// The runtime-table view of a [`ShrtTable`]: the same answers as
/// [`crate::RuntimeTable::resolve`] gives for the JSON form, keyed the same way. An
/// entry is keyed by its name, or `#<id>` when the table carries none.
impl ShrtTable {
    /// Every entry's key (its name, or `#<id>`), by id.
    #[must_use]
    pub fn keys(&self) -> BTreeMap<u64, String> {
        let mut keys: BTreeMap<u64, String> = BTreeMap::new();
        for (id, name) in self.names() {
            keys.entry(id).or_insert_with(|| name.to_owned());
        }
        for (id, _) in self.entries() {
            keys.entry(id).or_insert_with(|| format!("#{id}"));
        }
        keys
    }

    /// Looks an entry up by key: its name, or `#<id>`.
    #[must_use]
    pub fn find_key(&self, key: &str) -> Option<(u64, ShrtEntry)> {
        if let Some(found) = self.find(key) {
            return Some(found);
        }
        let id: u64 = key.strip_prefix('#')?.parse().ok()?;
        Some((id, self.get(id)?))
    }

    fn build_hex(&self) -> String {
        self.build.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Resolves every entry in O(1) per entry without scanning `.text`: the build
    /// SHA-256, the quarantine flag, [`TargetKind::check`] and the hashed invariant
    /// ([`PrologueCheck::classify`]). A detour another tool placed leaves the entry
    /// resolved, as in the JSON form.
    #[must_use]
    pub fn resolve(&self, exe_sha256: &str, image: &PeImage<'_>) -> Resolution {
        let exe_sha256 = exe_sha256.to_ascii_lowercase();
        let known_build = self.build_hex() == exe_sha256;
        let mut resolution = Resolution {
            exe_sha256: exe_sha256.clone(),
            known_build,
            table_version: self.table_version,
            resolved: BTreeMap::new(),
            failed: BTreeMap::new(),
        };
        let keys = self.keys();
        for (id, entry) in self.entries() {
            let key = keys.get(&id).cloned().unwrap_or_else(|| format!("#{id}"));
            let failure = if !known_build {
                Some(format!(
                    "unknown build: runtime table targets {}, running {exe_sha256}",
                    self.build_hex()
                ))
            } else if entry.quarantined {
                Some("entry is quarantined".to_owned())
            } else {
                let rva = Rva(entry.value);
                entry.kind.check(image, rva).err().or_else(|| {
                    entry
                        .prologue
                        .as_ref()
                        .and_then(|check| check.classify(image, rva).err())
                })
            };
            match failure {
                Some(why) => {
                    resolution.failed.insert(
                        key,
                        ResolveFailure {
                            attempts: vec![why],
                        },
                    );
                }
                None => {
                    resolution.resolved.insert(
                        key,
                        Resolved {
                            rva: Rva(entry.value),
                            source: ResolvedSource::Table,
                        },
                    );
                }
            }
        }
        resolution
    }

    /// How the entry bytes of `key` compare with its hashed invariant in `image`.
    /// `None` when the entry is unknown, quarantined, carries no invariant, or does not
    /// match at all.
    #[must_use]
    pub fn entry_state(&self, key: &str, image: &PeImage<'_>) -> Option<EntryState> {
        let (_, entry) = self.find_key(key)?;
        if entry.quarantined {
            return None;
        }
        entry.prologue?.classify(image, Rva(entry.value)).ok()
    }

    /// Capability-domain quarantine across this table for `resolution`.
    #[must_use]
    pub fn domain_quarantine(&self, resolution: &Resolution) -> DomainQuarantine {
        let keys = self.keys();
        let pairs: Vec<(String, Option<String>)> = self
            .entries()
            .map(|(id, entry)| {
                (
                    keys.get(&id).cloned().unwrap_or_else(|| format!("#{id}")),
                    entry.domain.and_then(|d| self.domain(d)).map(str::to_owned),
                )
            })
            .collect();
        collect_domain_quarantine(
            resolution,
            pairs
                .iter()
                .map(|(id, domain)| (id.as_str(), domain.as_deref())),
        )
    }
}
