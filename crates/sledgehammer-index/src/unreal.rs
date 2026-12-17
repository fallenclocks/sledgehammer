//! Clean-room Unreal Engine 4/5 reflection metadata decoders and static anchor scanner
//! (`sledgehammer.unreal-scan/1`).
//!
//! Provides three strictly bounded, read-only building blocks with zero hardcoded game RVAs:
//!
//! * **Bounded `FNamePool` (`GNames`) decoder** ([`decode_fname_pool_blocks`],
//!   [`decode_fname_pool_from_image`]): decodes UE 4.23+ / UE5 2-byte aligned `FNameEntry`
//!   blocks (both narrow ANSI/UTF-8 and UTF-16LE `bIsWide` entries), verifying the engine
//!   invariant that entry `0` at block `0`, offset `0` equals `"None"`.
//! * **Bounded `FUObjectArray` (`GObjects`) inspector** ([`parse_uobject_array_header`],
//!   [`inspect_uobject_array_in_image`]): validates chunked object-array header invariants,
//!   walks bounded `FUObjectItem` chunks, checks `UObjectBase::InternalIndex`, and resolves
//!   object names when paired with a decoded [`FNamePoolDecode`].
//! * **Static UE4/UE5 anchor scanner** ([`scan_unreal_image`], [`scan_unreal_harvest`]):
//!   scans a PE image (or an existing in-memory [`Harvest`] catalog + call graph) for public
//!   Unreal reflection RTTI families and writable-data candidate anchors for `FNamePool`,
//!   `GUObjectArray`, and `GWorld` via engine string clues and 1-hop singleton getters.
//!
//! Every candidate emitted by the scanner is an unverified static hypothesis
//! (`verified: false`). Aggregate [`UnrealScanCounts`] hold zero game strings or RVAs and
//! are safe to print and share; full [`UnrealScanReport`] files stay private on the
//! developer's machine.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use iced_x86::{Decoder, DecoderOptions, FlowControl, Mnemonic, OpKind};
use serde::{Deserialize, Serialize};
use sledgehammer_scan::pe::PeImage;
use sledgehammer_scan::rva::Rva;

use crate::catalog::{Catalog, CatalogString};
use crate::live::Harvest;

/// Schema identifier for serialized Unreal Engine scan reports.
pub const UNREAL_SCAN_SCHEMA: &str = "sledgehammer.unreal-scan/1";

/// Maximum `FNamePool` blocks accepted in one decode (matches UE `FNameMaxBlocks = 8192`).
pub const MAX_FNAME_BLOCKS: usize = 8192;

/// Maximum `FName` entries decoded per call.
pub const MAX_FNAME_ENTRIES: usize = 500_000;

/// Maximum length of a single `FName` string in code units (matches UE `NAME_SIZE = 1024`).
pub const MAX_FNAME_LEN: usize = 1024;

/// Maximum `FNamePool` block byte size accepted per block (UE default is `65536 * 2 = 128 KiB`).
pub const MAX_FNAME_BLOCK_BYTES: usize = 256 * 1024;

/// Maximum `FUObjectArray` chunks accepted in one inspection.
pub const MAX_UOBJECT_CHUNKS: usize = 2048;

/// Maximum `FUObjectArray` elements per chunk accepted in one layout.
pub const MAX_UOBJECT_ELEMENTS_PER_CHUNK: u32 = 262_144;

/// Maximum `UObjectBase` entries decoded in one inspection.
pub const MAX_UOBJECT_INSPECT: usize = 250_000;

/// Maximum candidate globals retained per anchor kind (`fname_pool`, `guobject_array`, `gworld`).
pub const MAX_ANCHOR_CANDIDATES: usize = 64;

/// `IMAGE_SCN_MEM_WRITE`.
const SCN_MEM_WRITE: u32 = 0x8000_0000;

/// Maximum functions disassembled per anchor kind to keep scans fast on giant monoliths.
const MAX_CLUE_FUNCTIONS_PER_KIND: usize = 256;

/// Maximum instructions decoded per function during anchor scanning.
const MAX_INSNS_PER_FUNCTION: usize = 512;

/// Maximum instructions decoded inside a 1-hop singleton getter callee.
const MAX_GETTER_INSNS: usize = 32;

/// Fallback window size (in bytes) when decoding around a string reference without `.pdata`.
const FALLBACK_WINDOW_BYTES: usize = 128;

/// Public UE4/UE5 string clues associated with `FNamePool` initialization or lookup.
const FNAME_POOL_CLUES: &[&str] = &[
    "ByteProperty",
    "IntProperty",
    "BoolProperty",
    "FloatProperty",
    "ObjectProperty",
    "NameProperty",
    "FNamePool",
    "FNameEntry",
    "Invalid FName",
    "GetNamePool",
];

/// Public UE4/UE5 string clues associated with `GUObjectArray` / `FUObjectArray`.
const GUOBJECT_ARRAY_CLUES: &[&str] = &[
    "FUObjectArray",
    "GUObjectArray",
    "MaxObjectsNotConsideredByGC",
    "StaticFindObject",
    "StaticAllocateObject",
    "DisregardForGC",
    "ObjObjects",
];

/// Public UE4/UE5 string clues associated with `GWorld` / `UWorld`.
const GWORLD_CLUES: &[&str] = &[
    "GWorld",
    "SeamlessTravel",
    "UWorld::Tick",
    "WorldContext",
    "LoadMap",
    "Browse:",
    "GetWorld",
];

/// Anchor family targeted by the static Unreal scanner.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnrealAnchorKind {
    /// Global `FNamePool` (`GNames`) name allocator.
    FnamePool,
    /// Global `FUObjectArray` (`GUObjectArray` / `GObjects`) chunked object registry.
    GuobjectArray,
    /// Global `GWorld` (`UWorldProxy` / `UWorld*`) pointer.
    Gworld,
}

impl UnrealAnchorKind {
    /// Canonical snake-case name of this anchor kind.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FnamePool => "fname_pool",
            Self::GuobjectArray => "guobject_array",
            Self::Gworld => "gworld",
        }
    }
}

/// One decoded UE 4.23+ / UE5 `FNameEntry` from an `FNamePool` block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FNameEntry {
    /// UE comparison index `(u32::from(block) << 16) | u32::from(offset_units)`.
    pub index: u32,
    /// Block index inside `FNamePool::Entries::Blocks`.
    pub block: u16,
    /// Stride-2 offset inside the block (byte offset divided by 2).
    pub offset_units: u16,
    /// `true` when the entry was encoded as UTF-16LE (`bIsWide == 1`).
    pub wide: bool,
    /// Decoded UTF-8 name text.
    pub text: String,
}

/// Shareable aggregate counts from decoding `FNamePool` blocks.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FNamePoolSummary {
    /// Number of blocks processed.
    pub blocks_parsed: usize,
    /// Total valid `FName` entries decoded.
    pub entries_decoded: usize,
    /// Entries decoded as UTF-16LE (`bIsWide == 1`).
    pub wide_entries: usize,
    /// Entries decoded as narrow ANSI/UTF-8 (`bIsWide == 0`).
    pub narrow_entries: usize,
    /// Whether entry `0` at block `0`, offset `0` matched `"None"`.
    pub first_entry_is_none: bool,
}

/// Complete bounded decode result from an `FNamePool`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FNamePoolDecode {
    /// Aggregate counts.
    pub summary: FNamePoolSummary,
    /// Decoded entries in `(block, offset_units)` order.
    pub entries: Vec<FNameEntry>,
}

impl FNamePoolDecode {
    /// Looks up a decoded `FName` string by its comparison index.
    #[must_use]
    pub fn lookup(&self, comparison_index: u32) -> Option<&str> {
        self.entries
            .binary_search_by_key(&comparison_index, |e| e.index)
            .ok()
            .map(|idx| self.entries[idx].text.as_str())
    }
}

/// Decodes one or more UE 4.23+ / UE5 `FNamePool` entry blocks.
///
/// Each entry begins on a 2-byte boundary with a 16-bit little-endian `FNameEntryHeader`:
/// bit `0` is `bIsWide`, bits `1..=5` are lowercase probe hash bits, and bits `6..=15`
/// encode the string length in code units (`0..=1023`). A header with length `0` ends the
/// active region of that block. Entry `0` at block `0`, offset `0` must be narrow `"None"`.
///
/// # Errors
/// Returns an error if `blocks` is empty or exceeds [`MAX_FNAME_BLOCKS`], any block exceeds
/// [`MAX_FNAME_BLOCK_BYTES`], entry `0` is not `"None"`, any entry overflows its block or
/// [`MAX_FNAME_LEN`], or contains invalid UTF-8 / UTF-16LE / NUL bytes.
pub fn decode_fname_pool_blocks(
    blocks: &[&[u8]],
    max_entries: usize,
) -> Result<FNamePoolDecode, String> {
    if blocks.is_empty() {
        return Err("FNamePool requires at least one block".into());
    }
    if blocks.len() > MAX_FNAME_BLOCKS {
        return Err(format!(
            "FNamePool block count {} exceeds limit {MAX_FNAME_BLOCKS}",
            blocks.len()
        ));
    }
    let cap = max_entries.min(MAX_FNAME_ENTRIES);
    let mut entries = Vec::new();
    let mut wide_entries = 0usize;
    let mut narrow_entries = 0usize;
    let mut first_entry_is_none = false;

    'blocks: for (block_idx, block) in blocks.iter().enumerate() {
        if block.len() > MAX_FNAME_BLOCK_BYTES {
            return Err(format!(
                "FNamePool block {block_idx} size {} exceeds limit {MAX_FNAME_BLOCK_BYTES}",
                block.len()
            ));
        }
        let block_u16 = u16::try_from(block_idx)
            .map_err(|_| format!("FNamePool block index {block_idx} overflows u16"))?;
        let mut cursor = 0usize;
        while cursor + 2 <= block.len() {
            let header = u16::from_le_bytes([block[cursor], block[cursor + 1]]);
            let char_len = usize::from(header >> 6);
            if header == 0 || char_len == 0 {
                break;
            }
            if char_len > MAX_FNAME_LEN {
                return Err(format!(
                    "FNamePool block {block_idx} offset 0x{cursor:X}: entry length {char_len} exceeds {MAX_FNAME_LEN}"
                ));
            }
            let wide = (header & 1) != 0;
            let byte_len = if wide {
                char_len
                    .checked_mul(2)
                    .ok_or_else(|| "FNamePool wide byte length overflow".to_owned())?
            } else {
                char_len
            };
            let payload_start = cursor
                .checked_add(2)
                .ok_or_else(|| "FNamePool cursor overflow".to_owned())?;
            let payload_end = payload_start
                .checked_add(byte_len)
                .ok_or_else(|| "FNamePool payload end overflow".to_owned())?;
            let payload = block.get(payload_start..payload_end).ok_or_else(|| {
                format!(
                    "FNamePool block {block_idx} offset 0x{cursor:X}: entry length {byte_len} exceeds block bounds {}",
                    block.len()
                )
            })?;

            let text = if wide {
                let mut units = Vec::with_capacity(char_len);
                for pair in payload.as_chunks::<2>().0 {
                    let unit = u16::from_le_bytes([pair[0], pair[1]]);
                    if unit == 0 {
                        return Err(format!(
                            "FNamePool block {block_idx} offset 0x{cursor:X}: embedded NUL in wide FName"
                        ));
                    }
                    units.push(unit);
                }
                String::from_utf16(&units).map_err(|_| {
                    format!(
                        "FNamePool block {block_idx} offset 0x{cursor:X}: invalid UTF-16LE FName"
                    )
                })?
            } else {
                if payload.contains(&0) {
                    return Err(format!(
                        "FNamePool block {block_idx} offset 0x{cursor:X}: embedded NUL in narrow FName"
                    ));
                }
                std::str::from_utf8(payload)
                    .map(str::to_owned)
                    .map_err(|_| {
                        format!(
                            "FNamePool block {block_idx} offset 0x{cursor:X}: invalid UTF-8 FName"
                        )
                    })?
            };

            let offset_units = u16::try_from(cursor / 2).map_err(|_| {
                format!(
                    "FNamePool block {block_idx} offset 0x{cursor:X} exceeds stride-2 u16 range"
                )
            })?;
            let index = (u32::from(block_u16) << 16) | u32::from(offset_units);

            if block_idx == 0 && cursor == 0 {
                if wide || text != "None" {
                    return Err(format!(
                        "FNamePool invariant failed: entry 0 must be narrow \"None\", found {text:?} (wide={wide})"
                    ));
                }
                first_entry_is_none = true;
            }

            if wide {
                wide_entries += 1;
            } else {
                narrow_entries += 1;
            }
            entries.push(FNameEntry {
                index,
                block: block_u16,
                offset_units,
                wide,
                text,
            });
            if entries.len() >= cap {
                break 'blocks;
            }

            // Advance to next 2-byte stride boundary.
            let padded_bytes = byte_len.div_ceil(2) * 2;
            cursor = payload_start
                .checked_add(padded_bytes)
                .ok_or_else(|| "FNamePool stride advance overflow".to_owned())?;
        }
    }

    if !first_entry_is_none {
        return Err("FNamePool block 0 did not start with valid \"None\" entry".into());
    }

    Ok(FNamePoolDecode {
        summary: FNamePoolSummary {
            blocks_parsed: blocks.len(),
            entries_decoded: entries.len(),
            wide_entries,
            narrow_entries,
            first_entry_is_none,
        },
        entries,
    })
}

/// Decodes an `FNamePool` block pointer array embedded inside a mapped or synthetic [`PeImage`].
///
/// Reads `block_count` 64-bit pointers starting at `blocks_array_rva`, translates each pointer
/// against `image.image_base()`, slices `block_byte_len` bytes per non-null block, and passes
/// them to [`decode_fname_pool_blocks`].
///
/// # Errors
/// Returns an error if `block_count` or `block_byte_len` is zero or exceeds bounds, any block
/// pointer lies outside `image`, or [`decode_fname_pool_blocks`] rejects the block contents.
pub fn decode_fname_pool_from_image(
    image: &PeImage<'_>,
    blocks_array_rva: u32,
    block_count: usize,
    block_byte_len: usize,
    max_entries: usize,
) -> Result<FNamePoolDecode, String> {
    if block_count == 0 || block_count > MAX_FNAME_BLOCKS {
        return Err(format!(
            "FNamePool block_count {block_count} must be in 1..={MAX_FNAME_BLOCKS}"
        ));
    }
    if !(6..=MAX_FNAME_BLOCK_BYTES).contains(&block_byte_len) {
        return Err(format!(
            "FNamePool block_byte_len {block_byte_len} must be in 6..={MAX_FNAME_BLOCK_BYTES}"
        ));
    }
    let mut slices = Vec::with_capacity(block_count);
    for idx in 0..block_count {
        let off = u32::try_from(
            idx.checked_mul(8)
                .ok_or_else(|| "FNamePool block table index overflow".to_owned())?,
        )
        .map_err(|_| "FNamePool block table offset overflows u32".to_owned())?;
        let ptr_rva = blocks_array_rva
            .checked_add(off)
            .ok_or_else(|| "FNamePool block table RVA overflow".to_owned())?;
        let ptr = image
            .read_u64(Rva(ptr_rva))
            .ok_or_else(|| format!("FNamePool block pointer {idx} at 0x{ptr_rva:X} unreadable"))?;
        if ptr == 0 {
            break;
        }
        let block_rva = ptr_to_rva(image, ptr).ok_or_else(|| {
            format!("FNamePool block {idx} pointer 0x{ptr:X} lies outside image bounds")
        })?;
        let bytes = image.read(Rva(block_rva), block_byte_len).ok_or_else(|| {
            format!("FNamePool block {idx} at 0x{block_rva:X} ({block_byte_len} bytes) unreadable")
        })?;
        slices.push(bytes);
    }
    decode_fname_pool_blocks(&slices, max_entries)
}

/// Validated `FChunkedFixedUObjectArray` (`FUObjectArray::ObjObjects`) header fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UObjectArrayHeader {
    /// Pointer to the array of chunk pointers (`FUObjectItem**`).
    pub objects_ptr: u64,
    /// Optional pointer to pre-allocated object items (`FUObjectItem*`).
    pub preallocated_ptr: u64,
    /// Maximum object capacity (`MaxElements`).
    pub max_elements: i32,
    /// Current populated object count (`NumElements`).
    pub num_elements: i32,
    /// Maximum chunk table capacity (`MaxChunks`).
    pub max_chunks: i32,
    /// Current allocated chunk count (`NumChunks`).
    pub num_chunks: i32,
}

/// Configurable byte layout for `FUObjectItem` and `UObjectBase` inspection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UObjectLayout {
    /// Byte size of each `FUObjectItem` slot (standard UE 4.23+/UE5 x64 is `24`).
    pub item_stride: u32,
    /// Object items stored per chunk (standard UE is `65_536`).
    pub elements_per_chunk: u32,
    /// Byte offset of `UObjectBase::InternalIndex` (`i32`, standard x64 is `12`).
    pub internal_index_offset: u32,
    /// Byte offset of `UObjectBase::ClassPrivate` (`u64`, standard x64 is `16`).
    pub class_private_offset: u32,
    /// Byte offset of `UObjectBase::NamePrivate.ComparisonIndex` (`u32`, standard x64 is `24`).
    pub name_index_offset: u32,
    /// Byte offset of `UObjectBase::OuterPrivate` (`u64`, standard x64 is `32`).
    pub outer_private_offset: u32,
}

impl Default for UObjectLayout {
    fn default() -> Self {
        Self {
            item_stride: 24,
            elements_per_chunk: 65_536,
            internal_index_offset: 12,
            class_private_offset: 16,
            name_index_offset: 24,
            outer_private_offset: 32,
        }
    }
}

/// One bounded `UObjectBase` entry read from an `FUObjectArray` chunk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UObjectSummary {
    /// Slot index / `UObjectBase::InternalIndex`.
    pub internal_index: i32,
    /// RVA of the `UObjectBase` instance inside the image.
    pub object_rva: u32,
    /// Optional RVA of `ClassPrivate` when it points inside the image.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub class_rva: Option<u32>,
    /// Optional RVA of `OuterPrivate` when it points inside the image.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outer_rva: Option<u32>,
    /// `NamePrivate.ComparisonIndex` (`FName` index).
    pub name_index: u32,
    /// Decoded `FName` text when resolved against a supplied [`FNamePoolDecode`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

/// Bounded `FUObjectArray` inspection report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UObjectArrayReport {
    /// `NumElements` reported by header.
    pub num_elements: usize,
    /// `MaxElements` reported by header.
    pub max_elements: usize,
    /// `NumChunks` reported by header.
    pub num_chunks: usize,
    /// `MaxChunks` reported by header.
    pub max_chunks: usize,
    /// Number of non-null `UObjectBase` slots decoded and invariant-checked.
    pub valid_objects: usize,
    /// Number of null / recycled `FUObjectItem` slots skipped.
    pub null_slots: usize,
    /// Number of objects whose `NamePrivate` resolved in the supplied `FNamePool`.
    pub named_objects: usize,
    /// Decoded objects in slot order.
    pub objects: Vec<UObjectSummary>,
}

/// Parses and validates the 32-byte `FChunkedFixedUObjectArray` header.
///
/// # Errors
/// Returns an error if fewer than 32 bytes are supplied or any structural invariant fails
/// (negative counts, `num > max`, `max_chunks > MAX_UOBJECT_CHUNKS`, or null `objects_ptr`
/// when `num_chunks > 0`).
pub fn parse_uobject_array_header(bytes: &[u8]) -> Result<UObjectArrayHeader, String> {
    if bytes.len() < 32 {
        return Err(format!(
            "FUObjectArray header needs 32 bytes, found {}",
            bytes.len()
        ));
    }
    let read_u64_at = |at: usize| -> u64 {
        u64::from_le_bytes([
            bytes[at],
            bytes[at + 1],
            bytes[at + 2],
            bytes[at + 3],
            bytes[at + 4],
            bytes[at + 5],
            bytes[at + 6],
            bytes[at + 7],
        ])
    };
    let read_i32_at = |at: usize| -> i32 {
        i32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
    };

    let header = UObjectArrayHeader {
        objects_ptr: read_u64_at(0),
        preallocated_ptr: read_u64_at(8),
        max_elements: read_i32_at(16),
        num_elements: read_i32_at(20),
        max_chunks: read_i32_at(24),
        num_chunks: read_i32_at(28),
    };

    if header.max_elements < 0
        || header.num_elements < 0
        || header.max_chunks < 0
        || header.num_chunks < 0
    {
        return Err("FUObjectArray header contains negative count".into());
    }
    if header.num_elements > header.max_elements {
        return Err(format!(
            "FUObjectArray NumElements ({}) exceeds MaxElements ({})",
            header.num_elements, header.max_elements
        ));
    }
    if header.num_chunks > header.max_chunks {
        return Err(format!(
            "FUObjectArray NumChunks ({}) exceeds MaxChunks ({})",
            header.num_chunks, header.max_chunks
        ));
    }
    if usize::try_from(header.max_chunks).unwrap_or(usize::MAX) > MAX_UOBJECT_CHUNKS {
        return Err(format!(
            "FUObjectArray MaxChunks ({}) exceeds limit {MAX_UOBJECT_CHUNKS}",
            header.max_chunks
        ));
    }
    if header.num_elements > 0 && header.num_chunks == 0 {
        return Err("FUObjectArray has NumElements > 0 with NumChunks == 0".into());
    }
    if header.num_chunks > 0 && header.objects_ptr == 0 {
        return Err("FUObjectArray has NumChunks > 0 with null Objects pointer".into());
    }
    Ok(header)
}

/// Inspects a chunked `FUObjectArray` inside a mapped or synthetic [`PeImage`].
///
/// Validates the header, chunk pointers, and `UObjectBase::InternalIndex == slot_index`
/// invariant for every non-null object slot up to `max_objects`.
///
/// # Errors
/// Returns an error if `layout` is invalid, the header or chunk table is unreadable or
/// violates invariants, or any non-null `UObjectBase` has a mismatched `InternalIndex`.
pub fn inspect_uobject_array_in_image(
    image: &PeImage<'_>,
    header_rva: u32,
    layout: UObjectLayout,
    names: Option<&FNamePoolDecode>,
    max_objects: usize,
) -> Result<UObjectArrayReport, String> {
    if !(8..=128).contains(&layout.item_stride) {
        return Err(format!(
            "UObjectLayout item_stride {} must be in 8..=128",
            layout.item_stride
        ));
    }
    if layout.elements_per_chunk == 0 || layout.elements_per_chunk > MAX_UOBJECT_ELEMENTS_PER_CHUNK
    {
        return Err(format!(
            "UObjectLayout elements_per_chunk {} must be in 1..={MAX_UOBJECT_ELEMENTS_PER_CHUNK}",
            layout.elements_per_chunk
        ));
    }

    let header_bytes = image
        .read(Rva(header_rva), 32)
        .ok_or_else(|| format!("FUObjectArray header at 0x{header_rva:X} unreadable"))?;
    let header = parse_uobject_array_header(header_bytes)?;

    let num_elements = usize::try_from(header.num_elements).unwrap_or(0);
    let max_elements = usize::try_from(header.max_elements).unwrap_or(0);
    let num_chunks = usize::try_from(header.num_chunks).unwrap_or(0);
    let max_chunks = usize::try_from(header.max_chunks).unwrap_or(0);
    let cap = max_objects.min(MAX_UOBJECT_INSPECT);
    let per_chunk = usize::try_from(layout.elements_per_chunk).unwrap_or(1);

    let mut objects = Vec::new();
    let mut null_slots = 0usize;
    let mut named_objects = 0usize;

    if num_elements > 0 {
        let chunks_table_rva = ptr_to_rva(image, header.objects_ptr).ok_or_else(|| {
            format!(
                "FUObjectArray Objects pointer 0x{:X} lies outside image bounds",
                header.objects_ptr
            )
        })?;
        let needed_chunks = num_elements.div_ceil(per_chunk);
        if needed_chunks > num_chunks {
            return Err(format!(
                "FUObjectArray NumElements ({num_elements}) needs {needed_chunks} chunks but NumChunks is {num_chunks}"
            ));
        }

        let mut slot_index = 0usize;
        'chunks: for chunk_idx in 0..needed_chunks {
            let chunk_ptr_off = u32::try_from(
                chunk_idx
                    .checked_mul(8)
                    .ok_or_else(|| "FUObjectArray chunk table offset overflow".to_owned())?,
            )
            .map_err(|_| "FUObjectArray chunk table offset overflows u32".to_owned())?;
            let chunk_ptr_rva = chunks_table_rva
                .checked_add(chunk_ptr_off)
                .ok_or_else(|| "FUObjectArray chunk pointer RVA overflow".to_owned())?;
            let chunk_ptr = image.read_u64(Rva(chunk_ptr_rva)).ok_or_else(|| {
                format!("FUObjectArray chunk pointer {chunk_idx} at 0x{chunk_ptr_rva:X} unreadable")
            })?;
            let chunk_rva = ptr_to_rva(image, chunk_ptr).ok_or_else(|| {
                format!(
                    "FUObjectArray chunk {chunk_idx} pointer 0x{chunk_ptr:X} lies outside image bounds"
                )
            })?;

            let slots_in_chunk = per_chunk.min(num_elements - slot_index);
            for local_idx in 0..slots_in_chunk {
                if objects.len() >= cap {
                    break 'chunks;
                }
                let item_off = u32::try_from(
                    local_idx
                        .checked_mul(layout.item_stride as usize)
                        .ok_or_else(|| "FUObjectItem offset overflow".to_owned())?,
                )
                .map_err(|_| "FUObjectItem offset overflows u32".to_owned())?;
                let item_rva = chunk_rva
                    .checked_add(item_off)
                    .ok_or_else(|| "FUObjectItem RVA overflow".to_owned())?;
                let obj_ptr = image.read_u64(Rva(item_rva)).ok_or_else(|| {
                    format!("FUObjectItem {slot_index} at 0x{item_rva:X} unreadable")
                })?;

                if obj_ptr == 0 {
                    null_slots += 1;
                    slot_index += 1;
                    continue;
                }

                let obj_rva = ptr_to_rva(image, obj_ptr).ok_or_else(|| {
                    format!(
                        "UObjectBase slot {slot_index} pointer 0x{obj_ptr:X} lies outside image bounds"
                    )
                })?;
                let idx_rva = obj_rva
                    .checked_add(layout.internal_index_offset)
                    .ok_or_else(|| "UObjectBase InternalIndex RVA overflow".to_owned())?;
                let internal_index = image.read_i32(Rva(idx_rva)).ok_or_else(|| {
                    format!("UObjectBase InternalIndex at 0x{idx_rva:X} unreadable")
                })?;
                let expected_index = i32::try_from(slot_index)
                    .map_err(|_| "FUObjectArray slot index overflows i32".to_owned())?;
                if internal_index != expected_index {
                    return Err(format!(
                        "UObjectBase invariant failed at slot {slot_index}: InternalIndex was {internal_index}"
                    ));
                }

                let class_rva = obj_rva
                    .checked_add(layout.class_private_offset)
                    .and_then(|r| image.read_u64(Rva(r)))
                    .filter(|&p| p != 0)
                    .and_then(|p| ptr_to_rva(image, p));
                let outer_rva = obj_rva
                    .checked_add(layout.outer_private_offset)
                    .and_then(|r| image.read_u64(Rva(r)))
                    .filter(|&p| p != 0)
                    .and_then(|p| ptr_to_rva(image, p));
                let name_rva = obj_rva
                    .checked_add(layout.name_index_offset)
                    .ok_or_else(|| "UObjectBase NamePrivate RVA overflow".to_owned())?;
                let name_bytes = image.read(Rva(name_rva), 4).ok_or_else(|| {
                    format!("UObjectBase NamePrivate at 0x{name_rva:X} unreadable")
                })?;
                let name_index = u32::from_le_bytes([
                    name_bytes[0],
                    name_bytes[1],
                    name_bytes[2],
                    name_bytes[3],
                ]);
                let name = names.and_then(|pool| pool.lookup(name_index).map(str::to_owned));
                if name.is_some() {
                    named_objects += 1;
                }

                objects.push(UObjectSummary {
                    internal_index,
                    object_rva: obj_rva,
                    class_rva,
                    outer_rva,
                    name_index,
                    name,
                });
                slot_index += 1;
            }
        }
    }

    Ok(UObjectArrayReport {
        num_elements,
        max_elements,
        num_chunks,
        max_chunks,
        valid_objects: objects.len(),
        null_slots,
        named_objects,
        objects,
    })
}

/// Shareable aggregate counts from an Unreal Engine static scan (zero game strings or RVAs).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnrealScanCounts {
    /// Whether the scan read a PE `"disk_image"` or an in-memory `"harvest"`.
    pub source_mode: String,
    /// Total MSVC RTTI classes in the scanned catalog.
    pub total_rtti_classes: usize,
    /// RTTI classes matching public `UObject`/`UClass`/`UStruct`/`UField` families.
    pub uobject_family_classes: usize,
    /// RTTI classes matching public `AActor`/`APawn`/`ACharacter`/`APlayerController` families.
    pub aactor_family_classes: usize,
    /// RTTI classes matching public `UWorld`/`UGameInstance`/`UEngine`/`ULevel` families.
    pub uworld_family_classes: usize,
    /// RTTI classes matching public `FName`/`FUObjectArray`/`FProperty`/`FWorldContext` families.
    pub fstruct_family_classes: usize,
    /// Referenced catalog strings matching public `FNamePool` clues.
    pub fname_pool_clue_strings: usize,
    /// Referenced catalog strings matching public `GUObjectArray` clues.
    pub guobject_array_clue_strings: usize,
    /// Referenced catalog strings matching public `GWorld` clues.
    pub gworld_clue_strings: usize,
    /// Writable-data candidate RVAs ranked for `FNamePool`.
    pub fname_pool_candidates: usize,
    /// Writable-data candidate RVAs ranked for `GUObjectArray`.
    pub guobject_array_candidates: usize,
    /// Writable-data candidate RVAs ranked for `GWorld`.
    pub gworld_candidates: usize,
}

/// One unverified static candidate anchor for `FNamePool`, `GUObjectArray`, or `GWorld`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnrealAnchorCandidate {
    /// Anchor family (`fname_pool`, `guobject_array`, or `gworld`).
    pub kind: UnrealAnchorKind,
    /// Candidate writable-data global RVA.
    pub global_rva: u32,
    /// Representative function RVA referencing this global (or calling a 1-hop getter).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub referencing_function: Option<u32>,
    /// Public clue tag explaining why this global was surfaced (no arbitrary game data).
    pub clue: String,
    /// Number of distinct clue sites or 1-hop singleton getters pointing to this global.
    pub evidence_hits: usize,
    /// Always `false`: static anchor scans are unverified until confirmed on a build.
    pub verified: bool,
}

/// Complete private Unreal Engine scan report (`sledgehammer.unreal-scan/1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnrealScanReport {
    /// Schema identifier ([`UNREAL_SCAN_SCHEMA`]).
    pub schema: String,
    /// Lowercase hex SHA-256 of the scanned executable.
    pub build: String,
    /// Always `false`: static scanner hypotheses are unverified.
    pub verified: bool,
    /// Shareable aggregate counts (zero RVAs or strings).
    pub counts: UnrealScanCounts,
    /// Private candidate global RVAs ranked by `(kind, evidence_hits desc, global_rva asc)`.
    pub candidates: Vec<UnrealAnchorCandidate>,
}

/// Counts-only shareable summary envelope for stdout printing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnrealScanSummary {
    /// Schema identifier ([`UNREAL_SCAN_SCHEMA`]).
    pub schema: String,
    /// Lowercase hex SHA-256 of the scanned executable.
    pub build: String,
    /// Always `false`.
    pub verified: bool,
    /// Aggregate counts safe to print or record in benchmarks.
    pub counts: UnrealScanCounts,
}

impl UnrealScanReport {
    /// Returns the counts-only shareable summary with all candidate RVAs stripped.
    #[must_use]
    pub fn to_summary(&self) -> UnrealScanSummary {
        UnrealScanSummary {
            schema: self.schema.clone(),
            build: self.build.clone(),
            verified: self.verified,
            counts: self.counts.clone(),
        }
    }
}

fn ptr_to_rva(image: &PeImage<'_>, ptr: u64) -> Option<u32> {
    let rva = u32::try_from(ptr.checked_sub(image.image_base())?).ok()?;
    (rva < image.size_of_image()).then_some(rva)
}

fn is_writable_data(image: &PeImage<'_>, rva: u32) -> bool {
    image
        .section_for(u64::from(rva))
        .is_some_and(|sec| !sec.is_executable() && (sec.characteristics & SCN_MEM_WRITE) != 0)
}

fn classify_ue_rtti(catalog: &Catalog) -> (usize, usize, usize, usize) {
    let mut uobject = 0usize;
    let mut aactor = 0usize;
    let mut uworld = 0usize;
    let mut fstruct = 0usize;

    for cls in &catalog.classes {
        let name = cls.decorated.as_str();
        if [
            "UObject",
            "UClass",
            "UStruct",
            "UField",
            "UPackage",
            "UScriptStruct",
            "UFunction",
            "UEnum",
        ]
        .iter()
        .any(|needle| name.contains(needle))
        {
            uobject += 1;
        }
        if [
            "AActor",
            "APawn",
            "ACharacter",
            "APlayerController",
            "AGameMode",
            "AGameState",
            "AWorldSettings",
        ]
        .iter()
        .any(|needle| name.contains(needle))
        {
            aactor += 1;
        }
        if [
            "UWorld",
            "UGameInstance",
            "ULocalPlayer",
            "UEngine",
            "UGameEngine",
            "ULevel",
            "UActorComponent",
        ]
        .iter()
        .any(|needle| name.contains(needle))
        {
            uworld += 1;
        }
        if [
            "FName",
            "FNamePool",
            "FUObjectArray",
            "FProperty",
            "FObjectProperty",
            "FStructProperty",
            "FWorldContext",
        ]
        .iter()
        .any(|needle| name.contains(needle))
        {
            fstruct += 1;
        }
    }

    (uobject, aactor, uworld, fstruct)
}

fn match_clue_string<'a>(text: &str, clues: &[&'a str]) -> Option<&'a str> {
    clues
        .iter()
        .copied()
        .find(|&clue| text == clue || (clue.len() >= 8 && text.len() <= 160 && text.contains(clue)))
}

struct ClueSite {
    insn_rva: u32,
    fn_rva: Option<u32>,
    clue: &'static str,
}

fn collect_clue_sites(strings: &[CatalogString], clues: &[&'static str]) -> (usize, Vec<ClueSite>) {
    let mut matched_strings = 0usize;
    let mut sites = Vec::new();
    for s in strings {
        if let Some(clue) = match_clue_string(&s.text, clues) {
            matched_strings += 1;
            for u in &s.uses {
                sites.push(ClueSite {
                    insn_rva: u.insn.0,
                    fn_rva: u.function.map(|f| f.0),
                    clue,
                });
            }
        }
    }
    (matched_strings, sites)
}

fn decode_range_globals_and_calls(
    image: &PeImage<'_>,
    start_rva: u32,
    end_rva: u32,
    max_insns: usize,
) -> (BTreeSet<u32>, BTreeSet<u32>) {
    let mut globals = BTreeSet::new();
    let mut direct_calls = BTreeSet::new();
    let Some(len) = end_rva.checked_sub(start_rva) else {
        return (globals, direct_calls);
    };
    let Some(bytes) = image.read(Rva(start_rva), len as usize) else {
        return (globals, direct_calls);
    };
    let mut decoder = Decoder::with_ip(64, bytes, u64::from(start_rva), DecoderOptions::NONE);
    let mut count = 0usize;
    while decoder.can_decode() && count < max_insns {
        let insn = decoder.decode();
        count += 1;
        if insn.is_invalid() {
            continue;
        }
        if matches!(
            insn.flow_control(),
            FlowControl::Call | FlowControl::UnconditionalBranch
        ) && insn.op0_kind() == OpKind::NearBranch64
        {
            if let Ok(target) = u32::try_from(insn.near_branch_target()) {
                if image.is_code(u64::from(target)) {
                    direct_calls.insert(target);
                }
            }
            continue;
        }
        if insn.is_ip_rel_memory_operand() {
            if let Ok(target) = u32::try_from(insn.ip_rel_memory_address()) {
                if insn.mnemonic() != Mnemonic::Call && is_writable_data(image, target) {
                    globals.insert(target);
                }
            }
        }
    }
    (globals, direct_calls)
}

fn singleton_getter_global(image: &PeImage<'_>, callee_rva: u32) -> Option<u32> {
    let (start, end) = if let Some(rf) = image.runtime_function_for(callee_rva) {
        if rf.begin != callee_rva || rf.end.saturating_sub(rf.begin) > 160 {
            return None;
        }
        (rf.begin, rf.end)
    } else {
        let sec = image.section_for(u64::from(callee_rva))?;
        if !sec.is_executable() {
            return None;
        }
        let sec_end = sec.virtual_address.saturating_add(sec.raw_size);
        let end = callee_rva.saturating_add(64).min(sec_end);
        (callee_rva, end)
    };
    let (globals, _) = decode_range_globals_and_calls(image, start, end, MAX_GETTER_INSNS);
    (globals.len() == 1)
        .then(|| globals.into_iter().next())
        .flatten()
}

#[derive(Default)]
struct CandidateAcc {
    hits: usize,
    fn_rva: Option<u32>,
    clue: String,
    seen_sites: BTreeSet<(Option<u32>, &'static str)>,
}

fn finalize_candidates(
    kind: UnrealAnchorKind,
    acc: BTreeMap<u32, CandidateAcc>,
) -> Vec<UnrealAnchorCandidate> {
    let mut out: Vec<UnrealAnchorCandidate> = acc
        .into_iter()
        .map(|(global_rva, entry)| UnrealAnchorCandidate {
            kind,
            global_rva,
            referencing_function: entry.fn_rva,
            clue: entry.clue,
            evidence_hits: entry.hits,
            verified: false,
        })
        .collect();
    out.sort_by(|a, b| {
        b.evidence_hits
            .cmp(&a.evidence_hits)
            .then(a.global_rva.cmp(&b.global_rva))
    });
    out.truncate(MAX_ANCHOR_CANDIDATES);
    out
}

fn scan_kind_from_image(
    image: &PeImage<'_>,
    kind: UnrealAnchorKind,
    sites: &[ClueSite],
) -> Vec<UnrealAnchorCandidate> {
    let mut acc = BTreeMap::<u32, CandidateAcc>::new();
    let mut visited_ranges = BTreeSet::<(u32, u32)>::new();
    let mut getter_cache = HashMap::<u32, Option<u32>>::new();

    for site in sites {
        if visited_ranges.len() >= MAX_CLUE_FUNCTIONS_PER_KIND {
            break;
        }
        let (start, end, fn_rva) = if let Some(rf) = image.runtime_function_for(site.insn_rva) {
            let primary = image.primary_function_start(rf).map_or(rf.begin, |r| r.0);
            (rf.begin, rf.end, Some(primary))
        } else if let Some(sec) = image.section_for(u64::from(site.insn_rva)) {
            if !sec.is_executable() {
                continue;
            }
            let sec_start = sec.virtual_address;
            let sec_end = sec.virtual_address.saturating_add(sec.raw_size);
            let start = site.insn_rva.saturating_sub(32).max(sec_start);
            let end = site
                .insn_rva
                .saturating_add(FALLBACK_WINDOW_BYTES as u32)
                .min(sec_end);
            (start, end, site.fn_rva)
        } else {
            continue;
        };

        if !visited_ranges.insert((start, end)) {
            continue;
        }

        let (direct_globals, direct_calls) =
            decode_range_globals_and_calls(image, start, end, MAX_INSNS_PER_FUNCTION);

        for global_rva in direct_globals {
            let entry = acc.entry(global_rva).or_default();
            if entry.seen_sites.insert((fn_rva, site.clue)) {
                entry.hits += 1;
                if entry.fn_rva.is_none() {
                    entry.fn_rva = fn_rva;
                }
                if entry.clue.is_empty() {
                    entry.clue = format!("string_ref:{}", site.clue);
                }
            }
        }

        for callee in direct_calls {
            let getter_global = *getter_cache
                .entry(callee)
                .or_insert_with(|| singleton_getter_global(image, callee));
            if let Some(global_rva) = getter_global {
                let entry = acc.entry(global_rva).or_default();
                if entry.seen_sites.insert((Some(callee), site.clue)) {
                    entry.hits += 1;
                    if entry.fn_rva.is_none() {
                        entry.fn_rva = Some(callee);
                    }
                    if entry.clue.is_empty() {
                        entry.clue = format!("singleton_getter:{}", site.clue);
                    }
                }
            }
        }
    }

    finalize_candidates(kind, acc)
}

fn scan_kind_from_harvest(
    harvest: &Harvest,
    kind: UnrealAnchorKind,
    sites: &[ClueSite],
    fn_globals: &HashMap<u32, Vec<u32>>,
    fn_callees: &HashMap<u32, Vec<u32>>,
) -> Vec<UnrealAnchorCandidate> {
    let mut acc = BTreeMap::<u32, CandidateAcc>::new();
    let mut visited_fns = BTreeSet::<u32>::new();

    for site in sites {
        let Some(fn_rva) = site.fn_rva else {
            continue;
        };
        if visited_fns.len() >= MAX_CLUE_FUNCTIONS_PER_KIND {
            break;
        }
        if !visited_fns.insert(fn_rva) {
            continue;
        }

        if let Some(globals) = fn_globals.get(&fn_rva) {
            for &global_rva in globals {
                let entry = acc.entry(global_rva).or_default();
                if entry.seen_sites.insert((Some(fn_rva), site.clue)) {
                    entry.hits += 1;
                    if entry.fn_rva.is_none() {
                        entry.fn_rva = Some(fn_rva);
                    }
                    if entry.clue.is_empty() {
                        entry.clue = format!("harvest_string_ref:{}", site.clue);
                    }
                }
            }
        }

        if let Some(callees) = fn_callees.get(&fn_rva) {
            for &callee in callees {
                if let Some(callee_globals) = fn_globals.get(&callee) {
                    if callee_globals.len() == 1 {
                        let global_rva = callee_globals[0];
                        let entry = acc.entry(global_rva).or_default();
                        if entry.seen_sites.insert((Some(callee), site.clue)) {
                            entry.hits += 1;
                            if entry.fn_rva.is_none() {
                                entry.fn_rva = Some(callee);
                            }
                            if entry.clue.is_empty() {
                                entry.clue = format!("harvest_singleton_getter:{}", site.clue);
                            }
                        }
                    }
                }
            }
        }
    }

    let _ = harvest;
    finalize_candidates(kind, acc)
}

/// Scans a disk or loader-mapped [`PeImage`] and its harvested [`Catalog`] for Unreal Engine
/// RTTI families and writable-data candidate anchors (`FNamePool`, `GUObjectArray`, `GWorld`).
#[must_use]
pub fn scan_unreal_image(
    image: &PeImage<'_>,
    catalog: &Catalog,
    exe_sha256: &str,
) -> UnrealScanReport {
    let (uobject, aactor, uworld, fstruct) = classify_ue_rtti(catalog);
    let (fname_clues, fname_sites) = collect_clue_sites(&catalog.strings, FNAME_POOL_CLUES);
    let (guobj_clues, guobj_sites) = collect_clue_sites(&catalog.strings, GUOBJECT_ARRAY_CLUES);
    let (gworld_clues, gworld_sites) = collect_clue_sites(&catalog.strings, GWORLD_CLUES);

    let fname_cands = scan_kind_from_image(image, UnrealAnchorKind::FnamePool, &fname_sites);
    let guobj_cands = scan_kind_from_image(image, UnrealAnchorKind::GuobjectArray, &guobj_sites);
    let gworld_cands = scan_kind_from_image(image, UnrealAnchorKind::Gworld, &gworld_sites);

    let counts = UnrealScanCounts {
        source_mode: "disk_image".into(),
        total_rtti_classes: catalog.classes.len(),
        uobject_family_classes: uobject,
        aactor_family_classes: aactor,
        uworld_family_classes: uworld,
        fstruct_family_classes: fstruct,
        fname_pool_clue_strings: fname_clues,
        guobject_array_clue_strings: guobj_clues,
        gworld_clue_strings: gworld_clues,
        fname_pool_candidates: fname_cands.len(),
        guobject_array_candidates: guobj_cands.len(),
        gworld_candidates: gworld_cands.len(),
    };

    let mut candidates =
        Vec::with_capacity(fname_cands.len() + guobj_cands.len() + gworld_cands.len());
    candidates.extend(fname_cands);
    candidates.extend(guobj_cands);
    candidates.extend(gworld_cands);

    UnrealScanReport {
        schema: UNREAL_SCAN_SCHEMA.into(),
        build: exe_sha256.to_ascii_lowercase(),
        verified: false,
        counts,
        candidates,
    }
}

/// Scans an in-memory [`Harvest`] (from `sledgehammer-recorder` / `--harvest`) without
/// reading disk code bytes, surfacing Unreal Engine RTTI counts and candidate anchors from
/// harvested string references and call-graph writable globals.
#[must_use]
pub fn scan_unreal_harvest(harvest: &Harvest) -> UnrealScanReport {
    let (uobject, aactor, uworld, fstruct) = classify_ue_rtti(&harvest.catalog);
    let (fname_clues, fname_sites) = collect_clue_sites(&harvest.catalog.strings, FNAME_POOL_CLUES);
    let (guobj_clues, guobj_sites) =
        collect_clue_sites(&harvest.catalog.strings, GUOBJECT_ARRAY_CLUES);
    let (gworld_clues, gworld_sites) = collect_clue_sites(&harvest.catalog.strings, GWORLD_CLUES);

    let mut fn_globals = HashMap::<u32, Vec<u32>>::new();
    for &(func, global) in &harvest.graph.globals {
        fn_globals.entry(func).or_default().push(global);
    }
    let mut fn_callees = HashMap::<u32, Vec<u32>>::new();
    for &(caller, callee) in &harvest.graph.calls {
        fn_callees.entry(caller).or_default().push(callee);
    }

    let fname_cands = scan_kind_from_harvest(
        harvest,
        UnrealAnchorKind::FnamePool,
        &fname_sites,
        &fn_globals,
        &fn_callees,
    );
    let guobj_cands = scan_kind_from_harvest(
        harvest,
        UnrealAnchorKind::GuobjectArray,
        &guobj_sites,
        &fn_globals,
        &fn_callees,
    );
    let gworld_cands = scan_kind_from_harvest(
        harvest,
        UnrealAnchorKind::Gworld,
        &gworld_sites,
        &fn_globals,
        &fn_callees,
    );

    let counts = UnrealScanCounts {
        source_mode: "harvest".into(),
        total_rtti_classes: harvest.catalog.classes.len(),
        uobject_family_classes: uobject,
        aactor_family_classes: aactor,
        uworld_family_classes: uworld,
        fstruct_family_classes: fstruct,
        fname_pool_clue_strings: fname_clues,
        guobject_array_clue_strings: guobj_clues,
        gworld_clue_strings: gworld_clues,
        fname_pool_candidates: fname_cands.len(),
        guobject_array_candidates: guobj_cands.len(),
        gworld_candidates: gworld_cands.len(),
    };

    let mut candidates =
        Vec::with_capacity(fname_cands.len() + guobj_cands.len() + gworld_cands.len());
    candidates.extend(fname_cands);
    candidates.extend(guobj_cands);
    candidates.extend(gworld_cands);

    UnrealScanReport {
        schema: UNREAL_SCAN_SCHEMA.into(),
        build: harvest.exe_sha256.to_ascii_lowercase(),
        verified: false,
        counts,
        candidates,
    }
}

#[cfg(test)]
mod tests {
    use sledgehammer_scan::testing::{
        section_rva, Blob, PeBuilder, DEFAULT_IMAGE_BASE, SCN_CODE, SCN_DATA, SCN_RDATA,
    };

    use super::*;
    use crate::catalog::harvest;
    use crate::live::harvest_image;

    fn push_fname_narrow(buf: &mut Vec<u8>, text: &str) {
        let len = u16::try_from(text.len()).unwrap();
        let header = len << 6;
        buf.extend_from_slice(&header.to_le_bytes());
        buf.extend_from_slice(text.as_bytes());
        if !buf.len().is_multiple_of(2) {
            buf.push(0);
        }
    }

    fn push_fname_wide(buf: &mut Vec<u8>, text: &str) {
        let units: Vec<u16> = text.encode_utf16().collect();
        let len = u16::try_from(units.len()).unwrap();
        let header = (len << 6) | 1;
        buf.extend_from_slice(&header.to_le_bytes());
        for u in units {
            buf.extend_from_slice(&u.to_le_bytes());
        }
    }

    fn emit_lea_rax_rip(code: &mut Blob, at: usize, target_rva: u32) -> u32 {
        let rva = code.rva + at as u32;
        let disp = i64::from(target_rva) - (i64::from(rva) + 7);
        let mut bytes = [0x48, 0x8D, 0x05, 0, 0, 0, 0];
        bytes[3..7].copy_from_slice(&(disp as i32).to_le_bytes());
        code.put(at, &bytes)
    }

    fn emit_mov_rax_rip(code: &mut Blob, at: usize, target_rva: u32) -> u32 {
        let rva = code.rva + at as u32;
        let disp = i64::from(target_rva) - (i64::from(rva) + 7);
        let mut bytes = [0x48, 0x8B, 0x05, 0, 0, 0, 0];
        bytes[3..7].copy_from_slice(&(disp as i32).to_le_bytes());
        code.put(at, &bytes)
    }

    fn emit_call_rel32(code: &mut Blob, at: usize, target_rva: u32) -> u32 {
        let rva = code.rva + at as u32;
        let disp = i64::from(target_rva) - (i64::from(rva) + 5);
        let mut bytes = [0xE8, 0, 0, 0, 0];
        bytes[1..5].copy_from_slice(&(disp as i32).to_le_bytes());
        code.put(at, &bytes)
    }

    fn put_utf16z(blob: &mut Blob, at: usize, text: &str) -> u32 {
        let mut bytes = Vec::with_capacity((text.len() + 1) * 2);
        for u in text.encode_utf16() {
            bytes.extend_from_slice(&u.to_le_bytes());
        }
        bytes.extend_from_slice(&0u16.to_le_bytes());
        blob.put(at, &bytes)
    }

    #[test]
    fn decodes_valid_fname_pool_narrow_wide_and_multiblock() {
        let mut block0 = Vec::new();
        push_fname_narrow(&mut block0, "None");
        push_fname_narrow(&mut block0, "ByteProperty");
        push_fname_wide(&mut block0, "UWorld_Wide");
        block0.resize(64, 0);

        let mut block1 = Vec::new();
        push_fname_narrow(&mut block1, "AActor");
        block1.resize(32, 0);

        let decoded = decode_fname_pool_blocks(&[&block0, &block1], 100).unwrap();
        assert_eq!(decoded.summary.blocks_parsed, 2);
        assert_eq!(decoded.summary.entries_decoded, 4);
        assert_eq!(decoded.summary.narrow_entries, 3);
        assert_eq!(decoded.summary.wide_entries, 1);
        assert!(decoded.summary.first_entry_is_none);
        assert_eq!(decoded.lookup(0), Some("None"));
        assert_eq!(
            decoded.lookup(decoded.entries[1].index),
            Some("ByteProperty")
        );
        assert_eq!(
            decoded.lookup(decoded.entries[2].index),
            Some("UWorld_Wide")
        );
        assert_eq!(decoded.lookup(1 << 16), Some("AActor"));
    }

    #[test]
    fn fname_pool_fails_closed_on_corrupt_or_missing_none() {
        // Entry 0 is not "None".
        let mut wrong_first = Vec::new();
        push_fname_narrow(&mut wrong_first, "NotNone");
        wrong_first.resize(32, 0);
        assert!(decode_fname_pool_blocks(&[&wrong_first], 100)
            .unwrap_err()
            .contains("must be narrow \"None\""));

        // Truncated entry overflowing block bounds.
        let mut truncated = Vec::new();
        push_fname_narrow(&mut truncated, "None");
        truncated.extend_from_slice(&(40u16 << 6).to_le_bytes());
        truncated.extend_from_slice(b"short");
        assert!(decode_fname_pool_blocks(&[&truncated], 100)
            .unwrap_err()
            .contains("exceeds block bounds"));

        // Empty block list.
        assert!(decode_fname_pool_blocks(&[], 100).is_err());
    }

    #[test]
    fn inspects_uobject_array_and_resolves_fname_pool_in_synthetic_pe() {
        let text_rva = section_rva(0);
        let data_rva = section_rva(1);
        let text = Blob::code(text_rva, 0x200);
        let mut data = Blob::data(data_rva, 0x2000);

        // Build FNamePool block at data+0x100.
        let mut block0 = Vec::new();
        push_fname_narrow(&mut block0, "None");
        let world_name_idx = u32::try_from(block0.len() / 2).unwrap();
        push_fname_narrow(&mut block0, "PersistentLevel");
        let actor_name_idx = u32::try_from(block0.len() / 2).unwrap();
        push_fname_narrow(&mut block0, "PlayerActor");
        block0.resize(128, 0);
        let block0_rva = data.put(0x100, &block0);

        // Block pointer array at data+0x200.
        let blocks_arr_rva = data.put(
            0x200,
            &(DEFAULT_IMAGE_BASE + u64::from(block0_rva)).to_le_bytes(),
        );
        data.put(0x208, &0u64.to_le_bytes());

        // Two synthetic UObjectBase structs at data+0x500 and data+0x580.
        let class_rva = data.rva + 0x480;
        let obj0_rva = data.rva + 0x500;
        let obj1_rva = data.rva + 0x580;

        // Object 0 (InternalIndex = 0, NamePrivate = world_name_idx).
        data.put(0x500 + 12, &0i32.to_le_bytes());
        data.put(
            0x500 + 16,
            &(DEFAULT_IMAGE_BASE + u64::from(class_rva)).to_le_bytes(),
        );
        data.put(0x500 + 24, &world_name_idx.to_le_bytes());

        // Object 2 (slot 1 is null/recycled; slot 2 has InternalIndex = 2).
        data.put(0x580 + 12, &2i32.to_le_bytes());
        data.put(
            0x580 + 16,
            &(DEFAULT_IMAGE_BASE + u64::from(class_rva)).to_le_bytes(),
        );
        data.put(0x580 + 24, &actor_name_idx.to_le_bytes());
        data.put(
            0x580 + 32,
            &(DEFAULT_IMAGE_BASE + u64::from(obj0_rva)).to_le_bytes(),
        );

        // Chunk 0 (3 FUObjectItem entries * 24 bytes) at data+0x700.
        let chunk0_rva = data.rva + 0x700;
        data.put(
            0x700,
            &(DEFAULT_IMAGE_BASE + u64::from(obj0_rva)).to_le_bytes(),
        );
        data.put(0x700 + 24, &0u64.to_le_bytes()); // null slot
        data.put(
            0x700 + 48,
            &(DEFAULT_IMAGE_BASE + u64::from(obj1_rva)).to_le_bytes(),
        );

        // Chunks pointer table at data+0x800.
        let chunks_tbl_rva = data.put(
            0x800,
            &(DEFAULT_IMAGE_BASE + u64::from(chunk0_rva)).to_le_bytes(),
        );

        // FUObjectArray header at data+0x840.
        let header_rva = data.rva + 0x840;
        data.put(
            0x840,
            &(DEFAULT_IMAGE_BASE + u64::from(chunks_tbl_rva)).to_le_bytes(),
        );
        data.put(0x840 + 8, &0u64.to_le_bytes());
        data.put(0x840 + 16, &65536i32.to_le_bytes());
        data.put(0x840 + 20, &3i32.to_le_bytes());
        data.put(0x840 + 24, &4i32.to_le_bytes());
        data.put(0x840 + 28, &1i32.to_le_bytes());

        let bytes = PeBuilder::new()
            .section(".text", SCN_CODE, text.bytes)
            .section(".data", SCN_DATA, data.bytes)
            .build_file();
        let img = PeImage::from_file_bytes(&bytes).unwrap();

        let names = decode_fname_pool_from_image(&img, blocks_arr_rva, 2, 128, 100).unwrap();
        assert_eq!(names.summary.entries_decoded, 3);

        let report = inspect_uobject_array_in_image(
            &img,
            header_rva,
            UObjectLayout::default(),
            Some(&names),
            100,
        )
        .unwrap();
        assert_eq!(report.num_elements, 3);
        assert_eq!(report.valid_objects, 2);
        assert_eq!(report.null_slots, 1);
        assert_eq!(report.named_objects, 2);
        assert_eq!(report.objects[0].name.as_deref(), Some("PersistentLevel"));
        assert_eq!(report.objects[1].name.as_deref(), Some("PlayerActor"));
        assert_eq!(report.objects[1].outer_rva, Some(obj0_rva));
    }

    #[test]
    fn uobject_array_header_rejects_corrupt_counts() {
        let mut bad = [0u8; 32];
        // NumElements (10) > MaxElements (4).
        bad[16..20].copy_from_slice(&4i32.to_le_bytes());
        bad[20..24].copy_from_slice(&10i32.to_le_bytes());
        assert!(parse_uobject_array_header(&bad).is_err());

        // NumChunks = 1 with null objects_ptr.
        let mut null_ptr = [0u8; 32];
        null_ptr[16..20].copy_from_slice(&100i32.to_le_bytes());
        null_ptr[20..24].copy_from_slice(&10i32.to_le_bytes());
        null_ptr[24..28].copy_from_slice(&4i32.to_le_bytes());
        null_ptr[28..32].copy_from_slice(&1i32.to_le_bytes());
        assert!(parse_uobject_array_header(&null_ptr).is_err());
    }

    #[test]
    fn scans_synthetic_ue5_image_and_harvest_for_fname_guobject_and_gworld() {
        let text_rva = section_rva(0);
        let rdata_rva = section_rva(1);
        let data_rva = section_rva(2);
        let pdata_rva = section_rva(3);

        let mut text = Blob::code(text_rva, 0x1000);
        let mut rdata = Blob::data(rdata_rva, 0x1000);
        let data = Blob::data(data_rva, 0x1000);
        // Shared UNWIND_INFO at rdata+0xE00.
        let unwind_rva = rdata.put(0xE00, &[0x01, 0x00, 0x00, 0x00]);

        // Public UE strings (mix of UTF-16LE and ASCII).
        let s_byte_prop = put_utf16z(&mut rdata, 0x20, "ByteProperty");
        let s_int_prop = put_utf16z(&mut rdata, 0x60, "IntProperty");
        let s_guobj = put_utf16z(&mut rdata, 0xA0, "FUObjectArray");
        let s_gworld = rdata.put_cstr(0xE0, "SeamlessTravel");

        // Writable globals in .data.
        let g_fname_pool = data_rva + 0x100;
        let g_uobject_array = data_rva + 0x200;
        let g_world = data_rva + 0x300;

        let mut pdata_entries = Vec::new();

        // Tiny singleton getter: GetNamePool() -> lea rax, [g_fname_pool]; ret
        let fn_get_name_pool = emit_lea_rax_rip(&mut text, 0x100, g_fname_pool);
        text.put(0x107, &[0xC3]);
        pdata_entries.push((fn_get_name_pool, fn_get_name_pool + 8));

        // Function 1: references "ByteProperty" + calls GetNamePool()
        let fn_init_names_1 = text.put_lea_rcx(0x140, s_byte_prop);
        emit_call_rel32(&mut text, 0x147, fn_get_name_pool);
        text.put(0x14C, &[0xC3]);
        pdata_entries.push((fn_init_names_1, fn_init_names_1 + 13));

        // Function 2: references "IntProperty" + calls GetNamePool()
        let fn_init_names_2 = text.put_lea_rcx(0x180, s_int_prop);
        emit_call_rel32(&mut text, 0x187, fn_get_name_pool);
        text.put(0x18C, &[0xC3]);
        pdata_entries.push((fn_init_names_2, fn_init_names_2 + 13));

        // Function 3: references "FUObjectArray" + loads [g_uobject_array]
        let fn_guobj = text.put_lea_rcx(0x1C0, s_guobj);
        emit_lea_rax_rip(&mut text, 0x1C7, g_uobject_array);
        text.put(0x1CE, &[0xC3]);
        pdata_entries.push((fn_guobj, fn_guobj + 15));

        // Function 4: references "SeamlessTravel" + reads [g_world]
        let fn_gworld = text.put_lea_rcx(0x200, s_gworld);
        emit_mov_rax_rip(&mut text, 0x207, g_world);
        text.put(0x20E, &[0xC3]);
        pdata_entries.push((fn_gworld, fn_gworld + 15));

        let mut pdata_bytes = Vec::new();
        for (begin, end) in &pdata_entries {
            pdata_bytes.extend_from_slice(&begin.to_le_bytes());
            pdata_bytes.extend_from_slice(&end.to_le_bytes());
            pdata_bytes.extend_from_slice(&unwind_rva.to_le_bytes());
        }

        let pe_bytes = PeBuilder::new()
            .data_directory(3, pdata_rva, u32::try_from(pdata_bytes.len()).unwrap())
            .section(".text", SCN_CODE, text.bytes)
            .section(".rdata", SCN_RDATA, rdata.bytes)
            .section(".data", SCN_DATA, data.bytes)
            .section(".pdata", SCN_RDATA, pdata_bytes)
            .build_file();

        let img = PeImage::from_file_bytes(&pe_bytes).unwrap();
        let cat = harvest(&img);
        let sha = "a".repeat(64);

        let disk_report = scan_unreal_image(&img, &cat, &sha);
        assert_eq!(disk_report.schema, UNREAL_SCAN_SCHEMA);
        assert!(!disk_report.verified);
        assert_eq!(disk_report.counts.source_mode, "disk_image");
        assert_eq!(disk_report.counts.fname_pool_clue_strings, 2);
        assert_eq!(disk_report.counts.guobject_array_clue_strings, 1);
        assert_eq!(disk_report.counts.gworld_clue_strings, 1);

        assert!(disk_report.candidates.iter().any(|c| {
            c.kind == UnrealAnchorKind::FnamePool
                && c.global_rva == g_fname_pool
                && c.evidence_hits == 2
        }));
        assert!(disk_report.candidates.iter().any(|c| {
            c.kind == UnrealAnchorKind::GuobjectArray && c.global_rva == g_uobject_array
        }));
        assert!(disk_report
            .candidates
            .iter()
            .any(|c| c.kind == UnrealAnchorKind::Gworld && c.global_rva == g_world));

        // Harvest mode must recover the exact same 3 anchors without reading disk code!
        let live = harvest_image(&img, &sha, "synthetic ue5 harvest");
        let harvest_report = scan_unreal_harvest(&live);
        assert_eq!(harvest_report.counts.source_mode, "harvest");
        assert!(harvest_report
            .candidates
            .iter()
            .any(|c| c.kind == UnrealAnchorKind::FnamePool && c.global_rva == g_fname_pool));
        assert!(harvest_report
            .candidates
            .iter()
            .any(|c| c.kind == UnrealAnchorKind::GuobjectArray && c.global_rva == g_uobject_array));
        assert!(harvest_report
            .candidates
            .iter()
            .any(|c| c.kind == UnrealAnchorKind::Gworld && c.global_rva == g_world));
    }
}
