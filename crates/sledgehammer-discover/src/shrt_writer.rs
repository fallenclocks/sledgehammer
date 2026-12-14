//! Writer of the binary runtime table (`.shrt`), and the `shrt-pack` / `shrt-dump`
//! conversions to and from the JSON runtime table (`sledgehammer.runtime-table/1`).
//!
//! The reader, [`ShrtTable`], is in the player crate `sledgehammer-scan`; only the
//! writer is developer tooling. A packed table carries no code bytes of the game: entry
//! invariants are written as hashes. So a dump is for review and diffs, not a way back
//! to the JSON: it shows each invariant's length, mask and hashes, not its bytes.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sledgehammer_scan::runtime_table::RuntimeTable;
use sledgehammer_scan::shrt::layout::{
    fnv64, fnv64_str, hook_bits, kind_bits, ALIGN_MASK, DIR_ENTRY_LEN, HEADER_LEN,
    META_DOMAIN_SHIFT, META_HOOK_SHIFT, META_ICF, META_PRESENT, META_PROLOGUE_SHIFT,
    META_QUARANTINED, NAME_ENTRY_LEN, NO_DOMAIN, NO_MASK, SECTION_CRITICAL, TAG_DOMN, TAG_MASK,
    TAG_META, TAG_NAME, TAG_PROL, TAG_RVA, TAG_STRS,
};
use sledgehammer_scan::shrt::{PrologueCheck, ShrtTable, SHRT_MAGIC, SHRT_MAJOR, SHRT_MINOR};
use sledgehammer_scan::{BytePattern, HookPreference, TargetKind};

/// Schema of the JSON that [`dump`] writes.
pub const SHRT_DUMP_SCHEMA: &str = "sledgehammer.shrt-dump/1";

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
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
            let mask_idx = if check.mask() == full {
                NO_MASK
            } else {
                let idx = masks
                    .iter()
                    .position(|m| *m == check.mask())
                    .unwrap_or_else(|| {
                        masks.push(check.mask());
                        masks.len() - 1
                    });
                u16::try_from(idx)
                    .ok()
                    .filter(|i| *i != NO_MASK)
                    .ok_or("too many prologue masks")?
            };
            bits |= (check.len() as u32) << META_PROLOGUE_SHIFT;
            prol[slot * 8..slot * 8 + 4].copy_from_slice(&check.hash().to_le_bytes());
            prol[slot * 8 + 4..slot * 8 + 6].copy_from_slice(&check.tail_hash().to_le_bytes());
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

/// Value a quarantined entry carries in the JSON form (the `.shrt` form stores zero).
const fn quarantined_sentinel(kind: TargetKind) -> u32 {
    match kind {
        TargetKind::FieldOffset => u32::MAX,
        TargetKind::Function | TargetKind::Data | TargetKind::Vtable => 0,
    }
}

fn parse_build(build: &str) -> Result<[u8; 32], String> {
    let refuse = || format!("build '{build}' is not a 64-hex SHA-256 digest");
    if build.len() != 64 || !build.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(refuse());
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&build[i * 2..i * 2 + 2], 16).map_err(|_| refuse())?;
    }
    Ok(out)
}

fn build_hex(build: &[u8; 32]) -> String {
    build.iter().map(|b| format!("{b:02x}")).collect()
}

/// Packs a validated JSON runtime table into `.shrt` bytes (`shrt-pack`).
///
/// Entries get ids `1..=n` in the order of their string ids, and each keeps its string
/// id as its name, so [`ShrtTable::find`] answers what the JSON table answers by key.
/// Numeric ids are positions in this one table: they are not stable across tables.
///
/// # Errors
/// Returns why the table cannot be packed: it fails [`RuntimeTable::validate`], or an
/// entry cannot be represented (see [`encode`]).
pub fn pack(table: &RuntimeTable) -> Result<Vec<u8>, String> {
    table.validate()?;
    let build = parse_build(&table.build)?;
    let records: Vec<ShrtRecord> = table
        .entries
        .iter()
        .zip(1u64..)
        .map(|((key, entry), id)| ShrtRecord {
            id,
            name: Some(key.clone()),
            kind: entry.kind,
            value: entry.value,
            quarantined: entry.quarantined,
            icf_shared: entry.icf_shared,
            hook: entry.hook_mechanism,
            domain: entry.domain.clone(),
            prologue: entry.prologue.clone(),
        })
        .collect();
    encode(&build, table.table_version, &records)
}

/// A hashed entry invariant as [`dump`] shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DumpPrologue {
    /// Bytes the check reads at the entry.
    pub len: usize,
    /// Concrete bytes, bit `i` for byte `i`.
    pub mask: u32,
    /// FNV-1a-32 of the concrete bytes.
    pub hash: u32,
    /// Hash of the concrete bytes after the first five.
    pub tail_hash: u16,
}

impl DumpPrologue {
    fn of(check: &PrologueCheck) -> Self {
        Self {
            len: check.len(),
            mask: check.mask(),
            hash: check.hash(),
            tail_hash: check.tail_hash(),
        }
    }
}

/// One entry of a [`ShrtDump`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DumpEntry {
    /// Numeric id in this table.
    pub id: u64,
    /// What the value locates.
    pub kind: TargetKind,
    /// RVA or field offset; for a quarantined entry the JSON form's sentinel.
    pub value: u32,
    /// No usable value in this build.
    #[serde(default, skip_serializing_if = "is_false")]
    pub quarantined: bool,
    /// Hashed entry invariant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prologue: Option<DumpPrologue>,
    /// Capability domain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    /// Shares its code with other functions.
    #[serde(default, skip_serializing_if = "is_false")]
    pub icf_shared: bool,
    /// Preferred hook mechanism.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hook_mechanism: Option<HookPreference>,
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_false(value: &bool) -> bool {
    !*value
}

/// The reviewable JSON form of a `.shrt` table (`shrt-dump`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShrtDump {
    /// [`SHRT_DUMP_SCHEMA`].
    pub schema: String,
    /// Lowercase hex SHA-256 of the build.
    pub build: String,
    /// Version of the source table.
    pub table_version: u32,
    /// Lowest id.
    pub id_base: u64,
    /// Id slots, holes included.
    pub id_count: usize,
    /// Entries by name; an entry without a name is keyed `#<id>`.
    pub entries: BTreeMap<String, DumpEntry>,
}

/// Reads every entry of `table` into its reviewable JSON form (`shrt-dump`).
#[must_use]
pub fn dump(table: &ShrtTable) -> ShrtDump {
    let mut names: BTreeMap<u64, &str> = BTreeMap::new();
    for (id, name) in table.names() {
        names.entry(id).or_insert(name);
    }
    let entries = table
        .entries()
        .map(|(id, entry)| {
            let key = names
                .get(&id)
                .map_or_else(|| format!("#{id}"), |name| (*name).to_owned());
            let value = if entry.quarantined {
                quarantined_sentinel(entry.kind)
            } else {
                entry.value
            };
            let dumped = DumpEntry {
                id,
                kind: entry.kind,
                value,
                quarantined: entry.quarantined,
                prologue: entry.prologue.as_ref().map(DumpPrologue::of),
                domain: entry
                    .domain
                    .and_then(|index| table.domain(index))
                    .map(str::to_owned),
                icf_shared: entry.icf_shared,
                hook_mechanism: entry.hook,
            };
            (key, dumped)
        })
        .collect();
    ShrtDump {
        schema: SHRT_DUMP_SCHEMA.to_owned(),
        build: build_hex(table.build()),
        table_version: table.table_version(),
        id_base: table.id_base(),
        id_count: table.id_count(),
        entries,
    }
}

/// The dump that packing `table` must produce: what [`dump`] of [`pack`] returns when
/// both are right. Tests and `shrt-pack --check` compare the two.
///
/// # Errors
/// Returns why an entry's invariant cannot be hashed.
pub fn expected_dump(table: &RuntimeTable) -> Result<ShrtDump, String> {
    let mut entries = BTreeMap::new();
    for ((key, entry), id) in table.entries.iter().zip(1u64..) {
        let prologue = match entry.prologue.as_ref().filter(|_| !entry.quarantined) {
            None => None,
            Some(pattern) => Some(DumpPrologue::of(
                &PrologueCheck::from_pattern(pattern)
                    .ok_or_else(|| format!("entry '{key}': prologue must be 4 to 32 bytes"))?,
            )),
        };
        entries.insert(
            key.clone(),
            DumpEntry {
                id,
                kind: entry.kind,
                value: entry.value,
                quarantined: entry.quarantined,
                prologue,
                domain: entry.domain.clone(),
                icf_shared: entry.icf_shared,
                hook_mechanism: entry.hook_mechanism,
            },
        );
    }
    Ok(ShrtDump {
        schema: SHRT_DUMP_SCHEMA.to_owned(),
        build: table.build.clone(),
        table_version: table.table_version,
        id_base: u64::from(!table.entries.is_empty()),
        id_count: table.entries.len(),
        entries,
    })
}
