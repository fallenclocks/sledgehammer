//! Generic custom-reflection registration detector (`sledgehammer.reflection-scan/1`).
//!
//! Many engines (REDengine `CRTTISystem`, ForzaTech, Unreal) register reflected types and
//! member fields via repeated registration helper calls or static descriptor tables even
//! when `/GR` MSVC RTTI is sparse. This module detects both shapes in single-pass
//! `O(IMAGE_SIZE)` scans:
//!
//! * **Shape A (`"call_site"`):** `>= 4` call sites to the same registrar callee RVA where
//!   the immediately preceding basic-block instructions load an ASCII identifier string
//!   pointer and a bounded field offset immediate (`0..=0x10_0000`), plus optional owner
//!   class string and field size (`1..=64`).
//! * **Shape B (`"table"`):** Non-executable data runs of `>= 4` stride-aligned entries
//!   (`16, 24, 32, 40, 48` bytes) pairing an identifier string pointer (`image_base + rva`)
//!   with a bounded field offset (`0..=0x10_0000`, `>= 2` distinct offsets).
//!
//! A program whose lists [`type_list`](crate::type_list) can read as a whole gives better
//! answers than single clusters: which number is the offset is settled over all lists together.
//! Where that reader has read a table or a call, its fields replace the clusters found there.
//! They come with the name of their type, and numbers that are no offsets do not come at all.
//! In a program where it is sure of its list, single clusters are left out.
//!
//! All detections are static, unverified hypotheses (`verified: false`).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;

use iced_x86::{
    Decoder, DecoderOptions, FlowControl, Instruction, InstructionInfoFactory, Mnemonic, OpAccess,
    OpKind, Register,
};
use serde::{Deserialize, Serialize};
use sledgehammer_scan::pe::PeImage;
use sledgehammer_scan::sig::MAX_FIELD_OFFSET;

use crate::dehash::Algorithm;
use crate::reflection::{ReflectionField, MAX_REFLECTION_FIELD_SIZE};
use crate::type_list::{self, Doubt, Grade, Member, ProgramTypes, Source};

/// Schema identifier for serialized custom-reflection scan reports.
pub const REFLECTION_SCAN_SCHEMA: &str = "sledgehammer.reflection-scan/1";

/// Minimum entries required to emit a call-site or descriptor-table cluster.
pub const MIN_CLUSTER_ENTRIES: usize = 4;

/// Minimum length of an accepted ASCII reflection identifier string.
pub const MIN_IDENT_LEN: usize = 2;

/// Maximum length of an accepted ASCII reflection identifier string.
pub const MAX_IDENT_LEN: usize = 64;

/// Maximum clusters retained in a single [`ReflectionScanReport`]. A type list has one for
/// each type.
pub const MAX_CLUSTERS: usize = 32_768;

/// Maximum fields retained per [`ReflectedCluster`].
pub const MAX_FIELDS_PER_CLUSTER: usize = 4096;

/// Maximum total fields retained across an entire [`ReflectionScanReport`].
pub const MAX_SCAN_TOTAL_FIELDS: usize = 100_000;

/// Fields with a sure offset in the lists of types of a program that is taken to keep one.
const FEWEST_SURE: usize = 20;

/// Descriptor table entry strides probed in non-executable sections, in bytes.
const TABLE_STRIDES: [usize; 5] = [16, 24, 32, 40, 48];

/// Maximum field width accepted when inferring an optional size operand/column.
const MAX_SMALL_FIELD_SIZE: u32 = 64;

/// One statically detected reflected field entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScannedField {
    /// Optional owning class/struct name when recovered from a second string slot/column.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub class_name: Option<String>,
    /// Recovered field or property name.
    pub field_name: String,
    /// Byte offset from object start (`0..=0x10_0000`).
    pub offset: u32,
    /// Optional field width in bytes (`1..=64`) when present in the call/table.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u32>,
    /// Optional reflection type tag when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub type_tag: Option<String>,
    /// RVA of the call instruction (`"call_site"`), initializer (`"builder_chain"`), or table entry (`"table"`).
    pub site_rva: u32,
    /// Optional key representation kind (`"ascii"`, `"utf16"`, or `"hash"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_kind: Option<String>,
    /// Optional target representation kind (`"offset"`, `"setter"`, `"getter"`, or `"member_ptr"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_kind: Option<String>,
}

/// One cluster of reflected fields sharing a registrar helper or static descriptor table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReflectedCluster {
    /// Registrar callee RVA (`kind == "call_site"`) or descriptor table start RVA (`kind == "table"`).
    pub registrar_rva: u32,
    /// Detection shape (`"call_site"` or `"table"`).
    pub kind: String,
    /// Deduplicated, deterministically ordered reflected field entries.
    pub entries: Vec<ScannedField>,
}

/// Shareable aggregate counts for a [`ReflectionScanReport`] (zero plaintext game strings).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReflectionScanCounts {
    /// Number of `"call_site"` clusters detected.
    pub call_site_clusters: usize,
    /// Number of `"table"` clusters detected.
    pub table_clusters: usize,
    /// Total reflected field entries across all retained clusters.
    pub total_fields: usize,
    /// Number of distinct reflected owner types (explicit or synthetic per-cluster).
    pub distinct_types: usize,
}

/// Complete static custom-reflection scan report (`sledgehammer.reflection-scan/1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReflectionScanReport {
    /// Schema identifier ([`REFLECTION_SCAN_SCHEMA`]).
    pub schema: String,
    /// Lowercase hex SHA-256 of the scanned executable.
    pub build: String,
    /// Always `false`: static reflection recovery is unverified until runtime/human check.
    pub verified: bool,
    /// Pure aggregate shareable counts.
    pub counts: ReflectionScanCounts,
    /// Detected call-site and static-table reflection clusters.
    pub clusters: Vec<ReflectedCluster>,
}

impl ReflectionScanReport {
    /// Converts all detected cluster entries into normalized [`ReflectionField`] records
    /// compatible with [`crate::reflection::read_reflection`].
    ///
    /// Deduplicates `(class_name, field_name)` deterministically so `JsonLinesReflection`
    /// never hits conflicting duplicate declarations. Entries without an explicit owner
    /// type receive a deterministic synthetic cluster/table type name (`Cluster_0x...` or
    /// `Table_0x...`).
    #[must_use]
    pub fn to_reflection_fields(&self) -> Vec<ReflectionField> {
        let mut deduped = BTreeMap::<(String, String), ReflectionField>::new();
        for cluster in &self.clusters {
            let fallback_owner = if cluster.kind == "table" {
                format!("Table_0x{:X}", cluster.registrar_rva)
            } else {
                format!("Cluster_0x{:X}", cluster.registrar_rva)
            };
            for entry in &cluster.entries {
                if entry.offset > MAX_FIELD_OFFSET {
                    continue;
                }
                let class_name = entry
                    .class_name
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(&fallback_owner)
                    .to_owned();
                let field_name = entry.field_name.trim().to_owned();
                if field_name.is_empty() {
                    continue;
                }
                let size = entry
                    .size
                    .filter(|&s| (1..=MAX_REFLECTION_FIELD_SIZE).contains(&s))
                    .unwrap_or(4);
                if entry.offset.checked_add(size).is_none() {
                    continue;
                }
                let type_tag = entry
                    .type_tag
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("unknown")
                    .to_owned();

                deduped
                    .entry((class_name.clone(), field_name.clone()))
                    .or_insert(ReflectionField {
                        class_name,
                        field_name,
                        offset: entry.offset,
                        size,
                        type_tag,
                    });
            }
        }
        let mut out: Vec<ReflectionField> = deduped.into_values().collect();
        out.sort_by(|a, b| {
            a.class_name
                .cmp(&b.class_name)
                .then(a.offset.cmp(&b.offset))
                .then(a.field_name.cmp(&b.field_name))
        });
        out
    }

    /// Formats all detected fields as strict UTF-8 JSON Lines compatible with
    /// `sledgehammer-discover read-reflection --reader reflection-jsonl`.
    #[must_use]
    pub fn to_reflection_jsonl(&self) -> String {
        let fields = self.to_reflection_fields();
        let mut out = String::new();
        for field in fields {
            if let Ok(line) = serde_json::to_string(&field) {
                let _ = writeln!(out, "{line}");
            }
        }
        out
    }
}

/// Scans `image` in single-pass `O(IMAGE_SIZE)` sweeps for Shape A (call-site property
/// registration clusters), Shape B (static descriptor tables), and initializer builder-chain
/// field registrations.
#[must_use]
pub fn scan_reflection(image: &PeImage<'_>, exe_sha256: &str) -> ReflectionScanReport {
    scan_reflection_with_vocabulary(image, exe_sha256, &[], &[])
}

/// Like [`scan_reflection`], additionally using local `extra_words` (for example names
/// extracted from private `sledgehammer.observations/1` records) to resolve hashed property
/// keys under `algorithms` (defaults to [`Algorithm::ALL`] when empty).
#[must_use]
pub fn scan_reflection_with_vocabulary(
    image: &PeImage<'_>,
    exe_sha256: &str,
    extra_words: &[String],
    algorithms: &[Algorithm],
) -> ReflectionScanReport {
    let ident_map = collect_identifier_strings(image);
    let hash_lookup = HashLookup::new(extra_words, algorithms);

    let mut clusters = Vec::new();
    clusters.extend(scan_call_site_clusters(image, &ident_map, &hash_lookup));
    clusters.extend(scan_static_table_clusters(image, &ident_map, &hash_lookup));
    clusters.extend(crate::initializers::discover_builder_fields(image));
    let lists = type_list::read(image, &|_| {});
    let (listed, explained) = (listed_clusters(&lists), Explained::by(&lists));
    // In a program with a list that is sure, single clusters are chance: line numbers, sizes
    // and options with a name.
    let sure = lists
        .types
        .iter()
        .flat_map(|t| &t.members)
        .filter(|m| m.grade == Grade::Sure);
    let has_list = sure.count() >= FEWEST_SURE;
    clusters.retain(|c| c.kind == "builder_chain" || !has_list && !explained.covers(c));
    let whole: BTreeSet<u32> = listed.iter().map(|c| c.registrar_rva).collect();
    clusters.extend(listed);

    // Deterministic ordering, deduplication, and global capping.
    clusters.sort_by(|a, b| {
        a.kind
            .cmp(&b.kind)
            .then(a.registrar_rva.cmp(&b.registrar_rva))
    });
    clusters.truncate(MAX_CLUSTERS);

    let mut total_fields = 0usize;
    let mut retained = Vec::with_capacity(clusters.len());
    for mut cluster in clusters {
        if total_fields >= MAX_SCAN_TOTAL_FIELDS {
            break;
        }
        let budget = MAX_SCAN_TOTAL_FIELDS - total_fields;
        if cluster.entries.len() > budget {
            cluster.entries.truncate(budget);
        }
        // A type of a list that was read as a whole may have a single field.
        let min_needed =
            if cluster.kind == "builder_chain" || whole.contains(&cluster.registrar_rva) {
                1
            } else {
                MIN_CLUSTER_ENTRIES
            };
        if cluster.entries.len() < min_needed {
            continue;
        }
        total_fields += cluster.entries.len();
        retained.push(cluster);
    }

    let mut call_site_clusters = 0usize;
    let mut table_clusters = 0usize;
    let mut distinct_type_names = BTreeSet::<String>::new();

    for cluster in &retained {
        if cluster.kind == "table" {
            table_clusters += 1;
        } else {
            call_site_clusters += 1;
        }
        let fallback = if cluster.kind == "table" {
            format!("Table_0x{:X}", cluster.registrar_rva)
        } else {
            format!("Cluster_0x{:X}", cluster.registrar_rva)
        };
        for entry in &cluster.entries {
            let owner = entry
                .class_name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(&fallback);
            distinct_type_names.insert(owner.to_owned());
        }
    }

    ReflectionScanReport {
        schema: REFLECTION_SCAN_SCHEMA.to_owned(),
        build: exe_sha256.to_ascii_lowercase(),
        verified: false,
        counts: ReflectionScanCounts {
            call_site_clusters,
            table_clusters,
            total_fields,
            distinct_types: distinct_type_names.len(),
        },
        clusters: retained,
    }
}

/// The types of a program's lists as clusters, one for each list. Parts of a field are left
/// out, and so are places that are known to be wrong.
fn listed_clusters(lists: &ProgramTypes) -> Vec<ReflectedCluster> {
    let mut clusters = Vec::new();
    for t in &lists.types {
        let (kind, registrar_rva) = match t.source {
            Source::Data(at) => ("table", at),
            Source::Code(at) => ("call_site", at),
        };
        let known =
            |m: &&Member| !m.part && !matches!(m.doubt, Some(Doubt::Outside | Doubt::Shared));
        let entries: Vec<ScannedField> = t
            .members
            .iter()
            .filter(known)
            .filter_map(|m| {
                Some(ScannedField {
                    class_name: t.name.clone(),
                    field_name: m.name.clone(),
                    offset: m.offset.filter(|&o| o <= MAX_FIELD_OFFSET)?,
                    size: None,
                    type_tag: m.kind.clone(),
                    site_rva: m.at,
                    key_kind: None,
                    target_kind: Some("offset".to_owned()),
                })
            })
            .take(MAX_FIELDS_PER_CLUSTER)
            .collect();
        if !entries.is_empty() {
            clusters.push(ReflectedCluster {
                registrar_rva,
                kind: kind.to_owned(),
                entries,
            });
        }
    }
    clusters
}

/// The tables and calls that the reader of whole lists has read.
struct Explained {
    /// First and last entry of each table, sorted.
    tables: Vec<(u32, u32)>,
    calls: HashSet<u32>,
}

impl Explained {
    fn by(lists: &ProgramTypes) -> Self {
        let mut tables = Vec::new();
        let mut calls = HashSet::new();
        // What a library brought is read, too, and is no find of the scan either.
        let theirs = lists.libraries.iter().flat_map(|l| &l.types);
        for t in lists.types.iter().chain(theirs) {
            let entries = t.members.iter().map(|m| m.at);
            if matches!(t.source, Source::Code(_)) {
                calls.extend(entries);
            } else if let (Some(from), Some(to)) = (entries.clone().min(), entries.max()) {
                tables.push((from, to));
            }
        }
        for table in &lists.function_tables {
            let rows = u32::try_from(table.rows).unwrap_or(0).saturating_sub(1);
            tables.push((table.start, table.start + rows * table.step));
        }
        for list in &lists.values {
            if let Source::Data(at) = list.source {
                tables.push((at, at));
            }
        }
        tables.sort_unstable();
        Explained { tables, calls }
    }

    /// Whether most entries of a cluster lie in what was read.
    fn covers(&self, cluster: &ReflectedCluster) -> bool {
        let read = |at: u32| {
            let before = self.tables.partition_point(|t| t.0 <= at);
            let table = before.checked_sub(1).map(|n| self.tables[n]);
            self.calls.contains(&at) || table.is_some_and(|t| at <= t.1)
        };
        let count = cluster.entries.iter().filter(|e| read(e.site_rva)).count();
        2 * count >= cluster.entries.len()
    }
}

fn is_valid_ident_bytes(bytes: &[u8]) -> bool {
    if !(MIN_IDENT_LEN..=MAX_IDENT_LEN).contains(&bytes.len()) {
        return false;
    }
    let first = bytes[0];
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    let mut has_alpha = false;
    for &b in bytes {
        if b.is_ascii_alphabetic() {
            has_alpha = true;
        } else if !(b.is_ascii_digit() || matches!(b, b'_' | b'.' | b':')) {
            return false;
        }
    }
    has_alpha && !bytes.ends_with(b".") && !bytes.ends_with(b":")
}

#[derive(Debug, Clone)]
struct IdentString {
    text: String,
    wide: bool,
}

#[derive(Default)]
struct HashLookup {
    h64: HashMap<u64, String>,
    h32: HashMap<u32, String>,
}

impl HashLookup {
    fn new(extra_words: &[String], algorithms: &[Algorithm]) -> Self {
        if extra_words.is_empty() {
            return Self::default();
        }
        let active = if algorithms.is_empty() {
            &Algorithm::ALL[..]
        } else {
            algorithms
        };
        let mut h64 = HashMap::new();
        let mut h32 = HashMap::new();
        for word in extra_words {
            let trimmed = word.trim();
            if !is_valid_ident_bytes(trimmed.as_bytes()) {
                continue;
            }
            for &alg in active {
                let val = alg.hash(trimmed);
                if alg.is_32() {
                    if let Ok(v32) = u32::try_from(val) {
                        if v32 >= 0x0100_0000
                            && (8..=24).contains(&v32.count_ones())
                            && v32 != u32::MAX
                        {
                            h32.entry(v32).or_insert_with(|| trimmed.to_owned());
                        }
                    }
                } else {
                    h64.entry(val).or_insert_with(|| trimmed.to_owned());
                }
            }
        }
        Self { h64, h32 }
    }

    fn is_empty(&self) -> bool {
        self.h64.is_empty() && self.h32.is_empty()
    }

    fn get_u64(&self, h: u64) -> Option<&str> {
        self.h64.get(&h).map(String::as_str)
    }

    fn get_u32(&self, h: u32) -> Option<&str> {
        self.h32.get(&h).map(String::as_str)
    }
}

/// Collects all NUL-terminated ASCII and UTF-16LE identifier strings (`2..=64` chars
/// matching `[A-Za-z0-9_.:]`) across non-executable data sections in linear passes.
fn collect_identifier_strings(image: &PeImage<'_>) -> HashMap<u32, IdentString> {
    let mut out = HashMap::new();
    for (section, bytes) in image.data_sections() {
        // Pass 1: ASCII identifiers.
        let mut start = Some(0usize);
        for (i, &b) in bytes.iter().enumerate() {
            if b == 0 {
                if let Some(st) = start {
                    let slice = &bytes[st..i];
                    if is_valid_ident_bytes(slice) {
                        if let Ok(text) = std::str::from_utf8(slice) {
                            let rva = section.virtual_address.saturating_add(st as u32);
                            out.insert(
                                rva,
                                IdentString {
                                    text: text.to_owned(),
                                    wide: false,
                                },
                            );
                        }
                    }
                }
                start = Some(i + 1);
            } else if !(b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':')) {
                start = None;
            }
        }

        // Pass 2: 2-byte aligned UTF-16LE identifiers.
        let mut wstart = Some(0usize);
        let mut wbuf: Vec<u8> = Vec::new();
        let mut i = 0usize;
        while i + 1 < bytes.len() {
            let unit = u16::from_le_bytes([bytes[i], bytes[i + 1]]);
            if unit == 0 {
                if let Some(st) = wstart {
                    if is_valid_ident_bytes(&wbuf) {
                        if let Ok(text) = std::str::from_utf8(&wbuf) {
                            let rva = section.virtual_address.saturating_add(st as u32);
                            out.entry(rva).or_insert_with(|| IdentString {
                                text: text.to_owned(),
                                wide: true,
                            });
                        }
                    }
                }
                wstart = Some(i + 2);
                wbuf.clear();
            } else if let Some(b) = u8::try_from(unit)
                .ok()
                .filter(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':'))
            {
                if wstart.is_none() && (i == 0 || bytes[i - 1] == 0) {
                    wstart = Some(i);
                }
                if wstart.is_some() {
                    wbuf.push(b);
                }
            } else {
                wstart = None;
                wbuf.clear();
            }
            i += 2;
        }
    }
    out
}

fn is_va_in_image(val: u64, image: &PeImage<'_>) -> bool {
    let size = u64::from(image.size_of_image());
    if size == 0 {
        return false;
    }
    let check = |base: u64| {
        val >= base && val < base.saturating_add(size) && image.section_for(val - base).is_some()
    };
    check(image.image_base()) || check(image.preferred_image_base())
}

type AccessorInfo = (u32, Option<u32>, &'static str);
type AccessorCache = HashMap<u32, Option<AccessorInfo>>;

/// Recovers a member field offset from a simple Windows x64 setter or getter body.
///
/// Follows up to two direct single-jump thunks, then inspects up to 40 instructions up to
/// `ret`:
/// * A single store `[this + disp]` (where `this` starts in `rcx`) yields
///   `Some((disp, width, "setter"))`.
/// * A single load from `[this + disp]` into `rax`/`eax`/`ax`/`al`/`xmm0` with no stores
///   to `this` yields `Some((disp, width, "getter"))`.
#[must_use]
pub fn extract_accessor_offset(
    image: &PeImage<'_>,
    fn_rva: u32,
) -> Option<(u32, Option<u32>, &'static str)> {
    const MAX_INSNS: usize = 40;

    // Follow up to 2 direct `jmp rel32` thunks.
    let mut entry = fn_rva;
    for _ in 0..2 {
        let sec = image.section_for(u64::from(entry))?;
        let bytes = image.section_bytes(sec)?;
        if !image.is_code(u64::from(entry)) {
            return None;
        }
        let off = (entry - sec.virtual_address) as usize;
        let slice = bytes.get(off..bytes.len().min(off + 16))?;
        let mut dec = Decoder::with_ip(64, slice, u64::from(entry), DecoderOptions::NONE);
        let insn = dec.decode();
        if insn.is_invalid() {
            return None;
        }
        if insn.flow_control() == FlowControl::UnconditionalBranch
            && insn.op0_kind() == OpKind::NearBranch64
        {
            if let Ok(target) = u32::try_from(insn.near_branch_target()) {
                if image.is_code(u64::from(target)) && target != entry {
                    entry = target;
                    continue;
                }
            }
        }
        break;
    }

    let sec = image.section_for(u64::from(entry))?;
    let bytes = image.section_bytes(sec)?;
    if !image.is_code(u64::from(entry)) {
        return None;
    }
    let off = (entry - sec.virtual_address) as usize;
    let slice = bytes.get(off..bytes.len().min(off + 256))?;
    let mut dec = Decoder::with_ip(64, slice, u64::from(entry), DecoderOptions::NONE);
    let mut factory = InstructionInfoFactory::new();

    // Bitmask of GPRs currently holding the `this` pointer (starts with RCX = bit 1).
    let mut this_mask: u16 = 1u16 << 1;
    let mut stores: BTreeSet<(u32, u32)> = BTreeSet::new();
    let mut loads: BTreeSet<(u32, u32)> = BTreeSet::new();
    let mut saw_ret = false;

    for _ in 0..MAX_INSNS {
        if !dec.can_decode() {
            break;
        }
        let insn = dec.decode();
        if insn.is_invalid() {
            break;
        }
        match insn.flow_control() {
            FlowControl::Return => {
                saw_ret = true;
                break;
            }
            FlowControl::Next => {}
            FlowControl::ConditionalBranch => {
                // Allow a simple null-check guard `test rcx, rcx; je ...` by continuing linearly.
                continue;
            }
            _ => break,
        }

        let is_store = matches!(
            insn.mnemonic(),
            Mnemonic::Mov
                | Mnemonic::Movss
                | Mnemonic::Movsd
                | Mnemonic::Movd
                | Mnemonic::Movq
                | Mnemonic::Movaps
                | Mnemonic::Movups
        ) && insn.op0_kind() == OpKind::Memory
            && insn.memory_index() == Register::None;

        if is_store {
            if let Some(base_idx) = gpr_index(insn.memory_base()) {
                if (this_mask & (1u16 << base_idx)) != 0 {
                    let disp = insn.memory_displacement64();
                    if disp <= u64::from(MAX_FIELD_OFFSET) {
                        let width = insn.memory_size().size() as u32;
                        if (1..=MAX_SMALL_FIELD_SIZE).contains(&width) {
                            stores.insert((disp as u32, width));
                        }
                    }
                }
            }
        }

        let is_load = matches!(
            insn.mnemonic(),
            Mnemonic::Mov
                | Mnemonic::Movzx
                | Mnemonic::Movsx
                | Mnemonic::Movsxd
                | Mnemonic::Movss
                | Mnemonic::Movsd
                | Mnemonic::Movd
                | Mnemonic::Movq
        ) && insn.op0_kind() == OpKind::Register
            && insn.op1_kind() == OpKind::Memory
            && insn.memory_index() == Register::None;

        if is_load {
            let dst = insn.op0_register();
            let returns_reg = matches!(dst.full_register(), Register::RAX | Register::XMM0);
            if returns_reg {
                if let Some(base_idx) = gpr_index(insn.memory_base()) {
                    if (this_mask & (1u16 << base_idx)) != 0 {
                        let disp = insn.memory_displacement64();
                        if disp <= u64::from(MAX_FIELD_OFFSET) {
                            let width = insn.memory_size().size() as u32;
                            if (1..=MAX_SMALL_FIELD_SIZE).contains(&width) {
                                loads.insert((disp as u32, width));
                            }
                        }
                    }
                }
            }
        }

        // Propagate or clear `this_mask` for register copies / overwrites.
        if insn.mnemonic() == Mnemonic::Mov
            && insn.op0_kind() == OpKind::Register
            && insn.op1_kind() == OpKind::Register
            && insn.op0_register().is_gpr64()
            && insn.op1_register().is_gpr64()
        {
            if let (Some(dst), Some(src)) = (
                gpr_index(insn.op0_register()),
                gpr_index(insn.op1_register()),
            ) {
                if (this_mask & (1u16 << src)) != 0 {
                    this_mask |= 1u16 << dst;
                } else {
                    this_mask &= !(1u16 << dst);
                }
                continue;
            }
        }

        let info = factory.info(&insn);
        for reg_info in info
            .used_registers()
            .iter()
            .filter(|r| writes_access(r.access()))
        {
            if let Some(idx) = gpr_index(reg_info.register()) {
                this_mask &= !(1u16 << idx);
            }
        }
    }

    if !saw_ret {
        return None;
    }
    if stores.len() == 1 {
        let &(offset, width) = stores.iter().next()?;
        return Some((offset, Some(width), "setter"));
    }
    if stores.is_empty() && loads.len() == 1 {
        let &(offset, width) = loads.iter().next()?;
        return Some((offset, Some(width), "getter"));
    }
    None
}

fn read_member_ptr_descriptor(image: &PeImage<'_>, data_rva: u32) -> Option<u32> {
    if image.is_code(u64::from(data_rva)) {
        return None;
    }
    let sec = image.section_for(u64::from(data_rva))?;
    let bytes = image.section_bytes(sec)?;
    let off = (data_rva - sec.virtual_address) as usize;
    let field_off = read_u32_le(bytes, off)?;
    let adj = read_u32_le(bytes, off.checked_add(4)?)?;
    // MSVC multiple-inheritance member pointer `{ int offset; int this_adj; }` with 0 adj.
    if field_off <= MAX_FIELD_OFFSET && adj == 0 {
        // Exclude pointers to image VAs that happened to have low dword <= MAX_FIELD_OFFSET.
        let as_u64 = read_u64_le(bytes, off).unwrap_or(0);
        if is_va_in_image(as_u64, image) {
            return None;
        }
        Some(field_off)
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// Shape A: Call-site property registration clusters
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum ArgVal<'a> {
    IdentStr { text: &'a str, wide: bool },
    HashKey(&'a str),
    Imm(u32),
    CodePtr(u32),
    MemberPtr(u32),
}

impl<'a> ArgVal<'a> {
    fn as_key(self) -> Option<(&'a str, &'static str)> {
        match self {
            Self::IdentStr { text, wide } => Some((text, if wide { "utf16" } else { "ascii" })),
            Self::HashKey(text) => Some((text, "hash")),
            _ => None,
        }
    }
}

#[derive(Default)]
struct RegState<'a> {
    regs: [Option<ArgVal<'a>>; 16],
    stack_20: Option<ArgVal<'a>>,
    stack_28: Option<ArgVal<'a>>,
}

impl<'a> RegState<'a> {
    fn is_empty(&self) -> bool {
        self.stack_20.is_none() && self.stack_28.is_none() && self.regs.iter().all(Option::is_none)
    }

    fn clear_all(&mut self) {
        self.regs = [None; 16];
        self.stack_20 = None;
        self.stack_28 = None;
    }

    fn clear_volatile_and_stack(&mut self) {
        // Windows x64 volatile GPRs: RAX(0), RCX(1), RDX(2), R8(8), R9(9), R10(10), R11(11).
        for idx in [0usize, 1, 2, 8, 9, 10, 11] {
            self.regs[idx] = None;
        }
        self.stack_20 = None;
        self.stack_28 = None;
    }

    fn capture_abi_slots(&self) -> [Option<ArgVal<'a>>; 6] {
        [
            self.regs[1],  // RCX
            self.regs[2],  // RDX
            self.regs[8],  // R8
            self.regs[9],  // R9
            self.stack_20, // [rsp+0x20]
            self.stack_28, // [rsp+0x28]
        ]
    }
}

fn gpr_index(reg: Register) -> Option<usize> {
    match reg.full_register() {
        Register::RAX => Some(0),
        Register::RCX => Some(1),
        Register::RDX => Some(2),
        Register::RBX => Some(3),
        Register::RSP => Some(4),
        Register::RBP => Some(5),
        Register::RSI => Some(6),
        Register::RDI => Some(7),
        Register::R8 => Some(8),
        Register::R9 => Some(9),
        Register::R10 => Some(10),
        Register::R11 => Some(11),
        Register::R12 => Some(12),
        Register::R13 => Some(13),
        Register::R14 => Some(14),
        Register::R15 => Some(15),
        _ => None,
    }
}

fn writes_access(access: OpAccess) -> bool {
    matches!(
        access,
        OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite
    )
}

fn mov_imm_arg<'a>(
    insn: &Instruction,
    image: &PeImage<'_>,
    hash_lookup: &'a HashLookup,
) -> Option<ArgVal<'a>> {
    let raw = match insn.op1_kind() {
        OpKind::Immediate8 => u64::from(insn.immediate8()),
        OpKind::Immediate16 => u64::from(insn.immediate16()),
        OpKind::Immediate32 => u64::from(insn.immediate32()),
        OpKind::Immediate32to64 => insn.immediate32to64() as u64,
        OpKind::Immediate64 => insn.immediate64(),
        _ => return None,
    };
    if is_va_in_image(raw, image) {
        return None;
    }
    if !hash_lookup.is_empty() {
        if insn.op1_kind() == OpKind::Immediate64 {
            if let Some(name) = hash_lookup.get_u64(raw) {
                return Some(ArgVal::HashKey(name));
            }
        }
        if let Ok(v32) = u32::try_from(raw) {
            if let Some(name) = hash_lookup.get_u32(v32) {
                return Some(ArgVal::HashKey(name));
            }
        }
    }
    if raw > u64::from(MAX_FIELD_OFFSET) {
        return None;
    }
    u32::try_from(raw).ok().map(ArgVal::Imm)
}

struct CallCandidate<'a> {
    site_rva: u32,
    slots: [Option<ArgVal<'a>>; 6],
}

fn scan_call_site_clusters<'a>(
    image: &PeImage<'_>,
    ident_map: &'a HashMap<u32, IdentString>,
    hash_lookup: &'a HashLookup,
) -> Vec<ReflectedCluster> {
    let boundaries = crate::decode::branch_targets(image);
    let parts = crate::decode::in_parts(image, |part| {
        let mut calls_by_callee: BTreeMap<u32, Vec<CallCandidate<'a>>> = BTreeMap::new();
        let mut state = RegState::default();
        let mut factory = InstructionInfoFactory::new();
        let mut previous: Option<(u64, Option<sledgehammer_scan::Rva>)> = None;

        part.walk(|insn, owner| {
            if previous != Some((insn.ip(), owner)) || boundaries.contains(&(owner, insn.ip())) {
                state.clear_all();
            }
            previous = Some((insn.next_ip(), owner));

            match insn.flow_control() {
                FlowControl::Next => {
                    let is_tracked_op = matches!(
                        insn.mnemonic(),
                        Mnemonic::Lea
                            | Mnemonic::Mov
                            | Mnemonic::Xor
                            | Mnemonic::Push
                            | Mnemonic::Pop
                    );
                    if !is_tracked_op && state.is_empty() {
                        return;
                    }

                    // Compute incoming loaded ArgVal before clearing clobbered destination.
                    let new_val = match insn.mnemonic() {
                        Mnemonic::Lea if insn.is_ip_rel_memory_operand() => {
                            u32::try_from(insn.ip_rel_memory_address())
                                .ok()
                                .and_then(|t| {
                                    if let Some(ident) = ident_map.get(&t) {
                                        Some(ArgVal::IdentStr {
                                            text: ident.text.as_str(),
                                            wide: ident.wide,
                                        })
                                    } else if image.is_code(u64::from(t)) {
                                        Some(ArgVal::CodePtr(t))
                                    } else {
                                        read_member_ptr_descriptor(image, t).map(ArgVal::MemberPtr)
                                    }
                                })
                        }
                        Mnemonic::Xor
                            if insn.op0_kind() == OpKind::Register
                                && insn.op1_kind() == OpKind::Register
                                && insn.op0_register() == insn.op1_register()
                                && insn.op0_register().size() >= 4 =>
                        {
                            Some(ArgVal::Imm(0))
                        }
                        Mnemonic::Mov => match (insn.op0_kind(), insn.op1_kind()) {
                            (OpKind::Register, OpKind::Register)
                                if insn.op0_register().size() >= 4
                                    && insn.op1_register().size() >= 4 =>
                            {
                                gpr_index(insn.op1_register()).and_then(|idx| state.regs[idx])
                            }
                            (OpKind::Register, _) if insn.op0_register().size() >= 4 => {
                                mov_imm_arg(insn, image, hash_lookup)
                            }
                            (OpKind::Memory, OpKind::Register)
                                if insn.memory_size().size() >= 4
                                    && insn.op1_register().size() >= 4 =>
                            {
                                gpr_index(insn.op1_register()).and_then(|idx| state.regs[idx])
                            }
                            (OpKind::Memory, _) if insn.memory_size().size() >= 4 => {
                                mov_imm_arg(insn, image, hash_lookup)
                            }
                            _ => None,
                        },
                        _ => None,
                    };

                    let dst_reg = (insn.op0_kind() == OpKind::Register
                        && insn.op0_register().size() >= 4)
                        .then(|| gpr_index(insn.op0_register()))
                        .flatten();
                    let rsp_slot = (insn.op0_kind() == OpKind::Memory
                        && insn.memory_base() == Register::RSP
                        && insn.memory_index() == Register::None
                        && insn.memory_size().size() >= 4)
                        .then(|| insn.memory_displacement64());

                    // Invalidate any register or stack slot written by this instruction.
                    let info = factory.info(insn);
                    for reg_info in info
                        .used_registers()
                        .iter()
                        .filter(|r| writes_access(r.access()))
                    {
                        if let Some(idx) = gpr_index(reg_info.register()) {
                            state.regs[idx] = None;
                            if idx == 4 {
                                // RSP changed -> invalidate outgoing stack arg slots.
                                state.stack_20 = None;
                                state.stack_28 = None;
                            }
                        }
                    }
                    if info.used_memory().iter().any(|m| writes_access(m.access()))
                        && insn.memory_base() == Register::RSP
                    {
                        match insn.memory_displacement64() {
                            0x20 => state.stack_20 = None,
                            0x28 => state.stack_28 = None,
                            _ => {}
                        }
                    }

                    // Store newly loaded value if applicable.
                    if let Some(val) = new_val {
                        if let Some(idx) = dst_reg {
                            if idx != 4 {
                                state.regs[idx] = Some(val);
                            }
                        } else if let Some(disp) = rsp_slot {
                            match disp {
                                0x20 => state.stack_20 = Some(val),
                                0x28 => state.stack_28 = Some(val),
                                _ => {}
                            }
                        }
                    }
                }
                FlowControl::Call if insn.op0_kind() == OpKind::NearBranch64 => {
                    if let Ok(callee) = u32::try_from(insn.near_branch_target()) {
                        if image.is_code(u64::from(callee)) {
                            let slots = state.capture_abi_slots();
                            let has_key =
                                slots.iter().any(|s| s.and_then(ArgVal::as_key).is_some());
                            let has_target = slots.iter().any(|s| {
                                matches!(
                                    s,
                                    Some(
                                        ArgVal::Imm(_) | ArgVal::CodePtr(_) | ArgVal::MemberPtr(_)
                                    )
                                )
                            });
                            if has_key && has_target {
                                calls_by_callee
                                    .entry(callee)
                                    .or_default()
                                    .push(CallCandidate {
                                        site_rva: insn.ip() as u32,
                                        slots,
                                    });
                            }
                        }
                    }
                    state.clear_volatile_and_stack();
                }
                _ => {
                    state.clear_all();
                }
            }
        });
        calls_by_callee
    });
    // In address order, as one pass finds them.
    let mut calls_by_callee: BTreeMap<u32, Vec<CallCandidate<'a>>> = BTreeMap::new();
    for (callee, sites) in parts.into_iter().flatten() {
        calls_by_callee.entry(callee).or_default().extend(sites);
    }

    let mut accessor_cache: AccessorCache = HashMap::new();
    let mut clusters = Vec::new();
    for (registrar_rva, sites) in calls_by_callee {
        if sites.len() < MIN_CLUSTER_ENTRIES {
            continue;
        }
        if let Some(cluster) =
            classify_call_cluster(image, registrar_rva, &sites, &mut accessor_cache)
        {
            clusters.push(cluster);
        }
    }
    clusters
}

#[derive(Clone, Copy)]
enum TargetSlotMode {
    Imm,
    MemberPtr,
    Accessor,
}

fn classify_call_cluster(
    image: &PeImage<'_>,
    registrar_rva: u32,
    sites: &[CallCandidate<'_>],
    accessor_cache: &mut AccessorCache,
) -> Option<ReflectedCluster> {
    let mut key_counts = [0usize; 6];
    let mut imm_counts = [0usize; 6];
    let mut mptr_counts = [0usize; 6];
    let mut code_counts = [0usize; 6];

    for site in sites {
        for slot in 0..6 {
            match site.slots[slot] {
                Some(v) if v.as_key().is_some() => key_counts[slot] += 1,
                Some(ArgVal::Imm(_)) => imm_counts[slot] += 1,
                Some(ArgVal::MemberPtr(_)) => mptr_counts[slot] += 1,
                Some(ArgVal::CodePtr(_)) => code_counts[slot] += 1,
                _ => {}
            }
        }
    }

    let mut key_slots: Vec<usize> = (0..6)
        .filter(|&s| key_counts[s] >= MIN_CLUSTER_ENTRIES)
        .collect();
    if key_slots.is_empty() {
        return None;
    }
    key_slots.sort_by(|&a, &b| key_counts[b].cmp(&key_counts[a]).then(a.cmp(&b)));

    let (owner_slot, field_slot) = if key_slots.len() >= 2 {
        let s0 = key_slots[0];
        let s1 = key_slots[1];
        let (a, b) = if s0 < s1 { (s0, s1) } else { (s1, s0) };
        let distinct_a: HashSet<&str> = sites
            .iter()
            .filter_map(|c| c.slots[a].and_then(ArgVal::as_key).map(|(s, _)| s))
            .collect();
        let distinct_b: HashSet<&str> = sites
            .iter()
            .filter_map(|c| c.slots[b].and_then(ArgVal::as_key).map(|(s, _)| s))
            .collect();
        if distinct_a.len() <= distinct_b.len() {
            (Some(a), b)
        } else {
            (Some(b), a)
        }
    } else {
        (None, key_slots[0])
    };

    // Score candidate target slots across Imm, MemberPtr, and CodePtr (setter/getter).
    // Tuple: (slot, mode, distinct_offsets, max_val, all_small_size, count)
    let mut slot_stats: Vec<(usize, TargetSlotMode, usize, u32, bool, usize)> = Vec::new();
    for s in 0..6 {
        if s == field_slot || Some(s) == owner_slot {
            continue;
        }
        if imm_counts[s] >= MIN_CLUSTER_ENTRIES {
            let mut distinct = HashSet::new();
            let mut max_val = 0u32;
            let mut all_small_size = true;
            let mut count = 0usize;
            for site in sites {
                if site.slots[field_slot].and_then(ArgVal::as_key).is_some() {
                    if let Some(ArgVal::Imm(v)) = site.slots[s] {
                        distinct.insert(v);
                        max_val = max_val.max(v);
                        if !(1..=MAX_SMALL_FIELD_SIZE).contains(&v) {
                            all_small_size = false;
                        }
                        count += 1;
                    }
                }
            }
            if count >= MIN_CLUSTER_ENTRIES {
                slot_stats.push((
                    s,
                    TargetSlotMode::Imm,
                    distinct.len(),
                    max_val,
                    all_small_size,
                    count,
                ));
            }
        }
        if mptr_counts[s] >= MIN_CLUSTER_ENTRIES {
            let mut distinct = HashSet::new();
            let mut max_val = 0u32;
            let mut count = 0usize;
            for site in sites {
                if site.slots[field_slot].and_then(ArgVal::as_key).is_some() {
                    if let Some(ArgVal::MemberPtr(v)) = site.slots[s] {
                        distinct.insert(v);
                        max_val = max_val.max(v);
                        count += 1;
                    }
                }
            }
            if count >= MIN_CLUSTER_ENTRIES && distinct.len() >= 2 {
                slot_stats.push((
                    s,
                    TargetSlotMode::MemberPtr,
                    distinct.len(),
                    max_val,
                    false,
                    count,
                ));
            }
        }
        if code_counts[s] >= MIN_CLUSTER_ENTRIES {
            let mut distinct = HashSet::new();
            let mut max_val = 0u32;
            let mut count = 0usize;
            for site in sites {
                if site.slots[field_slot].and_then(ArgVal::as_key).is_some() {
                    if let Some(ArgVal::CodePtr(fn_rva)) = site.slots[s] {
                        let resolved = *accessor_cache
                            .entry(fn_rva)
                            .or_insert_with(|| extract_accessor_offset(image, fn_rva));
                        if let Some((off, _, _)) = resolved {
                            distinct.insert(off);
                            max_val = max_val.max(off);
                            count += 1;
                        }
                    }
                }
            }
            if count >= MIN_CLUSTER_ENTRIES && distinct.len() >= 2 {
                slot_stats.push((
                    s,
                    TargetSlotMode::Accessor,
                    distinct.len(),
                    max_val,
                    false,
                    count,
                ));
            }
        }
    }

    if slot_stats.is_empty() {
        return None;
    }

    // `offset_slot` requires at least 2 distinct offsets.
    slot_stats.sort_by(|a, b| {
        let a_valid = a.2 >= 2;
        let b_valid = b.2 >= 2;
        b_valid
            .cmp(&a_valid)
            // Non-size-like (0 included or > 64) preferred over small 1..=64 values.
            .then((!b.4).cmp(&(!a.4)))
            // More distinct values preferred.
            .then(b.2.cmp(&a.2))
            .then(b.3.cmp(&a.3))
            .then(a.0.cmp(&b.0))
    });

    let &(offset_slot, target_mode, offset_distinct, _, _, _) = slot_stats.first()?;
    if offset_distinct < 2 {
        return None;
    }

    let size_slot = slot_stats
        .iter()
        .skip(1)
        .find(|&&(s, mode, _, _, all_small, _)| {
            s != offset_slot && matches!(mode, TargetSlotMode::Imm) && all_small
        })
        .map(|&(s, _, _, _, _, _)| s);

    let mut seen_keys = BTreeSet::new();
    let mut distinct_offsets = HashSet::new();
    let mut distinct_names = HashSet::new();
    let mut entries = Vec::new();

    for site in sites {
        let Some((field_name, key_kind)) = site.slots[field_slot].and_then(ArgVal::as_key) else {
            continue;
        };
        let (offset, inferred_size, target_kind) = match (target_mode, site.slots[offset_slot]) {
            (TargetSlotMode::Imm, Some(ArgVal::Imm(v))) => (v, None, "offset"),
            (TargetSlotMode::MemberPtr, Some(ArgVal::MemberPtr(v))) => (v, None, "member_ptr"),
            (TargetSlotMode::Accessor, Some(ArgVal::CodePtr(fn_rva))) => {
                let resolved = *accessor_cache
                    .entry(fn_rva)
                    .or_insert_with(|| extract_accessor_offset(image, fn_rva));
                let Some((off, sz, kind)) = resolved else {
                    continue;
                };
                (off, sz, kind)
            }
            _ => continue,
        };
        let class_name = owner_slot.and_then(|os| {
            site.slots[os]
                .and_then(ArgVal::as_key)
                .map(|(cls, _)| cls.to_owned())
        });
        let size = size_slot
            .and_then(|ss| match site.slots[ss] {
                Some(ArgVal::Imm(sz)) if (1..=MAX_SMALL_FIELD_SIZE).contains(&sz) => Some(sz),
                _ => None,
            })
            .or(inferred_size);

        let dedup_key = (class_name.clone(), field_name.to_owned(), offset);
        if !seen_keys.insert(dedup_key) {
            continue;
        }
        distinct_offsets.insert(offset);
        distinct_names.insert(field_name);
        entries.push(ScannedField {
            class_name,
            field_name: field_name.to_owned(),
            offset,
            size,
            type_tag: None,
            site_rva: site.site_rva,
            key_kind: Some(key_kind.to_owned()),
            target_kind: Some(target_kind.to_owned()),
        });
        if entries.len() >= MAX_FIELDS_PER_CLUSTER {
            break;
        }
    }

    if entries.len() < MIN_CLUSTER_ENTRIES || distinct_offsets.len() < 2 || distinct_names.len() < 2
    {
        return None;
    }

    entries.sort_by(|a, b| {
        a.class_name
            .cmp(&b.class_name)
            .then(a.offset.cmp(&b.offset))
            .then(a.field_name.cmp(&b.field_name))
    });

    Some(ReflectedCluster {
        registrar_rva,
        kind: "call_site".to_owned(),
        entries,
    })
}

// ---------------------------------------------------------------------------
// Shape B: Static descriptor tables in non-executable data sections
// ---------------------------------------------------------------------------

fn read_u32_le(bytes: &[u8], off: usize) -> Option<u32> {
    let slice = bytes.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64_le(bytes: &[u8], off: usize) -> Option<u64> {
    let slice = bytes.get(off..off.checked_add(8)?)?;
    let mut arr = [0u8; 8];
    arr.copy_from_slice(slice);
    Some(u64::from_le_bytes(arr))
}

struct TableCandidate {
    table_start: usize,
    table_end: usize,
    score: u64,
    entries: Vec<ScannedField>,
}

/// Collects every non-executable data RVA targeted by a RIP-relative `lea r64, [rip+disp]`
/// in code sections, used to recognize exact table starts when `/GL /LTCG` packs tables
/// back-to-back with zero padding.
fn collect_code_lea_data_targets(image: &PeImage<'_>) -> HashSet<u32> {
    let mut out = HashSet::new();
    for (section, bytes) in image.code_sections() {
        if bytes.len() < 7 {
            continue;
        }
        for i in 0..=(bytes.len() - 7) {
            if matches!(bytes[i], 0x48 | 0x4C)
                && bytes[i + 1] == 0x8D
                && bytes[i + 2] & 0xC7 == 0x05
            {
                let disp =
                    i32::from_le_bytes([bytes[i + 3], bytes[i + 4], bytes[i + 5], bytes[i + 6]]);
                let insn = i64::from(section.virtual_address) + i as i64;
                let target = insn + 7 + i64::from(disp);
                if let Ok(t) = u32::try_from(target) {
                    if !image.is_code(u64::from(t)) && image.section_for(u64::from(t)).is_some() {
                        out.insert(t);
                    }
                }
            }
        }
    }
    out
}

#[derive(Clone, Copy)]
struct TableKeyCell<'a> {
    text: &'a str,
    key_kind: &'static str,
}

#[derive(Clone, Copy)]
enum TableTargetCol {
    /// 4-byte unsigned field offset column at `off_col`.
    Offset(usize),
    /// 8-byte aligned code pointer column whose targets resolve via [`extract_accessor_offset`].
    Accessor(usize),
}

fn scan_static_table_clusters<'a>(
    image: &PeImage<'_>,
    ident_map: &'a HashMap<u32, IdentString>,
    hash_lookup: &'a HashLookup,
) -> Vec<ReflectedCluster> {
    const MAX_PACKED_RUN_ENTRIES: usize = 32_768;

    let base = image.image_base();
    let lea_starts = collect_code_lea_data_targets(image);
    let mut accessor_cache: AccessorCache = HashMap::new();
    let mut out = Vec::new();

    for (section, bytes) in image.data_sections() {
        let n_qwords = bytes.len() / 8;
        if n_qwords < MIN_CLUSTER_ENTRIES * 2 {
            continue;
        }

        // Single O(section_bytes) pass to index identifier/hash keys, code pointers, and in-image VAs.
        let mut key_at_q: Vec<Option<TableKeyCell<'a>>> = vec![None; n_qwords];
        let mut code_ptr_at_q: Vec<Option<u32>> = vec![None; n_qwords];
        let mut is_va_at_q = vec![false; n_qwords];
        let mut key_q_positions = Vec::new();

        for q in 0..n_qwords {
            let val = read_u64_le(bytes, q * 8).unwrap_or(0);
            if let Some(rel) = val.checked_sub(base) {
                if let Ok(rva) = u32::try_from(rel) {
                    if image.section_for(u64::from(rva)).is_some() {
                        is_va_at_q[q] = true;
                        if let Some(ident) = ident_map.get(&rva) {
                            key_at_q[q] = Some(TableKeyCell {
                                text: ident.text.as_str(),
                                key_kind: if ident.wide { "utf16" } else { "ascii" },
                            });
                            key_q_positions.push(q);
                        } else if image.is_code(u64::from(rva)) {
                            code_ptr_at_q[q] = Some(rva);
                        }
                        continue;
                    }
                }
            }
            if !hash_lookup.is_empty() {
                if let Some(name) = hash_lookup.get_u64(val) {
                    key_at_q[q] = Some(TableKeyCell {
                        text: name,
                        key_kind: "hash",
                    });
                    key_q_positions.push(q);
                }
            }
        }

        if key_q_positions.len() < MIN_CLUSTER_ENTRIES {
            continue;
        }

        let mut covered_q = vec![false; n_qwords];

        for stride_bytes in TABLE_STRIDES {
            let stride_q = stride_bytes / 8;
            for &q0 in &key_q_positions {
                if covered_q[q0] {
                    continue;
                }
                // Only enter at maximal run starts for this stride so each qword is visited once.
                if q0 >= stride_q && key_at_q[q0 - stride_q].is_some() && !covered_q[q0 - stride_q]
                {
                    continue;
                }
                if q0 + 3 * stride_q >= n_qwords {
                    continue;
                }
                if key_at_q[q0 + stride_q].is_none()
                    || key_at_q[q0 + 2 * stride_q].is_none()
                    || key_at_q[q0 + 3 * stride_q].is_none()
                {
                    continue;
                }

                let mut run_len = 4usize;
                while q0 + run_len * stride_q < n_qwords
                    && key_at_q[q0 + run_len * stride_q].is_some()
                    && !covered_q[q0 + run_len * stride_q]
                    && run_len < MAX_PACKED_RUN_ENTRIES
                {
                    run_len += 1;
                }

                let found = find_tables_in_run(
                    image,
                    section.virtual_address,
                    bytes,
                    &key_at_q,
                    &code_ptr_at_q,
                    &is_va_at_q,
                    &covered_q,
                    &lea_starts,
                    &mut accessor_cache,
                    q0,
                    run_len,
                    stride_bytes,
                );
                for cand in found {
                    let start_q = cand.table_start / 8;
                    let end_q = cand.table_end.div_ceil(8).min(n_qwords);
                    covered_q[start_q..end_q].fill(true);

                    let registrar_rva = section.virtual_address + cand.table_start as u32;
                    out.push(ReflectedCluster {
                        registrar_rva,
                        kind: "table".to_owned(),
                        entries: cand.entries,
                    });
                }
            }
        }
    }

    out
}

#[allow(clippy::too_many_arguments)]
fn find_tables_in_run(
    image: &PeImage<'_>,
    sec_rva: u32,
    bytes: &[u8],
    key_at_q: &[Option<TableKeyCell<'_>>],
    code_ptr_at_q: &[Option<u32>],
    is_va_at_q: &[bool],
    covered_q: &[bool],
    lea_starts: &HashSet<u32>,
    accessor_cache: &mut AccessorCache,
    q0: usize,
    run_len: usize,
    stride_bytes: usize,
) -> Vec<TableCandidate> {
    let p0 = q0 * 8;
    let stride_q = stride_bytes / 8;
    let mut best_total_score = 0u64;
    let mut best_tables: Vec<TableCandidate> = Vec::new();

    for name_off in (0..stride_bytes).step_by(8) {
        let Some(base_table_start) = p0.checked_sub(name_off) else {
            continue;
        };

        // 1. Evaluate every non-name 4-byte column as a field-offset column.
        for off_col in (0..stride_bytes).step_by(4) {
            if off_col == name_off || off_col == name_off + 4 {
                continue;
            }
            let mut layout_tables = Vec::new();
            let mut idx = 0usize;
            while idx < run_len {
                let mut sub_end = idx;
                while sub_end < run_len {
                    let entry_byte = base_table_start + sub_end * stride_bytes;
                    if entry_byte + stride_bytes > bytes.len() {
                        break;
                    }
                    let start_q = entry_byte / 8;
                    let end_q = start_q + stride_q;
                    if end_q > covered_q.len() || covered_q[start_q..end_q].contains(&true) {
                        break;
                    }
                    let off_byte = entry_byte + off_col;
                    let q_idx = off_byte / 8;
                    if is_va_at_q[q_idx] {
                        break;
                    }
                    let Some(val) = read_u32_le(bytes, off_byte) else {
                        break;
                    };
                    if val > MAX_FIELD_OFFSET {
                        break;
                    }
                    sub_end += 1;
                }

                let sub_len = sub_end - idx;
                if sub_len >= MIN_CLUSTER_ENTRIES {
                    // Under `/GL /LTCG`, MSVC packs consecutive descriptor tables back-to-back
                    // in `.rdata` with zero gap. Split the contiguous chunk at monotonic offset
                    // resets (`val < prev_val`) and code `lea` start boundaries so every packed
                    // table is evaluated independently instead of being rejected as one giant run.
                    let mut split_tables = Vec::new();
                    let mut seg_start = idx;
                    let mut prev_val: Option<u32> = None;

                    for k in idx..sub_end {
                        let entry_byte = base_table_start + k * stride_bytes;
                        let val = read_u32_le(bytes, entry_byte + off_col).unwrap_or(0);
                        let entry_rva = sec_rva + entry_byte as u32;
                        let seg_len = k - seg_start;

                        let is_decrease = prev_val.is_some_and(|pv| val < pv);
                        let is_lea_split = seg_len >= MIN_CLUSTER_ENTRIES
                            && lea_starts.contains(&entry_rva)
                            && val <= 16;

                        if is_decrease || is_lea_split {
                            if seg_len >= MIN_CLUSTER_ENTRIES {
                                if let Some(cand) = evaluate_table_subrun(
                                    image,
                                    sec_rva,
                                    bytes,
                                    key_at_q,
                                    code_ptr_at_q,
                                    is_va_at_q,
                                    accessor_cache,
                                    base_table_start,
                                    seg_start,
                                    seg_len.min(MAX_FIELDS_PER_CLUSTER),
                                    stride_bytes,
                                    name_off,
                                    TableTargetCol::Offset(off_col),
                                ) {
                                    split_tables.push(cand);
                                }
                            }
                            seg_start = k;
                        }
                        prev_val = Some(val);
                    }
                    let tail_len = sub_end - seg_start;
                    if tail_len >= MIN_CLUSTER_ENTRIES {
                        if let Some(cand) = evaluate_table_subrun(
                            image,
                            sec_rva,
                            bytes,
                            key_at_q,
                            code_ptr_at_q,
                            is_va_at_q,
                            accessor_cache,
                            base_table_start,
                            seg_start,
                            tail_len.min(MAX_FIELDS_PER_CLUSTER),
                            stride_bytes,
                            name_off,
                            TableTargetCol::Offset(off_col),
                        ) {
                            split_tables.push(cand);
                        }
                    }

                    if !split_tables.is_empty() {
                        layout_tables.extend(split_tables);
                    } else if sub_len <= MAX_FIELDS_PER_CLUSTER {
                        // Fallback for genuinely unsorted single tables.
                        if let Some(cand) = evaluate_table_subrun(
                            image,
                            sec_rva,
                            bytes,
                            key_at_q,
                            code_ptr_at_q,
                            is_va_at_q,
                            accessor_cache,
                            base_table_start,
                            idx,
                            sub_len,
                            stride_bytes,
                            name_off,
                            TableTargetCol::Offset(off_col),
                        ) {
                            layout_tables.push(cand);
                        }
                    }
                }
                idx = if sub_end == idx { idx + 1 } else { sub_end + 1 };
            }

            let total_score: u64 = layout_tables.iter().map(|t| t.score).sum();
            if total_score > best_total_score {
                best_total_score = total_score;
                best_tables = layout_tables;
            }
        }

        // 2. Evaluate every non-name 8-byte column holding setter/getter code pointers.
        for code_col in (0..stride_bytes).step_by(8) {
            if code_col == name_off {
                continue;
            }
            let mut layout_tables = Vec::new();
            let mut idx = 0usize;
            while idx < run_len {
                let mut sub_end = idx;
                while sub_end < run_len {
                    let entry_byte = base_table_start + sub_end * stride_bytes;
                    if entry_byte + stride_bytes > bytes.len() {
                        break;
                    }
                    let start_q = entry_byte / 8;
                    let end_q = start_q + stride_q;
                    if end_q > covered_q.len() || covered_q[start_q..end_q].contains(&true) {
                        break;
                    }
                    let Some(fn_rva) = code_ptr_at_q[(entry_byte + code_col) / 8] else {
                        break;
                    };
                    let resolved = *accessor_cache
                        .entry(fn_rva)
                        .or_insert_with(|| extract_accessor_offset(image, fn_rva));
                    if resolved.is_none() {
                        break;
                    }
                    sub_end += 1;
                }
                let sub_len = sub_end - idx;
                if sub_len >= MIN_CLUSTER_ENTRIES {
                    let mut split_tables = Vec::new();
                    let mut seg_start = idx;
                    let mut prev_val: Option<u32> = None;
                    for k in idx..sub_end {
                        let entry_byte = base_table_start + k * stride_bytes;
                        let fn_rva = code_ptr_at_q[(entry_byte + code_col) / 8].unwrap_or(0);
                        let val = accessor_cache
                            .get(&fn_rva)
                            .and_then(|v| *v)
                            .map_or(0, |(off, _, _)| off);
                        let entry_rva = sec_rva + entry_byte as u32;
                        let seg_len = k - seg_start;
                        let is_decrease = prev_val.is_some_and(|pv| val < pv);
                        let is_lea_split = seg_len >= MIN_CLUSTER_ENTRIES
                            && lea_starts.contains(&entry_rva)
                            && val <= 16;
                        if is_decrease || is_lea_split {
                            if seg_len >= MIN_CLUSTER_ENTRIES {
                                if let Some(cand) = evaluate_table_subrun(
                                    image,
                                    sec_rva,
                                    bytes,
                                    key_at_q,
                                    code_ptr_at_q,
                                    is_va_at_q,
                                    accessor_cache,
                                    base_table_start,
                                    seg_start,
                                    seg_len.min(MAX_FIELDS_PER_CLUSTER),
                                    stride_bytes,
                                    name_off,
                                    TableTargetCol::Accessor(code_col),
                                ) {
                                    split_tables.push(cand);
                                }
                            }
                            seg_start = k;
                        }
                        prev_val = Some(val);
                    }
                    let tail_len = sub_end - seg_start;
                    if tail_len >= MIN_CLUSTER_ENTRIES {
                        if let Some(cand) = evaluate_table_subrun(
                            image,
                            sec_rva,
                            bytes,
                            key_at_q,
                            code_ptr_at_q,
                            is_va_at_q,
                            accessor_cache,
                            base_table_start,
                            seg_start,
                            tail_len.min(MAX_FIELDS_PER_CLUSTER),
                            stride_bytes,
                            name_off,
                            TableTargetCol::Accessor(code_col),
                        ) {
                            split_tables.push(cand);
                        }
                    }
                    if !split_tables.is_empty() {
                        layout_tables.extend(split_tables);
                    } else if sub_len <= MAX_FIELDS_PER_CLUSTER {
                        if let Some(cand) = evaluate_table_subrun(
                            image,
                            sec_rva,
                            bytes,
                            key_at_q,
                            code_ptr_at_q,
                            is_va_at_q,
                            accessor_cache,
                            base_table_start,
                            idx,
                            sub_len,
                            stride_bytes,
                            name_off,
                            TableTargetCol::Accessor(code_col),
                        ) {
                            layout_tables.push(cand);
                        }
                    }
                }
                idx = if sub_end == idx { idx + 1 } else { sub_end + 1 };
            }
            let total_score: u64 = layout_tables.iter().map(|t| t.score).sum();
            if total_score > best_total_score {
                best_total_score = total_score;
                best_tables = layout_tables;
            }
        }
    }

    best_tables
}

#[allow(clippy::too_many_arguments)]
fn evaluate_table_subrun(
    image: &PeImage<'_>,
    sec_rva: u32,
    bytes: &[u8],
    key_at_q: &[Option<TableKeyCell<'_>>],
    code_ptr_at_q: &[Option<u32>],
    is_va_at_q: &[bool],
    accessor_cache: &mut AccessorCache,
    base_table_start: usize,
    start_idx: usize,
    sub_len: usize,
    stride_bytes: usize,
    name_off: usize,
    target_col: TableTargetCol,
) -> Option<TableCandidate> {
    let mut raw_offsets = Vec::with_capacity(sub_len);
    let mut raw_names = Vec::with_capacity(sub_len);
    let mut resolved_targets: Vec<(u32, Option<u32>, &'static str)> = Vec::with_capacity(sub_len);

    for k in start_idx..start_idx + sub_len {
        let entry_byte = base_table_start + k * stride_bytes;
        let key_cell = key_at_q[(entry_byte + name_off) / 8]?;
        let (offset, inferred_size, target_kind) = match target_col {
            TableTargetCol::Offset(off_col) => {
                (read_u32_le(bytes, entry_byte + off_col)?, None, "offset")
            }
            TableTargetCol::Accessor(code_col) => {
                let fn_rva = code_ptr_at_q[(entry_byte + code_col) / 8]?;
                let resolved = *accessor_cache
                    .entry(fn_rva)
                    .or_insert_with(|| extract_accessor_offset(image, fn_rva));
                resolved?
            }
        };
        raw_names.push(key_cell.text);
        raw_offsets.push(offset);
        resolved_targets.push((offset, inferred_size, target_kind));
    }

    let mut offset_counts: HashMap<u32, usize> = HashMap::new();
    for &off in &raw_offsets {
        *offset_counts.entry(off).or_default() += 1;
    }
    let distinct_names: HashSet<&str> = raw_names.iter().copied().collect();
    if offset_counts.len() < 2 || distinct_names.len() < 2 {
        return None;
    }
    // Reject constant/enum columns with a single boundary outlier (e.g. `[0, 7, 7, 7]` from
    // pre-table zero padding or `[4, 4, 4, 8]` size columns): when only 2 distinct values
    // exist, require each value to appear at least twice.
    if offset_counts.len() == 2 && offset_counts.values().any(|&cnt| cnt < 2) {
        return None;
    }

    let non_decreasing = raw_offsets.windows(2).all(|w| w[0] <= w[1]);
    // Plausible struct offsets if non-decreasing OR at least half the entries have distinct offsets
    // (avoiding low-cardinality flag/enum columns).
    if !non_decreasing && offset_counts.len() * 2 < sub_len {
        return None;
    }

    // Look for an optional second identifier string column (owner class name).
    let mut owner_col = None;
    for col in (0..stride_bytes).step_by(8) {
        if col == name_off {
            continue;
        }
        if matches!(target_col, TableTargetCol::Accessor(c) if c == col) {
            continue;
        }
        let mut all_ident = true;
        let mut owner_names = HashSet::new();
        for k in start_idx..start_idx + sub_len {
            let entry_byte = base_table_start + k * stride_bytes;
            if let Some(cell) = key_at_q[(entry_byte + col) / 8] {
                owner_names.insert(cell.text);
            } else {
                all_ident = false;
                break;
            }
        }
        if all_ident {
            owner_col = Some((col, owner_names.len()));
            break;
        }
    }

    let (actual_owner_col, actual_field_col) = match owner_col {
        Some((other_col, other_distinct)) => {
            if other_distinct <= distinct_names.len() {
                (Some(other_col), name_off)
            } else {
                (Some(name_off), other_col)
            }
        }
        None => (None, name_off),
    };

    // Look for an optional small size column (1..=64, non-VA). Upper zero halves of u64 offsets
    // naturally fail `1..=64`, so `{ offset: u32, size: u32 }` pairs at `(col, col+4)` still match.
    let mut size_col = None;
    for col in (0..stride_bytes).step_by(4) {
        let overlaps_target = match target_col {
            TableTargetCol::Offset(off_col) => col == off_col,
            TableTargetCol::Accessor(code_col) => col == code_col || col == code_col + 4,
        };
        if col == actual_field_col
            || col == actual_field_col + 4
            || actual_owner_col.is_some_and(|oc| col == oc || col == oc + 4)
            || overlaps_target
        {
            continue;
        }
        let mut all_small = true;
        for k in start_idx..start_idx + sub_len {
            let entry_byte = base_table_start + k * stride_bytes;
            if is_va_at_q[(entry_byte + col) / 8] {
                all_small = false;
                break;
            }
            let Some(v) = read_u32_le(bytes, entry_byte + col) else {
                all_small = false;
                break;
            };
            if !(1..=MAX_SMALL_FIELD_SIZE).contains(&v) {
                all_small = false;
                break;
            }
        }
        if all_small {
            size_col = Some(col);
            break;
        }
    }

    let mut entries = Vec::with_capacity(sub_len);
    let mut seen_keys = BTreeSet::new();
    for (idx_in_sub, k) in (start_idx..start_idx + sub_len).enumerate() {
        let entry_byte = base_table_start + k * stride_bytes;
        let field_cell = key_at_q[(entry_byte + actual_field_col) / 8]?;
        let class_name = actual_owner_col
            .and_then(|oc| key_at_q[(entry_byte + oc) / 8])
            .map(|c| c.text.to_owned());
        let (offset, inferred_size, target_kind) = resolved_targets[idx_in_sub];
        let size = size_col
            .and_then(|sc| read_u32_le(bytes, entry_byte + sc))
            .or(inferred_size);
        let key = (class_name.clone(), field_cell.text.to_owned(), offset);
        if !seen_keys.insert(key) {
            continue;
        }
        entries.push(ScannedField {
            class_name,
            field_name: field_cell.text.to_owned(),
            offset,
            size,
            type_tag: None,
            site_rva: sec_rva + entry_byte as u32,
            key_kind: Some(field_cell.key_kind.to_owned()),
            target_kind: Some(target_kind.to_owned()),
        });
    }

    if entries.len() < MIN_CLUSTER_ENTRIES {
        return None;
    }

    let strictly_increasing = raw_offsets.windows(2).all(|w| w[0] < w[1]);
    let sequential_0_n = raw_offsets.iter().enumerate().all(|(i, &v)| v == i as u32);
    let aligned4 = raw_offsets.iter().filter(|&&v| v % 4 == 0).count() as u64;
    let first_col_is_ptr = actual_field_col == 0 || actual_owner_col == Some(0);

    let mut score = (entries.len() as u64) * 100;
    if non_decreasing {
        score += 1000;
    }
    if strictly_increasing {
        score += 100;
    }
    if !sequential_0_n {
        score += 150;
    }
    if size_col.is_some() {
        score += 200;
    }
    if actual_owner_col.is_some() {
        score += 150;
    }
    if first_col_is_ptr {
        score += 100;
    }
    score += (offset_counts.len() as u64) * 25 + aligned4 * 5;
    if name_off == 0 {
        score += 10;
    }

    let table_start = base_table_start + start_idx * stride_bytes;
    let table_end = base_table_start + (start_idx + sub_len) * stride_bytes;
    Some(TableCandidate {
        table_start,
        table_end,
        score,
        entries,
    })
}

#[cfg(test)]
mod s06_tests {
    use super::*;
    use sledgehammer_scan::testing::{section_rva, PeBuilder, SCN_CODE, SCN_RDATA};

    fn emit_lea_rip(code: &mut Vec<u8>, text_rva: u32, reg_code: u8, target_rva: u32) {
        let insn_rva = text_rva + code.len() as u32;
        let rex = if reg_code >= 8 { 0x4C } else { 0x48 };
        let modrm = 0x05 | ((reg_code & 7) << 3);
        let disp = (target_rva as i64 - (insn_rva + 7) as i64) as i32;
        code.push(rex);
        code.push(0x8D);
        code.push(modrm);
        code.extend_from_slice(&disp.to_le_bytes());
    }

    fn emit_mov_r64_imm64(code: &mut Vec<u8>, reg_code: u8, imm: u64) {
        let rex = if reg_code >= 8 { 0x49 } else { 0x48 };
        code.push(rex);
        code.push(0xB8 + (reg_code & 7));
        code.extend_from_slice(&imm.to_le_bytes());
    }

    fn emit_mov_r32_imm32(code: &mut Vec<u8>, reg_code: u8, imm: u32) {
        if reg_code >= 8 {
            code.push(0x41);
        }
        code.push(0xB8 + (reg_code & 7));
        code.extend_from_slice(&imm.to_le_bytes());
    }

    fn emit_call_rel32(code: &mut Vec<u8>, text_rva: u32, target_rva: u32) {
        let insn_rva = text_rva + code.len() as u32;
        let disp = (target_rva as i64 - (insn_rva + 5) as i64) as i32;
        code.push(0xE8);
        code.extend_from_slice(&disp.to_le_bytes());
    }

    /// Emits `mov dword ptr [rcx + disp32], edx; ret` (setter writing 4-byte field at `disp32`).
    fn emit_setter(code: &mut Vec<u8>, offset: u32) -> u32 {
        let start = code.len() as u32;
        // 89 91 disp32  -> mov [rcx + disp32], edx
        code.extend_from_slice(&[0x89, 0x91]);
        code.extend_from_slice(&offset.to_le_bytes());
        code.push(0xC3);
        start
    }

    /// Emits `mov eax, dword ptr [rcx + disp32]; ret` (getter reading 4-byte field at `disp32`).
    fn emit_getter(code: &mut Vec<u8>, offset: u32) -> u32 {
        let start = code.len() as u32;
        // 8B 81 disp32  -> mov eax, [rcx + disp32]
        code.extend_from_slice(&[0x8B, 0x81]);
        code.extend_from_slice(&offset.to_le_bytes());
        code.push(0xC3);
        start
    }

    #[test]
    fn s06_recovers_120_bindings_across_packed_ltcg_tables_call_setters_hashes_and_builders() {
        // Plant 120 property bindings across 3 distinct styles:
        //  1) 60 bindings in 10 back-to-back packed static tables (6 rows each, 0-byte gap -> simulates /GL /LTCG),
        //     including UTF-16LE keys on 2 tables.
        //  2) 40 bindings via call-site registrars:
        //     - 20 with FNV-1a 64 hashed keys + setter functions (offset recovered from setter body)
        //     - 10 with UTF-16LE keys + getter functions (offset recovered from getter body)
        //     - 10 with ASCII keys + MSVC member-pointer descriptors in `.rdata`
        //  3) 20 bindings via fluent `_initterm` builder chains (`Class("Owner").field("name", offset)`),
        //     which `discover_registries` previously dropped.
        let text = section_rva(0);
        let rdata = section_rva(1);
        let pdata_rva = section_rva(2);
        let base = 0x1_4000_0000u64;

        let mut rdata_bytes: Vec<u8> = Vec::new();
        let mut expected: BTreeMap<String, u32> = BTreeMap::new();
        let mut extra_vocab: Vec<String> = Vec::new();

        let push_ascii = |buf: &mut Vec<u8>, s: &str| -> u32 {
            let off = buf.len() as u32;
            buf.extend_from_slice(s.as_bytes());
            buf.push(0);
            rdata + off
        };
        let push_utf16 = |buf: &mut Vec<u8>, s: &str| -> u32 {
            if !buf.len().is_multiple_of(2) {
                buf.push(0);
            }
            // Ensure preceding NUL byte for boundary alignment.
            if buf.last().copied() != Some(0) {
                buf.extend_from_slice(&[0, 0]);
            }
            let off = buf.len() as u32;
            for u in s.encode_utf16() {
                buf.extend_from_slice(&u.to_le_bytes());
            }
            buf.extend_from_slice(&0u16.to_le_bytes());
            rdata + off
        };

        // Allocate strings for Style 1 (60 packed table fields: 10 tables x 6 rows).
        let mut table_rows: Vec<(u32, u32, u32)> = Vec::new();
        for t in 0..10u32 {
            for r in 0..6u32 {
                let name = format!("tbl_{t:02}_f{r:02}");
                let offset = r * 8;
                let str_rva = if t >= 8 {
                    push_utf16(&mut rdata_bytes, &name)
                } else {
                    push_ascii(&mut rdata_bytes, &name)
                };
                expected.insert(name, offset);
                table_rows.push((str_rva, offset, 4));
            }
        }

        // Allocate strings and descriptors for Style 2 (40 call-site bindings).
        let mut hashed_setter_names: Vec<(String, u32)> = Vec::new();
        for i in 0..20u32 {
            let name = format!("hash_set_{i:02}");
            let offset = 0x10 + i * 4;
            extra_vocab.push(name.clone());
            expected.insert(name.clone(), offset);
            hashed_setter_names.push((name, offset));
        }
        let mut utf16_getter_specs: Vec<(u32, u32)> = Vec::new();
        for i in 0..10u32 {
            let name = format!("wide_get_{i:02}");
            let offset = 0x80 + i * 4;
            let rva = push_utf16(&mut rdata_bytes, &name);
            expected.insert(name, offset);
            utf16_getter_specs.push((rva, offset));
        }
        let mut mptr_specs: Vec<(u32, u32)> = Vec::new();
        while !rdata_bytes.len().is_multiple_of(8) {
            rdata_bytes.push(0);
        }
        for i in 0..10u32 {
            let name = format!("mptr_prop_{i:02}");
            let offset = 0x100 + i * 8;
            let name_rva = push_ascii(&mut rdata_bytes, &name);
            while !rdata_bytes.len().is_multiple_of(8) {
                rdata_bytes.push(0);
            }
            let desc_rva = rdata + rdata_bytes.len() as u32;
            rdata_bytes.extend_from_slice(&offset.to_le_bytes());
            rdata_bytes.extend_from_slice(&0u32.to_le_bytes());
            expected.insert(name, offset);
            mptr_specs.push((name_rva, desc_rva));
        }

        // Allocate strings for Style 3 (20 builder-chain offset bindings across 4 classes).
        let mut builder_specs: Vec<(u32, Vec<(u32, u32)>)> = Vec::new();
        for c in 0..4u32 {
            let owner_rva = push_ascii(&mut rdata_bytes, &format!("BuilderCls{c}"));
            let mut members = Vec::new();
            for m in 0..5u32 {
                let name = format!("bld_{c}_{m:02}");
                let offset = 0x200 + m * 12;
                let name_rva = push_ascii(&mut rdata_bytes, &name);
                expected.insert(name, offset);
                members.push((name_rva, offset));
            }
            builder_specs.push((owner_rva, members));
        }

        // Write ALL 10 static tables contiguously back-to-back with ZERO gap (simulating LTCG).
        while !rdata_bytes.len().is_multiple_of(8) {
            rdata_bytes.push(0);
        }
        for (str_rva, offset, size) in table_rows {
            rdata_bytes.extend_from_slice(&(base + u64::from(str_rva)).to_le_bytes());
            rdata_bytes.extend_from_slice(&offset.to_le_bytes());
            rdata_bytes.extend_from_slice(&size.to_le_bytes());
        }
        // Trailing zero sentinel after packed tables.
        rdata_bytes.extend_from_slice(&[0u8; 16]);

        // Build `.text`:
        let mut code: Vec<u8> = Vec::new();
        let mut pdata_entries: Vec<(u32, u32)> = Vec::new();

        // Dummy registrar/builder/initterm stubs (each `ret` + padding).
        let stub = |code: &mut Vec<u8>, pdata: &mut Vec<(u32, u32)>| -> u32 {
            let s = text + code.len() as u32;
            code.push(0xC3);
            let e = text + code.len() as u32;
            pdata.push((s, e));
            while !code.len().is_multiple_of(4) {
                code.push(0xCC);
            }
            s
        };
        let reg_hash_setter = stub(&mut code, &mut pdata_entries);
        let reg_wide_getter = stub(&mut code, &mut pdata_entries);
        let reg_mptr = stub(&mut code, &mut pdata_entries);
        let bld_begin = stub(&mut code, &mut pdata_entries);
        let bld_field = stub(&mut code, &mut pdata_entries);
        let initterm_fn = stub(&mut code, &mut pdata_entries);

        // Emit 20 setters and 10 getters.
        let mut setter_rvas = Vec::new();
        for (_, offset) in &hashed_setter_names {
            let s = text + emit_setter(&mut code, *offset);
            let e = text + code.len() as u32;
            pdata_entries.push((s, e));
            setter_rvas.push(s);
        }
        let mut getter_rvas = Vec::new();
        for (_, offset) in &utf16_getter_specs {
            let s = text + emit_getter(&mut code, *offset);
            let e = text + code.len() as u32;
            pdata_entries.push((s, e));
            getter_rvas.push(s);
        }

        // Emit caller function performing all 40 Style-2 registration calls.
        let call_driver_start = text + code.len() as u32;
        for ((name, _), &setter_rva) in hashed_setter_names.iter().zip(&setter_rvas) {
            let h = Algorithm::Fnv1a64.hash(name);
            emit_mov_r64_imm64(&mut code, 1, h); // rcx = fnv1a64(name)
            emit_lea_rip(&mut code, text, 2, setter_rva); // rdx = &setter
            emit_call_rel32(&mut code, text, reg_hash_setter);
        }
        for ((name_rva, _), &getter_rva) in utf16_getter_specs.iter().zip(&getter_rvas) {
            emit_lea_rip(&mut code, text, 1, *name_rva); // rcx = L"wide_get_.."
            emit_lea_rip(&mut code, text, 2, getter_rva); // rdx = &getter
            emit_call_rel32(&mut code, text, reg_wide_getter);
        }
        for (name_rva, desc_rva) in &mptr_specs {
            emit_lea_rip(&mut code, text, 1, *name_rva); // rcx = "mptr_prop_.."
            emit_lea_rip(&mut code, text, 2, *desc_rva); // rdx = &member_ptr_desc
            emit_call_rel32(&mut code, text, reg_mptr);
        }
        code.push(0xC3);
        pdata_entries.push((call_driver_start, text + code.len() as u32));

        // Emit Style-3 `_initterm` initializers for builder chains.
        let mut init_rvas = Vec::new();
        for (owner_rva, members) in &builder_specs {
            let init_start = text + code.len() as u32;
            emit_lea_rip(&mut code, text, 1, *owner_rva); // rcx = "BuilderClsN"
            emit_call_rel32(&mut code, text, bld_begin);
            for (name_rva, offset) in members {
                // mov rcx, rax (chain previous builder result)
                code.extend_from_slice(&[0x48, 0x89, 0xC1]);
                emit_lea_rip(&mut code, text, 2, *name_rva); // rdx = field name
                emit_mov_r32_imm32(&mut code, 8, *offset); // r8d = offset
                emit_call_rel32(&mut code, text, bld_field);
            }
            code.push(0xC3);
            pdata_entries.push((init_start, text + code.len() as u32));
            init_rvas.push(init_start);
        }

        // Write `.CRT$XCU` table in `.rdata` and emit CRT startup calling `_initterm(first, last)`.
        while !rdata_bytes.len().is_multiple_of(8) {
            rdata_bytes.push(0);
        }
        let crt_first = rdata + rdata_bytes.len() as u32;
        for init_rva in &init_rvas {
            rdata_bytes.extend_from_slice(&(base + u64::from(*init_rva)).to_le_bytes());
        }
        let crt_last = rdata + rdata_bytes.len() as u32;
        rdata_bytes.extend_from_slice(&[0u8; 8]);

        let crt_start = text + code.len() as u32;
        emit_lea_rip(&mut code, text, 1, crt_first);
        emit_lea_rip(&mut code, text, 2, crt_last);
        emit_call_rel32(&mut code, text, initterm_fn);
        code.push(0xC3);
        pdata_entries.push((crt_start, text + code.len() as u32));

        let mut pdata = Vec::new();
        let unwind_rva = pdata_rva + (pdata_entries.len() as u32) * 12;
        for (s, e) in &pdata_entries {
            pdata.extend_from_slice(&s.to_le_bytes());
            pdata.extend_from_slice(&e.to_le_bytes());
            pdata.extend_from_slice(&unwind_rva.to_le_bytes());
        }
        let pdata_len = pdata.len() as u32;
        pdata.extend_from_slice(&[1, 0, 0, 0]);

        let bytes = PeBuilder::new()
            .section(".text", SCN_CODE, code)
            .section(".rdata", SCN_RDATA, rdata_bytes)
            .section(".pdata", SCN_RDATA, pdata)
            .data_directory(3, pdata_rva, pdata_len)
            .build_file();
        let img = PeImage::from_file_bytes(&bytes).unwrap();

        let report = scan_reflection_with_vocabulary(
            &img,
            &"a".repeat(64),
            &extra_vocab,
            &[Algorithm::Fnv1a64],
        );

        let mut recovered: BTreeMap<String, (u32, Option<String>, Option<String>)> =
            BTreeMap::new();
        for cluster in &report.clusters {
            for entry in &cluster.entries {
                recovered.insert(
                    entry.field_name.clone(),
                    (
                        entry.offset,
                        entry.key_kind.clone(),
                        entry.target_kind.clone(),
                    ),
                );
            }
        }

        let correct = expected
            .iter()
            .filter(|(name, &off)| recovered.get(*name).is_some_and(|(got, _, _)| *got == off))
            .count();
        assert_eq!(expected.len(), 120);
        assert!(
            correct * 100 >= expected.len() * 95,
            "expected >= 95% of 120 bindings recovered with exact offsets, got {correct}/120 (clusters={})",
            report.clusters.len()
        );
        // Verify each new key_kind and target_kind was properly populated.
        assert_eq!(
            recovered
                .get("tbl_08_f00")
                .map(|(_, k, t)| (k.as_deref(), t.as_deref())),
            Some((Some("utf16"), Some("offset")))
        );
        assert_eq!(
            recovered
                .get("hash_set_00")
                .map(|(_, k, t)| (k.as_deref(), t.as_deref())),
            Some((Some("hash"), Some("setter")))
        );
        assert_eq!(
            recovered
                .get("wide_get_00")
                .map(|(_, k, t)| (k.as_deref(), t.as_deref())),
            Some((Some("utf16"), Some("getter")))
        );
        assert_eq!(
            recovered
                .get("mptr_prop_00")
                .map(|(_, k, t)| (k.as_deref(), t.as_deref())),
            Some((Some("ascii"), Some("member_ptr")))
        );
        assert_eq!(
            recovered
                .get("bld_0_00")
                .map(|(_, k, t)| (k.as_deref(), t.as_deref())),
            Some((Some("ascii"), Some("offset")))
        );
    }
}
