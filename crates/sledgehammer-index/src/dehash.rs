//! Turning hashed registry names back into names, from the game's own words.
//!
//! Engines register functions by a hash of their name, but the same names (or their
//! parts) often sit elsewhere in the image: format strings, asset paths, class names.
//! [`dehash`] builds a vocabulary from the catalog (strings and RTTI class names, split
//! into words and recombined in the usual naming styles), hashes it with the common
//! algorithms, and matches the results against the hashed registry entries.
//!
//! The registry heuristic requires [`MIN_CONFIRMING`] distinct unambiguous
//! hits per algorithm. This is a candidate filter, not independent proof.
//! [`hash_candidates`] also exposes the alternatives that did not pass.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use iced_x86::OpKind;
use serde::{Deserialize, Serialize};
use sledgehammer_scan::pe::PeImage;

use crate::catalog::{Catalog, EntryName};
use crate::discover::{all_data_strings, lea_refs_to};
use crate::observations::{schema_version, Observations, SCHEMA_MAJOR, SCHEMA_MINOR};

/// Domain-scoped comparisons with external records.
pub mod external;

/// Matches an algorithm needs in one registry before its matches are used.
pub const MIN_CONFIRMING: usize = 3;
/// Maximum vocabulary size, with observed spellings considered before generated ones.
pub const MAX_VOCABULARY: usize = 2_000_000;

/// A hash algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Algorithm {
    /// Jenkins one-at-a-time on the lowercased name (RAGE's `atHashString`).
    Joaat,
    /// FNV-1a, 32 bits.
    Fnv1a32,
    /// FNV-1a, 64 bits.
    Fnv1a64,
    /// FNV-1a, 32 bits, lowercased.
    Fnv1a32Lower,
    /// FNV-1a, 64 bits, lowercased.
    Fnv1a64Lower,
    /// CRC-32 (IEEE).
    Crc32,
    /// CRC-32 (IEEE), lowercased.
    Crc32Lower,
    /// XXH3, 64 bits (seed 0).
    Xxh3_64,
    /// XXH3, 64 bits (seed 0), lowercased.
    Xxh3_64Lower,
}

impl Algorithm {
    /// Every algorithm tried.
    pub const ALL: [Self; 9] = [
        Self::Joaat,
        Self::Fnv1a32,
        Self::Fnv1a64,
        Self::Fnv1a32Lower,
        Self::Fnv1a64Lower,
        Self::Crc32,
        Self::Crc32Lower,
        Self::Xxh3_64,
        Self::Xxh3_64Lower,
    ];

    /// The hash of `name`.
    #[must_use]
    pub fn hash(self, name: &str) -> u64 {
        match self {
            Self::Joaat => u64::from(joaat(name)),
            Self::Fnv1a32 => u64::from(fnv1a32(name.bytes())),
            Self::Fnv1a64 => fnv1a64(name.bytes()),
            Self::Fnv1a32Lower => u64::from(fnv1a32(name.bytes().map(|b| b.to_ascii_lowercase()))),
            Self::Fnv1a64Lower => fnv1a64(name.bytes().map(|b| b.to_ascii_lowercase())),
            Self::Crc32 => u64::from(crc32(name.bytes())),
            Self::Crc32Lower => u64::from(crc32(name.bytes().map(|b| b.to_ascii_lowercase()))),
            Self::Xxh3_64 => xxh3_64(name.as_bytes()),
            Self::Xxh3_64Lower => xxh3_64(name.to_ascii_lowercase().as_bytes()),
        }
    }

    /// `true` for algorithms with 32-bit output.
    #[must_use]
    pub const fn is_32(self) -> bool {
        !matches!(
            self,
            Self::Fnv1a64 | Self::Fnv1a64Lower | Self::Xxh3_64 | Self::Xxh3_64Lower
        )
    }

    /// Maps an engine pack's declared [`crate::engine_pack::pack::HashAlgorithm`] onto a built-in
    /// dehasher algorithm, returning `None` for custom or unsupported bit-widths.
    #[must_use]
    pub fn from_pack_hash(h: &crate::engine_pack::pack::HashAlgorithm) -> Option<Self> {
        match (h.family.as_str(), h.bits, h.lowercase) {
            ("joaat", 32, true) => Some(Self::Joaat),
            ("fnv1a", 32, false) => Some(Self::Fnv1a32),
            ("fnv1a", 32, true) => Some(Self::Fnv1a32Lower),
            ("fnv1a", 64, false) => Some(Self::Fnv1a64),
            ("fnv1a", 64, true) => Some(Self::Fnv1a64Lower),
            ("crc32", 32, false) => Some(Self::Crc32),
            ("crc32", 32, true) => Some(Self::Crc32Lower),
            ("xxh3", 64, false) => Some(Self::Xxh3_64),
            ("xxh3", 64, true) => Some(Self::Xxh3_64Lower),
            _ => None,
        }
    }
}

/// Deduplicated built-in dehasher algorithms declared by an engine pack (empty if none match).
#[must_use]
pub fn pack_algorithms(pack: &crate::engine_pack::Pack) -> Vec<Algorithm> {
    let mut out = Vec::new();
    for hash in &pack.hashes {
        if let Some(alg) = Algorithm::from_pack_hash(hash) {
            if !out.contains(&alg) {
                out.push(alg);
            }
        }
    }
    out
}

/// Jenkins one-at-a-time, lowercased, as RAGE hashes names.
#[must_use]
pub fn joaat(name: &str) -> u32 {
    let mut h: u32 = 0;
    for b in name.bytes() {
        h = h.wrapping_add(u32::from(b.to_ascii_lowercase()));
        h = h.wrapping_add(h << 10);
        h ^= h >> 6;
    }
    h = h.wrapping_add(h << 3);
    h ^= h >> 11;
    h.wrapping_add(h << 15)
}

/// FNV-1a, 32 bits.
#[must_use]
pub fn fnv1a32(bytes: impl Iterator<Item = u8>) -> u32 {
    bytes.fold(0x811c_9dc5, |h, b| {
        (h ^ u32::from(b)).wrapping_mul(0x0100_0193)
    })
}

/// FNV-1a, 64 bits.
#[must_use]
pub fn fnv1a64(bytes: impl Iterator<Item = u8>) -> u64 {
    bytes.fold(0xcbf2_9ce4_8422_2325, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
    })
}

/// CRC-32 (IEEE 802.3, reflected, as zlib computes it).
#[must_use]
pub fn crc32(bytes: impl Iterator<Item = u8>) -> u32 {
    let mut c = 0xFFFF_FFFFu32;
    for b in bytes {
        c ^= u32::from(b);
        for _ in 0..8 {
            c = if c & 1 != 0 {
                (c >> 1) ^ 0xEDB8_8320
            } else {
                c >> 1
            };
        }
    }
    !c
}

/// XXH3, 64-bit output with default seed `0`.
#[must_use]
pub fn xxh3_64(bytes: &[u8]) -> u64 {
    xxhash_rust::xxh3::xxh3_64(bytes)
}

/// Splits an identifier or a phrase into words: at non-alphanumerics, at lower-to-upper
/// case changes and before the last capital of a run of capitals (`HTTPServer` →
/// `HTTP`, `Server`).
#[must_use]
pub fn words(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let chars: Vec<char> = text.chars().collect();
    for (i, &c) in chars.iter().enumerate() {
        if !c.is_ascii_alphanumeric() {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            continue;
        }
        let prev = i.checked_sub(1).map(|j| chars[j]);
        let next = chars.get(i + 1).copied();
        let boundary = c.is_ascii_uppercase()
            && prev.is_some_and(|p| {
                p.is_ascii_lowercase()
                    || (p.is_ascii_uppercase() && next.is_some_and(|n| n.is_ascii_lowercase()))
            });
        if boundary && !cur.is_empty() {
            out.push(std::mem::take(&mut cur));
        }
        cur.push(c);
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn capitalize(w: &str) -> String {
    let lower = w.to_ascii_lowercase();
    let mut c = lower.chars();
    c.next()
        .map(|f| f.to_ascii_uppercase().to_string() + c.as_str())
        .unwrap_or_default()
}

/// The vocabulary: each source text as is, each identifier-like piece of it, and its
/// word runs (one to three words) joined as `snake_case`, `SCREAMING_SNAKE`,
/// `PascalCase` and `camelCase`, with and without the usual verb prefixes.
#[must_use]
pub fn vocabulary(catalog: &Catalog) -> Vec<String> {
    build_vocabulary(catalog, &[]).0
}

/// Like [`vocabulary`], additionally seeding local `extra_words` (for example names
/// extracted from a private `sledgehammer.observations/1` exchange file via
/// [`words_from_observations`]).
///
/// Extra words remain strictly local to the in-memory vocabulary search and are never
/// persisted into published address tables.
#[must_use]
pub fn vocabulary_with_extra(catalog: &Catalog, extra_words: &[String]) -> Vec<String> {
    build_vocabulary(catalog, extra_words).0
}

fn build_vocabulary(catalog: &Catalog, extra_words: &[String]) -> (Vec<String>, usize) {
    let mut seen: HashSet<String> = HashSet::new();
    let mut out = Vec::new();
    let mut push = |s: String, out: &mut Vec<String>| {
        if !s.is_empty() && s.len() <= 128 && out.len() < MAX_VOCABULARY && seen.insert(s.clone()) {
            out.push(s);
        }
    };
    let mut sources: Vec<&str> = catalog.strings.iter().map(|s| s.text.as_str()).collect();
    let class_names: Vec<String> = catalog
        .classes
        .iter()
        .flat_map(|c| c.name.split("::").map(str::to_owned).collect::<Vec<_>>())
        .collect();
    sources.extend(class_names.iter().map(String::as_str));
    sources.extend(extra_words.iter().map(String::as_str));
    const PREFIXES: [&str; 7] = ["get", "set", "is", "has", "on", "can", "should"];
    // Words as the game spells them come first, so that a case-insensitive hash
    // (joaat) whose name matches both `set_x` (in the text) and `SET_X` (made up) gets
    // the spelling the game uses when both normalize to the same key.
    for text in &sources {
        push((*text).to_owned(), &mut out);
        for piece in text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
            if piece.len() >= 3 {
                push(piece.to_owned(), &mut out);
            }
        }
    }
    let observed = out.len();
    for text in sources {
        let ws = words(text);
        for n in 1..=3usize {
            for run in ws.windows(n) {
                let lower: Vec<String> = run.iter().map(|w| w.to_ascii_lowercase()).collect();
                let snake = lower.join("_");
                let pascal: String = run.iter().map(|w| capitalize(w)).collect();
                push(snake.to_ascii_uppercase(), &mut out);
                push(snake.clone(), &mut out);
                push(pascal.clone(), &mut out);
                let mut camel = lower[0].clone();
                camel.extend(run[1..].iter().map(|w| capitalize(w)));
                push(camel, &mut out);
                if n <= 2 {
                    for p in PREFIXES {
                        push(
                            format!("{}_{snake}", p.to_ascii_uppercase()).to_ascii_uppercase(),
                            &mut out,
                        );
                        push(format!("{}{pascal}", capitalize(p)), &mut out);
                        push(format!("{p}_{snake}"), &mut out);
                    }
                }
            }
        }
    }
    (out, observed)
}

/// One candidate name supported by the registry heuristic.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Dehashed {
    /// Index of the registry in [`Catalog::registries`].
    pub registry: usize,
    /// The hash.
    pub hash: u64,
    /// The name that hashes to it.
    pub name: String,
    /// With which algorithm.
    pub algorithm: Algorithm,
    /// True if only vocabulary expansion supplied this spelling.
    pub generated: bool,
}

/// One normalized input to an algorithm. Distinct inputs can collide even
/// when the algorithm is well supported elsewhere in the same registry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Spelling {
    /// Exact bytes hashed, after this algorithm's case normalization.
    pub normalized: String,
    /// Spellings from image text, tokens or RTTI.
    pub observed: BTreeSet<String>,
    /// Other spellings produced by vocabulary expansion.
    pub generated: BTreeSet<String>,
}

/// Local diagnostic for a registry key. Includes ambiguous and weak matches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HashCandidates {
    /// Index into the catalog's registries.
    pub registry: usize,
    /// Hash function including its normalization and output width.
    pub algorithm: Algorithm,
    /// Numeric registry key.
    pub hash: u64,
    /// All normalized alternatives in deterministic order.
    pub alternatives: Vec<Spelling>,
    /// Distinct unambiguous matches for this registry and algorithm.
    pub support: usize,
}

impl Algorithm {
    fn normalize(self, name: &str) -> String {
        match self {
            Self::Joaat
            | Self::Crc32Lower
            | Self::Fnv1a32Lower
            | Self::Fnv1a64Lower
            | Self::Xxh3_64Lower => name.to_ascii_lowercase(),
            _ => name.to_owned(),
        }
    }
}

/// Retain all matching inputs, including collisions. A hash repeated in
/// different registries never supplies extra support within either one.
#[must_use]
pub fn hash_candidates(catalog: &Catalog) -> Vec<HashCandidates> {
    hash_candidates_with_extra(catalog, &Algorithm::ALL, &[])
}

/// Like [`hash_candidates`], restricted to `algorithms` (falls back to [`Algorithm::ALL`] if empty).
#[must_use]
pub fn hash_candidates_with_algorithms(
    catalog: &Catalog,
    algorithms: &[Algorithm],
) -> Vec<HashCandidates> {
    hash_candidates_with_extra(catalog, algorithms, &[])
}

/// Like [`hash_candidates_with_algorithms`], also searching local `extra_words`.
#[must_use]
pub fn hash_candidates_with_extra(
    catalog: &Catalog,
    algorithms: &[Algorithm],
    extra_words: &[String],
) -> Vec<HashCandidates> {
    let active = if algorithms.is_empty() {
        &Algorithm::ALL[..]
    } else {
        algorithms
    };
    let mut wanted = HashMap::<u64, BTreeSet<usize>>::new();
    for (index, registry) in catalog.registries.iter().enumerate() {
        for entry in registry.unambiguous_entries() {
            if let EntryName::Hash(hash) = entry.name {
                wanted.entry(hash).or_default().insert(index);
            }
        }
    }
    if wanted.is_empty() {
        return Vec::new();
    }
    let (vocab, observed) = build_vocabulary(catalog, extra_words);
    let mut found = BTreeMap::<(Algorithm, u64), BTreeMap<String, Spelling>>::new();
    for (index, word) in vocab.into_iter().enumerate() {
        for &algorithm in active {
            let hash = algorithm.hash(&word);
            if !wanted.contains_key(&hash) {
                continue;
            }
            let normalized = algorithm.normalize(&word);
            let spelling = found
                .entry((algorithm, hash))
                .or_default()
                .entry(normalized.clone())
                .or_insert_with(|| Spelling {
                    normalized,
                    observed: BTreeSet::new(),
                    generated: BTreeSet::new(),
                });
            if index < observed {
                spelling.observed.insert(word.clone());
            } else {
                spelling.generated.insert(word.clone());
            }
        }
    }
    let mut groups = BTreeMap::<(usize, Algorithm), Vec<HashCandidates>>::new();
    for ((algorithm, hash), alternatives) in found {
        for &registry in &wanted[&hash] {
            groups
                .entry((registry, algorithm))
                .or_default()
                .push(HashCandidates {
                    registry,
                    algorithm,
                    hash,
                    alternatives: alternatives.values().cloned().collect(),
                    support: 0,
                });
        }
    }
    let mut out = Vec::new();
    for mut group in groups.into_values() {
        let support = group.iter().filter(|c| c.alternatives.len() == 1).count();
        for c in &mut group {
            c.support = support;
        }
        out.extend(group);
    }
    out
}

/// Offer a label only if all supported algorithms agree on the spelling
/// after their own normalization. Collisions never count toward support.
#[must_use]
pub fn dehash(catalog: &Catalog) -> Vec<Dehashed> {
    dehash_with_algorithms(catalog, &Algorithm::ALL)
}

/// Like [`dehash`], restricted to `algorithms` (for example from [`pack_algorithms`]).
#[must_use]
pub fn dehash_with_algorithms(catalog: &Catalog, algorithms: &[Algorithm]) -> Vec<Dehashed> {
    dehash_with_extra(catalog, algorithms, &[])
}

/// Like [`dehash_with_algorithms`], also incorporating local `extra_words` (such as
/// vocabulary extracted from private game-data observations).
#[must_use]
pub fn dehash_with_extra(
    catalog: &Catalog,
    algorithms: &[Algorithm],
    extra_words: &[String],
) -> Vec<Dehashed> {
    let candidates = hash_candidates_with_extra(catalog, algorithms, extra_words);
    let mut groups = BTreeMap::<(usize, u64), Vec<&HashCandidates>>::new();
    for candidate in &candidates {
        if candidate.support >= MIN_CONFIRMING {
            groups
                .entry((candidate.registry, candidate.hash))
                .or_default()
                .push(candidate);
        }
    }
    let mut out = Vec::new();
    for ((registry, hash), group) in groups {
        if group.iter().any(|c| c.alternatives.len() != 1) {
            continue;
        }
        let names = group.iter().map(|c| &c.alternatives[0]);
        let name = names
            .clone()
            .flat_map(|s| &s.observed)
            .min()
            .or_else(|| names.flat_map(|s| &s.generated).min());
        if let Some(name) = name {
            if group
                .iter()
                .all(|c| c.algorithm.normalize(name) == c.alternatives[0].normalized)
            {
                out.push(Dehashed {
                    registry,
                    hash,
                    name: name.clone(),
                    generated: !group[0].alternatives[0].observed.contains(name),
                    algorithm: group[0].algorithm,
                });
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// S-05: Local observations vocabulary & 3-way vocabulary search in PE images
// ---------------------------------------------------------------------------

fn is_hex_digest_or_addr(s: &str) -> bool {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return true;
    }
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        if !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return true;
        }
    }
    // 64-char SHA-256 digest or `<sha256>+0xRVA`.
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return true;
    }
    if let Some((prefix, rest)) = trimmed.split_once("+0x") {
        if prefix.len() == 64
            && prefix.bytes().all(|b| b.is_ascii_hexdigit())
            && !rest.is_empty()
            && rest.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return true;
        }
    }
    false
}

fn push_observation_term(out: &mut BTreeSet<String>, raw: &str) {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 128 || is_hex_digest_or_addr(trimmed) {
        return;
    }
    out.insert(trimmed.to_owned());
    // Also retain identifier-like components from compound keys like `table.column` or `owner::field`.
    for piece in trimmed.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
        if piece.len() >= 2
            && piece.len() <= 128
            && !is_hex_digest_or_addr(piece)
            && piece.bytes().any(|b| b.is_ascii_alphabetic())
        {
            out.insert(piece.to_owned());
        }
    }
}

/// Extracts local vocabulary words from a validated [`Observations`] exchange filtered by
/// `predicates` (when `predicates` is empty, every record is included).
///
/// The returned words stay strictly on the developer's machine and are only used to locate
/// candidate functions or bindings in the local executable.
#[must_use]
pub fn words_from_observations(observations: &Observations, predicates: &[&str]) -> Vec<String> {
    let mut out = BTreeSet::new();
    for rec in observations.records() {
        if !predicates.is_empty() && !predicates.iter().any(|&p| p == rec.predicate) {
            continue;
        }
        push_observation_term(&mut out, &rec.subject);
        push_observation_term(&mut out, &rec.object);
    }
    out.into_iter().collect()
}

#[derive(Deserialize)]
struct RawObservationsDoc {
    schema: String,
    #[serde(default)]
    records: Vec<RawObservationRecord>,
}

#[derive(Deserialize)]
struct RawObservationRecord {
    subject: String,
    predicate: String,
    object: String,
}

/// Reads local vocabulary words directly from a `sledgehammer.observations/1` (or `1.1`)
/// JSON document, filtering records by `predicates` (all predicates when empty).
///
/// # Errors
/// Returns an error if the JSON is malformed or uses an unsupported schema version.
pub fn words_from_observations_json(
    json_bytes: &[u8],
    predicates: &[&str],
) -> Result<Vec<String>, String> {
    let doc: RawObservationsDoc =
        serde_json::from_slice(json_bytes).map_err(|e| format!("observations json: {e}"))?;
    let Some((major, minor)) = schema_version(&doc.schema) else {
        return Err(format!("unsupported observations schema: {}", doc.schema));
    };
    if major != SCHEMA_MAJOR || minor > SCHEMA_MINOR {
        return Err(format!("unsupported observations schema: {}", doc.schema));
    }
    let mut out = BTreeSet::new();
    for rec in &doc.records {
        if !predicates.is_empty() && !predicates.iter().any(|&p| p == rec.predicate) {
            continue;
        }
        push_observation_term(&mut out, &rec.subject);
        push_observation_term(&mut out, &rec.object);
    }
    Ok(out.into_iter().collect())
}

/// How a vocabulary word was matched inside a PE image.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VocabMatchKind {
    /// Referenced via a NUL-terminated ASCII string in a data section.
    AsciiString,
    /// Referenced via a NUL-terminated UTF-16LE string in a data section.
    Utf16String,
    /// Embedded directly as a 32-bit or 64-bit immediate hash constant in code.
    HashImmediate,
}

/// One static lead produced by [`search_vocabulary_in_image`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct VocabLead {
    /// Vocabulary word that matched.
    pub word: String,
    /// How the word appeared in the binary.
    pub kind: VocabMatchKind,
    /// Hash algorithm for [`VocabMatchKind::HashImmediate`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub algorithm: Option<Algorithm>,
    /// Matched numeric hash constant for [`VocabMatchKind::HashImmediate`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hash: Option<u64>,
    /// Enclosing primary function start RVA from `.pdata`, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub function_rva: Option<u32>,
    /// Instruction RVA referencing the string or carrying the hash immediate.
    pub site_rva: u32,
    /// Data-section string RVA for string matches.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub string_rva: Option<u32>,
}

fn plausible_hash32(v: u32) -> bool {
    v >= 0x0100_0000 && (8..=24).contains(&v.count_ones()) && v != u32::MAX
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

/// Searches `image` for every word in `words` three ways:
/// 1. NUL-terminated ASCII strings referenced by `lea reg, [rip + disp]`,
/// 2. NUL-terminated UTF-16LE strings referenced by `lea reg, [rip + disp]`, and
/// 3. 32-bit or 64-bit immediate hash constants in decoded code under `algorithms`
///    (defaults to [`Algorithm::ALL`] when empty).
///
/// Every returned [`VocabLead`] is an unverified static lead (`StaticAnchor`).
#[must_use]
pub fn search_vocabulary_in_image(
    image: &PeImage<'_>,
    words: &[String],
    algorithms: &[Algorithm],
) -> Vec<VocabLead> {
    if words.is_empty() {
        return Vec::new();
    }
    let active = if algorithms.is_empty() {
        &Algorithm::ALL[..]
    } else {
        algorithms
    };

    let unique_words: BTreeSet<&str> = words
        .iter()
        .map(String::as_str)
        .filter(|w| !w.is_empty() && w.len() <= 128)
        .collect();
    if unique_words.is_empty() {
        return Vec::new();
    }

    let mut leads = BTreeSet::<VocabLead>::new();

    // 1 & 2: ASCII and UTF-16LE strings referenced by RIP-relative `lea`.
    let all_strings = all_data_strings(image);
    let mut matched_strings: HashMap<u32, (&str, bool)> = HashMap::new();
    let mut target_rvas: HashSet<u32> = HashSet::new();
    for (rva, text, wide) in &all_strings {
        if let Some(&word) = unique_words.get(text.as_str()) {
            matched_strings.insert(rva.0, (word, *wide));
            target_rvas.insert(rva.0);
        }
    }
    if !target_rvas.is_empty() {
        let refs = lea_refs_to(image, &target_rvas);
        for (str_rva, sites) in refs {
            if let Some(&(word, wide)) = matched_strings.get(&str_rva) {
                let kind = if wide {
                    VocabMatchKind::Utf16String
                } else {
                    VocabMatchKind::AsciiString
                };
                for site_rva in sites {
                    leads.insert(VocabLead {
                        word: word.to_owned(),
                        kind,
                        algorithm: None,
                        hash: None,
                        function_rva: image.function_start(site_rva).map(|r| r.0),
                        site_rva,
                        string_rva: Some(str_rva),
                    });
                }
            }
        }
    }

    // 3: 32-bit and 64-bit hash immediate constants in decoded instructions.
    let mut hashes64: HashMap<u64, Vec<(Algorithm, &str)>> = HashMap::new();
    let mut hashes32: HashMap<u32, Vec<(Algorithm, &str)>> = HashMap::new();
    for &word in &unique_words {
        for &alg in active {
            let h = alg.hash(word);
            if alg.is_32() {
                if let Ok(h32) = u32::try_from(h) {
                    if plausible_hash32(h32) {
                        hashes32.entry(h32).or_default().push((alg, word));
                    }
                }
            } else {
                hashes64.entry(h).or_default().push((alg, word));
            }
        }
    }

    if !hashes64.is_empty() || !hashes32.is_empty() {
        crate::decode::walk(image, |insn, owner| {
            let site_rva = insn.ip() as u32;
            let fn_rva = owner.map(|r| r.0);
            for op_idx in 0..insn.op_count() {
                match insn.op_kind(op_idx) {
                    OpKind::Immediate64 => {
                        let imm = insn.immediate64();
                        if !is_va_in_image(imm, image) {
                            if let Some(hits) = hashes64.get(&imm) {
                                for &(alg, word) in hits {
                                    leads.insert(VocabLead {
                                        word: word.to_owned(),
                                        kind: VocabMatchKind::HashImmediate,
                                        algorithm: Some(alg),
                                        hash: Some(imm),
                                        function_rva: fn_rva,
                                        site_rva,
                                        string_rva: None,
                                    });
                                }
                            }
                        }
                    }
                    OpKind::Immediate32 => {
                        let imm = insn.immediate32();
                        if let Some(hits) = hashes32.get(&imm) {
                            for &(alg, word) in hits {
                                leads.insert(VocabLead {
                                    word: word.to_owned(),
                                    kind: VocabMatchKind::HashImmediate,
                                    algorithm: Some(alg),
                                    hash: Some(u64::from(imm)),
                                    function_rva: fn_rva,
                                    site_rva,
                                    string_rva: None,
                                });
                            }
                        }
                    }
                    OpKind::Immediate32to64 => {
                        let raw = insn.immediate32to64() as u64;
                        let low32 = raw as u32;
                        if let Some(hits) = hashes32.get(&low32) {
                            for &(alg, word) in hits {
                                leads.insert(VocabLead {
                                    word: word.to_owned(),
                                    kind: VocabMatchKind::HashImmediate,
                                    algorithm: Some(alg),
                                    hash: Some(u64::from(low32)),
                                    function_rva: fn_rva,
                                    site_rva,
                                    string_rva: None,
                                });
                            }
                        }
                    }
                    _ => {}
                }
            }
        });
    }

    leads.into_iter().collect()
}

#[cfg(test)]
mod pack_hash_tests {
    use super::*;
    use crate::engine_pack::Pack;
    use sledgehammer_scan::testing::{section_rva, PeBuilder, SCN_CODE, SCN_RDATA};

    #[test]
    fn redengine4_pack_maps_to_expected_dehash_algorithms() {
        let pack = Pack::parse(include_bytes!("../../../packs/redengine4.json")).unwrap();
        let algs = pack_algorithms(&pack);
        assert_eq!(
            algs,
            vec![
                Algorithm::Fnv1a64,
                Algorithm::Fnv1a64Lower,
                Algorithm::Crc32
            ]
        );
        // Verify standard FNV-1a 64-bit vectors match REDengine CName FNV-1a.
        assert_eq!(Algorithm::Fnv1a64.hash(""), 0xcbf2_9ce4_8422_2325);
        assert_eq!(Algorithm::Fnv1a64.hash("a"), 0xaf63_dc4c_8601_ec8c);
    }

    #[test]
    fn xxh3_64_matches_official_spec_vectors() {
        // Official xxHash v0.8 XXH3_64bits(seed = 0) vectors.
        assert_eq!(Algorithm::Xxh3_64.hash(""), 0x2d06_8005_38d3_94c2);
        assert_eq!(Algorithm::Xxh3_64.hash("abc"), 0x78af_5f94_892f_3950);
        assert_eq!(
            Algorithm::Xxh3_64Lower.hash("HeroHealth"),
            Algorithm::Xxh3_64.hash("herohealth")
        );
    }

    #[test]
    fn s05_finds_utf16_and_fnv1a64_and_xxh3_leads_while_decoy_vocab_yields_none() {
        // Build a synthetic PE containing:
        //   fn_utf16 (text + 0x00): lea rax, [rip + L"HeroHealth"]; ret
        //   fn_fnv64 (text + 0x20): mov rax, fnv1a64("QuestReputation"); ret
        //   fn_xxh3  (text + 0x40): mov rdx, xxh3_64("MerchantGold"); ret
        let text = section_rva(0);
        let rdata = section_rva(1);
        let pdata_rva = section_rva(2);

        let mut rdata_bytes = Vec::new();
        // Place a preceding narrow string to also exercise narrow->wide boundary detection.
        rdata_bytes.extend_from_slice(b"hdr\0");
        let wide_off = rdata_bytes.len() as u32;
        for ch in "HeroHealth".encode_utf16() {
            rdata_bytes.extend_from_slice(&ch.to_le_bytes());
        }
        rdata_bytes.extend_from_slice(&0u16.to_le_bytes());

        let mut code = vec![0xCCu8; 0x60];

        // fn_utf16 at text + 0x00: lea rax, [rip + disp]; ret
        let disp_wide = ((rdata + wide_off) as i64 - (text + 7) as i64) as i32;
        code[0x00..0x03].copy_from_slice(&[0x48, 0x8D, 0x05]);
        code[0x03..0x07].copy_from_slice(&disp_wide.to_le_bytes());
        code[0x07] = 0xC3;

        // fn_fnv64 at text + 0x20: mov rax, imm64; ret
        let fnv_hash = Algorithm::Fnv1a64.hash("QuestReputation");
        code[0x20..0x22].copy_from_slice(&[0x48, 0xB8]);
        code[0x22..0x2A].copy_from_slice(&fnv_hash.to_le_bytes());
        code[0x2A] = 0xC3;

        // fn_xxh3 at text + 0x40: mov rdx, imm64; ret
        let xxh3_hash = Algorithm::Xxh3_64.hash("MerchantGold");
        code[0x40..0x42].copy_from_slice(&[0x48, 0xBA]);
        code[0x42..0x4A].copy_from_slice(&xxh3_hash.to_le_bytes());
        code[0x4A] = 0xC3;

        let mut pdata = Vec::new();
        let unwind_rva = pdata_rva + 3 * 12;
        for (start, end) in [
            (text, text + 0x08),
            (text + 0x20, text + 0x2B),
            (text + 0x40, text + 0x4B),
        ] {
            pdata.extend_from_slice(&start.to_le_bytes());
            pdata.extend_from_slice(&end.to_le_bytes());
            pdata.extend_from_slice(&unwind_rva.to_le_bytes());
        }
        let pdata_len = pdata.len() as u32;
        pdata.extend_from_slice(&[1, 0, 0, 0]);

        let pe_bytes = PeBuilder::new()
            .section(".text", SCN_CODE, code)
            .section(".rdata", SCN_RDATA, rdata_bytes)
            .section(".pdata", SCN_RDATA, pdata)
            .data_directory(3, pdata_rva, pdata_len)
            .build_file();
        let image = PeImage::from_file_bytes(&pe_bytes).unwrap();

        // Extract words from an observations JSON file filtered by predicate.
        let obs_json = serde_json::json!({
            "schema": "sledgehammer.observations/1",
            "fixture": false,
            "build": "a".repeat(64),
            "sources": [],
            "records": [
                {"id": "r1", "source": "s1", "subject": "HeroHealth", "predicate": "requests", "object": "QuestReputation", "scope": "game"},
                {"id": "r2", "source": "s1", "subject": "MerchantGold", "predicate": "requests", "object": "0x0001", "scope": "game"},
                {"id": "r3", "source": "s1", "subject": "IgnoredPredicateWord", "predicate": "other_pred", "object": "Nope", "scope": "game"}
            ]
        });
        let obs_words =
            words_from_observations_json(&serde_json::to_vec(&obs_json).unwrap(), &["requests"])
                .unwrap();
        assert!(obs_words.contains(&"HeroHealth".to_owned()));
        assert!(obs_words.contains(&"QuestReputation".to_owned()));
        assert!(obs_words.contains(&"MerchantGold".to_owned()));
        assert!(!obs_words.contains(&"IgnoredPredicateWord".to_owned()));

        let leads = search_vocabulary_in_image(&image, &obs_words, &[]);
        assert!(leads.iter().any(|l| {
            l.word == "HeroHealth"
                && l.kind == VocabMatchKind::Utf16String
                && l.function_rva == Some(text)
        }));
        assert!(leads.iter().any(|l| {
            l.word == "QuestReputation"
                && l.kind == VocabMatchKind::HashImmediate
                && l.algorithm == Some(Algorithm::Fnv1a64)
                && l.function_rva == Some(text + 0x20)
        }));
        assert!(leads.iter().any(|l| {
            l.word == "MerchantGold"
                && l.kind == VocabMatchKind::HashImmediate
                && l.algorithm == Some(Algorithm::Xxh3_64)
                && l.function_rva == Some(text + 0x40)
        }));

        // Decoy vocabulary of random unrelated words must yield 0 leads.
        let decoys: Vec<String> = (0..128)
            .map(|i| format!("zxq_decoy_token_{i:04}_qkv"))
            .collect();
        let decoy_leads = search_vocabulary_in_image(&image, &decoys, &[]);
        assert!(
            decoy_leads.is_empty(),
            "decoy vocabulary yielded false leads: {decoy_leads:?}"
        );
    }
}
