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

use serde::Serialize;

use crate::catalog::{Catalog, EntryName};

/// Domain-scoped comparisons with external records.
pub mod external;

/// Matches an algorithm needs in one registry before its matches are used.
pub const MIN_CONFIRMING: usize = 3;
/// Maximum vocabulary size, with observed spellings considered before generated ones.
pub const MAX_VOCABULARY: usize = 2_000_000;

/// A hash algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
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
}

impl Algorithm {
    /// Every algorithm tried.
    pub const ALL: [Self; 7] = [
        Self::Joaat,
        Self::Fnv1a32,
        Self::Fnv1a64,
        Self::Fnv1a32Lower,
        Self::Fnv1a64Lower,
        Self::Crc32,
        Self::Crc32Lower,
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
        }
    }

    /// `true` for algorithms with 32-bit output.
    #[must_use]
    pub const fn is_32(self) -> bool {
        !matches!(self, Self::Fnv1a64 | Self::Fnv1a64Lower)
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
    build_vocabulary(catalog).0
}

fn build_vocabulary(catalog: &Catalog) -> (Vec<String>, usize) {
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
            Self::Joaat | Self::Crc32Lower | Self::Fnv1a32Lower | Self::Fnv1a64Lower => {
                name.to_ascii_lowercase()
            }
            _ => name.to_owned(),
        }
    }
}

/// Retain all matching inputs, including collisions. A hash repeated in
/// different registries never supplies extra support within either one.
#[must_use]
pub fn hash_candidates(catalog: &Catalog) -> Vec<HashCandidates> {
    hash_candidates_with_algorithms(catalog, &Algorithm::ALL)
}

/// Like [`hash_candidates`], restricted to `algorithms` (falls back to [`Algorithm::ALL`] if empty).
#[must_use]
pub fn hash_candidates_with_algorithms(
    catalog: &Catalog,
    algorithms: &[Algorithm],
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
    let (vocab, observed) = build_vocabulary(catalog);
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
    let candidates = hash_candidates_with_algorithms(catalog, algorithms);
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

#[cfg(test)]
mod pack_hash_tests {
    use super::*;
    use crate::engine_pack::Pack;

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
}
