//! Turning hashed registry names back into names, from the game's own words.
//!
//! Engines register functions by a hash of their name, but the same names (or their
//! parts) often sit elsewhere in the image: format strings, asset paths, class names.
//! [`dehash`] builds a vocabulary from the catalog (strings and RTTI class names, split
//! into words and recombined in the usual naming styles), hashes it with the common
//! algorithms, and matches the results against the hashed registry entries.
//!
//! A match counts only when the algorithm is confirmed for that registry: at least
//! [`MIN_CONFIRMING`] of its entries match with the same algorithm. Nothing outside the
//! image is used.

use std::collections::{BTreeMap, HashMap, HashSet};

use serde::Serialize;

use crate::catalog::{Catalog, EntryName};

/// Matches an algorithm needs in one registry before its matches are used.
pub const MIN_CONFIRMING: usize = 3;
/// Most vocabulary entries generated (the rest are dropped, shortest words first kept).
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
    // the spelling the game uses: on equal length the earlier word wins.
    for text in &sources {
        push((*text).to_owned(), &mut out);
        for piece in text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
            if piece.len() >= 3 {
                push(piece.to_owned(), &mut out);
            }
        }
    }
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
    out
}

/// One recovered name.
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
}

/// Matches the vocabulary against every hashed registry. Returns the matches of each
/// registry's confirmed algorithms (see [`MIN_CONFIRMING`]); when several names give the
/// same hash, the shortest wins, then the earliest in [`vocabulary`] order (spellings
/// found in the image before made-up ones).
#[must_use]
pub fn dehash(catalog: &Catalog) -> Vec<Dehashed> {
    // Every hash the registries hold, and where.
    let mut wanted: HashMap<u64, Vec<usize>> = HashMap::new();
    for (i, r) in catalog.registries.iter().enumerate() {
        for e in r.unambiguous_entries() {
            if let EntryName::Hash(h) = e.name {
                let list = wanted.entry(h).or_default();
                if !list.contains(&i) {
                    list.push(i);
                }
            }
        }
    }
    if wanted.is_empty() {
        return Vec::new();
    }
    let vocab = vocabulary(catalog);
    // (algorithm, hash) -> shortest name.
    let mut found: HashMap<(Algorithm, u64), &str> = HashMap::new();
    for word in &vocab {
        for alg in Algorithm::ALL {
            let h = alg.hash(word);
            if wanted.contains_key(&h) {
                let slot = found.entry((alg, h)).or_insert(word.as_str());
                if word.len() < slot.len() {
                    *slot = word.as_str();
                }
            }
        }
    }
    // Confirm algorithms per registry.
    let mut per: BTreeMap<(usize, Algorithm), Vec<(u64, &str)>> = BTreeMap::new();
    for (&(alg, h), &name) in &found {
        for &reg in &wanted[&h] {
            per.entry((reg, alg)).or_default().push((h, name));
        }
    }
    let mut out = Vec::new();
    for ((registry, algorithm), mut hits) in per {
        if hits.len() < MIN_CONFIRMING {
            continue;
        }
        hits.sort_unstable();
        out.extend(hits.into_iter().map(|(hash, name)| Dehashed {
            registry,
            hash,
            name: name.to_owned(),
            algorithm,
        }));
    }
    out
}
