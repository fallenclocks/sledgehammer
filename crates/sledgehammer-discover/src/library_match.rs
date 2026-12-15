//! Library subtraction (E12): name the functions of a public library that a game
//! links in, by matching our own build of that library against the game.
//!
//! Games link in compression, scripting, physics and runtime libraries, and their
//! functions crowd the investigation queue. When we can build the same library
//! ourselves, with the same toolset generation, our build's linker map names its
//! functions, and [`crate::match_builds::match_builds`] pairs them with the game's.
//!
//! [`subtract`] keeps only what the matcher is sure of:
//!
//! 1. Exact passes only (`exact_*` reasons). Call-graph wave matches are left out,
//!    because about 4% of them were wrong on the generated fixture.
//! 2. One contiguous block of the game: a library stays together when it is linked,
//!    so the matched game RVAs are split wherever two neighbours are more than
//!    [`SubtractOptions::max_gap`] apart, and only the largest block is kept. A tie
//!    between blocks, or a block smaller than [`SubtractOptions::min_block`], names
//!    nothing.
//! 3. A reference RVA that carries two different names (identical-code folding in
//!    our build) names nothing.
//!
//! The names come from our own build of open-source code, so they are ours to
//! publish. They enter a name book at [`Evidence::ArchiveMatched`] as
//! `library::name`.

use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Serialize};

use crate::match_builds::{MatchReason, MatchReport};
use crate::naming::{Evidence, NameRecord};

/// Schema of the reference names file.
pub const LIBRARY_NAMES_SCHEMA: &str = "sledgehammer.library-names/1";
/// Schema of [`LibraryMatchReport`].
pub const LIBRARY_MATCH_SCHEMA: &str = "sledgehammer.library-match/1";

/// Names of the functions in our own build of a library, from its linker map.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LibraryNames {
    /// [`LIBRARY_NAMES_SCHEMA`].
    pub schema: String,
    /// Short name of the library, for example `zlib`. Becomes the name prefix.
    pub library: String,
    /// Version of the library that was built.
    pub version: String,
    /// Lowercase SHA-256 of our build that the RVAs refer to.
    pub build: String,
    /// One row per named function of the library in our build.
    pub functions: Vec<LibraryName>,
}

/// One named function of our build.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LibraryName {
    /// Function start RVA in our build.
    pub rva: u32,
    /// The function's name, as the library's source spells it.
    pub name: String,
}

impl LibraryNames {
    /// Parses and checks a names file.
    ///
    /// # Errors
    /// Wrong schema, a library name that is not a plain identifier, or an empty name.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, String> {
        let names: Self =
            serde_json::from_slice(bytes).map_err(|e| format!("invalid library names: {e}"))?;
        if names.schema != LIBRARY_NAMES_SCHEMA {
            return Err(format!(
                "unsupported library names schema '{}', expected '{LIBRARY_NAMES_SCHEMA}'",
                names.schema
            ));
        }
        let ident = |s: &str| {
            !s.is_empty()
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
        };
        if !ident(&names.library) {
            return Err(format!(
                "library name '{}' is not a plain identifier",
                names.library
            ));
        }
        if let Some(bad) = names.functions.iter().find(|f| f.name.trim().is_empty()) {
            return Err(format!("empty function name at RVA {:#x}", bad.rva));
        }
        Ok(names)
    }
}

/// Knobs for [`subtract`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubtractOptions {
    /// Largest distance between two neighbouring matched game RVAs that still counts
    /// as one block.
    pub max_gap: u32,
    /// Fewest matched functions a block needs before it names anything.
    pub min_block: usize,
}

impl Default for SubtractOptions {
    fn default() -> Self {
        Self {
            max_gap: 0x1_0000,
            min_block: 8,
        }
    }
}

/// One game function named after a library function.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LibraryMatch {
    /// Function start RVA in the game.
    pub game_rva: u32,
    /// Function start RVA in our build.
    pub ref_rva: u32,
    /// `library::name`.
    pub name: String,
    /// The exact pass that paired them.
    pub reason: MatchReason,
}

/// The block of the game the library was found in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LibraryBlock {
    /// Lowest matched game RVA.
    pub start: u32,
    /// Highest matched game RVA.
    pub end: u32,
    /// Matched functions inside.
    pub functions: usize,
}

/// Totals.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LibraryMatchCounts {
    /// Distinct named functions of our build.
    pub library_functions: usize,
    /// Of those, ones the matcher paired by an exact pass.
    pub matched_exact: usize,
    /// Paired only by the call-graph wave or by strings alone (not exact): not named.
    pub matched_wave_only: usize,
    /// Reference RVAs with two different names: not named.
    pub folded: usize,
    /// Exact pairs outside the chosen block: not named.
    pub outside_block: usize,
    /// Game functions named.
    pub named: usize,
}

/// `sledgehammer.library-match/1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LibraryMatchReport {
    /// [`LIBRARY_MATCH_SCHEMA`].
    pub schema: String,
    /// Library name.
    pub library: String,
    /// Library version.
    pub version: String,
    /// SHA-256 of our build.
    pub ref_build: String,
    /// SHA-256 of the game.
    pub game_build: String,
    /// The block the names come from, when one was found.
    pub block: Option<LibraryBlock>,
    /// Totals.
    pub counts: LibraryMatchCounts,
    /// Named game functions, by game RVA.
    pub names: Vec<LibraryMatch>,
}

const fn is_exact(reason: MatchReason) -> bool {
    matches!(
        reason,
        MatchReason::ExactRttiSlot | MatchReason::ExactRegistry | MatchReason::ExactFingerprint
    )
}

/// Names the game's copy of a library from `matches`, a `match-builds` report with
/// our build as the old image and the game as the new one.
///
/// # Errors
/// The report's old build is not the build `names` describes.
pub fn subtract(
    names: &LibraryNames,
    matches: &MatchReport,
    opts: SubtractOptions,
) -> Result<LibraryMatchReport, String> {
    if !names.build.eq_ignore_ascii_case(&matches.old_build) {
        return Err(format!(
            "library names describe build {} but the match report's old build is {}",
            names.build, matches.old_build
        ));
    }
    let mut by_rva: BTreeMap<u32, Vec<&str>> = BTreeMap::new();
    for f in &names.functions {
        let at = by_rva.entry(f.rva).or_default();
        if !at.contains(&f.name.as_str()) {
            at.push(&f.name);
        }
    }
    let mut counts = LibraryMatchCounts {
        library_functions: by_rva.len(),
        ..LibraryMatchCounts::default()
    };
    let matched: HashMap<u32, (u32, MatchReason)> = matches
        .matches
        .iter()
        .filter_map(|m| m.new_rva.map(|n| (m.old_rva, (n, m.reason))))
        .collect();

    let mut pairs: Vec<LibraryMatch> = Vec::new();
    for (&ref_rva, at) in &by_rva {
        let Some(&(game_rva, reason)) = matched.get(&ref_rva) else {
            continue;
        };
        if !is_exact(reason) {
            counts.matched_wave_only += 1;
            continue;
        }
        counts.matched_exact += 1;
        if at.len() > 1 {
            counts.folded += 1;
            continue;
        }
        pairs.push(LibraryMatch {
            game_rva,
            ref_rva,
            name: format!("{}::{}", names.library, at[0]),
            reason,
        });
    }
    pairs.sort_by_key(|p| p.game_rva);

    // Split into blocks at large gaps; keep the single largest one.
    let mut blocks: Vec<(usize, usize)> = Vec::new();
    let mut start = 0;
    for i in 1..=pairs.len() {
        if i == pairs.len() || pairs[i].game_rva - pairs[i - 1].game_rva > opts.max_gap {
            if i > start {
                blocks.push((start, i));
            }
            start = i;
        }
    }
    let best = blocks.iter().map(|&(s, e)| e - s).max().unwrap_or(0);
    let winners: Vec<&(usize, usize)> = blocks.iter().filter(|&&(s, e)| e - s == best).collect();
    let chosen = match winners.as_slice() {
        [only] if best >= opts.min_block.max(1) => Some(**only),
        _ => None,
    };
    let (block, kept) = match chosen {
        Some((s, e)) => {
            let kept: Vec<LibraryMatch> = pairs[s..e].to_vec();
            let block = LibraryBlock {
                start: kept[0].game_rva,
                end: kept[kept.len() - 1].game_rva,
                functions: kept.len(),
            };
            (Some(block), kept)
        }
        None => (None, Vec::new()),
    };
    counts.outside_block = pairs.len() - kept.len();
    counts.named = kept.len();
    Ok(LibraryMatchReport {
        schema: LIBRARY_MATCH_SCHEMA.into(),
        library: names.library.clone(),
        version: names.version.clone(),
        ref_build: matches.old_build.clone(),
        game_build: matches.new_build.clone(),
        block,
        counts,
        names: kept,
    })
}

/// The report's names as name-book records at [`Evidence::ArchiveMatched`].
#[must_use]
pub fn records(report: &LibraryMatchReport) -> Vec<NameRecord> {
    report
        .names
        .iter()
        .map(|m| NameRecord {
            rva: sledgehammer_scan::Rva(m.game_rva),
            name: m.name.clone(),
            evidence: Evidence::ArchiveMatched,
            confidence: 0.95,
            notes: vec![format!(
                "{} {} built by us, {}",
                report.library,
                report.version,
                serde_json::to_value(m.reason)
                    .ok()
                    .and_then(|v| v.as_str().map(str::to_owned))
                    .unwrap_or_default()
            )],
            signature: None,
            alias: None,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::match_builds::{MatchCounts, MatchEntry, MATCH_REPORT_SCHEMA};

    const REF: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const GAME: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn names(rows: &[(u32, &str)]) -> LibraryNames {
        LibraryNames {
            schema: LIBRARY_NAMES_SCHEMA.into(),
            library: "zlib".into(),
            version: "1.3.1".into(),
            build: REF.into(),
            functions: rows
                .iter()
                .map(|&(rva, n)| LibraryName {
                    rva,
                    name: n.into(),
                })
                .collect(),
        }
    }

    fn report(rows: &[(u32, Option<u32>, MatchReason)]) -> MatchReport {
        MatchReport {
            schema: MATCH_REPORT_SCHEMA.into(),
            old_build: REF.into(),
            new_build: GAME.into(),
            counts: MatchCounts::default(),
            matches: rows
                .iter()
                .map(|&(old_rva, new_rva, reason)| MatchEntry {
                    old_rva,
                    new_rva,
                    old_id: None,
                    reason,
                    score: 90,
                    confidence_margin: 90,
                    leaf: false,
                })
                .collect(),
        }
    }

    fn opts(min_block: usize) -> SubtractOptions {
        SubtractOptions {
            max_gap: 0x1000,
            min_block,
        }
    }

    use MatchReason::{CallGraphWave as Wave, ExactFingerprint as Fp, UniqueStrings as Str};

    #[test]
    fn names_the_block_and_drops_strays() {
        let n = names(&[
            (0x10, "deflate"),
            (0x20, "inflate"),
            (0x30, "crc32"),
            (0x40, "adler32"),
        ]);
        let r = report(&[
            (0x10, Some(0x9000), Fp),
            (0x20, Some(0x9100), Str),
            (0x30, Some(0x9300), Fp),
            // A stray exact match far away from the rest.
            (0x40, Some(0x40_0000), Fp),
        ]);
        let out = subtract(&n, &r, opts(2)).unwrap();
        // The string-only pair is not exact, so it names nothing.
        assert_eq!(out.counts.named, 2);
        assert_eq!(out.counts.matched_wave_only, 1);
        assert_eq!(out.counts.outside_block, 1);
        assert_eq!(out.block.unwrap().start, 0x9000);
        assert_eq!(out.names[0].name, "zlib::deflate");
        assert!(out.names.iter().all(|m| m.name != "zlib::inflate"));
        let recs = records(&out);
        assert!(recs.iter().all(|r| r.evidence == Evidence::ArchiveMatched));
        assert_eq!(recs[1].rva.0, 0x9300);
    }

    #[test]
    fn wave_folded_and_unmatched_name_nothing() {
        let n = names(&[
            (0x10, "a"),
            (0x20, "b"),
            (0x20, "c"),
            (0x30, "d"),
            (0x40, "e"),
        ]);
        let r = report(&[
            (0x10, Some(0x9000), Fp),
            (0x20, Some(0x9010), Fp),
            (0x30, Some(0x9020), Wave),
            (0x40, None, MatchReason::Unmatched),
        ]);
        let out = subtract(&n, &r, opts(1)).unwrap();
        assert_eq!(out.counts.library_functions, 4);
        assert_eq!(out.counts.matched_exact, 2);
        assert_eq!(out.counts.folded, 1);
        assert_eq!(out.counts.matched_wave_only, 1);
        assert_eq!(out.names.len(), 1);
        assert_eq!(out.names[0].name, "zlib::a");
    }

    #[test]
    fn tied_or_small_blocks_fail_closed() {
        let n = names(&[(0x10, "a"), (0x20, "b"), (0x30, "c"), (0x40, "d")]);
        let r = report(&[
            (0x10, Some(0x1000), Fp),
            (0x20, Some(0x1010), Fp),
            (0x30, Some(0x80_0000), Fp),
            (0x40, Some(0x80_0010), Fp),
        ]);
        let tied = subtract(&n, &r, opts(1)).unwrap();
        assert!(tied.block.is_none());
        assert_eq!(tied.counts.named, 0);
        assert_eq!(tied.counts.outside_block, 4);
        let small = subtract(&n, &report(&[(0x10, Some(0x1000), Fp)]), opts(2)).unwrap();
        assert!(small.block.is_none());
    }

    #[test]
    fn wrong_reference_build_is_refused() {
        let mut n = names(&[(0x10, "a")]);
        n.build = GAME.into();
        assert!(subtract(&n, &report(&[]), opts(1)).is_err());
    }

    #[test]
    fn names_file_is_checked() {
        let good = serde_json::to_vec(&names(&[(0x10, "a")])).unwrap();
        assert!(LibraryNames::from_slice(&good).is_ok());
        let mut bad = names(&[(0x10, "a")]);
        bad.library = "zlib::x".into();
        assert!(LibraryNames::from_slice(&serde_json::to_vec(&bad).unwrap()).is_err());
        let mut bad = names(&[(0x10, " ")]);
        bad.schema = LIBRARY_NAMES_SCHEMA.into();
        assert!(LibraryNames::from_slice(&serde_json::to_vec(&bad).unwrap()).is_err());
    }
}
