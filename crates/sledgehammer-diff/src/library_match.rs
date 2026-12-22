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
use std::io::Read as _;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sledgehammer_scan::PeImage;

use crate::match_builds::{MatchReason, MatchReport};
use sledgehammer_index::naming::{file_sha256, Evidence, NameRecord};

/// Schema of the reference names file.
pub const LIBRARY_NAMES_SCHEMA: &str = "sledgehammer.library-names/1";
/// Schema of [`LibraryMatchReport`].
pub const LIBRARY_MATCH_SCHEMA: &str = "sledgehammer.library-match/1";
/// Schema of [`LibrarySubtractionReport`] combining all reference libraries checked in one run.
pub const LIBRARY_MATCHES_SCHEMA: &str = "sledgehammer.library-matches/1";

/// Maximum accepted size of one `*.names.json` file in a library-reference folder (16 MiB).
const MAX_NAMES_FILE_BYTES: u64 = 16 << 20;
/// Maximum accepted size of one reference `.dll` / `.exe` binary (128 MiB).
const MAX_REF_BINARY_BYTES: u64 = 128 << 20;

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

/// Pure aggregate shareable counts across all reference libraries checked in one run.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LibrarySubtractionCounts {
    /// Reference library specs checked against the game executable.
    pub references_checked: usize,
    /// Libraries that matched a contiguous exact block (`block.is_some()`).
    pub libraries_matched: usize,
    /// Distinct game functions unambiguously tagged as middleware (`ArchiveMatched`).
    pub functions_named: usize,
}

/// Combined middleware-subtraction report (`sledgehammer.library-matches/1`) across an
/// optional local reference directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LibrarySubtractionReport {
    /// [`LIBRARY_MATCHES_SCHEMA`].
    pub schema: String,
    /// Lowercase SHA-256 of the game executable.
    pub game_build: String,
    /// Deterministic SHA-256 fingerprint over the checked reference specs (zero paths).
    pub inputs_sha256: String,
    /// Shareable aggregate counts.
    pub counts: LibrarySubtractionCounts,
    /// Individual per-library subtraction reports in deterministic order.
    pub reports: Vec<LibraryMatchReport>,
}

impl LibrarySubtractionReport {
    /// Unambiguous middleware `library::name` labels keyed by game RVA.
    ///
    /// If two distinct libraries claim the same RVA with different names, that RVA is
    /// withheld (fail-closed).
    #[must_use]
    pub fn names_by_rva(&self) -> BTreeMap<u32, String> {
        let mut by_rva: BTreeMap<u32, Option<String>> = BTreeMap::new();
        for report in &self.reports {
            for hit in &report.names {
                by_rva
                    .entry(hit.game_rva)
                    .and_modify(|slot| {
                        if slot.as_deref() != Some(hit.name.as_str()) {
                            *slot = None;
                        }
                    })
                    .or_insert_with(|| Some(hit.name.clone()));
            }
        }
        by_rva
            .into_iter()
            .filter_map(|(rva, label)| label.map(|l| (rva, l)))
            .collect()
    }
}

fn read_bounded_no_symlink(root: &Path, relative: &Path, limit: u64) -> Result<Vec<u8>, String> {
    let file = sledgehammer_index::inventory::open_file(root, relative)
        .map_err(|e| format!("library-refs: cannot open '{}': {e}", relative.display()))?;
    let mut bytes = Vec::new();
    file.take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| format!("library-refs: failed reading '{}': {e}", relative.display()))?;
    if bytes.len() as u64 > limit {
        return Err(format!(
            "library-refs: '{}' exceeds {} MiB limit",
            relative.display(),
            limit / (1024 * 1024)
        ));
    }
    Ok(bytes)
}

fn is_pe_extension(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".dll") || lower.ends_with(".exe")
}

struct DiscoveredRef {
    names: LibraryNames,
    names_sha256: String,
    pe_bytes: Vec<u8>,
}

fn discover_library_refs(refs_dir: &Path) -> Result<Vec<DiscoveredRef>, String> {
    let meta = std::fs::symlink_metadata(refs_dir)
        .map_err(|e| format!("library-refs: cannot inspect '{}': {e}", refs_dir.display()))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(format!(
            "library-refs: '{}' must be a real directory (not a symlink or file)",
            refs_dir.display()
        ));
    }

    let mut top_entries: Vec<PathBuf> = std::fs::read_dir(refs_dir)
        .map_err(|e| format!("library-refs: cannot read '{}': {e}", refs_dir.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("library-refs: cannot read entry: {e}"))?
        .into_iter()
        .map(|e| e.path())
        .collect();
    top_entries.sort();

    // Collect (names_rel_path, candidate_pe_rel_paths) pairs from both flat files
    // (`<stem>.names.json` + `<stem>.dll`/`.exe`) and one-level subdirectories
    // (`<dir>/*.names.json` or `<dir>/names.json` + `<dir>/*.dll|*.exe`).
    let mut pairs: Vec<(PathBuf, Vec<PathBuf>)> = Vec::new();

    for entry_path in &top_entries {
        let entry_meta = std::fs::symlink_metadata(entry_path)
            .map_err(|e| format!("library-refs: cannot inspect entry: {e}"))?;
        if entry_meta.file_type().is_symlink() {
            return Err(format!(
                "library-refs: symlink '{}' is not permitted",
                entry_path.display()
            ));
        }
        let Some(file_name) = entry_path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if entry_meta.is_file() {
            if let Some(stem) = file_name.strip_suffix(".names.json") {
                let mut candidates = Vec::new();
                for ext in [".dll", ".exe", ".DLL", ".EXE"] {
                    let cand = PathBuf::from(format!("{stem}{ext}"));
                    if refs_dir.join(&cand).is_file() {
                        candidates.push(cand);
                    }
                }
                pairs.push((PathBuf::from(file_name), candidates));
            }
        } else if entry_meta.is_dir() {
            let mut sub_entries: Vec<PathBuf> = std::fs::read_dir(entry_path)
                .map_err(|e| format!("library-refs: cannot read subdir: {e}"))?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| format!("library-refs: cannot read subdir entry: {e}"))?
                .into_iter()
                .map(|e| e.path())
                .collect();
            sub_entries.sort();

            let mut sub_names = Vec::new();
            let mut sub_pes = Vec::new();
            for sub in sub_entries {
                let sub_meta = std::fs::symlink_metadata(&sub)
                    .map_err(|e| format!("library-refs: cannot inspect subdir entry: {e}"))?;
                if sub_meta.file_type().is_symlink() {
                    return Err(format!(
                        "library-refs: symlink '{}' is not permitted",
                        sub.display()
                    ));
                }
                if !sub_meta.is_file() {
                    continue;
                }
                let Some(sub_name) = sub.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                let rel = PathBuf::from(file_name).join(sub_name);
                if sub_name == "names.json" || sub_name.ends_with(".names.json") {
                    sub_names.push(rel);
                } else if is_pe_extension(sub_name) {
                    sub_pes.push(rel);
                }
            }
            for names_rel in sub_names {
                pairs.push((names_rel, sub_pes.clone()));
            }
        }
    }

    let mut discovered = Vec::with_capacity(pairs.len());
    for (names_rel, candidates) in pairs {
        let names_bytes = read_bounded_no_symlink(refs_dir, &names_rel, MAX_NAMES_FILE_BYTES)?;
        let names_sha256 = file_sha256(&names_bytes);
        let names = LibraryNames::from_slice(&names_bytes)
            .map_err(|e| format!("library-refs: '{}': {e}", names_rel.display()))?;

        let mut matched_pe: Option<Vec<u8>> = None;
        for cand_rel in &candidates {
            let pe_bytes = read_bounded_no_symlink(refs_dir, cand_rel, MAX_REF_BINARY_BYTES)?;
            if file_sha256(&pe_bytes).eq_ignore_ascii_case(&names.build) {
                matched_pe = Some(pe_bytes);
                break;
            }
        }
        let Some(pe_bytes) = matched_pe else {
            return Err(format!(
                "library-refs: '{}' ({}) has no matching reference PE binary with build SHA-256 {}",
                names_rel.display(),
                names.library,
                names.build
            ));
        };
        discovered.push(DiscoveredRef {
            names,
            names_sha256,
            pe_bytes,
        });
    }

    discovered.sort_by(|a, b| {
        a.names
            .library
            .cmp(&b.names.library)
            .then_with(|| a.names.version.cmp(&b.names.version))
            .then_with(|| a.names.build.cmp(&b.names.build))
    });
    Ok(discovered)
}

/// Runs upfront library subtraction against every valid `(LibraryNames, reference PE)` pair
/// inside `refs_dir`, harvesting the game image once and failing closed on malformed specs
/// or mismatched reference binaries.
///
/// An empty directory (no `*.names.json` files) succeeds cleanly with zero matches.
///
/// # Errors
/// Returns an error if `refs_dir` is missing/symlinked, contains invalid `LibraryNames`,
/// lacks a matching reference binary for a names file, or `game_sha256` is invalid.
pub fn subtract_directory(
    refs_dir: &Path,
    game: &PeImage<'_>,
    game_sha256: &str,
    opts: SubtractOptions,
) -> Result<LibrarySubtractionReport, String> {
    let refs = discover_library_refs(refs_dir)?;
    let mut manifest = Vec::new();
    for r in &refs {
        manifest.extend_from_slice(r.names_sha256.as_bytes());
        manifest.push(b':');
        manifest.extend_from_slice(r.names.build.to_ascii_lowercase().as_bytes());
        manifest.push(b'\n');
    }
    let inputs_sha256 = file_sha256(&manifest);

    if refs.is_empty() {
        return Ok(LibrarySubtractionReport {
            schema: LIBRARY_MATCHES_SCHEMA.into(),
            game_build: game_sha256.to_ascii_lowercase(),
            inputs_sha256,
            counts: LibrarySubtractionCounts::default(),
            reports: Vec::new(),
        });
    }

    let game_harvested = sledgehammer_index::address_db::harvest_image_for_db(game, game_sha256)?;
    let mut reports = Vec::with_capacity(refs.len());
    for item in refs {
        let ref_img = PeImage::from_file_bytes(&item.pe_bytes)
            .map_err(|e| format!("library-refs: invalid PE for '{}': {e}", item.names.library))?;
        let ref_harvested =
            sledgehammer_index::address_db::harvest_image_for_db(&ref_img, &item.names.build)?;
        let match_report =
            crate::match_builds::match_harvested(&ref_harvested, &game_harvested, &[]);
        let sub = subtract(&item.names, &match_report, opts)?;
        reports.push(sub);
    }

    let libraries_matched = reports.iter().filter(|r| r.block.is_some()).count();
    let mut out = LibrarySubtractionReport {
        schema: LIBRARY_MATCHES_SCHEMA.into(),
        game_build: game_sha256.to_ascii_lowercase(),
        inputs_sha256,
        counts: LibrarySubtractionCounts {
            references_checked: reports.len(),
            libraries_matched,
            functions_named: 0,
        },
        reports,
    };
    out.counts.functions_named = out.names_by_rva().len();
    Ok(out)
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

    #[test]
    fn parse_library_labels_matches_report_names_by_rva() {
        let rep_a = LibraryMatchReport {
            schema: LIBRARY_MATCH_SCHEMA.into(),
            library: "zlib".into(),
            version: "1.3".into(),
            ref_build: REF.into(),
            game_build: GAME.into(),
            block: None,
            counts: LibraryMatchCounts::default(),
            names: vec![
                LibraryMatch {
                    game_rva: 0x1000,
                    ref_rva: 0x10,
                    name: "zlib::inflate".into(),
                    reason: Fp,
                },
                LibraryMatch {
                    game_rva: 0x2000,
                    ref_rva: 0x20,
                    name: "zlib::conflict".into(),
                    reason: Fp,
                },
            ],
        };
        let rep_b = LibraryMatchReport {
            schema: LIBRARY_MATCH_SCHEMA.into(),
            library: "other".into(),
            version: "1.0".into(),
            ref_build: REF.into(),
            game_build: GAME.into(),
            block: None,
            counts: LibraryMatchCounts::default(),
            names: vec![LibraryMatch {
                game_rva: 0x2000,
                ref_rva: 0x30,
                name: "other::conflict".into(),
                reason: Fp,
            }],
        };
        let combined = LibrarySubtractionReport {
            schema: LIBRARY_MATCHES_SCHEMA.into(),
            game_build: GAME.into(),
            inputs_sha256: REF.into(),
            counts: LibrarySubtractionCounts::default(),
            reports: vec![rep_a, rep_b],
        };
        let bytes = serde_json::to_vec(&combined).unwrap();
        let parsed = sledgehammer_index::anchor_queue::parse_library_labels(&bytes).unwrap();
        assert_eq!(parsed, combined.names_by_rva());
        assert_eq!(
            parsed.get(&0x1000).map(String::as_str),
            Some("zlib::inflate")
        );
        assert!(!parsed.contains_key(&0x2000));

        let mut wrong_schema = combined;
        wrong_schema.schema = "sledgehammer.wrong/1".into();
        let bad_bytes = serde_json::to_vec(&wrong_schema).unwrap();
        assert!(sledgehammer_index::anchor_queue::parse_library_labels(&bad_bytes).is_err());
    }
}
