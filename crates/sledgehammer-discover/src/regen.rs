// Ported from fable-ext: crates/fablex-addrlib/src/regen.rs @ f52db8f
//! Regeneration: rescan every anchor against a new game build, diff it against the last
//! known build, and produce an updated table plus a report.
//!
//! This runs only on a machine that has the game installed. Its outputs are anchor
//! names, RVAs and signature indices: never game bytes.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use sledgehammer_scan::anchor::{is_valid_sha256, AnchorTable, BuildEntry};
use sledgehammer_scan::pe::PeImage;
use sledgehammer_scan::resolver::{scan_id, ResolvedSource};
use sledgehammer_scan::rva::Rva;

/// Identity of the build being regenerated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewBuild {
    /// Lowercase hex SHA-256 of the game EXE.
    pub exe_sha256: String,
    /// EXE version string.
    pub exe_version: String,
    /// Steam depot build ID, when known.
    pub steam_build_id: Option<u64>,
}

/// Outcome for one anchor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiffStatus {
    /// Resolved to the same RVA as on the baseline build.
    Unchanged,
    /// Resolved automatically to a different RVA (the usual case after a patch).
    Moved,
    /// Resolved, but the baseline build had no RVA for it (new ID or first build).
    Added,
    /// No usable signature, or unique signatures disagreed. Requires repair or review.
    Broken,
}

/// One row of the diff report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffEntry {
    /// Anchor name.
    pub id: String,
    /// Outcome.
    pub status: DiffStatus,
    /// RVA on the baseline build, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old_rva: Option<Rva>,
    /// RVA on the new build, if resolved.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_rva: Option<Rva>,
    /// Index of the signature that resolved it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<usize>,
    /// Failure details for broken anchors.
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub attempts: Vec<String>,
}

/// Full regeneration report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffReport {
    /// The build that was scanned.
    pub new_build: NewBuild,
    /// SHA-256 of the baseline build it was compared against.
    pub baseline_sha256: Option<String>,
    /// [`AnchorTable::revision`] before regeneration.
    pub table_version_before: u32,
    /// [`AnchorTable::revision`] after regeneration.
    pub table_version_after: u32,
    /// Count per status.
    pub counts: BTreeMap<DiffStatus, usize>,
    /// One entry per anchor, sorted by name.
    pub entries: Vec<DiffEntry>,
}

impl DiffReport {
    /// Number of anchors with `status`.
    #[must_use]
    pub fn count(&self, status: DiffStatus) -> usize {
        self.counts.get(&status).copied().unwrap_or(0)
    }

    /// `true` when at least one anchor needs a human.
    #[must_use]
    pub fn has_broken(&self) -> bool {
        self.count(DiffStatus::Broken) > 0
    }

    /// Renders a Markdown summary suitable for a PR body or job summary.
    #[must_use]
    pub fn to_markdown(&self) -> String {
        let short = |s: &str| s.get(..12).unwrap_or(s).to_owned();
        let mut md = String::new();
        let _ = writeln!(md, "## Address table regeneration\n");
        let _ = writeln!(
            md,
            "- New build: `{}` (exe {}, Steam build {})",
            short(&self.new_build.exe_sha256),
            if self.new_build.exe_version.is_empty() {
                "unknown"
            } else {
                &self.new_build.exe_version
            },
            self.new_build
                .steam_build_id
                .map_or_else(|| "unknown".to_owned(), |b| b.to_string())
        );
        let _ = writeln!(
            md,
            "- Baseline: {}",
            self.baseline_sha256.as_deref().map_or_else(
                || "none (first build)".to_owned(),
                |s| format!("`{}`", short(s))
            )
        );
        let _ = writeln!(
            md,
            "- Table version: {} -> {}\n",
            self.table_version_before, self.table_version_after
        );
        let resolved = self.count(DiffStatus::Unchanged)
            + self.count(DiffStatus::Moved)
            + self.count(DiffStatus::Added);
        let _ = writeln!(
            md,
            "**{resolved} auto-resolved** ({} unchanged, {} moved, {} added), **{} broken**.\n",
            self.count(DiffStatus::Unchanged),
            self.count(DiffStatus::Moved),
            self.count(DiffStatus::Added),
            self.count(DiffStatus::Broken)
        );
        let _ = writeln!(md, "| Anchor | Status | Old RVA | New RVA | Signature |");
        let _ = writeln!(md, "| :-- | :-- | --: | --: | --: |");
        for e in &self.entries {
            let rva = |r: Option<Rva>| r.map_or_else(|| "-".to_owned(), |r| r.to_string());
            let _ = writeln!(
                md,
                "| `{}` | {:?} | {} | {} | {} |",
                e.id,
                e.status,
                rva(e.old_rva),
                rva(e.new_rva),
                e.signature
                    .map_or_else(|| "-".to_owned(), |s| format!("#{s}"))
            );
        }
        let broken: Vec<&DiffEntry> = self
            .entries
            .iter()
            .filter(|e| e.status == DiffStatus::Broken)
            .collect();
        if !broken.is_empty() {
            let _ = writeln!(md, "\n### Broken anchors\n");
            for e in broken {
                let _ = writeln!(md, "- `{}`", e.id);
                for a in &e.attempts {
                    let _ = writeln!(md, "  - {a}");
                }
            }
        }
        md
    }
}

/// Rescans every anchor on `image` with its signatures (ignoring stored offsets), diffs
/// against the most recent known build, and returns the updated table and report.
///
/// The new build's entry lists only anchors that resolved, so broken anchors fall back
/// to a runtime scan (and fail narrowly) until someone fixes their signatures. Anchors
/// the build already holds ([`BuildEntry::held`]) stay held and get no offset.
/// [`AnchorTable::revision`] is bumped whenever the table changes.
pub fn regenerate(
    table: &AnchorTable,
    build: &NewBuild,
    image: &PeImage<'_>,
) -> Result<(AnchorTable, DiffReport), String> {
    regenerate_from(table, build, image, None)
}

pub(crate) fn regenerate_from(
    table: &AnchorTable,
    build: &NewBuild,
    image: &PeImage<'_>,
    previous: Option<&str>,
) -> Result<(AnchorTable, DiffReport), String> {
    let sha = build.exe_sha256.to_ascii_lowercase();
    if !is_valid_sha256(&sha) {
        return Err(format!(
            "'{}' is not a SHA-256 hex digest",
            build.exe_sha256
        ));
    }
    let baseline = table.select_baseline(Some(&sha), previous)?;

    let mut entries = Vec::new();
    let mut offsets = BTreeMap::new();
    for id in table.anchors.keys() {
        let old_rva = baseline
            .as_ref()
            .and_then(|(_, b)| b.offsets.get(id))
            .copied();
        match scan_id(image, table, id) {
            Ok(found) => {
                let signature = match found.source {
                    ResolvedSource::Scan { signature } => Some(signature),
                    _ => None,
                };
                let status = match old_rva {
                    None => DiffStatus::Added,
                    Some(old) if old == found.rva => DiffStatus::Unchanged,
                    Some(_) => DiffStatus::Moved,
                };
                offsets.insert(id.clone(), found.rva);
                entries.push(DiffEntry {
                    id: id.clone(),
                    status,
                    old_rva,
                    new_rva: Some(found.rva),
                    signature,
                    attempts: Vec::new(),
                });
            }
            Err(failure) => entries.push(DiffEntry {
                id: id.clone(),
                status: DiffStatus::Broken,
                old_rva,
                new_rva: None,
                signature: None,
                attempts: failure.attempts,
            }),
        }
    }

    // IDs held on this build stay held: a rescan is one road, and it may be the one
    // in dispute. Only patch day with its roads, or a person, releases a hold.
    let held = table
        .builds
        .get(&sha)
        .map(|b| b.held.clone())
        .unwrap_or_default();
    offsets.retain(|id, _| !held.contains(id));
    let mut updated = table.clone();
    updated.builds.insert(
        sha.clone(),
        BuildEntry {
            exe_version: build.exe_version.clone(),
            steam_build_id: build.steam_build_id,
            offsets,
            held,
        },
    );
    if updated != *table {
        updated.revision = table.revision.saturating_add(1);
    }
    updated.validate().map_err(|e| e.to_string())?;

    let mut counts = BTreeMap::new();
    for e in &entries {
        *counts.entry(e.status).or_insert(0) += 1;
    }
    let report = DiffReport {
        new_build: NewBuild {
            exe_sha256: sha,
            ..build.clone()
        },
        baseline_sha256: baseline.map(|(k, _)| k.to_owned()),
        table_version_before: table.revision,
        table_version_after: updated.revision,
        counts,
        entries,
    };
    Ok((updated, report))
}
