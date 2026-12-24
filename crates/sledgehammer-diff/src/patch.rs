// Ported from fable-ext: crates/fablex-addrlib/src/patch.rs @ f52db8f
//! Patch day: regenerate an anchor table for a new game build, check every result,
//! repair what broke, and write one machine-readable report for people and agents.
//!
//! [`patch`] runs [`regenerate`](crate::regen::regenerate), then:
//!
//! * **checks** every anchor that resolved: do all of its signatures agree, and does a
//!   function anchor still land on a function start? A signature that matches but lands
//!   mid-function is the dangerous case, because nothing fails until a hook crashes. With
//!   the previous EXE at hand, the build matcher ([`crate::match_builds`]) must not put
//!   the function somewhere else either: after an enum gained a member, a near-copy can
//!   have exactly the bytes the right function had.
//! * **repairs** every broken or suspect anchor with [`crate::repair`], comparing the
//!   new build with the previous one when its EXE is available locally.
//!   A field is found again by the other code that uses the same object
//!   ([`crate::field_moves`]), and that code is also asked about every field that resolved.
//! * **applies** `high` confidence repairs (when asked) and the candidates a
//!   maintainer or agent accepted, then regenerates again so the new build's offsets
//!   are recorded.
//!
//! The [`PatchReport`] holds anchor names, RVAs,
//! scores, counts and proposed signatures only. It is safe to paste into a pull
//! request or an AI chat; game bytes and strings never appear outside signatures.

use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicUsize, Ordering};

use serde::{Deserialize, Serialize};

use crate::field_moves::FieldMoves;
use crate::regen::{regenerate_from, DiffStatus, NewBuild};
use crate::repair::{
    field_sites, Candidate, Confidence, Repair, RepairContext, RepairOptions, Source,
};
use crate::roads::{self, IdRoads, RoadCount, RoadInputs, RoadVerdict};
use crate::struct_diff::{CorrespondenceMethod, DiffBucket, StructDiffReport};
use crate::use_pairs::pairs_through_uses;
use crate::witness::Witness;
use sledgehammer_index::catalog::{self, Catalog};
use sledgehammer_index::discover;
use sledgehammer_index::locator_review::check_locators;
use sledgehammer_index::naming::file_sha256;
use sledgehammer_scan::anchor::{Anchor, AnchorTable, TargetKind};
use sledgehammer_scan::pe::PeImage;
use sledgehammer_scan::rva::Rva;
use sledgehammer_scan::sig::Signature;

/// Schema identifier written into every report. A framework with its own report schema
/// replaces [`PatchReport::schema`] after [`patch`] returns.
pub const PATCH_REPORT_SCHEMA: &str = "sledgehammer.patch-report/1";

/// Maximum number of triage packets returned by [`triage_packets`].
pub const MAX_TRIAGE_PACKETS: usize = 128;

const MAX_TRIAGE_ITEMS: usize = 16;
const MAX_TRIAGE_CANDIDATES: usize = 5;
const MAX_TRIAGE_TEXT_LEN: usize = 240;

/// Final state of one anchor after patch day.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PatchStatus {
    /// Same RVA as the baseline build.
    Unchanged,
    /// Signatures found it at a new RVA and every check passed.
    Moved,
    /// Resolved; the baseline had no RVA for it.
    Added,
    /// Signatures were broken; a repair was applied (automatically or accepted).
    Repaired,
    /// Resolved, but a check failed and repair did not confirm it. Needs review.
    Suspect,
    /// Broken; repair has candidates but none was applied. Needs review.
    NeedsReview,
    /// Broken and no candidate found. Needs a human or agent with the discovery tools.
    Unresolved,
}

impl PatchStatus {
    /// `true` when someone has to look at this anchor before release.
    #[must_use]
    pub const fn needs_attention(self) -> bool {
        matches!(self, Self::Suspect | Self::NeedsReview | Self::Unresolved)
    }
}

/// How to apply repairs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ApplyPolicy {
    /// Report only.
    #[default]
    None,
    /// Apply `high` confidence repairs of broken anchors without conflicting targets.
    High,
}

/// A maintainer's or agent's pick for one anchor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Accept {
    /// Candidate number from the report (1-based, as printed).
    Candidate(usize),
    /// A function on the new build (function anchors only).
    Function(Rva),
}

/// Options for [`patch`].
#[derive(Debug, Clone, Default)]
pub struct PatchOptions {
    /// Automatic apply policy.
    pub apply: ApplyPolicy,
    /// Accepted candidates by anchor name.
    pub accept: BTreeMap<String, Accept>,
}

/// The previous build the new one was compared with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Baseline {
    /// EXE SHA-256 of the baseline build.
    pub exe_sha256: String,
    /// Its EXE version.
    #[serde(default)]
    pub exe_version: String,
    /// Its Steam build ID.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub steam_build_id: Option<u64>,
    /// `true` when a local copy of its EXE was compared (much better repairs).
    pub exe_available: bool,
}

/// One anchor in the report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatchEntry {
    /// Anchor name.
    pub id: String,
    /// What it points at.
    pub kind: TargetKind,
    /// Final status.
    pub status: PatchStatus,
    /// RVA on the baseline build.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old_rva: Option<Rva>,
    /// RVA recorded for the new build.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_rva: Option<Rva>,
    /// Signature index that resolved it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<usize>,
    /// Failed checks (for suspect anchors) or remarks.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub checks: Vec<String>,
    /// Why the old signatures failed (broken anchors).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attempts: Vec<String>,
    /// Repair findings, for broken and suspect anchors.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub repair: Option<Repair>,
    /// How a repair was applied: `auto` or `accepted`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub applied: Option<String>,
    /// Roads that reached this ID, when patch day was given roads.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub roads: Option<RoadCount>,
}

/// The patch-day report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatchReport {
    /// [`PATCH_REPORT_SCHEMA`].
    pub schema: String,
    /// The new build.
    pub new_build: NewBuild,
    /// The build it was compared with.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub baseline: Option<Baseline>,
    /// Table revision before.
    pub table_version_before: u32,
    /// Table revision after.
    pub table_version_after: u32,
    /// Count per status.
    pub counts: BTreeMap<PatchStatus, usize>,
    /// Anchors that need review before release.
    pub needs_attention: usize,
    /// One entry per anchor, sorted by name.
    pub ids: Vec<PatchEntry>,
    /// IDs per road verdict, when patch day was given roads.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub road_counts: Option<BTreeMap<RoadVerdict, usize>>,
}

impl PatchReport {
    /// Number of anchors with `status`.
    #[must_use]
    pub fn count(&self, status: PatchStatus) -> usize {
        self.counts.get(&status).copied().unwrap_or(0)
    }

    /// Markdown summary for a pull request body. Holds no signatures, bytes or strings.
    #[must_use]
    pub fn to_markdown(&self) -> String {
        let short = |s: &str| s.get(..12).unwrap_or(s).to_owned();
        let mut md = String::new();
        let _ = writeln!(md, "## Patch day: address table\n");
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
        match &self.baseline {
            Some(b) => {
                let _ = writeln!(
                    md,
                    "- Baseline: `{}` (Steam build {}), old EXE {}",
                    short(&b.exe_sha256),
                    b.steam_build_id
                        .map_or_else(|| "unknown".to_owned(), |x| x.to_string()),
                    if b.exe_available {
                        "compared"
                    } else {
                        "not available: repairs used neighbours only"
                    }
                );
            }
            None => {
                let _ = writeln!(md, "- Baseline: none (first build)");
            }
        }
        let _ = writeln!(
            md,
            "- Table version: {} -> {}\n",
            self.table_version_before, self.table_version_after
        );
        let parts: Vec<String> = self
            .counts
            .iter()
            .map(|(s, n)| format!("{n} {}", label(*s)))
            .collect();
        let _ = writeln!(md, "**{}**\n", parts.join(", "));
        if self.needs_attention == 0 {
            let _ = writeln!(md, "Every anchor resolved and passed its checks.\n");
        } else {
            let _ = writeln!(
                md,
                "**{} anchor(s) need review before release.** Details are in the JSON report.\n",
                self.needs_attention
            );
        }
        if let Some(roads) = &self.road_counts {
            let n = |v: RoadVerdict| roads.get(&v).copied().unwrap_or(0);
            let _ = writeln!(
                md,
                "Roads: {} with two independent roads, {} single witness, {} held, {} with none.\n",
                n(RoadVerdict::TwoRoads),
                n(RoadVerdict::SingleWitness),
                n(RoadVerdict::Held),
                n(RoadVerdict::NoRoad)
            );
        }
        let _ = writeln!(md, "| Anchor | Status | Old RVA | New RVA | Notes |");
        let _ = writeln!(md, "| :-- | :-- | --: | --: | :-- |");
        let rva = |r: Option<Rva>| r.map_or_else(|| "-".to_owned(), |r| r.to_string());
        for e in &self.ids {
            let mut notes: Vec<String> = e.checks.clone();
            if let Some(how) = &e.applied {
                notes.push(format!("repair applied ({how})"));
            }
            if let Some(r) = &e.repair {
                if let (Some(conf), Some(best)) = (r.confidence, r.candidates.first()) {
                    if e.applied.is_none() {
                        notes.push(format!(
                            "best candidate {} ({:?}, score {}, {} candidates)",
                            best.target,
                            conf,
                            best.score,
                            r.candidates.len()
                        ));
                    } else {
                        notes.push(format!(
                            "score {}, {}",
                            best.score,
                            best.evidence.join(", ")
                        ));
                    }
                } else if !r.notes.is_empty() {
                    notes.push(r.notes.join("; "));
                }
            }
            let _ = writeln!(
                md,
                "| `{}` | {} | {} | {} | {} |",
                e.id,
                label(e.status),
                rva(e.old_rva),
                rva(e.new_rva),
                notes.join("; ").replace('|', "/")
            );
        }
        md
    }
}

const fn label(s: PatchStatus) -> &'static str {
    match s {
        PatchStatus::Unchanged => "unchanged",
        PatchStatus::Moved => "moved",
        PatchStatus::Added => "added",
        PatchStatus::Repaired => "repaired",
        PatchStatus::Suspect => "suspect",
        PatchStatus::NeedsReview => "needs review",
        PatchStatus::Unresolved => "unresolved",
    }
}

/// Runs patch day for `new_image`. The complete previous file identifies the
/// baseline by SHA-256. Without it, the baseline must be unambiguous.
pub fn patch(
    table: &AnchorTable,
    build: &NewBuild,
    new_image: &PeImage<'_>,
    old_image: Option<&PeImage<'_>>,
    options: &PatchOptions,
) -> Result<(AnchorTable, PatchReport), String> {
    patch_inner(table, build, new_image, old_image, None, options, None)
}

/// [`patch_with_structure_diff`] with roads beside each ID's signatures and repair
/// (E8): the build matcher's result and calibration, and claims from other tools. Every
/// ID's roads are counted and reported, the two-road rule of [`crate::roads`] is
/// applied, and an ID whose roads disagree is held on the new build
/// ([`sledgehammer_scan::BuildEntry::held`]): it gets no offset, and the resolver
/// refuses it on that build under every policy. Every other ID is published as usual.
///
/// # Errors
/// As [`patch`], and when the match report or calibration is for another pair of
/// builds or a claim names an unknown ID.
pub fn patch_with_roads(
    table: &AnchorTable,
    build: &NewBuild,
    new_image: &PeImage<'_>,
    old_image: Option<&PeImage<'_>>,
    diff: Option<&StructDiffReport>,
    options: &PatchOptions,
    roads: &RoadInputs,
) -> Result<(AnchorTable, PatchReport), String> {
    patch_inner(
        table,
        build,
        new_image,
        old_image,
        diff,
        options,
        Some(roads),
    )
}

/// Runs patch day using optional two-build structural diff correspondence
/// (`StructDiffReport`) to repair both broken/suspect `Function` anchors and
/// broken/suspect `FieldOffset` anchors.
///
/// Preserves every fail-closed safeguard: never auto-applies `Suspect`,
/// `AmbiguousConflicting`, duplicate-target conflicts, or anything below
/// `Confidence::High`, and re-validates every applied repair against `new_image`.
pub fn patch_with_structure_diff(
    table: &AnchorTable,
    build: &NewBuild,
    new_image: &PeImage<'_>,
    old_image: Option<&PeImage<'_>>,
    diff: Option<&StructDiffReport>,
    options: &PatchOptions,
) -> Result<(AnchorTable, PatchReport), String> {
    patch_inner(table, build, new_image, old_image, diff, options, None)
}

fn patch_inner(
    table: &AnchorTable,
    build: &NewBuild,
    new_image: &PeImage<'_>,
    old_image: Option<&PeImage<'_>>,
    struct_diff: Option<&StructDiffReport>,
    options: &PatchOptions,
    road_inputs: Option<&RoadInputs>,
) -> Result<(AnchorTable, PatchReport), String> {
    for id in options.accept.keys() {
        if !table.anchors.contains_key(id) {
            return Err(format!("--accept names '{id}', which is not in the table"));
        }
    }
    let previous = old_image
        .map(|image| {
            image
                .file_bytes()
                .map(file_sha256)
                .ok_or("previous EXE must be a file image")
        })
        .transpose()?;
    if let Some(d) = struct_diff {
        let new_sha = build.exe_sha256.to_ascii_lowercase();
        if d.current_build != new_sha {
            return Err(format!(
                "struct-diff current_build '{}' does not match new build '{new_sha}'",
                d.current_build
            ));
        }
        if let Some(prev_sha) = previous.as_deref() {
            if d.baseline_build != prev_sha {
                return Err(format!(
                    "struct-diff baseline_build '{}' does not match baseline build '{prev_sha}'",
                    d.baseline_build
                ));
            }
        }
    }
    let (first, diff) = regenerate_from(table, build, new_image, previous.as_deref())?;
    if let Some(d) = struct_diff {
        if !table.builds.contains_key(&d.baseline_build) {
            return Err(format!(
                "struct-diff baseline_build '{}' is not present in anchor table builds",
                d.baseline_build
            ));
        }
        let Some(base_sha) = diff.baseline_sha256.as_deref() else {
            return Err(format!(
                "struct-diff baseline_build '{}' could not be matched to a baseline build",
                d.baseline_build
            ));
        };
        if !base_sha.eq_ignore_ascii_case(&d.baseline_build) {
            return Err(format!(
                "struct-diff baseline_build '{}' does not match baseline build '{base_sha}'",
                d.baseline_build
            ));
        }
    }
    let baseline_entry = diff
        .baseline_sha256
        .as_ref()
        .and_then(|sha| table.builds.get(sha).map(|b| (sha.clone(), b.clone())));
    let empty = BTreeMap::new();
    let old_offsets = baseline_entry.as_ref().map_or(&empty, |(_, b)| &b.offsets);

    let witness = match (old_image, previous.as_deref(), road_inputs) {
        (
            _,
            _,
            Some(RoadInputs {
                matches: Some(report),
                ..
            }),
        ) => Witness::of(report),
        (Some(old), Some(old_sha), _) => {
            Witness::run(old, old_sha, new_image, &diff.new_build.exe_sha256)?
        }
        _ => None,
    };

    // Reading how objects are used takes time, so only for a table with fields.
    let has_fields = diff
        .entries
        .iter()
        .any(|e| table.anchors[&e.id].kind == TargetKind::FieldOffset);
    let field_moves = match (old_image, &witness) {
        (Some(old), Some(witness)) if has_fields => {
            Some(FieldMoves::new(old, new_image, witness.pairs()))
        }
        _ => None,
    };

    // Checks on everything that resolved.
    let mut checks: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut struct_diff_failed: HashSet<String> = HashSet::new();
    for e in &diff.entries {
        let entry = &table.anchors[&e.id];
        let Some(new_rva) = e.new_rva else {
            // A broken scan with a usable target means another locator
            // contradicted it. Keep this out of automatic repair even when
            // the matcher strongly prefers one candidate.
            if entry.signatures.len() > 1
                && entry.signatures.iter().any(|sig| {
                    sig.resolve(new_image)
                        .is_ok_and(|rva| entry.kind.check(new_image, rva).is_ok())
                })
            {
                checks.insert(
                    e.id.clone(),
                    vec!["signatures disagree, explicit review required".into()],
                );
            }
            continue;
        };
        let mut failed = Vec::new();
        for (idx, sig) in entry.signatures.iter().enumerate() {
            if let Ok(other) = sig.resolve(new_image) {
                if other != new_rva {
                    failed.push(format!(
                        "signature #{idx} resolves to {other}, not {new_rva}"
                    ));
                }
            }
        }
        if entry.kind == TargetKind::Function && new_image.runtime_function_count() > 0 {
            let was_start = match (old_image, e.old_rva) {
                (Some(old), Some(o)) => old.function_start(o.0) == Some(o),
                _ => true,
            };
            if was_start && new_image.function_start(new_rva.0) != Some(new_rva) {
                failed.push("not a function start on the new build".to_owned());
            }
        }
        if let (Some(witness), Some(old_rva)) = (&witness, e.old_rva) {
            failed.extend(check_against_witness(
                entry, old_rva, new_rva, old_image, new_image, witness,
            ));
        }
        if let (TargetKind::FieldOffset, Some(moves), Some(old)) =
            (entry.kind, &field_moves, e.old_rva)
        {
            let went = moves.ask(&field_sites(entry, old_image, old.0), old.0);
            let objection = went.objection(new_rva.0).or_else(|| {
                let seconded = went.others.contains_key(&new_rva.0);
                (!seconded && lands_elsewhere(entry, old, moves, [old_image?, new_image]))
                    .then(|| "the signature finds another instruction than the one it was made for, and no other code that uses this object has the field there".to_owned())
            });
            failed.extend(objection);
        }
        if let (Some(sd), Some(old_rva)) = (struct_diff, e.old_rva) {
            let before = failed.len();
            check_resolved_against_struct_diff(entry, old_rva, new_rva, old_image, sd, &mut failed);
            if failed.len() > before {
                struct_diff_failed.insert(e.id.clone());
            }
        }
        if !failed.is_empty() {
            checks.insert(e.id.clone(), failed);
        }
    }

    let anchors: Vec<(Rva, Rva)> = diff
        .entries
        .iter()
        .filter(|e| !checks.contains_key(&e.id))
        .filter_map(|e| Some((e.old_rva?, e.new_rva?)))
        .collect();
    let to_repair: Vec<String> = diff
        .entries
        .iter()
        .filter(|e| e.status == DiffStatus::Broken || checks.contains_key(&e.id))
        .map(|e| e.id.clone())
        .collect();
    let mut ctx = RepairContext::new(
        table,
        old_image,
        old_offsets,
        new_image,
        &anchors,
        RepairOptions::default(),
    )
    .with_witness(witness.as_ref())
    .with_field_moves(field_moves.as_ref());
    ctx.prepare(&to_repair);

    let new_catalog: Option<Catalog> = if struct_diff.is_some() && !to_repair.is_empty() {
        Some(catalog::harvest(new_image))
    } else {
        None
    };

    let mut repairs: BTreeMap<String, Repair> = BTreeMap::new();
    let mut chosen: BTreeMap<String, (Candidate, &'static str)> = BTreeMap::new();
    for id in &to_repair {
        let mut repair = match struct_diff {
            Some(sd) => ctx.repair_with_structure_diff(id, sd, new_catalog.as_ref()),
            None => ctx.repair(id),
        };
        let broken = diff
            .entries
            .iter()
            .any(|e| &e.id == id && e.status == DiffStatus::Broken);
        match options.accept.get(id) {
            Some(Accept::Candidate(n)) => {
                let c = repair
                    .candidates
                    .get(n.saturating_sub(1))
                    .cloned()
                    .ok_or_else(|| {
                        format!(
                            "--accept {id}=#{n}: there are only {} candidates",
                            repair.candidates.len()
                        )
                    })?;
                if c.signatures.is_empty() {
                    return Err(format!(
                        "--accept {id}=#{n}: that candidate has no working signature"
                    ));
                }
                chosen.insert(id.clone(), (c, "accepted"));
            }
            Some(Accept::Function(rva)) => {
                if table.anchors[id].kind != TargetKind::Function {
                    return Err(format!(
                        "--accept {id}=0x..: only function IDs take an RVA; use #N"
                    ));
                }
                let c = ctx.evaluate(id, *rva).ok_or_else(|| {
                    format!("--accept {id}: the old build has no site for this ID")
                })?;
                if c.signatures.is_empty() {
                    return Err(format!(
                        "--accept {id}={rva}: no unique signature for that function"
                    ));
                }
                repair.candidates.insert(0, c.clone());
                chosen.insert(id.clone(), (c, "accepted"));
            }
            None => {
                if broken && !checks.contains_key(id) && options.apply == ApplyPolicy::High {
                    if let Some(c) = repair.high() {
                        chosen.insert(id.clone(), (c.clone(), "auto"));
                    }
                }
            }
        }
        repairs.insert(id.clone(), repair);
    }

    // Reject duplicate-target or address-collision auto-repairs fail-closed.
    reject_conflicting_auto_targets(
        table,
        &diff.entries,
        old_offsets,
        &mut chosen,
        &mut repairs,
        &mut checks,
    );

    // Apply: replace signatures, keeping old ones that still resolve to the new target.
    let mut final_table = first;
    if !chosen.is_empty() {
        let mut edited = table.clone();
        for (id, (c, _)) in &chosen {
            let Some(entry) = edited.anchors.get_mut(id) else {
                continue;
            };
            let mut sigs: Vec<Signature> = c.signatures.clone();
            for old in &entry.signatures {
                if old.resolve(new_image) == Ok(c.target) && !sigs.contains(old) {
                    sigs.push(old.clone());
                }
            }
            entry.signatures = sigs;
            if struct_diff.is_some() {
                check_locators(new_image, entry.kind, c.target, &entry.signatures)
                    .map_err(|e| format!("repaired {id} failed locator check: {e}"))?;
            }
        }
        edited.validate().map_err(|e| e.to_string())?;
        let (second, diff2) = regenerate_from(&edited, build, new_image, previous.as_deref())?;
        for (id, (c, _)) in &chosen {
            let entry2 = diff2.entries.iter().find(|e| &e.id == id);
            let got = entry2.and_then(|e| e.new_rva);
            if got != Some(c.target) || entry2.is_some_and(|e| e.status == DiffStatus::Broken) {
                return Err(format!(
                    "internal check failed: repaired {id} resolves to {got:?}, expected {}",
                    c.target
                ));
            }
            let anchor = &edited.anchors[id];
            for (idx, sig) in anchor.signatures.iter().enumerate() {
                if let Ok(other) = sig.resolve(new_image) {
                    if other != c.target {
                        return Err(format!(
                            "internal check failed: repaired {id} signature #{idx} resolves to {other}, expected {}",
                            c.target
                        ));
                    }
                }
            }
        }
        final_table = second;
    }
    let new_offsets = final_table
        .builds
        .get(&diff.new_build.exe_sha256)
        .map(|b| b.offsets.clone())
        .unwrap_or_default();

    let mut ids = Vec::new();
    for e in &diff.entries {
        let kind = table
            .anchors
            .get(&e.id)
            .map_or(TargetKind::Function, |x| x.kind);
        let mut entry = PatchEntry {
            id: e.id.clone(),
            kind,
            status: match e.status {
                DiffStatus::Unchanged => PatchStatus::Unchanged,
                DiffStatus::Moved => PatchStatus::Moved,
                DiffStatus::Added => PatchStatus::Added,
                DiffStatus::Broken => PatchStatus::Unresolved,
            },
            old_rva: e.old_rva,
            new_rva: new_offsets.get(&e.id).copied(),
            signature: e.signature,
            checks: checks.get(&e.id).cloned().unwrap_or_default(),
            attempts: e.attempts.iter().map(|a| scrub_attempt(a)).collect(),
            repair: repairs.get(&e.id).cloned(),
            applied: chosen.get(&e.id).map(|(_, how)| (*how).to_owned()),
            roads: None,
        };
        if entry.applied.is_some() {
            entry.status = PatchStatus::Repaired;
            for c in &mut entry.checks {
                *c = format!("before repair: {c}");
            }
            entry.signature = Some(0);
        } else if e.status == DiffStatus::Broken {
            entry.status = if entry
                .repair
                .as_ref()
                .is_some_and(|r| !r.candidates.is_empty())
            {
                PatchStatus::NeedsReview
            } else {
                PatchStatus::Unresolved
            };
        } else if !entry.checks.is_empty() {
            // A high-confidence repair that lands on the same RVA confirms it,
            // except structural-diff conflicts (address reuse, mismatch, ambiguity)
            // may never be overridden by a single-build repair.
            let confirmed = !struct_diff_failed.contains(&e.id)
                && entry
                    .repair
                    .as_ref()
                    .and_then(Repair::high)
                    .is_some_and(|c| Some(c.target) == e.new_rva);
            if confirmed {
                entry
                    .checks
                    .push("confirmed by repair: same RVA with high confidence".to_owned());
            } else {
                entry.status = PatchStatus::Suspect;
            }
        }
        ids.push(entry);
    }
    let road_counts = match road_inputs {
        Some(inputs) => Some(apply_roads(
            inputs,
            table,
            &diff,
            new_image,
            &chosen,
            &mut final_table,
            &mut ids,
        )?),
        None => None,
    };
    let mut counts = BTreeMap::new();
    for e in &ids {
        *counts.entry(e.status).or_insert(0) += 1;
    }
    let needs_attention = ids.iter().filter(|e| e.status.needs_attention()).count();
    let report = PatchReport {
        schema: PATCH_REPORT_SCHEMA.to_owned(),
        new_build: diff.new_build.clone(),
        baseline: baseline_entry.map(|(sha, b)| Baseline {
            exe_sha256: sha,
            exe_version: b.exe_version,
            steam_build_id: b.steam_build_id,
            exe_available: old_image.is_some(),
        }),
        table_version_before: table.revision,
        table_version_after: final_table.revision,
        counts,
        needs_attention,
        ids,
        road_counts,
    };
    Ok((final_table, report))
}

/// Counts every ID's roads and holds the ones the two-road rule does not let through.
fn apply_roads(
    inputs: &RoadInputs,
    table: &AnchorTable,
    diff: &crate::regen::DiffReport,
    new_image: &PeImage<'_>,
    chosen: &BTreeMap<String, (Candidate, &'static str)>,
    final_table: &mut AnchorTable,
    ids: &mut [PatchEntry],
) -> Result<BTreeMap<RoadVerdict, usize>, String> {
    inputs.check(
        diff.baseline_sha256.as_deref(),
        &diff.new_build.exe_sha256,
        |id| table.anchors.contains_key(id),
    )?;
    let by_old = roads::matches_by_old(inputs);
    let sha = diff.new_build.exe_sha256.clone();
    let before = final_table.clone();
    let anchors = final_table.anchors.clone();
    let entry_build = final_table
        .builds
        .get_mut(&sha)
        .ok_or("internal: the new build has no entry after regeneration")?;
    let was_held = entry_build.held.clone();
    let mut verdicts = BTreeMap::new();
    for entry in ids.iter_mut() {
        let Some(anchor) = anchors.get(&entry.id) else {
            continue;
        };
        let scanned = diff
            .entries
            .iter()
            .find(|d| d.id == entry.id)
            .and_then(|d| d.new_rva);
        // An ID held by an earlier run has no offset yet; what its signatures found is
        // what would be recorded if the roads now agree.
        let recorded = entry.new_rva.or_else(|| {
            (was_held.contains(&entry.id) && !entry.status.needs_attention())
                .then_some(scanned)
                .flatten()
        });
        let ctx = IdRoads {
            id: &entry.id,
            anchor,
            old_rva: entry.old_rva,
            recorded,
            applied: chosen.get(&entry.id).map(|(c, _)| c),
        };
        let count = roads::count(&ctx, new_image, inputs, &by_old);
        *verdicts.entry(count.verdict).or_insert(0) += 1;
        if count.verdict == RoadVerdict::Held {
            if recorded.is_some() {
                entry_build.offsets.remove(&entry.id);
                entry_build.held.insert(entry.id.clone());
                entry.new_rva = None;
                if !entry.status.needs_attention() {
                    entry.status = PatchStatus::Suspect;
                }
                entry
                    .checks
                    .push(if count.gate.as_deref() == Some("missed") {
                        "held: its only road missed the calibration gate on this pair of builds"
                            .to_owned()
                    } else {
                        "held: independent roads disagree on where it is".to_owned()
                    });
            }
        } else {
            entry_build.held.remove(&entry.id);
            if let (Some(rva), None) = (recorded, entry.new_rva) {
                entry_build.offsets.insert(entry.id.clone(), rva);
                entry.new_rva = Some(rva);
            }
        }
        entry.roads = Some(count);
    }
    if *final_table != before && final_table.revision == before.revision {
        final_table.revision = before.revision.saturating_add(1);
    }
    final_table.validate().map_err(|e| e.to_string())?;
    Ok(verdicts)
}

/// Why the build matcher does not believe that `entry` moved from `old_rva` to `new_rva`.
///
/// Data, vtables and fields are not functions: for them the function that each signature
/// reads is compared, and one signature without an objection is enough, because all of them
/// gave the same address.
fn check_against_witness(
    entry: &Anchor,
    old_rva: Rva,
    new_rva: Rva,
    old_image: Option<&PeImage<'_>>,
    new_image: &PeImage<'_>,
    witness: &Witness,
) -> Option<String> {
    if entry.kind == TargetKind::Function {
        return witness.verdict(old_rva.0, new_rva.0).objection();
    }
    let old_image = old_image?;
    let mut objection = None;
    for signature in &entry.signatures {
        let reads = |image: &PeImage<'_>| {
            let at = signature.code_anchor(image)?.ok()?;
            Some(image.function_start(at.0)?.0)
        };
        let (Some(before), Some(after)) = (reads(old_image), reads(new_image)) else {
            continue;
        };
        let why = witness.verdict(before, after).objection()?;
        objection.get_or_insert(format!("the code it is read from is another: {why}"));
    }
    objection
}

/// Whether every signature of a field finds an instruction that is not where its old one went.
fn lands_elsewhere(
    entry: &Anchor,
    offset: Rva,
    moves: &FieldMoves<'_>,
    [old, new]: [&PeImage<'_>; 2],
) -> bool {
    let sound = entry
        .signatures
        .iter()
        .filter(|s| s.resolve(old) == Ok(offset));
    let mut landed = sound
        .filter(|s| s.resolve(new).is_ok())
        .map(|s| moves.same_place(s.field_site(old)?, s.field_site(new)?))
        .peekable();
    landed.peek().is_some() && landed.all(|same| same == Some(false))
}

fn check_resolved_against_struct_diff(
    entry: &Anchor,
    old_rva: Rva,
    new_rva: Rva,
    old_image: Option<&PeImage<'_>>,
    struct_diff: &StructDiffReport,
    failed: &mut Vec<String>,
) {
    match entry.kind {
        TargetKind::Function => {
            let matching: Vec<_> = struct_diff
                .functions
                .iter()
                .filter(|f| f.baseline_rva == Some(old_rva.0))
                .collect();
            if matching.iter().any(|f| {
                f.bucket == DiffBucket::AmbiguousConflicting
                    || f.correspondence == CorrespondenceMethod::CompeteConflict
            }) {
                failed.push(
                    "structural diff marks baseline function correspondence as ambiguous/conflicting"
                        .to_owned(),
                );
            }
            for fd in &matching {
                if matches!(
                    fd.bucket,
                    DiffBucket::IndependentlyReviewed
                        | DiffBucket::CorroboratedStaticUnverified
                        | DiffBucket::Changed
                ) {
                    if let Some(matched) = fd.current_rva {
                        if matched != new_rva.0 {
                            failed.push(format!(
                                "address mismatch: locator resolved to {new_rva}, structural diff matched 0x{matched:X}"
                            ));
                        }
                    }
                }
            }
            if let Some(reused) = struct_diff.functions.iter().find(|f| {
                matches!(
                    f.bucket,
                    DiffBucket::IndependentlyReviewed
                        | DiffBucket::CorroboratedStaticUnverified
                        | DiffBucket::Changed
                ) && f.current_rva == Some(new_rva.0)
                    && f.baseline_rva.is_some_and(|b| b != old_rva.0)
            }) {
                if let Some(other_base) = reused.baseline_rva {
                    failed.push(format!(
                        "possible address reuse: structural diff maps baseline 0x{other_base:X} to {new_rva}, not {old_rva}"
                    ));
                }
            }
            if struct_diff.functions.iter().any(|f| {
                (f.bucket == DiffBucket::AmbiguousConflicting
                    || f.correspondence == CorrespondenceMethod::CompeteConflict)
                    && (f.current_rva == Some(new_rva.0)
                        || f.competing_candidates.contains(&new_rva.0))
            }) {
                failed.push(format!(
                    "resolved target {new_rva} is marked ambiguous/conflicting in structural diff"
                ));
            }
        }
        TargetKind::FieldOffset => {
            let mut old_fns = HashSet::new();
            if let Some(old_img) = old_image {
                for sig in &entry.signatures {
                    if let Some(Ok(anchor)) = sig.code_anchor(old_img) {
                        let fn_start = old_img.function_start(anchor.0).unwrap_or(anchor);
                        old_fns.insert(fn_start.0);
                    }
                }
            }
            if old_fns.iter().any(|&fn_rva| {
                struct_diff.functions.iter().any(|f| {
                    f.baseline_rva == Some(fn_rva)
                        && (f.bucket == DiffBucket::AmbiguousConflicting
                            || f.correspondence == CorrespondenceMethod::CompeteConflict)
                })
            }) {
                failed.push(
                    "structural diff marks field accessing function as ambiguous/conflicting"
                        .to_owned(),
                );
            }
            let old_off = i64::from(old_rva.0);
            if struct_diff.fields.iter().any(|fd| {
                fd.bucket == DiffBucket::AmbiguousConflicting
                    && fd.old_offset == Some(old_off)
                    && (old_fns.is_empty()
                        || fd
                            .baseline_function_rva
                            .is_none_or(|bfn| old_fns.contains(&bfn)))
            }) {
                failed
                    .push("structural diff marks field offset as ambiguous/conflicting".to_owned());
            }
        }
        TargetKind::Data | TargetKind::Vtable => {}
    }
}

fn reject_conflicting_auto_targets(
    table: &AnchorTable,
    diff_entries: &[crate::regen::DiffEntry],
    old_offsets: &BTreeMap<String, Rva>,
    chosen: &mut BTreeMap<String, (Candidate, &'static str)>,
    repairs: &mut BTreeMap<String, Repair>,
    checks: &mut BTreeMap<String, Vec<String>>,
) {
    let mut by_addr_target: BTreeMap<(TargetKind, u32), Vec<String>> = BTreeMap::new();
    let mut by_field_site: BTreeMap<(u32, u32), Vec<String>> = BTreeMap::new();
    for (id, (cand, how)) in chosen.iter() {
        if *how != "auto" {
            continue;
        }
        let kind = table.anchors[id].kind;
        if kind == TargetKind::FieldOffset {
            if cand.function.0 != 0 {
                by_field_site
                    .entry((cand.function.0, cand.target.0))
                    .or_default()
                    .push(id.clone());
            }
        } else {
            by_addr_target
                .entry((kind, cand.target.0))
                .or_default()
                .push(id.clone());
        }
    }

    let mut blocked = HashSet::new();
    for ids in by_addr_target.values() {
        if ids.len() > 1 {
            for id in ids {
                blocked.insert(id.clone());
            }
        }
    }
    for ids in by_field_site.values() {
        if ids.len() > 1 {
            for id in ids {
                blocked.insert(id.clone());
            }
        }
    }

    // Check collisions between auto-repaired address anchors and cleanly resolved anchors.
    for (id, (cand, how)) in chosen.iter() {
        if *how != "auto" {
            continue;
        }
        let kind = table.anchors[id].kind;
        if kind == TargetKind::FieldOffset {
            continue;
        }
        let old_of_id = old_offsets.get(id).copied();
        let collides = diff_entries.iter().any(|e| {
            e.id != *id
                && !checks.contains_key(&e.id)
                && table.anchors.get(&e.id).is_some_and(|a| a.kind == kind)
                && e.new_rva == Some(cand.target)
                && !(old_of_id.is_some() && e.old_rva == old_of_id)
        });
        if collides {
            blocked.insert(id.clone());
        }
    }

    for id in blocked {
        chosen.remove(&id);
        let msg =
            "duplicate-target conflict during auto-repair; explicit review required".to_owned();
        checks.entry(id.clone()).or_default().push(msg.clone());
        if let Some(rep) = repairs.get_mut(&id) {
            rep.confidence = Some(Confidence::Medium);
            rep.notes.push(msg);
        }
    }
}

/// Ranked, clean-room candidate summary inside a [`TriagePacket`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TriageCandidate {
    /// 1-based candidate rank matching `--accept <id>=#<rank>`.
    pub rank: usize,
    /// Candidate target RVA (or byte offset for `field_offset`).
    pub target: Rva,
    /// Enclosing function RVA on the new build.
    pub function: Rva,
    /// Overall candidate score (`0..=100`).
    pub score: u8,
    /// Wildcarded 4-gram body similarity (`0..=100`).
    pub similarity: u8,
    /// Sources that discovered or corroborated this candidate.
    pub sources: Vec<Source>,
    /// Signature kinds synthesized for this candidate (without raw bytes or game strings).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signature_kinds: Vec<String>,
    /// Sanitized evidence summaries (counts, percentages, structural remarks only).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<String>,
    /// Sanitized notes for this candidate.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// Bounded, clean-room conflict triage packet for one anchor requiring attention.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TriagePacket {
    /// Anchor ID.
    pub id: String,
    /// Target kind (`function`, `data`, `vtable`, `field_offset`).
    pub kind: TargetKind,
    /// Patch status (`suspect`, `needs_review`, or `unresolved`).
    pub status: PatchStatus,
    /// Always `true`: only anchors with `status.needs_attention()` are included.
    pub needs_attention: bool,
    /// Baseline RVA or field offset, if known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old_rva: Option<Rva>,
    /// Resolved RVA or field offset on the new build, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_rva: Option<Rva>,
    /// Repair confidence (`high`, `medium`, `low`), if repair ran.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confidence: Option<Confidence>,
    /// Failed checks (for `suspect` or conflicted anchors).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub checks: Vec<String>,
    /// Scrubbed reasons old signatures failed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attempts: Vec<String>,
    /// Sanitized repair-level notes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    /// Ranked candidate summaries (best first, bounded).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub candidates: Vec<TriageCandidate>,
}

fn sanitize_triage_text(raw: &str) -> String {
    let scrubbed = scrub_attempt(raw);
    let mut out = String::new();
    for ch in scrubbed.chars().take(MAX_TRIAGE_TEXT_LEN) {
        if ch.is_control() {
            out.push(' ');
        } else {
            out.push(ch);
        }
    }
    out
}

fn signature_kind_label(sig: &Signature) -> &'static str {
    match sig {
        Signature::Pattern { .. } => "pattern",
        Signature::StringRef { .. } => "string_ref",
        Signature::VtableSlot { .. } => "vtable_slot",
        Signature::FieldDisp { .. } => "field_disp",
        Signature::FieldInsn { .. } => "field_insn",
        Signature::RegisteredName { .. } => "registered_name",
    }
}

/// Builds bounded, deterministic, clean-room triage packets for all anchors in `report`
/// that require attention (`status.needs_attention() == true`).
///
/// Emits zero raw game bytes, zero quoted game strings, and zero C pseudocode.
#[must_use]
pub fn triage_packets(report: &PatchReport) -> Vec<TriagePacket> {
    let mut packets: Vec<TriagePacket> = report
        .ids
        .iter()
        .filter(|e| e.status.needs_attention())
        .map(|e| {
            let checks = e
                .checks
                .iter()
                .take(MAX_TRIAGE_ITEMS)
                .map(|c| sanitize_triage_text(c))
                .collect();
            let attempts = e
                .attempts
                .iter()
                .take(MAX_TRIAGE_ITEMS)
                .map(|a| sanitize_triage_text(a))
                .collect();
            let (confidence, notes, candidates) = match &e.repair {
                Some(rep) => {
                    let notes = rep
                        .notes
                        .iter()
                        .take(MAX_TRIAGE_ITEMS)
                        .map(|n| sanitize_triage_text(n))
                        .collect();
                    let candidates = rep
                        .candidates
                        .iter()
                        .take(MAX_TRIAGE_CANDIDATES)
                        .enumerate()
                        .map(|(idx, cand)| TriageCandidate {
                            rank: idx + 1,
                            target: cand.target,
                            function: cand.function,
                            score: cand.score,
                            similarity: cand.similarity,
                            sources: cand.sources.iter().copied().collect(),
                            signature_kinds: cand
                                .signatures
                                .iter()
                                .map(|s| signature_kind_label(s).to_owned())
                                .collect(),
                            evidence: cand
                                .evidence
                                .iter()
                                .take(MAX_TRIAGE_ITEMS)
                                .map(|ev| sanitize_triage_text(ev))
                                .collect(),
                            notes: cand
                                .notes
                                .iter()
                                .take(MAX_TRIAGE_ITEMS)
                                .map(|n| sanitize_triage_text(n))
                                .collect(),
                        })
                        .collect();
                    (rep.confidence, notes, candidates)
                }
                None => (None, Vec::new(), Vec::new()),
            };
            TriagePacket {
                id: e.id.clone(),
                kind: e.kind,
                status: e.status,
                needs_attention: true,
                old_rva: e.old_rva,
                new_rva: e.new_rva,
                confidence,
                checks,
                attempts,
                notes,
                candidates,
            }
        })
        .collect();
    packets.sort_by(|a, b| a.id.cmp(&b.id));
    packets.truncate(MAX_TRIAGE_PACKETS);
    packets
}

/// Resolver messages quote the pattern or string that failed. Keep the reason only.
fn scrub_attempt(a: &str) -> String {
    crate::repair::scrub(a)
}

/// Functions that use a unique string (8 to 64 characters) through exactly one `lea`:
/// string text -> (function start, `lea` RVA).
fn sample_functions(image: &PeImage<'_>) -> BTreeMap<String, (u32, u32)> {
    let all = discover::data_strings(image);
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for (_, t) in &all {
        *counts.entry(t.as_str()).or_default() += 1;
    }
    let unique: Vec<&(Rva, String)> = all
        .iter()
        .filter(|(_, t)| counts.get(t.as_str()) == Some(&1) && (8..=64).contains(&t.len()))
        .collect();
    let targets: HashSet<u32> = unique.iter().map(|(r, _)| r.0).collect();
    let refs = discover::lea_refs_to(image, &targets);
    unique
        .iter()
        .filter_map(|(rva, text)| {
            let [insn] = refs.get(&rva.0)?.as_slice() else {
                return None;
            };
            let f = image.function_start(*insn)?;
            Some((text.clone(), (f.0, *insn)))
        })
        .collect()
}

/// A rehearsal anchor table for a real game build: `samples` functions spread over the
/// EXE, each with the signatures [`discover::propose_signatures`] would propose (a
/// `string_ref` and a byte pattern), named `drill.fNNNN`. It holds the game's strings
/// and byte patterns, so it must stay on the machine that made it.
#[must_use]
pub fn drill_table(image: &PeImage<'_>, samples: usize) -> AnchorTable {
    let mut table = AnchorTable::new();
    let map = sample_functions(image);
    let all: Vec<(&String, &(u32, u32))> = map.iter().collect();
    if all.is_empty() || samples == 0 {
        return table;
    }
    let n = samples.min(all.len());
    let step = all.len() / n;
    let mut seen = HashSet::new();
    for k in 0..n {
        let (text, (f, insn)) = all[k * step];
        if !seen.insert(*f) {
            continue;
        }
        let hit = discover::StringHit {
            rva: Rva(0),
            text: text.clone(),
            unique: true,
            refs: vec![discover::CodeRef {
                insn: Rva(*insn),
                function: Some(Rva(*f)),
            }],
        };
        let (proposals, _) = discover::propose_signatures(image, Rva(*f), &[hit]);
        if proposals.is_empty() {
            continue;
        }
        table.anchors.insert(
            format!("drill.f{k:04}"),
            Anchor::new(
                TargetKind::Function,
                proposals.into_iter().map(|p| p.signature).collect(),
            ),
        );
    }
    table
}

/// Accuracy of the repair matcher on one pair of real builds, as counts only.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DrillScore {
    /// Functions repaired with `high` confidence.
    pub high: usize,
    /// ... of which the target was right.
    pub high_correct: usize,
    /// Functions whose best candidate (any confidence) was right.
    pub top1_correct: usize,
    /// Functions where the right answer was among the candidates.
    pub in_candidates: usize,
    /// Functions with no candidate at all.
    pub no_candidate: usize,
}

impl DrillScore {
    const fn all_right(&self) -> bool {
        self.high == self.high_correct
    }

    /// Counts one repair of a function that truly is at `want`.
    fn count(&mut self, repair: &Repair, want: Rva) {
        let Some(best) = repair.candidates.first() else {
            self.no_candidate += 1;
            return;
        };
        let right = best.target == want;
        self.top1_correct += usize::from(right);
        self.in_candidates += usize::from(repair.candidates.iter().any(|c| c.target == want));
        if repair.confidence == Some(Confidence::High) {
            self.high += 1;
            self.high_correct += usize::from(right);
        }
    }

    const fn add(&mut self, other: &Self) {
        self.high += other.high;
        self.high_correct += other.high_correct;
        self.top1_correct += other.top1_correct;
        self.in_candidates += other.in_candidates;
        self.no_candidate += other.no_candidate;
    }
}

/// Result of [`drill`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DrillReport {
    /// Functions with unwind data, old and new.
    pub functions: (usize, usize),
    /// Sample functions picked on the old build.
    pub sampled: usize,
    /// Samples whose true new location is known (a unique string they use is still
    /// referenced once on the new build).
    pub with_truth: usize,
    /// Samples whose true location moved.
    pub moved: usize,
    /// With all evidence.
    pub full: DrillScore,
    /// Without strings: how well byte similarity alone does (strings can change).
    pub bytes_only: DrillScore,
    /// The same rehearsal on functions without a unique string.
    #[serde(default)]
    pub without_string: DrillGroup,
    /// `true` when every `high` answer was right in both modes, in both groups.
    pub passed: bool,
}

/// The part of a [`DrillReport`] about functions that use no unique string. They are the
/// hard ones: template copies, generated destructors and other near-identical code. Where
/// each one went is known from the callers and vtables that lead to it
/// ([`pairs_through_uses`](crate::use_pairs::pairs_through_uses)).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DrillGroup {
    /// Functions whose new location is known. `0` means that this group checked nothing.
    pub known: usize,
    /// How many of them were tried. Functions whose own code changed come first: the others
    /// are easy to find.
    pub sampled: usize,
    /// Tried functions whose own code changed.
    pub changed: usize,
    /// Tried functions whose location moved.
    pub moved: usize,
    /// With all evidence.
    pub full: DrillScore,
    /// Without strings.
    pub bytes_only: DrillScore,
}

impl DrillGroup {
    /// `true` when every `high` answer was right in both modes.
    const fn all_right(&self) -> bool {
        self.full.all_right() && self.bytes_only.all_right()
    }
}

/// Functions that the drill asks the matcher to find, with the right answers.
#[derive(Default)]
struct DrillSet {
    ids: BTreeMap<String, Anchor>,
    old_offsets: BTreeMap<String, Rva>,
    truth: BTreeMap<String, Rva>,
}

impl DrillSet {
    fn add(&mut self, id: String, old: Rva, new: Option<Rva>) {
        self.ids.insert(
            id.clone(),
            Anchor::new(
                TargetKind::Function,
                vec![Signature::StringRef {
                    string: "unused".to_owned(),
                    offset: 0,
                    rip: None,
                }],
            ),
        );
        self.old_offsets.insert(id.clone(), old);
        if let Some(new) = new {
            self.truth.insert(id, new);
        }
    }

    /// `(old, new)` of every function whose answer is known.
    fn pairs(&self) -> Vec<(Rva, Rva)> {
        self.truth
            .iter()
            .filter_map(|(id, t)| Some((*self.old_offsets.get(id)?, *t)))
            .collect()
    }

    fn moved(&self) -> usize {
        self.pairs().iter().filter(|(o, n)| o != n).count()
    }

    /// Asks the matcher to find each function as if its signatures had broken.
    fn score(
        &self,
        old: &PeImage<'_>,
        new: &PeImage<'_>,
        anchors: &[(Rva, Rva)],
        use_strings: bool,
    ) -> DrillScore {
        let mut score = DrillScore::default();
        let names: Vec<String> = self.truth.keys().cloned().collect();
        if names.is_empty() {
            return score;
        }
        let mut ctx = RepairContext::with_ids(
            &self.ids,
            Some(old),
            &self.old_offsets,
            new,
            anchors,
            RepairOptions { use_strings },
        );
        ctx.prepare(&names);
        // Every repair only reads the context, so they can run side by side. The counts do not
        // depend on the order.
        let ctx = &ctx;
        let truth: Vec<(&String, Rva)> = self.truth.iter().map(|(id, t)| (id, *t)).collect();
        let threads = std::thread::available_parallelism().map_or(1, NonZeroUsize::get);
        let next = AtomicUsize::new(0);
        let work = || {
            let mut score = DrillScore::default();
            while let Some(&(id, want)) = truth.get(next.fetch_add(1, Ordering::Relaxed)) {
                score.count(&ctx.repair(id), want);
            }
            score
        };
        std::thread::scope(|scope| {
            let workers: Vec<_> = (0..threads.min(truth.len()))
                .map(|_| scope.spawn(work))
                .collect();
            for worker in workers {
                match worker.join() {
                    Ok(part) => score.add(&part),
                    Err(panic) => std::panic::resume_unwind(panic),
                }
            }
        });
        score
    }
}

/// Rehearses patch repair on two real builds of a game, with no anchor table: picks
/// `samples` functions on the old build that reference a unique string, finds where
/// each one truly is on the new build through that string, then asks the matcher to
/// find each one as if its signatures had broken.
///
/// Then does the same with up to `samples` functions that use no unique string
/// ([`DrillReport::without_string`]). Counts only, safe to share.
#[must_use]
pub fn drill(old: &PeImage<'_>, new: &PeImage<'_>, samples: usize) -> DrillReport {
    let mut report = DrillReport {
        functions: (old.runtime_function_count(), new.runtime_function_count()),
        ..DrillReport::default()
    };
    let old_map = sample_functions(old);
    if old_map.is_empty() || samples == 0 {
        return report;
    }
    let new_map = sample_functions(new);
    let all: Vec<(&String, &(u32, u32))> = old_map.iter().collect();
    let n = samples.min(all.len());
    let step = all.len() / n;
    let mut set = DrillSet::default();
    let mut seen_functions = HashSet::new();
    for k in 0..n {
        let (text, (f, _)) = all[k * step];
        if !seen_functions.insert(*f) {
            continue;
        }
        report.sampled += 1;
        let truth = new_map.get(text).map(|(nf, _)| Rva(*nf));
        set.add(format!("drill.f{k:04}"), Rva(*f), truth);
    }
    report.with_truth = set.truth.len();
    report.moved = set.moved();
    // Other samples act as the "IDs that still resolved" a real patch day has.
    let anchors = set.pairs();
    report.full = set.score(old, new, &anchors, true);
    report.bytes_only = set.score(old, new, &anchors, false);

    let known = pairs_without_string(old, new, &old_map, &new_map);
    let (changed, same): (Vec<_>, Vec<_>) = known
        .iter()
        .copied()
        .partition(|&(o, n)| body_changed(old, new, o, n));
    let mut picked = spread(&changed, samples);
    let from_changed = picked.len();
    picked.extend(spread(&same, samples - from_changed));
    let mut set = DrillSet::default();
    for (k, &(o, n)) in picked.iter().enumerate() {
        set.add(format!("drill.u{k:04}"), Rva(o), Some(Rva(n)));
    }
    // The matcher gets no answer of this group, only the functions found by text.
    report.without_string = DrillGroup {
        known: known.len(),
        sampled: picked.len(),
        changed: from_changed,
        moved: set.moved(),
        full: set.score(old, new, &anchors, true),
        bytes_only: set.score(old, new, &anchors, false),
    };
    report.passed = report.with_truth > 0
        && report.full.all_right()
        && report.bytes_only.all_right()
        && report.without_string.all_right();
    report
}

/// Up to `n` of `all`, evenly spaced.
fn spread(all: &[(u32, u32)], n: usize) -> Vec<(u32, u32)> {
    let n = n.min(all.len());
    (0..n).map(|k| all[k * all.len() / n]).collect()
}

/// Whether a function has other instructions on the new build, apart from moving operands.
fn body_changed(old: &PeImage<'_>, new: &PeImage<'_>, o: u32, n: u32) -> bool {
    let pattern = |image: &PeImage<'_>, rva: u32| {
        let f = image.runtime_function_for(rva)?;
        let code = image.read(Rva(rva), (f.end - rva) as usize)?;
        Some(discover::wildcard_pattern(code))
    };
    pattern(old, o) != pattern(new, n)
}

/// Functions that use no unique string on the old build, `(old, new)` start, found through
/// the callers and vtables that lead to them.
fn pairs_without_string(
    old: &PeImage<'_>,
    new: &PeImage<'_>,
    old_map: &BTreeMap<String, (u32, u32)>,
    new_map: &BTreeMap<String, (u32, u32)>,
) -> Vec<(u32, u32)> {
    let mut seeds: BTreeMap<u32, u32> = BTreeMap::new();
    let mut unsure: HashSet<u32> = HashSet::new();
    for (text, (o, _)) in old_map {
        let Some((n, _)) = new_map.get(text) else {
            continue;
        };
        if *seeds.entry(*o).or_insert(*n) != *n {
            unsure.insert(*o);
        }
    }
    seeds.retain(|o, _| !unsure.contains(o));
    let with_string: HashSet<u32> = old_map.values().map(|(f, _)| *f).collect();
    pairs_through_uses(old, new, &seeds)
        .into_iter()
        .filter(|(o, _)| !with_string.contains(o))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::regen::regenerate;
    use sledgehammer_index::naming::file_sha256 as sha;
    use sledgehammer_scan::resolver::scan_id;
    use sledgehammer_scan::testing::patch_pair;

    fn build(bytes: &[u8], steam: u64) -> NewBuild {
        NewBuild {
            exe_sha256: sha(bytes),
            exe_version: String::new(),
            steam_build_id: Some(steam),
        }
    }

    /// The table after regenerating on the old build (what main holds before the patch).
    fn baseline(pair: &sledgehammer_scan::testing::PatchPair) -> AnchorTable {
        let table = pair.table.clone();
        let old = PeImage::from_file_bytes(&pair.old).unwrap();
        let (t, report) = regenerate(&table, &build(&pair.old, 100), &old).unwrap();
        assert!(
            !report.has_broken(),
            "fixture must resolve on the old build: {report:?}"
        );
        for (id, rva) in &pair.old_rvas {
            assert_eq!(t.builds[&sha(&pair.old)].offsets[*id], Rva(*rva), "{id}");
        }
        t
    }

    fn entry<'a>(r: &'a PatchReport, id: &str) -> &'a PatchEntry {
        r.ids.iter().find(|e| e.id == id).unwrap()
    }

    fn expected(pair: &sledgehammer_scan::testing::PatchPair, id: &str) -> Rva {
        Rva(pair.new_rvas.iter().find(|(n, _)| *n == id).unwrap().1)
    }

    fn roads_with(claims: Vec<crate::roads::OutsideClaim>) -> RoadInputs {
        RoadInputs {
            claims,
            ..RoadInputs::default()
        }
    }

    fn claim(id: &str, evidence: crate::roads::Evidence, rva: Rva) -> crate::roads::OutsideClaim {
        crate::roads::OutsideClaim {
            id: id.to_owned(),
            road: "test_road".to_owned(),
            evidence,
            rva,
        }
    }

    /// Three getters that differ only in one number, each called from a function of its own.
    fn getters(first: u32, size_text: &'static str) -> Vec<crate::use_pairs::tests::Function> {
        use crate::use_pairs::tests::{body, code, Op};
        let getter = |number: u32| code(&[body(9, 4), vec![Op::Imm(number)], body(8, 3)]);
        let caller = |seed: u32, text: &'static str, callee: &'static str| {
            code(&[body(seed, 9), vec![Op::Text(text), Op::Call(callee)]])
        };
        vec![
            ("uses id", caller(1, "node id is missing", "id")),
            ("uses size", caller(2, size_text, "size")),
            ("uses kind", caller(3, "node kind is missing", "kind")),
            ("id", getter(first)),
            ("size", getter(first + 1)),
            ("kind", getter(first + 2)),
        ]
    }

    const OLD_TEXT: &str = "node size is missing";

    /// Patch day for the getter `size`, which `signature` finds on the old build. Returns its
    /// entry and where each function is on the new build.
    fn patch_getter(
        apply: ApplyPolicy,
        signature: &dyn Fn(&PeImage<'_>, Rva) -> Signature,
    ) -> (PatchEntry, BTreeMap<&'static str, u32>) {
        use crate::use_pairs::tests::game;
        let (old_file, at) = game(&getters(5, OLD_TEXT), &[], 0);
        // An enum got a new first member, so every number is one higher.
        let (new_file, to) = game(&getters(6, "node has no size"), &[], 0x100);
        let old = PeImage::from_file_bytes(&old_file).unwrap();
        let new = PeImage::from_file_bytes(&new_file).unwrap();
        let mut table = AnchorTable::new();
        table.anchors.insert(
            "node.size".to_owned(),
            Anchor::new(TargetKind::Function, vec![signature(&old, Rva(at["size"]))]),
        );
        let (table, _) = regenerate(&table, &build(&old_file, 100), &old).unwrap();
        let options = PatchOptions {
            apply,
            ..PatchOptions::default()
        };
        let (_, report) =
            patch(&table, &build(&new_file, 200), &new, Some(&old), &options).unwrap();
        (entry(&report, "node.size").clone(), to)
    }

    fn exact(image: &PeImage<'_>, start: Rva, len: usize) -> Signature {
        let bytes = image.read(start, len).unwrap();
        let text: Vec<String> = bytes.iter().map(|b| format!("{b:02X}")).collect();
        Signature::Pattern {
            pattern: sledgehammer_scan::BytePattern::parse(&text.join(" ")).unwrap(),
            offset: 0,
            rip: None,
        }
    }

    #[test]
    fn a_signature_that_now_matches_a_near_copy_is_suspect() {
        let (entry, to) = patch_getter(ApplyPolicy::None, &|old, start| exact(old, start, 40));
        // Its bytes are now those of `id`, one place, at a function start.
        assert_eq!(entry.new_rva, Some(Rva(to["id"])), "{entry:#?}");
        assert_eq!(entry.status, PatchStatus::Suspect, "{entry:#?}");
        assert!(
            entry.checks.iter().any(|c| c.contains("build matcher")),
            "{entry:#?}"
        );
    }

    #[test]
    fn a_repair_that_lands_on_a_near_copy_is_not_applied() {
        let through_text = |old: &PeImage<'_>, start: Rva| {
            let at = |offset| Signature::StringRef {
                string: OLD_TEXT.to_owned(),
                offset,
                rip: None,
            };
            let used = at(0).resolve(old).unwrap();
            at(i32::try_from(i64::from(start.0) - i64::from(used.0)).unwrap())
        };
        let (entry, to) = patch_getter(ApplyPolicy::High, &through_text);
        let repair = entry.repair.as_ref().unwrap();
        // By its bytes the best candidate is `id`, by a wide margin.
        assert_eq!(repair.candidates[0].target, Rva(to["id"]), "{repair:#?}");
        assert_eq!(entry.status, PatchStatus::NeedsReview, "{entry:#?}");
        assert_eq!(entry.applied, None);
        assert_eq!(entry.new_rva, None);
        assert_eq!(repair.confidence, Some(Confidence::Medium), "{repair:#?}");
    }

    #[test]
    fn a_near_copy_that_its_callers_tell_apart_is_repaired() {
        use crate::confirm::tests::getters;
        use crate::use_pairs::tests::game;
        // Every number changed, so the bytes say no more than that it is `size` or `kind`.
        let (old_file, at) = game(&getters(0x100, 5), &[], 0);
        let (new_file, to) = game(&getters(0x130, 5), &[], 0x100);
        let old = PeImage::from_file_bytes(&old_file).unwrap();
        let new = PeImage::from_file_bytes(&new_file).unwrap();
        let mut table = AnchorTable::new();
        let signature = exact(&old, Rva(at["size"]), 140);
        table.anchors.insert(
            "node.size".to_owned(),
            Anchor::new(TargetKind::Function, vec![signature]),
        );
        let (table, _) = regenerate(&table, &build(&old_file, 100), &old).unwrap();
        let options = PatchOptions {
            apply: ApplyPolicy::High,
            ..PatchOptions::default()
        };
        let run = |roads: &RoadInputs| {
            let build = build(&new_file, 200);
            let (_, report) =
                patch_with_roads(&table, &build, &new, Some(&old), None, &options, roads).unwrap();
            entry(&report, "node.size").clone()
        };
        let repaired = run(&RoadInputs::default());
        assert_eq!(repaired.status, PatchStatus::Repaired, "{repaired:#?}");
        assert_eq!(repaired.new_rva, Some(Rva(to["size"])));
        let best = &repaired.repair.as_ref().unwrap().candidates[0];
        assert_eq!(
            best.sources,
            std::collections::BTreeSet::from([Source::Matcher])
        );

        // The matcher's report is the same road, not a second one beside the repair.
        let shas = (sha(&old_file), sha(&new_file));
        let report = crate::match_builds::match_builds(&old, &shas.0, &new, &shas.1).unwrap();
        let roads = RoadInputs {
            matches: Some(report),
            ..RoadInputs::default()
        };
        let counted = run(&roads).roads.unwrap();
        assert_eq!(counted.independent, 1, "{counted:#?}");
        assert_eq!(counted.claims.len(), 1);
    }

    /// Patch day for the field that `get` reads. Its signature goes by a string that `get`
    /// uses on the old build; on the new build `user_of_text` uses it.
    fn patch_field(moved_to: u32, user_of_text: &str) -> PatchEntry {
        use crate::use_pairs::tests::{body, code, game, Op};
        const TEXT: &str = "player health is missing";
        let functions = |health: u32, text_in: &str| {
            let text =
                |name: &str, own: &'static str| Op::Text(if name == text_in { TEXT } else { own });
            let get = vec![Op::Field(health), text("get", "health was renamed")];
            let other = vec![Op::Field(0x88), text("other", "another message")];
            vec![
                (
                    "update",
                    code(&[
                        body(3, 5),
                        vec![Op::Field(health)],
                        body(4, 3),
                        vec![Op::Call("get"), Op::Text("update of the player")],
                    ]),
                ),
                ("get", code(&[body(1, 4), get, body(2, 9)])),
                ("other", code(&[body(5, 7), other, body(6, 2)])),
            ]
        };
        let (old_file, _) = game(&functions(0x130, "get"), &[], 0);
        let (new_file, _) = game(&functions(moved_to, user_of_text), &[], 0x100);
        patch_field_before_text(TEXT, &old_file, &new_file)
    }

    /// Patch day for the field that is read just before `text` is used.
    fn patch_field_before_text(text: &str, old_file: &[u8], new_file: &[u8]) -> PatchEntry {
        let old = PeImage::from_file_bytes(old_file).unwrap();
        let new = PeImage::from_file_bytes(new_file).unwrap();
        let signature = Signature::FieldDisp {
            pattern: None,
            string: Some(text.to_owned()),
            offset: -7,
            disp_at: 3,
            size: 4,
        };
        let mut table = AnchorTable::new();
        table.anchors.insert(
            "player.health".to_owned(),
            Anchor::new(TargetKind::FieldOffset, vec![signature]),
        );
        let (table, _) = regenerate(&table, &build(old_file, 100), &old).unwrap();
        let options = PatchOptions {
            apply: ApplyPolicy::High,
            ..PatchOptions::default()
        };
        let (_, report) = patch(&table, &build(new_file, 200), &new, Some(&old), &options).unwrap();
        entry(&report, "player.health").clone()
    }

    #[test]
    fn a_field_whose_signature_broke_is_found_by_the_code_that_uses_it() {
        let entry = patch_field(0x148, "nobody");
        assert_eq!(entry.status, PatchStatus::Repaired, "{entry:#?}");
        assert_eq!(entry.new_rva, Some(Rva(0x148)));
    }

    #[test]
    fn a_signature_that_now_reads_another_field_is_suspect() {
        let entry = patch_field(0x148, "other");
        assert_eq!(entry.new_rva, Some(Rva(0x88)), "{entry:#?}");
        assert_eq!(entry.status, PatchStatus::Suspect, "{entry:#?}");
        let best = &entry.repair.as_ref().unwrap().candidates[0];
        assert_eq!(best.target, Rva(0x148));
    }

    /// The setter of one member went and that of another came, further on in the function.
    #[test]
    fn a_signature_that_finds_another_place_in_its_function_is_suspect() {
        use crate::confirm::tests::body;
        use crate::use_pairs::tests::{code, game, Op};
        const TEXT: &str = "health is set";
        let reads = |offset| vec![Op::Field(offset), Op::Text(TEXT)];
        let reset = |parts: &[Vec<Op>]| {
            let calls = vec![Op::Text("the player is reset"), Op::Call("reset")];
            vec![
                ("main", code(&[body(2, 0x40), calls])),
                ("reset", code(parts)),
            ]
        };
        let (first, second) = (body(1, 0x40), body(3, 0x40));
        let old = reset(&[first.clone(), reads(0x130), second.clone()]);
        let run = |new: [Vec<Op>; 3]| {
            let (old_file, _) = game(&old, &[], 0);
            let (new_file, _) = game(&reset(&new), &[], 0x100);
            patch_field_before_text(TEXT, &old_file, &new_file)
        };
        let entry = run([first.clone(), second.clone(), reads(0x138)]);
        assert_eq!(entry.new_rva, Some(Rva(0x138)), "{entry:#?}");
        assert_eq!(entry.status, PatchStatus::Suspect, "{entry:#?}");
        let entry = run([first, reads(0x138), second]);
        assert_eq!(entry.status, PatchStatus::Moved, "{entry:#?}");
    }

    #[test]
    fn disagreeing_roads_hold_one_id_and_it_fails_closed_under_every_policy() {
        use crate::roads::Evidence;
        use sledgehammer_scan::resolver::{resolve_with_policy, ResolveOptions, ResolvePolicy};

        let pair = patch_pair();
        let table = baseline(&pair);
        let old = PeImage::from_file_bytes(&pair.old).unwrap();
        let new = PeImage::from_file_bytes(&pair.new).unwrap();
        let opts = PatchOptions {
            apply: ApplyPolicy::High,
            ..PatchOptions::default()
        };
        let gamma = expected(&pair, "game.gamma");
        let wrong = Rva(gamma.0 + 0x40);
        let roads = roads_with(vec![
            // A road on other evidence puts gamma somewhere else: hold it.
            claim("game.gamma", Evidence::CallGraph, wrong),
            // A road on other evidence agrees with alpha's repair: two roads.
            claim(
                "game.alpha",
                Evidence::CallGraph,
                expected(&pair, "game.alpha"),
            ),
        ]);
        let (updated, report) = patch_with_roads(
            &table,
            &build(&pair.new, 200),
            &new,
            Some(&old),
            None,
            &opts,
            &roads,
        )
        .unwrap();

        let g = entry(&report, "game.gamma");
        assert_eq!(g.status, PatchStatus::Suspect, "{g:#?}");
        assert_eq!(g.new_rva, None);
        let gr = g.roads.as_ref().unwrap();
        assert_eq!(gr.verdict, RoadVerdict::Held);
        assert!(gr.claims.iter().any(|c| c.rva == wrong));
        assert!(g.checks.iter().any(|c| c.starts_with("held:")));
        let a = entry(&report, "game.alpha");
        assert_eq!(a.status, PatchStatus::Repaired);
        assert_eq!(a.roads.as_ref().unwrap().verdict, RoadVerdict::TwoRoads);
        let counts = report.road_counts.as_ref().unwrap();
        assert_eq!(counts[&RoadVerdict::Held], 1);
        assert!(report.to_markdown().contains("1 held"));

        let new_sha = sha(&pair.new);
        let b = &updated.builds[&new_sha];
        assert!(b.held.contains("game.gamma"));
        assert!(!b.offsets.contains_key("game.gamma"));
        updated.validate().unwrap();
        // The table round-trips with the hold.
        let text = serde_json::to_string(&updated).unwrap();
        let back: AnchorTable = serde_json::from_str(&text).unwrap();
        assert_eq!(back, updated);

        for policy in [
            ResolvePolicy::Standard,
            ResolvePolicy::KnownBuildPrologueOnly,
            ResolvePolicy::StrictKnownBuild,
        ] {
            let res = resolve_with_policy(
                &updated,
                &new_sha,
                &new,
                &ResolveOptions::default(),
                None,
                policy,
            );
            assert!(
                res.failed.contains_key("game.gamma") && !res.resolved.contains_key("game.gamma"),
                "{policy:?}: held ID resolved"
            );
            assert_eq!(
                res.resolved.get("game.alpha").map(|r| r.rva),
                Some(expected(&pair, "game.alpha")),
                "{policy:?}: the rest still publish"
            );
        }

        // A plain rescan keeps the hold; patch day with agreeing roads releases it.
        let (rescanned, _) = regenerate(&updated, &build(&pair.new, 200), &new).unwrap();
        assert!(rescanned.builds[&new_sha].held.contains("game.gamma"));
        let (released, report2) = patch_with_roads(
            &updated,
            &build(&pair.new, 200),
            &new,
            Some(&old),
            None,
            &opts,
            &roads_with(vec![claim("game.gamma", Evidence::CallGraph, gamma)]),
        )
        .unwrap();
        let g2 = entry(&report2, "game.gamma");
        assert_eq!(
            g2.roads.as_ref().unwrap().verdict,
            RoadVerdict::TwoRoads,
            "{g2:#?}"
        );
        assert_eq!(g2.new_rva, Some(gamma));
        assert!(released.builds[&new_sha].held.is_empty());
        assert_eq!(released.builds[&new_sha].offsets["game.gamma"], gamma);
    }

    #[test]
    fn roads_from_a_match_report_count_and_must_name_the_right_builds() {
        use crate::match_builds::{
            MatchCounts, MatchEntry, MatchReason, MatchReport, MATCH_REPORT_SCHEMA,
        };

        let pair = patch_pair();
        let table = baseline(&pair);
        let old = PeImage::from_file_bytes(&pair.old).unwrap();
        let new = PeImage::from_file_bytes(&pair.new).unwrap();
        let old_gamma = Rva(pair
            .old_rvas
            .iter()
            .find(|(n, _)| *n == "game.gamma")
            .unwrap()
            .1);
        let report_for = |old_build: String| MatchReport {
            schema: MATCH_REPORT_SCHEMA.to_owned(),
            old_build,
            new_build: sha(&pair.new),
            counts: MatchCounts::default(),
            matches: vec![MatchEntry {
                old_rva: old_gamma.0,
                new_rva: Some(expected(&pair, "game.gamma").0),
                old_id: None,
                reason: MatchReason::CallGraphWave,
                score: 10,
                confidence_margin: 5,
                leaf: false,
            }],
        };
        let roads = RoadInputs {
            matches: Some(report_for(sha(&pair.old))),
            ..RoadInputs::default()
        };
        let (_, report) = patch_with_roads(
            &table,
            &build(&pair.new, 200),
            &new,
            Some(&old),
            None,
            &PatchOptions::default(),
            &roads,
        )
        .unwrap();
        let g = entry(&report, "game.gamma");
        let gr = g.roads.as_ref().unwrap();
        assert_eq!(gr.verdict, RoadVerdict::TwoRoads, "{gr:#?}");
        assert!(gr
            .claims
            .iter()
            .any(|c| c.road == "match_builds:call_graph_wave"));
        // Without a match report, game.gamma has only its own signatures: a single,
        // unmeasured witness.
        let (_, single_report) = patch_with_roads(
            &table,
            &build(&pair.new, 200),
            &new,
            Some(&old),
            None,
            &PatchOptions::default(),
            &RoadInputs::default(),
        )
        .unwrap();
        let other = entry(&single_report, "game.gamma");
        assert_eq!(
            other.roads.as_ref().unwrap().verdict,
            RoadVerdict::SingleWitness
        );
        assert_eq!(
            other.roads.as_ref().unwrap().gate.as_deref(),
            Some("unmeasured")
        );

        let wrong = RoadInputs {
            matches: Some(report_for("a".repeat(64))),
            ..RoadInputs::default()
        };
        let err = patch_with_roads(
            &table,
            &build(&pair.new, 200),
            &new,
            Some(&old),
            None,
            &PatchOptions::default(),
            &wrong,
        )
        .unwrap_err();
        assert!(err.contains("not the baseline"), "{err}");
        let unknown = roads_with(vec![claim(
            "game.nope",
            crate::roads::Evidence::Strings,
            Rva(1),
        )]);
        assert!(patch_with_roads(
            &table,
            &build(&pair.new, 200),
            &new,
            Some(&old),
            None,
            &PatchOptions::default(),
            &unknown,
        )
        .is_err());
    }

    #[test]
    fn repairs_a_realistic_patch_and_flags_the_rest() {
        let pair = patch_pair();
        let mut table = baseline(&pair);
        // Both regeneration passes must use the verified old file, including
        // after applying a repair with another equally ranked build present.
        table.builds.insert(
            "f".repeat(64),
            sledgehammer_scan::BuildEntry {
                steam_build_id: Some(100),
                ..Default::default()
            },
        );
        let old = PeImage::from_file_bytes(&pair.old).unwrap();
        let new = PeImage::from_file_bytes(&pair.new).unwrap();
        let opts = PatchOptions {
            apply: ApplyPolicy::High,
            ..PatchOptions::default()
        };
        let (updated, report) =
            patch(&table, &build(&pair.new, 200), &new, Some(&old), &opts).unwrap();

        assert_eq!(entry(&report, "game.gamma").status, PatchStatus::Moved);
        for id in ["game.alpha", "game.beta", "game.global"] {
            let e = entry(&report, id);
            assert_eq!(e.status, PatchStatus::Repaired, "{id}: {e:#?}");
            assert_eq!(e.applied.as_deref(), Some("auto"));
            assert_eq!(e.new_rva, Some(expected(&pair, id)), "{id}");
            // The new signatures work on their own (the next unknown build uses them).
            assert_eq!(
                scan_id(&new, &updated, id).unwrap().rva,
                expected(&pair, id),
                "{id}"
            );
        }
        let delta = entry(&report, "game.delta");
        assert_eq!(delta.status, PatchStatus::NeedsReview, "{delta:#?}");
        let r = delta.repair.as_ref().unwrap();
        assert_ne!(r.confidence, Some(Confidence::High));
        assert!(r
            .candidates
            .iter()
            .any(|c| c.target == expected(&pair, "game.delta")));

        // zeta's string_ref stores a distance that is now four bytes short. The new build's
        // exception directory gives the real start, so nothing needs repair.
        let zeta = entry(&report, "game.zeta");
        assert_eq!(zeta.status, PatchStatus::Moved, "{zeta:#?}");
        assert!(zeta.checks.is_empty(), "{zeta:#?}");
        assert_eq!(zeta.new_rva, Some(expected(&pair, "game.zeta")));
        assert_eq!(
            scan_id(&new, &updated, "game.zeta").unwrap().rva,
            expected(&pair, "game.zeta")
        );

        assert_eq!(report.needs_attention, 1);
        assert_eq!(report.table_version_after, table.revision + 1);
        assert!(updated.builds.contains_key(&sha(&pair.new)));
        assert!(!updated.builds[&sha(&pair.new)]
            .offsets
            .contains_key("game.delta"));
    }

    #[test]
    fn high_confidence_does_not_override_disagreeing_locators() {
        let pair = patch_pair();
        let mut table = baseline(&pair);
        let old = PeImage::from_file_bytes(&pair.old).unwrap();
        let new = PeImage::from_file_bytes(&pair.new).unwrap();
        let id = "game.alpha";
        let offsets = &table.builds[&sha(&pair.old)].offsets;
        // This locator agreed on the previous build. A layout change now
        // leaves it pointing at a different unique, executable location.
        let mut relative = table.anchors["game.gamma"].signatures[0].clone();
        let Signature::Pattern { offset, .. } = &mut relative else {
            unreachable!()
        };
        *offset = offsets[id].0 as i32 - offsets["game.gamma"].0 as i32;
        let anchor = table.anchors.get_mut(id).unwrap();
        anchor.signatures.push(relative);
        anchor.signatures.push(Signature::StringRef {
            string: "AlphaRoutine v2".to_owned(),
            offset: -44,
            rip: None,
        });
        assert_eq!(scan_id(&old, &table, id).unwrap().rva, offsets[id]);
        assert!(scan_id(&new, &table, id)
            .unwrap_err()
            .summary()
            .contains("disagree"));
        let opts = PatchOptions {
            apply: ApplyPolicy::High,
            ..Default::default()
        };
        let (updated, report) =
            patch(&table, &build(&pair.new, 200), &new, Some(&old), &opts).unwrap();
        let row = entry(&report, id);
        assert!(row.repair.as_ref().unwrap().high().is_some());
        assert_eq!(row.status, PatchStatus::NeedsReview);
        assert_eq!(row.applied, None);
        assert!(row.checks[0].contains("disagree"));
        assert!(!updated.builds[&sha(&pair.new)].offsets.contains_key(id));
    }

    #[test]
    fn accepted_candidates_are_applied() {
        let pair = patch_pair();
        let table = baseline(&pair);
        let old = PeImage::from_file_bytes(&pair.old).unwrap();
        let new = PeImage::from_file_bytes(&pair.new).unwrap();
        let (_, first) = patch(
            &table,
            &build(&pair.new, 200),
            &new,
            Some(&old),
            &PatchOptions::default(),
        )
        .unwrap();
        let delta_pick = entry(&first, "game.delta")
            .repair
            .as_ref()
            .unwrap()
            .candidates
            .iter()
            .position(|c| c.target == expected(&pair, "game.delta"))
            .unwrap()
            + 1;
        let opts = PatchOptions {
            apply: ApplyPolicy::High,
            accept: BTreeMap::from([
                ("game.delta".to_owned(), Accept::Candidate(delta_pick)),
                (
                    "game.beta".to_owned(),
                    Accept::Function(expected(&pair, "game.beta")),
                ),
            ]),
        };
        let (updated, report) =
            patch(&table, &build(&pair.new, 200), &new, Some(&old), &opts).unwrap();
        // delta's copies are byte-identical, so a pattern cannot tell them apart:
        // accepting it must fail loudly or produce a signature that works.
        for id in ["game.beta", "game.delta"] {
            let e = entry(&report, id);
            assert_eq!(e.status, PatchStatus::Repaired, "{id}: {e:#?}");
            assert_eq!(e.applied.as_deref(), Some("accepted"));
            assert_eq!(
                scan_id(&new, &updated, id).unwrap().rva,
                expected(&pair, id)
            );
        }
        assert_eq!(report.needs_attention, 0, "{}", report.to_markdown());
    }

    #[test]
    fn a_function_with_a_copy_on_the_old_build_is_never_a_sure_repair() {
        use crate::repair::{Confidence, RepairContext, RepairOptions};

        let pair = patch_pair();
        let table = baseline(&pair);
        let offsets = &table.builds[&sha(&pair.old)].offsets;
        let body = |file: &[u8], rva: Rva| {
            let image = PeImage::from_file_bytes(file).unwrap();
            image.read(rva, 0x90).unwrap().to_vec()
        };
        let replace = |file: &[u8], rva: Rva, with: &[u8]| {
            let was = body(file, rva);
            let at = file.windows(was.len()).position(|w| w == was).unwrap();
            let mut out = file.to_vec();
            out[at..at + with.len()].copy_from_slice(with);
            out
        };
        let (beta, gamma) = (expected(&pair, "game.beta"), expected(&pair, "game.gamma"));
        // A copy of beta with one other constant. The update keeps only the copy.
        let mut copy = body(&pair.old, offsets["game.beta"]);
        copy[1] ^= 0x33;
        let new_file = replace(&pair.new, gamma, &copy);
        let new_file = replace(&new_file, beta, &[0x90; 0x90]);
        let old_with_copy = replace(&pair.old, offsets["game.gamma"], &copy);

        let new = PeImage::from_file_bytes(&new_file).unwrap();
        for (old_file, want) in [
            (&pair.old, Confidence::High),
            (&old_with_copy, Confidence::Medium),
        ] {
            let old = PeImage::from_file_bytes(old_file).unwrap();
            let options = RepairOptions::default();
            let mut ctx = RepairContext::new(&table, Some(&old), offsets, &new, &[], options);
            ctx.prepare(&["game.beta".to_owned()]);
            let repair = ctx.repair("game.beta");
            assert_eq!(repair.candidates[0].target, gamma, "{repair:#?}");
            assert_eq!(repair.confidence, Some(want), "{repair:#?}");
        }
    }

    #[test]
    fn without_the_old_exe_nothing_is_applied() {
        let pair = patch_pair();
        let table = baseline(&pair);
        let new = PeImage::from_file_bytes(&pair.new).unwrap();
        let opts = PatchOptions {
            apply: ApplyPolicy::High,
            ..PatchOptions::default()
        };
        let (_, report) = patch(&table, &build(&pair.new, 200), &new, None, &opts).unwrap();
        assert_eq!(report.count(PatchStatus::Repaired), 0);
        assert!(!report.baseline.as_ref().unwrap().exe_available);
        assert!(report.needs_attention >= 4);
    }

    #[test]
    fn markdown_and_evidence_hold_no_game_strings_or_bytes() {
        let pair = patch_pair();
        let table = baseline(&pair);
        let old = PeImage::from_file_bytes(&pair.old).unwrap();
        let new = PeImage::from_file_bytes(&pair.new).unwrap();
        let (_, report) = patch(
            &table,
            &build(&pair.new, 200),
            &new,
            Some(&old),
            &PatchOptions::default(),
        )
        .unwrap();
        let md = report.to_markdown();
        assert!(!md.contains("Routine") && !md.contains("Zeta"), "{md}");
        assert!(!md.contains(" 8B 05"), "{md}");
        for e in &report.ids {
            for a in &e.attempts {
                assert!(!a.contains("Routine"), "{a}");
            }
            for c in e.repair.iter().flat_map(|r| &r.candidates) {
                for ev in c.evidence.iter().chain(&c.notes) {
                    assert!(!ev.contains("Routine") && !ev.contains("Zeta"), "{ev}");
                }
            }
        }
    }

    #[test]
    fn drill_measures_the_matcher_on_two_builds() {
        let pair = patch_pair();
        let old = PeImage::from_file_bytes(&pair.old).unwrap();
        let new = PeImage::from_file_bytes(&pair.new).unwrap();
        let d = drill(&old, &new, 50);
        assert!(d.with_truth >= 10, "{d:#?}");
        assert_eq!(d.moved, d.with_truth);
        assert!(d.passed, "{d:#?}");
        assert_eq!(d.full.top1_correct, d.with_truth, "{d:#?}");
        assert!(d.bytes_only.high_correct > 0, "{d:#?}");
        // Nothing here calls anything and there are no classes, so the second group is empty.
        assert_eq!(d.without_string, DrillGroup::default(), "{d:#?}");
    }

    /// Two builds in which a class has two functions that are almost the same and use no
    /// string. The update rewrites the first one.
    fn builds_with_near_copies() -> (Vec<u8>, Vec<u8>) {
        use crate::use_pairs::tests::{body, code, game, Op};

        let copy = |constant| code(&[body(1, 30), vec![Op::Imm(constant)], body(2, 30)]);
        let named = |text, seed| code(&[vec![Op::Text(text)], body(seed, 30)]);
        let functions = |first| {
            vec![
                ("named", named("Player: no such item", 3)),
                ("first", first),
                ("second", copy(0x77)),
                ("other", body(4, 40)),
            ]
        };
        let classes: &[(&str, &[&str])] = &[(".?AVPlayer@@", &["first", "second", "other"])];
        let mut new = functions(body(5, 40));
        new.rotate_left(1);
        (
            game(&functions(copy(0x66)), classes, 0).0,
            game(&new, classes, 0x100).0,
        )
    }

    #[test]
    fn drill_tries_near_copies_that_use_no_string() {
        let (old, new) = builds_with_near_copies();
        let old = PeImage::from_file_bytes(&old).unwrap();
        let new = PeImage::from_file_bytes(&new).unwrap();
        let d = drill(&old, &new, 50);
        let group = &d.without_string;
        assert_eq!((group.known, group.sampled), (3, 3), "{d:#?}");
        assert_eq!((group.changed, group.moved), (1, 3), "{d:#?}");
        // "other" is found. The body of "first" is now most like "second", so an answer that
        // is sure of either copy would be a guess.
        for score in [&group.full, &group.bytes_only] {
            assert_eq!((score.high, score.high_correct), (1, 1), "{d:#?}");
        }
        assert!(d.passed, "{d:#?}");
        // The function that changed is tried first.
        let d = drill(&old, &new, 1);
        assert_eq!(d.without_string.sampled, 1, "{d:#?}");
        assert_eq!(d.without_string.changed, 1, "{d:#?}");
    }

    #[test]
    fn a_wrong_sure_answer_in_either_group_fails_the_drill() {
        let right = DrillScore {
            high: 2,
            high_correct: 2,
            ..DrillScore::default()
        };
        let wrong = DrillScore {
            high_correct: 1,
            ..right.clone()
        };
        let group = |full: &DrillScore, bytes_only: &DrillScore| DrillGroup {
            full: full.clone(),
            bytes_only: bytes_only.clone(),
            ..DrillGroup::default()
        };
        assert!(group(&right, &right).all_right());
        assert!(!group(&wrong, &right).all_right());
        assert!(!group(&right, &wrong).all_right());
    }

    #[test]
    fn a_drill_report_from_before_the_second_group_is_still_read() {
        let mut json = serde_json::to_value(DrillReport::default()).unwrap();
        json.as_object_mut().unwrap().remove("without_string");
        let report: DrillReport = serde_json::from_value(json).unwrap();
        assert_eq!(report, DrillReport::default());
    }

    #[test]
    fn rejects_unknown_accept() {
        let pair = patch_pair();
        let table = baseline(&pair);
        let new = PeImage::from_file_bytes(&pair.new).unwrap();
        let opts = PatchOptions {
            accept: BTreeMap::from([("game.nope".to_owned(), Accept::Candidate(1))]),
            ..PatchOptions::default()
        };
        assert!(patch(&table, &build(&pair.new, 200), &new, None, &opts).is_err());
    }
}
