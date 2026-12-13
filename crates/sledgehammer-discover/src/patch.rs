// Ported from fable-ext: crates/fablex-addrlib/src/patch.rs @ f52db8f
//! Patch day: regenerate an anchor table for a new game build, check every result,
//! repair what broke, and write one machine-readable report for people and agents.
//!
//! [`patch`] runs [`regenerate`](crate::regen::regenerate), then:
//!
//! * **checks** every anchor that resolved: do all of its signatures agree, and does a
//!   function anchor still land on a function start? A signature that matches but lands
//!   mid-function is the dangerous case, because nothing fails until a hook crashes.
//! * **repairs** every broken or suspect anchor with [`crate::repair`], comparing the
//!   new build with the previous one when its EXE is available locally.
//! * **applies** `high` confidence repairs (when asked) and the candidates a
//!   maintainer or agent accepted, then regenerates again so the new build's offsets
//!   are recorded.
//!
//! The [`PatchReport`] holds anchor names, RVAs,
//! scores, counts and proposed signatures only. It is safe to paste into a pull
//! request or an AI chat; game bytes and strings never appear outside signatures.

use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use crate::discover;
use crate::naming::file_sha256;
use crate::regen::{regenerate_from, DiffStatus, NewBuild};
use crate::repair::{Candidate, Confidence, Repair, RepairContext, RepairOptions};
use sledgehammer_scan::anchor::{Anchor, AnchorTable, TargetKind};
use sledgehammer_scan::pe::PeImage;
use sledgehammer_scan::rva::Rva;
use sledgehammer_scan::sig::Signature;

/// Schema identifier written into every report. A framework with its own report schema
/// replaces [`PatchReport::schema`] after [`patch`] returns.
pub const PATCH_REPORT_SCHEMA: &str = "sledgehammer.patch-report/1";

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
    let (first, diff) = regenerate_from(table, build, new_image, previous.as_deref())?;
    let baseline_entry = diff
        .baseline_sha256
        .as_ref()
        .and_then(|sha| table.builds.get(sha).map(|b| (sha.clone(), b.clone())));
    let empty = BTreeMap::new();
    let old_offsets = baseline_entry.as_ref().map_or(&empty, |(_, b)| &b.offsets);

    // Checks on everything that resolved.
    let mut checks: BTreeMap<String, Vec<String>> = BTreeMap::new();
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
    );
    ctx.prepare(&to_repair);

    let mut repairs: BTreeMap<String, Repair> = BTreeMap::new();
    let mut chosen: BTreeMap<String, (Candidate, &'static str)> = BTreeMap::new();
    for id in &to_repair {
        let mut repair = ctx.repair(id);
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
        }
        edited.validate().map_err(|e| e.to_string())?;
        let (second, diff2) = regenerate_from(&edited, build, new_image, previous.as_deref())?;
        for (id, (c, _)) in &chosen {
            let got = diff2
                .entries
                .iter()
                .find(|e| &e.id == id)
                .and_then(|e| e.new_rva);
            if got != Some(c.target) {
                return Err(format!(
                    "internal check failed: repaired {id} resolves to {got:?}, expected {}",
                    c.target
                ));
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
            // A high-confidence repair that lands on the same RVA confirms it.
            let confirmed = entry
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
    };
    Ok((final_table, report))
}

/// Resolver messages quote the pattern or string that failed. Keep the reason only.
fn scrub_attempt(a: &str) -> String {
    let mut out = String::new();
    let mut in_quote = false;
    for ch in a.chars() {
        if ch == '\'' || ch == '"' {
            if in_quote {
                out.push_str("...");
            }
            in_quote = !in_quote;
            out.push(ch);
        } else if !in_quote {
            out.push(ch);
        }
    }
    out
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
    /// `true` when every `high` answer was right in both modes.
    pub passed: bool,
}

/// Rehearses patch repair on two real builds of a game, with no anchor table: picks
/// `samples` functions on the old build that reference a unique string, finds where
/// each one truly is on the new build through that string, then asks the matcher to
/// find each one as if its signatures had broken. Counts only, safe to share.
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
    let mut ids: BTreeMap<String, Anchor> = BTreeMap::new();
    let mut old_offsets: BTreeMap<String, Rva> = BTreeMap::new();
    let mut truth: BTreeMap<String, Rva> = BTreeMap::new();
    let mut seen_functions = HashSet::new();
    for k in 0..n {
        let (text, (f, _)) = all[k * step];
        if !seen_functions.insert(*f) {
            continue;
        }
        let id = format!("drill.f{k:04}");
        report.sampled += 1;
        ids.insert(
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
        old_offsets.insert(id.clone(), Rva(*f));
        if let Some((nf, _)) = new_map.get(text) {
            truth.insert(id, Rva(*nf));
        }
    }
    report.with_truth = truth.len();
    report.moved = truth
        .iter()
        .filter(|(id, t)| old_offsets.get(*id) != Some(t))
        .count();
    let names: Vec<String> = truth.keys().cloned().collect();
    // Other samples act as the "IDs that still resolved" a real patch day has.
    let anchors: Vec<(Rva, Rva)> = truth
        .iter()
        .filter_map(|(id, t)| Some((*old_offsets.get(id)?, *t)))
        .collect();
    for (use_strings, score) in [(true, &mut report.full), (false, &mut report.bytes_only)] {
        let mut ctx = RepairContext::with_ids(
            &ids,
            Some(old),
            &old_offsets,
            new,
            &anchors,
            RepairOptions { use_strings },
        );
        ctx.prepare(&names);
        for id in &names {
            let want = truth[id];
            let r = ctx.repair(id);
            if r.candidates.is_empty() {
                score.no_candidate += 1;
                continue;
            }
            if r.candidates[0].target == want {
                score.top1_correct += 1;
            }
            if r.candidates.iter().any(|c| c.target == want) {
                score.in_candidates += 1;
            }
            if r.confidence == Some(Confidence::High) {
                score.high += 1;
                if r.candidates[0].target == want {
                    score.high_correct += 1;
                }
            }
        }
    }
    report.passed = report.with_truth > 0
        && report.full.high == report.full.high_correct
        && report.bytes_only.high == report.bytes_only.high_correct;
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::naming::file_sha256 as sha;
    use crate::regen::regenerate;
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

        // zeta still "resolves", but four bytes into its function: caught by the check.
        let zeta = entry(&report, "game.zeta");
        assert_eq!(zeta.status, PatchStatus::Suspect, "{zeta:#?}");
        assert!(zeta.checks.iter().any(|c| c.contains("function start")));
        let best = &zeta.repair.as_ref().unwrap().candidates[0];
        assert_eq!(best.target, expected(&pair, "game.zeta"));

        assert_eq!(report.needs_attention, 2);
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
                    "game.zeta".to_owned(),
                    Accept::Function(expected(&pair, "game.zeta")),
                ),
            ]),
        };
        let (updated, report) =
            patch(&table, &build(&pair.new, 200), &new, Some(&old), &opts).unwrap();
        // delta's copies are byte-identical, so a pattern cannot tell them apart:
        // accepting it must fail loudly or produce a signature that works.
        for id in ["game.zeta", "game.delta"] {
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
