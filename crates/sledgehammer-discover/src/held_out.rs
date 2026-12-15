//! The held-out check of N8 stage D (`sledgehammer.held-out/1`).
//!
//! On a real game there is no answer key. What can be measured is whether the
//! matcher's other roads agree with its strongest evidence when that evidence is
//! hidden: run `match-builds` once with every pass, once with the passes in
//! `held_out` left out (by default the RTTI slot, registry and unique-string
//! passes), and compare. For every function the full run paired through a held-out
//! pass, the blind run either names the same partner (`blind_same`), another one
//! (`blind_other`: one of the two roads is wrong) or none (`blind_none`).
//!
//! The report file lists the disagreements with their RVAs (private, per build); the
//! counts can be shared. A wrong-answer rate is only meaningful next to the number of
//! pairs it was measured on, so both are always printed together.

use serde::{Deserialize, Serialize};
use sledgehammer_scan::PeImage;

use crate::match_builds::{full_run, full_run_without, HarvestedPair, MatchReason, EXACT_PASSES};

/// Schema of a held-out report.
pub const HELD_OUT_SCHEMA: &str = "sledgehammer.held-out/1";

/// The passes stage D holds out by default.
pub const DEFAULT_HELD_OUT: [MatchReason; 3] = [
    MatchReason::ExactRttiSlot,
    MatchReason::ExactRegistry,
    MatchReason::ExactUniqueStrings,
];

/// What the blind run said about the pairs one held-out pass made.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeldOutRow {
    /// The held-out pass.
    pub road: MatchReason,
    /// Pairs the full run made through it.
    pub with_evidence: u64,
    /// Of which the blind run paired the same way.
    pub blind_same: u64,
    /// Of which the blind run paired with another function.
    pub blind_other: u64,
    /// Of which the blind run left unpaired.
    pub blind_none: u64,
}

/// One function the two runs place differently.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeldOutDisagreement {
    /// The old function.
    pub old_rva: u32,
    /// The pass that paired it in the full run.
    pub road: MatchReason,
    /// Its partner with the held-out evidence.
    pub with_evidence: u32,
    /// Its partner without it, and the pass that found that one.
    pub without: u32,
    /// The pass of the blind run.
    pub blind_road: MatchReason,
}

/// The held-out report of one pair of builds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeldOutReport {
    /// Always [`HELD_OUT_SCHEMA`].
    pub schema: String,
    /// SHA-256 of the old build.
    pub old_build: String,
    /// SHA-256 of the new build.
    pub new_build: String,
    /// The passes left out of the blind run.
    pub held_out: Vec<MatchReason>,
    /// Pairs the blind run made in all, by any pass.
    pub blind_pairs: u64,
    /// One row per held-out pass.
    pub rows: Vec<HeldOutRow>,
    /// Every function the two runs place differently. RVAs: keep the file private.
    pub disagreements: Vec<HeldOutDisagreement>,
}

/// Compares the full run's pairs through `held_out` passes with the blind run's.
/// Both are indexed by old function; `old_rva` and `new_rva` turn indices into RVAs.
pub(crate) fn compare(
    full: &[Option<(usize, MatchReason)>],
    blind: &[Option<(usize, MatchReason)>],
    held_out: &[MatchReason],
    old_rva: impl Fn(usize) -> u32,
    new_rva: impl Fn(usize) -> u32,
) -> (Vec<HeldOutRow>, Vec<HeldOutDisagreement>) {
    let mut rows: Vec<HeldOutRow> = held_out
        .iter()
        .map(|r| HeldOutRow {
            road: *r,
            with_evidence: 0,
            blind_same: 0,
            blind_other: 0,
            blind_none: 0,
        })
        .collect();
    let mut disagreements = Vec::new();
    for (u, hit) in full.iter().enumerate() {
        let Some((v, road)) = *hit else { continue };
        let Some(row) = rows.iter_mut().find(|r| r.road == road) else {
            continue;
        };
        row.with_evidence += 1;
        match blind.get(u).copied().flatten() {
            Some((w, _)) if w == v => row.blind_same += 1,
            Some((w, blind_road)) => {
                row.blind_other += 1;
                disagreements.push(HeldOutDisagreement {
                    old_rva: old_rva(u),
                    road,
                    with_evidence: new_rva(v),
                    without: new_rva(w),
                    blind_road,
                });
            }
            None => row.blind_none += 1,
        }
    }
    (rows, disagreements)
}

/// Runs the matcher with every pass and without the passes in `held_out`, and
/// reports where they differ.
///
/// # Errors
/// Invalid digests, no pass named, or a pass that is not an exact pass.
pub fn held_out_check(
    old_image: &PeImage<'_>,
    old_sha256: &str,
    new_image: &PeImage<'_>,
    new_sha256: &str,
    held_out: &[MatchReason],
) -> Result<HeldOutReport, String> {
    if held_out.is_empty() {
        return Err("name at least one pass to hold out".into());
    }
    if let Some(r) = held_out.iter().find(|r| !EXACT_PASSES.contains(r)) {
        return Err(format!(
            "{r:?} is not an exact pass; only exact passes can be held out"
        ));
    }
    let pair = HarvestedPair::new(old_image, old_sha256, new_image, new_sha256)?;
    let (old_fns, new_fns) = pair.sorted();
    let (old_cg, new_cg) = (&pair.old.call_graph, &pair.new.call_graph);
    let full = full_run(&old_fns, &new_fns, old_cg, new_cg);
    let blind = full_run_without(&old_fns, &new_fns, old_cg, new_cg, held_out);
    let (rows, disagreements) = compare(
        &full,
        &blind,
        held_out,
        |u| old_fns[u].rva,
        |v| new_fns[v].rva,
    );
    Ok(HeldOutReport {
        schema: HELD_OUT_SCHEMA.into(),
        old_build: pair.old.db.build.clone(),
        new_build: pair.new.db.build.clone(),
        held_out: held_out.to_vec(),
        blind_pairs: blind.iter().filter(|h| h.is_some()).count() as u64,
        rows,
        disagreements,
    })
}

/// Parses a comma-separated list of pass names as `match-builds` reports them
/// (`exact_rtti_slot`, ...), with the short forms `rtti_slot`, `registry` and
/// `unique_strings`.
///
/// # Errors
/// An unknown name or an empty list.
pub fn parse_passes(list: &str) -> Result<Vec<MatchReason>, String> {
    let mut out = Vec::new();
    for name in list.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let full = if name.starts_with("exact_") {
            name.to_owned()
        } else {
            format!("exact_{name}")
        };
        let reason: MatchReason = serde_json::from_value(serde_json::Value::String(full))
            .map_err(|_| format!("unknown pass {name}"))?;
        if !out.contains(&reason) {
            out.push(reason);
        }
    }
    if out.is_empty() {
        return Err("name at least one pass".into());
    }
    Ok(out)
}

/// One line per held-out pass, with the number of pairs next to every rate.
#[must_use]
pub fn summary(report: &HeldOutReport) -> String {
    let mut out = String::new();
    for r in &report.rows {
        out.push_str(&format!(
            "{:?}: {} pairs with the evidence; without it {} the same, {} elsewhere, {} unpaired\n",
            r.road, r.with_evidence, r.blind_same, r.blind_other, r.blind_none
        ));
    }
    out.push_str(&format!(
        "blind run: {} pairs in all; {} disagreement(s)",
        report.blind_pairs,
        report.disagreements.len()
    ));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_other_and_none_are_counted_per_held_out_pass() {
        use MatchReason::{CallGraphWave, ExactFingerprint, ExactRttiSlot, ExactUniqueStrings};
        let full = vec![
            Some((0, ExactRttiSlot)),
            Some((1, ExactRttiSlot)),
            Some((2, ExactUniqueStrings)),
            Some((3, ExactFingerprint)), // not held out: not counted
            None,
        ];
        let blind = vec![
            Some((0, ExactFingerprint)),
            Some((7, CallGraphWave)),
            None,
            Some((3, ExactFingerprint)),
            Some((4, CallGraphWave)),
        ];
        let (rows, dis) = compare(
            &full,
            &blind,
            &[ExactRttiSlot, ExactUniqueStrings],
            |u| 0x1000 + u as u32,
            |v| 0x2000 + v as u32,
        );
        assert_eq!(
            rows[0],
            HeldOutRow {
                road: ExactRttiSlot,
                with_evidence: 2,
                blind_same: 1,
                blind_other: 1,
                blind_none: 0
            }
        );
        assert_eq!(
            (rows[1].with_evidence, rows[1].blind_none),
            (1, 1),
            "{rows:?}"
        );
        assert_eq!(
            dis,
            vec![HeldOutDisagreement {
                old_rva: 0x1001,
                road: ExactRttiSlot,
                with_evidence: 0x2001,
                without: 0x2007,
                blind_road: CallGraphWave,
            }]
        );
    }

    #[test]
    fn pass_names_parse_in_long_and_short_form() {
        assert_eq!(
            parse_passes("rtti_slot, exact_registry,unique_strings").unwrap(),
            DEFAULT_HELD_OUT.to_vec()
        );
        assert!(parse_passes("wave").is_err());
        assert!(parse_passes(" , ").is_err());
    }
}
