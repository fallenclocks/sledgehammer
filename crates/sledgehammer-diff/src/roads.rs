//! Two roads to every ID (E8): count the independent methods that put a patch-day ID
//! at its new address, and hold back the IDs whose roads disagree.
//!
//! An ID is safe to publish without review when two methods that share no evidence put
//! it at the same address. What makes two roads independent is the evidence they rest
//! on, not the tool that walks them, so every claim is filed under one [`Evidence`]
//! row (the table in section 6.1 of the engine-knowledge doc). A string signature and
//! `match-builds`' unique-string pass are one witness, not two.
//!
//! The rule, per ID, on the address patch day would record:
//!
//! * every claim agrees and they cover two or more rows: [`RoadVerdict::TwoRoads`];
//! * every claim agrees and they cover one row: [`RoadVerdict::SingleWitness`], unless
//!   every claim on that row comes from a road that was measured on this pair of builds
//!   and missed the gate ([`crate::calibration`]), which holds the ID;
//! * any claim names another address: [`RoadVerdict::Held`]. Only that ID is held.
//!
//! A held ID gets no offset on the new build and is listed in
//! [`BuildEntry::held`](sledgehammer_scan::BuildEntry::held), which the resolver honours
//! under every policy, so the disputed signature cannot pick the winner at runtime.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use sledgehammer_scan::anchor::{Anchor, TargetKind};
use sledgehammer_scan::pe::PeImage;
use sledgehammer_scan::rva::Rva;
use sledgehammer_scan::sig::Signature;

use crate::calibration::MatchCalibration;
use crate::match_builds::{MatchReason, MatchReport};
use crate::repair::{Candidate, Source};

/// The kind of evidence a road rests on. Two claims are independent only when they are
/// in different rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Evidence {
    /// The engine's own key for the function: a registry or another table of its own.
    EngineKey,
    /// RTTI class and vtable slot.
    RttiSlot,
    /// A unique string the function references.
    Strings,
    /// Code shape: instructions, flow, constants, bytes.
    CodeShape,
    /// Callers and callees.
    CallGraph,
    /// Position: the shift of nearby IDs that did resolve.
    Position,
    /// A two-build structural diff.
    Structure,
    /// Named by a person.
    Manual,
}

impl Evidence {
    /// Stable snake_case name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EngineKey => "engine_key",
            Self::RttiSlot => "rtti_slot",
            Self::Strings => "strings",
            Self::CodeShape => "code_shape",
            Self::CallGraph => "call_graph",
            Self::Position => "position",
            Self::Structure => "structure",
            Self::Manual => "manual",
        }
    }
}

/// One road's answer for one ID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoadClaim {
    /// Which road: `signature#N`, `repair:<source>`, `match_builds:<pass>`, or the name an
    /// outside claim gave.
    pub road: String,
    /// The evidence row it rests on.
    pub evidence: Evidence,
    /// Where it puts the ID on the new build.
    pub rva: Rva,
}

/// A claim from another tool (registry carry, a pack recipe), read from a file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutsideClaim {
    /// Anchor name.
    pub id: String,
    /// Road name, such as `registry_carry` or `recipe:<name>`.
    pub road: String,
    /// The evidence row it rests on.
    pub evidence: Evidence,
    /// Where it puts the ID on the new build.
    pub rva: Rva,
}

/// What patch day may do with one ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoadVerdict {
    /// Two or more independent roads agree.
    TwoRoads,
    /// One evidence row only. Publishable when its road cleared the gate or was not
    /// measured; see [`RoadCount::gate`].
    SingleWitness,
    /// Roads disagree, or the only road was measured and missed the gate. Held back on
    /// this build; every other ID is published as usual.
    Held,
    /// Nothing puts the ID anywhere on the new build.
    NoRoad,
}

/// The roads that reached one ID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoadCount {
    /// The rule's outcome.
    pub verdict: RoadVerdict,
    /// Distinct evidence rows that agree on the recorded address.
    pub independent: usize,
    /// For a single witness: `cleared`, `missed` or `unmeasured`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gate: Option<String>,
    /// Every claim, in road order.
    pub claims: Vec<RoadClaim>,
}

/// Roads beside an ID's signatures and repair: the build matcher's result, its
/// calibration, and claims from other tools.
#[derive(Debug, Clone, Default)]
pub struct RoadInputs {
    /// `match-builds` from the baseline build to the new build.
    pub matches: Option<MatchReport>,
    /// Its calibration, for the gate.
    pub calibration: Option<MatchCalibration>,
    /// Claims from other tools.
    pub claims: Vec<OutsideClaim>,
}

impl RoadInputs {
    /// Checks that the inputs describe this pair of builds.
    ///
    /// # Errors
    /// A match report or calibration for other builds, or a claim for an unknown ID.
    pub(crate) fn check(
        &self,
        baseline: Option<&str>,
        new_build: &str,
        known: impl Fn(&str) -> bool,
    ) -> Result<(), String> {
        let same = |a: &str, b: &str| a.eq_ignore_ascii_case(b);
        for (what, old, new) in [
            self.matches
                .as_ref()
                .map(|m| ("match report", m.old_build.as_str(), m.new_build.as_str())),
            self.calibration
                .as_ref()
                .map(|c| ("calibration", c.old_build.as_str(), c.new_build.as_str())),
        ]
        .into_iter()
        .flatten()
        {
            if !same(new, new_build) {
                return Err(format!(
                    "{what} is for new build '{new}', not '{new_build}'"
                ));
            }
            match baseline {
                Some(b) if same(old, b) => {}
                Some(b) => {
                    return Err(format!(
                        "{what} is from build '{old}', not the baseline '{b}'"
                    ))
                }
                None => return Err(format!("{what} given, but the table has no baseline build")),
            }
        }
        for c in &self.claims {
            if !known(&c.id) {
                return Err(format!("claim names '{}', which is not in the table", c.id));
            }
        }
        Ok(())
    }
}

pub(crate) const fn match_row(reason: MatchReason) -> Option<Evidence> {
    match reason {
        MatchReason::ExactRttiSlot => Some(Evidence::RttiSlot),
        MatchReason::ExactRegistry => Some(Evidence::EngineKey),
        MatchReason::UniqueStrings => Some(Evidence::Strings),
        // Behaviour is read from the same code as its shape, so a byte pattern beside it is
        // no second witness.
        MatchReason::ExactFingerprint | MatchReason::Behaviour => Some(Evidence::CodeShape),
        MatchReason::CallGraphWave => Some(Evidence::CallGraph),
        MatchReason::LayoutOrder => Some(Evidence::Position),
        MatchReason::Unmatched | MatchReason::Ambiguous => None,
    }
}

const fn signature_row(sig: &Signature) -> Evidence {
    match sig {
        Signature::StringRef { .. } => Evidence::Strings,
        Signature::VtableSlot { .. } => Evidence::RttiSlot,
        Signature::RegisteredName { .. } => Evidence::EngineKey,
        _ => Evidence::CodeShape,
    }
}

const fn source_row(source: Source) -> Evidence {
    match source {
        Source::Bytes => Evidence::CodeShape,
        Source::Strings => Evidence::Strings,
        Source::Neighbor => Evidence::Position,
        Source::Manual => Evidence::Manual,
        // The structural diff reads the same uses of the object, so both are one road.
        Source::StructureDiff | Source::FieldUse => Evidence::Structure,
        // Its callers and callees are part of every proof but the slot of a method table.
        Source::Cluster | Source::Matcher => Evidence::CallGraph,
    }
}

pub(crate) fn reason_name(reason: MatchReason) -> String {
    serde_json::to_value(reason)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_else(|| format!("{reason:?}"))
}

/// Everything known about one ID on patch day.
pub(crate) struct IdRoads<'a> {
    pub(crate) id: &'a str,
    pub(crate) anchor: &'a Anchor,
    /// The ID's address on the baseline build.
    pub(crate) old_rva: Option<Rva>,
    /// Where patch day would record it.
    pub(crate) recorded: Option<Rva>,
    /// The repair candidate that was applied, if any. Its signatures were made from its
    /// target, so they are not counted again as roads of their own.
    pub(crate) applied: Option<&'a Candidate>,
}

/// Lookup of `match-builds` answers by old function start.
pub(crate) fn matches_by_old(inputs: &RoadInputs) -> BTreeMap<u32, (u32, MatchReason)> {
    inputs
        .matches
        .iter()
        .flat_map(|m| &m.matches)
        .filter_map(|e| e.new_rva.map(|n| (e.old_rva, (n, e.reason))))
        .collect()
}

/// Counts the roads to one ID and applies the rule.
pub(crate) fn count(
    ctx: &IdRoads<'_>,
    image: &PeImage<'_>,
    inputs: &RoadInputs,
    by_old: &BTreeMap<u32, (u32, MatchReason)>,
) -> RoadCount {
    let mut claims = Vec::new();
    if let Some(c) = ctx.applied {
        // The matcher's own claim is added below, on the evidence that its pass rests on.
        let claimed = ctx.old_rva.is_some_and(|o| by_old.contains_key(&o.0));
        let own = |s: &&Source| **s != Source::Matcher || !claimed;
        for &s in c.sources.iter().filter(own) {
            claims.push(RoadClaim {
                road: format!("repair:{}", format!("{s:?}").to_ascii_lowercase()),
                evidence: source_row(s),
                rva: c.target,
            });
        }
    } else {
        for (i, sig) in ctx.anchor.signatures.iter().enumerate() {
            if let Ok(rva) = sig.resolve(image) {
                claims.push(RoadClaim {
                    road: format!("signature#{i}"),
                    evidence: signature_row(sig),
                    rva,
                });
            }
        }
    }
    let mut calibrated = BTreeMap::new();
    if ctx.anchor.kind == TargetKind::Function {
        if let Some(&(new, reason)) = ctx.old_rva.and_then(|o| by_old.get(&o.0)) {
            if let Some(row) = match_row(reason) {
                let road = format!("match_builds:{}", reason_name(reason));
                if let Some(cal) = &inputs.calibration {
                    calibrated.insert(road.clone(), cal.road_clears_gate(reason));
                }
                claims.push(RoadClaim {
                    road,
                    evidence: row,
                    rva: Rva(new),
                });
            }
        }
    }
    for c in inputs.claims.iter().filter(|c| c.id == ctx.id) {
        claims.push(RoadClaim {
            road: c.road.clone(),
            evidence: c.evidence,
            rva: c.rva,
        });
    }

    let Some(at) = ctx.recorded else {
        let verdict = if claims.is_empty() {
            RoadVerdict::NoRoad
        } else {
            // Something points somewhere, but patch day records nothing: a person or the
            // patch-day agent decides.
            RoadVerdict::Held
        };
        return RoadCount {
            verdict,
            independent: 0,
            gate: None,
            claims,
        };
    };
    let disagree = claims.iter().any(|c| c.rva != at);
    let rows: BTreeSet<Evidence> = claims
        .iter()
        .filter(|c| c.rva == at)
        .map(|c| c.evidence)
        .collect();
    let independent = rows.len();
    if disagree {
        return RoadCount {
            verdict: RoadVerdict::Held,
            independent,
            gate: None,
            claims,
        };
    }
    if independent >= 2 {
        return RoadCount {
            verdict: RoadVerdict::TwoRoads,
            independent,
            gate: None,
            claims,
        };
    }
    // One row. Measured roads decide only when every claim comes from one.
    let all_measured =
        !claims.is_empty() && claims.iter().all(|c| calibrated.contains_key(&c.road));
    let (verdict, gate) = if !all_measured {
        (RoadVerdict::SingleWitness, "unmeasured")
    } else if claims.iter().all(|c| calibrated[&c.road]) {
        (RoadVerdict::SingleWitness, "cleared")
    } else {
        (RoadVerdict::Held, "missed")
    };
    RoadCount {
        verdict,
        independent,
        gate: Some(gate.to_owned()),
        claims,
    }
}

/// Builds [`OutsideClaim`]s with [`Evidence::Structure`] from statically discovered vtable
/// structural fingerprints across `old_image` and `new_image` (`S-02`).
///
/// Each claim maps an anchor ID whose baseline RVA (`old_rva_by_id`) sits at a uniquely
/// structurally matched non-ICF vtable slot onto its partner RVA in `new_image`. Because a
/// structural fingerprint is a single witness (`Evidence::Structure`), `roads::count` accepts
/// it as a second independent road alongside `CodeShape`, `Strings`, or `CallGraph`.
///
/// # Errors
/// Returns an error if either SHA-256 digest is invalid.
pub fn structural_vtable_claims(
    old_image: &PeImage<'_>,
    old_sha256: &str,
    new_image: &PeImage<'_>,
    new_sha256: &str,
    old_rva_by_id: &BTreeMap<String, Rva>,
) -> Result<Vec<OutsideClaim>, String> {
    use sledgehammer_index::address_db::harvest_image_for_db;
    use sledgehammer_index::static_vtables::{
        compute_structural_fingerprints, match_structural_vtable_slots,
    };

    let old = harvest_image_for_db(old_image, old_sha256)?;
    let new = harvest_image_for_db(new_image, new_sha256)?;
    let old_fps = compute_structural_fingerprints(&old.static_vtables, &old.db.functions);
    let new_fps = compute_structural_fingerprints(&new.static_vtables, &new.db.functions);
    let pairs =
        match_structural_vtable_slots(&old.static_vtables, &old_fps, &new.static_vtables, &new_fps);

    let mut new_by_old: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    for m in pairs {
        new_by_old
            .entry(m.old_method_rva)
            .or_default()
            .push(m.new_method_rva);
    }

    let mut claims = Vec::new();
    for (id, old_rva) in old_rva_by_id {
        if let Some(targets) = new_by_old.get(&old_rva.0) {
            let mut uniq = targets.clone();
            uniq.sort_unstable();
            uniq.dedup();
            if uniq.len() == 1 {
                claims.push(OutsideClaim {
                    id: id.clone(),
                    road: "static_vtable_structure".to_owned(),
                    evidence: Evidence::Structure,
                    rva: Rva(uniq[0]),
                });
            }
        }
    }
    Ok(claims)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::calibration::{RoadCalibration, Score, MATCH_CALIBRATION_SCHEMA};
    use crate::match_builds::{MatchCounts, MatchEntry, MATCH_REPORT_SCHEMA};
    use sledgehammer_scan::testing::{section_rva, Blob, PeBuilder, SCN_CODE};

    fn inputs(reason: MatchReason, clears: bool) -> RoadInputs {
        let calibration = MatchCalibration {
            schema: MATCH_CALIBRATION_SCHEMA.to_owned(),
            old_build: "a".repeat(64),
            new_build: "b".repeat(64),
            folds: 10,
            gate_wrong_ppm: 100.0,
            holdout_pairs: 0,
            exact_disagreements: 0,
            disagreements: Vec::new(),
            roads: vec![RoadCalibration {
                road: reason,
                method: "holdout".to_owned(),
                answered: 1,
                score: Score::default(),
                unscored: 0,
                wrong_ppm_upper: 1e6,
                clears_gate: clears,
            }],
            pairs: Vec::new(),
        };
        RoadInputs {
            matches: Some(MatchReport {
                schema: MATCH_REPORT_SCHEMA.to_owned(),
                old_build: "a".repeat(64),
                new_build: "b".repeat(64),
                counts: MatchCounts::default(),
                matches: vec![MatchEntry {
                    old_rva: 0x1000,
                    new_rva: Some(0x1100),
                    old_id: None,
                    reason,
                    score: 1,
                    confidence_margin: 1,
                    leaf: false,
                }],
            }),
            calibration: Some(calibration),
            claims: Vec::new(),
        }
    }

    #[test]
    fn a_lone_measured_road_must_clear_the_gate() {
        let exe = PeBuilder::new()
            .section(".text", SCN_CODE, Blob::code(section_rva(0), 0x100).bytes)
            .build_file();
        let image = PeImage::from_file_bytes(&exe).unwrap();
        // No signature resolves here, so the matcher is the only road.
        let anchor = Anchor::new(TargetKind::Function, Vec::new());
        let ctx = IdRoads {
            id: "x",
            anchor: &anchor,
            old_rva: Some(Rva(0x1000)),
            recorded: Some(Rva(0x1100)),
            applied: None,
        };
        for (clears, verdict, gate) in [
            (false, RoadVerdict::Held, "missed"),
            (true, RoadVerdict::SingleWitness, "cleared"),
        ] {
            let inputs = inputs(MatchReason::CallGraphWave, clears);
            let by_old = matches_by_old(&inputs);
            let c = count(&ctx, &image, &inputs, &by_old);
            assert_eq!(c.verdict, verdict);
            assert_eq!(c.gate.as_deref(), Some(gate));
            assert_eq!(c.claims[0].evidence, Evidence::CallGraph);
        }
    }
}
