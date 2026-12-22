//! Hold-out calibration of `match-builds` and the publish gate (E6), report
//! `sledgehammer.match-calibration/1`.
//!
//! The question "may a table carried to a new build be published without review?" is
//! answered here with counts and a bound, per road, on every pair of builds, with no
//! outside answer key:
//!
//! * **Exact roads against each other.** Each exact pass (RTTI slot, registry, unique
//!   strings, unique fingerprint) runs alone over every function. Where two of them
//!   answer for the same old function, each is a witness for the other: they rest on
//!   different evidence (see the engine-knowledge doc, section 6.1). A pass is scored
//!   right where every other answering pass names the same partner and wrong where any
//!   names another. A disagreement means at least one pass is wrong there; the matcher
//!   pairs neither side ([`crate::match_builds`] leaves them ambiguous). Each one is
//!   counted in [`MatchCalibration::exact_disagreements`] and listed in
//!   [`MatchCalibration::disagreements`] so the weaker evidence can be found and fixed.
//! * **Behaviour against the exact roads.** What the functions do, asked about every
//!   function, is scored the same way. It reads class names and strings among other
//!   things, and the functions it is needed for are the ones no exact pass placed, so
//!   this flatters it.
//! * **The call-graph road by hold-out.** The full matcher's exact answers are split
//!   into stable folds ([`fold_of`]). For each fold, the call-graph pass runs seeded
//!   with the other folds only, and its answers for the hidden functions are scored
//!   against the exact answers. This flatters the pass: the hidden functions are ones
//!   that have an exact anchor, and the pass exists for those that do not. Treat it as
//!   a ceiling, and use an answer key (E7) where one exists.
//! * **Pairs of roads.** Where two exact roads agree, a third exact road, where one
//!   answered, scores the agreeing pair.
//!
//! Every road with scored answers gets a one-sided 95% upper bound on its wrong rate
//! ([`upper_bound_95`]). A road clears the gate when that bound is at or under
//! [`CalibrationOptions::gate_wrong_ppm`] (100 per million by default, decision 8 of
//! the doc, to be tightened once answer-key figures exist). A road that cannot clear
//! the gate, including one with too few scored answers, needs a second witness for each
//! ID it alone supports. This file never publishes anything; a maintainer's merge still
//! decides what reaches players.
//!
//! The report holds counts and road names only: no address, no name, no game byte.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sledgehammer_scan::pe::PeImage;

use crate::match_builds::{
    full_run, wave_from_seeds, ExactConflicts, HarvestedPair, MatchReason, MatchReport,
    EXACT_PASSES,
};

/// Old index, new index.
type Pair = (usize, usize);

/// Schema identifier of [`MatchCalibration`].
pub const MATCH_CALIBRATION_SCHEMA: &str = "sledgehammer.match-calibration/1";

/// Default gate: a road may stand alone when its 95% upper bound on wrong answers is
/// at most this many per million (decision 8 of the engine-knowledge doc).
pub const DEFAULT_GATE_WRONG_PPM: f64 = 100.0;

/// Default number of hold-out folds.
pub const DEFAULT_FOLDS: u32 = 10;

/// How to calibrate.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CalibrationOptions {
    /// Hold-out folds for the call-graph road (`2..=100`).
    pub folds: u32,
    /// Gate on the 95% upper bound of a road's wrong rate, per million.
    pub gate_wrong_ppm: f64,
}

impl Default for CalibrationOptions {
    fn default() -> Self {
        Self {
            folds: DEFAULT_FOLDS,
            gate_wrong_ppm: DEFAULT_GATE_WRONG_PPM,
        }
    }
}

/// One road's figures on this pair of builds.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoadCalibration {
    /// The road: a [`MatchReason`] of `match-builds`.
    pub road: MatchReason,
    /// How the road was scored: `cross_exact` or `holdout`.
    pub method: String,
    /// Old functions the road answered for (alone, or in the full run for the wave).
    pub answered: u64,
    /// Scored outcomes.
    pub score: Score,
    /// Answers with no witness to score them against.
    pub unscored: u64,
    /// One-sided 95% upper bound on the wrong rate, per million (`1e6` with no scored
    /// answer).
    pub wrong_ppm_upper: f64,
    /// `true` when the bound is at or under the gate: the road may stand alone.
    pub clears_gate: bool,
}

/// Two exact roads that answered for the same old functions.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairCalibration {
    /// The two roads, in pass order.
    pub roads: [MatchReason; 2],
    /// Old functions both answered for.
    pub both_answered: u64,
    /// Of those, how many they named the same partner for.
    pub agreed: u64,
    /// Of those, how many they named different partners for. Each is a defect.
    pub disagreed: u64,
    /// Agreeing answers scored by a third exact road.
    pub score: Score,
    /// 95% upper bound on the agreeing pair's wrong rate, per million.
    pub wrong_ppm_upper: f64,
    /// `true` when the bound is at or under the gate.
    pub clears_gate: bool,
}

/// One old function the exact passes contradict each other on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExactDisagreement {
    /// The old function's RVA.
    pub old_rva: u32,
    /// Each exact pass that answered, with the new RVA it named.
    pub answers: Vec<ExactAnswer>,
}

/// What one exact pass, run alone, said for an old function.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExactAnswer {
    /// The pass.
    pub road: MatchReason,
    /// The new RVA it named.
    pub new_rva: u32,
}

/// Calibration of one `match-builds` run (`sledgehammer.match-calibration/1`). Counts
/// only, written beside the match report so the report's strict schema stays as is.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MatchCalibration {
    /// [`MATCH_CALIBRATION_SCHEMA`].
    pub schema: String,
    /// Lowercase SHA-256 of the old build.
    pub old_build: String,
    /// Lowercase SHA-256 of the new build.
    pub new_build: String,
    /// Hold-out folds used.
    pub folds: u32,
    /// The gate, per million.
    pub gate_wrong_ppm: f64,
    /// Exact answers of the full run that seeded the hold-out.
    pub holdout_pairs: u64,
    /// Old functions for which two exact passes, each run alone, name different
    /// partners, or name a partner another pass gives to a different old function.
    /// The matcher leaves every one of them ambiguous.
    pub exact_disagreements: u64,
    /// Those old functions, with what each exact pass said, for finding the pass at
    /// fault. For the log only ([`summary`]): the file stays counts only.
    #[serde(skip)]
    pub disagreements: Vec<ExactDisagreement>,
    /// Per road, in pass order.
    pub roads: Vec<RoadCalibration>,
    /// Per pair of exact roads that answered together at least once.
    pub pairs: Vec<PairCalibration>,
}

impl MatchCalibration {
    /// The road's figures, if it was calibrated.
    #[must_use]
    pub fn road(&self, road: MatchReason) -> Option<&RoadCalibration> {
        self.roads.iter().find(|r| r.road == road)
    }

    /// Whether answers from `road` alone may be published on this pair of builds.
    /// `false` for a road that was not calibrated.
    #[must_use]
    pub fn road_clears_gate(&self, road: MatchReason) -> bool {
        self.road(road).is_some_and(|r| r.clears_gate)
    }

    /// Whether `a` and `b` agreeing may be published. Two exact roads that rest on
    /// different evidence count as independent witnesses unless they were measured to
    /// disagree on this pair of builds, or a third road found their agreement wrong too
    /// often.
    #[must_use]
    pub fn pair_is_trusted(&self, a: MatchReason, b: MatchReason) -> bool {
        if a == b {
            return false;
        }
        let pair = self
            .pairs
            .iter()
            .find(|p| p.roads.contains(&a) && p.roads.contains(&b));
        match pair {
            Some(p) => p.disagreed == 0 && (p.score.wrong == 0 || p.clears_gate),
            None => true,
        }
    }
}

/// Matches `old_image` to `new_image` and calibrates every road. Returns the ordinary
/// match report (identical to [`crate::match_builds::match_builds`]) and its
/// calibration.
///
/// # Errors
/// Invalid digests, or `folds` outside `2..=100`, or a gate that is not a finite
/// number in `0..=1e6`.
pub fn match_and_calibrate(
    old_image: &PeImage<'_>,
    old_sha256: &str,
    new_image: &PeImage<'_>,
    new_sha256: &str,
    options: CalibrationOptions,
) -> Result<(MatchReport, MatchCalibration), String> {
    if !(2..=100).contains(&options.folds) {
        return Err(format!("folds must be 2..=100, got {}", options.folds));
    }
    if !options.gate_wrong_ppm.is_finite() || !(0.0..=1e6).contains(&options.gate_wrong_ppm) {
        return Err("gate must be a number of wrong answers per million, 0..=1000000".into());
    }
    let pair = HarvestedPair::new(old_image, old_sha256, new_image, new_sha256)?;
    let report = pair.report();
    let (old_fns, new_fns) = pair.sorted();
    let gate = options.gate_wrong_ppm;

    // Exact passes alone.
    let conflicts = ExactConflicts::find(&old_fns, &new_fns);
    let alone = &conflicts.alone;

    let mut roads = Vec::with_capacity(EXACT_PASSES.len() + 2);
    let mut disagreements = Vec::new();
    for (u, _) in conflicts
        .contested_old
        .iter()
        .enumerate()
        .filter(|(_, c)| **c)
    {
        disagreements.push(ExactDisagreement {
            old_rva: old_fns[u].rva,
            answers: alone
                .iter()
                .filter_map(|(road, a)| {
                    a[u].map(|v| ExactAnswer {
                        road: *road,
                        new_rva: new_fns[v].rva,
                    })
                })
                .collect(),
        });
    }
    let exact_disagreements = disagreements.len() as u64;
    // Scores one road's answers for every old function against the exact passes, leaving
    // out the pass at `own`.
    let cross_exact = |road: MatchReason, answers: &[Option<usize>], own: Option<usize>| {
        let mut score = Score::default();
        let mut answered = 0u64;
        let mut unscored = 0u64;
        for (u, said) in answers.iter().enumerate() {
            let others: Vec<usize> = alone
                .iter()
                .enumerate()
                .filter(|&(j, _)| Some(j) != own)
                .filter_map(|(_, (_, a))| a[u])
                .collect();
            answered += u64::from(said.is_some());
            match (said, others.first()) {
                (Some(_), None) => unscored += 1,
                (None, Some(_)) => score.declined += 1,
                (Some(v), Some(_)) => {
                    if others.iter().all(|o| o == v) {
                        score.right += 1;
                    } else {
                        score.wrong += 1;
                    }
                }
                (None, None) => {}
            }
        }
        road_row(road, "cross_exact", answered, score, unscored, gate)
    };
    for (i, (road, answers)) in alone.iter().enumerate() {
        roads.push(cross_exact(*road, answers, Some(i)));
    }
    let mut behaves = vec![None; old_fns.len()];
    for p in &pair.behaviour {
        behaves[p.old] = Some(p.new);
    }
    roads.push(cross_exact(MatchReason::Behaviour, &behaves, None));

    // The call-graph road by hold-out over the full run's exact answers.
    let full = full_run(
        &old_fns,
        &new_fns,
        &pair.old.call_graph,
        &pair.new.call_graph,
        &pair.behaviour,
    );
    let truth: Vec<(usize, usize)> = full
        .iter()
        .enumerate()
        .filter_map(|(u, h)| {
            h.filter(|(_, r)| EXACT_PASSES.contains(r))
                .map(|(v, _)| (u, v))
        })
        .collect();
    let mut wave = Score::default();
    for fold in 0..options.folds {
        let (hidden, seeds): (Vec<Pair>, Vec<Pair>) = truth
            .iter()
            .partition(|&&(u, _)| fold_of(old_fns[u].rva, options.folds) == fold);
        if hidden.is_empty() {
            continue;
        }
        let said = wave_from_seeds(
            &old_fns,
            &new_fns,
            &pair.old.call_graph,
            &pair.new.call_graph,
            &seeds,
        );
        for (u, v) in hidden {
            wave.add(said[u].map(|i| new_fns[i].rva), new_fns[v].rva);
        }
    }
    let wave_answered = full
        .iter()
        .filter(|h| matches!(h, Some((_, MatchReason::CallGraphWave))))
        .count() as u64;
    roads.push(road_row(
        MatchReason::CallGraphWave,
        "holdout",
        wave_answered,
        wave,
        wave_answered,
        gate,
    ));

    // Pairs of exact roads, scored by a third.
    let mut pairs = Vec::new();
    for i in 0..alone.len() {
        for j in i + 1..alone.len() {
            let mut row = PairCalibration {
                roads: [alone[i].0, alone[j].0],
                both_answered: 0,
                agreed: 0,
                disagreed: 0,
                score: Score::default(),
                wrong_ppm_upper: 1e6,
                clears_gate: false,
            };
            for u in 0..old_fns.len() {
                let (Some(a), Some(b)) = (alone[i].1[u], alone[j].1[u]) else {
                    continue;
                };
                row.both_answered += 1;
                if a != b {
                    row.disagreed += 1;
                    continue;
                }
                row.agreed += 1;
                let third: Vec<usize> = alone
                    .iter()
                    .enumerate()
                    .filter(|&(k, _)| k != i && k != j)
                    .filter_map(|(_, (_, ans))| ans[u])
                    .collect();
                if let Some(&t) = third.first() {
                    if third.iter().all(|&x| x == t) {
                        row.score.add(Some(new_fns[a].rva), new_fns[t].rva);
                    } else {
                        row.score.wrong += 1;
                    }
                }
            }
            if row.both_answered == 0 {
                continue;
            }
            row.wrong_ppm_upper = row.score.wrong_ppm_upper();
            row.clears_gate = row.score.right + row.score.wrong > 0 && row.score.publishable(gate);
            pairs.push(row);
        }
    }

    let calibration = MatchCalibration {
        schema: MATCH_CALIBRATION_SCHEMA.to_owned(),
        old_build: report.old_build.clone(),
        new_build: report.new_build.clone(),
        folds: options.folds,
        gate_wrong_ppm: gate,
        holdout_pairs: truth.len() as u64,
        exact_disagreements,
        disagreements,
        roads,
        pairs,
    };
    Ok((report, calibration))
}

fn road_row(
    road: MatchReason,
    method: &str,
    answered: u64,
    score: Score,
    unscored: u64,
    gate: f64,
) -> RoadCalibration {
    let scored = score.right + score.wrong;
    RoadCalibration {
        road,
        method: method.to_owned(),
        answered,
        score,
        unscored,
        wrong_ppm_upper: score.wrong_ppm_upper(),
        clears_gate: scored > 0 && score.publishable(gate),
    }
}

/// A count of scored outcomes, rendered as text for a log.
#[must_use]
pub fn summary(c: &MatchCalibration) -> String {
    let mut by_road = BTreeMap::new();
    for r in &c.roads {
        by_road.insert(
            format!("{:?}", r.road),
            format!(
                "right={} wrong={} declined={} bound={:.1}ppm {}",
                r.score.right,
                r.score.wrong,
                r.score.declined,
                r.wrong_ppm_upper,
                if r.clears_gate {
                    "clears"
                } else {
                    "needs a second witness"
                }
            ),
        );
    }
    let mut out = format!(
        "calibration (gate {} ppm, {} folds, {} hold-out pairs, {} exact disagreements)",
        c.gate_wrong_ppm, c.folds, c.holdout_pairs, c.exact_disagreements
    );
    for (road, line) in by_road {
        out.push_str(&format!("\n  {road:20} {line}"));
    }
    for d in &c.disagreements {
        let said: Vec<String> = d
            .answers
            .iter()
            .map(|a| format!("{:?}=0x{:x}", a.road, a.new_rva))
            .collect();
        out.push_str(&format!(
            "\n  disagreement old=0x{:x}: {} (left ambiguous)",
            d.old_rva,
            said.join(" ")
        ));
    }
    out
}

/// What the matcher said about pairs with a known answer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Score {
    /// It named the right partner.
    pub right: u64,
    /// It named a wrong partner. The only dangerous outcome.
    pub wrong: u64,
    /// It declined to answer.
    pub declined: u64,
}

impl Score {
    /// Adds one outcome: what the matcher said, and the true partner.
    pub fn add(&mut self, said: Option<u32>, truth: u32) {
        match said {
            Some(rva) if rva == truth => self.right += 1,
            Some(_) => self.wrong += 1,
            None => self.declined += 1,
        }
    }

    /// Share of known pairs the matcher answered correctly, in basis points.
    #[must_use]
    pub fn recall_bps(&self) -> u32 {
        let all = self.right + self.wrong + self.declined;
        (self.right * 10_000).checked_div(all).unwrap_or(0) as u32
    }

    /// 95% upper bound on the share of answers that are wrong, in parts per million.
    #[must_use]
    pub fn wrong_ppm_upper(&self) -> f64 {
        upper_bound_95(self.wrong, self.right + self.wrong) * 1e6
    }

    /// Whether answers of this kind may be published without review.
    #[must_use]
    pub fn publishable(&self, max_wrong_ppm: f64) -> bool {
        self.wrong_ppm_upper() <= max_wrong_ppm
    }
}

/// A stable fold number for an old-build RVA, so a rerun hides the same functions.
#[must_use]
pub fn fold_of(old_rva: u32, folds: u32) -> u32 {
    let mut z = u64::from(old_rva).wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    ((z ^ (z >> 31)) % u64::from(folds.max(1))) as u32
}

/// One-sided 95% upper bound on a true error rate after `errors` in `trials`
/// (Clopper-Pearson): the rate at which seeing this few errors has probability 5%.
/// With no errors it is `1 - 0.05^(1/trials)`, close to `3 / trials`.
#[must_use]
pub fn upper_bound_95(errors: u64, trials: u64) -> f64 {
    if trials == 0 || errors >= trials {
        return 1.0;
    }
    let (mut low, mut high) = (0.0f64, 1.0f64);
    for _ in 0..200 {
        let mid = f64::midpoint(low, high);
        if at_most(errors, trials, mid) > 0.05 {
            low = mid;
        } else {
            high = mid;
        }
    }
    high
}

/// Probability of at most `k` errors in `n` trials at error rate `p`.
fn at_most(k: u64, n: u64, p: f64) -> f64 {
    if p <= 0.0 {
        return 1.0;
    }
    if p >= 1.0 {
        return if k >= n { 1.0 } else { 0.0 };
    }
    let (ln_p, ln_q) = (p.ln(), (-p).ln_1p());
    let mut ln_choose = 0.0f64;
    let mut terms = Vec::with_capacity(k as usize + 1);
    for i in 0..=k {
        if i > 0 {
            ln_choose += ((n - i + 1) as f64).ln() - (i as f64).ln();
        }
        terms.push(ln_choose + i as f64 * ln_p + (n - i) as f64 * ln_q);
    }
    let top = terms.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    let sum: f64 = terms.iter().map(|t| (t - top).exp()).sum();
    (top + sum.ln()).exp().min(1.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_errors_gives_the_closed_form() {
        for n in [10u64, 304, 140_623, 1_032_136] {
            let closed = 1.0 - 0.05f64.powf(1.0 / n as f64);
            let got = upper_bound_95(0, n);
            assert!(
                (got - closed).abs() <= closed * 1e-9,
                "{n}: {got} vs {closed}"
            );
        }
        // The sizes the doc quotes.
        assert!((upper_bound_95(0, 304) * 1e6 - 9806.0).abs() < 1.0);
        assert!((upper_bound_95(0, 140_623) * 1e6 - 21.30).abs() < 0.01);
        assert!((upper_bound_95(0, 1_032_136) * 1e6 - 2.902).abs() < 0.001);
    }

    #[test]
    fn the_bound_sits_where_the_observation_has_probability_five_percent() {
        for (k, n) in [
            (1u64, 100u64),
            (5, 100),
            (3, 10_000),
            (40, 250_000),
            (900, 1_000_000),
        ] {
            let bound = upper_bound_95(k, n);
            assert!(
                (at_most(k, n, bound) - 0.05).abs() < 1e-9,
                "{k}/{n}: {bound}"
            );
            assert!(bound > k as f64 / n as f64);
        }
        // A textbook value: 1 error in 100 trials.
        assert!((upper_bound_95(1, 100) - 0.04656).abs() < 1e-5);
        assert_eq!(upper_bound_95(0, 0), 1.0);
        assert_eq!(upper_bound_95(7, 7), 1.0);
    }

    #[test]
    fn a_small_answer_key_cannot_clear_a_strict_gate() {
        let mut small = Score::default();
        for rva in 0..304 {
            small.add(Some(rva), rva);
        }
        assert_eq!(small.recall_bps(), 10_000);
        assert!(!small.publishable(100.0), "{}", small.wrong_ppm_upper());
        let large = Score {
            right: 140_623,
            wrong: 0,
            declined: 9_000,
        };
        assert!(large.publishable(100.0));
        let one_wrong = Score {
            right: 140_622,
            wrong: 1,
            declined: 9_000,
        };
        assert!(one_wrong.publishable(100.0) && !one_wrong.publishable(30.0));
        let mut mixed = Score::default();
        mixed.add(Some(5), 6);
        mixed.add(None, 6);
        assert_eq!(
            mixed,
            Score {
                right: 0,
                wrong: 1,
                declined: 1
            }
        );
    }

    #[test]
    fn folds_are_stable_and_even() {
        let mut counts = [0u32; 10];
        for rva in (0x1000..0x40_0000).step_by(16) {
            counts[fold_of(rva, 10) as usize] += 1;
            assert_eq!(fold_of(rva, 10), fold_of(rva, 10));
        }
        let (min, max) = (counts.iter().min().unwrap(), counts.iter().max().unwrap());
        assert!(f64::from(*max) / f64::from(*min) < 1.05, "{counts:?}");
        assert_eq!(fold_of(0x1234, 0), 0);
    }
}
