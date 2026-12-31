//! Whole-binary multi-pass build matcher (`sledgehammer.match-builds/1`) and
//! monotonic [`AddressDb`] patch-day migration.
//!
//! Runs strictly in `O(N log N)` time across 256k-function executables, enforces a strict
//! bijection (`old_to_new` and `new_to_old`), and fails closed on ties or conflicts.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use sledgehammer_scan::anchor::is_valid_sha256;
use sledgehammer_scan::pe::PeImage;
use sledgehammer_scan::rtti::{
    assess_rtti_trust, assess_rtti_trust_pair, enumerate_classes, RttiTrust,
};
use sledgehammer_scan::rva::Rva;

use sledgehammer_index::address_db::{
    compute_counts, export_runtime_table, harvest_image_for_db, AddressDb, FunctionRecord,
    VtableRecord, ADDRESS_DB_SCHEMA,
};
use sledgehammer_index::callgraph::CallGraph;

use crate::behaviour::{self, Pair};

/// Schema identifier for serialized two-build match reports.
pub const MATCH_REPORT_SCHEMA: &str = "sledgehammer.match-builds/1";

const MIN_EXACT_FP_BYTES: u32 = 16;
const MAX_WAVE_ROUNDS: usize = 8;
const MAX_HUB_DEGREE: usize = 256;
const MIN_WAVE_SCORE: u32 = 6;
const MIN_WAVE_MARGIN: u32 = 3;
const MAX_PRUNE_ROUNDS: usize = 16;
const MAX_LAYOUT_ROUNDS: usize = 4;
/// Longest run of unmatched functions between two neighbours the layout pass pairs.
const MAX_LAYOUT_GAP: usize = 60;
/// How far two neighbouring pairs may drift apart and still count as in order.
const MAX_LAYOUT_DRIFT: usize = 12;
/// Neighbouring pairs in order, per thousand, before layout counts as evidence. Builds
/// linked the same way measure 940 or more, relinked ones about 300.
const MIN_LAYOUT_KEPT: usize = 900;
/// Fewest pairs that can say whether the two builds share a layout.
const MIN_LAYOUT_PAIRS: usize = 32;

/// Classification explaining why an old function matched, stayed unmatched, or failed closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchReason {
    /// Matched by a globally unique primary RTTI `(decorated_class, slot)` hash.
    ExactRttiSlot,
    /// Matched by a globally unique engine registry entry hash.
    ExactRegistry,
    /// Matched by a globally unique referenced string-hash set (or unique string with
    /// compatible size). Not an exact grade: a string can move to another function (a
    /// new helper, or a caller it was inlined into) and nothing in the binary shows the
    /// move. On Godot 4.4 -> 4.5 about 0.6% of these pairs were wrong after every check.
    /// Reports written before the grade changed say `exact_unique_strings`.
    #[serde(alias = "exact_unique_strings")]
    UniqueStrings,
    /// Matched by a unique body, control-flow and constant fingerprint with no mnemonic twin.
    ExactFingerprint,
    /// Matched by iterative bijective call-graph wave propagation.
    CallGraphWave,
    /// Matched by its place between two matched neighbours and an equal instruction
    /// shape, in builds whose function order survived. Not an exact grade.
    LayoutOrder,
    /// Does the same as its partner when both run in an interpreter on made-up inputs,
    /// and clearly more alike than any other function. For what the passes before could
    /// not place. Not an exact grade.
    Behaviour,
    /// No compatible candidate found in the new build.
    Unmatched,
    /// Competing candidates tied or violated mutual-agreement margin (fail-closed).
    Ambiguous,
}

/// Match outcome for one old-build primary function.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MatchEntry {
    /// Function start RVA in the old build.
    pub old_rva: u32,
    /// Matched function start RVA in the new build, or `None` when unmatched/ambiguous.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_rva: Option<u32>,
    /// Preserved [`FunctionRecord::id`] when migrating an existing [`AddressDb`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_id: Option<u64>,
    /// Pass or failure classification for this function.
    pub reason: MatchReason,
    /// Composite confidence score (`0` when unmatched).
    pub score: u32,
    /// Margin over the runner-up candidate (`0` when unmatched/ambiguous).
    pub confidence_margin: u32,
    /// `true` when the old function has no unwind data ([`FunctionRecord::leaf`]).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub leaf: bool,
}

/// Shareable aggregate match counts across two builds.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MatchCounts {
    /// Active functions in the old build.
    pub old_functions: usize,
    /// Active functions in the new build.
    pub new_functions: usize,
    /// Total old functions uniquely matched to a new function.
    pub matched_total: usize,
    /// Matched in Pass 1a via unique RTTI `(class_hash, slot)`.
    pub matched_rtti_slot: usize,
    /// Matched in Pass 1b via unique registry name hash.
    pub matched_registry: usize,
    /// Matched in Pass 1c via unique string-ref hash set or unique string (not exact).
    pub matched_strings: usize,
    /// Matched in Pass 1d via unique structural fingerprint (`size >= 16`).
    pub matched_fingerprint: usize,
    /// Matched in Pass 2 via iterative call-graph wave propagation.
    pub matched_callgraph_wave: usize,
    /// Matched in Pass 3 via function order between matched neighbours (not exact).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub matched_layout_order: usize,
    /// Matched by what the function does with made-up inputs (not exact).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub matched_behaviour: usize,
    /// Call-graph pairs undone because the old or the new function does what a
    /// different one does (counted in `ambiguous`).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub contradicted_by_behaviour: usize,
    /// Left unresolved because candidates tied or lacked margin.
    pub ambiguous: usize,
    /// Left unresolved because no viable candidate existed.
    pub unmatched: usize,
    /// Match rate in basis points (`0..=10000`).
    pub match_rate_bps: u32,
    /// Old functions with no unwind data, included in `old_functions`.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub old_leaf_functions: usize,
    /// Of those, how many were matched.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub matched_leaf: usize,
    /// Old functions two exact passes paired differently, left ambiguous (counted in
    /// `ambiguous`).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub contested_exact: usize,
    /// Pairs undone because the neighbours of the old function did not line up
    /// with those of its partner (counted in `ambiguous`).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub contradicted: usize,
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde passes a reference
fn is_zero(n: &usize) -> bool {
    *n == 0
}

/// Whole-binary two-build matching report (`sledgehammer.match-builds/1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MatchReport {
    /// Schema identifier ([`MATCH_REPORT_SCHEMA`]).
    pub schema: String,
    /// Lowercase 64-hex SHA-256 of the old build.
    pub old_build: String,
    /// Lowercase 64-hex SHA-256 of the new build.
    pub new_build: String,
    /// Aggregate shareable counts.
    pub counts: MatchCounts,
    /// Per-function match results sorted by `old_rva`.
    pub matches: Vec<MatchEntry>,
}

#[derive(Clone, Copy)]
struct MatchHit {
    new_idx: usize,
    reason: MatchReason,
    score: u32,
    margin: u32,
}

#[derive(Clone, Copy)]
struct CandidateScore {
    u: u32,
    v: u32,
    score: u32,
    /// `false` when the only support is one shared neighbour plus a similar size.
    admissible: bool,
}

#[derive(Clone, Copy, Default)]
struct TopTwo {
    best_u: u32,
    best_score: u32,
    second_score: u32,
}

impl TopTwo {
    fn observe(&mut self, u: u32, score: u32) {
        if score > self.best_score {
            self.second_score = self.best_score;
            self.best_score = score;
            self.best_u = u;
        } else if score > self.second_score {
            self.second_score = score;
        }
    }
}

struct DenseAdjacency {
    callees: Vec<Vec<u32>>,
    callers: Vec<Vec<u32>>,
}

impl DenseAdjacency {
    fn build(fns: &[&FunctionRecord], cg: &CallGraph) -> Self {
        let mut rva_to_idx: HashMap<u32, u32> = HashMap::with_capacity(fns.len());
        for (idx, f) in fns.iter().enumerate() {
            rva_to_idx.insert(f.rva, idx as u32);
        }
        let mut callees = Vec::with_capacity(fns.len());
        let mut callers = Vec::with_capacity(fns.len());
        for f in fns {
            let rva = Rva(f.rva);
            let mut ce: Vec<u32> = cg
                .callees(rva)
                .into_iter()
                .filter_map(|t| rva_to_idx.get(&t.0).copied())
                .collect();
            ce.sort_unstable();
            ce.dedup();
            callees.push(ce);

            let mut cr: Vec<u32> = cg
                .callers(rva)
                .into_iter()
                .filter_map(|s| rva_to_idx.get(&s.0).copied())
                .collect();
            cr.sort_unstable();
            cr.dedup();
            callers.push(cr);
        }
        Self { callees, callers }
    }
}

/// The functions of both builds in address order. The matcher's own lists may be in ID
/// order, which appends functions found late.
struct LayoutOrder {
    /// Function index at each place, by RVA.
    old_at: Vec<usize>,
    new_at: Vec<usize>,
    /// Place of each new function index.
    new_place: Vec<usize>,
}

impl LayoutOrder {
    fn of(old_fns: &[&FunctionRecord], new_fns: &[&FunctionRecord]) -> Self {
        let by_rva = |fns: &[&FunctionRecord]| {
            let mut at: Vec<usize> = (0..fns.len()).collect();
            at.sort_unstable_by_key(|&i| fns[i].rva);
            at
        };
        let new_at = by_rva(new_fns);
        let mut new_place = vec![0; new_fns.len()];
        for (place, &v) in new_at.iter().enumerate() {
            new_place[v] = place;
        }
        Self {
            old_at: by_rva(old_fns),
            new_at,
            new_place,
        }
    }

    /// The pairs `partner` names, as places in both builds, in the old build's order.
    fn pairs(&self, partner: impl Fn(usize) -> Option<usize>) -> Vec<(usize, usize)> {
        self.old_at
            .iter()
            .enumerate()
            .filter_map(|(place, &u)| partner(u).map(|v| (place, self.new_place[v])))
            .collect()
    }
}

struct MatchState<'a> {
    old_fns: Vec<&'a FunctionRecord>,
    new_fns: Vec<&'a FunctionRecord>,
    old_match: Vec<Option<MatchHit>>,
    new_matched_to: Vec<Option<usize>>,
    ambiguous_flag: Vec<bool>,
    /// Old functions that two exact passes, each run alone, pair differently (or pair
    /// with a new function another pass gives to someone else). Never committed.
    contested_old: Vec<bool>,
    /// New functions on the other side of such a disagreement. Never committed.
    contested_new: Vec<bool>,
    /// Pairs undone because their neighbours contradicted them.
    contradicted: usize,
    /// Call-graph pairs undone because behaviour pairs one side with another function.
    contradicted_by_behaviour: usize,
    /// Sides of an undone pair. Never committed again.
    undone_old: Vec<bool>,
    undone_new: Vec<bool>,
}

impl<'a> MatchState<'a> {
    fn new(old_fns: Vec<&'a FunctionRecord>, new_fns: Vec<&'a FunctionRecord>) -> Self {
        let n_old = old_fns.len();
        let n_new = new_fns.len();
        Self {
            old_fns,
            new_fns,
            old_match: vec![None; n_old],
            new_matched_to: vec![None; n_new],
            ambiguous_flag: vec![false; n_old],
            contested_old: vec![false; n_old],
            contested_new: vec![false; n_new],
            contradicted: 0,
            contradicted_by_behaviour: 0,
            undone_old: vec![false; n_old],
            undone_new: vec![false; n_new],
        }
    }

    fn commit(&mut self, u: usize, v: usize, reason: MatchReason, score: u32, margin: u32) -> bool {
        if self.old_match[u].is_some() || self.new_matched_to[v].is_some() {
            return false;
        }
        if self.contested_old[u]
            || self.contested_new[v]
            || self.undone_old[u]
            || self.undone_new[v]
        {
            // Two exact roads read this function differently: neither is trusted, and
            // nothing weaker may settle it either.
            self.ambiguous_flag[u] = true;
            return false;
        }
        self.old_match[u] = Some(MatchHit {
            new_idx: v,
            reason,
            score,
            margin,
        });
        self.new_matched_to[v] = Some(u);
        true
    }

    /// Commits 1-to-1 unique hash matches from `get_hashes`, checking mutual consistency
    /// when a function carries multiple hashes.
    fn match_unique_hashes<F>(
        &mut self,
        get_hashes: F,
        reason: MatchReason,
        score: u32,
        need_compatible_size: bool,
        max_hashes: usize,
        min_size: u32,
    ) where
        F: Fn(&FunctionRecord) -> &[u64],
    {
        let mut old_by_hash: HashMap<u64, Option<usize>> = HashMap::new();
        for (u, f) in self.old_fns.iter().enumerate() {
            if self.old_match[u].is_some() || get_hashes(f).len() > max_hashes || f.size < min_size
            {
                continue;
            }
            for &h in get_hashes(f) {
                old_by_hash
                    .entry(h)
                    .and_modify(|slot| {
                        if *slot != Some(u) {
                            *slot = None;
                        }
                    })
                    .or_insert(Some(u));
            }
        }

        let mut new_by_hash: HashMap<u64, Option<usize>> = HashMap::new();
        for (v, f) in self.new_fns.iter().enumerate() {
            if self.new_matched_to[v].is_some()
                || get_hashes(f).len() > max_hashes
                || f.size < min_size
            {
                continue;
            }
            for &h in get_hashes(f) {
                new_by_hash
                    .entry(h)
                    .and_modify(|slot| {
                        if *slot != Some(v) {
                            *slot = None;
                        }
                    })
                    .or_insert(Some(v));
            }
        }

        let mut cand_v_for_u: HashMap<usize, Option<usize>> = HashMap::new();
        let mut cand_u_for_v: HashMap<usize, Option<usize>> = HashMap::new();

        for (u, f) in self.old_fns.iter().enumerate() {
            if self.old_match[u].is_some() {
                continue;
            }
            for &h in get_hashes(f) {
                if old_by_hash.get(&h).copied().flatten() != Some(u) {
                    continue;
                }
                let Some(Some(v)) = new_by_hash.get(&h).copied() else {
                    continue;
                };
                if need_compatible_size && !sizes_agree(f, self.new_fns[v]) {
                    // The same key on bodies of unrelated sizes: the key moved.
                    self.ambiguous_flag[u] = true;
                    continue;
                }
                cand_v_for_u
                    .entry(u)
                    .and_modify(|slot| {
                        if *slot != Some(v) {
                            *slot = None;
                        }
                    })
                    .or_insert(Some(v));
                cand_u_for_v
                    .entry(v)
                    .and_modify(|slot| {
                        if *slot != Some(u) {
                            *slot = None;
                        }
                    })
                    .or_insert(Some(u));
            }
        }

        for u in 0..self.old_fns.len() {
            let Some(maybe_v) = cand_v_for_u.get(&u).copied() else {
                continue;
            };
            let Some(v) = maybe_v else {
                self.ambiguous_flag[u] = true;
                continue;
            };
            if cand_u_for_v.get(&v).copied().flatten() == Some(u) {
                self.commit(u, v, reason, score, score);
            } else {
                self.ambiguous_flag[u] = true;
            }
        }
    }

    /// Pass 1c: matches exact non-empty `string_hashes` sets, then unique single-string links
    /// with compatible function byte size.
    fn pass_unique_strings(&mut self) {
        // Sub-pass 1: Exact sorted string_hashes slice uniqueness.
        let mut old_by_set: HashMap<&[u64], Option<usize>> = HashMap::new();
        for (u, f) in self.old_fns.iter().enumerate() {
            if f.fingerprint.string_hashes.is_empty() {
                continue;
            }
            let key = f.fingerprint.string_hashes.as_slice();
            old_by_set
                .entry(key)
                .and_modify(|slot| *slot = None)
                .or_insert(Some(u));
        }

        let mut new_by_set: HashMap<&[u64], Option<usize>> = HashMap::new();
        for (v, f) in self.new_fns.iter().enumerate() {
            if f.fingerprint.string_hashes.is_empty() {
                continue;
            }
            let key = f.fingerprint.string_hashes.as_slice();
            new_by_set
                .entry(key)
                .and_modify(|slot| *slot = None)
                .or_insert(Some(v));
        }

        for u in 0..self.old_fns.len() {
            if self.old_match[u].is_some() {
                continue;
            }
            let key = self.old_fns[u].fingerprint.string_hashes.as_slice();
            if key.is_empty() {
                continue;
            }
            if old_by_set.get(key).copied().flatten() == Some(u) {
                if let Some(Some(v)) = new_by_set.get(key).copied() {
                    if compatible_cfg_size(self.old_fns[u].size, self.new_fns[v].size) {
                        self.commit(u, v, MatchReason::UniqueStrings, 90, 90);
                    } else {
                        self.ambiguous_flag[u] = true;
                    }
                }
            }
        }

        // Sub-pass 2: Unique individual string hash with compatible CFG size.
        let mut old_by_str: HashMap<u64, Option<usize>> = HashMap::new();
        for (u, f) in self.old_fns.iter().enumerate() {
            for &h in &f.fingerprint.string_hashes {
                old_by_str
                    .entry(h)
                    .and_modify(|slot| {
                        if *slot != Some(u) {
                            *slot = None;
                        }
                    })
                    .or_insert(Some(u));
            }
        }

        let mut new_by_str: HashMap<u64, Option<usize>> = HashMap::new();
        for (v, f) in self.new_fns.iter().enumerate() {
            for &h in &f.fingerprint.string_hashes {
                new_by_str
                    .entry(h)
                    .and_modify(|slot| {
                        if *slot != Some(v) {
                            *slot = None;
                        }
                    })
                    .or_insert(Some(v));
            }
        }

        let mut cand_v_for_u: HashMap<usize, Option<usize>> = HashMap::new();
        let mut cand_u_for_v: HashMap<usize, Option<usize>> = HashMap::new();

        for (u, f) in self.old_fns.iter().enumerate() {
            if self.old_match[u].is_some() {
                continue;
            }
            for &h in &f.fingerprint.string_hashes {
                if old_by_str.get(&h).copied().flatten() != Some(u) {
                    continue;
                }
                let Some(Some(v)) = new_by_str.get(&h).copied() else {
                    continue;
                };
                if !compatible_cfg_size(f.size, self.new_fns[v].size) {
                    continue;
                }
                cand_v_for_u
                    .entry(u)
                    .and_modify(|slot| {
                        if *slot != Some(v) {
                            *slot = None;
                        }
                    })
                    .or_insert(Some(v));
                cand_u_for_v
                    .entry(v)
                    .and_modify(|slot| {
                        if *slot != Some(u) {
                            *slot = None;
                        }
                    })
                    .or_insert(Some(u));
            }
        }

        for u in 0..self.old_fns.len() {
            if self.old_match[u].is_some() {
                continue;
            }
            let Some(maybe_v) = cand_v_for_u.get(&u).copied() else {
                continue;
            };
            let Some(v) = maybe_v else {
                self.ambiguous_flag[u] = true;
                continue;
            };
            if cand_u_for_v.get(&v).copied().flatten() == Some(u) {
                self.commit(u, v, MatchReason::UniqueStrings, 88, 88);
            } else {
                self.ambiguous_flag[u] = true;
            }
        }
    }

    /// Pass 1d: matches globally unique `(body_hash, cfg_hash, const_hash)` for
    /// non-trivial functions (`size >= 16` bytes).
    fn pass_exact_fingerprint(&mut self) {
        let coarse_counts = |fns: &[&FunctionRecord]| {
            let mut counts: HashMap<u64, u32> = HashMap::new();
            for f in fns {
                if f.fingerprint.mnemonic_hash != 0 {
                    *counts.entry(f.fingerprint.mnemonic_hash).or_default() += 1;
                }
            }
            counts
        };
        let old_coarse = coarse_counts(&self.old_fns);
        let new_coarse = coarse_counts(&self.new_fns);
        let mut old_by_fp: HashMap<(u64, u64, u64), Option<usize>> = HashMap::new();
        for (u, f) in self.old_fns.iter().enumerate() {
            if f.fingerprint.body_hash == 0 {
                continue;
            }
            old_by_fp
                .entry(body_key(f))
                .and_modify(|slot| *slot = None)
                .or_insert(Some(u));
        }

        let mut new_by_fp: HashMap<(u64, u64, u64), Option<usize>> = HashMap::new();
        for (v, f) in self.new_fns.iter().enumerate() {
            if f.fingerprint.body_hash == 0 {
                continue;
            }
            new_by_fp
                .entry(body_key(f))
                .and_modify(|slot| *slot = None)
                .or_insert(Some(v));
        }

        for u in 0..self.old_fns.len() {
            if self.old_match[u].is_some() {
                continue;
            }
            let f = self.old_fns[u];
            if f.size < MIN_EXACT_FP_BYTES || f.fingerprint.body_hash == 0 {
                continue;
            }
            let key = body_key(f);
            if old_by_fp.get(&key).copied().flatten() == Some(u) {
                if let Some(Some(v)) = new_by_fp.get(&key).copied() {
                    // A body is only a name when no function in either build comes
                    // close to it: a twin that differs in one constant (the same
                    // template for another type, the same code built for another
                    // instruction set) means the right partner may have changed while
                    // its twin stayed.
                    let coarse = f.fingerprint.mnemonic_hash;
                    let lone =
                        old_coarse.get(&coarse) == Some(&1) && new_coarse.get(&coarse) == Some(&1);
                    if !lone {
                        self.ambiguous_flag[u] = true;
                    } else if self.new_fns[v].size >= MIN_EXACT_FP_BYTES {
                        self.commit(u, v, MatchReason::ExactFingerprint, 85, 85);
                    }
                }
            }
        }
    }

    /// An old database stores callee counts, not edges. When changing builds without
    /// the old image, do not transfer a multi-target function's ID on its body alone.
    fn hold_unchecked_dispatchers(&mut self) {
        for (u, slot) in self.old_match.iter_mut().enumerate() {
            let Some(hit) = *slot else { continue };
            let v = hit.new_idx;
            if hit.reason == MatchReason::ExactFingerprint
                && self.old_fns[u].fingerprint.callee_degree >= 2
                && self.new_fns[v].fingerprint.callee_degree >= 2
            {
                *slot = None;
                self.new_matched_to[v] = None;
                self.ambiguous_flag[u] = true;
            }
        }
    }

    /// Takes back pairs their own neighbours speak against. For a pair `(u, v)`, every
    /// matched caller or callee `x -> y` of `u` either agrees (`y` calls or is called
    /// by `v` the same way) or contradicts. A pair no neighbour agrees with while one
    /// contradicts, or with more than three contradictions per agreement, is undone and
    /// both sides are left ambiguous: unique evidence (a slot, a string set, a body)
    /// can still name the wrong function when the right one changed and a lookalike
    /// stayed. Repeats until nothing more is undone, since each undo removes evidence.
    fn drop_contradicted(
        &mut self,
        old_adj: &DenseAdjacency,
        new_adj: &DenseAdjacency,
        final_check: bool,
    ) {
        for round in 0..MAX_PRUNE_ROUNDS {
            let mut undo: Vec<(usize, usize)> = Vec::new();
            for (u, hit) in self.old_match.iter().enumerate() {
                let Some(hit) = hit else { continue };
                let v = hit.new_idx;
                let (mut agree, mut against) = (0u32, 0u32);
                let mut agree_callers = 0u32;
                for (side, (old_side, new_side)) in [
                    (&old_adj.callers[u], &new_adj.callers[v]),
                    (&old_adj.callees[u], &new_adj.callees[v]),
                ]
                .into_iter()
                .enumerate()
                {
                    for &x in old_side {
                        if x as usize == u {
                            continue;
                        }
                        let Some(y) = self.old_match[x as usize].map(|h| h.new_idx as u32) else {
                            continue;
                        };
                        if new_side.binary_search(&y).is_ok() {
                            agree += 1;
                            agree_callers += u32::from(side == 0);
                        } else {
                            against += 1;
                        }
                    }
                }
                // The same question from the new side: matched callers and callees of
                // `v` whose old partners are not callers or callees of `u`.
                for (new_side, old_side) in [
                    (&new_adj.callers[v], &old_adj.callers[u]),
                    (&new_adj.callees[v], &old_adj.callees[u]),
                ] {
                    for &y in new_side {
                        if y as usize == v {
                            continue;
                        }
                        let Some(w) = self.new_matched_to[y as usize] else {
                            continue;
                        };
                        if old_side.binary_search(&(w as u32)).is_err() {
                            against += 1;
                        }
                    }
                }
                let contradicted = against > 0 && (agree == 0 || against > agree.saturating_mul(3));
                let absorbed = || {
                    let to_new = |w: u32| self.old_match[w as usize].map(|h| h.new_idx as u32);
                    let to_old = |w: u32| self.new_matched_to[w as usize].map(|i| i as u32);
                    // `u` inlined into a caller in the new build, or a callee inlined
                    // into `u`'s partner in the old one (`v` is then that callee).
                    absorbed_by_caller(u, v, agree_callers, old_adj, new_adj, to_new)
                        || absorbed_by_caller(v, u, agree_callers, new_adj, old_adj, to_old)
                };
                // Strings and bodies move with inlining: once every pass has run, a
                // pair on that evidence alone must have a caller that vouches for it
                // whenever the old function had callers at all. Checked once, on the pairs
                // as the passes left them, so one undo does not undo a whole chain.
                // (The old side only: a caller new in the new build vouches for nothing
                // and says nothing against either.)
                let has_callers = old_adj.callers[u].iter().any(|&x| x as usize != u);
                let body_only = matches!(
                    hit.reason,
                    MatchReason::UniqueStrings | MatchReason::ExactFingerprint
                );
                let unsupported =
                    final_check && round == 0 && body_only && has_callers && agree_callers == 0;
                // Call destinations are deliberately absent from the body hash. A
                // common caller can vouch for two different dispatchers. Check the
                // callees before the pair itself can seed the graph wave.
                let different_targets = !final_check
                    && hit.reason == MatchReason::ExactFingerprint
                    && agree == agree_callers
                    && callee_bodies_disagree(
                        &self.old_fns,
                        &old_adj.callees[u],
                        u,
                        &self.new_fns,
                        &new_adj.callees[v],
                        v,
                    );
                if contradicted || unsupported || different_targets || absorbed() {
                    undo.push((u, v));
                }
            }
            if undo.is_empty() {
                break;
            }
            for (u, v) in undo {
                self.old_match[u] = None;
                self.new_matched_to[v] = None;
                self.ambiguous_flag[u] = true;
                self.undone_old[u] = true;
                self.undone_new[v] = true;
                self.contradicted += 1;
            }
        }
    }

    /// Pass 2: iterative bijective call-graph wave propagation (up to 8 rounds).
    fn pass_callgraph_wave(&mut self, old_adj: &DenseAdjacency, new_adj: &DenseAdjacency) {
        let mut matched_pairs: Vec<(u32, u32)> = Vec::new();
        for (u, hit) in self.old_match.iter().enumerate() {
            if let Some(m) = hit {
                matched_pairs.push((u as u32, m.new_idx as u32));
            }
        }
        if matched_pairs.is_empty() {
            return;
        }

        let mut exhausted_callees = vec![false; self.old_fns.len()];
        let mut exhausted_callers = vec![false; self.old_fns.len()];
        let mut raw_edges: Vec<(u64, u8)> = Vec::new();
        let mut scored: Vec<CandidateScore> = Vec::new();
        let mut u_proposals: Vec<Option<(u32, u32, u32)>> = vec![None; self.old_fns.len()];
        let mut v_top: Vec<TopTwo> = vec![TopTwo::default(); self.new_fns.len()];
        let mut touched_u: Vec<usize> = Vec::new();
        let mut touched_v: Vec<usize> = Vec::new();
        let mut wave_ambiguous = vec![false; self.old_fns.len()];
        let mut new_commits: Vec<(usize, usize, u32, u32)> = Vec::new();

        for _round in 0..MAX_WAVE_ROUNDS {
            raw_edges.clear();
            scored.clear();
            new_commits.clear();

            for &(mu, mv) in &matched_pairs {
                let mu_idx = mu as usize;
                let mv_idx = mv as usize;

                if !exhausted_callees[mu_idx] {
                    let o_list = &old_adj.callees[mu_idx];
                    let n_list = &new_adj.callees[mv_idx];
                    if o_list.len() <= MAX_HUB_DEGREE && n_list.len() <= MAX_HUB_DEGREE {
                        let any_old = o_list.iter().any(|&u| self.old_match[u as usize].is_none());
                        let any_new = n_list
                            .iter()
                            .any(|&v| self.new_matched_to[v as usize].is_none());
                        if !any_old || !any_new {
                            exhausted_callees[mu_idx] = true;
                        } else {
                            for &u in o_list {
                                if self.old_match[u as usize].is_some() {
                                    continue;
                                }
                                let hi = u64::from(u) << 32;
                                for &v in n_list {
                                    if self.new_matched_to[v as usize].is_none() {
                                        raw_edges.push((hi | u64::from(v), 0));
                                    }
                                }
                            }
                        }
                    } else {
                        exhausted_callees[mu_idx] = true;
                    }
                }

                if !exhausted_callers[mu_idx] {
                    let o_list = &old_adj.callers[mu_idx];
                    let n_list = &new_adj.callers[mv_idx];
                    if o_list.len() <= MAX_HUB_DEGREE && n_list.len() <= MAX_HUB_DEGREE {
                        let any_old = o_list.iter().any(|&u| self.old_match[u as usize].is_none());
                        let any_new = n_list
                            .iter()
                            .any(|&v| self.new_matched_to[v as usize].is_none());
                        if !any_old || !any_new {
                            exhausted_callers[mu_idx] = true;
                        } else {
                            for &u in o_list {
                                if self.old_match[u as usize].is_some() {
                                    continue;
                                }
                                let hi = u64::from(u) << 32;
                                for &v in n_list {
                                    if self.new_matched_to[v as usize].is_none() {
                                        raw_edges.push((hi | u64::from(v), 1));
                                    }
                                }
                            }
                        }
                    } else {
                        exhausted_callers[mu_idx] = true;
                    }
                }
            }

            if raw_edges.is_empty() {
                break;
            }

            raw_edges.sort_unstable();
            let mut idx = 0usize;
            while idx < raw_edges.len() {
                let key = raw_edges[idx].0;
                let mut shared_callers = 0u32;
                let mut shared_callees = 0u32;
                while idx < raw_edges.len() && raw_edges[idx].0 == key {
                    if raw_edges[idx].1 == 0 {
                        shared_callers = shared_callers.saturating_add(1);
                    } else {
                        shared_callees = shared_callees.saturating_add(1);
                    }
                    idx += 1;
                }
                let u = (key >> 32) as u32;
                let v = (key & 0xFFFF_FFFF) as u32;
                let (score, admissible) = score_wave_candidate(
                    self.old_fns[u as usize],
                    self.new_fns[v as usize],
                    shared_callers,
                    shared_callees,
                );
                scored.push(CandidateScore {
                    u,
                    v,
                    score,
                    admissible,
                });
            }

            touched_u.clear();
            touched_v.clear();

            // Step A: per-u top-2 across v candidates (scored is sorted by (u, v)).
            let mut s_idx = 0usize;
            while s_idx < scored.len() {
                let u = scored[s_idx].u;
                let mut best_v = 0u32;
                let mut best_score = 0u32;
                let mut best_admissible = false;
                let mut second_score = 0u32;
                while s_idx < scored.len() && scored[s_idx].u == u {
                    let cand = scored[s_idx];
                    if v_top[cand.v as usize].best_score == 0 {
                        touched_v.push(cand.v as usize);
                    }
                    v_top[cand.v as usize].observe(u, cand.score);

                    if cand.score > best_score {
                        second_score = best_score;
                        best_score = cand.score;
                        best_v = cand.v;
                        best_admissible = cand.admissible;
                    } else if cand.score > second_score {
                        second_score = cand.score;
                    }
                    s_idx += 1;
                }
                if best_score >= MIN_WAVE_SCORE && !best_admissible {
                    // Weak pairs still compete (they keep a better-looking rival from
                    // winning by default) but are never committed.
                    wave_ambiguous[u as usize] = true;
                } else if best_score >= MIN_WAVE_SCORE {
                    if best_score >= second_score.saturating_add(MIN_WAVE_MARGIN) {
                        u_proposals[u as usize] =
                            Some((best_v, best_score, best_score - second_score));
                        touched_u.push(u as usize);
                    } else {
                        wave_ambiguous[u as usize] = true;
                    }
                }
            }

            // Step B: mutual agreement check across competing callers for the same v.
            for &u_idx in &touched_u {
                let Some((v, score, u_margin)) = u_proposals[u_idx] else {
                    continue;
                };
                let vt = v_top[v as usize];
                if vt.best_u == u_idx as u32
                    && score >= vt.second_score.saturating_add(MIN_WAVE_MARGIN)
                {
                    let v_margin = score - vt.second_score;
                    new_commits.push((u_idx, v as usize, score, u_margin.min(v_margin)));
                } else {
                    wave_ambiguous[u_idx] = true;
                    if vt.best_score > 0 && vt.best_u != u_idx as u32 {
                        wave_ambiguous[vt.best_u as usize] = true;
                    }
                }
            }

            for &u_idx in &touched_u {
                u_proposals[u_idx] = None;
            }
            for &v_idx in &touched_v {
                v_top[v_idx] = TopTwo::default();
            }

            if new_commits.is_empty() {
                break;
            }

            for &(u, v, score, margin) in &new_commits {
                if self.commit(u, v, MatchReason::CallGraphWave, score, margin) {
                    matched_pairs.push((u as u32, v as u32));
                }
            }
        }

        for (u, was_ambig) in wave_ambiguous.into_iter().enumerate() {
            if was_ambig && self.old_match[u].is_none() {
                self.ambiguous_flag[u] = true;
            }
        }
    }

    /// Pass 2b: pairs what the exact passes and the call graph left over by what the
    /// functions do. Where behaviour pairs one side of a call-graph pair with a different
    /// function, one of the two is wrong and nothing says which, so neither stands.
    fn pass_behaviour(&mut self, pairs: &[Pair]) {
        let wave =
            |hit: Option<MatchHit>| hit.is_some_and(|h| h.reason == MatchReason::CallGraphWave);
        let mut disputed: Vec<(usize, usize)> = Vec::new();
        for p in pairs {
            let by_old = self.old_match[p.old].map(|h| (p.old, h.new_idx));
            let by_new = self.new_matched_to[p.new].map(|u| (u, p.new));
            for (u, v) in [by_old, by_new].into_iter().flatten() {
                if (u, v) != (p.old, p.new) && wave(self.old_match[u]) {
                    disputed.push((u, v));
                }
            }
        }
        disputed.sort_unstable();
        disputed.dedup();
        for &(u, v) in &disputed {
            self.old_match[u] = None;
            self.new_matched_to[v] = None;
            self.ambiguous_flag[u] = true;
            self.undone_old[u] = true;
            self.undone_new[v] = true;
            self.contradicted_by_behaviour += 1;
        }
        for p in pairs {
            self.commit(p.old, p.new, MatchReason::Behaviour, p.score, p.margin);
        }
    }

    /// Whether the linker kept the functions in the same order: most neighbouring pairs
    /// found without layout or the call graph are neighbours in the new build too. A
    /// changed compiler or link order fails this, and position then says nothing.
    fn layout_kept(&self, order: &LayoutOrder) -> bool {
        let pairs = order.pairs(|u| {
            self.old_match[u]
                .filter(|h| EXACT_PASSES.contains(&h.reason))
                .map(|h| h.new_idx)
        });
        if pairs.len() < MIN_LAYOUT_PAIRS {
            return false;
        }
        let kept = pairs
            .windows(2)
            .filter(|w| {
                w[1].1 > w[0].1 && (w[1].1 - w[0].1).abs_diff(w[1].0 - w[0].0) <= MAX_LAYOUT_DRIFT
            })
            .count();
        kept * 1000 >= (pairs.len() - 1) * MIN_LAYOUT_KEPT
    }

    /// Pass 3: pairs what is left between two matched neighbours, by place. Both sides of
    /// the gap must hold the same number of free functions, and a pair needs the same
    /// instruction shape and no matched caller or callee that speaks against it.
    fn pass_layout_order(&mut self, old_adj: &DenseAdjacency, new_adj: &DenseAdjacency) {
        let order = LayoutOrder::of(&self.old_fns, &self.new_fns);
        if !self.layout_kept(&order) {
            return;
        }
        for _round in 0..MAX_LAYOUT_ROUNDS {
            let anchors = order.pairs(|u| self.old_match[u].map(|h| h.new_idx));
            let mut found = Vec::new();
            for w in anchors.windows(2) {
                let ((u0, v0), (u1, v1)) = (w[0], w[1]);
                let old_gap = u1 - u0 - 1;
                if old_gap == 0 || old_gap > MAX_LAYOUT_GAP || v1 <= v0 + 1 {
                    continue;
                }
                if v1 - v0 - 1 > MAX_LAYOUT_GAP {
                    continue;
                }
                let free: Vec<usize> = order.new_at[v0 + 1..v1]
                    .iter()
                    .copied()
                    .filter(|&v| self.new_matched_to[v].is_none())
                    .collect();
                if free.len() != old_gap {
                    continue;
                }
                for (&u, v) in order.old_at[u0 + 1..u1].iter().zip(free) {
                    let (o, n) = (&self.old_fns[u].fingerprint, &self.new_fns[v].fingerprint);
                    if o.mnemonic_hash != 0
                        && o.mnemonic_hash == n.mnemonic_hash
                        && !self.neighbours_disagree(u, v, old_adj, new_adj)
                    {
                        found.push((u, v));
                    }
                }
            }
            let mut added = false;
            for (u, v) in found {
                added |= self.commit(u, v, MatchReason::LayoutOrder, 50, 50);
            }
            if !added {
                break;
            }
        }
    }

    /// Whether a matched caller or callee of `u` has a partner that is not one of `v`'s.
    fn neighbours_disagree(
        &self,
        u: usize,
        v: usize,
        old_adj: &DenseAdjacency,
        new_adj: &DenseAdjacency,
    ) -> bool {
        [
            (&old_adj.callers[u], &new_adj.callers[v]),
            (&old_adj.callees[u], &new_adj.callees[v]),
        ]
        .into_iter()
        .any(|(old_side, new_side)| {
            old_side.iter().any(|&x| {
                x as usize != u
                    && self.old_match[x as usize]
                        .is_some_and(|h| new_side.binary_search(&(h.new_idx as u32)).is_err())
            })
        })
    }

    fn finalize_report(
        self,
        old_build: String,
        new_build: String,
        include_old_id: bool,
    ) -> (MatchReport, Vec<Option<usize>>, Vec<Option<usize>>) {
        let mut unmatched_new_fp: HashMap<(u64, u64, u64), usize> = HashMap::new();
        for (v, f) in self.new_fns.iter().enumerate() {
            if self.new_matched_to[v].is_none() && f.fingerprint.mnemonic_hash != 0 {
                let key = (
                    f.fingerprint.mnemonic_hash,
                    f.fingerprint.cfg_hash,
                    f.fingerprint.const_hash,
                );
                *unmatched_new_fp.entry(key).or_default() += 1;
            }
        }

        let mut counts = MatchCounts {
            old_functions: self.old_fns.len(),
            new_functions: self.new_fns.len(),
            contradicted: self.contradicted,
            contradicted_by_behaviour: self.contradicted_by_behaviour,
            ..MatchCounts::default()
        };

        let mut matches = Vec::with_capacity(self.old_fns.len());
        let mut old_to_new_idx = vec![None; self.old_fns.len()];

        for (u, f) in self.old_fns.iter().enumerate() {
            let old_id = include_old_id.then_some(f.id);
            counts.old_leaf_functions += usize::from(f.leaf);
            counts.contested_exact += usize::from(self.contested_old[u]);
            if let Some(hit) = self.old_match[u] {
                old_to_new_idx[u] = Some(hit.new_idx);
                counts.matched_total += 1;
                counts.matched_leaf += usize::from(f.leaf);
                match hit.reason {
                    MatchReason::ExactRttiSlot => counts.matched_rtti_slot += 1,
                    MatchReason::ExactRegistry => counts.matched_registry += 1,
                    MatchReason::UniqueStrings => counts.matched_strings += 1,
                    MatchReason::ExactFingerprint => counts.matched_fingerprint += 1,
                    MatchReason::CallGraphWave => counts.matched_callgraph_wave += 1,
                    MatchReason::LayoutOrder => counts.matched_layout_order += 1,
                    MatchReason::Behaviour => counts.matched_behaviour += 1,
                    MatchReason::Unmatched | MatchReason::Ambiguous => {}
                }
                matches.push(MatchEntry {
                    old_rva: f.rva,
                    new_rva: Some(self.new_fns[hit.new_idx].rva),
                    old_id,
                    reason: hit.reason,
                    score: hit.score,
                    confidence_margin: hit.margin,
                    leaf: f.leaf,
                });
            } else {
                let fp_key = (
                    f.fingerprint.mnemonic_hash,
                    f.fingerprint.cfg_hash,
                    f.fingerprint.const_hash,
                );
                let is_ambig = self.ambiguous_flag[u]
                    || self.contested_old[u]
                    || (f.fingerprint.mnemonic_hash != 0 && unmatched_new_fp.contains_key(&fp_key));
                let reason = if is_ambig {
                    counts.ambiguous += 1;
                    MatchReason::Ambiguous
                } else {
                    counts.unmatched += 1;
                    MatchReason::Unmatched
                };
                matches.push(MatchEntry {
                    old_rva: f.rva,
                    new_rva: None,
                    old_id,
                    reason,
                    score: 0,
                    confidence_margin: 0,
                    leaf: f.leaf,
                });
            }
        }

        counts.match_rate_bps = if counts.old_functions == 0 {
            0
        } else {
            u32::try_from((counts.matched_total as u128 * 10_000) / counts.old_functions as u128)
                .unwrap_or(10_000)
                .min(10_000)
        };

        matches.sort_unstable_by_key(|m| m.old_rva);

        let report = MatchReport {
            schema: MATCH_REPORT_SCHEMA.to_owned(),
            old_build,
            new_build,
            counts,
            matches,
        };
        (report, old_to_new_idx, self.new_matched_to)
    }
}

fn body_key(f: &FunctionRecord) -> (u64, u64, u64) {
    let fp = &f.fingerprint;
    (fp.body_hash, fp.cfg_hash, fp.const_hash)
}

/// A strict majority of the distinct known callee bodies on *both* sides
/// disappeared. Ignore self calls, missing fingerprints and repeated copies of
/// the same helper. A single body on either side is too little evidence.
fn callee_bodies_disagree(
    old: &[&FunctionRecord],
    old_targets: &[u32],
    u: usize,
    new: &[&FunctionRecord],
    new_targets: &[u32],
    v: usize,
) -> bool {
    if old_targets.len().min(new_targets.len()) < 2 {
        return false;
    }
    let bodies = |fns: &[&FunctionRecord], targets: &[u32], caller: usize| {
        let mut keys: Vec<_> = targets
            .iter()
            .map(|&i| i as usize)
            .filter(|&i| i != caller && fns[i].fingerprint.body_hash != 0)
            .map(|i| body_key(fns[i]))
            .collect();
        keys.sort_unstable();
        keys.dedup();
        keys
    };
    let a = bodies(old, old_targets, u);
    let b = bodies(new, new_targets, v);
    let smaller = a.len().min(b.len());
    smaller >= 2 && a.iter().filter(|k| b.binary_search(k).is_ok()).count() * 2 < smaller
}

/// `true` when `b` (in build B) looks more like an unmatched caller `x` of `a` (in
/// build A) than like `a`: B inlined `a` into `x`, and `x` now carries `a`'s strings
/// or body. Evidence for `b` being `x`: functions that call `x` but not `a` whose
/// partners call `b`, and functions `x` calls but `a` does not whose partners `b`
/// calls. It must reach the support `a`'s own callers give the pair (`agree`).
/// `partner` maps a function of A to its partner in B, if any; a caller with a
/// partner is not a candidate.
fn absorbed_by_caller(
    a: usize,
    b: usize,
    agree: u32,
    a_adj: &DenseAdjacency,
    b_adj: &DenseAdjacency,
    partner: impl Fn(u32) -> Option<u32>,
) -> bool {
    for &x in &a_adj.callers[a] {
        let xi = x as usize;
        if xi == a || partner(x).is_some() {
            continue;
        }
        if a_adj.callers[xi].len() > MAX_HUB_DEGREE || a_adj.callees[xi].len() > MAX_HUB_DEGREE {
            continue;
        }
        let mut like_x = 0u32;
        for &w in &a_adj.callers[xi] {
            if w == x || a_adj.callers[a].binary_search(&w).is_ok() {
                continue;
            }
            if partner(w).is_some_and(|p| b_adj.callers[b].binary_search(&p).is_ok()) {
                like_x += 1;
            }
        }
        for &c in &a_adj.callees[xi] {
            if c as usize == a || c == x || a_adj.callees[a].binary_search(&c).is_ok() {
                continue;
            }
            if partner(c).is_some_and(|p| b_adj.callees[b].binary_search(&p).is_ok()) {
                like_x += 1;
            }
        }
        if like_x > 0 && like_x >= agree {
            return true;
        }
    }
    false
}

/// Whether two bodies a slot pairs are plausibly one function: sizes close, or sizes
/// compatible and some part of the bodies the same (shape, constants or a string).
fn sizes_agree(old_fn: &FunctionRecord, new_fn: &FunctionRecord) -> bool {
    if close_byte_size(old_fn.size, new_fn.size) {
        return true;
    }
    let (o, n) = (&old_fn.fingerprint, &new_fn.fingerprint);
    compatible_cfg_size(old_fn.size, new_fn.size)
        && ((o.cfg_hash != 0 && o.cfg_hash == n.cfg_hash)
            || (o.const_hash != 0 && o.const_hash == n.const_hash)
            || count_shared_sorted(&o.string_hashes, &n.string_hashes) > 0)
}

fn compatible_cfg_size(old_size: u32, new_size: u32) -> bool {
    let lo = old_size.min(new_size);
    let hi = old_size.max(new_size);
    lo > 0 && hi <= lo.saturating_mul(2).saturating_add(64)
}

fn close_byte_size(old_size: u32, new_size: u32) -> bool {
    if old_size == 0 || new_size == 0 {
        return false;
    }
    let diff = old_size.abs_diff(new_size);
    let max_sz = old_size.max(new_size);
    diff <= 16 || diff.saturating_mul(5) <= max_sz
}

fn count_shared_sorted(a: &[u64], b: &[u64]) -> u32 {
    let (mut i, mut j) = (0usize, 0usize);
    let mut shared = 0u32;
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
            std::cmp::Ordering::Equal => {
                shared = shared.saturating_add(1);
                i += 1;
                j += 1;
            }
        }
    }
    shared
}

/// Body agreement a wave pair needs when only one matched neighbour vouches for it.
const MIN_WAVE_BODY_AGREEMENT: u32 = 3;

fn score_wave_candidate(
    old_fn: &FunctionRecord,
    new_fn: &FunctionRecord,
    shared_callers: u32,
    shared_callees: u32,
) -> (u32, bool) {
    let ofp = &old_fn.fingerprint;
    let nfp = &new_fn.fingerprint;
    let witnesses = shared_callers.saturating_add(shared_callees);
    let mut body = 0u32;
    if ofp.body_hash != 0 && ofp.body_hash == nfp.body_hash {
        body = body.saturating_add(8);
    }
    if ofp.mnemonic_hash != 0 && ofp.mnemonic_hash == nfp.mnemonic_hash {
        body = body.saturating_add(6);
    }
    if ofp.mnemonic_hash != 0 && ofp.cfg_hash == nfp.cfg_hash {
        body = body.saturating_add(3);
    }
    body = body.saturating_add(
        count_shared_sorted(&ofp.string_hashes, &nfp.string_hashes).saturating_mul(5),
    );
    if ofp.const_hash != 0 && ofp.const_hash == nfp.const_hash {
        body = body.saturating_add(4);
    }
    let mut score = witnesses.saturating_mul(4).saturating_add(body);
    if close_byte_size(old_fn.size, new_fn.size) {
        score = score.saturating_add(2);
    }
    // Size alone is not evidence: with a single witness the bodies must agree on something.
    let admissible = witnesses >= 2 || (witnesses >= 1 && body >= MIN_WAVE_BODY_AGREEMENT);
    (score, admissible)
}

fn run_passes<'a>(
    old_fns: Vec<&'a FunctionRecord>,
    new_fns: Vec<&'a FunctionRecord>,
    old_cg: Option<&CallGraph>,
    new_cg: &CallGraph,
    behaviour: &[Pair],
) -> MatchState<'a> {
    run_passes_without(old_fns, new_fns, old_cg, new_cg, behaviour, &[])
}

/// [`run_passes`] with the exact passes in `held_out` left out entirely: they neither
/// pair functions nor take part in the contradiction check.
fn run_passes_without<'a>(
    old_fns: Vec<&'a FunctionRecord>,
    new_fns: Vec<&'a FunctionRecord>,
    old_cg: Option<&CallGraph>,
    new_cg: &CallGraph,
    behaviour: &[Pair],
    held_out: &[MatchReason],
) -> MatchState<'a> {
    let passes: Vec<MatchReason> = EXACT_PASSES
        .into_iter()
        .filter(|r| !held_out.contains(r))
        .collect();
    let conflicts = ExactConflicts::find_among(&old_fns, &new_fns, &passes);
    let mut state = MatchState::new(old_fns, new_fns);
    state.contested_old = conflicts.contested_old;
    state.contested_new = conflicts.contested_new;
    for reason in passes {
        state.run_exact_pass(reason);
    }
    if let Some(old_cg) = old_cg {
        let old_adj = DenseAdjacency::build(&state.old_fns, old_cg);
        let new_adj = DenseAdjacency::build(&state.new_fns, new_cg);
        state.drop_contradicted(&old_adj, &new_adj, false);
        state.pass_callgraph_wave(&old_adj, &new_adj);
        if !behaviour.is_empty() {
            state.pass_behaviour(behaviour);
            state.pass_callgraph_wave(&old_adj, &new_adj);
        }
        state.drop_contradicted(&old_adj, &new_adj, true);
        state.pass_layout_order(&old_adj, &new_adj);
    }
    state
}

/// The exact passes in the order the matcher runs them.
pub(crate) const EXACT_PASSES: [MatchReason; 4] = [
    MatchReason::ExactRttiSlot,
    MatchReason::ExactRegistry,
    MatchReason::UniqueStrings,
    MatchReason::ExactFingerprint,
];

impl MatchState<'_> {
    fn run_exact_pass(&mut self, reason: MatchReason) {
        match reason {
            MatchReason::ExactRttiSlot => self.match_unique_hashes(
                |f| &f.fingerprint.rtti_slot_hashes,
                MatchReason::ExactRttiSlot,
                100,
                true,
                usize::MAX,
                0,
            ),
            MatchReason::ExactRegistry => self.match_unique_hashes(
                |f| &f.fingerprint.registry_hashes,
                MatchReason::ExactRegistry,
                95,
                false,
                // A body registered under two names is one the linker folded
                // (`/OPT:ICF`): a name says nothing about which function it was. A
                // body too short to tell apart (an accessor) is folded so often that
                // its one name does not say it either.
                1,
                MIN_EXACT_FP_BYTES,
            ),
            MatchReason::UniqueStrings => self.pass_unique_strings(),
            MatchReason::ExactFingerprint => self.pass_exact_fingerprint(),
            MatchReason::CallGraphWave
            | MatchReason::LayoutOrder
            | MatchReason::Behaviour
            | MatchReason::Unmatched
            | MatchReason::Ambiguous => {}
        }
    }

    fn hits(&self) -> Vec<Option<(usize, MatchReason)>> {
        self.old_match
            .iter()
            .map(|h| h.map(|h| (h.new_idx, h.reason)))
            .collect()
    }
}

/// What the whole matcher says for each old function (index into `old_fns`): the
/// partner's index into `new_fns` and the pass that found it.
pub(crate) fn full_run(
    old_fns: &[&FunctionRecord],
    new_fns: &[&FunctionRecord],
    old_cg: &CallGraph,
    new_cg: &CallGraph,
    behaviour: &[Pair],
) -> Vec<Option<(usize, MatchReason)>> {
    run_passes(
        old_fns.to_vec(),
        new_fns.to_vec(),
        Some(old_cg),
        new_cg,
        behaviour,
    )
    .hits()
}

/// [`full_run`] without the exact passes in `held_out` (N8 stage D). Behaviour is left out
/// too: it reads class names and strings, which would let the held-out evidence back in.
pub(crate) fn full_run_without(
    old_fns: &[&FunctionRecord],
    new_fns: &[&FunctionRecord],
    old_cg: &CallGraph,
    new_cg: &CallGraph,
    held_out: &[MatchReason],
) -> Vec<Option<(usize, MatchReason)>> {
    run_passes_without(
        old_fns.to_vec(),
        new_fns.to_vec(),
        Some(old_cg),
        new_cg,
        &[],
        held_out,
    )
    .hits()
}

/// What one exact pass says when it runs alone over every function.
pub(crate) fn exact_pass_alone(
    reason: MatchReason,
    old_fns: &[&FunctionRecord],
    new_fns: &[&FunctionRecord],
) -> Vec<Option<usize>> {
    let mut state = MatchState::new(old_fns.to_vec(), new_fns.to_vec());
    state.run_exact_pass(reason);
    state
        .old_match
        .iter()
        .map(|h| h.map(|h| h.new_idx))
        .collect()
}

/// Where the exact passes, each run alone over every function, contradict one
/// another. Each pass is sound on its own evidence only as long as that evidence is
/// unique: an RTTI slot that moved to another method, or a changed function whose old
/// body now belongs to a different one, still looks unique. When two passes disagree,
/// at least one of them is wrong and nothing says which, so the matcher pairs neither.
pub(crate) struct ExactConflicts {
    /// Each exact pass's answers alone, by old index, in pass order.
    pub(crate) alone: Vec<(MatchReason, Vec<Option<usize>>)>,
    /// Old functions caught in a disagreement.
    pub(crate) contested_old: Vec<bool>,
    /// New functions caught in a disagreement.
    pub(crate) contested_new: Vec<bool>,
}

impl ExactConflicts {
    pub(crate) fn find(old_fns: &[&FunctionRecord], new_fns: &[&FunctionRecord]) -> Self {
        Self::find_among(old_fns, new_fns, &EXACT_PASSES)
    }

    /// [`ExactConflicts::find`] over the exact passes in `passes` only.
    pub(crate) fn find_among(
        old_fns: &[&FunctionRecord],
        new_fns: &[&FunctionRecord],
        passes: &[MatchReason],
    ) -> Self {
        let alone: Vec<(MatchReason, Vec<Option<usize>>)> = passes
            .iter()
            .map(|&r| (r, exact_pass_alone(r, old_fns, new_fns)))
            .collect();
        let mut contested_old = vec![false; old_fns.len()];
        let mut contested_new = vec![false; new_fns.len()];

        // One old function, two partners.
        for (u, contested) in contested_old.iter_mut().enumerate() {
            let mut said = alone.iter().filter_map(|(_, a)| a[u]);
            if let Some(first) = said.next() {
                if said.any(|v| v != first) {
                    *contested = true;
                }
            }
        }
        // One new function, two old partners.
        let mut claimed_by: Vec<Option<usize>> = vec![None; new_fns.len()];
        for (_, answers) in &alone {
            for (u, v) in answers.iter().enumerate() {
                let Some(v) = *v else { continue };
                match claimed_by[v] {
                    None => claimed_by[v] = Some(u),
                    Some(other) if other != u => {
                        contested_new[v] = true;
                        contested_old[u] = true;
                        contested_old[other] = true;
                    }
                    Some(_) => {}
                }
            }
        }
        // Every partner any pass named for a contested old function is contested too.
        for (_, answers) in &alone {
            for (u, v) in answers.iter().enumerate() {
                if let Some(v) = *v {
                    if contested_old[u] {
                        contested_new[v] = true;
                    }
                }
            }
        }
        Self {
            alone,
            contested_old,
            contested_new,
        }
    }
}

/// What the call-graph pass says when only `seeds` are known: the answers it commits
/// itself, by old index. Seeds are not repeated in the result.
pub(crate) fn wave_from_seeds(
    old_fns: &[&FunctionRecord],
    new_fns: &[&FunctionRecord],
    old_cg: &CallGraph,
    new_cg: &CallGraph,
    seeds: &[(usize, usize)],
) -> Vec<Option<usize>> {
    let mut state = MatchState::new(old_fns.to_vec(), new_fns.to_vec());
    for &(u, v) in seeds {
        state.commit(u, v, MatchReason::ExactRttiSlot, 100, 100);
    }
    let old_adj = DenseAdjacency::build(&state.old_fns, old_cg);
    let new_adj = DenseAdjacency::build(&state.new_fns, new_cg);
    state.pass_callgraph_wave(&old_adj, &new_adj);
    state
        .old_match
        .iter()
        .map(|h| {
            h.filter(|h| h.reason == MatchReason::CallGraphWave)
                .map(|h| h.new_idx)
        })
        .collect()
}

/// Both builds harvested once, functions sorted by RVA, as the matcher sees them.
pub(crate) struct HarvestedPair {
    pub(crate) old: sledgehammer_index::address_db::HarvestedImage,
    pub(crate) new: sledgehammer_index::address_db::HarvestedImage,
    /// What the functions do says about them, by index into [`Self::sorted`].
    pub(crate) behaviour: Vec<Pair>,
}

impl HarvestedPair {
    pub(crate) fn new(
        old_image: &PeImage<'_>,
        old_sha256: &str,
        new_image: &PeImage<'_>,
        new_sha256: &str,
    ) -> Result<Self, String> {
        let mut pair = Self {
            old: harvest_image_for_db(old_image, old_sha256)?,
            new: harvest_image_for_db(new_image, new_sha256)?,
            behaviour: Vec::new(),
        };
        let (old_fns, new_fns) = pair.sorted();
        pair.behaviour = behaviour::pairs(old_image, &old_fns, new_image, &new_fns);
        Ok(pair)
    }

    pub(crate) fn sorted(&self) -> (Vec<&FunctionRecord>, Vec<&FunctionRecord>) {
        let mut old_fns: Vec<&FunctionRecord> = self.old.db.functions.iter().collect();
        old_fns.sort_unstable_by_key(|f| f.rva);
        let mut new_fns: Vec<&FunctionRecord> = self.new.db.functions.iter().collect();
        new_fns.sort_unstable_by_key(|f| f.rva);
        (old_fns, new_fns)
    }

    pub(crate) fn report(&self) -> MatchReport {
        match_harvested(&self.old, &self.new, &self.behaviour)
    }
}

fn excluded_passes(trust: RttiTrust) -> &'static [MatchReason] {
    if trust.allows_rtti_slot_road() {
        &[]
    } else {
        &[MatchReason::ExactRttiSlot]
    }
}

/// Runs the whole-binary matcher over two already-harvested images so callers matching
/// multiple reference libraries against one game avoid re-harvesting the game image.
/// `behaviour` indexes the functions in address order; it may be empty.
pub(crate) fn match_harvested(
    old: &sledgehammer_index::address_db::HarvestedImage,
    new: &sledgehammer_index::address_db::HarvestedImage,
    behaviour: &[Pair],
) -> MatchReport {
    let mut old_fns: Vec<&FunctionRecord> = old.db.functions.iter().collect();
    old_fns.sort_unstable_by_key(|f| f.rva);
    let mut new_fns: Vec<&FunctionRecord> = new.db.functions.iter().collect();
    new_fns.sort_unstable_by_key(|f| f.rva);
    let trust = assess_rtti_trust_pair(
        &old.db.build,
        &old.rtti_classes,
        &new.db.build,
        &new.rtti_classes,
    );
    run_passes_without(
        old_fns,
        new_fns,
        Some(&old.call_graph),
        &new.call_graph,
        behaviour,
        excluded_passes(trust.trust),
    )
    .finalize_report(old.db.build.clone(), new.db.build.clone(), false)
    .0
}

/// Runs the whole-binary multi-pass matcher between `old_image` and `new_image` in
/// strictly `O(N log N)` time, failing closed on ties and conflicts.
///
/// # Errors
/// Returns an error if `old_sha256` or `new_sha256` is not a valid 64-hex SHA-256 digest.
pub fn match_builds(
    old_image: &PeImage<'_>,
    old_sha256: &str,
    new_image: &PeImage<'_>,
    new_sha256: &str,
) -> Result<MatchReport, String> {
    Ok(HarvestedPair::new(old_image, old_sha256, new_image, new_sha256)?.report())
}

fn migrate_impl(
    old_db: &AddressDb,
    old_image: Option<&PeImage<'_>>,
    new_image: &PeImage<'_>,
    new_sha256: &str,
) -> Result<(AddressDb, MatchReport), String> {
    if old_db.schema != ADDRESS_DB_SCHEMA {
        return Err(format!(
            "unsupported address db schema '{}', expected '{ADDRESS_DB_SCHEMA}'",
            old_db.schema
        ));
    }
    let old_build = old_db.build.to_ascii_lowercase();
    if !is_valid_sha256(&old_build) {
        return Err(format!(
            "old address db build '{}' is not a valid 64-hex SHA-256 digest",
            old_db.build
        ));
    }

    let new_harvest = harvest_image_for_db(new_image, new_sha256)?;
    let old_cg = old_image.map(CallGraph::build);

    let mut active_old_fns: Vec<&FunctionRecord> = old_db
        .functions
        .iter()
        .filter(|f| !f.quarantined && f.rva != 0)
        .collect();
    active_old_fns.sort_unstable_by_key(|f| f.rva);

    // The behaviour pass breaks candidate ties by index before applying its cap.
    // Match in the same RVA order as a standalone comparison, but keep the fresh
    // database's allocation order for unpaired functions (leaves come last).
    let fresh = &new_harvest.db.functions;
    let mut new_order: Vec<usize> = (0..fresh.len()).collect();
    new_order.sort_unstable_by_key(|&i| fresh[i].rva);
    let new_fns_refs: Vec<_> = new_order.iter().map(|&i| &fresh[i]).collect();

    let behaviour = old_image.map_or_else(Vec::new, |old_image| {
        behaviour::pairs(old_image, &active_old_fns, new_image, &new_fns_refs)
    });

    // A database by itself cannot establish stability for opaque type names.
    let trust = if let Some(old) = old_image {
        let classes = enumerate_classes(old, sledgehammer_index::catalog::MAX_SLOTS);
        assess_rtti_trust_pair(
            &old_build,
            &classes,
            &new_harvest.db.build,
            &new_harvest.rtti_classes,
        )
        .trust
    } else if old_build == new_harvest.db.build {
        RttiTrust::Trusted
    } else {
        assess_rtti_trust(&new_harvest.db.build, &new_harvest.rtti_classes).trust
    };
    let mut matches = run_passes_without(
        active_old_fns.clone(),
        new_fns_refs,
        old_cg.as_ref(),
        &new_harvest.call_graph,
        &behaviour,
        excluded_passes(trust),
    );
    if old_image.is_none() && old_build != new_harvest.db.build {
        matches.hold_unchecked_dispatchers();
    }
    let (report, old_to_new, _) =
        matches.finalize_report(old_build, new_harvest.db.build.clone(), true);

    let mut active_idx_by_id: HashMap<u64, usize> = HashMap::with_capacity(active_old_fns.len());
    for (idx, f) in active_old_fns.iter().enumerate() {
        active_idx_by_id.insert(f.id, idx);
    }

    let max_fn_id = old_db.functions.iter().map(|f| f.id).max().unwrap_or(0);
    let max_vt_id = old_db.vtables.iter().map(|v| v.id).max().unwrap_or(0);
    let mut next_id = old_db
        .next_id
        .max(max_fn_id.max(max_vt_id).saturating_add(1));

    let mut claimed = vec![false; fresh.len()];
    let mut migrated_functions =
        Vec::with_capacity(old_db.functions.len() + new_harvest.db.functions.len());
    for old_fn in &old_db.functions {
        if let Some(&active_idx) = active_idx_by_id.get(&old_fn.id) {
            if let Some(new_idx) = old_to_new[active_idx] {
                let fresh_idx = new_order[new_idx];
                claimed[fresh_idx] = true;
                let matched_new = &fresh[fresh_idx];
                migrated_functions.push(FunctionRecord {
                    id: old_fn.id,
                    rva: matched_new.rva,
                    quarantined: false,
                    size: matched_new.size,
                    chunk_count: matched_new.chunk_count,
                    icf_shared: matched_new.icf_shared,
                    prologue: matched_new.prologue.clone(),
                    leaf: matched_new.leaf,
                    fingerprint: matched_new.fingerprint.clone(),
                });
                continue;
            }
        }
        migrated_functions.push(FunctionRecord {
            id: old_fn.id,
            rva: 0,
            quarantined: true,
            size: 0,
            chunk_count: 0,
            icf_shared: old_fn.icf_shared,
            prologue: None,
            leaf: old_fn.leaf,
            fingerprint: old_fn.fingerprint.clone(),
        });
    }

    for (new_idx, new_fn) in new_harvest.db.functions.iter().enumerate() {
        if claimed[new_idx] {
            continue;
        }
        let id = next_id;
        next_id = next_id.saturating_add(1);
        let mut rec = new_fn.clone();
        rec.id = id;
        migrated_functions.push(rec);
    }
    migrated_functions.sort_unstable_by_key(|f| f.id);

    // Migrate vtables by unique (class_hash, offset), quarantining unmatched/ambiguous old IDs.
    let mut old_vt_counts: HashMap<(u64, u32), usize> = HashMap::new();
    for v in &old_db.vtables {
        if !v.quarantined && v.rva != 0 {
            *old_vt_counts.entry((v.class_hash, v.offset)).or_default() += 1;
        }
    }
    let mut new_vt_by_key: HashMap<(u64, u32), Option<usize>> = HashMap::new();
    for (idx, v) in new_harvest.db.vtables.iter().enumerate() {
        new_vt_by_key
            .entry((v.class_hash, v.offset))
            .and_modify(|slot| *slot = None)
            .or_insert(Some(idx));
    }
    let mut matched_new_vt = vec![false; new_harvest.db.vtables.len()];
    let mut migrated_vtables =
        Vec::with_capacity(old_db.vtables.len() + new_harvest.db.vtables.len());

    for old_vt in &old_db.vtables {
        let key = (old_vt.class_hash, old_vt.offset);
        let unique_old = trust.allows_rtti_slot_road()
            && !old_vt.quarantined
            && old_vt.rva != 0
            && old_vt_counts.get(&key).copied().unwrap_or(0) == 1;
        if unique_old {
            if let Some(Some(new_idx)) = new_vt_by_key.get(&key).copied() {
                matched_new_vt[new_idx] = true;
                let new_vt = &new_harvest.db.vtables[new_idx];
                migrated_vtables.push(VtableRecord {
                    id: old_vt.id,
                    rva: new_vt.rva,
                    quarantined: false,
                    class_hash: new_vt.class_hash,
                    offset: new_vt.offset,
                    slot_count: new_vt.slot_count,
                });
                continue;
            }
        }
        migrated_vtables.push(VtableRecord {
            id: old_vt.id,
            rva: 0,
            quarantined: true,
            class_hash: old_vt.class_hash,
            offset: old_vt.offset,
            slot_count: 0,
        });
    }

    for (new_idx, new_vt) in new_harvest.db.vtables.iter().enumerate() {
        if matched_new_vt[new_idx] {
            continue;
        }
        let id = next_id;
        next_id = next_id.saturating_add(1);
        let mut rec = new_vt.clone();
        rec.id = id;
        migrated_vtables.push(rec);
    }
    migrated_vtables.sort_unstable_by_key(|v| v.id);

    let counts = compute_counts(&migrated_functions, &migrated_vtables);
    let new_db = AddressDb {
        schema: ADDRESS_DB_SCHEMA.to_owned(),
        revision: old_db.revision.saturating_add(1),
        build: new_harvest.db.build,
        image_base: new_harvest.db.image_base,
        next_id,
        functions: migrated_functions,
        vtables: migrated_vtables,
        counts,
    };

    // Fail-closed validation that the migrated AddressDb produces a valid stripped RuntimeTable.
    export_runtime_table(&new_db, None)?;

    Ok((new_db, report))
}

/// Migrates `old_db` onto `new_image` (`new_sha256`) using Pass 1 structural and semantic
/// anchors (without an old-build executable for call-graph wave propagation).
/// Across builds a body alone cannot carry the ID of a function with multiple
/// call targets. Supply the old image to compare those targets.
///
/// Preserves every matched function's exact `id`, quarantines unmatched/ambiguous old IDs
/// (`rva = 0, quarantined = true`), assigns fresh monotonic IDs (`next_id..`) to newly
/// introduced functions and vtables, migrates vtables by unique `(class_hash, offset)`,
/// and verifies that [`export_runtime_table`] succeeds cleanly.
///
/// # Errors
/// Returns an error if `old_db` or `new_sha256` is invalid or `RuntimeTable` validation fails.
pub fn migrate_address_db(
    old_db: &AddressDb,
    new_image: &PeImage<'_>,
    new_sha256: &str,
) -> Result<(AddressDb, MatchReport), String> {
    migrate_impl(old_db, None, new_image, new_sha256)
}

/// Migrates `old_db` onto `new_image` (`new_sha256`) with `old_image` available for full
/// Pass 1 + Pass 2 iterative call-graph wave propagation.
///
/// Preserves every matched function's exact `id`, quarantines unmatched/ambiguous old IDs
/// (`rva = 0, quarantined = true`), assigns fresh monotonic IDs (`next_id..`) to newly
/// introduced functions and vtables, migrates vtables by unique `(class_hash, offset)`,
/// and verifies that [`export_runtime_table`] succeeds cleanly.
///
/// # Errors
/// Returns an error if `old_db` or `new_sha256` is invalid or `RuntimeTable` validation fails.
pub fn migrate_address_db_with_old_image(
    old_db: &AddressDb,
    old_image: &PeImage<'_>,
    new_image: &PeImage<'_>,
    new_sha256: &str,
) -> Result<(AddressDb, MatchReport), String> {
    migrate_impl(old_db, Some(old_image), new_image, new_sha256)
}

#[cfg(test)]
mod tests {
    use super::{DenseAdjacency, MatchReason, MatchState};
    use crate::behaviour::Pair;
    use sledgehammer_index::address_db::{FunctionFingerprint, FunctionRecord};

    fn record(rva: u32) -> FunctionRecord {
        FunctionRecord {
            id: u64::from(rva),
            rva,
            quarantined: false,
            size: 32,
            chunk_count: 1,
            icf_shared: false,
            prologue: None,
            leaf: false,
            fingerprint: FunctionFingerprint {
                mnemonic_hash: 0,
                body_hash: 0,
                cfg_hash: 0,
                const_hash: 0,
                string_hashes: Vec::new(),
                rtti_slot_hashes: Vec::new(),
                registry_hashes: Vec::new(),
                callee_degree: 0,
                caller_degree: 0,
                global_reads: 0,
                global_writes: 0,
            },
        }
    }

    /// `edges` are (caller, callee) by index.
    fn adjacency(n: usize, edges: &[(u32, u32)]) -> DenseAdjacency {
        let mut callees = vec![Vec::new(); n];
        let mut callers = vec![Vec::new(); n];
        for &(a, b) in edges {
            callees[a as usize].push(b);
            callers[b as usize].push(a);
        }
        for list in callees.iter_mut().chain(callers.iter_mut()) {
            list.sort_unstable();
        }
        DenseAdjacency { callees, callers }
    }

    #[test]
    fn behaviour_fills_gaps_and_disputes_the_call_graph_but_no_exact_pass() {
        let old: Vec<FunctionRecord> = (0..5).map(|i| record(0x100 * (i + 1))).collect();
        let new = old.clone();
        let mut state = MatchState::new(old.iter().collect(), new.iter().collect());
        state.commit(0, 0, MatchReason::ExactRttiSlot, 100, 100);
        state.commit(1, 1, MatchReason::CallGraphWave, 9, 9);
        state.commit(2, 2, MatchReason::CallGraphWave, 9, 9);
        let pair = |old, new| Pair {
            old,
            new,
            score: 90,
            margin: 40,
        };
        // 0 disagrees with an exact pass, 1 agrees, 2 disagrees with the call graph over a
        // free function, 4 is free.
        state.pass_behaviour(&[pair(0, 4), pair(1, 1), pair(2, 3), pair(4, 4)]);
        let said: Vec<Option<(usize, MatchReason)>> = state
            .old_match
            .iter()
            .map(|h| h.map(|h| (h.new_idx, h.reason)))
            .collect();
        assert_eq!(
            said,
            [
                Some((0, MatchReason::ExactRttiSlot)),
                Some((1, MatchReason::CallGraphWave)),
                None,
                None,
                Some((4, MatchReason::Behaviour)),
            ]
        );
        assert_eq!(state.contradicted_by_behaviour, 1);
        assert!(state.ambiguous_flag[2]);
    }

    #[test]
    fn a_shared_parent_cannot_certify_two_dispatchers_with_different_targets() {
        // Parent 0 calls dispatcher 1, whose normalized body is unique in each build.
        // The two versions each call three helpers. Only one body is shared.
        let mut old = shaped(5, 8);
        for (i, f) in old.iter_mut().enumerate() {
            f.fingerprint.body_hash = 10 + i as u64;
        }
        old[1].fingerprint.mnemonic_hash = 12;
        let mut new = old.clone();
        new[3].fingerprint.body_hash += 100;
        new[4].fingerprint.body_hash += 100;
        let graph = adjacency(5, &[(0, 1), (1, 2), (1, 3), (1, 4)]);
        let mut state = MatchState::new(old.iter().collect(), new.iter().collect());
        state.commit(0, 0, MatchReason::ExactRegistry, 100, 100);
        state.pass_exact_fingerprint();
        assert_eq!(
            state.old_match[1].unwrap().reason,
            MatchReason::ExactFingerprint
        );
        state.drop_contradicted(&graph, &graph, false);
        assert_eq!(state.contradicted, 1);
        assert!(state.ambiguous_flag[1]);
        assert!(state.new_matched_to[1].is_none());
        state.pass_callgraph_wave(&graph, &graph);
        assert!(state.old_match[1..].iter().all(Option::is_none));
        assert!(state.old_match[0].is_some());

        // A separately identified callee is evidence even if its body changed.
        let mut state = MatchState::new(old.iter().collect(), new.iter().collect());
        state.commit(0, 0, MatchReason::ExactRegistry, 100, 100);
        state.commit(3, 3, MatchReason::ExactRttiSlot, 100, 100);
        state.pass_exact_fingerprint();
        state.drop_contradicted(&graph, &graph, false);
        assert_eq!(state.old_match[1].unwrap().new_idx, 1);
    }

    #[test]
    fn callee_check_counts_distinct_known_nonrecursive_bodies_and_allows_partial_edits() {
        let functions = |hashes: [u64; 6]| {
            let mut fns = shaped(6, 1);
            for (f, hash) in fns.iter_mut().zip(hashes) {
                f.fingerprint.body_hash = hash;
            }
            fns
        };
        let old = functions([9, 1, 2, 3, 3, 3]);
        let disagree = |hashes| {
            let new = functions(hashes);
            let targets = [0, 1, 2, 3, 4, 5];
            super::callee_bodies_disagree(
                &old.iter().collect::<Vec<_>>(),
                &targets,
                0,
                &new.iter().collect::<Vec<_>>(),
                &targets,
                0,
            )
        };
        assert!(disagree([9, 4, 5, 3, 3, 3])); // copies and self calls cannot pad the vote
        assert!(!disagree([9, 4, 0, 0, 0, 0])); // too little known
        assert!(!disagree([9, 3, 4, 0, 0, 0])); // half the smaller set survived
        assert!(!disagree([9, 3, 2, 1, 6, 7])); // reordered with additions
    }

    #[test]
    fn a_pair_its_neighbours_speak_against_is_undone() {
        // Old: 0 calls 1 and 2. New: the same shape. Exact evidence paired 0 -> 0 and
        // 1 -> 1, but named 2 -> 3, a function 0 does not call.
        let old: Vec<FunctionRecord> = (0..3).map(|i| record(0x100 * (i + 1))).collect();
        let new: Vec<FunctionRecord> = (0..4).map(|i| record(0x100 * (i + 1))).collect();
        let mut state = MatchState::new(old.iter().collect(), new.iter().collect());
        state.commit(0, 0, MatchReason::ExactRttiSlot, 100, 100);
        state.commit(1, 1, MatchReason::ExactRttiSlot, 100, 100);
        state.commit(2, 3, MatchReason::ExactFingerprint, 85, 85);
        let old_adj = adjacency(3, &[(0, 1), (0, 2)]);
        let new_adj = adjacency(4, &[(0, 1), (0, 2)]);
        state.drop_contradicted(&old_adj, &new_adj, false);

        assert!(state.old_match[2].is_none());
        assert!(state.ambiguous_flag[2]);
        assert_eq!(state.contradicted, 1);
        // The caller keeps its pair: one neighbour agrees, one does not, and the one
        // that disagreed is gone in the next round.
        assert_eq!(state.old_match[0].map(|h| h.new_idx), Some(0));
        assert_eq!(state.old_match[1].map(|h| h.new_idx), Some(1));
        // Nothing weaker may take the place back.
        assert!(!state.commit(2, 2, MatchReason::CallGraphWave, 10, 10));
    }

    /// Commits every old function with `partner`'s place in the new build, except those
    /// in `free`. The new list is in reverse, as a list in ID order can be out of order.
    fn layout_state<'a>(
        old: &'a [FunctionRecord],
        new: &'a [FunctionRecord],
        partner: impl Fn(u32) -> u32,
        free: &[u32],
    ) -> MatchState<'a> {
        let mut state = MatchState::new(old.iter().collect(), new.iter().rev().collect());
        let n = new.len();
        for u in 0..old.len() as u32 {
            if !free.contains(&u) {
                let v = n - 1 - partner(u) as usize;
                state.commit(u as usize, v, MatchReason::ExactFingerprint, 85, 85);
            }
        }
        state
    }

    fn shaped(n: u32, shape: u64) -> Vec<FunctionRecord> {
        (0..n)
            .map(|i| {
                let mut f = record(0x100 * (i + 1));
                f.fingerprint.mnemonic_hash = shape;
                f
            })
            .collect()
    }

    #[test]
    fn twins_between_matched_neighbours_pair_by_place() {
        let (old, new) = (shaped(64, 7), shaped(64, 7));
        let mut state = layout_state(&old, &new, |u| u, &[10, 11]);
        let none = adjacency(64, &[]);
        state.pass_layout_order(&none, &none);
        for u in [10usize, 11] {
            let hit = state.old_match[u].expect("paired by place");
            assert_eq!(hit.reason, MatchReason::LayoutOrder);
            assert_eq!(state.new_fns[hit.new_idx].rva, old[u].rva);
        }
    }

    #[test]
    fn place_says_nothing_when_the_new_build_was_relinked() {
        let (old, new) = (shaped(64, 7), shaped(64, 7));
        // The same functions in another order.
        let mut state = layout_state(&old, &new, |u| (u * 37) % 64, &[10]);
        let none = adjacency(64, &[]);
        state.pass_layout_order(&none, &none);
        assert!(state.old_match[10].is_none());
    }

    #[test]
    fn place_pairs_nothing_across_an_uneven_gap_another_shape_or_a_dissenting_caller() {
        let none = adjacency(65, &[]);
        // One function more in the gap of the new build.
        let (old, new) = (shaped(64, 7), shaped(65, 7));
        let mut state = layout_state(&old, &new, |u| u + u32::from(u > 10), &[10]);
        state.pass_layout_order(&none, &none);
        assert!(state.old_match[10].is_none());

        // Another instruction shape.
        let (old, mut new) = (shaped(64, 7), shaped(64, 7));
        new[10].fingerprint.mnemonic_hash = 8;
        let mut state = layout_state(&old, &new, |u| u, &[10]);
        state.pass_layout_order(&none, &none);
        assert!(state.old_match[10].is_none());

        // A matched caller whose partner does not call the function in that place.
        let new = shaped(64, 7);
        let mut state = layout_state(&old, &new, |u| u, &[10]);
        state.pass_layout_order(&adjacency(64, &[(3, 10)]), &none);
        assert!(state.old_match[10].is_none());
    }
}
