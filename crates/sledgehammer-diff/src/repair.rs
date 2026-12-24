// Ported from fable-ext: crates/fablex-addrlib/src/repair.rs @ f52db8f
//! Patch repair: find an anchor again on a new build when its signatures stopped working.
//!
//! [`regenerate`](crate::regen::regenerate) rescans every anchor with its signatures. After
//! a large patch some signatures match nothing, match twice, or (worse) still match
//! but land somewhere else. This module looks for each such anchor on the new build by
//! comparing it with the *previous* build, which the maintainer's PC keeps a local
//! copy of (never in the repository):
//!
//! 1. Take the function that held the anchor on the old build (from the exception
//!    directory, or a fixed window when there is none).
//! 2. Collect candidate functions on the new build from three independent sources:
//!    pieces of the old body (relocation operands wildcarded) found again, strings the
//!    old function referenced, and the shift of nearby anchors that did resolve.
//! 3. Score every candidate on body similarity (4-grams of the wildcarded bytes),
//!    size, shared strings and agreement with the neighbours' shift.
//! 4. For the best candidates, build fresh signatures on the new build and check that
//!    each resolves back to the candidate.
//!
//! A candidate is `high` confidence only when it clearly beats every other one and, on patch
//! day, the build matcher puts the old function there too. The patch-day tooling applies `high` repairs automatically; everything else goes to a
//! human or an AI agent with the evidence, and nothing merges without the owner.
//!
//! Output holds RVAs, scores, counts and proposed signatures (the same short
//! patterns and strings the anchor table holds). Evidence never quotes game bytes or
//! strings.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use serde::{Deserialize, Serialize};
use sledgehammer_scan::pattern::BytePattern;

use crate::confirm::{Case, Proof, Prover};
use crate::field_moves::FieldMoves;
use crate::struct_diff::{
    CorrespondenceMethod, DiffBucket, FieldDiff, FunctionDiff, StructDiffReport,
};
use crate::witness::{Verdict, Witness};
use sledgehammer_index::callgraph::CallGraph;
use sledgehammer_index::catalog::{self, Catalog};
use sledgehammer_index::cfg::FunctionIndex;
use sledgehammer_index::discover::{self, CodeRef, StringHit, MAX_STRING_LEN, MIN_STRING_LEN};
use sledgehammer_index::locator_synth::{
    synthesize_field_locators_indexed, synthesize_function_locators_indexed, FieldAccessSite,
    SynthesisIndex,
};
use sledgehammer_index::structure_v2::AccessKind;
use sledgehammer_scan::anchor::{Anchor, AnchorTable, TargetKind};
use sledgehammer_scan::pe::PeImage;
use sledgehammer_scan::rva::Rva;
use sledgehammer_scan::sig::{RipOperand, Signature, MAX_FIELD_INSN_INDEX, MAX_FIELD_OFFSET};
use sledgehammer_scan::x64;

/// Bytes compared when the image has no exception directory to give function bounds.
const FALLBACK_LEN: u32 = 64;
/// Longest function body compared.
const MAX_BODY: u32 = 4096;
/// Bytes per search window taken from the old body.
const WINDOW: usize = 24;
/// Fixed (non-wildcard) bytes a window needs before it is worth searching for.
const MIN_CONCRETE: usize = 12;
/// A window that matches more often than this is too generic to be evidence.
const MAX_WINDOW_HITS: usize = 32;
/// Strings taken from one old function.
const MAX_STRINGS: usize = 8;
/// Candidates kept per anchor after scoring.
const MAX_CANDIDATES: usize = 5;
/// Candidates that get signatures built for them.
const MAX_WITH_SIGNATURES: usize = 3;
/// The note on a field that the structural diff does not agree with itself about.
const DIFF_CONFLICT: &str = "structural diff flagged ambiguous/conflicting field offset or competing values; manual review required";
/// Functions tried for a signature of one field.
const MAX_FIELD_READERS: usize = 8;
/// Score (percent) a candidate needs to be `high` confidence.
pub const HIGH_SCORE: u8 = 85;
/// Least score of a function that the build matcher confirmed.
const CONFIRMED_SCORE: u8 = HIGH_SCORE + 7;
/// Lead (percentage points) a `high` candidate needs over the runner-up.
pub const HIGH_MARGIN: u8 = 10;
/// Score (percent) for `medium` confidence.
pub const MEDIUM_SCORE: u8 = 60;

/// Body similarity from which two functions of one build count as copies of each other.
const TWIN_SIMILARITY: f64 = 0.9;

/// How sure the repair is about its best candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    /// Clear winner with high similarity. Safe to apply automatically (still reviewed
    /// in the pull request).
    High,
    /// Plausible, but needs a look.
    Medium,
    /// Weak evidence only.
    Low,
}

/// Where a candidate came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    /// A piece of the old body was found again.
    Bytes,
    /// A string the old function used is used here.
    Strings,
    /// The shift of a nearby resolved anchor points here.
    Neighbor,
    /// Named by hand (an accepted RVA).
    Manual,
    /// Matched or corroborated via two-build structural diff (`StructDiffReport`).
    StructureDiff,
    /// Other code that uses the same object shows where the field went ([`crate::field_moves`]).
    FieldUse,
    /// Relocated via surviving call-graph caller/callee cluster peers that resolved on both builds.
    Cluster,
    /// The build matcher put the function here, and everything around it agrees.
    Matcher,
}

/// One place the anchor might be on the new build.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Candidate {
    /// The anchor's new RVA if this candidate is right.
    pub target: Rva,
    /// Start of the matched function on the new build.
    pub function: Rva,
    /// Overall score, 0 to 100.
    pub score: u8,
    /// Body similarity, 0 to 100 (wildcarded 4-grams, Jaccard).
    pub similarity: u8,
    /// What found it.
    pub sources: BTreeSet<Source>,
    /// Evidence in words (counts and percentages only).
    pub evidence: Vec<String>,
    /// Signatures that resolve to `target` on the new build, best first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signatures: Vec<Signature>,
    /// Why no signature could be built, when `signatures` is empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// The repair result for one anchor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Repair {
    /// Confidence in the first candidate; `None` when there is none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confidence: Option<Confidence>,
    /// Candidates, best first.
    pub candidates: Vec<Candidate>,
    /// Why the repair could not look, or other remarks.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

impl Repair {
    /// The first candidate when confidence is `high` and it has signatures.
    #[must_use]
    pub fn high(&self) -> Option<&Candidate> {
        (self.confidence == Some(Confidence::High))
            .then(|| self.candidates.first())
            .flatten()
            .filter(|c| !c.signatures.is_empty())
    }
}

/// Repair options.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RepairOptions {
    /// Use strings as evidence (turned off by the drill to measure bytes alone).
    pub use_strings: bool,
}

impl Default for RepairOptions {
    fn default() -> Self {
        Self { use_strings: true }
    }
}

/// Where an anchor sits inside its old function, and how its signature reaches it.
#[derive(Debug, Clone, Copy)]
struct Site {
    /// Old function bounds.
    start: u32,
    end: u32,
    /// The instruction the anchor is reached from (function anchors: the function start).
    anchor: u32,
    /// RIP operand that leads from the anchor to the anchor (data anchors), with offset 0.
    follow: Option<(i32, Option<RipOperand>)>,
}

/// Body features of one function.
#[derive(Debug, Clone, Default)]
struct Body {
    byte_len: u32,
    chunks: Vec<Vec<u16>>,
    grams: HashSet<u64>,
    strings: Vec<(u32, String)>,
}

/// Wildcard token (any byte).
const WILD: u16 = 0x100;

#[derive(Debug, Clone, PartialEq, Eq)]
struct CatalogKey {
    ptr: usize,
    classes: usize,
    strings: usize,
    registries: usize,
}

impl CatalogKey {
    fn of(catalog: &Catalog) -> Self {
        Self {
            ptr: std::ptr::from_ref(catalog) as usize,
            classes: catalog.classes.len(),
            strings: catalog.strings.len(),
            registries: catalog.registries.len(),
        }
    }
}

/// Shared state for repairing several anchors between one old and one new build.
#[derive(Debug)]
pub struct RepairContext<'t, 'o, 'n> {
    ids: &'t BTreeMap<String, Anchor>,
    old: Option<&'o PeImage<'o>>,
    old_offsets: &'t BTreeMap<String, Rva>,
    new: &'n PeImage<'n>,
    old_fn_index: Option<FunctionIndex>,
    new_fn_index: FunctionIndex,
    /// (old RVA, new RVA) of anchors that resolved, sorted by old RVA.
    anchors: Vec<(u32, u32)>,
    options: RepairOptions,
    /// New build: string text -> RVAs (built by [`Self::prepare`]).
    new_strings: HashMap<String, Vec<u32>>,
    /// New build: string RVA -> `lea` instructions that reference it.
    new_refs: HashMap<u32, Vec<u32>>,
    sites: HashMap<String, Result<Site, String>>,
    old_graph: Option<CallGraph>,
    new_graph: Option<CallGraph>,
    cached_new_catalog: Option<Catalog>,
    cached_new_synth: Option<(CatalogKey, SynthesisIndex)>,
    /// Where the build matcher puts each function.
    witness: Option<&'t Witness>,
    /// The bodies that tell which of its pairs need no review (built by [`Self::prepare`]).
    prover: Option<Prover>,
    /// How the fields of objects moved.
    field_moves: Option<&'t FieldMoves<'t>>,
}

impl<'t, 'o, 'n> RepairContext<'t, 'o, 'n> {
    /// Creates a context. `old_offsets` are the baseline build's RVAs; `anchors` are
    /// `(old, new)` RVA pairs of anchors that resolved on both builds.
    #[must_use]
    pub fn new(
        table: &'t AnchorTable,
        old: Option<&'o PeImage<'o>>,
        old_offsets: &'t BTreeMap<String, Rva>,
        new: &'n PeImage<'n>,
        anchors: &[(Rva, Rva)],
        options: RepairOptions,
    ) -> Self {
        Self::with_ids(&table.anchors, old, old_offsets, new, anchors, options)
    }

    /// Like [`Self::new`], from an anchor map (the drill uses anchors that are not in a table).
    #[must_use]
    pub fn with_ids(
        ids: &'t BTreeMap<String, Anchor>,
        old: Option<&'o PeImage<'o>>,
        old_offsets: &'t BTreeMap<String, Rva>,
        new: &'n PeImage<'n>,
        anchors: &[(Rva, Rva)],
        options: RepairOptions,
    ) -> Self {
        let mut anchors: Vec<(u32, u32)> = anchors.iter().map(|(o, n)| (o.0, n.0)).collect();
        anchors.sort_unstable();
        anchors.dedup();
        Self {
            ids,
            old,
            old_offsets,
            new,
            old_fn_index: old.map(FunctionIndex::from_image),
            new_fn_index: FunctionIndex::from_image(new),
            anchors,
            options,
            new_strings: HashMap::new(),
            new_refs: HashMap::new(),
            sites: HashMap::new(),
            old_graph: None,
            new_graph: None,
            cached_new_catalog: None,
            cached_new_synth: None,
            witness: None,
            prover: None,
            field_moves: None,
        }
    }

    /// Has every high-confidence repair checked against the build matcher, and lets the
    /// matcher repair what it is sure of ([`crate::confirm`]).
    pub(crate) const fn with_witness(mut self, witness: Option<&'t Witness>) -> Self {
        self.witness = witness;
        self
    }

    /// Lets `field_offset` anchors be repaired by how other code uses the same object.
    pub(crate) const fn with_field_moves(mut self, moves: Option<&'t FieldMoves<'t>>) -> Self {
        self.field_moves = moves;
        self
    }

    /// Lowers high confidence unless the build matcher puts the old function where the best
    /// candidate is. The candidates were compared by their bodies, and a near-copy can have
    /// the better one after a change to a number in both.
    fn heed_witness(&self, id: &str, repair: &mut Repair) {
        let (Some(witness), Some(Confidence::High), Some(best), Some(Ok(site))) = (
            self.witness,
            repair.confidence,
            repair.candidates.first(),
            self.sites.get(id),
        ) else {
            return;
        };
        let verdict = witness.verdict(site.start, best.function.0);
        if verdict == Verdict::Agrees {
            return;
        }
        repair.confidence = Some(Confidence::Medium);
        repair.notes.push(verdict.objection().unwrap_or_else(|| {
            "the build matcher found neither the old function nor another owner for this one, so only its body speaks for it".to_owned()
        }));
    }

    fn new_synth_index(&mut self, new_catalog: Option<&Catalog>) -> &SynthesisIndex {
        let key = match new_catalog {
            Some(c) => CatalogKey::of(c),
            None => {
                let c = self
                    .cached_new_catalog
                    .get_or_insert_with(|| catalog::harvest(self.new));
                CatalogKey::of(c)
            }
        };
        let needs_rebuild = self
            .cached_new_synth
            .as_ref()
            .is_none_or(|(cached_key, _)| *cached_key != key);
        if needs_rebuild {
            let catalog_ref = match new_catalog {
                Some(c) => c,
                None => self
                    .cached_new_catalog
                    .as_ref()
                    .expect("cached_new_catalog populated above"),
            };
            let idx = SynthesisIndex::build(self.new, catalog_ref);
            self.cached_new_synth = Some((key, idx));
        }
        &self
            .cached_new_synth
            .as_ref()
            .expect("cached_new_synth populated above")
            .1
    }

    /// Locates every anchor's old site and indexes the strings they use on the new build,
    /// in one pass over each image. Call once before [`Self::repair`].
    pub fn prepare(&mut self, ids: &[String]) {
        let mut wanted: HashSet<String> = HashSet::new();
        for id in ids {
            let site = self.locate_old(id);
            if let (Ok(site), Some(old)) = (&site, self.old) {
                if self.options.use_strings {
                    for (_, s) in
                        strings_in_function(old, self.old_fn_index.as_ref(), site.start, site.end)
                    {
                        wanted.insert(s);
                    }
                }
            }
            self.sites.insert(id.clone(), site);
        }
        if let Some(old) = self.old {
            let functions = ids.iter().any(|id| {
                self.entry(id)
                    .is_some_and(|e| e.kind == TargetKind::Function)
            });
            if let (Some(index), true, None) = (&self.old_fn_index, functions, &self.prover) {
                self.prover = self
                    .witness
                    .map(|_| Prover::new((old, index), (self.new, &self.new_fn_index)));
            }
            let has_use = !self.anchors.is_empty() || self.prover.is_some();
            if !ids.is_empty() && has_use && self.old_graph.is_none() {
                self.old_graph = Some(CallGraph::build(old));
                self.new_graph = Some(CallGraph::build(self.new));
            }
        }
        // Strings of the candidate functions are needed too, but those are only known
        // after candidates are collected; the shared ones (which are what matters for
        // evidence and string_ref proposals) are all in `wanted`.
        if wanted.is_empty() {
            return;
        }
        for (rva, text) in discover::data_strings(self.new) {
            self.new_strings.entry(text).or_default().push(rva.0);
        }
        self.new_strings.retain(|k, _| wanted.contains(k));
        let targets: HashSet<u32> = self.new_strings.values().flatten().copied().collect();
        self.new_refs = discover::lea_refs_to(self.new, &targets);
    }

    fn entry(&self, id: &str) -> Option<&Anchor> {
        self.ids.get(id)
    }

    /// Finds the anchor's anchor on the old build.
    fn locate_old(&self, id: &str) -> Result<Site, String> {
        let entry = self
            .entry(id)
            .ok_or_else(|| format!("'{id}' is not in the table"))?;
        let old_rva = self
            .old_offsets
            .get(id)
            .ok_or("the baseline build has no RVA for this anchor")?
            .0;
        let Some(old) = self.old else {
            // Without the old EXE only the neighbours' shift can be used.
            return Ok(Site {
                start: old_rva,
                end: old_rva,
                anchor: old_rva,
                follow: None,
            });
        };
        if entry.kind == TargetKind::Function {
            let (start, end) = extent(old, old_rva);
            return Ok(Site {
                start,
                end,
                anchor: old_rva,
                follow: None,
            });
        }
        // Data and vtables: use the code that one of the signatures anchors on.
        for sig in &entry.signatures {
            let (Some(Ok(anchor)), Some(follow)) = (sig.anchor(old), sig.follow()) else {
                continue;
            };
            if sig.resolve(old) != Ok(Rva(old_rva)) {
                continue;
            }
            // Follow the offset now: the instruction that reads the anchor (the `mov` or
            // `lea` with the RIP operand) is what survives patches, not whatever bytes
            // the old pattern happened to start with.
            let (offset, rip) = follow;
            let Ok(point) = u32::try_from(i64::from(anchor.0) + i64::from(offset)) else {
                continue;
            };
            if !old.is_code(u64::from(point)) {
                continue;
            }
            let (start, end) = extent(old, point);
            return Ok(Site {
                start,
                end,
                anchor: point,
                follow: Some((0, rip)),
            });
        }
        Err("no pattern or string signature resolves to it on the old build, so there is no code to follow".to_owned())
    }

    /// Repairs one anchor. [`Self::prepare`] must have seen it.
    #[must_use]
    pub fn repair(&self, id: &str) -> Repair {
        if let (Some(moves), Some(entry)) = (self.field_moves, self.entry(id)) {
            if entry.kind == TargetKind::FieldOffset {
                return self.repair_field_by_use(id, entry, moves);
            }
        }
        let mut repair = self.repair_by_body(id);
        self.heed_witness(id, &mut repair);
        self.confirm_by_matcher(id, &mut repair);
        repair
    }

    /// Puts the function that the build matcher names first, with high confidence, when that
    /// pair needs no review.
    fn confirm_by_matcher(&self, id: &str, repair: &mut Repair) {
        let is_start = |site: &Site| {
            let start = self.old.and_then(|old| old.function_start(site.start));
            start == Some(Rva(site.start)) && site.anchor == site.start && site.follow.is_none()
        };
        let Some(Ok(site)) = self.sites.get(id) else {
            return;
        };
        if repair.confidence == Some(Confidence::High) || !is_start(site) {
            return;
        }
        let Some((new, proof)) = self.proven(site.start) else {
            return;
        };
        let Some(mut found) = self.evaluate(id, Rva(new)) else {
            return;
        };
        if found.target != Rva(new) || found.signatures.is_empty() {
            return;
        }
        found.sources = BTreeSet::from([Source::Matcher]);
        found.score = found.score.max(CONFIRMED_SCORE);
        found.evidence.push(format!(
            "the build matcher puts it here and {}",
            proof.in_words()
        ));
        repair.candidates.retain(|c| c.function != found.function);
        repair.candidates.insert(0, found);
        repair.candidates.truncate(MAX_CANDIDATES);
        repair.confidence = Some(Confidence::High);
        repair.notes.clear();
    }

    /// Where the old function at `start` is now, if the matcher's word is enough.
    fn proven(&self, start: u32) -> Option<(u32, Proof)> {
        let case = Case {
            prover: self.prover.as_ref()?,
            old_calls: self.old_graph.as_ref()?,
            new_calls: self.new_graph.as_ref()?,
            witness: self.witness?,
        };
        case.prove(start)
    }

    fn repair_by_body(&self, id: &str) -> Repair {
        let site = match self.sites.get(id) {
            Some(Ok(site)) => *site,
            Some(Err(why)) => return Repair::nothing(why.clone()),
            None => return Repair::nothing("not prepared".to_owned()),
        };
        let mut found: BTreeMap<u32, BTreeSet<Source>> = BTreeMap::new();
        let old_body = self
            .old
            .map(|old| self.body(old, self.old_fn_index.as_ref(), site.start, site.end));
        if let Some(body) = &old_body {
            for f in self.byte_candidates(body) {
                found.entry(f).or_default().insert(Source::Bytes);
            }
            if self.options.use_strings {
                for f in self.string_candidates(&site, body) {
                    found.entry(f).or_default().insert(Source::Strings);
                }
            }
        }
        for f in self.neighbor_candidates(site.start) {
            found.entry(f).or_default().insert(Source::Neighbor);
        }
        let cluster_hits = self.cluster_candidates(site.start);
        for &f in cluster_hits.keys() {
            found.entry(f).or_default().insert(Source::Cluster);
        }
        let mut notes = Vec::new();
        if self.old.is_none() {
            notes.push(
                "no copy of the previous build's EXE: only the neighbours' shift was used"
                    .to_owned(),
            );
        }
        if found.is_empty() {
            notes.push("no candidate found".to_owned());
            return Repair {
                confidence: None,
                candidates: Vec::new(),
                notes,
            };
        }
        let neighbor_shift = self.nearest_shift(site.start);
        let mut scored: Vec<Candidate> = found
            .into_iter()
            .map(|(f, sources)| {
                self.score(
                    old_body.as_ref(),
                    &site,
                    f,
                    sources,
                    neighbor_shift,
                    cluster_hits.get(&f).copied(),
                )
            })
            .collect();
        scored.sort_by(|a, b| b.score.cmp(&a.score).then(a.function.cmp(&b.function)));
        scored.truncate(MAX_CANDIDATES);
        let confidence = confidence_of(&scored);
        for c in scored.iter_mut().take(MAX_WITH_SIGNATURES) {
            self.build_signatures(id, &site, c);
        }
        // A candidate with no working signature cannot be applied; drop high confidence.
        let confidence = match (confidence, scored.first()) {
            (Some(Confidence::High), Some(c)) if c.signatures.is_empty() => {
                Some(Confidence::Medium)
            }
            (c, _) => c,
        };
        let confidence = match &old_body {
            Some(body)
                if confidence == Some(Confidence::High)
                    && self.has_twin_on_old(body, site.start) =>
            {
                notes.push(
                    "the previous build has another function that is almost the same, so the body cannot tell them apart"
                        .to_owned(),
                );
                Some(Confidence::Medium)
            }
            _ => confidence,
        };
        Repair {
            confidence,
            candidates: scored,
            notes,
        }
    }

    /// Repairs one broken or suspect anchor (`Function` or `FieldOffset`) using both
    /// standard byte/string/neighbor matching and a two-build [`StructDiffReport`].
    ///
    /// Fails closed on `AmbiguousConflicting` correspondences or competing field offsets
    /// (never emitting `Confidence::High` for conflicting or uncorroborated candidates).
    #[must_use]
    pub fn repair_with_structure_diff(
        &mut self,
        id: &str,
        diff: &StructDiffReport,
        new_catalog: Option<&Catalog>,
    ) -> Repair {
        let Some(entry) = self.entry(id).cloned() else {
            return Repair::nothing(format!("'{id}' is not in the table"));
        };
        if entry.kind == TargetKind::FieldOffset {
            let by_diff = self.repair_field_with_structure_diff(id, &entry, diff, new_catalog);
            return match self.field_moves {
                Some(moves) => {
                    join_field_repairs(by_diff, self.repair_field_by_use(id, &entry, moves))
                }
                None => by_diff,
            };
        }
        if !self.sites.contains_key(id) {
            let site = self.locate_old(id);
            self.sites.insert(id.to_owned(), site);
        }
        let base = self.repair(id);
        if entry.kind != TargetKind::Function {
            return base;
        }
        let mut repair = self.follow_structure_diff(id, base, diff, new_catalog);
        self.heed_witness(id, &mut repair);
        repair
    }

    fn follow_structure_diff(
        &mut self,
        id: &str,
        mut base: Repair,
        diff: &StructDiffReport,
        new_catalog: Option<&Catalog>,
    ) -> Repair {
        let Some(old_rva) = self.old_offsets.get(id).copied() else {
            return base;
        };

        let matching: Vec<&FunctionDiff> = diff
            .functions
            .iter()
            .filter(|f| f.baseline_rva == Some(old_rva.0))
            .collect();

        let distinct_targets: BTreeSet<u32> =
            matching.iter().filter_map(|f| f.current_rva).collect();
        let has_conflict = matching.iter().any(|f| {
            f.bucket == DiffBucket::AmbiguousConflicting
                || f.correspondence == CorrespondenceMethod::CompeteConflict
        }) || distinct_targets.len() > 1
            || base.candidates.first().is_some_and(|c| {
                is_ambiguous_current_function(diff, c.function.0)
                    || struct_diff_other_owner_of_current(diff, c.function.0, old_rva.0).is_some()
            });

        if has_conflict {
            for c in &mut base.candidates {
                if let Some(other_base) =
                    struct_diff_other_owner_of_current(diff, c.function.0, old_rva.0)
                {
                    let msg = format!(
                        "structural diff address reuse conflict: 0x{:X} belongs to baseline 0x{other_base:X}, not {old_rva}",
                        c.function.0
                    );
                    c.evidence.push(msg.clone());
                    c.notes.push(msg);
                }
            }
            let mut missing_candidates = Vec::new();
            for fd in &matching {
                for &comp in &fd.competing_candidates {
                    if TargetKind::Function.check(self.new, Rva(comp)).is_err() {
                        continue;
                    }
                    if let Some(existing) =
                        base.candidates.iter_mut().find(|c| c.function == Rva(comp))
                    {
                        existing.sources.insert(Source::StructureDiff);
                        existing.evidence.push(
                            "competing structural diff candidate (ambiguous_conflicting)"
                                .to_owned(),
                        );
                    } else if !missing_candidates.contains(&comp) {
                        missing_candidates.push(comp);
                    }
                }
            }
            if !missing_candidates.is_empty() {
                let new_img = self.new;
                let synth_index = self.new_synth_index(new_catalog);
                for comp in missing_candidates {
                    let sigs =
                        synthesize_function_locators_indexed(new_img, synth_index, Rva(comp))
                            .map(|s| s.signatures)
                            .unwrap_or_default();
                    base.candidates.push(Candidate {
                        target: Rva(comp),
                        function: Rva(comp),
                        score: 40,
                        similarity: 0,
                        sources: BTreeSet::from([Source::StructureDiff]),
                        evidence: vec![
                            "competing structural diff candidate (ambiguous_conflicting)"
                                .to_owned(),
                        ],
                        signatures: sigs,
                        notes: Vec::new(),
                    });
                }
            }
            base.candidates
                .sort_by(|a, b| b.score.cmp(&a.score).then(a.function.cmp(&b.function)));
            base.candidates.truncate(MAX_CANDIDATES);
            base.confidence = (!base.candidates.is_empty()).then_some(Confidence::Low);
            base.notes.push(
                "structural diff flagged ambiguous/conflicting function correspondence; manual review required"
                    .to_owned(),
            );
            return base;
        }

        let trusted: Vec<&FunctionDiff> = matching
            .into_iter()
            .filter(|f| {
                matches!(
                    f.bucket,
                    DiffBucket::IndependentlyReviewed
                        | DiffBucket::CorroboratedStaticUnverified
                        | DiffBucket::Changed
                )
            })
            .collect();
        let [fd] = trusted.as_slice() else {
            return base;
        };
        let Some(new_fn_rva) = fd.current_rva else {
            return base;
        };
        if TargetKind::Function
            .check(self.new, Rva(new_fn_rva))
            .is_err()
        {
            return base;
        }
        if self.new.runtime_function_count() > 0
            && self
                .new
                .function_start(new_fn_rva)
                .is_some_and(|start| start.0 != new_fn_rva)
        {
            base.notes.push(format!(
                "structural diff target 0x{new_fn_rva:X} is mid-function on the new build"
            ));
            base.confidence = base.confidence.map(|c| c.max(Confidence::Low));
            return base;
        }
        if is_ambiguous_current_function(diff, new_fn_rva) {
            base.confidence = (!base.candidates.is_empty()).then_some(Confidence::Low);
            base.notes.push(
                "structural diff target is contested by competing baseline functions; manual review required"
                    .to_owned(),
            );
            return base;
        }

        let new_img = self.new;
        let synth = {
            let synth_index = self.new_synth_index(new_catalog);
            synthesize_function_locators_indexed(new_img, synth_index, Rva(new_fn_rva))
        };
        let struct_score = fd.confidence.max(HIGH_SCORE.saturating_add(7));
        let evidence_msg = format!(
            "matched via two-build structural diff ({}, {:?}, {}%)",
            fd.bucket.as_str(),
            fd.correspondence,
            fd.confidence
        );

        if let Some(existing) = base
            .candidates
            .iter_mut()
            .find(|c| c.function == Rva(new_fn_rva))
        {
            existing.sources.insert(Source::StructureDiff);
            existing.score = existing.score.max(struct_score);
            existing
                .evidence
                .push("matched via two-build structural diff".to_owned());
            existing.evidence.push(evidence_msg);
            match synth {
                Ok(loc) => {
                    let mut sigs = loc.signatures;
                    for old_sig in existing.signatures.drain(..) {
                        if old_sig.resolve(self.new) == Ok(Rva(new_fn_rva))
                            && !sigs.contains(&old_sig)
                        {
                            sigs.push(old_sig);
                        }
                    }
                    existing.signatures = sigs;
                    existing.notes.extend(loc.warnings);
                }
                Err(err) => {
                    existing.notes.push(scrub(&err));
                }
            }
        } else {
            let similarity = self
                .sites
                .get(id)
                .and_then(|res| res.as_ref().ok())
                .and_then(|site| {
                    let old_img = self.old?;
                    let old_body =
                        self.body(old_img, self.old_fn_index.as_ref(), site.start, site.end);
                    let (new_start, new_end) = extent(self.new, new_fn_rva);
                    let new_body =
                        self.body(self.new, Some(&self.new_fn_index), new_start, new_end);
                    Some(pct(jaccard(&old_body.grams, &new_body.grams)))
                })
                .unwrap_or(0);
            let (signatures, notes) = match synth {
                Ok(loc) => (loc.signatures, loc.warnings),
                Err(err) => (Vec::new(), vec![scrub(&err)]),
            };
            base.candidates.push(Candidate {
                target: Rva(new_fn_rva),
                function: Rva(new_fn_rva),
                score: struct_score,
                similarity,
                sources: BTreeSet::from([Source::StructureDiff]),
                evidence: vec![
                    "matched via two-build structural diff".to_owned(),
                    evidence_msg,
                ],
                signatures,
                notes,
            });
        }

        base.candidates
            .sort_by(|a, b| b.score.cmp(&a.score).then(a.function.cmp(&b.function)));
        base.candidates.truncate(MAX_CANDIDATES);

        let mut addr_reuse_note = None;
        for (idx, c) in base.candidates.iter_mut().enumerate() {
            if let Some(other_base) =
                struct_diff_other_owner_of_current(diff, c.function.0, old_rva.0)
            {
                let msg = format!(
                    "structural diff address reuse conflict: 0x{:X} belongs to baseline 0x{other_base:X}, not {old_rva}",
                    c.function.0
                );
                if !c.notes.contains(&msg) {
                    c.evidence.push(msg.clone());
                    c.notes.push(msg.clone());
                }
                if (idx == 0 || c.function == Rva(new_fn_rva)) && addr_reuse_note.is_none() {
                    addr_reuse_note = Some(msg);
                }
            }
        }

        if let Some(note) = addr_reuse_note {
            base.notes.push(note);
            base.confidence = (!base.candidates.is_empty()).then_some(Confidence::Low);
            return base;
        }

        base.confidence = match base.candidates.first() {
            None => None,
            Some(best) if best.signatures.is_empty() => {
                if best.score >= MEDIUM_SCORE {
                    Some(Confidence::Medium)
                } else {
                    Some(Confidence::Low)
                }
            }
            Some(best) if best.sources.contains(&Source::StructureDiff) => {
                let runner_up = base.candidates.get(1).map_or(0, |c| c.score);
                let clear = best.score.saturating_sub(runner_up) >= HIGH_MARGIN;
                if best.score >= HIGH_SCORE && clear {
                    Some(Confidence::High)
                } else if best.score >= MEDIUM_SCORE {
                    Some(Confidence::Medium)
                } else {
                    Some(Confidence::Low)
                }
            }
            Some(_) => confidence_of(&base.candidates),
        };
        base
    }

    fn repair_field_with_structure_diff(
        &mut self,
        id: &str,
        entry: &Anchor,
        diff: &StructDiffReport,
        new_catalog: Option<&Catalog>,
    ) -> Repair {
        let Some(old_rva) = self.old_offsets.get(id).copied() else {
            return Repair::nothing(
                "the baseline build has no offset for this field anchor".to_owned(),
            );
        };
        let old_offset = i64::from(old_rva.0);

        // Identify the accessing function(s) on the baseline build from existing signatures.
        let mut old_access_fns = BTreeSet::new();
        if let Some(old_img) = self.old {
            for sig in &entry.signatures {
                if let Some(Ok(anchor)) = sig.code_anchor(old_img) {
                    let fn_start = old_img.function_start(anchor.0).unwrap_or(anchor);
                    old_access_fns.insert(fn_start.0);
                }
            }
        }
        let old_fn_count = old_access_fns.len();

        let fn_conflict = old_access_fns
            .iter()
            .any(|&old_fn| is_ambiguous_baseline_function(diff, old_fn));

        let rows_by_offset: Vec<&FieldDiff> = diff
            .fields
            .iter()
            .filter(|fd| {
                fd.old_offset == Some(old_offset)
                    && fd.deref_path.is_empty()
                    && fd.access != Some(AccessKind::Address)
            })
            .collect();

        let has_fn_match = !old_access_fns.is_empty()
            && rows_by_offset.iter().any(|fd| {
                fd.baseline_function_rva
                    .is_some_and(|bfn| old_access_fns.contains(&bfn))
            });

        let mut relevant_rows: Vec<&FieldDiff> = if !old_access_fns.is_empty() {
            if has_fn_match {
                rows_by_offset
                    .iter()
                    .copied()
                    .filter(|fd| {
                        fd.baseline_function_rva
                            .is_some_and(|bfn| old_access_fns.contains(&bfn))
                            || (fd.baseline_function_rva.is_none()
                                && fd.bucket == DiffBucket::AmbiguousConflicting)
                    })
                    .collect()
            } else {
                // Baseline signatures resolved to specific function(s), none of which matched in diff.
                Vec::new()
            }
        } else {
            rows_by_offset.clone()
        };

        // Also pull in any AmbiguousConflicting row sharing an owner_type with matched rows.
        let matched_owners: BTreeSet<&str> = relevant_rows
            .iter()
            .filter_map(|fd| fd.owner_type.as_deref())
            .collect();
        if !matched_owners.is_empty() {
            for fd in &rows_by_offset {
                if fd.bucket == DiffBucket::AmbiguousConflicting
                    && fd
                        .owner_type
                        .as_deref()
                        .is_some_and(|ot| matched_owners.contains(ot))
                    && !relevant_rows.iter().any(|r| std::ptr::eq(*r, *fd))
                {
                    relevant_rows.push(fd);
                }
            }
        }

        let row_fn_conflict = relevant_rows.iter().any(|fd| {
            fd.baseline_function_rva
                .is_some_and(|bfn| is_ambiguous_baseline_function(diff, bfn))
                || fd
                    .current_function_rva
                    .is_some_and(|cfn| is_ambiguous_current_function(diff, cfn))
        });

        let mut has_conflict = fn_conflict
            || row_fn_conflict
            || relevant_rows
                .iter()
                .any(|fd| fd.bucket == DiffBucket::AmbiguousConflicting);

        let mut by_offset: BTreeMap<u32, Vec<&FieldDiff>> = BTreeMap::new();
        for fd in &relevant_rows {
            if !matches!(
                fd.bucket,
                DiffBucket::IndependentlyReviewed
                    | DiffBucket::CorroboratedStaticUnverified
                    | DiffBucket::Changed
            ) {
                continue;
            }
            let Some(off) = fd.new_offset else {
                continue;
            };
            let Ok(off_u32) = u32::try_from(off) else {
                continue;
            };
            if off_u32 > MAX_FIELD_OFFSET {
                continue;
            }
            by_offset.entry(off_u32).or_default().push(fd);
        }

        if by_offset.len() > 1 {
            has_conflict = true;
        }

        let missing_old_exe = self.old.is_none();
        let required_fn_count = if missing_old_exe {
            entry.signatures.len()
        } else {
            old_fn_count
        };

        let mut notes = Vec::new();
        if missing_old_exe {
            notes.push(
                "no copy of the previous build's EXE: baseline field sites could not be verified"
                    .to_owned(),
            );
        }
        if has_conflict {
            notes.push(DIFF_CONFLICT.to_owned());
        }
        if by_offset.is_empty() {
            if notes.is_empty() {
                notes.push("no matching field offset candidate in structural diff".to_owned());
            }
            return Repair {
                confidence: None,
                candidates: Vec::new(),
                notes,
            };
        }

        let multiple_offsets = by_offset.len() > 1;
        let mut prepared_offsets = Vec::new();
        for (cand_offset, rows) in by_offset {
            let mut sites = Vec::new();
            let mut distinct_fns = BTreeSet::new();
            for fd in &rows {
                let Some(c_fn) = fd.current_function_rva else {
                    continue;
                };
                distinct_fns.insert(c_fn);
                if let Some(c_site) = fd.current_site_rva {
                    sites.push(FieldAccessSite {
                        function_rva: c_fn,
                        site_rva: c_site,
                        base_reg: None,
                    });
                } else if let Some(found_site) = find_field_site_in_fn(self.new, c_fn, cand_offset)
                {
                    sites.push(FieldAccessSite {
                        function_rva: c_fn,
                        site_rva: found_site,
                        base_reg: None,
                    });
                }
            }
            prepared_offsets.push((cand_offset, rows, sites, distinct_fns));
        }

        let new_img = self.new;
        let mut candidates = Vec::new();
        for (cand_offset, rows, sites, distinct_fns) in prepared_offsets {
            let first_fn = distinct_fns.iter().next().copied().unwrap_or(0);
            let synth = {
                let synth_index = self.new_synth_index(new_catalog);
                synthesize_field_locators_indexed(new_img, synth_index, cand_offset, &sites)
            };
            let (signatures, mut cand_notes) = match synth {
                Ok(loc) => (loc.signatures, loc.warnings),
                Err(err) => (Vec::new(), vec![scrub(&err)]),
            };

            let matched_sig_fns = signatures.len();
            let missing_prior_site = required_fn_count >= 2 && matched_sig_fns < 2;
            let score = if has_conflict || multiple_offsets {
                45
            } else if signatures.is_empty() {
                50
            } else if missing_prior_site {
                cand_notes.push(format!(
                    "only {matched_sig_fns} accessing function matched when {required_fn_count} existed on baseline"
                ));
                75
            } else if missing_old_exe {
                75
            } else {
                92
            };

            let mut evidence = vec![
                "matched via two-build structural diff".to_owned(),
                format!(
                    "field +0x{old_offset:X} -> +0x{cand_offset:X} across {} matched function(s)",
                    distinct_fns.len()
                ),
            ];
            if rows.iter().any(|fd| fd.disp8_to_disp32_crossing) {
                evidence.push("disp8<->disp32 encoding boundary crossed".to_owned());
            }
            if has_conflict || multiple_offsets {
                evidence.push("competing or ambiguous field correspondence".to_owned());
            }

            candidates.push(Candidate {
                target: Rva(cand_offset),
                function: Rva(first_fn),
                score,
                similarity: if has_conflict || multiple_offsets {
                    50
                } else {
                    100
                },
                sources: BTreeSet::from([Source::StructureDiff]),
                evidence,
                signatures,
                notes: cand_notes,
            });
        }

        candidates.sort_by(|a, b| b.score.cmp(&a.score).then(a.target.cmp(&b.target)));
        candidates.truncate(MAX_CANDIDATES);

        let confidence = if has_conflict || multiple_offsets {
            (!candidates.is_empty()).then_some(Confidence::Low)
        } else if let Some(best) = candidates.first() {
            if best.signatures.is_empty() {
                if best.score >= MEDIUM_SCORE {
                    Some(Confidence::Medium)
                } else {
                    Some(Confidence::Low)
                }
            } else if !missing_old_exe
                && best.score >= HIGH_SCORE
                && !(required_fn_count >= 2 && best.signatures.len() < 2)
            {
                Some(Confidence::High)
            } else if best.score >= MEDIUM_SCORE {
                Some(Confidence::Medium)
            } else {
                Some(Confidence::Low)
            }
        } else {
            None
        };

        Repair {
            confidence,
            candidates,
            notes,
        }
    }

    /// Finds a field again by the code that uses it on both builds ([`FieldMoves`]).
    fn repair_field_by_use(&self, id: &str, entry: &Anchor, moves: &FieldMoves<'_>) -> Repair {
        let Some(old_offset) = self.old_offsets.get(id).map(|r| r.0) else {
            return Repair::nothing(
                "the baseline build has no offset for this field anchor".to_owned(),
            );
        };
        let sites = field_sites(entry, self.old, old_offset);
        if sites.is_empty() {
            return Repair::nothing(
                "no signature of this field resolves to it on the old build, so there is no code to follow".to_owned(),
            );
        }
        let evidence = moves.ask(&sites, old_offset);
        let mut confidence = None;
        let mut candidates = Vec::new();
        let ranked = evidence.ranked();
        for &(offset, trust) in ranked.iter().take(MAX_WITH_SIGNATURES) {
            let readers = evidence.readers.get(&offset).copied().unwrap_or_default();
            let others = evidence.others.get(&offset).copied().unwrap_or_default();
            let score = match trust {
                Confidence::High => 95,
                Confidence::Medium => 75,
                Confidence::Low => 45,
            };
            let mut candidate = Candidate {
                target: Rva(offset),
                function: Rva(0),
                score,
                similarity: if evidence.unchanged_reader { 100 } else { score },
                sources: BTreeSet::from([Source::FieldUse]),
                evidence: vec![
                    format!("field +0x{old_offset:X} -> +0x{offset:X}"),
                    format!(
                        "{} of the functions its signatures read it in and {} other functions with the same object use it there",
                        readers.functions, others.functions
                    ),
                ],
                signatures: Vec::new(),
                notes: Vec::new(),
            };
            let places = |of: &BTreeMap<u32, BTreeSet<(u32, u32)>>| -> Vec<(u32, u32)> {
                of.get(&offset).into_iter().flatten().copied().collect()
            };
            let by_reader = self.sign_field(&mut candidate, &places(&evidence.reader_sites));
            // Another function may work on a class that only shares a base with this one. The
            // offset is the same today; a person has to say that it is the same field.
            if !by_reader && self.sign_field(&mut candidate, &places(&evidence.other_sites)) {
                candidate.notes.push(
                    "the signature is in another function than before: check that it is the same object".to_owned(),
                );
            }
            let trust = if by_reader {
                trust
            } else {
                trust.max(Confidence::Medium)
            };
            confidence.get_or_insert(trust);
            candidates.push(candidate);
        }
        let mut notes = Vec::new();
        if candidates.is_empty() {
            notes.push("no matched code shows where this field went".to_owned());
        } else if ranked.len() > 1 {
            notes.push("the code that uses this object names more than one offset".to_owned());
        }
        if evidence.doubtful_readers > 0 {
            notes.push(
                "the function that reads this field uses its fields in another order now, so it cannot say which is which".to_owned(),
            );
        }
        Repair {
            confidence,
            candidates,
            notes,
        }
    }

    /// Gives `candidate` signatures at one of `places` (`(function, instruction)` on the new
    /// build). Says whether it found any.
    fn sign_field(&self, candidate: &mut Candidate, places: &[(u32, u32)]) -> bool {
        let mut functions = BTreeSet::new();
        for &(function, site) in places {
            functions.insert(function);
            if functions.len() > MAX_FIELD_READERS {
                break;
            }
            let elsewhere: Vec<Rva> = places
                .iter()
                .filter(|(f, _)| *f != function)
                .take(MAX_FIELD_READERS)
                .map(|(_, s)| Rva(*s))
                .collect();
            match discover::propose_field_signatures(
                self.new,
                Rva(site),
                candidate.target.0,
                &elsewhere,
            ) {
                Ok((proposals, _)) => {
                    candidate.function = Rva(function);
                    candidate.signatures = proposals.into_iter().map(|p| p.signature).collect();
                    candidate.notes.clear();
                    return true;
                }
                Err(why) if candidate.notes.is_empty() => candidate.notes.push(scrub(&why)),
                Err(_) => {}
            }
        }
        false
    }

    /// Scores a function named by hand (an accepted RVA) and builds signatures.
    #[must_use]
    pub fn evaluate(&self, id: &str, function: Rva) -> Option<Candidate> {
        let Some(Ok(site)) = self.sites.get(id) else {
            return None;
        };
        let old_body = self
            .old
            .map(|old| self.body(old, self.old_fn_index.as_ref(), site.start, site.end));
        let start = self
            .new
            .function_start(function.0)
            .map_or(function.0, |r| r.0);
        let mut c = self.score(
            old_body.as_ref(),
            site,
            start,
            BTreeSet::from([Source::Manual]),
            self.nearest_shift(site.start),
            None,
        );
        self.build_signatures(id, site, &mut c);
        Some(c)
    }

    fn body(
        &self,
        image: &PeImage<'_>,
        fn_index: Option<&FunctionIndex>,
        start: u32,
        end: u32,
    ) -> Body {
        let ranges = if image.function_start(start).is_some() {
            function_chunks(image, fn_index, start)
        } else {
            let capped = start.saturating_add(end.saturating_sub(start).min(MAX_BODY));
            vec![(start, capped)]
        };
        let mut byte_len = 0u32;
        let mut chunks = Vec::with_capacity(ranges.len());
        let mut grams = HashSet::new();
        let mut strings = Vec::new();
        for (chunk_start, chunk_end) in ranges {
            let len = chunk_end.saturating_sub(chunk_start) as usize;
            let tokens = image
                .read(Rva(chunk_start), len)
                .map(tokens_of)
                .unwrap_or_default();
            byte_len = byte_len.saturating_add(len as u32);
            grams.extend(grams_of(&tokens));
            if self.options.use_strings {
                strings.extend(strings_in(image, chunk_start, chunk_end));
            }
            chunks.push(tokens);
        }
        Body {
            byte_len,
            chunks,
            grams,
            strings,
        }
    }

    fn byte_candidates(&self, body: &Body) -> BTreeSet<u32> {
        Self::functions_with_pieces_of(self.new, body).0
    }

    /// Whether the old build has another function that is almost the same as `body` (which
    /// starts at `start`). Template copies and generated destructors often are. Similarity
    /// alone then cannot tell which copy is the right one on the new build, unless `body`
    /// uses a string that still exists and that the copy does not use.
    fn has_twin_on_old(&self, body: &Body, start: u32) -> bool {
        let Some(old) = self.old else { return false };
        let (functions, too_common) = Self::functions_with_pieces_of(old, body);
        let own: HashSet<&str> = body
            .strings
            .iter()
            .map(|(_, s)| s.as_str())
            .filter(|s| self.new_strings.contains_key(*s))
            .collect();
        let is_twin = |f: u32| {
            let (from, to) = extent(old, f);
            let other = self.body(old, self.old_fn_index.as_ref(), from, to);
            jaccard(&body.grams, &other.grams) >= TWIN_SIMILARITY
                && own
                    .iter()
                    .all(|s| other.strings.iter().any(|(_, o)| o == s))
        };
        (too_common && own.is_empty()) || functions.into_iter().filter(|&f| f != start).any(is_twin)
    }

    /// Functions of `image` that contain a piece of `body`, and whether at least half of the
    /// pieces were too common to follow.
    fn functions_with_pieces_of(image: &PeImage<'_>, body: &Body) -> (BTreeSet<u32>, bool) {
        let mut out = BTreeSet::new();
        let (mut searched, mut common) = (0usize, 0usize);
        for tokens in &body.chunks {
            let n = tokens.len();
            if n == 0 {
                continue;
            }
            let mut offsets: Vec<usize> = vec![0, n / 4, n / 2, (3 * n) / 4];
            offsets.dedup();
            for off in offsets {
                let end = (off + WINDOW).min(n);
                let window = &tokens[off..end];
                if window.iter().filter(|&&t| t != WILD).count() < MIN_CONCRETE {
                    continue;
                }
                let Ok(pattern) = BytePattern::parse(&pattern_text(window)) else {
                    continue;
                };
                searched += 1;
                let mut hits = Vec::new();
                for (section, bytes) in image.code_sections() {
                    for rel in pattern.scan(bytes) {
                        hits.push(section.virtual_address + rel as u32);
                        if hits.len() > MAX_WINDOW_HITS {
                            break;
                        }
                    }
                    if hits.len() > MAX_WINDOW_HITS {
                        break;
                    }
                }
                if hits.len() > MAX_WINDOW_HITS {
                    common += 1;
                    continue;
                }
                for hit in hits {
                    let fallback = hit.saturating_sub(off as u32);
                    out.insert(image.function_start(hit).map_or(fallback, |r| r.0));
                }
            }
        }
        (out, common > 0 && common * 2 >= searched)
    }

    fn string_candidates(&self, site: &Site, body: &Body) -> BTreeSet<u32> {
        let mut out = BTreeSet::new();
        let mut seen_texts = HashSet::new();
        for (old_insn, text) in &body.strings {
            if !seen_texts.insert(text.as_str()) {
                continue;
            }
            if seen_texts.len() > MAX_STRINGS {
                break;
            }
            let Some(rvas) = self.new_strings.get(text) else {
                continue;
            };
            for rva in rvas {
                for insn in self.new_refs.get(rva).into_iter().flatten() {
                    let fallback = insn.saturating_sub(old_insn.saturating_sub(site.start));
                    out.insert(self.new.function_start(*insn).map_or(fallback, |r| r.0));
                }
            }
        }
        out
    }

    /// Shift (new - old) of the nearest resolved anchor, excluding one at `old` itself.
    fn nearest_shift(&self, old: u32) -> Option<i64> {
        self.anchors
            .iter()
            .filter(|(o, _)| *o != old)
            .min_by_key(|(o, _)| o.abs_diff(old))
            .map(|(o, n)| i64::from(*n) - i64::from(*o))
    }

    fn neighbor_candidates(&self, old: u32) -> BTreeSet<u32> {
        let mut near: Vec<&(u32, u32)> = self.anchors.iter().filter(|(o, _)| *o != old).collect();
        near.sort_by_key(|(o, _)| o.abs_diff(old));
        let mut out = BTreeSet::new();
        for (o, n) in near.into_iter().take(2) {
            let shifted = i64::from(old) + i64::from(*n) - i64::from(*o);
            let Ok(at) = u32::try_from(shifted) else {
                continue;
            };
            if self.new.is_code(u64::from(at)) {
                out.insert(self.new.function_start(at).map_or(at, |r| r.0));
            }
        }
        out
    }

    /// Relocates a broken function using its surviving call-graph cluster: every caller or
    /// callee of `old_fn` that already resolved on both builds (`self.anchors`) votes for its
    /// corresponding callees/callers on the new build. Returns `new_fn_rva -> (matched, total)`.
    fn cluster_candidates(&self, old_fn: u32) -> BTreeMap<u32, (usize, usize)> {
        let (Some(old_g), Some(new_g)) = (&self.old_graph, &self.new_graph) else {
            return BTreeMap::new();
        };
        let old_to_new: HashMap<u32, u32> = self
            .anchors
            .iter()
            .filter(|(o, _)| *o != old_fn)
            .copied()
            .collect();
        if old_to_new.is_empty() {
            return BTreeMap::new();
        }
        let resolved_new: HashSet<u32> = old_to_new.values().copied().collect();
        let old_rva = Rva(old_fn);

        let mapped_callers: Vec<u32> = old_g
            .callers(old_rva)
            .iter()
            .filter_map(|c| old_to_new.get(&c.0).copied())
            .collect();
        let mapped_callees: Vec<u32> = old_g
            .callees(old_rva)
            .iter()
            .filter_map(|c| old_to_new.get(&c.0).copied())
            .collect();
        let total_peers = mapped_callers.len() + mapped_callees.len();
        if total_peers == 0 {
            return BTreeMap::new();
        }

        let mut votes: BTreeMap<u32, usize> = BTreeMap::new();
        for new_caller in mapped_callers {
            for cand in new_g.callees(Rva(new_caller)) {
                if !resolved_new.contains(&cand.0) && self.new.is_code(u64::from(cand.0)) {
                    let start = self.new.function_start(cand.0).map_or(cand.0, |r| r.0);
                    *votes.entry(start).or_default() += 1;
                }
            }
        }
        for new_callee in mapped_callees {
            for cand in new_g.callers(Rva(new_callee)) {
                if !resolved_new.contains(&cand.0) && self.new.is_code(u64::from(cand.0)) {
                    let start = self.new.function_start(cand.0).map_or(cand.0, |r| r.0);
                    *votes.entry(start).or_default() += 1;
                }
            }
        }
        votes
            .into_iter()
            .map(|(cand, hits)| (cand, (hits.min(total_peers), total_peers)))
            .collect()
    }

    fn score(
        &self,
        old_body: Option<&Body>,
        site: &Site,
        function: u32,
        sources: BTreeSet<Source>,
        neighbor_shift: Option<i64>,
        cluster_hit: Option<(usize, usize)>,
    ) -> Candidate {
        let (start, end) = if self.new.function_start(function).is_some() {
            extent(self.new, function)
        } else {
            (
                function,
                function + site.end.saturating_sub(site.start).max(FALLBACK_LEN),
            )
        };
        let new_body = self.body(self.new, Some(&self.new_fn_index), start, end);
        let mut evidence = Vec::new();
        let agrees = neighbor_shift.is_some_and(|d| i64::from(start) - i64::from(site.start) == d);
        let mut size_f = 0.0f64;
        let mut total = match old_body {
            Some(old) => {
                let sim = jaccard(&old.grams, &new_body.grams);
                let old_len = old.byte_len.max(1);
                let new_len = new_body.byte_len.max(1);
                let size = f64::from(old_len.min(new_len)) / f64::from(old_len.max(new_len));
                size_f = size;
                evidence.push(format!("body {:.0}% similar", sim * 100.0));
                evidence.push(format!("size {old_len} -> {new_len} bytes"));
                // Only strings that still exist somewhere on the new build count: a
                // reworded string says nothing about which function is right.
                let old_strings: HashSet<&str> = old
                    .strings
                    .iter()
                    .map(|(_, s)| s.as_str())
                    .filter(|s| self.new_strings.contains_key(*s))
                    .collect();
                let new_strings: HashSet<&str> =
                    new_body.strings.iter().map(|(_, s)| s.as_str()).collect();
                let shared = old_strings.intersection(&new_strings).count();
                let neighbor = if agrees { 1.0 } else { 0.0 };
                if agrees {
                    evidence.push("same shift as the nearest resolved anchor".to_owned());
                }
                if old_strings.is_empty() {
                    0.75 * sim + 0.20 * size + 0.05 * neighbor
                } else {
                    evidence.push(format!("shares {shared} of {} strings", old_strings.len()));
                    let s = shared as f64 / old_strings.len() as f64;
                    0.55 * sim + 0.15 * size + 0.25 * s + 0.05 * neighbor
                }
            }
            None => {
                evidence.push("neighbour shift only (no old EXE to compare)".to_owned());
                0.4
            }
        };
        let similarity = old_body.map_or(0, |o| pct(jaccard(&o.grams, &new_body.grams)));
        if let Some((matched, peers)) = cluster_hit {
            if matched > 0 && peers > 0 {
                evidence.push(format!(
                    "cluster matches {matched} of {peers} resolved caller/callee peer(s)"
                ));
                let ratio = matched as f64 / peers as f64;
                let sim_f = f64::from(similarity) / 100.0;
                // Fail-closed: cluster peers alone surface a strong Medium review candidate
                // (capped at 0.82), reaching High only when corroborated by body similarity
                // and at least two matching call-graph peers.
                let boosted = if matched >= 2 && sim_f >= 0.45 {
                    0.45 * sim_f
                        + 0.10 * size_f
                        + 0.40 * ratio
                        + 0.05 * if agrees { 1.0 } else { 0.0 }
                } else {
                    (0.30 * sim_f
                        + 0.15 * size_f
                        + 0.50 * ratio
                        + 0.05 * if agrees { 1.0 } else { 0.0 })
                    .min(0.82)
                };
                total = total.max(boosted);
            }
        }
        let target = match site.follow {
            None if site.anchor == site.start => start,
            _ => start + site.anchor.saturating_sub(site.start),
        };
        Candidate {
            target: Rva(target),
            function: Rva(start),
            score: pct(total),
            similarity,
            sources,
            evidence,
            signatures: Vec::new(),
            notes: Vec::new(),
        }
    }

    /// Builds signatures for `c` and fixes its `target` for data anchors.
    fn build_signatures(&self, id: &str, site: &Site, c: &mut Candidate) {
        let Some(entry) = self.entry(id) else { return };
        let (new_start, new_end) = if self.new.function_start(c.function.0).is_some() {
            extent(self.new, c.function.0)
        } else {
            (
                c.function.0,
                c.function.0 + site.end.saturating_sub(site.start).max(FALLBACK_LEN),
            )
        };
        let Some((offset, rip)) = site.follow else {
            // Function anchor: the target is the function itself.
            let anchors = self.anchor_hits(new_start, new_end);
            let (proposals, notes) = discover::propose_signatures(self.new, c.target, &anchors);
            c.signatures = proposals.into_iter().map(|p| p.signature).collect();
            // A registered name that still leads here stays the best way to find it.
            let named = entry
                .signatures
                .iter()
                .filter(|s| matches!(s, Signature::RegisteredName { .. }))
                .filter(|s| s.resolve(self.new) == Ok(c.target));
            c.signatures.splice(0..0, named.cloned());
            c.notes = notes.into_iter().map(|n| scrub(&n)).collect();
            if c.signatures.is_empty() && c.notes.is_empty() {
                c.notes
                    .push("no unique signature for this function".to_owned());
            }
            return;
        };
        // Data / vtable anchor: find the old anchor instruction again inside the new function.
        let Some(old) = self.old else { return };
        let rel = site.anchor.saturating_sub(site.start);
        let chunks = if self.new.function_start(c.function.0).is_some() {
            function_chunks(self.new, Some(&self.new_fn_index), c.function.0)
        } else {
            vec![(new_start, new_end)]
        };
        let Some(anchor) = self.find_anchor(old, site.anchor, new_start, new_end, rel, &chunks)
        else {
            c.notes
                .push("the anchor instruction was not found in this function".to_owned());
            return;
        };
        let mut sigs = Vec::new();
        // A string_ref when the new anchor is a lea of a unique, once-referenced string.
        if let Some((text, lea_ok)) = self.lea_string_at(anchor) {
            if lea_ok {
                let sig = Signature::StringRef {
                    string: text,
                    offset,
                    rip,
                };
                if let Ok(t) = sig.resolve(self.new) {
                    if entry.kind.check(self.new, t).is_ok() {
                        c.target = t;
                        sigs.push(sig);
                    }
                }
            }
        }
        match discover::unique_pattern_at(self.new, Rva(anchor)) {
            Ok((Signature::Pattern { pattern, .. }, _)) => {
                let sig = Signature::Pattern {
                    pattern,
                    offset,
                    rip,
                };
                match sig.resolve(self.new) {
                    Ok(t) if entry.kind.check(self.new, t).is_ok() => {
                        if sigs.is_empty() || c.target == t {
                            c.target = t;
                            sigs.push(sig);
                        } else {
                            c.notes
                                .push("string and pattern signatures disagree".to_owned());
                        }
                    }
                    Ok(_) => c.notes.push(format!(
                        "pattern resolves outside a {:?} section",
                        entry.kind
                    )),
                    Err(e) => c.notes.push(scrub(&e.to_string())),
                }
            }
            Ok(_) => {}
            Err(e) => c.notes.push(scrub(&e)),
        }
        c.signatures = sigs;
    }

    /// Searches `[start, end)` and any chained cold fragments on the new build for
    /// the bytes at `old_anchor`, returning the match nearest to `start + rel` in the
    /// primary chunk or the first match in a chained cold chunk.
    fn find_anchor(
        &self,
        old: &PeImage<'_>,
        old_anchor: u32,
        start: u32,
        end: u32,
        rel: u32,
        chunks: &[(u32, u32)],
    ) -> Option<u32> {
        let slack = 0x100;
        let from = start.saturating_sub(slack);
        let to = end.saturating_add(slack);
        let primary_hay = self
            .new
            .read(Rva(from), to.saturating_sub(from) as usize)
            .or_else(|| {
                self.new
                    .read(Rva(start), end.saturating_sub(start) as usize)
            });
        let primary_from = match primary_hay {
            Some(hay) if hay.len() == to.saturating_sub(from) as usize => from,
            _ => start,
        };
        let want = start + rel;
        for len in [16usize, 12, 8] {
            let Some(bytes) = old.read(Rva(old_anchor), len) else {
                continue;
            };
            let tokens = tokens_of(bytes);
            let Ok(pattern) = BytePattern::parse(&pattern_text(&tokens)) else {
                continue;
            };
            if let Some(hay) = primary_hay {
                let best = pattern
                    .scan(hay)
                    .into_iter()
                    .map(|o| primary_from + o as u32)
                    .min_by_key(|r| r.abs_diff(want));
                if best.is_some() {
                    return best;
                }
            }
            for &(c_start, c_end) in chunks {
                if c_start == start {
                    continue;
                }
                let Some(hay) = self
                    .new
                    .read(Rva(c_start), c_end.saturating_sub(c_start) as usize)
                else {
                    continue;
                };
                if let Some(off) = pattern.scan(hay).into_iter().next() {
                    return Some(c_start + off as u32);
                }
            }
        }
        None
    }

    /// If `insn` is `lea r64, [rip+X]` of a string: the text and whether it is unique
    /// and referenced only once (so a `string_ref` works).
    fn lea_string_at(&self, insn: u32) -> Option<(String, bool)> {
        let b = self.new.read(Rva(insn), 7)?;
        if !(matches!(b[0], 0x48 | 0x4C) && b[1] == 0x8D && b[2] & 0xC7 == 0x05) {
            return None;
        }
        let disp = i32::from_le_bytes([b[3], b[4], b[5], b[6]]);
        let target = u32::try_from(i64::from(insn) + 7 + i64::from(disp)).ok()?;
        let text = string_at(self.new, target)?;
        let ok = match self.new_strings.get(&text) {
            Some(rvas) => {
                rvas.len() == 1 && self.new_refs.get(&rvas[0]).is_some_and(|r| r.len() == 1)
            }
            None => false,
        };
        Some((text, ok))
    }

    /// String anchors for [`discover::propose_signatures`] from strings used in the
    /// new function that were indexed in [`Self::prepare`].
    fn anchor_hits(&self, start: u32, end: u32) -> Vec<StringHit> {
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        for (_, text) in strings_in_function(self.new, Some(&self.new_fn_index), start, end) {
            if !seen.insert(text.clone()) {
                continue;
            }
            let Some(rvas) = self.new_strings.get(&text) else {
                continue;
            };
            let refs = self
                .new_refs
                .get(&rvas[0])
                .map(|v| {
                    v.iter()
                        .map(|&insn| CodeRef {
                            insn: Rva(insn),
                            function: self.new.function_start(insn),
                        })
                        .collect()
                })
                .unwrap_or_default();
            out.push(StringHit {
                rva: Rva(rvas[0]),
                text,
                unique: rvas.len() == 1,
                refs,
            });
            if out.len() >= MAX_STRINGS {
                break;
            }
        }
        // Longer strings make better anchors; propose_signatures keeps this order.
        out.sort_by_key(|h| std::cmp::Reverse(h.text.len()));
        out
    }
}

impl Repair {
    fn nothing(why: String) -> Self {
        Self {
            confidence: None,
            candidates: Vec::new(),
            notes: vec![why],
        }
    }
}

fn confidence_of(scored: &[Candidate]) -> Option<Confidence> {
    let best = scored.first()?;
    let runner_up = scored.get(1).map_or(0, |c| c.score);
    let clear = best.score.saturating_sub(runner_up) >= HIGH_MARGIN;
    Some(
        if best.score >= HIGH_SCORE && clear && best.similarity >= 50 {
            Confidence::High
        } else if best.score >= MEDIUM_SCORE {
            Confidence::Medium
        } else {
            Confidence::Low
        },
    )
}

#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn pct(v: f64) -> u8 {
    (v.clamp(0.0, 1.0) * 100.0).round() as u8
}

/// Removes quoted game strings, byte patterns, and decorated MSVC RTTI names from a message.
///
/// Handles interior `'` or `"` characters inside game strings by matching from the opening
/// quote to the last matching closing quote (or end of string if unmatched).
pub(crate) fn scrub(msg: &str) -> String {
    let mut s = msg.to_owned();

    // 1. Redact double-quoted spans from first `"` to last `"` so interior `'` or `"`
    //    inside a game string can never break pairing and leak trailing text.
    if let Some(first_dq) = s.find('"') {
        let last_dq = s.rfind('"').unwrap_or(first_dq);
        let suffix = if last_dq > first_dq {
            &s[last_dq + 1..]
        } else {
            ""
        };
        s = format!("{}\"[redacted]\"{suffix}", &s[..first_dq]);
    }

    // 2. Redact single-quoted spans (`pattern '...'` or `'id'`), preserving English
    //    apostrophes like `build's` / `neighbours'` where `'` is preceded by ASCII alphanumeric.
    let bytes = s.as_bytes();
    let is_open_sq = |idx: usize| -> bool {
        bytes[idx] == b'\'' && (idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric())
    };
    let is_close_sq = |idx: usize| -> bool {
        bytes[idx] == b'\'' && (idx + 1 >= bytes.len() || !bytes[idx + 1].is_ascii_alphanumeric())
    };
    if let Some(open_sq) = s
        .find("pattern '")
        .map(|p| p + "pattern ".len())
        .or_else(|| (0..bytes.len()).find(|&i| is_open_sq(i)))
    {
        let close_sq = (open_sq + 1..bytes.len())
            .rev()
            .find(|&j| is_close_sq(j))
            .or_else(|| {
                (open_sq + 1..bytes.len())
                    .rev()
                    .find(|&j| bytes[j] == b'\'')
            });
        let suffix = match close_sq {
            Some(c) => &s[c + 1..],
            None => "",
        };
        s = format!("{}'[redacted]'{suffix}", &s[..open_sq]);
    }

    // 3. Redact any decorated MSVC RTTI type names (`.?A...@@`).
    while let Some(start) = s.find(".?A") {
        let rest = &s[start + 3..];
        let end = rest
            .find("@@")
            .map(|k| start + 3 + k + 2)
            .unwrap_or_else(|| {
                rest.find(|c: char| c.is_whitespace() || matches!(c, '[' | ')' | ':' | ','))
                    .map_or(s.len(), |k| start + 3 + k)
            });
        s = format!("{}<rtti_type>{}", &s[..start], &s[end..]);
    }

    s
}

/// Function bounds around `rva`: the exception directory entry, else a fixed window.
fn extent(image: &PeImage<'_>, rva: u32) -> (u32, u32) {
    if let Some(start) = image.function_start(rva) {
        if let Some(f) = image.runtime_function_for(start.0) {
            return (start.0, f.end.min(start.0 + MAX_BODY));
        }
    }
    let end = image
        .section_for(u64::from(rva))
        .map_or(rva + FALLBACK_LEN, |s| {
            (rva + FALLBACK_LEN).min(s.virtual_address + s.virtual_size.max(s.raw_size))
        });
    (rva, end)
}

/// All owned `.pdata` fragments for `rva`, primary chunk first and chained cold
/// fragments in RVA order, capped at `MAX_BODY` total bytes across chunks.
fn function_chunks(
    image: &PeImage<'_>,
    fn_index: Option<&FunctionIndex>,
    rva: u32,
) -> Vec<(u32, u32)> {
    if let Some(start) = image.function_start(rva) {
        let owned;
        let ranges = match fn_index {
            Some(idx) => idx.ranges(start),
            None => {
                owned = image.function_ranges(start);
                owned.as_slice()
            }
        };
        if !ranges.is_empty() {
            let mut out = Vec::with_capacity(ranges.len());
            let mut budget = MAX_BODY;
            if let Some(primary) = ranges.iter().find(|rf| rf.begin == start.0) {
                let len = primary.end.saturating_sub(primary.begin).min(budget);
                if len > 0 {
                    out.push((primary.begin, primary.begin + len));
                    budget -= len;
                }
            }
            for rf in ranges {
                if rf.begin == start.0 {
                    continue;
                }
                if budget == 0 {
                    break;
                }
                let len = rf.end.saturating_sub(rf.begin).min(budget);
                if len > 0 {
                    out.push((rf.begin, rf.begin + len));
                    budget -= len;
                }
            }
            if !out.is_empty() {
                return out;
            }
        }
    }
    vec![extent(image, rva)]
}

/// Collects `(lea RVA, string)` across all chained `.pdata` fragments of `start`
/// (or `[start, end)` when `.pdata` has no entry).
fn strings_in_function(
    image: &PeImage<'_>,
    fn_index: Option<&FunctionIndex>,
    start: u32,
    end: u32,
) -> Vec<(u32, String)> {
    if image.function_start(start).is_some() {
        let mut out = Vec::new();
        for (chunk_start, chunk_end) in function_chunks(image, fn_index, start) {
            out.extend(strings_in(image, chunk_start, chunk_end));
        }
        out
    } else {
        strings_in(image, start, end)
    }
}

fn tokens_of(code: &[u8]) -> Vec<u16> {
    let text = discover::wildcard_pattern(code);
    let mut tokens: Vec<u16> = text
        .split(' ')
        .filter(|t| !t.is_empty())
        .map(|t| u16::from_str_radix(t, 16).unwrap_or(WILD))
        .collect();
    // wildcard_pattern drops trailing wildcards; pad so tokens line up with bytes.
    tokens.resize(code.len(), WILD);
    tokens
}

fn pattern_text(tokens: &[u16]) -> String {
    let mut end = tokens.len();
    while end > 0 && tokens[end - 1] == WILD {
        end -= 1;
    }
    tokens[..end]
        .iter()
        .map(|&t| {
            if t == WILD {
                "??".to_owned()
            } else {
                format!("{t:02X}")
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn grams_of(tokens: &[u16]) -> HashSet<u64> {
    if tokens.len() < 4 {
        return tokens.iter().map(|&t| u64::from(t)).collect();
    }
    tokens
        .windows(4)
        .map(|w| {
            (u64::from(w[0]) << 48)
                | (u64::from(w[1]) << 32)
                | (u64::from(w[2]) << 16)
                | u64::from(w[3])
        })
        .collect()
}

fn jaccard(a: &HashSet<u64>, b: &HashSet<u64>) -> f64 {
    if a.is_empty() && b.is_empty() {
        return 0.0;
    }
    let inter = a.intersection(b).count();
    let union = a.len() + b.len() - inter;
    inter as f64 / union as f64
}

/// NUL-terminated printable string starting exactly at `rva` in a data section.
fn string_at(image: &PeImage<'_>, rva: u32) -> Option<String> {
    let section = image.section_for(u64::from(rva))?;
    if section.is_executable() {
        return None;
    }
    if rva > section.virtual_address {
        let prev = image.read(Rva(rva - 1), 1)?;
        if prev[0] != 0 {
            return None;
        }
    }
    let mut text = Vec::new();
    for i in 0..=MAX_STRING_LEN as u32 {
        let b = image.read(Rva(rva + i), 1)?[0];
        if b == 0 {
            break;
        }
        if !(b.is_ascii_graphic() || matches!(b, b' ' | b'\t' | b'\r' | b'\n')) {
            return None;
        }
        text.push(b);
    }
    if !(MIN_STRING_LEN..=MAX_STRING_LEN).contains(&text.len()) {
        return None;
    }
    String::from_utf8(text).ok()
}

fn struct_diff_other_owner_of_current(
    diff: &StructDiffReport,
    current_rva: u32,
    expected_baseline_rva: u32,
) -> Option<u32> {
    diff.functions.iter().find_map(|f| {
        (matches!(
            f.bucket,
            DiffBucket::IndependentlyReviewed
                | DiffBucket::CorroboratedStaticUnverified
                | DiffBucket::Changed
        ) && f.current_rva == Some(current_rva))
        .then_some(f.baseline_rva)
        .flatten()
        .filter(|&base| base != expected_baseline_rva)
    })
}

fn is_ambiguous_current_function(diff: &StructDiffReport, rva: u32) -> bool {
    diff.functions.iter().any(|f| {
        (f.bucket == DiffBucket::AmbiguousConflicting
            || f.correspondence == CorrespondenceMethod::CompeteConflict)
            && (f.current_rva == Some(rva) || f.competing_candidates.contains(&rva))
    })
}

/// The old instructions that a field anchor's signatures read `offset` in.
pub(crate) fn field_sites(entry: &Anchor, old: Option<&PeImage<'_>>, offset: u32) -> Vec<Rva> {
    let Some(old) = old else {
        return Vec::new();
    };
    let sound = entry
        .signatures
        .iter()
        .filter(|sig| sig.resolve(old) == Ok(Rva(offset)));
    sound.filter_map(|sig| sig.field_site(old)).collect()
}

/// Puts what a structural diff says about a field together with what the code that uses it
/// says. They only make each other stronger when they name the same offset.
fn join_field_repairs(by_diff: Repair, by_use: Repair) -> Repair {
    let (Some(diffed), Some(used)) = (by_diff.candidates.first(), by_use.candidates.first()) else {
        return if by_use.candidates.is_empty() {
            by_diff
        } else {
            let mut repair = by_use;
            if by_diff.notes.iter().any(|n| n == DIFF_CONFLICT) {
                repair.confidence = repair.confidence.max(Some(Confidence::Medium));
            }
            repair.notes.extend(by_diff.notes);
            repair
        };
    };
    let mut repair = by_diff.clone();
    if diffed.target == used.target {
        let settles = by_diff.confidence == Some(Confidence::Medium)
            && by_use.confidence == Some(Confidence::High);
        if settles {
            repair.confidence = by_use.confidence;
        }
        let best = &mut repair.candidates[0];
        best.sources.insert(Source::FieldUse);
        best.evidence.extend(used.evidence.iter().cloned());
        if best.signatures.is_empty() || settles {
            best.signatures.clone_from(&used.signatures);
            best.function = used.function;
        }
        return repair;
    }
    repair.candidates.extend(by_use.candidates.iter().cloned());
    repair.candidates.truncate(MAX_CANDIDATES);
    repair.notes.push(format!(
        "the structural diff puts this field at +0x{:X}, the code that uses the object at +0x{:X}",
        diffed.target.0, used.target.0
    ));
    // Two readings that differ are for a person to settle, however sure the diff was.
    let at_most = if by_use.confidence == Some(Confidence::High) {
        Confidence::Low
    } else {
        Confidence::Medium
    };
    repair.confidence = repair.confidence.max(Some(at_most));
    repair
}

fn is_ambiguous_baseline_function(diff: &StructDiffReport, rva: u32) -> bool {
    diff.functions.iter().any(|f| {
        (f.bucket == DiffBucket::AmbiguousConflicting
            || f.correspondence == CorrespondenceMethod::CompeteConflict)
            && f.baseline_rva == Some(rva)
    })
}

fn find_field_site_in_fn(image: &PeImage<'_>, fn_rva: u32, expected_offset: u32) -> Option<u32> {
    let section = image.section_for(u64::from(fn_rva))?;
    if !section.is_executable() {
        return None;
    }
    let bytes = image.section_bytes(section)?;
    let mut cur = fn_rva;
    for _ in 0..=MAX_FIELD_INSN_INDEX {
        let rel = usize::try_from(cur.checked_sub(section.virtual_address)?).ok()?;
        let tail = bytes.get(rel..)?;
        let window = &tail[..tail.len().min(x64::MAX_INSN_LEN)];
        if window.first() == Some(&0xCC) {
            return None;
        }
        let decoded = x64::decode_insn(window)?;
        if let Some(mem) = decoded.memory {
            if !mem.rip_relative
                && mem.base_reg.is_some_and(|reg| reg != 4)
                && u32::try_from(mem.disp) == Ok(expected_offset)
            {
                return Some(cur);
            }
        }
        if matches!(window.first(), Some(0xC2 | 0xC3)) {
            return None;
        }
        cur = cur.checked_add(u32::from(decoded.len))?;
    }
    None
}

/// `(lea RVA, string)` for every `lea r64, [rip+X]` in `[start, end)` that points at a
/// string.
fn strings_in(image: &PeImage<'_>, start: u32, end: u32) -> Vec<(u32, String)> {
    let mut out = Vec::new();
    let Some(code) = image.read(Rva(start), end.saturating_sub(start) as usize) else {
        return out;
    };
    if code.len() < 7 {
        return out;
    }
    for i in 0..=(code.len() - 7) {
        if matches!(code[i], 0x48 | 0x4C) && code[i + 1] == 0x8D && code[i + 2] & 0xC7 == 0x05 {
            let disp = i32::from_le_bytes([code[i + 3], code[i + 4], code[i + 5], code[i + 6]]);
            let insn = start + i as u32;
            let Ok(target) = u32::try_from(i64::from(insn) + 7 + i64::from(disp)) else {
                continue;
            };
            if let Some(text) = string_at(image, target) {
                out.push((insn, text));
            }
        }
    }
    out
}

#[cfg(test)]
mod cluster_tests {
    use super::*;
    use sledgehammer_scan::testing::{section_rva, Blob, PeBuilder, SCN_CODE, SCN_RDATA};

    /// Emits `E8 rel32` calling `target_rva` from `call_rva`.
    fn rel_call(call_rva: u32, target_rva: u32) -> [u8; 5] {
        let disp = (i64::from(target_rva) - i64::from(call_rva + 5)) as i32;
        let b = disp.to_le_bytes();
        [0xE8, b[0], b[1], b[2], b[3]]
    }

    fn build_cluster_image(
        caller_off: usize,
        target_off: usize,
        callee_off: usize,
        target_body: &[u8],
    ) -> (Vec<u8>, u32, u32, u32) {
        let text_rva = section_rva(0);
        let rdata_rva = section_rva(1);
        let pdata_rva = section_rva(2);
        let mut text = Blob::code(text_rva, 0x600);
        let mut rdata = Blob::data(rdata_rva, 0x100);
        rdata.put(0x10, &[0x01, 0x04, 0x00, 0x00]); // minimal UNWIND_INFO

        let caller_rva = text_rva + caller_off as u32;
        let target_rva = text_rva + target_off as u32;
        let callee_rva = text_rva + callee_off as u32;

        // Caller calls target then returns.
        let mut caller_code = vec![0x48, 0x83, 0xEC, 0x28];
        let call_site = caller_rva + caller_code.len() as u32;
        caller_code.extend_from_slice(&rel_call(call_site, target_rva));
        caller_code.extend_from_slice(&[0x48, 0x83, 0xC4, 0x28, 0xC3]);
        text.put(caller_off, &caller_code);

        // Target executes its body (unique or rewritten), calls callee, then returns.
        let mut t_code = target_body.to_vec();
        let t_call = target_rva + t_code.len() as u32;
        t_code.extend_from_slice(&rel_call(t_call, callee_rva));
        t_code.push(0xC3);
        text.put(target_off, &t_code);

        // Callee returns a constant.
        let callee_code = [0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3];
        text.put(callee_off, &callee_code);

        // Register all 3 functions in `.pdata` sorted by RVA.
        let mut fns = [
            (caller_rva, caller_rva + caller_code.len() as u32),
            (target_rva, target_rva + t_code.len() as u32),
            (callee_rva, callee_rva + callee_code.len() as u32),
        ];
        fns.sort_by_key(|(s, _)| *s);
        let mut pdata = Blob::data(pdata_rva, fns.len() * 12);
        for (idx, (start, end)) in fns.iter().enumerate() {
            pdata.put_u32(idx * 12, *start);
            pdata.put_u32(idx * 12 + 4, *end);
            pdata.put_u32(idx * 12 + 8, rdata_rva + 0x10);
        }

        let bytes = PeBuilder::new()
            .section(".text", SCN_CODE, text.bytes)
            .section(".rdata", SCN_RDATA, rdata.bytes)
            .section(".pdata", SCN_RDATA, pdata.bytes)
            .data_directory(3, pdata_rva, (fns.len() * 12) as u32)
            .build_file();
        (bytes, caller_rva, target_rva, callee_rva)
    }

    fn field_repair(target: u32, confidence: Confidence, source: Source) -> Repair {
        let candidate = Candidate {
            target: Rva(target),
            function: Rva(0x1000),
            score: 75,
            similarity: 75,
            sources: BTreeSet::from([source]),
            evidence: Vec::new(),
            signatures: Vec::new(),
            notes: Vec::new(),
        };
        Repair {
            confidence: Some(confidence),
            candidates: vec![candidate],
            notes: Vec::new(),
        }
    }

    #[test]
    fn field_repairs_that_differ_wait_for_a_person() {
        use Confidence::{High, Low, Medium};
        let diff = |c| field_repair(0x88, c, Source::StructureDiff);
        for (by_diff, by_use, expected) in [
            (High, High, Low),
            (High, Medium, Medium),
            (High, Low, Medium),
            (Low, Medium, Low),
        ] {
            let used = field_repair(0x90, by_use, Source::FieldUse);
            let joined = join_field_repairs(diff(by_diff), used);
            assert_eq!(joined.confidence, Some(expected), "{by_diff:?} {by_use:?}");
            assert_eq!(joined.candidates.len(), 2);
        }
    }

    #[test]
    fn field_repairs_that_agree_keep_both_sources() {
        let joined = join_field_repairs(
            field_repair(0x88, Confidence::Medium, Source::StructureDiff),
            field_repair(0x88, Confidence::High, Source::FieldUse),
        );
        assert_eq!(joined.confidence, Some(Confidence::High));
        assert_eq!(joined.candidates.len(), 1);
        assert_eq!(
            joined.candidates[0].sources,
            BTreeSet::from([Source::StructureDiff, Source::FieldUse])
        );
    }

    #[test]
    fn cluster_fingerprint_relocates_rewritten_zero_string_function() {
        let old_body = [
            0x48, 0x89, 0x5C, 0x24, 0x08, 0x57, 0x48, 0x83, 0xEC, 0x20, 0x8B, 0xF9, 0x83, 0xC7,
            0x01, 0x8B, 0xC7, 0x48, 0x83, 0xC4, 0x20, 0x5F,
        ];
        // Heavily rewritten body moved to a completely different offset (zero matching 4-grams, zero strings).
        let new_body = [
            0x55, 0x48, 0x8B, 0xEC, 0x48, 0x83, 0xEC, 0x30, 0x41, 0x54, 0x45, 0x33, 0xE4, 0x41,
            0x83, 0xC4, 0x07, 0x41, 0x5C, 0x48, 0x83, 0xC4, 0x30, 0x5D,
        ];

        let (old_bytes, old_caller, old_target, old_callee) =
            build_cluster_image(0x20, 0x80, 0x120, &old_body);
        let (new_bytes, new_caller, new_target, new_callee) =
            build_cluster_image(0x40, 0x280, 0x160, &new_body);

        let old_img = PeImage::from_file_bytes(&old_bytes).unwrap();
        let new_img = PeImage::from_file_bytes(&new_bytes).unwrap();

        let mut ids = BTreeMap::new();
        ids.insert(
            "combat.take_damage".to_owned(),
            Anchor {
                kind: TargetKind::Function,
                domain: Some("combat".to_owned()),
                signatures: Vec::new(),
                prologue: None,
                icf_shared: false,
                hook_mechanism: None,
            },
        );
        let mut old_offsets = BTreeMap::new();
        old_offsets.insert("combat.take_damage".to_owned(), Rva(old_target));

        let anchors = vec![
            (Rva(old_caller), Rva(new_caller)),
            (Rva(old_callee), Rva(new_callee)),
        ];
        let mut ctx = RepairContext::with_ids(
            &ids,
            Some(&old_img),
            &old_offsets,
            &new_img,
            &anchors,
            RepairOptions::default(),
        );
        ctx.prepare(&["combat.take_damage".to_owned()]);
        let rep = ctx.repair("combat.take_damage");
        let best = rep.candidates.first().expect("cluster candidate found");
        assert_eq!(best.function, Rva(new_target), "{rep:?}");
        assert!(best.sources.contains(&Source::Cluster), "{best:?}");
        assert!(
            best.evidence
                .iter()
                .any(|e| e.contains("cluster matches 2 of 2")),
            "{best:?}"
        );
        // Fail-closed: pure cluster relocation with zero body match stays Medium (review), not High.
        assert_eq!(rep.confidence, Some(Confidence::Medium), "{rep:?}");
    }
}
