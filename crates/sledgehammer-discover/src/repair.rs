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
//! A candidate is `high` confidence only when it clearly beats every other one. The
//! patch-day tooling applies `high` repairs automatically; everything else goes to a
//! human or an AI agent with the evidence, and nothing merges without the owner.
//!
//! Output holds RVAs, scores, counts and proposed signatures (the same short
//! patterns and strings the anchor table holds). Evidence never quotes game bytes or
//! strings.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use serde::{Deserialize, Serialize};
use sledgehammer_scan::pattern::BytePattern;

use crate::discover::{self, CodeRef, StringHit, MAX_STRING_LEN, MIN_STRING_LEN};
use sledgehammer_scan::anchor::{Anchor, AnchorTable, TargetKind};
use sledgehammer_scan::pe::PeImage;
use sledgehammer_scan::rva::Rva;
use sledgehammer_scan::sig::{RipOperand, Signature};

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
/// Score (percent) a candidate needs to be `high` confidence.
pub const HIGH_SCORE: u8 = 85;
/// Lead (percentage points) a `high` candidate needs over the runner-up.
pub const HIGH_MARGIN: u8 = 10;
/// Score (percent) for `medium` confidence.
pub const MEDIUM_SCORE: u8 = 60;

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
    start: u32,
    end: u32,
    tokens: Vec<u16>,
    grams: HashSet<u64>,
    strings: Vec<(u32, String)>,
}

/// Wildcard token (any byte).
const WILD: u16 = 0x100;

/// Shared state for repairing several anchors between one old and one new build.
#[derive(Debug)]
pub struct RepairContext<'t, 'o, 'n> {
    ids: &'t BTreeMap<String, Anchor>,
    old: Option<&'o PeImage<'o>>,
    old_offsets: &'t BTreeMap<String, Rva>,
    new: &'n PeImage<'n>,
    /// (old RVA, new RVA) of anchors that resolved, sorted by old RVA.
    anchors: Vec<(u32, u32)>,
    options: RepairOptions,
    /// New build: string text -> RVAs (built by [`Self::prepare`]).
    new_strings: HashMap<String, Vec<u32>>,
    /// New build: string RVA -> `lea` instructions that reference it.
    new_refs: HashMap<u32, Vec<u32>>,
    sites: HashMap<String, Result<Site, String>>,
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
            anchors,
            options,
            new_strings: HashMap::new(),
            new_refs: HashMap::new(),
            sites: HashMap::new(),
        }
    }

    /// Locates every anchor's old site and indexes the strings they use on the new build,
    /// in one pass over each image. Call once before [`Self::repair`].
    pub fn prepare(&mut self, ids: &[String]) {
        let mut wanted: HashSet<String> = HashSet::new();
        for id in ids {
            let site = self.locate_old(id);
            if let (Ok(site), Some(old)) = (&site, self.old) {
                if self.options.use_strings {
                    for (_, s) in strings_in(old, site.start, site.end) {
                        wanted.insert(s);
                    }
                }
            }
            self.sites.insert(id.clone(), site);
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
        let site = match self.sites.get(id) {
            Some(Ok(site)) => *site,
            Some(Err(why)) => return Repair::nothing(why.clone()),
            None => return Repair::nothing("not prepared".to_owned()),
        };
        let mut found: BTreeMap<u32, BTreeSet<Source>> = BTreeMap::new();
        let old_body = self.old.map(|old| self.body(old, site.start, site.end));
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
            .map(|(f, sources)| self.score(old_body.as_ref(), &site, f, sources, neighbor_shift))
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
        Repair {
            confidence,
            candidates: scored,
            notes,
        }
    }

    /// Scores a function named by hand (an accepted RVA) and builds signatures.
    #[must_use]
    pub fn evaluate(&self, id: &str, function: Rva) -> Option<Candidate> {
        let Some(Ok(site)) = self.sites.get(id) else {
            return None;
        };
        let old_body = self.old.map(|old| self.body(old, site.start, site.end));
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
        );
        self.build_signatures(id, site, &mut c);
        Some(c)
    }

    fn body(&self, image: &PeImage<'_>, start: u32, end: u32) -> Body {
        let len = end.saturating_sub(start).min(MAX_BODY) as usize;
        let tokens = image
            .read(Rva(start), len)
            .map(tokens_of)
            .unwrap_or_default();
        let grams = grams_of(&tokens);
        let strings = if self.options.use_strings {
            strings_in(image, start, end)
        } else {
            Vec::new()
        };
        Body {
            start,
            end,
            tokens,
            grams,
            strings,
        }
    }

    fn byte_candidates(&self, body: &Body) -> BTreeSet<u32> {
        let n = body.tokens.len();
        let mut out = BTreeSet::new();
        if n == 0 {
            return out;
        }
        let mut offsets: Vec<usize> = vec![0, n / 4, n / 2, (3 * n) / 4];
        offsets.dedup();
        for off in offsets {
            let end = (off + WINDOW).min(n);
            let window = &body.tokens[off..end];
            if window.iter().filter(|&&t| t != WILD).count() < MIN_CONCRETE {
                continue;
            }
            let Ok(pattern) = BytePattern::parse(&pattern_text(window)) else {
                continue;
            };
            let mut hits = Vec::new();
            for (section, bytes) in self.new.code_sections() {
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
                continue;
            }
            for hit in hits {
                let fallback = hit.saturating_sub(off as u32);
                out.insert(self.new.function_start(hit).map_or(fallback, |r| r.0));
            }
        }
        out
    }

    fn string_candidates(&self, site: &Site, body: &Body) -> BTreeSet<u32> {
        let mut out = BTreeSet::new();
        for (old_insn, text) in body.strings.iter().take(MAX_STRINGS) {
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

    fn score(
        &self,
        old_body: Option<&Body>,
        site: &Site,
        function: u32,
        sources: BTreeSet<Source>,
        neighbor_shift: Option<i64>,
    ) -> Candidate {
        let (start, end) = if self.new.function_start(function).is_some() {
            extent(self.new, function)
        } else {
            (
                function,
                function + site.end.saturating_sub(site.start).max(FALLBACK_LEN),
            )
        };
        let new_body = self.body(self.new, start, end);
        let mut evidence = Vec::new();
        let agrees = neighbor_shift.is_some_and(|d| i64::from(start) - i64::from(site.start) == d);
        let total = match old_body {
            Some(old) => {
                let sim = jaccard(&old.grams, &new_body.grams);
                let old_len = old.end.saturating_sub(old.start).max(1);
                let new_len = end.saturating_sub(start).max(1);
                let size = f64::from(old_len.min(new_len)) / f64::from(old_len.max(new_len));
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
        let Some(anchor) = self.find_anchor(old, site.anchor, new_start, new_end, rel) else {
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

    /// Searches `[start, end)` on the new build for the bytes at `old_anchor`,
    /// returning the match nearest to `start + rel`.
    fn find_anchor(
        &self,
        old: &PeImage<'_>,
        old_anchor: u32,
        start: u32,
        end: u32,
        rel: u32,
    ) -> Option<u32> {
        let slack = 0x100;
        let from = start.saturating_sub(slack);
        let to = end.saturating_add(slack);
        let hay = self
            .new
            .read(Rva(from), to.saturating_sub(from) as usize)
            .or_else(|| {
                self.new
                    .read(Rva(start), end.saturating_sub(start) as usize)
            })?;
        let from = if hay.len() == to.saturating_sub(from) as usize {
            from
        } else {
            start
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
            let best = pattern
                .scan(hay)
                .into_iter()
                .map(|o| from + o as u32)
                .min_by_key(|r| r.abs_diff(want));
            if best.is_some() {
                return best;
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
        for (_, text) in strings_in(self.new, start, end) {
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

/// Removes anything quoted (game strings) and hex byte runs from a message.
fn scrub(msg: &str) -> String {
    let mut out = String::new();
    let mut quote: Option<char> = None;
    for ch in msg.chars() {
        match quote {
            Some(q) if ch == q => {
                out.push_str("...");
                out.push(ch);
                quote = None;
            }
            Some(_) => {}
            None if ch == '"' || ch == '\'' => {
                out.push(ch);
                quote = Some(ch);
            }
            None => out.push(ch),
        }
    }
    out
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
