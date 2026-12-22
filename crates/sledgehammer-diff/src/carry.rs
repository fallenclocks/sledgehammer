//! Where an approved target went on the next build, by independent roads.
//!
//! [`BuildPair`] compares the address database saved while the old build was current with
//! the new executable; the old executable itself is usually gone after an update. For one
//! approved target it collects every road that names a new address and applies the two-roads
//! rule of [`crate::roads`]: the target is carried only when two roads that rest on
//! different evidence agree and none disagrees.
//!
//! `match-builds` reports only the first pass that placed a function. That is one road, and
//! for most functions it rests on code shape, as a byte pattern does. So this module also
//! asks the other rows directly:
//!
//! | Road | Evidence | Claim |
//! | --- | --- | --- |
//! | `signature#N` | per signature | where the approved signature resolves |
//! | `match_builds:<pass>` | per pass | the matcher's answer |
//! | `database:strings` | strings | the only function on both builds that uses a string |
//! | `database:rtti_slot` | RTTI slot | the only function on both builds in a class's slot |
//! | `database:registry` | engine key | the only function on both builds under a registry name |
//! | `database:neighbours` | position | the same number of functions from the nearest matched function on both sides |
//! | `database:rtti_class` | RTTI slot | the vtable of the same class (vtable targets) |
//!
//! Agreement says that this is the same function, not that it still behaves the same.
//! [`Carried::body_changed`] tells when its code changed.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};
use sledgehammer_index::address_db::{AddressDb, FunctionRecord};
use sledgehammer_index::catalog;
use sledgehammer_index::locator_synth::{synthesize_function_locators_indexed, SynthesisIndex};
use sledgehammer_scan::anchor::{Anchor, TargetKind};
use sledgehammer_scan::pe::PeImage;
use sledgehammer_scan::rva::Rva;
use sledgehammer_scan::sig::Signature;

use crate::match_builds::{
    migrate_address_db, migrate_address_db_with_old_image, MatchReason, MatchReport,
};
use crate::roads::{
    self, Evidence, IdRoads, OutsideClaim, RoadClaim, RoadCount, RoadInputs, RoadVerdict,
};

/// How far the nearest matched function on each side may be, in functions.
const MAX_NEIGHBOUR_GAP: usize = 8;

/// The approved target on the old build.
#[derive(Debug, Clone, Copy)]
pub struct Target<'a> {
    /// What it points at.
    pub kind: TargetKind,
    /// Its address, or the byte offset of a field.
    pub value: u32,
    /// The function that accesses the field, for a field offset.
    pub fn_rva: Option<u32>,
    /// The approved signatures.
    pub signatures: &'a [Signature],
}

/// A target that two independent roads put at one place on the new build.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Carried {
    /// Its address on the new build, or the byte offset of a field.
    pub value: u32,
    /// The function that accesses the field on the new build, for a field offset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fn_rva: Option<u32>,
    /// The signatures that still resolve. The others found nothing, or more than one place.
    /// When a function has none left, new ones made at the agreed address.
    pub signatures: Vec<Signature>,
    /// How many approved signatures were dropped.
    pub dropped_signatures: usize,
    /// Every road and where it leads. For a field these place the accessing function.
    pub roads: Vec<RoadClaim>,
    /// `true` when the function's code differs from the old build. `None` when the old
    /// database holds no such function.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_changed: Option<bool>,
}

impl Carried {
    /// The distinct kinds of evidence that agree.
    #[must_use]
    pub fn evidence(&self) -> BTreeSet<Evidence> {
        self.roads.iter().map(|r| r.evidence).collect()
    }
}

/// Why a target stays on hold.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Left {
    /// Plain-English reason.
    pub reason: String,
    /// The roads found, if it got that far.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roads: Vec<RoadClaim>,
}

impl Left {
    fn new(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
            roads: Vec::new(),
        }
    }
}

type Unique<K> = HashMap<K, Option<usize>>;

/// Function positions by a key that must belong to exactly one function.
fn unique_by<K: std::hash::Hash + Eq + Copy>(
    functions: &[FunctionRecord],
    keys: impl Fn(&FunctionRecord) -> &[K],
) -> Unique<K> {
    let mut out = Unique::new();
    for (i, f) in functions.iter().enumerate() {
        for &k in keys(f) {
            out.entry(k)
                .and_modify(|slot| *slot = None)
                .or_insert(Some(i));
        }
    }
    out
}

struct Side {
    functions: Vec<FunctionRecord>,
    strings: Unique<u64>,
    slots: Unique<u64>,
    registries: Unique<u64>,
}

impl Side {
    fn new(db: &AddressDb) -> Self {
        let mut functions: Vec<FunctionRecord> = db
            .functions
            .iter()
            .filter(|f| !f.quarantined && f.rva != 0)
            .cloned()
            .collect();
        functions.sort_unstable_by_key(|f| f.rva);
        Self {
            strings: unique_by(&functions, |f| &f.fingerprint.string_hashes),
            slots: unique_by(&functions, |f| &f.fingerprint.rtti_slot_hashes),
            registries: unique_by(&functions, |f| &f.fingerprint.registry_hashes),
            functions,
        }
    }

    fn index(&self, rva: u32) -> Option<usize> {
        self.functions.binary_search_by_key(&rva, |f| f.rva).ok()
    }
}

/// Two builds of one game, matched once and asked about many targets.
pub struct BuildPair {
    old: Side,
    new: Side,
    matched: BTreeMap<u32, (u32, MatchReason)>,
    vtables: BTreeMap<u32, u32>,
    inputs: RoadInputs,
    // Built from the new image when a broken signature needs a replacement.
    synthesis: OnceLock<SynthesisIndex>,
}

impl BuildPair {
    /// Matches `old_db` against `new_image`. With the old executable at hand the matcher
    /// also uses its call graph.
    ///
    /// # Errors
    /// An invalid database or digest, or an old image of another build.
    pub fn new(
        old_db: &AddressDb,
        old_image: Option<&PeImage<'_>>,
        new_image: &PeImage<'_>,
        new_sha256: &str,
    ) -> Result<Self, String> {
        let (new_db, report) = match old_image {
            Some(old) => migrate_address_db_with_old_image(old_db, old, new_image, new_sha256)?,
            None => migrate_address_db(old_db, new_image, new_sha256)?,
        };
        Ok(Self::from_parts(old_db, &new_db, report))
    }

    fn from_parts(old_db: &AddressDb, new_db: &AddressDb, report: MatchReport) -> Self {
        let by_id: HashMap<u64, u32> = new_db
            .vtables
            .iter()
            .filter(|v| !v.quarantined && v.rva != 0)
            .map(|v| (v.id, v.rva))
            .collect();
        let vtables = old_db
            .vtables
            .iter()
            .filter(|v| !v.quarantined && v.rva != 0)
            .filter_map(|v| by_id.get(&v.id).map(|&new| (v.rva, new)))
            .collect();
        let inputs = RoadInputs {
            matches: Some(report),
            ..RoadInputs::default()
        };
        Self {
            old: Side::new(old_db),
            new: Side::new(new_db),
            matched: roads::matches_by_old(&inputs),
            vtables,
            inputs,
            synthesis: OnceLock::new(),
        }
    }

    /// The build the approvals come from.
    #[must_use]
    pub fn old_build(&self) -> &str {
        self.inputs.matches.as_ref().map_or("", |m| &m.old_build)
    }

    /// Follows one approved target to the new build.
    ///
    /// # Errors
    /// Why it cannot be carried: one road only, roads that disagree, or no road.
    pub fn follow(&self, target: &Target<'_>, image: &PeImage<'_>) -> Result<Carried, Left> {
        if target.kind == TargetKind::FieldOffset {
            self.follow_field(target, image)
        } else {
            self.follow_address(target, image)
        }
    }

    fn follow_address(&self, target: &Target<'_>, image: &PeImage<'_>) -> Result<Carried, Left> {
        let live: Vec<(Rva, &Signature)> = target
            .signatures
            .iter()
            .filter_map(|s| s.resolve(image).ok().map(|rva| (rva, s)))
            .collect();
        let claims = match target.kind {
            TargetKind::Function => self.function_claims(target.value),
            TargetKind::Vtable => self
                .vtables
                .get(&target.value)
                .map(|&new| claim("database:rtti_class", Evidence::RttiSlot, new))
                .into_iter()
                .collect(),
            _ => Vec::new(),
        };
        // Without a live signature the database has to name the place by itself.
        let first = live.first().map(|&(rva, _)| rva);
        let Some(at) = first.or_else(|| claims.first().map(|c| c.rva)) else {
            return Err(Left::new("Nothing finds it on this build."));
        };
        if target.kind.check(image, at).is_err() {
            return Err(Left {
                reason: format!(
                    "What it finds on this build is no {}.",
                    target.kind.as_str()
                ),
                roads: claims,
            });
        }
        let anchor = Anchor::new(
            target.kind,
            live.iter().map(|&(_, s)| s.clone()).collect::<Vec<_>>(),
        );
        let count = self.count(&anchor, target.value, at, claims, image);
        two_roads(&count)?;
        let signatures = if live.is_empty() {
            self.new_signatures(target.kind, at, image)
                .map_err(|reason| Left {
                    reason,
                    roads: count.claims.clone(),
                })?
        } else {
            anchor.signatures
        };
        let body_changed = if target.kind == TargetKind::Function {
            self.check_shared(at.0)?;
            self.body_changed(target.value, at.0)
        } else {
            None
        };
        Ok(Carried {
            value: at.0,
            fn_rva: None,
            dropped_signatures: target.signatures.len() - live.len(),
            signatures,
            roads: count.claims,
            body_changed,
        })
    }

    /// A field offset is read from an instruction, so what has to be placed twice is the
    /// function that holds the instruction. A changed offset also needs a second function
    /// that reads the same new offset.
    fn follow_field(&self, target: &Target<'_>, image: &PeImage<'_>) -> Result<Carried, Left> {
        let Some(old_fn) = target.fn_rva else {
            return Err(Left::new(
                "The approval does not say which function accesses the field.",
            ));
        };
        let mut live = Vec::new();
        for sig in target.signatures {
            let (Ok(offset), Some(Ok(site))) = (sig.resolve(image), sig.code_anchor(image)) else {
                continue;
            };
            let Some(function) = image.function_start(site.0) else {
                continue;
            };
            live.push((offset, function, sig));
        }
        let Some(&(offset, _, _)) = live.first() else {
            return Err(Left::new("No approved signature finds it on this build."));
        };
        if live.iter().any(|&(o, _, _)| o != offset) {
            return Err(Left::new(
                "Its signatures read different offsets on this build.",
            ));
        }
        let claims = self.function_claims(old_fn);
        let Some(function) = claims.first().map(|c| c.rva) else {
            return Err(Left::new(
                "Nothing but the signature places the function that accesses the field.",
            ));
        };
        if !live.iter().any(|&(_, f, _)| f == function) {
            return Err(Left {
                reason: "The signature reads the field in another function than the one that accessed it before."
                    .into(),
                roads: claims,
            });
        }
        // Each signature leads to a function through its anchor, on that anchor's evidence.
        let mut all: Vec<RoadClaim> = live
            .iter()
            .enumerate()
            .filter(|(_, &(_, f, _))| f == function)
            .map(|(i, &(_, f, sig))| claim(&format!("signature#{i}"), anchor_row(sig), f.0))
            .collect();
        all.extend(claims);
        let count = self.count(
            &Anchor::new(TargetKind::FieldOffset, Vec::new()),
            old_fn,
            function,
            all,
            image,
        );
        two_roads(&count)?;
        let readers: BTreeSet<Rva> = live.iter().map(|&(_, f, _)| f).collect();
        if offset.0 != target.value && readers.len() < 2 {
            return Err(Left {
                reason: format!(
                    "The offset changed from 0x{:X} to 0x{:X} and only one function shows it.",
                    target.value, offset.0
                ),
                roads: count.claims,
            });
        }
        Ok(Carried {
            value: offset.0,
            fn_rva: Some(function.0),
            dropped_signatures: target.signatures.len() - live.len(),
            signatures: live.iter().map(|&(_, _, s)| s.clone()).collect(),
            roads: count.claims,
            body_changed: self.body_changed(old_fn, function.0),
        })
    }

    fn count(
        &self,
        anchor: &Anchor,
        old: u32,
        at: Rva,
        claims: Vec<RoadClaim>,
        image: &PeImage<'_>,
    ) -> RoadCount {
        const ID: &str = "target";
        let inputs = RoadInputs {
            claims: claims
                .into_iter()
                .map(|c| OutsideClaim {
                    id: ID.into(),
                    road: c.road,
                    evidence: c.evidence,
                    rva: c.rva,
                })
                .collect(),
            ..RoadInputs::default()
        };
        // The matcher's own answer is already among the claims.
        roads::count(
            &IdRoads {
                id: ID,
                anchor,
                old_rva: Some(Rva(old)),
                recorded: Some(at),
                applied: None,
            },
            image,
            &inputs,
            &BTreeMap::new(),
        )
    }

    /// Every road to a function that does not go through its approved signatures.
    fn function_claims(&self, old: u32) -> Vec<RoadClaim> {
        let mut out = Vec::new();
        if let Some(&(new, reason)) = self.matched.get(&old) {
            if let Some(evidence) = roads::match_row(reason) {
                out.push(claim(
                    &format!("match_builds:{}", roads::reason_name(reason)),
                    evidence,
                    new,
                ));
            }
        }
        let Some(i) = self.old.index(old) else {
            return out;
        };
        let print = &self.old.functions[i].fingerprint;
        for (road, evidence, keys, was, is) in [
            (
                "database:strings",
                Evidence::Strings,
                &print.string_hashes,
                &self.old.strings,
                &self.new.strings,
            ),
            (
                "database:rtti_slot",
                Evidence::RttiSlot,
                &print.rtti_slot_hashes,
                &self.old.slots,
                &self.new.slots,
            ),
            (
                "database:registry",
                Evidence::EngineKey,
                &print.registry_hashes,
                &self.old.registries,
                &self.new.registries,
            ),
        ] {
            let places: BTreeSet<u32> = keys
                .iter()
                .filter(|k| was.get(k) == Some(&Some(i)))
                .filter_map(|k| is.get(k).copied().flatten())
                .map(|n| self.new.functions[n].rva)
                .collect();
            // Two places are two claims, which hold the target.
            out.extend(places.into_iter().map(|rva| claim(road, evidence, rva)));
        }
        if let Some(rva) = self.between_neighbours(i) {
            out.push(claim("database:neighbours", Evidence::Position, rva));
        }
        out
    }

    /// The function that stands as many functions after the nearest matched one, and as many
    /// before the next, as the old function did. A function added or removed in between
    /// gives no answer.
    fn between_neighbours(&self, i: usize) -> Option<u32> {
        let place = |j: usize| {
            let (new, reason) = *self.matched.get(&self.old.functions[j].rva)?;
            // Placed by position itself, so no witness for a position.
            if reason == MatchReason::LayoutOrder {
                return None;
            }
            self.new.index(new)
        };
        let (before, at) = (1..=MAX_NEIGHBOUR_GAP.min(i)).find_map(|d| Some((d, place(i - d)?)))?;
        let after = (1..=MAX_NEIGHBOUR_GAP)
            .take_while(|d| i + d < self.old.functions.len())
            .find_map(|d| Some((d, place(i + d)?)))?;
        let n = at + before;
        (n + after.0 == after.1).then(|| self.new.functions[n].rva)
    }

    /// Signatures for a function that the database placed after every approved one broke.
    fn new_signatures(
        &self,
        kind: TargetKind,
        at: Rva,
        image: &PeImage<'_>,
    ) -> Result<Vec<Signature>, String> {
        const NONE: &str = "Its signatures broke and no new one could be made.";
        if kind != TargetKind::Function {
            return Err(NONE.into());
        }
        let index = self
            .synthesis
            .get_or_init(|| SynthesisIndex::build(image, &catalog::harvest(image)));
        synthesize_function_locators_indexed(image, index, at)
            .map(|l| l.signatures)
            .map_err(|_| NONE.into())
    }

    fn check_shared(&self, new: u32) -> Result<(), Left> {
        match self.new.index(new) {
            Some(n) if self.new.functions[n].icf_shared => Err(Left::new(
                "On this build the function is shared with others, so a hook would hit them too.",
            )),
            _ => Ok(()),
        }
    }

    fn body_changed(&self, old: u32, new: u32) -> Option<bool> {
        let a = &self.old.functions[self.old.index(old)?].fingerprint;
        let b = &self.new.functions[self.new.index(new)?].fingerprint;
        (a.body_hash != 0 && b.body_hash != 0).then_some(a.body_hash != b.body_hash)
    }
}

/// The evidence that leads a field signature to its instruction.
fn anchor_row(sig: &Signature) -> Evidence {
    match sig {
        Signature::FieldDisp {
            string: Some(_), ..
        }
        | Signature::FieldInsn {
            string: Some(_), ..
        } => Evidence::Strings,
        Signature::FieldInsn {
            type_name: Some(_), ..
        } => Evidence::RttiSlot,
        _ => Evidence::CodeShape,
    }
}

fn claim(road: &str, evidence: Evidence, rva: u32) -> RoadClaim {
    RoadClaim {
        road: road.to_owned(),
        evidence,
        rva: Rva(rva),
    }
}

fn two_roads(count: &RoadCount) -> Result<(), Left> {
    let reason = match count.verdict {
        RoadVerdict::TwoRoads => return Ok(()),
        RoadVerdict::SingleWitness => "Only one kind of evidence places it on this build.",
        RoadVerdict::Held => "The checks name different places on this build.",
        RoadVerdict::NoRoad => "Nothing places it on this build.",
    };
    Err(Left {
        reason: reason.into(),
        roads: count.claims.clone(),
    })
}
