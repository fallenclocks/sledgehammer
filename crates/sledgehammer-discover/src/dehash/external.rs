//! Compare private records against opaque registry IDs. Never modifies a name book.
use super::Algorithm;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// A numeric registration in one namespace.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Row {
    /// Registry namespace including the build and module where applicable.
    pub domain: String,
    /// Key width in bits.
    pub width: u8,
    /// Registered identifier.
    pub id: u64,
    /// Caller-supplied opaque handler token.
    pub handler: u32,
}

/// How a spelling entered the vocabulary.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, Ord, PartialOrd)]
#[serde(rename_all = "snake_case")]
pub enum Origin {
    /// Direct source observation.
    Observed,
    /// Generated spelling, diagnostic only.
    Generated,
    /// Model suggestion, diagnostic only.
    Model,
}

/// An external observation or proposal.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, Ord, PartialOrd)]
#[serde(deny_unknown_fields)]
pub struct Key {
    /// Registry namespace.
    pub domain: String,
    /// Proposed spelling.
    pub name: String,
    /// Original record ID. Copies must retain this identity.
    pub source: String,
    /// Provenance of the spelling.
    pub origin: Origin,
    /// Literal ID from the source, never rehashed as another ID.
    pub exact: Option<u64>,
}

/// Strength of a possible link.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// Direct observation.
    Exact,
    /// Hash-only match subject to review.
    Candidate,
    /// Competing spellings or handlers.
    Ambiguous,
    /// Insufficient evidence.
    Unknown,
}

/// A result in input order.
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct Hit {
    /// Input handler token.
    pub handler: u32,
    /// Decision, never a binding approval.
    pub outcome: Outcome,
    /// Only populated when one spelling survives.
    pub name: Option<String>,
    /// Index into the report's shared evidence array.
    pub evidence: usize,
}

/// All matching records for one scoped ID, including rejected proposals.
#[derive(Debug, Serialize, Default, PartialEq, Eq)]
pub struct Evidence {
    /// Registry namespace.
    pub domain: String,
    /// Numeric ID.
    pub id: u64,
    /// Literal records.
    pub literals: BTreeSet<Key>,
    /// Algorithm, normalized spelling, then original records.
    pub hashes: BTreeMap<Algorithm, BTreeMap<String, BTreeSet<Key>>>,
}

/// One algorithm evaluated in one registry.
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct Trial {
    /// Registry namespace.
    pub domain: String,
    /// Hash function including its normalization.
    pub algorithm: Algorithm,
    /// Output width in bits.
    pub width: u8,
    /// Distinct eligible registry IDs.
    pub ids: usize,
    /// Distinct outputs from observed spellings.
    pub outputs: usize,
    /// Independent training hits.
    pub training: usize,
    /// Independent validation hits.
    pub held_out: usize,
    /// Overlaps with synthetic ID sets of matching width and size.
    pub controls: Vec<usize>,
    /// Passed training and validation and beat all controls in this domain.
    pub supported: bool,
}

/// A private local report.
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct Report {
    /// Decisions in registration order.
    pub matches: Vec<Hit>,
    /// Distinct scoped IDs sorted by domain and value.
    pub evidence: Vec<Evidence>,
    /// Includes all width-compatible algorithms, even those with no matches.
    pub trials: Vec<Trial>,
}

fn valid(text: &str) -> bool {
    !text.trim().is_empty() && text.len() <= 512 && !text.contains('\0')
}
fn fits(width: u8, id: u64) -> bool {
    width == 64 || (width == 32 && u32::try_from(id).is_ok())
}

// SplitMix64 with a fixed seed for reproducible null trials. Generate new
// identifiers rather than shuffling the unchanged registry.
fn control_ids(width: u8, count: usize, round: u64) -> HashSet<u64> {
    let mut state = (round + 1) << 48;
    let mut ids = HashSet::with_capacity(count);
    while ids.len() < count {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        ids.insert(if width == 32 {
            z & u64::from(u32::MAX)
        } else {
            z
        });
    }
    ids
}

fn observed(records: &BTreeSet<Key>) -> impl Iterator<Item = &Key> {
    records.iter().filter(|k| k.origin == Origin::Observed)
}

fn classify(
    e: &Evidence,
    conflict: bool,
    supported: &BTreeSet<Algorithm>,
) -> (Outcome, Option<String>) {
    let ambiguous = (Outcome::Ambiguous, None);
    if conflict {
        return ambiguous;
    }
    let literals: BTreeSet<_> = observed(&e.literals).map(|k| &k.name).collect();
    if let Some(name) = literals.first() {
        return if literals.len() == 1 {
            (Outcome::Exact, Some((*name).clone()))
        } else {
            ambiguous
        };
    }
    let mut names = BTreeSet::new();
    for (alg, variants) in &e.hashes {
        let mut inputs = variants.values().filter(|v| observed(v).next().is_some());
        let Some(first) = inputs.next() else { continue };
        if inputs.next().is_some() {
            return ambiguous;
        }
        if supported.contains(alg) {
            if let Some(name) = observed(first).map(|k| &k.name).min() {
                names.insert(name);
            }
        }
    }
    match names.len() {
        0 => (Outcome::Unknown, None),
        1 => (Outcome::Candidate, names.first().map(|s| (*s).clone())),
        _ => ambiguous,
    }
}

#[derive(Default)]
struct Domain<'a> {
    width: u8,
    ids: BTreeMap<u64, BTreeSet<u32>>,
    keys: BTreeSet<&'a Key>,
}

fn support(
    eligible: &[u64],
    evidence: &BTreeMap<u64, Evidence>,
    algorithm: Algorithm,
) -> (usize, usize) {
    // Training gets first claim on each source. Held-out IDs must never
    // suppress a later training observation or confirm a copy of it.
    let mut sources = HashSet::new();
    let mut count = |validation: bool| {
        let mut total = 0;
        for (idx, id) in eligible.iter().enumerate() {
            if (idx % 3 == 2) != validation {
                continue;
            }
            let Some(alternatives) = evidence[id].hashes.get(&algorithm) else {
                continue;
            };
            let mut variants = alternatives
                .values()
                .filter(|v| observed(v).next().is_some());
            let Some(records) = variants.next() else {
                continue;
            };
            if variants.next().is_some() {
                continue;
            }
            if observed(records).all(|k| !sources.contains(&k.source)) {
                total += 1;
            }
            sources.extend(observed(records).map(|k| &k.source));
        }
        total
    };
    let training = count(false);
    (training, count(true))
}

fn evaluate(
    domain: &str,
    group: &Domain<'_>,
    evidence: &mut BTreeMap<u64, Evidence>,
) -> Vec<Trial> {
    // Literal IDs and conflicting handlers cannot establish a hash convention.
    let eligible: Vec<_> = group
        .ids
        .iter()
        .filter_map(|(&id, handlers)| {
            (handlers.len() == 1 && observed(&evidence[&id].literals).next().is_none())
                .then_some(id)
        })
        .collect();
    let mut trials = Vec::new();
    for algorithm in Algorithm::ALL
        .into_iter()
        .filter(|a| a.is_32() == (group.width == 32))
    {
        let mut outputs = HashSet::new();
        for &key in &group.keys {
            if key.exact.is_some() {
                continue;
            }
            let hash = algorithm.hash(&key.name);
            if key.origin == Origin::Observed {
                outputs.insert(hash);
            }
            if let Some(e) = evidence.get_mut(&hash) {
                e.hashes
                    .entry(algorithm)
                    .or_default()
                    .entry(algorithm.normalize(&key.name))
                    .or_default()
                    .insert(key.clone());
            }
        }
        let (training, held_out) = support(&eligible, evidence, algorithm);
        let controls = (0..16)
            .map(|round| {
                control_ids(group.width, eligible.len(), round)
                    .intersection(&outputs)
                    .count()
            })
            .collect();
        trials.push(Trial {
            domain: domain.into(),
            algorithm,
            width: group.width,
            ids: eligible.len(),
            outputs: outputs.len(),
            training,
            held_out,
            controls,
            supported: false,
        });
    }
    let maximum = trials
        .iter()
        .flat_map(|t| &t.controls)
        .copied()
        .max()
        .unwrap_or_default();
    for t in &mut trials {
        t.supported = t.training >= 3 && t.held_out > 0 && t.training + t.held_out > maximum;
    }
    trials
}

/// Compare external keys without changing the name book.
///
/// # Errors
/// Rejects oversized inputs, invalid fields, mixed widths or out-of-range IDs.
pub fn match_keys(rows: &[Row], keys: &[Key]) -> Result<Report, String> {
    if rows.len() > 50_000 || keys.len() > 100_000 {
        return Err("external key input limit exceeded".into());
    }
    let mut groups = BTreeMap::<&str, Domain>::new();
    for row in rows {
        if !valid(&row.domain) || !fits(row.width, row.id) {
            return Err("invalid registry domain, width or ID".into());
        }
        let g = groups.entry(&row.domain).or_default();
        if g.width != 0 && g.width != row.width {
            return Err("mixed widths in one registry domain".into());
        }
        g.width = row.width;
        g.ids.entry(row.id).or_default().insert(row.handler);
    }
    for key in keys {
        if !valid(&key.domain) || !valid(&key.name) || !valid(&key.source) {
            return Err("invalid key domain, source or spelling".into());
        }
        if let Some(g) = groups.get_mut(key.domain.as_str()) {
            if key.exact.is_some_and(|id| !fits(g.width, id)) {
                return Err("literal ID exceeds registry width".into());
            }
            g.keys.insert(key);
        }
    }
    let mut report = Report {
        matches: Vec::new(),
        evidence: Vec::new(),
        trials: Vec::new(),
    };
    let mut decisions = HashMap::new();
    for (domain, g) in groups {
        let mut evidence: BTreeMap<_, _> = g
            .ids
            .keys()
            .map(|&id| {
                (
                    id,
                    Evidence {
                        domain: domain.into(),
                        id,
                        ..Evidence::default()
                    },
                )
            })
            .collect();
        for &key in &g.keys {
            if let Some(e) = key.exact.and_then(|id| evidence.get_mut(&id)) {
                e.literals.insert(key.clone());
            }
        }
        let trials = evaluate(domain, &g, &mut evidence);
        let supported = trials
            .iter()
            .filter(|t| t.supported)
            .map(|t| t.algorithm)
            .collect();
        report.trials.extend(trials);
        for (id, e) in evidence {
            let (outcome, name) = classify(&e, g.ids[&id].len() != 1, &supported);
            decisions.insert((domain, id), (outcome, name, report.evidence.len()));
            report.evidence.push(e);
        }
    }
    for row in rows {
        let (outcome, name, evidence) = &decisions[&(row.domain.as_str(), row.id)];
        report.matches.push(Hit {
            handler: row.handler,
            outcome: *outcome,
            name: name.clone(),
            evidence: *evidence,
        });
    }
    Ok(report)
}
