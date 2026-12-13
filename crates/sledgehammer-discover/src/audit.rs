//! Deterministic consistency audit for naming proposals.
//!
//! A [`Proposal`] is what a naming model (or a person) suggests for one
//! build-scoped function: a role label, cited fact IDs, and optionally an
//! interface hypothesis and field claims. [`audit`] checks it against the
//! active project revision and, when given, the module's exact bytes. It needs
//! no model server.
//!
//! Every [`Issue`] says whether it is a proven contradiction or only missing
//! evidence, and lists the fact IDs involved. The best outcome is
//! [`Outcome::ConsistentWithPacket`], which means nothing in the packet
//! contradicts the proposal. It never authorizes export, certifies a role or
//! sets a production signature.
//!
//! [`review`] folds optional critic results into an audit. Critics can only
//! keep or worsen the audit's outcome: agreeing models cannot override a
//! deterministic contradiction, and a critique that cites an unknown fact is
//! rejected.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use iced_x86::{InstructionInfoFactory, OpAccess, Register};
use serde::{Deserialize, Serialize};
use sledgehammer_scan::{PeImage, Rva};

use crate::bindings::{AbiType, FnSig};
use crate::cfg;
use crate::evidence::{function_key, Error};
use crate::flow::{self, Limits};
use crate::naming::file_sha256;
use crate::observations::{Observations, Record};
use crate::project::Project;

/// Audit result schema.
pub const SCHEMA: &str = "sledgehammer.audit/1";
/// Longest accepted label.
pub const MAX_LABEL: usize = 80;
/// Most tags per proposal.
pub const MAX_TAGS: usize = 8;
/// Most cited facts per list.
pub const MAX_CITED: usize = 40;

const INT_ARGS: [Register; 4] = [Register::RCX, Register::RDX, Register::R8, Register::R9];
const FLOAT_ARGS: [Register; 4] = [
    Register::XMM0,
    Register::XMM1,
    Register::XMM2,
    Register::XMM3,
];

/// What the proposal claims about its subject.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Claim {
    /// A narrow role with a label.
    InferredRole,
    /// Only a subsystem or topic.
    SubsystemOnly,
    /// No role.
    Unknown,
}

/// One proposal for one function.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Proposal {
    /// `<module sha256>+0x<rva>`.
    pub subject: String,
    /// The kind of claim.
    pub status: Claim,
    /// Proposed label, null for an unknown role.
    #[serde(default)]
    pub label: Option<String>,
    /// Subsystem tags.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Fact IDs that support the claim.
    #[serde(default)]
    pub support: Vec<String>,
    /// Fact IDs that argue against it.
    #[serde(default)]
    pub against: Vec<String>,
    /// Strongest alternative role.
    #[serde(default)]
    pub alternative: Option<String>,
    /// The observation that would distinguish the claim from the alternative.
    #[serde(default)]
    pub next_check: Option<String>,
    /// Interface hypothesis, `fn(ptr, ptr, f32) -> void`.
    #[serde(default)]
    pub signature: Option<String>,
    /// Field claims, `owner+0x28:u16`.
    #[serde(default)]
    pub fields: Vec<String>,
}

/// What kind of problem an issue is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// The subject is not `<sha256>+0x<rva>`, or a list or label is out of bounds.
    Malformed,
    /// The subject belongs to another module or build.
    StaleModule,
    /// A cited fact ID is not in this revision.
    UnknownEvidence,
    /// A cited fact has no source record.
    MissingSource,
    /// A fact is cited twice, or both for and against.
    CopiedEvidence,
    /// A cited fact came from a model, not an independent source.
    ModelEvidence,
    /// A role or subsystem claim cites nothing.
    EmptySupport,
    /// An unknown role carries a label.
    LabelOnUnknown,
    /// The proposal claims no role, so it stays under review.
    NoRole,
    /// No supporting fact mentions the subject.
    UnrelatedEvidence,
    /// The same selector in the same scope routes to another handler too.
    DuplicateSelector,
    /// The signature text does not parse.
    BadSignature,
    /// The declared type at a position conflicts with how the function uses it.
    AbiMismatch,
    /// The function reads an argument register the signature does not declare.
    UndeclaredInput,
    /// A declared float argument is not read on entry.
    UnobservedFloat,
    /// A field claim does not parse.
    BadField,
    /// A field claim overlaps an observed field of the same owner with another shape.
    IncompatibleField,
    /// A field claim names an owner the facts do not link to the observed one.
    OwnerUnlinked,
    /// No observed access by the subject matches the field claim.
    UnobservedField,
}

/// One finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Issue {
    /// What is wrong.
    pub kind: Kind,
    /// `true` for a proven contradiction, `false` for missing evidence.
    pub proven: bool,
    /// The fact IDs (or byte sites, `site@0x..`) that differ.
    pub facts: Vec<String>,
    /// One sentence.
    pub detail: String,
}

/// The overall result, worst first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// Nothing in the packet contradicts the proposal. Not an approval.
    ConsistentWithPacket,
    /// Something is missing or unproven.
    NeedsEvidence,
    /// At least one proven contradiction.
    Contradicted,
}

/// The audit of one proposal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Audit {
    /// [`SCHEMA`].
    pub schema: &'static str,
    /// Active project revision.
    pub revision: String,
    /// Main module SHA-256.
    pub build: String,
    /// The proposal's subject.
    pub subject: String,
    /// Worst outcome among the issues.
    pub outcome: Outcome,
    /// Findings, sorted.
    pub issues: Vec<Issue>,
    /// Checks that could not run.
    pub limitations: Vec<String>,
}

fn issue(kind: Kind, proven: bool, facts: Vec<String>, detail: impl Into<String>) -> Issue {
    Issue {
        kind,
        proven,
        facts,
        detail: detail.into(),
    }
}

/// Audit a proposal against the active revision. Pass the main module's bytes
/// to check a signature; without them the signature check is a limitation.
///
/// # Errors
/// Unreadable project, or bytes that do not match the build.
pub fn audit(out: &Path, exe: Option<&[u8]>, proposal: &Proposal) -> Result<Audit, Error> {
    let project = Project::open(out).map_err(Error::Project)?;
    let facts = if project.has_observations() {
        Some(project.observations(out).map_err(Error::Project)?)
    } else {
        None
    };
    if let Some(bytes) = exe {
        if file_sha256(bytes) != project.main_sha256 {
            return Err(Error::BadSubject("bytes do not match this build".into()));
        }
    }
    let mut issues = Vec::new();
    let mut limitations = Vec::new();
    check_shape(proposal, &mut issues);
    let entry = match function_key(&proposal.subject, &project.main_sha256) {
        Ok(rva) => Some(rva),
        Err(Error::BadSubject(why)) if why.contains("not in this build") => {
            issues.push(issue(
                Kind::StaleModule,
                true,
                vec![],
                "the subject names another module; old reviews stay with their module",
            ));
            None
        }
        Err(_) => {
            issues.push(issue(
                Kind::Malformed,
                true,
                vec![],
                "the subject must be <module sha256>+0x<rva>",
            ));
            None
        }
    };
    if entry.is_some() {
        match &facts {
            Some(set) => check_facts(set, proposal, &mut issues),
            None => {
                limitations.push("no observations in this revision".into());
                if !proposal.support.is_empty() || !proposal.against.is_empty() {
                    let cited = proposal.support.iter().chain(&proposal.against).cloned();
                    issues.push(issue(
                        Kind::UnknownEvidence,
                        true,
                        cited.collect(),
                        "the revision has no facts to cite",
                    ));
                }
            }
        }
    }
    match (entry, &proposal.signature, exe) {
        (_, None, _) | (None, _, _) => {}
        (Some(rva), Some(text), Some(bytes)) => {
            check_signature(bytes, rva, text, &mut issues, &mut limitations);
        }
        (Some(_), Some(_), None) => {
            limitations.push("signature not checked: no module bytes".into());
        }
    }
    limitations.push("lifetimes, return transport and state effects are not checked".into());
    issues.sort_by(|a, b| (a.kind, &a.facts).cmp(&(b.kind, &b.facts)));
    issues.dedup();
    Ok(Audit {
        schema: SCHEMA,
        revision: project.revision.clone(),
        build: project.main_sha256.clone(),
        subject: proposal.subject.clone(),
        outcome: outcome(&issues),
        issues,
        limitations,
    })
}

fn outcome(issues: &[Issue]) -> Outcome {
    if issues.iter().any(|i| i.proven) {
        Outcome::Contradicted
    } else if issues.is_empty() {
        Outcome::ConsistentWithPacket
    } else {
        Outcome::NeedsEvidence
    }
}

fn check_shape(p: &Proposal, issues: &mut Vec<Issue>) {
    let long = |s: &Option<String>| s.as_ref().is_some_and(|s| s.chars().count() > 200);
    if p.label
        .as_ref()
        .is_some_and(|l| l.chars().count() > MAX_LABEL)
        || p.tags.len() > MAX_TAGS
        || p.tags
            .iter()
            .any(|t| t.is_empty() || t.chars().count() > 32)
        || p.support.len() > MAX_CITED
        || p.against.len() > MAX_CITED
        || p.fields.len() > MAX_CITED
        || long(&p.alternative)
        || long(&p.next_check)
    {
        issues.push(issue(
            Kind::Malformed,
            true,
            vec![],
            "a field is out of bounds",
        ));
    }
    match p.status {
        Claim::Unknown if p.label.is_some() => issues.push(issue(
            Kind::LabelOnUnknown,
            true,
            vec![],
            "an unknown role must have a null label",
        )),
        Claim::Unknown => issues.push(issue(
            Kind::NoRole,
            false,
            vec![],
            "an unknown role stays under review",
        )),
        Claim::InferredRole if p.label.as_deref().is_none_or(str::is_empty) => {
            issues.push(issue(
                Kind::Malformed,
                true,
                vec![],
                "an inferred role needs a label",
            ));
        }
        Claim::InferredRole | Claim::SubsystemOnly if p.support.is_empty() => {
            issues.push(issue(
                Kind::EmptySupport,
                true,
                vec![],
                "the claim cites no facts",
            ));
        }
        _ => {}
    }
    let mut seen = BTreeSet::new();
    for id in &p.support {
        if !seen.insert(id) {
            issues.push(issue(
                Kind::CopiedEvidence,
                true,
                vec![id.clone()],
                "a fact is cited twice in support",
            ));
        }
    }
    for id in p.against.iter().filter(|id| p.support.contains(id)) {
        issues.push(issue(
            Kind::CopiedEvidence,
            true,
            vec![id.clone()],
            "a fact is cited both for and against",
        ));
    }
}

fn mentions(r: &Record, subject: &str) -> bool {
    r.subject == subject || r.object == subject
}

fn check_facts(set: &Observations, p: &Proposal, issues: &mut Vec<Issue>) {
    let by_id: BTreeMap<&str, &Record> = set.records().iter().map(|r| (r.id.as_str(), r)).collect();
    for id in p.support.iter().chain(&p.against) {
        let Some(record) = by_id.get(id.as_str()) else {
            issues.push(issue(
                Kind::UnknownEvidence,
                true,
                vec![id.clone()],
                "the cited fact is not in this revision",
            ));
            continue;
        };
        match set.sources().iter().find(|s| s.id == record.source) {
            None => issues.push(issue(
                Kind::MissingSource,
                true,
                vec![id.clone()],
                "the cited fact has no source record",
            )),
            Some(s) if s.reader.starts_with("model.") || s.kind == "proposal" => {
                issues.push(issue(
                    Kind::ModelEvidence,
                    true,
                    vec![id.clone()],
                    "a model's suggestion is not an independent fact",
                ));
            }
            Some(_) => {}
        }
    }
    let support: Vec<&Record> = p
        .support
        .iter()
        .filter_map(|id| by_id.get(id.as_str()).copied())
        .collect();
    if !support.is_empty() && !support.iter().any(|r| mentions(r, &p.subject)) {
        issues.push(issue(
            Kind::UnrelatedEvidence,
            false,
            p.support.clone(),
            "no supporting fact mentions the subject",
        ));
    }
    let routes: Vec<&Record> = set
        .records()
        .iter()
        .filter(|r| r.predicate == "routes_to")
        .collect();
    for mine in routes.iter().filter(|r| r.object == p.subject) {
        for other in routes
            .iter()
            .filter(|r| r.subject == mine.subject && r.scope == mine.scope && r.object != p.subject)
        {
            issues.push(issue(
                Kind::DuplicateSelector,
                false,
                vec![mine.id.clone(), other.id.clone()],
                "the selector also routes to another handler in the same scope",
            ));
        }
    }
    check_fields(set, p, issues);
}

/// `owner+0x28:u16` as (owner, offset, width in bytes).
fn parse_field(text: &str) -> Option<(String, i64, u32)> {
    let (left, ty) = text.rsplit_once(':')?;
    let (owner, off) = left.rsplit_once('+')?;
    let offset = i64::from_str_radix(off.strip_prefix("0x")?, 16).ok()?;
    let width = match ty {
        "ptr" => 8,
        _ => {
            let bits: u32 = ty.get(1..)?.parse().ok()?;
            if !matches!(ty.as_bytes().first(), Some(b'u' | b'i' | b'f')) || bits % 8 != 0 {
                return None;
            }
            bits / 8
        }
    };
    (!owner.is_empty() && width > 0).then(|| (owner.to_string(), offset, width))
}

fn check_fields(set: &Observations, p: &Proposal, issues: &mut Vec<Issue>) {
    let observed: Vec<(&Record, (String, i64, u32))> = set
        .records()
        .iter()
        .filter(|r| (r.predicate == "writes" || r.predicate == "reads") && r.subject == p.subject)
        .filter_map(|r| parse_field(&r.object).map(|f| (r, f)))
        .collect();
    for claim in &p.fields {
        let Some((owner, offset, width)) = parse_field(claim) else {
            issues.push(issue(
                Kind::BadField,
                true,
                vec![],
                format!("cannot read field {claim}"),
            ));
            continue;
        };
        let end = offset + i64::from(width);
        let overlapping: Vec<&(&Record, (String, i64, u32))> = observed
            .iter()
            .filter(|(_, (_, o, w))| *o < end && offset < *o + i64::from(*w))
            .collect();
        if overlapping.is_empty() {
            issues.push(issue(
                Kind::UnobservedField,
                false,
                vec![],
                format!("the subject has no observed access overlapping {claim}"),
            ));
            continue;
        }
        let same_owner: Vec<_> = overlapping
            .iter()
            .filter(|(_, (o, ..))| *o == owner)
            .collect();
        if same_owner.is_empty() {
            issues.push(issue(
                Kind::OwnerUnlinked,
                false,
                overlapping.iter().map(|(r, _)| r.id.clone()).collect(),
                format!("no fact links {owner} to the observed owner"),
            ));
            continue;
        }
        for (r, (_, o, w)) in same_owner {
            if *o != offset || *w != width {
                issues.push(issue(
                    Kind::IncompatibleField,
                    false,
                    vec![r.id.clone()],
                    format!("{claim} overlaps {} with another shape", r.object),
                ));
            }
        }
    }
}

const fn is_float(t: AbiType) -> bool {
    matches!(t, AbiType::F32 | AbiType::F64)
}

/// Argument registers whose incoming value the entry block reads.
fn live_in(graph: &cfg::Graph) -> (BTreeMap<usize, u32>, BTreeMap<usize, u32>) {
    let mut factory = InstructionInfoFactory::new();
    let mut written = BTreeSet::new();
    let mut ints = BTreeMap::new();
    let mut floats = BTreeMap::new();
    let Some(block) = graph.blocks.get(&graph.entry) else {
        return (ints, floats);
    };
    for ins in &block.instructions {
        let info = factory.info(ins);
        let site = ins.ip() as u32;
        let mut writes = Vec::new();
        for used in info.used_registers() {
            let full = used.register().full_register();
            let reads = matches!(
                used.access(),
                OpAccess::Read | OpAccess::CondRead | OpAccess::ReadWrite | OpAccess::ReadCondWrite
            );
            if reads && !written.contains(&full) {
                if let Some(p) = INT_ARGS.iter().position(|r| r.full_register() == full) {
                    ints.entry(p).or_insert(site);
                }
                if let Some(p) = FLOAT_ARGS.iter().position(|r| r.full_register() == full) {
                    floats.entry(p).or_insert(site);
                }
            }
            if matches!(
                used.access(),
                OpAccess::Write
                    | OpAccess::ReadWrite
                    | OpAccess::CondWrite
                    | OpAccess::ReadCondWrite
            ) {
                writes.push(full);
            }
        }
        written.extend(writes);
    }
    (ints, floats)
}

fn check_signature(
    exe: &[u8],
    entry: u32,
    text: &str,
    issues: &mut Vec<Issue>,
    limitations: &mut Vec<String>,
) {
    let sig = match FnSig::parse(text) {
        Ok(s) => s,
        Err(why) => {
            issues.push(issue(Kind::BadSignature, true, vec![], why));
            return;
        }
    };
    let graph = match PeImage::from_file_bytes(exe)
        .map_err(|e| e.to_string())
        .and_then(|image| cfg::from_image(&image, Rva(entry)))
    {
        Ok(g) => g,
        Err(why) => {
            limitations.push(format!("signature not checked: {why}"));
            return;
        }
    };
    if sig.params.len() > 4 {
        limitations.push("stack arguments after the fourth are not checked".into());
    }
    let report = flow::analyze(
        &graph,
        [Some(0), Some(1), Some(2), Some(3)],
        Limits::default(),
    );
    let complete = report.issues.is_empty();
    if !complete {
        limitations.push("pointer use only partly analyzed".into());
    }
    let mut dereferenced: BTreeMap<usize, u32> = BTreeMap::new();
    for site in report
        .sites
        .iter()
        .filter(|s| s.via.is_none() && s.field.is_some())
    {
        if let Some(field) = &site.field {
            if let Ok(p) = usize::try_from(field.owner) {
                dereferenced.entry(p).or_insert(site.site);
            }
        }
    }
    let (ints, floats) = live_in(&graph);
    for (p, ty) in sig.params.iter().enumerate().take(4) {
        let at = |s: u32| format!("site@0x{s:X}");
        if is_float(*ty) {
            if let Some(site) = dereferenced.get(&p) {
                issues.push(issue(
                    Kind::AbiMismatch,
                    true,
                    vec![at(*site)],
                    format!(
                        "position {p} is declared {} but its integer register {:?} is dereferenced",
                        ty.word(),
                        INT_ARGS[p]
                    ),
                ));
            } else if !floats.contains_key(&p) {
                issues.push(issue(
                    Kind::UnobservedFloat,
                    false,
                    vec![],
                    format!(
                        "position {p} is a float, passed in {:?}, which the entry does not read",
                        FLOAT_ARGS[p]
                    ),
                ));
            }
        } else if *ty != AbiType::Ptr && *ty != AbiType::Cstr && *ty != AbiType::Usize {
            if let Some(site) = dereferenced.get(&p) {
                issues.push(issue(
                    Kind::AbiMismatch,
                    true,
                    vec![at(*site)],
                    format!(
                        "position {p} is declared {} but is dereferenced as a pointer",
                        ty.word()
                    ),
                ));
            }
        }
    }
    let declared = sig.params.len().min(4);
    for (p, site) in ints.iter().filter(|(p, _)| **p >= declared) {
        issues.push(issue(
            Kind::UndeclaredInput,
            false,
            vec![format!("site@0x{site:X}")],
            format!("the entry reads {:?} (position {p}) but the signature declares {declared} argument(s)", INT_ARGS[*p]),
        ));
    }
    for (p, site) in &floats {
        let declared_float = sig.params.get(*p).is_some_and(|t| is_float(*t));
        if !declared_float {
            issues.push(issue(
                Kind::UndeclaredInput,
                false,
                vec![format!("site@0x{site:X}")],
                format!(
                    "the entry reads {:?}, a float at position {p}, which the signature does not declare",
                    FLOAT_ARGS[*p]
                ),
            ));
        }
    }
}

/// A critic's verdict on one proposal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Critique {
    /// Must equal the proposal's subject.
    pub subject: String,
    /// `contradicted`, `needs_evidence` or `consistent_with_packet`.
    pub outcome: Outcome,
    /// Fact IDs the critic relies on.
    #[serde(default)]
    pub facts: Vec<String>,
    /// One sentence.
    pub reason: String,
    /// The observation that would settle it.
    #[serde(default)]
    pub next_observation: Option<String>,
}

/// The audit plus critics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Review {
    /// The deterministic audit, unchanged.
    pub audit: Audit,
    /// Worst of the audit and accepted critiques. Never better than the audit.
    pub outcome: Outcome,
    /// Accepted critiques.
    pub accepted: Vec<Critique>,
    /// Rejected critiques with the reason, by input position.
    pub rejected: Vec<(usize, String)>,
}

/// Fold critiques into an audit. A critique is rejected when its subject
/// differs, it cites a fact outside this revision, or it claims a
/// contradiction without citing anything. Any rejection keeps the result at
/// least at [`Outcome::NeedsEvidence`].
///
/// # Errors
/// Unreadable project.
pub fn review(out: &Path, audit: Audit, critiques: Vec<Critique>) -> Result<Review, Error> {
    let project = Project::open(out).map_err(Error::Project)?;
    let known: BTreeSet<String> = if project.has_observations() {
        project
            .observations(out)
            .map_err(Error::Project)?
            .records()
            .iter()
            .map(|r| r.id.clone())
            .collect()
    } else {
        BTreeSet::new()
    };
    let mut outcome = audit.outcome;
    let mut accepted = Vec::new();
    let mut rejected = Vec::new();
    for (i, c) in critiques.into_iter().enumerate() {
        let why = if c.subject != audit.subject {
            Some("subject differs".to_string())
        } else if let Some(bad) = c.facts.iter().find(|f| !known.contains(*f)) {
            Some(format!("cites unknown fact {bad}"))
        } else if c.outcome == Outcome::Contradicted && c.facts.is_empty() {
            Some("a contradiction must cite facts".into())
        } else {
            None
        };
        match why {
            Some(why) => {
                rejected.push((i, why));
                outcome = outcome.max(Outcome::NeedsEvidence);
            }
            None => {
                outcome = outcome.max(c.outcome);
                accepted.push(c);
            }
        }
    }
    Ok(Review {
        audit,
        outcome,
        accepted,
        rejected,
    })
}
