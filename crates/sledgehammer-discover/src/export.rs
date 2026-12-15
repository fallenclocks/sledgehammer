//! Private, review-only candidate manifests. No runtime bindings or installation.
use crate::audit::{self, Claim, ContractPair, Outcome, Proposal};
use crate::bindings::AbiType;
use crate::contract::{Contract, Receiver, ReturnTransport, StateEffect};
use crate::evidence::parse_field;
use crate::flow::{self, Kind};
use crate::locator_review::check_locators;
use crate::naming::{file_sha256, is_placeholder_name, NameBook};
use crate::project::Project;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sledgehammer_scan::{PeImage, Rva, Signature, TargetKind};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    schema: u32,
    build: String,
    revision: String,
    entries: Vec<Entry>,
    #[serde(default)]
    previous: Vec<Prior>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Prior {
    id: String,
    kind: TargetKind,
    expected: u32,
    contract_revision: u32,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    id: String,
    kind: TargetKind,
    expected: u32,
    signatures: Vec<Signature>,
    #[serde(default)]
    aliases: Vec<String>,
    owner: Option<String>,
    scalar: Option<String>,
    proposal: Option<Proposal>,
    proposed: Option<Contract>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Review {
    schema: u32,
    selection_sha256: String,
    decisions: Vec<Decision>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Decision {
    id: String,
    reviewer: String,
    contract_revision: u32,
    decision: String,
    basis: String,
    rationale: String,
    alternatives: String,
    reviewed: Option<Contract>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "reopening_digest"
    )]
    reopens_parent_sha256: Option<String>,
}

fn reopening_digest<'de, D: serde::Deserializer<'de>>(
    input: D,
) -> Result<Option<String>, D::Error> {
    let digest = String::deserialize(input)?;
    if !sledgehammer_scan::is_valid_sha256(&digest) {
        return Err(serde::de::Error::custom(
            "expected lowercase SHA-256 in reopens_parent_sha256",
        ));
    }
    Ok(Some(digest))
}

fn valid_id(id: &str) -> bool {
    id.len() <= 128
        && id.contains('.')
        && id.split('.').all(|part| {
            part.starts_with(|c: char| c.is_ascii_lowercase())
                && part
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
                && !is_placeholder_name(part)
        })
}

fn descriptive(s: &str) -> bool {
    !s.trim().is_empty() && s.len() <= 1024 && !s.chars().any(char::is_control)
}

struct Context<'a> {
    out: &'a Path,
    exe: &'a [u8],
    project: Project,
    image: PeImage<'a>,
    tables: BTreeSet<u32>,
}

impl Context<'_> {
    fn check(&self, e: &Entry, d: &Decision) -> Result<(), String> {
        if d.decision != "approve"
            || d.contract_revision == 0
            || ![&d.reviewer, &d.rationale, &d.alternatives]
                .iter()
                .all(|s| descriptive(s))
            || !matches!(
                d.basis.as_str(),
                "independent_fixture" | "independent_review"
            )
        {
            return Err("independent review and resolution of alternatives required".into());
        }
        if e.aliases
            .iter()
            .any(|a| !descriptive(a) || is_placeholder_name(a))
        {
            return Err("invalid or placeholder alias".into());
        }
        if e.signatures.len() > 16 {
            return Err("too many locators".into());
        }
        check_locators(&self.image, e.kind, Rva(e.expected), &e.signatures)?;
        if e.kind != TargetKind::FieldOffset && (e.owner.is_some() || e.scalar.is_some()) {
            return Err("field metadata on a non-field".into());
        }
        if e.kind != TargetKind::Function
            && (e.proposed.is_some() || d.reviewed.is_some() || e.proposal.is_some())
        {
            return Err("native contract on a non-function".into());
        }
        match e.kind {
            TargetKind::Data => {
                if self.image.is_code(e.expected.into()) || self.tables.contains(&e.expected) {
                    return Err("expected ordinary data".into());
                }
            }
            TargetKind::Vtable => {
                if !self.tables.contains(&e.expected) {
                    return Err("no matching RTTI vtable".into());
                }
            }
            TargetKind::FieldOffset => {
                let owner = e
                    .owner
                    .as_deref()
                    .filter(|s| descriptive(s) && !s.contains('+'))
                    .ok_or("missing field owner")?;
                let scalar = e.scalar.as_deref().ok_or("missing field type")?;
                let field = format!("{owner}+0x{:X}:{scalar}", e.expected);
                self.check_span(&field)?;
            }
            TargetKind::Function => self.check_function(e, d)?,
        }
        Ok(())
    }

    fn check_span(&self, field: &str) -> Result<(), String> {
        let (owner, offset, width) = parse_field(field).ok_or("invalid field shape")?;
        let facts = self.project.observations(self.out)?;
        let allowed: BTreeSet<_> = facts
            .sources()
            .iter()
            .filter(|s| !audit::model_source(s))
            .map(|s| &s.id)
            .collect();
        let mut found = false;
        for r in facts.records() {
            if !matches!(r.predicate.as_str(), "reads" | "writes")
                || r.scope != self.project.main_sha256
                || !allowed.contains(&r.source)
            {
                continue;
            }
            if r.object == field {
                found = true;
                continue;
            }
            if let Some((other, off, w)) = parse_field(&r.object) {
                if owner == other && offset < off + w && off < offset + width {
                    return Err("conflicting overlapping field shapes".into());
                }
            }
        }
        if !found {
            return Err("no matching field access in the main module".into());
        }
        Ok(())
    }

    fn check_function(&self, e: &Entry, d: &Decision) -> Result<(), String> {
        let p = e.proposal.as_ref().ok_or("missing function evidence")?;
        let subject = format!("{}+0x{:X}", self.project.main_sha256, e.expected);
        if p.subject != subject
            || p.status != Claim::InferredRole
            || !p.against.is_empty()
            || p.label
                .as_deref()
                .is_none_or(|label| !descriptive(label) || is_placeholder_name(label))
        {
            return Err("expected a scoped role with resolved counterevidence".into());
        }
        let pair = ContractPair {
            subject,
            revision: self.project.revision.clone(),
            contract_revision: d.contract_revision,
            proposed: e.proposed.clone().ok_or("missing use contract")?,
            reviewed: d.reviewed.clone().ok_or("missing reference contract")?,
        };
        let result = audit::audit_with_contracts(self.out, Some(self.exe), p, Some(&pair))
            .map_err(|e| e.to_string())?;
        if result.revision != self.project.revision
            || result.outcome != Outcome::ConsistentWithPacket
            || result
                .limitations
                .iter()
                .any(|l| l != audit::DECLARATIONS_ONLY)
        {
            return Err(format!(
                "incomplete or conflicting audit: {:?}",
                result.issues.iter().map(|i| i.kind).collect::<Vec<_>>()
            ));
        }
        // Only admit uses for which we can recheck both the receiver and
        // the destination on a complete, single-function graph.
        let Some(Receiver::Instance(owner)) = &pair.reviewed.receiver else {
            return Err("unsupported receiver".into());
        };
        let graph = crate::cfg::from_image(&self.image, Rva(e.expected))?;
        let effects = flow::analyze(
            &graph,
            [Some(0), Some(1), Some(2), Some(3)],
            flow::Limits::default(),
        );
        if !effects.issues.is_empty() {
            return Err("incomplete field analysis".into());
        }
        let writes = pair.reviewed.state_effect == Some(StateEffect::Write);
        let output = match pair.reviewed.return_transport {
            Some(ReturnTransport::Direct(AbiType::Void)) if writes => None,
            Some(ReturnTransport::Output {
                index,
                value: AbiType::F32,
            }) if !writes => Some(index as u32),
            _ => return Err("unsupported return transport or effect".into()),
        };
        let mut output_seen = false;
        let mut matched = BTreeSet::new();
        let facts = self.project.observations(self.out)?;
        for site in &effects.sites {
            if site.kind == Kind::Address {
                continue;
            }
            let changed = matches!(site.kind, Kind::Write | Kind::ReadWrite);
            let Some(field) = &site.field else {
                return Err("unverified memory access".into());
            };
            if Some(field.owner) == output
                && site.kind == Kind::Write
                && field.path.is_empty()
                && field.offset == 0
                && site.width == 4
            {
                output_seen = true;
                continue;
            }
            if field.owner != 0
                || !field.path.is_empty()
                || field.offset < 0
                || (changed && !writes)
            {
                return Err("memory access outside the reviewed receiver or effect".into());
            }
            if changed != writes {
                continue;
            }
            let key = format!("{owner}+0x{:X}:u{}", field.offset, site.width * 8);
            if !p.fields.contains(&key)
                || !facts.records().iter().any(|r| {
                    r.subject == p.subject
                        && r.scope == self.project.main_sha256
                        && r.object == key
                        && p.support.contains(&r.id)
                        && r.predicate == if writes { "writes" } else { "reads" }
                })
            {
                return Err("role requires a cited matching receiver field effect".into());
            }
            self.check_span(&key)?;
            matched.insert(key);
        }
        if matched.is_empty()
            || matched.len() != p.fields.len()
            || (output.is_some() && !output_seen)
        {
            return Err("missing receiver or output evidence".into());
        }
        Ok(())
    }
}

/// Evaluate explicit, independently reviewed selections. The private result
/// bundles the candidate manifest, approval records and rejected IDs. It
/// cannot apply changes to any framework or produce callable pointers.
///
/// # Errors
/// Invalid selection or review identity, stale inputs, duplicate IDs,
/// invalid project, or a concurrent revision change.
pub fn export_review(
    out: &Path,
    exe: &[u8],
    selection: &[u8],
    review: &[u8],
    names: Option<&[u8]>,
) -> Result<Value, String> {
    let input: Selection =
        serde_json::from_slice(selection).map_err(|e| format!("selection: {e}"))?;
    let approvals: Review = serde_json::from_slice(review).map_err(|e| format!("review: {e}"))?;
    let project = Project::open(out)?;
    if input.schema != 1
        || approvals.schema != 1
        || input.build != project.main_sha256
        || input.revision != project.revision
        || file_sha256(exe) != input.build
        || approvals.selection_sha256 != file_sha256(selection)
    {
        return Err("schema, build, project revision or selection digest mismatch".into());
    }
    if let Some(bytes) = names {
        NameBook::open(bytes, &input.build)?;
    }
    if input.entries.is_empty() || input.entries.len() > 256 {
        return Err("select 1 to 256 candidates".into());
    }
    let mut entries = BTreeMap::new();
    for entry in &input.entries {
        if !valid_id(&entry.id) || entries.insert(&entry.id, entry).is_some() {
            return Err("invalid or duplicate durable ID".into());
        }
    }
    // The baseline only describes the diff. It can tighten review, never
    // provide a fallback location or a missing approval.
    let mut prior = BTreeMap::new();
    for old in &input.previous {
        if !valid_id(&old.id) || old.contract_revision == 0 || prior.insert(&old.id, old).is_some()
        {
            return Err("invalid or duplicate baseline ID".into());
        }
    }
    let mut decisions = BTreeMap::new();
    for d in &approvals.decisions {
        if !entries.contains_key(&d.id) || decisions.insert(&d.id, d).is_some() {
            return Err("unexpected or duplicate review ID".into());
        }
    }
    let image = PeImage::from_file_bytes(exe).map_err(|e| e.to_string())?;
    let tables = sledgehammer_scan::enumerate_classes(&image, 1)
        .into_iter()
        .flat_map(|c| c.vtables)
        .map(|v| v.rva.0)
        .collect();
    let context = Context {
        out,
        exe,
        project,
        image,
        tables,
    };
    let mut candidates = Vec::new();
    let mut rejected = Vec::new();
    let mut approved = Vec::new();
    let mut diff = BTreeMap::new();
    for (id, entry) in entries {
        let old = prior.remove(id);
        let result = decisions
            .get(id)
            .ok_or_else(|| String::from("no review decision"))
            .and_then(|d| {
                if old.is_some_and(|o| {
                    o.kind != entry.kind || o.contract_revision > d.contract_revision
                }) {
                    return Err("kind changed or contract revision regressed".to_owned());
                }
                context.check(entry, d).map(|_| d)
            });
        match result {
            Ok(d) => {
                let change = match old {
                    None => "added",
                    Some(o) if o.expected != entry.expected => "moved",
                    Some(o) if o.contract_revision != d.contract_revision => "contract_changed",
                    Some(_) => "same_location",
                };
                diff.insert(id, change);
                candidates.push(entry);
                approved.push(d);
            }
            Err(reason) => {
                diff.insert(id, "withheld");
                rejected.push(json!({"id":id,"reason":reason}));
            }
        }
    }
    for id in prior.keys() {
        diff.insert(id, "unselected");
    }
    if Project::open(out)?.revision != input.revision {
        return Err("project changed during review".into());
    }
    Ok(json!({
        "schema": "sledgehammer.review-candidates/1",
        "build": input.build,
        "revision": input.revision,
        "selection_sha256": approvals.selection_sha256,
        "review_sha256": file_sha256(review),
        "candidates": candidates,
        "approved": approved,
        "rejected": rejected,
        "diff": diff,
        "attempted": input.entries.len(),
        "review_only": true
    }))
}
