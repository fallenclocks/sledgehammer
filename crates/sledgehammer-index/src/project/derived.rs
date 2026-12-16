//! Native links derived from the main module during `run`, stored beside the
//! supplied exchange and never mixed into it.
//!
//! `trace.json` keeps the selector claims, every binding and role inference,
//! the derived routes and writes with their defining sites, the open links,
//! and the derived exchange records. Readers combine those records with the
//! supplied observations so the scoped query can follow them. The supplied
//! `observations.json` stays byte-for-byte the validated input.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

use crate::module_index::ModuleIndex;
use crate::naming::file_sha256;
use crate::observations::{Inventory, Observations, Record, Source};
use crate::trace::{self, Decision, Derived, Inference, RoleInference};

const SCHEMA: &str = "sledgehammer.trace/1";

/// The stored document. Fields after `records` are provenance only.
#[derive(Serialize, Deserialize)]
pub(super) struct Document {
    schema: String,
    version: String,
    module: String,
    observations: String,
    sources: Vec<Source>,
    records: Vec<Record>,
    bindings: Value,
    roles: Value,
    derived: Value,
}

/// Counts for the private report.
#[derive(Debug, Default, Serialize)]
pub(super) struct Counts {
    pub claims: usize,
    pub bound: usize,
    pub ambiguous: usize,
    pub unknown: usize,
    pub roles_bound: usize,
    pub routes: usize,
    pub writes: usize,
    pub unresolved: usize,
}

/// Owner placeholder for an inferred object: the registry name, the handler
/// and the position. Handlers of one registry may take different types, so
/// each handler's object is its own owner until evidence links them.
fn owner(scope: &str, handler: u32, position: usize) -> String {
    let registry = scope.rsplit_once('.').map_or(scope, |(name, _)| name);
    format!("{registry}.h{handler:X}.arg{position}")
}

/// Infer bindings and roles, derive routes and writes, and return the stored
/// document with its counts. `observations` is the canonical supplied set.
pub(super) fn build(
    module: &ModuleIndex,
    exe: &[u8],
    locator: &str,
    observations: &Observations,
    observation_digest: &str,
) -> Result<(Vec<u8>, Counts), String> {
    let claims = trace::claims(observations);
    let inferences: Vec<Inference> = trace::infer_bindings(module, &claims)?;
    let mut bindings = Vec::new();
    let mut roles: Vec<RoleInference> = Vec::new();
    let mut signatures = Vec::new();
    for inference in &inferences {
        let Some(binding) = &inference.binding else {
            continue;
        };
        let role = trace::infer_roles(module, exe, binding.registrar)?;
        if let Some(position) = role.object {
            for mut signature in role.signatures("") {
                let name = owner(&binding.scope, signature.entry.0, position);
                signature.owners = BTreeMap::from([(1, name)]);
                signatures.push(signature);
            }
        }
        bindings.push(binding.clone());
        roles.push(role);
    }
    let derived: Derived = trace::derive(module, exe, &bindings, &signatures)?;
    let (sources, records) = derived.exchange(locator);
    let decided = |d| inferences.iter().filter(|i| i.decision == d).count();
    let counts = Counts {
        claims: inferences.len(),
        bound: decided(Decision::Bound),
        ambiguous: decided(Decision::Ambiguous),
        unknown: decided(Decision::Unknown),
        roles_bound: roles.iter().filter(|r| r.object.is_some()).count(),
        routes: derived.routes.len(),
        writes: derived.writes.len(),
        unresolved: derived.unresolved.len(),
    };
    let document = Document {
        schema: SCHEMA.into(),
        version: trace::VERSION.into(),
        module: module.sha256.clone(),
        observations: observation_digest.into(),
        sources,
        records,
        bindings: serde_json::to_value(&inferences).map_err(|e| e.to_string())?,
        roles: serde_json::to_value(&roles).map_err(|e| e.to_string())?,
        derived: serde_json::to_value(&derived).map_err(|e| e.to_string())?,
    };
    let bytes = serde_json::to_vec(&document).map_err(|e| e.to_string())?;
    Ok((bytes, counts))
}

/// Combine the supplied exchange with stored derived records and validate the
/// result against the verified inventory. The trace must name this module and
/// this exact supplied exchange.
pub(super) fn combine(
    supplied: &[u8],
    trace: &[u8],
    build: &str,
    inventory: &Inventory,
) -> Result<Observations, String> {
    let document: Document =
        serde_json::from_slice(trace).map_err(|e| format!("damaged trace: {e}"))?;
    if document.schema != SCHEMA
        || document.module != build
        || document.observations != file_sha256(supplied)
    {
        return Err("trace does not match this build and exchange".into());
    }
    let mut doc: Value = serde_json::from_slice(supplied).map_err(|e| e.to_string())?;
    let extend = |doc: &mut Value, key: &str, items: Value| -> Result<(), String> {
        let list = doc[key].as_array_mut().ok_or("malformed exchange")?;
        list.extend(items.as_array().cloned().unwrap_or_default());
        Ok(())
    };
    let sources = serde_json::to_value(&document.sources).map_err(|e| e.to_string())?;
    let records = serde_json::to_value(&document.records).map_err(|e| e.to_string())?;
    extend(&mut doc, "sources", sources)?;
    extend(&mut doc, "records", records)?;
    Observations::read(doc.to_string().as_bytes(), build, inventory)
}
