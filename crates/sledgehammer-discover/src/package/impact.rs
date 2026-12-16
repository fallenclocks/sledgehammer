//! Compare only the exact parent committed by the validated current release.
use super::read;
use serde_json::{json, Value};
use sledgehammer_scan::{
    package::{Dependency, Package, Report, Requirements, Status, Symbol},
    TargetKind,
};
use std::{collections::BTreeMap, path::Path};

fn metadata(symbol: Option<&Symbol>) -> Value {
    symbol.map_or(Value::Null,|s|json!({"kind":s.kind,"domain":s.domain,"contract_revision":s.contract_revision,"contract_sha256":s.contract_sha256,"status":s.status}))
}

fn location(package: &Package, s: &Symbol) -> Option<u32> {
    package
        .lookup(
            &package.manifest().library,
            &Dependency {
                key: None,
                id: Some(s.id),
                kind: s.kind,
                domain: s.domain.clone(),
                contract_revision: s.contract_revision,
                contract_sha256: None,
                optional: false,
            },
        )
        .ok()
}

pub(super) fn compare(
    current: &Package,
    dir: &Path,
    req: &Requirements,
    report: &Report,
) -> Result<Value, String> {
    let m = current.manifest();
    let previous = current.open_parent(
        &read(dir.join("manifest.json"))?,
        &read(dir.join("table.shrt"))?,
    )?;
    let prior = previous.manifest();
    let by_id: BTreeMap<_, _> = m.symbols.iter().map(|s| (s.id, s)).collect();
    let by_key: BTreeMap<_, _> = m.symbols.iter().map(|s| (s.key.as_str(), s)).collect();
    let mut old = BTreeMap::new();
    let mut occupied = BTreeMap::new();
    for s in &prior.symbols {
        old.insert(s.id, s);
        if s.kind != TargetKind::FieldOffset {
            if let Some(rva) = location(&previous, s) {
                occupied.entry(rva).or_insert_with(Vec::new).push(s.id);
            }
        }
    }
    let mut rows = Vec::new();
    let (mut required, mut available, mut held, mut missing, mut optional_available) =
        (0usize, 0usize, 0usize, 0usize, 0usize);
    for (feature, decision) in req.features.iter().zip(&report.features) {
        for (d, outcome) in feature.dependencies.iter().zip(&decision.dependencies) {
            let now =
                d.id.and_then(|id| by_id.get(&id))
                    .or_else(|| d.key.as_deref().and_then(|k| by_key.get(k)))
                    .copied();
            let before = now.and_then(|s| old.get(&s.id)).copied();
            let after_location = now.and_then(|s| location(current, s));
            let reused = now.is_some_and(|s| {
                s.kind != TargetKind::FieldOffset
                    && after_location
                        .and_then(|v| occupied.get(&v))
                        .is_some_and(|ids| occupied_by_other(ids, s.id))
            });
            let change = match (before, now) {
                (_, None) => "missing",
                (_, Some(s)) if s.status == Status::Held => "held",
                (_, Some(s)) if s.status == Status::Retired => "retired",
                (None, _) => "added",
                (Some(a), Some(b)) if a.contract_revision != b.contract_revision => {
                    "contract_changed"
                }
                (Some(a), _) if a.status != Status::Available => "restored",
                (Some(a), _) if location(&previous, a) != after_location => "moved",
                _ => "unchanged",
            };
            required += usize::from(!d.optional);
            available += usize::from(!d.optional && outcome.reason.is_none());
            optional_available += usize::from(d.optional && outcome.reason.is_none());
            held += usize::from(change == "held");
            missing += usize::from(change == "missing");
            rows.push(json!({"feature":feature.name,"enabled":decision.enabled,"optional":d.optional,
                "key":now.map(|s|s.key.as_str()).or(d.key.as_deref()),"id":now.map(|s|s.id).or(d.id).map(|n|n.to_string()),
                "expected":{"kind":d.kind,"domain":d.domain,"contract_revision":d.contract_revision,"contract_sha256":d.contract_sha256},
                "prior":metadata(before),"current":metadata(now),"reason":outcome.reason,"change":change,"address_reused":reused}));
        }
    }
    Ok(
        json!({"schema":"sledgehammer.package-impact/1","library":m.library,"release":m.release,"build":m.build,
        "previous_build":prior.build,"parent_sha256":m.parent_sha256,
        "totals":{"required":required,"available":available,"optional":rows.len()-required,"optional_available":optional_available,
        "held":held,"missing":missing,"unscored":rows.len()},"rows":rows}),
    )
}

// Multiple public identities may share a location, including the current ID.
fn occupied_by_other(ids: &[u64], current: u64) -> bool {
    ids.iter().any(|&id| id != current)
}

#[test]
fn reuse_includes_an_alias_even_when_the_current_id_was_first() {
    assert!(occupied_by_other(&[90, 91], 90));
    assert!(occupied_by_other(&[91, 90], 90));
    assert!(!occupied_by_other(&[90], 90));
}
