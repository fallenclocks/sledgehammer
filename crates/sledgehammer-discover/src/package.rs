//! Deterministic offline compiler for reviewed address libraries.
mod impact;
mod pilot;
mod review_set;
use crate::{
    address_db::{build_address_db, AddressDb},
    evidence::parse_field,
    export::export_review,
    match_builds::{migrate_address_db, migrate_address_db_with_old_image},
    naming::file_sha256,
    shrt_writer::pack,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sledgehammer_scan::{
    package::{Manifest, Package, Requirements, Status, Symbol, SCHEMA, TARGET},
    PeImage, RuntimeEntry, RuntimeTable, TargetKind, RUNTIME_TABLE_SCHEMA,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    schema: u32,
    library: String,
    release: u32,
    parent_sha256: Option<String>,
    database_sha256: String,
    review_sha256: String,
    symbols: Vec<Binding>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    key: String,
    id: u64,
    kind: TargetKind,
    domain: String,
    contract_revision: u32,
    status: Status,
    record: Option<u64>,
    replaces_record: Option<u64>,
    owner: Option<String>,
    width: Option<u64>,
}
fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, String> {
    serde_json::from_slice(bytes).map_err(|e| e.to_string())
}
fn bytes(v: &impl Serialize) -> Result<Vec<u8>, String> {
    serde_json::to_vec(v).map_err(|e| e.to_string())
}
fn read(path: impl AsRef<Path>) -> Result<Vec<u8>, String> {
    fs::read(&path).map_err(|e| format!("{}: {e}", path.as_ref().display()))
}
struct Records {
    active: BTreeMap<(TargetKind, u32), Option<(u64, bool)>>,
    quarantined: BTreeSet<(TargetKind, u64)>,
}
impl Records {
    fn index(db: &AddressDb) -> Result<Self, String> {
        let mut active = BTreeMap::new();
        let mut quarantined = BTreeSet::new();
        let mut ids = BTreeSet::new();
        let functions = db.functions.iter().map(|r| {
            (
                TargetKind::Function,
                r.id,
                r.rva,
                r.icf_shared,
                r.quarantined,
            )
        });
        let vtables = db
            .vtables
            .iter()
            .map(|r| (TargetKind::Vtable, r.id, r.rva, false, r.quarantined));
        for (kind, id, rva, icf, held) in functions.chain(vtables) {
            if !ids.insert(id) {
                return Err("duplicate database ID".into());
            }
            if held {
                quarantined.insert((kind, id));
            } else {
                active
                    .entry((kind, rva))
                    .and_modify(|v| *v = None)
                    .or_insert(Some((id, icf)));
            }
        }
        Ok(Self {
            active,
            quarantined,
        })
    }
    fn join(&self, b: &Binding, value: u32) -> Result<bool, String> {
        match self.active.get(&(b.kind, value)) {
            Some(Some((id, icf))) if Some(*id) == b.record => Ok(*icf),
            _ => Err(format!(
                "{}: missing, ambiguous or wrong database record",
                b.key
            )),
        }
    }
}
struct Parent {
    metadata: Manifest,
    manifest: Vec<u8>,
    table: Vec<u8>,
}

fn decisions(bundle: &Value) -> Result<BTreeMap<&str, (&Value, &Value)>, String> {
    let mut approved = BTreeMap::new();
    for decision in bundle["approved"].as_array().ok_or("invalid approvals")? {
        let key = decision["id"].as_str().ok_or("invalid approval ID")?;
        if approved.insert(key, decision).is_some() {
            return Err("duplicate approval".into());
        }
    }
    let mut selected = BTreeMap::new();
    for entry in bundle["candidates"].as_array().ok_or("invalid export")? {
        let key = entry["id"].as_str().ok_or("invalid selection")?;
        let decision = approved
            .remove(key)
            .ok_or("missing or duplicate approval ID")?;
        selected.insert(key, (entry, decision));
    }
    if !approved.is_empty() {
        return Err("unexpected approval ID".into());
    }
    Ok(selected)
}

fn compile(
    plan: Plan,
    db: &AddressDb,
    parent: Option<&Parent>,
    bundle: &Value,
) -> Result<(Vec<u8>, Vec<u8>), String> {
    let mut prior: BTreeMap<_, _> = parent
        .into_iter()
        .flat_map(|p| p.metadata.symbols.iter())
        .map(|s| (&s.key, s))
        .collect();
    let mut entries = BTreeMap::new();
    let mut symbols = Vec::new();
    let mut selected = decisions(bundle)?;
    let records = Records::index(db)?;
    for b in plan.symbols {
        let old = prior.remove(&b.key);
        let fail = || format!("{}: incompatible binding or missing approval", b.key);
        let active = b.status == Status::Available;
        let mut icf_shared = false;
        let mut value = if b.kind == TargetKind::FieldOffset {
            u32::MAX
        } else {
            0
        };
        let mut contract = old.and_then(|s| s.contract_sha256.clone());
        let mut record = old.and_then(|s| s.record_sha256.clone());
        if b.replaces_record.is_some()
            && (!active || !matches!(b.kind, TargetKind::Function | TargetKind::Vtable))
        {
            return Err(fail());
        }
        let approved = selected.remove(b.key.as_str());
        // Both single and batched approvals must explicitly acknowledge the exact hold.
        if let Some((_, decision)) = approved {
            let expected = if active && old.is_some_and(|s| s.status == Status::Held) {
                plan.parent_sha256.as_deref()
            } else {
                None
            };
            if decision["reopens_parent_sha256"].as_str() != expected {
                return Err(format!(
                    "{}: missing, stale or unexpected reopens_parent_sha256",
                    b.key
                ));
            }
        }
        if active {
            let (e, d) = approved.ok_or_else(fail)?;
            if e["kind"] != json!(b.kind)
                || d["contract_revision"] != b.contract_revision
                || e["owner"] != json!(b.owner)
            {
                return Err(fail());
            }
            value = e["expected"]
                .as_u64()
                .and_then(|v| u32::try_from(v).ok())
                .ok_or_else(fail)?;
            match b.kind {
                TargetKind::Function | TargetKind::Vtable => {
                    icf_shared = records.join(&b, value)?;
                    let hash = file_sha256(&bytes(&(&plan.library, b.kind, b.record))?);
                    if let Some(previous) = b.replaces_record {
                        let before = file_sha256(&bytes(&(&plan.library, b.kind, previous))?);
                        let quarantined = records.quarantined.contains(&(b.kind, previous));
                        if !quarantined || record.as_ref() != Some(&before) {
                            return Err(fail());
                        }
                    } else if record.as_ref().is_some_and(|r| r != &hash) {
                        return Err(format!(
                            "{}: record changed without explicit migration",
                            b.key
                        ));
                    }
                    record = Some(hash);
                }
                TargetKind::FieldOffset => {
                    let scalar = e["scalar"].as_str().ok_or_else(fail)?;
                    let width =
                        parse_field(&format!("owner+0x{value:X}:{scalar}")).map(|(_, _, w)| w);
                    if b.width != width || b.record.is_some() {
                        return Err(fail());
                    }
                }
                TargetKind::Data => {
                    if b.record.is_some() {
                        return Err(fail());
                    }
                }
            }
            let mut semantics = json!([b.kind, b.owner, e["scalar"], d["reviewed"]]);
            semantics.sort_all_objects();
            contract = Some(file_sha256(&bytes(&semantics)?));
        } else if b.record.is_some() {
            return Err(fail());
        }
        if entries
            .insert(
                b.key.clone(),
                RuntimeEntry {
                    kind: b.kind,
                    value,
                    quarantined: !active,
                    prologue: None,
                    domain: Some(b.domain.clone()),
                    icf_shared,
                    hook_mechanism: None,
                },
            )
            .is_some()
        {
            return Err(fail());
        }
        symbols.push(Symbol {
            key: b.key,
            id: b.id,
            kind: b.kind,
            domain: b.domain,
            contract_revision: b.contract_revision,
            status: b.status,
            owner: b.owner,
            width: b.width,
            contract_sha256: contract,
            record_sha256: record,
        });
    }
    if !prior.is_empty()
        || !selected.is_empty()
        || bundle["rejected"]
            .as_array()
            .ok_or("invalid export")?
            .iter()
            .any(|r| {
                !r["id"]
                    .as_str()
                    .and_then(|id| entries.get(id))
                    .is_some_and(|e| e.quarantined)
            })
    {
        return Err("missing prior identity, approval or explicit hold".into());
    }
    symbols.sort_by_key(|s| s.id);
    let table = pack(&RuntimeTable {
        schema: RUNTIME_TABLE_SCHEMA.into(),
        build: db.build.clone(),
        table_version: plan.release,
        entries,
    })?;
    let manifest = bytes(&Manifest {
        schema: SCHEMA.into(),
        library: plan.library.clone(),
        release: plan.release,
        parent_sha256: plan.parent_sha256,
        build: db.build.clone(),
        target: TARGET.into(),
        payload_sha256: file_sha256(&table),
        database_sha256: plan.database_sha256,
        symbols,
    })?;
    let current = Package::open(&manifest, &table, &plan.library, &db.build)?;
    if let Some(parent) = parent {
        current.open_parent(&parent.manifest, &parent.table)?;
    }
    Ok((manifest, table))
}

/// Run the offline compiler or feature compatibility check, returning a JSON report and success.
pub fn run(command: &str, args: &[String]) -> Result<(Value, bool), String> {
    let mut flags = BTreeMap::new();
    let checking = command == "check-package";
    let mut it = args.iter();
    while let Some(k) = it.next() {
        if k == "--json" {
            continue;
        }
        let allowed = k == "--exe"
            || if checking {
                matches!(
                    k.as_str(),
                    "--requirements"
                        | "--package"
                        | "--compare-parent"
                        | "--pilot-score"
                        | "--publisher-key"
                        | "--signature"
                        | "--minimum-release"
                        | "--expected-parent"
                )
            } else {
                matches!(
                    k.as_str(),
                    "--project"
                        | "--selection"
                        | "--review-set"
                        | "--review"
                        | "--names"
                        | "--plan"
                        | "--db"
                        | "--parent"
                        | "--parent-db"
                        | "--parent-exe"
                        | "--out"
                )
            };
        if !allowed
            || flags
                .insert(
                    k.as_str(),
                    Path::new(it.next().ok_or("missing flag value")?),
                )
                .is_some()
        {
            return Err(format!("invalid or duplicate flag {k}"));
        }
    }
    let need = |k: &str| flags.get(k).copied().ok_or_else(|| format!("missing {k}"));
    let exe = read(need("--exe")?)?;
    let build = file_sha256(&exe);
    if checking {
        let req: Requirements = decode(&read(need("--requirements")?)?)?;
        let dir = need("--package")?;
        let manifest = read(dir.join("manifest.json"))?;
        let table = read(dir.join("table.shrt"))?;
        let authenticated = [
            "--publisher-key",
            "--signature",
            "--minimum-release",
            "--expected-parent",
        ]
        .iter()
        .any(|key| flags.contains_key(key));
        let (package, key_hash) = if authenticated {
            let key = need("--publisher-key")?
                .to_str()
                .filter(|k| sledgehammer_scan::is_valid_sha256(k))
                .ok_or("expected 64 lowercase hex public key characters")?;
            let mut public_key = [0u8; 32];
            for (i, b) in public_key.iter_mut().enumerate() {
                *b = u8::from_str_radix(&key[2 * i..2 * i + 2], 16)
                    .map_err(|_| "invalid public key")?;
            }
            let policy = sledgehammer_scan::package::PublisherPolicy {
                public_key,
                minimum_release: flags
                    .get("--minimum-release")
                    .map(|p| {
                        p.to_string_lossy()
                            .parse()
                            .map_err(|_| "invalid minimum release")
                    })
                    .transpose()?,
                expected_parent: flags
                    .get("--expected-parent")
                    .map(|p| p.to_str().ok_or("invalid parent digest"))
                    .transpose()?,
            };
            (
                Package::open_verified(
                    &manifest,
                    &table,
                    &req.library,
                    &build,
                    &policy,
                    &read(need("--signature")?)?,
                )?,
                Some(file_sha256(&public_key)),
            )
        } else {
            (
                Package::open(&manifest, &table, &req.library, &build)?,
                None,
            )
        };
        let result = package.check(&req)?;
        if let Some(path) = flags.get("--pilot-score") {
            return pilot::score(
                &package,
                &req,
                &result,
                path,
                flags.get("--compare-parent").copied(),
                authenticated,
            );
        }
        let m = package.manifest();
        let mut report = json!(result);
        report["trust"] = json!({"mode":if authenticated{"verified"}else{"unsigned"},"library":m.library,"build":m.build,"release":m.release,"manifest_sha256":file_sha256(&manifest),"payload_sha256":m.payload_sha256,"publisher_key_sha256":key_hash,"parent_sha256":m.parent_sha256});
        if let Some(parent) = flags.get("--compare-parent") {
            report["impact"] = impact::compare(&package, parent, &req, &result)?;
        }
        return Ok((report, result.compatible));
    }
    let plan: Plan = decode(&read(need("--plan")?)?)?;
    let raw = read(need("--db")?)?;
    let db: AddressDb = decode(&raw)?;
    let set = flags.get("--review-set").copied();
    let review = if let Some(index) = set {
        if flags.contains_key("--selection") || flags.contains_key("--review") {
            return Err("review-set cannot be combined with selection or review".into());
        }
        review_set::bounded(index, 256 * 1024)?
    } else {
        read(need("--review")?)?
    };
    if plan.schema != 1
        || db.build != build
        || file_sha256(&raw) != plan.database_sha256
        || file_sha256(&review) != plan.review_sha256
    {
        return Err("plan schema, review or database mismatch".into());
    }
    let image = PeImage::from_file_bytes(&exe).map_err(|e| e.to_string())?;
    let mut parent = None;
    let expected = if plan.release == 1 {
        if flags.contains_key("--parent-exe")
            || flags.contains_key("--parent")
            || flags.contains_key("--parent-db")
            || plan.parent_sha256.is_some()
        {
            return Err("unexpected parent".into());
        }
        build_address_db(&image, &build)?
    } else {
        let dir = need("--parent")?;
        let manifest = read(dir.join("manifest.json"))?;
        let previous = read(need("--parent-db")?)?;
        let old: AddressDb = decode(&previous)?;
        let metadata: Manifest = decode(&manifest)?;
        if plan.parent_sha256 != Some(file_sha256(&manifest))
            || metadata.database_sha256 != file_sha256(&previous)
            || metadata.build != old.build
        {
            return Err("wrong parent release or database".into());
        }
        parent = Some(Parent {
            manifest,
            metadata,
            table: read(dir.join("table.shrt"))?,
        });
        let prior_exe = flags.get("--parent-exe").map(read).transpose()?;
        if prior_exe
            .as_ref()
            .is_some_and(|bytes| file_sha256(bytes) != old.build)
        {
            return Err("parent executable digest mismatch".into());
        }
        if old.build == build {
            old
        } else if let Some(bytes) = prior_exe {
            let previous_image = PeImage::from_file_bytes(&bytes).map_err(|e| e.to_string())?;
            migrate_address_db_with_old_image(&old, &previous_image, &image, &build)?.0
        } else {
            migrate_address_db(&old, &image, &build)?.0
        }
    };
    if bytes(&expected)? != bytes(&db)? {
        return Err("database differs from expected harvest or migration".into());
    }
    let names = flags.get("--names").map(read).transpose()?;
    let bundle = if let Some(index) = set {
        review_set::export(index, &review, need("--project")?, &exe, names.as_deref())?
    } else {
        export_review(
            need("--project")?,
            &exe,
            &read(need("--selection")?)?,
            &review,
            names.as_deref(),
        )?
    };
    let (manifest, table) = compile(plan, &db, parent.as_ref(), &bundle)?;
    let dir = need("--out")?;
    if dir.try_exists().map_err(|e| e.to_string())? {
        return Err("package output already exists".into());
    }
    let base = dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let stage = tempfile::Builder::new()
        .prefix(".package-")
        .tempdir_in(base)
        .map_err(|e| e.to_string())?;
    fs::write(stage.path().join("table.shrt"), table).map_err(|e| e.to_string())?;
    fs::write(stage.path().join("manifest.json"), &manifest).map_err(|e| e.to_string())?;
    fs::rename(stage.path(), dir).map_err(|e| e.to_string())?;
    Ok((
        json!({"manifest_sha256":file_sha256(&manifest),"build":build}),
        true,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn approvals_are_joined_by_key() {
        let mut bundle = json!({"candidates":[{"id":"a"},{"id":"b"}],"approved":[{"id":"b","reviewed":2},{"id":"a","reviewed":1}]});
        assert_eq!(decisions(&bundle).unwrap()["a"].1["reviewed"], 1);
        bundle["approved"][0]["id"] = json!("a");
        assert!(decisions(&bundle).is_err());
        bundle["approved"][0]["id"] = json!("other");
        assert!(decisions(&bundle).is_err());
    }
}
