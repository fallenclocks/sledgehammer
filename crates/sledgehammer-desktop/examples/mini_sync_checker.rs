//! Clean-room reference `package-sync-v1` checker example for local Desktop testing.
//!
//! Build and place beside `sledgehammer-desktop` as `checkers/<framework-id>.exe` (with the
//! matching `profiles/<framework-id>/sledgehammer.toml` declaring `[profiles.sync]`):
//!
//!   cargo build --release --example mini_sync_checker \
//!     --manifest-path crates/sledgehammer-desktop/Cargo.toml --target-dir target
//!
//! The checker derives its `framework` identifier from its own executable filename stem
//! (e.g. `checkers/mini-ext.exe` -> `"mini-ext"`), verifies the staged `dist/package/`
//! through `sledgehammer-scan::package::Package::open`, writes the candidate JSON strictly
//! to `--out-candidate` (never modifying `--baseline`), and prints a `sledgehammer.sync-preview/1`
//! summary on stdout.

use serde_json::{json, Map, Value};
use sledgehammer_discover::{
    export_bundle::{FieldSpecsSidecar, FIELD_SPECS_SCHEMA},
    naming::file_sha256,
};
use sledgehammer_scan::{
    package::{Dependency, Package, Status},
    PeImage, TargetKind,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    path::{Path, PathBuf},
    process::ExitCode,
};

fn main() -> ExitCode {
    match run() {
        Ok(out) => {
            println!("{out}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("mini_sync_checker: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<String, String> {
    let args: Vec<String> = env::args().collect();
    let framework_id = Path::new(args.first().map(String::as_str).unwrap_or("mini-ext"))
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("mini-ext")
        .to_owned();

    if args.get(1).map(String::as_str) != Some("sync-preview") {
        return Err("expected subcommand `sync-preview`".into());
    }

    let mut json_mode = false;
    let mut exe_path: Option<PathBuf> = None;
    let mut baseline_path: Option<PathBuf> = None;
    let mut package_dir: Option<PathBuf> = None;
    let mut library: Option<String> = None;
    let mut manifest_pin: Option<String> = None;
    let mut out_candidate: Option<PathBuf> = None;
    let mut parent_manifest: Option<PathBuf> = None;
    let mut _requirements: Option<PathBuf> = None;
    let mut field_specs_path: Option<PathBuf> = None;
    let mut field_specs_pin: Option<String> = None;

    let mut i = 2;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => {
                json_mode = true;
                i += 1;
            }
            flag @ ("--exe"
            | "--baseline"
            | "--package"
            | "--library"
            | "--manifest-sha256"
            | "--out-candidate"
            | "--parent-manifest"
            | "--requirements"
            | "--field-specs"
            | "--field-specs-sha256") => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| format!("missing value for {flag}"))?;
                match flag {
                    "--exe" => exe_path = Some(PathBuf::from(val)),
                    "--baseline" => baseline_path = Some(PathBuf::from(val)),
                    "--package" => package_dir = Some(PathBuf::from(val)),
                    "--library" => library = Some(val.clone()),
                    "--manifest-sha256" => manifest_pin = Some(val.clone()),
                    "--out-candidate" => out_candidate = Some(PathBuf::from(val)),
                    "--parent-manifest" => parent_manifest = Some(PathBuf::from(val)),
                    "--requirements" => _requirements = Some(PathBuf::from(val)),
                    "--field-specs" => field_specs_path = Some(PathBuf::from(val)),
                    "--field-specs-sha256" => field_specs_pin = Some(val.clone()),
                    _ => unreachable!(),
                }
                i += 2;
            }
            other => return Err(format!("unsupported argument {other:?}")),
        }
    }

    if !json_mode {
        return Err("expected --json flag".into());
    }
    let exe_path = exe_path.ok_or("missing --exe")?;
    let baseline_path = baseline_path.ok_or("missing --baseline")?;
    let package_dir = package_dir.ok_or("missing --package")?;
    let library = library.ok_or("missing --library")?;
    let manifest_pin = manifest_pin.ok_or("missing --manifest-sha256")?;
    let out_candidate = out_candidate.ok_or("missing --out-candidate")?;

    let exe_bytes = fs::read(&exe_path).map_err(|e| format!("read exe: {e}"))?;
    let build = file_sha256(&exe_bytes);
    let image = PeImage::from_file_bytes(&exe_bytes).map_err(|e| format!("parse exe: {e}"))?;

    let field_specs: Option<FieldSpecsSidecar> = match (field_specs_path, field_specs_pin) {
        (Some(path), Some(pin)) => {
            let raw = fs::read(&path).map_err(|e| format!("read field-specs: {e}"))?;
            if file_sha256(&raw) != pin {
                return Err("field-specs.json SHA-256 does not match --field-specs-sha256".into());
            }
            let parsed: FieldSpecsSidecar =
                serde_json::from_slice(&raw).map_err(|e| format!("parse field-specs: {e}"))?;
            if parsed.schema != FIELD_SPECS_SCHEMA
                || parsed.library != library
                || parsed.build != build
            {
                return Err(
                    "field-specs.json schema, library, or build disagrees with sync request".into(),
                );
            }
            Some(parsed)
        }
        (None, None) => None,
        _ => return Err("--field-specs and --field-specs-sha256 must be provided together".into()),
    };

    let baseline_bytes = fs::read(&baseline_path).map_err(|e| format!("read baseline: {e}"))?;
    let baseline_sha256 = file_sha256(&baseline_bytes);
    let mut table: Value =
        serde_json::from_slice(&baseline_bytes).map_err(|e| format!("parse baseline JSON: {e}"))?;
    if !table.is_object() {
        return Err("baseline table must be a JSON object".into());
    }

    let manifest_bytes =
        fs::read(package_dir.join("manifest.json")).map_err(|e| format!("read manifest: {e}"))?;
    let payload_bytes =
        fs::read(package_dir.join("table.shrt")).map_err(|e| format!("read table.shrt: {e}"))?;
    let manifest_sha256 = file_sha256(&manifest_bytes);
    let payload_sha256 = file_sha256(&payload_bytes);
    if manifest_sha256 != manifest_pin {
        return Err("manifest digest does not match --manifest-sha256".into());
    }

    if let Some(parent_path) = parent_manifest {
        let parent_bytes =
            fs::read(&parent_path).map_err(|e| format!("read parent manifest: {e}"))?;
        let parent_sha = file_sha256(&parent_bytes);
        let parsed_manifest: Value =
            serde_json::from_slice(&manifest_bytes).map_err(|e| format!("parse manifest: {e}"))?;
        if parsed_manifest["parent_sha256"].as_str() != Some(parent_sha.as_str()) {
            return Err("parent_sha256 mismatch".into());
        }
    }

    let pkg = Package::open(&manifest_bytes, &payload_bytes, &library, &build)?;
    let manifest = pkg.manifest();

    // Extract prior state for this build (if any) to compute exact added/moved/restored/held/unchanged buckets.
    let mut prev_offsets: BTreeMap<String, u32> = BTreeMap::new();
    let mut prev_held: BTreeSet<String> = BTreeSet::new();
    if let Some(build_obj) = table
        .get("builds")
        .and_then(Value::as_object)
        .and_then(|b| b.get(&build))
        .and_then(Value::as_object)
    {
        if let Some(offs) = build_obj.get("offsets").and_then(Value::as_object) {
            for (k, v) in offs {
                if let Some(rva) = v.as_u64().and_then(|n| u32::try_from(n).ok()) {
                    prev_offsets.insert(k.clone(), rva);
                }
            }
        }
        if let Some(held) = build_obj.get("held").and_then(Value::as_array) {
            for item in held {
                if let Some(k) = item.as_str() {
                    prev_held.insert(k.to_owned());
                }
            }
        }
    }

    let mut new_offsets = Map::new();
    let mut new_held: Vec<Value> = Vec::new();
    let mut added = Vec::new();
    let mut moved = Vec::new();
    let mut restored = Vec::new();
    let mut held = Vec::new();
    let mut unchanged = Vec::new();

    for sym in &manifest.symbols {
        match sym.status {
            Status::Available => {
                let dep = Dependency {
                    key: Some(sym.key.clone()),
                    id: None,
                    kind: sym.kind,
                    domain: sym.domain.clone(),
                    contract_revision: sym.contract_revision,
                    contract_sha256: sym.contract_sha256.clone(),
                    optional: false,
                };
                let rva = pkg
                    .lookup(&library, &dep)
                    .map_err(|reason| format!("lookup {} failed: {reason}", sym.key))?;
                new_offsets.insert(sym.key.clone(), json!(rva));
                if prev_held.contains(&sym.key) {
                    restored.push(sym.key.clone());
                } else if let Some(&old_rva) = prev_offsets.get(&sym.key) {
                    if old_rva != rva {
                        moved.push(sym.key.clone());
                    } else {
                        unchanged.push(sym.key.clone());
                    }
                } else {
                    added.push(sym.key.clone());
                }
            }
            Status::Held | Status::Retired => {
                new_held.push(json!(sym.key));
                held.push(sym.key.clone());
            }
        }
    }

    let root_obj = table
        .as_object_mut()
        .ok_or("baseline table must be a JSON object")?;
    let next_version = root_obj
        .get("table_version")
        .and_then(Value::as_u64)
        .unwrap_or(1)
        .checked_add(1)
        .and_then(|n| u32::try_from(n).ok())
        .ok_or("table_version overflow")?;
    root_obj.insert("table_version".into(), json!(next_version));

    let ids_obj = root_obj
        .entry("ids")
        .or_insert_with(|| Value::Object(Map::new()))
        .as_object_mut()
        .ok_or("table.ids must be an object")?;
    for sym in &manifest.symbols {
        if ids_obj.contains_key(&sym.key) {
            continue;
        }
        if sym.kind == TargetKind::FieldOffset && sym.status == Status::Available {
            let expected_offset = new_offsets
                .get(&sym.key)
                .and_then(Value::as_u64)
                .and_then(|n| u32::try_from(n).ok())
                .ok_or_else(|| format!("missing resolved offset for field_offset '{}'", sym.key))?;
            let spec = field_specs
                .as_ref()
                .and_then(|s| s.fields.get(&sym.key))
                .ok_or_else(|| {
                    format!(
                        "new field_offset '{}' requires verified --field-specs metadata",
                        sym.key
                    )
                })?;
            if spec.offset != expected_offset
                || Some(spec.width) != sym.width
                || spec.value_type.size() != spec.width
                || spec.signatures.is_empty()
            {
                return Err(format!(
                    "field-specs entry '{}' disagrees with package offset/width or lacks signatures",
                    sym.key
                ));
            }
            for (idx, sig) in spec.signatures.iter().enumerate() {
                if !sig.is_field() {
                    return Err(format!(
                        "field-specs '{}' signature #{idx} is not a field locator",
                        sym.key
                    ));
                }
                let resolved = sig
                    .resolve(&image)
                    .map_err(|e| format!("field-specs '{}' signature #{idx}: {e}", sym.key))?;
                if resolved.0 != expected_offset {
                    return Err(format!(
                        "field-specs '{}' signature #{idx} resolved to 0x{:X}, expected 0x{expected_offset:X}",
                        sym.key, resolved.0
                    ));
                }
            }
            ids_obj.insert(
                sym.key.clone(),
                json!({
                    "kind": sym.kind.as_str(),
                    "domain": sym.domain,
                    "contract_revision": sym.contract_revision,
                    "field": {
                        "owner": spec.owner,
                        "type": spec.value_type.as_str(),
                    },
                    "signatures": spec.signatures,
                }),
            );
        } else {
            ids_obj.insert(
                sym.key.clone(),
                json!({
                    "kind": sym.kind.as_str(),
                    "domain": sym.domain,
                    "contract_revision": sym.contract_revision,
                }),
            );
        }
    }

    let builds_obj = root_obj
        .entry("builds")
        .or_insert_with(|| Value::Object(Map::new()))
        .as_object_mut()
        .ok_or("table.builds must be an object")?;
    builds_obj.insert(
        build.clone(),
        json!({
            "release": manifest.release,
            "manifest_sha256": manifest_sha256,
            "offsets": Value::Object(new_offsets),
            "held": Value::Array(new_held),
        }),
    );

    let candidate_text = serde_json::to_string_pretty(&table)
        .map_err(|e| format!("serialize candidate: {e}"))?
        + "\n";
    fs::write(&out_candidate, candidate_text.as_bytes())
        .map_err(|e| format!("write candidate: {e}"))?;
    let candidate_sha256 = file_sha256(candidate_text.as_bytes());
    let min_reader = if held.is_empty() { 1 } else { 2 };

    let summary = json!({
        "schema": "sledgehammer.sync-preview/1",
        "protocol": "package-sync-v1",
        "framework": framework_id,
        "library": library,
        "build": build,
        "release": manifest.release,
        "manifest_sha256": manifest_sha256,
        "payload_sha256": payload_sha256,
        "baseline_sha256": baseline_sha256,
        "candidate_sha256": candidate_sha256,
        "table_revision": next_version,
        "min_reader": min_reader,
        "diff": {
            "added": added,
            "moved": moved,
            "restored": restored,
            "held": held,
            "unchanged": unchanged,
        },
        "warnings": [],
    });
    serde_json::to_string(&summary).map_err(|e| format!("serialize summary: {e}"))
}
