//! Offline companions. Every address is relative to the identified DLL, never the EXE.
//! Only fixed roles, hashes, counts and typed observations cross the public boundary.
mod managed;
use serde_json::{json, Value};
use sledgehammer_discover::{
    api_anchors::{build_api_anchors, ApiAnchorReport},
    catalog::EntryName,
    cfg,
    engine_pack::identify::code_on_disk,
    flow,
    goals_ops::{companion_focus, CompanionGraph, InspectionIndex},
    il2cpp::{self, Il2CppMetadataReport},
    inventory,
    module_index::ModuleIndex,
    naming::{file_sha256, reader_sha256},
    unreal,
};
use sledgehammer_scan::{PeImage, Rva};
use std::{
    collections::BTreeMap,
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
    sync::Arc,
};

const MAX_ENTRIES: usize = 4096;
const MAX_FILES: usize = 8;
const FILE_LIMIT: u64 = 256 << 20;
const TOTAL_LIMIT: u64 = 384 << 20;
const PAGE: usize = 32;

#[derive(Clone, PartialEq, Eq)]
struct Input {
    path: PathBuf,
    role: &'static str,
    status: &'static str,
    sha: Option<String>,
    len: u64,
}

/// A private snapshot of the selected application's adjacent inputs.
#[derive(Clone)]
pub struct ModuleSet {
    root: PathBuf,
    exe: PathBuf,
    build: String,
    digest: String,
    inputs: Vec<Input>,
    entry_limit: usize,
    skipped: usize,
    directory_limited: bool,
}

fn role(name: &str, stem: &str) -> Option<(u8, &'static str)> {
    let dll = name.strip_suffix(".dll")?;
    match dll {
        "gameassembly" => Some((1, "game_assembly")),
        "unityplayer" => Some((3, "unity_player")),
        "assembly-csharp" => Some((2, "managed")),
        _ if [
            "steam",
            "api-ms-",
            "vcruntime",
            "msvcp",
            "d3d",
            "dxgi",
            "nv",
            "xinput",
            "ucrt",
            "bink",
            "fmod",
            "mono",
            "openal",
            "crash",
            "eos",
            "easyanticheat",
            "battleye",
            "discord",
            "libcef",
            "winhttp",
            "version",
            "dbghelp",
            "xaudio",
            "vulkan",
        ]
        .iter()
        .any(|p| dll.starts_with(p)) =>
        {
            None
        }
        _ if dll.contains("unreal")
            || dll.starts_with("ue4")
            || dll.starts_with("ue5")
            || dll.contains("win64-shipping") =>
        {
            Some((5, "unreal_candidate"))
        }
        _ if dll.starts_with(stem) || dll.contains("game") || dll.contains("logic") => {
            Some((4, "gameplay_candidate"))
        }
        _ => Some((6, "adjacent_native_candidate")),
    }
}

// Probe only the two conventional sidecars. Never stat below a linked ancestor.
fn probe(root: &Path, path: &Path) -> &'static str {
    let mut full = root.to_owned();
    for part in path.iter() {
        full.push(part);
        match fs::symlink_metadata(&full) {
            Ok(m) if inventory::linked(&m) => return "linked",
            Ok(_) => (),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return "missing",
            Err(_) => return "unreadable",
        }
    }
    "present"
}

impl ModuleSet {
    /// Snapshot a bounded sibling directory and the matching Unity data directory.
    /// The caller supplies the already checked main image digest.
    /// # Errors
    /// Fails closed for unsafe EXE paths, incomplete enumeration or unstable reads.
    pub fn discover(root: &Path, relative_exe: &Path, exe_sha256: &str) -> io::Result<Self> {
        Self::discover_bounded(root, relative_exe, exe_sha256, MAX_ENTRIES)
    }

    fn discover_bounded(
        root: &Path,
        relative_exe: &Path,
        exe_sha256: &str,
        entry_limit: usize,
    ) -> io::Result<Self> {
        inventory::open_file(root, relative_exe)?;
        let dir = relative_exe.parent().ok_or(io::ErrorKind::InvalidInput)?;
        let stem = relative_exe
            .file_stem()
            .and_then(|s| s.to_str())
            .ok_or(io::ErrorKind::InvalidInput)?;
        let lower = stem.to_ascii_lowercase();
        let mut candidates = Vec::new();
        let mut counts = BTreeMap::new();
        let mut directory_limited = false;
        for (i, entry) in fs::read_dir(root.join(dir))?.enumerate() {
            if i >= entry_limit {
                // A read_dir prefix is order-dependent. Keep only explicit sidecars.
                candidates.clear();
                counts.clear();
                directory_limited = true;
                break;
            }
            let name = entry?.file_name();
            let key = name.to_string_lossy().to_ascii_lowercase();
            if let Some((priority, kind)) = role(&key, &lower) {
                *counts.entry(key.clone()).or_insert(0usize) += 1;
                candidates.push((priority, key, dir.join(name), kind));
            }
        }
        let data = dir.join(format!("{stem}_Data"));
        for (priority, kind, suffix) in [
            (
                0,
                "il2cpp_metadata",
                "il2cpp_data/Metadata/global-metadata.dat",
            ),
            (2, "managed", "Managed/Assembly-CSharp.dll"),
        ] {
            let path = data.join(suffix);
            if probe(root, &path) != "missing" {
                candidates.push((priority, String::new(), path, kind));
            }
        }
        candidates.sort_unstable();
        if candidates.len() > MAX_FILES {
            // By name alone, a game of many libraries would show its audio and analytics.
            let size = |path: &Path| fs::symlink_metadata(root.join(path)).map_or(0, |m| m.len());
            candidates.sort_by_cached_key(|(priority, _, path, _)| {
                (*priority, std::cmp::Reverse(size(path)))
            });
        }
        let skipped = candidates.len().saturating_sub(MAX_FILES);
        let mut budget = TOTAL_LIMIT;
        let mut inputs = Vec::new();
        let mut identity = Vec::from(b"companions-v1\0".as_slice());
        identity.extend_from_slice(exe_sha256.as_bytes());
        identity.push(u8::from(directory_limited));
        for (i, (_, key, path, kind)) in candidates.into_iter().enumerate() {
            let encoded = path.as_os_str().as_encoded_bytes();
            identity.extend_from_slice(&(encoded.len() as u64).to_le_bytes());
            identity.extend_from_slice(encoded);
            if i >= MAX_FILES {
                continue;
            }
            let mut input = Input {
                role: kind,
                status: probe(root, &path),
                path,
                sha: None,
                len: 0,
            };
            if counts.get(&key).is_some_and(|n| *n > 1) {
                input.status = "ambiguous";
            }
            if input.status == "present" {
                if let Ok(file) = inventory::open_file(root, &input.path) {
                    input.len = file.metadata()?.len();
                    input.status = if input.len > FILE_LIMIT {
                        "oversize"
                    } else if input.len > budget {
                        "budget_exceeded"
                    } else {
                        input.sha = Some(reader_sha256(file, input.len)?);
                        budget -= input.len;
                        "selected"
                    };
                } else {
                    input.status = "unreadable";
                }
            }
            identity.extend_from_slice(input.role.as_bytes());
            identity.push(0);
            identity.extend_from_slice(input.status.as_bytes());
            identity.extend_from_slice(&input.len.to_le_bytes());
            if let Some(sha) = &input.sha {
                identity.extend_from_slice(sha.as_bytes());
            }
            inputs.push(input);
        }
        let digest = if inputs.is_empty() && !directory_limited {
            exe_sha256.to_owned()
        } else {
            file_sha256(&identity)
        };
        Ok(Self {
            root: root.to_owned(),
            exe: relative_exe.to_owned(),
            build: exe_sha256.to_owned(),
            digest,
            inputs,
            skipped,
            entry_limit,
            directory_limited,
        })
    }

    /// Project identity. Equals the EXE digest when no companion exists.
    #[must_use]
    pub fn digest(&self) -> &str {
        &self.digest
    }

    /// Re-enumerate and stream-hash companions without decoding. Caller checks the EXE.
    #[must_use]
    pub fn is_current(&self) -> bool {
        Self::discover_bounded(&self.root, &self.exe, &self.build, self.entry_limit)
            .is_ok_and(|s| s.digest == self.digest)
    }

    /// Decode only after the main image passes offline preflight.
    /// # Errors
    /// A selected file disappeared, became unsafe or changed since discovery.
    pub fn analyze(&self) -> io::Result<ModuleReport> {
        let mut rows = Vec::new();
        let mut metadata = None;
        let mut assembly = None;
        for (i, input) in self.inputs.iter().enumerate() {
            let mut row = Row {
                id: format!("m{:02}", i + 1),
                role: input.role,
                sha: input.sha.clone(),
                status: input.status,
                details: Value::Null,
                native: None,
            };
            if let Some(sha) = &input.sha {
                let mut bytes = Vec::new();
                inventory::open_file(&self.root, &input.path)?
                    .take(input.len + 1)
                    .read_to_end(&mut bytes)?;
                if bytes.len() as u64 != input.len || file_sha256(&bytes) != *sha {
                    return Err(io::Error::other("module changed during preparation"));
                }
                row.status = match input.role {
                    _ if input.role == "managed" || managed::has_cli(&bytes) => {
                        row.role = "managed";
                        if let Some(details) = managed::counts(&bytes) {
                            row.details = details;
                            "managed_table_headers"
                        } else {
                            "invalid_or_unsupported_managed"
                        }
                    }
                    "il2cpp_metadata" => match il2cpp::parse_global_metadata(&bytes) {
                        Ok(report) => {
                            metadata = Some((i, report));
                            "metadata_only"
                        }
                        Err(_) => "invalid_or_unsupported_metadata",
                    },
                    _ => match Native::decode(bytes) {
                        Ok((native, details)) => {
                            if input.role == "game_assembly" {
                                assembly = Some(i);
                            }
                            row.native = Some(native);
                            row.details = details;
                            "indexed"
                        }
                        Err(status) => status,
                    },
                };
            }
            rows.push(row);
        }
        if let Some((i, mut report)) = metadata {
            if let Some(j) = assembly {
                if let Some(native) = &rows[j].native {
                    let image = PeImage::from_file_bytes(&native.bytes)
                        .map_err(|_| io::Error::other("invalid module"))?;
                    il2cpp::attach_game_assembly_scan(&mut report, &native.bytes, &image);
                    rows[i].status = "metadata_with_assembly_scan";
                }
            }
            rows[i].details = metadata_details(&report, assembly.map(|j| rows[j].id.as_str()));
        }
        let missing_metadata = rows.iter().any(|r| r.role == "game_assembly")
            && !rows.iter().any(|r| r.role == "il2cpp_metadata");
        Ok(ModuleReport {
            rows: Arc::new(rows),
            skipped: self.skipped,
            directory_limited: self.directory_limited,
            missing_metadata,
        })
    }
}

struct Row {
    id: String,
    role: &'static str,
    sha: Option<String>,
    status: &'static str,
    details: Value,
    native: Option<Native>,
}
struct Native {
    bytes: Vec<u8>,
    index: ModuleIndex,
    api: ApiAnchorReport,
    graph: std::sync::OnceLock<CompanionGraph>,
    inspection: std::sync::OnceLock<InspectionIndex>,
}

fn metadata_details(report: &Il2CppMetadataReport, assembly: Option<&str>) -> Value {
    let mut methods = Vec::new();
    let mut fields = Vec::new();
    for t in &report.types {
        for m in t.methods.iter().take(PAGE - methods.len()) {
            methods.push(json!({
                "type_token": t.token, "method_token": m.token, "parameters": m.parameter_count
            }));
        }
        for f in t.fields.iter().take(PAGE - fields.len()) {
            fields.push(json!({
                "type_token": t.token, "field_token": f.token, "type_index": f.type_index
            }));
        }
        if methods.len() == PAGE && fields.len() == PAGE {
            break;
        }
    }
    let registrations = report.assembly.as_ref().map(|a| {
        let code = &a.code_registration_candidates;
        let metadata = &a.metadata_registration_candidates;
        json!({
            "module_id": assembly, "module_sha256": a.assembly_sha256,
            "code": &code[..code.len().min(PAGE)], "code_count": code.len(),
            "metadata": &metadata[..metadata.len().min(PAGE)], "metadata_count": metadata.len(),
            "truncated": code.len()>PAGE || metadata.len()>PAGE
        })
    });
    json!({
        "counts": report.counts, "methods": methods, "fields": fields,
        "methods_truncated": report.counts.methods>PAGE,
        "fields_truncated": report.counts.fields>PAGE,
        "registrations": registrations, "verified": false
    })
}

/// Redacted, module-relative Unreal clues for a readable disk index.
#[must_use]
pub fn unreal_clues(index: &ModuleIndex) -> Value {
    let ue = unreal::scan_unreal_harvest(&index.harvest);
    let mut candidates = Vec::new();
    for c in ue.candidates.iter().take(PAGE) {
        candidates.push(json!({
            "kind": c.kind.as_str(), "global_rva": c.global_rva,
            "referencing_function": c.referencing_function,
            "hits": c.evidence_hits, "verified": false
        }));
    }
    json!({
        "counts": ue.counts, "candidates": candidates,
        "candidate_count": ue.candidates.len(), "truncated": ue.candidates.len()>PAGE
    })
}

impl Native {
    fn decode(bytes: Vec<u8>) -> Result<(Self, Value), &'static str> {
        let image = PeImage::from_file_bytes(&bytes).map_err(|_| "invalid_or_unsupported_pe")?;
        if image.sections().len() > 96
            || image.runtime_function_count() > bytes.len() / 12
            || image
                .sections()
                .iter()
                .map(|s| u64::from(s.raw_size))
                .sum::<u64>()
                > bytes.len() as u64
        {
            return Err("invalid_or_unsupported_pe");
        }
        let code = code_on_disk(&image);
        if code.sections.iter().any(|s| s.opaque) {
            return Err("opaque");
        }
        if !code.readable_on_disk {
            return Err("insufficient_disk_code");
        }
        let index = ModuleIndex::decode(&bytes).map_err(|_| "invalid_or_unsupported_pe")?;
        let catalog = &index.harvest.catalog;
        let api = build_api_anchors(catalog, &index.harvest.call_graph(), &Default::default());
        let details = json!({
            "functions": index.functions.len(), "classes": catalog.classes.len(),
            "api": api.counts, "unreal": unreal_clues(&index)
        });
        Ok((
            Self {
                bytes,
                index,
                api,
                graph: Default::default(),
                inspection: Default::default(),
            },
            details,
        ))
    }

    fn inspect(&self, rva: u32) -> Option<Value> {
        let function = self.index.functions.get(&Rva(rva))?;
        let graph = self.graph.get_or_init(|| CompanionGraph::new(&self.index));
        let inspection = self
            .inspection
            .get_or_init(|| InspectionIndex::new(&self.index));
        let callers = graph.callers(rva).take(PAGE).collect::<Vec<_>>();
        let callees = graph.callees(rva).take(PAGE).collect::<Vec<_>>();
        let globals = graph.globals(rva).take(PAGE).collect::<Vec<_>>();
        let api = self
            .api
            .anchors
            .iter()
            .filter(|a| a.rva.0 == rva)
            .take(PAGE)
            .map(|a| json!({"category":a.category.as_str(),"hops":a.min_hops,"path":a.path_to_api}))
            .collect::<Vec<_>>();
        let image = PeImage::from_file_bytes(&self.bytes).ok()?;
        let fields = cfg::from_image(&image, Rva(rva)).ok().map(|g| {
            let report = flow::analyze(
                &g,
                [Some(0), Some(1), Some(2), Some(3)],
                flow::Limits::default(),
            );
            let sites = report
                .sites
                .iter()
                .filter_map(|s| {
                    let f = s.field.as_ref()?;
                    Some(json!({
                        "site": s.site, "kind": s.kind, "width": s.width,
                        "argument": f.owner, "path": f.path, "offset": f.offset
                    }))
                })
                .take(PAGE)
                .collect::<Vec<_>>();
            json!({"issues":report.issues,"candidates":sites})
        });
        Some(
            json!({"structural_context":inspection.context(&self.index,rva,globals.iter().copied()),"rva":rva,"origins":function.origins,"uncertain":function.uncertain(),"callers":callers,"callees":callees,"globals":globals,"api":api,"fields":fields,"verified":false}),
        )
    }

    fn inspect_local(&self, rva: u32) -> Option<Value> {
        let mut base = self.inspect(rva)?;
        let strings: Vec<&str> = self
            .index
            .harvest
            .catalog
            .strings
            .iter()
            .filter(|s| s.uses.iter().any(|u| u.function == Some(Rva(rva))))
            .map(|s| s.text.as_str())
            .take(24)
            .collect();
        let mut vtable_slots = Vec::new();
        for class in &self.index.harvest.catalog.classes {
            for vt in &class.vtables {
                for (slot, &target) in vt.slots.iter().enumerate() {
                    if target == Rva(rva) {
                        vtable_slots.push(json!({
                            "class": class.name,
                            "vtable_rva": format!("0x{:X}", vt.rva.0),
                            "offset": vt.offset,
                            "slot": slot,
                        }));
                        if vtable_slots.len() >= 16 {
                            break;
                        }
                    }
                }
                if vtable_slots.len() >= 16 {
                    break;
                }
            }
            if vtable_slots.len() >= 16 {
                break;
            }
        }
        let mut registry_names = Vec::new();
        for entry in self
            .index
            .harvest
            .catalog
            .registries
            .iter()
            .flat_map(|reg| &reg.entries)
        {
            if entry.target == Rva(rva) {
                if let EntryName::Text(name) = &entry.name {
                    registry_names.push(name.as_str());
                    if registry_names.len() >= 16 {
                        break;
                    }
                }
            }
        }
        base["strings"] = json!(strings);
        base["vtable_slots"] = json!(vtable_slots);
        base["registry_names"] = json!(registry_names);
        Some(base)
    }
}

/// Immutable private indexes. Public responses never serialize a catalog or query.
#[derive(Clone)]
pub struct ModuleReport {
    rows: Arc<Vec<Row>>,
    skipped: usize,
    directory_limited: bool,
    missing_metadata: bool,
}
impl ModuleReport {
    /// Check a pinned identity before interpreting any module-relative address.
    #[must_use]
    pub fn matches_digest(&self, id: &str, sha: &str) -> bool {
        self.rows
            .iter()
            .any(|row| row.id == id && row.status == "indexed" && row.sha.as_deref() == Some(sha))
    }
    // Sidecar RVAs are never main-image citations, even when their numeric values coincide.
    pub(super) fn add_focus(&self, report: &mut Value) {
        if report["blocked"] == true || report["status"] == "held" {
            report["companion_outcome"] = json!("abstain");
            report["companion_tied"] = json!(false);
            report["companion_clues"] = json!([]);
            report["companion_next_step"] = report["next_step"].clone();
            return;
        }
        let goal_id = report["goal_id"].as_str().unwrap_or_default();
        let mut clues = Vec::new();
        for row in self.rows.iter().filter(|row| row.status == "indexed") {
            let (Some(native), Some(sha)) = (&row.native, &row.sha) else {
                continue;
            };
            for mut clue in companion_focus(
                &native.index,
                native
                    .graph
                    .get_or_init(|| CompanionGraph::new(&native.index)),
                goal_id,
            ) {
                clue["module_id"] = json!(row.id);
                clue["module_sha256"] = json!(sha);
                clue["inspect"] = json!({"tool":"game_module","args":{"module_id":row.id,"module_sha256":sha,"rva":clue["rva"]}});
                clues.push(clue);
            }
        }
        clues.sort_by_key(|clue| std::cmp::Reverse(clue["score"].as_u64()));
        clues.truncate(6);
        let tied = clues.len() > 1 && clues[0]["score"] == clues[1]["score"];
        report["companion_tied"] = json!(tied);
        report["companion_outcome"] = json!(if clues.is_empty() || tied {
            "abstain"
        } else {
            "inspect"
        });
        report["companion_next_step"] = json!(if clues.is_empty() {
            "No distinguishing evidence in indexed native companions."
        } else if tied {
            "Equal support. Compare callers using game_module for each tied function. Never transfer companion RVAs to main goals."
        } else {
            "Inspect the companion with game_module and compare callers against a negative control. Never transfer companion RVAs to main goals."
        });
        report["companion_clues"] = Value::Array(clues);
    }
    /// Redacted modules, coverage status, skipped count and bounded evidence samples.
    #[must_use]
    pub fn summary(&self) -> Value {
        let modules = self
            .rows
            .iter()
            .map(|r| {
                json!({
                    "module_id": r.id, "role": r.role, "sha256": r.sha,
                    "status": r.status, "details": r.details
                })
            })
            .collect::<Vec<_>>();
        json!({"modules":modules,"directory_entry_limit_exceeded":self.directory_limited,"skipped":self.skipped,"missing_il2cpp_metadata":self.missing_metadata,"sample_limit":PAGE})
    }

    /// Search by role, origin, API category or exact decimal/0x RVA. Empty lists
    /// API anchors first, then other functions. Unknown/non-native IDs return None.
    #[must_use]
    pub fn search(&self, module_id: &str, query: &str, limit: usize) -> Option<Value> {
        if query.len() > 256 {
            return None;
        }
        let row = self.rows.iter().find(|r| r.id == module_id)?;
        let native = row.native.as_ref()?;
        let query = query.trim();
        let key = query.to_ascii_lowercase();
        let all = key.is_empty() || row.role.contains(&key);
        let limit = limit.min(PAGE);
        let mut hits = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        let mut add = |rva: Rva, category: Option<&str>| {
            if let Some(f) = native.index.functions.get(&rva) {
                if seen.insert(rva) {
                    hits.push(json!({"rva":rva.0,"origins":f.origins,"uncertain":f.uncertain(),"api":category}));
                }
            }
            hits.len() > limit
        };
        let api = native
            .api
            .anchors
            .iter()
            .filter(|a| all || a.category.as_str().contains(&key))
            .map(|a| (a.rva, Some(a.category.as_str())));
        let exact = key
            .strip_prefix("0x")
            .map_or_else(
                || key.parse::<u32>(),
                |digits| u32::from_str_radix(digits, 16),
            )
            .ok()
            .map(Rva);
        let mut origin_matches = BTreeMap::new();
        let functions = native
            .index
            .functions
            .iter()
            .filter(|(rva, f)| {
                all || exact == Some(**rva)
                    || f.origins.iter().any(|o| {
                        *origin_matches.entry(*o).or_insert_with(|| {
                            serde_json::to_value(o)
                                .ok()
                                .and_then(|v| v.as_str().map(|name| name.contains(&key)))
                                .unwrap_or(false)
                        })
                    })
            })
            .map(|(&rva, _)| (rva, None));
        let more = api
            .chain(functions)
            .any(|(rva, category)| add(rva, category));
        hits.truncate(limit);
        Some(json!({"module_id":module_id,"module_sha256":row.sha,"hits":hits,"truncated":more}))
    }

    /// Return module-local graph, origin, API and argument field hypotheses.
    /// None for an unknown module/function or a module without a native index.
    #[must_use]
    pub fn inspect(&self, module_id: &str, rva: u32) -> Option<Value> {
        let row = self.rows.iter().find(|r| r.id == module_id)?;
        let mut result = row.native.as_ref()?.inspect(rva)?;
        result["module_id"] = json!(module_id);
        result["module_sha256"] = json!(row.sha);
        Some(result)
    }

    /// Local-context search of a companion native module: matches registry names,
    /// RTTI class names, referenced strings, API categories, origins, and exact RVAs.
    /// Keep outputs private; never call in redacted mode.
    #[must_use]
    pub fn search_local(&self, module_id: &str, query: &str, limit: usize) -> Option<Value> {
        if query.len() > 256 {
            return None;
        }
        let query = query.trim();
        if query.is_empty() {
            return self.search(module_id, query, limit);
        }
        let row = self.rows.iter().find(|r| r.id == module_id)?;
        let native = row.native.as_ref()?;
        let key = query.to_ascii_lowercase();
        let limit = limit.min(PAGE);
        let mut hits = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        let mut truncated = false;
        let mut push_hit = |rva: Rva, extra: (&str, Value)| -> bool {
            let Some(f) = native.index.functions.get(&rva) else {
                return false;
            };
            if !seen.insert(rva) {
                return false;
            }
            if hits.len() >= limit {
                return true;
            }
            let mut item = json!({
                "rva": rva.0,
                "origins": f.origins,
                "uncertain": f.uncertain(),
            });
            item[extra.0] = extra.1;
            hits.push(item);
            false
        };
        let catalog = &native.index.harvest.catalog;
        'registries: for entry in catalog.registries.iter().flat_map(|reg| &reg.entries) {
            if let EntryName::Text(name) = &entry.name {
                if name.to_ascii_lowercase().contains(&key)
                    && push_hit(entry.target, ("registry", json!(name)))
                {
                    truncated = true;
                    break 'registries;
                }
            }
        }
        if !truncated {
            'classes: for class in &catalog.classes {
                if !class.name.to_ascii_lowercase().contains(&key) {
                    continue;
                }
                for vt in &class.vtables {
                    for (slot, &target) in vt.slots.iter().enumerate() {
                        if push_hit(
                            target,
                            ("class_slot", json!({"class": class.name, "slot": slot})),
                        ) {
                            truncated = true;
                            break 'classes;
                        }
                    }
                }
            }
        }
        if !truncated {
            'strings: for s in &catalog.strings {
                if !s.text.to_ascii_lowercase().contains(&key) {
                    continue;
                }
                let preview: String = s.text.chars().take(120).collect();
                for owner in s.uses.iter().filter_map(|u| u.function) {
                    if push_hit(owner, ("string", json!(preview))) {
                        truncated = true;
                        break 'strings;
                    }
                }
            }
        }
        if !truncated {
            if let Some(structural) = self.search(module_id, query, PAGE) {
                if let Some(items) = structural["hits"].as_array() {
                    for item in items {
                        if let Some(rva) = item["rva"].as_u64().and_then(|v| u32::try_from(v).ok())
                        {
                            if seen.insert(Rva(rva)) {
                                if hits.len() >= limit {
                                    truncated = true;
                                    break;
                                }
                                hits.push(item.clone());
                            }
                        }
                    }
                }
                if structural["truncated"] == true {
                    truncated = true;
                }
            }
        }
        Some(json!({
            "module_id": module_id,
            "module_sha256": row.sha,
            "hits": hits,
            "truncated": truncated,
        }))
    }

    /// Local-context inspection of a companion native function, adding referenced strings,
    /// RTTI vtable slots, and registry names. Keep outputs private; never call in redacted mode.
    #[must_use]
    pub fn inspect_local(&self, module_id: &str, rva: u32) -> Option<Value> {
        let row = self.rows.iter().find(|r| r.id == module_id)?;
        let mut result = row.native.as_ref()?.inspect_local(rva)?;
        result["module_id"] = json!(module_id);
        result["module_sha256"] = json!(row.sha);
        Some(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sledgehammer_scan::testing::call_graph_game;
    fn root() -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        fs::write(d.path().join("Private.exe"), b"app").unwrap();
        d
    }
    fn discover(d: &tempfile::TempDir) -> ModuleSet {
        ModuleSet::discover(d.path(), Path::new("Private.exe"), &file_sha256(b"app")).unwrap()
    }
    #[test]
    fn directory_limit_discards_partial_selection() {
        let d = root();
        let bounded = || {
            ModuleSet::discover_bounded(d.path(), Path::new("Private.exe"), &file_sha256(b"app"), 1)
                .unwrap()
        };
        let first = bounded();
        fs::write(d.path().join("game.dll"), b"bad").unwrap();
        let limited = bounded();
        assert!(!first.is_current());
        assert!(limited.is_current());
        let summary = limited.analyze().unwrap().summary();
        assert_eq!(summary["directory_entry_limit_exceeded"], true);
        assert_eq!(summary["modules"], json!([]));
        fs::remove_file(d.path().join("game.dll")).unwrap();
        assert!(!limited.is_current());
    }
    #[test]
    fn isolated_rvas_and_public_search() {
        let d = root();
        let game = call_graph_game();
        let index = ModuleIndex::decode(&game.file).unwrap();
        assert!(!index.search("NATIVE_0").is_empty());
        let clues = unreal_clues(&index);
        assert!(clues["counts"].is_object());
        assert!(!clues.to_string().contains("game::Actor"));
        fs::write(d.path().join("gameA.dll"), &game.file).unwrap();
        let mut second = game.file;
        second.push(1);
        fs::write(d.path().join("gameB.dll"), second).unwrap();
        fs::write(d.path().join("gameC.dll"), b"bad").unwrap();
        let report = discover(&d).analyze().unwrap();
        let rva = game.f[8];
        let a = report.inspect("m01", rva).unwrap();
        let b = report.inspect("m02", rva).unwrap();
        assert_ne!(a["module_sha256"], b["module_sha256"]);
        assert!(report.inspect("m03", rva).is_none());
        assert_eq!(
            report.search("m01", "NATIVE_0", PAGE).unwrap()["hits"],
            json!([])
        );
        assert_eq!(
            report.search("m01", &format!("0x{rva:x}"), PAGE).unwrap()["hits"][0]["rva"],
            rva
        );
        assert_eq!(report.summary()["modules"][0]["details"]["unreal"], clues);
    }
    #[test]
    fn companion_focus_stays_with_its_index() {
        use sledgehammer_discover::catalog::{CatalogString, StringUse};
        let d = root();
        let game = call_graph_game();
        fs::write(d.path().join("gamePrivate.dll"), &game.file).unwrap();
        let mut modules = discover(&d).analyze().unwrap();
        let rva = game.f[8];
        let mut report = json!({"goal_id":"core.save_load","outcome":"abstain","clues":[]});
        modules.add_focus(&mut report);
        assert_eq!(report["companion_outcome"], "abstain");
        let row = &mut Arc::get_mut(&mut modules.rows).unwrap()[0];
        let index = &mut row.native.as_mut().unwrap().index;
        index.harvest.catalog.strings.push(CatalogString {
            text: "private/slot.sav".into(),
            wide: false,
            rva: Rva(0x9900),
            uses: vec![StringUse {
                insn: Rva(rva),
                function: Some(Rva(rva)),
            }],
        });
        modules.add_focus(&mut report);
        let hit = &report["companion_clues"][0];
        assert_eq!(
            hit["inspect"]["args"],
            json!({"module_id":"m01","module_sha256":hit["module_sha256"],"rva":rva})
        );
        assert_eq!(report["outcome"], "abstain");
        assert_eq!(report["clues"], json!([]));
        assert!(hit.get("source_ref").is_none());
        assert!(!report.to_string().to_lowercase().contains("private"));
        let inspected = modules.inspect("m01", rva).unwrap();
        assert_eq!(inspected["module_sha256"], hit["module_sha256"]);
        assert_eq!(
            inspected["structural_context"]["file_categories"],
            json!(["save"])
        );
        report["blocked"] = json!(true);
        modules.add_focus(&mut report);
        assert_eq!(report["companion_clues"], json!([]));
        report["blocked"] = json!(false);
        Arc::get_mut(&mut modules.rows).unwrap()[0].status = "opaque";
        modules.add_focus(&mut report);
        assert_eq!(report["companion_clues"], json!([]));
    }
    #[test]
    fn role_changes_are_part_of_the_project_key() {
        let d = root();
        let build = file_sha256(b"app");
        let snapshot = |name: &str| ModuleSet::discover(d.path(), Path::new(name), &build).unwrap();
        for name in ["Alpha.exe", "Beta.exe"] {
            fs::write(d.path().join(name), b"app").unwrap();
            assert_eq!(snapshot(name).digest(), build);
        }
        fs::write(d.path().join("Alpha.dll"), b"same").unwrap();
        assert_ne!(
            snapshot("Alpha.exe").digest(),
            snapshot("Beta.exe").digest()
        );
    }
    #[test]
    fn identity_and_freshness() {
        let d = root();
        let first = discover(&d);
        assert_eq!(first.digest(), file_sha256(b"app"));
        let p = d.path().join("GameAssembly.dll");
        fs::write(&p, b"aa").unwrap();
        assert!(!first.is_current());
        let a = discover(&d);
        fs::write(&p, b"bb").unwrap();
        assert!(!a.is_current());
        assert!(a.analyze().is_err());
        let b = discover(&d);
        assert_ne!(a.digest(), b.digest());
        assert_eq!(
            b.analyze().unwrap().summary()["modules"][0]["status"],
            "invalid_or_unsupported_pe"
        );
        fs::remove_file(p).unwrap();
        assert!(!b.is_current());
        assert!(first.is_current());
    }
    #[test]
    fn bounded_roles_and_redaction() {
        let d = root();
        for i in 0..12 {
            fs::write(d.path().join(format!("Secret{i}.dll")), b"invalid").unwrap();
        }
        fs::write(d.path().join("steam_api64.dll"), b"ignored").unwrap();
        let file = fs::File::create(d.path().join("UnityPlayer.dll")).unwrap();
        file.set_len(FILE_LIMIT + 1).unwrap();
        let summary = discover(&d).analyze().unwrap().summary();
        assert_eq!(summary["skipped"], 5);
        assert_eq!(summary["modules"][0]["status"], "oversize");
        assert!(!summary.to_string().contains("Secret"));
    }
    #[test]
    fn native_evidence_is_scoped() {
        let d = root();
        let game = call_graph_game();
        fs::write(d.path().join("PrivateLogic.dll"), &game.file).unwrap();
        let report = discover(&d).analyze().unwrap();
        let hit = report.inspect("m01", game.f[8]).unwrap();
        assert_eq!(hit["module_sha256"], file_sha256(&game.file));
        assert_eq!(hit["callers"][0], game.f[9]);
        assert_eq!(hit["callees"][0], game.f[0]);
        assert!(report.inspect("main", game.f[8]).is_none());
        assert_eq!(
            report.search("m01", "", 1).unwrap()["hits"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert!(!report.search("m01", "unwind", PAGE).unwrap()["hits"]
            .as_array()
            .unwrap()
            .is_empty());
        for value in [
            report.summary(),
            hit,
            report.search("m01", "Private", PAGE).unwrap(),
        ] {
            let text = value.to_string();
            assert!(!text.contains("Private") && !text.contains("game::Actor"));
        }
    }
    #[test]
    fn metadata_is_paired_only_with_matching_data_folder() {
        let d = root();
        let unrelated = d.path().join("Other_Data/il2cpp_data/Metadata");
        fs::create_dir_all(&unrelated).unwrap();
        fs::write(unrelated.join("global-metadata.dat"), b"invalid").unwrap();
        assert_eq!(discover(&d).digest(), file_sha256(b"app"));
        let meta = d.path().join("Private_Data/il2cpp_data/Metadata");
        fs::create_dir_all(&meta).unwrap();
        let path = meta.join("global-metadata.dat");
        fs::write(&path, b"invalid").unwrap();
        let bad = discover(&d);
        assert_eq!(
            bad.analyze().unwrap().summary()["modules"][0]["status"],
            "invalid_or_unsupported_metadata"
        );
        let mut b = vec![0u8; 256];
        b[..4].copy_from_slice(&il2cpp::IL2CPP_METADATA_MAGIC.to_le_bytes());
        b[4] = 24;
        let mut section = |at: usize, data: &[u8]| {
            let start = u32::try_from(b.len()).unwrap();
            b[at..at + 4].copy_from_slice(&start.to_le_bytes());
            b[at + 4..at + 8].copy_from_slice(&u32::try_from(data.len()).unwrap().to_le_bytes());
            b.extend_from_slice(data);
        };
        section(24, b"\0Private\0");
        section(40, &[]);
        let mut method = [0; 56];
        method[0] = 1;
        method[44] = 1;
        method[47] = 6;
        section(48, &method);
        section(96, &[1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 4]);
        let mut ty = [0; 104];
        ty[0] = 1;
        ty[80] = 1;
        ty[84] = 1;
        ty[100] = 1;
        ty[103] = 2;
        section(160, &ty);
        let mut image = [0; 40];
        image[0] = 1;
        image[12] = 1;
        image[28] = 1;
        image[31] = 35;
        section(176, &image);
        fs::write(path, b).unwrap();
        assert!(!bad.is_current());
        fs::write(d.path().join("GameAssembly.dll"), call_graph_game().file).unwrap();
        let result = discover(&d).analyze().unwrap().summary();
        let data = &result["modules"][0]["details"];
        assert_eq!(data["fields"][0]["field_token"], 0x04000001, "{result}");
        assert_eq!(data["methods"][0]["method_token"], 0x06000001);
        assert_eq!(data["registrations"]["module_id"], "m02");
        assert!(!result.to_string().contains("Private"));
    }
    #[test]
    fn linked_ancestor_is_never_followed() {
        let d = root();
        let other = root();
        let link = d.path().join("Private_Data");
        #[cfg(windows)]
        if std::os::windows::fs::symlink_dir(other.path(), link).is_err() {
            return;
        }
        #[cfg(unix)]
        std::os::unix::fs::symlink(other.path(), link).unwrap();
        let report = discover(&d).analyze().unwrap().summary();
        assert_eq!(report["modules"][0]["status"], "linked");
    }
    #[test]
    fn local_search_and_inspect_expose_names_while_redacted_stays_clean() {
        let d = root();
        let game = call_graph_game();
        fs::write(d.path().join("gameLogic.dll"), &game.file).unwrap();
        let report = discover(&d).analyze().unwrap();
        // Redacted search refuses text queries against registries/classes/strings.
        assert_eq!(
            report.search("m01", "NATIVE_0", PAGE).unwrap()["hits"],
            json!([])
        );
        // Local-context search finds registry, RTTI class, and string hits.
        let reg_hits = report.search_local("m01", "NATIVE_0", PAGE).unwrap();
        let first = &reg_hits["hits"][0];
        assert_eq!(first["registry"], "NATIVE_0", "{reg_hits}");
        let rva = u32::try_from(first["rva"].as_u64().unwrap()).unwrap();
        let class_hits = report.search_local("m01", "Actor", PAGE).unwrap();
        assert!(
            class_hits["hits"]
                .as_array()
                .unwrap()
                .iter()
                .any(|h| h.get("class_slot").is_some()),
            "{class_hits}"
        );
        let str_hits = report.search_local("m01", "spawn failed", PAGE).unwrap();
        assert!(
            str_hits["hits"]
                .as_array()
                .unwrap()
                .iter()
                .any(|h| h.get("string").is_some()),
            "{str_hits}"
        );
        // Redacted inspect omits strings/vtable_slots/registry_names; local inspect includes them.
        let redacted = report.inspect("m01", rva).unwrap();
        assert!(redacted.get("strings").is_none());
        assert!(redacted.get("vtable_slots").is_none());
        assert!(redacted.get("registry_names").is_none());
        let local = report.inspect_local("m01", rva).unwrap();
        assert!(local["registry_names"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n == "NATIVE_0"));
        assert!(local["strings"].is_array());
        assert!(local["vtable_slots"].is_array());
    }
}
