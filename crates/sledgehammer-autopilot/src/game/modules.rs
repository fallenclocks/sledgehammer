//! Offline companions. Every address is relative to the identified DLL, never the EXE.
//! Only fixed roles, hashes, counts and typed observations cross the public boundary.
mod managed;
use serde_json::{json, Value};
use sledgehammer_discover::{
    api_anchors::{build_api_anchors, ApiAnchorReport},
    cfg,
    engine_pack::identify::code_on_disk,
    flow,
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
        Ok((Self { bytes, index, api }, details))
    }

    fn inspect(&self, rva: u32) -> Option<Value> {
        let function = self.index.functions.get(&Rva(rva))?;
        let graph = &self.index.harvest.graph;
        let callers = graph
            .calls
            .iter()
            .filter_map(|&(a, b)| (b == rva).then_some(a))
            .take(PAGE)
            .collect::<Vec<_>>();
        let callees = graph
            .calls
            .iter()
            .filter_map(|&(a, b)| (a == rva).then_some(b))
            .take(PAGE)
            .collect::<Vec<_>>();
        let globals = graph
            .globals
            .iter()
            .filter_map(|&(a, b)| (a == rva).then_some(b))
            .take(PAGE)
            .collect::<Vec<_>>();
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
            json!({"rva":rva,"origins":function.origins,"uncertain":function.uncertain(),"callers":callers,"callees":callees,"globals":globals,"api":api,"fields":fields,"verified":false}),
        )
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
}
