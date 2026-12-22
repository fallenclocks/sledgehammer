//! Shared offline discovery workflow. Opening a saved report never runs this code.
use crate::{
    explorer::Report,
    naming::file_sha256,
    project::{IndexOptions, RunSummary},
    recordings::Summary,
    struct_diff::StructDiffReport,
};
use serde_json::json;
use sledgehammer_scan::PeImage;
use std::path::{Path, PathBuf};

/// Stable identity for a guided run, with optional expected input digests.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Framework {
    /// Framework manifest ID.
    pub framework_id: String,
    /// Selected profile ID within the framework.
    pub profile_id: String,
    /// Expected engine pack and directions digests, in that order.
    /// The actual digests are published separately in inputs_sha256.
    #[serde(skip)]
    pub pins: Option<[String; 2]>,
}

impl Framework {
    /// Reject paths, display labels, reserved names and malformed digests.
    ///
    /// # Errors
    /// The framework identity or expected input digests are invalid.
    pub fn validate(&self) -> Result<(), String> {
        for id in [&self.framework_id, &self.profile_id] {
            if id.is_empty()
                || id.len() > 64
                || id == "custom"
                || !id.as_bytes()[0].is_ascii_alphanumeric()
                || !id.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_')
                })
            {
                return Err("Invalid framework or profile ID.".into());
            }
        }
        if self
            .pins
            .as_ref()
            .is_some_and(|pins| pins.iter().any(|s| !sledgehammer_scan::is_valid_sha256(s)))
        {
            return Err("Invalid framework input digests.".into());
        }
        Ok(())
    }
}

/// Owned paths for one explicit disk run.
#[derive(Debug, Clone, Default)]
pub struct Options {
    /// Optional provenance for a guided project.
    pub framework: Option<Framework>,
    /// Installation to inspect.
    pub root: PathBuf,
    /// Separate private project directory.
    pub out: PathBuf,
    /// Selected executable, observations and resource limits.
    pub index: IndexOptions,
    /// Permit reuse of an existing project or checkpoints.
    pub resume: bool,
    /// Record the deferred local-model capability without opening a model.
    pub local_model: bool,
    /// Optional engine pack to validate, fingerprint, and execute disk recipes from.
    pub engine_pack: Option<PathBuf>,
    /// Optional engine-pack title ID override for hazard checks (defaults to EXE filename match).
    pub title: Option<String>,
    /// Optional recording directions to validate and fingerprint without executing.
    pub directions: Option<PathBuf>,
    /// Optional build-verified live descriptor registries (`sledgehammer.live-registries/1`)
    /// captured during a single-boot harvest (subject to engine-pack hazard gating).
    pub live_registries: Option<PathBuf>,
    /// Optional local directory of open-source middleware reference pairs
    /// (`*.names.json` + matching reference `.dll`/`.exe`) for upfront library subtraction.
    pub library_refs: Option<PathBuf>,
    /// Recording directory for a fresh import.
    pub recordings: Option<PathBuf>,
    /// Paired pilot results.
    pub pilot_results: Option<PathBuf>,
    /// Frozen comparison plan.
    pub comparison: Option<PathBuf>,
    /// Training-only differential plan.
    pub differential: Option<PathBuf>,
    /// Explicit local investigator configuration.
    pub investigator: Option<PathBuf>,
    /// Exact binding selection.
    pub selection: Option<PathBuf>,
    /// Independent decisions for that selection.
    pub review: Option<PathBuf>,
    /// Optional name book for review.
    pub names: Option<PathBuf>,
    /// Baseline project for a structure diff.
    pub baseline: Option<PathBuf>,
    /// Override the baseline structure.
    pub baseline_structure: Option<PathBuf>,
    /// Override the current structure.
    pub structure: Option<PathBuf>,
}

/// Workflow boundaries. Some steps may have no requested inputs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    /// Verify and index disk sources.
    Indexing,
    /// Import explicitly supplied recordings.
    Import,
    /// Prepare comparisons, structure differences and reviews.
    ComparisonReview,
    /// Generate pages, evaluate report evidence and activate the snapshot.
    Publishing,
    /// The report pointer was atomically replaced.
    Done,
}
impl Stage {
    /// Stable display label.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Indexing => "indexing",
            Self::Import => "import",
            Self::ComparisonReview => "comparison/review",
            Self::Publishing => "publishing",
            Self::Done => "done",
        }
    }
}

/// Results of a published attempt, including partial successes.
pub struct Outcome {
    /// Final status, active revision and index counters.
    pub run: RunSummary,
    /// Disk-only partial status before optional stages.
    pub disk_partial: bool,
    /// Stable entry and immutable snapshot locations.
    pub report: Report,
    /// Explicit import result, including recoverable errors.
    pub recordings: Option<Result<Summary, String>>,
    /// Optional build comparison.
    pub struct_diff: Option<StructDiffReport>,
}

/// Run the same offline pipeline as the discovery CLI. Progress is synchronous.
/// # Errors
/// Invalid inputs, lock contention, cancellation or failed verification/publication.
/// Completed checkpoints remain available to a subsequent explicit resume.
pub fn run(
    request: &Options,
    stopped: impl Fn() -> bool,
    mut progress: impl FnMut(Stage),
) -> Result<Outcome, String> {
    let root = request.root.as_path();
    let out = request.out.as_path();
    let options = &request.index;
    let recordings = request.recordings.as_deref();
    let pilot_results = request.pilot_results.as_deref();
    let comparison = request.comparison.as_deref();
    let differential = request.differential.as_deref();
    let investigator = request.investigator.as_deref();
    let selection = request.selection.as_deref();
    let review = request.review.as_deref();
    let names = request.names.as_deref();
    let baseline = request.baseline.as_deref();
    let baseline_structure_path = request.baseline_structure.as_deref();
    let structure_path = request.structure.as_deref();
    use crate::explorer::{publish_locked, Inputs, StaticEnrichment};
    use crate::struct_diff::{diff_builds, load_project_snapshot, DiffOptions};
    use crate::structure_v2::{StructureBatch, MAX_BATCH_BYTES};
    if (pilot_results.is_some()
        || differential.is_some()
        || comparison.is_some()
        || investigator.is_some())
        && recordings.is_none()
    {
        return Err(
            "--pilot-results, --differential, --comparison and --investigator require --recordings"
                .into(),
        );
    }
    let mut pins = serde_json::Map::new();
    fn input(
        pins: &mut serde_json::Map<String, serde_json::Value>,
        key: &str,
        path: &Path,
        limit: u64,
    ) -> Result<Vec<u8>, String> {
        let bytes = read_private_input_with_limit(path, limit)?;
        pins.insert(key.to_owned(), json!(file_sha256(&bytes)));
        Ok(bytes)
    }
    const CAP: u64 = 16 << 20;
    let pack = request
        .engine_pack
        .as_deref()
        .map(|path| crate::engine_pack::Pack::parse(&input(&mut pins, "engine_pack", path, CAP)?))
        .transpose()?;
    if request.title.is_some() && pack.is_none() {
        return Err("--title requires --engine-pack <pack.json>".into());
    }
    let directions = request
        .directions
        .as_deref()
        .map(|path| {
            crate::run_directions::Directions::parse(&input(&mut pins, "directions", path, CAP)?)
        })
        .transpose()?;
    if let Some(framework) = &request.framework {
        framework.validate()?;
        for (index, key) in ["engine_pack", "directions"].into_iter().enumerate() {
            if pins.get(key).and_then(serde_json::Value::as_str)
                != framework.pins.as_ref().map(|pair| pair[index].as_str())
            {
                return Err(
                    "Framework inputs changed. Reopen the selected profile before running.".into(),
                );
            }
        }
    }
    // Full installations retain independently optional provenance pins.
    if let Some(directions) = directions.filter(|_| options.exe_only) {
        if let Some(ref pack) = pack {
            directions.check_pack(pack)?;
        }
        let selected = options.exe.as_deref().ok_or("--exe-only requires --exe")?;
        if !selected
            .file_name()
            .is_some_and(|name| name.eq_ignore_ascii_case(&directions.game.exe))
        {
            return Err("selected executable disagrees with directions game.exe".into());
        }
    }
    let pilot_results = pilot_results
        .map(|p| input(&mut pins, "pilot_results", p, CAP))
        .transpose()?;
    let differential = differential
        .map(|p| input(&mut pins, "differential", p, CAP))
        .transpose()?;
    let comparison = comparison
        .map(|p| input(&mut pins, "comparison", p, CAP))
        .transpose()?;
    let investigator = investigator
        .map(|p| input(&mut pins, "investigator", p, CAP))
        .transpose()?
        .map(|v| {
            serde_json::from_slice::<crate::worker::Config>(&v)
                .map_err(|e| format!("invalid investigator config: {e}"))
        })
        .transpose()?;
    if selection.is_some() != review.is_some() || names.is_some() && review.is_none() {
        return Err("supply --selection and --review together, optionally with --names".into());
    }
    if baseline_structure_path.is_some() && baseline.is_none() {
        return Err("--baseline-structure requires --baseline <baseline_project>".into());
    }
    let baseline_snapshot = baseline.map(load_project_snapshot).transpose()?;
    let baseline_structure_override = baseline_structure_path
        .map(|p| {
            let bytes = input(&mut pins, "baseline_structure", p, MAX_BATCH_BYTES as u64)?;
            let batch = StructureBatch::parse(&bytes)?;
            if let Some(ref snap) = baseline_snapshot {
                batch.validate_build(&snap.build)?;
            }
            Ok::<_, String>(batch)
        })
        .transpose()?;
    let current_structure_override = structure_path
        .map(|p| {
            let bytes = input(&mut pins, "structure", p, MAX_BATCH_BYTES as u64)?;
            StructureBatch::parse(&bytes)
        })
        .transpose()?;
    let parsed_harvest = options
        .harvest
        .as_deref()
        .map(|p| {
            let bytes = input(&mut pins, "harvest", p, crate::project::MAX_HARVEST_BYTES)?;
            let h: crate::live::Harvest = serde_json::from_slice(&bytes)
                .map_err(|e| format!("invalid --harvest JSON: {e}"))?;
            h.check(&h.exe_sha256)?;
            Ok::<_, String>(h)
        })
        .transpose()?;
    let parsed_live_registries = request
        .live_registries
        .as_deref()
        .map(|p| {
            let bytes = input(&mut pins, "live_registries", p, 64 << 20)?;
            let digest = file_sha256(&bytes);
            let report: crate::live_registry::LiveRegistriesReport = serde_json::from_slice(&bytes)
                .map_err(|e| format!("invalid --live-registries JSON: {e}"))?;
            if report.schema != crate::live_registry::LIVE_REGISTRIES_SCHEMA {
                return Err(format!(
                    "unsupported --live-registries schema '{}' (expected '{}')",
                    report.schema,
                    crate::live_registry::LIVE_REGISTRIES_SCHEMA
                ));
            }
            Ok::<_, String>((digest, report))
        })
        .transpose()?;
    let mut hazard_warnings = Vec::new();
    if pack.is_some() || parsed_harvest.is_some() || parsed_live_registries.is_some() {
        let (exe_name, exe_bytes) = read_selected_exe(root, out, options)?;
        let exe_sha = file_sha256(&exe_bytes);
        if let Some(ref h) = parsed_harvest {
            h.check(&exe_sha)
                .map_err(|e| format!("--harvest build mismatch: {e}"))?;
        }
        if let Some((_, ref reg)) = parsed_live_registries {
            reg.validate_for(&exe_sha)
                .map_err(|e| format!("--live-registries build mismatch: {e}"))?;
        }
        if let Some(ref active_pack) = pack {
            let img = PeImage::from_file_bytes(&exe_bytes).map_err(|e| e.to_string())?;
            let needs_disk_catalog = active_pack.recognise.iter().any(|s| {
                matches!(
                    s,
                    crate::engine_pack::pack::Signal::RttiContains { .. }
                        | crate::engine_pack::pack::Signal::ImageString { .. }
                )
            });
            let disk_catalog = if needs_disk_catalog {
                crate::catalog::harvest(&img)
            } else {
                crate::catalog::Catalog {
                    format: crate::catalog::CATALOG_FORMAT,
                    image: crate::catalog::ImageSummary::default(),
                    classes: Vec::new(),
                    strings: Vec::new(),
                    registries: Vec::new(),
                    registration_sites: None,
                    imports: Vec::new(),
                }
            };
            let (_, verdict) = crate::engine_pack::identify::evaluate_hazards(
                &exe_bytes,
                &img,
                &disk_catalog,
                parsed_harvest.as_ref().map(|h| &h.catalog),
                Some(root),
                std::slice::from_ref(active_pack),
                &exe_name,
                request.title.as_deref(),
            )?;
            verdict.check_offline()?;
            if parsed_harvest.is_some() || parsed_live_registries.is_some() {
                verdict.check_live_or_harvest()?;
            }
            hazard_warnings.extend(verdict.firewall_warnings);
            hazard_warnings.extend(verdict.warnings);
        }
    }
    progress(Stage::Indexing);
    if stopped() {
        return Err("index cancelled".into());
    }
    let (mut result, writer) = crate::project::run_locked(
        root,
        out,
        options,
        request.resume,
        false,
        request.local_model,
        &stopped,
    )?;
    progress(Stage::Import);
    if stopped() {
        return Err("recording import stopped".into());
    }
    // Recordings are imported after the disk revision is active, so a bad
    // recording can never block or alter the disk result.
    let start = std::time::Instant::now();
    let mut backup = recordings
        .map(|_| crate::recordings::ImportBackup::capture(out, &writer))
        .transpose()?;
    let imported = recordings.map(|dir| crate::recordings::analyze_locked(out, dir, None, &writer));
    if matches!(imported, Some(Err(_))) {
        if let Some(previous) = backup.take() {
            previous.restore(out, &writer)?;
        }
    }
    let outcome = (|| -> Result<Outcome, String> {
        let import_ms = start.elapsed().as_millis();
        if stopped() {
            return Err("recording import stopped".into());
        }
        progress(Stage::ComparisonReview);
        if stopped() {
            return Err("comparison/review stopped".into());
        }
        let (main_project, main_exe_bytes) = read_project_main_exe(root, out)?;
        let main_img = PeImage::from_file_bytes(&main_exe_bytes).map_err(|e| e.to_string())?;
        if let Some(ref batch) = current_structure_override {
            batch.validate_against_image(&main_exe_bytes, &main_img)?;
        }
        if stopped() {
            return Err("static enrichment stopped".into());
        }
        let reflection = Some(crate::reflection_scan::scan_reflection(
            &main_img,
            &main_project.main_sha256,
        ));
        if stopped() {
            return Err("static enrichment stopped".into());
        }
        let main_index = main_project
            .sources
            .iter()
            .find(|s| {
                s.sha256.as_ref() == Some(&main_project.main_sha256)
                    && s.status == crate::project::Status::Indexed
            })
            .and_then(|s| s.object.as_deref())
            .map(|obj| crate::project::read_object(out, &main_project.main_sha256, obj))
            .transpose()?;
        let disk_coverage = main_index
            .as_ref()
            .map(|idx| crate::explorer::anchor_queue::assess_disk_coverage(&main_img, idx));
        let pack_run = if let Some(ref active_pack) = pack {
            let main_index = main_index
                .as_ref()
                .ok_or("main executable index object missing")?;
            Some(crate::engine_pack::apply::run_pack(
                active_pack,
                &main_exe_bytes,
                &main_img,
                &main_index.harvest.catalog,
            ))
        } else {
            None
        };
        if stopped() {
            return Err("static enrichment stopped".into());
        }
        let library_matches = if let Some(refs_dir) = request.library_refs.as_deref() {
            let lib_report = crate::library_match::subtract_directory(
                refs_dir,
                &main_img,
                &main_project.main_sha256,
                crate::library_match::SubtractOptions::default(),
            )?;
            pins.insert("library_refs".into(), json!(lib_report.inputs_sha256));
            Some(lib_report)
        } else {
            None
        };
        let enrichment = StaticEnrichment {
            reflection,
            pack_run,
            library_matches,
            disk_coverage,
            live_registries: parsed_live_registries,
            hazard_warnings,
        };
        let reviewed = if let (Some(entries), Some(decisions)) = (selection, review) {
            Some(crate::export::export_review(
                out,
                &main_exe_bytes,
                &input(&mut pins, "selection", entries, CAP)?,
                &input(&mut pins, "review", decisions, CAP)?,
                names
                    .map(|p| input(&mut pins, "names", p, CAP))
                    .transpose()?
                    .as_deref(),
            )?)
        } else {
            None
        };
        let struct_diff = if let Some(ref base_snap) = baseline_snapshot {
            let cur_snap = load_project_snapshot(out)?;
            let base_inputs = base_snap.as_inputs(baseline_structure_override.as_ref(), None, None);
            let cur_inputs = cur_snap.as_inputs(
                current_structure_override.as_ref(),
                Some(main_exe_bytes.as_slice()),
                reviewed.as_ref(),
            );
            Some(diff_builds(
                &base_inputs,
                &cur_inputs,
                &DiffOptions::default(),
            )?)
        } else {
            None
        };
        let partial = result.partial
            || match &imported {
                Some(Ok((found, _))) => !found.skipped.is_empty() || !found.has_verified_material(),
                Some(Err(_)) => true,
                None => false,
            }
            || reviewed
                .as_ref()
                .is_some_and(|v| v["rejected"].as_array().is_some_and(|a| !a.is_empty()));
        let disk_partial = result.partial;
        result.partial = partial;
        progress(Stage::Publishing);
        if stopped() {
            return Err("publication stopped".into());
        }
        let mut descriptor = json!({"schema":"sledgehammer.offline-run/1","tool_version":env!("CARGO_PKG_VERSION"),
                "inputs_sha256":pins,"baseline_build":baseline_snapshot.as_ref().map(|b|&b.build),
                "policy":{"exe_only":options.exe_only,"harvest":options.harvest.is_some(),"live_registries":request.live_registries.is_some(),
                    "max_bytes":options.max_bytes,"reserve_bytes":options.reserve_bytes,"workers":options.workers,
                    "resume":request.resume,"local_model_deferred":request.local_model},
                "stages":{"index":true,"harvest":options.harvest.is_some(),"live_registries":request.live_registries.is_some(),
                    "reflection":enrichment.reflection.is_some(),"engine_pack":enrichment.pack_run.is_some(),
                    "library_subtraction":enrichment.library_matches.is_some(),"anchor_queue":true,
                    "import":recordings.is_some(),"comparison":comparison.is_some(),
                    "differential":differential.is_some(),"review":reviewed.is_some(),"baseline":baseline_snapshot.is_some(),
                    "investigator":investigator.is_some(),"pilot":pilot_results.is_some(),"observations":options.observations.is_some(),"publish":true}});
        if let Some(framework) = &request.framework {
            descriptor["framework"] = json!(framework);
        }
        let report = publish_locked(
            out,
            Inputs {
                run: &result,
                recordings: imported.as_ref().map(Result::as_ref),
                pilot_results: pilot_results.as_deref(),
                comparison: comparison.as_deref(),
                differential: differential.as_deref(),
                investigator: investigator.as_ref(),
                import_ms,
                reviewed: reviewed.as_ref(),
                reserve: options.reserve_bytes,
            },
            struct_diff.as_ref(),
            Some(&enrichment),
            &stopped,
            &writer,
            Some(descriptor),
        )?;
        let partial = partial || report.investigation_remaining > 0;
        result.partial = partial;
        // An update replaces the executable, so what a later carry needs is saved now. The
        // run is complete without it.
        if !stopped() {
            if let Err(e) =
                crate::goal_carry::save_baseline(out, &main_img, &main_project.main_sha256)
            {
                eprintln!("Could not save the record for carrying approvals: {e}");
            }
        }
        Ok(Outcome {
            run: result,
            report,
            disk_partial,
            recordings: imported.map(|r| r.map(|(_, summary)| summary)),
            struct_diff,
        })
    })();
    if outcome.is_err() {
        if let Some(previous) = backup.take() {
            previous.restore(out, &writer)?;
        }
    }
    drop(backup);
    drop(writer);
    if outcome.is_ok() {
        progress(Stage::Done);
    }
    outcome
}

/// Read a private input with the default 16 MiB cap.
/// # Errors
/// Rejects links, oversized inputs and I/O failures.
pub fn read_private_input(path: &Path) -> Result<Vec<u8>, String> {
    read_private_input_with_limit(path, 16 * 1024 * 1024)
}

/// Read a bounded private input without following links.
/// # Errors
/// Rejects links, oversized inputs and I/O failures.
pub fn read_private_input_with_limit(path: &Path, limit: u64) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let absolute = std::path::absolute(path).map_err(|e| e.to_string())?;
    let root = absolute.ancestors().last().ok_or("invalid input path")?;
    let relative = absolute.strip_prefix(root).map_err(|e| e.to_string())?;
    let file = crate::inventory::open_file(root, relative)
        .map_err(|e| format!("cannot open input: {e}"))?;
    let mut bytes = Vec::new();
    file.take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 > limit {
        return Err(format!("input exceeds {} MiB", limit / (1024 * 1024)));
    }
    Ok(bytes)
}

fn read_selected_exe(
    root: &Path,
    out: &Path,
    options: &IndexOptions,
) -> Result<(String, Vec<u8>), String> {
    let rel = if options.exe_only {
        let exe = options.exe.as_deref().ok_or("--exe-only requires --exe")?;
        let rel = if exe.is_absolute() {
            let abs_root =
                std::path::absolute(root).map_err(|e| format!("installation root: {e}"))?;
            exe.strip_prefix(abs_root)
                .map_err(|_| "--exe must be inside the installation")?
                .to_path_buf()
        } else {
            exe.to_path_buf()
        };
        if rel.to_str().is_none_or(|s| s.contains(':'))
            || !rel
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
        {
            return Err("--exe-only requires a regular .exe under the installation".into());
        }
        rel
    } else {
        let entries = crate::inventory::scan(root, out)?;
        crate::inventory::select_exe(root, &entries, options.exe.as_deref())?
    };
    let name = rel
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default()
        .to_owned();
    use std::io::Read;
    let file = crate::inventory::open_file(root, &rel).map_err(|e| e.to_string())?;
    let mut bytes = Vec::new();
    file.take(options.max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 > options.max_bytes {
        return Err("--exe exceeds --max-bytes".into());
    }
    Ok((name, bytes))
}

fn read_project_main_exe(
    root: &Path,
    project_dir: &Path,
) -> Result<(crate::project::Project, Vec<u8>), String> {
    let project = crate::project::Project::open(project_dir)?;
    let main = project
        .sources
        .iter()
        .find(|s| {
            s.sha256.as_ref() == Some(&project.main_sha256) && s.kind == crate::inventory::Kind::Exe
        })
        .ok_or("main executable missing")?;
    let mut file =
        crate::inventory::open_file(root, Path::new(&main.locator)).map_err(|e| e.to_string())?;
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(&mut file, &mut bytes).map_err(|e| e.to_string())?;
    if crate::naming::file_sha256(&bytes) != project.main_sha256 {
        return Err("main executable changed after indexing".into());
    }
    Ok((project, bytes))
}
