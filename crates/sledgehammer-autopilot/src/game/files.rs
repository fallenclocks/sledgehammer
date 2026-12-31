//! File-only inventory for a checked game selection. Each source gets its own
//! receipt. A cross-source sum counts records, never independent confirmations.
use super::progress::{Owner, Phase, FOLDER};
use super::ReadyGame;
use crate::rundir::{write_atomic, write_json_atomic};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};
use sledgehammer_discover::{
    frozen_types::FrozenTypes,
    inventory,
    library::{
        join::Known,
        systems::{page, vocabulary::Vocabulary, FileClues, Trust},
    },
    member_lists,
    naming::{file_sha256, reader_sha256},
    program_types,
    project::read_private,
};
use sledgehammer_scan::PeImage;
use std::io::Read;
use std::path::{Path, PathBuf};

// Bump the format when the extraction rules or reported counts change, including
// during development when the package version may stay at 0.0.0.
const READER: &str = concat!("offline-types/4+", env!("CARGO_PKG_VERSION"));

#[derive(Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Counts {
    types: u64,
    named_types: u64,
    fields: u64,
    named_fields: u64,
    functions: u64,
    named_functions: u64,
    choices: u64,
}

impl Counts {
    fn from(report: &FrozenTypes) -> Self {
        let fields = || report.types.iter().flat_map(|t| &t.fields);
        let methods = || report.types.iter().flat_map(|t| &t.functions);
        let named = |name: &str| !name.trim().is_empty() && !name.trim_start().starts_with('#');
        Self {
            types: report.types.len() as u64,
            named_types: report.types.iter().filter(|t| named(&t.name)).count() as u64,
            fields: fields().count() as u64,
            named_fields: fields().filter(|f| named(&f.name)).count() as u64,
            functions: (report.functions.len() + methods().count()) as u64,
            named_functions: (report.functions.iter().filter(|f| named(&f.name)).count()
                + methods().filter(|m| named(&m.name)).count()) as u64,
            choices: report.values.iter().map(|v| v.values.len() as u64).sum(),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SystemCounts {
    suggestions: u64,
    hints: u64,
    inputs: Vec<String>,
    page_sha256: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt<T> {
    producer: String,
    installation: String,
    build: String,
    revision: String,
    source: String,
    artifact: String,
    counts: T,
    receipt_digest: String,
}

impl<T: Serialize> Receipt<T> {
    // Detect a stale or damaged summary without parsing a large type report again.
    // This cache is local and untrusted. It does not confer any verification.
    fn digest(&self) -> Option<String> {
        let bytes = serde_json::to_vec(&(
            &self.producer,
            &self.installation,
            &self.build,
            &self.revision,
            &self.source,
            &self.artifact,
            &self.counts,
        ))
        .ok()?;
        Some(file_sha256(&bytes))
    }
}

fn artifact(folder: &Path, name: &str) -> Option<String> {
    let file = inventory::open_file(folder, Path::new(name)).ok()?;
    reader_sha256(file, 512 << 20).ok()
}

fn reuse<T: Serialize + DeserializeOwned>(
    folder: &Path,
    name: &str,
    game: &ReadyGame,
    build: &str,
) -> Option<Receipt<T>> {
    let raw = read_private(folder, Path::new(&format!("{name}.receipt.json")), 8192).ok()?;
    let saved: Receipt<T> = serde_json::from_slice(&raw).ok()?;
    if saved.producer != READER
        || saved.source != name
        || saved.build != build
        || saved.installation != game.installation_digest()
        || saved.revision != game.revision
        || saved.receipt_digest != saved.digest()?
    {
        return None;
    }
    if artifact(folder, &format!("{name}.json"))? != saved.artifact {
        return None;
    }
    Some(saved)
}

fn image_bytes(root: &Path, relative: &Path, build: &str) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    let file = inventory::open_file(root, relative).map_err(|e| e.to_string())?;
    file.take(crate::recon::MAX_EXE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if file_sha256(&bytes) != build {
        return Err(super::STALE_SESSION.into());
    }
    Ok(bytes)
}

// A cold scan moves the parsed reports straight into the naming pass. A warm
// scan needs only the three small receipts and streaming artifact checks.
struct Sources {
    hashes: Vec<String>,
    reports: Vec<(String, Option<FrozenTypes>)>,
    clues: Option<FileClues>,
}

struct Scan<'a> {
    game: &'a ReadyGame,
    owner: &'a Owner,
    folder: PathBuf,
    results: serde_json::Map<String, Value>,
    systems: serde_json::Map<String, Value>,
    suggestions: u64,
    cached: u32,
    types: u64,
    fields: u64,
    goals: u64,
}

impl Scan<'_> {
    fn publish<T: Serialize>(
        &self,
        name: &str,
        build: &str,
        report: &impl Serialize,
        counts: T,
    ) -> Result<Receipt<T>, String> {
        self.game.require_active()?;
        let payload = serde_json::to_vec(report).map_err(|e| e.to_string())?;
        let mut receipt = Receipt {
            producer: READER.into(),
            installation: self.game.installation_digest().into(),
            build: build.into(),
            source: name.into(),
            revision: self.game.revision.clone(),
            artifact: file_sha256(&payload),
            counts,
            receipt_digest: String::new(),
        };
        receipt.receipt_digest = receipt.digest().ok_or("could not bind offline summary")?;
        write_atomic(&self.folder.join(format!("{name}.json")), &payload)?;
        write_json_atomic(&self.folder.join(format!("{name}.receipt.json")), &receipt)?;
        Ok(receipt)
    }

    fn counts(&self) -> Result<(), String> {
        self.owner.counts(
            self.cached,
            self.types,
            self.fields,
            self.goals,
            self.suggestions,
        )
    }

    fn image(&mut self, relative: &Path, prefix: &str) -> Result<(), String> {
        let root = self.game.mission.install_root();
        let build = if prefix.is_empty() {
            self.game.recon.exe_sha256.clone()
        } else {
            super::build_digest(&root, relative)?
        };
        let mut bytes = Vec::new();
        let mut sources = Sources {
            hashes: Vec::new(),
            reports: Vec::new(),
            clues: None,
        };
        for (stage, source) in [(Phase::Program, "program"), (Phase::Data, "data")] {
            self.game.require_active()?;
            self.owner.stage(stage)?;
            let name = format!("{prefix}{source}");
            let cached = reuse::<Counts>(&self.folder, &name, self.game, &build);
            let reused = cached.is_some();
            let receipt = if let Some(saved) = cached {
                self.cached += 1;
                sources.reports.push((name.clone(), None));
                saved
            } else {
                if bytes.is_empty() {
                    bytes = image_bytes(&root, relative, &build)?;
                }
                let image = PeImage::from_file_bytes(&bytes).map_err(|e| e.to_string())?;
                if matches!(
                    image.code_state(),
                    sledgehammer_scan::CodeState::Unreadable { .. }
                ) {
                    self.results.insert(name, json!({"status":"withheld"}));
                    continue;
                }
                let report = if stage == Phase::Program {
                    let (report, clues) = FileClues::with_types(&image, &build);
                    sources.clues = Some(clues);
                    report
                } else {
                    member_lists::read_file(&image, Some(&[]), &build, &|_| {})
                        .unwrap_or_else(|| program_types::report(&build, Default::default()))
                };
                let saved = self.publish(&name, &build, &report, Counts::from(&report))?;
                sources.reports.push((name.clone(), Some(report)));
                saved
            };
            sources.hashes.push(receipt.artifact);
            let counts = receipt.counts;
            self.types += counts.types;
            self.fields += counts.fields;
            self.counts()?;
            let empty = counts.types == 0 && counts.functions == 0 && counts.choices == 0;
            self.results.insert(
                name,
                json!({"status":if empty {"no_list"} else {"found"},
                "cached":reused,"counts":counts}),
            );
        }
        if sources.reports.len() == 2 {
            self.name_systems(relative, prefix, &build, bytes, sources)?;
        }
        Ok(())
    }

    fn name_systems(
        &mut self,
        relative: &Path,
        prefix: &str,
        build: &str,
        mut bytes: Vec<u8>,
        sources: Sources,
    ) -> Result<(), String> {
        self.game.require_active()?;
        self.owner.stage(Phase::Systems)?;
        let name = format!("{prefix}systems");
        let markdown = format!("{name}.md");
        let cached = reuse::<SystemCounts>(&self.folder, &name, self.game, build).filter(|s| {
            s.counts.inputs == sources.hashes
                && artifact(&self.folder, &markdown).as_ref() == Some(&s.counts.page_sha256)
        });
        let reused = cached.is_some();
        let counts = if let Some(saved) = cached {
            saved.counts
        } else {
            let clues = if let Some(clues) = sources.clues {
                clues
            } else {
                if bytes.is_empty() {
                    bytes = image_bytes(&self.game.mission.install_root(), relative, build)?;
                }
                let image = PeImage::from_file_bytes(&bytes).map_err(|e| e.to_string())?;
                if matches!(
                    image.code_state(),
                    sledgehammer_scan::CodeState::Unreadable { .. }
                ) {
                    return Err(super::STALE_SESSION.into());
                }
                FileClues::from_image(&image)
            };
            drop(bytes);
            let mut reports = Vec::new();
            for ((source, parsed), hash) in sources.reports.into_iter().zip(&sources.hashes) {
                let report = if let Some(report) = parsed {
                    report
                } else {
                    let path = format!("{source}.json");
                    let data = read_private(&self.folder, Path::new(&path), 512 << 20)
                        .map_err(|e| e.to_string())?;
                    if file_sha256(&data) != *hash {
                        return Err(super::STALE_SESSION.into());
                    }
                    serde_json::from_slice(&data).map_err(|e| e.to_string())?
                };
                if report.build != build {
                    return Err(super::STALE_SESSION.into());
                }
                reports.push(report);
            }
            self.game.require_active()?;
            let mut known = Known::new(reports, None);
            let found = clues.name(&mut known, &Vocabulary::new(), &[], build);
            let text = page(&found);
            let counts = SystemCounts {
                suggestions: found.systems.len() as u64,
                hints: found
                    .systems
                    .iter()
                    .filter(|s| s.trust == Trust::Hint)
                    .count() as u64,
                inputs: sources.hashes,
                page_sha256: file_sha256(text.as_bytes()),
            };
            self.game.require_active()?;
            write_atomic(&self.folder.join(&markdown), text.as_bytes())?;
            self.publish(&name, build, &found, counts)?.counts
        };
        self.suggestions += counts.suggestions;
        let module = if prefix.is_empty() { "program" } else { "home" };
        self.systems.insert(
            module.into(),
            json!({"suggestions":counts.suggestions, "hints":counts.hints,
            "cached":reused, "verified_roles":0}),
        );
        self.counts()
    }
}

pub(super) fn collect(
    game: &ReadyGame,
    owner: &Owner,
    home: &Path,
    summary: &Value,
) -> Result<Value, String> {
    let mut scan = Scan {
        game,
        owner,
        folder: game.mission.game.project.join(FOLDER),
        results: serde_json::Map::new(),
        systems: serde_json::Map::new(),
        suggestions: 0,
        cached: 0,
        types: 0,
        fields: 0,
        goals: summary["actionable_count"].as_u64().unwrap_or_default(),
    };
    let root = game.mission.install_root();
    let relative = game
        .mission
        .game
        .exe
        .strip_prefix(&root)
        .map_err(|_| "outside install")?;
    scan.counts()?;
    if game.recon.identify.code.readable_on_disk && game.recon.opaque_ranges.is_empty() {
        scan.image(relative, "")?;
        if home != relative {
            // A launcher and its code library never share a build or role namespace.
            scan.image(home, "home-")?;
        }
    } else {
        scan.results
            .insert("program".into(), json!({"status":"withheld"}));
        scan.results
            .insert("data".into(), json!({"status":"withheld"}));
    }
    game.require_active()?;
    game.check_current()?;
    let report = json!({"schema":"sledgehammer.offline-files/1","producer":READER,
        "sources":scan.results, "systems":scan.systems, "cached":scan.cached, "verified_roles":0,
        "open_goals":scan.goals, "recording":false});
    write_json_atomic(&scan.folder.join("files.json"), &report)?;
    let mut page = String::from("# Offline discovery\n\n| Source | Result | Types | Named types | Fields | Named fields |\n|---|---|---:|---:|---:|---:|\n");
    for (name, entry) in &scan.results {
        let count = |field: &str| {
            entry["counts"][field]
                .as_u64()
                .map_or_else(|| "unknown".into(), |n| n.to_string())
        };
        page.push_str(&format!(
            "| {name} | {} | {} | {} | {} | {} |\n",
            entry["status"].as_str().unwrap_or("unknown"),
            count("types"),
            count("named_types"),
            count("fields"),
            count("named_fields")
        ));
    }
    for (module, entry) in &scan.systems {
        let name = if module == "program" {
            "systems"
        } else {
            "home-systems"
        };
        page.push_str(&format!(
            "\n[{} system suggestions]({name}.md) for {module}, including {} hints.\n",
            entry["suggestions"], entry["hints"]
        ));
    }
    page.push_str(&format!("\n{} goals available for investigation. File counts may overlap. No roles are verified by this inventory. No recording is active.\n", scan.goals));
    write_atomic(&scan.folder.join("files.md"), page.as_bytes())?;
    Ok(report)
}
