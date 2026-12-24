//! `identify`: what a tool can tell about one installation with the game closed, before
//! anything else runs. Which engine pack applies, which tools built the executable,
//! whether its code is readable on disk, and which hazards bind.
//!
//! Everything here reads files. Nothing runs, and nothing is unpacked: code that a
//! protection keeps opaque is only measured, by size and byte entropy, never read as
//! code.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::Path;

use serde::{Deserialize, Serialize};
use sledgehammer_scan::PeImage;

use super::build_epoch::Tools;
use super::pack::{Effect, Facts, Pack, Role};
use crate::catalog::Catalog;
use crate::discover::{data_strings, wide_data_strings};
use crate::inventory::{self, Kind};

/// Schema identifier of an identify report.
pub const IDENTIFY_SCHEMA: &str = "sledgehammer.identify/1";

/// Byte entropy, in bits per byte, at and above which an executable section counts
/// as opaque on disk. Ordinary x64 code sits near 6; packed or encrypted code near 8.
pub const OPAQUE_ENTROPY: f64 = 7.2;

/// With fewer functions to judge, a section's entropy decides whether it is opaque.
const MIN_FUNCTIONS_FOR_SHARE: usize = 32;

/// Facts about one installation, gathered from the executable's catalog, its import
/// table and an optional inventory of the installation folder.
#[derive(Debug, Clone, Default)]
pub struct InstallFacts {
    rtti: Vec<String>,
    strings: HashSet<String>,
    extensions: HashMap<String, u32>,
    files: Vec<String>,
    imports: HashSet<String>,
}

impl InstallFacts {
    /// Facts from the executable alone.
    #[must_use]
    pub fn from_image(image: &PeImage<'_>, catalog: &Catalog) -> Self {
        Self {
            rtti: catalog
                .classes
                .iter()
                .map(|c| c.decorated.clone())
                .collect(),
            // Not only the texts that the catalog lists: it knows those that readable code
            // uses, and a protection can hide the code.
            strings: catalog
                .strings
                .iter()
                .map(|s| s.text.clone())
                .chain(data_strings(image).into_iter().map(|(_, text)| text))
                .chain(wide_data_strings(image).into_iter().map(|(_, text)| text))
                .collect(),
            imports: imports(image).into_iter().collect(),
            ..Self::default()
        }
    }

    /// Merges RTTI class names and strings from an additional catalog (for example an
    /// in-memory harvest of a packed executable) so recognition signals cannot be
    /// evaded when the on-disk code section is opaque.
    pub fn merge_catalog(&mut self, catalog: &Catalog) {
        let mut seen_rtti: HashSet<&str> = self.rtti.iter().map(String::as_str).collect();
        let extra_rtti: Vec<String> = catalog
            .classes
            .iter()
            .filter(|c| seen_rtti.insert(c.decorated.as_str()))
            .map(|c| c.decorated.clone())
            .collect();
        self.rtti.extend(extra_rtti);
        for s in &catalog.strings {
            self.strings.insert(s.text.clone());
        }
    }

    /// Adds the files of an installation folder. Paths are kept lower case with
    /// forward slashes, relative to `root`.
    ///
    /// # Errors
    /// The folder cannot be listed.
    pub fn add_install(&mut self, root: &Path) -> Result<(), String> {
        // `scan` skips an output folder. Name one that does not exist.
        let entries = inventory::scan(root, &root.join(".sledgehammer-identify-none"))?;
        for entry in entries {
            if entry.kind == Kind::Inaccessible {
                continue;
            }
            let path = entry
                .path
                .to_string_lossy()
                .replace('\\', "/")
                .to_ascii_lowercase();
            if let Some(ext) = Path::new(&path).extension().and_then(|e| e.to_str()) {
                *self.extensions.entry(ext.to_owned()).or_default() += 1;
            }
            self.files.push(path);
        }
        Ok(())
    }
}

impl Facts for InstallFacts {
    fn rtti_containing(&self, needle: &str) -> u32 {
        let n = self.rtti.iter().filter(|n| n.contains(needle)).count();
        u32::try_from(n).unwrap_or(u32::MAX)
    }
    fn has_string(&self, text: &str) -> bool {
        self.strings.contains(text)
    }
    fn files_with_extension(&self, ext: &str) -> u32 {
        self.extensions.get(ext).copied().unwrap_or(0)
    }
    fn has_file(&self, suffix: &str) -> bool {
        self.files
            .iter()
            .any(|f| f == suffix || f.ends_with(&format!("/{suffix}")))
    }
    fn imports(&self, dll: &str) -> bool {
        self.imports.contains(dll)
    }
}

/// Lower-case names of the DLLs an image imports, from its import directory.
/// Empty when the image has none or the directory is malformed.
#[must_use]
pub fn imports(image: &PeImage<'_>) -> BTreeSet<String> {
    image
        .imports()
        .map(|table| {
            table
                .imports
                .into_iter()
                .map(|entry| entry.dll.to_ascii_lowercase())
                .collect()
        })
        .unwrap_or_default()
}

/// One executable section, measured on disk.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CodeSection {
    /// Section name.
    pub name: String,
    /// Mapped size in bytes.
    pub virtual_size: u32,
    /// Bytes present in the file.
    pub raw_size: u32,
    /// Byte entropy of the bytes in the file, in bits per byte.
    pub entropy: f64,
    /// Whether the section's code cannot be read from the file: mostly missing on
    /// disk, or as random as compressed or encrypted data.
    pub opaque: bool,
}

/// Whether the code can be read from the file, and how much of it cannot.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CodeOnDisk {
    /// Every executable section.
    pub sections: Vec<CodeSection>,
    /// Share of executable bytes that cannot be read from the file, 0 to 1. With unwind data
    /// it is measured function by function, except in sections that are mostly missing on disk.
    pub opaque_share: f64,
    /// Functions with unwind data.
    pub runtime_functions: usize,
    /// Most code is readable from the file and the image has unwind data. When false,
    /// discovery needs the loaded image (and the gate's permission).
    pub readable_on_disk: bool,
}

fn entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for b in bytes {
        counts[usize::from(*b)] += 1;
    }
    #[allow(clippy::cast_precision_loss)]
    let total = bytes.len() as f64;
    counts
        .iter()
        .filter(|c| **c > 0)
        .map(|c| {
            #[allow(clippy::cast_precision_loss)]
            let p = *c as f64 / total;
            -p * p.log2()
        })
        .sum()
}

/// Measures the executable sections of a disk image.
#[must_use]
pub fn code_on_disk(image: &PeImage<'_>) -> CodeOnDisk {
    let mut sections = Vec::new();
    let (mut all, mut opaque) = (0.0f64, 0.0f64);
    for section in image.sections().iter().filter(|s| s.is_executable()) {
        let bytes = image.section_bytes(section).unwrap_or_default();
        let raw = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
        let size = section.virtual_size.max(raw);
        let e = entropy(bytes);
        let missing = u64::from(raw) * 2 < u64::from(size);
        let random = e >= OPAQUE_ENTROPY;
        let end = section.virtual_address.saturating_add(size);
        let functions = image.scrambled_code(section.virtual_address..end);
        let share = if missing {
            1.0
        } else if functions.functions >= MIN_FUNCTIONS_FOR_SHARE {
            functions.share()
        } else {
            f64::from(u8::from(random))
        };
        let is_opaque = missing || (random && share >= 0.5);
        all += f64::from(size);
        opaque += share * f64::from(size);
        sections.push(CodeSection {
            name: section.name.clone(),
            virtual_size: section.virtual_size,
            raw_size: raw,
            entropy: (e * 1000.0).round() / 1000.0,
            opaque: is_opaque,
        });
    }
    let opaque_share = if all == 0.0 { 1.0 } else { opaque / all };
    let runtime_functions = image.runtime_function_count();
    CodeOnDisk {
        sections,
        opaque_share: (opaque_share * 1000.0).round() / 1000.0,
        runtime_functions,
        readable_on_disk: opaque_share < 0.5 && runtime_functions > 0,
    }
}

/// The tools that built the executable, as the report shows them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolsSeen {
    /// Linker version, `major.minor`.
    pub linker: String,
    /// Toolset generation, `major.band`.
    pub generation: String,
    /// Distinct tool builds in the "Rich" record, or `None` without one.
    pub tool_builds: Option<usize>,
}

impl ToolsSeen {
    fn from(tools: &Tools) -> Self {
        let (major, band) = tools.linker.generation();
        Self {
            linker: format!("{}.{}", tools.linker.major, tools.linker.minor),
            generation: format!("{major}.{band}"),
            tool_builds: tools.builds.as_ref().map(Vec::len),
        }
    }
}

/// How one pack scored against the installation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackMatch {
    /// Pack ID.
    pub pack: String,
    /// Pack version.
    pub version: u32,
    /// Points scored.
    pub score: u32,
    /// Points needed.
    pub min_recognition: u32,
    /// Whether the pack applies.
    pub applies: bool,
    /// Indices of the signals that held.
    pub held: Vec<usize>,
    /// The pack's title for this executable, when the pack applies and lists it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// The title's role, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<Role>,
    /// Hazards that bind, when the pack applies. An unlisted title gets
    /// `refuse_discovery_probes`.
    pub effects: BTreeSet<Effect>,
}

/// The `identify` report. It holds counts, versions and pack IDs, no game strings
/// and no addresses, so it can be shared.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IdentifyReport {
    /// Always [`IDENTIFY_SCHEMA`].
    pub schema: String,
    /// SHA-256 of the executable file.
    pub exe_sha256: String,
    /// Linker and tool builds, when the headers carry them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tools: Option<ToolsSeen>,
    /// Whether the code is readable on disk.
    pub code: CodeOnDisk,
    /// Whether an installation folder was inventoried for file signals.
    pub install_scanned: bool,
    /// One entry per pack, in the order given.
    pub packs: Vec<PackMatch>,
    /// The packs that apply. More than one means the signals overlap.
    pub applies: Vec<String>,
}

/// Scores every pack against one installation.
///
/// `exe_name` is matched case-insensitively against each title's `exe`. `title`
/// overrides that match, and must name a title of every pack that applies.
///
/// # Errors
/// A `title` that an applying pack does not list.
pub fn identify(
    file: &[u8],
    image: &PeImage<'_>,
    facts: &dyn Facts,
    install_scanned: bool,
    packs: &[Pack],
    exe_name: &str,
    title: Option<&str>,
) -> Result<IdentifyReport, String> {
    let mut out = Vec::new();
    for pack in packs {
        let r = pack.recognise(facts);
        let found = if let Some(t) = title {
            pack.titles.iter().find(|x| x.id == t)
        } else {
            pack.titles
                .iter()
                .find(|x| !x.exe.is_empty() && x.exe.eq_ignore_ascii_case(exe_name))
        };
        if r.applies && title.is_some() && found.is_none() {
            return Err(format!(
                "pack {} applies but lists no title {:?}",
                pack.id,
                title.unwrap_or_default()
            ));
        }
        let effects = if r.applies {
            pack.effects_for(found.map(|t| t.id.as_str()))
        } else {
            BTreeSet::new()
        };
        out.push(PackMatch {
            pack: pack.id.clone(),
            version: pack.version,
            score: r.score,
            min_recognition: pack.min_recognition,
            applies: r.applies,
            held: r.held,
            title: found.filter(|_| r.applies).map(|t| t.id.clone()),
            role: found.filter(|_| r.applies).map(|t| t.role),
            effects,
        });
    }
    Ok(IdentifyReport {
        schema: IDENTIFY_SCHEMA.into(),
        exe_sha256: crate::naming::file_sha256(file),
        tools: Tools::read(file).as_ref().map(ToolsSeen::from),
        code: code_on_disk(image),
        install_scanned,
        applies: out
            .iter()
            .filter(|m| m.applies)
            .map(|m| m.pack.clone())
            .collect(),
        packs: out,
    })
}

/// Consolidated hazard verdict across all recognizing engine packs for one executable.
///
/// Offline file reading is refused only when a recognizing pack declares
/// [`Effect::RefuseAll`]. Live discovery probes and in-memory harvests are refused on
/// [`Effect::RefuseAll`] or [`Effect::RefuseDiscoveryProbes`] (which recognizing packs
/// automatically apply to unlisted titles).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HazardVerdict {
    /// IDs of engine packs that applied to this installation.
    pub packs_applied: Vec<String>,
    /// Present when any recognizing pack declares [`Effect::RefuseAll`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refuse_all: Option<String>,
    /// Present when any recognizing pack declares [`Effect::RefuseAll`] or
    /// [`Effect::RefuseDiscoveryProbes`] (including unlisted titles).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refuse_discovery_probes: Option<String>,
    /// Warnings from packs declaring [`Effect::RequireFirewallBlock`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub firewall_warnings: Vec<String>,
    /// Informational warnings from packs declaring [`Effect::Warn`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

impl HazardVerdict {
    /// Derives a consolidated [`HazardVerdict`] from an [`IdentifyReport`] and its source
    /// packs so error messages carry the pack's own hazard IDs and reasons.
    #[must_use]
    pub fn from_report(report: &IdentifyReport, packs: &[Pack]) -> Self {
        let mut out = Self {
            packs_applied: report.applies.clone(),
            ..Self::default()
        };
        for m in report.packs.iter().filter(|m| m.applies) {
            let pack = packs.iter().find(|p| p.id == m.pack);
            let title_label = m.title.as_deref().map_or_else(
                || "an unlisted title".to_owned(),
                |t| format!("title '{t}'"),
            );
            let matching_hazards = |effect: Effect| -> Vec<String> {
                pack.map(|p| {
                    p.hazards
                        .iter()
                        .filter(|h| {
                            h.effect == effect
                                && h.titles
                                    .iter()
                                    .any(|t| t == "*" || m.title.as_deref() == Some(t.as_str()))
                        })
                        .map(|h| format!("{} ({}): {}", p.id, h.id, h.reason))
                        .collect()
                })
                .unwrap_or_default()
            };

            if m.effects.contains(&Effect::RefuseAll) {
                let details = matching_hazards(Effect::RefuseAll);
                let msg = if details.is_empty() {
                    format!(
                        "engine pack '{}' refuses all operations for {title_label}",
                        m.pack
                    )
                } else {
                    format!(
                        "engine pack '{}' refuses all operations for {title_label}: {}",
                        m.pack,
                        details.join("; ")
                    )
                };
                if out.refuse_all.is_none() {
                    out.refuse_all = Some(msg.clone());
                }
                if out.refuse_discovery_probes.is_none() {
                    out.refuse_discovery_probes = Some(msg);
                }
            }
            if m.effects.contains(&Effect::RefuseDiscoveryProbes)
                && out.refuse_discovery_probes.is_none()
            {
                let details = matching_hazards(Effect::RefuseDiscoveryProbes);
                let msg = if !details.is_empty() {
                    format!(
                        "engine pack '{}' forbids live discovery probes and in-memory harvests for {title_label}: {}",
                        m.pack,
                        details.join("; ")
                    )
                } else if m.title.is_none() {
                    format!(
                        "engine pack '{}' recognises this game but does not list its title; live discovery probes and in-memory harvests are refused by default",
                        m.pack
                    )
                } else {
                    format!(
                        "engine pack '{}' forbids live discovery probes and in-memory harvests for {title_label}",
                        m.pack
                    )
                };
                out.refuse_discovery_probes = Some(msg);
            }
            if m.effects.contains(&Effect::RequireFirewallBlock) {
                let details = matching_hazards(Effect::RequireFirewallBlock);
                if details.is_empty() {
                    out.firewall_warnings.push(format!(
                        "engine pack '{}' requires an outbound firewall block for {title_label}",
                        m.pack
                    ));
                } else {
                    out.firewall_warnings.extend(details);
                }
            }
            if m.effects.contains(&Effect::Warn) {
                let details = matching_hazards(Effect::Warn);
                if details.is_empty() {
                    out.warnings.push(format!(
                        "engine pack '{}' carries a warning hazard for {title_label}",
                        m.pack
                    ));
                } else {
                    out.warnings.extend(details);
                }
            }
        }
        out
    }

    /// Fails closed when any recognizing pack declares [`Effect::RefuseAll`].
    ///
    /// # Errors
    /// Returns the pack's refusal explanation.
    pub fn check_offline(&self) -> Result<(), String> {
        if let Some(reason) = &self.refuse_all {
            return Err(reason.clone());
        }
        Ok(())
    }

    /// Fails closed when any recognizing pack declares [`Effect::RefuseAll`] or
    /// [`Effect::RefuseDiscoveryProbes`] (including unlisted titles).
    ///
    /// # Errors
    /// Returns the pack's refusal explanation.
    pub fn check_live_or_harvest(&self) -> Result<(), String> {
        if let Some(reason) = self
            .refuse_all
            .as_ref()
            .or(self.refuse_discovery_probes.as_ref())
        {
            return Err(reason.clone());
        }
        Ok(())
    }
}

/// Evaluates engine-pack recognition and hazards across disk facts, optional in-memory
/// harvest catalog facts, and an optional installation directory.
///
/// # Errors
/// Fails when the installation directory cannot be read or when an explicit `title` is
/// not listed by an applying pack.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_hazards(
    file: &[u8],
    image: &PeImage<'_>,
    disk_catalog: &Catalog,
    harvest_catalog: Option<&Catalog>,
    install_root: Option<&Path>,
    packs: &[Pack],
    exe_name: &str,
    title: Option<&str>,
) -> Result<(IdentifyReport, HazardVerdict), String> {
    let mut facts = InstallFacts::from_image(image, disk_catalog);
    if let Some(hc) = harvest_catalog {
        facts.merge_catalog(hc);
    }
    if let Some(root) = install_root {
        facts.add_install(root)?;
    }
    let report = identify(
        file,
        image,
        &facts,
        install_root.is_some(),
        packs,
        exe_name,
        title,
    )?;
    let verdict = HazardVerdict::from_report(&report, packs);
    Ok((report, verdict))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entropy_tells_code_from_noise() {
        assert!(entropy(&[0u8; 4096]).abs() < f64::EPSILON);
        let all: Vec<u8> = (0..=255u8).cycle().take(4096).collect();
        assert!((entropy(&all) - 8.0).abs() < 1e-9);
        // A repetitive "instruction stream" stays well below the bar.
        let code: Vec<u8> = [
            0x48u8, 0x89, 0x5C, 0x24, 0x08, 0x57, 0x48, 0x83, 0xEC, 0x20, 0xC3,
        ]
        .iter()
        .copied()
        .cycle()
        .take(4096)
        .collect();
        assert!(entropy(&code) < OPAQUE_ENTROPY);
    }

    #[test]
    fn imports_are_read_from_the_import_directory() {
        use sledgehammer_scan::testing::{section_rva, Blob, PeBuilder, SCN_CODE, SCN_RDATA};
        let text = Blob::code(section_rva(0), 0x200);
        let mut rdata = Blob::data(section_rva(1), 0x200);
        let kernel = rdata.put_cstr(0x100, "KERNEL32.dll");
        let d3d = rdata.put_cstr(0x120, "d3d12.dll");
        rdata.put_u32(12, kernel);
        rdata.put_u32(20 + 12, d3d);
        let file = PeBuilder::new()
            .section(".text", SCN_CODE, text.bytes)
            .section(".rdata", SCN_RDATA, rdata.bytes)
            .data_directory(1, section_rva(1), 60)
            .build_file();
        let image = PeImage::from_file_bytes(&file).unwrap();
        assert_eq!(
            imports(&image),
            BTreeSet::from(["kernel32.dll".to_owned(), "d3d12.dll".to_owned()])
        );
        let code = code_on_disk(&image);
        assert_eq!(code.sections.len(), 1);
        assert!(!code.sections[0].opaque);
        // No unwind data: the code cannot be indexed from the file.
        assert!(!code.readable_on_disk);
    }

    #[test]
    fn texts_that_no_readable_code_uses_are_facts_too() {
        use sledgehammer_scan::testing::{section_rva, Blob, PeBuilder, SCN_CODE, SCN_RDATA};
        let mut rdata = Blob::data(section_rva(1), 0x200);
        rdata.put_cstr(0x40, "made/up/file.kind");
        let file = PeBuilder::new()
            .section(".text", SCN_CODE, vec![0xC3; 64])
            .section(".rdata", SCN_RDATA, rdata.bytes)
            .build_file();
        let image = PeImage::from_file_bytes(&file).unwrap();
        let catalog = crate::catalog::harvest(&image);
        assert!(catalog.strings.is_empty());
        let facts = InstallFacts::from_image(&image, &catalog);
        assert!(facts.strings.iter().any(|s| s == "made/up/file.kind"));
    }

    #[test]
    fn install_facts_count_extensions_and_match_path_suffixes() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("bin/x64")).unwrap();
        std::fs::create_dir_all(dir.path().join("archive/pc/content")).unwrap();
        std::fs::write(dir.path().join("bin/x64/Game_addresses.json"), b"{}").unwrap();
        for i in 0..6 {
            std::fs::write(
                dir.path().join(format!("archive/pc/content/b{i}.ARCHIVE")),
                b"",
            )
            .unwrap();
        }
        let mut facts = InstallFacts::default();
        facts.add_install(dir.path()).unwrap();
        assert_eq!(facts.files_with_extension("archive"), 6);
        assert!(facts.has_file("bin/x64/game_addresses.json"));
        assert!(facts.has_file("game_addresses.json"));
        assert!(!facts.has_file("e_addresses.json"));
    }

    #[test]
    fn an_unlisted_title_of_a_recognised_engine_refuses_probes() {
        let pack = Pack::parse(include_bytes!("../../../../packs/redengine4.json")).unwrap();
        let facts = InstallFacts {
            files: vec!["bin/x64/cyberpunk2077_addresses.json".into()],
            extensions: HashMap::from([("archive".into(), 9)]),
            ..InstallFacts::default()
        };
        let image_bytes = sledgehammer_scan::testing::sample_game(0, false, false)
            .builder
            .build_file();
        let image = PeImage::from_file_bytes(&image_bytes).unwrap();
        let listed = identify(
            &image_bytes,
            &image,
            &facts,
            true,
            std::slice::from_ref(&pack),
            "CYBERPUNK2077.EXE",
            None,
        )
        .unwrap();
        assert_eq!(listed.applies, ["redengine4"]);
        assert_eq!(listed.packs[0].title.as_deref(), Some("cyberpunk2077"));
        assert_eq!(listed.packs[0].effects, BTreeSet::from([Effect::Warn]));
        let unlisted = identify(
            &image_bytes,
            &image,
            &facts,
            true,
            std::slice::from_ref(&pack),
            "Phantom.exe",
            None,
        )
        .unwrap();
        assert_eq!(unlisted.packs[0].title, None);
        assert_eq!(
            unlisted.packs[0].effects,
            BTreeSet::from([Effect::RefuseDiscoveryProbes])
        );
        let wrong = identify(
            &image_bytes,
            &image,
            &facts,
            true,
            std::slice::from_ref(&pack),
            "x.exe",
            Some("gta6"),
        );
        assert!(wrong.unwrap_err().contains("lists no title"));
        let elsewhere = identify(
            &image_bytes,
            &image,
            &InstallFacts::default(),
            false,
            &[pack],
            "Cyberpunk2077.exe",
            None,
        )
        .unwrap();
        assert!(elsewhere.applies.is_empty());
        assert!(elsewhere.packs[0].effects.is_empty());
    }

    #[test]
    fn evaluate_hazards_enforces_refusals_and_uses_harvest_catalog_facts() {
        use crate::catalog::{Catalog, CatalogString, ImageSummary, CATALOG_FORMAT};
        use serde_json::json;
        use sledgehammer_scan::Rva;

        let empty_catalog = || Catalog {
            format: CATALOG_FORMAT,
            image: ImageSummary::default(),
            classes: Vec::new(),
            strings: Vec::new(),
            registries: Vec::new(),
            registration_sites: None,
            imports: Vec::new(),
        };

        let make_pack = |effect: &str, titles: &[&str]| {
            let v = json!({
                "schema": "sledgehammer.engine-pack/1",
                "id": "guarded",
                "version": 1,
                "maintained_in": "fallenclocks/sledgehammer",
                "recognise": [{ "signal": "image_string", "text": "PACKED_SENTINEL", "weight": 3 }],
                "min_recognition": 3,
                "sources": [],
                "hashes": [],
                "recipes": [],
                "hazards": [{
                    "id": "policy-gate",
                    "titles": titles,
                    "effect": effect,
                    "reason": "Strict test hazard.",
                    "origin": "own"
                }],
                "titles": [
                    { "id": "known-title", "exe": "Known.exe", "role": "rehearsal", "note": "Test." }
                ],
                "oracles": []
            });
            Pack::parse(v.to_string().as_bytes()).unwrap()
        };

        let image_bytes = sledgehammer_scan::testing::sample_game(0, false, false)
            .builder
            .build_file();
        let image = PeImage::from_file_bytes(&image_bytes).unwrap();
        let empty_disk = empty_catalog();
        let mut harvest_cat = empty_catalog();
        harvest_cat.strings.push(CatalogString {
            rva: Rva(0x2000),
            text: "PACKED_SENTINEL".into(),
            wide: false,
            uses: Vec::new(),
        });

        // 1. RefuseDiscoveryProbes: offline passes, live/harvest fails (even when only
        //    the harvest catalog reveals the recognizing string on a packed image).
        let probe_pack = make_pack("refuse_discovery_probes", &["known-title"]);
        let (_, verdict) = evaluate_hazards(
            &image_bytes,
            &image,
            &empty_disk,
            Some(&harvest_cat),
            None,
            &[probe_pack],
            "Known.exe",
            None,
        )
        .unwrap();
        assert!(verdict.check_offline().is_ok());
        let err = verdict.check_live_or_harvest().unwrap_err();
        assert!(
            err.contains("policy-gate") && err.contains("Strict test hazard"),
            "{err}"
        );

        // 2. RefuseAll: both offline and live/harvest fail.
        let all_pack = make_pack("refuse_all", &["*"]);
        let (_, verdict) = evaluate_hazards(
            &image_bytes,
            &image,
            &empty_disk,
            Some(&harvest_cat),
            None,
            &[all_pack],
            "Known.exe",
            None,
        )
        .unwrap();
        assert!(verdict.check_offline().is_err());
        assert!(verdict.check_live_or_harvest().is_err());

        // 3. Unlisted title of a recognizing pack: offline passes, live/harvest fails.
        let warn_pack = make_pack("warn", &["known-title"]);
        let (_, unlisted) = evaluate_hazards(
            &image_bytes,
            &image,
            &empty_disk,
            Some(&harvest_cat),
            None,
            std::slice::from_ref(&warn_pack),
            "Unlisted.exe",
            None,
        )
        .unwrap();
        assert!(unlisted.check_offline().is_ok());
        assert!(unlisted
            .check_live_or_harvest()
            .unwrap_err()
            .contains("does not list its title"));

        // 4. RequireFirewallBlock: surfaces warning without refusing offline or harvest.
        let fw_pack = make_pack("require_firewall_block", &["known-title"]);
        let (_, fw_verdict) = evaluate_hazards(
            &image_bytes,
            &image,
            &empty_disk,
            Some(&harvest_cat),
            None,
            &[fw_pack],
            "Known.exe",
            None,
        )
        .unwrap();
        assert!(fw_verdict.check_offline().is_ok());
        assert!(fw_verdict.check_live_or_harvest().is_ok());
        assert_eq!(fw_verdict.firewall_warnings.len(), 1);
    }
}
