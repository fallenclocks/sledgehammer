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
use sledgehammer_scan::{PeImage, Rva};

use super::build_epoch::Tools;
use super::pack::{Effect, Facts, Pack, Role};
use crate::catalog::Catalog;
use crate::inventory::{self, Kind};

/// Schema identifier of an identify report.
pub const IDENTIFY_SCHEMA: &str = "sledgehammer.identify/1";

/// Byte entropy, in bits per byte, at and above which an executable section counts
/// as opaque on disk. Ordinary x64 code sits near 6; packed or encrypted code near 8.
pub const OPAQUE_ENTROPY: f64 = 7.2;

/// Most import descriptors read before giving up on a malformed directory.
const MAX_IMPORTS: u32 = 4096;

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
            strings: catalog.strings.iter().map(|s| s.text.clone()).collect(),
            imports: imports(image).into_iter().collect(),
            ..Self::default()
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

fn u32_le(bytes: &[u8]) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(..4)?.try_into().ok()?))
}

/// Lower-case names of the DLLs an image imports, from its import directory.
/// Empty when the image has none or the directory is malformed.
#[must_use]
pub fn imports(image: &PeImage<'_>) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let Some(file) = image.file_bytes() else {
        return out;
    };
    let Some(pe) = file.get(0x3C..0x40).and_then(u32_le) else {
        return out;
    };
    // PE32+: data directories start 112 bytes into the optional header, which
    // follows the 4-byte signature and the 20-byte COFF header. Imports are entry 1.
    let entry = pe as usize + 24 + 112 + 8;
    let Some(dir) = file.get(entry..entry + 4).and_then(u32_le) else {
        return out;
    };
    if dir == 0 {
        return out;
    }
    for i in 0..MAX_IMPORTS {
        let Some(desc) = dir.checked_add(i * 20).and_then(|r| image.read(Rva(r), 20)) else {
            break;
        };
        if desc.iter().all(|b| *b == 0) {
            break;
        }
        let Some(name) = u32_le(&desc[12..16]) else {
            break;
        };
        let mut text = Vec::new();
        while text.len() < 260 {
            let Some(byte) = u32::try_from(text.len())
                .ok()
                .and_then(|n| name.checked_add(n))
                .and_then(|r| image.read(Rva(r), 1))
            else {
                break;
            };
            if byte[0] == 0 {
                break;
            }
            text.push(byte[0]);
        }
        if let Ok(text) = String::from_utf8(text) {
            if !text.is_empty() {
                out.insert(text.to_ascii_lowercase());
            }
        }
    }
    out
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
    /// Share of executable bytes (by mapped size) in opaque sections, 0 to 1.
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
    let (mut all, mut opaque) = (0u64, 0u64);
    for section in image.sections().iter().filter(|s| s.is_executable()) {
        let bytes = image.section_bytes(section).unwrap_or_default();
        let raw = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
        let size = section.virtual_size.max(raw);
        let e = entropy(bytes);
        let is_opaque = u64::from(raw) * 2 < u64::from(size) || e >= OPAQUE_ENTROPY;
        all += u64::from(size);
        if is_opaque {
            opaque += u64::from(size);
        }
        sections.push(CodeSection {
            name: section.name.clone(),
            virtual_size: section.virtual_size,
            raw_size: raw,
            entropy: (e * 1000.0).round() / 1000.0,
            opaque: is_opaque,
        });
    }
    #[allow(clippy::cast_precision_loss)]
    let opaque_share = if all == 0 {
        1.0
    } else {
        opaque as f64 / all as f64
    };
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
}
