//! The engine pack: what a family of games has in common, as data that a tool can
//! check and run. A pack holds no addresses and no game bytes.

use std::collections::{BTreeSet, HashSet};

use serde::{Deserialize, Serialize};

use super::recipe::{Invariant, SelectRegistry, Step, MAX_ROWS, MAX_STEPS};
use super::source::{Lane, ListNames, Source, Use};

/// Schema identifier of a pack file.
pub const PACK_SCHEMA: &str = "sledgehammer.engine-pack/1";
/// Largest pack file accepted, in bytes.
pub const MAX_PACK_BYTES: usize = 1024 * 1024;
/// The origin a recipe names when it came from our own runs.
pub const OWN: &str = "own";
/// Evidence a recipe's output may claim at most. Nothing a pack reads is verified.
pub const RECIPE_GRADES: &[&str] = &[
    "rtti_slot",
    "registry_hash",
    "registry_name",
    "reflection_metadata_unverified",
];

/// One checkable fact that suggests a game belongs to the pack's engine family.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "signal", rename_all = "snake_case", deny_unknown_fields)]
pub enum Signal {
    /// RTTI type names that contain `needle`.
    RttiContains {
        /// Substring of the decorated name, for example a namespace.
        needle: String,
        /// Fewest classes that must contain it.
        min_classes: u32,
        /// Points when it holds.
        weight: u32,
    },
    /// A string present in the image's data.
    ImageString {
        /// The exact string.
        text: String,
        /// Points when it holds.
        weight: u32,
    },
    /// Files with this extension in the installation.
    InstallExtension {
        /// Extension without the period, lower case.
        ext: String,
        /// Fewest files.
        min_files: u32,
        /// Points when it holds.
        weight: u32,
    },
    /// A file whose installation-relative path ends with this text.
    InstallFile {
        /// Path suffix with forward slashes, lower case.
        suffix: String,
        /// Points when it holds.
        weight: u32,
    },
    /// An imported DLL.
    Import {
        /// DLL name, lower case.
        dll: String,
        /// Points when it holds.
        weight: u32,
    },
}

impl Signal {
    const fn weight(&self) -> u32 {
        match self {
            Self::RttiContains { weight, .. }
            | Self::ImageString { weight, .. }
            | Self::InstallExtension { weight, .. }
            | Self::InstallFile { weight, .. }
            | Self::Import { weight, .. } => *weight,
        }
    }
}

/// What the tools can find out about one installation without running it.
pub trait Facts {
    /// Number of RTTI type names containing `needle`.
    fn rtti_containing(&self, needle: &str) -> u32;
    /// Whether the image's data holds this exact string.
    fn has_string(&self, text: &str) -> bool;
    /// Number of installed files with this extension.
    fn files_with_extension(&self, ext: &str) -> u32;
    /// Whether an installed file's relative path ends with `suffix`.
    fn has_file(&self, suffix: &str) -> bool;
    /// Whether the image imports this DLL.
    fn imports(&self, dll: &str) -> bool;
}

/// A hash the engine uses for names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HashAlgorithm {
    /// ID that recipes refer to.
    pub id: String,
    /// The family, as the dehasher names it: `joaat`, `fnv1a`, `crc32` or `custom`.
    pub family: String,
    /// Width in bits: 32 or 64.
    pub bits: u8,
    /// Whether names are lower-cased before hashing.
    pub lowercase: bool,
    /// Source ID, or `own`.
    pub origin: String,
}

/// Where a walk recipe reads from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReadFrom {
    /// The executable file. Works with the game closed.
    DiskImage,
    /// The module as mapped in a running game, through the existing live harvest.
    LoadedImage,
}

/// What a recipe does.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Body {
    /// Walk a table or a list and read columns.
    Walk {
        /// Which copy of the image to read.
        read_from: ReadFrom,
        /// The steps, in order.
        steps: Vec<Step>,
        /// What the output must satisfy.
        invariants: Vec<Invariant>,
    },
    /// Give a role to one registry that the generic harvest already found.
    Label {
        /// How to pick it.
        select: SelectRegistry,
    },
}

/// One piece of engine knowledge in a form that can be run and checked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Recipe {
    /// Stable ID, for example `rage.natives`.
    pub id: String,
    /// What the output is, for example `script_natives` or `class_fields`.
    pub role: String,
    /// Capability domain, as on an anchor.
    pub domain: String,
    /// Source IDs the idea came from, or `own`.
    pub origin: Vec<String>,
    /// The most the output may claim, one of [`RECIPE_GRADES`].
    pub grade: String,
    /// ID of the hash algorithm of the keys, when they are hashed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hash: Option<String>,
    /// A signature every function in the output shares, in the bindings notation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contract: Option<String>,
    /// What the recipe does.
    pub body: Body,
    /// Anything a later reader must know.
    pub note: String,
}

/// What a hazard makes the tools do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Effect {
    /// Print the reason and carry on.
    Warn,
    /// Run only when an outbound firewall rule blocks the game.
    RequireFirewallBlock,
    /// Never run a discovery probe in the game, read-only ones included. Reading
    /// installed files with the game closed stays allowed.
    RefuseDiscoveryProbes,
    /// Do nothing with this title at all.
    RefuseAll,
}

/// A known danger for one or more titles.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hazard {
    /// Stable ID.
    pub id: String,
    /// Title IDs it applies to, or `*` for every title of the pack.
    pub titles: Vec<String>,
    /// What the tools must do.
    pub effect: Effect,
    /// Why, in one or two sentences.
    pub reason: String,
    /// Source ID, or `own`.
    pub origin: String,
}

/// Why the project touches a title.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// A game a framework ships for.
    Target,
    /// A game used to rehearse discovery.
    Rehearsal,
    /// A game used only for runtime gate tests.
    GateOnly,
}

/// One game of the engine family. Launch facts only, no addresses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Title {
    /// Stable ID, for example `rdr2`.
    pub id: String,
    /// Main executable file name. Empty until known.
    pub exe: String,
    /// Steam application ID, when it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub steam_app: Option<u32>,
    /// Why the project touches it.
    pub role: Role,
    /// Anything a later reader must know.
    pub note: String,
}

/// A local answer key. It scores the pipeline and prints counts, nothing else.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Oracle {
    /// Stable ID.
    pub id: String,
    /// Title ID it belongs to.
    pub title: String,
    /// What it can score, for example `cross_build_matches` or `names`.
    pub scores: Vec<String>,
    /// Source ID. The file itself stays on the developer's machine.
    pub origin: String,
    /// How to obtain and read it.
    pub note: String,
}

/// An engine pack file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pack {
    /// Always [`PACK_SCHEMA`].
    pub schema: String,
    /// Stable ID of the engine family, for example `rage`.
    pub id: String,
    /// Rises with every change.
    pub version: u32,
    /// The repository that maintains the pack.
    pub maintained_in: String,
    /// The standing choice about lists of names.
    #[serde(default)]
    pub list_names: ListNames,
    /// Facts that suggest a game belongs to this family.
    pub recognise: Vec<Signal>,
    /// Points needed before the pack applies.
    pub min_recognition: u32,
    /// Every outside source, including the refused ones.
    pub sources: Vec<Source>,
    /// Name hashes the engine uses.
    pub hashes: Vec<HashAlgorithm>,
    /// Knowledge that can be run.
    pub recipes: Vec<Recipe>,
    /// Known dangers.
    pub hazards: Vec<Hazard>,
    /// Games of the family.
    pub titles: Vec<Title>,
    /// Local answer keys.
    pub oracles: Vec<Oracle>,
}

/// The result of [`Pack::recognise`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recognition {
    /// Points scored.
    pub score: u32,
    /// Whether the pack applies.
    pub applies: bool,
    /// Indices of the signals that held, as evidence for the report.
    pub held: Vec<usize>,
}

fn id_ok(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

fn unique<'a>(what: &str, ids: impl Iterator<Item = &'a str>) -> Result<HashSet<&'a str>, String> {
    let mut seen = HashSet::new();
    for id in ids {
        if !id_ok(id) {
            return Err(format!("{what} ID {id:?} must be 1 to 64 of a-z 0-9 . _ -"));
        }
        if !seen.insert(id) {
            return Err(format!("{what} ID {id:?} is used twice"));
        }
    }
    Ok(seen)
}

impl Pack {
    /// Parses and checks a pack file.
    ///
    /// # Errors
    /// Oversized or malformed JSON, unknown fields, and everything [`Pack::check`] refuses.
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() > MAX_PACK_BYTES {
            return Err("pack file is larger than 1 MiB".into());
        }
        let pack: Self = serde_json::from_slice(bytes).map_err(|e| format!("pack: {e}"))?;
        pack.check()?;
        Ok(pack)
    }

    fn lane_of(&self, origin: &str) -> Option<Lane> {
        self.sources.iter().find(|s| s.id == origin).map(|s| s.lane)
    }

    /// `own`, or a listed source whose lane allows `wanted`.
    fn origin_ok(&self, origin: &str, wanted: Use) -> Result<(), String> {
        if origin == OWN {
            return Ok(());
        }
        match self.lane_of(origin) {
            None => Err(format!("origin {origin:?} is not in the source ledger")),
            Some(lane) if lane.allows(wanted, self.list_names) => Ok(()),
            Some(lane) => Err(format!(
                "origin {origin:?} is in lane {lane:?}, which does not allow {wanted:?}"
            )),
        }
    }

    /// Checks everything that can be checked without a game.
    ///
    /// # Errors
    /// Names the first entry that breaks a rule.
    pub fn check(&self) -> Result<(), String> {
        if self.schema != PACK_SCHEMA {
            return Err(format!("schema must be {PACK_SCHEMA}"));
        }
        if !id_ok(&self.id) {
            return Err("pack ID must be 1 to 64 of a-z 0-9 . _ -".into());
        }
        unique("source", self.sources.iter().map(|s| s.id.as_str()))?;
        if self.sources.iter().any(|s| s.id == OWN) {
            return Err("a source cannot be called own".into());
        }
        for source in &self.sources {
            source.check()?;
        }
        let total: u32 = self.recognise.iter().map(Signal::weight).sum();
        if self.recognise.is_empty() || self.min_recognition == 0 || self.min_recognition > total {
            return Err(format!(
                "min_recognition must be between 1 and the sum of the weights ({total})"
            ));
        }
        let hashes = unique("hash", self.hashes.iter().map(|h| h.id.as_str()))?;
        for hash in &self.hashes {
            if !matches!(hash.family.as_str(), "joaat" | "fnv1a" | "crc32" | "custom") {
                return Err(format!(
                    "hash {}: family must be joaat, fnv1a, crc32 or custom, found {:?}",
                    hash.id, hash.family
                ));
            }
            if !matches!(hash.bits, 32 | 64) {
                return Err(format!("hash {}: bits must be 32 or 64", hash.id));
            }
            self.origin_ok(&hash.origin, Use::CiteAsOrigin)
                .map_err(|e| format!("hash {}: {e}", hash.id))?;
        }
        let titles = unique("title", self.titles.iter().map(|t| t.id.as_str()))?;
        unique("recipe", self.recipes.iter().map(|r| r.id.as_str()))?;
        for recipe in &self.recipes {
            let fail = |why: String| format!("recipe {}: {why}", recipe.id);
            if !RECIPE_GRADES.contains(&recipe.grade.as_str()) {
                return Err(fail(format!("grade must be one of {RECIPE_GRADES:?}")));
            }
            if recipe.origin.is_empty() {
                return Err(fail("needs an origin: a source ID, or own".into()));
            }
            for origin in &recipe.origin {
                self.origin_ok(origin, Use::CiteAsOrigin).map_err(&fail)?;
            }
            if let Some(hash) = &recipe.hash {
                if !hashes.contains(hash.as_str()) {
                    return Err(fail(format!("hash {hash:?} is not in the pack")));
                }
            }
            if !id_ok(&recipe.domain) {
                return Err(fail("domain must be 1 to 64 of a-z 0-9 . _ -".into()));
            }
            match &recipe.body {
                Body::Walk {
                    steps, invariants, ..
                } => {
                    if steps.is_empty() || steps.len() > MAX_STEPS || invariants.is_empty() {
                        return Err(fail(format!(
                            "a walk needs 1 to {MAX_STEPS} steps and at least one invariant"
                        )));
                    }
                    let too_many = steps.iter().any(|s| match s {
                        Step::Table { max_rows, .. }
                        | Step::List { max_rows, .. }
                        | Step::Nested { max_rows, .. } => *max_rows == 0 || *max_rows > MAX_ROWS,
                        _ => false,
                    });
                    if too_many {
                        return Err(fail(format!("max_rows must be 1 to {MAX_ROWS}")));
                    }
                }
                Body::Label { select } => {
                    if select.min_entries == 0 || select.min_entries > select.max_entries {
                        return Err(fail("select needs 1 <= min_entries <= max_entries".into()));
                    }
                }
            }
        }
        unique("hazard", self.hazards.iter().map(|h| h.id.as_str()))?;
        for hazard in &self.hazards {
            let fail = |why: String| format!("hazard {}: {why}", hazard.id);
            self.origin_ok(&hazard.origin, Use::CiteAsOrigin)
                .map_err(&fail)?;
            if hazard.titles.is_empty()
                || hazard
                    .titles
                    .iter()
                    .any(|t| t != "*" && !titles.contains(t.as_str()))
            {
                return Err(fail("titles must name titles of this pack, or *".into()));
            }
        }
        unique("oracle", self.oracles.iter().map(|o| o.id.as_str()))?;
        for oracle in &self.oracles {
            let fail = |why: String| format!("oracle {}: {why}", oracle.id);
            if oracle.origin == OWN {
                return Err(fail("an oracle needs a listed source".into()));
            }
            self.origin_ok(&oracle.origin, Use::ScoreAgainst)
                .map_err(&fail)?;
            if !titles.contains(oracle.title.as_str()) {
                return Err(fail(format!("title {:?} is not in the pack", oracle.title)));
            }
        }
        Ok(())
    }

    /// Scores the recognition signals against one installation.
    #[must_use]
    pub fn recognise(&self, facts: &dyn Facts) -> Recognition {
        let mut held = Vec::new();
        let mut score = 0;
        for (i, signal) in self.recognise.iter().enumerate() {
            let holds = match signal {
                Signal::RttiContains {
                    needle,
                    min_classes,
                    ..
                } => facts.rtti_containing(needle) >= *min_classes,
                Signal::ImageString { text, .. } => facts.has_string(text),
                Signal::InstallExtension { ext, min_files, .. } => {
                    facts.files_with_extension(ext) >= *min_files
                }
                Signal::InstallFile { suffix, .. } => facts.has_file(suffix),
                Signal::Import { dll, .. } => facts.imports(dll),
            };
            if holds {
                held.push(i);
                score += signal.weight();
            }
        }
        Recognition {
            score,
            applies: score >= self.min_recognition,
            held,
        }
    }

    /// Every effect the hazards ask for on one title. Each one binds on its own.
    #[must_use]
    pub fn effects(&self, title: &str) -> BTreeSet<Effect> {
        self.hazards
            .iter()
            .filter(|h| h.titles.iter().any(|t| t == "*" || t == title))
            .map(|h| h.effect)
            .collect()
    }

    /// The effects for a game this pack recognised. `None` is a title the pack does
    /// not list: it gets `refuse_discovery_probes` on top of the hazards for every
    /// title, so a new game is safe by default.
    #[must_use]
    pub fn effects_for(&self, title: Option<&str>) -> BTreeSet<Effect> {
        match title {
            Some(t) => self.effects(t),
            None => {
                let mut out = self.effects("*");
                out.insert(Effect::RefuseDiscoveryProbes);
                out
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{json, Value};

    use super::*;

    const KNOWN_ANSWER: &str = include_str!("../../../../packs/known-answer.json");
    const REDENGINE4: &str = include_str!("../../../../packs/redengine4.json");
    const UNITY_IL2CPP: &str = include_str!("../../../../packs/unity-il2cpp.json");
    const UNREAL: &str = include_str!("../../../../packs/unreal.json");

    fn edited(base: &str, edit: impl FnOnce(&mut Value)) -> Result<Pack, String> {
        let mut value: Value = serde_json::from_str(base).unwrap();
        edit(&mut value);
        Pack::parse(value.to_string().as_bytes())
    }

    /// Adds a refused source and a list of names to a pack's ledger.
    fn with_ledger(v: &mut Value) {
        let sources = v["sources"].as_array_mut().unwrap();
        sources.push(json!({
            "id": "a-dumper", "title": "A tool that dumps memory", "url": "", "lane": "forbidden",
            "license": "unknown", "reviewed": "2026-12-14", "note": "Refused."
        }));
        sources.push(json!({
            "id": "a-list", "title": "A list of names", "url": "", "lane": "data_list",
            "license": "none", "reviewed": "2026-12-14", "note": "Scores only."
        }));
    }

    #[test]
    fn the_packs_in_the_repository_parse_and_check() {
        for (name, text) in [
            ("known-answer", KNOWN_ANSWER),
            ("redengine4", REDENGINE4),
            ("unity-il2cpp", UNITY_IL2CPP),
            ("unreal", UNREAL),
        ] {
            let pack = Pack::parse(text.as_bytes()).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(pack.id, name);
            assert_eq!(pack.list_names, ListNames::Never, "{name}");
            // Writing it back and reading it again changes nothing.
            let again = Pack::parse(serde_json::to_string(&pack).unwrap().as_bytes()).unwrap();
            assert_eq!(again, pack, "{name}");
        }
    }

    #[test]
    fn every_pack_file_in_the_repository_checks() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packs");
        let mut seen = 0;
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_some_and(|e| e == "json") {
                let bytes = std::fs::read(&path).unwrap();
                Pack::parse(&bytes).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
                seen += 1;
            }
        }
        assert!(seen >= 2, "packs/ holds the repository's own packs");
    }

    /// `THIRD-PARTY.md` carries the ledgers of the packs in `packs/`, generated by
    /// `pack notices`. Regenerate the block when a ledger changes.
    #[test]
    fn third_party_lists_every_ledger_as_generated() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let mut files: Vec<_> = std::fs::read_dir(root.join("packs"))
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_some_and(|e| e == "json"))
            .collect();
        files.sort();
        let packs: Vec<Pack> = files
            .iter()
            .map(|p| Pack::parse(&std::fs::read(p).unwrap()).unwrap())
            .collect();
        let refs: Vec<&Pack> = packs.iter().collect();
        let want = crate::engine_pack::source::notices(&refs);
        let doc = std::fs::read_to_string(root.join("THIRD-PARTY.md"))
            .unwrap()
            .replace("\r\n", "\n");
        let begin = "<!-- engine-pack-sources:begin -->\n";
        let end = "<!-- engine-pack-sources:end -->";
        let start = doc
            .find(begin)
            .expect("THIRD-PARTY.md has the engine-pack block")
            + begin.len();
        let stop = doc[start..].find(end).unwrap() + start;
        assert_eq!(
            doc[start..stop].trim_end(),
            want.trim_end(),
            "regenerate with: sledgehammer-discover pack notices packs/*.json"
        );
    }

    #[test]
    fn a_recipe_cannot_come_from_a_list_or_a_refused_source() {
        let from_list = edited(KNOWN_ANSWER, |v| {
            with_ledger(v);
            v["recipes"][0]["origin"] = json!(["a-list"]);
        });
        assert!(from_list.unwrap_err().contains("DataList"));
        let from_refused = edited(KNOWN_ANSWER, |v| {
            with_ledger(v);
            v["recipes"][0]["origin"] = json!(["a-dumper"]);
        });
        assert!(from_refused.unwrap_err().contains("Forbidden"));
        let unknown = edited(KNOWN_ANSWER, |v| {
            v["recipes"][0]["origin"] = json!(["somewhere"]);
        });
        assert!(unknown.unwrap_err().contains("not in the source ledger"));
    }

    #[test]
    fn a_list_can_score_and_a_refused_source_cannot() {
        let pack = Pack::parse(REDENGINE4.as_bytes()).unwrap();
        assert!(pack
            .oracles
            .iter()
            .any(|o| o.origin == "shipped-address-file"));
        let refused = edited(REDENGINE4, |v| {
            with_ledger(v);
            v["oracles"][0]["origin"] = json!("a-dumper");
        });
        assert!(refused.unwrap_err().contains("Forbidden"));
    }

    #[test]
    fn nothing_a_pack_reads_can_claim_to_be_verified() {
        for grade in [
            "mutation_verified",
            "live_traced",
            "ai_proposed",
            "verified",
        ] {
            let bad = edited(KNOWN_ANSWER, |v| v["recipes"][0]["grade"] = json!(grade));
            assert!(bad.unwrap_err().contains("grade must be one of"), "{grade}");
        }
    }

    #[test]
    fn malformed_packs_are_refused() {
        let extra = edited(KNOWN_ANSWER, |v| v["addresses"] = json!({"player": 4096}));
        assert!(extra.unwrap_err().contains("unknown field"));
        let twice = edited(KNOWN_ANSWER, |v| {
            let first = v["recipes"][0].clone();
            v["recipes"].as_array_mut().unwrap().push(first);
        });
        assert!(twice.unwrap_err().contains("used twice"));
        let weights = edited(KNOWN_ANSWER, |v| v["min_recognition"] = json!(1000));
        assert!(weights.unwrap_err().contains("min_recognition"));
        let hash = edited(KNOWN_ANSWER, |v| v["recipes"][0]["hash"] = json!("md5"));
        assert!(hash.unwrap_err().contains("is not in the pack"));
        let title = edited(REDENGINE4, |v| v["hazards"][0]["titles"] = json!(["gta6"]));
        assert!(title.unwrap_err().contains("titles must name"));
        let licence = edited(REDENGINE4, |v| {
            let sources = v["sources"].as_array_mut().unwrap();
            let entry = sources
                .iter_mut()
                .find(|s| s["id"] == "cp2077-address-map")
                .unwrap();
            entry["license"] = json!("unknown");
        });
        assert!(licence.unwrap_err().contains("permissive SPDX"));
        assert!(Pack::parse(&vec![b' '; MAX_PACK_BYTES + 1])
            .unwrap_err()
            .contains("1 MiB"));
    }

    struct Install {
        archives: u32,
        address_file: bool,
    }

    impl Facts for Install {
        fn rtti_containing(&self, _: &str) -> u32 {
            0
        }
        fn has_string(&self, _: &str) -> bool {
            false
        }
        fn files_with_extension(&self, ext: &str) -> u32 {
            if ext == "archive" {
                self.archives
            } else {
                0
            }
        }
        fn has_file(&self, suffix: &str) -> bool {
            self.address_file && suffix.ends_with("_addresses.json")
        }
        fn imports(&self, _: &str) -> bool {
            false
        }
    }

    #[test]
    fn recognition_adds_up_the_signals_that_hold() {
        let pack = Pack::parse(REDENGINE4.as_bytes()).unwrap();
        let yes = pack.recognise(&Install {
            archives: 40,
            address_file: true,
        });
        assert!(yes.applies && yes.held.len() == 2, "{yes:?}");
        let short = pack.recognise(&Install {
            archives: 40,
            address_file: false,
        });
        assert!(!short.applies && short.score == 2, "{short:?}");
        let no = pack.recognise(&Install {
            archives: 0,
            address_file: false,
        });
        assert!(!no.applies && no.score == 0);
    }

    #[test]
    fn every_hazard_of_a_title_binds() {
        let pack = edited(REDENGINE4, |v| {
            let hazards = v["hazards"].as_array_mut().unwrap();
            hazards.push(json!({
                "id": "probes-off", "titles": ["cyberpunk2077"], "effect": "refuse_discovery_probes",
                "reason": "Test.", "origin": "own"
            }));
            hazards.push(json!({
                "id": "offline", "titles": ["*"], "effect": "require_firewall_block",
                "reason": "Test.", "origin": "own"
            }));
        })
        .unwrap();
        assert_eq!(
            pack.effects("cyberpunk2077"),
            BTreeSet::from([
                Effect::Warn,
                Effect::RequireFirewallBlock,
                Effect::RefuseDiscoveryProbes
            ])
        );
    }

    #[test]
    fn hash_family_validation_and_redengine4_recipes() {
        let pack = Pack::parse(REDENGINE4.as_bytes()).unwrap();
        assert_eq!(pack.version, 2);
        assert_eq!(pack.hashes.len(), 3);
        assert_eq!(pack.recipes.len(), 1);
        assert!(pack.hashes.iter().any(|h| h.id == "red4.cname_fnv1a64"));
        assert!(pack
            .recipes
            .iter()
            .any(|r| r.id == "red4.static_string_registry"));

        let bad_family = edited(REDENGINE4, |v| {
            v["hashes"][0]["family"] = json!("sha256_unknown");
        });
        assert!(bad_family.is_err());
    }
}
