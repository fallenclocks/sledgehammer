//! `pack run`: run a pack's recipes against one build.
//!
//! A `label` recipe picks exactly one registry that the generic harvest
//! ([`crate::catalog::harvest`]) already found and gives it a role, a hash algorithm
//! and a contract. A `walk` recipe reads a table the harvest does not see, through
//! [`PeView`], which wraps [`PeImage`] for the bounded recipe runner.
//!
//! Both produce rows of cells. Rows hold RVAs of one build, so a run's output is a
//! private per-build artifact: the report written to disk stays on the developer's
//! machine, and the command prints counts only.

use serde::{Deserialize, Serialize};
use sledgehammer_scan::sig::{find_vtable, scan_code_unique};
use sledgehammer_scan::{BytePattern, PeImage, Rva, Signature};

use super::pack::{Body, Pack, ReadFrom, Recipe};
use super::recipe::{self, Cell, ImageView, RegistryFacts, Rows};
use crate::catalog::{Catalog, EntryName, Registry, RegistryShape};

/// Schema identifier of a `pack run` report.
pub const PACK_RUN_SCHEMA: &str = "sledgehammer.pack-run/1";

/// A [`PeImage`] seen through the recipe runner's read-only interface. Works for a
/// disk image (`PeImage::from_file_bytes`) and for a loaded one
/// (`PeImage::from_mapped`) alike.
pub struct PeView<'v, 'a> {
    image: &'v PeImage<'a>,
}

impl<'v, 'a> PeView<'v, 'a> {
    /// Wraps an image.
    #[must_use]
    pub const fn new(image: &'v PeImage<'a>) -> Self {
        Self { image }
    }
}

impl ImageView for PeView<'_, '_> {
    fn image_base(&self) -> u64 {
        self.image.image_base()
    }
    fn image_size(&self) -> u32 {
        self.image.size_of_image()
    }
    fn read(&self, rva: u32, len: usize) -> Option<&[u8]> {
        self.image.read(Rva(rva), len)
    }
    fn is_function_start(&self, rva: u32) -> bool {
        self.image.function_start(rva) == Some(Rva(rva))
    }
    fn string_ref(&self, text: &str) -> Result<u32, String> {
        Signature::StringRef {
            string: text.to_owned(),
            offset: 0,
            rip: None,
        }
        .resolve(self.image)
        .map(|r| r.0)
        .map_err(|e| e.to_string())
    }
    fn vtable(&self, type_name: &str) -> Result<u32, String> {
        find_vtable(self.image, type_name)
            .map(|r| r.0)
            .map_err(|e| e.to_string())
    }
    fn pattern(&self, ida: &str) -> Result<u32, String> {
        let pattern = BytePattern::parse(ida).map_err(|e| e.to_string())?;
        scan_code_unique(self.image, &pattern)
            .map(|r| r.0)
            .map_err(|e| e.to_string())
    }
}

/// A loaded image copied from a running game, with the ranges that could not be
/// read (left zero in the copy). A read that touches any of them fails, so a walk
/// never mistakes a page the game has not made readable for a table of zeros.
pub struct LoadedView<'v, 'a> {
    inner: PeView<'v, 'a>,
    unreadable: &'v [(u32, u32)],
}

impl<'v, 'a> LoadedView<'v, 'a> {
    /// Wraps a mapped image and its unreadable `[start, end)` RVA ranges.
    #[must_use]
    pub const fn new(image: &'v PeImage<'a>, unreadable: &'v [(u32, u32)]) -> Self {
        Self {
            inner: PeView::new(image),
            unreadable,
        }
    }

    fn readable(&self, rva: u32, len: usize) -> bool {
        let end = u64::from(rva) + len as u64;
        !self
            .unreadable
            .iter()
            .any(|(lo, hi)| u64::from(*lo) < end && u64::from(rva) < u64::from(*hi))
    }
}

impl ImageView for LoadedView<'_, '_> {
    fn image_base(&self) -> u64 {
        self.inner.image_base()
    }
    fn image_size(&self) -> u32 {
        self.inner.image_size()
    }
    fn read(&self, rva: u32, len: usize) -> Option<&[u8]> {
        if self.readable(rva, len) {
            self.inner.read(rva, len)
        } else {
            None
        }
    }
    fn is_function_start(&self, rva: u32) -> bool {
        self.readable(rva, 1) && self.inner.is_function_start(rva)
    }
    fn string_ref(&self, text: &str) -> Result<u32, String> {
        self.inner.string_ref(text)
    }
    fn vtable(&self, type_name: &str) -> Result<u32, String> {
        self.inner.vtable(type_name)
    }
    fn pattern(&self, ida: &str) -> Result<u32, String> {
        self.inner.pattern(ida)
    }
}

/// Runs a `loaded_image` walk over the copy of a running game's module: what the
/// recorder does when the live link asks it to. `unreadable` lists the RVA ranges
/// the copy could not read.
///
/// # Errors
/// The recipe is not a walk, a step fails, a read touches an unreadable range, or
/// an invariant fails.
pub fn run_loaded_walk(
    recipe: &Recipe,
    image: &PeImage<'_>,
    unreadable: &[(u32, u32)],
) -> Result<Rows, String> {
    match &recipe.body {
        Body::Walk {
            steps, invariants, ..
        } => recipe::run(&LoadedView::new(image, unreadable), steps, invariants),
        Body::Label { .. } => Err("a label recipe reads the catalog, not the loaded image".into()),
    }
}

/// The result of a `loaded_image` walk that ran twice in the running game. Both
/// reads must succeed and agree, or the recipe gives no rows: a table still being
/// filled, or a walk that is not stable, is reported as such.
#[must_use]
pub fn live_walk_result(
    recipe: &Recipe,
    first: Result<Rows, String>,
    second: Result<Rows, String>,
) -> RecipeResult {
    let out = match (first, second) {
        (Err(e), _) => Err(e),
        (Ok(_), Err(e)) => Err(format!("repeat: the second read failed: {e}")),
        (Ok(a), Ok(b)) if a != b => Err("repeat: a second read gave different rows".into()),
        (Ok(a), Ok(_)) => Ok(a),
    };
    let (error, columns, rows) = match out {
        Ok(o) => (None, o.columns, o.rows),
        Err(e) => (Some(e), Vec::new(), Vec::new()),
    };
    RecipeResult {
        recipe: recipe.id.clone(),
        role: recipe.role.clone(),
        grade: recipe.grade.clone(),
        hash: recipe.hash.clone(),
        contract: recipe.contract.clone(),
        error,
        columns,
        rows,
    }
}

/// The shape facts of one harvested registry, as a label recipe selects on them.
#[must_use]
pub fn registry_facts(registry: &Registry) -> RegistryFacts {
    let hashed = registry.hashed();
    let wide = registry
        .entries
        .iter()
        .any(|e| matches!(e.name, EntryName::Hash(h) if h > u64::from(u32::MAX)));
    RegistryFacts {
        hashed,
        key_bits: match (hashed, wide) {
            (false, _) => 0,
            (true, true) => 64,
            (true, false) => 32,
        },
        entries: u32::try_from(registry.entries.len()).unwrap_or(u32::MAX),
        call_sites: matches!(registry.shape, RegistryShape::CallSites { .. }),
    }
}

/// The rows a label recipe gives: one per unambiguous entry, `key` (a number for a
/// hashed key, text otherwise) and `function`.
fn label_rows(registry: &Registry) -> Rows {
    let mut rows: Vec<Vec<Cell>> = registry
        .unambiguous_entries()
        .map(|e| {
            let key = match &e.name {
                EntryName::Hash(h) => Cell::Number(*h),
                EntryName::Text(t) => Cell::Text(t.clone()),
            };
            vec![key, Cell::Rva(e.target.0)]
        })
        .collect();
    rows.sort();
    rows.dedup();
    Rows {
        columns: vec!["key".into(), "function".into()],
        rows,
    }
}

/// Which image a recipe needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Needs {
    /// The disk image (and its catalog, for label recipes).
    Disk,
    /// The image as a running game maps it.
    Loaded,
}

/// What one recipe needs to run.
#[must_use]
pub const fn needs(recipe: &Recipe) -> Needs {
    match &recipe.body {
        Body::Walk {
            read_from: ReadFrom::LoadedImage,
            ..
        } => Needs::Loaded,
        _ => Needs::Disk,
    }
}

/// Runs one recipe against one image and its catalog.
///
/// # Errors
/// No registry fits, more than one does, any walk step fails, or any invariant
/// fails. There is no partial output.
pub fn run_recipe(recipe: &Recipe, image: &PeImage<'_>, catalog: &Catalog) -> Result<Rows, String> {
    match &recipe.body {
        Body::Label { select } => {
            let facts: Vec<RegistryFacts> = catalog.registries.iter().map(registry_facts).collect();
            let i = select.pick(&facts)?;
            let rows = label_rows(&catalog.registries[i]);
            if rows.rows.is_empty() {
                return Err("the registry has no unambiguous entries".into());
            }
            Ok(rows)
        }
        Body::Walk {
            steps, invariants, ..
        } => recipe::run(&PeView::new(image), steps, invariants),
    }
}

/// The result of one recipe in a `pack run` report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecipeResult {
    /// Recipe ID.
    pub recipe: String,
    /// Its role.
    pub role: String,
    /// The most its output may claim.
    pub grade: String,
    /// Hash algorithm of the keys, when hashed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hash: Option<String>,
    /// The signature every function of the output shares.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contract: Option<String>,
    /// Why it produced nothing, when it failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Column names.
    pub columns: Vec<String>,
    /// The rows. RVAs of this build: keep the report private.
    pub rows: Vec<Vec<Cell>>,
}

/// A `pack run` report for one build.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackRun {
    /// Always [`PACK_RUN_SCHEMA`].
    pub schema: String,
    /// Pack ID.
    pub pack: String,
    /// Pack version.
    pub version: u32,
    /// SHA-256 of the build.
    pub build: String,
    /// One entry per recipe, in pack order.
    pub recipes: Vec<RecipeResult>,
}

impl PackRun {
    /// Counts only: `(recipe, rows, failed)` for printing and sharing.
    #[must_use]
    pub fn counts(&self) -> Vec<(String, usize, bool)> {
        self.recipes
            .iter()
            .map(|r| (r.recipe.clone(), r.rows.len(), r.error.is_some()))
            .collect()
    }
}

/// Runs every recipe of a pack against one disk image. Recipes that read the
/// loaded image fail with a message that says so; they run through the live link.
#[must_use]
pub fn run_pack(pack: &Pack, file: &[u8], image: &PeImage<'_>, catalog: &Catalog) -> PackRun {
    let recipes = pack
        .recipes
        .iter()
        .map(|r| {
            let out = if needs(r) == Needs::Loaded {
                Err("reads the loaded image: run it in the game with the live_pack_run tool of sledgehammer-mcp (the live link obeys the gate and the pack's hazards)".into())
            } else {
                run_recipe(r, image, catalog)
            };
            let (error, columns, rows) = match out {
                Ok(o) => (None, o.columns, o.rows),
                Err(e) => (Some(e), Vec::new(), Vec::new()),
            };
            RecipeResult {
                recipe: r.id.clone(),
                role: r.role.clone(),
                grade: r.grade.clone(),
                hash: r.hash.clone(),
                contract: r.contract.clone(),
                error,
                columns,
                rows,
            }
        })
        .collect();
    PackRun {
        schema: PACK_RUN_SCHEMA.into(),
        pack: pack.id.clone(),
        version: pack.version,
        build: crate::naming::file_sha256(file),
        recipes,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use sledgehammer_scan::testing::{
        section_rva, Blob, PeBuilder, DEFAULT_IMAGE_BASE, SCN_CODE, SCN_DATA, SCN_RDATA,
    };

    use super::*;
    use crate::catalog::harvest;

    /// A synthetic build: `handlers` functions with unwind data, a unique string
    /// whose single `lea` is followed by `lea rcx, [table]`, and a static table of
    /// `{ u32 hash, u32 pad, u64 handler }` rows ending in a zero handler. `shift`
    /// moves every function, as a patch would.
    pub(crate) fn command_build(shift: usize, hashes: &[u32]) -> (Vec<u8>, Vec<u32>) {
        named_build(shift, hashes, "register console commands")
    }

    /// [`command_build`] with another registrar string, as an unrelated program.
    pub(crate) fn named_build(
        shift: usize,
        hashes: &[u32],
        text_name: &str,
    ) -> (Vec<u8>, Vec<u32>) {
        let text_rva = section_rva(0);
        let rdata_rva = section_rva(1);
        let pdata_rva = section_rva(3);
        let mut text = Blob::code(text_rva, 0x4000);
        let mut rdata = Blob::data(rdata_rva, 0x2000);
        let mut data = Blob::data(section_rva(2), 0x1000);
        rdata.put(0x1F00, &[0x01, 0x04, 0x00, 0x00]);
        let mut pdata = Vec::new();
        // The registrar: lea rdx, [name]; lea rcx, [table]; ret
        let registrar = text.put(0x100 + shift, &[0x48, 0x8D, 0x15, 0, 0, 0, 0]);
        let name = rdata.put_cstr(0x10, text_name);
        let disp = i64::from(name) - (i64::from(registrar) + 7);
        text.put(0x103 + shift, &(disp as i32).to_le_bytes());
        let table = data.rva + 0x100;
        text.put_lea_rcx(0x107 + shift, table);
        text.put(0x10E + shift, &[0xC3]);
        pdata.push((registrar, registrar + 0x0F));
        let mut handlers = Vec::new();
        for (i, hash) in hashes.iter().enumerate() {
            let at = 0x400 + shift + i * 0x40;
            let f = text.put(
                at,
                &[0x48, 0x83, 0xEC, 0x28, 0x90, 0x48, 0x83, 0xC4, 0x28, 0xC3],
            );
            pdata.push((f, f + 10));
            handlers.push(f);
            data.put_u32(0x100 + i * 16, *hash);
            data.put_u64(0x108 + i * 16, DEFAULT_IMAGE_BASE + u64::from(f));
        }
        let mut pd = Blob::data(pdata_rva, pdata.len() * 12);
        for (i, (b, e)) in pdata.iter().enumerate() {
            pd.put_u32(i * 12, *b);
            pd.put_u32(i * 12 + 4, *e);
            pd.put_u32(i * 12 + 8, rdata_rva + 0x1F00);
        }
        let file = PeBuilder::new()
            .section(".text", SCN_CODE, text.bytes)
            .section(".rdata", SCN_RDATA, rdata.bytes)
            .section(".data", SCN_DATA, data.bytes)
            .section(".pdata", SCN_RDATA, pd.bytes)
            .data_directory(3, pdata_rva, (pdata.len() * 12) as u32)
            .build_file();
        (file, handlers)
    }

    /// A pack with one walk recipe for [`command_build`]'s table, and one deliberately
    /// loose recipe that starts at a pattern every build of anything has (`ret`
    /// followed by int3 padding) and reads whatever follows.
    pub(crate) const COMMAND_PACK: &str = r#"{
      "schema": "sledgehammer.engine-pack/1",
      "id": "fixture",
      "version": 1,
      "maintained_in": "fallenclocks/sledgehammer",
      "recognise": [{ "signal": "image_string", "text": "register console commands", "weight": 1 }],
      "min_recognition": 1,
      "sources": [],
      "hashes": [],
      "recipes": [
        {
          "id": "fixture.commands", "role": "console_commands", "domain": "console",
          "origin": ["own"], "grade": "registry_hash", "contract": "fn(ptr)",
          "body": { "kind": "walk", "read_from": "disk_image", "steps": [
            { "step": "string_ref", "text": "register console commands" },
            { "step": "offset", "by": 7 },
            { "step": "rip", "disp_at": 3, "len": 7 },
            { "step": "table", "stride": 16, "count": { "by": "until_zero", "at": 8, "width": 8 }, "max_rows": 256 },
            { "step": "column", "name": "hash", "at": 0, "kind": "u32" },
            { "step": "column", "name": "handler", "at": 8, "kind": "ptr" }
          ], "invariants": [
            { "check": "min_rows", "rows": 3 },
            { "check": "fn_starts", "column": "handler" },
            { "check": "unique", "column": "hash" },
            { "check": "non_zero", "column": "hash" }
          ] },
          "note": "Fixture."
        },
        {
          "id": "fixture.loose", "role": "anything", "domain": "console",
          "origin": ["own"], "grade": "registry_hash",
          "body": { "kind": "walk", "read_from": "disk_image", "steps": [
            { "step": "pattern", "ida": "48 83 EC 28" },
            { "step": "table", "stride": 4, "count": { "by": "fixed", "rows": 1 }, "max_rows": 4 },
            { "step": "column", "name": "word", "at": 0, "kind": "u32" }
          ], "invariants": [{ "check": "min_rows", "rows": 1 }] },
          "note": "Deliberately loose: every handler starts with this pattern."
        },
        {
          "id": "fixture.any-registrar", "role": "console_commands", "domain": "console",
          "origin": ["own"], "grade": "registry_hash",
          "body": { "kind": "walk", "read_from": "disk_image", "steps": [
            { "step": "pattern", "ida": "48 8D 15 ?? ?? ?? ?? 48 8D 0D" },
            { "step": "offset", "by": 7 },
            { "step": "rip", "disp_at": 3, "len": 7 },
            { "step": "table", "stride": 16, "count": { "by": "until_zero", "at": 8, "width": 8 }, "max_rows": 256 },
            { "step": "column", "name": "hash", "at": 0, "kind": "u32" },
            { "step": "column", "name": "handler", "at": 8, "kind": "ptr" }
          ], "invariants": [
            { "check": "min_rows", "rows": 1 },
            { "check": "fn_starts", "column": "handler" }
          ] },
          "note": "Too loose: any program with the same registrar shape passes it."
        }
      ],
      "hazards": [],
      "titles": [],
      "oracles": []
    }"#;

    #[test]
    fn a_walk_recipe_reads_a_real_pe_image() {
        let (file, handlers) = command_build(0, &[0x1111_1111, 0x2222_2222, 0x3333_3333]);
        let image = PeImage::from_file_bytes(&file).unwrap();
        let pack = Pack::parse(COMMAND_PACK.as_bytes()).unwrap();
        let catalog = harvest(&image);
        let rows = run_recipe(&pack.recipes[0], &image, &catalog).unwrap();
        let got: Vec<Cell> = rows
            .column("handler")
            .unwrap()
            .into_iter()
            .cloned()
            .collect();
        assert_eq!(
            got,
            handlers.iter().map(|h| Cell::Rva(*h)).collect::<Vec<_>>()
        );
        // The loose one matches more than once in this build, so it fails here.
        assert!(run_recipe(&pack.recipes[1], &image, &catalog)
            .unwrap_err()
            .contains("ambiguous"));
        let report = run_pack(&pack, &file, &image, &catalog);
        assert_eq!(report.counts()[0], ("fixture.commands".into(), 3, false));
    }

    #[test]
    fn a_label_recipe_needs_exactly_one_registry() {
        let entries = |n: u64, wide: bool| Registry {
            shape: RegistryShape::CallSites {
                function: Rva(0x1000),
            },
            entries: (0..n)
                .map(|i| crate::catalog::RegistryEntry {
                    name: EntryName::Hash(if wide { (1 << 40) + i } else { 0x1000_0000 + i }),
                    target: Rva(0x2000 + 0x10 * i as u32),
                })
                .collect(),
        };
        let facts = registry_facts(&entries(9, false));
        assert_eq!(
            facts,
            RegistryFacts {
                hashed: true,
                key_bits: 32,
                entries: 9,
                call_sites: true
            }
        );
        assert_eq!(registry_facts(&entries(9, true)).key_bits, 64);
        let rows = label_rows(&entries(9, false));
        assert_eq!(rows.columns, ["key", "function"]);
        assert_eq!(rows.rows.len(), 9);
    }

    #[test]
    fn a_loaded_image_recipe_is_not_run_from_disk() {
        let mut pack = Pack::parse(COMMAND_PACK.as_bytes()).unwrap();
        if let Body::Walk { read_from, .. } = &mut pack.recipes[0].body {
            *read_from = ReadFrom::LoadedImage;
        }
        let (file, _) = command_build(0, &[0x1111_1111, 0x2222_2222, 0x3333_3333]);
        let image = PeImage::from_file_bytes(&file).unwrap();
        let report = run_pack(&pack, &file, &image, &harvest(&image));
        assert!(report.recipes[0]
            .error
            .as_deref()
            .unwrap()
            .contains("live link"));
    }

    fn loaded_pack() -> Pack {
        let mut pack = Pack::parse(COMMAND_PACK.as_bytes()).unwrap();
        if let Body::Walk { read_from, .. } = &mut pack.recipes[0].body {
            *read_from = ReadFrom::LoadedImage;
        }
        pack
    }

    #[test]
    fn a_loaded_walk_reads_the_copy_and_refuses_unreadable_pages() {
        let pack = loaded_pack();
        let (file, handlers) = command_build(0, &[0x1111_1111, 0x2222_2222, 0x3333_3333]);
        let image = PeImage::from_file_bytes(&file).unwrap();
        let rows = run_loaded_walk(&pack.recipes[0], &image, &[]).unwrap();
        assert_eq!(rows.rows.len(), handlers.len());
        // The table sits in .data; a hole over it fails the walk instead of reading zeros.
        let data = section_rva(2);
        let err = run_loaded_walk(&pack.recipes[0], &image, &[(data, data + 0x1000)]).unwrap_err();
        assert!(err.contains("step"), "{err}");
        // A hole elsewhere changes nothing.
        let far = section_rva(3) + 0x800;
        assert_eq!(
            run_loaded_walk(&pack.recipes[0], &image, &[(far, far + 0x10)]).unwrap(),
            rows
        );
    }

    #[test]
    fn a_live_walk_needs_two_reads_that_agree() {
        let pack = loaded_pack();
        let recipe = &pack.recipes[0];
        let rows = |n: u64| Rows {
            columns: vec!["hash".into()],
            rows: (0..n).map(|i| vec![Cell::Number(i)]).collect(),
        };
        let same = live_walk_result(recipe, Ok(rows(3)), Ok(rows(3)));
        assert!(same.error.is_none());
        assert_eq!(same.rows.len(), 3);
        let grew = live_walk_result(recipe, Ok(rows(3)), Ok(rows(4)));
        assert!(grew.error.unwrap().contains("repeat"));
        assert!(grew.rows.is_empty());
        let failed = live_walk_result(recipe, Err("step 1: no".into()), Ok(rows(3)));
        assert_eq!(failed.error.as_deref(), Some("step 1: no"));
    }
}
