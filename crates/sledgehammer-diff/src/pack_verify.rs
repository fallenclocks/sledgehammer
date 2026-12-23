//! `pack verify`: decide, with no person, whether a recipe is knowledge.
//!
//! | Check | What it asks |
//! | --- | --- |
//! | Invariants | The recipe's own checks hold on this build |
//! | Controls | On at least three unrelated programs it produces nothing |
//! | Repeat | A second read of the same build gives the same rows |
//! | Backtest | On every older build given, it produces output |
//! | Agreement | Where `match-builds` carried a function from an older build, the recipe names the same address. Rows that disagree are held back; the rest stands. |
//!
//! A recipe that passes the first three on one build is `single_build`. With older
//! builds that pass too it is `backtested(n)`, `n` counting every build that passed.
//! A failure is `rejected` with the reason. A program given more than once, by the hash of
//! its file, counts once.
//!
//! A `loaded_image` walk is read in the running game by the live link
//! (`live_pack_run`), which runs it twice and keeps the rows only when both reads
//! agree: that is its invariants and repeat. Its report is handed to `pack verify`
//! as [`Build::live`]; the controls then run the same steps over the unrelated
//! programs' files, and older builds count when a report of theirs is given too.
//! For a game whose code is scrambled on disk, a `label` recipe takes the catalog of
//! the in-process harvest instead of the file's: that is the caller's choice of
//! [`Build::catalog`].

use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde::{Deserialize, Serialize};
use sledgehammer_scan::PeImage;

use crate::match_builds::MatchReport;
use sledgehammer_index::catalog::Catalog;
use sledgehammer_index::engine_pack::apply::{needs, run_recipe, Needs, PackRun};
use sledgehammer_index::engine_pack::pack::{Pack, Recipe};
use sledgehammer_index::engine_pack::recipe::{Cell, Rows};

/// Schema identifier of a `pack verify` report.
pub const PACK_VERIFY_SCHEMA: &str = "sledgehammer.pack-verify/1";

/// Fewest unrelated programs a recipe must be tried on.
pub const MIN_CONTROLS: usize = 3;

/// One build as `pack verify` sees it.
pub struct Build<'b, 'a> {
    /// SHA-256 of the file.
    pub sha256: String,
    /// The image.
    pub image: &'b PeImage<'a>,
    /// Its catalog: the file's harvest, or the in-process harvest of the running game
    /// when the code is scrambled on disk.
    pub catalog: &'b Catalog,
    /// What `live_pack_run` read in the running game for this build, if anything.
    pub live: Option<&'b PackRun>,
}

impl Build<'_, '_> {
    /// The rows of `recipe` on this build. A `loaded_image` walk takes them from the
    /// live report (`None` when there is none for this recipe); the rest run here.
    fn rows(&self, recipe: &Recipe) -> Option<Result<Rows, String>> {
        if needs(recipe) == Needs::Loaded {
            let run = self
                .live
                .filter(|r| r.build.eq_ignore_ascii_case(&self.sha256))?;
            let result = run.recipes.iter().find(|r| r.recipe == recipe.id)?;
            return Some(match &result.error {
                Some(e) => Err(e.clone()),
                None => Ok(Rows {
                    columns: result.columns.clone(),
                    rows: result.rows.clone(),
                }),
            });
        }
        Some(run_recipe(recipe, self.image, self.catalog))
    }
}

/// What `pack verify` concluded about one recipe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Verdict {
    /// Passed invariants, controls and repeat on one build.
    SingleBuild,
    /// Also produced output on older builds.
    Backtested {
        /// Builds it passed on, this one included.
        builds: u32,
    },
    /// Failed a check. The recipe stays out of the main pack.
    Rejected {
        /// Which check, and why.
        reason: String,
    },
    /// Not run from files: it reads the loaded image.
    NotRun {
        /// Why.
        reason: String,
    },
}

/// How the recipe did against the match-builds road.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Agreement {
    /// Function cells both roads name.
    pub compared: usize,
    /// Of which agree.
    pub agreed: usize,
    /// Rows held back because the two roads disagree, by row index in this build.
    pub held_rows: Vec<usize>,
}

/// The checks of one recipe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecipeVerify {
    /// Recipe ID.
    pub recipe: String,
    /// The conclusion.
    pub verdict: Verdict,
    /// Rows on this build, when it ran.
    pub rows: usize,
    /// Different controls tried.
    pub controls_run: usize,
    /// Controls that produced output (should be zero).
    pub controls_with_output: usize,
    /// Different older builds tried.
    pub older_run: usize,
    /// Older builds where it produced output.
    pub older_passed: usize,
    /// Against `match-builds`, when a report for an older build was given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agreement: Option<Agreement>,
}

/// A `pack verify` report, keyed by pack version, recipe and build.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackVerify {
    /// Always [`PACK_VERIFY_SCHEMA`].
    pub schema: String,
    /// Pack ID.
    pub pack: String,
    /// Pack version.
    pub version: u32,
    /// SHA-256 of the build verified.
    pub build: String,
    /// SHA-256 of each older build.
    pub older: Vec<String>,
    /// SHA-256 of each control program.
    pub controls: Vec<String>,
    /// One entry per recipe.
    pub recipes: Vec<RecipeVerify>,
}

/// The first column that is not an address: the key rows are paired by across
/// builds. `None` when every column is an address.
fn key_column(rows: &Rows) -> Option<usize> {
    (0..rows.columns.len()).find(|i| {
        rows.rows
            .first()
            .is_some_and(|r| !matches!(r[*i], Cell::Rva(_)))
    })
}

/// Compares the recipe's rows on an older build, carried by `report`, with its rows
/// on this build.
fn agree(old: &Rows, new: &Rows, report: &MatchReport) -> Agreement {
    let mut out = Agreement::default();
    let Some(k) = key_column(new) else {
        return out;
    };
    if old.columns != new.columns {
        return out;
    }
    let carried: HashMap<u32, u32> = report
        .matches
        .iter()
        .filter_map(|m| m.new_rva.map(|n| (m.old_rva, n)))
        .collect();
    let old_by_key: BTreeMap<&Cell, &Vec<Cell>> = old.rows.iter().map(|r| (&r[k], r)).collect();
    let mut held = BTreeSet::new();
    for (i, row) in new.rows.iter().enumerate() {
        let Some(old_row) = old_by_key.get(&row[k]) else {
            continue;
        };
        for (c, cell) in row.iter().enumerate() {
            let (Cell::Rva(now), Cell::Rva(before)) = (cell, &old_row[c]) else {
                continue;
            };
            let Some(carried) = carried.get(before) else {
                continue;
            };
            out.compared += 1;
            if carried == now {
                out.agreed += 1;
            } else {
                held.insert(i);
            }
        }
    }
    out.held_rows = held.into_iter().collect();
    out
}

/// `true` for each of `builds` whose file is not in `seen` yet, and adds it.
fn first_seen(builds: &[Build<'_, '_>], seen: &mut BTreeSet<String>) -> Vec<bool> {
    builds
        .iter()
        .map(|b| seen.insert(b.sha256.to_ascii_lowercase()))
        .collect()
}

/// Verifies one recipe.
///
/// `carried` pairs an index into `older` with the `match-builds` report from that
/// build to this one.
#[must_use]
pub fn verify_recipe(
    recipe: &Recipe,
    current: &Build<'_, '_>,
    older: &[Build<'_, '_>],
    controls: &[Build<'_, '_>],
    carried: Option<(usize, &MatchReport)>,
) -> RecipeVerify {
    let mut out = RecipeVerify {
        recipe: recipe.id.clone(),
        verdict: Verdict::SingleBuild,
        rows: 0,
        controls_run: 0,
        controls_with_output: 0,
        older_run: 0,
        older_passed: 0,
        agreement: None,
    };
    let reject = |mut out: RecipeVerify, reason: String| {
        out.verdict = Verdict::Rejected { reason };
        out
    };
    let loaded = needs(recipe) == Needs::Loaded;
    let Some(first) = current.rows(recipe) else {
        out.verdict = Verdict::NotRun {
            reason: "reads the loaded image: run live_pack_run in the game and pass its report with --live-report".into(),
        };
        return out;
    };
    let first = match first {
        Ok(rows) => rows,
        Err(e) => return reject(out, format!("invariants: {e}")),
    };
    out.rows = first.rows.len();
    let mut seen = BTreeSet::from([current.sha256.to_ascii_lowercase()]);
    let new_older = first_seen(older, &mut seen);
    let new_controls = first_seen(controls, &mut seen);
    out.controls_run = new_controls.iter().filter(|new| **new).count();
    out.controls_with_output = controls
        .iter()
        .zip(&new_controls)
        .filter(|(c, new)| **new && run_recipe(recipe, c.image, c.catalog).is_ok())
        .count();
    if out.controls_run < MIN_CONTROLS {
        let n = out.controls_run;
        return reject(
            out,
            format!("controls: {n} different program(s) run, at least {MIN_CONTROLS} needed"),
        );
    }
    if out.controls_with_output > 0 {
        let n = out.controls_with_output;
        return reject(
            out,
            format!(
                "controls: produced output on {n} unrelated program(s); the locator is too loose"
            ),
        );
    }
    // A live report holds rows only when two reads in the game agreed.
    if !loaded {
        match run_recipe(recipe, current.image, current.catalog) {
            Ok(again) if again == first => {}
            _ => return reject(out, "repeat: a second read gave different rows".into()),
        }
    }
    out.older_run = new_older.iter().filter(|new| **new).count();
    let mut older_rows = Vec::with_capacity(older.len());
    for (build, new) in older.iter().zip(&new_older) {
        let rows = build.rows(recipe).and_then(Result::ok);
        out.older_passed += usize::from(*new && rows.is_some());
        older_rows.push(rows);
    }
    if out.older_passed < out.older_run {
        let (run, failed) = (out.older_run, out.older_run - out.older_passed);
        return reject(
            out,
            format!("backtest: no output on {failed} of {run} older build(s)"),
        );
    }
    if let Some((i, report)) = carried {
        if let Some(Some(old)) = older_rows.get(i) {
            out.agreement = Some(agree(old, &first, report));
        }
    }
    if out.older_run > 0 {
        out.verdict = Verdict::Backtested {
            builds: u32::try_from(out.older_run + 1).unwrap_or(u32::MAX),
        };
    }
    out
}

/// Verifies every recipe of a pack.
#[must_use]
pub fn verify_pack(
    pack: &Pack,
    current: &Build<'_, '_>,
    older: &[Build<'_, '_>],
    controls: &[Build<'_, '_>],
    carried: Option<(usize, &MatchReport)>,
) -> PackVerify {
    PackVerify {
        schema: PACK_VERIFY_SCHEMA.into(),
        pack: pack.id.clone(),
        version: pack.version,
        build: current.sha256.clone(),
        older: older.iter().map(|b| b.sha256.clone()).collect(),
        controls: controls.iter().map(|b| b.sha256.clone()).collect(),
        recipes: pack
            .recipes
            .iter()
            .map(|r| verify_recipe(r, current, older, controls, carried))
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use sledgehammer_scan::testing::{
        call_graph_game, sample_game, section_rva, Blob, PeBuilder, DEFAULT_IMAGE_BASE, SCN_CODE,
        SCN_DATA, SCN_RDATA,
    };

    use super::*;
    use crate::match_builds::{MatchCounts, MatchEntry, MatchReason};
    use sledgehammer_index::catalog::harvest;
    use sledgehammer_index::naming::file_sha256;

    const HASHES: [u32; 4] = [0x1111_1111, 0x2222_2222, 0x3333_3333, 0x4444_4444];

    fn command_build(shift: usize, hashes: &[u32]) -> (Vec<u8>, Vec<u32>) {
        named_build(shift, hashes, "register console commands")
    }

    fn named_build(shift: usize, hashes: &[u32], text_name: &str) -> (Vec<u8>, Vec<u32>) {
        let text_rva = section_rva(0);
        let rdata_rva = section_rva(1);
        let pdata_rva = section_rva(3);
        let mut text = Blob::code(text_rva, 0x4000);
        let mut rdata = Blob::data(rdata_rva, 0x2000);
        let mut data = Blob::data(section_rva(2), 0x1000);
        rdata.put(0x1F00, &[0x01, 0x04, 0x00, 0x00]);
        let mut pdata = Vec::new();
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

    const COMMAND_PACK: &str = r#"{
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

    struct Owned {
        file: Vec<u8>,
    }

    fn owned(file: Vec<u8>) -> Owned {
        Owned { file }
    }

    impl Build<'_, '_> {
        /// The same build once more.
        fn same(&self) -> Self {
            Self {
                sha256: self.sha256.clone(),
                ..*self
            }
        }
    }

    /// Parses and harvests each file, then calls `f` with the builds.
    fn with_builds<R>(files: &[Owned], f: impl FnOnce(&[Build<'_, '_>]) -> R) -> R {
        let images: Vec<PeImage<'_>> = files
            .iter()
            .map(|o| PeImage::from_file_bytes(&o.file).unwrap())
            .collect();
        let catalogs: Vec<Catalog> = images.iter().map(harvest).collect();
        let builds: Vec<Build<'_, '_>> = files
            .iter()
            .zip(&images)
            .zip(&catalogs)
            .map(|((o, image), catalog)| Build {
                sha256: file_sha256(&o.file),
                image,
                catalog,
                live: None,
            })
            .collect();
        f(&builds)
    }

    /// Current build, older build, then three controls.
    fn fixture() -> (Vec<Owned>, Vec<u32>, Vec<u32>) {
        let (now, now_fns) = command_build(0x80, &HASHES);
        let (before, before_fns) = command_build(0, &HASHES);
        let other = named_build(0, &[0x5555_5555, 0x6666_6666], "register other things").0;
        (
            vec![
                owned(now),
                owned(before),
                owned(other),
                owned(sample_game(0, false, false).builder.build_file()),
                owned(call_graph_game().file),
            ],
            now_fns,
            before_fns,
        )
    }

    #[test]
    fn a_good_recipe_is_backtested_on_two_builds_and_a_loose_one_is_rejected() {
        let pack = Pack::parse(COMMAND_PACK.as_bytes()).unwrap();
        let (files, _, _) = fixture();
        let report = with_builds(&files, |b| {
            verify_pack(&pack, &b[0], &b[1..2], &b[2..5], None)
        });
        let by_id: HashMap<&str, &RecipeVerify> = report
            .recipes
            .iter()
            .map(|r| (r.recipe.as_str(), r))
            .collect();
        let good = by_id["fixture.commands"];
        assert_eq!(good.verdict, Verdict::Backtested { builds: 2 }, "{good:?}");
        assert_eq!((good.rows, good.controls_with_output), (4, 0));
        // Ambiguous on the build itself.
        assert!(matches!(
            &by_id["fixture.loose"].verdict,
            Verdict::Rejected { reason } if reason.starts_with("invariants")
        ));
        // Passes on the build, but also on an unrelated program.
        let loose = by_id["fixture.any-registrar"];
        assert!(
            matches!(&loose.verdict, Verdict::Rejected { reason } if reason.starts_with("controls")),
            "{loose:?}"
        );
        assert!(loose.controls_with_output >= 1);
    }

    #[test]
    fn too_few_controls_and_a_failed_backtest_reject() {
        let pack = Pack::parse(COMMAND_PACK.as_bytes()).unwrap();
        let (mut files, _, _) = fixture();
        let lacking = named_build(0x40, &[0x7777_7777, 0x8888_8888], "another program").0;
        files.push(owned(lacking));
        with_builds(&files, |b| {
            let few = verify_recipe(&pack.recipes[0], &b[0], &[], &b[2..4], None);
            assert!(
                matches!(&few.verdict, Verdict::Rejected { reason } if reason.contains("at least 3"))
            );
            let single = verify_recipe(&pack.recipes[0], &b[0], &[], &b[2..5], None);
            assert_eq!(single.verdict, Verdict::SingleBuild);
            // An "older build" that lacks the table.
            let backtest = verify_recipe(&pack.recipes[0], &b[0], &b[5..6], &b[2..5], None);
            assert!(
                matches!(&backtest.verdict, Verdict::Rejected { reason } if reason.starts_with("backtest"))
            );
        });
    }

    #[test]
    fn a_program_given_twice_counts_once() {
        let pack = Pack::parse(COMMAND_PACK.as_bytes()).unwrap();
        let recipe = &pack.recipes[0];
        let (mut files, _, _) = fixture();
        for again in [2, 2, 1] {
            files.push(owned(files[again].file.clone()));
        }
        with_builds(&files, |b| {
            // One control three times over, and a control that is the build itself.
            for controls in [&[2, 5, 6][..], &[2, 3, 0], &[2, 3, 1]] {
                let controls: Vec<Build<'_, '_>> = controls.iter().map(|&i| b[i].same()).collect();
                let few = verify_recipe(recipe, &b[0], &b[1..2], &controls, None);
                assert!(
                    matches!(&few.verdict, Verdict::Rejected { reason } if reason.contains("at least 3")),
                    "{few:?}"
                );
            }
            // The build itself is not an older build, and one older build is not two.
            let itself = verify_recipe(recipe, &b[0], &b[0..1], &b[2..5], None);
            assert_eq!(itself.verdict, Verdict::SingleBuild);
            let older = [b[1].same(), b[7].same()];
            let twice = verify_recipe(recipe, &b[0], &older, &b[2..5], None);
            assert_eq!(twice.verdict, Verdict::Backtested { builds: 2 });
        });
    }

    #[test]
    fn rows_where_the_two_roads_disagree_are_held_and_the_rest_stand() {
        let pack = Pack::parse(COMMAND_PACK.as_bytes()).unwrap();
        let (files, now, before) = fixture();
        let entry = |old: u32, new: u32| MatchEntry {
            old_rva: old,
            new_rva: Some(new),
            old_id: None,
            reason: MatchReason::ExactFingerprint,
            score: 100,
            confidence_margin: 10,
            leaf: false,
        };
        // match-builds carries handlers 0, 1, 2 right, and sends 3 to handler 2.
        let report = MatchReport {
            schema: String::new(),
            old_build: String::new(),
            new_build: String::new(),
            counts: MatchCounts::default(),
            matches: vec![
                entry(before[0], now[0]),
                entry(before[1], now[1]),
                entry(before[2], now[2]),
                entry(before[3], now[2]),
            ],
        };
        let v = with_builds(&files, |b| {
            verify_recipe(
                &pack.recipes[0],
                &b[0],
                &b[1..2],
                &b[2..5],
                Some((0, &report)),
            )
        });
        assert_eq!(v.verdict, Verdict::Backtested { builds: 2 });
        assert_eq!(
            v.agreement,
            Some(Agreement {
                compared: 4,
                agreed: 3,
                held_rows: vec![3],
            })
        );
    }

    /// The pack with every walk switched to `loaded_image`.
    fn loaded_pack() -> Pack {
        let mut pack = Pack::parse(COMMAND_PACK.as_bytes()).unwrap();
        for r in &mut pack.recipes {
            if let sledgehammer_index::engine_pack::pack::Body::Walk { read_from, .. } = &mut r.body
            {
                *read_from = sledgehammer_index::engine_pack::pack::ReadFrom::LoadedImage;
            }
        }
        pack
    }

    /// What `live_pack_run` would have written for one build.
    fn live_report(pack: &Pack, build: &Build<'_, '_>) -> PackRun {
        use sledgehammer_index::engine_pack::apply::{
            live_walk_result, run_loaded_walk, PACK_RUN_SCHEMA,
        };
        PackRun {
            schema: PACK_RUN_SCHEMA.into(),
            pack: pack.id.clone(),
            version: pack.version,
            build: build.sha256.clone(),
            recipes: pack
                .recipes
                .iter()
                .map(|r| {
                    let read = || run_loaded_walk(r, build.image, &[]);
                    live_walk_result(r, read(), read())
                })
                .collect(),
        }
    }

    #[test]
    fn a_loaded_walk_is_verified_from_its_live_report_and_disk_controls() {
        let pack = loaded_pack();
        let (files, _, _) = fixture();
        with_builds(&files, |b| {
            // Without a report nothing runs.
            let none = verify_recipe(&pack.recipes[0], &b[0], &b[1..2], &b[2..5], None);
            assert!(
                matches!(&none.verdict, Verdict::NotRun { reason } if reason.contains("--live-report")),
                "{none:?}"
            );
            let now = live_report(&pack, &b[0]);
            let before = live_report(&pack, &b[1]);
            let current = Build {
                sha256: b[0].sha256.clone(),
                image: b[0].image,
                catalog: b[0].catalog,
                live: Some(&now),
            };
            let older = Build {
                sha256: b[1].sha256.clone(),
                image: b[1].image,
                catalog: b[1].catalog,
                live: Some(&before),
            };
            let report = verify_pack(
                &pack,
                &current,
                std::slice::from_ref(&older),
                &b[2..5],
                None,
            );
            let good = &report.recipes[0];
            assert_eq!(good.verdict, Verdict::Backtested { builds: 2 }, "{good:?}");
            assert_eq!((good.rows, good.controls_with_output), (4, 0));
            // The loose registrar recipe reads fine in the game, and the controls on
            // disk still catch it.
            assert!(matches!(
                &report.recipes[2].verdict,
                Verdict::Rejected { reason } if reason.starts_with("controls")
            ));
            // An older build with no live report fails the backtest.
            let older_blind = verify_recipe(&pack.recipes[0], &current, &b[1..2], &b[2..5], None);
            assert!(matches!(
                &older_blind.verdict,
                Verdict::Rejected { reason } if reason.starts_with("backtest")
            ));
            // A report of another build is not used.
            let wrong = Build {
                sha256: b[0].sha256.clone(),
                image: b[0].image,
                catalog: b[0].catalog,
                live: Some(&before),
            };
            assert!(matches!(
                verify_recipe(&pack.recipes[0], &wrong, &[], &b[2..5], None).verdict,
                Verdict::NotRun { .. }
            ));
        });
    }
}
