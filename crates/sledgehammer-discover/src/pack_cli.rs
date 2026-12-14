//! `pack ...` and `identify`: the engine-pack commands of `sledgehammer-discover`.

use std::path::Path;
use std::process::ExitCode;

use sledgehammer_discover::catalog;
use sledgehammer_discover::engine_pack::apply::{run_pack as run_recipes, PackRun};
use sledgehammer_discover::engine_pack::identify::{identify, InstallFacts};
use sledgehammer_discover::engine_pack::source::Lane;
use sledgehammer_discover::engine_pack::Pack;
use sledgehammer_scan::PeImage;

/// Options shared by the pack commands. `--pack` may repeat.
#[derive(Default)]
struct Opts {
    positional: Vec<String>,
    packs: Vec<String>,
    exe: Option<String>,
    older: Vec<String>,
    controls: Vec<String>,
    carried: Option<String>,
    harvest: Option<String>,
    live_reports: Vec<String>,
    out: Option<String>,
    install: Option<String>,
    title: Option<String>,
    json: bool,
}

fn parse(args: &[String]) -> Result<Opts, String> {
    let mut out = Opts::default();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut value = |name: &str| {
            it.next()
                .cloned()
                .ok_or_else(|| format!("{name} needs a value"))
        };
        match a.as_str() {
            "--json" => out.json = true,
            "--pack" => out.packs.push(value("--pack")?),
            "--exe" => out.exe = Some(value("--exe")?),
            "--older" => out.older.push(value("--older")?),
            "--control" => out.controls.push(value("--control")?),
            "--carried" => out.carried = Some(value("--carried")?),
            "--harvest" => out.harvest = Some(value("--harvest")?),
            "--live-report" => out.live_reports.push(value("--live-report")?),
            "--out" => out.out = Some(value("--out")?),
            "--install" => out.install = Some(value("--install")?),
            "--title" => out.title = Some(value("--title")?),
            flag if flag.starts_with("--") => return Err(format!("unknown option {flag}")),
            _ => out.positional.push(a.clone()),
        }
    }
    Ok(out)
}

fn one_pack(o: &Opts, what: &str) -> Result<Pack, String> {
    match o.packs.as_slice() {
        [one] => load(one),
        _ => Err(format!("{what} needs exactly one --pack <pack.json>")),
    }
}

fn write_private<T: serde::Serialize>(path: &str, value: &T) -> Result<(), String> {
    let text = serde_json::to_string_pretty(value).map_err(|e| e.to_string())?;
    std::fs::write(path, text + "\n").map_err(|e| format!("{path}: {e}"))
}

/// `pack run --pack <p> --exe <game.exe> [--out <run.json>]`
fn run(args: &[String]) -> Result<ExitCode, String> {
    let o = parse(args)?;
    let pack = one_pack(&o, "pack run")?;
    let exe = o.exe.as_deref().ok_or("pack run needs --exe <game.exe>")?;
    let bytes = std::fs::read(exe).map_err(|e| format!("{exe}: {e}"))?;
    let image = PeImage::from_file_bytes(&bytes).map_err(|e| format!("{exe}: {e}"))?;
    let cat = catalog::harvest(&image);
    let report = run_recipes(&pack, &bytes, &image, &cat);
    if let Some(out) = &o.out {
        write_private(out, &report)?;
    }
    let counts: Vec<serde_json::Value> = report
        .recipes
        .iter()
        .map(|r| {
            serde_json::json!({
                "recipe": r.recipe,
                "role": r.role,
                "rows": r.rows.len(),
                "ok": r.error.is_none(),
                "error": r.error,
            })
        })
        .collect();
    if o.json {
        print(
            &serde_json::json!({ "pack": report.pack, "version": report.version, "recipes": counts }),
        )?;
    } else {
        for r in &report.recipes {
            match &r.error {
                None => println!("ok   {}: {} rows ({})", r.recipe, r.rows.len(), r.role),
                Some(e) => println!("FAIL {}: {e}", r.recipe),
            }
        }
        if o.out.is_none() {
            println!("(rows not written: pass --out <run.json>; the file holds this build's RVAs, keep it private)");
        }
    }
    let failed = report.recipes.iter().any(|r| r.error.is_some());
    Ok(if failed {
        ExitCode::from(2)
    } else {
        ExitCode::SUCCESS
    })
}

struct Loaded {
    bytes: Vec<u8>,
}

fn read_all(paths: &[String]) -> Result<Vec<Loaded>, String> {
    paths
        .iter()
        .map(|p| {
            std::fs::read(p)
                .map(|bytes| Loaded { bytes })
                .map_err(|e| format!("{p}: {e}"))
        })
        .collect()
}

/// `pack verify --pack <p> --exe <game.exe> --control <a.exe> --control <b.exe>
/// --control <c.exe> [--older <old.exe>]... [--carried <match-report.json>]
/// [--harvest <harvest.json>] [--live-report <pack-run.json>]... [--out <verify.json>]`
///
/// `--harvest` gives `--exe` the catalog of an in-process harvest of the running game
/// (`harvest-*.json`), for a game whose code is scrambled on disk. `--live-report`
/// gives the rows `live_pack_run` read in the game, for `loaded_image` walks; each
/// report applies to the build whose hash it carries (`--exe` or an `--older`).
fn verify(args: &[String]) -> Result<ExitCode, String> {
    use sledgehammer_discover::engine_pack::verify::{verify_pack, Build, Verdict, MIN_CONTROLS};
    use sledgehammer_discover::match_builds::MatchReport;

    let o = parse(args)?;
    let pack = one_pack(&o, "pack verify")?;
    let exe = o.exe.clone().ok_or("pack verify needs --exe <game.exe>")?;
    if o.controls.len() < MIN_CONTROLS {
        return Err(format!(
            "pack verify needs at least {MIN_CONTROLS} --control programs unrelated to the game"
        ));
    }
    let mut paths = vec![exe];
    paths.extend(o.older.iter().cloned());
    paths.extend(o.controls.iter().cloned());
    let files = read_all(&paths)?;
    let images = files
        .iter()
        .zip(&paths)
        .map(|(f, p)| PeImage::from_file_bytes(&f.bytes).map_err(|e| format!("{p}: {e}")))
        .collect::<Result<Vec<_>, _>>()?;
    let shas: Vec<String> = files
        .iter()
        .map(|f| sledgehammer_discover::naming::file_sha256(&f.bytes))
        .collect();
    let mut catalogs: Vec<_> = images.iter().map(catalog::harvest).collect();
    if let Some(path) = &o.harvest {
        let bytes = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
        let harvest: sledgehammer_discover::live::Harvest = serde_json::from_slice(&bytes)
            .map_err(|e| format!("{path}: not a harvest file: {e}"))?;
        harvest
            .check(&shas[0])
            .map_err(|e| format!("--harvest {path}: {e}"))?;
        catalogs[0] = harvest.catalog;
    }
    let live_runs = o
        .live_reports
        .iter()
        .map(|p| -> Result<PackRun, String> {
            let bytes = std::fs::read(p).map_err(|e| format!("{p}: {e}"))?;
            // live_pack_run writes one run per recognising pack.
            let runs: Vec<PackRun> = serde_json::from_slice(&bytes)
                .or_else(|_| serde_json::from_slice(&bytes).map(|r: PackRun| vec![r]))
                .map_err(|e| format!("{p}: not a pack-run report: {e}"))?;
            let mut runs = runs.into_iter().filter(|r| r.pack == pack.id);
            let run = runs
                .next()
                .ok_or_else(|| format!("{p}: no run of pack {}", pack.id))?;
            if run.version != pack.version {
                return Err(format!(
                    "{p}: run of pack version {}, this is version {}",
                    run.version, pack.version
                ));
            }
            if !shas
                .iter()
                .take(1 + o.older.len())
                .any(|s| s.eq_ignore_ascii_case(&run.build))
            {
                return Err(format!("{p}: its build is neither --exe nor an --older"));
            }
            Ok(run)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let builds: Vec<Build<'_, '_>> = shas
        .iter()
        .zip(&images)
        .zip(&catalogs)
        .map(|((sha, image), catalog)| Build {
            sha256: sha.clone(),
            image,
            catalog,
            live: live_runs.iter().find(|r| r.build.eq_ignore_ascii_case(sha)),
        })
        .collect();
    let (current, rest) = builds.split_first().ok_or("no build")?;
    let (older, controls) = rest.split_at(o.older.len());
    let report_file = o
        .carried
        .as_ref()
        .map(|p| -> Result<MatchReport, String> {
            let text = std::fs::read(p).map_err(|e| format!("{p}: {e}"))?;
            serde_json::from_slice(&text).map_err(|e| format!("{p}: {e}"))
        })
        .transpose()?;
    let carried = match &report_file {
        None => None,
        Some(r) => {
            if r.new_build != current.sha256 {
                return Err("--carried: the match report's new build is not --exe".into());
            }
            let i = older
                .iter()
                .position(|b| b.sha256 == r.old_build)
                .ok_or("--carried: the match report's old build is not one of --older")?;
            Some((i, r))
        }
    };
    let report = verify_pack(&pack, current, older, controls, carried);
    if let Some(out) = &o.out {
        write_private(out, &report)?;
    }
    if o.json {
        print(&report.recipes)?;
    } else {
        for r in &report.recipes {
            let verdict = match &r.verdict {
                Verdict::SingleBuild => "single_build".to_owned(),
                Verdict::Backtested { builds } => format!("backtested({builds})"),
                Verdict::Rejected { reason } => format!("rejected: {reason}"),
                Verdict::NotRun { reason } => format!("not run: {reason}"),
            };
            print!("{}: {verdict}", r.recipe);
            if let Some(a) = &r.agreement {
                print!(
                    "; agreement {}/{} with match-builds, {} row(s) held",
                    a.agreed,
                    a.compared,
                    a.held_rows.len()
                );
            }
            println!();
        }
    }
    let rejected = report
        .recipes
        .iter()
        .any(|r| matches!(r.verdict, Verdict::Rejected { .. }));
    Ok(if rejected {
        ExitCode::from(2)
    } else {
        ExitCode::SUCCESS
    })
}

/// Reads and checks one pack file.
pub fn load(path: &str) -> Result<Pack, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    Pack::parse(&bytes).map_err(|e| format!("{path}: {e}"))
}

fn print<T: serde::Serialize>(value: &T) -> Result<(), String> {
    println!(
        "{}",
        serde_json::to_string_pretty(value).map_err(|e| e.to_string())?
    );
    Ok(())
}

/// `pack <check> ...`
pub fn run_pack(args: &[String]) -> Result<ExitCode, String> {
    let Some((sub, rest)) = args.split_first() else {
        return Err("pack needs a subcommand: check, run, verify or notices".into());
    };
    match sub.as_str() {
        "check" => check(rest),
        "run" => run(rest),
        "verify" => verify(rest),
        "notices" => {
            let o = parse(rest)?;
            if o.positional.is_empty() {
                return Err("pack notices needs at least one pack file".into());
            }
            let packs = o
                .positional
                .iter()
                .map(|p| load(p))
                .collect::<Result<Vec<_>, _>>()?;
            let refs: Vec<&Pack> = packs.iter().collect();
            print!(
                "{}",
                sledgehammer_discover::engine_pack::source::notices(&refs)
            );
            Ok(ExitCode::SUCCESS)
        }
        other => Err(format!("unknown pack subcommand '{other}'")),
    }
}

#[derive(serde::Serialize)]
struct Checked {
    path: String,
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    version: Option<u32>,
    sources: usize,
    refused_sources: usize,
    recipes: usize,
    hazards: usize,
    titles: usize,
    oracles: usize,
}

fn check(args: &[String]) -> Result<ExitCode, String> {
    let o = parse(args)?;
    if !o.packs.is_empty() || o.install.is_some() || o.title.is_some() || o.exe.is_some() {
        return Err("pack check takes pack files as plain arguments".into());
    }
    if o.positional.is_empty() {
        return Err("pack check needs at least one pack file".into());
    }
    let mut all_ok = true;
    let mut out = Vec::new();
    for path in &o.positional {
        let row = match load(path) {
            Ok(p) => Checked {
                path: path.clone(),
                ok: true,
                error: None,
                id: Some(p.id.clone()),
                version: Some(p.version),
                sources: p.sources.len(),
                refused_sources: p
                    .sources
                    .iter()
                    .filter(|s| s.lane == Lane::Forbidden)
                    .count(),
                recipes: p.recipes.len(),
                hazards: p.hazards.len(),
                titles: p.titles.len(),
                oracles: p.oracles.len(),
            },
            Err(e) => {
                all_ok = false;
                Checked {
                    path: path.clone(),
                    ok: false,
                    error: Some(e),
                    id: None,
                    version: None,
                    sources: 0,
                    refused_sources: 0,
                    recipes: 0,
                    hazards: 0,
                    titles: 0,
                    oracles: 0,
                }
            }
        };
        out.push(row);
    }
    if o.json {
        print(&out)?;
    } else {
        for r in &out {
            match (&r.error, &r.id) {
                (Some(e), _) => println!("FAIL {e}"),
                (None, Some(id)) => println!(
                    "ok   {} v{}: {} sources ({} refused), {} recipes, {} hazards, {} titles, {} oracles",
                    id,
                    r.version.unwrap_or_default(),
                    r.sources,
                    r.refused_sources,
                    r.recipes,
                    r.hazards,
                    r.titles,
                    r.oracles
                ),
                (None, None) => {}
            }
        }
    }
    Ok(if all_ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

/// `identify <game.exe> --pack <p.json>... [--install <root>] [--title <id>]`
pub fn run_identify(args: &[String]) -> Result<ExitCode, String> {
    let o = parse(args)?;
    let [exe] = o.positional.as_slice() else {
        return Err("identify takes one EXE path".into());
    };
    if o.packs.is_empty() {
        return Err("identify needs at least one --pack <pack.json>".into());
    }
    let packs = o
        .packs
        .iter()
        .map(|p| load(p))
        .collect::<Result<Vec<_>, _>>()?;
    let bytes = std::fs::read(exe).map_err(|e| format!("{exe}: {e}"))?;
    let image = PeImage::from_file_bytes(&bytes).map_err(|e| format!("{exe}: {e}"))?;
    let cat = catalog::harvest(&image);
    let mut facts = InstallFacts::from_image(&image, &cat);
    if let Some(root) = &o.install {
        facts.add_install(Path::new(root))?;
    }
    let name = Path::new(exe)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();
    let report = identify(
        &bytes,
        &image,
        &facts,
        o.install.is_some(),
        &packs,
        name,
        o.title.as_deref(),
    )?;
    if o.json {
        print(&report)?;
    } else {
        if let Some(t) = &report.tools {
            println!(
                "tools: linker {} (generation {}), {} tool builds in the Rich record",
                t.linker,
                t.generation,
                t.tool_builds
                    .map_or_else(|| "no".to_owned(), |n| n.to_string())
            );
        }
        println!(
            "code: {} functions with unwind data, {:.1}% of code bytes opaque on disk, readable on disk: {}",
            report.code.runtime_functions,
            report.code.opaque_share * 100.0,
            if report.code.readable_on_disk { "yes" } else { "no" }
        );
        for m in &report.packs {
            let effects: Vec<String> = m
                .effects
                .iter()
                .map(|e| {
                    serde_json::to_value(e)
                        .ok()
                        .and_then(|v| v.as_str().map(str::to_owned))
                        .unwrap_or_default()
                })
                .collect();
            println!(
                "pack {} v{}: {}/{} points, {}{}{}",
                m.pack,
                m.version,
                m.score,
                m.min_recognition,
                if m.applies {
                    "applies"
                } else {
                    "does not apply"
                },
                m.title
                    .as_ref()
                    .map_or_else(String::new, |t| format!(", title {t}")),
                if effects.is_empty() {
                    String::new()
                } else {
                    format!(", hazards: {}", effects.join(", "))
                }
            );
        }
        if o.install.is_none() {
            println!("(no --install folder: file signals were not checked)");
        }
    }
    Ok(ExitCode::SUCCESS)
}
