//! `pack ...` and `identify`: the engine-pack commands of `sledgehammer-discover`.

use std::path::Path;
use std::process::ExitCode;

use sledgehammer_discover::catalog;
use sledgehammer_discover::engine_pack::identify::{identify, InstallFacts};
use sledgehammer_discover::engine_pack::source::Lane;
use sledgehammer_discover::engine_pack::Pack;
use sledgehammer_scan::PeImage;

/// Options shared by the pack commands. `--pack` may repeat.
#[derive(Default)]
struct Opts {
    positional: Vec<String>,
    packs: Vec<String>,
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
            "--install" => out.install = Some(value("--install")?),
            "--title" => out.title = Some(value("--title")?),
            flag if flag.starts_with("--") => return Err(format!("unknown option {flag}")),
            _ => out.positional.push(a.clone()),
        }
    }
    Ok(out)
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
        return Err("pack needs a subcommand: check".into());
    };
    match sub.as_str() {
        "check" => check(rest),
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
    if !o.packs.is_empty() || o.install.is_some() || o.title.is_some() {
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
