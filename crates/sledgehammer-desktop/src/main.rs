#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]
//! Local project viewer and explicit offline runner. Examples are independent of project input.
mod autopilot;
mod data;
mod demo;
mod framework;
mod imports;
mod patch;
mod profiles;
mod runner;
mod sync;
mod ui;

use eframe::egui;
use std::{
    fs::File,
    path::{Path, PathBuf},
};

fn save_image(path: &Path, image: &egui::ColorImage) -> Result<(), Box<dyn std::error::Error>> {
    let mut encoder = png::Encoder::new(
        File::create_new(path)?,
        image.width() as u32,
        image.height() as u32,
    );
    encoder.set_color(png::ColorType::Rgba);
    encoder.set_depth(png::BitDepth::Eight);
    let mut writer = encoder.write_header()?;
    let rgba: Vec<_> = image.pixels.iter().flat_map(|p| p.to_array()).collect();
    writer.write_image_data(&rgba)?;
    writer.finish()?;
    Ok(())
}

const HELP: &str = "sledgehammer-desktop [--project PATH | --preset SLUG | --demo home|ledger|library|overview] [--maintainer]
    [--smoke --profiles | --smoke --inspect PATH | --smoke --patch-example A|B|C|D]\n    [--smoke | --screenshot NEW.png]
    [--framework-check PATH | --search NAME | --evidence KEY | --baseline DIR | --jobs | --investigate [--page N | --location KEY]]
    [--package DIR --requirements FILE [--parent DIR] [--framework-report FILE] [--filter TEXT] | --doctor FILE | --behavior FILE | --assistant codex|claude|antigravity|local-check [--desktop-activity] | --activity]
    [--publisher-key HEX --signature FILE [--minimum-release N]]
Queries require --smoke --project DIR. Screenshots are limited to Home and examples.";

fn project_root(path: &Path) -> Result<PathBuf, String> {
    if path.is_dir() && !path.join("project.json").exists() {
        return Err("Queries need a saved project folder or project.json. Use --smoke --inspect PATH to preview setup.".into());
    }
    match runner::setup::classify(path)? {
        runner::setup::Route::Project(root) => Ok(root),
        runner::setup::Route::Setup(_) | runner::setup::Route::Choices(_) => Err("This is setup input. Open it in Desktop to create a project, or use --smoke --inspect PATH to preview setup. Queries need a saved project folder or project.json.".into()),
    }
}

fn main() -> Result<(), String> {
    let mut args = std::env::args_os().skip(1);
    let mut root = None;
    let mut demo = None;
    let mut preset = None;
    let mut inspect = None;
    let mut profiles = false;
    let mut screenshot = None;
    let mut maintainer = false;
    let mut smoke = false;
    let mut activity = false;
    let mut page = None;
    let mut location = None;
    let mut query = None;
    let mut example = None;
    let mut options = imports::Options::default();
    let mut seen = std::collections::BTreeSet::new();
    while let Some(arg) = args.next() {
        if !seen.insert(arg.clone()) {
            return Err("Duplicate argument".into());
        }
        let mut next = || {
            args.next()
                .filter(|v| !v.is_empty() && !v.to_string_lossy().starts_with("--"))
                .ok_or_else(|| HELP.to_owned())
        };
        match arg.to_str() {
            Some("--help" | "-h") => {
                println!("{HELP}");
                return Ok(());
            }
            Some("--patch-example") => {
                example = Some(next()?.into_string().map_err(|_| "Invalid release")?)
            }
            Some("--project") => root = Some(PathBuf::from(next()?)),
            Some("--profiles") => profiles = true,
            Some("--inspect") => inspect = Some(PathBuf::from(next()?)),
            Some("--preset") => preset = Some(next()?.into_string().map_err(|_| HELP)?),
            Some("--demo") => {
                demo = Some(match next()?.to_str() {
                    Some("ledger") => ui::Launch::Example(false),
                    Some("home") => ui::Launch::Home,
                    Some("overview") => ui::Launch::Overview,
                    Some("library") => ui::Launch::Example(true),
                    _ => return Err(HELP.into()),
                })
            }
            Some("--screenshot") => screenshot = Some(PathBuf::from(next()?)),
            Some("--maintainer") => maintainer = true,
            Some("--activity") => activity = true,
            Some("--desktop-activity") => options.desktop_activity = true,
            Some("--smoke") => smoke = true,
            Some("--page") => {
                page = Some(
                    next()?
                        .to_str()
                        .and_then(|s| s.parse::<usize>().ok())
                        .filter(|&n| n > 0)
                        .ok_or("Use a positive page number.")?,
                )
            }
            Some("--location") => {
                location = Some(next()?.into_string().map_err(|_| "Invalid location")?)
            }
            Some("--publisher-key") => {
                options.key = next()?.into_string().map_err(|_| "Invalid key")?;
                if options.key.trim().is_empty() {
                    return Err("Empty publisher key".into());
                }
            }
            Some("--signature") => {
                options.signature = next()?.into_string().map_err(|_| "Invalid path")?;
                if options.signature.trim().is_empty() {
                    return Err("Empty signature path".into());
                }
            }
            Some("--minimum-release") => {
                options.floor = next()?.into_string().map_err(|_| "Invalid floor")?;
                if options.floor.trim().is_empty() {
                    return Err("Empty release floor".into());
                }
            }
            Some("--framework-report") => {
                options.framework = next()?.into_string().map_err(|_| "Invalid path")?;
                if options.framework.trim().is_empty() {
                    return Err("Empty framework report path".into());
                }
            }
            Some("--requirements") => {
                options.requirements = next()?.into_string().map_err(|_| "Invalid path")?
            }
            Some("--parent") => {
                options.parent = next()?.into_string().map_err(|_| "Invalid path")?
            }
            Some("--filter") => {
                options.filter = next()?.into_string().map_err(|_| "Invalid text")?
            }
            Some(flag) => {
                let view = match flag {
                    "--framework-check" => data::View::Check,
                    "--package" => data::View::Package,
                    "--doctor" => data::View::Doctor,
                    "--behavior" => data::View::Behavior,
                    "--assistant" => data::View::Assistant,
                    "--search" => data::View::Search,
                    "--evidence" => data::View::Evidence,
                    "--baseline" => data::View::Compare,
                    "--jobs" => data::View::Jobs,
                    "--investigate" => data::View::Investigate,
                    _ => return Err(HELP.into()),
                };
                if query.is_some() {
                    return Err(HELP.into());
                }
                query = Some((
                    view,
                    if view.prompt().is_some() {
                        next()?.into_string().map_err(|_| "Invalid text")?
                    } else {
                        String::new()
                    },
                ));
            }
            _ => return Err(HELP.into()),
        }
    }
    let package = matches!(query, Some((data::View::Package, _)));
    let has = |name: &str| seen.contains(std::ffi::OsStr::new(name));
    if matches!(demo, Some(ui::Launch::Overview)) && !smoke && screenshot.is_none() {
        return Err(
            "Use --demo overview with --smoke or --screenshot NEW.png for a synthetic preview."
                .into(),
        );
    }
    if (profiles && (!smoke || seen.len() != 2))
        || (activity && (!smoke || root.is_none() || seen.len() != 3))
        || (options.desktop_activity
            && (seen.len() != 4
                || !matches!(&query,Some((data::View::Assistant,c)) if matches!(c.as_str(),"codex"|"claude"|"antigravity"|"local-check"))))
        || (matches!(&query, Some((data::View::Assistant,c)) if c=="local-check")
            && !options.desktop_activity)
        || (example.is_some() && (!smoke || seen.len() != 2))
        || ((page.is_some() || location.is_some())
            && !matches!(query, Some((data::View::Investigate, _))))
        || (page.is_some() && location.is_some())
        || location.as_ref().is_some_and(|s| s.trim().is_empty())
        || (!package
            && [
                "--requirements",
                "--parent",
                "--framework-report",
                "--filter",
                "--publisher-key",
                "--signature",
                "--minimum-release",
            ]
            .into_iter()
            .any(has))
        || (package
            && (options.requirements.trim().is_empty()
                || (has("--parent") && options.parent.trim().is_empty())))
        || (has("--publisher-key") != has("--signature"))
        || (has("--minimum-release") && !has("--signature"))
        || [
            root.is_some(),
            demo.is_some(),
            preset.is_some(),
            inspect.is_some(),
        ]
        .into_iter()
        .filter(|v| *v)
        .count()
            > 1
        || (inspect.is_some() && !smoke)
        || (preset.is_some() && screenshot.is_some())
        || (screenshot.is_some() && (smoke || root.is_some()))
        || (query.is_some() && (!smoke || root.is_none()))
    {
        return Err(HELP.into());
    }
    let launch = match (demo, root.as_ref(), preset.as_ref()) {
        (Some(d), _, _) => d,
        (_, Some(p), _) => ui::Launch::Path(p.clone()),
        (_, _, Some(slug)) => ui::Launch::Preset(slug.clone()),
        _ => ui::Launch::Home,
    };
    if smoke {
        if profiles {
            let cards = runner::setup::cards()
                .into_iter()
                .map(|card| card.unwrap_or_else(|error| serde_json::json!({"error":error})))
                .collect::<Vec<_>>();
            println!("{}", serde_json::Value::Array(cards));
        } else if let Some(path) = inspect {
            println!(
                "{}",
                runner::setup::describe(&runner::setup::classify(&path)?)
            );
        } else if let Some(slug) = preset {
            println!(
                "{}",
                runner::setup::describe(&runner::setup::preset(&slug)?)
            );
        } else if root.is_some() || example.is_some() {
            let s = if let Some(release) = example {
                patch::load(
                    &patch::adjacent().ok_or("No adjacent patch example found")?,
                    &release,
                )?
            } else {
                let mut request =
                    data::Request::open(project_root(&root.ok_or("Missing project")?)?);
                if let Some(n) = page {
                    let overview = data::load(&request)?;
                    request.cursor = data::investigation_cursor(&overview, n)?;
                    request.revision = Some(overview.revision);
                    request.offset = (n - 1) * data::LIMIT;
                }
                if let Some((view, input)) = query {
                    request.view = view;
                    request.input = location.unwrap_or(input);
                    request.options = options;
                }
                data::load(&request)?
            };
            if activity {
                let scope = s
                    .activity
                    .as_ref()
                    .ok_or("Reload a valid project before reading activity.")?;
                let sessions = sledgehammer_discover::activity::read(scope)
                    .map_err(|_| "Local activity storage is unavailable.")?;
                println!("{}", serde_json::json!({"sessions":sessions}));
                return Ok(());
            }
            println!(
                "{}",
                serde_json::json!({"exe":s.exe,"build":s.build,"revision":s.revision,"sources":s.sources,"indexed":s.indexed,
                "functions":s.overview.functions,"sessions":s.overview.sessions,"locations":s.overview.locations,
                "scoped":s.overview.scoped,"has_profile":s.overview.has_profile,
                "recorded_framework":s.recorded_framework.as_ref().map(|(framework,profile)|serde_json::json!({"framework_id":framework,"profile_id":profile})),
                "profile":s.profile.as_ref().map(|p|&p.slug),
                "skipped_or_failed":s.missing,"observations":s.observations,"report":format!("{:?}",s.report),
                "headline":s.page.headline,"total":s.page.total,"rows":s.page.rows,"note":s.page.note,"more":s.page.next.is_some()})
            );
            if let data::ResultReport::Invalid(reason) = s.report {
                return Err(reason);
            }
        } else {
            let ctx = egui::Context::default();
            use eframe::App;
            let label = match launch {
                ui::Launch::Example(true) => "Library example",
                ui::Launch::Example(false) => "Ledger lab",
                ui::Launch::Overview => "Project overview",
                _ => "Home",
            };
            let mut desktop = ui::Desktop::new(&ctx, launch, maintainer, None, true);
            let output = ctx.run(egui::RawInput::default(), |ctx| {
                desktop.update(ctx, &mut eframe::Frame::_new_kittest());
            });
            if output.shapes.is_empty() {
                return Err("Empty workspace".into());
            }
            println!("Rendered offline example: {label}");
        }
        return Ok(());
    }
    eframe::run_native(
        "Sledgehammer Desktop",
        eframe::NativeOptions {
            viewport: egui::ViewportBuilder::default()
                .with_inner_size([1120., 760.])
                .with_min_inner_size([840., 540.]),
            ..Default::default()
        },
        Box::new(move |cc| {
            Ok(Box::new(ui::Desktop::new(
                &cc.egui_ctx,
                launch,
                maintainer,
                screenshot,
                false,
            )))
        }),
    )
    .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod fixture;

#[cfg(test)]
mod launcher {
    use super::*;
    #[test]
    fn accepts_manifests_and_explains_misrouted_setup() {
        let tmp = tempfile::tempdir().unwrap();
        let (root, _) = crate::fixture::fixture(tmp.path(), 0);
        assert_eq!(
            project_root(&root.join("project.json")).unwrap(),
            project_root(&root).unwrap()
        );
        let wrong = project_root(&tmp.path().join("source/sample.exe")).unwrap_err();
        assert!(wrong.contains("--smoke --inspect"), "{wrong}");
        let missing = project_root(&tmp.path().join("missing")).unwrap_err();
        assert!(!missing.contains("os error 2"), "{missing}");
    }
}
