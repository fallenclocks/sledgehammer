//! CLI handler for `sledgehammer-discover goals carry`.

use std::path::PathBuf;
use std::process::ExitCode;

use sledgehammer_discover::goal_carry::{carry, Baseline, Options, Report};
use sledgehammer_discover::naming::file_sha256;
use sledgehammer_scan::PeImage;

pub(crate) fn run_goals_carry(rest: &[String]) -> Result<ExitCode, String> {
    let (mut project, mut exe, mut from, mut old_exe) = (None, None, None, None);
    let (mut dry_run, mut json) = (false, false);
    let mut args = rest.iter();
    while let Some(arg) = args.next() {
        let slot = match arg.as_str() {
            "--project" => &mut project,
            "--exe" => &mut exe,
            "--from" => &mut from,
            "--old-exe" => &mut old_exe,
            "--dry-run" => {
                dry_run = true;
                continue;
            }
            "--json" => {
                json = true;
                continue;
            }
            other => return Err(format!("goals carry: unknown option '{other}'")),
        };
        let value = args
            .next()
            .ok_or_else(|| format!("goals carry: {arg} needs a path"))?;
        *slot = Some(PathBuf::from(value));
    }
    let project = project.ok_or("goals carry: requires --project <dir>")?;
    let exe = exe.ok_or("goals carry: requires --exe <game.exe>")?;

    let read = |path: &PathBuf| std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()));
    let bytes = read(&exe)?;
    let build = file_sha256(&bytes);
    let image = PeImage::from_file_bytes(&bytes).map_err(|e| format!("{}: {e}", exe.display()))?;
    let old_bytes = old_exe.as_ref().map(read).transpose()?;
    let old = old_bytes
        .as_ref()
        .map(|b| PeImage::from_file_bytes(b).map(|image| (image, file_sha256(b))))
        .transpose()
        .map_err(|e| format!("goals carry: --old-exe: {e}"))?;

    let report = carry(
        &project,
        &image,
        &build,
        &Options {
            from: from.as_deref(),
            old_exe: old.as_ref().map(|(image, sha)| (image, sha.as_str())),
            dry_run,
            ..Options::default()
        },
    )?;
    if old
        .as_ref()
        .is_some_and(|(_, sha)| report.sources.iter().all(|s| s.build != *sha))
        && !report.sources.is_empty()
    {
        eprintln!("--old-exe is not the build these approvals came from, so it was not used.");
    }
    if !dry_run {
        report.save(&project)?;
    }
    if json {
        let text = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
        println!("{text}");
    } else {
        print(&report);
    }
    Ok(ExitCode::SUCCESS)
}

fn print(report: &Report) {
    println!(
        "{} approvals {}, {} left on hold, {} already approved on this build",
        report.carried.len() + report.copied.len(),
        if report.dry_run {
            "would carry over"
        } else {
            "carried over"
        },
        report.left.len(),
        report.already_approved.len()
    );
    if report.sources.iter().any(|s| s.baseline == Baseline::None) {
        println!(
            "No record of the old build was saved, so only its signatures could be checked. Pass --old-exe if you still have that executable."
        );
    }
    for id in &report.copied {
        println!("  carried  {id}: same executable");
    }
    for goal in &report.carried {
        let kinds: Vec<&str> = goal.carried.evidence().iter().map(|e| e.as_str()).collect();
        println!(
            "  carried  {}: 0x{:X} to 0x{:X} ({}){}",
            goal.goal_id,
            goal.from_value,
            goal.carried.value,
            kinds.join(", "),
            if goal.carried.body_changed == Some(true) {
                "; its code changed, so check its behavior"
            } else {
                ""
            }
        );
    }
    for goal in &report.left {
        println!("  on hold  {}: {}", goal.goal_id, goal.reason);
    }
}
