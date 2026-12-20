//! CLI handler for `sledgehammer-discover goals trace <readiness|rank|freeze|attest|confirm>`.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use serde::Serialize;
use sledgehammer_discover::{
    goals_ops::{GoalWorkspace, GoalWorkspaceConfig},
    goals_trace::{trace_attest, trace_confirm, trace_freeze, trace_rank, trace_readiness},
    offline::read_private_input,
};

const TRACE_USAGE: &str = "\
Usage: sledgehammer-discover goals trace <action> --project <dir> --recordings <dir> [options]

Goal-driven differential action-trace discovery and held-out confirmation.

Actions:
  readiness   Inventory build-matching leaf `.shtrace` sessions & show goal control guidance
                --project <dir> --recordings <dir> [--goal <id>] [--json]
  rank        Score leaf RVAs on labelled training trials (optionally attaches Lead ONLY)
                --project <dir> --recordings <dir> --goal <id> --plan <diff-plan.json>
                [--limit N] [--attach-lead --counterevidence <text> [--exe <game.exe> --auto-sig]] [--redact] [--json]
  freeze      Lock a pre-registered candidate vs. rival prediction before test recordings
                --project <dir> --recordings <dir> --goal <id> --proposal <proposal.json> [--out <frozen.json>] [--json]
  attest      Owner only. Verify the sessions were recorded after freeze, not copied from an archive.
              Check each action, negative and competing trial against its time, uncertainty, cohort and source.
              This records your declaration. File timestamps and label sources cannot prove freshness or behavior.
                --project <dir> --recordings <dir> --goal <id> --plan <frozen-test.json> --confirm-fresh-labels [--json]
  confirm     Compare held-out trials. Only an exact owner-reviewed plan can change goals or log replications.
                --project <dir> --recordings <dir> --goal <id> --plan <frozen-test.json>
                [--exe <game.exe> [--auto-sig]] [--redact] [--json]";

fn print_json<T: Serialize>(value: &T) -> Result<(), String> {
    let text = serde_json::to_string_pretty(value).map_err(|e| e.to_string())?;
    println!("{text}");
    Ok(())
}

pub(crate) fn run_goals_trace(rest: &[String]) -> Result<ExitCode, String> {
    let Some((action, args)) = rest.split_first() else {
        println!("{TRACE_USAGE}");
        return Ok(ExitCode::SUCCESS);
    };
    if matches!(action.as_str(), "-h" | "--help" | "help")
        || args.iter().any(|a| matches!(a.as_str(), "-h" | "--help"))
    {
        println!("{TRACE_USAGE}");
        return Ok(ExitCode::SUCCESS);
    }

    let mut project_dir: Option<PathBuf> = None;
    let mut recordings_dir: Option<PathBuf> = None;
    let mut goal_id: Option<String> = None;
    let mut plan_path: Option<PathBuf> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut exe_path: Option<PathBuf> = None;
    let mut limit: usize = 20;
    let mut confirm_fresh_labels = false;
    let mut attach_lead = false;
    let mut auto_sig = false;
    let mut counterevidence: Option<String> = None;
    let mut redact = false;
    let mut _json_flag = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--project" => {
                i += 1;
                project_dir = Some(PathBuf::from(
                    args.get(i)
                        .ok_or("goals trace: --project needs a directory path")?,
                ));
            }
            "--recordings" => {
                i += 1;
                recordings_dir = Some(PathBuf::from(
                    args.get(i)
                        .ok_or("goals trace: --recordings needs a directory path")?,
                ));
            }
            "--goal" | "--id" => {
                i += 1;
                goal_id = Some(
                    args.get(i)
                        .ok_or("goals trace: --goal needs a goal ID")?
                        .clone(),
                );
            }
            "--plan" | "--proposal" => {
                i += 1;
                plan_path = Some(PathBuf::from(
                    args.get(i)
                        .ok_or("goals trace: --plan/--proposal needs a JSON file path")?,
                ));
            }
            "--out" => {
                i += 1;
                out_path = Some(PathBuf::from(
                    args.get(i)
                        .ok_or("goals trace: --out needs a destination file path")?,
                ));
            }
            "--exe" => {
                i += 1;
                exe_path = Some(PathBuf::from(
                    args.get(i).ok_or("goals trace: --exe needs a file path")?,
                ));
            }
            "--limit" => {
                i += 1;
                let raw = args.get(i).ok_or("goals trace: --limit needs an integer")?;
                limit = raw
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --limit '{raw}'"))?;
            }
            "--confirm-fresh-labels" if action == "attest" => confirm_fresh_labels = true,
            "--attach-lead" => attach_lead = true,
            "--auto-sig" => auto_sig = true,
            "--counterevidence" => {
                i += 1;
                counterevidence = Some(
                    args.get(i)
                        .ok_or("goals trace: --counterevidence needs text")?
                        .clone(),
                );
            }
            "--redact" => redact = true,
            "--json" => _json_flag = true,
            other => return Err(format!("goals trace {action}: unknown option '{other}'")),
        }
        i += 1;
    }

    let project_dir = project_dir.ok_or("goals trace: requires --project <dir>")?;
    let recordings_dir = recordings_dir.ok_or("goals trace: requires --recordings <dir>")?;

    let mut cfg = GoalWorkspaceConfig::offline(project_dir);
    cfg.exe_path = exe_path;
    cfg.redact = redact;
    let mut ws = GoalWorkspace::open(cfg)?;

    let out = match action.as_str() {
        "readiness" => trace_readiness(&mut ws, &recordings_dir, goal_id.as_deref())?,
        "rank" => {
            let gid = goal_id.ok_or("goals trace rank: requires --goal <id>")?;
            let plan = plan_path.ok_or("goals trace rank: requires --plan <diff-plan.json>")?;
            let bytes = read_private_input(Path::new(&plan))?;
            trace_rank(
                &mut ws,
                &recordings_dir,
                &gid,
                &bytes,
                limit,
                attach_lead,
                auto_sig,
                counterevidence.as_deref(),
            )?
        }
        "freeze" => {
            let gid = goal_id.ok_or("goals trace freeze: requires --goal <id>")?;
            let prop =
                plan_path.ok_or("goals trace freeze: requires --proposal <proposal.json>")?;
            let bytes = read_private_input(Path::new(&prop))?;
            trace_freeze(&mut ws, &recordings_dir, &gid, &bytes, out_path.as_deref())?
        }
        "attest" => {
            if !confirm_fresh_labels {
                return Err("Owner review requires --confirm-fresh-labels. Verify collection after freeze and check every action, control, time, uncertainty, cohort and label source against the actual sessions.".into());
            }
            let gid = goal_id.ok_or("goals trace attest: requires --goal <id>")?;
            let plan = plan_path.ok_or("goals trace attest: requires --plan <frozen-test.json>")?;
            trace_attest(&mut ws, &recordings_dir, &gid, &read_private_input(&plan)?)?
        }
        "confirm" => {
            let gid = goal_id.ok_or("goals trace confirm: requires --goal <id>")?;
            let plan =
                plan_path.ok_or("goals trace confirm: requires --plan <frozen-test.json>")?;
            let bytes = read_private_input(Path::new(&plan))?;
            trace_confirm(&mut ws, &recordings_dir, &gid, &bytes, auto_sig)?
        }
        other => {
            return Err(format!(
            "goals trace: unknown action '{other}' (expected readiness, rank, freeze, attest, or confirm)"
        ))
        }
    };

    print_json(&out)?;
    Ok(ExitCode::SUCCESS)
}
