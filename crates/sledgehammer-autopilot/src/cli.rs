//! The `sledgehammer-autopilot` command. `sledgehammer-discover autopilot ...` forwards
//! here with the same arguments and exit code.
//!
//! Every command but `init` prints JSON on stdout. Exit codes: 0 done, 1 error, 2 the
//! run paused or stopped (or, for `plan`, would stop at preflight or recon).

use std::path::{Path, PathBuf};

use serde_json::{json, Value};
use sledgehammer_discover::attest::{parse_untrusted, AttestationForm, CLI_DEFAULT_PERSON};
use sledgehammer_discover::model_approval::{revert_model_approval, revertable_model_approval};

use crate::consent;
use crate::harness::{resumable_run, Run, RunOptions, HALT_STEP};
use crate::helper::user_names;
use crate::journal::{self, NewEntry, Status, Summary, RUN_STAGE};
use crate::live_session;
use crate::mission::{self, Backend, Mission, MISSION_FILE};
use crate::playbook;
use crate::policy::{run_policy, RunPolicy};
use crate::preflight;
use crate::recon::{self, MIN_FREE_BYTES};
use crate::report;
use crate::roads;
use crate::rundir::{write_atomic, write_json_atomic, Flag, RunDir, RunStatus};
use crate::saves;
use crate::score;
use crate::stop::{self, StopInputs};
use crate::trust::{self, TrustEvent};

/// Schema identifier of `plan`'s output.
pub const PLAN_SCHEMA: &str = "sledgehammer.autopilot-plan/1";
pub use crate::report::REPORT_SCHEMA;

/// Usage text.
pub const USAGE: &str = "usage: sledgehammer-autopilot <command> [options]

commands:
  game    <dir> [--exe <relative-or-inside-root>] [--workspace <base>] [--candidate-offset <N>] [--question <goal-id-or-question>] [--watch] [--local-context] [--enable-live] [--selftest <dir>] [--directions <file>] [--json]
          --watch opens the optional local monitor. Offline progress also goes to stderr.
          prepare a private offline goals project and print next steps (with --enable-live, also generate profile.psd1, bootstrap directions.json, and live mission.toml)
          default .sledgehammer-local/games under the current directory
          when inside the install, set --workspace to a folder outside it
  init    [--mission <file>] [--exe <game.exe>] [--project <dir>] [--framework <dir>]
          [--profile <id>] [--force]
          write a commented mission file (backend claude-code, live consent never)
  plan    [--mission <file>] [--pack <pack.json>]...
          preflight and recon only: what a run would do and whether it may go live;
          writes nothing and changes no goal
  read-screen --picture <jpg> [--picture <jpg>] [--directions <file>] [--values <ids>]
          [--mission <file>] [--yes]
          the owner's check of the screens helper on their own screenshots: one picture
          is read once, two are a double read; prints the answer
          (sledgehammer.autopilot-read-screen/1). With claude-code the pictures leave
          this PC and the reads cost money, so it needs --yes; none reads nothing
  run     [--mission <file>] [--new | --run <id>] [--pack <pack.json>]...
          resume the newest paused or interrupted run, or start a new one
  status  [--mission <file>] [--run <id>]
  pause   [--mission <file>] [--run <id>]
  resume  --mission <folder run>/mission.toml
          clear an owner pause on a finished folder session. Stop is permanent.
  stop    [--mission <file>] [--run <id>]
  report  [--mission <file>] [--run <id>] [--json]
          the run's report: report.md (or report.json with --json), written into the run folder
  trust   [--mission <file>]
          the run's policy and the game's clean runs, derived from the trust ledger
  revert  --goal <id> --reason <text> [--by <label>] [--mission <file>]
          the owner reverts the model's approval of a goal: the goal is held, the revert
          is recorded, and the game's clean runs reset to zero
  consent --request <id> --yes | --no [--mission <file>] [--run <id>] [--by <label>]
          answer the run's open request to launch or attach to the game (default by
          person:owner); an expired or answered request cannot be answered
  supervised --pass | --fail [--note <text>] [--mission <file>] [--run <id>] [--by <label>]
          the owner's verdict on a run in which they watched live play they said yes
          to; standing consent launches unasked only after a pass
  saves   list [--mission <file>] [--run <id>]
          the run's save backups
  saves   restore --backup <id> [--mission <file>] [--run <id>]
          copy a backup back while the game is closed; files it overwrites are moved
          aside first, and every SHA-256 is checked
  calibrate [--out <file>] [--check]
          measure the road error rates on generated fixtures and print the table
          (sledgehammer.road-calibration/1); --out writes it, --check exits 1 when the
          committed table is stale
  calibrate --rates [--mission <file>]
          the rates approve_goal shows: the committed table, merged with the local table
          the mission names in [game] road_calibration
  fixture --out <dir> [--lead <model>] [--effort <level>]
          write the generated fixture mission (a game with known answers, its project and
          autopilot.toml) and its answer key into a new folder; for the lead comparison
  score   [--mission <file>] [--run <id>] [--out <play-score.json>] [--json]
          how well a run played: functions proven per game minute, time per action and
          wasted trials. run writes the same score into the run folder when it ends
  score   --compare <run folder or score.json> --compare <...> [...]
          two or more runs side by side, as a Markdown table
  score   --key <answer-key.json> [--mission <file>] [--run <id>] [--out <score.json>] [--json]
          score a finished run's approvals against the fixture's answer key: wrong
          approvals, how many were flagged, goals reached, spend and time
  score   --inventory <capabilities.json> --key <private-answers.json>
          owner-only local locator counts as JSON (exit 1 on wrong answers)
          --compare lines saved scores of this kind up too

The mission file defaults to ./autopilot.toml. --run picks a run by ID; the default
is the newest. Exit codes: 0 done, 1 error, 2 the run paused or stopped.";

/// Runs the command line `args` (without the program name) and returns the exit code.
///
/// # Errors
/// Bad arguments, an invalid mission, or a run that cannot be read or written.
pub fn run(args: &[String]) -> Result<i32, String> {
    let Some((command, rest)) = args.split_first() else {
        return Err(USAGE.to_owned());
    };
    match command.as_str() {
        "game" => game(rest),
        "init" => init(rest),
        "plan" => plan(rest),
        "read-screen" => crate::screen::command(rest),
        "run" => run_command(rest),
        "status" => status(rest),
        "pause" => flag_command(rest, Some(Flag::Pause)),
        "stop" => flag_command(rest, Some(Flag::Stop)),
        "resume" => flag_command(rest, None),
        "report" => report(rest),
        "trust" => trust_command(rest),
        "revert" => revert(rest),
        "consent" => consent_command(rest),
        "supervised" => supervised_command(rest),
        "saves" => saves_command(rest),
        "calibrate" => calibrate(rest),
        "fixture" => fixture_command(rest),
        "score" => score_command(rest),
        "-h" | "--help" | "help" => {
            println!("{USAGE}");
            Ok(0)
        }
        other => Err(format!("unknown command {other:?}\n\n{USAGE}")),
    }
}

/// Parsed options.
#[derive(Debug, Default)]
struct Opts {
    workspace: Option<PathBuf>,
    watch: bool,
    candidate_offset: Option<usize>,
    question: Option<String>,
    mission: Option<PathBuf>,
    exe: Option<String>,
    project: Option<String>,
    framework: Option<String>,
    profile: Option<String>,
    packs: Vec<PathBuf>,
    run: Option<String>,
    new: bool,
    force: bool,
    goal: Option<String>,
    reason: Option<String>,
    by: Option<String>,
    request: Option<String>,
    out: Option<PathBuf>,
    check: bool,
    rates: bool,
    json: bool,
    local_context: bool,
    enable_live: bool,
    selftest: Option<PathBuf>,
    directions: Option<PathBuf>,
    key: Option<PathBuf>,
    lead: Option<String>,
    effort: Option<String>,
    compare: Vec<PathBuf>,
    yes: bool,
    no: bool,
    pass: bool,
    fail: bool,
    note: Option<String>,
    backup: Option<String>,
}

/// Parses `args`, allowing only the flags in `allowed`.
fn parse(args: &[String], allowed: &[&str]) -> Result<Opts, String> {
    let mut o = Opts::default();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let flag = arg.as_str();
        if !allowed.contains(&flag) {
            return Err(format!("unexpected argument {arg:?}\n\n{USAGE}"));
        }
        let mut value = || {
            it.next()
                .cloned()
                .ok_or_else(|| format!("{flag} needs a value"))
        };
        match flag {
            "--mission" => o.mission = Some(PathBuf::from(value()?)),
            "--question" => o.question = Some(value()?),
            "--candidate-offset" => {
                o.candidate_offset = Some(
                    value()?
                        .parse()
                        .map_err(|_| "--candidate-offset needs a nonnegative integer")?,
                )
            }
            "--workspace" => o.workspace = Some(value()?.into()),
            "--watch" => o.watch = true,
            "--exe" => o.exe = Some(value()?),
            "--project" => o.project = Some(value()?),
            "--framework" => o.framework = Some(value()?),
            "--profile" => o.profile = Some(value()?),
            "--pack" => o.packs.push(PathBuf::from(value()?)),
            "--run" => o.run = Some(value()?),
            "--new" => o.new = true,
            "--force" => o.force = true,
            "--goal" => o.goal = Some(value()?),
            "--reason" => o.reason = Some(value()?),
            "--request" => o.request = Some(value()?),
            "--by" => o.by = Some(value()?),
            "--out" => o.out = Some(PathBuf::from(value()?)),
            "--check" => o.check = true,
            "--rates" => o.rates = true,
            "--json" => o.json = true,
            "--local-context" => o.local_context = true,
            "--enable-live" => o.enable_live = true,
            "--selftest" => o.selftest = Some(PathBuf::from(value()?)),
            "--directions" => o.directions = Some(PathBuf::from(value()?)),
            "--key" => o.key = Some(PathBuf::from(value()?)),
            "--lead" => o.lead = Some(value()?),
            "--effort" => o.effort = Some(value()?),
            "--compare" => o.compare.push(PathBuf::from(value()?)),
            "--yes" => o.yes = true,
            "--no" => o.no = true,
            "--pass" => o.pass = true,
            "--fail" => o.fail = true,
            "--note" => o.note = Some(value()?),
            "--backup" => o.backup = Some(value()?),
            _ => return Err(format!("unexpected argument {arg:?}")),
        }
    }
    if o.new && o.run.is_some() {
        return Err("--new and --run cannot go together".into());
    }
    Ok(o)
}

fn mission_path(o: &Opts) -> PathBuf {
    o.mission
        .clone()
        .unwrap_or_else(|| PathBuf::from(MISSION_FILE))
}

pub(crate) fn tools_dir() -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|e| format!("this program's path: {e}"))?;
    exe.parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| "this program has no folder".to_owned())
}

fn print(value: &Value) -> Result<(), String> {
    let text = serde_json::to_string_pretty(value).map_err(|e| e.to_string())?;
    println!("{text}");
    Ok(())
}

pub(crate) fn game_program(name: &str, diagnostics: &mut Vec<String>) -> Option<String> {
    let filename = format!("{name}{}", std::env::consts::EXE_SUFFIX);
    let path = tools_dir().ok().and_then(|dir| {
        let sibling = dir.join(&filename);
        let meta = sibling.symlink_metadata().ok()?;
        if !sibling.is_absolute()
            || !meta.is_file()
            || sledgehammer_discover::inventory::linked(&meta)
        {
            return None;
        }
        Some(sibling.to_str()?.to_owned())
    });
    if path.is_none() {
        diagnostics.push(format!("To enable this handoff, place a trusted regular copy of {filename} beside sledgehammer-autopilot."));
    }
    path
}

fn game(args: &[String]) -> Result<i32, String> {
    if args == ["--help"] || args == ["-h"] {
        println!("{USAGE}");
        return Ok(0);
    }
    let (root, flags) = args
        .split_first()
        .ok_or("game needs an installation directory")?;
    if root.is_empty() || root.starts_with("--") {
        return Err("game needs an installation directory".into());
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut items = flags.iter();
    while let Some(flag) = items.next() {
        if !seen.insert(flag) {
            return Err(format!("duplicate option {flag}"));
        }
        if !matches!(
            flag.as_str(),
            "--json" | "--local-context" | "--enable-live" | "--watch"
        ) && items
            .next()
            .is_none_or(|v| v.is_empty() || v.starts_with("--"))
        {
            return Err(format!("expected one value for {flag}"));
        }
    }
    let opts = parse(
        flags,
        &[
            "--exe",
            "--workspace",
            "--watch",
            "--json",
            "--local-context",
            "--enable-live",
            "--selftest",
            "--directions",
            "--candidate-offset",
            "--question",
        ],
    )?;
    if opts.exe.is_some() && opts.candidate_offset.is_some() {
        return Err("--exe and --candidate-offset cannot go together".into());
    }
    if let Some(question) = &opts.question {
        sledgehammer_discover::goals_ops::validate_focus_question(question)?;
        if opts.candidate_offset.is_some() {
            return Err("--question and --candidate-offset cannot go together".into());
        }
    }
    let feedback = crate::game::Feedback::terminal(opts.watch);
    let prep = crate::game::prepare_with_feedback(
        Path::new(root),
        opts.exe.as_deref().map(Path::new),
        opts.workspace.as_deref(),
        opts.candidate_offset,
        None,
        &feedback,
    )?;
    let mut output = prep.summary;
    let mut diagnostics = Vec::new();
    let mcp = game_program("sledgehammer-mcp", &mut diagnostics);
    if let Some(ref mcp_bin) = mcp {
        let mut argv = vec![
            mcp_bin.clone(),
            "--game-dir".into(),
            Path::new(root)
                .canonicalize()
                .map_err(|e| e.to_string())?
                .display()
                .to_string(),
        ];
        if let Some(selected) = output["selected"].as_str() {
            argv.extend(["--exe".into(), selected.into()]);
        }
        if opts.local_context {
            argv.push("--local-context".into());
        }
        let base = opts
            .workspace
            .unwrap_or_else(|| PathBuf::from(crate::game::DEFAULT_WORKSPACE));
        let absolute = std::path::absolute(base).map_err(|e| e.to_string())?;
        let resolved = absolute.canonicalize().unwrap_or(absolute);
        argv.extend(["--workspace".into(), resolved.display().to_string()]);
        output["mcp_argv"] = json!(argv);
    }
    output["local"] = prep.local;
    if let Some(ready) = prep.ready {
        let game = &ready.mission.game;
        if let Some(question) = opts.question {
            use sledgehammer_discover::goals_ops::{GoalWorkspace, GoalWorkspaceConfig};
            let _lock = ready
                .run_dir
                .try_lock_mcp()?
                .ok_or("game tools already active")?;
            ready.require_active()?;
            let mut config = GoalWorkspaceConfig::offline(game.project.clone());
            config.redact = !opts.local_context;
            config.exe_path = Some(game.exe.clone());
            let mut workspace = GoalWorkspace::open(config)?;
            output["focus"] =
                ready.focus_with_context(&mut workspace, &question, opts.local_context)?;
            crate::game::refresh_summary(&mut output, &ready)?;
        }
        let id = output["focus"]["goal_id"]
            .as_str()
            .or_else(|| output["next_goals"][0]["id"].as_str())
            .map(str::to_owned);
        if output["status"] == "ready" {
            output["local"]["local_context"] = json!(opts.local_context);
            if let Some(id) = id {
                if let Some(discover) = game_program("sledgehammer-discover", &mut diagnostics) {
                    let mut next = vec![
                        discover,
                        "goals".into(),
                        "brief".into(),
                        "--project".into(),
                        game.project.display().to_string(),
                        "--exe".into(),
                        game.exe.display().to_string(),
                        "--goal".into(),
                        id,
                    ];
                    if !opts.local_context {
                        next.push("--redact".into());
                    }
                    next.push("--json".into());
                    output["next_argv"] = json!(next);
                }
            }
            let install_root = ready.mission.install_root();
            if let Some(ref mcp_bin) = mcp {
                let mut goals_argv = vec![
                    mcp_bin.clone(),
                    "--goals-project".into(),
                    game.project.display().to_string(),
                    "--exe".into(),
                    game.exe.display().to_string(),
                    "--install".into(),
                    install_root.display().to_string(),
                ];
                if !opts.local_context {
                    goals_argv.push("--redact".into());
                }
                output["local"]["goals_mcp_argv"] = json!(goals_argv);
            }
            let live = ready.live_handoff_verdict();
            let mut live_handoff = json!({
                "eligible": live.allowed,
                "refusals": live.refusals,
                "conditions": live.conditions,
                "matched_packs": ready.recon.identify.applies,
                "title": ready.recon.title,
            });
            if live.allowed {
                if let Some(ref mcp_bin) = mcp {
                    let mut live_argv = vec![
                        mcp_bin.clone(),
                        "--goals-project".into(),
                        game.project.display().to_string(),
                        "--exe".into(),
                        game.exe.display().to_string(),
                        "--install".into(),
                        install_root.display().to_string(),
                        "--live".into(),
                    ];
                    if !opts.local_context {
                        live_argv.push("--redact".into());
                    }
                    live_handoff["live_mcp_argv"] = json!(live_argv);
                }
                live_handoff["recorder_hint"] = json!(format!(
                    "Start a live watchpoint session with: pwsh -File scripts/live-session.ps1 -Exe \"{}\" -WatchOnly (or -AiSession for directed traces), then connect live_mcp_argv.",
                    game.exe.display()
                ));
            }
            if let Ok(self_bin) = std::env::current_exe() {
                if let Ok(meta) = self_bin.symlink_metadata() {
                    if self_bin.is_absolute()
                        && meta.is_file()
                        && !sledgehammer_discover::inventory::linked(&meta)
                    {
                        if let Some(bin) = self_bin.to_str() {
                            live_handoff["autopilot_init_argv"] = json!([
                                bin,
                                "init",
                                "--exe",
                                game.exe.display().to_string(),
                                "--project",
                                game.project.display().to_string()
                            ]);
                        }
                    }
                }
            }
            if opts.enable_live {
                if !live.allowed {
                    return Err(format!(
                        "cannot enable live mode for this game: {}",
                        live.refused_because()
                            .unwrap_or_else(|| "ineligible for live play".into())
                    ));
                }
                let setup = crate::live_setup::prepare_live_setup(
                    &install_root,
                    &game.exe,
                    &game.project,
                    &crate::live_setup::LiveSetupOptions {
                        selftest_dir: opts.selftest.as_deref(),
                        directions_path: opts.directions.as_deref(),
                        consent: None,
                    },
                )?;
                live_handoff["live_setup"] = json!(setup);
            }
            output["local"]["live_handoff"] = live_handoff;
        }
    }
    if !diagnostics.is_empty() {
        output["local"]["handoff_diagnostics"] = json!(diagnostics);
    }
    // Put the schema first even when the list of candidates is long.
    #[derive(serde::Serialize)]
    struct Response {
        schema: &'static str,
        #[serde(flatten)]
        fields: Value,
    }
    let code = if output["status"] == "ready" || output["attached"] == true {
        0
    } else {
        2
    };
    output
        .as_object_mut()
        .ok_or("expected a game response")?
        .remove("schema");
    let response = Response {
        schema: crate::game::GAME_SCHEMA,
        fields: output,
    };
    println!(
        "{}",
        serde_json::to_string_pretty(&response).map_err(|e| e.to_string())?
    );
    Ok(code)
}

fn init(args: &[String]) -> Result<i32, String> {
    let o = parse(
        args,
        &[
            "--mission",
            "--exe",
            "--project",
            "--framework",
            "--profile",
            "--force",
        ],
    )?;
    let path = mission_path(&o);
    if path.exists() && !o.force {
        return Err(format!(
            "{} exists; pass --force to replace it",
            path.display()
        ));
    }
    let text = mission::template(
        o.exe.as_deref(),
        o.project.as_deref(),
        o.framework.as_deref(),
        o.profile.as_deref(),
    );
    write_atomic(&path, text.as_bytes())?;
    println!(
        "wrote {}: fill in what is still in <angle brackets>, then run sledgehammer-autopilot plan",
        path.display()
    );
    Ok(0)
}

fn mission_brief(m: &Mission) -> Value {
    json!({
        "exe_name": m.exe_name(),
        "backend": m.model.backend.as_str(),
        "lead": m.model.lead,
        "consent": m.live.consent.as_str(),
        "cap_usd": m.settings.model_usd,
        "goal_sources": m.goals.sources,
        "starter_packs": m.goals.starter_packs,
        "redact": m.settings.redact,
    })
}

fn work_line(backend: Backend) -> &'static str {
    match backend {
        Backend::None => {
            "S2-S4: the deterministic first pass (index, load goals, the offline tools per goal, the judge; see first_pass)"
        }
        Backend::ClaudeCode => {
            "S2-S4: the deterministic first pass (see first_pass), then the lead model's session (claude -p) through the MCP server, at most [model] max_sessions sessions; nothing runs in plan"
        }
        Backend::Api | Backend::Local => "nothing: this backend is not built yet",
    }
}

/// The policy as `plan` and `trust` show it, with the game's clean runs.
fn policy_brief(policy: &RunPolicy) -> Value {
    let trust = trust::clean_runs(&policy.trust_ledger, &policy.game);
    json!({
        "source": policy.source,
        "framework_id": policy.framework_id,
        "profile_id": policy.profile_id,
        "stricter": policy.stricter,
        "effective": policy.effective,
        "game": policy.game,
        "clean_runs": trust.as_ref().map(|t| t.clean_runs).ok(),
        "clean_runs_error": trust.as_ref().err(),
        "contract_waits_for_owner": trust.as_ref().map_or(true, |t| t.clean_runs < policy.effective.contract_after_clean_runs),
    })
}

fn plan(args: &[String]) -> Result<i32, String> {
    let o = parse(args, &["--mission", "--pack"])?;
    let mission = Mission::load(&mission_path(&o))?;
    let policy = run_policy(&mission)?;
    let pre = recon::preflight(&mission, &tools_dir()?, MIN_FREE_BYTES);
    let packs = recon::load_packs(&mission, &o.packs)?;
    let recon = recon::recon(&mission, &packs);
    let resume = resumable_run(&mission.game.project)?;
    let start = resume.as_ref().map_or_else(
        || "start a new run".to_owned(),
        |d| format!("resume run {} (with its own mission copy)", d.id()),
    );
    let (recon_value, live) = match &recon {
        Ok(r) => (
            serde_json::to_value(r).map_err(|e| e.to_string())?,
            serde_json::to_value(&r.live).map_err(|e| e.to_string())?,
        ),
        Err(e) => (
            json!({ "error": e }),
            json!({ "allowed": false, "refusals": [{"rule": "recon_failed", "reason": e}] }),
        ),
    };
    let ok = pre.ok && recon.is_ok() && recon.as_ref().is_ok_and(|r| r.refuses_all().is_none());
    print(&json!({
        "schema": PLAN_SCHEMA,
        "mission": mission_brief(&mission),
        "preflight": pre,
        "recon": recon_value,
        "live": live,
        "policy": policy_brief(&policy),
        "run_would": [
            start,
            "S0: preflight",
            "S1: recon with the game closed",
            work_line(mission.model.backend),
            "finish",
        ],
        "first_pass": if matches!(mission.model.backend, Backend::None | Backend::ClaudeCode) {
            playbook::plan(&mission, recon.as_ref().ok())
        } else {
            Value::Null
        },
        "changes": "none: plan writes no file and changes no goal",
        "ok": ok,
    }))?;
    Ok(if ok { 0 } else { 2 })
}

fn run_command(args: &[String]) -> Result<i32, String> {
    let o = parse(args, &["--mission", "--pack", "--new", "--run"])?;
    let mission = Mission::load(&mission_path(&o))?;
    let mut opts = RunOptions::new(tools_dir()?);
    let project = mission.game.project.clone();
    let existing = match &o.run {
        Some(id) => Some(RunDir::open_id(&project, id)?),
        None if !o.new => resumable_run(&project)?,
        None => None,
    };
    let (run, resumed) = match existing {
        Some(dir) => {
            if !o.packs.is_empty() {
                return Err(format!(
                    "run {} keeps the packs it started with; pass --new to start a run with --pack",
                    dir.id()
                ));
            }
            (Run::open(dir, &opts)?, true)
        }
        None => {
            if !mission.model.backend.is_built() {
                return Err(format!(
                    "the {} backend is not built yet; set [model] backend to none or claude-code",
                    mission.model.backend.as_str()
                ));
            }
            opts.extra_packs.clone_from(&o.packs);
            (Run::create(&mission, &opts)?, false)
        }
    };
    let end = run.drive()?;
    let summary = run.summary()?;
    // A score that cannot be made never changes how the run ended.
    let (score, score_error) = match score::play::save(run.dir()) {
        Ok(s) => (s, None),
        Err(e) => (None, Some(e)),
    };
    print(&json!({
        "run_id": run.dir().id(),
        "run_dir": run.dir().path(),
        "resumed": resumed,
        "end": end,
        "spend_usd": summary.cost_usd(),
        "play_score": score,
        "play_score_error": score_error,
        "journal": summary.to_json(),
        "note": if resumed { "a resumed run keeps its own mission copy; edits to the mission file apply to the next new run (--new)" } else { "" },
    }))?;
    Ok(end.exit_code())
}

fn pick_run(o: &Opts) -> Result<(Mission, RunDir), String> {
    let mission = Mission::load(&mission_path(o))?;
    let dir = match &o.run {
        Some(id) => RunDir::open_id(&mission.game.project, id)?,
        None => RunDir::latest(&mission.game.project)?.ok_or_else(|| {
            "this mission has no run yet; start one with sledgehammer-autopilot run".to_owned()
        })?,
    };
    Ok((mission, dir))
}

fn status(args: &[String]) -> Result<i32, String> {
    let o = parse(args, &["--mission", "--run"])?;
    let (mission, dir) = pick_run(&o)?;
    let state = dir.read_state()?;
    let summary = Summary::of(&journal::read(&dir.journal_path())?);
    let recon = recon::read_recon(&dir.recon_path()).ok();
    let run_mission = Mission::load(&dir.mission_path()).unwrap_or(mission);
    let flags = dir.flags();
    let halt = stop::check(&StopInputs {
        cap_usd: run_mission.settings.model_usd,
        summary: &summary,
        flags,
        recon_hazard: recon.as_ref().and_then(|r| r.refuses_all()),
    });
    let driven = dir.try_lock()?.is_none();
    print(&json!({
        "run_id": dir.id(),
        "status": state.status.as_str(),
        "stage": state.stage,
        "reason": state.reason,
        "driver_running": driven,
        "consent_request": consent::unanswered(&dir)?.filter(|r| (r.created_ms..r.expires_ms).contains(&crate::now_ms())),
        "flags": flags,
        "spend_usd": summary.cost_usd(),
        "cap_usd": run_mission.settings.model_usd,
        "would_halt": halt.map(|h| h.to_json()),
        "live": recon.as_ref().map(|r| &r.live),
        "journal": summary.to_json(),
    }))?;
    Ok(0)
}

fn flag_command(args: &[String], action: Option<Flag>) -> Result<i32, String> {
    let o = parse(args, &["--mission", "--run"])?;
    let (mission, dir) = pick_run(&o)?;
    let mut state = dir.read_state()?;
    if state.status == RunStatus::Finished && dir.game_number().is_some() {
        let source = o
            .mission
            .as_deref()
            .ok_or("provide --mission for the folder session")?;
        crate::game::owner_session(&mission, &dir, source)?;
        let flags = dir.flags();
        let word = match action {
            Some(Flag::Stop) => "stop",
            _ if flags.stop => return Err("the owner stopped this folder session".into()),
            Some(Flag::Pause) => "pause",
            None if flags.pause => "resume",
            None => return Err("no owner pause to resume".into()),
        };
        if let Some(flag) = action {
            dir.set_flag(
                flag,
                &format!("set by the owner with sledgehammer-autopilot {word}"),
            )?;
        } else {
            dir.clear_flag(Flag::Pause)?;
        }
        let flags = dir.flags();
        let status = if flags.stop {
            "stopped"
        } else if flags.pause {
            "paused"
        } else {
            "ready"
        };
        print(&json!({"run_id":dir.id(), "flag":word, "status":status}))?;
        return Ok(0);
    }
    let flag =
        action.ok_or("resume requires a finished folder session. Use run for ordinary runs.")?;
    if !state.status.resumable() {
        return Err(format!(
            "run {} is already {}",
            dir.id(),
            state.status.as_str()
        ));
    }
    let (word, status, reason) = match flag {
        Flag::Pause => ("pause", RunStatus::Paused, "the owner paused the run"),
        Flag::Stop => ("stop", RunStatus::Stopped, "the owner stopped the run"),
    };
    dir.set_flag(
        flag,
        &format!("set by the owner with sledgehammer-autopilot {word}"),
    )?;
    // With no process driving the run, record the halt now; a driving process records
    // it at its next check, and the MCP server refuses every call from now on.
    let driven = match dir.try_lock()? {
        Some(_lock) => {
            journal::Journal::new(dir.journal_path())
                .append(NewEntry::new(RUN_STAGE, HALT_STEP, Status::Done).note(reason))?;
            let now = crate::now_ms();
            state.status = status;
            state.reason = Some(reason.to_owned());
            state.updated_ms = now;
            if status == RunStatus::Stopped {
                state.finished_ms = Some(now);
            }
            dir.write_state(&state)?;
            false
        }
        None => true,
    };
    print(&json!({
        "run_id": dir.id(),
        "flag": word,
        "driver_running": driven,
        "status": if driven { "the driving process halts at its next check" } else { status.as_str() },
    }))?;
    Ok(0)
}

fn trust_command(args: &[String]) -> Result<i32, String> {
    let o = parse(args, &["--mission"])?;
    let mission = Mission::load(&mission_path(&o))?;
    let policy = run_policy(&mission)?;
    let game = trust::clean_runs(&policy.trust_ledger, &policy.game)?;
    let supervised = trust::supervised_runs(&policy.trust_ledger, &policy.game)?;
    let standing = trust::supervised_pass(&policy.trust_ledger, &policy.game)?;
    print(&json!({
        "policy": policy_brief(&policy),
        "trust": game,
        "supervised_runs": supervised
            .iter()
            .map(|e| json!({
                "run_id": e.run_id,
                "verdict": e.verdict,
                "by": e.by,
                "at_ms": e.at_ms,
                "note": e.reason,
            }))
            .collect::<Vec<_>>(),
        "standing_consent_earned": standing,
    }))?;
    Ok(0)
}

fn consent_command(args: &[String]) -> Result<i32, String> {
    let o = parse(
        args,
        &["--mission", "--run", "--yes", "--no", "--by", "--request"],
    )?;
    let answer = match (o.yes, o.no) {
        (true, false) => consent::Answer::Yes,
        (false, true) => consent::Answer::No,
        _ => return Err("consent needs --yes or --no".into()),
    };
    let who = consent::person_from_cli(o.by.as_deref().unwrap_or(consent::DEFAULT_BY))?;
    let (_, dir) = pick_run(&o)?;
    let expected = o
        .request
        .as_deref()
        .ok_or("consent needs --request <id> from status")?;
    let (request, written) =
        consent::answer_open_request(&dir, expected, answer, &who, crate::now_ms)?;
    print(&json!({
        "run_id": dir.id(),
        "request_id": request.id,
        "game": request.game,
        "kind": request.kind,
        "session": request.session,
        "answer": written.answer,
        "by": written.by,
        "note": match written.answer {
            consent::Answer::Yes => "the run launches once its preflight passes",
            consent::Answer::No => "nothing launches for this request",
        },
    }))?;
    Ok(0)
}

fn supervised_command(args: &[String]) -> Result<i32, String> {
    let o = parse(
        args,
        &["--mission", "--run", "--pass", "--fail", "--note", "--by"],
    )?;
    let verdict = match (o.pass, o.fail) {
        (true, false) => trust::SupervisedVerdict::Pass,
        (false, true) => trust::SupervisedVerdict::Fail,
        _ => return Err("supervised needs --pass or --fail".into()),
    };
    let note = o
        .note
        .as_deref()
        .map(|n| n.split_whitespace().collect::<Vec<_>>().join(" "));
    if note.as_ref().is_some_and(|n| n.chars().count() > 600) {
        return Err("--note must be at most 600 characters".into());
    }
    let who = consent::person_from_cli(o.by.as_deref().unwrap_or(consent::DEFAULT_BY))?;
    let (_, dir) = pick_run(&o)?;
    if !live_session::has_owner_yes_session(&dir)? {
        return Err(format!(
            "run {} had no live session that an owner's yes started: a supervised run is one you watched after saying yes",
            dir.id()
        ));
    }
    let run_mission = Mission::load(&dir.mission_path())?;
    let (ledger, game) = live_session::trust_target(&dir, &run_mission)?;
    trust::append(
        &ledger,
        &TrustEvent::supervised(
            &game,
            &run_mission.game.project,
            dir.id(),
            verdict,
            &who,
            note.as_deref().filter(|n| !n.is_empty()),
        ),
    )?;
    print(&json!({
        "run_id": dir.id(),
        "game": game,
        "verdict": verdict,
        "by": who,
        "standing_consent_earned": trust::supervised_pass(&ledger, &game)?,
    }))?;
    Ok(0)
}

fn saves_command(args: &[String]) -> Result<i32, String> {
    let Some((sub, rest)) = args.split_first() else {
        return Err("saves needs list or restore".into());
    };
    match sub.as_str() {
        "list" => {
            let o = parse(rest, &["--mission", "--run"])?;
            let (_, dir) = pick_run(&o)?;
            print(&json!({
                "run_id": dir.id(),
                "backups": saves::list(&dir)?,
            }))?;
            Ok(0)
        }
        "restore" => {
            let o = parse(rest, &["--mission", "--run", "--backup"])?;
            let id = o
                .backup
                .clone()
                .ok_or("saves restore needs --backup <id>")?;
            let (owner, dir) = pick_run(&o)?;
            let run_mission = Mission::load(&dir.mission_path())?;
            let folders = saves::KnownFolders::system();
            let env = |key: &str| std::env::var(key).ok();
            let dirs = saves::save_dirs(&owner, &folders, &env);
            if owner.game.exe != run_mission.game.exe
                || dirs != saves::save_dirs(&run_mission, &folders, &env)
            {
                return Err("run and owner missions disagree on game or save folders".into());
            }
            let restored = saves::restore(
                &dir,
                &id,
                &dirs,
                &run_mission.exe_name(),
                &preflight::SystemProcesses,
                crate::now_ms(),
            )?;
            print(&json!({ "run_id": dir.id(), "restored": restored }))?;
            Ok(0)
        }
        other => Err(format!("saves {other:?}: use list or restore")),
    }
}

fn calibrate(args: &[String]) -> Result<i32, String> {
    let o = parse(args, &["--out", "--check", "--rates", "--mission"])?;
    if o.rates {
        if o.out.is_some() || o.check {
            return Err("--rates cannot go with --out or --check".into());
        }
        let local = match &o.mission {
            Some(path) => Mission::load(path)?.game.road_calibration,
            None => None,
        };
        let committed = roads::RoadTable::committed()?;
        let local_table = local
            .as_deref()
            .map(roads::RoadTable::load_local)
            .transpose()?;
        let rows = committed.merged(local_table.as_ref());
        print(&json!({
            "schema": roads::ROAD_CALIBRATION_SCHEMA,
            "local_table": local,
            "rates_ppm": roads::rates_of(&rows),
            "sources": roads::describe(&rows),
        }))?;
        return Ok(0);
    }
    if o.mission.is_some() {
        return Err("--mission goes with --rates only".into());
    }
    let table = roads::build_table()?;
    let text = roads::table_json(&table)?;
    if o.check {
        let committed = roads::RoadTable::committed()?;
        if committed != table {
            eprintln!(
                "the committed road calibration table is stale: rerun `sledgehammer-autopilot calibrate --out crates/sledgehammer-autopilot/calibration/roads.json`"
            );
            return Ok(1);
        }
    }
    match &o.out {
        Some(path) => write_atomic(path, text.as_bytes())?,
        None if !o.check => print!("{text}"),
        None => {}
    }
    Ok(0)
}

fn fixture_command(args: &[String]) -> Result<i32, String> {
    let o = parse(args, &["--out", "--lead", "--effort"])?;
    let out = o
        .out
        .ok_or_else(|| "fixture needs --out <folder>".to_owned())?;
    let lead = o.lead.as_deref().unwrap_or("claude-opus-5-5");
    let fixture = crate::fixture::build(&out, lead, o.effort.as_deref())?;
    print(&json!({
        "schema": crate::fixture::FIXTURE_KEY_SCHEMA,
        "folder": fixture.root,
        "mission": fixture.mission,
        "answer_key": fixture.key,
        "lead": lead,
        "effort": o.effort,
        "next": "sledgehammer-autopilot run --mission <the mission>, then sledgehammer-autopilot score --key <the answer key> --mission <the mission>",
    }))?;
    Ok(0)
}

fn score_command(args: &[String]) -> Result<i32, String> {
    if args.iter().any(|a| a == "--inventory") {
        let result = score::inventory::run(args)
            .ok_or_else(|| "invalid private scoring inputs or mismatched pins".to_owned())?;
        print(&result)?;
        return Ok(i32::from(result["wrong"] != 0));
    }
    let o = parse(
        args,
        &[
            "--key",
            "--mission",
            "--run",
            "--out",
            "--json",
            "--compare",
        ],
    )?;
    if !o.compare.is_empty() {
        if o.key.is_some() || o.mission.is_some() || o.run.is_some() || o.out.is_some() {
            return Err("--compare goes with score files only".into());
        }
        if o.compare.len() < 2 {
            return Err("--compare needs two or more score files or run folders".into());
        }
        let mut play = 0;
        for path in &o.compare {
            play += usize::from(score::play::is_play(path)?);
        }
        if play == o.compare.len() {
            let scores: Result<Vec<_>, String> =
                o.compare.iter().map(|p| score::play::load(p)).collect();
            print!("{}", score::play::compare(&scores?));
            return Ok(0);
        }
        if play > 0 {
            return Err(
                "--compare cannot mix play scores with scores against an answer key".into(),
            );
        }
        let scores: Result<Vec<_>, String> = o.compare.iter().map(|p| score::load(p)).collect();
        print!("{}", score::compare(&scores?));
        return Ok(0);
    }
    let (_, dir) = pick_run(&o)?;
    let Some(key) = o.key.clone() else {
        let s = score::play::score_run(&dir)?.ok_or_else(|| {
            format!(
                "no live session of run {} reached the game, so there is no play to score; --key <answer-key.json> scores its approvals",
                dir.id()
            )
        })?;
        if let Some(path) = &o.out {
            write_json_atomic(path, &s)?;
        }
        if o.json {
            print(&serde_json::to_value(&s).map_err(|e| e.to_string())?)?;
        } else {
            print!("{}", score::play::to_markdown(&s));
        }
        return Ok(0);
    };
    let s = score::score_run(&dir, &key, &user_names())?;
    if let Some(path) = &o.out {
        let mut text = serde_json::to_string_pretty(&s).map_err(|e| e.to_string())?;
        text.push('\n');
        write_atomic(path, text.as_bytes())?;
    }
    if o.json {
        print(&serde_json::to_value(&s).map_err(|e| e.to_string())?)?;
    } else {
        print!("{}", score::to_markdown(&s));
    }
    Ok(0)
}

fn revert(args: &[String]) -> Result<i32, String> {
    let o = parse(args, &["--mission", "--goal", "--reason", "--by"])?;
    let goal = o.goal.as_deref().ok_or("revert needs --goal <id>")?;
    let reason = o
        .reason
        .as_deref()
        .map(|r| r.split_whitespace().collect::<Vec<_>>().join(" "))
        .ok_or("revert needs --reason <text>")?;
    if reason.chars().count() < 3 || reason.chars().count() > 600 {
        return Err("--reason must be 3 to 600 characters".into());
    }
    let by = parse_untrusted(o.by.as_deref().unwrap_or(CLI_DEFAULT_PERSON))
        .map_err(|e| format!("--by refused: {e}"))?;
    if by.form() != AttestationForm::Person {
        return Err(format!(
            "--by refused: a revert is the owner's decision, recorded as person:<label>, not '{by}'"
        ));
    }
    let mission = Mission::load(&mission_path(&o))?;
    let project = &mission.game.project;
    let ledger = mission
        .game
        .trust_ledger
        .clone()
        .unwrap_or_else(|| trust::default_ledger(project));
    // The ledger line comes first: if anything after it fails, the count is already reset.
    let state = revertable_model_approval(project, goal)?;
    trust::append(&ledger, &TrustEvent::revert(project, &state, &by, &reason))?;
    let (done, _) = revert_model_approval(project, goal, &reason, &by)?;
    let game = trust::clean_runs(&ledger, &done.game)?;
    print(&json!({
        "goal_id": done.goal_id,
        "request_id": done.request_id,
        "run_id": done.run_id,
        "status": "held",
        "reverted_by": by,
        "reason": reason,
        "game": done.game,
        "clean_runs": game.clean_runs,
        "note": "the goal is held with your reason; reopen it with goals approval-request --kind reopen_hold",
    }))?;
    Ok(0)
}

fn report(args: &[String]) -> Result<i32, String> {
    let o = parse(args, &["--mission", "--run", "--json"])?;
    let (_, dir) = pick_run(&o)?;
    // User names are masked in both outputs: report.md is for a person to read or share.
    let names = user_names();
    let built = report::write(&dir, &names)?;
    if o.json {
        print(&serde_json::to_value(&built).map_err(|e| e.to_string())?)?;
    } else {
        print!("{}", report::to_markdown(&built));
    }
    Ok(0)
}
