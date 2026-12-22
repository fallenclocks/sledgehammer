//! Autopilot: one command that takes a game from an unknown EXE to a checked address
//! package, with a model leading the run inside a thin harness. Developer-only: never
//! linked into a framework download.
//!
//! This crate is the harness. It keeps the journal, the resume point and the spend
//! report, applies the owner's stop rules, and holds the fence: the few rules that live
//! in code at the tool layer, where no prompt can talk them away.
//!
//! * [`mission`] parses the mission file `autopilot.toml`
//!   (`sledgehammer.autopilot-mission/1`): the EXE, the project, the framework, goal
//!   sources, live consent, the model backend and the owner's settings. Strict:
//!   unknown keys and sections are errors.
//! * [`rundir`] lays out one run under `<project>/autopilot/runs/<run-id>/`: the mission
//!   copy, `recon.json`, `state.json`, `journal.jsonl`, the `pause` and `stop` flags,
//!   and the `latest` pointer. JSON files are written atomically.
//! * [`journal`] is the append-only record of every step and tool call, shared by the
//!   harness and the MCP server under an exclusive file lock. It tolerates one torn
//!   last line and answers what a resume needs: open steps, spend, misses, crashes.
//! * [`stop`] decides when the harness stops or pauses: the owner's cap, a hazard, two
//!   crashes, five misses in a row, the `stop` and `pause` flags.
//! * [`recon`] is stage S0 (preflight) and S1 (recon with the game closed): engine
//!   packs and their hazards, code that cannot be read on disk, anti-cheat and store
//!   files, and the live verdict (`sledgehammer.autopilot-recon/1`).
//! * [`fence`] holds the rules of the fence that live in the harness and the tool
//!   layer: single player only, protected code stays closed, and no game data in a
//!   public push ([`fence::content_check`]).
//! * [`playbook`] is the deterministic first pass (stages S2 to S4) that the `none`
//!   backend runs alone and the `claude-code` backend runs before the lead model: index,
//!   load goals, then the offline tools in a fixed order, then the judge.
//! * [`harness`] drives a run through its stages and resumes one from its journal.
//! * [`policy`] is what the model may approve in a run: the framework's
//!   `[profiles.autopilot]`, tightened by the mission's `[policy]`, kept in the run as
//!   `policy.json` (`sledgehammer.autopilot-run-policy/1`).
//! * [`trust`] is the trust ledger (`sledgehammer.autopilot-trust/1`) from which a game's
//!   consecutive clean runs are derived; contract-tier approvals wait for the owner until
//!   there are enough, and an owner revert resets them.
//! * [`roads`] is road calibration (`sledgehammer.road-calibration/1`): the measured error
//!   rate of each road kind, shown beside every model approval and checked against the
//!   policy's `max_road_error_ppm`.
//! * [`backend`], [`runner`], [`lead`], [`prompt`] and [`helper`] are the model runner:
//!   the `none` and `claude-code` backends, the lead session and its outcomes, the
//!   starting prompt with its journal-built summary, and checked helper calls.
//! * [`screen`] reads the game's screen: the screens helper's input, the double read
//!   that alone may call a screen known, the wait for a known screen while the game
//!   boots, and the owner's `read-screen` check (`sledgehammer.autopilot-read-screen/1`).
//! * [`recipe`] is the live recipe format (`sledgehammer.live-recipe/1`): a value hunt as
//!   steps the model can change, checked against the run directions, and the starter
//!   recipe for a value the directions list. The MCP server's `run_recipe` runs them.
//!   [`action_hunt`] adds the action hunt's steps (trials with the idle and rival actions,
//!   rank, freeze, held-out trials, confirm) and the starter for a goal a wish names.
//! * [`report`] builds a run's report from its folder and the project: `report.json`
//!   (`sledgehammer.autopilot-report/2`) and `report.md`, with flagged approvals first.
//!   It compares the goals with `goals-at-start.json`
//!   (`sledgehammer.autopilot-goals-at-start/1`), which the harness writes once when it
//!   creates the run.
//! * [`fixture`] and [`score`] are the lead-model comparison: a generated game with an
//!   answer key, and a scorer that reads a finished run's approvals against the key.
//! * [`live_session`] is the live session driver, the only path from a run to a running
//!   game: the live verdict, [`consent`] (`never`, `ask`, `standing` with quiet hours and
//!   a supervised pass), the [`preflight`] just before the launch, the [`saves`] backup,
//!   the [`launch`] (the self-test or the owner's program, or an attach), and the wait
//!   for the game's live link. It writes `live/session-<n>.json`
//!   (`sledgehammer.autopilot-live-session/1`); the MCP server's `live_session_*` tools
//!   drive it.
//! * [`harvest`] is the rule and the private file of Autopilot's live harvests: never of a
//!   build with opaque code, merged per build into `harvests/<sha-prefix>.json`
//!   (`sledgehammer.autopilot-harvest/1`), and the thin-catalog number recon reports. The
//!   MCP server's `harvest_registries` takes them.
//! * [`cli`] is the `sledgehammer-autopilot` command (`init`, `plan`, `read-screen`, `run`,
//!   `status`, `pause`, `stop`, `report`, `trust`, `revert`, `consent`, `supervised`,
//!   `saves`, `calibrate`, `fixture`, `score`); `sledgehammer-discover autopilot ...`
//!   forwards to it.
//!
//! Only the session driver launches a game, and only through the fence's live verdict,
//! the owner's consent and the preflight; tests use a fake launcher. Only the
//! `claude-code` backend starts `claude`, and only when a run asks for it; tests use a
//! fake one. Run folders hold private project facts and stay on the developer's machine.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod action_hunt;
pub mod backend;
pub mod cli;
pub mod consent;
pub mod explore_ui;
pub mod fence;
pub mod fixture;
pub mod game;
pub mod harness;
pub mod harvest;
pub mod helper;
pub mod input_bindings;
pub mod journal;
pub mod keystone;
pub mod launch;
pub mod lead;
pub mod live_session;
pub mod live_setup;
pub mod mission;
pub mod patch_verify;
pub mod plan_follow;
pub mod playbook;
pub mod policy;
pub mod preflight;
pub mod prompt;
pub mod recipe;
pub mod recon;
pub mod report;
pub mod roads;
pub mod roam;
pub mod rundir;
pub mod runner;
pub mod saves;
pub mod score;
pub mod screen;
pub mod stop;
pub mod trust;
pub mod vision_http;

/// The playbook stage a tool's work belongs to, for the journal (section 5.3 of the
/// design: S4 offline solve, S5 live plan, S6 live run, S7 confirm, S8 decide, S9
/// package). The model may take the stages in any order; this only labels the record.
#[must_use]
pub fn stage_for_tool(tool: &str) -> &'static str {
    match tool {
        "plan_live_check" | "recipe_starter" | "plan_next" => "S5",
        "trace_confirm" => "S7",
        "request_approval" | "check_approvals" | "hold_goal" | "approve_goal" => "S8",
        "export_preview" => "S9",
        "read_screen" | "run_recipe" | "follow_plan" => "S6",
        "harvest_registries" => "S2",
        "autopilot_status" => journal::RUN_STAGE,
        t if t.starts_with("live_") || t.starts_with("session_") => "S6",
        _ => "S4",
    }
}

/// Current UTC time in epoch milliseconds.
#[must_use]
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .try_into()
        .unwrap_or(u64::MAX)
}
