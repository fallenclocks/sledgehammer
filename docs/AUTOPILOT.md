# Autopilot runs

`sledgehammer-autopilot` drives one Autopilot run over a private project. It reads the owner's mission file, checks the PC and the game install with the game closed, journals every step and every tool call, applies the stop rules, and resumes an interrupted run from its journal. It is a developer tool (`ships = "developer"`), so the release guard keeps it out of player builds.

**Status:** harness core, offline only. The work after recon is not built yet: with backend `none` the deterministic first pass, and with `claude-code` the lead model's session, are journaled no-ops. A run does not launch the game, call a model or push anything.

## Commands

Build the autopilot, the MCP server and discover into the same folder. Preflight looks for the MCP server next to the autopilot when the backend needs one.

```powershell
cargo build --release -p sledgehammer-autopilot -p sledgehammer-mcp -p sledgehammer-discover
$ap = ".\target\release\sledgehammer-autopilot.exe"
& $ap init --exe "<game folder>\Game.exe" --project "<project folder>"
& $ap plan
& $ap run
& $ap status
```

`sledgehammer-discover autopilot <command> ...` runs the `sledgehammer-autopilot` beside it with the same arguments and exit code, and says so plainly when it is missing.

| Command | What it does |
| --- | --- |
| `init` | Writes a commented `autopilot.toml` with backend `none` and live consent `never`. Replacing one needs `--force`. |
| `plan` | Preflight (S0) and recon (S1) only. Prints `sledgehammer.autopilot-plan/1`: the mission in brief, the checks, the recon report, the live verdict and what a run would do. Writes no file and changes no goal. |
| `run` | Resumes the newest paused or interrupted run, or starts a new one. `--new` always starts one, `--run <id>` picks one, and `--pack <pack.json>` adds engine packs to a new run. Running a paused run clears its pause. |
| `status` | State, flags, spend and cap, the journal summary, the stop rule that would halt the run now, and the live verdict. |
| `pause`, `stop` | Sets the flag. A process driving the run halts at its next check, and the MCP server refuses every later call. With no process driving the run, the halt is recorded at once. |
| `report` | A minimal `sledgehammer.autopilot-report/1` summary of a run. A fuller report replaces it later. |

Every command takes `--mission <file>` (default `./autopilot.toml`). `status`, `pause`, `stop` and `report` take `--run <id>` (default: the newest run). Exit codes: `0` done, `1` error, `2` the run paused or stopped. `plan` returns `2` when preflight or recon would stop a run.

## Mission file

`autopilot.toml` (`sledgehammer.autopilot-mission/1`) stays on the owner's PC and is never committed. Parsing is strict: unknown sections, keys and words are errors, and so are a byte-order mark and an unfilled `<placeholder>`. Relative paths are read from the mission file's folder. Only `schema` and `[game]` are required.

| Section | Keys, with defaults |
| --- | --- |
| `[game]` | `exe` and `project`. Optional: `framework`, `profile` (a `[[profiles]]` ID in the framework's `sledgehammer.toml`) and `install` (the install root when the EXE sits in a subfolder; by default the EXE's folder above `bin`, `x64`, `Binaries` or `Win64`) |
| `[goals]` | `sources` (`framework_wish`, `framework_table_key`, `framework_screen_value`, `starter_pack`, `engine_pack`; by default all five with a framework, otherwise the last two), `starter_packs` (`["core_framework"]`), `breadth` (`false`) |
| `[live]` | `consent` (`never`; `ask` and `standing` parse, and the fence decides what they allow), `quiet_hours` (`HH:MM-HH:MM`, required for `standing`) |
| `[model]` | `backend` (`none`, or `claude-code`; `api` and `local` parse, but `run` refuses them until they are built), `lead`, `screens`, `breadth` |
| `[settings]` | `model_usd` (`0`, no cap; spend is always reported), `save_backup` (`true`), `input_pause` (`false`), `redact` (`true`) |
| `[package]` | `sync` (`preview`, `off` or `apply-local`), `push_branch` (`false`) |

## Run folder

Runs live in `<project>/autopilot/runs/<run-id>/`. Run IDs sort by time, as in `20261219T061530Z-01`, and `autopilot/runs/latest` names the newest run. JSON files are written to a temporary file and then renamed into place.

| File | Contents |
| --- | --- |
| `mission.toml` | The mission as the run started. A resumed run keeps it, and the MCP server reads it. |
| `recon.json` | `sledgehammer.autopilot-recon/1`: the EXE's digest, the engine packs checked and their `identify` report, the hazards that bind, opaque code ranges, the install check and the live verdict |
| `state.json` | `sledgehammer.autopilot-state/1`: `running`, `paused`, `stopped` or `finished`, with the stage, the reason and timestamps |
| `journal.jsonl` | The journal |
| `packs/` | Extra engine packs given to `run --pack`, so a resume uses the same packs |
| `pause`, `stop` | The owner's flags |
| `run.lock`, `journal.jsonl.lock` | Locks: one process drives a run, and appends take turns |

## Journal

The harness and the MCP server both append to the journal. Each append takes an exclusive lock, takes the next `seq` from the last line, writes one line and syncs it. `inputs` and `outputs` are `sha256:` digests of canonical JSON, so the journal holds no arguments or results.

```json
{"seq":12,"stage":"S4","step":"tool_call","tool":"propose_candidate","goal":"player.money","inputs":"sha256:...","status":"started"}
{"seq":13,"stage":"S4","step":"tool_call","tool":"propose_candidate","goal":"player.money","inputs":"sha256:...","outputs":"sha256:...","status":"done","ms":41}
```

`status` is `started`, `done`, `failed` or `refused`. Lines may carry `cost_usd` and a short `note`. Stage `run` marks bookkeeping: the harness's `start`, `resume`, `halt`, `finish` and `journal_repair` lines, and `autopilot_status` calls.

**Resume.** The harness journals each of its stages before and after it runs. On resume it skips a stage that the journal shows as finished and runs again a stage that started and never ended. A crash in the middle of a write leaves a torn last line. Readers ignore it and report it, and the next append drops it and records a `journal_repair` line. A new model session starts from the journal and `goals.json`, not from the model's memory. A tool call cut between its effect and its `done` line runs again. Most goal tools give the same result when repeated. `record_replication` and `request_approval` add a record each time, so repeating one of those can add a second record.

## Stop rules

The harness checks these before each stage, and the MCP server before each tool call. The first rule that holds halts the run. In the MCP server it refuses the call and tells the model to end its session.

1. The owner's `stop` flag.
2. A hazard: an engine pack that refuses all work on the title, or a `hazard` line in the journal.
3. Two game crashes (`game_crash` lines).
4. The spending cap, only when `model_usd` is above 0.
5. Five failed steps in a row. A `done` line resets the count, and refusals leave it alone.
6. The owner's `pause` flag.

A pause leaves the run `paused`, and `run` resumes it. Every other rule leaves it `stopped`.

## The fence

The fence is the set of rules that live in code, where no mission file or prompt can change them.

| Rule | Where it holds |
| --- | --- |
| Single player only | Recon's live verdict refuses live play on live consent `never`, anti-cheat files in the install folder, a Microsoft Store build, an install check that could not finish, a pack that refuses all work or live probes (`refuse_all`, `refuse_discovery_probes`), a `gate_only` title, an online-only title, or a title that never goes live (Forza Horizon 6). Red Dead Redemption 2 may go live in Story Mode only. The verdict lists the conditions every launch must keep. The MCP server refuses live tools unless the verdict allows them. |
| Protected code stays closed | The MCP server refuses a tool call with an RVA inside an opaque executable section, and a path into the install folder other than the EXE. |
| No game data in a public push | `fence::content_check` refuses binaries and game formats, pictures, executables under any name, files over 1 MiB, local scratch, per-build JSON outside a fixtures folder, answer keys, decompiled code and saves. In CI, `scripts/content-guard.sh` runs the same checks except the last three. |
| Evidence is honest | Outside the harness: attested evidence in the goals crate and the approval policy (later work orders) |
| Refusals are respected | Outside the harness: the model runner holds a refused goal (not built yet) |

## MCP autopilot mode

`sledgehammer-mcp --goals-project <project> --autopilot <run folder>` serves a run's model session. The server:

- refuses to start without the run's `mission.toml` and `recon.json`, for another project's run, or for a stopped or finished run;
- forces `--redact` when the mission sets `redact = true`, and opens no live session unless the live verdict allows one;
- journals every `tools/call` as `started`, then checks the flags and stop rules and returns an error that tells the model to end its session when one holds (`autopilot_status` still answers), applies the fence, runs the tool, and journals `done`, `failed` or `refused`;
- adds `autopilot_status` (run ID, stage, spend and cap, stop counters, the fence) and `hold_goal` (holds a goal with a reason, as `goals hold` does).

`--client-config` keeps `--autopilot` in the snippet. Without `--autopilot` the server behaves as described in [AI-ASSISTANTS.md](AI-ASSISTANTS.md#goal-driven-mcp---goals-project).
