# Autopilot runs

`sledgehammer-autopilot` drives one Autopilot run over a private project. It reads the owner's mission file, checks the PC and the game install with the game closed, journals every step and every tool call, applies the stop rules, and resumes an interrupted run from its journal. It is a developer tool (`ships = "developer"`), so the release guard keeps it out of player builds.

**Status:** harness core and the deterministic first pass, offline only. With backend `none` a run indexes the EXE, loads goals and runs the offline tools ([below](#the-none-backend-and-the-first-pass)). With `claude-code` the lead model's session is not built yet and is a journaled no-op. A run does not launch the game, call a model or push anything.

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
| `plan` | Preflight (S0) and recon (S1) only. Prints `sledgehammer.autopilot-plan/1`: the mission in brief, the checks, the recon report, the live verdict and what a run would do. With backend `none` it adds `first_pass`: what S2 would do to the project folder and, per goal, which steps of S4 would run. Writes no file and changes no goal. |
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

## The `none` backend and the first pass

Backend `none` runs Autopilot with no model: the cheap, deterministic first pass that CI can run and that a model run starts from. It chains what the CLI does by hand, in the order below, and calls the same library code the CLI calls. It opens no game, makes no model call and spends nothing. Its code is `crates/sledgehammer-autopilot/src/playbook.rs`.

| Stage | Step | What it does |
| --- | --- | --- |
| S2 | `index` | Indexes the EXE with `sledgehammer_discover::offline::run`, the entry point behind `sledgehammer-discover run --exe-only`, into the mission's project folder. A folder that already holds a project of the same build is reused. A folder that holds another build's project, or a project that cannot be read, is refused with the reason, and the run stops without touching its goals. When the profile names both an engine pack and run directions, they are checked as the CLI does. The run folder already sits in the project folder, so the pass marks a folder that holds nothing else as a project folder first. |
| S3 | `load_goals` | Loads the mission's `[goals] sources` into `goals.json`: `framework_wish` and `framework_screen_value` from the profile's run directions, `framework_table_key` from the profile's `[profiles.sync]` `requirements` file (else its `table_path`), `starter_pack` from `starter_packs`. `engine_pack` names a source that yields no goals today. Only the sources the mission lists are read. A fresh project keeps the default `jackpot` pack, as `goals init` does. Running it again adds nothing and writes nothing. A framework file that is missing, escapes the framework folder or does not parse stops the run. |
| S4 | per open goal | Pending, lead and observed-live goals, in the project's dependency order. Approved and held goals are the owner's and are left alone. |

S4 runs these steps for each open goal, in this order, and skips the ones that do not apply:

1. `anchors`, for a goal with no candidate: the ranked suggestions of `goals brief`, as RVAs and signals only, written to `first-pass.json`. The pass never turns a suggestion into a lead. A lead needs cited evidence and a counter-check, and only a reader of the code can write those.
2. `auto_sig`, for a lead or observed goal whose candidate has an RVA and is not verified, or has fewer than two kinds of signature: `goals auto-sig`, once per candidate and build. It records its replication attempt with the `tool:goals-auto-sig` attestation, like the CLI.
3. `verify`: `goals verify` for the goal.
4. `decompile`, only where a managed or overriding Ghidra toolchain is already installed (nothing is downloaded), for a verified function candidate that has no Ghidra evidence yet.
5. The hook for tool-run replications (`playbook::tool_run_replications`). It does nothing yet: AP-07's replications run here, after the deterministic tools and before the judge.
6. `judge`: `goals judge` for the goal.

A goal whose candidate lies inside an opaque range (recon's fog) gets one `fence` step, journaled `refused`, and no tool. The stop and pause rules are checked between goals. A paused run resumes with the goals it had not reached.

**Journal.** Each step is journaled `started` and then `done`, `failed` or `refused`, with the digests of its inputs and outputs. The inputs name what the step works on (goal, candidate RVA, build, sources), not what it changes, so a resumed run skips a step it finished and runs again one that was cut. A tool that cannot run (a file cannot be read, a tool errors) ends its step `failed`, and the pass goes on with the next goal. A check that ran and said no, such as a signature that is not unique, is a `done` step whose note says so, so honest negatives never count toward the five-misses stop rule. A failure in S2 or S3 stops the run, because nothing after it is safe.

**Result.** `first-pass.json` (`sledgehammer.autopilot-first-pass/1`) in the run folder lists every goal with its status, source, candidate RVA, whether it is verified on the build, its signature kinds, the judge's tier, its steps and, for goals with no candidate, the suggested anchors. It holds RVAs and goal IDs, so it stays in the private run folder.

**Tests.** The autopilot tests run the pass on generated fixtures with known answers: the generated EXE resolves each lead to the address it was built around, and `goals.json` equals what `auto-sig --all-leads` and `verify` give by hand. A run cut after any journal line resumes to the same `goals.json`. A second run on an unchanged project changes no file outside its own run folder.

### Compare the first pass with the offline gate (Cyberpunk 2077)

The offline gate rehearsal ended at 5 of 19 goals approved (see [BENCHMARK.md](BENCHMARK.md)). That cannot run in CI. To compare on your PC, run the first pass on a copy of that rehearsal's project, so the original stays as it is:

```powershell
$ap = ".\target\release\sledgehammer-autopilot.exe"
Copy-Item -Recurse "<rehearsal project folder>" "<comparison project folder>"
& $ap init --mission .\cp77-first-pass.toml --exe "<Cyberpunk 2077 folder>\bin\x64\Cyberpunk2077.exe" --project "<comparison project folder>"
# In cp77-first-pass.toml: [goals] sources = ["starter_pack"] and
# starter_packs = ["jackpot", "core_framework", "rpg_starter"]; add the framework folder
# and sources "framework_wish" if you want the four run-direction wishes (19 goals in all).
& $ap plan --mission .\cp77-first-pass.toml
& $ap run --mission .\cp77-first-pass.toml
& $ap report --mission .\cp77-first-pass.toml
# The result per goal is first-pass.json in the newest folder under
# <comparison project folder>\autopilot\runs. The gate's own counts, on the same copy:
sledgehammer-discover goals list --project "<comparison project folder>" --json
```

Read the result like this: the 5 approved goals stay approved (the pass never touches approved goals), the leads should keep or gain a verified locator and a judge tier, and every pending goal should show its suggested anchors. A first pass on a project with no leads (a fresh folder) reaches 0 of 19, since leads come from a person or a model; that is the baseline a model run starts from.

## MCP autopilot mode

`sledgehammer-mcp --goals-project <project> --autopilot <run folder>` serves a run's model session. The server:

- refuses to start without the run's `mission.toml` and `recon.json`, for another project's run, or for a stopped or finished run;
- forces `--redact` when the mission sets `redact = true`, and opens no live session unless the live verdict allows one;
- journals every `tools/call` as `started`, then checks the flags and stop rules and returns an error that tells the model to end its session when one holds (`autopilot_status` still answers), applies the fence, runs the tool, and journals `done`, `failed` or `refused`;
- adds `autopilot_status` (run ID, stage, spend and cap, stop counters, the fence) and `hold_goal` (holds a goal with a reason, as `goals hold` does).

`--client-config` keeps `--autopilot` in the snippet. Without `--autopilot` the server behaves as described in [AI-ASSISTANTS.md](AI-ASSISTANTS.md#goal-driven-mcp---goals-project).
