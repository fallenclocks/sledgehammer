# Autopilot runs

`sledgehammer-autopilot` drives one Autopilot run over a private project. It reads the owner's mission file, checks the PC and the game install with the game closed, journals every step and every tool call, applies the stop rules, and resumes an interrupted run from its journal. It is a developer tool (`ships = "developer"`), so the release guard keeps it out of player builds.

**Status:** harness core, offline only. The work after recon is not built yet: with backend `none` the deterministic first pass, and with `claude-code` the lead model's session, are journaled no-ops. A run does not launch the game, call a model or push anything. The approval policy, model approvals through the MCP server's `approve_goal`, clean runs and the owner's revert are built and tested on generated fixtures; no model has approved a goal in a real run yet.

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
| `trust` | The run policy this mission gives and the game's clean runs, run by run, from the trust ledger. See [Clean runs](#clean-runs). |
| `revert` | `--goal <id> --reason <text> [--by <label>]`: the owner reverts the model's approval of a goal. See [The owner's revert](#the-owners-revert). |

Every command takes `--mission <file>` (default `./autopilot.toml`). `status`, `pause`, `stop` and `report` take `--run <id>` (default: the newest run). Exit codes: `0` done, `1` error, `2` the run paused or stopped. `plan` returns `2` when preflight or recon would stop a run. `plan` also prints the run policy, and `plan` and `run` refuse a mission whose `[policy]` would loosen the framework's policy.

## Mission file

`autopilot.toml` (`sledgehammer.autopilot-mission/1`) stays on the owner's PC and is never committed. Parsing is strict: unknown sections, keys and words are errors, and so are a byte-order mark and an unfilled `<placeholder>`. Relative paths are read from the mission file's folder. Only `schema` and `[game]` are required.

| Section | Keys, with defaults |
| --- | --- |
| `[game]` | `exe` and `project`. Optional: `framework`, `profile` (a `[[profiles]]` ID in the framework's `sledgehammer.toml`), `install` (the install root when the EXE sits in a subfolder; by default the EXE's folder above `bin`, `x64`, `Binaries` or `Win64`) and `trust_ledger` (a trust ledger file shared with other projects of the same game; by default `<project>/autopilot/trust.jsonl`) |
| `[goals]` | `sources` (`framework_wish`, `framework_table_key`, `framework_screen_value`, `starter_pack`, `engine_pack`; by default all five with a framework, otherwise the last two), `starter_packs` (`["core_framework"]`), `breadth` (`false`) |
| `[live]` | `consent` (`never`; `ask` and `standing` parse, and the fence decides what they allow), `quiet_hours` (`HH:MM-HH:MM`, required for `standing`) |
| `[model]` | `backend` (`none`, or `claude-code`; `api` and `local` parse, but `run` refuses them until they are built), `lead`, `screens`, `breadth` |
| `[settings]` | `model_usd` (`0`, no cap; spend is always reported), `save_backup` (`true`), `input_pause` (`false`), `redact` (`true`) |
| `[package]` | `sync` (`preview`, `off` or `apply-local`), `push_branch` (`false`) |
| `[policy]` | Optional. The keys of the framework's `[profiles.autopilot]`, each only stricter than the framework's value. See [Policy](#policy). |

## Run folder

Runs live in `<project>/autopilot/runs/<run-id>/`. Run IDs sort by time, as in `20261219T061530Z-01`, and `autopilot/runs/latest` names the newest run. JSON files are written to a temporary file and then renamed into place.

| File | Contents |
| --- | --- |
| `mission.toml` | The mission as the run started. A resumed run keeps it, and the MCP server reads it. |
| `recon.json` | `sledgehammer.autopilot-recon/1`: the EXE's digest, the engine packs checked and their `identify` report, the hazards that bind, opaque code ranges, the install check and the live verdict |
| `state.json` | `sledgehammer.autopilot-state/1`: `running`, `paused`, `stopped` or `finished`, with the stage, the reason and timestamps |
| `policy.json` | `sledgehammer.autopilot-run-policy/1`: the run policy, written when the run starts. A resumed run keeps it, and the MCP server's `approve_goal` follows it. |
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

**Resume.** The harness journals each of its stages before and after it runs. On resume it skips a stage that the journal shows as finished and runs again a stage that started and never ended. A crash in the middle of a write leaves a torn last line. Readers ignore it and report it, and the next append drops it and records a `journal_repair` line. A new model session starts from the journal and `goals.json`, not from the model's memory. A tool call cut between its effect and its `done` line runs again. Most goal tools give the same result when repeated. `record_replication` and `request_approval` add a record each time, so repeating one of those can add a second record. A repeated `approve_goal` whose first call was recorded is refused, because the goal is already Approved or already waits for the owner. One cut before its approval was written runs again, and the cut run no longer counts as clean.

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
| Evidence is honest | Outside the harness: attested evidence in the goals crate. A model approval keeps only tool-checked roads, and the run policy decides what the model may approve (see [Model approvals](#model-approvals)). |
| Refusals are respected | Outside the harness: the model runner holds a refused goal (not built yet) |

## MCP autopilot mode

`sledgehammer-mcp --goals-project <project> --autopilot <run folder>` serves a run's model session. The server:

- refuses to start without the run's `mission.toml` and `recon.json`, for another project's run, or for a stopped or finished run;
- forces `--redact` when the mission sets `redact = true`, and opens no live session unless the live verdict allows one;
- journals every `tools/call` as `started`, then checks the flags and stop rules and returns an error that tells the model to end its session when one holds (`autopilot_status` still answers), applies the fence, runs the tool, and journals `done`, `failed` or `refused`;
- adds `autopilot_status` (run ID, stage, spend and cap, stop counters, the fence, and under `approvals` what the model may approve, the game's clean runs and whether a contract-tier approval would wait), `hold_goal` (holds a goal with a reason, as `goals hold` does) and `approve_goal` (see [Model approvals](#model-approvals)).

`--client-config` keeps `--autopilot` in the snippet. Without `--autopilot` the server behaves as described in [AI-ASSISTANTS.md](AI-ASSISTANTS.md#goal-driven-mcp---goals-project): there is no `approve_goal`, and agents cannot approve.

## Policy

The run policy decides what the run's model may approve. The framework commits it as `[profiles.autopilot]` in its `sledgehammer.toml` (`sledgehammer.autopilot-policy/1`, see [FRAMEWORKS.md](FRAMEWORKS.md#autopilot-policy)). A profile without the section, and a mission without a framework, get the defaults.

| Key | Default | Stricter means |
| --- | --- | --- |
| `model_may_approve` | `["breadth", "patch_carry", "contract"]` | Fewer tiers |
| `contract_after_clean_runs` | `3` | More clean runs before a contract-tier approval stops waiting for the owner |
| `carry_on_patch` | `"two_roads"` | `"off"` |
| `flag_without_semantic_road` | `true` | `true`: the run's report lists approvals without a tool-checked semantic road first. The record carries the flag either way. |
| `max_road_error_ppm` | `1000` | A lower ceiling |
| `breadth_wrong_rate_ceiling` | `0.01` | A lower ceiling |
| `consent_ceiling` | `"standing"` | `"ask"`, then `"never"` |

The mission's `[policy]` may set any of these keys (and `schema`, which must match), but only stricter than the framework's value. `plan` and `run` refuse a mission that would loosen a key, naming the key, and refuse a `[live] consent` above the effective `consent_ceiling`. A new run writes the result into `policy.json`: the framework's policy, the mission's table, the keys it made stricter, the effective policy, the game whose clean runs count, and the trust ledger.

## Model approvals

In an Autopilot run the model approves a goal only through the MCP server's `approve_goal`. Its arguments are `goal_id`, `beliefs` (1 to 8 short notes), `rivals_ruled_out` (1 to 8), `reason` (8 to 600 characters) and an optional `tier`. Unknown arguments are refused, and the model cannot attest a road. The server:

- signs the approval as the mission's lead model, `model:<id>`;
- re-judges the goal and keeps the tool-checked roads the judge counted, with who checked each;
- refuses an unknown, Approved or Held goal, a goal with active contradictory evidence, a goal the judge still bounces (more research, or a self-replication first), a tier the policy does not let the model approve, a tier looser than the goal's, and a goal that already waits for the owner on a model approval;
- flags the approval: `no_tool_checked_semantic_road`, `judge_below_high_confidence_ready` (the judge wants a person's judgement), and `road_error_above_ceiling:<kind>` when a road kind's measured error rate is above `max_road_error_ppm` (measured rates come with later work; until then `road_error_ppm` is empty and this flag never shows);
- writes the trust ledger line, then the approval.

Every goal is contract tier today; work on breadth goals and patch carries adds the other tiers. A contract-tier approval waits for the owner while the game has fewer than `contract_after_clean_runs` clean runs. One that waits approves nothing yet: it goes into the owner's queue as an ordinary approval request. One that does not wait approves the goal exactly as the owner's approval would: every signature is re-verified on the game's EXE, and nothing is written without it. Its decision line names the model as `decided_by`.

The record is an ordinary `sledgehammer.approval-request/1` line in `<project>/approvals/requests.jsonl` whose `requested_by` is `model:<id>` and whose `model_approval` field (`sledgehammer.model-approval/1`) keeps the run, the game, the tier, the decision, `decided_by`, the judge's tier, the roads, `road_error_ppm`, the model's beliefs, rivals ruled out and reason, the flags, the clean runs at the time, and whether and why it waits. Request files from before model approvals keep loading. Only `approve_goal` writes `model:` labels: the approvals code refuses a `model:` requester or decider from every other caller (the goals CLI, Desktop and the MCP server's `request_approval`), and a model approval whose record disagrees with itself fails to load.

## The owner's batch

Model approvals that wait sit in the owner's approval queue beside the requests agents queue, marked as the model's. Desktop's approval inbox shows who approved, whether it waits, and on hover the run, tier, flags and the model's words. `sledgehammer-discover goals approvals` prints a `model approval by ...` line under each. Clear ones join **Clear & Ready** and the batch approval re-verifies them on the EXE. Ones the judge left to a person wait in **Needs Your Decision**. The owner's approval confirms the model's; a rejection, a hold or a live check overturns it.

## Clean runs

A run is **clean** when it finished and every model approval in it stands: confirmed in the owner's batch, or shipped and still approved. A run is **broken** when the owner held, rejected or reverted one of its approvals, sent one back for a live check, or its records are incomplete or cannot be read (for example, the process stopped between the ledger line and the approval). A run is **open** while it runs, when it stopped before finishing, and while one of its approvals waits. Runs without a model approval do not count.

The count is derived each time, never stored. The trust ledger (`sledgehammer.autopilot-trust/1`, one JSON line per model approval and per revert) names each approval's request; the project's approvals files say whether it stands, and the run's `state.json` whether the run finished. The count walks the game's runs from the newest backwards: open runs are skipped, a broken run ends the count, and each clean run adds one.

Clean runs count per game: the mission's framework profile (`profile:<id>`), or without a profile the project (`project:<digest of its folder>`). A patch-day project of the same game shares the count by naming the same profile and the same `trust_ledger` file. `trust` prints the count with each run and why it counts as it does.

## The owner's revert

```powershell
& $ap revert --goal player.money --reason "The live check opened the wrong menu"
```

`revert` overturns the model's approval of a goal that it approved, or that the owner's batch confirmed. It writes the ledger's `revert` line first, so the game's clean runs reset to zero even if a later step fails. Then it holds the goal with the owner's reason, so it leaves Approved and stays out of exports, and appends a `held` decision to the model's request. `--by` labels the owner (default `cli`, recorded as `person:<label>`); `tool:`, `agent:`, `model:` and `auto:` labels are refused. Runs that started before the revert no longer count. To work on the goal again, the owner reopens it with `goals approval-request --kind reopen_hold`.
