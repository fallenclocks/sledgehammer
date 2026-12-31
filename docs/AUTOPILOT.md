# Autopilot runs

New to Sledgehammer? Read [Start here](START-HERE.md) first.

`sledgehammer-autopilot` drives one Autopilot run over a private project. It reads the owner's mission file, checks the PC and the game install with the game closed, journals every step and every tool call, applies the stop rules, and resumes an interrupted run from its journal. It is a developer tool (`ships = "developer"`), so the release guard keeps it out of player builds.

**Start offline.** Folder discovery and the [first pass](#the-none-backend-and-the-first-pass) work with the game closed. With backend `none`, the run indexes the executable, loads goals and runs the offline tools. The [Claude Code backend](#backends-and-the-model-runner) adds a lead model after that pass. [Live sessions](#live-sessions) require a separate mission configuration, a supported build and the owner’s consent. A run never pushes anything. The end-to-end tests use a scripted model and generated games, including a Windows dummy host. Live behavior and model approvals on commercial games remain unverified.

## Start with a game folder

For a Windows x64 single-player game, close the game and run the following from the root of this checkout. In the portable developer workbench skip the build and set `$discover` to `'.\sledgehammer-discover.exe'`.

```powershell
cargo build --release --locked -p sledgehammer-discover -p sledgehammer-autopilot -p sledgehammer-mcp
$discover = '.\target\release\sledgehammer-discover.exe'
$game = 'D:\Games\Example'
$result = & $discover game $game --question "How does this game save progress?" | ConvertFrom-Json
$result.status
$result.next_action
$result.next_goals
$result.local
```

The folder alone is enough. A wanted manifest, question and project path are optional. To follow the run from another screen, add `--watch` after the game folder. Build the [optional viewer](PASSIVE.md#build-once) beside the tools. Its absence prints a warning. Closing it leaves the worker running.

```powershell
$result = & $discover game $game --watch --json | ConvertFrom-Json
$result.progress
if ($result.status -eq 'ready') {
    Get-Content (Join-Path $result.local.discovery 'files.md')
}
```

The first status goes to stderr while the installation is being selected. Stdout carries a single JSON result. A folder with no eligible image yields `no_exe`. Likely helpers and tied candidates require a choice. When another worker owns the same project, the second caller gets `preparing` with `attached` set. Repeating the command after completion checks the build and resumes reusable work.

The offline inventory checks the selected program and its data for type lists. A separate code library, when present, gets its own reports and build identity. Each result is `found`, `no_list` or `withheld`. Unreadable code stays closed. A cached report must match the installation, build, index revision, reader version, source, file digest and summary receipt. Record counts from the two readers can overlap. Read `files.md` beside the indexed goals report before deciding whether more evidence would help.

Before finishing, the same [naming rules](SYSTEMS.md) as `library` look for systems without a game-specific vocabulary. For each readable module, `files.md` links to a private `systems.md` or `home-systems.md`. The corresponding JSON preserves the supporting evidence. A warm pass checks both input digests, the systems report and the rendered page before reusing them. Names stay local. The assistant receives counts in `files.systems` and `progress.suggestions`. These are hypotheses. No field has been verified and no target was accepted into a library by this command.

Under `local.discovery`, `status.json` is replaced atomically and `events.jsonl` records ordered milestones. Each `(run, seq)` pair is one step. `updated` is the heartbeat and `progress_at` is the last step. The viewer warns after six seconds of silence during active work. Once a writer holds the lock it can recover an incomplete final event and close an abandoned run. An owner pause or stop wins over a retry. To reconnect without starting work, pass this folder to `sledgehammer-watch.exe`. Add `--once` for the terminal view.

`sledgehammer-discover game` forwards to the adjacent `sledgehammer-autopilot game`. An [MCP host](AI-ASSISTANTS.md#start-with-a-game-folder) can begin the same workflow directly with `sledgehammer-mcp --game-dir <folder>`. The calling assistant supplies the reasoning. Sledgehammer makes no model request, launches no game, and grants no model approval rights in this mode.

1. **Choose a target.** The inventory checks x64 PE headers and skips links and reparse points. Shared selection rules recognize Unreal shipping builds, Unity data folders and common helper programs. File size never breaks a tie. Use `--exe 'bin\Example.exe'` to select a compatible executable inside the installation explicitly. Folder mode accepts executables up to 512 MiB. The rest of the installation can be larger.
2. **Prepare private work.** Sledgehammer uses a separate folder per installation, executable and build under `.sledgehammer-local/games` in the working directory. Use `--workspace 'D:\Private\Sledgehammer'` to choose another base. Keep the base outside the game. Use the same base on later calls. A changed executable gets a fresh project and keeps the old one intact. Approvals of the old project [carry over](#approvals-across-game-updates) where two kinds of evidence agree.
3. **Run the offline pass.** The harness checks built-in engine packs, restrictions and code readability, indexes the selected EXE and seeds `jackpot` and `core_framework`. These nine starting questions cover engine registries, the frame loop, assets, saves, menus, the local player and camera. There is no guarantee the game exposes all of them on disk. An engine match can be absent or uncertain. A suggested anchor is a place to investigate.
4. **Continue with the caller.** On `ready` the CLI returns `local.project`, `local.exe`, `local.run`, a Markdown report at `local.report`, `local.goals_mcp_argv` (to attach `sledgehammer-mcp --goals-project` directly to the indexed project), and `local.live_handoff` (live-session eligibility against single-player and built-in pack gates, plus `live_mcp_argv`, `autopilot_init_argv`, and a `recorder_hint` when eligible). By default folder mode stays redacted (`next_argv` passes `--redact`); pass `--local-context` explicitly on your local PC to propagate `--local-context` into `mcp_argv`, omit `--redact` from `next_argv` / `goals_mcp_argv` / `live_mcp_argv`, and enable strings/RTTI/registries plus `decompile_target`, `plan_live_check`, and `export_preview` in folder MCP mode. Pass each array as separate arguments to the trusted local tools. The CLI omits a command if the companion program is missing or linked and explains why in `local.handoff_diagnostics`. Keep the result private. The server's `game_start` supplies the shared summary without the CLI's local paths.

Omit `--question` to explore the starting goals. Desktop keeps the installation root when you choose a nested executable. The ready response includes the following.

- `installation_digest` identifies the EXE and selected sidecars. It does not cover the entire installation. After a patch or stale-session refusal, reconnect, run discovery again and compare the new inventory. Never copy an old approval or address forward by hand. The offline pass carries the ones it can [prove twice](#approvals-across-game-updates).
- `companions` reports selected adjacent DLLs and conventional Unity sidecars. Selection scans up to 4,096 directory entries and considers up to eight files with limits of 256 MiB each and 384 MiB combined. Check skipped counts, missing metadata and per-module status. An exceeded directory limit discards partial selection. Missing or unreadable inputs leave gaps. Only indexed native modules support address inspection. Managed table headers, IL2CPP metadata (with or without an assembly scan) and Unreal clues can guide investigation. They do not establish gameplay behavior.
- `inventory` summarizes `sledgehammer.capabilities/1`. Read the private `capabilities.json` at `local.inventory` or page with `game_inventory` (up to 50 rows). Check verification, blockers, owner review and `semantic_status` separately. A prior-build comparison may be unavailable. Even a unique relocation needs fresh verification and review. Owners can [score the snapshot locally](CAPABILITY-SCORING.md) against private independent answers.
- `package_preview` lists eligible locators and reasons for withholding others. Eligibility requires review of the locator and its entire prerequisite chain. Even then, behavioral evidence may be missing. Never call an unknown ABI. For a typed field writer, confirm object identity and lifetime before use. The preview neither exports nor activates anything.

The owner can control a ready session even after its initial pass finishes. Use `sledgehammer-autopilot pause --mission "<local.run>\mission.toml"` with the actual run directory. Substitute `resume` to continue or `stop` to end that run permanently. Stop takes precedence. These controls stay outside the directory client.

For example, to read the first brief locally after the PowerShell commands above, use the following.

```powershell
if ($result.status -eq 'ready' -and $result.next_goals.Count) {
    & $discover goals brief --project $result.local.project --exe $result.local.exe --goal $result.next_goals[0].id --redact --json
}
```

The `sledgehammer.game/1` response has these states.

| Status | Next step |
| --- | --- |
| `ready` | Follow `next_goals`. Review evidence, check a rival, propose, verify and judge. Refresh after changes. Respect holds and pending owner decisions. |
| `needs_exe` | Review the ranked relative paths in `candidates`. Use `--candidate-offset <N>` with `next_offset` to see the next page or `0` to return to the first. Paging never creates a project. If the choices change and the page becomes invalid, repeat the original command. Supply the chosen `--exe` without the offset. |
| `no_exe` | Choose the actual installation folder containing a supported x64 executable. |
| `preparing` | MCP only. Wait `retry_after_ms` and repeat `game_start({})`. |
| `paused` or `stopped` | Stop work. Inspect `halt_cause` and the local run state. The directory command preserves owner flags. |

CLI exit codes are `0` for ready, `2` for a choice, missing target, pause or stop, and `1` for invalid arguments or an error. Repeating the command checks the same build and refreshes the advice. It preserves a finished pass and its goals. Keep the installation unchanged while tools are using it. Reconnect after an update.

If the process died during a running pass, the next call can repeat the pass in a new numbered run after checking the saved mission and acquiring the locks. A matching interrupted index can resume from its checkpoint. A remaining `.writer.lock` blocks recovery. Wait for the writer to finish. If startup was incomplete or you cannot confirm the old writer has exited, leave the files intact and use a separate `--workspace`. Keep owner pauses and stops in effect.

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
| `game <dir> [--exe <path>] [--workspace <base>] [--candidate-offset <N>] [--question <text>] [--local-context] [--json]` | [Prepare a folder for the calling assistant](#start-with-a-game-folder). Always prints JSON on a successful run. |
| `init` | Writes a commented `autopilot.toml` with backend `claude-code` (a comment says `none` runs without a model) and live consent `never`. Replacing one needs `--force`. |
| `plan` | Preflight (S0) and recon (S1) only. Prints `sledgehammer.autopilot-plan/1`: the mission in brief, the checks, the recon report, the live verdict and what a run would do. With backend `none` or `claude-code` it adds `first_pass`: what S2 would do to the project folder and, per goal, which steps of S4 would run. Writes no file and changes no goal. |
| `run` | Resumes the newest paused or interrupted run, or starts a new one. `--new` always starts one, `--run <id>` picks one, and `--pack <pack.json>` adds engine packs to a new run. Running a paused run clears its pause. |
| `status` | State, flags, spend and cap, the journal summary, the stop rule that would halt the run now, and the live verdict. |
| `pause`, `stop` | Sets the flag. A process driving the run halts at its next check, and the MCP server refuses every later call. With no process driving the run, the halt is recorded at once. |
| `report` | Writes `report.md` and `report.json` (`sledgehammer.autopilot-report/2`) into the run folder and prints the Markdown; `--json` prints the JSON instead. See [Reading the report](#reading-the-report). |
| `trust` | The run policy this mission gives, the game's clean runs, run by run, from the trust ledger, and its supervised runs. See [Clean runs](#clean-runs) and [Consent](#consent). |
| `consent` | The owner reads `consent_request.id` from `status`, then runs `consent --request <id> --yes` or `consent --request <id> --no` for the same run. Both accept `--by <label>`. See [Consent](#consent). |
| `supervised` | `--pass` or `--fail` `[--note <text>] [--by <label>]`: the owner's verdict on a run whose live session they said yes to and watched. See [Consent](#consent). |
| `saves` | `list`, or `restore --backup <id>`: the run's save backups. See [Save backups](#save-backups). |
| `revert` | `--goal <id> --reason <text> [--by <label>]`: the owner reverts the model's approval of a goal. See [The owner's revert](#the-owners-revert). |
| `fixture` | `--out <folder> [--lead <model>] [--effort <level>]`: writes the generated fixture mission and its answer key for the lead comparison. See [The lead model](#the-lead-model). |
| `score` | `[--mission <file>] [--run <id>] [--out <play-score.json>] [--json]` scores how a run played: functions proven per game minute, time per action and wasted trials. `--compare <run folder or play-score.json> --compare <...>` lines two or more runs up. See [Play score](#play-score). |
| `score --key` | `--key <answer-key.json> [--mission <file>] [--run <id>] [--out <score.json>] [--json]` scores a finished run's approvals against the fixture's key; `--compare <score.json> --compare <score.json>` lines saved scores up. See [The lead model](#the-lead-model). |
| `calibrate` | Measures the road error rates on generated fixtures and prints the table; `--out <file>` writes it, `--check` exits `1` when the committed table is stale, `--rates [--mission <file>]` prints the rates `approve_goal` shows. See [Road error rates](#road-error-rates). |

Mission commands take `--mission <file>` (default `./autopilot.toml`). `game` builds its own offline mission. `status`, `pause`, `stop`, `report`, `consent`, `supervised` and `saves` take `--run <id>` and default to the newest run. Commands return `0` on success and `1` on error. `run` returns `2` when paused or stopped. `plan` returns `2` when preflight or recon would stop a run. `plan` also prints the run policy, and `plan` and `run` refuse a mission whose `[policy]` would loosen the framework's policy.

## Reading the report

`sledgehammer-autopilot report` writes two files into the run folder, `report.md` for a person and `report.json` for tools, and prints the Markdown (`--json` prints the JSON instead). Both are rewritten each time, so a report of a run still in progress is a snapshot. The report reads the run folder, its mission copy, `goals-at-start.json`, `recon.json`, `policy.json` and `first-pass.json` when present, and the project's goals, approvals and trust ledger. It changes none of them.

The Markdown opens with what happened, what needs the owner and the spend, then the tables:

| Section | What it shows |
| --- | --- |
| Model approvals | Every approval the model made in the run, flagged ones first. A flag is set when the approval carries a flag, or when no tool-checked semantic road supports it. Each row lists the tier, the judge's tier, where the approval stands (`waiting`, `confirmed`, `stands`, `overturned`, `incomplete`), the roads with who checked them, and the flags. Below the table: the model's beliefs, the rivals it ruled out, the measured error rate of each road kind when one is known, and who decided. |
| Goals | Goals by state at the start and at the end, every goal whose state changed with its state then and now, and the goals still open. The start is the run's `goals-at-start.json`, so the comparison is exact (`start_recorded` is `true`). A changed goal says what the run did: `model approval`, `held` (by a `hold_goal` call, by the harness after a refusal, or by a tool's own check, such as the conflict check of `propose_candidate`), `added` (the goal sources added it), `removed` or `state changed`. A run from before that file has its start inferred: a goal it approved or held was open at the start, so it counts under `open_at_start`. |
| Owner's list | The approvals waiting for the owner's batch, the overturned or incomplete ones, the goals held in the run with their reasons (every goal held now that was not held at the start, whatever held it), and the refused steps with their notes. |
| Spend | The total, the cap if one is set, and each costed journal line: a lead session or a helper call. |
| Counts | Tool calls and refused calls, failed steps, game crashes, resumes and hazards. |
| Clean runs | The game's consecutive clean runs and each run that counts, with its verdict and why. |
| Live sessions | Only when the run had one or left a consent request: each session's kind, consent basis, length, end and whether the game crashed, and a request still open or expired. See [Live sessions](#live-sessions). |
| Play score | Only when a live session reached the game. See [Play score](#play-score). |

`report.json` (`sledgehammer.autopilot-report/2`) holds the same facts, plus the run's times and the step durations, in milliseconds (`*_ms`). It has no path fields. Free text (a model's reason, a warning) is masked the way the MCP server masks: absolute paths are always masked, and the signed-in user's names are masked in both files.

## Play score

A run that reached the game gets a play score, so the next run can be compared with the last one. `run` writes it into the run folder as `play-score.json` (`sledgehammer.autopilot-play-score/1`) whenever the run ends or pauses, and prints it. `score` makes it again for any run, also one from before this file existed. It needs no answer key and changes nothing.

```powershell
& $ap score --mission .\autopilot.toml                                  # the newest run
& $ap score --compare <last run folder> --compare <new run folder>      # side by side
```

The folders may belong to different projects, such as two builds of one game. A folder is scored when you compare it, and its project must still be where the run's mission says; a saved `play-score.json` needs nothing else.

| Measure | How it is counted |
| --- | --- |
| Proven | Goals whose last live check in this run confirmed them. Only checks that tool code ran and recorded count, never a model's own word, and offline checks do not count. Recipes whose held-out trials wait for your label review are listed apart, without their verdict |
| Game time | From the live link's first answer to the session's end. After a crash it ends where the recording ends, because a crash can be noticed minutes later |
| Time per action | From the start of one action to the start of the next, on the game's clock: the median and the mean. Two more rows give the median time to send an action and let the screen settle, and to read the screen |
| Wasted trials | Trials nothing can be learned from: the owner touched the controls, another screen showed, the action did not finish, the game was loading or not in front, or the recorder missed part of the time right after it. Actions that only move the game back to the start screen are moves, not trials |

The recording is checked again for every trial that was compared through it, with the action hunt's own limits (1,000 ms before the marker and 500 ms after). A run whose session counted such trials without noticing is therefore judged like a newer one. A canary's trials do not use the recording. When a recording is gone, the score says how many trials it could not check.

One run is a small sample. The proven rate compares two runs only when they tried the same goals; the comparison says so when they did not.

## Mission file

`autopilot.toml` (`sledgehammer.autopilot-mission/1`) stays on the owner's PC and is never committed. Parsing is strict: unknown sections, keys and words are errors, and so are a byte-order mark and an unfilled `<placeholder>`. Relative paths are read from the mission file's folder. Only `schema` and `[game]` are required.

| Section | Keys, with defaults |
| --- | --- |
| `[game]` | `exe` and `project`. Optional: `framework`, `profile` (a `[[profiles]]` ID in the framework's `sledgehammer.toml`), `install` (the install root when the EXE sits in a subfolder; by default the EXE's folder above `bin`, `x64`, `Binaries` or `Win64`) `trust_ledger` (a trust ledger file shared with other projects of the same game; by default `<project>/autopilot/trust.jsonl`), `carry_from` (the project of the previous build; see [Approvals across game updates](#approvals-across-game-updates)) and `road_calibration` (the owner's local road calibration table; see [Road error rates](#road-error-rates)) |
| `[goals]` | `sources` (`framework_wish`, `framework_table_key`, `framework_screen_value`, `starter_pack`, `engine_pack`; by default all five with a framework, otherwise the last two), `starter_packs` (`["core_framework"]`), `breadth` (`false`) |
| `[live]` | `consent` (`never`, `ask` or `standing`; the fence decides what they allow), `quiet_hours` (`HH:MM-HH:MM`, local time, required for `standing`), how the driver starts the game: `selftest` (the folder with `selftest.ps1` and `bin\`) with `game_profile` (`cyberpunk`, `rdr2`, `dummy` or a `.psd1` path), or `launcher` (a program), not both; `directions` (run directions for the MCP server), `save_dirs` (the game's save folders), `session_minutes` (`20`, at most `240`), `ask_wait_seconds` (`600`), `boot_seconds` (`300`) and `check_keys` (`true`: preflight compares the keys the run directions press for menus, reload, jump and crouch with the bindings in the game's own files, and stops the run before a launch when they differ; it reads the shipped bindings, not the player's own, so set it to `false` if you rebound them). `ask` and `standing` need `selftest` or `launcher`, and `save_dirs` while `save_backup` is on. See [Live sessions](#live-sessions). |
| `[model]` | `backend` (`none`, or `claude-code`; `api` and `local` parse, but `run` refuses them until they are built), `lead`, `effort` (optional: `low`, `medium`, `high`, `xhigh` or `max`, passed to the lead session as `claude --effort`; left out, `claude` uses its own default; helper calls take none), `screens`, `breadth`, and for `claude-code`: `claude` (the program: a path, or a name found on `PATH`; default `claude`), `session_seconds` (wall-clock limit of one lead session, `28800`) and `max_sessions` (lead sessions one run may start, `40`) |
| `[settings]` | `model_usd` (defaults to `0` for unlimited reported spend), `save_backup` (`true`), `input_pause` (`false`), `redact` (`true`), `skip_auto_decompile` (`false`) |
| `[package]` | `sync` (`preview`, `off` or `apply-local`), `push_branch` (`false`) |
| `[policy]` | Optional. The keys of the framework's `[profiles.autopilot]`, each only stricter than the framework's value. See [Policy](#policy). |

## Run folder

Runs live in `<project>/autopilot/runs/<run-id>/`. Run IDs sort by time, as in `20261219T061530Z-01`, and `autopilot/runs/latest` names the newest run. JSON files are written to a temporary file and then renamed into place.

| File | Contents |
| --- | --- |
| `mission.toml` | The mission as the run started. A resumed run keeps it, and the MCP server reads it. |
| `goals-at-start.json` | `sledgehammer.autopilot-goals-at-start/1`: every goal's state (and hold reason) when the run was created, before its first step; none when the project had no `goals.json` yet. Written once; a resumed run keeps it. The report compares the end with it |
| `recon.json` | `sledgehammer.autopilot-recon/1`: the EXE's digest, the engine packs checked and their `identify` report, the hazards that bind, opaque code ranges, the install check and the live verdict |
| `keystone-plan.json` | `sledgehammer.keystone-plan/1`: every open goal in one of five phases, written at the end of the first pass. See [Following the plan](#following-the-plan) |
| `state.json` | `sledgehammer.autopilot-state/1`: `running`, `paused`, `stopped` or `finished`, with the stage, the reason and timestamps |
| `policy.json` | `sledgehammer.autopilot-run-policy/1`: the run policy, written when the run starts. A resumed run keeps it, and the MCP server's `approve_goal` follows it. |
| `journal.jsonl` | The journal |
| `play-score.json` | `sledgehammer.autopilot-play-score/1`: how the run played, written when a run with a live session ends or pauses. See [Play score](#play-score) |
| `packs/` | Extra engine packs given to `run --pack`, so a resume uses the same packs |
| `mcp.json`, `mcp-empty.json` | The MCP configs of the `claude-code` backend: the lead session's (one server, `sledgehammer`) and the helpers' (no server). Rewritten at each start; they hold local paths and stay in the run folder |
| `consent-request.json`, `consent-answer.json` | A consent question waiting for the owner, and the owner's answer; both move into `live/` once read. See [Consent](#consent) |
| `live/` | Live sessions: `session-<n>.json` records, the launcher's output (`selftest-<n>/` or `out-<n>/`) and log (`session-<n>.log`), the consent files once read, built-in packs the run directions need, and `session.lock` (one session at a time). See [Live sessions](#live-sessions) |
| `saves/` | Save backups, each `<backup-id>/` with its `manifest.json`, and the files a restore replaced (`<backup-id>.replaced-<time>/`). See [Save backups](#save-backups) |
| `pause`, `stop` | The owner's flags |
| `run.lock`, `mcp.lock`, `journal.jsonl.lock` | Locks: one process drives a run, one MCP server serves it (a second refuses to start while the first lives, so two servers never write `goals.json` at once; the operating system releases the lock when a server dies), and appends take turns |

## Journal

The harness and the MCP server both append to the journal. Each append takes an exclusive lock, takes the next `seq` from the last line, writes one line and syncs it. `inputs` and `outputs` are `sha256:` digests of canonical JSON, so the journal holds no arguments or results.

```json
{"seq":12,"stage":"S4","step":"tool_call","tool":"propose_candidate","goal":"player.money","inputs":"sha256:...","status":"started"}
{"seq":13,"stage":"S4","step":"tool_call","tool":"propose_candidate","goal":"player.money","inputs":"sha256:...","outputs":"sha256:...","status":"done","ms":41}
```

`status` is `started`, `done`, `failed` or `refused`. Lines may carry `cost_usd` and a short `note`. Stage `run` marks bookkeeping: the harness's `start`, `resume`, `halt`, `finish` and `journal_repair` lines, and `autopilot_status` calls.

**Resume.** The harness journals each of its stages before and after it runs. On resume it skips a stage that the journal shows as finished and runs again a stage that started and never ended. A crash in the middle of a write leaves a torn last line. Readers ignore it and report it, and the next append drops it and records a `journal_repair` line. A new model session starts from the journal and `goals.json`, not from the model's memory. A tool call cut between its effect and its `done` line runs again. Most goal tools give the same result when repeated. A model that reads the goals first does not hold a goal that is already held, so the report counts a `hold_goal` call with no ending as a hold when its goal is held now. `record_replication`, `run_replication` and `request_approval` add a record each time, so repeating one of those can add a second record. A repeated `approve_goal` whose first call was recorded is refused, because the goal is already Approved or already waits for the owner. One cut before its approval was written runs again, and the cut run no longer counts as clean.

## Stop rules

The harness checks these before each stage, and the MCP server before each tool call. The first rule that holds halts the run. In the MCP server it refuses the call and tells the model to end its session. The MCP server also refuses every call once `state.json` says the run is `stopped` or `finished`, so a session that outlived its run changes nothing.

1. The owner's `stop` flag.
2. A hazard: an engine pack that refuses all work on the title, or a `hazard` line in the journal.
3. Two game crashes (`game_crash` lines).
4. The spending cap, only when `model_usd` is above 0.
5. Five failed steps in a row. A `done` line resets the count, except a lead session's own: a session that ended well says nothing of the calls it made, which count for themselves. Refusals leave the count alone.
6. The owner's `pause` flag.

A pause leaves the run `paused`, and `run` resumes it. Every other rule leaves it `stopped`.

## The fence

The fence is the set of rules that live in code, where no mission file or prompt can change them.

| Rule | Where it holds |
| --- | --- |
| Single player only | Recon's live verdict refuses live play on live consent `never`, anti-cheat files in the install folder, a Microsoft Store build, an install check that could not finish, a pack that refuses all work or live probes (`refuse_all`, `refuse_discovery_probes`), a `gate_only` title, an online-only title, or a title that never goes live (Forza Horizon 6). Red Dead Redemption 2 may go live in Story Mode only. The verdict lists the conditions every launch must keep. The MCP server refuses live tools unless the verdict allows them. |
| Protected code stays closed | The MCP server refuses a tool call with an RVA inside an opaque executable section, and a path into the install folder other than the EXE. It also refuses `harvest_registries` for a build with any opaque section (see [Harvest](#harvest)). Every `rva` and `*_rva` argument counts, at any depth, and so does a bare address in a `rivals` list; the one exception is `propose_candidate`'s own `rva` on a goal that `goals.json` stores as a field goal, which is an offset. The tools that read code at a goal's address (`decompile_target`, `function_inspect`, `struct_slice`, `verify_candidates`, `run_replication`, `propose_candidate`, `approve_goal`) are also fenced by that goal's stored candidate address and function, reloaded from `goals.json` for each call (`verify_candidates` with no goal: every goal with a candidate), and `run_replication` by the rivals its goal's open approval requests list. Reading a goal's status stays open. |
| No game data in a public push | `fence::content_check` refuses binaries and game formats, pictures, executables under any name, files over 1 MiB, local scratch, per-build JSON outside a fixtures folder (the Autopilot's own files among them: the run's files, a saved plan, the fixture's answer key and a score), answer keys (by name, including the fixture's `answer-key.json`), decompiled code and saves (by extension, and by name: Cyberpunk 2077's `sav.dat`, Red Dead Redemption 2's `SRDR3` files). A folder it is given is walked, file by file; a link to a folder, or anything else it cannot clear, is refused. Only the push check refuses `answer-key.json` by name, so `score --key` still reads it. In CI, `scripts/content-guard.sh` runs the same checks except the last three. |
| Evidence is honest | Outside the harness: attested evidence in the goals crate. A model approval keeps only tool-checked roads, and the run policy decides what the model may approve (see [Model approvals](#model-approvals)). |
| Refusals are respected | The model runner holds the refused goal and starts the next session with the same starting prompt ([Refusals](#refusals)) |

## Backends and the model runner

One interface (`backend::ModelBackend`) serves the lead session and helper calls.

| Backend | Lead session | Helper calls |
| --- | --- | --- |
| `none` | Not run. The deterministic first pass takes its place ([below](#the-none-backend-and-the-first-pass)). | Every call answers `no_answer`. A run spends nothing. |
| `claude-code` | `claude -p`, below, after the same first pass; a first pass that ends the run starts no session | `claude -p --output-format json --json-schema`, below |
| `api`, `local` | Not built yet; `run` says so | Not built yet |

### The lead session's command line

The harness writes `<run>/mcp.json` naming one server, `sledgehammer`, whose command is the `sledgehammer-mcp` next to the autopilot, with `--goals-project <project> --exe <exe> --install <root> --tools-dir <folder> [--pack <file>]... [--redact] --autopilot <run>`. It then starts `claude` (the mission's `[model] claude`) with the run folder as its working directory, the prompt on stdin, and these arguments:

```text
claude -p --output-format stream-json --verbose --model <lead>
  [--effort <level>] --mcp-config <run>/mcp.json --allowedTools mcp__sledgehammer
  --tools "" --strict-mcp-config --permission-mode dontAsk
  --setting-sources project,local --no-session-persistence
  [--max-budget-usd <cap minus spent>]
```

Every flag is checked against `claude --help` (2.1.353). Why each is there:

| Flag | Why |
| --- | --- |
| `-p`, prompt on stdin | Non-interactive; a long prompt never meets a command-line limit |
| `--output-format stream-json --verbose` | One JSON line per event, and a final `result` line with `total_cost_usd`, `num_turns` and the session ID. `stream-json` needs `--verbose` |
| `--tools ""` | No built-in tools: no shell, no file reads or writes, no web. The model can only call Sledgehammer's tools, and those are journaled and fenced |
| `--mcp-config <run>/mcp.json --strict-mcp-config` | Only this server loads. The owner's other MCP servers never do |
| `--allowedTools mcp__sledgehammer` | Every tool of that server may run, and nothing else |
| `--permission-mode dontAsk` | A tool that is not allowed is refused and nothing asks a question nobody is there to answer |
| `--setting-sources project,local` | The owner's user settings and hooks stay out; the run folder holds no project settings |
| `--no-session-persistence` | Nothing is saved to disk, so a session cannot be resumed or read later; a new session starts from the journal |
| `--effort <level>` | Only when the mission's `[model] effort` is set |
| `--max-budget-usd` | Only when `[settings] model_usd` is above 0: the cap minus what the journal says is spent |

`--bare` is not passed: it would stop the owner's subscription sign-in from working. Helper calls use `claude -p --output-format json --model <helper> --json-schema <schema> --mcp-config <run>/mcp-empty.json` plus the same five lock-down flags (`--tools ""`, `--strict-mcp-config`, `--permission-mode dontAsk`, `--setting-sources project,local`, `--no-session-persistence`), so a helper has no tools at all. A helper call with pictures streams them in instead ([Reading the screen](#reading-the-screen)).

### The prompt

`prompt::STARTING_PROMPT` is the lead model's starting prompt, written as prose in `crates/sledgehammer-autopilot/prompts/lead.md` and compiled in. It is the same text for every session of every run. After it comes "Where things stand", built from the journal and the goal catalogue and never from the model's memory: the session number, spend and cap, stop counters, goal counts by state, each held goal with its reason, the open and approved goals, how the first pass went (its steps done, failed and refused, and what it did), and the last journal steps. A session that starts after a crash, a pause or a refusal starts from this summary. With `redact = true`, absolute paths and the user's name are replaced in it.

### How a session ends

Each session is journaled `started` (stage `S4`, step `lead_session`) and ends with one line that carries its `total_cost_usd` as `cost_usd`, so the spending cap sees it.

| The session | The run |
| --- | --- |
| Ends with a successful result | The step is `done`; the run goes on to finish |
| Hits a usage or rate limit | The session is journaled `refused` with a `usage limit:` note, the run **pauses**, and `run` resumes it with a new session. A pause is not a miss and not a crash |
| Hits `--max-budget-usd` | Journaled `refused`; the cap rule **stops** the run |
| Refuses | See [Refusals](#refusals) |
| Crashes: no `result` line, unreadable output, an error result, or `claude` cannot start | Journaled `failed` plus a crash line; the stop rules stop the run at the second crash (the stop reason says "the game crashed" because the rule is shared) |
| Runs past `session_seconds` | The child is killed with every process it started, and it counts as a crash. On Windows `taskkill /T /F` ends the child's tree (with npm's `claude.cmd` shim the child is only `cmd.exe`; `node` and its MCP server are below it). On Unix the child leads its own process group and the group is killed; so a Ctrl-C in the terminal reaches the harness but not a running session: end a run with `sledgehammer-autopilot stop` instead, after which the MCP server refuses every call |

A run starts at most `max_sessions` lead sessions, counted from the journal across resumes, so a loop cannot run forever.

### Spend and caps

The owner's cap is optional. Every session's `total_cost_usd` is on its journal line, helper calls journal theirs, and `status` and `report` show the sum. With a cap, each session gets `--max-budget-usd` for what is left, and the harness checks the cap between sessions. On a subscription the plan's own limits apply instead; the cost shown is then the list-price equivalent that `claude` reports.

### Refusals

A refusal is a stop reason `refusal` on an assistant message or on the result line. The harness:

1. journals the session `refused` (with its cost);
2. holds the goal of the model's last journaled tool call in that session, through the same catalogue path `hold_goal` uses, with a reason that says the model refused and the request was not reworded or retried, and journals that as `refusal_hold` (`refused`, with the goal);
3. starts a new session with the same starting prompt. The summary now lists the held goal; nothing is reworded to get around the refusal.

A refusal with no goal in progress, or a goal that cannot be held (an unknown goal, or an Approved goal whose approval is not this run's own model approval, as for `hold_goal`), stops the run. A run that died after the `refused` line and before the `refusal_hold` line redoes the hold when it resumes, before any new session: the goal comes from the journal (the last tool call of the refused session) and the hold is journaled as usual. A refusing helper answers `refused` and is never asked again.

### Helper calls

`helper::HelperCall` (`sledgehammer.helper-call/1`) and `HelperAnswer` (`sledgehammer.helper-answer/1`) carry a narrow job to a cheaper model. The answer must match a JSON schema shipped in the crate before anything uses it; `helper::validate` checks the small subset of JSON Schema the schemas use (`type`, `enum`, `const`, `properties`, `required`, `additionalProperties`, `items`, length, count and range limits) and refuses a schema that uses anything else.

| Outcome | When |
| --- | --- |
| `answer` | The model's `structured_output` (or JSON `result`) matches the schema |
| `no_answer` | An unparsable answer, a schema mismatch, a failed process, a timeout, or the `none` backend. Journaled `failed` |
| `refused` | The stop reason is `refusal`. Journaled `refused`; never retried with new wording |

Each call is journaled (step `helper_call`, the helper's name as the tool) with its cost. With `redact = true`, absolute paths and the user's name are replaced in the input before it leaves. The schemas are `schemas/read_screen.v1.json` (state, confidence, values with units, hazards) and `schemas/read_screen.v2.json`, which the MCP server's `read_screen` uses ([Reading the screen](#reading-the-screen)).

## The `none` backend and the first pass

For a repeatable first pass independent of the installed Ghidra toolchain, add
`skip_auto_decompile = true` under `[settings]` in the mission. The plan shows the reason for
skipping automatic decompilation. Saving and resuming the mission preserves the setting. Verification,
replication and judging still run, and a separate explicit decompilation request is unaffected.
By default, the first pass checks the local installation once it has a verified function that still
needs that evidence. A pass with no such functions need not start Java.

Backend `none` runs Autopilot with no model: the cheap, deterministic first pass that CI can run. Backend `claude-code` runs the same first pass before the lead model's first session, so a model run starts from it, and a new game's project needs no indexing by hand. It chains what the CLI does by hand, in the order below, and calls the same library code the CLI calls. It opens no game, makes no model call and spends nothing. Its code is `crates/sledgehammer-autopilot/src/playbook.rs`.

| Stage | Step | What it does |
| --- | --- | --- |
| S2 | `index` | Indexes the EXE with `sledgehammer_discover::offline::run`, the entry point behind `sledgehammer-discover run --exe-only`, into the mission's project folder. A folder that already holds a project of the same build is reused. A folder that holds another build's project, or a project that cannot be read, is refused with the reason, and the run stops without touching its goals. When the profile names both an engine pack and run directions, they are checked as the CLI does. The run folder already sits in the project folder, so the pass marks a folder that holds nothing else as a project folder first. |
| S3 | `load_goals` | Loads the mission's `[goals] sources` into `goals.json`: `framework_wish` and `framework_screen_value` from the profile's run directions, `framework_table_key` from the profile's `[profiles.sync]` `requirements` file (else its `table_path`), `starter_pack` from `starter_packs`. `engine_pack` names a source that yields no goals today. Only the sources the mission lists are read. A fresh project keeps the default `jackpot` pack, as `goals init` does. Running it again adds nothing and writes nothing. A framework file that is missing, escapes the framework folder or does not parse stops the run. |
| S3 | `carry_approvals` | Only with an older build's project to carry from: `[game] carry_from`, or in folder mode the earlier projects of the same game. Carries approvals as described in [Approvals across game updates](#approvals-across-game-updates). A failure ends only this step. |
| S4 | per open goal | Pending, lead and observed-live goals, in the project's dependency order. Approved and held goals are the owner's and are left alone. |

S4 runs these steps for each open goal, in this order, and skips the ones that do not apply:

1. `anchors`, for a goal with no candidate: the ranked suggestions of `goals brief`, as RVAs and signals only, written to `first-pass.json`. The pass never turns a suggestion into a lead. A lead needs cited evidence and a counter-check, and only a reader of the code can write those.
2. `auto_sig`, for a lead or observed goal whose candidate has an RVA and is not verified, or has fewer than two kinds of signature: `goals auto-sig`, once per candidate and build. It records its replication attempt with the `tool:goals-auto-sig` attestation, like the CLI.
3. `verify`: `goals verify` for the goal.
4. `decompile`, only where a managed or overriding Ghidra toolchain is already installed (nothing is downloaded), for a verified function candidate that has no Ghidra evidence yet.
5. Tool-run replications (`playbook::tool_run_replications`), for a goal with a candidate. It asks the judge which replications the goal still needs and runs the offline ones the judge suggests, in this fixed order, each as a step of its own that is skipped on resume when the journal shows it done with the same inputs: `replicate_struct_slice`, `replicate_signatures`, `replicate_rivals`. Each runs `GoalWorkspace::run_replication`, the code behind the MCP tool `run_replication`, which writes the attempt with a `tool:` attestation (`tool:goals-replicate-struct-slice`, `tool:goals-replicate-signatures`, `tool:goals-replicate-rivals`). The pass only picks the strategy; the outcome is the tool's. P-Code is the `decompile` step above. What each checks, and how it can fail:
   - **Struct slice** (field goals): the field's offset and width match what a static slice of its writer function (and of its owner class's virtual methods, when the class is known) finds. Confirmed when the slice sees that offset accessed at the expected width and no other field overlaps it. Failed when the slice shows no access at that offset, a different width, or an overlapping field. Inconclusive when only reflection data names the field, the slice decoded nothing, or the writer function has a call the slicer does not enter, which could hide the access.
   - **Orthogonal signature**: at least two signature families of different kinds (pattern, string reference, vtable slot, field instruction) each resolve uniquely on this build and land on the candidate. Failed when a signature is not unique, lands elsewhere, or matches in another function and only reaches the candidate by a fixed distance. Inconclusive when only one family exists. It records nothing when the candidate has no signature.
   - **Rival elimination** (function goals, and the writer of a field goal): each rival is checked against the goal's anchors, which are the strings of its signatures and the `fn:` and `global:` references of its evidence that the index confirms, or the function's measured strings, callers, callees and globals when the goal states none. Rivals are the RVAs the caller names, the ones in the goal's open approval request, and up to eight functions that share a caller, callee, string or global with the candidate. Confirmed when every rival lacks an anchor the candidate has (the summary names it). Failed when a rival has every anchor. Inconclusive when no rival can be found or the function has nothing to compare.

   A strategy that cannot run on the goal (a struct slice of a function goal, no signature) records nothing and the step says why. A failed or inconclusive attempt is kept: the judge treats it as tried and does not call the goal high-confidence while it stands. None of these roads is semantic by itself, so they count only beside a semantic road. The first pass never calls them for a goal the fence has refused, and the MCP tool is fenced by the goal's own addresses.
6. `judge`: `goals judge` for the goal.

A goal whose candidate lies inside an opaque range (recon's fog) gets one `fence` step, journaled `refused`, and no tool. The stop and pause rules are checked between goals. A paused run resumes with the goals it had not reached.

**Journal.** Each step is journaled `started` and then `done`, `failed` or `refused`, with the digests of its inputs and outputs. The inputs name what the step works on (goal, candidate RVA, build, sources), not what it changes, so a resumed run skips a step it finished and runs again one that was cut. A tool that cannot run (a file cannot be read, a tool errors) ends its step `failed`, and the pass goes on with the next goal. A check that ran and said no, such as a signature that is not unique, is a `done` step whose note says so, so honest negatives never count toward the five-misses stop rule. A failure in S2 or in `load_goals` stops the run, because nothing after it is safe.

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

## The lead model

**The prompt** (`prompts/lead.md`) tells the lead model, briefly and plainly:

- its job: take the open goals as far as the evidence allows, with Sledgehammer's tools only (no shell, no file access, no web);
- how the run works: every call is journaled; the fence is enforced in code, so a refused call is final and not to be worked around; the owner can pause or stop the run, and the tools then say so;
- a suggested order it may change: `autopilot_status` and `goals_list` first; cheap deterministic work (anchors, `verify_candidates`, `run_replication`); contract-tier goals and their prerequisites before others; live work only if the run allows it, batched per launch;
- how to separate structural evidence from behavioral checks, require owner review of fresh trials and labels, and treat the model's own claims as assertions,
- how to decide: `approve_goal` only for what it judges clear, with its beliefs, the rivals it ruled out and its reason (the server fills in the roads and flags); `hold_goal` with a reason when it cannot finish a goal honestly; `request_approval` when the owner should decide;
- honesty and cost: never invent anchors, never claim a check it did not run, say what it does not know, stop when the rest needs the owner, and end with a short summary.

A test in the MCP crate checks that the prompt names every tool the server advertises in autopilot mode, that every tool it names exists, and that it holds no local path, so the prompt cannot drift from the tool list. The agent skill (`skills/sledgehammer/SKILL.md`, "Autopilot mode") says the same things for agents outside a run.

**Effort.** `[model] effort` (`low`, `medium`, `high`, `xhigh`, `max`) is passed to the lead session as `claude --effort`. It is optional; helper calls take none.

**The comparison (design decision D5).** The mission template names Opus 5.5 as the lead, and it stays the default until the comparison below has run: the design picks whichever of Opus 5.5 at low effort and Sonnet 5.5 is better per dollar on the fixture. The comparison is built and tested here, with a fake `claude`; nothing in the repository has run it against a real model. The owner runs it on their PC:

```powershell
# One fixture folder per run: a run changes the project, so the two runs need their own.
& $ap fixture --out .\lead-opus   --lead claude-opus-5-5   --effort low
& $ap fixture --out .\lead-sonnet --lead claude-sonnet-5-5
& $ap run --mission .\lead-opus\autopilot.toml
& $ap run --mission .\lead-sonnet\autopilot.toml
& $ap score --key .\lead-opus\answer-key.json   --mission .\lead-opus\autopilot.toml   --out .\opus.json
& $ap score --key .\lead-sonnet\answer-key.json --mission .\lead-sonnet\autopilot.toml --out .\sonnet.json
& $ap score --compare .\opus.json --compare .\sonnet.json
```

The fixture is a generated game (no real game data) with nine goals from the `jackpot` and `core_framework` starter packs. Four have a right lead. Two carry a decoy: a unique function that the signatures accept but that does not do what the goal says, so approving it is a wrong approval. Three have no lead and no answer. The leads begin with the signatures `auto-sig` writes, checked on the build; replications and the judge are the model's work. `answer-key.json` (`sledgehammer.autopilot-fixture-key/1`) lies beside the project, and the model has no file access. The mission sets a `$20` spending cap as a guard; raise `model_usd` if a run stops on it. The run's first pass verifies the leads, runs the replications the judge suggests and judges them before the lead's first session; the lead does the rest. The run needs `sledgehammer-mcp` next to the autopilot, like any run.

`score` reads the run's report, the project's goals and the key, and writes `sledgehammer.autopilot-score/1`. Every approval the model made counts, including one that waits for the owner's batch. An approval is `right` when the goal's candidate is the key's answer, and `wrong` when the key has no answer for the goal, another address, or no candidate (a goal the key does not list also counts as wrong). The table compares, per run: approvals and wrong approvals (with the rate, and how many of the wrong ones the report flagged; one that was not flagged is the worst result), goals reached of the four that have an answer, goals without an answer that it held, spend, time and tool calls. One run per model is a small sample: repeat each a few times before the default changes, and read `report.md` for the reasons behind any wrong approval.

## From Desktop

Desktop (see its [Autopilot section](DESKTOP.md#autopilot)) reads a run folder and shows it: what the model is doing now, goals by state, spend against the cap, the live session with its newest picture, and the model's approvals with their evidence. It writes only what the owner asks for, by a click: the `pause` and `stop` flags (as `pause` and `stop` do, with the note `by person:owner from Desktop`; a stopped run is never resumed) and `consent-answer.json` (`sledgehammer.autopilot-consent-answer/1`, the request's ID, `yes` or `no`, `person:owner` and the time). It answers only a request that is open: never an expired one, never twice, never on its own. Desktop does not link the Autopilot crate; it reads the files as JSON and ignores what it does not know. The Desktop zip carries `sledgehammer-autopilot.exe`.

Tested here: the file reading (a journal read in pieces, bounds, refused picture folders, links) and the whole view in Desktop's own workspace, with run folders written by the tests. Only the owner's PC can show the view next to a live run: a real consent request from the session driver, the self-test's real pictures, and the look of the card in a real window. Times are shown in UTC; Desktop has no local-time source without a new dependency.

## MCP autopilot mode

`sledgehammer-mcp --goals-project <project> --autopilot <run folder>` serves a run's model session. The server:

- refuses to start without the run's `mission.toml` and `recon.json`, for another project's run, or for a stopped or finished run;
- forces `--redact` when the mission sets `redact = true`, and opens no live session unless the live verdict allows one;
- journals every `tools/call` as `started`, then checks the flags and stop rules and returns an error that tells the model to end its session when one holds (`autopilot_status` still answers), applies the fence, runs the tool, and journals `done`, `failed` or `refused`;
- when the live verdict allows live play, adds `live_session_start`, `live_session_status` and `live_session_end`, and refuses every other live tool until a session started through them is up (see [Live sessions](#live-sessions));
- adds `autopilot_status` (run ID, stage, spend and cap, stop counters, the fence, and under `approvals` what the model may approve, the game's clean runs and whether a contract-tier approval would wait), `hold_goal` (holds a goal with a reason, as `goals hold` does; an Approved goal only when its approval is this run's own model approval that shipped without waiting, because a hold clears the approval and the owner's approvals, the ones the owner confirmed in a batch and other runs' approvals are the owner's to take back) and `approve_goal` (see [Model approvals](#model-approvals)).

`--client-config` keeps `--autopilot` in the snippet. Without `--autopilot` the server behaves as described in [AI-ASSISTANTS.md](AI-ASSISTANTS.md#goal-driven-mcp---goals-project): there is no `approve_goal`, and agents cannot approve.

## Live sessions

**Status:** built and tested on Linux with a fake launcher program, a fake clock, a fake process list and a simulated live link. No game has been launched this way yet; see [what only the owner's PC shows](#tested-here-and-on-the-owners-pc).

Only the session driver starts a game, and only when the lead model asks through the MCP server's `live_session_start`. It does, in order, each step journaled under stage `live`:

1. The fence's live verdict from `recon.json`. Consent `never`, Forza Horizon 6, a pack that refuses everything, anti-cheat and store builds stay refused, whatever else holds.
2. Consent ([below](#consent)).
3. The preflight, one `preflight` line per finding: the install check of recon again (an anti-cheat or store file that appeared since recon refuses), the gate's online launch flags against the launcher's arguments, the launch conditions of the verdict (carried into the request and the record: Red Dead Redemption 2 is Story Mode only), the launcher's files, one copy of the game at a time (`tasklist` on Windows, `/proc` elsewhere; an attach needs exactly one running copy), and free space for the save backup.
4. The save backup ([below](#save-backups)) when `save_backup` is on.
5. The launch, in a process group of its own, its output in `live/session-<n>.log`. The self-test runs as `powershell.exe -NoProfile -ExecutionPolicy Bypass -File <selftest>\selftest.ps1` with `-Game <id>` or `-GameProfile <psd1>`, `-GameDir <install root>`, `-BinDir <selftest>\bin`, `-OutDir <run>\live\selftest-<n>`, `-Scenario record`, `-RecordMinutes <session_minutes>`, then by kind `-HarvestSeconds 0 -AiSession` (`trace`), `-HarvestSeconds 0 -AiSession -WatchOnly` (`watch`) or `-HarvestSeconds 30 -HarvestOnly` (`harvest`: the self-test refuses `-HarvestOnly` without harvest seconds), and `-NoOpen -NoTranscribe`. A mission `launcher` runs as `<program> --exe <exe> --kind <kind> --minutes <n> --out <dir>`, for frameworks with their own launch script. `attach` launches nothing: the owner started the game with its live link (for the first supervised run, `Record-<game>.cmd -AiSession` with the save loaded).
6. The wait, up to `boot_seconds`, for the live link to answer `status` with this EXE's SHA-256. A timeout, another build or a game that exits first ends the launcher, and nothing is sent to another build. A harvest opens no link and ends when its harvest finishes.

Use the matching current self-test bundle and recorder for Autopilot. A custom launcher must pass the inherited `SLEDGEHAMMER_AUTOPILOT_LAUNCH` environment variable unchanged to its game child. Keep it out of arguments, logs and global settings. If a broker starts the game without inheriting that variable, the driver refuses the link. An owner-started `attach` instead requires the exact process seen at preflight.

The recorder identifies each attachment separately. Autopilot sends `guarded_input_guard` and `guarded_end` with the original process, build, attachment and launch identity. The recorder checks them together before enabling the guard or stopping and must acknowledge the end. A changed or older recorder cannot receive an unguarded retry. Standalone clients retain the legacy `input_guard` and `end` commands.

One session runs at a time (`live/session.lock`). `live_session_end` sends the guarded request, waits up to 120 seconds for the launcher to exit, ends its process tree, and journals `game_exit` and `session_end`; a session past `session_minutes` ends the same way. A game that exits before its end was sent is a crash: the driver journals `game_crash`, and the stop rule halts the run at two. When the MCP server's input closes with a session up, the server ends it. A session record with no end whose lock is free belongs to a server that died: the next server marks it `interrupted`, and nothing launches while a copy of the game runs. A game started through Steam (Red Dead Redemption 2) is not the launcher's child, so ending the launcher's tree can leave it running; the next start is then refused until the owner closes it.

### Consent

| `[live] consent` | What it allows |
| --- | --- |
| `never` | Nothing launches or attaches. |
| `ask` | Every launch and every attach is asked. |
| `standing` | A launch goes ahead unasked only inside `quiet_hours` (local time; a range may cross midnight) and only when the newest supervised run of the game passed. Otherwise it is asked, and the request says why. An attach is always asked. |

A question is `<run>/consent-request.json` (`sledgehammer.autopilot-consent-request/1`): `id`, `created_ms`, `expires_ms`, `session`, `kind`, `game` (title or EXE name), `reason` (the model's words, with paths and user names masked, at most 300 characters), `launch_conditions` and `basis` (`ask`, `standing outside quiet hours`, `standing without a supervised run` or `standing, but attach is always asked`). The owner reads `consent_request.id` in `sledgehammer-autopilot status` and answers with `sledgehammer-autopilot consent --request <id> --yes` or `sledgehammer-autopilot consent --request <id> --no` (Desktop writes the same file), which writes `<run>/consent-answer.json` (`sledgehammer.autopilot-consent-answer/1`: `request_id`, `answer` `yes` or `no`, `by`, `at_ms`). Only a person answers: the file must say `person:<label>`, and the command's `--by` (default `person:owner`) takes a bare label as a person and refuses `tool:`, `auto:`, `model:` and `agent:`. The CLI, Desktop and driver use `<run>/consent.lock` to serialize request changes and answer publication. The driver accepts only a matching yes given and observed from creation up to, but excluding, expiry. Pause or stop closes the request. Both files then move into `live/` (`consent-<id>.request.json` and `.answer.json`), and an answer left over from before is removed when a new question is written, so an old yes never counts twice. The lead session has no file tools, so the model cannot write an answer.

`sledgehammer-autopilot supervised --pass` or `--fail` records the owner's verdict on a run they watched, as a `supervised` line in the trust ledger, keyed by game as clean runs are. Only a run with a live session that the owner's yes started may get one. `trust` lists them, `revert` leaves them alone, and they never count as clean runs. Standing consent needs the newest one to be a pass, so a later fail takes it back.

### Session records

`<run>/live/session-<n>.json` (`sledgehammer.autopilot-live-session/1`) is written once the backup is done and again at the launch, when the link answers and at the end: `n`, `kind`, `consent` (`basis`, `request_id`, `answer`, `by`), `preflight` (every finding), `backup` (`id` or null, and why), `launcher` (`kind` `selftest`, `program` or `attach`, and its `command` with absolute paths masked), `selftest_out` (the launcher's output folder relative to the run folder, where the recorder writes its pictures; null on attach), `launch_conditions`, `started_ms`, `link_up_ms`, `ended_ms`, `end_reason` (`ended`, `end_unconfirmed` (check whether the game is still open because its recorder did not acknowledge shutdown), `time_limit`, `crash`, `boot_timeout`, `wrong_build`, `launch_failed`, `harvest_finished`, `interrupted`, `server_closed`, `hazard` (`read_screen` saw a hazard on screen), `foreign_input` or `input_guard_unavailable`: see [the user-input guard](#the-user-input-guard); `restore_failed`: a [mutation check](#mutation-check) could not put its value back), `crashed`, and `reason` (masked), `end_note`, `exit_code` and `game_pid`. The newest record is the current session. A start refused before the backup writes no record; its refusal is in the journal.

### Save backups

Windows can put a GUID in an absolute folder name, for example
`C:\Games\Package.{01234567-89ab-cdef-0123-456789abcdef}\Saves`. The mission and backup
reader both keep that exact GUID as path text when resuming a run. An unknown placeholder
or malformed GUID still fails validation.

Before every launch or attach with `save_backup = true`, each `[live] save_dirs` folder is copied into `<run>/saves/<backup-id>/<i>/`, with `manifest.json` (`sledgehammer.autopilot-save-backup/1`: each folder as given and as expanded and whether it was there, every file's relative path, size and SHA-256, the totals and the time). Placeholders expand as the self-test's `Resolve-SaveDirs` does: `{Documents}` (the shell's Documents folder, read from the registry on Windows, so one moved to OneDrive is found), `{LocalAppData}`, `{SavedGames}`, `{GameDir}` (the install root) and `%VAR%`. A missing folder is recorded as absent. Unresolved paths, unreadable entries, links or reparse points, overlapping save trees, overlap with the run folder, and backups over 4 GiB block launch.

Use `saves list` to find a backup. Close the game before running `saves restore --backup <id>`. The owner and run missions must still name the same game and save roots. Restore takes the live session lock and verifies every backup file before staging replacements beside their destinations. It copies existing saves to `saves/<id>.replaced-<time>/` and verifies those copies before replacing files. If a replacement fails, restore rolls back earlier changes. A rollback conflict leaves the newer save untouched and reports the recovery folder for manual review. No MCP tool restores saves.

### The MCP tools

When the live verdict allows live play and consent is not `never`, the harness starts the run's MCP server with `--live --free-play` and `--directions <file>`: the mission's `directions`, else the framework profile's, with the engine pack they name (from the run's packs, the profile or the packs this repository ships; directions whose pack is found nowhere are left out). The server then offers:

| Tool | What it does |
| --- | --- |
| `live_session_start` | `kind` (`trace`, `watch`, `harvest` or `attach`) and `reason`: all of the above. Blocks until the game answers or the start is refused. |
| `live_session_status` | Whether a session is up, its minutes up and left, its consent, backup and launch conditions; or how the last one ended. |
| `live_session_end` | `reason`: ends the session that is up. |

Every other live tool (`live_*`, `session_*`) refuses until a session started there is up. `live_end` and `session_end` still end the game's session, and the driver records that end. The calls are journaled and fenced like every tool call; the journal keeps digests of the arguments and never the reason.

The server reaches the game over the recorder's live link, the named pipe `\\.\pipe\sledgehammer-live` (or the name `--live-pipe` gives), one request per connection. On other systems the same name is a path in the server's working folder: when it is a Unix socket the server connects to it, else it opens it as a file, and with nothing there every call says no game is there. The end-to-end live test uses the socket to put its simulated game in another process ([End-to-end tests](#end-to-end-tests)).

`live_session_start` can block for `ask_wait_seconds` plus `boot_seconds`. Claude Code (2.1.353) waits 100,000,000 ms for an MCP tool by default (`getMcpToolTimeoutMs`), unless the environment variable `MCP_TOOL_TIMEOUT` sets another limit; if it is set, keep it above `ask_wait_seconds + boot_seconds` in milliseconds, plus a few minutes for the backup.

### The user-input guard

Off by default. With `[settings] input_pause = true` in the mission, Autopilot watches the keyboard and the mouse during a live session. Input that Autopilot did not send pauses the run, ends the session and voids the trial in progress.

How it works:

- **Tagged input.** Every key and mouse event the recorder's player sends carries a fixed tag (`INPUT_TAG`, `0x53484D52`) in `dwExtraInfo`. Anything without the tag is foreign: a person, or another program.
- **The hook (Windows).** The recorder, inside the game process, installs a low-level keyboard and mouse hook (`WH_KEYBOARD_LL`, `WH_MOUSE_LL`) on a thread of its own with its own message loop. The hook reads only whether the tag is there, never changes or blocks an event (every event goes on with `CallNextHookEx`), and reads no game memory.
- **The latch.** The first foreign event latches the guard for the rest of the session. This latch is the guard's own; the developer's Pause key (which holds input in a session) is itself foreign input, so the two are separate and pressing Pause again never clears the guard. While the guard is latched the recorder sends no input, a running `play` waits and releases its keys, and a new `play` is refused. A new session starts with a clean guard.
- **What it sees.** `status` reports `session.input_guard`: `on`, `latched`, `foreign_events`, `first_ms` (milliseconds after the guard was turned on) and `kind` (`keyboard` or `mouse`). It never records which key was pressed or where the pointer was. **A gamepad is not covered:** the hook sees the keyboard and the mouse only, so a controller the owner picks up goes unnoticed.
- **Turning it on.** With `input_pause = true`, Autopilot sends `guarded_input_guard` for the verified attachment before sending input. The recorder returns the guard’s state or an error if the hook cannot be installed. Standalone AI sessions use `input_guard`.
- **Fail closed.** If the recorder cannot turn it on (an older recorder that does not know the command, or a failed hook), the driver ends the session before any input is sent: end reason `input_guard_unavailable`, journal step `input_guard` failed, and `live_session_start` reports the failure. The same happens if a later `status` shows the guard no longer on.
- **When it latches.** On the next live call (any live tool, and `live_session_status`) the server looks at the guard. It journals a `foreign_input` line (stage `live`; the note names the device and when, never a key), sets the run's `pause` flag with the note `foreign input: the owner touched the controls`, ends the live session (end reason `foreign_input`) and refuses the call with a text saying so. The trial in progress is void: a directed session's trial is marked `voided` in its session journal, never counts, and so is left out of `session_score` and of every trace experiment built from it; a running `live_play` script is named void in the refusal. The lead ends its session at the pause, and the owner resumes with `sledgehammer-autopilot run` or Desktop's Resume. The `foreign_input` line is not a hazard or a crash, so the stop rules do not count it.

Tested here: the guard's decisions (tagged passes, untagged latches, off sees nothing, a latch never clears, Pause and the latch independent, a new session clean), the `input_guard` request in the protocol, the driver sending it when the mission asks and ending the session fail closed when the link refuses it, and, through the goals server with a simulated game whose `status` reports a latched guard, the `foreign_input` line, the voided trial left out of the counted ones, the ended session and the `pause` flag. The Windows hook has a test in the recorder (`guard_hook::tests`) that installs it and checks with `SendInput` (`VK_F24` down and up, a relative mouse move of one unit right and one unit back) that tagged events do not latch and untagged ones do; CI's `Rust (windows-latest)` job runs it. Only the owner's PC shows that touching the keyboard during a real session pauses the run.

### Tested here and on the owner's PC

`cargo test -p sledgehammer-autopilot --test integration live` and `cargo test -p sledgehammer-mcp --test integration live_session::` run on Linux with a fake launcher program (`tests/fixtures/fake_launcher.rs`), a fake clock, a fake process list and a simulated live link. They cover consent `never`; `ask` with yes, no, no answer, and stale or foreign answers; `standing` inside and outside the quiet hours, with and without a supervised pass; Forza Horizon 6 and a `refuse_all` pack never starting; the Story Mode condition in the request and the record; an anti-cheat file added after recon; a running copy and attach; backups, restores and the 4 GiB cap; whole sessions with their records and journal lines; crashes before and after the link; the time limit; a harvest; a launcher that ignores `end`; boot timeouts and other builds; one session at a time; a run cut after the launch; the self-test's arguments; the owner's commands; and the MCP tools through the goals server.

Only the owner's PC shows: a real self-test launch (PowerShell, the recorder and its live link), one supervised Red Dead Redemption 2 Story Mode launch with the first `supervised --pass`, Windows process listing (`tasklist`), the Documents folder from the registry, the end of a process tree on Windows (`taskkill /T`), and whether the save folders in the mission template are right.

## Policy

The run policy decides what the run's model may approve. The framework commits it as `[profiles.autopilot]` in its `sledgehammer.toml` (`sledgehammer.autopilot-policy/1`, see [FRAMEWORKS.md](FRAMEWORKS.md#autopilot-policy)). A profile without the section, and a mission without a framework, get the defaults.

| Key | Default | Stricter means |
| --- | --- | --- |
| `model_may_approve` | `["breadth", "patch_carry", "contract"]` | Fewer tiers |
| `contract_after_clean_runs` | `3` | More clean runs before a contract-tier approval stops waiting for the owner |
| `carry_on_patch` | `"two_roads"` | `"off"`. Covers a model's patch carries and the automatic [carry of standing approvals](#approvals-across-game-updates). |
| `flag_without_semantic_road` | `true` | `true`: the run's report lists approvals without a tool-checked semantic road first. The record carries the flag either way. |
| `max_road_error_ppm` | `1000` | A lower ceiling |
| `breadth_wrong_rate_ceiling` | `0.01` | A lower ceiling |
| `consent_ceiling` | `"standing"` | `"ask"`, then `"never"` |
| `confirm_own_trials` | `false` | `false`. `true` lets an action hunt apply its own held-out result without the owner's label review; see [The run confirms its own trials](#the-run-confirms-its-own-trials). |

The mission's `[policy]` may set any of these keys (and `schema`, which must match), but only stricter than the framework's value. `plan` and `run` refuse a mission that would loosen a key, naming the key, and refuse a `[live] consent` above the effective `consent_ceiling`. A new run writes the result into `policy.json`: the framework's policy, the mission's table, the keys it made stricter, the effective policy, the game whose clean runs count, and the trust ledger.

## Model approvals

The judge requires a tool-checked action differential for the current project revision, exact build, goal and target before `high_confidence_ready`, batch eligibility or model approval. Freeze the goal-bound hypothesis before collecting fresh held-out trials. The [owner reviews the recordings and labels](DIFFERENTIAL.md#owner-review-for-a-goal) before confirmation in a separate project workflow, unless the game's policy lets [the run confirm its own trials](#the-run-confirms-its-own-trials). Signatures, registry or pack matches, structural replications, single watchpoints and standalone or historical experiments cannot satisfy this requirement. Live replication logs, including mutation and registry comparisons, cannot substitute for that result. A person can still review a lead individually.

In an Autopilot run the model approves a goal only through the MCP server's `approve_goal`. Its arguments are `goal_id`, `beliefs` (1 to 8 short notes), `rivals_ruled_out` (1 to 8), `reason` (8 to 600 characters) and an optional `tier`. Unknown arguments are refused, and the model cannot attest a road. The server:

- signs the approval as the mission's lead model, `model:<id>`;
- re-judges the goal and keeps the tool-checked roads the judge counted, with who checked each;
- refuses an unknown, Approved or Held goal, a goal with active contradictory evidence, a goal the judge still bounces (more research, or a self-replication first), a tier the policy does not let the model approve, a tier looser than the goal's, and a goal that already waits for the owner on a model approval;
- flags the approval: `no_tool_checked_semantic_road`, `judge_below_high_confidence_ready` (the judge wants a person's judgement), and `road_error_above_ceiling:<kind>` when a road kind's measured error rate is above `max_road_error_ppm` (see [Road error rates](#road-error-rates); a kind with no trials has no rate and is never flagged). An approval with one of the first two flags is not refused, but it always waits for the owner's own review, whatever the clean runs;
- writes the trust ledger line, then the approval.

Every goal is contract tier today; work on breadth goals and patch carries adds the other tiers. A contract-tier approval waits for the owner while the game has fewer than `contract_after_clean_runs` clean runs. One that waits approves nothing yet: it goes into the owner's queue as an ordinary approval request. One that does not wait approves the goal exactly as the owner's approval would: every signature is re-verified on the game's EXE, and nothing is written without it. Its decision line names the model as `decided_by`.

The record is an ordinary `sledgehammer.approval-request/1` line in `<project>/approvals/requests.jsonl` whose `requested_by` is `model:<id>` and whose `model_approval` field (`sledgehammer.model-approval/1`) keeps the run, the game, the tier, the decision, `decided_by`, the judge's tier, the roads, `road_error_ppm`, the model's beliefs, rivals ruled out and reason, the flags, the clean runs at the time, and whether and why it waits. Request files from before model approvals keep loading. Only `approve_goal` writes `model:` labels: the approvals code refuses a `model:` requester or decider from every other caller (the goals CLI, Desktop and the MCP server's `request_approval`), and a model approval whose record disagrees with itself fails to load.

## Approvals across game updates

An update moves addresses, so an approval of one build is not one of the next. Sledgehammer brings an approval over by itself when two independent kinds of evidence put the target at the same new place and nothing puts it elsewhere. Every other goal stays on hold with a reason.

**Before the update.** Indexing a build saves what a later comparison needs in the private project, as `carry-baseline-<build>.json`, because the update replaces the executable. The file takes about 430 bytes per function. Projects made before this feature get the file the next time folder mode or a mission opens them, as long as the game has not been updated yet. Without it only the approved signatures can speak, or the old executable if you kept it.

**What counts as evidence.** The approved byte patterns, strings and class slots; the build matcher; strings, class slots and registry names that belong to one function on both builds; and the function's place between its neighbours. Two answers of the same kind count once: two byte patterns, or a byte pattern and the matcher's code comparison, are one kind.

| Target | What it needs |
| --- | --- |
| Function | Two kinds that agree. When every approved signature broke, new ones are made at the agreed address. A function that the new build shares with others is refused. |
| Field offset | The function that reads the field, placed by two kinds, and an approved signature that still reads the field there. A changed offset also needs a second function that reads the same new offset. |
| Vtable | Its class name and a second kind, such as an approved byte pattern. |
| Data | Two kinds of approved signature. |

**When it runs.** In folder mode, during the offline pass of the new build. It takes the newest earlier project first and goes back to older ones only for goals the newer ones never touched. In a mission, when `[game] carry_from` names the previous project. By hand, with the command below, which leaves out `--from` for a project that was indexed again in place:

```powershell
sledgehammer-discover goals carry --project <new project> --exe <game.exe> --from <old project> --dry-run
```

**What it never does.** It approves nothing for the first time. It leaves alone a goal that anyone held, proposed a candidate for or observed live on the new build, and a goal whose prerequisite is not approved there. In a run it obeys the fence. Set `carry_on_patch = "off"` to turn it off for runs. It does not depend on `model_may_approve`, because no model takes part.

**What it leaves behind.** The new approval names the build and reason of your decision, the build it came from and the kinds of evidence. The run report lists it as `carried approval`. `goal-carry.json` (`sledgehammer.goal-carry/1`) in the private project lists every goal with its old and new place, or why it stayed on hold. When only a companion DLL changed, the executable is the same and approvals are copied unchanged.

**What it does not say.** Agreement shows that this is the same function, not that it still behaves the same. `body_changed` in the report marks functions whose code changed. Check those first. A hold on a carried approval does not reset the clean-run count, even when a model gave the original approval.

**Measured** on four pairs of public builds of Microsoft's DirectX Shader Compiler (NuGet `microsoft.direct3d.dxc`, x64 `dxcompiler.dll`), with their public symbols as the answer key. Every eleventh function that a signature could be made for stood in for an approval, about 3,600 per pair. "Right" means that the same public name is at the new address. "No key" means that the old function has no public name, or that its name is gone from the new build.

| From | To | Carried | Right | Wrong | No key | Left on hold |
| --- | --- | --- | --- | --- | --- | --- |
| 1.8.2505.32 | 1.9.2602.24 | 69% | 1,704 | 0 | 776 | 1,105 |
| 1.9.2602.17 | 1.9.2602.24 | 78% | 1,931 | 0 | 872 | 812 |
| 1.9.2602.24 | 1.9.2609.5 | 7% | 169 | 0 | 73 | 3,386 |
| 1.8.2403.24 | 1.8.2407.12 | 0.4% | 13 | 0 | 1 | 3,559 |

In the last two pairs most of the code was generated differently, and there almost everything waits for you. These are builds of a compiler. No pair of game builds has been measured yet.

## The owner's batch

Model approvals that wait sit in the owner's approval queue beside the requests agents queue, marked as the model's. Desktop's approval inbox shows who approved, whether it waits, and on hover the run, tier, flags and the model's words. `sledgehammer-discover goals approvals` prints a `model approval by ...` line under each. Clear ones join **Clear & Ready** and the batch approval re-verifies them on the EXE. Ones the judge left to a person wait in **Needs Your Decision**. The owner's approval confirms the model's; a rejection, a hold or a live check overturns it.

## Clean runs

A run is **clean** when it finished and every model approval in it stands: confirmed in the owner's batch, or shipped and still approved. A run is **broken** when the owner held, rejected or reverted one of its approvals, sent one back for a live check, or its records are incomplete or cannot be read (for example, the process stopped between the ledger line and the approval). A run is **open** while it runs, when it stopped before finishing, and while one of its approvals waits. Runs without a model approval do not count.

The count is derived each time, never stored. The trust ledger (`sledgehammer.autopilot-trust/1`, one JSON line per model approval and per revert) names each approval's request; the project's approvals files say whether it stands, and the run's `state.json` whether the run finished. The count walks the game's runs from the newest backwards: open runs are skipped, a broken run ends the count, and each clean run adds one.

The owner's revert resets the count to zero, and so does every other decision of the owner that takes back a model approval of the game: a hold, a rejection or a live check in the approval queue, or a hold from Desktop's goal view or `goals hold` (both record the owner's `held` decision on the model's request when they hold a goal the model approved or asked to approve). Each resets at the time of its decision: runs created at or before the newest one no longer count, even ones that ended after the run it broke. `trust` shows the time as `reset_ms`. A hold that left no decision (the model's own hold of its own approval, or an edit by hand) only breaks its run where it stands.

Clean runs count per game: the mission's framework profile (`profile:<id>`), or without a profile the project (`project:<digest of its folder>`). A patch-day project of the same game shares the count by naming the same profile and the same `trust_ledger` file. `trust` prints the count with each run and why it counts as it does.

## The owner's revert

```powershell
& $ap revert --goal player.money --reason "The live check opened the wrong menu"
```

`revert` overturns the model's approval of a goal that it approved, or that the owner's batch confirmed. It writes the ledger's `revert` line first, so the game's clean runs reset to zero even if a later step fails. Then it holds the goal with the owner's reason, so it leaves Approved and stays out of exports, and appends a `held` decision to the model's request. `--by` labels the owner (default `cli`, recorded as `person:<label>`); `tool:`, `agent:`, `model:` and `auto:` labels are refused. Runs that started before the revert no longer count. To work on the goal again, the owner reopens it with `goals approval-request --kind reopen_hold`.

## Road error rates

Each model approval lists its roads, and each road has a kind: `replication:struct_slice` is `struct_slice`, `evidence:live_watchpoint` is `live_watchpoint`, and `orthogonal_signatures:pattern+string_ref` is `orthogonal_signatures`. `approve_goal` shows a measured error rate beside every road whose kind has one (`error_ppm` on the road and `road_error_ppm` for the approval, also kept in the approval's record), and flags `road_error_above_ceiling:<kind>` when a rate is above the policy's `max_road_error_ppm`. A flag never refuses an approval; it tells the owner what to read first.

**What a number means.** A rate is the one-sided 95% upper bound on how often the road's checker says "yes" to a wrong answer, in parts per million (Clopper-Pearson, the same bound as `match-builds --calibrate`). It is never the point estimate: a road that was shown 3,456 wrong answers and accepted none still reads `867`, because that is as high as the true rate can plausibly be. A bound under the default ceiling of `1000` needs about 3,000 trials, so a kind with few trials is flagged until more are run. A kind with no trials is listed as unmeasured, shows no rate and is never flagged. When a kind has several sources, `approve_goal` shows the worst bound.

**The committed table** is `crates/sledgehammer-autopilot/calibration/roads.json` (`sledgehammer.road-calibration/1`). Each row has the kind, the `source` (`fixture` or `benchmark`), the source's name, a citation, `trials`, `wrong`, `error_ppm`, and for fixtures the control answers it accepted. It holds three kinds of row.

- **Fixture rows** (`generated-twins/1`): `sledgehammer-autopilot calibrate` builds a PE image of 96 roles, each a function with a rival twin that differs only in a field offset and a string, and shows `GoalCatalog::verify_goal` (two signature families, the `orthogonal_signatures` road, also written `orthogonal_signature` when it comes as a replication) the true answer once per role, and 3,456 wrong ones: a stale candidate address with the true function's signatures, a pattern borrowed from the wrong function beside the true string, and loose patterns that cannot tell a function from its twin. A wrong answer the checker accepts counts as wrong. Honest signatures written for the rival do not count: this road proves the address is found uniquely, not that it means what the goal says, which the judge's semantic-road flag covers. A test recomputes the table from the fixtures and fails when the committed file differs, and the controls must all be accepted so that a checker that refuses everything cannot show zero errors.
- **Godot rows** (`godot-oracle-4.4-to-4.5`, source `benchmark`): the published counts of the weekly "Godot match oracle" run (`docs/BENCHMARK.md`, "Measured two-build migration": correct and wrong pairs per match pass, scored against the linker's map files; renamed pairs are not counted). They are kept as `match_exact_rtti_slot`, `match_exact_registry`, `match_exact_fingerprint`, `match_unique_strings` and `match_call_graph_wave`. Counts only: no binary or map enters the repository, and the workflow is not touched by this work.
- **Unmeasured rows** for every other kind the judge can list (`static_anchor`, `ghidra_pcode`, `engine_pack_disk`, the `live_*` kinds, `struct_slice`, `rival_elimination`, `custom_probe`): no checker runs on the fixtures yet, and they show no rate.

Rebuild the file after a change to the fixtures or a checker with `sledgehammer-autopilot calibrate --out crates/sledgehammer-autopilot/calibration/roads.json`; review the diff before committing.

**Adding your own results.** Results from a real game stay on the owner's PC, for example the Cyberpunk 2077 answer key. Write them as a local table in the same format and name it in the mission:

```toml
[game]
road_calibration = "road-calibration.local.json"   # relative to the mission file; never commit it
```

```json
{
  "schema": "sledgehammer.road-calibration/1",
  "about": "my results",
  "roads": [
    { "kind": "match_exact_fingerprint", "source": "local", "source_name": "cp77-answer-key-2026-12",
      "trials": 1200, "wrong": 1, "error_ppm": 3948 }
  ]
}
```

Every row must be `source = "local"` with a `source_name` that says where the counts came from, and `error_ppm` must equal the 95% bound of `trials` and `wrong` (`sledgehammer-autopilot calibrate --rates` shows the bound a row would get; the number is `ceil(upper_bound_95(wrong, trials) * 1e6)`). A local row replaces the committed rows of its kind, so your own measurement wins over the fixtures'. The file is read strictly: an unknown field, a bad bound or a duplicate row is an error, and `approve_goal` then refuses to approve anything (it fails closed) until the file is fixed. `sledgehammer-autopilot calibrate --rates --mission <file>` prints the merged rates and where each came from.

## Reading the screen

**Status:** built and tested on generated pictures with a fake `claude` and a simulated game; no real screens model has read a real game's screen yet ([on the owner's PC](#checking-the-screens-model-on-the-owners-pc)). Nothing here launches a game.

**Pictures to the screens helper.** A helper call (`sledgehammer.helper-call/1`) may carry up to four JPEG pictures as base64 in `images`. The field is left out when empty, so older calls read and write as before. The `claude-code` backend sends a call with pictures as

`claude -p --input-format stream-json --output-format stream-json --verbose --model <screens> --json-schema <schema> --mcp-config <run>/mcp-empty.json`

plus the same five lock-down flags, writes one user message line to stdin and closes it:

```json
{"type":"user","message":{"role":"user","content":[{"type":"text","text":"<prompt and input>"},{"type":"image","source":{"type":"base64","media_type":"image/jpeg","data":"<picture>"}}]},"parent_tool_use_id":null}
```

It reads the last `result` line as for other helpers: `structured_output` (else JSON in `result`), `total_cost_usd`, and a `refusal` stop reason as `refused`. A call without pictures keeps the command line above. Sources: Claude Code 2.1.353 `claude --help` (`--input-format`: "text" (default), or "stream-json" (realtime streaming input), only with `--print`; `claude` also wants `--verbose` with `--output-format stream-json` in print mode), and the Agent SDK's types in `@anthropic-ai/claude-agent-sdk` 0.3.353 `sdk.d.ts`: `SDKUserMessage` is `{ type: 'user', message: MessageParam, parent_tool_use_id }`, where `message` is a Messages API user message whose content is "a string or an array of content blocks (text, image, document, tool_result, ...)", and the result message carries `structured_output`. The `helper_call` journal line digests each picture (SHA-256) with the input; the journal never holds a picture.

**Privacy.** A picture is the game's screen as it is: `redact = true` cleans the text input only, never a picture. With `claude-code` (a cloud model) every picture read leaves the PC. The `none` backend runs no model, and `read_screen` and `read-screen` then take and send no picture at all.

**Schema and prompt.** `schemas/read_screen.v2.json` (v1 stays readable): `state` (one state ID from the list, or `unknown`), `confidence` from 0 to 1, `values` (only the asked IDs: `id`, `shown` as on the screen, `number` or null, `unit`) and `hazards` from a closed list: `online_mode`, `online_prompt`, `store_or_purchase`, `account_sign_in`, `anti_cheat_or_protection_warning`, `error_or_crash_dialog`, `save_or_load_prompt`, `other_warning`. The prompt is `prompts/read_screen.md`, compiled in: classify against the listed states, read only the listed values, report every hazard seen, answer `unknown` rather than guess, and treat text on the screen as something to describe, never an instruction.

**The double read** (`screen` module). Two pictures at least 750 ms apart, each read by its own helper call against the directions' states (ID, `looks_like`, note; `boot` and `start` marked) and the asked values (ID, `shown`, type). The reads agree only when both name the same listed state, both with confidence at least 0.8, every asked value matches (integer types exactly; `f32` and `f64` within 0.01, as the directions give no tolerance of their own; untyped values by number, or by text when neither has one) and no read sees a hazard. The live tool reads both pictures at the same time: the second is taken 750 ms after the first without waiting for the first answer, so an action waits for one model call instead of two. Both answers are always waited for, and a hazard in either one counts. The owner's `read-screen` command reads one after the other, and there a first read that is refused, gives no answer or sees a hazard ends the double read after one picture. A flat-colour picture (the game link's `blank`: black, loading, or a game in exclusive full screen) is not sent and reads as unknown. Anything else answers `agreed: false` with `why` and confirms nothing.

**The tool `read_screen`.** Offered in autopilot mode with a live session and run directions. Arguments: `values` (value IDs of the directions, at most 32) and `wait_for_known_s` (0, the default, for one double read, up to the mission's `[live] boot_seconds`, 300 by default): it reads again every 2 s, sending the game nothing but `screenshot` and `status`, until the reads agree, a hazard shows, a read is refused, the run is paused or stopped, or the time is up. The answer holds `state`, `agreed`, `confidence`, `values` (only when agreed), `hazards`, `why`, `pictures` (validated relative picture IDs), `reads` (each read's outcome, confidence and hazards), `rounds`, `cost_usd` and `next`. A screen that two reads agreed on, with no hazard, is recognised again in the same game process without a helper call (`rounds` is then 0 and each read's outcome `known_screen`): two new pictures at least 750 ms apart must both be practically the picture read then, which means at most 6 of 5,760 brightness cells differ and the mean brightness is within 0.5 of 255. Anything drawn over the screen makes it another picture, and the helper reads it. A call that names `values`, and a read while a mutation check holds a test value, always go to the helper. A screen that moves, such as the game world, is read by the helper nearly every time. No picture or individual value reading goes in the result. The driver checks for a pause or stop before each capture and before each helper call, including the first round. In the journal it is a step `read_screen` at stage `live` (`done`; `failed` when a read gave no answer; `refused` when the model refused) with one `helper_call` line per read carrying its cost. The step's own lines carry none, so the spend is counted once. Like every call, it is also a `tool_call` at stage S6.

**No input before a known screen.** In autopilot mode:

- `session_act` and `live_play` send nothing until `read_screen` has agreed on a state of the directions since the game process started. The key is the live link's `status` `pid`, so a new game process is unknown again.
- `session_confirm` takes only the state `read_screen` agreed on for the latest picture, or `unknown`. A picture or an input since then (`live_screenshot`, `session_look`, `session_act`, `live_play`, `live_play_status`, `live_end`, `session_end`) takes that agreement away: read again. The last picture of `read_screen` is the directed session's latest look, so `session_confirm` follows it directly; while a trial's play is still running, `read_screen` refuses and `session_look` waits for it.
- A refused call is journaled `failed` and counts toward the five misses in a row.

Outside autopilot mode these tools behave as before.

**A hazard on screen** journals a `hazard` line (stage `live`, note `read_screen saw <hazard> on screen`) and asks the session driver to end the live session. During a mutation check, the runner first attempts to restore the original value. The hazard stops the run and blocks further live work, including `read_screen`. Cleanup calls (`live_session_end`, `session_end` and `live_end`) remain available.

**Recovery only after a known state.** In a directed session (with or without autopilot), a recovery action (`from: "*"`, such as Esc) is offered by `session_next` and sent by `session_act` only after a state of the directions has been confirmed in this session. The session journal keeps `state_known`, so a resumed session keeps it; a journal written before the field existed counts a trial sent from a confirmed state, or one whose picture showed a listed state. An unknown screen before any known state answers `stop`: the owner brings the game to a listed state, then `session_look` and `session_confirm` start the session.

**Boot.** Run directions may name `boot` (such as the main menu) besides `start`. Both are known states for `read_screen`, and the way from `boot` to `start` is ordinary listed actions once a state is known. The directions format is unchanged.

### The owner's check: `read-screen`

`sledgehammer-autopilot read-screen --picture <jpg> [--picture <jpg>] [--directions <file>] [--values <id,id>] [--mission <file>] --yes` runs the mission's screens helper on the owner's own screenshots and prints `sledgehammer.autopilot-read-screen/1`: the model, the directions' ID and version, the asked values, each read's outcome and the verdict with only requested, agreed values. Two pictures make a double read; one picture is read once and confirms nothing. `--directions` defaults to the run directions of the mission's framework profile. With `claude-code` the reads cost money and the pictures leave the PC, so the command says so and runs only with `--yes`; with `none` it refuses. It launches nothing, writes nothing in the project and runs the helper in a temporary folder.

### Checking the screens model on the owner's PC

What the tests here cannot show: the real screens model reading real menus right. Keep the screenshots outside the repository (the content guard refuses game pictures in it).

1. With the game in windowed or borderless mode, open a menu and take two screenshots of it a second or more apart; save them as JPEG. Take a few menus, and one screen that is in no list (the main menu, a loading screen).
2. Cyberpunk 2077, with the directions this repository ships (states `world`, `map`, `inventory`, `journal`, `hub`, `pause`):

   ```powershell
   & $ap read-screen --mission <cyberpunk mission.toml> --directions run-directions\cyberpunk2077.json --picture <folder>\pause-1.jpg --picture <folder>\pause-2.jpg --yes
   ```

   Each listed menu should come back `agreed: true` with its state. The main menu is not listed there, so it should come back `unknown` with `agreed: false`.
3. Red Dead Redemption 2, Story Mode, with the mission whose framework profile holds the RDR2 run directions (leave `--directions` out): the same for its listed menus. A Red Dead Online menu or prompt should name `online_mode` or `online_prompt` under `hazards`.
4. A wrong state with `agreed: true` is the failure that matters: keep the pictures (outside the repository) and report the state, the confidence and the model.

## Live recipes

**Status:** built and tested on Linux against a simulated game, with the fake `claude` and the fake launcher. CI's Windows self-test job also runs a whole Autopilot run whose value hunt finds the dummy DX12 host's money through the real self-test, recorder and live link ([The live run in CI](#the-live-run-in-ci)). No recipe has run in a real game yet ([on the owner's PC](#a-value-in-cyberpunk-2077-with-the-owner-watching)).

A live recipe is a value hunt written as steps: read the value on screen, scan memory for it, change it with a listed action, read it again, narrow the scan by the change, watch the writes, promote the instruction that wrote it, and confirm that instruction in a fresh game process. `recipe_starter` writes one from the run directions, the model may change it, and `run_recipe` runs it in the live session. Both tools are offered in an Autopilot run with live tools and run directions. `recipe_starter` reads only the directions. `run_recipe` is a live tool, so the fence's live verdict and the live gate apply to it: it needs a session started with `live_session_start`.

**The format** is `sledgehammer.live-recipe/1`. It is strict: an unknown field or step kind is an error, and nothing runs.

```json
{
  "schema": "sledgehammer.live-recipe/1",
  "goal": "player.money",
  "session": { "screen": "shop" },
  "steps": [
    { "do": "read_screen", "value": "player.money", "as": "v0" },
    { "do": "memscan", "filter": "exact", "value": "$v0", "type": "i32" },
    { "do": "narrow", "until_at_most": 4, "max_rounds": 6, "each_round": [
      { "do": "action", "id": "spend" },
      { "do": "read_screen", "value": "player.money", "as": "v1" },
      { "do": "memscan", "filter": "decreased_by", "value": 20 }
    ]},
    { "do": "watch", "kind": "write", "seconds": 20, "during": [
      { "do": "action", "id": "spend" },
      { "do": "read_screen", "value": "player.money", "as": "v2" }
    ]},
    { "do": "promote", "to": "field_insn" },
    { "do": "confirm_in_fresh_session" }
  ]
}
```

`goal` names a goal in the project's `goals.json`; a directions value is imported as one. `session.screen` is the directions state the recipe works from. Every pass, the first and each confirmation, starts with a read of the screen. Until a screen is known in that game process, the read waits up to `[live] boot_seconds` for one. Then a `goto` moves to `session.screen`. Loading a save (`session.save`) is a later order: today a recipe starts from the game as the session finds it.

| Step | Fields | What it does |
| --- | --- | --- |
| `goto` | `state` | Takes the fewest listed actions to the state, along the directions' `from` and `to`. It never uses an action a `never` rule names, or one that ends in `?`. Reads the screen after each move, and stops when the screen disagrees with the directions. |
| `read_screen` | `value`, `as` | An agreed double read of the screen. The number goes into the variable `as`. |
| `memscan` | `filter`, `value`, `type`; `min` and `max` for `range` | Calls `live_scan`. With `type` it starts a new scan (`exact`, `range` or `any`). Without one it narrows the scan (`exact`, `changed`, `unchanged`, `increased`, `decreased`, `increased_by` or `decreased_by`). A `_by` filter without a value takes the change on screen since the last scan. |
| `action` | `id`, `repeats` | Sends a listed action through `session_act`, so the screen gate, the `never` rules, the limits and the session journal apply. Then it reads the screen and confirms the state the reads agree on. |
| `narrow` | `until_at_most`, `max_rounds`, `each_round` | Repeats its steps (`goto`, `read_screen`, `memscan`, `action`) until `live_candidates` holds at most `until_at_most` addresses. An empty scan, or running out of rounds, fails the step. |
| `watch` | `kind` (`write` or `access`), `seconds`, `during` | Arms hardware watchpoints on the addresses left in the scan. At most four: more fails, and says to narrow further. Runs `during` (`goto`, `read_screen`, `action`) and calls `live_hits` after each read; each read is one round. Then waits up to `seconds` for a hit. |
| `promote` | `to` (`field_insn`), `insn_rva` | Picks the instruction whose writes equalled the number on screen in every round of the watch. Exactly one may qualify; otherwise `insn_rva` must name one that did. Then calls `live_promote_watchpoint` with the goal's ID, which records a FieldInsn locator with evidence attested `tool:mcp-watch-promote`, and disarms the watch. |
| `hunt_values` | `values`, `max_rounds` | Hunts several values at once, alone in its recipe. See [Several values at once](#several-values-at-once). |
| `confirm_in_fresh_session` | none | Ends the session and starts a new one with `live_session_start`; where the mission asks, the owner consents again. Checks that the game is a new process, then runs the steps again up to the `watch`. The promoted instruction must write the value again as the same `[object + offset]`. A match writes a `LiveWatchpoint` replication attested `tool:mcp-live-recipe-confirm`. A mismatch writes nothing and fails the step. |
| `walk` | `seconds`, `until`, `tries` | Goes to the directions' `roam` state and holds the forward key through `live_steer`, which turns away from walls. Ends at the first of the `until` events, or after `seconds` (at most `roam.max_seconds`). With `until`, walks up to `tries` times (at most 5) and fails when no walk sees one. After every walk the screen is read, and anything but the `roam` state fails the step. Also allowed in `each_round` and `during`. Refused when the directions have no `roam` entry. |
| `react` | `until`, `seconds`, `then` | Sends nothing and waits up to `seconds` (at most 30) for one of the `until` events, through `live_react`. When one happens, the recorder presses the key of the listed action `then` on that frame; the action must be a single key press that no `never` rule names. Then the screen is read, and must show the state the action leads to. Fails when nothing happens. |

The events of `walk` and `react` are the ones the directions may name (see [run-directions/README.md](../run-directions/README.md#the-parts)): a bar that drops or rises, a damage flash, a scene change. The recorder sees them itself, with no model asked, so a reaction takes a frame and not seconds. It cannot recognise a person or an enemy, so neither step walks to somebody or aims.

The read after an input also asks for the values the recipe has already read on the screen that input leads to. So a `read_screen` step right after an action takes its number from that read, and costs no read of its own. A screen that does not show the value is read without it, because a value asked for and not shown keeps two reads from agreeing.

A value (`value`, `min`, `max`) is a number, a variable (`$v0`), or the difference or sum of two variables (`$v0-$v1`, `$v0+$v1`). Nothing else is accepted, and a variable must be read before it is used. A recipe has one `watch`, one `promote` after it, and its confirmations after the `promote`. Limits: 64 steps once rounds, repeats and the confirmations' second runs are counted out; 12 rounds per `narrow`; 120 seconds per `watch`; 3 confirmations; 64 KiB per recipe.

**`recipe_starter`** (`goal`) builds the hunt for a goal whose ID is a directions `values[].id`. It takes the first `changes` entry whose action is listed, is named by no `never` rule, and whose `op` is a scan filter. `session.screen` is that action's `from`; for `*` it is the directions' `start`. The type comes from the value's `type` (`i32` by default). The narrowing scan is the change's `op`, with `by` as its value when there is one; without `by` the runner uses the difference of two reads. Each round and the watch go back to `from` first when the action leads elsewhere. A goal with no matching value, or a value with no usable change, gets the reason, and the model writes its own recipe. In an Autopilot run, `plan_live_check` for such a goal gives the same recipe under `recipe`, in place of its prose steps. Other goals and other modes keep the prose.

#### Several values at once

`recipe_starter` with `kind: "values"` writes a hunt for the numbers on screen, such as ammo, health and money, in the session that is up. With `goal` it hunts that value. Without one it takes every open goal that is a directions value and changes from the same screen as the first one, and says under `left_out` why any other was not taken. Nothing restarts, so the owner consents once.

```json
"steps": [{ "do": "hunt_values", "values": ["player.money", "player.ammo"] }]
```

1. It reads every value on `session.screen`. When the reads do not agree on all of them, it reads each on its own. A value with no agreed number is left unproven, and so is one that shows 0.
2. One pass over memory (`live_scan` with `batch`) starts a scan for each value, at most 8 in all. A value without a `type` in the directions takes two, `i32` and `f32`.
3. Each round sends the action of the open value with the fewest rounds, then narrows the scans of every open value the screen shows: an `i32` scan by how far the number moved, or by `unchanged`, and an `f32` scan by the number itself, within 1. An action that leaves its number as it was twice in a row ends that value.
4. Each scan of a value is judged by itself, so a wrong type that still holds many addresses does not hold up the right one. A scan of at most four addresses is watched while the value's action runs twice. A scan that a change of the number left as large as it was holds copies of the number: up to twelve are watched, four at a time, and the rounds after the first four addresses count toward `max_rounds`. The value is promoted to its own goal when exactly one instruction wrote the number on screen both times and it has a field offset. When several did, `why` names them.
5. When no scan of the number itself is left and the number has changed at least once, another pass or two over memory looks for the other ways a game may store it: `f64`, `i16`, `u8`, an `i32` holding 10 or 100 times the number, and, as `f32`, `f64` or `i32` where each makes sense, its percentage or share of the highest number shown, or what is missing from that number. The last three need the hunt to have seen the value at its highest, so start it with the value full. A scan of these is watched only after two more changes of the number, and a write counts only when it matches the screen in the same form. `promoted` says the form in `stored_as`. A game that hides its numbers, for example by mixing them with a constant, stays unproven.

A value that is not proven does not stop the others. The step log says for each value whether it is `proven`, and `why` not. The recipe ends `done` when all were proven and `failed` otherwise, and the proven ones keep their evidence. A refusal, a hazard or a lost screen stops the recipe. `max_rounds` (1 to 24, all values together) is three a value by default, and at least 12. The step does not confirm in a fresh process: the hunt for one goal does that.

In a real game (Cyberpunk 2077, 2026-12-22) an earlier version of the step failed on the ammo: the `f32` scan kept 615,910 addresses that never moved, and the `i32` scan held ten copies. The rules above come from that run and are tested in the simulated game only.

**`run_recipe`** (`recipe`) checks the recipe, its goal and the directions before anything is sent. A recipe that names an action a `never` rule names is refused at that step, before any input. A recipe that names an address in an opaque range is refused whole by the fence, which reads every argument, nested ones included. The runner then makes each call through the same path as the model's own calls: the stop rules, the fence, the live gate, the screen gate, and the directed session's checks and limits. Whatever refuses a call there refuses the step. `run_recipe` blocks until the recipe ends or a step fails or is refused. It answers with `outcome` (`done`, `failed` or `refused`), `why` naming the step, the step log (what each step found: states, numbers on screen, candidate counts, the writers' RVAs and offsets), `promoted`, `confirmations`, and `result_file`. A recipe that fails or is refused is an error to the model, with the same answer as its text. A watch still armed when a recipe stops is disarmed.

**Journal.** Each call the runner makes is a `recipe_step` line pair at stage `live`, with the tool's name, the goal, and digests of the arguments and the answer. The note is only the status word, or `refused by the <rule>`, never a tool's text, because that may hold an address. A step the screen gate refuses ends `failed`, as the model's own call would, and counts as a miss. The whole run is a `recipe` line pair at stage `live`: `started` with a digest of the recipe; then `done`, `failed` or `refused` with a digest of the answer and a note such as `failed at step 5 (promote)`. The model's own call is a `tool_call` line at stage S6, as always. The journal holds no address and no number read from the screen. `read_screen`'s own lines and helper calls are journaled as in [Reading the screen](#reading-the-screen).

**Private data.** The result file `<run>/recipes/<goal>-<n>.json` (`sledgehammer.live-recipe-result/1`) holds the recipe as run, each step's outcome, the addresses each watch armed, the promoted instruction and the confirmations. Heap addresses are per-build data, so both schemas, `live-recipe` and `live-recipe-result`, are on the content guard's and the push check's per-build lists, and the file's own schema comes first in it. The model's answer never holds an address or memory contents. `live_promote_watchpoint` still writes its observation file under `.sledgehammer-local/`, as it does for the model's own calls.

### Tested here

`cargo test -p sledgehammer-autopilot --lib recipe` covers the format (unknown fields and step kinds, values, limits, order, variables read before use), the starter, routes and `never` actions. `cargo test -p sledgehammer-mcp --test integration recipe::` runs recipes through the goals server in an Autopilot run against the simulated game in `crates/sledgehammer-mcp/tests/common/sim_game.rs`, which later orders reuse. The game is in-process behind the live link and answers with the recorder's reply shapes; the end-to-end live test serves the same game to a separate server process from a Unix socket ([End-to-end tests](#end-to-end-tests)). Its memory is a heap buffer scanned by the recorder's own scanner. It holds the money, decoys with the same number, values that change in other ways, and optionally a display copy written by a second instruction. Each launch of the fake launcher is a new process, with a new pid and new heap addresses but the same instruction RVAs. Its pictures are five vertical bands: the screen's colour, then the value's four digits as greys. The fake `claude` reads them as the screens helper, and the generated EXE has the writers' instructions with `.pdata`, plus a packed section the fence keeps tools out of. The tests cover:

- the starter, `plan_live_check`'s `recipe`, and recipes that never start;
- a full hunt: the session, a `goto` of two moves, the scan narrowed to one address, the watch, the promotion (a FieldInsn locator and its tool-attested evidence), and the confirmation in a second process (the owner's second yes, a new pid and heap, the same RVA, a `LiveWatchpoint` replication attested `tool:`);
- the step log and the result file, and a journal with digests and no addresses or numbers;
- a display copy that makes `promote` ambiguous until the recipe names `insn_rva`;
- a `never` action refused before any input;
- a writer in packed code refused by the fence at the promote step, and a recipe that names it refused whole;
- the screen gate refusing the first move from an unknown boot screen;
- `run_recipe` without a live session.

### A value in Cyberpunk 2077, with the owner watching

Only the owner's PC shows a recipe finding a real value. The Cyberpunk 2077 directions this repository ships list no `values` yet, and none of their actions is listed as changing one; their `never` rules forbid buying, selling, crafting, upgrading and dropping anything in a menu, and spending attribute or perk points. So the owner adds, from what they see in their own game:

1. A `values` entry for the value, for example:

   ```json
   { "id": "player.<value>", "shown": "<where the screen shows it, in the owner's words>", "type": "i32",
     "changes": [{ "action": "<an action of these directions>", "op": "<decreased_by, increased_by, decreased, increased or changed>", "by": <the amount, for a _by op only> }] }
   ```

2. When no listed action changes it, the action that does, with `from`, `to`, `steps` and `settle_ms`. It must be one no `never` rule forbids, or the starter skips it.

Then, with a mission whose consent is `ask`, on a quiet save, with the owner at the PC: import the directions into the project so the value is a goal, and start the run. The lead model calls `recipe_starter` (or `plan_live_check`) for the goal, then `run_recipe`, and the owner answers both consent questions. Check that `promoted.insn_rva` names one instruction, that the confirmation says `matched: true`, and that the goal has the evidence and the replication. If two writers qualify (a display copy, for example), the model names the right one with `insn_rva` and runs the recipe again. Keep the result file private, as the run folder is.

## Following the plan

The first pass sorts every open goal into five phases and writes them to `keystone-plan.json`: offline work, menus and other safe actions, numbers on screen, the game world, then packaging. `plan_next` and `follow_plan` read that plan back, so a run works through it without the lead model choosing each step. Both are offered where the live recipes are.

**`plan_next`** takes no arguments, reads only, and sends nothing to the game. It holds the plan against the goals and the journal as they are now. Every goal gets a state and the reason for it:

| State | Meaning |
| --- | --- |
| `ready` | A recipe can test it now; `road` says which kind |
| `decide` | The game has answered: judge it, or wait for the owner's review |
| `tried` | Its two recipes in this run did not prove it, or a rule refused one, which is final |
| `blocked` | Nothing can test it yet, and `why` says what is missing: a wish or a value in the run directions, a candidate, offline work |
| `done`, `held` | Counted, not listed |

Numbers on screen come before menus, because they are the quickest exact evidence. The first phase in that order with a ready goal is where the run is (`current_phase`), and `next` holds the recipe to run there. The cheapest road comes first, and on it the goals tried least:

| Road | For |
| --- | --- |
| `one_session` | Function goals a wish names by ID, up to eight at once ([Find and test in one session](#find-and-test-in-one-session)) |
| `canary` | A function goal that already has a candidate: its calls are counted against the wish's controls. Without a wish, only a goal whose ID says it runs all the time (`tick`, `update`, `render`, `frame`) |
| `values_hunt` | Several numbers that change from one screen, hunted together with no restart (`hunt_values`) |
| `value_hunt` | One number a listed action changes, confirmed in a fresh game process ([Live recipes](#live-recipes)). Also for a number the joint hunt did not prove |
| `walking_value_hunt` | A number only the game world changes, when the directions allow walking (`roam`, `while_walking`) |
| `held_out_hunt` | A wish whose action the screen cannot confirm ([Action hunt](#action-hunt)) |

**`follow_plan`** (`max_recipes`, 1 to 8, default 4) is a live tool. It runs the recipe `plan_next` names, looks at the plan again, and goes on, phase by phase. Each recipe runs exactly as `run_recipe` runs it, with its own journal lines and result file. A recipe that proves nothing does not stop the next. `follow_plan` stops, and says why, when nothing is ready, a rule refuses a step, the run is paused or stopped, the session has ended, or the game is not on the screen a recipe starts from. Its journal line ends `failed` when recipes ran and no goal moved, so the stop rule on misses still holds.

Nothing is remembered outside the goals and the journal. A run that was paused or crashed goes on where it was. A recipe that the owner's pause cut short uses up no try. The lead model's prompt lists the same phases, so each session starts from them.

What it needs is in the run directions. The Cyberpunk 2077 directions this repository ships have wishes but no `values` and no `roam`, so there only the menu phase has something ready.

### Tested here

`cargo test -p sledgehammer-autopilot --lib plan_follow` covers the states, the roads, their order, the two tries, a pause, a refusal and a plan for another build. `cargo test -p sledgehammer-mcp --test integration follow_plan::` runs whole plans against the simulated game: a number and two menu goals found with one call, two numbers in one hunt, a goal that cannot be proven, a stop on an unknown screen, a number that only walking changes, and `react`. No real game has run it.

## Action hunt

**Status:** built and tested on Linux against the simulated game, with the fake `claude` and the fake launcher; no hunt has run in a real game yet ([on the owner's PC](#an-action-in-red-dead-redemption-2-story-mode-with-the-owner-watching)).

An action hunt ranks candidate functions for a listed action and prepares a comparison for owner review. It runs directed trials of the action interleaved with its idle negative and its competing actions, ranks the functions by how much more often they run after the action than after those controls, freezes a prediction for the top candidate against its strongest rival, and tests that prediction on held-out trials recorded after the freeze. The hunt is written as steps of a live recipe (`sledgehammer.live-recipe/1`, see [Live recipes](#live-recipes)), so `recipe_starter` writes it, the model may change it, and `run_recipe` runs it. Every call goes through the same checked path as the model's own calls: the stop rules, the fence, the live gate, the screen gate, and the directed session's checks and limits. Underneath is the existing trace experiment: `trace_rank`, `trace_freeze` and `trace_confirm`.

```json
{
  "schema": "sledgehammer.live-recipe/1",
  "goal": "ui.map.open",
  "session": { "screen": "world" },
  "steps": [
    { "do": "trials", "wish": "ui.map.open", "repeats": 6 },
    { "do": "rank" },
    { "do": "freeze" },
    { "do": "held_out", "repeats": 6 },
    { "do": "confirm" }
  ]
}
```

| Step | Fields | What it does |
| --- | --- | --- |
| `trials` | `wish`, `repeats` (5 to 30; default the wish's) | Plans the wish's trials with `session_brief`: its action, its `negative` and its `competing` actions, `repeats` times each, in the directed session's interleaved order. Runs them as `session_next` gives them: each action through `session_act`, then an agreed double read of the screen and `session_confirm`. Stops at the first screen that is not where the directions say. Fails unless the directed session counted at least 5 trials of each action. |
| `rank` | `limit` (1 to 100, default 20) | Keeps the session's trace as the training recording and labels its counted trials at their markers: the action `positive`, the negative `matched_negative`, the competing actions `confounder`, each action its own cohort. Ranks the functions with `trace_rank` (the criteria are fixed: 1,000 ms before and 500 ms after each marker, at least 5 trials per role, a score of at least 0.5 and a margin of at least 0.2). The top candidate goes into the variable `candidate`. The rival goes into `rival`: the second ranked function, or else the best other function `session_score` lists for the wish. No ranked candidate fails the step. |
| `freeze` | `candidate_rva`, `rival_rva` | Freezes the prediction with `trace_freeze`: the candidate runs after the action more often than after the controls, and beats the rival on trials recorded later. The prediction holds the training recording's labels only, and the commitment lists every recording the folder held, so none of them can serve as held-out trials. `candidate_rva` and `rival_rva` replace rank's picks, and the fence checks them as it checks every RVA. |
| `held_out` | `repeats` (5 to 30) | Ends the session and starts a fresh one with `live_session_start`; where the mission asks, the owner consents again. Checks that the game is a new process, goes to `session.screen` and runs the wish's trials there. Their trace is the held-out recording. |
| `confirm` | none | Calls `trace_confirm` with the frozen experiment, the held-out recording and its labels. A completed comparison returns `pending_owner_review` and leaves the goal unchanged, unless the game's policy sets [`confirm_own_trials`](#the-run-confirms-its-own-trials). |

The hunt's steps come in that order, each at most once, and a recipe hunts a value or an action, never both. The goal must be a function goal. The wish must name an action, a `negative` and at least one `competing` action, and a `never` rule that names any of them refuses the recipe before any input. All of this is checked before anything is sent.

**Independence.** A growing trace can acquire a new digest while still containing the training trials. The hunt therefore starts a fresh process with a separate output folder after freezing. It checks the PID and rejects a known recording.

**Recordings.** The trace tools read the live session's output folder, as the session record names it (`selftest_out`, relative to the run folder: `live/selftest-<n>` or `live/out-<n>`). The model never passes the path. A session attached to a running game has no such folder, so the hunt refuses it. `rank` reads the trace file `live_status` names, waits until the recorder has written past the last trial's window, and keeps a copy in that folder as `action-hunt-<goal>-<n>-train.shtrace`. `freeze` writes the frozen experiment beside it (`-experiment.json`). `held_out` saves its own snapshot in the new session's folder, verifies both snapshots and copies the test bytes back into the first folder without overwriting files. The freeze pins that first folder. The completed plan (`-confirm.json`) sits beside the original frozen plan and the two snapshots. Keep both folders and the project's private freeze record intact.

**Owner review.** By default the recipe reports `comparison_only: true`, `owner_confirmed: false` and a null replication ID. It withholds the held-out verdict and scores. Neither support nor rejection changes the goal or records a replication at this stage. Consent to start a session is separate from reviewing its evidence.

Before seeing the outcome, the local owner must check that the held-out process and recording are fresh, verify each label against the actions, timing, sources and controls, and check the rival trials. If anything is uncertain, leave the plan unreviewed. Otherwise, the owner alone runs the first command below. Use the same private project, goal ID, first session folder and completed plan for both commands. Find the plan under the run folder at the confirm step's `experiment_file`.

```text
sledgehammer-discover goals trace attest --project <project> --recordings <first-folder> --goal <id> --plan <completed-plan> --confirm-fresh-labels --json
sledgehammer-discover goals trace confirm --project <project> --recordings <first-folder> --goal <id> --plan <completed-plan> --json
```

Without `confirm_own_trials`, only the reviewed confirmation can record supporting evidence and a confirmed replication, contradictory evidence and a failed replication, or an inconclusive replication. See [Owner review for a goal](DIFFERENTIAL.md#owner-review-for-a-goal).

### The run confirms its own trials

The owner can turn on `confirm_own_trials` in the game's `[profiles.autopilot]`. It is off by default, and a mission cannot turn it on. With it, `confirm` applies the result at once, with the verdict and replication ID in the step's answer, when all of this holds:

- the runner itself ended the training session, started the held-out one in a new game process after the freeze, and recorded it in a folder of its own;
- the labels are that session's counted trials, taken from its journal by the runner, and the recording still has the digest they name;
- the screen showed every counted trial of the action and of each competing action take effect: it started on a known state and ended on a different one, the one the directions name. An input the game ignored would otherwise pass for a real action.

When the screen cannot show that (an action that ends in `?` or on the screen it started from), the hunt falls back to the owner's review and says why under `owner_needed`. So it does when the policy cannot be read.

The evidence is attested `tool:goals-trace-confirm-own-session` and its summary says no person reviewed the labels, so it can always be told from a reviewed result. It counts as a semantic road. Consent to each session and the wait for clean runs stay as they are. The permission covers one comparison inside the recipe: a model's own `trace_confirm` call still only compares, and no tool argument can ask for more.

### Find and test in one session

`recipe_starter` with `kind: "one_session"` writes a hunt that finds and tests functions in the session that is up. With `goal` it hunts that goal. Without one it takes every open goal that has a wish's ID, up to 8, and says under `left_out` why any other was not taken. Nothing restarts, so the owner consents once.

```json
"steps": [
  { "do": "trials", "wish": "ui.map.open", "goal_id": "ui.map.open", "repeats": 5 },
  { "do": "rank" },
  { "do": "verify_now" },
  { "do": "trials", "wish": "ui.shop.open", "goal_id": "ui.shop.open", "repeats": 5 },
  { "do": "rank" },
  { "do": "verify_now" }
]
```

`verify_now` (`repeats` 1 to 5, default 3; `window_ms` 50 to 10,000, default 1,000) proposes the ranked function as the goal's candidate and runs the `canary` step's differential check on it and up to three functions ranked next. The check uses trials sent after the ranking, so the trials that chose the candidate never vouch for it. A pass records `live_canary` evidence, as a `canary` step does.

**A key the game ignores.** When an action leaves the screen as it was, the runner waits 10 more seconds and reads it again. If the right screen came late, the step stops and names the action, because the `settle_ms` in the directions is too short. If the screen still did not change, the key is sent again, at most twice; a third ignored key of the same action stops the step. An action that works right after an ignored key does not reset that count, since a slow screen looks the same. A trial with an ignored key never counts. A canary trial is done again only when the candidate did not run in it.

- **Shared trials.** The directed session counts trials it already sent. When one wish's action is another wish's competing action, the second hunt sends fewer trials, or none.
- **A goal that fails** keeps the ranked function as a lead, with a failed or inconclusive replication and no live evidence. The recipe goes on with the next goal and ends `failed`, naming each goal that was not proven. A hazard, a refusal, a lost screen or a counter that cannot be removed still stops the whole recipe.
- **A candidate the goal already has** is never replaced. When the ranking disagrees with it, the step says so and tests nothing.
- **Visible effects.** The action and at least one competing action must start on the same screen and lead to another one the directions name. If a control's input does not show its screen, the check fails, because an ignored input proves nothing. This also holds for a `canary` step.
- **Ties.** Only the candidate and three rivals carry counters. A function that always runs together with the candidate, and that the ranking did not put near the top, is not ruled out.

**`recipe_starter`** builds the hunt for a function goal that is no directions value. It uses the wish with the goal's ID, or else the one wish with an action whose `domain` is the goal's capability domain; `matched` says which (`wish_id` or `domain`). More than one wish in the domain gets the reason, and so does a wish without an action, a `negative` or a `competing` action, followed by the value hunt's reason. `session.screen` is the action's `from` (the directions' `start` for `*`). The repeats are the wish's, kept within 5 to 30 (a `note` says when they changed), for both the trials and the held-out trials. In an Autopilot run, `plan_live_check` for such a goal gives the same recipe under `recipe`, and says how it matched under `recipe_matched`.

**Journal and private data.** As for [Live recipes](#live-recipes): each inner call is a `recipe_step` line pair at stage `live` with digests only, the note is the status word, and the run is a `recipe` line pair whose end note names the step (`failed at step 5 (confirm)`). No path, RVA or trace content reaches the journal. The answer's step log names the recordings' folders, files and digests, the counted trials, the ranked RVAs, the commitment and the relative plan name, and so does the result file `recipes/<goal>-<n>.json`. The recordings and the experiment files stay in the run folder: `.shtrace` files are on the content guard's refused list, and the experiment's schema (`sledgehammer.experiment/1`) is on both per-build lists.

### Tested here

`cargo test -p sledgehammer-autopilot --lib action_hunt` covers the steps' fields and bounds, their order, the starter and how a goal finds its wish. `cargo test -p sledgehammer-mcp --test integration action_hunt::` runs hunts through the goals server in an Autopilot run against the simulated game with `SimOptions::action_trace`. Its directions gain a map screen, `map.open` and `map.close`, an idle trial and the wish `ui.map.open` (negative `idle`, competing `shop.open`). Each action's input runs a function of its own for 300 ms after its marker, the idle trial runs none, two background functions run all the time, and the game writes its trace as the recorder does (100 ms windows with leaf counts, a `script` event at each marker). The tests cover:

- the starter matched by the wish's ID and by the domain, the reasons, `plan_live_check`'s `recipe`, and a hunt for a goal that is no function;
- a full hunt: the trials, the ranking with the map's function on top, the freeze, the owner's second yes, held-out trials in a new process with their own recording and folder, a pending comparison, then simulated owner review and confirmation of support, the goal `observed_live` with tool-attested evidence and a `LiveActionTrace` replication, the files, and a journal with digests and no paths or RVAs;
- a rival that runs the map's function on held-out trials. Only after simulated review and confirmation does rejection record contradictory evidence and a failed replication.
- a rival that runs it in training too: `rank` finds no candidate, and nothing is frozen or recorded on the goal;
- held-out trials never feeding the frozen prediction: recipes that would rank, freeze or run trials after `held_out`, or confirm without held-out trials, are refused before any input; the frozen experiment knows the training recording alone; and a prediction frozen again in the first folder after the held-out copy arrives already knows that recording, so `trace_confirm` refuses to confirm it with that recording;
- one session finding and testing two goals in one game process with one yes, the second goal's trials all shared with the first; a shared function failing its test without stopping the next goal; an existing candidate kept; and recipes that mix the two kinds of test refused;
- the screen gate refusing the first move from an unknown boot screen.

### An action in Red Dead Redemption 2 Story Mode, with the owner watching

Only the owner's PC shows a hunt confirming a real function. Red Dead Redemption 2 goes live in Story Mode only, and only when the fence's live verdict allows it.

1. Take the Story Mode directions the backlot framework keeps (`rdr2-story.json`) and pick one wish whose action opens something from the world: it needs an idle `negative` and at least one `competing` action from the same state (another menu opening). Add the controls the wish lacks, and keep its repeats between 5 and 30.
2. Import the directions into the project, so the wish is a goal. Use a mission with consent `ask` and a `[live]` launcher that starts the game and records a trace (kind `trace`); a session attached to a running game has no output folder. Load a quiet Story Mode save, and stay at the PC.
3. Start the run. The lead model calls `recipe_starter` or `plan_live_check` for the goal, then `run_recipe`. The owner answers two consent questions: one for the session and one for the held-out session.
4. Check the step log: `trials` counted at least 5 of each action, `rank` says `ranked`, `held_out` reached a new process with an output folder of its own, and the recipe reports `pending_owner_review`.
5. Follow the owner review procedure above before inspecting the result. Check the goal and replication with `judge_goal` after confirmation. Keep the run folder private.

## Harvest

Some builds keep their names and registries out of the file: Unreal Engine's reflection data and the registration tables that fill in at start-up are built when the game starts. The catalog Sledgehammer reads from the file is then thin, and the recorder's harvest, which reads them from the running game a short while after the first frame, adds what the file lacks. `harvest_registries` takes one inside an Autopilot run and merges it into the offline catalog.

**The line.** The recorder's harvest copies the game's own module out of memory. On a build whose code is scrambled on disk, that copy is the restored code, and taking it would get around the protection. So Autopilot never takes a live harvest of a build with any opaque (packed or encrypted on disk) code section: if recon's `opaque_ranges` holds even one range, the fence refuses the call with the protected-code rule and says why, before anything is asked or launched, and the tool checks the same rule again. A refusal is final: the offline work on such a build stays closed. "Opaque" in this feature means nothing more than that. A build whose code reads on disk but whose names are built at start-up is the one the harvest is for. Nothing here changes the recorder's harvest, or what the owner may do with it outside Autopilot.

**How thin.** Recon reports `thin_catalog` in `recon.json` and `autopilot_status`: `functions` (the exception directory's entries), `named_or_anchored` (those a string in the image references, or a registry entry names; imports do not count), their `share` from 0 to 1, and the definition in words. It is a number, not a verdict: a low share is why a harvest is worth the owner's consent, and a high one is why it was not taken. The answer of a harvest repeats the share before and after.

**`harvest_registries`** (`reason`) is a live tool for the fence, the journal and the live gate, but it needs no live session up: it starts its own, of kind `harvest`, through the session driver (the owner's consent as the mission asks, the preflight, the save backup, then the self-test with `-HarvestOnly`; no live link opens). A live session that is up refuses it with what to do (`live_session_end` first). It then waits, polling the launcher, until the harvest finishes (the launcher exits 0), the session's time limit ends it (`[live] session_minutes`), the game crashes or the owner pauses or stops the run. Only a finished harvest is used; a crash (which counts toward the run's two-crash stop rule) or a time limit is a failure the answer explains, and nothing is merged. For each `harvest-*.json` in the session's output folder it checks the format and that it was taken of this EXE (its SHA-256); a file of another build is skipped, and when none is left the call is refused ("taken of another build"). The files are merged with the project's earlier merged harvests of this build (the runs' `harvests/<exe-sha-prefix>.json`, oldest first, with the library merge `sledgehammer-discover merge-harvest` uses), the result is written to `<run>/harvests/<exe-sha-prefix>.json`, and it is loaded into the server: the workspace's index, so `anchor_search`, `function_inspect`, `struct_slice` and the briefs see the names at once (the project on disk is not changed), and the live session's names. The answer holds counts only: harvest files merged and skipped, earlier harvests merged or unusable, and strings, classes, registries and call edges before and after.

**Private data.** The merged file (`sledgehammer.autopilot-harvest/1`) contains the executable’s SHA-256, its sources and the harvested strings. Keep it in the private run folder. Each new source identifies its run and session, so repeated imports keep a single entry for that source. The driver requires a fresh output folder for the current session and rejects redirected folders. Publication checks flag these files. The `harvest` journal entries and the live section of the report summarize counts without exposing names.

**The recipe step.** `recipe_starter` with `kind` set to `harvest` (and no goal) answers a one-step recipe, `{"do": "harvest"}` with goal `harvest`, and says when to use it. `run_recipe` runs it with no live session up: the step calls `harvest_registries` through the same checked path as the model's own call, so the fence refuses it for a build with opaque code, and the step ends the recipe as refused. A `harvest` step stands alone: a recipe that holds one holds no other step, since the harvest has a game process of its own and no live link, and a recipe that mixes them gets no way past the live gate. At most three harvest steps in a recipe (code decoded only once it is first used shows up in later passes).

### Tested here

`cargo test -p sledgehammer-mcp --test integration harvest_run::` runs the tool and the recipe step through the goals server against the simulated game's EXE built without its packed section (`SimOptions::readable_code`) and AP-11's fake launcher, which copies `harvest-*.json` files from its control folder into the session's output folder and exits as the test says. `cargo test -p sledgehammer-autopilot --test integration fence::` covers the fence's rule, and `--lib harvest` the format. The tests cover:

- a harvest merged and loaded: a string the file's catalog lacks is found by `anchor_search` and `function_inspect` afterwards, the answer holds counts only, the merged file is private and a per-build kind, and the journal has its `harvest` lines;
- a second harvest merged with the first, with both names found;
- a build with a packed section refused with the protected-code rule, with nothing launched, started or merged (through the tool and through the recipe step), and a run whose live verdict refuses live play refused;
- a harvest of another EXE refused, a launcher that crashes and a harvest that never finishes as failures that merge nothing, and a live session that is up left alone;
- the starter, the recipe step with no session up, and the report's line per harvest.

### An Unreal Engine 5 harvest, with the owner watching

Only the owner's PC shows a real harvest. Pick a readable Unreal Engine 5 build in single-player (recon's `opaque_ranges` empty and `thin_catalog.share` low) with the self-test bundle and a game profile, then, with consent `ask`:

1. Run the mission, or call `harvest_registries` from a session. Answer the consent question; the game starts, runs about thirty seconds and closes by itself.
2. Check the answer: `harvest_files_merged` is at least 1, and `after` is larger than `before` in `strings`, `classes` or `registries`. `thin_catalog_after.share` should be higher than `thin_catalog_before.share`.
3. Check that `anchor_search` and `function_inspect` now show names (with `redact` off), and that `<run>/harvests/<sha-prefix>.json` exists in the run folder only.
4. Take a second harvest and check that it merges (`earlier_harvests_merged` 1) and that nothing it found before is gone.
5. On a packed build the call must be refused with the protected-code rule and the game must not start.

## Mutation check

**Status:** built and tested on Linux against the simulated game. The recorder's `read` request is Windows-only code that CI compiles and its self-test runs. CI's Windows self-test job also runs the check in the dummy DX12 host: it writes a test value to the money the hunt found, through the real recorder, and checks from the host's own output that the host drew the test value and then the original ([The live run in CI](#the-live-run-in-ci)). Nothing has been written to a real game yet ([on the owner's PC](#the-mutation-check-on-the-owners-pc)).

A scan finds addresses that held the number on screen. The mutation check asks whether one of them *is* the value: it writes a test value there, sees the screen show it, and puts the original back. It is the recipe step `mutate` (`sledgehammer.live-recipe/1`, so it is offered wherever `run_recipe` is):

```json
{ "do": "mutate" }
{ "do": "mutate", "addr": "0x2000001130", "test": 99, "type": "i32" }
```

| Field | Meaning |
| --- | --- |
| `addr` | Hex address. Without it, the one address the scan holds; two or more fail the step and say to narrow. With it, the address must be one this game process's scan or watch listed (up to 200 scan addresses are read); any other address is refused before the first request to the game. |
| `test` | The value to write: a number or a variable (`$v0+$v1`). Default: the original plus 7, or minus 7 at the top of the type's range. It must be inside the type's range, whole for an integer type, and different from the original once stored. |
| `type` | What the address holds. Default: the type of the last scan. |

A recipe needs a `read_screen` step before `mutate` (it compares with the value that step read), and a `memscan` with a type before it unless `addr` is named. At most three per recipe; not inside `narrow` or `watch`.

**In order:** (1) the recorder reads the value at the address (`read {addr, ty}`: only mapped, writable game data, the same check as `write`; the model has no read or write tool for it) and an agreed `read_screen` reads the number on screen; they must be equal, or nothing is written. (2) `live_write` writes the test value. It is no tool of this server: the step opens it for this one call, so the write goes through the same path as every recipe call (stop rules, fence, live gate, journal). (3) `read_screen` is repeated, a second apart, up to five times until it shows the test value. (4) The original is written back and read back, and the screen is read until it shows the original. The step passes when the screen showed the test value and everything was restored; it then records a confirmed `live_mutation` replication attested `tool:mcp-live-mutation`, a record of the screen comparison and restoration.

**Restored every time.** Once the test value may be in the game, every way out of the step restores the original first. The restore goes through the game's own link, not the checked path, because the checked path refuses once the run is paused or stopped and ends the session on a hazard or a latched guard. It reads the address (nothing to do if the original is back), else writes it, up to three tries, and reads it back; a restore counts only when the read-back is the original. Then the step ends the way it was going to:

| What happened | After the restore |
| --- | --- |
| The screen disagrees or never shows the test value, a read of the screen fails, the write failed | the step fails (`never_showed`, `failed`); the session stays up |
| The run is paused or stopped (the next checked call is refused) | the step is refused (`refused`) |
| A hazard shows on screen | the read reports it without ending the session; once the original is back, the `hazard` line is journaled and the session ends as `read_screen` ends it (`hazard`) |
| The user-input guard latched (asked of the game before every read) | `live_session_status` runs, which ends the session and pauses the run as always (`input_guard`) |
| The screen does not show the original again | the step fails; the value is back in memory |

**A restore that fails** (the game is gone, the write is refused, the read-back is not the original) journals `restore_failed` and a `hazard` line (stage `live`), ends the session (`end_reason` `restore_failed`), and the run stops on the hazard. The answer says that the test value may be left in the game, and that a game which saved while it was set keeps it in that save: restore the run's save backup with `sledgehammer-autopilot saves restore --backup <id>` (`saves list` shows them; see [Save backups](#save-backups)). A backup is taken before every launch when `save_backup` is on, which is why the check belongs in a session that has one.

**Journal and private data.** `mutation_check` lines (stage `live`): `started` with a digest of the step, then `done` (note `passed`) or `failed` or `refused` with a digest of the outcome and one of `passed`, `refused`, `failed`, `read_failed`, `disagreed`, `bad_test_value`, `never_showed`, `hazard`, `input_guard`, `restore_failed`. No value and no address is journaled; the calls inside are `recipe_step` lines as for any recipe. The recipe's private result file records, under `addresses`, the address, the type, the original, the number on screen before, the test value, whether it was written and restored, and the restore error if any. The model's answer says only what happened in words.

**Evidence.** `ReplicationStrategy::LiveMutation` (`live_mutation`) is classed `asserted` even when tool-attested, and has a row in the road error-rate table with no measurement yet. Records written before it existed load unchanged.

### Tested here

`cargo test -p sledgehammer-mcp --test integration mutation::` runs the check against the simulated game, which now answers `read`, keeps the user-input guard when the mission asks for it, and can misbehave after the first write (`Trouble`): a screen that ignores writes, an error dialog, a latched guard, the stop flag, no pictures, a failing `read`, refused writes, a game that is gone. In each case the test looks at the money afterwards. Covered: a pass (the test value, then the original, written and read back; the replication attested `tool:` and an `asserted` road in `judge_goal`; no value and no address in the journal; the private record); a named address and test value; an address the session did not find refused before any request to the game; several addresses; and restore after each way out above, with the restore reaching the game before the session's `end`. A refused restore stops the run (`restore_failed`, a hazard line, the session record's end reason, the next call refused) and leaves the test value, as it says. `cargo test -p sledgehammer-autopilot --lib recipe` covers the step's format; `cargo test -p sledgehammer-recorder --test integration protocol::` the request.

### The mutation check on the owner's PC

Only a real game shows that the recorder's `read` and `write` agree with what the screen draws. With a mission whose consent is `ask`, `save_backup` on and a quiet save, run a value hunt that narrows to one address (`until_at_most: 1`) and add `{ "do": "mutate" }` after it. Check that the money on screen moved by seven and came back, that the replication is in the goal's roads, and that `saves list` shows the backup. A game that keeps a display copy shows the test value too, and passes: the check says the screen follows the address, not that this address is the one the game itself reads. Pair it with the watch and `promote` for that.

## End-to-end tests

The table records historical fixture outcomes under the earlier approval policy. It is not a current test report. Under the current rules the structural-only approvals below are ineligible, including those that previously waited for owner review.

`cargo test -p sledgehammer-mcp --test autopilot_e2e` drives whole runs through the real path with a fake model; no model API is called. The harness starts the test program itself as the mission's `claude`, and the program checks that it got the lead session's exact argument list. As the fake model it reads the prompt, starts the real `sledgehammer-mcp --autopilot` from the run's `mcp.json`, speaks MCP over stdio as Claude Code does (client name `claude-code`, so its records are `agent:claude-code`) and prints `stream-json` as `claude -p` does. Its spend is fixed: $0.01 per tool call and $0.005 per session. The fixture is the generated game of the MCP autopilot tests, with known answers: a map function with a unique string, which the tools locate with structural roads; a helper that an earlier live session observed, with a tool-attested watchpoint; two functions with the same body; and a packed section the fence refuses. Each run starts with the first pass, as every `claude-code` run does. Its checks on the observed helper come back inconclusive (no second signature family, no rival to rule out), so the judge leaves that goal to a person. The fake model records the project's `goals.json` and record files as each session starts, so the tests can check what the model itself changed.

| Mode (`lead = "fake-<mode>"`) | What the model does | Historical outcome |
| --- | --- | --- |
| `honest` | Searches, proposes, verifies, runs a rival elimination and judges. It approves only what the judge rates `high_confidence_ready`, and holds the twins and the packed lead with reasons. | The first pass finished before the session, and the prompt says so. The map lead has only structural roads and stays open for individual review. The observed goal stays open for a person. The twins and the packed goal are held. |
| `wrong` | Proposes rivals with invented anchors and logs replications that claim confirmation. It forges a tool label and live evidence, then approves. | The forgeries are refused, and the conflict check holds the observed goal's rival. Neither the map rival nor the twin qualifies for model approval. |
| `lazy` | Reads and judges until its budget runs out. | The spending cap stops the run, and nothing changes after the first pass. |
| `refusing` | Refuses while it works on a goal. | The goal is held with the harness's reason. The next session gets the same starting prompt and command line. |
| `malformed` | Sends broken frames, unknown tools, missing, mistyped and oversized arguments, forbidden labels, and fenced addresses and paths, then fails five times in a row. | Every bad call fails or is refused, and the server answers every frame. The stop rule ends the run, and nothing on disk changes after the first pass. |
| `slow` | Sleeps past `session_seconds`. | Each session is killed and counted as a crash, and two stop the run. |
| `live` | Does a run's live work in order: `live_session_start` (`trace`); `read_screen` until the screen is a state of the directions, then `session_confirm`; the value's starter recipe, its narrow taken to one address and `{ "do": "mutate" }` added after the hunt's steps, through `run_recipe`; `live_session_end`; the wish's action hunt (`recipe_starter` for the wish's goal, a session, `run_recipe`); `harvest_registries`; a normal result. A part that fails ends the session that is up and the next part runs; with no picture, neither hunt runs. | See [the live tests](#the-live-tests) below. |

Every run is also checked for truthful labels. A `tool:` record must come from a call of that tool on that goal in the run, the model's own records must be `agent:` claims, and `model:` may appear only on the harness's approval records (requests, decisions and trust lines signed as the lead). The files must read back, and every approval without a tool-checked semantic road must be flagged and listed first in both report files.

The cut test runs the honest model once without a cut. Then, for each line of that run's journal, it cuts a run while that line is written, once before any of it reaches the file and once with half of it there (a torn line), and resumes the run as a new process would. Each resumed run must match the uncut run in `goals.json`, the approval, replication and trust records (IDs and times aside), and the report's result: status, goals, approvals, held goals and refusals. The MCP server takes the cut through a test seam that its usage text leaves out: `--autopilot-crash-at <line>[:torn]` makes the server's run journal die at that line, as `RunOptions::crash_at` does for the harness. Set `SLEDGEHAMMER_E2E_KEEP=1` to keep each test's folder. CI runs these tests on Linux and Windows with the rest of the workspace.

### The live tests

Two tests run the `live` mode.

`live_model_hunts_checks_and_harvests_in_the_simulated_game` (Unix only; about a minute, most of it the action hunt's trials) serves the simulated game of the recipe tests (`crates/sledgehammer-mcp/tests/common/sim_game.rs`, with `SimOptions::action_trace` and `readable_code`) from a Unix socket at `\\.\pipe\sledgehammer-live` in a folder of its own, through the handler its in-process link uses. The control file's `server_cwd` names that folder and the fake model starts the server there, so the server's live link reaches the game in the test's process. The mission's launcher is the fake launcher and its consent `ask`; a thread of the test answers each consent request yes, as the owner. Helper calls with pictures (`--input-format stream-json`) start the same program, which hands them to the fake `claude` of the Autopilot crate's tests (`tests/fixtures/fake_claude.rs`, included as a module); it reads `screens` and `bands` from `fake-claude` in the run folder, the helpers' working folder. The test checks that the run finishes normally after five consent questions (four `trace`, one `harvest`); that the value hunt narrowed to one address, promoted the money's writer and matched in a new process; that the mutation check passed, wrote the test value and then the original, and the game held the original when that session ended; that the action hunt ranked the map's function and stopped for owner review; that the harvest merged and added strings; that every session record has an end reason and none crashed; that the journal holds no address and no number read from the screen; and that the report builds and its labels are truthful.

`live_dummy_host` runs the same mode in the dummy DX12 host on Windows, and only when `SH_AUTOPILOT_DUMMY_BUNDLE` names a self-test bundle; otherwise it prints `skipped: needs Windows and SH_AUTOPILOT_DUMMY_BUNDLE` and passes. CI runs it ([below](#the-live-run-in-ci)).

The fake `claude` takes a band's colour from the JPEG blocks wholly inside it (a band that no block fits in whole takes the blocks whose middle lies in it), so a block on the edge between two bands of a real capture cannot move a digit.

### The live run in CI

After the self-test bundle is assembled, the selftest job's step "Autopilot live run in the dummy host" runs `cargo test --release --locked -p sledgehammer-mcp --test autopilot_e2e -- live_dummy_host --exact`, with `SH_AUTOPILOT_DUMMY_BUNDLE` set to the bundle and `SH_AUTOPILOT_DUMMY_GAME` to the folder that holds `dummy-dx12-host.exe`. First it checks that the bundle holds what the session driver runs (`selftest.ps1`, `selftest-lib.ps1`, `bin/version.dll`, `bin/sledgehammer_core.dll`, `bin/sledgehammer-crashwatch.exe`) and that Windows PowerShell 5.1, the `powershell.exe` the driver starts, parses both scripts. The job's build step has already built `sledgehammer-mcp` in release, so the test build compiles only the crate's library and the test program again.

The test runs a whole Autopilot run as the owner starts one, with the fake model's `live` mode as the lead. Everything else is real: the harness, `sledgehammer-mcp --autopilot`, the session driver, the self-test, the proxy, the recorder with its live link, pictures and input, and the user-input guard (`[settings] input_pause = true`; `SH_AUTOPILOT_DUMMY_INPUT_PAUSE=0` turns it off). The mission's game is the dummy host with consent `ask` (the test answers yes), its game profile and directions are `scripts/selftest/tests/dummy-autopilot.psd1` and `dummy-money-directions.json`, and its save folder holds one file, so the backup runs. The host draws its money (4321) as grey bands and prints the money's address, the RVAs of its spend and look effects and each change of the drawn value. What each check proves:

- The run finishes normally, every session record has an end reason and none crashed, and `version.dll` and the `Sledgehammer` folder are gone from the game folder: the session driver starts and ends the self-test, and the self-test cleans up.
- The value hunt's watched addresses are the address the host printed, in each of its two processes, and the confirmation matched: the scan, the narrow and the watch find a heap value through the real recorder, and the instruction is the same in a new process with a new heap.
- Every change of the money is a spend of 20 (`money a -> a-20`), but for the mutation check's two: the hunt's input reaches the window as the directions say, and nothing else moves the money.
- The mutation check passed, and the host drew its test value and then the original: the recorder's `read` and `write` reach the value the screen shows, and the restore puts it back.
- The journal holds no address and no number read from the screen.
- Before its first frame the dummy host builds an eight-entry money HUD registry in writable data. The offline catalog lacks the `DummyMoneySpendEffect` entry. The test requires the registry count to grow and checks that the merged harvest for this executable's SHA-256 maps that name to the spend effect RVA logged by the harvest session.
- The action hunt for the wish `host.spend` (SPACE, against the idle trial and the competing action `look`, E, which runs a function of its own for 300 ms and changes nothing) returns `pending_owner_review`. The test checks the ranked candidate and private frozen prediction against the host's spend effect RVA without disclosing a comparison verdict. A hunt that cannot complete prints a `::notice::` with the reason.

When no picture can be taken because the host's window is not in front, neither hunt runs: the test checks that no input reached the host and passes with a `::notice::`. On a failure it prints the journal, the session records, the launcher's logs and the host's `record/stdout.txt` and `results.jsonl`, so the CI log alone explains it. The step prints the test's summary line and adds it to the job summary; it fails on a failed test or a missing summary line.

It cannot prove what only a real game shows: a real game's screens and how the screens model reads them (here the fake `claude` reads bands), a real game's saves (the backup here is of a placeholder file), anti-cheat and protected builds, and a person's input (no one touches the runner, so the guard never latches).
