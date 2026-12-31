# Autopilot reference

Every command, file and rule of `sledgehammer-autopilot`. To get a run going, read [Autopilot](AUTOPILOT.md).

In the examples `$ap` is `.\target\release\sledgehammer-autopilot.exe`.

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
| `game <dir> [--exe <path>] [--workspace <base>] [--candidate-offset <N>] [--question <text>] [--local-context] [--json]` | [Prepare a folder for the calling assistant](AUTOPILOT-FOLDER.md#run-it). Always prints JSON on a successful run. |
| `init` | Writes a commented `autopilot.toml` with backend `claude-code` (a comment says `none` runs without a model) and live consent `never`. Replacing one needs `--force`. |
| `plan` | Preflight (S0) and recon (S1) only. Prints `sledgehammer.autopilot-plan/1`: the mission in brief, the checks, the recon report, the live verdict and what a run would do. With backend `none` or `claude-code` it adds `first_pass`: what S2 would do to the project folder and, per goal, which steps of S4 would run. Writes no file and changes no goal. |
| `run` | Resumes the newest paused or interrupted run, or starts a new one. `--new` always starts one, `--run <id>` picks one, and `--pack <pack.json>` adds engine packs to a new run. Running a paused run clears its pause. |
| `status` | State, flags, spend and cap, the journal summary, the stop rule that would halt the run now, and the live verdict. |
| `pause`, `stop` | Sets the flag. A process driving the run halts at its next check, and the MCP server refuses every later call. With no process driving the run, the halt is recorded at once. |
| `report` | Writes `report.md` and `report.json` (`sledgehammer.autopilot-report/2`) into the run folder and prints the Markdown; `--json` prints the JSON instead. See [Reading the report](#reading-the-report). |
| `trust` | The run policy this mission gives, the game's clean runs, run by run, from the trust ledger, and its supervised runs. See [Clean runs](AUTOPILOT-APPROVALS.md#clean-runs) and [Consent](AUTOPILOT-LIVE.md#consent). |
| `consent` | The owner reads `consent_request.id` from `status`, then runs `consent --request <id> --yes` or `consent --request <id> --no` for the same run. Both accept `--by <label>`. See [Consent](AUTOPILOT-LIVE.md#consent). |
| `supervised` | `--pass` or `--fail` `[--note <text>] [--by <label>]`: the owner's verdict on a run whose live session they said yes to and watched. See [Consent](AUTOPILOT-LIVE.md#consent). |
| `saves` | `list`, or `restore --backup <id>`: the run's save backups. See [Save backups](AUTOPILOT-LIVE.md#save-backups). |
| `revert` | `--goal <id> --reason <text> [--by <label>]`: the owner reverts the model's approval of a goal. See [The owner's revert](AUTOPILOT-APPROVALS.md#the-owners-revert). |
| `fixture` | `--out <folder> [--lead <model>] [--effort <level>]`: writes the generated fixture mission and its answer key for the lead comparison. See [The lead model](#the-lead-model). |
| `score` | `[--mission <file>] [--run <id>] [--out <play-score.json>] [--json]` scores how a run played: functions proven per game minute, time per action and wasted trials. `--compare <run folder or play-score.json> --compare <...>` lines two or more runs up. See [Play score](#play-score). |
| `score --key` | `--key <answer-key.json> [--mission <file>] [--run <id>] [--out <score.json>] [--json]` scores a finished run's approvals against the fixture's key; `--compare <score.json> --compare <score.json>` lines saved scores up. See [The lead model](#the-lead-model). |
| `calibrate` | Measures the road error rates on generated fixtures and prints the table; `--out <file>` writes it, `--check` exits `1` when the committed table is stale, `--rates [--mission <file>]` prints the rates `approve_goal` shows. See [Road error rates](AUTOPILOT-APPROVALS.md#road-error-rates). |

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
| Live sessions | Only when the run had one or left a consent request: each session's kind, consent basis, length, end and whether the game crashed, and a request still open or expired. See [Live sessions](AUTOPILOT-LIVE.md#live-sessions). |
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
| `[game]` | `exe` and `project`. Optional: `framework`, `profile` (a `[[profiles]]` ID in the framework's `sledgehammer.toml`), `install` (the install root when the EXE sits in a subfolder; by default the EXE's folder above `bin`, `x64`, `Binaries` or `Win64`) `trust_ledger` (a trust ledger file shared with other projects of the same game; by default `<project>/autopilot/trust.jsonl`), `carry_from` (the project of the previous build; see [Approvals across game updates](AUTOPILOT-APPROVALS.md#approvals-across-game-updates)) and `road_calibration` (the owner's local road calibration table; see [Road error rates](AUTOPILOT-APPROVALS.md#road-error-rates)) |
| `[goals]` | `sources` (`framework_wish`, `framework_table_key`, `framework_screen_value`, `starter_pack`, `engine_pack`; by default all five with a framework, otherwise the last two), `starter_packs` (`["core_framework"]`), `breadth` (`false`) |
| `[live]` | `consent` (`never`, `ask` or `standing`; the fence decides what they allow), `quiet_hours` (`HH:MM-HH:MM`, local time, required for `standing`), how the driver starts the game: `selftest` (the folder with `selftest.ps1` and `bin\`) with `game_profile` (`cyberpunk`, `rdr2`, `dummy` or a `.psd1` path), or `launcher` (a program), not both; `directions` (run directions for the MCP server), `save_dirs` (the game's save folders), `session_minutes` (`20`, at most `240`), `ask_wait_seconds` (`600`), `boot_seconds` (`300`) and `check_keys` (`true`: preflight compares the keys the run directions press for menus, reload, jump and crouch with the bindings in the game's own files, and stops the run before a launch when they differ; it reads the shipped bindings, not the player's own, so set it to `false` if you rebound them). `ask` and `standing` need `selftest` or `launcher`, and `save_dirs` while `save_backup` is on. See [Live sessions](AUTOPILOT-LIVE.md#live-sessions). |
| `[model]` | `backend` (`none`, or `claude-code`; `api` and `local` parse, but `run` refuses them until they are built), `lead`, `effort` (optional: `low`, `medium`, `high`, `xhigh` or `max`, passed to the lead session as `claude --effort`; left out, `claude` uses its own default; helper calls take none), `screens`, `breadth`, and for `claude-code`: `claude` (the program: a path, or a name found on `PATH`; default `claude`), `session_seconds` (wall-clock limit of one lead session, `28800`) and `max_sessions` (lead sessions one run may start, `40`) |
| `[settings]` | `model_usd` (defaults to `0` for unlimited reported spend), `save_backup` (`true`), `input_pause` (`false`), `redact` (`true`), `skip_auto_decompile` (`false`) |
| `[package]` | `sync` (`preview`, `off` or `apply-local`), `push_branch` (`false`) |
| `[policy]` | Optional. The keys of the framework's `[profiles.autopilot]`, each only stricter than the framework's value. See [Policy](AUTOPILOT-APPROVALS.md#policy). |

## Run folder

Runs live in `<project>/autopilot/runs/<run-id>/`. Run IDs sort by time, as in `20261219T061530Z-01`, and `autopilot/runs/latest` names the newest run. JSON files are written to a temporary file and then renamed into place.

| File | Contents |
| --- | --- |
| `mission.toml` | The mission as the run started. A resumed run keeps it, and the MCP server reads it. |
| `goals-at-start.json` | `sledgehammer.autopilot-goals-at-start/1`: every goal's state (and hold reason) when the run was created, before its first step; none when the project had no `goals.json` yet. Written once; a resumed run keeps it. The report compares the end with it |
| `recon.json` | `sledgehammer.autopilot-recon/1`: the EXE's digest, the engine packs checked and their `identify` report, the hazards that bind, opaque code ranges, the install check and the live verdict |
| `keystone-plan.json` | `sledgehammer.keystone-plan/1`: every open goal in one of five phases, written at the end of the first pass. See [Following the plan](AUTOPILOT-HUNTS.md#following-the-plan) |
| `state.json` | `sledgehammer.autopilot-state/1`: `running`, `paused`, `stopped` or `finished`, with the stage, the reason and timestamps |
| `policy.json` | `sledgehammer.autopilot-run-policy/1`: the run policy, written when the run starts. A resumed run keeps it, and the MCP server's `approve_goal` follows it. |
| `journal.jsonl` | The journal |
| `play-score.json` | `sledgehammer.autopilot-play-score/1`: how the run played, written when a run with a live session ends or pauses. See [Play score](#play-score) |
| `packs/` | Extra engine packs given to `run --pack`, so a resume uses the same packs |
| `mcp.json`, `mcp-empty.json` | The MCP configs of the `claude-code` backend: the lead session's (one server, `sledgehammer`) and the helpers' (no server). Rewritten at each start; they hold local paths and stay in the run folder |
| `consent-request.json`, `consent-answer.json` | A consent question waiting for the owner, and the owner's answer; both move into `live/` once read. See [Consent](AUTOPILOT-LIVE.md#consent) |
| `live/` | Live sessions: `session-<n>.json` records, the launcher's output (`selftest-<n>/` or `out-<n>/`) and log (`session-<n>.log`), the consent files once read, built-in packs the run directions need, and `session.lock` (one session at a time). See [Live sessions](AUTOPILOT-LIVE.md#live-sessions) |
| `saves/` | Save backups, each `<backup-id>/` with its `manifest.json`, and the files a restore replaced (`<backup-id>.replaced-<time>/`). See [Save backups](AUTOPILOT-LIVE.md#save-backups) |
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
| Protected code stays closed | The MCP server refuses a tool call with an RVA inside an opaque executable section, and a path into the install folder other than the EXE. It also refuses `harvest_registries` for a build with any opaque section (see [Harvest](AUTOPILOT-HUNTS.md#harvest)). Every `rva` and `*_rva` argument counts, at any depth, and so does a bare address in a `rivals` list; the one exception is `propose_candidate`'s own `rva` on a goal that `goals.json` stores as a field goal, which is an offset. The tools that read code at a goal's address (`decompile_target`, `function_inspect`, `struct_slice`, `verify_candidates`, `run_replication`, `propose_candidate`, `approve_goal`) are also fenced by that goal's stored candidate address and function, reloaded from `goals.json` for each call (`verify_candidates` with no goal: every goal with a candidate), and `run_replication` by the rivals its goal's open approval requests list. Reading a goal's status stays open. |
| No game data in a public push | `fence::content_check` refuses binaries and game formats, pictures, executables under any name, files over 1 MiB, local scratch, per-build JSON outside a fixtures folder (the Autopilot's own files among them: the run's files, a saved plan, the fixture's answer key and a score), answer keys (by name, including the fixture's `answer-key.json`), decompiled code and saves (by extension, and by name: Cyberpunk 2077's `sav.dat`, Red Dead Redemption 2's `SRDR3` files). A folder it is given is walked, file by file; a link to a folder, or anything else it cannot clear, is refused. Only the push check refuses `answer-key.json` by name, so `score --key` still reads it. In CI, `scripts/content-guard.sh` runs the same checks except the last three. |
| Evidence is honest | Outside the harness: attested evidence in the goals crate. A model approval keeps only tool-checked roads, and the run policy decides what the model may approve (see [Model approvals](AUTOPILOT-APPROVALS.md#model-approvals)). |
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

`--bare` is not passed: it would stop the owner's subscription sign-in from working. Helper calls use `claude -p --output-format json --model <helper> --json-schema <schema> --mcp-config <run>/mcp-empty.json` plus the same five lock-down flags (`--tools ""`, `--strict-mcp-config`, `--permission-mode dontAsk`, `--setting-sources project,local`, `--no-session-persistence`), so a helper has no tools at all. A helper call with pictures streams them in instead ([Reading the screen](AUTOPILOT-LIVE.md#reading-the-screen)).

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

Each call is journaled (step `helper_call`, the helper's name as the tool) with its cost. With `redact = true`, absolute paths and the user's name are replaced in the input before it leaves. The schemas are `schemas/read_screen.v1.json` (state, confidence, values with units, hazards) and `schemas/read_screen.v2.json`, which the MCP server's `read_screen` uses ([Reading the screen](AUTOPILOT-LIVE.md#reading-the-screen)).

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
| S3 | `carry_approvals` | Only with an older build's project to carry from: `[game] carry_from`, or in folder mode the earlier projects of the same game. Carries approvals as described in [Approvals across game updates](AUTOPILOT-APPROVALS.md#approvals-across-game-updates). A failure ends only this step. |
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
- when the live verdict allows live play, adds `live_session_start`, `live_session_status` and `live_session_end`, and refuses every other live tool until a session started through them is up (see [Live sessions](AUTOPILOT-LIVE.md#live-sessions));
- adds `autopilot_status` (run ID, stage, spend and cap, stop counters, the fence, and under `approvals` what the model may approve, the game's clean runs and whether a contract-tier approval would wait), `hold_goal` (holds a goal with a reason, as `goals hold` does; an Approved goal only when its approval is this run's own model approval that shipped without waiting, because a hold clears the approval and the owner's approvals, the ones the owner confirmed in a batch and other runs' approvals are the owner's to take back) and `approve_goal` (see [Model approvals](AUTOPILOT-APPROVALS.md#model-approvals)).

`--client-config` keeps `--autopilot` in the snippet. Without `--autopilot` the server behaves as described in [AI-ASSISTANTS.md](AI-ASSISTANTS.md#goal-driven-mcp---goals-project): there is no `approve_goal`, and agents cannot approve.
