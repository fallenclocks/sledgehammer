# Autopilot runs

`sledgehammer-autopilot` drives one Autopilot run over a private project. It reads the owner's mission file, checks the PC and the game install with the game closed, journals every step and every tool call, applies the stop rules, and resumes an interrupted run from its journal. It is a developer tool (`ships = "developer"`), so the release guard keeps it out of player builds.

**Status:** harness core and the model runner, offline only. With backend `none` the deterministic first pass is not built yet and is a journaled no-op. With `claude-code` the lead model's session runs through `claude -p` ([Backends](#backends-and-the-model-runner)); tests use a fake `claude`, and nothing here has run against the real one yet. A run does not launch the game or push anything.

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
| `init` | Writes a commented `autopilot.toml` with backend `claude-code` (a comment says `none` runs without a model) and live consent `never`. Replacing one needs `--force`. |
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
| `[model]` | `backend` (`none`, or `claude-code`; `api` and `local` parse, but `run` refuses them until they are built), `lead`, `screens`, `breadth`, and for `claude-code`: `claude` (the program: a path, or a name found on `PATH`; default `claude`), `session_seconds` (wall-clock limit of one lead session, `28800`) and `max_sessions` (lead sessions one run may start, `40`) |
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
| `mcp.json`, `mcp-empty.json` | The MCP configs of the `claude-code` backend: the lead session's (one server, `sledgehammer`) and the helpers' (no server). Rewritten at each start; they hold local paths and stay in the run folder |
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
| Refusals are respected | The model runner holds the refused goal and starts the next session with the same starting prompt ([Refusals](#refusals)) |

## Backends and the model runner

One interface (`backend::ModelBackend`) serves the lead session and helper calls.

| Backend | Lead session | Helper calls |
| --- | --- | --- |
| `none` | Not run. The deterministic first pass will take its place. | Every call answers `no_answer`. A run spends nothing. |
| `claude-code` | `claude -p`, below | `claude -p --output-format json --json-schema`, below |
| `api`, `local` | Not built yet; `run` says so | Not built yet |

### The lead session's command line

The harness writes `<run>/mcp.json` naming one server, `sledgehammer`, whose command is the `sledgehammer-mcp` next to the autopilot, with `--goals-project <project> --exe <exe> --install <root> --tools-dir <folder> [--pack <file>]... [--redact] --autopilot <run>`. It then starts `claude` (the mission's `[model] claude`) with the run folder as its working directory, the prompt on stdin, and these arguments:

```text
claude -p --output-format stream-json --verbose --model <lead>
  --mcp-config <run>/mcp.json --allowedTools mcp__sledgehammer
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
| `--max-budget-usd` | Only when `[settings] model_usd` is above 0: the cap minus what the journal says is spent |

`--bare` is not passed: it would stop the owner's subscription sign-in from working. Helper calls use `claude -p --output-format json --model <helper> --json-schema <schema> --mcp-config <run>/mcp-empty.json` plus the same five lock-down flags (`--tools ""`, `--strict-mcp-config`, `--permission-mode dontAsk`, `--setting-sources project,local`, `--no-session-persistence`), so a helper has no tools at all.

### The prompt

`prompt::STARTING_PROMPT` is a short placeholder (the lead-model setup work replaces it). After it comes "Where things stand", built from the journal and the goal catalogue and never from the model's memory: the session number, spend and cap, stop counters, goal counts by state, each held goal with its reason, the open and approved goals, and the last journal steps. A session that starts after a crash, a pause or a refusal starts from this summary. With `redact = true`, absolute paths and the user's name are replaced in it.

### How a session ends

Each session is journaled `started` (stage `S4`, step `lead_session`) and ends with one line that carries its `total_cost_usd` as `cost_usd`, so the spending cap sees it.

| The session | The run |
| --- | --- |
| Ends with a successful result | The step is `done`; the run goes on to finish |
| Hits a usage or rate limit | The session is journaled `refused` with a `usage limit:` note, the run **pauses**, and `run` resumes it with a new session. A pause is not a miss and not a crash |
| Hits `--max-budget-usd` | Journaled `refused`; the cap rule **stops** the run |
| Refuses | See [Refusals](#refusals) |
| Crashes: no `result` line, unreadable output, an error result, or `claude` cannot start | Journaled `failed` plus a crash line; the stop rules stop the run at the second crash (the stop reason says "the game crashed" because the rule is shared) |
| Runs past `session_seconds` | The child is killed and it counts as a crash |

A run starts at most `max_sessions` lead sessions, counted from the journal across resumes, so a loop cannot run forever.

### Spend and caps

The owner's cap is optional. Every session's `total_cost_usd` is on its journal line, helper calls journal theirs, and `status` and `report` show the sum. With a cap, each session gets `--max-budget-usd` for what is left, and the harness checks the cap between sessions. On a subscription the plan's own limits apply instead; the cost shown is then the list-price equivalent that `claude` reports.

### Refusals

A refusal is a stop reason `refusal` on an assistant message or on the result line. The harness:

1. journals the session `refused` (with its cost);
2. holds the goal of the model's last journaled tool call in that session, through the same catalogue path `hold_goal` uses, with a reason that says the model refused and the request was not reworded or retried, and journals that as `refusal_hold` (`refused`, with the goal);
3. starts a new session with the same starting prompt. The summary now lists the held goal; nothing is reworded to get around the refusal.

A refusal with no goal in progress, or a goal that cannot be held, stops the run. A refusing helper answers `refused` and is never asked again.

### Helper calls

`helper::HelperCall` (`sledgehammer.helper-call/1`) and `HelperAnswer` (`sledgehammer.helper-answer/1`) carry a narrow job to a cheaper model. The answer must match a JSON schema shipped in the crate before anything uses it; `helper::validate` checks the small subset of JSON Schema the schemas use (`type`, `enum`, `const`, `properties`, `required`, `additionalProperties`, `items`, length, count and range limits) and refuses a schema that uses anything else.

| Outcome | When |
| --- | --- |
| `answer` | The model's `structured_output` (or JSON `result`) matches the schema |
| `no_answer` | An unparsable answer, a schema mismatch, a failed process, a timeout, or the `none` backend. Journaled `failed` |
| `refused` | The stop reason is `refusal`. Journaled `refused`; never retried with new wording |

Each call is journaled (step `helper_call`, the helper's name as the tool) with its cost. With `redact = true`, absolute paths and the user's name are replaced in the input before it leaves. The one schema so far is `schemas/read_screen.v1.json` (state, confidence, values with units, hazards); no helper is wired into a tool yet.

## MCP autopilot mode

`sledgehammer-mcp --goals-project <project> --autopilot <run folder>` serves a run's model session. The server:

- refuses to start without the run's `mission.toml` and `recon.json`, for another project's run, or for a stopped or finished run;
- forces `--redact` when the mission sets `redact = true`, and opens no live session unless the live verdict allows one;
- journals every `tools/call` as `started`, then checks the flags and stop rules and returns an error that tells the model to end its session when one holds (`autopilot_status` still answers), applies the fence, runs the tool, and journals `done`, `failed` or `refused`;
- adds `autopilot_status` (run ID, stage, spend and cap, stop counters, the fence) and `hold_goal` (holds a goal with a reason, as `goals hold` does).

`--client-config` keeps `--autopilot` in the snippet. Without `--autopilot` the server behaves as described in [AI-ASSISTANTS.md](AI-ASSISTANTS.md#goal-driven-mcp---goals-project).
