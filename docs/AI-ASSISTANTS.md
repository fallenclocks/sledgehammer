# Optional assistants over stdio

New to Sledgehammer? Read [Start here](START-HERE.md) first.

## Start with a game folder

Use this mode when the AI you already have should investigate a Windows x64 single-player game. Close the game first. Run the following from a writable directory outside the installation. In a portable workbench, set `$mcp` to `'.\sledgehammer-mcp.exe'`.

```powershell
cargo build --release --locked -p sledgehammer-mcp
$mcp = '.\target\release\sledgehammer-mcp.exe'
& $mcp --game-dir 'D:\Games\Example' --client-config generic
# Optional local dev context (exposes strings, RTTI names, registry names, decompile_target, plan_live_check, export_preview):
& $mcp --game-dir 'D:\Games\Example' --local-context --client-config generic
```

`generic` prints a JSON object with `command` and `args` for a stdio host. Choose `codex` for a TOML table, `gemini` for a Gemini CLI `mcpServers` entry, or `claude` or `antigravity` for the corresponding JSON entry. Those entries use the name `sledgehammer_game`. The command prints a local configuration without starting discovery or editing client settings. Keep its absolute paths private. Omit `--client-config` when launching the server itself.

For Gemini CLI, print the local entry with `& $mcp --game-dir 'D:\Games\Example' --client-config gemini`. Add the generated server entry to the client's existing `mcpServers` map. Keep other entries intact. Folder discovery requires no recordings or additional model account.

Try this prompt once connected.

> Use Sledgehammer on this closed game. How does it save progress? Stay offline. Check whether a competing explanation like settings writes fits the evidence. Report what you verified, what remains uncertain and the next test.

The server advertises its tools immediately. The first `game_start({})` begins the offline pass.

- For `preparing`, wait `retry_after_ms` (one second if absent) and call again with an empty object. Use the top-level `status` to decide when to stop polling. The offline phase can finish while the server is opening the indexed project. Show the phase only once per `progress.run` and `progress.seq` pair. A new `updated` heartbeat can arrive with the same `progress_at` and counts. If `attached` is true, the installation already has an offline worker. Keep following it. Send only the redacted progress fields to chat.
- For `needs_exe`, use the returned `next_offset` to page through choices, for example `game_start({"candidate_offset":12})`. A page request never starts indexing. Choose a listed path with `game_start({"exe":"Example.exe"})`. The choice stays fixed for this connection, including across pauses and retries. Reconnect to switch executables.
- For `ready`, follow `next_goals` and call `game_start({})` again to refresh after changes. Respect pauses and stops. Leave final decisions to the owner.

An example request is “Start an offline investigation of this folder. Read the available file lists and pick the next open goal. Tell me when the phase changes and which questions still need a recording.” The folder pass launches no game. A file count, a model suggestion and a verified role have different meanings. See the [evidence and rehearsal guide](DISCOVERY-REHEARSAL.md).

For “here is the install, build the FableExt library”, use the [offline preparation command](LIBRARY.md#prepare-a-private-fableext-library) with `--json`. Report coverage by requested role, the remaining requirements, the separate consumer checks and one next observation when useful. A folder scan can finish with an empty result. Only a `private` result has a current table, and it carries no release authority. A later recording or live test requires separate authorization.

After `ready`, use the following example calls one at a time. Substitute a listed native module and an RVA from its search results.

```text
game_focus({"question":"How does this game save progress?"})
game_inventory({"offset":0,"limit":10})
game_module({"module_id":"m01","query":"file_io","limit":5})
game_module({"module_id":"m01","rva":4656})
```

`game_focus` accepts one line of 1–512 UTF-8 bytes or a goal ID in `question`. It focuses or adds a private goal. Use its `goal_id`, kind, clues and rivals. For `inspect`, follow any `structural_search` and compare callers and writes. For a held or blocked goal, abstain. Otherwise, check `companion_outcome`, `companion_tied` and `companion_next_step` separately. An EXE `abstain` can coexist with an inspectable DLL. Both `game_focus` and CLI `game --question` return `companion_clues` separately from the primary clues. Each companion clue identifies a `module_id`, `module_sha256` and integer `rva`. Use its `inspect.tool` and `inspect.args` for `game_module`. Preserve ties and explain missing evidence.

EXE and DLL inspections expose `structural_context.file_categories`, `file_directions` and `shared_globals`. These show structural relationships only. Keep DLL addresses paired with their module IDs. Never submit them as EXE candidates.

For an EXE lead, use `goal_brief`, `anchor_search` and `function_inspect` (plus `decompile_target`, `plan_live_check` and `export_preview` when started with `--local-context`). Cite the observations and a specific rival or falsification test in `propose_candidate`. Run `verify_candidates` and `judge_goal` and follow any applicable `run_replication` suggestion. A unique match locates code. It cannot tell you whether a write saved progress. Report the uncertainty and suggest a controlled comparison of saves against settings changes. Leave unsupported or conflicting results for individual review.

By default this mode stays redacted: it masks game strings, RTTI names and registry names in evidence, and omits `decompile_target`, `plan_live_check` and `export_preview`. Pass `--local-context` explicitly when you want your local AI client to see strings, RTTI class names, registry names (on both the main EXE and indexed native companions via `game_module`), cached Ghidra P-Code receipts (`decompile_target` / `run_replication` `ghidra_pcode`, using your installed managed toolchain with caller `tools_dir` overrides disallowed), `plan_live_check`, `export_preview`, and `live_handoff` eligibility in `game_start`. Even with `--local-context`, raw EXE bytes, disassembly, decompiler C output and benchmark answer keys stay excluded, opaque/protected code stays fenced, and launch, live control, approval, export and framework sync remain unavailable in folder mode. Relative choice filenames, IDs (including older custom slugs), validated agent and tool names, approved import names, addresses, digests and structural observations are visible to your client, which may share results with its provider. Keep absolute paths, notes, game names, code and raw traces private. [The folder workflow](AUTOPILOT.md#start-with-a-game-folder) also works through the CLI.

## Open a read-only project

Build the developer binary with `cargo build -p sledgehammer-mcp`. No assistant is required for discovery. The following PowerShell example assumes an existing private, offline project.

```powershell
$mcp = ".\target\debug\sledgehammer-mcp.exe"
$project = "C:\Private Research\Synthetic Project"
& $mcp --assistant-project $project --describe
& $mcp --assistant-project $project --client-config codex
& $mcp --assistant-project $project --client-config claude
& $mcp --assistant-project $project --client-config antigravity
```

Review the description and **choose one client**. The commands only print snippets. They contain local paths and a snapshot pin, so keep them private. All snippets name the server `sledgehammer_research`. Follow the [Codex MCP guide](https://developers.openai.com/codex/mcp/) or [Claude Code MCP guide](https://code.claude.com/docs/en/mcp). Merge the Codex TOML table into your trusted local Codex configuration or the Claude Code JSON server entry into a private MCP configuration loaded with `claude --mcp-config <file>`. For [Antigravity](https://antigravity.google/docs/cli/mcp/), merge the JSON entry under `mcpServers.sledgehammer_research` into the workspace file `.agents/mcp_config.json` or the global file `~/.gemini/config/mcp_config.json`. Keep only `command` and `args` in this entry. Reload with `/mcp`. Keep snippets out of version control. Confirm the executable and project paths before enabling it. Remove the entry or stop loading the file to disconnect.

The client launches the executable directly with separate arguments. For a manual stdio session use `& $mcp --assistant-project $project --pin <digest>` with the pin from the description. The server refuses to serve without `--pin`. Without one only `--describe` and `--client-config` run, so stale evidence cannot look current. All generated configurations require the same snapshot on reconnect. Every tool call checks inputs again. After a project revision, import or published report changes, inspect a fresh description and replace the old snippet deliberately. A corrupt imported report must be repaired or republished locally.

Every published report, including disk-only reports, is pinned by its checked snapshot marker and manifest. Publishing a replacement invalidates the old pin even on the same disk revision. A disk-only publication ignores leftover recording files and exposes inventory only. A recording-backed publication requires its matching verified import. A bare disk project works before its first report if it has no saved import.

A canceled refresh on the same revision restores the prior import before releasing the writer lock. Retry the same connection after the writer finishes. A changed revision, forced exit, OS crash or failed restore can require a fresh local publication and new connection.

## Desktop activity

Open **Assistant setup**, enable **Show tool activity in Desktop** and choose **Run local check**. Desktop starts the local MCP helper, requests evidence from the open project and closes the session. This needs no external client or provider. A passing check confirms only that local exchange.

**Preview configuration** prints a snippet without opening a monitored session. Existing clients keep their previous behavior until you regenerate and apply the snippet and restart the client or reload with `/mcp` in Antigravity. Ask the client to explain project evidence to see a call. A client may share evidence with its provider. Treat Codex, Claude, Antigravity and LocalCheck as unverified launcher labels.

From the bundle folder, replace `DIR` with the private project directory. These commands leave client settings unchanged.

```powershell
.\sledgehammer-desktop.exe --smoke --project DIR --assistant codex
.\sledgehammer-desktop.exe --smoke --project DIR --assistant codex --desktop-activity
.\sledgehammer-desktop.exe --smoke --project DIR --assistant local-check --desktop-activity
.\sledgehammer-desktop.exe --smoke --project DIR --activity
.\sledgehammer-mcp.exe --assistant-project DIR --pin PIN --desktop-activity codex --client-config codex
```

Use the pin from `--describe` for `PIN`. The activity query returns `{"sessions":[]}` when nothing recent matches the project folder, build, revision and current report. The assistant tracks only `explain_evidence` and `next_experiment`. The separate `--research-only --desktop-activity codex --project DIR` mode groups calls under `Research`. Either client mode accepts `claude` or `antigravity` in place of `codex`. Live and game modes have no activity feed.

Snapshots contain session identifiers, tool categories, timing and outcomes. They omit prompts, arguments, result contents and paths. Keep this state private and exclude it from backups. Windows uses `%LOCALAPPDATA%\Sledgehammer\Activity`. Other systems use `$XDG_STATE_HOME/Sledgehammer/Activity` or `~/.local/state/Sledgehammer/Activity`.

Desktop groups empty idle sessions by client and shows running calls first. The helper reserves two slots for local checks alongside 24 ordinary slots. If all ordinary slots are busy, the helper retries on a later recognized request. Each session has up to eight recent completions and a heartbeat every four seconds. Desktop marks sessions closed after more than 15 seconds without an update and ignores entries older than 60 seconds. Files may remain on disk until a slot is reused.

## Check the connection

Compare MCP `initialize.result.serverInfo` with `--describe`. Check version, sourceRevision (Git HEAD at build time, or unknown outside Git), mode `assistant-read-only`, schemaDigest (SHA-256 of the compact tools array), allowedTools, build, revision, import_sha256 and pin. Git HEAD does not attest to uncommitted changes. Verify `tools/list` contains only these two tools, each accepting `{}` for the first page.

- `explain_evidence` returns inventory counts and, when available, up to 16 unnamed sampled locations per page from a published investigation. Cite the pin, build-relative subject and fact ID together. A disk-only project has an inventory citation and no imported comparison.
- `next_experiment` adds a competing explanation, controls, predictions and a result that would weaken the hypothesis. A rival location appears only when the published comparison explicitly paired those subjects.

Both tools accept `{"limit":4}` for a smaller page, `{"cursor":"<next>"}` for the next page or `{"subject":"<exact subject from a result>"}` for a single location. The experiment targets the first subject returned. The pin stays the same across pages. Rejected predictions are contrary evidence. Missing comparisons or incomplete coverage are inconclusive. Only newly published investigations have typed counters and paired train/test details. Unknown counts remain null. Positive and control hits are counts of labeled trials and can share a recording. Manual and independent marker label totals are separate.

Try asking “Which citations support the first candidate, which come from the same recording, and what evidence is missing?” Then ask “What held-out result would contradict the state-change hypothesis?” The server groups cues by source type. It cannot establish independence between individual recordings or observations. Treat repeated hits from one session as correlated and keep failed comparisons visible.

## Sharing boundary

This process uses local files and stdio. It has no provider login, network client, shell tool, approval, publication, live control or write tool. The answers contain digests, locations, aggregate counts, evidence categories and fixed guidance. They omit paths, raw strings, private notes, binaries and recordings. Even derived facts may be sensitive. Your chosen client may send them to its provider or retain conversation history. Review client permissions, other connected tools and workspace access separately. Never give a client access to private files solely to use these tools.

Keep the separate `--research-only` interface and the developer executable-image mode out of this configuration. Their data and tool permissions differ. Each reports its own initial tool list during initialization. Developer tools may change during a session, so refresh the list on a change notification.

## Goal-driven MCP (`--goals-project`)

For goal-driven discovery against a private project and its `<project>/goals.json` catalog, use `--goals-project`:

```powershell
$mcp = ".\target\release\sledgehammer-mcp.exe"
$project = ".\.sledgehammer-local\my-game\project"
$exe = "C:\Games\MyGame\MyGame.exe"
& $mcp --goals-project $project --exe $exe --describe
& $mcp --goals-project $project --exe $exe --client-config claude
& $mcp --goals-project $project --exe $exe --redact --client-config codex
```

`--goals-project` runs in two modes:

- **Offline Discovery Mode (default):** Exposes 11 narrow, hypothesis-driven tools (`goals_list`, `goal_brief`, `anchor_search`, `function_inspect`, `struct_slice`, [`member_users`](CLASSES.md), `decompile_target`, `propose_candidate`, `verify_candidates`, `plan_live_check`, `export_preview`). Proposals require both cited offline evidence (`static_anchor`, `ghidra_pcode`, `ai_proposal`, `engine_pack_disk`) and a non-trivial `counterevidence` check (naming a rival candidate ruled out or a falsification test) and only move goals to `Lead` (or `Held` on conflict); only explicit maintainer approval can mark a goal `Approved`.
- **Live Guided Session Mode (`--live`):** Explicit opt-in that adds safe runtime tools (`live_status`, `live_pack_run`, `live_registries`, `live_scan`, `live_candidates`, `live_watch`, `live_hits`, `live_promote_watchpoint`, plus `session_*` when `--directions` is attached). Automatically refused whenever an attached engine pack declares `refuse_discovery_probes` (or does not list the recognized title), leaving all 11 offline tools available. Promoting a hardware watchpoint records `Observed Live` evidence on the matching goal and automatically runs static `struct_slice` fan-out to surface sibling struct fields. A function goal takes only a hit in the function it names; a hit in another function is refused, with the function to propose instead.

For a goal-bound trace, only the local owner can [review fresh recordings and labels](DIFFERENTIAL.md#owner-review-for-a-goal). An assistant must never attest. A comparison without matching review leaves the goal and replication log unchanged.

**Who checked what:** Evidence and replication attempts carry `attested_by`. What a client logs with `propose_candidate` and `record_replication` is recorded as its own claim, `agent:<client>` (from `initialize` `clientInfo.name`, `agent:mcp` otherwise). The `goals` CLI records `person:cli` unless `--by` names someone else. `judge_goal` counts only roads that tool code checked (`tool:<name>@<version>`: `decompile_target`, `verify_candidates`, `run_replication`, `trace_confirm`, `live_promote_watchpoint` and their CLI twins) and lists claims apart as asserted roads. `run_replication` runs a struct slice, an orthogonal-signature check, a rival elimination or P-Code itself and records the outcome as a tool check; you pick the strategy, never the result. Labels starting with `tool:`, `auto:` or `model:` are refused from a client, and so is an `attested_by` or `recorded_by` argument that names anyone but the caller. `request_approval` signs its request `mcp` and refuses a `requested_by`, `attested_by` or `recorded_by` argument that says otherwise. `propose_candidate` refuses an `rva` or `fn_rva` that is not an address, and evidence whose `id`, `source_ref` or `summary` is longer than 64, 160 or 600 characters. A proposal adds evidence and never replaces it: an evidence `id` the caller names that is already on the goal is refused (unless the item is exactly the one already there, as when a cut call runs again), and no caller's item replaces one that tool code checked or a contradiction. A road counts only for the candidate it checked: `decompile_target` with `goal_id` attaches its receipt and logs a P-Code attempt naming the decompiled function only when that function is the goal's candidate or holds its field-offset candidate; an attempt logged before the goal had a candidate counts for none; and a field goal's roads count for the pair (offset, `fn_rva`) they were checked on. Older replication logs load unchanged: a P-Code attempt that names no decompiled function no longer counts (the P-Code evidence item the same decompile attached still counts for the function it names), and a field-goal attempt that names no function counts only while the candidate names none.

**Context & privacy contract:** Local RTTI class names, referenced strings, and registry names are enabled by default for local dev sessions with an explicit notice in `initialize.result.serverInfo.privacy_notice`. Pass `--redact` to mask game strings, RTTI names, registry entries, counterevidence text, and field labels (counts, RVAs, and citations only). Raw executable bytes, disassembly dumps, decompiler C output, and benchmark answer keys (`*_addresses.json`, `oracle.json`) are always excluded regardless of `--redact`.

### Bundled Agent Skill & Zero-Config CLI Workflow (1-Prompt Offline Autopilot)

Coding agents with terminal access can [start with a game folder](#start-with-a-game-folder) through `sledgehammer-discover game` and continue through `sledgehammer-discover goals` without MCP configuration. The bundled skill (`skills/sledgehammer/SKILL.md`, `reference.md` and `examples.md`) explains both entry points. The following example installs the skill and demonstrates the existing-project workflow.

```powershell
$tool = ".\target\release\sledgehammer-discover.exe"
$project = ".\.sledgehammer-local\my-game\project"
$exe = "C:\Games\MyGame\MyGame.exe"

# Install the bundled Agent Skill (targets: agents, claude, codex, antigravity; add --global or --dir)
& $tool skill install --target agents
& $tool skill status --target agents

# Generate a ready-to-paste prompt for Claude Code, Codex, or Antigravity (add --redact if desired)
& $tool goals agent-prompt --project $project --exe $exe

# Individual offline commands backed by the same shared core as --goals-project MCP
& $tool goals list --project $project --ready-only
& $tool goals depend --project $project --goal player.health --depends-on engine.world
& $tool goals brief --project $project --goal core.frame_tick --json
& $tool goals search --project $project --query Present --json
& $tool goals inspect --project $project --exe $exe --rva 0x10100 --json
& $tool goals struct-slice --project $project --exe $exe --rva 0x10200 --base-reg 1 --json
& $tool goals decompile --project $project --exe $exe --rva 0x10100 --goal core.frame_tick --json
& $tool goals propose --project $project --goal core.frame_tick --rva 0x10100 --exe $exe --auto-sig --source-ref fn:0x00010100 --summary "Unique render caller" --counterevidence "Checked sibling 0x10240; it only runs during loading screens." --json
& $tool goals verify --project $project --exe $exe --goal core.frame_tick --json
& $tool goals plan --project $project --goal rpg.health_damage --json
& $tool goals export-preview --project $project --json

# After maintainer approval (`goals approve`), run two-stage linked framework sync (`package-sync-v1`):
& $tool goals sync-preview --project $project --exe $exe --framework "C:\Dev\fable-ext" --checker "C:\Dev\fable-ext\target\release\fablex.exe" --json
& $tool goals sync-apply --project $project --preview "$project\sync-stage\<run>\preview.json" --json
```

> **Windows PowerShell tip:** Never write JSON files using Windows PowerShell 5.1 `Set-Content -Encoding UTF8` (which prepends a UTF-8 BOM that Sledgehammer rejects). Prefer `--exe $exe --auto-sig` over inline JSON signatures, and use `[System.IO.File]::WriteAllText($path, $text, [System.Text.UTF8Encoding]::new($false))` if writing JSON from PowerShell.

Use `--goals-project` MCP when you want **Live Guided Sessions** (`--live` watchpoints, narrowed scans, inline screenshots), a hard non-shell sandbox for `--redact`, or Desktop's live tool activity monitor.

### Autopilot runs (`--autopilot`)

`--goals-project <project> --autopilot <run folder>` serves the model session of an Autopilot run (`sledgehammer-autopilot`). The server reads the run's mission and recon report, journals every tool call, refuses calls once the owner pauses or stops the run, applies the fence, and adds `autopilot_status`, `hold_goal` and `approve_goal`. `approve_goal` is the only way a model approves a goal: the server signs the approval as the run's lead model under the run's policy, and contract-tier approvals wait for the owner's batch until the game has enough clean runs. Outside an Autopilot run agents cannot approve. The commands, the mission file, the run folder, the fence and the approval policy are in `docs/AUTOPILOT.md` in the repository.

When the run's live verdict allows live play and the mission's consent is not `never`, the harness adds `--live --free-play` and the run directions, and the server offers three more tools. `live_session_start` (`kind`: `trace`, `watch`, `harvest` or `attach`; `reason`) asks the owner first when consent requires it, runs the preflight, backs up the saves, starts the game through the self-test (or attaches to the owner's running copy) and waits for its live link; it blocks until then, so keep any `MCP_TOOL_TIMEOUT` above the mission's `ask_wait_seconds` plus `boot_seconds`. `live_session_status` says whether a session is up and how the last one ended. `live_session_end` (`reason`) ends it. Every other live tool refuses until a session started there is up. See "Live sessions" in `docs/AUTOPILOT.md`.

The live link is the recorder's named pipe `\\.\pipe\sledgehammer-live` (or the name `--live-pipe` gives), one request per connection. On other systems the server takes that name as a path in its working folder: it connects to a Unix socket there (the end-to-end tests serve their simulated game from one) and opens anything else as a file, so with nothing there every live call says no game is there.

With a live session and run directions an Autopilot run also offers `read_screen`: two pictures of the game, at least 750 ms apart, each read by the mission's screens model, which must agree on a state of the directions before `session_act` or `live_play` sends anything; `session_confirm` then takes only the state they agreed on. A hazard on screen (an online or store prompt, a sign-in, an anti-cheat warning, an error) ends the live session and the run. The pictures go to the screens model unredacted, so with a cloud model they leave the PC. See "Reading the screen" in `docs/AUTOPILOT.md`.

There it also offers the live recipes. `recipe_starter` (`goal`) gives the starter value hunt (`sledgehammer.live-recipe/1`) for a goal the run directions list as a value: read the value on screen, scan memory for it, change it with a listed action, narrow the scan by the change, watch the writes, promote the writing instruction, confirm it in a fresh game process. With `kind` `values` it gives one hunt for several values on screen at once, in the session that is up. It is read-only and sends nothing to the game. In an Autopilot run `plan_live_check` gives the same recipe for such a goal, under `recipe`. `run_recipe` (`recipe`) runs a recipe, the starter or the model's own changed one, in the live session that is up. Each of its calls goes through the same fence, gates and journal as the model's own calls, and it blocks until the recipe ends. Its answer is the step log, the promoted instruction, the confirmations and the name of a private result file; it never holds memory contents or addresses. See "Live recipes" in `docs/AUTOPILOT.md`.

`harvest_registries` (`reason`) takes a live harvest of the build's registries for a build whose names are built when the game starts (recon's `thin_catalog` share is low). It starts its own live session of kind `harvest` (the owner's consent as the mission asks; refused when a live session is up), waits for the harvest to finish, checks each harvest file against this EXE's SHA-256, merges them with the project's earlier harvests of the build, keeps the result private in the run folder and loads it, so `anchor_search` and `function_inspect` see the names. It answers counts only. It is refused, with the protected-code rule, for a build with any opaque (packed or encrypted) code section, because there a live harvest would be the restored code; that refusal is final. `recipe_starter` with `kind` `harvest` gives the one-step recipe that `run_recipe` runs with no session up. See "Harvest" in `docs/AUTOPILOT.md`.

`plan_next` and `follow_plan` take the recipes from the run's own plan. `plan_next` is read-only: for each phase it says where every goal stands and why, and gives the recipe that comes next. `follow_plan` (`max_recipes`) runs those recipes one after another in the live session that is up, until nothing is ready or something needs a decision. See "Following the plan" in `docs/AUTOPILOT.md`.

A recipe's `mutate` step is the mutation check: it writes a test value to an address the session's scan found, waits for the screen to show it, and always restores the original (see "Mutation check" in [the hunts guide](AUTOPILOT-HUNTS.md#mutation-check)). There is no tool that reads or writes game memory for the model: `live_write` is not offered in an Autopilot run, and the step opens it for its own single call.

With `[settings] input_pause = true` the live link also gets the user-input guard (`{"cmd":"input_guard","on":true}`, sent by the session driver): keyboard or mouse input that the recorder did not send latches it, and the next live call (or `live_session_status`) is refused with a text saying the owner touched the controls. The session is then ended (`foreign_input`), the trial in progress is void, and the run is paused; end your session and the owner resumes it. The guard sees neither key names nor positions, and a gamepad is not covered. See "The user-input guard" in `docs/AUTOPILOT.md`.



