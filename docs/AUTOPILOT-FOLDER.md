# The folder pass in detail

What `sledgehammer-discover game` does with an install folder, its options and the files it writes. For the short way through, read [Autopilot](AUTOPILOT.md#start-with-a-game-folder).

## Run it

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
2. **Prepare private work.** Sledgehammer uses a separate folder per installation, executable and build under `.sledgehammer-local/games` in the working directory. Use `--workspace 'D:\Private\Sledgehammer'` to choose another base. Keep the base outside the game. Use the same base on later calls. A changed executable gets a fresh project and keeps the old one intact. Approvals of the old project [carry over](AUTOPILOT-APPROVALS.md#approvals-across-game-updates) where two kinds of evidence agree.
3. **Run the offline pass.** The harness checks built-in engine packs, restrictions and code readability, indexes the selected EXE and seeds `jackpot` and `core_framework`. These nine starting questions cover engine registries, the frame loop, assets, saves, menus, the local player and camera. There is no guarantee the game exposes all of them on disk. An engine match can be absent or uncertain. A suggested anchor is a place to investigate.
4. **Continue with the caller.** On `ready` the CLI returns `local.project`, `local.exe`, `local.run`, a Markdown report at `local.report`, `local.goals_mcp_argv` (to attach `sledgehammer-mcp --goals-project` directly to the indexed project), and `local.live_handoff` (live-session eligibility against single-player and built-in pack gates, plus `live_mcp_argv`, `autopilot_init_argv`, and a `recorder_hint` when eligible). By default folder mode stays redacted (`next_argv` passes `--redact`); pass `--local-context` explicitly on your local PC to propagate `--local-context` into `mcp_argv`, omit `--redact` from `next_argv` / `goals_mcp_argv` / `live_mcp_argv`, and enable strings/RTTI/registries plus `decompile_target`, `plan_live_check`, and `export_preview` in folder MCP mode. Pass each array as separate arguments to the trusted local tools. The CLI omits a command if the companion program is missing or linked and explains why in `local.handoff_diagnostics`. Keep the result private. The server's `game_start` supplies the shared summary without the CLI's local paths.

Omit `--question` to explore the starting goals. Desktop keeps the installation root when you choose a nested executable. The ready response includes the following.

- `installation_digest` identifies the EXE and selected sidecars. It does not cover the entire installation. After a patch or stale-session refusal, reconnect, run discovery again and compare the new inventory. Never copy an old approval or address forward by hand. The offline pass carries the ones it can [prove twice](AUTOPILOT-APPROVALS.md#approvals-across-game-updates).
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
