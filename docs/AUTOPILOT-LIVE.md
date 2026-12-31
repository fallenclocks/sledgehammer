# Live sessions of Autopilot

How a run starts a game with your consent, backs up its saves and reads its screen. What it does in the game is in [Hunts](AUTOPILOT-HUNTS.md). To get a run going, read [Autopilot](AUTOPILOT.md).

In the examples `$ap` is `.\target\release\sledgehammer-autopilot.exe`.

## Live sessions

**Status:** built and tested on Linux with a fake launcher program, a fake clock, a fake process list and a simulated live link. No game has been launched this way yet; see [what only the owner's PC shows](AUTOPILOT-TESTS.md#live-sessions-what-is-tested).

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

`<run>/live/session-<n>.json` (`sledgehammer.autopilot-live-session/1`) is written once the backup is done and again at the launch, when the link answers and at the end: `n`, `kind`, `consent` (`basis`, `request_id`, `answer`, `by`), `preflight` (every finding), `backup` (`id` or null, and why), `launcher` (`kind` `selftest`, `program` or `attach`, and its `command` with absolute paths masked), `selftest_out` (the launcher's output folder relative to the run folder, where the recorder writes its pictures; null on attach), `launch_conditions`, `started_ms`, `link_up_ms`, `ended_ms`, `end_reason` (`ended`, `end_unconfirmed` (check whether the game is still open because its recorder did not acknowledge shutdown), `time_limit`, `crash`, `boot_timeout`, `wrong_build`, `launch_failed`, `harvest_finished`, `interrupted`, `server_closed`, `hazard` (`read_screen` saw a hazard on screen), `foreign_input` or `input_guard_unavailable`: see [the user-input guard](#the-user-input-guard); `restore_failed`: a [mutation check](AUTOPILOT-HUNTS.md#mutation-check) could not put its value back), `crashed`, and `reason` (masked), `end_note`, `exit_code` and `game_pid`. The newest record is the current session. A start refused before the backup writes no record; its refusal is in the journal.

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

The server reaches the game over the recorder's live link, the named pipe `\\.\pipe\sledgehammer-live` (or the name `--live-pipe` gives), one request per connection. On other systems the same name is a path in the server's working folder: when it is a Unix socket the server connects to it, else it opens it as a file, and with nothing there every call says no game is there. The end-to-end live test uses the socket to put its simulated game in another process ([End-to-end tests](AUTOPILOT-TESTS.md#end-to-end-tests)).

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

## Reading the screen

**Status:** built and tested on generated pictures with a fake `claude` and a simulated game; no real screens model has read a real game's screen yet ([on the owner's PC](AUTOPILOT-TESTS.md#checking-the-screens-model-on-the-owners-pc)). Nothing here launches a game.

**Pictures to the screens helper.** A helper call (`sledgehammer.helper-call/1`) may carry up to four JPEG pictures as base64 in `images`. The field is left out when empty, so older calls read and write as before. The `claude-code` backend sends a call with pictures as

`claude -p --input-format stream-json --output-format stream-json --verbose --model <screens> --json-schema <schema> --mcp-config <run>/mcp-empty.json`

plus the same five lock-down flags, writes one user message line to stdin and closes it:

```json
{"type":"user","message":{"role":"user","content":[{"type":"text","text":"<prompt and input>"},{"type":"image","source":{"type":"base64","media_type":"image/jpeg","data":"<picture>"}}]},"parent_tool_use_id":null}
```

It reads the last `result` line as for other helpers: `structured_output` (else JSON in `result`), `total_cost_usd`, and a `refusal` stop reason as `refused`. A call without pictures keeps the [usual command line](AUTOPILOT-REFERENCE.md#the-lead-sessions-command-line). Sources: Claude Code 2.1.353 `claude --help` (`--input-format`: "text" (default), or "stream-json" (realtime streaming input), only with `--print`; `claude` also wants `--verbose` with `--output-format stream-json` in print mode), and the Agent SDK's types in `@anthropic-ai/claude-agent-sdk` 0.3.353 `sdk.d.ts`: `SDKUserMessage` is `{ type: 'user', message: MessageParam, parent_tool_use_id }`, where `message` is a Messages API user message whose content is "a string or an array of content blocks (text, image, document, tool_result, ...)", and the result message carries `structured_output`. The `helper_call` journal line digests each picture (SHA-256) with the input; the journal never holds a picture.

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
