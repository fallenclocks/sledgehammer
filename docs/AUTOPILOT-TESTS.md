# How Autopilot is tested

*For people who work on Sledgehammer.* To use Autopilot, read [its guide](AUTOPILOT.md).

What the automatic tests cover, and the checks that only a real game on the owner's PC can make. The feature itself is described in [Autopilot](AUTOPILOT.md) and the pages it lists.

In the examples `$ap` is `.\target\release\sledgehammer-autopilot.exe`.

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

## Compare the first pass with the offline gate (Cyberpunk 2077)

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

## Live sessions: what is tested

`cargo test -p sledgehammer-autopilot --test integration live` and `cargo test -p sledgehammer-mcp --test integration live_session::` run on Linux with a fake launcher program (`tests/fixtures/fake_launcher.rs`), a fake clock, a fake process list and a simulated live link. They cover consent `never`; `ask` with yes, no, no answer, and stale or foreign answers; `standing` inside and outside the quiet hours, with and without a supervised pass; Forza Horizon 6 and a `refuse_all` pack never starting; the Story Mode condition in the request and the record; an anti-cheat file added after recon; a running copy and attach; backups, restores and the 4 GiB cap; whole sessions with their records and journal lines; crashes before and after the link; the time limit; a harvest; a launcher that ignores `end`; boot timeouts and other builds; one session at a time; a run cut after the launch; the self-test's arguments; the owner's commands; and the MCP tools through the goals server.

Only the owner's PC shows: a real self-test launch (PowerShell, the recorder and its live link), one supervised Red Dead Redemption 2 Story Mode launch with the first `supervised --pass`, Windows process listing (`tasklist`), the Documents folder from the registry, the end of a process tree on Windows (`taskkill /T`), and whether the save folders in the mission template are right.

## Checking the screens model on the owner's PC

What the tests here cannot show: the real screens model reading real menus right. Keep the screenshots outside the repository (the content guard refuses game pictures in it).

1. With the game in windowed or borderless mode, open a menu and take two screenshots of it a second or more apart; save them as JPEG. Take a few menus, and one screen that is in no list (the main menu, a loading screen).
2. Cyberpunk 2077, with the directions this repository ships (states `world`, `map`, `inventory`, `journal`, `hub`, `pause`):

   ```powershell
   & $ap read-screen --mission <cyberpunk mission.toml> --directions run-directions\cyberpunk2077.json --picture <folder>\pause-1.jpg --picture <folder>\pause-2.jpg --yes
   ```

   Each listed menu should come back `agreed: true` with its state. The main menu is not listed there, so it should come back `unknown` with `agreed: false`.
3. Red Dead Redemption 2, Story Mode, with the mission whose framework profile holds the RDR2 run directions (leave `--directions` out): the same for its listed menus. A Red Dead Online menu or prompt should name `online_mode` or `online_prompt` under `hazards`.
4. A wrong state with `agreed: true` is the failure that matters: keep the pictures (outside the repository) and report the state, the confidence and the model.

## Live recipes: what is tested

`cargo test -p sledgehammer-autopilot --lib recipe` covers the format (unknown fields and step kinds, values, limits, order, variables read before use), the starter, routes and `never` actions. `cargo test -p sledgehammer-mcp --test integration recipe::` runs recipes through the goals server in an Autopilot run against the simulated game in `crates/sledgehammer-mcp/tests/common/sim_game.rs`, which later orders reuse. The game is in-process behind the live link and answers with the recorder's reply shapes; the end-to-end live test serves the same game to a separate server process from a Unix socket ([End-to-end tests](#end-to-end-tests)). Its memory is a heap buffer scanned by the recorder's own scanner. It holds the money, decoys with the same number, values that change in other ways, and optionally a display copy written by a second instruction. Each launch of the fake launcher is a new process, with a new pid and new heap addresses but the same instruction RVAs. Its pictures are five vertical bands: the screen's colour, then the value's four digits as greys. The fake `claude` reads them as the screens helper, and the generated EXE has the writers' instructions with `.pdata`, plus a packed section the fence keeps tools out of. The tests cover:

- the starter, `plan_live_check`'s `recipe`, and recipes that never start;
- a full hunt: the session, a `goto` of two moves, the scan narrowed to one address, the watch, the promotion (a FieldInsn locator and its tool-attested evidence), and the confirmation in a second process (the owner's second yes, a new pid and heap, the same RVA, a `LiveWatchpoint` replication attested `tool:`);
- the step log and the result file, and a journal with digests and no addresses or numbers;
- a display copy that makes `promote` ambiguous until the recipe names `insn_rva`;
- a `never` action refused before any input;
- a writer in packed code refused by the fence at the promote step, and a recipe that names it refused whole;
- the screen gate refusing the first move from an unknown boot screen;
- `run_recipe` without a live session.

## A value in Cyberpunk 2077, with the owner watching

Only the owner's PC shows a recipe finding a real value. The Cyberpunk 2077 directions this repository ships list no `values` yet, and none of their actions is listed as changing one; their `never` rules forbid buying, selling, crafting, upgrading and dropping anything in a menu, and spending attribute or perk points. So the owner adds, from what they see in their own game:

1. A `values` entry for the value, for example:

   ```json
   { "id": "player.<value>", "shown": "<where the screen shows it, in the owner's words>", "type": "i32",
     "changes": [{ "action": "<an action of these directions>", "op": "<decreased_by, increased_by, decreased, increased or changed>", "by": <the amount, for a _by op only> }] }
   ```

2. When no listed action changes it, the action that does, with `from`, `to`, `steps` and `settle_ms`. It must be one no `never` rule forbids, or the starter skips it.

Then, with a mission whose consent is `ask`, on a quiet save, with the owner at the PC: import the directions into the project so the value is a goal, and start the run. The lead model calls `recipe_starter` (or `plan_live_check`) for the goal, then `run_recipe`, and the owner answers both consent questions. Check that `promoted.insn_rva` names one instruction, that the confirmation says `matched: true`, and that the goal has the evidence and the replication. If two writers qualify (a display copy, for example), the model names the right one with `insn_rva` and runs the recipe again. Keep the result file private, as the run folder is.

## Following the plan: what is tested

`cargo test -p sledgehammer-autopilot --lib plan_follow` covers the states, the roads, their order, the two tries, a pause, a refusal and a plan for another build. `cargo test -p sledgehammer-mcp --test integration follow_plan::` runs whole plans against the simulated game: a number and two menu goals found with one call, two numbers in one hunt, a goal that cannot be proven, a stop on an unknown screen, a number that only walking changes, and `react`. No real game has run it.

## Action hunt: what is tested

`cargo test -p sledgehammer-autopilot --lib action_hunt` covers the steps' fields and bounds, their order, the starter and how a goal finds its wish. `cargo test -p sledgehammer-mcp --test integration action_hunt::` runs hunts through the goals server in an Autopilot run against the simulated game with `SimOptions::action_trace`. Its directions gain a map screen, `map.open` and `map.close`, an idle trial and the wish `ui.map.open` (negative `idle`, competing `shop.open`). Each action's input runs a function of its own for 300 ms after its marker, the idle trial runs none, two background functions run all the time, and the game writes its trace as the recorder does (100 ms windows with leaf counts, a `script` event at each marker). The tests cover:

- the starter matched by the wish's ID and by the domain, the reasons, `plan_live_check`'s `recipe`, and a hunt for a goal that is no function;
- a full hunt: the trials, the ranking with the map's function on top, the freeze, the owner's second yes, held-out trials in a new process with their own recording and folder, a pending comparison, then simulated owner review and confirmation of support, the goal `observed_live` with tool-attested evidence and a `LiveActionTrace` replication, the files, and a journal with digests and no paths or RVAs;
- a rival that runs the map's function on held-out trials. Only after simulated review and confirmation does rejection record contradictory evidence and a failed replication.
- a rival that runs it in training too: `rank` finds no candidate, and nothing is frozen or recorded on the goal;
- held-out trials never feeding the frozen prediction: recipes that would rank, freeze or run trials after `held_out`, or confirm without held-out trials, are refused before any input; the frozen experiment knows the training recording alone; and a prediction frozen again in the first folder after the held-out copy arrives already knows that recording, so `trace_confirm` refuses to confirm it with that recording;
- one session finding and testing two goals in one game process with one yes, the second goal's trials all shared with the first; a shared function failing its test without stopping the next goal; an existing candidate kept; and recipes that mix the two kinds of test refused;
- the screen gate refusing the first move from an unknown boot screen.

## An action in Red Dead Redemption 2 Story Mode, with the owner watching

Only the owner's PC shows a hunt confirming a real function. Red Dead Redemption 2 goes live in Story Mode only, and only when the fence's live verdict allows it.

1. Take the Story Mode directions the backlot framework keeps (`rdr2-story.json`) and pick one wish whose action opens something from the world: it needs an idle `negative` and at least one `competing` action from the same state (another menu opening). Add the controls the wish lacks, and keep its repeats between 5 and 30.
2. Import the directions into the project, so the wish is a goal. Use a mission with consent `ask` and a `[live]` launcher that starts the game and records a trace (kind `trace`); a session attached to a running game has no output folder. Load a quiet Story Mode save, and stay at the PC.
3. Start the run. The lead model calls `recipe_starter` or `plan_live_check` for the goal, then `run_recipe`. The owner answers two consent questions: one for the session and one for the held-out session.
4. Check the step log: `trials` counted at least 5 of each action, `rank` says `ranked`, `held_out` reached a new process with an output folder of its own, and the recipe reports `pending_owner_review`.
5. Follow the owner review procedure above before inspecting the result. Check the goal and replication with `judge_goal` after confirmation. Keep the run folder private.

## Harvest: what is tested

`cargo test -p sledgehammer-mcp --test integration harvest_run::` runs the tool and the recipe step through the goals server against the simulated game's EXE built without its packed section (`SimOptions::readable_code`) and AP-11's fake launcher, which copies `harvest-*.json` files from its control folder into the session's output folder and exits as the test says. `cargo test -p sledgehammer-autopilot --test integration fence::` covers the fence's rule, and `--lib harvest` the format. The tests cover:

- a harvest merged and loaded: a string the file's catalog lacks is found by `anchor_search` and `function_inspect` afterwards, the answer holds counts only, the merged file is private and a per-build kind, and the journal has its `harvest` lines;
- a second harvest merged with the first, with both names found;
- a build with a packed section refused with the protected-code rule, with nothing launched, started or merged (through the tool and through the recipe step), and a run whose live verdict refuses live play refused;
- a harvest of another EXE refused, a launcher that crashes and a harvest that never finishes as failures that merge nothing, and a live session that is up left alone;
- the starter, the recipe step with no session up, and the report's line per harvest.

## An Unreal Engine 5 harvest, with the owner watching

Only the owner's PC shows a real harvest. Pick a readable Unreal Engine 5 build in single-player (recon's `opaque_ranges` empty and `thin_catalog.share` low) with the self-test bundle and a game profile, then, with consent `ask`:

1. Run the mission, or call `harvest_registries` from a session. Answer the consent question; the game starts, runs about thirty seconds and closes by itself.
2. Check the answer: `harvest_files_merged` is at least 1, and `after` is larger than `before` in `strings`, `classes` or `registries`. `thin_catalog_after.share` should be higher than `thin_catalog_before.share`.
3. Check that `anchor_search` and `function_inspect` now show names (with `redact` off), and that `<run>/harvests/<sha-prefix>.json` exists in the run folder only.
4. Take a second harvest and check that it merges (`earlier_harvests_merged` 1) and that nothing it found before is gone.
5. On a packed build the call must be refused with the protected-code rule and the game must not start.

## Mutation check: what is tested

`cargo test -p sledgehammer-mcp --test integration mutation::` runs the check against the simulated game, which now answers `read`, keeps the user-input guard when the mission asks for it, and can misbehave after the first write (`Trouble`): a screen that ignores writes, an error dialog, a latched guard, the stop flag, no pictures, a failing `read`, refused writes, a game that is gone. In each case the test looks at the money afterwards. Covered: a pass (the test value, then the original, written and read back; the replication attested `tool:` and an `asserted` road in `judge_goal`; no value and no address in the journal; the private record); a named address and test value; an address the session did not find refused before any request to the game; several addresses; and restore after each way out above, with the restore reaching the game before the session's `end`. A refused restore stops the run (`restore_failed`, a hazard line, the session record's end reason, the next call refused) and leaves the test value, as it says. `cargo test -p sledgehammer-autopilot --lib recipe` covers the step's format; `cargo test -p sledgehammer-recorder --test integration protocol::` the request.

## The mutation check on the owner's PC

Only a real game shows that the recorder's `read` and `write` agree with what the screen draws. With a mission whose consent is `ask`, `save_backup` on and a quiet save, run a value hunt that narrows to one address (`until_at_most: 1`) and add `{ "do": "mutate" }` after it. Check that the money on screen moved by seven and came back, that the replication is in the goal's roads, and that `saves list` shows the backup. A game that keeps a display copy shows the test value too, and passes: the check says the screen follows the address, not that this address is the one the game itself reads. Pair it with the watch and `promote` for that.
