# Hunts in the running game

How a run finds the code behind a number or an action while the game runs, and checks what it found. A session has to be up first: see [Live sessions](AUTOPILOT-LIVE.md).

## Live recipes

**Status:** built and tested on Linux against a simulated game, with the fake `claude` and the fake launcher. CI's Windows self-test job also runs a whole Autopilot run whose value hunt finds the dummy DX12 host's money through the real self-test, recorder and live link ([The live run in CI](AUTOPILOT-TESTS.md#the-live-run-in-ci)). No recipe has run in a real game yet ([on the owner's PC](AUTOPILOT-TESTS.md#a-value-in-cyberpunk-2077-with-the-owner-watching)).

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

**Journal.** Each call the runner makes is a `recipe_step` line pair at stage `live`, with the tool's name, the goal, and digests of the arguments and the answer. The note is only the status word, or `refused by the <rule>`, never a tool's text, because that may hold an address. A step the screen gate refuses ends `failed`, as the model's own call would, and counts as a miss. The whole run is a `recipe` line pair at stage `live`: `started` with a digest of the recipe; then `done`, `failed` or `refused` with a digest of the answer and a note such as `failed at step 5 (promote)`. The model's own call is a `tool_call` line at stage S6, as always. The journal holds no address and no number read from the screen. `read_screen`'s own lines and helper calls are journaled as in [Reading the screen](AUTOPILOT-LIVE.md#reading-the-screen).

**Private data.** The result file `<run>/recipes/<goal>-<n>.json` (`sledgehammer.live-recipe-result/1`) holds the recipe as run, each step's outcome, the addresses each watch armed, the promoted instruction and the confirmations. Heap addresses are per-build data, so both schemas, `live-recipe` and `live-recipe-result`, are on the content guard's and the push check's per-build lists, and the file's own schema comes first in it. The model's answer never holds an address or memory contents. `live_promote_watchpoint` still writes its observation file under `.sledgehammer-local/`, as it does for the model's own calls.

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

## Action hunt

**Status:** built and tested on Linux against the simulated game, with the fake `claude` and the fake launcher; no hunt has run in a real game yet ([on the owner's PC](AUTOPILOT-TESTS.md#an-action-in-red-dead-redemption-2-story-mode-with-the-owner-watching)).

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

## Harvest

Some builds keep their names and registries out of the file: Unreal Engine's reflection data and the registration tables that fill in at start-up are built when the game starts. The catalog Sledgehammer reads from the file is then thin, and the recorder's harvest, which reads them from the running game a short while after the first frame, adds what the file lacks. `harvest_registries` takes one inside an Autopilot run and merges it into the offline catalog.

**The line.** The recorder's harvest copies the game's own module out of memory. On a build whose code is scrambled on disk, that copy is the restored code, and taking it would get around the protection. So Autopilot never takes a live harvest of a build with any opaque (packed or encrypted on disk) code section: if recon's `opaque_ranges` holds even one range, the fence refuses the call with the protected-code rule and says why, before anything is asked or launched, and the tool checks the same rule again. A refusal is final: the offline work on such a build stays closed. "Opaque" in this feature means nothing more than that. A build whose code reads on disk but whose names are built at start-up is the one the harvest is for. Nothing here changes the recorder's harvest, or what the owner may do with it outside Autopilot.

**How thin.** Recon reports `thin_catalog` in `recon.json` and `autopilot_status`: `functions` (the exception directory's entries), `named_or_anchored` (those a string in the image references, or a registry entry names; imports do not count), their `share` from 0 to 1, and the definition in words. It is a number, not a verdict: a low share is why a harvest is worth the owner's consent, and a high one is why it was not taken. The answer of a harvest repeats the share before and after.

**`harvest_registries`** (`reason`) is a live tool for the fence, the journal and the live gate, but it needs no live session up: it starts its own, of kind `harvest`, through the session driver (the owner's consent as the mission asks, the preflight, the save backup, then the self-test with `-HarvestOnly`; no live link opens). A live session that is up refuses it with what to do (`live_session_end` first). It then waits, polling the launcher, until the harvest finishes (the launcher exits 0), the session's time limit ends it (`[live] session_minutes`), the game crashes or the owner pauses or stops the run. Only a finished harvest is used; a crash (which counts toward the run's two-crash stop rule) or a time limit is a failure the answer explains, and nothing is merged. For each `harvest-*.json` in the session's output folder it checks the format and that it was taken of this EXE (its SHA-256); a file of another build is skipped, and when none is left the call is refused ("taken of another build"). The files are merged with the project's earlier merged harvests of this build (the runs' `harvests/<exe-sha-prefix>.json`, oldest first, with the library merge `sledgehammer-discover merge-harvest` uses), the result is written to `<run>/harvests/<exe-sha-prefix>.json`, and it is loaded into the server: the workspace's index, so `anchor_search`, `function_inspect`, `struct_slice` and the briefs see the names at once (the project on disk is not changed), and the live session's names. The answer holds counts only: harvest files merged and skipped, earlier harvests merged or unusable, and strings, classes, registries and call edges before and after.

**Private data.** The merged file (`sledgehammer.autopilot-harvest/1`) contains the executable’s SHA-256, its sources and the harvested strings. Keep it in the private run folder. Each new source identifies its run and session, so repeated imports keep a single entry for that source. The driver requires a fresh output folder for the current session and rejects redirected folders. Publication checks flag these files. The `harvest` journal entries and the live section of the report summarize counts without exposing names.

**The recipe step.** `recipe_starter` with `kind` set to `harvest` (and no goal) answers a one-step recipe, `{"do": "harvest"}` with goal `harvest`, and says when to use it. `run_recipe` runs it with no live session up: the step calls `harvest_registries` through the same checked path as the model's own call, so the fence refuses it for a build with opaque code, and the step ends the recipe as refused. A `harvest` step stands alone: a recipe that holds one holds no other step, since the harvest has a game process of its own and no live link, and a recipe that mixes them gets no way past the live gate. At most three harvest steps in a recipe (code decoded only once it is first used shows up in later passes).

## Mutation check

**Status:** built and tested on Linux against the simulated game. The recorder's `read` request is Windows-only code that CI compiles and its self-test runs. CI's Windows self-test job also runs the check in the dummy DX12 host: it writes a test value to the money the hunt found, through the real recorder, and checks from the host's own output that the host drew the test value and then the original ([The live run in CI](AUTOPILOT-TESTS.md#the-live-run-in-ci)). Nothing has been written to a real game yet ([on the owner's PC](AUTOPILOT-TESTS.md#the-mutation-check-on-the-owners-pc)).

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

**A restore that fails** (the game is gone, the write is refused, the read-back is not the original) journals `restore_failed` and a `hazard` line (stage `live`), ends the session (`end_reason` `restore_failed`), and the run stops on the hazard. The answer says that the test value may be left in the game, and that a game which saved while it was set keeps it in that save: restore the run's save backup with `sledgehammer-autopilot saves restore --backup <id>` (`saves list` shows them; see [Save backups](AUTOPILOT-LIVE.md#save-backups)). A backup is taken before every launch when `save_backup` is on, which is why the check belongs in a session that has one.

**Journal and private data.** `mutation_check` lines (stage `live`): `started` with a digest of the step, then `done` (note `passed`) or `failed` or `refused` with a digest of the outcome and one of `passed`, `refused`, `failed`, `read_failed`, `disagreed`, `bad_test_value`, `never_showed`, `hazard`, `input_guard`, `restore_failed`. No value and no address is journaled; the calls inside are `recipe_step` lines as for any recipe. The recipe's private result file records, under `addresses`, the address, the type, the original, the number on screen before, the test value, whether it was written and restored, and the restore error if any. The model's answer says only what happened in words.

**Evidence.** `ReplicationStrategy::LiveMutation` (`live_mutation`) is classed `asserted` even when tool-attested, and has a row in the road error-rate table with no measurement yet. Records written before it existed load unchanged.
