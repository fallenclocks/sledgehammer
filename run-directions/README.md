# Run directions

Run directions (`sledgehammer.run-directions/1`) are one strict JSON file per game and mode. They tell an AI model how to run a play session in that game with nobody at the controls: which screens it can tell apart, which input moves between them, which of those actions the framework wants named, and what it must never do.

Sledgehammer knows no game. The format, the checker, the planner and the compiler live in `sledgehammer-discover` (`run_directions`). The directions themselves live with the framework that wants the game explored, next to its engine pack and its self-test profile, and that framework's CI checks them with a Sledgehammer built at a pinned commit. This folder keeps the directions Sledgehammer uses as test material:

| File | Game | Why it is here |
| --- | --- | --- |
| `cyberpunk2077.json` | Cyberpunk 2077, single player | The rehearsal game (engine pack `packs/redengine4.json`) |

The self-test bundle ships this folder's files as `run-directions\`, next to `packs\`. The frameworks keep their own: [backlot](https://github.com/fallenclocks/backlot/tree/main/run-directions) has `rdr2-story.json` for Red Dead Redemption 2 in Story Mode, and [fable-ext](https://github.com/fallenclocks/fable-ext/tree/main/run-directions) has `fable.json` for Fable, a wish list with no input until the game is out.

CI runs a whole directed session against the dummy host with `scripts/selftest/tests/dummy-directions.json`: one state, one key press and its idle control.

## Why a session does not need a narrator

In a narrated session a person plays and says what they do, and the tools recover labels and times from speech. In a directed session every action is one entry of the directions. Its ID goes into the trace as a `script` event at the moment its first key goes down, so each trial has an exact label and an exact time, the same label every time it is repeated. The existing trace queries (`trace_around` on the marker, the occurrence score with matched negatives and competing actions) then work without speech.

## The parts

```json
{
  "schema": "sledgehammer.run-directions/1",
  "id": "mini-rpg",
  "version": 1,
  "maintained_in": "example/framework",
  "game": { "pack": "mini-engine", "title": "mini-rpg", "exe": "MiniRpg.exe" },
  "mode": "Single player. The developer loads a save and stands somewhere quiet first.",
  "never": ["Never open the options menu."],
  "limits": { "max_minutes": 30, "max_actions": 400 },
  "states": [
    { "id": "world", "looks_like": "The game world with the health bar in the top left corner." },
    { "id": "map", "looks_like": "The full-screen map with a legend on the right." }
  ],
  "start": "world",
  "actions": [
    { "id": "map.open", "from": "world", "to": "map", "steps": [{ "press": "M" }], "settle_ms": 2000 },
    { "id": "map.close", "from": "map", "to": "world", "steps": [{ "press": "ESC" }], "settle_ms": 1500 },
    { "id": "idle", "from": "world", "to": "world", "steps": [], "settle_ms": 2000 },
    { "id": "back", "from": "*", "to": "?", "steps": [{ "press": "ESC" }], "settle_ms": 1500 }
  ],
  "wishes": [
    { "id": "ui.map.open", "action": "map.open", "repeats": 6, "negative": "idle", "note": "The code that opens the map." },
    { "id": "player.swim", "note": "Starting to swim. Nobody has written down the input yet." }
  ],
  "values": [
    { "id": "player.gold", "shown": "Top right corner of the world view.", "type": "i32" }
  ]
}
```

- **`game`** names the engine pack (`pack`, empty when no pack covers the game), the title's ID in that pack and the file name of the game's EXE, which must agree with the pack's.
- **`mode`** is the mode a session stays in, in a sentence. **`never`** lists what a session must not do in this game. Five rules hold in every game and need not be repeated: only listed actions; look at the screen after each one; no online or multiplayer mode, store, purchase or sign-in and no deleting or overwriting a save; answer "unknown" for a screen the directions do not describe; and wait whenever the developer takes over, since input reaches the game only while its window is in front.
- **`limits`** bound one session: at most `max_minutes` (default 30, at most 240) and `max_actions` (default 1000).
- **`states`** are the screens an AI model can tell apart on a screenshot. `looks_like` says what such a screenshot shows, in your own words. `start` is the state trials begin in and a session returns to. `boot`, when given, is the state the game shows after launch, and a route of actions must lead from it to `start`.
- **`actions`** are the only input a session sends. Each has the state it may be taken in (`from`), the state it ends in (`to`), the input as play-script steps (`wait_ms`, `press`, `hold` with `ms`, `mouse_move`, `click`) and `settle_ms`, the time the game needs before the next screenshot shows the result. An action with no steps is an idle trial: it only waits. `"from": "*"` allows an action in any state, for recovery such as backing out of a menu. `"to": "?"` says the end state is not known in advance and the screenshot decides.
- **`wishes`** are what the framework wants named. A wish points at the action that makes it happen, says how many times to repeat it (default 6), and names its controls: a `negative` (a matched moment without the outcome, usually an idle trial) and `competing` actions (easy to confuse with it, such as another menu opening). Controls start in the same state as the action. A wish may have no action yet: it is listed, printed as open, and left out of plans, so a framework can write its wish list before anyone knows the input.
- **`values`** are numbers on screen that a memory scan can look for (`type` is one of `u8`, `i16`, `i32`, `i64`, `f32`, `f64`), with the actions that change them (`changed`, `increased`, `decreased`, `increased_by`, `decreased_by` with `by`). A value the game also shows as a bar may give the bar's place, `bar`: `[x, y, width, height]` in thousandths of the picture. A value no action changes may say how the game world changes it while the player walks about, `while_walking`: the change (`op`) and the event that shows it (`until`).
- **`roam`** allows a live recipe to walk about, which no listed action describes, because where a walk ends depends on the world. It names the state walking starts and must end in (`state`), the key that walks forward (`move_key`, default `W`), the longest single walk (`max_seconds`, 1 to 15, default 10) and, in `note`, where it is safe and what may happen there. Without it nothing walks.

A health bar that something in the world shortens looks like this:

```json
"values": [
  { "id": "player.health", "shown": "The number next to the red bar, top left.", "type": "i32",
    "bar": [40, 30, 180, 22],
    "while_walking": { "op": "decreased", "until": { "kind": "bar_drop", "value": "player.health" } } }
],
"roam": { "state": "world", "max_seconds": 8, "note": "An empty field with one wolf." }
```

The events are what the recorder itself can see in the picture, about 30 times a second: `bar_drop` and `bar_rise` of a value that has a `bar`, `damage_flash` (the edges of the screen flash red) and `scene_change` (the whole picture changes at once). None of them tells a person or an enemy from the scenery.

Directions hold no addresses and no game bytes. Describe screens in your own words and do not paste the game's text beyond the few menu labels a reader needs to recognise a screen.

## Commands

```text
sledgehammer-discover directions check <directions.json>... [--pack <pack.json>]... [--json]
sledgehammer-discover directions brief <directions.json> [--pack <pack.json>]...
sledgehammer-discover directions plan <directions.json> [--pack <pack.json>]... [--wish <id>]... [--repeats N] [--seed N] [--from <state>] [--out-plan <plan.json>] [--out-script <play.json>]
```

Directions that name an engine pack need that pack with `--pack` in every command, and fail without it: the pack's hazards decide whether a session may run in the title at all. `check` loads each file and applies the rules below. `brief` prints the rules, states, actions, wishes and values as the text an AI operator reads before a session. `plan` orders the wishes into trials and writes the plan (`sledgehammer.session-plan/1`) and a play script.

A plan is built in rounds. In each round every wished action happens once, together with its negative and its competing actions, in an order the seed fixes, so no action always follows the same one. The shortest routes of actions join them (opening the map is followed by closing it before the next trial that starts in the world), and the plan ends back in `start`. The same seed gives the same plan.

The play script has, per trial, a marker with the action's ID, the action's input, its settle time and a gap. The recorder replays it unattended:

```text
sledgehammer-discover directions plan run-directions/cyberpunk2077.json --pack packs/redengine4.json --seed 1 --out-plan plan.json --out-script play.json
.\Record-Cyberpunk.cmd -PlayScript play.json
```

Nobody looks at the screen while a play script runs, so one trial that goes wrong shifts every later one. Use it where the routes are short and safe.

## A session with the model watching

In an AI session the model looks. The developer starts a recording with `-AiSession` (`.\Record-<game>.cmd -AiSession -RecordMinutes 60`), gets into the state the directions call `start`, and leaves the game in front. The developer also starts `sledgehammer-mcp` with the directions:

```text
sledgehammer-mcp <Game.exe> --directions <directions.json> [--pack <pack.json>]... [--recordings <run folder>]
```

The server applies the checks of `directions check` to the file, for this EXE and with the engine pack the directions name. It does not start with directions for another game, without the pack they name, or for a title in which that pack refuses discovery probes. It then gives the model seven tools, which carry the directions' own state, action and wish IDs as their allowed values:

| Tool | What it does |
| --- | --- |
| `session_brief` | The rules, states, actions and wishes as text, the plan of trials made from the wishes, where the session stands and what to do next. With `wishes`, `repeats` or `seed` it plans again; trials already counted stay counted |
| `session_look` | A picture of the game window as it is now, with what each state looks like |
| `session_confirm` | The model says which state the picture shows, or `unknown`. After an action this is the action's verdict |
| `session_next` | What the plan wants next and why: the next trial, a step on the way to where it starts, a look, or the end |
| `session_act` | Sends one listed action and answers with the picture taken once it has settled |
| `session_score` | Per wish, the functions that ran right after its action in the trials that counted and not after its controls |
| `session_end` | Ends the session: the recorder stops and the harness closes the game |

The model works in a loop: look, say which state the picture shows, take the action `session_next` names, judge the picture `session_act` answers with, and so on until the plan is done. A trial whose picture shows another state is thrown away and the tools name the route back, so one trial that goes wrong costs one trial.

What the tools keep, whatever the model asks for:

- Only an action the directions list is sent, and only when it may start in the state the model last confirmed on a picture (an action with `"from": "*"` may start anywhere). The model writes no input of its own.
- One action at a time. Nothing more is sent until the model has said what the picture taken after the last action shows. Five actions in a row that end somewhere else stop the session until the developer has put the game back and the model has looked again.
- `limits` hold for the whole session: `max_actions` counts every action sent, and `max_minutes` runs from the first one.
- Every action is one play of its own: 1.5 seconds with no input, a `script` event with the action's ID, the action's steps, its settle time. The quiet lead keeps the spans a score reads around two actions apart, however short the actions are.
- A trial counts as a label only when the picture shows the state the action ends in and the play ran through with no wait (the game left the front, or the developer held the input with Pause) and no refused click. A planned trial that does not count is taken again, three tries in all; then the plan goes on without it.

Which state a picture shows is the model's judgement, and nothing checks it. The journal records each answer as the model's.

### The journal

Every action goes into a journal (`sledgehammer.ai-session/1`) under `.sledgehammer-local\`, written after every step: the action, the state it was sent from, when its play started on the trace clock, whether the play ran through, the file name of the picture taken after it, the state the model saw in it, and whether the trial counted. The file is named after the directions and the recording's trace: `ai-session-<directions id>-<trace name>-<first 8 digits of the directions' SHA-256>.json`. A server started again during the same recording goes on from it, so a chat that ends early does not lose the session. A journal holds no picture. Like everything of one build it stays on the developer's PC, and the content guard refuses one in git.

### The score

`session_score` reads the session's trace as far as the recorder has written it. For each wish it takes the trials that counted, each at the time the trace gives its marker: the wish's action as positives, its `negative` as matched negatives and its `competing` actions as confounders. It lists the functions that ran in the half second after the action more often than after any control (`sledgehammer_trace::occurrence`). A high score is a lead to read with `function_context` and to record with `propose_name` as `ai_proposed`. It is co-occurrence, never proof of a role.

After the session the same result comes from the journal and the finished trace, with no game running: start the server with `--directions` and `--recordings <the session's run folder>`, and call `session_score` with `journal`. `session_brief` lists the journals of these directions.

### Free play

A server started with `--free-play` gives the model tools that read no directions: it replays short scripts of its own (`live_play`, `live_play_status`). With or without that flag it can look (`live_screenshot`), read the growing trace (`live_trace`) and end the session (`live_end`). In free play, keeping to listed actions and to the `never` rules is up to the model that read the brief. When a server has both the directions and `--free-play`, the session tools still own their trials: a free play is refused while an action waits for its verdict, and after one the model has to look and confirm the state again before the next action.

In either kind of session the game keeps its own limits. It refuses the keys every game refuses (the list under "Rules a check enforces"), takes input only while its window is in front and a click only while the pointer is over it, and holds all input while the developer has pressed Pause.

Pictures are saved beside the trace (`frames/` and `visual.jsonl`, each with its time on the trace clock). They show the game, so they stay on the developer's PC; a picture the model asks for is also sent to the AI service the developer uses.

## Rules a check enforces

- Unknown fields are refused, the file is at most 1 MiB, and IDs are unique, at most 64 characters of `a-z 0-9 . _ -`.
- `game.exe` is a bare file name. `mode`, every `never` rule, every `looks_like` and every wish's `note` say something, in at most 600 characters.
- Every `from`, `to`, `start` and `boot` is a state (or `*` and `?` where allowed). A route leads from `boot` to `start`. No state has the ID `unknown`: that is the answer for a screen no state describes.
- An action's steps are plain input: no markers and no repeats. Its input takes at most 60 seconds and `settle_ms` is 100 to 600000.
- Input that Windows or a store overlay handles before the game does is refused in every game: the Windows keys, Alt+Tab, Alt+Esc, Alt+F4, Ctrl+Esc, Ctrl+Alt+Delete, Shift+Tab, Shift+F3, Print Screen, the Sleep key, the browser, media and app keys, and Pause, which belongs to the developer. A key your game's launcher uses for its own overlay belongs in no action.
- A wish's action sends input. Its controls exist, are not listed twice and start in the same state. Every trial starts and ends in a named state, can be reached from `start`, and leads back to it.
- A `bar` lies inside the picture. `while_walking` needs `roam`, and an event on a bar names a value that has one. `roam.state` is a state, and `roam.move_key` is a key a session may send.
- With `--pack`: the pack is the one the directions name, it lists the title, and the EXE names agree. If a hazard of the pack refuses discovery probes or all work in that title, the check fails: no session may run in such a game, so there are no directions for it. The same holds for a title the pack does not list. Warnings and firewall requirements are printed.

A check proves the file is consistent. It cannot prove a key does what the directions say in the game: the screenshot after each action is what confirms that.
