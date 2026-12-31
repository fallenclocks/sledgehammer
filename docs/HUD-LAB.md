# HUD lab

*An experiment, for people who work on Sledgehammer.* Can a program that only sees the screen play a small game, work out what each button does, and help find the values in memory? The lab tries it on invented games and scores the answers. You do not need it to use Sledgehammer.

This developer experiment connects a screen player, a local screen reader, [play](PLAY.md) and an optional analyst. It runs on Windows with Python 3.10+, Windows PowerShell 5.1, an English Windows OCR language and the repository Rust toolchain. The visible toy also uses Tk. No model account is required.

## Run the experiment

From the repository root in PowerShell run

```powershell
cargo build --locked -p sledgehammer-discover --example hud_fixture --bin sledgehammer-discover
python scripts/discovery/benchmark.py --seed 178931
python scripts/discovery/benchmark.py --seed 719 --replay CABDACDBDABC
python -m unittest discover -s scripts/tests -p test_discovery_bridge.py
```

Each run prints a new private directory under `.sledgehammer-local`. The fixture writes only synthetic recordings. It has no executable, so the class reader can report that it could not find the program. The analysis continues using the recording. A failed assertion about accuracy or the challenge causes a nonzero exit. Transfer has its own score and is experimental.

The second command that runs the benchmark replays a fixed button order in both rounds. On seed 719 the first OCR implementation missed four energy readings. Windows OCR now reads at full and reduced scale within its image size limit. It omits conflicting readings. Both benchmark commands check every reading, including the challenge.

1. The synthetic player tries four buttons three times each. The simulator renders one JPEG per state and writes a separate recording through the Rust play log writer. The observer receives only the images.
2. Windows OCR reads all matching labels in each image. The bridge assigns capture times and calls the real `sledgehammer-discover play` with `--notes`. Two locations track currency together. A tie should generate another question even if the group receives a score of 1.
3. The planner tries an isolated change to the ambiguous value first when one is available. The benchmark saves the predicted changes before generating the restart recording. The restart relocates the image, changes initial values and breaks the tie. The bridge passes `--earlier` to play.
4. A separate challenge uses the first predictions again. It changes the effect of A on currency and withholds D entirely. The expected result per variant is eight reproduced predictions, one contradiction and three unresolved predictions.
5. Read `variant-0/findings.md`, `variant-1/findings.md`, their `knowledge.json` files and the combined `score.json`. The two variants use different labels, fonts, action effects and layouts. Seeds shuffle button assignments, locations and label order. The simulator scores returned locations against its own layout after analysis.

This is a deterministic regression benchmark. The observation and planning functions do not receive the hidden layout. The simulator and scorer share a process, the fixtures are public and the action space is supplied. A new seed tests robustness within these rules. It cannot establish performance on an unseen commercial game.

## Continuous feedback

Run one of these commands after building the tools. The first opens a single window for a screen player. The second runs without any desktop interaction.

```powershell
python scripts/discovery/benchmark.py --skydive --idle-seconds 20
python scripts/discovery/benchmark.py --continuous
```

Start [Skydive](https://help.openai.com/en/articles/20001745-using-skydive-on-mac-and-windows) separately in ChatGPT for Windows. Keep the lab visible. Give it this instruction once.

> Only play the Sledgehammer Continuous HUD lab. Choose one enabled button at a time. Watch the readings, compare each result with your prediction and decide which experiment to try next. Try untested buttons, repeat uncertain effects and investigate contradictions. Suggestions are optional. While the buttons are disabled wait for the next result. Continue across starts and both games without asking between moves. If the lab makes a move while you wait, read the new result before continuing. Stop when it says COMPLETE or INCOMPLETE, disappears or shows an error. Do not interact with other windows.

The lab accepts one button press, disables input, reconstructs the synthetic recording up to that turn and runs OCR and the Rust play learner. It displays the visible change, remaining evidence and a suggestion. The local planner takes one turn after the idle interval (1–300 seconds). Each new choice restarts the timer. The timer pauses during analysis. Close the lab to end the run early. A running analysis may finish before the process exits. Stop Skydive separately if needed.

The lab learns all four buttons' effects on three visible readings, including controls with no change. Each rule needs two matching trials. On a fresh start all twelve predictions must reproduce and the three readings must each have a unique held route. The simulator changes one rule on the third start. The lab seeks a contradiction, revises the model and checks it on a fourth start. Five turns without improved evidence or twenty turns in a start leave that game incomplete. No human approval or release follows from these results.

Read `findings.md` for the comparison across starts, `turns.jsonl` for individual choices, `score.json` for the two outcomes and each turn's `play.log` for diagnostics. Window input is labeled `window` and cannot distinguish a person from a desktop agent. Fallback and headless choices are labeled `timeout` and `planner`. All output stays in the printed private folder. The lab does not start Skydive or access its chat. Skydive's own permissions and usage limits still apply.

The lab uses the toy's visible values for immediate feedback and OCR of rendered replay frames for independent analysis. It tests this bounded set of rules. It cannot establish that an arbitrary game is fully understood.

## Try a fixed-length screen player

```powershell
python scripts/discovery/benchmark.py --interactive
```

The first window accepts twelve button presses. Each button becomes unavailable after three presses. After analysis a second window presents a follow-up based on the first recording. The sequence repeats for the second variant. Closing a window early ends the run. A deterministic replay of the chosen actions produces the JPEGs, timestamps and synthetic memory. This measures the effect of the player's choices. It does not measure live capture latency or OCR of the Tk window.

[Skydive](https://openai.com/index/meet-skydive/) is a possible operator of that window. The lab has no dependency on a Skydive API. A suggested instruction for a separately started screen player is

> Work only in the Sledgehammer HUD lab window. Try each button three times. Watch which readings move together. When the next round asks about a particular reading, try the button that changes it alone first. Wait for the lab between rounds. Stop after two variants or if anything unexpected asks for input. Leave other apps alone.

The unattended default uses a small deterministic planner. The interactive option requires a separate operator. Neither path controls another application, starts a commercial game or approves discoveries.

## Analyze an existing recording

Use a fresh private copy of a finished, trusted [play recording](PLAY.md). Keep the game closed. The bridge rejects existing analysis output to preserve it. An original `notes.jsonl` is left alone. For a retry after partial failure, use another clean copy. Only use trusted local Python adapters. They run with your user permissions and are responsible for keeping private data local.

```powershell
$discover = '.\target\debug\sledgehammer-discover.exe'
python scripts/discovery/bridge.py .sledgehammer-local/first --discover $discover
python scripts/discovery/bridge.py .sledgehammer-local/second --discover $discover --earlier .sledgehammer-local/first/learned.json
```

- The reader accepts verified game frames from one visual session, skips gaps and uses `captured_ms`. The default recognizes simple lines such as `Gold 412` and `Life 19.25`. Duplicate labels in a frame are omitted. Icons, bars, complex typography, localization and unlabeled numbers need a stronger observer. Incorrect OCR can still produce plausible numbers.
- `discovery/notes.jsonl` feeds play. Its normal outputs remain in the recording root. `discovery/questions.json` lists unresolved questions and `handoff.md` gives the next player instructions. The reader groups simple labels under `hud`. For several panels with similar labels, use a custom observer that distinguishes panels.
- Optionally provide `actions.json` at the recording root. Its build and start must match `session.json`. Use capture times immediately before and after a discrete action. Intervals may share an endpoint. Overlaps are rejected. For example

```json
{"build":"example","start":1,"trials":[
  {"action":"buy","before_ms":500,"after_ms":1500},
  {"action":"buy","before_ms":1500,"after_ms":2500}
]}
```

- `discovery/evidence.json` stores constant changes seen at least twice for an action, including zero changes. For a different start of the same build the bridge checks the earlier results digest and compares predictions with fresh samples. A single disagreement contradicts the prediction. Fewer than two matching observations leave it unresolved. The digest detects accidental mismatches. These files are editable and provide no attestation. Timing, other actions and shared causes can confound any association.
- `--observer reader.py` invokes a trusted Python script with a JSON array of up to eight base64 images on stdin. Return one JSON object per line in order, for example `{"hero.gold":"41.25"}` or `{}` to abstain. Only dotted lowercase identifiers and decimal strings are accepted. No images are sent to a service by default.
- `--analyst planner.py` receives one JSON object with `schema` set to `sledgehammer.analyst/1`, `questions` and prior prediction `checks`. It receives no images, raw addresses or recording paths through this interface. Return one line with ordered unique zero-based question indices, for example `[2,0]`, or `[]` to stop. The bridge saves `selection.json` and renders fixed directions for the player. Model replies cannot supply executable instructions. There is no built-in cloud transport.

## Story Mode pilot result

The experimental `scripts/discovery/story.py` and `sledgehammer-story` helper are separate from the toy. The helper checks the existing safety gate and the current RDR2 launch identity before each foreground capture. The owner must confirm offline Story Mode. The gate and OCR cannot establish that game mode on their own. The coach displays a non-activating objective strip, sends no input and retains only timing, recognized cue categories and progress. It never starts or controls Skydive.

The live trial reached the Controls page. The strip was visible and OCR detected text. Neither requested menu was confirmed before the two-minute stall limit. This failed the autonomous gameplay test. Keep the player experimental. A useful next comparison is passive analysis of ordinary gameplay with fresh recordings for validation. Score action execution separately from recognition.

## What transfers?

The experimental comparison drops label names and units. It matches readings by the sign of their changes and the number of other readings changing with them. It writes guesses before scoring them. On seed 178931, one of three guesses was correct. Energy resembled life and health resembled power. These guesses stay separate from the discovery results. Transfer of meaning needs an independent behavioral test.

The benchmark keeps this shape-only score in `transfer-score.json`. It also tests the frozen guesses against one known, paired change to the rules of the two simulators. Every original prediction must repeat on restart. In each challenge, button D is absent. For button A, exactly one reading must depart from its usual change in the same direction in both variants, with repeated observations. All other observed effects must match their own predictions. Missing or tied evidence, a second deviation or an untested correspondence cannot support a match.

Read `transfer-challenged.json` for the surviving hypothesis and `transfer-challenge-score.json` for its score. One correct match and two abstentions are expected. The benchmark fails if the challenge supports a wrong match. It never assigns the remaining roles by elimination. This tests a known intervention shared by two toys. A pair of arbitrary games has no such guarantee, and no match authorizes an address.

## Research and next experiments

| Paper | Relevant idea | Test in Sledgehammer |
| --- | --- | --- |
| [Cradle](https://arxiv.org/abs/2403.03186) | A player can work from screenshots and ordinary controls. | Compare the screen player and built-in planner on identical seeds. Measure actions until a tie is resolved. |
| [EMPA](https://arxiv.org/abs/2107.12544) | Explore and plan using competing theories of interactions between objects. | Compare a fixed action sequence with one that picks the trial where rival predictions disagree most. |
| [WorldCoder](https://arxiv.org/abs/2402.12275) | Refine an explicit model from interactions and reuse parts across environments. | Add conditions to a failed constant-change rule and check it on a third untouched start. Keep model outputs declarative. |
| [Finite Automata Extraction](https://arxiv.org/abs/2508.11836) | Learn interpretable state transitions from gameplay video. | Introduce menus and cooldowns so one action has different effects in different states. |
| [OCAtari](https://arxiv.org/abs/2306.08649) | Evaluate observations at the level of individual game objects. | Score player, NPC and UI-copy attribution separately when all show the same health. |
| [Assessing Adaptive World Models in Machines with Novel Games](https://arxiv.org/abs/2507.12821) | Evaluate adaptation on novel underlying rules. | Hold out a whole mechanic and track predictions before and after feedback. |
| [GameBoyWorlds](https://arxiv.org/abs/2609.32093) | Separate self-directed exploration from execution on unseen games. | Compare a cold start with transferred knowledge and count harmful transfers as well as gains. |

These are research directions. The lab implements only a small numeric model. It cannot yet infer an arbitrary game's controls, load a save, identify causal mechanics or authorize a framework release.
