# Passive discovery

New to Sledgehammer? Read [Start here](START-HERE.md) first.

Start with the installation. Take one data snapshot if the files leave useful questions open. Record ordinary play when the question depends on a visible change, such as a cost or a counter going down. None of these commands starts the game, sends input, requires a model service or approves results.

For a single folder command and automatic offline progress, start with [`game --watch`](AUTOPILOT.md#start-with-a-game-folder). Use the stages below when you want to compare sources, add a snapshot or review an authorized recording. Keep the working directory private. It can include frame images, narration, raw memory, logs and build-specific addresses.

## Build once

Use Windows x64, the checkout's Rust toolchain, Python 3.10 or later and Windows PowerShell with an installed OCR language. The file and snapshot commands do not need OCR. From PowerShell, change to your checkout first.

```powershell
Set-Location C:\dev\sledgehammer
cargo build --locked --release -p sledgehammer-recorder -p sledgehammer-discover --bin sledgehammer-play --bin sledgehammer-discover
```

For the optional second-monitor window, build the native viewer with [Blood](https://blood-lang.org/), Clang and the Windows SDK. This checkout was tested with Blood 0.0.23 and LLVM 22.1.8 on Windows x64. Blood is still [pre-alpha](https://github.com/anomalyco/blood). The build script accepts `-Blood C:\path\to\blood.exe` or finds the compiler on PATH. It also recognizes portable tools under `target/blood-0.0.23/bin` and `target/llvm-22.1.8/bin`. The resulting executable runs independently of the compiler. Other modes work without Blood.

```powershell
pwsh -File scripts/discovery/build-monitor.ps1 -Check
python scripts/discovery/passive.py watch --demo
```

Preview uses simulated numbers and never opens a microphone or a game.

Every run prints its private output folder under `.sledgehammer-local`. Open the HTML files locally. Treat them, the images, voice, logs, memory and JSON as private game data. Use only trusted local recordings. Keep the user in control of offline single-player games. A refusal by the existing safety gate ends the attempt. For Red Dead Redemption 2, `--story-mode` is your confirmation that the session stays offline in Story Mode. The tool cannot verify that from the screen. Never use it for Red Dead Online.

## 1. With the game closed

```powershell
python scripts/discovery/passive.py files "C:\Program Files (x86)\Steam\steamapps\common\Red Dead Redemption 2"
```

The wrapper runs [first-look](FIRST-LOOK.md) with save discovery disabled, then reads the program's tables and [data layouts](GAME-TYPES.md) separately. For an ambiguous installation, add `--exe` with the path of the main executable. A separate game library identified by first-look gets its own inventory under `home`, so two different modules keep separate identities.

Open **index.html** and filter by a word. The report counts readable type and field names, candidate locations, functions and choices. A type beginning with `#` may still have many readable fields. A related pair shares at least three distinct field identifiers, each used by at most twelve types in that source. The links invite comparison. They give no assurance of common behavior, inheritance or object identity.

- `first-look.json` contains the installation inventory and suggested next steps.
- `program.json` and `data.json` contain the source-specific type reports when lists were found. `summary.json` records coverage, including an absent list.
- `*-related.json` contains shared identifiers and zero-based source row numbers. Compare the corresponding source records before interpreting a relationship.

## 2. One snapshot, without playing

With the game open in an offline single-player session, run the following once.

```powershell
python scripts/discovery/passive.py snapshot RDR2.exe --story-mode
```

Alternatively, arm a single attempt in advance. This example waits up to ten minutes for the executable to appear, then allows 45 seconds for loading. Choose the delay for the machine and game. A timer cannot tell when loading has finished.

```powershell
python scripts/discovery/passive.py snapshot RDR2.exe --story-mode --wait 600 --delay 45 --background
```

Create an empty file named `stop` in the output folder to cancel while waiting. A changed process ID during the delay cancels the attempt with an error. The game must stay in offline Story Mode throughout.

The terminal shows elapsed time, wait and loading countdowns, copy coverage, analysis stages, counts and a link to the finished report. Percentages apply to the current scan pass. After **You can close the game**, analysis continues on the copy. With `--background`, an interactive terminal follows the worker until completion. **Ctrl+C** detaches that display. Use `--detach` to start the worker and return immediately.

To follow a snapshot from another terminal, use the newest one or pass its folder. Add `--once` for one update. This works with older runs that have a status file. Older log files may lack scan percentages.

```powershell
python scripts/discovery/passive.py watch
python scripts/discovery/passive.py watch ".sledgehammer-local\passive-snapshot-EXAMPLE" --once
```

The existing `types --data-only` reader copies accessible game data once into RAM. It does not pause the game or save the raw copy. This can still require several GiB of available memory and time for analysis. When `snapshot.log` reports the copy complete, the game can be closed. If the reader finds no list, the report says so and the run ends.

**index.html** and **summary.json** report what the snapshot yielded. **types.json** contains the recovered list, if any. The wrapper automatically compares it with the most recent completed file scan that has a matching build and a data report. To choose an earlier report, add `--compare "path\to\types.json"`. A different build is rejected. **difference.json** separates newly seen and missing names, distinct field vocabulary and changed field names or offsets on uniquely named types. A missing record can reflect loading or coverage. No game behavior is inferred from matching names.

## 3. While you play

Load an offline Story Mode save in borderless window mode. Choose **one** recording command. For a lighter session with pictures and marks only, use the following.

```powershell
python scripts/discovery/passive.py play RDR2.exe --story-mode --screens-only --background
```

To compare visible readings with changes in memory, use the full recorder. This example enables narration, a second-monitor window and a temporary disk cache for a two-hour session.

```powershell
python scripts/discovery/passive.py play RDR2.exe --story-mode --watch --voice --offload --minutes 120
```

Use `--background` in place of `--watch` to run without the window. Either works with `--screens-only`. Leave out `--voice` to keep the microphone off.

Switch back to the game and play normally. The recorder only takes pictures while the game window is in front. Overlays may appear. Switching away does not pause memory recording or optional voice. The first six memory sweeps take about a minute to learn background activity. The timeline still includes early pictures.

- Tap **F8** to mark a moment. A mark is optional. Hold **F8** for two seconds to stop while the world is loaded. You can also create an empty file named `stop` in the printed folder. Closing the game ends the run, though an older periodic checkpoint may then be used.
- The wrapper defaults to **30 minutes**, a picture attempt every **3 seconds** and **1600 pixels** on the long side. Change these with `--minutes`, `--interval` and `--size`. Large visual changes and marks receive an extra attempt after one second. Repeated and blank pictures are skipped. JPEGs have a 9,000-picture and 2 GiB limit. Memory files, contact sheets and microphone audio require additional space.
- The microphone is off unless you add `--voice`. The timeline does not transcribe speech. Use `--capture-only` to postpone all analysis. A full session needs substantial RAM. It checks available memory during sweeps, ends early under pressure and leaves analysis for a later review. See [the native recorder](PLAY.md) for exact thresholds.
- `status.json` gives the worker phase. See `progress.log` for background output, `recorder.log` for live capture progress and `capture.json` for final coverage and warnings. Wait for completion before reviewing.
- A busy status reader cannot pause the recorder. `missed_heartbeats` counts display updates that could not be published. Check picture and change counts separately for loss of evidence.
- After a full recording the wrapper automatically looks for a completed passive recording of the same build from another game launch, with at least one overlapping label. It checks that the earlier result still matches its saved digest. Use `--fresh` to skip this comparison. To choose a specific result and also mark jumps in those values during recording, use `--earlier "path\to\learned.json"`. Manual `review --learn` uses an earlier recording only if you pass `--earlier`.

### Second-monitor window

The header and Windows icon use the [same hammer](art/logo.svg) as the README banner. The build script uses Clang in C++17 mode and the Windows SDK to render and check the icon sizes. They travel inside `sledgehammer-watch.exe`. Rebuild after changing the SVG. Preview the result with `python scripts/discovery/passive.py watch --demo` without opening a game or recording.

`--watch` starts one background recorder and opens the window on a secondary display when available. Drag it to another display if needed. Closing the window leaves the recording running. Use any of these commands to reopen it or print a single update without starting another capture.

```powershell
python scripts/discovery/passive.py watch --play
python scripts/discovery/passive.py watch --play --once
python scripts/discovery/passive.py watch ".sledgehammer-local\passive-play-EXAMPLE"
```

The viewer reads `status.json`, `live.json` and an optional `advice.json` about once a second. Each read is limited to 8 KiB. It shows elapsed time and the session limit, frame and mark counts, changes, memory warm-up, the last successful checkpoint time, page data and microphone level. Watch for foreground loss, blank pictures, skipped duplicates, stalled updates, partial memory coverage, early saves and disk warnings. The final state distinguishes a saved recording from a completed review.

**Try next** offers optional activities, such as pausing on an item count, taking a short jog or repeating a change. Generic suggestions rotate with elapsed time and F8 marks. **Next idea** skips ahead without sending game input. Scene recognition runs locally during review.

Use `--no-suggestions` for status and warnings alone. Supply `--questions` with the output of [combine](#combine-completed-reviews) to replace generic prompts with a single optional task for this build. The monitor shows its own text for a known activity code. It stays quiet on a stale build, a missing recommendation, an offline-only check or a skipped suggestion. Warnings about focus, stalled capture, audio and storage take priority.

### Narration

With `--voice`, say a few words as soon as recording starts. Look for a moving meter and a reading in dBFS. The display tracks the loudest short buffer accepted by the WAV writer since the previous update. Background noise can register too. The meter cannot tell whether words are intelligible or whether the intended device was selected.

| Display | What to do |
| --- | --- |
| Off | Add `--voice` to the next recording if you want narration. |
| Could not open | Check Windows microphone access and the default input device, then start a new run. |
| No audio data or capture stopped | No audio buffers were saved for three seconds or the audio worker stopped. Check the input device and recording drive. |
| No clear signal yet | Eight seconds of input stayed below about −51 dBFS. Speak, check mute and watch for recovery. |
| Quiet for … | Some sound was detected earlier. Pauses are normal. Check the input if you are speaking. |
| Audio interrupted | At least one gap of three seconds or more occurred, even if the feed later recovered. Check the saved narration. |
| Audio warning | Check `capture.json`, `voice.wav` and `voice.audio-sync.json` after saving. Some audio or metadata may be missing. |

### Long sessions

- Empty but readable pages use only a presence flag. Memory sweeps keep changing data in RAM. `--offload` stores nonzero, read-only program data in a temporary file on the recording drive. Pick a fast local drive with room for the cache, the last checkpoint and its replacement. A cache write failure keeps subsequent pages in RAM. The cache is removed when closed.
- **Page data** reports retained page bytes rounded down to MiB. Process memory also includes indexes, change history, picture buffers and other allocations. The low-space reminder reserves room for a staged checkpoint and another 1 GiB. Future changes, audio and pictures affect actual space requirements.
- With `--offload`, dropping below 4 GiB of available system RAM turns on lossless compression for unchanged chunks. A chunk must save at least a quarter of its payload to stay compressed. Busy pages stay directly accessible. Compression costs CPU time. The low-memory stop still applies below 1.5 GiB. A stopped recording can have a shorter usable interval than its wall time.
- The monitor distinguishes changes omitted by the sweep limit, busy values and quick reads. Use `sledgehammer-watch.exe <recording-folder> --once` for the detailed counts and last sweep duration. Check both omitted changes and bytes left out of the scan.
- `--save-minutes 20` is the default. Checkpoints run between sweeps and replace the previous `memory.bin` on success. Shorter intervals cost additional I/O. A 16 kHz mono recording adds about 110 MiB of WAV data per hour. The compressed change log also grows with activity. The JPEG limit only covers pictures.
- For the smallest capture footprint, choose `--screens-only` and omit both `--offload` and `--save-minutes`. Use `--capture-only` to postpone OCR and analysis until the game is closed.

For a repeatable synthetic check, run the following with the game closed. The arguments set the profile, MiB and number of accelerated sweeps. Each run verifies the change count and reads back every page. Use `mixed`, `dense` or `scattered` to vary page contents and placement. Compare `resident` and `offloaded` on the same half-read-only workload. This exercise excludes screenshot capture, microphone input, real process reads and pacing.

```powershell
cargo run --locked --release -p sledgehammer-discover --example recording_budget -- resident 64 360
cargo run --locked --release -p sledgehammer-discover --example recording_budget -- offloaded 64 360
cargo run --locked --release -p sledgehammer-discover --example recording_budget -- compact 64 360
```

The [controlled soak](DISCOVERY-REHEARSAL.md#measure-capture-cost) compares those profiles with capture off and pictures only. It also checks identical change logs and paints the viewer into memory.

## Review

Ordinary runs review after capture. For a completed recording, a repeat review or a session saved early, run the following with its actual path. Omit `--learn` for visual review alone.

```powershell
python scripts/discovery/passive.py review ".sledgehammer-local\passive-play-EXAMPLE" --learn
```

**review/index.html** links highlights to their original frames. Search the text or filter by marks, changed values, new phrases, scene changes and uncertain OCR. Possible map, inventory, shop, controls, pause, saves and character screens need at least two distinct English cues in corresponding positions at both scales. A tie at one scale needs a unique matching winner at the other. Unrecognized scenes remain unknown.

Two local Windows OCR passes read each picture at different scales. A detached amount can join an explicit player, NPC or price label only when the number is the sole nearby block on the same line at both scales. Split digits, conflicting units, duplicate labels and position disagreements cannot produce that note. An NPC's health can help rule out a rival explanation for the player's health. It cannot serve as evidence of the player's own value. Agreement can still be wrong. Check the original frame before drawing conclusions.

**timeline.jsonl** keeps frame times, observations, conflicts, previous readings and a short text sample. **notes.jsonl** contains agreed values. For memory analysis, notes must fall between warm-up and the saved memory checkpoint. Up to 32 labels are selected, prioritizing repeated values that change. The timeline retains the other readings. With sufficient input, the existing [play analysis](PLAY.md#learn) writes **learned.md** and **learned.json** in the recording folder. Screens-only sessions never call the memory matcher. Earlier reviews get preserved and repeat reviews use numbered directories. Existing learning results stay intact.

**analysis.json** identifies the result used for comparison and counts single-location, single-route matches across starts. **questions.json** reuses the [HUD lab](HUD-LAB.md) format to distinguish readings needing another look from ambiguous locations and untested meanings. These files are local research notes. The digest guards against accidental edits and provides no attestation.

The private `.ocr-cache` in a recording keeps completed two-scale OCR results. A changed image, timestamp, recording order, session, recognition script or engine invalidates affected entries. A resumed review rebuilds the timeline in order, including scene context and previous readings. Disagreement about a value, location or currency stays uncertain. A recognized localized label can remain unmapped.

The review separates capture loss from recognition gaps. Its OCR counts show how many saved pictures contained no recognized text and how many contained digits at both scales. An uncertain label has one reason per frame. Check for different scenes, a duplicate label, a missing second reading or disagreement about digits, units or position. Two matching readings can still describe the wrong owner.

## Combine completed reviews

Use the exact build and wanted manifest for the installation. Supply **all** the review directories for that build, including later sessions that contradict an earlier result. Each directory is the one containing `sources.json`, `analysis.json` and `timeline.jsonl`. Each original recording and learned report must stay in place. The first launch discovers candidates. A restart and a separate holdout challenge the frozen choices. Use `--earlier` with the first launch's `learned.json` when reviewing a later session with `--learn`.

```powershell
$reviews = @('.sledgehammer-local\first\review', '.sledgehammer-local\restart\review', '.sledgehammer-local\holdout\review')
$build = (Get-Content (Join-Path $reviews[0] 'sources.json') -Raw | ConvertFrom-Json).build
$out = Join-Path '.sledgehammer-local\combined' $build
python scripts/discovery/passive.py combine @reviews --want .\wanted.json --build $build --out $out --game 'D:\Games\Example'
```

Omit `--game` for a ledger and next observation alone. The optional library step is file-only. Each recomputation starts by withholding the previous draft. Read `current.json` to find the active result. An older `ids.json` under `libraries` is historical. Capture-only recordings need review before import. If `missing_session` appears, resupply every previously imported memory recording. Leaving a contrary launch out on a retry cannot bring a withdrawn draft back.

With `--no-capture`, the planner considers only saved evidence, even if a higher priority question needs another launch. Repeating the same evidence keeps an offered or skipped prompt quiet. Disabling suggestions before the first decision leaves it available for later.

| Output | Meaning |
| --- | --- |
| `observations.jsonl` | Per-frame IDs, source readings from both scales, units, context and exclusions |
| `evidence.json` | Launch identity, digests, time bounds, missing coverage, alternatives, controls and rejections |
| `questions.json` | One optional next observation or a reason to stop. Use `--skip`, `--no-capture` or `--no-suggestions` to limit it |
| `current.json` | `withheld` or a build-bound reference to a private candidate table |

Identical launches add zero votes. A repeated frame set under another launch, conflicting evidence, a changed build or a missing checkpoint blocks the draft. Two OCR scales contribute one reading. A screen-only review can supply context but cannot confirm a memory route. A field needs an explicit owner, independent target and rival changes, a surviving route and consistent results on all eligible launches. The narrow built-in controls currently cover player currency versus price and player health versus another actor. See [the rehearsal guide](DISCOVERY-REHEARSAL.md) for the limitations.

## Priorities for the next measurements

1. Measure what a title-screen snapshot adds to each file-only baseline over two fresh starts of the same build. Count newly readable fields and conflicting offsets separately. Keep the cheapest source that answers each question.
2. Evaluate text and value recognition on ordinary recordings at different resolutions. Count missed values, conflicting passes, duplicated prices and falsely identified screens. Include small currency digits and non-text HUD gauges as separate cases.
3. Measure recorder peak memory, CPU, frame times and omitted data during level loads. Compare full recording and pictures only with the game running by itself. A small metadata benchmark does not establish gameplay overhead.
4. Test predictions on a later untouched recording. Keep screen readings, coincident changes, cross-start matches and human approvals separate. Do not turn an inferred action or a matching value into a verified game mechanic.
