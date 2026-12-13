# Guided recording and validation

Use this development workflow to measure which sampled locations appear after an action that a player independently confirms. The guide runs beside the existing Windows self-test recorder. It uses Windows speech and a beep. It never records a microphone, sends game inputs or changes the game's controls. The recorder still captures its normal in-game input and activity data. Keep the setup, traces, harvests and reports private.

## Before launching

Use a previously checked single-player profile, an installed trusted self-test bundle with a v2 recorder, a supported closed game, Windows PowerShell with System.Speech, Python 3.11+ and a current release build of `sledgehammer-discover`. Use a fresh private experiment directory. The recorder's standard preflight, temporary installation, launch, collection and cleanup are unchanged. No play script or preflight override is used. Let the recorder finish after closing the game. The 45-minute recording cap starts during startup. Quit normally before the cap to avoid a forced close.

Keep a private `plan.json` in the experiment directory. Its fields are:

* `exe`, `tool`, `bundle`, `profile` are absolute game executable, discovery tool, bundle directory and profile ID respectively. `build` is the lowercase SHA-256 of the game executable.
* `bundle_files` maps the trusted bundle's relative filenames to lowercase SHA-256 digests. Include the recorder binaries, self-test scripts and game profile. A digest checks for changes after review.
* `setup` is a short spoken instruction for establishing the starting state. `actions` maps short action IDs to spoken prompts. Include the idle trial and every competing action. Start every trial in the same state.
* Each entry in `cases` is an object with distinct `action`, `negative` and `confounder` IDs. A successful action can be a competing action in another case when their starting states match.
* `seed` controls randomized order within each round. Validation uses a different seed. Set `repetitions` to 6 or more for a spare trial. Use the [differential criteria](DIFFERENTIAL.md), including a pre-action interval, a post-cue interval, minimum trial count and thresholds. Decide these before discovery.

From the checkout, with `$plan` set to the private plan path:

```powershell
python scripts/guided/session.py $plan check
python scripts/guided/session.py $plan train
```

The check reads the build and bundle digests and plays a voice prompt and beep. The training command launches the recording scenario. Only run the next session when ready to play again.

## What the player does

1. Get to the agreed starting state. Once the recorder announces that it is ready, tap **Pause/Break** once to hear the first task. This key marks the trace. Use the game's normal controls for all actions.
2. After each complete prompt, restore the starting state, stand still for a moment and tap **Pause** when ready. Act immediately on the beep. For an idle trial remain still.
3. Wait for **Confirm**. Tap **Pause** once only if the prompted outcome occurred as intended. If it failed, leave the marker key alone. The guide retries after a timeout. Two failed attempts skip that occurrence.
4. After **Saved**, undo the action and reset before the next trial. Keep the game focused. Quit normally to desktop when the guide announces completion.

The trigger is the recorder's ready marker just before the beep. It is not the time the visible state changed. The second marker is a manual observation. Beep latency and human reaction remain within the measured interval. The guide rejects interruptions, missing windows and ambiguous markers. The scorer independently checks window coverage, session digests and controls. A missed outcome or delayed response can still affect the result.

## Review and validation

Training writes `train.json`, a progress journal, `frozen.json` with checksums and a searchable `report.html`. Each case selects the strongest qualifying training association and a distinct rival. A tie is preserved. If there is only one qualifying candidate the scorer looks below the threshold for a rival, then tries the strongest competing-action candidate. Missing pairs stay untested. Inspect any weak or ambiguous cases before interpreting the result. Local digests detect edits but cannot prove independence or chronology.

```powershell
python scripts/guided/session.py $plan test
python scripts/guided/session.py $plan score
```

The test command launches a fresh session, checks the frozen choices, then scores the same pair and thresholds on both splits. The score command only rebuilds the report from existing evidence and sealed choices. Keep failed predictions. Do not retry a held-out recording to obtain a better score. Use a new directory and fresh evidence for a changed experiment. A label indicates an association with a player-confirmed trial. No label grants a function name, signature or address-library ID.

If recording stops early, preserve the progress journal and recording folder for inspection. An incomplete session cannot automatically become a completed session. Never guess missing confirmations.
