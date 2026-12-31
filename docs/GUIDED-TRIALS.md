# Guided trials

A voice tells you what to do in the game and when, and you confirm whether it worked. Out comes a labelled recording, a ranking of the functions that ran after each action, and a fair test of the best ones on a second session.

It runs beside the usual Windows recorder. It never records your microphone, sends no input to the game and changes none of its controls. The recorder does save your normal game input and activity, so keep the results private.

## What you need

- A single-player game with a profile that was checked before, and the game closed.
- The self-test bundle with a v2 recorder, installed and trusted.
- Windows PowerShell with speech, Python 3.11 or newer, and a release build of `sledgehammer-discover`.
- A new, private folder for the experiment, with a `plan.json` in it.

| In `plan.json` | What it is |
| --- | --- |
| `exe`, `tool`, `bundle`, `profile` | Full paths of the game's program, the discovery tool and the bundle's folder, and the profile's ID |
| `build` | Lowercase SHA-256 of the game's program |
| `bundle_files` | Each trusted file of the bundle (recorder, self-test scripts, game profile) with its lowercase SHA-256 |
| `setup` | A short spoken text on how to get to the starting state |
| `actions` | A short ID and a spoken text for each action, with standing still and every similar action among them |
| `cases` | What to compare: a different `action`, `negative` and `confounder` in each |
| `seed` | Any number. It sets the mixed order, and the test session gets another order |
| `repetitions` | 6 or more, so that one try can fail |
| `criteria` | Times and thresholds, as in [labelled trials](DIFFERENTIAL.md). Decide them now, not after the first result |

Every try must start from the same state. An action may be the similar one in another case when their starting states match.

## How to run it

From the checkout, with `$plan` set to the path of the plan:

```powershell
python scripts/guided/session.py $plan check
python scripts/guided/session.py $plan train
```

`check` tests the files, the voice and the beep. `train` starts the game and the recording, so run it when you are ready to play.

1. Get to the starting state. When the recorder says that it is ready, tap **Pause/Break** once to hear the first task.
2. After each task, go back to the starting state, stand still for a moment and tap **Pause**. Act at once on the beep. If the task is to stand still, do nothing.
3. Wait for **Confirm**. Tap **Pause** once, only if it worked. If it did not, press nothing: the guide asks again, and skips the task after two failures.
4. After **Saved**, undo what you did before the next task.
5. When the guide says it is complete, quit the game normally, and let the recorder finish.

A recording ends after 45 minutes, counted from the start of the game. Quit before that, or the game is closed for you.

Then, in a new session, test what was found:

```powershell
python scripts/guided/session.py $plan test
python scripts/guided/session.py $plan score
```

`test` starts the game again and tests the same choices with the same thresholds. `score` only builds the report again.

## What you get

- `report.html`, which you can search.
- `train.json` with the labels, a journal of the session, and `frozen.json` with the choices made before the test.
- For each case, the best function and a rival. Equal results stay equal, and a case without a rival stays untested.

## Limits

- **A label says that you confirmed a try.** It gives no function a name, a signature or an ID.
- **The time marked is just before the beep**, not when the game changed. The beep's delay and your reaction are inside the measured time.
- **Do not repeat the test for a better score**, and keep failed predictions. For a changed plan, use a new folder and record again.
- **A session that stopped early cannot be completed.** Keep its journal and recording to look at, and never fill in missing answers.
