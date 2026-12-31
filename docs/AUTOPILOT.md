# Autopilot

Autopilot investigates a game by itself, on your PC. It indexes the program, works through a list of questions such as "which function adds money?", and writes down what it found and how sure it is. You can run it without any AI model, or let Claude lead the run.

New to Sledgehammer? Read [Start here](START-HERE.md) first.

- **It starts offline.** The game stays closed unless you allow live sessions in the mission and say yes to them.
- **You keep the last word.** A run never pushes anything, and early model approvals wait for your review.
- **It can stop at any time** and go on where it was.

It is a developer tool and never ships to players. The tests use generated games and a scripted model. How well a model does on a commercial game has not been measured yet.

## Start with a game folder

This is the quickest way in. It needs no settings file and no AI account. Close the game, then run this in the folder of this repository:

```powershell
cargo build --release --locked -p sledgehammer-discover -p sledgehammer-autopilot -p sledgehammer-mcp
$tool = '.\target\release\sledgehammer-discover.exe'
$result = & $tool game 'D:\Games\Example' --json | ConvertFrom-Json
$result.status
```

When the status is `ready`, open what it wrote:

```powershell
Get-Content (Join-Path $result.local.discovery 'files.md')    # what the files hold, with links to the systems it suggests
Get-Content $result.local.report                              # the open questions and what is known about each
```

If the status is `needs_exe`, several programs could be the game. Pick one from `$result.candidates` and add `--exe 'bin\Example.exe'`. Run the same command again after an update of the game: it starts a new project and carries over the approvals it can prove twice.

Everything it finds this way is a suggestion. [The folder pass in detail](AUTOPILOT-FOLDER.md) covers the other statuses, the options and the files.

## Let a model lead a run

A run follows a **mission**, a small settings file on your PC. You need [Claude Code](https://code.claude.com/docs) installed and signed in.

```powershell
$ap = '.\target\release\sledgehammer-autopilot.exe'
& $ap init --exe 'D:\Games\Example\Game.exe' --project 'D:\Research\Example'
& $ap plan
& $ap run
```

1. **`init`** writes `autopilot.toml` with comments. Live play is off in it. Set `model_usd` there if you want a spending limit, or `backend = "none"` to run without a model.
2. **`plan`** checks everything and says what a run would do. It changes nothing.
3. **`run`** does the offline work first and then starts the model. The model gets Sledgehammer's tools only: no shell, no files and no web.

While it runs, or afterwards:

| I want to | Command |
| --- | --- |
| See how far it is and what it has spent | `& $ap status` |
| Halt it for now, and go on later | `& $ap pause`, then `& $ap run` |
| End it for good | `& $ap stop` |
| Read what it found | `& $ap report` |
| Take back an approval of the model | `& $ap revert --goal <id> --reason "<why>"` |

A run also halts by itself, for example after two crashes or five failed steps in a row. [The stop rules](AUTOPILOT-REFERENCE.md#stop-rules) list them all.

## Read the report

The report opens with what happened and what needs you. Look at these first:

- **Model approvals** with a flag. A flag means that no check of the action itself supports the approval, or that a rule wants a person to look.
- **Owner's list**: what waits for your decision, and what was put on hold and why.

You decide in [Desktop's approval inbox](DESKTOP.md) or with `sledgehammer-discover goals approvals`. Until a game has had three clean runs, approvals that a framework depends on wait for you. [Approvals](AUTOPILOT-APPROVALS.md) explains what a model may approve and how to change it.

## Let it play

Some questions need the running game. In the mission, set `consent = "ask"` under `[live]`, say how the game is started and name its save folders. The run then asks before every launch:

```powershell
& $ap status                              # shows the open question and its ID
& $ap consent --request <id> --yes        # or --no
```

It backs up the saves first and refuses games with anti-cheat, Microsoft Store builds and online play. Be at the PC for the first sessions. [Live sessions](AUTOPILOT-LIVE.md) covers the setup and restoring saves, and [Hunts](AUTOPILOT-HUNTS.md) what a run does in the game.

## Look something up

| Page | What it holds |
| --- | --- |
| [The folder pass in detail](AUTOPILOT-FOLDER.md) | Options, statuses and files of `game` |
| [Reference](AUTOPILOT-REFERENCE.md) | Every command, the mission file, the run folder, stop rules, the fixed safety rules, how the model is run |
| [Approvals](AUTOPILOT-APPROVALS.md) | What a model may approve, clean runs, approvals after a game update, measured error rates |
| [Live sessions](AUTOPILOT-LIVE.md) | Setup, consent, saves and reading the screen |
| [Hunts](AUTOPILOT-HUNTS.md) | Finding the code behind a number or an action, and checking it |
| [Tests](AUTOPILOT-TESTS.md) | What was tested, on what, and what only a real game can show |
