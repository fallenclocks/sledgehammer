# Sledgehammer Desktop

A Windows app for looking through a game's project: what was found, which functions were active, what the evidence says, and which goals wait for your decision. It works without a network, an AI model or the running game. Only **Start offline run** makes or changes a project's findings. The rest is for looking, except where you press a button to approve something, commit a table or answer an Autopilot run.

It is a tool for developers. Players do not need it. Projects and reports are private, so keep them, and screenshots of them, on your PC.

## Start it

In the [ready-made bundle](WORKBENCH.md), run `sledgehammer-desktop.exe`. To build it yourself you need the Rust toolchain and the Visual Studio C++ build tools. From the repository's folder:

```powershell
# The Desktop is a workspace of its own (its own Cargo.lock), so `-p` does not reach it.
cargo build --locked --release --manifest-path crates/sledgehammer-desktop/Cargo.toml --target-dir target
$app = '.\target\release\sledgehammer-desktop.exe'
& $app
```

To see it at work without a game, open **Ledger lab** or **Library example**. Both are built in and use invented data. For a whole invented project to click through, follow [the tour](DESKTOP-REFERENCE.md#try-a-project-with-recordings-and-evidence).

## Open from Home

Drop a folder or file into the window, or choose **Open existing…** (Ctrl+O). Nothing runs until you have seen what was chosen.

| You have | Open | What happens |
| --- | --- | --- |
| A saved project | Its folder, or its `project.json` | You see its results at once |
| A framework's source | Its folder, or its [`sledgehammer.toml`](FRAMEWORKS.md) | You pick a profile and the installed game |
| A game with a profile | The game's folder or program | The profile is chosen by the file's name, or you choose |
| Any other game | The game's folder or program | Setup opens, with only the main program selected |

If a folder holds several possible games, open the right program itself. Opening a folder never starts the game.

For a game without a profile, **Copy AI prompt** and **Copy MCP config** give you a text for [an AI assistant](AI-ASSISTANTS.md). Both contain paths on your PC. The game's own texts stay hidden unless you tick **Include local strings & RTTI (--local-context)**.

A framework does not need a `project.json`. Sledgehammer makes that file in your private project folder. Keep it there, and out of the framework's repository.

## Make a project

1. Close the game. Choose **Project setup** and select the installed program. **Selected EXE only** is the usual choice. **Full folder** reads the other files too.
2. Choose a private project folder outside the game's folder. To refresh a project you have, select it and turn on **Resume**. Use a new folder when the game was updated.
3. If you have recordings, observations or an earlier project to compare with, add them under **Advanced inputs**. Give the recordings again each time: without them the new report covers the files only.
4. Choose **Start offline run**, then **Open published project**.

If the program is scrambled on disk, setup says so and offers a command that reads the running game once. [How that works](DESKTOP-REFERENCE.md#create-or-update-a-project).

**Cancel run** stops after the current step, and the last report stays. Do not end the app by force while it works. A partial report opens too: read its warnings, fix the inputs and run again with **Resume**.

### Check a Story Mode project

1. With the RAGE-EXT profile installed, find **Red Dead Redemption 2** on **Home**. Choose **Open project** if you can, and go to step 4. Otherwise choose **Set up RAGE-EXT · Story Mode**.
2. Close the game and select `RDR2.exe`, not the launcher `PlayRDR2.exe`. Look over the directions and the engine pack under **Framework files**.
3. Check the project folder, normally `%LOCALAPPDATA%\Sledgehammer\Projects\rdr2-story`. Choose **Start offline run**, wait for a complete report, and choose **Open published project**.
4. Choose **RAGE-EXT check**, select the same `RDR2.exe`, and choose **Check RAGE-EXT**.

A match says that the files fit together. It does not show that anything works in the game. This check starts neither the game nor a model, and is for Story Mode only.

For Fable, choose **Set up Fable-EXT**, or drop the Fable-EXT source folder. The profile expects `Fable.exe`. Check the real file name before you run it.

## Inspect a project

| I want to | Open | Do this first |
| --- | --- | --- |
| Check what was read | **Overview** | Read the report's status, then filter the files |
| See which functions were active | **Investigations** | Pick a location and read **Next check** |
| See what the evidence says | **Evidence** | Choose **Browse keys**, pick one, then **Explain key** |
| Find a function by name | **Name search** | **Exact** for the exact spelling, **Contains** for a part |
| Compare two versions | **Build comparison** | Select the earlier project, then **Compare builds** |
| See earlier runs | **Saved jobs** | Filter by step or state |

In **Investigations**, *leaf* counts how often the function itself was running, and *stack* also counts what it called. Try **Multiple sessions** and **Most leaf hits** for a long list. A high count tells you where to look. It does not say what the function does.

**Evidence** is empty until a project has observations. [How to add them](DESKTOP-REFERENCE.md#apply-observations).

Keys: **Ctrl+F** goes to the search, **Enter** applies it, **Alt+Left** goes back, **F5** loads the project again.

## Decide on goals

When an AI assistant works on the open project, its finds come to the **Goals Board**.

- **Needs Your Decision** holds what is still unclear. Each card shows what was tried, the other options and how to test them. You can approve, hold or reject it, or ask for a live check.
- **Clear & Ready** holds goals with no conflict and with a test on fresh recordings whose labels [you confirmed](DIFFERENTIAL.md#owner-review-for-a-goal). You can approve them together.

Before anything is saved, Desktop checks every signature against the game's program again. A model cannot approve by itself. The one exception is an Autopilot run, within [the rules you set](AUTOPILOT-APPROVALS.md). [Everything a card means](DESKTOP-REFERENCE.md#live-hitl-approval-inbox-step-3-goals-board).

## Autopilot

If the project has an [Autopilot](AUTOPILOT.md) run, **Autopilot** appears in the side bar. It shows what the run is doing, what it has spent, its latest steps and pictures, and which goals changed.

- When a run wants to start or attach to the game, the request is at the top. Answer **Yes** or **No**. A request that ran out of time cannot be answered.
- **Pause** and **Resume** work at any time. **Stop** asks once and is final.

Desktop never starts the game itself and never sends it input. [What each card shows](DESKTOP-REFERENCE.md#autopilot).

## Other checks

| Button | What it checks |
| --- | --- |
| **Check package** | Whether an [address package](ADDRESS-PACKAGES.md) fits this build and has what your features need |
| **Read diagnostics** | A saved report of a framework's own check, such as `fablex doctor --json` |
| **Open review** | A saved list of behaviour tests after an update |
| **Assistant setup** | Whether the local AI server works, and the settings for your AI app |

These read files that you select and approve nothing. [Details](DESKTOP-REFERENCE.md#optional-local-previews).

## When something goes wrong

- **"os error 2"** means that a path is missing. For saved work, open the folder that holds `project.json`. For a new run, select the installed program itself. If a checker or profile is missing, unpack the whole bundle into a new folder.
- **An old result stays on screen** when the last request failed. Read the error, then press **F5**.
- **To go back to an older Desktop**, close it and start the old program. Projects are not converted.
- **The window does not open** if the graphics driver lacks OpenGL.

Options for scripts (`--smoke`), limits and test commands are in [the reference](DESKTOP-REFERENCE.md).
