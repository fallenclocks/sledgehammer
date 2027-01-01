# Let an AI assistant use Sledgehammer

New to Sledgehammer? Read [Start here](START-HERE.md) first.

`sledgehammer-mcp` lets an AI model you already use, such as Claude Code, Codex, Gemini CLI or Antigravity, ask Sledgehammer about a game. The model asks through MCP, a standard way for AI apps to call local tools. Everything runs on your PC, and none of it is needed for discovery without a model.

There are four ways to use it. They offer different tools, so set up only the one you need.

| I want the model to | Use |
| --- | --- |
| Look into a new game from its folder | [`--game-dir`](#start-with-a-game-folder) |
| Explain a finished project, and nothing more | [`--assistant-project`](#open-a-read-only-project) |
| Work through a project's goals, also in the running game | [`--goals-project`](#work-through-a-projects-goals) |
| Work from a terminal, without MCP | [The bundled skill](#use-the-terminal-instead) |

Every answer, limit and message is described in [the reference](AI-ASSISTANTS-REFERENCE.md). To let a model run a whole session by itself, use [Autopilot](AUTOPILOT.md).

## Start with a game folder

For a Windows x64 single-player game. Close the game first, and run this from a folder outside the installation. In the portable workbench, set `$mcp` to `'.\sledgehammer-mcp.exe'` and skip the build.

```powershell
cargo build --release --locked -p sledgehammer-mcp
$mcp = '.\target\release\sledgehammer-mcp.exe'
& $mcp --game-dir 'D:\Games\Example' --client-config claude
```

This prints the settings to paste into your AI app. It starts nothing and changes no settings itself. Choose `claude`, `codex`, `gemini`, `antigravity` or `generic`. Add the printed entry, named `sledgehammer_game`, beside the entries your app already has, then restart or reload the app. The entry holds paths on your PC, so keep it private.

Then ask, for example:

> Use Sledgehammer on this closed game. How does it save progress? Stay offline. Check whether a competing explanation like settings writes fits the evidence. Report what you verified, what remains uncertain and the next test.

The first call starts reading the game's files. The model gets progress until the project is ready. If the folder holds several programs, it lists them and asks which one is the game. That choice stays until you reconnect.

By default the model does not see the game's own texts and class names. Add `--local-context` to show them, and to add three more tools (`decompile_target`, `plan_live_check` and `export_preview`). What the model sees can go to its provider.

This way never starts the game, and it cannot approve or export anything. For "here is the install, build the FableExt library", use [the offline preparation command](LIBRARY.md#prepare-a-private-fableext-library) instead.

## Open a read-only project

The narrowest way: two tools that explain a finished project and change nothing.

```powershell
cargo build -p sledgehammer-mcp
$mcp = ".\target\debug\sledgehammer-mcp.exe"
$project = "C:\Private Research\Synthetic Project"
& $mcp --assistant-project $project --describe
& $mcp --assistant-project $project --client-config claude
```

Read the description, then add the printed entry, named `sledgehammer_research`, to your app. The guides for [Claude Code](https://code.claude.com/docs/en/mcp), [Codex](https://developers.openai.com/codex/mcp/) and [Antigravity](https://antigravity.google/docs/cli/mcp/) say where it goes.

| Tool | What the model gets |
| --- | --- |
| `explain_evidence` | What the project holds, and the evidence for each sampled location, with citations |
| `next_experiment` | A competing explanation, what to compare, and which result would speak against the idea |

Try "Which citations support the first candidate, which come from the same recording, and what evidence is missing?"

The entry is tied to the project as it is now. After you change the project or publish a new report, print a new entry. Until then the old one is refused, so the model cannot quote old evidence as current.

[Desktop](DESKTOP.md) can set this up too: open **Assistant setup**, turn on **Show tool activity in Desktop** and choose **Run local check**. The check needs no AI app. A pass says only that Desktop and the local server can talk to each other.

## Work through a project's goals

For a private project with a list of goals (`goals.json`).

```powershell
$mcp = ".\target\release\sledgehammer-mcp.exe"
$project = ".\.sledgehammer-local\my-game\project"
$exe = "C:\Games\MyGame\MyGame.exe"
& $mcp --goals-project $project --exe $exe --describe
& $mcp --goals-project $project --exe $exe --client-config claude
```

The model can read the goals, search the program, look at functions and structures, and propose a place for a goal. Each proposal needs evidence and a check of a rival explanation. A proposal becomes a lead, never an approved result: only you approve.

- Add `--live` to let the model use a running single-player game. It is refused for engines that must not be probed.
- Add `--redact` to hide the game's texts, class names and registered names. They are shown by default in this mode.
- `--autopilot <run folder>` serves the model of an [Autopilot](AUTOPILOT.md) run. Autopilot adds it by itself.

If a goal needs a test with recordings, [only you can confirm the labels](DIFFERENTIAL.md#owner-review-for-a-goal). A model must never do that for you.

## Use the terminal instead

A coding assistant that can run commands needs no MCP setup. Install the bundled skill, or print a prompt to paste:

```powershell
$tool = ".\target\release\sledgehammer-discover.exe"
& $tool skill install --target claude
& $tool goals agent-prompt --project $project --exe $exe
```

The targets are `agents`, `claude`, `codex` and `antigravity`. The skill starts with `sledgehammer-discover game` and goes on with `sledgehammer-discover goals`. All its commands are in [the reference](AI-ASSISTANTS-REFERENCE.md#the-goals-commands). Use MCP when you want the live game, hidden names that a shell cannot get around, or tool activity in Desktop.

## Limits

- **Your AI app may send answers to its provider** and keep them. Answers never hold the program's bytes, disassembly or decompiled code, but addresses and counts can be sensitive too.
- **Other tools you gave the model are not covered.** A model with a shell or file access can read more than Sledgehammer shows it.
- **A match finds code, not its meaning.** That a function is the only match does not prove that it saves the game.
- **A model's own claims stay claims.** Only checks that Sledgehammer ran count as checked.
