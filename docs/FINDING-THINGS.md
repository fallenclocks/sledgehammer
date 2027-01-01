# Finding things in a game

Which command answers which question. Everything here is for developers and stays on your PC.

**New here?** Read [Start here](START-HERE.md) first. To hand over a whole game folder, use [the folder pass](AUTOPILOT.md#start-with-a-game-folder), or let [an AI model](AI-ASSISTANTS.md#start-with-a-game-folder) drive it.

`sledgehammer-discover help` lists all commands and options. In the examples, the program is run as `sledgehammer-discover`. From a checkout, write `cargo run --release -p sledgehammer-discover --` instead.

## From the files, with the game closed

| I want to know | Use |
| --- | --- |
| What kind of game this is, and what to try first | [`first-look`](FIRST-LOOK.md) |
| Which systems it has, such as gold, shops or family | [`library`](SYSTEMS.md), which writes `systems.md` |
| The names of functions that the program gives away in its logs | [`self-names`](SELF-NAMES.md) |
| The game's own names for its data, and where each field lies | [`types`](GAME-TYPES.md) |
| The names of its classes and lists of choices | [`type-names`](TYPE-NAMES.md) |
| Who else uses this field, or this class | [`who-uses`, `classes`](CLASSES.md) |
| Which functions belong together | [`pieces`](PIECES.md) |
| Whether the game has a database inside | [`sqlite`](SQLITE.md) |
| Which functions use a certain text | `find <game.exe> <text>` |
| Everything the program shows of itself, in one file | `catalog <game.exe> --out <file>` |
| All of it in one report that I can search | [`run`](OFFLINE-INDEX.md) |

## From the running game

For offline, single-player games. Each guide says what it does to the game.

| I want to | Use |
| --- | --- |
| Learn values while I play as I like | [`play`](PLAY.md) |
| Map people, homes and families while nobody plays | [`living-world`](LIVING-WORLD.md) |
| Find what changes a number, with one paused screen | [`frozen`](FROZEN.md) |
| Find the functions that save and load the game | [`saves`](SAVES.md) |
| Find the code that loads a value, from an edited save | [`goals watch marked`](MARKED-SAVES.md) |
| Use the file tools on a game whose code is scrambled on disk | [A snapshot](SNAPSHOT.md) |
| Go from files to snapshot to recording, step by step | [Passive discovery](PASSIVE.md) |
| Let an AI model play listed steps by itself | [Run directions](../run-directions/README.md), [Autopilot](AUTOPILOT.md) |

## To a table of IDs

| I want to | Use |
| --- | --- |
| Get from a game folder to a table for a framework | [`library`](LIBRARY.md) |
| Test what a function does | [Labelled trials](DIFFERENTIAL.md), [investigations](INVESTIGATIONS.md) |
| Look closer at one function | [`structure`, `decompile`](STRUCTURE.md) |
| Check names that a model suggested | [The naming guide](NAMING-REVIEW.md) |
| Hand reviewed addresses to a framework | [Address packages](ADDRESS-PACKAGES.md) |

## After an update

| I want to | Use |
| --- | --- |
| Match the functions of two versions | [`match-builds`](STRUCTURE.md#match-two-versions) |
| Repair the addresses in my table | [`patch-diff`](AGREEMENT.md#when-you-prepare-for-an-update) |
| Find a world's things again | [`living-world`](LIVING-WORLD.md) |
| Practise an update, with counts only | `drill <old.exe> <new.exe>` |

## Smaller commands

These answer one narrow question each. All of them read files only, except that `propagate` also writes leads into your project.

| Command | What it tells you |
| --- | --- |
| `self-check <game.exe>` | Whether discovery works on this program: it samples functions, proposes signatures for them and checks that they lead back |
| `rtti-trust --exe <game.exe>` | Whether the class names in the program can be relied on for matching. Scrambled names count only with `--against <other.exe>`, when they repeat in a second build |
| `fog --exe <game.exe>` | Where reading the file has to stop without guessing: jumps and calls whose target is worked out at run time, and bytes that do not decode |
| `propagate --project <dir> --exe <game.exe>` | Which other functions handle the same type, starting from the goals you have already observed or approved. The results are leads and approve nothing |
| `lifecycle <os-events.json>` | Which function stands for a save, or for a load with `--kind load`, from the file accesses in a recording. `--test` checks the choice on a second session |
| `import-marks --marks <session.jsonl> ...` | Nothing by itself: it turns a framework's marks of when an action happened into a plan for [labelled trials](DIFFERENTIAL.md) |

## From a lead to a reviewed ID

What a command finds is a lead. A framework may use it only after these steps:

1. **Find** a candidate, and a rival that could also be the answer.
2. **Fix a prediction** before you test it, with what would prove it wrong.
3. **Test it** on a fresh recording. [How](DIFFERENTIAL.md).
4. **Review it.** A person checks what the function or field is, who owns it and how it is used. [How](NAMING-REVIEW.md#produce-private-review-candidates).
5. **Package it**, and let the framework check the package against the exact version of the game. [How](ADDRESS-PACKAGES.md).

Knowing where a function is does not tell you how to call it. That is part of the review.

## What you may share

`survey`, `drill` and the printed summary of `catalog` hold only counts, and are safe to paste into an issue. So is a report's `counts.json`. Everything else can hold the game's own texts and names. Keep it on your PC.

How the main commands work, name books, and live recording are in [the reference](FINDING-THINGS-REFERENCE.md).
