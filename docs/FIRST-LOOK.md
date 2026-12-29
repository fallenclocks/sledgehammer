# The first look at a new game

`sledgehammer-discover first-look` is the first command for a game that nobody has mapped. It reads the game's files, answers the questions that decide how the game is best opened up, and lists Sledgehammer's methods in the order in which to try them.

It starts nothing and changes nothing. It works on any system. Developer only: nothing here ships to players.

## Use it

```powershell
cargo run --release -p sledgehammer-discover -- first-look "C:\path\to\the game" --out .sledgehammer-local\first-look.json
```

| Option | Meaning |
| --- | --- |
| `--exe <path>` | The main program, when the choice is not clear. Among several that are no helpers, the one called like the folder is taken, or one that is at least four times larger than the next |
| `--save <path>` | A save, or a folder with saves. Without it, the newest save is looked for in the folders where games keep them, by the names of the game's folder and program |
| `--no-save` | Do not look for a save |
| `--pack <pack.json>` | An [engine pack](../packs/README.md) besides those that Sledgehammer ships, repeatable |
| `--minutes <N>` | Begin no further program file after this time (default 5) |
| `--counts` | Print no names and no paths, for a report that others may see |
| `--out <report.json>` | Write the report (`sledgehammer.first-look/1`) |
| `--json` | Print the report instead of a summary |

The report holds paths of one PC and names of the game's files. Keep it private, like every other report.

## What it answers

| Line | Question | How it is decided |
| --- | --- | --- |
| Program | Which file holds the game's code? | A small main program only starts the game. The code is then in the largest library outside the folders of the engine and its plugins. |
| Code | Can it be read? | Every longer function is checked for bytes that look random, so a program with only a part of its code scrambled is noticed too. Packed or encrypted code is only reported, never unpacked. |
| Engine | Is there an engine pack? | As with `identify` |
| Database | Is there SQLite, and are there open databases? | [The list of functions](SQLITE.md) that SQLite carries, and the first bytes of every file |
| Type list | Does the program name its own types and fields? | [`types`](GAME-TYPES.md#from-the-program-file) on every program file |
| Type maps | Does the game ship a map of its types for people who write mods? | Files ending in `.usmap`, and an archive called `Headers` |
| Function names | Where do functions have names? | Tables with names, exported C++ names, [logs and assertions](SELF-NAMES.md), the compiler's class names, symbol files beside the program |
| Scripts | Is there a script system? | Texts that known systems leave in a program, and script files in the folder |
| Save | Can a save be read? | The first bytes, a trial at unpacking zlib data, and how dense the bytes are |

Lists of types and names in widespread libraries, such as OpenSSL, are not counted.

## The order of methods

1. What the game itself keeps open: databases and scripts.
2. What it names: Unity metadata, types, functions in tables, exported names, logs.
3. What has to be worked out from the code: named classes, [pieces](PIECES.md), [classes and members](CLASSES.md).
4. What needs the running game: [marked saves](MARKED-SAVES.md), [a frozen copy](FROZEN.md), a list of types in memory, and [the world while it runs by itself](LIVING-WORLD.md).

Each step says what was found that speaks for it, and gives the command. An anti-cheat in the folder comes before everything else.

When the code is packed or encrypted on disk, the first step says to leave it alone, and no step reads it from the running game. When only a part of it is, the first step says how much, the steps that read files stay, and the same steps in the running game are left out. In both cases the list of types can still be read [from the game's data alone](GAME-TYPES.md#from-the-games-data-alone).

To go on from here to a framework's table of IDs, use [`library`](LIBRARY.md). It takes the same folder and runs these steps by itself.

## Limits

- **"None found" is no proof.** The files do not show it, and the running game can still have it.
- **A mark of a script system says that it is there**, not that the game's rules are written in it.
- **The save is a guess** when it was found by name. It is the newest file whose path says that it is a save, or else the newest of several numbered files. Settings and lists of saves are passed over by their names and size. Give it with `--save` to be sure.
- **Archives are only counted.** A database or script inside one is not seen.
- **64-bit Windows programs only.** Code that runs on .NET is not looked at.
