# Start here

This page takes one game from an install folder to a named function, and finds that function again after an update. It needs no running game, no AI account and about ten minutes, most of it for the first build.

The example is [Warzone 2100](https://wz2100.net), a free, open-source strategy game. You can repeat every step with the same files, or use a single-player game you own.

## 1. Build the tool

You need [Rust](https://rustup.rs) and, on Windows, the C++ build tools of Visual Studio. Run this in the folder of this repository:

```powershell
cargo build --release --locked -p sledgehammer-discover
$tool = '.\target\release\sledgehammer-discover.exe'
```

For the example, download `warzone2100_win_x64_archive.zip` of versions [4.7.0](https://sourceforge.net/projects/warzone2100/files/releases/4.7.0/) and [4.6.3](https://sourceforge.net/projects/warzone2100/files/releases/4.6.3/), and unpack them:

```powershell
$new = 'D:\Games\Warzone 2100 4.7.0'
$old = 'D:\Games\Warzone 2100 4.6.3'
```

## 2. Give it the game's folder

```powershell
& $tool first-look $new
```

This only reads files. It took 4 seconds and printed this (shortened):

```text
Program          the game's code is in the main program (bin/warzone2100.exe)
Code             readable, 23886 functions
Engine           not recognised
Database         SQLite 3.49.2 in the program, 0 open database files
Type list        none found
Function names   387 from tables, 0 exported with their class, 1640 from logs, 0 named classes, ...
Scripts          QuickJS; script files: none

Try first, with the game closed:
  1. Look up functions by the names that tables give them: ... They are not in the file with the
     game's code, so they can be a library's
  2. Find the functions that the game hands to its scripts: marks of QuickJS
  3. Take the names from assertions and logs: 1640 functions say their own name
     sledgehammer-discover self-names "...\bin\warzone2100.exe" --book names.json
```

Two lines matter most:

- **Code** says whether the file can be read at all. If it says packed or encrypted, only some of the tools will work.
- **Try first** lists what suits this game, with the command to run. Here the third entry stands out: 1,640 functions still say their own name in log messages.

## 3. Follow a suggestion

Warzone calls its money "power". Look for it among those names:

```powershell
& $tool self-names "$new\bin\warzone2100.exe" --find power
```

```text
1640 sure names and 1218 leads from 223 source files (23886 functions looked at)

power: 30 functions
  0x002DE180  usePower  power.cpp:208
  0x002DE240  addPower  power.cpp:215
  0x002DEBD0  is or contains setPower (other functions say this name, too)
  0x002DECE0  getPower  power.cpp:339
  ...
```

`0x002DE240` is where `addPower` starts, counted from the start of the program. A line with "is or contains" is only a lead: the name may belong to a smaller function that the compiler built into this one.

## 4. Find it again after an update

An update moves nearly everything. In version 4.6.3 the same function is at `0x002E3480`. Compare the two programs:

```powershell
& $tool match-builds --old-exe "$old\bin\warzone2100.exe" --new-exe "$new\bin\warzone2100.exe" --out-report match.json
```

```text
matched 31777/32817 (96.83%), ... ambig=964, unmatched=76
```

`match.json` lists every pair. It holds addresses as plain decimal numbers, and leads from 3028096 (`0x2E3480`) to 3007040 (`0x2DE240`), which is `addPower` in the new version.

The names let us check the rest. 1,520 functions say the same sure name in both versions, and almost all of them moved. The comparison paired 1,514 of them correctly, one wrongly, and left five open. That is a good result on an easy case: the comparison also uses the texts that hold these names. For a harder test see [the results in the README](../README.md#does-it-survive-a-patch).

## What you have now, and what you don't

You have a name and an address for one version. **That is a lead and not yet a fact.** Nothing here has shown what `addPower` does when the game runs, or how to call it safely. Before a framework may use an address, it needs [a test and a review](INVESTIGATIONS.md).

Many games also give away less than this one. With no names in the file you need the running game, and the tool tells you so.

## Where to go next

Pick the line that fits. Each leads to one guide.

| I want to | Go to |
| --- | --- |
| Let my AI model investigate the game | [AI assistants](AI-ASSISTANTS.md#start-with-a-game-folder) |
| Fill my framework's table of IDs | [From a game folder to an address library](LIBRARY.md) |
| Play normally and have the tool work out what changed | [Learning from normal play](PLAY.md) |
| Collect everything the files offer in one private project | [The folder pass](AUTOPILOT.md#start-with-a-game-folder) |
| Click instead of type | [The Windows app](DESKTOP.md) |
| Ask one specific question | [The question table](../README.md#ask-a-game-a-question) |
| See what every command does | [Finding things in a game](FINDING-THINGS.md) |

Keep reports about a commercial game on your own PC. They hold its names and texts, which [must not be shared](../CLEAN_ROOM.md).
