# From a game folder to an address library

`sledgehammer-discover library` takes a game's folder and a framework's list of what it wants, such as the player, health, gold and everyone who lives in the world. It finds those things step by step and writes a table of IDs that the framework can merge.

It is one command that you run again and again. Each time it does all it can, and says what comes next: something in the game, such as loading a save, or a decision about what a value means. You can follow it yourself, or let an AI model do it.

It starts no game and writes nothing into it. Developer only: nothing here ships to players.

| I want to | Go to |
| --- | --- |
| Make a private FableExt table from the files, in one go | [Prepare a private FableExt library](#prepare-a-private-fableext-library) |
| Find things in the running game too | [Find things with the game running](#find-things-with-the-game-running) |
| Only look at what a game is | [The folder pass](AUTOPILOT.md#start-with-a-game-folder) |

## Prepare a private FableExt library

On Windows, with the game closed. Keep your Sledgehammer and FableExt checkouts outside the game's folder. From Sledgehammer:

```powershell
$game = 'D:\Games\Example'
$fx = 'C:\dev\fable-ext'
cargo build --release --locked -p sledgehammer-discover -p sledgehammer-autopilot --bins
Push-Location $fx
try { cargo build --release --locked -p fablex-cli --bin fablex } finally { Pop-Location }
python scripts/discovery/prepare.py $game --framework $fx
```

Or from FableExt, where one script builds both tools and does the same. It needs only the Windows PowerShell that comes with Windows, and expects Sledgehammer beside FableExt unless you give it `-Sledgehammer`:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/addrlib/prepare.ps1 $game
```

It reads the files, makes what table it can, and lets FableExt check that table against this exact version of the game. It never touches the running game, calls no model, approves nothing and leaves FableExt's own table alone. If the folder holds several programs that could be the game, it lists them. Choose one with `--exe`.

Add `--watch` (or `-Watch`) for a progress window, if you [built it](PASSIVE-REFERENCE.md#the-second-window).

**The result** is in `current.json`, in the private folder that it prints:

| Status | Meaning |
| --- | --- |
| `empty` | It worked, and the files alone gave no ID |
| `private` | There is a private draft. `table` says where |
| `needs_exe` | Choose the program with `--exe` |
| Anything else | [Look it up](LIBRARY-REFERENCE.md#read-the-result) |

`requests` lists everything FableExt wants, what was found for it, and why something is missing.

If you have snapshots or reviewed recordings of the same version, [add them](LIBRARY-REFERENCE.md#add-evidence-you-already-have).

## Find things with the game running

For offline, single-player games. You need [the list of what is wanted](#the-list-of-what-is-wanted).

```powershell
cargo run --release -p sledgehammer-discover -- library "D:\Games\Example" --want wanted.json
```

Then do what the last lines say, and run it again:

| It says | You do |
| --- | --- |
| Start the game | Start it, load a save in a place with many people, let time run, and add `--loaded` |
| Load a save | The same. The list of names is already read at the main menu |
| Read `candidates.md` | Decide what each thing and value is, and write it into `answers.json` with the reason |
| Read these numbers from the screen | Pass each with `--shown player.gold=417`, `41.25` or `12:16`. Do it again when the number is another |
| Let the player walk | Walk straight ahead and pass `--walks player`, stand still and pass `--stands player`, then walk again ([how](#a-player-without-a-name)) |
| End the game and start it again | A way to the player that only held by chance does not survive this |
| Everything is in `ids.json` | Read `report.md` and add the IDs to the framework's table |

To keep it to the files even when the game is open, add `--offline`. [All options](LIBRARY-REFERENCE.md#options).

You do not have to do this on command. Play as you like while [`sledgehammer-play`](PLAY.md) records, and pass what it learned with `--played`.

### Answer what a value is

`candidates.md` lists for each wanted thing what it could be, best first, and why. Write your choice into `answers.json`, with the reason. What the game does not have goes under `none`, with the reason. Never guess to make the list complete.

### A value without a name

Pass what the screen shows, let the number change in the game, and pass the new one:

```powershell
cargo run --release -p sledgehammer-discover -- library "D:\Games\Example" --want wanted.json --shown character.health=93
```

The places that had both numbers are listed, with the thing that leads to them. Take one as your answer like this:

```json
"values": {
  "character.health": { "kind": 1, "offset": 12, "type": "f32", "why": "had 93 and then 82, as the screen showed" }
}
```

- **The number has to change.** The same number again tells nothing new.
- **A wrong number** is taken back with `--forget`. Then begin again.
- **Pass money as you see it**, such as `41.25`. If the game keeps cents, the answer says `"divide": 100`.
- **Pass a time while time runs**, such as `12:16`, and again when half an hour or more is over in the game.
- **Two places can show the same number**, such as the player's health and a copy for the screen. The command then lets the game save in a frozen copy, and takes the place that the [save is written from](SAVES.md#tell-two-equal-places-apart). If that does not tell, it stays open.

[More on clocks, copies and values far from any thing](LIBRARY-REFERENCE.md#finding-a-value-by-its-number).

### A player without a name

In a large game the player is often one of many people, all of the same kind. What tells them apart is that you can move the player.

1. Walk straight ahead over open ground, and run the command with `--loaded --walks player` meanwhile. Do not turn, jump or stop until it is done.
2. Stand still, and pass `--stands player`.
3. Walk again, and pass `--walks player`.

More rounds help when many people are near. [What it looks for, and how it finds the people too](LIBRARY-REFERENCE.md#finding-the-player-by-walking).

### Why it asks for a restart

Memory is full of pointers, and some lead to the right place only by chance. One start of the game cannot tell those from the real ones. So end the game, start it again, load a save, and walk or pass the number once more. The wrong ways then lead somewhere else.

## When a step finds nothing

A step that found nothing does not end the work. The command says what it means and goes on.

| What happened | What it means |
| --- | --- |
| No types in the program file | Usual. The list in the running game's memory comes later and often has more |
| Types were left out, of a library | The program carries a public library with a list of its own, such as OpenSSL. Its types say nothing about the game, so they are no candidates and speak for no system |
| Names such as `#1A2B3C4D` | The game keeps only a hash of each name. Judge those by the type and by what the value did. The hash stays the same after an update |
| No list of names in the running game | Things have no names. Look at them with `living-world show`, and find the player's values by `--shown` |
| No function saves or loads in the copy | The game may do it on another thread, or only from its menu. [Follow it in the running game](MARKED-SAVES.md) |
| A step failed twice | The command goes on without it. The log with its name says why. When the cause is gone, use `--again` |
| The gate refused to look at the running game | The work goes on with the files only. Nothing here goes around the gate |
| No kind fits a wanted thing | Load a save where it is there. For people that is a town, not a cave |

## How far to trust an ID

`ids.json` is the table. `report.md` sorts its IDs by what they rest on:

| | What it means |
| --- | --- |
| **Proven** | The running game had the numbers that its screen showed, twice and with different numbers. The way there counts too |
| **At a proven place** | The place holds after a restart or comes from the game's own list. What it means is somebody's judgement |
| **Lead** | Try it in the game before anything relies on it |

An ID without a signature works for this version of the game only. After a patch, run the command again on the new version. It starts afresh there, and your old `answers.json` says which names meant what.

## The list of what is wanted

A framework keeps this file. It holds no addresses and nothing from a game, so it can be public and written before the game is out.

```json
{
  "schema": "sledgehammer.wanted/1",
  "game": "example",
  "things": {
    "player": { "about": "The player's character", "words": ["player", "hero"], "not": ["camera"],
                "one": true, "root": "world.player", "need": "must" },
    "residents": { "about": "Everyone who lives in the world", "words": ["resident", "npc"],
                   "root": "world.population", "list": "residents" }
  },
  "values": {
    "player.gold": { "about": "The player's gold", "of": "player", "words": ["gold", "money"],
                     "item": "example:gold", "need": "must" },
    "resident.name": { "about": "The resident's name", "of": "residents", "words": ["display name"],
                       "record": "name" }
  },
  "functions": {
    "game.save_game": { "about": "Writes a save file", "words": ["save game"], "need": "must" }
  }
}
```

`words` are what the game's own names can contain, and `not` are words that speak against it. A text with a space needs all of its words. `need` is `must`, `should` or `nice`; the command only insists on an answer for the first two. `reads` and `item` name what the framework calls the value in its recipes, and `list` with `record` puts it into the records of many things. `moves` says whether a thing walks about, as people do and towns do not, which tells them apart when the game has no names.

## Limits

- **Large games are hard.** Two tries of this command on a large commercial game found the clock, but neither the money nor the player. The other measurements are from small games. [The results](LIBRARY-REFERENCE.md#measured).
- **Only functions about saves are found without names**: the one that saves, the one that loads, and leads for when the world is ready ([how, and what it misses](SAVES.md#limits)). All others are listed by the names that the game gives them. Without a name, they have to come from [marked saves](MARKED-SAVES.md), [a frozen copy](FROZEN.md) or [Autopilot goals](AUTOPILOT.md), and go into `answers.json` by hand.
- **Somebody has to start the game and load a save**, once and then once more after a restart. The command only watches.
- **The right name does not prove the meaning.** `health` can be the health of the thing that the player last hit. That is why the screen is asked.
- **Values that the game keeps scrambled in memory** are not found by the screen's number. Nor are those that only a long way leads to: more than three objects for a number, more than two for the player.
- **A thing in a list gets no way.** When the program only leads to the player as one entry of a long list, and which entry it is changes, no fixed way holds.
- **Windows only** for the running game, 64-bit, single player.

What you get is private. `candidates.md` holds names from the game. `report.md` holds only the framework's own IDs.

How each step works, the options and the measurements are in [the reference](LIBRARY-REFERENCE.md).
