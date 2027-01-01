# From a game folder to an address library

`sledgehammer-discover library` takes the folder of a game and a framework's list of what it wants, such as the player, health, gold and everyone who lives in the world. It runs the steps that find those things, one after another, and writes a table of IDs that the framework can merge.

It is one command that you run again and again. Each time it does everything that it can do now, writes down what came of it, and says what comes next. That is either something in the game, such as loading a save, or a decision about what a value means. An AI model can follow it from start to end. So can a person.

It starts no game and writes nothing into it. Developer only: nothing here ships to players.

## Prepare a private FableExt library

On Windows, keep the trusted Sledgehammer and FableExt checkouts outside the installation. From Sledgehammer, build the two tools once. Omit `--watch` for terminal-only progress. The [optional Blood viewer](PASSIVE.md#build-once) can be built separately.

```powershell
$game = 'D:\Games\Example'
$fx = 'C:\dev\fable-ext'
cargo build --release --locked -p sledgehammer-discover -p sledgehammer-autopilot --bins
Push-Location $fx
try { cargo build --release --locked -p fablex-cli --bin fablex } finally { Pop-Location }
python scripts/discovery/prepare.py $game --framework $fx --watch
```

With the companion script installed in FableExt, `powershell -NoProfile -ExecutionPolicy Bypass -File scripts/addrlib/prepare.ps1 $game -Watch` from that checkout builds both tools and runs the same procedure. It needs only the Windows PowerShell that comes with Windows. The script expects a sibling Sledgehammer checkout unless you give it `-Sledgehammer`.

The first run selects a supported executable, inventories the installation and checks FableExt's wanted IDs and engine pack. It runs `library --offline`, then `fablex addrlib validate` and `readiness` against that exact executable. It never starts or attaches to a game, records, sends input, contacts a model, approves an ID or changes the consumer's shipped table. If the selection is ambiguous, pass `--exe` with the intended executable inside the installation.

When several programs look equally likely, the terminal lists relative paths. In JSON, use `candidates` and `candidate_count`. If `next_offset` is a number, rerun with `--candidate-offset <number>` to see the next page. Supply `--exe <relative-path>` by itself to make a selection. No candidate is selected simply because it appears first.

### Add evidence you already have

The following are separate invocations. Skip any stage where the reports are unavailable. A folder path by itself gives no permission to capture a snapshot or play.

```powershell
python scripts/discovery/prepare.py $game --framework $fx --menu $menuFolder
python scripts/discovery/prepare.py $game --framework $fx --idle $idleFolder
python scripts/discovery/prepare.py $game --framework $fx --review $firstReview --review $secondReview
python scripts/discovery/prepare.py $game --framework $fx --recordings $chosenFolder --json
```

- `--menu` and `--idle` take saved snapshot folders or `types.json` reports. Supply them for the matching build only. Matching report bytes count once. A changed report requires an explicit replacement.
- `--review` takes a completed review directory containing `sources.json`. `--recordings` opts a specific directory into scanning for finished `passive-play-*` sessions with the matching build and one unambiguous review. Explicit review paths and selected roots are remembered for that build. Later calls check them again even without options. Avoid choosing a folder that contains unrelated experiments.
- `--json` emits one result to stdout on completion. Progress goes to stderr. Use `--workspace` for a separate private evaluation. For other consumers use `--want` with the manifest, any additional `--pack` options and a compatible `--fablex` validator.

### Read the result

Use `current.json` in the printed private workspace. The `requests` map identifies every requested role, its acceptable IDs, the IDs present and a reason for any gap. `required` and `covered` count mandatory roles once, even when a getter and a field could both satisfy a request. System suggestions have a separate count. `verified` stays zero. A valid table can be empty and the consumer's readiness check can still reject it.

For a moving object, `supporting_ids` lists the root and intervening pointers needed to reach a field. Each read must reproduce the same complete path on a restart and a holdout. Support IDs never increase coverage or establish that a root is the player. The reader checks the field type and offset, each pointer offset, the getter and its numeric scale. Automatic drafts omit item-changing recipes.

| Status | Meaning | Exit |
| --- | --- | --- |
| `empty` | The tools completed, with no supported private reads. | 0 |
| `private` | `table` names a private draft relative to the workspace. Check its build and digest before reviewing it. | 0 |
| `blocked` or `unavailable` | Restore inconsistent evidence or supply the validator. No active draft is available. | 2 |
| `needs_exe`, `no_exe`, `paused`, `stopped` or `preparing` | Resolve selection, respect the owner decision or follow the active scan. | 2 |
| `failed` | Check the diagnostics. A second writer cannot replace an active run's result. | 1 |

The default home is `.sledgehammer-local/preparation/<installation>`. Treat earlier build directories and table files as history. A patch starts fresh, and a conflicting or missing launch withdraws the active table. Keep `kickoff.json`, the review ledger, `questions.json`, validator logs and all paths local. The monitor reads counts, phase names and one optional check from `status.json`. Candidate reads and supporting IDs appear separately. Executable paths stay out of the viewer. For a reproducible test without a real game, use the [two-build comparison](DISCOVERY-REHEARSAL.md#repeat-the-folder-test).

## Use it

For a first look without a manifest, use [folder discovery](AUTOPILOT.md#start-with-a-game-folder). With an existing manifest, `library <folder> --want wanted.json --offline --json` limits the command to files and supplied reports even when the game is open. Options that would observe a running process are refused in this mode. The JSON result includes `next.do` and `next.text`. A suggested follow-up can require later live access.

For completed recordings, [combine the original reviews](PASSIVE.md#combine-completed-reviews). The wrapper supplies `--evidence` with a private work directory, the exact manifest, `--offline` and each matching `--played` report. Ambiguous owners, unrecognized labels, approximate matches and alternative fields cannot issue a draft. The reader checks the observations and the original report digests again. Keep the resulting private table separate from production tables.

The strongest field observation is separate from a system's confidence. A display copy can track a value through many changes. Distinct matching fields remain alternatives. Multiple ways to the same field can count as one when the live observations have actually resolved them together and their numeric representation agrees. Later divergence removes that support.

For a guided investigation with live observations, start with the following command.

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
| Let the player walk | Walk straight ahead and pass `--walks player`, stand still and pass `--stands player`, then walk again ([below](#a-player-without-a-name)) |
| End the game and start it again | A way to the player that only held by chance does not survive this |
| Everything is in `ids.json` | Read `report.md` and add the IDs to the framework's table |

| Option | Meaning |
| --- | --- |
| `--want <wanted.json>` | What the framework wants (`sledgehammer.wanted/1`, [below](#the-list-of-what-is-wanted)) |
| `--work <folder>` | Where to write. The default is `.sledgehammer-local/library/<program>-<build>`, so another version of the game starts afresh |
| `--loaded` | The game runs, a save is loaded, and time runs |
| `--shown <id>=<number>` | What the game's screen shows for this ID right now (repeatable): a number, an amount such as `41.25` or a time such as `12:16` |
| `--walks <thing>`, `--stands <thing>` | Somebody lets this thing walk straight ahead, or stand still, right now (only for a thing that is `one`) |
| `--played <learned.json>` | Take in where [a session of normal play](PLAY.md) found the numbers (repeatable) |
| `--accept <system>` | Take the values of [a system that it found](SYSTEMS.md#from-a-system-to-the-table) into the table, or `all` that are at least likely (repeatable) |
| `--forget <id>` | Drop the numbers that were shown for this ID, or the walks of this thing, when one of them was wrong (repeatable) |
| `--exe`, `--pid`, `--pack` | Which program, process and [engine pack](../packs/README.md), when the choice is not clear |
| `--copy <how>` | How to read the running game, as for [`living-world`](LIVING-WORLD.md#use-it) |
| `--again <step>` | Do a step again, such as `world` |
| `--types <list.json>`, `--world <map.json>` | Take in what [`types`](GAME-TYPES.md) or [`living-world`](LIVING-WORLD.md) wrote elsewhere |
| `--json` | Print what comes next for a program (`sledgehammer.library-next/1`) |

With `--json`, stdout contains one JSON document. Keep stderr separate for progress and diagnostics, including during `--shown` and `--played`. The `screen_matches` object summarizes each search by wanted ID. It counts distinct readings and candidate descriptions, including mapped fields and paths. Several descriptions can lead to the same field.

- `ambiguous` means multiple candidates remain and the last comparison did not establish that they read the same field in the same format. Compare them in another scene or while the display is closed.
- `unique_match` means one field matched and changed with the display. A discovered path must also survive a restart. Both flags can be false while evidence is missing. A match alone cannot establish who owns the field or whether it is safe to use.
- `ids` counts emitted table entries. A single request can need several entries. Check the missing requests and evidence in `report.md` before estimating coverage.
- If `next.do` is `resume`, repeat the command without `--walks` or `--stands`. The movement observation deferred a slower step.

Everything it writes stays on your PC. `candidates.md` holds names from the game. `report.md` does not, only the framework's own IDs.

## What it does

1. **The files.** It takes the [first look](FIRST-LOOK.md), then the types, members and functions that the program file names. Some games have their whole list of classes and members ready in the program file, and then it is read here, before the game runs. An anti-cheat in the folder ends the work here.
2. **The names.** At the main menu it reads the game's own list of classes and members, [from its data alone](GAME-TYPES.md#from-the-games-data-alone) and then with its code. A game with scrambled code only gets the first.
3. **The world.** With a save loaded, it [maps the world](LIVING-WORLD.md): the kinds of things, what each value does, who belongs to whom, and the [way from the program to each of them](LIVING-WORLD.md#ways-from-the-program).
4. **The candidates.** It joins the names with the map. A kind of thing without a class name gets one when its size and places fit one of the game's types clearly better than any other. The page says so, because that is a guess. For each wanted entry it lists what it could be, best first, and why.
5. **Saving and loading.** It lets the game's functions [save and load in a copy](SAVES.md), as soon as a number of the player is passed or after the second start. No save on the disk is changed.
6. **The systems.** It names [the systems that the game has](SYSTEMS.md), such as money or relationships, without being asked for any, and says how sure it is.
7. **The table.** Your answers become IDs: a global for each way, a field for each step and value, a signature where the program's code surely uses the place, and the recipes that say how to read it.
8. **The proof.** A number from the screen has to stand at the place that the table says. After a restart, the way has to lead there again.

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

**A value without a name** is found by what the screen shows. Pass `--shown character.health=93`, let the number change, and pass the new one. The places that had both are listed, with the thing that leads to them. That also tells which thing is the player. Take such a place as an answer with `kind`, `offset` and `type` in place of `class` and `field`:

```json
"values": {
  "character.health": { "kind": 1, "offset": 12, "type": "f32", "why": "had 93 and then 82, as the screen showed" }
}
```

- **The number has to change.** The same number again tells nothing new. Spend some money or let a minute pass first.
- **A number that no place has takes nothing away.** The numbers before it stay. If one of those was wrong, begin again with `--forget`.
- **Money can be kept in cents.** Pass the amount as the screen shows it, `41.25`. If the game has 4125 there, the answer says `"divide": 100`.
- **Pass a time as the screen shows it, while time runs.** The command then watches the places for 24 seconds, or 48 when nothing runs, and keeps every one that runs on evenly and faster than real time. Pass the time again when half an hour or more is over in the game. A clock that is less than five times as fast as real time can be missed. A clock of 12 hours is fine, and so is one that runs on for up to ten minutes while you type. An hour with its minute behind it is listed first and has `"minutes_behind": true` in its answer.
- **A game can keep copies of a value.** A player and the interface may show the same health even after a restart. A tie stays open. The library keeps alternative routes so that a later comparison can reveal if they split. A candidate cannot inherit a tied search's readings as proof.
- **Some values stand in the program's own data**, often the clock. No thing leads to them, so the answer has a `global` in place of a kind: `"world.time_of_day": { "global": "0x23960", "type": "i32", "why": "..." }`. FableExt can read such a number, but not write it, and an item such as the gold needs a place in an object.

- **A number can be where the map does not lead**, such as in the wallet of a player who is one of many people. So the first number is also looked for in all of the game's memory, and each further one where all before it were. When few places are left, the command looks for the [ways to them](#ways-that-hold-by-chance). The answer then has a `global` with `steps`.

This reads the game while it runs, without a copy of its memory. The first number looks at everything, and later ones only at the places that are left.

**Nobody has to do this on command.** Play as you like while [`sledgehammer-play`](PLAY.md) records it, and pass what it learned with `--played`.

### A player without a name

In a large game the player is often one of many people, all of the same kind. What tells them apart is that you can move the player.

1. Walk straight ahead over open ground, and run the command with `--loaded --walks player` meanwhile. Do not turn, jump or stop until it is done.
2. Stand still, and pass `--stands player`.
3. Walk again, and pass `--walks player`.

The command looks for three numbers in a row that move like somebody who walks, and drops everyone who does not stop and go when you do. More rounds of standing and walking help when many people are near. From what is left it looks for the ways from the program, through at most two objects. Each way is a `global` with `steps`, and goes into the answer in place of a `kind`:

```json
"things": {
  "player": { "global": "0x3a040", "steps": [16], "why": "walked and stood when I did, also after a restart" }
}
```

**The walk also tells who the people are.** A large game keeps them in a pool: one block of memory with room for a fixed number, and a row of bytes that says which places are free. When the player is in one, the kind of thing in that pool goes to the top of the candidates for whatever `moves` and is many. The table then has a list with `flags` and `free`, which FableExt reads.

### Ways that hold by chance

Memory is full of pointers, and some lead to the right place only because two things happen to lie side by side. **One start of the game cannot tell those from the real ones.** So the command offers no such way until you end the game, start it again, load a save, and let the player walk and stand once more, or pass the number once more. The ways that are wrong then lead somewhere else.

Addresses are kept in `traces.json` while the game runs. They are worth nothing in its next start, and are dropped then.

What the game does not have goes under `none`, with the reason. Never guess to make the list complete.

## How far to trust an ID

`report.md` sorts the IDs by what they rest on:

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

## Measured

**On a large commercial game with scrambled code, the first try gave no ID.** The steps ran without trouble: the names took 142 seconds and the world 97, with 9,100 kinds of things, ways to 342 of them and at most 5.5 GB of memory. But the game's names were not read, and the search by screen numbers did not look at the program's own data, where the clock is, nor for money in cents. It does now. In a copy of that game's memory, one amount of money left 7 places, with both known ones among them. The time alone fitted 51,755 places, and that is why the command now watches a clock run. That leaves 50 places after the second time, with the right one second.

**A second try, with somebody playing in a town, found the clock.** Two times from the screen were enough for the command to offer the right place, and it was the same place after a restart. The money it missed, and it could not tell the player from 134 others. That is why it now [follows numbers through all memory](#when-a-step-finds-nothing) and [asks for a walk](#a-player-without-a-name). On a copy of that game's memory, with the player's true place known from work by hand:

- **Money:** one amount left 445 places in 6 seconds, all 8 true ones among them. From those 8, the right way came first of 22.
- **The player:** the copy has only one stretch of walking, eight seconds long, where a running game gives seven short ones. 739,083 places seemed to move. The player's spot came first by a small lead, and the second of the 60 ways to it leads to an object of the player, stays inside its objects and held in every look. The three steps took 4, 1 and 14 seconds and 1.3 GB.
- **The people:** the player is one of 135 in a pool, one of 159 pools in the game. That pool was the first suggestion for the people. Without the walk it was the fourth.
- **Several of the rules for this were made on this copy**, so another game can turn out worse.

**None of the three was tried in the running game yet, nor after a restart of it.**

The rest was measured on small games that were made for this test and run under Wine, so that every answer could be checked against its source. They have a player, 640 residents, 40 settlements and a clock among other things, and a list of types like that of a large commercial game. **The rules were tuned on them.**

| | With the game's list of names | Without names for these things |
| --- | --- | --- |
| From the folder to the candidates | 12 seconds | 12 seconds |
| Wanted things and values that were the first suggestion | 16 of 16 | None of the values. People and towns were found as kinds without a name |
| IDs in the table, all at the right place | 25 of 25 | 14 of 14 |
| Health and gold | Proven by two numbers from the screen | Two numbers left one place each, and both were right |
| Ways after a restart | All held | All held |

A third one has scrambled code, no names, money in cents and a clock of 12 hours in the program's own data. Two numbers each left one place for health and money and one time was enough for the clock, all three right. With 800 timers of real seconds that look like a time of day beside it, the clock and its decimal copy were left, with the clock first. The same places were right again after a restart. A number took under half a second, and watching the clock 24.

In a version of it where 60 people walk all the time, the first walk left 61 places, standing left one, and the only way to it was the right one, also after a restart. The gold was followed through all memory too. Five ways led to it, and the real one was listed first. A restart took only one of the others away, because this small game asks for its memory in the same order every time. So a way that held is no proof that it always will, and more restarts tell more.

In another version the people are in a pool with 700 places, and the player is one of 641 there. Both ways to the player were right, and the people were the first suggestion, with the way to their pool.

## Limits

- **Only functions about saves are found without names**: the one that saves, the one that loads, and leads for when the world is ready ([how, and what it misses](SAVES.md#limits)). All others are listed by the names that the game gives them. Without a name, they have to come from [marked saves](MARKED-SAVES.md), [a frozen copy](FROZEN.md) or [Autopilot goals](AUTOPILOT.md), and go into `answers.json` by hand.
- **Somebody has to start the game and load a save**, once and then once more after a restart. The command only watches.
- **The right name does not prove the meaning.** `health` can be the health of the thing that the player last hit. That is why the screen is asked.
- **Values that the game keeps scrambled in memory** are not found by the screen's number. Nor are those that only a long way leads to: more than three objects for a number, more than two for the player.
- **A thing in a list gets no way.** When the program only leads to the player as one entry of a long list, and which entry it is changes, no fixed way holds.
- **Windows only** for the running game, 64-bit, single player.
