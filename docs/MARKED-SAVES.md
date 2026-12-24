# Finding code from a marked save

`sledgehammer-discover goals watch marked` finds the code that changes a number, such as the player's money, without a search by hand. You edit a copy of a save file so that it holds numbers that stand nowhere else, load it, and tell the tool those numbers. It finds where the game keeps them, watches those places, and names the instruction and the function as soon as you change a number by playing.

After a game update the same save finds the same things again, wherever the code has moved to. A goal that was found this way is observed live and waits for a person's approval, like any other.

Windows only, for single-player games. Developer only: nothing here ships to players.

## Use it

1. **Prepare the save.** Turn autosave and cloud saves off in the game, start it offline, and copy the whole save folder somewhere safe. Then edit a *copy* of one save. Which program can edit it depends on the game; Sledgehammer has none.
2. **Choose the numbers.** Good marks are large and odd: 1,217,663 rather than 1,000,000. Below about 10,000, any number stands in hundreds of places by chance, so mark several things at once: money, ammunition, materials. Stay below what the game allows for each. It may cut a number down when it loads the save, or split it into stacks.
3. **Start a live session** and load the marked save:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\live-session.ps1 -Exe "<game.exe>" -WatchOnly
```

4. **Run the command** with the numbers you put in the save, then do what it asks for, such as buying something:

```powershell
cargo run --release -p sledgehammer-discover -- goals watch marked --project "<project>" --exe "<game.exe>" `
  --mark money=1217663 --mark pistol_ammo=829 --mark rifle_ammo=709 --goal money=rpg.money
```

| Option | Meaning |
| --- | --- |
| `--mark <name>=<number>[:type]` | A number the save holds, up to 16. Without a type, the 32-bit whole and both decimal types are looked for, and for a large number the 64-bit whole one. `u8` and `i16` are only looked for when named. |
| `--goal <name>=<goal-id>` | Record what is found for this mark as a goal. Needs `--exe`. A goal that does not exist is added. With goals, only their marks are waited for; the others still help to find the place. |
| `--minutes <N>` | How long to wait for each change (default 10) |
| `--json` | Print the outcome as JSON |

The game's own checks apply first: the [safety gate](ARCHITECTURE.md) and the hazards of the engine pack decide whether a live session may run at all.

## What comes out

One line for each find, and all of it in `<project>/live/marked-save.json` (`sledgehammer.marked-save/1`):

> money went from 1217663 to 1217633, written at 0x20B0945 in function 0x20B0900, field 0x78 of Item. The same code probably changes pistol_ammo, rifle_ammo: the game keeps them in the same field of the same class. Goal rpg.money is now observed live and waits for your approval.

- The **first** instruction is the one that changed the number first. Others that changed it, or a copy of it, are listed after it.
- **In common** says what the marks share. *The same field of objects of one class* means that one piece of code handles them all. *Different fields of one object* is typical of a player's statistics. *Close together* is all that can be said of a game without classes.
- When only code was seen that writes the number on every frame, the find says that it **probably only keeps a copy**. Look at such a find twice before you approve it.

One run names the code for the change you made. Spending and earning may be different code: run it again and do the other thing.

The file holds addresses of one build and the numbers you chose. Keep it private, like every other report. No memory of the game is written to disk.

## How it works

1. One pass over the game's writable memory looks for all marks at once. The numbers are sent as text and are kept nowhere in the game, so the search does not find itself. Then every place is read once more, which drops numbers that were only passing through a stack or a buffer.
2. In front of each place it looks for pointers to virtual tables, which is how objects start. Places at the same distance behind the same table are the same field of one class. That is the strongest sign, because no chance and no copy of the save file produces it.
3. The four hardware watchpoints of the processor go on the likeliest places, dealt out over the marks. The game keeps running at full speed, and no code is changed.
4. A write counts when it changed the number and both the old and the new number fit the mark. A game may write the same number on every frame, so the recorder keeps the last real change and counts the changes separately from the writes.
5. Every few seconds the unwatched places are read too. When the number changed in one of those, the watchpoints move there and the tool asks for one more change. It does the same when it has only seen code that keeps a copy up to date, when the number turns out to be 8 bytes wide, and when a change came before the watch was set.
6. The instruction is checked against the program file and becomes a signature for the goal, as with [`goals watch promote`](../skills/sledgehammer/reference.md).

## Measured

On free games built from source for Windows and run under Wine, so that every answer could be checked against the function's name:

| Game | Mark | First answer | Right |
| --- | --- | --- | --- |
| Flare 1.14 and 1.15 (C++, GCC), two runs each | experience | `StatBlock::addXP` | 4 of 4 |
| the same runs | gold | `ItemStorage::add` | 4 of 4 |
| Angband 4.2.5 (C, no classes) | experience | `player_exp_gain` | 1 of 1 |
| the same | gold | `do_cmd_buy` | 1 of 1 |

In Flare, gold also stands in two places that the game writes on every frame, and in one of the four runs the tool asked for a second pickup because of them. With 743,119 gold it named only those copies and said so: that game keeps gold in stacks of at most 50,000, so the marked number stood in no stack.

A search for eight marks takes 1.2 seconds for 2 GB of memory (4 cores, made-up memory).

The idea was first tried by hand in Cyberpunk 2077 with the separate watch commands. The marks named the class and the field in two saves, and one purchase named the same instruction as a hunt by hand the day before. **This command itself has not run in a commercial game yet**, nor in a game built with Microsoft's compiler.

## Limits

- **The save must be editable.** A signed or encrypted save needs its own tool, and some games refuse a changed one.
- **Scrambled numbers** are not found, and neither are numbers that the game keeps in another unit, such as cents or a share of the maximum.
- **Copies.** When the place that counts was not among the marked ones, as with the stacks above, the find is a copy.
- **Changes that no code of the game makes**, such as a script engine in its own DLL, are seen but not named: only the game's main module is looked at.
- **It finds what writes a number.** Making the game do something, such as giving an item, needs the function and its arguments. [`frozen`](FROZEN.md) looks for those.
