# Mapping a game's world while it runs by itself

`sledgehammer-discover living-world` works out what a game's world is made of without anybody playing: the kinds of things the game keeps, what each of their values does, and who belongs to whom. It looks at the running game's memory a few times, some seconds apart, and compares what it sees. After a patch, it finds the same things in the new version.

It needs no names from the game. Where the program file has class names or its own list of types, those names are added.

Windows only, for single-player games. The game is only read. Developer only: nothing here ships to players.

How it works inside and how well it did on real games is on [a page of its own](LIVING-WORLD-DETAILS.md).

## Use it

1. Start the game and load a save in a place with many people, such as a town.
2. Let the game run. Do not pause it: values that change tell what is alive.
3. Run the tool:

```powershell
cargo run --release -p sledgehammer-discover -- living-world --process Game.exe --out world.json
```

4. Look at what it found, first as a page and then one kind at a time:

```powershell
cargo run --release -p sledgehammer-discover -- living-world show world.json
cargo run --release -p sledgehammer-discover -- living-world show world.json --kind 353
```

5. After a patch, map the new version the same way and match the two:

```powershell
cargo run --release -p sledgehammer-discover -- living-world carry world.json world-new.json --out carry.json
```

| Option | Meaning |
| --- | --- |
| `--process <game.exe>` or `--pid <N>` | The running game |
| `--copies <N>` | How many times to look, 1 to 5 (default 3). With one look, nothing is known about change. |
| `--gap <seconds>` | Time between two looks (default 5) |
| `--copy auto\|clone\|live\|pause` | `clone` and `pause` as for [`frozen`](FROZEN.md); `pause` holds every copy in memory, so it needs that much free memory for each. `live` makes no copy, see below. `auto` (default) is `clone`, and `live` where Windows makes no copy. |
| `--data-only` | For a game whose [code is scrambled](#when-the-code-is-scrambled). Goes without `--copy` and `--code` |
| `--no-names` | Leave out class names and texts |
| `--counts` | Print counts only, safe to share |
| `--code <code.json>` | Also find [the functions behind the values](#the-functions-behind-it) and write them (`sledgehammer.living-world-code/1`) |
| `--about <text>` | Look for the functions of classes with this in their name first, and map things of that name that there is only one of, such as the player (repeatable) |
| `--minutes <N>` | Stop calling functions after about this long (default 30) |
| `--out <file.json>` | Write the map (`sledgehammer.living-world/1`) or the match (`sledgehammer.living-world-carry/1`) |

**Without a copy.** Windows does not copy the memory of every large game. `live` reads the game while it runs: it looks for the kinds once, then reads up to 1,500 members of each kind again at every look, and keeps only what changed. The game has to run until the tool is done. What is read at the start and at the end is a minute or two apart, so a few things will have moved in between.

### When the code is scrambled

Some games keep all or a part of their code scrambled in the program file. Without `--data-only`, this command refuses a program that is scrambled as a whole and leaves it closed. But what a world is made of is data, and no code is needed to see it:

```powershell
cargo run --release -p sledgehammer-discover -- living-world --process Game.exe --data-only --out world.json
```

It reads the running game as `live` does. Memory that can be run is never read: the command only knows where it is, which is enough to recognise a table of functions. The safety gate decides first, and Forza Horizon games are always refused, because they are played online. The map has the same form, with `data` for `copied_by`. Sizes of classes come from the program file as far as it is open, and from what stands in memory for the rest, so expect a few more wrong sizes. For the names of the fields, see [`types --data-only`](GAME-TYPES.md#from-the-games-data-alone).

A map holds places of one build and texts from the game's memory. Keep it private, like every other report. No memory of the game is written to disk.

## What comes out

**Kinds.** Everything the game keeps many of: people, houses, items, roads. Each has a number, how many there are, the size of one, and its class name if there is one.

**Values.** For every place in a kind: a pointer and what it leads to, a list and what is in it, the thing's own ID, the ID of something else, one of a few states, a decimal or whole number, text, and so on. Each says how many members changed it between the looks, and whether it only rises, only falls or runs like a clock.

**Ties.** Who belongs to whom, by numbers alone:

| Sort | What it looks like | What it can be |
| --- | --- | --- |
| partner | One each, and the other one points back | A spouse |
| several, both ways | Several each, and they point back | Friends, former spouses |
| up, like a parent | One or two each, and the other side has many | A parent, a master |
| down, like a child | The other side of that | A child, an apprentice |
| belongs to | One each, shared by many | A home, a workplace, a town |
| its own | One each, shared with nobody | A body, an inventory |
| next in a row | Everyone has one and it points back | Only how the game keeps a list |

The page has these lists:

1. **Tied to each other both ways,** as people with families are. A tree with one parent each, a ring and a row are left out, and so are things without an ID or a name, such as the points of a path.
2. **The world:** kinds whose members have an ID and stand somewhere, and what those lead to in two steps, such as the record of a person, a race, a schedule or a room. Things with an ID and a name of their own come after those. This list does not need families. When hundreds of kinds are objects of one system, as in Unreal, those get a second list: they are parts of the engine, or the world of a game that is made in it.
3. **Tied to many other kinds and alive.** In a large engine these are mostly parts of the engine.

Ties are only worked out for the kinds in these lists.

**These are leads.** The tool sees that two people point at each other, not that they are married. Look at a few in the running game before relying on one, and record that the usual way.

## Ways from the program

A map is only of use to a mod when the mod can get there. So each kind also has the ways to it: from a global of the program, over the objects that hold each other, to the thing or to the list of all of them.

```text
global 0x3a040 > +0x20, a list with its end behind it, 8 bytes each
```

Large games often keep people in a pool: one block with room for a fixed number, and a row of bytes that tells which places are free. The map finds such blocks by their description, where the two addresses, the number of places and the size of one fit each other. A way to one ends with `a list with places that can be free, a pool`.

The tool looks backwards from the things for what points at them, up to a few steps, and keeps only ways that hold in every look. A list counts when it has the members of the kind. Things that there is only one of, such as the player or the clock, are looked for from the globals and from what stands on the ways to everything else. Say what you look for with `--about player` to get those too.

A way can still hold by chance. Start the game again, map it once more and compare: a way that leads to the same kind both times is not a chance. [`library`](LIBRARY.md) does that for you.

## The functions behind it

A map says where a value is. `--code` finds the functions of the game that change it: what makes somebody like somebody, moves them into a house or puts a thing in their bag.

```powershell
cargo run --release -p sledgehammer-discover -- living-world --process Game.exe --out world.json --code code.json --about npc
cargo run --release -p sledgehammer-discover -- living-world show world.json --code code.json --kind 353
```

`living-world code world.json Game.exe --out code.json` does the part that needs only the program file, for a map that is already there.

Each line is one function and one value:

```text
  +0x80 a number
    0x1A2B30 subtracts argument 2 (whole), arguments 1 = 19 Monster, called, 3 other changes
```

- **What it does:** adds, subtracts or sets an argument, ties the thing to another one, makes a list longer or shorter, raises, lowers, clears or changes the value.
- **What it needs:** which argument is the thing, and what the others were.
- **How far to trust it:**

| Word | Meaning |
| --- | --- |
| called and by the file | It did so in the copy, and the program file says that it writes there |
| called | It did so in the copy, on a thing that the game itself hands to it or that the file says it is for |
| called, a guess | The same, but that it is made for such a thing follows from one or two guesses about how functions hand things to each other |
| by the file only | The file says that it writes there. It may do so in some cases only. |
| called, unsure | Nothing says that it is made for such a thing. Mostly wrong. |

Two roads lead there:

1. **Calls.** Every function of the game is called on things of up to 64 kinds in the copy, as [`frozen`](FROZEN.md) does it. Nothing is written to the game. The arguments are then changed one at a time: a value that follows a number is one that the function adds, subtracts or sets, and one that follows a thing is a tie. Which function is for which kind is learned from the tables of virtual functions and by following things through the code, from one call to the next. An argument that receives things of unrelated classes is left out.
2. **The program file.** For programs built with Microsoft's compiler, [the classes](CLASSES.md) say which arguments are of which class and which functions write to a member.

Calls need a copy. When Windows makes none, only the file is read; `--copy pause` holds a copy in memory, for as much free memory as the game uses.

## Limits

- **Two commercial games have been tried.** Cyberpunk 2077: about 8 minutes with functions, 3 to 4 GB for the tool, and the game was needed for 4 seconds. Oblivion Remastered, 6 to 9 GB in use: one to two minutes and 1.3 to 2 GB for the tool, in `live`, as Windows made no copy. The records of people are in the first quarter of the list of the world, with all their factions, schedules and spells, their race and class. The list was made with a map of this game at hand. All but 3 of 2,237 owners of houses and things were told, and the opinions of factions on each other. So were ranks in a faction and what people carry. In a later run so were how 51 people feel about the player and 96% of what is in containers. That run also showed about 120 sorts of false tie, read from behind the end of a thing; the rules against those were made after it. It stores only changes in how one person feels about another, for 58 people when this was seen, and works out the rest.
- **Matching between two starts of that game,** without names: about 98 to 99 of 100 sure matches that could be checked were right. A third of the classes were not matched. No patch has been tried.
- **Linked lists** are read as lists when each entry is a pointer to the thing and one to the next entry. Chains that run through the things themselves are not followed.
- **Functions behind a value: only 15 were checked in a commercial game,** Cyberpunk 2077. All write where it says, one of them does something else than told, and most set a person up or remove one.
- **Many functions are missed.** Of about 14 functions that change what a person in Cataclysm thinks of somebody, 3 were found. The others need something that was not there at that moment, such as an open conversation or a finished mission.
- **A function that is listed is a lead.** Call it in the running game, or watch it run, before relying on it.
- **It finds structure, not meaning.** "Married" is a guess that a person makes from "one each, and it points back".
- **Numbers that look like IDs.** Of 18 values that the tool took for IDs in Widelands, 10 were small numbers that fit by chance.
- **Sizes that the program file does not tell can be far too small.** In Cyberpunk 2077 2.51, the rule from what stands behind a thing cut 52 of 191 named classes of more than 256 bytes short, half of them to 43% of their size or less. The sizes from the file were right for all 306 classes that could be checked, without the game's own list of types.
- **Without classes it is weaker.** Kinds can be split or mixed, and sizes can be too small, as in Freeciv.
- **Values kept apart.** An engine that keeps each value of all people in a column of its own has no record to find. The columns show up as lists.
- **Only what is loaded.** People in a town that the game has not loaded are not in memory.
- **Encrypted or packed programs** stay closed.
