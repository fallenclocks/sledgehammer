# Mapping a game's world while it runs by itself

`sledgehammer-discover living-world` works out what a game's world is made of without anybody playing: the kinds of things the game keeps, what each of their values does, and who belongs to whom. It looks at the running game's memory a few times, some seconds apart, and compares what it sees. After a patch, it finds the same things in the new version.

It needs no names from the game. Where the program file has class names or its own list of types, those names are added.

Windows only, for single-player games. The game is only read. Developer only: nothing here ships to players.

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

## How it works

1. The [safety gate](ARCHITECTURE.md) decides first, as for everything that touches a game. Anti-cheat and online launches are refused, and so are program files that are packed or encrypted, unless `--data-only` leaves their code alone.
2. Things of a class are found by the class's table of functions in the program. The others are found from long lists of pointers, and then by following every pointer and list from one kind to the next.
3. The size of an object comes from the program file, where that tells it: [`classes`](CLASSES.md) can for many programs built with Microsoft's compiler. For everything else it comes from what stands behind the thing. No memory manager's own data is read. An engine with scripts can have one class in its program for many of the game. When every object leads to a record of its type at one place, objects of one class are told apart by it.
4. Each value is judged over up to 1,500 members and all looks. For a game with very many kinds, `live` sees change in fewer of them, 100 or more.
5. An ID is a number that tells all members apart. A number elsewhere is the ID of something when nearly all of its values are IDs of one kind and chance does not explain that.
6. A game that numbers its people 1, 2, 3 makes every small number look like somebody's ID. So a tie by number within one kind only counts when the other side says the same.
7. Some things have loose parts, such as an owner or a lock, that hang on each other in a row. The ties of the parts are ties of the thing. Only rows with parts of several classes, each used by one thing alone, are read.
8. When a tie stands in a record of its own, the other numbers of the record are told with it: a rank, or how strong the tie is.
9. Classes with fewer than 6 objects, such as the player, are told when at least 8 others are tied to one of them. How people feel about the player shows up in this way.

`carry` uses class names when both versions have them. Otherwise it compares the order of the values, the size, the number of members, the kinds it is tied to and the order of the tables in the program. A match is `sure` when each side fits the other clearly better than anything else. Check the others by hand. When all but one of the types that share a class in the program are found, the last one is told too, never as `sure`: the player is one of a kind and has little to compare.

An update can shuffle the order of the tables, so `carry` first measures on its best finds whether the order held. With both program files, `carry old.json new.json --old-exe old.exe --new-exe new.exe` also finds tables by the functions in them: the functions are matched as `match-builds` does it, and tables that hold the same ones are the same. A table may have become a little longer or shorter if what both hold is still in the same place. That also finds what is one of a kind.

What was found then leads to more (`led` in the file): when a person in both versions points to something in the same place, that is the same thing too, however much the update changed it. Such a match is `sure` when it comes from a sure one that always points there, and the thing kept about its size.

A match that is not sure yet becomes so when a sure one always points to it, when its table shares by far the most functions with the new one, when it is far ahead once those are ruled out that surely belong elsewhere, or when three or more of its values have the same smallest and largest number in both versions, at least two more than with any other kind. What a game defines, such as prices and speeds, stays the same in another save. For a named value, `carry` also looks at its neighbours: if the nearest ones on both sides still do the same and moved as far, it needs no check, even when it looks different in another save. When a kind kept its size, its values are expected to be where they were. One that seems to have moved there alone, or with fewer than three beside it, has to be checked, unless its smallest and largest number or what it leads to say that it is the same.

**Names for an address library.** When you know what a value is, write it down in a file of names. `kind` is the number that `show` gives, and the values are named by the ID that mods will use:

```json
{
  "schema": "sledgehammer.living-world-names/1",
  "build": "<the hash of the program file, as in the map>",
  "kinds": {
    "Resident": {
      "kind": 12,
      "values": {
        "resident.opinion": { "offset": 160, "type": "f32", "description": "How much this person likes the player" }
      }
    }
  }
}
```

`living-world review old.json new.json --names names.json` shows what is left to decide, and nobody has to play for it: it reads the two maps. Each kind is shown once, whatever number of its values have names. The page tells how it was found, puts its values in both versions side by side, says what surely found kinds lead to it, and lists what else it could be and where the first of those differs. Pass the same program files as for `carry`. Without `--names` it shows every kind that is not sure.

Your answers go into a file, and `carry` and `review` take it with `--decided decisions.json`:

```json
{
  "schema": "sledgehammer.living-world-decisions/1",
  "from": "<build of the old map>",
  "to": "<build of the new map>",
  "kinds": [
    { "from": 412, "to": 398, "why": "the same constants at +0x40 to +0x58" },
    { "from": 77, "not": [81], "why": "starts with a list, the new one does not" }
  ],
  "values": { "weapon.damage": 104 }
}
```

`kinds` has the numbers from the page. A kind with `to` is sure, with all its named values. One with `not` is looked for again among the others. `values` tells where a single value is now, in bytes from the start of the object, when the kind is right and the value is not. The answers count as facts, so `carry` can also find what is near them. They take nothing away from what was sure without them, unless they speak of it. Answers for other kinds on the page, such as a rival, are welcome too. They fit these two versions only. The page and the answers come from the game's memory: keep both private. When the page does not tell two kinds apart, leave the kind out: its values stay marked to be checked. "Leftover" is a value without any pattern, often old memory that nothing uses, and `-` means that nothing was seen there: a value that is zero in every object is not in a map.

`living-world ids map.json names.json game.exe --out ids.json` finds the functions that surely use each value and makes IDs with up to three signatures, each in another function. A value without such code gets an ID too, with its offset and no signature. FableExt then knows it in the listed versions of the game only, and says on others that it is missing, so no mod uses an old offset there. FableExt takes the IDs with `fablex addrlib merge`. After an update, `carry` with `--names names.json --names-out names-new.json` moves the names. What was not found surely gets `"check": true` and no ID until you have looked at it and taken that out.

Signatures need a kind with a table, an unpacked program file, and code that surely belongs to the class. On a new version a signature can work before anyone has made a new map. An offset alone needs the map and `carry` first.

Some games keep a label for each class, such as a hash of its name, at a place that leads from every object. `--label` writes it to the map, as bytes in hex from address to address. `carry` does not use the labels to find anything. It counts how many of its finds have the same label in both versions, which tells how far it can be trusted.

## Measured

The core ran on memory copies of free games, on Linux with 4 cores. The right answers came from the games' source and debug information.

| Game | Memory | Time | Result |
| --- | --- | --- | --- |
| Dwarf Fortress 0.47.04 (C++) | 636 MB | 20 to 26 s | All 39,268 people in one kind of 39,422. All 11 sorts of family tie that it holds, and no other society. All 66 creatures on the map, and all 13,296 character records. |
| Dwarf Fortress 0.47.05 | 620 MB | 15 s | 37,655 people in a kind of 37,761, the same 11 sorts of tie |
| Dwarf Fortress 0.44.12 | 692 MB | 23 s | 27,736 people, 8 sorts of tie; and 4,656 groups such as peoples and towns that have relations with each other |
| Widelands (C++) | 312 MB | 3 s | Where workers, carriers and soldiers are, which ware is carried, who builds a site, and both ends of each road. Workers are first in the list of the world. |
| MegaGlest (C++) | 557 MB | 5 s | 40 pointers between classes, 38 of them to the declared class or one derived from it; 27 others that the answer key has were missed |
| Freeciv (C, no classes) | 44 MB | 3 s | 3,636 of 3,872 map tiles. 116 of 135 cities, mixed with other things. Fewer than half of the units in one kind. |

On a busy machine the larger ones took up to 40 seconds. Memory use was the size of the copies plus at most about 700 MB.

`live` was tried on a running Dwarf Fortress 0.47.04 and on a made-up world of 8.7 GB, which is the same save 14 times over. The large one took 115 s and 4.1 GB of memory for the tool itself. It is packed with small objects, so a game that size should need less.

The rules were made while looking at these games, so expect less on others. An earlier version of the method had been tried on 0.47.05 and 0.44.12 without changes for them; this version was adjusted once for 0.44.12.

**The functions behind a value.** Tried under Wine on two games built with MinGW, 4 cores. Symbols that the tool did not get say for which functions a person (or a monster) really is an argument:

| Game and kind | Functions | Time with the map | Called | After one guess | After two |
| --- | --- | --- | --- | --- | --- |
| Cataclysm: DDA 0.G, 60 people | 78,196 | 140 s | 134 of 138 right | 167 of 184 | 70 of 78 |
| Dungeon Crawl 0.28, about 700 monsters | 24,349 | 27 s | 43 of 44 right | 55 of 59 | 17 of 18 |

The method was made while looking at Cataclysm. The first run on Dungeon Crawl did not look at monsters at all: it had picked a part inside each monster in their place. That was fixed after seeing it, and nothing else was adjusted for that game. The numbers judge what a function is for. What it does to a value was compared with the source for some of them only, such as `monster::hurt` lowering the hit points, `npc::set_fac` tying a person to a group and `pay_npc` subtracting its argument from a debt.

**Matching versions.** Class names were hidden from the tool and then used to grade it:

| Versions | Could be found | Said | Right | Of the sure ones |
| --- | --- | --- | --- | --- |
| 0.47.04 to 0.47.05, a small update | 279 | 243 | 234 | 221 of 221 |
| 0.44.12 to 0.47.04, about two years | 246 | 160 | 148 | 118 of 121 |

People were found again, as sure, both times.

Cyberpunk 2077 2.31 to 2.51, class names hidden, on the 1,656 classes that are in both maps and can be told apart by name. This update moved every table and shuffled their order:

| `carry` | Right | Wrong | Not found | Of the sure ones |
| --- | --- | --- | --- | --- |
| before this pair was seen | 909 | 25 | 722 | 550 of 555 |
| with both program files | 1,341 | 7 | 308 | 1,155 of 1,156 |
| the same, but no function matched by text | 1,082 | 12 | 562 | 760 of 762 |

Only the first line is a blind test: the rest was built and tuned on this pair. The last line is nearer to what a game without texts in its program would give.

A third version, 2.21, was then scanned with the rules written down before and nothing changed after:

| Update | Right | Wrong | Not found | Of the sure ones |
| --- | --- | --- | --- | --- |
| 2.21 to 2.31, both program files | 1,473 of 1,698 (87%) | 4 | 221 | 1,407 of 1,408 |
| the same, no function matched by text | 1,332 (78%) | 11 | 355 | 1,124 of 1,127 |
| 2.21 to 2.51, both program files | 1,344 of 1,685 (80%) | 10 | 331 | 1,162 of 1,162 |
| the same, no function matched by text | 1,087 (65%) | 17 | 581 | 795 of 796 |

- No table was at its old address in either update.
- People, weapons, inventories, attitudes and stats were found as sure in both, and the player as not sure. Cars were found where 58 and 47 were loaded, not where only 8 were: kinds with fewer than 12 members are not looked for by their looks. So scan a busy place.
- **What an update changed was the weak spot.** Of 103 classes with another size or another place for a value in 2.51, 53 were found, 4 of the finds were wrong and 46 were missing.
- Pointers to a known class, which favor the tool as it uses them too: 1,970 of 1,973 were followed to the right place in the two pairs, 56 of them to a new one.
- The scores cover only classes with a name, about 1,700 of 11,339 kinds large enough to look for. Only the 2.21 side was new, and it is one game.

Most of the changed ones had grown too much for the limits, so `carry` now follows what the finds lead to, whatever its size. The same three versions showed what to change, so **these numbers are not blind**:

| Update, both program files | Right | Wrong | Not found | Of the sure ones | Changed classes found |
| --- | --- | --- | --- | --- | --- |
| 2.21 to 2.31 | 1,519 of 1,698 (89%) | 6 | 173 | 1,453 of 1,454 | 10 of 24 |
| 2.21 to 2.51 | 1,420 of 1,685 (84%) | 16 | 249 | 1,321 of 1,321 | 75 of 103, before 53 |
| 2.31 to 2.51 | 1,418 of 1,656 (86%) | 7 | 231 | 1,319 of 1,319 | 65 of 94 |
| 2.21 to 2.51, no function matched by text | 1,157 (69%) | 22 | 506 | 1,030 of 1,031 | 71 of 103 |

A few more sure finds are wrong among classes with fewer than 12 members and among those without a name in both, which the table leaves out.

**Names and IDs.** 621 values of 48 classes in 2.21 got names by a script. All of them got an ID, 209 with signatures, 116 of these with one only. For nearly all others no code was found that surely uses the value, so their IDs have only the offset. 20 of the 209 were named with a larger type than the code uses, which `ids` now tells. `carry` found 593 in 2.51 and marked 32 of them to be checked. `review` made that three questions: two about kinds, both answered right without the class names at hand, and one about two values that nothing could prove. With these answers 607 were found, three single values were left for a second round, and 14 stayed lost. FableExt's table then had an offset for all 621 in 2.21 and for 605 in 2.51; two were refused because a signature led elsewhere. All 605 are in the right kind. The game's own list of types could check 177 of the values, and all were right. The signatures alone found only 21 of the 209 in 2.51, and 2 of these led to another value.

**Values inside of a kind.** Of the values that can be checked in kinds of unchanged size, 14,747 in the three updates were right without a check and none wrong. In kinds that changed their size, 1,054 were right and 6 wrong. Answers can also mislead: with them, sure finds rose from 4,799 to 4,981, and two more of these were wrong.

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
