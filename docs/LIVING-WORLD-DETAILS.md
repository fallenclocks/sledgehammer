# How `living-world` works, and how well

How [mapping a game's world](LIVING-WORLD.md) works inside, and what was measured on real games. You don't need this page to use the command.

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
