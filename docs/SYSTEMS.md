# Which systems a game has

[`sledgehammer-discover library`](LIBRARY.md) also names the systems of a game: health, money, skills, relationships, crime, quests and so on. **Nobody has to say what to look for.** It does this on every run, with whatever it knows so far, and writes:

| File | What it has |
| --- | --- |
| `systems.md` | Each system with its classes, values, places, functions, what speaks for it and what is still open. **Names of the game: private** |
| `systems.json` | The same for a program (`sledgehammer.library-systems/1`) |
| `report.md` | A table of the systems, without a name of the game |

It is a suggestion, and no proof. A class with `Relationship` in its name can be a leftover that the game never uses.

## How it finds them

1. **The game's own names.** Classes, members, functions and lists of choices, from the program file and from the running game's own list. A list of 45 systems that many games have says which words speak of which: `Spouse` and `Affection` of relationships, `Bounty` of crime. A term can take a word away too: `VendorId` names the maker of a graphics card, and no shop. Classes that only show something, such as `HealthBarWidget`, and the machinery of the engine count for little or nothing. So do the classes of public libraries that the game carries, such as `physx::Region`.
2. **The game's own words.** What is left over and comes up in three classes or more is a system by the game's own word. Those that lead to other systems, or stand in the world, come first.
3. **What the data does**, where nothing has a name. People who are tied to each other in pairs can be spouses, ties to one who has several can be parents, a number beside such a tie can be an opinion. What many people share can be a group or a place. An hour with its minute behind it can be the clock. Texts such as `Iron Sword` speak of weapons. **This only ever gives a hint**, or at most a likely one.
4. **The gaps.** Kinds of things in the world that nothing explains are listed, each with a few words about its looks. So is every system that nothing speaks for.

## How sure it is

| | What it rests on |
| --- | --- |
| **Proven** | The running game had a number of it that its screen showed |
| **Sure** | Several names of the game agree |
| **Likely** | A clear name with another sign, or several weak ones |
| **A hint only** | Something points that way. Look before you rely on it |

Each entry also says whether things of it were seen in memory and whether places of its values are known, and what is still open.

## From a system to the table

```powershell
sledgehammer-discover library "D:\Games\Example" --want wanted.json --accept money --accept relationships
```

`--accept` takes the values of a system with a known place and type into the table, with an ID such as `money.wallet.gold`. The entries go to `more.json` and the answers to `answers.json`, where you can change them. `--accept all` takes every system that is at least likely. **They are leads until the screen proves them**, like every other ID.

**The screen names systems too.** `--shown skill_points=3` works for a label that nobody asked for. It becomes a value of the player, `player.skill_points`, and is looked for like any other.

## What a framework can add

The list of [what is wanted](LIBRARY.md#the-list-of-what-is-wanted) can name the systems that the framework expects. It is only a checklist: the report says which of them are missing. `words` are added to those that the tool knows, and an ID that it does not know makes a new system.

```json
"systems": {
  "relationships": { "about": "Romance, marriage and what people think of the player" },
  "bard_songs": { "about": "Songs that change what people feel", "words": ["bard song", "ballad"] }
}
```

## Measured

**Names, on free games whose names are known.** For each game the systems that it has were written down before the tool ran. The rules were made on five games and then frozen. The other eleven were looked at once.

| | Systems expected | At least likely | Only a hint | Missed |
| --- | --- | --- | --- | --- |
| Five games that the rules were made on | 75 | 44 | 15 | 16 |
| **Eleven other games** | **173** | **126 (73%)** | **31 (18%)** | **16 (9%)** |

- 13 of the 16 misses in the first row are of one game, of which only 93 classes have a name.
- In the eleven games the tool also called 61 systems at least likely that were not on the written list. Read by hand, 42 of those are really there and the list was too short. 19 are wrong, about one in ten of everything that it called likely or sure.
- The usual mistakes: `item` for an entry of a list, `portal` for a part of a map, `price` where nobody trades, `subtitle` for a small headline, and `enemy` in a game of armies.
- One word was moved after that (`QuestLog` counted as a log file of the engine). The numbers did not change.
- A search program that is no game gave no system at all.
- This took under a tenth of a second for each game.

**These are the names that the games' authors gave**, read from debug information. A commercial game shows fewer. The test says how well names are understood, and not how many a game keeps.

**Without any name, on Dwarf Fortress 0.47.05** while it made a world with 24,676 people: the largest society it found has 25,044 members and is those people. It called them people of the world, with families (42,710 ties from a parent to a child, which are the game's own), relationships and opinions. Groups and places were mixed: of five kinds that it suggested, two are wrong, one is most likely right (the groups), and two could not be checked. All of it was marked as a hint. This is one game, and the way of finding ties was made on it earlier.

## Limits

- **No commercial game was tried yet.** With scrambled names or none, expect hints and a list of unknown kinds.
- **A name is not a meaning.** Only the screen, or somebody who looks, can tell.
- **English words only**, and abbreviations only as far as the list has them.
- **A word can mean two things.** `Outfit` is clothes in one game and a ship's parts in another.
- **A system without a class of its own**, such as romance that is one number in a large class, is found by that member's name or not at all.
- **What was not loaded is not seen** by the third way. Load a save in a town.
