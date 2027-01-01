# The functions that save and load

`sledgehammer-discover saves` finds the function that saves the game and the one that loads it. The game needs no names for them. It takes one copy of the running game's memory and calls every function in that copy that can open a file.

What such a function writes stays in the copy. **No save on the disk is ever changed**, and the game itself is only read. Windows only, for single-player games. Developer only: nothing here ships to players.

## Use it

Load a save, read a number of the player from the screen, and run:

```powershell
cargo run --release -p sledgehammer-discover -- saves --process Game.exe --shown gold=743 --out saves.json
```

| Option | Meaning |
| --- | --- |
| `--process <game.exe>`, `--pid <N>` | The running game |
| `--shown <name>=<number>` | What the screen shows right now, repeatable: `gold=743`, `gold=41.25`. A number below 50 proves nothing, because small numbers stand everywhere |
| `--place <name>=<address>` | Where that number may be in the running game, in hex, repeatable. Small numbers work here too, because only these places are tried. The report says which of them the save is written from |
| `--copy auto\|clone\|pause` | As for [`frozen`](FROZEN.md#use-it) |
| `--minutes <N>` | Stop trying functions after about this long (default 10) |
| `--out <report.json>` | Write the report (`sledgehammer.saves/1`). It holds paths of your PC: keep it private |
| `--json` | Print the report |

[`library`](LIBRARY.md) runs it by itself, as soon as a number of the player is passed with `--shown`, or after the second start of the game.

## How it works

1. **What can open a file.** The code shows which functions lead to a call of Windows or a library that opens files. In the games below that was 18 to 5,851 functions.
2. **Let them.** Each one is called in the copy, with objects and arguments that the game's own code uses. Reading gets the real file. Writing gets a file that only exists in that call.
3. **Which file is the save.** The number from the screen is changed in the copy, and the function writes again. When the file changes with it, that is the save. The innermost function that did all of the writing is the one that saves.
4. **What reads it.** That file, with the changed number in it, is given to every function that opens the same path. The function that puts the changed number back exactly where step 3 had taken it from is the one that loads. A menu that shows what is in a save puts it somewhere else.
5. **What tells that the world is ready.** The functions that the game calls beside the one that loads, and from a few other places too, are listed. This is a guess from the shape of the code.

## Tell two equal places apart

A game often has a number twice: once for the player, and once for the screen. Both change together, so no number from the screen tells them apart. The save does. In the copy, one place after the other gets another number, and the one that changes the file is where the game itself keeps it. The report lists it under `kept`, with its type: two bytes or four, whole or decimal.

`library` does this by itself when a few places are left for a number. It counts only when:

- the function that loads brings the number back to the same place, **or** nothing could be let load and at least two different numbers from the screen are in the file;
- it is **one** place. When the save has both, the tie stays open.

A number that the game does not save stays open too, such as the health in Flare.

## How far to trust it

| | What it means |
| --- | --- |
| **Proven in the copy** | The number on the screen went from the player into the file, and one function brought it back to the same place |
| **Lead** | It wrote or read a file. That the number is in the file is not enough: a page about the character has it too. Without `--shown`, everything is a lead |
| **The code hands it the path** | Nothing in the copy read the save. This function gets the same path as an argument |
| **World is ready** | Always a lead |

**Proven in the copy is no proof for the running game.** Hook the function, save and load once, and see that it runs exactly then.

When `library` has a proven function and your answer is another one, it leaves that ID out and asks again.

## Measured

Free games, built for Windows and run under Wine, with the numbers from the screen. The answers were checked against the names of the functions, which the tool did not have.

| Game | Functions tried | Time | Saves | Loads |
| --- | --- | --- | --- | --- |
| Flare | 737 | 2 s | Right, proven | Right, proven |
| Angband | 663 | 19 s | Right, proven | Right, proven |
| A made-up town | 18 | under 1 s | Right, as a lead | Right, as a lead |
| Umoria | 441 | 11 s | Right, as a lead | Missed. It refuses to load while somebody plays |
| Dungeon Crawl | 5,851 | 13 s | Missed. It keeps its save open all the time | Missed |

**The rules were tuned on the first three.** The function for "the world is ready" was among the first five leads in Flare, Angband and the town.

**An exam with seven games** asks the whole [`library`](LIBRARY.md) command for required addresses, also for the player, health and gold. Three of the games are held out: only their total is ever shown.

| | Without it | Functions found | Equal places told apart too |
| --- | --- | --- | --- |
| Practice games, right | 3 of 24 | 7 of 24 | 14 of 24 |
| Practice games, wrong | 1 | 0 | 0 |
| Practice games, right one among the first five | 7 | 19 | 20 |
| Held-out games, right | 3 of 17 | 3 of 17 | 4 of 17 |
| Held-out games, wrong | 0 | 0 | 0 |
| Held-out games, right one among the first five | 3 | 6 | 6 |

The last two columns were scored by newer rules of the exam than the first. By the old rules, the second had 6 of 24.

**So the practice games doubled, and the games it has not seen gained one address.** Practice results say what the method can do, and held-out results what to expect. Umoria is in neither set. There it went from 0 to 2 of 6, and its run uncovered two mistakes that were then fixed.

A first version took any file with the number in it for the save. It had 3 wrong addresses in the held-out games, and that is why the number now has to come back to the same place. The held-out games were asked several times while this was built.

## Limits

- **A save written by another thread is missed.** Many large games hand the save to a queue and return. The copy runs one function on one thread. Then [follow a marked save](MARKED-SAVES.md) in the running game.
- **So is one that Windows cannot be seen writing**, such as through a store's cloud service or a database.
- **So is one that stays open while the game runs.** The copy only follows files that are opened in it.
- **A game can refuse to load while somebody plays**, and then only its saver is found.
- **Scrambled code cannot run in the copy.**
- **It runs one step of the game at a time.** A game that loads over many frames shows only its first part.
- **A function can need arguments that nobody can guess.** The report says how many were tried.
- **The world may be ready in more than one place.** Try each lead with a new game and with a loaded save.
- **Decimal arithmetic of very old code is approximate** in the copy. That can change the last digits of what is written.
- Only small games were measured, all built with one compiler. Large ones can turn out worse.
