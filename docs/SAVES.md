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
| `--copy auto\|clone\|pause` | As for [`frozen`](FROZEN.md#use-it) |
| `--minutes <N>` | Stop trying functions after about this long (default 10) |
| `--out <report.json>` | Write the report (`sledgehammer.saves/1`). It holds paths of your PC: keep it private |
| `--json` | Print the report |

[`library`](LIBRARY.md) runs it by itself, as soon as a number of the player is passed with `--shown`, or after the second start of the game.

## How it works

1. **What can open a file.** The code shows which functions lead to a call of Windows or a library that opens files. In the games below that was 18 to 737 functions.
2. **Let them.** Each one is called in the copy, with objects and arguments that the game's own code uses. Reading gets the real file. Writing gets a file that only exists in that call.
3. **Which file is the save.** The number from the screen is changed in the copy, and the function writes again. When the file changes with it, that is the save. The innermost function that did all of the writing is the one that saves.
4. **What reads it.** That file, with the changed number in it, is given to every function that opens the same path. The function that brings the changed number back into the game's memory is the one that loads.
5. **What tells that the world is ready.** The functions that the game calls beside the one that loads, and from a few other places too, are listed. This is a guess from the shape of the code.

## How far to trust it

| | What it means |
| --- | --- |
| **Proven in the copy** | The number on the screen went into the file, or came back out of it, and no other function did the same |
| **Lead** | It wrote or read a file. Without `--shown`, everything is a lead |
| **The code hands it the path** | Nothing in the copy read the save. This function gets the same path as an argument |
| **World is ready** | Always a lead |

**Proven in the copy is no proof for the running game.** Hook the function, save and load once, and see that it runs exactly then.

When `library` has a proven function and your answer is another one, it leaves that ID out and asks again.

## Measured

RESULTS

## Limits

- **A save written by another thread is missed.** Many large games hand the save to a queue and return. The copy runs one function on one thread. Then [follow a marked save](MARKED-SAVES.md) in the running game.
- **So is one that Windows cannot be seen writing**, such as through a store's cloud service or a database.
- **Scrambled code cannot run in the copy.**
- **It runs one step of the game at a time.** A game that loads over many frames shows only its first part.
- **A function can need arguments that nobody can guess.** The report says how many were tried.
- **The world may be ready in more than one place.** Try each lead with a new game and with a loaded save.
- **Decimal arithmetic of very old code is approximate** in the copy. That can change the last digits of what is written.
- Only small games were measured, all built with one compiler. Large ones can turn out worse.
