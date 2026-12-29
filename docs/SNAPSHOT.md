# The file tools on a running game

`types`, `self-names`, `classes` and `pieces` read a game's program file. Some games keep all or a part of their code scrambled on disk, and there these tools find little. The snapshot asks two questions about such a game:

1. How much do the tools find once the game runs?
2. Is one look enough, or does more code become readable later?

It is part of the recorder's harvest, for developers only. The recorder runs inside the game, copies the game's own module there, and after that the game's data for a moment, and reads only what the game has already made readable. It does not decode anything, change a page's protection, or touch the file. Code that stays closed in memory stays closed here. The safety gate and the engine packs' hazards decide first, as for every recording.

## Use

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\live-session.ps1 -Exe "<game.exe>" `
  -HarvestOnly -RecordSnapshot -HarvestSeconds 60 -HarvestEvery 3 -HarvestPasses 3
```

The first pass starts 60 seconds after the first picture, often still in the menu. The next one starts 3 minutes after the first has ended. Load a save in between, and play a little before the third. The game closes after the last pass.

Each pass also looks for [the list of types in the game's data](GAME-TYPES.md#from-the-games-data-alone). Many engines build that list outside the module, where the other tools do not look. Most lists are complete at the menu already. The copy of the data may take a third of the free memory. When the game holds more than that, this part is left out and the report says so. All of it runs at the lowest priority, so the game comes first.

The recorder reads the game's file only at the end of the last pass, because that is much work and a game that is starting needs its memory. Without a fixed number of passes it does so at the end of the first.

## What it writes

The files go to the run folder. None of them holds code.

- `<nonce>.snapshot.json` (`sledgehammer.snapshot/1`) holds counts and no names. `on_disk` is the same look at the file, and is missing until the file has been read. Each entry of `passes` has:
  - `functions`: `proven` and `weak` ones can be read, `scrambled` ones not yet, `virtualised` ones jump into a protector's section at once, and `unreadable` ones could not be copied. Parts of a function that stand elsewhere are not counted.
  - `newly_read`, `lost` and `changed`: what differs from the passes before. If later passes have hardly any `newly_read`, one look is enough.
  - `found`: how much each tool found. `refused` says why a tool gave no answer.
  - `data`: what the list in the game's data holds: `types`, `fields`, `sure_fields`, and `from_functions`, the places that only a small function told. `refused` says why there is no list.
- `<nonce>.snapshot.found.json` holds what the last pass found, with names and addresses. Keep it private.
- `<nonce>.snapshot.data.json` holds the names, places and sizes from the list in the game's data, with [the same schema as `types`](GAME-TYPES.md#what-comes-out-of-the-data). It is written only when there is such a list. Keep it private too.

## Measured

Five free programs, built with Microsoft's compiler or with Rust, were loaded the way Windows does and read both ways. The answers from memory were the same as those from the file: every type, name, class member, user of a member and piece.

Then 20% or 47% of the functions were filled with random bytes, chosen at random:

| | Members found again | Sure users found again | Sure users that the whole program does not give |
| --- | ---: | ---: | ---: |
| ChakraCore, 20% scrambled | 77% | 72% | 190 of 4,147 |
| ChakraCore, 47% scrambled | 57% | 49% | 387 of 3,057 |

So with much of the code closed, `sure` is less sure: one in eight of these users was not in the answer for the whole program. Lists of types that lie in data hardly suffer: in `cryptography`, all 178 types and 483 sure fields were still there.

The check that tells real code from scrambled code used to take 59% of ChakraCore's ordinary functions for scrambled, and 70% of `dxcompiler`'s. Microsoft's compiler notes a saved register at the end of the prologue, not at the instruction that saves it. Now it is less than 0.1% in these two, 0.1% in Python, 0.5% in `cryptography` and 1.6% in ONNX Runtime.

One commercial game has been read this way so far, Red Dead Redemption 2 in Story Mode (1.0.1491.50). Its file shows 86 of 191,145 functions; one pass at the menu read 190,161 (99.5%), and two more passes with a save loaded added one. The tools found 13,882 classes and 101,047 members there, but only 108 class names, 226 function names and no type list. A later run, with one pass at the menu, also searched 3.6 GB of the game's data. That took 12 seconds and found no type list either, so the game keeps none there or one in a form that the reader does not know. There is no answer key for it, so this says how much was found, not how much is right.
