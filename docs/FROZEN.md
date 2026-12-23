# Calling a game's functions in a frozen copy

`sledgehammer-discover frozen` finds functions such as "add health" or "take gold" without playing. It takes one copy of a running game's memory, calls every function of the game in that copy, and lists the ones that change the numbers on the screen.

The copy holds everything the game knew at one moment, so a function called in it finds the real player, the real world and every table it needs. The game's code runs in an interpreter, never as real code, and what it writes goes to private pages that are thrown away after each call. The game itself is only read. A function that would crash it, empty the inventory or delete a save only does so in the copy.

Windows only, for single-player games. Developer only: nothing here ships to players.

## Use it

1. Start the game and load a save. Take some damage first, so that health is below its maximum.
2. Pause on a screen that shows several of the player's numbers: health, money, level, experience. Unusual numbers are best. 87 is good, 100 stands everywhere, and a level of 5 says almost nothing on its own.
3. Run the tool with the numbers as the screen shows them:

```powershell
cargo run --release -p sledgehammer-discover -- frozen --process Game.exe `
  --number health=87 --number max_health=120 --number gold=743 --out frozen-hunt.json
```

The game can go on as soon as the tool says that the copy is taken. The hunt then runs on the copy alone and uses every processor core.

| Option | Meaning |
| --- | --- |
| `--process <game.exe>` or `--pid <N>` | The running game |
| `--number <name>=<value>` | A whole number from the screen, repeatable. Two or more that belong to the player find the player. |
| `--copy auto\|clone\|pause` | `clone` asks Windows for a copy that shares every page with the game until one side writes, and the game plays on. `pause` stops the game while its writable memory is copied, which needs that much free memory. `auto` tries `clone` first. |
| `--minutes <N>` | Stop after about this long and report what was tried (default 30) |
| `--out <report.json>` | Write the report (`sledgehammer.frozen-hunt/1`) |

## What comes out

The report has three lists. Each entry gives the address of the function, the number it changed, whether it adds, subtracts or sets, which argument it used and in which kind of register, and how to find the object it worked on again (class, global pointer, offset of the number).

| List | What it means |
| --- | --- |
| `leads` | The function needs no object, or the game's own code hands it this one, or another of its class |
| `unsure_leads` | It adds or subtracts, but on an object that nothing in the game's code says it is for. A function made for a chest changes the player when it is given the player. |
| `weak_leads` | The same for functions that only set a field. Most are made for something else. |

**These are leads.** That a function changes health in the copy is strong evidence of what it does, and still no test in the game. Nothing here names or approves anything. Call the function once in the running game, see the number change, and record that the usual way.

The report holds addresses of one build. Keep it private, like every other report. No memory of the game is written to disk.

## How it works

1. The [safety gate](ARCHITECTURE.md) decides first, as for everything that touches a game. A game with anti-cheat, a packaged game, an online launch, and a program file that is packed or encrypted are refused.
2. `sledgehammer_emu::process` takes the copy. Pages are read from it when something first needs them, so a hunt reads a small part of the game's memory.
3. `survey` looks for the numbers. Places where several of them stand close together are where the player is. It also collects the game's objects by their virtual tables.
4. `hunt` first calls the virtual functions on objects of their own class and notes which objects each function hands on. Then it calls every function with a plain number and with up to a few hundred objects as the first argument, and with small test numbers as the others. When a watched number moves by exactly a test number, it repeats the call with that number changed, and a function that follows it is a find.
5. All of that runs twice, the second time with other values in the watched places. A find that the second pass speaks against is dropped.

Calls into Windows and the C runtime have stand-ins for memory, strings and locks. Anything else that needs the system returns 0.

## Measured

On two free games built from source with symbols, so that every find could be checked against its name. Windows program under Wine with `--copy pause`, 4 cores, each game freshly started and running:

| Game | Functions | Time | `leads` | `unsure_leads` |
| --- | --- | --- | --- | --- |
| Flare 1.14 | 6,830 | 32 s | 5, all right | 4, of which 2 right |
| Dungeon Crawl Stone Soup | 27,143 | 95 s | 18, all right | 2, both wrong |

The seven Flare functions that change health, gold and experience by an argument were known beforehand, and all seven are among the nine finds. `weak_leads` had 93 and 245 entries and was not checked.

Two of the Flare functions were then called once in the running game and did what the copy had said.

The rule that splits `leads` from `unsure_leads` was made while looking at these two games, so expect it to be less clean on the next one. Both were built with GCC. No commercial game and no game built with Microsoft's compiler has been measured.

## Limits

Expect fewer finds on a large commercial game than on these two:

- **Changes that wait.** Many engines put a damage or money request in a queue and apply it in a later frame. The call then changes no number, and the function is missed.
- **Script calls.** Functions that scripts call may take their arguments from a script's own stack instead of registers, such as REDengine's script functions and RAGE's natives. The tool passes registers only.
- **Numbers far from the player.** Health can live in a shared table of stats, reached through an ID. Functions that take the ID as an argument are only found when the ID is among the test numbers.
- **Encrypted or packed code** stays closed.
- **Full health.** Healing at full health changes nothing, so it is missed.
- **Two objects.** A function that needs a real object as its second or third argument gets a number or blank memory there.
- **Instructions** the interpreter does not know end a run: x87, AVX-512, and a few rare ones.
- **Time** grows with the number of functions. A game with ten times as many as Dungeon Crawl may take a quarter of an hour or more on 4 cores, and `--minutes` cuts it off.
- **Other threads** stand still. A function that waits for one never returns.
