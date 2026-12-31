# Functions, fields and two versions side by side

These commands look at how the program is built: who calls whom, which fields of an object a function reads and writes, and which function in a new version is the old one. They read files, except where stated, and run nothing of the game.

Use them when a [report](OFFLINE-INDEX.md) or [another way of finding things](FINDING-THINGS.md) has given you a function, and you want to know more about it.

| I want to | Command |
| --- | --- |
| See what is around one function | [`structure`](#look-around-one-function) |
| Match an old and a new version | [`match-builds`](#match-two-versions) |
| Get a closer look at what functions do with their data | [`decompile`](#look-closer-with-ghidra) |
| See what changed inside functions | [`struct-diff`](#look-closer-with-ghidra) |
| Draw up classes and their fields | [`object-graph`](#look-closer-with-ghidra) |
| Find a game's own lists of fields, and make bindings from them | [`scan-reflection`, `auto-bind`](#make-bindings-from-the-games-own-names) |
| Bring in facts from another tool | [The exchange format](STRUCTURE-REFERENCE.md#exchange-calls-and-fields-with-a-local-tool) |

## Look around one function

With `$tool`, `$out` and the game's program in `$exe`, from [the offline guide](OFFLINE-INDEX.md#open-a-private-discovery-report):

```powershell
$queue = & $tool investigate --project $out --limit 1 | ConvertFrom-Json
$key = $queue.items[0].id
& $tool structure --project $out --function $key --depth 2 --exe $exe
```

You get up to 32 functions around it, what it calls directly, and the fields it uses, sorted by object. Where the tool lost track, it says so.

The function must be in the index of the files. One that is known only from a recording can still be looked at in the report.

## Match two versions

```powershell
& $tool match-builds --old-exe old.exe --new-exe new.exe --out-report match-report.json --json
```

For each function of the old version, this looks for the same one in the new. It goes by names, texts, instructions, callers and callees and, last, by what a function does with made-up inputs in a small simulator. The game's code never runs on your PC.

If two functions fit equally well, neither is chosen. [How well it works](BENCHMARK.md), and [each step in detail](STRUCTURE-REFERENCE.md#universal-address-database-and-build-matching-sledgehammeraddress-db1-sledgehammermatch-builds1).

To give every function a lasting number, make a database first, and move the numbers to the new version:

```powershell
& $tool address-db --exe old.exe --out old-db.json --json
& $tool match-builds --old-exe old.exe --new-exe new.exe --old-db old-db.json --out-db new-db.json --json
```

Give the old program as well as the old database. Without it, many functions cannot be moved safely, and are held back.

## Look closer with Ghidra

This uses Ghidra, a free tool for reading programs. Sledgehammer downloads a fixed version of it and of Java, checks both and keeps them away from everything else. It is optional.

```powershell
& $tool toolchain install ghidra
& $tool toolchain status
& $tool decompile --exe $exe --project $out --rvas 0x1000,0x2000 --out structure_v2.json
```

The result says how each function uses its data. It never holds decompiled source code.

With such a file for each version, see what changed:

```powershell
& $tool struct-diff --baseline baseline_v2.json --current current_v2.json --out diff.json
```

Each function and field lands in one of five groups: reviewed for this version, the same but not reviewed, changed, unclear, or missing. An approval for the old version never counts for the new one.

Or draw up the classes and their fields:

```powershell
& $tool rtti-targets --exe $exe --out targets.json
& $tool decompile --exe $exe --targets targets.json --out structure_v2.json
& $tool object-graph --structure structure_v2.json --exe $exe --out graph.json
```

## Make bindings from the game's own names

Some engines keep lists of their fields, with names, in the program.

```powershell
& $tool scan-reflection --exe $exe --out reflection-scan.json
& $tool auto-bind --exe $exe --reflection reflection-scan.json --out auto-bind
```

`scan-reflection` finds the lists. `auto-bind` turns names with one clear place into a table (`anchors.json`) and a Rust file (`sdk.rs`). Fields that rest only on such a list are left out of `sdk.rs`, unless you ask for them, and are then marked as unverified. What was left out is listed with the reason.

## Limits

- **All of this is a reading of the program, not a test of the game.** Two tools that agree on it are still one kind of evidence.
- **A field's width is not its type.** Four bytes can be a number, an amount or a colour.
- **Results are private.** They hold names from the game.
- **Nothing here approves an address.** That takes [a review](FINDING-THINGS.md#from-a-lead-to-a-reviewed-id).
