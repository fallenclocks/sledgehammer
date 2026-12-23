# Finding a function by the name the game registers it under

Many engines keep lists that pair a name with a function: script functions, console
commands, reflected methods, event handlers. The name belongs to the engine, so it stays
when an update moves the function or changes every byte of it. A `registered_name`
signature reads such a list on the running build and returns the function.

```json
{
  "kind": "registered_name",
  "name": "GiveItem",
  "beside": ["AddGold", "SetHealth", "Teleport"],
  "via": { "table": { "stride": 24, "name_at": 0, "target_at": 16 } }
}
```

| Field | Meaning |
|---|---|
| `name` | The name, or a hash written `0x...` |
| `key` | `text` (default), `wide_text` (UTF-16), `hash64` or `hash32` |
| `beside` | 2 to 8 other names in the same list. They prove which list it is |
| `via.table` | Rows in a data section: `stride`, and the offsets `name_at` and `target_at`. A row of 8 bytes holds two 32-bit image-relative addresses, any other row holds 64-bit values |
| `via.call` | Calls to one registration function: `name_arg` and `target_arg`, 0 to 3 for `rcx`, `rdx`, `r8` and `r9` |

It is valid on `function` anchors only.

## When it refuses

The same name can stand in several lists, and a list can change. So:

* A list counts only when more than half of `beside`, and at least two, are in it. For a
  table they must stand in one unbroken run of valid rows with the name. For calls they
  must go to the same registration function.
* All lists that count must give one function. Otherwise the signature is ambiguous.
* A call counts only when straight-line code before it sets both arguments. An
  instruction whose effect on a register is not certain makes every register unknown.

A name that a game moves from one function to another in the same list leads to the new
function. That is what the name means now, but it may not be what a mod expects, so keep a
second signature of another kind beside it. [Signatures that disagree](AGREEMENT.md)
withhold the ID.

## Making one

```
sledgehammer-discover synth-locators --exe <game.exe> --name GiveItem
sledgehammer-discover synth-locators --exe <game.exe> --function 0x1234
```

`bind`, `auto-bind`, `goals auto-sig` and patch repair add one by themselves when a list
names the function. On patch day it counts as `engine_key` evidence, the same kind as the
registry pass of `match-builds`, so the two are one witness and not two.

## Limits

* Only lists in the image are found. A list the game builds in memory from other data is
  not.
* Calls are found in functions that have unwind data, which every x64 compiler for Windows
  writes for functions that call others, and in small initializers without it that end in a
  jump. Some old MinGW builds have no unwind data.
* Calls that pass the name or the function through the stack, a structure or a register set
  in another block are not found.
* A name needs at least 2 bytes, and a list at least 3 names that lead to different
  functions.

## Measured

Signatures were made on one release of a public program and resolved on a later one, for
every function that a list names and that got a signature. "Right" compares the debug
symbols of the two functions.

| Programs | Signatures | Found | Right | Renamed in the source | Wrong |
|---|---|---|---|---|---|
| CPython 3.11.0 to 3.11.9 | 854 | 853 | 850 | 0 | 0 |
| CPython 3.11.9 to 3.12.8 | 864 | 851 | 837 | 11 | 0 |
| CPython 3.12.8 to 3.13.17 | 918 | 891 | 872 | 16 | 0 |

The rest of the found ones (3 in each row) have no symbol to compare. "Renamed" was read by
hand: the C function got another name and is still the one registered under that name.

Without symbols, the answers were compared with the catalog of the later build, which
reads the lists with a separate decoder:

| Programs | Signatures | Found | Catalog agrees | Not in the catalog | Ambiguous |
|---|---|---|---|---|---|
| QuakeSpasm 0.97.0 to 0.97.1 (calls) | 159 | 159 | 159 | 0 | 0 |
| Node.js 22.12.0 to 22.20.0 | 803 | 788 | 788 | 0 | 0 |
| Node.js 22.20.0 to 24.11.0 | 832 | 769 | 128 | 641 | 23 |

Resolving one signature on the 90 MB Node.js executable took 21 ms, and 832 together 0.2 s.
No commercial game has been tried yet.
