# Reading a game's own names for its data

`sledgehammer-discover types` tells what the places in a game's objects are called. Many engines keep a list of their own types in memory, for scripts, saves and editors: every type with its name, its parent, its size and its fields. The command finds that list in one frozen copy of a running game and writes it down. Then it goes on to members that are on no list: it calls the simple functions that types offer to scripts, such as "get armor", in the copy, and notes which member each one returns.

It is told nothing about the layout. Every part of the list is found by its structure, so the same command works on engines that nobody has looked at yet, as long as they keep such a list. The game itself is only read, its code runs in an interpreter on [private pages of the copy](FROZEN.md), and no memory is written to disk.

Windows only, for single-player games. Developer only: nothing here ships to players.

**Without starting the game**, the same command reads the lists that lie in a program file. That is a second way with its own section, [From the program file](#from-the-program-file), and it works on any system.

**When the game's code is scrambled**, use the third way, [From the game's data alone](#from-the-games-data-alone). It looks at no code, and the main menu is enough.

## Use it

Start the game and load a save, so that the game has objects of its types. Then:

```powershell
cargo run --release -p sledgehammer-discover -- types --process Game.exe `
  --find health --find ammo --out .sledgehammer-local\types.json
```

| Option | Meaning |
| --- | --- |
| `--process <game.exe>` or `--pid <N>` | The running game |
| `--copy auto\|clone\|pause` | As for [`frozen`](FROZEN.md#use-it) |
| `--find <text>` | Show the types, fields and functions with this in their name, repeatable |
| `--address <hex>` | Show what an address of the running game is part of, repeatable. Use it on an address that a memory search or [`goals watch marked`](MARKED-SAVES.md) has led to. |
| `--out <report.json>` | Write the whole list (`sledgehammer.frozen-types/1`) |

## What comes out

For every type: its name, its parent, the size of its objects, its virtual tables, how many objects of it there are, its fields (name, offset, kind and size of the value), and the functions it offers to scripts (name, parameters, result and native code). `layout` says where the game's own records keep all this, for reading them in the running game.

A function can also have `returns`, the member it was seen to return: its offset in the object, or behind the pointers in `through`. `exact` means that the answer is the member as it stands. Without it, the function works its answer out from that member, such as a share from an amount.

A field marked `apart` is not in the object itself. Classes that a script made often keep their values in a block of their own, and the offset counts from the start of that block.

**The names are the game's own, and which place each belongs to is worked out.** Look at a value in the running game before you rely on it. Nothing here names or approves anything in a project.

The report holds names from the game and addresses of one build. Keep it private, like every other report.

## Limits

- **No list, no names.** A game may keep no such list, or only in its tools. An engine whose objects do not tell their type through a virtual function, or whose kinds of value are no objects, is not read from a running game. Unreal Engine is one of them. Its lists lie in the program file, so try [that](#from-the-program-file).
- **Lists of pointers only.** Fields that stand in the list themselves, or hang on a chain, are not found.
- **Script functions** are called with the object, a script frame and a place for the answer. Functions that return their answer in a register get no `returns`.
- **Members behind pointers** are less certain than those in the object: a pointer that the function read is taken for the way to the member when the member stands closely behind it.
- **Members marked as worked out** are the likeliest wrong ones. A function that compares two blocks of memory, or reads a number only as a limit, names one cell of these.
- **Freed objects** still look like objects and are counted.
- **`--address`** knows objects, and not the blocks that they point to.
- **Encrypted or packed code** stays closed.

## From the game's data alone

Some games keep a part of their code scrambled, and the two other ways then find little or refuse. But the list of types is no code. The engine builds it when the game starts, and from then on it lies in memory as plain data: names, places and sizes. This way reads it there.

```powershell
cargo run --release -p sledgehammer-discover -- types --process Game.exe --data-only `
  --find health --out .sledgehammer-local\types.json
```

Start the game, wait for the main menu, and run it. Nobody has to play. The game can be closed as soon as the command says that the data is copied, which takes a second or two.

| Option | Meaning |
| --- | --- |
| `--counts` | Print how much was found and no name, for a report that others may see |
| `--names <words.txt>` | More texts that a [hash](#lists-that-keep-only-hashes) can stand for, one in each line |
| `--find`, `--out`, `--json` | As above. `--copy` and `--address` do not go with it |

With a program file in place of `--process`, the command looks only at lists that stand ready in the file. No game runs, any system will do, and it takes seconds:

```powershell
cargo run --release -p sledgehammer-discover -- types Game.exe --data-only --counts
```

Try this first. Most engines put their list together when they start, so often only the running game has it.

**What it does to the game.** The [safety gate](ARCHITECTURE.md) decides first, as for everything that touches a game. Then the game is opened for reading, its data is copied into the tool's own memory once, and the tool lets go of it. The game keeps running. Code is left out. Some protected games let everything in their program be run once it is loaded, and there the table of sections in the program file tells code from data. The game is not paused or changed, nothing is loaded into it, and no memory is written to disk. When Windows or the game refuses, the command stops and tries nothing else. The copy needs as much free memory as the game has data, and a third more. **Forza Horizon games are always refused**, because they are played online and a ban would be the price.

### What comes out of the data

The report has the same schema. `copied_by` is `data`, and there are no parents, objects, virtual tables or functions. Every field has a `grade`, as [in a report from a file](#what-comes-out-of-a-file):

- `sure`: the place lies inside the type and no other field has it.
- `lead`, with the `doubt` that says why: `outside` the type, `shared` with another field, or `unconfirmed` without a size.
- A field without `offset` is on the list, and its place is not known.
- `at` is there when the list did not hold the place and a small function in the program file told it.
- A field without a `name` is one whose hash has no text in the program.
- A name such as `#1A2B3C4D` is a hash, in a list that keeps nothing else.

### Lists that keep only hashes

Some games ship without the names and keep a hash of each. The list is as useful as before, only the names are missing: a hash stays the same after an update, so what was learned about a field can be carried to the next version. The command finds such a list by everything else about it, and then tries common functions (FNV-1 and FNV-1a, Jenkins one at a time, CRC-32, djb2, sdbm and MurmurHash3, each also in lower case) on every text in the program. The one that explains far more hashes than the others is the right one.

A hash of 32 bits is short, so now and then a wrong text fits by accident. The command says how many of its names that is likely to be. Check a name that matters. `--names` helps when names are known from elsewhere, such as scripts, tools or the texts of another version of the game.

A running game also tells the sizes, which often stand only in memory.

### Limits of reading the data

- **No list, no names.** The game may not keep one, or build it only when something needs it.
- **Other hashes.** A function that is not in the list above, or one that starts from a secret number, leaves every name as its hash.
- **Only hashes, and few types.** Without any name, a list has to have at least 30 types and 150 members.
- **Lists of fewer than four members** are found only when the game has longer ones as well.
- **A game that is scrambled as a whole** has no open functions in its file, so places that only functions tell stay unknown. [The recorder's snapshot](SNAPSHOT.md) reads the same list from inside the game and sees the functions that the game has restored by then.
- **The game goes on** while its data is copied. A list that is being built at that moment can be read half.

## From the program file

A game that keeps a list of its types has to build it from something in its program. There are two ways, and the command reads both:

- **Tables in data** that the compiler laid down: rows of equal size, or lists of pointers to records. Every entry holds a name.
- **Code** that hands over one member after the other when the game starts: calls of one function, each with a name (or the hash of one) and a number that rises.

```powershell
cargo run --release -p sledgehammer-discover -- types "C:\path\to\Game.exe" `
  --find health --out .sledgehammer-local\types.json
```

The file can be a `.dll` too, and games often keep their types there. The file is only read, and none of its code runs. `--find`, `--out` and `--json` work as above. `--counts` prints how much was found and no name, for a report that others may see.

### What comes out of a file

The report has the same schema. There are no objects, virtual tables and `layout`, as no game runs, and `copied_by` is `file`. These come in addition:

| Field | Meaning |
| --- | --- |
| `read_from` of a type | `from` is `data` or `code`, `rva` is the table or the function, and `record` is the type's own record |
| `grade` of a field | `sure` or `lead`, for its place and its name |
| `doubt` of a field | Why it is a lead |
| `part` | The entry describes a part of the field beside it, such as the elements of a list. Its number is no place in the object. |
| `other_names` | Other texts for the same field, such as the name in the code beside the one for the editor |
| `bit` | The bit, for a switch that shares its byte |
| `at` | The entry, or the call that hands the field over |
| `functions` | Functions that a table names: name, code and row |
| `values` | Lists of names with numbers that are no places, such as the choices of a setting |

A field without `offset` is on the list, and its place is not known. A size of 0 means the same for the size. The doubts:

- `outside`: the place lies outside the type.
- `order`: it breaks the rising order of its list.
- `shared`: another field claims the same place.
- `unconfirmed`: only the order of the numbers says that they are places. Without a size there is no second check.
- `name`: the name is cut, or the type's name may be that of the record beside it.

`sure` means that the size of the type is known, every number of its list fits into it and rises, and most lists that are read in the same way pass too. **It is worked out, like everything here.** Look at a value in the running game before you rely on it.

The functions that tables name also go into the names that `catalog`, `bind` and the AI tools use, with the grade of other registry entries. A function that a registry had already named is not named twice, and a table of fewer than eight rows counts only when something in data points to it. A function that many rows share, such as the reader of a kind of field, gets none of their names. `scan-reflection` uses the same lists for its clusters.

### Limits of reading a file

- **Other libraries** are not told apart by their tables. A type is also left out of `library` when its outermost namespace is that of a well-known library, such as `physx::`.

- **No size, no sure place.** Lists whose types have no size anywhere give leads only.
- **Short tables.** Tables of one to three rows, one behind the other, can pass for one table of longer rows, or be missed. They are leads.
- **Switches** that share a byte are the likeliest sure places to be wrong. Of the 9 wrong ones in [the measurements](GAME-TYPES-DETAILS.md), 5 have the right byte and lack the bit.
- **Choices look like fields.** A list of names with rising numbers that has no size can be either.
- **Kinds** are often a number of the engine's own, and its meaning is not known. Code gives a kind a name when a text belongs to it.
- **Several types in one function** without a call of their own are not told apart. Names of one letter are not read.
- **32-bit hashes** are only looked up when many more of them have a text than chance would give.
- **Packed or encrypted programs** stay closed.
