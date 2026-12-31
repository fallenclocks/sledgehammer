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

## How it works

1. **Types.** An empty object of each class, which has nothing but its virtual table, is asked for its type by calling its first few virtual functions. The answer depends on the class alone, so it is the record of the class. The right virtual function is the one whose answers have lists of fields.
2. **Fields.** The list of a type's fields is the one whose elements all point back to the type. Within an element, the kind of the value is a pointer to another object, and the offset is the number that differs from field to field.
3. **Exact types.** Real objects are asked too. An object of a class that a script made has the virtual table of a parent, and another virtual function that knows better.
4. **Names.** A name is a pointer to a text, or a 64-bit FNV-1a hash of a text that is somewhere in memory. Of several texts in a record, the name is the one that differs from record to record.
5. **Kinds of value.** Plain kinds such as a number may have no name in memory. The virtual function that gives the right name for every type is asked for theirs, and so for sizes.
6. **Functions.** They are on other lists in a type whose elements point back to it. Native code is either an address in the record or a number that counts through a table. The table's start is the one with which functions write as many bytes as their result has.
7. **Members.** Every function that takes nothing and returns something is called on up to six real objects. Then each cell that it read gets another value, one after the other, and the function is called again. A cell whose new value comes back as the answer is the member. A cell that only changes the answer is what the answer was worked out from.

When a step finds nothing that fits, the command says that the game has no such list, and reports nothing.

## Measured

- **A stand-in game in C++**, built with MinGW and running under Wine, with type names as hashes, classes made by scripts, and members that only functions name. 0.3 seconds. Of 672 addresses with a known right name, 404 stand in an object, and all 404 got that name. The other 268 stand in blocks behind an object and are reported as part of none.
- **Cyberpunk 2077** (build `d9e567071cf2`), in a copy of the game in play, on a PC with 16 logical processors: 24 seconds, and 1 GB of memory besides the copy itself. 11,100 types, 30,599 fields (one without a name), 2.6 million objects, and 37,437 functions, 14,299 of them with native code. An earlier search with separate code had found 10,631 of these types: every size, field name, field offset and kind agrees. For 1,722 types the earlier search had missed the parent.
- **Members that functions return**, there: 669, and all of them the same in a second copy from the same session. Of 40 random ones, checked against the machine code and up to 150 live objects each, 35 look right, 1 is wrong and 4 are unclear. None of those marked `exact` is wrong. One of the members is the amount of a stacked item, which only a function names. Edited saves had led to the same offset before.
- **Flare** and a second free program without such a list: "no list of types found", as it should be.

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

### How the data is read

1. **Names.** Every word in memory that points to a short text, or that is the 64-bit FNV-1a hash of a text in the program.
2. **Lists.** Names at equal distances, pointers to records with a name at the same place, or pairs of a name and a pointer to a record.
3. **Places.** The number beside the names that rises from entry to entry by different steps. In a list that is in the order of its names, the numbers have to differ and rise once they are sorted.
4. **Owners.** Something points to each list and knows where it ends or how long it is, or the list ends with an empty entry. How it does so is learned from the long lists and then finds the short ones.
5. **Types.** The name and the size stand near the owner, or near a record that leads to it. The size is the number that is never smaller than the last place and stays close to it. When other records lead to the same owner, the right one is the one that it points back to.
6. **Places in functions.** Some engines ask a small function for a member and leave the place out. When that function only returns a member, and stands in the program file in the open, its one instruction tells the place.
7. **Refusals.** A way to read the lists is left out when the sizes do not look like sizes, when many members would share a place, when the same few names stand everywhere, or when the numbers only count, as in an enumeration. A list without sizes has to pass more: nearly every type needs a different place for each member.

For lists with nothing but hashes, the places come first: four or more records, or a list with a second one of places beside it, where the places rise. Then the hashes have to spread evenly over all numbers in each of their bytes, some member hashes have to come back in other types, nearly every type needs a hash of its own near the pointer to its list, and the places must not lie far apart or often be odd. In a program without such a list, something else can still pass now and then, so fields of a type without a size are always leads (`unconfirmed`). Only then are short lists read too.

### Measured on data

| Program | Fields with a place | Right | Wrong | No answer key |
| --- | ---: | ---: | ---: | ---: |
| Spring engine 106, main menu | 1,421 | 1,406 | 0 | 15 |
| ROOT 6.36 | 435 | 431 | 0 | 4 |
| CPython 3.12 | 270 | 252 | 0 | 18 |
| Made-up Windows program, names as text or only as hashes | 1,868 | 1,868 | 0 | 0 |
| A large commercial game, main menu | 12,452 | 12,429 | 0 | 23 |
| Another one, its program file alone | 43,279 | 43,279 | 0 | 0 |
| The same game, running, main menu | 43,279 | 43,279 | 0 | 0 |

The truth comes from the debug information of Spring, from ROOT's own functions, and from the made-up program itself. ROOT lists 755 fields, so 324 were missed. For CPython it comes from reading its documented tables, which hold 319 entries. Two of the 96 types found there are no types at all. The version before gave nothing for CPython, and the rules for lists with an empty entry at the end were made on it, so it is no blind test.

The first commercial game has nearly half of its functions scrambled in the file. Its data was copied once, at the main menu and offline. It keeps names only as hashes, and tells a third of the places only in small functions. Two notes on that row:

- **The rules were improved on this same copy**, so it is no blind test. The first built version told 8,120 places right and 2,205 wrong there.
- **Most of the answer key comes from the same copy**, read by hand. A check from outside is 2,344 places known from the program file alone: the reader names a member at every one of them. Another 2,746 members were found by name only, without a place. The search took 9 seconds and 0.5 GB of memory.

**The second commercial game is scrambled as a whole, and its data is not.** Its list of 6,953 types stands ready in the program file and is read in a second, with no game running. It keeps nothing but 32-bit hashes. The texts in the file name about 5% of the types and 9% of the fields, and a word list taken from the running game about 10% and 36%. The rest are known by their hash. At the main menu of the running game, the copy takes a second and the search under two minutes, and it also gives the size of all but 7 types, with none wrong. The key was read by hand from the same file, places were not compared with objects in the game, and the rules were made on it, so this is no blind test either.

**Programs without such a list**: OpenTTD, Hedgewars, SuperTuxKart, Warzone 2100, LibreOffice, Chromium and GIMP. The command finds nothing, which is right. FFmpeg keeps its options in such lists, but many of them share a place, so it is refused as well. (Warzone 2100 and Chromium were tried with an earlier version only.) The first version did find 58 types in OpenTTD that are none, and a few false ones in ROOT and Spring. The rules against them were made on these three, so they are no test of those rules any more.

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

### How a file is read

1. **Lists.** Pointers in data that lead to records with a name, or rows with a name at the same distance. Lists whose entries can be of one kind are put together, and what follows is asked of all of them at once.
2. **Kind.** The small number that tells best what else an entry holds, such as which of its words are pointers.
3. **Place.** The number that rises within a list and starts again in the next one. Some switches have a tiny function that sets them in place of a number. Its one instruction tells the byte and the bit.
4. **Type.** The record that holds a pointer to the list and its length. The size is the number there that is never smaller than the last place and grows with it. The name is a text that differs from record to record, and the parent is a pointer to another such record. When the record has no name or size, the row beside the function that takes the record up can have them.
5. **Code.** In every function, the calls of one function with a number that rises from call to call and a new name each time. The type is found by walking back through what the calls hand on, up to the call that gave it its name and its size. Without such a call the numbers are taken for something else and left out. Hashes are looked up among the texts of the file.
6. **Marks.** An entry whose number does not fit stays in the report. It is marked, or it has no place.

### Measured on files

These are files of free programs with lists that could be checked. The truth is read from the files with separate code that is told the layout.

| Program | Fields | Sure and right | Sure and wrong | Leads right | Leads wrong | Leads that are no field | Missed |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Python 3.12 | 222 | 98 | 0 | 140 | 0 | 6 | 2 |
| psycopg | 72 | 57 | 0 | 15 | 0 | 0 | 0 |
| OpenSSL `libcrypto` | 802 | 629 | 0 | 130 | 21 | 25 | 22 |
| FFmpeg `avcodec` | 1,191 | 0 | 0 | 829 | 0 | 503 | 362 |
| Python `cryptography` | 637 | 496 | 0 | 106 | 6 | 166 | 29 |
| FFmpeg `avformat` | 691 | 0 | 0 | 638 | 1 | 149 | 54 |
| FFmpeg `avfilter` | 2,873 | 0 | 0 | 1,499 | 159 | 396 | 1,219 |

A field that two lists hold is counted twice. In FFmpeg, the record that owns a list does not hold the size, so nothing there is sure.

**The first look at a new program was worse than this table.** The rules were made on the first four rows. On the last three the first run gave 191 wrong sure places in `avfilter`, beside 100 right ones, and found nothing in `cryptography`. Four rules were changed after that, so these rows are no longer a test. Four more files with short lists (135 fields), and a second FFmpeg build with 1,413, gave nothing at all.

**Made-up programs**, with a layout, an order of columns and lists drawn at random for each one. The numbers are from programs that no rule was made on, read once with the finished code:

| Made of | Programs | Fields | Sure and right | Sure and wrong | Type names wrong | Sizes wrong |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Lists of pointers to records | 60 | 64,548 | 61,791 | 4 | 0 | 0 |
| Rows of equal size | 60 | 64,548 | 61,817 | 5 | 0 | 0 |
| Code, built with MinGW | 40 | 12,201 | 12,094 | 0 | 0 | 0 |

Another 120 programs of the first two kinds, read before the last rules were added, had 10 sure places that were wrong. In one of them, 23 types got the name of the record beside theirs. All its fields were marked as leads, as the reader saw that the names could belong to either.

**Programs gathered apart from the work**, so that no rule could be made on them: eleven, among them a game, two parts of a level editor, a media player, a debugger and a large desktop program. In nine the command finds no type, which is right, and the packed one gives nothing. The desktop program holds a security library with lists of its own. There, 9 of 122 types had been given the size of the record beside theirs, with 25 of 326 sure fields. A number behind the end of a record is no longer taken, and all 113 types that now have a name and a size have the right ones.

In 18 other programs, such as `x265` and `libcurl`, the command finds no type. In three it gives leads that are wrong: V8 (8 types), `dxcompiler` (59) and one free game (3). None of them is sure. In `libvmaf`, which no rule was made on either, it found 10 types with 66 fields. All 66 places are right, and 56 of them are marked sure.

**Speed and memory** on 4 processors: 1.1 seconds and 122 MB for V8 (44,509 functions), 1.3 seconds and 149 MB for `dxcompiler` (41,786), and 3.7 seconds and 402 MB for OpenCV (90 MB, 147,547 functions).

**Three games**, read on a player's PC with this code. The truth is a list from the running game for the first one, and the symbols that come with the game for the second:

| | Cyberpunk 2077, an engine of its own | Satisfactory, two Unreal Engine 5 modules |
| --- | ---: | ---: |
| Types | 9,078 | 10,402 |
| Sizes right and wrong | 8,436 and 0 | 9,396 and 0 |
| Sure places right and wrong | 14,501 and 4 | 28,415 and 0 |
| Leads right and wrong | 2,691 and 12 | 3,335 and 50 |
| Parents right and wrong | 7,287 and 0 | none given |
| Kinds right and wrong | 16,801 and 207 | not compared |
| Named functions right and wrong | not compared | 20,560 and 10 |
| Time and memory | 3.8 s, 0.7 GB | 2.3 s and 3.2 s, 0.24 GB |

The running game knows 11,100 types, so about one in four is missing from the file's list or has no size there. Oblivion Remastered, an Unreal game in one large program without symbols, gives 17,445 types, 56,464 sure places and about 33,700 named functions in 17 seconds. Nobody can check those.

These games showed what free programs had not: sizes made with a 32-bit `lea`, names that all start behind the same two letters of a longer text, and functions with a large stack. The rules for them were made on Cyberpunk, so its column is no blind test. The places in the Unreal modules were right at the first run.

**Names of functions** were the weak spot. In the first version, 728 of 11,498 names in the two modules belonged to the function of the row beside. A table of names and functions does not say where a row starts, and one program can hold both orders. Now the two ends of the table tell: it goes on as long as its columns hold the same sort of thing, and has to end where a row ends. A table that can still be read in two ways names nothing. The programs that were gathered apart from the work had two more such tables, with 21 wrong names. They are right now, or left out.

**A library that the program carries** can have such a list, too. OpenSSL and its relatives describe a certificate in tables that look just like a game's own, with members such as `issuer` and `keyid`. In a blind test on a commercial game all 135 types were of that library and none of the game. They are now told by how their records are built and tied to each other, not by their names, and left out: the command says how many, and the report keeps only their names under `libraries`. In five free Windows programs with four generations of that library, 560 of 568 types are left out. The other 8 are small tables of the library that do not describe a certificate. They have no size, or a wrong name, and stay in the list. The tables above were measured before this was added.

### Limits of reading a file

- **Other libraries** are not told apart by their tables. A type is also left out of `library` when its outermost namespace is that of a well-known library, such as `physx::`.

- **No size, no sure place.** Lists whose types have no size anywhere give leads only.
- **Short tables.** Tables of one to three rows, one behind the other, can pass for one table of longer rows, or be missed. They are leads.
- **Switches** that share a byte are the likeliest sure places to be wrong. Of the 9 wrong ones above, 5 have the right byte and lack the bit.
- **Choices look like fields.** A list of names with rising numbers that has no size can be either.
- **Kinds** are often a number of the engine's own, and its meaning is not known. Code gives a kind a name when a text belongs to it.
- **Several types in one function** without a call of their own are not told apart. Names of one letter are not read.
- **32-bit hashes** are only looked up when many more of them have a text than chance would give.
- **Packed or encrypted programs** stay closed.
