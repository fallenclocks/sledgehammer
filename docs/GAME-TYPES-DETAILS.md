# How `types` works, and how well

How [reading a game's own names](GAME-TYPES.md) works inside, and what was measured. The command reads three sources, and each has its own part here: a copy of the running game, the game's data alone, and the program file. You don't need this page to use the command.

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

## How the data is read

1. **Names.** Every word in memory that points to a short text, or that is the 64-bit FNV-1a hash of a text in the program.
2. **Lists.** Names at equal distances, pointers to records with a name at the same place, or pairs of a name and a pointer to a record.
3. **Places.** The number beside the names that rises from entry to entry by different steps. In a list that is in the order of its names, the numbers have to differ and rise once they are sorted.
4. **Owners.** Something points to each list and knows where it ends or how long it is, or the list ends with an empty entry. How it does so is learned from the long lists and then finds the short ones.
5. **Types.** The name and the size stand near the owner, or near a record that leads to it. The size is the number that is never smaller than the last place and stays close to it. When other records lead to the same owner, the right one is the one that it points back to.
6. **Places in functions.** Some engines ask a small function for a member and leave the place out. When that function only returns a member, and stands in the program file in the open, its one instruction tells the place.
7. **Refusals.** A way to read the lists is left out when the sizes do not look like sizes, when many members would share a place, when the same few names stand everywhere, or when the numbers only count, as in an enumeration. A list without sizes has to pass more: nearly every type needs a different place for each member.

For lists with nothing but hashes, the places come first: four or more records, or a list with a second one of places beside it, where the places rise. Then the hashes have to spread evenly over all numbers in each of their bytes, some member hashes have to come back in other types, nearly every type needs a hash of its own near the pointer to its list, and the places must not lie far apart or often be odd. In a program without such a list, something else can still pass now and then, so fields of a type without a size are always leads (`unconfirmed`). Only then are short lists read too.

## Measured on data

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

## How a file is read

1. **Lists.** Pointers in data that lead to records with a name, or rows with a name at the same distance. Lists whose entries can be of one kind are put together, and what follows is asked of all of them at once.
2. **Kind.** The small number that tells best what else an entry holds, such as which of its words are pointers.
3. **Place.** The number that rises within a list and starts again in the next one. Some switches have a tiny function that sets them in place of a number. Its one instruction tells the byte and the bit.
4. **Type.** The record that holds a pointer to the list and its length. The size is the number there that is never smaller than the last place and grows with it. The name is a text that differs from record to record, and the parent is a pointer to another such record. When the record has no name or size, the row beside the function that takes the record up can have them.
5. **Code.** In every function, the calls of one function with a number that rises from call to call and a new name each time. The type is found by walking back through what the calls hand on, up to the call that gave it its name and its size. Without such a call the numbers are taken for something else and left out. Hashes are looked up among the texts of the file.
6. **Marks.** An entry whose number does not fit stays in the report. It is marked, or it has no place.

## Measured on files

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
