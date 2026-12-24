# Follow the save: experiment

Lab code, not reviewed, never shipped. It answers one question: where in memory does everything in a save come from? It stops a running single-player game at the moment it saves, copies its memory, and runs the game's own save code on in the copy, following every byte.

**`catch`** (Windows) attaches as a debugger and uses only the processor's four debug registers. No code of the game is changed and nothing is put into it. The safety gate decides first. It writes every stop with its stack to `stops.txt` and, at a chosen stop, keeps a copy of the memory (`PssCaptureSnapshot`, in memory only) and every thread's registers (`moment-N.json`). It leaves by itself after `--seconds`, or when a file called `stop` appears in the output folder. **Never kill it**: the debug registers would stay set and the game would crash at the next stop. The copy lives until a file called `release` appears.

```
catch --process Game.exe --out <private folder> --folder "<part of the save folder's path>" --seconds 60
catch ... --find 20000:<class table>:78        a cell that holds 20000, 0x78 bytes into an object of that class
catch ... --entry <function> --take 0:1 --once copy when that function starts
```

**`saveflow <moment.json> resume --buffers --out trace.txt`** goes on in the copy from where the stopped thread stood. Nothing it does reaches the game or the disk; files it would write are caught. `py/flow.py` turns the trace into fields.

**`saveflow <moment.json> registry --tables <list> --out registry.json`** reads the game's own list of types from the copy, when it has one: types, parents, sizes, fields with name, kind and place. No layout is given. Objects answer with their type; a type's fields are the list whose elements point back to it; names are the numbers that are the FNV-1a hash of a text in memory. `--tables` is a list of class tables (from `../classes-without-rtti` or `py/fields.py`) and can be given more than once.

With `--saved saved.txt --look <unpacked save> --named names.txt [--nodes nodes.json] [--tags tags.tsv]` it then names the place behind every byte of the save, as `type.field[3].inner`, also inside structures, lists and the separate block that holds the values of scripted classes. `--tags` (from `py/tagged.py`) gives the names that a save writes itself. Then it also looks for the live object of every record, by class and number (which may be worked out from two members of the object), and compares field by field; another object of the same class is the control. The names stay private; it prints counts.

Many members are saved without being on the list of fields. Types that scripts can use also list functions, and `registry` runs each one that has no parameters on live objects in the copy: the bytes that `GetArmor` answers come from the member that holds the armor, also behind pointers. Such a member is named `type.GetArmor()`; `~` marks an answer that was worked out from the member. `--members out.txt` lists them. `--texts names.txt` (a hash and its text per line) also counts every other name that stands in the save as its hash.

`toy/registry.cpp` is a stand-in for such a game. On it all 656 values on the list and all 160 that only a function names get the right name.

**A right save does not prove a live value.** Many games pack a part of their state before the save job starts. The trace then ends at the packed copy: changing it changes the save, but not the game. `py/poke.py` cannot tell the two apart; the comparison with the live object can.

**`toysave <folder>`** is a small stand-in for a game with a job system, for trying all this without a game.

The feature `free-games` can write the memory to a file, for free games in the lab only. Everything written stays in the private output folder; share counts and offsets only.
