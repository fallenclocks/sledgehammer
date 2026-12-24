# Finding SQLite inside a game

Many games keep items, prices and other rules in a SQLite database. The library is usually compiled into the game without names. `sledgehammer-discover sqlite` finds it, its version and its functions:

```
sledgehammer-discover sqlite <game.exe> [--json]
```

```
SQLite 3.45.3: list of functions at 0x1A2B3C0
  sqlite3_auto_extension  0x9C1230
  ...
```

A framework calls the same code at run time, on the loaded module: `sledgehammer_scan::find_sqlite(&image)`, then `library.function("step")`. Nothing goes into the address table, and nothing has to be repaired after a game update.

## How it works

SQLite can load extensions, and it hands each one a list of its own functions (`sqlite3_api_routines` in the public header `sqlite3ext.h`). Old extensions must keep working, so new functions are only ever added at the end. The place of each function in the list is therefore fixed.

The list also proves itself. `sqlite3_libversion` returns the version as a text and `sqlite3_libversion_number` returns it as a number. Both stand at fixed places. A list counts only when:

* both functions are there and give the same version, and
* everything before them is a function or empty.

Functions that were added later than the library's version are not reported, because something else lies behind the end of the list.

## Measured

136 Windows programs and DLLs with SQLite inside, 53 versions from 3.20.1 (2017) to 3.55.0 (2026): conda's `sqlite`, NuGet's `e_sqlite3` and `System.Data.SQLite`, APSW, Qt's SQLite driver and Node.js.

| | Result |
|---|---|
| Found | 131 of 136 |
| Functions compared with the export names of the same file (120 files) | 6,644 right, 0 wrong |
| Found in 24 files without SQLite | 0 |
| Time for the 100 MB Node.js program | 0.2 s |

No commercial game has been tried yet.

## Limits

* **A library compiled with `SQLITE_OMIT_LOAD_EXTENSION` has no list.** The five that were missed are Qt's driver, which is built that way. The command then says that SQLite is there and from which day its source is, and the functions need ordinary signatures.
* SQLite in a DLL of its own needs that DLL as the argument. A program file that is scrambled on disk has to be searched in memory, with `find_sqlite`.
* `sqlite3_value_encoding` is left out on purpose: in 3.40.0 its place in the list does not hold that function.
* x64 only.
