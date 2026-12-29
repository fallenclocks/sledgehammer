# Lab: a program's own list of members, read as data

Not part of the product, and never shipped. For single-player games on a developer's own PC.

- `holder.cpp`: opens one running program read-only, copies its data (never its code) into memory once, closes it, and holds the copy. A refusal ends it. Nothing is written to disk.
- `reg.cpp`: finds lists of (member name, place) in the held copy, with each type's name and size. It is told no layout. `reg <layouts to show> [class-objects.tsv]`.
- `game.cpp`, `words.cpp`, `score.py`: a made-up program with such a list, and its score. Made-up names only.

Build: `x86_64-w64-mingw32-g++ -O2 -std=c++20 -static` or `cl /O2 /std:c++20 /EHsc`.
