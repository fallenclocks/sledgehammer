# Cutting a program back into its source files

`sledgehammer-discover pieces` gives a table of contents of a game's program file. It cuts the program into pieces that match its source files, and says in one line what each piece is about. An AI model that reads these lines finds the piece for a feature, such as saving or damage, opens it, and names its functions together. The names of the files are not in a release build and are not given.

It needs only the program file. No game runs, and nothing is learned from other programs. It works for programs that Microsoft's linker made. For others it says why it cannot do it and gives nothing.

Developer only: nothing here ships to players.

## Use it

```powershell
# One line for each piece
cargo run --release -p sledgehammer-discover -- pieces Game.exe
# Only pieces that have all of these words
cargo run --release -p sledgehammer-discover -- pieces Game.exe --find "save slot"
# Everything about one piece, or about the piece of a function you know
cargo run --release -p sledgehammer-discover -- pieces Game.exe --piece 412
cargo run --release -p sledgehammer-discover -- pieces Game.exe --at 0x1A2B30
```

| Option | Meaning |
| --- | --- |
| `--find <words>` | Only pieces with all of these words in their texts, names or system functions |
| `--piece <N>`, `--at <rva>` | Everything about one piece, one line for each function |
| `--names <names.json>` | Known names, from the name book that `sledgehammer-mcp` keeps |
| `--all` | Also pieces that have no text, name or system function |
| `--out <report.json>` | Write all pieces, functions and lines (`sledgehammer.pieces/1`) |
| `--json` | Print JSON instead of text |

`sledgehammer-mcp <Game.exe> --names <names.json>` has the same for a model:

| Tool | What it does |
| --- | --- |
| `list_pieces` | The lines, with paging and a filter |
| `piece_context` | Everything about one piece |
| `propose_names` | Names for many functions at once, by the rules of `propose_name`. From confidence 0.8 a name is kept as an AI proposal. Below that it is kept as a description and never used as a name. |

## What comes out

A line of the list:

```text
P400 12f 1264b 1ct | "Redo" "Undo" | classes CMergeResultBar | by P398 P1186 | to P788 P789
```

Piece 400 has 12 functions, 1,264 bytes and one class table. Then come the texts that few other pieces use, classes and names known from the program, the system functions it calls, the pieces that call it, and those that it calls. When a text is the path of a source file, it stands first: it nearly always names the piece.

A page has one line for each function, in the order of the file: address, size, name and what the name rests on, callers, calls, texts, slots in class tables, and what the function reads and writes behind its first argument, which is the object in a method.

How sure each part is:

| Answer | Word | Right, on programs that the rules were not made on |
| --- | --- | --- |
| These functions are from one file (`surely from one file`, `cores`) | sure | 99.1 to 100% of the other functions in a run |
| A new file begins here, between the linker's own groups | `sure` | always, by the linker's record |
| A new file begins here, strong evidence | `likely` | 70% (46 to 89%), and 78% (55 to 97%) within two functions |
| A new file begins here | `guess` | 27% (14 to 57%), and 45% (32 to 81%) within two functions |
| Two functions of one piece are from one file | none | 75 to 99% |
| `name between A and B` | none | 1,337 of 1,338 in three programs, if A and B are right |

**A piece is a good guess at one source file, not a certain one.** Take the runs that are surely together when it matters.

**Read the warning when there is one.** Big engines paste several source files into one and compile that. The linker then knows only the joined files, and `likely` borders are wrong more often than right (see "Measured"). The report says so in `joined`:

| `joined` | When | What changes |
| --- | --- | --- |
| `yes` | Of the pieces that hold the path of a source file, too many hold two or more: over a tenth of at least 40, or over a quarter and at least three | no border is `likely` any more, and a run that is surely together comes from one joined file |
| `no` | At least 40 pieces hold a path, and at most a tenth of them two | nothing |
| `unknown` | Everything else: few paths, a link-time build, or no record of how it was linked | a warning: if files were joined, the borders are much weaker than in the table |

Link-time builds are always `unknown`. There, up to three in ten pieces hold two paths without any joining, because small files disappear inside large pieces.

`name between A and B` appears where both neighbours have names. Without link-time compiling, Microsoft's compiler sorts the functions of a file by decorated name: constructors and destructors first, then by method, then by class.

## How it works

1. **The linker's order.** The linker takes the object files one after the other. Constants, variables and unwind records of one file stand together, in the same order of files as the code. So the places of what functions use rise from file to file, and jump back and forth inside a file.
2. **What an order tells** is measured in the program itself. Neighbouring functions are nearly always from one file, distant ones from two. How often the places turn around in each of these cases gives the weight of a pair.
3. **Ties.** A function and its nearest callers, functions that use the same variable, and functions of one class table belong together.
4. **The best cut** is the one whose pieces have the highest sum over all pairs. It is found exactly, in one pass. A second cut with a much stronger pull apart leaves the runs that are surely together.

The weights are seven numbers in the source. There is no learned table.

## Which programs it refuses

- Programs without the stamp of Microsoft's linker, such as those of gcc and clang with their own linkers. Pieces of link-time builds of gcc were worse than cutting at random. A clang build of V8 would have been cut fairly well (0.59 against 0.23 for equal windows), but nothing in a program tells the one from the other.
- Programs laid out by a profile (`/USEPROFILE`). The linker's record says so.
- Programs under 1,000 functions, or under 5,000 when compiled at link time.
- Programs whose functions do not follow the order of their files, such as old link-time builds, and code that is scrambled in the file.
- Programs in which not one border is `likely`. In the one such program that was measured, a game, the score was 0.49 against 0.47 for equal windows.
- Copies from memory, which lack the linker's record.

## Measured

The score says how well pieces and true files agree (B-cubed F, 1 is perfect), with the program's symbols as the answer. "Windows" are pieces of one equal size. An earlier version with a learned table of decision trees was little better: 0.73 against 0.71 over eight programs, both scored on the same older list of functions, so the rules above replaced it.

| Not used to make the rules | Build | Functions | Score | Windows |
| --- | --- | --- | --- | --- |
| Warzone 2100 4.0.1 | plain | 11,845 | 0.91 | 0.50 |
| PhysX | plain | 4,948 | 0.87 | 0.47 |
| V8 8.4 | plain | 38,424 | 0.79 | 0.27 |
| onnxruntime 1.8 | link-time | 15,707 | 0.78 | 0.50 |
| React Native | link-time | 13,870 | 0.76 | 0.42 |
| WinMerge | link-time | 18,035 | 0.70 | 0.46 |
| ChakraCore (profile), Arx Libertatis (2010 compiler), XAudio2 (1,560 functions) | | | refused | |
| V8 (clang), Warzone 2100 4.7 (clang), Wesnoth (gcc) | | | refused | |

Seven more were gathered apart from the work and scored once with the finished command:

| Program | Build | Functions | Score | Windows |
| --- | --- | --- | --- | --- |
| x64dbg, core | plain | 5,438 | 0.91 | 0.51 |
| DarkRadiant, core | link-time | 12,542 | 0.77 | 0.51 |
| DarkRadiant, main program | link-time | 11,174 | 0.76 | 0.47 |
| qBittorrent with Qt | link-time | 69,559 | 0.74 | 0.44 |
| Sauerbraten | link-time | 6,802 | 0.49 | 0.47 |
| MPC-HC (constants inside the code), a renderer (profile) | | | refused | |

There, 98 of 100 runs that are surely together were right (97.7 to 99.2), and within two functions 82% of the `likely` borders and 23 to 79% of the guesses. Sauerbraten had no `likely` border at all, and nothing had said that its pieces were bad. Such programs are refused now.

On the eleven programs that the rules were made on the score is 0.66 to 0.92, and one of them is refused.

**Naming from pages:** a model that knows WinMerge a little read three random pages (85 functions) and wrote down names with its confidence before it saw the answers. Of the names from 0.8 on, 26 of 28 were exactly right. Of those below, 5 of 22 were. This is why `propose_names` keeps them apart. It is one small trial. In an earlier one, with the code itself on the page, a model named 68 to 99% of all functions right from whole pieces, against 53 to 84% from single functions, in three open-source programs that it knew.

**Time:** about 1 second for 18,000 functions and 3 seconds for 42,000 on one core, with less than 150 MB of memory.

**A commercial game with joined source files.** Satisfactory comes with its symbols, so its two largest modules could be graded. Both are plain builds, and the linker saw only 1,387 and 325 borders among 82,000 functions each.

| | Game module | Random | Engine module | Random |
| --- | --- | --- | --- | --- |
| Other functions of a run in its file | 97.7% | 97.0% | 100% | 99.2% |
| Borders that would be `likely` | 38% | 2% | 29% | 0% |
| Guesses | 18% | 1% | 4% | 0.4% |
| Functions in the main file of their piece | 95.9% | 90.0% | 99.3% | 96.0% |
| Runs with functions of several source files | 65% | | 65% | |
| Pieces with a path that hold two or more | 25% | | 75% | |

In 13 free programs that were compiled file by file, 0 to 3% of the pieces with a path hold two. This is how the command notices, and why it calls the borders here guesses.

The game has 443 smaller modules. Of the 92 largest, 31 were refused and 61 graded. In 47 of these at least half of the functions come from joined files.

| Joined modules | |
| --- | --- |
| Noticed (`yes`) | 37 of 47 |
| `yes` for one that is not joined | 0 of 14 |
| `likely` borders right, before the command noticed anything | 1,055 of 1,756 = 60% |
| The same where it does not say `yes` now | 507 of 632 = 80% |

The rule for programs with few paths was chosen on these same modules, so expect less elsewhere. Two more games, Cyberpunk 2077 and Oblivion Remastered, are link-time builds without symbols. They get the warning, and nobody knows how good their borders are.

## Limits

- **Link-time builds blur the borders.** The runs that are surely together are short there, three functions in WinMerge, against 60 to 130 in plain builds, and small files disappear inside large pieces.
- **Large files fall apart** into several pieces when nothing ties their functions together.
- **Several source files compiled as one**, as big engines do, cannot be told apart. The command notices this in plain builds only, and not in all of them.
- **Few texts, few hints.** Code for audio, physics and other mathematics says little about itself.
- **The refusals for small programs and mixed orders** were set on the programs above. Between two that are close to the limit, chance decides.
- **Members** are what the function itself does with its first argument. A free function has a first argument too, and it need not be an object.
