# Function names from a program's own assertions and logs

Many programs keep some of their assertions and logs in the version that players get. Each one hands over a message, and often also the name of the function it stands in, the source file and the line. `sledgehammer-discover self-names` collects these from the program file. Nothing is run.

```
sledgehammer-discover self-names <game.exe> --find Heal --out .sledgehammer-local/self-names.json
```

```
2214 sure names and 1356 leads from 412 source files (61204 functions looked at)

heal: 3 functions
  0x001A2B30  Unit::Heal  unit.cpp:120  contains ClampValue
  0x001A2C90  Unit::HealAll  unit.cpp:164
  0x0020F410  is or contains ClampHealth (other functions say this name, too)  math.h:31
```

| Option | Meaning |
| --- | --- |
| `--find <text>` | Show the functions with this in their name, in their source file or in the names they contain, repeatable |
| `--out <report.json>` | Write everything (`sledgehammer.self-names/1`) |
| `--book <names.json>` | Offer the sure names to the game's name book, which is made if it is missing |
| `--json` | Print the report instead of a summary |

You rarely need the command itself. The offline index and the MCP tool server read the same names on their own and put the sure ones into the name book with the evidence grade `self_named`. That grade ranks above a place in a class table (`Unit::vf7`) and below a name from a list in which the game registers its functions.

The report holds names from the game and addresses of one build. Keep it private, like every other report.

## What comes out

For each function that says a name: the `name`, the source `file` and the first `line` that is mentioned, and a `grade`.

* **`sure`**: the function is the one named. This was right at least 95 times in 100 on every program measured below.
* **`lead`**: the function is the one named, **or the compiler built the code of the one named into it**. `doubt` says why it is not sure. Leads never go into a name book.

`contains` lists other functions that are named in the same function. Their code was built into it. That is worth knowing: a function that contains `ClampHealth` changes health.

File and line are useful beyond the name. They tell which functions come from the same source file and in which order they stand there.

| `doubt` | Why it is only a lead |
| --- | --- |
| `said_elsewhere` | Other functions say the same name, not from a line of their own in a `.cpp` file. Often a small function that was built into each of them, or several versions of one template |
| `header` | The name comes from a header. Its functions are often built into others |
| `several_names` | The function says several names that no other function says |
| `destructor` | Often built into the function that also frees the object |
| `other_classes` | The nearest named functions are all of other classes |
| `out_of_order` | Compilers keep the functions of a file in the order of the source or sort them by name. This one fits neither |
| `plain_word` | One plain word may be the topic of a message |
| `few_names` | It has no file and no class, and the program has fewer than eight such names. They may be words of another kind, such as the variables of a script that the program writes |

## How it works

1. **What does each called function take?** The texts and numbers that a function hands to its calls are followed through its code, also through string objects that are made from a text. An argument that gets source files, one that gets formats such as `%d`, one that gets conditions such as `count > 0`: these are told apart by the texts of the whole program. An argument that gets another name from nearly every caller, and the same one from all calls of a caller, takes the caller's own name. No function is known by name, and no engine is known.
2. **Only messages count.** A name counts only in a call that also takes a format, a condition or a source file. Otherwise it may be a list that functions enter other names in. Beside nothing but a source file, a bare word may be a variable that was checked, so there the calls of each caller have to agree.
3. **Grading.** The compiler builds small functions into others, where they still say their own names. So a name is only sure when no other function says it from the same line, and when none of the doubts above applies.

Where two paths through the code bring different texts to a call, nothing is claimed.

## Measured

Each name was compared with the program's own symbols (PDB), which the command does not read. Functions of the same name with other arguments or template arguments count as the same. Functions without a symbol are not counted.

| Program | Compiler | Sure names that are right | Leads: also the function's own name |
| --- | --- | --- | --- |
| 0 A.D. | MSVC | 633 of 658 (96.2%) | 276 of 594 |
| 0 A.D. editor, with wxWidgets | MSVC | 522 of 532 (98.1%) | 235 of 369 |
| Warzone 2100 4.0 | MSVC | 1155 of 1180 (97.9%) | 218 of 343 |
| Warzone 2100 4.7 | Clang | 1584 of 1640 (96.6%) | 866 of 1213 |
| ONNX Runtime 1.8 | MSVC | 306 of 306 | 593 of 748 |
| React Native for Windows | MSVC | 16 of 16 | 882 of 1016 |
| msquic, with OpenSSL | MSVC | 1185 of 1222 (97.0%) | 182 of 341 |
| **OpenCV 4.9** | MSVC | **1675 of 1690 (99.1%)** | 1762 of 2234 |
| **OpenCV 4.9, debug build** | MSVC | **2247 of 2250 (99.9%)** | 3194 of 3199 |
| **Azure Kinect recorder** | MSVC | **82 of 82** | 22 of 24 |

The programs in bold were only scored, and no rule was changed for them. The others were looked at while the rules were made. The public symbols of OpenCV leave out static functions: 337 more sure names could not be checked.

Ten more programs were gathered apart from the work, among them a game, a media player and a debugger. Nine have no such texts and give no sure name. The tenth is a large desktop program with Qt and OpenSSL built in: 57 sure names, of which 50 are right, 3 could not be checked, 1 is an old name of the same function, and 3 name something else that the function calls or contains. In a program that writes shader code, one variable of the shader had been taken for a sure name. Since then, a few bare words are only leads.

A lead was the named function or had its code in it in 97 to 100 of 100 cases, wherever the symbols record what was built in. Nearly all sure names that are wrong are of a function that was built into its only caller.

A program without such texts gives nothing and says so: Arx Libertatis, ChakraCore, V8 8.4, WinMerge, PhysX, the DirectX shader compiler and XAudio2 all gave no name at all.

Before this, the name book held no name from these texts: of the 9,985 functions with a sure name in these programs, 27 had a name from another rule. The simplest rule, to take the only name-like text of a function that no other function uses, was right in 6 to 93 of 100 cases in the programs of the table and in 0 to 63 of 100 in the programs without such logs, and nothing tells which case it is.

Time and memory: 0.8 seconds of one core and 25 MB for a game of 10,000 functions, 6 seconds and 110 MB for OpenCV with 80,000, 6 seconds and 200 MB for its debug build with 305,000. The work is shared by all cores.

## Limits

* Many games have no such texts: their assertions are left out of the final build, or give only a file and a line.
* A static function that was built into its only caller looks like the caller's own name. That is most of the 1 to 4 in 100 sure names that are wrong.
* The name is the one in the source. An assertion in a lambda gives no name.
* Names that reach the log inside another object, such as `std::source_location`, are not read yet.
* The code has to be readable on disk. A program that is packed or encrypted there gives nothing.
