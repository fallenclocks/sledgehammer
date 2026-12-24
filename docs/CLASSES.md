# Who else uses this member?

You found the instruction that takes health away. Which other functions read or write health? `sledgehammer-discover who-uses` answers that from the program file alone. It works out the classes of the program first: which functions work on objects of the same class, how large the objects are, and what stands at which offset. `sledgehammer-discover classes` writes that whole list down.

It needs no type names, no debug file and no running game. The program is only read, and none of its code runs. Every statement has a grade that says how far to trust it.

For 64-bit Windows programs built with Microsoft's compiler. Developer only: nothing here ships to players.

## Use it

```powershell
sledgehammer-discover who-uses Game.exe --at 0xBEA31
sledgehammer-discover classes Game.exe --out .sledgehammer-local\classes.json
```

| Option of `who-uses` | Meaning |
| --- | --- |
| `--at <rva>` | An instruction that reads or writes the member, or the one right after it, as a watchpoint reports it. Repeatable |
| `--function <rva> --offset <offset>` | Instead: the start of a function and the offset in its instruction. Write hexadecimal numbers with `0x` |
| `--member <Type.member>` | Instead: a member by its name, when the program has [its own list of types](#names-from-the-programs-own-list-of-types). Repeatable |
| `--out <report.json>` | Write the answers (`sledgehammer.member-users/1`) |
| `--json` | Print the answers instead of a summary |

| Option of `classes` | Meaning |
| --- | --- |
| `--find <text>` | Show one class with its members, by its name or label, such as `"vtable 0x46F250"`. Repeatable |
| `--no-names` | Leave out every name of a class or member, for a report that others may see |
| `--out <report.json>` | Write the whole list (`sledgehammer.classes/1`) |
| `--json` | Print the list instead of a summary |

AI assistants have the same question as the tool [`member_users`](AI-ASSISTANTS.md), for the program of the project.

## What comes out

An answer about 0 A.D., an open-source game, shortened:

```text
The instruction at 0xBEA31 in function 0xBE8C0 uses offset 0x30 (4 bytes, a whole number or pointer)
of vtable 0x46F250, or of its parent or a class derived from it (sure)
Members around it:
     0x2C  1 bytes, a whole number or pointer, 4 read it, 2 write it (sure)
 >   0x30  4 bytes, a whole number or pointer, 2 read it, 2 write it (sure)
     0x34  4 bytes, a whole number or pointer, 2 read it, 1 write it (sure)
     0x38  8 bytes, a decimal number, 1 read it, 3 write it (sure)
Other functions that use it (2):
  sure      0xBE880 reads it at 0xBE8A0 (both functions belong to the class)
  sure      0xBEEC0 reads it at 0xBEEF5 (both functions belong to the class)
```

A class is known in one of three ways, and its label says which:

* **`vtable 0x…`**: it has a table of virtual functions. The name is there too if the program stores one.
* **`destructor 0x…`**: the program names the function that destroys its objects, in the tables for exceptions.
* **`group …`**: some functions hand the same object to each other. Nothing says what it is, and one class can have several groups.

| Grade | What it means |
| --- | --- |
| `sure` | Follows from facts in the program. Meant to be right at least 19 times in 20. |
| `likely` | Right 8 to 9 times in 10. Look at the code before you rely on it. |
| `lead` | A place to look. More often wrong than right. `who-uses` only counts these. |

In the list of `classes`, a function that got its object through several hands is a `lead` as a user of a member, and the counts of readers and writers leave it out.

**A member is a place, not a declaration.** `0x30, 4 bytes` means that the code uses this place, 4 bytes at a time. One write can cover two small members, and a large member can be read in parts.

**`derives_from`** names a class above this one. Others can stand in between, since the compiler often leaves their tables out of the constructor.

**A class and its parent look alike** to a function that both share. Such a statement has `or_relative`, and the summary says "or of its parent or a class derived from it".

**The list is never complete.** An answer without a function does not mean that the function leaves the member alone.

A report holds addresses of one build. Keep it private, like every other report.

## Names from the program's own list of types

Some games keep a list of their types for scripts, saves or an editor, and [`types <game.exe>`](GAME-TYPES.md#from-the-program-file) reads it from the file. It says that `Character` has 0x2C0 bytes and `health` at 0x1A8. It does not say which code works on characters. Both commands here join the two when there is such a list:

```powershell
sledgehammer-discover who-uses Game.exe --member Character.health
```

The answer names the functions that read or write `health`, without a debugger and without starting the game. Classes and members get their names in all other answers too.

A type and a class belong together when one of these shows it:

* **Making an object.** The function that enters the type in the list hands over a function that makes an object of it, and that one stores the table of a class.
* **Telling the type.** A virtual function of the class gives back the record of the type.

The pair counts only when the type has one class and the class one type, and when no known sizes differ. Only members with a `sure` place get a name. Types without virtual functions have no class table, so they get no names here.

The list also says which type derives from which. The program's code often shows only a class far above, so this makes the answers better: a function of a child that uses a member of its parent is found, too. `Child.member` works for a member of the parent.

The names were compared on a player's PC with the symbols of Satisfactory and with the running copy of Cyberpunk 2077:

| | Satisfactory, game module | Satisfactory, engine module | Cyberpunk 2077 |
| --- | --- | --- | --- |
| Class names right and wrong | 175 and 2 | 117 and 1 | 6,480 and 3 |
| Members with a name | 985 | 602 | 10,764 |
| Of these with a function that surely uses them | 815 | 501 | 5,078 |

Satisfactory has few names here because most entries of its list are the parameters of functions, and the list does not tell parents. On Cyberpunk 2077 `derives_from` names the direct parent for 4,383 of 6,546 classes, against 767 without the list.

## How it works

1. **Facts.** Every function is read once: which offsets of which value it reads and writes, how wide they are, whether they are whole or decimal numbers, and which values it hands to other functions.
2. **Certain classes.** A constructor stores a table of virtual functions into the object, so the object is of that class. A function in such a table gets an object of that class, or of one derived from it. The tables for exceptions tell which function destroys the object at which place of the stack or of another object. Such a place counts only when the code at that point fits.
3. **Spreading.** When a function hands its object on, the function that gets it works on the same class. The same holds for results, for members that hold a pointer and for global variables. When the uses in a function do not fit what is known about the class, nothing is handed on to it.
4. **Groups.** Functions that still have no class are joined when they hand the same object on.
5. **Who else.** A use of the same offset in the same class is a user of the same member. It is `sure` when the class is certain in both functions, or when one hands its object straight to the other, and when the offset lies inside the part of the class that is known.

Three kinds of code give no `sure`, because they brought wrong answers:

* A function whose code the linker shares between classes.
* An offset behind the end of the known part, since a derived class can have something else there.
* A value that goes to functions which read it in ways that do not fit together. That is code that handles several kinds of object.

## Measured

Every statement was compared with the debug files that the makers publish. The command does not read them. A statement that names a parent or a derived class without saying so counts as half right, and the table counts only fully right ones.

| Program | `sure` users right | `likely` users right |
| --- | --- | --- |
| **Gathered apart from the work** | | |
| Seven programs built with Microsoft's compiler | 98.9% of 5,860 (98.2 to 99.8%) | 88% of 13,378 (77 to 97%) |
| A graphics library built with Clang | 97.8% of 2,231 | 88% of 1,969 |
| **Not used while the rules were made** | | |
| XAudio2 | 99% of 1,582 | 98% of 1,197 |
| MsQuic, written in C | 99% of 815 | 91% of 1,275 |
| **The first run on these led to one more rule** | | |
| ONNX Runtime | 98% of 782 | 89% |
| DirectX shader compiler | 96% of 3,040 | 92% |
| **Used while the rules were made** | | |
| Eight programs, among them 0 A.D., V8 and PhysX | 94 to 99% | 79 to 92% |

On three installed games, read on a player's PC without starting them:

| | Satisfactory, game module | Satisfactory, engine module | Cyberpunk 2077 |
| --- | --- | --- | --- |
| `sure` users | 99.5% of 53,807 | 99.5% of 65,278 | cannot be judged |
| `sure` arguments | 98.8% of 6,632 | 97.6% of 7,116 | cannot be judged |
| Sizes | 1,786 right, 1 wrong | 2,889 right, 0 wrong | 3,964 right, 94 wrong |
| Seconds and memory | 7 and 0.4 GB | 11 and 0.5 GB | 43 and 1.7 GB |

The truth is the symbols that come with Satisfactory, and the type list of the running copy for Cyberpunk. For the users of a member, a parent or a derived class counts as right here, and a user counts when one of its arguments points to the class. Oblivion Remastered takes 73 seconds and 2.6 GB, and nothing can judge it.

The seven are a game, two parts of a level editor, a media player, a debugger, a large desktop program and a renderer laid out by a profile. In the first run, `sure` was right in only 91% for the shader compiler. The last kind of code in the list above was the reason.

**The class list** of the seven: 95 of 100 `sure` members stand at the right place, and 90 have the right width and kind too. Sizes are right for 2,356 of 2,359 classes with a table. Of 3,117 classes in 16 programs, 99.1% really derive from the class that `derives_from` names, and it is the next one with a table for 86%. On Cyberpunk 2077 it is the common root of nearly all types for most of them. The class of an argument is right in 96% of the `sure` statements, and in nearly all others it is a relative. For a class known by its destructor, a `likely` argument is right in 76%, and in another 19% it is a parent, a child or the first member.

**How much is found.** Asked about one use of a member, `sure` finds 15% of the other functions that use it, and `sure` and `likely` together 27% (8 of these programs, 9,571 questions). Half of the questions get an answer. Going through the virtual functions of the class only, as [`struct_slice`](AI-ASSISTANTS.md) does, finds 3%.

**Time and memory.** 0 A.D. with 12,353 functions takes 3 seconds and 100 MB, V8 with 44,509 functions 10 seconds and 317 MB, the shader compiler with 39,031 functions 18 seconds and 340 MB, OpenCV with 91,257 functions 18 seconds and 535 MB. 

## Limits

* **Other compilers.** Programs built with GCC or MinGW are refused, and so are packed or encrypted ones. When the program does not say that Microsoft's compiler built it, or has fewer than 1,000 functions, the answer starts with a note.
* **`points_to`**, the class behind a pointer member, is always a `lead`. It was right in 10 to 74%.
* **Shared destructors.** The linker keeps one copy of equal functions. In a program with many small equal destructors (ChakraCore), only 29% of the `likely` statements about classes known by their destructor were right.
* **The first member.** An object and its first member have the same address. A function that gets one can be listed for the other.
* **Members of members.** An offset counts from the start of the object that the function holds. A member inside a part of a larger object can have two offsets, one in each.
* **Copies of several members at once.** A wide instruction that copies several members counts as a use of the first one only, and a call to `memcpy` counts as none.
