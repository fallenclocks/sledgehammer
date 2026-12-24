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
| `--out <report.json>` | Write the answers (`sledgehammer.member-users/1`) |
| `--json` | Print the answers instead of a summary |

| Option of `classes` | Meaning |
| --- | --- |
| `--find <text>` | Show one class with its members, by its name or label, such as `"vtable 0x46F250"`. Repeatable |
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
Other functions that use it (3):
  sure      0xBE880 reads it at 0xBE8A0 (both functions belong to the class)
  sure      0xBEEC0 reads it at 0xBEEF5 (both functions belong to the class)
  likely    0xBE6B0 writes it at 0xBE6E2 (same class, which is certain for one of the two)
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

**A class and its parent look alike** to a function that both share. Such a statement has `or_relative`, and the summary says "or of its parent or a class derived from it".

**The list is never complete.** An answer without a function does not mean that the function leaves the member alone.

A report holds addresses of one build. Keep it private, like every other report.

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
| **Not used while the rules were made** | | |
| XAudio2 | 99% of 1,452 | 99% of 1,270 |
| MsQuic, written in C | 95% of 384 | 91% of 375 |
| ONNX Runtime | 97% of 868 | 90% |
| DirectX shader compiler | 91% of 3,761 | 75% |
| **Used while the rules were made** | | |
| Eight programs, among them 0 A.D., V8 and PhysX | 97 to 100% | 82 to 94% |

The last kind of code in the list above was the reason for the 91%. With a rule against it the shader compiler gets 96% and 93%, but it no longer counts as a program that the rules have not seen. ONNX Runtime stays at 97% and 90%. XAudio2 and MsQuic were measured once, with that rule.

**Eight more programs were gathered apart from the work** and scored once with the finished code, with the same strict count: a game, two parts of a level editor, a media player, a debugger, a large desktop program, a renderer laid out by a profile, and a graphics library built with Clang.

| | `sure` users right | `likely` users right |
| --- | --- | --- |
| Seven built with Microsoft's compiler | 98.5% of 5,941 (97.7 to 99.5%) | 88% of 12,790 (77 to 96%) |
| One built with Clang | 98.6% of 2,225 | 88% of 1,972 |

In their class lists, 96 of 100 `sure` members stand at the right place, and 91 have the right width and kind too. Sizes are right for 1,943 of 1,944 classes with a table and parents for 501 of 518. For a class known by its destructor, a `likely` argument is right in 76%, and in another 19% it is a parent, a child or the first member.

**How much is found.** Asked about one use of a member, `sure` finds 15% of the other functions that use it, and `sure` and `likely` together 28% (11 of these programs, 12,146 questions). Half of the questions get an answer. Going through the virtual functions of the class only, as [`struct_slice`](AI-ASSISTANTS.md) does, finds 3%.

**The class list**, on ONNX Runtime and the shader compiler with that rule: the class of an argument is right in 99% of the `sure` statements, size and parent in nearly all of 1,820. The place of a `sure` member is right in 99%, place, width and kind together in 94%.

**Time and memory.** 0 A.D. with 12,353 functions takes 3 seconds and 100 MB, V8 with 44,509 functions 10 seconds and 317 MB, the shader compiler with 39,031 functions 18 seconds and 340 MB, OpenCV with 91,257 functions 18 seconds and 535 MB. By that a large game with 240,000 functions takes one to two minutes. That is an estimate.

## Limits

* **Other compilers.** Programs built with GCC or MinGW are refused, and so are packed or encrypted ones. When the program does not say that Microsoft's compiler built it, or has fewer than 1,000 functions, the answer starts with a note.
* **`points_to`**, the class behind a pointer member, is always a `lead`. It was right in 10 to 74%.
* **Shared destructors.** The linker keeps one copy of equal functions. In a program with many small equal destructors (ChakraCore), only 29% of the `likely` statements about classes known by their destructor were right.
* **The first member.** An object and its first member have the same address. A function that gets one can be listed for the other.
* **Members of members.** An offset counts from the start of the object that the function holds. A member inside a part of a larger object can have two offsets, one in each.
* **Copies of several members at once.** A wide instruction that copies several members counts as a use of the first one only, and a call to `memcpy` counts as none.
