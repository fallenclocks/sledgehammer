# Reading a game's own names for its data

`sledgehammer-discover types` tells what the places in a game's objects are called. Many engines keep a list of their own types in memory, for scripts, saves and editors: every type with its name, its parent, its size and its fields. The command finds that list in one frozen copy of a running game and writes it down. Then it goes on to members that are on no list: it calls the simple functions that types offer to scripts, such as "get armor", in the copy, and notes which member each one returns.

It is told nothing about the layout. Every part of the list is found by its structure, so the same command works on engines that nobody has looked at yet, as long as they keep such a list. The game itself is only read, its code runs in an interpreter on [private pages of the copy](FROZEN.md), and no memory is written to disk.

Windows only, for single-player games. Developer only: nothing here ships to players.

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

<!-- measured -->

## Limits

- **No list, no names.** A game may keep no such list, or only in its tools. An engine whose objects do not tell their type through a virtual function, or whose kinds of value are no objects, is not read. Unreal Engine is one of them.
- **Lists of pointers only.** Fields that stand in the list themselves, or hang on a chain, are not found.
- **Script functions** are called with the object, a script frame and a place for the answer. Functions that return their answer in a register get no `returns`.
- **Members behind pointers** are less certain than those in the object: a pointer that the function read is taken for the way to the member when the member stands closely behind it.
- **Freed objects** still look like objects and are counted.
- **`--address`** knows objects, and not the blocks that they point to.
- **Encrypted or packed code** stays closed.
