# Names of types in a program

`sledgehammer-discover type-names` lists the names of types that a program holds, from its file alone. No game runs, and any system will do. It works for programs that Microsoft's compiler built with type information. Developer only: nothing here ships to players.

Such a program holds the full name of every class whose type it can ask for. In a modern engine most of these names are made by templates, and the classes that matter stand inside them: nothing may ever ask for the type of `Player`, but something asks for `Handler<Player>`. The command takes the names apart and lists every type in them.

Some engines also fill a list of their own types at start-up. The command finds the code that does so, and reads what it says.

## Use it

```powershell
cargo run --release -p sledgehammer-discover -- type-names "C:\path\to\Game.exe" `
  --find health --find money --out .sledgehammer-local\type-names.json
```

| Option | Meaning |
| --- | --- |
| `--find <text>` | Show everything with this in its name, repeatable |
| `--counts` | Print how much was found and no name, for a report that others may see. With `--find`, how much for each text |
| `--out <report.json>` | Write the whole list (`sledgehammer.type-names/1`) |
| `--json` | Print the list instead of a summary |

## What comes out

| Part | Meaning |
| --- | --- |
| `types` | Every type with a plain name: what it was declared as, its class tables, and whether it has a `record` of its own or stands only inside other names |
| `registered` | The engine's own list: the short `name` there, the `type_name` in the source code, the function that `gives` the type's own object, and the call that puts it on the list |
| `choices` | Names with their numbers, such as the states of a character, with the name of the choice on the engine's list |
| `members` | A member of a type: its place, the type of its value, and the small functions that read or write it. The `name` is there only when the program tells it |
| `methods` | Pieces of code and the function in the source code that they were written in |
| `made`, `nameless` | How many types were made by templates or inside functions, and how many have no name any more |

The names are the program's own. Keep the report private, like every other one.

## How it works

1. **Records.** All records of types start with a pointer to the same class table. The names that can be read tell which one, so records whose name was removed are counted, too.
2. **The engine's list.** One function that code at the start calls at least 16 times, each time with another text and with the result of another function. That other function stands for the type wherever else it is called.
3. **The name in the source code.** The functions that build a type ask for it first, and take up the class table of a template that was made for it, such as `Creator<Player>`. A template counts when it ties at least 16 types one to one.
4. **Choices.** A function that asks for a type and then hands over one text with a number after the other. The lists that [`types`](GAME-TYPES.md#from-the-program-file) finds in code are added. A number of four bytes is read with its sign.
5. **Members.** `std::function` keeps what it calls in a class whose name spells out the types of the call. When all that the function does is to read or write one stretch of its argument, that is a member, and the name of the class says its type. The size has to agree where the type tells one.
6. **Members with a name.** An object that is made for each member, gets the name through one call, and holds the place in one of its own members.
7. **Functions.** The name of a lambda tells the function it was written in. The linker keeps one copy of equal functions, and one that two methods share gets no name.

## Measured

- **A large commercial game** whose engine keeps such a list, with nearly half of its functions scrambled on disk and 39% of its type names removed: 10,208 plain names, 9,742 of them only inside others, 6,228 types on the list, 894 choices with 9,001 values, and 2,382 members with their place, 44 of them with a name. 12 seconds and 1 GB of memory. Separate scripts that were told the layout found the same. No wrong entry showed up, and 1 type, 3 choices and 15 members were missing. The rules were made on this game, so this is no test of another one.
- **Cyberpunk 2077**: 1,093 choices with 8,315 values, and no list of types, which is right.
- **37 free programs**, and Oblivion Remastered and Satisfactory: names from records only, and no list, which is right.

## Limits

- **Type information.** Without it there are no names. A game can also remove some of them before release. These stay unknown.
- **Scrambled code stays closed.** Names in data can still be read, but not what the code says about them. So a list can have members for a few types only.
- **Most members have no name.** Their place and type narrow a search. They do not say what the member means.
- **An engine's list** is found only when the code hands over the name as text and the type through a function. A list in tables is for [`types`](GAME-TYPES.md#from-the-program-file).
- **Look at a value in the running game** before you rely on a place.
