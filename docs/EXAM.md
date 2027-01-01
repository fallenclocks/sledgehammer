# The standing exam

The exam runs [`library`](LIBRARY.md) from a game's folder to a draft address library, on free games whose right answers are known, and scores what came out. Run it before and after a change to the discovery tools. It shows whether the change really helps, and whether it helps only the game it was made for.

It needs Linux and Wine, no commercial game and no player's PC. A run takes about four minutes for seven games on four cores. Developer only: nothing here ships to players.

## Run it

On Ubuntu, once:

```bash
sudo apt-get install wine xvfb xdotool imagemagick gdb curl cmake ninja-build \
    g++-mingw-w64-x86-64-posix libz-mingw-w64-dev
scripts/exam/build.sh ~/exam-shelf          # about three minutes
python3 scripts/exam/exam.py key --shelf ~/exam-shelf --built ~/exam-shelf/built
```

For each version of the tool:

```bash
rustup target add x86_64-pc-windows-gnu
CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=x86_64-w64-mingw32-gcc \
    cargo build --release --locked --target x86_64-pc-windows-gnu -p sledgehammer-discover
python3 scripts/exam/exam.py run --shelf ~/exam-shelf \
    --tool target/x86_64-pc-windows-gnu/release/sledgehammer-discover.exe \
    --want ../fable-ext/data/wanted-ids.json --out ~/exam-new --label "$(git rev-parse --short HEAD)"
python3 scripts/exam/exam.py compare ~/exam-old/score.json ~/exam-new/score.json
```

`compare` names every answer that changed. It ends with an error when a right answer was lost, a wrong one came in, or a game no longer finishes. `--only <game>` runs one game while you work on it. `<out>/games/<game>/` keeps the tool's work folder, its log and pictures of the game.

## What happens to each game

1. **Files.** `library --offline` reads the folder.
2. **Menu.** The game starts, and the tool looks at it once.
3. **Play.** The exam's save is loaded. The tool looks again, then gets the numbers on the screen five times: twice in this start, three times after a restart.
4. **Judge.** The game starts once more. The tool never sees this start. Every claim of the draft library is followed here, and has to end at a place that the answer key ends at, or at the one that the exam writes the number to.

A fixed operator answers the tool's questions in between, by the same rules for every game. It accepts a number only when the tool says that one field is left, and a function only when a single candidate has a strong name or was proven in a copy. It changes an answer only when the tool asks for it again. The player is the nearest thing that leads to all of its numbers. It never sees the answer key. A person or an AI model may do better, but would not decide the same way twice.

The keys come from debug information. Each game is built once with it, and the tool gets a copy without it.

## Read the score

Six addresses are required of each game: the player, health, gold, and the functions that save, load and say that the world is ready.

| Result | Meaning |
| --- | --- |
| right | It leads to the right place in the unseen start, with the right type and scale |
| wrong | It leads elsewhere, or reads the place wrongly. This is worse than no answer |
| incomplete | The table has a part of the way, and not all of it |
| missed | No answer, although the game has one |

"In the first five" counts how often the right place or function stands near the top of the tool's own list, answered or not. It moves before the number of right answers does. For the systems of a game, such as money or shops, the score counts those that the tool names as likely or better, and those it only hints at.

A score holds a hash of the games, keys and rules. `compare` says so when two scores come from different exams.

## Games that nobody tunes on

| Set | Games | Use |
| --- | --- | --- |
| Practice | Flare, Angband, and a made-up town, once with names and once without | Look at everything, tune as you like |
| Held out | Three more free games, not named here | Only their total is shown |

A gain on the practice set that the held-out total does not share is a fix for one game.

The held-out descriptions, saves and keys are kept outside this repository. Give their folder with `--games <folder> --set all`. The exam then:

- prints and saves only the total of that set, and deletes the details;
- refuses to run a held-out game alone;
- writes each run to `ledger.jsonl` beside the descriptions, because a set that is asked too often gets tuned on through its total.

`--open` shows the details. A game that was opened is burnt: move it to the practice set and hold out a new one. Do not open the folder of held-out games while you work on the tool.

## What it does not show

- The games are small and built with MinGW. A commercial game is bigger, built with MSVC, and may hide its code.
- Nobody plays. The exam writes a new number into the running game where playing would have changed it, and tells the tool what the game then holds. It does not read the screen.
- Wine puts a program at the same address every time, so a mistake that only shows when Windows moves the program can stay hidden.
- It checks the draft table, not FableExt's import of it or [`prepare.py`](LIBRARY.md#prepare-a-private-fableext-library).
- With seven games, one answer more or less can be chance. Look at which answer changed.

## Add a game

Write `scripts/exam/games/<id>.json`, put a save into `games/saves/<id>/` and a recipe into `build.sh`. Use a game whose license allows it and that no rule of the tool was made on. `key.values` gives each number as a path: a global, then what to add after each pointer, written as gdb expressions. Then run `exam.py key` and check `load.png` of a first run. Raise `RULES` in `exam.py` when the operator or the scoring changes.
