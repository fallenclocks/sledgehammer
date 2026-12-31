# Learning a game from normal play

You play as you like. `sledgehammer-play` records what changes in the game's memory, takes pictures of its window and, if you want, records your voice. Afterwards `sledgehammer-discover play` puts the two side by side and says where the gold is, and what changed whenever a villager got angry.

Nobody has to walk, stop and buy on command. It fits a first playthrough: every shop, fight and quarrel on the way teaches something.

Windows, 64-bit and single player only. Nothing is loaded into the game, and nothing in it is changed or paused. The [safety gate](ARCHITECTURE.md#2-hard-rules) checks the game first, and its refusal is final. Developer only: nothing here ships to players.

For an installation inventory, one startup snapshot or automatic local screenshot review, start with [passive discovery](PASSIVE.md). The commands here expose the recorder and memory matcher separately.

## Record

Start the game, load a save, and set the game to **borderless window**. Then:

```powershell
cargo build --release -p sledgehammer-recorder -p sledgehammer-discover
.\target\release\sledgehammer-play.exe Example.exe --out .sledgehammer-local\play\evening-1 --voice
```

Wait for "the game's own noise is known", about a minute. Then play.

- **Press F8** when something happens that matters. That marks the moment and takes a picture. You can forget it: a picture is taken every few seconds anyway.
- **Say what you do**, with `--voice`: "buying armor now", "he did not like that". Without it, the pictures tell.
- **Hold F8 for two seconds to end it**, while the game's world is still loaded. It beeps. When the game ends first, a copy of its memory from up to 20 minutes earlier is used.

| Option | Meaning |
| --- | --- |
| `--out <folder>` | A new folder for this session |
| `--pid <N>` | The process, when several have the name |
| `--voice` | Record the microphone too |
| `--key <F1..F24>` | The marker key (default F8) |
| `--every <seconds>` | From one look over the memory to the next (default 10) |
| `--quick <seconds>` | From one glance to the next at the places where a small number changed lately (default 1, 0 for none) |
| `--pictures <seconds>` | From one picture to the next (default 3, 0 for none) |
| `--picture-size <pixels>` | Longest side of the screenshot from 640 to 2560 (default 1280) |
| `--screens-only` | Pictures and marks, plus optional voice, without a copy of game memory. Requires an executable name and pictures. Use [passive review](PASSIVE.md) afterwards |
| `--offload` | Put fixed data in a private temporary file on the recording drive between saves. Requires memory capture |
| `--save <minutes>` | From one copy of the memory to the next (default 20) |
| `--minutes <N>` | End by itself (default 240) |
| `--threads <N>` | Threads that read the memory (default 2) |
| `--follow <learned.json>` | Watch the values that an earlier session found, and mark and picture each jump |

**Memory.** A full recording checks for approximately 1.25 times the game's private writable data plus 3 GiB of headroom before starting. During sweeps it checks available physical and commit memory and saves early below 1.5 GiB. These checks cannot guarantee a minimum during sudden allocations. A file named `stop` in the session's folder ends it cleanly too.

The recorder retains only nonzero page payloads, preserves a separate readable-page mask and retires expired noise history. The scratch file used by `--offload` contains uncompressed private game data until closed. Page payloads in RAM and in the cache are reported separately from total process memory. Checkpoints compress in bounded batches with up to four workers. The last successful checkpoint remains in place while a new one is written.

The recorder replaces `live.json` about once a second. It contains counts and capture health, including an optional microphone meter. It contains no samples, frames or game addresses. Use the [passive play monitor](PASSIVE.md#second-monitor-window) for a live window. With `--voice`, the recorder also logs missing audio data after three seconds, very quiet input after eight seconds, and signal recovery. Check `capture.json` for problems after the recording ends.

**Pictures are only taken while the game is in front.** It says "pictures of the game arrive" when the first is there, and tells when none could be taken for 20 seconds.

**Picture coverage.** The recorder skips blank frames and suppresses duplicates for up to 30 seconds. A mark or a large change in brightness triggers a follow-up attempt a second later. Pictures end at 9,000 or 2 GiB. The rest of the recording has separate storage costs. Overlays can appear in pictures. See `capture.json` for counts and warnings.

**Everything stays in that folder on your PC.** It holds pictures of the game, your voice and the game's data, though not its code. Never put it anywhere shared.

## Learn

```powershell
.\target\release\sledgehammer-discover.exe play .sledgehammer-local\play\evening-1
```

The first run writes `moments.md`: what was marked and said, with the pictures around it. The contact sheets in `sheets/` show 20 pictures at once, each with its time. An AI model can go through them, and so can a person. What they show goes into `notes.jsonl`, one line for each thing:

```json
{"t_ms": 81200, "id": "player.gold", "shows": "450"}
{"t_ms": 81200, "id": "world.clock", "shows": "12:16"}
{"t_ms": 95000, "until_ms": 101000, "id": "player.gold", "by": -50}
{"t_ms": 95000, "until_ms": 101000, "what": "villager gets angry"}
```

- `shows`: the screen showed this at this time: a number such as `450` or `138,451`, an amount such as `41.25` or a time such as `12:16`. This is the strongest note. Two different numbers are the least, four are good.
- `by`: it changed by so much in this time. For when only "-50 gold" pops up.
- `what`: something happened that has no number. Use the same words each time. It takes several times, best five or more, spread over the session. Without `until_ms` it counts from 10 seconds before to 15 seconds after.

**Write down every number that a picture shows, not only the one you are after.** Numbers that are on one screen together are mostly kept together, so each helps to find the others. Give them the same first word, such as `hero.strength` and `hero.wits`. One picture of a character page with ten numbers says more than ten pictures of one number.

A voice becomes text on your PC with `scripts/selftest/transcribe.py`. Save it as `voice.srt` in the folder and run `play` again.

With notes, `play` writes `learned.md` for you and `learned.json` for other commands:

- **For each number** the places in memory that went along, the ways to them from the program, and how sure it is. When places are left that differ, it says which picture would tell them apart. A note that does not fit is named, because pictures are misread.
- **For two numbers that the game only keeps together**, such as rounds in the gun and rounds in reserve, their sum or difference, as `gun.loaded + gun.reserve`.
- **For a number that is one entry of a list**, such as everything that the player has, the other entries with their numbers. One known amount leads to all the others.
- **For each thing that happened** the members that changed then and hardly ever at another time. Members are counted over all things of a sort, so it does not matter that another villager was angry each time.
- **For each found number**, what changes whenever it goes up or down. Nobody has to note that. Each shot lowers the rounds in the gun, so the game's own count of shots shows up under `gun.loaded goes down`, with the exact time of every shot. Notes on something that happened get these exact times too, when a found number nearly always changed with it.

## With hardly any playing

A page full of numbers, such as the character, the statistics or the bags, is worth more than an hour of play. Load a save, open such a page, and record for one minute:

1. Start `sledgehammer-play`, wait until it says that the game's own noise is known, and open the page.
2. End with F8, and write down all numbers of the page for a few pictures of that minute.
3. Run `play`. It lists the places for each number, the best first, and says when it is not sure.

One copy of the memory gives a short list and seldom proof. When a few of the numbers become others during the recording, such as after one fight or one purchase, the rest of the page is found with them, also what never changed.

## Again after a restart

One start of the game cannot tell a real way from one that holds by chance. Play another evening, and pass what the first one left:

```powershell
.\target\release\sledgehammer-discover.exe play .sledgehammer-local\play\evening-2 --earlier .sledgehammer-local\play\evening-1\learned.json
```

The ways that are right in both are kept and marked so, also when the value did not change in the second session. One number is enough for that only when it is a rare one, such as an amount of money. For things that happened, the scores of both sessions are added for the members that went along in both.

It goes the other way round too. When the second session finds a way that the first one had not listed, run `play` on the first with `--earlier` and the second's `learned.json`. That tries it there. Each run writes over the `learned.json` of its folder, so keep a copy of the one before.

Then hand them to the [address library](LIBRARY.md), which takes them like numbers that somebody passed by hand:

```powershell
.\target\release\sledgehammer-discover.exe library "D:\Games\Example" --want wanted.json --played .sledgehammer-local\play\evening-2\learned.json
```

It takes in the numbers. What went along with something that happened is for you to judge, and goes into `answers.json` by hand.

## Limits

- **It has run on one large commercial game**, for 17 minutes in all, and that was the version before. Try it for a few minutes first and look at the frame rate and the free memory.
- **What happened only a few times tells nothing.** Thousands of other numbers changed at those moments too. In a large game even eleven times were not enough.
- **What always happens together cannot be told apart.** If the reputation falls each time that a villager gets angry, both are listed.
- **A value that the game keeps scrambled**, or only works out for the screen, is not found.
- **Two changes between two looks are one**, and a glance only sees small whole numbers that changed before. `--every 5` sees more and costs more.
- **A number that was 0 all the time** cannot be found, as nearly all of the memory is 0.
- **A clock in an unusual unit**, such as thousandths of an hour or a share of the day, is not found.
- **An hour that the screen shows without the minutes behind it**, or a bar without a number, cannot be noted yet.
- **Class names and the sizes of things** come from the program file and only when Microsoft's compiler built it. Without them a sort of thing is told by the address of its table.
- **It says where a value is, not which code changes it.** [`goals watch`](MARKED-SAVES.md) and [`frozen`](FROZEN.md) do that.
