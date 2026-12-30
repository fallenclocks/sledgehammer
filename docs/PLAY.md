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

## How it works

1. Every few seconds the recorder reads all memory that the game can change, spread over that time so that the game never waits for it, and compares it with its own copy. Each 32-bit number that changed is written down with the times of the looks before and after.
2. In between, about once a second, it glances at the pages where a small whole number changed lately. The rounds in a gun change several times between two looks. A glance sees each of them.
3. A game changes thousands of numbers in every picture. A number that changes in nearly every look is left out, unless few others in its page do that. A page of which a third changed at once holds something else now, and is left out for that look.
4. A number from the screen has to stand at the place at that time, as a whole number of one, two or four bytes, a decimal, or in tenths or hundredths. When the value moved on between two looks, it is enough that it went past the number, but at least three notes, or half of them, have to fit exactly. Notes in a row with the same number count as one, and one such number in five may be wrong. A time can be an hour with the minute behind it, or one number of hours, minutes or seconds.
5. Places that fit get more weight when other numbers of the same screen fit close by. How much depends on how many numbers there are around the place and how common each one is, so a table with all numbers from 1 to 99 says nothing. Places that fit badly get none of it: what a screen is drawn from has all of its numbers side by side for a moment.
6. When several numbers are sure of one part of the memory, the others are looked for there once more. Many games keep a copy for the screen, so up to four parts that are about as good are all looked at.
7. For things that happened, each member gets a score: how much more likely its changes are if it belongs to that than if it changes at random as often as it does at other times. Below 3 is no more than chance and is not listed.

## Measured

**A large commercial game**, Red Dead Redemption 2 in Story Mode, on a PC with 32 GB: somebody played for 11 minutes, started the game again and played for 6 more. They bought, fought, robbed and greeted people, and spoke into the microphone. An AI model read the pictures and the voice and wrote 351 notes before it saw any result.

| What | Notes, first and second session | Result |
| --- | --- | --- |
| Money | 34 and 1 | The right way came first. Two ways held after the restart, both right |
| Bounty | 34 and 2 | The right way came first. Five held, all with the right amount |
| Rounds for the revolver, in all | 59 and 16 | The second session found it and it held in the first one, tried [the other way round](#again-after-a-restart). Two ways, both right |
| Rounds loaded, and in reserve | 55 and 14 each | Not found |
| Time of day | 3 and 1 | Not found, it was on the screen too rarely |
| 13 things that happened, such as shooting or greeting | 41 and 14 | None proven. Most happened one to five times |

The money and the bounty did not change in the second session, so each was tested with one amount there. What was right was judged with the amount on the screen at the end, and for the money with what was known from before. The first version of the analysis put the money seventh, missed the bounty and stopped for lack of memory. **The rules were then changed on these two recordings**, so another game can turn out worse.

- The game did not crash and the player noticed no stutter. The frame rate was not measured.
- A look read 4.6 to 4.9 GB and took 9.5 seconds. The recorder needed 5.5 to 5.7 GB of memory.
- 105 million changes in 11 minutes took 0.5 GB, and 16 in 100 were left out as too many. The copy of the memory took 2 GB.
- `play` took four minutes and 7.6 GB for the first session, and one minute and 6.1 GB for the second.
- A compiler that started in between used up the memory, and the first session had to be ended early.

This was the version before the glances, and before numbers of one screen helped each other. **The version now has not run on that game yet.** Why it missed what it missed:

- Loaded rounds change every one to three seconds and a look took 9.5, so most numbers on the screen never were in a look.
- The rounds in reserve are not in the game's memory. It keeps all rounds together and those in the gun.
- The hour and the minute of the clock were in the recording, among more than 20,000 other places that fit three notes as well. The tool did not look for an hour that has the minute beside it.
- For what happened, up to two thousand places fit equally well, because a look says only within ten seconds when something changed.

**Six free games, with the version now.** All ran on Linux with a small recorder around the same code, at a look every 5 or 10 seconds and a glance every second. A script played them. The notes were made from the numbers that the game had at that moment, so none is misread. "Right" is the place that the source names.

| Game | Recorded after the start | Result |
| --- | --- | --- |
| AssaultCube, a shooter | three times 4 minutes | Rounds loaded, rounds in reserve and health came first in all three. With looks alone, in three other recordings, the loaded rounds were missed twice. For each fall of the loaded rounds, the game's count of shots came first |
| Dungeon Crawl, a role-playing game | 2 minutes | Nine of ten numbers of the character first or tied with a copy, also three attributes that never changed and take one byte each. The tenth came third |
| FreedroidRPG, a role-playing game | 2 minutes | All ten numbers of the character page that were not 0 came first or tied with their twin. The time of day was not found |
| Red Eclipse, a shooter | 2 minutes, 26 notes | Health and the rounds of two of three guns came first. The third gun was missed. The version before found only health |
| Endless Sky, trading | 2 minutes | Money and three sorts of cargo came first. The free space, which the game works out for the screen, was not found |
| Luanti, a building game | 2 minutes | The counts of three things in the bag were all among the first three, which are copies of each other. Its clock counts thousandths of an hour and was not found |

**How blind that was.** The rules were tuned on the first two. The other four were each tried first without any change to the rules. FreedroidRPG then put health and stamina first and the rest of the page third to sixth, Red Eclipse was as in the table with health second behind a copy, Endless Sky had the money first and the cargo far down, and Luanti was as in the table. FreedroidRPG and Endless Sky each showed a mistake that was then corrected, and the table is from after that, so for those two it is not blind.

**Only the last minute of the same recordings.** FreedroidRPG, where the health changed and the page was noted ten times: all ten numbers first or tied with their twin. Dungeon Crawl, where nothing on the page changed but the count of turns: seven of ten first, two second, the turns fourth. Red Eclipse: health and two guns first. Luanti: the same as with all of it. Endless Sky, where nothing changed: only the money. One rule was corrected on Dungeon Crawl for this.

**One copy of the memory and one page of numbers**, without any play: in Dungeon Crawl seven of ten numbers came first, two second and one seventh. In FreedroidRPG the right places came 7th to 35th, among 370 MB. The rules were tuned on both.

The rest ran under Wine, with the version before, on games whose source is known, so that every answer could be checked.

**A free role-playing game** (Flare 1.14, built from source, 105 MB in memory), played by hand for three to five minutes at a time. Five gold readings from the first session led to the player's object and the inventory, the places that the source names. After a restart, `--follow` read the right gold at each of three purchases, and all the ways held. Health fills up all the time there, so it is another number in every look. Five readings from a fight led to the player's health, eight more agreed, and after another restart `--follow` had the number of the screen in nine of ten pictures. The tenth was taken in the moment of a blow.

**A made-up town** with 600 villagers, six million numbers that change all the time besides, and an event about every 12 seconds. Five and a half minutes gave 22 notes:

| What | Notes | Result |
| --- | --- | --- |
| Gold | 11 readings | The right way, and the only one |
| Health | 2 readings | The right way, and the only one |
| Reputation goes up | 4 times | The right member came first of all |
| A villager gets angry, another one each time | 5 times | The villagers' opinion of the player came first of all |

**An hour of the same town**, with an event about every 25 seconds, ran without a break. Gold after 52 readings, reputation after 33 times and the villagers' opinion after 28 came first again. The changes took 5 MB. This ran with the first version, which missed the health (see below).

**Cost.** The recorder spreads its reading over the time between two looks:

| | Town, 34 MB | Town with 3 GB more |
| --- | --- | --- |
| Time for a frame, without and with the recorder | 15.2 and 15.1 ms | 14.6 and 16.5 ms |
| Memory of the recorder | not measured | 3.4 GB |
| `play` afterwards | 2 seconds | 17 seconds |

The changes took 2 MB for five minutes. The copy of the memory is written once at the end and every 20 minutes, up to the size of the game's data. Pictures took 4 MB for three minutes at 640 by 480, and larger windows take more.

A first version left out what changes in every look, and missed the health in both. The rules were tuned on these two games as well.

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
