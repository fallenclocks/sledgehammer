# Passive discovery

New to Sledgehammer? Read [Start here](START-HERE.md) first.

Learn about a game without doing anything special in it. There are three steps, each needing a little more from you: read the files, take one snapshot of the running game, or record while you play. Stop as soon as your question is answered.

None of these commands starts the game, sends it input, calls an online model or approves a result. For the files alone, [the folder pass](AUTOPILOT.md#start-with-a-game-folder) does more in one command.

## Before you start

- **Only offline, single-player games.** The safety gate checks the game first, and its refusal is final. For Red Dead Redemption 2, `--story-mode` is your word that you stay in Story Mode. The tool cannot see that. Never use it for Red Dead Online.
- **Everything it saves is private**: pictures, voice, memory, logs and addresses. Each run prints its folder under `.sledgehammer-local`.

## Build once

On Windows x64 with the Rust toolchain, Python 3.10 or newer and Windows PowerShell. Step 3 also needs an installed Windows OCR language.

```powershell
Set-Location C:\dev\sledgehammer
cargo build --locked --release -p sledgehammer-recorder -p sledgehammer-discover --bin sledgehammer-play --bin sledgehammer-discover
```

## 1. With the game closed

```powershell
python scripts/discovery/passive.py files "C:\Program Files (x86)\Steam\steamapps\common\Red Dead Redemption 2"
```

If the folder holds several programs, name the right one with `--exe`.

Open **index.html** and filter by a word. It lists the types and field names that can be read from the files, and places where things may be. Types that share at least three unusual field names are linked, as a hint to compare them. It does not mean that they do the same.

## 2. One snapshot, without playing

With the game open and a save loaded:

```powershell
python scripts/discovery/passive.py snapshot RDR2.exe --story-mode
```

Or start it before the game. This waits up to ten minutes for the game, then 45 seconds for loading:

```powershell
python scripts/discovery/passive.py snapshot RDR2.exe --story-mode --wait 600 --delay 45 --background
```

It copies the game's readable data into RAM once, without pausing the game. That can take several GB. After **You can close the game**, it goes on working on the copy.

**index.html** shows what the snapshot found. If you ran step 1 on the same version, **difference.json** shows what the snapshot added. If the game keeps no list of its types that can be read, the report says so.

## 3. While you play

Load a save and set the game to borderless window mode. Choose **one** of these:

```powershell
# Pictures and marks only. Light.
python scripts/discovery/passive.py play RDR2.exe --story-mode --screens-only --background

# Memory changes too, with your voice and a second window, for two hours.
python scripts/discovery/passive.py play RDR2.exe --story-mode --watch --voice --offload --minutes 120
```

Then play as you like.

- Tap **F8** to mark a moment, if you want to. Hold it for two seconds to stop, while the world is still loaded.
- It records 30 minutes unless you add `--minutes`.
- The microphone is off unless you add `--voice`. Speech is saved but not written out.
- Pictures are taken only while the game is in front. Memory and voice go on when you switch away.
- The memory recording needs a lot of RAM. It stops early when RAM runs low.

Wait until it has finished before you look at the results. On your next start of the same version, it compares with the earlier recording by itself. A value found in both starts is far more likely to be right.

### Second-monitor window

`--watch` opens a window that shows how the recording goes, warns when something is wrong and offers ideas under **Try next**. Closing it leaves the recording running. To open it again, or to see it with invented numbers:

```powershell
python scripts/discovery/passive.py watch --play
python scripts/discovery/passive.py watch --demo
```

The window has to be built first, with an extra compiler. [How to build it, and what each message means](PASSIVE-REFERENCE.md#the-second-window).

## What you get

| File | What it holds |
| --- | --- |
| `review/index.html` | The interesting moments with their pictures. You can search and filter them |
| `learned.md` | Where the values on screen may be in memory. Only from a memory recording |
| `review/timeline.jsonl` | Every reading, with its time |
| `review/questions.json` | What is still open, and what to try next |

If a session ended early, or to look again, run the review yourself:

```powershell
python scripts/discovery/passive.py review ".sledgehammer-local\passive-play-EXAMPLE" --learn
```

## Combine completed reviews

With several reviewed sessions of the **same version**, this checks each find against all of them and can write a private draft of an ID table. You need a [list of what is wanted](LIBRARY.md#the-list-of-what-is-wanted).

```powershell
$reviews = @('.sledgehammer-local\first\review', '.sledgehammer-local\restart\review', '.sledgehammer-local\holdout\review')
$build = (Get-Content (Join-Path $reviews[0] 'sources.json') -Raw | ConvertFrom-Json).build
$out = Join-Path '.sledgehammer-local\combined' $build
python scripts/discovery/passive.py combine @reviews --want .\wanted.json --build $build --out $out --game 'D:\Games\Example'
```

Give **all** sessions, also those that speak against a find, and leave their recordings where they are. The first start finds candidates, a restart tests them, and one more start that played no part in the choice tests them again.

`current.json` says whether there is a draft (`private_draft`) or not (`withheld`). `questions.json` names one thing to look at next, or says that you can stop.

## Limits

- **Text on screen is read by a computer.** It can misread a digit, or take another person's health for yours. Look at the picture before you believe a value.
- **The same value at the same time is not proof** of what a place in memory means.
- **Pictures alone never confirm a place in memory.**
- **The combined check is narrow.** It can so far tell the player's money from a price, and the player's health from someone else's.

Long sessions, the voice meter, the review's rules and what to measure next are in [the reference](PASSIVE-REFERENCE.md).
