<p align="center">
  <img src="docs/art/banner.svg" alt="Sledgehammer. Find how a game works. Hook it safely. Survive its patches." width="100%">
</p>

<p align="center">
  <a href="https://github.com/fallenclocks/sledgehammer/actions/workflows/ci.yml"><img src="https://github.com/fallenclocks/sledgehammer/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI status"></a>
  <img src="https://img.shields.io/badge/game-Windows%20x64-3d5a80" alt="For Windows x64 games">
  <img src="https://img.shields.io/badge/single%20player-only-d9541e" alt="Single player only">
  <a href="#license"><img src="https://img.shields.io/badge/license-MIT%20or%20Apache--2.0-3d5a80" alt="License: MIT or Apache-2.0"></a>
</p>

<p align="center">
  <a href="#try-it">Try it</a> ·
  <a href="#ask-a-game-a-question">Ask a game a question</a> ·
  <a href="#how-it-fits-together">Architecture</a> ·
  <a href="#does-it-survive-a-patch">Results</a> ·
  <a href="#guides">Guides</a>
</p>

Sledgehammer is for people who build modding frameworks for single-player games. It comes in two parts:

- **A runtime** in Rust that a framework links: it gets into the game, checks that the session is safe, hooks functions and contains crashes in mod code where it can.
- **A set of developer tools** that work out where things are in a game nobody has mapped, and find them again after a patch. You or your AI model can drive them.

Mods never see Sledgehammer. They build on their framework's own API.

> **Status: early.** [FableExt](https://github.com/fallenclocks/fable-ext) runs on it by default and keeps its own code as a fallback. There is no stable release yet.

## Try it

You need Rust stable with the MSVC toolchain. The first command needs no game and no AI account: it opens the desktop app with a made-up investigation.

```powershell
cargo run --locked --manifest-path crates/sledgehammer-desktop/Cargo.toml --target-dir target -- --demo ledger
```

Then point it at a game you own. This reads the files, starts nothing and lists what to try first:

```powershell
cargo run --release -p sledgehammer-discover -- first-look "D:\Games\Example"
```

For a resumable offline investigation, build the folder tools once and give them the installation directory. The optional [Blood monitor](docs/PASSIVE.md#build-once) shows progress on a second screen. If it is missing, the terminal still works.

```powershell
cargo build --locked --release -p sledgehammer-discover -p sledgehammer-autopilot -p sledgehammer-mcp
$run = .\target\release\sledgehammer-discover.exe game 'D:\Games\Example' --watch --json | ConvertFrom-Json
$run.status
$run.next_action
if ($run.status -eq 'ready') {
    Get-Content (Join-Path $run.local.discovery 'files.md')
}
```

The [folder pass](docs/AUTOPILOT.md#start-with-a-game-folder) starts without a manifest, a running game or an AI account. It looks for systems such as money, health and relationships using names in the files. The private `files.md` links to suggestions and their evidence. To let your AI model investigate, [connect it over MCP](docs/AI-ASSISTANTS.md#start-with-a-game-folder) and ask “How does this game save progress?” See [the rehearsal guide](docs/DISCOVERY-REHEARSAL.md) for what the results establish.

For a private [FableExt address library](docs/LIBRARY.md#prepare-a-private-fableext-library), start with `python scripts/discovery/prepare.py 'D:\Games\Example' --framework 'C:\dev\fable-ext' --watch` after building both tools. The same command can add saved observations, check a candidate against the exact executable and list what remains unverified. It never starts the game.

## Ask a game a question

| You want to know | Command | Game running? |
| --- | --- | --- |
| Where do I even start with this game? | [`first-look`](docs/FIRST-LOOK.md) | No |
| How much can I learn before playing, or while I play normally? | [Passive discovery](docs/PASSIVE.md) | Files first, then an optional single snapshot or background recording |
| What can my framework's address library get out of this game? | [`library`](docs/LIBRARY.md) | Offline with `--offline`, or with a save loaded for live observations |
| What does the game call its own data? | [`types`](docs/GAME-TYPES.md), [`type-names`](docs/TYPE-NAMES.md) | No, or a copy of it |
| What does it call its data when its code is scrambled? | [`types --data-only`](docs/GAME-TYPES.md#from-the-games-data-alone) | Yes, at the main menu |
| What is this function called? | [`self-names`](docs/SELF-NAMES.md) | No |
| Who else reads or writes this value? | [`who-uses`](docs/CLASSES.md) | No |
| Which functions belong to the same feature? | [`pieces`](docs/PIECES.md) | No |
| Does it keep its data in SQLite? | [`sqlite`](docs/SQLITE.md) | No |
| Which function changes the number on screen? | [`frozen`](docs/FROZEN.md) | One paused screen |
| Which systems does it have, such as money or marriage? | [`library`](docs/SYSTEMS.md) | No, and it finds more with a save loaded |
| Who lives here, and who belongs to whom? | [`living-world`](docs/LIVING-WORLD.md) | Yes, nobody plays |
| What changed while I just played? | [`play`](docs/PLAY.md) | Yes, you play as you like |
| Can a screen reader discover values and test its predictions? | [HUD lab](docs/HUD-LAB.md) | No, use the synthetic game or a completed recording |
| What code touches the values in my save? | [`goals watch marked`](docs/MARKED-SAVES.md) | Yes |
| Where did everything go after the patch? | [`match-builds`](docs/FINDING-THINGS.md#addresses-and-patch-day), [`living-world carry`](docs/LIVING-WORLD.md#use-it) | No, once both versions are mapped |

[Finding things in a game](docs/FINDING-THINGS.md) explains every command.

## How it fits together

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/art/architecture-dark.svg">
  <img src="docs/art/architecture-light.svg" alt="Mods sit on a framework, the framework on the Sledgehammer runtime, and the runtime on the game. The developer tools stay on the developer's PC and hand only reviewed IDs to the framework." width="100%">
</picture>

Each box is a crate in [`crates/`](crates), named `sledgehammer-` and the word shown. CI fails when a developer crate gets into a player build. [ARCHITECTURE.md](docs/ARCHITECTURE.md) has the details.

### What happens when a game starts

```mermaid
flowchart LR
    Game([Game starts]) --> Proxy[Proxy DLL<br/>forwards every call]
    Proxy --> Gate{Safety gate}
    Gate -- "anti-cheat, online<br/>or Store build" --> Off([Stays off])
    Gate -- safe --> Stage0[Stage 0<br/>crash reports, hooks]
    Stage0 --> Frame[First frame]
    Frame --> Again{Gate again}
    Again -- refused --> Off
    Again -- safe --> Stage1[Stage 1<br/>framework loads mods]
```

`sledgehammer-proxy` stands in for `version.dll`, `winhttp.dll` or `dinput8.dll` and loads the framework once the Windows loader lock is released. Each framework builds a thin `cdylib` with its own `ProxyConfig`. `sledgehammer-proxy-dll` is the one for Sledgehammer's own layout. It can also load extra development DLLs listed in `sledgehammer-companions.txt`; a proxy that ships to players should set `companion_cores: false`, as the `FABLEX` preset does.

### How a guess becomes an ID

An AI model may suggest names, but it cannot approve them. Every name carries a grade for its evidence, and only reviewed ones reach a framework.

```mermaid
flowchart LR
    File[Program file] --> Leads[Leads]
    Run[Recordings and copies<br/>of the running game] --> Leads
    AI[AI model] -- suggests --> Leads
    Leads --> Predict[Prediction<br/>written down first]
    Predict --> Test[Test on a<br/>fresh session]
    Test -- fails --> Leads
    Test -- holds --> Review{Independent<br/>review}
    Review --> ID[Reviewed ID]
    ID --> Framework[Framework checks<br/>build and signatures]
```

## Does it survive a patch?

We mapped an old version of Cyberpunk 2077, hid the class names and looked for the same things in two later versions. The names then graded the answers.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/art/update-test-dark.svg">
  <img src="docs/art/update-test-light.svg" alt="Blind test: from version 2.21 to 2.31, 1,473 of 1,698 classes were found again (87%) and 4 were wrong; from 2.21 to 2.51, 1,344 of 1,685 (80%) and 10 were wrong. Improved since, not blind: 1,519 (89%) with 6 wrong, and 1,420 (84%) with 15 wrong." width="100%">
</picture>

In each test, one of the roughly 2,600 graded finds that the tool called sure was wrong. The rules of the blind test had been tuned on 2.31 and 2.51, but not on 2.21. The hard part is what an update itself changed: of 103 such classes in 2.51, the blind test found 53 and the improved rules find 75. This is one game, and only a version that nobody has looked at yet can show how much of the gain holds elsewhere. [All the numbers](docs/LIVING-WORLD.md#measured).

## The rules it keeps

- **Single player only.** It refuses to start when an anti-cheat module is loaded, on Microsoft Store / GDK builds and on online launch flags.
- **Hands off protection.** It never bypasses or tampers with anti-cheat or DRM, and never modifies game files on disk.
- **No game code or files** in this repository, its issues, CI or releases. See [CLEAN_ROOM.md](CLEAN_ROOM.md).
- **Developer tools never ship to players.** [CI checks it](CLEAN_ROOM.md#developer-tooling-stays-out-of-player-downloads).

## Guides

| I want to | Read |
| --- | --- |
| Map a new game | [First look](docs/FIRST-LOOK.md), [finding things](docs/FINDING-THINGS.md), [offline index](docs/OFFLINE-INDEX.md) |
| Work with an AI model | [AI assistants](docs/AI-ASSISTANTS.md), [Autopilot](docs/AUTOPILOT.md), [run directions](run-directions/README.md) |
| Use the Windows app | [Desktop](docs/DESKTOP.md), [workbench](docs/WORKBENCH.md) |
| Connect my framework | [Frameworks](docs/FRAMEWORKS.md), [address packages](docs/ADDRESS-PACKAGES.md), [Mini EXT starter](examples/mini-ext/README.md) |
| Prove what a function does | [Investigations](docs/INVESTIGATIONS.md), [labelled trials](docs/DIFFERENTIAL.md), [comparisons](docs/COMPARISONS.md) |
| Work on Sledgehammer | [Architecture](docs/ARCHITECTURE.md), [roadmap](docs/ROADMAP.md), [clean-room policy](CLEAN_ROOM.md), [security](SECURITY.md) |

## Building

Rust stable with the MSVC toolchain (`x86_64-pc-windows-msvc`). Pure-Rust crates also build and test on Linux.

```
cargo test --workspace
scripts/content-guard.sh
python3 scripts/check-docs.py
python3 scripts/release-guard.py deps
python3 scripts/release-guard.py provenance
pwsh -File scripts/check-proxy-exports.ps1   # Windows, MSVC developer prompt
pwsh -File scripts/selftest/tests/selftest-lib.tests.ps1
```

The pictures on this page are drawn by `python3 scripts/readme-art.py`.

### Self-test in a real game

`scripts/selftest` runs Sledgehammer's test core inside a real game (Cyberpunk 2077, Red Dead Redemption 2, Forza Horizon 6 offline) and checks the gate, the `Present` and file hooks and crash capture there. CI runs the same harness against `dummy-dx12-host` and publishes the bundle as the `selftest-bundle` artifact; every push to main also refreshes the [`selftest-latest` pre-release](https://github.com/fallenclocks/sledgehammer/releases/tag/selftest-latest) (a developer self-test build, not a player release). See [scripts/selftest/README.txt](scripts/selftest/README.txt).

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT), at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in Sledgehammer by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.
