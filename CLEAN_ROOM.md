# Clean-room policy

Sledgehammer is built without any game's own code or files. That keeps it legal to publish, acceptable to Nexus Mods and GitHub, and auditable byte for byte. The rules below apply to every game Sledgehammer is tested on.

## Never commit, upload or attach

This applies to the repository, pull requests, issues, discussions, CI artifacts, CI logs, caches and release assets:

- Game executables, DLLs or any part of them: `.exe`, `.dll`, memory or process dumps, PE snapshots, and `.dmp` minidumps from a real game.
- Game assets, packed or extracted: archives, meshes, textures, shaders, audio, strings, data tables, script bytecode.
- Plaintext buffers captured from a game's file or stream I/O, even partial ones.
- Decryption keys, signing keys, licence or DRM data.
- Decompiled or disassembled game code, and pseudo-code copied from a decompiler or emulator trace.
- Screenshots or logs that show any of the above in readable form.

## What is allowed

- **IDs, addresses and short byte patterns**: RVAs and short signatures that locate code. These are facts about where code lives, not the code.
- **Format descriptions** in our own words and code, and small hand-written test fixtures. A binary-looking fixture must be on the content guard's allow list with a note on how it was made.
- **Names** of game functions, types and fields, and notes on what they do, written by us.
- **Hashes** of game files, such as the SHA-256 of an EXE used to recognise a build.

## Single player only

Sledgehammer refuses to arm when an anti-cheat module is loaded, on Microsoft Store / GDK builds, and on online launch flags, and it re-checks at the first `Present`. It never bypasses or tampers with anti-cheat or DRM and never modifies game files on disk. Supporting protected builds means working alongside the protection, never getting around it.

## Developer tooling stays out of player downloads

Recon, analysis and live-probe tools are developer-only. Live probes and their IPC exist only behind a Cargo feature that release builds never enable. Their output goes to `.sledgehammer-local/`, which is gitignored and checked by CI.

CI enforces it with the job "Release guards" (`scripts/release-guard.py`):

- Every crate declares `[package.metadata.sledgehammer] ships = "player"` or `"developer"`. The release build of the player crates (default features, `x86_64-pc-windows-msvc`) must not pull in a developer crate, and must not enable any feature whose name starts with `dev-` on a Sledgehammer crate. Developer crates may use player crates and their `dev-` features; player crates may use developer crates only as dev-dependencies or behind a `dev-` feature.
- Live probes, their IPC and anything else that must never reach a player go behind a `dev-` feature (for example `dev-probes`). Probe pipes are named `\\.\pipe\sledgehammer-<name>`.
- On Windows, CI builds the player crates in release and fails if any `.dll` or `.exe` contains a probe entry point (`invoke_sandbox`, `inspect_object`, `diff_watch`), a pipe-server import (`ConnectNamedPipe`) or a Sledgehammer pipe name. The list lives in `[workspace.metadata.sledgehammer.release-guard]` in the root `Cargo.toml`.

## How tools keep to it

- Anything that touches a real game runs on a maintainer's own machine with a legally owned copy. Hosted CI never sees a game. This public repository never gets a self-hosted runner.
- Real-game runs report results only: pass or fail, IDs, hashes and our own messages.
- An AI-run recording session (`-AiSession`) takes pictures of the game window so the model can see which screen the game is on. They are saved in the run folder on the developer's own machine and shown to the model the developer chose to run the session with, and go nowhere else: not into the repository, a pull request, an issue or CI. The journal of a directed session (`.sledgehammer-local/ai-session-*.json`: the actions sent, their times and what the model said each picture shows) stays on that machine in the same way.
- The CI job "Repo content guard" (`scripts/content-guard.sh`) fails a pull request that tracks a file with a game or binary extension, a picture (`.jpg`, `.png` and the like), a file with a Windows or Linux executable header (`MZ`, `ELF`) under any name, any file over 1 MiB, or anything under `.sledgehammer-local/`. Run it locally before pushing.

## If something slips through

Deleting it in a new commit isn't enough, because it stays in history. Open a private security advisory (Security tab) and the maintainer will rewrite history and rotate anything affected. The same applies to release assets.

## Contributors

By opening a pull request you confirm the change is your own work, or properly licensed third-party work, and was not copied from a game, a leak, or a decompiler's output. Credit public research sources in `THIRD-PARTY.md`.
