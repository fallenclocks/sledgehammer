# Sledgehammer

Sledgehammer is a shared Rust runtime for Windows x64 single-player game modding frameworks. It holds the engine-independent plumbing that each framework would otherwise build on its own: the proxy DLL bootstrap, the single-player safety gate, crash isolation, function hooks, swapchain and file I/O hooks, and the engine-independent save-boundary callback bus (`sledgehammer_io::save`).

It is a library for framework authors. Mods never see Sledgehammer: they build on their framework's own ABI, and `sledgehammer-abi` stays internal to frameworks.

**Status:** early. The first release ports proven code from [fable-ext](https://github.com/fallenclocks/fable-ext) and is validated on several games before any framework depends on it.

## What it is and isn't

| Ships inside frameworks | Developer-only, never in a player download |
| --- | --- |
| `sledgehammer-abi`, `-gate`, `-seh`, `-hook`, `-io`, `-proxy`, `-rt`, `-scan` | `sledgehammer-desktop`, `sledgehammer-discover`, `sledgehammer-index`, `sledgehammer-diff`, `sledgehammer-emu`, `sledgehammer-goals`, `sledgehammer-mcp`, `sledgehammer-autopilot`, `sledgehammer-trace`, `sledgehammer-recorder`, optional managed Ghidra P-Code toolchain and live-probe tooling (behind `dev-` features) |

- **Single player only, fail closed.** Sledgehammer refuses to arm when an anti-cheat module is loaded, on Microsoft Store / GDK builds, and on online launch flags.
- **No game code or files** in this repository, its issues, CI or releases. See [CLEAN_ROOM.md](CLEAN_ROOM.md).
- **Never** bypasses or tampers with anti-cheat or DRM, and never modifies game files on disk.

## Proxy DLL

`sledgehammer-proxy` stands in for `version.dll`, `winhttp.dll` or `dinput8.dll`, forwards every export to the real DLL, and loads the framework's core DLL once the Windows loader lock is released. Each framework builds a thin `cdylib` with its own `ProxyConfig` (core DLL path, bootstrap export, environment variable names); `sledgehammer-proxy-dll` is the one for Sledgehammer's own layout. That one can also load extra development DLLs listed in `sledgehammer-companions.txt`; a proxy that ships to players should set `companion_cores: false`, as the `FABLEX` preset does.

## Finding things in a game

### Start with a game folder

Close the game and give the AI you already use the installation folder. From this checkout, build the developer tools once and run the following in PowerShell.

```powershell
cargo build --release --locked -p sledgehammer-discover -p sledgehammer-autopilot -p sledgehammer-mcp
.\target\release\sledgehammer-discover.exe game "D:\Games\Example"
```

Sledgehammer looks for the main Windows x64 executable, checks engine packs and restrictions, indexes the selected build and returns a private report path and the next goals to investigate. It reuses the same project on repeat visits. If a choice is ambiguous, use `--exe` with one of the listed paths. Folder mode uses the offline indexer's 512 MiB executable limit.

An AI with [stdio MCP support](docs/AI-ASSISTANTS.md#start-with-a-game-folder) can start directly with `sledgehammer-mcp --game-dir "D:\Games\Example"` (redacted by default; add `--local-context` on your local PC to expose game strings, RTTI class names, registry names, cached Ghidra `decompile_target`, `plan_live_check`, and `export_preview`) and call `game_start`. No separate model account, mission file or prepared project is required. Try asking “How does this game save progress? Check a rival explanation and tell me what remains unknown.” The assistant can inspect the EXE and selected companion modules, check leads and queue them for review. For a local CLI start, run `sledgehammer-discover game "D:\Games\Example" --local-context --question "How does this game save progress?"` (omit `--local-context` to stay redacted). [Folder discovery](docs/AUTOPILOT.md#start-with-a-game-folder) stays offline, leaves the game files untouched, and reports local `goals_mcp_argv` and `live_handoff` readiness when you are ready to step into a live session.

In the [Windows workbench](docs/WORKBENCH.md), drop an unregistered game folder on Desktop. When Desktop identifies a single target, choose **Copy AI prompt** for a terminal assistant or **Copy MCP config** for a stdio client (optionally tick **Include local strings & RTTI (--local-context)**). Both include private local paths.

### Open Desktop or an existing project

Use [Open from Home](docs/DESKTOP.md#open-from-home) for a saved project, installed executable or framework checkout. Framework authors can add a [`sledgehammer.toml`](docs/FRAMEWORKS.md) at the root of their own repository. Desktop reads the file to build setup cards, match executables and find optional metadata. Try the [fictional Mini EXT starter](examples/mini-ext/README.md) without installing a game.

Try [Sledgehammer Desktop](docs/DESKTOP.md) with a generated investigation. The examples work offline without a game or an AI account. The [Windows workbench guide](docs/WORKBENCH.md) covers packaging, checks and rollback.

```powershell
cargo run --locked --manifest-path crates/sledgehammer-desktop/Cargo.toml --target-dir target -- --demo ledger
cargo run --locked --manifest-path crates/sledgehammer-desktop/Cargo.toml --target-dir target -- --demo library --maintainer
cargo run --locked --manifest-path crates/sledgehammer-desktop/Cargo.toml --target-dir target -- --smoke --inspect examples/mini-ext
```

Each framework supplies its own anchors. A Fable-EXT table with 80 IDs contributes 80 entries even if another framework has thousands. A [reviewed address package](docs/ADDRESS-PACKAGES.md) assigns stable names and numbers inside a single library. The framework checks its target build and required features before use. The desktop view, [optional Codex, Claude Code, and Antigravity assistants](docs/AI-ASSISTANTS.md) (including the bundled Agent Skill installed via `sledgehammer-discover skill install`, offline `goals` discovery + cached `goals decompile`, and `goals sync-preview` / `sync-apply`), and [development roadmap](docs/ROADMAP.md) cover investigation and handoff.

`sledgehammer-scan` finds functions, globals, vtables and struct fields on any build of a game from signatures (unique byte patterns, the code that references a unique string, RTTI vtable slots, [the name the game itself registers a function under](docs/REGISTERED-NAMES.md), `field_disp` and `field_insn` — pure-Rust x64 instruction-decoded field locators that survive `disp8 <-> disp32` shifts), caches results per build, supports stripped O(1) per-build runtime lookup tables (`sledgehammer.runtime-table/1`) with bounded prologue checks and zero `.text` sweeps, and supports atomic capability-domain quarantine (`DomainQuarantine` / `ShStatus::DomainQuarantined`) so a failed anchor isolates its entire domain. `sledgehammer-discover` is the developer side: it proposes signatures, regenerates a table for a new build, repairs what a patch broke, and compiles stripped runtime tables. Try it on any game you own:

```
cargo run -p sledgehammer-discover -- survey "C:\path\to\Game.exe"
cargo run -p sledgehammer-discover -- drill old\Game.exe new\Game.exe
cargo run -p sledgehammer-discover -- catalog "C:\path\to\Game.exe" --out game-catalog.json
cargo run -p sledgehammer-discover -- bind "C:\path\to\Game.exe" --names names.json --out bindings
cargo run -p sledgehammer-discover -- compile-runtime --table anchors.json --exe "C:\path\to\Game.exe" --out runtime.json
cargo run -p sledgehammer-discover -- address-db --exe "C:\path\to\Game.exe" --out address-db.json --runtime-out runtime-db.json
cargo run -p sledgehammer-discover -- match-builds --old-exe old\Game.exe --new-exe new\Game.exe --old-db address-db.json --out-db new-db.json --out-report match-report.json
cargo run -p sledgehammer-discover -- types "C:\path\to\Game.exe" --out types.json
cargo run -p sledgehammer-discover -- scan-reflection --exe "C:\path\to\Game.exe" --out reflection-scan.json
cargo run -p sledgehammer-discover -- auto-bind --exe "C:\path\to\Game.exe" --reflection reflection-scan.json --observations .sledgehammer-local\watchpoint-observations.json --out auto-bind --compile-runtime
cargo run -p sledgehammer-discover -- narration-align --trace session.shtrace --transcript session.json --audio-sync session.audio.json --audio-wav session.wav --query "jump" --out-html narration.html --out-plan plan.json
```

`address-db` builds a clean-room, string-free universal address database (`sledgehammer.address-db/1`) of primary `.pdata` functions and RTTI vtables and can export directly to `sledgehammer.runtime-table/1`; `match-builds` matches all functions across two builds in `O(N log N)` and migrates monotonic IDs fail-closed. `scan-reflection` detects static custom-reflection call sites and descriptor tables, and takes over the lists that `types` reads from the file (`sledgehammer.reflection-scan/1`, `verified: false`), and `auto-bind` deterministically generates `anchors.json`, optional stripped `runtime.json`, and zero-dependency `sdk.rs` from engine registries, single-owner RTTI slots, and watchpoint `FieldInsn` observations whose label has support beyond a suggestion; it lists what it left out and why, and emits reflection offsets only on request, as `Unverified<u32>`. `narration-align` aligns offline speech transcripts (SRT, WebVTT, OpenAI Whisper, `whisper.cpp`) with `.shtrace` windows to rank function lift, emit a private offline synced HTML audio player, and generate executable `differential` plans. `narration-align` uses speech timestamps as times; for a verdict, `trials` takes the time of each trial from a marker on the trace clock (a "now" key, a play-script step or an input edge) and only the label from speech: `trials calibrate` measures the speaker's own offset, `trials discover` freezes a short list that beats a permutation threshold over all functions under a plan fixed in advance (its hash goes into every result), and `trials confirm` tests that list on fresh sessions and answers confirmed or not confirmed.

[Run directions](run-directions/README.md) (`sledgehammer.run-directions/1`) are how a framework tells an AI model to run a play session in its game with nobody at the controls: the screens it can tell apart, the input that moves between them, the actions it wants named with their controls, and what never to do. `directions check` validates a file against its engine pack, `directions plan` orders the wishes into seeded trials and compiles a play script whose markers give every trial an exact label and time, so a session needs no narrator.

An AI session is such a session with the model watching. The developer starts a recording with `-AiSession` and `sledgehammer-mcp` with `--directions <directions.json>`. Over the recorder's live link the model then runs the session through seven tools (`session_brief`, `session_look`, `session_confirm`, `session_next`, `session_act`, `session_score`, `session_end`): it looks at a picture of the game window, says which state of the directions it shows, sends the one listed action the plan wants next, and judges the picture taken after it. The tools send only listed actions, one at a time and only from the state the model last confirmed, keep the directions' limits, and count a trial only when its picture shows the expected state and nothing disturbed its play. Every action goes into a private journal (`sledgehammer.ai-session/1`) under `.sledgehammer-local/`, and `session_score` ranks the functions that ran after a wish's action and not after its controls, during the session or later from the journal and the finished trace. Without directions the model can take a picture (`live_screenshot`), read the trace while it grows (`live_trace`) and end the session (`live_end`); when the developer started the server with `--free-play`, it also replays short play scripts of its own (`live_play`, `live_play_status`). Input reaches the game only while its window is in front and a click only while the pointer is over it, the developer's Pause key holds and releases it, and the keys that leave a game are refused. Pictures show the game, so they stay in the run folder on the developer's PC and the content guard refuses a picture in git. The recorder is developer-only: `SendInput` and `BitBlt` are banned from player release binaries by `scripts/release-guard.py`.

`catalog` is the harvester, the first stage of the discovery pipeline. It collects everything the image reveals without a hand-written list: every RTTI class, every string the code uses (with the functions that use it), and every *registry*, meaning a place where the engine pairs names with functions (script natives, console commands, event handlers). It finds registries in two shapes: tables of name and function pointers in data, and one function called over and over with a name (a string or a 64-bit hash) and a function loaded just before each call. Later stages name what the catalog finds, verify it in the running game and turn it into new anchors.

For a game that nobody has mapped, start with [`first-look`](docs/FIRST-LOOK.md): `sledgehammer-discover first-look "D:\Games\Example"` reads the game's files, says whether the code can be read and whether there is a database, a list of types, names for functions, a script system or a readable save, and lists what to try first.

Start with the [read-only investigation workflow](docs/INVESTIGATIONS.md), including `--research-only` MCP conflict triage (`triage_conflicts`, `inspect_struct_diff`, `inspect_object_graph`). It reads a published project without opening the game, exposing the live tools or modifying names. An optional loopback worker can propose hypotheses in batches.

[`frozen`](docs/FROZEN.md) takes one copy of a running game's memory, calls every function of the game in that copy, and lists the ones that change the numbers on the screen. It needs one paused screen and no play, and the game itself is only read.

[`living-world`](docs/LIVING-WORLD.md) copies a running game's memory a few times while nobody plays and works out what its world is made of: the kinds of things, what each of their values does, and who belongs to whom, such as families and homes. It finds the same things again after a patch. With `--code` it also finds the functions that change those values, such as what somebody feels, owns or belongs to.

[`types`](docs/GAME-TYPES.md) reads the game's own list of types from such a copy, as many engines keep one for scripts and saves: the names, places and kinds of the fields of its objects. It also calls the simple functions that types offer to scripts in the copy, and tells which member each one returns. No layout is given. With a program file in place of the game, `types Game.exe` reads the [lists that lie in the file](docs/GAME-TYPES.md#from-the-program-file), as tables or as code that builds them, with no game running. It says for each field whether its place is sure or a lead.

[`type-names`](docs/TYPE-NAMES.md) lists the names of types that a program built with type information holds, also those that stand only inside the names of templates. Where the engine fills a list of its own types at start-up, it reads that list from the code: short names, choices with their values, and the places and types of members.

[`goals watch marked`](docs/MARKED-SAVES.md) starts from a save file that you edited to hold unmistakable numbers. It finds them in the running game, watches the objects that hold them, and names the code as soon as a number changes. The same save finds the code again after a game update.

[`self-names`](docs/SELF-NAMES.md) reads the names that a program gives its own functions: assertions and logs that are still in the game often hand over the name of the function they stand in, with its source file and line. Sure names go into the name book, the others are marked as leads.

[`who-uses`](docs/CLASSES.md) tells which other functions read or write the same member of the same class as one instruction, from the program file alone and without type names. `classes` lists every class it can work out, with size, parent and members. Every statement has a grade.

[`pieces`](docs/PIECES.md) cuts a program file back into its source files and says in one line what each piece is about, so that a person or an AI model finds the piece for a feature and names its functions together. It works for programs that Microsoft's linker made and refuses others.

[`sqlite`](docs/SQLITE.md) finds the SQLite library inside a game's program file, its version and its functions, with no signature: SQLite carries a list of its own functions whose order never changes.

Use [differential discovery](docs/DIFFERENTIAL.md) to rank locations from labeled training sessions, [inspect structural evidence](docs/STRUCTURE.md) (including the opt-in managed Ghidra 12.2 + Temurin JDK 25 `toolchain`, bounded P-Code `decompile`, clean-room live structural metadata harvesting, two-build `struct-diff`, `rtti-targets`, and `object-graph`) and freeze a prediction for a fresh session. Import reflection and property schemas with [`read-reflection`](docs/READERS.md), synthesize orthogonal locators and structure-assisted repairs with `synth-locators` and `patch-diff` under [signature agreement rules](docs/AGREEMENT.md), compile stripped O(1) runtime tables with `compile-runtime`, and run the [framework acceptance suite](docs/INVESTIGATIONS.md#run-the-acceptance-suite) with the sibling Fable-EXT checkout and [controlled benchmark](docs/BENCHMARK.md). [Conflicting signatures](docs/AGREEMENT.md) block automatic migration.

```mermaid
flowchart LR
    Disk[Indexed build] --> Report[Private searchable report]
    Harvest[Recording harvests] --> Report
    Trials[Labeled training trials] --> Rank[Differential ranking]
    Rank --> Prediction[Frozen hypothesis and rival]
    Prediction --> Test[Held-out comparison]
    Test --> Report
    Report --> Review[Independent review and contract checks]
    Review --> Table[Reviewed framework IDs]
    Table --> Check[Build and signature agreement]
    Check --> Consumer[Framework acceptance]
```


For local development the full MCP server can also open a game image and save proposals in a private name book. Its responses can contain original strings, so use only local tooling that keeps these records on your PC.

```
claude mcp add sledgehammer -- cargo run -q -p sledgehammer-mcp -- "C:\path\to\Game.exe" --names game-names.json
```

Rules fill registry names and RTTI slots. The model can read [one source file at a time](docs/PIECES.md), search, inspect context and suggest `ai_proposed` names. It cannot assign signatures, raise evidence grades or override stronger names.

Each new name book records the SHA-256 of its EXE. MCP and `bind` reject names from another build. If the game updates, choose a fresh name book path. For a legacy format-1 book, inspect it locally and migrate to a new file only if you know which EXE it came from.

```powershell
cargo run -p sledgehammer-discover -- inspect-names legacy.json
cargo run -p sledgehammer-discover -- migrate-names legacy.json --original-exe "C:\path\to\original\Game.exe" --out game-names-v3.json
```

Format 3 separates the new policy from older model-writable signatures. Untyped format-2 books remain readable. Migrate typed format-2 books explicitly. Migration discards the old signatures in a new copy and preserves the original. It checks executable sections and the build hash when present. Format 1 had no hash.

Some EXEs keep their code scrambled on disk (RDR2's does), so the harvest of the file finds almost nothing. The recording below also scans the running game and writes a `harvest-*.json` (strings, names, call edges, no code); add `--harvest <that file>` to use it instead, or `--recordings <the bundle's local\selftest folder>` to load every trace and harvest of that build at startup, with the harvests merged. For structural evidence on disk-scrambled builds, `Harvester::start_with_structure` / `live::harvest_structure` runs clean-room, metadata-only in-memory flow analysis (`provider: "sledgehammer.live_flow"`) before dropping the transient module copy, writing canonical ASLR-independent `sledgehammer.structure/2` JSON with zero code bytes or memory dumps written to disk. With `-RecordAddressDb` (`HarvestOptions::address_db_out`), each harvest pass also builds the address database from the copy (`memory_db`): every function is checked against what its unwind codes say its prologue is (two agreeing steps, or a push and an allocation, prove the bytes are real code; functions without codes must decode to ordinary instructions that end in a return or jump), scrambled and unreadable ones are left for a later pass, entries that jump straight into another executable section are listed as virtualised, and no record keeps prologue bytes. Passes merge by ID; the report next to it says `image_source: memory`. The harvest only reads pages the game has already made readable. With `-RecordSnapshot`, `types`, `self-names`, `classes` and `pieces` run on the same copy ([docs/SNAPSHOT.md](docs/SNAPSHOT.md)).

For one-command developer live recording (trace, live harvest, metadata-only `structure/2` via `-RecordStructure`, and optional synchronized 16 kHz mono PCM16 mic narration via `-RecordAudio`), run:

```powershell
pwsh -File scripts/live-session.ps1 -Exe "C:\path\to\Game.exe" -RecordAudio
```

During a live MCP session on Windows, `live_promote_watchpoint` promotes an access the server recorded from `live_hits` into a `Signature::FieldInsn` observation (`sledgehammer.watchpoint-observation/2`) strictly under `.sledgehammer-local/` for `auto-bind --observations`. It takes no facts from its caller: the access kind, hit count and watched address come from the recorded hit. The observation proves the locator; its label stays `ai_proposed`, so `auto-bind` does not bind it until a person raises it with a recorded reason. Synchronized mic capture (`AudioRecorder` / `sledgehammer.audio-sync/1`) is strictly developer-only: `waveInOpen` is banned from all player release binaries by `scripts/release-guard.py`.

Add `--trace session.shtrace` to inspect correlations during a recording. Activity alone cannot establish a role. Use [matched comparisons](docs/COMPARISONS.md) to test specific predictions on independent sessions.

`bind` produces a private anchor table and Rust bindings. It always excludes AI proposals and legacy `live_traced` guesses, even when the grade floor is lowered. A resolved location alone cannot establish a calling convention or approve an ID.

`survey`, `drill` and `catalog`'s printed summary are counts only, safe to paste into an issue. `find`, `rtti` and the catalog file hold the game's own strings and class names, so keep them on your PC.

### Index an installation offline

For a searchable local report, run discovery with the game closed. Choose a private output folder outside the installation. Supply `--recordings <folder>` to include existing recordings. Run the same command again to refresh it.

```powershell
cargo run --release --locked -p sledgehammer-discover -- run "D:\Games\Example" --exe Game.exe --out "D:\Research\Example" --resume
if ($LASTEXITCODE -in 0,2) { Start-Process "D:\Research\Example\report.html" }
```

Reopen `report.html` offline without scanning. [The report guide](docs/OFFLINE-INDEX.md#open-a-private-discovery-report) explains coverage, search, verification and partial results. Share only the snapshot's `counts.json`.

With matching leaf recordings, [compare naming suggestions](docs/OFFLINE-INDEX.md#compare-naming-suggestions) on a reproducible sample. Review direct evidence and added context side by side, follow citations and save private ratings.

### Exact name lookup

Keep the game closed and choose a project directory outside the installation. Replace `NATIVE_0` with an exact function name or alias.

```powershell
cargo run -p sledgehammer-discover -- index "D:\Games\Example" --exe "D:\Games\Example\Game.exe" --out "D:\Research\Example" --json
cargo run -p sledgehammer-discover -- search --project "D:\Research\Example" --query "NATIVE_0" --json
```

Omit `--exe` when the installation has one eligible EXE. Repeat `index` to reuse unchanged modules. Use `--workers` to limit parallel work and `--max-bytes` to limit input bytes held by workers. Each search hit includes the module SHA-256 and relative virtual address so addresses in different modules stay distinct.

The project's `project.json` identifies the active revision. Keep the project, cached catalogs and search results private. Only the counts printed by `index` and the revision's `summary.json` are safe to share.

If you have metadata from a local reader, use [the observation import guide](docs/OFFLINE-INDEX.md) to validate it against the indexed files and explain relationships in either direction.

## Building

Rust stable with the MSVC toolchain (`x86_64-pc-windows-msvc`). Pure-Rust crates also build and test on Linux.

```
cargo test --workspace
scripts/content-guard.sh
python3 scripts/release-guard.py deps
python3 scripts/release-guard.py provenance
pwsh -File scripts/check-proxy-exports.ps1   # Windows, MSVC developer prompt
pwsh -File scripts/selftest/tests/selftest-lib.tests.ps1
```

## Self-test

`scripts/selftest` runs Sledgehammer's test core inside a real game (Cyberpunk 2077, Red Dead Redemption 2, Forza Horizon 6 offline) and checks the gate, the `Present` and file hooks and crash capture there. CI runs the same harness against `dummy-dx12-host` and publishes the bundle as the `selftest-bundle` artifact; every push to main also refreshes the [`selftest-latest` pre-release](https://github.com/fallenclocks/sledgehammer/releases/tag/selftest-latest) (a developer self-test build, not a player release). See [scripts/selftest/README.txt](scripts/selftest/README.txt).

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT), at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in Sledgehammer by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.
