# Sledgehammer

Sledgehammer is a shared Rust runtime for Windows x64 single-player game modding frameworks. It holds the engine-independent plumbing that each framework would otherwise build on its own: the proxy DLL bootstrap, the single-player safety gate, crash isolation, function hooks, and swapchain and file I/O hooks.

It is a library for framework authors. Mods never see Sledgehammer: they build on their framework's own ABI, and `sledgehammer-abi` stays internal to frameworks.

**Status:** early. The first release ports proven code from [fable-ext](https://github.com/fallenclocks/fable-ext) and is validated on several games before any framework depends on it.

## What it is and isn't

| Ships inside frameworks | Developer-only, never in a player download |
| --- | --- |
| `sledgehammer-abi`, `-gate`, `-seh`, `-hook`, `-io`, `-proxy`, `-rt`, `-scan` | `sledgehammer-discover` (discovery and patch-day tooling); recon, analysis and live-probe tooling (planned) |

- **Single player only, fail closed.** Sledgehammer refuses to arm when an anti-cheat module is loaded, on Microsoft Store / GDK builds, and on online launch flags.
- **No game code or files** in this repository, its issues, CI or releases. See [CLEAN_ROOM.md](CLEAN_ROOM.md).
- **Never** bypasses or tampers with anti-cheat or DRM, and never modifies game files on disk.

## Proxy DLL

`sledgehammer-proxy` stands in for `version.dll`, `winhttp.dll` or `dinput8.dll`, forwards every export to the real DLL, and loads the framework's core DLL once the Windows loader lock is released. Each framework builds a thin `cdylib` with its own `ProxyConfig` (core DLL path, bootstrap export, environment variable names); `sledgehammer-proxy-dll` is the one for Sledgehammer's own layout.

## Finding things in a game

`sledgehammer-scan` finds functions, globals, vtables and struct fields on any build of a game from signatures (unique byte patterns, the code that references a unique string, RTTI vtable slots, field reads), and caches the result per build. `sledgehammer-discover` is the developer side: it proposes signatures, regenerates a table for a new build and repairs what a patch broke. Try it on any game you own:

```
cargo run -p sledgehammer-discover -- survey "C:\path\to\Game.exe"
cargo run -p sledgehammer-discover -- drill old\Game.exe new\Game.exe
cargo run -p sledgehammer-discover -- catalog "C:\path\to\Game.exe" --out game-catalog.json
cargo run -p sledgehammer-discover -- bind "C:\path\to\Game.exe" --names names.json --out bindings
```

`catalog` is the harvester, the first stage of the discovery pipeline. It collects everything the image reveals without a hand-written list: every RTTI class, every string the code uses (with the functions that use it), and every *registry*, meaning a place where the engine pairs names with functions (script natives, console commands, event handlers). It finds registries in two shapes: tables of name and function pointers in data, and one function called over and over with a name (a string or a 64-bit hash) and a function loaded just before each call. Later stages name what the catalog finds, verify it in the running game and turn it into new anchors.

The naming stage is an MCP server. Add it to any MCP client (Claude Code, Claude Desktop) and let the model work through the unnamed functions:

```
claude mcp add sledgehammer -- cargo run -q -p sledgehammer-mcp -- "C:\path\to\Game.exe" --names game-names.json
```

Rules fill in what the game states outright (registry names, RTTI vtable slots). The model gets `next_unnamed`, `function_context`, `search_strings`, `search_names`, `propose_name` and `set_signature`. Each name records its evidence grade, and an AI proposal never overwrites a name with better evidence. The name book holds game names, so keep it on your PC.

Each new name book records the SHA-256 of its EXE. MCP and `bind` reject names from another build. If the game updates, choose a fresh name book path. For a legacy format-1 book, inspect it locally and migrate to a new file only if you know which EXE it came from.

```powershell
cargo run -p sledgehammer-discover -- inspect-names legacy.json
cargo run -p sledgehammer-discover -- migrate-names legacy.json --original-exe "C:\path\to\original\Game.exe" --out game-names-v2.json
```

Migration checks that the saved addresses fall in executable sections and leaves the original file untouched. A legacy book contains no digest, so this check alone cannot establish which build produced it. Use the new path for `--names` after migration.

Some EXEs keep their code scrambled on disk (RDR2's does), so the harvest of the file finds almost nothing. The recording below also scans the running game and writes a `harvest-*.json` (strings, names, call edges, no code); add `--harvest <that file>` to use it instead, or `--recordings <the bundle's local\selftest folder>` to load every trace and harvest of that build at startup, with the harvests merged.

Add `--trace session.shtrace` (as many as you like) to give the model gameplay traces: what ran while the player did what. It starts from `trace_leads` (the unnamed functions that stand out while each set of keys is held, or right after a key is tapped), then asks which functions run only while a key is held, what starts right after a key press or a loading screen, and when one function ran, and it can mark names backed by a trace as `live_traced`. Record a trace by playing: run the self-test bundle's `Record-<game>.cmd`, play, and quit (see `scripts/selftest/README.txt`). Or let the model run its own experiments: it writes a play script (timed key presses with markers) and checks it with `check_play_script`, and you replay it unattended with `Record-<game>.cmd -PlayScript <file>`; the game closes when the script ends.

`bind` is the last stage. It turns every name with confirmed evidence (registry and RTTI names, plus anything the traces verified; add `--min-evidence ai_proposed` to include unconfirmed AI names) into an anchor table with checked signatures and this build's offsets, and writes `bindings.rs`: one typed constant per anchor, with the parameter and return types the model recorded through `set_signature`. Both files hold game names, so keep them on your PC.

`survey`, `drill` and `catalog`'s printed summary are counts only, safe to paste into an issue. `find`, `rtti` and the catalog file hold the game's own strings and class names, so keep them on your PC.

### Index an installation offline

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
