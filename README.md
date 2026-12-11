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
```

`survey` and `drill` print counts only, safe to paste into an issue. `find` and `rtti` print the game's own strings and class names, so keep their output on your PC.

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
