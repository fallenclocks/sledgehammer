# Sledgehammer architecture

Sledgehammer is a shared Rust runtime for Windows x64 single-player game modding frameworks. Its first release is a port of proven, engine-independent plumbing from [fable-ext](https://github.com/fallenclocks/fable-ext): the proxy DLL bootstrap, the single-player safety gate, crash isolation, function hooks, and swapchain and file I/O hooks. A new hook engine, an address database and developer recon tools come later and never block a framework's release.

This document describes the target architecture and the order it is built in. Status labels are **planned** (not written yet), **in progress** and **done**. Everything below is planned unless a section says otherwise.

- Target: `x86_64-pc-windows-msvc`, single-player PC games. Pure-Rust crates also build and test on Linux.
- Language: Rust (edition 2021, resolver 2) plus a small MSVC C shim for structured exception handling (SEH).
- License: `MIT OR Apache-2.0` for every crate. See [THIRD-PARTY.md](../THIRD-PARTY.md) for ported code and its source commits.
- Rules for game content: [CLEAN_ROOM.md](../CLEAN_ROOM.md). They apply to this document too.

## 1. Who uses Sledgehammer

Sledgehammer is a library for framework authors. Two frameworks motivated it:

| Framework | Engine | Role of Sledgehammer |
| --- | --- | --- |
| [fable-ext](https://github.com/fallenclocks/fable-ext) (`fablex`) | ForzaTech (Fable), DX12 | First consumer. Links Sledgehammer behind a config switch and adopts it only if a multi-game gate passes. |
| [backlot](https://github.com/fallenclocks/backlot) | RAGE (Red Dead Redemption 2), DX12 and Vulkan | Later consumer. Contributes its gate checks and its pure-Rust detour code. |

**Mods never see Sledgehammer.** A mod builds on its framework's own ABI (the fablex ABI for Fable mods), and `sledgehammer-abi` stays internal to frameworks. Sledgehammer never prints error codes to players: it returns structured status values ([`ShStatus`](#71-status-values)) and gate reasons, and each framework maps them to its own player-facing codes (fable-ext's `FX-xxxx` codes, for example).

**Frameworks keep their own contracts.** For fable-ext that means its mod ABI (`FABLEX_ABI_MAJOR.MINOR`, 0.x until about a month after Fable's launch), its address library ID table (`fablex-ids.json`), its boot chain and install layout, its callback ordering, its error codes, and its tooling. Sledgehammer must fit underneath those without changing them.

## 2. Hard rules

These rules are inherited from fable-ext and are not negotiable.

- **No game code or files anywhere shared.** No executables, DLLs, memory or process dumps, extracted or decrypted assets, keys, or decompiled code in the repo, pull requests, issues, CI artifacts, CI logs, caches or releases. IDs, RVAs, short byte patterns, names, our own format descriptions and SHA-256 hashes of game files are allowed. The CI content guard enforces the file-level part. See [CLEAN_ROOM.md](../CLEAN_ROOM.md).
- **Real games run only on a maintainer's machine.** Hosted CI never sees a game, and this public repository never gets a self-hosted runner. Steam or other store credentials are never in the repo.
- **Single player only, fail closed.** Refuse to arm when an anti-cheat module is loaded, on Microsoft Store / GDK builds, and on online launch flags. Re-check at the first `Present`. Never bypass or tamper with anti-cheat or DRM, and never modify game files on disk.
- **Unsafe code is isolated.** `unsafe_code = "deny"` at the workspace root. Only FFI modules opt in with `#[allow(unsafe_code)]`, with a `SAFETY` note on every block.
- **Panics never cross FFI.** `panic = "unwind"` in every profile, and every `extern "C"` entry point catches panics and returns a status.
- **Developer tooling never ships to players.** Recon, analysis and live-probe code lives in separate crates and separate release artifacts (see [section 6](#6-developer-tooling)).
- **No personal details.** Repository content names no individual. Commits use a GitHub noreply address.

## 3. Release plan

The first release exists to pass one gate. Everything that isn't needed for that gate comes after it.

| Release | Contents | Gate |
| --- | --- | --- |
| **1. Port** | `-abi`, `-seh` (with crashwatch), `-hook` (MinHook backend), `-io` (swapchain and file hooks), `-proxy` (with the safety gate), `-rt`, `tests/dummy-dx12-host`, a test core DLL and self-test profiles | fable-ext's self-test and overlay check pass on the Sledgehammer path in Cyberpunk 2077, RDR2 and Forza Horizon 6, with no regression against fable-ext's current path. Revision frozen Jan 8, 2027; decision by Jan 25, 2027. |
| **1b. Discovery** (decided Dec 11, 2026: before launch) | `-scan` (player: PE parsing, byte patterns, string, vtable and field signatures, RTTI enumeration, startup resolution of named anchors with a per-build cache) and `-discover` (developer: discovery, regeneration, patch-day repair, drills, and the `sledgehammer-discover` command), ported from fable-ext's address library | Ported tests pass in CI; fable-ext's address library calls these crates with its `fablex-ids.json` format unchanged; `survey` and `drill` tried on RDR2, Cyberpunk 2077 and Forza Horizon 6 EXEs before Feb 18. |
| **2. New hook engine** | Pure-Rust `iced-x86` hook backend behind the same trait, mid-function register-context hooks, detour chaining, VTable shadowing, Vulkan swapchain hooks | In-game reports on each framework. Swapped in for fable-ext only after Fable's first patch. |
| **3. Hosting and address database** | C host ABI (`SledgehammerHostV1`) and guest lifecycle if hosting is chosen, hot-reload slots, `sledgehammer-mem`, `.shdb` | Decided before fablex ABI 1.0. `.shdb` may sit behind a framework's ID table as a backend, never replace it. |
| **4. Developer tools** | `forge`, `cfg`, `dehash`, `emu`, `graph`, `mcp`, live probes | A separate developer release. Never in a framework download. |

Fable dates that drive this plan: Early Access Feb 18, 2027, launch Feb 23, 2027, first patch about March 2027. fable-ext keeps its current plumbing compiled in as a fallback through launch week.

## 4. Crate map

The workspace is an acyclic tier graph, as in backlot and fable-ext. A crate may depend only on crates in lower tiers.

| Tier | Crate | Ships to players | Release | Role |
| --- | --- | --- | --- | --- |
| T0 | `sledgehammer-abi` | Yes (inside a framework) | 1 (done: `ShStatus`) | `#![no_std]`, `#![forbid(unsafe_code)]` types shared with frameworks: status values, gate reasons, hook handles, later the host ABI |
| T0 | `sledgehammer-shdb` | Reader only | 3 | Reader, writer and verifier for the `.shdb` address and field-offset database |
| T0 | `sledgehammer-trace` | No | 1b | Gameplay trace format, episodes and trace queries |
| T3 | `sledgehammer-recorder` | No | 1b | Background sampling recorder that writes traces (Windows) |
| T1 | `sledgehammer-scan` | Yes | 1b | PE parsing, byte patterns, signatures, RTTI enumeration, named anchors and their startup resolution. No OS dependencies, no `unsafe` |
| T1 | `sledgehammer-cfg` | No | 4 | PE snapshot loader, control-flow canonicalizer (RTTI and vtable crawling now live in `-scan`) |
| T1 | `sledgehammer-dehash` | No | 4 | String harvesting and batch hash reversal |
| T1 | `sledgehammer-emu` | No | 4 | Sandboxed x86-64 micro-emulator for pure functions |
| T1 | `sledgehammer-graph` | No | 4 | Evidence-graded knowledge database (SQLite) |
| T2 | `sledgehammer-discover` | No | 1b | Discovery, regeneration, patch-day repair and drills, plus the `sledgehammer-discover` command |
| T4 | `sledgehammer-mcp` | No | 1b | MCP tool server for the AI naming stage, trace queries and play-script checks |
| T2 | `sledgehammer-seh` | Yes | 1 | SEH shim, guarded calls, panic catching, crashwatch |
| T2 | `sledgehammer-hook` | Yes | 1 (MinHook), 2 (iced-x86) | `HookBackend` trait and its backends |
| T2 | `sledgehammer-io` | Yes | 1 (DX12, files), 2 (Vulkan) | Swapchain hooks, frame clock, callback multiplexer, `CreateFileW` and DirectStorage hooks |
| T2 | `sledgehammer-mem` | Allocator and TLS bridge only | 3 | Engine allocator and TLS context bridge |
| T3 | `sledgehammer-proxy` | Yes | 1 | Proxy DLL bootstrap and the single-player safety gate |
| T3 | `sledgehammer-rt` | Yes | 1 | Build identity, import scan, staged boot |
| T4 | `sledgehammer-forge` | No | 4 | Offline pipeline and `.shdb` compiler (CLI) |
| T4 | `sledgehammer-mcp` | No | 4 | Model Context Protocol server for AI-assisted recon |

`-proxy` and `-rt` are **libraries first, each with a thin `cdylib` shell**. A framework that links Sledgehammer (fable-ext for launch) uses the libraries and builds its own proxy and core DLLs. The shells exist for the standalone test core and for a framework that might later choose to be hosted.

```mermaid
flowchart TD
  abi[sledgehammer-abi T0]
  seh[sledgehammer-seh T2]
  hook[sledgehammer-hook T2]
  io[sledgehammer-io T2]
  proxy[sledgehammer-proxy T3]
  rt[sledgehammer-rt T3]
  seh --> abi
  hook --> abi
  io --> abi
  io --> hook
  proxy --> abi
  proxy --> seh
  gate[sledgehammer-gate T2]
  gate --> abi
  rt --> abi
  rt --> gate
  rt --> io
  scan[sledgehammer-scan T1]
  discover[sledgehammer-discover T2]
  discover --> scan
  mcp[sledgehammer-mcp T4]
  mcp --> discover
  mcp --> scan
  trace[sledgehammer-trace T0]
  mcp --> trace
  recorder[sledgehammer-recorder T3]
  recorder --> trace
  recorder --> scan
  recorder --> seh
  mcp --> recorder
```

Release 1 and 1b crates and their dependencies. Arrows point from a crate to what it depends on.

## 5. Release 1 runtime

Release 1 copies code from fable-ext rather than moving it: fable-ext keeps its own copy until the gate passes. Each port records its fable-ext source path and commit in [THIRD-PARTY.md](../THIRD-PARTY.md). The source commit at the time of writing is fable-ext `main` at `fb986d3`. Every FX code in ported code is replaced by a status value or a reason enum.

### 5.1 Extraction map

| fable-ext source | Lines | Sledgehammer target | Notes |
| --- | --- | --- | --- |
| `crates/fablex-proxy/src/{iat,chain,stubs,lib}.rs`, `version.def`, `winhttp.def` | 1,430 | `sledgehammer-proxy` | Loader-lock-safe IAT bootstrap. Target DLL name and path become configurable per framework. Adds `dinput8.dll` for backlot. |
| `crates/fablex-stage/src/safety_gate.rs` | 604 | `sledgehammer-proxy` (gate) | Merged with backlot's module and launch-flag checks. |
| `crates/fablex-stage/src/seh_guard.c` | 114 | `sledgehammer-seh` | MSVC `__try`/`__except` shim. Keeps the dump-in-filter path. |
| `crates/fablex-stage/src/crash_protocol.rs`, `src/bin/crashwatch.rs` | 1,380+ | `sledgehammer-seh` and crashwatch | Generic parts only. Mod attribution and FX codes stay in fable-ext. |
| `crates/fablex-stage/src/addressing.rs` (MinHook part) | part of 1,661 | `sledgehammer-hook` | Hooks by resolved address. ID resolution stays in fable-ext. |
| `crates/forzatech-bridge/src/win32/hooks.rs` | 982 | `sledgehammer-io`, `sledgehammer-hook` | DXGI/D3D12 swapchain hooks, `CreateFileW` and DirectStorage hooks. |
| `crates/forzatech-bridge/src/{dxgi_classify,frame,multiplexer}.rs` | 367 | `sledgehammer-io` | HDR10/scRGB classification, frame clock, priority callback multiplexer. |
| `crates/forzatech-bridge/src/vfs.rs` | 638 | `sledgehammer-io` | USVFS-safe file and DirectStorage redirect with a re-entrancy guard. The redirect policy stays in fable-ext. |
| `crates/forzatech-bridge/src/{build_id,pe_imports}.rs` | 1,166 | `sledgehammer-rt` | Build identity (SHA-256 of the EXE) and import scan. |
| `tests/dummy-dx12-host` (with its faulty and hook plugins) | — | `tests/dummy-dx12-host` | Synthetic Win64 target for CI. |
| `scripts/selftest/*`, `games/*.psd1` | — | Sledgehammer self-test | Per-game profiles. |

**Stays in fable-ext:** the fablex ABI and SDK, Lua scripting, scene and load order, the character and morph layers, the address library ID table (`fablex-ids.json`, its format and validation, ID names, field-offset ID metadata, the installed-table override) and the game object explorer, the settings menu, console and overlay, input and clipboard code, ForzaTech formats and `.bxml`, the MO2 plugin, the Vortex extension, the docs, and all FX error codes. The overlay and input code (2,545 lines) may move to `sledgehammer-io` after launch.

### 5.1b Discovery: `sledgehammer-scan` and `sledgehammer-discover`

Decided Dec 11, 2026: the generic half of fable-ext's address library moves to Sledgehammer before launch, so it can be tried on other games now and every framework shares one copy. Ported from fable-ext `main` at `f52db8f`.

| fable-ext source | Sledgehammer target | Notes |
| --- | --- | --- |
| `crates/fablex-addrlib/src/{rva,pe,sig,rtti,resolver,error}.rs`, `fablex-bridge-api/src/pattern.rs` | `sledgehammer-scan` | Error messages carry no FX codes; a framework adds its own. |
| `crates/fablex-addrlib/src/table.rs` (kinds, builds, fingerprint, baseline) | `sledgehammer-scan::anchor` | `TargetKind`, `Signature` and `BuildEntry` serialize exactly as fable-ext's table does. `AnchorTable` is an in-memory model, not a file format. |
| `crates/fablex-addrlib/src/{testing,mockworld}.rs` | `sledgehammer-scan` feature `test-support` | Synthetic PE builder, sample games, the RTTI mock world. |
| `crates/fablex-addrlib/src/{discover,regen,repair,patch}.rs` | `sledgehammer-discover` | Operate on `AnchorTable`. Patch reports keep fable-ext's JSON shape; a framework replaces the `schema` value. |

A framework converts its own table into an `AnchorTable` (stable name, kind and signatures per anchor, plus known builds), calls `resolve` at startup, and calls `regenerate` or `patch` on a developer machine, then writes the results back into its own format. `sledgehammer-discover survey <exe>` prints counts that show how much a game gives the tools to work with (functions with unwind data, strings, RTTI classes, a discovery self-check); `drill <old.exe> <new.exe>` rehearses patch-day repair on two real builds of any game. Both print counts only.

#### Discovery pipeline (developer only)

Goal: no hand-mapping. Each stage feeds the next, and anything a verified stage confirms becomes a new anchor, so the anchor list grows from discovery.

| Stage | Where | Status |
| --- | --- | --- |
| 1. Harvest: RTTI classes, code-referenced strings (UTF-8 and UTF-16LE), name/function registries (pointer tables and call-site registrations, string names or 64-bit and hash-like 32-bit immediates). Code is decoded once with `iced-x86`, function by function from the exception directory (`sledgehammer-discover::decode`), so no instruction is read from the middle of another | `sledgehammer-discover::catalog`, CLI `catalog <exe> --out <file>` | Built |
| 2. Name: call graph (direct calls and tail calls) and globals (with which functions write them) for context; rules name registry entries and RTTI slots; an AI model names the rest through an MCP tool server; every name carries an evidence grade and better evidence always wins; a placeholder name (`hash_…` from a registry, `Class::vfN` from a vtable) keeps its grade and takes a weaker but meaningful name as its alias; override families (one vtable slot across a class and everything derived from it) let one name carry to every override; hashed registry entries are dehashed from the image's own words (`sledgehammer-discover::dehash`: strings and class names split into words and recombined in the usual naming styles, hashed with joaat, FNV-1a and CRC-32; an algorithm counts for a registry only once several of its entries match) | `sledgehammer-discover::{callgraph, naming}`, crate `sledgehammer-mcp` (bin `sledgehammer-mcp <exe> --names <file>`) | Built |
| 3. Verify in the running game. Part 1, built: the trace format (`sledgehammer-trace`: compact binary windows of sampled functions, inputs, events, screenshots), automatic episodes, and the queries the model asks through `sledgehammer-mcp --trace` (`trace_leads` as the starting point, `trace_episodes`, `trace_contrast`, `trace_around`, `trace_timeline`), with names backed by a trace proposed as `live_traced`. Part 2, built: the in-game background recorder (`sledgehammer-recorder`: a sampling thread suspends each game thread for microseconds, copies registers and the top of the stack into a preallocated buffer, resumes it, then unwinds the copy; no hooks, no patched bytes; each window keeps two counts per function: anywhere on the stack, and as the innermost game function (leaf counts, trace format version 2), which the queries read by default because callers on the stack for everything cancel out), run by the self-test harness as the `record` scenario (`Record-<game>.cmd`). Part 3, built: play scripts (timed key, mouse and marker steps the model writes and checks with the MCP tool `check_play_script`), replayed with `SendInput` while recording (`-Scenario record -PlayScript <file>`), markers landing in the trace as `script` events; the harness closes the game when the script ends, so it runs unattended. Part 4, built: an in-process harvest for EXEs whose code is protected on disk (RDR2's): during a recording, a low-priority thread copies the running module into memory (unreadable pages stay zero), runs the stage 1 harvest and the call graph on the copy, and writes only what they derive (`sledgehammer-discover::live::Harvest`: strings, classes, registries, call edges; no code bytes); `sledgehammer-mcp --harvest` uses it in place of the file harvest. Later passes (`-HarvestEvery <minutes>`) merge what code decoded on first use adds into the same file (`Harvest::merge`, a union keyed by address and name), and `sledgehammer-discover merge-harvest` combines harvests of one build from several recordings. Binding signatures on such an EXE still needs the decrypted bytes and is not built yet. Part 5, built: the live link, a local named pipe (`\\.\pipe\sledgehammer-live`) the recorder opens while recording, used by the MCP `live_*` tools: value scans (`sledgehammer-recorder::memscan`: exact, range, then changed/increased/decreased, as cheat tools do) find where the game keeps a value the player can change; `live_write` confirms it; hardware watchpoints (the four debug registers, set on every game thread and re-set on new or cleared threads; a vectored handler records the access and its call path into a fixed table, with no allocation or lock) name the functions that write it, proposed as `live_traced`. A slot hit too often (a value written every frame) is disarmed by a budget. Each hit's accessing instruction is decoded (forward from the function start, since the CPU reports the next instruction) into a field of an object (`[reg + offset]`, with the object's RTTI class read through its vtable), an array element (`[base + index*scale + offset]`) or a global, so a hit names data as well as code | `sledgehammer-trace`, `sledgehammer-recorder`, `sledgehammer-mcp`, self-test `record` scenario | Built |
| 4. Bind: every name at or above an evidence floor (default `rtti_slot`, which leaves out unconfirmed AI names; RTTI slots and engine registries are the descriptor matches section 6.3 counts as `ArchiveMatched`) becomes a function anchor with signatures proposed from the strings it uses plus a byte pattern, each resolved again before it is kept; the table records this build's offsets so a framework skips the scan on it. The model records parameter and return types with the MCP tool `set_signature` (a closed set of words such as `fn(ptr, f32) -> bool`), and the generated Rust gives each anchor a `Binding<F>` constant with a typed function pointer and its evidence in the doc comment; the file needs no dependency | `sledgehammer-discover::bindings`, CLI `bind <exe> --names <file> --out <dir> [--min-evidence G]` (writes `anchors.json` and `bindings.rs`) | Built |

The catalog file holds game strings and class names and stays on the developer's machine; `Catalog::counts` is the shareable summary. Imports are not harvested yet (the PE import reader lives in `sledgehammer-rt`, a higher tier).

### 5.2 `sledgehammer-proxy`: bootstrap

The proxy is a `version.dll`, `winhttp.dll` or `dinput8.dll` stand-in that forwards every export to the system DLL. It must not do real work inside `DllMain`, because the loader lock is held there.

1. `DllMain` pins the module and installs an IAT hook on an early call the game's EXE makes after loading finishes.
2. On that call, outside the loader lock, the proxy runs the safety gate (Stage 0).
3. If the gate passes, the proxy loads the framework's core DLL from a configurable path (for fable-ext, `FableExtMods/_bin/fablex_core.dll`, unchanged).

The target DLL name and path are configuration, not constants, so each framework keeps its own install layout. CI checks the shells' export tables with `dumpbin`.

### 5.3 Safety gate

The gate decides whether Sledgehammer arms at all. It fails closed: any check it can't complete counts as a refusal.

| Check | Source | Stage 0 | Stage 1 |
| --- | --- | --- | --- |
| Known anti-cheat modules loaded in the process | fable-ext and backlot (`FORBIDDEN_ANTICHEAT_PROBE_DLLS`) | Yes | Yes |
| Anti-cheat files next to the EXE | fable-ext | Yes | — |
| Microsoft Store / GDK build | fable-ext | Yes | — |
| Online launch flags on the command line | backlot (`FORBIDDEN_ONLINE_FLAGS`) | Yes | — |

The gate returns a reason enum, never an FX code, and the framework maps it to its own message. Frameworks can add game-specific module names (for example a publisher's own anti-cheat) through configuration. A check for running anti-cheat services would be new code; neither framework has one today.

### 5.4 `sledgehammer-seh` and crashwatch

`seh_guard.c` is a small MSVC C shim that runs a callback inside `__try`/`__except` and reports the exception code. Every C symbol is prefixed `sh_`, so a framework that still links its own copy of the shim during the fallback period doesn't clash.

- **Dump in the filter.** Some games replace the unhandled-exception filter and wrap their render loop in their own `__try` (Cyberpunk 2077 does both), so a crash handler registered the usual way never runs. The shim takes the minidump inside its own exception filter, around each guarded call into native mod code.
- **Panics are caught** at every FFI boundary and reported as a status, never unwound into game code.
- **A caught fault is not a recovery.** Game state may be half-changed. Callers treat `SehFaultCaught` as "stop using this code path", and never continue into a save after it.

Crashwatch (`sledgehammer_seh::crashwatch`) is a small out-of-process supervisor, spawned with `CREATE_NO_WINDOW`, that writes the dump and a report when the game dies. A framework starts a `crashwatch::Session` at Stage 0; the session installs the crate's fault hooks and an unhandled-exception filter, and calls `reassert_filter` from the frame tick when the game installs its own filter later. The report, `crash_report_<unix ms>.zip`, holds `crash.dmp`, `attribution.json`, up to four named snapshots the framework keeps current (for example `load_order.json`) and the last 250 log lines. The framework supplies:

- **The watcher's file name,** so two frameworks' watchers never collide. A framework's watcher is a three-line binary that calls `crashwatch::watcher::run`; `sledgehammer-crashwatch.exe` is Sledgehammer's own.
- **An attributor,** called on the crash path to name the owner of a fault: it can refine a guarded call's owner, or pin an unhandled fault on the module that holds the faulting address.
- **Status labels.** Crashwatch reports a `CrashStatus` (`guarded_fault`, `unhandled_fault`, `attribution_cleared`, `watcher_unavailable`); the framework maps each one to its own code, such as an FX code.

A crash report from a real game holds part of the game's memory. It stays on the player's machine or goes privately to the mod's author, never into a public issue, pull request or CI run.

### 5.5 `sledgehammer-hook`

Release 1 hooks functions by resolved address through a trait that matches fable-ext's existing `HookBackend` in `crates/fablex-stage/src/addressing.rs`:

```rust
pub trait HookBackend: Send + Sync {
    /// Creates a disabled detour from `target` to `detour`; returns the trampoline.
    fn create(&self, target: usize, detour: usize) -> Result<usize, HookError>;
    fn enable(&self, target: usize) -> Result<(), HookError>;
    fn disable(&self, target: usize) -> Result<(), HookError>;
}
```

The first backend wraps MinHook (the `minhook` crate at the same version fable-ext uses, so Cargo unifies them into one copy). MinHook already patches with 5-byte `E9 rel32` jumps through a relay allocated near the target, and relocates a leading jump left by another tool. Release 1 adds detection and logging of existing detours on a target, so overlay, ReShade and frame-generation hooks show up in logs.

Resolving IDs to addresses is the framework's job. Sledgehammer only ever receives addresses.

### 5.6 `sledgehammer-io`

**Swapchain.** Hooks on DXGI and D3D12 swapchain creation, `Present`, `Present1`, `ResizeBuffers`, `ResizeBuffers1` and `SetColorSpace1`, with HDR10/scRGB classification and a frame clock. The first `Present` is also where Stage 1 boot runs.

Status: **done** for hosted CI (`sledgehammer-io::swapchain`, tested on WARP in its own tests and inside the dummy host, both when the hooks go in before the swapchain exists and when they arrive late and use a probe swapchain). Real-game runs come with Phase 2. The framework gets `SwapchainEvent`s (created, present, before and after resize, color space) through the multiplexer instead of fable-ext's direct overlay calls, and per-frame callbacks through `frame::frame_hooks`.

**Callback ordering.** Every engine-facing callback goes through a lock-free priority multiplexer (`ArcSwap`, ascending priority), ported unchanged so fable-ext's ordering doesn't change.

**Files.** `CreateFileW` and DirectStorage `IDStorageFactory::OpenFile` hooks, with a per-thread re-entrancy guard so they stay safe under MO2's USVFS. The framework supplies the redirect policy as a callback; Sledgehammer only provides the mechanism. Hot reload polls rather than using `ReadDirectoryChangesW`.

**Not in release 1:** the WndProc router and ImGui overlay (they stay in fable-ext), Vulkan swapchain hooks (release 2, with backlot), and save-boundary callbacks (see [section 7.4](#74-save-boundary-callbacks)).

### 5.7 `sledgehammer-rt`

Status: **done** for release 1. The core DLL's bootstrap export calls Stage 0; `Present` and `ExitProcess` reach the boot through `sledgehammer-io`'s frame and exit callbacks, which Stage 0 registers. The framework installs the swapchain hooks in its own Stage 0 with its hook backend. `-rt` doesn't depend on `-proxy`: the proxy config's boot-path variable name is passed in as an option.

- **Build identity:** SHA-256, PE file version and Steam build of the game EXE, cached between launches in a folder the framework chooses. Used by logs, self-test results and a framework's address table.
- **Import scan:** reads the EXE's import table, for diagnosing proxy conflicts.
- **Executable filter:** crash reporters, anti-cheat installers and other helper processes that load the proxy never get the runtime. A framework can also name the only executables it boots in.
- **Staged boot,** for frameworks that link it. A framework implements the `Framework` trait and keeps one `StagedBoot` for the process:
    - Stage 0 at bootstrap, from the core DLL's bootstrap export: executable filter, gate, build identity, then the framework's own Stage 0 (logging, crashwatch, hooks).
    - Stage 1 at the first `Present`, on the render thread: gate re-check, then the framework's own init (for fable-ext: co-saves, native plugins, Lua, `on_init`, `on_world_pre_init`). A fallback timer runs Stage 1 if no `Present` arrives (30 seconds by default).
    - Every later `Present` ticks the framework. A `Present` never waits on the boot's lock; it skips the frame instead.
    - The gate never loosens within a process. A stricter re-check (at Stage 1, or when the framework reports an online session) disarms the framework, and a panic in a framework callback stops the runtime. Both stay in force until the game restarts.
    - The boot reports events and errors as values (`BootEvent`, `BootError`, `ShStatus`), never as player-facing codes.

## 6. Developer tooling

Developer tools help find addresses and understand engines offline. They never ship in a framework download, and they are release 4. The rules come first because they shape the design.

- **Live probes are left out at compile time.** `invoke_sandbox`, `inspect_object`, `diff_watch` and the named-pipe server exist only behind a Cargo feature that release builds never enable. A CI check fails if a release DLL contains pipe-server symbols. A pipe that runs arbitrary native calls inside a player's game would rightly be flagged by malware review.
- **SEH is a safety net, not a guarantee.** A probe that faults may leave game state half-changed. Never continue into a save after a caught fault.
- **Recon output stays local.** It goes to `.sledgehammer-local/`, which is gitignored and checked by the content guard.
- **Only verified results reach a released table** (see [evidence tiers](#63-evidence-tiers)).

### 6.1 Offline discovery

Much of an engine's structure can be learned offline from a snapshot of the running game's memory taken on the developer's own machine, and from the game's data files, before any live probing.

| Stage | Mode | What it produces |
| --- | --- | --- |
| Snapshot and schema mining | One in-process snapshot, then offline | Reflection and serialization registries, native registration tables, script bytecode layouts: named fields and offsets |
| De-hashing and cross-indexing | Offline (`dehash`, `cfg`) | Hash values reversed from harvested strings, then matched against immediate operands in code to link data properties to functions and field offsets |
| Micro-emulation | Offline (`emu`) | Behaviour of small pure functions (hashers, container lookups, stat formulas) run in isolation |
| Live probes | Live, developer build only | Facts that only exist at run time: singleton roots, thread affinity, frame ordering |

The emulator uses `icicle-vm` (permissive license). `unicorn-engine` is GPL-2.0 and could only be used in a tool that no framework links.

### 6.2 `sledgehammer-mcp`

An out-of-process Model Context Protocol server that lets an AI coding agent run the offline tools and, in a developer build, live probes over an ACL-restricted named pipe (`\\.\pipe\sledgehammer.<pid>`). Probes run inside the SEH shim, so a bad hypothesis returns a structured fault report instead of crashing the game.

| Tool | Runs | Purpose |
| --- | --- | --- |
| `recon_search` | Offline | Query RTTI classes, strings, de-hashed tokens, cross-references |
| `emulate_fn` | Offline | Run a pure function against the snapshot with synthetic inputs |
| `probe_trace` | Live | Sample calls to candidate functions for a short window |
| `inspect_object` | Live | Classify the fields of a live object (vtable and RTTI, pointers, floats, strings) |
| `diff_watch` | Live | Report which bytes of an object changed between two moments |
| `invoke_sandbox` | Live | Call a native function on the main thread inside SEH and TLS guards |
| `commit_binding` | Workspace | Record a verified symbol or field with the steps that reproduce it |

### 6.3 Evidence tiers

Every symbol and field in `sledgehammer-graph` carries a provenance tier:

1. `StaticGuess`: inferred from static analysis or naming. Never used for code generation.
2. `ArchiveMatched`: matched against a reflection descriptor, data schema hash or RTTI vtable.
3. `Emulated`: behaviour verified in the emulator.
4. `LiveTraced`: confirmed in-process with runtime samples.
5. `MutationVerified`: confirmed by a stored assertion that changes state and checks the result.

Only `LiveTraced`, `MutationVerified` and `ArchiveMatched` entries may be compiled into a released `.shdb` or generated bindings.

## 7. Later runtime work

These are designed but not built until after their gates in [section 3](#3-release-plan). Their designs may change before then.

### 7.1 Status values

`ShStatus` is already in `sledgehammer-abi` and is used from release 1. Values are only ever added, never renumbered.

| Value | Meaning |
| --- | --- |
| `Ok = 0` | Success |
| `NotFound = 1` | Module, symbol or file not found |
| `GuardProtectedRange = 2` | Target is in a range the hook engine won't patch |
| `PrologueTooShort = 3` | Function too short for a detour |
| `SehFaultCaught = 4` | A structured exception was caught; state may be inconsistent |
| `SinglePlayerGateTripped = 5` | The safety gate refused to arm |
| `InvalidArgument = 6` | Invalid argument |

### 7.2 `iced-x86` hook backend

A pure-Rust backend for the same `HookBackend` trait, built from backlot's `backlot-native/src/detour.rs` (prologue analysis and RIP-relative relocation with `iced-x86` 1.21). It replaces MinHook only after Fable's first patch, and only once in-game reports pass. What it adds over MinHook:

- **Mid-function register-context hooks.** A generated thunk saves `rflags`, the general-purpose registers and `xmm0` to `xmm15` into a `#[repr(C)]` `HookContext`, calls the callback, writes back registers the callback changed, runs the relocated instructions and resumes. This reaches code that the compiler inlined deep inside a large function.
- **Chaining.** Before patching, inspect the target for existing `E9` or `FF 25` detours and chain behind them instead of failing or corrupting them.
- **VTable shadowing.** Swap a vtable slot in a copy of the table, changing no code bytes.
- **No C dependency.**

Detours prefer a 5-byte `E9 rel32` jump to a relay allocated within ±2 GiB, falling back to a 14-byte `FF 25` absolute jump only when the prologue is long enough and no nearby memory is free.

### 7.3 Host ABI and hot reload

If a framework chooses to be hosted rather than to link, `sledgehammer_rt.dll` would load the framework's core DLL and hand it a `SledgehammerHostV1` table: resolve symbol and field offset, bind and unbind detours and mid-function hooks, run a callback under SEH, and get the engine allocator. The core DLL would export a fixed lifecycle (`sh_guest_abi_version`, `sh_guest_init`, `sh_guest_on_tick`, `sh_guest_prepare_hot_unload`, `sh_guest_shutdown`), and generational forwarding slots would let it be reloaded without restarting the game.

This is **internal to frameworks** and versioned by `SLEDGEHAMMER_ABI_VERSION`, separately from any framework's mod ABI. For fable-ext, hosting would change the boot chain, install layout, install doctor, MO2 and Vortex detection and docs, so the decision has to be made before fablex ABI 1.0. Native core reload is a developer convenience only. fable-ext today hot-reloads Lua and config only, behind a developer flag.

### 7.4 Save-boundary callbacks

Mods that put their own IDs or components into live engine structures can corrupt a vanilla save if the mod is later removed. `sledgehammer-io` will offer `on_before_native_save` and `on_after_native_save` callbacks, so a framework can move mod-owned state into its own co-save just before the game serializes and restore it just after. Sledgehammer provides the callback bus. The hook point is a game-specific save function that the framework finds, so this is not a release 1 deliverable.

### 7.5 `sledgehammer-mem`

An allocator and thread-local-storage bridge, so that objects inserted into engine-owned containers are allocated and freed by the engine's own allocator. Finding that allocator is per-engine work for the developer tools, so this comes with release 3. Only the allocator and TLS bridge ship to players; the memory classifier used by `inspect_object` is developer-only.

### 7.6 `.shdb` address and field-offset database

A compact binary database that maps stable names to addresses and struct field offsets, with several independent ways to find each entry so that it survives game patches:

- `SymbolId(u64)` for functions, globals and vtables, keyed by a hash of a stable name. Each entry carries an exact RVA for a known build hash, a normalized instruction pattern, data and string cross-references, and an RTTI vtable slot with call-graph fingerprint.
- `FieldId(u64)` for struct field offsets, read from the displacement of a matched instruction.

**`.shdb` does not replace a framework's address library.** fable-ext's `fablex-ids.json` is the contract its mods build on, and it already carries IDs, RVAs, short signatures and field-offset IDs. `.shdb` may later sit behind such a table as a backend, read through the same `AnchorTable` model `sledgehammer-scan` resolves today.

## 8. Protected builds

Many commercial games ship with code-integrity checks, virtualized code sections, packed executables and encrypted archives. Sledgehammer aims to **work alongside these protections**, never to get around them. It never removes, disables, patches or bypasses DRM, anti-tamper or anti-cheat, never modifies files on disk, and only runs in a legally owned game after the game has started normally.

What compatibility means in practice:

- **Prefer hooks that change no code bytes.** Where a game checks its own code for changes, frameworks should prefer vtable slot swaps, registration-table entries and data-pointer hooks, and place code detours only where they don't conflict with the game's checks. If a target is in a range the hook engine won't patch, it returns `GuardProtectedRange` and the framework chooses another target.
- **Leave protected code alone.** Virtualized or packed sections are treated as opaque. Tools never disassemble, trace into or alter them, and work only with the game's ordinary code that those sections call.
- **Read data the way the game does.** Frameworks redirect or add files through the file hooks in [section 5.6](#56-sledgehammer-io), using the game's own loading path. Nothing distributed decrypts archives or writes game data to disk. Developer recon that looks at data the game has already loaded stays on the developer's own machine under `.sledgehammer-local/`, and the clean-room rules forbid sharing any of it.

## 9. Testing

| Target | Where | What it proves |
| --- | --- | --- |
| `tests/dummy-dx12-host` | Hosted Windows CI on every PR (WARP) | Hooks on short functions and on already-detoured functions, caught faults, swapchain hooks, RTTI |
| `tests/known-answer` | Hosted Windows CI on every PR | Discovery and the live link against a tiny C++ game (MSVC, RTTI) with an answer key: the hashed native table is found and every native named from the game's own help text (precision and recall printed and required to be 1.0), `TakeDamage`'s override family, and a watchpoint on the player's health naming `Player`, the field offset and the overriding writer |
| Cyberpunk 2077 (Steam) | Maintainer's PC | Proxy chain alongside other mod loaders, a game that replaces the exception filter, overlay with frame generation |
| Red Dead Redemption 2, Story Mode | Maintainer's PC | `dinput8` proxy, the gate (Story Mode vs Online), DX12. The Vulkan path waits for release 2. |
| Forza Horizon 6 (Steam) | Maintainer's PC, offline only | Closest stand-in for Fable: same engine family and likely the same protection |

- **Gate criteria:** fable-ext's self-test (all applicable checks) and overlay check pass on the Sledgehammer path in all three games. Crash capture still attributes the faulting mod. No regression against the current path.
- **Harness:** fable-ext's self-test with per-game profiles, results in `results.jsonl`, and signed tester reports in its "In-game test" PR gate. Sledgehammer's own test core DLL runs the gate, a `Present` hook, a file hook and a deliberate fault in each game before the fable-ext gate runs.
- **Standalone self-test** (status: **done** for release 1): `tests/selftest-core` builds `sledgehammer_core.dll`, which the default proxy layout loads and which boots through `sledgehammer-rt`'s staged boot with a test framework. `scripts/selftest/selftest.ps1` installs the proxy and the core next to a game, writes a per-launch plan, and runs four scenarios: `full` (gate, build identity, crashwatch, swapchain and file hooks, a file redirect, guarded calls, `Present` frames), `late-boot` (the same from the proxy's fallback thread), `crash` (a deliberate fault in a guarded call; the crash report must attribute it) and `gate-refusal` (a module that is always loaded is named as anti-cheat; the gate must refuse and nothing may be hooked). Profiles exist for Cyberpunk 2077, RDR2 and FH6 (which refuses to run without its firewall rule), and the CI job "Self-test harness" runs every scenario in `dummy-dx12-host` and uploads the bundle the maintainer runs on real games.
- **Offline-only runs** for any game whose anti-cheat the gate can't yet detect: the self-test profile refuses to run unless an outbound firewall rule blocks the game, and the proxy is removed before the game goes online again.
- **What other games can't test:** Fable ID resolution, Fable engine-function hooks and Fable's own protection. Fable Early Access is the first real test for those, which is why fable-ext keeps its fallback path through launch week.

## 10. Integration into fable-ext

fable-ext takes Sledgehammer in through its own interfaces, so mods never notice the switch. This work happens in the fable-ext repository.

1. Pin Sledgehammer as a git dependency at an exact revision. Keep `cargo-deny`, license notices and the third-party list green.
2. Add a config switch (`[core] runtime = "fablex" | "sledgehammer"`) that selects the backend. The default stays `fablex` until the gate passes, and the switch is exclusive at startup.
3. Implement fable-ext's hook and crash traits on `sledgehammer-hook`, `-seh` and `-io`. Map status values and gate reasons to FX codes. Keep the fablex ABI, FX codes and multiplexer ordering unchanged.
4. Boot through `sledgehammer-proxy` and `-rt` **linked** into `fablex_core.dll`, keeping today's install layout.
5. Run the self-test and overlay check on both paths in every test game, recorded in the In-game test gate.
6. At the gate, flip the default. Keep the old path compiled in through launch week, and remove it after the first patch.
7. Remove MinHook from fable-ext's own code and its vendored C list only once the old path is gone.

**backlot** adopts Sledgehammer after Fable's launch: its proxy, scanner, fixed detour slots and detour code would give way to Sledgehammer's, while its bridge, stage, cast, runtime, plugin ABI, Lua and SDK layers and Blender pipeline stay its own.

## 11. Open decisions

| Decision | Recommendation | Needed by |
| --- | --- | --- |
| Link or host | Link for Fable's launch; revisit before fablex ABI 1.0 | Before `-proxy` and `-rt` are built (sets crate types) |
| How fable-ext credits Sledgehammer | One neutral line in its credits and third-party notices | Before the gate |
| Emulator | `icicle-vm` | Before release 4 |

Decided: `MIT OR Apache-2.0` for all crates; the repository is public; the pinned revision freezes Jan 8, 2027.
