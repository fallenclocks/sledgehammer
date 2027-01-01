# Sledgehammer architecture

Sledgehammer is a shared Rust runtime for Windows x64 single-player game modding frameworks. Its first release is a port of proven, engine-independent plumbing from [fable-ext](https://github.com/fallenclocks/fable-ext): the proxy DLL bootstrap, the single-player safety gate, crash isolation, function hooks, and swapchain and file I/O hooks. The developer tools that map a game and carry the map over a patch live in the same repository and never ship to players. A new hook engine and an address database come later.

This document describes what is built and what is still planned. The runtime of release 1, discovery (release 1b) and most developer tools are built. What isn't is marked **planned**: the planned crates in [section 4](#4-crate-map) and most of [section 7](#7-later-runtime-work).

- Target: `x86_64-pc-windows-msvc`, single-player PC games. Pure-Rust crates also build and test on Linux.
- Language: Rust (edition 2021, resolver 2) plus a small MSVC C shim for structured exception handling (SEH).
- License: `MIT OR Apache-2.0` for every crate. See [THIRD-PARTY.md](../THIRD-PARTY.md) for ported code and its source commits.
- Rules for game content: [CLEAN_ROOM.md](../CLEAN_ROOM.md). They apply to this document too.

## 1. Who uses Sledgehammer

Sledgehammer is a library for framework authors. Two frameworks motivated it:

| Framework | Engine | Role of Sledgehammer |
| --- | --- | --- |
| [fable-ext](https://github.com/fallenclocks/fable-ext) (`fablex`) | ForzaTech (Fable), DX12 | First consumer. Runs on Sledgehammer by default and keeps its own code behind a config switch as a fallback. |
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

The first release exists to pass one gate. The hook engine and the address database wait until after it.

| Release | Status | Contents | Gate |
| --- | --- | --- | --- |
| **1. Port** | Built; gate open | `-abi`, `-seh` (with crashwatch), `-hook` (MinHook backend), `-io` (swapchain and file hooks), `-proxy` (with the safety gate), `-rt`, `tests/dummy-dx12-host`, a test core DLL and self-test profiles | fable-ext's self-test and overlay check pass on the Sledgehammer path in Cyberpunk 2077, RDR2 and Forza Horizon 6, with no regression against fable-ext's current path. Revision frozen Jan 8, 2027; decision by Jan 25, 2027. |
| **1b. Discovery** (decided Dec 11, 2026: before launch) | Built | `-scan` (player: PE parsing, byte patterns, string, vtable and field signatures, RTTI enumeration, startup resolution of named anchors with a per-build cache) and `-discover` (developer: discovery, regeneration, patch-day repair, drills, and the `sledgehammer-discover` command), ported from fable-ext's address library | Ported tests pass in CI; fable-ext's address library calls these crates with its `fablex-ids.json` format unchanged; `survey` and `drill` tried on RDR2, Cyberpunk 2077 and Forza Horizon 6 EXEs before Feb 18. |
| **2. New hook engine** | Vtable shadowing is built, the rest is planned | Pure-Rust `iced-x86` hook backend behind the same trait, mid-function register-context hooks, detour chaining, VTable shadowing, Vulkan swapchain hooks | In-game reports on each framework. Swapped in for fable-ext only after Fable's first patch. |
| **3. Hosting and address database** | Planned | C host ABI (`SledgehammerHostV1`) and guest lifecycle if hosting is chosen, hot-reload slots, `sledgehammer-mem`, `.shdb` | Decided before fablex ABI 1.0. `.shdb` may sit behind a framework's ID table as a backend, never replace it. |
| **4. Developer tools** | Built, except `forge` and the `graph` database | Hash reversal, control flow, the interpreter, the MCP server, live probes, `forge`, `graph` | A separate developer release. Never in a framework download. |

Fable dates that drive this plan: Early Access Feb 18, 2027, launch Feb 23, 2027, first patch about March 2027. fable-ext keeps its own plumbing compiled in as a fallback through launch week.

## 4. Crate map

The workspace has no dependency cycles. A crate depends only on crates in its own tier or a lower one.

| Tier | Crate | Ships to players | Release | Role |
| --- | --- | --- | --- | --- |
| T0 | `sledgehammer-abi` | Yes (inside a framework) | 1 | `#![no_std]`, `#![forbid(unsafe_code)]` types shared with frameworks: status values, gate reasons, hook handles, later the host ABI |
| T0 | `sledgehammer-trace` | No | 1b | Gameplay trace format, episodes, trace queries, narration transcript parsing/alignment (`narration`), and play scripts (`script`: timed input with markers and `screenshot` steps, and the keys an unattended script may not press) |
| T3 | `sledgehammer-recorder` | No | 1b | Background sampling recorder that writes traces, live harvests, metadata-only `sledgehammer.structure/2` batches, developer-only synchronized `AudioRecorder` WAV + `sledgehammer.audio-sync/1` capture (`audio`), play-script replay and pictures of the game window for AI sessions (`player`, `capture`, `shots`), [recording a game from outside while somebody plays](PLAY.md) (`outside`, `sheets`, the program `sledgehammer-play`), and watchpoint-to-`FieldInsn` promotion (`watch_promote`) (Windows) |
| T1 | `sledgehammer-scan` | Yes | 1b | PE parsing (`.pdata` chained fragments, `preferred_image_base`), byte patterns, signatures (`FieldDisp` and pure-Rust `#![forbid(unsafe_code)]` x64 decoder `x64` for `FieldInsn`), RTTI enumeration, named anchors, `ResolvePolicy`, stripped O(1) `RuntimeTable` (`sledgehammer.runtime-table/1`), the binary table reader `shrt::ShrtTable` (`.shrt`, format 1; resolves with hashed entry checks, `PrologueCheck::classify`), and `DomainQuarantine`. No OS dependencies, no `unsafe` |
| T1 | `sledgehammer-index` | No | 1b | What one build holds: catalog, call graph, control flow, hash reversal (`dehash`), classes, types, names with their evidence, engine packs and the private project store |
| T2 | `sledgehammer-goals` | No | 1b | Goal catalogs, goal-driven search in a project and export bundles for a framework's address library |
| T2 | `sledgehammer-diff` | No | 1b | Two builds: function matching, structural comparison, patch-day repair, library subtraction and checks of engine packs |
| T2 | `sledgehammer-emu` | No | 1b | x86-64 interpreter for a game's own code, run as data: whole-binary behaviour comparison for `sledgehammer-diff`, [calling every function in a frozen copy of a running game](FROZEN.md), [letting it save and load there](SAVES.md), and [reading the game's own list of types](GAME-TYPES.md) from one |
| T2 | `sledgehammer-discover` | No | 1b | [A first look at an unmapped game](FIRST-LOOK.md), [a map of the world from memory copies](LIVING-WORLD.md) (`living`), [what changed while somebody played](PLAY.md) (`play`), discovery, regeneration, patch-day repair and drills, managed Ghidra P-Code toolchain/runner (`toolchain`, `ghidra`, `structure_v2`), two-build `struct_diff`, RTTI `object_graph`, `reflection` reader and its live seam (`reflection_live`: `LiveReflectionReader` over `GuardedMemory`), registries read from live descriptor objects (`live_registry`: grouped by vtable, read as name and function or offset; live-link `registries` request and MCP `live_registries`), engine packs (`engine_pack`: `loaded_image` walk recipes run in the game through the live-link `walk` request and MCP `live_pack_run`), registries from static initializers (`initializers`: initializer tables, straight-line evaluation, registrars, builder chains), `reflection_scan` (`sledgehammer.reflection-scan/1`), `address_db` (`sledgehammer.address-db/1`), `memory_db` (the address database from the running game's module copy: unwind-code prologue check, virtualised entries, no code bytes, `sledgehammer.memory-db-report/1`), `match_builds` (`sledgehammer.match-builds/1`), `auto_bind`, the `.shrt` writer `shrt_writer` (`shrt-pack`, `shrt-dump`), `narration_report` (`sledgehammer.narration-report/1`), `narration_trials` (`trials calibrate|discover|confirm`: labels from speech snapped to markers on the trace clock, a plan fixed in advance and hashed into every result, a permutation family threshold, a frozen short list confirmed on fresh sessions), run directions (`run_directions`: `sledgehammer.run-directions/1`, the states, actions and wishes of one game that a framework passes in so an AI model can run a session; `directions check|brief|plan` orders the wishes into seeded trials with controls and compiles them to a play script), `locator_synth` (`/OPT:ICF` tagging + `iced_x86` prologue capture), `patch_with_structure_diff`, `live::harvest_structure`, and the `sledgehammer-discover` CLI |
| T4 | `sledgehammer-mcp` | No | 1b / 4 | MCP tool server for the AI naming stage, trace queries, play-script checks, `live_promote_watchpoint` (live sessions only), developer-started AI sessions (`live_screenshot`, `live_play`; with `--directions` the `session_*` tools of a directed session and its journal `sledgehammer.ai-session/1`), and read-only `--research-only` conflict triage (`triage_conflicts`, `inspect_struct_diff`, `inspect_object_graph`); live-probe tools behind `dev-` features |
| T4 | `sledgehammer-desktop` | No | 1b | The [Windows app](DESKTOP.md) for local projects. It has its own Cargo workspace |
| T3 | `sledgehammer-autopilot` | No | Autopilot Wave A | Autopilot harness ([AUTOPILOT.md](AUTOPILOT.md)): the strict mission file (`sledgehammer.autopilot-mission/1`), run folders (`sledgehammer.autopilot-state/1`), the locked append-only journal and its resume point, the stop rules, recon with the game closed (`sledgehammer.autopilot-recon/1`: engine-pack hazards, opaque code ranges, the install's anti-cheat and store check, the live verdict), the fence (`fence`: live verdict, tool-call checks, `content_check` before a push), the deterministic first pass of the `none` backend (`playbook`: `sledgehammer.autopilot-first-pass/1`), the model runner (`none` and `claude-code` backends, the lead session and helper calls with their checked JSON answers), the run policy (`policy`: `sledgehammer.autopilot-run-policy/1`), the trust ledger that counts clean runs (`trust`: `sledgehammer.autopilot-trust/1`), the play score of a run that reached the game (`score::play`: `sledgehammer.autopilot-play-score/1`), and the `sledgehammer-autopilot` CLI with the owner's `trust` and `revert`. `sledgehammer-mcp` links it for its `--autopilot` mode |
| T2 | `sledgehammer-seh` | Yes | 1 | SEH shim, guarded calls, panic catching, crashwatch |
| T2 | `sledgehammer-hook` | Yes | 1 (MinHook), 2 (iced-x86) | `HookBackend` trait and its backends, declarative `HookMechanism`, `guarded_create` ICF guardrails, `IntraFuncCallSiteHook` (`E8 rel32` call-site patching, reaching far detours through `relay` stubs allocated within 2 GiB), non-`.text` vtable primitives (`InstanceShadowVtable`, `RdataVtableSlotGuard`), and lock-free `PatchLedger` (`sledgehammer.patch-ledger/1`) |
| T1 | `sledgehammer-gate` | Yes | 1 | The [single-player safety gate](#53-safety-gate) |
| T2 | `sledgehammer-io` | Yes | 1 (DX12, files, save bus), 2 (Vulkan) | Swapchain hooks, frame clock, callback multiplexer, save-boundary callback bus (`save`), `CreateFileW` and DirectStorage hooks |
| T3 | `sledgehammer-proxy` | Yes | 1 | Proxy DLL bootstrap |
| T4 | `sledgehammer-proxy-dll` | Yes | 1 | The proxy as a DLL with Sledgehammer's own layout |
| T3 | `sledgehammer-rt` | Yes | 1 | Build identity, import scan, staged boot, and verified O(1) `RuntimeSession` (`session`) |

These crates are **planned**. None of them exists yet:

| Crate | Ships to players | Release | Role |
| --- | --- | --- | --- |
| `sledgehammer-shdb` | Reader only | 3 | Reader, writer and verifier for the `.shdb` address and field-offset database |
| `sledgehammer-mem` | Allocator and TLS bridge only | 3 | Engine allocator and TLS context bridge |
| `sledgehammer-graph` | No | 4 | Evidence-graded knowledge database (SQLite) |
| `sledgehammer-forge` | No | 4 | Offline pipeline and `.shdb` compiler (CLI) |

`-proxy` and `-rt` are **libraries first, each with a thin `cdylib` shell**. A framework that links Sledgehammer (fable-ext for launch) uses the libraries and builds its own proxy and core DLLs. The shells exist for the standalone test core and for a framework that might later choose to be hosted.

```mermaid
flowchart TD
  subgraph player[Ships to players]
    proxy-dll
    proxy
    rt
    io
    hook
    seh
    gate
    abi
    scan
  end
  subgraph dev[Developer only]
    desktop
    mcp
    autopilot
    recorder
    discover
    diff
    goals
    emu
    index
    trace
  end
  desktop --> discover
  mcp --> autopilot
  mcp --> recorder
  autopilot --> discover
  recorder --> discover
  recorder --> io
  recorder --> seh
  discover --> diff
  discover --> goals
  diff --> emu
  goals --> index
  emu --> gate
  emu --> index
  index --> scan
  index --> trace
  proxy-dll --> proxy
  rt --> gate
  rt --> io
  rt --> seh
  io --> hook
  hook --> scan
  gate --> abi
```

Every crate that exists, without the `sledgehammer-` in its name. Arrows point from a crate to what it depends on. An arrow is left out where another path already leads there.

## 5. Release 1 runtime

Release 1 copies code from fable-ext rather than moving it: fable-ext keeps its own copy as a fallback through launch week. Each port records its fable-ext source path and commit in [THIRD-PARTY.md](../THIRD-PARTY.md). The source commit at the time of writing is fable-ext `main` at `fb986d3`. Every FX code in ported code is replaced by a status value or a reason enum.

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

A framework converts its own table into an `AnchorTable` (stable name, kind, signatures, and optional hardening metadata per anchor, plus known builds), calls `resolve` or `resolve_with_policy` at startup, and calls `regenerate` or `patch` on a developer machine, then writes the results back into its own format. `sledgehammer-discover survey <exe>` prints counts that show how much a game gives the tools to work with (functions with unwind data, strings, RTTI classes, a discovery self-check); `drill <old.exe> <new.exe>` rehearses patch-day repair on two real builds of any game, once on functions that a unique string finds again and once on functions without one, whose new location follows from the callers and vtables that lead to them. Both print counts only.

- **Offline forge table vs. compiled runtime lookup table & `ResolvePolicy`:** `AnchorTable` is the offline forge model holding full multi-signature sets, build history, and optional hardening fields (`domain`, `prologue`, `icf_shared`, `hook_mechanism`). For production boots that want zero `.text` scanning and minimal shipped metadata, `sledgehammer-discover compile-runtime` (`RuntimeTable::compile`) compiles an `AnchorTable` and verified build EXE into a stripped, single-build `sledgehammer.runtime-table/1` (`RuntimeTable`). It strips every AOB signature, string reference, and RTTI descriptor—retaining only resolved values (or explicit quarantine sentinels: `0` for address kinds, `u32::MAX` for `field_offset`), domain/ICF/hook metadata, and bounded 4–32-byte prologue invariants (auto-capturing 8–16 bytes, default 12, for functions without an explicit `prologue`). `RuntimeTable::resolve` verifies build SHA-256, kind bounds, and local prologue bytes in O(1) with zero section sweeps. When resolving an `AnchorTable` directly, `resolve_with_policy` selects between `ResolvePolicy::Standard` (default multi-signature verification + cache/scan fallback), `ResolvePolicy::KnownBuildPrologueOnly` (O(1) stored offset + kind check + local `prologue` on known builds with zero `.text` sweeps, failing closed on missing/stale offsets while still scanning unknown builds), and `ResolvePolicy::StrictKnownBuild` (zero `.text` scanning on all builds; unknown builds fail closed immediately).
- **Capability-domain quarantine:** Anchors may declare an optional `domain` (ASCII `[a-z0-9._-]`, max 64 bytes). `Resolution::domain_quarantine` and `RuntimeTable::domain_quarantine` compute a `DomainQuarantine` set: if *any* anchor in a domain fails to resolve, is held by review holds, or is quarantined in a `RuntimeTable`, the entire domain is quarantined. `Resolution::rva_checked` and `RuntimeTable::resolve_checked` fail closed with `DomainLookupError::Quarantined` even for sibling anchors that individually resolved, preventing partial-subsystem activation. Frameworks map quarantined domains to `ShStatus::DomainQuarantined = 7`.
- **Clean-room universal address database (`sledgehammer.address-db/1`) and whole-binary `match-builds`:** `sledgehammer-discover address-db` indexes every primary `.pdata` function (stitching `UNW_FLAG_CHAININFO` cold chunks) and MSVC RTTI vtable in `O(N log N)` using structural/semantic hashes (`mnemonic_hash`, `cfg_hash`, `const_hash`, hashed string/RTTI/registry sets, call/global degrees, and masked prologues) with zero plaintext game strings or raw code bytes, and exports directly to `sledgehammer.runtime-table/1`. `match-builds` (`sledgehammer.match-builds/1`) matches builds in `O(N log N)` via exact unique RTTI/registry/string/fingerprint passes plus iterative bijective call-graph wave propagation, failing closed on ties or conflicts and migrating monotonic `AddressDb` IDs while quarantining unresolved entries (`rva = 0, quarantined = true`).
- **Custom reflection scanning (`scan-reflection`) and deterministic `auto-bind`:** `scan-reflection` (`sledgehammer.reflection-scan/1`, always `verified: false`) scans `O(IMAGE_SIZE)` for call-site property registration clusters and stride-aligned static descriptor tables, and adds the lists of types that `type_list` in `sledgehammer-index` reads (`types <program.exe>`). `auto-bind` deterministically emits `anchors.json`, optional stripped `runtime.json` (`--compile-runtime`), and standalone zero-dependency `sdk.rs` from unambiguous text-named registries, single-owner RTTI vtable slots, fail-closed `sledgehammer.watchpoint-observation/2` `FieldInsn` observations whose label evidence is above suggestion grade, and (only with `--include-unverified-reflection`, as `Unverified<u32>`) reflection metadata, without human naming. A watchpoint proves a locator, never a label.

#### Discovery pipeline (developer only)

Goal: no hand-mapping. Each stage feeds the next, and anything a verified stage confirms becomes a new anchor, so the anchor list grows from discovery.

| Stage | Where | Status |
| --- | --- | --- |
| 1. Harvest: RTTI classes, code-referenced strings (UTF-8 and UTF-16LE), name/function registries (pointer tables and call-site registrations, string names or 64-bit and hash-like 32-bit immediates). Code is decoded once with `iced-x86`, function by function from the exception directory (`sledgehammer-discover::decode`), so no instruction is read from the middle of another | `sledgehammer-discover::catalog`, CLI `catalog <exe> --out <file>` | Built |
| 2. Name: call graph (direct calls and tail calls) and globals (with which functions write them) for context; rules name registry entries and RTTI slots; an AI model names the rest through an MCP tool server; every name carries an evidence grade and better evidence always wins; a placeholder name (`hash_…` from a registry, `Class::vfN` from a vtable) keeps its grade and takes a weaker but meaningful name as its alias; override families (one vtable slot across a class and everything derived from it) let one name carry to every override; hashed registry entries are dehashed from the image's own words (`sledgehammer-discover::dehash`: strings and class names split into words and recombined in the usual naming styles, hashed with joaat, FNV-1a and CRC-32; an algorithm counts for a registry only once several of its entries match) | `sledgehammer-discover::{callgraph, naming}`, crate `sledgehammer-mcp` (bin `sledgehammer-mcp <exe> --names <file>`) | Built |
| 3. Investigate observed activity. The developer recorder gathers samples and harvests. Offline projects combine disk, typed observations and verified sessions in the [investigation queue](INVESTIGATIONS.md). The read-only MCP mode can draft a test and evaluate an operator-selected matched comparison. The full developer server also provides trace and live tools. Activity never elevates a name. | `sledgehammer-trace`, `sledgehammer-recorder`, `sledgehammer-discover`, `sledgehammer-mcp` | Built |
| 4. Bind eligible records above the configured floor. Each proposed anchor must resolve to the expected location. Both legacy trace labels and model guesses are excluded, even at the lowest floor. No MCP operation can supply a production signature. Gameplay IDs require separate verification. | `sledgehammer-discover::bindings`, CLI `bind` | Built |

The catalog file holds game strings, class names, registries and code-referenced IAT imports and stays on the developer's machine; `Catalog::counts` is the shareable summary. Static PE import parsing lives in `sledgehammer-scan::pe_imports` (re-exported by `sledgehammer-rt`), and `sledgehammer-discover::api_anchors` builds 1–4 caller-hop anchor-outward maps from OS and graphics API boundaries.

For disk-scrambled binaries, `sledgehammer-recorder`'s `Harvester::start_with_structure` copies the loaded main module into a private transient RAM buffer on a lowest-priority background thread, runs `live::harvest_image` and `live::harvest_structure_with_catalog` (in-memory native CFG + bounded helper flow analysis, `provider: "sledgehammer.live_flow"`), drops the memory copy immediately, validates the batch structurally, and atomically writes metadata-only `sledgehammer.structure/2` JSON (`c_output: false`, canonical ASLR-independent `PeImage::preferred_image_base()`). Zero code bytes, disassembly, pseudocode, or memory dumps ever leave RAM or touch disk—reinforcing [section 2](#2-hard-rules) and [section 8](#8-protected-builds).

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

Crashwatch (`sledgehammer_seh::crashwatch`) is a small out-of-process supervisor, spawned with `CREATE_NO_WINDOW`, that writes the dump and a report when the game dies. A framework starts a `crashwatch::Session` at Stage 0; the session installs the crate's fault hooks and an unhandled-exception filter, and calls `reassert_filter` from the frame tick when the game installs its own filter later. The report, `crash_report_<unix ms>.zip`, holds `crash.dmp`, `attribution.json`, up to four named snapshots the framework keeps current (for example `load_order.json` and `patched_rvas.json` from `sledgehammer_hook::patch_ledger().to_crashwatch_json()`) and the last 250 log lines. A game may survive a fault and crash later, so the watcher stays until the game exits: up to four different guarded faults get one report each, and a crash that reaches the unhandled-exception filter gets its own. The framework supplies:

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

Hardening primitives in `sledgehammer-hook` govern hook selection, non-`.text` patching, and crash attribution:

- **Declarative `HookMechanism` and ICF guardrails:** `HookMechanism` classifies hooks as `InlinePrologue`, `IntraFuncCallSite { call_rva }`, `RdataVtableSlot { slot }`, or `InstanceShadowVtable { slot }`, exposing `modifies_text()` so callers can enforce zero-`.text`-patch policies. `guarded_create(backend, target, detour, HookGuardPolicy)` checks `icf_shared` before invoking `HookBackend::create` and fails closed with `HookErrorKind::IcfSharedTarget` (without touching target bytes) unless `allow_inline_on_icf` is explicitly set—steering `/OPT:ICF`-folded targets to vtable-slot or call-site hooks.
- **Intra-function `E8 rel32` call-site hook (`sledgehammer_hook::callsite`):** `IntraFuncCallSiteHook` walks instruction boundaries via `sledgehammer_scan::x64::decode_insn` (`find_nth_e8_call`), verifies `expected_callee_va` and ±2 GiB `rel32` reach (`compute_rel32`), patches only the 4-byte `rel32` operand of one `0xE8` call site inside the caller (avoiding shared or `/OPT:ICF`-folded callee prologues), flushes the instruction cache, records `HookMechanism::IntraFuncCallSite` in `patch_ledger()`, and restores the original displacement on `unhook()` and `Drop`. On Windows, `windows_code_protect` tracks per-4 KiB-page `VirtualProtect` active-writer refcounts so concurrent hooks on the same page and `rel32` operands straddling a 4 KiB page boundary never prematurely drop write access or restore the wrong protection (rolling back on failure).
- **Non-`.text` vtable primitives (`sledgehammer_hook::vtable`):** `InstanceShadowVtable` clones a single object's vtable to the heap (up to `MAX_SHADOW_VTABLE_SLOTS = 4096`), replaces one slot, and atomically swaps that instance's vtable pointer (`0` `.text` bytes and `0` `.rdata` bytes modified). `RdataVtableSlotGuard` atomically swaps a single vtable slot (`0` `.text` bytes modified), accepting an optional `SlotProtectFn` callback to toggle read-only `.rdata` page protection around the swap. Both guards restore the original pointer on `restore()` and `Drop`.
- **Lock-free `PatchLedger` (`sledgehammer_hook::ledger`, schema `sledgehammer.patch-ledger/1`):** a process-wide, fixed-capacity (`MAX_LEDGER_ENTRIES = 256`), lock-free, allocation-free, zero-`unsafe` seqlock ring buffer (`patch_ledger()`) updated automatically by `MinHookBackend`, `IntraFuncCallSiteHook`, `InstanceShadowVtable`, and `RdataVtableSlotGuard` across `PatchState::{Created, Enabled, Disabled}`. `set_module_base` computes RVAs from patched virtual addresses, `active_text_patches()` filters enabled `.text`-modifying hooks, and `to_crashwatch_json()` serializes a `sledgehammer.patch-ledger/1` snapshot suitable for `crashwatch::Session::set_snapshot(..., "patched_rvas.json", ...)`.

Resolving IDs to addresses is the framework's job. Sledgehammer only ever receives addresses.

### 5.6 `sledgehammer-io`

**Swapchain.** Hooks on DXGI and D3D12 swapchain creation, `Present`, `Present1`, `ResizeBuffers`, `ResizeBuffers1` and `SetColorSpace1`, with HDR10/scRGB classification and a frame clock. The first `Present` is also where Stage 1 boot runs.

Status: **done** for hosted CI (`sledgehammer-io::swapchain`, tested on WARP in its own tests and inside the dummy host, both when the hooks go in before the swapchain exists and when they arrive late and use a probe swapchain). The [self-test](#9-testing) checks the same hooks in real games. The framework gets `SwapchainEvent`s (created, present, before and after resize, color space) through the multiplexer instead of fable-ext's direct overlay calls, and per-frame callbacks through `frame::frame_hooks`.

**Callback ordering.** Every engine-facing callback goes through a lock-free priority multiplexer (`ArcSwap`, ascending priority), ported unchanged so fable-ext's ordering doesn't change.

**Files.** `CreateFileW` and DirectStorage `IDStorageFactory::OpenFile` hooks, with a per-thread re-entrancy guard so they stay safe under MO2's USVFS. The framework supplies the redirect policy as a callback; Sledgehammer only provides the mechanism. Hot reload polls rather than using `ReadDirectoryChangesW`.

**Not in release 1:** the WndProc router and ImGui overlay (they stay in fable-ext), and Vulkan swapchain hooks (release 2, with backlot). The engine-independent save-boundary callback bus is now implemented in `sledgehammer_io::save`, while finding and hooking the game-specific native save function stays in the framework (see [section 7.4](#74-save-boundary-callbacks)).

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
- **Verified O(1) runtime session (`sledgehammer_rt::RuntimeSession`):** glues `RuntimeTable`, `DomainQuarantine`, `HookGuardPolicy`, and `PatchLedger` into one fail-closed boot handle. `RuntimeSession::from_runtime_table` validates the stripped table and exact executable SHA-256, resolves entries in O(1) via `RuntimeTable::resolve` (zero `.text` sweeps), registers `image_base` on `patch_ledger()`, and enforces atomic domain quarantine (`domain_status`, `resolve_rva`, `resolve_va`, and `hook_policy_for` return `ShStatus::DomainQuarantined` for quarantined domains). `hook_policy_for` maps each target to `(target_va, HookMechanism, HookGuardPolicy)` while hard-blocking inline prologue hooks on `icf_shared` entries, and `publish_patch_ledger_snapshot` publishes `sledgehammer.patch-ledger/1` (`patched_rvas.json`) into `crashwatch::Session` slot `3` (`PATCH_LEDGER_SNAPSHOT_SLOT`).

## 6. Developer tooling

Developer tools help find addresses and understand engines offline. They never ship in a framework download. The rules come first because they shape the design.

- **Live probes are left out at compile time.** `invoke_sandbox`, `inspect_object`, `diff_watch` and the named-pipe server exist only behind a Cargo feature that release builds never enable. A CI check fails if a release DLL contains pipe-server symbols. A pipe that runs arbitrary native calls inside a player's game would rightly be flagged by malware review.
- **SEH is a safety net, not a guarantee.** A probe that faults may leave game state half-changed. Never continue into a save after a caught fault.
- **Recon output stays local.** It goes to `.sledgehammer-local/`, which is gitignored and checked by the content guard.
- **Developer-only synchronized narration (`sledgehammer_recorder::audio`):** `AudioRecorder` captures 16 kHz mono 16-bit PCM WAV narration via WinMM (`winmm.dll`) with `CALLBACK_EVENT` and an auto-reset Win32 event (no user callback runs on WinMM's audio thread), writing an atomic `sledgehammer.audio-sync/1` sidecar recording the exact monotonic `trace_start_ms` when `waveInStart` succeeds. `sledgehammer-recorder` is developer-only (`ships = "developer"`), and `waveInOpen` is explicitly banned from player binaries in `[workspace.metadata.sledgehammer.release-guard]` (`scripts/release-guard.py binaries`).
- **Developer-only AI sessions (`sledgehammer_recorder::{player, capture, shots}`):** only the developer starts one, with `-AiSession` on a recording; the test core then attaches a `SessionLink` to the live link, which answers `play`, `play_status`, `play_stop`, `screenshot` and `end` (without it they are refused). A play is a play script that passed `sledgehammer_trace::script::check_ai_input` (the Windows key, Alt+Tab, Alt+F4, the overlay keys and the developer's Pause key are refused) and runs at most ten minutes. It is sent with `SendInput` only while a window of the game other than its console is in front; a click also needs the pointer over the game, and Pause in the game holds and releases the input. A picture is a `BitBlt` copy of the screen at the game window's client area, taken only while that window is in front, so no other program's window is captured (a notification or overlay drawn over the game is). The recorder scales it and stores it as a baseline JPEG with its own encoder under `frames/` beside the trace, with one line per picture in `visual.jsonl` on the trace clock. Pictures show the game: they stay in the run folder, the content guard refuses a tracked picture, and a picture reaches a model only through the MCP server the developer started. `SendInput` and `BitBlt` are banned from player binaries in `[workspace.metadata.sledgehammer.release-guard]`.
- **Directed AI sessions (`sledgehammer_mcp::directed`):** `sledgehammer-mcp --directions <file>` binds one game's run directions (`sledgehammer_discover::run_directions`) to the server and adds the `session_*` tools. The server refuses directions for another EXE, directions whose engine pack was not passed, and any game in which a pack hazard refuses discovery probes. In the session it sends only actions the directions list, each as one play (a 1.5 s lead with no input, a `script` marker with the action's ID, the steps, the settle time), only from the state the model last confirmed on a picture, never a second one before the first has its verdict, and never past the directions' limits on actions and minutes. With `early` (the action hunt's trials use it) the quiet time since the game last answered counts toward the lead, and the settle time ends once the screen is at rest and either looks like the screen the action leads to or clearly no longer like the one it left; when neither screen is known yet, the whole settle time passes. Which state a picture shows is the model's judgement; the tools record it and count a trial only when it matches the directions and the play completed with no focus wait, no developer hold and no refused click. The journal (`sledgehammer.ai-session/1`, under `.sledgehammer-local/`, per-build and refused in git by the content guard) names actions, times, verdicts and picture files and holds no picture. The action hunt checks the recording right after each trial: one the recorder missed a window around, or in which the game was loading or not in front, stops counting (`missed` in the journal) and is planned again, by the windows' times alone and never by the functions in them. `session_score` passes the counted trials to `sledgehammer_trace::occurrence` as marker-timed labels; its result is a list of leads for `propose_name` and promotes nothing.
- **Only verified results reach a released table** (see [evidence tiers](#63-evidence-tiers)).

### 6.1 Offline discovery

Much of an engine's structure can be learned offline from a snapshot of the running game's memory taken on the developer's own machine, and from the game's data files, before any live probing.

| Stage | Mode | What it produces |
| --- | --- | --- |
| Snapshot and schema mining | One in-process snapshot, then offline | Reflection and serialization registries, native registration tables, script bytecode layouts: named fields and offsets. [`types`](GAME-TYPES.md) finds them in a frozen copy or in the program file, without a given layout |
| De-hashing and cross-indexing | Offline (`dehash`, `cfg`) | Hash values reversed from harvested strings, then matched against immediate operands in code to link data properties to functions and field offsets |
| Names of types | Offline | From the program file, when it has type information: [every type](TYPE-NAMES.md), also those inside the names of templates, and the engine's own list of types with choices and members |
| Classes without type names | Offline | From the program file alone: which functions work on the same class, sizes, parents and members, and [who else reads or writes a member](CLASSES.md) |
| Emulation | Offline (`emu`) | Behaviour of functions run in isolation, or in a [frozen copy of the running game](FROZEN.md) with its real objects |
| World map | A few copies some seconds apart, then offline | [Kinds of things, what their values do, who belongs to whom and which functions change it](LIVING-WORLD.md), without names or play, and the same found again after a patch |
| Live probes | Live, developer build only | Facts that only exist at run time: singleton roots, thread affinity, frame ordering |

The emulator is `sledgehammer-emu`, our own interpreter on the `iced-x86` decoder. `unicorn-engine` is GPL-2.0 and could only be used in a tool that no framework links.

### 6.2 `sledgehammer-mcp`

An out-of-process Model Context Protocol server on stdio that exposes offline project evidence and, in developer sessions, live recorder queries over the ACL-restricted named pipe (`\\.\pipe\sledgehammer-live`, configurable via `--live-pipe`). The server runs in four modes:

| Mode / flag | Runs | Tools |
| --- | --- | --- |
| Default (`<game.exe>`) | Offline | `overview`, `next_unnamed`, `function_context`, `search_strings`, `search_names`, `propose_name`, [`list_pieces`, `piece_context`, `propose_names`](PIECES.md), `check_play_script` |
| With `--project <dir>` | Offline | `investigate`, `evidence`, `structure`, `inspect_struct`, `function_evidence`, `slice_dataflow`, `audit_consistency` |
| With `--trace` / `--recordings` | Offline | `trace_leads`, `trace_episodes`, `trace_contrast`, `trace_around`, `trace_events`, `trace_occurrences`, `trace_timeline` |
| Live recorder link (`--live-pipe`) | Live, dev-only | `live_status`, `live_scan`, `live_candidates`, `live_write`, `live_watch`, `live_registries`, `live_pack_run`, `live_hits`, `live_promote_watchpoint` (with `--project`), `live_screenshot`, `live_trace`, `live_end`, plus `live_play` and `live_play_status` (with `--free-play`) |
| Directed AI session (`--directions`) | Live, dev-only | `session_brief`, `session_look`, `session_confirm`, `session_next`, `session_act`, `session_score`, `session_end` |
| [Game folder](AI-ASSISTANTS.md#start-with-a-game-folder) (`--game-dir <dir>`) | Offline, redacted | 15 tools including `game_start`, `game_focus`, `game_module` and `game_inventory`. Use the advertised subset for EXE investigation and review requests. |
| Goal-driven (`--goals-project <dir>`) | Offline (+ optional `--live` / `--free-play`) | `goals_list`, `goal_brief`, `anchor_search`, `function_inspect`, `struct_slice`, `decompile_target`, `propose_candidate`, `verify_candidates`, `judge_goal`, `record_replication`, `run_replication`, `request_approval`, `check_approvals`, `trace_readiness`, `trace_rank`, `trace_freeze`, `trace_confirm`, `plan_live_check`, `export_preview` |
| Autopilot run (`--goals-project <dir> --autopilot <run-dir>`) | Offline; live only when the run's fence allows it | The goal-driven tools, each call journaled and fenced, plus `autopilot_status`, `hold_goal` and `approve_goal` (the model's approvals under the run's policy) |
| Assistant (`--assistant-project <dir>`) | Offline, read-only | `explain_evidence`, `next_experiment` |
| Research (`--research-only --project <dir>`) | Offline, read-only | `investigate`, `evidence`, `structure`, `inspect_struct`, `function_evidence`, `slice_dataflow`, `audit_consistency`, `plan_test`, `diff_traces`, `compare_recordings`, `triage_conflicts`, `inspect_struct_diff`, `inspect_object_graph` |

### 6.3 Evidence tiers

Every name in the name book (`sledgehammer_index::naming`) carries a grade. Better evidence always wins, and the list runs from weakest to strongest:

1. `AiProposed`: a model's suggestion. Never enough to bind a name.
2. `LiveTraced`: a legacy attribution from recorded activity. Never enough either.
3. `RttiSlot`: a slot in a class's vtable. The class is certain, the purpose is not.
4. `SelfNamed`: the function's own logs or assertions [say the name](SELF-NAMES.md).
5. `RegistryHash`: the engine's own registry pairs the function with a hashed name.
6. `RegistryName`: the engine's own registry pairs the function with this name.
7. `ArchiveMatched`: the name matches a public archive of the same engine or library.
8. `MutationVerified`: changing its inputs or outputs in the game had the predicted effect.

A grade says where a name comes from. It does not approve an ID for a framework: that takes a separate review. The planned database must keep observed activity, semantic verification and approval of the usage contract apart in the same way.

## 7. Later runtime work

Status values and the save callbacks below are built. The rest is **planned**: it is designed, waits for its gate in [section 3](#3-release-plan) and may change before then.

### 7.1 Status values

`ShStatus` is in `sledgehammer-abi`. Values are only ever added, never renumbered.

| Value | Meaning |
| --- | --- |
| `Ok = 0` | Success |
| `NotFound = 1` | Module, symbol or file not found |
| `GuardProtectedRange = 2` | Target is in a range the hook engine won't patch |
| `PrologueTooShort = 3` | Function too short for a detour |
| `SehFaultCaught = 4` | A structured exception was caught; state may be inconsistent |
| `SinglePlayerGateTripped = 5` | The safety gate refused to arm |
| `InvalidArgument = 6` | Invalid argument |
| `DomainQuarantined = 7` | A capability domain was quarantined because one or more anchors in that domain failed or were held |

### 7.2 `iced-x86` hook backend

Status: **planned**.

A pure-Rust backend for the same `HookBackend` trait, built from backlot's `backlot-native/src/detour.rs` (prologue analysis and RIP-relative relocation with `iced-x86` 1.21). It replaces MinHook only after Fable's first patch, and only once in-game reports pass. What it adds over MinHook:

- **Mid-function register-context hooks.** A generated thunk saves `rflags`, the general-purpose registers and `xmm0` to `xmm15` into a `#[repr(C)]` `HookContext`, calls the callback, writes back registers the callback changed, runs the relocated instructions and resumes. This reaches code that the compiler inlined deep inside a large function.
- **Chaining.** Before patching, inspect the target for existing `E9` or `FF 25` detours and chain behind them instead of failing or corrupting them.
- **VTable shadowing.** Swap a vtable slot in a copy of the table, changing no code bytes (per-instance `InstanceShadowVtable` and `.rdata` `RdataVtableSlotGuard` primitives are already implemented in `sledgehammer-hook::vtable`; see [section 5.5](#55-sledgehammer-hook)).
- **No C dependency.**

Detours prefer a 5-byte `E9 rel32` jump to a relay allocated within ±2 GiB, falling back to a 14-byte `FF 25` absolute jump only when the prologue is long enough and no nearby memory is free.

### 7.3 Host ABI and hot reload

Status: **planned**.

If a framework chooses to be hosted rather than to link, `sledgehammer_rt.dll` would load the framework's core DLL and hand it a `SledgehammerHostV1` table: resolve symbol and field offset, bind and unbind detours and mid-function hooks, run a callback under SEH, and get the engine allocator. The core DLL would export a fixed lifecycle (`sh_guest_abi_version`, `sh_guest_init`, `sh_guest_on_tick`, `sh_guest_prepare_hot_unload`, `sh_guest_shutdown`), and generational forwarding slots would let it be reloaded without restarting the game.

This is **internal to frameworks** and versioned by `SLEDGEHAMMER_ABI_VERSION`, separately from any framework's mod ABI. For fable-ext, hosting would change the boot chain, install layout, install doctor, MO2 and Vortex detection and docs, so the decision has to be made before fablex ABI 1.0. Native core reload is a developer convenience only. fable-ext today hot-reloads Lua and config only, behind a developer flag.

### 7.4 Save-boundary callbacks

Status: **done** for the engine-independent callback bus (`sledgehammer_io::save`).

Mods that put their own IDs or components into live engine structures can corrupt a vanilla save if the mod is later removed. `sledgehammer_io::save` provides `on_before_native_save` and `on_after_native_save` callbacks backed by lock-free `HookMultiplexer` chains (`ArcSwap`, ascending `(priority, seq)` order), so a framework can move mod-owned state into its own co-save just before the game serializes and restore it just after. Every callback runs inside `std::panic::catch_unwind` for panic isolation, `enter_native_save` suppresses nested or re-entrant boundaries on the same thread via thread-local state, and the returned `SaveBoundaryGuard` fails safe on drop by dispatching after-save callbacks with `succeeded = false`. Finding and hooking the game-specific native save function remains framework work.

### 7.5 `sledgehammer-mem`

Status: **planned**.

An allocator and thread-local-storage bridge, so that objects inserted into engine-owned containers are allocated and freed by the engine's own allocator. Finding that allocator is per-engine work for the developer tools, so this comes with release 3. Only the allocator and TLS bridge ship to players; the memory classifier used by `inspect_object` is developer-only.

### 7.6 `.shdb` address and field-offset database

Status: **planned**. Today [`.shrt` runtime tables](#51b-discovery-sledgehammer-scan-and-sledgehammer-discover) carry one build's addresses.

A compact binary database that maps stable names to addresses and struct field offsets, with several independent ways to find each entry so that it survives game patches:

- `SymbolId(u64)` for functions, globals and vtables, keyed by a hash of a stable name. Each entry carries an exact RVA for a known build hash, a normalized instruction pattern, data and string cross-references, and an RTTI vtable slot with call-graph fingerprint.
- `FieldId(u64)` for struct field offsets, read from the displacement of a matched instruction.

**`.shdb` does not replace a framework's address library.** fable-ext's `fablex-ids.json` is the contract its mods build on, and it already carries IDs, RVAs, short signatures and field-offset IDs. `.shdb` may later sit behind such a table as a backend, read through the same `AnchorTable` model `sledgehammer-scan` resolves today.

## 8. Protected builds

Many commercial games ship with code-integrity checks, virtualized code sections, packed executables and encrypted archives. Sledgehammer aims to **work alongside these protections**, never to get around them. It never removes, disables, patches or bypasses DRM, anti-tamper or anti-cheat, never modifies files on disk, and only runs in a legally owned game after the game has started normally.

What compatibility means in practice:

- **Prefer hooks that change no code bytes.** Where a game checks its own code for changes, frameworks should prefer `HookMechanism::InstanceShadowVtable` (`InstanceShadowVtable`), `HookMechanism::RdataVtableSlot` (`RdataVtableSlotGuard`), registration-table entries and data-pointer hooks (`modifies_text() == false`), audit active `.text` patches through `PatchLedger::active_text_patches()`, and place code detours only where they don't conflict with the game's checks. If a target is in a range the hook engine won't patch, it returns `GuardProtectedRange` and the framework chooses another target.
- **Leave protected code alone.** Virtualized or packed sections are treated as opaque. Tools never disassemble, trace into or alter them, and work only with the game's ordinary code that those sections call.
- **Read data the way the game does.** Frameworks redirect or add files through the file hooks in [section 5.6](#56-sledgehammer-io), using the game's own loading path. Nothing distributed decrypts archives or writes game data to disk. Developer recon that looks at data the game has already loaded stays on the developer's own machine under `.sledgehammer-local/`, and the clean-room rules forbid sharing any of it.
- **Metadata-only live structural harvesting.** On disk-scrambled builds, `Harvester::start_with_structure` / `live::harvest_structure` runs native CFG and bounded flow analysis directly over a transient private RAM copy of the loaded module, drops the copy before writing, and emits only canonical `preferred_image_base`-anchored `sledgehammer.structure/2` structural metadata (`c_output: false`)—never writing code bytes, disassembly, pseudocode, or memory dumps to disk (reinforcing [section 2](#2-hard-rules)).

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
- **Standalone self-test** (status: **done** for release 1): `tests/selftest-core` builds `sledgehammer_core.dll`, which the default proxy layout loads and which boots through `sledgehammer-rt`'s staged boot with a test framework. `scripts/selftest/selftest.ps1` installs the proxy and the core next to a game, writes a per-launch plan, and runs four scenarios: `full` (gate, build identity, crashwatch, swapchain and file hooks, a file redirect, guarded calls, `Present` frames), `late-boot` (the same from the proxy's fallback thread), `crash` (a deliberate fault in a guarded call; the crash report must attribute it) and `gate-refusal` (a module that is always loaded is named as anti-cheat; the gate must refuse and nothing may be hooked). Profiles exist for Cyberpunk 2077, RDR2 and FH6 (which refuses to run without its firewall rule), and the CI job "Self-test harness" runs every scenario in `dummy-dx12-host`, plus `primitives`, and uploads the bundle the maintainer runs on real games. The `primitives` scenario proves the hook primitives in a running process on fixtures the dummy host exports as `sh_dummy_primitives`: a `RuntimeSession` over the loaded EXE (a MinHook detour on one function leaves its domain usable, a hook placed through the session works), a call-site hook put in and taken out 10,000 times while another thread calls through it (and the refusal of a call whose operand crosses a cache line), a per-object vtable copy that keeps `typeid` and `dynamic_cast` and refuses to restore over a new object, and two `.rdata` slot guards driven from two threads. In the dummy host the `crash` scenario also puts in one patch of each mechanism before its fault, and the harness checks the report's `patched_rvas.json`. In a game these checks are skipped.
- **Offline-only runs** for any game whose anti-cheat the gate can't yet detect: the self-test profile refuses to run unless an outbound firewall rule blocks the game, and the proxy is removed before the game goes online again.
- **What other games can't test:** Fable ID resolution, Fable engine-function hooks and Fable's own protection. Fable Early Access is the first real test for those, which is why fable-ext keeps its fallback path through launch week.

## 10. Integration into fable-ext

fable-ext takes Sledgehammer in through its own interfaces, so mods never notice the switch. This work happens in the fable-ext repository. The switch exists and its default is `sledgehammer`; the old path stays until after launch.

1. Pin Sledgehammer as a git dependency at an exact revision. Keep `cargo-deny`, license notices and the third-party list green.
2. Add a config switch (`[core] runtime = "fablex" | "sledgehammer"`) that selects the backend. The switch is exclusive at startup.
3. Implement fable-ext's hook and crash traits on `sledgehammer-hook`, `-seh` and `-io`. Map status values and gate reasons to FX codes. Keep the fablex ABI, FX codes and multiplexer ordering unchanged.
4. Boot through `sledgehammer-proxy` and `-rt` **linked** into `fablex_core.dll`, keeping today's install layout.
5. Run the self-test and overlay check on both paths in every test game, recorded in the In-game test gate.
6. Make Sledgehammer the default (done). Keep the old path compiled in through launch week, and remove it after the first patch.
7. Remove MinHook from fable-ext's own code and its vendored C list only once the old path is gone.

**backlot** adopts Sledgehammer after Fable's launch: its proxy, scanner, fixed detour slots and detour code would give way to Sledgehammer's, while its bridge, stage, cast, runtime, plugin ABI, Lua and SDK layers and Blender pipeline stay its own.

## 11. Open decisions

| Decision | Recommendation | Needed by |
| --- | --- | --- |
| Link or host | Linked for Fable's launch; revisit hosting | Before fablex ABI 1.0 |
| How fable-ext credits Sledgehammer | One neutral line in its credits and third-party notices | Before the gate |

Decided: the emulator is our own interpreter, `sledgehammer-emu`; `MIT OR Apache-2.0` for all crates; the repository is public; the pinned revision freezes Jan 8, 2027.
