# Address libraries and Sledgehammer Desktop

The goal is to follow one gameplay question from an observation to a reviewed, versioned ID and demonstrate that two independent clients can continue using it after a patch.

## Ownership

Sledgehammer owns the generic locator types, evidence model, comparison tools, package format and validation. Each framework owns its game vocabulary, supported builds, experiments, policies, SDK and interpretation of a result. Each library owns its public keys and numeric IDs. The same number can mean different things in two libraries. A framework supplies only its own table to the resolver. Never add a game-wide list of names to the shared runtime.

Keep games, original strings, recordings, private notes and intermediate analysis local. Use generated fixtures for CI. Only approved public metadata and stripped values belong in a release. A player needs neither Desktop nor an AI client. A location alone grants no authority to call a function.

### What grows with a new game?

An [anchor](../crates/sledgehammer-scan/src/anchor.rs) describes one target. A framework gives the resolver a table of its own anchors and build records. In the generated example Fable-EXT requests three keys. Each has a kind and one or more ways to find it. The writer remains one of those three definitions even when the current build withholds it. Another title can add a thousand keys without adding any to this table.

The public library number, the framework key and the location in a particular build have different lifetimes. For example, `demo.health` number 75 maps to the Fable-EXT key `health.value` and moves from offset 32 to 40. A different library can reuse number 75. Check library identity and the measured build before interpreting any number. A bare anchor table cannot authenticate its origin.

New shared locator algorithms can add code to a framework that includes them. Keep title-specific rules in framework data and isolate optional dependencies behind features. Use the release checks to keep developer tools out of player builds.

## Delivery checklist

Checked items refer to local development and generated fixtures. They do not imply validation against a commercial game or a published release.

- [x] [Cross-build experiment](BENCHMARK.md) freezes predictions before separate test trials, scores four actions against independent answers and routes disputed identities to a review queue.
- [x] [Reviewed release](ADDRESS-PACKAGES.md) verifies approvals, build, lineage, kind, owner and contract, emits a deterministic manifest and stripped table, and supports a separately trusted publisher key and rollback policy.
- [x] [Consumers](FRAMEWORK-PILOT.md) exercise Fable-EXT and an independent numeric client over four releases on three builds. Checks cover address reuse, a moved field, same-location contract changes, stale reviews, unrelated database histories, required versus optional dependencies and reopening a hold on an unchanged build.
- [x] [Investigation and patch review](OFFLINE-INDEX.md) connects searchable feature impact to review evidence, supporting and contrary observations, missing inputs and proposed experiments. A compatibility report grants no release approval.
- [x] [Guided setup](DESKTOP.md#open-from-home) routes saved projects, game files and framework metadata. The optional RAGE-EXT checker verifies offline Story Mode inputs and simulates a ledger replay. Fable setup remains provisional. Live validation remains separate.
- [x] [Framework manifests](FRAMEWORKS.md) let each framework supply its own titles, modes, executable names and metadata through `sledgehammer.toml`. Desktop handles multiple profiles, verifies saved identities and keeps checker installation separate from opening a checkout. A fictional starter exercises the same path as Fable-EXT and RAGE-EXT.
- [x] [Desktop](DESKTOP.md) opens private projects and synthetic examples, provides author and maintainer views for the examples, and runs the shared offline workflow in the background. A canceled refresh preserves the previous report. A changed disk revision can make the earlier evidence stale.
- [x] [Project views](DESKTOP.md#inspect-a-project) separate recorded activity, imported evidence and name lookup. Browse full-queue filters and rankings, inspect the next check for a row, and return from a linked lookup without losing the selected page.
- [x] [Optional assistants](AI-ASSISTANTS.md) expose pinned, read-only MCP tools for Codex, Claude Code and Antigravity. The handshake lists the version, schema and allowed operations. The tools cite evidence, identify shared sources and suggest tests. An [opt-in activity view](AI-ASSISTANTS-REFERENCE.md#desktop-activity) shows recent local tool calls for the selected project and report. A local check exercises the helper without a provider.
- [x] [Acceptance and distribution](WORKBENCH.md) exercises the public workbench and optional framework checks, verifies the player dependency boundary and reproducible package output, and builds a portable Windows desktop zip with an optional generated example. The guide covers verification and rollback. The [pilot scorer](FRAMEWORK-PILOT.md#score-an-independent-answer-file) reports aggregate results without exporting private answers.

## Next field validation

- [ ] Complete the [real Fable-EXT pilot](FRAMEWORK-PILOT.md) on two permitted builds. Confirm the requested actions and their outcomes first. The current directions hold eight actions and ten wishes, none with a verified action sequence yet. A successful synthetic rehearsal cannot fill the real measurements.

## Success criteria

For every supported build report wrong public bindings, required IDs available out of those requested, held and unscored counts, time spent reviewing each restored capability and time to a usable package. Fail the fixture on a wrong public binding or an automatic promotion from ambiguous evidence. Treat unmeasured results as unknown.

The first framework is Fable-EXT. Use the workspace's existing project ledger, offline report, calibration, review and domain quarantine. Keep analysis local and independent of the choice of model or client.

## Phase 2 milestones (Autopilot v2 -> end-to-end gameplay & multi-engine)

All 10 PRs of the initial Autopilot & Goal-Driven Desktop blueprint landed on `main` (through `#139`, verified offline on Cyberpunk 2077 with `0` wrong public bindings and wired to `fallenclocks/fable-ext` via `package-sync-v1`). The next five milestones execute in this order:

- [x] **M1 — Split `sledgehammer-discover` into focused crates:** Separate indexing (`sledgehammer-index`), build diff/repair (`sledgehammer-diff`), and goal catalog/sync (`sledgehammer-goals`) behind a thin `sledgehammer-discover` CLI/facade to cut incremental compile times while preserving downstream library compatibility.
- [x] **M2 — 1-Prompt Offline Autopilot:** Ship a bundled progressive-disclosure Agent Skill (`skills/sledgehammer/SKILL.md` + `reference.md` + `examples.md`) with `sledgehammer-discover skill install`, expose shared `package-sync-v1` preview/apply CLI subcommands, add a Goal dependency DAG (`depends_on`) and mandatory non-trivial `--counterevidence` on proposals, and add cached on-demand `goals decompile` (`structure/2`) evidence receipts.
- [x] **M3 — Dump-First Hybrid Offline Mode:** Feed `sledgehammer-recorder`'s single-boot `harvest_image` directly into `sledgehammer-discover run --harvest` and Desktop Step 1 (strictly gated by engine-pack hazards) so packed binaries, live vtables, and runtime-populated registries index cleanly, and add a second real-game benchmark in [BENCHMARK.md](BENCHMARK.md).
- [x] **M4 — Guided Live Watchpoints, Action Traces & File-Backed HITL:** Wrap `memscan`, hardware watchpoints (`FieldInsn` promotion + automatic sibling struct slicing), and differential action traces into `goals watch` / `goals trace`; add a file-backed approval queue (`approvals/requests.jsonl` <-> `decisions.jsonl` + `replications.jsonl`) with a deterministic 4-stage self-replication judge watched live by Desktop's two-tier Step 3 Approval Inbox (`Needs Your Decision` vs. 1-click `Clear & Ready` batch); and support first-class Day-1 `field_offset` sync via verified `dev/field-specs.json` sidecars in `package-sync-v1`.
- [x] **M5 — Multi-Engine Packs & Two-Build Patch Gate:** Add clean-room engine packs for Unreal Engine 4/5 (`FNamePool` / `GUObjectArray` / `GWorld`) and Unity IL2CPP (`global-metadata.dat` / `GameAssembly.dll`), finalize ForzaTech Day-1 rehearsal fixtures for Fable-EXT, and record a real two-build `Build N -> Build N+1` patch migration benchmark in [BENCHMARK.md](BENCHMARK.md).
- [x] **M6 — Lightweight `-WatchOnly` Live Watchpoints & Real-Game Field Trial:** Add crash-free `-WatchOnly` live-link mode (opening `\\.\pipe\sledgehammer-live` without the 1 kHz stack sampler, kernel-checked `WriteProcessMemory`, TEB stack-bounds checks in VEH unwinding, `PAGE_WRITECOMBINE`/`PAGE_NOCACHE` exclusion + fast integer `memscan`, and persistent recorded hits across `goals watch stop`), verified end-to-end on Cyberpunk 2077 from live memory scan and hardware watchpoint capture through `FieldInsn` promotion, 4-stage judge, Approval Inbox, and verified package export in [BENCHMARK.md](BENCHMARK.md).

### Local multi-engine rehearsal targets (developer-only, counts-only benchmarks)

All binaries, dumps, strings, and project indexes stay strictly local under `.sledgehammer-local/` (CI runs only on generated clean-room fixtures):

- **REDengine 4 (native x64, RTTI-rich):** Cyberpunk 2077 — baseline offline & answer-key zero-wrong gate.
- **Unreal Engine 5 (single-player, reflection-heavy):** Satisfactory / The Elder Scrolls IV: Oblivion Remastered — `FNamePool` / `GUObjectArray` / `GWorld` pack and RPG watchpoint validation.
- **Unity (Mono / IL2CPP):** Probably Stolen - Cyberpunk Shopkeeper Sim (Unity Mono with `.bind` SteamStub wrapper — real-world opaque-EXE `identify` check and fast watchpoint iteration) plus clean-room IL2CPP (`GameAssembly.dll` + `global-metadata.dat`) pack fixtures.
- **ForzaTech (primary framework target):** Fable (`fallenclocks/fable-ext`) — end-to-end `package-sync-v1` release-day readiness.


