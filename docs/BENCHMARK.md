# Controlled behavior benchmark

*For people who test Sledgehammer itself.* This page holds the tests with known answers, and the measurements that the other guides quote.

Can an investigator identify which function changes a balance using only
observed state transitions and function activity? This local test asks four
questions on each of two builds of a small [Rust ledger](../scripts/benchmark/ledger.rs).
It requires Python 3.10+ and stable Rust on Windows x64 or Linux x64. The
driver uses the standard library and invokes `rustc` directly. It does not
contact a service, run a model or open a game.

## Prepare an isolated run

Use a fresh directory under the ignored local tree. Run from the repo root.

```powershell
$run = ".sledgehammer-local/ledger-$([guid]::NewGuid())"
$bench = "scripts/benchmark/behavior.py"
python $bench prepare $run
if ($LASTEXITCODE) { throw "Benchmark setup failed" }
```

Give the investigator **only** the two files in `$run/blind/`. Keep the
checkout, command history, binaries, recordings, other results and the
private directory inaccessible. A separate account or isolated client is
appropriate. Directory separation alone cannot enforce blinding. Archive
the model identifier, settings, prompt, unchanged evidence and first response
before revealing any score. Repeated feedback on eight answers would make
the key easy to reconstruct.

* `evidence.json` describes the task, operation vocabulary and train trials.
  Each trial shows the amount, balances before and after, and unordered
  functions observed in the two windows. Function tokens are random per run
  and build. The action label and held-out trials are omitted.
* `predictions.json` is a response template. Retain its evidence digest and
  all eight question keys. Replace each null with one function token from the
  corresponding build or leave it null to abstain. Save the completed JSON
  (up to 16 KiB) as `$run/response.json` outside the blind folder.

```powershell
python $bench score $run "$run/response.json"
```

The scorer checks response shape, duplicate keys, build membership and
SHA-256 digests for the evidence, compiled applications, recordings, trials,
plans and token maps. Treat the local oracle as trusted. Digests can catch
stale or mixed runs but cannot authenticate the evaluator. A wrong choice
counts as wrong even if the selected function appears in every trial.

| Metric | Calculation |
| --- | --- |
| Coverage | Answered / total |
| Accuracy | Correct / total, including abstentions in the denominator |
| Precision | Correct / answered, null when all answers are null |
| Blind baseline | Always choose the first sorted token in each build, ignoring trials |

Report the prediction digest, evidence digest, wrong answers, abstentions
and coverage alongside accuracy. The baseline varies with token assignment.
It can get at most two right. The sample is small, and results on the two
versions of the same app are correlated.

## Run the discovery pipeline as a positive control

```powershell
cargo build --locked -p sledgehammer-discover
if ($LASTEXITCODE) { throw "Discovery build failed" }
$env:SLEDGEHAMMER_BENCH_TOOL = "target/debug/sledgehammer-discover.exe"
python $bench pipeline $run --tool $env:SLEDGEHAMMER_BENCH_TOOL
python -m unittest discover -s scripts/tests -p test_behavior_benchmark.py -v
```

The pipeline gives `differential` independently labelled training recordings.
For each operation it selects the top candidate and the most frequently
observed other function after a trigger. It calls `freeze` on the training
folder alone and saves all choices before appending test labels and digests.
Then `compare` checks each fixed pair on both sessions. Inspect
`v1.deposit.predict.json`, `v1.deposit.compare.json` and their counterparts
in the run directory. The choices in `pipeline.json` use the same scoring
contract as an external response. The expected result is eight correct
choices and eight supported comparisons. The CLI receives explicit action
labels, so its score is a pipeline check and cannot estimate model accuracy.
Without the executable environment variable the Python suite skips the CLI
integration test. A separate test solves the blind task using state deltas.

## Inspect a synthetic patch on Windows

The same pipeline runs `address-db` on the first PE and `match-builds`
against the second. Inspect `old-db.json`, `new-db.json` and `matches.json`
in the run directory. Use a newly prepared directory each time. The pipeline
refuses to overwrite prior outputs. Linux skips the PE migration.

`review-queue.json` joins each frozen pair to the old ID, matcher reason,
migrated binding (null for a hold), proposed active record and review decision.
Each build includes the experiment commitment, test recording digest,
candidate and rival positive hits, trial totals, control counts as
`[hits, trials]`, scores, margin and verdict. Both builds must support the
pair and the migrated record must agree with the proposal to retain an ID.
A different proposal stays separate from the quarantined ID. No row grants
approval and the benchmark never rewrites the migrated database.

After writing the queue the scorer checks the private answer key and token
maps. Keep the key and its digest protected together. The digest detects
accidental edits and cannot authenticate a replacement of both files.
The `cross_build` summary includes the queue digest and three counts by
outcome (correct, wrong, held or unscored) across the four actions.

* `before` scores the static matcher against the independently known pair.
* `after` scores proposals supported on both test recordings.
* `bindings` scores retained IDs only and preserves every hold. A wrong
  retained pair, unverifiable key or false release fails the run.

For example, one compiler produced two static matches and held reserve and
release. All four proposals scored correctly and only two IDs were retained.
The exact IDs, addresses and static match counts depend on the compiler.

## What the application measures

Each build runs separate training and test processes with different fixed
random seeds. Each session has six sets of matched starting states and
amounts. Each set includes a deposit, withdrawal, reservation, release and
preview, shuffled across the session. A preview is a matched negative. Each
other transaction forms its own confounder cohort. Both builds refresh
the display and journal transactions. Version two changes the ledger layout
and adds an audit step. Each instrumented function records its own
image-relative entry address. The driver checks final balances and the
displayed total against independent arithmetic. The app's separate oracle
mode identifies the source-defined handlers. Setup checks their activity
on both splits before creating `private/oracle.json`.

For each trial the driver writes two synthetic 100 ms windows in a version
2 trace. Each instrumented entry contributes one synthetic leaf and stack
hit. These are logical windows and exact observations of selected entries.
They cannot measure elapsed time, stack structure, sampling loss or the
accuracy of an external recorder. The test recording exists at setup time
and stays out of candidate selection. The harness cannot demonstrate a
prospective real-world experiment, establish that an unknown function caused
a state change, or authorize a binding.

## Two-build struct-discovery benchmark

`scripts/benchmark/struct_benchmark.py` drives a leak-free two-build struct-layout benchmark built from `scripts/benchmark/struct_fixture.rs` and `scripts/benchmark/struct_oracle.rs`, tested by `scripts/tests/test_struct_benchmark.py`. The private ground-truth oracle (`struct_oracle.rs`) is compiled separately from the analyzed target binaries (`struct_fixture.rs`), and setup verifies zero leaked forbidden tokens across both ASCII and UTF-16LE bytes in the analyzed executables.

The two builds (`v1` and `v2`) exercise clean accesses, same-offset and equal-width decoys, 16-byte SIMD (`vec16` / `[f32; 4]`), nested pointer dereferences, helper-calling functions that trigger native `Issue::Unfollowed`, and a `0x74 -> 0x90` `disp8 -> disp32` offset crossing on `Actor::mana`. The scorer evaluates both the native baseline and `sledgehammer.structure/2` batches against the separate private oracle.

## Two-build C++ RTTI and reflection benchmark

### Repeat the static analysis with and without names

On Windows with Python 3.11+ and MSVC x64, run from the repository root.

```powershell
cargo build --release --locked -p sledgehammer-discover --bin sledgehammer-discover
python scripts/benchmark/replay_fixture.py --seed 270
python scripts/benchmark/replay_fixture.py --seed 85 --variant thunked
python scripts/benchmark/replay_fixture.py --seed 1101 --variant scrambled-rtti
```

The script generates two versions of a program for each of six compiler and type-name conditions.
It never starts either version. It runs the matcher and reflection reader twice on the same files,
then scores the raw reports with different Python hash seeds. Each run gets a fresh directory under
`.sledgehammer-local`. The linker maps and generated answers go only to the scorer. Compiler
timestamps can change the executable digests on a later build. Compare the two runs on each frozen
pair. To compare another trusted discovery executable on those same files, pass `--compare-tool PATH`.
For a shorter check, pass `--variant plain --variant scrambled-rtti --variant no-rtti`.

Keep the private run folder to check a later version of the matcher against the exact same inputs.
`python scripts/benchmark/replay_fixture.py --reuse <path-to-score.json>` needs no compiler. It copies
the two binaries, their two maps and the generated reference into a fresh private folder, checks all
five digests, then reruns both passes. The receipt supplies the seed, module count and available
variants. Choose a subset with `--variant`. Use a trusted local receipt and discovery tool. A digest
detects an input changed since scoring, but cannot authenticate a rewritten receipt.

Open the printed `score.json` and compare `functions`, `exact`, `wrong_by_reason` and `reflection`.
Each listed address with a generated function counts once. The coverage table in
`first/matches-scored.json` also counts symbols at addresses the matcher missed. Folded symbols can
share an address, so any disputed kind, edit or frame attribute is labeled `mixed`. Generated
identities stay fixed across builds. A removed function paired with a similarly named addition is
wrong. The command fails on changed reports, inconsistent inputs or incorrect exact matches.
Non-exact mistakes and reflection decoys remain visible even on a successful run. Repeating the same
mistake gives no additional evidence for an address.

The second command exercises the dispatcher regression in the Windows match job. A shared caller
and identical normalized bodies once made a pair look exact even when their helpers disagreed.
Each pass now builds independent address databases for both inputs. It migrates the first database
with both images and again with the old database alone. The first path must reproduce the standalone
match report after removing the added old IDs. Both paths must preserve every carried ID, quarantine
every withheld ID at zero, and reproduce the second build's active records, including vtables.
The scorer checks the database-only matches against the same private reference and fails the run on
any wrong exact answer in either mode. Look at `migration.with_image` and `migration.db_only` in
`score.json` for the number of IDs carried, held and newly allocated. An empty exact count means
the matcher abstained on every generated function in that category.

The third command catches an ordering problem. The behaviour pass caps its list of candidates.
At the cutoff, two helpers can have equal preliminary weights. Ranking those ties by address in
both modes keeps the same runner-up and confidence margin. Fresh IDs still follow the indexer's
allocation order. The Windows job runs both regression commands.

An ID carried by a non-exact pass can still be wrong. The generated databases are private test
artifacts. They grant no release authority.

### Other static benchmarks

`scripts/benchmark/rtti_benchmark.py` drives a two-build MSVC C++ RTTI and reflection benchmark built from `scripts/benchmark/rtti_fixture.cpp` and `scripts/benchmark/rtti_oracle.cpp`, tested by `scripts/tests/test_rtti_benchmark.py`. Both builds compile with MSVC `/O2 /GR` to emit real RTTI for an `Entity` -> `Player`/`Horse` hierarchy and a `World` singleton alongside clean-room `reflection.jsonl` metadata, while keeping `rtti_oracle.cpp` compiled separately with zero leaked layout tokens in the analyzed binaries.

**Function oracle (N8 stage A).** `prepare` also asks the linker for a map file per build (`private/<v>/rtti_fixture.map`), and `prepare --ltcg` builds the pair the way games ship (`/GL /LTCG /OPT:ICF`). `scripts/benchmark/score_map.py REPORT OLD.map NEW.map` scores a `match-builds` report against them: per match reason it counts correct, wrong, missed, rightly unmatched and unscored functions. Names that share an address in a map are the functions the linker folded, so a match onto any of them counts as correct. It exits 1 when an `exact_*` match is wrong, and with no wrong matches it states the 95% bound (about 3 divided by the scored count) instead of a rate of zero. The CI job "Match oracle (Windows, MSVC)" runs both variants on every pull request. The map files are oracle material: they stay in `private/`, and no tool under test reads them. Tested by `scripts/tests/test_score_map.py` with hand-written maps.

**Generated fixture (N8 stage B).** `scripts/benchmark/generated_fixture.py generate ROOT` writes the C++ for two builds from one seeded description (default 40 modules, about 2,400 functions and 200 tables), and `prepare ROOT [--ltcg]` also builds both with MSVC and map files. The fixture holds families of small functions that differ only in a field offset or a constant, classes with virtual methods and multiple inheritance, template instantiations with identical bodies, commands registered by static initializers, reflection tables (name, offset, size) and decoy tables of the same shape that hold status codes, option indexes and buffer sizes. From build 1 to build 2 it changes, removes, adds and reorders functions and inserts fields so that offsets shift. Each family comes as leaf functions and as functions that call a helper: MSVC gives a leaf function no `.pdata` entry, so the difference shows what a `.pdata`-based tool cannot see. Since E15, `address_db` and `match-builds` also index a function with no `.pdata` entry when a call, an RTTI vtable slot, a registry entry, a 64-bit pointer stored in data, a `lea` of its address, or a jump into it (from a function with unwind data, or from a leaf already found) points at it and its own control flow ends in a `ret` or a jump out, with no call and nothing the decoder cannot follow; such a function is flagged `leaf` in both reports, and the coverage score's `*/leaf` rows count how many of them are listed. The generator writes the truth to `private/oracle.json` (every function's kind, edit and leaf flag, every table, both builds' struct layouts), and every scored function carries a token `fx` + five digits that the binary never contains (checked after each build). `scripts/benchmark/score_fixture.py match ROOT REPORT` scores `match-builds` per reason, per kind and edit, and for coverage (how many of the oracle's functions the report lists at all); it exits 1 on a wrong `exact_*` match. `score_fixture.py reflection ROOT v1|v2 SCAN` scores `scan-reflection`: clusters on real tables, on decoys and on other data, and each entry's name and offset against the true layout. Both run in the "Match oracle" CI job. `object-graph` is not scored yet: it needs the Ghidra `decompile` output, which CI does not run; the oracle already holds the layouts it would be scored against. Tested by `scripts/tests/test_generated_fixture.py`; the generator is committed, its output never is.

**Library subtraction (E12).** `scripts/benchmark/library_fixture.py prepare ROOT --zlib DIR` builds two binaries with MSVC from zlib 1.3.1's own sources: our reference build (zlib plus a driver that keeps every public entry point) and a "game" (the generated fixture's build 1 with zlib linked into the middle of it, called from its own code through part of the API). `names ROOT` turns the reference build's map file into `sledgehammer.library-names/1`; `sledgehammer-discover subtract-library` matches the reference against the game and names the game's zlib functions at `archive_matched` (exact passes only, inside one contiguous block, and nothing at a reference RVA that carries two names); `score ROOT REPORT` checks every name against the game's map file and exits 1 on any wrong name or when nothing was named. It runs in the "Match oracle" CI job; zlib is cloned there at its tag and never committed.

**Godot pair (N8 stage C).** The scheduled workflow "Godot match oracle" (`.github/workflows/godot-oracle.yml`, weekly and on demand, never on a pull request) builds Godot 4.4-stable and 4.5-stable (MIT; 4.3 and older no longer build with the current Visual Studio 2022 STL) as `template_release` with MSVC, `lto=full` and `debug_symbols=yes`, plus `/MAP`, `/OPT:REF` and `/OPT:ICF` (the debug symbols would otherwise turn the last two off). It then runs `match-builds` from 4.4 to 4.5, scores it with `score_map.py` against the two map files, writes the table to the run summary, and fails when an `exact_*` match is wrong. It also runs `scan-reflection` on both builds. The binaries, map files, PDBs and reports are workflow artifacts kept for 30 days and never enter the repository. The PDBs are there for the layout oracle and Godot's class database for the registry oracle (N12); neither is scored yet.

The two builds enforce a `disp8 -> disp32` boundary crossing (`<= 0x7F` in `v1` to `>= 0x80` in `v2`) on `Player::stamina_cap`. Tests requiring `cl.exe` are gated on MSVC availability so Linux and non-MSVC CI runners skip them cleanly without failing.

**Calibration and the publish gate (E6).** `match-builds --old-exe A --new-exe B --calibrate [--out-calibration cal.json] [--folds 10] [--gate-ppm 100]` writes the usual match report and, beside it, `sledgehammer.match-calibration/1`: counts only, no address or name. Each exact pass runs alone over every function and is scored against the other exact passes (they rest on different evidence); any old function for which two of them name different partners, or name a partner another pass gives to a different old function, is counted in `exact_disagreements`. At least one pass is wrong there and nothing says which, so the matcher pairs neither side: such functions are reported `ambiguous` (counted again in the report's `contested_exact`), and no later pass may pair them. The log lists each one's RVAs and what each pass said, so the weaker evidence can be found; the file keeps counts only. The call-graph pass is scored by hold-out: the full run's exact answers are split into stable folds, the pass runs seeded with all folds but one, and its answers for the hidden functions are scored. The `behaviour` pass is scored on the functions an exact pass answered. Pairs of exact passes that agree are scored by a third where one answered. Every road gets right, wrong, declined and a one-sided 95% upper bound on its wrong rate; a road clears the gate when that bound is at or under `--gate-ppm` (100 per million by default). The hold-out figure flatters the call-graph pass, because the hidden functions are ones that have an exact anchor; an answer key that does not depend on our evidence (E7) does not have that bias. The "Match oracle" job prints the calibration for the generated fixture. A calibration publishes nothing: what reaches players still needs a maintainer's merge.

**A shipped answer key (E7).** Cyberpunk 2077 installs `bin/x64/cyberpunk2077_addresses.json`, which its loader reads to find functions. Joined across two builds on its hash field, it gives true old-to-new pairs for every function with a unique entry in both, with no dependence on our own evidence, so it does not flatter the call-graph pass the way hold-out does. `scripts/benchmark/answer_key.py` uses it on the owner's machine only: `inspect KEY [--exe EXE]` confirms the file's shape first (layout, field names, how many offsets parse as `section:offset`, unique hashes, code against data); `index KEY EXE DB` counts how many of the key's code entries `build-address-db` lists, and how many as leaves, and sorts the ones it misses by what sits there (inside one of our functions, a chained `.pdata` chunk, a primary `.pdata` start we did not list, inside a `.pdata` range, or code with no unwind data, split into jump thunks and the rest); `match OLD_KEY OLD_EXE NEW_KEY NEW_EXE REPORT [--calibration CAL]` scores every `match-builds` pass with the same outcomes as the map scorer, a 95% bound per pass, and the hold-out bound beside it; `bundle KEY EXE EXPORT_DIR [--goals GOALS.json] [--review-seconds N]` verifies a portable export bundle (`dist/package/manifest.json` + `table.shrt`, checking FNV-64 checksum, build SHA-256, PE/pdata layout, and key membership) and exits non-zero on any wrong public binding. The key is a game file: it is never committed, uploaded, pasted into a prompt or shown to the naming tools, the script refuses a key inside this repository, never reads the symbol field, and prints counts and field names only.

## Autopilot real-game benchmark gate (Cyberpunk 2077)

`scripts/benchmark/autopilot_gate.ps1` runs the single-build (and optional two-build) Cyberpunk 2077 benchmark gate locally under `.sledgehammer-local/autopilot-gate/`, combining `pack check`, `identify`, `survey`, `api-anchors`, `run --engine-pack packs/redengine4.json`, `anchor-queue`, `pack run`, `address-db` + `answer_key.py index`, optional exported bundle verification (`answer_key.py bundle`), and optional two-build migration scoring (`match-builds` + `answer_key.py match`):

```powershell
.\scripts\benchmark\autopilot_gate.ps1 `
  -GameRoot "C:\Program Files (x86)\Steam\steamapps\common\Cyberpunk 2077" `
  -BundleDir ".sledgehammer-local\cp2077-pr3\project\exports\<build8>" `
  -GoalsPath ".sledgehammer-local\cp2077-pr3\project\goals.json"
```

The release gate requires `wrong_public_bindings == 0` in the evaluated set, reported alongside coverage, held/unresolved counts, and active review time. Only counts-only summaries leave the machine; keep `project/`, `address-db.json`, `pack-run.json`, and `api-anchors.json` local under `.sledgehammer-local/`.

### Measured single-build rehearsal (Cyberpunk 2077, offline-only)

| Measurement | Offline single-build (`packs/redengine4.json` v2) | Two-build patch migration |
| --- | --- | --- |
| Offline pipeline wall time (`run --exe-only`) | `5.06 s` (`161,907` functions, `0` failed, `0` skipped) | Unmeasured |
| Anchor-Outward queue reduction | `140,709` unanchored hidden (`512` surfaced across all 6 API categories + reflection/vtable/pack) | Unmeasured |
| Engine pack (`red4.static_string_registry`) | `10` rows matched (`pack_run_exit_code = 0`) | Unmeasured |
| Shipped answer-key function coverage (`index`) | `95.14%` (`206,699 / 217,251`, including `62,827` leaves) | Unmeasured |
| Exported bundle zero-wrong gate (`bundle`) | **`0` wrong public bindings** (`5 / 5` matched answer key: `4` functions + `1` data; `0` outside key) | Unmeasured |
| Goal catalog funnel (`goals.json`) | `5 / 19` approved (`26.31%`), `0` conflicts, `0` stale (`14` pending live/gameplay goals) | Unmeasured |
| Active review time | Unmeasured (not timed on this rehearsal) | Unmeasured |

## Dump-First Hybrid Offline Mode benchmark (Unreal Engine 5 — Oblivion Remastered)

The second local counts-only real-game rehearsal verifies **Phase 2 M3 (Dump-First Hybrid Offline Mode)** end-to-end on a shipping monolithic Unreal Engine 5.3.2 title (**The Elder Scrolls IV: Oblivion Remastered**, `153.21 MiB` main executable, zero anti-cheat, no game strings or addresses exported). All artifacts stay strictly local under `.sledgehammer-local/m3-oblivion-remastered/`.

1. **Disk-only baseline:** `sledgehammer-discover run <Win64> --exe OblivionRemastered-Win64-Shipping.exe --exe-only --out <disk-project> --json`.
2. **Single-boot harvest:** `scripts/live-session.ps1 -Exe <exe> -HarvestOnly -HarvestSeconds 15` boots the game once through `version.dll` (skipping the 1 kHz stack sampler and reading process memory via kernel-checked `ReadProcessMemory` so Unreal Engine 5's Vectored Exception Handler never fires), captures build-bound `harvest.json` + `live-registries.json` + `address-db.json` + `structure.json` (zero code bytes), closes cleanly (`exit code 0x00000000`, `13 passed, 0 failed`), and removes all temporary files from the install folder.
3. **Dump-First Hybrid offline run:** `sledgehammer-discover run <Win64> --exe OblivionRemastered-Win64-Shipping.exe --exe-only --harvest <harvest.json> --live-registries <live-registries.json> --out <hybrid-project> --json`.

### Measured single-build rehearsal (Oblivion Remastered, UE 5.3.2 — counts only)

| Measurement | Disk-Only (`run --exe-only`) | Dump-First Hybrid (`run --harvest --live-registries`) |
| --- | --- | --- |
| Report mode | `Disk only` | `Hybrid (disk + harvest)` |
| Single-boot live harvest (`-HarvestOnly`) | Not run | `158 MiB` copied (`0 KiB` unreadable) in `160 s`, `13 passed / 0 failed`, clean exit `0` |
| Offline pipeline wall time | `34.30 s` (`22.30 s` index + `4.32 s` publish) | `20.09 s` (`9.77 s` index + `4.52 s` publish; `1.7×` faster offline index) |
| Indexed functions (`0` failed, `0` skipped) | `340,381` (`1,036,293` call edges) | `339,032` (`1,036,293` call edges) |
| RTTI classes / vtables / referenced strings | `1,982` / `2,312` / `83,621` | `1,982` / `2,312` / `83,711` |
| Indexed registries / registrations | `1,529` registries / `39,191` registrations | **`11,240` registries (`7.35×`) / `96,672` registrations (`2.47×`)** |
| Live heap descriptor registries (`sledgehammer.live-registries/1`) | `0` | **`5` unambiguous groups (`250` entries: `49` functions + `201` field offsets)** from `1,606,127` objects across `15,590` vtables (`2,664` ambiguous rejected) |
| PE API anchors / static reflection | `1,516` functions (`129` imports, all 6 categories) / `1,415` clusters (`13,041` fields) | `1,516` functions (`129` imports, all 6 categories) / `1,415` clusters (`13,041` fields) |
| Anchor-Outward queue reduction | `283,444` unanchored hidden (`83.27%`) -> `512` leads | `292,965` unanchored hidden (`86.41%`) -> `512` leads (including `48` live-registry leads) |
| In-memory plaintext DB (`memory-db-report/1`) | Not run | `0` unreadable bytes (`88,777` proven + `167,988` weak + `139,132` scrambled, `0` virtualised) |
| Shipped answer key / two-build patch migration | None shipped (counts-only single-build rehearsal) | Unmeasured (deferred to M5 UE5 pack + two-build gate) |

Read-only `identify` sanity checks were also run on two additional local installs listed in [ROADMAP.md](ROADMAP.md):
- **Probably Stolen** (`0.86 MiB` Unity Mono launcher EXE): `code.opaque_share = 0.849` (`.bind` SteamStub wrapper, `readable_on_disk = false`), confirming real-world opaque-EXE detection in `identify` and Desktop Step 1.
- **Satisfactory** (`0.27 MiB` modular UE5 launcher EXE + modular `FactoryGameSteam-*.dll`s): `readable_on_disk = true`, `468` stub runtime functions (game code lives in sibling shipping DLLs; shipped PDBs are never read).

## Multi-Engine Pack Recognition & Scanner Validation (M5 — counts only)

Clean-room engine packs for **Unreal Engine 4/5** (`packs/unreal.json` + `sledgehammer-discover unreal-scan`) and **Unity IL2CPP** (`packs/unity-il2cpp.json` + `sledgehammer-discover read-il2cpp`) were checked across all five local Steam installations (`identify --install <root> --pack packs/redengine4.json --pack packs/unreal.json --pack packs/unity-il2cpp.json`) alongside clean-room synthetic UE5 and IL2CPP v24/v27/v29/v31 tests in CI (`0` false positives across all packs):

| Local install | Engine family | Matched pack (`applies`) | `redengine4` (`/3`) | `unreal` (`/5`) | `unity-il2cpp` (`/5`) | Hazard effects |
| --- | --- | --- | --- | --- | --- | --- |
| **Oblivion Remastered** | UE 5.3.2 (monolithic) | `unreal` (`oblivion_remastered`) | `0` | **`16`** | `0` | `warn` |
| **Satisfactory** | UE5 (modular DLLs) | `unreal` (`satisfactory`) | `0` | **`8`** | `0` | `warn` |
| **Cyberpunk 2077** | REDengine 4 | `redengine4` (`cyberpunk2077`) | **`5`** | `0` | `0` | `warn` |
| **Probably Stolen** | Unity Mono (`.bind` opaque) | none (`[]`) | `0` | `0` | `3` (below `5`) | none |
| **Timberborn** | Unity Mono | none (`[]`) | `0` | `0` | `3` (below `5`) | none |

Counts-only `sledgehammer-discover unreal-scan` validation (all private candidate RVAs kept local under `.sledgehammer-local/m5-engine-packs/`; zero game strings or RVAs exported):

| Target module | Scan mode | RTTI classes (`UObject` / `UWorld`) | Clue strings (`FNamePool` / `GUObjectArray` / `GWorld`) | Static candidates (`FNamePool` / `GUObjectArray` / `GWorld`) |
| --- | --- | --- | --- | --- |
| Oblivion Remastered (`harvest.json`) | `harvest` | `1,982` (`3` / `2`) | `55` / `6` / `26` | `64` / `61` / `64` |
| Oblivion Remastered (main EXE) | `disk_image` | `1,982` (`3` / `2`) | `55` / `6` / `26` | `64` / `28` / `64` |
| Satisfactory `Core` DLL | `disk_image` | `327` (`1` / `0`) | `21` / `0` / `0` | `4` / `0` / `0` |
| Satisfactory `CoreUObject` DLL | `disk_image` | `0` (`0` / `0`) | `42` / `9` / `0` | `64` / `19` / `0` |
| Satisfactory `Engine` DLL | `disk_image` | `0` (`0` / `0`) | `3` / `0` / `51` | `3` / `0` / `52` |

## Two-Build Patch Migration Gate Benchmark (`Build N -> Build N+1`, M5)

`scripts/benchmark/two_build_patch_gate.ps1` runs the reusable counts-only `Build N -> Build N+1` patch migration gate locally under `.sledgehammer-local/`, combining `address-db` on both builds, `match-builds --calibrate`, optional `.map` oracle scoring (`score_map.py`) or shipped answer-key scoring (`answer_key.py match`), and optional multi-road `patch-diff --match-report --calibration --apply high` over a Build N anchor table:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts\benchmark\two_build_patch_gate.ps1 `
  -OldExe ".sledgehammer-local\m5-godot-two-build\godot-4.4\godot.exe" `
  -NewExe ".sledgehammer-local\m5-godot-two-build\godot-4.5\godot.exe" `
  -OldMap ".sledgehammer-local\m5-godot-two-build\godot-4.4\godot.map" `
  -NewMap ".sledgehammer-local\m5-godot-two-build\godot-4.5\godot.map" `
  -AnchorTable ".sledgehammer-local\m5-godot-two-build\auto-bind-4.4\sample-20-anchors.json" `
  -AllowPpm "exact_fingerprint=1000"
```

### Measured two-build migration (`Godot 4.4-stable -> Godot 4.5-stable`, MSVC `/GL /LTCG /OPT:REF /OPT:ICF` — counts only)

Measured locally on the two full-LTCG Windows x64 shipping builds produced by `.github/workflows/godot-oracle.yml` (Godot 4.4-stable `83.24 MiB`, `95,004` indexed functions -> Godot 4.5-stable `67.83 MiB`, `93,901` indexed functions; all binaries and `.map` oracles stayed strictly under `.sledgehammer-local/m5-godot-two-build/`):

| Stage / Pass | Metric (Godot `4.4 -> 4.5`, counts only) |
| --- | --- |
| `address-db` (Build 4.4 / Build 4.5) | `6.07 s` (`95,004` fns, `15,939` leaves, `11,587` vtables) / `5.11 s` (`93,901` fns, `19,386` leaves, `12,087` vtables) |
| `match-builds --calibrate` wall time | `21.72 s` (`38,811 / 95,004` matched = `40.85%`, `3,957` leaves matched, `10` folds, `25,414` hold-out pairs) |
| Fail-closed safety holds (`calibrate`) | **`5` cross-pass exact disagreements left ambiguous**, `3,935` contradicted wave matches rejected |
| `.map` oracle: `exact_rtti_slot` | **`9,240` correct**, `3` renamed, **`0` wrong** |
| `.map` oracle: `exact_registry` | **`260` correct**, `9` renamed, **`0` wrong** |
| `.map` oracle: `exact_fingerprint` | `7,809` correct, `918` renamed, `4` wrong (`512 ppm`, within `1,000 ppm` renamed-body ceiling) |
| `.map` oracle: `unique_strings` | `6,998` correct, `129` renamed, `44` wrong |
| `.map` oracle: `call_graph_wave` | `12,409` correct, `686` renamed, `302` wrong |
| `.map` oracle: `ambiguous` + `unmatched` | `17,070` rightly unmatched (removed/rewritten in 4.5), `39,123` conservatively held/missed (`failing_wrong = 0`) |
| `patch-diff` (`20`-anchor Build 4.4 table, multi-road `--apply high`) | `44.23 s`: `8` moved + `1` repaired = `9` resolved, `11` held/`needs_review` (`two_roads=3`, `single_witness=6`, `held=4`, `no_road=7`) |
| `patch-diff` `.map` oracle check (`20`-anchor table) | **`0` wrong public bindings** (`8` exact match + `1` renamed = `9 / 9` resolved right; `11` safely held for review) |

### Function order on shipped compiler builds (DXC, counts only)

Microsoft publishes the open-source DirectX Shader Compiler on NuGet (`microsoft.direct3d.dxc`) with a public PDB beside the x64 `dxcompiler.dll`, so any two versions make an answer key without a local build. `score_map.py` reads the PDB's text dump in place of a `.map` file:

```bash
llvm-pdbutil dump -section-headers -publics dxcompiler.pdb > new.txt
python3 scripts/benchmark/score_map.py match-report.json old.txt new.txt
```

| Pair | Matched before | Matched after | `layout_order` correct / renamed / wrong / unscored | Known functions still missed, before / after |
| --- | --- | --- | --- | --- |
| 1.9.2602.17 to 1.9.2602.24 | 90.1% | 98.3% | 1,428 / 0 / 0 / 1,939 | 1,435 / 7 |
| 1.8.2505.32 to 1.9.2602.24 | 89.1% | 96.6% | 1,406 / 6 / 7 / 1,612 | 1,621 / 208 |
| 1.8.2502.8 to 1.8.2505.32 | 79.1% | 84.6% | 1,133 / 2 / 4 / 1,102 | 3,636 / 2,500 |
| 1.9.2602.24 to 1.9.2609.5 | 42.0% | 43.7% | 343 / 0 / 0 / 398 | 8,173 / 7,830 |
| 1.9.2607.13 to 1.9.2609.5 | 30.2% | 31.3% | 552 / 0 / 4 / 285 | 13,727 / 13,173 |
| 1.8.2403.24 to 1.8.2407.12 | 30.2% | 30.2% | did not run | 12,333 / 12,333 |
| 1.8.2407.12 to 1.8.2502.8 | 17.7% | 17.7% | did not run | 12,445 / 12,445 |

Over the five pairs where it ran: 4,862 correct, 8 renamed, 15 wrong, and 5,336 the public symbols cannot score (static functions). Every other pass gives the same counts as before. The last two pairs changed the function order (28% and 32% of neighbours kept it), so the pass stays out. The 90% floor was chosen after seeing these seven pairs; it has not been tested on another program.

### Functions matched by what they do (DXC and the Direct3D 12 runtime, counts only)

The `behaviour` pass and the second call-graph wave it feeds, scored the same way. The second program is `D3D12Core.dll` from the NuGet package `microsoft.direct3d.d3d12`, which also ships a public PDB. "Found" is the share of functions known to exist in both builds that got the right partner; the linker versions are the ones in the PE header (14.00 is LLD).

| Pair | Linker | Found before | Found after | Wrong, before / after | `behaviour` correct / renamed / wrong / unscored |
| --- | --- | --- | --- | --- | --- |
| DXC 1.8.2502.8 to 1.8.2505.32 | 14.42 to 14.44 | 89.5% | 93.4% | 145 / 141 | 1,175 / 3 / 15 / 1,052 |
| DXC 1.9.2607.13 to 1.9.2609.5 | 14.44 to 14.44 | 53.6% | 56.8% | 129 / 112 | 1,135 / 1 / 4 / 514 |
| DXC 1.9.2602.24 to 1.9.2609.5 | 14.44 to 14.44 | 57.7% | 69.8% | 319 / 365 | 2,149 / 47 / 37 / 1,637 |
| DXC 1.8.2403.24 to 1.8.2407.12 | 14.39 to 14.00 | 42.5% | 64.6% | 189 / 259 | 3,982 / 41 / 44 / 972 |
| DXC 1.8.2407.12 to 1.8.2502.8 | 14.00 to 14.42 | 41.9% | 64.6% | 201 / 299 | 4,059 / 36 / 59 / 999 |
| D3D12 1.4.10 to 1.602.4 | 14.26 to 14.29 | 37.9% | 51.3% | 45 / 68 | 550 / 66 / 4 / 53 |
| D3D12 1.610.5 to 1.611.2 | 14.29 to 14.38 | 54.2% | 55.7% | 130 / 131 | 195 / 65 / 4 / 94 |
| D3D12 1.613.3 to 1.614.1 | 14.39 to 14.40 | 83.8% | 86.8% | 8 / 8 | 181 / 7 / 0 / 96 |
| D3D12 1.615.1 to 1.616.1 | 14.42 to 14.43 | 71.5% | 76.7% | 44 / 43 | 271 / 41 / 1 / 92 |
| D3D12 1.616.1 to 1.618.5 | 14.43 to 14.44 | 79.1% | 81.8% | 44 / 54 | 178 / 61 / 6 / 119 |
| DXC 1.7.2308.12 to 1.8.2403.24 (not used for tuning) | 14.36 to 14.39 | 94.4% | 96.1% | 172 / 176 | 757 / 10 / 7 / 925 |
| D3D12 1.602.4 to 1.606.4 (not used for tuning) | 14.29 to 14.29 | 82.5% | 83.6% | 35 / 35 | 166 / 13 / 1 / 122 |
| D3D12 1.619.5 to 1.721.3-preview (not used for tuning) | 14.44 to 14.44 | 45.7% | 55.5% | 61 / 92 | 484 / 31 / 20 / 102 |

Over the thirteen pairs the pass itself made 15,282 correct, 422 renamed and 202 wrong pairs, and 6,777 the public symbols cannot score. All passes together went from 134,277 correct and 1,522 wrong to 151,452 correct and 1,783 wrong. About 1.3% of its scored pairs are wrong, far above the 100 per million publish gate, so it guides work and does not publish an address by itself.

Limits:

- The thresholds, the 16-byte minimum and the rule that half of all observations must agree were chosen while looking at the first ten pairs. The last three (marked "not used for tuning") were scored once, after the code was final.
- No game was measured. Packed or encrypted code gives the interpreter nothing to run.
- AVX-512, x87 and exceptions are not interpreted; a run stops there and only what came before counts. AVX, AVX2 and FMA were added after these measurements. On eight of the pairs (81,300 correct, 898 wrong) they changed no count except two more pairs the public symbols cannot score, since these programs are built for processors without AVX.
- `match-builds` takes about twice as long: 9 to 12 seconds instead of 4 to 6 on the DXC pairs (4 cores).

In CI, `crates/sledgehammer-discover/tests/two_build_patch_gate.rs` additionally exercises the complete clean-room `Build 1 -> Build 2` release lifecycle on synthetic x64 PEs: moved functions, single-signature `FieldInsn` survival across a `disp8 (0x74) -> disp32 (0x90)` shift, fail-closed `Held` tombstone for a rewritten function, `match-builds --calibrate` (`0` exact disagreements), multi-road `patch-diff`, and `goals export --release 2 --parent` verified with `Package::open` + `Package::open_parent`.

### Signatures and repairs checked by the matcher

`patch-diff` holds every address against the build matcher
([AGREEMENT.md](AGREEMENT-REFERENCE.md#the-build-matcher-checks-every-address-on-patch-day)). To
measure it, functions with a public symbol were picked at random on the old build, each
got the signatures the tool proposes for it, and patch day ran with high repairs applied.
The new build's symbols say which addresses are right. Wrong means an address that
shipped without a flag and belongs to another function.

| Old build to new build | IDs | Wrong before | Wrong now | Right before | Right now |
| --- | ---: | ---: | ---: | ---: | ---: |
| D3D12 Core 1.602.4 to 1.606.4 | 896 | 5 | 1 | 777 | 773 |
| D3D12 Core 1.606.4 to 1.608.3 | 932 | 2 | 0 | 831 | 831 |
| D3D12 Core 1.608.3 to 1.610.5 | 920 | 0 | 0 | 886 | 886 |
| D3D12 Core 1.610.5 to 1.611.2 | 800 | 2 | 0 | 497 | 497 |
| D3D12 Core 1.611.2 to 1.613.3 | 819 | 4 | 0 | 78 | 78 |
| D3D12 Core 1.613.3 to 1.614.1 | 1,680 | 1 | 1 | 1,108 | 1,089 |
| D3D12 Core 1.614.1 to 1.615.1 | 1,526 | 4 | 3 | 1,178 | 1,170 |
| D3D12 Core 1.615.1 to 1.616.1 | 1,501 | 6 | 2 | 639 | 636 |
| D3D12 Core 1.616.1 to 1.618.5 | 1,389 | 2 | 0 | 750 | 747 |
| DXC 1.8.2502.8 to 1.8.2505.32 | 1,457 | 19 | 5 | 742 | 742 |
| DXC 1.9.2602.24 to 1.9.2607.13 | 1,477 | 0 | 0 | 186 | 181 |
| All | 13,397 | 45 | 12 | 7,672 | 7,630 |

Of the 42 right addresses that no longer go through on their own, 12 are flagged
`suspect` and 30 are repairs that now wait for review. The 12 wrong ones that are left
are near-copies the matcher could not match, or matched wrongly too. The matcher adds 1
to 4 seconds on D3D12 Core (4.5 MB) and 7 to 12 seconds on DXC (18 MB).

### Functions that the matcher repairs by itself

`patch-diff` also applies the matcher's own answer when it is beyond doubt
([AGREEMENT.md](AGREEMENT-REFERENCE.md#when-the-matcher-repairs-a-function-by-itself)). The rule was
measured on every matcher answer for functions whose own signatures broke, with public
symbols as the key. The first version was tuned on nine updates of D3D12 Core and DXC, and
then confirmed 8 wrong functions of about 3,080 on 16 others. It was tightened, and tried on
21 updates it had not seen: Skia, the D3D12 debug layer, and three of ChakraCore.

| Matcher answers for broken functions | Right | Wrong | Confirmed, right | Confirmed, wrong |
| --- | ---: | ---: | ---: | ---: |
| 26 updates seen while the rule was made | 20,605 | 204 | 4,690 | 0 |
| 21 updates not seen | 9,749 | 101 | 2,187 | 0 |

Another 154 confirmed functions have a new name, mostly with a changed argument or type,
and are not scored.

Whole patch days on 23 of these updates, 42,626 IDs with high repairs applied:

| | Before | Now |
| --- | ---: | ---: |
| Waits for review | 13,969 | 12,575 |
| Repaired without review | 791 | 2,185 |
| ... of those wrong | 4 | 4 |

The matcher made 1,394 repairs: 1,331 right and 63 of functions whose name changed, which
were read by hand and are the same function, but for one that cannot be told. The 4 wrong
ones were already made by the body comparison. The list gets shorter by a fifth to a third on
small updates and by a tenth over all. The rest are functions that the matcher did not find,
or found with less than this rule asks for. None of the programs is a game. On one DXC update
(18 MB) patch day took 75 seconds instead of 74.

### Fields found again by the code that uses them

`patch-diff` follows a field through the other functions that use the same object
([AGREEMENT.md](AGREEMENT-REFERENCE.md#fields-found-again-by-the-code-that-uses-them)). To measure it,
fields were picked at random from 14 updates of two open-source libraries (ChakraCore 1.4.1
to 1.11.24 and Skia 3.119.4 to 4.158.1). Each got one signature on the old build, and patch
day ran with high repairs applied. The class layouts in the public PDBs of both builds say
which offsets are right.

| 7,043 fields | Before | Now |
| --- | ---: | ---: |
| Signature still right | 4,666 | 4,643 |
| Signature still right, but flagged `suspect` | 6 | 29 |
| Signature reads another field, not flagged | 22 | 11 |
| Signature reads another field, flagged `suspect` | 3 | 14 |
| Signature broke | 2,346 | 2,346 |
| ... repaired without review, right | 0 | 235 |
| ... repaired without review, wrong | 0 | 0 |
| ... waits for review, first suggestion right | 0 | 1,598 |
| ... waits for review, first suggestion wrong | 0 | 63 |
| ... nothing found | 2,346 | 450 |

Two more checks were added later: a signature that finds another instruction than the one it
was made for, and a reader that can be mistaken while others clearly name another offset.
They were tuned on the 14 updates above and then tried on 12 bigger jumps between versions
of the same libraries.

| Signature still finds a field | 14 updates, before | Now | 12 jumps, before | Now |
| --- | ---: | ---: | ---: | ---: |
| Right | 4,643 | 4,619 | 3,366 | 3,352 |
| Right, but flagged `suspect` | 29 | 53 | 13 | 27 |
| Another field, not flagged | 11 | 3 | 9 | 7 |
| Another field, flagged `suspect` | 14 | 22 | 8 | 10 |

Of the 10 that are left, 3 are the same mistake of the answer key: a lambda whose number
changed. Most of the others are in constructors.

The rule itself was also asked about every field that it could find in the same updates and
in 12 bigger jumps between versions of the same libraries. With high confidence it was right
11,556 times and wrong 0 times, and 4,472 of those fields had moved. Neither library is a game.

## Live In-Game Watchpoint & Approval Inbox Field Trial (`-WatchOnly`, M6 — counts only)

To validate the complete live-discovery loop without starting the 1 kHz thread-suspending stack sampler (which causes VEH collisions in engines such as Unreal Engine 5), `scripts/live-session.ps1 -WatchOnly` opens `\\.\pipe\sledgehammer-live` (`memscan` + `DR0..=DR3` hardware watchpoints) with kernel-checked `ReadProcessMemory` / `WriteProcessMemory`, TEB stack-bounds checks inside the single-step VEH, and full-FPS gameplay until exit.

**Historical judge and batch results.** The watchpoint alone no longer qualifies for the high tier or batch approval. Current rules require a goal-bound action differential confirmed on fresh held-out trials after owner review of recordings and labels for the current revision, build and target.

Measured locally on **Cyberpunk 2077** (`packs/redengine4.json`, `role: "rehearsal"`, native x64 single-player; all project state, session artifacts, and exported files stayed strictly under `.sledgehammer-local/m6-live-watchpoint/`):

| Stage / Check | Measured result (Cyberpunk 2077 `-WatchOnly`, counts only) |
| --- | --- |
| Offline disk baseline (`run --exe-only`) | `5.30 s` (`0` failed, `0` skipped, `redengine4` pack matched) |
| `-WatchOnly` live session (`live-session.ps1`) | **`13` passed, `0` failed, `0` warnings, `3` skipped** (`record.sampling`, `record.script`, `record.file`), `record.live` PASS, clean exit `0x00000000`, `0` leftover proxy files |
| Live `memscan` narrowing funnel (`i32`) | `9.74 GB` scanned (`0` unreadable) -> `129,480` -> `115,791` (`unchanged`) -> `848` (`decreased`) -> `96` (`range`) -> `85` (`unchanged`) -> `12` (`decreased`), isolating `2` exact target addresses |
| Hardware watchpoints (`DR0`–`DR2`, write) | **`57` live threads watched**, **`0` dropped**, **`0` over-budget**, **`1` exact hit** per watched address (`2` distinct field-write instructions, including `1` polymorphic object hit with live vtable) |
| Promotion & 4-stage judge (`watch promote` -> `judge`) | Unique disk-verified `Signature::FieldInsn` synthesized (`ok = true`, `0` errors), goal set to `observed_live`, `1` confirmed `live_watchpoint` replication logged, judge tier **`high_confidence_ready`** (`0` blockers) |
| Approval Inbox & export (`approval-request` -> `approval-decide --all-clear` -> `export`) | `1` `pending_clear` request -> `1` approved, **`1` verified `field_offset` binding exported** (`dist/package/manifest.json` + `table.shrt` + `dev/field-specs.json` + `dev/anchors.json`, `verified_on_exe = true`, `0` warnings, `0` conflicts, `4` pending goals excluded) |

Three real-world improvements uncovered during this field trial were fixed and regression-tested in the same milestone:
1. Excluded `PAGE_WRITECOMBINE` and `PAGE_NOCACHE` pages (DX12 GPU upload heaps) from `ProcessMemory::writable()` and added native-width `i32`/`f32` fast paths to `memscan::Scanner::first()` to eliminate multi-minute first-scan stalls on large AAA heaps.
2. Preserved recorded watchpoint hits across `goals watch stop` so `hits -> stop -> promote` works cleanly after disarming debug registers or closing the game.
3. Added Unreal Engine `Binaries\Win64` install-root resolution and accurate `-WatchOnly` next-step hints in `scripts/live-session.ps1`.
