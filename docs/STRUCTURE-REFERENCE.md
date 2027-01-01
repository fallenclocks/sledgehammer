# Structural evidence: reference

Formats, limits and rules of the commands in [functions, fields and two versions](STRUCTURE.md).

## The investigation report

Start with **Investigations** in a [local report](INVESTIGATIONS.md). Open a location to see nearby direct calls and possible tail transfers. The report and read-only MCP `investigate` packets show up to three edges per direction per step across two hops. `transfers.caller_callee_source` contains triples of caller RVA, target RVA and source. A disk edge and a matching harvest edge describe the same static relationship. Neither establishes execution. The catalog retains the full imported relationship lists.

## Inspect the disk image separately

Use a build-scoped function key from a project. The following PowerShell example assumes the tool path, project directory and executable path from the [offline workflow](OFFLINE-INDEX.md#open-a-private-discovery-report).

```powershell
$queue = & $tool investigate --project $out --limit 1 | ConvertFrom-Json
$key = $queue.items[0].id
& $tool structure --project $out --function $key --depth 2 --exe $exe
```

The entry must be indexed on disk. A trace-only location can still be investigated in the report. Skip `--exe` to use just the disk index and project observations. The full MCP server with a project attached exposes `structure` with `function` and optional `depth`. It never accepts an arbitrary file path. Keep packets private, especially the disk names.

* The neighborhood includes at most 32 locations. It visits up to eight neighbors per direction at depth one or two, preferring disk names. Fanout counts include omitted neighbors.
* The native provider checks the executable digest, then reports local block exits, successors, direct targets and instruction counts. It preserves gaps, missing edges and unsupported entries. The first 32 blocks and field groups are shown with totals.
* The existing data-flow analysis follows up to four direct helper targets. A group shares an argument identity **within the root function**, a dereference path, displacement and width. An unresolved path keeps competing offsets separate. A read, a write and taking an address have distinct meanings. Width alone cannot establish a type.
* Project field uses are grouped only when both source identity and field key match. Model-origin observations are excluded. Use `inspect-struct` to check possible overlaps. The packet is a partial view, with up to 32 observed groups and eight uses per group.

### Chained `.pdata` cold-chunk stitching (`UNW_FLAG_CHAININFO`)

MSVC PGO, shrink-wrapped, and split functions place cold blocks in separate `.pdata` `RUNTIME_FUNCTION` ranges linked back to their primary entry with `UNW_FLAG_CHAININFO`:

* `PeImage::is_chained_fragment`, `PeImage::primary_function_start` (walking unwind chains with cycle detection up to depth `32`), and `PeImage::function_ranges` resolve every valid executable fragment back to its primary function start RVA.
* `cfg::FunctionIndex::from_image` groups all valid executable `.pdata` fragments by primary function in a single `O(N)` pass. `cfg::build_ranges` (called by `cfg::from_image` and `cfg::from_image_indexed`) stitches sorted, non-overlapping primary and cold chunks up to `MAX_FUNCTION_BYTES` (`64 KiB` total across chunks), turning cross-chunk branches into local `Exit::Branch` edges rather than false `Exit::Tail` exits.
* `repair::RepairContext` retains precomputed `FunctionIndex` tables for both baseline and new builds so patch-day body similarity, n-grams, string references, and anchor-instruction searches span every chained fragment of a split function.

## Exchange calls and fields with a local tool

Use the JSON envelope directly or map a local export to the following UTF-8 CSV columns. Each file describes one executable digest, tool and version. Replace the example digest with the lowercase SHA-256 of the original executable. Convert virtual addresses to relative addresses in the exporting tool.

```csv
build,provider,version,kind,subject,target
aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa,example,1,call,0x1000,0x1040
aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa,example,1,read,0x1040,Record+0x4:u32
```

```powershell
python scripts/structure_exchange.py from-csv $csv $notes
& $tool structure --project $out --function $key --annotations $notes
python scripts/structure_exchange.py to-csv $packet $destination
```

The last command accepts a saved `structure` result or its `neighborhood.exchange` object. For a full result only the bounded disk call graph is exported. The adapter refuses to overwrite output. An empty graph has no CSV rows to carry provenance.

The JSON envelope has schema `sledgehammer.structure/1`, `build`, `provider`, `version` and `notes`. A call has numeric `caller` and `callee`. A read or write has numeric `function` and canonical `field` using uppercase hex displacement and a width tag of `u8`, `u16`, `u32` or `u64`. Every note has a `kind`. Limit each file to 100,000 notes and 16 MiB. The annotation provider returns the input digest, matching count and up to 32 distinct notes for this subject. Save the original input privately.

Adapters exchange declarative metadata. They never execute imported scripts or read proprietary disassembler databases. An external claim remains unverified even if it agrees with a disk transfer. It cannot create a name, direct model citation, binding or address-library ID.

## Optional managed Ghidra + JDK toolchain

P-Code extraction uses an opt-in, developer-only managed toolchain managed by `sledgehammer-discover toolchain`:

```powershell
& $tool toolchain status [--tools-dir <dir>] [--json]
& $tool toolchain verify [--tools-dir <dir>] [--json]
& $tool toolchain install ghidra [--tools-dir <dir>] [--source-dir <dir>] [--force] [--json]
```

* **Pinned versions:** installs Ghidra `12.2` (`ghidra_12.2_PUBLIC_20261016.zip`) and Temurin JDK `25.0.5.1+2` (`OpenJDK25U-jdk_x64_*_25.0.5.1_2.*`), completely outside player builds and the repository. `toolchain status` performs no network access; `toolchain verify` checks files, `manifest.json` (`sledgehammer.toolchain/1`), and `java >= 25` (exiting with code `2` if invalid).
* **Supply-chain and extraction safety:** downloads are HTTPS-only (or offline `--source-dir`), verified in pure Rust against exact byte size and SHA-256 before extraction, extracted with Zip-Slip / Tar-Slip path validation and archive size/entry limits (4 GiB uncompressed, 100,000 members), and published atomically.
* **Install location and overrides:** by default installs into `%LOCALAPPDATA%\Sledgehammer\tools` on Windows (`$XDG_DATA_HOME/sledgehammer/tools` or `$HOME/.local/share/sledgehammer/tools` on Linux). Override with `--tools-dir`, `SLEDGEHAMMER_TOOLS_DIR`, `SLEDGEHAMMER_GHIDRA_HOME`, or `SLEDGEHAMMER_JAVA_HOME`.
* **Safe Windows launch:** `sledgehammer-discover decompile` invokes Java directly with Ghidra's `Utility.jar` and `LaunchSupport` rather than `.bat` wrappers, so Windows paths containing parentheses (such as `Program Files (x86)`) execute safely.

## Bounded headless P-Code extraction (`sledgehammer.structure/2`)

Run targeted P-Code extraction against specific RVAs or a `TargetRequest` plan without emitting decompiled C:

```powershell
& $tool decompile --exe $exe [--project $out] [--rvas 0x1000,0x2000 | --targets targets.json] `
  [--out structure_v2.json] [--timeout-secs N] [--batch-timeout-secs N] `
  [--max-functions N] [--analysis-mode targeted|auto] [--no-cache] [--tools-dir <dir>] [--json]
```

* **Clean-room P-Code exporter:** runs [`scripts/ghidra/ExportSledgehammerPcode.java`](../scripts/ghidra/ExportSledgehammerPcode.java) (`provider: "ghidra.pcode"`). Output batches enforce `c_output: false` (never decompiled C source) and cap batches at 64 MiB and 50,000 functions.
* **Targeted default and ephemeral project:** defaults to `--analysis-mode targeted` (passing `-noanalysis` to `analyzeHeadless`) for large or disk-scrambled EXEs, and runs inside an ephemeral temporary Ghidra project directory deleted after each run.
* **Validation and resumable cache:** validates EXE SHA-256, `image_base`, and PE executable sections before accepting results. Per-function hypotheses are cached under `<project>/structure/v2/` and tracked in `ledger.json` unless `--no-cache` is passed.
* **Explicit failure and isolation rules:** every requested function records an explicit status (`ok`, `timeout`, `unsupported`, `incomplete`, or `unmapped`). `sledgehammer.structure/2` batches are strictly excluded from `observations.json`; correlated static agreement between native analysis and P-Code never counts as independent verification.

## Metadata-only live structural harvesting (`sledgehammer.live_flow`)

On disk-scrambled builds where offline file analysis sees little valid code, `sledgehammer-discover` and `sledgehammer-recorder` can produce `sledgehammer.structure/2` metadata directly from a transient in-memory copy of the loaded module without invoking Ghidra or writing code to disk:

* **In-memory native flow analysis:** `live::harvest_structure` (and `live::harvest_structure_with_catalog`, reusing a harvested `Catalog`) builds a `cfg::FunctionIndex`, decodes each target's stitched primary + chained `.pdata` ranges via `cfg::from_image_indexed`, and runs bounded `flow::analyze_with_helpers` (up to `4` direct/tail helper targets per function) over a `PeImage`—including loader-mapped copies (`PeImage::from_mapped`).
* **Clean-room `sledgehammer.structure/2` output:** emits `provider: "sledgehammer.live_flow"`, `analysis_mode: "in_memory_flow"`, `simplify_style: "live_flow"`, `jdk_version: "none"`, `c_output: false`, and canonical ASLR-independent `image_base: image.preferred_image_base()`. When `targets` is empty, RTTI virtual-method targets are prioritized ahead of registry targets up to `max_functions` (capped at `MAX_FUNCTIONS`).
* **In-process capture:** `Harvester::start_with_structure` copies the loaded main module into a private RAM buffer on a `THREAD_PRIORITY_LOWEST` background thread, runs `live::harvest_image` and `live::harvest_structure_with_catalog`, drops the memory copy immediately, runs `validate_structural()`, and atomically writes the metadata-only JSON to `structure_out`. Zero code bytes, disassembly, pseudocode, or memory dumps ever leave RAM or touch disk.

## Two-build structural diff (`sledgehammer.struct-diff/1`)

Compare a baseline build and a current build without mutating either single-build project or carrying forward old review approvals:

```powershell
& $tool struct-diff --baseline baseline_v2.json --current current_v2.json `
  [--baseline-exe old.exe] [--current-exe new.exe] `
  [--baseline-review baseline_review.json] [--current-review current_review.json] `
  [--out diff.json] [--json]
```

You can also attach baseline comparison directly to `run` via `--baseline <baseline_project> [--baseline-structure <baseline_v2.json>] [--structure <current_v2.json>]`.

* **Five epistemic buckets:** every function and field comparison lands in exactly one bucket:
  * `independently_reviewed` — verified independently on the current build via `export-review`.
  * `corroborated_static_unverified` — clean cross-build static match with corroborating evidence and zero conflicts (`verified: false`).
  * `changed` — clean cross-build match with a concrete offset, width, value-kind, or site-layout shift (including `disp8_to_disp32_crossing` when a field offset crosses the `disp8` boundary).
  * `ambiguous_conflicting` — competing correspondences, phi alternatives, site conflicts, or same-offset decoy collisions.
  * `unknown_unavailable` — missing function or site, `timeout`, `unsupported`, `incomplete`, `unmapped`, or unavailable batch.
* **No carried-forward approvals:** every comparison record carries `approval_carried_forward: false`. Prior baseline reviews never approve a new build automatically.

## RTTI-anchored object graph & ABI drafts (`sledgehammer.object-graph/1`)

Extract deterministic virtual-method seeds and synthesize a static, unverified object graph from `sledgehammer.structure/2` batches:

```powershell
& $tool rtti-targets (--exe $exe | --harvest harvest.json) [--max-functions N] [--out targets.json] [--json]
& $tool object-graph --structure structure_v2.json [--exe $exe] [--harvest harvest.json] `
  [--reflection reflection.json] [--max-hops N] [--out graph.json] [--json]
```

* **P3.1 struct recovery and base-class overlap checks:** `rtti-targets` (`sledgehammer.rtti-targets/1`) extracts RTTI virtual-method seeds and direct callers (with `type_hints` attached only when class ownership is unambiguous). `object-graph` (`sledgehammer.object-graph/1`) aggregates field accesses into candidate struct layouts and records `BaseOverlapConflict` diagnostics when derived fields overlap inherited base layouts.
* **P3.3 bounded pointer and singleton propagation:** propagates inferred `this`/struct types across call edges and global singletons up to `--max-hops` (default `3`, hard maximum `4`), scrubbing and failing closed on conflicting type assignments.
* **P3.4 draft ABI and contract extraction:** emits static `AbiDraft` parameter/return shapes and draft `Contract` records. All outputs remain static unverified hypotheses (`verified: false`) and never enter `observations.json` or authorize bindings on their own.
* **P3.5 `--harvest` runtime bridge:** for disk-scrambled binaries (such as RDR2), pass `--harvest <harvest.json>` to `rtti-targets` and `object-graph` to seed RTTI hierarchies and virtual methods from an in-game harvest without requiring unscrambled disk code.

## `/OPT:ICF` detection and prologue invariant capture

During locator synthesis and binding (`locator_synth` and `bindings`), `sledgehammer-discover` flags linker-folded targets and captures instruction-boundary prologue invariants for O(1) runtime verification:

* **`/OPT:ICF` `icf_shared` tagging:** `locator_synth::detect_icf_shared_rvas` (also cached in `SynthesisIndex::build`) flags a function RVA as `icf_shared` when (1) two or more unrelated RTTI classes in `ClassHierarchy` share that exact primary-vtable method RVA, (2) one class references that RVA in two or more distinct vtable slots, or (3) two or more distinct registry entry names map to that RVA. `synthesize_function_locators`, `synthesize_table_draft`, and `bindings::bind` set `icf_shared: true` and steer `hook_mechanism` away from `inline_prologue` (`rdata_vtable_slot` when a `VtableSlot` signature exists, otherwise `intra_func_call_site`).
* **`iced_x86` masked prologue invariants:** `locator_synth::capture_prologue_invariant` decodes complete x64 instructions from the function entry (bounded by `.pdata` extent, `0xCC` padding, return/unconditional-branch terminators, and `8..=16` bytes total with at least `4` concrete bytes), wildcarding RIP-relative memory displacements, near branch targets, and 64-bit pointer immediates. `synthesize_table_draft` attaches the validated `BytePattern` to non-ICF `Function` anchors for O(1) startup checks (`matches_bytes_at`) and `compile-runtime` emission (see [the agreement rules](AGREEMENT-REFERENCE.md)).

## Universal address database and build matching (`sledgehammer.address-db/1`, `sledgehammer.match-builds/1`)

Index every primary function and RTTI vtable in a PE32+ executable without storing plaintext game strings or raw code bytes, and match or migrate builds in `O(N log N)`:

```powershell
& $tool address-db --exe $exe --out address-db.json [--runtime-out runtime.json] [--domain <name>] [--json]
& $tool match-builds --old-exe old.exe --new-exe new.exe [--old-db old-db.json] `
  [--out-db new-db.json] [--out-report match-report.json] [--runtime-out runtime.json] [--json]
```

* **`address-db` (`sledgehammer.address-db/1`):** harvests every primary `.pdata` function (stitching `UNW_FLAG_CHAININFO` cold chunks via `FunctionIndex`) and MSVC RTTI vtable in one `O(N log N)` pass, recording monotonic IDs (`>= 1`), `/OPT:ICF` flags, optional 8–16-byte masked prologues, and clean-room structural/semantic hashes (`mnemonic_hash`, `cfg_hash`, `const_hash`, truncated SHA-256 sets for strings, primary RTTI slots, and registries, plus call/global degrees). Optional `--runtime-out` exports directly to a validated stripped O(1) `sledgehammer.runtime-table/1` (`fn.<id>` / `vt.<id>`), steering `icf_shared` functions to `rdata_vtable_slot` or `intra_func_call_site`.
* **`match-builds` (`sledgehammer.match-builds/1`):** enforces a strict `old <-> new` bijection in `O(N log N)` across Pass 1 unique anchors (`exact_rtti_slot`, `exact_registry`, `unique_strings`, `exact_fingerprint` for `size >= 16`; `unique_strings` is not an exact grade, since strings move between functions; older reports call it `exact_unique_strings`) and Pass 2 iterative call-graph wave propagation (up to 8 rounds with mutual-agreement margin), failing closed as `ambiguous` or `unmatched` on ties or conflicts. Then `behaviour` compares what the still unpaired functions do, for updates that changed the compiler and with it most instruction sequences: the x86-64 interpreter in `sledgehammer-emu` runs each function of 16 bytes or more in both builds on four made-up inputs, never as real code, and records which object fields it reads, what it writes and returns, and which constants, classes, imports and virtual slots it uses. Two functions pair when each is the other's best match with a clear lead. The call-graph wave then runs once more from those pairs. Where behaviour picks another partner than the wave did, neither is kept (`contradicted_by_behaviour` in the counts); it never overrides an exact pass. It needs both executables, stops early at AVX-512, x87 and other instructions the interpreter does not know, and counts as `code_shape` evidence. Measurements are in [the benchmark](BENCHMARK.md). Last, `layout_order` pairs what stands in the same place: when two neighbouring matched functions enclose the same number of unmatched ones in both builds (at most 60), the first pairs with the first and so on, if both share an instruction sequence and no matched caller or callee speaks against it. It needs the call graph (`--old-exe`, or the old EXE as input), runs only when at least 90% of neighbouring exact pairs are still neighbours in the new build (in order, and no more than 12 places further apart or closer), and counts as `position` evidence: without a second independent road it is a single witness that no calibration clears. RTTI slot keys name the section of the primary vtable each class adds (`"{owner}#{introducer}#{index}/{length}"`), so a virtual added to a base moves no key below it and a section that changed length pairs nothing. Registry names skip folded bodies (two names, or under 16 bytes). A body pairs by fingerprint only when no function in either build shares its instruction sequence. That check is already the rival rule: a body with a lookalike in the new build stays unpaired. Its known limit is code that moved to a new name while the old name now holds other code (on Godot 4.4 to 4.5, 4 of 7,813 fingerprint pairs); the weekly Godot oracle allows `exact_fingerprint` up to 1,000 per million with `score_map.py --allow-ppm` and every other exact reason none. After the exact passes and again after the wave, a pair is undone (`contradicted` in the counts) when its matched callers and callees, seen from either build, speak against it; when an unmatched caller of the old function looks more like the partner than the function does (the build inlined it there); or, for a string or body pair, when the old function had callers and none vouches for it. With `--old-db` (plus optional `--old-exe` for Pass 2 wave propagation), migrates `FunctionRecord` and `VtableRecord` IDs monotonically (`--out-db`, optional `--runtime-out`), quarantining unresolved old IDs (`rva = 0, quarantined = true`) and allocating fresh IDs from `next_id` for newly introduced functions and vtables.

### Checking call targets before moving an ID

Function body hashes deliberately ignore the destinations of calls. Two dispatchers can have the
same unique instruction sequence and a common caller while invoking different helpers. Before a
fingerprint pair can seed the call graph, the matcher checks its direct callees. With no matched
callee in common, it holds the pair if fewer than half of the distinct known helper bodies survive
on each side. Both sides need at least two such bodies. Recursion, duplicate bodies and unknown
hashes carry no extra weight. An undone pair stays ambiguous through the remaining passes.

Supply both `--old-db` and the matching `--old-exe` when migrating to another build. A database alone
stores counts without the edges needed to perform that check. If both versions call multiple
targets, a fingerprint alone cannot move the old ID across builds in this mode. The held ID is
quarantined at RVA zero and the new function gets a fresh ID. This restriction leaves same-build
replays and independent registry or type evidence alone.

Matching and migration both rank candidates in address order. They use the same trust test for
type names when both images are available. Unstable names cannot carry a virtual method by its
slot or a vtable by its class and offset. When only a database is available for the old build,
an opaque name in the new image lacks a stability check. Supply both images to test for repeated
opaque names. Fresh IDs still follow the indexer's original order.

## Custom reflection scanning and deterministic `auto-bind` (`sledgehammer.reflection-scan/1`)

Detect custom engine reflection metadata statically and synthesize deterministic bindings without human naming:

```powershell
& $tool scan-reflection --exe $exe --out reflection-scan.json [--json]
& $tool auto-bind --exe $exe [--reflection reflection-scan.json] `
  [--observations .sledgehammer-local\watchpoint-observations.json] `
  --out auto-bind [--compile-runtime] [--prologue-len 12] [--json]
```

* **`scan-reflection` (`sledgehammer.reflection-scan/1`):** single-pass `O(IMAGE_SIZE)` static detector for engines whose reflection sits outside `/GR` MSVC RTTI. Detects **Shape A (`"call_site"`)** (`>= 4` calls to the same registrar helper preceded in the basic block by ASCII identifier string loads and bounded field offsets `0..=0x10_0000`, plus optional size `1..=64`) and **Shape B (`"table"`)** (`>= 4` stride-aligned `16/24/32/40/48`-byte entries in non-executable data sections pairing identifier pointers with `>= 2` distinct offsets). The lists of types that [`types`](GAME-TYPES.md#from-the-program-file) reads from the same file are clusters too, of any length, with their places and names. They replace every cluster of the two shapes that covers the same entries, and all clusters of the two shapes once the lists hold 20 or more sure places. Always emits `verified: false` (static unverified hypotheses; convertible to `reflection-jsonl` for `read-reflection` and accepted directly by `auto-bind --reflection`). Keep scan outputs private because they contain game identifiers.
* **`auto-bind`:** deterministically binds engine-named metadata, and observed runtime field hits whose label has support beyond a suggestion, in one pass without manual confirmation:
  1. Unambiguous text-named engine/script registry entries (`registry.*`, domain `cap.registry`, [`RegisteredName`](REGISTERED-NAMES.md) + `StringRef`/`Pattern` + masked prologues + `/OPT:ICF` guardrails).
  2. Single-owner MSVC RTTI primary vtable methods (`rtti.<class>.slot_<N>`, domain `cap.rtti`, `VtableSlot` + optional `StringRef`/`Pattern`, steering `/OPT:ICF`-folded slots to `rdata_vtable_slot`).
  3. Watchpoint field observations (`--observations`, schema `sledgehammer.watchpoint-observation/2`; a `/1` file reads with every label at `ai_proposed`), checked fail-closed against the exact build SHA-256 and `Signature::FieldInsn::resolve(image) == Ok(Rva(offset))`. A watchpoint proves the locator, not the label, so an observation is emitted as a `TargetKind::FieldOffset` anchor (default domain `cap.verified_fields`) only when its `label_evidence` reaches `--min-label-evidence` (default: the lowest grade that is not a suggestion, `rtti_slot`). Suggestion grades (`ai_proposed`, `live_traced`) are never bound, and a raised label needs a `label_reason`. Everything left out is listed with its reason (`left_out` in `--json`).
  4. Optional reflection layouts (`--reflection`, accepting `sledgehammer.reflection/1`, `sledgehammer.reflection-scan/1`, or snapshot JSON). Left out of `sdk.rs` unless `--include-unverified-reflection` is given; then emitted as `Unverified<u32>`, whose value only comes out through `assume_verified()`. With `--reconciliation <object-graph.json>`, a field marked `conflict` is never emitted and the status of the others goes into their doc comment.
  Per-build `_RVA` constants are left out of `sdk.rs` unless `--emit-build-rvas` is given: bindings resolve by ID through the runtime session.
  Writes private `anchors.json` (`AnchorTable`), standalone zero-dependency `sdk.rs`, and (with `--compile-runtime`) a stripped O(1) `runtime.json` (`RuntimeTable`).
