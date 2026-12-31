# Index a game offline and read the report

`sledgehammer-discover run` reads a closed game's program files into a private project and writes a report that you can search in a browser. It can add recordings and facts from other tools, and it goes on where it was when you run it again.

For a whole install folder in one command, use [the folder pass](AUTOPILOT.md#start-with-a-game-folder). It builds such a project for you.

| I want to | Go to |
| --- | --- |
| Index a game and open the report | [Below](#open-a-private-discovery-report) |
| Compare or audit suggested names | [Checking suggested names](NAMING-REVIEW.md) |
| Bring in facts from my own reader | [The input format](OFFLINE-REFERENCE.md#input-contract) |

## Open a private discovery report

On Windows x64, close the game, leave the input folders unchanged and choose a project outside the installation. Build once from the checkout. Replace the example paths with yours.

```powershell
cargo build --release --locked -p sledgehammer-discover
if ($LASTEXITCODE) { throw 'Discovery build failed' }
$tool = (Resolve-Path .\target\release\sledgehammer-discover.exe).Path
$root = 'D:\Games\Example'
$out = Join-Path $env:LOCALAPPDATA 'Sledgehammer\Projects\Example'
$recordings = 'D:\Research\Recordings\Example'
$runArgs = @('run', $root, '--exe', 'Game.exe', '--out', $out, '--resume', '--json')
if (Test-Path -LiteralPath $recordings -PathType Container) {
    $runArgs += @('--recordings', $recordings)
} else {
    Write-Warning 'Recording directory unavailable. Running disk only.'
}
$result = & $tool @runArgs
$runExit = $LASTEXITCODE
if ($runExit -in 0,2) {
    $summary = $result | ConvertFrom-Json
    $summary.report
    Start-Process -FilePath $summary.report.entry
}
```

The refresh command is `& $tool @runArgs`. For unattended use it needs no browser, server, game session or model. Open `$out\report.html` later in Edge, or double-click it in Explorer. Keep its `reports` directory alongside it. The viewer reads local scripts in small batches, with no network requests. Large searches show progress until all matching pages have been checked. Clear filters to leave a linked selection.

* **Catalog** searches every page by name, alias, key, local address or evidence. Filter by module, kind, source, evidence tag or stack/leaf activity. Open a finding and use **Find references to this key** to see incoming relationships. A function's source marks where it first entered the union. The evidence tags describe overlaps. Use the activity filter for sampled disk candidates.
* **Recording coverage** compares the main EXE with verified traces and harvests. Each relative location counts once within the build and module. Session details separate disk, paired and other same-build context. Open a session's windows or moments, search by elapsed time such as `01:12.`, and follow linked locations. Leaf hits measure the innermost sampled game function. Whole-stack hits include callers. A missing terminal marker, damaged tail and internal gaps are separate conditions. A static transfer cannot establish execution. No coverage fraction measures how much of the game is understood.
* **Review** includes all typed request subjects, supporting and conflicting observations, derived inferences and withheld reasons. Supply `--observations <file>` to include a verified exchange. Saved local model proposals for the build are audited against current facts and remain suggestions. To include the existing independent review checks, supply `--selection <entries.json> --review <review.json>` and optionally `--names <book>` as for `export-review`. These must match the current build and revision. Nothing in this viewer authorizes a binding.
* **Build diff** appears when `run` is given `--baseline <baseline_project>` (optionally paired with `--structure <current_v2.json>` and/or `--baseline-structure <baseline_v2.json>`). It classifies compared functions and fields into five epistemic buckets: **Independently reviewed** (`verified: true` on the current build via `export-review`), **Corroborated static (unverified)** (clean static correspondence across builds with `verified: false`, since agreement across builds or between native CFG/flow and decompiler P-Code is not independent verification), **Changed** (shifted offset, width, value kind or site layout, including `disp8` to `disp32` crossings), **Ambiguous / conflicting** (competing correspondences, phi alternatives or same-offset decoy collisions), and **Unknown / unavailable** (missing function/site, timeout, unsupported, incomplete or unavailable decompiler batch). Baseline review records are shown for history only with a warning that approvals are not carried forward automatically (`approval_carried_forward: false`), so independent `export-review` is required on the current build. In `counts.json`, `struct_diff` records aggregate integer counts only (`matched_functions`, `shifted_fields`, `disp8_to_disp32_crossings`, `ambiguous_functions`, `unavailable_functions`, `prior_reviews_not_carried_forward`, and per-bucket integer totals), with no private addresses, names or notes.
* **Run details** lists timings, indexed module sizes, disk counts by module, analysis limits and reasons for skipped or failed work. The counts-only link opens the one shareable file. Keep paths, CLI output, recordings, manifests and all other report files private.

The disk pass activates its revision first. A successful report checks that revision and any fresh recording digest before replacing `report.html` atomically. Omitting `--recordings` makes a disk-only report even when an earlier import is saved. On a failed recording import, inspect the warning, correct the folder and repeat with `--resume --recordings <folder>`. Other builds stay excluded. A cancelled or failed report leaves the last entry point usable even if the active disk revision has advanced.

Each completed refresh retains a separate `reports/snapshot-*/` folder. Open its `index.html` for that historical result. Retained reports consume disk space. To archive a snapshot, copy its entire folder and verify the copy before removing a superseded snapshot. Keep the folder referenced by the current `report.html`.

For machine use, read `report.manifest` and `report.counts` from the single JSON response. The private `manifest.json` lists pages in `sledgehammer.explorer/1` format. Each local data file contains a JSON array wrapped in literal `window.receive(` and `);`. Strip those delimiters and parse JSON without executing JavaScript. Ordinary records carry kind, module, key, label, source, status, activity, detail and links. Pages with `encoding = edges` share kind, module, source and catalog. Calls store `[caller_rva, target_rva]` and globals store `[owner_rva, global_rva, is_write]`. Their key is `kind:index`, where the zero-based index is `first` plus the row offset, with `@<catalog>` appended for a harvest. A global reference without a known write may be an address taken or a read. Earlier harvests may lack write tracking.

### Leave out siblings, or add an engine pack

For a narrow first pass use `--exe-only` with an explicit executable under the input root. This leaves siblings such as launchers and unrelated DLLs out of the inventory. Omit the switch for normal folder indexing.

From an extracted profile bundle, choose a new private output and replace the sample paths.

```powershell
.\sledgehammer-discover.exe run 'D:\Games\RDR2' --exe RDR2.exe --exe-only --out 'D:\Research\Story' --engine-pack .\profiles\rage-ext\engine-packs\rage.json --directions .\profiles\rage-ext\run-directions\rdr2-story.json --json
```

The metadata files provide checked context for the [offline Story Mode check](DESKTOP.md#open-from-home). No game input is sent.

### Index a program that is scrambled on disk

When a game executable is packed or encrypted on disk (`identify` reports `code.readable_on_disk == false`), or populates large descriptor/command registries dynamically at runtime, capture a single-boot in-memory harvest first (strictly gated by engine-pack hazards) and feed the verified JSON directly into offline indexing:

```powershell
# 1. Single-boot harvest (boots once, skips 1 kHz stack sampling, reads memory via
#    ReadProcessMemory, saves harvest.json + live-registries.json, exits cleanly).
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\live-session.ps1 `
  -Exe 'D:\Games\Example\Game.exe' -HarvestOnly

# 2. Index offline from the verified harvest + runtime descriptor registries.
.\target\release\sledgehammer-discover.exe run 'D:\Games\Example' `
  --exe Game.exe --exe-only --out 'D:\Research\HybridProject' `
  --harvest '<run>\record\harvest-<nonce>.json' `
  --live-registries '<run>\record\<nonce>.live-registries.json' `
  [--engine-pack '<pack.json>' [--title '<title-id>']] --json
```

* Both `--harvest` (up to 512 MiB) and `--live-registries` (up to 64 MiB) are verified against the selected executable's exact SHA-256 build hash before creating or updating the output folder.
* Harvest-backed projects scope their module cache keys and project revisions by the verified harvest digest so disk-only and hybrid projects never collide.
* **Engine-pack hazard gate (fail-closed):** Both `scripts/live-session.ps1` and `sledgehammer-discover run` evaluate hazards across disk facts plus the harvested catalog so packed binaries cannot evade recognition. `refuse_all` blocks every run; `refuse_discovery_probes` (and unlisted titles of a recognizing pack) blocks single-boot harvesting, `--harvest`, and `--live-registries` while keeping offline disk-only indexing available; `require_firewall_block` warnings are recorded in private `manifest.json` (never in shareable `counts.json`).
* Reports built with `--harvest` publish mode `"Hybrid (disk + harvest)"` (or `"Hybrid (disk + harvest + recordings)"`), write numeric-only `hybrid_harvest` counts to `counts.json`, and expose harvested vtables/registries plus `live-registries.json` entries straight into `anchor-queue`, `goals search`, and `sledgehammer-mcp --goals-project`.

### Import existing recordings

```text
sledgehammer-discover analyze --project <project> --recordings <folder> --json
sledgehammer-discover analyze --recordings <folder> [--exe <game.exe>] --json
```

The folder can be the self-test bundle's `local/selftest`, one run, or one `record` directory. Nothing is launched. Each `.shtrace` is checked against the project's selected EXE. A trace of another build is skipped with `other_build`. A trace whose header names no build is listed as `unverified` and kept apart from verified sessions. A harvest pairs with a trace of the same run and stem (`harvest-<id>.json` with `<id>.shtrace`); a same-build harvest without a trace adds build context only. Copies of one file count once, and a copy that a later run collected again is listed under `stale_in`. Each session reports the format version, window count, duration, a damaged tail (`truncated`), whether `record_end` was written, time gaps and missing leaf data separately. `record.sampling` in `results.jsonl` is shown as an early checkpoint only.

With `--project`, the result is stored privately under `<project>/recordings/`: `sessions.jsonl` (sessions, then harvests, then skipped files), `summary.json` (counts by identity, role and reason, plus what each harvest adds over the disk index and how each session's sampled functions overlap disk and harvests), and the merged `harvest.json`. Repeating the import of unchanged files writes nothing new. The import holds the project's writer lock (it refuses while another writer has it) and is recorded in `ledger.json` as `recordings:<import digest>`, which depends on the active revision's job. Without `--project`, nothing is stored: pass `--exe` to check builds, or omit it to list traces for inspection only (harvests are then skipped with `no_exe`).

### Review moments in free roam

```text
sledgehammer-discover review --project <project> --recordings <folder> --trace <N|digest> --json
sledgehammer-discover review --project <project> --recordings <folder> --trace <digest> --at-ms 12000 [--span-ms 3000] --json
```

Without `--at-ms`, `review` lists moments where the number of distinct functions per second changes sharply, with no key or marker needed. The reference calculation uses complete clock-aligned one-second bins (ten 100 ms windows, no load or pause, and nothing between a `focus` `lost` event and the next `gained`), the medians of five bins either side, and the score `|log2((b+1)/(a+1))|`; it keeps scores of at least 1, at least 10 s apart, at most ten. The change can lie up to two seconds before the reported second. Leaf counts are used when present; a version 1 trace reports `stack_fallback`. A trace whose window length cannot form complete bins reports `supported: false`. With `--at-ms`, the selected span is shown beside the spans before and after, with functions that rise or fall, registry names and static neighbors from the merged harvest (static, not observed calls), and open questions. `--trace` takes a position among usable sessions or a digest prefix; the digest stays valid when more files are added. The MCP server offers the same as `trace_events`.

### Score brief actions by occurrence

```text
sledgehammer-discover review --project <project> --recordings <folder> --labels <labels.json> --json
```

`labels.json` is a private array of `{trace, t_ms, role, cohort, source, instant, uncertainty_ms, notes}`. `trace` is the session digest; `role` is `positive`, `matched_negative`, `confounder` or `unknown`; `source` is `marker`, `recollection` or `detector`; `instant` is `key_down`, `key_up`, `state_change` or `visible_confirmation`. Each function counts at most once per valid trial, in `[t, t+500 ms)` after against `[t-1 s, t)` before; a window straddling a boundary is left out, not the trial, so labels need not sit on the 100 ms clock. Trials overlapping an unfocused stretch, a load or a pause are dropped. Press and release labels of one action merge into the earliest unless one instant is asked for. `score` is the positive rate minus the highest control cohort rate, and `preceding` is the same comparison on the span before. Incomplete, overlapping, loading or out-of-focus trials and detector labels are dropped and counted; duplicate triggers merge. Without controls the status is `insufficient_controls`; one positive is `exploratory`; `can_certify` needs a scored result on leaf counts with at least five positives, all timed by markers, and at least five control trials. Labelled sessions must come from one build. Co-occurrence never shows a direct call or an execution count. The MCP server offers the same for one trace as `trace_occurrences`.

### Group repeated moments

`review --recordings <folder> --groups` searches every usable session of the build. Each 100 ms window becomes a vector of count divided by samples, weighted by inverse window frequency, so functions present everywhere weigh nothing. Adjacent spans are compared by cosine distance: a sustained transition must still hold one span later, and a burst is one window unlike steady surroundings. The two kinds are never mixed. Similar before/during/after profiles of one count type form groups, ranked by repeatability, specificity and independent support, each with an example and a contrasting interval. Single occurrences stay one-offs. Neighbours must be consecutive windows free of breaks, so a recording gap or an unfocused stretch is never a change. Without a selected EXE, only the build most sessions name is searched. Labelling (pending), confirming by held-out support (`held_out`), rejecting and splitting groups are library functions only; the CLI does not expose them yet. The reference detector above is unchanged.

### Optional companions

A recording may carry opt-in companions in its record directory, keyed by the trace's file stem as session ID: `visual.jsonl` (game-window frames with capture time, write time, reason kept and a file relative to the directory, plus gap records for focus loss, budget or a full queue), `paths.jsonl` (interned thread-scoped sampled paths with `null` for unresolved frames, counts per window and drop counters) and `state.jsonl` (field observations from permitted tools with previous and current values as observed). `analyze` reports counts only. References that are absolute, contain `..` or pass through a link are refused, as is any frame not marked as the game window. A missing or damaged companion is reported and skipped. Unresolved frames are never bridged into a call, and state changes stay separate from frames, which are observations about presentation. The capture side (Windows recorder) is not built yet; `sledgehammer_trace::companion` holds the formats, readers, the bounded queue that drops optional media first and `copy_into` for the completed run.

Both `index` and `run` use a single writer lock per project. If interrupted, check the PID in `.writer.lock` and confirm that no writer still owns the project before manually removing a stale lock. Then pass `--resume` to `run` to reuse verified module objects. A hard stop has no dedicated exit code yet. The library's `run_until` supports cooperative cancellation. Allow space for new revisions and objects, as the tool has no free-space preflight or persistent per-job queue yet.

## Explain offline metadata

Use `index` to create a local project and `search` to find an exact name or alias. If you have facts from a metadata reader, add them with `--observations <file>`. The `explain` command follows the reported relationships and returns JSON with or without `--json`.

## Try a content-only example

Run this from the repository root in PowerShell on Windows x64. It creates a temporary directory with a synthetic CSV and a copy of the discovery tool. The index reads the copy as data. The example supplies the two facts by hand because the indexer does not infer them from the CSV.

```powershell
cargo build -p sledgehammer-discover
if ($LASTEXITCODE) { throw 'Build failed' }
$tool = (Resolve-Path .\target\debug\sledgehammer-discover.exe).Path
$lab = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString())
$root = Join-Path $lab 'input'
[void][IO.Directory]::CreateDirectory($root)
$out = Join-Path $lab 'project'
$exe = Join-Path $root 'sample.exe'
$csv = Join-Path $root 'choices.csv'
$inputFile = Join-Path $lab 'facts.json'
Copy-Item $tool $exe
[IO.File]::WriteAllText($csv, "choice.10,action.read_entry,record.entry.7")
$build = (Get-FileHash $exe -Algorithm SHA256).Hash.ToLowerInvariant()
$pack = (Get-FileHash $csv -Algorithm SHA256).Hash.ToLowerInvariant()
$facts = @{
    schema = 'sledgehammer.observations/1'
    fixture = $false
    build = $build
    sources = @(
        @{ id='dialogue'; kind='content'; locator='choices.csv'; sha256=$pack
           reader='example'; version='1'; domain='quest' }
    )
    records = @(
        @{ id='r1'; source='dialogue'; subject='choice.10'; predicate='requests'
           object='action.read_entry'; scope='quest' },
        @{ id='r2'; source='dialogue'; subject='action.read_entry'; predicate='content_only'
           object='record.entry.7'; scope='quest' }
    )
}
[IO.File]::WriteAllText($inputFile, ($facts | ConvertTo-Json -Depth 5))
& $tool index $root --out $out --observations $inputFile --json
if ($LASTEXITCODE) { throw 'Index failed' }
& $tool explain --project $out --query 'choice.10' --json
& $tool explain --project $out --query 'record.entry.7' --json
```

Both queries should return `content_only` with the same two facts. The first starts at the choice and the second traces the destination back to that choice.

## Run and resume disk discovery

Use a separate, private output directory outside the installation. The input tree should remain unchanged throughout the run. If the tree contains more than one EXE, select the main one with `--exe`. The same worker and module size limits apply to `run` and `index`.

```text
sledgehammer-discover run <root> --out <project> [--exe <path>] [--observations <file>]
    [--workers N] [--max-bytes N] [--reserve-bytes N] [--resume] [--recordings <path> [--pilot-results <json>]] [--local-model <path>]
    [--baseline <project>] [--structure <v2.json>] [--baseline-structure <v2.json>] [--json]
```

Supplying `--baseline-structure` requires `--baseline`. Before each batch, the tool checks that the project volume has room for that batch's module input plus a reserve (default 64 MiB, `--reserve-bytes`). If there isn't room, it stops with exit 1 and leaves the active revision unchanged. Free space can still shrink after the check.

Press Ctrl-C to stop at the next batch or check. The tool exits with code 3, keeps completed module objects and releases the writer lock. The current import or analysis step may need to finish first. Run again with `--resume` to continue. A second Ctrl-C exits at once and can leave a stale `.writer.lock`.

The writer keeps `ledger.json` in the project directory. It lists jobs by ID (`decode:<module>`, `observations:<digest>`, `revision:<id>`, `deferred:<capability>`, and `structure_v2:<build>:<cache_key>` for resumable `decompile` batches), each with a rules version, the upstream jobs it was computed from, and a state: `pending`, `running`, `done`, `skipped`, `failed` or `deferred`. A changed version or upstream resets that job and its dependents, but not unrelated jobs. A job left `running` by a writer that died is put back to `pending` on the next run and counted as `index.requeued`. The ledger tracks progress only, and module objects and manifests stay authoritative. A damaged ledger stops the writer. Inspect it before removing it.

After [the example](#try-a-content-only-example), use a fresh output directory for the first pass. Repeat the same selection and observations with `--resume` for the second pass.

```powershell
$project = Join-Path $lab 'disk-run'
& $tool run $root --out $project --observations $inputFile --json
if ($LASTEXITCODE) { throw 'Initial disk run failed or was partial' }
& $tool run $root --out $project --observations $inputFile --resume --json
if ($LASTEXITCODE) { throw 'Resumed disk run failed or was partial' }
& $tool explain --project $project --query 'choice.10' --json
```

On the unchanged second pass, expect `resumed` to be true and `index.decoded` to be zero. The tool still reads inputs to verify their hashes. An EXE change creates a new build identity. Regenerate observations for the new build before supplying them again.

Read the active revision ID from `project.json`. Under `revisions/<revision>/`, keep `report.md` and `candidates.json` private. The candidates summarize up to 32 distinct choices with a `requests` fact in the supplied observations. Use `explain` to inspect individual paths. These are static claims from the input reader and cannot authorize exports. Without observations, the candidate list is empty and `counts` is null. With observations, `counts` covers every request subject, not only the 32 examples. It gives totals per outcome, distinct handlers and written fields, conflicting records, withheld exports, omitted examples, and which kind of observation (`registration` or `access`) would resolve the most open subjects.

With observations, `run` also derives native links from the main module. It stores them in `revisions/<revision>/trace.json` next to the supplied exchange, which stays unchanged. The file's digest is part of the revision identity and is checked on every read. `candidates.json` and `explain` query the combined view, and `candidates.json` gains `trace` counts (claims bound, ambiguous or unknown, roles bound, routes, writes and open links). Inferred object owners get placeholder names per handler, such as `quest_vm.h1930.arg0`, because handlers of one registry may take different types. A position that handlers only write through is kept as a `write_only` candidate and never bound, since an output buffer looks the same. A helper called by several handlers has its writes attributed to each calling handler. When the evidence can't pick a registry or an object argument, nothing is derived and the choice stays `missing_route` or `handler_only`. The library module `trace` holds the steps. `infer_bindings` matches content selectors to a registrar by key overlap, with held-out and random controls. `infer_roles` picks the object argument by agreement across a registrar's handlers. `derive` joins routes and object writes and returns open links with reasons. Each step returns `unknown` or `ambiguous` rather than guess. See `crates/sledgehammer-discover/tests/choice_trace.rs` for a synthetic end-to-end example.

| Exit | Meaning | Next step |
| --- | --- | --- |
| 0 | Completed | Open `report.html`. |
| 1 | Blocking input, verification or storage error | Fix the cause and repeat with `--resume` if the project contains checkpoints or an active revision. |
| 2 | Partial result | Check the report warning, skipped recordings, failed modules, deferred work and review decisions. |
| 3 | Interrupted | Resume with the same inputs and `--resume`. |

The `--recordings` and `--local-model` flags each require a value. `--local-model` is reported as deferred and its path is never opened. `--recordings` imports existing traces and harvests once the disk revision is active, exactly as `analyze` does below. A failed import leaves the disk revision in place and exits 2 with `recordings_error`.
