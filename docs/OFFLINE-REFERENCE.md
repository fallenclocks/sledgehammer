# Offline projects: reference

How a run behaves inside, the format for facts from other readers, and matching registry keys. To index a game and read the report, use [the guide](OFFLINE-INDEX.md).

## Run or reopen a project

The CLI and Desktop can call the same developer library function, `sledgehammer_discover::offline::run(&options, cancelled, progress)`. `offline::Options` owns the installation root, separate project output, index limits, executable and observation selection, optional recording and experiment paths, and review inputs. Set `resume` to reuse an existing project. Reopening a saved investigation only reads the active report. It does not start a new run or silently import fresh recordings.

A run reports indexing, import, comparison/review and publishing in order. Optional stages may have no inputs. The done event follows atomic replacement of `report.html`. Check `Outcome.run.partial` even when the function succeeds. The result also includes the active disk revision, the stable report entry and the immutable snapshot manifest. A single writer lock spans disk processing, recording import and publication. Cancellation is cooperative at batch and stage boundaries and while writing pages. Large imports may finish before cancellation takes effect. An interrupted attempt leaves completed module checkpoints for an explicit resume. A disk revision or import may already have advanced while the previous report remains on disk. Verify the revision and import before using that report as current evidence.

During a recording refresh the writer temporarily backs up the previous private import on the project volume. Leave room for a copy of the saved session list, combined harvest and summary. Cooperative cancellation or a publication error restores these files and the pre-import ledger while the writer lock is held. With the same disk revision the previous investigation is usable again after rollback. Readers may report stale inputs while replacement is in progress. A disk revision change, forced termination, OS crash or storage failure can still require an explicit resume and fresh import. Standalone recording analysis continues to update its saved import immediately.

Each successful run adds a private `offline_run` object with schema `sledgehammer.offline-run/1` to the snapshot manifest. It records tool version, build, disk revision, canonical observation and derived trace digests, fresh import digest, resource policy, enabled stages and final partial status. `inputs_sha256` binds the exact supplied experiment, review and related input bytes. Use `run --engine-pack <pack.json> --directions <directions.json>` or the corresponding library options to validate and fingerprint either file independently. This step never applies pack recipes, launches a program or performs the recorded actions. The digests identify the supplied files. They make no claim that a recording was produced with them. A different experiment can reuse the same disk revision and still yield a distinct report. These pins stay out of the shareable aggregate counts.

## The report

This goes on from [the example in the guide](OFFLINE-INDEX.md#open-a-private-discovery-report). The refresh command is `& $tool @runArgs`. For unattended use it needs no browser, server, game session or model. Open `$out\report.html` later in Edge, or double-click it in Explorer. Keep its `reports` directory alongside it. The viewer reads local scripts in small batches, with no network requests. Large searches show progress until all matching pages have been checked. Clear filters to leave a linked selection.

* **Catalog** searches every page by name, alias, key, local address or evidence. Filter by module, kind, source, evidence tag or stack/leaf activity. Open a finding and use **Find references to this key** to see incoming relationships. A function's source marks where it first entered the union. The evidence tags describe overlaps. Use the activity filter for sampled disk candidates.
* **Recording coverage** compares the main EXE with verified traces and harvests. Each relative location counts once within the build and module. Session details separate disk, paired and other same-build context. Open a session's windows or moments, search by elapsed time such as `01:12.`, and follow linked locations. Leaf hits measure the innermost sampled game function. Whole-stack hits include callers. A missing terminal marker, damaged tail and internal gaps are separate conditions. A static transfer cannot establish execution. No coverage fraction measures how much of the game is understood.
* **Review** includes all typed request subjects, supporting and conflicting observations, derived inferences and withheld reasons. Supply `--observations <file>` to include a verified exchange. Saved local model proposals for the build are audited against current facts and remain suggestions. To include the existing independent review checks, supply `--selection <entries.json> --review <review.json>` and optionally `--names <book>` as for `export-review`. These must match the current build and revision. Nothing in this viewer authorizes a binding.
* **Build diff** appears when `run` is given `--baseline <baseline_project>` (optionally paired with `--structure <current_v2.json>` and/or `--baseline-structure <baseline_v2.json>`). It classifies compared functions and fields into five epistemic buckets: **Independently reviewed** (`verified: true` on the current build via `export-review`), **Corroborated static (unverified)** (clean static correspondence across builds with `verified: false`, since agreement across builds or between native CFG/flow and decompiler P-Code is not independent verification), **Changed** (shifted offset, width, value kind or site layout, including `disp8` to `disp32` crossings), **Ambiguous / conflicting** (competing correspondences, phi alternatives or same-offset decoy collisions), and **Unknown / unavailable** (missing function/site, timeout, unsupported, incomplete or unavailable decompiler batch). Baseline review records are shown for history only with a warning that approvals are not carried forward automatically (`approval_carried_forward: false`), so independent `export-review` is required on the current build. In `counts.json`, `struct_diff` records aggregate integer counts only (`matched_functions`, `shifted_fields`, `disp8_to_disp32_crossings`, `ambiguous_functions`, `unavailable_functions`, `prior_reviews_not_carried_forward`, and per-bucket integer totals), with no private addresses, names or notes.
* **Run details** lists timings, indexed module sizes, disk counts by module, analysis limits and reasons for skipped or failed work. The counts-only link opens the one shareable file. Keep paths, CLI output, recordings, manifests and all other report files private.

The disk pass activates its revision first. A successful report checks that revision and any fresh recording digest before replacing `report.html` atomically. Omitting `--recordings` makes a disk-only report even when an earlier import is saved. On a failed recording import, inspect the warning, correct the folder and repeat with `--resume --recordings <folder>`. Other builds stay excluded. A cancelled or failed report leaves the last entry point usable even if the active disk revision has advanced.

Each completed refresh retains a separate `reports/snapshot-*/` folder. Open its `index.html` for that historical result. Retained reports consume disk space. To archive a snapshot, copy its entire folder and verify the copy before removing a superseded snapshot. Keep the folder referenced by the current `report.html`.

For machine use, read `report.manifest` and `report.counts` from the single JSON response. The private `manifest.json` lists pages in `sledgehammer.explorer/1` format. Each local data file contains a JSON array wrapped in literal `window.receive(` and `);`. Strip those delimiters and parse JSON without executing JavaScript. Ordinary records carry kind, module, key, label, source, status, activity, detail and links. Pages with `encoding = edges` share kind, module, source and catalog. Calls store `[caller_rva, target_rva]` and globals store `[owner_rva, global_rva, is_write]`. Their key is `kind:index`, where the zero-based index is `first` plus the row offset, with `@<catalog>` appended for a harvest. A global reference without a known write may be an address taken or a read. Earlier harvests may lack write tracking.

## Leave out siblings, or add an engine pack

For a narrow first pass use `--exe-only` with an explicit executable under the input root. This leaves siblings such as launchers and unrelated DLLs out of the inventory. Omit the switch for normal folder indexing.

From an extracted profile bundle, choose a new private output and replace the sample paths.

```powershell
.\sledgehammer-discover.exe run 'D:\Games\RDR2' --exe RDR2.exe --exe-only --out 'D:\Research\Story' --engine-pack .\profiles\rage-ext\engine-packs\rage.json --directions .\profiles\rage-ext\run-directions\rdr2-story.json --json
```

The metadata files provide checked context for the [offline Story Mode check](DESKTOP.md#open-from-home). No game input is sent.

## Index a program that is scrambled on disk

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

## Import existing recordings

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

## Input contract

Use UTF-8 JSON without a byte order mark. Source paths use forward slashes, are relative to the installation and must match inventory entries. Supply the lowercase SHA-256 of the entire selected EXE as `build`. Each source has its own file digest, reader, version and domain. Give each source and record a unique local ID. The importer normalizes the IDs and keeps the source of every fact.

| Source kind | Predicates | Required identity |
| --- | --- | --- |
| `content` | `requests`, `content_only` | Same package digest and domain for a choice and its action |
| `content` | `uses_selector` | Hex selector as object, registry and width such as `quest_vm.u16` as scope |
| `registration` | `routes_to` | Selector as subject, same domain and registry scope, target in the indexed source module |
| `access` | `calls`, `reads`, `writes` | Source module digest as scope, module-relative subject and a module-relative destination or typed field |

Write addresses as the full module SHA-256 followed by `+0x1020`, fields as `quest_instance+0x28:u16` and selectors as hex strings. Widths are `u8`, `u16`, `u32` or `u64`. Display text and unknown predicates never establish routes.

Queries are exact and case sensitive. For reverse queries, copy the canonical spelling from the forward result. Competing routes can yield `ambiguous`. A supported path describes reported static evidence only. It cannot establish execution, verify a reader's claim or authorize a binding. Queries stop at 16 levels or 1,024 inspected edges and label incomplete results `truncated`.

## Export observations from FableExt

FableExt's developer command `fablex observations export <root> --exe <main.exe> --out <file> --rules <rules.json>` reads supported `.bxml`, `.str`, `.slt` and `.zip` members with the game closed and writes a private exchange outside the game folder. Pass that file to `index` or `run` with `--observations`. Files that no Sledgehammer reader opens, such as packages, string tables and databases, are hashed only when the exchange names them, and each digest is checked again before activation. Files no exchange names stay skipped. Sledgehammer does not depend on FableExt: any reader that writes the same envelope works, and the tests read a normalized example without it.

The exchange schema is pinned to major version 1. `sledgehammer.observations/1.1` adds an optional `member` to a source: the archive member path inside the package named by `locator`, whose digest is the package's. Members are checked like locators, so `..`, absolute paths, drives and backslashes are refused. Another major version, or a minor newer than 1.1, is reported as unsupported and nothing is activated. Adapters only report content facts. They cannot report `routes_to`, `calls`, `reads` or `writes`, so a choice from FableExt alone stops at `missing_route` or `content_only`.

## Storage and retries

Pass the observations file on every run that should include it. Omitting it creates a disk-only revision. A failed import leaves the previous project active.

The active revision stores canonical metadata in `revisions/<revision>/observations.json`. Offline queries recheck its digest and recorded sources against the project. Keep the project, input and query results private. Share only the counts in `summary.json`.

## Match external registry keys

Use `match-keys` to compare two local JSON arrays without opening an installation or changing a project. Each file must be regular, at most 16 MiB and reachable without symbolic links. Each request can include up to 50,000 rows and 100,000 keys. Keep both files and the JSON report private.

Save these synthetic rows in `rows.json`. Use a distinct `domain` for each registry in each build. The same numeric ID can mean different things in different domains. Use one `width` per domain, either 32 or 64 bits. The `handler` is a numeric token that identifies the target.

```json
[
  {"domain":"quest","width":32,"id":42,"handler":100},
  {"domain":"journal","width":32,"id":42,"handler":101}
]
```

Save the matching source record in `keys.json`. Supply an `exact` numeric ID only when the source directly associates it with that name. Otherwise omit `exact`. Set `source` to the original record ID. Only `observed` keys without `exact` participate in hash inference.

```json
[
  {"domain":"quest","source":"dialogue","origin":"observed","name":"open_entry","exact":42}
]
```

```powershell
sledgehammer-discover match-keys --rows rows.json --keys keys.json --json
```

The `matches` array follows the order of the rows. The quest row has an `exact` match for `open_entry`. The journal row stays `unknown`. Observed exact IDs take priority. A hash-only match is a `candidate`, and competing interpretations may be `ambiguous`.

To inspect a match, use its zero-based `evidence` index to find the source records in the report's `evidence` array. The `trials` array shows each algorithm's training matches, held-out matches and overlaps with synthetic control IDs. Generated spellings (`generated`) and model guesses (`model`) are diagnostic only. This command prints JSON even without `--json` and never exports a binding or writes a name book.

For each domain, the matcher sorts distinct eligible IDs and reserves every third ID for validation. Literal IDs and IDs with conflicting handlers are excluded. A source can contribute to support only once. The matcher requires at least three training hits and one held-out hit. Their sum must exceed the largest overlap across all compatible algorithms and 16 independently generated sets of unrelated IDs of the same size and width. This screening rule cannot establish that a name is correct.

To run the standalone synthetic check on Linux or Windows, use `cargo test --locked -p sledgehammer-known-answer --test external_keys -- --nocapture`. The test compares full, withheld and empty vocabularies with a separate numeric registry. It does not read a game installation.

## Localized text in desktop Evidence

Browse keys searches key names and observed `display_text` messages without regard to case.
A message match shows the full direct record count for that key. Text-only keys appear
in the Localized text group. Open a key to page through path evidence first, then
messages sorted by locale and record ID. Inspect a message for its locale and source.
The text documents content only. It establishes neither routing nor execution and
adds no support to path conclusions. These messages stay in the local desktop view
and are excluded from CLI and MCP explanation packets.

Use All, Functions or Text to narrow the directory before paging. Text includes
keys that also have path evidence. Functions includes both ends of observed calls,
counting a self-call once per key. Select a main executable location and choose
Look up function to see incoming callers and outgoing callees by relative address.
Explain key follows the key's path evidence separately.
