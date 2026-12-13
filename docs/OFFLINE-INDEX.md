# Explain offline metadata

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
    [--workers N] [--max-bytes N] [--reserve-bytes N] [--resume] [--recordings <path>] [--local-model <path>] [--json]
```

Before each batch, the tool checks that the project volume has room for that batch's module input plus a reserve (default 64 MiB, `--reserve-bytes`). If there isn't room, it stops with exit 1 and leaves the active revision unchanged. Free space can still shrink after the check.

Press Ctrl-C to stop at the next batch or check. The tool exits with code 3, keeps completed module objects, releases the writer lock and leaves the active revision unchanged. Run again with `--resume` to continue. A second Ctrl-C exits at once and can leave a stale `.writer.lock`.

The writer keeps `ledger.json` in the project directory. It lists jobs by ID (`decode:<module>`, `observations:<digest>`, `revision:<id>`, `deferred:<capability>`), each with a rules version, the upstream jobs it was computed from, and a state: `pending`, `running`, `done`, `skipped`, `failed` or `deferred`. A changed version or upstream resets that job and its dependents, but not unrelated jobs. A job left `running` by a writer that died is put back to `pending` on the next run and counted as `index.requeued`. The ledger tracks progress only, and module objects and manifests stay authoritative. A damaged ledger stops the writer. Inspect it before removing it.

After the PowerShell example above, use a fresh output directory for the first pass. Repeat the same selection and observations with `--resume` for the second pass.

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
| 0 | Disk work completed | Inspect the active revision. |
| 1 | Blocking input, verification or storage error | Fix the cause and repeat with `--resume` if the project contains checkpoints or an active revision. |
| 2 | Partial result | Check `index.failed` and `deferred` in the JSON response. The completed disk pass remains searchable. |

The `--recordings` and `--local-model` flags each require a value. `--local-model` is reported as deferred and its path is never opened. `--recordings` imports existing traces and harvests once the disk revision is active, exactly as `analyze` does below. A failed import leaves the disk revision in place and exits 2 with `recordings_error`.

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

## Read evidence packets and audit proposals

Four read-only commands return bounded packets (`sledgehammer.evidence/1`) tied to the active revision: `evidence --query <key>`, `inspect-struct --owner <name>`, `function-evidence --function <sha256>+0x<rva>` and `slice --exe <game.exe> --function ... --site 0x<rva> [--direction definitions|uses]`. Each packet carries the revision, build, status (`ok`, `unknown` or `limited`), items, a total and a `next` cursor. Pages hold 8 items by default and at most 40. Treat cursors as opaque. Reuse one only for the same command, subject, and filters. Page size can change. A prior revision gives `stale_cursor`. A different query, modified offset, or old two-part cursor for this revision gives `bad_cursor`. Restart from the first page in either case. Every fact is marked `supplied` or `derived`. The MCP server lists the same tools when started with `--project <dir>`.

`audit --project <dir> --proposal <proposal.json> [--exe <game.exe>] [--critiques <c.json>]` checks one naming proposal without a model (`sledgehammer.audit/1`). It checks the subject's build, cited fact IDs and their sources, copied or model-made evidence, duplicate selectors, field claims against the subject's observed accesses, and, with the module bytes, a `fn(...)` signature against the Windows x64 argument registers (RCX, RDX, R8, R9 or XMM0 to XMM3 by position). Each issue is either a proven contradiction or missing evidence and lists the differing fact IDs or byte sites. Critiques from optional critic passes can only keep or worsen the outcome, and one that cites an unknown fact is rejected. The best outcome, `consistent_with_packet`, never approves export or sets a signature. The MCP tool is `audit_consistency`. A secondary module must be indexed. Supply that module's exact bytes for a signature check. Missing subject bytes leave a signature under review. A critique must cite distinct, relevant facts from the active revision. Content records must belong to the same domain and pack along the request path, and an inferred role requires direct support.

Use `audit --contracts <pair.json>` with the other audit flags, or pass the same JSON as `contracts` to MCP. Supply the canonical `subject`, active project `revision`, positive `contract_revision`, and two objects named `reviewed` and `proposed`. A complete example of one side follows.

```json
{
  "receiver": {"instance": "Example"},
  "parameters": ["ptr", "ptr"],
  "return_transport": {"output": {"index": 1, "value": "f32"}},
  "lifetime": "call",
  "thread": "main",
  "phase": "update",
  "error_path": "infallible",
  "state_effect": "read_only"
}
```

This shape corresponds to `fn(ptr, ptr) -> void`. The receiver occupies slot zero. Replacing the output with `{"direct":"f32"}` contradicts that contract. An omitted dimension stays unknown even if both sides omit it. Without a pair the audit checks the naming proposal alone. Comparing declarations cannot establish that a reviewer is independent or that runtime behavior matches the declarations.

`name-local --project <dir> --exe <game.exe> --model <name> --base-url http://127.0.0.1:<port>/v1` is optional. It asks a local OpenAI-compatible server (`POST <base>/chat/completions`) to label every function of the main module. Functions are queued in a fixed order, with the richest context first. Each one gets a bounded packet of observed facts with opaque IDs (`--max-context`, 16 KiB by default), including the content actions and requests that reach it. The answer must match a strict schema (`subject`, `status` of `inferred_role`, `subsystem_only` or `unknown`, `label`, `tags`, `support`, `against`, `alternative`, `next_check`), cite only packet IDs and match the subject. Extra keys, tool calls and invented references are rejected and count as failed attempts. Each accepted answer is run through `audit` and checkpointed under `<dir>/naming/`, keyed by build, subject, packet digest, prompt schema, model and settings.

On resume the worker validates the checkpoint key, subject, proposal shape and citations against the current packet. It reruns the deterministic audit locally and replaces an outdated verdict without another model request. A corrupt or mismatched checkpoint returns to the queue and obeys the current budget. Request context follows the same domain and package boundaries as the audit. Failed jobs are retried on the next run. `naming/progress.json` keeps the totals: queued, processed, abstained, deferred, failed, cached, kept (a stronger name from `--names`), unresolved (no context) and remaining. Only loopback hosts are accepted, redirects are refused and one worker runs. An optional bearer token comes from `SLEDGEHAMMER_LOCAL_MODEL_KEY` and is never logged. If nothing is listening, the run stops at once and the queue stays pending. Ctrl-C stops before the next request and exits 3. Answers are proposals for review. They never become facts, certify a role or set a signature.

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

## Produce private review candidates

Run `export-review` on an existing project. The command writes one private JSON bundle to stdout. It never installs anything, changes the project, updates a framework table, or emits callable pointers. Use a fresh destination outside the installation and repository if saving stdout. The bundle includes signatures and review notes, so keep it local.

```text
sledgehammer-discover export-review --project <project> --exe <main.exe>
    --selection <selection.json> --review <review.json> [--names <book.json>]
```

1. Prepare UTF-8 selection JSON with schema 1. Copy `build` from the active manifest's `main_sha256` and `revision` from its `revision`. Include 1–256 entries. Each needs a stable lowercase dotted `id`, `kind`, unsigned numeric `expected` (RVA or byte offset), and 1–16 `signatures` in the scanner's existing format. Keep an ID stable when the location or display name changes. Optional `aliases` are descriptive only. Supply an optional `previous` array of objects with `id`, `kind`, `expected` and `contract_revision` for a location diff. Prior entries cannot fill missing approvals or locations.
2. Have a reviewer check the exact file and independently verify the role, alternatives and use contract. Compute SHA-256 of the selection file's actual bytes, including its final newline. In PowerShell use `(Get-FileHash $selection -Algorithm SHA256).Hash.ToLowerInvariant()`. Any edit requires another review. Keep decisions separate from proposals. The digest binds the inputs but does not authenticate the reviewer.
3. Supply a second document shaped like this synthetic example. Replace the placeholder digest. For generated fixtures use `independent_fixture`. For an independent human review use `independent_review`. Neither a model suggestion, a name grade, an incidental trace hit nor a UI label constitutes independent review. If a name book is supplied, it must match the selected build. Its aliases and grades never confer approval.

```json
{
  "schema": 1,
  "selection_sha256": "<exact selection SHA-256>",
  "decisions": [{
    "id": "demo.counter",
    "reviewer": "fixture-maintainer",
    "contract_revision": 1,
    "decision": "approve",
    "basis": "independent_fixture",
    "rationale": "The generated answer key identifies the counter.",
    "alternatives": "The display copy belongs to a different location."
  }]
}
```

Every locator must resolve uniquely to the selected target. A registration reference must identify the handler. A reference to the shared registrar fails if it resolves elsewhere. Data must be outside code and known vtables. Vtables require RTTI evidence. A `field_offset` accepts only `field_disp` signatures and requires `owner` and `scalar` matching an observed span in the main module. Scalar storage labels are `u8`, `u16`, `u32` or `u64`. A conflicting overlapping span blocks the entry.

For a `function`, put the naming audit's `proposal` and the `proposed` contract in the selection entry. Put the separate `reviewed` contract in its decision. Use the canonical subject with lowercase module digest and uppercase RVA digits. This first version handles simple instance writes returning void and read-only wrappers with an explicit float output pointer. It checks receiver-relative accesses, cited fields, output destination and width. A four-byte access alone cannot prove float semantics. The independent reviewer must establish the type and behavior. Other transports, incomplete graphs and unresolved counterevidence are withheld. See the generated cases in `tests/export_review.rs` and `tests/choice_trace.rs` under the discovery crate.

The `sledgehammer.review-candidates/1` result separates candidates, their approval records, rejected reasons and a per-ID diff. A moved entry takes precedence over a changed revision in the diff. An unselected ID is never a deletion instruction. Exit 0 means every selected item passed, 2 means some or all were withheld, and 1 means invalid input or a blocking failure. Treat the bundle as developer evidence only. FableExt remains authoritative for its own table.

### Rehearse a patch with generated data

With Python 3.10+, Rust and an adjacent FableExt checkout supporting
`addrlib preview-review` and digest-based `patch --old-exe` selection, run
from the Sledgehammer checkout on Windows:

```powershell
py -3 scripts/check-reviewed-patch.py --fable-ext ../fable-ext
```

Use `python3` on Linux. The driver creates a temporary directory, generates
three synthetic images and reviews, and checks the converted tables against
a separate answer key. It also runs validation, scans, read-only patch previews
with automatic repair disabled, the Lua tests and mock quest replay.
The B to C comparison retains A and B. With missing or tied Steam IDs, the
previous EXE selects B by SHA-256. Without that file, multiple plausible
predecessors are an error. A unique latest Steam build still works on its own.
The images are read as data. No game, installed table or live process is used.
A rejected stale build is an expected control. A missing test or an unexpected
CLI exit fails the rehearsal.

For the standalone exporter drill, run
`cargo test --locked -p sledgehammer-discover --test patch_review -- --nocapture`.
The getter replaces the old setter in B. Only the field moves in C.
Located counts include uniquely located candidates subsequently blocked.
Missing and ambiguous signatures count as unresolved. Any wrong accepted
role fails the test.

Frameworks that have pending review decisions can call
`sledgehammer_scan::resolver::resolve_with_holds` with the exact build SHA-256,
anchor fingerprint, table revision and held IDs. A scope mismatch fails the
whole pass. A held ID cannot use a stored offset, cached result or fresh scan.
Active holds leave the ordinary cache untouched. The caller must supply the
correct image digest and retain the holds across calls. The existing
`resolve` entry point has no review policy.
