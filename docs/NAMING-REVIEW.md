# Checking suggested names

How to compare names that a model suggests, audit a single suggestion, and turn checked entries into review candidates. You need [an indexed project](OFFLINE-INDEX.md) first.

## Compare naming suggestions

Open **Naming pilot** in the private report. Choose **Suggested in either pass** to skip paired abstentions or **Different claim levels** to find changes between passes. Each card shows a reason, supporting and contrary evidence, an alternative explanation and a next check. Click a citation to highlight its fact, then follow the linked local record. Search by subject, label or tag. The catalog shows contextual suggestions under the original function label. A suggestion changes neither the name book nor any binding.

Rate each pass independently as correct, incorrect or unresolved. Use **Download review** to save your private notes, ratings and visible review time. **Load review** resumes a saved file only when the build, revision, recording import, results and ordered subjects match. The browser starts with blank ratings on reload. Suggestion counts measure coverage within the sample. Accuracy requires independent review.

### Prepare a comparison

Start from a successful run with recordings. These commands use the variables from [the report example](OFFLINE-INDEX.md#open-a-private-discovery-report). Work in a new private folder outside the installation.

```powershell
$packets = & $tool pilot-prepare --project $out --recordings $recordings --per-group 12
if ($LASTEXITCODE) { throw 'Pilot preparation failed' }
$study = $packets | ConvertFrom-Json
$packets | Set-Content study.json -Encoding utf8
foreach ($arm in 'direct','context') {
    $study.$arm | ForEach-Object { $_ | ConvertTo-Json -Depth 8 -Compress } |
        Set-Content "$arm.jsonl" -Encoding utf8
}
```

The pipeline combines the main disk index and matching harvests with verified leaf samples. It excludes starts with a name or hash placeholder. It selects equal groups in priority order from locations with a sole-owner text and a static global write, other sole-owner text, a direct neighbor with a text registration, and call relationships without text, slots or global references. Sampling is deterministic by build and relative address. Reduce `--per-group` (1–64, default 12) if any group is too small. Equal allocation overrepresents rare evidence. A sampled location can have an uncertain boundary.

Give each evaluator only its own JSONL file and the same instructions. Each row contains an opaque subject and facts shaped as `[id, kind, summary]`. Direct evidence includes structure and coarse topic cues. Context adds sample counts, shared globals and selected one-hop neighbors. Cues come from a fixed vocabulary and may be ambiguous. Original text, addresses and local links stay in the project. Keep all packets and answers private. The CLI makes no model requests in this workflow.

Ask for an ordered JSON array in each of `direct-answers.json` and `context-answers.json`. Use a narrow role only with specific direct evidence beyond counts. Use a subsystem when only a topic is supported. Otherwise abstain. Cite only distinct fact IDs from that subject and pass. Require an alternative and a discriminating check. The three allowed statuses are `inferred_role`, `subsystem_only` and `unknown`. Use a null label for unknown. Labels allow 80 characters, reasons 400, alternatives and checks 200 each, and up to eight tags of 32 characters each.

```json
{"id":"P01","status":"unknown","label":null,"tags":[],"support":[],"against":[],"reason":"Counts alone do not identify the work.","alternative":"This may be a shared helper.","next_check":"Compare the arguments passed by independent callers."}
```

### Attach and refresh

Supply the actual model, effort and elapsed seconds for the two passes. When resuming in another shell, reload the original `study.json`. Never attach older answers to a new study.

```powershell
$study = Get-Content -Raw study.json | ConvertFrom-Json
@{
    schema = 'sledgehammer.pilot-results/1'
    digest = $study.digest
    per_group = $study.per_group
    model = Read-Host 'Model'
    effort = Read-Host 'Effort'
    elapsed_seconds = @{
        direct = [int](Read-Host 'Direct seconds')
        context = [int](Read-Host 'Context seconds')
    }
    direct = Get-Content -Raw direct-answers.json | ConvertFrom-Json
    context = Get-Content -Raw context-answers.json | ConvertFrom-Json
} | ConvertTo-Json -Depth 8 | Set-Content answers.json -Encoding utf8
& $tool @runArgs --pilot-results answers.json
```

Publication rebuilds the study and checks its digest, subjects, claim shapes and citations. The digest binds the evidence. It cannot authenticate the evaluator or establish correctness. The project retains validated answers in `pilots/`. A later `run --resume` with the same revision and recording import rechecks those answers automatically. A different revision, changed import or disk-only refresh leaves them out. Use a historical snapshot to review an older pilot. The separate `name-local` workflow remains available for a loopback model.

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

Every locator must resolve uniquely to the selected target. A registration reference must identify the handler; [`registered_name`](REGISTERED-NAMES.md) does this from the name alone. A reference to the shared registrar fails if it resolves elsewhere. Data must be outside code and known vtables. Vtables require RTTI evidence. A `field_offset` accepts `field_disp` and displacement-width-resilient `field_insn` signatures and requires `owner` and `scalar` matching an observed span in the main module. Scalar storage labels are `u8`, `u16`, `u32` or `u64`. A conflicting overlapping span blocks the entry. Use `synth-locators` to synthesize orthogonal multi-locator candidate sets validated via `locator_review`, and `patch-diff` for decompiler-backed patch-day repair that fails closed on ambiguity or competing offsets; see [signature disagreement](AGREEMENT.md).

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
