# Evidence and investigation workflow

Sledgehammer keeps a private record of what was observed, what a model inferred and what a separate reviewer accepted. A sampled function may appear while a menu is open because it draws text, handles input or runs every frame. Even a repeatable association does not prove a particular role, layout, ABI or gameplay ID.

## Prepare the queue

Run the [offline report example](OFFLINE-INDEX.md#open-a-private-discovery-report) with the game closed and a matching recording folder. Keep the installation and recordings unchanged during a run. The following commands use that example's variables. Use the Windows x64 release build.

```powershell
cargo build --release --locked -p sledgehammer-discover -p sledgehammer-mcp
if ($LASTEXITCODE) { throw 'Build failed' }
& $tool @runArgs
$first = & $tool investigate --project $out --limit 5 | ConvertFrom-Json
if ($first.next) { & $tool investigate --project $out --cursor $first.next }
if ($first.items.Count) { & $tool investigate --project $out --function $first.items[0].id }
```

Open **Investigations** in `report.html`. It lists unnamed locations with verified leaf activity in the main executable. Rule names and hash placeholders stay in the catalog. The queue combines the main disk index, matching harvests, sample records and typed observations. It excludes model-authored observation sources. Supplied routes and field accesses are distinguished from derived links. See [reader interfaces](READERS.md) to add a metadata source. The JSON Lines reader handles explicit declarations only. Packed archives need a supported reader.

The queue prioritizes locations with typed observations and rare referenced text. A direct cue means either a topic from a text with a single known owner, or a supplied registration route or field access in the packet. A single owner in the available data does not guarantee uniqueness in the game. Counts, shared text, call neighbors and sampling alone are insufficient for model dispatch. The bounded packet includes up to five texts, three globals, four candidates per neighbor kind and eight typed observations. The catalog preserves additional facts. Check the original links privately.

`investigate` reads the published report, checks its manifest and selected page digests and verifies the active revision and import. It returns up to 16 subjects and an opaque cursor. Use a new cursor after a refresh. Evidence IDs are local to a packet. Digests detect accidental substitution and stale inputs. They do not authenticate a person or a local file author.

## Give a model read-only access

Use this separate stdio server for research. Its operator selects the project at startup. The server has no executable, live connection, name book, arbitrary file tool or export function.

```powershell
$mcp = (Resolve-Path .\target\release\sledgehammer-mcp.exe).Path
& $mcp --research-only --project $out
```

The client can call `investigate` with `limit`, `cursor` or a build-scoped `function`. It can call `plan_test` with `function`, `hypothesis` and `alternative`. The output recommends what to observe and when to stop. Model hypotheses never become facts. A separate operator can enable scoring for **one fixed plan** at launch.

```powershell
& $mcp --research-only --project $out --recordings $recordings --comparison $plan
```

`compare_recordings` takes no arguments and checks the plan read at startup against the active recording import. It refuses a model-supplied replacement. A client or agent with separate shell access may have more capabilities. Keep research access isolated. Do not send raw private game material to an external service.

For [training-only discovery](DIFFERENTIAL.md), start a separate server with `--differential <training.json>` in place of `--comparison <plan.json>`. This enables `diff_traces` with no arguments. Keep the training project and its imported folder free of test recordings. The server allows one mode at a time. The complete report can include test-session activity, so give the investigator a training-only snapshot until the prediction is frozen. The [structure guide](STRUCTURE.md) covers call relationships, provider limitations and annotation exchange.

The operator can also pass optional read-only triage and analysis artifacts at launch:

* `--patch-report <report.json>` enables `triage_conflicts`, returning bounded `sledgehammer.mcp-triage/1` packets for `needs_attention` entries only, with zero raw game bytes, byte patterns, strings or pseudocode.
* `--struct-diff <diff.json>` enables `inspect_struct_diff`, returning bounded paged slices of `sledgehammer.struct-diff/1` (paged `sledgehammer.mcp-struct-diff/1` responses with `static_agreement_is_not_verification: true`).
* `--object-graph <graph.json>` enables `inspect_object_graph`, returning bounded paged slices of `sledgehammer.object-graph/1` across `structs`, `globals`, `pointer_edges` and `abi_drafts` (paged `sledgehammer.mcp-object-graph/1` responses with `verified: false` and `draft_only: true`).

At startup, `sledgehammer-mcp` enforces link-checked regular files at or below 16 MiB, exact schema and project build-digest matching against `--project`, and epistemic invariants (such as rejecting carried-forward approvals in `struct-diff`, non-draft flags in `object-graph`, or mismatched `needs_attention` counts in `patch-report`). Every tool call rechecks project revision and import identity, aborting if inputs changed on disk. No write, patch-apply, live-session (`live_promote_watchpoint`), or ID-approval tools exist in research mode.

## Test an association

1. Select a specific observable outcome. For example, compare opening a map with staying in place and opening another screen. Match the starting state and vary the order.
2. Use discovery sessions to choose candidate and rival locations. Record the prediction, threshold and rejection criterion before collecting the held-out session. Keep the test recording unavailable to the investigator during selection.
3. Label success, matched negatives and confounders independently of the sampled functions. Collect at least five usable trials of each role in each split. Keep interrupted attempts separate. Only use supported single-player recording workflows.
4. Run the [comparison](COMPARISONS.md) and inspect failures, dropped trials and scores. Both locations need actual leaf hits in each split. A repeated association needs a separate check of the resulting state before attributing a role. File digests alone cannot prove independence or blinding.

```powershell
& $tool compare --project $out --recordings $recordings --plan $plan
& $tool @runArgs --comparison $plan
```

The comparison is included on refresh only when supplied. Preserve the snapshot if you need that exact result. For model research before an independent capture, use the discovery project alone.

## Optional overnight proposals

The ordinary run never contacts a model. Use a trusted, local OpenAI-compatible chat server for the optional investigator. The worker sends closed-vocabulary cues, aggregate facts, subject and provenance identifiers. It does not send the report, raw strings or recordings. The worker neither launches a model nor performs gameplay actions. The existing `name-local` command remains separate and uses typed project observations.

Save a private UTF-8 JSON file outside the installation. Replace the model name and port with your local settings.

```json
{"model":"example-local","base_url":"http://127.0.0.1:1234/v1","timeout_ms":120000,"attempts":2,"workers":1,"budget":20}
```

```powershell
$config = 'D:\Research\investigator.json'
& $tool @runArgs --investigator $config
$runExit = $LASTEXITCODE
Get-Content -Raw (Join-Path $out 'investigator\progress.json') | ConvertFrom-Json
```

* The budget limits requests including retries. Zero allows cache-only review. Omitting the budget permits all eligible jobs. Use a bounded pilot first. Start broader work only after measuring accuracy on independently labeled samples.
* Progress is checkpointed after completed requests and periodically during cache scans. `visited` counts queue positions. `remaining` counts deferred and failed work among visited positions. Ctrl-C leaves completed checkpoints and the prior published report intact. Repeat the same command to resume. A partial report with pending work exits 2. Check for skipped inputs and server availability before retrying.
* Checkpoints bind build, revision, import, evidence, model, endpoint, prompt and context/output limits. Each reuse rechecks proposal shape, distinct citations, direct support for claims, alternative and next check. No answer grants approval. Invalid replies use the retry budget. Omit the investigator to produce a report without its hypotheses, or use the same config with budget zero to include matching cached answers.
* Open **Investigations** to review counts and navigate to hypotheses. Keep original files, derived packets, reviews, configuration and checkpoints private. Only the snapshot's aggregate `counts.json` is intended for sharing.

## Live recording wrapper and watchpoint promotion

For developer-only live captures on a local game copy, `scripts/live-session.ps1` wraps `scripts/selftest/selftest.ps1 -Scenario record`, archives all artifacts into the run folder, and prints exact offline next-step commands for `narration-align`, `object-graph`, and `auto-bind`:

```powershell
pwsh -File scripts/live-session.ps1 -Exe "C:\path\to\Game.exe" [-RecordStructure:$true] [-RecordAudio]
```

* **`-RecordStructure`** (enabled by default; pass `-RecordStructure:$false` to disable, capped by `-RecordStructureMaxFunctions`, default `5000`) emits a metadata-only `sledgehammer.structure/2` batch (`<nonce>.structure.json`) during in-process harvest passes with zero code bytes or memory dumps written to disk.
* **`-RecordAudio`** (opt-in) captures synchronized 16 kHz mono PCM16 microphone narration (`<nonce>.wav` and `sledgehammer.audio-sync/1` `<nonce>.audio.json`) for offline [narration alignment](DIFFERENTIAL.md), skipping cleanly when no input device is available.

During a live Windows `sledgehammer-mcp` session with an active or configured live link (`--live-pipe` or verified `live_status`), `live_promote_watchpoint` turns an access the server itself recorded from `live_hits` since the current watch was armed (`id`, `insn_rva` from `live_hits.access.insn_rva`, plus optional `domain` and `out_path`) into a displacement-resilient `Signature::FieldInsn` locator and atomically upserts it into a private `sledgehammer.watchpoint-observation/2` batch for `sledgehammer-discover auto-bind --observations <file>`. The access kind and hit count come from the recorded hit; passing `access` or `hit_count` is an error. Promotion is refused unless the recorded access is a field (`[object + offset]`, no index register), base plus offset is exactly the watched address, the access is as wide as the watch, and the instruction in the EXE file has the same base register and displacement as what the game ran (a protected build fails here). Arming or stopping a watch, or reaching another game process, forgets earlier hits. The answer reports `locator: { status: "observed", hits, sessions, owner_class }` and `label: { evidence: "ai_proposed" }`: the watchpoint shows where the field is, not what it is, and `auto-bind` leaves the label out until a person raises it with a recorded `label_reason`. Output paths default to `.sledgehammer-local/watchpoint-observations-<sha16>.json` and are strictly confined under `.sledgehammer-local/` (rejecting absolute paths, drive prefixes, `..` traversal, symlinks, and NTFS junctions/reparse points fail-closed). `live_promote_watchpoint` is never exposed or callable in `--research-only` mode.

## Evidence integrity and consumer acceptance

The full MCP image server accepts only `ai_proposed` labels. It rejects both signature entry points and model-selected stronger evidence. Legacy `live_traced` labels rank below RTTI. Neither grade can bind at any threshold. An old `live_traced` minimum is interpreted conservatively as `mutation_verified`. The current name book is format 3. Older typed books require [explicit migration](FINDING-THINGS.md#name-books-and-the-mcp-server) to a separate untyped copy because previous versions could store unreviewed signatures even on registry entries. Keep the old book for manual inspection.

Use Fable-EXT as the framework acceptance test. From a Windows checkout with a trusted sibling checkout and a warm Cargo cache, run the following.

```powershell
.\scripts\test-framework-consumer.ps1 -FableExt C:\dev\fable-ext
```

This test substitutes local Sledgehammer crates in an isolated workspace. It regenerates both `function` IDs and moved or disputed `field_offset` IDs across two generated builds, checks table, scan and cache resolution, and runs the same Lua program against both locations (`fablex.addr.resolve_id` and `fablex.addr.field`) with `CoSaveStore` isolation per mod. Missing, disputed and ambiguous IDs disable affected mods and dependents. A healthy mod continues and its saved state is readable by the SDK. The images contain synthetic markers, the engine bridge is mocked and the backend refuses hooks. Real startup, native plugins, title-specific behavior and patch compatibility require separate in-game acceptance.

The generated comparison and worker tests cover known outcomes, reversed predictions, insufficient trials, mixed traces, forged citations, retries, resume and stale evidence. They establish pipeline behavior. They cannot measure the semantic accuracy of a real model.

## Run the acceptance suite

From a Windows x64 checkout with Rust, Python 3.10+, a warm Cargo cache and a trusted sibling Fable-EXT checkout, run the following in PowerShell.

```powershell
.\scripts\test-research-acceptance.ps1 -FableExt C:\dev\fable-ext
```

The framework gate runs first. It uses the sibling address library and Lua runtime with two generated images, a simulated engine and a deliberately conflicting pair of signatures. See [disagreement behavior](AGREEMENT.md). The command then builds the discovery tool and runs the [ledger benchmark](BENCHMARK.md). All eight choices must match the independent answer key, all eight held-out comparisons must pass, and the example report must show the same candidate and commitment. Each run creates a fresh private directory under `.sledgehammer-local` with a score summary and an offline report. No game, model or remote service is required.

### What the checks establish

| Phase | Evidence | Remaining limit |
| --- | --- | --- |
| P1.8 | Training-only candidate ranks, control rates and dropped trials | Real actions need independent labels |
| P1.9 | Directed disk and harvest neighborhoods and source-scoped field groups | Graph proximity alone cannot identify an object |
| P1.10 | Native control-flow and data-flow summaries with explicit gaps | No decompiler or inferred ABI |
| P1.11 | Frozen explanations, rival, rejection criterion, thresholds and prior recording identities | Keep the commitment separately to audit replacement |
| P1.12 | Build-scoped JSON and CSV call and field annotations | No proprietary database or script ingestion |
| P1.13 | Conflicts block resolution and unattended repair | Agreement cannot exclude a shared decoy |
| P1.14 | Blind evidence, independent key, predictions and abstention scoring | Synthetic results do not estimate game accuracy |
| P1.15 | Application-owned operation inputs, state outcomes and function observations on a synthetic clock | No live game argument capture |
| P1.16 | Real framework crates, generated builds, Lua dependency and save-state checks | Actual game loading and patch behavior remain live checks |
| P2 | Managed Ghidra 12.2 + JDK 25 P-Code extraction (`structure/2`), resumable caching (`structure_v2:<build>:<cache_key>`), two-build `struct-diff` & HTML Build diff, and moved/disputed `field_offset` consumer acceptance | Static P-Code/CFG agreement is not independent verification and requires `export-review` per build; Ghidra and JDK remain optional developer-only tools |
| P3 | RTTI-anchored `object-graph`, `reflection` reader (`read-reflection`), bounded singleton/pointer propagation, ABI drafts and `live::Harvest` bridge | Hypotheses remain unverified static drafts (`verified: false`, `draft_only: true`) and cannot establish runtime types or ABI safety |
| P4 | Pure-Rust `x64` decoder + `FieldInsn` surviving `disp8` <-> `disp32`, orthogonal multi-locator `synth-locators`, fail-closed `patch-diff` and read-only MCP conflict triage | Ambiguities, competing offsets and address reuse fail closed (`suspect`/`needs_review`) and still require human review; synthetic fixtures do not measure real-game accuracy |
| P5 | `sledgehammer-io::save` engine-independent save-boundary callback bus (`SaveBoundaryGuard`, panic-isolated `before`/`after` hooks) | Bus behavior is verified in isolation; real-game native save hooks and live serialization remain in-game acceptance checks |
