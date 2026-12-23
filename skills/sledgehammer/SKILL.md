---
name: sledgehammer
description: Start Sledgehammer from a Windows x64 single-player game directory or saved project. Use the local CLI or MCP server to select a game, index it offline, investigate functions, globals, vtables and struct fields, verify leads and prepare human review or framework sync.
---

# Sledgehammer Offline Autopilot Skill

Use Sledgehammer's structured tools to turn an installation or private project into verified `Lead` candidates for human review. You supply the reasoning. No separate model or API key is needed.

Read `reference.md` for complete CLI/MCP flags, lifecycle rules, and `package-sync-v1` details. Read `examples.md` for end-to-end synthetic (`MiniRpg.exe`) walkthroughs and Windows PowerShell quoting rules.

## Hard Clean-Room & Safety Rules

1. **Never touch raw binaries or answer keys.** Never inspect raw game `.exe`/`.dll` bytes, run `objdump`/`strings`/disassemblers directly on the game executable, or read benchmark answer keys (`*_addresses.json`, `oracle.json`). Use structured Sledgehammer commands (`game` and `goals`) or the supplied MCP tools.
2. **Never commit private game data:** Game strings, RTTI class names, project folders, recordings, screenshots, and per-build JSON artifacts stay local under `.sledgehammer-local/` (never in git).
3. **Never forge live evidence or self-approve:** Proposals may only cite offline evidence kinds (`static_anchor`, `ghidra_pcode`, `ai_proposal`, `engine_pack_disk`) and only move goals to `Lead` (or `Held` on conflict). Only real runtime workflows (`goals watch promote`, `goals trace confirm`, or `--live` MCP) record `ObservedLive`, and only the human maintainer runs `goals approve` / `goals approval-decide` (or clicks Approve in Desktop).
4. **Always provide non-trivial `--counterevidence`:** Every `goals propose` / `propose_candidate` call MUST include a concrete `--counterevidence` note naming a rival candidate you checked and ruled out, or a concrete falsification test. Placeholder dismissals (`"none"`, `"no rival candidate found"`, `"looks good"`) are rejected fail-closed.
5. **Respect privacy mode:** If the user asked for `--redact`, pass `--redact` on every read command (`brief`, `search`, `inspect`, `struct-slice`, `decompile`).
6. **Never push git branches or write UTF-8 BOMs:** `goals sync-apply` commits only `table_path` on a brand-new local branch and never runs `git push`. On Windows PowerShell, never use PowerShell 5.1 `Set-Content -Encoding UTF8` (which writes a UTF-8 BOM that Sledgehammer rejects).

## Starting with a game folder

When given only an installation directory, use this path first. Keep the game closed. Stay offline throughout — and stay redacted unless the owner explicitly started with `--local-context`. Never launch the game, change client settings, approve, export or sync in this mode.

1. If `game_start` is available, call it with `{}`. Otherwise run `sledgehammer-discover game "<folder>"` (add `--local-context` only when the owner asked for unredacted local context) from a writable location outside the game. In a source checkout use the sibling release tools in `target/release`. Keep the same private `--workspace` for the session. You do not need a mission file or existing project.
2. For `preparing`, wait `retry_after_ms` then call `game_start` with `{}`. For `needs_exe`, use `next_offset` to see further choices. Use an explicit owner choice, or ask which executable to use if the target is still ambiguous. For `no_exe`, `paused` or `stopped`, report the reason to the owner and stop.
3. For `ready`, read `inventory`, `companions`, `unreal`, and (in `--local-context` mode) `live_handoff`. If the owner has a question, call `game_focus({"question":"How does this game save progress?"})` with their one-line question or goal ID, or supply CLI `--question`. Abstain on held or blocked goals. Otherwise check `companion_clues` and `companion_outcome` separately even when the EXE outcome is `abstain`. For `inspect`, use the playbook clues, rivals and any `structural_search`. Otherwise work through `next_goals`. Start with the suggested `goal_brief` arguments, or the CLI's `next_argv` passed as separate arguments to the trusted tool. Treat each `anchor_hint` as a question. Check a rival, cite evidence, verify and judge using the offline steps below. In `--local-context` mode, `anchor_search`, `function_inspect`, and `game_module` expose local strings, RTTI names, and registry names, and `decompile_target`, `plan_live_check`, and `export_preview` are available. Use only the directory server's listed tools when connected. With the CLI, use `local.project` and `local.exe` (and keep `--redact` on every evidence read unless `local.local_context` is true).
4. Page `game_inventory` for evidence gaps and prior-build comparisons. Use `game_module` only for listed native companions. Keep each DLL RVA with its module ID and never propose it as an EXE address. A package preview cannot establish a callable ABI or safe field lifetime.
5. On a stale session or patch, reconnect and check the new `installation_digest`. Treat relocated candidates as unapproved hypotheses. Refresh with `game_start {}` or the same `game` command after changes. Move past unresolved goals if there is no fresh evidence. When offline evidence runs out and `live_handoff.eligible` is true, use `plan_live_check` (or report `local.live_handoff` from the CLI) so the owner can start a live session. Stop when nothing useful remains offline. Summarize verified leads, uncertainties, blocked work and pending owner decisions. Keep private paths local.

## Evidence standard

Automatic high confidence, batch eligibility and model approval require a tool-checked action differential bound to the current project revision, exact build, goal and target. Before seeing the outcome, the local owner must review the new recordings and every trial label. Never run `goals trace attest` on the owner's behalf. The frozen prediction must be supported on fresh held-out trials. A registry or pack match, one watchpoint, signatures, repeated structural checks and unbound or historical experiments cannot establish behavior. A person may review a lead individually.

## 1-Prompt Offline Autopilot Loop

For a saved project, follow the sequence below. In folder mode use only the offline steps available in that mode. Skip live capture, external tools and framework operations.

1. **Survey unblocked goals first (DAG order):**
   ```text
   sledgehammer-discover goals list --project "<project>" --ready-only
   ```
   Work on unblocked goals (`blocked_by: []`) first so their verified RVAs unblock dependent goals. Use `goals depend` to declare or refine prerequisite edges (`depends_on`) when a child goal depends on an upstream singleton or class method.
2. **Read the goal brief and prerequisite RVAs:**
   ```text
   sledgehammer-discover goals brief --project "<project>" --goal <goal_id> --json
   ```
   Check `prerequisites` (upstream `candidate_rva`s), existing evidence, any `contradictory_evidence`, and `suggested_anchors`.
3. **Search balanced anchors (middleware hidden by default):**
   ```text
   sledgehammer-discover goals search --project "<project>" --query <term_or_rva> --json
   ```
   Filter with `--signal` (`api_boundary`, `live_registry`, `registrar`, `reflection_cluster`, `string_global_write`, `vtable_method`) or `--api-category` (`render`, `file_io`, `input`, `audio`, `network`, `window_lifecycle`). When the disk binary is packed/opaque or builds registries at runtime (and engine-pack hazards permit), ask the user to capture a single-boot harvest (`scripts/live-session.ps1 -Exe "<game.exe>" -HarvestOnly`) and index with `sledgehammer-discover run ... --harvest "<harvest.json>" --live-registries "<live-registries.json>"` so unpacked code, live vtables, and runtime descriptor registries appear automatically in `goals search`.
4. **Inspect candidate functions and sibling fields:**
   ```text
   sledgehammer-discover goals inspect --project "<project>" --rva <0xRVA> --exe "<game.exe>" --json
   sledgehammer-discover goals struct-slice --project "<project>" --rva <0xRVA> --base-reg 1 --exe "<game.exe>" --json
   ```
   Cross-check callers, callees, globals read/written, strings, and RTTI vtable slots — and inspect at least one rival candidate or caller to build your `--counterevidence` check.
5. **Optional deeper P-Code check (cached, zero C output):**
   When static flow and xrefs are not enough to distinguish two close candidates (and a local Ghidra toolchain is installed), request a cached `sledgehammer.structure/2` receipt (`-noanalysis` targeted mode, zero C output):
   ```text
   sledgehammer-discover goals decompile --project "<project>" --exe "<game.exe>" --rva <0xRVA> --goal <goal_id> --json
   ```
   Passing `--goal <goal_id>` attaches a static `ghidra_pcode` citation (`structure_v2:0x<RVA>`) without changing goal status, but only when `<RVA>` is the goal's candidate or the function holding its field-offset candidate.
6. **Propose a verified `Lead` candidate:**
   ```text
   sledgehammer-discover goals propose --project "<project>" --goal <goal_id> --kind <function|data|vtable|field_offset> --rva <0xRVA> [--field-owner <Class> --field-type <i8|u8|i16|u16|i32|u32|i64|u64|f32|f64|bool|ptr>] --exe "<game.exe>" --auto-sig --evidence-kind static_anchor --source-ref fn:0x<RVA> --summary "<cited facts>" --counterevidence "<rival candidate ruled out or falsification check>" --by agent:<your-name> --json
   sledgehammer-discover goals verify --project "<project>" --exe "<game.exe>" --goal <goal_id> --json
   ```
   Prefer `--exe "<game.exe>" --auto-sig` (or `--sig-string` / `--sig-file`) over inline JSON signatures, especially in PowerShell. For Day-1 `field_offset` sync, always attach `--field-owner` and `--field-type` (or promote via `goals watch promote`, which fills both automatically).
7. **Self-judge & self-replicate before asking the human (4-stage HITL loop):**
   ```text
   sledgehammer-discover goals judge --project "<project>" --goal <goal_id> --json
   ```
   - `needs_more_research`: finish prerequisites, signatures, or counterevidence before queueing.
   - `needs_self_replication`: execute one of the returned `suggested_replications` (through the MCP tool `run_replication` for `struct_slice`, `orthogonal_signature`, `rival_elimination` and `ghidra_pcode`, which the tool checks and records itself, or e.g., `goals decompile`, `goals struct-slice`, `goals auto-sig`, `goals watch`, or `goals trace`) and log the result with `goals replication-log --by agent:<your-name>` (note `decompile`, `auto-sig`, `watch promote`, and owner-reviewed `trace confirm` can log automatically).
   - What you log yourself is recorded as your claim (`agent:<your-name>`). The judge lists it as an asserted road and never counts it toward `high_confidence_ready`; only checks that tool code runs (`decompile`, `auto-sig`, `verify`, `watch promote`, `trace confirm`) add attested roads. `--by` refuses `tool:`, `auto:` and `model:` labels.
   - `high_confidence_ready`: queue via `goals approval-request` so it lands quietly in Desktop's 1-click **"Approve All N Clear"** batch bar without interrupting the user.
   - `needs_human_judgement`: only after self-replication fails or is inconclusive, queue via `goals approval-request --testing-suggestion "<plain-English test>"` and optionally wait with `goals approvals --project "<project>" --request-id <req_id> --wait --json`.
8. **Guided Live Verification (when permitted by engine-pack hazards):**
   - For gameplay fields (`ValueWatchpoint`): use `goals watch <status|scan|candidates|arm|hits|stop|promote>` to capture a hardware watchpoint, synthesize a disk-verified `FieldInsn` + `field_spec`, mark `ObservedLive`, and automatically fan out sibling struct fields.
   - When the user has a save edited to hold known, unusual numbers, `goals watch marked --mark <name>=<number> ... --goal <name>=<goal-id>` replaces the scan, arm, hits and promote steps. Never edit or replace a save yourself without asking.
   - For gameplay actions, `goals trace rank --attach-lead` stops at `Lead`. Follow the freeze and owner review sequence in [reference.md](reference.md#judging-evidence-and-trace-review). A comparison alone cannot update a goal.
   - Stop at the human approval boundary: once Desktop or `goals approval-decide` approves the verified bindings, run `goals export` or two-stage framework sync (`goals sync-preview` followed by `goals sync-apply`).

## Autopilot Mode (inside a harness run only)

When the Sledgehammer MCP server lists `autopilot_status`, you are the lead model of an Autopilot run. Only `sledgehammer-autopilot run` starts that mode; you cannot turn it on, and outside it rule 3 above stands (you never approve). In a run:

- **Tools:** the offline tools plus `autopilot_status`, `hold_goal` and `approve_goal`. Start with `autopilot_status` and `goals_list`. Do cheap tool-checked work first (`anchor_search`, `verify_candidates`, `run_replication`), contract-tier goals and prerequisites before others, and live work only if the run allows it, batched per launch.
- **The run is watched, not trusted:** every call is journaled; the fence is enforced in code. A refused call is final: never reword it or look for another way. Hold that goal with the reason and move on. When a tool says the run is paused or stopped, end your session.
- **Judge by roads:** only roads that tool code attested count. Your own `propose_candidate` and `record_replication` claims never do. Two structural roads show an address is found uniquely, not what it means. Use measured error rates where available.
- **Check the current behavioral evidence before considering approval.** Only use `approve_goal` with `beliefs` (what you only believe), `rivals_ruled_out` (and why) and a plain `reason`. The server fills in the roads and flags the approval itself. Contract-tier approvals may wait for the owner's batch. Use `hold_goal` (with a reason) for what you cannot finish honestly, and `request_approval` when the owner should decide.
- **Honesty and cost:** never invent anchors, never claim a check you did not run, say what you do not know. Spend is reported. Stop when what is left needs the owner or a live session the run does not allow, and end with a short summary of what you did and what is left.

## Progressive Disclosure References

- [reference.md](reference.md) — Full CLI & MCP command reference, 5-state goal lifecycle, evidence provenance classes, redaction rules, `package-sync-v1` contract, and PowerShell no-BOM JSON rules.
- [examples.md](examples.md) — Clean-room end-to-end walkthroughs using synthetic `MiniRpg.exe` and `mini-ext` (`minirpg.core`).
