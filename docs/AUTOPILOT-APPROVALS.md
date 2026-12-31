# Approvals in an Autopilot run

What a model may approve, when it has to wait for you, and what happens to approvals after a game update. To get a run going, read [Autopilot](AUTOPILOT.md).

## Policy

The run policy decides what the run's model may approve. The framework commits it as `[profiles.autopilot]` in its `sledgehammer.toml` (`sledgehammer.autopilot-policy/1`, see [FRAMEWORKS.md](FRAMEWORKS.md#autopilot-policy)). A profile without the section, and a mission without a framework, get the defaults.

| Key | Default | Stricter means |
| --- | --- | --- |
| `model_may_approve` | `["breadth", "patch_carry", "contract"]` | Fewer tiers |
| `contract_after_clean_runs` | `3` | More clean runs before a contract-tier approval stops waiting for the owner |
| `carry_on_patch` | `"two_roads"` | `"off"`. Covers a model's patch carries and the automatic [carry of standing approvals](#approvals-across-game-updates). |
| `flag_without_semantic_road` | `true` | `true`: the run's report lists approvals without a tool-checked semantic road first. The record carries the flag either way. |
| `max_road_error_ppm` | `1000` | A lower ceiling |
| `breadth_wrong_rate_ceiling` | `0.01` | A lower ceiling |
| `consent_ceiling` | `"standing"` | `"ask"`, then `"never"` |
| `confirm_own_trials` | `false` | `false`. `true` lets an action hunt apply its own held-out result without the owner's label review; see [The run confirms its own trials](AUTOPILOT-HUNTS.md#the-run-confirms-its-own-trials). |

The mission's `[policy]` may set any of these keys (and `schema`, which must match), but only stricter than the framework's value. `plan` and `run` refuse a mission that would loosen a key, naming the key, and refuse a `[live] consent` above the effective `consent_ceiling`. A new run writes the result into `policy.json`: the framework's policy, the mission's table, the keys it made stricter, the effective policy, the game whose clean runs count, and the trust ledger.

## Model approvals

The judge requires a tool-checked action differential for the current project revision, exact build, goal and target before `high_confidence_ready`, batch eligibility or model approval. Freeze the goal-bound hypothesis before collecting fresh held-out trials. The [owner reviews the recordings and labels](DIFFERENTIAL.md#owner-review-for-a-goal) before confirmation in a separate project workflow, unless the game's policy lets [the run confirm its own trials](AUTOPILOT-HUNTS.md#the-run-confirms-its-own-trials). Signatures, registry or pack matches, structural replications, single watchpoints and standalone or historical experiments cannot satisfy this requirement. Live replication logs, including mutation and registry comparisons, cannot substitute for that result. A person can still review a lead individually.

In an Autopilot run the model approves a goal only through the MCP server's `approve_goal`. Its arguments are `goal_id`, `beliefs` (1 to 8 short notes), `rivals_ruled_out` (1 to 8), `reason` (8 to 600 characters) and an optional `tier`. Unknown arguments are refused, and the model cannot attest a road. The server:

- signs the approval as the mission's lead model, `model:<id>`;
- re-judges the goal and keeps the tool-checked roads the judge counted, with who checked each;
- refuses an unknown, Approved or Held goal, a goal with active contradictory evidence, a goal the judge still bounces (more research, or a self-replication first), a tier the policy does not let the model approve, a tier looser than the goal's, and a goal that already waits for the owner on a model approval;
- flags the approval: `no_tool_checked_semantic_road`, `judge_below_high_confidence_ready` (the judge wants a person's judgement), and `road_error_above_ceiling:<kind>` when a road kind's measured error rate is above `max_road_error_ppm` (see [Road error rates](#road-error-rates); a kind with no trials has no rate and is never flagged). An approval with one of the first two flags is not refused, but it always waits for the owner's own review, whatever the clean runs;
- writes the trust ledger line, then the approval.

Every goal is contract tier today; work on breadth goals and patch carries adds the other tiers. A contract-tier approval waits for the owner while the game has fewer than `contract_after_clean_runs` clean runs. One that waits approves nothing yet: it goes into the owner's queue as an ordinary approval request. One that does not wait approves the goal exactly as the owner's approval would: every signature is re-verified on the game's EXE, and nothing is written without it. Its decision line names the model as `decided_by`.

The record is an ordinary `sledgehammer.approval-request/1` line in `<project>/approvals/requests.jsonl` whose `requested_by` is `model:<id>` and whose `model_approval` field (`sledgehammer.model-approval/1`) keeps the run, the game, the tier, the decision, `decided_by`, the judge's tier, the roads, `road_error_ppm`, the model's beliefs, rivals ruled out and reason, the flags, the clean runs at the time, and whether and why it waits. Request files from before model approvals keep loading. Only `approve_goal` writes `model:` labels: the approvals code refuses a `model:` requester or decider from every other caller (the goals CLI, Desktop and the MCP server's `request_approval`), and a model approval whose record disagrees with itself fails to load.

## Approvals across game updates

An update moves addresses, so an approval of one build is not one of the next. Sledgehammer brings an approval over by itself when two independent kinds of evidence put the target at the same new place and nothing puts it elsewhere. Every other goal stays on hold with a reason.

**Before the update.** Indexing a build saves what a later comparison needs in the private project, as `carry-baseline-<build>.json`, because the update replaces the executable. The file takes about 430 bytes per function. Projects made before this feature get the file the next time folder mode or a mission opens them, as long as the game has not been updated yet. Without it only the approved signatures can speak, or the old executable if you kept it.

**What counts as evidence.** The approved byte patterns, strings and class slots; the build matcher; strings, class slots and registry names that belong to one function on both builds; and the function's place between its neighbours. Two answers of the same kind count once: two byte patterns, or a byte pattern and the matcher's code comparison, are one kind.

| Target | What it needs |
| --- | --- |
| Function | Two kinds that agree. When every approved signature broke, new ones are made at the agreed address. A function that the new build shares with others is refused. |
| Field offset | The function that reads the field, placed by two kinds, and an approved signature that still reads the field there. A changed offset also needs a second function that reads the same new offset. |
| Vtable | Its class name and a second kind, such as an approved byte pattern. |
| Data | Two kinds of approved signature. |

**When it runs.** In folder mode, during the offline pass of the new build. It takes the newest earlier project first and goes back to older ones only for goals the newer ones never touched. In a mission, when `[game] carry_from` names the previous project. By hand, with the command below, which leaves out `--from` for a project that was indexed again in place:

```powershell
sledgehammer-discover goals carry --project <new project> --exe <game.exe> --from <old project> --dry-run
```

**What it never does.** It approves nothing for the first time. It leaves alone a goal that anyone held, proposed a candidate for or observed live on the new build, and a goal whose prerequisite is not approved there. In a run it obeys the fence. Set `carry_on_patch = "off"` to turn it off for runs. It does not depend on `model_may_approve`, because no model takes part.

**What it leaves behind.** The new approval names the build and reason of your decision, the build it came from and the kinds of evidence. The run report lists it as `carried approval`. `goal-carry.json` (`sledgehammer.goal-carry/1`) in the private project lists every goal with its old and new place, or why it stayed on hold. When only a companion DLL changed, the executable is the same and approvals are copied unchanged.

**What it does not say.** Agreement shows that this is the same function, not that it still behaves the same. `body_changed` in the report marks functions whose code changed. Check those first. A hold on a carried approval does not reset the clean-run count, even when a model gave the original approval.

**Measured** on four pairs of public builds of Microsoft's DirectX Shader Compiler (NuGet `microsoft.direct3d.dxc`, x64 `dxcompiler.dll`), with their public symbols as the answer key. Every eleventh function that a signature could be made for stood in for an approval, about 3,600 per pair. "Right" means that the same public name is at the new address. "No key" means that the old function has no public name, or that its name is gone from the new build.

| From | To | Carried | Right | Wrong | No key | Left on hold |
| --- | --- | --- | --- | --- | --- | --- |
| 1.8.2505.32 | 1.9.2602.24 | 69% | 1,704 | 0 | 776 | 1,105 |
| 1.9.2602.17 | 1.9.2602.24 | 78% | 1,931 | 0 | 872 | 812 |
| 1.9.2602.24 | 1.9.2609.5 | 7% | 169 | 0 | 73 | 3,386 |
| 1.8.2403.24 | 1.8.2407.12 | 0.4% | 13 | 0 | 1 | 3,559 |

In the last two pairs most of the code was generated differently, and there almost everything waits for you. These are builds of a compiler. No pair of game builds has been measured yet.

## The owner's batch

Model approvals that wait sit in the owner's approval queue beside the requests agents queue, marked as the model's. Desktop's approval inbox shows who approved, whether it waits, and on hover the run, tier, flags and the model's words. `sledgehammer-discover goals approvals` prints a `model approval by ...` line under each. Clear ones join **Clear & Ready** and the batch approval re-verifies them on the EXE. Ones the judge left to a person wait in **Needs Your Decision**. The owner's approval confirms the model's; a rejection, a hold or a live check overturns it.

## Clean runs

A run is **clean** when it finished and every model approval in it stands: confirmed in the owner's batch, or shipped and still approved. A run is **broken** when the owner held, rejected or reverted one of its approvals, sent one back for a live check, or its records are incomplete or cannot be read (for example, the process stopped between the ledger line and the approval). A run is **open** while it runs, when it stopped before finishing, and while one of its approvals waits. Runs without a model approval do not count.

The count is derived each time, never stored. The trust ledger (`sledgehammer.autopilot-trust/1`, one JSON line per model approval and per revert) names each approval's request; the project's approvals files say whether it stands, and the run's `state.json` whether the run finished. The count walks the game's runs from the newest backwards: open runs are skipped, a broken run ends the count, and each clean run adds one.

The owner's revert resets the count to zero, and so does every other decision of the owner that takes back a model approval of the game: a hold, a rejection or a live check in the approval queue, or a hold from Desktop's goal view or `goals hold` (both record the owner's `held` decision on the model's request when they hold a goal the model approved or asked to approve). Each resets at the time of its decision: runs created at or before the newest one no longer count, even ones that ended after the run it broke. `trust` shows the time as `reset_ms`. A hold that left no decision (the model's own hold of its own approval, or an edit by hand) only breaks its run where it stands.

Clean runs count per game: the mission's framework profile (`profile:<id>`), or without a profile the project (`project:<digest of its folder>`). A patch-day project of the same game shares the count by naming the same profile and the same `trust_ledger` file. `trust` prints the count with each run and why it counts as it does.

## The owner's revert

```powershell
& $ap revert --goal player.money --reason "The live check opened the wrong menu"
```

`revert` overturns the model's approval of a goal that it approved, or that the owner's batch confirmed. It writes the ledger's `revert` line first, so the game's clean runs reset to zero even if a later step fails. Then it holds the goal with the owner's reason, so it leaves Approved and stays out of exports, and appends a `held` decision to the model's request. `--by` labels the owner (default `cli`, recorded as `person:<label>`); `tool:`, `agent:`, `model:` and `auto:` labels are refused. Runs that started before the revert no longer count. To work on the goal again, the owner reopens it with `goals approval-request --kind reopen_hold`.

## Road error rates

Each model approval lists its roads, and each road has a kind: `replication:struct_slice` is `struct_slice`, `evidence:live_watchpoint` is `live_watchpoint`, and `orthogonal_signatures:pattern+string_ref` is `orthogonal_signatures`. `approve_goal` shows a measured error rate beside every road whose kind has one (`error_ppm` on the road and `road_error_ppm` for the approval, also kept in the approval's record), and flags `road_error_above_ceiling:<kind>` when a rate is above the policy's `max_road_error_ppm`. A flag never refuses an approval; it tells the owner what to read first.

**What a number means.** A rate is the one-sided 95% upper bound on how often the road's checker says "yes" to a wrong answer, in parts per million (Clopper-Pearson, the same bound as `match-builds --calibrate`). It is never the point estimate: a road that was shown 3,456 wrong answers and accepted none still reads `867`, because that is as high as the true rate can plausibly be. A bound under the default ceiling of `1000` needs about 3,000 trials, so a kind with few trials is flagged until more are run. A kind with no trials is listed as unmeasured, shows no rate and is never flagged. When a kind has several sources, `approve_goal` shows the worst bound.

**The committed table** is `crates/sledgehammer-autopilot/calibration/roads.json` (`sledgehammer.road-calibration/1`). Each row has the kind, the `source` (`fixture` or `benchmark`), the source's name, a citation, `trials`, `wrong`, `error_ppm`, and for fixtures the control answers it accepted. It holds three kinds of row.

- **Fixture rows** (`generated-twins/1`): `sledgehammer-autopilot calibrate` builds a PE image of 96 roles, each a function with a rival twin that differs only in a field offset and a string, and shows `GoalCatalog::verify_goal` (two signature families, the `orthogonal_signatures` road, also written `orthogonal_signature` when it comes as a replication) the true answer once per role, and 3,456 wrong ones: a stale candidate address with the true function's signatures, a pattern borrowed from the wrong function beside the true string, and loose patterns that cannot tell a function from its twin. A wrong answer the checker accepts counts as wrong. Honest signatures written for the rival do not count: this road proves the address is found uniquely, not that it means what the goal says, which the judge's semantic-road flag covers. A test recomputes the table from the fixtures and fails when the committed file differs, and the controls must all be accepted so that a checker that refuses everything cannot show zero errors.
- **Godot rows** (`godot-oracle-4.4-to-4.5`, source `benchmark`): the published counts of the weekly "Godot match oracle" run (`docs/BENCHMARK.md`, "Measured two-build migration": correct and wrong pairs per match pass, scored against the linker's map files; renamed pairs are not counted). They are kept as `match_exact_rtti_slot`, `match_exact_registry`, `match_exact_fingerprint`, `match_unique_strings` and `match_call_graph_wave`. Counts only: no binary or map enters the repository, and the workflow is not touched by this work.
- **Unmeasured rows** for every other kind the judge can list (`static_anchor`, `ghidra_pcode`, `engine_pack_disk`, the `live_*` kinds, `struct_slice`, `rival_elimination`, `custom_probe`): no checker runs on the fixtures yet, and they show no rate.

Rebuild the file after a change to the fixtures or a checker with `sledgehammer-autopilot calibrate --out crates/sledgehammer-autopilot/calibration/roads.json`; review the diff before committing.

**Adding your own results.** Results from a real game stay on the owner's PC, for example the Cyberpunk 2077 answer key. Write them as a local table in the same format and name it in the mission:

```toml
[game]
road_calibration = "road-calibration.local.json"   # relative to the mission file; never commit it
```

```json
{
  "schema": "sledgehammer.road-calibration/1",
  "about": "my results",
  "roads": [
    { "kind": "match_exact_fingerprint", "source": "local", "source_name": "cp77-answer-key-2026-12",
      "trials": 1200, "wrong": 1, "error_ppm": 3948 }
  ]
}
```

Every row must be `source = "local"` with a `source_name` that says where the counts came from, and `error_ppm` must equal the 95% bound of `trials` and `wrong` (`sledgehammer-autopilot calibrate --rates` shows the bound a row would get; the number is `ceil(upper_bound_95(wrong, trials) * 1e6)`). A local row replaces the committed rows of its kind, so your own measurement wins over the fixtures'. The file is read strictly: an unknown field, a bad bound or a duplicate row is an error, and `approve_goal` then refuses to approve anything (it fails closed) until the file is fixed. `sledgehammer-autopilot calibrate --rates --mission <file>` prints the merged rates and where each came from.
