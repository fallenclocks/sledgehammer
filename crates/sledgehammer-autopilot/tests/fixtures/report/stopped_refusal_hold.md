# Autopilot run run-c

**Status:** stopped (stage S8)

## What happened

- Run run-c stopped: the spending cap was reached, at stage S8.
- 1 goal(s) changed in this run; 9 still open.
- Spend $0.31.

## What needs the owner

- Decide on core.save_load: held. Reason: The model refused; the request was not reworded or retried.
- The run stopped: start a new run when the cause is fixed.

## Spend

- Total: $0.3100
- Cap: none set

| Line | Step | Tool | Status | Cost |
| --- | --- | --- | --- | --- |
| 6 | lead_session |  | refused | $0.3100 |

## Goals

- Catalogue: 10 goals
- At start: lead 4, pending 6
- At end: held 1, lead 3, pending 6
- Still open: jackpot.reflection_table, jackpot.script_registry, jackpot.console_registrar, core.frame_tick, core.asset_loader, core.pause_menu, core.local_player, core.camera_transform, custom.fifth

| Goal | State at start | Done by the run | State now |
| --- | --- | --- | --- |
| core.save_load | lead | held | held |

## Model approvals

The model approved nothing in this run.

## Owner's list

- Run end: stopped: the spending cap was reached

| Held goal | Reason |
| --- | --- |
| core.save_load | The model refused; the request was not reworded or retried. |

| Line | Step | Tool | Goal | Note |
| --- | --- | --- | --- | --- |
| 3 | tool_call | approve_goal | core.save_load | the approval waits for the owner |
| 5 | refusal_hold |  | core.save_load | the model refused; the request was not reworded or retried |
| 6 | lead_session |  |  | the model refused |

## Counts

- Tool calls: 1 (1 refused)
- Failed steps: 0 (0 in a row at the end)
- Game crashes: 0
- Resumes: 0

## Clean runs

- project:DIGEST: 0 clean run(s) in a row

## Stages

| Stage | Started | Done | Failed | Refused |
| --- | --- | --- | --- | --- |
| S4 | 2 | 1 | 0 | 3 |

The timings and step durations are in report.json.
