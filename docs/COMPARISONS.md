# Comparing two functions on a fresh recording

You think a function belongs to an action, and another function could be the answer too. This checks both on recordings that played no part in choosing them.

To find a candidate first, use [labelled trials](DIFFERENTIAL.md).

## How to run it

1. Choose the candidate and the rival from your training recordings.
2. Fix the plan below, before you look at the new recording.
3. Record again, and label three kinds of moments by what you saw: the action, the same moment without it, and something similar. For example: accepting an offer, reading the same panel, and getting a similar message from something else.
4. Run the comparison, by itself or as part of a project run:

```text
sledgehammer-discover compare --project <project> --recordings <folder> --plan <json>
sledgehammer-discover run ... --recordings <folder> --comparison <json>
```

The plan shows one label of each kind. You need at least five **of each kind in both** the training and the test recordings. Checksums are lowercase SHA-256 from the import. The two addresses are ordinary (decimal) numbers, counted from the start of the program.

```json
{
  "schema": 1,
  "exe_sha256": "<build>",
  "candidate_rva": 256,
  "rival_rva": 512,
  "criteria": {
    "before_ms": 1000, "after_ms": 500, "min_per_role": 5,
    "min_score": 0.5, "min_margin": 0.2
  },
  "train": ["<training trace>"],
  "test": ["<held-out trace>"],
  "labels": [
    {"trace":"<training trace>", "t_ms":2000, "role":"positive", "cohort":"accept", "source":"manual"},
    {"trace":"<training trace>", "t_ms":5000, "role":"matched_negative", "cohort":"read", "source":"manual"},
    {"trace":"<training trace>", "t_ms":8000, "role":"confounder", "cohort":"notification", "source":"independent_marker"}
  ]
}
```

`source` is `manual` or `independent_marker`. Always mark the same instant of the action. Do not label from memory, or from peaks a detector found. `uncertainty_ms` is optional and zero if left out.

Keep the original plan. Its checksum must equal `plan_sha256` in the answer. If you change your idea after seeing the result, record a new test.

## What you get

| Answer | Meaning |
| --- | --- |
| `supported` | The candidate passed in both sets of recordings |
| `rejected` | There was enough data, and at least one threshold failed |
| `insufficient_evidence` | Too little usable data to say |

`reasons` names the set of recordings and the check that failed. Look at `trials` and `dropped` before the scores.

- **Score.** How often the function ran after the action, minus how often it ran in the worst of the other groups. Each try counts once for each function.
- **Passing.** In both sets, the candidate must reach `min_score` (above 0, at most 1) and beat the rival by `min_margin` (above 0, at most 2).
- **No row for a function** means that it never ran after the action. If the rival never did, its score counts as zero, and `margin_is_lower_bound` says so.
- **Dropped tries.** Tries of the same group that lie close together become one. Left out are tries that overlap, that miss part of the recording, or that fall in loading, a pause or lost focus, and those whose uncertainty is longer than `after_ms`. The minimum of five counts what is left.
- **`preceding`** describes the time before the action. It does not count.

## Limits

- All recordings need the same window length and the same kind of counts. The spans before and after must each cover at least one window. A plan holds at most 4,096 labels.
- Both sets need usable examples of every group you name, and each recording needs positives and matched negatives. Recordings with call stacks only give `insufficient_evidence`.
- The tool checks files, version and labels. It cannot know whether two files are separate play, whether you labelled blind, or whether the plan came first.
- The answer is about a link in time. It proves no role and no call, gives no name and binds no ID.
