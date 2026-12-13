# Comparing two functions on held-out recordings

Choose a candidate RVA and a plausible rival on training data. Before inspecting
held-out function counts, freeze the prediction, matching rules and thresholds.
Use a fresh recording for the test. Label the action, a similar moment without
the action, and a plausible confounder independently of either function's
activity. For example, compare accepting an offer with reading the same panel
and with receiving a similar notification from another action.

Run a comparison on an existing project or include it in a project run.

```text
sledgehammer-discover compare --project <project> --recordings <folder> --plan <json>
sledgehammer-discover run ... --recordings <folder> --comparison <json>
```

Both commands use the same JSON plan. The example shows one label per role.
Replace the placeholders with lowercase SHA-256 digests from the import and
add at least five separate moments **per role per split**, including test labels.
RVAs are decimal integers relative to the selected executable.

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

Only `manual` and `independent_marker` are accepted. Use a consistent trigger
instant throughout. Optional `uncertainty_ms` defaults to zero. Recollections
and detector-selected peaks are unsuitable. The tool checks distinct file
digests, build identity and label membership. It cannot verify that two
different files represent independent play, that a manual annotation was
blind, or that the plan was frozen in advance. Keep the original plan and
compare its exact file digest with `plan_sha256`. Use a new test session if
you change the hypothesis after seeing results.

## Reading the report

* All sessions must use the same window length and count type. Positive
  before and after spans must each cover at least one window. The limit is
  4096 labels per plan. Both splits need valid examples of every declared
  role/cohort combination. Each session needs both positives and matched
  negatives. Stack-only data yields `insufficient_evidence`.
* Check `trials` and `dropped` first. The occurrence scorer merges nearby
  triggers of the same role and cohort within the after span. It excludes
  overlapping trials, incomplete coverage, loads, pauses, focus loss and
  uncertainty larger than the after span. The minimum of five applies
  separately to each role after filtering.
* Each valid trial contributes at most one hit per function in the after
  span. The score is the positive hit rate minus the highest rate among
  matched-negative and confounder cohorts. Each control pair gives hits
  and valid trials. The preceding score describes activity before the
  trigger and plays no part in selection.
* A null function row means zero positive hits. The candidate must clear
  `min_score` in (0, 1] and beat the rival by at least `min_margin` in (0, 2]
  in **both** splits. With zero rival positive hits, its score is at most
  zero. The reported margin then uses zero as a conservative upper bound
  for the rival and sets `margin_is_lower_bound`.
* `supported` means both splits met the thresholds. `rejected` means at least
  one threshold failed with adequate data. `insufficient_evidence` takes
  precedence when support is inadequate. Check `reasons` for the split
  and failed check. These are descriptive associations only. No result
  proves a role or a call, assigns a name, or binds an ID.
