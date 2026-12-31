# Finding a function from labelled trials

You do something in the game several times, and mark when. Sledgehammer then ranks the functions that ran right after it, and not at other moments. A second recording tests the best one.

For example: confirm a choice, read the same panel without confirming, and cancel. The function that runs only on the first is a good candidate.

## 1. Record and label

Record yourself doing three kinds of things, in mixed order and from the same starting state:

| Label | Meaning | Example |
| --- | --- | --- |
| `positive` | The thing you are after | Confirming |
| `matched_negative` | The same moment without it | Only reading the panel |
| `confounder` | Something similar | Cancelling |

You need at least five usable moments of each. Every recording needs positives and matched negatives. Label by what you saw in the game, never by what a function did.

Save the labels as UTF-8 JSON. `t_ms` is the time in the recording. The example shows one moment of each kind.

```json
{
  "schema": 1,
  "exe_sha256": "<lowercase EXE SHA-256>",
  "train": ["<training trace SHA-256>"],
  "criteria": {
    "before_ms": 1000, "after_ms": 500, "min_per_role": 5,
    "min_score": 0.5, "min_margin": 0.2
  },
  "labels": [
    {"trace":"<training trace SHA-256>", "t_ms":2000, "role":"positive", "cohort":"confirm", "source":"manual"},
    {"trace":"<training trace SHA-256>", "t_ms":5000, "role":"matched_negative", "cohort":"read", "source":"manual"},
    {"trace":"<training trace SHA-256>", "t_ms":8000, "role":"confounder", "cohort":"cancel", "source":"independent_marker"}
  ]
}
```

Importing the recordings without a plan lists their checksums under `window_ms_groups`. Take all training recordings from one group.

You can also say aloud what you do, and [turn your words into labels](DIFFERENTIAL-REFERENCE.md#synchronized-voice-narration-narration-align), or let [guided trials](GUIDED-TRIALS.md) lead you through it.

## 2. Rank the functions

```text
sledgehammer-discover differential --recordings <folder> --plan <training.json> --limit 20
```

Look at `trials`, `dropped` and `reasons` first. Then read `ranked`, best first. A function's score is how often it ran after the event, minus how often it ran after the worst of the other kinds. If it ran in 4 of 5 positives and 3 of 5 confounders, it scores 0.8 − 0.6 = 0.2.

`insufficient_evidence` means that too few tries were usable. `no_candidates` means there were enough tries and no function passed.

## 3. Test the best one

Pick the candidate and a rival, another function that could explain it. Write a second file with your whole training plan under `training`, the numbers `candidate_rva` and `rival_rva`, and three short texts: `hypothesis`, `alternative` and `falsifier` (what would prove you wrong).

**Freeze it before you record the test:**

```text
sledgehammer-discover freeze --recordings <folder> --plan <prediction.json>
```

Save the output as `experiment.json`, and keep its `commitment` somewhere else too. Now record again, fill in only `test` and the new `labels`, and compare:

```text
sledgehammer-discover compare --recordings <folder> --plan <experiment.json>
```

[Comparisons](COMPARISONS.md) explains the answer. Keep the first result, also when the prediction fails. If you change the prediction, record anew.

To see it all in the report, add `--differential <training.json> --comparison <experiment.json>` to your usual `run` command.

## Owner review for a goal

In a project with goals, a test counts as evidence of behaviour only when it is tied to that goal, and when the owner confirms the labels. The `freeze` and `compare` commands above are not enough for that.

1. Freeze with `goals trace freeze` (or `trace_freeze` from a model) before you record. If you use `--out`, choose a new private file outside the game's folder and the recordings.
2. Record fresh tries in the same recordings folder, and complete the plan's test data and labels. Leave the prediction alone.
3. **Owner only.** Before you look at the result, check every label against what really happened: the action, its time, and the other tries. Then run:

```text
sledgehammer-discover goals trace attest --project <dir> --recordings <dir> --goal <id> --plan <completed.json> --confirm-fresh-labels --json
```

4. Run `goals trace confirm` (or `trace_confirm`) with the same plan, goal, project and recordings. `comparison_only=true` with `owner_confirmed=false` means that step 3 is missing, and the goal was left as it was.

A model cannot do step 3. The command records your word. It cannot check who gave it.

Without such a test, no goal reaches high confidence or a model's approval by itself. You can still review a single lead by hand.

## Limits

- **Luck.** With many thousands of functions, one can score high by chance. That is what the second recording is for.
- **It finds a link, not a purpose.** A repeated result does not say what a function is for, how often it runs or who calls it.
- **Gaps cost tries.** Loading, pausing, losing focus and tries that overlap are left out.
- **Checksums do not prove that a prediction came first.**

The exact ranking and drop rules are in [the reference](DIFFERENTIAL-REFERENCE.md).
