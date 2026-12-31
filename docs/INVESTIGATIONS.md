# Investigating functions without a name

A recording shows which functions ran, and when. That is not enough to say what one does: a function seen while a menu is open may draw text, read the keyboard or run on every frame. This guide shows how to go from "it was active" to a tested statement about it.

It keeps three things apart: what was observed, what a model guessed, and what a person accepted.

## What you need

- A project with a report, made with recordings of the same version of the game. [The offline report example](OFFLINE-INDEX.md#open-a-private-discovery-report) makes one and sets `$tool`, `$runArgs`, `$out` and `$recordings`, which the commands below use.
- The game closed, and its folder and the recordings left alone while a command runs.

## See what is worth a look

```powershell
& $tool @runArgs
$first = & $tool investigate --project $out --limit 5 | ConvertFrom-Json
if ($first.next) { & $tool investigate --project $out --cursor $first.next }
if ($first.items.Count) { & $tool investigate --project $out --function $first.items[0].id }
```

The same list is under **Investigations** in `report.html`. It holds functions of the main program that ran in a recording and have no name yet. Those with a direct clue come first, such as a rare text that only they use. The list shows only a few texts, variables and neighbours for each. The rest is in the report's catalog.

`investigate` gives at most 16 functions at a time. After you refresh the report, start again from the first page.

## Test an idea

1. **Pick one result you can see.** For example, compare opening the map with standing still and with opening another screen. Start each try in the same state, and vary the order.
2. **Choose a candidate and a rival** from one set of recordings. Write down what you expect, and what would prove you wrong, before you record the test.
3. **Record the test and label it** without looking at the functions: when it worked, when nothing happened, and when something similar happened. You need at least five usable tries of each kind, in both sets of recordings.
4. **Compare**, and look at the failures and the dropped tries too.

```powershell
& $tool compare --project $out --recordings $recordings --plan $plan
& $tool @runArgs --comparison $plan
```

The second command puts the comparison into the report. The plan file is described in [comparisons](COMPARISONS.md). To find candidates from labelled tries first, use [labelled trials](DIFFERENTIAL.md). To be led through a recording by voice, use [guided trials](GUIDED-TRIALS.md).

## Let a model help

**A model that can only read.** This server shows the investigation list and can plan a test. It cannot reach the game, other files or an export.

```powershell
cargo build --release --locked -p sledgehammer-mcp
$mcp = (Resolve-Path .\target\release\sledgehammer-mcp.exe).Path
& $mcp --research-only --project $out
```

Add `--recordings $recordings --comparison $plan` to let it score one fixed plan. It cannot swap that plan for another. Give the model a project without the test recordings until its prediction is fixed.

**A model on your own PC, overnight.** This asks a local model server for a suggestion about each function. Save the settings outside the game's folder, with your own model name and port:

```json
{"model":"example-local","base_url":"http://127.0.0.1:1234/v1","timeout_ms":120000,"attempts":2,"workers":1,"budget":20}
```

```powershell
$config = 'D:\Research\investigator.json'
& $tool @runArgs --investigator $config
```

`budget` is the most requests it may send, repeats included. Start small, and check the answers on functions you know. Ctrl-C keeps what is done, and the same command goes on from there. No answer approves anything.

## What you get

- A list of functions worth a look, with the evidence for each.
- For each test: `supported`, `rejected` or `insufficient_evidence`, with the reasons.
- The model's suggestions, marked as suggestions.

## Limits

- **A repeated link is not a role.** Even a supported comparison says only that the function runs when the thing happens. Check the resulting state in the game before you name it.
- **Checksums do not prove honesty.** They show that a file changed, not who made it, or that a test was blind.
- **Everything here is private** except the counts in `counts.json`.

The optional inputs, the live recorder, how evidence is graded and the full acceptance test are in [the reference](INVESTIGATIONS-REFERENCE.md).
