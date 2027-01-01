# What can discovery establish?

*For people who test Sledgehammer itself.* These rehearsals run the discovery tools on invented games whose answers are known, and count what was right, wrong and withheld. To look into a real game, read [Start here](START-HERE.md).

Start with the [offline folder pass](AUTOPILOT.md#start-with-a-game-folder). It selects the executable, checks the installation and available file metadata, resumes the private index, suggests systems and reports open goals. The [passive workflow](PASSIVE.md) adds a snapshot or a recording only when you choose to collect one. Neither needs a model service.

A **name** is text observed in a source. A **hypothesis** is an interpretation with a rival and a way to disprove it. A **private draft** is a candidate read for one exact build. A production address library also needs owner checks, independent results and the consumer's release checks. A high score on a simulator cannot replace those checks.

## Compare sources for one build

Use only reports you are authorized to analyze. The following PowerShell example assumes the variables contain paths to existing type reports and a completed review directory. Leave out unavailable sources. Use `--withheld menu` if that source was deliberately excluded.

```powershell
python scripts/discovery/scorecard.py --program $program --data $data --snapshot $snapshot --review $review --exposure familiar
```

The script prints the location of the private `score.md`. It also writes `score.json`, `reconstruction.json`, `records.jsonl` and `aliases.jsonl`. Supply separate `--menu` and `--idle` reports when their collection stages are known. `--review` may repeat. A build mismatch, conflicting launch or changed original report disqualifies evidence. The summaries never estimate how many records were invisible. Repeated copies of the same report add no coverage.

Read named, unnamed and conflicting records by source. Two observations of an object can overlap. Names preserved in related fields can suggest an unnamed class. A uniquely located member returned by a method can suggest a reader. Each alias keeps the original record IDs, alternative, rule version, contrary evidence or a gap, and a proposed next test. These interpretations never rewrite original names. Unreadable or protected data stays closed.

For recordings, use [combine](PASSIVE.md#combine-completed-reviews) to test the owner as well as the value. Seeing one amount move is insufficient when a shop price, a synchronized copy or the currently selected actor could explain it.

## Run the Windows checks

Use an x64 Windows checkout, the repository Rust toolchain, Python 3.11 or later, Windows PowerShell and a Windows OCR language. The monitor build additionally needs the [Blood toolchain](PASSIVE.md#build-once). Keep the checkouts and all test output outside any installation folder.

```powershell
cargo build --release --locked -p sledgehammer-autopilot -p sledgehammer-discover -p sledgehammer-recorder -p sledgehammer-mcp --bins --example hud_fixture --example observation_fixture --example lifecycle_fixture --example recording_budget
pwsh -NoProfile -File scripts/discovery/build-monitor.ps1 -Check
python scripts/discovery/kickoff_check.py
python scripts/discovery/towns.py
python scripts/discovery/lifecycle.py
python -m unittest discover -s scripts/tests
```

Each rehearsal prints a new output folder under `.sledgehammer-local`. Keep the reports there. The kickoff probe checks the first terminal milestone, cache reuse, a changed executable, unreadable code, empty and helper-only folders, tied executables, viewer fallback, a detached run and a stale heartbeat. The viewer reads the report twice without adding events. The one-second target measures time to the first status on the tested machine.

The social fixture changes households, shifts, days off and reaction time across paired populations. It scores identified people, ties and transitions separately. Repeated visits are weaker evidence than a household change. A paid shift must withstand customer and commuter controls. A witness reaction must persist without a matching remote reaction. A missing or ambiguous person stays unresolved. The observations include simulated event markers. Finding these events in a real game is a separate problem.

### Repeat the folder test

Use the release binaries above, including `examples/hud_fixture.exe`, and a compatible release build of `fablex.exe`. Start the [private folder workflow](LIBRARY.md#prepare-a-private-fableext-library) with two independently generated copies of each synthetic build.

```powershell
python scripts/discovery/deterministic.py --framework C:\dev\fable-ext --seed 270 --repeat 2
python scripts/discovery/deterministic.py --framework C:\dev\fable-ext --seed 270 --repeat 2 --windows-ocr
```

The seed controls the layout, values and wording. The first command supplies exact labels. The second uses the installed Windows OCR engine on the rendered images. Both create menu and idle type reports and call the real discovery and consumer executables. The second build moves its objects on every launch, so a field must still be reachable through the correct root and intermediate pointer. All inputs are simulated and private.

The test checks the empty folder result, two insufficient launches, a third launch held out for testing, duplicate and reversed imports, an interrupted review, recovery, a contradiction and a patch. It compares the ID set and every offset with the generated layout. Two identical health fields must remain unresolved in the first build. A distinct NPC control and a diverging display copy let the second build identify the player's field. A fourth launch removes the earlier reads in both builds.

Each third-launch draft also goes through FableExt's merge, validation and readiness commands on a fresh private copy. The test checks every requested role separately from support IDs and confirms that a stale canary fails. Any release approval or change to the shipped table fails the rehearsal.

Read `comparison.json` in the printed directory. Each repetition has its own `score.json` with executable, input, evidence and table hashes. Scores must be byte-identical for the same seed, tools, fonts and renderer. Tool changes and other seeds can legitimately change the hashes. A repeatable result on this fixture does not measure accuracy on an unfamiliar Windows title.

Each generated recording contains a `reading-differences.json`. It lists every omitted, mistaken or extra number with the frame time and the reason a reading was withheld, when available. A wrong number fails the test. An omission counts as missed even when there is enough remaining evidence to select the correct address.

The comparison scores two targets after the first and second launches, at holdout with three levels of type names and after a contradiction. That gives 12 decisions per build. The holdout variants reuse observations. They measure sensitivity to type names and cannot count as three independent trials. With both builds, expect nine correct reads across the variants and 15 required abstentions. No manual answers, wrong reads or missed targets should appear. The first two builds exercise three distinct successful reads in total.

### Prepare an independent assessment

Use a separate evaluator to select an authorized recording and fix the expected outcomes before running discovery. Keep the reference and outputs local. For an independent test, the operator running discovery must have access only to the plan, the recording and the ordinary framework inputs. A single operator can rehearse this protocol on generated data. The tool never certifies independence.

1. The evaluator creates a `sledgehammer.trial-reference/1` document with the exact `build` and `wanted_sha256`, a private `nonce` of 64 lowercase hex digits, `exposure` (`synthetic`, `familiar` or `unseen_reported`) and `cases`. Each case has a short opaque key, one of the six required `target` roles, a type-name `profile` and an `expected` value. Use `null` when the correct decision is to withhold an answer. For an address use a nonnegative integer. For a field use an object with `root`, `steps`, `offset` and `type`. The available profiles are `named`, `fields_only`, `partial`, `anonymous` and `unknown`.
2. Freeze the reference. Share the resulting plan and retain its printed digest. The plan hides expected outcomes. For one profile and one case per target, the operator can run `collect` on the workspace printed by `prepare.py`. Record the actual number of manual interventions. Collection uses the active output only, checks the evidence and exact-build validation, and binds each prediction to its sources. An incomplete, failed or stale run must be investigated before scoring.
3. The operator submits predictions. The evaluator retains the printed submission digest before opening the outcomes. Score against that digest. Each output must be a new file.

```powershell
python scripts/discovery/assessment.py freeze --reference $reference --out $plan
python scripts/discovery/assessment.py collect --plan $plan --workspace $workspace --manual-actions $count --out $observed
python scripts/discovery/assessment.py submit --plan $plan --observed $observed --out $submission
python scripts/discovery/assessment.py score --plan $plan --submission $submission --receipt $digest --reference $reference --out $score
```

Use a separate plan for each condition when collecting from individual workspaces. The multi-stage rehearsal instead captures each result before the next launch replaces it. To supply those observations directly, use `sledgehammer.trial-observations/1` with `plan_sha256`, `build`, `wanted_sha256`, the measured `manual_actions` count and a `choices` map. Include every case, with `null` for abstention. An optional `prepared_sha256` map must cover the same cases. Neither a source digest nor a reported action count establishes independence.

A wrong address, an incorrect pointer step or an answer where the evidence requires abstention counts as `wrong`. A missing positive counts as `missed`. A correct abstention counts as `withheld`. Review every entry in `errors`. The digests detect changed inputs. They cannot establish the timing of a freeze, independence or release readiness. The [lifecycle tests](#two-builds-and-the-consumer) assess event behavior separately from these location checks.

### Two builds and the consumer

Point the following commands at a compatible FableExt checkout. The consumer binary and manifest belong to that checkout. These commands create test tables in the rehearsal folder and leave the consumer's real table alone.

```powershell
$fx = 'C:\dev\fable-ext'
$want = Join-Path $fx 'data\wanted-ids.json'
cargo build --locked --manifest-path "$fx\Cargo.toml" -p fablex-cli --bin fablex --target-dir .sledgehammer-local\fx-test
$fablex = '.sledgehammer-local\fx-test\debug\fablex.exe'
python scripts/discovery/rehearsal.py --want $want --fablex $fablex
```

The full rehearsal starts only locally built synthetic subjects. `--no-ocr` runs the exact-label control without the OCR comparison. The fixture renderer uses Windows PowerShell in both cases.

| Check | What would disprove the result |
| --- | --- |
| Older manifest shape and current manifest with systems | Mixed stdout, a lost deferred action, automatic acceptance of an ambiguous reading or an offline command that permits live observations |
| Wallet across three launches | Price changes explain the field, a display copy persists, health acquires an owner without evidence, or a frozen route changes |
| Fourth launch | A contrary result fails to withdraw the earlier table |
| Reading and metadata controls | A translated, missing, noisy or duplicated label, conflicting currency, unknown owner or absent memory still produces the wallet draft |
| Lifecycle | A cancellation, failed save, thumbnail, ordinary streaming, duplicate event or incorrect order supports the prediction |
| Patch and consumer | The first build's table, a mismatched canary, a conflicting recipe or a simulated event suffices for release |

The [versioned trial definitions](../scripts/discovery/trials.json) distinguish a committed manual save, restoration of saved state and a usable world. Training and test each use five fresh synthetic launches. The simulator supplies outcome labels independently of the ranking. The differential tool must freeze one target and one rival before test traces are created. Synthetic exact calls check missed events, duplicate calls and ordering. Sampling alone cannot count invocations. See [differential trials](DIFFERENTIAL.md).

Read the top-level `score.json`, then each build's `wallet/score.json`, `events/score.json`, `transfer/score.json`, `readiness.json` and `release-hold.json`. The metadata profiles are synthetic type reports. The reading controls perturb the exact-label replay. The measured Windows OCR comparison uses actual rendered fixture images. To repeat only the perturbations, use `python scripts/discovery/transfer.py $trial --want $want` with the printed trial path.

Count required requests separately from IDs. A value and its alternative getter can refer to the same request. Require the exact executable and table, the right owners, actual behavior checks, calling contracts, live canaries and maintainer review before considering release. Every path in this rehearsal is a hold.

## Optional local hypothesis review

The two-build rehearsal prepares `build-1/review/packet.json` and a corresponding packet for build two. The packet contains up to three targets with opaque citation IDs. The baseline uses the same training counts. Local files named `private.json` hold the citation mapping. Keep them private. No model is contacted.

```powershell
$events = Join-Path $trial 'build-1\events'
$batch = Join-Path $trial 'build-1\review'
python scripts/discovery/hypotheses.py compare $batch --events $events
$inventory = Join-Path $trial 'build-1\transfer\fields_only'
python scripts/discovery/hypotheses.py prepare --inventory $inventory --events $events
```

Use an inventory with `reconstruction.json` from the same build. For a separate inventory, omit `--events`. The prepare command prints a new folder and packet digest. Set `$batch` to that folder when reviewing the new packet. The rehearsal also prepares `build-1\review-mixed` and `build-2\review-mixed` with two classes and one function apiece.

An optional reply has schema `sledgehammer.proposals/1`, `packet` set to that digest and a `proposals` array. Each entry must contain exactly `target`, `role`, `rival`, `support`, `opposing` and `falsifier`. The two options are alphabetized. Choose a role and its rival, cite only IDs for that target, and use its listed falsifier. At least one supporting citation is required. A missing opposing citation is recorded as a gap. Omit a target to keep the rules' choice.

```powershell
python scripts/discovery/hypotheses.py compare $batch --events $events --inventory $inventory --reply $reply
```

The control depends on the pair of choices. For example, varying a displayed price without spending money tests both a price and a balance interpretation. The packet reserves room for contrary clues and lists class citations by their visible content. A field supporting both choices gets one citation.

The review tool opens the held-out simulator references only during comparison. Supplying the same `--inventory` lets it score synthetic classes after rechecking the frozen report, the key and the fixture generator. Other class suggestions stay unjudged. `judged_by_kind` splits evaluated classes and functions. The tool counts imported batches and makes zero external calls. If measuring a separate reviewer, record its actual calls independently and supply measured `--manual-actions` and `--baseline-actions`. Consider another study only if coverage improves or manual effort falls with no added errors. There is no path here for edits, approvals, code execution or publication.

## Headless Wesnoth ownership check

On a Linux machine with a compatible Battle for Wesnoth installation, use the following from the checkout root. The runner uses temporary local configuration and an offline [Wesnoth unit scenario](https://wiki.wesnoth.org/LuaAPI/unit_test). It needs the engine, game data and referenced map. It creates its output directory, which must be new.

```sh
mkdir -p .sledgehammer-local
python3 scripts/discovery/wesnoth.py --binary wesnoth --out .sledgehammer-local/wesnoth-test
python3 scripts/discovery/scorecard.py --wesnoth .sledgehammer-local/wesnoth-test
```

Use `--data-dir` for an unpacked data root. The [protocol](../scripts/discovery/wesnoth-protocol.json) keeps eight numeric channels in a different hidden order across launches. Recruitment must debit the actual cost and add exactly one unit. Injuring either unit must distinguish that unit's health from the other unit's health. Switching the observed unit and changing the other side's gold are controls. A duplicate treasury channel or a missing intervention must cause abstention.

This tests ownership using headless engine telemetry. There is no rendered selection UI, memory scan or Windows address evidence in this result. The project already mentioned this title, so report prior exposure. An independent assessment still needs a separately selected title or recording, frozen reference labels and an independent scorer.

## Measure capture cost

```powershell
python scripts/discovery/soak.py
python scripts/discovery/soak.py --viewer .\target\release\sledgehammer-watch.exe --short 720 --every 1 --long 0
python scripts/discovery/soak.py --viewer .\target\release\sledgehammer-watch.exe --short 30 --every 1 --rotate
```

The first command compares short profiles, then runs two hours of paced offload. The second runs ten 12-minute comparisons, first without the monitor and then in reverse order with its actual Blood parser, advice and GDI drawing in a memory surface. It never opens a window or captures the desktop. Viewer composition on a physical monitor remains unmeasured. The default workload uses 64 MiB of generated pages, a 384 MiB private recorder limit and a 1 GiB free disk reserve.

Use the third command when background activity varies. Each of five rounds puts each workload in a different position, pairing monitor off and on back to back. This takes about 25 minutes with the viewer. The report gives the median and range of the five paired changes for each workload. Keep the spread visible when deciding whether a difference is reproducible.

If the status in `cost.json` is `interrupted`, repeat the same command with `--resume $costJson`. It verifies the measured binaries, budgets and completed runs in order. A new folder records their provenance and repeats the unfinished leg in full. The earlier file stays intact. A busy Windows reader can delay an atomic replacement. Lost status updates are tracked separately from pictures and memory changes.

The private `cost.json` records scheduler p95 and p99 intervals, missed ticks, sample gaps, peak private memory, host commitment, sweep timing, scratch and retained bytes, CPU time and checkpoints. Read `cost.md` for the comparison tables, or use `python scripts/discovery/soak.py --report $costJson` to regenerate them on stdout. Capture cost uses the baseline with the same viewer setting. Viewer cost compares the same workload with the viewer on and off. A separate long run has no paired baseline.

The recorder reopens the checkpoint and compares every page. The short profiles must produce identical change logs for the same input. The picture workload compresses synthetic frames with zlib. Audio is disabled and gaps are unknown. A 60 Hz scheduler is a proxy for scheduling pressure. The proposed 5% gameplay p95 target still requires measured frame times in a matched, authorized game session.

For an existing authorized recording, `recording_budget.exe sample-cold <memory.bin>` estimates compression of a limited sample of readable writable chunks. The result is an upper bound for data that stays quiet. It cannot predict the private memory peak of a playing game.
