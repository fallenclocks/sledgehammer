# Find candidates from labelled trials

Automatic high confidence, batch eligibility and model approval require a tool-checked action differential bound to the current project revision, exact build, goal and target. The frozen prediction must be supported on fresh held-out trials. A registry or pack match, one watchpoint, signatures, repeated structural checks and unbound or historical experiments cannot establish behavior. A person may review a lead individually.

## Owner review for a goal

Folder discovery needs neither recordings nor a model account. For behavioral evidence, use a separate goal-driven project session. Standalone `freeze` and `compare` cannot satisfy this check.

1. Freeze the goal and target with `goals trace freeze` or `trace_freeze` before collecting test trials. For CLI `--out`, choose a new private file outside the installation and recordings. Keep the project's private `trace-freezes/` record.
2. Collect fresh local test files in the same recordings directory after freezing. Complete the plan's test data and labels. Keep the frozen prediction unchanged.
3. **Owner only.** Before looking at the result, check the new recordings and every trial label against the actual actions, timing, sources, matched controls and competing trials. Verify freshness. Only the local owner may run the following command after that review. This records a declaration and cannot authenticate who reviewed the trials. There is no MCP equivalent.

```text
sledgehammer-discover goals trace attest --project <dir> --recordings <dir> --goal <id> --plan <completed.json> --confirm-fresh-labels --json
```

4. Run `goals trace confirm` or `trace_confirm` with the exact same completed plan, goal, project and recordings. Without matching review, `comparison_only=true` and `owner_confirmed=false` mean the comparison left the goal and replication log unchanged. Only a supported result can supply the required behavioral evidence.

## Designing trials

Choose one observable event. For instance, compare confirming a selection
with reading the same panel and with cancelling the selection. Vary the
order and match starting conditions. Keep held-out recordings out of the
discovery folder. Keep traces, plans and detailed reports private.

## Prepare a training plan

An import without a plan can report recording readiness only.
`window_ms_groups` maps window lengths to verified trace SHA-256 digests with
usable leaf data. Pick training sessions from one group. Gaps may still
exclude individual trials. A filename, input, detector peak or harvest
cannot supply an outcome label.

Save the following structure as UTF-8 JSON. Replace the digest placeholders
and example times. The example shows one moment per role. Supply at least
five independent moments **per role** after exclusions. Include positives
and matched negatives in each session.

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

Use a consistent trigger instant and annotate it independently of function
activity. Only `manual` and `independent_marker` are accepted. Optional
`uncertainty_ms` defaults to zero. Each span must cover at least one
sampling window. Discovery and comparison plans accept up to 4096 labels
and 64 distinct combinations of role and cohort. Cohort names must be
nonblank and at most 128 UTF-8 bytes.

```text
sledgehammer-discover differential --recordings <folder> --plan <training.json> --limit 20
sledgehammer-discover run ... --recordings <folder> --differential <training.json>
```

## Synchronized voice narration (`narration-align`)

Instead of hand-editing timestamps, you can narrate gameplay actions aloud during a developer recording session and align the transcript to `.shtrace` windows offline:

1. **Capture synchronized audio (developer-only):** run `pwsh -File scripts/live-session.ps1 -Exe <path-to-game.exe> -RecordAudio` (forwarding `-RecordAudio` to `scripts/selftest/selftest.ps1 -Scenario record`). `sledgehammer-recorder`'s `AudioRecorder` writes 16 kHz mono 16-bit PCM WAV audio (`<nonce>.wav`) via WinMM `CALLBACK_EVENT` alongside an atomic `sledgehammer.audio-sync/1` JSON sidecar (`<nonce>.audio.json`) recording the exact `exe_sha256` and monotonic `trace_start_ms` when capture started (skipping cleanly when no microphone input device is present). Audio capture never ships to players (`waveInOpen` is forbidden in player binaries by `scripts/release-guard.py`).
2. **Transcribe locally and align:** transcribe `<nonce>.wav` with any offline speech-to-text tool producing SRT (`.srt`), WebVTT (`.vtt`), OpenAI Whisper / `faster-whisper` JSON (`"segments"`), `whisper.cpp` JSON (`"transcription"`), or native `sledgehammer.narration/1` JSON, then run:

```text
sledgehammer-discover narration-align --trace <session.shtrace> --transcript <file.srt|.vtt|.json> \
  [--audio-sync <session.audio.json>] [--audio-wav <session.wav>] [--offset-ms 0] \
  [--pre-ms 1000] [--post-ms 1500] [--query "phrase1,phrase2"] \
  [--out-json <aligned.json>] [--out-html <player.html>] [--out-plan <training.json>]
```

* **Trace lift alignment (`--out-json`, schema `sledgehammer.narration-report/1`):** verifies the `sledgehammer.audio-sync/1` build digest against the trace, normalizes transcript timestamps onto the `.shtrace` clock (`trace_start_ms + offset_ms`), expands each spoken cue by `[start - pre_ms, end + post_ms]` (defaults `1000` / `1500` ms), and ranks overlapping leaf and stack functions by window-occurrence lift (`segment_rate - baseline_rate`).
* **Private offline synced HTML player (`--out-html`):** generates a self-contained, zero-CDN, CSP-safe offline timeline with `<audio id="player" controls>` (when `--audio-wav` is passed), click-to-seek cues, and live `timeupdate` highlighting of active leaf/stack RVAs and lift percentages. Keep transcripts, audio, JSON reports, and HTML viewers private.
* **Executable `differential` plan (`--out-plan`, requires `--query`):** matches spoken segments containing any comma-separated query term as `positive` moments and selects non-overlapping remaining cues as alternating `matched_negative` and `confounder` controls, emitting a ready-to-run schema-1 plan (`source: "independent_marker"`, exact `exe_sha256` and trace SHA-256) for `sledgehammer-discover differential --recordings <folder> --plan <training.json>`. Spoken alignment still reflects observational correlation; verify candidates on held-out `freeze`/`compare` sessions before attributing roles.

## Interpret the ranking

1. Check `trials`, `dropped` and `reasons`. Nearby triggers of the same
   role and cohort merge within the after span. Overlapping trials, gaps,
   loads, pauses, lost focus or uncertainty longer than the after span can
   exclude trials. Only a gap in the after span excludes one: the score
   does not look before the event, so a gap there leaves the trial out of
   `preceding` alone. Inadequate role support, missing cohorts, unmatched
   sessions or stack-only recordings yield `insufficient_evidence` and no
   candidates. Invalid clocks, duplicate windows, unknown digests and
   mixed sampling modes are errors.
2. Each valid trial contributes at most one hit per function across all
   complete windows in the after span. For example, four hits in five
   positives, one in five negatives and three in five confounders give
   a score of 0.8 − 0.6 = 0.2. The highest control cohort rate sets the
   penalty. Check the actual hits and denominators in `positive`,
   `positive_trials` and each `controls` pair alongside `positive_rate`
   and `control_rates`. The separate `preceding` score describes the
   before span and does not affect ranking.
3. `ranked` lists functions scoring at least `min_score`, best first. The
   order is by the score or, when that is lower, by the positive rate minus
   `background`: how often the function runs in the rest of the same
   recordings, as the share of spans of `after_ms` that hold it. A function
   that runs all the time can miss a handful of controls by chance; this
   puts it below one that runs only after the event. Ties go to more
   positive hits, then to the lower background, then to the lower RVA.
   `background` never changes a score, and it is absent when fewer than 100
   windows lie outside the spans after the positives. `--limit` accepts
   1 through 100. `truncated` signals additional qualifying rows.
   `no_candidates` means adequate trials but no qualifying rows.
   `min_margin` applies later when testing a fixed rival.

## Test the prediction

Choose a plausible competing explanation and a distinct rival RVA seen in
training leaf samples. Write a prediction JSON object with the entire
training plan under `training`, numeric `candidate_rva` and `rival_rva`, and
three short, distinct strings in `hypothesis`, `alternative` and `falsifier`.
Run the first command before collecting fresh test sessions.

```text
sledgehammer-discover freeze --recordings <folder> --plan <prediction.json>
sledgehammer-discover compare --recordings <folder> --plan <experiment.json>
```

Use a separate, immutable copy of the training folder for selection. Keep all candidate selection and hypothesis generation away from held-out evidence.

Save the first command's output as `experiment.json` and preserve its
`commitment` separately. Fill only the top-level `test` array with fresh
trace digests and `labels` with test moments using the same cohorts. The
second command needs the original and fresh recordings. A digest can
detect edits but cannot prove when the prediction was made or whether two
recordings represent independent play.

For a [schema 1 comparison](COMPARISONS.md), add `candidate_rva`,
`rival_rva` and `test` to the training plan and append test moments to
`labels`. This path has no commitment. A high training score can occur by
chance when many functions are screened. Even a replicated association
cannot identify a function's purpose, execution count or callers.


## Review the resulting report

Supply both `--differential <training.json>` and `--comparison <experiment.json>` on the normal `run` command with the combined recording folder. A discovery plan referencing a comparison test digest is refused. In **Investigations**, inspect the strongest control cohort, exclusions and positive trial rate. Review the frozen prediction, alternative and reasons before interpreting the margin. A legacy comparison has no frozen-plan digest. Preserve the first result even if a prediction fails. Use fresh recording sessions for any changed prediction.
