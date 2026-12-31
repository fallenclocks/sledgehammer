# Labelled trials: reference

The rules behind [labelled trials](DIFFERENTIAL.md).

Automatic high confidence, batch eligibility and model approval require a tool-checked action differential bound to the current project revision, exact build, goal and target. The frozen prediction must be supported on fresh held-out trials. A registry or pack match, one watchpoint, signatures, repeated structural checks and unbound or historical experiments cannot establish behavior. A person may review a lead individually.

## Rules for a plan

- `window_ms_groups` maps window lengths to the checksums of verified recordings with usable leaf data. Pick training sessions from one group. Gaps may still leave out single trials.
- A filename, an input, a peak found by a detector or a harvest cannot supply a label. Only `manual` and `independent_marker` are accepted as a source.
- `uncertainty_ms` is optional and zero if left out. Each span must cover at least one sampling window.
- Plans accept up to 4096 labels and 64 different combinations of role and cohort. Cohort names must not be blank and hold at most 128 UTF-8 bytes.
- `run` refuses a training plan that names a recording of the comparison's test set.
- A digest can detect edits. It cannot prove when a prediction was made or whether two recordings are independent play.

For a [schema 1 comparison](COMPARISONS.md), add `candidate_rva`, `rival_rva` and `test` to the training plan and append test moments to `labels`. This path has no commitment, so its comparison has no frozen-plan digest.

## Interpret the ranking

1. Check `trials`, `dropped` and `reasons`. Nearby triggers of the same role and cohort merge within the after span. Overlapping trials, gaps, loads, pauses, lost focus or uncertainty longer than the after span can exclude trials. Only a gap in the after span excludes one: the score does not look before the event, so a gap there leaves the trial out of
   `preceding` alone. Inadequate role support, missing cohorts, unmatched sessions or stack-only recordings yield `insufficient_evidence` and no candidates. Invalid clocks, duplicate windows, unknown digests and mixed sampling modes are errors.
2. Each valid trial contributes at most one hit per function across all complete windows in the after span. For example, four hits in five positives, one in five negatives and three in five confounders give a score of 0.8 − 0.6 = 0.2. The highest control cohort rate sets the penalty. Check the actual hits and denominators in `positive`,
   `positive_trials` and each `controls` pair alongside `positive_rate` and `control_rates`. The separate `preceding` score describes the before span and does not affect ranking.
3. `ranked` lists functions scoring at least `min_score`, best first. The order is by the score or, when that is lower, by the positive rate minus
   `background`: how often the function runs in the rest of the same recordings, as the share of spans of `after_ms` that hold it. A function that runs all the time can miss a handful of controls by chance; this puts it below one that runs only after the event. Ties go to more positive hits, then to the lower background, then to the lower RVA.
   `background` never changes a score, and it is absent when fewer than 100 windows lie outside the spans after the positives. `--limit` accepts
   1 through 100. `truncated` signals additional qualifying rows.
   `no_candidates` means adequate trials but no qualifying rows.
   `min_margin` applies later when testing a fixed rival.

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
