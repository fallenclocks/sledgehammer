# Discovery decisions

## HUD lab

- Keep the player, screen reader and analyst separate. The local bridge assigns capture times, sends numeric notes through the existing play CLI and accepts only question indices from an optional analyst. A desktop operator can use the visible toy without an API.
- Keep screen predictions separate from address matches and approvals. A score of 1 can still describe two equally plausible places. Require a different start and matching build when comparing recordings. A missing action is unresolved.
- Keep cross-game guesses out of the knowledge used for discovery. In the two synthetic variants, matching by signs and co-occurrence confused two of three roles. Compare any successor with a cold start on held-out mechanics.
- See [HUD lab](docs/HUD-LAB.md) for the reproducible experiment, its limits and the private file contracts.
- Continuous runs use one window and one analysis worker. A move can come from the window, an idle timeout or a headless planner. Never attribute a window click to an individual model. Keep same-start checkpoints separate from fresh-start verification. Record a stall when the evidence budget runs out.
- The RDR2 Story Mode pilot established foreground capture and visible objectives only. The player failed to demonstrate the requested menu transitions before timeout. Do not assume the toy's Skydive handoff generalizes to a game. The owner closed Skydive and does not consider this route viable.

## Passive discovery

- The owner chose file-only analysis first, then a single optional data snapshot, followed by ordinary player-controlled recording when behavior matters. This supersedes autonomous Skydive control as the preferred real-game path. See [passive discovery](docs/PASSIVE.md).
- Compare only matching builds. Keep the selected executable separate from its game library. Count unresolved identifiers separately from readable names. Shared fields suggest comparisons and cannot establish a type's role. Never promote a candidate based on OCR or a static layout.
- The native recorder keeps the foreground check and the existing process safety gate. Pictures-only sessions use a distinct schema and cannot enter the memory learner. The microphone is opt-in. Files stay in the ignored private directory.
- OCR runs locally after capture. The two scales must agree on the scene, label and value. Keep phrases, conflicts, out-of-range frames and excess labels in the timeline for inspection. Restrict automatic memory comparisons to the warm-up and checkpoint bounds and require another start for restart comparisons.
- Use sparse lookup blocks for startup data, sparse noise history for quiet pages, bounded change batches and at most four checkpoint compression workers. When available memory falls below the reserve during recording, stop early, save and defer analysis. A successful fixture run cannot establish commercial-game accuracy or frame-time cost.
- Automatic comparison is post-capture only and accepts a completed local passive result with the same build, a different launch, an overlapping label and a matching saved digest. Only an explicit earlier result enables live jump marking. Preserve the evidence trail and open questions without inferring role transfer.

## Passive monitoring and long recordings

- Keep capture and lifecycle ownership in Rust and the passive worker. The optional Blood window reads bounded local status files once a second. It never opens the game or microphone, sends input or owns the recorder. Closing the window or pressing Ctrl+C in an attached snapshot viewer leaves the background worker running. A snapshot's copy milestone allows closing the game before report generation finishes.
- Derive the opt-in narration meter from PCM accepted by the WAV writer. An open device alone is insufficient. Distinguish no device, missing buffers, quiet PCM, recovery and dropped audio. Preserve interruptions in the final summary even after recovery. A level measures signal energy and cannot identify a speaker or judge speech clarity.
- Keep readable-page masks independent from compact nonzero payloads during capture and replay. This preserves zero-valued evidence and holes. Only fixed program data can use the optional temporary file. Leave live pages in RAM and preserve the memory and change file formats. Expire noise before the eight-bit sweep clock wraps. Bound change batches and checkpoint queues independently.
- Reconcile the last monitor reading after both capture threads finish. A key or stop file can interrupt a sweep, so the picture thread can finish first. A periodic checkpoint records the last sample time, which can precede the instant the file was written. Report that sample time separately from elapsed recording time.
- Keep activity prompts optional. They use elapsed time and explicit marks. The viewer does not infer what the player did. Measure capture with the synthetic `recording_budget` example and confirm real game performance separately. See [the passive guide](docs/PASSIVE.md#long-sessions).

## Monitor artwork and unattended library discovery

- Build the monitor header and Windows icons from `docs/art/logo.svg`. The README banner uses the same `mark()` in `scripts/readme-art.py`. Rasterize once at build time and verify the resources in a staged executable. Keep SVG parsing, build tools and the source checkout out of the viewer's runtime dependencies.
- With `library --json`, reserve stdout for one result and use stderr for progress. Count requested roles, candidates, emitted IDs and independently verified meanings separately. A table can contain multiple IDs for a single role and can exist while empty.
- Matching a display over many samples or restarts cannot resolve a tie between a gameplay field and a synchronized copy. Only inherit a search's readings when the surviving routes resolve to one field with the same representation. Retain the routes for later comparisons. Store only their agreement, never the transient address. Legacy or newly imported routes remain ambiguous until checked together.
- Evaluate file-only discovery, live structure, labeled observations, model decisions and owner review separately. A scripted numeric feed from a synthetic game measures the assisted path. It provides no evidence for automatic recognition of an unfamiliar game's screen or the behavior of its lifecycle functions.
