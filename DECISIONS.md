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

## Folder kickoff, evidence and recorder budgets

- Use the existing `game` project selection and build identity for offline discovery. A single writer holds the discovery lock. A second caller reads status, and closing a viewer leaves the writer alone. The journal records milestones. Only `updated` changes on a heartbeat. The terminal, Blood viewer and assistant use `run` and `seq` to distinguish updates. A complete last event takes precedence over an older summary after interruption.
- Reuse each file reader's result only when the build, installation, reader, index revision, source, artifact and summary agree. A launcher and a companion library have different build identities. Keep unreadable sources withheld and unknown denominators unknown.
- Folder kickoff and `library` share the file clues and system evaluator. A folder pass supplies an empty set of proven fields. Bind each module's private naming report to both source digests and its rendered page. Send counts alone to progress observers.
- Treat the two OCR scales as one observation. Reuse raw recognition only with the same frame, session, order and engine settings. Rebuild context in time order. Explicit owners, isolated target and rival changes and a route that survives discovery, restart and holdout are all needed for a private automatic read. Rank and synchronized copies cannot prove ownership.
- A combined evidence folder remembers prior memory launches. Omission, contradiction or invalidation withholds `current.json` before a new draft can become active. Older tables are historical. Reader suggestions and redacted model proposals have no approval authority. Synthetic outcomes cannot supply a real calling contract or canary.
- Keep the Rust recorder responsible for capture. Blood reads bounded summaries and draws the monitor. With offload selected, use lossless compression for quiet chunks only under RAM pressure, keeping the low-memory stop and staged checkpoint. Measure change-log equality and full-page replay alongside time and space. Headless scheduler intervals cannot establish a game's frame rate.
- The Linux Wesnoth scenario checks numeric ownership using engine events. Prior exposure and the lack of an independent Windows recording or evaluator exclude it from blind address-library claims. Use [the rehearsal guide](docs/DISCOVERY-REHEARSAL.md) for the evidence boundaries.
- A review packet binds the private baseline and anonymous citations before any reply. Only the synthetic type generator and held-out lifecycle traces can score those examples. Suggestions on unjudged data stay hypotheses even when the model agrees with the rules.
- Choose the review control from the unordered pair of roles. Using the preferred role alone leaked the baseline between balance and price. Preserve contrary fields within the citation budget and order class evidence by its visible contents.
- In the MCP simulations, a second on the fake clock can pass in one real millisecond. Both test links wait for the fake launcher's own generation marker on the wall clock. The production boot and consent limits stay unchanged.

## Private preparation and repeatable assessment

- Keep a single writer per installation. Invalidate `current.json` before offline work, remember evidence by exact build and recheck opted-in recording roots on retries. A contradictory launch, changed input or failed consumer check must never restore a historical draft.
- Count requested roles separately from alternatives, system hints and the supporting IDs of an object path. Compare every path component with the held observations. A detached number needs one spatially consistent label on both OCR scales. A selected NPC can supply a control only. Automatic evidence cannot add a writable item recipe.
- Keep the real consumer's structural validation, readiness and release authority separate. Lock the reference before collecting predictions, bind predictions before scoring and count wrong, missed and correctly withheld results separately. Different naming conditions on one recording share evidence. Neither repeatability nor a digest establishes independent testing.
- The Desktop crate has a separate Cargo workspace. Resolve and test its lockfile whenever a shared crate adds a dependency, even if all root workspace jobs pass.
- Retain the HUD benchmark's original shape-only errors. A paired rule change can support an earlier hypothesis only with a unique repeated effect and unchanged controls in both simulations. Two roles left over after a match remain unresolved.
