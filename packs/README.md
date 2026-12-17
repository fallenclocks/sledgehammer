# Engine packs

An engine pack (`sledgehammer.engine-pack/1`) is one strict JSON file per engine family. It holds the signals that recognise the engine, a ledger of every outside source and the lane it was filed under, the name hashes the engine uses, recipes that locate and read the engine's own tables, hazards the tools must obey, the titles of the family and its local answer keys. A pack holds no addresses and no game bytes.

The format, the loader and the recipe runner live in `sledgehammer-discover` (`engine_pack`). Packs live with the framework that earns the knowledge: a game's pack sits in that framework's repository, next to its self-test profile. This folder keeps the packs Sledgehammer ships for engine recognition and testing:

| File | Engine | Why it is here |
| --- | --- | --- |
| `known-answer.json` | The mini game in `tests/known-answer` | End-to-end test of `identify` and recipes in Windows CI |
| `redengine4.json` | REDengine 4 | The rehearsal game with a local answer key |
| `unreal.json` | Unreal Engine 4/5 | Clean-room UE4/UE5 recognition, hazard gating, and `unreal-scan` companion pack |
| `unity-il2cpp.json` | Unity IL2CPP | Clean-room IL2CPP recognition (zero false positives on Unity Mono) and `read-il2cpp` companion pack |

Check packs with:

```text
sledgehammer-discover pack check packs/*.json
sledgehammer-discover identify <game.exe> --pack <pack.json>... [--install <game folder>]
```

Recipes that read the disk image run with `sledgehammer-discover pack run` and `pack verify`. A walk recipe with `"read_from": "loaded_image"` reads the module as the running game maps it, for tables that start-up code fills and for builds whose code is scrambled on disk. It runs through the recorder's live link, from `sledgehammer-mcp <game.exe> --pack <pack.json>` and its `live_pack_run` tool: the recorder copies the game module into a private buffer (pages it cannot read stay unread, and a step that touches one fails), runs the recipe on the copy twice, and both reads must pass every invariant and agree. The rows go to a private report under `.sledgehammer-local/`; the tool answers with counts. The pack's hazards bind as for every `live_*` tool.

`pack verify` takes that report with `--live-report <pack-run.json>` (repeatable; each applies to the build whose hash it carries, `--exe` or an `--older`): the game's two agreeing reads stand for the invariants and the repeat, the controls run the same steps over the unrelated programs' files, and an older build counts for the backtest when its own report is given. For a game whose code is scrambled on disk, `--harvest <harvest-*.json>` gives `--exe` the catalog of the recorder's in-process harvest, so `label` recipes select from the registries the running game holds:

```text
sledgehammer-discover pack verify --pack <pack.json> --exe <game.exe> --harvest <harvest.json> --live-report <pack-run.json> --control <a.exe> --control <b.exe> --control <c.exe>
```

Rules a pack check enforces:

- Unknown fields are refused, the file is at most 1 MiB, IDs are unique.
- Every recipe, hash and hazard names its origin: `own`, or a source in the ledger whose lane allows it. A `data_list` source (a list of names) can only score the pipeline while `list_names` is `never`, the default. A `forbidden` source (leaks, keys, decryptors, dumps) is recorded so nobody adds it again, and nothing may cite it.
- A recipe's grade is at most `registry_name`, `registry_hash`, `rtti_slot` or `reflection_metadata_unverified`. Nothing a pack reads counts as verified.
- A walk recipe has 1 to 32 steps, a row limit and at least one invariant.
- Hazards name titles of the pack, or `*`. A title of a recognised engine that the pack does not list gets `refuse_discovery_probes`.
