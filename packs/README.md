# Engine packs

An engine pack (`sledgehammer.engine-pack/1`) is one strict JSON file per engine family. It holds the signals that recognise the engine, a ledger of every outside source and the lane it was filed under, the name hashes the engine uses, recipes that locate and read the engine's own tables, hazards the tools must obey, the titles of the family and its local answer keys. A pack holds no addresses and no game bytes.

The format, the loader and the recipe runner live in `sledgehammer-discover` (`engine_pack`). Packs live with the framework that earns the knowledge: a game's pack sits in that framework's repository, next to its self-test profile. This folder keeps the two packs Sledgehammer uses as test material:

| File | Engine | Why it is here |
| --- | --- | --- |
| `known-answer.json` | The mini game in `tests/known-answer` | End-to-end test of `identify` and recipes in Windows CI |
| `redengine4.json` | REDengine 4 | The rehearsal game with a local answer key |

Check packs with:

```text
sledgehammer-discover pack check packs/*.json
sledgehammer-discover identify <game.exe> --pack <pack.json>... [--install <game folder>]
```

Rules a pack check enforces:

- Unknown fields are refused, the file is at most 1 MiB, IDs are unique.
- Every recipe, hash and hazard names its origin: `own`, or a source in the ledger whose lane allows it. A `data_list` source (a list of names) can only score the pipeline while `list_names` is `never`, the default. A `forbidden` source (leaks, keys, decryptors, dumps) is recorded so nobody adds it again, and nothing may cite it.
- A recipe's grade is at most `registry_name`, `registry_hash`, `rtti_slot` or `reflection_metadata_unverified`. Nothing a pack reads counts as verified.
- A walk recipe has 1 to 32 steps, a row limit and at least one invariant.
- Hazards name titles of the pack, or `*`. A title of a recognised engine that the pack does not list gets `refuse_discovery_probes`.
