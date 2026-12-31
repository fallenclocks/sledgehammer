# Reading facts from a game's data files

Some games say in their data files what a menu choice asks for, or which fields a class has. These commands turn such a file into facts that an [offline project](OFFLINE-INDEX.md) can use, each with its source. They read files only, with the game closed, and what they write is private.

| The file is | Command |
| --- | --- |
| A list of choices and what they ask for, one JSON object on each line | [`read-metadata`](#json-lines-v1) |
| A list of classes and their fields | [`read-reflection`](#reflection-and-property-metadata-read-reflection) |
| Unity's `global-metadata.dat` | [`read-il2cpp`](#unity-il2cpp-metadata-read-il2cpp) |
| Something else | [Write a reader](#adding-a-reader) |

A fact from a file says what the file declares. It does not show that the game does it, and it approves nothing.

## JSON Lines v1

Select `--reader jsonl` for a UTF-8 `.jsonl` file without a BOM. Each line must contain exactly one object in one of these two forms. This example is synthetic.

```jsonl
{"key":"hello","request":"wave","registry":"vm.u16","selector":"0xa"}
{"key":"look","request":"show","content_only":"map"}
```

Each row declares that a choice requests an action in the supplied domain. The first action uses selector `0x000A` in registry `vm.u16`. Registry widths are `u8`, `u16`, `u32` or `u64`. The second action ends at the content record `map`. Native handlers require separate evidence. No declaration authorizes exports.

Here is a PowerShell example assuming the synthetic installation already contains a single supported executable and `data/actions.jsonl` with the rows above. Use a fresh private output directory outside the installation.

```powershell
$tool = (Resolve-Path .\target\debug\sledgehammer-discover.exe).Path
$root = 'C:\lab\input'
$out = 'C:\lab\project'
$facts = 'C:\lab\actions.json'
& $tool index $root --out $out
if ($LASTEXITCODE) { throw 'Index failed' }
$json = & $tool read-metadata $root --project $out --source data/actions.jsonl --domain events --reader jsonl
if ($LASTEXITCODE) { throw 'Reader failed' }
[IO.File]::WriteAllText($facts, ($json -join "`n"), [Text.UTF8Encoding]::new($false))
& $tool index $root --out $out --observations $facts
if ($LASTEXITCODE) { throw 'Import failed' }
& $tool explain --project $out --query look
```

Expect `content_only` for `look` and `missing_route` for `hello`. The new revision uses the supplied exchange alone. Existing exchanges are never implicitly merged.

The source must match an indexed metadata locator exactly, using forward slashes. The reader rechecks path components and hashes the bytes it parses. It takes the build digest from the project. Import checks both digests against the new inventory before activation. Unknown fields, blank lines, invalid selectors, empty files and changed sources fail the whole read.

Input and exchange are each limited to 16 MiB, with at most 4,096 bytes per decoded field and 32 path components. One source and two records per row allow up to 32,767 rows before deduplication. The byte limit may be reached sooner.

## Adding a reader

Implement [`readers::Reader`](../crates/sledgehammer-discover/src/readers.rs) in trusted Rust and wire an explicit CLI name. Choose a stable identity and bump its version when interpretation changes. Use an extension indexed as metadata. Decode only the supplied bytes, bound any expansion, emit typed declarations and propagate every error. Add hand-written synthetic tests covering malformed input and an index → read → import round trip.

The host owns the build, source digest, locator, domain and record IDs. It validates the complete result through `Observations::read`. The trait is an in-process API for content declarations. For archive members or native evidence, use the full observations exchange described in [the input format](OFFLINE-REFERENCE.md#input-contract).

## Reflection and property metadata (`read-reflection`)

Use `read-reflection` to ingest engine reflection or property-offset declarations from an already indexed project file into a validated `sledgehammer.reflection/1` snapshot:

```powershell
& $tool read-reflection $root --project $out --source data/reflection.jsonl --domain reflection `
  [--reader reflection-jsonl] [--out reflection.json] [--json]
```

* **Bytes-only reader trait:** decoders implement [`reflection::ReflectionReader`](../crates/sledgehammer-index/src/reflection.rs) in trusted Rust and receive bounded bytes only (never filesystem paths or network access).
* **`JsonLinesReflection` (`--reader reflection-jsonl`):** reads strict UTF-8 JSON Lines without a BOM. Each line must be a JSON object with `class_name`, `field_name`, `offset`, `size`, and `type_tag`:

```jsonl
{"class_name":"PlayerCharacter","field_name":"health","offset":304,"size":4,"type_tag":"f32"}
```

* **Provenance and bounds:** verifies the forward-slash locator against the indexed inventory and checks the SHA-256 of the parsed bytes and the project's main build SHA-256. Enforces a 16 MiB input limit, at most 100,000 entries, `offset <= MAX_FIELD_OFFSET` (`0x10_0000`, 1 MiB), `size` in `1..=4096` bytes, 4,096 bytes per text field, and at most 32 path components.
* **Fail-closed duplicate rejection:** conflicting duplicate `(class_name, field_name)` declarations reject the entire snapshot rather than picking a winner.
* **Reconciliation with `object-graph --reflection`:** passing `--reflection reflection.json` to `object-graph` produces a `sledgehammer.reflection-reconcile/1` report classifying fields as `Matched`, `Unexercised`, `Conflict`, or `DiscoveredOnly`. Reconciliation sets `promotes_to_mutation_verified: false`: agreement between reflection metadata and P-Code recovery never promotes a hypothesis to runtime-verified.

## Unity IL2CPP metadata (`read-il2cpp`)

Use `read-il2cpp` to parse an unencrypted Unity IL2CPP `global-metadata.dat` file (versions `24..=31`, magic `0xFAB11BAF`) offline, optionally paired with `GameAssembly.dll`, and emit either a private `sledgehammer.il2cpp-metadata/1` report (`--out`) or a validated `sledgehammer.observations/1` document (`--out-observations`):

```powershell
& $tool read-il2cpp --metadata Game_Data\il2cpp_data\Metadata\global-metadata.dat `
  --assembly GameAssembly.dll --out il2cpp.json --out-observations obs.json `
  --build-exe Game.exe --locator Game_Data/il2cpp_data/Metadata/global-metadata.dat --json
```

* **Counts-only stdout:** stdout emits only aggregate counts (version, images, types, namespaces, fields, methods, properties, registration candidates). Plaintext type/field/method names and candidate RVAs are written only to `--out` / `--out-observations` and stay on the developer's machine.
* **Fail-closed hygiene:** obfuscated, encrypted, truncated, or misaligned metadata headers fail closed immediately rather than emitting partial or guessed output.
