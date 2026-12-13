# Reading indexed metadata

The developer command `read-metadata` converts one already indexed content file into a private [observation exchange](OFFLINE-INDEX.md). It prints JSON to stdout and leaves the installation and active revision untouched. Keep the game closed and both directories quiescent. Keep the output local because it includes keys, paths and declarations.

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

The host owns the build, source digest, locator, domain and record IDs. It validates the complete result through `Observations::read`. The trait is an in-process API for content declarations. For archive members or native evidence, use the full observations exchange described in [Offline indexing](OFFLINE-INDEX.md).
