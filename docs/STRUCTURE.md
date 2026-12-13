# Structural evidence and tool exchange

Start with **Investigations** in a [local report](INVESTIGATIONS.md). Open a location to see nearby direct calls and possible tail transfers. The report and read-only MCP `investigate` packets show up to three edges per direction per step across two hops. `transfers.caller_callee_source` contains triples of caller RVA, target RVA and source. A disk edge and a matching harvest edge describe the same static relationship. Neither establishes execution. The catalog retains the full imported relationship lists.

## Inspect the disk image separately

Use a build-scoped function key from a project. The following PowerShell example assumes the tool path, project directory and executable path from the [offline workflow](OFFLINE-INDEX.md).

```powershell
$queue = & $tool investigate --project $out --limit 1 | ConvertFrom-Json
$key = $queue.items[0].id
& $tool structure --project $out --function $key --depth 2 --exe $exe
```

The entry must be indexed on disk. A trace-only location can still be investigated in the report. Skip `--exe` to use just the disk index and project observations. The full MCP server with a project attached exposes `structure` with `function` and optional `depth`. It never accepts an arbitrary file path. Keep packets private, especially the disk names.

* The neighborhood includes at most 32 locations. It visits up to eight neighbors per direction at depth one or two, preferring disk names. Fanout counts include omitted neighbors.
* The native provider checks the executable digest, then reports local block exits, successors, direct targets and instruction counts. It preserves gaps, missing edges and unsupported entries. The first 32 blocks and field groups are shown with totals.
* The existing data-flow analysis follows up to four direct helper targets. A group shares an argument identity **within the root function**, a dereference path, displacement and width. An unresolved path keeps competing offsets separate. A read, a write and taking an address have distinct meanings. Width alone cannot establish a type.
* Project field uses are grouped only when both source identity and field key match. Model-origin observations are excluded. Use `inspect-struct` to check possible overlaps. The packet is a partial view, with up to 32 observed groups and eight uses per group.

## Exchange calls and fields with a local tool

Use the JSON envelope directly or map a local export to the following UTF-8 CSV columns. Each file describes one executable digest, tool and version. Replace the example digest with the lowercase SHA-256 of the original executable. Convert virtual addresses to relative addresses in the exporting tool.

```csv
build,provider,version,kind,subject,target
aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa,example,1,call,0x1000,0x1040
aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa,example,1,read,0x1040,Record+0x4:u32
```

```powershell
python scripts/structure_exchange.py from-csv $csv $notes
& $tool structure --project $out --function $key --annotations $notes
python scripts/structure_exchange.py to-csv $packet $destination
```

The last command accepts a saved `structure` result or its `neighborhood.exchange` object. For a full result only the bounded disk call graph is exported. The adapter refuses to overwrite output. An empty graph has no CSV rows to carry provenance.

The JSON envelope has schema `sledgehammer.structure/1`, `build`, `provider`, `version` and `notes`. A call has numeric `caller` and `callee`. A read or write has numeric `function` and canonical `field` using uppercase hex displacement and a width tag of `u8`, `u16`, `u32` or `u64`. Every note has a `kind`. Limit each file to 100,000 notes and 16 MiB. The annotation provider returns the input digest, matching count and up to 32 distinct notes for this subject. Save the original input privately.

Adapters exchange declarative metadata. They never execute imported scripts or read proprietary disassembler databases. An external claim remains unverified even if it agrees with a disk transfer. It cannot create a name, direct model citation, binding or address-library ID.
