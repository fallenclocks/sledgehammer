# Offline projects: reference

How a run behaves inside, the format for facts from other readers, and matching registry keys. To index a game and read the report, use [the guide](OFFLINE-INDEX.md).

## Run or reopen a project

The CLI and Desktop can call the same developer library function, `sledgehammer_discover::offline::run(&options, cancelled, progress)`. `offline::Options` owns the installation root, separate project output, index limits, executable and observation selection, optional recording and experiment paths, and review inputs. Set `resume` to reuse an existing project. Reopening a saved investigation only reads the active report. It does not start a new run or silently import fresh recordings.

A run reports indexing, import, comparison/review and publishing in order. Optional stages may have no inputs. The done event follows atomic replacement of `report.html`. Check `Outcome.run.partial` even when the function succeeds. The result also includes the active disk revision, the stable report entry and the immutable snapshot manifest. A single writer lock spans disk processing, recording import and publication. Cancellation is cooperative at batch and stage boundaries and while writing pages. Large imports may finish before cancellation takes effect. An interrupted attempt leaves completed module checkpoints for an explicit resume. A disk revision or import may already have advanced while the previous report remains on disk. Verify the revision and import before using that report as current evidence.

During a recording refresh the writer temporarily backs up the previous private import on the project volume. Leave room for a copy of the saved session list, combined harvest and summary. Cooperative cancellation or a publication error restores these files and the pre-import ledger while the writer lock is held. With the same disk revision the previous investigation is usable again after rollback. Readers may report stale inputs while replacement is in progress. A disk revision change, forced termination, OS crash or storage failure can still require an explicit resume and fresh import. Standalone recording analysis continues to update its saved import immediately.

Each successful run adds a private `offline_run` object with schema `sledgehammer.offline-run/1` to the snapshot manifest. It records tool version, build, disk revision, canonical observation and derived trace digests, fresh import digest, resource policy, enabled stages and final partial status. `inputs_sha256` binds the exact supplied experiment, review and related input bytes. Use `run --engine-pack <pack.json> --directions <directions.json>` or the corresponding library options to validate and fingerprint either file independently. This step never applies pack recipes, launches a program or performs the recorded actions. The digests identify the supplied files. They make no claim that a recording was produced with them. A different experiment can reuse the same disk revision and still yield a distinct report. These pins stay out of the shareable aggregate counts.

## Input contract

Use UTF-8 JSON without a byte order mark. Source paths use forward slashes, are relative to the installation and must match inventory entries. Supply the lowercase SHA-256 of the entire selected EXE as `build`. Each source has its own file digest, reader, version and domain. Give each source and record a unique local ID. The importer normalizes the IDs and keeps the source of every fact.

| Source kind | Predicates | Required identity |
| --- | --- | --- |
| `content` | `requests`, `content_only` | Same package digest and domain for a choice and its action |
| `content` | `uses_selector` | Hex selector as object, registry and width such as `quest_vm.u16` as scope |
| `registration` | `routes_to` | Selector as subject, same domain and registry scope, target in the indexed source module |
| `access` | `calls`, `reads`, `writes` | Source module digest as scope, module-relative subject and a module-relative destination or typed field |

Write addresses as the full module SHA-256 followed by `+0x1020`, fields as `quest_instance+0x28:u16` and selectors as hex strings. Widths are `u8`, `u16`, `u32` or `u64`. Display text and unknown predicates never establish routes.

Queries are exact and case sensitive. For reverse queries, copy the canonical spelling from the forward result. Competing routes can yield `ambiguous`. A supported path describes reported static evidence only. It cannot establish execution, verify a reader's claim or authorize a binding. Queries stop at 16 levels or 1,024 inspected edges and label incomplete results `truncated`.

## Export observations from FableExt

FableExt's developer command `fablex observations export <root> --exe <main.exe> --out <file> --rules <rules.json>` reads supported `.bxml`, `.str`, `.slt` and `.zip` members with the game closed and writes a private exchange outside the game folder. Pass that file to `index` or `run` with `--observations`. Files that no Sledgehammer reader opens, such as packages, string tables and databases, are hashed only when the exchange names them, and each digest is checked again before activation. Files no exchange names stay skipped. Sledgehammer does not depend on FableExt: any reader that writes the same envelope works, and the tests read a normalized example without it.

The exchange schema is pinned to major version 1. `sledgehammer.observations/1.1` adds an optional `member` to a source: the archive member path inside the package named by `locator`, whose digest is the package's. Members are checked like locators, so `..`, absolute paths, drives and backslashes are refused. Another major version, or a minor newer than 1.1, is reported as unsupported and nothing is activated. Adapters only report content facts. They cannot report `routes_to`, `calls`, `reads` or `writes`, so a choice from FableExt alone stops at `missing_route` or `content_only`.

## Storage and retries

Pass the observations file on every run that should include it. Omitting it creates a disk-only revision. A failed import leaves the previous project active.

The active revision stores canonical metadata in `revisions/<revision>/observations.json`. Offline queries recheck its digest and recorded sources against the project. Keep the project, input and query results private. Share only the counts in `summary.json`.

## Match external registry keys

Use `match-keys` to compare two local JSON arrays without opening an installation or changing a project. Each file must be regular, at most 16 MiB and reachable without symbolic links. Each request can include up to 50,000 rows and 100,000 keys. Keep both files and the JSON report private.

Save these synthetic rows in `rows.json`. Use a distinct `domain` for each registry in each build. The same numeric ID can mean different things in different domains. Use one `width` per domain, either 32 or 64 bits. The `handler` is a numeric token that identifies the target.

```json
[
  {"domain":"quest","width":32,"id":42,"handler":100},
  {"domain":"journal","width":32,"id":42,"handler":101}
]
```

Save the matching source record in `keys.json`. Supply an `exact` numeric ID only when the source directly associates it with that name. Otherwise omit `exact`. Set `source` to the original record ID. Only `observed` keys without `exact` participate in hash inference.

```json
[
  {"domain":"quest","source":"dialogue","origin":"observed","name":"open_entry","exact":42}
]
```

```powershell
sledgehammer-discover match-keys --rows rows.json --keys keys.json --json
```

The `matches` array follows the order of the rows. The quest row has an `exact` match for `open_entry`. The journal row stays `unknown`. Observed exact IDs take priority. A hash-only match is a `candidate`, and competing interpretations may be `ambiguous`.

To inspect a match, use its zero-based `evidence` index to find the source records in the report's `evidence` array. The `trials` array shows each algorithm's training matches, held-out matches and overlaps with synthetic control IDs. Generated spellings (`generated`) and model guesses (`model`) are diagnostic only. This command prints JSON even without `--json` and never exports a binding or writes a name book.

For each domain, the matcher sorts distinct eligible IDs and reserves every third ID for validation. Literal IDs and IDs with conflicting handlers are excluded. A source can contribute to support only once. The matcher requires at least three training hits and one held-out hit. Their sum must exceed the largest overlap across all compatible algorithms and 16 independently generated sets of unrelated IDs of the same size and width. This screening rule cannot establish that a name is correct.

To run the standalone synthetic check on Linux or Windows, use `cargo test --locked -p sledgehammer-known-answer --test external_keys -- --nocapture`. The test compares full, withheld and empty vocabularies with a separate numeric registry. It does not read a game installation.

## Localized text in desktop Evidence

Browse keys searches key names and observed `display_text` messages without regard to case.
A message match shows the full direct record count for that key. Text-only keys appear
in the Localized text group. Open a key to page through path evidence first, then
messages sorted by locale and record ID. Inspect a message for its locale and source.
The text documents content only. It establishes neither routing nor execution and
adds no support to path conclusions. These messages stay in the local desktop view
and are excluded from CLI and MCP explanation packets.

Use All, Functions or Text to narrow the directory before paging. Text includes
keys that also have path evidence. Functions includes both ends of observed calls,
counting a self-call once per key. Select a main executable location and choose
Look up function to see incoming callers and outgoing callees by relative address.
Explain key follows the key's path evidence separately.
