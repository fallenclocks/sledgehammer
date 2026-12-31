# Signature agreement: reference

The exact rules behind [when an update makes signatures disagree](AGREEMENT.md).

## The agreement check

A patch can move a function while leaving a unique match at its old address.
For example, a pattern and a reference to a string might both identify
`0x1020` on one build. On the next build the pattern still matches at
`0x1020`, but following the string reference now gives `0x1080`. The
resolver withholds that ID in either signature order. Its error reports the
two signature indices and their targets.

The check compares final RVAs after applying offsets and following references.
For fields it compares the decoded field offsets. `Signature::FieldInsn`
(`field_insn`) complements `field_disp` by decoding x64 memory displacements
dynamically—surviving `0x00 <-> 0x7F <-> 0x80+` (`disp8 <-> disp32`) boundary
shifts and earlier instruction-length growth via `insn_index` and optional
`base_reg`—while enforcing the exact same multi-signature agreement checks.
Missing, ambiguous or out-of-kind signatures cannot supply targets. One
surviving signature can still resolve a scan. If two surviving signatures
disagree, even a majority of matching signatures cannot choose the winner.

* For multiple signatures, startup verifies agreement again on a successful
  table or cache lookup. A valid table offset for an exact executable hash
  can stand alone if every signature fails. A cached result needs a surviving
  match. Single-signature anchors retain the bounds-checked lookup path.
  Cache format 2 invalidates results from the earlier first-match resolver.
* Orthogonal multi-locator sets can be synthesized with `synth-locators` and
  are validated through `locator_review` (`check_locators`) before return.
* Regeneration reports a conflict as `broken` and omits the target from the
  new build. Patch repair—including decompiler-backed `patch-diff`
  (`patch_with_structure_diff`)—can suggest candidates, but structural-diff
  ambiguity (`AmbiguousConflicting`), address reuse and competing offsets fail
  closed (`suspect` or `needs_review`) and never auto-apply even under
  `--apply high`. Review the conflicting evidence before explicitly accepting a
  repair.

## Anchor hardening metadata

Each `Anchor` in an `AnchorTable` accepts four optional, backwards-compatible
fields (omitted when unset or `false`):

* `domain` (`Option<String>`): capability domain name (`[a-z0-9._-]`, up to 64
  bytes) grouping anchors that must succeed or fail together.
* `prologue` (`Option<BytePattern>`): 4–32-byte invariant (at least 2 concrete
  bytes; disallowed on `field_offset`) verified in O(1) directly at the target
  RVA via `matches_bytes_at` across stored table, cache, and scan paths.
* `icf_shared` (`bool`): marks RVAs folded by MSVC `/OPT:ICF` across unrelated
  functions where inline prologue detours are unsafe.
* `hook_mechanism` (`Option<HookPreference>`): declarative preferred hook
  mechanism (`inline_prologue`, `intra_func_call_site`, `rdata_vtable_slot`, or
  `instance_shadow_vtable`). Table validation rejects `inline_prologue` on
  non-`function` anchors and whenever `icf_shared` is `true`.

## Resolution policies and stripped runtime tables (`sledgehammer.runtime-table/1`)

Startup resolution against an `AnchorTable` via `resolve_with_policy` supports
three `ResolvePolicy` modes:

* `Standard` (default): checks stored offsets, verifies multi-signature
  agreement and any local `prologue` invariant, and uses the per-build cache or
  fresh scans on unknown builds or missing/stale offsets.
* `KnownBuildPrologueOnly`: on a known build, resolves strictly via O(1) stored
  offset lookup, `TargetKind::check`, and any local `prologue` invariant with
  zero `.text` sweeps and no scan-cache reads or writes (missing or stale
  offsets fail closed rather than scanning). Unknown builds still fall back to
  scanning.
* `StrictKnownBuild`: disables `.text` scanning on every build; unknown builds
  fail closed immediately, and known builds run only O(1) stored offset lookup,
  kind checks, and local `prologue` verification.

To ship zero signatures to players, compile an offline `AnchorTable` and
verified build EXE into a stripped, single-build `RuntimeTable`
(`sledgehammer.runtime-table/1`):

```powershell
sledgehammer-discover compile-runtime --table anchors.json --exe Game.exe --out runtime.json [--prologue-len N] [--json]
```

* `RuntimeTable::compile` strips all AOB patterns, string references, and RTTI
  descriptors, retaining only resolved values (or explicit quarantine sentinels:
  `0` for address kinds and `u32::MAX` for `field_offset`), `domain`,
  `icf_shared`, `hook_mechanism`, and `prologue` invariants. For `function`
  anchors without an explicit `prologue`, `--prologue-len` (default `12`; `0` to
  disable or `8..=16`) captures exact bytes from the target image; explicit
  prologue mismatches fail closed into `quarantined: true`.
* `RuntimeTable::resolve` validates the schema and entries, requires an exact
  build SHA-256 match, rejects quarantined entries, checks `TargetKind::check`,
  and verifies any `prologue` bytes in O(1) with zero `.text` scanning.

## Capability-domain quarantine

Both `Resolution` (against an `AnchorTable`) and `RuntimeTable` enforce atomic
capability-domain quarantine via `domain_quarantine` (`DomainQuarantine`) and
`rva_checked` / `resolve_checked`:

* If *any* anchor declaring `domain: Some(d)` fails to resolve, is held by
  `ResolutionHolds`, or is marked `quarantined` in a `RuntimeTable`, the entire
  domain `d` is quarantined with the sorted list of failed anchor IDs.
* Looking up *any* anchor in a quarantined domain via `rva_checked` or
  `resolve_checked` fails closed with `DomainLookupError::Quarantined`, even if
  that individual anchor resolved.
* Frameworks map quarantined capability domains to
  `ShStatus::DomainQuarantined = 7` (`sledgehammer-abi`), disabling only the
  affected domain while independent domains continue to run.

Agreement checks can detect contradictory locations. They cannot prove that
one surviving signature still means the same thing, or that all signatures
have avoided the same decoy. [Framework acceptance](INVESTIGATIONS-REFERENCE.md#evidence-integrity-and-consumer-acceptance)
uses the sibling Fable-EXT crates with generated images to check that a
conflict disables the affected mod and its dependent while an independent
Lua mod continues to run.

## The build matcher checks every address on patch day

A signature and a repair both go by a function's own bytes. Generated code is full of
near-copies that differ in one number, such as an enum value or a table index. When the
new build adds an enum value, every such number moves up by one: the bytes that one
function had are now its neighbour's, and a signature still matches exactly one place,
the wrong one. So `patch-diff` with the old EXE also runs the build matcher, which goes
by callers, callees and vtables as well, and holds its answer against each address:

* An ID that resolved, or was repaired, to a place where the matcher sees another
  function is `suspect`, with the reason in its note.
* A repair by the function's body is rated `high`, and so applied without review, only when
  the matcher puts the function at the same place. Otherwise it is `medium` at most.
* A broken function that the body comparison is not sure of is rated `high` when the
  matcher's own answer is beyond doubt, as described below.
* A match the matcher did not make says nothing: an ID that resolved keeps its place.

`--match-report` uses that report instead of matching again. Without the old EXE, or
without unwind data, nothing is checked. The patch drill scores the body comparison alone,
so it is a little stricter than patch day.

Measured with public symbols as the answer key, as in
[BENCHMARK.md](BENCHMARK.md#signatures-and-repairs-checked-by-the-matcher).

### When the matcher repairs a function by itself

About one in a hundred of the matcher's pairs is wrong for functions whose signatures broke,
so its word alone is not enough. A pair counts as proof only when both functions are matched
by more than their place in the file or their behaviour, no matched caller or callee of one
is missing at the other, and one of these holds:

* **No other function is like it.** The two bodies are at least 50% alike, every other
  function of either build is at least 20 points further away, and at least two matched
  callers and callees agree, a caller among them.
* **A caller tells it from its copies.** The bodies are at least 80% alike, the neighbours
  agree as above, and one caller, itself proven by the first rule, calls none of the
  functions that look like it, on either build.
* **It is in the same slot of the same class.** The bodies are at least 50% alike and no
  other function is more like it.

A caller is asked for because most of the wrong answers that an earlier rule let through had
only callees to speak for them. The repair names `matcher` as its source, gets new signatures and
counts as one road, the same one as `match_builds`. An ID that is `suspect`, or whose
signatures disagree, still waits for a person.

## Fields found again by the code that uses them

A field's signature reads the offset out of one or two instructions. When an update changes
those, other functions still use the same object, so with the old EXE `patch-diff` asks them.
It lines up each matched function with its old version and notes which new offset stands
where the old one did. Functions that hand an object on to each other, or that sit in one
method table, are taken to use the same object.

* The answer is rated `high`, and so applied without review, only when the function that the
  signature read and at least one other both name the offset, each with an instruction that
  no look-alike stands near, and fewer functions name another offset that clearly.
* Everything else goes to review as `medium` or `low`, with the offsets ranked.
* A field that resolved to an offset that this code does not name, or that differs from the
  one it settles on, is `suspect`. So is one that only the reading function names, with an
  instruction that has a look-alike near it, while others clearly name another offset.
* A field whose signatures all find another instruction than the one they were made for is
  `suspect` too, unless a second function has the field at that offset.
* When a structural diff names another offset, the repair is `medium` at most.

Most broken fields still need a review, and a signature in a constructor can still land on a
neighbouring field without a flag. The numbers are in
[BENCHMARK.md](BENCHMARK.md#fields-found-again-by-the-code-that-uses-them).

## Two roads per ID on patch day

`patch-diff --match-report <match.json> [--calibration <cal.json>] [--claims <claims.json>]`
counts the roads that put each ID at its new address: the ID's own signatures (or
the sources of an applied repair), the build matcher's pass for its baseline
function, and claims from other tools (a JSON array of `{id, road, evidence, rva}`).
Every road is filed under the evidence it rests on: `engine_key`, `rtti_slot`,
`strings`, `code_shape`, `call_graph`, `position`, `structure` or `manual`. Two
roads count as independent only when they rest on different evidence, so a string
signature and the matcher's unique-string pass are one witness. The matcher's
`behaviour` pass is filed under `code_shape`, so a byte pattern and that pass are one
witness too.

* Every road agrees and they cover two kinds of evidence: `two_roads`.
* Every road agrees on one kind of evidence: `single_witness`. When every road on
  it was measured by `match-builds --calibrate` on this pair of builds and missed
  the gate, the ID is held instead.
* Any road names another address: `held`.

A held ID is marked `suspect`, gets no offset on the new build, and is listed in
that build's `held` set in the anchor table. The resolver refuses a held ID on
that build under every policy, without scanning, so a signature that is one side of
the dispute cannot pick the winner at runtime. Only that ID is withheld; the rest
of the table publishes as usual. A plain `regen` keeps a hold; a later patch day
whose roads agree releases it. The match report and calibration must name the
table's baseline build and the new build, or patch day refuses them. Nothing here
merges a table: a maintainer still does.
