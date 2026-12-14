# When signatures disagree across builds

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
have avoided the same decoy. [Framework acceptance](INVESTIGATIONS.md#evidence-integrity-and-consumer-acceptance)
uses the sibling Fable-EXT crates with generated images to check that a
conflict disables the affected mod and its dependent while an independent
Lua mod continues to run.
