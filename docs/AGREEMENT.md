# When signatures disagree across builds

A patch can move a function while leaving a unique match at its old address.
For example, a pattern and a reference to a string might both identify
`0x1020` on one build. On the next build the pattern still matches at
`0x1020`, but following the string reference now gives `0x1080`. The
resolver withholds that ID in either signature order. Its error reports the
two signature indices and their targets.

The check compares final RVAs after applying offsets and following references.
For fields it compares the decoded field offsets. Missing, ambiguous or
out-of-kind signatures cannot supply targets. One surviving signature can
still resolve a scan. If two surviving signatures disagree, even a majority
of matching signatures cannot choose the winner.

* For multiple signatures, startup verifies agreement again on a successful
  table or cache lookup. A valid table offset for an exact executable hash
  can stand alone if every signature fails. A cached result needs a surviving
  match. Single-signature anchors retain the bounds-checked lookup path.
  Cache format 2 invalidates results from the earlier first-match resolver.
* Regeneration reports a conflict as `broken` and omits the target from the
  new build. Patch repair can suggest candidates, but automatic application
  skips conflicts even at high confidence. Review the conflicting evidence
  before explicitly accepting a repair.

Agreement checks can detect contradictory locations. They cannot prove that
one surviving signature still means the same thing, or that all signatures
have avoided the same decoy. [Framework acceptance](INVESTIGATIONS.md#evidence-integrity-and-consumer-acceptance)
uses the sibling Fable-EXT crates with generated images to check that a
conflict disables the affected mod and its dependent while an independent
Lua mod continues to run.
