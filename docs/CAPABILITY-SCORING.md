# Owner-only capability scoring

*For people who test Sledgehammer itself.* You know the right answers for a game and want to know how many the folder pass got right. Write them in a private file, and this command counts right, wrong and missing.

Use the [folder inventory](AUTOPILOT.md#start-with-a-game-folder) at `local.inventory`. Keep the independent answer file private. The AI can use the separate redacted game_inventory view. Keep both local files outside version control and score locally after analysis. This comparison reads a saved snapshot and does not authenticate it, refresh evidence or grant approval.

```text
sledgehammer-autopilot score --inventory capabilities.json --key private-answers.json
```

Use the exact build and installation SHA-256 strings from the snapshot in place of the placeholders. Locations are unsigned 32-bit decimal integers. Use main-module RVAs for function, data and vtable goals, and byte offsets for field_offset goals.

```json
{
  "schema": "sledgehammer.capability-answers/1",
  "build": "<build>",
  "installation_digest": "<installation_digest>",
  "active_review_seconds": 90,
  "answers": [
    {"goal_id":"example-a","kind":"function","expected":{"main_rva":4096}},
    {"goal_id":"example-b","kind":"field_offset","expected":{"field_offset":16}},
    {"goal_id":"example-c","kind":"data","expected":"absent"}
  ]
}
```

Omit active_review_seconds unless the owner measured active work. Unknown time prints as null. Inbox waits never contribute. Omit unknown answers and reserve absent for independently known negatives.

Each referenced goal counts once. Held takes precedence. A checked, eligible, owner-reviewed current location counts as correct on an exact match and wrong otherwise, including an unexpected location. Without a usable location, the result is correctly_absent for a known negative or missing for an expected location, even when the goal is absent from the snapshot. Unreferenced current goals count as unscored. Patch hypotheses never participate.

The command prints aggregate JSON and exits 1 for any wrong result, otherwise 0. Invalid inputs, duplicate IDs within a set, mismatched pins or kinds, and files over 16 MiB fail with a generic diagnostic and exit 1.
