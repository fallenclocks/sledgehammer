# Connect a framework to Desktop

Put a UTF-8 file named `sledgehammer.toml` at the root of your framework repository. Drop that file or its folder into [Sledgehammer Desktop](DESKTOP.md#open-from-home). Desktop reads the profile and opens setup for review. You can do this before the game is available.

## Start with one executable

```toml
schema = 1
id = "mini-ext"
name = "Mini EXT"

[[profiles]]
id = "mini-rpg"
title = "Mini RPG"
exe = "MiniRpg.exe"
```

This is enough for an executable-only project. Change the two IDs and display names and supply the filename your users will select. For another game or mode, add another `[[profiles]]` table with its own ID. If two profiles match a dropped executable, Desktop asks you to choose.

To include research metadata, add both paths inside the relevant profile. The [Mini EXT starter](../examples/mini-ext/README.md) includes working fictional files.

```toml
engine_pack = "engine-packs/mini-engine.json"
directions = "run-directions/mini-rpg.json"
```

The pack describes the engine and its titles. Directions identify one title and describe the questions to investigate. Desktop checks that the pack, title and executable agree. The profile ID can differ from the directions ID and the engine's title ID. The framework still owns its anchor table, address library and release policy.

From the Sledgehammer source root, validate both entry points without launching a window or indexing anything.

```powershell
cargo build --locked --release --manifest-path crates/sledgehammer-desktop/Cargo.toml --target-dir target
$app = '.\target\release\sledgehammer-desktop.exe'
& $app --smoke --inspect .\examples\mini-ext
& $app --smoke --inspect .\examples\mini-ext\sledgehammer.toml
```

Expect `kind = "framework"` for a single profile or `"choices"` for several. A valid profile can say `ready = false` until you select the executable and destination. Only **Start offline run** writes a project. Choose a private output folder separate from the framework and the game.

## Show profiles on Home

Opening a checkout is sufficient for one setup. For regular development, set `SLEDGEHAMMER_FRAMEWORKS` to framework **directories** in the shell that starts Desktop. Use a semicolon between Windows paths or a colon on Unix. This example uses the starter and the executable built above.

```powershell
$env:SLEDGEHAMMER_FRAMEWORKS = (Resolve-Path .\examples\mini-ext).Path
& $app --smoke --profiles
& $app --smoke --preset mini-rpg
& $app
```

Press **F5** on Home after editing a manifest. Restart Desktop if you change the process environment. For a portable installation, use the [packaging instructions](WORKBENCH.md#optional-local-profiles). Each installed framework lives in `profiles/<framework-id>/` next to the Desktop executable. The base build works with an empty catalog.

Keep framework IDs unique across roots and profile IDs unique across the whole catalog. Register each framework once. Duplicate IDs produce errors instead of selecting a winner. The listing includes an `error` entry for invalid roots. Other valid profiles remain usable. If your bundle already includes the framework, open a separate checkout directly to inspect changes.

## Manifest reference

Version 1 accepts the following keys. Unrecognized keys are errors.

| At the root | Meaning |
| --- | --- |
| `schema`, `id`, `name` | Required integer `1`, stable framework ID and display name |
| `notice`, `licenses` | Optional one-line attribution and array of relative paths to UTF-8 license files |
| `[[profiles]]` | One to 32 profile tables |

| In each profile | Meaning |
| --- | --- |
| `id`, `title`, `exe` | Required stable profile ID, display title and plain `.exe` filename |
| `mode`, `theme` | Optional mode label and Home artwork, either `"canyon"` (default) or `"forest"` |
| `steam_folder` | Optional direct child name in the default Windows Steam common folder. Users can always browse to the file |
| `exclude_exes` | Optional array of launcher filenames to distinguish from the game |
| `provisional` | Optional boolean, default false. Allows a pending pack title with a blank executable. The profile and directions still name the expected file |
| `engine_pack`, `directions` | Pair of relative JSON paths. Omit both for disk-only setup |
| `diagnostics = "doctor-v1"` | Read a saved diagnostics report in the supported format |
| `check = "project-check-v1"` | Request the optional offline checker protocol. Requires both JSON files |
| `required_checks` | Optional list of additional result keys that must equal `"passed"`. Requires `check` |
| `[profiles.sync]` | Optional data-only table enabling two-stage read-only sync preview and branch-only table commits (`package-sync-v1`) |
| `[profiles.autopilot]` | Optional data-only table: the [Autopilot policy](#autopilot-policy) for the profile's game |

| In `[profiles.sync]` | Meaning |
| --- | --- |
| `protocol` | Required `"package-sync-v1"` |
| `library` | Required dot-separated package library identifier (e.g. `"fablex.core"`) |
| `table_path` | Required relative JSON path inside the linked framework git checkout (e.g. `"data/addrlib/fablex-ids.json"`) |
| `requirements` | Optional relative JSON path to a requirements contract inside the linked checkout |
| `branch_prefix` | Optional git branch prefix (default `"sledgehammer"`; creates `<branch_prefix>/r<release>-<manifest8>`, never `main`) |

IDs use up to 64 lowercase ASCII letters, digits, hyphens or underscores, starting with a letter or digit. Avoid Windows device names. `custom` is reserved. Additional check names start with a lowercase letter, use lowercase letters, digits or underscores, and have at most 48 characters. They cannot replace a standard result field.

Use ordinary files inside the checkout and forward slashes. Absolute paths, parent components, links, junctions and command fields are rejected. Keep the manifest within 64 KiB and each metadata or license file within 1 MiB. Use a conventional license filename such as `LICENSE`, `LICENSE-MIT` or a `.txt` or `.md` file. Pin JSON line endings with `.gitattributes` when sharing a profile. Even a line ending change affects its SHA-256.

### Autopilot policy

`[profiles.autopilot]` (`sledgehammer.autopilot-policy/1`) decides what an Autopilot run's model may approve by itself for the profile's game. The framework commits it because the framework pays for a wrong ID. Put it after the profile's `[[profiles]]` table, at most once per profile. `schema` is required; every other key is optional and defaults to the value below. Unknown keys are errors, and a profile without the section gets the defaults. Desktop and the sync tools read the rest of the profile as before.

```toml
[profiles.autopilot]
schema = "sledgehammer.autopilot-policy/1"
model_may_approve = ["breadth", "patch_carry"]
contract_after_clean_runs = 5
```

| In `[profiles.autopilot]` | Default | Meaning |
| --- | --- | --- |
| `model_may_approve` | `["breadth", "patch_carry", "contract"]` | The tiers the model may approve. An empty list leaves every approval to the owner |
| `contract_after_clean_runs` | `3` | Contract-tier approvals wait for the owner's batch until the game has this many consecutive clean runs (0 to 1000) |
| `carry_on_patch` | `"two_roads"` | `"two_roads"` lets a patch carry that two tool-checked roads support ship on the model's approval, and lets a run carry standing approvals to a new build when two independent kinds of evidence agree; `"off"` leaves carries to the owner |
| `flag_without_semantic_road` | `true` | The run's report lists approvals without a tool-checked semantic road first |
| `max_road_error_ppm` | `1000` | A road kind whose measured error rate is above this, in parts per million, is flagged on every approval that uses it (0 to 1,000,000) |
| `breadth_wrong_rate_ceiling` | `0.01` | When a scored run puts the breadth tier's wrong rate above this fraction, breadth approvals wait for the owner. Write floats with digits on both sides of the point |
| `consent_ceiling` | `"standing"` | The most live consent a mission may set: `"never"`, `"ask"` or `"standing"` |
| `confirm_own_trials` | `false` | `true` lets an action hunt apply its held-out result from the run's own session journal, without the owner reviewing the labels |

A mission's `[policy]` table can only make these stricter. The policy, model approvals and clean runs are described in [the approvals guide](AUTOPILOT-APPROVALS.md).

## Reopen a saved project

The framework owns `sledgehammer.toml`. Sledgehammer generates `project.json` and the corresponding revisions in the private output folder. Keep those files together. The suggested Windows location is `%LOCALAPPDATA%\Sledgehammer\Projects\<profile-id>`. A different application's `project.json` can stay in the framework repository.

Guided reports record the framework and profile IDs and, when supplied, both metadata digests. For older reports Desktop can recognize a unique match from the indexed executable name and the two exact digests. If a profile is missing or ambiguous, you can still open the saved project. Register the matching version to restore its framework tools. Use a fresh project when switching builds or profiles.

## Optional offline checker

Opening a manifest cannot install or run a program. A trusted bundle builder can separately supply a checker for a framework. On Windows the fixed location is `checkers/<framework-id>.exe` beside Desktop. Selecting **Check** or explicitly using `--framework-check` asks the installed checker to verify a complete offline report. A checkout or environment entry cannot redirect that command.

Desktop passes `check --json --game <selected-path> --project <private-project> --framework <installed-framework-directory>`. On success the checker exits zero and writes one JSON object. All fields below must match. Omit additional fields unless the installed profile requires them.

| Field | Expected value |
| --- | --- |
| `schema` | `<framework-id>.project-check/1` |
| `scope`, `status` | `"offline"`, `"matched"` |
| `title` | The directions' `game.title` ID |
| `build`, `revision` | Indexed main executable SHA-256 and active project revision |
| `report_sha256` | Published report manifest SHA-256 |
| `engine_pack_sha256`, `directions_sha256` | The two recorded file digests |
| `indexed_sources` | Indexed source count as an integer |
| Each `required_checks` key | `"passed"` |

A match describes the offline files only. Keep live compatibility, address approval and release decisions in the framework.

## Optional framework table sync (`package-sync-v1`)

When an installed profile declares `[profiles.sync]` and its matching trusted binary exists at `checkers/<framework-id>.exe` beside Desktop, Step 4 (**Export & Sync**) offers a two-stage fail-closed sync flow:

1. **Preview Framework Sync (Read-Only):** Desktop stages a verified portable package (`dist/package/`) strictly inside Sledgehammer's private project directory (`<project>/sync-stage/`), hashes `<checkout>/<table_path>`, and runs `checkers/<framework-id>.exe sync-preview --json --exe <exe> --baseline <checkout/table_path> --package <staged/dist/package> --library <library> --manifest-sha256 <hex> --out-candidate <staged/candidate.json>` (plus optional `--parent-manifest`, `--requirements`, and — only when approved `field_offset` bindings with typed metadata are exported — `--field-specs <staged/dev/field-specs.json> --field-specs-sha256 <hex>`). The stripped `dist/package/` stays free of signatures and private notes; the SHA-256-pinned developer-only `sledgehammer.field-specs/1` sidecar carries each `field_offset` binding's `{ owner, type, width, offset, signatures }` so checkers can verify signatures against `--exe` and declare brand-new Day-1 `field_offset` IDs cleanly. The checker must leave `<checkout>` untouched, write the candidate JSON to `--out-candidate`, and emit a `sledgehammer.sync-preview/1` JSON summary on stdout. Desktop independently re-hashes both `<checkout>/<table_path>` and `<staged/candidate.json>` and rejects any mismatch.
2. **Approve & Commit to New Branch (Local Only):** After you review the `added / moved / restored / held` diff, Desktop re-verifies clean git status, unchanged baseline/candidate/goals digests, and branch non-existence, creates `<branch_prefix>/r<release>-<manifest8>` (never `main`), writes only `<table_path>`, and commits locally (never pushes). See `crates/sledgehammer-desktop/examples/mini_sync_checker.rs` for a clean-room reference implementation.
