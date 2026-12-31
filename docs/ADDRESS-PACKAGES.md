# Address packages

When an update moves things in a game, a mod framework needs new addresses, and needs to know which ones it can trust. An address package is how reviewed addresses reach a framework: two files for one exact version of the game, with a permanent number for each thing.

A package never holds a guess. If one address is in doubt after an update, it is **held**, and only the features that need it are switched off.

This guide is for people who make or read packages. Everything runs offline. Nothing here installs a package or publishes one.

| Word | Meaning |
| --- | --- |
| Key and ID | The permanent name and number of a thing, such as `health.get` and 90. They never get another meaning |
| Release | A numbered package. Each one names the release before it |
| Contract | What a reviewer confirmed about the thing, for example how the function is called |
| Available, held, retired | Usable, in doubt for now, and gone for good |

## Check a package

Say in a file which things your features need. Save it as `client.json`:

```json
{"library":"demo.health","features":[
  {"name":"read","dependencies":[
    {"key":"health.get","kind":"function","domain":"health","contract_revision":1},
    {"id":75,"kind":"field_offset","domain":"stats","contract_revision":1,"optional":true}
  ]},
  {"name":"write","dependencies":[
    {"id":91,"kind":"function","domain":"health","contract_revision":1}
  ]}
]}
```

Name each thing by its `key` or its `id`, not both. Then:

```text
sledgehammer-discover check-package --package package --exe sample.exe --requirements client.json
```

You get each feature with what it needs, in the same order. The exit code says how it went:

| Code | Meaning |
| --- | --- |
| 0 | Everything required is there |
| 2 | Something required is missing or held. Treat that feature as off |
| 1 | The package or an input is not valid |

A missing `optional` thing is reported, and its feature stays on.

**If the package came from someone else, check the signature too.** Get the publisher's public key from a place you trust, never from the package:

```text
sledgehammer-discover check-package --package package --exe sample.exe --requirements client.json --publisher-key KEY_HEX --signature manifest.sig --minimum-release 2 --expected-parent PRIOR_MANIFEST_SHA256
```

The last two options stop someone from giving you an old release. They are optional. Without a key, the answer says that the package is unsigned. If the signature fails, do not try again without it.

[Desktop](DESKTOP.md#other-checks) can do the same check.

## Make a package

You need a project, reviewed decisions about its candidates, and the database of addresses for this version. From the `A` folder of [the practice set](#practise-with-invented-data):

```text
sledgehammer-discover compile-package --project project --exe sample.exe --selection selection.json --review review.json --db db.json --plan plan.json --out another-package
```

`plan.json` gives each thing its key and number and says whether it is available, held or retired:

```json
{
  "schema": 1, "library": "demo.health", "release": 1,
  "parent_sha256": null, "database_sha256": "<db.json>", "review_sha256": "<review.json>",
  "symbols": [
    {"key":"health.get","id":90,"kind":"function","domain":"health",
     "contract_revision":1,"status":"available","record":1}
  ]
}
```

The output folder must be new. It holds `manifest.json` and `table.shrt`, and only these two belong in the package. Keep the plan, the reviews and the database private.

For the next release, add `--parent ../A/package --parent-db ../A/db.json` and raise `release` by one. These rules hold for every release:

- Each thing from the earlier release needs a decision again. None is carried over in silence.
- An available thing needs an approval for this version.
- If you are not sure, hold it. To [open it again](ADDRESS-PACKAGES-REFERENCE.md#reopen-a-held-binding), you need a new review.
- If the meaning changes, raise `contract_revision`. If it is a different thing, give it a new key and number.
- A retired key or number is never used again.

For more than 256 things, [combine several reviews](ADDRESS-PACKAGES-REFERENCE.md#combine-independent-reviews). Sledgehammer does not sign. Your own signing service signs the exact bytes of `manifest.json` ([how](ADDRESS-PACKAGES-REFERENCE.md#verify-an-externally-signed-release)).

## See what an update changed

Add `--compare-parent` with the earlier package:

```text
sledgehammer-discover check-package --package package --exe sample.exe --requirements client.json --compare-parent ../B/package > impact.json
```

The answer shows for each need whether it moved, was held or came back, and whether another thing used to be at its new address. It contains no addresses and no private notes. To read it as a table, open the offline report, go to **Review** and choose **Load compatibility report**.

## Read a package from code

In Rust, turn on the `address-package` feature of `sledgehammer-scan`. Open the package with `package::Package::open`, giving the library you expect and the game's checksum that you measured yourself. Then use `check` and `lookup`. Addresses count from the start of the program, and fields from the start of their object.

For signed packages, turn on `package-signing` and use `Package::open_verified`. [The reference](ADDRESS-PACKAGES-REFERENCE.md#player-files-and-clients) has every field and rule.

## Practise with invented data

This makes four releases, A to D, of a small invented program. In PowerShell:

```powershell
New-Item -ItemType Directory -Force .sledgehammer-local | Out-Null
$env:SLEDGEHAMMER_PATCH_FIXTURES = Join-Path (Get-Location) ".sledgehammer-local\patch-drill"
cargo test -p sledgehammer-discover --test patch_review
Remove-Item Env:SLEDGEHAMMER_PATCH_FIXTURES
```

The `patch-drill` folder must not exist yet. In B, one function sits where another used to be. In C, a field moves and the function that writes is held. In D, a new review brings it back. [What each folder holds](ADDRESS-PACKAGES-REFERENCE.md#the-synthetic-drill).

## Limits

- **Fitting is not the same as right.** The check shows that what you need is there. It does not measure whether an address is correct.
- **A checksum finds changed files. Only a signature shows who made them.**
- **A package is for one exact version of the game.** There is no search for a new address if the version differs.
- **It gives addresses, not ready-made calls.** How to call a function stays the framework's job.
- **No memory of what you trusted before.** Store the last release you accepted yourself.
