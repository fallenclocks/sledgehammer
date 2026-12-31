# Fable-EXT pilot

*For people who maintain a framework.* How a reviewed package gets from Sledgehammer into Fable-EXT, tried on invented versions of a small program, and how to count what an update cost you. To make or check a package, read [address packages](ADDRESS-PACKAGES.md).

## What the rehearsal establishes

These measurements are from generated Windows x64 inputs. They cover the data handoff and failure behavior. They establish no facts about the game's implementation. Keep the framework checkout, project directories and candidate output local.

| Build | Display needs `health.get` and `health.value` | Editor needs `health.set` | Reason to review |
| --- | --- | --- | --- |
| A | 2 of 2 available | 1 of 1 available | Establish the independent baseline. |
| B | 2 of 2 available | 1 of 1 available | The old setter address now contains the getter. Both roles need new evidence. |
| C | 2 of 2 available | 0 of 1 available | The field moved from 32 to 40. The package withholds the setter even though a fallback could find it. |
| C after review (release D) | 2 of 2 available | 1 of 1 available | The new decision acknowledges the exact hold in C. The executable stays the same and the earlier package keeps its hold. |

The clients use the same three IDs across all four releases. Fable-EXT projects the pinned package onto independently reviewed string IDs. The numeric client resolves the public numbers. The display still works with release C. The editor can resume with release D after the framework verifies the new candidate. No unrelated library entries enter Fable-EXT.

The separate two-build ledger benchmark tests how to investigate a failure. On the reference Windows run the static matcher preserved deposit and withdrawal and held release and reserve. All four proposed identities agreed with an independent answer key after fresh comparisons. Two remained withheld from binding. No wrong binding was retained. Exact matcher counts can change with the compiler. Use [the benchmark instructions](BENCHMARK.md) to regenerate the review queue.

## Handoff

1. Supply the game-specific requests and rules in the framework repository. Check the engine pack and directions locally. Keep the expected namespace and supported module digests independent of the downloaded files.
2. Use [the offline project](OFFLINE-INDEX.md) to gather evidence. Record the state change, an alternative explanation and a result that would refute the prediction. Freeze choices before collecting an independent test. Save contrary results alongside supporting observations.
3. Have a maintainer verify the selection, role, owner, type, lifetime and contract. Use [the reviewed compiler](ADDRESS-PACKAGES.md) to pin the review, migration and previous release. Keep the old package for installations on the old build.
4. Run the requirements check for each client against the exact executable. For distribution, verify the signature using a separately trusted publisher key and the expected release history. A missing required dependency disables that feature. Never retry a signature failure as an unsigned release.
5. In Fable-EXT, run `fablex sync-preview` with the current baseline table, the exact executable, the package and its verified manifest digest. Supply the immediate parent manifest after the first release. It verifies the manifest, executable and `.shrt` payload, holds new IDs on older builds (`min_reader: 2`), writes the candidate table only to `--out-candidate` and prints a `sledgehammer.sync-preview/1` summary. It never edits the baseline. Desktop runs the same command during a sync. A local offline review without a package goes through `fablex addrlib preview-review` instead, which still requires complete approval.
6. Roll back only to a previously trusted package for the exact installed module, subject to the host's revision policy. If no such package is available, keep the affected feature disabled. Do not substitute another build's table.

## Compare the host's candidate with the release

From the private folder for build C, use the previous approved table as `baseline.json`. Supply the digest from the independently verified release. Use [PowerShell 7.4 or newer for byte-preserving redirection](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_redirection#redirecting-output-from-native-commands).

```powershell
fablex sync-preview --json --exe sample.exe --baseline baseline.json `
  --package package --library demo.health --manifest-sha256 $verifiedDigest `
  --parent-manifest ../B/package/manifest.json --out-candidate candidate.json > framework.json
if ($LASTEXITCODE) { throw 'Framework refused the preview' }
$preview = Get-Content -Raw framework.json | ConvertFrom-Json
if ((Get-FileHash candidate.json).Hash -ne $preview.candidate_sha256) { throw 'Candidate changed' }
```

Open the current project in [Desktop](DESKTOP.md) and compare `framework.json` with the package in **Compatibility**. Its **Framework preview** input reads a `sledgehammer.framework-preview/1` file, which Fable-EXT does not write yet; until it does, read the `sledgehammer.sync-preview/1` summary directly. The summary is advisory. It carries the candidate digest and the framework's own keys, kinds and availability. It omits addresses, signatures and reviewer notes. Keep both files private. The release and the host table have separate revision numbers.

## Score an independent answer file

Record expectations independently before inspecting package output. Keep the answer file private. The following example covers the three generated bindings on build C. Replace the build placeholder with the lowercase SHA-256 of C/sample.exe. The timing fields illustrate the format only.

~~~json
{
  "schema": "sledgehammer.pilot-answers/1",
  "library": "demo.health",
  "build": "<exact executable SHA-256>",
  "answers": [
    {"id": 90, "kind": "function", "location": 4160},
    {"id": 91, "kind": "function", "location": 4224},
    {"id": 75, "kind": "field_offset", "location": 40}
  ],
  "active_review_seconds": 120,
  "time_to_package_seconds": 3600
}
~~~

The file limit is 4 MiB. Use unique positive public numeric IDs and their exact kinds. Location is an unsigned 32-bit RVA for function, vtable or data and an owner-relative byte offset for field_offset. Unknown IDs, duplicate IDs, kind mismatches and extra fields fail validation. Both timing inputs are optional unsigned whole seconds. Omit unknown timings or use null. Zero means a measured zero.

From the private C directory run the check below with the client’s own requirements. For a distributed package add the same independent signature and upgrade checks described in [Address packages](ADDRESS-PACKAGES.md).

~~~powershell
sledgehammer-discover check-package --package package --exe sample.exe --requirements client.json --pilot-score answers.json --compare-parent ../B/package > counts.json
~~~

The sledgehammer.pilot-score/1 JSON replaces the private compatibility report. Only share the aggregate JSON after inspecting it. Keep diagnostics local. The trust_mode field describes package verification only. Inputs and timings remain human supplied. Matching a location does not establish semantics, reviewer identity or independence.

- bindings counts each public symbol once. Available locations are correct, wrong or unscored when no answer was provided. Held and retired symbols are counted separately even if the answer file covers them.
- required and optional count available and requested dependencies. Repeated requests count separately. Feature availability follows compatibility checks independently of location agreement.
- features records enabled and requested counts. With --compare-parent the tool validates the pinned predecessor and counts features disabled there and enabled now under identical requirements. Without a predecessor, restored is null. The review_seconds_per_restored_feature field is null without a positive restoration count and known review time. Divide by 60 to report minutes.

Exit 0 means all available symbols have matching answers and all required dependencies are available. Exit 2 still writes counts for wrong or unscored bindings or an unmet requirement. Exit 1 means invalid inputs and produces no score. For the same client, compare release D against C to measure restoration on the unchanged executable.

## Real-build readiness

The Fable directions currently hold eight actions with no input yet (`idle` and seven first-hour drafts such as buying an item, taking damage and opening the inventory) and ten wishes: the pause menu opening, closing and selecting an entry, changing equipment, and six drafts paired with the first-hour actions. None has a verified action sequence until the game is out, so no session can demonstrate an outcome yet. The [framework's directions](https://github.com/fallenclocks/fable-ext/blob/e4f24596f3eff18a122283784c8a3e81c345f7b6/run-directions/README.md) describe what still needs confirmation. Only use permitted, owned single-player builds after the framework's checks pass.

Use the following read-only check from the Sledgehammer checkout with a sibling Fable-EXT checkout.

```powershell
target/release/sledgehammer-discover.exe directions check ../fable-ext/run-directions/fable.json --pack ../fable-ext/engine-packs/forzatech.json --json
```

For each of two permitted builds, record only aggregate results in the shared pilot record. Keep action descriptions, traces, evidence and private notes in the local investigation. Record wall time from patch availability through verified package readiness. Divide active review minutes by the number of restored capabilities only when that denominator is positive. Report unscored work separately from a correct or a wrong binding.

| Measurement | Real baseline | Real patch |
| --- | --- | --- |
| Required IDs available / requested | Unmeasured | Unmeasured |
| Wrong public bindings | Unmeasured | Unmeasured |
| Held / unscored | Unmeasured | Unmeasured |
| Review minutes per restored capability | Unmeasured | Unmeasured |
| Time to usable package | Unmeasured | Unmeasured |

A real pilot requires observations on both builds, confirmed action outcomes and independent review. Leave these cells unmeasured until those inputs exist.
