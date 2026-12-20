# Windows developer workbench

For a Windows x64 developer build, open a successful **CI** push to `main`
in GitHub Actions. Download **desktop-win64** within seven days and unpack
the outer artifact into a new folder. In that folder, compare the inner ZIP
with its sidecar and the digest in the Desktop job log.

```powershell
$zip = 'sledgehammer-desktop-win64.zip'
$hash = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash
if ("$hash  $zip" -ne (Get-Content -LiteralPath "$zip.sha256" -Raw).Trim()) { throw 'Wrong ZIP digest' }
$hash
```

CI checks the extracted tools, Ledger lab and synthetic patch example on
pull requests too. Only main pushes upload this artifact. It includes no
framework profiles or external checkers.

Extract a trusted local archive into a new Windows x64 folder. Keep the previous
folder until verification succeeds. From the extracted folder check every file
before starting Desktop.

```powershell
Get-Content SHA256SUMS | ForEach-Object {
    $hash, $file = $_ -split '  ',2
    if ((Get-FileHash -LiteralPath $file).Hash -ne $hash) { throw "Changed file $file" }
}
.\sledgehammer-desktop.exe --smoke --demo ledger
.\sledgehammer-desktop.exe
```

The checksums detect damage. They cannot establish publisher identity. Compare
the archive digest with a trusted build record before extracting. The bundle is
for local development only. It contains no player installation, private project, game,
credentials or client settings. Close the tools and return to the previous
folder to roll back. Keep projects and earlier address packages separately.

With the game closed, drop its folder on Home for a Desktop preview or
run `.\sledgehammer-discover.exe game 'D:\Games\Example'` in the verified
bundle. Keep `sledgehammer-autopilot.exe` beside Discover. You can also
[start directly with an AI client](AI-ASSISTANTS.md#start-with-a-game-folder).
Choose a stable private `--workspace` outside the bundle if you plan to
move or replace it later.

Each installed [framework manifest](FRAMEWORKS.md) supplies its own Home cards.
For example, under **Red Dead Redemption 2** choose **Open project** when
available or **Set up RAGE-EXT · Story Mode** for a new run.
Follow [the Story Mode steps](DESKTOP.md#check-a-story-mode-project) for the
offline **RAGE-EXT check**. Dropping a Fable-EXT source folder opens
provisional setup. Indexing requires an installed `Fable.exe`.

For optional practice, **Patch example** opens release C when bundled. Use
the A–D tabs to follow the same setter from a hold in C to a fresh review in D.
The unsigned packages and optional framework reports are synthetic practice
data. They establish no publisher trust. Open trusted real projects separately
and verify signed packages against the publisher key and upgrade policy.

Start with [Desktop](DESKTOP.md). Use [offline indexing](OFFLINE-INDEX.md)
for a local project and [address packages](ADDRESS-PACKAGES.md) for the
review workflow. The [assistant](AI-ASSISTANTS.md) is optional. The snippets
print private paths. Review before sharing or configuring a client. For guide
commands in an extracted bundle use the adjacent executables instead of Cargo
output paths.

## Check a trusted source checkout

Use Python 3.11+, the locked Rust toolchain and Windows C++ build tools.
Run from the repository root.

```powershell
python scripts/check-workbench.py
```

The command generates four package releases across three synthetic builds in a temporary directory. It
compiles the numeric example once and checks each location against independently
generated truth. Build C withholds the setter. Reading still works with the
optional setter absent, writing fails and the moved field remains available.
Wrong builds and libraries fail. The drill opens each indexed project through
headless Desktop, checks the Codex, Claude and Antigravity snippets against the pinned assistant,
calls its two read-only tools and checks that approval is rejected. The folder
check uses a generated nested game and a launcher, verifies the CLI's redacted
brief, reopens the project in Desktop and checks the install stayed intact. It never
executes the fixture images, installs snippets or contacts an AI provider.
Cargo can fetch locked dependencies. Set `CARGO_NET_OFFLINE=true` for a warm cache.

For the separate framework gate pass `--fable-ext ..\fable-ext` with a trusted
checkout containing the ignored package CLI drill. This runs its Cargo tests
on the same fixtures. For the Windows ledger and framework rehearsal also run
`./scripts/test-research-acceptance.ps1 -FableExt ../fable-ext`. The public
workbench gate needs neither sibling code nor private inputs.

## Keep an offline example

By default the drill discards its generated files. To keep a private example
choose a new local folder. An existing destination is refused.

```powershell
python scripts/check-workbench.py --example-out ".sledgehammer-local/Patch example"
```

Add `--fable-ext ../fable-ext` to include a real framework summary for each
synthetic release. Open the generated README.md for the exact paths. The example
contains the shared requirements, three project inventories with observations,
stripped address packages and unsigned compatibility reports. It excludes the
executables, caches and original analysis inputs. Search and reanalysis that
need those caches or binaries are outside this example.

In Desktop open C/project with C/package, requirements.json and B/package as
the parent. If present, add C/framework.json as advisory evidence. The setter
is held both as an optional reader dependency and a required writer dependency.
Only writing is blocked. Compare B against A to see address reuse. For B, C and D
the impact object in compatibility.json counts each dependency request,
including the optional one. Compatibility alone leaves correctness unscored.
The gate separately checks numeric locations against fixture truth and refuses
a stale or edited parent and a summary for the wrong build.

### Reopen the same build after review

Keep C/project open, select D/package and use C/package as the parent.
D is release 4 for the same executable. A separate review restored the setter.
Both setter requests now report `restored`. The reader and field locations
stay unchanged. All three features work. Use D/framework.json when available.
The gate rejects exchanging C and D summaries even though the build matches.
The example stores C/project once and keeps both package histories.

## Package locally

Run `./scripts/package-desktop.ps1 -Name Workbench-1` from the trusted source
checkout. It builds Desktop, Discover, MCP and Autopilot, gathers guides and
dependency notices from both workspaces and creates a new directory and zip under `.sledgehammer-local`.
Use a fresh name for each attempt. Only use `-SkipBuild` to reuse trusted
release outputs you just built. An explicit `-ReleaseDir` requires that switch.
Record the printed zip hash separately. Repeating the process does not promise
identical archive timestamps. Nothing is published.

To include **Patch example**, run the following from a trusted source checkout.

```powershell
./scripts/package-desktop.ps1 -Name "Workbench lab" -IncludeExample
```

This runs the synthetic gate in a fresh staging folder and includes its
allowlisted export under `example` beside Desktop. Add `-FableExt ../fable-ext`
with `-IncludeExample` to run tests in a trusted sibling workspace and
include its synthetic advisory summaries. The example requires Python 3.11+
and Cargo even with `-SkipBuild`. Without `-IncludeExample` the bundle omits the
example and Desktop still includes Ledger lab. A failed attempt can leave
a private `.building-*` folder or archive. Keep using the previous bundle.

## Optional local profiles

Base builds and public CI need no framework checkout. For a private Windows bundle, use Python 3.11+ and pass one or more framework roots. Review the manifests, declared licenses and metadata for private content and redistribution terms. Keep this archive local. The first example uses only the fictional starter.

```powershell
./scripts/package-desktop.ps1 -Name Starter -Frameworks ./examples/mini-ext
python scripts/check-desktop-profiles.py .sledgehammer-local/Starter
```

For a local bundle with Fable-EXT and RAGE-EXT, first build the trusted offline checker independently. From the Sledgehammer repository in PowerShell, run the following commands.

```powershell
cargo build --locked --release --manifest-path ../rage-ext/Cargo.toml --bin rage-ext --target-dir ../rage-ext/target
$checker = (Resolve-Path ../rage-ext/target/release/rage-ext.exe).Path
./scripts/package-desktop.ps1 -Name Guided -Frameworks @('../fable-ext','../rage-ext') -Checkers @("rage-ext=$checker")
python scripts/check-desktop-profiles.py .sledgehammer-local/Guided --checker "rage-ext=$checker"
```

`-Frameworks` reads only declared data. Each root becomes `profiles/<framework-id>/` with its own `sledgehammer.toml`. A separate `-Checkers` mapping installs an explicitly selected program under `checkers/<framework-id>.exe`. Omit it for setup and indexing alone. Packaging and the validation command above check the binary's bytes without executing it.

To exercise a trusted checker that supports a synthetic fixture, add `--exercise-checkers` to the final Python command. The RAGE-EXT checker supports this test. A checker that only accepts real builds can be packaged without it.

Use `-IncludeExample` for the synthetic patch drill and optionally add `-FableExt ../fable-ext` for its framework summaries. That optional test runs code from the trusted Fable-EXT checkout.

Packaging checks both pairs and runs the bundled tools on a temporary synthetic installation. It checks both framework folders with unrelated manifests and verifies the local MCP diagnostic on the generated project. The second command repeats that check against any verified extracted folder. It copies the checker as a test executable, never starts that copy and removes the temporary project afterward. No installed game or framework checkout is needed for the repeat check. Follow [Open from Home](DESKTOP.md#open-from-home) for real local inputs.
