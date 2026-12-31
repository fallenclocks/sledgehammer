# The Windows workbench

The workbench is a ZIP with the ready-built Windows tools: Desktop, Discover, the MCP server and Autopilot, with their guides. Use it when you do not want to build them yourself. It is for developers, and holds nothing for players, no games and no private projects.

## Get it

1. On GitHub, open **Actions** and the newest successful **CI** run on `main`.
2. Download **desktop-win64**. GitHub keeps it for seven days.
3. Unpack it into a new folder. Inside is another ZIP with its checksum. Check it, and compare the printed value with the one in the log of the Desktop job:

```powershell
$zip = 'sledgehammer-desktop-win64.zip'
$hash = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash
if ("$hash  $zip" -ne (Get-Content -LiteralPath "$zip.sha256" -Raw).Trim()) { throw 'Wrong ZIP digest' }
$hash
```

4. Unpack that ZIP into a new folder too. From there, check every file and start Desktop:

```powershell
Get-Content SHA256SUMS | ForEach-Object {
    $hash, $file = $_ -split '  ',2
    if ((Get-FileHash -LiteralPath $file).Hash -ne $hash) { throw "Changed file $file" }
}
.\sledgehammer-desktop.exe --smoke --demo ledger
.\sledgehammer-desktop.exe
```

The checksums find damaged files. They do not prove who made them, which is why you compare with the log.

Keep the old folder until the new one works. To go back, close the tools and use the old folder. Keep your projects in a folder of their own.

## Use it

Close the game and drop its folder on **Home**, or run:

```powershell
.\sledgehammer-discover.exe game 'D:\Games\Example'
```

`sledgehammer-autopilot.exe` has to stay beside it. If you plan to move or replace the bundle, choose a fixed private folder with `--workspace`.

Where other guides say `.\target\release\`, use the programs in this folder.

- [Desktop](DESKTOP.md) explains the app, with [a check for Red Dead Redemption 2 Story Mode](DESKTOP.md#check-a-story-mode-project).
- [AI assistants](AI-ASSISTANTS.md#start-with-a-game-folder) explains how to connect a model. It is optional.
- [Frameworks](FRAMEWORKS.md) explains the cards on Home. The build from GitHub has none, and no framework checkers.

To practise, open **Patch example** if your bundle has it. It shows a function that is held back in release C and reviewed again in D. All its data is invented and unsigned.

## Make your own bundle

From a checkout you trust:

```powershell
./scripts/package-desktop.ps1 -Name Workbench-1
```

This builds the tools and writes a folder and a ZIP under `.sledgehammer-local`. Use a new name each time, and note the printed checksum. Nothing is published.

| Add | To |
| --- | --- |
| `-IncludeExample` | Include **Patch example**. Needs Python 3.11 or newer |
| `-FableExt ../fable-ext` | Add Fable-EXT's results to that example. This runs tests from that checkout, so it must be one you trust |
| `-SkipBuild` | Use programs you have just built. `-ReleaseDir` needs it |

If it fails, a private `.building-*` folder or ZIP can be left behind.

## Optional local profiles

A bundle can carry your frameworks, so that their games have cards on Home. This needs Python 3.11 or newer. First look through each framework's manifest, licences and data for anything private. Keep the bundle to yourself.

```powershell
./scripts/package-desktop.ps1 -Name Starter -Frameworks ./examples/mini-ext
python scripts/check-desktop-profiles.py .sledgehammer-local/Starter
```

With Fable-EXT and RAGE-EXT, and RAGE-EXT's own checker:

```powershell
cargo build --locked --release --manifest-path ../rage-ext/Cargo.toml --bin rage-ext --target-dir ../rage-ext/target
$checker = (Resolve-Path ../rage-ext/target/release/rage-ext.exe).Path
./scripts/package-desktop.ps1 -Name Guided -Frameworks @('../fable-ext','../rage-ext') -Checkers @("rage-ext=$checker")
python scripts/check-desktop-profiles.py .sledgehammer-local/Guided --checker "rage-ext=$checker"
```

Each framework goes to `profiles/<framework-id>/` and each checker to `checkers/<framework-id>.exe`. Leave `-Checkers` out if you only want setup and indexing. The checker is copied and compared, not started. To run it on invented data too, add `--exercise-checkers` to the last command. RAGE-EXT's checker supports that, and one that accepts only real games does not.

The last command also tries both framework folders and the AI server on an invented game. It needs no game and no framework checkout, so you can repeat it on any unpacked bundle.

## Test a checkout

Needs Python 3.11 or newer, the Rust toolchain and the Windows C++ build tools.

```powershell
python scripts/check-workbench.py
```

It makes three invented versions of a small program and four releases of an address package. Then it checks that each address is right, that wrong builds are refused, that a missing optional function leaves reading usable but blocks writing, and that Desktop, the command line and the AI server agree. It never runs the invented programs and contacts no AI provider. Cargo may download dependencies. Set `CARGO_NET_OFFLINE=true` to prevent that.

- `--example-out ".sledgehammer-local/Patch example"` keeps the files, in a folder that must not exist yet. Its README.md names them. To look at them in Desktop, open `C/project` and check `C/package` with `requirements.json` and `B/package` as the parent.
- `--fable-ext ../fable-ext` also runs Fable-EXT's package test on them. Use only a checkout you trust.
- `./scripts/test-research-acceptance.ps1 -FableExt ../fable-ext` is the larger [acceptance test](INVESTIGATIONS-REFERENCE.md#run-the-acceptance-suite).

A package that fits is not a package that is right: fit says that what a feature needs is there.
