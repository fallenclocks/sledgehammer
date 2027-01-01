# Index a game offline and read the report

`sledgehammer-discover run` reads the files of a closed game into a private project, and writes a report that you search in your browser. It can add recordings and facts from other tools. When you run it again, it goes on from where it was.

For a whole install folder with less typing, use [the folder pass](AUTOPILOT.md#start-with-a-game-folder). It makes such a project for you.

## What you need

- Windows x64, the Rust toolchain, and this repository.
- The game closed. Leave its files alone while the command runs.
- A private project folder **outside** the game's folder.

## Open a private discovery report

Replace the paths with yours. Leave `$recordings` as it is if you have none.

```powershell
cargo build --release --locked -p sledgehammer-discover
if ($LASTEXITCODE) { throw 'Discovery build failed' }
$tool = (Resolve-Path .\target\release\sledgehammer-discover.exe).Path
$root = 'D:\Games\Example'
$out = Join-Path $env:LOCALAPPDATA 'Sledgehammer\Projects\Example'
$recordings = 'D:\Research\Recordings\Example'
$runArgs = @('run', $root, '--exe', 'Game.exe', '--out', $out, '--resume', '--json')
if (Test-Path -LiteralPath $recordings -PathType Container) {
    $runArgs += @('--recordings', $recordings)
} else {
    Write-Warning 'Recording directory unavailable. Running disk only.'
}
$result = & $tool @runArgs
$runExit = $LASTEXITCODE
if ($runExit -in 0,2) {
    $summary = $result | ConvertFrom-Json
    $summary.report
    Start-Process -FilePath $summary.report.entry
}
```

The report opens in your browser. Later, open `$out\report.html` yourself. It needs no network, and must stay beside its `reports` folder.

To refresh it, run `& $tool @runArgs` again. Give the recordings each time: without them the new report covers the files only. An updated game counts as a new version, and needs new observations.

| Exit code | Meaning | What to do |
| --- | --- | --- |
| 0 | Done | Open the report |
| 1 | An input or the disk is the problem | Fix it, and run again with `--resume` |
| 2 | Partly done | Read the report's warning. Something was skipped or failed |
| 3 | You stopped it with Ctrl-C | Run again with `--resume` |

After Ctrl-C it finishes its current step first. A second Ctrl-C ends it at once and can leave a lock file, `.writer.lock`, behind.

## What you get

| Part of the report | What it is for |
| --- | --- |
| **Catalog** | Search every name, key and address. **Find references to this key** shows what points to it |
| **Investigations** | Functions that ran in your recordings and have no name yet. See [the guide](INVESTIGATIONS.md) |
| **Recording coverage** | How much of the program your recordings reached, for each session |
| **Review** | Facts from other tools, with what supports them, what speaks against them and why something was held back |
| **Build diff** | What changed since an earlier version, if you gave one with `--baseline` |
| **Run details** | Times, sizes and what was skipped |

Each refresh keeps the older report under `reports/snapshot-*/`. Delete old ones to save space, but not the one that `report.html` uses.

Everything in the project is private, except the page behind **counts-only link**, which holds only counts.

## Useful extras

**Read only the main program.** Add `--exe-only`. Launchers and other files are left out, which makes a quick first pass.

**Look something up without the report:**

```powershell
& $tool search --project $out --query 'health'
& $tool explain --project $out --query 'choice.10' --json
```

`search` finds an exact name or alias. `explain` follows the facts that a tool reported about a key.

**Add facts from another tool.** Pass a file with `--observations <file>`, in [this format](OFFLINE-REFERENCE.md#input-contract), or [write a reader](READERS.md) for a kind of file. Pass it on every run.

**The program is scrambled on disk.** Read it once from the running game, and give that to the index. Single-player games only, and refused for engines that must not be probed. [How](OFFLINE-REFERENCE.md#index-a-program-that-is-scrambled-on-disk).

**Compare two versions.** Add `--baseline <older project>`.

**Check suggested names.** [The naming guide](NAMING-REVIEW.md) compares them against the evidence.

## Limits

- **It reads files, and does not watch the game.** What it lists can happen. Nothing shows that it does.
- **It does not guess what a function means.** Names come from the game's files or from a tool you gave it.
- **A program that is packed or encrypted gives little** without the extra step above.
- **Projects grow.** The command stops before the disk is full, and says so.

A small invented example, the import of recordings, all options and the file formats are in [the reference](OFFLINE-REFERENCE.md).
