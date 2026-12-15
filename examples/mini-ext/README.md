# Mini RPG framework starter

This fictional profile describes one single-player journal question. The wish has no action. You can validate the entire framework without an executable.

Keep `sledgehammer.toml` and the two JSON files in your framework repository. Sledgehammer creates `project.json` in a separate private output folder. Keep that file with its revisions. The example includes no game files, machine paths or client configuration.

## Adapt the example

- In `sledgehammer.toml`, choose a unique framework ID and display name. Set the profile ID, title and executable filename. Keep the two file paths relative to the manifest.
- Replace `example/mini-ext` in both JSON files with your framework repository. Use stable lowercase IDs and increment each file’s `version` when you change it.
- Set the pack’s `id` and the directions’ `game.pack` to the same engine ID. Replace the fictional `MiniEngine Runtime` signal with a distinctive string from your own engine.
- Match `titles[0].id` to `game.title` and `titles[0].exe` to `game.exe`. Use the executable filename alone. Give the directions their own `id`, then adapt the state and wish. Keep `actions` empty.
- Keep metadata line endings stable across checkouts. For Git, add `engine-packs/*.json text eol=lf` and `run-directions/*.json text eol=lf` on separate lines in your repository's `.gitattributes`.

## Validate offline

From this folder with the Desktop and Discovery tools on your PATH, run the following commands.

```powershell
sledgehammer-desktop.exe --smoke --inspect .\sledgehammer.toml
sledgehammer-discover.exe pack check engine-packs/mini-engine.json --json
sledgehammer-discover.exe directions check run-directions/mini-rpg.json --pack engine-packs/mini-engine.json --json
```

## Use Desktop

1. Drop this folder or its `sledgehammer.toml` into Desktop. Confirm the title and browse to your own matching executable.
2. Choose a new private project folder outside both the installation and the framework checkout.
3. Expand **Framework files** to review the two paths that Desktop filled in.
4. Choose **Start offline run**. Desktop indexes the selected file and records the validated profile fingerprints in the private report. The game stays closed.
5. Select **Open published project**. Check **Overview** for the recorded framework and profile IDs. To reopen later, select the saved project folder or its generated `project.json`.

To keep the profile on Home while developing, start Desktop from a PowerShell session in this folder.

```powershell
$env:SLEDGEHAMMER_FRAMEWORKS = (Get-Location).Path
sledgehammer-desktop.exe --smoke --profiles
sledgehammer-desktop.exe
```

Register the framework only once. If the bundle already includes the same ID, open your edited checkout directly instead.
