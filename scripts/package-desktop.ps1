# Local Windows developer tools only. Never publish from this script.
[CmdletBinding()]
param(
    [ValidatePattern('^[a-zA-Z0-9][a-zA-Z0-9 _-]*$')]
    [string]$Name = ('workbench-' + [guid]::NewGuid()),
    [switch]$SkipBuild,
    [string]$ReleaseDir,
    [switch]$IncludeExample,
    [string[]]$Frameworks = @(),
    [string[]]$Checkers = @(),
    [ValidateNotNullOrEmpty()]
    [string]$FableExt
)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$local = Join-Path $root '.sledgehammer-local'
$final = Join-Path $local $Name
$zip = "$final.zip"
$dest = Join-Path $local ('.building-' + [guid]::NewGuid().ToString('N'))
if ($env:OS -ne 'Windows_NT') { throw 'This bundle requires Windows.' }
if ($ReleaseDir -and !$SkipBuild) { throw '-ReleaseDir requires -SkipBuild' }
if ($Checkers.Count -and !$Frameworks.Count) { throw '-Checkers requires -Frameworks.' }
# Resolve arguments before changing the working directory. Keep links visible for validation.
$Frameworks = @($Frameworks | ForEach-Object {
    if ([string]::IsNullOrWhiteSpace($_)) { throw 'Expected a framework directory.' }
    $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($_)
})
if ($FableExt) {
    if (!$IncludeExample) { throw '-FableExt requires -IncludeExample' }
    $FableExt = (Resolve-Path -LiteralPath $FableExt).Path
    if (!(Test-Path -LiteralPath (Join-Path $FableExt 'Cargo.toml') -PathType Leaf)) {
        throw 'Expected a trusted Fable-EXT workspace.'
    }
}
if ((Test-Path -LiteralPath $final) -or (Test-Path -LiteralPath $zip)) {
    throw 'Choose a fresh bundle name.'
}
Push-Location -LiteralPath $root
try {
    if (!$SkipBuild) {
        cargo build --release --locked -p sledgehammer-discover -p sledgehammer-mcp -p sledgehammer-autopilot
        if ($LASTEXITCODE) { throw 'Release build failed.' }
        # The Desktop is a workspace of its own. Keep its target directory separate so
        # CI rust-cache caches both workspaces without one's cleanup pruning the other.
        cargo build --release --locked --manifest-path crates/sledgehammer-desktop/Cargo.toml
        if ($LASTEXITCODE) { throw 'Desktop build failed.' }
    }
    $metadata = cargo metadata --locked --format-version 1 --filter-platform x86_64-pc-windows-msvc
    if ($LASTEXITCODE) { throw 'Cargo metadata failed.' }
    $workspace = $metadata | ConvertFrom-Json
    $desktopMetadata = cargo metadata --locked --format-version 1 --filter-platform x86_64-pc-windows-msvc --manifest-path crates/sledgehammer-desktop/Cargo.toml
    if ($LASTEXITCODE) { throw 'Cargo metadata failed for the Desktop.' }
    $desktop = $desktopMetadata | ConvertFrom-Json
    if (!$ReleaseDir) { $ReleaseDir = Join-Path $workspace.target_directory 'release' }
    if (!$SkipBuild) {
        $desktopBuilt = Join-Path (Join-Path $desktop.target_directory 'release') 'sledgehammer-desktop.exe'
        $desktopStaged = Join-Path $ReleaseDir 'sledgehammer-desktop.exe'
        if ($desktopBuilt -ne $desktopStaged) {
            Copy-Item -LiteralPath $desktopBuilt -Destination $desktopStaged -Force
        }
    }
    $font = @($desktop.packages | Where-Object {
        $_.name -eq 'epaint_default_fonts' -and $_.version -eq '0.32.3'
    })
    if ($font.Count -ne 1) { throw 'Review the locked font dependency and its notices.' }
    $fonts = Join-Path (Split-Path $font[0].manifest_path -Parent) 'fonts'
    $notices = @(Get-ChildItem -LiteralPath $fonts -File -Filter '*.txt')
    if ($notices.Count -lt 4) { throw 'Missing font notices.' }
    New-Item -ItemType Directory -Path $dest | Out-Null
    foreach ($tool in 'desktop','discover','mcp','autopilot') {
        Copy-Item -LiteralPath (Join-Path $ReleaseDir "sledgehammer-$tool.exe") -Destination $dest
    }
    foreach ($file in 'LICENSE-APACHE','LICENSE-MIT','THIRD-PARTY.md') {
        Copy-Item -LiteralPath $file -Destination $dest
    }
    $docs = New-Item -ItemType Directory -Path (Join-Path $dest 'docs')
    $repository = 'https://github.com/fallenclocks/sledgehammer/blob/main'
    $bundled = @('WORKBENCH','DESKTOP','DESKTOP-REFERENCE','FRAMEWORKS','OFFLINE-INDEX','OFFLINE-REFERENCE','NAMING-REVIEW','AI-ASSISTANTS','AI-ASSISTANTS-REFERENCE','START-HERE',
        'AUTOPILOT','AUTOPILOT-FOLDER','AUTOPILOT-REFERENCE','AUTOPILOT-APPROVALS','AUTOPILOT-LIVE','AUTOPILOT-HUNTS','AUTOPILOT-TESTS','ADDRESS-PACKAGES','ADDRESS-PACKAGES-REFERENCE','ROADMAP','FRAMEWORK-PILOT','BENCHMARK','CAPABILITY-SCORING','DIFFERENTIAL','DIFFERENTIAL-REFERENCE','COMPARISONS','DISCOVERY-REHEARSAL')
    # A bundled guide links to the repository for any guide that is not bundled.
    $external = (Get-ChildItem -LiteralPath 'docs' -Filter '*.md').BaseName | Where-Object { $_ -notin $bundled }
    foreach ($guide in $bundled) {
        $text = Get-Content -LiteralPath "docs/$guide.md" -Raw -Encoding utf8
        $text = $text.Replace('](../', "]($repository/")
        # Keep fragments when a bundled guide points to a source-only workflow.
        foreach ($other in $external) {
            $text = $text.Replace("]($other.md", "]($repository/docs/$other.md")
        }
        [IO.File]::WriteAllText((Join-Path $docs.FullName "$guide.md"), $text)
    }
    python (Join-Path $PSScriptRoot 'desktop-notices.py') --manifest-path crates/sledgehammer-desktop/Cargo.toml --include Cargo.toml sledgehammer-mcp --out (Join-Path $dest 'NOTICES.md')
    if ($LASTEXITCODE) { throw 'Could not generate the third-party notices.' }
    $licenses = New-Item -ItemType Directory -Path (Join-Path $dest 'epaint_default_fonts-0.32.3')
    foreach ($notice in $notices) {
        Copy-Item -LiteralPath $notice.FullName -Destination $licenses.FullName
    }
    $start = 'Open the offline Ledger lab.'
    if ($IncludeExample) {
        $example = Join-Path $dest 'example'
        $options = @('--bin-dir', $ReleaseDir, '--example-out', $example)
        if ($FableExt) { $options += @('--fable-ext', $FableExt) }
        python (Join-Path $PSScriptRoot 'check-workbench.py') @options
        if ($LASTEXITCODE) { throw 'Synthetic patch example failed.' }
        if (!(Test-Path -LiteralPath (Join-Path $example 'README.md') -PathType Leaf)) {
            throw 'Missing generated example index.'
        }
        foreach ($file in Get-ChildItem -LiteralPath $example -Recurse -Force) {
            if ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                throw 'Unexpected link in the synthetic example.'
            }
            if (!$file.PSIsContainer -and $file.Extension -notin '.json','.jsonl','.shrt','.md') {
                throw 'Unexpected file type in the synthetic example.'
            }
        }
        foreach ($release in 'A','B','C','D') {
            $page = & (Join-Path $dest 'sledgehammer-desktop.exe') --smoke --patch-example $release | ConvertFrom-Json
            if ($LASTEXITCODE -ne 0 -or $page.total -ne 4) { throw "Cannot open bundled release $release." }
        }
        $start = @'
Try Patch example if you want to practice. It opens C. Use the A-D tabs to compare releases.
The generated packages are unsigned. Open only trusted
local projects separately. See example/README.md for the generated files.
'@
    }
    if ($Frameworks.Count) {
        $arguments = @((Join-Path $PSScriptRoot 'check-desktop-profiles.py'), $dest)
        foreach ($framework in $Frameworks) { $arguments += @('--framework', $framework) }
        foreach ($checker in $Checkers) { $arguments += @('--checker', $checker) }
        python @arguments
        if ($LASTEXITCODE) { throw 'Bundled profile checks failed.' }
    }
    foreach ($item in Get-ChildItem -LiteralPath $dest -Force -Recurse) {
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected bundle link.' }
    }
    @"
Sledgehammer developer workbench for Windows x64
Extract the entire archive into a new directory. See docs/WORKBENCH.md for
verification and rollback. Start sledgehammer-desktop.exe after verification.

With the game closed, drop its folder on Home to review the setup.
To start from an AI client, use sledgehammer-mcp.exe --game-dir "D:\Games\Example"
or run .\sledgehammer-discover.exe game "D:\Games\Example" --question "How does this game save progress?" from PowerShell.
See docs/AUTOPILOT.md for folder discovery and docs/DESKTOP.md for Desktop.

For local activity, open a saved project and choose Assistant setup.
Enable Show tool activity in Desktop and choose Run local check.
See docs/AI-ASSISTANTS.md to connect a client.

$start
Examples need no game, account, assistant or client configuration.
"@ | Set-Content -LiteralPath (Join-Path $dest 'START-HERE.txt') -Encoding ascii
    $sums = Get-ChildItem -LiteralPath $dest -File -Recurse | Sort-Object FullName | ForEach-Object {
        $relative = $_.FullName.Substring($dest.Length + 1).Replace('\','/')
        (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant() + '  ' + $relative
    }
    [IO.File]::WriteAllLines((Join-Path $dest 'SHA256SUMS'), [string[]]$sums, [Text.UTF8Encoding]::new($false))
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [System.IO.Compression.ZipFile]::CreateFromDirectory($dest, "$dest.zip")
    [IO.Directory]::Move($dest, $final)
    [IO.File]::Move("$dest.zip", $zip)
    Get-FileHash -LiteralPath $zip -Algorithm SHA256
} finally {
    Pop-Location
}
