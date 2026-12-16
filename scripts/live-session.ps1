<#
.SYNOPSIS
  Developer 1-command wrapper around scripts\selftest\selftest.ps1 -Scenario record.

.DESCRIPTION
  Launches a live recording session with optional in-process structure/2 harvest
  (-RecordStructure, enabled by default), in-process memory address-db harvest
  (-RecordAddressDb, enabled by default), and synchronized 16 kHz mono PCM16 narration
  capture (-RecordAudio), archives all captured artifacts into the run folder, and
  prints exact offline next-step commands for unified project import, narration-align,
  object-graph, and auto-bind.

.PARAMETER Exe
  Path to the game executable to record (for example C:\Games\MyGame\Game.exe).

.PARAMETER Game
  Optional game profile override (cyberpunk, rdr2, dummy). Inferred from -Exe when
  omitted.

.PARAMETER Duration
  Maximum recording duration in seconds (default 1200 = 20 minutes). Rounded up to
  whole minutes for selftest.ps1.

.PARAMETER HarvestSeconds
  Seconds after the first frame before running the in-process harvest (default 30;
  0 disables harvest).

.PARAMETER HarvestEvery
  Optional interval in minutes for repeated in-process harvest merges (default 0: once).

.PARAMETER RecordStructure
  Also emit a metadata-only sledgehammer.structure/2 batch during harvest passes
  (default $true; pass -RecordStructure:$false to disable).

.PARAMETER RecordAddressDb
  Also emit a clean-room in-memory sledgehammer.address-db/1 database (zero code bytes)
  and sledgehammer.memory-db-report/1 report during harvest passes
  (default $true; pass -RecordAddressDb:$false to disable).

.PARAMETER RecordStructureMaxFunctions
  Maximum functions included in the live structure harvest pass (default 5000).

.PARAMETER RecordAudio
  Capture synchronized microphone narration (<nonce>.wav and <nonce>.audio.json).
  Skips cleanly when no input device is present.

.PARAMETER PlayScript
  Optional play script JSON file to replay into the game while recording.

.PARAMETER PlayStartNow
  Start the play script immediately instead of waiting for Pause.

.PARAMETER BinDir
  Optional directory containing version.dll / sledgehammer_core.dll / sledgehammer-crashwatch.exe.

.PARAMETER OutDir
  Optional output folder for self-test runs (defaults to scripts\selftest\local\selftest).

.PARAMETER SkipOfflineCheck
  Forward -SkipOfflineCheck to selftest.ps1.

.PARAMETER AllowOtherMods
  Forward -AllowOtherMods to selftest.ps1.

.PARAMETER NoOpen
  Do not open report.html in a browser when the session completes.
#>
[CmdletBinding()]
param(
    [string]$Exe = '',
    [ValidatePattern('^([a-z0-9-]+)?$')]
    [string]$Game = '',
    [ValidateRange(1, 14400)]
    [int]$Duration = 1200,
    [ValidateRange(0, 3600)]
    [int]$HarvestSeconds = 30,
    [ValidateRange(0, 240)]
    [int]$HarvestEvery = 0,
    [switch]$RecordStructure = $true,
    [switch]$RecordAddressDb = $true,
    [ValidateRange(1, 50000)]
    [int]$RecordStructureMaxFunctions = 5000,
    [switch]$RecordAudio,
    [string]$PlayScript = '',
    [switch]$PlayStartNow,
    [string]$BinDir = '',
    [string]$OutDir = '',
    [switch]$SkipOfflineCheck,
    [switch]$AllowOtherMods,
    [switch]$NoOpen
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2.0

$repoRoot = Split-Path -Parent $PSScriptRoot
$selftestDir = Join-Path $PSScriptRoot 'selftest'
$selftestScript = Join-Path $selftestDir 'selftest.ps1'
if (-not (Test-Path -LiteralPath $selftestScript)) {
    throw "Self-test script not found: $selftestScript"
}

if (-not $Exe -and -not $Game) {
    throw 'Specify -Exe <path-to-game.exe> (or -Game <profile>).'
}

$resolvedExe = ''
$gameDir = ''
$exeRel = ''
if ($Exe) {
    if (-not (Test-Path -LiteralPath $Exe)) {
        throw "Executable not found: $Exe"
    }
    $resolvedExe = (Resolve-Path -LiteralPath $Exe).Path
    $leaf = Split-Path -Leaf $resolvedExe
    $parent = Split-Path -Parent $resolvedExe

    if (-not $Game) {
        switch -Regex ($leaf.ToLowerInvariant()) {
            '^cyberpunk2077\.exe$' { $Game = 'cyberpunk' }
            '^rdr2\.exe$' { $Game = 'rdr2' }
            '^forzahorizon6\.exe$' { throw 'Recording is refused in Forza Horizon 6: no discovery probe runs in a Horizon game (hazard horizon-discovery-off in the ForzaTech engine pack).' }
            default { $Game = 'dummy' }
        }
    }

    if ($Game -eq 'cyberpunk' -and $resolvedExe -imatch '[\\/]bin[\\/]x64[\\/]Cyberpunk2077\.exe$') {
        $gameDir = Split-Path -Parent (Split-Path -Parent $parent)
        $exeRel = 'bin\x64\Cyberpunk2077.exe'
    } else {
        $gameDir = $parent
        $exeRel = $leaf
    }
}

if (-not $BinDir) {
    foreach ($candidate in @(
        (Join-Path $selftestDir 'bin'),
        (Join-Path $repoRoot 'target\release'),
        (Join-Path $repoRoot 'target\debug')
    )) {
        if (Test-Path -LiteralPath (Join-Path $candidate 'sledgehammer_core.dll')) {
            $BinDir = $candidate
            break
        }
    }
}

if (-not $OutDir) {
    $OutDir = Join-Path $selftestDir 'local\selftest'
}
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

$beforeRuns = @{}
foreach ($d in @(Get-ChildItem -LiteralPath $OutDir -Directory -ErrorAction SilentlyContinue)) {
    $beforeRuns[$d.Name] = $true
}

$recordMinutes = [Math]::Max(1, [int][Math]::Ceiling($Duration / 60.0))
$params = @{
    Game                        = $Game
    Scenario                    = @('record')
    OutDir                      = $OutDir
    RecordMinutes               = $recordMinutes
    HarvestSeconds              = $HarvestSeconds
    HarvestEvery                = $HarvestEvery
    RecordStructureMaxFunctions = $RecordStructureMaxFunctions
}
if ($gameDir) { $params.GameDir = $gameDir }
if ($exeRel) { $params.ExeRel = $exeRel }
if ($BinDir) { $params.BinDir = $BinDir }
if ([bool]$RecordStructure) { $params.RecordStructure = $true }
if ([bool]$RecordAddressDb) { $params.RecordAddressDb = $true }
if ([bool]$RecordAudio) { $params.RecordAudio = $true }
if ($PlayScript) { $params.PlayScript = $PlayScript }
if ([bool]$PlayStartNow) { $params.PlayStartNow = $true }
if ([bool]$SkipOfflineCheck) { $params.SkipOfflineCheck = $true }
if ([bool]$AllowOtherMods) { $params.AllowOtherMods = $true }
if ([bool]$NoOpen) { $params.NoOpen = $true }

Write-Host ''
Write-Host '==> Starting live session wrapper (selftest -Scenario record)' -ForegroundColor Cyan
$exitCode = 0
& $selftestScript @params
if ((Test-Path -LiteralPath 'Variable:\LASTEXITCODE') -and $null -ne $LASTEXITCODE) {
    $exitCode = [int]$LASTEXITCODE
}

$newRun = @(Get-ChildItem -LiteralPath $OutDir -Directory -ErrorAction SilentlyContinue |
    Where-Object { -not $beforeRuns.ContainsKey($_.Name) } |
    Sort-Object LastWriteTime |
    Select-Object -Last 1)
if (-not $newRun -or $newRun.Count -eq 0) {
    $newRun = @(Get-ChildItem -LiteralPath $OutDir -Directory -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime |
        Select-Object -Last 1)
}

if ($newRun -and $newRun.Count -gt 0) {
    $runDir = $newRun[0].FullName
    $recordDir = Join-Path $runDir 'record'
    $traceFile = $null
    $harvestFile = $null
    $structureFile = $null
    $addressDbFile = $null
    $addressDbReportFile = $null
    $wavFile = $null
    $audioSidecar = $null

    if (Test-Path -LiteralPath $recordDir) {
        $traceFile = Get-ChildItem -LiteralPath $recordDir -Filter '*.shtrace' -File -ErrorAction SilentlyContinue | Select-Object -First 1
        $harvestFile = Get-ChildItem -LiteralPath $recordDir -Filter 'harvest-*.json' -File -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -notlike '*.structure.json' -and $_.Name -notlike '*.address-db*.json' } |
            Select-Object -First 1
        $structureFile = Get-ChildItem -LiteralPath $recordDir -Filter '*.structure.json' -File -ErrorAction SilentlyContinue | Select-Object -First 1
        $addressDbFile = Get-ChildItem -LiteralPath $recordDir -Filter '*.address-db.json' -File -ErrorAction SilentlyContinue | Select-Object -First 1
        $addressDbReportFile = Get-ChildItem -LiteralPath $recordDir -Filter '*.address-db.report.json' -File -ErrorAction SilentlyContinue | Select-Object -First 1
        $wavFile = Get-ChildItem -LiteralPath $recordDir -Filter '*.wav' -File -ErrorAction SilentlyContinue | Select-Object -First 1
        $audioSidecar = Get-ChildItem -LiteralPath $recordDir -Filter '*.audio.json' -File -ErrorAction SilentlyContinue | Select-Object -First 1
    }

    $discoverExe = 'sledgehammer-discover'
    foreach ($toolCandidate in @(
        (Join-Path $selftestDir 'tools\sledgehammer-discover.exe'),
        (Join-Path $repoRoot 'target\release\sledgehammer-discover.exe'),
        (Join-Path $repoRoot 'target\debug\sledgehammer-discover.exe')
    )) {
        if (Test-Path -LiteralPath $toolCandidate) {
            $discoverExe = $toolCandidate
            break
        }
    }

    $rootArg = if ($gameDir) { "`"$gameDir`"" } else { '"<path-to-game-folder>"' }
    $exeArg = if ($resolvedExe) { "`"$resolvedExe`"" } else { '"<path-to-game.exe>"' }
    $traceArg = if ($traceFile) { "`"$($traceFile.FullName)`"" } else { "`"$(Join-Path $recordDir '<nonce>.shtrace')`"" }
    $harvestArg = if ($harvestFile) { "`"$($harvestFile.FullName)`"" } else { "`"$(Join-Path $recordDir 'harvest-<nonce>.json')`"" }
    $structArg = if ($structureFile) { "`"$($structureFile.FullName)`"" } else { "`"$(Join-Path $recordDir '<nonce>.structure.json')`"" }
    $wavArg = if ($wavFile) { "`"$($wavFile.FullName)`"" } else { "`"$(Join-Path $recordDir '<nonce>.wav')`"" }
    $audioArg = if ($audioSidecar) { "`"$($audioSidecar.FullName)`"" } else { "`"$(Join-Path $recordDir '<nonce>.audio.json')`"" }
    $transcriptName = if ($wavFile) { "$($wavFile.BaseName).json" } else { '<nonce>.json' }
    $transcriptArg = "`"$(Join-Path $recordDir $transcriptName)`""
    $alignedJsonArg = "`"$(Join-Path $recordDir 'narration-aligned.json')`""
    $alignedHtmlArg = "`"$(Join-Path $recordDir 'narration-aligned.html')`""
    $graphOutArg = "`"$(Join-Path $recordDir 'object-graph.json')`""
    $projectOutArg = "`"$(Join-Path $runDir 'project')`""
    $watchpointsArg = if ($resolvedExe) {
        $sha16 = (Get-FileHash -LiteralPath $resolvedExe -Algorithm SHA256).Hash.ToLowerInvariant().Substring(0, 16)
        "`".sledgehammer-local\watchpoint-observations-$sha16.json`""
    } else {
        '".sledgehammer-local\watchpoint-observations-<sha16>.json"'
    }
    $autoBindOutArg = "`"$(Join-Path $recordDir 'auto-bind')`""

    Write-Host ''
    Write-Host '==> Captured session files' -ForegroundColor Cyan
    Write-Host "    run folder:  $runDir"
    if ($traceFile) { Write-Host "    trace:       $($traceFile.FullName)" }
    if ($harvestFile) { Write-Host "    harvest:     $($harvestFile.FullName)" }
    if ($structureFile) { Write-Host "    structure/2: $($structureFile.FullName)" }
    if ($addressDbFile) { Write-Host "    address-db:  $($addressDbFile.FullName)" }
    if ($addressDbReportFile) { Write-Host "    memory rep:  $($addressDbReportFile.FullName)" }
    if ($wavFile) { Write-Host "    audio wav:   $($wavFile.FullName)" }
    if ($audioSidecar) { Write-Host "    audio sync:  $($audioSidecar.FullName)" }

    Write-Host ''
    Write-Host '==> Offline next steps' -ForegroundColor Cyan
    Write-Host '  0. Import all build-verified live artifacts into a private Sledgehammer project:'
    Write-Host "     `"$discoverExe`" run $rootArg --out $projectOutArg --exe $exeArg --exe-only --recordings `"$runDir`""
    if ($wavFile -or $audioSidecar -or [bool]$RecordAudio) {
        Write-Host '  1. Transcribe narration audio offline (e.g. whisper) and align with trace:'
        Write-Host "     whisper $wavArg --model small --output_format json --output_dir `"$recordDir`""
        Write-Host "     `"$discoverExe`" narration-align --trace $traceArg --transcript $transcriptArg --audio-sync $audioArg --audio-wav $wavArg --out-json $alignedJsonArg --out-html $alignedHtmlArg"
    }
    Write-Host '  2. Build RTTI object graph & struct hypotheses from the live structure batch:'
    Write-Host "     `"$discoverExe`" object-graph --structure $structArg --exe $exeArg --harvest $harvestArg --out $graphOutArg"
    Write-Host '  3. Synthesize draft bindings (including promoted watchpoint observations):'
    Write-Host "     `"$discoverExe`" auto-bind --exe $exeArg --observations $watchpointsArg --out $autoBindOutArg --compile-runtime"
    Write-Host ''
}

if ($exitCode -ne 0) {
    exit $exitCode
}
exit 0
