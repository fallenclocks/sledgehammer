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

.PARAMETER RecordLiveRegistries
  Also emit runtime-populated descriptor registries (sledgehammer.live-registries/1,
  zero code bytes) during harvest passes (default $true; pass -RecordLiveRegistries:$false
  to disable).

.PARAMETER RecordSnapshot
  Also run the tools for program files on the copy of each harvest pass, and count which
  functions each pass could read (default off; see docs/SNAPSHOT.md).

.PARAMETER HarvestPasses
  Stop harvesting after this many passes; with -HarvestOnly the game closes then. More than
  one needs -HarvestEvery (default 0: one pass with -HarvestOnly, no limit without it).

.PARAMETER HarvestOnly
  Single-boot dump-first harvest mode: waits for the in-process harvest
  (harvest_image + optional structure/address-db/live-registries) and closes the game
  automatically so you can feed the output straight into `sledgehammer-discover run --harvest`.

.PARAMETER WatchOnly
  Lightweight live-watchpoint mode: opens \\.\pipe\sledgehammer-live for `goals watch`
  memory scanning and DR0..=DR3 hardware watchpoints without starting the 1 kHz stack
  sampler, keeping full FPS and avoiding VEH collisions in Unreal Engine 5. Defaults
  -HarvestSeconds to 0 unless explicitly set. Can be combined with -AiSession so an AI
  agent can take screenshots, drive in-game inputs, scan memory, and arm watchpoints
  without starting the stack sampler.

.PARAMETER AiSession
  Forward -AiSession to selftest.ps1 so an AI client (via sledgehammer-mcp --live
  --free-play or --directions) may inspect screenshots, replay short input scripts,
  and end the session cleanly. Pause holds or releases AI input. Not with -HarvestOnly
  or -PlayScript.

.PARAMETER EnginePack
  Optional engine pack JSON to check hazards against before launching (in addition to
  all packs under packs\*.json).

.PARAMETER Title
  Optional engine-pack title ID override for the pre-launch hazard check.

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
    [string]$GameProfile = '',
    [ValidateRange(1, 14400)]
    [int]$Duration = 1200,
    [ValidateRange(0, 3600)]
    [int]$HarvestSeconds = 30,
    [ValidateRange(0, 240)]
    [int]$HarvestEvery = 0,
    [switch]$RecordStructure = $true,
    [switch]$RecordAddressDb = $true,
    [switch]$RecordLiveRegistries = $true,
    [switch]$RecordSnapshot,
    [ValidateRange(0, 100)]
    [int]$HarvestPasses = 0,
    [switch]$HarvestOnly,
    [switch]$WatchOnly,
    [switch]$AiSession,
    [string]$EnginePack = '',
    [string]$Title = '',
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

if (-not $Exe -and -not $Game -and -not $GameProfile) {
    throw 'Specify -Exe <path-to-game.exe> (or -Game <profile> / -GameProfile <path.psd1>).'
}

$resolvedExe = ''
$gameDir = ''
$exeRel = ''
$identifyRoot = ''
if ($Exe) {
    if (-not (Test-Path -LiteralPath $Exe)) {
        throw "Executable not found: $Exe"
    }
    $resolvedExe = (Resolve-Path -LiteralPath $Exe).Path
    $leaf = Split-Path -Leaf $resolvedExe
    $parent = Split-Path -Parent $resolvedExe

    if (-not $Game -and -not $GameProfile) {
        switch -Regex ($leaf.ToLowerInvariant()) {
            '^cyberpunk2077\.exe$' { $Game = 'cyberpunk' }
            '^rdr2\.exe$' { $Game = 'rdr2' }
            '^dummy-dx12-host\.exe$' { $Game = 'dummy' }
            '^forzahorizon6\.exe$' { throw 'Recording is refused in Forza Horizon 6: no discovery probe runs in a Horizon game (hazard horizon-discovery-off in the ForzaTech engine pack).' }
            default { $Game = 'custom' }
        }
    }

    if ($Game -eq 'cyberpunk' -and $resolvedExe -imatch '[\\/]bin[\\/]x64[\\/]Cyberpunk2077\.exe$') {
        $gameDir = Split-Path -Parent (Split-Path -Parent $parent)
        $exeRel = 'bin\x64\Cyberpunk2077.exe'
    } else {
        $gameDir = $parent
        $exeRel = $leaf
    }

    $identifyRoot = $gameDir
    if ($resolvedExe -imatch '[\\/]Binaries[\\/]Win64[\\/][^\\/]+$') {
        $projDir = Split-Path -Parent (Split-Path -Parent $parent)
        $installCandidate = if ($projDir) { Split-Path -Parent $projDir } else { '' }
        if ($projDir -and (Test-Path -LiteralPath (Join-Path $projDir 'Engine'))) {
            $identifyRoot = $projDir
        } elseif ($installCandidate -and (Test-Path -LiteralPath (Join-Path $installCandidate 'Engine'))) {
            $identifyRoot = $installCandidate
        } elseif ($projDir) {
            $identifyRoot = $projDir
        }
    }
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

# Dynamic engine-pack hazard pre-check before ever launching the game.
if ($resolvedExe) {
    $packFiles = @()
    $repoPacksDir = Join-Path $repoRoot 'packs'
    if (Test-Path -LiteralPath $repoPacksDir) {
        $packFiles += @(Get-ChildItem -LiteralPath $repoPacksDir -Filter '*.json' -File -ErrorAction SilentlyContinue | Select-Object -ExpandProperty FullName)
    }
    if ($EnginePack) {
        if (-not (Test-Path -LiteralPath $EnginePack)) {
            throw "Engine pack not found: $EnginePack"
        }
        $resolvedPack = (Resolve-Path -LiteralPath $EnginePack).Path
        if ($packFiles -notcontains $resolvedPack) {
            $packFiles += $resolvedPack
        }
    }
    if ($packFiles.Count -gt 0 -and (Test-Path -LiteralPath $discoverExe)) {
        $idArgs = @('identify', $resolvedExe)
        foreach ($pf in $packFiles) {
            $idArgs += @('--pack', $pf)
        }
        if ($identifyRoot) {
            $idArgs += @('--install', $identifyRoot)
        }
        if ($Title) {
            $idArgs += @('--title', $Title)
        }
        $idArgs += '--json'
        $idRaw = & $discoverExe @idArgs
        if ($LASTEXITCODE -ne 0) {
            throw "Engine-pack hazard check failed (identify exit $LASTEXITCODE)."
        }
        $idReport = ($idRaw -join "`n") | ConvertFrom-Json
        foreach ($pm in @($idReport.packs)) {
            if (-not $pm.applies) { continue }
            $effects = @($pm.effects)
            if ($effects -contains 'refuse_all') {
                throw "Engine pack '$($pm.pack)' declares refuse_all for this title; nothing was launched."
            }
            if ($effects -contains 'refuse_discovery_probes') {
                $titleDesc = if ($pm.title) { "title '$($pm.title)'" } else { 'an unlisted title' }
                throw "Engine pack '$($pm.pack)' refuses live discovery probes / in-memory harvests for $titleDesc. Offline file indexing remains available."
            }
            if ($effects -contains 'require_firewall_block') {
                Write-Warning "Engine pack '$($pm.pack)' requires an outbound Windows Firewall block before running live sessions."
            }
            if ($effects -contains 'warn') {
                Write-Warning "Engine pack '$($pm.pack)' carries a warning hazard for this title."
            }
        }
    }
}

if ($HarvestOnly -and $WatchOnly) {
    throw '-HarvestOnly and -WatchOnly do not go together.'
}
if ($AiSession -and $HarvestOnly) {
    throw '-AiSession and -HarvestOnly do not go together.'
}
if ($AiSession -and $PlayScript) {
    throw '-AiSession and -PlayScript do not go together.'
}
if ($WatchOnly) {
    if (-not $PSBoundParameters.ContainsKey('HarvestSeconds')) {
        $HarvestSeconds = 0
    }
    if (-not $PSBoundParameters.ContainsKey('HarvestEvery')) {
        $HarvestEvery = 0
    }
}
if ($HarvestOnly) {
    if (-not $PSBoundParameters.ContainsKey('Duration')) {
        $Duration = 300 + [Math]::Max(0, $HarvestPasses - 1) * (60 * $HarvestEvery + 300)
    }
    if (-not $PSBoundParameters.ContainsKey('HarvestEvery')) {
        $HarvestEvery = 0
    }
    if ($HarvestSeconds -le 0) {
        throw '-HarvestOnly requires -HarvestSeconds > 0.'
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
    Scenario                    = @('record')
    OutDir                      = $OutDir
    RecordMinutes               = $recordMinutes
    HarvestSeconds              = $HarvestSeconds
    HarvestEvery                = $HarvestEvery
    RecordStructureMaxFunctions = $RecordStructureMaxFunctions
}
if ($GameProfile) { $params.GameProfile = $GameProfile } else { $params.Game = $Game }
if ($gameDir) { $params.GameDir = $gameDir }
if ($exeRel) { $params.ExeRel = $exeRel }
if ($BinDir) { $params.BinDir = $BinDir }
if ([bool]$RecordStructure -and $HarvestSeconds -gt 0) { $params.RecordStructure = $true }
if ([bool]$RecordAddressDb -and $HarvestSeconds -gt 0) { $params.RecordAddressDb = $true }
if ([bool]$RecordLiveRegistries -and $HarvestSeconds -gt 0) { $params.RecordLiveRegistries = $true }
if ([bool]$RecordSnapshot -and $HarvestSeconds -gt 0) { $params.RecordSnapshot = $true }
if ($HarvestPasses -gt 0) { $params.HarvestPasses = $HarvestPasses }
if ([bool]$HarvestOnly) { $params.HarvestOnly = $true }
if ([bool]$WatchOnly) { $params.WatchOnly = $true }
if ([bool]$AiSession) { $params.AiSession = $true }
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
    $liveRegistriesFile = $null
    $wavFile = $null
    $audioSidecar = $null

    if (Test-Path -LiteralPath $recordDir) {
        $traceFile = Get-ChildItem -LiteralPath $recordDir -Filter '*.shtrace' -File -ErrorAction SilentlyContinue | Select-Object -First 1
        $harvestFile = Get-ChildItem -LiteralPath $recordDir -Filter 'harvest-*.json' -File -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -notlike '*.structure.json' -and $_.Name -notlike '*.address-db*.json' -and $_.Name -notlike '*.live-registries.json' -and $_.Name -notlike '*.snapshot*.json' } |
            Select-Object -First 1
        $structureFile = Get-ChildItem -LiteralPath $recordDir -Filter '*.structure.json' -File -ErrorAction SilentlyContinue | Select-Object -First 1
        $addressDbFile = Get-ChildItem -LiteralPath $recordDir -Filter '*.address-db.json' -File -ErrorAction SilentlyContinue | Select-Object -First 1
        $addressDbReportFile = Get-ChildItem -LiteralPath $recordDir -Filter '*.address-db.report.json' -File -ErrorAction SilentlyContinue | Select-Object -First 1
        $liveRegistriesFile = Get-ChildItem -LiteralPath $recordDir -Filter '*.live-registries.json' -File -ErrorAction SilentlyContinue | Select-Object -First 1
        $wavFile = Get-ChildItem -LiteralPath $recordDir -Filter '*.wav' -File -ErrorAction SilentlyContinue | Select-Object -First 1
        $audioSidecar = Get-ChildItem -LiteralPath $recordDir -Filter '*.audio.json' -File -ErrorAction SilentlyContinue | Select-Object -First 1
    }

    $rootArg = if ($gameDir) { "`"$gameDir`"" } else { '"<path-to-game-folder>"' }
    $exeArg = if ($resolvedExe) { "`"$resolvedExe`"" } else { '"<path-to-game.exe>"' }
    $traceArg = if ($traceFile) { "`"$($traceFile.FullName)`"" } else { "`"$(Join-Path $recordDir '<nonce>.shtrace')`"" }
    $harvestArg = if ($harvestFile) { "`"$($harvestFile.FullName)`"" } else { "`"$(Join-Path $recordDir 'harvest-<nonce>.json')`"" }
    $structArg = if ($structureFile) { "`"$($structureFile.FullName)`"" } else { "`"$(Join-Path $recordDir '<nonce>.structure.json')`"" }
    $liveRegArg = if ($liveRegistriesFile) { "`"$($liveRegistriesFile.FullName)`"" } else { '' }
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
    foreach ($f in @(Get-ChildItem -LiteralPath $recordDir -Filter '*.snapshot*.json' -File -ErrorAction SilentlyContinue)) {
        Write-Host "    snapshot:    $($f.FullName)"
    }
    if ($liveRegistriesFile) { Write-Host "    live reg:    $($liveRegistriesFile.FullName)" }
    if ($wavFile) { Write-Host "    audio wav:   $($wavFile.FullName)" }
    if ($audioSidecar) { Write-Host "    audio sync:  $($audioSidecar.FullName)" }

    Write-Host ''
    Write-Host '==> Offline next steps' -ForegroundColor Cyan
    if ($WatchOnly -and -not $harvestFile) {
        Write-Host '  0. Judge live-promoted watchpoint goals and queue high-confidence approvals:'
        Write-Host "     `"$discoverExe`" goals judge --project <project-dir>"
        Write-Host "     `"$discoverExe`" goals approval-request --project <project-dir> --goal <goal-id> --summary `"Verified live watchpoint field`""
        Write-Host '  1. Review in Sledgehammer Desktop (Step 3 Approval Inbox) or via CLI:'
        Write-Host "     `"$discoverExe`" goals approvals --project <project-dir>"
        Write-Host "     `"$discoverExe`" goals approval-decide --project <project-dir> --all-clear --reason `"Reviewed live evidence`" --exe $exeArg"
        Write-Host '  2. Export verified public package & field specs:'
        Write-Host "     `"$discoverExe`" goals export --project <project-dir> --exe $exeArg --out <export-dir>"
    } else {
        $hybridCmd = "`"$discoverExe`" run $rootArg --out $projectOutArg --exe $exeArg --exe-only --harvest $harvestArg"
        if ($liveRegArg) { $hybridCmd += " --live-registries $liveRegArg" }
        if ($EnginePack) { $hybridCmd += " --engine-pack `"$EnginePack`"" }
        if (-not $HarvestOnly -and -not $WatchOnly) { $hybridCmd += " --recordings `"$runDir`"" }
        Write-Host '  0. Index in Hybrid Dump-First Offline Mode (using the verified single-boot harvest):'
        Write-Host "     $hybridCmd"
        if ($wavFile -or $audioSidecar -or [bool]$RecordAudio) {
            Write-Host '  1. Transcribe narration audio offline (e.g. whisper) and align with trace:'
            Write-Host "     whisper $wavArg --model small --output_format json --output_dir `"$recordDir`""
            Write-Host "     `"$discoverExe`" narration-align --trace $traceArg --transcript $transcriptArg --audio-sync $audioArg --audio-wav $wavArg --out-json $alignedJsonArg --out-html $alignedHtmlArg"
        }
        Write-Host '  2. Build RTTI object graph & struct hypotheses from the live structure batch:'
        Write-Host "     `"$discoverExe`" object-graph --structure $structArg --exe $exeArg --harvest $harvestArg --out $graphOutArg"
        Write-Host '  3. Synthesize draft bindings (including promoted watchpoint observations):'
        Write-Host "     `"$discoverExe`" auto-bind --exe $exeArg --observations $watchpointsArg --out $autoBindOutArg --compile-runtime"
    }
    Write-Host ''
}

if ($exitCode -ne 0) {
    exit $exitCode
}
exit 0
