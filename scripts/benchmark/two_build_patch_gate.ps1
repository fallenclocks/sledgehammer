<#
.SYNOPSIS
    Runs the clean-room Two-Build Patch Migration Gate (`Build N -> Build N+1`) locally
    under `.sledgehammer-local/` and emits counts-only JSON.

.DESCRIPTION
    Measures end-to-end cross-build patch migration between two builds of an x64 PE:
    1. Indexes Build N and Build N+1 (`address-db`).
    2. Matches all functions across builds with calibration (`match-builds --calibrate`).
    3. Optionally scores matches against MSVC linker `.map` oracles (`score_map.py`) or
       shipped answer keys (`answer_key.py match`), failing closed on any wrong `exact_*` match.
    4. Optionally runs `patch-diff` with multi-road consensus (`--match-report` + `--calibration`
       + `--apply high`) over a Build N anchor table (`anchors.json`).

    All private artifacts stay under `-OutDir` (default `.sledgehammer-local\two-build-patch-gate`).
    Stdout emits strictly counts-only JSON with zero RVAs, strings, or symbol names.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$OldExe,

    [Parameter(Mandatory = $true)]
    [string]$NewExe,

    [string]$OldMap = "",
    [string]$NewMap = "",
    [string]$OldKey = "",
    [string]$NewKey = "",
    [string]$AnchorTable = "",
    [string]$OutDir = ".sledgehammer-local\two-build-patch-gate",
    [string]$ToolPath = ".\target\release\sledgehammer-discover.exe",
    [string[]]$AllowPpm = @()
)

$ErrorActionPreference = "Stop"

function Invoke-JsonCommand {
    param(
        [string]$File,
        [string[]]$Arguments,
        [int[]]$AllowExitCodes = @(0)
    )
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $raw = & $File @Arguments
    $sw.Stop()
    $code = $LASTEXITCODE
    if ($AllowExitCodes -notcontains $code) {
        throw "Command failed (exit $code): $File $($Arguments -join ' ')"
    }
    return [pscustomobject]@{
        ExitCode   = $code
        ElapsedMs  = $sw.ElapsedMilliseconds
        Data       = (($raw -join "`n") | ConvertFrom-Json)
    }
}

if (-not (Test-Path -LiteralPath $ToolPath)) {
    throw "sledgehammer-discover binary not found at $ToolPath. Build with: cargo build --release --locked -p sledgehammer-discover"
}
if (-not (Test-Path -LiteralPath $OldExe)) {
    throw "Build N executable not found: $OldExe"
}
if (-not (Test-Path -LiteralPath $NewExe)) {
    throw "Build N+1 executable not found: $NewExe"
}

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

$oldDbPath = Join-Path $OutDir "old-db.json"
$newDbPath = Join-Path $OutDir "new-db.json"
$matchReportPath = Join-Path $OutDir "match-report.json"
$calPath = Join-Path $OutDir "calibration.json"

# 1. Build universal address databases on Build N and Build N+1.
$oldDb = Invoke-JsonCommand $ToolPath @("address-db", "--exe", $OldExe, "--out", $oldDbPath, "--json")
$newDb = Invoke-JsonCommand $ToolPath @("address-db", "--exe", $NewExe, "--out", $newDbPath, "--json")

# 2. Match Build N -> Build N+1 with calibration.
$matchRes = Invoke-JsonCommand $ToolPath @(
    "match-builds",
    "--old-exe", $OldExe,
    "--new-exe", $NewExe,
    "--out-report", $matchReportPath,
    "--calibrate",
    "--out-calibration", $calPath,
    "--json"
)
$calibration = Get-Content -Raw -LiteralPath $calPath | ConvertFrom-Json

$summary = [ordered]@{
    schema      = "sledgehammer.two-build-patch-gate/1"
    old_db      = [ordered]@{
        elapsed_ms = $oldDb.ElapsedMs
        counts     = $oldDb.Data.counts
    }
    new_db      = [ordered]@{
        elapsed_ms = $newDb.ElapsedMs
        counts     = $newDb.Data.counts
    }
    match_builds = [ordered]@{
        elapsed_ms  = $matchRes.ElapsedMs
        counts      = $matchRes.Data.counts
        calibration = $calibration
    }
}

# 3. Optional MSVC linker `.map` oracle scoring (fails closed on wrong exact_* matches).
if (-not [string]::IsNullOrWhiteSpace($OldMap) -and -not [string]::IsNullOrWhiteSpace($NewMap)) {
    if (-not (Test-Path -LiteralPath $OldMap)) { throw "Old .map not found: $OldMap" }
    if (-not (Test-Path -LiteralPath $NewMap)) { throw "New .map not found: $NewMap" }
    $mapArgs = @("scripts\benchmark\score_map.py", $matchReportPath, $OldMap, $NewMap, "--json")
    foreach ($p in $AllowPpm) {
        if (-not [string]::IsNullOrWhiteSpace($p)) {
            $mapArgs += @("--allow-ppm", $p)
        }
    }
    $mapScore = Invoke-JsonCommand "python" $mapArgs
    $summary["map_oracle"] = [ordered]@{
        schema        = $mapScore.Data.schema
        by_reason     = $mapScore.Data.by_reason
        failing_wrong = $mapScore.Data.failing_wrong
    }
}

# 4. Optional shipped answer-key scoring (fails closed on wrong exact_* matches).
if (-not [string]::IsNullOrWhiteSpace($OldKey) -and -not [string]::IsNullOrWhiteSpace($NewKey)) {
    if (-not (Test-Path -LiteralPath $OldKey)) { throw "Old key not found: $OldKey" }
    if (-not (Test-Path -LiteralPath $NewKey)) { throw "New key not found: $NewKey" }
    $keyScore = Invoke-JsonCommand "python" @(
        "scripts\benchmark\answer_key.py", "match",
        $OldKey, $OldExe, $NewKey, $NewExe, $matchReportPath,
        "--calibration", $calPath,
        "--json"
    )
    $summary["answer_key_oracle"] = $keyScore.Data
}

# 5. Optional anchor-table multi-road patch-diff check.
if (-not [string]::IsNullOrWhiteSpace($AnchorTable)) {
    if (-not (Test-Path -LiteralPath $AnchorTable)) { throw "Anchor table not found: $AnchorTable" }
    $updatedTablePath = Join-Path $OutDir "updated-anchors.json"
    $patchReportPath = Join-Path $OutDir "patch-report.json"
    $patchRes = Invoke-JsonCommand $ToolPath @(
        "patch-diff",
        "--table", $AnchorTable,
        "--old-exe", $OldExe,
        "--new-exe", $NewExe,
        "--match-report", $matchReportPath,
        "--calibration", $calPath,
        "--apply", "high",
        "--out-table", $updatedTablePath,
        "--out-report", $patchReportPath,
        "--json"
    ) -AllowExitCodes @(0, 2)
    $summary["patch_diff"] = [ordered]@{
        exit_code       = $patchRes.ExitCode
        elapsed_ms      = $patchRes.ElapsedMs
        counts          = $patchRes.Data.counts
        needs_attention = $patchRes.Data.needs_attention
        road_counts     = $patchRes.Data.road_counts
    }
}

$summaryJson = $summary | ConvertTo-Json -Depth 10
$summaryPath = Join-Path $OutDir "gate-summary.json"
[System.IO.File]::WriteAllText($summaryPath, $summaryJson + "`n", (New-Object System.Text.UTF8Encoding($false)))
Write-Output $summaryJson
