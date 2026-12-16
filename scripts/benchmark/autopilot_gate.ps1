<#
.SYNOPSIS
    Runs the clean-room Autopilot Real-Game Benchmark Gate (Cyberpunk 2077 / REDengine 4)
    entirely locally under `.sledgehammer-local/` and prints counts-only JSON.

.DESCRIPTION
    Measures offline cold-start discovery, REDengine 4 engine pack validation/execution,
    API anchor-outward coverage, shipped answer-key index coverage, and (optionally)
    exported portable bundle zero-wrong-binding verification and two-build patch migration.

    All private artifacts stay under `-OutDir` (default `.sledgehammer-local\autopilot-gate`).
    Stdout emits strictly counts-only JSON with zero RVAs, strings, or hashes from the game.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$GameRoot,

    [string]$ExeRelative = "bin\x64\Cyberpunk2077.exe",
    [string]$AnswerKeyRelative = "bin\x64\cyberpunk2077_addresses.json",
    [string]$PackPath = "packs\redengine4.json",
    [string]$DirectionsPath = "run-directions\cyberpunk2077.json",
    [string]$OutDir = ".sledgehammer-local\autopilot-gate",
    [string]$ToolPath = ".\target\release\sledgehammer-discover.exe",
    [string]$BundleDir = "",
    [string]$GoalsPath = "",
    [int]$ReviewSeconds = -1,
    [string]$OldExe = "",
    [string]$OldKey = ""
)

$ErrorActionPreference = "Stop"

function Invoke-JsonCommand {
    param(
        [string]$File,
        [string[]]$Arguments,
        [int[]]$AllowExitCodes = @(0)
    )
    $raw = & $File @Arguments
    $code = $LASTEXITCODE
    if ($AllowExitCodes -notcontains $code) {
        throw "Command failed (exit $code): $File $($Arguments -join ' ')"
    }
    return [pscustomobject]@{
        ExitCode = $code
        Data     = (($raw -join "`n") | ConvertFrom-Json)
    }
}

$exe = Join-Path $GameRoot $ExeRelative
$key = Join-Path $GameRoot $AnswerKeyRelative

if (-not (Test-Path -LiteralPath $ToolPath)) {
    throw "sledgehammer-discover binary not found at $ToolPath. Build with: cargo build --release --locked -p sledgehammer-discover"
}
if (-not (Test-Path -LiteralPath $exe)) {
    throw "Game executable not found: $exe"
}
if (-not (Test-Path -LiteralPath $key)) {
    throw "Shipped answer key not found: $key"
}

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$projDir = Join-Path $OutDir "project"
$dbPath = Join-Path $OutDir "address-db.json"
$packOut = Join-Path $OutDir "pack-run.json"
$anchorsOut = Join-Path $OutDir "api-anchors.json"

# 1. Verify REDengine 4 pack & directions contracts (data-only).
& $ToolPath pack check $PackPath | Out-Null
if ($LASTEXITCODE -ne 0) { throw "pack check failed for $PackPath" }
$dirCheck = (Invoke-JsonCommand $ToolPath @("directions", "check", $DirectionsPath, "--pack", $PackPath, "--json")).Data

# 2. Identify installation + survey + API boundary anchors.
$identify = (Invoke-JsonCommand $ToolPath @("identify", $exe, "--pack", $PackPath, "--install", $GameRoot, "--json")).Data
$survey = (Invoke-JsonCommand $ToolPath @("survey", $exe, "--json")).Data
$apiAnchors = (Invoke-JsonCommand $ToolPath @("api-anchors", "--exe", $exe, "--hops", "4", "--out", $anchorsOut, "--json")).Data

# 3. Run unified offline pipeline with REDengine 4 engine pack + check anchor-outward queue.
if (Test-Path -LiteralPath $projDir) {
    Remove-Item -Recurse -Force -LiteralPath $projDir
}
$offlineRun = (Invoke-JsonCommand $ToolPath @(
    "run", $GameRoot,
    "--out", $projDir,
    "--exe", $exe,
    "--exe-only",
    "--engine-pack", $PackPath,
    "--json"
)).Data
$anchorQueue = (Invoke-JsonCommand $ToolPath @("anchor-queue", "--project", $projDir, "--json")).Data
$packRunRes = Invoke-JsonCommand $ToolPath @("pack", "run", "--pack", $PackPath, "--exe", $exe, "--out", $packOut, "--json") -AllowExitCodes @(0, 2)

# 4. Score address-db coverage against the local shipped answer key (counts only).
$addrDb = (Invoke-JsonCommand $ToolPath @("address-db", "--exe", $exe, "--out", $dbPath, "--json")).Data
$indexScore = (Invoke-JsonCommand "python" @("scripts\benchmark\answer_key.py", "index", $key, $exe, $dbPath, "--json")).Data

$summary = [ordered]@{
    schema             = "sledgehammer.autopilot-gate/1"
    pack               = $PackPath
    directions_ok      = $dirCheck
    identify           = $identify
    survey             = [ordered]@{
        runtime_functions           = $survey.runtime_functions
        rtti_classes                = $survey.rtti_classes
        virtual_methods             = $survey.virtual_methods
        referenced_imports          = $survey.referenced_imports
        registries                  = $survey.registries
        registry_entries            = $survey.registry_entries
        self_check_passed           = $survey.self_check_passed
    }
    api_anchors        = $apiAnchors
    offline_run        = [ordered]@{
        elapsed_ms = $offlineRun.elapsed_ms
        partial    = $offlineRun.partial
        index      = $offlineRun.index
    }
    anchor_queue       = $anchorQueue
    pack_run           = $packRunRes.Data
    pack_run_exit_code = $packRunRes.ExitCode
    address_db         = $addrDb.counts
    index_score        = $indexScore
}

# 5. Optional: Score an exported portable bundle against the zero-wrong-public-bindings gate.
if (-not [string]::IsNullOrWhiteSpace($BundleDir)) {
    $bArgs = @("scripts\benchmark\answer_key.py", "bundle", $key, $exe, $BundleDir, "--json")
    if (-not [string]::IsNullOrWhiteSpace($GoalsPath)) {
        $bArgs += @("--goals", $GoalsPath)
    }
    if ($ReviewSeconds -ge 0) {
        $bArgs += @("--review-seconds", "$ReviewSeconds")
    }
    $bundleScore = (Invoke-JsonCommand "python" $bArgs).Data
    $summary["bundle_score"] = $bundleScore
}

# 6. Optional: Two-build patch migration scoring when an older build + key are supplied.
if (-not [string]::IsNullOrWhiteSpace($OldExe) -and -not [string]::IsNullOrWhiteSpace($OldKey)) {
    $matchReport = Join-Path $OutDir "match-report.json"
    $calReport = Join-Path $OutDir "calibration.json"
    $newDb = Join-Path $OutDir "matched-db.json"
    $null = Invoke-JsonCommand $ToolPath @(
        "match-builds",
        "--old-exe", $OldExe,
        "--new-exe", $exe,
        "--out-db", $newDb,
        "--out-report", $matchReport,
        "--calibrate",
        "--out-calibration", $calReport,
        "--json"
    )
    $matchScore = (Invoke-JsonCommand "python" @(
        "scripts\benchmark\answer_key.py", "match",
        $OldKey, $OldExe, $key, $exe, $matchReport,
        "--calibration", $calReport,
        "--json"
    )).Data
    $summary["match_score"] = $matchScore
}

$summaryJson = $summary | ConvertTo-Json -Depth 8
$summaryPath = Join-Path $OutDir "gate-summary.json"
[System.IO.File]::WriteAllText($summaryPath, $summaryJson + "`n", (New-Object System.Text.UTF8Encoding($false)))
Write-Output $summaryJson
