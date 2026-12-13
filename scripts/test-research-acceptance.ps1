# Run from a trusted checkout with a trusted sibling framework and a warm Cargo cache.
param([string]$FableExt = (Join-Path $PSScriptRoot '../../fable-ext'))

$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$FableExt = (Resolve-Path -LiteralPath $FableExt).Path
$run = Join-Path $root ('.sledgehammer-local/acceptance-' + [guid]::NewGuid())
Push-Location -LiteralPath $root
try {
    # The real framework crates are the first gate. No game is required.
    & "$PSScriptRoot/test-framework-consumer.ps1" -FableExt $FableExt
    if ($LASTEXITCODE) { throw 'Framework acceptance failed' }
    cargo build --offline --locked --release -p sledgehammer-discover
    if ($LASTEXITCODE) { throw 'Discovery build failed' }
    $tool = (Resolve-Path -LiteralPath 'target/release/sledgehammer-discover.exe').Path
    $driver = Join-Path $PSScriptRoot 'benchmark/behavior.py'
    python $driver prepare $run
    if ($LASTEXITCODE) { throw 'Benchmark compilation or trial collection failed' }
    $results = python $driver pipeline $run --tool $tool
    if ($LASTEXITCODE) { throw 'Benchmark scoring failed' }
    $results | Set-Content -LiteralPath "$run/summary.json" -Encoding utf8
    $summary = $results | ConvertFrom-Json
    $verdicts = @($summary.comparisons.PSObject.Properties.Value)
    if ($summary.result.total -ne 8 -or $summary.result.correct -ne 8 -or
        $verdicts.Count -ne 8 -or @($verdicts | Where-Object { $_ -ne 'supported' }).Count) {
        throw "Unexpected controlled result. Inspect $run/summary.json"
    }
    # Publish an illustrative result and assert the actual report contents.
    $install = Join-Path $run 'private/v1'
    $project = Join-Path $run 'report'
    $output = & $tool run $install --exe "$install/ledger.exe" --out $project --recordings $install --differential "$install/deposit.json" --comparison "$run/v1.deposit.compare.json" --json
    if ($LASTEXITCODE) { throw 'Report did not complete' }
    $report = ($output | ConvertFrom-Json).report
    $manifest = Get-Content -LiteralPath $report.manifest -Raw | ConvertFrom-Json
    $q = $manifest.investigation
    if (!$q.comparison.experiment.commitment -or $q.comparison.verdict -ne 'supported' -or
        $q.discovery.verdict -ne 'ranked' -or $q.discovery.candidates[0].rva -ne $q.comparison.candidate_rva) {
        throw 'The published comparison does not reproduce the frozen prediction'
    }
    Write-Output 'Framework acceptance passed. All eight controlled comparisons supported.'
    Write-Output $report.entry
} finally {
    Pop-Location
}
