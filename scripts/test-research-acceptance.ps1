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
    $cross = $summary.cross_build
    $queuePath = Join-Path $run 'review-queue.json'
    $queue = Get-Content -LiteralPath $queuePath -Raw | ConvertFrom-Json
    $disputed = @($queue.rows | Where-Object { $_.reason -in 'ambiguous', 'unmatched' })
    if ($queue.schema -ne 'sledgehammer.behavior-review/1' -or $queue.rows.Count -ne 4 -or
        (Get-FileHash -LiteralPath $queuePath -Algorithm SHA256).Hash -ne $cross.queue_sha256 -or
        $disputed.Count -ne $cross.before.held -or
        @($disputed | Where-Object { $_.disposition -ne 'held' -or $null -ne $_.migrated -or
            $_.old.id -eq $_.proposed.id -or !$_.needed_review }).Count) {
        throw "Invalid review queue or automatic promotion. Inspect $queuePath"
    }
    if ($cross.after.correct -ne 4 -or $cross.bindings.wrong -ne 0 -or
        $cross.bindings.unscored -ne 0 -or $cross.bindings.held -lt $cross.before.held) {
        throw "Unexpected migration. Inspect $run/review-queue.json"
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
