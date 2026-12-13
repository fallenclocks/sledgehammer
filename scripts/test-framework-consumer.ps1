# Requires a trusted Fable-EXT checkout and a warm Cargo cache (including its pinned git source).
# All generated manifests, build outputs and synthetic mod files stay in the ignored workspace.
param([string]$FableExt = (Join-Path $PSScriptRoot '../../fable-ext'))

$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$consumer = Join-Path $root '.sledgehammer-local/consumer'
$crates = (Resolve-Path -LiteralPath (Join-Path $FableExt 'crates')).Path.Replace('\', '/')
$fixtures = Join-Path $PSScriptRoot 'fixtures/framework-consumer'
New-Item -ItemType Directory -Path $consumer -Force | Out-Null

# Use a standalone workspace so Cargo never updates either checkout's lockfile.
$manifest = (Get-Content -LiteralPath "$fixtures/Cargo.toml.in" -Raw).Replace('@crates@', $crates)
Set-Content -LiteralPath "$consumer/Cargo.toml" -Value $manifest -Encoding utf8
Push-Location -LiteralPath $consumer
try {
    # Cargo can silently leave a patch unused after a version or source change.
    $packages = cargo tree --offline --prefix none --format '{p}'
    if ($LASTEXITCODE) { throw 'Could not resolve the offline Fable-EXT dependency graph.' }
    foreach ($name in 'scan', 'discover', 'rt') {
        $crate = "sledgehammer-$name"
        $expected = Join-Path $root "crates/$crate"
        $matchesLocal = $packages | Where-Object {
            $_.StartsWith("$crate ") -and $_.Contains("($expected)")
        }
        if (!$matchesLocal) { throw "Missing local $crate dependency at $expected" }
    }
    if ($packages -match '^sledgehammer-.*\(https?://') {
        throw 'Fable-EXT is still using a remote Sledgehammer dependency.'
    }
    cargo test --offline --locked --target-dir "$consumer/target" --lib
    if ($LASTEXITCODE) { throw 'Fable-EXT consumer acceptance failed.' }
} finally {
    Pop-Location
}
