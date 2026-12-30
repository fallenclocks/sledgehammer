# Build the optional read-only Windows play monitor with Blood and the Windows SDK.
[CmdletBinding()]
param(
    [string]$Blood = "blood.exe",
    [switch]$Check
)
$ErrorActionPreference = "Stop"
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "../..")).Path
$output = Join-Path $root "target/release"
$build = Join-Path $root "target/monitor-build"
$portable = Join-Path $root "target/blood-0.0.23/bin/blood.exe"
$llvm = Join-Path $root "target/llvm-22.1.8/bin"
if ($Blood -eq "blood.exe" -and (Test-Path -LiteralPath $portable)) {
    $Blood = $portable
}
$Blood = (Get-Command -Name $Blood -CommandType Application -ErrorAction Stop).Source
$savedPath = $env:PATH
$savedCompiler = $env:BLOOD_CC
New-Item -ItemType Directory -Path $output, $build -Force | Out-Null
Push-Location -LiteralPath (Join-Path $PSScriptRoot "monitor")
try {
    if (-not $env:BLOOD_CC -and (Test-Path -LiteralPath (Join-Path $llvm "clang.exe"))) {
        $env:PATH = "$llvm;$env:PATH"
        $env:BLOOD_CC = Join-Path $llvm "clang.exe"
    }
    if ($Check) {
        & $Blood test --engine native
        if ($LASTEXITCODE -ne 0) { throw "Monitor tests failed" }
        & $Blood check
        if ($LASTEXITCODE -ne 0) { throw "Monitor check failed" }
        & $Blood lint
        if ($LASTEXITCODE -ne 0) { throw "Monitor lint failed" }
    }
    # Build a fresh executable before stamping it, so the previous known-good
    # monitor remains available if the SDK cannot render the logo.
    $compiler = if ($env:BLOOD_CC) { $env:BLOOD_CC } else { "clang.exe" }
    $embed = Join-Path $build "monitor-icon.exe"
    $object = Join-Path $build "monitor-icon.obj"
    & $compiler --driver-mode=cl /nologo /W4 /std:c++17 /EHsc /O1 /utf-8 "/Fo$object" "/Fe$embed" `
        (Join-Path $PSScriptRoot "monitor-icon.cpp") /link d3d11.lib d2d1.lib windowscodecs.lib ole32.lib shlwapi.lib user32.lib
    if ($LASTEXITCODE -ne 0) { throw "Monitor icon helper build failed" }
    $staged = Join-Path $build "sledgehammer-watch.exe"
    & $Blood build monitor.main --release -o $staged
    if ($LASTEXITCODE -ne 0) { throw "Monitor build failed" }
    & $embed (Join-Path $root "docs/art/logo.svg") $staged
    if ($LASTEXITCODE -ne 0) { throw "Monitor icon embedding failed" }
    Move-Item -LiteralPath $staged -Destination (Join-Path $output "sledgehammer-watch.exe") -Force
    Write-Host "Built $output\sledgehammer-watch.exe with the README logo."
} finally {
    Pop-Location
    $env:BLOOD_CC = $savedCompiler
    $env:PATH = $savedPath
}
