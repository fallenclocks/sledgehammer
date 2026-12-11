# Builds sledgehammer-proxy-dll for each proxy variant and checks the DLL:
#  1. `dumpbin /exports` lists exactly the names in the variant's .def (none missing,
#     none extra), so the proxy is a drop-in for the system DLL.
#  2. Loaded in a fresh process, one export forwards to the real system DLL and the
#     bootstrap runs (it records its trigger in SLEDGEHAMMER_PROXY_BOOT). No core DLL is
#     installed, so this also checks that a missing core is harmless.
# Needs an MSVC developer prompt (dumpbin on PATH). Run from the repository root:
#   pwsh -File scripts/check-proxy-exports.ps1
$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$variants = @("version", "winhttp", "dinput8")
$stage = Join-Path ([IO.Path]::GetTempPath()) "sh-proxy-check"
$failed = $false

function Get-DefExports([string]$defPath) {
    $names = @()
    $inExports = $false
    foreach ($raw in Get-Content $defPath) {
        $line = ($raw -split ";", 2)[0].Trim()
        if ($line -eq "") { continue }
        $head = ($line -split "\s+", 2)[0].ToUpperInvariant()
        if ($head -eq "EXPORTS") { $inExports = $true; continue }
        if ($head -in @("LIBRARY", "NAME", "DESCRIPTION", "SECTIONS")) { $inExports = $false; continue }
        if ($inExports) { $names += (($line -split "\s+", 2)[0] -split "=", 2)[0] }
    }
    return $names
}

function Get-DumpbinExports([string]$dllPath) {
    $out = & dumpbin /nologo /exports $dllPath
    if ($LASTEXITCODE -ne 0) { throw "dumpbin /exports failed for $dllPath" }
    $names = @()
    foreach ($line in $out) {
        # "    ordinal hint RVA      name[ = target]"
        if ($line -match '^\s+\d+\s+[0-9A-Fa-f]+\s+[0-9A-Fa-f]{8}\s+(\S+)') { $names += $Matches[1] }
    }
    return $names
}

foreach ($v in $variants) {
    Write-Host "== $v.dll"
    cargo build --locked -p sledgehammer-proxy-dll --no-default-features --features "proxy-$v"
    if ($LASTEXITCODE -ne 0) { throw "cargo build failed for proxy-$v" }

    $dir = Join-Path $stage $v
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    $dll = Join-Path $dir "$v.dll"
    Copy-Item target/debug/sledgehammer_proxy_dll.dll $dll -Force

    $expected = Get-DefExports "crates/sledgehammer-proxy/defs/$v.def"
    $actual = Get-DumpbinExports $dll
    $missing = @($expected | Where-Object { $_ -notin $actual })
    $extra = @($actual | Where-Object { $_ -notin $expected })
    if ($missing.Count -gt 0) { Write-Host "::error::$v.dll is missing exports: $($missing -join ', ')"; $failed = $true }
    if ($extra.Count -gt 0) { Write-Host "::error::$v.dll has unexpected exports: $($extra -join ', ')"; $failed = $true }
    if ($missing.Count -eq 0 -and $extra.Count -eq 0) { Write-Host "exports ok ($($actual.Count))" }

    # Fresh process per variant so each proxy's DllMain and bootstrap run once.
    & pwsh -NoProfile -NonInteractive -File scripts/proxy-smoke.ps1 -Variant $v -Dll $dll
    if ($LASTEXITCODE -ne 0) { Write-Host "::error::$v.dll forwarding smoke test failed"; $failed = $true }
}

if ($failed) { exit 1 }
Write-Host "proxy export check: ok"
