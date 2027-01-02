# Idempotent repository bootstrap: fetch crates and warm the cargo cache.
# Safe to re-run. Does not run tests.
$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

function Invoke-Native {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [string[]]$ArgumentList = @()
    )
    & $FilePath @ArgumentList
    if ($LASTEXITCODE -ne 0) {
        throw "$FilePath $($ArgumentList -join ' ') failed with exit code $LASTEXITCODE"
    }
}

function Add-ProcessPath {
    param([Parameter(Mandatory = $true)][string]$Directory)
    if (-not (Test-Path $Directory)) { return }
    $parts = @($env:Path -split ";" | Where-Object { $_ -ne "" })
    if ($parts -notcontains $Directory) {
        $env:Path = "$Directory;$env:Path"
    }
}

$repoRoot = "C:\agent\repos\sledgehammer"
if (-not (Test-Path (Join-Path $repoRoot "Cargo.toml"))) {
    $repoRoot = (Get-Location).Path
}
Set-Location $repoRoot

Add-ProcessPath (Join-Path $env:USERPROFILE ".cargo\bin")
Add-ProcessPath (Join-Path $env:ProgramFiles "PowerShell\7")
Add-ProcessPath "C:\Program Files\Git\bin"

$vswhere = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer\vswhere.exe"
if (Test-Path $vswhere) {
    $vs = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
    if ($vs) {
        $msvcRoot = Join-Path $vs.Trim() "VC\Tools\MSVC"
        if (Test-Path $msvcRoot) {
            $latest = Get-ChildItem $msvcRoot -Directory | Sort-Object Name -Descending | Select-Object -First 1
            if ($latest) {
                Add-ProcessPath (Join-Path $latest.FullName "bin\Hostx64\x64")
            }
        }
    }
}

if (-not (Get-Command cargo.exe -ErrorAction SilentlyContinue)) {
    throw "cargo.exe is not on PATH; run .cursor/base-install.ps1 first"
}
if (-not (Get-Command cl.exe -ErrorAction SilentlyContinue)) {
    throw "cl.exe is not on PATH; MSVC C++ tools are required"
}

# Match CI: smaller debuginfo keeps Windows link times and caches down.
$env:CARGO_PROFILE_DEV_DEBUG = "line-tables-only"

Write-Host "Fetching workspace crates"
Invoke-Native -FilePath "cargo.exe" -ArgumentList @("fetch", "--locked")

Write-Host "Fetching desktop workspace crates"
Invoke-Native -FilePath "cargo.exe" -ArgumentList @(
    "fetch", "--locked",
    "--manifest-path", "crates/sledgehammer-desktop/Cargo.toml"
)

Write-Host "Warming workspace build and test artifacts"
Invoke-Native -FilePath "cargo.exe" -ArgumentList @(
    "build", "--workspace", "--locked", "--tests"
)

Write-Host "Warming desktop workspace build and test artifacts"
Invoke-Native -FilePath "cargo.exe" -ArgumentList @(
    "build", "--locked",
    "--manifest-path", "crates/sledgehammer-desktop/Cargo.toml",
    "--target-dir", "target",
    "--tests"
)

Write-Host "Sledgehammer install finished"
