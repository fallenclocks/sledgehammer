# Long-lived Windows toolchain for Sledgehammer cloud agents.
# Pins: VS Build Tools 2022 17.14.47, rustup 1.29.4, Rust 1.100.0, PowerShell 7.7.1 zip.
# Idempotent: skips a component that is already present at the pinned version.
$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$RustupVersion = "1.29.4"
$RustupUrl = "https://static.rust-lang.org/rustup/archive/$RustupVersion/x86_64-pc-windows-msvc/rustup-init.exe"
$RustChannel = "1.100.0"
$VsBuildToolsId = "Microsoft.VisualStudio.2022.BuildTools"
$VsBuildToolsVersion = "17.14.47"
$PwshVersion = "7.7.1"
$PwshZipUrl = "https://github.com/PowerShell/PowerShell/releases/download/v7.7.1/PowerShell-7.7.1-win-x64.zip"
$PwshZipSha256 = "8F4C3878C8DA9A5A599C23294FD585AB3C4269A4EC140CF18B7904CDCA132A48"
$PwshDir = Join-Path $env:ProgramFiles "PowerShell\7"

function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($id)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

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

function Add-MachineAndProcessPath {
    param([Parameter(Mandatory = $true)][string]$Directory)
    if (-not (Test-Path $Directory)) { return }
    $machine = [Environment]::GetEnvironmentVariable("Path", "Machine")
    if ([string]::IsNullOrEmpty($machine)) { $machine = "" }
    $parts = @($machine -split ";" | Where-Object { $_ -ne "" })
    if ($parts -notcontains $Directory) {
        $newMachine = (($parts + $Directory) -join ";")
        [Environment]::SetEnvironmentVariable("Path", $newMachine, "Machine")
    }
    $processParts = @($env:Path -split ";" | Where-Object { $_ -ne "" })
    if ($processParts -notcontains $Directory) {
        $env:Path = "$Directory;$env:Path"
    }
}

function Get-VsWhere {
    $candidate = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer\vswhere.exe"
    if (Test-Path $candidate) { return $candidate }
    return $null
}

function Get-VcInstallPath {
    $vswhere = Get-VsWhere
    if (-not $vswhere) { return $null }
    $path = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
    if ($LASTEXITCODE -ne 0) { return $null }
    if ([string]::IsNullOrWhiteSpace($path)) { return $null }
    return $path.Trim()
}

function Get-MsvcBinDir {
    $install = Get-VcInstallPath
    if (-not $install) { return $null }
    $msvcRoot = Join-Path $install "VC\Tools\MSVC"
    if (-not (Test-Path $msvcRoot)) { return $null }
    $latest = Get-ChildItem $msvcRoot -Directory | Sort-Object Name -Descending | Select-Object -First 1
    if (-not $latest) { return $null }
    $bin = Join-Path $latest.FullName "bin\Hostx64\x64"
    if (Test-Path (Join-Path $bin "cl.exe")) { return $bin }
    return $null
}

function Install-VsBuildTools {
    if (Get-MsvcBinDir) {
        Write-Host "MSVC already installed at $(Get-VcInstallPath)"
        return
    }
    Write-Host "Installing Visual Studio Build Tools $VsBuildToolsVersion"
    $override = "--wait --quiet --norestart --nocache --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"
    Invoke-Native -FilePath "winget.exe" -ArgumentList @(
        "install",
        "--id", $VsBuildToolsId,
        "--version", $VsBuildToolsVersion,
        "--exact",
        "--accept-package-agreements",
        "--accept-source-agreements",
        "--disable-interactivity",
        "--override", $override
    )
    $bin = Get-MsvcBinDir
    if (-not $bin) {
        throw "Visual Studio Build Tools installed, but cl.exe was not found"
    }
}

function Install-Rustup {
    $cargoBin = Join-Path $env:USERPROFILE ".cargo\bin"
    $rustup = Join-Path $cargoBin "rustup.exe"
    if (-not (Test-Path $rustup)) {
        Write-Host "Installing rustup $RustupVersion"
        $installer = Join-Path $env:TEMP "rustup-init-$RustupVersion.exe"
        Invoke-WebRequest -Uri $RustupUrl -OutFile $installer -UseBasicParsing
        Invoke-Native -FilePath $installer -ArgumentList @(
            "-y",
            "--default-toolchain", "none",
            "--profile", "minimal"
        )
        Remove-Item $installer -Force -ErrorAction SilentlyContinue
    } else {
        Write-Host "rustup already present"
    }
    Add-MachineAndProcessPath $cargoBin
    if (-not (Test-Path $rustup)) {
        throw "rustup.exe missing after install"
    }
    Write-Host "Installing Rust $RustChannel with rustfmt and clippy"
    Invoke-Native -FilePath $rustup -ArgumentList @(
        "toolchain", "install", $RustChannel,
        "--profile", "minimal",
        "--component", "rustfmt",
        "--component", "clippy"
    )
    Invoke-Native -FilePath $rustup -ArgumentList @("default", $RustChannel)
    $rustc = Join-Path $cargoBin "rustc.exe"
    Invoke-Native -FilePath $rustc -ArgumentList @("--version")
}

function Test-WorkingPwsh {
    $exe = Join-Path $PwshDir "pwsh.exe"
    if (-not (Test-Path $exe)) { return $false }
    & $exe -NoProfile -Command "exit 0"
    return ($LASTEXITCODE -eq 0)
}

function Install-Pwsh {
    if (Test-WorkingPwsh) {
        Write-Host "pwsh already present: $(Join-Path $PwshDir 'pwsh.exe')"
        Add-MachineAndProcessPath $PwshDir
        return
    }
    Write-Host "Installing PowerShell $PwshVersion from the pinned zip"
    $zip = Join-Path $env:TEMP "PowerShell-$PwshVersion-win-x64.zip"
    Invoke-WebRequest -Uri $PwshZipUrl -OutFile $zip -UseBasicParsing
    $hash = (Get-FileHash -Path $zip -Algorithm SHA256).Hash
    if ($hash -ne $PwshZipSha256) {
        throw "PowerShell zip SHA256 mismatch: got $hash"
    }
    if (Test-Path $PwshDir) {
        Remove-Item $PwshDir -Recurse -Force
    }
    New-Item -ItemType Directory -Force -Path $PwshDir | Out-Null
    Expand-Archive -Path $zip -DestinationPath $PwshDir -Force
    Remove-Item $zip -Force -ErrorAction SilentlyContinue
    Add-MachineAndProcessPath $PwshDir
    if (-not (Test-WorkingPwsh)) {
        throw "pwsh.exe missing or unusable after install"
    }
}

function Add-ToolPaths {
    $cargoBin = Join-Path $env:USERPROFILE ".cargo\bin"
    Add-MachineAndProcessPath $cargoBin
    $msvcBin = Get-MsvcBinDir
    if ($msvcBin) { Add-MachineAndProcessPath $msvcBin }
    Add-MachineAndProcessPath $PwshDir
    $gitBin = "C:\Program Files\Git\bin"
    Add-MachineAndProcessPath $gitBin
}

if (-not (Test-IsAdmin)) {
    $log = Join-Path $env:TEMP "sledgehammer-base-install.log"
    $status = Join-Path $env:TEMP "sledgehammer-base-install.exit"
    Remove-Item $log, "$log.err", $status -Force -ErrorAction SilentlyContinue
    $wrapper = Join-Path $env:TEMP "sledgehammer-base-install-elevated.ps1"
    @"
`$ErrorActionPreference = 'Stop'
try {
    & '$PSCommandPath'
    Set-Content -Path '$status' -Value '0' -Encoding ASCII
    exit 0
} catch {
    `$_ | Out-String | Set-Content -Path '$log.err'
    Set-Content -Path '$status' -Value '1' -Encoding ASCII
    exit 1
}
"@ | Set-Content -Path $wrapper -Encoding ASCII
    $proc = Start-Process -FilePath "powershell.exe" -Verb RunAs -Wait -PassThru -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$wrapper`""
    if (Test-Path $log) { Get-Content $log | Write-Host }
    if (Test-Path "$log.err") { Get-Content "$log.err" | Write-Host }
    $code = $proc.ExitCode
    if (Test-Path $status) {
        $code = [int]((Get-Content $status -Raw).Trim())
    }
    if ($code -ne 0) {
        throw "elevated base-install failed with exit code $code"
    }
    Add-ToolPaths
    exit 0
}

$log = Join-Path $env:TEMP "sledgehammer-base-install.log"
Start-Transcript -Path $log -Force | Out-Null
try {
    Write-Host "Sledgehammer base install starting"
    Install-VsBuildTools
    Install-Rustup
    Install-Pwsh
    Add-ToolPaths
    Write-Host "Sledgehammer base install finished"
} finally {
    Stop-Transcript | Out-Null
}
