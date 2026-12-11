# Loads one proxy DLL by full path in this process, calls an export that must reach the
# real system DLL, and checks that the bootstrap ran. Called by check-proxy-exports.ps1.
param(
    [Parameter(Mandatory)][ValidateSet("version", "winhttp", "dinput8")][string]$Variant,
    [Parameter(Mandatory)][string]$Dll
)
$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$path = (Resolve-Path $Dll).Path.Replace('\', '\\')
$source = @"
using System;
using System.Runtime.InteropServices;
public static class ProxySmoke {
    [DllImport("$path", EntryPoint = "GetFileVersionInfoSizeW", CharSet = CharSet.Unicode)]
    public static extern uint VersionSize(string file, out uint handle);
    [DllImport("$path", EntryPoint = "WinHttpCheckPlatform")]
    public static extern int WinHttpCheckPlatform();
    [DllImport("$path", EntryPoint = "DirectInput8Create")]
    public static extern int DirectInput8Create(IntPtr hinst, uint version, ref Guid riid, out IntPtr di, IntPtr outer);
    [DllImport("kernel32.dll")]
    public static extern IntPtr GetModuleHandleW(IntPtr name);
}
"@
Add-Type -TypeDefinition $source

switch ($Variant) {
    "version" {
        $h = [uint32]0
        $size = [ProxySmoke]::VersionSize("$env:SystemRoot\System32\kernel32.dll", [ref]$h)
        if ($size -eq 0) { throw "GetFileVersionInfoSizeW through the proxy returned 0" }
        Write-Host "GetFileVersionInfoSizeW(kernel32.dll) = $size"
    }
    "winhttp" {
        $ok = [ProxySmoke]::WinHttpCheckPlatform()
        if ($ok -eq 0) { throw "WinHttpCheckPlatform through the proxy returned FALSE" }
        Write-Host "WinHttpCheckPlatform = $ok"
    }
    "dinput8" {
        $iid = [Guid]"BF798031-483A-4DA2-AA99-5D64ED369700" # IID_IDirectInput8W
        $di = [IntPtr]::Zero
        $hinst = [ProxySmoke]::GetModuleHandleW([IntPtr]::Zero)
        $hr = [ProxySmoke]::DirectInput8Create($hinst, 0x0800, [ref]$iid, [ref]$di, [IntPtr]::Zero)
        if ($hr -ne 0 -or $di -eq [IntPtr]::Zero) { throw ("DirectInput8Create through the proxy failed: 0x{0:X8}" -f $hr) }
        Write-Host "DirectInput8Create = S_OK"
    }
}

$boot = [Environment]::GetEnvironmentVariable("SLEDGEHAMMER_PROXY_BOOT")
if ([string]::IsNullOrEmpty($boot)) { throw "the proxy never ran its bootstrap (SLEDGEHAMMER_PROXY_BOOT unset)" }
Write-Host "bootstrap ran via: $boot"
