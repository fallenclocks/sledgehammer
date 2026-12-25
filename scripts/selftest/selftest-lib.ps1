# Ported from fable-ext: scripts/selftest/selftest.ps1 @ 430dff0
# Helper functions of the Sledgehammer self-test (selftest.ps1 dot-sources this file).
# Steam discovery, the other-mods check, the settings checks, the firewall gate and the
# launch-and-watch loop come from fable-ext's self-test; the install layout, the plan,
# the scenarios and the evaluation are Sledgehammer's own.
# Windows PowerShell 5.1 compatible.

Set-StrictMode -Version 2.0

# ------------------------------------------------------------------------------------
# Output and small helpers
# ------------------------------------------------------------------------------------
function Write-Step([string]$msg) { Write-Host ''; Write-Host "==> $msg" -ForegroundColor Cyan }
function Write-Ok([string]$msg) { Write-Host "    OK  $msg" -ForegroundColor Green }
function Write-Warn2([string]$msg) { Write-Host "    !!  $msg" -ForegroundColor Yellow }
function Write-Bad([string]$msg) { Write-Host "    XX  $msg" -ForegroundColor Red }

function Stop-WithMessage([string]$msg) {
    Write-Host ''
    Write-Host $msg -ForegroundColor Red
    Write-Host ''
    throw 'Self-test stopped before launching the game (see the message above).'
}

function Read-SharedText([string]$path) {
    # The game holds the results file open; read it without locking it.
    if (-not (Test-Path -LiteralPath $path)) { return '' }
    $fs = [System.IO.File]::Open($path, 'Open', 'Read', 'ReadWrite')
    try {
        $sr = New-Object System.IO.StreamReader($fs, [System.Text.Encoding]::UTF8)
        return $sr.ReadToEnd()
    } finally { $fs.Dispose() }
}

function ConvertFrom-JsonLines([string]$text) {
    $out = New-Object System.Collections.ArrayList
    foreach ($line in ($text -split "`n")) {
        $t = $line.Trim()
        if ($t.Length -eq 0) { continue }
        try { [void]$out.Add(($t | ConvertFrom-Json)) } catch { }
    }
    return $out
}

function Read-JsonLines([string]$path) {
    return , (ConvertFrom-JsonLines (Read-SharedText $path))
}

function Select-Launch($lines, [string]$nonce) {
    # The lines of one launch. Pass Read-JsonLines' result as an argument: piping it
    # straight into Where-Object would hand over the whole list as one object.
    return , @($lines | Where-Object { (Get-Prop $_ 'nonce') -eq $nonce })
}

function Write-Utf8([string]$path, [string]$text) {
    $enc = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($path, $text, $enc)
}

function Get-Prop($obj, [string]$name, $default = $null) {
    if ($null -eq $obj) { return $default }
    if ($obj -is [hashtable]) {
        if ($obj.ContainsKey($name) -and $null -ne $obj[$name]) { return $obj[$name] }
        return $default
    }
    $p = $obj.PSObject.Properties[$name]
    if ($null -eq $p -or $null -eq $p.Value) { return $default }
    return $p.Value
}

# ------------------------------------------------------------------------------------
# Game profiles (games\<name>.psd1)
# ------------------------------------------------------------------------------------
$AllScenarios = @('full', 'late-boot', 'crash', 'gate-refusal', 'primitives')

function Test-Todo($value) {
    # Profile values starting with TODO are unknown and are never used as they are.
    return ($value -is [string]) -and ($value -like 'TODO*')
}

function Import-GameProfile([string]$gamesDir, [string]$name) {
    # A profile shipped with the harness, by name (games\<name>.psd1).
    $file = Join-Path $gamesDir "$name.psd1"
    if (-not (Test-Path -LiteralPath $file)) {
        $known = @(Get-ChildItem -LiteralPath $gamesDir -Filter '*.psd1' -ErrorAction SilentlyContinue | ForEach-Object { $_.BaseName })
        Stop-WithMessage ("There is no game profile '$name'. Known profiles: $($known -join ', ').`n" +
            'A framework that keeps its own profile passes it with -GameProfile <path of the .psd1>.')
    }
    return Import-GameProfileFile $file
}

function Import-GameProfileFile([string]$file) {
    # A profile by path. Frameworks keep each game's profile next to their engine pack
    # and pass it here, so a new game never needs a file in Sledgehammer. A profile
    # written for a framework's own harness may carry keys this harness does not read;
    # they are ignored. Keys under Sledgehammer = @{ ... } override the top-level ones
    # for this harness only (for example LiveFrames, when the framework's own harness
    # counts frames differently).
    if (-not $file -or -not (Test-Path -LiteralPath $file -PathType Leaf)) {
        Stop-WithMessage "Game profile not found: $file"
    }
    if ([System.IO.Path]::GetExtension($file) -ne '.psd1') {
        Stop-WithMessage "Game profile $file is not a .psd1 file."
    }
    $file = (Resolve-Path -LiteralPath $file).Path
    $name = [System.IO.Path]::GetFileNameWithoutExtension($file).ToLowerInvariant()
    if ($name -notmatch '^[a-z0-9-]+$') {
        Stop-WithMessage "Game profile file names use a-z, 0-9 and '-' only (the name goes into run folder names): $file"
    }
    $p = Import-PowerShellDataFile -LiteralPath $file
    if ($p.ContainsKey('Sledgehammer')) {
        $over = $p.Sledgehammer
        if ($over -isnot [hashtable]) { Stop-WithMessage "Game profile $file has a Sledgehammer entry that is not a table (@{ ... })." }
        foreach ($k in @($over.Keys)) { $p[$k] = $over[$k] }
        $p.Remove('Sledgehammer')
    }
    foreach ($k in @('Name', 'ExeRel', 'LaunchVia', 'Timeouts')) {
        if (-not $p.ContainsKey($k)) { Stop-WithMessage "Game profile $file is missing $k." }
    }
    $defaults = @{
        SteamAppId = ''; ExeCandidates = @(); Args = @(); OtherModFiles = @(); OtherModFilesNextToExe = @()
        OtherModDirsNonEmpty = @(); IgnoreInModDirs = @(); OtherModHint = 'other mod tools'
        VersionDllOwnerHint = 'another mod loader'; CrashReporterHint = ''; SettingsChecks = @()
        RefuseScenarios = @{}; RequireFirewallBlock = $false; FirewallBlockAlso = @()
        ExpectGameFileOpens = $true; ClosesItself = $false; Stage1FallbackSeconds = 300
        LiveFrames = 1200; FaultAfterFrames = 120; HeartbeatFrames = 60; Todo = @()
        # Between launches: other processes of the game to wait for (besides the EXE),
        # how long WM_CLOSE gets, how long to wait for everything to exit, and a pause
        # after that so Steam and the game's launcher notice the game has gone.
        HelperProcesses = @(); CloseSeconds = 30; ExitWaitSeconds = 180; SettleSeconds = 10
        # Record scenario: folders whose files are the game's saves ({GameDir},
        # {Documents}, {LocalAppData}, {SavedGames} and environment variables expand).
        # A file written there is a save, a file read there a load: free labels for the
        # discovery tools (sledgehammer-discover lifecycle). Empty: no labels.
        SaveDirs = @(); SaveDirsResolved = @()
        # 'recommended': warn when Steam is not offline. 'online': the game needs Steam
        # online (RDR2: the Rockstar Games Launcher must validate the copy).
        SteamMode = 'recommended'
        # Engine pack (file name, found next to the profile, in the bundle's packs folder
        # or the repository's) and this game's title in it. See Use-PackHazards.
        EnginePack = ''; PackTitle = ''
    }
    foreach ($k in $defaults.Keys) { if (-not $p.ContainsKey($k)) { $p[$k] = $defaults[$k] } }
    foreach ($k in @('StartSeconds', 'NoBootSeconds', 'NoFramesSeconds', 'HangSeconds', 'TotalMinutes', 'CrashWaitSeconds')) {
        if (-not $p.Timeouts.ContainsKey($k)) { Stop-WithMessage "Game profile $file is missing Timeouts.$k." }
    }
    if ($p.SteamMode -notin @('recommended', 'online')) { Stop-WithMessage "Game profile $file has SteamMode '$($p.SteamMode)' (recommended or online)." }
    if ($p.LaunchVia -notin @('steam', 'exe')) { Stop-WithMessage "Game profile $file has LaunchVia '$($p.LaunchVia)' (steam or exe)." }
    if ([int]$p.FaultAfterFrames -ge [int]$p.LiveFrames) {
        Stop-WithMessage "Game profile $file faults after $($p.FaultAfterFrames) frames, which is not before LiveFrames ($($p.LiveFrames))."
    }
    $p.Key = $name
    $p.File = $file
    $p.ProcessName = ''
    $p.ExeRelUsed = ''
    $p.PackFile = ''
    $p.RefuseDiscoveryProbes = $false
    return $p
}

function Set-ProfileExe($prof, [string]$rel) {
    $prof.ExeRelUsed = $rel
    $prof.ProcessName = [System.IO.Path]::GetFileNameWithoutExtension($rel)
}

function Resolve-GameExe($prof, [string]$gameDir, [string]$rel) {
    # Returns the EXE path inside $gameDir, or stops. $rel is -ExeRel or the profile value.
    if ($rel -and -not (Test-Todo $rel)) {
        if (Test-Path -LiteralPath (Join-Path $gameDir $rel)) { return $rel }
        Stop-WithMessage ("Game EXE not found: $(Join-Path $gameDir $rel)`n" +
            "Check -GameDir, or fix ExeRel in $($prof.File).")
    }
    foreach ($c in @($prof.ExeCandidates)) {
        if ($c -and (Test-Path -LiteralPath (Join-Path $gameDir $c))) { return $c }
    }
    Stop-WithMessage ("The $($prof.Name) profile does not name the game EXE yet (ExeRel is TODO) and none of its candidates exist.`n" +
        "Run again with -ExeRel `"<path of the EXE inside the install folder>`", and write it into ExeRel in $($prof.File).")
}

# ------------------------------------------------------------------------------------
# Engine-pack hazards (sledgehammer.engine-pack/1)
# ------------------------------------------------------------------------------------
# A profile names its engine pack (EnginePack, a file name or a path) and its title in
# that pack (PackTitle). The pack's hazards bind before anything is installed:
#   warn                     print the reason and carry on
#   require_firewall_block   run only behind an outbound firewall rule
#   refuse_discovery_probes  no discovery probe in the running game: the record
#                            scenario (recorder, live link, harvest) is refused
#   refuse_all               do nothing with this title
# A title the pack does not list gets refuse_discovery_probes, so a new game is safe by
# default. The same rules are in sledgehammer-discover (engine_pack::pack::effects_for).
$script:PackEffects = @('warn', 'require_firewall_block', 'refuse_discovery_probes', 'refuse_all')
# Scenarios that run a discovery probe in the game.
$script:DiscoveryScenarios = @('record')

function Find-EnginePack($prof, [string[]]$packDirs) {
    $name = [string]$prof.EnginePack
    if ([System.IO.Path]::IsPathRooted($name)) {
        if (Test-Path -LiteralPath $name) { return $name }
    } else {
        # Next to the profile, then an engine-packs folder in the profile's folder or
        # any folder above it (how a framework keeps its packs: engine-packs/ at the
        # repository root, or beside games/ in its bundle), then the given folders.
        $dirs = @()
        if ($prof.File) {
            $up = Split-Path -Parent $prof.File
            $dirs += $up
            while ($up) {
                $dirs += Join-Path $up 'engine-packs'
                $parent = Split-Path -Parent $up
                if ($parent -eq $up) { break }
                $up = $parent
            }
        }
        $dirs += @($packDirs)
        foreach ($d in $dirs) {
            if (-not $d) { continue }
            $f = Join-Path $d $name
            if (Test-Path -LiteralPath $f) { return (Resolve-Path -LiteralPath $f).Path }
        }
    }
    Stop-WithMessage "The $($prof.Name) profile names engine pack '$name', which was not found (looked next to the profile, in engine-packs folders above it, and in: $(@($packDirs) -join ', '))."
}

function Get-PackHazards($pack, [string]$title) {
    # Every hazard that binds on $title: @{ Id; Effect; Reason }. Fails closed on a pack
    # it cannot read.
    if ($pack.schema -ne 'sledgehammer.engine-pack/1') { Stop-WithMessage "Engine pack '$($pack.id)' has schema '$($pack.schema)', expected sledgehammer.engine-pack/1." }
    $out = @()
    foreach ($h in @($pack.hazards)) {
        if ($null -eq $h) { continue }
        if ($script:PackEffects -notcontains [string]$h.effect) { Stop-WithMessage "Engine pack '$($pack.id)' hazard '$($h.id)' has an unknown effect '$($h.effect)'." }
        if (@($h.titles) -contains '*' -or @($h.titles) -contains $title) {
            $out += @{ Id = [string]$h.id; Effect = [string]$h.effect; Reason = [string]$h.reason }
        }
    }
    if (-not (@($pack.titles) | Where-Object { $_.id -eq $title })) {
        $out += @{ Id = 'unlisted-title'; Effect = 'refuse_discovery_probes'; Reason = "The $($pack.id) pack does not list the title '$title'. Discovery probes stay off until someone adds it." }
    }
    return $out
}

function Use-PackHazards($prof, [string[]]$packDirs) {
    # Applies the hazards of the profile's engine pack to the profile. Returns the
    # warnings to print. Stops the run for refuse_all.
    $warnings = @()
    if (-not $prof.EnginePack) { return }
    if (-not $prof.PackTitle) { Stop-WithMessage "The $($prof.Name) profile names an engine pack but no PackTitle." }
    $file = Find-EnginePack $prof $packDirs
    $pack = Get-Content -LiteralPath $file -Raw | ConvertFrom-Json
    $prof.PackFile = $file
    foreach ($h in @(Get-PackHazards $pack ([string]$prof.PackTitle))) {
        switch ($h.Effect) {
            'warn' { $warnings += "$($h.Id): $($h.Reason)" }
            'require_firewall_block' { $prof.RequireFirewallBlock = $true }
            'refuse_discovery_probes' {
                if ($null -eq $prof.RefuseScenarios) { $prof.RefuseScenarios = @{} }
                foreach ($sc in $script:DiscoveryScenarios) {
                    if (-not $prof.RefuseScenarios.ContainsKey($sc)) {
                        $prof.RefuseScenarios[$sc] = "engine pack $($pack.id), hazard $($h.Id): $($h.Reason)"
                    }
                }
                $prof.RefuseDiscoveryProbes = $true
            }
            'refuse_all' { Stop-WithMessage "The $($pack.id) pack refuses all work on $($prof.Name) (hazard $($h.Id)): $($h.Reason)" }
        }
    }
    return $warnings
}

function Get-ScenarioRefusal($prof, [string[]]$scenarios) {
    # Message for the first scenario the profile refuses, or $null.
    $refuse = $prof.RefuseScenarios
    if ($null -eq $refuse) { return $null }
    foreach ($sc in @($scenarios)) {
        if ($refuse.ContainsKey($sc)) { return "The $($prof.Name) profile does not run the $sc scenario: $($refuse[$sc])" }
    }
    return $null
}

# ------------------------------------------------------------------------------------
# Steam discovery and safety checks
# ------------------------------------------------------------------------------------
function Get-VdfValues([string]$text, [string]$key) {
    $rx = '"' + [regex]::Escape($key) + '"\s+"([^"]*)"'
    $opts = [System.Text.RegularExpressions.RegexOptions]::IgnoreCase
    return @([regex]::Matches($text, $rx, $opts) | ForEach-Object { $_.Groups[1].Value })
}

function Get-SteamRoot {
    foreach ($k in @('HKCU:\Software\Valve\Steam', 'HKLM:\SOFTWARE\WOW6432Node\Valve\Steam', 'HKLM:\SOFTWARE\Valve\Steam')) {
        try {
            $item = Get-ItemProperty -Path $k -ErrorAction Stop
            foreach ($name in @('SteamPath', 'InstallPath')) {
                $v = Get-Prop $item $name
                if ($v -and (Test-Path -LiteralPath $v)) { return ($v -replace '/', '\') }
            }
        } catch { }
    }
    return $null
}

function Find-SteamGame([string]$steamRoot, [string]$appId) {
    if (-not $steamRoot -or -not $appId) { return $null }
    $libs = @($steamRoot)
    $vdf = Join-Path $steamRoot 'steamapps\libraryfolders.vdf'
    if (Test-Path -LiteralPath $vdf) {
        $libs += Get-VdfValues (Get-Content -LiteralPath $vdf -Raw) 'path' | ForEach-Object { $_ -replace '\\\\', '\' }
    }
    foreach ($lib in ($libs | Select-Object -Unique)) {
        $acf = Join-Path $lib "steamapps\appmanifest_$appId.acf"
        if (Test-Path -LiteralPath $acf) {
            $dir = (Get-VdfValues (Get-Content -LiteralPath $acf -Raw) 'installdir') | Select-Object -First 1
            if ($dir) { return (Join-Path $lib "steamapps\common\$dir") }
        }
    }
    return $null
}

function Test-SteamOffline([string]$steamRoot) {
    # Returns @{ Running; Offline; Detail }.
    $running = $null -ne (Get-Process -Name steam -ErrorAction SilentlyContinue)
    $offline = $false
    $detail = 'Steam not found'
    if ($steamRoot) {
        $users = Join-Path $steamRoot 'config\loginusers.vdf'
        if (Test-Path -LiteralPath $users) {
            $text = Get-Content -LiteralPath $users -Raw
            # Each user block holds MostRecent and WantsOfflineMode.
            foreach ($m in [regex]::Matches($text, '"\d{17}"\s*\{([^}]*)\}')) {
                $block = $m.Groups[1].Value
                if (((Get-VdfValues $block 'MostRecent') -contains '1')) {
                    $offline = ((Get-VdfValues $block 'WantsOfflineMode') -contains '1')
                }
            }
            $detail = "Steam running=$running, offline mode=$offline"
        }
    }
    return @{ Running = $running; Offline = $offline; Detail = $detail }
}

function Find-OtherMods($prof, [string]$gameDir, [string]$exeDir) {
    $found = @()
    foreach ($rel in @($prof.OtherModFiles)) {
        if ($rel -and (Test-Path -LiteralPath (Join-Path $gameDir $rel))) { $found += $rel }
    }
    # Proxy DLLs and loaders sit next to the game EXE, wherever it is in the install.
    foreach ($name in @($prof.OtherModFilesNextToExe)) {
        if ($name -and (Test-Path -LiteralPath (Join-Path $exeDir $name))) { $found += "$name (next to the game EXE)" }
    }
    foreach ($rel in @($prof.OtherModDirsNonEmpty)) {
        if (-not $rel) { continue }
        $p = Join-Path $gameDir $rel
        if ((Test-Path -LiteralPath $p) -and (Get-ChildItem -LiteralPath $p -Force -ErrorAction SilentlyContinue | Where-Object { @($prof.IgnoreInModDirs) -notcontains $_.Name } | Select-Object -First 1)) {
            $found += "$rel\ (not empty)"
        }
    }
    return , $found
}

function Expand-ProfilePath([string]$path) {
    # {Documents} follows a Documents folder moved to OneDrive or another drive.
    $docs = [Environment]::GetFolderPath('MyDocuments')
    $local = [Environment]::GetFolderPath('LocalApplicationData')
    $saved = Join-Path ([Environment]::GetFolderPath('UserProfile')) 'Saved Games'
    return [Environment]::ExpandEnvironmentVariables($path.Replace('{Documents}', $docs).Replace('{LocalAppData}', $local).Replace('{SavedGames}', $saved))
}

function Resolve-SaveDirs($prof, [string]$gameDir) {
    # The profile's SaveDirs as absolute paths. TODO entries and anything that does not
    # expand to an absolute path are left out: the tap matches absolute paths only.
    $out = @()
    foreach ($d in @($prof.SaveDirs)) {
        if (-not $d -or (Test-Todo $d)) { continue }
        $p = (Expand-ProfilePath ([string]$d)).Replace('{GameDir}', $gameDir)
        if ([System.IO.Path]::IsPathRooted($p) -and $p -notmatch '[{}]') { $out += $p }
    }
    return , $out
}

function Test-SettingsChecks($prof) {
    # Game settings the run depends on (RDR2: DirectX 12, not Vulkan). Returns one entry
    # per check: @{ Status = 'ok' | 'wrong' | 'missing'; File; Message }.
    $out = @()
    foreach ($c in @($prof.SettingsChecks)) {
        if ($null -eq $c) { continue }
        $file = Expand-ProfilePath ([string]$c.File)
        if (-not (Test-Path -LiteralPath $file)) {
            $out += @{ Status = 'missing'; File = $file; Message = [string]$c.Message }
            continue
        }
        $text = Get-Content -LiteralPath $file -Raw
        $ok = $text -match [string]$c.MustMatch
        $out += @{ Status = $(if ($ok) { 'ok' } else { 'wrong' }); File = $file; Message = [string]$c.Message }
    }
    return $out
}

# ------------------------------------------------------------------------------------
# Firewall gate (profiles with RequireFirewallBlock, such as Forza Horizon 6)
# ------------------------------------------------------------------------------------
# The game's own anti-cheat is not one Sledgehammer's safety gate recognises, so for
# these games the self-test only runs while Windows Firewall blocks the game from the
# network.

function Test-AnyValue($value) {
    # Firewall filter values: 'Any' (or nothing) means the rule is not narrowed.
    $vals = @(@($value) | Where-Object { $null -ne $_ -and [string]$_ -ne '' })
    if ($vals.Count -eq 0) { return $true }
    return ($vals.Count -eq 1) -and ([string]$vals[0] -ieq 'Any')
}

function ConvertTo-FullPath([string]$path) {
    $p = [Environment]::ExpandEnvironmentVariables($path.Trim().Trim('"'))
    try { $p = [System.IO.Path]::GetFullPath($p) } catch { }
    return $p.TrimEnd('\', '/')
}

function Test-FirewallRuleBlocks($rule, [string]$exePath, [string[]]$needProfiles) {
    # $rule: Enabled, Direction, Action, Program, Profiles (names, or 'Any'), Protocol,
    # RemoteAddress, LocalAddress, InterfaceType, Service. True when the rule blocks every
    # outbound connection of $exePath on each profile in $needProfiles.
    if (-not $rule.Enabled) { return $false }
    if ([string]$rule.Direction -ne 'Outbound' -or [string]$rule.Action -ne 'Block') { return $false }
    $prog = [string]$rule.Program
    if (-not (Test-AnyValue $prog)) {
        if ((ConvertTo-FullPath $prog) -ine (ConvertTo-FullPath $exePath)) { return $false }
    }
    foreach ($k in @('Protocol', 'RemoteAddress', 'LocalAddress', 'InterfaceType', 'Service')) {
        if (-not (Test-AnyValue $rule[$k])) { return $false }
    }
    $profiles = @(@($rule.Profiles) | ForEach-Object { [string]$_ })
    if (($profiles.Count -eq 0) -or ($profiles -contains 'Any')) { return $true }
    foreach ($n in $needProfiles) { if ($profiles -notcontains $n) { return $false } }
    return $true
}

function Test-FirewallBlock([string[]]$exePaths, $state) {
    # $state from Get-FirewallState: @{ Available; Error; Rules; ActiveProfiles; ProfileEnabled }.
    # Returns @{ Ok; Problems }: fail-closed, anything unknown is a problem.
    $problems = @()
    if (-not $state.Available) {
        return @{ Ok = $false; Problems = @("Windows Firewall could not be read ($($state.Error)). A third-party firewall cannot be checked; use Windows Firewall for this game.") }
    }
    # With no active network the rule must cover every profile the PC could join.
    $need = @($state.ActiveProfiles)
    if ($need.Count -eq 0) { $need = @('Domain', 'Private', 'Public') }
    foreach ($n in $need) {
        if (-not ($state.ProfileEnabled.ContainsKey($n) -and $state.ProfileEnabled[$n])) {
            $problems += "Windows Firewall is off for the $n network profile. Turn it on (Windows Security > Firewall & network protection)."
        }
    }
    foreach ($exe in $exePaths) {
        $hit = @($state.Rules | Where-Object { Test-FirewallRuleBlocks $_ $exe $need }) | Select-Object -First 1
        if (-not $hit) {
            $problems += "No enabled outbound Block rule covers $exe for all traffic on the $($need -join ', ') profile(s)."
        }
    }
    return @{ Ok = ($problems.Count -eq 0); Problems = $problems }
}

function Get-FirewallState {
    # Reads Windows Firewall's effective (ActiveStore) policy. Never throws.
    $state = @{ Available = $false; Error = ''; Rules = @(); ActiveProfiles = @(); ProfileEnabled = @{} }
    if (-not (Get-Command Get-NetFirewallRule -ErrorAction SilentlyContinue)) {
        $state.Error = 'the NetSecurity module is not available'
        return $state
    }
    try {
        foreach ($p in @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)) {
            $state.ProfileEnabled[[string]$p.Name] = ([string]$p.Enabled -eq 'True')
        }
        foreach ($c in @(Get-NetConnectionProfile -ErrorAction SilentlyContinue)) {
            $cat = [string]$c.NetworkCategory
            if ($cat -eq 'DomainAuthenticated') { $cat = 'Domain' }
            if ($cat -and $state.ActiveProfiles -notcontains $cat) { $state.ActiveProfiles += $cat }
        }
        $rules = @(Get-NetFirewallRule -PolicyStore ActiveStore -Direction Outbound -Action Block -Enabled True -ErrorAction SilentlyContinue)
        foreach ($r in $rules) {
            $app = $r | Get-NetFirewallApplicationFilter -ErrorAction SilentlyContinue
            $port = $r | Get-NetFirewallPortFilter -ErrorAction SilentlyContinue
            $addr = $r | Get-NetFirewallAddressFilter -ErrorAction SilentlyContinue
            $itf = $r | Get-NetFirewallInterfaceTypeFilter -ErrorAction SilentlyContinue
            $svc = $r | Get-NetFirewallServiceFilter -ErrorAction SilentlyContinue
            $state.Rules += @{
                Name          = [string]$r.DisplayName
                Enabled       = ([string]$r.Enabled -eq 'True')
                Direction     = [string]$r.Direction
                Action        = [string]$r.Action
                Program       = $(if ($app) { [string]$app.Program } else { 'Any' })
                Profiles      = @(([string]$r.Profile) -split ',\s*' | Where-Object { $_ })
                Protocol      = $(if ($port) { $port.Protocol } else { 'Any' })
                RemoteAddress = $(if ($addr) { $addr.RemoteAddress } else { 'Any' })
                LocalAddress  = $(if ($addr) { $addr.LocalAddress } else { 'Any' })
                InterfaceType = $(if ($itf) { $itf.InterfaceType } else { 'Any' })
                Service       = $(if ($svc) { $svc.Service } else { 'Any' })
            }
        }
        $state.Available = $true
    } catch {
        $state.Error = $_.Exception.Message
    }
    return $state
}

function Get-FirewallFixText($prof, [string[]]$exePaths) {
    $lines = @("Add the rule from an administrator PowerShell window:")
    $i = 0
    foreach ($exe in $exePaths) {
        $i++
        $label = if ($exePaths.Count -gt 1) { "$($prof.Name) offline $i" } else { "$($prof.Name) offline" }
        $lines += "  New-NetFirewallRule -DisplayName `"$label (Sledgehammer self-test)`" -Direction Outbound -Action Block -Profile Any -Program `"$exe`""
    }
    $lines += 'Then make sure the game cannot connect (it should say it is offline) before the first run.'
    return ($lines -join "`n")
}

# ------------------------------------------------------------------------------------
# Install / uninstall the scratch copy
# ------------------------------------------------------------------------------------
# Layout next to the game EXE (the proxy's default config):
#   version.dll                                  sledgehammer-proxy-dll
#   Sledgehammer\_bin\sledgehammer_core.dll      the test core
#   Sledgehammer\_bin\sledgehammer-crashwatch.exe
#   Sledgehammer\_selftest\plan.json             written per launch
#   Sledgehammer\_selftest\force_fallback        late-boot scenario only
#   Sledgehammer\.sledgehammer-selftest          marker: hash of the version.dll we placed
$MarkerName = '.sledgehammer-selftest'
$ResultsRel = '_runtime\selftest\results.jsonl'
$CrashRel = '_runtime\crashes'

# Test-Path that explains "Access is denied": antivirus (Windows Defender) blocks or
# quarantines a file it flags, and then even an existence check is refused. A proxy DLL
# named version.dll is a common false positive.
function Test-BundleFile([string]$path) {
    try {
        return (Test-Path -LiteralPath $path -ErrorAction Stop)
    } catch {
        $denied = ($_.Exception -is [System.UnauthorizedAccessException]) -or
            ($_.FullyQualifiedErrorId -like '*Unauthorized*')
        if (-not $denied) { throw }
        Stop-WithMessage ("Windows refused access to $path.`n" +
            "This usually means Windows Defender (or another antivirus) blocked or quarantined it.`n" +
            "Open Windows Security > Virus & threat protection > Protection history and allow the file,`n" +
            "or add this folder as an exclusion, then unzip the bundle again.")
    }
}

function Find-BundleBinaries([string]$binDir) {
    # The bundle names the proxy version.dll; a cargo target folder names it after the crate.
    $proxy = @('version.dll', 'sledgehammer_proxy_dll.dll') | ForEach-Object { Join-Path $binDir $_ } | Where-Object { Test-BundleFile $_ } | Select-Object -First 1
    $core = Join-Path $binDir 'sledgehammer_core.dll'
    $watcher = Join-Path $binDir 'sledgehammer-crashwatch.exe'
    $missing = @()
    if (-not $proxy) { $missing += 'version.dll (or sledgehammer_proxy_dll.dll)' }
    if (-not (Test-BundleFile $core)) { $missing += 'sledgehammer_core.dll' }
    if (-not (Test-BundleFile $watcher)) { $missing += 'sledgehammer-crashwatch.exe' }
    if ($missing.Count -gt 0) {
        Stop-WithMessage ("The self-test binaries are missing from $binDir`:`n" + (($missing | ForEach-Object { "  - $_" }) -join "`n") +
            "`nUse the self-test bundle from CI, or build them (see README.txt) and pass -BinDir.")
    }
    return @{ Proxy = $proxy; Core = $core; Watcher = $watcher }
}

function Get-InstallPaths([string]$exeDir) {
    $root = Join-Path $exeDir 'Sledgehammer'
    return @{
        Proxy  = Join-Path $exeDir 'version.dll'
        Root   = $root
        Marker = Join-Path $root $MarkerName
    }
}

function Test-OurInstall($paths) {
    # Our scratch install leaves a marker with the hash of the version.dll it placed.
    if (-not (Test-Path -LiteralPath $paths.Marker)) { return $false }
    $want = (Get-Content -LiteralPath $paths.Marker -Raw).Trim()
    if (-not (Test-Path -LiteralPath $paths.Proxy)) { return $true }
    return ((Get-FileHash -LiteralPath $paths.Proxy -Algorithm SHA256).Hash -eq $want)
}

function Assert-CanInstall($paths, $prof) {
    if (Test-OurInstall $paths) { return }
    if (Test-Path -LiteralPath $paths.Proxy) {
        Stop-WithMessage ("Another mod already uses version.dll in the game folder:`n  $($paths.Proxy)`n" +
            "That is usually $($prof.VersionDllOwnerHint). Move it out of the game folder (or purge it in your mod manager), " +
            "then run the self-test again.")
    }
    if (Test-Path -LiteralPath $paths.Root) {
        Stop-WithMessage ("A Sledgehammer folder that the self-test did not create is in the game folder:`n  $($paths.Root)`n" +
            "Move it somewhere else first; the self-test will not overwrite it.")
    }
}

function Stop-OurWatcher($paths) {
    # The crash watcher exits after the game; one still running from our folder holds
    # its files open.
    $prefix = (Join-Path $paths.Root '_bin') + '\'
    foreach ($p in @(Get-Process -Name 'sledgehammer-crashwatch' -ErrorAction SilentlyContinue)) {
        $path = $null
        try { $path = $p.Path } catch { }
        if ($path -and $path.StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase)) {
            if (-not $p.WaitForExit(15000)) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }
        }
    }
}

function Uninstall-Scratch($paths) {
    if (-not (Test-OurInstall $paths)) { return }
    Stop-OurWatcher $paths
    # Files can stay locked for a moment after the game exits.
    for ($i = 1; $i -le 10; $i++) {
        try {
            if (Test-Path -LiteralPath $paths.Proxy) { Remove-Item -LiteralPath $paths.Proxy -Force }
            if (Test-Path -LiteralPath $paths.Root) { Remove-Item -LiteralPath $paths.Root -Recurse -Force }
            return
        } catch {
            if ($i -eq 10) { throw "Could not remove the self-test files from the game folder: $($_.Exception.Message). Delete version.dll and the Sledgehammer folder next to the game EXE by hand." }
            Start-Sleep -Seconds 2
        }
    }
}

function New-Plan($prof, [string]$scenario, [string]$nonce, [string]$exeName, [int]$recordSeconds = 0, [string]$playScript = '', [bool]$playStartNow = $false, [int]$harvestSeconds = 0, [int]$harvestEverySeconds = 0, [bool]$aiSession = $false) {
    $plan = [ordered]@{
        nonce                   = $nonce
        scenario                = $scenario
        exe                     = $exeName
        live_frames             = [int]$prof.LiveFrames
        fault_after_frames      = [int]$prof.FaultAfterFrames
        heartbeat_frames        = [int]$prof.HeartbeatFrames
        stage1_fallback_seconds = [int]$prof.Stage1FallbackSeconds
        expect_game_opens       = [bool]$prof.ExpectGameFileOpens
    }
    if ($prof.RefuseDiscoveryProbes) {
        # The core refuses to start the recorder, the live link or a harvest with this.
        $plan.refuse_discovery_probes = $true
    }
    if ($scenario -eq 'gate-refusal') {
        # Always loaded in every Windows process: the gate must refuse at Stage 0.
        $plan.simulate_anti_cheat_module = 'kernel32.dll'
    }
    if ($scenario -eq 'record') {
        $plan.record_seconds = $recordSeconds
        $plan.record_window_ms = 100
        $plan.record_harvest_seconds = $harvestSeconds
        $plan.record_harvest_every_seconds = $harvestEverySeconds
        if ($playScript) {
            $plan.play_script = 'play.json'
            $plan.play_start_now = $playStartNow
        }
        # Only this switch lets an AI send input and take pictures over the live link.
        if ($aiSession) { $plan.ai_session = $true }
        # Thread the Autopilot launch marker through plan.json because Steam and other
        # brokered launchers spawn the game under their own process tree, dropping
        # environment variables set on selftest.ps1.
        if ($env:SLEDGEHAMMER_AUTOPILOT_LAUNCH) {
            $plan.autopilot_launch = $env:SLEDGEHAMMER_AUTOPILOT_LAUNCH
        }
        if ($env:SLEDGEHAMMER_BOOT_CANARIES) {
            $parsed = @()
            foreach ($tok in ($env:SLEDGEHAMMER_BOOT_CANARIES -split ',')) {
                $t = $tok.Trim()
                if (-not $t) { continue }
                try {
                    if ($t -match '^0[xX]([0-9a-fA-F]+)$') {
                        $parsed += [uint32]([Convert]::ToUInt32($Matches[1], 16))
                    } else {
                        $parsed += [uint32]$t
                    }
                } catch { }
            }
            if ($parsed.Count -gt 0 -and $parsed.Count -le 4) {
                $plan.boot_canaries = $parsed
            }
        }
        $saveDirs = @($prof.SaveDirsResolved | Where-Object { $_ })
        if ($saveDirs.Count -gt 0) { $plan.record_save_dirs = $saveDirs }
    }
    return $plan
}

function Install-Scratch($paths, $bins, $prof, [string]$scenario, [string]$nonce, [string]$exeName, [int]$recordSeconds = 0, [string]$playScript = '', [bool]$playStartNow = $false, [int]$harvestSeconds = 0, [int]$harvestEverySeconds = 0, [bool]$aiSession = $false) {
    Uninstall-Scratch $paths
    $root = $paths.Root
    New-Item -ItemType Directory -Force -Path (Join-Path $root '_bin'), (Join-Path $root '_selftest') | Out-Null
    Copy-Item -LiteralPath $bins.Proxy -Destination $paths.Proxy -Force
    Write-Utf8 $paths.Marker (Get-FileHash -LiteralPath $paths.Proxy -Algorithm SHA256).Hash
    Copy-Item -LiteralPath $bins.Core -Destination (Join-Path $root '_bin\sledgehammer_core.dll') -Force
    Copy-Item -LiteralPath $bins.Watcher -Destination (Join-Path $root '_bin\sledgehammer-crashwatch.exe') -Force
    if ($scenario -eq 'late-boot') {
        # Read by version.dll at load. An environment variable would not survive a
        # launch through Steam.
        Write-Utf8 (Join-Path $root '_selftest\force_fallback') "1`r`n"
    }
    if ($scenario -eq 'record' -and $playScript) {
        Copy-Item -LiteralPath $playScript -Destination (Join-Path $root '_selftest\play.json') -Force
    }
    $plan = New-Plan $prof $scenario $nonce $exeName $recordSeconds $playScript $playStartNow $harvestSeconds $harvestEverySeconds $aiSession
    Write-Utf8 (Join-Path $root '_selftest\plan.json') ($plan | ConvertTo-Json -Depth 4)
}

# ------------------------------------------------------------------------------------
# Launch and watch
# ------------------------------------------------------------------------------------
function Find-GameProcess($prof, [string]$exePath, [datetime]$after) {
    foreach ($p in @(Get-Process -Name $prof.ProcessName -ErrorAction SilentlyContinue)) {
        try {
            if ($p.StartTime -lt $after.AddSeconds(-2)) { continue }
            $path = $null
            try { $path = $p.Path } catch { }
            if ((-not $path) -or ($path -ieq $exePath)) { return $p }
        } catch { }
    }
    return $null
}

# Hex literals such as 0xC0000000 are negative Int32 values in PowerShell, so these
# are written in decimal.
$UInt32Mask = [int64]4294967295
$NtStatusError = [int64]3221225472   # 0xC0000000

function Format-ExitCode($code) {
    if ($null -eq $code) { return 'unknown' }
    return ('0x{0:X8}' -f ([int64]$code -band $UInt32Mask))
}

function Test-CrashExitCode($code) {
    # NTSTATUS error codes (0xC0000005 access violation, 0xC0000409 fail-fast and so on)
    # mean the process died; 0 or a small number is a normal exit.
    if ($null -eq $code) { return $true }
    return (([int64]$code -band $UInt32Mask) -ge $NtStatusError)
}

function Start-Game($ctx, [datetime]$started, [string]$launchDir) {
    # Returns the game process, or $null if it never appears.
    #   steam: steam.exe -applaunch <id>, the way players start it.
    #   exe:   the EXE directly (the dummy host in CI); its output goes to the launch folder.
    $prof = $ctx.Profile
    $gameArgs = @($prof.Args)
    if ($prof.LaunchVia -eq 'exe' -or -not $ctx.SteamRoot) {
        $p = Start-Process -FilePath $ctx.ExePath -ArgumentList $gameArgs -WorkingDirectory (Split-Path $ctx.ExePath) -PassThru `
            -RedirectStandardOutput (Join-Path $launchDir 'stdout.txt') -RedirectStandardError (Join-Path $launchDir 'stderr.txt')
        $null = $p.Handle   # keeps ExitCode readable after exit (Windows PowerShell 5.1)
        return $p
    }
    $steamExe = Join-Path $ctx.SteamRoot 'steam.exe'
    Start-Process -FilePath $steamExe -ArgumentList (@('-applaunch', $prof.SteamAppId) + $gameArgs) | Out-Null
    $until = (Get-Date).AddSeconds([int]$prof.Timeouts.StartSeconds)
    while ((Get-Date) -lt $until) {
        $p = Find-GameProcess $prof $ctx.ExePath $started
        if ($p) { $null = $p.Handle; return $p }
        Start-Sleep -Seconds 1
    }
    return $null
}

function Get-GameProcesses($prof) {
    # Every running process of the game: its EXE (whoever started it) and its helpers.
    $found = @()
    foreach ($n in (@($prof.ProcessName) + @($prof.HelperProcesses) | Where-Object { $_ })) {
        $found += @(Get-Process -Name $n -ErrorAction SilentlyContinue)
    }
    return $found
}

function Wait-GameExit($prof, [int]$seconds) {
    # Waits until no process of the game is left. Returns what is still running after
    # $seconds ("name (pid N)"), or nothing. Callers wrap it in @().
    $until = (Get-Date).AddSeconds($seconds)
    while ($true) {
        $left = @(Get-GameProcesses $prof)
        if ($left.Count -eq 0) { return }
        if ((Get-Date) -ge $until) { return ($left | ForEach-Object { "$($_.ProcessName) (pid $($_.Id))" }) }
        Start-Sleep -Seconds 2
    }
}

function Close-Game($proc, [int]$closeSeconds = 30) {
    if ($null -eq $proc -or $proc.HasExited) { return 'already exited' }
    try { [void]$proc.CloseMainWindow() } catch { }
    if ($proc.WaitForExit($closeSeconds * 1000)) { return 'closed (WM_CLOSE)' }
    # Kill only the process this script launched.
    Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
    [void]$proc.WaitForExit(10000)
    return 'killed after WM_CLOSE timed out'
}

function Wait-CrashReport([string]$crashDir, [int]$seconds) {
    # The watcher writes the dump and the zip while the game dies.
    $until = (Get-Date).AddSeconds($seconds)
    do {
        $zips = @(Get-ChildItem -LiteralPath $crashDir -Filter 'crash_report_*.zip' -ErrorAction SilentlyContinue)
        if ($zips.Count -gt 0) {
            # Wait until the newest zip stops growing.
            $z = $zips | Sort-Object LastWriteTime | Select-Object -Last 1
            $size = $z.Length
            Start-Sleep -Seconds 1
            $z.Refresh()
            if ($z.Length -eq $size -and $size -gt 0) { return $z.FullName }
        } else {
            Start-Sleep -Seconds 1
        }
    } while ((Get-Date) -lt $until)
    return $null
}

function Copy-LaunchCrashReport($scenario, $outcome, $exitCode, $crashDir, $launchDir) {
    # Also check the final exit code when the harness requested a normal close.
    $expected = $scenario -eq 'crash' -or $outcome -eq 'crashed' -or
        ($null -ne $exitCode -and (Test-CrashExitCode $exitCode))
    if (-not $expected -and -not (Get-ChildItem -LiteralPath $crashDir -Filter 'crash_report_*.zip' -File -ErrorAction SilentlyContinue)) {
        return $null
    }
    $zip = Wait-CrashReport $crashDir 30
    if ($zip) {
        # Keep dumps local to the launch folder. Only the crash scenario evaluates them.
        Copy-Item -LiteralPath $zip -Destination $launchDir -Force
        if ($scenario -eq 'crash') { return Read-CrashReport $zip }
    }
    return $null
}

# What the developer reads once an AI session is up.
function Get-AiSessionNotice([int]$recordMinutes) {
    return "    AI session: get into the game and leave it in front. The AI plays and takes pictures through the live link.`n" +
        "    Press Pause in the game to hold its input, and Pause again to release it. Input reaches the game only while`n" +
        "    its window is in front. The game closes when the AI ends the session, or after $recordMinutes min."
}

# An AI session is over once the core settled record.session: PASS (the AI or the time
# limit ended it) or FAIL (it could not start, or the recorder failed).
function Test-AiSessionOver($sessionCase) {
    return [bool]($sessionCase -and $sessionCase.status -ne 'started')
}

# Copies visual.jsonl and the frames folder (the pictures of a recording) from the
# game's scratch folder to the launch folder; returns the copied pictures.
function Copy-LaunchPictures([string]$traceDir, [string]$launchDir) {
    $copied = @()
    $list = Join-Path $traceDir 'visual.jsonl'
    if (Test-Path -LiteralPath $list) { Copy-Item -LiteralPath $list -Destination $launchDir -Force }
    $from = Join-Path $traceDir 'frames'
    if (Test-Path -LiteralPath $from) {
        $to = Join-Path $launchDir 'frames'
        New-Item -ItemType Directory -Force -Path $to | Out-Null
        foreach ($f in @(Get-ChildItem -LiteralPath $from -Filter '*.jpg' -File -ErrorAction SilentlyContinue)) {
            Copy-Item -LiteralPath $f.FullName -Destination $to -Force
            $copied += Get-Item -LiteralPath (Join-Path $to $f.Name)
        }
    }
    return , $copied
}

function Invoke-Launch($ctx, [string]$scenario) {
    $prof = $ctx.Profile
    $nonce = [guid]::NewGuid().ToString('N')
    $launchDir = Join-Path $ctx.RunDir $scenario
    New-Item -ItemType Directory -Force -Path $launchDir | Out-Null

    # A game that is still shutting down (from the previous scenario, or left open)
    # makes Steam refuse or stall the next launch: wait until it has really gone.
    $left = @(Get-GameProcesses $prof)
    if ($left.Count -gt 0) {
        Write-Host "    waiting for $($prof.Name) to finish closing..."
        $left = @(Wait-GameExit $prof ([int]$prof.ExitWaitSeconds))
        if ($left.Count -gt 0) {
            return [pscustomobject]@{
                Scenario = $scenario; Nonce = $nonce; Outcome = 'no-start'; ExitCode = $null
                Note = "not launched: $($prof.Name) was still running after $($prof.ExitWaitSeconds) s ($($left -join ', ')). Close it and run this scenario again."
                Close = ''; Lines = @(); CrashCheck = $null; Dir = $launchDir
            }
        }
        if ([int]$prof.SettleSeconds -gt 0) { Start-Sleep -Seconds ([int]$prof.SettleSeconds) }
    }
    $recordMinutes = if ($ctx.RecordMinutes) { [int]$ctx.RecordMinutes } else { 20 }
    $harvestSeconds = [int](Get-Prop $ctx 'HarvestSeconds' 0)
    $harvestEverySeconds = 60 * [int](Get-Prop $ctx 'HarvestEvery' 0)
    $aiSession = ($scenario -eq 'record') -and [bool](Get-Prop $ctx 'AiSession' $false)
    Install-Scratch $ctx.Paths $ctx.Bins $prof $scenario $nonce (Split-Path -Leaf $ctx.ExePath) ($recordMinutes * 60) ([string]$ctx.PlayScript) ([bool]$ctx.PlayStartNow) $harvestSeconds $harvestEverySeconds $aiSession
    $resultsPath = Join-Path $ctx.Paths.Root $ResultsRel
    $crashDir = Join-Path $ctx.Paths.Root $CrashRel

    $started = Get-Date
    Write-Host "    launching $($prof.Name) ($scenario)..."
    $proc = Start-Game $ctx $started $launchDir
    $outcome = 'timeout'
    $note = ''
    $exitCode = $null
    $closeNote = ''
    if ($null -eq $proc) {
        $outcome = 'no-start'
        $note = "the game process never appeared within $($prof.Timeouts.StartSeconds) s"
    } else {
        $relaunched = $false
        $firstHeartbeatAt = $null
        $lastHeartbeat = $null
        $lastHeartbeatChange = Get-Date
        $doneAt = $null
        $faultAt = $null
        $limits = $prof.Timeouts
        $deadline = $started.AddMinutes([int]$limits.TotalMinutes)
        # Recording runs as long as the player plays, up to the limit, plus time to quit.
        if ($scenario -eq 'record') { $deadline = $started.AddMinutes([int]$limits.TotalMinutes + $recordMinutes) }
        $recordNoticeShown = $false
        $poll = if ($prof.LaunchVia -eq 'exe') { 500 } else { 2000 }
        while ((Get-Date) -lt $deadline) {
            Start-Sleep -Milliseconds $poll
            $mine = Select-Launch (Read-JsonLines $resultsPath) $nonce
            $hb = @($mine | Where-Object { $_.type -eq 'heartbeat' }) | Select-Object -Last 1
            if ($hb) {
                if ($null -eq $firstHeartbeatAt) { $firstHeartbeatAt = Get-Date }
                if ($null -eq $lastHeartbeat -or $hb.frame -ne $lastHeartbeat) {
                    $lastHeartbeat = $hb.frame
                    $lastHeartbeatChange = Get-Date
                }
            }
            $isDone = @($mine | Where-Object { $_.type -eq 'done' }).Count -gt 0
            if ($isDone -and $null -eq $doneAt) { $doneAt = Get-Date }
            if ($null -eq $faultAt -and @($mine | Where-Object { $_.type -eq 'case' -and $_.id -eq 'crash.guarded_fault' }).Count -gt 0) { $faultAt = Get-Date }

            if ($proc.HasExited) {
                try { $exitCode = $proc.ExitCode } catch { }
                # Steam can restart the game through itself; follow the new process once.
                $other = $null
                if (-not $relaunched -and $prof.LaunchVia -eq 'steam') {
                    $waitUntil = (Get-Date).AddSeconds(60)
                    while ((Get-Date) -lt $waitUntil) {
                        $other = Find-GameProcess $prof $ctx.ExePath $started
                        if ($other -and $other.Id -ne $proc.Id) { break }
                        $other = $null
                        Start-Sleep -Seconds 2
                    }
                }
                if ($other) {
                    $proc = $other
                    $relaunched = $true
                    $note = "The game exited (code $(Format-ExitCode $exitCode)) and Steam started it again."
                    continue
                }
                if (Test-CrashExitCode $exitCode) { $outcome = 'crashed' }
                elseif ($isDone) { $outcome = 'done' }
                else { $outcome = 'exited-early' }
                break
            }
            if ($isDone -and $scenario -eq 'record') {
                $harvestOnly = [bool](Get-Prop $ctx 'HarvestOnly' $false)
                $watchOnly = [bool](Get-Prop $ctx 'WatchOnly' $false)
                $scriptCase = @($mine | Where-Object { $_.type -eq 'case' -and $_.id -eq 'record.script' }) | Select-Object -Last 1
                $sessionCase = @($mine | Where-Object { $_.type -eq 'case' -and $_.id -eq 'record.session' }) | Select-Object -Last 1
                $harvestCase = @($mine | Where-Object { $_.type -eq 'case' -and $_.id -eq 'record.harvest' }) | Select-Object -Last 1
                if (-not $recordNoticeShown) {
                    if ($harvestOnly) { Write-Host "    single-boot harvest: waiting for record.harvest to finish; the game closes automatically afterwards." }
                    elseif ($watchOnly -and $aiSession) { Write-Host "    watch-only AI session: \\.\pipe\sledgehammer-live is open (1 kHz stack sampler disabled). Get into the game and leave it in front. The AI plays, takes pictures, scans memory, and arms watchpoints through the live link. Press Pause in the game to hold its input, and Pause again to release it. Stops when the AI ends the session, or after $recordMinutes min." }
                    elseif ($watchOnly) { Write-Host "    watch-only live session: \\.\pipe\sledgehammer-live is open (1 kHz stack sampler disabled). Run 'sledgehammer-discover goals watch ...' in another terminal, then close the game when finished (stops automatically after $recordMinutes min)." }
                    elseif ($aiSession) { Write-Host (Get-AiSessionNotice $recordMinutes) }
                    elseif ($ctx.PlayScript -and $ctx.PlayStartNow) { Write-Host "    playing the script while recording; leave the game in focus. The game closes when it ends." }
                    elseif ($ctx.PlayScript) { Write-Host "    get into the game world, then press Pause to start the play script. Leave the game in focus; it closes when the script ends." }
                    else { Write-Host "    recording: play normally (press Pause to drop a marker), then quit the game. Stops by itself after $recordMinutes min." }
                    $recordNoticeShown = $true
                }
                # Single-boot dump-first harvest: close cleanly once record.harvest settles.
                if ($harvestOnly -and $harvestCase -and $harvestCase.status -ne 'started') { $outcome = 'done'; break }
                # A play script that ended (or failed) ends the launch; the trace is complete.
                if ($ctx.PlayScript -and $scriptCase -and $scriptCase.status -ne 'started') { $outcome = 'done'; break }
                # So does an AI session the AI or its time limit ended, or one that could
                # not start: the game is not left open for an AI that cannot reach it.
                if ($aiSession -and (Test-AiSessionOver $sessionCase)) { $outcome = 'done'; break }
                continue
            }
            if ($isDone -and $scenario -ne 'crash') {
                # A host that closes itself is left to exit, so its shutdown line is written.
                if (-not $prof.ClosesItself) { $outcome = 'done'; break }
                if (((Get-Date) - $doneAt).TotalSeconds -gt [int]$limits.HangSeconds) { $outcome = 'done'; break }
                continue
            }
            if ($faultAt -and ((Get-Date) - $faultAt).TotalSeconds -gt [int]$limits.CrashWaitSeconds) { $outcome = 'no-crash'; break }
            $sinceStart = ((Get-Date) - $started).TotalSeconds
            if ($mine.Count -eq 0 -and $sinceStart -gt [int]$limits.NoBootSeconds) { $outcome = 'no-boot'; break }
            if ($scenario -ne 'gate-refusal') {
                if ($null -eq $firstHeartbeatAt -and $sinceStart -gt [int]$limits.NoFramesSeconds) { $outcome = 'no-frames'; break }
                if ($firstHeartbeatAt -and ((Get-Date) - $lastHeartbeatChange).TotalSeconds -gt [int]$limits.HangSeconds) { $outcome = 'hang'; break }
            }
        }
        if ($scenario -eq 'record' -and $outcome -eq 'timeout' -and $doneAt) { $outcome = 'done' }
        $closeNote = Close-Game $proc ([int]$prof.CloseSeconds)
        if ($proc.HasExited -and $null -eq $exitCode) { try { $exitCode = $proc.ExitCode } catch { } }
        $left = Find-GameProcess $prof $ctx.ExePath $started
        if ($left -and $left.Id -ne $proc.Id) { $closeNote += "; another game process was still running: $(Close-Game $left ([int]$prof.CloseSeconds))" }
        # The game's launcher and helpers can take a while longer; the next scenario
        # starts only once they have gone, and its files are removed only then.
        $still = @(Wait-GameExit $prof ([int]$prof.ExitWaitSeconds))
        if ($still.Count -gt 0) { $closeNote += "; still running after $($prof.ExitWaitSeconds) s: $($still -join ', ')" }
        elseif ([int]$prof.SettleSeconds -gt 0) { Start-Sleep -Seconds ([int]$prof.SettleSeconds) }
    }

    $crashCheck = Copy-LaunchCrashReport $scenario $outcome $exitCode $crashDir $launchDir

    # Collect what this launch produced. It stays on this PC: a crash report holds part of
    # the game's memory (CLEAN_ROOM.md).
    $mine = Select-Launch (Read-JsonLines $resultsPath) $nonce
    $mine | ForEach-Object { $_ | ConvertTo-Json -Compress -Depth 6 } | Set-Content -LiteralPath (Join-Path $launchDir 'core-results.jsonl') -Encoding UTF8
    # Record scenario: keep the traces (function RVAs, counts and inputs; no game data).
    $traces = @()
    $traceDir = Join-Path $ctx.Paths.Root '_runtime\traces'
    if ($scenario -eq 'record' -and (Test-Path -LiteralPath $traceDir)) {
        foreach ($t in @(Get-ChildItem -LiteralPath $traceDir -Filter '*.shtrace' -File -ErrorAction SilentlyContinue)) {
            Copy-Item -LiteralPath $t.FullName -Destination $launchDir -Force
            $traces += Get-Item -LiteralPath (Join-Path $launchDir $t.Name)
        }
    }
    # Record scenario: operating-system labels (saves, loads and the call paths at them,
    # as function RVAs; no game data).
    $osEvents = @()
    if ($scenario -eq 'record' -and (Test-Path -LiteralPath $traceDir)) {
        foreach ($t in @(Get-ChildItem -LiteralPath $traceDir -Filter '*.os-events.json' -File -ErrorAction SilentlyContinue)) {
            Copy-Item -LiteralPath $t.FullName -Destination $launchDir -Force
            $osEvents += Get-Item -LiteralPath (Join-Path $launchDir $t.Name)
        }
    }
    # Record scenario: the pictures an AI session or a play script took, and their
    # list. They show the game, so like a crash report they stay on this PC.
    $frames = @()
    if ($scenario -eq 'record' -and (Test-Path -LiteralPath $traceDir)) {
        $frames = Copy-LaunchPictures $traceDir $launchDir
    }
    # Record scenario: the in-process harvest (strings, names and call edges; no code).
    $harvests = @()
    $harvestDir = Join-Path $ctx.Paths.Root '_runtime\harvest'
    if ($scenario -eq 'record' -and (Test-Path -LiteralPath $harvestDir)) {
        foreach ($h in @(Get-ChildItem -LiteralPath $harvestDir -Filter '*.json' -File -ErrorAction SilentlyContinue | Where-Object {
            $_.Name -notlike '*.structure.json' -and $_.Name -notlike '*.address-db*.json' -and $_.Name -notlike '*.live-registries.json' -and $_.Name -notlike '*.snapshot*.json'
        })) {
            $dest = Join-Path $launchDir ("harvest-" + $h.Name)
            Copy-Item -LiteralPath $h.FullName -Destination $dest -Force
            $harvests += Get-Item -LiteralPath $dest
        }
    }
    Uninstall-Scratch $ctx.Paths

    $harvestOnly = ($scenario -eq 'record') -and [bool](Get-Prop $ctx 'HarvestOnly' $false)
    $watchOnly = ($scenario -eq 'record') -and [bool](Get-Prop $ctx 'WatchOnly' $false)
    return [pscustomobject]@{
        Scenario   = $scenario
        Nonce      = $nonce
        Outcome    = $outcome
        ExitCode   = $exitCode
        Note       = $note
        Close      = $closeNote
        Lines      = $mine
        CrashCheck = $crashCheck
        Dir        = $launchDir
        Traces     = $traces
        Harvests   = $harvests
        HarvestSeconds = $harvestSeconds
        HarvestOnly = $harvestOnly
        WatchOnly  = $watchOnly
        OsEvents   = $osEvents
        ExpectOsEvents = (@($prof.SaveDirsResolved | Where-Object { $_ }).Count -gt 0)
        Frames     = $frames
        AiSession  = $aiSession
    }
}

function Read-CrashReport([string]$zip) {
    # Returns @{ Owner; Site; Status; DumpBytes; Ledger; Error }.
    try {
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $z = [System.IO.Compression.ZipFile]::OpenRead($zip)
        try {
            $dmp = $z.GetEntry('crash.dmp')
            $e = $z.GetEntry('attribution.json')
            $attr = $null
            if ($e) {
                $sr = New-Object System.IO.StreamReader($e.Open())
                try { $attr = $sr.ReadToEnd() | ConvertFrom-Json } finally { $sr.Dispose() }
            }
            # The patch ledger snapshot: RVAs and mechanisms only, no game bytes.
            $l = $z.GetEntry('patched_rvas.json')
            $ledger = $null
            if ($l) {
                $sr = New-Object System.IO.StreamReader($l.Open())
                try { $ledger = $sr.ReadToEnd() | ConvertFrom-Json } catch { $ledger = $null } finally { $sr.Dispose() }
            }
            return @{
                Ledger    = $ledger
                Owner     = [string](Get-Prop $attr 'owner' '')
                Site      = [string](Get-Prop $attr 'site' '')
                Status    = [string](Get-Prop $attr 'status' '')
                DumpBytes = $(if ($dmp) { [int64]$dmp.Length } else { 0 })
                Error     = $(if ($null -eq $attr) { 'attribution.json is missing' } else { '' })
            }
        } finally { $z.Dispose() }
    } catch {
        return @{ Owner = ''; Site = ''; Status = ''; DumpBytes = 0; Ledger = $null; Error = "the crash report could not be read: $($_.Exception.Message)" }
    }
}

function Get-PatchLedgerRow([string]$sc, [string]$expect, $crashCheck) {
    # The core wrote 'expect mechanism@0xRVA ...' for the patches it put in before the
    # fault; each must be in the report's patched_rvas.json as enabled at that RVA.
    $id = 'crash.patch_ledger'
    $want = @([regex]::Matches($expect, '([a-z_]+)@0x([0-9a-f]+)') | ForEach-Object {
            @{ Mechanism = $_.Groups[1].Value; Rva = [Convert]::ToUInt64($_.Groups[2].Value, 16) }
        })
    if ($want.Count -eq 0) { return New-Row $sc $id 'FAIL' "the core named no patches ('$expect')" }
    if ($null -eq $crashCheck) { return New-Row $sc $id 'FAIL' 'no crash report was written' }
    $ledger = Get-Prop $crashCheck 'Ledger' $null
    if ($null -eq $ledger) { return New-Row $sc $id 'FAIL' 'the crash report has no readable patched_rvas.json' }
    $entries = @(Get-Prop $ledger 'entries' @())
    $missing = @()
    foreach ($w in $want) {
        $hit = @($entries | Where-Object {
                $rva = [string](Get-Prop $_ 'target_rva' '')
                $_.mechanism -eq $w.Mechanism -and $_.state -eq 'enabled' -and $rva -match '^0x[0-9a-f]+$' -and [Convert]::ToUInt64($rva.Substring(2), 16) -eq $w.Rva
            })
        if ($hit.Count -eq 0) { $missing += ('{0}@0x{1:x}' -f $w.Mechanism, $w.Rva) }
    }
    if ($missing.Count -eq 0) {
        return New-Row $sc $id 'PASS' "patched_rvas.json lists all $($want.Count) patches as enabled at their RVAs ($(($want | ForEach-Object { $_.Mechanism }) -join ', '))"
    }
    return New-Row $sc $id 'FAIL' "patched_rvas.json lacks these as enabled: $($missing -join ', ') ($($entries.Count) entries)"
}

# ------------------------------------------------------------------------------------
# Evaluation: turns a launch into result rows
# ------------------------------------------------------------------------------------
# Statuses: PASS, FAIL, SKIP (the core could not run the case here), WARN (worth a look,
# does not fail the run).
function New-Row([string]$scenario, [string]$id, [string]$status, [string]$detail) {
    return [pscustomobject]@{ scenario = $scenario; id = $id; status = $status; detail = $detail }
}

function Get-LaunchRows($launch) {
    $sc = $launch.Scenario
    $rows = @()
    $lines = @($launch.Lines)
    $exit = Format-ExitCode $launch.ExitCode

    # How the launch ended.
    $want = if ($sc -eq 'crash') { 'crashed' } else { 'done' }
    $ok = $launch.Outcome -eq $want
    $detail = "$($launch.Outcome), exit code $exit"
    if ($launch.Note) { $detail += ". $($launch.Note)" }
    $rows += New-Row $sc 'launch' $(if ($ok) { 'PASS' } else { 'FAIL' }) $detail

    # Every case the core announced, by its last status.
    $start = @($lines | Where-Object { $_.type -eq 'run_start' }) | Select-Object -First 1
    $cases = @()
    if ($start) { $cases = @($start.cases) } else { $rows += New-Row $sc 'run_start' 'FAIL' 'the core never wrote its first line: was it loaded?' }
    $last = @{}
    $lastStarted = $null
    foreach ($l in $lines) {
        if ($l.type -ne 'case') { continue }
        if ($l.status -eq 'started') { $lastStarted = $l.id; if (-not $last.ContainsKey($l.id)) { $last[$l.id] = $l } }
        else { $last[$l.id] = $l }
    }
    foreach ($id in $cases) {
        if ($id -eq 'crash.guarded_fault') { continue }
        # Judged from the crash report below, unless the core settled it (SKIP, FAIL).
        if ($id -eq 'crash.patch_ledger' -and $last.ContainsKey($id) -and $last[$id].status -eq 'started') { continue }
        if ($last.ContainsKey($id) -and $last[$id].status -ne 'started') {
            $rows += New-Row $sc $id ([string]$last[$id].status) ([string]$last[$id].detail)
        } else {
            $why = if ($lastStarted) { "no result; the last case started was $lastStarted" } else { 'no result' }
            $rows += New-Row $sc $id 'FAIL' $why
        }
    }
    # Failures the core reported outside its case list (a panic, a gate re-check).
    foreach ($id in $last.Keys) {
        if ($cases -contains $id) { continue }
        $l = $last[$id]
        if ($l.status -eq 'FAIL') { $rows += New-Row $sc $id 'FAIL' ([string]$l.detail) }
    }

    if ($sc -eq 'crash') {
        $c = $launch.CrashCheck
        if (-not $last.ContainsKey('crash.guarded_fault')) {
            $rows += New-Row $sc 'crash.guarded_fault' 'FAIL' 'the core never reached the deliberate fault'
        } elseif ($null -eq $c) {
            $rows += New-Row $sc 'crash.guarded_fault' 'FAIL' 'no crash report was written'
        } else {
            $problems = @()
            if ($c.Error) { $problems += $c.Error }
            if ($c.Owner -ne 'sledgehammer_selftest') { $problems += "owner '$($c.Owner)' (want sledgehammer_selftest)" }
            if ($c.Site -ne 'deliberate_fault') { $problems += "site '$($c.Site)' (want deliberate_fault)" }
            if ($c.Status -ne 'guarded_fault') { $problems += "status '$($c.Status)' (want guarded_fault)" }
            if ($c.DumpBytes -le 0) { $problems += 'crash.dmp is empty or missing' }
            if ($problems.Count -eq 0) {
                $rows += New-Row $sc 'crash.guarded_fault' 'PASS' "crash report attributes the fault to sledgehammer_selftest in deliberate_fault; dump $($c.DumpBytes) bytes"
            } else {
                $rows += New-Row $sc 'crash.guarded_fault' 'FAIL' ($problems -join '; ')
            }
        }
    }

    if ($sc -eq 'crash' -and $last.ContainsKey('crash.patch_ledger') -and $last['crash.patch_ledger'].status -eq 'started') {
        $rows += Get-PatchLedgerRow $sc ([string]$last['crash.patch_ledger'].detail) $launch.CrashCheck
    }

    if ($sc -eq 'record') {
        $isHarvestOnly = [bool](Get-Prop $launch 'HarvestOnly' $false)
        $isWatchOnly = [bool](Get-Prop $launch 'WatchOnly' $false)
        $t = @($launch.Traces) | Where-Object { $_ -and $_.Length -gt 16 } | Select-Object -First 1
        if ($t) {
            $rows += New-Row $sc 'record.file' 'PASS' ("{0} ({1:N0} KB) in {2}" -f $t.Name, ($t.Length / 1KB), $launch.Dir)
        } elseif ($isHarvestOnly) {
            $rows += New-Row $sc 'record.file' 'SKIP' 'harvest-only mode: no stack trace recorded'
        } elseif ($isWatchOnly) {
            $rows += New-Row $sc 'record.file' 'SKIP' 'watch-only mode: no stack trace recorded'
        } else {
            $rows += New-Row $sc 'record.file' 'FAIL' 'no trace file was written'
        }
        if ($isWatchOnly) {
            if ($last.ContainsKey('record.live')) {
                if ($last['record.live'].status -ne 'FAIL') {
                    $rows += New-Row $sc 'record.live' ([string]$last['record.live'].status) ([string]$last['record.live'].detail)
                }
            } else {
                $rows += New-Row $sc 'record.live' 'FAIL' 'the live watchpoint pipe never started'
            }
        }
        $hs = [int](Get-Prop $launch 'HarvestSeconds' 0)
        $h = @(Get-Prop $launch 'Harvests' @()) | Where-Object { $_ -and $_.Length -gt 16 } | Select-Object -First 1
        if ($h) {
            $rows += New-Row $sc 'record.harvest_file' 'PASS' ("{0} ({1:N0} KB) in {2}" -f $h.Name, ($h.Length / 1KB), $launch.Dir)
        } elseif ($isHarvestOnly) {
            $rows += New-Row $sc 'record.harvest_file' 'FAIL' "no harvest file was written (harvest starts $hs s after the first frame)"
        } elseif ($hs -gt 0) {
            $rows += New-Row $sc 'record.harvest_file' 'WARN' "no harvest file: it starts $hs s after the first frame, so the game may have closed first (play longer, or lower -HarvestSeconds)"
        }
        if ([bool](Get-Prop $launch 'ExpectOsEvents' $false)) {
            $oe = @(Get-Prop $launch 'OsEvents' @()) | Where-Object { $_ -and $_.Length -gt 16 } | Select-Object -First 1
            if ($oe) {
                $rows += New-Row $sc 'record.os_events_file' 'PASS' ("{0} ({1:N0} KB) in {2}" -f $oe.Name, ($oe.Length / 1KB), $launch.Dir)
            } else {
                $rows += New-Row $sc 'record.os_events_file' 'WARN' 'no os-events file: it is written when the play script ends or the game exits normally'
            }
            # The core's verdict on the labels (a FAIL is already listed above).
            if ($last.ContainsKey('record.os_events') -and $last['record.os_events'].status -ne 'FAIL') {
                $rows += New-Row $sc 'record.os_events' ([string]$last['record.os_events'].status) ([string]$last['record.os_events'].detail)
            }
        }
        $rows += Get-AiSessionRows $sc $last ([bool](Get-Prop $launch 'AiSession' $false)) @(Get-Prop $launch 'Frames' @()) ([string]$launch.Dir)
    }

    if ($sc -eq 'full' -or $sc -eq 'late-boot') {
        $shut = @($lines | Where-Object { $_.type -eq 'shutdown' }).Count -gt 0
        $rows += New-Row $sc 'exit.shutdown' $(if ($shut) { 'PASS' } else { 'WARN' }) $(if ($shut) { 'the ExitProcess hook ran the shutdown' } else { "no shutdown line ($($launch.Close)): the game may end without ExitProcess" })
    }
    return , $rows
}

# Rows of an AI session (-AiSession), and of the pictures a recording took. A FAIL the
# core wrote is already listed with the failures outside its case list.
function Get-AiSessionRows([string]$sc, $last, [bool]$aiSession, $frames, [string]$dir) {
    $rows = @()
    if ($aiSession) {
        if (-not $last.ContainsKey('record.session')) {
            $rows += New-Row $sc 'record.session' 'FAIL' 'the core never started the AI session: the game ended before the recording''s own checks were done, or the test core is older than this harness'
        } elseif ($last['record.session'].status -eq 'started') {
            $rows += New-Row $sc 'record.session' 'WARN' 'the game closed before the AI ended the session; the trace up to then is kept'
        } elseif ($last['record.session'].status -ne 'FAIL') {
            $rows += New-Row $sc 'record.session' ([string]$last['record.session'].status) ([string]$last['record.session'].detail)
        }
        if ($last.ContainsKey('record.screenshot') -and $last['record.screenshot'].status -notin @('FAIL', 'started')) {
            $rows += New-Row $sc 'record.screenshot' ([string]$last['record.screenshot'].status) ([string]$last['record.screenshot'].detail)
        }
    }
    $pictures = @($frames | Where-Object { $_ })
    if ($pictures.Count -gt 0) {
        $kb = ($pictures | Measure-Object -Property Length -Sum).Sum / 1KB
        $rows += New-Row $sc 'record.pictures' 'PASS' ("{0} pictures ({1:N0} KB) in {2}; they show the game, so they stay on this PC" -f $pictures.Count, $kb, (Join-Path $dir 'frames'))
    }
    return , $rows
}

# What each check means, for the HTML report (same wording as README.txt).
$CheckTitles = @{
    'launch'              = 'How the game ended (done, crashed as planned, or a timeout)'
    'run_start'           = 'The test core wrote its first line'
    'plan.read'           = 'The core found the plan for this launch'
    'boot.proxy'          = 'Which proxy path loaded the core'
    'gate.stage0'         = "The safety gate's verdict at startup"
    'build.identity'      = 'SHA-256, file version and Steam build of the game EXE'
    'crashwatch.start'    = 'The crash watcher session started'
    'hooks.swapchain'     = 'The DXGI swapchain-creation hooks went in'
    'hooks.files'         = 'The CreateFileW hook went in'
    'boot.stage1'         = 'Stage 1 ran at the first Present, after the gate re-check'
    'crashwatch.watcher'  = 'The watcher process is running'
    'files.redirect'      = 'A file the core opens is swapped by the file hook'
    'seh.guarded_call'    = 'A guarded call returns its value and catches a panic'
    'present.frames'      = 'Frames ticked through the Present hook'
    'files.game_opens'    = "The game's own file opens went through the hook"
    'exit.shutdown'       = 'The ExitProcess hook ran when the game closed (WARN if not)'
    'crash.guarded_fault' = 'The crash report names the test core as the owner'
    'crash.patch_ledger'  = "The crash report's patched_rvas.json lists one patch of each hook mechanism (dummy host only; SKIP elsewhere)"
    'primitives.session'  = 'A runtime session over the loaded EXE; a foreign detour leaves its domain usable; a hook through the session works (dummy host only)'
    'primitives.call_site' = 'A call-site hook goes in and out 10,000 times while another thread calls through it; a call across a cache line is refused (dummy host only)'
    'primitives.vtable_copy' = "One object's vtable copy keeps typeid and dynamic_cast; restoring over a new object is refused (dummy host only)"
    'primitives.slot_guards' = 'Two slot guards on one read-only vtable from two threads; the page ends read-only (dummy host only)'
    'gate.nothing_hooked' = 'After the gate refused, nothing was hooked'
    'record.started'      = 'The background recorder started'
    'record.sampling'     = 'The recorder finds game functions on thread stacks and writes windows'
    'record.file'         = 'The trace file was copied to the run folder'
    'record.script'       = 'The play script ran to the end (SKIP without one)'
    'record.harvest'      = 'The in-process harvest of the running game finished (counts only)'
    'record.live'         = 'The live link for the MCP live_* tools (value scans, watchpoints) is open while recording'
    'record.harvest_file' = 'The harvest file (strings, names, call edges; no code) was copied to the run folder'
    'record.os_events'    = 'Saves and loads seen in the save folders, and the functions they point at (dummy host: the known save and load functions are found and the decoy is not)'
    'record.os_events_file' = 'The operating-system labels (function RVAs at each save, load and other file open) were copied to the run folder'
    'record.session'      = 'AI session (-AiSession): the AI or the time limit ended it, with how many plays and pictures (WARN if the game closed first)'
    'record.screenshot'   = 'AI session: one check picture of the game window (SKIP when the game was not in front)'
    'record.pictures'     = 'The pictures of the recording were copied to the frames folder in the run folder (they show the game: private)'
}

function ConvertTo-ReportHtml($meta, $rows, [string]$gameName) {
    # One self-contained page: verdict banner, counts, then a table per scenario.
    # Rows hold only IDs, statuses and short reasons, so the page is safe to share.
    $enc = { param($s) [System.Net.WebUtility]::HtmlEncode([string]$s) }
    $count = { param($st) @($rows | Where-Object { $_.status -eq $st }).Count }
    $ok = $meta.verdict -eq 'PASS'
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append(@"
<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Sledgehammer self-test: $(& $enc $gameName) $(& $enc $meta.verdict)</title>
<style>
body{font-family:Segoe UI,system-ui,sans-serif;margin:2rem auto;max-width:960px;padding:0 1rem;color:#1b1b1f;background:#fafafa}
.banner{padding:1rem 1.25rem;border-radius:8px;color:#fff;font-size:1.4rem;font-weight:600}
.pass{background:#1f7a3f}.fail{background:#b3261e}
.sub{color:#555;margin:.5rem 0 1.5rem;font-size:.9rem}
h2{font-size:1.1rem;margin:1.75rem 0 .5rem}
table{border-collapse:collapse;width:100%;background:#fff}
th,td{text-align:left;padding:.4rem .6rem;border-bottom:1px solid #e3e3e8;vertical-align:top;font-size:.9rem}
th{background:#f0f0f4}
td.s{font-weight:600;white-space:nowrap}
.PASS{color:#1f7a3f}.FAIL{color:#b3261e}.WARN{color:#8a5a00}.SKIP{color:#555}
tr.FAIL td{background:#fdecea}
code{font-size:.85em}
</style></head><body>
<div class="banner $(if ($ok) { 'pass' } else { 'fail' })">$(if ($ok) { 'PASSED' } else { 'FAILED' }): Sledgehammer self-test in $(& $enc $gameName)</div>
<div class="sub">run <code>$(& $enc $meta.run)</code> &middot; $(& $count 'PASS') passed, $(& $count 'FAIL') failed, $(& $count 'WARN') warnings, $(& $count 'SKIP') skipped &middot; exe <code>$(& $enc ([string]$meta.exe_sha256).Substring(0, [Math]::Min(12, ([string]$meta.exe_sha256).Length)))</code> &middot; core <code>$(& $enc ([string]$meta.core_sha256).Substring(0, [Math]::Min(12, ([string]$meta.core_sha256).Length)))</code></div>
"@)
    foreach ($sc in @($meta.scenarios)) {
        $mine = @($rows | Where-Object { $_.scenario -eq $sc })
        $bad = @($mine | Where-Object { $_.status -eq 'FAIL' }).Count
        [void]$sb.Append("<h2>$(& $enc $sc) <span class=`"$(if ($bad) { 'FAIL' } else { 'PASS' })`">$(if ($bad) { "$bad failed" } else { 'passed' })</span></h2>`n")
        [void]$sb.Append("<table><tr><th>Status</th><th>Check</th><th>Details</th></tr>`n")
        foreach ($r in $mine) {
            $title = $CheckTitles[[string]$r.id]
            $label = if ($title) { "<code>$(& $enc $r.id)</code><br>$(& $enc $title)" } else { "<code>$(& $enc $r.id)</code>" }
            [void]$sb.Append("<tr class=`"$(& $enc $r.status)`"><td class=`"s $(& $enc $r.status)`">$(& $enc $r.status)</td><td>$label</td><td>$(& $enc $r.detail)</td></tr>`n")
        }
        [void]$sb.Append("</table>`n")
    }
    [void]$sb.Append("<p class=`"sub`">PASS: the check passed. FAIL: it failed. WARN: worth a look, does not fail the run. SKIP: could not run here. Paste summary.txt from this folder on the self-test issue; never attach crash reports.</p>`n</body></html>`n")
    return $sb.ToString()
}

function Find-TranscriptionPython {
    foreach ($name in 'py', 'python') {
        $cmd = Get-Command $name -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if (-not $cmd) { continue }
        $options = @()
        if ($name -eq 'py') { $options = @('-3') }
        try {
            $exe = & $cmd.Source @options -c 'import sys; sys.exit(1) if sys.version_info < (3,9) else print(sys.executable)' 2>$null
            if ($LASTEXITCODE -eq 0 -and $exe) { return $exe }
        } catch { continue }
    }
}

function Get-AudioTraceStart([string]$detail) {
    if ($detail -match '\btrace_start_ms=(\d+)(?=[\s,;)]|$)') { return [long]$Matches[1] }
}

function Initialize-WhisperPython {
    $venv = Join-Path $PSScriptRoot 'local\whisper-venv'
    $python = Join-Path $venv 'Scripts\python.exe'
    if (Test-Path -LiteralPath $python) {
        try {
            & $python -c 'import faster_whisper' 2>$null
            if ($LASTEXITCODE -eq 0) { return $python }
        } catch { } # Windows PowerShell can throw on redirected native stderr.
    } else {
        $base = Find-TranscriptionPython
        if (-not $base) { return }
        & $base -m venv $venv | Out-Host
        if ($LASTEXITCODE -ne 0) { throw 'Could not create the Whisper virtual environment.' }
    }
    Write-Step 'One-time download of faster-whisper and the first model (a few hundred MB total)'
    & $python -m pip install 'faster-whisper==1.2.1' | Out-Host
    if ($LASTEXITCODE -ne 0) { throw 'Could not install faster-whisper.' }
    return $python
}

function Invoke-RecordTranscription([string]$dir, [string]$nonce, [string]$binDir, [string]$detail,
                                    [string]$model, [switch]$NoTranscribe) {
    $id = 'record.transcribe'
    if ($NoTranscribe) { return New-Row record $id SKIP 'Disabled by -NoTranscribe.' }
    $progressText = ''
    try {
        $stem = Join-Path $dir $nonce
        $wav = "$stem.wav"
        if (-not (Test-Path -LiteralPath $wav -PathType Leaf)) { return New-Row record $id SKIP 'No archived WAV.' }
        $python = Initialize-WhisperPython
        if (-not $python) {
            return New-Row record $id SKIP 'Install Python 3.9+ from python.org and enable the launcher or add python to PATH.'
        }
        $srt = "$stem.srt"
        Write-Step "Transcribing locally with $model (downloads the model on first use)"
        & $python -X utf8 (Join-Path $PSScriptRoot 'transcribe.py') $wav --model $model --out $srt | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'Whisper transcription failed.' }
        $cues = @(Select-String -LiteralPath $srt -Pattern '^\d+:\d\d:\d\d,\d{3} --> ').Count
        $progressText = "$cues cues transcribed. "

        if (Test-Path -LiteralPath "$stem.audio.json") {
            $timing = @('--audio-sync', "$stem.audio.json")
        } else {
            $offset = Get-AudioTraceStart $detail
            if ($null -eq $offset) { throw 'Alignment skipped because audio sync and trace_start_ms are missing.' }
            $timing = @('--offset-ms', "$offset")
        }
        $discover = Join-Path $binDir 'sledgehammer-discover.exe'
        if (-not (Test-Path -LiteralPath $discover)) {
            $discover = Join-Path $PSScriptRoot 'tools\sledgehammer-discover.exe'
        }
        $json = Join-Path $dir 'narration-aligned.json'
        $html = Join-Path $dir 'narration.html'
        & $discover narration-align --trace "$stem.shtrace" --transcript $srt @timing --audio-wav $wav `
            --out-json $json --out-html $html | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'narration-align failed.' }
        $report = Get-Content -LiteralPath $json -Raw -Encoding UTF8 | ConvertFrom-Json
        return New-Row record $id PASS "$progressText$($report.segments.Count) segments aligned. $html"
    } catch {
        return New-Row record $id WARN "$progressText$($_.Exception.Message)"
    }
}

function Get-RunVerdict($rows) {
    $fail = @($rows | Where-Object { $_.status -eq 'FAIL' }).Count
    if ($fail -gt 0) { return 'FAIL' }
    return 'PASS'
}
