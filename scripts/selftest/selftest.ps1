<#
.SYNOPSIS
  Sledgehammer standalone self-test: puts Sledgehammer's proxy and test core into a
  game, launches it once per scenario, reads what the core reports, closes the game and
  removes everything it installed.

.DESCRIPTION
  Double-click Run-SelfTest.cmd (Cyberpunk 2077) or Run-SelfTest-RDR2.cmd instead of
  running this directly. Frameworks pass their own games' profiles with -GameProfile
  (fable-ext's Run-SledgehammerHarness-*.cmd for Fable and Forza Horizon 6). See
  README.txt.

  For each scenario the script:
    1. checks the PC is safe to test on (Steam offline, no other mods hooking the game,
       and for Forza Horizon 6 a firewall rule that blocks the game),
    2. installs version.dll and a scratch Sledgehammer folder next to the game EXE,
       with a plan for this launch,
    3. launches the game and watches the core's results file and its heartbeat,
    4. closes the game when the core says it is done (WM_CLOSE, then kills only the
       process it launched),
    5. removes everything it installed.
  Then it writes local\selftest\<run>\results.jsonl (one line per check) and
  summary.txt (safe to paste: IDs, statuses and short reasons only).

  Scenarios:
    full          boot through the proxy's early path: gate, build identity,
                  crashwatch, Present hook, file hook and redirect, guarded calls
    late-boot     the same, booted from the proxy's fallback thread
    crash         a guarded call faults on purpose; the crash report must name it
                  (in the dummy host, with one patch of each hook mechanism in place
                  that the report's patched_rvas.json must list)
    gate-refusal  kernel32.dll is added to the gate's anti-cheat list: the gate must
                  refuse at Stage 0 and nothing may be hooked
    primitives    not in the default run: boot, then prove the hook primitives
                  (runtime session, call-site hook, vtable copy, slot guards) on
                  fixtures only the dummy host has; elsewhere its checks are skipped
    record        not in the default run: boot, then keep a background recorder
                  sampling which game functions run while you play; quit the game
                  when done and the trace is copied to the run folder

  Nothing from the game is uploaded anywhere. Crash reports and logs stay in the run
  folder on this PC.

.PARAMETER Game
  Game profile shipped with the harness: the name of a file in the games folder next to
  this script (cyberpunk, rdr2, or dummy for CI).

.PARAMETER GameProfile
  Game profile by path: a .psd1 file anywhere, used instead of -Game. Frameworks keep
  their games' profiles next to their engine packs and pass them here (fable-ext:
  Fable and Forza Horizon 6). The file name, without .psd1, names the run.

.PARAMETER GameDir
  Game install folder. Found from Steam when omitted (required for the dummy profile).

.PARAMETER ExeRel
  Game EXE path inside GameDir, overriding the profile.

.PARAMETER BinDir
  Folder holding version.dll (or sledgehammer_proxy_dll.dll), sledgehammer_core.dll and
  sledgehammer-crashwatch.exe. Default: the bin folder next to this script.

.PARAMETER OutDir
  Where run folders go. Default: local\selftest next to this script.

.PARAMETER RecordMinutes
  Record scenario: stop recording after this many minutes (default 20). The game is
  closed if it is still running 3 minutes after that.

.PARAMETER PlayScript
  Record scenario: a play script (JSON, see README.txt) replayed into the game once it
  is running. The recorder stops and the game is closed when the script ends, so a
  long script can run unattended (overnight).

.PARAMETER HarvestSeconds
  Record scenario: this many seconds after the first frame (default 120), harvest the
  running game module (strings, names and call edges, no code) for the discovery tools.
  Games whose EXE is protected on disk show their real code only while running. 0 turns
  it off.

.PARAMETER HarvestEvery
  Record scenario: after the first harvest, harvest again every this many minutes and
  merge what each pass adds into the same file (code some protections decode only
  when first used shows up later). Default 0: once.

.PARAMETER PlayStartNow
  Start the play script as soon as the game is up instead of waiting for Pause.

.PARAMETER AiSession
  Record scenario: let an AI run the session. While the recording runs, an AI on this
  PC (through sledgehammer-mcp and the live link) may replay short play scripts into
  the game and take pictures of the game window. Input reaches the game only while its
  window is in front and a click only while the pointer is over it; Pause in the game
  holds the AI's input, and Pause again releases it. The game closes when the AI ends
  the session or after -RecordMinutes. Pictures go to the frames folder of the run
  folder and, like crash reports, stay on this PC. Not with -PlayScript.

.PARAMETER RecordAudio
  Record scenario: capture synchronized 16 kHz mono PCM16 microphone narration beside
  the trace (<nonce>.wav and <nonce>.audio.json). Skips cleanly when no input device
  is available.

.PARAMETER NoTranscribe
  Keep recorded audio without transcribing or aligning it.

.PARAMETER WhisperModel
  Local faster-whisper model name (default small.en).

.PARAMETER RecordStructure
  Record scenario: also emit a metadata-only sledgehammer.structure/2 batch during
  in-process harvest passes (<nonce>.structure.json).

.PARAMETER RecordAddressDb
  Record scenario: also build the address database from memory during in-process
  harvest passes (<nonce>.address-db.json, no code bytes, and its report
  <nonce>.address-db.report.json), for games whose code is scrambled on disk.

.PARAMETER RecordLiveRegistries
  Record scenario: also scan runtime-populated heap descriptor registries during
  in-process harvest passes (<nonce>.live-registries.json, zero code bytes).

.PARAMETER RecordSnapshot
  Record scenario: also run the tools for program files (types, self-names, classes,
  pieces) on the copy of each in-process harvest pass, and count which functions each pass
  could read (<nonce>.snapshot.json, counts without names, and
  <nonce>.snapshot.found.json, names and addresses without code). The list of types in the
  game's data goes to <nonce>.snapshot.data.json.

.PARAMETER HarvestPasses
  Record scenario: stop harvesting after this many passes. More than one needs
  -HarvestEvery. Default 0: one pass with -HarvestOnly, no limit without it.

.PARAMETER HarvestOnly
  Record scenario: single-boot dump-first harvest mode. Exits cleanly as soon as the
  in-process harvest (record.harvest) finishes, after one pass or -HarvestPasses, instead
  of waiting for a full recording session.

.PARAMETER WatchOnly
  Record scenario: lightweight live-watchpoint mode. Opens \\.\pipe\sledgehammer-live
  (memscan + DR0..=DR3 hardware watchpoints) without starting the 1 kHz stack sampler,
  preserving full FPS and avoiding VEH collisions in engines such as Unreal Engine 5.
  May be combined with -AiSession for hands-free AI visual/input watchpoint testing.

.PARAMETER LeaveOut
  Record scenario with -WatchOnly: parts of the core to run without, to find which one
  upsets a game: file-hooks, swapchain-hooks (the ExitProcess hook goes with them),
  exit-hook, crash-watcher, live-link. The safety gate always runs. Without
  swapchain-hooks there is no heartbeat, so the launch cannot pass; watch the game itself.

.PARAMETER RecordStructureMaxFunctions
  Record scenario: maximum functions included in the live structure harvest pass
  (default 5000).

.PARAMETER NoOpen
  Do not open report.html in the browser at the end (CI never opens it).
#>
[CmdletBinding()]
param(
    [ValidatePattern('^[a-z0-9-]+$')]
    [string]$Game = 'cyberpunk',
    [string]$GameProfile = '',
    [string]$GameDir = '',
    [string]$ExeRel = '',
    [ValidateSet('full', 'late-boot', 'crash', 'gate-refusal', 'record', 'primitives')]
    [string[]]$Scenario = @('full', 'late-boot', 'crash', 'gate-refusal'),
    [string]$BinDir = '',
    [string]$OutDir = '',
    [switch]$SkipOfflineCheck,
    [switch]$AllowOtherMods,
    [ValidateRange(1, 240)]
    [int]$RecordMinutes = 20,
    [string]$PlayScript = '',
    [switch]$PlayStartNow,
    [switch]$AiSession,
    [ValidateRange(0, 3600)]
    [int]$HarvestSeconds = 120,
    [ValidateRange(0, 240)]
    [int]$HarvestEvery = 0,
    [switch]$RecordAudio,
    [switch]$RecordStructure,
    [switch]$RecordAddressDb,
    [switch]$RecordLiveRegistries,
    [switch]$RecordSnapshot,
    [ValidateRange(0, 100)]
    [int]$HarvestPasses = 0,
    [switch]$HarvestOnly,
    [switch]$WatchOnly,
    [ValidateSet('file-hooks', 'swapchain-hooks', 'exit-hook', 'crash-watcher', 'live-link')]
    [string[]]$LeaveOut = @(),
    [ValidateRange(1, 50000)]
    [int]$RecordStructureMaxFunctions = 5000,
    [switch]$NoOpen,
    [switch]$NoTranscribe,
    [string]$WhisperModel = 'small.en'
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'selftest-lib.ps1')

$script:OrigNewPlan = (Get-Command -Name 'New-Plan' -CommandType Function).ScriptBlock
$script:OrigUninstallScratch = (Get-Command -Name 'Uninstall-Scratch' -CommandType Function).ScriptBlock
$script:RecordAudioEnabled = [bool]$RecordAudio
$script:RecordStructureEnabled = [bool]$RecordStructure
$script:RecordAddressDbEnabled = [bool]$RecordAddressDb
$script:RecordLiveRegistriesEnabled = [bool]$RecordLiveRegistries
$script:HarvestOnlyEnabled = [bool]$HarvestOnly
$script:RecordSnapshotEnabled = [bool]$RecordSnapshot
$script:HarvestPassesValue = [int]$HarvestPasses
$script:WatchOnlyEnabled = [bool]$WatchOnly
$script:LeaveOutParts = @($LeaveOut)
$script:RecordStructureMaxFunctionsValue = [int]$RecordStructureMaxFunctions
$script:ActiveRecordLaunchDir = ''
$script:PlanInstalledForLaunch = $false

function New-Plan($prof, [string]$scenario, [string]$nonce, [string]$exeName, [int]$recordSeconds = 0, [string]$playScript = '', [bool]$playStartNow = $false, [int]$harvestSeconds = 0, [int]$harvestEverySeconds = 0, [bool]$aiSession = $false) {
    $plan = & $script:OrigNewPlan $prof $scenario $nonce $exeName $recordSeconds $playScript $playStartNow $harvestSeconds $harvestEverySeconds $aiSession
    if ($scenario -eq 'record') {
        if ($script:RecordStructureEnabled) {
            $plan.record_structure = $true
            $plan.record_structure_max_functions = $script:RecordStructureMaxFunctionsValue
        }
        if ($script:RecordAudioEnabled) {
            $plan.record_audio = $true
        }
        if ($script:RecordAddressDbEnabled) {
            $plan.record_address_db = $true
        }
        if ($script:RecordLiveRegistriesEnabled) {
            $plan.record_live_registries = $true
        }
        if ($script:RecordSnapshotEnabled) {
            $plan.record_snapshot = $true
        }
        if ($script:HarvestPassesValue -gt 0) {
            $plan.record_harvest_passes = $script:HarvestPassesValue
        }
        if ($script:HarvestOnlyEnabled) {
            $plan.harvest_only = $true
        }
        if ($script:WatchOnlyEnabled) {
            $plan.watch_only = $true
        }
        if ($script:LeaveOutParts.Count -gt 0) {
            $plan.leave_out = @($script:LeaveOutParts)
        }
    }
    $script:PlanInstalledForLaunch = ($scenario -eq 'record')
    return $plan
}

function Uninstall-Scratch($paths) {
    if ($script:PlanInstalledForLaunch -and $script:ActiveRecordLaunchDir -and (Test-Path -LiteralPath $paths.Root)) {
        New-Item -ItemType Directory -Force -Path $script:ActiveRecordLaunchDir | Out-Null
        $harvestDir = Join-Path $paths.Root '_runtime\harvest'
        if (Test-Path -LiteralPath $harvestDir) {
            foreach ($pat in @('*.structure.json', '*.address-db.json', '*.address-db.report.json', '*.live-registries.json', '*.snapshot*.json')) {
                foreach ($f in @(Get-ChildItem -LiteralPath $harvestDir -Filter $pat -File -ErrorAction SilentlyContinue)) {
                    Copy-Item -LiteralPath $f.FullName -Destination (Join-Path $script:ActiveRecordLaunchDir $f.Name) -Force
                }
            }
        }
        $traceDir = Join-Path $paths.Root '_runtime\traces'
        if (Test-Path -LiteralPath $traceDir) {
            foreach ($pat in @('*.wav', '*.audio.json')) {
                foreach ($f in @(Get-ChildItem -LiteralPath $traceDir -Filter $pat -File -ErrorAction SilentlyContinue)) {
                    Copy-Item -LiteralPath $f.FullName -Destination (Join-Path $script:ActiveRecordLaunchDir $f.Name) -Force
                }
            }
        }
        $script:PlanInstalledForLaunch = $false
        $script:ActiveRecordLaunchDir = ''
    }
    & $script:OrigUninstallScratch $paths
}

if (-not $BinDir) { $BinDir = Join-Path $PSScriptRoot 'bin' }
if (-not $OutDir) { $OutDir = Join-Path $PSScriptRoot 'local\selftest' }

if ($GameProfile) {
    if ($PSBoundParameters.ContainsKey('Game')) { Stop-WithMessage 'Give -Game or -GameProfile, not both.' }
    $prof = Import-GameProfileFile $GameProfile
} else {
    $prof = Import-GameProfile (Join-Path $PSScriptRoot 'games') $Game
}
# The run folder and the results name the profile, whichever way it came.
$Game = $prof.Key
Write-Step "Sledgehammer self-test: $($prof.Name)"
foreach ($t in @($prof.Todo)) { Write-Warn2 "profile TODO: $t" }
$packDirs = @((Join-Path $PSScriptRoot 'packs'), (Join-Path $PSScriptRoot '..\..\packs'))
foreach ($w in @(Use-PackHazards $prof $packDirs)) { Write-Warn2 "engine pack hazard $w" }
if ($prof.PackFile) { Write-Ok "engine pack: $($prof.PackFile) (title $($prof.PackTitle))" }

if ($PlayScript) {
    if (-not ($Scenario -contains 'record')) { Stop-WithMessage '-PlayScript goes with -Scenario record.' }
    if (-not (Test-Path -LiteralPath $PlayScript)) { Stop-WithMessage "Play script not found: $PlayScript" }
    $PlayScript = (Resolve-Path -LiteralPath $PlayScript).Path
}
if ($AiSession) {
    if (-not ($Scenario -contains 'record')) { Stop-WithMessage '-AiSession goes with -Scenario record.' }
    if ($PlayScript) { Stop-WithMessage '-AiSession and -PlayScript do not go together: in an AI session the AI sends its own input.' }
}
if ($RecordAudio -and -not ($Scenario -contains 'record')) {
    Stop-WithMessage '-RecordAudio goes with -Scenario record.'
}
if ($RecordStructure -and -not ($Scenario -contains 'record')) {
    Stop-WithMessage '-RecordStructure goes with -Scenario record.'
}
if ($RecordAddressDb -and -not ($Scenario -contains 'record')) {
    Stop-WithMessage '-RecordAddressDb goes with -Scenario record.'
}
if ($RecordLiveRegistries -and -not ($Scenario -contains 'record')) {
    Stop-WithMessage '-RecordLiveRegistries goes with -Scenario record.'
}
if ($RecordSnapshot -and -not ($Scenario -contains 'record')) {
    Stop-WithMessage '-RecordSnapshot goes with -Scenario record.'
}
if ($HarvestPasses -gt 1 -and $HarvestEvery -eq 0) {
    Stop-WithMessage '-HarvestPasses above 1 needs -HarvestEvery.'
}
if ($HarvestOnly -and -not ($Scenario -contains 'record')) {
    Stop-WithMessage '-HarvestOnly goes with -Scenario record.'
}
if ($HarvestOnly -and $HarvestSeconds -eq 0) {
    Stop-WithMessage '-HarvestOnly requires -HarvestSeconds > 0.'
}
if ($WatchOnly -and -not ($Scenario -contains 'record')) {
    Stop-WithMessage '-WatchOnly goes with -Scenario record.'
}
if ($LeaveOut.Count -gt 0 -and (-not $WatchOnly -or $AiSession)) {
    Stop-WithMessage '-LeaveOut goes with -Scenario record -WatchOnly, without -AiSession.'
}
if ($WatchOnly -and $HarvestOnly) {
    Stop-WithMessage '-WatchOnly and -HarvestOnly do not go together.'
}
if ($WatchOnly -and $PlayScript) {
    Stop-WithMessage '-WatchOnly and -PlayScript do not go together.'
}
if ($RecordAddressDb -and $HarvestSeconds -eq 0) {
    Write-Warn2 '-RecordAddressDb has no effect when -HarvestSeconds is 0.'
}
if ($RecordLiveRegistries -and $HarvestSeconds -eq 0) {
    Write-Warn2 '-RecordLiveRegistries has no effect when -HarvestSeconds is 0.'
}
if ($RecordSnapshot -and $HarvestSeconds -eq 0) {
    Write-Warn2 '-RecordSnapshot has no effect when -HarvestSeconds is 0.'
}
if ($RecordStructure -and $HarvestSeconds -eq 0) {
    Write-Warn2 '-RecordStructure has no effect when -HarvestSeconds is 0.'
}
$refusal = Get-ScenarioRefusal $prof $Scenario
if ($refusal) { Stop-WithMessage $refusal }
$bins = Find-BundleBinaries $BinDir

# Find the game.
$steamRoot = $null
if ($prof.LaunchVia -eq 'steam') { $steamRoot = Get-SteamRoot }
if (-not $GameDir) {
    $GameDir = Find-SteamGame $steamRoot ([string]$prof.SteamAppId)
    if (-not $GameDir) { Stop-WithMessage "Could not find $($prof.Name) in Steam. Run again with -GameDir `"<install folder>`"." }
}
if (-not (Test-Path -LiteralPath $GameDir)) { Stop-WithMessage "Game folder not found: $GameDir" }
$GameDir = (Resolve-Path -LiteralPath $GameDir).Path
$prof.SaveDirsResolved = Resolve-SaveDirs $prof $GameDir
$rel = Resolve-GameExe $prof $GameDir $(if ($ExeRel) { $ExeRel } else { [string]$prof.ExeRel })
Set-ProfileExe $prof $rel
$exePath = Join-Path $GameDir $rel
$exeDir = Split-Path $exePath
Write-Ok "game EXE: $exePath"

# Safety checks before anything is installed.
Write-Step 'Checking the PC is safe to test on'
if ($prof.LaunchVia -eq 'steam' -and $prof.SteamMode -eq 'online') {
    Write-Ok "Steam can stay online for $($prof.Name) (its launcher validates the game online)"
} elseif ($prof.LaunchVia -eq 'steam' -and -not $SkipOfflineCheck) {
    $st = Test-SteamOffline $steamRoot
    if ($st.Offline) { Write-Ok 'Steam is in offline mode' }
    else { Write-Warn2 "Could not confirm Steam is offline ($($st.Detail)). Steam menu > Go Offline is recommended." }
}
$others = Find-OtherMods $prof $GameDir $exeDir
if ($others.Count -gt 0) {
    $list = ($others | ForEach-Object { "  - $_" }) -join "`n"
    if ($AllowOtherMods) { Write-Warn2 "other mods are installed (results may be spoiled):`n$list" }
    else { Stop-WithMessage "Other mods are installed in the game folder ($($prof.OtherModHint)):`n$list`nMove them out for the run, or pass -AllowOtherMods." }
} else { Write-Ok 'no other mods found' }
foreach ($c in (Test-SettingsChecks $prof)) {
    switch ($c.Status) {
        'ok' { Write-Ok "setting checked: $($c.File)" }
        'wrong' { Stop-WithMessage $c.Message }
        'missing' { Write-Warn2 "settings file not found, not checked: $($c.File)" }
    }
}
if ($prof.RequireFirewallBlock) {
    # No switch skips this: the firewall rule is the safety gate for this game.
    $fwExes = @($exePath) + @(@($prof.FirewallBlockAlso) | Where-Object { $_ -and -not (Test-Todo $_) } | ForEach-Object { Join-Path $GameDir $_ })
    $fw = Test-FirewallBlock $fwExes (Get-FirewallState)
    if (-not $fw.Ok) {
        Stop-WithMessage ("$($prof.Name) is tested offline only, and Windows Firewall does not block it yet:`n" +
            (($fw.Problems | ForEach-Object { "  - $_" }) -join "`n") + "`n" + (Get-FirewallFixText $prof $fwExes))
    }
    Write-Ok "Windows Firewall blocks $($prof.Name) from the network"
}
$paths = Get-InstallPaths $exeDir
Assert-CanInstall $paths $prof
if ($prof.CrashReporterHint -and ($Scenario -contains 'crash')) { Write-Warn2 $prof.CrashReporterHint }

# Run.
$runId = '{0}-{1}' -f (Get-Date -Format 'yyyyMMdd-HHmmss'), $Game
$runDir = Join-Path $OutDir $runId
New-Item -ItemType Directory -Force -Path $runDir | Out-Null
$ctx = @{ Profile = $prof; ExePath = $exePath; SteamRoot = $steamRoot; Paths = $paths; Bins = $bins; RunDir = $runDir; RecordMinutes = $RecordMinutes; PlayScript = $PlayScript; PlayStartNow = [bool]$PlayStartNow; HarvestSeconds = $HarvestSeconds; HarvestEvery = $HarvestEvery; AiSession = [bool]$AiSession; HarvestOnly = [bool]$HarvestOnly; WatchOnly = [bool]$WatchOnly }
$rows = @()
try {
    foreach ($sc in $Scenario) {
        Write-Step "Scenario: $sc"
        $script:PlanInstalledForLaunch = $false
        $script:ActiveRecordLaunchDir = $(if ($sc -eq 'record') { Join-Path $runDir $sc } else { '' })
        $launch = Invoke-Launch $ctx $sc
        $launchRows = Get-LaunchRows $launch
        foreach ($r in $launchRows) {
            switch ($r.status) {
                'PASS' { Write-Ok "$($r.id): $($r.detail)" }
                'FAIL' { Write-Bad "$($r.id): $($r.detail)" }
                default { Write-Warn2 "$($r.id) [$($r.status)]: $($r.detail)" }
            }
        }
        if ($sc -eq 'record') {
            $audioCase = @($launch.Lines | Where-Object { $_.type -eq 'case' -and $_.id -eq 'record.audio' }) | Select-Object -Last 1
            if ($audioCase) {
                switch ($audioCase.status) {
                    'PASS' { Write-Ok "record.audio: $($audioCase.detail)" }
                    'FAIL' { Write-Bad "record.audio: $($audioCase.detail)" }
                    default { Write-Warn2 "record.audio [$($audioCase.status)]: $($audioCase.detail)" }
                }
            }
            if (Test-Path -LiteralPath $launch.Dir) {
                foreach ($extra in @(Get-ChildItem -LiteralPath $launch.Dir -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -like '*.structure.json' -or $_.Name -like '*.wav' -or $_.Name -like '*.audio.json' -or $_.Name -like '*.os-events.json' })) {
                    Write-Ok ("archived: {0} ({1:N0} KB)" -f $extra.Name, ($extra.Length / 1KB))
                }
            }
        }
        $rows += $launchRows
        if ($sc -eq 'record' -and $RecordAudio) {
            $detail = if ($audioCase) { $audioCase.detail } else { '' }
            $result = Invoke-RecordTranscription $launch.Dir $launch.Nonce $BinDir $detail $WhisperModel -NoTranscribe:$NoTranscribe
            $rows += $result
            if ($result.status -eq 'PASS') { Write-Ok "record.transcribe: $($result.detail)" }
            else { Write-Warn2 "record.transcribe [$($result.status)]: $($result.detail)" }
        }
    }
} finally {
    Uninstall-Scratch $paths
}

# Report.
$verdict = Get-RunVerdict $rows
$meta = [ordered]@{
    type      = 'run'
    run       = $runId
    game      = $Game
    verdict   = $verdict
    scenarios = @($Scenario)
    exe_sha256 = (Get-FileHash -LiteralPath $exePath -Algorithm SHA256).Hash.ToLowerInvariant()
    core_sha256 = (Get-FileHash -LiteralPath $bins.Core -Algorithm SHA256).Hash.ToLowerInvariant()
}
$out = @(($meta | ConvertTo-Json -Compress -Depth 4))
foreach ($r in $rows) {
    $out += ([ordered]@{ type = 'check'; game = $Game; scenario = $r.scenario; id = $r.id; status = $r.status; detail = $r.detail } | ConvertTo-Json -Compress)
}
Write-Utf8 (Join-Path $runDir 'results.jsonl') (($out -join "`n") + "`n")

$fails = @($rows | Where-Object { $_.status -eq 'FAIL' })
$summary = @("Sledgehammer self-test: $($prof.Name), $verdict", "run $runId, scenarios $($Scenario -join ', ')",
    "$(@($rows | Where-Object { $_.status -eq 'PASS' }).Count) passed, $($fails.Count) failed, $(@($rows | Where-Object { $_.status -eq 'WARN' }).Count) warnings, $(@($rows | Where-Object { $_.status -eq 'SKIP' }).Count) skipped")
foreach ($r in $rows | Where-Object { $_.status -ne 'PASS' }) { $summary += "  $($r.status) $($r.scenario) $($r.id): $($r.detail)" }
Write-Utf8 (Join-Path $runDir 'summary.txt') (($summary -join "`r`n") + "`r`n")

$reportPath = Join-Path $runDir 'report.html'
Write-Utf8 $reportPath (ConvertTo-ReportHtml $meta $rows $prof.Name)

Write-Step "Done: $verdict"
$summary | ForEach-Object { Write-Host "    $_" }
Write-Host "    report:  $reportPath"
Write-Host "    results: $(Join-Path $runDir 'results.jsonl')"
if (-not $NoOpen -and -not $env:CI) {
    try { Start-Process -FilePath $reportPath } catch { Write-Warn2 "could not open the report: $($_.Exception.Message)" }
}
if ($verdict -ne 'PASS') { exit 1 }
exit 0
