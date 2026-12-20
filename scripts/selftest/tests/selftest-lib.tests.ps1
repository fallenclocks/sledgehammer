# Tests for selftest-lib.ps1 that need no game and no Windows: profiles, the plan, the
# firewall rule logic and the evaluation of a launch. Run with:
#   pwsh -NoProfile -File scripts/selftest/tests/selftest-lib.tests.ps1
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '..\selftest-lib.ps1')

$script:failures = 0
$script:count = 0
function Assert-That([bool]$cond, [string]$what) {
    $script:count++
    if ($cond) { Write-Host "  ok   $what" }
    else { Write-Host "  FAIL $what" -ForegroundColor Red; $script:failures++ }
}

Write-Host 'local narration'
Assert-That ((Get-AudioTraceStart 'recording example (sidecar example.audio.json, trace_start_ms=245)') -eq 245) 'reads the audio start from the case detail'
Assert-That ((Get-AudioTraceStart 'trace_start_ms=0') -eq 0) 'zero is a valid offset'
Assert-That ($null -eq (Get-AudioTraceStart 'trace_start_ms=unknown')) 'missing timing stays unknown'
& {
    # Never access a developer's venv or download packages.
    function Initialize-WhisperPython { return $null }
    $dir = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString())
    try {
        New-Item -ItemType Directory -Path $dir | Out-Null
        $row = Invoke-RecordTranscription $dir sample $dir '' small.en
        Assert-That ($row.status -eq 'SKIP' -and $row.detail -match 'WAV') 'no archived WAV skips transcription'
        New-Item -ItemType File -Path (Join-Path $dir 'sample.wav') | Out-Null
        $row = Invoke-RecordTranscription $dir sample $dir '' small.en -NoTranscribe
        Assert-That ($row.status -eq 'SKIP' -and $row.detail -match 'NoTranscribe') 'opt-out skips even with a WAV'
        $row = Invoke-RecordTranscription $dir sample $dir '' small.en
        Assert-That ($row.status -eq 'SKIP' -and $row.detail -match 'Install Python') 'missing Python gives installation guidance'
    } finally {
        Remove-Item -LiteralPath $dir -Recurse -Force
    }
}

& {
    # Exercise the native argument lists without writing recordings or invoking tools.
    function Initialize-WhisperPython { 'Mock-Python' }
    function Mock-Python { if ($args[-3] -ne 'tiny.en') { throw 'wrong model' } }
    function Test-Path($LiteralPath, $PathType) {
        return ($LiteralPath -notlike '*.audio.json' -or $expected -eq '--audio-sync')
    }
    function Join-Path($path, $child) {
        if ($child -eq 'sledgehammer-discover.exe') { return 'Mock-Align' }
        return "$path/$child"
    }
    function Mock-Align {
        if ($args[0] -ne 'narration-align' -or $args[5] -ne $expected -or $args[6] -ne $value -or $args[7] -ne '--audio-wav') {
            throw "unexpected alignment arguments $args"
        }
    }
    function Select-String($LiteralPath, $Pattern) { 'cue' }
    function Get-Content($LiteralPath, [switch]$Raw, $Encoding) { '{"segments":[{},{}]}' }
    $LASTEXITCODE = 0
    $expected = '--offset-ms'
    $value = '0'
    $row = Invoke-RecordTranscription 'test folder' sample bin '' tiny.en
    Assert-That ($row.status -eq 'WARN' -and $row.detail -match 'trace_start_ms') 'missing timing keeps the transcript and warns'
    $row = Invoke-RecordTranscription 'test folder' sample bin 'trace_start_ms=0' tiny.en
    Assert-That ($row.status -eq 'PASS' -and $row.detail -match '1 cues transcribed. 2 segments aligned') 'fallback passes zero and reports both counts'
    $expected = '--audio-sync'
    $value = 'test folder/sample.audio.json'
    $row = Invoke-RecordTranscription 'test folder' sample bin 'trace_start_ms=100' tiny.en
    Assert-That ($row.status -eq 'PASS') 'sidecar takes priority over the audio case'
}

Write-Host 'local crash reports'
$reportTest = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString())
try {
    $scratch = New-Item -ItemType Directory -Path (Join-Path $reportTest 'scratch') -Force
    $run = New-Item -ItemType Directory -Path (Join-Path $reportTest 'run')
    $name = 'crash_report_test.zip'
    Set-Content -LiteralPath (Join-Path $scratch.FullName $name) -Value 'synthetic'
    $check = Copy-LaunchCrashReport 'record' 'done' -1073741819 $scratch.FullName $run.FullName
    Assert-That (Test-Path -LiteralPath (Join-Path $run.FullName $name)) 'a crash during normal close keeps its report locally'
    Assert-That ($null -eq $check) 'unexpected reports do not trigger crash scenario checks'
} finally {
    Remove-Item -LiteralPath $reportTest -Recurse -Force
}

Write-Host 'profiles'
$gamesDir = Join-Path $PSScriptRoot '..\games'
foreach ($name in @('cyberpunk', 'rdr2', 'dummy', 'custom')) {
    $p = Import-GameProfile $gamesDir $name
    Assert-That ($p.LiveFrames -gt 0) "$name has LiveFrames"
    Assert-That ($p.FaultAfterFrames -lt $p.LiveFrames) "$name faults before LiveFrames would end the run"
    Assert-That ($p.LaunchVia -eq 'exe' -or $p.SteamAppId -match '^\d+$') "$name has a Steam app ID or launches its EXE"
}
Assert-That (-not (Import-GameProfile $gamesDir 'cyberpunk').RequireFirewallBlock) 'cyberpunk does not'
$rdr2 = Import-GameProfile $gamesDir 'rdr2'
Assert-That ($rdr2.SteamMode -eq 'online') 'rdr2 runs with Steam online'
Assert-That (@($rdr2.HelperProcesses) -contains 'PlayRDR2' -and $rdr2.SettleSeconds -ge 10) 'rdr2 waits for PlayRDR2 and settles between launches'
$cp = Import-GameProfile $gamesDir 'cyberpunk'
Assert-That ($cp.SteamMode -eq 'recommended' -and $cp.ExitWaitSeconds -gt 0 -and $cp.CloseSeconds -gt 0) 'profiles get the between-launch defaults'
$fake = @{ ProcessName = 'sh-selftest-no-such-process'; HelperProcesses = @() }
Assert-That (@(Wait-GameExit $fake 0).Count -eq 0) 'Wait-GameExit returns at once when nothing runs'
$threw = $false
try { Import-GameProfile $gamesDir 'nope' | Out-Null } catch { $threw = $true }
Write-Host 'profiles by path'
# A framework's profile lives outside this folder, may carry keys only its own harness
# reads, and may override keys for this harness under Sledgehammer = @{ ... }.
$extDir = Join-Path ([System.IO.Path]::GetTempPath()) ("sh-profile-test-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $extDir | Out-Null
try {
    $extFile = Join-Path $extDir 'Fable-Test.psd1'
    Set-Content -LiteralPath $extFile -Encoding utf8 -Value @'
@{
    Name = 'A framework game'; SteamAppId = '123'; ExeRel = 'Game.exe'; LaunchVia = 'steam'
    Timeouts = @{ StartSeconds = 1; NoBootSeconds = 1; NoFramesSeconds = 1; HangSeconds = 1; TotalMinutes = 1; CrashWaitSeconds = 1 }
    FrameBudgets = @{ live_frames = 2400 }
    SaveArg = '-save'
    FaultAfterFrames = 300
    Sledgehammer = @{ Stage1FallbackSeconds = 600; LiveFrames = 1500 }
}
'@
    $ext = Import-GameProfileFile $extFile
    Assert-That ($ext.Key -eq 'fable-test') 'a profile by path is named by its file, in lower case'
    Assert-That ($ext.LiveFrames -eq 1500 -and $ext.Stage1FallbackSeconds -eq 600) 'Sledgehammer = @{ } overrides for this harness'
    Assert-That (-not $ext.ContainsKey('Sledgehammer')) 'the override table is folded in'
    Assert-That ($ext.SaveArg -eq '-save' -and $ext.SteamMode -eq 'recommended') 'keys for another harness are kept and defaults still apply'
    $ext2File = Join-Path $extDir 'plain.psd1'
    Set-Content -LiteralPath $ext2File -Encoding utf8 -Value "@{ Name = 'x'; ExeRel = 'x.exe'; LaunchVia = 'exe'; Timeouts = @{ StartSeconds = 1; NoBootSeconds = 1; NoFramesSeconds = 1; HangSeconds = 1; TotalMinutes = 1; CrashWaitSeconds = 1 } }"
    Assert-That ((Import-GameProfileFile $ext2File).LiveFrames -eq 1200) 'LiveFrames defaults to 1200'
    $badFile = Join-Path $extDir 'late.psd1'
    Set-Content -LiteralPath $badFile -Encoding utf8 -Value "@{ Name = 'x'; ExeRel = 'x.exe'; LaunchVia = 'exe'; LiveFrames = 100; FaultAfterFrames = 100; Timeouts = @{ StartSeconds = 1; NoBootSeconds = 1; NoFramesSeconds = 1; HangSeconds = 1; TotalMinutes = 1; CrashWaitSeconds = 1 } }"
    $threw = $false
    try { Import-GameProfileFile $badFile | Out-Null } catch { $threw = $true }
    Assert-That $threw 'a profile that would fault after its run ends is refused'
    $threw = $false
    try { Import-GameProfileFile (Join-Path $extDir 'missing.psd1') | Out-Null } catch { $threw = $true }
    Assert-That $threw 'a missing profile path stops the run'
    $txtFile = Join-Path $extDir 'x.txt'
    Set-Content -LiteralPath $txtFile -Value '@{}'
    $threw = $false
    try { Import-GameProfileFile $txtFile | Out-Null } catch { $threw = $true }
    Assert-That $threw 'only .psd1 files are read'
} finally {
    Remove-Item -LiteralPath $extDir -Recurse -Force
}

Write-Host 'save folders'
$saves = Import-GameProfileFile (Join-Path $PSScriptRoot 'dummy-saves.psd1')
Assert-That ($saves.Key -eq 'dummy-saves' -and @($saves.Args) -contains '--save-every') 'the save-fixture profile loads by path'
$gameDir = if ($IsLinux -or $IsMacOS) { '/games/dummy' } else { 'C:\Games\dummy' }
$saves.SaveDirsResolved = Resolve-SaveDirs $saves $gameDir
Assert-That (@($saves.SaveDirsResolved).Count -eq 1 -and $saves.SaveDirsResolved[0].StartsWith($gameDir)) '{GameDir} expands in SaveDirs'
$recPlan = New-Plan $saves 'record' 'abc' 'dummy-dx12-host.exe' 60
Assert-That (@($recPlan.record_save_dirs).Count -eq 1) 'the record plan names the save folders'
$fullPlan = New-Plan $saves 'full' 'abc' 'dummy-dx12-host.exe'
Assert-That (-not $fullPlan.Contains('record_save_dirs')) 'other scenarios get no save folders'
$todo = @{ SaveDirs = @('TODO: where saves go', 'relative\saves', '{GameDir}\saves') }
Assert-That (@(Resolve-SaveDirs $todo $gameDir).Count -eq 1) 'TODO and relative save folders are left out'
$plainPlan = New-Plan (Import-GameProfile $gamesDir 'dummy') 'record' 'abc' 'x.exe' 60
Assert-That (-not $plainPlan.Contains('record_save_dirs')) 'a profile without SaveDirs gets no labels'

Write-Host 'report'
$rmeta = [ordered]@{ run = 'r1'; verdict = 'FAIL'; scenarios = @('full', 'late-boot'); exe_sha256 = 'abcdef0123456789'; core_sha256 = '0123' }
$rrows = @(
    (New-Row 'full' 'present.frames' 'PASS' '1200 ticks'),
    (New-Row 'late-boot' 'launch' 'FAIL' 'exited-early <x>'),
    (New-Row 'late-boot' 'exit.shutdown' 'WARN' 'no shutdown line')
)
$html = ConvertTo-ReportHtml $rmeta $rrows 'Red Dead Redemption 2'
Assert-That ($html -match 'FAILED: Sledgehammer self-test in Red Dead Redemption 2') 'the report shows the verdict'
Assert-That ($html -match '1 passed, 1 failed, 1 warnings') 'the report counts the checks'
Assert-That ($html -match 'exited-early &lt;x&gt;' -and $html -notmatch '<x>') 'the report escapes details'
Assert-That ($html -match 'Frames ticked through the Present hook') 'the report explains known checks'
Assert-That (($html -split '<table>').Count -eq 3) 'one table per scenario'
Assert-That $threw 'an unknown profile stops the run'

Write-Host 'engine-pack hazards'
$packDirs = @((Join-Path $PSScriptRoot '..\..\..\packs'))
$cp = Import-GameProfile $gamesDir 'cyberpunk'
$warn = @(Use-PackHazards $cp $packDirs)
Assert-That ($cp.PackFile -like '*redengine4.json') 'cyberpunk finds its engine pack in the repository'
Assert-That ($warn.Count -eq 1 -and $warn[0] -like 'other-mod-loaders:*') 'a warn hazard is printed'
Assert-That (-not $cp.RequireFirewallBlock -and -not $cp.RefuseDiscoveryProbes) 'cyberpunk keeps recording'
Assert-That ($null -eq (Get-ScenarioRefusal $cp @('record'))) 'cyberpunk may record'
$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("sh-pack-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path $tmp | Out-Null
try {
    $pack = Get-Content -LiteralPath (Join-Path $packDirs[0] 'redengine4.json') -Raw | ConvertFrom-Json
    $pack.hazards = @(
        [pscustomobject]@{ id = 'probes-off'; titles = @('cyberpunk2077'); effect = 'refuse_discovery_probes'; reason = 'test reason'; origin = 'own' },
        [pscustomobject]@{ id = 'offline'; titles = @('*'); effect = 'require_firewall_block'; reason = 'test'; origin = 'own' }
    )
    $pack | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath (Join-Path $tmp 'strict.json')
    $p = Import-GameProfile $gamesDir 'cyberpunk'
    $p.EnginePack = 'strict.json'
    Use-PackHazards $p @($tmp) | Out-Null
    $why = Get-ScenarioRefusal $p @('record')
    Assert-That ($why -like '*does not run the record scenario*hazard probes-off: test reason*') 'a profile whose pack refuses discovery probes cannot start a recording, and says why'
    Assert-That ($null -eq (Get-ScenarioRefusal $p @('full', 'crash'))) 'it still runs the gate scenarios'
    Assert-That ($p.RequireFirewallBlock) 'require_firewall_block turns on the firewall check'
    $plan = New-Plan $p 'full' 'abc' 'x.exe'
    Assert-That ($plan.refuse_discovery_probes -eq $true) 'the plan tells the core'
    $q = Import-GameProfile $gamesDir 'cyberpunk'
    $q.EnginePack = 'strict.json'; $q.PackTitle = 'some-new-game'
    Use-PackHazards $q @($tmp) | Out-Null
    Assert-That ((Get-ScenarioRefusal $q @('record')) -like '*unlisted-title*') 'an unlisted title refuses discovery probes'
    $pack.hazards = @([pscustomobject]@{ id = 'nothing'; titles = @('*'); effect = 'refuse_all'; reason = 'no'; origin = 'own' })
    $pack | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath (Join-Path $tmp 'all.json')
    $r = Import-GameProfile $gamesDir 'cyberpunk'; $r.EnginePack = 'all.json'
    $threw = $false; try { Use-PackHazards $r @($tmp) | Out-Null } catch { $threw = $true }
    Assert-That $threw 'refuse_all stops the run'
    $pack.hazards = @([pscustomobject]@{ id = 'odd'; titles = @('*'); effect = 'maybe'; reason = 'no'; origin = 'own' })
    $pack | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath (Join-Path $tmp 'odd.json')
    $r = Import-GameProfile $gamesDir 'cyberpunk'; $r.EnginePack = 'odd.json'
    $threw = $false; try { Use-PackHazards $r @($tmp) | Out-Null } catch { $threw = $true }
    Assert-That $threw 'an unknown effect stops the run'
    # A framework's layout: <repo>/engine-packs/x.json and <repo>/scripts/selftest/games/x.psd1.
    $fw = Join-Path $tmp 'framework'
    $fwGames = Join-Path $fw 'scripts/selftest/games'
    New-Item -ItemType Directory -Force -Path $fwGames, (Join-Path $fw 'engine-packs') | Out-Null
    Copy-Item -LiteralPath (Join-Path $tmp 'strict.json') -Destination (Join-Path $fw 'engine-packs/fw.json')
    Copy-Item -LiteralPath (Join-Path $gamesDir 'cyberpunk.psd1') -Destination (Join-Path $fwGames 'fwgame.psd1')
    $f = Import-GameProfileFile (Join-Path $fwGames 'fwgame.psd1'); $f.EnginePack = 'fw.json'
    Use-PackHazards $f @() | Out-Null
    Assert-That ($f.PackFile -like '*engine-packs*fw.json') "a framework profile finds its pack in an engine-packs folder above it"
    $r = Import-GameProfile $gamesDir 'cyberpunk'; $r.EnginePack = 'missing.json'
    $threw = $false; try { Use-PackHazards $r @($tmp) | Out-Null } catch { $threw = $true }
    Assert-That $threw 'a missing pack stops the run'
} finally {
    Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
}
$d = Import-GameProfile $gamesDir 'dummy'
Assert-That (@(Use-PackHazards $d $packDirs).Count -eq 0 -and -not $d.PackFile) 'a profile without a pack is unchanged'

Write-Host 'plan'
$dummy = Import-GameProfile $gamesDir 'dummy'
$plan = New-Plan $dummy 'gate-refusal' 'abc' 'dummy-dx12-host.exe'
Assert-That ($plan.simulate_anti_cheat_module -eq 'kernel32.dll') 'gate-refusal names kernel32.dll'
Assert-That ($plan.exe -eq 'dummy-dx12-host.exe') 'the plan names the EXE'
Assert-That ($plan.expect_game_opens -eq $false) 'dummy expects no game file opens'
$full = New-Plan $dummy 'full' 'abc' 'x.exe'
Assert-That (-not $full.Contains('simulate_anti_cheat_module')) 'full simulates nothing'
$json = $full | ConvertTo-Json | ConvertFrom-Json
Assert-That ($json.live_frames -eq 300 -and $json.scenario -eq 'full') 'the plan serialises'
Assert-That (-not $full.Contains('record_seconds')) 'full records nothing'
$rec = New-Plan $dummy 'record' 'abc' 'x.exe' 600
Assert-That ($rec.record_seconds -eq 600 -and $rec.record_window_ms -eq 100) 'record sets its time limit and window'
Assert-That (-not $rec.Contains('play_script')) 'no play script unless given'
$scripted = New-Plan $dummy 'record' 'abc' 'x.exe' 600 'C:\scripts\jump.json'
Assert-That ($scripted.play_script -eq 'play.json' -and $scripted.play_start_now -eq $false) 'a play script is installed as play.json and waits for Pause'
$rows = Get-LaunchRows ([pscustomobject]@{ Scenario = 'record'; Outcome = 'done'; ExitCode = 0; Note = ''; Close = ''; Lines = @(); CrashCheck = $null; Dir = 'x'; Traces = @() })
Assert-That (@($rows | Where-Object { $_.id -eq 'record.file' -and $_.status -eq 'FAIL' }).Count -eq 1) 'a record run without a trace fails record.file'
Assert-That (@($rows | Where-Object { $_.id -eq 'record.harvest_file' }).Count -eq 0) 'no harvest row when no harvest was asked for'
$harvested = New-Plan $dummy 'record' 'abc' 'x.exe' 600 '' $false 120
Assert-That ($harvested.record_harvest_seconds -eq 120) 'the harvest delay goes into the plan'
$repeated = New-Plan $dummy 'record' 'abc' 'x.exe' 600 '' $false 120 600
Assert-That ($repeated.record_harvest_every_seconds -eq 600) 'the harvest interval goes into the plan'
$rows = Get-LaunchRows ([pscustomobject]@{ Scenario = 'record'; Outcome = 'done'; ExitCode = 0; Note = ''; Close = ''; Lines = @(); CrashCheck = $null; Dir = 'x'; Traces = @(); Harvests = @(); HarvestSeconds = 120 })
Assert-That (@($rows | Where-Object { $_.id -eq 'record.harvest_file' -and $_.status -eq 'WARN' }).Count -eq 1) 'a missing harvest file warns'

Write-Host 'AI session'
Assert-That (-not $rec.Contains('ai_session')) 'a recording is not an AI session unless asked'
$ai = New-Plan $dummy 'record' 'abc' 'x.exe' 600 '' $false 0 0 $true
Assert-That ($ai.ai_session -eq $true -and $ai.record_seconds -eq 600 -and -not $ai.Contains('play_script')) 'the AI session plan sets ai_session and keeps the time limit'
Assert-That (-not (New-Plan $dummy 'full' 'abc' 'x.exe' 0 '' $false 0 0 $true).Contains('ai_session')) 'other scenarios never get ai_session'
Assert-That ((Get-AiSessionNotice 20) -match 'Press Pause' -and (Get-AiSessionNotice 20) -match 'after 20 min') 'the notice names the hold key and the time limit'
Assert-That (-not (Test-AiSessionOver $null)) 'no session case yet: keep waiting'
Assert-That (-not (Test-AiSessionOver ([pscustomobject]@{ status = 'started' }))) 'a started session is still running'
Assert-That (Test-AiSessionOver ([pscustomobject]@{ status = 'PASS' })) 'an ended session ends the launch'
Assert-That (Test-AiSessionOver ([pscustomobject]@{ status = 'FAIL' })) 'a session that could not start ends the launch'
function SessionLaunch($cases, $frames = @()) {
    $lines = @([pscustomobject]@{ type = 'run_start'; cases = @() })
    foreach ($c in $cases) { $lines += [pscustomobject]@{ type = 'case'; id = $c[0]; status = $c[1]; detail = $c[2] } }
    return [pscustomobject]@{ Scenario = 'record'; Outcome = 'done'; ExitCode = 0; Note = ''; Close = ''; Lines = $lines; CrashCheck = $null; Dir = 'x'; Traces = @(); AiSession = $true; Frames = $frames }
}
$rows = Get-LaunchRows (SessionLaunch @(@('record.session', 'started', 'an AI may play'), @('record.screenshot', 'SKIP', 'no check picture: the game window is not in front'), @('record.session', 'PASS', 'the AI ended it after 3 plays and 4 pictures')))
Assert-That (@($rows | Where-Object { $_.id -eq 'record.session' -and $_.status -eq 'PASS' -and $_.detail -match '3 plays' }).Count -eq 1) 'an ended AI session is a PASS row with its counts'
Assert-That (@($rows | Where-Object { $_.id -eq 'record.screenshot' -and $_.status -eq 'SKIP' }).Count -eq 1) 'the check picture row keeps its status'
Assert-That (@($rows | Where-Object { $_.id -eq 'record.pictures' }).Count -eq 0) 'no pictures row without pictures'
$rows = Get-LaunchRows (SessionLaunch @(, @('record.session', 'started', 'an AI may play')))
Assert-That (@($rows | Where-Object { $_.id -eq 'record.session' -and $_.status -eq 'WARN' }).Count -eq 1) 'a game closed before the session ended warns'
$rows = Get-LaunchRows (SessionLaunch @(, @('record.session', 'FAIL', 'the live link is not open')))
Assert-That (@($rows | Where-Object { $_.id -eq 'record.session' }).Count -eq 1 -and @($rows | Where-Object { $_.id -eq 'record.session' })[0].status -eq 'FAIL') 'a session that could not start is one FAIL row'
$rows = Get-LaunchRows (SessionLaunch @())
Assert-That (@($rows | Where-Object { $_.id -eq 'record.session' -and $_.status -eq 'FAIL' -and $_.detail -match 'never started' }).Count -eq 1) 'a core that never mentions the session fails it'
$plainRows = Get-LaunchRows ([pscustomobject]@{ Scenario = 'record'; Outcome = 'done'; ExitCode = 0; Note = ''; Close = ''; Lines = @(); CrashCheck = $null; Dir = 'x'; Traces = @() })
Assert-That (@($plainRows | Where-Object { $_.id -like 'record.session' -or $_.id -eq 'record.screenshot' -or $_.id -eq 'record.pictures' }).Count -eq 0) 'a recording without -AiSession gets no session rows'
& {
    $work = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString())
    try {
        $traces = Join-Path $work 'traces'; $launchDir = Join-Path $work 'launch'
        New-Item -ItemType Directory -Force -Path (Join-Path $traces 'frames'), $launchDir | Out-Null
        $none = Copy-LaunchPictures (Join-Path $work 'nowhere') $launchDir
        Assert-That ($none.Count -eq 0) 'no pictures folder copies nothing'
        Set-Content -LiteralPath (Join-Path $traces 'visual.jsonl') -Value '{"type":"frame"}'
        Set-Content -LiteralPath (Join-Path $traces 'frames/abc-000001-shot.jpg') -Value 'xx'
        Set-Content -LiteralPath (Join-Path $traces 'frames/abc-000002-map.jpg') -Value 'yyyy'
        Set-Content -LiteralPath (Join-Path $traces 'frames/notes.txt') -Value 'not a picture'
        $copied = Copy-LaunchPictures $traces $launchDir
        Assert-That ($copied.Count -eq 2) 'the pictures are copied, and only pictures'
        Assert-That ((Test-Path -LiteralPath (Join-Path $launchDir 'visual.jsonl')) -and (Test-Path -LiteralPath (Join-Path $launchDir 'frames/abc-000002-map.jpg'))) 'the list and the frames folder land in the launch folder'
        $rows = Get-LaunchRows (SessionLaunch @(, @('record.session', 'PASS', 'the AI ended it after 1 plays and 2 pictures')) $copied)
        Assert-That (@($rows | Where-Object { $_.id -eq 'record.pictures' -and $_.status -eq 'PASS' -and $_.detail -match '^2 pictures' -and $_.detail -match 'stay on this PC' }).Count -eq 1) 'the pictures row counts them and says they stay local'
    } finally {
        Remove-Item -LiteralPath $work -Recurse -Force
    }
}
$html = ConvertTo-ReportHtml ([ordered]@{ run = 'r'; verdict = 'PASS'; scenarios = @('record'); exe_sha256 = 'abcdef0123456789'; core_sha256 = '0123' }) @((New-Row 'record' 'record.session' 'PASS' 'the AI ended it after 3 plays and 4 pictures')) 'dummy'
Assert-That ($html -match 'AI session \(-AiSession\)') 'the report explains the AI session row'

Write-Host 'Autopilot profile'
# The dummy host as the game of the Autopilot live run (dummy-autopilot.psd1, passed by
# path): shown, with --money, and presenting for the whole of a ten-minute session.
$auto = Import-GameProfileFile (Join-Path $PSScriptRoot 'dummy-autopilot.psd1')
$autoArgs = @($auto.Args)
function Get-AutoArg([string]$flag) {
    $i = [array]::IndexOf($autoArgs, $flag)
    if ($i -lt 0) { return $null }
    return $autoArgs[$i + 1]
}
Assert-That ($auto.Key -eq 'dummy-autopilot' -and $auto.LaunchVia -eq 'exe' -and $autoArgs -contains '--show') 'the Autopilot profile loads by path and shows the host'
Assert-That ((Get-AutoArg '--mode') -eq 'present' -and (Get-AutoArg '--money') -eq '4321') 'it starts the host presenting, with --money 4321'
Assert-That (([int](Get-AutoArg '--frames')) * ([int](Get-AutoArg '--frame-ms')) -ge 10 * 60 * 1000) 'the host presents for at least ten minutes'
$autoPlan = New-Plan $auto 'record' 'abc' 'dummy-dx12-host.exe' 600 '' $false 0 0 $true
Assert-That ($autoPlan.ai_session -eq $true -and $autoPlan.record_seconds -eq 600 -and $autoPlan.expect_game_opens -eq $false) 'a ten-minute AI session plan for it expects no game file opens'

Write-Host 'firewall'
$exe = 'C:\Games\FH6\ForzaHorizon6.exe'
$rule = @{ Enabled = $true; Direction = 'Outbound'; Action = 'Block'; Program = $exe; Profiles = @('Any')
    Protocol = 'Any'; RemoteAddress = 'Any'; LocalAddress = 'Any'; InterfaceType = 'Any'; Service = 'Any' }
$state = @{ Available = $true; Error = ''; Rules = @($rule); ActiveProfiles = @('Private'); ProfileEnabled = @{ Private = $true } }
if ($IsLinux -or $IsMacOS) {
    # GetFullPath doesn't know drive letters off Windows; compare the logic only.
    $exe = '/games/fh6/ForzaHorizon6.exe'; $rule.Program = $exe
}
Assert-That ((Test-FirewallBlock @($exe) $state).Ok) 'a full block rule passes'
$narrow = $rule.Clone(); $narrow.RemoteAddress = '10.0.0.0/8'
Assert-That (-not (Test-FirewallBlock @($exe) @{ Available = $true; Rules = @($narrow); ActiveProfiles = @('Private'); ProfileEnabled = @{ Private = $true } }).Ok) 'a narrowed rule fails'
$off = @{ Available = $true; Rules = @($rule); ActiveProfiles = @('Public'); ProfileEnabled = @{ Public = $false } }
Assert-That (-not (Test-FirewallBlock @($exe) $off).Ok) 'a firewall that is off fails'
Assert-That (-not (Test-FirewallBlock @($exe) @{ Available = $false; Error = 'x' }).Ok) 'an unreadable firewall fails closed'
$disabled = $rule.Clone(); $disabled.Enabled = $false
Assert-That (-not (Test-FirewallBlock @($exe) @{ Available = $true; Rules = @($disabled); ActiveProfiles = @(); ProfileEnabled = @{ Domain = $true; Private = $true; Public = $true } }).Ok) 'a disabled rule fails'

Write-Host 'exit codes'
Assert-That (Test-CrashExitCode ([int64]3221225477)) '0xC0000005 is a crash'
Assert-That (-not (Test-CrashExitCode 0)) '0 is not a crash'
Assert-That ((Format-ExitCode ([int64]3221225477)) -eq '0xC0000005') 'exit codes print as hex'

Write-Host 'results file'
$tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("sh-selftest-" + [guid]::NewGuid().ToString('N') + '.jsonl')
Write-Utf8 $tmp ('{"type":"heartbeat","frame":1,"nonce":"old"}' + "`n" + '{"type":"run_start","cases":[],"nonce":"new"}' + "`n" + 'not json' + "`n" + '{"type":"done","frame":2,"nonce":"new"}' + "`n")
$mine = Select-Launch (Read-JsonLines $tmp) 'new'
Assert-That ($mine.Count -eq 2) 'a launch reads back its own lines from the file'
Assert-That ($mine[0].type -eq 'run_start' -and $mine[1].type -eq 'done') 'in order, skipping bad lines'
Assert-That ((Select-Launch (Read-JsonLines $tmp) 'none').Count -eq 0) 'another nonce reads nothing'
Assert-That ((Select-Launch (Read-JsonLines (Join-Path $tmp 'missing')) 'new').Count -eq 0) 'a missing file reads nothing'
Remove-Item -LiteralPath $tmp

Write-Host 'evaluation'
function Lines([string[]]$json) { return , (ConvertFrom-JsonLines ($json -join "`n")) }
$fullLines = Lines @(
    '{"type":"run_start","scenario":"full","cases":["plan.read","boot.proxy","present.frames","files.game_opens"],"nonce":"n"}',
    '{"type":"case","id":"plan.read","status":"PASS","detail":"full","nonce":"n"}',
    '{"type":"case","id":"boot.proxy","status":"PASS","detail":"iat","nonce":"n"}',
    '{"type":"case","id":"present.frames","status":"PASS","detail":"300 ticks","nonce":"n"}',
    '{"type":"case","id":"files.game_opens","status":"SKIP","detail":"0 opens","nonce":"n"}',
    '{"type":"heartbeat","frame":30,"nonce":"n"}',
    '{"type":"done","frame":300,"nonce":"n"}',
    '{"type":"shutdown","frame":900,"nonce":"n"}'
)
$rows = Get-LaunchRows ([pscustomobject]@{ Scenario = 'full'; Outcome = 'done'; ExitCode = 0; Note = ''; Close = 'already exited'; Lines = $fullLines; CrashCheck = $null })
Assert-That ((Get-RunVerdict $rows) -eq 'PASS') 'a clean full run passes'
Assert-That (@($rows | Where-Object { $_.id -eq 'exit.shutdown' -and $_.status -eq 'PASS' }).Count -eq 1) 'the shutdown line is checked'
Assert-That (@($rows | Where-Object { $_.id -eq 'files.game_opens' -and $_.status -eq 'SKIP' }).Count -eq 1) 'a skipped case stays skipped'

$missing = Lines @(
    '{"type":"run_start","scenario":"full","cases":["plan.read","boot.stage1"],"nonce":"n"}',
    '{"type":"case","id":"plan.read","status":"PASS","detail":"","nonce":"n"}',
    '{"type":"case","id":"runtime.panic","status":"FAIL","detail":"the tick callback panicked","nonce":"n"}'
)
$rows = Get-LaunchRows ([pscustomobject]@{ Scenario = 'full'; Outcome = 'hang'; ExitCode = $null; Note = ''; Close = 'killed'; Lines = $missing; CrashCheck = $null })
Assert-That ((Get-RunVerdict $rows) -eq 'FAIL') 'a hung run fails'
Assert-That (@($rows | Where-Object { $_.id -eq 'boot.stage1' -and $_.status -eq 'FAIL' }).Count -eq 1) 'a case with no result fails'
Assert-That (@($rows | Where-Object { $_.id -eq 'runtime.panic' }).Count -eq 1) 'failures outside the case list are reported'
Assert-That (@($rows | Where-Object { $_.id -eq 'exit.shutdown' -and $_.status -eq 'WARN' }).Count -eq 1) 'a missing shutdown line only warns'

$crashLines = Lines @(
    '{"type":"run_start","scenario":"crash","cases":["plan.read","crash.guarded_fault"],"nonce":"n"}',
    '{"type":"case","id":"plan.read","status":"PASS","detail":"","nonce":"n"}',
    '{"type":"case","id":"crash.guarded_fault","status":"started","detail":"faulting on purpose","nonce":"n"}'
)
$good = @{ Owner = 'sledgehammer_selftest'; Site = 'deliberate_fault'; Status = 'guarded_fault'; DumpBytes = 4096; Error = '' }
$rows = Get-LaunchRows ([pscustomobject]@{ Scenario = 'crash'; Outcome = 'crashed'; ExitCode = [int64]3221225477; Note = ''; Close = ''; Lines = $crashLines; CrashCheck = $good })
Assert-That ((Get-RunVerdict $rows) -eq 'PASS') 'an attributed crash passes'
$bad = $good.Clone(); $bad.Owner = 'unknown'; $bad.Status = 'unhandled_fault'
$rows = Get-LaunchRows ([pscustomobject]@{ Scenario = 'crash'; Outcome = 'crashed'; ExitCode = [int64]3221225477; Note = ''; Close = ''; Lines = $crashLines; CrashCheck = $bad })
Assert-That ((Get-RunVerdict $rows) -eq 'FAIL') 'an unattributed crash fails'
$rows = Get-LaunchRows ([pscustomobject]@{ Scenario = 'crash'; Outcome = 'crashed'; ExitCode = [int64]3221225477; Note = ''; Close = ''; Lines = $crashLines; CrashCheck = $null })
Assert-That ((Get-RunVerdict $rows) -eq 'FAIL') 'a crash with no report fails'
$rows = Get-LaunchRows ([pscustomobject]@{ Scenario = 'crash'; Outcome = 'done'; ExitCode = 0; Note = ''; Close = ''; Lines = $crashLines; CrashCheck = $good })
Assert-That ((Get-RunVerdict $rows) -eq 'FAIL') 'a crash run that exits cleanly fails'

$ledgerLines = Lines @(
    '{"type":"run_start","scenario":"crash","cases":["plan.read","crash.patch_ledger","crash.guarded_fault"],"nonce":"n"}',
    '{"type":"case","id":"plan.read","status":"PASS","detail":"","nonce":"n"}',
    '{"type":"case","id":"crash.patch_ledger","status":"started","detail":"expect inline_prologue@0x1230 rdata_vtable_slot@0x5008","nonce":"n"}',
    '{"type":"case","id":"crash.guarded_fault","status":"started","detail":"faulting on purpose","nonce":"n"}'
)
$ledgerJson = '{"schema":"sledgehammer.patch-ledger/1","entries":[{"target_rva":"0x1230","mechanism":"inline_prologue","state":"enabled"},{"target_rva":null,"mechanism":"inline_prologue","state":"enabled"},{"target_rva":"0x5008","mechanism":"rdata_vtable_slot","state":"enabled"}]}'
$withLedger = $good.Clone(); $withLedger.Ledger = ($ledgerJson | ConvertFrom-Json)
$rows = Get-LaunchRows ([pscustomobject]@{ Scenario = 'crash'; Outcome = 'crashed'; ExitCode = [int64]3221225477; Note = ''; Close = ''; Lines = $ledgerLines; CrashCheck = $withLedger })
Assert-That ((Get-RunVerdict $rows) -eq 'PASS') 'a crash report that lists every patch passes'
Assert-That (@($rows | Where-Object { $_.id -eq 'crash.patch_ledger' -and $_.status -eq 'PASS' }).Count -eq 1) 'the ledger is judged from the report'
$disabled = $good.Clone(); $disabled.Ledger = ($ledgerJson.Replace('"0x5008","mechanism":"rdata_vtable_slot","state":"enabled"', '"0x5008","mechanism":"rdata_vtable_slot","state":"disabled"') | ConvertFrom-Json)
$rows = Get-LaunchRows ([pscustomobject]@{ Scenario = 'crash'; Outcome = 'crashed'; ExitCode = [int64]3221225477; Note = ''; Close = ''; Lines = $ledgerLines; CrashCheck = $disabled })
Assert-That (@($rows | Where-Object { $_.id -eq 'crash.patch_ledger' -and $_.status -eq 'FAIL' -and $_.detail -like '*rdata_vtable_slot@0x5008*' }).Count -eq 1) 'a patch the report does not list as enabled fails'
$rows = Get-LaunchRows ([pscustomobject]@{ Scenario = 'crash'; Outcome = 'crashed'; ExitCode = [int64]3221225477; Note = ''; Close = ''; Lines = $ledgerLines; CrashCheck = $good })
Assert-That (@($rows | Where-Object { $_.id -eq 'crash.patch_ledger' -and $_.status -eq 'FAIL' }).Count -eq 1) 'a report without patched_rvas.json fails the ledger check'
$skipLines = Lines @(
    '{"type":"run_start","scenario":"crash","cases":["plan.read","crash.patch_ledger","crash.guarded_fault"],"nonce":"n"}',
    '{"type":"case","id":"plan.read","status":"PASS","detail":"","nonce":"n"}',
    '{"type":"case","id":"crash.patch_ledger","status":"SKIP","detail":"no primitives fixtures","nonce":"n"}',
    '{"type":"case","id":"crash.guarded_fault","status":"started","detail":"faulting on purpose","nonce":"n"}'
)
$rows = Get-LaunchRows ([pscustomobject]@{ Scenario = 'crash'; Outcome = 'crashed'; ExitCode = [int64]3221225477; Note = ''; Close = ''; Lines = $skipLines; CrashCheck = $good })
Assert-That ((Get-RunVerdict $rows) -eq 'PASS') 'a game without the fixtures skips the ledger check'
Assert-That (@($rows | Where-Object { $_.id -eq 'crash.patch_ledger' -and $_.status -eq 'SKIP' }).Count -eq 1) 'the skip is reported'

$rows = Get-LaunchRows ([pscustomobject]@{ Scenario = 'gate-refusal'; Outcome = 'no-boot'; ExitCode = 0; Note = ''; Close = ''; Lines = (Lines @()); CrashCheck = $null })
Assert-That (@($rows | Where-Object { $_.id -eq 'run_start' -and $_.status -eq 'FAIL' }).Count -eq 1) 'a core that never wrote fails'

$harvestOnlyLines = Lines @(
    '{"type":"run_start","scenario":"record","cases":["plan.read","record.started","present.frames","record.sampling","record.script"],"nonce":"n"}',
    '{"type":"case","id":"plan.read","status":"PASS","detail":"record","nonce":"n"}',
    '{"type":"case","id":"record.started","status":"PASS","detail":"harvest-only mode","nonce":"n"}',
    '{"type":"case","id":"present.frames","status":"PASS","detail":"1200 ticks","nonce":"n"}',
    '{"type":"case","id":"record.sampling","status":"SKIP","detail":"harvest-only mode","nonce":"n"}',
    '{"type":"case","id":"record.script","status":"SKIP","detail":"harvest-only mode","nonce":"n"}',
    '{"type":"case","id":"record.harvest","status":"PASS","detail":"pass 1","nonce":"n"}',
    '{"type":"done","frame":1200,"nonce":"n"}',
    '{"type":"shutdown","frame":1200,"nonce":"n"}'
)
$fakeHarvest = [pscustomobject]@{ Name = 'harvest-n.json'; Length = 4096 }
$rows = Get-LaunchRows ([pscustomobject]@{ Scenario = 'record'; Outcome = 'done'; ExitCode = 0; Note = ''; Close = 'wm_close'; Lines = $harvestOnlyLines; CrashCheck = $null; Dir = 'd'; Traces = @(); Harvests = @($fakeHarvest); HarvestSeconds = 15; HarvestOnly = $true })
Assert-That ((Get-RunVerdict $rows) -eq 'PASS') 'a harvest-only run without a trace passes when harvest file is present'
Assert-That (@($rows | Where-Object { $_.id -eq 'record.file' -and $_.status -eq 'SKIP' }).Count -eq 1) 'harvest-only skips record.file'
Assert-That (@($rows | Where-Object { $_.id -eq 'record.harvest_file' -and $_.status -eq 'PASS' }).Count -eq 1) 'harvest-only reports harvest file pass'
$rowsMissing = Get-LaunchRows ([pscustomobject]@{ Scenario = 'record'; Outcome = 'done'; ExitCode = 0; Note = ''; Close = 'wm_close'; Lines = $harvestOnlyLines; CrashCheck = $null; Dir = 'd'; Traces = @(); Harvests = @(); HarvestSeconds = 15; HarvestOnly = $true })
Assert-That ((Get-RunVerdict $rowsMissing) -eq 'FAIL') 'a harvest-only run without a harvest file fails'

$watchOnlyLines = Lines @(
    '{"type":"run_start","scenario":"record","cases":["plan.read","record.started","present.frames","record.sampling","record.script"],"nonce":"n"}',
    '{"type":"case","id":"plan.read","status":"PASS","detail":"record","nonce":"n"}',
    '{"type":"case","id":"record.live","status":"PASS","detail":"\\\\.\\pipe\\sledgehammer-live open","nonce":"n"}',
    '{"type":"case","id":"record.started","status":"PASS","detail":"watch-only mode","nonce":"n"}',
    '{"type":"case","id":"present.frames","status":"PASS","detail":"600 ticks","nonce":"n"}',
    '{"type":"case","id":"record.sampling","status":"SKIP","detail":"watch-only mode","nonce":"n"}',
    '{"type":"case","id":"record.script","status":"SKIP","detail":"watch-only mode","nonce":"n"}',
    '{"type":"done","frame":600,"nonce":"n"}',
    '{"type":"shutdown","frame":600,"nonce":"n"}'
)
$rowsWatch = Get-LaunchRows ([pscustomobject]@{ Scenario = 'record'; Outcome = 'done'; ExitCode = 0; Note = ''; Close = 'already exited'; Lines = $watchOnlyLines; CrashCheck = $null; Dir = 'd'; Traces = @(); Harvests = @(); HarvestSeconds = 0; HarvestOnly = $false; WatchOnly = $true })
Assert-That ((Get-RunVerdict $rowsWatch) -eq 'PASS') 'a watch-only run without a trace passes when record.live passed'
Assert-That (@($rowsWatch | Where-Object { $_.id -eq 'record.file' -and $_.status -eq 'SKIP' }).Count -eq 1) 'watch-only skips record.file'
Assert-That (@($rowsWatch | Where-Object { $_.id -eq 'record.live' -and $_.status -eq 'PASS' }).Count -eq 1) 'watch-only reports record.live pass'
$rowsWatchMissingLive = Get-LaunchRows ([pscustomobject]@{ Scenario = 'record'; Outcome = 'done'; ExitCode = 0; Note = ''; Close = 'already exited'; Lines = $harvestOnlyLines; CrashCheck = $null; Dir = 'd'; Traces = @(); Harvests = @(); HarvestSeconds = 0; HarvestOnly = $false; WatchOnly = $true })
Assert-That ((Get-RunVerdict $rowsWatchMissingLive) -eq 'FAIL') 'a watch-only run without record.live fails'
Assert-That (@($rowsWatchMissingLive | Where-Object { $_.id -eq 'record.live' -and $_.status -eq 'FAIL' }).Count -eq 1) 'watch-only flags missing record.live as FAIL'

$watchAiLines = Lines @(
    '{"type":"run_start","scenario":"record","cases":["plan.read","record.started","present.frames","record.sampling","record.script"],"nonce":"n"}',
    '{"type":"case","id":"plan.read","status":"PASS","detail":"record","nonce":"n"}',
    '{"type":"case","id":"record.live","status":"PASS","detail":"\\\\.\\pipe\\sledgehammer-live open","nonce":"n"}',
    '{"type":"case","id":"record.started","status":"PASS","detail":"watch-only AI session","nonce":"n"}',
    '{"type":"case","id":"present.frames","status":"PASS","detail":"600 ticks","nonce":"n"}',
    '{"type":"case","id":"record.sampling","status":"SKIP","detail":"watch-only mode","nonce":"n"}',
    '{"type":"case","id":"record.script","status":"SKIP","detail":"no play script: an AI plays over the live link (watch-only)","nonce":"n"}',
    '{"type":"done","frame":600,"nonce":"n"}',
    '{"type":"case","id":"record.session","status":"started","detail":"an AI may play","nonce":"n"}',
    '{"type":"case","id":"record.session","status":"PASS","detail":"the AI ended it after 2 plays and 3 pictures","nonce":"n"}',
    '{"type":"shutdown","frame":700,"nonce":"n"}'
)
$rowsWatchAi = Get-LaunchRows ([pscustomobject]@{ Scenario = 'record'; Outcome = 'done'; ExitCode = 0; Note = ''; Close = 'wm_close'; Lines = $watchAiLines; CrashCheck = $null; Dir = 'd'; Traces = @(); Harvests = @(); HarvestSeconds = 0; HarvestOnly = $false; WatchOnly = $true; AiSession = $true; Frames = @() })
Assert-That ((Get-RunVerdict $rowsWatchAi) -eq 'PASS') 'a watch-only AI session passes without a trace when record.live and record.session pass'
Assert-That (@($rowsWatchAi | Where-Object { $_.id -eq 'record.file' -and $_.status -eq 'SKIP' }).Count -eq 1) 'watch-only AI session skips record.file'
Assert-That (@($rowsWatchAi | Where-Object { $_.id -eq 'record.session' -and $_.status -eq 'PASS' }).Count -eq 1) 'watch-only AI session reports record.session pass'

Write-Host ''
Write-Host "$($script:count - $script:failures) of $($script:count) passed"
if ($script:failures -gt 0) { exit 1 }
exit 0
