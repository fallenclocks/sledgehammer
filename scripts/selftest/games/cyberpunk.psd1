# Ported from fable-ext: scripts/selftest/games/cyberpunk.psd1 @ 430dff0
# Sledgehammer self-test profile: Cyberpunk 2077 (Steam, REDengine, DX12).
#
# What it proves for Sledgehammer: the proxy chain in a game that replaces the
# unhandled-exception filter and catches faults around its render loop (crash capture
# must still name the owner), and Present hooks with frame generation on an AMD GPU.
@{
    Name          = 'Cyberpunk 2077'
    SteamAppId    = '1091500'
    ExeRel        = 'bin\x64\Cyberpunk2077.exe'
    # Through Steam: Cyberpunk2077.exe started on its own hands over to Steam and exits.
    LaunchVia     = 'steam'
    Args          = @('--launcher-skip', '-skipStartScreen')

    # REDengine 4 pack (packs/redengine4.json): its hazards bind before every run.
    EnginePack    = 'redengine4.json'
    PackTitle     = 'cyberpunk2077'

    # Files other Cyberpunk mod tools drop into the game folder. Any of them can hook
    # DX12 or the loader and would spoil the results.
    OtherModFiles = @(
        'bin\x64\winmm.dll', 'bin\x64\dxgi.dll', 'bin\x64\d3d12.dll', 'bin\x64\d3d11.dll',
        'bin\x64\dinput8.dll', 'bin\x64\global.ini', 'bin\x64\ReShade.ini', 'bin\x64\reshade-shaders',
        'bin\x64\plugins\cyber_engine_tweaks', 'red4ext', 'engine\tools\scc.exe.bak'
    )
    OtherModDirsNonEmpty = @('archive\pc\mod', 'r6\scripts', 'r6\tweaks')
    # Cyberpunk ships empty mod folders holding only a placeholder.
    IgnoreInModDirs      = @('.stub')
    OtherModHint         = 'Cyber Engine Tweaks, RED4ext, ReShade and redscript'
    VersionDllOwnerHint  = 'Cyber Engine Tweaks'

    CrashReporterHint = "If Cyberpunk's own crash reporter window pops up, close it without sending."

    Timeouts = @{
        StartSeconds     = 120   # Steam has started the game process
        NoBootSeconds    = 180   # first result line from the core
        NoFramesSeconds  = 420   # first heartbeat (first frames through the Present hook)
        HangSeconds      = 90    # heartbeats stopped
        TotalMinutes     = 15
        CrashWaitSeconds = 120   # after the deliberate fault starts, wait this long for the game to die
    }
    # Frames ticked after Stage 1 before the full and late-boot runs are done (about
    # 20 s at 60 fps), and the tick on which the crash run faults.
    LiveFrames       = 1200
    FaultAfterFrames = 300
    # A first launch after an update compiles shaders before the first Present.
    Stage1FallbackSeconds = 300
}
