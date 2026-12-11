# Ported from fable-ext: scripts/selftest/games/rdr2.psd1 @ 430dff0
# Sledgehammer self-test profile: Red Dead Redemption 2 (Steam, RAGE, DX12, Story Mode).
#
# Known from backlot's live runs on retail Steam RDR2: app ID 1174180, RDR2.exe in the
# install root, started with steam.exe -applaunch 1174180 (Steam starts PlayRDR2.exe and
# the Rockstar Games Launcher, which starts RDR2.exe), and a version.dll proxy in the
# install root loads. The plan names RDR2.exe, so the core stays passive in the
# launcher processes that load the same proxy.
@{
    Name          = 'Red Dead Redemption 2'
    SteamAppId    = '1174180'
    ExeRel        = 'RDR2.exe'
    # Through Steam, the way players start it. The Rockstar Games Launcher opens first
    # and must be signed in once beforehand (it has its own offline mode after that).
    LaunchVia     = 'steam'
    Args          = @()
    # With Steam offline the launcher can fail with "couldn't validate the game offline"
    # even after an online sign-in, so RDR2 runs with Steam online (Story Mode only;
    # the self-test never touches Red Dead Online).
    SteamMode     = 'online'

    # RDR2 takes a while to close, and Steam's PlayRDR2.exe stays until it has. A launch
    # started before both are gone gets stuck, so wait for them and then settle.
    HelperProcesses = @('PlayRDR2')
    CloseSeconds    = 60
    ExitWaitSeconds = 300
    SettleSeconds   = 30

    # The self-test hooks DX12 Present, so the game must run on DirectX 12, not Vulkan.
    # Checked before any launch; a missing settings file is only a warning.
    SettingsChecks = @(
        @{
            File      = '{Documents}\Rockstar Games\Red Dead Redemption 2\Settings\system.xml'
            MustMatch = '<API>\s*kSettingAPI_DX12\s*</API>'
            Message   = 'RDR2 is not set to DirectX 12. In the game: Settings > Graphics > Advanced Settings > Graphics API > DirectX 12, apply, quit, then run the self-test again.'
        }
    )

    # Files other RDR2 mod tools drop into the game folder. Backlot's own proxy is
    # version.dll, which is checked separately (VersionDllOwnerHint).
    OtherModFiles = @(
        'ScriptHookRDR2.dll', 'vfs.asi', 'ModManager.Core.dll', 'ModManager.NativeInterop.dll',
        'BacklotLoader.toml', 'BacklotCore.dll'
    )
    OtherModFilesNextToExe = @(
        'winmm.dll', 'dxgi.dll', 'd3d12.dll', 'd3d11.dll', 'dinput8.dll', 'winhttp.dll',
        'dsound.dll', 'xinput1_3.dll', 'xinput1_4.dll', 'ReShade.ini', 'reshade-shaders',
        'ReShade64.dll', 'opengl32.dll'
    )
    # Lenny's Mod Loader (lml), Backlot and ScriptHookRDR2 .NET (scripts).
    OtherModDirsNonEmpty = @('lml', 'Backlot', 'scripts')
    OtherModHint         = "Backlot, ScriptHookRDR2, Lenny's Mod Loader and ReShade"
    VersionDllOwnerHint  = "Backlot's proxy loader or an ASI loader"

    CrashReporterHint = 'If an RDR2 error window pops up after the deliberate crash, close it.'

    # The Rockstar Games Launcher adds a minute or more before RDR2.exe starts, and a
    # first launch after an update rebuilds the shader cache.
    Timeouts = @{
        StartSeconds     = 240
        NoBootSeconds    = 300
        NoFramesSeconds  = 600
        HangSeconds      = 120
        TotalMinutes     = 20
        CrashWaitSeconds = 120
    }
    LiveFrames       = 1200
    FaultAfterFrames = 300
    Stage1FallbackSeconds = 420

    Todo = @(
        'Timeouts: measured launch times through the Rockstar Games Launcher',
        'WM_CLOSE: whether RDR2 closes on its own or asks to confirm (the script kills it after 20 s)',
        'The gate: whether Story Mode arms with no warnings (record the gate.stage0 detail)'
    )
}
