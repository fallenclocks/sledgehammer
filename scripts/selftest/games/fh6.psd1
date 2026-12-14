# Ported from fable-ext: scripts/selftest/games/fh6.psd1 @ 430dff0
# Sledgehammer self-test profile: Forza Horizon 6 (Steam, ForzaTech, DX12), the closest
# stand-in for Fable before its release.
#
# OFFLINE ONLY. FH6 ships Playground's own anti-cheat, which Sledgehammer's safety gate
# does not recognise yet, and players have reported bans for modding it. The self-test
# refuses to start unless Windows Firewall blocks the game EXE from the network
# (RequireFirewallBlock): here the firewall rule is the safety gate. Follow
# "Forza Horizon 6 (offline only)" in README.txt before the first run.
@{
    Name          = 'Forza Horizon 6'
    SteamAppId    = '2483190'
    # TODO(first run): confirm where the EXE sits in the install, then write it here.
    ExeRel        = 'TODO'
    ExeCandidates = @('ForzaHorizon6.exe')
    LaunchVia     = 'steam'
    # TODO(first run): arguments that skip intro videos, if any.
    Args          = @()

    # Refuse to run unless an enabled Windows Firewall rule blocks all outbound traffic
    # from the game EXE (and from each path in FirewallBlockAlso, relative to the install
    # folder) on every active network profile, with the firewall on. There is no switch
    # to skip this, and the self-test always removes the proxy at the end, so it never
    # stays in the folder for a later online launch.
    RequireFirewallBlock = $true
    # No discovery probe runs in a Horizon game, read-only ones included: no recorder,
    # live link or harvest. The ForzaTech engine pack (maintained in fable-ext) carries
    # the same rule as the hazard horizon-discovery-off.
    RefuseScenarios = @{
        record = 'the publisher polices Horizon games closely, so no discovery probe runs in FH6 (offline gate tests only)'
    }
    # TODO(first run): other FH6 programs that go online (a launcher or an anti-cheat
    # process), once their names are known.
    FirewallBlockAlso    = @()

    OtherModFilesNextToExe = @(
        'winmm.dll', 'dxgi.dll', 'd3d12.dll', 'd3d11.dll', 'dinput8.dll', 'winhttp.dll',
        'dsound.dll', 'xinput1_3.dll', 'ReShade.ini', 'reshade-shaders', 'ReShade64.dll',
        'opengl32.dll'
    )
    OtherModHint         = 'ReShade and other DLL loaders'

    CrashReporterHint = "If Forza's own crash reporter window pops up, close it without sending."

    # ForzaTech compiles shaders on a first launch and FH6 tries Xbox services before the
    # menu. TODO(first run): tighten once a real first and second launch have been timed.
    Timeouts = @{
        StartSeconds     = 180
        NoBootSeconds    = 300
        NoFramesSeconds  = 900
        HangSeconds      = 120
        TotalMinutes     = 25
        CrashWaitSeconds = 120
    }
    LiveFrames       = 1200
    FaultAfterFrames = 300
    Stage1FallbackSeconds = 600

    Todo = @(
        'ExeRel: the game EXE path inside the Steam install folder',
        'Args: intro skip arguments, if any',
        'FirewallBlockAlso: other FH6 programs that go online',
        'Timeouts: measured first and second launch times',
        "Anti-cheat module names (for the safety gate): record any the gate's warnings list"
    )
}
