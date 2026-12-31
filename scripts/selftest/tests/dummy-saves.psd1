# Test profile for CI: the dummy host with its save fixtures on (dummy-dx12-host
# --save-every / --log-every), for the record scenario's operating-system labels. It
# lives outside the games folder and is passed by path (-GameProfile), like a
# framework's own profile.
#
# The host writes saves\slot<n>.sav next to its EXE every 30 frames and reads one back
# every third save; every 5 frames it writes and reads logs\host.log, the decoy. The
# test core must find the host's save and load functions from the call paths at those
# opens, and not the decoy.
#
# The harvest runs on a lowest-priority thread. It takes 5 to 7 s on most CI machines and
# can take over 10 s on a slow one, so the host stays open for about 20 s (1800 frames).
@{
    Name          = 'dummy-dx12-host (save fixtures)'
    ExeRel        = 'dummy-dx12-host.exe'
    LaunchVia     = 'exe'
    Args          = @('--mode', 'present', '--frames', '1800', '--frame-ms', '10', '--save-every', '20', '--log-every', '5')
    SaveDirs      = @('{GameDir}\saves')
    ClosesItself        = $true
    ExpectGameFileOpens = $false
    SettleSeconds       = 0

    Timeouts = @{
        StartSeconds     = 30
        NoBootSeconds    = 30
        NoFramesSeconds  = 60
        HangSeconds      = 30
        TotalMinutes     = 3
        CrashWaitSeconds = 30
    }
    LiveFrames       = 300
    FaultAfterFrames = 30
    HeartbeatFrames  = 30
    Stage1FallbackSeconds = 30
}
