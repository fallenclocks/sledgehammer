# Sledgehammer self-test profile: dummy-dx12-host, the synthetic DX12 (WARP) host CI
# runs on every pull request. Not a game: it proves the harness, the proxy, the test
# core and each scenario end to end on a hosted runner.
#
# Pass -GameDir: a folder holding a copy of dummy-dx12-host.exe. The host imports
# version.dll, so the proxy next to it loads at startup like a game's would.
@{
    Name          = 'dummy-dx12-host'
    ExeRel        = 'dummy-dx12-host.exe'
    LaunchVia     = 'exe'
    # About 9 s of frames at 10 ms each: the late-boot probe needs a window that stays
    # up for 5 s.
    Args          = @('--mode', 'present', '--frames', '900', '--frame-ms', '10')
    # The host presents its frames and exits by itself; it opens no files of its own.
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
