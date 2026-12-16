# Generic game-agnostic profile for ad-hoc live recording or single-boot -HarvestOnly
# runs launched via scripts/live-session.ps1 -Exe <path-to-game.exe>.
#
# Passes no dummy-host CLI flags and uses generous timeouts so real engines have time to
# compile shaders on first launch before the first Present frame arrives.
@{
    Name          = 'Custom game'
    ExeRel        = 'Game.exe'
    LaunchVia     = 'exe'
    Args          = @()
    ClosesItself        = $false
    ExpectGameFileOpens = $false
    SettleSeconds       = 5

    Timeouts = @{
        StartSeconds     = 120
        NoBootSeconds    = 180
        NoFramesSeconds  = 420
        HangSeconds      = 90
        TotalMinutes     = 15
        CrashWaitSeconds = 60
    }
    LiveFrames            = 1200
    FaultAfterFrames      = 300
    Stage1FallbackSeconds = 300
}
