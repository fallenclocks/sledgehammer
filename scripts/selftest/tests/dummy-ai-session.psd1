# Test profile for CI: the dummy host as the game of an AI session (-AiSession). It
# lives outside the games folder and is passed by path (-GameProfile), like a
# framework's own profile.
#
# The host shows its window and asks for the foreground (--show), the way a game does,
# and prints every key that reaches the window. It would present for five minutes; the
# session ends long before that, when the AI ends it (tests/ai_session_smoke.py) or the
# recording's time limit passes, and the harness then closes the window.
@{
    Name          = 'dummy-dx12-host (AI session)'
    ExeRel        = 'dummy-dx12-host.exe'
    LaunchVia     = 'exe'
    Args          = @('--mode', 'present', '--frames', '30000', '--frame-ms', '10', '--show')
    ClosesItself        = $true
    ExpectGameFileOpens = $false
    SettleSeconds       = 0
    # The host closes within a frame of being asked. Where its window cannot be asked
    # (a runner without a desktop), the harness ends it after this long.
    CloseSeconds        = 10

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
