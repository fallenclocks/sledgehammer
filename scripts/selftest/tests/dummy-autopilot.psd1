# Test profile for CI: the dummy host as the game of the Autopilot live run (its value
# hunt, action hunt, mutation check and harvest sessions). It lives outside the games
# folder and is passed by path (-GameProfile), like dummy-ai-session.psd1. The run's
# directions are dummy-money-directions.json, next to this file.
#
# --money 4321 gives the run a value with known answers (tests/dummy-dx12-host/src/money.rs):
# the money lives in one heap allocation; the window's client area is 640 x 360 and shows
# the screen colour (30, 180, 60), then the money's four digits as grey bands; SPACE
# spends 20, and for 300 ms after a spend every frame runs spend_effect; E (a look, the
# action hunt's competing action) changes nothing and runs look_effect for 300 ms. The
# host prints where the money lives, the two effects' RVAs and every change of the drawn
# money; the harness keeps those lines in the session's record\stdout.txt.
#
# What bounds what. The session driver passes -Scenario record and -RecordMinutes
# <[live] session_minutes>; trace sessions add -AiSession, watch sessions -AiSession
# -WatchOnly, harvest sessions -HarvestSeconds 30 -HarvestOnly.
# - The host presents 60000 frames of at least 10 ms each, so it runs a little over ten
#   minutes and then exits. That bounds every session: [live] session_minutes is 10 at
#   most.
# - LiveFrames: the frames before the core writes done. An AI session starts then and
#   ends when the AI ends it or after -RecordMinutes (a trace session's recorder runs
#   that long from the first frame, a watch session that long from its start); the
#   harness then closes the window.
# - Timeouts.TotalMinutes plus -RecordMinutes is a record launch's deadline, so
#   TotalMinutes is the slack for boot, the first LiveFrames frames and writing the
#   trace at the end. When the deadline passes, the harness closes the window anyway.
# - A harvest session harvests 30 s after the first frame and ends once that harvest is
#   written (the record.harvest case): well inside the deadline and the host's ten
#   minutes.
# - NoBootSeconds (no line from the core), NoFramesSeconds (no heartbeat yet) and
#   HangSeconds (the heartbeat stops) end a record launch only before done; after done
#   they no longer apply. StartSeconds is for Steam launches only, CrashWaitSeconds for
#   the crash scenario only.
@{
    Name          = 'dummy-dx12-host (Autopilot)'
    ExeRel        = 'dummy-dx12-host.exe'
    LaunchVia     = 'exe'
    Args          = @('--mode', 'present', '--frames', '60000', '--frame-ms', '10', '--show', '--money', '4321')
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
        TotalMinutes     = 5
        CrashWaitSeconds = 30
    }
    LiveFrames       = 300
    # The crash scenario only; it must be below LiveFrames.
    FaultAfterFrames = 30
    # A heartbeat line every this many frames: what HangSeconds watches.
    HeartbeatFrames  = 30
    # Stage 1 starts from a timer if no frame comes this long after Stage 0; the host
    # presents at once.
    Stage1FallbackSeconds = 30
}
