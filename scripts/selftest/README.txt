Sledgehammer standalone self-test (Cyberpunk 2077, Red Dead Redemption 2, and any
game whose framework passes its own profile)
================================================================================

What this does
--------------
It puts Sledgehammer's proxy (version.dll) and its test core next to a game, starts the
game four times and checks, inside the real game, the parts of Sledgehammer that
frameworks build on:

  full          the proxy boots early, the single-player safety gate arms, the game
                EXE's build identity is read, crashwatch starts, the Present hook and
                the file hook go in, a file the core opens is redirected, and frames
                tick through the Present hook
  late-boot     the same, with the proxy's fallback boot thread forced
  crash         the test core crashes the game on purpose inside a guarded call; the
                crash report must name it as the owner
  gate-refusal  the safety gate is told that kernel32.dll is an anti-cheat module, so
                it must refuse to arm and nothing may be hooked

Not in the default run: -Scenario record (see below) and -Scenario primitives, which
proves Sledgehammer's hook primitives (runtime session, call-site hook, per-object
vtable copy, read-only vtable slot guards) on fixtures that only the CI dummy host
has. In a game its checks are skipped, and so is the crash run's patch-ledger check
(crash.patch_ledger).

The game opens and closes by itself each time. A run takes about 10-20 minutes and you
do not need to touch anything while it runs. Everything it puts in the game folder
(version.dll and a Sledgehammer folder next to the game EXE) is removed after every
launch.

Nothing is uploaded. Results stay in local\selftest\<run> next to this file:
  results.jsonl   one line per check (safe to share: IDs, statuses, short reasons)
  summary.txt     the same as text (safe to paste)
  <scenario>\     the core's own results and, for the crash run, the crash report.
                  A crash report holds part of the game's memory: keep it on this PC,
                  never attach it to an issue or pull request.

This is Sledgehammer's own test, run before the fable-ext self-test (the gate runs).


Getting the files
-----------------
Download sledgehammer-selftest-win64.zip from the "selftest-latest" pre-release:
  https://github.com/fallenclocks/sledgehammer/releases/tag/selftest-latest
CI replaces it on every push to main; BUILD.txt names the commit it was built from.
(Each CI run also keeps a "selftest-bundle" artifact for 30 days: Actions > CI > the
run > Artifacts.) If Windows downloaded the zip from a browser, right-click it >
Properties > tick "Unblock" > OK first. Extract the whole zip to a normal folder such
as Documents\sledgehammer-selftest (not inside the game folder).

The bundle holds this folder plus bin\ with version.dll, sledgehammer_core.dll and
sledgehammer-crashwatch.exe. To build them yourself instead (Rust with MSVC):

  cargo build --release -p sledgehammer-proxy-dll -p sledgehammer-selftest-core
  cargo build --release -p sledgehammer-seh --bin sledgehammer-crashwatch

and run the script with -BinDir <repo>\target\release.


Before the first run (one time)
-------------------------------
1. Steam: Steam menu > Go Offline (Cyberpunk 2077 and FH6). Keep Steam open. RDR2 is
   the exception: keep Steam online for it (see its section).
2. No other mods in the game folder: the self-test refuses to start if it finds any
   and tells you which files are in the way. Purge them in your mod manager, or move
   them out for the run.
3. Turn off HDR, frame generation and in-game overlays (Steam, AMD, NVIDIA) for the
   automated run.


Run it
------
Double-click the file for the game:
  Run-SelfTest.cmd        Cyberpunk 2077
  Run-SelfTest-RDR2.cmd   Red Dead Redemption 2
Fable and Forza Horizon 6 are fable-ext's games, so their profiles live in fable-ext
(see "Games from a framework" below).
If Windows shows "Windows protected your PC", click "More info" > "Run anyway".

Leave the PC alone until the window says Done. During the crash run the game is
crashed on purpose; if the game's own crash reporter pops up, close it without sending.

To run only some scenarios, add -Scenario to the game's .cmd file in a PowerShell or
Command Prompt window opened in this folder, for example:
  .\Run-SelfTest-RDR2.cmd -Scenario late-boot
  .\Run-SelfTest-RDR2.cmd -Scenario full,crash
(Running .\selftest.ps1 directly fails where Windows disables scripts; the .cmd files
work around that.) A run ends by opening report.html in your browser: a PASS/FAIL
banner and every check. Add -NoOpen to skip that.
-GameDir "<install folder>" helps when Steam can't find the game.


Record gameplay for the discovery tools
---------------------------------------
Separate from the self-test: you play, Sledgehammer watches which game functions run.
Double-click the Record file for the game:
  Record-Cyberpunk.cmd   Record-RDR2.cmd
There is no recording in Forza Horizon 6: its profile refuses the record scenario, and
so does any game whose engine pack has the hazard refuse_discovery_probes (see "Engine
packs" below). The same safety checks run first. The game starts;
once the window says "recording", play normally and do the things you want the tools
to learn about (walk, jump, ride, drive, open menus), ideally a few times each with
some quiet time in between. Press Pause to drop a marker before something
interesting. Quit the game when you are done; recording also stops by itself after
20 minutes (add -RecordMinutes 45 to the .cmd for longer).

Two minutes after the game's first frame (change it with -HarvestSeconds N, or 0 to
turn it off) Sledgehammer also scans the running game once, in the background: some
EXEs (RDR2's among them) keep their code scrambled on disk and only show it while the
game runs. It writes harvest-<id>.json next to the trace: strings, class names and
which function calls which, no code. Stay in the game for at least 3 minutes so it
finishes. Some protections decode parts of the code only when they are first
used; add -HarvestEvery 10 to scan again every 10 minutes and merge what each pass
finds into the same file. To combine harvests from several recordings of the same
game build:
  tools\sledgehammer-discover.exe merge-harvest <a.json> <b.json> ... --out <all.json>

If a game crashes only while Sledgehammer is loaded, find the part it cannot take by
leaving parts out, one launch at a time:
  selftest.ps1 -Game <game> -Scenario record -WatchOnly -HarvestSeconds 0 -LeaveOut file-hooks
The parts are file-hooks, swapchain-hooks, exit-hook, crash-watcher and live-link; give
several with commas. The safety gate always runs. Without swapchain-hooks there is no
heartbeat, so the launch cannot pass: watch the game itself.

The trace lands in local\selftest\<run>\record\<id>.shtrace. It holds function
addresses, counts, your key presses and timings only: no game files or memory. Load
it into the discovery tools with:
  sledgehammer-mcp <game EXE> --names names.json --trace <the .shtrace file>

Labels from the operating system (saves and loads)
  When the game's profile lists its save folders (SaveDirs, for example
  '{Documents}\My Games\<game>\Saves'), the recording also notes every file the
  game writes there (a save) or reads there after the first frame (a load), with the
  game functions on the stack at that moment, and every other file open as a control.
  It changes nothing the game does. The result is <id>.os-events.json next to the
  trace (function addresses and times only). To see which function stands for a save:
    tools\sledgehammer-discover.exe lifecycle <the .os-events.json> --kind save
  and to check that choice on a second recording of the same build:
    tools\sledgehammer-discover.exe lifecycle <first> --kind save --test <second>
  The record.os_events line in the results says what was seen. In CI the dummy host
  saves through known functions and writes a decoy log, and the check must find the
  former and not the latter.

Play scripts (let the AI play, overnight)
  An AI model using sledgehammer-mcp can write a play script: timed key presses, mouse
  moves and markers, checked with its check_play_script tool. Save it as a .json file
  and run, for example:
    .\Record-RDR2.cmd -PlayScript jump-test.json -RecordMinutes 120
  When the window says so, get into the game world (load your save, stand somewhere
  safe), then press Pause: the script starts. Leave the game window in front; the
  script pauses whenever the game loses focus. When it ends the recorder stops and the
  game is closed, so a long script can run while you sleep. Each marker lands in the
  trace as a "script" event.
  A play script can also be compiled from a game's run directions (the states,
  actions and wishes its framework wrote down; see run-directions/README.md in the
  Sledgehammer repository): every action becomes a marker with its ID, so the trace
  carries exact labels and times and nobody has to narrate:
    tools\sledgehammer-discover.exe directions plan <directions.json> --pack <pack.json> --out-plan plan.json --out-script play.json
  A wait at the end of a script is part of it: the recording goes on until that wait is
  over, so the trace also shows what the last action led to.

AI sessions (the AI plays and looks at the screen)
  A play script runs blind: nobody checks that a key did what it should, so one step
  that goes wrong shifts every later one. In an AI session the AI sends one action at
  a time while the recording runs, looks at a picture of the game window after each,
  and reads the trace as it grows. You start the session, and only you can:
    .\Record-Cyberpunk.cmd -AiSession -RecordMinutes 60
  When the window says so, get into the game world and leave the game in front. Then
  ask the AI, in a chat on this PC that has the sledgehammer tools (step 3 of the next
  section), to run the session.

  With the game's run directions (the usual way). Add the directions to the command of
  step 3, and the engine pack they name:
    --directions "<directions.json>" --pack "<pack.json>"
  A game's directions live with the framework that wants the game explored, next to its
  engine pack:
    Cyberpunk 2077          run-directions\cyberpunk2077.json and packs\redengine4.json
                            in this folder
    Red Dead Redemption 2   run-directions\rdr2-story.json and engine-packs\rage.json in
    (Story Mode)            the backlot repository
    Fable                   run-directions\fable.json and engine-packs\forzatech.json in
                            the fable-ext repository: a wish list with no input until
                            the game is out
  There are none for Forza Horizon 6, where no session may run. The keys and the screen
  descriptions in a file are unconfirmed until a session has run with it: an action
  counts only when the picture after it shows the screen the file expects.
  The AI then has seven tools and sends nothing of its own making:
    session_brief     the rules, the screens, the actions, the wishes and the plan
    session_look      a picture of the game window, with what each screen looks like
    session_confirm   the AI says which screen the picture shows, or "unknown"
    session_next      what the plan wants next, and why
    session_act       send one listed action; answers with the picture after it
    session_score     the functions that ran after a wish's action, not its controls
    session_end       end the session: the recorder stops and the game is closed
  Only actions the directions list are sent, one at a time, each only from the screen
  the AI last confirmed on a picture, and never more of them or for longer than the
  directions allow. An action counts as a trial only when the picture after it shows
  the screen the directions expect and nothing disturbed it. Five actions in a row
  that end somewhere else stop the session: put the game back where it should be and
  tell the AI to look again.
  Every action is written to a journal, .sledgehammer-local\ai-session-<...>.json in
  the folder the tools were started from: what was sent, when, what the AI saw and
  whether it counted. It names picture files and holds no picture. If the chat ends
  early, a new chat during the same recording goes on from the journal. Afterwards the
  AI can read the result again with no game running (session_score with the
  journal's name), since --recordings loads the session's trace.
  The server does not start with directions for another game, or for a game whose
  engine pack forbids discovery probes.

  Free play. Add --free-play to the command of step 3 instead. The AI then writes
  short scripts itself:
    live_play         replay a short script of its own (only with --free-play)
    live_play_status  how the running script is doing, or stop it
  and keeping to sensible input is up to the AI. In both kinds of session it can use:
    live_screenshot   a picture of the game window, as the AI sees it and as a file
    live_trace        load the trace written so far, to see which functions ran
    live_end          end the session: the recorder stops and the game is closed
  Without --directions and --free-play the AI can look, read the trace and end the
  session, and it sends no input. Without -AiSession the game accepts none of this.
  What keeps it in the game:
  - Input goes out only while the game window is in front, and a mouse click only
    while the pointer is over the game. Switch to another window and the script waits.
  - Press Pause in the game to hold the AI's input, and Pause again to release it.
  - Keys that leave the game are refused in every script: the Windows key, Alt+Tab,
    Alt+Esc, Alt+F4, Ctrl+Esc, Ctrl+Alt+Delete, Shift+Tab, Shift+F3, Print Screen, the
    Sleep key, the browser, media and app keys, and Pause, which stays yours.
  - One script or action is at most 10 minutes long. The session ends when the AI ends
    it, when the recording's time limit passes (-RecordMinutes) or when you quit the
    game.
  Pictures: each one is a JPEG in local\selftest\<run>\record\frames, listed in
  visual.jsonl next to the trace with its time in the trace. They show the game, so
  they stay on this PC like crash reports; nothing uploads them. A picture the AI asks
  for is also sent to the AI service you use, as part of your chat with it. A picture
  is taken only while the game window is in front, and it is a copy of the screen
  where the game is: a notification or an overlay drawn over the game at that moment
  is in it too, so turn notifications off for a session (Do not disturb). A game in
  exclusive full screen gives a picture of one flat colour: switch the game to
  borderless or windowed. A recording keeps at most 5000 pictures or 1 GB of them.
  The results get three more lines: record.session (who ended the session, after how
  many scripts and pictures), record.screenshot (one check picture taken when the
  session starts; SKIP when the game was not in front) and record.pictures (how many
  pictures were copied, and where).

How it works: a background thread pauses each game thread for a few microseconds about
200 times a second, copies its stack and lets it go, then works out which functions
were running. It changes no game code and installs no hooks of its own. Expect a few
percent of extra CPU while recording.


Run the whole discovery pipeline on a game
------------------------------------------
The tools folder holds the developer tools. Open a terminal in this folder. Apart from
"survey" and the counts the tools print, every file they write holds the game's own
names and strings: keep those files on this PC (local\ is a good place).
  1. tools\sledgehammer-discover.exe survey "<game EXE>"
       counts only, safe to paste
  2. Record a session (above), and later play scripts.
  3. Let an AI model name functions over MCP, for example in Claude Code:
       claude mcp add -s user sledgehammer -- "<this folder>\tools\sledgehammer-mcp.exe" "<game EXE>" --names "<this folder>\local\names.json" --recordings "<this folder>\local\selftest"
     --recordings loads every trace and harvest of that game build each time the
     server starts (new recordings included) and merges the harvests.
     then ask it to name functions with the sledgehammer tools.
  Live tools: while a recording runs, the AI can also look inside the game. Keep the
  AI chat open next to the game. It asks you to do something simple (fire once, take a
  hit, buy something) and finds where the game keeps that value (live_scan), then which
  functions change it (live_watch, live_hits). It can also set a value to check it
  found the right one (live_write): single player only. The link is a local pipe that
  exists only while the recording runs.
  4. tools\sledgehammer-discover.exe bind "<game EXE>" --names local\names.json --out local\bindings
       writes anchors.json and bindings.rs and prints counts (safe to paste)


Red Dead Redemption 2
---------------------
- Story Mode only. Keep Steam online: with Steam offline the Rockstar Games Launcher
  can refuse to start the game ("couldn't validate the game offline") even after an
  online sign-in. Sign in to the launcher once beforehand. The self-test never starts
  Red Dead Online.
- RDR2 is slow to close. Between scenarios the self-test waits until RDR2.exe and
  Steam's PlayRDR2.exe have exited (up to 5 minutes), then 30 seconds more, before
  starting the next one. Don't start the game yourself in between.
- At the end of each run the self-test asks RDR2 to close, and RDR2 asks whether you
  want to quit. Confirming is fine but not needed: after 60 seconds the game is
  closed anyway, and exit.shutdown shows WARN instead of PASS (it does not fail the run).
- RDR2 must run on DirectX 12: Settings > Graphics > Advanced Settings > Graphics API >
  DirectX 12. The self-test refuses to start on Vulkan.
- Backlot (version.dll and the Backlot folder), ScriptHookRDR2 (dinput8.dll,
  ScriptHookRDR2.dll), Lenny's Mod Loader (lml, vfs.asi) and ReShade all count as other
  mods. Move them out of the game folder for the run.


Games from a framework
----------------------
A game's launch profile (where the EXE is, how it starts, which other mods to look
for, its timeouts and safety rules) lives with the framework that wants the game, next
to its engine pack, so adding a game never needs a change here. The harness takes such
a profile by path:
  .\Run-SelfTest.cmd -GameProfile "<path of the profile .psd1>"
Keys the harness does not read are ignored, and keys inside Sledgehammer = @{ ... }
in the profile override the others for this harness only.

fable-ext ships wrappers for its games in its own self-test bundle:
  Run-SledgehammerHarness-FH6.cmd     Forza Horizon 6 (offline only, see below)
  Run-SledgehammerHarness-Fable.cmd   Fable
They look for this folder next to theirs, as sledgehammer-selftest (for example
Documents\sledgehammer-selftest beside Documents\fable-ext-selftest), or where the
SLEDGEHAMMER_SELFTEST environment variable points.

The games folder here keeps the dummy host (CI), Cyberpunk 2077 (the rehearsal game)
and Red Dead Redemption 2 (until backlot runs the harness with its own profile).
There is no FH6 profile here any more: recording in Forza titles is refused (the
ForzaTech engine pack in fable-ext has the hazard refuse_discovery_probes for FH6), and
its self-test wrapper has moved to fable-ext.


Engine packs
------------
A profile can name its engine pack (EnginePack = 'redengine4.json') and its title in
that pack (PackTitle). The pack is looked up next to the profile, then in an
engine-packs folder in the profile's folder or any folder above it (where a framework
keeps its packs), then in the packs folder of this bundle. Its hazards bind before anything is installed: warn prints the
reason, require_firewall_block needs the firewall rule as for FH6,
refuse_discovery_probes refuses the record scenario (and the core refuses to start a
recorder, live link or harvest), and refuse_all refuses the run. A title the pack does
not list gets refuse_discovery_probes. A pack that is named but missing, or that the
script cannot read, stops the run.


Forza Horizon 6 (offline only)
------------------------------
FH6 has its own anti-cheat, which Sledgehammer's safety gate does not recognise yet,
and players have been banned for modding it. Run it offline only. The FH6 self-test
(fable-ext's Run-SledgehammerHarness-FH6.cmd) refuses to start
unless Windows Firewall blocks the game from the network.

One time, before the first run:
1. Launch FH6 once online with no mods, get past the intro, quit.
2. If it asks for an Xbox sign-in, use a separate Microsoft account, not the one you
   will use for Fable.
3. Turn off Steam Cloud for FH6 (Steam > right-click FH6 > Properties > General), and
   keep test saves separate.
4. Block the game in Windows Firewall. In an administrator PowerShell window, with the
   path of the game EXE in your install (Steam > right-click FH6 > Manage > Browse
   local files):
     New-NetFirewallRule -DisplayName "Forza Horizon 6 offline (Sledgehammer self-test)" -Direction Outbound -Action Block -Profile Any -Program "<install folder>\ForzaHorizon6.exe"
   If the self-test still refuses, it prints the exact command for your install.
5. Switch Steam to offline mode, start FH6 once without mods and check it says it is
   offline.

Only the self-test scenarios run in FH6; recording is refused. Don't play for
progression. Before going online again (for
example to take a game update): check that version.dll and the Sledgehammer folder are
gone from the game folder (the self-test removes them after every launch), run Steam's
Verify integrity of game files, remove or disable the firewall rule, then reconnect.
Never start FH6 online with the proxy installed.


What the results mean
---------------------
Each line in summary.txt is a check: PASS, FAIL, SKIP (could not run here, the reason
says why) or WARN (worth a look, does not fail the run). The window ends with PASS only
when nothing failed.

  launch               how the game ended (done, crashed as planned, or a timeout)
  plan.read            the core found the plan for this launch
  boot.proxy           which proxy path loaded the core (iat or export-stub; fallback-
                       thread or export-stub in the late-boot run)
  gate.stage0          the safety gate's verdict at startup (warnings are listed)
  build.identity       SHA-256, file version and Steam build of the game EXE
  crashwatch.start     the crash watcher session started
  hooks.swapchain      the DXGI swapchain-creation hooks went in
  hooks.files          the CreateFileW hook went in (DirectStorage is reported too)
  boot.stage1          Stage 1 ran at the first Present, after the gate re-check, and
                       whether Present was hooked at swapchain creation or from a probe
  crashwatch.watcher   the watcher process is running
  files.redirect       a file the core opens is swapped by the file hook
  seh.guarded_call     a guarded call returns its value and catches a panic
  present.frames       frames ticked through the Present hook
  files.game_opens     the game's own file opens went through the hook
  exit.shutdown        the ExitProcess hook ran when the game closed (WARN if not)
  crash.guarded_fault  the crash report names sledgehammer_selftest / deliberate_fault
  gate.nothing_hooked  after the gate refused, no swapchain or file hook exists


Transcribing narration
----------------------
With -Scenario record -RecordAudio, the runner uses Python 3.9 or newer
(py -3 or python) to transcribe your microphone locally and align speech
with the trace. Open narration.html in the run's record folder. The SRT
and narration-aligned.json are there too. Nothing you record is uploaded.

First use downloads a few hundred MB for faster-whisper and the small.en
model from Hugging Face. The runner reuses local\whisper-venv and cached
models. Use -WhisperModel tiny.en to choose another model or -NoTranscribe
to keep just the recording and trace. Missing Python skips transcription.


If something goes wrong
-----------------------
- "Windows blocked ..." or "Access is denied" on a Sledgehammer file: Windows Security
  flagged it. The test files load into the game the same way many mods do and are not
  code-signed, so antivirus can mistake them for malware. Windows Security > Virus &
  threat protection > Protection history, pick the entry and choose Allow on device.
  Then delete the extracted folder and extract the zip again.
- "Another mod already uses version.dll": move that mod out of the game folder.
- The game stays open for more than 20 minutes: close it normally; the files are still
  removed.
- "Could not remove the self-test files": delete version.dll and the Sledgehammer
  folder next to the game EXE by hand before starting the game again.
