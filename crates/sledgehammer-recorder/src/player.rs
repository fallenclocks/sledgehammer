//! Replays a play script into the game with `SendInput` (Windows only).

#![allow(unsafe_code)] // SendInput and focus queries are FFI.

use std::collections::BTreeSet;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::POINT;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    MapVirtualKeyW, SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBDINPUT,
    KEYEVENTF_EXTENDEDKEY, KEYEVENTF_KEYUP, KEYEVENTF_SCANCODE, MAPVK_VK_TO_VSC_EX,
    MOUSEEVENTF_ABSOLUTE, MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP, MOUSEEVENTF_MIDDLEDOWN,
    MOUSEEVENTF_MIDDLEUP, MOUSEEVENTF_MOVE, MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP,
    MOUSEEVENTF_VIRTUALDESK, MOUSEEVENTF_XDOWN, MOUSEEVENTF_XUP, MOUSEINPUT,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    GetCursorPos, GetSystemMetrics, SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN,
    SM_YVIRTUALSCREEN,
};

use crate::input_guard::{InputGuard, INPUT_TAG};
use crate::sampler::{game_has_focus, EventSink};
use crate::script::{ActionKind, Timeline, EVENT_END, EVENT_RESUMED, EVENT_STOPPED};
use crate::shots::{Shooter, DEFAULT_MAX_SIDE, DEFAULT_QUALITY};

/// How a replay ended.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PlayOutcome {
    /// Every action ran.
    pub completed: bool,
    /// Actions sent.
    pub actions: usize,
    /// Time spent waiting for the game to get focus back, or for the developer to
    /// release their hold.
    pub paused_ms: u64,
    /// Mouse clicks not sent because the pointer was outside the game's window.
    pub refused_clicks: usize,
    /// Pictures taken by `screenshot` steps.
    pub screenshots: usize,
}

/// What a replay may use besides the keyboard and the mouse.
#[derive(Clone, Default)]
pub struct PlayOptions {
    /// Wait until this key is pressed in the game (so the player can first get into
    /// the game world), then start on its release.
    pub start_key: Option<u32>,
    /// Takes the pictures of `screenshot` steps. Without one those steps are skipped.
    pub shooter: Option<Arc<Shooter>>,
    /// While this is set no input is sent: the developer is holding the session.
    pub hold: Option<Arc<AtomicBool>>,
    /// While this guard is latched (foreign input came) no input is sent, for good.
    /// It is the guard's own latch, apart from `hold`.
    pub guard: Option<Arc<InputGuard>>,
    /// Write only the markers and the pauses to the trace, not the start and the end
    /// of the script: for the many short scripts of a live session.
    pub quiet: bool,
}

/// Why a replay is waiting.
const WAIT_NONE: u8 = 0;
const WAIT_FOCUS: u8 = 1;
const WAIT_HOLD: u8 = 2;
const WAIT_GUARD: u8 = 3;

#[derive(Default)]
struct Progress {
    sent: AtomicUsize,
    waiting: AtomicU8,
}

/// A running replay.
pub struct Player {
    stop: Arc<AtomicBool>,
    progress: Arc<Progress>,
    thread: Option<JoinHandle<PlayOutcome>>,
}

impl Player {
    /// Starts replaying `timeline`, writing `script` events to `events`. Input is sent
    /// only while the game has focus; the timeline pauses before an input step while it
    /// does not. The replay lasts as long as the script does: a wait after the last
    /// action is waited out too.
    ///
    /// # Errors
    /// The thread could not be started.
    ///
    /// With `start_key`, the replay waits until that key is pressed in the game (so the
    /// player can first get into the game world), then starts on its release.
    pub fn start(
        timeline: Timeline,
        events: EventSink,
        start_key: Option<u32>,
    ) -> io::Result<Self> {
        Self::start_with(
            timeline,
            events,
            PlayOptions {
                start_key,
                ..PlayOptions::default()
            },
        )
    }

    /// [`Player::start`] with screenshots, the developer's hold and quiet events.
    ///
    /// # Errors
    /// The thread could not be started.
    pub fn start_with(
        timeline: Timeline,
        events: EventSink,
        options: PlayOptions,
    ) -> io::Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let progress = Arc::new(Progress::default());
        let (s, p) = (Arc::clone(&stop), Arc::clone(&progress));
        let thread = std::thread::Builder::new()
            .name("sledgehammer-player".into())
            .spawn(move || {
                if let Some(k) = options.start_key {
                    events.push("script", "waiting for the start key");
                    if !wait_for_key(k, &s) {
                        events.push("script", "stopped before it started");
                        return PlayOutcome::default();
                    }
                }
                play(&timeline, &events, &s, &options, &p)
            })?;
        Ok(Self {
            stop,
            progress,
            thread: Some(thread),
        })
    }

    /// Actions sent so far, and what the replay is waiting for, if anything: the game
    /// to be in front, or the developer to release their hold.
    #[must_use]
    pub fn progress(&self) -> (usize, Option<&'static str>) {
        let waiting = match self.progress.waiting.load(Ordering::Acquire) {
            WAIT_FOCUS => Some("the game window is not in front"),
            WAIT_HOLD => Some("the developer is holding input"),
            WAIT_GUARD => Some("foreign input: the owner touched the controls"),
            _ => None,
        };
        (self.progress.sent.load(Ordering::Acquire), waiting)
    }

    /// `true` once the replay ended.
    #[must_use]
    pub fn is_finished(&self) -> bool {
        self.thread.as_ref().is_none_or(JoinHandle::is_finished)
    }

    /// Asks the replay to stop and waits up to `wait` for it to release every key
    /// and button it holds (normally a few milliseconds). `true` once it has. For
    /// the moment the game exits, where a join could hang the exit.
    pub fn stop_within(&self, wait: Duration) -> bool {
        self.stop.store(true, Ordering::Release);
        let deadline = Instant::now() + wait;
        while !self.is_finished() {
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        true
    }

    /// Stops (releasing every held key) and returns how it went.
    #[must_use]
    pub fn stop(mut self) -> PlayOutcome {
        self.stop.store(true, Ordering::Release);
        self.thread
            .take()
            .and_then(|t| t.join().ok())
            .unwrap_or_default()
    }
}

impl Drop for Player {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
    }
}

/// Waits for `vk` to go down and up again while the game has focus. `false` if stopped.
fn wait_for_key(vk: u32, stop: &AtomicBool) -> bool {
    let down = || game_has_focus() && crate::sampler::key_down(vk);
    while !down() {
        if stop.load(Ordering::Acquire) {
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    while crate::sampler::key_down(vk) {
        if stop.load(Ordering::Acquire) {
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    true
}

fn send(inputs: &[INPUT]) {
    // SAFETY: `inputs` is a valid array of INPUT structures of the size passed.
    unsafe {
        SendInput(
            inputs.len() as u32,
            inputs.as_ptr(),
            std::mem::size_of::<INPUT>() as i32,
        );
    }
}

fn mouse(flags: u32, dx: i32, dy: i32) -> INPUT {
    mouse_input(flags, 0, dx, dy)
}

/// A press or release of side button `button` (1 or 2).
fn mouse_button(flags: u32, button: u32) -> INPUT {
    mouse_input(flags, button, 0, 0)
}

fn mouse_input(flags: u32, data: u32, dx: i32, dy: i32) -> INPUT {
    INPUT {
        r#type: INPUT_MOUSE,
        Anonymous: INPUT_0 {
            mi: MOUSEINPUT {
                dx,
                dy,
                mouseData: data,
                dwFlags: flags,
                time: 0,
                dwExtraInfo: INPUT_TAG,
            },
        },
    }
}

/// Maps normalized `[0..=1000]` permille client coordinates to exact screen pixels inside
/// the client rectangle.
fn client_norm_to_screen_px(
    u: u16,
    v: u16,
    client_origin: (i32, i32),
    client_size: (i32, i32),
) -> Option<(i32, i32)> {
    let (cw, ch) = client_size;
    if cw <= 0 || ch <= 0 {
        return None;
    }
    let u = i64::from(u.min(1000));
    let v = i64::from(v.min(1000));
    let px = i64::from(client_origin.0) + ((u * i64::from(cw - 1) + 500) / 1000);
    let py = i64::from(client_origin.1) + ((v * i64::from(ch - 1) + 500) / 1000);
    Some((px as i32, py as i32))
}

/// Maps a normalized `[0..=1000]` permille coordinate inside the game client rectangle
/// into Windows `MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK` coordinates (`0..=65535`).
/// Clamped strictly inside the client rectangle so a move never lands outside the game.
fn client_norm_to_virtual_desktop(
    u: u16,
    v: u16,
    client_origin: (i32, i32),
    client_size: (i32, i32),
    vscreen_origin: (i32, i32),
    vscreen_size: (i32, i32),
) -> Option<(i32, i32)> {
    let (px, py) = client_norm_to_screen_px(u, v, client_origin, client_size)?;
    let (vw, vh) = vscreen_size;
    if vw <= 1 || vh <= 1 {
        return None;
    }
    let max_x = i64::from(vw - 1);
    let max_y = i64::from(vh - 1);
    let rel_x = (i64::from(px) - i64::from(vscreen_origin.0)).clamp(0, max_x);
    let rel_y = (i64::from(py) - i64::from(vscreen_origin.1)).clamp(0, max_y);
    let abs_x = ((rel_x * 65_535 + max_x / 2) / max_x) as i32;
    let abs_y = ((rel_y * 65_535 + max_y / 2) / max_y) as i32;
    Some((abs_x, abs_y))
}

/// Splits a relative `(dx, dy)` mouse motion into smooth bounded increments (`<= max_step`
/// along either axis, at most `max_steps` chunks) whose exact sum equals `(dx, dy)` — so
/// Raw-Input UI cursors that clamp large single-frame deltas still land on the target.
fn split_relative_delta(dx: i32, dy: i32, max_step: i32, max_steps: usize) -> Vec<(i32, i32)> {
    if dx == 0 && dy == 0 {
        return Vec::new();
    }
    let step_cap = max_step.max(1);
    let max_axis = i64::from(dx).abs().max(i64::from(dy).abs());
    let needed = usize::try_from((max_axis + i64::from(step_cap) - 1) / i64::from(step_cap))
        .unwrap_or(1)
        .clamp(1, max_steps.max(1));
    let mut out = Vec::with_capacity(needed);
    let (mut prev_x, mut prev_y) = (0i64, 0i64);
    for i in 1..=needed {
        let cur_x = (i64::from(dx) * i as i64) / needed as i64;
        let cur_y = (i64::from(dy) * i as i64) / needed as i64;
        out.push(((cur_x - prev_x) as i32, (cur_y - prev_y) as i32));
        prev_x = cur_x;
        prev_y = cur_y;
    }
    out
}

/// Moves the mouse cursor to normalized `(u, v)` (`0..=1000`) inside the foreground game
/// window's client area. Dispatches both smooth relative `MOUSEEVENTF_MOVE` deltas (for
/// Raw-Input software cursors such as REDengine 4) and exact `MOUSEEVENTF_ABSOLUTE`
/// positioning + a zero-net hover wake-up (for Win32/Unreal/Unity OS-cursor UIs).
/// Returns `false` if the foreground window is not a valid game window.
fn move_cursor_in_game(u: u16, v: u16) -> bool {
    let Some((origin, size)) = crate::capture::game_client_rect() else {
        return false;
    };
    let Some((px, py)) = client_norm_to_screen_px(u, v, origin, size) else {
        return false;
    };
    // SAFETY: Plain Win32 display metric and cursor position queries.
    let (vx, vy, vw, vh, cur) = unsafe {
        let mut pt = POINT { x: px, y: py };
        let have_pt = GetCursorPos(&raw mut pt) != 0;
        (
            GetSystemMetrics(SM_XVIRTUALSCREEN),
            GetSystemMetrics(SM_YVIRTUALSCREEN),
            GetSystemMetrics(SM_CXVIRTUALSCREEN),
            GetSystemMetrics(SM_CYVIRTUALSCREEN),
            have_pt.then_some((pt.x, pt.y)),
        )
    };
    let Some((abs_x, abs_y)) =
        client_norm_to_virtual_desktop(u, v, origin, size, (vx, vy), (vw, vh))
    else {
        return false;
    };

    // 1. Send smooth relative deltas from current cursor to target pixel so Raw-Input
    //    custom UI cursors actually traverse to `(px, py)`.
    if let Some((cx, cy)) = cur {
        let dx = px.saturating_sub(cx);
        let dy = py.saturating_sub(cy);
        let steps = split_relative_delta(dx, dy, 120, 12);
        for (idx, (sx, sy)) in steps.iter().copied().enumerate() {
            if sx != 0 || sy != 0 {
                send(&[mouse(MOUSEEVENTF_MOVE, sx, sy)]);
                if idx + 1 < steps.len() {
                    std::thread::sleep(Duration::from_millis(4));
                }
            }
        }
    }

    // 2. Snap the OS cursor to the exact target pixel (eliminating any Windows pointer
    //    acceleration drift) and emit a zero-net relative nudge so hover hit-tests wake up.
    send(&[mouse(
        MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
        abs_x,
        abs_y,
    )]);
    std::thread::sleep(Duration::from_millis(4));
    send(&[mouse(MOUSEEVENTF_MOVE, 1, 0)]);
    std::thread::sleep(Duration::from_millis(4));
    send(&[mouse(MOUSEEVENTF_MOVE, -1, 0)]);
    true
}

/// Mouse buttons as the keys a combo names them by ("MOUSE_RIGHT").
const LEFT_BUTTON: u32 = 0x01;
const RIGHT_BUTTON: u32 = 0x02;
const MIDDLE_BUTTON: u32 = 0x04;
/// The first of the two buttons on the side of the mouse; the second is the next code.
const SIDE_BUTTON: u32 = 0x05;
/// The sleep key.
const SLEEP: u32 = 0x5F;

const fn is_button(vk: u32) -> bool {
    matches!(vk, LEFT_BUTTON | RIGHT_BUTTON | MIDDLE_BUTTON) || is_side_button(vk)
}

const fn is_side_button(vk: u32) -> bool {
    matches!(vk, SIDE_BUTTON..=0x06)
}

/// The scan code Windows gives `vk`, and whether it carries the extended prefix. Without
/// the prefix another key arrives: numpad `/` as `/`, volume up as `B`. `None` for a key
/// that has no code of its own, such as Pause.
fn scan_code(vk: u32) -> Option<(u16, bool)> {
    // SAFETY: No preconditions.
    let code = unsafe { MapVirtualKeyW(vk, MAPVK_VK_TO_VSC_EX) };
    let (prefix, scan) = (code >> 8, code & 0xFF);
    if scan == 0 || !matches!(prefix, 0 | 0xE0) {
        return None;
    }
    // The keys between the letters and the numpad share their codes with the numpad, and
    // Windows gives the numpad's. The sleep key must not put the PC to sleep.
    let between = matches!(vk, 0x21..=0x28 | 0x2D | 0x2E | 0xA3 | 0xA5 | 0x5B | 0x5C);
    Some((scan as u16, vk != SLEEP && (between || prefix == 0xE0)))
}

fn key(vk: u32, down: bool) -> INPUT {
    if is_side_button(vk) {
        let flags = if down {
            MOUSEEVENTF_XDOWN
        } else {
            MOUSEEVENTF_XUP
        };
        return mouse_button(flags, vk - SIDE_BUTTON + 1);
    }
    let button = match (vk, down) {
        (LEFT_BUTTON, true) => Some(MOUSEEVENTF_LEFTDOWN),
        (LEFT_BUTTON, false) => Some(MOUSEEVENTF_LEFTUP),
        (RIGHT_BUTTON, true) => Some(MOUSEEVENTF_RIGHTDOWN),
        (RIGHT_BUTTON, false) => Some(MOUSEEVENTF_RIGHTUP),
        (MIDDLE_BUTTON, true) => Some(MOUSEEVENTF_MIDDLEDOWN),
        (MIDDLE_BUTTON, false) => Some(MOUSEEVENTF_MIDDLEUP),
        _ => None,
    };
    if let Some(flags) = button {
        return mouse(flags, 0, 0);
    }
    // Scan codes, so games that read DirectInput or raw input see the key too.
    let (scan, mut flags) = match scan_code(vk) {
        Some((scan, true)) => (scan, KEYEVENTF_SCANCODE | KEYEVENTF_EXTENDEDKEY),
        Some((scan, false)) => (scan, KEYEVENTF_SCANCODE),
        None => (0, 0),
    };
    if !down {
        flags |= KEYEVENTF_KEYUP;
    }
    INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT {
                wVk: vk as u16,
                wScan: scan,
                dwFlags: flags,
                time: 0,
                dwExtraInfo: INPUT_TAG,
            },
        },
    }
}

fn release(held: &BTreeSet<u32>) {
    let ups: Vec<INPUT> = held.iter().map(|&k| key(k, false)).collect();
    if !ups.is_empty() {
        send(&ups);
    }
}

/// Presses `k`. A mouse button is pressed only while the pointer is over the game's
/// own window, so a click never lands on another program: `false` when it was not.
fn press(k: u32) -> bool {
    if is_button(k) && !crate::capture::pointer_on_game() {
        return false;
    }
    send(&[key(k, true)]);
    true
}

/// Why no input may be sent right now, if none may.
fn blocked(options: &PlayOptions) -> Option<u8> {
    if options.guard.as_ref().is_some_and(|g| !g.allows_input()) {
        Some(WAIT_GUARD)
    } else if options
        .hold
        .as_ref()
        .is_some_and(|h| h.load(Ordering::Acquire))
    {
        Some(WAIT_HOLD)
    } else if game_has_focus() {
        None
    } else {
        Some(WAIT_FOCUS)
    }
}

/// The keys and buttons of one replay: what is down, and which presses were refused.
#[derive(Default)]
struct Keys {
    held: BTreeSet<u32>,
    /// Buttons whose press was refused: their release is not sent either.
    refused: BTreeSet<u32>,
    refused_clicks: usize,
}

impl Keys {
    fn down(&mut self, k: u32, events: &EventSink) {
        if press(k) {
            self.held.insert(k);
        } else {
            self.refused.insert(k);
            self.refused_clicks += 1;
            events.push(
                "script",
                "click refused: the pointer is outside the game window",
            );
        }
    }

    fn up(&mut self, k: u32) {
        if !self.refused.remove(&k) && self.held.remove(&k) {
            send(&[key(k, false)]);
        }
    }

    /// Lets go of everything, keeping the set for [`Keys::press_again`].
    fn release(&self) {
        release(&self.held);
    }

    /// Presses again what was down before a pause.
    fn press_again(&mut self, events: &EventSink) {
        for k in std::mem::take(&mut self.held) {
            self.down(k, events);
        }
    }
}

fn play(
    t: &Timeline,
    events: &EventSink,
    stop: &AtomicBool,
    options: &PlayOptions,
    progress: &Progress,
) -> PlayOutcome {
    if !options.quiet {
        events.push("script", &format!("start: {}", t.name));
    }
    let start = Instant::now();
    let mut paused = Duration::ZERO;
    let mut keys = Keys::default();
    let mut out = PlayOutcome::default();
    'actions: for a in &t.actions {
        loop {
            if stop.load(Ordering::Acquire) {
                break 'actions;
            }
            // Input waits for the game to have focus and for the developer's hold to
            // end; markers, waits and screenshots do not.
            let sends_input = !matches!(a.kind, ActionKind::Marker(_) | ActionKind::Screenshot(_));
            if let Some(why) = blocked(options).filter(|_| sends_input) {
                keys.release();
                progress.waiting.store(why, Ordering::Release);
                events.push(
                    "script",
                    match why {
                        WAIT_GUARD => "paused: foreign input",
                        WAIT_HOLD => "paused: the developer is holding input",
                        _ => "paused: the game lost focus",
                    },
                );
                let lost = Instant::now();
                while blocked(options).is_some() {
                    if stop.load(Ordering::Acquire) {
                        // Released above, and not pressed again.
                        keys.held.clear();
                        progress.waiting.store(WAIT_NONE, Ordering::Release);
                        break 'actions;
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
                paused += lost.elapsed();
                progress.waiting.store(WAIT_NONE, Ordering::Release);
                events.push("script", EVENT_RESUMED);
                keys.press_again(events);
            }
            let due = Duration::from_millis(a.at) + paused;
            let now = start.elapsed();
            if now >= due {
                break;
            }
            std::thread::sleep((due - now).min(Duration::from_millis(5)));
        }
        match &a.kind {
            ActionKind::KeyDown(k) => keys.down(*k, events),
            ActionKind::KeyUp(k) => keys.up(*k),
            ActionKind::MouseMove(dx, dy) => send(&[mouse(MOUSEEVENTF_MOVE, *dx, *dy)]),
            ActionKind::MouseMoveAt(u, v) => {
                if !move_cursor_in_game(*u, *v) {
                    events.push(
                        "script",
                        "move_at refused: the game window is not in front or is minimised",
                    );
                }
            }
            ActionKind::MouseDown(right) => {
                keys.down(if *right { RIGHT_BUTTON } else { LEFT_BUTTON }, events);
            }
            ActionKind::MouseUp(right) => keys.up(if *right { RIGHT_BUTTON } else { LEFT_BUTTON }),
            ActionKind::Marker(label) => events.push("script", label),
            ActionKind::Screenshot(label) => match &options.shooter {
                Some(shooter) => {
                    match shooter.shoot(label, DEFAULT_MAX_SIDE, DEFAULT_QUALITY, false) {
                        Ok(_) => out.screenshots += 1,
                        Err(e) => events.push("script", &format!("screenshot {label} failed: {e}")),
                    }
                }
                None => events.push(
                    "script",
                    &format!("screenshot {label} skipped: this recording takes no screenshots"),
                ),
            },
        }
        out.actions += 1;
        progress.sent.store(out.actions, Ordering::Release);
    }
    out.completed = out.actions == t.actions.len();
    if out.completed {
        // A wait after the last action is part of the script: the time the game
        // needs to settle before whatever comes next, or before the recording ends.
        let end = Duration::from_millis(t.duration_ms) + paused;
        while !stop.load(Ordering::Acquire) {
            let now = start.elapsed();
            if now >= end {
                break;
            }
            std::thread::sleep((end - now).min(Duration::from_millis(5)));
        }
    }
    keys.release();
    out.refused_clicks = keys.refused_clicks;
    out.paused_ms = u64::try_from(paused.as_millis()).unwrap_or(u64::MAX);
    if !options.quiet {
        events.push(
            "script",
            if out.completed {
                EVENT_END
            } else {
                EVENT_STOPPED
            },
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::script::{expand, Script};
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::MAPVK_VSC_TO_VK_EX;

    fn timeline(json: &str) -> Timeline {
        expand(&serde_json::from_str::<Script>(json).unwrap()).unwrap()
    }

    fn details(events: &EventSink) -> Vec<String> {
        events
            .drain()
            .into_iter()
            .map(|(kind, detail)| {
                assert_eq!(kind, "script");
                detail
            })
            .collect()
    }

    fn wait_until(what: &str, done: impl Fn() -> bool) {
        let started = Instant::now();
        while !done() {
            assert!(started.elapsed() < Duration::from_secs(30), "{what}");
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    // Markers, waits and screenshot steps send no input and need no focus, so these
    // run on any desktop.

    #[test]
    fn a_wait_after_the_last_action_is_part_of_the_play() {
        let t = timeline(
            r#"{"name":"tail","steps":[{"marker":"a"},{"wait_ms":100},{"marker":"b"},{"wait_ms":400}]}"#,
        );
        assert_eq!((t.actions.len(), t.duration_ms), (2, 500));
        let events = EventSink::default();
        let started = Instant::now();
        let player = Player::start(t, events.clone(), None).unwrap();
        wait_until("the play never ended", || player.is_finished());
        let took = started.elapsed();
        assert!(took >= Duration::from_millis(500), "ended after {took:?}");
        let out = player.stop();
        assert_eq!(
            out,
            PlayOutcome {
                completed: true,
                actions: 2,
                ..PlayOutcome::default()
            }
        );
        assert_eq!(details(&events), ["start: tail", "a", "b", "end"]);
    }

    #[test]
    fn a_stop_ends_the_wait_and_a_quiet_play_writes_only_its_markers() {
        let t = timeline(r#"{"name":"long","steps":[{"marker":"a"},{"wait_ms":60000}]}"#);
        let events = EventSink::default();
        let options = PlayOptions {
            quiet: true,
            ..PlayOptions::default()
        };
        let player = Player::start_with(t, events.clone(), options).unwrap();
        wait_until("the marker never went out", || player.progress().0 == 1);
        assert_eq!(player.progress(), (1, None));
        assert!(
            !player.is_finished(),
            "the wait after the marker is running"
        );
        assert!(player.stop_within(Duration::from_secs(10)));
        let out = player.stop();
        assert!(out.completed, "every action ran before the stop");
        assert_eq!(details(&events), ["a"]);
    }

    #[test]
    fn a_picture_step_without_a_shooter_is_skipped_and_says_so() {
        let t = timeline(r#"{"name":"shots","steps":[{"screenshot":"menu"},{"marker":"after"}]}"#);
        assert_eq!(t.screenshots, 1);
        let events = EventSink::default();
        let player = Player::start(t, events.clone(), None).unwrap();
        wait_until("the play never ended", || player.is_finished());
        let out = player.stop();
        assert_eq!((out.completed, out.actions, out.screenshots), (true, 2, 0));
        assert_eq!(
            details(&events),
            [
                "start: shots",
                "screenshot menu skipped: this recording takes no screenshots",
                "after",
                "end"
            ]
        );
    }

    #[test]
    fn client_norm_maps_accurately_across_single_and_multi_monitor_layouts() {
        // Single 1920x1080 display at (0, 0), full-screen borderless game window.
        assert_eq!(
            client_norm_to_virtual_desktop(0, 0, (0, 0), (1920, 1080), (0, 0), (1920, 1080)),
            Some((0, 0))
        );
        assert_eq!(
            client_norm_to_virtual_desktop(1000, 1000, (0, 0), (1920, 1080), (0, 0), (1920, 1080)),
            Some((65_535, 65_535))
        );
        let center =
            client_norm_to_virtual_desktop(500, 500, (0, 0), (1920, 1080), (0, 0), (1920, 1080))
                .unwrap();
        assert!((center.0 - 32_768).abs() <= 40, "center={center:?}");
        assert!((center.1 - 32_768).abs() <= 40, "center={center:?}");

        // Secondary monitor to the left: virtual screen spans x = -1920..1920 (width 3840).
        let left_origin = client_norm_to_virtual_desktop(
            0,
            0,
            (-1920, 0),
            (1920, 1080),
            (-1920, 0),
            (3840, 1080),
        )
        .unwrap();
        assert_eq!(left_origin, (0, 0));
        let right_monitor_origin =
            client_norm_to_virtual_desktop(0, 0, (0, 0), (1920, 1080), (-1920, 0), (3840, 1080))
                .unwrap();
        assert!(
            (right_monitor_origin.0 - 32_776).abs() <= 40,
            "right_monitor_origin={right_monitor_origin:?}"
        );

        // Degenerate sizes are refused.
        assert_eq!(
            client_norm_to_virtual_desktop(500, 500, (0, 0), (0, 1080), (0, 0), (1920, 1080)),
            None
        );
    }

    #[test]
    fn split_relative_delta_preserves_exact_sum_and_bounds() {
        assert!(split_relative_delta(0, 0, 120, 12).is_empty());

        for (dx, dy) in [(50, -30), (485, -241), (-960, 540), (1, -1), (0, 305)] {
            let steps = split_relative_delta(dx, dy, 120, 12);
            assert!(!steps.is_empty() && steps.len() <= 12, "{steps:?}");
            let sum_x: i32 = steps.iter().map(|(x, _)| *x).sum();
            let sum_y: i32 = steps.iter().map(|(_, y)| *y).sum();
            assert_eq!((sum_x, sum_y), (dx, dy), "steps={steps:?}");
            if dx.abs().max(dy.abs()) <= 120 * 12 {
                for &(sx, sy) in &steps {
                    assert!(sx.abs() <= 121 && sy.abs() <= 121, "step=({sx},{sy})");
                }
            }
        }
    }

    /// The key or button Windows makes of a press this module sends.
    fn arrives_as(vk: u32) -> u32 {
        let input = key(vk, true);
        if input.r#type == INPUT_MOUSE {
            // SAFETY: `key` filled in the mouse part, which is plain data.
            let mi = unsafe { input.Anonymous.mi };
            return match mi.dwFlags {
                MOUSEEVENTF_LEFTDOWN => LEFT_BUTTON,
                MOUSEEVENTF_RIGHTDOWN => RIGHT_BUTTON,
                MOUSEEVENTF_MIDDLEDOWN => MIDDLE_BUTTON,
                MOUSEEVENTF_XDOWN => SIDE_BUTTON + mi.mouseData - 1,
                other => panic!("unknown button {other:#x}"),
            };
        }
        // SAFETY: `key` filled in the keyboard part, which is plain data.
        let ki = unsafe { input.Anonymous.ki };
        if ki.dwFlags & KEYEVENTF_SCANCODE == 0 {
            return ki.wVk.into();
        }
        let prefix = if ki.dwFlags & KEYEVENTF_EXTENDEDKEY == 0 {
            0
        } else {
            0xE000
        };
        // SAFETY: No preconditions.
        unsafe { MapVirtualKeyW(prefix | u32::from(ki.wScan), MAPVK_VSC_TO_VK_EX) }
    }

    #[test]
    fn a_pressed_key_arrives_as_itself() {
        // Left out: Shift, Ctrl and Alt arrive as their left key, the numpad's digits and
        // its point as what they are with Num Lock off, and the sleep key as nothing.
        let left_out = |vk: &u32| matches!(*vk, 0x10..=0x12 | 0x60..=0x69 | 0x6E | SLEEP);
        // Buttons, the named keys, letters, digits, function keys, numpad, menu, volume
        // and media keys, and the punctuation of a US keyboard.
        let keys = (0x01..=0x02)
            .chain(0x04..=0x06)
            .chain([0x08, 0x09, 0x0D, 0x13, 0x14, 0x1B])
            .chain(0x20..=0x28)
            .chain([0x2D, 0x2E])
            .chain(0x30..=0x39)
            .chain(0x41..=0x5D)
            .chain(0x6A..=0x6F)
            .chain(0x70..=0x7B)
            .chain([0x90, 0x91])
            .chain(0xA0..=0xB7)
            .chain(0xBA..=0xC0)
            .chain(0xDB..=0xDE)
            .filter(|vk| !left_out(vk));
        let wrong: Vec<String> = keys
            .map(|vk| (vk, arrives_as(vk)))
            .filter(|(sent, got)| sent != got)
            .map(|(sent, got)| format!("{sent:#x} arrives as {got:#x}"))
            .collect();
        assert!(wrong.is_empty(), "{wrong:?}");
        assert_ne!(arrives_as(SLEEP), SLEEP, "the PC would go to sleep");
    }
}
