//! Replays a play script into the game with `SendInput` (Windows only).

#![allow(unsafe_code)] // SendInput and focus queries are FFI.

use std::collections::BTreeSet;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    MapVirtualKeyW, SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBDINPUT,
    KEYEVENTF_EXTENDEDKEY, KEYEVENTF_KEYUP, KEYEVENTF_SCANCODE, MAPVK_VK_TO_VSC,
    MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP, MOUSEEVENTF_MOVE, MOUSEEVENTF_RIGHTDOWN,
    MOUSEEVENTF_RIGHTUP, MOUSEINPUT,
};

use crate::sampler::{game_has_focus, EventSink};
use crate::script::{ActionKind, Timeline};

/// How a replay ended.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PlayOutcome {
    /// Every action ran.
    pub completed: bool,
    /// Actions sent.
    pub actions: usize,
    /// Time spent waiting for the game to get focus back.
    pub paused_ms: u64,
}

/// A running replay.
pub struct Player {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<PlayOutcome>>,
}

impl Player {
    /// Starts replaying `timeline`, writing `script` events to `events`. Input is sent
    /// only while the game has focus; the timeline pauses before an input step while it
    /// does not.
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
        let stop = Arc::new(AtomicBool::new(false));
        let s = Arc::clone(&stop);
        let thread = std::thread::Builder::new()
            .name("sledgehammer-player".into())
            .spawn(move || {
                if let Some(k) = start_key {
                    events.push("script", "waiting for the start key");
                    if !wait_for_key(k, &s) {
                        events.push("script", "stopped before it started");
                        return PlayOutcome::default();
                    }
                }
                play(&timeline, &events, &s)
            })?;
        Ok(Self {
            stop,
            thread: Some(thread),
        })
    }

    /// `true` once the replay ended.
    #[must_use]
    pub fn is_finished(&self) -> bool {
        self.thread.as_ref().is_none_or(JoinHandle::is_finished)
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
    INPUT {
        r#type: INPUT_MOUSE,
        Anonymous: INPUT_0 {
            mi: MOUSEINPUT {
                dx,
                dy,
                mouseData: 0,
                dwFlags: flags,
                time: 0,
                dwExtraInfo: 0,
            },
        },
    }
}

fn key(vk: u32, down: bool) -> INPUT {
    // Mouse buttons arrive as keys from combos like "MOUSE_RIGHT".
    match vk {
        0x01 => {
            return mouse(
                if down {
                    MOUSEEVENTF_LEFTDOWN
                } else {
                    MOUSEEVENTF_LEFTUP
                },
                0,
                0,
            )
        }
        0x02 => {
            return mouse(
                if down {
                    MOUSEEVENTF_RIGHTDOWN
                } else {
                    MOUSEEVENTF_RIGHTUP
                },
                0,
                0,
            )
        }
        _ => {}
    }
    // Scan codes, so games that read DirectInput or raw input see the key too.
    // SAFETY: No preconditions.
    let scan = unsafe { MapVirtualKeyW(vk, MAPVK_VK_TO_VSC) } as u16;
    let extended = matches!(vk, 0x21..=0x28 | 0x2D | 0x2E | 0xA3 | 0xA5 | 0x5B | 0x5C);
    let mut flags = KEYEVENTF_SCANCODE;
    if extended {
        flags |= KEYEVENTF_EXTENDEDKEY;
    }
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
                dwExtraInfo: 0,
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

fn play(t: &Timeline, events: &EventSink, stop: &AtomicBool) -> PlayOutcome {
    events.push("script", &format!("start: {}", t.name));
    let start = Instant::now();
    let mut paused = Duration::ZERO;
    let mut held: BTreeSet<u32> = BTreeSet::new();
    let mut out = PlayOutcome::default();
    'actions: for a in &t.actions {
        loop {
            if stop.load(Ordering::Acquire) {
                break 'actions;
            }
            // Input waits for the game to have focus; markers and waits do not.
            let sends_input = !matches!(a.kind, ActionKind::Marker(_));
            if sends_input && !game_has_focus() {
                release(&held);
                events.push("script", "paused: the game lost focus");
                let lost = Instant::now();
                while !game_has_focus() {
                    if stop.load(Ordering::Acquire) {
                        break 'actions;
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
                paused += lost.elapsed();
                events.push("script", "resumed");
                let downs: Vec<INPUT> = held.iter().map(|&k| key(k, true)).collect();
                if !downs.is_empty() {
                    send(&downs);
                }
            }
            let due = Duration::from_millis(a.at) + paused;
            let now = start.elapsed();
            if now >= due {
                break;
            }
            std::thread::sleep((due - now).min(Duration::from_millis(5)));
        }
        match &a.kind {
            ActionKind::KeyDown(k) => {
                held.insert(*k);
                send(&[key(*k, true)]);
            }
            ActionKind::KeyUp(k) => {
                held.remove(k);
                send(&[key(*k, false)]);
            }
            ActionKind::MouseMove(dx, dy) => send(&[mouse(MOUSEEVENTF_MOVE, *dx, *dy)]),
            ActionKind::MouseDown(right) => send(&[mouse(
                if *right {
                    MOUSEEVENTF_RIGHTDOWN
                } else {
                    MOUSEEVENTF_LEFTDOWN
                },
                0,
                0,
            )]),
            ActionKind::MouseUp(right) => send(&[mouse(
                if *right {
                    MOUSEEVENTF_RIGHTUP
                } else {
                    MOUSEEVENTF_LEFTUP
                },
                0,
                0,
            )]),
            ActionKind::Marker(label) => events.push("script", label),
        }
        out.actions += 1;
    }
    release(&held);
    out.completed = out.actions == t.actions.len();
    out.paused_ms = u64::try_from(paused.as_millis()).unwrap_or(u64::MAX);
    events.push("script", if out.completed { "end" } else { "stopped" });
    out
}
