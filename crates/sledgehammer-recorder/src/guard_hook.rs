//! The low-level keyboard and mouse hook behind the input guard (Windows only).
//!
//! One thread of this process installs `WH_KEYBOARD_LL` and `WH_MOUSE_LL` and runs its own
//! message loop (a low-level hook is called on the thread that installed it, while that
//! thread pumps messages). The hook reads nothing but `dwExtraInfo` of each event, tells
//! [`InputGuard::observe`] whether it carried [`INPUT_TAG`], and always passes the event
//! on with `CallNextHookEx`: it changes no input and reads no game memory.

#![allow(unsafe_code)] // Windows hooks are FFI.

use std::cell::RefCell;
use std::ptr::null_mut;
use std::sync::mpsc;
use std::sync::Arc;
use std::thread::JoinHandle;

use windows_sys::Win32::Foundation::{LPARAM, LRESULT, WPARAM};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Threading::GetCurrentThreadId;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CallNextHookEx, GetMessageW, PeekMessageW, PostThreadMessageW, SetWindowsHookExW,
    UnhookWindowsHookEx, HC_ACTION, KBDLLHOOKSTRUCT, MSG, MSLLHOOKSTRUCT, PM_NOREMOVE,
    WH_KEYBOARD_LL, WH_MOUSE_LL, WM_QUIT,
};

use crate::input_guard::{InputGuard, InputKind, INPUT_TAG};

thread_local! {
    /// The guard the hooks of this thread report to. A low-level hook runs on the thread
    /// that installed it, so each hook thread has its own.
    static GUARD: RefCell<Option<Arc<InputGuard>>> = const { RefCell::new(None) };
}

/// Reports one event to this thread's guard.
fn report(kind: InputKind, extra: usize) {
    GUARD.with(|g| {
        if let Ok(slot) = g.try_borrow() {
            if let Some(guard) = slot.as_ref() {
                guard.observe(kind, extra == INPUT_TAG);
            }
        }
    });
}

unsafe extern "system" fn keyboard_proc(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    if code == HC_ACTION as i32 && lparam != 0 {
        // SAFETY: For `WH_KEYBOARD_LL` with `HC_ACTION`, `lparam` points to a
        // `KBDLLHOOKSTRUCT` that stays valid for the duration of this call.
        let extra = unsafe { (*(lparam as *const KBDLLHOOKSTRUCT)).dwExtraInfo };
        report(InputKind::Keyboard, extra);
    }
    // SAFETY: Passes the event on unchanged; the hook handle argument is ignored.
    unsafe { CallNextHookEx(null_mut(), code, wparam, lparam) }
}

unsafe extern "system" fn mouse_proc(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    if code == HC_ACTION as i32 && lparam != 0 {
        // SAFETY: For `WH_MOUSE_LL` with `HC_ACTION`, `lparam` points to an
        // `MSLLHOOKSTRUCT` that stays valid for the duration of this call.
        let extra = unsafe { (*(lparam as *const MSLLHOOKSTRUCT)).dwExtraInfo };
        report(InputKind::Mouse, extra);
    }
    // SAFETY: Passes the event on unchanged; the hook handle argument is ignored.
    unsafe { CallNextHookEx(null_mut(), code, wparam, lparam) }
}

/// The installed hooks. Dropping it removes them and ends their thread.
pub(crate) struct GuardHook {
    thread_id: u32,
    thread: Option<JoinHandle<()>>,
}

impl GuardHook {
    /// Installs both hooks on a thread of its own, reporting to `guard`.
    ///
    /// # Errors
    /// The thread could not be started or a hook could not be installed.
    pub(crate) fn install(guard: Arc<InputGuard>) -> Result<Self, String> {
        let (tx, rx) = mpsc::channel::<Result<u32, String>>();
        let thread = std::thread::Builder::new()
            .name("sledgehammer-input-guard".into())
            .spawn(move || hook_thread(guard, &tx))
            .map_err(|e| format!("the input guard's thread could not start: {e}"))?;
        match rx.recv() {
            Ok(Ok(thread_id)) => Ok(Self {
                thread_id,
                thread: Some(thread),
            }),
            Ok(Err(e)) => {
                let _ = thread.join();
                Err(e)
            }
            Err(_) => {
                let _ = thread.join();
                Err("the input guard's thread ended before it installed its hooks".into())
            }
        }
    }
}

impl Drop for GuardHook {
    fn drop(&mut self) {
        // SAFETY: Posts WM_QUIT to the hook thread's own message queue, which exists
        // (`hook_thread` created it before it reported its id).
        unsafe { PostThreadMessageW(self.thread_id, WM_QUIT, 0, 0) };
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn hook_thread(guard: Arc<InputGuard>, tx: &mpsc::Sender<Result<u32, String>>) {
    GUARD.with(|g| *g.borrow_mut() = Some(guard));
    let mut msg = MSG::default();
    // SAFETY: A peek that removes nothing: it only makes sure this thread has a message
    // queue before its id is handed out for `PostThreadMessageW`. `msg` is valid.
    unsafe { PeekMessageW(&raw mut msg, null_mut(), 0, 0, PM_NOREMOVE) };
    // SAFETY: A null name returns the EXE's own module handle.
    let module = unsafe { GetModuleHandleW(std::ptr::null()) };
    // SAFETY: Installs a low-level hook whose procedure is a plain `extern "system"`
    // function that lives as long as the process.
    let keyboard = unsafe { SetWindowsHookExW(WH_KEYBOARD_LL, Some(keyboard_proc), module, 0) };
    if keyboard.is_null() {
        let _ = tx.send(Err(
            "the keyboard hook could not be installed (SetWindowsHookExW failed)".into(),
        ));
        return;
    }
    // SAFETY: As above, for the mouse.
    let mouse = unsafe { SetWindowsHookExW(WH_MOUSE_LL, Some(mouse_proc), module, 0) };
    if mouse.is_null() {
        // SAFETY: Removes the hook installed just above, once.
        unsafe { UnhookWindowsHookEx(keyboard) };
        let _ = tx.send(Err(
            "the mouse hook could not be installed (SetWindowsHookExW failed)".into(),
        ));
        return;
    }
    // SAFETY: No preconditions.
    let id = unsafe { GetCurrentThreadId() };
    let _ = tx.send(Ok(id));
    // The message loop that lets Windows call the hooks. It ends on WM_QUIT (0) or an
    // error (-1).
    // SAFETY: `msg` is valid; a null window handle takes this thread's messages.
    while unsafe { GetMessageW(&raw mut msg, null_mut(), 0, 0) } > 0 {}
    // SAFETY: Removes the two hooks installed above, once each.
    unsafe {
        UnhookWindowsHookEx(keyboard);
        UnhookWindowsHookEx(mouse);
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
        SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBDINPUT, KEYEVENTF_KEYUP,
        MOUSEEVENTF_MOVE, MOUSEINPUT, VK_F24,
    };

    use super::*;

    fn send(input: INPUT) {
        // SAFETY: One valid INPUT structure of the size passed.
        let sent = unsafe { SendInput(1, &raw const input, std::mem::size_of::<INPUT>() as i32) };
        assert_eq!(sent, 1, "SendInput refused the event");
    }

    /// F24 down then up: no key does anything with it.
    fn key(extra: usize) {
        for flags in [0, KEYEVENTF_KEYUP] {
            send(INPUT {
                r#type: INPUT_KEYBOARD,
                Anonymous: INPUT_0 {
                    ki: KEYBDINPUT {
                        wVk: VK_F24,
                        wScan: 0,
                        dwFlags: flags,
                        time: 0,
                        dwExtraInfo: extra,
                    },
                },
            });
        }
    }

    /// A relative move of one unit right, then one back. A move of zero distance never
    /// reaches a low-level hook (CI showed it), so the test moves the pointer a little.
    fn mouse(extra: usize) {
        for dx in [1, -1] {
            send(INPUT {
                r#type: INPUT_MOUSE,
                Anonymous: INPUT_0 {
                    mi: MOUSEINPUT {
                        dx,
                        dy: 0,
                        mouseData: 0,
                        dwFlags: MOUSEEVENTF_MOVE,
                        time: 0,
                        dwExtraInfo: extra,
                    },
                },
            });
        }
    }

    fn latched_within(guard: &InputGuard, wait: Duration) -> bool {
        let start = Instant::now();
        while start.elapsed() < wait {
            if guard.latched() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        guard.latched()
    }

    /// Needs a desktop that accepts `SendInput`; it depends on no game and on no
    /// window having focus.
    #[test]
    fn only_untagged_input_latches_the_guard() {
        for (name, send_it) in [("keyboard", key as fn(usize)), ("mouse", mouse)] {
            let guard = Arc::new(InputGuard::new());
            guard.set_on(true);
            let hook = GuardHook::install(Arc::clone(&guard)).expect("the hooks install");
            // Autopilot's own input passes.
            send_it(INPUT_TAG);
            assert!(
                !latched_within(&guard, Duration::from_millis(600)),
                "tagged {name} input latched the guard"
            );
            assert_eq!(guard.state().foreign_events, 0);
            // Anyone else's latches it, and says which device.
            send_it(0);
            assert!(
                latched_within(&guard, Duration::from_secs(5)),
                "untagged {name} input did not latch the guard"
            );
            assert_eq!(guard.state().kind.map(InputKind::as_str), Some(name));
            drop(hook);
        }
    }
}
