//! What the swapchain hooks do when the hook backend refuses, when two swapchains arrive at
//! once and after `disable_all`. The backend and the swapchains are stand-ins, so nothing
//! is patched. One test function, because the hooks are process-wide.
#![cfg(windows)]
#![allow(unsafe_code)]

use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sledgehammer_hook::{HookBackend, HookError, HookErrorKind};
use sledgehammer_io::swapchain::{
    self, Dx12Hooks, HookPoint, SwapchainErrorKind, SwapchainHookConfig,
};
use windows::core::{GUID, HRESULT};

/// Records what is asked for. Refuses to enable or disable while told to.
#[derive(Default)]
struct FakeBackend {
    created: Mutex<Vec<usize>>,
    enabled: Mutex<Vec<usize>>,
    refuse: AtomicBool,
    slow_create: AtomicBool,
}

impl FakeBackend {
    fn created_among(&self, targets: &[usize]) -> Vec<usize> {
        let created = self.created.lock().unwrap();
        created
            .iter()
            .copied()
            .filter(|t| targets.contains(t))
            .collect()
    }

    fn answer(&self) -> Result<(), HookError> {
        if self.refuse.load(Ordering::SeqCst) {
            return Err(HookError::new(HookErrorKind::MemoryProtect, "refused"));
        }
        Ok(())
    }
}

impl HookBackend for FakeBackend {
    fn create(&self, target: usize, _detour: usize) -> Result<usize, HookError> {
        self.created.lock().unwrap().push(target);
        if self.slow_create.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(300));
        }
        Ok(target + 1)
    }
    fn enable(&self, target: usize) -> Result<(), HookError> {
        self.answer()?;
        self.enabled.lock().unwrap().push(target);
        Ok(())
    }
    fn disable(&self, target: usize) -> Result<(), HookError> {
        self.answer()?;
        self.enabled.lock().unwrap().retain(|t| *t != target);
        Ok(())
    }
}

unsafe extern "system" fn no_interface(
    _this: *mut c_void,
    _iid: *const GUID,
    out: *mut *mut c_void,
) -> HRESULT {
    const E_NOINTERFACE: HRESULT = HRESULT(0x8000_4002_u32 as i32);
    // SAFETY: The caller's out pointer, as QueryInterface requires.
    unsafe { *out = core::ptr::null_mut() };
    E_NOINTERFACE
}

/// An object with an `IDXGISwapChain` vtable whose `Present` is at `present`. Only
/// `QueryInterface` may be called.
struct FakeSwapchain {
    vtable: *const [usize; 18],
}

impl FakeSwapchain {
    fn new(present: usize) -> Self {
        let mut vtable = Box::new([0usize; 18]);
        vtable[0] = no_interface as *const () as usize;
        vtable[8] = present;
        Self {
            vtable: Box::leak(vtable),
        }
    }

    fn hook(&self) -> Result<Vec<HookPoint>, SwapchainErrorKind> {
        let raw = core::ptr::from_ref(&self.vtable) as usize;
        // SAFETY: A live object whose first word is an IDXGISwapChain vtable; the hooks
        // read it and call QueryInterface only.
        unsafe { swapchain::hook_from_swapchain(raw) }.map_err(|e| e.kind())
    }
}

#[test]
fn a_hook_counts_only_while_it_is_switched_on() {
    let backend = Arc::new(FakeBackend::default());
    backend.refuse.store(true, Ordering::SeqCst);
    let config = SwapchainHookConfig {
        hooks: Dx12Hooks::PresentOnly,
        exit_process: true,
        late_boot_watch: false,
    };
    let refused = SwapchainErrorKind::Hook(HookErrorKind::MemoryProtect);

    // Every hook was created and none could be switched on.
    let report = swapchain::install(backend.clone(), &config).expect("install");
    assert!(report.hooked.is_empty(), "{report:?}");
    assert!(!report.failed.is_empty(), "{report:?}");
    assert_eq!(swapchain::hooked_points(), []);

    // Two threads bring two different swapchains at the same moment. There is one slot for
    // the original Present, so only one of the two may be hooked.
    const PRESENTS: [usize; 2] = [0x1000, 0x2000];
    backend.slow_create.store(true, Ordering::SeqCst);
    std::thread::scope(|s| {
        for (present, wait_ms) in PRESENTS.into_iter().zip([0, 100]) {
            s.spawn(move || {
                std::thread::sleep(Duration::from_millis(wait_ms));
                let _ = FakeSwapchain::new(present).hook();
            });
        }
    });
    backend.slow_create.store(false, Ordering::SeqCst);
    let created = backend.created_among(&PRESENTS);
    assert_eq!(created.len(), 1, "one slot, one hook: {created:x?}");

    // Present is not running through us yet, and says so.
    let game = FakeSwapchain::new(created[0]);
    assert_eq!(game.hook(), Err(refused));
    assert!(!swapchain::present_hooked());

    // The next swapchain with the same Present tries again.
    backend.refuse.store(false, Ordering::SeqCst);
    assert_eq!(game.hook(), Ok(vec![HookPoint::Present]));
    assert!(swapchain::present_hooked());
    assert_eq!(game.hook(), Ok(vec![]), "already on");
    assert_eq!(backend.created_among(&PRESENTS).len(), 1);

    // A hook that could not be switched off is still there, and can be tried again.
    backend.refuse.store(true, Ordering::SeqCst);
    assert_eq!(swapchain::disable_all().unwrap_err().kind(), refused);
    assert!(swapchain::present_hooked());
    backend.refuse.store(false, Ordering::SeqCst);
    swapchain::disable_all().expect("disable_all");
    assert_eq!(*backend.enabled.lock().unwrap(), [] as [usize; 0]);
    assert_eq!(swapchain::hooked_points(), []);

    // The module that holds the detours may be gone soon, so nothing is hooked any more.
    let late = FakeSwapchain::new(0x3000);
    assert_eq!(late.hook(), Err(SwapchainErrorKind::NotInstalled));
    assert_eq!(game.hook(), Err(SwapchainErrorKind::NotInstalled));
    assert_eq!(*backend.enabled.lock().unwrap(), [] as [usize; 0]);
}
