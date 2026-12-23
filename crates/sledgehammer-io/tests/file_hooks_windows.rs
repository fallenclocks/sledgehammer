//! File-open hooks against real `CreateFileW` calls in this process.
//!
//! One test function, because the hooks are process-wide and install once.
#![cfg(windows)]

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::sync::Arc;

use sledgehammer_hook::{platform_backend, HookErrorKind};
use sledgehammer_io::files::{
    self, in_file_hook, FileHookOptions, HookState, OpenApi, OpenRequest, RedirectPolicy,
    SuffixRedirects, SwappableRedirects, WidePath,
};

const MODE_SUFFIX: u8 = 0;
const MODE_PANIC: u8 = 1;
const MODE_NESTED_OPEN: u8 = 2;
const MODE_LOG_AFTER: u8 = 3;

/// Delegates to a suffix index, or misbehaves on purpose.
struct TestPolicy {
    mode: AtomicU8,
    inner: SwappableRedirects,
    nested_path: std::sync::Mutex<Option<PathBuf>>,
    calls: AtomicUsize,
}

impl RedirectPolicy for TestPolicy {
    fn redirect(&self, request: &OpenRequest<'_>, open: &mut dyn FnMut(WidePath<'_>)) {
        assert_eq!(request.api(), OpenApi::CreateFileW);
        assert!(in_file_hook(), "policy runs inside the guard");
        self.calls.fetch_add(1, Ordering::Relaxed);
        match self.mode.load(Ordering::Relaxed) {
            MODE_PANIC if is_ours(request) => panic!("test policy panics on purpose"),
            MODE_NESTED_OPEN if is_ours(request) => {
                // A nested open on this thread must bypass the policy, not recurse.
                let path = self.nested_path.lock().unwrap().clone().unwrap();
                let before = self.calls.load(Ordering::Relaxed);
                let nested = fs::read_to_string(path).unwrap();
                assert_eq!(nested, "nested");
                assert_eq!(self.calls.load(Ordering::Relaxed), before);
            }
            _ => {}
        }
        self.inner.redirect(request, open);
        if self.mode.load(Ordering::Relaxed) == MODE_LOG_AFTER && is_ours(request) {
            // What a policy with a log file does. It leaves its own last-error code behind.
            let path = self.nested_path.lock().unwrap().clone().unwrap();
            fs::write(path, "nested").unwrap();
        }
    }
}

fn is_ours(request: &OpenRequest<'_>) -> bool {
    String::from_utf16_lossy(request.path()).contains("sh_io_hook_test")
}

#[test]
fn create_file_w_is_redirected_by_the_policy() {
    let dir = std::env::temp_dir().join(format!("sh_io_hook_test_{}", std::process::id()));
    let game_dir = dir.join("game").join("media");
    fs::create_dir_all(&game_dir).unwrap();
    fs::create_dir_all(dir.join("mods")).unwrap();
    let game_file = game_dir.join("hero.bin");
    let mod_file = dir.join("mods").join("hero.bin");
    let nested_file = dir.join("mods").join("nested.txt");
    fs::write(&game_file, "original").unwrap();
    fs::write(&mod_file, "replacement").unwrap();
    fs::write(&nested_file, "nested").unwrap();

    let policy = Arc::new(TestPolicy {
        mode: AtomicU8::new(MODE_SUFFIX),
        inner: SwappableRedirects::new(),
        nested_path: std::sync::Mutex::new(Some(nested_file)),
        calls: AtomicUsize::new(0),
    });

    let status = files::install(
        platform_backend().into(),
        policy.clone(),
        FileHookOptions {
            create_file_w: true,
            direct_storage: true,
        },
    )
    .expect("install file hooks");
    assert_eq!(status.create_file_w, HookState::Installed);
    // The test process never loads dstorage.dll.
    assert_eq!(status.direct_storage, HookState::Pending);
    assert!(!files::poll_late_directstorage());
    assert_eq!(files::status(), status);

    // Nothing mounted: the game's file is opened.
    assert_eq!(fs::read_to_string(&game_file).unwrap(), "original");
    assert!(
        policy.calls.load(Ordering::Relaxed) > 0,
        "opens reach the policy"
    );

    // The game asks Windows why an open failed. It gets the answer for its own open, not
    // for whatever the policy did afterwards.
    policy.inner.publish(SuffixRedirects::build(
        [("media/hero.bin", dir.join("mods").join("missing.bin"))],
        None,
    ));
    const ERROR_FILE_NOT_FOUND: i32 = 2;
    for mode in [MODE_SUFFIX, MODE_LOG_AFTER] {
        policy.mode.store(mode, Ordering::Relaxed);
        let err = fs::File::open(&game_file).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(ERROR_FILE_NOT_FOUND), "{mode}");
    }
    policy.mode.store(MODE_SUFFIX, Ordering::Relaxed);

    // Mounted: the replacement is served, and only for whole-component matches.
    policy.inner.publish(SuffixRedirects::build(
        [("media/hero.bin", &mod_file)],
        None,
    ));
    assert_eq!(fs::read_to_string(&game_file).unwrap(), "replacement");
    let verbatim = format!(r"\\?\{}", game_file.display());
    assert_eq!(fs::read_to_string(verbatim).unwrap(), "replacement");
    assert_eq!(policy.inner.current().hit_count("media/hero.bin"), 2);

    // A write goes to the game's own file and leaves the mod's file alone.
    fs::write(&game_file, "saved by the game").unwrap();
    assert_eq!(fs::read_to_string(&mod_file).unwrap(), "replacement");
    assert_eq!(fs::read_to_string(&game_file).unwrap(), "replacement");
    fs::write(&game_file, "original").unwrap();

    // A nested open from inside the policy goes straight through.
    policy.mode.store(MODE_NESTED_OPEN, Ordering::Relaxed);
    assert_eq!(fs::read_to_string(&game_file).unwrap(), "replacement");

    // A panicking policy is caught at the detour; the game's own path opens.
    policy.mode.store(MODE_PANIC, Ordering::Relaxed);
    assert_eq!(fs::read_to_string(&game_file).unwrap(), "original");
    policy.mode.store(MODE_SUFFIX, Ordering::Relaxed);

    // Unmounted again: back to the game's file.
    let current = policy.inner.current();
    policy.inner.publish(SuffixRedirects::build(
        Vec::<(&str, PathBuf)>::new(),
        Some(&current),
    ));
    assert_eq!(fs::read_to_string(&game_file).unwrap(), "original");

    // Installing twice is refused.
    let again = files::install(
        platform_backend().into(),
        Arc::new(SwappableRedirects::new()),
        FileHookOptions::default(),
    )
    .unwrap_err();
    assert_eq!(again.kind(), HookErrorKind::AlreadyCreated);

    let _ = fs::remove_dir_all(&dir);
}
