//! The `primitives` scenario (Windows only): proves the hook primitives in a running
//! process, on fixtures the dummy host exports as `sh_dummy_primitives`
//! (`dummy_host_api::DummyPrimitives`). The unit tests run them on memory the test
//! allocated, on one thread; here other threads run the code being patched, the
//! vtables are the compiler's own, and the image is the loaded EXE.
//!
//! A process without the export (a real game) has no fixtures; the checks are skipped
//! there.

#![allow(unsafe_code)]

use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use dummy_host_api::{
    DummyPrimitives, PrimitiveTargetFn, DUMMY_PRIMITIVES_EXPORT, DUMMY_PRIMITIVES_VERSION,
    PRIMITIVES_CALLER_LEN, PRIMITIVES_DETOUR_RESULT, PRIMITIVES_STRADDLE_LEN,
};
use sledgehammer_abi::ShStatus;
use sledgehammer_hook::{
    guarded_create, patch_ledger, windows_page_protect, HookBackend, HookErrorKind, HookMechanism,
    InstanceShadowVtable, IntraFuncCallSiteHook, MinHookBackend, RdataVtableSlotGuard,
};
use sledgehammer_rt::RuntimeSession;
use sledgehammer_scan::{
    Anchor, AnchorTable, BuildEntry, BytePattern, EntryState, PeImage, RuntimeTable, Rva,
    Signature, TargetKind,
};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::Memory::{VirtualQuery, MEMORY_BASIC_INFORMATION};

use crate::results::Status;

/// The capability domain of the session check's anchors.
const DOMAIN: &str = "selftest";
const GET_HEALTH: &str = "selftest.get_health";
const APPLY_DAMAGE: &str = "selftest.apply_damage";
const CALLER: &str = "selftest.caller";
const STRADDLE: &str = "selftest.straddle";

/// What the MinHook detour on `get_health` returns.
const FOREIGN_RESULT: u64 = 555;
/// What the session's hook on `apply_damage` adds to the original result.
const SESSION_ADDS: u64 = 1000;
/// What the per-instance detour of `kind()` returns.
const KIND_DETOUR: i32 = 99;

/// Install/remove cycles of the call-site check.
const CALL_SITE_CYCLES: u32 = 10_000;
/// Install/restore cycles per thread of the slot-guard check.
const SLOT_GUARD_CYCLES: u32 = 5_000;

/// `PAGE_READONLY`.
const PAGE_READONLY: u32 = 0x02;

/// One check's verdict.
pub(crate) type Outcome = (Status, String);

/// Start RVAs of the dummy host's save fixtures, `Ok(None)` when this process does not
/// export them (a real game).
pub(crate) fn lifecycle_fixture() -> Result<Option<crate::checks::LifecycleFixture>, String> {
    use dummy_host_api::{DummyLifecycle, DUMMY_LIFECYCLE_EXPORT, DUMMY_LIFECYCLE_VERSION};
    // SAFETY: The main module's handle is its load address; no reference is taken.
    let module = unsafe { GetModuleHandleW(std::ptr::null()) };
    if module.is_null() {
        return Err("no main module".into());
    }
    // SAFETY: `module` is loaded; the name is NUL-terminated.
    let Some(sym) = (unsafe { GetProcAddress(module, DUMMY_LIFECYCLE_EXPORT.as_ptr()) }) else {
        return Ok(None);
    };
    let ptr = sym as usize as *const DummyLifecycle;
    // SAFETY: The export names a `DummyLifecycle` static of the host; its first two
    // fields are read before the rest is trusted.
    let (size, version) = unsafe { ((*ptr).struct_size, (*ptr).version) };
    if version != DUMMY_LIFECYCLE_VERSION
        || (size as usize) < core::mem::size_of::<DummyLifecycle>()
    {
        return Err(format!(
            "the host's lifecycle table is version {version}, {size} bytes; this core reads version {DUMMY_LIFECYCLE_VERSION}"
        ));
    }
    // SAFETY: Checked above; the static lives as long as the process.
    let table = unsafe { &*ptr };
    let base = module as usize;
    let rva = |f: Option<dummy_host_api::LifecycleFn>, name: &str| -> Result<u32, String> {
        let f = f.ok_or_else(|| format!("the host's lifecycle table has no {name}"))?;
        (f as usize)
            .checked_sub(base)
            .and_then(|r| u32::try_from(r).ok())
            .ok_or_else(|| format!("{name} is outside the host's image"))
    };
    Ok(Some(crate::checks::LifecycleFixture {
        save_game: rva(table.save_game, "save_game")?,
        write_save_file: rva(table.write_save_file, "write_save_file")?,
        load_game: rva(table.load_game, "load_game")?,
        read_save_file: rva(table.read_save_file, "read_save_file")?,
        write_log: rva(table.write_log, "write_log")?,
    }))
}

/// The host's fixtures and where its image is loaded.
#[derive(Clone, Copy)]
pub(crate) struct Fixtures {
    table: &'static DummyPrimitives,
    base: usize,
}

impl Fixtures {
    /// The host's fixtures, `Ok(None)` when this process does not export them.
    pub(crate) fn find() -> Result<Option<Self>, String> {
        // SAFETY: The main module's handle is its load address; no reference is taken.
        let module = unsafe { GetModuleHandleW(std::ptr::null()) };
        if module.is_null() {
            return Err("no main module".into());
        }
        // SAFETY: `module` is loaded; the name is NUL-terminated.
        let Some(sym) = (unsafe { GetProcAddress(module, DUMMY_PRIMITIVES_EXPORT.as_ptr()) })
        else {
            return Ok(None);
        };
        let ptr = sym as usize as *const DummyPrimitives;
        // SAFETY: The export names a `DummyPrimitives` static of the host; its first two
        // fields are read before the rest is trusted.
        let (size, version) = unsafe { ((*ptr).struct_size, (*ptr).version) };
        if version != DUMMY_PRIMITIVES_VERSION
            || (size as usize) < core::mem::size_of::<DummyPrimitives>()
        {
            return Err(format!(
                "the host's primitives table is version {version}, {size} bytes; this core reads version {DUMMY_PRIMITIVES_VERSION}"
            ));
        }
        Ok(Some(Self {
            // SAFETY: Checked above; the static lives as long as the process.
            table: unsafe { &*ptr },
            base: module as usize,
        }))
    }

    fn rva(&self, va: usize) -> Result<u32, String> {
        va.checked_sub(self.base)
            .and_then(|r| u32::try_from(r).ok())
            .ok_or_else(|| format!("{va:#x} is not in the host image at {:#x}", self.base))
    }
}

fn need<T>(f: Option<T>, name: &str) -> Result<T, String> {
    f.ok_or_else(|| format!("the host has no {name} fixture"))
}

fn call(f: PrimitiveTargetFn, a: u64, b: u64) -> u64 {
    let f = core::hint::black_box(f);
    // SAFETY: Every assembly fixture is a Win64 function of this signature.
    unsafe { f(a, b, 0, 0) }
}

fn snapshot(va: usize, len: usize) -> Vec<u8> {
    // SAFETY: Callers pass a fixture function and its length; it is mapped code.
    unsafe { std::slice::from_raw_parts(va as *const u8, len) }.to_vec()
}

fn page_protection(addr: usize) -> Result<u32, String> {
    // SAFETY: MEMORY_BASIC_INFORMATION is plain data; all zeros is a valid value.
    let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: `mbi` is a valid out-buffer of the size passed.
    let got = unsafe {
        VirtualQuery(
            addr as *const c_void,
            &raw mut mbi,
            core::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
        )
    };
    if got == 0 {
        return Err(format!(
            "VirtualQuery({addr:#x}) failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(mbi.Protect)
}

fn outcome(r: Result<String, String>) -> Outcome {
    match r {
        Ok(detail) => (Status::Pass, detail),
        Err(detail) => (Status::Fail, detail),
    }
}

// --- Detours that live in the test core (reached through MinHook's relay or a pointer) --

/// A virtual method taking only `this` and returning an `int`.
type ThisCallFn = extern "C" fn(*const c_void) -> i32;
/// MSVC's scalar deleting destructor.
type DtorFn = extern "C" fn(*mut c_void, u32) -> *mut c_void;

/// The trampoline to the original `apply_damage` while the session's hook is in.
static SESSION_TRAMPOLINE: AtomicUsize = AtomicUsize::new(0);

extern "C" fn foreign_detour(_: u64, _: u64, _: u64, _: u64) -> u64 {
    FOREIGN_RESULT
}

extern "C" fn session_detour(a: u64, b: u64, c: u64, d: u64) -> u64 {
    let t = SESSION_TRAMPOLINE.load(Ordering::Acquire);
    if t == 0 {
        return 0;
    }
    // SAFETY: MinHook's trampoline to the original `apply_damage`, same signature.
    let original: PrimitiveTargetFn = unsafe { std::mem::transmute::<usize, PrimitiveTargetFn>(t) };
    // SAFETY: As above.
    let result = unsafe { original(a, b, c, d) };
    result + SESSION_ADDS
}

extern "C" fn kind_detour(_this: *const c_void) -> i32 {
    KIND_DETOUR
}

extern "C" fn dtor_detour(this: *mut c_void, _flags: u32) -> *mut c_void {
    this
}

extern "C" fn seats_detour(_this: *const c_void) -> i32 {
    9
}

// --- 1. Session over the live image ---------------------------------------------------

/// Builds the runtime table for the host's fixture functions from the EXE on disk.
fn fixture_table(fx: &Fixtures, sha: &str, disk: &PeImage<'_>) -> Result<RuntimeTable, String> {
    let t = fx.table;
    let funcs = [
        (GET_HEALTH, need(t.get_health, "get_health")? as usize),
        (APPLY_DAMAGE, need(t.apply_damage, "apply_damage")? as usize),
        (CALLER, need(t.caller, "caller")? as usize),
        (STRADDLE, need(t.straddle, "straddle")? as usize),
    ];
    let mut table = AnchorTable::new();
    let mut build = BuildEntry::default();
    for (id, va) in funcs {
        let rva = Rva(fx.rva(va)?);
        let bytes = disk
            .read(rva, 8)
            .ok_or_else(|| format!("{id}: RVA {rva} is not in the EXE file"))?;
        let hex: Vec<String> = bytes.iter().map(|b| format!("{b:02X}")).collect();
        let pattern = BytePattern::parse(&hex.join(" ")).map_err(|e| format!("{id}: {e}"))?;
        let sig = Signature::Pattern {
            pattern,
            offset: 0,
            rip: None,
        };
        table.anchors.insert(
            id.to_owned(),
            Anchor::new(TargetKind::Function, vec![sig]).with_domain(DOMAIN),
        );
        build.offsets.insert(id.to_owned(), rva);
    }
    table.builds.insert(sha.to_owned(), build);
    RuntimeTable::compile(&table, sha, disk, 12)
}

/// Boots a session over a copy of the image as it is loaded now.
fn boot(table: &RuntimeTable, sha: &str, base: usize) -> Result<(RuntimeSession, Vec<u8>), String> {
    let (loaded_at, live, unreadable) = sledgehammer_recorder::copy_main_module()?;
    if loaded_at as usize != base {
        return Err(format!(
            "the main module moved: {loaded_at:#x}, expected {base:#x}"
        ));
    }
    if unreadable > 0 {
        return Err(format!(
            "{unreadable} bytes of the loaded image could not be read"
        ));
    }
    let image = PeImage::from_mapped(&live, loaded_at).map_err(|e| e.to_string())?;
    let session = RuntimeSession::from_runtime_table(table.clone(), sha, &image, base)
        .map_err(|e| format!("the session refused to boot: {e}"))?;
    Ok((session, live))
}

/// `primitives.session`: a session over the live image resolves every entry; a foreign
/// detour on one function leaves its domain usable; a hook placed through the session
/// works end to end.
pub(crate) fn session(fx: &Fixtures, sha: Option<&str>) -> Outcome {
    outcome(session_inner(fx, sha))
}

fn session_inner(fx: &Fixtures, sha: Option<&str>) -> Result<String, String> {
    let sha = sha.ok_or("the EXE's SHA-256 is unknown (build.identity failed)")?;
    let t = fx.table;
    let get_health = need(t.get_health, "get_health")?;
    let apply_damage = need(t.apply_damage, "apply_damage")?;
    let exe = std::env::current_exe().map_err(|e| format!("no EXE path: {e}"))?;
    let file = std::fs::read(&exe).map_err(|e| format!("cannot read {}: {e}", exe.display()))?;
    let disk = PeImage::from_file_bytes(&file).map_err(|e| e.to_string())?;
    let table = fixture_table(fx, sha, &disk)?;
    let quarantined: Vec<&String> = table
        .entries
        .iter()
        .filter(|(_, e)| e.quarantined)
        .map(|(id, _)| id)
        .collect();
    if !quarantined.is_empty() {
        return Err(format!(
            "compiled against the EXE file, quarantined: {quarantined:?}"
        ));
    }

    // A clean image: everything resolves.
    let (first, _) = boot(&table, sha, fx.base)?;
    let missing: Vec<&String> = table
        .entries
        .keys()
        .filter(|id| !first.resolved().contains_key(*id))
        .collect();
    if !missing.is_empty() {
        return Err(format!(
            "over the live image these did not resolve: {missing:?}"
        ));
    }

    // Another tool detours get_health first.
    let backend = MinHookBackend;
    let target = get_health as usize;
    backend
        .create(target, foreign_detour as PrimitiveTargetFn as usize)
        .map_err(|e| format!("MinHook on get_health: {e}"))?;
    backend
        .enable(target)
        .map_err(|e| format!("MinHook on get_health: {e}"))?;
    let result = (|| {
        let got = call(get_health, 1, 0);
        if got != FOREIGN_RESULT {
            return Err(format!(
                "the foreign detour is in, but get_health returned {got} (want {FOREIGN_RESULT})"
            ));
        }
        let (second, live) = boot(&table, sha, fx.base)?;
        let image = PeImage::from_mapped(&live, fx.base as u64).map_err(|e| e.to_string())?;
        let state = second.table().entry_state(GET_HEALTH, &image);
        if !matches!(state, Some(EntryState::ForeignDetour(_))) {
            return Err(format!(
                "get_health with a foreign detour reads as {state:?}, want ForeignDetour"
            ));
        }
        if second.domain_status(DOMAIN) != ShStatus::Ok {
            return Err(format!(
                "one foreign detour quarantined the '{DOMAIN}' domain"
            ));
        }
        if second.resolve_rva(GET_HEALTH).is_err() || second.resolve_rva(CALLER).is_err() {
            return Err(
                "with the foreign detour in, the domain's entries no longer resolve".into(),
            );
        }

        // A hook placed through the session on a clean function.
        let (va, mechanism, policy) = second
            .hook_policy_for(APPLY_DAMAGE)
            .map_err(|s| format!("hook_policy_for({APPLY_DAMAGE}): {s:?}"))?;
        if va != apply_damage as usize || mechanism != HookMechanism::InlinePrologue {
            return Err(format!(
                "hook_policy_for({APPLY_DAMAGE}) gave {va:#x} {mechanism:?}, want {:#x} InlinePrologue",
                apply_damage as usize
            ));
        }
        let trampoline = guarded_create(
            &backend,
            va,
            session_detour as PrimitiveTargetFn as usize,
            policy,
        )
        .map_err(|e| format!("hooking {APPLY_DAMAGE} through the session: {e}"))?;
        SESSION_TRAMPOLINE.store(trampoline, Ordering::Release);
        backend.enable(va).map_err(|e| e.to_string())?;
        let hooked = call(apply_damage, 1, 50);
        backend.disable(va).map_err(|e| e.to_string())?;
        let restored = call(apply_damage, 1, 50);
        if hooked != 50 + SESSION_ADDS || restored != 50 {
            return Err(format!(
                "through the session's hook apply_damage returned {hooked} (want {}), after it {restored} (want 50)",
                50 + SESSION_ADDS
            ));
        }
        Ok(format!(
            "{} entries resolved over the live image; get_health with a foreign detour is {state:?} and the '{DOMAIN}' domain stays usable; apply_damage hooked through the session returned {hooked}, then 50 again",
            table.entries.len()
        ))
    })();
    let off = backend.disable(target);
    let after = call(get_health, 1, 0);
    let detail = result?;
    off.map_err(|e| format!("taking the foreign detour out: {e}"))?;
    if after != 100 {
        return Err(format!(
            "get_health returned {after} after the foreign detour came out"
        ));
    }
    Ok(detail)
}

// --- 2. Call-site hook under load ------------------------------------------------------

/// `primitives.call_site`: another thread calls through the site while this one puts
/// the hook in and takes it out; then the straddling site is refused.
pub(crate) fn call_site(fx: &Fixtures) -> Outcome {
    match call_site_inner(fx) {
        Ok(o) => o,
        Err(e) => (Status::Fail, e),
    }
}

fn call_site_inner(fx: &Fixtures) -> Result<Outcome, String> {
    let t = fx.table;
    let caller = need(t.caller, "caller")?;
    let straddle = need(t.straddle, "straddle")?;
    let detour = need(t.detour, "detour")? as usize;
    let apply_damage = need(t.apply_damage, "apply_damage")? as usize;
    let get_health = need(t.get_health, "get_health")? as usize;
    let caller_va = caller as usize;
    let straddle_va = straddle as usize;
    let before = snapshot(caller_va, PRIMITIVES_CALLER_LEN);

    let stop = AtomicBool::new(false);
    let calls = AtomicU64::new(0);
    let (original, detoured, other, last_other) = (
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
    );
    let mut install_error = None;
    let mut cycles = 0u32;
    std::thread::scope(|s| {
        s.spawn(|| {
            while !stop.load(Ordering::Relaxed) {
                match call(caller, 1, 50) {
                    50 => original.fetch_add(1, Ordering::Relaxed),
                    PRIMITIVES_DETOUR_RESULT => detoured.fetch_add(1, Ordering::Relaxed),
                    v => {
                        last_other.store(v, Ordering::Relaxed);
                        other.fetch_add(1, Ordering::Relaxed)
                    }
                };
                calls.fetch_add(1, Ordering::Release);
            }
        });
        let started = Instant::now();
        while calls.load(Ordering::Acquire) < 1000 && started.elapsed() < Duration::from_secs(5) {
            std::thread::yield_now();
        }
        for _ in 0..CALL_SITE_CYCLES {
            // SAFETY: `caller` is mapped code of this length; the detour is a function of
            // the call's signature in the host image; `windows_page_protect` handles
            // the operand's page.
            let installed = unsafe {
                IntraFuncCallSiteHook::install(
                    caller_va,
                    PRIMITIVES_CALLER_LEN,
                    0,
                    Some(apply_damage),
                    detour,
                    Some(windows_page_protect),
                )
            };
            let mut hook = match installed {
                Ok(h) => h,
                Err(e) => {
                    install_error = Some(format!("install #{cycles}: {e}"));
                    break;
                }
            };
            // Let the other thread run through the hooked site a couple of times.
            let seen = calls.load(Ordering::Acquire);
            for _ in 0..20_000 {
                if calls.load(Ordering::Acquire) >= seen + 2 {
                    break;
                }
                core::hint::spin_loop();
            }
            // SAFETY: As above.
            if let Err(e) = unsafe { hook.unhook() } {
                install_error = Some(format!("remove #{cycles}: {e}"));
                std::mem::forget(hook);
                break;
            }
            cycles += 1;
        }
        stop.store(true, Ordering::Relaxed);
    });
    if let Some(e) = install_error {
        return Ok((Status::Fail, e));
    }
    if snapshot(caller_va, PRIMITIVES_CALLER_LEN) != before {
        return Ok((
            Status::Fail,
            "caller's bytes differ after the last removal".into(),
        ));
    }
    let (status, mut detail) = crate::checks::call_site_under_load(
        cycles,
        original.load(Ordering::Relaxed),
        detoured.load(Ordering::Relaxed),
        other.load(Ordering::Relaxed),
        last_other.load(Ordering::Relaxed),
    );
    if status != Status::Pass {
        return Ok((status, detail));
    }

    // The straddling site.
    if (straddle_va + 61) % 64 <= 60 {
        return Ok((
            Status::Fail,
            format!(
                "{detail}; but straddle's operand at {:#x} does not cross a cache line",
                straddle_va + 61
            ),
        ));
    }
    let before = snapshot(straddle_va, PRIMITIVES_STRADDLE_LEN);
    // SAFETY: As above, for `straddle`.
    let refused = unsafe {
        IntraFuncCallSiteHook::install(
            straddle_va,
            PRIMITIVES_STRADDLE_LEN,
            0,
            Some(get_health),
            detour,
            Some(windows_page_protect),
        )
    };
    let unchanged = snapshot(straddle_va, PRIMITIVES_STRADDLE_LEN) == before;
    match refused {
        Err(e) if e.kind() == HookErrorKind::CallSiteStraddlesCacheLine && unchanged => {
            detail.push_str("; the straddling call was refused and left unchanged");
            Ok((Status::Pass, detail))
        }
        Err(e) => Ok((
            Status::Fail,
            format!(
                "{detail}; the straddling call: {e} ({:?}), bytes unchanged: {unchanged}",
                e.kind()
            ),
        )),
        Ok(mut h) => {
            // SAFETY: As above.
            let _ = unsafe { h.unhook() };
            Ok((
                Status::Fail,
                format!("{detail}; the straddling call was hooked"),
            ))
        }
    }
}

// --- 3. Vtable copy and RTTI -----------------------------------------------------------

/// `primitives.vtable_copy`: hooking `kind()` on one object keeps `typeid` and
/// `dynamic_cast` answering as before, leaves other objects alone, and a restore over a
/// new object in the same memory is refused.
pub(crate) fn vtable_copy(fx: &Fixtures) -> Outcome {
    let t = fx.table;
    let (Some(make), Some(destroy), Some(call_kind), Some(typeid_is), Some(cast_ok), Some(kind)) = (
        t.rtti_make,
        t.rtti_destroy,
        t.rtti_call_kind,
        t.rtti_typeid_is,
        t.rtti_cast_ok,
        t.rtti_kind,
    ) else {
        return (
            Status::Skip,
            "this host build has no RTTI fixture (needs MSVC)".into(),
        );
    };
    // SAFETY: The fixture's C functions; `p` is the live object they made.
    let observe = |p: *const c_void, which: i32| unsafe {
        (
            call_kind(p),
            typeid_is(p, which),
            cast_ok(p, 0),
            cast_ok(p, 1),
        )
    };
    // SAFETY: Constructs a player in the host's buffer.
    let p = unsafe { make(0) };
    let want_player = (2, 1, 1, 0);
    let before = observe(p, 0);
    if before != want_player {
        // SAFETY: Destroys the object made above.
        unsafe { destroy(p) };
        return (Status::Fail, format!("unhooked player: (kind, typeid, is player, is vehicle) = {before:?}, want {want_player:?}"));
    }
    let vptr = p.cast::<*const usize>();
    // SAFETY: `p` is a live polymorphic object whose first word is its vtable pointer;
    // DummyPlayer's vtable has 2 slots (destructor, kind) and the locator word before.
    let mut hook = match unsafe {
        InstanceShadowVtable::install(vptr, 2, 1, kind_detour as ThisCallFn as usize)
    } {
        Ok(h) => h,
        Err(e) => {
            // SAFETY: As above.
            unsafe { destroy(p) };
            return (Status::Fail, format!("install: {e}"));
        }
    };
    let hooked = observe(p, 0);
    // SAFETY: The fixture's static player.
    let other = unsafe { kind(0) };
    // SAFETY: The object is still alive.
    let restored = unsafe { hook.restore() };
    let after = observe(p, 0);
    let mut problems = Vec::new();
    if hooked != (KIND_DETOUR, 1, 1, 0) {
        problems.push(format!("hooked: {hooked:?}, want ({KIND_DETOUR}, 1, 1, 0)"));
    }
    if other != 2 {
        problems.push(format!(
            "the static player's kind() returned {other} while another player was hooked"
        ));
    }
    if let Err(e) = restored {
        problems.push(format!("restore: {e}"));
    }
    if after != want_player {
        problems.push(format!("after restore: {after:?}"));
    }

    // Destroy and reuse the memory while hooked.
    // SAFETY: As above.
    let reuse = match unsafe {
        InstanceShadowVtable::install(vptr, 2, 1, kind_detour as ThisCallFn as usize)
    } {
        Ok(mut again) => {
            // SAFETY: Destroys the player and makes a vehicle in the same buffer.
            let q = unsafe {
                destroy(p);
                make(1)
            };
            // SAFETY: The memory now holds a live vehicle.
            let conflict = unsafe { again.restore() };
            let vehicle = observe(q, 1);
            let ok = q == p
                && matches!(&conflict, Err(e) if e.kind() == HookErrorKind::PatchConflict)
                && vehicle == (3, 1, 0, 1);
            // SAFETY: Destroys the vehicle.
            unsafe { destroy(q) };
            if !ok {
                problems.push(format!(
                    "after destroy and reuse: restore gave {conflict:?} (want PatchConflict), the vehicle {vehicle:?} (want (3, 1, 0, 1))"
                ));
            }
            // Dropping it tries once more and leaves the memory alone.
            drop(again);
            "restore over a vehicle in the same memory was refused with PatchConflict"
        }
        Err(e) => {
            // SAFETY: As above.
            unsafe { destroy(p) };
            problems.push(format!("second install: {e}"));
            ""
        }
    };
    if problems.is_empty() {
        (
            Status::Pass,
            format!("kind() reached the detour on the hooked player only; typeid and dynamic_cast unchanged; restored; {reuse}"),
        )
    } else {
        (Status::Fail, problems.join("; "))
    }
}

// --- 4. Slot guards on a real read-only vtable -----------------------------------------

/// The `.rdata` vtable of the static car's `DummyDriveable` subobject: slot 0 is its
/// destructor, slot 1 `seats()`.
fn driveable_vtable(fx: &Fixtures) -> Option<*mut usize> {
    let object = fx.table.rtti_object?;
    // SAFETY: Object 3 is the static car's DummyDriveable subobject; its first word is
    // the vtable pointer.
    Some(unsafe { *object(3).cast::<*mut usize>() })
}

/// `primitives.slot_guards`: two guards on two slots of one `.rdata` vtable, installed
/// and restored from two threads, interleaved.
pub(crate) fn slot_guards(fx: &Fixtures) -> Outcome {
    let Some(vtable) = driveable_vtable(fx) else {
        return (
            Status::Skip,
            "this host build has no RTTI fixture (needs MSVC)".into(),
        );
    };
    let vt = vtable as usize;
    let page_before = match page_protection(vt) {
        Ok(p) => p,
        Err(e) => return (Status::Fail, e),
    };
    if page_before & 0xFF != PAGE_READONLY {
        return (
            Status::Fail,
            format!("the vtable's page is {page_before:#x}, not read-only: not in .rdata?"),
        );
    }
    // SAFETY: Slots 0 and 1 of a live vtable.
    let originals = unsafe { [vtable.read(), vtable.add(1).read()] };
    let detours = [
        dtor_detour as DtorFn as usize,
        seats_detour as ThisCallFn as usize,
    ];
    let errors: Vec<String> = std::thread::scope(|s| {
        let workers: Vec<_> = (0..2usize)
            .map(|slot| {
                let original = originals[slot];
                let detour = detours[slot];
                s.spawn(move || -> Result<(), String> {
                    let slot_ptr = (vt + slot * core::mem::size_of::<usize>()) as *mut usize;
                    for i in 0..SLOT_GUARD_CYCLES {
                        // SAFETY: An aligned slot of a vtable the process keeps mapped;
                        // `windows_page_protect` makes its page writable.
                        let mut g = unsafe {
                            RdataVtableSlotGuard::install_checked(
                                slot_ptr,
                                slot,
                                Some(original),
                                detour,
                                Some(windows_page_protect),
                            )
                        }
                        .map_err(|e| format!("slot {slot}, install #{i}: {e}"))?;
                        // SAFETY: As above.
                        unsafe { g.restore() }
                            .map_err(|e| format!("slot {slot}, restore #{i}: {e}"))?;
                    }
                    Ok(())
                })
            })
            .collect();
        workers
            .into_iter()
            .filter_map(|w| match w.join() {
                Ok(Ok(())) => None,
                Ok(Err(e)) => Some(e),
                Err(_) => Some("a guard thread panicked".into()),
            })
            .collect()
    });
    let page_after = page_protection(vt).unwrap_or(0);
    // SAFETY: As above.
    let now = unsafe { [vtable.read(), vtable.add(1).read()] };
    let mut problems = errors;
    if page_after != page_before {
        problems.push(format!(
            "the page is {page_after:#x} afterwards, was {page_before:#x}"
        ));
    }
    if now != originals {
        problems.push(format!("the slots hold {now:x?}, were {originals:x?}"));
    }
    if problems.is_empty() {
        (
            Status::Pass,
            format!("{SLOT_GUARD_CYCLES} install/restore cycles on each of two slots from two threads; the page is read-only again and both slots hold their originals"),
        )
    } else {
        (Status::Fail, problems.join("; "))
    }
}

// --- 5. Ledger in a crash report (crash scenario) --------------------------------------

/// One patch of each mechanism, kept in place until the process ends.
pub(crate) struct LedgerSet {
    _call_site: IntraFuncCallSiteHook,
    _instance: Option<InstanceShadowVtable>,
    _slot: Option<RdataVtableSlotGuard>,
}

/// Puts in one patch of each mechanism and publishes the ledger as `patched_rvas.json`
/// into the crash session. Returns the patches and the `started` detail naming them.
pub(crate) fn ledger_set(
    fx: &Fixtures,
    crash: &sledgehammer_seh::crashwatch::Session,
) -> Result<(LedgerSet, String), String> {
    let t = fx.table;
    let get_health = need(t.get_health, "get_health")? as usize;
    let caller = need(t.caller, "caller")? as usize;
    let apply_damage = need(t.apply_damage, "apply_damage")? as usize;
    let detour = need(t.detour, "detour")? as usize;
    patch_ledger().set_module_base(fx.base);
    let mut expect: Vec<(&str, u32)> = Vec::new();

    let backend = MinHookBackend;
    backend
        .create(get_health, foreign_detour as PrimitiveTargetFn as usize)
        .map_err(|e| format!("inline: {e}"))?;
    backend
        .enable(get_health)
        .map_err(|e| format!("inline: {e}"))?;
    expect.push(("inline_prologue", fx.rva(get_health)?));

    // SAFETY: As in the call-site check.
    let call_site = unsafe {
        IntraFuncCallSiteHook::install(
            caller,
            PRIMITIVES_CALLER_LEN,
            0,
            Some(apply_damage),
            detour,
            Some(windows_page_protect),
        )
    }
    .map_err(|e| format!("call site: {e}"))?;
    expect.push(("intra_func_call_site", fx.rva(call_site.call_site_va())?));

    let mut instance = None;
    if let Some(make) = t.rtti_make {
        // SAFETY: Constructs a player in the host's buffer; it is never destroyed.
        let p = unsafe { make(0) };
        // SAFETY: As in the vtable-copy check.
        let h = unsafe {
            InstanceShadowVtable::install(p.cast(), 2, 1, kind_detour as ThisCallFn as usize)
        }
        .map_err(|e| format!("instance vtable: {e}"))?;
        expect.push(("instance_shadow_vtable", fx.rva(p as usize)?));
        instance = Some(h);
    }
    let mut slot = None;
    if let Some(vtable) = driveable_vtable(fx) {
        // SAFETY: As in the slot-guard check.
        let slot_ptr = unsafe { vtable.add(1) };
        // SAFETY: As above.
        let g = unsafe {
            RdataVtableSlotGuard::install_checked(
                slot_ptr,
                1,
                None,
                seats_detour as ThisCallFn as usize,
                Some(windows_page_protect),
            )
        }
        .map_err(|e| format!("slot guard: {e}"))?;
        expect.push(("rdata_vtable_slot", fx.rva(slot_ptr as usize)?));
        slot = Some(g);
    }

    let json = patch_ledger().to_json_with_base(fx.base);
    crash
        .set_snapshot(
            sledgehammer_rt::PATCH_LEDGER_SNAPSHOT_SLOT,
            "patched_rvas.json",
            &json,
        )
        .map_err(|e| format!("snapshot: {e}"))?;
    Ok((
        LedgerSet {
            _call_site: call_site,
            _instance: instance,
            _slot: slot,
        },
        crate::checks::ledger_expectation(&expect),
    ))
}
