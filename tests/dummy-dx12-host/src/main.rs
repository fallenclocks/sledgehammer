//! `dummy-dx12-host`: a synthetic Win64 "game" for CI. It renders on DX12 with the
//! WARP software adapter, carries hook targets with known results, a few RTTI
//! classes, and loads fixture plugins that hook it or fault inside it, so the proxy,
//! hook, SEH and swapchain code can be tested on a hosted runner with no real game.
//!
//! Modes (`--mode`):
//! - `present`: target self-check, then presents `--frames` frames (default 8); with
//!   `--money`, every frame draws the money (below).
//! - `hdr-resize`: presents through SDR -> HDR10 -> scRGB -> SDR swapchain resizes.
//! - `hook`: loads `--plugin` (the hook fixture), checks the hooked results while
//!   presenting, unloads it and checks the targets are restored.
//! - `seh-crash`: loads `--plugin` (the fault fixture) and presents; the plugin must
//!   raise an access violation from `on_present`, so returning at all is a failure.
//!   `sledgehammer-seh` attributes the fault and the host exits with code 3.
//! - `rtti`: walks MSVC RTTI for the fixture classes.
//!
//! In every mode, `--plugin <dll>` loads a plugin whose `on_present` runs each frame,
//! and `--expect-module <name>` fails unless that module is loaded (for a proxy DLL).
//! `--save-every <n>` writes a save file every `n` frames (and reads one back every
//! third save), and `--log-every <n>` writes and reads a log file every `n` frames,
//! through the functions `sh_dummy_lifecycle` exports: fixtures for the
//! operating-system labels of the self-test's record scenario.
//! `--frame-ms <n>` waits that long after each frame, so a run lasts like a game's
//! (the self-test's late-boot probe waits for a window that stays up for 5 seconds).
//! `--show` shows the window and asks for the foreground, like a game: for the
//! self-test's AI session, which sends input to the game in front and takes pictures
//! of its window. A shown window that is asked to close ends the run normally.
//! The plugin is loaded after the device and swapchain exist, like a mod loaded late;
//! `--plugin-first` loads it before them, like a proxy loaded at startup.
//! `--money <n>` (0 to 9999, `--mode present` only) gives the Autopilot live run in CI
//! something to find, with known answers (see `money.rs`): the money lives in a heap
//! allocation of its own; the window's client area is 640 by 360, and every frame
//! clears it as five vertical bands of 128 pixels, the screen colour (30, 180, 60) and
//! then the money's four digits as greys of level `digit * 25 + 10`; SPACE spends 20
//! when there is at least 20, and for 300 ms after a spend every frame runs
//! `spend_effect`; E (a look) changes nothing, and for 300 ms after it every frame runs
//! `look_effect`. At start the host prints `money <n> at 0x<address>`,
//! `spend effect at rva 0x<rva>` and `look effect at rva 0x<rva>`, and
//! `money <old> -> <new>` whenever the value a frame draws is not the last frame's.
//! The exe imports `version.dll` statically, so a `version.dll` proxy placed next to
//! it is loaded at startup.
//!
//! Exit codes: 0 pass, 1 check failed, 2 bad arguments, 3 a plugin callback faulted
//! and the SEH guard attributed it (see `crash.rs`). A fault with no attribution
//! ends the process with the raw exception code, such as `0xC0000005`.

#[cfg(windows)]
mod crash;
#[cfg(windows)]
mod dx12;
#[cfg(windows)]
mod lifecycle;
mod money;
#[cfg(windows)]
mod plugin;
#[cfg(windows)]
mod primitives;
#[cfg(windows)]
mod rtti;
#[cfg(windows)]
mod targets;

use std::path::PathBuf;

/// What the host does after its self-check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Present,
    HdrResize,
    Hook,
    SehCrash,
    Rtti,
}

impl Mode {
    fn parse(s: &str) -> Result<Self, String> {
        match s {
            "present" => Ok(Self::Present),
            "hdr-resize" => Ok(Self::HdrResize),
            "hook" => Ok(Self::Hook),
            "seh-crash" => Ok(Self::SehCrash),
            "rtti" => Ok(Self::Rtti),
            other => Err(format!(
                "unknown --mode '{other}' (expected present, hdr-resize, hook, seh-crash or rtti)"
            )),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Args {
    mode: Mode,
    frames: usize,
    plugin: Option<PathBuf>,
    plugin_first: bool,
    cohost: bool,
    expect_module: Option<String>,
    frame_ms: u64,
    save_every: u64,
    log_every: u64,
    show: bool,
    /// `--money <n>`: the money the host starts with (`--mode present` only).
    money: Option<i32>,
}

fn parse_args(argv: impl IntoIterator<Item = String>) -> Result<Args, String> {
    let mut mode = None;
    let mut frames = 8usize;
    let mut plugin = None;
    let mut cohost = false;
    let mut plugin_first = false;
    let mut expect_module = None;
    let mut frame_ms = 0u64;
    let mut save_every = 0u64;
    let mut log_every = 0u64;
    let mut show = false;
    let mut money = None;
    let mut it = argv.into_iter();
    while let Some(flag) = it.next() {
        let (key, inline) = match flag.split_once('=') {
            Some((k, v)) if k.starts_with("--") => (k.to_string(), Some(v.to_string())),
            _ => (flag.clone(), None),
        };
        let mut value = || {
            inline
                .clone()
                .or_else(|| it.next())
                .ok_or_else(|| format!("missing value for {key}"))
        };
        match key.as_str() {
            "--mode" => mode = Some(Mode::parse(&value()?)?),
            "--frames" => {
                let v = value()?;
                frames = v
                    .parse()
                    .ok()
                    .filter(|n| *n > 0)
                    .ok_or_else(|| format!("--frames needs a positive number, got '{v}'"))?;
            }
            "--plugin" => plugin = Some(PathBuf::from(value()?)),
            "--cohost" => cohost = true,
            "--plugin-first" => plugin_first = true,
            "--show" => show = true,
            "--expect-module" => expect_module = Some(value()?),
            "--frame-ms" => {
                let v = value()?;
                frame_ms = v
                    .parse()
                    .ok()
                    .filter(|n| *n <= 1000)
                    .ok_or_else(|| format!("--frame-ms needs 0 to 1000, got '{v}'"))?;
            }
            "--save-every" | "--log-every" => {
                let v = value()?;
                let n = v
                    .parse()
                    .ok()
                    .filter(|n| *n > 0)
                    .ok_or_else(|| format!("{key} needs a positive number, got '{v}'"))?;
                if key == "--save-every" {
                    save_every = n;
                } else {
                    log_every = n;
                }
            }
            "--money" => {
                let v = value()?;
                let max = crate::money::MAX_MONEY;
                money = Some(
                    v.parse()
                        .ok()
                        .filter(|n| (0..=max).contains(n))
                        .ok_or_else(|| format!("--money needs 0 to {max}, got '{v}'"))?,
                );
            }
            _ => return Err(format!("unknown argument '{flag}'")),
        }
    }
    let mode = mode.ok_or("missing --mode <present|hdr-resize|hook|seh-crash|rtti>")?;
    if matches!(mode, Mode::Hook | Mode::SehCrash) && plugin.is_none() {
        return Err(format!("--mode {mode:?} needs --plugin <dll>"));
    }
    if plugin_first && plugin.is_none() {
        return Err("--plugin-first needs --plugin <dll>".into());
    }
    // The bands need the swapchain's buffers, which the other modes resize or leave
    // to a plugin's checks.
    if money.is_some() && mode != Mode::Present {
        return Err("--money goes with --mode present only".into());
    }
    Ok(Args {
        mode,
        frames,
        plugin,
        plugin_first,
        cohost,
        expect_module,
        frame_ms,
        save_every,
        log_every,
        show,
        money,
    })
}

/// Keep graphics alive until both co-host workers have finished, including on
/// early returns from the scenario. Preserve errors in the order they occurred.
#[cfg(any(windows, test))]
fn run_fixture<G, T>(
    cohost: bool,
    scenario: impl FnOnce(&mut Option<G>) -> Result<T, String>,
    finish_marks: impl FnOnce() -> Result<(), String>,
    finish_recorder: impl FnOnce() -> Result<(), String>,
) -> Result<T, String> {
    let mut graphics = None;
    let mut result = scenario(&mut graphics);
    if cohost {
        // Keep sampling through the last mark, even if the scenario failed.
        for error in [finish_marks(), finish_recorder()]
            .into_iter()
            .filter_map(Result::err)
        {
            match &mut result {
                Ok(_) => result = Err(error),
                Err(prior) => {
                    prior.push_str("; ");
                    prior.push_str(&error);
                }
            }
        }
    }
    drop(graphics);
    result
}

#[cfg(windows)]
mod host {
    #![allow(unsafe_code)]

    use std::io::Write;
    use std::sync::atomic::{AtomicI32, Ordering};

    use windows::core::{w, HSTRING, PCWSTR};
    use windows::Win32::Graphics::Dxgi::Common::{
        DXGI_COLOR_SPACE_RGB_FULL_G10_NONE_P709, DXGI_COLOR_SPACE_RGB_FULL_G2084_NONE_P2020,
        DXGI_COLOR_SPACE_RGB_FULL_G22_NONE_P709, DXGI_FORMAT_R10G10B10A2_UNORM,
        DXGI_FORMAT_R16G16B16A16_FLOAT, DXGI_FORMAT_R8G8B8A8_UNORM,
    };
    use windows::Win32::System::Diagnostics::Debug::{
        SetErrorMode, SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX, SEM_NOOPENFILEERRORBOX,
    };
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;

    use super::{Args, Mode};
    use crate::dx12::WarpDx12Harness;
    use crate::plugin::Plugin;
    use crate::targets;

    // Static import from `version.dll`, so Windows loads a `version.dll` proxy placed
    // next to the exe at startup, before `main`.
    #[link(name = "version")]
    extern "system" {
        fn GetFileVersionInfoSizeW(filename: *const u16, handle: *mut u32) -> u32;
    }

    /// Results the hook fixture produces while it is loaded. `short_ret` and
    /// `short_neighbor` must be unchanged: the fixture expects the hook engine to
    /// refuse the 3-byte function rather than corrupt its neighbour.
    const HOOKED: &[(&str, u64)] = &[
        ("get_health", 1000),
        ("apply_damage", 25),
        ("pre_detoured", 1012),
        ("rip_relative", 142),
    ];

    fn touch_version_import() {
        let mut handle = 0u32;
        let k32 = w!("kernel32.dll");
        // SAFETY: `k32` is a NUL-terminated wide string and `handle` is writable.
        let size = unsafe { GetFileVersionInfoSizeW(k32.as_ptr(), &mut handle) };
        println!("dummy-dx12-host: GetFileVersionInfoSizeW(kernel32.dll) = {size}");
    }

    // The proxy keeps both test DLLs loaded. Call only their fixture exports, from
    // the host thread after Present returns and outside loader lock.
    fn finish_fixture(module: &str, export: windows::core::PCSTR) -> Result<(), String> {
        use windows::Win32::System::LibraryLoader::GetProcAddress;
        // SAFETY: Both names are static, NUL-terminated fixture export names.
        let code = unsafe {
            let handle =
                GetModuleHandleW(&HSTRING::from(module)).map_err(|e| format!("{module}: {e}"))?;
            let address = GetProcAddress(handle, export)
                .ok_or_else(|| format!("{module}: missing finish export"))?;
            // SAFETY: Both S-11 exports have this exact signature.
            let finish: extern "C" fn() -> i32 = std::mem::transmute(address);
            finish()
        };
        if code != 0 {
            return Err(format!("{module}: finish failed ({code})"));
        }
        Ok(())
    }

    fn check_module(name: &str) -> Result<(), String> {
        // SAFETY: Only queries whether a module of that name is loaded.
        match unsafe { GetModuleHandleW(&HSTRING::from(name)) } {
            Ok(_) => {
                println!("dummy-dx12-host: module {name} is loaded");
                Ok(())
            }
            Err(e) => Err(format!("expected module {name} to be loaded: {e}")),
        }
    }

    /// With `--money`, before the first frame: where the money lives, and where
    /// `spend_effect` and `look_effect` are in the EXE (their addresses less the
    /// module's base).
    fn print_money_start(money: &AtomicI32) -> Result<(), String> {
        // SAFETY: A null name returns the EXE's own module handle; nothing is freed.
        let base = unsafe { GetModuleHandleW(PCWSTR::null()) }
            .map_err(|e| format!("GetModuleHandleW(EXE) failed: {e}"))?
            .0 as usize;
        let effect = (crate::money::spend_effect as fn() -> u64) as usize;
        let rva = effect
            .checked_sub(base)
            .ok_or("spend_effect lies below the EXE's base")?;
        let look = (crate::money::look_effect as fn() -> u64) as usize;
        let look_rva = look
            .checked_sub(base)
            .ok_or("look_effect lies below the EXE's base")?;
        let start =
            crate::money::start_line(money.load(Ordering::Acquire), money.as_ptr() as usize);
        let mut out = std::io::stdout();
        let _ = out.write_all(start.as_bytes());
        let _ = out.write_all(crate::money::effect_line(rva).as_bytes());
        let _ = out.write_all(crate::money::look_effect_line(look_rva).as_bytes());
        Ok(())
    }

    fn present(
        dx12: &mut WarpDx12Harness,
        frames: usize,
        frame_ms: u64,
        plugin: Option<&Plugin>,
        check_each_frame: &[(&str, u64)],
    ) -> Result<(), String> {
        dx12.submit_both_queues_and_present(frames, &mut |frame| {
            if frame_ms > 0 {
                std::thread::sleep(std::time::Duration::from_millis(frame_ms));
            }
            crate::lifecycle::tick(frame);
            if let Some(p) = plugin {
                p.on_present(frame)?;
            }
            if !check_each_frame.is_empty() {
                let wrong: Vec<String> = check_each_frame
                    .iter()
                    .filter_map(|(name, want)| {
                        let got = targets::find(name)?.call();
                        (got != *want).then(|| format!("{name}={got} (want {want})"))
                    })
                    .collect();
                if !wrong.is_empty() {
                    return Err(format!("frame {frame}: {}", wrong.join(", ")));
                }
            }
            Ok(())
        })
    }

    pub fn run(args: &Args) -> Result<(), String> {
        // SAFETY: Process-wide error-mode flags; no pointers involved.
        unsafe {
            SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
        }
        crate::crash::install();
        touch_version_import();
        let frames = super::run_fixture(
            args.cohost,
            |graphics| run_scenario(args, graphics),
            || {
                finish_fixture(
                    "dummy_swapchain_plugin.dll",
                    windows::core::s!("cohost_marks_finish"),
                )
            },
            || {
                finish_fixture(
                    "sledgehammer_core.dll",
                    windows::core::s!("cohost_record_finish"),
                )
            },
        )?;
        if let Some(frames) = frames {
            println!(
                "dummy-dx12-host: {:?} passed after {frames} frames",
                args.mode
            );
        }
        Ok(())
    }

    fn run_scenario(
        args: &Args,
        graphics: &mut Option<WarpDx12Harness>,
    ) -> Result<Option<u64>, String> {
        crate::lifecycle::configure(args.save_every, args.log_every)?;
        if let Some(name) = &args.expect_module {
            check_module(name)?;
        }
        targets::check(&[], "baseline")?;
        #[cfg(target_arch = "x86_64")]
        crate::primitives::check_layout()?;

        if args.mode == Mode::Rtti {
            return crate::rtti::run().map(|()| None);
        }

        let load = || args.plugin.as_deref().map(Plugin::load).transpose();
        let early = if args.plugin_first { load()? } else { None };
        // --money: a heap allocation of its own, which the frames and SPACE share.
        let money = args.money.map(crate::money::leak);
        let dx12 = graphics.insert(WarpDx12Harness::create(money)?);
        if let Some(money) = money {
            crate::money::register_hud();
            print_money_start(money)?;
        }
        if args.show {
            let in_front = dx12.show();
            println!("dummy-dx12-host: window shown, in front: {in_front}");
        }
        let plugin = if args.plugin_first { early } else { load()? };

        match args.mode {
            Mode::Present => {
                present(dx12, args.frames, args.frame_ms, plugin.as_ref(), &[])?;
            }
            Mode::HdrResize => {
                let steps = [
                    (
                        640,
                        360,
                        DXGI_FORMAT_R10G10B10A2_UNORM,
                        DXGI_COLOR_SPACE_RGB_FULL_G2084_NONE_P2020,
                    ),
                    (
                        800,
                        450,
                        DXGI_FORMAT_R16G16B16A16_FLOAT,
                        DXGI_COLOR_SPACE_RGB_FULL_G10_NONE_P709,
                    ),
                    (
                        320,
                        240,
                        DXGI_FORMAT_R8G8B8A8_UNORM,
                        DXGI_COLOR_SPACE_RGB_FULL_G22_NONE_P709,
                    ),
                ];
                present(dx12, 2, args.frame_ms, plugin.as_ref(), &[])?;
                for (w, h, format, colorspace) in steps {
                    dx12.resize_format(w, h, format, colorspace)?;
                    println!("dummy-dx12-host: resized to {w}x{h} format {}", format.0);
                    present(dx12, 2, args.frame_ms, plugin.as_ref(), &[])?;
                }
            }
            Mode::Hook => {
                targets::check(HOOKED, "after plugin load")?;
                present(dx12, args.frames, args.frame_ms, plugin.as_ref(), HOOKED)?;
            }
            Mode::SehCrash => {
                present(dx12, args.frames, args.frame_ms, plugin.as_ref(), &[])?;
                return Err(format!(
                    "presented {} frames but the plugin never faulted",
                    dx12.frames_presented()
                ));
            }
            Mode::Rtti => unreachable!("handled above"),
        }

        if let Some(p) = plugin {
            p.unload()?;
        }
        targets::check(&[], "after unload")?;
        Ok(Some(dx12.frames_presented()))
    }
}

fn main() {
    let args = match parse_args(std::env::args().skip(1)) {
        Ok(a) => a,
        Err(err) => {
            eprintln!("dummy-dx12-host: {err}");
            std::process::exit(2);
        }
    };

    #[cfg(windows)]
    if let Err(err) = host::run(&args) {
        eprintln!("dummy-dx12-host: FAILED: {err}");
        std::process::exit(1);
    }

    #[cfg(not(windows))]
    {
        eprintln!(
            "dummy-dx12-host: {:?} needs Windows x64 with DX12 (WARP)",
            args.mode
        );
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cohost_drains_both_workers_before_releasing_graphics_on_failure() {
        use std::cell::RefCell;

        struct Graphics<'a>(&'a RefCell<Vec<&'static str>>);
        impl Drop for Graphics<'_> {
            fn drop(&mut self) {
                self.0.borrow_mut().push("drop graphics");
            }
        }

        for failure in ["present", "after unload"] {
            let events = RefCell::new(Vec::new());
            let result = run_fixture(
                true,
                |graphics| {
                    *graphics = Some(Graphics(&events));
                    events.borrow_mut().push(failure);
                    Err::<(), _>(failure.to_owned())
                },
                || {
                    events.borrow_mut().push("marks");
                    Err("writer failed".into())
                },
                || {
                    events.borrow_mut().push("recorder");
                    Err("sampler failed".into())
                },
            );
            assert_eq!(
                result.unwrap_err(),
                format!("{failure}; writer failed; sampler failed")
            );
            assert_eq!(
                events.into_inner(),
                [failure, "marks", "recorder", "drop graphics"]
            );
        }
    }

    #[test]
    fn cleanup_errors_fail_a_successful_cohost_scenario_only() {
        let run = |cohost| {
            run_fixture(
                cohost,
                |_: &mut Option<()>| Ok(100),
                || Err("marks".into()),
                || Err("recorder".into()),
            )
        };
        assert_eq!(run(true).unwrap_err(), "marks; recorder");
        assert_eq!(run(false).unwrap(), 100);
    }

    fn argv(s: &str) -> Vec<String> {
        s.split_whitespace().map(String::from).collect()
    }

    #[test]
    fn parses_every_mode() {
        for (s, m) in [
            ("present", Mode::Present),
            ("hdr-resize", Mode::HdrResize),
            ("rtti", Mode::Rtti),
        ] {
            assert_eq!(parse_args(argv(&format!("--mode {s}"))).unwrap().mode, m);
        }
        let hook = parse_args(argv("--mode=hook --plugin=x.dll")).unwrap();
        assert_eq!(hook.mode, Mode::Hook);
        assert_eq!(hook.plugin, Some(PathBuf::from("x.dll")));
        let seh = parse_args(argv("--mode seh-crash --plugin f.dll --frames 4")).unwrap();
        assert_eq!((seh.mode, seh.frames), (Mode::SehCrash, 4));
    }

    #[test]
    fn cohost_shutdown_is_opt_in_without_a_plugin() {
        assert!(!parse_args(argv("--mode present")).unwrap().cohost);
        let args = parse_args(argv("--mode present --cohost")).unwrap();
        assert!(args.cohost);
        assert!(args.plugin.is_none());
    }

    #[test]
    fn plugin_modes_need_a_plugin() {
        assert!(parse_args(argv("--mode hook")).is_err());
        assert!(parse_args(argv("--mode seh-crash")).is_err());
    }

    #[test]
    fn rejects_bad_input() {
        assert!(parse_args(argv("")).is_err());
        assert!(parse_args(argv("--mode warp")).is_err());
        assert!(parse_args(argv("--mode present --frames 0")).is_err());
        assert!(parse_args(argv("--mode present --frames")).is_err());
        assert!(parse_args(argv("--mode present --bogus")).is_err());
        assert!(parse_args(argv("--mode present --save-every 0")).is_err());
        let a = parse_args(argv("--mode present --save-every 30 --log-every=7")).unwrap();
        assert_eq!((a.save_every, a.log_every), (30, 7));
        assert_eq!(parse_args(argv("--mode present")).unwrap().save_every, 0);
    }

    #[test]
    fn plugin_first_needs_a_plugin() {
        assert!(parse_args(argv("--mode present --plugin-first")).is_err());
        let a = parse_args(argv("--mode present --plugin p.dll --plugin-first")).unwrap();
        assert!(a.plugin_first);
        assert!(!parse_args(argv("--mode present")).unwrap().plugin_first);
    }

    #[test]
    fn the_window_is_hidden_unless_asked() {
        assert!(!parse_args(argv("--mode present")).unwrap().show);
        assert!(parse_args(argv("--mode present --show")).unwrap().show);
    }

    #[test]
    fn frame_ms_is_bounded() {
        assert_eq!(parse_args(argv("--mode present")).unwrap().frame_ms, 0);
        assert_eq!(
            parse_args(argv("--mode present --frame-ms 16"))
                .unwrap()
                .frame_ms,
            16
        );
        assert!(parse_args(argv("--mode present --frame-ms 5000")).is_err());
        assert!(parse_args(argv("--mode present --frame-ms x")).is_err());
    }

    #[test]
    fn money_is_four_digits() {
        assert_eq!(parse_args(argv("--mode present")).unwrap().money, None);
        for (flag, want) in [
            ("--money 4321", 4321),
            ("--money=0", 0),
            ("--money 9999", 9999),
            ("--money 20", 20),
        ] {
            let a = parse_args(argv(&format!("--mode present {flag}"))).unwrap();
            assert_eq!(a.money, Some(want), "{flag}");
        }
        // The Autopilot profile's arguments (scripts/selftest/tests/dummy-autopilot.psd1).
        let a = parse_args(argv(
            "--mode present --frames 60000 --frame-ms 10 --show --money 4321",
        ))
        .unwrap();
        assert_eq!(
            (a.mode, a.frames, a.frame_ms, a.show, a.money),
            (Mode::Present, 60000, 10, true, Some(4321))
        );
        for bad in [
            "--money 10000",
            "--money -1",
            "--money x",
            "--money 4.5",
            "--money=",
            "--money",
        ] {
            let err = parse_args(argv(&format!("--mode present {bad}"))).unwrap_err();
            assert!(err.contains("--money"), "{bad}: {err}");
        }
    }

    #[test]
    fn money_goes_with_present_only() {
        for mode in [
            "--mode hdr-resize",
            "--mode rtti",
            "--mode hook --plugin h.dll",
            "--mode seh-crash --plugin f.dll",
        ] {
            let err = parse_args(argv(&format!("{mode} --money 4321"))).unwrap_err();
            assert_eq!(err, "--money goes with --mode present only", "{mode}");
        }
        assert!(parse_args(argv("--mode present --money 4321 --plugin p.dll")).is_ok());
    }

    #[test]
    fn expect_module_is_optional() {
        let a = parse_args(argv("--mode present --expect-module version.dll")).unwrap();
        assert_eq!(a.expect_module.as_deref(), Some("version.dll"));
        assert_eq!(
            parse_args(argv("--mode present")).unwrap().expect_module,
            None
        );
    }
}
