// Ported from fable-ext: crates/fablex-proxy/src/stubs.rs @ fb986d3
//! The [`proxy_dll!`](crate::proxy_dll) macro. Compiled on every platform so a
//! framework's thin proxy crate builds (as an empty library) outside Windows.
//
// The assembly is ported from fable-ext's `crates/fablex-proxy/src/stubs.rs`, with the
// stub symbols renamed `fablex_stub_N` -> `sh_stub_N`.

/// Defines a proxy DLL's `DllMain` and its 70 forwarding stubs (`sh_stub_0` ..
/// `sh_stub_69`) in the calling `cdylib` crate.
///
/// Pass a constant [`ProxyConfig`](crate::ProxyConfig) expression. Its `variant` must
/// match the `.def` the crate's `build.rs` links with
/// [`build_support::link_def`](crate::build_support::link_def). Expands to nothing
/// outside Windows x64.
///
/// ```ignore
/// sledgehammer_proxy::proxy_dll!(sledgehammer_proxy::ProxyConfig::FABLEX);
/// ```
#[macro_export]
macro_rules! proxy_dll {
    ($config:expr) => {
        #[cfg(all(windows, target_arch = "x86_64"))]
        static __SH_PROXY_CONFIG: $crate::ProxyConfig = $config;

        #[cfg(all(windows, target_arch = "x86_64"))]
        #[allow(unsafe_code)]
        #[doc(hidden)]
        mod __sh_proxy_dll {
            unsafe extern "system" fn dll_main(
                hinst: *mut ::core::ffi::c_void,
                reason: u32,
                _reserved: *mut ::core::ffi::c_void,
            ) -> i32 {
                // SAFETY: Only reached from the `DllMain` symbol below, which the Windows
                // loader calls with these arguments.
                unsafe { $crate::dll_main(&super::__SH_PROXY_CONFIG, hinst, reason) }
            }

            ::core::arch::global_asm!(
                ".globl DllMain",
                "DllMain:",
                "    jmp {entry}",
                entry = sym dll_main,
            );

            ::core::arch::global_asm!(
                "90:",
                "    mov r10d, eax",
                "    lea r11, [rip + {targets}]",
                "    mov rax, qword ptr [r11 + r10 * 8]",
                "    test rax, rax",
                "    jz 2f",
                "    jmp rax",
                "2:",
                "    sub rsp, 136",
                "    mov qword ptr [rsp + 32], rcx",
                "    mov qword ptr [rsp + 40], rdx",
                "    mov qword ptr [rsp + 48], r8",
                "    mov qword ptr [rsp + 56], r9",
                "    movdqu xmmword ptr [rsp + 64], xmm0",
                "    movdqu xmmword ptr [rsp + 80], xmm1",
                "    movdqu xmmword ptr [rsp + 96], xmm2",
                "    movdqu xmmword ptr [rsp + 112], xmm3",
                "    mov ecx, r10d",
                "    call {resolve}",
                "    movdqu xmm3, xmmword ptr [rsp + 112]",
                "    movdqu xmm2, xmmword ptr [rsp + 96]",
                "    movdqu xmm1, xmmword ptr [rsp + 80]",
                "    movdqu xmm0, xmmword ptr [rsp + 64]",
                "    mov r9, qword ptr [rsp + 56]",
                "    mov r8, qword ptr [rsp + 48]",
                "    mov rdx, qword ptr [rsp + 40]",
                "    mov rcx, qword ptr [rsp + 32]",
                "    add rsp, 136",
                "    test rax, rax",
                "    jz 3f",
                "    jmp rax",
                "3:",
                "    xor eax, eax",
                "    ret",
                ".globl sh_stub_0",  "sh_stub_0:",  "    mov eax, 0",  "    jmp 90b",
                ".globl sh_stub_1",  "sh_stub_1:",  "    mov eax, 1",  "    jmp 90b",
                ".globl sh_stub_2",  "sh_stub_2:",  "    mov eax, 2",  "    jmp 90b",
                ".globl sh_stub_3",  "sh_stub_3:",  "    mov eax, 3",  "    jmp 90b",
                ".globl sh_stub_4",  "sh_stub_4:",  "    mov eax, 4",  "    jmp 90b",
                ".globl sh_stub_5",  "sh_stub_5:",  "    mov eax, 5",  "    jmp 90b",
                ".globl sh_stub_6",  "sh_stub_6:",  "    mov eax, 6",  "    jmp 90b",
                ".globl sh_stub_7",  "sh_stub_7:",  "    mov eax, 7",  "    jmp 90b",
                ".globl sh_stub_8",  "sh_stub_8:",  "    mov eax, 8",  "    jmp 90b",
                ".globl sh_stub_9",  "sh_stub_9:",  "    mov eax, 9",  "    jmp 90b",
                ".globl sh_stub_10", "sh_stub_10:", "    mov eax, 10", "    jmp 90b",
                ".globl sh_stub_11", "sh_stub_11:", "    mov eax, 11", "    jmp 90b",
                ".globl sh_stub_12", "sh_stub_12:", "    mov eax, 12", "    jmp 90b",
                ".globl sh_stub_13", "sh_stub_13:", "    mov eax, 13", "    jmp 90b",
                ".globl sh_stub_14", "sh_stub_14:", "    mov eax, 14", "    jmp 90b",
                ".globl sh_stub_15", "sh_stub_15:", "    mov eax, 15", "    jmp 90b",
                ".globl sh_stub_16", "sh_stub_16:", "    mov eax, 16", "    jmp 90b",
                ".globl sh_stub_17", "sh_stub_17:", "    mov eax, 17", "    jmp 90b",
                ".globl sh_stub_18", "sh_stub_18:", "    mov eax, 18", "    jmp 90b",
                ".globl sh_stub_19", "sh_stub_19:", "    mov eax, 19", "    jmp 90b",
                ".globl sh_stub_20", "sh_stub_20:", "    mov eax, 20", "    jmp 90b",
                ".globl sh_stub_21", "sh_stub_21:", "    mov eax, 21", "    jmp 90b",
                ".globl sh_stub_22", "sh_stub_22:", "    mov eax, 22", "    jmp 90b",
                ".globl sh_stub_23", "sh_stub_23:", "    mov eax, 23", "    jmp 90b",
                ".globl sh_stub_24", "sh_stub_24:", "    mov eax, 24", "    jmp 90b",
                ".globl sh_stub_25", "sh_stub_25:", "    mov eax, 25", "    jmp 90b",
                ".globl sh_stub_26", "sh_stub_26:", "    mov eax, 26", "    jmp 90b",
                ".globl sh_stub_27", "sh_stub_27:", "    mov eax, 27", "    jmp 90b",
                ".globl sh_stub_28", "sh_stub_28:", "    mov eax, 28", "    jmp 90b",
                ".globl sh_stub_29", "sh_stub_29:", "    mov eax, 29", "    jmp 90b",
                ".globl sh_stub_30", "sh_stub_30:", "    mov eax, 30", "    jmp 90b",
                ".globl sh_stub_31", "sh_stub_31:", "    mov eax, 31", "    jmp 90b",
                ".globl sh_stub_32", "sh_stub_32:", "    mov eax, 32", "    jmp 90b",
                ".globl sh_stub_33", "sh_stub_33:", "    mov eax, 33", "    jmp 90b",
                ".globl sh_stub_34", "sh_stub_34:", "    mov eax, 34", "    jmp 90b",
                ".globl sh_stub_35", "sh_stub_35:", "    mov eax, 35", "    jmp 90b",
                ".globl sh_stub_36", "sh_stub_36:", "    mov eax, 36", "    jmp 90b",
                ".globl sh_stub_37", "sh_stub_37:", "    mov eax, 37", "    jmp 90b",
                ".globl sh_stub_38", "sh_stub_38:", "    mov eax, 38", "    jmp 90b",
                ".globl sh_stub_39", "sh_stub_39:", "    mov eax, 39", "    jmp 90b",
                ".globl sh_stub_40", "sh_stub_40:", "    mov eax, 40", "    jmp 90b",
                ".globl sh_stub_41", "sh_stub_41:", "    mov eax, 41", "    jmp 90b",
                ".globl sh_stub_42", "sh_stub_42:", "    mov eax, 42", "    jmp 90b",
                ".globl sh_stub_43", "sh_stub_43:", "    mov eax, 43", "    jmp 90b",
                ".globl sh_stub_44", "sh_stub_44:", "    mov eax, 44", "    jmp 90b",
                ".globl sh_stub_45", "sh_stub_45:", "    mov eax, 45", "    jmp 90b",
                ".globl sh_stub_46", "sh_stub_46:", "    mov eax, 46", "    jmp 90b",
                ".globl sh_stub_47", "sh_stub_47:", "    mov eax, 47", "    jmp 90b",
                ".globl sh_stub_48", "sh_stub_48:", "    mov eax, 48", "    jmp 90b",
                ".globl sh_stub_49", "sh_stub_49:", "    mov eax, 49", "    jmp 90b",
                ".globl sh_stub_50", "sh_stub_50:", "    mov eax, 50", "    jmp 90b",
                ".globl sh_stub_51", "sh_stub_51:", "    mov eax, 51", "    jmp 90b",
                ".globl sh_stub_52", "sh_stub_52:", "    mov eax, 52", "    jmp 90b",
                ".globl sh_stub_53", "sh_stub_53:", "    mov eax, 53", "    jmp 90b",
                ".globl sh_stub_54", "sh_stub_54:", "    mov eax, 54", "    jmp 90b",
                ".globl sh_stub_55", "sh_stub_55:", "    mov eax, 55", "    jmp 90b",
                ".globl sh_stub_56", "sh_stub_56:", "    mov eax, 56", "    jmp 90b",
                ".globl sh_stub_57", "sh_stub_57:", "    mov eax, 57", "    jmp 90b",
                ".globl sh_stub_58", "sh_stub_58:", "    mov eax, 58", "    jmp 90b",
                ".globl sh_stub_59", "sh_stub_59:", "    mov eax, 59", "    jmp 90b",
                ".globl sh_stub_60", "sh_stub_60:", "    mov eax, 60", "    jmp 90b",
                ".globl sh_stub_61", "sh_stub_61:", "    mov eax, 61", "    jmp 90b",
                ".globl sh_stub_62", "sh_stub_62:", "    mov eax, 62", "    jmp 90b",
                ".globl sh_stub_63", "sh_stub_63:", "    mov eax, 63", "    jmp 90b",
                ".globl sh_stub_64", "sh_stub_64:", "    mov eax, 64", "    jmp 90b",
                ".globl sh_stub_65", "sh_stub_65:", "    mov eax, 65", "    jmp 90b",
                ".globl sh_stub_66", "sh_stub_66:", "    mov eax, 66", "    jmp 90b",
                ".globl sh_stub_67", "sh_stub_67:", "    mov eax, 67", "    jmp 90b",
                ".globl sh_stub_68", "sh_stub_68:", "    mov eax, 68", "    jmp 90b",
                ".globl sh_stub_69", "sh_stub_69:", "    mov eax, 69", "    jmp 90b",
                targets = sym $crate::__private::PROXY_TARGETS,
                resolve = sym $crate::__private::resolve_stub_target,
            );
        }
    };
}
