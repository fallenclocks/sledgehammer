// Ported from fable-ext: crates/fablex-stage/src/seh_guard.c @ fb986d3
/* SEH crash-isolation shim: runs a framework's native callback inside an MSVC
 * __try/__except/__finally so a fault can be attributed to its owner.
 *
 * Changes from fable-ext: sh_ symbol names, and attribution moved behind the
 * Rust hooks in lib.rs instead of a fixed crash protocol.
 *
 * Behaviour that must not change:
 * - The filter never recovers. It records the fault and returns
 *   EXCEPTION_CONTINUE_SEARCH, so the game's own handlers (or the process's
 *   unhandled-exception filter) decide what happens next.
 * - The filter is where the crash dump is taken. Some games (Cyberpunk 2077)
 *   replace the unhandled-exception filter and wrap their render loop in __try,
 *   so a mod fault never reaches a top-level filter. The first-pass search runs
 *   our filter while the faulting context is still intact.
 * - __finally runs on a normal return and when an outer handler unwinds this
 *   frame. Either way the fault did not end the process, so the attribution is
 *   dropped.
 *
 * Only built for MSVC targets: __try is an MSVC extension. */
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <stdint.h>

typedef int32_t (*sh_fn_ptr1_t)(void* ctx);
typedef int32_t (*sh_fn_ptr2_t)(void* arg0, void* arg1);
typedef int32_t (*sh_fn_tick_t)(void* ctx, float dt_seconds);

/* Defined in Rust (crates/sledgehammer-seh/src/lib.rs). Both are
 * allocation-free and lock-free. */
extern void sh_seh_on_fault(
    const char* owner,
    const char* site,
    uint32_t exception_code,
    uintptr_t exception_address,
    uint32_t thread_id,
    void* exception_pointers);

extern void sh_seh_on_guard_exit(uint32_t thread_id);

/* Returned when the callback pointer is NULL. Callers check for NULL first. */
#define SH_SEH_NULL_CALLBACK ((int32_t)-1)

static LONG sh_seh_filter(
    PEXCEPTION_POINTERS ep,
    const char* owner,
    const char* site)
{
    if (ep != NULL && ep->ExceptionRecord != NULL) {
        sh_seh_on_fault(
            owner,
            site,
            (uint32_t)ep->ExceptionRecord->ExceptionCode,
            (uintptr_t)ep->ExceptionRecord->ExceptionAddress,
            (uint32_t)GetCurrentThreadId(),
            (void*)ep);
    }
    /* Always propagate hardware faults; never mask or recover from UB. */
    return EXCEPTION_CONTINUE_SEARCH;
}

int32_t sh_seh_call_ptr1(
    const char* owner,
    const char* site,
    sh_fn_ptr1_t fn,
    void* ctx)
{
    int32_t status = SH_SEH_NULL_CALLBACK;
    __try {
        __try {
            if (fn != NULL) {
                status = fn(ctx);
            }
        } __except (sh_seh_filter(GetExceptionInformation(), owner, site)) {
        }
    } __finally {
        sh_seh_on_guard_exit((uint32_t)GetCurrentThreadId());
    }
    return status;
}

int32_t sh_seh_call_ptr2(
    const char* owner,
    const char* site,
    sh_fn_ptr2_t fn,
    void* arg0,
    void* arg1)
{
    int32_t status = SH_SEH_NULL_CALLBACK;
    __try {
        __try {
            if (fn != NULL) {
                status = fn(arg0, arg1);
            }
        } __except (sh_seh_filter(GetExceptionInformation(), owner, site)) {
        }
    } __finally {
        sh_seh_on_guard_exit((uint32_t)GetCurrentThreadId());
    }
    return status;
}

int32_t sh_seh_call_tick(
    const char* owner,
    const char* site,
    sh_fn_tick_t fn,
    void* ctx,
    float dt_seconds)
{
    int32_t status = SH_SEH_NULL_CALLBACK;
    __try {
        __try {
            if (fn != NULL) {
                status = fn(ctx, dt_seconds);
            }
        } __except (sh_seh_filter(GetExceptionInformation(), owner, site)) {
        }
    } __finally {
        sh_seh_on_guard_exit((uint32_t)GetCurrentThreadId());
    }
    return status;
}
