/* Test-only helpers for the SEH shim's unit tests. Nothing in the library
 * references these symbols, so the linker leaves this object out of every
 * non-test binary. They stand in for a game that wraps its own loop in
 * __try and recovers from faults, as Cyberpunk 2077 does. */
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <stdint.h>

typedef int32_t (*sh_fn_ptr1_t)(void* ctx);

extern int32_t sh_seh_call_ptr1(
    const char* owner, const char* site, sh_fn_ptr1_t fn, void* ctx);

/* Writes through a NULL pointer: an access violation inside the guard. */
int32_t sh_test_faulting_callback(void* ctx)
{
    volatile int32_t* p = (volatile int32_t*)ctx;
    *p = 1;
    return 0;
}

/* Calls fn through the guard as the game would: an outer __except that
 * catches everything. Returns 1 when the outer handler caught a fault and
 * stores the callback's status in *status_out otherwise. */
int32_t sh_test_outer_catch(
    const char* owner,
    const char* site,
    sh_fn_ptr1_t fn,
    void* ctx,
    int32_t* status_out)
{
    __try {
        *status_out = sh_seh_call_ptr1(owner, site, fn, ctx);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 1;
    }
    return 0;
}

/* Two nested guards around one faulting callback. The inner guard must keep
 * the attribution; the outer guard's filter sees the same fault and skips. */
static const char* g_inner_owner;
static const char* g_inner_site;

static int32_t sh_test_inner_guard(void* ctx)
{
    return sh_seh_call_ptr1(g_inner_owner, g_inner_site, sh_test_faulting_callback, ctx);
}

int32_t sh_test_nested_outer_catch(
    const char* outer_owner,
    const char* outer_site,
    const char* inner_owner,
    const char* inner_site)
{
    int32_t status = 0;
    g_inner_owner = inner_owner;
    g_inner_site = inner_site;
    return sh_test_outer_catch(outer_owner, outer_site, sh_test_inner_guard, NULL, &status);
}
