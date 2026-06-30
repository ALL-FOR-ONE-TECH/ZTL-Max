/**
 * BOF Crash Guard — SEH-based Crash Isolation for BOF Execution
 *
 * Problem: When a BOF (Beacon Object File) crashes (access violation,
 * illegal instruction, etc.), it takes down the entire ZTL agent
 * because BOFs execute in-process.
 *
 * Solution: Wrap BOF execution in a Windows Structured Exception Handler
 * (SEH) that catches fatal exceptions and recovers gracefully. This is
 * the Windows equivalent of emp3r0r's sigsetjmp/siglongjmp crash recovery.
 *
 * How it works:
 *   1. Rust calls bof_crash_guard_execute() with the BOF entry point
 *   2. We set up SEH __try/__except around the call
 *   3. If the BOF crashes → exception is caught → we return error code
 *   4. If the BOF succeeds → we return 0
 *   5. Agent survives either way
 *
 * EDR/AV Impact:
 *   - Agent stability: Malformed or buggy BOFs cannot kill the agent
 *   - Operational continuity: Red team ops survive BOF failures
 *   - No new detection surface: SEH is standard Windows behavior
 *
 * Architecture note: We use C for this because Rust's panic handler
 * does NOT catch hardware exceptions (access violations, etc.).
 * Only SEH (__try/__except) or VEH can do this on Windows.
 */

#ifdef _WIN32

#include <windows.h>
#include <string.h>

/* ---- Crash context structure ---- */
typedef struct {
    int     crashed;              /* 0 = OK, 1 = crashed */
    DWORD   exception_code;       /* Windows exception code */
    void*   exception_address;    /* Address of the crash */
    char    error_msg[256];       /* Human-readable error */
} BofCrashContext;

/* ---- Thread-local crash context ---- */
#ifdef _MSC_VER
static __declspec(thread) BofCrashContext tls_crash_ctx = {0};
#else
static __thread BofCrashContext tls_crash_ctx = {0};
#endif

/**
 * Get human-readable name for an exception code.
 */
static const char* exception_code_name(DWORD code) {
    switch (code) {
        case EXCEPTION_ACCESS_VIOLATION:     return "ACCESS_VIOLATION";
        case EXCEPTION_ILLEGAL_INSTRUCTION:  return "ILLEGAL_INSTRUCTION";
        case EXCEPTION_STACK_OVERFLOW:        return "STACK_OVERFLOW";
        case EXCEPTION_INT_DIVIDE_BY_ZERO:   return "DIV_BY_ZERO";
        case EXCEPTION_PRIV_INSTRUCTION:     return "PRIV_INSTRUCTION";
        case EXCEPTION_IN_PAGE_ERROR:        return "IN_PAGE_ERROR";
        case EXCEPTION_DATATYPE_MISALIGNMENT:return "MISALIGNMENT";
        case EXCEPTION_BREAKPOINT:           return "BREAKPOINT";
        case EXCEPTION_SINGLE_STEP:          return "SINGLE_STEP";
        case EXCEPTION_FLT_DIVIDE_BY_ZERO:  return "FLT_DIV_BY_ZERO";
        case EXCEPTION_FLT_OVERFLOW:         return "FLT_OVERFLOW";
        default:                             return "UNKNOWN";
    }
}

/**
 * Build a descriptive error message from the exception.
 */
static void build_error_message(BofCrashContext* ctx, DWORD code, void* addr) {
    const char* name = exception_code_name(code);

    /* Manual snprintf since we want no CRT dependency in release builds */
    char hex_buf[20] = {0};
    ULONG_PTR val = (ULONG_PTR)addr;
    int pos = 18;
    hex_buf[pos--] = '\0';
    hex_buf[pos--] = 'x';
    hex_buf[pos--] = '0';

    /* Build hex address from right to left */
    pos = 18;
    hex_buf[pos] = '\0';
    for (int i = 15; i >= 0; i--) {
        int nibble = (int)(val & 0xF);
        hex_buf[2 + i] = (nibble < 10) ? ('0' + nibble) : ('a' + nibble - 10);
        val >>= 4;
    }

    /* Format: "BOF CRASHED: ACCESS_VIOLATION at 0x00007FF..." */
    char* out = ctx->error_msg;
    const char* prefix = "BOF CRASHED: ";
    size_t plen = strlen(prefix);
    memcpy(out, prefix, plen);
    out += plen;

    size_t nlen = strlen(name);
    memcpy(out, name, nlen);
    out += nlen;

    const char* at = " at 0x";
    size_t alen = strlen(at);
    memcpy(out, at, alen);
    out += alen;

    /* Copy hex digits (skip "0x" prefix we built) */
    memcpy(out, hex_buf + 2, 16);
    out += 16;
    *out = '\0';
}

/* ---- BOF entry point type ---- */
typedef void (__cdecl *BofEntryFn)(const unsigned char* args, int args_len);

/**
 * Execute a BOF entry point with SEH crash protection.
 *
 * This is the core function called from Rust via FFI. It wraps the
 * BOF's "go" function in a __try/__except block.
 *
 * Parameters:
 *   entry_point  - Pointer to the BOF's "go" function
 *   args         - Argument buffer (Beacon format)
 *   args_len     - Length of argument buffer
 *   out_ctx      - Output crash context (populated on crash)
 *
 * Returns:
 *   0  = BOF executed successfully
 *   1  = BOF crashed (exception caught, agent survived)
 *  -1  = Invalid parameters
 */
#ifdef _MSC_VER
/* MSVC: native __try/__except */
int bof_crash_guard_execute(
    void*                entry_point,
    const unsigned char* args,
    int                  args_len,
    BofCrashContext*     out_ctx)
{
    if (!entry_point || !out_ctx) return -1;

    memset(out_ctx, 0, sizeof(BofCrashContext));
    BofEntryFn go = (BofEntryFn)entry_point;

    __try {
        go(args, args_len);
    }
    __except(EXCEPTION_EXECUTE_HANDLER) {
        DWORD code = GetExceptionCode();
        out_ctx->crashed = 1;
        out_ctx->exception_code = code;
        out_ctx->exception_address = entry_point;
        build_error_message(out_ctx, code, entry_point);
        return 1;
    }

    return 0;
}

#else
/* MinGW/GCC: Use VEH (Vectored Exception Handler) as SEH alternative */

/* Thread-local VEH state for crash recovery */
#include <setjmp.h>

static __thread jmp_buf         bof_jmp_env;
static __thread volatile int    bof_in_guard = 0;
static __thread DWORD           bof_exc_code = 0;
static __thread void*           bof_exc_addr = NULL;

/**
 * VEH handler that catches crashes during BOF execution.
 * Only active when bof_in_guard is set (i.e., during BOF execution).
 */
static LONG CALLBACK bof_veh_handler(EXCEPTION_POINTERS* ep) {
    if (!bof_in_guard) return EXCEPTION_CONTINUE_SEARCH;

    DWORD code = ep->ExceptionRecord->ExceptionCode;

    /* Only catch fatal exceptions, not breakpoints from debuggers */
    switch (code) {
        case EXCEPTION_ACCESS_VIOLATION:
        case EXCEPTION_ILLEGAL_INSTRUCTION:
        case EXCEPTION_STACK_OVERFLOW:
        case EXCEPTION_INT_DIVIDE_BY_ZERO:
        case EXCEPTION_PRIV_INSTRUCTION:
        case EXCEPTION_IN_PAGE_ERROR:
        case EXCEPTION_DATATYPE_MISALIGNMENT:
        case EXCEPTION_FLT_DIVIDE_BY_ZERO:
        case EXCEPTION_FLT_OVERFLOW:
            bof_exc_code = code;
            bof_exc_addr = ep->ExceptionRecord->ExceptionAddress;
            bof_in_guard = 0;
            longjmp(bof_jmp_env, 1);
            /* NOTREACHED */
            return EXCEPTION_EXECUTE_HANDLER;
        default:
            return EXCEPTION_CONTINUE_SEARCH;
    }
}

int bof_crash_guard_execute(
    void*                entry_point,
    const unsigned char* args,
    int                  args_len,
    BofCrashContext*     out_ctx)
{
    if (!entry_point || !out_ctx) return -1;

    memset(out_ctx, 0, sizeof(BofCrashContext));
    BofEntryFn go = (BofEntryFn)entry_point;

    /* Install VEH (first handler = highest priority) */
    PVOID veh = AddVectoredExceptionHandler(1, bof_veh_handler);
    if (!veh) {
        /* Fallback: run without protection */
        go(args, args_len);
        return 0;
    }

    bof_in_guard = 1;
    bof_exc_code = 0;
    bof_exc_addr = NULL;

    if (setjmp(bof_jmp_env) == 0) {
        /* Normal execution path */
        go(args, args_len);
        bof_in_guard = 0;
        RemoveVectoredExceptionHandler(veh);
        return 0;
    } else {
        /* Exception caught — BOF crashed but agent survived */
        out_ctx->crashed = 1;
        out_ctx->exception_code = bof_exc_code;
        out_ctx->exception_address = bof_exc_addr;
        build_error_message(out_ctx, bof_exc_code, bof_exc_addr);
        RemoveVectoredExceptionHandler(veh);
        return 1;
    }
}

#endif /* _MSC_VER vs GCC/MinGW */

/**
 * Get the last crash context (thread-local).
 * Returns pointer to the thread-local crash context.
 */
BofCrashContext* bof_get_last_crash(void) {
    return &tls_crash_ctx;
}

#else
/* Non-Windows stubs */
typedef struct {
    int crashed;
    unsigned int exception_code;
    void* exception_address;
    char error_msg[256];
} BofCrashContext;

int bof_crash_guard_execute(void* ep, const unsigned char* args,
                            int args_len, BofCrashContext* ctx) {
    (void)ep; (void)args; (void)args_len; (void)ctx;
    return -1;
}

BofCrashContext* bof_get_last_crash(void) { return 0; }
#endif
