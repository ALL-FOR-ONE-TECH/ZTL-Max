/**
 * GhostStack -- Call Stack Spoofing Engine
 *
 * Replaces the thread's real call stack with synthetic frames pointing to
 * ntdll!RtlUserThreadStart -> kernel32!BaseThreadInitThunk before any
 * wait/sleep syscall. This makes every sleeping thread appear legitimate
 * to EDR stack-walking tools (Process Hacker, ETW StackWalk, etc.).
 *
 * Architecture: x64 Windows only.
 *
 * The core spoof/restore routines are in pure ASM (ghoststack.S / ghoststack_masm.asm).
 * This C helper resolves gadget addresses from loaded modules at runtime.
 *
 * Usage from Rust:
 *   ghost_stack_init()         -- resolve gadgets once at startup
 *   ghost_stack_spoof()        -- call BEFORE entering wait/sleep
 *   ghost_stack_restore()      -- call AFTER waking from wait/sleep
 *   ghost_stack_cleanup()      -- release heap backup buffer
 *
 * Call chain fabricated on the stack:
 *   ntdll!RtlUserThreadStart
 *     -> kernel32!BaseThreadInitThunk
 *       -> WaitForSingleObjectEx (the actual wait)
 *
 * EDR sees: normal thread born via CreateThread waiting on an event.
 */

#ifndef GHOSTSTACK_H
#define GHOSTSTACK_H

#ifdef _WIN32

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---- Gadget context passed to ASM stubs ---- */
typedef struct _GHOST_STACK_CTX {
    /* Addresses of gadgets sourced from ntdll/kernel32 export table */
    uintptr_t rtl_user_thread_start;     /* ntdll!RtlUserThreadStart       */
    uintptr_t base_thread_init_thunk;    /* kernel32!BaseThreadInitThunk   */
    uintptr_t wait_for_single_object_ex; /* kernel32!WaitForSingleObjectEx */

    /* RET gadget: single 0xC3 byte inside ntdll .text -- used as
       synthetic return address so the frame unwind lands on a ret
       that pops cleanly without crashing. */
    uintptr_t ret_gadget;

    /* ---- Saved real stack state ---- */
    uintptr_t real_rsp;
    uintptr_t real_rbp;
    uintptr_t real_ret_addr;

    /* Backup buffer (heap-allocated) for the stack region we overwrite */
    void*     backup_buf;
    uint32_t  backup_size;

    /* Initialization flag */
    int       initialized;
} GHOST_STACK_CTX;

/* ---- C helper functions (ghoststack.c) ---- */

/**
 * Initialize the GhostStack engine.
 * Resolves all gadget addresses from loaded modules.
 * Must be called once before any spoof/restore calls.
 * Returns 0 on success, -1 on failure.
 */
int ghost_stack_init(void);

/**
 * Spoof the call stack before entering a wait/sleep.
 * Saves real stack state to heap, overwrites with synthetic frames.
 * Returns 0 on success, -1 on failure.
 */
int ghost_stack_spoof(void);

/**
 * Restore the real call stack after waking from wait/sleep.
 * Copies saved stack data back from heap backup.
 * Returns 0 on success, -1 on failure.
 */
int ghost_stack_restore(void);

/**
 * Free heap backup buffer and reset state.
 */
void ghost_stack_cleanup(void);

/**
 * Check if GhostStack is initialized and ready.
 * Returns 1 if ready, 0 if not.
 */
int ghost_stack_is_ready(void);

#ifdef __cplusplus
}
#endif

#endif /* _WIN32 */
#endif /* GHOSTSTACK_H */
