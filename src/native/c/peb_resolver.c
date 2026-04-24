/**
 * PEB Resolver — Import-free API Resolution via PEB Walk
 *
 * Module 5 of ZTL Native Engine.
 *
 * Technique:
 *   1. Read PEB pointer from GS:[0x60] (x64) / FS:[0x30] (x86)
 *   2. Walk PEB->Ldr->InMemoryOrderModuleList
 *   3. For each module: hash the DLL name (Unicode, case-insensitive)
 *   4. If DLL hash matches: walk IMAGE_EXPORT_DIRECTORY
 *   5. Hash each export name (ASCII), compare to target
 *   6. Return function pointer on match
 *
 * Hash algorithm: ROR-13 (industry-standard for implants)
 *   - DLL names:  Unicode lowercase ROR-13
 *   - Function names: ASCII ROR-13
 *
 * Thread-safety: Read-only walk of loader data; safe for concurrent calls.
 */

#ifdef _WIN32

#include <windows.h>
#include <winternl.h>
#include "peb_resolver.h"

/* =========================================================================
 * Internal types — manual PEB structures for cross-compiler compatibility
 *
 * We define these manually because:
 * 1. winternl.h has incomplete definitions
 * 2. MinGW and MSVC differ in their PEB layout
 * 3. We need exact offsets for the assembly walk
 * ========================================================================= */

/* The fields we need from LDR_DATA_TABLE_ENTRY */
typedef struct _PEB_LDR_ENTRY {
    LIST_ENTRY  InLoadOrderLinks;
    LIST_ENTRY  InMemoryOrderLinks;
    LIST_ENTRY  InInitializationOrderLinks;
    PVOID       DllBase;
    PVOID       EntryPoint;
    ULONG       SizeOfImage;
    UNICODE_STRING FullDllName;
    UNICODE_STRING BaseDllName;
} PEB_LDR_ENTRY;

/* =========================================================================
 * Hash functions — ROR-13 (rotation-based, case-insensitive for Unicode)
 * ========================================================================= */

/**
 * ROR-13 hash of an ASCII string (for function names).
 */
unsigned int peb_hash_ascii(const char* str) {
    unsigned int h = 0;
    while (*str) {
        h = (h >> 13) | (h << 19);  /* ROR 13 */
        h += (unsigned char)*str;
        str++;
    }
    return h;
}

/**
 * ROR-13 hash of a Unicode string with forced lowercase (for DLL names).
 */
unsigned int peb_hash_unicode(const wchar_t* str) {
    unsigned int h = 0;
    while (*str) {
        wchar_t c = *str;
        /* Force lowercase: A-Z → a-z */
        if (c >= L'A' && c <= L'Z')
            c += 0x20;
        h = (h >> 13) | (h << 19);  /* ROR 13 */
        h += (unsigned short)c;
        str++;
    }
    return h;
}

/* =========================================================================
 * Cached module base addresses (populated on init)
 * ========================================================================= */

static BYTE* g_ntdll_base    = NULL;
static BYTE* g_kernel32_base = NULL;
static int   g_peb_ready     = 0;

/* =========================================================================
 * Internal: Walk PEB to find module base by DLL name hash
 * ========================================================================= */

static BYTE* find_module_by_hash(unsigned int dll_hash) {
    /* Read PEB from TEB */
#ifdef _WIN64
    PEB* peb = (PEB*)__readgsqword(0x60);
#else
    PEB* peb = (PEB*)__readfsdword(0x30);
#endif

    if (!peb || !peb->Ldr) return NULL;

    PEB_LDR_DATA* ldr = peb->Ldr;
    LIST_ENTRY* head = &ldr->InMemoryOrderModuleList;
    LIST_ENTRY* entry = head->Flink;

    while (entry != head) {
        PEB_LDR_ENTRY* mod = CONTAINING_RECORD(entry, PEB_LDR_ENTRY, InMemoryOrderLinks);

        if (mod->DllBase && mod->BaseDllName.Buffer && mod->BaseDllName.Length > 0) {
            unsigned int hash = peb_hash_unicode(mod->BaseDllName.Buffer);
            if (hash == dll_hash)
                return (BYTE*)mod->DllBase;
        }

        entry = entry->Flink;
    }

    return NULL;
}

/* =========================================================================
 * Internal: Resolve function from module by export name hash
 * ========================================================================= */

static void* resolve_from_module(BYTE* base, unsigned int func_hash) {
    if (!base) return NULL;

    IMAGE_DOS_HEADER* dos = (IMAGE_DOS_HEADER*)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return NULL;

    IMAGE_NT_HEADERS* nt = (IMAGE_NT_HEADERS*)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return NULL;

    DWORD exp_rva = nt->OptionalHeader
                       .DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT]
                       .VirtualAddress;
    DWORD exp_size = nt->OptionalHeader
                        .DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT]
                        .Size;
    if (!exp_rva) return NULL;

    IMAGE_EXPORT_DIRECTORY* exp = (IMAGE_EXPORT_DIRECTORY*)(base + exp_rva);
    DWORD* names  = (DWORD*)(base + exp->AddressOfNames);
    WORD*  ords   = (WORD*) (base + exp->AddressOfNameOrdinals);
    DWORD* funcs  = (DWORD*)(base + exp->AddressOfFunctions);

    for (DWORD i = 0; i < exp->NumberOfNames; i++) {
        const char* name = (const char*)(base + names[i]);
        if (peb_hash_ascii(name) == func_hash) {
            DWORD func_rva = funcs[ords[i]];

            /* Check for forwarded export (RVA falls within export directory) */
            if (func_rva >= exp_rva && func_rva < exp_rva + exp_size) {
                /* Forwarded export — skip for now (rare for NT APIs) */
                continue;
            }

            return (void*)(base + func_rva);
        }
    }

    return NULL;
}

/* =========================================================================
 * Public API
 * ========================================================================= */

/**
 * Initialize PEB resolver. Caches ntdll + kernel32 base addresses.
 * Returns 1 on success, 0 on failure.
 */
int peb_resolver_init(void) {
    if (g_peb_ready) return 1;

    g_ntdll_base    = find_module_by_hash(H_NTDLL);
    g_kernel32_base = find_module_by_hash(H_KERNEL32);

    /* ntdll is always loaded; kernel32 should be too */
    g_peb_ready = (g_ntdll_base != NULL) ? 1 : 0;
    return g_peb_ready;
}

int peb_resolver_is_ready(void) {
    return g_peb_ready;
}

/**
 * Resolve API by DLL hash + function hash.
 * Finds module first, then walks its exports.
 */
void* peb_resolve_api(unsigned int dll_hash, unsigned int func_hash) {
    /* Fast path: use cached bases */
    BYTE* base = NULL;
    if (dll_hash == H_NTDLL && g_ntdll_base) {
        base = g_ntdll_base;
    } else if (dll_hash == H_KERNEL32 && g_kernel32_base) {
        base = g_kernel32_base;
    } else {
        base = find_module_by_hash(dll_hash);
    }

    return resolve_from_module(base, func_hash);
}

/**
 * Resolve from ntdll by function hash only.
 */
void* peb_resolve_ntdll(unsigned int func_hash) {
    if (!g_ntdll_base) g_ntdll_base = find_module_by_hash(H_NTDLL);
    return resolve_from_module(g_ntdll_base, func_hash);
}

/**
 * Resolve from kernel32 by function hash only.
 */
void* peb_resolve_kernel32(unsigned int func_hash) {
    if (!g_kernel32_base) g_kernel32_base = find_module_by_hash(H_KERNEL32);
    return resolve_from_module(g_kernel32_base, func_hash);
}

/**
 * Resolve from ANY loaded module (walks all).
 * Slower but finds exports across all DLLs.
 */
void* peb_resolve_any(unsigned int func_hash) {
#ifdef _WIN64
    PEB* peb = (PEB*)__readgsqword(0x60);
#else
    PEB* peb = (PEB*)__readfsdword(0x30);
#endif

    if (!peb || !peb->Ldr) return NULL;

    PEB_LDR_DATA* ldr = peb->Ldr;
    LIST_ENTRY* head = &ldr->InMemoryOrderModuleList;
    LIST_ENTRY* entry = head->Flink;

    while (entry != head) {
        PEB_LDR_ENTRY* mod = CONTAINING_RECORD(entry, PEB_LDR_ENTRY, InMemoryOrderLinks);

        if (mod->DllBase) {
            void* result = resolve_from_module((BYTE*)mod->DllBase, func_hash);
            if (result) return result;
        }

        entry = entry->Flink;
    }

    return NULL;
}

#else
/* Non-Windows stubs */
unsigned int peb_hash_ascii(const char* s)        { (void)s; return 0; }
unsigned int peb_hash_unicode(const void* s)       { (void)s; return 0; }
void* peb_resolve_api(unsigned int d, unsigned int f) { (void)d; (void)f; return 0; }
void* peb_resolve_ntdll(unsigned int f)            { (void)f; return 0; }
void* peb_resolve_kernel32(unsigned int f)         { (void)f; return 0; }
void* peb_resolve_any(unsigned int f)              { (void)f; return 0; }
int   peb_resolver_init(void)                      { return 0; }
int   peb_resolver_is_ready(void)                  { return 0; }
#endif
