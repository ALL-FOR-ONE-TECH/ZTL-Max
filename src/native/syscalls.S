# =============================================================================
# Direct Syscall Stubs for ZTL (GAS/AT&T syntax for MinGW)
# =============================================================================
# These ASM stubs execute syscalls directly without going through ntdll.dll
# This completely bypasses any userland API hooks that EDR/AV might install.
#
# Calling convention (x64 Windows):
#   - RCX, RDX, R8, R9 = first 4 args
#   - Stack = additional args
#   - RAX = syscall number
#   - R10 = first arg (syscall convention)
# =============================================================================

.intel_syntax noprefix

.text

# =============================================================================
# Generic syscall with variable arguments
# Arguments:
#   RCX = syscall number (SSN)
#   RDX = arg1
#   R8  = arg2
#   R9  = arg3
#   Stack = arg4, arg5, ...
# Returns:
#   RAX = NTSTATUS
# =============================================================================
.global do_syscall
.global _do_syscall
do_syscall:
_do_syscall:
    mov r10, rdx            # Move arg1 to r10 (syscall convention)
    mov eax, ecx            # Move SSN to eax
    syscall                 # Execute syscall
    ret

# =============================================================================
# 4-argument syscall (most common)
# NtAllocateVirtualMemory, NtProtectVirtualMemory, etc.
# =============================================================================
.global do_syscall_4args
.global _do_syscall_4args
do_syscall_4args:
_do_syscall_4args:
    mov r10, rdx
    mov eax, ecx
    syscall
    ret

# =============================================================================
# 8-argument syscall
# NtCreateThreadEx, NtCreateSection, etc.
# =============================================================================
.global do_syscall_8args
.global _do_syscall_8args
do_syscall_8args:
_do_syscall_8args:
    mov r10, rdx
    mov eax, ecx
    syscall
    ret

# =============================================================================
# 11-argument syscall
# NtCreateUserProcess (for process creation)
# =============================================================================
.global do_syscall_11args
.global _do_syscall_11args
do_syscall_11args:
_do_syscall_11args:
    mov r10, rdx
    mov eax, ecx
    syscall
    ret
