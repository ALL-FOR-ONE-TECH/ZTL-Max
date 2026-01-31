; =============================================================================
; Direct Syscall Stubs for ZTL (MASM syntax for MSVC)
; =============================================================================
; These ASM stubs execute syscalls directly without going through ntdll.dll
; This completely bypasses any userland API hooks that EDR/AV might install.
;
; Calling convention (x64 Windows):
;   - RCX, RDX, R8, R9 = first 4 args
;   - Stack = additional args
;   - RAX = syscall number
;   - R10 = first arg (syscall convention)
; =============================================================================

.code

; =============================================================================
; Generic syscall with variable arguments
; Arguments:
;   RCX = syscall number (SSN)
;   RDX = arg1
;   R8  = arg2
;   R9  = arg3
;   Stack = arg4, arg5, ...
; Returns:
;   RAX = NTSTATUS
; =============================================================================
do_syscall PROC
    mov r10, rdx            ; Move arg1 to r10 (syscall convention)
    mov eax, ecx            ; Move SSN to eax
    syscall                 ; Execute syscall
    ret
do_syscall ENDP

; =============================================================================
; 4-argument syscall (most common)
; NtAllocateVirtualMemory, NtProtectVirtualMemory, etc.
; =============================================================================
do_syscall_4args PROC
    mov r10, rdx
    mov eax, ecx
    syscall
    ret
do_syscall_4args ENDP

; =============================================================================
; 8-argument syscall
; NtCreateThreadEx, NtCreateSection, etc.
; =============================================================================
do_syscall_8args PROC
    mov r10, rdx
    mov eax, ecx
    syscall
    ret
do_syscall_8args ENDP

; =============================================================================
; 11-argument syscall
; NtCreateUserProcess (for process creation)
; =============================================================================
do_syscall_11args PROC
    mov r10, rdx
    mov eax, ecx
    syscall
    ret
do_syscall_11args ENDP

END
