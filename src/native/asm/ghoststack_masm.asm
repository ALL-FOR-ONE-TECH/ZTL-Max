; ===========================================================================
; GhostStack -- Call Stack Spoofing (x64 MASM syntax for MSVC)
; ===========================================================================
;
; MASM equivalent of ghoststack.S (GAS version).
; Same logic, different assembler syntax.
;
; These routines coordinate with ghoststack.c for gadget resolution
; and heap management. The C code calls these for register-level work.
;
; Microsoft x64 calling convention:
;   RCX = arg1, RDX = arg2, R8 = arg3, R9 = arg4
;   Caller must reserve 32-byte shadow space
;   Callee-saved: RBX, RBP, RDI, RSI, R12-R15
;
; ===========================================================================

.code

; ---------------------------------------------------------------------------
; void ghost_asm_capture_context(GHOST_STACK_CTX* ctx)
;
; Captures RSP, RBP, and return address into the context struct.
; Offset map: +0x28=real_rsp, +0x30=real_rbp, +0x38=real_ret_addr
; ---------------------------------------------------------------------------
ghost_asm_capture_context PROC
    ; RCX = pointer to GHOST_STACK_CTX

    ; Caller's RSP = our RSP + 8 (CALL pushed return address)
    lea     rax, [rsp + 8]
    mov     [rcx + 28h], rax        ; ctx->real_rsp

    ; Save caller's RBP
    mov     [rcx + 30h], rbp        ; ctx->real_rbp

    ; Save return address
    mov     rax, [rsp]              ; [RSP] = ret addr from CALL
    mov     [rcx + 38h], rax        ; ctx->real_ret_addr

    ret
ghost_asm_capture_context ENDP

; ---------------------------------------------------------------------------
; void ghost_asm_write_frames(
;     uintptr_t target_rsp,      RCX
;     uintptr_t frame0_ret,      RDX = WaitForSingleObjectEx
;     uintptr_t frame1_ret,      R8  = BaseThreadInitThunk
;     uintptr_t frame2_ret       R9  = RtlUserThreadStart
; )
;
; Writes synthetic stack frames at target_rsp.
; ---------------------------------------------------------------------------
ghost_asm_write_frames PROC
    ; Frame 0: WaitForSingleObjectEx
    mov     [rcx + 00h], rdx        ; ret addr
    xor     rax, rax
    mov     [rcx + 08h], rax        ; null RBP

    ; Frame 1: BaseThreadInitThunk
    mov     [rcx + 10h], r8         ; ret addr
    mov     [rcx + 18h], rax        ; null RBP

    ; Frame 2: RtlUserThreadStart
    mov     [rcx + 20h], r9         ; ret addr
    mov     [rcx + 28h], rax        ; null RBP

    ; Terminator
    mov     [rcx + 30h], rax        ; NULL
    mov     [rcx + 38h], rax

    ret
ghost_asm_write_frames ENDP

; ---------------------------------------------------------------------------
; void ghost_asm_restore_stack(
;     uintptr_t target_rsp,     RCX
;     void*     backup_buf,     RDX
;     uint32_t  backup_size     R8D
; )
;
; Copies backup_size bytes from backup_buf to target_rsp using REP MOVSB.
; ---------------------------------------------------------------------------
ghost_asm_restore_stack PROC
    ; Save callee-saved registers we clobber
    push    rdi
    push    rsi

    ; Set up REP MOVSB
    mov     rdi, rcx                ; dest = target_rsp
    mov     rsi, rdx                ; src  = backup_buf
    mov     ecx, r8d                ; count = backup_size (32-bit mov zero-extends to RCX)

    cld                             ; forward copy
    rep     movsb

    pop     rsi
    pop     rdi
    ret
ghost_asm_restore_stack ENDP

END
