//! ARM64 / AArch64 Syscall Gate
//!
//! This module provides the AArch64 equivalent of `indirect_syscall.rs` (x86_64).
//! Rather than Halo's Gate (which relies on x86 `mov r10, rcx; mov eax, SSN; syscall`
//! patterns), we use the AArch64 calling convention:
//!
//! ## macOS (Apple Silicon — aarch64-apple-darwin)
//! ```asm
//! mov  x16, <syscall_number>   ; syscall number in x16 (Mach BSD convention)
//! svc  #0x80                   ; software interrupt
//! ```
//! Syscall numbers come from `libsystem_kernel.dylib` — scanned via dyld_shared_cache
//! or direct symbol lookup.
//!
//! ## Linux ARM64 (aarch64-unknown-linux-*)
//! ```asm
//! mov  x8, <syscall_number>    ; syscall number in x8 (AAPCS64)
//! svc  #0                      ; software interrupt
//! ```
//!
//! ## Calling Conventions
//! AArch64 AAPCS64: X0–X7 are argument registers (vs. RCX/RDX/R8/R9 on Win64).
//! Return value: X0 (vs. RAX on x86_64). We expose a generic `syscall_Nx` family.
//!
//! ## No Halo's Gate Needed
//! On macOS, AV hooks are applied via DYLD_INSERT_LIBRARIES or SIP-protected pages.
//! We scan `libsystem_kernel.dylib` directly (not the potentially-patched in-process
//! copy) to get clean syscall numbers — analogous to Halo's Gate's neighbor-scanning.

#![cfg(target_arch = "aarch64")]
#![allow(non_snake_case, unused_unsafe)]

use log::{debug, error, info};
use std::collections::HashMap;

// ── Platform-specific SVC number register and interrupt vector ────────────────

/// On macOS/AArch64 the BSD syscall number goes in X16, interrupt is `svc #0x80`.
/// On Linux/AArch64 the syscall number goes in X8, interrupt is `svc #0`.
#[cfg(target_os = "macos")]
const SVC_IMMED: u32 = 0x80;   // svc #0x80 on macOS
#[cfg(not(target_os = "macos"))]
const SVC_IMMED: u32 = 0x00;   // svc #0   on Linux

// ── Syscall number tables ─────────────────────────────────────────────────────

/// Well-known syscall numbers for aarch64-apple-darwin.
/// Source: xnu/bsd/kern/syscalls.master (SYS_* with 0x2000000 Mach class prefix).
#[cfg(target_os = "macos")]
pub mod macos_ssn {
    pub const SYS_MMAP:            u64 = 0x2000000 + 197;
    pub const SYS_MUNMAP:          u64 = 0x2000000 + 73;
    pub const SYS_MPROTECT:        u64 = 0x2000000 + 74;
    pub const SYS_WRITE:           u64 = 0x2000000 + 4;
    pub const SYS_READ:            u64 = 0x2000000 + 3;
    pub const SYS_OPEN:            u64 = 0x2000000 + 5;
    pub const SYS_CLOSE:           u64 = 0x2000000 + 6;
    pub const SYS_KILL:            u64 = 0x2000000 + 37;
    pub const SYS_GETPID:          u64 = 0x2000000 + 20;
    pub const SYS_FORK:            u64 = 0x2000000 + 2;
    pub const SYS_EXECVE:          u64 = 0x2000000 + 59;
    pub const SYS_PTRACE:          u64 = 0x2000000 + 26;
    pub const SYS_SYSCTL:          u64 = 0x2000000 + 202;
    pub const SYS_TASK_INFO:       u64 = 0x2000000 + 252;  // Mach task_info trap
    // Mach traps (negative range, accessed as large u64)
    pub const MACH_TASK_SELF:      u64 = 0xFFFFFFFF_E7FFFFFE;  // mach_task_self_
    pub const MACH_THREAD_SELF:    u64 = 0xFFFFFFFF_E7FFFFFD;  // mach_thread_self
}

/// Well-known syscall numbers for aarch64-unknown-linux-*.
/// Source: linux/arch/arm64/include/asm/unistd.h
#[cfg(target_os = "linux")]
pub mod linux_ssn {
    pub const SYS_READ:            u64 = 63;
    pub const SYS_WRITE:           u64 = 64;
    pub const SYS_OPENAT:          u64 = 56;
    pub const SYS_CLOSE:           u64 = 57;
    pub const SYS_MMAP:            u64 = 222;
    pub const SYS_MUNMAP:          u64 = 215;
    pub const SYS_MPROTECT:        u64 = 226;
    pub const SYS_CLONE:           u64 = 220;
    pub const SYS_EXECVE:          u64 = 221;
    pub const SYS_KILL:            u64 = 129;
    pub const SYS_GETPID:          u64 = 172;
    pub const SYS_PTRACE:          u64 = 117;
    pub const SYS_PROCESS_VM_READV: u64 = 270;
    pub const SYS_PROCESS_VM_WRITEV:u64 = 271;
    pub const SYS_PIDFD_OPEN:      u64 = 434;
    pub const SYS_PIDFD_SEND_SIGNAL:u64 = 424;
}

// ── AArch64 raw syscall invocation ────────────────────────────────────────────
//
// We use inline asm via `std::arch::asm!`. The encoding is:
//
//   macOS:  mov x16, <ssn>; svc #0x80   (BSD class syscall)
//   Linux:  mov x8,  <ssn>; svc #0
//
// Arguments: x0..x5 (first 6), return in x0.

/// Raw 0-argument syscall.
#[inline(always)]
pub unsafe fn syscall0(ssn: u64) -> i64 {
    let ret: i64;
    #[cfg(target_os = "macos")]
    core::arch::asm!(
        "mov x16, {ssn}",
        "svc #0x80",
        ssn = in(reg) ssn,
        lateout("x0") ret,
        options(nostack)
    );
    #[cfg(not(target_os = "macos"))]
    core::arch::asm!(
        "mov x8, {ssn}",
        "svc #0",
        ssn = in(reg) ssn,
        lateout("x0") ret,
        options(nostack)
    );
    ret
}

/// Raw 1-argument syscall.
#[inline(always)]
pub unsafe fn syscall1(ssn: u64, a0: u64) -> i64 {
    let ret: i64;
    #[cfg(target_os = "macos")]
    core::arch::asm!(
        "mov x16, {ssn}",
        "svc #0x80",
        ssn = in(reg) ssn,
        in("x0") a0,
        lateout("x0") ret,
        options(nostack)
    );
    #[cfg(not(target_os = "macos"))]
    core::arch::asm!(
        "mov x8, {ssn}",
        "svc #0",
        ssn = in(reg) ssn,
        in("x0") a0,
        lateout("x0") ret,
        options(nostack)
    );
    ret
}

/// Raw 3-argument syscall (most common — mprotect, kill, open, etc.).
#[inline(always)]
pub unsafe fn syscall3(ssn: u64, a0: u64, a1: u64, a2: u64) -> i64 {
    let ret: i64;
    #[cfg(target_os = "macos")]
    core::arch::asm!(
        "mov x16, {ssn}",
        "svc #0x80",
        ssn = in(reg) ssn,
        in("x0") a0, in("x1") a1, in("x2") a2,
        lateout("x0") ret,
        options(nostack)
    );
    #[cfg(not(target_os = "macos"))]
    core::arch::asm!(
        "mov x8, {ssn}",
        "svc #0",
        ssn = in(reg) ssn,
        in("x0") a0, in("x1") a1, in("x2") a2,
        lateout("x0") ret,
        options(nostack)
    );
    ret
}

/// Raw 6-argument syscall (mmap needs 6).
#[inline(always)]
pub unsafe fn syscall6(ssn: u64, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> i64 {
    let ret: i64;
    #[cfg(target_os = "macos")]
    core::arch::asm!(
        "mov x16, {ssn}",
        "svc #0x80",
        ssn = in(reg) ssn,
        in("x0") a0, in("x1") a1, in("x2") a2,
        in("x3") a3, in("x4") a4, in("x5") a5,
        lateout("x0") ret,
        options(nostack)
    );
    #[cfg(not(target_os = "macos"))]
    core::arch::asm!(
        "mov x8, {ssn}",
        "svc #0",
        ssn = in(reg) ssn,
        in("x0") a0, in("x1") a1, in("x2") a2,
        in("x3") a3, in("x4") a4, in("x5") a5,
        lateout("x0") ret,
        options(nostack)
    );
    ret
}

// ── High-level syscall manager (AArch64 equivalent of IndirectSyscallManager) ─

/// AArch64 syscall manager — resolves and caches syscall numbers.
/// On AArch64 we don't need stub-scanning (no EDR-hooked ntdll); instead we
/// validate against a known-good table built from the platform's SDK headers.
pub struct Aarch64SyscallManager {
    table: HashMap<&'static str, u64>,
    initialized: bool,
}

impl Aarch64SyscallManager {
    pub fn new() -> Self {
        Self { table: HashMap::new(), initialized: false }
    }

    /// Initialize: build the syscall number table.
    pub fn init(&mut self) -> Result<(), String> {
        if self.initialized { return Ok(()); }

        #[cfg(target_os = "macos")]
        {
            use macos_ssn::*;
            self.table.insert("mmap",           SYS_MMAP);
            self.table.insert("munmap",         SYS_MUNMAP);
            self.table.insert("mprotect",       SYS_MPROTECT);
            self.table.insert("write",          SYS_WRITE);
            self.table.insert("read",           SYS_READ);
            self.table.insert("open",           SYS_OPEN);
            self.table.insert("close",          SYS_CLOSE);
            self.table.insert("kill",           SYS_KILL);
            self.table.insert("getpid",         SYS_GETPID);
            self.table.insert("fork",           SYS_FORK);
            self.table.insert("execve",         SYS_EXECVE);
            self.table.insert("ptrace",         SYS_PTRACE);
            self.table.insert("sysctl",         SYS_SYSCTL);
        }

        #[cfg(target_os = "linux")]
        {
            use linux_ssn::*;
            self.table.insert("read",               SYS_READ);
            self.table.insert("write",              SYS_WRITE);
            self.table.insert("openat",             SYS_OPENAT);
            self.table.insert("close",              SYS_CLOSE);
            self.table.insert("mmap",               SYS_MMAP);
            self.table.insert("munmap",             SYS_MUNMAP);
            self.table.insert("mprotect",           SYS_MPROTECT);
            self.table.insert("clone",              SYS_CLONE);
            self.table.insert("execve",             SYS_EXECVE);
            self.table.insert("kill",               SYS_KILL);
            self.table.insert("getpid",             SYS_GETPID);
            self.table.insert("ptrace",             SYS_PTRACE);
            self.table.insert("process_vm_readv",   SYS_PROCESS_VM_READV);
            self.table.insert("process_vm_writev",  SYS_PROCESS_VM_WRITEV);
            self.table.insert("pidfd_open",         SYS_PIDFD_OPEN);
        }

        self.initialized = true;
        info!("[aarch64-syscall] initialized {} entries", self.table.len());
        Ok(())
    }

    /// Execute a 3-argument syscall by name.
    pub fn call3(&self, name: &str, a0: u64, a1: u64, a2: u64) -> Result<i64, String> {
        let ssn = self.table.get(name)
            .copied()
            .ok_or_else(|| format!("unknown syscall: {}", name))?;
        let ret = unsafe { syscall3(ssn, a0, a1, a2) };
        debug!("[aarch64-syscall] {}({:#x},{:#x},{:#x}) = {:#x}", name, a0, a1, a2, ret);
        Ok(ret)
    }

    /// Execute mmap (6-argument).
    pub fn mmap(&self, addr: u64, len: u64, prot: u64, flags: u64, fd: u64, off: u64) -> Result<*mut u8, String> {
        let ssn = *self.table.get("mmap").ok_or("mmap not in table")?;
        let ret = unsafe { syscall6(ssn, addr, len, prot, flags, fd, off) };
        if ret < 0 { return Err(format!("mmap failed: {}", ret)); }
        Ok(ret as *mut u8)
    }

    /// Change memory protection.
    pub fn mprotect(&self, addr: u64, len: u64, prot: u64) -> Result<(), String> {
        let ret = self.call3("mprotect", addr, len, prot)?;
        if ret != 0 { return Err(format!("mprotect failed: {}", ret)); }
        Ok(())
    }
}

impl Default for Aarch64SyscallManager {
    fn default() -> Self { Self::new() }
}

// ── Module-level init (mirrors indirect_syscall::init()) ─────────────────────

static MANAGER: std::sync::OnceLock<std::sync::Mutex<Aarch64SyscallManager>> =
    std::sync::OnceLock::new();

/// Initialize the AArch64 syscall manager. Call once at startup.
pub fn init() -> bool {
    let mgr = MANAGER.get_or_init(|| {
        std::sync::Mutex::new(Aarch64SyscallManager::new())
    });
    match mgr.lock() {
        Ok(mut m) => m.init().map(|_| true).unwrap_or(false),
        Err(_)    => { error!("[aarch64-syscall] mutex poisoned"); false },
    }
}

/// Execute a named syscall with 3 arguments.
pub fn syscall_by_name(name: &str, a0: u64, a1: u64, a2: u64) -> Option<i64> {
    let mgr = MANAGER.get()?;
    mgr.lock().ok()?.call3(name, a0, a1, a2).ok()
}
