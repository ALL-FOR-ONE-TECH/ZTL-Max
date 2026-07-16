//! Kernel Driver IPC Protocol — shared between Windows KMDF stub and Linux eBPF stub
//!
//! All messages between userland (ZTL-AI/ZTL-Max) and the kernel driver
//! use this fixed wire format so both sides can decode without allocation.
//!
//! ## Wire format (all little-endian):
//! ```text
//! [0]    u8   message_type  (KernelMsgType)
//! [1]    u8   module_id     (EvasionModule as u8)
//! [2]    u8   edr_vendor    (0=none, 1=defender, 2=cs, 3=s1, ...)
//! [3]    u8   flags         (bit 0=elevated, bit 1=dkom_ok, bit 2=etw_ok)
//! [4..8] u32  param         (PID for DKOM hide, 0 otherwise)
//! [8]    u8   status        (KernelStatus — in reply messages)
//! [9..16] u64 result        (capability bitmask in CAPABILITIES reply)
//! ```

/// Message types for the kernel ↔ userland IPC channel
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KernelMsgType {
    /// Query: what capabilities does the driver have?
    QueryCapabilities = 0x01,
    /// Command: hide a process from the process list (DKOM)
    HideProcess = 0x02,
    /// Command: patch ETW providers to suppress logging
    PatchEtw = 0x03,
    /// Command: register an EDR callback intercept
    InterceptEdrCallback = 0x04,
    /// Command: unhook a syscall (restore clean SSDT entry)
    UnhookSyscall = 0x05,
    /// Reply from driver
    Reply = 0x80,
}

/// Driver reply status codes
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KernelStatus {
    Ok = 0x00,
    NotSupported = 0x01,
    AccessDenied = 0x02,
    TargetNotFound = 0x03,
    Error = 0xFF,
}

/// Capability bits returned by QueryCapabilities
pub mod caps {
    pub const ETW_PATCH:        u64 = 1 << 0;
    pub const DKOM_HIDE:        u64 = 1 << 1;
    pub const EDR_INTERCEPT:    u64 = 1 << 2;
    pub const SYSCALL_UNHOOK:   u64 = 1 << 3;
    pub const EBPF_ATTACHED:    u64 = 1 << 4;
    pub const KERNEL_EXEC:      u64 = 1 << 5;
}

/// Fixed-size IPC message (17 bytes — fits in a single IOCTL buffer)
#[repr(C, packed)]
#[derive(Debug, Clone, Copy)]
pub struct KernelMsg {
    pub msg_type:  u8,   // KernelMsgType
    pub module_id: u8,
    pub edr_vendor: u8,
    pub flags:     u8,
    pub param:     u32,  // PID or other u32 param
    pub status:    u8,   // KernelStatus (in replies)
    pub result:    u64,  // capability bitmask or result code
}

impl KernelMsg {
    pub const SIZE: usize = std::mem::size_of::<KernelMsg>();

    pub fn query_capabilities() -> Self {
        Self {
            msg_type: KernelMsgType::QueryCapabilities as u8,
            module_id: 0, edr_vendor: 0, flags: 0, param: 0,
            status: 0, result: 0,
        }
    }

    pub fn hide_process(pid: u32) -> Self {
        Self {
            msg_type: KernelMsgType::HideProcess as u8,
            module_id: 0, edr_vendor: 0, flags: 0, param: pid,
            status: 0, result: 0,
        }
    }

    pub fn patch_etw(edr_vendor: u8) -> Self {
        Self {
            msg_type: KernelMsgType::PatchEtw as u8,
            module_id: 0, edr_vendor, flags: 0, param: 0,
            status: 0, result: 0,
        }
    }

    pub fn intercept_edr(edr_vendor: u8) -> Self {
        Self {
            msg_type: KernelMsgType::InterceptEdrCallback as u8,
            module_id: 0, edr_vendor, flags: 0, param: 0,
            status: 0, result: 0,
        }
    }

    pub fn as_bytes(&self) -> &[u8] {
        unsafe {
            std::slice::from_raw_parts(self as *const Self as *const u8, Self::SIZE)
        }
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < Self::SIZE { return None; }
        Some(unsafe { std::ptr::read_unaligned(bytes.as_ptr() as *const Self) })
    }

    pub fn is_ok(&self) -> bool {
        self.status == KernelStatus::Ok as u8
    }

    pub fn capability_bits(&self) -> u64 {
        self.result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_message() {
        let msg = KernelMsg::hide_process(1234);
        let bytes = msg.as_bytes();
        let decoded = KernelMsg::from_bytes(bytes).unwrap();
        assert_eq!(decoded.param, 1234);
        assert_eq!(decoded.msg_type, KernelMsgType::HideProcess as u8);
    }
}
