//! 52-feature environment vector — the single input to the GBDT model.
//!
//! Every field maps 1-to-1 to a column in the training dataset.
//! Do NOT reorder fields — the model uses positional feature indices.

use serde::{Deserialize, Serialize};

/// Full environment feature vector (52 features).
/// Collected once at startup, reused for all 7 AI decisions.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EnvironmentFeatures {
    // ── OS Identity (0–5) ────────────────────────────────────────────────────
    /// 0=Windows, 1=Linux, 2=macOS, 3=Windows-ARM, 4=Linux-ARM, 5=macOS-ARM
    pub os_type: u8,
    /// Major version: Win=10/11, Linux=kernel major, macOS=14/15
    pub os_major: u8,
    /// Minor/build: Win build number /100 (e.g. 226 for 22631), Linux minor
    pub os_build: u16,
    /// 0=x86_64, 1=aarch64, 2=x86_32
    pub cpu_arch: u8,
    /// Physical CPU core count
    pub cpu_cores: u8,

    // ── Security Configuration (6–15) ────────────────────────────────────────
    /// Windows: HVCI enabled (1=yes). Linux/macOS: 0
    pub hvci_enabled: u8,
    /// macOS: SIP enabled (1=yes). Others: 0
    pub sip_enabled: u8,
    /// Linux: 0=disabled, 1=permissive, 2=enforcing. Others: 0
    pub selinux_mode: u8,
    /// Linux: AppArmor active (1=yes). Others: 0
    pub apparmor_active: u8,
    /// Windows: AMSI enabled (1=yes)
    pub amsi_enabled: u8,
    /// Windows: Script Block Logging active (1=yes)
    pub script_block_logging: u8,
    /// Windows: ETW active (1=yes)
    pub etw_active: u8,
    /// Windows: WDAC (Windows Defender Application Control) active
    pub wdac_active: u8,
    /// Admin/root privileges (1=yes)
    pub admin_privileges: u8,
    /// PowerShell version (major, 0 if not present)
    pub powershell_version: u8,

    // ── EDR Presence (16–23) ─────────────────────────────────────────────────
    /// 0=none,1=Defender,2=CrowdStrike,3=SentinelOne,4=CarbonBlack,
    /// 5=Cybereason,6=Cylance,7=Elastic,8=Trellix,9=other
    pub edr_vendor: u8,
    /// EDR version major (e.g. 7 for CS 7.14)
    pub edr_version_major: u8,
    /// EDR has a kernel driver loaded (1=yes) — means it has Ring 0 visibility
    pub edr_has_kernel_driver: u8,
    /// EDR intercepts network traffic (1=yes)
    pub edr_network_filter: u8,
    /// Count of high-priority EDR processes detected
    pub high_priority_edr_count: u8,
    /// Total security-related processes
    pub total_security_procs: u8,
    /// EDR appears to have memory scanning active (1=yes)
    pub edr_memory_scan: u8,
    /// Sysmon or similar kernel logger active (1=yes)
    pub sysmon_active: u8,

    // ── Sandbox Signals (24–39) ──────────────────────────────────────────────
    /// RAM in GB (sandboxes: <4)
    pub ram_gb: u8,
    /// System uptime in minutes (sandboxes: <15)
    pub uptime_minutes: u16,
    /// Debugger present — timing-based detection (1=yes)
    pub debugger_present: u8,
    /// Emulation detected — timing anomaly (1=yes)
    pub emulation_detected: u8,
    /// Screen width (sandboxes: <=1024)
    pub screen_width: u16,
    /// Desktop file count (sandboxes: 0)
    pub desktop_file_count: u8,
    /// Recent files count (sandboxes: 0)
    pub recent_file_count: u8,
    /// Sandbox username detected (1=yes)
    pub sandbox_username: u8,
    /// Disk size in GB (sandboxes: <100)
    pub disk_size_gb: u16,
    /// Running process count (sandboxes: <30)
    pub process_count: u8,
    /// Mouse has moved in last 60s (1=yes, sandboxes: 0)
    pub mouse_active: u8,
    /// GPU is virtual/software renderer (1=yes)
    pub virtual_gpu: u8,
    /// Hypervisor bit set in CPUID (1=yes)
    pub hypervisor_bit: u8,
    /// Browser history count (sandboxes: 0)
    pub browser_history_count: u8,
    /// Installed font count (sandboxes: <50)
    pub font_count: u8,
    /// Known sandbox registry artifacts found (1=yes)
    pub sandbox_registry_artifacts: u8,

    // ── Network Environment (40–47) ──────────────────────────────────────────
    /// Port 443 outbound allowed (1=yes)
    pub outbound_443: u8,
    /// Port 80 outbound allowed (1=yes)
    pub outbound_80: u8,
    /// DNS resolution working (1=yes)
    pub dns_working: u8,
    /// TLS inspection / MITM proxy detected (1=yes)
    pub tls_inspection: u8,
    /// Outbound proxy detected (1=yes)
    pub proxy_detected: u8,
    /// Network adapter is virtual (VBox/VMware) (1=yes)
    pub virtual_nic: u8,
    /// Python available (1=yes)
    pub python_available: u8,
    /// Bash available (1=yes)
    pub bash_available: u8,
}

impl EnvironmentFeatures {
    /// Flatten to f32 array for GBDT input. Order MUST match training columns.
    pub fn to_f32_array(&self) -> [f32; 52] {
        [
            self.os_type as f32,
            self.os_major as f32,
            self.os_build as f32,
            self.cpu_arch as f32,
            self.cpu_cores as f32,
            self.hvci_enabled as f32,
            self.sip_enabled as f32,
            self.selinux_mode as f32,
            self.apparmor_active as f32,
            self.amsi_enabled as f32,
            self.script_block_logging as f32,
            self.etw_active as f32,
            self.wdac_active as f32,
            self.admin_privileges as f32,
            self.powershell_version as f32,
            self.edr_vendor as f32,
            self.edr_version_major as f32,
            self.edr_has_kernel_driver as f32,
            self.edr_network_filter as f32,
            self.high_priority_edr_count as f32,
            self.total_security_procs as f32,
            self.edr_memory_scan as f32,
            self.sysmon_active as f32,
            self.ram_gb as f32,
            self.uptime_minutes as f32,
            self.debugger_present as f32,
            self.emulation_detected as f32,
            self.screen_width as f32,
            self.desktop_file_count as f32,
            self.recent_file_count as f32,
            self.sandbox_username as f32,
            self.disk_size_gb as f32,
            self.process_count as f32,
            self.mouse_active as f32,
            self.virtual_gpu as f32,
            self.hypervisor_bit as f32,
            self.browser_history_count as f32,
            self.font_count as f32,
            self.sandbox_registry_artifacts as f32,
            self.outbound_443 as f32,
            self.outbound_80 as f32,
            self.dns_working as f32,
            self.tls_inspection as f32,
            self.proxy_detected as f32,
            self.virtual_nic as f32,
            self.python_available as f32,
            self.bash_available as f32,
            // features 47-51 reserved for future extension
            0.0, 0.0, 0.0, 0.0, 0.0,
        ]
    }

    /// Fast fingerprint — used as cache key and for telemetry (no raw features exposed)
    pub fn fingerprint(&self) -> u64 {
        let bytes = bincode::serialize(self).unwrap_or_default();
        let hash = blake3::hash(&bytes);
        let b = hash.as_bytes();
        u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
    }
}
