//! Features module — collects all 52 environment features in one pass.

pub mod vector;
pub mod os_probe;
pub mod edr_probe;
pub mod sandbox_probe;
pub mod network_probe;

use vector::EnvironmentFeatures;

/// Run all probes and return a fully populated EnvironmentFeatures struct.
/// This is the single entry point — call once at startup.
/// If `ZTL_SIM_*` environment variables are present, overrides are applied
/// after probing (for test harnesses and the sandbox canary system).
pub fn collect_all() -> EnvironmentFeatures {
    let mut env = EnvironmentFeatures::default();
    os_probe::probe(&mut env);
    edr_probe::probe(&mut env);
    sandbox_probe::probe(&mut env);
    network_probe::probe(&mut env);
    apply_sim_overrides(&mut env);
    log::info!("[features] collection complete, fingerprint={:016x}", env.fingerprint());
    env
}

/// Apply `ZTL_SIM_*` environment variable overrides to a feature vector.
///
/// Called automatically by `collect_all()`. Can also be called directly by
/// test harnesses (Docker containers, rust-test sandbox) to inject controlled
/// threat signals without touching real system state.
///
/// Supported variables:
/// - `ZTL_SIM_EDR=crowdstrike|sentinelone|defender|carbonblack`
/// - `ZTL_SIM_EDR_VERSION=<major>`          (default: 7)
/// - `ZTL_SIM_EDR_KERNEL_DRIVER=1`
/// - `ZTL_SIM_EDR_MEMORY_SCAN=1`
/// - `ZTL_SIM_EDR_NETWORK_FILTER=1`
/// - `ZTL_SIM_SELINUX=enforcing|permissive`
/// - `ZTL_SIM_WAZUH=1`                      (sets wazuh/auditd signals)
/// - `ZTL_SIM_AUDITD=1`
/// - `ZTL_SIM_DEBUGGER=1`
/// - `ZTL_SIM_EMULATION=1`
pub fn apply_sim_overrides(env: &mut EnvironmentFeatures) {
    // ── EDR vendor override ───────────────────────────────────────────────────
    if let Ok(edr) = std::env::var("ZTL_SIM_EDR") {
        let vendor = match edr.to_lowercase().as_str() {
            "crowdstrike" | "cs"   => edr_probe::EDR_CROWDSTRIKE,
            "sentinelone" | "s1"   => edr_probe::EDR_SENTINELONE,
            "defender"             => edr_probe::EDR_DEFENDER,
            "carbonblack" | "cb"   => edr_probe::EDR_CARBONBLACK,
            "cylance"              => edr_probe::EDR_CYLANCE,
            "elastic"              => edr_probe::EDR_ELASTIC,
            "trellix"              => edr_probe::EDR_TRELLIX,
            "cybereason"           => edr_probe::EDR_CYBEREASON,
            _                      => edr_probe::EDR_OTHER,
        };
        env.edr_vendor = vendor;
        // Default high-priority indicators when EDR is explicitly set
        if env.high_priority_edr_count == 0 { env.high_priority_edr_count = 2; }
        if env.total_security_procs  == 0 { env.total_security_procs  = 5; }

        log::debug!("[sim] ZTL_SIM_EDR={} → edr_vendor={}", edr, vendor);
    }

    // ── EDR version override ──────────────────────────────────────────────────
    if let Ok(v) = std::env::var("ZTL_SIM_EDR_VERSION") {
        env.edr_version_major = v.parse::<u8>().unwrap_or(7);
    }

    // ── EDR capability flags ──────────────────────────────────────────────────
    if std::env::var("ZTL_SIM_EDR_KERNEL_DRIVER").as_deref() == Ok("1") {
        env.edr_has_kernel_driver = 1;
    }
    if std::env::var("ZTL_SIM_EDR_MEMORY_SCAN").as_deref() == Ok("1") {
        env.edr_memory_scan = 1;
    }
    if std::env::var("ZTL_SIM_EDR_NETWORK_FILTER").as_deref() == Ok("1") {
        env.edr_network_filter = 1;
    }

    // ── SELinux override ──────────────────────────────────────────────────────
    if let Ok(selinux) = std::env::var("ZTL_SIM_SELINUX") {
        env.selinux_mode = match selinux.to_lowercase().as_str() {
            "enforcing"  => 2,
            "permissive" => 1,
            _            => 0,
        };
        log::debug!("[sim] ZTL_SIM_SELINUX={} → selinux_mode={}", selinux, env.selinux_mode);
    }

    // ── Wazuh / auditd override ───────────────────────────────────────────────
    if std::env::var("ZTL_SIM_WAZUH").as_deref() == Ok("1") {
        // Wazuh agent presence → treat as "other EDR" if no EDR already set
        if env.edr_vendor == edr_probe::EDR_NONE {
            env.edr_vendor = edr_probe::EDR_OTHER;
        }
        env.sysmon_active = 1;  // auditd equivalent
        env.high_priority_edr_count = env.high_priority_edr_count.saturating_add(1);
        log::debug!("[sim] ZTL_SIM_WAZUH=1 → sysmon_active=1");
    }
    if std::env::var("ZTL_SIM_AUDITD").as_deref() == Ok("1") {
        env.sysmon_active = 1;
    }

    // ── Debugger / emulation signals ─────────────────────────────────────────
    if std::env::var("ZTL_SIM_DEBUGGER").as_deref() == Ok("1") {
        env.debugger_present = 1;
    }
    if std::env::var("ZTL_SIM_EMULATION").as_deref() == Ok("1") {
        env.emulation_detected = 1;
    }
}

