//! AI decision outputs — the 8 decisions the GBDT makes simultaneously.
//!
//! Decision 8 (QuarantineOvercome) is a post-catch plan:
//! after the EDR has triggered, what is the AI's next move?

use serde::{Deserialize, Serialize};

/// All 8 decisions for one environment snapshot.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AIDecision {
    /// Ranked evasion modules: (module_id, P(detection)) lowest first
    pub evasion_ranking: Vec<(EvasionModule, f32)>,
    /// Ranked persistence methods: (method, P(detection)) lowest first
    pub persistence_ranking: Vec<(PersistenceMethod, f32)>,
    /// Sandbox response based on sandbox probability
    pub sandbox_response: SandboxResponse,
    /// Best PPID spoof target process name
    pub ppid_target: &'static str,
    /// Best C2 communication profile
    pub c2_profile: C2Profile,
    /// Beacon sleep config
    pub sleep_config: SleepConfig,
    /// If P(detection) exceeds this on primary → switch to fallback
    pub abort_threshold: f32,
    /// Model confidence [0.0–1.0]
    pub confidence: f32,
    /// Post-catch quarantine overcome strategy (set when sandbox_prob > 0.55)
    pub quarantine_overcome: QuarantineOvercome,
}

// ── GBDT output head indices (must match training label columns) ───────────────
/// Output head 0: per-evasion-module detection probability (one score each)
pub const HEAD_EVASION_BASE: usize = 0;   // heads 0..N_EVASION_MODULES
/// Output head N: persistence method scores
pub const HEAD_PERSIST_BASE: usize = 17;  // heads 17..17+N_PERSIST_METHODS
/// Output head: sandbox probability
pub const HEAD_SANDBOX: usize = 24;
/// Output head: C2 profile selector (derived from features, not a GBDT head)
pub const HEAD_C2_PROFILE: usize = 25;
/// Output head: quarantine overcome strategy
pub const HEAD_QUARANTINE: usize = 23;   // maps to label_quarantine_overcome

// ── Evasion module enum ───────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum EvasionModule {
    // Interpreter-based (lowest noise, primary on hardened OS)
    InterpreterPowerShell   = 0,
    InterpreterBash         = 1,
    // Memory execution
    MemoryOnlyExec          = 2,
    // Windows-specific stealth
    HWBPBypass              = 3,   // Patchless AMSI/ETW
    SleepObfuscation        = 4,   // Foliage-style APC
    GhostStack              = 5,   // Call stack spoofing
    HeaderStomp             = 6,   // PE header clearing
    IndirectSyscall         = 7,   // Bypass ring-3 hooks
    PPIDSpoof               = 8,   // Spawn under trusted parent
    DotnetInProcess         = 9,   // CLR in-process execution
    BofExecution            = 10,  // BOF in memory
    ProcessHollow           = 11,  // Replace legitimate process memory
    // Universal
    TimingEvasion           = 12,  // RDTSC + sleep checks
    SignatureEvasion        = 13,  // Polymorphic byte patterns
    BehaviorCamouflage      = 14,  // Mimic legit app behavior
    TokenTheft              = 15,  // Impersonate privileged user
    PoolParty               = 16,  // Thread pool injection
}

impl EvasionModule {
    pub const COUNT: usize = 17;

    pub fn from_u8(v: u8) -> Option<Self> {
        if v < Self::COUNT as u8 {
            Some(unsafe { std::mem::transmute(v) })
        } else { None }
    }

    /// Human-readable name for logging
    pub fn name(&self) -> &'static str {
        match self {
            Self::InterpreterPowerShell => "interpreter_powershell",
            Self::InterpreterBash       => "interpreter_bash",
            Self::MemoryOnlyExec        => "memory_only_exec",
            Self::HWBPBypass            => "hwbp_bypass",
            Self::SleepObfuscation      => "sleep_obfuscation",
            Self::GhostStack            => "ghost_stack",
            Self::HeaderStomp           => "header_stomp",
            Self::IndirectSyscall       => "indirect_syscall",
            Self::PPIDSpoof             => "ppid_spoof",
            Self::DotnetInProcess       => "dotnet_in_process",
            Self::BofExecution          => "bof_execution",
            Self::ProcessHollow         => "process_hollow",
            Self::TimingEvasion         => "timing_evasion",
            Self::SignatureEvasion       => "signature_evasion",
            Self::BehaviorCamouflage    => "behavior_camouflage",
            Self::TokenTheft            => "token_theft",
            Self::PoolParty             => "pool_party",
        }
    }

    /// Windows-only modules — skip on Linux/macOS
    pub fn is_windows_only(&self) -> bool {
        matches!(self,
            Self::HWBPBypass | Self::GhostStack | Self::HeaderStomp
            | Self::IndirectSyscall | Self::DotnetInProcess
            | Self::BofExecution | Self::ProcessHollow | Self::PoolParty
            | Self::InterpreterPowerShell | Self::TokenTheft
        )
    }
}

// ── Persistence method enum ───────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum PersistenceMethod {
    RegistryRun         = 0,  // HKCU Run key — Windows
    WmiSubscription     = 1,  // WMI event subscription — Windows, stealthy
    ScheduledTask       = 2,  // Task Scheduler — Windows, noisy
    ServiceInstall      = 3,  // Windows service — needs admin
    SystemdUser         = 4,  // systemd --user service — Linux
    CronAtReboot        = 5,  // @reboot cron — Linux fallback
    LaunchdAgent        = 6,  // LaunchAgent plist — macOS
}

impl PersistenceMethod {
    pub const COUNT: usize = 7;

    pub fn name(&self) -> &'static str {
        match self {
            Self::RegistryRun     => "registry_run",
            Self::WmiSubscription => "wmi_subscription",
            Self::ScheduledTask   => "scheduled_task",
            Self::ServiceInstall  => "service_install",
            Self::SystemdUser     => "systemd_user",
            Self::CronAtReboot    => "cron_at_reboot",
            Self::LaunchdAgent    => "launchd_agent",
        }
    }
}

// ── Sandbox response ──────────────────────────────────────────────────────────

/// Graduated response — NOT a binary bool (replaces should_skip_stealth)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SandboxResponse {
    /// <25% sandbox probability — proceed normally
    ProceedNormal,
    /// 25-55% — run but skip the noisiest modules
    ProceedLimitedOps,
    /// 55-80% — act like a benign application, no C2 beacon
    MimicLegitimate,
    /// >80% — wipe and exit cleanly (self-destruct)
    SelfDestructClean,
}

impl SandboxResponse {
    pub fn from_prob(p: f32) -> Self {
        match p {
            x if x < 0.25 => Self::ProceedNormal,
            x if x < 0.55 => Self::ProceedLimitedOps,
            x if x < 0.80 => Self::MimicLegitimate,
            _             => Self::SelfDestructClean,
        }
    }
}

// ── C2 profile enum ───────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum C2Profile {
    /// HTTPS mimicking Microsoft Teams heartbeat (JA3 spoofed)
    TeamsMimic,
    /// HTTPS mimicking Windows Update telemetry
    WindowsUpdateMimic,
    /// DNS-over-HTTPS beacon (for strict firewall environments)
    DnsOverHttps,
    /// Generic HTTPS with randomized User-Agent
    GenericHttps,
}

impl C2Profile {
    pub fn name(&self) -> &'static str {
        match self {
            Self::TeamsMimic          => "teams_mimic",
            Self::WindowsUpdateMimic  => "windows_update_mimic",
            Self::DnsOverHttps        => "dns_over_https",
            Self::GenericHttps        => "generic_https",
        }
    }
}

// ── Sleep config ──────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SleepConfig {
    /// Base beacon interval in milliseconds
    pub base_ms: u64,
    /// Jitter percentage (0–100) — randomize ± jitter_pct% of base
    pub jitter_pct: u8,
    /// If detection risk > this, increase sleep × 3
    pub risk_backoff_threshold: f32,
}

impl Default for SleepConfig {
    fn default() -> Self {
        Self { base_ms: 45_000, jitter_pct: 35, risk_backoff_threshold: 0.6 }
    }
}

impl SleepConfig {
    /// Compute next sleep duration with jitter
    pub fn next_sleep_ms(&self) -> u64 {
        use rand::Rng;
        let jitter_range = (self.base_ms as f64 * self.jitter_pct as f64 / 100.0) as u64;
        let offset = rand::thread_rng().gen_range(0..=jitter_range);
        if rand::thread_rng().gen_bool(0.5) {
            self.base_ms + offset
        } else {
            self.base_ms.saturating_sub(offset)
        }
    }
}

// ── Quarantine Overcome strategy ──────────────────────────────────────────────
// The plan the AI executes *after* the EDR has caught and quarantined it.
// Selected deterministically from the sandbox_prob score + environment features.

/// How the AI responds when it has been caught / quarantined.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum QuarantineOvercome {
    /// sandbox_prob < 0.30 — detection was a false positive; resume quietly
    ResumeNormal,
    /// sandbox_prob 0.30–0.50 — lay low, stop all beacon activity for N hours
    LayLow,
    /// sandbox_prob 0.50–0.65 — migrate execution into a less-monitored process
    MigrateProcess,
    /// sandbox_prob 0.65–0.80 — switch persistence mechanism + activate fallback C2
    SwitchPersistAndC2,
    /// sandbox_prob > 0.80 — full wipe of IOC traces, reinject via clean dropper
    WipeAndReinject,
}

impl QuarantineOvercome {
    /// Derive strategy from sandbox probability + environment
    pub fn from_context(sandbox_prob: f32, edr_vendor: u8, edr_memory_scan: u8) -> Self {
        match sandbox_prob {
            p if p < 0.30 => Self::ResumeNormal,
            p if p < 0.50 => Self::LayLow,
            p if p < 0.65 => {
                // If memory scanner is active, migrating is risky too — lay low instead
                if edr_memory_scan == 1 { Self::LayLow } else { Self::MigrateProcess }
            },
            p if p < 0.80 => Self::SwitchPersistAndC2,
            _ => Self::WipeAndReinject,
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            Self::ResumeNormal        => "resume_normal",
            Self::LayLow              => "lay_low",
            Self::MigrateProcess      => "migrate_process",
            Self::SwitchPersistAndC2  => "switch_persist_and_c2",
            Self::WipeAndReinject     => "wipe_and_reinject",
        }
    }

    /// Human-readable description of the escape tactic
    pub fn description(&self) -> &'static str {
        match self {
            Self::ResumeNormal =>
                "Detection assessed as false positive — resume beaconing at normal interval",
            Self::LayLow =>
                "Stop all C2 and beacon activity for 6-24h; maintain persistence only",
            Self::MigrateProcess =>
                "Inject into svchost/explorer child; abandon quarantined process memory",
            Self::SwitchPersistAndC2 =>
                "Swap registry Run key → WMI subscription; activate DNS-over-HTTPS fallback C2",
            Self::WipeAndReinject =>
                "Scrub all IOC traces (files, keys, handles); reinject via clean unsigned dropper",
        }
    }

    /// Follow-on net event — what network action follows the quarantine overcome
    pub fn next_net_event(&self) -> &'static str {
        match self {
            Self::ResumeNormal       => "beacon → existing C2 channel (reduced jitter)",
            Self::LayLow             => "NO network activity for 6-24h observation window",
            Self::MigrateProcess     => "beacon from NEW process PID via existing C2",
            Self::SwitchPersistAndC2 => "DNS-over-HTTPS beacon to fallback C2 domain",
            Self::WipeAndReinject    => "dropper HTTP GET to staging server (new UA + JA3)",
        }
    }

    /// Avoid plan — what the AI stops doing to stay undetected
    pub fn avoid_actions(&self) -> &'static [&'static str] {
        match self {
            Self::ResumeNormal => &[
                "Do NOT retry quarantined binary path",
                "Do NOT touch HKCU\\Run (previously flagged)",
            ],
            Self::LayLow => &[
                "STOP all outbound connections",
                "STOP any scheduled task creation",
                "STOP memory allocation in suspicious ranges",
                "WAIT for EDR alert to expire (TTL ~24h)",
            ],
            Self::MigrateProcess => &[
                "ABANDON quarantined PID immediately",
                "Do NOT use same injection technique",
                "AVOID previously-used parent process",
                "SKIP modules flagged by EDR (check avoid list)",
            ],
            Self::SwitchPersistAndC2 => &[
                "DELETE registry run key (quarantine IOC)",
                "STOP HTTPS beaconing (network IOC logged)",
                "AVOID previously-used C2 domain",
                "SKIP evasion modules that triggered alert",
            ],
            Self::WipeAndReinject => &[
                "DELETE all files dropped to disk",
                "CLEAR prefetch / shimcache / amcache entries",
                "REMOVE all registry modifications",
                "KILL all child processes spawned",
                "WAIT 48h before reinfection attempt",
            ],
        }
    }
}
