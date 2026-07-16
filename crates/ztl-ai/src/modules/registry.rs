//! Module registry — maps EvasionModule enum values to capability flags.
//! Actual execution code lives in ZTL-Max; this file tracks what's available.

use crate::ai::decisions::{EvasionModule, PersistenceMethod};
use crate::features::vector::EnvironmentFeatures;

/// Availability and metadata for each module
pub struct ModuleInfo {
    pub module: EvasionModule,
    /// Can this module run on the given OS?
    pub platform_compatible: bool,
    /// Requires admin/root privileges?
    pub requires_admin: bool,
    /// Known to be noisy (leave visible artifacts)?
    pub is_noisy: bool,
}

/// Registry of all available modules, filtered for current platform.
pub struct ModuleRegistry {
    available: Vec<EvasionModule>,
}

impl ModuleRegistry {
    /// Build registry for the current environment.
    pub fn for_environment(env: &EnvironmentFeatures) -> Self {
        let is_windows = env.os_type == 0 || env.os_type == 3;
        let is_linux   = env.os_type == 1 || env.os_type == 4;
        let is_macos   = env.os_type == 2 || env.os_type == 5;
        let has_admin  = env.admin_privileges == 1;

        let mut available = Vec::new();

        for i in 0..EvasionModule::COUNT {
            if let Some(m) = EvasionModule::from_u8(i as u8) {
                let ok = match m {
                    // Cross-platform
                    EvasionModule::InterpreterBash      => is_linux || is_macos,
                    EvasionModule::InterpreterPowerShell => is_windows || env.powershell_version > 0,
                    EvasionModule::MemoryOnlyExec       => true,
                    EvasionModule::TimingEvasion        => true,
                    EvasionModule::SignatureEvasion      => true,
                    EvasionModule::BehaviorCamouflage   => true,
                    // Windows-specific
                    EvasionModule::HWBPBypass           => is_windows,
                    EvasionModule::SleepObfuscation     => is_windows,
                    EvasionModule::GhostStack           => is_windows,
                    EvasionModule::HeaderStomp          => is_windows,
                    EvasionModule::IndirectSyscall      => is_windows,
                    EvasionModule::PPIDSpoof            => is_windows,
                    EvasionModule::DotnetInProcess      => is_windows,
                    EvasionModule::BofExecution         => is_windows,
                    EvasionModule::ProcessHollow        => is_windows,
                    EvasionModule::PoolParty            => is_windows,
                    EvasionModule::TokenTheft           => is_windows && has_admin,
                };
                if ok { available.push(m); }
            }
        }

        log::debug!("[registry] {} evasion modules available for os_type={}",
            available.len(), env.os_type);
        Self { available }
    }

    /// Filter a ranked list to only include available modules.
    pub fn filter_ranking(&self, ranking: &[(EvasionModule, f32)]) -> Vec<(EvasionModule, f32)> {
        ranking.iter()
            .filter(|(m, _)| self.available.contains(m))
            .cloned()
            .collect()
    }

    /// Filter persistence methods for current platform.
    pub fn available_persistence(env: &EnvironmentFeatures) -> Vec<PersistenceMethod> {
        let is_windows = env.os_type == 0 || env.os_type == 3;
        let is_linux   = env.os_type == 1 || env.os_type == 4;
        let is_macos   = env.os_type == 2 || env.os_type == 5;
        let has_admin  = env.admin_privileges == 1;

        let all = [
            (PersistenceMethod::RegistryRun,     is_windows),
            (PersistenceMethod::WmiSubscription,  is_windows),
            (PersistenceMethod::ScheduledTask,    is_windows),
            (PersistenceMethod::ServiceInstall,   is_windows && has_admin),
            (PersistenceMethod::SystemdUser,      is_linux),
            (PersistenceMethod::CronAtReboot,     is_linux),
            (PersistenceMethod::LaunchdAgent,     is_macos),
        ];

        all.iter()
            .filter(|(_, ok)| *ok)
            .map(|(m, _)| *m)
            .collect()
    }
}
