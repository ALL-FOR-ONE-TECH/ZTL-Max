//! EDR/AV Checker Module for ZTL
//!
//! This module detects security products (EDR, AV, SIEM) running on the system.
//! It checks running processes, services, and installed programs to identify
//! security tools that might detect ZTL's activities.
//!
//! ## Features:
//! - Detects 125+ security products
//! - Checks running processes
//! - Checks Windows services
//! - Scans Program Files directories
//! - Provides threat level assessment
//!
//! ## Usage:
//! ```rust
//! use crate::stealth::edr_checker;
//! 
//! let detected = edr_checker::scan_for_security_products();
//! if detected.threat_level >= ThreatLevel::High {
//!     // Use more aggressive evasion
//! }
//! ```
//!
//! ## Reference:
//! Based on: https://github.com/Whitecat18/Rust-for-Malware-Development/tree/main/EDRChecker

#![cfg(target_os = "windows")]

use std::process::Command;
use std::fs;
use log::{info, warn, debug};

/// Known EDR/AV/Security product signatures
/// 
/// This list contains process names, service names, and directory names
/// associated with various security products.
const EDR_AV_SIGNATURES: [&str; 125] = [
    "activeconsole", 
    "ADA-PreCheck", 
    "ahnlab", 
    "amsi.dll", 
    "anti malware", 
    "anti-malware", 
    "antimalware",
    "anti virus",
    "anti-virus",
    "antivirus",
    "appsense",
    "attivo networks",
    "attivonetworks",
    "authtap",
    "avast",
    "avecto",
    "bitdefender",
    "blackberry",
    "canary",
    "carbonblack",
    "carbon black",
    "cb.exe",
    "check point",
    "ciscoamp",
    "cisco amp",
    "countercept",
    "countertack",
    "cramtray",
    "crssvc",
    "crowdstrike",
    "csagent",
    "csfalcon",
    "csshell",
    "cybereason",
    "cyclorama",
    "cylance",
    "cynet",
    "cyoptics",
    "cyupdate",
    "cyvera",
    "cyserver",
    "cytray",
    "darktrace",
    "deep instinct",
    "defendpoint",
    "defender",
    "eectrl",
    "elastic",
    "endgame",
    "f-secure",
    "forcepoint",
    "fortinet",
    "fireeye",
    "groundling",
    "GRRservic",
    "harfanglab",
    "inspector",
    "ivanti",
    "juniper networks",
    "kaspersky",
    "lacuna",
    "logrhythm",
    "malware",
    "malwarebytes",
    "mandiant",
    "mcafee",
    "morphisec",
    "msascuil",
    "msmpeng",
    "nissrv",
    "omni",
    "omniagent",
    "osquery",
    "Palo Alto Networks",
    "pgeposervice",
    "pgsystemtray",
    "privilegeguard",
    "procwall",
    "protectorservic",
    "qianxin",
    "qradar",
    "qualys",
    "rapid7",
    "redcloak",
    "red canary",
    "SanerNow",
    "sangfor",
    "secureworks",
    "securityhealthservice",
    "semlaunchsv",
    "sentinel",
    "sentinelone",
    "sepliveupdat",
    "sisidsservice",
    "sisipsservice",
    "sisipsutil",
    "smc.exe",
    "smcgui",
    "snac64",
    "somma",
    "sophos",
    "splunk",
    "srtsp",
    "symantec",
    "symcorpu",
    "symefasi",
    "sysinternal",
    "sysmon",
    "tanium",
    "tda.exe",
    "tdawork",
    "tehtris",
    "threat",
    "trellix",
    "tpython",
    "trend micro",
    "uptycs",
    "vectra",
    "watchguard",
    "wincollect",
    "windowssensor",
    "wireshark",
    "withsecure",
    "xagt.exe",
    "xagtnotif.exe",
];

/// High-priority EDR products that require special handling
const HIGH_PRIORITY_EDR: [&str; 15] = [
    "crowdstrike",
    "csfalcon",
    "csagent",
    "sentinelone",
    "sentinel",
    "carbonblack",
    "cb.exe",
    "cybereason",
    "cylance",
    "tanium",
    "elastic",
    "fireeye",
    "mandiant",
    "defender",
    "msmpeng",
];

/// Threat level based on detected security products
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ThreatLevel {
    /// No security products detected
    None = 0,
    /// Basic AV only (Windows Defender)
    Low = 1,
    /// Consumer AV products
    Medium = 2,
    /// Enterprise EDR detected
    High = 3,
    /// Multiple enterprise EDRs or advanced detection
    Critical = 4,
}

/// Information about a detected security product
#[derive(Debug, Clone)]
pub struct DetectedProduct {
    /// Name of the product/process
    pub name: String,
    /// Where it was detected (process, service, directory)
    pub detection_type: DetectionType,
    /// Is this a high-priority EDR?
    pub is_high_priority: bool,
}

/// How the product was detected
#[derive(Debug, Clone, Copy)]
pub enum DetectionType {
    Process,
    Service,
    Directory,
    Driver,
}

/// Results from security product scan
#[derive(Debug, Clone)]
pub struct ScanResults {
    /// List of detected security products
    pub detected: Vec<DetectedProduct>,
    /// Overall threat level
    pub threat_level: ThreatLevel,
    /// Number of high-priority EDRs detected
    pub high_priority_count: usize,
    /// Recommended evasion level (0-10)
    pub recommended_evasion_level: u8,
}

impl ScanResults {
    /// Check if a specific product is detected
    pub fn has_product(&self, name: &str) -> bool {
        let name_lower = name.to_lowercase();
        self.detected.iter().any(|p| p.name.to_lowercase().contains(&name_lower))
    }

    /// Check if CrowdStrike is detected
    pub fn has_crowdstrike(&self) -> bool {
        self.has_product("crowdstrike") || self.has_product("csfalcon") || self.has_product("csagent")
    }

    /// Check if SentinelOne is detected
    pub fn has_sentinelone(&self) -> bool {
        self.has_product("sentinelone") || self.has_product("sentinel")
    }

    /// Check if Windows Defender is detected
    pub fn has_defender(&self) -> bool {
        self.has_product("defender") || self.has_product("msmpeng")
    }

    /// Check if any enterprise EDR is detected
    pub fn has_enterprise_edr(&self) -> bool {
        self.high_priority_count > 0
    }
}

/// Check if a string matches any signature (case-insensitive)
fn matches_signature(text: &str) -> Option<&'static str> {
    let text_lower = text.to_lowercase();
    for sig in EDR_AV_SIGNATURES.iter() {
        if text_lower.contains(&sig.to_lowercase()) {
            return Some(sig);
        }
    }
    None
}

/// Check if detected product is high priority
fn is_high_priority(name: &str) -> bool {
    let name_lower = name.to_lowercase();
    HIGH_PRIORITY_EDR.iter().any(|&hp| name_lower.contains(&hp.to_lowercase()))
}

/// Get running processes using WMIC
fn get_running_processes() -> Vec<String> {
    let output = Command::new("wmic")
        .args(&["process", "get", "name"])
        .output();
    
    match output {
        Ok(out) => {
            String::from_utf8_lossy(&out.stdout)
                .lines()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty() && s != "Name")
                .collect()
        }
        Err(_) => Vec::new()
    }
}

/// Get running services using WMIC
fn get_running_services() -> Vec<String> {
    let output = Command::new("wmic")
        .args(&["service", "get", "name"])
        .output();
    
    match output {
        Ok(out) => {
            String::from_utf8_lossy(&out.stdout)
                .lines()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty() && s != "Name")
                .collect()
        }
        Err(_) => Vec::new()
    }
}

/// Scan directories for security products
fn scan_directories() -> Vec<(String, String)> {
    let mut found = Vec::new();
    let dirs = [
        "C:\\Program Files",
        "C:\\Program Files (x86)",
        "C:\\ProgramData",
    ];

    for dir in dirs.iter() {
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                if let Some(name) = entry.file_name().to_str() {
                    if let Some(_sig) = matches_signature(name) {
                        found.push((name.to_string(), dir.to_string()));
                    }
                }
            }
        }
    }

    found
}

/// Main scan function - detects all security products
/// 
/// # Returns
/// `ScanResults` containing all detected products and threat assessment
pub fn scan_for_security_products() -> ScanResults {
    info!("[EDR] Scanning for security products...");
    
    let mut detected: Vec<DetectedProduct> = Vec::new();
    let mut high_priority_count = 0;

    // Scan running processes
    debug!("[EDR] Checking running processes...");
    for proc in get_running_processes() {
        if let Some(sig) = matches_signature(&proc) {
            let is_hp = is_high_priority(sig);
            if is_hp {
                high_priority_count += 1;
            }
            detected.push(DetectedProduct {
                name: proc.clone(),
                detection_type: DetectionType::Process,
                is_high_priority: is_hp,
            });
            warn!("[EDR] Detected process: {} (signature: {})", proc, sig);
        }
    }

    // Scan running services
    debug!("[EDR] Checking Windows services...");
    for svc in get_running_services() {
        if let Some(sig) = matches_signature(&svc) {
            // Avoid duplicates
            if !detected.iter().any(|d| d.name.to_lowercase() == svc.to_lowercase()) {
                let is_hp = is_high_priority(sig);
                if is_hp {
                    high_priority_count += 1;
                }
                detected.push(DetectedProduct {
                    name: svc.clone(),
                    detection_type: DetectionType::Service,
                    is_high_priority: is_hp,
                });
                warn!("[EDR] Detected service: {} (signature: {})", svc, sig);
            }
        }
    }

    // Scan directories
    debug!("[EDR] Scanning Program Files directories...");
    for (name, dir) in scan_directories() {
        if !detected.iter().any(|d| d.name.to_lowercase() == name.to_lowercase()) {
            let is_hp = is_high_priority(&name);
            if is_hp {
                high_priority_count += 1;
            }
            detected.push(DetectedProduct {
                name: name.clone(),
                detection_type: DetectionType::Directory,
                is_high_priority: is_hp,
            });
            warn!("[EDR] Detected directory: {} in {}", name, dir);
        }
    }

    // Calculate threat level
    let threat_level = if high_priority_count >= 2 {
        ThreatLevel::Critical
    } else if high_priority_count == 1 {
        ThreatLevel::High
    } else if detected.len() > 3 {
        ThreatLevel::Medium
    } else if detected.len() > 0 {
        ThreatLevel::Low
    } else {
        ThreatLevel::None
    };

    // Calculate recommended evasion level (0-10)
    let recommended_evasion_level = match threat_level {
        ThreatLevel::None => 0,
        ThreatLevel::Low => 3,
        ThreatLevel::Medium => 5,
        ThreatLevel::High => 8,
        ThreatLevel::Critical => 10,
    };

    let results = ScanResults {
        detected,
        threat_level,
        high_priority_count,
        recommended_evasion_level,
    };

    info!("[EDR] Scan complete: {} products detected, threat level: {:?}", 
        results.detected.len(), threat_level);

    results
}

/// Quick check - just returns threat level without full details
pub fn quick_threat_check() -> ThreatLevel {
    scan_for_security_products().threat_level
}

/// Initialize EDR checker and log results
pub fn init() -> ScanResults {
    let results = scan_for_security_products();
    
    match results.threat_level {
        ThreatLevel::None => {
            info!("🟢 [EDR] No security products detected - low risk environment");
        }
        ThreatLevel::Low => {
            info!("🟡 [EDR] Basic AV detected - standard evasion recommended");
        }
        ThreatLevel::Medium => {
            warn!("🟠 [EDR] Multiple AV products detected - enhanced evasion recommended");
        }
        ThreatLevel::High => {
            warn!("🔴 [EDR] Enterprise EDR detected - maximum evasion required");
        }
        ThreatLevel::Critical => {
            warn!("⛔ [EDR] CRITICAL: Multiple enterprise EDRs detected - extreme caution required");
        }
    }

    if results.has_crowdstrike() {
        warn!("[EDR] ⚠️ CrowdStrike Falcon detected - using indirect syscalls recommended");
    }
    if results.has_sentinelone() {
        warn!("[EDR] ⚠️ SentinelOne detected - sleep obfuscation recommended");
    }
    
    results
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_matches_signature() {
        assert!(matches_signature("CrowdStrike.exe").is_some());
        assert!(matches_signature("csfalcon").is_some());
        assert!(matches_signature("notepad.exe").is_none());
    }

    #[test]
    fn test_is_high_priority() {
        assert!(is_high_priority("crowdstrike"));
        assert!(is_high_priority("sentinelone"));
        assert!(!is_high_priority("avast"));
    }

    #[test]
    fn test_threat_level_ordering() {
        assert!(ThreatLevel::Critical > ThreatLevel::High);
        assert!(ThreatLevel::High > ThreatLevel::Medium);
        assert!(ThreatLevel::Medium > ThreatLevel::Low);
        assert!(ThreatLevel::Low > ThreatLevel::None);
    }
}
