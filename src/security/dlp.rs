//! # Data Loss Prevention (DLP) Scanner
//!
//! Prevents classified documents and sensitive data from being exfiltrated
//! through ZTL channels. Scans file uploads and chat messages against a
//! pattern library covering Indian defence classification markers, project
//! codes, and generic credential/secret patterns.
//!
//! ## Integration Points
//! - `file_operations::file_server::upload_files` — scans file bytes before writing to disk
//! - `messager::host_save_conv_api` / `guest_save_chat_api` — scans chat content before saving
//!
//! ## Adding Custom Patterns
//! Extend `DlpScanner::default()` or call `scanner.add_pattern(...)` before hooking it in.

use regex::Regex;
use log::warn;

// ─── Public Types ─────────────────────────────────────────────────────────────

/// Classification level of the matched content.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Classification {
    Sensitive,
    Restricted,
    Confidential,
    Secret,
    TopSecret,
}

impl std::fmt::Display for Classification {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Classification::Sensitive    => write!(f, "SENSITIVE"),
            Classification::Restricted   => write!(f, "RESTRICTED"),
            Classification::Confidential => write!(f, "CONFIDENTIAL"),
            Classification::Secret       => write!(f, "SECRET"),
            Classification::TopSecret    => write!(f, "TOP SECRET"),
        }
    }
}

/// What the scanner does when it finds a violation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DlpAction {
    /// Block the operation and return a 403 with the violation detail.
    Block,
    /// Allow but emit a warning log entry.
    WarnOnly,
}

/// A single DLP pattern rule.
pub struct DlpPattern {
    pub name:           &'static str,
    pub classification: Classification,
    pub action:         DlpAction,
    regex:              Regex,
}

/// Result of a DLP scan — returned to the caller.
#[derive(Debug)]
pub struct DlpViolation {
    pub pattern_name:   &'static str,
    pub classification: Classification,
    pub action:         DlpAction,
}

// ─── Scanner ─────────────────────────────────────────────────────────────────

pub struct DlpScanner {
    patterns: Vec<DlpPattern>,
}

impl DlpScanner {
    /// Construct with the built-in Indian defence pattern library.
    pub fn new() -> Self {
        let mut s = Self { patterns: Vec::new() };
        s.load_defaults();
        s
    }

    /// Add a custom pattern at runtime.
    pub fn add_pattern(
        &mut self,
        name:           &'static str,
        pattern:        &str,
        classification: Classification,
        action:         DlpAction,
    ) {
        match Regex::new(pattern) {
            Ok(re) => self.patterns.push(DlpPattern { name, classification, action, regex: re }),
            Err(e) => warn!("[DLP] Failed to compile pattern '{}': {}", name, e),
        }
    }

    /// Scan raw bytes (file content or encoded chat blob).
    /// Returns `Ok(())` if clean, `Err(DlpViolation)` on the first blocking hit.
    /// Warn-only patterns are logged but do NOT return Err.
    pub fn scan_bytes(&self, data: &[u8]) -> Result<(), DlpViolation> {
        // Lossy-decode to UTF-8 — binary files with no text won't match anything
        let text = String::from_utf8_lossy(data);
        self.scan_text(&text)
    }

    /// Scan a text string (e.g. plaintext chat message before encryption).
    pub fn scan_text(&self, text: &str) -> Result<(), DlpViolation> {
        for p in &self.patterns {
            if p.regex.is_match(text) {
                let violation = DlpViolation {
                    pattern_name:   p.name,
                    classification: p.classification.clone(),
                    action:         p.action.clone(),
                };
                match p.action {
                    DlpAction::Block => {
                        warn!(
                            "[DLP] BLOCKED — pattern '{}' matched ({})",
                            p.name, p.classification
                        );
                        return Err(violation);
                    }
                    DlpAction::WarnOnly => {
                        warn!(
                            "[DLP] WARNING — pattern '{}' matched ({})",
                            p.name, p.classification
                        );
                        // continue scanning
                    }
                }
            }
        }
        Ok(())
    }

    // ── Pattern Library ──────────────────────────────────────────────────────

    fn load_defaults(&mut self) {
        // ── Indian Defence Classification Headers ──
        self.add_pattern(
            "Indian TOP SECRET header",
            r"(?i)top\s*secret",
            Classification::TopSecret,
            DlpAction::Block,
        );
        self.add_pattern(
            "Indian SECRET header",
            r"(?i)\bsecret\b",
            Classification::Secret,
            DlpAction::Block,
        );
        self.add_pattern(
            "Indian CONFIDENTIAL header",
            r"(?i)\bconfidential\b",
            Classification::Confidential,
            DlpAction::Block,
        );
        self.add_pattern(
            "Indian RESTRICTED header",
            r"(?i)\brestricted\b",
            Classification::Restricted,
            DlpAction::WarnOnly,
        );

        // ── DRDO / MoD Document Markers ──
        self.add_pattern(
            "DRDO Restricted marker",
            r"(?i)drdo\s*[-/]?\s*(restricted|confidential|secret|classified)",
            Classification::Secret,
            DlpAction::Block,
        );
        self.add_pattern(
            "Ministry of Defence classification",
            r"(?i)(ministry\s+of\s+defence|mod|defence\s+ministry)\s*[-:]?\s*(restricted|confidential|secret)",
            Classification::Secret,
            DlpAction::Block,
        );
        self.add_pattern(
            "Indian defence project code pattern",
            r"(?i)(project|prog(?:ramme)?|plan)\s*[A-Z]{2,4}[-\s]?\d{2,6}",
            Classification::Restricted,
            DlpAction::WarnOnly,
        );

        // ── NATO / US Classification Markers (should never appear in shared docs) ──
        self.add_pattern(
            "NATO TOP SECRET marker",
            r"(?i)top\s*secret\s*/+\s*(nato|noforn|si|tk|hcs)",
            Classification::TopSecret,
            DlpAction::Block,
        );
        self.add_pattern(
            "ITAR controlled marker",
            r"(?i)itar\s*(controlled|restricted|applicable)",
            Classification::Confidential,
            DlpAction::Block,
        );

        // ── Weapons / Platform Identifiers ──
        self.add_pattern(
            "Nuclear / CBRN reference",
            r"(?i)(nuclear\s+warhead|fissile\s+material|weapons?\s+grade|enriched\s+uranium|plutonium\s+pit)",
            Classification::TopSecret,
            DlpAction::Block,
        );
        self.add_pattern(
            "Missile / launch data",
            r"(?i)(launch\s+code|missile\s+telemetry|flight\s+trajectory\s+data|warhead\s+yield)",
            Classification::TopSecret,
            DlpAction::Block,
        );
        self.add_pattern(
            "Known DRDO platform codename",
            r"(?i)\b(agni|prithvi|brahmos|astra\s*missile|akash\s*sam|trishul|nag\s*atgm|pinaka|dhanush|arjun\s*mk|tejas\s*mk|rustom|tapas|ulka|kaveri\s*engine)\b",
            Classification::Secret,
            DlpAction::WarnOnly,
        );

        // ── Credential / Infrastructure Secrets ──
        self.add_pattern(
            "AWS access key",
            r"(?i)(AKIA[0-9A-Z]{16})",
            Classification::Sensitive,
            DlpAction::Block,
        );
        self.add_pattern(
            "Generic API key",
            r#"(?i)(api[_-]?key|api[_-]?secret|access[_-]?token)\s*[:=]\s*['"]?[A-Za-z0-9_-]{20,}"#,
            Classification::Sensitive,
            DlpAction::Block,
        );
        self.add_pattern(
            "Private key PEM block",
            r"-----BEGIN (RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----",
            Classification::Sensitive,
            DlpAction::Block,
        );
        self.add_pattern(
            "Password in plaintext",
            r#"(?i)password\s*[:=]\s*['"]?\S{8,}"#,
            Classification::Sensitive,
            DlpAction::WarnOnly,
        );

        // ── GPS / Location Intelligence ──
        self.add_pattern(
            "Military grid reference (MGRS)",
            r"\b\d{1,2}[A-Z]\s+[A-Z]{2}\s+\d{4,5}\s+\d{4,5}\b",
            Classification::Restricted,
            DlpAction::WarnOnly,
        );

        // ── Personnel / Identity ──
        self.add_pattern(
            "Aadhaar number",
            r"\b[2-9]{1}[0-9]{3}\s?[0-9]{4}\s?[0-9]{4}\b",
            Classification::Sensitive,
            DlpAction::WarnOnly,
        );
    }
}

impl Default for DlpScanner {
    fn default() -> Self { Self::new() }
}

// ─── Global singleton ─────────────────────────────────────────────────────────

use once_cell::sync::Lazy;

/// Process-wide DLP scanner — initialised once, used everywhere.
pub static SCANNER: Lazy<DlpScanner> = Lazy::new(DlpScanner::new);

/// Convenience: scan bytes using the global scanner.
/// Returns `Ok(())` if clean, `Err(violation_description)` if blocked.
pub fn scan(data: &[u8]) -> Result<(), String> {
    SCANNER.scan_bytes(data).map_err(|v| {
        format!(
            "DLP violation — pattern: '{}', classification: {}",
            v.pattern_name, v.classification
        )
    })
}

/// Convenience: scan a text string using the global scanner.
pub fn scan_text(text: &str) -> Result<(), String> {
    SCANNER.scan_text(text).map_err(|v| {
        format!(
            "DLP violation — pattern: '{}', classification: {}",
            v.pattern_name, v.classification
        )
    })
}

// ─── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_data_passes() {
        assert!(scan(b"hello world this is normal text").is_ok());
    }

    #[test]
    fn top_secret_header_blocked() {
        assert!(scan(b"TOP SECRET // NOFORN").is_err());
    }

    #[test]
    fn aws_key_blocked() {
        assert!(scan(b"AKIAIOSFODNN7EXAMPLE").is_err());
    }

    #[test]
    fn private_key_blocked() {
        assert!(scan(b"-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAK").is_err());
    }

    #[test]
    fn drdo_codename_warns_but_does_not_block() {
        // WarnOnly — should return Ok
        let scanner = DlpScanner::new();
        let result = scanner.scan_text("discussing the Tejas Mk2 engine specs");
        assert!(result.is_ok(), "warn-only should not block");
    }

    #[test]
    fn case_insensitive_secret() {
        assert!(scan(b"document classification: Secret").is_err());
    }

    #[test]
    fn pem_private_key_blocked() {
        let data = b"-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjE=\n-----END OPENSSH PRIVATE KEY-----";
        assert!(scan(data).is_err());
    }
}
