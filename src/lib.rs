//! SigmaOS security-scanner — vulnerability and integrity scanning.

#![forbid(unsafe_code)]

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use thiserror::Error;

/// Errors that can occur in scanning operations.
#[derive(Debug, Error)]
pub enum ScannerError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("Scan not found: {0}")]
    ScanNotFound(String),
    #[error("Invalid target: {0}")]
    InvalidTarget(String),
}

/// Vulnerability severity levels.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, PartialOrd)]
pub enum Severity {
    /// Informational only.
    Info,
    /// Low risk.
    Low,
    /// Medium risk.
    Medium,
    /// High risk.
    High,
    /// Critical risk.
    Critical,
}

/// Type of security finding.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum FindingType {
    /// Known CVE vulnerability.
    Cve { id: String },
    /// Malware signature match.
    Malware { signature: String },
    /// File integrity mismatch.
    Integrity {
        path: String,
        expected: String,
        actual: String,
    },
    /// Misconfiguration detected.
    Misconfiguration { detail: String },
    /// Suspicious file permission.
    Permissions { path: String, mode: String },
}

/// A single security finding.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    /// Unique finding ID.
    pub id: String,
    /// Type of finding.
    pub finding_type: FindingType,
    /// Severity.
    pub severity: Severity,
    /// Affected component/path.
    pub target: String,
    /// Human-readable description.
    pub description: String,
    /// Recommended remediation.
    pub remediation: Option<String>,
    /// When the finding was detected.
    pub detected_at: DateTime<Utc>,
    /// Whether the finding has been addressed.
    pub resolved: bool,
}

/// A scan target (package, file, directory, or system component).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanTarget {
    /// Target name/path.
    pub name: String,
    /// Target type.
    pub target_type: String,
    /// Whether the target is enabled for scanning.
    pub enabled: bool,
    /// Scan schedule (interval in hours, 0 = manual only).
    pub interval_hours: u32,
    /// Last scan time.
    pub last_scan: Option<DateTime<Utc>>,
    /// Version string (for packages).
    pub version: Option<String>,
}

/// Result of a completed scan.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    /// Unique scan ID.
    pub id: String,
    /// Target scanned.
    pub target: String,
    /// When the scan ran.
    pub scanned_at: DateTime<Utc>,
    /// Number of findings.
    pub findings_count: usize,
    /// Findings by severity.
    pub by_severity: HashMap<String, usize>,
    /// Whether the scan completed successfully.
    pub success: bool,
    /// Scan duration in milliseconds.
    pub duration_ms: u64,
}

/// Security scanner configuration and state.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScannerConfig {
    /// Configured targets.
    pub targets: HashMap<String, ScanTarget>,
    /// All findings (keyed by ID).
    pub findings: HashMap<String, Finding>,
    /// Completed scan reports.
    pub reports: Vec<ScanReport>,
    /// Known CVE signatures (id -> affected versions pattern).
    pub cve_db: HashMap<String, String>,
    /// Malware signatures.
    pub malware_sigs: Vec<String>,
    /// Whether the scanner is enabled.
    pub enabled: bool,
    /// Maximum reports to retain.
    pub max_reports: usize,
}

impl ScannerConfig {
    /// Creates a new configuration.
    pub fn new() -> Self {
        Self {
            targets: HashMap::new(),
            findings: HashMap::new(),
            reports: Vec::new(),
            cve_db: HashMap::new(),
            malware_sigs: Vec::new(),
            enabled: true,
            max_reports: 100,
        }
    }

    /// Adds a scan target.
    pub fn add_target(&mut self, target: ScanTarget) -> Result<(), ScannerError> {
        if target.name.is_empty() {
            return Err(ScannerError::InvalidTarget("name required".into()));
        }
        self.targets.insert(target.name.clone(), target);
        Ok(())
    }

    /// Removes a target.
    pub fn remove_target(&mut self, name: &str) -> bool {
        self.targets.remove(name).is_some()
    }

    /// Gets a target.
    pub fn get_target(&self, name: &str) -> Option<&ScanTarget> {
        self.targets.get(name)
    }

    /// Lists targets.
    pub fn list_targets(&self) -> Vec<&ScanTarget> {
        self.targets.values().collect()
    }

    /// Adds a finding.
    pub fn add_finding(&mut self, finding: Finding) {
        self.findings.insert(finding.id.clone(), finding);
    }

    /// Lists unresolved findings, optionally filtered by minimum severity.
    pub fn unresolved_findings(&self, min_severity: Option<&Severity>) -> Vec<&Finding> {
        self.findings
            .values()
            .filter(|f| !f.resolved)
            .filter(|f| min_severity.is_none_or(|min| f.severity >= *min))
            .collect()
    }

    /// Marks a finding as resolved.
    pub fn resolve_finding(&mut self, id: &str) -> bool {
        if let Some(f) = self.findings.get_mut(id) {
            f.resolved = true;
            true
        } else {
            false
        }
    }

    /// Counts findings by severity.
    pub fn severity_counts(&self) -> HashMap<String, usize> {
        let mut counts = HashMap::new();
        for f in self.findings.values().filter(|f| !f.resolved) {
            *counts.entry(format!("{:?}", f.severity)).or_insert(0) += 1;
        }
        counts
    }

    /// Adds a CVE signature.
    pub fn add_cve(&mut self, id: String, affected: String) {
        self.cve_db.insert(id, affected);
    }

    /// Adds a malware signature.
    pub fn add_malware_signature(&mut self, sig: String) {
        if !self.malware_sigs.contains(&sig) {
            self.malware_sigs.push(sig);
        }
    }

    /// Records a scan report, pruning old ones.
    pub fn add_report(&mut self, report: ScanReport) {
        self.reports.push(report);
        if self.reports.len() > self.max_reports {
            let drop = self.reports.len() - self.max_reports;
            self.reports.drain(0..drop);
        }
    }
}

impl Default for ScannerConfig {
    fn default() -> Self {
        Self::new()
    }
}

/// Security scanner with JSON persistence.
pub struct ScannerManager {
    pub config: ScannerConfig,
    pub state_path: PathBuf,
}

impl ScannerManager {
    /// Creates a new manager, loading state if present.
    pub fn new(state_path: PathBuf) -> Result<Self, ScannerError> {
        let config = if state_path.exists() {
            let content = fs::read_to_string(&state_path)?;
            serde_json::from_str(&content)?
        } else {
            ScannerConfig::new()
        };
        Ok(Self { config, state_path })
    }

    /// Persists state to disk.
    pub fn save(&self) -> Result<(), ScannerError> {
        if let Some(parent) = self.state_path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(
            &self.state_path,
            serde_json::to_string_pretty(&self.config)?,
        )?;
        Ok(())
    }

    /// Adds a scan target.
    pub fn add_target(&mut self, name: &str, target_type: &str) -> Result<(), ScannerError> {
        let target = ScanTarget {
            name: name.to_string(),
            target_type: target_type.to_string(),
            enabled: true,
            interval_hours: 24,
            last_scan: None,
            version: None,
        };
        self.config.add_target(target)
    }

    /// Scans a target: CVE-database matching for packages plus real
    /// filesystem inspection (malware signatures, dangerous
    /// permissions) for file/directory targets.
    pub fn scan(&mut self, target_name: &str) -> Result<String, ScannerError> {
        let Some(target) = self.config.targets.get(target_name) else {
            return Err(ScannerError::ScanNotFound(target_name.to_string()));
        };
        if !target.enabled {
            return Err(ScannerError::ScanNotFound(target_name.to_string()));
        }
        let started = std::time::Instant::now();
        let scan_id = format!("scan-{}", Utc::now().timestamp_nanos_opt().unwrap_or(0));
        let mut findings: Vec<Finding> = Vec::new();

        // 1. Package CVE matching against the configured signature DB.
        if let Some(version) = target.version.clone() {
            for (cve_id, affected) in &self.config.cve_db {
                if affected.contains(version.as_str()) {
                    findings.push(Finding {
                        id: format!("{}-{}", scan_id, cve_id),
                        finding_type: FindingType::Cve { id: cve_id.clone() },
                        severity: Severity::High,
                        target: target_name.to_string(),
                        description: format!("{} affects version {}", cve_id, version),
                        remediation: Some(format!("Update {} to a patched version", target_name)),
                        detected_at: Utc::now(),
                        resolved: false,
                    });
                }
            }
        }

        // 2. Filesystem inspection for path-like targets.
        let is_path_target = matches!(
            target.target_type.as_str(),
            "file" | "directory" | "dir" | "path" | "filesystem"
        );
        let path = PathBuf::from(target_name);
        if is_path_target || path.exists() {
            findings.extend(self.scan_path(&scan_id, target_name, &path));
        }

        let findings_count = findings.len();
        let mut by_severity: HashMap<String, usize> = HashMap::new();
        for f in &findings {
            *by_severity
                .entry(severity_label(&f.severity).to_string())
                .or_insert(0) += 1;
        }
        for f in findings {
            self.config.add_finding(f);
        }

        let report = ScanReport {
            id: scan_id.clone(),
            target: target_name.to_string(),
            scanned_at: Utc::now(),
            findings_count,
            by_severity,
            success: true,
            duration_ms: started.elapsed().as_millis() as u64,
        };
        self.config.add_report(report);

        if let Some(t) = self.config.targets.get_mut(target_name) {
            t.last_scan = Some(Utc::now());
        }
        Ok(scan_id)
    }

    /// Walk `path` (file or directory) and produce findings for
    /// malware-signature matches and world-writable files.
    /// Returns an empty vec when the path does not exist.
    fn scan_path(&self, scan_id: &str, target_name: &str, path: &std::path::Path) -> Vec<Finding> {
        let mut findings = Vec::new();
        let mut stack = vec![path.to_path_buf()];
        let mut visited = 0usize;
        const MAX_ENTRIES: usize = 10_000;
        const MAX_FILE_BYTES: u64 = 8 * 1024 * 1024;

        while let Some(p) = stack.pop() {
            if visited >= MAX_ENTRIES {
                break;
            }
            visited += 1;
            let Ok(meta) = std::fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.is_dir() {
                if let Ok(entries) = std::fs::read_dir(&p) {
                    for e in entries.flatten() {
                        stack.push(e.path());
                    }
                }
                continue;
            }
            if !meta.is_file() {
                continue;
            }

            // Suspicious permissions: world-writable file.
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = meta.permissions().mode();
                if mode & 0o002 != 0 {
                    findings.push(Finding {
                        id: format!("{}-perm-{}", scan_id, findings.len()),
                        finding_type: FindingType::Permissions {
                            path: p.display().to_string(),
                            mode: format!("{:o}", mode & 0o777),
                        },
                        severity: Severity::Low,
                        target: target_name.to_string(),
                        description: format!("world-writable file: {}", p.display()),
                        remediation: Some("chmod o-w".to_string()),
                        detected_at: Utc::now(),
                        resolved: false,
                    });
                }
            }

            // Malware signature match on file contents.
            if !self.config.malware_sigs.is_empty() && meta.len() <= MAX_FILE_BYTES {
                if let Ok(content) = std::fs::read(&p) {
                    for sig in &self.config.malware_sigs {
                        if sig.is_empty() {
                            continue;
                        }
                        if !content.windows(sig.len()).any(|w| w == sig.as_bytes()) {
                            continue;
                        }
                        findings.push(Finding {
                            id: format!("{}-mal-{}", scan_id, findings.len()),
                            finding_type: FindingType::Malware {
                                signature: sig.clone(),
                            },
                            severity: Severity::High,
                            target: target_name.to_string(),
                            description: format!(
                                "malware signature {:?} matched in {}",
                                sig,
                                p.display()
                            ),
                            remediation: Some("Remove or quarantine the file".to_string()),
                            detected_at: Utc::now(),
                            resolved: false,
                        });
                        break; // one finding per file is enough
                    }
                }
            }
        }
        findings
    }
}

/// Human-readable severity label for report aggregation.
fn severity_label(sev: &Severity) -> &'static str {
    match sev {
        Severity::Info => "Info",
        Severity::Low => "Low",
        Severity::Medium => "Medium",
        Severity::High => "High",
        Severity::Critical => "Critical",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_target_creation() {
        let mut config = ScannerConfig::new();
        let t = ScanTarget {
            name: "openssl".to_string(),
            target_type: "package".to_string(),
            enabled: true,
            interval_hours: 24,
            last_scan: None,
            version: Some("1.1.1".to_string()),
        };
        config.add_target(t).unwrap();
        assert!(config.targets.contains_key("openssl"));
    }

    #[test]
    fn test_finding_creation() {
        let mut config = ScannerConfig::new();
        let f = Finding {
            id: "f1".to_string(),
            finding_type: FindingType::Cve {
                id: "CVE-2024-0001".to_string(),
            },
            severity: Severity::High,
            target: "openssl".to_string(),
            description: "Test vuln".to_string(),
            remediation: Some("Update".to_string()),
            detected_at: Utc::now(),
            resolved: false,
        };
        config.add_finding(f);
        assert_eq!(config.findings.len(), 1);
        assert_eq!(config.unresolved_findings(None).len(), 1);
    }

    #[test]
    fn test_resolve_finding() {
        let mut config = ScannerConfig::new();
        let f = Finding {
            id: "f1".to_string(),
            finding_type: FindingType::Misconfiguration {
                detail: "test".to_string(),
            },
            severity: Severity::Low,
            target: "t".to_string(),
            description: "d".to_string(),
            remediation: None,
            detected_at: Utc::now(),
            resolved: false,
        };
        config.add_finding(f);
        assert!(config.resolve_finding("f1"));
        assert_eq!(config.unresolved_findings(None).len(), 0);
        assert!(!config.resolve_finding("missing"));
    }

    #[test]
    fn test_severity_filtering() {
        let mut config = ScannerConfig::new();
        for (id, sev) in [
            ("f1", Severity::Low),
            ("f2", Severity::Critical),
            ("f3", Severity::Medium),
        ] {
            config.add_finding(Finding {
                id: id.to_string(),
                finding_type: FindingType::Misconfiguration {
                    detail: "x".to_string(),
                },
                severity: sev,
                target: "t".to_string(),
                description: "d".to_string(),
                remediation: None,
                detected_at: Utc::now(),
                resolved: false,
            });
        }
        assert_eq!(config.unresolved_findings(Some(&Severity::High)).len(), 1);
        assert_eq!(config.unresolved_findings(Some(&Severity::Medium)).len(), 2);
    }

    #[test]
    fn test_scan_detects_cve() {
        let temp_dir = tempdir().unwrap();
        let path = temp_dir.path().join("scanner.json");
        let mut mgr = ScannerManager::new(path).unwrap();
        mgr.add_target("openssl", "package").unwrap();
        if let Some(t) = mgr.config.targets.get_mut("openssl") {
            t.version = Some("1.1.1".to_string());
        }
        mgr.config
            .add_cve("CVE-2024-0001".to_string(), "1.1.1".to_string());

        let scan_id = mgr.scan("openssl").unwrap();
        assert!(scan_id.starts_with("scan-"));
        assert_eq!(mgr.config.findings.len(), 1);
        assert_eq!(mgr.config.reports.len(), 1);
        assert_eq!(mgr.config.reports[0].findings_count, 1);
    }

    #[test]
    fn test_scan_missing_target() {
        let temp_dir = tempdir().unwrap();
        let path = temp_dir.path().join("scanner.json");
        let mut mgr = ScannerManager::new(path).unwrap();
        assert!(matches!(
            mgr.scan("ghost"),
            Err(ScannerError::ScanNotFound(_))
        ));
    }

    #[test]
    fn test_severity_counts() {
        let mut config = ScannerConfig::new();
        for (id, sev) in [
            ("f1", Severity::High),
            ("f2", Severity::High),
            ("f3", Severity::Low),
        ] {
            config.add_finding(Finding {
                id: id.to_string(),
                finding_type: FindingType::Misconfiguration {
                    detail: "x".to_string(),
                },
                severity: sev,
                target: "t".to_string(),
                description: "d".to_string(),
                remediation: None,
                detected_at: Utc::now(),
                resolved: false,
            });
        }
        let counts = config.severity_counts();
        assert_eq!(counts.get("High"), Some(&2));
        assert_eq!(counts.get("Low"), Some(&1));
    }

    #[test]
    fn test_report_pruning() {
        let mut config = ScannerConfig::new();
        config.max_reports = 3;
        for i in 0..5 {
            config.add_report(ScanReport {
                id: format!("s{}", i),
                target: "t".to_string(),
                scanned_at: Utc::now(),
                findings_count: 0,
                by_severity: HashMap::new(),
                success: true,
                duration_ms: 0,
            });
        }
        assert_eq!(config.reports.len(), 3);
    }

    #[test]
    fn test_persistence() {
        let temp_dir = tempdir().unwrap();
        let path = temp_dir.path().join("scanner.json");
        let mut mgr = ScannerManager::new(path.clone()).unwrap();
        mgr.add_target("openssl", "package").unwrap();
        mgr.save().unwrap();

        let loaded = ScannerManager::new(path).unwrap();
        assert_eq!(loaded.config.targets.len(), 1);
    }

    #[test]
    fn test_scan_filesystem_target() {
        let temp_dir = tempdir().unwrap();
        let target_dir = temp_dir.path().join("scanme");
        std::fs::create_dir_all(&target_dir).unwrap();
        std::fs::write(target_dir.join("evil.bin"), b"MZ\x90\x00evil-payload").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(
                target_dir.join("evil.bin"),
                std::fs::Permissions::from_mode(0o666),
            )
            .unwrap();
        }
        let state = temp_dir.path().join("scanner.json");
        let mut mgr = ScannerManager::new(state).unwrap();
        mgr.add_target(target_dir.to_str().unwrap(), "directory")
            .unwrap();
        mgr.config.add_malware_signature("evil-payload".to_string());

        let scan_id = mgr.scan(target_dir.to_str().unwrap()).unwrap();
        assert!(scan_id.starts_with("scan-"));
        assert!(mgr
            .config
            .findings
            .values()
            .any(|f| matches!(f.finding_type, FindingType::Malware { .. })));
        #[cfg(unix)]
        assert!(mgr
            .config
            .findings
            .values()
            .any(|f| matches!(f.finding_type, FindingType::Permissions { .. })));
    }

    #[test]
    fn test_malware_signatures() {
        let mut config = ScannerConfig::new();
        config.add_malware_signature("sig1".to_string());
        config.add_malware_signature("sig1".to_string()); // dup
        assert_eq!(config.malware_sigs.len(), 1);
    }
}
