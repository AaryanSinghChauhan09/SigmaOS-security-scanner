use sigmaos_security_scanner::{ScannerManager, Severity};
use std::path::PathBuf;
use std::process;

fn state_path() -> PathBuf {
    dirs::state_dir()
        .map(|p| p.join("sigmaos/security-scanner.json"))
        .unwrap_or_else(|| PathBuf::from("/var/lib/sigmaos/security-scanner.json"))
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("Usage: {} <command> [args]", args[0]);
        eprintln!("Commands:");
        eprintln!("  targets                 List scan targets");
        eprintln!("  add-target <name> <type>  Add target (package|file|dir|system)");
        eprintln!("  remove-target <name>    Remove target");
        eprintln!("  scan <name>             Run scan");
        eprintln!("  findings [min-severity] List unresolved findings");
        eprintln!("  resolve <id>            Mark finding resolved");
        eprintln!("  add-cve <id> <affected>  Add CVE signature");
        eprintln!("  add-malware <sig>       Add malware signature");
        eprintln!("  reports                 List scan reports");
        eprintln!("  stats                   Show statistics");
        eprintln!("  path                    Show state path");
        process::exit(1);
    }

    let mut mgr = ScannerManager::new(state_path())?;

    match args[1].as_str() {
        "targets" => {
            for t in mgr.config.list_targets() {
                println!(
                    "{} type={} enabled={} interval={}h last_scan={:?} version={:?}",
                    t.name, t.target_type, t.enabled, t.interval_hours, t.last_scan, t.version
                );
            }
        }
        "add-target" => {
            if args.len() < 4 {
                eprintln!("Usage: {} add-target <name> <type>", args[0]);
                process::exit(1);
            }
            mgr.add_target(&args[2], &args[3])?;
            mgr.save()?;
            println!("Target added");
        }
        "remove-target" => {
            if args.len() < 3 {
                eprintln!("Usage: {} remove-target <name>", args[0]);
                process::exit(1);
            }
            if mgr.config.remove_target(&args[2]) {
                mgr.save()?;
                println!("Target removed");
            } else {
                eprintln!("Target not found");
                process::exit(1);
            }
        }
        "scan" => {
            if args.len() < 3 {
                eprintln!("Usage: {} scan <name>", args[0]);
                process::exit(1);
            }
            let scan_id = mgr.scan(&args[2])?;
            mgr.save()?;
            println!("Scan completed: {}", scan_id);
        }
        "findings" => {
            let min_sev = args.get(2).and_then(|s| match s.as_str() {
                "info" => Some(Severity::Info),
                "low" => Some(Severity::Low),
                "medium" => Some(Severity::Medium),
                "high" => Some(Severity::High),
                "critical" => Some(Severity::Critical),
                _ => None,
            });
            // Box the severity since unresolved_findings takes Option<&Severity>
            let min_ref = min_sev.as_ref();
            for f in mgr.config.unresolved_findings(min_ref) {
                println!(
                    "{} [{}] {}: {}",
                    f.id,
                    f.severity == Severity::Critical || f.severity == Severity::High,
                    f.target,
                    f.description
                );
            }
        }
        "resolve" => {
            if args.len() < 3 {
                eprintln!("Usage: {} resolve <id>", args[0]);
                process::exit(1);
            }
            if mgr.config.resolve_finding(&args[2]) {
                mgr.save()?;
                println!("Finding resolved");
            } else {
                eprintln!("Finding not found");
                process::exit(1);
            }
        }
        "add-cve" => {
            if args.len() < 4 {
                eprintln!("Usage: {} add-cve <id> <affected>", args[0]);
                process::exit(1);
            }
            mgr.config.add_cve(args[2].clone(), args[3].clone());
            mgr.save()?;
            println!("CVE added");
        }
        "add-malware" => {
            if args.len() < 3 {
                eprintln!("Usage: {} add-malware <sig>", args[0]);
                process::exit(1);
            }
            mgr.config.add_malware_signature(args[2].clone());
            mgr.save()?;
            println!("Signature added");
        }
        "reports" => {
            for r in &mgr.config.reports {
                println!(
                    "{} target={} at={} findings={} success={} duration={}ms",
                    r.id, r.target, r.scanned_at, r.findings_count, r.success, r.duration_ms
                );
            }
        }
        "stats" => {
            println!("Security Scanner Statistics:");
            println!("  Targets: {}", mgr.config.targets.len());
            println!("  Findings: {}", mgr.config.findings.len());
            println!(
                "  Unresolved: {}",
                mgr.config.unresolved_findings(None).len()
            );
            println!("  CVE signatures: {}", mgr.config.cve_db.len());
            println!("  Malware signatures: {}", mgr.config.malware_sigs.len());
            println!("  Reports: {}", mgr.config.reports.len());
            let counts = mgr.config.severity_counts();
            for (sev, count) in counts {
                println!("  {}: {}", sev, count);
            }
        }
        "path" => println!("{}", state_path().display()),
        _ => {
            eprintln!("Unknown command: {}", args[1]);
            process::exit(1);
        }
    }
    Ok(())
}
