# SigmaOS-security-scanner

Security vulnerability and integrity scanning for SigmaOS.

## Features

- **Scan Targets**: Packages, files, directories, system components
- **Finding Types**: CVE, malware signature, integrity mismatch, misconfiguration, permissions
- **Severity Levels**: Info/Low/Medium/High/Critical with filtering
- **CVE Database**: Version-based vulnerability matching
- **Malware Signatures**: Signature-based detection
- **Scan Reports**: Per-scan results with severity breakdown
- **Resolution Tracking**: Mark findings as resolved
- **JSON Persistence**: `$XDG_STATE_HOME/sigmaos/security-scanner.json`

## CLI

```
sigmaos-security-scanner targets
sigmaos-security-scanner add-target <name> <type>
sigmaos-security-scanner remove-target <name>
sigmaos-security-scanner scan <name>
sigmaos-security-scanner findings [min-severity]
sigmaos-security-scanner resolve <id>
sigmaos-security-scanner add-cve <id> <affected>
sigmaos-security-scanner add-malware <sig>
sigmaos-security-scanner reports
sigmaos-security-scanner stats
sigmaos-security-scanner path
```

## Build & Test

```sh
cargo build
cargo test
```

## What's next

- Harden edge cases, extend differential tests against the reference behavior, and wire the component into the ISO image / dependent suites.
- Agent entry points: `AGENTS.md` (rules), `STATUS.md` (current state + fleet connections), `COMPONENT.toml` (contract), `wiki/` (full docs).

## See Also

- [SigmaOS-audit-log](https://github.com/AaryanSinghChauhan09/SigmaOS-audit-log) — Structured security audit logging with tamper-evident chaining
- [SigmaOS-seccomp](https://github.com/AaryanSinghChauhan09/SigmaOS-seccomp) — Seccomp syscall filter profile management
- [SigmaOS-key-manager](https://github.com/AaryanSinghChauhan09/SigmaOS-key-manager) — Encryption key lifecycle management
