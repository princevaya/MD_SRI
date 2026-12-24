# MD-SRI Roadmap

## Current Status: `v0.9.0-dev` (Pre-1.0 Open-Source Hardening)

### Completed Foundations
- SonarQube JSON, OWASP Dependency-Check JSON/XML, and Trivy JSON parsers with strict CVSS validation.
- Canonical SHA-256 finding deduplication and primary-source attribution (`SAST > SCA > Container`).
- Model G project-size-aware dynamic thresholds and Proposition 3 veto redundancy diagnostics.
- Fail-closed `EVALUATION_ERROR` semantics on missing/invalid required scan dimensions and mutable container digests.
- Fiber v2 REST API, HTML dashboard, CLI (`evaluate`, `server`, `export`), and SQLite telemetry.
- 6-repository real-world validation suite with independent Python math verification oracle.

### Near-Term (`v0.9.x` -> `v1.0.0`)
1. **Owner License Approval**: Finalize `LICENSE` (Apache-2.0 proposed).
2. **20–30 Repository Benchmark Completion**: Execute real SonarQube, OWASP Dependency-Check, and Trivy scans across all 24 repositories in `benchmarks/config/repositories.yaml`.
3. **SARIF 2.1.0 Parser**: Add generic SARIF ingestion to support GitHub CodeQL, Semgrep, and Trivy SARIF outputs.
4. **API & CLI Polish**: Add `/metrics` (Prometheus) or `/evaluations` read endpoints and `v1.0.0` release tagging once criteria are met.

### Medium-Term (`v1.x`)
- Pluggable scanner adapter interface for Semgrep, Grype, and Checkov.
- Policy-as-Code dry-run / threshold sensitivity simulation command.
- Signed container releases (Cosign) and automated Helm/Docker Compose deployment templates.
