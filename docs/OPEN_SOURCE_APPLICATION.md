# Anthropic Claude for Open Source Program – Application Materials

**Application URL**: https://www.anthropic.com/claude-for-oss  
**Project**: MD-SRI (`https://github.com/princevaya/MD_SRI`)  
**Current Version**: `0.9.0-dev` (Pre-1.0)

> **Integrity Notice**: This document separates **Verified Facts**, **Experimental Findings**, **Proposed Features**, and **Future Goals**. MD-SRI is an early-stage research and engineering project and does **not** claim established large-scale production adoption.

---

## 1. Project Introduction & Problem Solved (Verified Facts)

Modern CI/CD pipelines run multiple security scanners—SAST (e.g., SonarQube), SCA (e.g., OWASP Dependency-Check), and Container Security (e.g., Trivy)—each producing incompatible schemas, severity scales, and overlapping CVE reports. Teams either rely on ad-hoc scripts or permissive thresholds that miss cross-dimensional risk.

**MD-SRI (Multi-Dimensional Security Risk Index)** is a Go-based, policy-driven DevSecOps evaluation engine that:
- Ingests SonarQube JSON, OWASP Dependency-Check JSON/XML, and Trivy JSON reports.
- Deduplicates cross-scanner findings via SHA-256 canonical keys with primary-source attribution (`SAST > SCA > Container`).
- Computes a weighted risk score, applies Model G project-size-aware thresholds (`N = LOC + 100*deps + 1000*containers`), and enforces hard critical/high vetoes.
- Fails closed (`EVALUATION_ERROR`, exit code `2`) on missing required scans, malformed payloads, or mutable container image tags.

## 2. Technical Architecture (Verified Facts)

- **Language & Stack**: Go (`go.mod` 1.24, tested on `go1.26.4`), Fiber v2 (`v2.52.14`), GORM + pure-Go SQLite (`glebarez/sqlite`), Zerolog, YAML policy configuration.
- **Interfaces**: CLI (`evaluate`, `server`, `export`, `version`), Fiber REST API (`GET /health`, `GET /dashboard`, `POST /evaluate`), Bootstrap HTML dashboard, and optional Slack webhooks.
- **Quality & Security**: Passing unit/integration/API/CLI tests across 7 Go packages (`72.4%`–`93.0%` statement coverage), GitHub Actions CI (`gofmt`, `go vet`, `-race`, `govulncheck`, Docker build), CodeQL, Dependabot, non-root Dockerfile, and constant-time `API_TOKEN` verification.

## 3. Adoption Evidence, GitHub Activity & Contributors (Verified Facts)

- **Adoption**: Early-stage / pre-1.0 (`v0.9.0-dev`). No verified external production deployments are claimed. The repository's `exports/pipeline_runs.csv` contains 1 sample research record.
- **External Contributors**: Currently maintained by a single author (`princevaya`); contributor infrastructure (`CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `SECURITY.md`, issue/PR templates) has just been established to welcome external contributors.
- **Experimental Findings**: Evaluated against 6 public open-source repositories (`spring-petclinic`, `juice-shop`, `flask-realworld`, `django-realworld`, `golang-gin-realworld`, `podinfo`) in `reproducibility/real_world_validation/` with 0 numerical discrepancy against an independent Python verification oracle. An expanded 24-repository benchmark manifest is prepared in `benchmarks/config/repositories.yaml` (`18` targets pending local scanner execution).

## 4. Roadmap & Proposed Features

- **Near-Term**: Finalize Apache-2.0 `LICENSE` approval, complete real-scanner benchmarks across all 24 public repositories, add SARIF 2.1.0 ingestion, and reach `v1.0.0` release criteria.
- **Future Goals**: Support Semgrep, Grype, and Checkov adapters; add policy sensitivity simulation; publish signed container images.

---

## Draft Application Answers

### A. Tell us about the project's reach and impact.

MD-SRI is an early-stage, open-source DevSecOps risk evaluation engine written in Go (`v0.9.0-dev`). Rather than claiming broad production adoption today, its current impact is grounded in reproducible security engineering research: it provides a deterministic, fail-closed policy gate combining SAST (SonarQube), SCA (OWASP Dependency-Check), and Container (Trivy) findings into a single size-aware risk index. We have validated the engine's mathematical determinism and parser compatibility on 6 real-world open-source repositories across Java, TypeScript, Python, and Go (verified against an independent Python oracle with zero numerical discrepancy), and prepared a 24-repository benchmark harness, CI/CD pipelines, and contributor documentation to grow an external DevSecOps community toward a `v1.0.0` release.

### B. How will you use the subscription for your project?

Claude will accelerate core engineering and community-readiness work on MD-SRI:
1. **Scanner Adapter Development**: Implementing and fuzz-testing a generic SARIF 2.1.0 parser and adapters for Semgrep, Grype, and Checkov while preserving strict fail-closed validation.
2. **Benchmark Automation**: Building automated, reproducible pipelines to scan and evaluate the remaining 18 public repositories in our 24-repository benchmark corpus and analyze false-positive/false-negative trade-offs across environments.
3. **Security & Code Quality Audits**: Reviewing parser edge cases, concurrency safety, and policy-as-code dry-run features, as well as maintaining clear documentation and onboarding guides for first-time contributors.
