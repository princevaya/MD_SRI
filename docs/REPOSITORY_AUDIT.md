# MD-SRI Repository Audit Report

**Audit Date**: 2026-12-24  
**Repository**: `https://github.com/princevaya/MD_SRI` (local workspace `mdsri-engine`)  
**Go Toolchain**: `go1.26.4 windows/amd64` (`go.mod` targets `go 1.24`)

---

## 1. Executive Summary

MD-SRI (Multi-Dimensional Security Risk Index) is a functional, research-oriented Go DevSecOps policy evaluation engine. Its core scoring, deduplication, fail-closed policy evaluation, scanner parsing (SonarQube JSON, OWASP Dependency-Check JSON/XML, Trivy JSON), REST API (Fiber v2), CLI, and SQLite telemetry subsystems are implemented and passing existing unit tests.

However, the repository is not yet ready for external open-source contributors or the Anthropic Claude for Open Source Program due to:
- **Repository hygiene issues**: `.env`, compiled binary `test_local.exe`, SQLite database `database/mdsri.db`, and generated test/report artifacts are tracked in Git.
- **Missing open-source governance & supply-chain files**: No `LICENSE`, `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `CHANGELOG.md`, `ROADMAP.md`, `CITATION.cff`, `.github/workflows/`, or `dependabot.yml`.
- **Documentation drift**: `README.md` describes an older scoring formula, references a non-existent `internal/policy` package, and documents JSON local-path API payloads that are now intentionally blocked for security.
- **Testing & code quality gaps**: `internal/utils` has 21.7% statement coverage (no tests for `ValidateConfig` or `LoadEnv`), `internal/server` has 55.7% coverage, `cmd` has 0.0% coverage, and `server.go` / `cmd/main.go` lack graceful shutdown (`context.Context`) and constant-time token comparison.
- **Benchmark & telemetry provenance**: `reproducibility/real_world_validation/` covers 6 repositories rather than a 20–30 repository benchmark suite, and `exports/pipeline_runs.csv` contains 1 sample record without explicit data-source labeling.

---

## 2. Existing Architecture

| Layer | Package / Path | Responsibility |
| :--- | :--- | :--- |
| Entrypoint | `cmd/main.go` | CLI subcommands: `server`, `evaluate`, `export` (`csv`, `statistics`) |
| Domain Models | `internal/models/` | `Finding`, `ToolReport`, `Config`, `EvaluationResult`, `EvaluationResponse`, `PipelineRun`, `Statistics` |
| Scanner Parsers | `internal/parser/` | SonarQube JSON, OWASP Dependency-Check JSON & XML (auto-detected), Trivy JSON, CVSS validation `[0.0, 10.0]` |
| Risk Calculator | `internal/calculator/` | Per-finding weighted tool score (`NumericSeverity * Weight`) and category-weighted MD-SRI |
| Policy Evaluator | `internal/evaluator/` | Canonical finding deduplication & primary-source attribution, Model G size-aware threshold, Proposition 3 veto redundancy delta, hard vetoes (`veto_on_critical`, `veto_on_high`), fail-closed `EVALUATION_ERROR` |
| Telemetry & History | `internal/history/` | Async GORM + SQLite (`glebarez/sqlite`) persistence, `reports/` archiving, CSV/JSON exports |
| REST API & UI | `internal/server/` | Fiber v2 endpoints (`GET /health`, `GET /dashboard`, `POST /evaluate`), HTML dashboard (`templates/dashboard.html`), Slack webhook trigger |
| Utilities | `internal/utils/` | YAML config loading & validation (`config.go`), `.env` loader (`env.go`), Slack webhook client (`slack.go`) |
| Validation & Research | `reproducibility/` | Real-world validation harness (6 repos), math verification oracle (`verify_math.py`), experiment scripts |

---

## 3. Feature Inventory

### 3.1 Implemented Features
- **SAST Parser**: SonarQube JSON (`ParseSonarQube`, `ParseSonarQubeBytes`), filtering to `type: VULNERABILITY` and mapping `BLOCKER`/`CRITICAL`/`MAJOR`/`MINOR`/`INFO`.
- **SCA Parser**: OWASP Dependency-Check JSON and XML (`ParseDependencyCheck`, `ParseDependencyCheckBytes`) with automatic format detection and CVSSv3/CVSSv2 extraction.
- **Container Parser**: Trivy JSON (`ParseTrivy`, `ParseTrivyBytes`) with NVD/GHSA/RedHat CVSS priority extraction.
- **Deduplication & Attribution**: SHA-256 canonical key generation (`GenerateCanonicalKey`) and primary-source attribution (`SAST > SCA > Container`) with max-CVSS conflict resolution.
- **Risk & Policy Engine**: Per-finding severity-weighted scoring, category-weighted aggregation, Model G project-size-aware threshold (`baseThreshold * ln(e + N/5000)`), Proposition 3 veto redundancy check, hard critical/high veto rules, immutable container digest enforcement (`@sha256:`), and fail-closed `EVALUATION_ERROR`.
- **CLI & REST API**: `evaluate`, `server`, and `export` commands; `GET /health`, `GET /dashboard`, `POST /evaluate` (JSON metadata-only and `multipart/form-data` uploads, 10 MB body limit, optional `API_TOKEN` Bearer auth).
- **HTML Dashboard & Slack**: Dark-themed Bootstrap dashboard (`templates/dashboard.html`) and async Slack webhook notifications.
- **Telemetry & Exports**: Async SQLite logging (`database/mdsri.db`), report archiving (`reports/`), CSV export (`exports/pipeline_runs.csv`), and summary JSON (`exports/statistics.json`).
- **Containerization**: Multi-stage `Dockerfile` (Go 1.24 Alpine builder + Alpine 3.19 runtime) and `docker-compose.yml`.

### 3.2 Partially Implemented Features
- **Real-World Benchmark**: `reproducibility/real_world_validation/` evaluates 6 repositories (`spring-petclinic`, `juice-shop`, `flask-realworld`, `django-realworld`, `golang-gin-realworld`, `podinfo`), whereas a broader 20–30 repository reproducible `benchmarks/` framework is not yet established.
- **Telemetry Dataset**: `exports/pipeline_runs.csv` and `exports/statistics.json` contain 1 sample/research record (`princevaya/MD_SRI`, commit `abcd1234efgh`) without explicit `data_source` provenance labels (`real`, `synthetic`, `demo`).
- **Configuration & Startup Validation**: `ValidateConfig` validates weights, boundaries, and environment hierarchy, but `cmd/main.go` lacks `--version`, structured JSON logging toggle, and graceful server shutdown.

### 3.3 Missing Features
- Open-source license (`LICENSE`) and third-party notices.
- GitHub Actions CI/CD (`.github/workflows/ci.yml`, release workflow, CodeQL, Dependabot).
- Issue/PR templates and contributor governance (`CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `SECURITY.md`, `CHANGELOG.md`, `ROADMAP.md`, `CITATION.cff`).
- Comprehensive `docs/` suite (`ARCHITECTURE.md`, `INSTALLATION.md`, `CONFIGURATION.md`, `API.md`, `CLI.md`, `SECURITY_MODEL.md`, `BENCHMARKING.md`, `OPEN_SOURCE_APPLICATION.md`).
- Dataset schema validation for exported JSON/CSV telemetry.

---

## 4. Technical Debt & Code Quality Findings

1. **Tracked Generated & Local Files**: `.env`, `test_local.exe` (2.46 MB), `database/mdsri.db`, `output/mdsri-report.json`, and `reports/` test outputs are tracked in Git.
2. **Test Side Effects**: `internal/server/server_test.go` writes `internal/server/reports/` and `internal/server/output/` into the source tree without cleanup.
3. **Global Mutable State**: `internal/server/server.go` stores `latestResult` in a package-level variable; `StartServer` binds directly to `app.Listen` without `context.Context` graceful shutdown.
4. **Hardcoded Relative Paths**: `server.go` hardcodes `./templates` and `output/mdsri-report.json`, making tests sensitive to working directory.
5. **Uncommitted Working Tree Changes**: 14 modified files and several untracked files/directories exist in the working tree prior to this audit.
6. **Documentation Drift**: `README.md` references `internal/policy` (now `internal/evaluator`), an outdated count-based formula, and deprecated JSON file-path API inputs.

---

## 5. Security & Supply-Chain Audit

1. **`.env` Tracked in Git**: Commit `5b5b858` committed `.env`. Inspection of key lengths confirmed `PORT` (len 4), `SLACK_WEBHOOK_URL` (len 0), and `SLACK_ENABLED` (len 4) — no secret values are present in `.env` or Git history for `hooks.slack.com`, `ghp_`, or RSA keys. Nonetheless, `.env` must be untracked (`git rm --cached .env`) and replaced with `.env.example`.
2. **Non-Constant-Time Token Comparison**: `server.go` compares `API_TOKEN` with `!=` instead of `crypto/subtle.ConstantTimeCompare`.
3. **Container Hardening**: `Dockerfile` runs as `root` and sets `chmod 777 /app/output`; it should use a non-root user and minimal directory permissions.
4. **Static Analysis & Vulnerability Scanning**: `govulncheck`, `golangci-lint`, and `staticcheck` are not installed in the local environment; they should be integrated into GitHub Actions CI.

---

## 6. Baseline Test & Coverage Audit

Command executed: `go test -cover ./...`

| Package | Statement Coverage | Status |
| :--- | :---: | :--- |
| `mdsri-engine/cmd` | `0.0%` | No tests |
| `mdsri-engine/internal/calculator` | `95.2%` | Passing |
| `mdsri-engine/internal/evaluator` | `90.2%` | Passing |
| `mdsri-engine/internal/history` | `81.9%` | Passing |
| `mdsri-engine/internal/models` | `0.0%` | Data structs only |
| `mdsri-engine/internal/parser` | `82.2%` | Passing |
| `mdsri-engine/internal/server` | `55.7%` | Passing (needs edge-case & cleanup tests) |
| `mdsri-engine/internal/utils` | `21.7%` | Passing (missing `config.go` & `env.go` tests) |

**Key Testing Gaps**:
- `internal/utils/config.go` (`LoadConfig`, `ValidateConfig`) and `internal/utils/env.go` (`LoadEnv`) have 0% test coverage.
- `internal/server/server.go` lacks tests for `/health`, `/dashboard`, oversized uploads, invalid JSON/multipart payloads, and `API_TOKEN` edge cases.
- `cmd/main.go` has no CLI flag/subcommand or exit-code tests.
- Parser fixture tests can be expanded for malformed JSON/XML, duplicate findings, and boundary CVSS values (`0.0`, `10.0`, `-0.1`, `10.1`, `NaN`).

---

## 7. Prioritized Implementation Roadmap

1. **P0 – Hygiene & Security**: Untrack `.env`, `test_local.exe`, `database/mdsri.db`, and generated reports; expand `.gitignore`; add `.env.example`; prepare Apache-2.0 `LICENSE` (pending owner approval); harden `server.go` constant-time auth and `Dockerfile` non-root user.
2. **P1 – Engineering Quality & Tests**: Refactor `server.go` / `cmd/main.go` for graceful shutdown, structured logging, and cleaner test isolation; add comprehensive tests for `utils`, `server`, `parser`, `evaluator`, `calculator`, and `cmd`.
3. **P2 – CI/CD & Supply Chain**: Add `.github/workflows/ci.yml`, `release.yml`, `codeql.yml`, `dependabot.yml`, and `SECURITY.md`.
4. **P3 – Benchmarks & Telemetry Quality**: Create `benchmarks/` structure with reproducible scripts, source-labeled telemetry schema validation, and clear distinction between real and fixture data.
5. **P4 – Documentation & OSS Readiness**: Rewrite `README.md` accurately; add `docs/*`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `CHANGELOG.md`, `ROADMAP.md`, `CITATION.cff`, GitHub templates, and `docs/OPEN_SOURCE_APPLICATION.md`.
