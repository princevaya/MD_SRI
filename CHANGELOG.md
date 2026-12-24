# Changelog

All notable changes to **MD-SRI** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased] - 0.9.0-dev

### Added
- `docs/REPOSITORY_AUDIT.md`, `docs/ARCHITECTURE.md`, `docs/INSTALLATION.md`, `docs/CONFIGURATION.md`, `docs/API.md`, `docs/CLI.md`, `docs/SECURITY_MODEL.md`, `docs/BENCHMARKING.md`, and `docs/OPEN_SOURCE_APPLICATION.md`.
- `.env.example`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `SECURITY.md`, `ROADMAP.md`, `CITATION.cff`.
- Draft Apache-2.0 `LICENSE` (pending repository owner approval).
- GitHub Actions workflows: `ci.yml`, `codeql.yml`, `release.yml`, `dependabot.yml`, and issue/PR templates.
- `benchmarks/` reproducible evaluation framework with 24-repository manifest and offline smoke-test fixtures.
- Telemetry `data_source` provenance field and CSV/JSON dataset validation (`internal/history/validate.go`).
- `cmd` CLI `version` subcommand, `--db` / `--out` flags, `LOG_FORMAT=json` support, and graceful `SIGINT`/`SIGTERM` shutdown.
- Comprehensive unit, edge-case, API, and CLI tests across `cmd`, `internal/utils`, `internal/parser`, `internal/evaluator`, `internal/history`, and `internal/server`.

### Security
- Untracked `.env`, compiled binary `test_local.exe`, SQLite DB, and generated reports from Git; expanded `.gitignore`.
- Replaced plain string comparison with `crypto/subtle.ConstantTimeCompare` for `API_TOKEN` authentication.
- Hardened `Dockerfile` to run as a non-root `mdsri` user without `chmod 777`.
