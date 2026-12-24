# Contributing to MD-SRI

Thank you for your interest in contributing to **MD-SRI (Multi-Dimensional Security Risk Index)**!

## Development Prerequisites

- Go `1.24+` (tested on `go1.26.4`)
- Git
- Docker (optional, for container builds)

## Local Setup

```bash
git clone https://github.com/princevaya/MD_SRI.git
cd MD_SRI
cp .env.example .env
go mod download
```

## Running Checks Before Submitting a PR

All pull requests must pass formatting, vetting, and tests:

```bash
gofmt -l cmd internal
go vet ./...
go test -race -cover ./cmd ./internal/...
```

## Coding Guidelines

1. Follow idiomatic Go conventions and keep functions focused.
2. Document all exported functions, types, and packages.
3. Preserve fail-closed policy behavior (`EVALUATION_ERROR` on missing/invalid required scans or out-of-range CVSS scores).
4. Add unit and/or integration tests for every bug fix or new feature.
5. Never commit `.env`, compiled binaries, or real credentials.

## Good First Issues / Areas for Contribution

- **Additional Scanner Parsers**: SARIF, Semgrep, Grype, or Bandit parsers in `internal/parser/`.
- **Parser Edge-Case Fixtures**: Real-world anonymized scanner report fixtures and regression tests.
- **Test Coverage**: Expanding `cmd/` and `internal/server/` test coverage.
- **Documentation & Examples**: CI/CD integration examples (GitHub Actions, GitLab CI, Jenkins).
- **Benchmark Tooling**: Automating real-scanner execution for `benchmarks/config/repositories.yaml`.
- **Policy Configuration**: Additional policy rule validation and dry-run diffing.

## Pull Request Process

1. Fork the repository and create a feature branch (`git checkout -b feat/your-feature`).
2. Keep commits clear and focused.
3. Complete the Pull Request template checklist.
4. Wait for CI checks (`Format, Vet, Test & Build`, `Docker Image Build`, `CodeQL`) to pass.
