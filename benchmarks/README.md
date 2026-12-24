# MD-SRI Real-World Validation Benchmark

This directory provides a reproducible evaluation framework for benchmarking **MD-SRI** against public open-source repositories using real security scanner outputs (SonarQube, OWASP Dependency-Check, and Trivy).

## Directory Layout

```text
benchmarks/
├── README.md                              # Benchmark methodology & reproduction guide
├── config/
│   ├── benchmark.yaml                     # Frozen MD-SRI policy configuration
│   └── repositories.yaml                  # Target 24-repository benchmark manifest
├── fixtures/                              # Sample offline smoke-test fixtures (NOT real-world results)
│   ├── sample-sonar.json
│   ├── sample-dependency.json
│   └── sample-trivy.json
├── scripts/
│   └── run_benchmark.ps1                  # Reproducible benchmark runner
├── results/                               # Generated CSV/JSON benchmark outputs
└── reports/
    ├── BASELINE_STATUS.md                 # Current verified vs. pending benchmark status
    └── BENCHMARK_REPORT_TEMPLATE.md       # Standardized report template
```

## Methodology & Data Integrity Rules

1. **Real Scanner Output Only**: Benchmark records in `results/` must come from actual scanner executions (`sonar-scanner` / SonarQube API, `dependency-check`, `trivy`).
2. **Fixture Isolation**: Files in `benchmarks/fixtures/` are synthetic smoke-test fixtures used only to verify the runner script offline. They must never be reported as real-world evaluations.
3. **Failure Recording**: Missing scanners, timeouts, or malformed scanner outputs must be recorded as `EVALUATION_ERROR` or `SCAN_FAILED` rather than omitted.
4. **No Fabricated Aggregates**: Aggregate statistics are computed only over completed, real-scanner records.
5. **Existing Verified Baseline**: Six repositories have already been evaluated in [reproducibility/real_world_validation/](../reproducibility/real_world_validation/README.md). The manifest in `config/repositories.yaml` expands the target corpus to 24 public repositories; the remaining 18 are marked `pending_scan` until scanned in an environment with SonarQube, OWASP Dependency-Check, and Trivy installed.

## Running the Offline Smoke Test

```powershell
.\benchmarks\scripts\run_benchmark.ps1 -SmokeTest
```

## Running Against Real Scanner Reports

Place each repository's scanner outputs under `reproducibility/real_world_validation/reports/REAL_SCANNER_OUTPUT/<repo-id>/` (or pass `-ReportsRoot <dir>`) and run:

```powershell
.\benchmarks\scripts\run_benchmark.ps1 -Environment production
```
