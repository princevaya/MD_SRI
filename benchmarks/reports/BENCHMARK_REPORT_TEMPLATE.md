# MD-SRI Benchmark Report Template

- **Evaluation Date**: YYYY-MM-DD
- **MD-SRI Version / Commit**: `<version / git-sha>`
- **Policy Config**: `benchmarks/config/benchmark.yaml`
- **Target Environment**: `production` (or `staging` / `testing` / `development`)
- **Host Environment**: `<OS, CPU, RAM, Go version>`
- **Scanner Versions**:
  - SAST: `<SonarQube version>`
  - SCA: `<OWASP Dependency-Check version>`
  - Container: `<Trivy version>`

## Per-Repository Results

| Repository ID | Date | Scanner Availability (SAST/SCA/Cont) | Findings (C/H/M/L) | MD-SRI Score | Threshold | Decision | Duration (ms) | Notes / Errors |
| :--- | :--- | :--- | :--- | :---: | :---: | :---: | :---: | :--- |
| `<repo-id>` | YYYY-MM-DD | `OK / OK / OK` | `0 / 0 / 0 / 0` | `0.00` | `8.00` | `PASS` | `0` | None |

## Aggregate Summary (Computed Only Over Completed Real Scans)

- **Total Repositories Attempted**: N
- **Completed Evaluations**: X
- **Failed / Incomplete Scans (`EVALUATION_ERROR`)**: Y
- **PASS / BLOCK Split**: P / B

## Environment & Hardware Limitations

Document scanner timeouts, rate limits, unavailable container images, or hardware constraints encountered during the run.
