# Benchmarking & Telemetry Methodology

## Real-World Benchmark Framework (`benchmarks/`)

MD-SRI includes two complementary evaluation suites:
1. **Verified 6-Repository Baseline** ([reproducibility/real_world_validation/](../reproducibility/real_world_validation/README.md)):
   - Evaluates 6 public open-source repositories (`spring-petclinic`, `juice-shop`, `flask-realworld`, `django-realworld`, `golang-gin-realworld`, `podinfo`) across Java, TypeScript, Python, and Go.
   - Includes an independent Python mathematical verification oracle (`verify_math.py`) with 0 numerical discrepancy across all 6 repositories.
2. **24-Repository Expansion Corpus** ([benchmarks/config/repositories.yaml](../benchmarks/config/repositories.yaml)):
   - Defines 24 public repositories (the 6 verified above + 18 `pending_scan` targets).
   - Offline smoke-testing is supported via `benchmarks/scripts/run_benchmark.ps1 -SmokeTest` using explicitly labeled sample fixtures in `benchmarks/fixtures/`.

## Telemetry & Dataset Quality

- **Storage**: SQLite (`database/mdsri.db`) via GORM (`glebarez/sqlite`).
- **Provenance Labeling**: `PipelineRun.DataSource` (`data_source` column in `exports/pipeline_runs.csv`) labels records as `real`, `synthetic`, `demo`, `test`, or `unknown` (controlled by `MDSRI_DATA_SOURCE`, defaulting to `real`).
- **Validation**: `internal/history/validate.go` provides `ValidateCSVDataset` and `ValidateStatisticsJSON` to verify required columns, finite non-negative scores, valid decisions, and `pass_count + block_count == total_evaluations`.
- **Current Sample Export**: `exports/pipeline_runs.csv` and `exports/statistics.json` currently contain **1 sample research record** (`princevaya/MD_SRI`, commit `abcd1234efgh`) and must not be represented as production adoption telemetry.
