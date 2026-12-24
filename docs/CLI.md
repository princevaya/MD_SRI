# CLI Reference

```text
mdsri [server|evaluate|export|version|help] [options]
```

## `evaluate`

Evaluates scanner reports and exits with a CI/CD-friendly status code:
- `0`: `PASS`
- `1`: `BLOCK`
- `2`: `EVALUATION_ERROR` (missing required scan, malformed report, invalid config, or immutable digest violation)

```bash
mdsri evaluate \
  --env production \
  --project my-service \
  --config configs/config.yaml \
  --sonar reports/sonar.json \
  --dependency reports/dependency.json \
  --trivy reports/trivy.json
```

Flags: `--env`, `--sonar`, `--dependency`, `--trivy`, `--config`, `--project`, `--out` (default `output/mdsri-report.json`), `--db` (default `database/mdsri.db`), `--repository`, `--commit`, `--branch`, `--commit-date`, `--loc`, `--dependencies`, `--containers`.

## `server`

Starts the Fiber v2 REST API and HTML dashboard with graceful `SIGINT`/`SIGTERM` shutdown.

```bash
mdsri server --port 9091 --config configs/config.yaml --db database/mdsri.db
```

## `export`

Exports SQLite telemetry for analysis:

```bash
mdsri export csv --db database/mdsri.db --out exports/pipeline_runs.csv
mdsri export statistics --db database/mdsri.db --out exports/statistics.json
```

## `version`

Prints the engine version (`mdsri version`).
