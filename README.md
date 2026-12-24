# MD-SRI (Multi-Dimensional Security Risk Index)

MD-SRI is a Go-based, policy-driven DevSecOps security evaluation engine that combines SAST, SCA, and container security findings into unified risk scores and automated CI/CD deployment decisions.

> **Project Status**: `v0.9.0-dev` (Pre-1.0). See [ROADMAP.md](ROADMAP.md) and [docs/REPOSITORY_AUDIT.md](docs/REPOSITORY_AUDIT.md) for current readiness details.

---

## Problem Statement

CI/CD pipelines typically run independent scanners—SAST (SonarQube), SCA (OWASP Dependency-Check), and Container Security (Trivy)—that produce incompatible formats, overlapping CVE reports, and isolated pass/fail gates. MD-SRI normalizes these outputs into a single deterministic, fail-closed policy decision (`PASS`, `BLOCK`, or `EVALUATION_ERROR`).

## Key Features

- **Multi-Scanner Parsers**: SonarQube JSON, OWASP Dependency-Check JSON & XML (auto-detected), and Trivy JSON with strict CVSS `[0.0, 10.0]` validation.
- **Cross-Scanner Deduplication**: SHA-256 canonical identity keys with primary-source attribution (`SAST > SCA > Container`) and max-CVSS conflict resolution.
- **Project-Size-Aware Thresholds (Model G)**: Scales environment thresholds logarithmically with project size ($N = \text{LOC} + 100 \cdot \text{deps} + 1000 \cdot \text{containers}$).
- **Hard Veto & Fail-Closed Guarantees**: Immediate `BLOCK` on Critical (or optional High) findings; `EVALUATION_ERROR` (exit `2`) on missing required scans, malformed payloads, or mutable container tags (`@sha256:` enforcement).
- **CLI, REST API & Dashboard**: Single Go binary with `evaluate`, `server`, and `export` commands, Fiber v2 REST API, Bootstrap HTML dashboard, and optional Slack webhooks.
- **Telemetry & Reproducibility**: Async SQLite logging (`database/mdsri.db`), archived reports, and validated CSV/JSON exports.

---

## Architecture

```mermaid
flowchart LR
    CLI["CLI (cmd/main.go)"] --> Parser["internal/parser"]
    API["Fiber REST API (internal/server)"] --> Parser
    Parser --> Eval["internal/evaluator"]
    Eval --> Dedup["DeduplicateAndAttribute"]
    Dedup --> Calc["internal/calculator"]
    Calc --> Eval
    Eval --> Decision["PASS / BLOCK / EVALUATION_ERROR"]
    Eval --> History["internal/history (SQLite)"]
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for full package details.

---

## Risk Calculation Methodology

1. **Per-Tool Score**: Each finding contributes $\text{NumericSeverity} \times W_{\text{severity}}$ (default weights: Critical `4.0`, High `2.0`, Medium `1.0`, Low `0.25`).
2. **Aggregate MD-SRI**:
   $$\text{MD-SRI} = (\text{SASTScore} \times 0.30) + (\text{SCAScore} \times 0.30) + (\text{ContainerScore} \times 0.40)$$
3. **Model G Threshold**: When size metrics are provided ($N > 0$), $\Theta_G = \Theta_{\text{base}} \cdot \ln(e + N / 5000)$.
4. **Decision**: `EVALUATION_ERROR` if required evidence is missing/invalid; `BLOCK` if a hard veto triggers or $\text{MD-SRI} > \Theta_G$; otherwise `PASS`.

---

## Quick Start

### Installation

```bash
git clone https://github.com/princevaya/MD_SRI.git
cd MD_SRI
cp .env.example .env
go build -ldflags="-w -s" -o mdsri ./cmd
```

### CLI Evaluation

```bash
./mdsri evaluate \
  --env production \
  --project my-service \
  --sonar reports/sonar.json \
  --dependency reports/dependency.json \
  --trivy reports/trivy.json
```

Exit codes: `0` (`PASS`), `1` (`BLOCK`), `2` (`EVALUATION_ERROR`). See [docs/CLI.md](docs/CLI.md).

### REST API & Dashboard

```bash
./mdsri server --port 9091 --config configs/config.yaml
```

Upload reports via `multipart/form-data`:

```bash
curl -X POST http://localhost:9091/evaluate \
  -F "project=my-service" \
  -F "environment=production" \
  -F "sonar=@reports/sonar.json" \
  -F "dependency=@reports/dependency.json" \
  -F "trivy=@reports/trivy.json"
```

Open the dashboard at `http://localhost:9091/dashboard`. See [docs/API.md](docs/API.md).

### Docker

```bash
docker compose up --build -d
```

---

## Testing

```bash
go fmt ./...
go vet ./...
go test -race -cover ./cmd ./internal/...
```

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Installation](docs/INSTALLATION.md)
- [Configuration](docs/CONFIGURATION.md)
- [REST API](docs/API.md)
- [CLI Reference](docs/CLI.md)
- [Security Model](docs/SECURITY_MODEL.md)
- [Benchmarking & Telemetry](docs/BENCHMARKING.md)
- [Repository Audit](docs/REPOSITORY_AUDIT.md)
- [Open-Source Application Notes](docs/OPEN_SOURCE_APPLICATION.md)

## Security & Contributing

- Please report security vulnerabilities privately as described in [SECURITY.md](SECURITY.md).
- Contributions are welcome! Read [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

## License

An Apache-2.0 [LICENSE](LICENSE) draft has been prepared and is **pending explicit owner approval**.

## Citation

If you use MD-SRI in academic or engineering work, see [CITATION.cff](CITATION.cff).
