# MD-SRI Architecture

MD-SRI is a single-binary Go application (`mdsri-engine`) organized into focused internal packages with clear responsibilities.

## High-Level Data Flow

```mermaid
flowchart LR
    CLI["CLI (cmd/main.go)"] --> Parser["internal/parser"]
    API["Fiber REST API (internal/server)"] --> Parser
    Parser -->|"Normalized ToolReports"| Eval["internal/evaluator"]
    Eval -->|"Deduplicate & Attribute"| Dedup["deduplicator.go"]
    Dedup --> Calc["internal/calculator"]
    Calc -->|"MD-SRI Score + Details"| Eval
    Eval -->|"PASS / BLOCK / EVALUATION_ERROR"| Out["JSON Report / Exit Code / Dashboard"]
    Eval -->|"Async Telemetry"| Hist["internal/history (SQLite)"]
```

## Package Responsibilities

| Package | Responsibility |
| :--- | :--- |
| `cmd/main.go` | CLI entrypoint (`evaluate`, `server`, `export`, `version`), signal handling, exit code mapping (`0`=PASS, `1`=BLOCK, `2`=EVALUATION_ERROR) |
| `internal/models` | Domain structs (`Finding`, `ToolReport`, `Config`, `EvaluationResult`, `EvaluationResponse`, `PipelineRun`, `Statistics`) |
| `internal/parser` | Parsers for SonarQube JSON, OWASP Dependency-Check JSON/XML, Trivy JSON; CVSS `[0.0, 10.0]` validation |
| `internal/calculator` | Per-finding severity scoring (`NumericSeverity * SeverityWeight`) and category-weighted MD-SRI aggregation |
| `internal/evaluator` | SHA-256 canonical deduplication, primary-source attribution (`SAST > SCA > Container`), Model G threshold, hard vetoes, fail-closed completeness checks |
| `internal/history` | Async GORM + pure-Go SQLite (`glebarez/sqlite`) persistence, report archiving, CSV/JSON export, dataset validation |
| `internal/server` | Fiber v2 REST API (`GET /health`, `GET /dashboard`, `POST /evaluate`), HTML dashboard, constant-time `API_TOKEN` auth, Slack webhook dispatch |
| `internal/utils` | YAML config loader & validator, `.env` loader, Slack webhook client |
