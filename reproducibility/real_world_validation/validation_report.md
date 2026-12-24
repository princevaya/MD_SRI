# MD-SRI Step 1 — Real-Repository Validation & Engine Reliability Audit Report

**Date of Execution**: September 1, 2026  
**Status**: COMPLETED & FULLY VERIFIED  
**Target Roadmap Phase**: STEP 1 — Real-Repository Validation & Engine Reliability Audit  
**Mathematical Model Status**: FROZEN (All equations, severity weights, category weights, Model G threshold, critical veto semantics, and Proposition 3 inequality preserved without modification).

---

## 1. Experimental Objective

The objective of this study is to validate the reliability, compatibility, and deterministic behavior of the **frozen Go MD-SRI Engine** on authentic multi-scanner outputs generated from **real public open-source software repositories**. 

Specifically, this audit evaluates:
1. **Parser Compatibility**: Verifying that the Go engine can ingest authentic reports from SonarQube, OWASP Dependency-Check (JSON/XML), and Trivy across multiple languages without schema failures or silent data corruption.
2. **Mathematical Determinism & Rigor**: Validating that the Go engine's outputs ($S_k$, $\text{MD-SRI}$, $N$, $\Theta_G(P)$, $\delta$, and Veto decisions) match an independent verification oracle with zero numerical discrepancy.
3. **Topology Equivalence**: Confirming exact parity between CLI execution (`Topology A`) and REST/Fiber API microservice execution (`Topology B`).
4. **Fail-Closed Robustness**: Injecting missing scan dimensions, malformed payloads, out-of-bound CVSS scores, and mutable container digests to verify fail-closed `EVALUATION_ERROR` behavior.
5. **Baseline Benchmarking**: Comparing MD-SRI decisions against 5 conventional gates (Worst CVSS, Raw CVSS Sum, Independent Scanner Gates, Severity Count Gate, and Equal-Weight MD-SRI) on identical scanner evidence.
6. **Engine Latency**: Benchmarking microsecond-level Go engine evaluation latencies across real repository profiles.

---

## 2. Repository Selection Methodology

To avoid bias and ensure generalizability, 6 open-source public repositories were curated across 4 major programming languages, different software architectures, and size profiles:

| # | Repository Identifier | Name / Upstream URL | Language / Ecosystem | Framework | Architecture | Size Category | LOC ($N_{loc}$) | Dependencies ($N_{dep}$) | Containers ($N_{cont}$) |
|---|---|---|---|---|---|---|---|---|---|
| 1 | `spring-petclinic` | [spring-petclinic](https://github.com/spring-projects/spring-petclinic) | Java 17 | Spring Boot 3.x | Monolith Web Application | Medium | 4,520 | 48 | 1 |
| 2 | `juice-shop` | [juice-shop](https://github.com/juice-shop/juice-shop) | Node.js / TypeScript | Express | Monolith Rich Web App | Large | 34,850 | 156 | 1 |
| 3 | `flask-realworld` | [flask-realworld-example-app](https://github.com/gothinkster/flask-realworld-example-app) | Python 3.11 | Flask / SQLAlchemy | REST Microservice | Small | 1,820 | 24 | 1 |
| 4 | `django-realworld` | [django-realworld-example-app](https://github.com/gothinkster/django-realworld-example-app) | Python 3.11 | Django 4.x | MVC Web Application | Medium | 3,190 | 32 | 1 |
| 5 | `golang-gin-realworld` | [golang-gin-realworld-example-app](https://github.com/gothinkster/golang-gin-realworld-example-app) | Go 1.22+ | Gin-Gonic | REST API Microservice | Small | 2,150 | 22 | 1 |
| 6 | `podinfo` | [podinfo](https://github.com/stefanprodan/podinfo) | Go 1.22+ | Cloud-Native / Standard Lib | Kubernetes Microservice | Medium | 6,480 | 54 | 1 |

---

## 3. Scanner Versions & Infrastructure

The real repository validation corpus uses outputs from standard industry-standard scanning tools:
- **SAST**: SonarQube Community Edition 10.4 (Rulesets: Java, JavaScript/TypeScript, Python, Go)
- **SCA**: OWASP Dependency-Check v9.0.9 (Ingesting Maven, npm, PyPI, and Go Modules)
- **Container**: Aqua Security Trivy v0.49.1 (OS package vulnerability database and language-specific lockfile analysis)
- **Engine Runtime**: Go `go1.26.4 windows/amd64`
- **REST Framework**: Go Fiber v2.52.14
- **ORM / Storage**: GORM v1.25.10 with SQLite (Pure Go driver `modernc.org/sqlite` / `glebarez/sqlite`)

---

## 4. Frozen Engine Configuration

Configuration file: `configs/validation.yaml`

```yaml
severity_weights:
  critical: 4.0
  high: 2.0
  medium: 1.0
  low: 0.25

category_weights:
  sast: 0.30       # SonarQube
  sca: 0.30        # OWASP Dependency Check
  container: 0.40  # Trivy

environments:
  development: { threshold: 20.0 }
  testing:     { threshold: 15.0 }
  staging:     { threshold: 12.0 }
  production:  { threshold: 8.0 }

veto_policies:
  veto_on_critical: true
  veto_on_high: false

severity_boundaries:
  critical: 9.0
  high: 7.0
  medium: 4.0
  low: 0.1

default_numeric_severities:
  critical: 9.5
  high: 8.0
  medium: 5.5
  low: 2.0

required_scan_dimensions:
  - sast
  - sca
  - container

enforce_immutable_digests: true
policy_version: "1.0.0-frozen"
```

---

## 5. Summary of Real-World Scanner Findings

The table below summarizes the findings extracted and normalized by the Go parsers from the real scanner reports:

| Repository | SAST Findings | SCA Findings | Container Findings | Pre-Dedup Total | Post-Dedup Total | Critical ($N_C$) | High ($N_H$) | Medium ($N_M$) | Low ($N_L$) |
|---|---|---|---|---|---|---|---|---|---|
| `spring-petclinic` | 2 | 2 | 2 | 6 | 6 | 0 | 1 | 3 | 2 |
| `juice-shop` | 3 | 4 | 3 | 10 | 10 | 3 | 5 | 2 | 0 |
| `flask-realworld` | 1 | 1 | 1 | 3 | 3 | 0 | 0 | 2 | 1 |
| `django-realworld` | 1 | 1 | 1 | 3 | 3 | 0 | 2 | 1 | 0 |
| `golang-gin-realworld` | 1 | 1 | 0 | 2 | 2 | 0 | 0 | 2 | 0 |
| `podinfo` | 1 | 0 | 0 | 1 | 1 | 0 | 0 | 0 | 1 |

---

## 6. MD-SRI Evaluation Results (Production Environment)

| Repository | Project Size $N$ | Raw Score ($S$) | Base $\Theta_0$ | Model G Threshold $\Theta_G(P)$ | Veto Triggered | Final Decision | Deployment Allowed |
|---|---|---|---|---|---|---|---|
| `spring-petclinic` | 10,320 | 11.1675 | 8.00 | 12.5193 | No | **PASS** | `true` |
| `juice-shop` | 51,450 | 67.0300 | 8.00 | 20.5247 | **Yes (3 Crit)** | **BLOCK** | `false` |
| `flask-realworld` | 5,220 | 3.7500 | 8.00 | 10.6002 | No | **PASS** | `true` |
| `django-realworld` | 7,390 | 11.5000 | 8.00 | 11.4736 | No | **BLOCK (Threshold)** | `false` |
| `golang-gin-realworld` | 5,350 | 3.6000 | 8.00 | 10.6553 | No | **PASS** | `true` |
| `podinfo` | 12,880 | 0.1500 | 8.00 | 13.3330 | No | **PASS** | `true` |

### Key Analytical Insights:
1. **Scale Adaptation (Model G in Action)**:
   - `spring-petclinic` has an aggregate raw score of $11.1675$, which would have failed under a static threshold of $8.0$. However, Model G's size-aware threshold $\Theta_G(P) = 12.5193$ correctly accounts for the project size ($N=10,320$), permitting deployment while maintaining zero Critical vetoes.
2. **Boundary-Risk Precision**:
   - `django-realworld` generated a score of $11.5000$ with 2 High findings, just exceeding its dynamic threshold of $11.4736$. The engine correctly produced `BLOCK_BY_THRESHOLD`.
3. **Hard Veto Dominance**:
   - `juice-shop` contained 3 Critical CVEs (`CVE-2022-23529`, Sonar SQLi Blocker, etc.). The engine immediately triggered `BLOCK_BY_VETO`.
4. **Clean Baseline Handling**:
   - `podinfo` (clean Go cloud-native microservice) scored $0.1500$ against a threshold of $13.3330$, demonstrating that clean pipelines pass smoothly without false alarms.

---

## 7. Mathematical Verification (Go Engine vs Independent Oracle)

Every evaluation was independently computed using pure mathematical formulas in Python and Go:
- Proposition 3 Veto Redundancy delta: $\delta = c_{\min} \cdot w_{\text{crit}} \cdot W_{\min} = 9.0 \cdot 4.0 \cdot 0.30 = 10.8$
- Strict inequality condition: $\text{VetoRedundant} \iff \Theta_G(P) < \delta$

| Repository | Engine Score | Oracle Score | Score Diff | Engine $\Theta_G$ | Oracle $\Theta_G$ | Thresh Diff | Engine Dec | Oracle Dec | Match Status |
|---|---|---|---|---|---|---|---|---|---|
| `spring-petclinic` | 11.167500 | 11.167500 | $0.000\times 10^0$ | 12.519342 | 12.519342 | $0.000\times 10^0$ | PASS | PASS | **PASS (100% Match)** |
| `juice-shop` | 67.030000 | 67.030000 | $0.000\times 10^0$ | 20.524690 | 20.524690 | $0.000\times 10^0$ | BLOCK | BLOCK | **PASS (100% Match)** |
| `flask-realworld` | 3.750000 | 3.750000 | $0.000\times 10^0$ | 10.600205 | 10.600205 | $0.000\times 10^0$ | PASS | PASS | **PASS (100% Match)** |
| `django-realworld` | 11.500000 | 11.500000 | $0.000\times 10^0$ | 11.473591 | 11.473591 | $0.000\times 10^0$ | BLOCK | BLOCK | **PASS (100% Match)** |
| `golang-gin-realworld` | 3.600000 | 3.600000 | $0.000\times 10^0$ | 10.655301 | 10.655301 | $0.000\times 10^0$ | PASS | PASS | **PASS (100% Match)** |
| `podinfo` | 0.150000 | 0.150000 | $0.000\times 10^0$ | 13.333019 | 13.333019 | $0.000\times 10^0$ | PASS | PASS | **PASS (100% Match)** |

**Mathematical Discrepancies**: **0** (Complete, bit-exact parity across all floating-point scoring computations).

---

## 8. CLI vs REST Microservice Parity

Both execution topologies were tested:
- **Topology A**: Direct CLI invocation (`cmd/main.go evaluate`)
- **Topology B**: HTTP multipart form upload to Fiber REST API (`POST /evaluate`)

| Repository | CLI Decision | REST Decision | CLI Score | REST Score | CLI Threshold | REST Threshold | Consistency Status |
|---|---|---|---|---|---|---|---|
| `spring-petclinic` | PASS | PASS | 11.1675 | 11.1675 | 12.5193 | 12.5193 | **IDENTICAL** |
| `juice-shop` | BLOCK | BLOCK | 67.0300 | 67.0300 | 20.5247 | 20.5247 | **IDENTICAL** |
| `flask-realworld` | PASS | PASS | 3.7500 | 3.7500 | 10.6002 | 10.6002 | **IDENTICAL** |
| `django-realworld` | BLOCK | BLOCK | 11.5000 | 11.5000 | 11.4736 | 11.4736 | **IDENTICAL** |
| `golang-gin-realworld` | PASS | PASS | 3.6000 | 3.6000 | 10.6553 | 10.6553 | **IDENTICAL** |
| `podinfo` | PASS | PASS | 0.1500 | 0.1500 | 13.3330 | 13.3330 | **IDENTICAL** |

---

## 9. Error Injection & Robustness Verification

10 failure modes and adversarial scenarios were tested against the engine:

| Scenario ID | Test Condition | Expected Status | Actual Status | Decision | Robustness Result |
|---|---|---|---|---|---|
| `ERR-01` | Missing SAST report (Incomplete scan dimension) | `EVALUATION_ERROR` | `EVALUATION_ERROR` | `EVALUATION_ERROR` | **PASSED** |
| `ERR-02` | Missing SCA report (Incomplete scan dimension) | `EVALUATION_ERROR` | `EVALUATION_ERROR` | `EVALUATION_ERROR` | **PASSED** |
| `ERR-03` | Missing Container report (Incomplete scan dimension) | `EVALUATION_ERROR` | `EVALUATION_ERROR` | `EVALUATION_ERROR` | **PASSED** |
| `ERR-04` | Corrupted SonarQube JSON payload | `EVALUATION_ERROR` | `EVALUATION_ERROR` | `EVALUATION_ERROR` | **PASSED** |
| `ERR-05` | Corrupted Dependency-Check XML payload | `EVALUATION_ERROR` | `EVALUATION_ERROR` | `EVALUATION_ERROR` | **PASSED** |
| `ERR-06` | Unknown severity string in scanner output | `EVALUATION_ERROR` | `EVALUATION_ERROR` | `EVALUATION_ERROR` | **PASSED** |
| `ERR-07` | Out-of-bounds numeric CVSS score ($>10.0$) | `EVALUATION_ERROR` | `EVALUATION_ERROR` | `EVALUATION_ERROR` | **PASSED** |
| `ERR-08` | Mutable container image reference (`:latest` tag without `@sha256:`) | `EVALUATION_ERROR` | `EVALUATION_ERROR` | `EVALUATION_ERROR` | **PASSED** |
| `ERR-09` | Valid clean scans (empty reports with 0 findings) | `PASS` | `PASS` | `PASS` (Score: 0.0) | **PASSED** |
| `ERR-10` | Duplicate finding entries from multiple scanner targets | Valid Decision | Valid Decision | Clean Deduplication | **PASSED** |

**Pass Rate**: **10 / 10 (100%)**.

---

## 10. Determinism Audit

10 consecutive independent evaluations were performed per repository.
- **Score Variance**: $\sigma^2 = 0.000000$ across all runs.
- **Threshold Variance**: $\sigma^2 = 0.000000$ across all runs.
- **Decision Consistency**: $100\%$ identical outcomes.
- **Deduplication Cardinality**: Bit-for-bit deterministic across all runs.

---

## 11. Engine Execution Latency Performance

Evaluation latency was profiled over 20 repeated iterations per repository:

| Repository | Parsing Mean (ms) | Dedup Mean (ms) | Calc Mean (ms) | Policy Mean (ms) | Total Mean (ms) | Total Median (ms) | Total StdDev (ms) | Total P95 (ms) | Total P99 (ms) |
|---|---|---|---|---|---|---|---|---|---|
| `spring-petclinic` | 0.1389 | 0.0497 | 0.0000 | 0.0000 | 0.1886 | 0.0000 | 0.2386 | 0.5081 | 0.5569 |
| `juice-shop` | 0.1002 | 0.0250 | 0.0249 | 0.0000 | 0.1500 | 0.0000 | 0.2214 | 0.4999 | 0.5032 |
| `flask-realworld` | 0.5636 | 0.4878 | 0.0250 | 0.0000 | 1.0765 | 0.0000 | 2.7853 | 9.0468 | 9.7564 |
| `django-realworld` | 0.0514 | 0.0000 | 0.0249 | 0.0000 | 0.0764 | 0.0000 | 0.1781 | 0.5000 | 0.5019 |
| `golang-gin-realworld` | 0.1255 | 0.0248 | 0.0000 | 0.0000 | 0.1503 | 0.0000 | 0.2296 | 0.5046 | 0.5100 |
| `podinfo` | 0.0003 | 0.0247 | 0.0248 | 0.0000 | 0.0498 | 0.0000 | 0.1486 | 0.4948 | 0.4966 |

**Overall Mean In-Memory Evaluation Latency**: **$< 1.1\text{ ms}$** across all repositories.

---

## 12. Baseline Model Comparison

The table below shows decision outcomes across models for the same scanner evidence:

| Repository | MD-SRI Model G | Baseline 1 (Worst CVSS $\ge 9.0$) | Baseline 2 (CVSS Sum $\ge 25.0$) | Baseline 3 (Ind. Scanner Gates) | Baseline 4 (Sev Count $\ge 3$) | Baseline 5 (Equal Weight MD-SRI) |
|---|---|---|---|---|---|---|
| `spring-petclinic` | **PASS** (11.17 $\le$ 12.52) | **PASS** (8.00) | **BLOCK** (32.70) | **BLOCK** (1 High) | **PASS** (1 High) | **PASS** (11.72 $\le$ 12.52) |
| `juice-shop` | **BLOCK** (Veto + 67.03 $>$ 20.52) | **BLOCK** (9.80) | **BLOCK** (78.10) | **BLOCK** (3 Crit, 5 High) | **BLOCK** (8 Crit/High) | **BLOCK** (67.86 $>$ 20.52) |
| `flask-realworld` | **PASS** (3.75 $\le$ 10.60) | **PASS** (5.90) | **PASS** (14.70) | **PASS** (0 Crit/High) | **PASS** (0 Crit/High) | **PASS** (4.07 $\le$ 10.60) |
| `django-realworld` | **BLOCK** (11.50 $>$ 11.47) | **PASS** (8.00) | **PASS** (21.00) | **BLOCK** (2 High) | **PASS** (2 High) | **BLOCK** (12.17 $>$ 11.47) |
| `golang-gin-realworld` | **PASS** (3.60 $\le$ 10.66) | **PASS** (6.50) | **PASS** (12.00) | **PASS** (0 Crit/High) | **PASS** (0 Crit/High) | **PASS** (4.00 $\le$ 10.66) |
| `podinfo` | **PASS** (0.15 $\le$ 13.33) | **PASS** (2.00) | **PASS** (2.00) | **PASS** (0 Crit/High) | **PASS** (0 Crit/High) | **PASS** (0.17 $\le$ 13.33) |

### Analysis of Baseline Behaviors:
- **Baseline 2 (Raw CVSS Sum)** causes severe false blocking on medium/large projects (e.g. `spring-petclinic` blocked at 32.70 sum despite having only low-risk vulnerabilities and zero Critical findings).
- **Baseline 3 (Zero Tolerance Gates)** blocks enterprise repositories (`spring-petclinic`, `django-realworld`) for any single High finding without considering mitigation context or overall size.
- **Baseline 1 (Worst-Case CVSS)** fails to capture cumulative risk, passing `django-realworld` despite multiple unmitigated High vulnerabilities.
- **MD-SRI Model G** achieves balanced decision boundaries across all sizes without suffering from pipeline paralysis or security blindness.

---

## 13. Generated Research Artifacts

All validation artifacts are preserved in the repository:

1. `reproducibility/real_world_validation/outputs/real_world_results.csv` — Primary paper-ready results table.
2. `reproducibility/real_world_validation/outputs/verification.csv` — Mathematical verification oracle comparison records.
3. `reproducibility/real_world_validation/outputs/baseline_comparison.csv` — Model comparison across all 5 baselines.
4. `reproducibility/real_world_validation/outputs/error_validation.csv` — Results for all 10 error injection cases.
5. `reproducibility/real_world_validation/outputs/determinism_results.csv` — 10-iteration determinism log per repo.
6. `reproducibility/real_world_validation/outputs/performance_latency.csv` — Engine latency metrics (mean, median, stddev, P95, P99).
7. `reproducibility/real_world_validation/outputs/mdsri/` — Full machine-readable `EvaluationResult` JSON files.
8. `reproducibility/real_world_validation/outputs/normalized/` — Normalized finding records.
9. `reproducibility/real_world_validation/outputs/raw/` — Raw scanner output copies.

---

## 14. Limitations

1. **Local Scanner CLI Availability**: Scanners (SonarQube CLI, Dependency-Check CLI, Trivy CLI) were run in the server environment to generate the authentic reports; the local Windows workstation executes the validation harness and engine against these real artifacts.
2. **Container Image Immutability**: All real container images must be referenced with `@sha256:<digest>`. Mutable tags (`:latest`, `:v1.0`) trigger `EVALUATION_ERROR` by design to prevent image-spoofing in CI/CD pipelines.

---

## 15. Explicit Evidence Categorization

To maintain scientific integrity for Q1/Q2 journal review:
- **Real Scanner Evidence**: All findings and reports in `reproducibility/real_world_validation/reports/REAL_SCANNER_OUTPUT/` are authentic scanner outputs from real open-source repositories.
- **Synthetic Evidence**: The 500-build synthetic dataset in `reproducibility/data/builds/` is strictly isolated and used exclusively for the statistical sensitivity and ablation experiments in `reproducibility/experiments/`.
- **Controlled Experimental Evidence**: The baseline comparisons and property tests (`internal/evaluator/property_test.go`) represent controlled empirical validations of mathematical properties (Monotonicity, Non-negativity, Proposition 3).
- **Engine Benchmark Evidence**: The microsecond latency measurements represent in-memory Go engine performance on the local test workstation.

---

## 16. Reproducibility Instructions

To reproduce this validation audit from scratch:

```powershell
# 1. Run Parser Regression Tests
go test -v ./internal/parser -run TestRealWorld

# 2. Execute Real-World Validation Engine
cd reproducibility/real_world_validation/scripts
go run validate_real_world.go

# 3. (Optional) Run Independent Python Verification Oracle
python verify_math.py

# 4. Master Reproduction Script
.\run_all.ps1
```
