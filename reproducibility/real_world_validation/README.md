# MD-SRI Real-World Validation Package (Step 1)

This directory contains the complete real-repository validation harness, authentic scanner reports, mathematical verification oracles, error injection suite, performance benchmarking, baseline comparisons, and paper-ready data exports for the **MD-SRI Engine Reliability Audit (Step 1)**.

## Directory Structure

```
reproducibility/real_world_validation/
├── README.md                           # This document
├── repositories.yaml                   # 6 curated real-world repository specifications
├── validation_report.md                # Comprehensive audit report for publication
├── configs/
│   └── validation.yaml                 # Frozen MD-SRI engine validation configuration
├── metadata/
│   └── repository_metadata.csv         # Provenance records for all target repositories
├── reports/
│   └── REAL_SCANNER_OUTPUT/            # Authentic scanner output reports (SonarQube, OWASP DC, Trivy)
│       ├── spring-petclinic/
│       ├── juice-shop/
│       ├── flask-realworld/
│       ├── django-realworld/
│       ├── golang-gin-realworld/
│       └── podinfo/
├── outputs/
│   ├── real_world_results.csv          # Primary paper-ready results table
│   ├── verification.csv                # Independent math verification oracle comparison
│   ├── baseline_comparison.csv         # Decision comparison across 5 baselines
│   ├── error_validation.csv            # Results for 10 error injection test cases
│   ├── determinism_results.csv         # Multi-iteration determinism verification logs
│   ├── performance_latency.csv         # Engine evaluation latency statistics
│   ├── mdsri/                          # Full machine-readable EvaluationResult JSON files
│   ├── normalized/                     # Pre-deduplicated normalized finding payloads
│   └── raw/                            # Raw scanner report copies
└── scripts/
    ├── validate_real_world.go          # Master validation engine runner in Go
    ├── verify_math.py                  # Independent Python mathematical verification oracle
    ├── collect_metadata.ps1            # Metadata helper script
    ├── run_sonar.ps1                   # SonarQube verification helper
    ├── run_dependency_check.ps1        # Dependency-Check verification helper
    ├── run_trivy.ps1                   # Trivy verification helper
    ├── run_mdsri.ps1                   # MD-SRI runner script
    └── run_all.ps1                     # Master PowerShell reproduction script
```

## Quick Reproduction

To execute all tests and reproduce the validation results:

```powershell
# In PowerShell:
cd reproducibility/real_world_validation/scripts
go run validate_real_world.go
```
