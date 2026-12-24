# MD-SRI Master Reproduction Script
# Run this script on Windows (PowerShell) to reproduce all experiments, tests, and Q1 artifacts.

Write-Host "======================================================================" -ForegroundColor Cyan
Write-Host " MD-SRI MASTER REPRODUCTION & VALIDATION HARNESS" -ForegroundColor Cyan
Write-Host "======================================================================" -ForegroundColor Cyan

# 1. Execute Production and Unit Tests
Write-Host "`n[1/7] Executing full package test suite..." -ForegroundColor Yellow
go test -v ./...
if ($LASTEXITCODE -ne 0) {
    Write-Host "Error: Test suite execution failed." -ForegroundColor Red
    Exit 1
}

# 2. Run Property-based Tests
Write-Host "`n[2/7] Running quick-check mathematical invariant property tests..." -ForegroundColor Yellow
go test -v ./internal/evaluator -run TestProperty_
if ($LASTEXITCODE -ne 0) {
    Write-Host "Error: Property-based tests failed." -ForegroundColor Red
    Exit 1
}

# 3. Generate 500 Deterministic balanced builds dataset
Write-Host "`n[3/7] Launching deterministic build generator (Balanced Corpus)..." -ForegroundColor Yellow
go run reproducibility/experiments/generator/generator.go
if ($LASTEXITCODE -ne 0) {
    Write-Host "Error: Dataset generation failed." -ForegroundColor Red
    Exit 1
}

# 4. Run Scale Invariance & Density Experiments
Write-Host "`n[4/7] Running Experiment A, Experiment B, and Calibration Sensitivity studies..." -ForegroundColor Yellow
go run reproducibility/experiments/scale_study/scale_study.go
if ($LASTEXITCODE -ne 0) {
    Write-Host "Error: Scale experiments failed." -ForegroundColor Red
    Exit 1
}

# 5. Run Security Veto Preservation Checks
Write-Host "`n[5/7] Verifying scale-invariance of critical veto policies..." -ForegroundColor Yellow
go run reproducibility/experiments/security_preservation/preservation.go
if ($LASTEXITCODE -ne 0) {
    Write-Host "Error: Veto preservation checks failed." -ForegroundColor Red
    Exit 1
}

# 6. Run Deduplication Efficacy Checks
Write-Host "`n[6/7] Evaluating deduplication and category attribution metrics..." -ForegroundColor Yellow
go run reproducibility/experiments/dedup_effectiveness/dedup_check.go
if ($LASTEXITCODE -ne 0) {
    Write-Host "Error: Deduplication effectiveness checks failed." -ForegroundColor Red
    Exit 1
}

# 7. Run Full Evaluation & Statistical significance tests
Write-Host "`n[7/7] Evaluating 500 builds & executing McNemar statistical analysis..." -ForegroundColor Yellow
go run reproducibility/experiments/evaluate_all.go
if ($LASTEXITCODE -ne 0) {
    Write-Host "Error: Full evaluation study failed." -ForegroundColor Red
    Exit 1
}

# 8. Run Performance Benchmarks
Write-Host "`n[8/7] Running latency & linear regression benchmarks (100 to 100K findings)..." -ForegroundColor Yellow
go run reproducibility/experiments/performance/benchmark.go
if ($LASTEXITCODE -ne 0) {
    Write-Host "Error: Performance benchmarking failed." -ForegroundColor Red
    Exit 1
}

Write-Host "`n======================================================================" -ForegroundColor Green
Write-Host " SUCCESS: All experiments executed and Q1 reports generated!" -ForegroundColor Green
Write-Host " Results are stored in reproducibility/experiments/ and conversation artifacts." -ForegroundColor Green
Write-Host "======================================================================" -ForegroundColor Green
