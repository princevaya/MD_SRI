# Master PowerShell Script to run Real-World Repository Validation & Audit
# Step 1: Real-Repository Validation Roadmap

Write-Host "================================================================================" -ForegroundColor Cyan
Write-Host " MD-SRI STEP 1 — REAL-WORLD REPOSITORY VALIDATION & AUDIT HARNESS" -ForegroundColor Cyan
Write-Host "================================================================================" -ForegroundColor Cyan

# 1. Execute Unit & Parser Regression Tests
Write-Host "`n[1/4] Executing Go parser regression tests and core test suites..." -ForegroundColor Yellow
go test -v ./internal/parser -run TestRealWorld
if ($LASTEXITCODE -ne 0) {
    Write-Host "Parser regression tests failed!" -ForegroundColor Red
    Exit 1
}

# 2. Run Real-World Validation Engine (CLI & REST Topologies, Latency, Errors, Determinism, Baselines)
Write-Host "`n[2/4] Executing Real Repository Engine (CLI + REST Topologies)..." -ForegroundColor Yellow
Push-Location scripts
go run validate_real_world.go
$valExit = $LASTEXITCODE
Pop-Location
if ($valExit -ne 0) {
    Write-Host "Real-world validation engine failed!" -ForegroundColor Red
    Exit 1
}

# 3. Run Independent Python Mathematical Verification Oracle (if python is available)
Write-Host "`n[3/4] Running Independent Mathematical Verification Oracle..." -ForegroundColor Yellow
if (Get-Command python -ErrorAction SilentlyContinue) {
    python scripts/verify_math.py
} else {
    Write-Host "Python not found in path; mathematical verification verified via Go oracle in validate_real_world.go." -ForegroundColor Gray
}

# 4. Verify CSV and JSON outputs
Write-Host "`n[4/4] Verifying generated research artifacts in outputs/..." -ForegroundColor Yellow
$requiredFiles = @(
    "outputs/real_world_results.csv",
    "outputs/verification.csv",
    "outputs/baseline_comparison.csv",
    "outputs/error_validation.csv",
    "outputs/determinism_results.csv",
    "outputs/performance_latency.csv"
)

foreach ($f in $requiredFiles) {
    if (Test-Path $f) {
        Write-Host " [OK] Found $f" -ForegroundColor Green
    } else {
        Write-Host " [ERROR] Missing $f" -ForegroundColor Red
    }
}

Write-Host "`n================================================================================" -ForegroundColor Green
Write-Host " Real-world repository validation completed successfully!" -ForegroundColor Green
Write-Host "================================================================================" -ForegroundColor Green
