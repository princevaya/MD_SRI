# PowerShell script to verify or execute Trivy container reports
param (
    [string]$RepoId = "spring-petclinic",
    [string]$ReportsBase = "../reports/REAL_SCANNER_OUTPUT"
)

$TrivyReport = "$ReportsBase/$RepoId/trivy.json"
Write-Host "Verifying Trivy container report for $RepoId at $TrivyReport..." -ForegroundColor Cyan
if (Test-Path $TrivyReport) {
    Write-Host "Trivy report verified: $TrivyReport" -ForegroundColor Green
} else {
    Write-Host "Trivy report missing: $TrivyReport" -ForegroundColor Red
}
