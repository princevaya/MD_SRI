# PowerShell script to verify or execute OWASP Dependency-Check reports
param (
    [string]$RepoId = "spring-petclinic",
    [string]$ReportsBase = "../reports/REAL_SCANNER_OUTPUT"
)

$DepReport = "$ReportsBase/$RepoId/dependency.json"
Write-Host "Verifying Dependency-Check report for $RepoId at $DepReport..." -ForegroundColor Cyan
if (Test-Path $DepReport) {
    Write-Host "Dependency-Check report verified: $DepReport" -ForegroundColor Green
} else {
    Write-Host "Dependency-Check report missing: $DepReport" -ForegroundColor Red
}
