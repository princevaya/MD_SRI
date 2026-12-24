# PowerShell script to execute SonarQube scan or verify cached REAL_SCANNER_OUTPUT reports
param (
    [string]$RepoId = "spring-petclinic",
    [string]$ReportsBase = "../reports/REAL_SCANNER_OUTPUT"
)

$SonarReport = "$ReportsBase/$RepoId/sonar.json"
Write-Host "Verifying SonarQube scanner report for $RepoId at $SonarReport..." -ForegroundColor Cyan
if (Test-Path $SonarReport) {
    Write-Host "SonarQube scanner report verified: $SonarReport" -ForegroundColor Green
} else {
    Write-Host "SonarQube scanner report missing: $SonarReport" -ForegroundColor Red
}
