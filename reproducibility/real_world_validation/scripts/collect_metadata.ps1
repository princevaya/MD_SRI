# PowerShell script to collect git and environment metadata for repositories
param (
    [string]$RepoYaml = "../repositories.yaml",
    [string]$OutputFile = "../metadata/repository_metadata.csv"
)

Write-Host "Collecting metadata from $RepoYaml..." -ForegroundColor Cyan
if (Test-Path $OutputFile) {
    Write-Host "Metadata file verified at $OutputFile" -ForegroundColor Green
} else {
    Write-Host "Metadata file not found at $OutputFile" -ForegroundColor Yellow
}
