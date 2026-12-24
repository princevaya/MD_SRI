# PowerShell script to execute MD-SRI engine on real repositories
param (
    [string]$ConfigPath = "../configs/validation.yaml"
)

Write-Host "Running MD-SRI Real Repository Validation Engine..." -ForegroundColor Cyan
go run validate_real_world.go
if ($LASTEXITCODE -ne 0) {
    Write-Host "Execution failed." -ForegroundColor Red
    Exit 1
}
Write-Host "MD-SRI validation execution completed successfully." -ForegroundColor Green
