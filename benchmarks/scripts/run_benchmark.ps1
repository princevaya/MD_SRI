param(
    [string]$Environment = "production",
    [string]$ConfigPath = "benchmarks/config/benchmark.yaml",
    [string]$ReportsRoot = "reproducibility/real_world_validation/reports/REAL_SCANNER_OUTPUT",
    [string]$ResultsDir = "benchmarks/results",
    [switch]$SmokeTest
)

$ErrorActionPreference = "Stop"

New-Item -ItemType Directory -Force -Path $ResultsDir | Out-Null
$tempDb = Join-Path $ResultsDir "benchmark_temp.db"
$tempOut = Join-Path $ResultsDir "last_eval.json"

if ($SmokeTest) {
    Write-Host "Running offline smoke test using sample fixtures (NOT real-world results)..."
    $env:MDSRI_DATA_SOURCE = "demo"
    go run ./cmd evaluate `
        --env $Environment `
        --config $ConfigPath `
        --project "benchmark-smoke-fixture" `
        --sonar "benchmarks/fixtures/sample-sonar.json" `
        --dependency "benchmarks/fixtures/sample-dependency.json" `
        --trivy "benchmarks/fixtures/sample-trivy.json" `
        --db $tempDb `
        --out $tempOut
    Write-Host "Smoke test exit code: $LASTEXITCODE"
    exit 0
}

if (-not (Test-Path $ReportsRoot)) {
    Write-Error "Reports root not found: $ReportsRoot"
    exit 1
}

$csvPath = Join-Path $ResultsDir "benchmark_results.csv"
"repository_id,evaluation_date,sast_status,sca_status,container_status,critical,high,medium,low,overall_score,threshold,decision,execution_time_ms,data_source" | Set-Content $csvPath

$env:MDSRI_DATA_SOURCE = "real"
$repos = Get-ChildItem -Directory $ReportsRoot
foreach ($repo in $repos) {
    $sonar = Join-Path $repo.FullName "sonar.json"
    $dep = Join-Path $repo.FullName "dependency.json"
    $trivy = Join-Path $repo.FullName "trivy.json"

    $args = @("run", "./cmd", "evaluate", "--env", $Environment, "--config", $ConfigPath, "--project", $repo.Name, "--repository", $repo.Name, "--db", $tempDb, "--out", $tempOut)
    if (Test-Path $sonar) { $args += @("--sonar", $sonar) }
    if (Test-Path $dep) { $args += @("--dependency", $dep) }
    if (Test-Path $trivy) { $args += @("--trivy", $trivy) }

    & go @args | Out-Null
    if (Test-Path $tempOut) {
        $eval = Get-Content $tempOut | ConvertFrom-Json
        $row = "{0},{1},{2},{3},{4},{5},{6},{7},{8},{9},{10},{11},{12},real" -f `
            $repo.Name, (Get-Date -Format "o"), `
            $eval.scan_status.sast, $eval.scan_status.sca, $eval.scan_status.container, `
            $eval.metrics.counts.critical, $eval.metrics.counts.high, $eval.metrics.counts.medium, $eval.metrics.counts.low, `
            $eval.overall_score, $eval.threshold, $eval.decision, $eval.execution_time_ms
        Add-Content $csvPath $row
    }
}

Write-Host "Benchmark complete. Results written to $csvPath"
