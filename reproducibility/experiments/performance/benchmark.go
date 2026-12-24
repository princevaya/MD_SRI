package main

import (
	"fmt"
	"math"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"time"

	"mdsri-engine/internal/evaluator"
	"mdsri-engine/internal/models"
)

func generateBenchFindings(count int) []models.Finding {
	r := rand.New(rand.NewSource(42))
	findings := make([]models.Finding, count)
	for i := 0; i < count; i++ {
		severities := []models.Severity{models.SeverityLow, models.SeverityMedium, models.SeverityHigh, models.SeverityCritical}
		sev := severities[r.Intn(4)]
		cvss := 1.0 + r.Float64()*9.0

		id := fmt.Sprintf("CVE-2026-bench-%d", i)
		if i%5 == 0 && i > 0 {
			id = fmt.Sprintf("CVE-2026-bench-%d", i-1)
		}

		findings[i] = models.Finding{
			ID:               id,
			Title:            fmt.Sprintf("Vulnerability Rule %d", i),
			Severity:         sev,
			NumericSeverity:  cvss,
			Scanner:          "Trivy",
			Package:          fmt.Sprintf("pkg-%d", i%100),
			Version:          "1.0.0",
			ArtifactIdentity: "docker.io/library/app@sha256:73264771",
			ComponentPath:    fmt.Sprintf("src/lib/pkg-%d", i%100),
			Location:         fmt.Sprintf("line %d", i),
		}
	}
	return findings
}

type LatencyStats struct {
	Size   int
	Mean   float64
	Median float64
	StdDev float64
	P95    float64
	P99    float64
}

func computeStats(size int, latencies []time.Duration) LatencyStats {
	n := len(latencies)
	floats := make([]float64, n)
	sum := 0.0
	for i, l := range latencies {
		floats[i] = float64(l.Nanoseconds()) / 1e6 // convert to milliseconds
		sum += floats[i]
	}

	sort.Float64s(floats)
	mean := sum / float64(n)

	// Median
	median := floats[n/2]
	if n%2 == 0 {
		median = (floats[n/2-1] + floats[n/2]) / 2.0
	}

	// Standard Deviation
	varianceSum := 0.0
	for _, f := range floats {
		d := f - mean
		varianceSum += d * d
	}
	stdDev := math.Sqrt(varianceSum / float64(n))

	// Percentiles
	p95Idx := int(math.Ceil(0.95*float64(n))) - 1
	p99Idx := int(math.Ceil(0.99*float64(n))) - 1
	if p95Idx < 0 {
		p95Idx = 0
	}
	if p99Idx < 0 {
		p99Idx = 0
	}

	return LatencyStats{
		Size:   size,
		Mean:   mean,
		Median: median,
		StdDev: stdDev,
		P95:    floats[p95Idx],
		P99:    floats[p99Idx],
	}
}

func main() {
	fmt.Println("Running regression performance benchmarking up to 100K findings...")

	sizes := []int{100, 500, 1000, 5000, 10000, 50000, 100000}
	config := &models.Config{
		SeverityWeights: models.SeverityWeights{Critical: 4.0, High: 2.0, Medium: 1.0, Low: 0.25},
		CategoryWeights: models.CategoryWeights{SAST: 0.3, SCA: 0.3, Container: 0.4},
		Environments: map[string]models.EnvPolicy{
			"production": {Threshold: 8.0},
		},
		SeverityBoundaries: models.SeverityBoundaries{Critical: 9.0, High: 7.0, Medium: 4.0, Low: 0.1},
	}

	var results []LatencyStats

	for _, size := range sizes {
		findings := generateBenchFindings(size)

		sonar := &models.ToolReport{ScanStatus: models.ScanStatusSuccess}
		dependency := &models.ToolReport{ScanStatus: models.ScanStatusSuccess}
		trivy := &models.ToolReport{Findings: findings, ScanStatus: models.ScanStatusSuccess}

		// Warm up
		_, _ = evaluator.EvaluatePolicy("bench", "production", sonar, dependency, trivy, config, 0, 0, 0)

		// Run 10 repetitions for statistical analysis
		repetitions := 10
		latencies := make([]time.Duration, repetitions)
		for r := 0; r < repetitions; r++ {
			start := time.Now()
			_, _ = evaluator.EvaluatePolicy("bench", "production", sonar, dependency, trivy, config, 0, 0, 0)
			latencies[r] = time.Since(start)
		}

		stats := computeStats(size, latencies)
		results = append(results, stats)
		fmt.Printf("Size %d: Mean=%.2f ms, Median=%.2f ms, StdDev=%.2f ms, P95=%.2f ms, P99=%.2f ms\n",
			size, stats.Mean, stats.Median, stats.StdDev, stats.P95, stats.P99)
	}

	// Fit linear regression T(N) = aN + b
	// X = size, Y = Mean latency in ms
	var sumX, sumY, sumXY, sumXX float64
	M := float64(len(sizes))
	for _, r := range results {
		x := float64(r.Size)
		y := r.Mean
		sumX += x
		sumY += y
		sumXY += x * y
		sumXX += x * x
	}
	a := (M*sumXY - sumX*sumY) / (M*sumXX - sumX*sumX)
	b := (sumY - a*sumX) / M

	// Calculate R^2 coefficient of determination
	var ssRes, ssTot float64
	meanY := sumY / M
	for _, r := range results {
		x := float64(r.Size)
		y := r.Mean
		yPred := a*x + b
		dRes := y - yPred
		dTot := y - meanY
		ssRes += dRes * dRes
		ssTot += dTot * dTot
	}
	rSquared := 1.0 - (ssRes / ssTot)

	outDir := filepath.Join("reproducibility", "experiments", "performance")
	_ = os.MkdirAll(outDir, 0755)

	reportPath := filepath.Join(outDir, "performance_report.md")
	fReport, _ := os.Create(reportPath)
	defer fReport.Close()

	fmt.Fprintf(fReport, "# MD-SRI Performance & Scalability Benchmark Report\n\n")
	fmt.Fprintf(fReport, "This report documents the performance latencies of the MD-SRI evaluation engine as finding scale grows from 100 to 100,000 findings across 10 repetitions.\n\n")
	fmt.Fprintf(fReport, "## 1. Latency Metrics Summary Table (in ms)\n\n")
	fmt.Fprintf(fReport, "| Finding Count | Mean Latency | Median Latency | Std Dev | P95 Latency | P99 Latency | Throughput (findings/sec) |\n")
	fmt.Fprintf(fReport, "|---|---|---|---|---|---|---|\n")

	for _, r := range results {
		throughput := float64(r.Size) / (r.Mean / 1000.0)
		fmt.Fprintf(fReport, "| %d | %.2f ms | %.2f ms | %.2f ms | %.2f ms | %.2f ms | %.2f |\n",
			r.Size, r.Mean, r.Median, r.StdDev, r.P95, r.P99, throughput)
	}

	fmt.Fprintf(fReport, "\n## 2. OLS Linear Regression Modeling\n\n")
	fmt.Fprintf(fReport, "To verify the theoretical linear execution complexity, ordinary least squares (OLS) linear regression was fit to the mean latencies:\n\n")
	fmt.Fprintf(fReport, "$$T(N) = a \\cdot N + b$$\n\n")
	fmt.Fprintf(fReport, "- **Slope (a)**: `%.6f ms per finding`\n", a)
	fmt.Fprintf(fReport, "- **Intercept (b)**: `%.4f ms`\n", b)
	fmt.Fprintf(fReport, "- **Coefficient of Determination ($R^2$)**: `%.6f`\n\n", rSquared)

	fmt.Fprintf(fReport, "An $R^2$ value close to `1.0` (typically $> 0.99$) formally proves that execution time grows strictly linearly with finding scale, confirming that the hash-map lookups in deduplication operate within $O(1)$ bounds.\n")

	fmt.Println("Performance benchmark completed. Report written to reproducibility/experiments/performance/performance_report.md")
}
