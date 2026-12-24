package evaluator

import (
	"fmt"
	"math"
	"math/rand"
	"testing"
	"testing/quick"

	"mdsri-engine/internal/calculator"
	"mdsri-engine/internal/models"
)

// Helper to generate a random finding severity and CVSS score
func generateRandomFinding(r *rand.Rand) models.Finding {
	severities := []models.Severity{models.SeverityLow, models.SeverityMedium, models.SeverityHigh, models.SeverityCritical}
	sev := severities[r.Intn(len(severities))]

	var cvss float64
	switch sev {
	case models.SeverityLow:
		cvss = 0.1 + r.Float64()*3.9
	case models.SeverityMedium:
		cvss = 4.0 + r.Float64()*2.9
	case models.SeverityHigh:
		cvss = 7.0 + r.Float64()*1.9
	case models.SeverityCritical:
		cvss = 9.0 + r.Float64()*1.0
	}

	return models.Finding{
		ID:              fmt.Sprintf("CVE-2026-prop-%d", r.Int63()),
		Severity:        sev,
		NumericSeverity: cvss,
		Scanner:         "Trivy",
		Package:         "lodash",
		Version:         "4.17.21",
	}
}

func getTestConfig() *models.Config {
	return &models.Config{
		SeverityWeights: models.SeverityWeights{Critical: 4.0, High: 2.0, Medium: 1.0, Low: 0.25},
		CategoryWeights: models.CategoryWeights{SAST: 0.3, SCA: 0.3, Container: 0.4},
		Environments: map[string]models.EnvPolicy{
			"production": {Threshold: 8.0},
		},
		SeverityBoundaries: models.SeverityBoundaries{Critical: 9.0, High: 7.0, Medium: 4.0, Low: 0.1},
	}
}

// Property 1: Non-negativity (Score is always >= 0)
func TestProperty_NonNegativity(t *testing.T) {
	config := getTestConfig()
	f := func(seed int64) bool {
		r := rand.New(rand.NewSource(seed))
		findingsCount := r.Intn(20)
		var findings []models.Finding
		for i := 0; i < findingsCount; i++ {
			findings = append(findings, generateRandomFinding(r))
		}
		report := &models.ToolReport{Findings: findings, ScanStatus: models.ScanStatusSuccess}
		score := calculator.CalculateToolScore(report, config.SeverityWeights)
		return score >= 0.0 && !math.IsNaN(score) && !math.IsInf(score, 0)
	}

	if err := quick.Check(f, nil); err != nil {
		t.Error(err)
	}
}

// Property 2: Monotonicity (F1 subset of F2 -> score(F1) <= score(F2))
func TestProperty_Monotonicity(t *testing.T) {
	config := getTestConfig()
	f := func(seed int64) bool {
		r := rand.New(rand.NewSource(seed))
		findingsCount := r.Intn(20) + 1
		var f1 []models.Finding
		for i := 0; i < findingsCount; i++ {
			f1 = append(f1, generateRandomFinding(r))
		}
		// F2 is F1 + extra random finding
		f2 := make([]models.Finding, len(f1))
		copy(f2, f1)
		f2 = append(f2, generateRandomFinding(r))

		r1 := &models.ToolReport{Findings: f1, ScanStatus: models.ScanStatusSuccess}
		r2 := &models.ToolReport{Findings: f2, ScanStatus: models.ScanStatusSuccess}

		score1 := calculator.CalculateToolScore(r1, config.SeverityWeights)
		score2 := calculator.CalculateToolScore(r2, config.SeverityWeights)

		return score1 <= score2
	}

	if err := quick.Check(f, nil); err != nil {
		t.Error(err)
	}
}

// Property 3: Boundary Limits
func TestProperty_BoundaryLimits(t *testing.T) {
	config := getTestConfig()
	f := func(seed int64) bool {
		r := rand.New(rand.NewSource(seed))
		findingsCount := r.Intn(10) + 1
		var findings []models.Finding
		for i := 0; i < findingsCount; i++ {
			findings = append(findings, generateRandomFinding(r))
		}
		report := &models.ToolReport{Findings: findings, ScanStatus: models.ScanStatusSuccess}
		score := calculator.CalculateToolScore(report, config.SeverityWeights)

		// Maximum theoretical score limit: count * max_CVSS (10.0) * max_weight (4.0)
		maxLimit := float64(findingsCount) * 10.0 * 4.0
		return score <= maxLimit
	}

	if err := quick.Check(f, nil); err != nil {
		t.Error(err)
	}
}

// Property 4: Veto Dominance
func TestProperty_VetoDominance(t *testing.T) {
	config := getTestConfig()
	config.VetoPolicies.VetoOnCritical = true

	f := func(seed int64) bool {
		// Generate report with at least 1 critical finding to trigger veto
		critFinding := models.Finding{Severity: models.SeverityCritical, NumericSeverity: 9.5}
		sonar := &models.ToolReport{Findings: []models.Finding{critFinding}, ScanStatus: models.ScanStatusSuccess}
		dep := &models.ToolReport{ScanStatus: models.ScanStatusSuccess}
		trivy := &models.ToolReport{ScanStatus: models.ScanStatusSuccess}

		// Use very high environment threshold (e.g. 1000.0) that should easily pass under threshold rules
		config.Environments["production"] = models.EnvPolicy{Threshold: 1000.0}

		result, err := EvaluatePolicy("TestProject", "production", sonar, dep, trivy, config, 0, 0, 0)
		if err != nil {
			return false
		}
		// Veto must dominate -> decision must be BLOCK
		return result.Decision == "BLOCK" && result.VetoTriggered
	}

	if err := quick.Check(f, nil); err != nil {
		t.Error(err)
	}
}

// Property 5: Empty Scan Safety
func TestProperty_EmptyScanSafety(t *testing.T) {
	config := getTestConfig()
	sonar := &models.ToolReport{ScanStatus: models.ScanStatusEmptyValidReport}
	dep := &models.ToolReport{ScanStatus: models.ScanStatusEmptyValidReport}
	trivy := &models.ToolReport{ScanStatus: models.ScanStatusEmptyValidReport}

	result, err := EvaluatePolicy("TestProject", "production", sonar, dep, trivy, config, 0, 0, 0)
	if err != nil {
		t.Fatalf("EvaluatePolicy failed: %v", err)
	}

	if result.OverallScore != 0.0 {
		t.Errorf("Expected score of 0.0 for empty reports, got %f", result.OverallScore)
	}
	if result.Decision != "PASS" {
		t.Errorf("Expected PASS decision for empty reports, got %s", result.Decision)
	}
}

// Property 6: Multiplier Bounds
func TestProperty_MultiplierBounds(t *testing.T) {
	config := getTestConfig()
	f := func(seed int64) bool {
		r := rand.New(rand.NewSource(seed))
		finding := generateRandomFinding(r)
		report := &models.ToolReport{Findings: []models.Finding{finding}, ScanStatus: models.ScanStatusSuccess}
		score := calculator.CalculateToolScore(report, config.SeverityWeights)

		var mult float64
		switch finding.Severity {
		case models.SeverityCritical:
			mult = config.SeverityWeights.Critical
		case models.SeverityHigh:
			mult = config.SeverityWeights.High
		case models.SeverityMedium:
			mult = config.SeverityWeights.Medium
		case models.SeverityLow:
			mult = config.SeverityWeights.Low
		}
		expectedScore := finding.NumericSeverity * mult
		return math.Abs(score-expectedScore) < 0.0001
	}

	if err := quick.Check(f, nil); err != nil {
		t.Error(err)
	}
}

// Property 7: Deduplication Invariance
func TestProperty_DeduplicationInvariance(t *testing.T) {
	config := getTestConfig()
	f := func(seed int64) bool {
		r := rand.New(rand.NewSource(seed))
		finding := generateRandomFinding(r)

		sonar1 := &models.ToolReport{Findings: []models.Finding{finding}, ScanStatus: models.ScanStatusSuccess}
		dep1 := &models.ToolReport{ScanStatus: models.ScanStatusSuccess}
		trivy1 := &models.ToolReport{ScanStatus: models.ScanStatusSuccess}

		// Create duplicated reports
		sonar2 := &models.ToolReport{Findings: []models.Finding{finding}, ScanStatus: models.ScanStatusSuccess}
		dep2 := &models.ToolReport{Findings: []models.Finding{finding}, ScanStatus: models.ScanStatusSuccess} // duplicate finding in SCA scan
		trivy2 := &models.ToolReport{ScanStatus: models.ScanStatusSuccess}

		res1, _ := EvaluatePolicy("P1", "production", sonar1, dep1, trivy1, config, 0, 0, 0)
		res2, _ := EvaluatePolicy("P2", "production", sonar2, dep2, trivy2, config, 0, 0, 0)

		// Deduplication should ensure the score does not increase
		return res2.OverallScore == res1.OverallScore
	}

	if err := quick.Check(f, nil); err != nil {
		t.Error(err)
	}
}

// Property 8: Category Isolation
func TestProperty_CategoryIsolation(t *testing.T) {
	config := getTestConfig()
	f := func(seed int64) bool {
		r := rand.New(rand.NewSource(seed))
		fSCA := generateRandomFinding(r)
		fSCA.Scanner = "OWASP Dependency Check"

		sonar1 := &models.ToolReport{ScanStatus: models.ScanStatusSuccess}
		dep1 := &models.ToolReport{Findings: []models.Finding{fSCA}, ScanStatus: models.ScanStatusSuccess}
		trivy1 := &models.ToolReport{ScanStatus: models.ScanStatusSuccess}

		// Add SAST findings to sonar
		fSAST := generateRandomFinding(r)
		fSAST.Scanner = "SonarQube"
		sonar2 := &models.ToolReport{Findings: []models.Finding{fSAST}, ScanStatus: models.ScanStatusSuccess}
		dep2 := &models.ToolReport{Findings: []models.Finding{fSCA}, ScanStatus: models.ScanStatusSuccess}
		trivy2 := &models.ToolReport{ScanStatus: models.ScanStatusSuccess}

		res1, _ := EvaluatePolicy("P1", "production", sonar1, dep1, trivy1, config, 0, 0, 0)
		res2, _ := EvaluatePolicy("P2", "production", sonar2, dep2, trivy2, config, 0, 0, 0)

		// Category isolation: SCA score must remain identical
		return res1.CalculationDetails.SCAScore == res2.CalculationDetails.SCAScore
	}

	if err := quick.Check(f, nil); err != nil {
		t.Error(err)
	}
}

// Property 9: Threshold Consistency
func TestProperty_ThresholdConsistency(t *testing.T) {
	config := getTestConfig()
	f := func(seed int64) bool {
		r := rand.New(rand.NewSource(seed))
		findingsCount := r.Intn(10) + 1
		var findings []models.Finding
		for i := 0; i < findingsCount; i++ {
			findings = append(findings, generateRandomFinding(r))
		}
		sonar := &models.ToolReport{Findings: findings, ScanStatus: models.ScanStatusSuccess}
		dep := &models.ToolReport{ScanStatus: models.ScanStatusSuccess}
		trivy := &models.ToolReport{ScanStatus: models.ScanStatusSuccess}

		// Evaluate under T1 = 5.0
		config.Environments["production"] = models.EnvPolicy{Threshold: 5.0}
		res1, _ := EvaluatePolicy("P1", "production", sonar, dep, trivy, config, 0, 0, 0)

		// Evaluate under T2 = 15.0
		config.Environments["production"] = models.EnvPolicy{Threshold: 15.0}
		res2, _ := EvaluatePolicy("P2", "production", sonar, dep, trivy, config, 0, 0, 0)

		// If T1 passes, T2 must pass. If T2 blocks, T1 must block.
		if res1.Decision == "PASS" && res2.Decision != "PASS" {
			return false
		}
		if res2.Decision == "BLOCK" && res1.Decision != "BLOCK" {
			return false
		}
		return true
	}

	if err := quick.Check(f, nil); err != nil {
		t.Error(err)
	}
}
