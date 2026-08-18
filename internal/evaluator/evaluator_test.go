package evaluator

import (
	"strings"
	"testing"

	"mdsri-engine/internal/models"
)

func getMockConfig() *models.Config {
	return &models.Config{
		SeverityWeights: models.SeverityWeights{
			Critical: 4.0,
			High:     2.0,
			Medium:   1.0,
			Low:      0.25,
		},
		CategoryWeights: models.CategoryWeights{
			SAST:      0.30,
			SCA:       0.30,
			Container: 0.40,
		},
		Environments: map[string]models.EnvPolicy{
			"production": {Threshold: 8.0},
			"testing":    {Threshold: 15.0},
		},
		VetoPolicies: models.VetoPolicies{
			VetoOnCritical: true,
			VetoOnHigh:     false,
		},
		SeverityBoundaries: models.SeverityBoundaries{
			Critical: 9.0,
			High:     7.0,
			Medium:   4.0,
			Low:      0.1,
		},
		DefaultNumericSeverities: models.DefaultNumericSeverities{
			Critical: 9.5,
			High:     8.0,
			Medium:   5.5,
			Low:      2.0,
		},
		RequiredScanDimensions: []string{"sast", "sca", "container"},
	}
}

func TestEvaluatePolicy_Pass(t *testing.T) {
	config := getMockConfig()

	// Sonar: 1 High finding (numeric 8.0) -> raw score 8.0 * 2.0 = 16.0. Counts: High 1
	sonar := &models.ToolReport{
		ToolName:   "SonarQube",
		Category:   "SAST",
		ScanStatus: models.ScanStatusSuccess,
		Counts: models.SeverityCounts{
			High: 1,
		},
		Findings: []models.Finding{
			{Severity: models.SeverityHigh, NumericSeverity: 8.0},
		},
	}

	// Dependency: 2 Medium findings (numeric 6.0) -> raw score 2 * 6.0 * 1.0 = 12.0. Counts: Med 2
	dependency := &models.ToolReport{
		ToolName:   "DependencyCheck",
		Category:   "SCA",
		ScanStatus: models.ScanStatusSuccess,
		Counts: models.SeverityCounts{
			Medium: 2,
		},
		Findings: []models.Finding{
			{Severity: models.SeverityMedium, NumericSeverity: 6.0},
			{Severity: models.SeverityMedium, NumericSeverity: 6.0},
		},
	}

	// Trivy: 4 Low findings (numeric 2.0) -> raw score 4 * 2.0 * 0.25 = 2.0. Counts: Low 4
	trivy := &models.ToolReport{
		ToolName:   "Trivy",
		Category:   "Container",
		ScanStatus: models.ScanStatusSuccess,
		Counts: models.SeverityCounts{
			Low: 4,
		},
		Findings: []models.Finding{
			{Severity: models.SeverityLow, NumericSeverity: 2.0},
			{Severity: models.SeverityLow, NumericSeverity: 2.0},
			{Severity: models.SeverityLow, NumericSeverity: 2.0},
			{Severity: models.SeverityLow, NumericSeverity: 2.0},
		},
	}

	// SASTScore = 16.0, SCAScore = 12.0, ContainerScore = 2.0
	// MD-SRI: (16.0 * 0.3) + (12.0 * 0.3) + (2.0 * 0.4) = 4.8 + 3.6 + 0.8 = 9.2
	// Wait, production threshold is 8.0, so this would block!
	// Let's use env "testing" which has threshold 15.0 -> 9.2 <= 15.0 -> PASS
	result, err := EvaluatePolicy("TestProject", "testing", sonar, dependency, trivy, config)
	if err != nil {
		t.Fatalf("EvaluatePolicy returned error: %v", err)
	}

	if result.Decision != "PASS" {
		t.Errorf("Expected PASS, got %s. Reason: %s", result.Decision, result.Reason)
	}

	if result.VetoTriggered {
		t.Errorf("Expected veto not triggered, but got veto triggered")
	}

	if result.Metrics.SASTScore != 16.0 {
		t.Errorf("Expected SASTScore 16.0, got %f", result.Metrics.SASTScore)
	}
	if result.Metrics.SCAScore != 12.0 {
		t.Errorf("Expected SCAScore 12.0, got %f", result.Metrics.SCAScore)
	}
	if result.Metrics.ContainerScore != 2.0 {
		t.Errorf("Expected ContainerScore 2.0, got %f", result.Metrics.ContainerScore)
	}
	if result.Metrics.Counts.Critical != 0 {
		t.Errorf("Expected 0 critical, got %d", result.Metrics.Counts.Critical)
	}
	if result.Metrics.Counts.High != 1 {
		t.Errorf("Expected 1 high, got %d", result.Metrics.Counts.High)
	}
	if result.Metrics.Counts.Medium != 2 {
		t.Errorf("Expected 2 medium, got %d", result.Metrics.Counts.Medium)
	}
	if result.Metrics.Counts.Low != 4 {
		t.Errorf("Expected 4 low, got %d", result.Metrics.Counts.Low)
	}
}

func TestEvaluatePolicy_BlockThreshold(t *testing.T) {
	config := getMockConfig()

	// Sonar: 1 High finding (numeric 8.0) -> raw score 16.0
	sonar := &models.ToolReport{
		ToolName:   "SonarQube",
		Category:   "SAST",
		ScanStatus: models.ScanStatusSuccess,
		Counts: models.SeverityCounts{
			High: 1,
		},
		Findings: []models.Finding{
			{Severity: models.SeverityHigh, NumericSeverity: 8.0},
		},
	}

	dependency := &models.ToolReport{ToolName: "DependencyCheck", Category: "SCA", ScanStatus: models.ScanStatusSuccess}
	trivy := &models.ToolReport{ToolName: "Trivy", Category: "Container", ScanStatus: models.ScanStatusSuccess}

	// MD-SRI: 16.0 * 0.3 = 4.8
	// env "production" threshold is 8.0. Wait, 4.8 <= 8.0 -> PASS.
	// Let's modify production threshold to 2.0 so it blocks by threshold.
	config.Environments["production"] = models.EnvPolicy{Threshold: 2.0}

	result, err := EvaluatePolicy("TestProject", "production", sonar, dependency, trivy, config)
	if err != nil {
		t.Fatalf("EvaluatePolicy returned error: %v", err)
	}

	if result.Decision != "BLOCK" {
		t.Errorf("Expected BLOCK, got %s", result.Decision)
	}

	if result.VetoTriggered {
		t.Errorf("Expected veto not triggered, but got veto triggered")
	}

	if result.Metrics.SASTScore != 16.0 {
		t.Errorf("Expected SASTScore 16.0, got %f", result.Metrics.SASTScore)
	}
}

func TestEvaluatePolicy_BlockVeto(t *testing.T) {
	config := getMockConfig()

	// Sonar: 1 Critical finding (numeric 9.5) -> raw score 38.0. Counts: Crit 1
	sonar := &models.ToolReport{
		ToolName:   "SonarQube",
		Category:   "SAST",
		ScanStatus: models.ScanStatusSuccess,
		Counts: models.SeverityCounts{
			Critical: 1,
		},
		Findings: []models.Finding{
			{Severity: models.SeverityCritical, NumericSeverity: 9.5},
		},
	}

	dependency := &models.ToolReport{ToolName: "DependencyCheck", Category: "SCA", ScanStatus: models.ScanStatusSuccess}
	trivy := &models.ToolReport{ToolName: "Trivy", Category: "Container", ScanStatus: models.ScanStatusSuccess}

	result, err := EvaluatePolicy("TestProject", "production", sonar, dependency, trivy, config)
	if err != nil {
		t.Fatalf("EvaluatePolicy returned error: %v", err)
	}

	if result.Decision != "BLOCK" {
		t.Errorf("Expected BLOCK due to veto, got %s", result.Decision)
	}

	if !result.VetoTriggered {
		t.Errorf("Expected veto triggered to be true, got false")
	}

	if result.Metrics.Counts.Critical != 1 {
		t.Errorf("Expected 1 critical, got %d", result.Metrics.Counts.Critical)
	}
}

func TestEvaluatePolicy_ScanCompletenessFailClosed(t *testing.T) {
	config := getMockConfig()

	// Mark Sonar scan status as MISSING
	sonar := &models.ToolReport{
		ToolName:   "SonarQube",
		Category:   "SAST",
		ScanStatus: models.ScanStatusMissing,
	}

	dependency := &models.ToolReport{ToolName: "DependencyCheck", Category: "SCA", ScanStatus: models.ScanStatusSuccess}
	trivy := &models.ToolReport{ToolName: "Trivy", Category: "Container", ScanStatus: models.ScanStatusSuccess}

	result, err := EvaluatePolicy("TestProject", "production", sonar, dependency, trivy, config)
	if err != nil {
		t.Fatalf("EvaluatePolicy failed: %v", err)
	}

	if result.Decision != "BLOCK" {
		t.Errorf("Expected BLOCK due to scan incompleteness, got %s", result.Decision)
	}

	if !strings.Contains(result.Reason, "BLOCK_BY_COMPLETENESS") {
		t.Errorf("Expected reason to contain BLOCK_BY_COMPLETENESS, got '%s'", result.Reason)
	}
}

func TestProposition3_VetoRedundancyDelta(t *testing.T) {
	config := getMockConfig()

	// c_min = 9.0, w_crit = 4.0, W_min = 0.30
	// delta = 9.0 * 4.0 * 0.30 = 10.8
	expectedDelta := 10.8
	actualDelta := CalculateVetoRedundancyDelta(config)

	if actualDelta < expectedDelta-0.0001 || actualDelta > expectedDelta+0.0001 {
		t.Errorf("Expected Proposition 3 delta %f, got %f", expectedDelta, actualDelta)
	}

	// Verify that in environment "production" (threshold 8.0 <= 10.8), the veto is mathematically redundant.
	sonar := &models.ToolReport{ToolName: "SonarQube", Category: "SAST", ScanStatus: models.ScanStatusSuccess}
	dependency := &models.ToolReport{ToolName: "DependencyCheck", Category: "SCA", ScanStatus: models.ScanStatusSuccess}
	trivy := &models.ToolReport{ToolName: "Trivy", Category: "Container", ScanStatus: models.ScanStatusSuccess}

	result, err := EvaluatePolicy("TestProject", "production", sonar, dependency, trivy, config)
	if err != nil {
		t.Fatalf("EvaluatePolicy failed: %v", err)
	}

	if !result.CalculationDetails.VetoRedundant {
		t.Errorf("Expected veto redundancy flag to be true for production environment (threshold 8.0 <= delta 10.8)")
	}
}
