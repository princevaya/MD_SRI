package calculator

import (
	"testing"

	"mdsri-engine/internal/models"
)

func TestCalculateToolScore(t *testing.T) {
	weights := models.SeverityWeights{
		Critical: 4.0,
		High:     2.0,
		Medium:   1.0,
		Low:      0.25,
	}

	report := &models.ToolReport{
		ToolName: "TestTool",
		Category: "SAST",
		Findings: []models.Finding{
			{Severity: models.SeverityCritical, NumericSeverity: 9.0}, // 9.0 * 4.0 = 36.0
			{Severity: models.SeverityHigh, NumericSeverity: 8.0},     // 8.0 * 2.0 = 16.0
			{Severity: models.SeverityMedium, NumericSeverity: 5.0},   // 5.0 * 1.0 = 5.0
			{Severity: models.SeverityLow, NumericSeverity: 2.0},      // 2.0 * 0.25 = 0.5
		},
	}

	// Expected score: 36.0 + 16.0 + 5.0 + 0.5 = 57.5
	expected := 57.5
	actual := CalculateToolScore(report, weights)

	if actual != expected {
		t.Errorf("Expected score %f, got %f", expected, actual)
	}
}

func TestCalculateMDSRI(t *testing.T) {
	config := &models.Config{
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
	}

	// Sonar (SAST): Crit 9.5, Med 5.0 -> 9.5*4.0 + 5.0*1.0 = 43.0
	sonar := &models.ToolReport{
		ToolName: "SonarQube",
		Category: "SAST",
		Findings: []models.Finding{
			{Severity: models.SeverityCritical, NumericSeverity: 9.5},
			{Severity: models.SeverityMedium, NumericSeverity: 5.0},
		},
	}

	// Dependency (SCA): High 8.0, Med 6.0 -> 8.0*2.0 + 6.0*1.0 = 22.0
	dependency := &models.ToolReport{
		ToolName: "DependencyCheck",
		Category: "SCA",
		Findings: []models.Finding{
			{Severity: models.SeverityHigh, NumericSeverity: 8.0},
			{Severity: models.SeverityMedium, NumericSeverity: 6.0},
		},
	}

	// Trivy (Container): Low 2.0 (x4) -> 4 * 2.0 * 0.25 = 2.0
	trivy := &models.ToolReport{
		ToolName: "Trivy",
		Category: "Container",
		Findings: []models.Finding{
			{Severity: models.SeverityLow, NumericSeverity: 2.0},
			{Severity: models.SeverityLow, NumericSeverity: 2.0},
			{Severity: models.SeverityLow, NumericSeverity: 2.0},
			{Severity: models.SeverityLow, NumericSeverity: 2.0},
		},
	}

	// Expected MD-SRI: (43.0 * 0.3) + (22.0 * 0.3) + (2.0 * 0.4) = 12.9 + 6.6 + 0.8 = 20.3
	expectedMDSRI := 20.3

	actualMDSRI, details := CalculateMDSRI(sonar, dependency, trivy, config)

	if actualMDSRI != expectedMDSRI {
		t.Errorf("Expected MD-SRI %f, got %f", expectedMDSRI, actualMDSRI)
	}

	if details.SASTScore != 43.0 {
		t.Errorf("Expected SAST Score 43.0, got %f", details.SASTScore)
	}

	if details.SCAScore != 22.0 {
		t.Errorf("Expected SCA Score 22.0, got %f", details.SCAScore)
	}

	if details.ContainerScore != 2.0 {
		t.Errorf("Expected Container Score 2.0, got %f", details.ContainerScore)
	}
}

func TestScoreRegression_NumericSeverityContributions(t *testing.T) {
	weights := models.SeverityWeights{
		Critical: 4.0,
	}

	// Test regression: Two findings in the same severity band (Critical)
	// but with different numerical severities MUST produce different contributions.
	f1 := models.Finding{Severity: models.SeverityCritical, NumericSeverity: 9.0}
	f2 := models.Finding{Severity: models.SeverityCritical, NumericSeverity: 9.9}

	r1 := &models.ToolReport{Findings: []models.Finding{f1}}
	r2 := &models.ToolReport{Findings: []models.Finding{f2}}

	score1 := CalculateToolScore(r1, weights) // 9.0 * 4.0 = 36.0
	score2 := CalculateToolScore(r2, weights) // 9.9 * 4.0 = 39.6

	if score1 == score2 {
		t.Fatalf("Regression check failed: CVSS 9.0 and 9.9 produced the same score contribution (%f)", score1)
	}

	if score1 != 36.0 {
		t.Errorf("Expected score1 = 36.0, got %f", score1)
	}

	if score2 != 39.6 {
		t.Errorf("Expected score2 = 39.6, got %f", score2)
	}
}
