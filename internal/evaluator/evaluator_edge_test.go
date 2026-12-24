package evaluator

import (
	"testing"

	"mdsri-engine/internal/models"
)

func fullTestConfig() *models.Config {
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
			"development": {Threshold: 20.0},
			"testing":     {Threshold: 15.0},
			"staging":     {Threshold: 12.0},
			"production":  {Threshold: 8.0},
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
		RequiredScanDimensions: []string{"sast", "sca", "container"},
		PolicyVersion:          "1.0.0",
	}
}

func TestEvaluatePolicy_AllEnvironments(t *testing.T) {
	cfg := fullTestConfig()

	// Score = (1*8.0*2.0)*0.3 + (1*8.0*2.0)*0.3 + (1*8.0*2.0)*0.4 = 16.0
	makeHighReport := func(name, cat string) *models.ToolReport {
		return &models.ToolReport{
			ToolName:   name,
			Category:   cat,
			ScanStatus: models.ScanStatusSuccess,
			Findings: []models.Finding{
				{ID: name + "-1", Severity: models.SeverityHigh, NumericSeverity: 8.0, Scanner: name},
			},
		}
	}

	tests := []struct {
		env      string
		expected string
	}{
		{"development", "PASS"}, // 16.0 <= 20.0
		{"testing", "BLOCK"},    // 16.0 > 15.0
		{"staging", "BLOCK"},    // 16.0 > 12.0
		{"production", "BLOCK"}, // 16.0 > 8.0
	}

	for _, tc := range tests {
		res, err := EvaluatePolicy("proj", tc.env,
			makeHighReport("SonarQube", "SAST"),
			makeHighReport("OWASP Dependency Check", "SCA"),
			makeHighReport("Trivy", "Container"),
			cfg, 0, 0, 0,
		)
		if err != nil {
			t.Fatalf("env %s returned unexpected error: %v", tc.env, err)
		}
		if res.Decision != tc.expected {
			t.Errorf("env %s: expected %s, got %s (score=%.2f, threshold=%.2f)", tc.env, tc.expected, res.Decision, res.OverallScore, res.Threshold)
		}
	}
}

func TestEvaluatePolicy_VetoOnHighAndImmutableDigests(t *testing.T) {
	cfg := fullTestConfig()
	cfg.VetoPolicies.VetoOnHigh = true
	cfg.EnforceImmutableDigests = true

	sonar := &models.ToolReport{ToolName: "SonarQube", Category: "SAST", ScanStatus: models.ScanStatusEmptyValidReport}
	dep := &models.ToolReport{ToolName: "OWASP Dependency Check", Category: "SCA", ScanStatus: models.ScanStatusEmptyValidReport}
	trivyMutable := &models.ToolReport{
		ToolName:   "Trivy",
		Category:   "Container",
		ScanStatus: models.ScanStatusSuccess,
		Findings: []models.Finding{
			{ID: "CVE-2024-1111", Severity: models.SeverityHigh, NumericSeverity: 7.5, ArtifactIdentity: "nginx:latest", Package: "openssl", Version: "1.1.1"},
		},
	}

	res, err := EvaluatePolicy("proj", "development", sonar, dep, trivyMutable, cfg, 0, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision != "EVALUATION_ERROR" {
		t.Errorf("expected EVALUATION_ERROR for mutable image tag, got %s", res.Decision)
	}

	trivyMutable.Findings[0].ArtifactIdentity = "nginx@sha256:abcdef123456"
	res2, err := EvaluatePolicy("proj", "development", sonar, dep, trivyMutable, cfg, 0, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if res2.Decision != "BLOCK" || !res2.VetoTriggered {
		t.Errorf("expected BLOCK with VetoTriggered for veto_on_high, got (%s, veto=%v)", res2.Decision, res2.VetoTriggered)
	}
}

func TestEvaluatePolicy_NilConfigAndReports(t *testing.T) {
	if _, err := EvaluatePolicy("proj", "production", nil, nil, nil, nil, 0, 0, 0); err == nil {
		t.Fatal("expected error when config is nil")
	}

	cfg := fullTestConfig()
	res, err := EvaluatePolicy("proj", "production", nil, nil, nil, cfg, 0, 0, 0)
	if err != nil {
		t.Fatalf("unexpected error with nil reports: %v", err)
	}
	if res.Decision != "EVALUATION_ERROR" {
		t.Errorf("expected EVALUATION_ERROR when required reports are nil/missing, got %s", res.Decision)
	}
}

func TestDeduplicateAndAttribute_CrossScannerCVE(t *testing.T) {
	sonar := &models.ToolReport{ToolName: "SonarQube", Category: "SAST", ScanStatus: models.ScanStatusEmptyValidReport}
	dep := &models.ToolReport{
		ToolName:   "OWASP Dependency Check",
		Category:   "SCA",
		ScanStatus: models.ScanStatusSuccess,
		Findings: []models.Finding{
			{ID: "CVE-2023-1234", Package: "lodash", Version: "4.17.20", Severity: models.SeverityHigh, NumericSeverity: 7.5},
		},
	}
	trivy := &models.ToolReport{
		ToolName:   "Trivy",
		Category:   "Container",
		ScanStatus: models.ScanStatusSuccess,
		Findings: []models.Finding{
			{ID: "CVE-2023-1234", Package: "lodash", Version: "4.17.20", Severity: models.SeverityCritical, NumericSeverity: 9.8},
		},
	}

	_, newDep, newTrivy := DeduplicateAndAttribute(sonar, dep, trivy)
	if len(newDep.Findings) != 1 || len(newTrivy.Findings) != 0 {
		t.Fatalf("expected CVE attributed to SCA only, got dep=%d trivy=%d", len(newDep.Findings), len(newTrivy.Findings))
	}
	if newDep.Findings[0].NumericSeverity != 9.8 {
		t.Errorf("expected max CVSS 9.8 preserved, got %v", newDep.Findings[0].NumericSeverity)
	}
	if len(newDep.Findings[0].ContributingScanners) != 2 {
		t.Errorf("expected 2 contributing scanners, got %v", newDep.Findings[0].ContributingScanners)
	}
}
