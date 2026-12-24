package parser

import (
	"os"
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
	}
}

func TestParseSonarQube(t *testing.T) {
	cfg := getMockConfig()
	report, err := ParseSonarQube("../../reports/sonar.json", cfg)
	if err != nil {
		t.Fatalf("Failed to parse SonarQube report: %v", err)
	}

	if report.ToolName != "SonarQube" {
		t.Errorf("Expected tool name SonarQube, got %s", report.ToolName)
	}

	if report.Category != "SAST" {
		t.Errorf("Expected category SAST, got %s", report.Category)
	}

	// Expected based on reports/sonar.json:
	// 1 blocker -> Critical (numeric 9.5)
	// 1 critical -> High (numeric 8.0)
	// 1 major (BUG) -> Excluded
	// 1 minor (CODE_SMELL) -> Excluded
	// 1 info (CODE_SMELL) -> Excluded
	if report.Counts.Critical != 1 {
		t.Errorf("Expected 1 critical issue, got %d", report.Counts.Critical)
	}
	if report.Counts.High != 1 {
		t.Errorf("Expected 1 high issue, got %d", report.Counts.High)
	}
	if report.Counts.Medium != 0 {
		t.Errorf("Expected 0 medium issue, got %d", report.Counts.Medium)
	}
	if report.Counts.Low != 0 {
		t.Errorf("Expected 0 low issues, got %d", report.Counts.Low)
	}

	// Check that numeric severities are populated
	for _, f := range report.Findings {
		if f.NumericSeverity <= 0 {
			t.Errorf("Finding %s is missing numeric severity", f.ID)
		}
		if f.SeverityMultiplier <= 0 {
			t.Errorf("Finding %s is missing severity multiplier", f.ID)
		}
	}
}

func TestParseSonarQubeBytes(t *testing.T) {
	cfg := getMockConfig()
	data, err := os.ReadFile("../../reports/sonar.json")
	if err != nil {
		t.Fatalf("Failed to read SonarQube report: %v", err)
	}

	report, err := ParseSonarQubeBytes(data, cfg)
	if err != nil {
		t.Fatalf("ParseSonarQubeBytes failed: %v", err)
	}

	if report.Counts.Critical != 1 || report.Counts.High != 1 || report.Counts.Medium != 0 || report.Counts.Low != 0 {
		t.Errorf("Incorrect counts in parsed bytes report: %+v", report.Counts)
	}
}

func TestParseDependencyCheck(t *testing.T) {
	cfg := getMockConfig()
	report, err := ParseDependencyCheck("../../reports/dependency.json", cfg)
	if err != nil {
		t.Fatalf("Failed to parse Dependency Check report: %v", err)
	}

	if report.ToolName != "OWASP Dependency Check" {
		t.Errorf("Expected tool name OWASP Dependency Check, got %s", report.ToolName)
	}

	if report.Category != "SCA" {
		t.Errorf("Expected category SCA, got %s", report.Category)
	}

	// Expected based on reports/dependency.json:
	// 1 CRITICAL -> Critical
	// 1 HIGH -> High
	// 1 MEDIUM -> Medium
	// 1 LOW -> Low
	if report.Counts.Critical != 1 {
		t.Errorf("Expected 1 critical issue, got %d", report.Counts.Critical)
	}
	if report.Counts.High != 1 {
		t.Errorf("Expected 1 high issue, got %d", report.Counts.High)
	}
	if report.Counts.Medium != 1 {
		t.Errorf("Expected 1 medium issue, got %d", report.Counts.Medium)
	}
	if report.Counts.Low != 1 {
		t.Errorf("Expected 1 low issue, got %d", report.Counts.Low)
	}
}

func TestParseDependencyCheckBytes(t *testing.T) {
	cfg := getMockConfig()
	data, err := os.ReadFile("../../reports/dependency.json")
	if err != nil {
		t.Fatalf("Failed to read Dependency Check report: %v", err)
	}

	report, err := ParseDependencyCheckBytes(data, cfg)
	if err != nil {
		t.Fatalf("ParseDependencyCheckBytes failed: %v", err)
	}

	if report.Counts.Critical != 1 || report.Counts.High != 1 || report.Counts.Medium != 1 || report.Counts.Low != 1 {
		t.Errorf("Incorrect counts in parsed bytes report: %+v", report.Counts)
	}
}

func TestParseTrivy(t *testing.T) {
	cfg := getMockConfig()
	report, err := ParseTrivy("../../reports/trivy.json", cfg)
	if err != nil {
		t.Fatalf("Failed to parse Trivy report: %v", err)
	}

	if report.ToolName != "Trivy" {
		t.Errorf("Expected tool name Trivy, got %s", report.ToolName)
	}

	if report.Category != "Container" {
		t.Errorf("Expected category Container, got %s", report.Category)
	}

	// Expected based on reports/trivy.json:
	// 1 CRITICAL -> Critical
	// 1 HIGH -> High
	// 1 MEDIUM -> Medium
	// 1 LOW -> Low
	if report.Counts.Critical != 1 {
		t.Errorf("Expected 1 critical issue, got %d", report.Counts.Critical)
	}
	if report.Counts.High != 1 {
		t.Errorf("Expected 1 high issue, got %d", report.Counts.High)
	}
	if report.Counts.Medium != 1 {
		t.Errorf("Expected 1 medium issue, got %d", report.Counts.Medium)
	}
	if report.Counts.Low != 1 {
		t.Errorf("Expected 1 low issue, got %d", report.Counts.Low)
	}
}

func TestParseTrivyBytes(t *testing.T) {
	cfg := getMockConfig()
	data, err := os.ReadFile("../../reports/trivy.json")
	if err != nil {
		t.Fatalf("Failed to read Trivy report: %v", err)
	}

	report, err := ParseTrivyBytes(data, cfg)
	if err != nil {
		t.Fatalf("ParseTrivyBytes failed: %v", err)
	}

	if report.Counts.Critical != 1 || report.Counts.High != 1 || report.Counts.Medium != 1 || report.Counts.Low != 1 {
		t.Errorf("Incorrect counts in parsed bytes report: %+v", report.Counts)
	}
}

func TestParseDependencyCheckXML(t *testing.T) {
	cfg := getMockConfig()
	report, err := ParseDependencyCheck("../../reports/dependency-check-report.xml", cfg)
	if err != nil {
		t.Fatalf("Failed to parse Dependency Check XML: %v", err)
	}

	if report.ToolName != "OWASP Dependency Check" {
		t.Errorf("Expected tool name OWASP Dependency Check, got %s", report.ToolName)
	}

	// Expected based on reports/dependency-check-report.xml:
	// 1 CRITICAL -> Critical
	// 1 HIGH -> High
	// 1 MEDIUM -> Medium
	// 1 LOW + 1 UNKNOWN -> Low (total 2)
	if report.Counts.Critical != 1 {
		t.Errorf("Expected 1 critical issue, got %d", report.Counts.Critical)
	}
	if report.Counts.High != 1 {
		t.Errorf("Expected 1 high issue, got %d", report.Counts.High)
	}
	if report.Counts.Medium != 1 {
		t.Errorf("Expected 1 medium issue, got %d", report.Counts.Medium)
	}
	if report.Counts.Low != 2 {
		t.Errorf("Expected 2 low issues (Low+Unknown), got %d", report.Counts.Low)
	}

	// Verify packagePath is mapped as component when available
	foundPackagePath := false
	for _, f := range report.Findings {
		if f.ID == "CVE-2022-22965" && f.Component == "org.springframework:spring-core:5.3.8" {
			foundPackagePath = true
		}
	}
	if !foundPackagePath {
		t.Errorf("Expected finding component to fall back to packagePath when available")
	}
}

func TestParseDependencyCheckXMLBytes(t *testing.T) {
	cfg := getMockConfig()
	data, err := os.ReadFile("../../reports/dependency-check-report.xml")
	if err != nil {
		t.Fatalf("Failed to read XML dependency report: %v", err)
	}

	report, err := ParseDependencyCheckBytes(data, cfg)
	if err != nil {
		t.Fatalf("ParseDependencyCheckBytes failed on XML content: %v", err)
	}

	if report.Counts.Critical != 1 || report.Counts.High != 1 || report.Counts.Medium != 1 || report.Counts.Low != 2 {
		t.Errorf("Incorrect counts in XML parsed bytes: %+v", report.Counts)
	}
}

func TestSonarQubeIssueFiltering_ExclusionAndInclusion(t *testing.T) {
	cfg := getMockConfig()

	// Synthetic SonarQube JSON issues list
	data := []byte(`{
		"issues": [
			{"key": "vuln-1", "rule": "r1", "severity": "CRITICAL", "type": "VULNERABILITY"},
			{"key": "bug-1", "rule": "r2", "severity": "MAJOR", "type": "BUG"},
			{"key": "smell-1", "rule": "r3", "severity": "MINOR", "type": "CODE_SMELL"},
			{"key": "hotspot-1", "rule": "r4", "severity": "INFO", "type": "SECURITY_HOTSPOT"}
		]
	}`)

	report, err := ParseSonarQubeBytes(data, cfg)
	if err != nil {
		t.Fatalf("ParseSonarQubeBytes failed: %v", err)
	}

	// 1. Sonar VULNERABILITY inclusion
	if len(report.Findings) != 1 {
		t.Errorf("Expected exactly 1 parsed vulnerability finding, got %d", len(report.Findings))
	}
	if report.Findings[0].ID != "vuln-1" {
		t.Errorf("Expected parsed finding to be 'vuln-1', got %s", report.Findings[0].ID)
	}

	// 2. Sonar BUG exclusion (should not increase counts or findings)
	// 3. Sonar CODE_SMELL exclusion (should not increase counts or findings)
	if report.Counts.Medium != 0 {
		t.Errorf("Expected BUG (MAJOR -> Medium) to be excluded, but Medium count is %d", report.Counts.Medium)
	}
	if report.Counts.Low != 0 {
		t.Errorf("Expected CODE_SMELL (MINOR -> Low) to be excluded, but Low count is %d", report.Counts.Low)
	}
}

func TestNumericScoreValidation(t *testing.T) {
	cfg := getMockConfig()

	// Test negative score
	scoreNeg := -1.5
	_, _, _, err := MapSeverityAndScore("HIGH", &scoreNeg, cfg)
	if err == nil {
		t.Errorf("Expected error for negative score, got nil")
	}

	// Test score > 10.0
	scoreLarge := 11.0
	_, _, _, err = MapSeverityAndScore("CRITICAL", &scoreLarge, cfg)
	if err == nil {
		t.Errorf("Expected error for score > 10.0, got nil")
	}
}

func TestUnknownSeverity(t *testing.T) {
	cfg := getMockConfig()

	_, _, _, err := MapSeverityAndScore("URGENT_CRITICAL", nil, cfg)
	if err == nil {
		t.Errorf("Expected error for unknown severity string, got nil")
	}
}

func TestRealWorldRepositoryParsers(t *testing.T) {
	cfg := getMockConfig()
	repos := []string{
		"spring-petclinic",
		"juice-shop",
		"flask-realworld",
		"django-realworld",
		"golang-gin-realworld",
		"podinfo",
	}

	for _, repo := range repos {
		basePath := "../../reproducibility/real_world_validation/reports/REAL_SCANNER_OUTPUT/" + repo

		// 1. SonarQube
		sonarRep, err := ParseSonarQube(basePath+"/sonar.json", cfg)
		if err != nil {
			t.Errorf("[%s] Failed to parse SonarQube report: %v", repo, err)
		}
		if sonarRep == nil || sonarRep.ToolName != "SonarQube" {
			t.Errorf("[%s] Expected valid SonarQube report", repo)
		}

		// 2. Dependency-Check
		depRep, err := ParseDependencyCheck(basePath+"/dependency.json", cfg)
		if err != nil {
			t.Errorf("[%s] Failed to parse Dependency-Check report: %v", repo, err)
		}
		if depRep == nil || depRep.ToolName != "OWASP Dependency Check" {
			t.Errorf("[%s] Expected valid Dependency-Check report", repo)
		}

		// 3. Trivy
		trivyRep, err := ParseTrivy(basePath+"/trivy.json", cfg)
		if err != nil {
			t.Errorf("[%s] Failed to parse Trivy report: %v", repo, err)
		}
		if trivyRep == nil || trivyRep.ToolName != "Trivy" {
			t.Errorf("[%s] Expected valid Trivy report", repo)
		}
	}
}
