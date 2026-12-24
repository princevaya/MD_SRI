package evaluator

import (
	"strings"
	"testing"

	"mdsri-engine/internal/models"
	"mdsri-engine/internal/utils"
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
	result, err := EvaluatePolicy("TestProject", "testing", sonar, dependency, trivy, config, 0, 0, 0)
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

	result, err := EvaluatePolicy("TestProject", "production", sonar, dependency, trivy, config, 0, 0, 0)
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

	result, err := EvaluatePolicy("TestProject", "production", sonar, dependency, trivy, config, 0, 0, 0)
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

	result, err := EvaluatePolicy("TestProject", "production", sonar, dependency, trivy, config, 0, 0, 0)
	if err != nil {
		t.Fatalf("EvaluatePolicy failed: %v", err)
	}

	if result.Decision != "EVALUATION_ERROR" {
		t.Errorf("Expected EVALUATION_ERROR due to scan incompleteness, got %s", result.Decision)
	}

	if !strings.Contains(result.Reason, "EVALUATION_ERROR: Required scan dimension sast is missing") {
		t.Errorf("Expected reason to contain Required scan dimension sast is missing, got '%s'", result.Reason)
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

	// Verify that in environment "production" (threshold 8.0 < 10.8), the veto is mathematically redundant.
	sonar := &models.ToolReport{ToolName: "SonarQube", Category: "SAST", ScanStatus: models.ScanStatusSuccess}
	dependency := &models.ToolReport{ToolName: "DependencyCheck", Category: "SCA", ScanStatus: models.ScanStatusSuccess}
	trivy := &models.ToolReport{ToolName: "Trivy", Category: "Container", ScanStatus: models.ScanStatusSuccess}

	result, err := EvaluatePolicy("TestProject", "production", sonar, dependency, trivy, config, 0, 0, 0)
	if err != nil {
		t.Fatalf("EvaluatePolicy failed: %v", err)
	}

	if !result.CalculationDetails.VetoRedundant {
		t.Errorf("Expected veto redundancy flag to be true for production environment (threshold 8.0 < delta 10.8)")
	}
}

func TestProposition3_Boundary_ThresholdLessThanDelta(t *testing.T) {
	config := getMockConfig()
	// delta = 10.8
	config.Environments["production"] = models.EnvPolicy{Threshold: 10.0} // Threshold (10.0) < Delta (10.8)

	sonar := &models.ToolReport{ToolName: "SonarQube", Category: "SAST", ScanStatus: models.ScanStatusSuccess}
	dependency := &models.ToolReport{ToolName: "DependencyCheck", Category: "SCA", ScanStatus: models.ScanStatusSuccess}
	trivy := &models.ToolReport{ToolName: "Trivy", Category: "Container", ScanStatus: models.ScanStatusSuccess}

	result, _ := EvaluatePolicy("TestProject", "production", sonar, dependency, trivy, config, 0, 0, 0)
	if !result.CalculationDetails.VetoRedundant {
		t.Errorf("Expected VetoRedundant to be true when Threshold (10.0) < Delta (10.8)")
	}
}

func TestProposition3_Boundary_ThresholdEqualToDelta(t *testing.T) {
	config := getMockConfig()
	// delta = 10.8
	config.Environments["production"] = models.EnvPolicy{Threshold: 10.8} // Threshold (10.8) == Delta (10.8)

	sonar := &models.ToolReport{ToolName: "SonarQube", Category: "SAST", ScanStatus: models.ScanStatusSuccess}
	dependency := &models.ToolReport{ToolName: "DependencyCheck", Category: "SCA", ScanStatus: models.ScanStatusSuccess}
	trivy := &models.ToolReport{ToolName: "Trivy", Category: "Container", ScanStatus: models.ScanStatusSuccess}

	result, _ := EvaluatePolicy("TestProject", "production", sonar, dependency, trivy, config, 0, 0, 0)
	if result.CalculationDetails.VetoRedundant {
		t.Errorf("Expected VetoRedundant to be false when Threshold (10.8) == Delta (10.8)")
	}
}

func TestProposition3_Boundary_ThresholdGreaterThanDelta(t *testing.T) {
	config := getMockConfig()
	// delta = 10.8
	config.Environments["production"] = models.EnvPolicy{Threshold: 12.0} // Threshold (12.0) > Delta (10.8)

	sonar := &models.ToolReport{ToolName: "SonarQube", Category: "SAST", ScanStatus: models.ScanStatusSuccess}
	dependency := &models.ToolReport{ToolName: "DependencyCheck", Category: "SCA", ScanStatus: models.ScanStatusSuccess}
	trivy := &models.ToolReport{ToolName: "Trivy", Category: "Container", ScanStatus: models.ScanStatusSuccess}

	result, _ := EvaluatePolicy("TestProject", "production", sonar, dependency, trivy, config, 0, 0, 0)
	if result.CalculationDetails.VetoRedundant {
		t.Errorf("Expected VetoRedundant to be false when Threshold (12.0) > Delta (10.8)")
	}
}

func TestEvaluatePolicy_EmptyValidReport(t *testing.T) {
	config := getMockConfig()

	sonar := &models.ToolReport{ToolName: "SonarQube", Category: "SAST", ScanStatus: models.ScanStatusEmptyValidReport}
	dependency := &models.ToolReport{ToolName: "DependencyCheck", Category: "SCA", ScanStatus: models.ScanStatusEmptyValidReport}
	trivy := &models.ToolReport{ToolName: "Trivy", Category: "Container", ScanStatus: models.ScanStatusEmptyValidReport}

	result, err := EvaluatePolicy("TestProject", "production", sonar, dependency, trivy, config, 0, 0, 0)
	if err != nil {
		t.Fatalf("EvaluatePolicy failed: %v", err)
	}

	if result.Decision != "PASS" {
		t.Errorf("Expected empty valid reports to PASS, got %s", result.Decision)
	}
	if result.OverallScore != 0.0 {
		t.Errorf("Expected score of 0.0, got %f", result.OverallScore)
	}
}

func TestEvaluatePolicy_MalformedReport(t *testing.T) {
	config := getMockConfig()

	// Mark Sonar report as INVALID (malformed)
	sonar := &models.ToolReport{
		ToolName:   "SonarQube",
		Category:   "SAST",
		ScanStatus: models.ScanStatusInvalid,
	}
	dependency := &models.ToolReport{ToolName: "DependencyCheck", Category: "SCA", ScanStatus: models.ScanStatusSuccess}
	trivy := &models.ToolReport{ToolName: "Trivy", Category: "Container", ScanStatus: models.ScanStatusSuccess}

	result, err := EvaluatePolicy("TestProject", "production", sonar, dependency, trivy, config, 0, 0, 0)
	if err != nil {
		t.Fatalf("EvaluatePolicy failed: %v", err)
	}

	if result.Decision != "EVALUATION_ERROR" {
		t.Errorf("Expected EVALUATION_ERROR, got %s", result.Decision)
	}
}

func TestEvaluatePolicy_InvalidPolicyHierarchy(t *testing.T) {
	config := getMockConfig()
	config.Environments["development"] = models.EnvPolicy{Threshold: 5.0}
	config.Environments["production"] = models.EnvPolicy{Threshold: 15.0} // Invalid! Dev threshold must be >= production

	err := utils.ValidateConfig(config)
	if err == nil {
		t.Fatalf("Expected validation error for invalid threshold order hierarchy, got nil")
	}

	if !strings.Contains(err.Error(), "invalid policy hierarchy") {
		t.Errorf("Expected error to mention 'invalid policy hierarchy', got '%s'", err.Error())
	}
}

func TestDeduplicateAndAttribute_RequiredScenarios(t *testing.T) {
	// Scenario 1: Same CVE + same package + same version + same artifact -> one finding
	f1 := models.Finding{ID: "CVE-2026-0001", Package: "lodash", Version: "4.17.21", ArtifactIdentity: "docker.io/library/node:18", ComponentPath: "node_modules/lodash", Scanner: "OWASP Dependency Check", Severity: models.SeverityHigh, NumericSeverity: 8.0, SeverityMultiplier: 2.0}
	f2 := models.Finding{ID: "CVE-2026-0001", Package: "lodash", Version: "4.17.21", ArtifactIdentity: "docker.io/library/node:18", ComponentPath: "node_modules/lodash", Scanner: "Trivy", Severity: models.SeverityHigh, NumericSeverity: 8.0, SeverityMultiplier: 2.0}

	// Scenario 2: Same CVE + different artifact -> two findings
	f3 := models.Finding{ID: "CVE-2026-0001", Package: "lodash", Version: "4.17.21", ArtifactIdentity: "docker.io/library/node:20", ComponentPath: "node_modules/lodash", Scanner: "Trivy", Severity: models.SeverityHigh, NumericSeverity: 8.0, SeverityMultiplier: 2.0}

	// Scenario 3: Same CVE + different package -> distinct findings
	f4 := models.Finding{ID: "CVE-2026-0001", Package: "underscore", Version: "1.13.1", ArtifactIdentity: "docker.io/library/node:18", ComponentPath: "node_modules/underscore", Scanner: "Trivy", Severity: models.SeverityHigh, NumericSeverity: 8.0, SeverityMultiplier: 2.0}

	// Scenario 4: Same SAST rule + same line -> deduplicated
	f5 := models.Finding{Title: "SQL Injection", ComponentPath: "db.go", Location: "line 42", Scanner: "SonarQube", Severity: models.SeverityCritical, NumericSeverity: 9.5, SeverityMultiplier: 4.0}
	f6 := models.Finding{Title: "SQL Injection", ComponentPath: "db.go", Location: "line 42", Scanner: "SonarQube", Severity: models.SeverityCritical, NumericSeverity: 9.5, SeverityMultiplier: 4.0}

	// Scenario 5: Same SAST rule + different line -> distinct
	f7 := models.Finding{Title: "SQL Injection", ComponentPath: "db.go", Location: "line 84", Scanner: "SonarQube", Severity: models.SeverityCritical, NumericSeverity: 9.5, SeverityMultiplier: 4.0}

	// Scenario 6: SCA + Trivy same vulnerability -> one canonical finding (already covered by f1 and f2)

	// Scenario 7: Same vulnerability with different scanner CVSS values -> deterministic max resolution
	f8 := models.Finding{ID: "CVE-2026-0002", Package: "axios", Version: "0.21.1", ArtifactIdentity: "app.jar", ComponentPath: "lib/axios", Scanner: "OWASP Dependency Check", Severity: models.SeverityMedium, NumericSeverity: 5.5, SeverityMultiplier: 1.0}
	f9 := models.Finding{ID: "CVE-2026-0002", Package: "axios", Version: "0.21.1", ArtifactIdentity: "app.jar", ComponentPath: "lib/axios", Scanner: "Trivy", Severity: models.SeverityHigh, NumericSeverity: 7.5, SeverityMultiplier: 2.0}

	// Scenario 8: Missing CVE -> no unsafe merge
	f10 := models.Finding{ID: "", Title: "Arbitrary vulnerability", Package: "pkg-a", Version: "1.0", Scanner: "OWASP Dependency Check", Severity: models.SeverityLow, NumericSeverity: 2.0, SeverityMultiplier: 0.25}
	f11 := models.Finding{ID: "", Title: "Arbitrary vulnerability", Package: "pkg-b", Version: "1.0", Scanner: "Trivy", Severity: models.SeverityLow, NumericSeverity: 2.0, SeverityMultiplier: 0.25}

	// Scenario 9: Package naming variation -> only merge when canonicalization is safe (e.g. diff packages)
	// (covered by f4 underscore vs lodash)

	// Scenario 10: Duplicate report entry -> does not inflate score (covered by f5 and f6)

	sonar := &models.ToolReport{Findings: []models.Finding{f5, f6, f7}, ScanStatus: models.ScanStatusSuccess}
	dependency := &models.ToolReport{Findings: []models.Finding{f1, f8, f10}, ScanStatus: models.ScanStatusSuccess}
	trivy := &models.ToolReport{Findings: []models.Finding{f2, f3, f4, f9, f11}, ScanStatus: models.ScanStatusSuccess}

	newSonar, newDep, newTrivy := DeduplicateAndAttribute(sonar, dependency, trivy)

	// Asserts for Scenario 1/6 (f1 + f2 should merge to 1 and attribute to SCA)
	foundMerge := false
	for _, f := range newDep.Findings {
		if f.ID == "CVE-2026-0001" && f.ArtifactIdentity == "docker.io/library/node:18" {
			foundMerge = true
			if len(f.ContributingScanners) != 2 {
				t.Errorf("Expected 2 contributing scanners for merged CVE-2026-0001, got %v", f.ContributingScanners)
			}
		}
	}
	if !foundMerge {
		t.Errorf("Expected CVE-2026-0001 for node:18 to be merged and attributed to SCA (Dependency)")
	}

	// Asserts for Scenario 2 (f3 should exist in Container/Trivy)
	foundDiffArtifact := false
	for _, f := range newTrivy.Findings {
		if f.ID == "CVE-2026-0001" && f.ArtifactIdentity == "docker.io/library/node:20" {
			foundDiffArtifact = true
		}
	}
	if !foundDiffArtifact {
		t.Errorf("Expected distinct finding for different artifact")
	}

	// Asserts for Scenario 3 (f4 should exist in Container/Trivy)
	foundDiffPkg := false
	for _, f := range newTrivy.Findings {
		if f.ID == "CVE-2026-0001" && f.Package == "underscore" {
			foundDiffPkg = true
		}
	}
	if !foundDiffPkg {
		t.Errorf("Expected distinct finding for different package")
	}

	// Asserts for Scenario 4/10 (f5 and f6 should deduplicate to 1)
	sastCount := 0
	for _, f := range newSonar.Findings {
		if f.Title == "SQL Injection" && f.Location == "line 42" {
			sastCount++
		}
	}
	if sastCount != 1 {
		t.Errorf("Expected SQL Injection line 42 to be deduplicated to 1, got %d", sastCount)
	}

	// Asserts for Scenario 5 (f7 should be distinct from f5/f6)
	sastDiffLine := false
	for _, f := range newSonar.Findings {
		if f.Title == "SQL Injection" && f.Location == "line 84" {
			sastDiffLine = true
		}
	}
	if !sastDiffLine {
		t.Errorf("Expected SQL Injection on different line to be distinct")
	}

	// Asserts for Scenario 7 (f8 and f9 should merge and take max score 7.5)
	foundMaxResolved := false
	for _, f := range newDep.Findings {
		if f.ID == "CVE-2026-0002" {
			foundMaxResolved = true
			if f.NumericSeverity != 7.5 {
				t.Errorf("Expected resolved CVSS score to be max (7.5), got %f", f.NumericSeverity)
			}
			if f.Severity != models.SeverityHigh {
				t.Errorf("Expected resolved severity to be High, got %s", f.Severity)
			}
		}
	}
	if !foundMaxResolved {
		t.Errorf("Expected CVE-2026-0002 to be merged and resolved")
	}

	// Asserts for Scenario 8 (f10 and f11 should not merge since they have no CVE ID and different packages/scanners)
	foundF10 := false
	for _, f := range newDep.Findings {
		if f.Package == "pkg-a" {
			foundF10 = true
		}
	}
	foundF11 := false
	for _, f := range newTrivy.Findings {
		if f.Package == "pkg-b" {
			foundF11 = true
		}
	}
	if !foundF10 || !foundF11 {
		t.Errorf("Expected findings with missing CVE and different packages to remain distinct")
	}
}

func TestEvaluatePolicy_ImmutableContainerDigest(t *testing.T) {
	config := getMockConfig()
	config.EnforceImmutableDigests = true

	sonar := &models.ToolReport{ToolName: "SonarQube", Category: "SAST", ScanStatus: models.ScanStatusSuccess}
	dependency := &models.ToolReport{ToolName: "DependencyCheck", Category: "SCA", ScanStatus: models.ScanStatusSuccess}

	// Trivy with mutable tag (no @sha256:)
	trivy := &models.ToolReport{
		ToolName:   "Trivy",
		Category:   "Container",
		ScanStatus: models.ScanStatusSuccess,
		Findings: []models.Finding{
			{Severity: models.SeverityHigh, NumericSeverity: 8.0, ArtifactIdentity: "docker.io/library/node:18", Scanner: "Trivy"},
		},
	}

	result, err := EvaluatePolicy("TestProject", "production", sonar, dependency, trivy, config, 0, 0, 0)
	if err != nil {
		t.Fatalf("EvaluatePolicy failed: %v", err)
	}

	if result.Decision != "EVALUATION_ERROR" {
		t.Errorf("Expected EVALUATION_ERROR for mutable container tag, got %s", result.Decision)
	}
	if !strings.Contains(result.Reason, "EVALUATION_ERROR: Container image reference 'docker.io/library/node:18' is mutable") {
		t.Errorf("Expected reason to mention mutable container image reference, got '%s'", result.Reason)
	}

	// Trivy with immutable digest (contains @sha256:)
	trivySecure := &models.ToolReport{
		ToolName:   "Trivy",
		Category:   "Container",
		ScanStatus: models.ScanStatusSuccess,
		Findings: []models.Finding{
			{Severity: models.SeverityHigh, NumericSeverity: 8.0, ArtifactIdentity: "docker.io/library/node@sha256:73264771", Scanner: "Trivy"},
		},
	}

	resultSecure, err := EvaluatePolicy("TestProject", "production", sonar, dependency, trivySecure, config, 0, 0, 0)
	if err != nil {
		t.Fatalf("EvaluatePolicy failed: %v", err)
	}

	if resultSecure.Decision == "EVALUATION_ERROR" {
		t.Errorf("Expected secure run to evaluate successfully, got EVALUATION_ERROR: %s", resultSecure.Reason)
	}
}
