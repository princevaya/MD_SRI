package evaluator

import (
	"fmt"
	"math"
	"strings"
	"time"

	"mdsri-engine/internal/calculator"
	"mdsri-engine/internal/models"
)

// CalculateVetoRedundancyDelta computes delta = c_min * w_crit * W_min
func CalculateVetoRedundancyDelta(config *models.Config) float64 {
	cMin := config.SeverityBoundaries.Critical
	wCrit := config.SeverityWeights.Critical

	// Find the minimum category weight coefficient
	wMin := config.CategoryWeights.SAST
	if config.CategoryWeights.SCA < wMin {
		wMin = config.CategoryWeights.SCA
	}
	if config.CategoryWeights.Container < wMin {
		wMin = config.CategoryWeights.Container
	}

	return cMin * wCrit * wMin
}

// EvaluatePolicy evaluates the parsed reports against the config policies and environment thresholds.
func EvaluatePolicy(
	project string,
	envName string,
	sonar *models.ToolReport,
	dependency *models.ToolReport,
	trivy *models.ToolReport,
	config *models.Config,
	loc, deps, containers float64,
) (*models.EvaluationResult, error) {
	if config == nil {
		return nil, fmt.Errorf("configuration cannot be nil")
	}
	if sonar == nil {
		sonar = &models.ToolReport{ToolName: "SonarQube", Category: "SAST", ScanStatus: models.ScanStatusMissing}
	}
	if dependency == nil {
		dependency = &models.ToolReport{ToolName: "OWASP Dependency Check", Category: "SCA", ScanStatus: models.ScanStatusMissing}
	}
	if trivy == nil {
		trivy = &models.ToolReport{ToolName: "Trivy", Category: "Container", ScanStatus: models.ScanStatusMissing}
	}
	// Standardize environment name to lowercase
	envKey := strings.ToLower(envName)
	envPolicy, exists := config.Environments[envKey]
	if !exists {
		return nil, fmt.Errorf("environment '%s' is not defined in configuration", envName)
	}

	// Deduplicate and attribute findings before evaluating scan completeness or computing scores
	sonar, dependency, trivy = DeduplicateAndAttribute(sonar, dependency, trivy)

	// 1. Setup scan statuses mapping
	scanStatusMap := map[string]models.ScanStatus{
		"sast":      sonar.ScanStatus,
		"sca":       dependency.ScanStatus,
		"container": trivy.ScanStatus,
	}

	// 2. Validate Scan Completeness & Integrity (Fail-Closed to EVALUATION_ERROR)
	var evaluationErrorReason string
	for name, status := range scanStatusMap {
		if status == models.ScanStatusFailed || status == models.ScanStatusInvalid {
			evaluationErrorReason = fmt.Sprintf("EVALUATION_ERROR: Scanner report %s is in status %s (malformed report or parsing error)", name, status)
			break
		}
	}

	// Check if any required scan is missing
	for _, dim := range config.RequiredScanDimensions {
		status := scanStatusMap[dim]
		if status == models.ScanStatusMissing || status == "" {
			evaluationErrorReason = fmt.Sprintf("EVALUATION_ERROR: Required scan dimension %s is missing (no scan evidence)", dim)
			break
		}
	}

	// Enforce immutable container digests if configured
	if config.EnforceImmutableDigests && evaluationErrorReason == "" {
		for _, f := range trivy.Findings {
			if f.ArtifactIdentity != "" {
				if !strings.Contains(f.ArtifactIdentity, "@sha256:") {
					evaluationErrorReason = fmt.Sprintf("EVALUATION_ERROR: Container image reference '%s' is mutable. Immutable container digests (@sha256:) must be used to prevent image-spoofing.", f.ArtifactIdentity)
					break
				}
			}
		}
	}

	if evaluationErrorReason != "" {
		return &models.EvaluationResult{
			Project:           project,
			Environment:       envName,
			Timestamp:         time.Now(),
			Decision:          "EVALUATION_ERROR",
			Reason:            evaluationErrorReason,
			ScanStatus:        scanStatusMap,
			SonarReport:       *sonar,
			DependencyReport:  *dependency,
			TrivyReport:       *trivy,
			PolicyVersion:     config.PolicyVersion,
			LOC:               loc,
			DependenciesCount: deps,
			ContainersCount:   containers,
		}, nil
	}

	// 3. Calculate scores
	overallScore, calcDetails := calculator.CalculateMDSRI(sonar, dependency, trivy, config)

	// Calculate Model G: Project-Size-Aware Threshold
	baseThreshold := envPolicy.Threshold
	var thresholdG float64
	if loc <= 0 && deps <= 0 && containers <= 0 {
		thresholdG = baseThreshold
	} else {
		N := loc + deps*100.0 + containers*1000.0
		thresholdG = baseThreshold * math.Log(math.E+N/5000.0)
	}

	// 4. Calculate Proposition 3 Veto Redundancy delta (using strict inequality < instead of <=)
	delta := CalculateVetoRedundancyDelta(config)
	calcDetails.VetoRedundancyDelta = delta
	calcDetails.VetoRedundant = thresholdG < delta

	// 5. Aggregate vulnerability counts (for statistics/dashboards)
	criticalCount := sonar.Counts.Critical + dependency.Counts.Critical + trivy.Counts.Critical
	highCount := sonar.Counts.High + dependency.Counts.High + trivy.Counts.High
	mediumCount := sonar.Counts.Medium + dependency.Counts.Medium + trivy.Counts.Medium
	lowCount := sonar.Counts.Low + dependency.Counts.Low + trivy.Counts.Low

	// 6. Setup result structure with MetricsSummary
	result := &models.EvaluationResult{
		Project:            project,
		Environment:        envName,
		Timestamp:          time.Now(),
		SonarReport:        *sonar,
		DependencyReport:   *dependency,
		TrivyReport:        *trivy,
		OverallScore:       overallScore,
		Threshold:          thresholdG,
		CalculationDetails: calcDetails,
		ScanStatus:         scanStatusMap,
		PolicyVersion:      config.PolicyVersion,
		LOC:                loc,
		DependenciesCount:  deps,
		ContainersCount:    containers,
		Metrics: models.MetricsSummary{
			SASTScore:      calcDetails.SASTScore,
			SCAScore:       calcDetails.SCAScore,
			ContainerScore: calcDetails.ContainerScore,
			Counts: models.Counts{
				Critical: criticalCount,
				High:     highCount,
				Medium:   mediumCount,
				Low:      lowCount,
			},
		},
	}

	// 7. Evaluate Hard Veto Rules
	if config.VetoPolicies.VetoOnCritical && criticalCount > 0 {
		result.Decision = "BLOCK"
		result.Reason = fmt.Sprintf("BLOCK_BY_VETO: Hard veto triggered: %d Critical vulnerability/vulnerabilities found.", criticalCount)
		result.VetoTriggered = true
		return result, nil
	}

	if config.VetoPolicies.VetoOnHigh && highCount > 0 {
		result.Decision = "BLOCK"
		result.Reason = fmt.Sprintf("BLOCK_BY_VETO: Hard veto triggered: %d High vulnerability/vulnerabilities found.", highCount)
		result.VetoTriggered = true
		return result, nil
	}

	// 8. Compare score against threshold (D(B,E) rule using size-aware thresholdG)
	if overallScore > thresholdG {
		result.Decision = "BLOCK"
		result.Reason = fmt.Sprintf("BLOCK_BY_THRESHOLD: Overall MD-SRI score (%.2f) exceeded size-aware %s threshold (%.2f).", overallScore, envName, thresholdG)
	} else {
		result.Decision = "PASS"
		result.Reason = fmt.Sprintf("PASS: Overall MD-SRI score (%.2f) is within size-aware %s threshold (%.2f).", overallScore, envName, thresholdG)
	}

	return result, nil
}
