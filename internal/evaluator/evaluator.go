package evaluator

import (
	"fmt"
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
) (*models.EvaluationResult, error) {
	// Standardize environment name to lowercase
	envKey := strings.ToLower(envName)
	envPolicy, exists := config.Environments[envKey]
	if !exists {
		return nil, fmt.Errorf("environment '%s' is not defined in configuration", envName)
	}

	// 1. Setup scan statuses mapping
	scanStatusMap := map[string]models.ScanStatus{
		"sast":      sonar.ScanStatus,
		"sca":       dependency.ScanStatus,
		"container": trivy.ScanStatus,
	}

	// 2. Validate Scan Completeness (Fail-Closed Policy)
	for _, dim := range config.RequiredScanDimensions {
		status := scanStatusMap[dim]
		if status == models.ScanStatusMissing || status == models.ScanStatusFailed || status == models.ScanStatusInvalid || status == "" {
			return &models.EvaluationResult{
				Project:      project,
				Environment:  envName,
				Timestamp:    time.Now(),
				Decision:     "BLOCK",
				Reason:       fmt.Sprintf("BLOCK_BY_COMPLETENESS: Required scan dimension %s is in status %s (no scan evidence)", dim, status),
				ScanStatus:   scanStatusMap,
				SonarReport:  *sonar,
				DependencyReport: *dependency,
				TrivyReport:  *trivy,
			}, nil
		}
	}

	// 3. Calculate scores
	overallScore, calcDetails := calculator.CalculateMDSRI(sonar, dependency, trivy, config)

	// 4. Calculate Proposition 3 Veto Redundancy delta
	delta := CalculateVetoRedundancyDelta(config)
	calcDetails.VetoRedundancyDelta = delta
	calcDetails.VetoRedundant = envPolicy.Threshold <= delta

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
		Threshold:          envPolicy.Threshold,
		CalculationDetails: calcDetails,
		ScanStatus:         scanStatusMap,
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

	// 8. Compare score against threshold (D(B,E) rule)
	if overallScore > envPolicy.Threshold {
		result.Decision = "BLOCK"
		result.Reason = fmt.Sprintf("BLOCK_BY_THRESHOLD: Overall MD-SRI score (%.2f) exceeded %s threshold (%.2f).", overallScore, envName, envPolicy.Threshold)
	} else {
		result.Decision = "PASS"
		result.Reason = fmt.Sprintf("PASS: Overall MD-SRI score (%.2f) is within %s threshold (%.2f).", overallScore, envName, envPolicy.Threshold)
	}

	return result, nil
}
