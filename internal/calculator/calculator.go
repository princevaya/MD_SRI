package calculator

import (
	"fmt"
	"mdsri-engine/internal/models"
)

// CalculateToolScore computes the score for a single tool report based on configured severity weights
// and the per-finding numerical severity.
func CalculateToolScore(report *models.ToolReport, weights models.SeverityWeights) float64 {
	if report == nil {
		return 0.0
	}
	score := 0.0
	for _, finding := range report.Findings {
		var mult float64
		switch finding.Severity {
		case models.SeverityCritical:
			mult = weights.Critical
		case models.SeverityHigh:
			mult = weights.High
		case models.SeverityMedium:
			mult = weights.Medium
		case models.SeverityLow:
			mult = weights.Low
		default:
			mult = weights.Low
		}
		score += finding.NumericSeverity * mult
	}
	return score
}

// CalculateMDSRI computes the overall index and fills in detailed calculation logs.
func CalculateMDSRI(sonar, dependency, trivy *models.ToolReport, config *models.Config) (float64, models.CalculationDetails) {
	if config == nil {
		return 0.0, models.CalculationDetails{}
	}
	if sonar == nil {
		sonar = &models.ToolReport{ToolName: "SonarQube", Category: "SAST"}
	}
	if dependency == nil {
		dependency = &models.ToolReport{ToolName: "OWASP Dependency Check", Category: "SCA"}
	}
	if trivy == nil {
		trivy = &models.ToolReport{ToolName: "Trivy", Category: "Container"}
	}
	// 1. Compute individual tool scores using per-finding scoring
	sonar.Score = CalculateToolScore(sonar, config.SeverityWeights)
	dependency.Score = CalculateToolScore(dependency, config.SeverityWeights)
	trivy.Score = CalculateToolScore(trivy, config.SeverityWeights)

	// 2. Compute category weighted scores
	sastWeighted := sonar.Score * config.CategoryWeights.SAST
	scaWeighted := dependency.Score * config.CategoryWeights.SCA
	containerWeighted := trivy.Score * config.CategoryWeights.Container

	// 3. Compute total MD-SRI
	mdsri := sastWeighted + scaWeighted + containerWeighted

	// 4. Build detailed formula string
	formula := fmt.Sprintf(
		"MD-SRI = (SAST Score [%.2f] * Weight [%.2f]) + (SCA Score [%.2f] * Weight [%.2f]) + (Container Score [%.2f] * Weight [%.2f]) = %.4f",
		sonar.Score, config.CategoryWeights.SAST,
		dependency.Score, config.CategoryWeights.SCA,
		trivy.Score, config.CategoryWeights.Container,
		mdsri,
	)

	details := models.CalculationDetails{
		SASTScore:         sonar.Score,
		SCAScore:          dependency.Score,
		ContainerScore:    trivy.Score,
		SASTWeighted:      sastWeighted,
		SCAWeighted:       scaWeighted,
		ContainerWeighted: containerWeighted,
		Formula:           formula,
	}

	return mdsri, details
}
